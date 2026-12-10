use std::os::unix::process::CommandExt as _;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use object::{Object as _, ObjectSymbol as _};
use sonda_core::Arch;

use crate::{Error, Result};

/// How to build the candidate. The defaults reproduce `design/sample/licchk`: `gcc -O2 -fno-inline
/// -fPIE` links to the exact `.text` of the sample. `-ffunction-sections` is added so calls between
/// functions of the candidate keep a relocation, as they have in the target object, instead of
/// being resolved by the assembler; it does not change the code of a function. AArch64 targets use
/// the same flags with `aarch64-linux-gnu-gcc`.
#[derive(Clone, Debug)]
pub struct CompileOpts {
    pub cc: String,
    pub flags: Vec<String>,
    /// The function to match. Must be defined by the source (`static` is fine).
    pub func: String,
    /// How long one compiler run may take before it is killed.
    pub timeout: Duration,
}

/// The largest object file a candidate may compile to (a huge static array is one line of C).
const MAX_OBJECT_BYTES: u64 = 64 << 20;
/// How much of the compiler's diagnostics is kept.
const MAX_STDERR_BYTES: u64 = 64 << 10;

impl Default for CompileOpts {
    fn default() -> Self {
        Self::for_arch(Arch::X86_64)
    }
}

impl CompileOpts {
    /// The default compiler for `arch` (`bin.arch`), cross-compiling when it is not the host's.
    pub fn for_arch(arch: Arch) -> Self {
        let cc = match arch {
            Arch::X86_64 => "gcc",
            Arch::Aarch64 => "aarch64-linux-gnu-gcc",
        };
        Self {
            cc: cc.into(),
            flags: ["-O2", "-fno-inline", "-fPIE", "-ffunction-sections"]
                .map(String::from)
                .into(),
            func: String::new(),
            timeout: Duration::from_secs(60),
        }
    }

    pub fn for_func(func: impl Into<String>) -> Self {
        Self::for_arch_func(Arch::X86_64, func)
    }

    pub fn for_arch_func(arch: Arch, func: impl Into<String>) -> Self {
        Self {
            func: func.into(),
            ..Self::for_arch(arch)
        }
    }
}

/// Compiles `c_source` as C to a relocatable object and returns its bytes.
///
/// A `static` function nothing calls would be dropped by the compiler. When `opts.func` is set and
/// the first build has no such function, the source is built again with one extra line taking the
/// function's address, which keeps it. Address-taking changes how gcc treats the function and its
/// callers (for instance a callee of `main` alone is optimised for size), so it is only done when
/// the function would not exist otherwise.
pub fn compile(c_source: &str, opts: &CompileOpts) -> Result<Vec<u8>> {
    let obj = build(c_source, opts)?;
    if opts.func.is_empty() || defines(&obj, &opts.func) {
        return Ok(obj);
    }
    let keep = format!(
        "{c_source}\n__attribute__((used)) static void *const sonda_keep = (void *)&{};\n",
        opts.func
    );
    // The first build had no such function, so a failure here is the extra line's: the source
    // never declared the function.
    build(&keep, opts).map_err(|e| match e {
        Error::Compile { .. } => Error::NoSymbol(opts.func.clone()),
        other => other,
    })
}

fn defines(obj: &[u8], func: &str) -> bool {
    object::File::parse(obj).is_ok_and(|f| {
        f.symbols().any(|s| {
            s.kind() == object::SymbolKind::Text && !s.is_undefined() && s.name() == Ok(func)
        })
    })
}

fn build(text: &str, opts: &CompileOpts) -> Result<Vec<u8>> {
    let dir = tempfile::tempdir()?;
    let (src, obj, log) = (
        dir.path().join("candidate.c"),
        dir.path().join("candidate.o"),
        dir.path().join("compiler.log"),
    );
    std::fs::write(&src, text)?;
    // Diagnostics go to a file, not a pipe: nothing to drain while waiting, and a compiler
    // process that outlives a kill cannot hold anything up.
    let mut child = Command::new(&opts.cc)
        .args(&opts.flags)
        .args(["-x", "c", "-c", "-o"])
        .arg(&obj)
        .arg(&src)
        .stdin(Stdio::null())
        .stdout(Stdio::from(std::fs::File::create(&log)?))
        .stderr(Stdio::from(
            std::fs::File::options().append(true).open(&log)?,
        ))
        // Its own process group, so the driver's `cc1` and `as` die with it.
        .process_group(0)
        .spawn()
        .map_err(|source| Error::Spawn {
            cc: opts.cc.clone(),
            source,
        })?;
    let deadline = Instant::now() + opts.timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            // SAFETY: signalling the process group of our own child.
            unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
            let _ = child.wait();
            return Err(Error::Timeout {
                cc: opts.cc.clone(),
                secs: opts.timeout.as_secs_f32(),
            });
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    if !status.success() {
        let mut stderr = Vec::new();
        std::io::Read::read_to_end(
            &mut std::io::Read::take(std::fs::File::open(&log)?, MAX_STDERR_BYTES),
            &mut stderr,
        )?;
        return Err(Error::Compile {
            cc: opts.cc.clone(),
            status: status.to_string(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        });
    }
    if std::fs::metadata(&obj)?.len() > MAX_OBJECT_BYTES {
        return Err(Error::TooBig {
            what: "the compiled candidate",
            limit_mib: MAX_OBJECT_BYTES >> 20,
        });
    }
    Ok(std::fs::read(&obj)?)
}
