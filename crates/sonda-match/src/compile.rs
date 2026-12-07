use std::process::Command;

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
}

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
    build(&keep, opts)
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
    let (src, obj) = (
        dir.path().join("candidate.c"),
        dir.path().join("candidate.o"),
    );
    std::fs::write(&src, text)?;
    let out = Command::new(&opts.cc)
        .args(&opts.flags)
        .args(["-x", "c", "-c", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .map_err(|source| Error::Spawn {
            cc: opts.cc.clone(),
            source,
        })?;
    if !out.status.success() {
        return Err(Error::Compile {
            cc: opts.cc.clone(),
            status: out.status.to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    Ok(std::fs::read(&obj)?)
}
