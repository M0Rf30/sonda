//! Bridge to the Kuna decompiler (`kuna`), run as a subprocess.
//!
//! One call, `kuna decompile-all <binary> --json`, yields every function's
//! pseudocode together with `line_mappings` (1-based pseudocode line ->
//! instruction addresses); Kuna produces the mapping itself, so nothing is
//! derived here. The call is blocking: run it on a background thread. It ends after a timeout,
//! or as soon as the [`Cancel`] handed to [`Kuna::decompile_all_with`] is triggered; either way
//! the Kuna process is killed.

use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;

/// Everything that can go wrong talking to Kuna.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("could not run {}: {source}", path.display())]
    Spawn {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("kuna exited with {status}: {stderr}")]
    Failed { status: String, stderr: String },
    #[error("kuna reported an error: {0}")]
    Kuna(String),
    #[error("kuna printed no `functions` list")]
    NoFunctions,
    #[error("kuna did not finish within {} s and was stopped", .0.as_secs())]
    TimedOut(Duration),
    #[error("kuna was stopped before it finished")]
    Cancelled,
    #[error("could not read kuna's output: {0}")]
    Io(#[source] std::io::Error),
    #[error("could not parse kuna's JSON output: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("kuna printed non-UTF-8 output")]
    Utf8,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// How long [`Kuna::decompile_all`] lets Kuna run.
pub const DECOMPILE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// How long [`Kuna::version`] lets Kuna run.
const VERSION_TIMEOUT: Duration = Duration::from_secs(10);

/// Stops a running Kuna: clones share one flag, [`cancel`](Self::cancel) kills the process of
/// every run that was given this handle (and any later one, immediately).
#[derive(Debug, Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Handle to a `kuna` executable.
#[derive(Debug, Clone)]
pub struct Kuna {
    pub path: PathBuf,
}

/// Which pseudocode lines (1-based) were produced from which instruction addresses.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LineMap {
    #[serde(rename = "line_number")]
    pub line: usize,
    #[serde(rename = "addresses", default)]
    pub addrs: Vec<u64>,
}

/// One decompiled function.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pseudocode {
    pub name: String,
    pub code: String,
    /// Sorted by line, one entry per mapped line.
    pub lines: Vec<LineMap>,
    /// Set when Kuna failed on this function (`code` is then empty).
    pub error: Option<String>,
}

impl Pseudocode {
    /// Lines (1-based, ascending) whose code was generated from the instruction at `addr`.
    pub fn lines_for_addr(&self, addr: u64) -> impl Iterator<Item = usize> + '_ {
        self.lines
            .iter()
            .filter(move |m| m.addrs.contains(&addr))
            .map(|m| m.line)
    }

    /// Instruction addresses behind pseudocode `line` (1-based); empty if unmapped.
    pub fn addrs_for_line(&self, line: usize) -> &[u64] {
        self.lines
            .binary_search_by_key(&line, |m| m.line)
            .map_or(&[], |i| &self.lines[i].addrs)
    }
}

/// Result of decompiling a whole binary, keyed by function entry address.
#[derive(Debug, Clone, Default)]
pub struct Decompiled {
    pub functions: BTreeMap<u64, Pseudocode>,
}

impl Decompiled {
    /// The function whose pseudocode contains an instruction at `addr`.
    pub fn function_for_addr(&self, addr: u64) -> Option<(u64, &Pseudocode)> {
        self.functions
            .iter()
            .find(|(_, p)| p.lines.iter().any(|m| m.addrs.contains(&addr)))
            .map(|(a, p)| (*a, p))
    }
}

impl Kuna {
    /// Use the executable at `path` without checking it.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// `$KUNA` if it names an executable file, else `kuna` on `$PATH`.
    pub fn locate() -> Option<Kuna> {
        if let Some(p) = env::var_os("KUNA")
            .filter(|p| !p.is_empty())
            .map(PathBuf::from)
            && is_executable(&p)
        {
            return Some(Kuna { path: p });
        }
        let exe = if cfg!(windows) { "kuna.exe" } else { "kuna" };
        let paths: OsString = env::var_os("PATH")?;
        env::split_paths(&paths)
            .map(|d| d.join(exe))
            .find(|p| is_executable(p))
            .map(|path| Kuna { path })
    }

    /// The version string, e.g. `kuna 1.1016`.
    pub fn version(&self) -> Result<String> {
        let out = self.run(
            Command::new(&self.path).arg("--version"),
            VERSION_TIMEOUT,
            &Cancel::new(),
        )?;
        if !out.status.success() {
            return Err(failed(&out));
        }
        let text = String::from_utf8(out.stdout).map_err(|_| Error::Utf8)?;
        Ok(text.trim().to_owned())
    }

    /// Decompile every function Kuna discovers in `binary`, giving it [`DECOMPILE_TIMEOUT`].
    ///
    /// Functions Kuna fails on are kept, with `error` set; an error is returned
    /// only when the whole run fails.
    pub fn decompile_all(&self, binary: &Path) -> Result<Decompiled> {
        self.decompile_all_with(binary, DECOMPILE_TIMEOUT, &Cancel::new())
    }

    /// Like [`decompile_all`](Self::decompile_all), with the time Kuna may take and a handle that
    /// stops it early ([`Error::Cancelled`]); a run that is stopped, by either, is killed.
    pub fn decompile_all_with(
        &self,
        binary: &Path,
        timeout: Duration,
        cancel: &Cancel,
    ) -> Result<Decompiled> {
        let mut cmd = Command::new(&self.path);
        // A relative path that starts with `-` would be taken for an option.
        let binary = if binary.as_os_str().as_encoded_bytes().first() == Some(&b'-') {
            Path::new(".").join(binary)
        } else {
            binary.to_owned()
        };
        cmd.arg("decompile-all").arg(binary).args([
            "--json",
            "--omit",
            "aliases,ranges,variables,types",
        ]);
        let output = self.run(&mut cmd, timeout, cancel)?;
        // A run-level failure exits non-zero but may still print a JSON document
        // carrying the reason, so look at stdout before the exit status.
        let parsed = serde_json::from_slice::<Document>(&output.stdout);
        match (parsed, output.status.success()) {
            (Ok(doc), true) => doc.into_decompiled(),
            (Ok(Document { error: Some(e), .. }), false) => Err(Error::Kuna(e)),
            (_, false) => Err(failed(&output)),
            (Err(e), true) => Err(e.into()),
        }
    }

    /// Runs `cmd` to completion, killing it when `timeout` passes or `cancel` is triggered.
    fn run(&self, cmd: &mut Command, timeout: Duration, cancel: &Cancel) -> Result<Output> {
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|source| Error::Spawn {
                path: self.path.clone(),
                source,
            })?;
        let stdout = drain(child.stdout.take());
        let stderr = drain(child.stderr.take());
        let status = wait(&mut child, timeout, cancel)?;
        let join = |h: thread::JoinHandle<Vec<u8>>| h.join().unwrap_or_default();
        Ok(Output {
            status,
            stdout: join(stdout),
            stderr: join(stderr),
        })
    }
}

fn is_executable(p: &Path) -> bool {
    let Ok(meta) = p.metadata() else { return false };
    #[cfg(unix)]
    let runnable = std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o111 != 0;
    #[cfg(not(unix))]
    let runnable = true;
    meta.is_file() && runnable
}

/// Reads `pipe` to its end on its own thread, so a full pipe never stalls the child.
fn drain(pipe: Option<impl Read + Send + 'static>) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    })
}

/// Waits for `child` to exit; past `timeout`, or once `cancel` is triggered, kills it instead.
fn wait(child: &mut Child, timeout: Duration, cancel: &Cancel) -> Result<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    let mut poll = Duration::from_millis(1);
    loop {
        if let Some(status) = child.try_wait().map_err(Error::Io)? {
            return Ok(status);
        }
        let stop = if cancel.is_cancelled() {
            Some(Error::Cancelled)
        } else if Instant::now() >= deadline {
            Some(Error::TimedOut(timeout))
        } else {
            None
        };
        if let Some(why) = stop {
            let _ = child.kill();
            let _ = child.wait();
            return Err(why);
        }
        thread::sleep(poll);
        poll = (poll * 2).min(Duration::from_millis(50));
    }
}

fn failed(output: &Output) -> Error {
    Error::Failed {
        status: output.status.to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
    }
}

#[derive(Deserialize)]
struct Document {
    #[serde(default)]
    error: Option<String>,
    functions: Option<Vec<Record>>,
}

#[derive(Deserialize)]
struct Record {
    name: String,
    address: u64,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    line_mappings: Vec<LineMap>,
}

impl Document {
    fn into_decompiled(self) -> Result<Decompiled> {
        if let Some(e) = self.error {
            return Err(Error::Kuna(e));
        }
        let functions = self
            .functions
            .ok_or(Error::NoFunctions)?
            .into_iter()
            .map(|r| {
                let mut lines = r.line_mappings;
                lines.sort_by_key(|m| m.line);
                let p = Pseudocode {
                    name: r.name,
                    code: r.code.unwrap_or_default(),
                    lines,
                    error: r.error,
                };
                (r.address, p)
            })
            .collect();
        Ok(Decompiled { functions })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_document_and_maps_both_ways() {
        let json = br#"{"error":null,"functions":[
            {"name":"f","address":4096,"code":"a\nb\nc","error":null,
             "line_mappings":[{"line_number":3,"addresses":[7]},{"line_number":2,"addresses":[5,7]}]},
            {"name":"g","address":8192,"code":null,"error":"timeout"}]}"#;
        let d = serde_json::from_slice::<Document>(json)
            .unwrap()
            .into_decompiled()
            .unwrap();
        let f = &d.functions[&0x1000];
        assert_eq!(f.addrs_for_line(2), [5, 7]);
        assert_eq!(f.addrs_for_line(1), [] as [u64; 0]);
        assert_eq!(f.lines_for_addr(7).collect::<Vec<_>>(), [2, 3]);
        assert_eq!(d.function_for_addr(5).map(|(a, _)| a), Some(0x1000));
        let g = &d.functions[&0x2000];
        assert!(g.code.is_empty());
        assert_eq!(g.error.as_deref(), Some("timeout"));
    }

    #[test]
    fn run_level_error_is_reported() {
        let doc: Document =
            serde_json::from_str(r#"{"error":"no functions","functions":[]}"#).unwrap();
        assert!(matches!(doc.into_decompiled(), Err(Error::Kuna(m)) if m == "no functions"));
    }
}
