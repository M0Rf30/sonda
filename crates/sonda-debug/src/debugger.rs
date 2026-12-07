use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::sync::Arc;
use std::thread::JoinHandle;

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

use crate::session::{Event, Map, Session};
use crate::{Error, Result};

type Job = Box<dyn FnOnce(&mut Session) + Send>;

/// Thread-safe handle to a [`Session`] living on its own tracer thread.
/// Every method sends a command and blocks for the reply, so it can be called
/// from any thread (`Debugger` is `Send + Sync`). Dropping it kills the debuggee.
///
/// Addresses follow the [`Session`] conventions (file vaddrs).
pub struct Debugger {
    tx: Option<Sender<Job>>,
    thread: Option<JoinHandle<()>>,
    pid: i32,
    base: u64,
    running: Arc<AtomicBool>,
}

impl Debugger {
    /// Spawns the tracer thread and starts the debuggee, stopped at exec.
    pub fn spawn(path: impl AsRef<Path>, args: &[String], stdin: Option<Vec<u8>>) -> Result<Debugger> {
        let path: PathBuf = path.as_ref().to_owned();
        let args = args.to_vec();
        let (tx, rx) = channel::<Job>();
        let (ready_tx, ready_rx) = channel::<Result<(i32, u64)>>();
        let thread = std::thread::Builder::new().name("sonda-debug".into()).spawn(move || {
            let mut session = match Session::spawn(path, &args, stdin) {
                Ok(s) => s,
                Err(e) => return drop(ready_tx.send(Err(e))),
            };
            let _ = ready_tx.send(Ok((session.pid(), session.base())));
            while let Ok(job) = rx.recv() {
                job(&mut session);
            }
        })?;
        let (pid, base) = ready_rx.recv().map_err(|_| Error::Disconnected)??;
        Ok(Debugger {
            tx: Some(tx),
            thread: Some(thread),
            pid,
            base,
            running: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Runs `f` on the tracer thread and returns its result.
    pub fn with<R: Send + 'static>(&self, f: impl FnOnce(&mut Session) -> R + Send + 'static) -> Result<R> {
        let (rtx, rrx) = channel();
        let job: Job = Box::new(move |s| {
            let _ = rtx.send(f(s));
        });
        self.tx.as_ref().ok_or(Error::Disconnected)?.send(job).map_err(|_| Error::Disconnected)?;
        rrx.recv().map_err(|_| Error::Disconnected)
    }

    fn resuming(&self, f: impl FnOnce(&mut Session) -> Result<Event> + Send + 'static) -> Result<Event> {
        self.running.store(true, Ordering::SeqCst);
        let r = self.with(f);
        self.running.store(false, Ordering::SeqCst);
        r?
    }

    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Load base of the main image (see [`Session::base`]).
    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn cont(&self) -> Result<Event> {
        self.resuming(Session::cont)
    }

    pub fn step(&self) -> Result<Event> {
        self.resuming(Session::step)
    }

    pub fn step_over(&self) -> Result<Event> {
        self.resuming(Session::step_over)
    }

    pub fn finish(&self) -> Result<Event> {
        self.resuming(Session::finish)
    }

    /// Interrupts a running `cont`/`finish`/`step_over` from any thread: the
    /// blocked call returns `Event::Signal("SIGSTOP", pc)`. No-op when stopped.
    pub fn interrupt(&self) -> Result<()> {
        if self.running.load(Ordering::SeqCst) {
            kill(Pid::from_raw(self.pid), Signal::SIGSTOP)?;
        }
        Ok(())
    }

    /// Kills the debuggee (the handle stays usable for `take_output`).
    /// Needs the tracer thread, so it waits behind a running `cont`; call
    /// [`Debugger::interrupt`] first in that case.
    pub fn kill(&self) -> Result<()> {
        self.with(Session::kill)?
    }

    pub fn is_alive(&self) -> Result<bool> {
        self.with(|s| s.is_alive())
    }

    pub fn take_output(&self) -> Result<(String, String)> {
        self.with(Session::take_output)
    }

    pub fn add_breakpoint(&self, vaddr: u64) -> Result<()> {
        self.with(move |s| s.add_breakpoint(vaddr))?
    }

    pub fn remove_breakpoint(&self, vaddr: u64) -> Result<bool> {
        self.with(move |s| s.remove_breakpoint(vaddr))?
    }

    pub fn breakpoints(&self) -> Result<Vec<u64>> {
        self.with(|s| s.breakpoints())
    }

    pub fn regs(&self) -> Result<Vec<(&'static str, u64)>> {
        self.with(|s| s.regs())?
    }

    pub fn regs_raw(&self) -> Result<Vec<(&'static str, u64)>> {
        self.with(|s| s.regs_raw())?
    }

    pub fn set_reg(&self, name: &str, value: u64) -> Result<()> {
        let name = name.to_owned();
        self.with(move |s| s.set_reg(&name, value))?
    }

    pub fn pc(&self) -> Result<u64> {
        self.with(|s| s.pc())?
    }

    pub fn read_mem(&self, addr: u64, len: usize) -> Result<Vec<u8>> {
        self.with(move |s| s.read_mem(addr, len))?
    }

    pub fn read_cstring(&self, addr: u64, max: usize) -> Result<String> {
        self.with(move |s| s.read_cstring(addr, max))?
    }

    pub fn write_mem(&self, addr: u64, data: &[u8]) -> Result<()> {
        let data = data.to_vec();
        self.with(move |s| s.write_mem(addr, &data))?
    }

    pub fn stack(&self, n: usize) -> Result<Vec<(u64, u64)>> {
        self.with(move |s| s.stack(n))?
    }

    pub fn backtrace(&self) -> Result<Vec<u64>> {
        self.with(|s| s.backtrace())?
    }

    pub fn maps(&self) -> Result<Vec<Map>> {
        self.with(|s| s.maps())?
    }
}

impl Drop for Debugger {
    fn drop(&mut self) {
        if self.running.load(Ordering::SeqCst) {
            let _ = kill(Pid::from_raw(self.pid), Signal::SIGKILL);
        }
        self.tx = None; // ends the tracer loop; the Session's Drop kills the debuggee
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
