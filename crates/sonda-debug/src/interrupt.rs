//! Interrupting a running debuggee from another thread.
//!
//! The tracer thread arms the handle around every resume and the interrupting thread fires it, so
//! a `SIGSTOP` is only ever sent to a debuggee that is running under that resume. A stop that raced
//! with an unrelated one is recognised by its generation and swallowed by the tracer instead of
//! surfacing as a spurious `SIGSTOP` event on the next resume.

use std::sync::{Mutex, MutexGuard};

use nix::errno::Errno;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

use crate::Result;

#[derive(Default)]
pub(crate) struct State {
    /// The debuggee's main thread while the tracer waits for it to stop.
    pub target: Option<Pid>,
    /// Counts resumes; tells a stale `SIGSTOP` from the one a pending interrupt asked for.
    pub generation: u64,
    /// The generation a `SIGSTOP` was last sent for and no stop has consumed yet.
    pub sent: Option<u64>,
}

#[derive(Default)]
pub(crate) struct Interrupt {
    state: Mutex<State>,
}

impl Interrupt {
    /// Locks the state; the tracer holds it across `waitpid` so a reaped pid is never signalled.
    pub fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Starts a resume of `pid`.
    pub fn arm(&self, pid: Pid) {
        let mut s = self.lock();
        s.generation += 1;
        s.target = Some(pid);
    }

    /// The tracer has the debuggee back.
    pub fn disarm(&self) {
        self.lock().target = None;
    }

    /// Stops the debuggee's main thread if it is running; no-op otherwise.
    pub fn fire(&self) -> Result<()> {
        let mut s = self.lock();
        let Some(pid) = s.target else { return Ok(()) };
        // SAFETY: `tgkill` takes plain integers; no memory is passed.
        let r = unsafe {
            nix::libc::syscall(
                nix::libc::SYS_tgkill,
                pid.as_raw(),
                pid.as_raw(),
                nix::libc::SIGSTOP,
            )
        };
        if r == -1 {
            match Errno::last() {
                Errno::ESRCH => {}
                e => return Err(e.into()),
            }
        } else {
            s.sent = Some(s.generation);
        }
        Ok(())
    }

    /// Kills the debuggee outright if it is running (the tracer thread is blocked on it).
    pub fn kill_running(&self) {
        if let Some(pid) = self.lock().target {
            let _ = kill(pid, Signal::SIGKILL);
        }
    }
}
