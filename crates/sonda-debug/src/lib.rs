//! sonda's native Linux x86-64 debugger, built on `ptrace` (no gdb).
//!
//! Every public address is a **file vaddr** (the address as seen in the
//! on-disk image, e.g. `main` at `0x10a0` for a PIE). Inside the main
//! executable's image the library translates to and from the runtime address
//! (`load base + vaddr`); addresses outside the image (stack, heap, shared
//! libraries) are absolute and passed through unchanged. [`Session::base`]
//! exposes the load base.
//!
//! [`Session`] is single-threaded: `ptrace` only works from the thread that
//! forked the tracee, so it is `!Send`. [`Debugger`] owns a dedicated tracer
//! thread running a `Session` and can be used from any thread.
//!
//! Only the debuggee's main thread is controlled. Its other threads run freely: a breakpoint
//! another thread reaches is stepped over without a stop (and is not reported), and `fork` children
//! are released with the breakpoints removed from their copy of the code.
//!
//! The crate is empty on other host architectures.
#![cfg(target_arch = "x86_64")]

mod debugger;
mod error;
mod interrupt;
mod session;

pub use debugger::Debugger;
pub use error::{Error, Result};
pub use session::{Event, Map, Session};
