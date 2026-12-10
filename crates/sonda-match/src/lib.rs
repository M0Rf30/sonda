//! Matching decompilation for one function: rebuild the original as a relocatable object
//! ([`Target`]), compile a C candidate with the flags that produced the original ([`compile`]),
//! and compare them instruction by instruction with objdiff ([`diff`]). With the `emu` feature,
//! [`equivalent`] also runs both on the emulator and compares what they return.

mod compile;
mod diff;
#[cfg(feature = "emu")]
mod equiv;
mod target;

pub use compile::{CompileOpts, compile};
pub use diff::{Report, Row, RowKind, diff};
#[cfg(feature = "emu")]
pub use equiv::{EquivRow, equivalent, equivalent_with_names};
#[cfg(feature = "emu")]
pub use sonda_emu::{Arg, Stop};
pub use target::{RelocKind, Target, TargetReloc};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot run {cc}: {source}")]
    Spawn { cc: String, source: std::io::Error },
    #[error("{cc} failed ({status}):\n{stderr}")]
    Compile {
        cc: String,
        status: String,
        stderr: String,
    },
    #[error("{cc} did not finish within {secs} s and was killed")]
    Timeout { cc: String, secs: f32 },
    #[error("{what} is over {limit_mib} MiB")]
    TooBig { what: &'static str, limit_mib: u64 },
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("no function at {0:#x}")]
    NoFunction(u64),
    #[error("cannot read the function's bytes: {0}")]
    Bytes(String),
    #[error("not a usable object file: {0}")]
    Object(#[from] object::Error),
    #[error("cannot write the object file: {0}")]
    Write(#[from] object::write::Error),
    #[error("objdiff: {0}")]
    Diff(String),
    #[error("no function symbol `{0}` in the object")]
    NoSymbol(String),
    #[cfg(feature = "emu")]
    #[error("emulator: {0}")]
    Emu(#[from] sonda_emu::Error),
    #[cfg(feature = "emu")]
    #[error("cannot link the candidate: {0}")]
    Link(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
