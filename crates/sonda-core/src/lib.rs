//! sonda's analysis core: loads a binary, finds its functions, disassembles them and records
//! cross-references and strings. The UI, the decompiler bridge and the debugger build on the
//! [`Analysis`] it produces.
//!
//! Supported so far: ELF64 x86-64 (disassembled with iced-x86) and little-endian AArch64
//! (decoderant-a64), executables and PIE.

mod analysis;
mod arm64;
mod binary;
pub mod cfg;
mod disasm;
mod patch;

pub use analysis::{Analysis, Function, FunctionKind, StringLit, Xref, XrefKind};
pub use binary::{Arch, Binary, FileKind, Section};
pub use cfg::{Block, Edge, EdgeKind};
pub use disasm::{Flow, Insn};
pub use patch::{Patch, fit_patch};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot read {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("not a supported binary: {0}")]
    Parse(#[from] object::Error),
    #[error("malformed binary: {0}")]
    Malformed(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("cannot patch: {0}")]
    Patch(String),
    #[error(
        "cannot patch: new code is {overflow} byte(s) longer than the instructions it replaces"
    )]
    PatchOverflow { overflow: usize },
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
