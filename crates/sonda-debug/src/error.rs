use nix::errno::Errno;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("system call failed: {0}")]
    Sys(#[from] Errno),
    #[error("the debuggee is not running")]
    NotRunning,
    #[error("cannot access memory at {0:#x}")]
    Mem(u64),
    #[error("unknown register `{0}`")]
    BadRegister(String),
    #[error("cannot decode instruction at {0:#x}")]
    Decode(u64),
    #[error("malformed executable: {0}")]
    Elf(String),
    #[error("unexpected wait status: {0}")]
    Unexpected(String),
    #[error("the debugger thread is gone")]
    Disconnected,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
