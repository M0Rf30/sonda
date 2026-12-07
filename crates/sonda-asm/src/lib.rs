//! sonda's assembler: x86-64 (Intel syntax) and AArch64 through Keystone, with sonda's own names (`sub_1280`,
//! `loc_13bf`, imports) accepted wherever an address is.

use hexpatch_keystone::{Arch, Keystone, Mode, OptionType, OptionValue};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot start the assembler: {0}")]
    Init(String),
    #[error("{0}")]
    Asm(String),
    #[error("nothing to assemble")]
    Empty,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Keystone's LLVM backend has process-wide state that isn't thread-safe (engines opened,
/// used or closed on two threads at once can fail or deadlock), so every engine call holds this.
static KEYSTONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn keystone() -> std::sync::MutexGuard<'static, ()> {
    KEYSTONE.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A Keystone engine configured for one architecture.
pub struct Assembler {
    /// Dropped (closed) under the lock, in `Drop`.
    ks: std::mem::ManuallyDrop<Keystone>,
}

impl Drop for Assembler {
    fn drop(&mut self) {
        let _guard = keystone();
        // SAFETY: `ks` is never used again after this.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.ks) };
    }
}

impl Assembler {
    /// x86-64, Intel syntax.
    pub fn x86_64() -> Result<Self> {
        let _guard = keystone();
        let ks = Keystone::new(Arch::X86, Mode::MODE_64).map_err(|e| Error::Init(hexpatch_keystone::error_msg(e)))?;
        ks.option(OptionType::SYNTAX, OptionValue::SYNTAX_INTEL)
            .map_err(|e| Error::Init(hexpatch_keystone::error_msg(e)))?;
        Ok(Self { ks: std::mem::ManuallyDrop::new(ks) })
    }

    /// AArch64 (A64), little-endian.
    pub fn aarch64() -> Result<Self> {
        let _guard = keystone();
        let ks = Keystone::new(Arch::ARM64, Mode::LITTLE_ENDIAN).map_err(|e| Error::Init(hexpatch_keystone::error_msg(e)))?;
        Ok(Self { ks: std::mem::ManuallyDrop::new(ks) })
    }

    /// The assembler for a binary's architecture.
    pub fn for_arch(arch: sonda_core::Arch) -> Result<Self> {
        match arch {
            sonda_core::Arch::X86_64 => Self::x86_64(),
            sonda_core::Arch::Aarch64 => Self::aarch64(),
        }
    }

    /// Assembles `text` (statements separated by `;` or newlines) as if placed at `addr`, so
    /// relative branches and calls encode against it.
    pub fn assemble(&self, text: &str, addr: u64) -> Result<Vec<u8>> {
        if text.trim().is_empty() {
            return Err(Error::Empty);
        }
        let _guard = keystone();
        let out = self
            .ks
            .asm(text.to_owned(), addr)
            .map_err(|e| Error::Asm(format!("{} in `{}`", hexpatch_keystone::error_msg(e), text.trim())))?;
        if out.bytes.is_empty() {
            return Err(Error::Empty);
        }
        Ok(out.bytes)
    }

    /// Like [`assemble`](Self::assemble), after replacing every identifier `resolve` knows with its
    /// address in hex (`call sub_1280` becomes `call 0x1280`). Unknown identifiers (registers,
    /// mnemonics, `ptr`, ...) are left alone.
    pub fn assemble_with(&self, text: &str, addr: u64, resolve: &dyn Fn(&str) -> Option<u64>) -> Result<Vec<u8>> {
        self.assemble(&substitute(text, resolve), addr)
    }
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || matches!(c, '_' | '.' | '$' | '@')
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$' | '@')
}

/// Replaces identifier tokens `resolve` knows with `0x<addr>`. Numbers (`0x13a7`, `12h`) are
/// skipped whole so their letters are never taken for names.
fn substitute(text: &str, resolve: &dyn Fn(&str) -> Option<u64>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.char_indices().peekable();
    while let Some((start, c)) = chars.next() {
        let word = |chars: &mut std::iter::Peekable<std::str::CharIndices>| {
            let mut end = start + c.len_utf8();
            while let Some(&(i, n)) = chars.peek() {
                if !is_ident_char(n) {
                    break;
                }
                end = i + n.len_utf8();
                chars.next();
            }
            &text[start..end]
        };
        if c.is_ascii_digit() {
            out.push_str(word(&mut chars));
        } else if is_ident_start(c) {
            let w = word(&mut chars);
            match resolve(w) {
                Some(a) => out.push_str(&format!("{a:#x}")),
                None => out.push_str(w),
            }
        } else {
            out.push(c);
        }
    }
    out
}
