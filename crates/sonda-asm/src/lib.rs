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
    KEYSTONE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A Keystone engine configured for one architecture.
pub struct Assembler {
    /// Dropped (closed) under the lock, in `Drop`.
    ks: std::mem::ManuallyDrop<Keystone>,
    arch: sonda_core::Arch,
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
        let ks = Keystone::new(Arch::X86, Mode::MODE_64)
            .map_err(|e| Error::Init(hexpatch_keystone::error_msg(e)))?;
        ks.option(OptionType::SYNTAX, OptionValue::SYNTAX_INTEL)
            .map_err(|e| Error::Init(hexpatch_keystone::error_msg(e)))?;
        Ok(Self {
            ks: std::mem::ManuallyDrop::new(ks),
            arch: sonda_core::Arch::X86_64,
        })
    }

    /// AArch64 (A64), little-endian.
    pub fn aarch64() -> Result<Self> {
        let _guard = keystone();
        let ks = Keystone::new(Arch::ARM64, Mode::LITTLE_ENDIAN)
            .map_err(|e| Error::Init(hexpatch_keystone::error_msg(e)))?;
        Ok(Self {
            ks: std::mem::ManuallyDrop::new(ks),
            arch: sonda_core::Arch::Aarch64,
        })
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
        let out = self.ks.asm(text.to_owned(), addr).map_err(|e| {
            Error::Asm(format!(
                "{} in `{}`",
                hexpatch_keystone::error_msg(e),
                text.trim()
            ))
        })?;
        if out.bytes.is_empty() {
            return Err(Error::Empty);
        }
        Ok(out.bytes)
    }

    /// Like [`assemble`](Self::assemble), after replacing every operand identifier `resolve` knows
    /// with its address in hex (`call sub_1280` becomes `call 0x1280`). Mnemonics, prefixes,
    /// labels, registers and operand keywords (`ptr`, `lsl`, ...) are left alone, whatever
    /// `resolve` says, so a binary that defines `div` or `test` doesn't break `div ecx`.
    pub fn assemble_with(
        &self,
        text: &str,
        addr: u64,
        resolve: &dyn Fn(&str) -> Option<u64>,
    ) -> Result<Vec<u8>> {
        self.assemble(&substitute(self.arch, text, resolve), addr)
    }
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || matches!(c, '_' | '.' | '$' | '@')
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$' | '@')
}

/// Instruction prefixes: the statement's mnemonic follows them.
const PREFIXES: &[&str] = &[
    "lock", "rep", "repe", "repz", "repne", "repnz", "bnd", "notrack", "data16", "addr32",
    "xacquire", "xrelease",
];

/// Words of the operand syntax of x86-64 that are not symbols: size keywords and register names
/// without a number.
const X86_WORDS: &[&str] = &[
    "byte", "word", "dword", "qword", "tword", "oword", "xmmword", "ymmword", "zmmword", "ptr",
    "offset", "short", "near", "far", "rel", "cs", "ds", "es", "fs", "gs", "ss", "rax", "rbx",
    "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "eax", "ebx", "ecx", "edx", "esi", "edi",
    "ebp", "esp", "eip", "ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "ip", "al", "bl", "cl",
    "dl", "ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl", "eiz", "riz",
];

/// The same for AArch64: registers without a number, condition codes, shift and extend operators.
const A64_WORDS: &[&str] = &[
    "sp", "wsp", "xzr", "wzr", "fp", "lr", "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs",
    "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv", "lsl", "lsr", "asr", "ror", "msl",
    "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx", "mul", "vl", "nzcv", "daif",
    "fpcr", "fpsr", "byte", "half", "word", "ptr",
];

/// Whether `word` is a register or operand keyword of `arch` rather than a symbol.
fn is_reserved(arch: sonda_core::Arch, word: &str) -> bool {
    let word = word.to_ascii_lowercase();
    // `x0`, `xmm15`, `r9d`, `st0`: a register family followed by its number.
    let numbered = |families: &[&str], word: &str| {
        let digits = word.trim_start_matches(|c: char| !c.is_ascii_digit());
        let family = &word[..word.len() - digits.len()];
        let digits = digits.trim_end_matches(['b', 'w', 'd']);
        !digits.is_empty()
            && digits.len() <= 2
            && digits.bytes().all(|b| b.is_ascii_digit())
            && families.contains(&family)
    };
    match arch {
        sonda_core::Arch::X86_64 => {
            X86_WORDS.contains(&word.as_str())
                || numbered(
                    &[
                        "r", "xmm", "ymm", "zmm", "mm", "st", "k", "cr", "dr", "bnd", "tmm",
                    ],
                    &word,
                )
        }
        sonda_core::Arch::Aarch64 => {
            A64_WORDS.contains(&word.as_str())
                || numbered(&["x", "w", "v", "q", "d", "s", "h", "b", "z", "p"], &word)
        }
    }
}

/// Replaces operand identifier tokens `resolve` knows with `0x<addr>`. Numbers (`0x13a7`, `12h`)
/// are skipped whole so their letters are never taken for names; so is the first word of every
/// statement (mnemonic or label, after any prefixes) and what `is_reserved` says is not a symbol.
fn substitute(arch: sonda_core::Arch, text: &str, resolve: &dyn Fn(&str) -> Option<u64>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.char_indices().peekable();
    // Whether the next identifier is where a mnemonic (or a label, or a prefix) goes.
    let mut statement_start = true;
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
            statement_start = false;
        } else if is_ident_start(c) {
            let w = word(&mut chars);
            if statement_start {
                let label = text[start + w.len()..]
                    .trim_start_matches([' ', '\t'])
                    .starts_with(':');
                statement_start = label || PREFIXES.contains(&w.to_ascii_lowercase().as_str());
                out.push_str(w);
            } else {
                match resolve(w).filter(|_| !is_reserved(arch, w)) {
                    Some(a) => out.push_str(&format!("{a:#x}")),
                    None => out.push_str(w),
                }
            }
        } else {
            statement_start =
                matches!(c, ';' | '\n') || (statement_start && (c.is_whitespace() || c == ':'));
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use sonda_core::Arch;

    use super::substitute;

    fn names(w: &str) -> Option<u64> {
        let all = [
            ("sub_1280", 0x1280),
            ("div", 0x1050),
            ("test", 0x1060),
            ("rax", 0x1070),
            ("loop", 0x1080),
            ("x1", 0x1090),
        ];
        all.iter().find(|(n, _)| *n == w).map(|&(_, a)| a)
    }

    #[test]
    fn only_operand_symbols_are_replaced() {
        let x86 = |t| substitute(Arch::X86_64, t, &names);
        assert_eq!(x86("call sub_1280"), "call 0x1280");
        assert_eq!(x86("div ecx"), "div ecx");
        assert_eq!(
            x86("test eax, eax; loop sub_1280"),
            "test eax, eax; loop 0x1280"
        );
        assert_eq!(
            x86("mov rax, sub_1280\ndiv rcx"),
            "mov rax, 0x1280\ndiv rcx"
        );
        assert_eq!(
            x86("rep movsb; lock test [rax], 1"),
            "rep movsb; lock test [rax], 1"
        );
        assert_eq!(x86("mov rcx, loop"), "mov rcx, 0x1080");
        assert_eq!(x86("again: loop again"), "again: loop again");
        assert_eq!(x86("jmp [rip + sub_1280]"), "jmp [rip + 0x1280]");
        assert_eq!(x86("0x13a7 12h"), "0x13a7 12h");
    }

    #[test]
    fn registers_are_never_symbols() {
        // `x1` is a register on AArch64 and a plain name on x86-64.
        assert_eq!(
            substitute(Arch::Aarch64, "mov x0, x1", &names),
            "mov x0, x1"
        );
        assert_eq!(
            substitute(Arch::X86_64, "mov rax, x1", &names),
            "mov rax, 0x1090"
        );
        assert_eq!(
            substitute(Arch::X86_64, "mov rbx, rax", &names),
            "mov rbx, rax"
        );
    }
}
