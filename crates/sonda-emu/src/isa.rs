//! Per-architecture facts the emulator and the libc model need: Unicorn's arch/mode, the register
//! file, the calling convention and the import stub's return instruction.

use sonda_core::Arch;
use unicorn_engine::{RegisterARM64 as A64, RegisterX86 as X86};

/// One supported architecture.
pub(crate) struct Isa {
    pub arch: Arch,
    pub uc_arch: unicorn_engine::Arch,
    pub uc_mode: unicorn_engine::Mode,
    /// General-purpose registers including the stack pointer: what a step records and `set_reg` takes.
    pub gprs: &'static [(&'static str, i32)],
    /// Registers shown after `gprs`: program counter, then flags.
    pub extra: &'static [(&'static str, i32)],
    /// Integer argument registers, in order; further arguments are on the stack.
    pub args: &'static [i32],
    pub ret: i32,
    pub sp: i32,
    pub pc: i32,
    /// Register that holds the return address at entry; `None`: pushed on the stack (x86).
    pub link: Option<i32>,
    /// Instruction an import stub executes after the model ran: returns to the guest.
    pub ret_insn: &'static [u8],
    /// ELF `COPY` relocation type.
    pub copy_reloc: object::elf::RelocationType,
}

macro_rules! regs {
    ($r:ident: $(($n:literal, $v:ident)),* $(,)?) => { &[$(($n, $r::$v as i32)),*] };
}

/// Registers snapshotted per step: at most this many `gprs`.
pub(crate) const MAX_GPRS: usize = 32;

static X86_64: Isa = Isa {
    arch: Arch::X86_64,
    uc_arch: unicorn_engine::Arch::X86,
    uc_mode: unicorn_engine::Mode::MODE_64,
    gprs: regs![X86: ("rax", RAX), ("rbx", RBX), ("rcx", RCX), ("rdx", RDX), ("rsi", RSI), ("rdi", RDI), ("rbp", RBP),
        ("rsp", RSP), ("r8", R8), ("r9", R9), ("r10", R10), ("r11", R11), ("r12", R12), ("r13", R13), ("r14", R14),
        ("r15", R15)],
    extra: regs![X86: ("rip", RIP), ("eflags", EFLAGS)],
    args: &[
        X86::RDI as i32,
        X86::RSI as i32,
        X86::RDX as i32,
        X86::RCX as i32,
        X86::R8 as i32,
        X86::R9 as i32,
    ],
    ret: X86::RAX as i32,
    sp: X86::RSP as i32,
    pc: X86::RIP as i32,
    link: None,
    ret_insn: &[0xc3],
    copy_reloc: object::elf::R_X86_64_COPY,
};

static AARCH64: Isa = Isa {
    arch: Arch::Aarch64,
    uc_arch: unicorn_engine::Arch::ARM64,
    uc_mode: unicorn_engine::Mode::LITTLE_ENDIAN,
    gprs: regs![A64:
        ("x0", X0), ("x1", X1), ("x2", X2), ("x3", X3), ("x4", X4), ("x5", X5),
        ("x6", X6), ("x7", X7), ("x8", X8), ("x9", X9), ("x10", X10), ("x11", X11),
        ("x12", X12), ("x13", X13), ("x14", X14), ("x15", X15), ("x16", X16), ("x17", X17),
        ("x18", X18), ("x19", X19), ("x20", X20), ("x21", X21), ("x22", X22), ("x23", X23),
        ("x24", X24), ("x25", X25), ("x26", X26), ("x27", X27), ("x28", X28), ("x29", X29),
        ("x30", X30), ("sp", SP),
    ],
    extra: regs![A64: ("pc", PC), ("nzcv", NZCV)],
    args: &[
        A64::X0 as i32,
        A64::X1 as i32,
        A64::X2 as i32,
        A64::X3 as i32,
        A64::X4 as i32,
        A64::X5 as i32,
        A64::X6 as i32,
        A64::X7 as i32,
    ],
    ret: A64::X0 as i32,
    sp: A64::SP as i32,
    pc: A64::PC as i32,
    link: Some(A64::X30 as i32),
    ret_insn: &0xd65f_03c0u32.to_le_bytes(),
    copy_reloc: object::elf::R_AARCH64_COPY,
};

impl Isa {
    pub(crate) fn of(arch: Arch) -> &'static Isa {
        match arch {
            Arch::X86_64 => &X86_64,
            Arch::Aarch64 => &AARCH64,
        }
    }

    /// Where stack-passed argument 0 sits relative to `sp` at a call's entry.
    pub(crate) fn stack_args_at(&self) -> u64 {
        if self.link.is_some() { 0 } else { 8 }
    }

    /// Register (`gprs` then `extra`) by its name.
    pub(crate) fn reg(&self, name: &str) -> Option<i32> {
        self.gprs
            .iter()
            .chain(self.extra)
            .find(|(n, _)| *n == name)
            .map(|&(_, r)| r)
    }
}
