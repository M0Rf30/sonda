//! Decoding and formatting. x86-64 goes through iced-x86, in objdump's Intel syntax (`QWORD PTR`,
//! `0x` hex, no space after commas); AArch64 lives in [`arm64`](crate::arm64). Branch targets
//! show sonda's names in place of addresses where it knows one.

use std::collections::BTreeMap;
use std::sync::Arc;

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter, MemorySizeOptions, OpKind,
    Register, SymbolResolver, SymbolResult,
};

use crate::arm64;
use crate::binary::{Arch, Binary};

/// How an instruction moves control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// Falls through to the next instruction.
    Next,
    /// Direct call (`target`) or indirect call (`None`).
    Call(Option<u64>),
    /// Unconditional jump; `None` when indirect.
    Jump(Option<u64>),
    /// Conditional jump to `target`, else falls through.
    Branch(u64),
    Return,
    /// `ud2`, `hlt`, interrupts, `brk`, `udf`: execution doesn't continue here.
    Stop,
}

impl Flow {
    /// Whether control can reach the next instruction.
    pub fn falls_through(self) -> bool {
        matches!(self, Flow::Next | Flow::Call(_) | Flow::Branch(_))
    }

    /// The direct target of a call or jump.
    pub fn target(self) -> Option<u64> {
        match self {
            Flow::Call(t) | Flow::Jump(t) => t,
            Flow::Branch(t) => Some(t),
            _ => None,
        }
    }
}

/// One decoded instruction, formatted.
#[derive(Clone, Debug)]
pub struct Insn {
    pub addr: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub flow: Flow,
    /// The address an rip-relative memory operand or `lea` points at; on AArch64 the address
    /// `adr`, a literal load or an `adrp`-based `add`/load/store resolves to.
    pub mem_ref: Option<u64>,
}

impl Insn {
    pub fn end(&self) -> u64 {
        self.addr + self.bytes.len() as u64
    }
}

/// An instruction as analysis sees it: where it is, how it moves control and what it references.
/// The raw instruction is kept for the architecture-specific passes (jump tables, formatting).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Decoded {
    pub ip: u64,
    pub len: u8,
    pub flow: Flow,
    pub mem_ref: Option<u64>,
    pub raw: Raw,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Raw {
    X86(Instruction),
    /// The instruction word.
    A64(u32),
}

impl Decoded {
    pub fn next_ip(&self) -> u64 {
        self.ip + u64::from(self.len)
    }

    pub fn x86(&self) -> Option<&Instruction> {
        match &self.raw {
            Raw::X86(i) => Some(i),
            Raw::A64(_) => None,
        }
    }
}

/// Decodes `bytes` mapped at `addr` until they run out (or, on x86-64, stop making sense).
pub(crate) fn decode<'a>(bin: &'a Binary, bytes: &'a [u8], addr: u64) -> Box<dyn Iterator<Item = Decoded> + 'a> {
    match bin.arch {
        Arch::X86_64 => Box::new(decode_x86(bytes, addr).map(|i| Decoded {
            ip: i.ip(),
            len: i.len() as u8,
            flow: flow_of(&i),
            mem_ref: mem_ref_of(&i),
            raw: Raw::X86(i),
        })),
        Arch::Aarch64 => Box::new(arm64::decode(bin, bytes, addr)),
    }
}

pub(crate) fn flow_of(i: &Instruction) -> Flow {
    let direct = || matches!(i.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32 | OpKind::NearBranch16);
    match i.flow_control() {
        FlowControl::Next | FlowControl::XbeginXabortXend => Flow::Next,
        FlowControl::Call => Flow::Call(direct().then(|| i.near_branch_target())),
        FlowControl::IndirectCall => Flow::Call(None),
        FlowControl::UnconditionalBranch => Flow::Jump(direct().then(|| i.near_branch_target())),
        FlowControl::IndirectBranch => Flow::Jump(None),
        FlowControl::ConditionalBranch => Flow::Branch(i.near_branch_target()),
        FlowControl::Return => Flow::Return,
        FlowControl::Interrupt | FlowControl::Exception => {
            if i.mnemonic() == iced_x86::Mnemonic::Int3 || i.mnemonic() == iced_x86::Mnemonic::Ud2 {
                Flow::Stop
            } else {
                Flow::Next
            }
        }
    }
}

pub(crate) fn mem_ref_of(i: &Instruction) -> Option<u64> {
    (i.is_ip_rel_memory_operand()).then(|| i.ip_rel_memory_address())
}

/// The value `i` writes into `reg` when it's an address sonda can know statically:
/// `lea reg,[rip+x]` or `mov reg,imm`.
pub(crate) fn address_into(i: &Instruction, reg: Register) -> Option<u64> {
    if i.op0_kind() != OpKind::Register || i.op0_register().full_register() != reg.full_register() {
        return None;
    }
    match i.mnemonic() {
        iced_x86::Mnemonic::Lea => mem_ref_of(i),
        iced_x86::Mnemonic::Mov => match i.op1_kind() {
            OpKind::Immediate32to64 | OpKind::Immediate64 | OpKind::Immediate32 => Some(i.immediate(1)),
            _ => None,
        },
        _ => None,
    }
}

/// Decodes x86-64 `bytes` mapped at `addr` until they run out.
pub(crate) fn decode_x86(bytes: &[u8], addr: u64) -> impl Iterator<Item = Instruction> + '_ {
    Decoder::with_ip(64, bytes, addr, DecoderOptions::NONE).into_iter().take_while(|i| !i.is_invalid())
}

/// Names for exact addresses.
struct Names(Arc<BTreeMap<u64, String>>);

impl SymbolResolver for Names {
    fn symbol(
        &mut self, _instruction: &Instruction, _operand: u32, _instruction_operand: Option<u32>, address: u64,
        _address_size: u32,
    ) -> Option<SymbolResult<'_>> {
        self.0.get(&address).map(|n| SymbolResult::with_str(address, n.as_str()))
    }
}

/// Formats decoded instructions of either architecture.
pub(crate) struct Printer {
    x86: X86Printer,
    a64: arm64::Printer,
}

impl Printer {
    pub fn new(names: Arc<BTreeMap<u64, String>>) -> Self {
        Self { x86: X86Printer::new(names.clone()), a64: arm64::Printer::new(names) }
    }

    pub fn insn(&mut self, d: &Decoded, bytes: &[u8]) -> Insn {
        match &d.raw {
            Raw::X86(i) => self.x86.insn(i, bytes),
            Raw::A64(word) => self.a64.insn(d, *word, bytes),
        }
    }
}

struct X86Printer {
    fmt: IntelFormatter,
}

impl X86Printer {
    fn new(names: Arc<BTreeMap<u64, String>>) -> Self {
        let mut fmt = IntelFormatter::with_options(Some(Box::new(Names(names))), None);
        let o = fmt.options_mut();
        o.set_hex_prefix("0x");
        o.set_hex_suffix("");
        o.set_uppercase_hex(false);
        o.set_uppercase_keywords(true);
        o.set_small_hex_numbers_in_decimal(false);
        o.set_add_leading_zero_to_hex_numbers(false);
        o.set_branch_leading_zeros(false);
        o.set_space_after_operand_separator(false);
        o.set_memory_size_options(MemorySizeOptions::Always);
        o.set_show_branch_size(false);
        o.set_rip_relative_addresses(false);
        Self { fmt }
    }

    fn insn(&mut self, i: &Instruction, bytes: &[u8]) -> Insn {
        let mut mnemonic = String::new();
        let mut operands = String::new();
        self.fmt.format_mnemonic(i, &mut mnemonic);
        self.fmt.format_all_operands(i, &mut operands);
        Insn {
            addr: i.ip(),
            bytes: bytes[..i.len()].to_vec(),
            mnemonic,
            operands,
            flow: flow_of(i),
            mem_ref: mem_ref_of(i),
        }
    }
}
