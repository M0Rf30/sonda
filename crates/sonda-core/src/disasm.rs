//! Decoding and formatting. x86-64 goes through iced-x86, in objdump's Intel syntax (`QWORD PTR`,
//! `0x` hex, no space after commas); AArch64 lives in [`arm64`](crate::arm64). Branch targets
//! show sonda's names in place of addresses where it knows one.

use std::collections::BTreeMap;
use std::sync::Arc;

use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter,
    MemorySizeOptions, Mnemonic, OpKind, Register, SymbolResolver, SymbolResult,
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
    /// `ud2`, `int3`, `int1`, `hlt` and AArch64 `brk`, `udf`, `hlt`: execution doesn't continue here.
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
pub(crate) fn decode<'a>(
    bin: &'a Binary,
    bytes: &'a [u8],
    addr: u64,
) -> Box<dyn Iterator<Item = Decoded> + 'a> {
    match bin.arch {
        Arch::X86_64 => Box::new(decode_x86(bytes, addr).map(decoded_x86)),
        Arch::Aarch64 => Box::new(arm64::decode(bin, bytes, addr)),
    }
}

/// Like [`decode`], for listings: on x86-64 every byte that does not start an instruction
/// becomes a one-byte `db`, so data inside code does not cut the listing short.
pub(crate) fn decode_listing<'a>(
    bin: &'a Binary,
    bytes: &'a [u8],
    addr: u64,
) -> Box<dyn Iterator<Item = Decoded> + 'a> {
    match bin.arch {
        Arch::X86_64 => Box::new(decode_x86_lossy(bytes, addr).map(decoded_x86)),
        Arch::Aarch64 => Box::new(arm64::decode(bin, bytes, addr)),
    }
}

fn decoded_x86(i: Instruction) -> Decoded {
    Decoded {
        ip: i.ip(),
        len: i.len() as u8,
        flow: flow_of(&i),
        mem_ref: mem_ref_of(&i),
        raw: Raw::X86(i),
    }
}

pub(crate) fn flow_of(i: &Instruction) -> Flow {
    let direct = || {
        matches!(
            i.op0_kind(),
            OpKind::NearBranch64 | OpKind::NearBranch32 | OpKind::NearBranch16
        )
    };
    match i.flow_control() {
        FlowControl::Next if i.mnemonic() == Mnemonic::Hlt => Flow::Stop,
        FlowControl::Next | FlowControl::XbeginXabortXend => Flow::Next,
        FlowControl::Call => Flow::Call(direct().then(|| i.near_branch_target())),
        FlowControl::IndirectCall => Flow::Call(None),
        FlowControl::UnconditionalBranch => Flow::Jump(direct().then(|| i.near_branch_target())),
        FlowControl::IndirectBranch => Flow::Jump(None),
        FlowControl::ConditionalBranch => Flow::Branch(i.near_branch_target()),
        FlowControl::Return => Flow::Return,
        FlowControl::Interrupt | FlowControl::Exception => {
            if matches!(
                i.mnemonic(),
                Mnemonic::Int3 | Mnemonic::Int1 | Mnemonic::Ud2 | Mnemonic::Ud0 | Mnemonic::Ud1
            ) {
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
            OpKind::Immediate32to64 | OpKind::Immediate64 | OpKind::Immediate32 => {
                Some(i.immediate(1))
            }
            _ => None,
        },
        _ => None,
    }
}

/// Decodes x86-64 `bytes` mapped at `addr` until they run out.
pub(crate) fn decode_x86(bytes: &[u8], addr: u64) -> impl Iterator<Item = Instruction> + '_ {
    Decoder::with_ip(64, bytes, addr, DecoderOptions::NONE)
        .into_iter()
        .take_while(|i| !i.is_invalid())
}

/// Decodes like [`decode_x86`], but a byte that does not start an instruction is returned as a
/// one-byte `db` and decoding goes on after it.
fn decode_x86_lossy(bytes: &[u8], addr: u64) -> impl Iterator<Item = Instruction> + '_ {
    let mut decoder = Decoder::with_ip(64, bytes, addr, DecoderOptions::NONE);
    std::iter::from_fn(move || {
        if !decoder.can_decode() {
            return None;
        }
        let (start, ip) = (decoder.position(), decoder.ip());
        let i = decoder.decode();
        if !i.is_invalid() {
            return Some(i);
        }
        decoder
            .set_position(start + 1)
            .expect("one byte was available");
        decoder.set_ip(ip + 1);
        let mut db = Instruction::default();
        db.set_code(Code::DeclareByte);
        db.set_declare_data_len(1);
        db.set_declare_byte_value(0, bytes[start]);
        db.set_len(1);
        db.set_ip(ip);
        Some(db)
    })
}

/// Names for exact addresses, in the operands that hold one: branch targets and memory
/// operands. An immediate that happens to equal an address stays a number.
struct Names(Arc<BTreeMap<u64, String>>);

impl SymbolResolver for Names {
    fn symbol(
        &mut self,
        instruction: &Instruction,
        _operand: u32,
        instruction_operand: Option<u32>,
        address: u64,
        _address_size: u32,
    ) -> Option<SymbolResult<'_>> {
        let named = match instruction.op_kind(instruction_operand?) {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => true,
            OpKind::Memory => {
                instruction.is_ip_rel_memory_operand()
                    || (instruction.memory_base() == Register::None
                        && !matches!(instruction.memory_segment(), Register::FS | Register::GS))
            }
            _ => false,
        };
        if !named {
            return None;
        }
        self.0
            .get(&address)
            .map(|n| SymbolResult::with_str(address, n.as_str()))
    }
}

/// Formats decoded instructions of either architecture.
pub(crate) struct Printer {
    x86: X86Printer,
    a64: arm64::Printer,
}

impl Printer {
    pub fn new(names: Arc<BTreeMap<u64, String>>) -> Self {
        Self {
            x86: X86Printer::new(names.clone()),
            a64: arm64::Printer::new(names),
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn text_of(bytes: &[u8], names: &[(u64, &str)]) -> String {
        let names = Arc::new(names.iter().map(|&(a, n)| (a, n.to_owned())).collect());
        let i = decode_x86(bytes, 0x1000).next().expect("one instruction");
        let insn = X86Printer::new(names).insn(&i, bytes);
        format!("{} {}", insn.mnemonic, insn.operands)
    }

    #[test]
    fn names_stand_for_addresses_not_for_constants() {
        let names = [(0x2004, "NAME")];
        // call 0x2004
        assert_eq!(
            text_of(&[0xe8, 0xff, 0x0f, 0x00, 0x00], &names),
            "call NAME"
        );
        // mov eax,[rip+0xffe] reads 0x2004
        assert!(text_of(&[0x8b, 0x05, 0xfe, 0x0f, 0x00, 0x00], &names).contains("NAME"));
        // mov eax,0x2004 and mov rax,0x2004 are numbers
        assert_eq!(
            text_of(&[0xb8, 0x04, 0x20, 0x00, 0x00], &names),
            "mov eax,0x2004"
        );
        assert_eq!(
            text_of(&[0x48, 0xc7, 0xc0, 0x04, 0x20, 0x00, 0x00], &names),
            "mov rax,0x2004"
        );
        // add rax,[rbx+0x2004] is a structure offset
        assert!(!text_of(&[0x48, 0x03, 0x83, 0x04, 0x20, 0x00, 0x00], &names).contains("NAME"));
    }
}
