//! AArch64 decoding with decoderant-a64: flow, objdump-style text with sonda's names for
//! branch targets, and the address constants code builds with `adrp`.
//!
//! Instructions are fixed 4-byte words. AArch64 has no pc-relative data operand besides `adr`,
//! `adrp` and literal loads, so [`Regs`] follows the registers that hold addresses (`adrp` plus
//! `add`, `ldr`, `str`, `movz`/`movk`) linearly through the code to give `add x0, x0, #0xb90` or
//! `ldr x0, [x0, #0xfd8]` the address they end up using.

use std::collections::BTreeMap;
use std::slice::Iter;
use std::sync::Arc;

use decoderant_a64::{
    DecoderOptions, FlowControl, Formatter, FormatterOutput, FormatterTextKind, Instruction,
    InstructionInfoFactory, MemoryMode, Mnemonic, OpKind, Register, RegisterClass, decode_word,
};

use crate::binary::Binary;
use crate::disasm::{Decoded, Flow, Insn, Raw};

/// `bti` with any target kind.
fn is_bti(word: u32) -> bool {
    word & 0xffff_ff3f == 0xd503_241f
}

fn is_adrp(word: u32) -> bool {
    word & 0x9f00_0000 == 0x9000_0000
}

pub(crate) fn flow_of(i: &Instruction) -> Flow {
    match i.flow_control() {
        FlowControl::Next => Flow::Next,
        FlowControl::UnconditionalBranch => Flow::Jump(i.label_target()),
        FlowControl::ConditionalBranch => i.label_target().map_or(Flow::Next, Flow::Branch),
        FlowControl::Call => Flow::Call(i.label_target()),
        FlowControl::IndirectCall => Flow::Call(None),
        FlowControl::IndirectBranch => Flow::Jump(None),
        FlowControl::Return => Flow::Return,
        FlowControl::Exception => match i.mnemonic() {
            Mnemonic::Brk | Mnemonic::Udf | Mnemonic::Hlt => Flow::Stop,
            _ => Flow::Next,
        },
    }
}

/// The number of the general register `r` when it is an `Xn` that can hold a tracked address.
fn gp(r: Register) -> Option<usize> {
    (r.class() == RegisterClass::Gp64 && !r.is_sp() && !r.is_zero()).then(|| r.number() as usize)
}

/// The statically known values of `x0`..`x30`.
#[derive(Default)]
pub(crate) struct Regs {
    x: [Option<u64>; 31],
    info: InstructionInfoFactory,
}

impl Regs {
    pub fn get(&self, n: usize) -> Option<u64> {
        self.x[n]
    }

    /// Applies `i`, returning the address it references, if known. `relative` holds the
    /// pointers the loader stores (`RELATIVE` relocations): loading one gives its value.
    pub fn step(
        &mut self,
        i: &Instruction,
        flow: Flow,
        relative: &BTreeMap<u64, u64>,
    ) -> Option<u64> {
        let rd = gp(i.op_register(0));
        let known = |regs: &Self, r| gp(r).and_then(|n| regs.x[n]);
        let mut mem_ref = None;
        let mut set = None;
        let imm = |ix: usize| i.immediate(ix) << i.shift(ix).map_or(0, |(_, amount)| amount);
        match i.mnemonic() {
            Mnemonic::Adrp => set = i.label_target(),
            Mnemonic::Add if i.op_kind(2) == OpKind::Immediate => {
                mem_ref = known(self, i.op_register(1)).map(|base| base.wrapping_add(imm(2)));
                set = mem_ref;
            }
            Mnemonic::Movz => set = Some(imm(1)),
            Mnemonic::Movn => set = Some(!imm(1)),
            Mnemonic::Movk => {
                let shift = i.shift(1).map_or(0, |(_, amount)| amount);
                set = known(self, i.op_register(0))
                    .map(|old| old & !(0xffff << shift) | i.immediate(1) << shift);
            }
            _ => {
                // `adr` and literal loads; branches have a label too, but it is control flow.
                if let Some(target) = i.label_target().filter(|_| flow == Flow::Next) {
                    mem_ref = Some(target);
                } else if i.memory_mode() == Some(MemoryMode::Offset)
                    && i.memory_index() == Register::None
                {
                    mem_ref = known(self, i.memory_base())
                        .map(|base| base.wrapping_add_signed(i.memory_displacement()));
                    if i.mnemonic() == Mnemonic::Ldr && gp(i.op_register(0)).is_some() {
                        set = mem_ref.and_then(|slot| relative.get(&slot).copied());
                    }
                }
            }
        }

        for u in self.info.info(i).used_registers() {
            if let Some(n) = gp(u.register.full_register()).filter(|_| u.access.writes()) {
                self.x[n] = None;
            }
        }
        if let Some(n) = rd {
            self.x[n] = set;
        }
        match flow {
            Flow::Call(_) => self.x[..19].fill(None),
            Flow::Jump(_) | Flow::Return | Flow::Stop => self.x.fill(None),
            Flow::Next | Flow::Branch(_) => {}
        }
        mem_ref
    }
}

pub(crate) struct Decode<'a> {
    words: Iter<'a, [u8; 4]>,
    ip: u64,
    relative: &'a BTreeMap<u64, u64>,
    regs: Regs,
}

pub(crate) fn decode<'a>(bin: &'a Binary, bytes: &'a [u8], addr: u64) -> Decode<'a> {
    Decode {
        words: bytes.as_chunks::<4>().0.iter(),
        ip: addr,
        relative: &bin.relative,
        regs: Regs::default(),
    }
}

impl Iterator for Decode<'_> {
    type Item = Decoded;

    fn next(&mut self) -> Option<Decoded> {
        let word = u32::from_le_bytes(*self.words.next()?);
        let insn = decode_word(word, self.ip, &DecoderOptions::default());
        let flow = flow_of(&insn);
        let mem_ref = self.regs.step(&insn, flow, self.relative);
        let d = Decoded {
            ip: self.ip,
            len: 4,
            flow,
            mem_ref,
            raw: Raw::A64(word),
        };
        self.ip += 4;
        Some(d)
    }
}

/// `(entry, imported name)` of each stub in the PLT section `bytes` (at `addr`):
/// `adrp x16, got; ldr x17, [x16, #off]; add x16, x16, #off; br x17`, optionally after a `bti`.
pub(crate) fn plt_entries(bin: &Binary, bytes: &[u8], addr: u64) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let (mut entry, mut slot, mut after_bti) = (0, None, false);
    for d in decode(bin, bytes, addr) {
        let Raw::A64(word) = d.raw else { continue };
        if is_adrp(word) {
            (entry, slot) = (if after_bti { d.ip - 4 } else { d.ip }, None);
        } else if d.mem_ref.is_some() {
            slot = d.mem_ref;
        }
        if d.flow == Flow::Jump(None) {
            if let Some(name) = slot.and_then(|s| bin.jump_slots.get(&s)) {
                out.push((entry, name.clone()));
            }
            slot = None;
        }
        after_bti = is_bti(word);
    }
    out
}

/// `main` is the first argument (`x0`) of the entry point's call to `__libc_start_main`.
pub(crate) fn find_main(bin: &Binary, is_start_main: impl Fn(u64) -> bool) -> Option<u64> {
    let bytes = bin.bytes_at(bin.entry)?;
    let opts = DecoderOptions::default();
    let mut regs = Regs::default();
    for (n, chunk) in bytes[..bytes.len().min(256)]
        .as_chunks::<4>()
        .0
        .iter()
        .enumerate()
    {
        let insn = decode_word(u32::from_le_bytes(*chunk), bin.entry + 4 * n as u64, &opts);
        let flow = flow_of(&insn);
        if let Flow::Call(target) = flow {
            return target.filter(|&t| is_start_main(t)).and(regs.get(0));
        }
        regs.step(&insn, flow, &bin.relative);
    }
    None
}

/// Text of one instruction: the mnemonic and the rest, with names for branch targets.
struct Out<'a> {
    mnemonic: String,
    operands: String,
    names: &'a BTreeMap<u64, String>,
    /// `adrp` targets are pages, not symbols.
    named_labels: bool,
}

impl FormatterOutput for Out<'_> {
    fn write(&mut self, text: &str, kind: FormatterTextKind) {
        match kind {
            FormatterTextKind::Mnemonic => self.mnemonic.push_str(text),
            FormatterTextKind::Label if self.named_labels => {
                let name = u64::from_str_radix(text.trim_start_matches("0x"), 16)
                    .ok()
                    .and_then(|a| self.names.get(&a));
                self.operands.push_str(name.map_or(text, String::as_str));
            }
            _ => self.operands.push_str(text),
        }
    }
}

pub(crate) struct Printer {
    fmt: Formatter,
    names: Arc<BTreeMap<u64, String>>,
}

impl Printer {
    pub fn new(names: Arc<BTreeMap<u64, String>>) -> Self {
        Self {
            fmt: Formatter::new(),
            names,
        }
    }

    pub fn insn(&self, d: &Decoded, word: u32, bytes: &[u8]) -> Insn {
        let i = decode_word(word, d.ip, &DecoderOptions::default());
        let mut out = Out {
            mnemonic: String::new(),
            operands: String::new(),
            names: &self.names,
            named_labels: i.mnemonic() != Mnemonic::Adrp,
        };
        self.fmt.format(&i, &mut out);
        Insn {
            addr: d.ip,
            bytes: bytes[..4].to_vec(),
            mnemonic: out.mnemonic,
            operands: out.operands.trim_start().to_owned(),
            flow: d.flow,
            mem_ref: d.mem_ref,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insn(word: u32, pc: u64) -> Instruction {
        decode_word(word, pc, &DecoderOptions::default())
    }

    fn flow(word: u32) -> Flow {
        flow_of(&insn(word, 0x1000))
    }

    #[test]
    fn flow_of_branches_and_exceptions() {
        assert_eq!(flow(0x1400_0003), Flow::Jump(Some(0x100c)));
        assert_eq!(flow(0x5400_0041), Flow::Branch(0x1008)); // b.ne
        assert_eq!(flow(0xb500_0040), Flow::Branch(0x1008)); // cbnz x0
        assert_eq!(flow(0x3600_0040), Flow::Branch(0x1008)); // tbz w0, #0
        assert_eq!(flow(0x3700_0040), Flow::Branch(0x1008)); // tbnz w0, #0
        assert_eq!(flow(0x9400_0000), Flow::Call(Some(0x1000)));
        assert_eq!(flow(0xd63f_0220), Flow::Call(None)); // blr x17
        assert_eq!(flow(0xd61f_0220), Flow::Jump(None)); // br x17
        assert_eq!(flow(0xd65f_03c0), Flow::Return);
        assert_eq!(flow(0xd420_0000), Flow::Stop); // brk #0
        assert_eq!(flow(0x0000_0000), Flow::Stop); // udf #0
        assert_eq!(flow(0xd400_0001), Flow::Next); // svc #0 returns
        assert_eq!(flow(0xd503_201f), Flow::Next);
    }

    #[test]
    fn regs_resolve_adrp_pairs_and_loaded_pointers() {
        let relative = BTreeMap::from([(0x1ffc8, 0x800)]);
        let mut regs = Regs::default();
        let mut step = |word, pc| {
            let i = insn(word, pc);
            regs.step(&i, flow_of(&i), &relative)
        };
        // adrp x0, 0x1f000; ldr x0, [x0, #0xfc8]: the GOT slot, holding a relocated pointer
        assert_eq!(step(0xf000_00e0, 0x854), None);
        assert_eq!(step(0xf947_e400, 0x858), Some(0x1ffc8));
        // ldr x0, [x0]: reads through the pointer just loaded
        assert_eq!(step(0xf940_0000, 0x85c), Some(0x800));
        // adrp x1, 0; add x1, x1, #0xb68
        assert_eq!(step(0x9000_0001, 0x860), None);
        assert_eq!(step(0x912d_a021, 0x868), Some(0xb68));
        // a register overwritten by anything else is no longer an address
        assert_eq!(step(0xaa05_03e1, 0x86c), None); // mov x1, x5
        assert_eq!(step(0x9100_2021, 0x870), None); // add x1, x1, #8
        // movz x3, #0x1234, lsl #16; movk x3, #0x5678; add x3, x3, #1
        assert_eq!(step(0xd2a2_4683, 0x874), None);
        assert_eq!(step(0xf28a_cf03, 0x878), None);
        assert_eq!(step(0x9100_0463, 0x87c), Some(0x1234_5679));
        // calls clobber the argument registers
        assert_eq!(step(0x9400_0000, 0x880), None);
        assert_eq!(step(0x9100_0463, 0x884), None);
    }
}
