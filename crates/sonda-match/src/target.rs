use std::collections::{BTreeMap, HashMap};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind};
use object::write::{Object, Relocation, Symbol, SymbolId, SymbolSection};
use object::{
    Architecture, BinaryFormat, Endianness, Object as _, ObjectSymbol as _, RelocationFlags,
    RelocationTarget, SectionKind, SymbolFlags, SymbolKind, SymbolScope, elf,
};
use sonda_core::{Analysis, Arch, Binary};

use crate::{Error, Result};

/// How a relocation reaches its symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocKind {
    /// `call`/`jmp rel32` (`R_X86_64_PLT32`); `bl` on AArch64 (`R_AARCH64_CALL26`).
    Branch,
    /// `b` on AArch64 (`R_AARCH64_JUMP26`).
    Jump,
    /// `adrp` of the page holding the symbol (`R_AARCH64_ADR_PREL_PG_HI21`).
    Page,
    /// `adrp` of the page of the symbol's GOT entry (`R_AARCH64_ADR_GOT_PAGE`).
    GotPage,
    /// `add xd, xn, #lo12` (`R_AARCH64_ADD_ABS_LO12_NC`).
    AddLo12,
    /// `ldr`/`str` with a `lo12` offset scaled by `1 << shift` (`R_AARCH64_LDSTn_ABS_LO12_NC`).
    LdstLo12(u8),
    /// `ldr xd, [xn, #lo12]` of the GOT entry (`R_AARCH64_LD64_GOT_LO12_NC`).
    GotLo12,
    /// rip-relative reference to the symbol itself (`R_X86_64_PC32`).
    Pc,
    /// rip-relative load of the symbol's GOT entry (`R_X86_64_GOTPCREL`): imports reached through the GOT.
    Got,
}

impl RelocKind {
    fn r_type(self, arch: Arch) -> elf::RelocationType {
        match (self, arch) {
            (RelocKind::Branch, Arch::X86_64) => elf::R_X86_64_PLT32,
            (RelocKind::Branch, Arch::Aarch64) => elf::R_AARCH64_CALL26,
            (RelocKind::Pc, _) => elf::R_X86_64_PC32,
            (RelocKind::Got, _) => elf::R_X86_64_GOTPCREL,
            (RelocKind::Jump, _) => elf::R_AARCH64_JUMP26,
            (RelocKind::Page, _) => elf::R_AARCH64_ADR_PREL_PG_HI21,
            (RelocKind::GotPage, _) => elf::R_AARCH64_ADR_GOT_PAGE,
            (RelocKind::AddLo12, _) => elf::R_AARCH64_ADD_ABS_LO12_NC,
            (RelocKind::LdstLo12(0), _) => elf::R_AARCH64_LDST8_ABS_LO12_NC,
            (RelocKind::LdstLo12(1), _) => elf::R_AARCH64_LDST16_ABS_LO12_NC,
            (RelocKind::LdstLo12(2), _) => elf::R_AARCH64_LDST32_ABS_LO12_NC,
            (RelocKind::LdstLo12(3), _) => elf::R_AARCH64_LDST64_ABS_LO12_NC,
            (RelocKind::LdstLo12(_), _) => elf::R_AARCH64_LDST128_ABS_LO12_NC,
            (RelocKind::GotLo12, _) => elf::R_AARCH64_LD64_GOT_LO12_NC,
        }
    }
}

/// One relocation emitted into the target object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetReloc {
    /// Offset of the 4-byte field (on AArch64 the instruction) from the start of the function.
    pub offset: u64,
    pub symbol: String,
    pub kind: RelocKind,
    pub addend: i64,
}

/// The original function as a relocatable ELF object, ready for [`crate::diff`].
///
/// Calls, jumps and rip-relative references that leave the function become relocations against
/// symbols named after the sonda names of their targets (imports lose their `@version`, `@plt` and
/// `@got` suffixes), so a diff against a compiled candidate compares them symbolically.
#[derive(Clone, Debug)]
pub struct Target {
    pub name: String,
    pub addr: u64,
    /// Bytes of the function, trailing alignment padding excluded.
    pub size: u64,
    pub relocs: Vec<TargetReloc>,
    object: Vec<u8>,
}

impl Target {
    /// The function of `analysis` starting at `addr`, emitted under `name` (e.g. a name an analyst
    /// has given a `sub_…`).
    pub fn from_analysis(bin: &Binary, analysis: &Analysis, addr: u64, name: &str) -> Result<Self> {
        let f = analysis
            .functions
            .iter()
            .find(|f| f.addr == addr)
            .ok_or(Error::NoFunction(addr))?;
        Self::new(bin, addr, f.size, name, &analysis.names)
    }

    /// The `size` bytes at `addr` as a function called `name`. `names` maps addresses to sonda names
    /// ([`Analysis::names`]); targets without one are named `sub_<addr>` / `data_<addr>`, or by section
    /// (`.rodata` + addend) for data inside a section.
    pub fn new(
        bin: &Binary,
        addr: u64,
        size: u64,
        name: &str,
        names: &BTreeMap<u64, String>,
    ) -> Result<Self> {
        let all = bin.bytes_at(addr).ok_or(Error::NoFunction(addr))?;
        let code = all
            .get(..size as usize)
            .ok_or_else(|| Error::Bytes(format!("{size} bytes at {addr:#x} leave the section")))?;
        let size = trimmed_len(bin.arch, code, addr);
        let mut code = code[..size].to_vec();

        let scan = Scan {
            bin,
            names,
            copies: copy_relocated(bin),
            range: addr..addr + size as u64,
        };
        let relocs = match bin.arch {
            Arch::X86_64 => scan.relocations(&mut code, addr),
            Arch::Aarch64 => scan.relocations_a64(&mut code, addr),
        };

        let arch = match bin.arch {
            Arch::X86_64 => Architecture::X86_64,
            Arch::Aarch64 => Architecture::Aarch64,
        };
        let mut obj = Object::new(BinaryFormat::Elf, arch, Endianness::Little);
        let text = obj.add_section(Vec::new(), b".text".to_vec(), SectionKind::Text);
        let off = obj.append_section_data(text, &code, 16);
        obj.add_symbol(Symbol {
            name: name.as_bytes().to_vec(),
            value: off,
            size: size as u64,
            kind: SymbolKind::Text,
            scope: SymbolScope::Linkage,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        let mut ids: HashMap<&str, SymbolId> = HashMap::new();
        for r in &relocs {
            let symbol = *ids.entry(r.symbol.as_str()).or_insert_with(|| {
                obj.add_symbol(Symbol {
                    name: r.symbol.as_bytes().to_vec(),
                    value: 0,
                    size: 0,
                    kind: if matches!(r.kind, RelocKind::Branch | RelocKind::Jump) {
                        SymbolKind::Text
                    } else {
                        SymbolKind::Data
                    },
                    scope: SymbolScope::Unknown,
                    weak: false,
                    section: SymbolSection::Undefined,
                    flags: SymbolFlags::None,
                })
            });
            obj.add_relocation(
                text,
                Relocation {
                    offset: off + r.offset,
                    symbol,
                    addend: r.addend,
                    flags: RelocationFlags::Elf {
                        r_type: r.kind.r_type(bin.arch),
                    },
                },
            )?;
        }
        Ok(Self {
            name: name.to_owned(),
            addr,
            size: size as u64,
            relocs,
            object: obj.write()?,
        })
    }

    /// The ELF object bytes.
    pub fn object(&self) -> &[u8] {
        &self.object
    }
}

/// Length of `code` without the alignment padding (`nop`/`int3`) after its last real instruction.
fn trimmed_len(arch: Arch, code: &[u8], addr: u64) -> usize {
    if arch == Arch::Aarch64 {
        let words = code.as_chunks::<4>().0;
        let keep = words
            .iter()
            .rposition(|w| u32::from_le_bytes(*w) != A64_NOP);
        return keep.map_or(0, |i| 4 * (i + 1));
    }
    let mut dec = Decoder::with_ip(64, code, addr, DecoderOptions::NONE);
    let mut end = 0;
    while dec.can_decode() {
        let i = dec.decode();
        if !matches!(i.mnemonic(), Mnemonic::Nop | Mnemonic::Int3) || i.is_invalid() {
            end = dec.position();
        }
    }
    end
}

const A64_NOP: u32 = 0xd503_201f;

/// Objects the linker copied out of a shared library into the executable (`stderr`, `environ`...), by address.
fn copy_relocated(bin: &Binary) -> BTreeMap<u64, String> {
    let Ok(file) = object::File::parse(&*bin.data) else {
        return BTreeMap::new();
    };
    let Some(relocs) = file.dynamic_relocations() else {
        return BTreeMap::new();
    };
    relocs
        .filter_map(|(addr, r)| {
            let (RelocationFlags::Elf { r_type }, RelocationTarget::Symbol(i)) =
                (r.flags(), r.target())
            else {
                return None;
            };
            if r_type != elf::R_X86_64_COPY && r_type != elf::R_AARCH64_COPY {
                return None;
            }
            Some((
                addr,
                file.dynamic_symbols()
                    .find(|s| s.index() == i)?
                    .name()
                    .ok()
                    .map(|n| base_name(n).to_owned())?,
            ))
        })
        .collect()
}

struct Scan<'a> {
    bin: &'a Binary,
    names: &'a BTreeMap<u64, String>,
    copies: BTreeMap<u64, String>,
    range: std::ops::Range<u64>,
}

/// `puts@GLIBC_2.2.5@got` -> `puts`.
pub(crate) fn base_name(n: &str) -> &str {
    n.split('@').next().unwrap_or(n)
}

impl Scan<'_> {
    fn relocations(&self, code: &mut [u8], addr: u64) -> Vec<TargetReloc> {
        let mut out = Vec::new();
        let mut dec = Decoder::with_ip(64, code, addr, DecoderOptions::NONE);
        // (field offset in `code`, reloc) found while decoding; patched afterwards because the decoder borrows `code`.
        let mut zero: Vec<usize> = Vec::new();
        let mut used: HashMap<String, u64> = HashMap::new();
        while dec.can_decode() {
            let start = dec.position();
            let ins = dec.decode();
            let co = dec.get_constant_offsets(&ins);
            let len = ins.len();
            if let Some(target) = near_branch(&ins) {
                // Only rel32 forms carry a field a relocation can fill.
                if co.has_immediate() && co.immediate_size() == 4 && !self.range.contains(&target) {
                    let field = start + co.immediate_offset();
                    let symbol = self.symbol_for(target, true, &mut used);
                    out.push(TargetReloc {
                        offset: field as u64,
                        symbol,
                        kind: RelocKind::Branch,
                        addend: -(len as i64 - co.immediate_offset() as i64),
                    });
                    zero.push(field);
                }
            } else if ins.is_ip_rel_memory_operand()
                && co.has_displacement()
                && co.displacement_size() == 4
            {
                let target = ins.ip_rel_memory_address();
                if !self.range.contains(&target) {
                    let field = start + co.displacement_offset();
                    // The field holds `target - next_ip`; S + A - P must equal that.
                    let addend = -(len as i64 - co.displacement_offset() as i64);
                    let (symbol, kind, addend) = if let Some(n) = self.bin.got_slots.get(&target) {
                        (base_name(n).to_owned(), RelocKind::Got, addend)
                    } else if let Some(n) = self.copies.get(&target) {
                        (n.clone(), RelocKind::Pc, addend)
                    } else if let Some(sec) = self
                        .bin
                        .section_at(target)
                        .filter(|_| !self.names.contains_key(&target))
                    {
                        (
                            sec.name.clone(),
                            RelocKind::Pc,
                            addend + (target - sec.addr) as i64,
                        )
                    } else {
                        (
                            self.symbol_for(target, false, &mut used),
                            RelocKind::Pc,
                            addend,
                        )
                    };
                    out.push(TargetReloc {
                        offset: field as u64,
                        symbol,
                        kind,
                        addend,
                    });
                    zero.push(field);
                }
            }
        }
        for f in zero {
            code[f..f + 4].fill(0);
        }
        out
    }

    /// AArch64: `b`/`bl` out of the function and the `adrp` pairs (`adrp` + `add`/`ldr`/`str`)
    /// become relocations, and their fields are zeroed in `code`. Registers holding a page are
    /// followed linearly; a call drops the caller-saved ones.
    fn relocations_a64(&self, code: &mut [u8], addr: u64) -> Vec<TargetReloc> {
        struct Page {
            off: u64,
            page: u64,
            /// The first user's full address and whether it loads a GOT slot.
            full: Option<(u64, bool)>,
        }
        let mut out = Vec::new();
        let mut used: HashMap<String, u64> = HashMap::new();
        let mut pages: Vec<Page> = Vec::new();
        let mut live: [Option<usize>; 32] = [None; 32];
        let mut lo: Vec<(u64, u64, RelocKind)> = Vec::new();
        for (i, c) in code.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let w = u32::from_le_bytes(*c);
            let (off, pc) = (4 * i as u64, addr + 4 * i as u64);
            let rd = (w & 31) as usize;
            let base = live[((w >> 5) & 31) as usize];
            let mut out_w = w;
            if w & 0x7c00_0000 == 0x1400_0000 {
                // b / bl
                let target = pc.wrapping_add_signed(i64::from(((w << 6) as i32) >> 4));
                if !self.range.contains(&target) {
                    out.push(TargetReloc {
                        offset: off,
                        symbol: self.symbol_for(target, true, &mut used),
                        kind: if w >> 31 == 1 {
                            RelocKind::Branch
                        } else {
                            RelocKind::Jump
                        },
                        addend: 0,
                    });
                    out_w &= 0xfc00_0000;
                }
                if w >> 31 == 1 {
                    live[..19].fill(None);
                }
            } else if w & 0x9f00_0000 == 0x9000_0000 {
                // adrp
                let imm21 = ((w >> 5) & 0x7_ffff) << 2 | (w >> 29) & 3;
                let imm = i64::from(((imm21 << 11) as i32) >> 11) << 12;
                live[rd] = Some(pages.len());
                pages.push(Page {
                    off,
                    page: (pc & !0xfff).wrapping_add_signed(imm),
                    full: None,
                });
                out_w &= 0x9f00_001f;
            } else if let (Some(p), true) = (base, w & 0xffc0_0000 == 0x9100_0000) {
                // add xd, xn, #imm
                let full = pages[p].page + u64::from((w >> 10) & 0xfff);
                pages[p].full.get_or_insert((full, false));
                lo.push((off, full, RelocKind::AddLo12));
                out_w &= !0x003f_fc00;
                live[rd] = None;
            } else if let (Some(p), true) = (base, w & 0x3b00_0000 == 0x3900_0000) {
                // ldr/str with an unsigned offset
                let (size, opc, vector) = (w >> 30, (w >> 22) & 3, (w >> 26) & 1 == 1);
                let shift = if vector && size == 0 && opc >= 2 {
                    4
                } else {
                    size as u8
                };
                let full = pages[p].page + (u64::from((w >> 10) & 0xfff) << shift);
                let got =
                    size == 3 && opc == 1 && !vector && self.bin.got_slots.contains_key(&full);
                pages[p].full.get_or_insert((full, got));
                let kind = if got {
                    RelocKind::GotLo12
                } else {
                    RelocKind::LdstLo12(shift)
                };
                lo.push((off, full, kind));
                out_w &= !0x003f_fc00;
                if !vector && opc != 0 {
                    live[rd] = None;
                }
            } else if w & 0xffff_fc1f == 0xd63f_0000 {
                // blr
                live[..19].fill(None);
            } else {
                for r in a64_dests(w).into_iter().flatten() {
                    live[r] = None;
                }
            }
            *c = out_w.to_le_bytes();
        }
        for (off, full, kind) in lo {
            let got = kind == RelocKind::GotLo12;
            let (symbol, addend) = self.data_ref(full, got, &mut used);
            out.push(TargetReloc {
                offset: off,
                symbol,
                kind,
                addend,
            });
        }
        for p in pages {
            let (full, got) = p.full.unwrap_or((p.page, false));
            let (symbol, addend) = self.data_ref(full, got, &mut used);
            let kind = if got {
                RelocKind::GotPage
            } else {
                RelocKind::Page
            };
            out.push(TargetReloc {
                offset: p.off,
                symbol,
                kind,
                addend,
            });
        }
        out.sort_by_key(|r| r.offset);
        out
    }

    /// The symbol and addend a data reference to `target` is emitted against.
    fn data_ref(&self, target: u64, got: bool, used: &mut HashMap<String, u64>) -> (String, i64) {
        if let Some(n) = self.bin.got_slots.get(&target).filter(|_| got) {
            (base_name(n).to_owned(), 0)
        } else if let Some(n) = self.copies.get(&target) {
            (n.clone(), 0)
        } else if let Some(sec) = self
            .bin
            .section_at(target)
            .filter(|_| !self.names.contains_key(&target))
        {
            (sec.name.clone(), (target - sec.addr) as i64)
        } else {
            (self.symbol_for(target, false, used), 0)
        }
    }

    fn symbol_for(&self, target: u64, code: bool, used: &mut HashMap<String, u64>) -> String {
        let base = match self.names.get(&target) {
            Some(n) => base_name(n).to_owned(),
            None if code => format!("sub_{target:x}"),
            None => format!("data_{target:x}"),
        };
        // Two addresses must not share a symbol.
        match used.get(&base) {
            Some(&other) if other != target => format!("{base}_{target:x}"),
            _ => {
                used.insert(base.clone(), target);
                base
            }
        }
    }
}

/// The general-purpose registers an AArch64 instruction word overwrites: its destination, a
/// pair's second register, a written-back base. Stores, compares and branches have none, and
/// the low five bits of those are not a register.
fn a64_dests(w: u32) -> [Option<usize>; 3] {
    let rd = (w & 31) as usize;
    let rn = ((w >> 5) & 31) as usize;
    let rt2 = ((w >> 10) & 31) as usize;
    let rs = ((w >> 16) & 31) as usize;
    let vector = (w >> 26) & 1 == 1;
    match (w >> 25) & 0xf {
        // Branches, exceptions and system instructions: only `mrs`/`sysl` write (Rt).
        0b1010 | 0b1011 => {
            let reads_system_register = w & 0xffc0_0000 == 0xd500_0000 && (w >> 21) & 1 == 1;
            [reads_system_register.then_some(rd), None, None]
        }
        // Loads and stores.
        0b0100 | 0b0110 | 0b1100 | 0b1110 => {
            let (size, opc) = (w >> 30, (w >> 22) & 3);
            if w & 0x3b00_0000 == 0x1800_0000 {
                // ldr literal
                [(!vector).then_some(rd), None, None]
            } else if w & 0x3a00_0000 == 0x2800_0000 {
                // ldp/stp: the registers are written by loads; pre/post-index writes the base.
                let load = (w >> 22) & 1 == 1 && !vector;
                [
                    load.then_some(rd),
                    load.then_some(rt2),
                    ((w >> 23) & 1 == 1).then_some(rn),
                ]
            } else if w & 0x3a00_0000 == 0x3800_0000 {
                // ldr/str, one register: opc 0 stores, and prfm (size 3, opc 2) writes nothing.
                let loads = !vector && opc != 0 && !(size == 3 && opc == 2);
                let indexed = w & 0x0100_0000 == 0 && (w >> 21) & 1 == 0 && (w >> 10) & 1 == 1;
                [loads.then_some(rd), None, indexed.then_some(rn)]
            } else {
                // Exclusives, atomics, acquire/release: the status register may be written too.
                [Some(rd), Some(rs), None]
            }
        }
        // Data processing, register: conditional compares only set flags (their low bits are nzcv).
        0b0101 | 0b1101 if w & 0x1fe0_0000 == 0x1a40_0000 => [None; 3],
        // Scalar and vector FP: Rd is a vector register, but for the moves and conversions to a
        // general-purpose one.
        0b0111 | 0b1111 => {
            let fp_to_int =
                w & 0x7f20_fc00 == 0x1e20_0000 && matches!((w >> 16) & 7, 0 | 1 | 4 | 5 | 6);
            let fixed_to_int = w & 0x7f20_0000 == 0x1e00_0000 && matches!((w >> 16) & 7, 0 | 1);
            let element_to_gpr = matches!(w & 0xbfe0_fc00, 0x0e00_3c00 | 0x0e00_2c00);
            [
                (fp_to_int || fixed_to_int || element_to_gpr).then_some(rd),
                None,
                None,
            ]
        }
        // Data processing (immediate, register) and anything unallocated.
        _ => [Some(rd), None, None],
    }
}

fn near_branch(ins: &Instruction) -> Option<u64> {
    match ins.flow_control() {
        FlowControl::Call | FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch
            if ins.op0_kind() == OpKind::NearBranch64 =>
        {
            Some(ins.near_branch_target())
        }
        _ => None,
    }
}
