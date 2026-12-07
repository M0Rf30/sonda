use std::collections::{BTreeMap, HashMap};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind};
use object::write::{Object, Relocation, Symbol, SymbolId, SymbolSection};
use object::{
    Architecture, BinaryFormat, Endianness, Object as _, ObjectSymbol as _, RelocationFlags,
    RelocationTarget, SectionKind, SymbolFlags, SymbolKind, SymbolScope, elf,
};
use sonda_core::{Analysis, Binary};

use crate::{Error, Result};

/// How a relocation reaches its symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocKind {
    /// `call`/`jmp rel32` (`R_X86_64_PLT32`).
    Branch,
    /// rip-relative reference to the symbol itself (`R_X86_64_PC32`).
    Pc,
    /// rip-relative load of the symbol's GOT entry (`R_X86_64_GOTPCREL`): imports reached through the GOT.
    Got,
}

impl RelocKind {
    fn r_type(self) -> elf::RelocationType {
        match self {
            RelocKind::Branch => elf::R_X86_64_PLT32,
            RelocKind::Pc => elf::R_X86_64_PC32,
            RelocKind::Got => elf::R_X86_64_GOTPCREL,
        }
    }
}

/// One relocation emitted into the target object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetReloc {
    /// Offset of the 4-byte field from the start of the function.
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
        let size = trimmed_len(code, addr);
        let mut code = code[..size].to_vec();

        let scan = Scan {
            bin,
            names,
            copies: copy_relocated(bin),
            range: addr..addr + size as u64,
        };
        let relocs = scan.relocations(&mut code, addr);

        let mut obj = Object::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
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
                    kind: if r.kind == RelocKind::Branch {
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
                        r_type: r.kind.r_type(),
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
fn trimmed_len(code: &[u8], addr: u64) -> usize {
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
            let (
                RelocationFlags::Elf {
                    r_type: elf::R_X86_64_COPY,
                },
                RelocationTarget::Symbol(i),
            ) = (r.flags(), r.target())
            else {
                return None;
            };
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
fn base_name(n: &str) -> &str {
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
