//! Loading: sections, entry point and the dynamic relocations the analysis needs.

use std::collections::BTreeMap;
use std::path::Path;

use object::{Architecture, Object, ObjectKind, ObjectSection, ObjectSymbol, ObjectSymbolTable, RelocationFlags};

use crate::{Error, Result};

const SHT_NOBITS: u32 = 8;
const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;
const R_X86_64_GLOB_DAT: u32 = 6;
const R_X86_64_JUMP_SLOT: u32 = 7;
const R_X86_64_RELATIVE: u32 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    Executable,
    /// Shared object or position-independent executable.
    Dynamic,
    Other,
}

#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    /// Where the bytes are in the file (`None` for `.bss`-like sections).
    pub file_range: Option<(u64, u64)>,
    pub exec: bool,
    pub write: bool,
}

impl Section {
    pub fn contains(&self, addr: u64) -> bool {
        (self.addr..self.addr + self.size).contains(&addr)
    }

    pub fn end(&self) -> u64 {
        self.addr + self.size
    }
}

/// A loaded binary: its bytes, mapped sections and dynamic linking tables.
pub struct Binary {
    pub name: String,
    pub data: Vec<u8>,
    pub format: &'static str,
    pub machine: &'static str,
    pub kind: FileKind,
    pub entry: u64,
    /// Allocated sections with an address, in address order.
    pub sections: Vec<Section>,
    /// PLT jump slots (`R_X86_64_JUMP_SLOT`): GOT slot address to imported symbol.
    pub jump_slots: BTreeMap<u64, String>,
    /// Other GOT slots resolved by the dynamic linker (`R_X86_64_GLOB_DAT`).
    pub got_slots: BTreeMap<u64, String>,
    /// `R_X86_64_RELATIVE`: slot address to the value it receives (base 0).
    pub relative: BTreeMap<u64, u64>,
    /// Byte patches applied to `data`, by address, non-overlapping (see `patch.rs`).
    pub(crate) patches: Vec<crate::Patch>,
}

impl Binary {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let data = std::fs::read(path).map_err(|source| Error::Io { path: path.display().to_string(), source })?;
        let name = path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned());
        Self::parse(name, data)
    }

    pub fn parse(name: String, data: Vec<u8>) -> Result<Self> {
        let file = object::File::parse(&*data)?;
        if file.architecture() != Architecture::X86_64 || !matches!(file, object::File::Elf64(_)) {
            return Err(Error::Unsupported(format!("{:?} {:?}; only ELF64 x86-64 so far", file.format(), file.architecture())));
        }
        let kind = match file.kind() {
            ObjectKind::Executable => FileKind::Executable,
            ObjectKind::Dynamic => FileKind::Dynamic,
            _ => FileKind::Other,
        };
        let mut sections: Vec<Section> = file
            .sections()
            .filter_map(|s| {
                let object::SectionFlags::Elf { sh_type, sh_flags } = s.flags() else { return None };
                let flags = sh_flags.0;
                if flags & SHF_ALLOC == 0 || s.address() == 0 {
                    return None;
                }
                Some(Section {
                    name: s.name().unwrap_or("").to_owned(),
                    addr: s.address(),
                    size: s.size(),
                    file_range: (sh_type.0 != SHT_NOBITS).then(|| s.file_range()).flatten(),
                    exec: flags & SHF_EXECINSTR != 0,
                    write: flags & SHF_WRITE != 0,
                })
            })
            .collect();
        sections.sort_by_key(|s| s.addr);

        let mut jump_slots = BTreeMap::new();
        let mut got_slots = BTreeMap::new();
        let mut relative = BTreeMap::new();
        if let Some(relocs) = file.dynamic_relocations() {
            let symbols = file.dynamic_symbol_table();
            for (slot, reloc) in relocs {
                let RelocationFlags::Elf { r_type } = reloc.flags() else { continue };
                let symbol_name = || {
                    let object::RelocationTarget::Symbol(ix) = reloc.target() else { return None };
                    let sym = symbols.as_ref()?.symbol_by_index(ix).ok()?;
                    Some(sym.name().ok()?.to_owned())
                };
                match r_type.0 {
                    R_X86_64_JUMP_SLOT => {
                        if let Some(n) = symbol_name() {
                            jump_slots.insert(slot, n);
                        }
                    }
                    R_X86_64_GLOB_DAT => {
                        if let Some(n) = symbol_name() {
                            got_slots.insert(slot, n);
                        }
                    }
                    R_X86_64_RELATIVE => {
                        relative.insert(slot, reloc.addend() as u64);
                    }
                    _ => {}
                }
            }
        }
        let entry = file.entry();
        Ok(Self {
            name,
            format: "ELF64",
            machine: "x86-64",
            kind,
            entry,
            sections,
            jump_slots,
            got_slots,
            relative,
            patches: Vec::new(),
            data,
        })
    }

    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    pub fn section_at(&self, addr: u64) -> Option<&Section> {
        self.sections.iter().find(|s| s.contains(addr))
    }

    /// The file bytes of `section` (empty for sections without file data).
    pub fn section_bytes(&self, section: &Section) -> &[u8] {
        section.file_range.map_or(&[], |(off, len)| &self.data[off as usize..(off + len) as usize])
    }

    /// The bytes mapped at `addr` up to the end of its section.
    pub fn bytes_at(&self, addr: u64) -> Option<&[u8]> {
        let s = self.section_at(addr)?;
        self.section_bytes(s).get((addr - s.addr) as usize..)
    }

    /// The pointer stored at `addr`, as the loader leaves it (RELATIVE relocations applied, base 0).
    pub fn pointer_at(&self, addr: u64) -> Option<u64> {
        if let Some(&v) = self.relative.get(&addr) {
            return Some(v);
        }
        let b = self.bytes_at(addr)?.get(..8)?;
        Some(u64::from_le_bytes(b.try_into().ok()?))
    }
}
