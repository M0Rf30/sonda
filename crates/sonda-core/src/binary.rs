//! Loading: sections, entry point and the dynamic relocations the analysis needs.

use std::collections::BTreeMap;
use std::path::Path;

use object::{
    Architecture, Object, ObjectKind, ObjectSection, ObjectSymbol, ObjectSymbolTable,
    RelocationFlags,
};

use crate::{Error, Result};

const SHT_NOBITS: u32 = 8;
const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;
const SHF_TLS: u64 = 0x400;

/// The dynamic relocation types the analysis needs: `(GLOB_DAT, JUMP_SLOT, RELATIVE)`.
const fn reloc_types(arch: Arch) -> (u32, u32, u32) {
    match arch {
        Arch::X86_64 => (6, 7, 8),
        Arch::Aarch64 => (0x401, 0x402, 0x403),
    }
}

/// The instruction sets sonda analyses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    /// AArch64 (A64), little-endian.
    Aarch64,
}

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
        addr.checked_sub(self.addr)
            .is_some_and(|off| off < self.size)
    }

    /// The address after the section; never overflows for sections of a parsed [`Binary`].
    pub fn end(&self) -> u64 {
        self.addr + self.size
    }

    /// Whether the section's address range does not wrap around and its file bytes (if any) lie
    /// within a file of `file_len` bytes.
    fn is_inside(&self, file_len: usize) -> bool {
        self.addr.checked_add(self.size).is_some()
            && self.file_range.is_none_or(|(off, len)| {
                off.checked_add(len)
                    .is_some_and(|end| end <= file_len as u64)
            })
    }

    /// Whether the section holds instructions that are in the file.
    pub fn is_code(&self) -> bool {
        self.exec && self.file_range.is_some()
    }
}

/// A loaded binary: its bytes, mapped sections and dynamic linking tables.
pub struct Binary {
    pub name: String,
    pub data: Vec<u8>,
    pub format: &'static str,
    pub arch: Arch,
    /// Human-readable name of `arch`: `x86-64` or `aarch64`.
    pub machine: &'static str,
    pub kind: FileKind,
    pub entry: u64,
    /// Allocated sections with an address, in address order.
    pub sections: Vec<Section>,
    /// PLT jump slots (`JUMP_SLOT` relocations): GOT slot address to imported symbol.
    pub jump_slots: BTreeMap<u64, String>,
    /// Other GOT slots resolved by the dynamic linker (`GLOB_DAT` relocations).
    pub got_slots: BTreeMap<u64, String>,
    /// `RELATIVE` relocations: slot address to the value it receives (base 0).
    pub relative: BTreeMap<u64, u64>,
    /// Byte patches applied to `data`, by address, non-overlapping (see `patch.rs`).
    pub(crate) patches: Vec<crate::Patch>,
}

fn unsupported(file: &object::File) -> Error {
    Error::Unsupported(format!(
        "{:?} {:?}; only ELF64 x86-64 and little-endian AArch64 so far",
        file.format(),
        file.architecture()
    ))
}

impl Binary {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let data = std::fs::read(path).map_err(|source| Error::Io {
            path: path.display().to_string(),
            source,
        })?;
        let name = path.file_name().map_or_else(
            || path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        Self::parse(name, data)
    }

    pub fn parse(name: String, data: Vec<u8>) -> Result<Self> {
        let file = object::File::parse(&*data)?;
        let (arch, machine) = match file.architecture() {
            Architecture::X86_64 => (Arch::X86_64, "x86-64"),
            Architecture::Aarch64 if file.endianness() == object::Endianness::Little => {
                (Arch::Aarch64, "aarch64")
            }
            _ => return Err(unsupported(&file)),
        };
        if !matches!(file, object::File::Elf64(_)) {
            return Err(unsupported(&file));
        }
        let (glob_dat, jump_slot, relative_type) = reloc_types(arch);
        let kind = match file.kind() {
            ObjectKind::Executable => FileKind::Executable,
            ObjectKind::Dynamic => FileKind::Dynamic,
            _ => FileKind::Other,
        };
        let mut sections: Vec<Section> = file
            .sections()
            .filter_map(|s| {
                let object::SectionFlags::Elf { sh_type, sh_flags } = s.flags() else {
                    return None;
                };
                let flags = sh_flags.0;
                let nobits = sh_type.0 == SHT_NOBITS;
                // `.tbss` is a TLS template: it takes no address space, so its range overlaps
                // the sections that follow it.
                if flags & SHF_ALLOC == 0 || s.address() == 0 || (nobits && flags & SHF_TLS != 0) {
                    return None;
                }
                Some(Section {
                    name: s.name().unwrap_or("").to_owned(),
                    addr: s.address(),
                    size: s.size(),
                    file_range: (!nobits).then(|| s.file_range()).flatten(),
                    exec: flags & SHF_EXECINSTR != 0,
                    write: flags & SHF_WRITE != 0,
                })
            })
            .collect();
        if let Some(s) = sections.iter().find(|s| !s.is_inside(data.len())) {
            return Err(Error::Malformed(format!(
                "section {} lies outside the address space or the file",
                s.name
            )));
        }
        sections.sort_by_key(|s| s.addr);

        let mut jump_slots = BTreeMap::new();
        let mut got_slots = BTreeMap::new();
        let mut relative = BTreeMap::new();
        if let Some(relocs) = file.dynamic_relocations() {
            let symbols = file.dynamic_symbol_table();
            for (slot, reloc) in relocs {
                let RelocationFlags::Elf { r_type } = reloc.flags() else {
                    continue;
                };
                let symbol_name = || {
                    let object::RelocationTarget::Symbol(ix) = reloc.target() else {
                        return None;
                    };
                    let sym = symbols.as_ref()?.symbol_by_index(ix).ok()?;
                    Some(sym.name().ok()?.to_owned())
                };
                match r_type.0 {
                    t if t == jump_slot => {
                        if let Some(n) = symbol_name() {
                            jump_slots.insert(slot, n);
                        }
                    }
                    t if t == glob_dat => {
                        if let Some(n) = symbol_name() {
                            got_slots.insert(slot, n);
                        }
                    }
                    t if t == relative_type => {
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
            arch,
            machine,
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

    /// The file bytes of `section`, a section of this binary (empty for sections without file data).
    pub fn section_bytes(&self, section: &Section) -> &[u8] {
        section.file_range.map_or(&[], |(off, len)| {
            &self.data[off as usize..(off + len) as usize]
        })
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
