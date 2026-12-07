//! Equivalence by emulation: the candidate object is linked into a copy of the original image and
//! both functions run on Unicorn with the same arguments.

use std::collections::{BTreeMap, HashMap};

use object::read::{
    File, Object as _, ObjectSection, ObjectSymbol, RelocationTarget, SymbolSection,
};
use object::{RelocationFlags, SectionFlags, elf};
use sonda_core::{Binary, Section};
use sonda_emu::{Arg, Emulator, Run, Stop};

use crate::{Error, Result};

/// The two functions run on one input.
#[derive(Clone, Debug)]
pub struct EquivRow {
    pub inputs: Vec<Arg>,
    /// `rax` after the original ran.
    pub orig_ret: u64,
    /// `rax` after the candidate ran.
    pub cand_ret: u64,
    pub orig_stop: Stop,
    pub cand_stop: Stop,
    /// Contents of each [`Arg::Bytes`] argument after the call (in argument order): out-parameters.
    pub orig_bufs: Vec<Vec<u8>>,
    pub cand_bufs: Vec<Vec<u8>>,
    pub orig_stdout: String,
    pub cand_stdout: String,
}

impl EquivRow {
    /// Same return value, same way of stopping, same buffer contents and same stdout.
    ///
    /// The full `rax` is compared: a function returning an `int` the compiler widens differently
    /// would show up here even though the C behaves alike.
    pub fn agrees(&self) -> bool {
        self.orig_ret == self.cand_ret
            && self.orig_stop == self.cand_stop
            && self.orig_bufs == self.cand_bufs
            && self.orig_stdout == self.cand_stdout
    }
}

/// [`equivalent_with_names`] without sonda names: the candidate may call imports of `bin` and
/// functions that have a symbol in `bin`'s symbol table (so none in a stripped binary).
pub fn equivalent(
    bin: &Binary,
    func_addr: u64,
    candidate_obj: &[u8],
    func: &str,
    inputs: &[Vec<Arg>],
) -> Result<Vec<EquivRow>> {
    equivalent_with_names(
        bin,
        func_addr,
        candidate_obj,
        func,
        inputs,
        &BTreeMap::new(),
    )
}

/// Runs the function at `func_addr` of `bin` and the function `func` of `candidate_obj` on every
/// input and returns both outcomes.
///
/// The candidate's allocated sections are placed after the image, its relocations are applied, and
/// undefined symbols are resolved by name: imports of `bin` (calls go through a trampoline to the
/// libc model's stub; `@GOTPCREL` references use the binary's own GOT slot), then functions of `bin`
/// found in `names` (sonda names, [`sonda_core::Analysis::names`]) or in its symbol table. Anything
/// else is an error. Each input gets a fresh pair of emulators, so state does not leak between
/// runs and heap pointers a function returns are comparable.
pub fn equivalent_with_names(
    bin: &Binary,
    func_addr: u64,
    candidate_obj: &[u8],
    func: &str,
    inputs: &[Vec<Arg>],
    names: &BTreeMap<u64, String>,
) -> Result<Vec<EquivRow>> {
    let (image, cand_addr) = link(bin, candidate_obj, func, names)?;
    inputs
        .iter()
        .map(|args| {
            let mut orig = Emulator::new(bin)?;
            let mut cand = Emulator::new(&image)?;
            let o = orig.call(func_addr, args)?;
            let c = cand.call(cand_addr, args)?;
            Ok(EquivRow {
                inputs: args.clone(),
                orig_ret: o.ret,
                cand_ret: c.ret,
                orig_bufs: buffers(&orig, args, &o)?,
                cand_bufs: buffers(&cand, args, &c)?,
                orig_stop: o.stop,
                cand_stop: c.stop,
                orig_stdout: o.stdout,
                cand_stdout: c.stdout,
            })
        })
        .collect()
}

fn buffers(emu: &Emulator, args: &[Arg], run: &Run) -> Result<Vec<Vec<u8>>> {
    args.iter()
        .zip(&run.args)
        .filter_map(|(a, &ptr)| match a {
            Arg::Bytes(b) => Some(emu.read(ptr, b.len()).map_err(Error::from)),
            Arg::Int(_) => None,
        })
        .collect()
}

fn base_name(n: &str) -> &str {
    n.split('@').next().unwrap_or(n)
}

fn align_up(v: u64, a: u64) -> u64 {
    v.next_multiple_of(a.max(1))
}

/// A symbol the candidate refers to that is not defined in its own object.
enum Ext {
    /// A function or object of the original image.
    Orig(u64),
    /// An import: the GOT slot of the original binary the emulator fills with a stub.
    Import(u64),
}

/// Trampolines and GOT cells the relocations need, placed after the candidate's sections.
struct Aux {
    base: u64,
    bytes: Vec<u8>,
    tramps: HashMap<u64, u64>,
    cells: HashMap<u64, u64>,
}

impl Aux {
    fn push(&mut self, data: &[u8]) -> u64 {
        let at = self.base + self.bytes.len() as u64;
        self.bytes.extend_from_slice(data);
        at
    }

    /// A `jmp [slot]` stub: how a rel32 call reaches an import whose stub is out of range.
    fn trampoline(&mut self, slot: u64) -> u64 {
        if let Some(&a) = self.tramps.get(&slot) {
            return a;
        }
        let at = self.base + self.bytes.len() as u64;
        let disp = slot.wrapping_sub(at + 6) as i64 as i32;
        let mut j = vec![0xff, 0x25];
        j.extend_from_slice(&disp.to_le_bytes());
        j.extend_from_slice(&[0xcc, 0xcc]);
        self.push(&j);
        self.tramps.insert(slot, at);
        at
    }

    /// A GOT-style cell holding `addr`.
    fn cell(&mut self, addr: u64) -> u64 {
        if let Some(&a) = self.cells.get(&addr) {
            return a;
        }
        let at = self.push(&addr.to_le_bytes());
        self.cells.insert(addr, at);
        at
    }
}

/// Appends the candidate's sections to a copy of `bin` and returns it with the candidate function's address.
fn link(
    bin: &Binary,
    cand: &[u8],
    func: &str,
    names: &BTreeMap<u64, String>,
) -> Result<(Binary, u64)> {
    let file = File::parse(cand)?;
    let err = |m: String| Error::Link(m);

    // Names of the original: its own symbols, then sonda names.
    let mut orig: HashMap<String, u64> = HashMap::new();
    if let Ok(f) = File::parse(&*bin.data) {
        for s in f.symbols().chain(f.dynamic_symbols()) {
            if let (Ok(n), false, true) = (s.name(), s.is_undefined(), s.address() != 0) {
                orig.entry(base_name(n).to_owned()).or_insert(s.address());
            }
        }
    }
    for (&a, n) in names {
        if !n.contains("@got") {
            orig.entry(base_name(n).to_owned()).or_insert(a);
        }
    }
    let mut imports: HashMap<String, u64> = HashMap::new();
    for (&slot, n) in bin.jump_slots.iter().chain(&bin.got_slots) {
        imports.entry(base_name(n).to_owned()).or_insert(slot);
    }

    // Layout: allocated sections one after the other, past the image and far from anything it maps.
    let end = bin.sections.iter().map(Section::end).max().unwrap_or(0);
    let base = align_up(end, 0x1000) + 0x10000;
    let mut blob: Vec<u8> = Vec::new();
    let mut at: HashMap<object::SectionIndex, u64> = HashMap::new();
    for s in file.sections() {
        let SectionFlags::Elf { sh_flags, .. } = s.flags() else {
            continue;
        };
        let name = s.name().unwrap_or("");
        if sh_flags.0 & elf::SHF_ALLOC.0 == 0
            || s.size() == 0
            || name == ".eh_frame"
            || name.starts_with(".note")
        {
            continue;
        }
        let off = align_up(blob.len() as u64, s.align());
        blob.resize(off as usize, 0);
        match s.kind() {
            object::SectionKind::UninitializedData | object::SectionKind::UninitializedTls => {
                blob.resize(blob.len() + s.size() as usize, 0);
            }
            _ => blob.extend_from_slice(s.data()?),
        }
        at.insert(s.index(), base + off);
    }
    let mut aux = Aux {
        base: base + align_up(blob.len() as u64, 16),
        bytes: Vec::new(),
        tramps: HashMap::new(),
        cells: HashMap::new(),
    };

    let mut patches: Vec<(u64, Vec<u8>)> = Vec::new(); // blob offset, bytes
    for s in file.sections() {
        let Some(&sbase) = at.get(&s.index()) else {
            continue;
        };
        for (off, r) in s.relocations() {
            let RelocationFlags::Elf { r_type } = r.flags() else {
                continue;
            };
            if r_type == elf::R_X86_64_NONE {
                continue;
            }
            let place = sbase + off;
            let addend = r.addend();
            // Where the symbol is, as seen by a direct reference, and the import slot if it is one.
            let (sym_addr, slot): (Option<u64>, Option<u64>) = match r.target() {
                RelocationTarget::Section(i) => (
                    Some(*at.get(&i).ok_or_else(|| {
                        err(format!("relocation against unmapped section {i:?}"))
                    })?),
                    None,
                ),
                RelocationTarget::Absolute => (Some(0), None),
                RelocationTarget::Symbol(i) => {
                    let sym = file.symbol_by_index(i)?;
                    match sym.section() {
                        SymbolSection::Section(si) => {
                            let b = at.get(&si).ok_or_else(|| {
                                err(format!(
                                    "symbol {:?} lives in a section that is not loaded",
                                    sym.name()
                                ))
                            })?;
                            (Some(b + sym.address()), None)
                        }
                        SymbolSection::Absolute => (Some(sym.address()), None),
                        SymbolSection::Undefined => {
                            let n = base_name(sym.name()?);
                            let ext = if let Some(&slot) = imports.get(n) {
                                Ext::Import(slot)
                            } else if let Some(&a) = orig.get(n) {
                                Ext::Orig(a)
                            } else {
                                return Err(err(format!(
                                    "`{n}` is neither an import nor a known function of {}",
                                    bin.name
                                )));
                            };
                            match ext {
                                Ext::Orig(a) => (Some(a), None),
                                Ext::Import(slot) => (None, Some(slot)),
                            }
                        }
                        other => return Err(err(format!("unsupported symbol section {other:?}"))),
                    }
                }
                _ => return Err(err("unsupported relocation target".into())),
            };
            // The address a direct (non-GOT) reference lands on: imports go through a `jmp [slot]` trampoline.
            let direct = |aux: &mut Aux| match (sym_addr, slot) {
                (Some(a), _) => a as i64,
                (None, Some(slot)) => aux.trampoline(slot) as i64,
                (None, None) => unreachable!("every symbol resolves to an address or a slot"),
            };
            let (value, size): (i64, usize) = match r_type {
                elf::R_X86_64_64 => (direct(&mut aux).wrapping_add(addend), 8),
                elf::R_X86_64_32 | elf::R_X86_64_32S => {
                    let v = direct(&mut aux).wrapping_add(addend);
                    if i32::try_from(v).is_err() && u32::try_from(v).is_err() {
                        return Err(err(format!(
                            "absolute reference {v:#x} does not fit in 32 bits"
                        )));
                    }
                    (v, 4)
                }
                elf::R_X86_64_PC32 | elf::R_X86_64_PLT32 => (
                    direct(&mut aux)
                        .wrapping_add(addend)
                        .wrapping_sub(place as i64),
                    4,
                ),
                elf::R_X86_64_GOTPCREL | elf::R_X86_64_GOTPCRELX | elf::R_X86_64_REX_GOTPCRELX => {
                    let got = match (slot, sym_addr) {
                        (Some(slot), _) => slot,
                        (None, Some(a)) => aux.cell(a),
                        (None, None) => {
                            unreachable!("every symbol resolves to an address or a slot")
                        }
                    };
                    (
                        (got as i64).wrapping_add(addend).wrapping_sub(place as i64),
                        4,
                    )
                }
                other => return Err(err(format!("unsupported relocation type {other}"))),
            };
            let pc_relative = !matches!(
                r_type,
                elf::R_X86_64_64 | elf::R_X86_64_32 | elf::R_X86_64_32S
            );
            if pc_relative && i32::try_from(value).is_err() {
                return Err(err(format!(
                    "relocation at {place:#x} is out of range ({value:#x})"
                )));
            }
            patches.push((place - base, value.to_le_bytes()[..size].to_vec()));
        }
    }
    for (off, bytes) in patches {
        blob[off as usize..off as usize + bytes.len()].copy_from_slice(&bytes);
    }
    blob.resize((aux.base - base) as usize, 0);
    blob.extend_from_slice(&aux.bytes);

    let cand_addr = file
        .symbols()
        .find(|s| s.name() == Ok(func) && !s.is_undefined() && s.kind() == object::SymbolKind::Text)
        .and_then(|s| match s.section() {
            SymbolSection::Section(i) => at.get(&i).map(|b| b + s.address()),
            _ => None,
        })
        .ok_or_else(|| Error::NoSymbol(func.to_owned()))?;

    let mut image =
        Binary::parse(bin.name.clone(), bin.data.clone()).map_err(|e| err(e.to_string()))?;
    let off = image.data.len() as u64;
    image.data.extend_from_slice(&blob);
    image.sections.push(Section {
        name: ".sonda.candidate".into(),
        addr: base,
        size: blob.len() as u64,
        file_range: Some((off, blob.len() as u64)),
        exec: true,
        write: true,
    });
    Ok((image, cand_addr))
}
