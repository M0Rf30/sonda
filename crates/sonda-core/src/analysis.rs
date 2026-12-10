//! Function discovery, listing, cross-references and strings.
//!
//! Functions start at the entry point, `.init`/`.fini`, the `init_array`/`fini_array`
//! pointers, `main` (the first argument passed to `__libc_start_main`), PLT entries and every
//! direct call target found by following control flow from those. A function runs up to the
//! next function start or the end of its section, the same convention as Kuna's inventory.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use iced_x86::{Mnemonic, Register};

use crate::arm64;
use crate::binary::{Arch, Binary, Section};
use crate::cfg::{self, Block};
use crate::disasm::{self, Decoded, Flow, Insn, Printer};

/// Imports after which execution never continues.
const NORETURN: &[&str] = &[
    "__stack_chk_fail",
    "exit",
    "_exit",
    "abort",
    "__assert_fail",
    "__libc_start_main",
    "__cxa_throw",
    "longjmp",
    "__longjmp_chk",
    "err",
    "errx",
    "pthread_exit",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FunctionKind {
    Code,
    /// PLT stub of an imported function.
    Import,
    /// Linker-made trampoline (the PLT header).
    Thunk,
}

#[derive(Clone, Debug)]
pub struct Function {
    pub addr: u64,
    pub size: u64,
    pub name: String,
    pub kind: FunctionKind,
    /// The function's bytes decoded linearly, padding included (as objdump shows them).
    pub insns: Vec<Insn>,
    /// Basic blocks in address order; see [`cfg`](crate::cfg).
    pub blocks: Vec<Block>,
}

impl Function {
    pub fn end(&self) -> u64 {
        self.addr + self.size
    }

    pub fn contains(&self, addr: u64) -> bool {
        (self.addr..self.end()).contains(&addr)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XrefKind {
    Call,
    Jump,
    /// An rip-relative memory operand or `lea`; on AArch64 `adr`, literal loads and the
    /// `add`/load/store that completes an `adrp`.
    Data,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Xref {
    pub from: u64,
    pub to: u64,
    pub kind: XrefKind,
}

#[derive(Clone, Debug)]
pub struct StringLit {
    pub addr: u64,
    pub text: String,
}

pub struct Analysis {
    pub functions: Vec<Function>,
    /// Every name sonda shows: functions, `loc_` labels, GOT slots, strings.
    pub names: Arc<BTreeMap<u64, String>>,
    /// Sorted by `to`, then `from`.
    pub xrefs: Vec<Xref>,
    pub strings: Vec<StringLit>,
}

impl Analysis {
    pub fn run(bin: &Binary) -> Self {
        Self::run_seeded(bin, &[], &BTreeMap::new())
    }

    /// Re-analyses `bin` (after a patch, or with new names), keeping every code function
    /// `previous` knew: code that a patch made unreachable is still code. `names` replace
    /// sonda's own names (symbols from debug info, signatures, the user) and add functions
    /// at addresses analysis hadn't found.
    pub fn rerun(bin: &Binary, previous: &Analysis, names: &BTreeMap<u64, String>) -> Self {
        let seeds: Vec<(u64, String)> = previous
            .functions
            .iter()
            .filter(|f| f.kind == FunctionKind::Code)
            .map(|f| (f.addr, f.name.clone()))
            .collect();
        Self::run_seeded(bin, &seeds, names)
    }

    fn run_seeded(bin: &Binary, seeds: &[(u64, String)], names: &BTreeMap<u64, String>) -> Self {
        let mut starts: BTreeMap<u64, (String, FunctionKind)> = BTreeMap::new();
        plt_entries(bin, &mut starts);
        let mut roots = roots(bin, &starts);
        roots.extend(seeds.iter().cloned());
        roots.retain(|(addr, _)| is_code(bin, *addr));
        for (addr, name) in &roots {
            starts
                .entry(*addr)
                .or_insert((name.clone(), FunctionKind::Code));
        }
        let noreturn: BTreeSet<u64> = starts
            .iter()
            .filter(|(_, (n, k))| *k == FunctionKind::Import && NORETURN.contains(&n.as_str()))
            .map(|(&a, _)| a)
            .chain(
                bin.got_slots
                    .iter()
                    .filter(|(_, n)| NORETURN.contains(&n.as_str()))
                    .map(|(&a, _)| a),
            )
            .collect();

        // Follow control flow from every root, adding direct call targets as functions.
        let mut work: Vec<u64> = roots.iter().map(|(a, _)| *a).collect();
        let mut seen = BTreeSet::new();
        while let Some(addr) = work.pop() {
            for target in call_targets(bin, addr, &noreturn, &mut seen) {
                if is_code(bin, target) && !starts.contains_key(&target) {
                    starts.insert(target, (format!("sub_{target:x}"), FunctionKind::Code));
                    work.push(target);
                }
            }
        }

        for (&addr, name) in names {
            if is_code(bin, addr) {
                starts
                    .entry(addr)
                    .or_insert_with(|| (String::new(), FunctionKind::Code))
                    .0 = name.clone();
            }
        }
        let bounds = bounds(bin, &starts);
        let raw: Vec<(u64, u64, Vec<Decoded>)> = bounds
            .iter()
            .map(|&(addr, end)| {
                let bytes = bin
                    .bytes_at(addr)
                    .map_or(&[][..], |b| &b[..(end - addr) as usize]);
                (
                    addr,
                    end,
                    disasm::decode_listing(bin, bytes, addr).collect(),
                )
            })
            .collect();

        let built: Vec<cfg::Built> = raw
            .iter()
            .map(|(_, _, insns)| cfg::build(bin, insns, &noreturn))
            .collect();

        let mut names: BTreeMap<u64, String> = BTreeMap::new();
        for (&a, (n, _)) in &starts {
            names.insert(a, n.clone());
        }
        for (&slot, n) in bin.jump_slots.iter().chain(&bin.got_slots) {
            names.insert(slot, format!("{n}@got"));
        }
        let strings = strings(bin);
        let mut taken: HashSet<String> = names.values().cloned().collect();
        for s in &strings {
            names
                .entry(s.addr)
                .or_insert_with(|| unique_name(string_name(&s.text), &mut taken));
        }
        let mut xrefs = Vec::new();
        for ((addr, end, insns), built) in raw.iter().zip(&built) {
            for &(from, ref targets) in &built.switches {
                for &t in targets {
                    xrefs.push(Xref {
                        from,
                        to: t,
                        kind: XrefKind::Jump,
                    });
                    names.entry(t).or_insert_with(|| format!("loc_{t:x}"));
                }
            }
            for i in insns {
                if let Some(t) = i.flow.target() {
                    let kind = if matches!(i.flow, Flow::Call(_)) {
                        XrefKind::Call
                    } else {
                        XrefKind::Jump
                    };
                    xrefs.push(Xref {
                        from: i.ip,
                        to: t,
                        kind,
                    });
                    if kind == XrefKind::Jump && (*addr..*end).contains(&t) && t != *addr {
                        names.entry(t).or_insert_with(|| format!("loc_{t:x}"));
                    }
                }
                if let Some(m) = i.mem_ref {
                    xrefs.push(Xref {
                        from: i.ip,
                        to: m,
                        kind: XrefKind::Data,
                    });
                }
            }
        }
        xrefs.sort_by_key(|x| (x.to, x.from));

        let names = Arc::new(names);
        let mut printer = Printer::new(names.clone());
        let functions = raw
            .into_iter()
            .zip(built)
            .map(|((addr, end, insns), built)| {
                let bytes = bin.bytes_at(addr).unwrap_or(&[]);
                let (name, kind) = starts[&addr].clone();
                let insns = insns
                    .iter()
                    .map(|i| printer.insn(i, &bytes[(i.ip - addr) as usize..]))
                    .collect();
                Function {
                    addr,
                    size: end - addr,
                    name,
                    kind,
                    insns,
                    blocks: built.blocks,
                }
            })
            .collect();
        Self {
            functions,
            names,
            xrefs,
            strings,
        }
    }

    pub fn function(&self, name: &str) -> Option<&Function> {
        self.functions.iter().find(|f| f.name == name)
    }

    pub fn function_at(&self, addr: u64) -> Option<&Function> {
        let ix = self
            .functions
            .binary_search_by_key(&addr, |f| f.addr)
            .ok()?;
        Some(&self.functions[ix])
    }

    pub fn function_containing(&self, addr: u64) -> Option<&Function> {
        let ix = self
            .functions
            .partition_point(|f| f.addr <= addr)
            .checked_sub(1)?;
        Some(&self.functions[ix]).filter(|f| f.contains(addr))
    }

    /// References to `addr`.
    pub fn xrefs_to(&self, addr: u64) -> &[Xref] {
        let lo = self.xrefs.partition_point(|x| x.to < addr);
        let hi = self.xrefs.partition_point(|x| x.to <= addr);
        &self.xrefs[lo..hi]
    }
}

/// Whether `addr` is in a section of instructions that the file holds.
fn is_code(bin: &Binary, addr: u64) -> bool {
    bin.section_at(addr).is_some_and(Section::is_code)
}

/// PLT entries whose jump goes through a `JUMP_SLOT` or (`.plt.got`) a `GLOB_DAT` slot: imports;
/// the `.plt` header: a thunk.
fn plt_entries(bin: &Binary, starts: &mut BTreeMap<u64, (String, FunctionKind)>) {
    for s in bin
        .sections
        .iter()
        .filter(|s| s.exec && s.name.starts_with(".plt"))
    {
        let entries = match bin.arch {
            Arch::X86_64 => x86_plt_entries(bin, s),
            Arch::Aarch64 => arm64::plt_entries(bin, bin.section_bytes(s), s.addr),
        };
        for (entry, name) in entries {
            starts.entry(entry).or_insert((name, FunctionKind::Import));
        }
        if s.name == ".plt" && !starts.contains_key(&s.addr) {
            starts.insert(s.addr, (format!("sub_{:x}", s.addr), FunctionKind::Thunk));
        }
    }
}

/// `(entry, imported name)` for each x86-64 PLT stub in `s`.
fn x86_plt_entries(bin: &Binary, s: &Section) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut endbr = None;
    for i in disasm::decode_x86(bin.section_bytes(s), s.addr) {
        let slot = match disasm::flow_of(&i) {
            Flow::Jump(None) => disasm::mem_ref_of(&i),
            _ => None,
        };
        // With IBT the stub starts with an endbr64 right before the jump. Stub sizes differ
        // (16 bytes in `.plt`, 8 or 16 in `.plt.got`), so the entry is found from its content.
        let entry = endbr
            .take()
            .filter(|&at| at + 4 == i.ip())
            .unwrap_or(i.ip());
        if i.mnemonic() == Mnemonic::Endbr64 {
            endbr = Some(i.ip());
        }
        let Some(name) = slot.and_then(|slot| {
            bin.jump_slots
                .get(&slot)
                .or_else(|| bin.got_slots.get(&slot))
        }) else {
            continue;
        };
        out.push((entry, name.clone()));
    }
    out
}

/// Code the loader or libc calls into, with Kuna's names for them.
fn roots(bin: &Binary, starts: &BTreeMap<u64, (String, FunctionKind)>) -> Vec<(u64, String)> {
    let mut roots = Vec::new();
    if let Some(s) = bin.section(".init") {
        roots.push((s.addr, "_DT_INIT".to_owned()));
    }
    if let Some(s) = bin.section(".fini") {
        roots.push((s.addr, "_DT_FINI".to_owned()));
    }
    for (section, prefix) in [(".init_array", "_INIT_"), (".fini_array", "_FINI_")] {
        let Some(s) = bin.section(section) else {
            continue;
        };
        let mut n = 0;
        for slot in (s.addr..s.end()).step_by(8) {
            if let Some(p) = bin.pointer_at(slot).filter(|&p| p != 0 && p != u64::MAX) {
                roots.push((p, format!("{prefix}{n}")));
                n += 1;
            }
        }
    }
    if let Some(main) = find_main(bin, starts) {
        roots.push((main, "main".to_owned()));
    }
    if bin.entry != 0 {
        roots.push((bin.entry, format!("sub_{:x}", bin.entry)));
    }
    roots
}

/// `main` is the first argument (`rdi`, `x0`) of the entry point's call to `__libc_start_main`.
fn find_main(bin: &Binary, starts: &BTreeMap<u64, (String, FunctionKind)>) -> Option<u64> {
    if bin.arch == Arch::Aarch64 {
        let is_start_main = |a| {
            starts
                .get(&a)
                .is_some_and(|(n, k)| *k == FunctionKind::Import && n == "__libc_start_main")
        };
        return arm64::find_main(bin, is_start_main);
    }
    let bytes = bin.bytes_at(bin.entry)?;
    let mut rdi = None;
    for i in disasm::decode_x86(&bytes[..bytes.len().min(256)], bin.entry) {
        if let Some(v) = disasm::address_into(&i, Register::RDI) {
            rdi = Some(v);
        }
        if let Flow::Call(_) = disasm::flow_of(&i) {
            let via_got = disasm::mem_ref_of(&i).and_then(|slot| bin.got_slots.get(&slot));
            return via_got.filter(|n| *n == "__libc_start_main").and(rdi);
        }
    }
    None
}

/// Direct call targets reachable from `start`, following jumps and branches.
fn call_targets(
    bin: &Binary,
    start: u64,
    noreturn: &BTreeSet<u64>,
    seen: &mut BTreeSet<u64>,
) -> Vec<u64> {
    let mut calls = Vec::new();
    let mut work = vec![start];
    while let Some(block) = work.pop() {
        if !seen.insert(block) {
            continue;
        }
        let Some(section) = bin.section_at(block).filter(|s| s.exec) else {
            continue;
        };
        let Some(bytes) = bin.bytes_at(block) else {
            continue;
        };
        let len = (section.end() - block) as usize;
        for i in disasm::decode(bin, &bytes[..len.min(bytes.len())], block) {
            match i.flow {
                Flow::Call(t) => {
                    calls.extend(t);
                    let target_slot = t.or(i.mem_ref);
                    if target_slot.is_some_and(|a| noreturn.contains(&a)) {
                        break;
                    }
                }
                Flow::Branch(t) => work.push(t),
                Flow::Jump(t) => {
                    work.extend(t);
                    break;
                }
                Flow::Return | Flow::Stop => break,
                Flow::Next => {}
            }
            if i.next_ip() != block && seen.contains(&i.next_ip()) {
                break;
            }
        }
    }
    calls
}

/// `(start, end)` of each function: up to the next start or the end of its section.
fn bounds(bin: &Binary, starts: &BTreeMap<u64, (String, FunctionKind)>) -> Vec<(u64, u64)> {
    let addrs: Vec<u64> = starts.keys().copied().collect();
    addrs
        .iter()
        .enumerate()
        .filter_map(|(ix, &a)| {
            let section: &Section = bin.section_at(a)?;
            let next = addrs
                .get(ix + 1)
                .copied()
                .filter(|&n| n < section.end())
                .unwrap_or(section.end());
            Some((a, next))
        })
        .collect()
}

/// NUL-terminated printable ASCII runs of four or more bytes in read-only data.
fn strings(bin: &Binary) -> Vec<StringLit> {
    let mut out = Vec::new();
    for s in bin.sections.iter().filter(|s| !s.exec && !s.write) {
        let bytes = bin.section_bytes(s);
        let mut start = 0;
        for (i, &b) in bytes.iter().enumerate() {
            let printable = (0x20..0x7f).contains(&b) || b == b'\t' || b == b'\n';
            if printable {
                continue;
            }
            if b == 0 && i - start >= 4 {
                let text = String::from_utf8_lossy(&bytes[start..i]).into_owned();
                out.push(StringLit {
                    addr: s.addr + start as u64,
                    text,
                });
            }
            start = i + 1;
        }
    }
    out
}

/// `name`, or `name_1`, `name_2`, ... when `taken` has it already; the result is added to `taken`.
fn unique_name(name: String, taken: &mut HashSet<String>) -> String {
    let mut candidate = name.clone();
    let mut n = 0;
    while !taken.insert(candidate.clone()) {
        n += 1;
        candidate = format!("{name}_{n}");
    }
    candidate
}

/// IDA-style data name of a string: `"invalid key (%d)\n"` → `aInvalidKeyD`.
fn string_name(text: &str) -> String {
    let mut name = String::from("a");
    for word in text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
    {
        let mut chars = word.chars();
        if let Some(first) = chars.next() {
            name.push(first.to_ascii_uppercase());
            name.extend(chars);
        }
        if name.len() >= 24 {
            break;
        }
    }
    name
}

#[cfg(test)]
mod tests {
    use super::string_name;

    #[test]
    fn string_names() {
        assert_eq!(string_name("invalid key (%d)\n"), "aInvalidKeyD");
        assert_eq!(string_name("%s"), "aS");
    }
}
