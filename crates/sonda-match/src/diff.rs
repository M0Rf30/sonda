use objdiff_core::diff::display::{DiffText, display_row};
use objdiff_core::diff::{self, DiffObjConfig, DiffSide, InstructionDiffKind, InstructionDiffRow};
use objdiff_core::obj::{self, Object, RelocationFlags, SymbolKind};
use object::elf;

use crate::{Error, Result};

/// How one aligned pair of instructions compares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowKind {
    /// Identical, relocations included.
    Match,
    /// Different instruction (or mnemonic).
    Replace,
    /// Only the candidate has it.
    Insert,
    /// Only the original has it.
    Delete,
    /// Same instruction, different operands or relocation target.
    ArgMismatch,
}

/// One line of the side-by-side diff; the text is the instruction as objdiff prints it
/// (`mov       eax, 0x1505`, `call      strlen`, offsets are not included).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// The original's instruction (`None` for [`RowKind::Insert`]).
    pub left: Option<String>,
    /// The candidate's instruction (`None` for [`RowKind::Delete`]).
    pub right: Option<String>,
    pub kind: RowKind,
}

#[derive(Clone, Debug)]
pub struct Report {
    /// 0 – 100; 100 when the two functions are identical instruction for instruction.
    pub percent: f32,
    pub rows: Vec<Row>,
}

/// Diffs the function `func` of two relocatable objects (the original first, e.g.
/// [`Target::object`](crate::Target::object), then the compiled candidate).
pub fn diff(target_obj: &[u8], candidate_obj: &[u8], func: &str) -> Result<Report> {
    let cfg = DiffObjConfig::default();
    let mut left = obj::read::parse(target_obj, &cfg, DiffSide::Target)
        .map_err(|e| Error::Diff(format!("original: {e:#}")))?;
    let mut right = obj::read::parse(candidate_obj, &cfg, DiffSide::Base)
        .map_err(|e| Error::Diff(format!("candidate: {e:#}")))?;
    normalize(&mut left);
    normalize(&mut right);
    let (li, ri) = (function(&left, func)?, function(&right, func)?);
    // Not `diff_objs`: it only pairs symbols whose sections share a name, and gcc puts `main` in `.text.startup`.
    let (ld, rd) = diff::code::diff_code(&left, &right, li, ri, &cfg)
        .map_err(|e| Error::Diff(format!("{e:#}")))?;
    let (ld, rd) = (&ld, &rd);
    let rows = ld
        .instruction_rows
        .iter()
        .zip(&rd.instruction_rows)
        .map(|(l, r)| {
            let (lt, rt) = (render(&left, li, l, &cfg)?, render(&right, ri, r, &cfg)?);
            let kind = match (&lt, &rt) {
                (Some(_), None) => RowKind::Delete,
                (None, Some(_)) => RowKind::Insert,
                _ => kind_of(l.kind),
            };
            Ok(Row {
                left: lt,
                right: rt,
                kind,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Report {
        percent: ld.match_percent.unwrap_or(0.0),
        rows,
    })
}

/// Makes the two objects comparable the way sonda emits the original:
/// - relocations against `-ffunction-sections` section symbols (`.text.foo`) go to the function `foo`
///   (objdiff only does that when the addend is a plain offset, not the `-4` of a rel32 branch);
/// - `R_X86_64_PLT32` becomes `R_X86_64_PC32`, which gcc uses for calls inside the object and the only
///   one of the two objdiff knows how to print as an operand.
fn normalize(obj: &mut Object) {
    let owner: Vec<Option<usize>> = (0..obj.sections.len())
        .map(|si| {
            let mut own = obj
                .symbols
                .iter()
                .enumerate()
                .filter(|(_, s)| s.section == Some(si) && s.kind != SymbolKind::Section);
            match (own.next(), own.next()) {
                (Some((i, s)), None) if s.address == 0 => Some(i),
                _ => None,
            }
        })
        .collect();
    let by_section: Vec<Option<usize>> = obj
        .symbols
        .iter()
        .map(|s| {
            if s.kind == SymbolKind::Section {
                s.section.and_then(|si| owner[si])
            } else {
                None
            }
        })
        .collect();
    for sec in &mut obj.sections {
        for r in &mut sec.relocations {
            if let Some(Some(sym)) = by_section.get(r.target_symbol) {
                r.target_symbol = *sym;
            }
            if r.flags == RelocationFlags::Elf(elf::R_X86_64_PLT32.0) {
                r.flags = RelocationFlags::Elf(elf::R_X86_64_PC32.0);
            }
        }
    }
}

fn function(obj: &Object, name: &str) -> Result<usize> {
    obj.symbols
        .iter()
        .position(|s| s.name == name && s.kind == SymbolKind::Function && s.section.is_some())
        .ok_or_else(|| Error::NoSymbol(name.to_owned()))
}

fn kind_of(k: InstructionDiffKind) -> RowKind {
    match k {
        InstructionDiffKind::None => RowKind::Match,
        InstructionDiffKind::OpMismatch | InstructionDiffKind::Replace => RowKind::Replace,
        InstructionDiffKind::ArgMismatch => RowKind::ArgMismatch,
        InstructionDiffKind::Insert => RowKind::Insert,
        InstructionDiffKind::Delete => RowKind::Delete,
    }
}

/// The row's instruction as text; `None` for the empty rows objdiff inserts opposite a missing instruction.
fn render(
    obj: &Object,
    sym: usize,
    row: &InstructionDiffRow,
    cfg: &DiffObjConfig,
) -> Result<Option<String>> {
    if row.ins_ref.is_none() {
        return Ok(None);
    }
    let mut s = String::new();
    display_row(obj, sym, row, cfg, |seg| {
        match seg.text {
            DiffText::Basic(t) => s.push_str(t),
            DiffText::Opcode(m, _) => {
                s.push_str(m);
                let pad = (seg.pad_to as usize).saturating_sub(m.len());
                s.extend(std::iter::repeat_n(' ', pad));
            }
            DiffText::Argument(a) => s.push_str(&a.to_string()),
            DiffText::BranchDest(a) => s.push_str(&format!("{a:#x}")),
            DiffText::Symbol(sym) => s.push_str(&sym.name),
            DiffText::Addend(a) if a < 0 => s.push_str(&format!("-{:#x}", a.unsigned_abs())),
            DiffText::Addend(a) => s.push_str(&format!("+{a:#x}")),
            DiffText::Spacing(n) if !s.is_empty() => s.extend(std::iter::repeat_n(' ', n as usize)),
            DiffText::Spacing(_) => {}
            DiffText::Line(_) | DiffText::Address(_) | DiffText::BranchArrow(_) | DiffText::Eol => {
            }
        }
        Ok(())
    })
    .map_err(|e| Error::Diff(format!("{e:#}")))?;
    Ok(Some(s.trim().to_owned()))
}
