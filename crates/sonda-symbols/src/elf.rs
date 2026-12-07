//! Build-ids, function symbols and DWARF prototypes out of an ELF file (a binary or its debug
//! file, which carries the same `.symtab` plus `.debug_*`).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

use gimli::{AttributeValue, DwAt, DwTag, EndianSlice, RunTimeEndian, UnitOffset};
use object::{Object, ObjectSection, ObjectSymbol, SymbolKind};

use crate::{Result, Sym, SymbolSource, Symbols};

type Slice<'a> = EndianSlice<'a, RunTimeEndian>;
type Unit<'a> = gimli::UnitRef<'a, Slice<'a>>;

/// The `NT_GNU_BUILD_ID` note bytes.
pub fn build_id(data: &[u8]) -> Result<Option<Vec<u8>>> {
    let file = object::File::parse(data)?;
    Ok(file.build_id()?.map(<[u8]>::to_vec))
}

/// The build-id as lowercase hex, as `readelf -n` and debuginfod print it.
pub fn build_id_hex(data: &[u8]) -> Result<Option<String>> {
    Ok(build_id(data)?.map(|id| {
        id.iter().fold(String::with_capacity(id.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }))
}

/// `/usr/lib/debug/.build-id/xx/rest.debug`, where distributions put split debug files.
pub fn local_debug_path(build_id_hex: &str) -> Option<PathBuf> {
    // A one-byte id would leave nothing for the file name.
    let (dir, rest) = build_id_hex.split_at_checked(2).filter(|(_, rest)| !rest.is_empty())?;
    Some(PathBuf::from(format!("/usr/lib/debug/.build-id/{dir}/{rest}.debug")))
}

/// Function symbols of an ELF file, demangled, plus DWARF prototypes when it has `.debug_info`.
pub fn extract(data: &[u8], source: SymbolSource) -> Result<Symbols> {
    let file = object::File::parse(data)?;
    let mut functions: BTreeMap<u64, Sym> = elf_functions(&file)
        .into_iter()
        .map(|(addr, (name, size))| (addr, Sym { name, size, prototype: None, source: source.clone() }))
        .collect();

    if file.section_by_name(".debug_info").is_some() {
        match dwarf_functions(&file) {
            Ok(found) => {
                for (addr, f) in found {
                    let sym = functions.entry(addr).or_insert_with(|| Sym {
                        name: f.name.clone(),
                        size: f.size,
                        prototype: None,
                        source: source.clone(),
                    });
                    if sym.size == 0 {
                        sym.size = f.size;
                    }
                    sym.prototype = Some(f.prototype);
                }
            }
            // Symbols are still useful when the DWARF is damaged or uses something unsupported.
            Err(e) => log::warn!("DWARF unreadable, prototypes skipped: {e}"),
        }
    }
    Ok(Symbols { functions })
}

pub(crate) fn demangle(name: &str) -> String {
    if let Ok(d) = rustc_demangle::try_demangle(name) {
        return format!("{d:#}");
    }
    if name.starts_with("_Z")
        && let Some(d) = cpp_demangle::Symbol::new(name).ok().and_then(|s| s.demangle().ok())
    {
        return d;
    }
    name.to_owned()
}

/// Defined function symbols of `.symtab` and `.dynsym`: address to (demangled name, size).
fn elf_functions(file: &object::File) -> BTreeMap<u64, (String, u64)> {
    let mut out: BTreeMap<u64, (String, u64, bool)> = BTreeMap::new();
    for sym in file.symbols().chain(file.dynamic_symbols()) {
        if sym.kind() != SymbolKind::Text || sym.is_undefined() || sym.address() == 0 {
            continue;
        }
        let Ok(name) = sym.name() else { continue };
        if name.is_empty() {
            continue;
        }
        let global = sym.is_global();
        match out.get(&sym.address()) {
            // Aliases share an address: keep the first, unless a later one is global or sized
            // where the first isn't.
            Some((_, size, was_global)) if (*was_global || !global) && (*size != 0 || sym.size() == 0) => {}
            _ => {
                out.insert(sym.address(), (demangle(name), sym.size(), global));
            }
        }
    }
    out.into_iter().map(|(addr, (name, size, _))| (addr, (name, size))).collect()
}

struct DwarfFn {
    name: String,
    size: u64,
    prototype: String,
}

fn dwarf_functions(file: &object::File) -> Result<BTreeMap<u64, DwarfFn>> {
    let endian = if file.is_little_endian() { RunTimeEndian::Little } else { RunTimeEndian::Big };
    let owned: gimli::DwarfSections<Cow<[u8]>> = gimli::DwarfSections::load(|id| -> Result<Cow<[u8]>> {
        Ok(match file.section_by_name(id.name()) {
            Some(s) => s.uncompressed_data()?,
            None => Cow::Borrowed(&[]),
        })
    })?;
    let dwarf = owned.borrow(|s| EndianSlice::new(s, endian));

    let mut out = BTreeMap::new();
    let mut units = dwarf.units();
    while let Some(header) = units.next()? {
        let unit = dwarf.unit(header)?;
        let u = unit.unit_ref(&dwarf);
        let mut cursor = u.entries();
        while let Some(entry) = cursor.next_dfs()? {
            if entry.tag() != gimli::DW_TAG_subprogram {
                continue;
            }
            if let Some((addr, f)) = subprogram(u, entry.offset())? {
                out.entry(addr).or_insert(f);
            }
        }
    }
    Ok(out)
}

/// The attribute on the entry itself or, following `DW_AT_specification` /
/// `DW_AT_abstract_origin` (out-of-line definitions of C++ members and inlined functions), on
/// the entry it refers to.
fn attr_of<'a>(u: Unit<'a>, mut off: UnitOffset<usize>, at: DwAt) -> Result<Option<AttributeValue<Slice<'a>>>> {
    for _ in 0..4 {
        let e = u.entry(off)?;
        if let Some(v) = e.attr_value(at) {
            return Ok(Some(v));
        }
        let next = [gimli::DW_AT_specification, gimli::DW_AT_abstract_origin]
            .into_iter()
            .find_map(|r| e.attr_value(r));
        match next {
            Some(AttributeValue::UnitRef(o)) => off = o,
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn name_of<'a>(u: Unit<'a>, off: UnitOffset<usize>, at: DwAt) -> Result<Option<String>> {
    match attr_of(u, off, at)? {
        Some(v) => Ok(Some(u.attr_string(v)?.to_string_lossy().into_owned())),
        None => Ok(None),
    }
}

fn subprogram(u: Unit, off: UnitOffset<usize>) -> Result<Option<(u64, DwarfFn)>> {
    let e = u.entry(off)?;
    if e.attr_value(gimli::DW_AT_declaration).is_some() {
        return Ok(None);
    }
    let Some(low) = e.attr_value(gimli::DW_AT_low_pc).map(|v| u.attr_address(v)).transpose()?.flatten() else {
        return Ok(None);
    };
    if low == 0 {
        // Discarded by the linker.
        return Ok(None);
    }
    let size = match e.attr_value(gimli::DW_AT_high_pc) {
        Some(AttributeValue::Udata(n)) => n,
        Some(v @ (AttributeValue::Addr(_) | AttributeValue::DebugAddrIndex(_))) => {
            u.attr_address(v)?.map_or(0, |end| end.saturating_sub(low))
        }
        _ => 0,
    };
    let Some(plain) = name_of(u, off, gimli::DW_AT_name)? else { return Ok(None) };
    let name = match name_of(u, off, gimli::DW_AT_linkage_name)? {
        Some(linkage) => demangle(&linkage),
        None => plain.clone(),
    };

    let ret = match attr_of(u, off, gimli::DW_AT_type)? {
        Some(AttributeValue::UnitRef(t)) => type_name(u, Some(t), 0)?,
        _ => "void".to_owned(),
    };
    let mut params = Vec::new();
    let mut variadic = false;
    let mut tree = u.entries_tree(Some(off))?;
    let root = tree.root()?;
    let mut children = root.children();
    while let Some(child) = children.next()? {
        let ce = child.entry();
        match ce.tag() {
            gimli::DW_TAG_formal_parameter => {
                let ty = match attr_of(u, ce.offset(), gimli::DW_AT_type)? {
                    Some(AttributeValue::UnitRef(t)) => type_name(u, Some(t), 0)?,
                    _ => "int".to_owned(),
                };
                let pname = name_of(u, ce.offset(), gimli::DW_AT_name)?;
                params.push(declare(&ty, pname.as_deref().unwrap_or("")));
            }
            gimli::DW_TAG_unspecified_parameters => variadic = true,
            _ => {}
        }
    }
    if variadic {
        params.push("...".to_owned());
    }
    if params.is_empty() {
        params.push("void".to_owned());
    }
    let prototype = format!("{}({})", declare(&ret, &plain), params.join(", "));
    Ok(Some((low, DwarfFn { name, size, prototype })))
}

/// `char *` + `s` is `char *s`, `int` + `n` is `int n`; an empty name leaves just the type.
pub(crate) fn declare(ty: &str, name: &str) -> String {
    if name.is_empty() {
        return ty.to_owned();
    }
    // The name goes inside a function pointer's `(*)` and before an array's `[n]`.
    if ty.contains("(*)") {
        return ty.replacen("(*)", &format!("(*{name})"), 1);
    }
    match (ty.find('['), ty.ends_with('*')) {
        (Some(at), _) if ty.ends_with(']') => format!("{} {name}{}", &ty[..at], &ty[at..]),
        (_, true) => format!("{ty}{name}"),
        _ => format!("{ty} {name}"),
    }
}

const MAX_TYPE_DEPTH: u32 = 8;

fn type_name(u: Unit, off: Option<UnitOffset<usize>>, depth: u32) -> Result<String> {
    let Some(off) = off else { return Ok("void".to_owned()) };
    if depth > MAX_TYPE_DEPTH {
        return Ok("...".to_owned());
    }
    let e = u.entry(off)?;
    let tag: DwTag = e.tag();
    let inner = |depth| -> Result<(String, Option<DwTag>)> {
        match attr_of(u, off, gimli::DW_AT_type)? {
            Some(AttributeValue::UnitRef(t)) => Ok((type_name(u, Some(t), depth)?, Some(u.entry(t)?.tag()))),
            _ => Ok(("void".to_owned(), None)),
        }
    };
    let named = |kw: &str| -> Result<String> {
        Ok(match name_of(u, off, gimli::DW_AT_name)? {
            Some(n) => format!("{kw}{n}"),
            None => format!("{}{{...}}", kw),
        })
    };
    Ok(match tag {
        gimli::DW_TAG_base_type | gimli::DW_TAG_typedef | gimli::DW_TAG_unspecified_type => {
            // A typedef is named even when the DIE's own type is what it aliases.
            name_of(u, off, gimli::DW_AT_name)?.unwrap_or_else(|| "?".to_owned())
        }
        gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type => named("struct ")?,
        gimli::DW_TAG_union_type => named("union ")?,
        gimli::DW_TAG_enumeration_type => named("enum ")?,
        gimli::DW_TAG_pointer_type | gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type => {
            let star = if tag == gimli::DW_TAG_pointer_type { "*" } else { "&" };
            let (t, inner_tag) = inner(depth + 1)?;
            if inner_tag == Some(gimli::DW_TAG_subroutine_type) {
                // `ret (params)` -> `ret (*)(params)`
                match t.split_once(" (") {
                    Some((ret, params)) => format!("{ret} ({star})({params}"),
                    None => format!("{t}{star}"),
                }
            } else if t.ends_with('*') || t.ends_with('&') {
                format!("{t}{star}")
            } else {
                format!("{t} {star}")
            }
        }
        gimli::DW_TAG_const_type | gimli::DW_TAG_volatile_type | gimli::DW_TAG_restrict_type | gimli::DW_TAG_atomic_type => {
            let kw = match tag {
                gimli::DW_TAG_const_type => "const",
                gimli::DW_TAG_volatile_type => "volatile",
                gimli::DW_TAG_restrict_type => "restrict",
                _ => "_Atomic",
            };
            let (t, _) = inner(depth + 1)?;
            if t.ends_with('*') || t.ends_with('&') { format!("{t} {kw}") } else { format!("{kw} {t}") }
        }
        gimli::DW_TAG_array_type => {
            let (t, _) = inner(depth + 1)?;
            let mut dims = String::new();
            let mut tree = u.entries_tree(Some(off))?;
            let mut children = tree.root()?.children();
            while let Some(child) = children.next()? {
                let ce = child.entry();
                if ce.tag() != gimli::DW_TAG_subrange_type {
                    continue;
                }
                let len = match (ce.attr_value(gimli::DW_AT_count), ce.attr_value(gimli::DW_AT_upper_bound)) {
                    (Some(c), _) => c.udata_value(),
                    (None, Some(ub)) => ub.udata_value().map(|n| n + 1),
                    _ => None,
                };
                match len {
                    Some(n) => {
                        let _ = write!(dims, "[{n}]");
                    }
                    None => dims.push_str("[]"),
                }
            }
            if dims.is_empty() { dims.push_str("[]") }
            format!("{t}{dims}")
        }
        gimli::DW_TAG_subroutine_type => {
            let (ret, _) = inner(depth + 1)?;
            let mut params = Vec::new();
            let mut tree = u.entries_tree(Some(off))?;
            let mut children = tree.root()?.children();
            while let Some(child) = children.next()? {
                let ce = child.entry();
                match (ce.tag(), ce.attr_value(gimli::DW_AT_type)) {
                    (gimli::DW_TAG_formal_parameter, Some(AttributeValue::UnitRef(t))) => {
                        params.push(type_name(u, Some(t), depth + 1)?)
                    }
                    (gimli::DW_TAG_unspecified_parameters, _) => params.push("...".to_owned()),
                    _ => {}
                }
            }
            if params.is_empty() {
                params.push("void".to_owned());
            }
            format!("{ret} ({})", params.join(", "))
        }
        _ => inner(depth + 1)?.0,
    })
}
