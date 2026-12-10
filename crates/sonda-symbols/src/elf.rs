//! Build-ids, function symbols and DWARF prototypes out of an ELF file (a binary or its debug
//! file, which carries the same `.symtab` plus `.debug_*`).

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use gimli::{
    AttributeValue, DebugInfoOffset, DwAt, DwTag, EndianSlice, RunTimeEndian, UnitOffset, UnitType,
};
use object::{Object, ObjectSection, ObjectSymbol, SymbolKind};

use crate::{Result, Sym, SymbolSource, Symbols};

type Slice<'a> = EndianSlice<'a, RunTimeEndian>;

/// The `NT_GNU_BUILD_ID` note bytes.
pub fn build_id(data: &[u8]) -> Result<Option<Vec<u8>>> {
    let file = object::File::parse(data)?;
    Ok(file.build_id()?.map(<[u8]>::to_vec))
}

/// The build-id as lowercase hex, as `readelf -n` and debuginfod print it.
pub fn build_id_hex(data: &[u8]) -> Result<Option<String>> {
    Ok(build_id(data)?.map(|id| hex(&id)))
}

/// `/usr/lib/debug/.build-id/xx/rest.debug`, where distributions put split debug files.
pub fn local_debug_path(build_id_hex: &str) -> Option<PathBuf> {
    local_debug_path_in(Path::new(DEBUG_DIR), build_id_hex)
}

/// Where the distributions put debug files.
pub const DEBUG_DIR: &str = "/usr/lib/debug";

/// `<debug_dir>/.build-id/xx/rest.debug`.
pub fn local_debug_path_in(debug_dir: &Path, build_id_hex: &str) -> Option<PathBuf> {
    // A one-byte id would leave nothing for the file name.
    let (dir, rest) = build_id_hex
        .split_at_checked(2)
        .filter(|(_, rest)| !rest.is_empty())?;
    Some(
        debug_dir
            .join(".build-id")
            .join(dir)
            .join(format!("{rest}.debug")),
    )
}

/// The largest debug file read into memory.
const MAX_DEBUG_FILE: u64 = 4 << 30;

/// A regular file's contents, refusing devices, FIFOs and anything over [`MAX_DEBUG_FILE`].
pub(crate) fn read_debug_file(path: &Path) -> std::io::Result<Vec<u8>> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() || meta.len() > MAX_DEBUG_FILE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file of sane size",
        ));
    }
    std::fs::read(path)
}

/// Whether `data` is an ELF file carrying exactly this build-id.
pub(crate) fn has_build_id(data: &[u8], id_hex: &str) -> bool {
    build_id_hex(data)
        .ok()
        .flatten()
        .is_some_and(|id| id == id_hex)
}

/// Whether the file has a `.symtab`, i.e. was not stripped (`.dynsym` alone lists only exports).
pub fn has_symtab(data: &[u8]) -> Result<bool> {
    Ok(object::File::parse(data)?.symbols().next().is_some())
}

/// The supplementary file a `dwz`-compressed debug file refers to with `.gnu_debugaltlink`:
/// shared DWARF types and strings live there.
#[derive(Clone, Debug)]
pub struct AltLink {
    /// The path recorded in the file.
    pub path: PathBuf,
    pub build_id: Vec<u8>,
}

/// Reads an [`AltLink`] from the local debug directory: by build-id, else by the recorded path
/// when it lies under `/usr/lib/debug`. The path comes from an untrusted file, hence the limits.
pub fn local_alt(link: &AltLink) -> Option<Vec<u8>> {
    local_alt_in(Path::new(DEBUG_DIR), link)
}

/// [`local_alt`] in another debug directory.
pub fn local_alt_in(debug_dir: &Path, link: &AltLink) -> Option<Vec<u8>> {
    let by_id = local_debug_path_in(debug_dir, &hex(&link.build_id));
    let by_path = Some(link.path.clone())
        .filter(|p| p.starts_with(debug_dir) && !p.components().any(|c| c == Component::ParentDir));
    by_id
        .into_iter()
        .chain(by_path)
        .find_map(|p| read_debug_file(&p).ok())
}

/// Function symbols of an ELF file, demangled, plus DWARF prototypes when it has `.debug_info`.
/// A `dwz` supplementary file is looked up in the local debug directory.
pub fn extract(data: &[u8], source: SymbolSource) -> Result<Symbols> {
    extract_with(data, source, &local_alt)
}

/// [`extract`] with another way to find the supplementary file `alt` of a `dwz`-compressed
/// debug file (e.g. downloading it). Without it, the prototypes that need it are left out.
pub fn extract_with(
    data: &[u8],
    source: SymbolSource,
    alt: &dyn Fn(&AltLink) -> Option<Vec<u8>>,
) -> Result<Symbols> {
    let file = object::File::parse(data)?;
    let mut functions: BTreeMap<u64, Sym> = elf_functions(&file)
        .into_iter()
        .map(|(addr, (name, size))| {
            (
                addr,
                Sym {
                    name,
                    size,
                    prototype: None,
                    source: source.clone(),
                },
            )
        })
        .collect();

    if file.section_by_name(".debug_info").is_some() {
        match dwarf_functions(&file, alt) {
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
                    sym.prototype = f.prototype;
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
        && let Some(d) = cpp_demangle::Symbol::new(name)
            .ok()
            .and_then(|s| s.demangle().ok())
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
            Some((_, size, was_global))
                if (*was_global || !global) && (*size != 0 || sym.size() == 0) => {}
            _ => {
                out.insert(sym.address(), (demangle(name), sym.size(), global));
            }
        }
    }
    out.into_iter()
        .map(|(addr, (name, size, _))| (addr, (name, size)))
        .collect()
}

struct DwarfFn {
    name: String,
    size: u64,
    /// `None` when a type it mentions cannot be found (e.g. its `dwz` file is missing).
    prototype: Option<String>,
}

fn load_sections<'d>(file: &object::File<'d>) -> Result<gimli::DwarfSections<Cow<'d, [u8]>>> {
    gimli::DwarfSections::load(|id| -> Result<Cow<'d, [u8]>> {
        Ok(match file.section_by_name(id.name()) {
            Some(s) => s.uncompressed_data()?,
            None => Cow::Borrowed(&[]),
        })
    })
}

fn dwarf_functions(
    file: &object::File,
    alt: &dyn Fn(&AltLink) -> Option<Vec<u8>>,
) -> Result<BTreeMap<u64, DwarfFn>> {
    let endian = if file.is_little_endian() {
        RunTimeEndian::Little
    } else {
        RunTimeEndian::Big
    };
    let owned = load_sections(file)?;

    // `dwz` moves the DWARF shared by several binaries into a supplementary file.
    let link = file.gnu_debugaltlink()?.map(|(path, build_id)| AltLink {
        path: PathBuf::from(std::ffi::OsStr::from_bytes(path)),
        build_id: build_id.to_vec(),
    });
    let sup_bytes = link.as_ref().and_then(|l| {
        let bytes = alt(l);
        if bytes.is_none() {
            log::debug!(
                "supplementary DWARF file {} ({}) not found",
                l.path.display(),
                hex(&l.build_id)
            );
        }
        bytes
    });
    let sup_file = sup_bytes
        .as_deref()
        .and_then(|b| match object::File::parse(b) {
            Ok(f)
                if f.build_id()
                    .ok()
                    .flatten()
                    .is_none_or(|id| Some(id) == link.as_ref().map(|l| &l.build_id[..])) =>
            {
                Some(f)
            }
            Ok(_) => {
                log::warn!("supplementary DWARF file has another build-id than the link; ignored");
                None
            }
            Err(e) => {
                log::warn!("supplementary DWARF file unreadable: {e}");
                None
            }
        });
    let sup_owned = sup_file.as_ref().map(load_sections).transpose()?;
    let dwarf = owned.borrow_with_sup(sup_owned.as_ref(), |s| EndianSlice::new(s, endian));

    let ctx = Ctx::new(&dwarf)?;
    let mut out = BTreeMap::new();
    for &(_, unit) in &ctx.sides[0].info {
        let open = ctx.open_unit(0, unit)?;
        let u = open.u();
        let mut cursor = u.entries();
        while let Some(entry) = cursor.next_dfs()? {
            if entry.tag() != gimli::DW_TAG_subprogram {
                continue;
            }
            match subprogram(
                &ctx,
                Die {
                    side: 0,
                    unit,
                    off: entry.offset(),
                },
            ) {
                Ok(Some((addr, f))) => {
                    out.entry(addr).or_insert(f);
                }
                Ok(None) | Err(Fail::Unresolved) => {}
                Err(Fail::Dwarf(e)) => return Err(e.into()),
            }
        }
    }
    Ok(out)
}

pub(crate) fn hex(id: &[u8]) -> String {
    id.iter()
        .fold(String::with_capacity(id.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Why a type or name could not be produced.
enum Fail {
    Dwarf(gimli::Error),
    /// A reference leads somewhere this file cannot follow.
    Unresolved,
}

impl From<gimli::Error> for Fail {
    fn from(e: gimli::Error) -> Self {
        Fail::Dwarf(e)
    }
}

type R<T> = std::result::Result<T, Fail>;

/// A DIE: its file (0 the debug file itself, 1 its `dwz` supplementary file), unit and offset.
#[derive(Clone, Copy)]
struct Die {
    side: usize,
    unit: usize,
    off: UnitOffset<usize>,
}

/// The units of one DWARF file, parsed on first use.
struct Side<'a> {
    dwarf: &'a gimli::Dwarf<Slice<'a>>,
    /// `.debug_info` and `.debug_types` units.
    headers: Vec<gimli::UnitHeader<Slice<'a>>>,
    /// `(start in .debug_info, index in headers)`, ascending: where a `DW_FORM_ref_addr` lands.
    info: Vec<(usize, usize)>,
    /// Type units by signature (`DW_FORM_ref_sig8`): their index and the type's offset in them.
    sigs: HashMap<u64, (usize, UnitOffset<usize>)>,
    units: RefCell<Vec<Option<Rc<gimli::Unit<Slice<'a>>>>>>,
}

impl<'a> Side<'a> {
    fn new(dwarf: &'a gimli::Dwarf<Slice<'a>>) -> Result<Self> {
        let mut headers = Vec::new();
        let mut info = Vec::new();
        let mut sigs = HashMap::new();
        let mut note = |headers: &mut Vec<_>, h: gimli::UnitHeader<Slice<'a>>, in_info: bool| {
            let idx = headers.len();
            if in_info {
                info.push((h.offset().0, idx));
            }
            if let UnitType::Type {
                type_signature,
                type_offset,
            }
            | UnitType::SplitType {
                type_signature,
                type_offset,
            } = h.type_()
            {
                sigs.insert(type_signature.0, (idx, type_offset));
            }
            headers.push(h);
        };
        let mut it = dwarf.units();
        while let Some(h) = it.next()? {
            note(&mut headers, h, true);
        }
        let mut it = dwarf.type_units();
        while let Some(h) = it.next()? {
            note(&mut headers, h, false);
        }
        let units = RefCell::new(vec![None; headers.len()]);
        Ok(Side {
            dwarf,
            headers,
            info,
            sigs,
            units,
        })
    }

    /// The unit holding `.debug_info` offset `o`, and the offset within it.
    fn find_info(&self, o: DebugInfoOffset<usize>) -> Option<(usize, UnitOffset<usize>)> {
        let at = self
            .info
            .partition_point(|&(start, _)| start <= o.0)
            .checked_sub(1)?;
        let unit = self.info[at].1;
        Some((unit, o.to_unit_offset(&self.headers[unit])?))
    }
}

struct Open<'a> {
    unit: Rc<gimli::Unit<Slice<'a>>>,
    dwarf: &'a gimli::Dwarf<Slice<'a>>,
}

impl<'a> Open<'a> {
    fn u(&self) -> gimli::UnitRef<'_, Slice<'a>> {
        self.unit.unit_ref(self.dwarf)
    }
}

/// The debug file and its supplementary file, with the references between them resolved.
struct Ctx<'a> {
    sides: Vec<Side<'a>>,
}

impl<'a> Ctx<'a> {
    fn new(dwarf: &'a gimli::Dwarf<Slice<'a>>) -> Result<Self> {
        let mut sides = vec![Side::new(dwarf)?];
        if let Some(sup) = dwarf.sup() {
            sides.push(Side::new(sup)?);
        }
        Ok(Ctx { sides })
    }

    fn open_unit(&self, side: usize, unit: usize) -> Result<Open<'a>, gimli::Error> {
        let s = &self.sides[side];
        let cached = s.units.borrow()[unit].clone();
        let unit_rc = match cached {
            Some(u) => u,
            None => {
                let u = Rc::new(s.dwarf.unit(s.headers[unit])?);
                s.units.borrow_mut()[unit] = Some(u.clone());
                u
            }
        };
        Ok(Open {
            unit: unit_rc,
            dwarf: s.dwarf,
        })
    }

    fn open(&self, die: Die) -> Result<Open<'a>, gimli::Error> {
        self.open_unit(die.side, die.unit)
    }

    /// The DIE a reference attribute on `from` points to; `None` when it is not a reference
    /// or leads to a file or unit that is not there.
    fn resolve(&self, from: Die, v: &AttributeValue<Slice<'a>>) -> Option<Die> {
        let (side, unit, off) = match *v {
            AttributeValue::UnitRef(off) => return Some(Die { off, ..from }),
            AttributeValue::DebugInfoRef(o) => {
                let (unit, off) = self.sides[from.side].find_info(o)?;
                (from.side, unit, off)
            }
            // Only the main file points into its supplementary one.
            AttributeValue::DebugInfoRefSup(o) if from.side == 0 && self.sides.len() > 1 => {
                let (unit, off) = self.sides[1].find_info(o)?;
                (1, unit, off)
            }
            AttributeValue::DebugTypesRef(sig) => {
                let &(unit, off) = self.sides[from.side].sigs.get(&sig.0)?;
                (from.side, unit, off)
            }
            _ => return None,
        };
        Some(Die { side, unit, off })
    }

    /// The attribute on the DIE itself or, following `DW_AT_specification` /
    /// `DW_AT_abstract_origin` (out-of-line definitions of C++ members and inlined functions),
    /// on the DIE it refers to; with the DIE that carries it.
    fn attr(&self, mut die: Die, at: DwAt) -> R<Option<(AttributeValue<Slice<'a>>, Die)>> {
        for _ in 0..8 {
            let open = self.open(die)?;
            let e = open.u().entry(die.off)?;
            if let Some(v) = e.attr_value(at) {
                return Ok(Some((v, die)));
            }
            let next = [gimli::DW_AT_specification, gimli::DW_AT_abstract_origin]
                .into_iter()
                .find_map(|r| e.attr_value(r));
            match next {
                None => return Ok(None),
                Some(v) => die = self.resolve(die, &v).ok_or(Fail::Unresolved)?,
            }
        }
        Ok(None)
    }

    /// The attribute on the DIE itself only.
    fn own_attr(&self, die: Die, at: DwAt) -> R<Option<AttributeValue<Slice<'a>>>> {
        Ok(self.open(die)?.u().entry(die.off)?.attr_value(at))
    }

    fn tag(&self, die: Die) -> R<DwTag> {
        Ok(self.open(die)?.u().entry(die.off)?.tag())
    }

    fn name(&self, die: Die, at: DwAt) -> R<Option<String>> {
        match self.attr(die, at) {
            Ok(Some((v, holder))) => Ok(Some(
                self.open(holder)?
                    .u()
                    .attr_string(v)?
                    .to_string_lossy()
                    .into_owned(),
            )),
            Ok(None) | Err(Fail::Unresolved) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The DIE of `DW_AT_type`. `None` when there is none (`void`); an error when there is one
    /// that cannot be followed.
    fn type_of(&self, die: Die) -> R<Option<Die>> {
        match self.attr(die, gimli::DW_AT_type)? {
            None => Ok(None),
            Some((v, holder)) => self.resolve(holder, &v).map(Some).ok_or(Fail::Unresolved),
        }
    }

    fn children(&self, die: Die) -> R<Vec<(DwTag, Die)>> {
        let open = self.open(die)?;
        let u = open.u();
        let mut tree = u.entries_tree(Some(die.off))?;
        let mut children = tree.root()?.children();
        let mut out = Vec::new();
        while let Some(child) = children.next()? {
            let e = child.entry();
            out.push((
                e.tag(),
                Die {
                    off: e.offset(),
                    ..die
                },
            ));
        }
        Ok(out)
    }
}

fn subprogram(ctx: &Ctx, die: Die) -> R<Option<(u64, DwarfFn)>> {
    let open = ctx.open(die)?;
    let u = open.u();
    let e = u.entry(die.off)?;
    if e.attr_value(gimli::DW_AT_declaration).is_some() {
        return Ok(None);
    }
    let Some(low) = e
        .attr_value(gimli::DW_AT_low_pc)
        .map(|v| u.attr_address(v))
        .transpose()?
        .flatten()
    else {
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
    let Some(plain) = ctx.name(die, gimli::DW_AT_name)? else {
        return Ok(None);
    };
    let name = match ctx.name(die, gimli::DW_AT_linkage_name)? {
        Some(linkage) => demangle(&linkage),
        None => plain.clone(),
    };
    let prototype = match prototype(ctx, die, &plain) {
        Ok(p) => Some(p),
        // Better none than a prototype with invented types.
        Err(Fail::Unresolved) => None,
        Err(Fail::Dwarf(e)) => {
            log::debug!("{plain}: prototype skipped: {e}");
            None
        }
    };
    Ok(Some((
        low,
        DwarfFn {
            name,
            size,
            prototype,
        },
    )))
}

fn prototype(ctx: &Ctx, die: Die, plain: &str) -> R<String> {
    let ret = type_name(ctx, ctx.type_of(die)?, 0)?;
    let mut params = Vec::new();
    let mut variadic = false;
    for (tag, child) in ctx.children(die)? {
        match tag {
            gimli::DW_TAG_formal_parameter => {
                let ty = type_name(ctx, Some(ctx.type_of(child)?.ok_or(Fail::Unresolved)?), 0)?;
                let pname = ctx.name(child, gimli::DW_AT_name)?;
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
    Ok(format!("{}({})", declare(&ret, plain), params.join(", ")))
}

/// `char *` + `s` is `char *s`, `int` + `n` is `int n`; an empty name leaves just the type.
pub(crate) fn declare(ty: &str, name: &str) -> String {
    if name.is_empty() {
        return ty.to_owned();
    }
    // The name goes inside a function or array pointer's `(*)`, after any qualifier.
    if let Some(open) = ty.find("(*")
        && let Some(rel) = ty[open..].find(')')
    {
        let close = open + rel;
        let sep = if ty[..close].ends_with('*') { "" } else { " " };
        return format!("{}{sep}{name}{}", &ty[..close], &ty[close..]);
    }
    // ... and before an array's `[n]`.
    match (ty.find('['), ty.ends_with('*')) {
        (Some(at), _) if ty.ends_with(']') => format!("{} {name}{}", &ty[..at], &ty[at..]),
        (_, true) => format!("{ty}{name}"),
        _ => format!("{ty} {name}"),
    }
}

const MAX_TYPE_DEPTH: u32 = 8;

fn type_name(ctx: &Ctx, die: Option<Die>, depth: u32) -> R<String> {
    let Some(die) = die else {
        return Ok("void".to_owned());
    };
    if depth > MAX_TYPE_DEPTH {
        return Ok("...".to_owned());
    }
    let tag = ctx.tag(die)?;
    let inner = |depth| -> R<(String, Option<DwTag>)> {
        match ctx.type_of(die)? {
            Some(t) => Ok((type_name(ctx, Some(t), depth)?, Some(ctx.tag(t)?))),
            None => Ok(("void".to_owned(), None)),
        }
    };
    let named = |kw: &str| -> R<String> {
        Ok(match ctx.name(die, gimli::DW_AT_name)? {
            Some(n) => format!("{kw}{n}"),
            None => format!("{kw}{{...}}"),
        })
    };
    Ok(match tag {
        gimli::DW_TAG_base_type | gimli::DW_TAG_typedef | gimli::DW_TAG_unspecified_type => {
            // A typedef is named even when the DIE's own type is what it aliases.
            ctx.name(die, gimli::DW_AT_name)?
                .unwrap_or_else(|| "?".to_owned())
        }
        gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type => named("struct ")?,
        gimli::DW_TAG_union_type => named("union ")?,
        gimli::DW_TAG_enumeration_type => named("enum ")?,
        gimli::DW_TAG_pointer_type
        | gimli::DW_TAG_reference_type
        | gimli::DW_TAG_rvalue_reference_type => {
            let star = if tag == gimli::DW_TAG_pointer_type {
                "*"
            } else {
                "&"
            };
            let (t, inner_tag) = inner(depth + 1)?;
            if inner_tag == Some(gimli::DW_TAG_subroutine_type) {
                // `ret (params)` -> `ret (*)(params)`
                match t.split_once(" (") {
                    Some((ret, params)) => format!("{ret} ({star})({params}"),
                    None => format!("{t}{star}"),
                }
            } else if inner_tag == Some(gimli::DW_TAG_array_type)
                && let Some(at) = t.find('[')
            {
                // `int[3]` -> `int (*)[3]`
                let base = &t[..at];
                let sep = if base.ends_with('*') || base.ends_with('&') {
                    ""
                } else {
                    " "
                };
                format!("{base}{sep}({star}){}", &t[at..])
            } else if t.ends_with('*') || t.ends_with('&') {
                format!("{t}{star}")
            } else {
                format!("{t} {star}")
            }
        }
        gimli::DW_TAG_const_type
        | gimli::DW_TAG_volatile_type
        | gimli::DW_TAG_restrict_type
        | gimli::DW_TAG_atomic_type => {
            let kw = match tag {
                gimli::DW_TAG_const_type => "const",
                gimli::DW_TAG_volatile_type => "volatile",
                gimli::DW_TAG_restrict_type => "restrict",
                _ => "_Atomic",
            };
            let (t, _) = inner(depth + 1)?;
            if let Some(open) = t.find("(*")
                && let Some(rel) = t[open..].find(')')
            {
                // The qualifier belongs to the pointer: `int (* const)(int)`.
                let close = open + rel;
                format!("{} {kw}{}", &t[..close], &t[close..])
            } else if t.ends_with('*') || t.ends_with('&') {
                format!("{t} {kw}")
            } else {
                format!("{kw} {t}")
            }
        }
        gimli::DW_TAG_array_type => {
            let (t, _) = inner(depth + 1)?;
            let mut dims = String::new();
            for (tag, child) in ctx.children(die)? {
                if tag != gimli::DW_TAG_subrange_type {
                    continue;
                }
                let len = match (
                    ctx.own_attr(child, gimli::DW_AT_count)?,
                    ctx.own_attr(child, gimli::DW_AT_upper_bound)?,
                ) {
                    (Some(c), _) => c.udata_value(),
                    // An upper bound of `u64::MAX` (or -1) is a flexible array: no length.
                    (None, Some(ub)) => ub.udata_value().and_then(|n| n.checked_add(1)),
                    _ => None,
                };
                match len {
                    Some(n) => {
                        let _ = write!(dims, "[{n}]");
                    }
                    None => dims.push_str("[]"),
                }
            }
            if dims.is_empty() {
                dims.push_str("[]")
            }
            format!("{t}{dims}")
        }
        gimli::DW_TAG_subroutine_type => {
            let (ret, _) = inner(depth + 1)?;
            let mut params = Vec::new();
            for (tag, child) in ctx.children(die)? {
                match tag {
                    gimli::DW_TAG_formal_parameter => {
                        let t = ctx.type_of(child)?.ok_or(Fail::Unresolved)?;
                        params.push(type_name(ctx, Some(t), depth + 1)?)
                    }
                    gimli::DW_TAG_unspecified_parameters => params.push("...".to_owned()),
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
