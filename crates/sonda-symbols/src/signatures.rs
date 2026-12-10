//! WARP function signatures (<https://github.com/Vector35/warp>): compute a function GUID for
//! sonda's functions, identify them against `.warp` files, and write `.warp` files.
//!
//! The file format and the GUID hashing (UUIDv5 of basic-block GUIDs, themselves UUIDv5 of the
//! masked instruction bytes) are Vector35's own `warp` crate. What the crate leaves to each
//! tool is the disassembly-dependent part: which instructions are *relocatable* (zeroed) and
//! which are NOPs (dropped). Binary Ninja decides that on its lifted IL; [`Signer`] does the same
//! on x86-64 operands with iced-x86 (on AArch64 on the instruction words and the addresses
//! sonda's analysis resolved), following the rules of the WARP README and of Binary
//! Ninja's plugin (`plugins/warp/src/lib.rs`), but without Binary Ninja's IL.
//!
//! **Compatibility with Binary Ninja's GUIDs is not claimed**: it was not verified against any
//! Binary Ninja-generated `.warp` file, and the IL-based "computed" masking (arithmetic whose
//! result is a mapped address) has no equivalent here. Within sonda, GUIDs are stable: the same
//! function bytes at another address, or in a stripped copy, hash the same.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::ops::Range;
use std::path::Path;

use ::warp::chunk::{Chunk, ChunkKind, CompressionType};
use ::warp::signature::basic_block::BasicBlockGUID;
use ::warp::signature::chunk::SignatureChunk;
use ::warp::signature::function::Function as WarpFn;
use ::warp::symbol::{Symbol, SymbolClass, SymbolModifiers};
use ::warp::target::Target;
use ::warp::r#type::Type;
use ::warp::r#type::class::TypeClass;
use ::warp::{WarpFile, WarpFileHeader};
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use object::{Object, ObjectSegment};
use sonda_core::{Analysis, Arch, Binary, Flow, Function, Insn};

pub use ::warp::signature::function::FunctionGUID;

use crate::{Error, Result, Sym, SymbolSource, Symbols};

/// How far from a mapped region a constant is still taken to be a pointer into it.
/// Same value as Binary Ninja's plugin.
const RELOCATION_THRESHOLD: u64 = 0x10000;

/// Computes WARP function GUIDs for the functions of one binary.
pub struct Signer {
    arch: Arch,
    /// Mapped regions: constants pointing into (or near) them are addresses, so they vary with
    /// the load address or the linker's layout and are masked.
    regions: Vec<Range<u64>>,
}

impl Signer {
    pub fn new(bin: &Binary) -> Self {
        // Loadable segments, except on x86-64 one based at 0 (a PIE's headers: everything small
        // would look like a pointer into it); sections when that leaves nothing. On AArch64 only
        // addresses sonda resolved are tested, and a PIE's first segment holds the code.
        let mut regions: Vec<Range<u64>> = object::File::parse(&*bin.data)
            .map(|f| {
                f.segments()
                    .map(|s| s.address()..s.address().saturating_add(s.size()))
                    .filter(|r| r.start != 0 || bin.arch == Arch::Aarch64)
                    .collect()
            })
            .unwrap_or_default();
        if regions.is_empty() {
            regions = bin.sections.iter().map(|s| s.addr..s.end()).collect();
        }
        Self {
            arch: bin.arch,
            regions,
        }
    }

    fn is_relocatable(&self, addr: u64) -> bool {
        self.regions.iter().any(|r| {
            r.contains(&addr)
                || (addr > r.end
                    && addr > RELOCATION_THRESHOLD
                    && addr <= r.end.saturating_add(RELOCATION_THRESHOLD))
                || (addr < r.start
                    && addr > RELOCATION_THRESHOLD
                    && addr >= r.start.saturating_sub(RELOCATION_THRESHOLD))
        })
    }

    /// Whether an instruction's bytes are masked (all zero) in the block's byte sequence.
    fn is_variant(&self, i: &Instruction) -> bool {
        (0..i.op_count()).any(|op| match i.op_kind(op) {
            OpKind::Immediate8
            | OpKind::Immediate8_2nd
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => self.is_relocatable(i.immediate(op)),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                self.is_relocatable(i.near_branch_target())
            }
            OpKind::Memory => {
                let addr = if i.is_ip_rel_memory_operand() {
                    i.ip_rel_memory_address()
                } else {
                    i.memory_displacement64()
                };
                addr != 0 && self.is_relocatable(addr)
            }
            _ => false,
        })
    }

    /// Instructions that don't count: NOPs, CET landing pads, and register moves onto themselves
    /// that change nothing. `mov edi, edi` stays on x86-64, where it clears the upper half.
    fn is_ignored(i: &Instruction) -> bool {
        match i.mnemonic() {
            Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Endbr32 => true,
            Mnemonic::Mov => {
                i.op_count() == 2
                    && i.op0_kind() == OpKind::Register
                    && i.op1_kind() == OpKind::Register
                    && i.op0_register() == i.op1_register()
                    && i.op0_register() != Register::None
                    && i.op0_register().size() != 4
            }
            _ => false,
        }
    }

    /// Instruction words that don't count on AArch64: `nop` and `bti`.
    fn is_ignored_a64(word: u32) -> bool {
        word == 0xd503_201f || word & 0xffff_ff3f == 0xd503_241f
    }

    /// Whether an AArch64 instruction holds an address (`adrp`, `adr`, `b`/`bl`, literal loads, the
    /// `add`/`ldr`/`str` that finish an `adrp` pair) that moves with the layout.
    fn is_variant_a64(&self, word: u32, insn: &Insn) -> bool {
        let target = if word & 0x9f00_0000 == 0x9000_0000 {
            let imm21 = ((word >> 5) & 0x7_ffff) << 2 | (word >> 29) & 3;
            let imm = i64::from(((imm21 << 11) as i32) >> 11) << 12;
            Some((insn.addr & !0xfff).wrapping_add_signed(imm))
        } else if let Flow::Call(Some(t)) | Flow::Jump(Some(t)) = insn.flow {
            Some(t)
        } else {
            insn.mem_ref
        };
        target.is_some_and(|t| self.is_relocatable(t))
    }

    /// The bytes of the block that go into its GUID: the instructions, masked as the rules say.
    fn block_bytes(&self, insns: &[Insn]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for insn in insns {
            if self.arch == Arch::Aarch64 {
                let Ok(word) = <[u8; 4]>::try_from(insn.bytes.as_slice()).map(u32::from_le_bytes)
                else {
                    bytes.extend_from_slice(&insn.bytes);
                    continue;
                };
                if Self::is_ignored_a64(word) {
                    continue;
                }
                if self.is_variant_a64(word, insn) {
                    bytes.resize(bytes.len() + 4, 0);
                } else {
                    bytes.extend_from_slice(&insn.bytes);
                }
                continue;
            }
            let decoded =
                Decoder::with_ip(64, &insn.bytes, insn.addr, DecoderOptions::NONE).decode();
            if decoded.is_invalid() {
                bytes.extend_from_slice(&insn.bytes);
                continue;
            }
            if Self::is_ignored(&decoded) {
                continue;
            }
            if self.is_variant(&decoded) {
                bytes.resize(bytes.len() + insn.bytes.len(), 0);
            } else {
                bytes.extend_from_slice(&insn.bytes);
            }
        }
        bytes
    }

    /// The function's GUID, or `None` when it has no code.
    pub fn function_guid(&self, f: &Function) -> Option<FunctionGUID> {
        let mut blocks: Vec<_> = f.blocks.iter().filter(|b| b.reachable).collect();
        if blocks.is_empty() {
            blocks = f.blocks.iter().collect();
        }
        if blocks.is_empty() {
            return None;
        }
        // Ascending by start address, as Binary Ninja's plugin does (the README says "highest to
        // lowest", the plugin's `sorted_basic_blocks` sorts ascending).
        blocks.sort_by_key(|b| b.start);
        let guids: Vec<BasicBlockGUID> = blocks
            .iter()
            .map(|b| {
                let bytes = self.block_bytes(&f.insns[b.insns.clone()]);
                BasicBlockGUID::from(bytes.as_slice())
            })
            .collect();
        Some(FunctionGUID::from_basic_blocks(&guids))
    }

    /// GUIDs of every function of the analysis that has code, by address.
    pub fn all(&self, analysis: &Analysis) -> BTreeMap<u64, FunctionGUID> {
        analysis
            .functions
            .iter()
            .filter_map(|f| Some((f.addr, self.function_guid(f)?)))
            .collect()
    }
}

/// A function recorded in a `.warp` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WarpFunction {
    pub name: String,
    /// C-like prototype rendered from the WARP type, when the file has one.
    pub prototype: Option<String>,
}

/// The functions of one or more `.warp` signature chunks, by GUID.
pub struct SignatureDb {
    source: String,
    functions: HashMap<FunctionGUID, Vec<WarpFunction>>,
}

impl SignatureDb {
    /// `source` labels matches ([`SymbolSource::Warp`]), usually the file name.
    pub fn from_bytes(source: impl Into<String>, bytes: &[u8]) -> Result<Self> {
        let file =
            WarpFile::from_bytes(bytes).ok_or_else(|| Error::Warp("not a WARP file".into()))?;
        let mut functions: HashMap<FunctionGUID, Vec<WarpFunction>> = HashMap::new();
        for chunk in &file.chunks {
            let ChunkKind::Signature(sigs) = &chunk.kind else {
                continue;
            };
            for f in sigs.functions() {
                let entry = WarpFunction {
                    name: crate::elf::demangle(&f.symbol.name),
                    prototype: f
                        .ty
                        .as_ref()
                        .and_then(|t| render_function(&f.symbol.name, t)),
                };
                let list = functions.entry(f.guid).or_default();
                if !list.contains(&entry) {
                    list.push(entry);
                }
            }
        }
        Ok(Self {
            source: source.into(),
            functions,
        })
    }

    pub fn open(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path).map_err(|source| Error::Io {
            path: path.display().to_string(),
            source,
        })?;
        let label = path.file_name().map_or_else(
            || path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        Self::from_bytes(label, &bytes)
    }

    /// Number of distinct GUIDs.
    pub fn len(&self) -> usize {
        self.functions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.functions.is_empty()
    }

    /// Every function recorded under the GUID.
    pub fn get(&self, guid: &FunctionGUID) -> &[WarpFunction] {
        self.functions.get(guid).map_or(&[], Vec::as_slice)
    }

    /// Names the functions of `analysis` whose GUID the file knows. A GUID the file records
    /// under several different names is left alone: without WARP's call/caller constraints
    /// there is no telling which one is right.
    pub fn identify(&self, bin: &Binary, analysis: &Analysis) -> Symbols {
        let signer = Signer::new(bin);
        let mut out = Symbols::default();
        for f in &analysis.functions {
            let Some(guid) = signer.function_guid(f) else {
                continue;
            };
            let [first, rest @ ..] = self.get(&guid) else {
                continue;
            };
            if rest.iter().any(|o| o.name != first.name) {
                continue;
            }
            let prototype = std::iter::once(first)
                .chain(rest)
                .find_map(|w| w.prototype.clone());
            out.functions.insert(
                f.addr,
                Sym {
                    name: first.name.clone(),
                    size: f.size,
                    prototype,
                    source: SymbolSource::Warp(self.source.clone()),
                },
            );
        }
        out
    }
}

/// A `.warp` file with the GUID of every function in `symbols` that `analysis` has code for.
/// Names only: no types, constraints or comments are written.
pub fn write(bin: &Binary, analysis: &Analysis, symbols: &Symbols) -> Result<Vec<u8>> {
    let signer = Signer::new(bin);
    let functions: Vec<WarpFn> = symbols
        .functions
        .iter()
        .filter_map(|(&addr, sym)| {
            let guid = signer.function_guid(analysis.function_at(addr)?)?;
            Some(WarpFn {
                guid,
                symbol: Symbol::new(
                    sym.name.clone(),
                    SymbolClass::Function,
                    SymbolModifiers::empty(),
                ),
                ty: None,
                constraints: HashSet::new(),
                comments: Vec::new(),
                variables: Vec::new(),
            })
        })
        .collect();
    let chunk = SignatureChunk::new(&functions)
        .ok_or_else(|| Error::Warp("cannot build the signature chunk".into()))?;
    let (architecture, platform) = match bin.arch {
        Arch::X86_64 => ("x86_64", "linux-x86_64"),
        Arch::Aarch64 => ("aarch64", "linux-aarch64"),
    };
    let target = Target {
        architecture: Some(architecture.into()),
        platform: Some(platform.into()),
    };
    let chunk = Chunk::new_with_target(ChunkKind::Signature(chunk), CompressionType::None, target);
    Ok(WarpFile::new(WarpFileHeader::new(), vec![chunk]).to_bytes())
}

/// `ret name(params)` for a WARP function type.
fn render_function(name: &str, ty: &Type) -> Option<String> {
    let TypeClass::Function(f) = &ty.class else {
        return None;
    };
    let ret = f
        .out_members
        .first()
        .map_or_else(|| "void".to_owned(), |m| render_type(&m.ty, 0));
    let mut params: Vec<String> = f
        .in_members
        .iter()
        .map(|m| crate::elf::declare(&render_type(&m.ty, 0), m.name.as_deref().unwrap_or("")))
        .collect();
    if params.is_empty() {
        params.push("void".to_owned());
    }
    Some(format!(
        "{}({})",
        crate::elf::declare(&ret, &crate::elf::demangle(name)),
        params.join(", ")
    ))
}

fn render_type(ty: &Type, depth: u32) -> String {
    if depth > 8 {
        return "...".to_owned();
    }
    let named = |kw: &str| {
        ty.name
            .as_ref()
            .map_or_else(|| format!("{kw} {{...}}"), |n| format!("{kw} {n}"))
    };
    match &ty.class {
        TypeClass::Void => "void".into(),
        TypeClass::Boolean(_) => "bool".into(),
        TypeClass::Integer(i) => match (ty.name.as_ref(), i.width) {
            (Some(n), _) => n.clone(),
            (None, Some(w)) => format!("{}int{w}_t", if i.signed { "" } else { "u" }),
            (None, None) => if i.signed { "int" } else { "unsigned" }.into(),
        },
        TypeClass::Character(_) => ty.name.clone().unwrap_or_else(|| "char".into()),
        TypeClass::Float(f) => match f.width {
            Some(32) => "float".into(),
            Some(64) => "double".into(),
            Some(w) => format!("float{w}"),
            None => "float".into(),
        },
        TypeClass::Pointer(p) => {
            let t = render_type(&p.child_type, depth + 1);
            if t.ends_with('*') {
                format!("{t}*")
            } else {
                format!("{t} *")
            }
        }
        TypeClass::Array(a) => {
            let mut s = render_type(&a.member_type, depth + 1);
            match a.length {
                Some(n) => {
                    let _ = write!(s, "[{n}]");
                }
                None => s.push_str("[]"),
            }
            s
        }
        TypeClass::Structure(_) => named("struct"),
        TypeClass::Union(_) => named("union"),
        TypeClass::Enumeration(_) => named("enum"),
        TypeClass::Function(f) => {
            let ret = f
                .out_members
                .first()
                .map_or_else(|| "void".to_owned(), |m| render_type(&m.ty, depth + 1));
            let params: Vec<String> = f
                .in_members
                .iter()
                .map(|m| render_type(&m.ty, depth + 1))
                .collect();
            format!(
                "{ret} ({})",
                if params.is_empty() {
                    "void".to_owned()
                } else {
                    params.join(", ")
                }
            )
        }
        TypeClass::Referrer(r) => r
            .name
            .clone()
            .or_else(|| ty.name.clone())
            .unwrap_or_else(|| "?".into()),
    }
}
