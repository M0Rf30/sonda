//! Where sonda gets function names from, besides its own analysis: the binary's `.symtab`, a
//! local debug file (`/usr/lib/debug/.build-id`), a debuginfod server, WARP signature files.
//!
//! [`lookup`] walks the ELF sources in that order; [`signatures`] covers WARP. Both produce
//! [`Symbols`], whose [`Symbols::apply_names`] feeds the UI's name table.

mod debuginfod;
mod elf;
pub mod signatures;

use std::collections::BTreeMap;
use std::path::Path;

pub use debuginfod::{Debuginfod, Fetched, cache_dir, default_urls};
pub use elf::{build_id, build_id_hex, extract, local_debug_path};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not a readable ELF file: {0}")]
    Object(#[from] object::Error),
    #[error("DWARF: {0}")]
    Dwarf(#[from] gimli::Error),
    #[error("cannot read or write {path}: {source}")]
    Io { path: String, source: std::io::Error },
    #[error("debuginfod: {0}")]
    Debuginfod(String),
    #[error("WARP: {0}")]
    Warp(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Where a symbol came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SymbolSource {
    /// The binary's own `.symtab` / `.dynsym`.
    Binary,
    /// A debug file under `/usr/lib/debug/.build-id`.
    LocalDebug,
    /// A debug file downloaded from this debuginfod server.
    Debuginfod(String),
    /// A WARP signature file (its name).
    Warp(String),
    /// Named by the user.
    User,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sym {
    /// Demangled where the symbol was mangled.
    pub name: String,
    /// Size in bytes; 0 when the source doesn't say.
    pub size: u64,
    /// C-like prototype, e.g. `int verify(const char *key, long len)` (DWARF or WARP types).
    pub prototype: Option<String>,
    pub source: SymbolSource,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Symbols {
    /// Function symbols by start address (the binary's own address space, PIE base 0).
    pub functions: BTreeMap<u64, Sym>,
}

impl Symbols {
    pub fn is_empty(&self) -> bool {
        self.functions.is_empty()
    }

    /// `(address, name)` pairs for the UI's name table.
    pub fn apply_names(&self) -> impl Iterator<Item = (u64, &str)> {
        self.functions.iter().map(|(&addr, s)| (addr, s.name.as_str()))
    }
}

/// Finds symbols for the ELF `data` (read from `bin_path`): its own symbol table first, then a
/// local debug file by build-id, then debuginfod. `Ok(None)` when no source knows the binary.
/// Fails only when every debuginfod server was unreachable and nothing else matched.
pub fn lookup(bin_path: &Path, data: &[u8]) -> Result<Option<Symbols>> {
    let own = extract(data, SymbolSource::Binary)?;
    if !own.is_empty() {
        return Ok(Some(own));
    }
    let Some(id) = build_id_hex(data)? else {
        log::debug!("{}: no build-id, no symbols to look up", bin_path.display());
        return Ok(None);
    };
    if let Some(path) = local_debug_path(&id).filter(|p| p.is_file()) {
        let bytes = std::fs::read(&path).map_err(|source| Error::Io { path: path.display().to_string(), source })?;
        let syms = extract(&bytes, SymbolSource::LocalDebug)?;
        if !syms.is_empty() {
            return Ok(Some(syms));
        }
    }
    let Some(fetched) = Debuginfod::from_env().fetch(&id)? else { return Ok(None) };
    let bytes = std::fs::read(&fetched.path)
        .map_err(|source| Error::Io { path: fetched.path.display().to_string(), source })?;
    let syms = extract(&bytes, SymbolSource::Debuginfod(fetched.url))?;
    Ok((!syms.is_empty()).then_some(syms))
}
