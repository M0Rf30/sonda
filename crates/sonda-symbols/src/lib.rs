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
pub use elf::has_symtab;
pub use elf::{
    AltLink, DEBUG_DIR, build_id, build_id_hex, extract, extract_with, local_alt, local_alt_in,
    local_debug_path, local_debug_path_in,
};
use elf::{has_build_id, hex, read_debug_file};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not a readable ELF file: {0}")]
    Object(#[from] object::Error),
    #[error("DWARF: {0}")]
    Dwarf(#[from] gimli::Error),
    #[error("cannot read or write {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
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

    /// Adds the functions of `other` at addresses this lacks.
    pub fn fill_from(&mut self, other: Symbols) {
        for (addr, sym) in other.functions {
            self.functions.entry(addr).or_insert(sym);
        }
    }

    /// `(address, name)` pairs for the UI's name table.
    pub fn apply_names(&self) -> impl Iterator<Item = (u64, &str)> {
        self.functions
            .iter()
            .map(|(&addr, s)| (addr, s.name.as_str()))
    }
}

/// Finds symbols for the ELF `data` (read from `bin_path`). A binary with a `.symtab` answers
/// for itself. A stripped one (even with `.dynsym` exports) is looked up by build-id in a local
/// debug file, then on debuginfod; what it exports itself fills in the addresses they lack.
/// `Ok(None)` when no source knows the binary. Fails only when every debuginfod server was
/// unreachable and nothing else matched.
pub fn lookup(bin_path: &Path, data: &[u8]) -> Result<Option<Symbols>> {
    lookup_with(
        bin_path,
        data,
        &Debuginfod::from_env(),
        Path::new(DEBUG_DIR),
    )
}

/// [`lookup`] with the debuginfod client and the local debug directory (`/usr/lib/debug`) given.
pub fn lookup_with(
    bin_path: &Path,
    data: &[u8],
    debuginfod: &Debuginfod,
    debug_dir: &Path,
) -> Result<Option<Symbols>> {
    let own = extract(data, SymbolSource::Binary)?;
    if !own.is_empty() && has_symtab(data)? {
        return Ok(Some(own));
    }
    let Some(id) = build_id_hex(data)? else {
        log::debug!("{}: no build-id, no symbols to look up", bin_path.display());
        return Ok(Some(own).filter(|s| !s.is_empty()));
    };
    // The `dwz` file of a debug file is found locally, else on debuginfod under its own build-id.
    let alt = |link: &AltLink| {
        local_alt_in(debug_dir, link).or_else(|| {
            let fetched = debuginfod.fetch(&hex(&link.build_id)).ok()??;
            read_debug_file(&fetched.path).ok()
        })
    };

    if let Some(path) = local_debug_path_in(debug_dir, &id).filter(|p| p.is_file()) {
        // A corrupt or unreadable local file must not stop the other sources.
        match read_debug_file(&path) {
            Ok(bytes) if has_build_id(&bytes, &id) => {
                match extract_with(&bytes, SymbolSource::LocalDebug, &alt) {
                    Ok(mut syms) if !syms.is_empty() => {
                        syms.fill_from(own);
                        return Ok(Some(syms));
                    }
                    Ok(_) => {}
                    Err(e) => log::warn!("{}: {e}", path.display()),
                }
            }
            Ok(_) => log::warn!("{}: not the debug file of build-id {id}", path.display()),
            Err(e) => log::warn!("{}: {e}", path.display()),
        }
    }
    // Twice: the first answer may be a damaged cache entry, which is evicted for the second.
    for _ in 0..2 {
        match debuginfod.fetch(&id) {
            Ok(Some(fetched)) => {
                let parsed = read_debug_file(&fetched.path)
                    .map_err(|e| e.to_string())
                    .and_then(|bytes| {
                        if !has_build_id(&bytes, &id) {
                            return Err(format!("not the debug file of build-id {id}"));
                        }
                        extract_with(&bytes, SymbolSource::Debuginfod(fetched.url.clone()), &alt)
                            .map_err(|e| e.to_string())
                    });
                match parsed {
                    Ok(mut syms) if !syms.is_empty() => {
                        syms.fill_from(own);
                        return Ok(Some(syms));
                    }
                    Ok(_) => break,
                    Err(e) => {
                        // A bad cache entry would otherwise be served for ever.
                        log::warn!(
                            "{}: {e}; dropping it from the cache",
                            fetched.path.display()
                        );
                        debuginfod.evict(&id);
                    }
                }
            }
            Ok(None) => break,
            Err(e) if own.is_empty() => return Err(e),
            Err(e) => {
                log::warn!("{e}");
                break;
            }
        }
    }
    Ok(Some(own).filter(|s| !s.is_empty()))
}
