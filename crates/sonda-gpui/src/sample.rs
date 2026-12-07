//! Kuna's output for the licchk sample (`design/sample/sonda.json`, written by
//! `design/sample/gen.py`). It stands in for the decompiler bridge (sonda-decomp) and applies
//! only when the open binary is that sample.

use std::collections::HashMap;

use serde::Deserialize;

const JSON: &str = include_str!("../../../design/sample/sonda.json");

#[derive(Deserialize)]
struct Raw {
    file: RawFile,
    functions: Vec<RawFunction>,
}

#[derive(Deserialize)]
struct RawFile {
    name: String,
    kuna: String,
}

#[derive(Deserialize)]
struct RawFunction {
    addr: u64,
    code: Option<String>,
    lines: Option<Vec<LineMap>>,
}

#[derive(Deserialize)]
pub struct LineMap {
    pub line: usize,
    pub addrs: Vec<u64>,
}

/// One function's pseudocode with Kuna's line mappings.
pub struct Pseudocode {
    pub code: String,
    pub lines: Vec<LineMap>,
}

impl Pseudocode {
    /// Pseudocode lines (1-based) mapped to `addr`.
    pub fn lines_for_addr(&self, addr: u64) -> impl Iterator<Item = usize> + '_ {
        self.lines.iter().filter(move |l| l.addrs.contains(&addr)).map(|l| l.line)
    }

    /// Instruction addresses mapped to pseudocode `line`.
    pub fn addrs_for_line(&self, line: usize) -> &[u64] {
        self.lines.iter().find(|l| l.line == line).map_or(&[], |l| &l.addrs)
    }
}

pub struct KunaSample {
    /// The binary the output belongs to.
    pub file: String,
    pub version: String,
    by_addr: HashMap<u64, Pseudocode>,
}

impl KunaSample {
    pub fn load() -> Self {
        let raw: Raw = serde_json::from_str(JSON).expect("design/sample/sonda.json");
        let by_addr = raw
            .functions
            .into_iter()
            .filter_map(|f| Some((f.addr, Pseudocode { code: f.code?, lines: f.lines.unwrap_or_default() })))
            .collect();
        Self { file: raw.file.name, version: raw.file.kuna, by_addr }
    }

    pub fn get(&self, addr: u64) -> Option<&Pseudocode> {
        self.by_addr.get(&addr)
    }
}
