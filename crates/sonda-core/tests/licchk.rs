//! sonda-core on the stripped licchk sample, checked against Kuna's function inventory
//! (`functions.json`) and objdump's disassembly and references (`sonda.json`, from gen.py).

use std::collections::BTreeSet;

use serde_json::Value;
use sonda_core::{Analysis, Arch, Binary, FunctionKind, XrefKind};

const SAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../design/sample/");

fn load() -> (Binary, Analysis) {
    let bin = Binary::open(format!("{SAMPLE}licchk.stripped")).expect("sample binary");
    let analysis = Analysis::run(&bin);
    (bin, analysis)
}

fn json(file: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{SAMPLE}{file}")).unwrap()).unwrap()
}

#[test]
fn functions_match_kuna_inventory() {
    let (_, a) = load();
    let kuna: Vec<(u64, String, u64)> = json("functions.json")["functions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["address"].as_u64().unwrap(),
                f["name"].as_str().unwrap().to_owned(),
                f["size"].as_u64().unwrap(),
            )
        })
        .collect();
    let ours: Vec<(u64, String, u64)> = a
        .functions
        .iter()
        .map(|f| (f.addr, f.name.clone(), f.size))
        .collect();
    assert_eq!(ours, kuna);
    assert_eq!(a.function("strlen").unwrap().kind, FunctionKind::Import);
    assert_eq!(a.function("sub_1020").unwrap().kind, FunctionKind::Thunk);
    assert_eq!(a.function("main").unwrap().kind, FunctionKind::Code);
}

#[test]
fn listing_matches_objdump() {
    let (_, a) = load();
    let sample = json("sonda.json");
    for f in sample["functions"].as_array().unwrap() {
        let name = f["name"].as_str().unwrap();
        let ours = a.function_at(f["addr"].as_u64().unwrap()).unwrap();
        let theirs: Vec<(u64, &str)> = f["insns"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| (i["a"].as_u64().unwrap(), i["m"].as_str().unwrap()))
            .collect();
        let mine: Vec<(u64, &str)> = ours
            .insns
            .iter()
            .map(|i| (i.addr, i.mnemonic.as_str()))
            .collect();
        assert_eq!(mine, theirs, "{name}");
    }
    let call = a
        .function("sub_1380")
        .unwrap()
        .insns
        .iter()
        .find(|i| i.addr == 0x139c)
        .unwrap();
    assert_eq!(
        (call.mnemonic.as_str(), call.operands.as_str()),
        ("call", "sub_1280")
    );
    let canary = a
        .function("sub_1380")
        .unwrap()
        .insns
        .iter()
        .find(|i| i.addr == 0x1388)
        .unwrap();
    assert_eq!(canary.operands, "rdi,QWORD PTR fs:[0x28]");
    let to_plt = a
        .function("sub_1280")
        .unwrap()
        .insns
        .iter()
        .find(|i| i.mnemonic == "call")
        .unwrap();
    assert_eq!(to_plt.operands, "strlen");
}

#[test]
fn xrefs_match_objdump() {
    let (_, a) = load();
    let theirs: BTreeSet<(u64, u64, String)> = json("sonda.json")["xrefs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            (
                x["from"].as_u64().unwrap(),
                x["to"].as_u64().unwrap(),
                x["kind"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let ours: BTreeSet<(u64, u64, String)> = a
        .xrefs
        .iter()
        .map(|x| {
            let kind = match x.kind {
                XrefKind::Call => "call",
                XrefKind::Jump => "jump",
                XrefKind::Data => "data",
            };
            (x.from, x.to, kind.to_owned())
        })
        .collect();
    assert_eq!(ours, theirs);
    assert_eq!(a.xrefs_to(0x1280).len(), 1);
}

#[test]
fn file_facts_and_strings() {
    let (bin, a) = load();
    assert_eq!(
        (bin.format, bin.machine, bin.arch, bin.entry),
        ("ELF64", "x86-64", Arch::X86_64, 0x1140)
    );
    assert_eq!(a.function_containing(0x13a1).unwrap().name, "sub_1380");
    let usage = a
        .strings
        .iter()
        .find(|s| s.addr == 0x2008)
        .expect("usage string");
    assert_eq!(usage.text, "usage: %s <user> <XXXX-XXXX-XXXX-XXXX>\n");
    assert_eq!(
        a.names.get(&0x2030).map(String::as_str),
        Some("aInvalidKeyD")
    );
}
