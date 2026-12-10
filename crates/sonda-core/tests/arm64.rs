//! sonda-core on the AArch64 licchk samples (`gen.py --build-arm64`: the x86 sample's source and
//! flags), checked against the unstripped binary's symbol table.

use std::collections::BTreeMap;

use object::{Object, ObjectSymbol, SymbolKind};
use sonda_core::{Analysis, Arch, Binary, EdgeKind, Flow, FunctionKind, XrefKind, fit_patch};

const SAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../design/sample/");

fn load(name: &str) -> (Binary, Analysis) {
    let bin = Binary::open(format!("{SAMPLE}{name}")).expect("sample binary");
    let analysis = Analysis::run(&bin);
    (bin, analysis)
}

/// Function symbols of the unstripped sample, by name (`decrypt.constprop.0` is `decrypt`).
fn symtab() -> BTreeMap<String, u64> {
    let data = std::fs::read(format!("{SAMPLE}licchk.arm64")).unwrap();
    let file = object::File::parse(&*data).unwrap();
    file.symbols()
        .filter(|s| s.kind() == SymbolKind::Text && s.address() != 0)
        .map(|s| {
            (
                s.name().unwrap().split('.').next().unwrap().to_owned(),
                s.address(),
            )
        })
        .collect()
}

#[test]
fn functions_are_found_at_the_symbol_addresses() {
    let (bin, a) = load("licchk.arm64.stripped");
    assert_eq!(
        (bin.arch, bin.machine, bin.format, bin.entry),
        (Arch::Aarch64, "aarch64", "ELF64", 0x880)
    );
    let syms = symtab();

    assert_eq!(a.function("main").unwrap().addr, syms["main"]);
    for helper in ["checksum", "parse_key", "verify", "decrypt"] {
        let f = a
            .function_at(syms[helper])
            .unwrap_or_else(|| panic!("{helper} not found"));
        assert_eq!(
            (f.kind, f.name.as_str()),
            (FunctionKind::Code, format!("sub_{:x}", f.addr).as_str()),
            "{helper}"
        );
    }
    // Everything else the symbol table has is startup code the analysis reaches the same way kuna does.
    assert_eq!(a.function_at(syms["_start"]).unwrap().addr, bin.entry);
    assert_eq!(
        a.function_at(syms["call_weak_fn"]).unwrap().kind,
        FunctionKind::Code
    );
    assert_eq!(
        a.function("_FINI_0").unwrap().addr,
        syms["__do_global_dtors_aux"]
    );
    assert_eq!(a.function("_INIT_0").unwrap().addr, syms["frame_dummy"]);
    assert_eq!(a.function("_DT_INIT").unwrap().addr, syms["_init"]);
    assert_eq!(a.function("_DT_FINI").unwrap().addr, syms["_fini"]);

    // Functions tile the code: each starts where the previous ends, up to the section gaps.
    for pair in a.functions.windows(2) {
        assert!(
            pair[0].end() <= pair[1].addr,
            "{} overlaps {}",
            pair[0].name,
            pair[1].name
        );
    }
    // Stripping changes no code: the unstripped sample has the very same functions.
    let (_, unstripped) = load("licchk.arm64");
    let addrs = |a: &Analysis| {
        a.functions
            .iter()
            .map(|f| (f.addr, f.size))
            .collect::<Vec<_>>()
    };
    assert_eq!(addrs(&unstripped), addrs(&a));
}

#[test]
fn imports_are_named_through_the_plt() {
    let (_, a) = load("licchk.arm64.stripped");
    for name in [
        "puts",
        "printf",
        "fprintf",
        "strlen",
        "__isoc23_strtoul",
        "__libc_start_main",
        "abort",
    ] {
        let f = a
            .function(name)
            .unwrap_or_else(|| panic!("{name} not found"));
        assert_eq!((f.kind, f.size), (FunctionKind::Import, 16), "{name}");
    }
    assert_eq!(a.function("puts").unwrap().addr, 0x7b0);
    assert_eq!(a.function_at(0x730).unwrap().kind, FunctionKind::Thunk);

    let calls = |func: &str, to: &str| {
        let f = a.function_at(symtab()[func]).unwrap();
        f.insns
            .iter()
            .any(|i| i.mnemonic == "bl" && i.operands == to)
    };
    assert!(calls("parse_key", "strlen"));
    assert!(calls("parse_key", "__isoc23_strtoul"));
    assert!(calls("main", "puts"));
    assert!(calls("main", "printf"));
    assert!(calls("main", "fprintf"));
    assert_eq!(a.names.get(&0x20030).map(String::as_str), Some("puts@got"));
}

#[test]
fn string_references_come_from_adrp_pairs() {
    let (_, a) = load("licchk.arm64.stripped");
    let usage = a
        .strings
        .iter()
        .find(|s| s.addr == 0xb68)
        .expect("usage string");
    assert_eq!(usage.text, "usage: %s <user> <XXXX-XXXX-XXXX-XXXX>\n");
    assert_eq!(
        a.names.get(&0xb90).map(String::as_str),
        Some("aInvalidKeyD")
    );

    // `adrp x1, 0; add x1, x1, #0xb68` in main: the reference is on the `add`.
    let data = |to| {
        a.xrefs_to(to)
            .iter()
            .filter(|x| x.kind == XrefKind::Data)
            .map(|x| x.from)
            .collect::<Vec<_>>()
    };
    assert_eq!(data(0xb68), [0x868]);
    assert_eq!(data(0xb90), [0x844]);
    let main = a.function("main").unwrap();
    assert!(main.contains(0x868));
    let add = main.insns.iter().find(|i| i.addr == 0x868).unwrap();
    assert_eq!(
        (add.mnemonic.as_str(), add.operands.as_str(), add.mem_ref),
        ("add", "x1, x1, #0xb68", Some(0xb68))
    );
    // `adrp x0, 0x1f000; ldr x0, [x0, #0xfc8]` goes through stderr's GOT slot.
    assert_eq!(
        a.names.get(&0x1ffc8).map(String::as_str),
        Some("stderr@got")
    );
    assert_eq!(data(0x1ffc8), [0x858]);
}

#[test]
fn branches_are_named_and_flow_is_classified() {
    let (_, a) = load("licchk.arm64.stripped");
    let main = a.function("main").unwrap();
    let at = |addr| main.insns.iter().find(|i| i.addr == addr).unwrap();
    let text = |addr| (at(addr).mnemonic.as_str(), at(addr).operands.as_str());
    assert_eq!(text(0x80c), ("b.ne", "loc_854"));
    assert_eq!(at(0x80c).flow, Flow::Branch(0x854));
    assert_eq!(text(0x814), ("bl", "sub_aa0"));
    assert_eq!(at(0x814).flow, Flow::Call(Some(0xaa0)));
    assert_eq!(text(0x81c), ("cbnz", "w0, loc_840"));
    assert_eq!(text(0x850), ("b", "loc_834"));
    assert_eq!(at(0x850).flow, Flow::Jump(Some(0x834)));
    assert_eq!(text(0x83c), ("ret", ""));
    assert_eq!(at(0x83c).flow, Flow::Return);
    assert_eq!(text(0x830), ("ldr", "w1, [sp, #0x1c]"));
    // `adrp` operands are pages, never symbol names.
    assert_eq!(text(0x860), ("adrp", "x1, 0x0"));

    // Register branches and tbnz in the startup code.
    let tm = a.function_containing(0x908).unwrap();
    assert_eq!(
        tm.insns.iter().find(|i| i.addr == 0x908).unwrap().flow,
        Flow::Jump(None)
    );
    let fini = a.function("_FINI_0").unwrap();
    assert!(
        fini.insns
            .iter()
            .any(|i| i.mnemonic == "tbnz" && matches!(i.flow, Flow::Branch(_)))
    );
}

#[test]
fn checksum_has_a_loop() {
    let (_, a) = load("licchk.arm64.stripped");
    let f = a.function_at(symtab()["checksum"]).unwrap();
    let edges: Vec<(u64, u64, EdgeKind)> = f
        .blocks
        .iter()
        .flat_map(|b| b.succs.iter().map(|e| (b.start, e.to, e.kind)))
        .collect();
    assert_eq!(
        f.blocks.iter().map(|b| b.start).collect::<Vec<_>>(),
        [0x9c0, 0x9d0, 0x9e0]
    );
    assert_eq!(
        edges,
        [
            (0x9c0, 0x9e0, EdgeKind::Taken),
            (0x9c0, 0x9d0, EdgeKind::FallThrough),
            (0x9d0, 0x9d0, EdgeKind::Taken),
            (0x9d0, 0x9e0, EdgeKind::FallThrough),
        ]
    );
    assert!(f.blocks.iter().all(|b| b.reachable));

    // main never returns into padding: the nops after its last branch are dropped from the graph.
    let main = a.function("main").unwrap();
    assert_eq!(main.blocks.last().unwrap().end, 0x878);
    assert!(main.insns.iter().any(|i| i.addr == 0x878));
    // Calls to abort end the block: `_start`'s last block is dead code.
    let start = a.function_at(0x880).unwrap();
    assert_eq!(
        start
            .blocks
            .iter()
            .map(|b| (b.start, b.reachable))
            .collect::<Vec<_>>(),
        [(0x880, true), (0x8b0, false)]
    );
}

#[test]
fn patches_are_whole_words_padded_with_nops() {
    let nop = [0x1f, 0x20, 0x03, 0xd5];
    let word = [0x00, 0x00, 0x80, 0x52]; // mov w0, #0
    let mut padded = word.to_vec();
    padded.extend(nop);
    assert_eq!(fit_patch(Arch::Aarch64, 8, &word).unwrap(), padded);
    assert!(matches!(
        fit_patch(Arch::Aarch64, 4, &padded),
        Err(sonda_core::Error::PatchOverflow { overflow: 4 })
    ));
    // Three bytes cannot be padded to a whole instruction.
    assert!(matches!(
        fit_patch(Arch::Aarch64, 8, &[1, 2, 3, 4, 5]),
        Err(sonda_core::Error::Patch(_))
    ));

    let (mut bin, before) = load("licchk.arm64.stripped");
    let main = before.function("main").unwrap();
    // `cmp w0, #3; b.ne` → `mov w0, #0; nop`: the argument-count check is gone.
    let patch = bin.patch_insns(&main.insns[2..4], &word).unwrap();
    assert_eq!((patch.addr, patch.new.len()), (0x808, 8));
    let after = Analysis::rerun(&bin, &before, &BTreeMap::new());
    let main = after.function("main").unwrap();
    let text = |addr| {
        main.insns
            .iter()
            .find(|i| i.addr == addr)
            .map(|i| (i.mnemonic.clone(), i.operands.clone()))
            .unwrap()
    };
    assert_eq!(text(0x808), ("mov".to_owned(), "w0, #0".to_owned()));
    assert_eq!(text(0x80c).0, "nop");
    // With the usage branch gone its code is unreachable but still listed.
    assert!(main.block_at(0x854).is_some_and(|b| !b.reachable));
    assert!(bin.revert(0x80c).is_some());
}
