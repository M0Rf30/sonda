//! Basic blocks, jump tables and layout, on licchk (against `sonda.json`'s `cfg`, from gen.py)
//! and on `fixtures/switch.bin` (a dense switch; see `fixtures/switch.c`).

use std::collections::BTreeSet;

use serde_json::Value;
use sonda_core::cfg::{self, Metrics};
use sonda_core::{Analysis, Binary, EdgeKind, Function, XrefKind};

const ROOT: &str = env!("CARGO_MANIFEST_DIR");

fn load(path: &str) -> (Binary, Analysis) {
    let bin = Binary::open(format!("{ROOT}/{path}")).expect("binary");
    let analysis = Analysis::run(&bin);
    (bin, analysis)
}

fn starts(f: &Function) -> Vec<u64> {
    f.blocks.iter().map(|b| b.start).collect()
}

fn edges(f: &Function) -> Vec<(u64, u64, EdgeKind)> {
    f.blocks
        .iter()
        .flat_map(|b| b.succs.iter().map(|e| (b.start, e.to, e.kind)))
        .collect()
}

#[test]
fn blocks_match_design_cfg() {
    let (_, a) = load("../../design/sample/licchk.stripped");
    let design: Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{ROOT}/../../design/sample/sonda.json")).unwrap(),
    )
    .unwrap();
    let cfg = &design["cfg"];
    let f = a.function(cfg["func"].as_str().unwrap()).unwrap();

    let theirs = cfg["blocks"].as_array().unwrap();
    assert_eq!(
        starts(f),
        theirs
            .iter()
            .map(|b| b["start"].as_u64().unwrap())
            .collect::<Vec<_>>()
    );
    for (mine, theirs) in f.blocks.iter().zip(theirs) {
        let addrs: Vec<u64> = f.insns[mine.insns.clone()].iter().map(|i| i.addr).collect();
        let want: Vec<u64> = theirs["insns"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap())
            .collect();
        // gen.py keeps the alignment nop after the noreturn call in the last block; sonda drops it.
        assert!(want.starts_with(&addrs), "block {:#x}", mine.start);
        // Only the nop after `jmp` is dead.
        assert_eq!(
            mine.reachable,
            mine.start != 0x12ba,
            "block {:#x}",
            mine.start
        );
    }

    // gen.py: "always" is both `jmp` and falling into a block that is a jump target.
    let ours: BTreeSet<(u64, u64, &str)> = f
        .blocks
        .iter()
        .flat_map(|b| {
            let last = &f.insns[b.insns.end - 1];
            b.succs.iter().map(move |e| {
                let kind = match e.kind {
                    EdgeKind::Taken => "taken",
                    EdgeKind::FallThrough if last.mnemonic.starts_with('j') => "fallthrough",
                    _ => "always",
                };
                (b.start, e.to, kind)
            })
        })
        .collect();
    let theirs: BTreeSet<(u64, u64, &str)> = cfg["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["from"].as_u64().unwrap(),
                e["to"].as_u64().unwrap(),
                e["kind"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(ours, theirs);
}

#[test]
fn noreturn_calls_end_blocks_and_padding_is_trimmed() {
    let (_, a) = load("../../design/sample/licchk.stripped");
    let f = a.function("sub_1380").unwrap();
    assert_eq!(
        starts(f),
        [0x1380, 0x13a7, 0x13b7, 0x13bf, 0x13d5, 0x13f0, 0x13f7]
    );
    let last = f.blocks.last().unwrap();
    assert_eq!(
        (last.end, last.succs.len()),
        (0x13fc, 0),
        "ends at the call to __stack_chk_fail, no padding"
    );
    assert!(f.end() > last.end);
    use EdgeKind::*;
    assert_eq!(
        edges(f),
        [
            (0x1380, 0x13bf, Taken),
            (0x1380, 0x13a7, FallThrough),
            (0x13a7, 0x13f7, Taken),
            (0x13a7, 0x13b7, FallThrough),
            (0x13bf, 0x13f0, Taken),
            (0x13bf, 0x13d5, FallThrough),
            (0x13d5, 0x13a7, Jump),
            (0x13f0, 0x13a7, Jump),
        ]
    );
}

#[test]
fn block_lookup() {
    let (_, a) = load("../../design/sample/licchk.stripped");
    let f = a.function("sub_1380").unwrap();
    assert_eq!(f.block_at(0x13a1).unwrap().start, 0x1380);
    assert_eq!(f.block_at(0x13a7).unwrap().start, 0x13a7);
    assert_eq!(f.block_index_at(0x13bf), Some(3));
    assert!(f.block_at(0x13fc).is_none(), "trimmed padding");
    assert!(f.block_at(0x1000).is_none());
}

#[test]
fn switch_resolves_every_case() {
    let (bin, a) = load("tests/fixtures/switch.bin");
    // The jump table is the one `lea` feeds into `jmp rax` in the function with `movsxd`.
    let f = a
        .functions
        .iter()
        .find(|f| f.insns.iter().any(|i| i.mnemonic == "movsxd"))
        .expect("dispatch");
    let jmp = f
        .insns
        .iter()
        .find(|i| i.mnemonic == "jmp" && i.operands == "rax")
        .unwrap();
    let table = f
        .insns
        .iter()
        .find(|i| i.mnemonic == "lea" && i.operands.starts_with("rcx,"))
        .unwrap()
        .mem_ref
        .unwrap();
    let cmp = f
        .insns
        .iter()
        .find(|i| i.mnemonic == "cmp" && i.operands == "edi,0xb")
        .unwrap();

    let cases = 12;
    let bytes = bin.bytes_at(table).unwrap();
    let expected: BTreeSet<u64> = (0..cases)
        .map(|k| {
            table.wrapping_add_signed(i64::from(i32::from_le_bytes(
                bytes[k * 4..k * 4 + 4].try_into().unwrap(),
            )))
        })
        .collect();
    assert_eq!(expected.len(), cases, "dense switch: one target per case");

    let block = f.block_at(jmp.addr).unwrap();
    assert!(block.succs.iter().all(|e| e.kind == EdgeKind::Switch));
    assert_eq!(
        block.succs.iter().map(|e| e.to).collect::<BTreeSet<_>>(),
        expected
    );
    for t in &expected {
        assert_eq!(
            f.block_at(*t).unwrap().start,
            *t,
            "case {t:#x} starts a block"
        );
        assert!(
            a.xrefs
                .iter()
                .any(|x| x.from == jmp.addr && x.to == *t && x.kind == XrefKind::Jump)
        );
    }
    // The bound check's branch leads to the default case.
    let guard = f.block_at(cmp.addr).unwrap();
    assert_eq!(guard.succs.len(), 2);
    assert!(
        guard
            .succs
            .iter()
            .any(|e| e.kind == EdgeKind::FallThrough && e.to == block.start)
    );
    let default = guard
        .succs
        .iter()
        .find(|e| e.kind == EdgeKind::Taken)
        .unwrap()
        .to;
    assert!(!expected.contains(&default));
    // Only the alignment between cases is dead.
    for b in f.blocks.iter().filter(|b| !b.reachable) {
        assert!(
            f.insns[b.insns.clone()]
                .iter()
                .all(|i| i.mnemonic.contains("nop") || i.mnemonic == "xchg")
        );
    }

    // Other indirect jumps (`jmp rax` of the tm_clones helpers) aren't tables.
    let switches = a
        .functions
        .iter()
        .flat_map(|f| &f.blocks)
        .filter(|b| b.succs.iter().any(|e| e.kind == EdgeKind::Switch))
        .count();
    assert_eq!(switches, 1);
}

fn overlap(a: (f32, f32, f32, f32), b: (f32, f32, f32, f32)) -> bool {
    a.0 < b.0 + b.2 && b.0 < a.0 + a.2 && a.1 < b.1 + b.3 && b.1 < a.1 + a.3
}

#[test]
fn layout_is_disjoint_and_edges_avoid_nodes() {
    let m = Metrics::new(18.0, 8.0);
    for path in [
        "../../design/sample/licchk.stripped",
        "tests/fixtures/switch.bin",
    ] {
        let (_, a) = load(path);
        for f in a.functions.iter().filter(|f| !f.blocks.is_empty()) {
            let l = cfg::layout(f, &m);
            assert_eq!(l.nodes.len(), f.blocks.len());
            assert_eq!(l.edges.len(), edges(f).len());
            let rects: Vec<_> = l.nodes.iter().map(|n| (n.x, n.y, n.w, n.h)).collect();
            for (i, p) in rects.iter().enumerate() {
                assert!(
                    p.0 >= 0.0 && p.1 >= 0.0 && p.0 + p.2 <= l.width && p.1 + p.3 <= l.height,
                    "{} in bounds",
                    f.name
                );
                assert!(l.nodes[i].block == i);
                for q in &rects[i + 1..] {
                    assert!(!overlap(*p, *q), "{}: nodes overlap", f.name);
                }
            }
            for e in &l.edges {
                let (from, to) = (&l.nodes[e.from], &l.nodes[e.to]);
                assert!(e.points.len() >= 2);
                let first = e.points[0];
                let last = *e.points.last().unwrap();
                assert_eq!(
                    first.1,
                    from.y + from.h,
                    "{}: leaves the source's bottom",
                    f.name
                );
                assert!((from.x..=from.x + from.w).contains(&first.0));
                assert_eq!(last.1, to.y, "{}: enters the target's top", f.name);
                assert!((to.x..=to.x + to.w).contains(&last.0));
                for w in e.points.windows(2) {
                    assert!(
                        w[0].0 == w[1].0 || w[0].1 == w[1].1,
                        "{}: orthogonal",
                        f.name
                    );
                    let seg = (
                        w[0].0.min(w[1].0),
                        w[0].1.min(w[1].1),
                        (w[0].0 - w[1].0).abs(),
                        (w[0].1 - w[1].1).abs(),
                    );
                    for r in &rects {
                        assert!(
                            !overlap(seg, *r),
                            "{}: edge {}->{} crosses a block",
                            f.name,
                            e.from,
                            e.to
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn layout_layers_follow_control_flow() {
    let (_, a) = load("../../design/sample/licchk.stripped");
    let f = a.function("sub_1280").unwrap();
    let l = cfg::layout(f, &Metrics::new(18.0, 8.0));
    // The entry is on top and every forward edge goes down; the loop's back edge (into the
    // header at 0x12f4, where the loop is entered) goes up and runs left of all blocks.
    assert!(l.nodes.iter().all(|n| n.y >= l.nodes[0].y));
    let back: Vec<_> = l
        .edges
        .iter()
        .filter(|e| l.nodes[e.to].y <= l.nodes[e.from].y)
        .collect();
    assert_eq!(back.len(), 1);
    let (from, to) = (back[0].from, back[0].to);
    assert_eq!((f.blocks[from].start, f.blocks[to].start), (0x12ec, 0x12f4));
    let min_x = l.nodes.iter().map(|n| n.x).fold(f32::INFINITY, f32::min);
    assert!(back[0].points.iter().any(|p| p.0 < min_x));
    for e in l.edges.iter().filter(|e| !std::ptr::eq(*e, back[0])) {
        assert!(l.nodes[e.to].y > l.nodes[e.from].y);
    }
}
