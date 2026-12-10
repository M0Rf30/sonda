//! Matches functions of the stripped licchk sample (`design/sample/licchk.c`).

use sonda_core::{Analysis, Binary};
use sonda_match::{
    Arg, CompileOpts, RelocKind, RowKind, Target, compile, diff, equivalent, equivalent_with_names,
};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../design/sample");

fn sample() -> (Binary, Analysis) {
    let bin = Binary::open(format!("{DIR}/licchk.stripped")).expect("sample");
    let an = Analysis::run(&bin);
    (bin, an)
}

/// Sonda names plus the real names of the stripped functions the tests need.
fn named(an: &Analysis) -> std::collections::BTreeMap<u64, String> {
    let mut names = (*an.names).clone();
    names.insert(0x1240, "checksum".into());
    names.insert(0x1280, "parse_key".into());
    names
}

/// The text of `static <ret> <name>(…) { … }` from licchk.c, with the headers it needs.
fn function_source(name: &str) -> String {
    let src = std::fs::read_to_string(format!("{DIR}/licchk.c")).unwrap();
    let start = src
        .find(&format!(" {name}("))
        .and_then(|i| src[..i].rfind("static "))
        .expect("function in licchk.c");
    let end = start + src[start..].find("\n}\n").unwrap() + 3;
    format!(
        "#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n{}",
        &src[start..end]
    )
}

#[test]
fn checksum_matches_the_original_exactly() {
    let (bin, an) = sample();
    let target = Target::from_analysis(&bin, &an, 0x1240, "checksum").unwrap();
    let cand = compile(
        &function_source("checksum"),
        &CompileOpts::for_func("checksum"),
    )
    .unwrap();
    let report = diff(target.object(), &cand, "checksum").unwrap();
    for r in &report.rows {
        println!("{:?}\t{:?}\t{:?}", r.kind, r.left, r.right);
    }
    println!("checksum match: {}%", report.percent);
    assert_eq!(report.percent, 100.0);
    assert!(report.rows.iter().all(|r| r.kind == RowKind::Match));
}

#[test]
fn a_changed_function_scores_lower() {
    let (bin, an) = sample();
    let target = Target::from_analysis(&bin, &an, 0x1240, "checksum").unwrap();
    let src = function_source("checksum").replace("(h << 5) + h", "(h << 3) + h");
    let cand = compile(&src, &CompileOpts::for_func("checksum")).unwrap();
    let report = diff(target.object(), &cand, "checksum").unwrap();
    for r in &report.rows {
        println!("{:?}\t{:?}\t{:?}", r.kind, r.left, r.right);
    }
    println!("changed: {}%", report.percent);
    assert!(report.percent < 100.0 && report.percent > 0.0);
    assert!(
        report.rows.iter().any(|r| r.kind == RowKind::Replace),
        "{:?}",
        report.rows
    );
}

#[test]
fn compile_errors_carry_the_compiler_output() {
    let err = compile("int f(void) { return x; }", &CompileOpts::for_func("f")).unwrap_err();
    assert!(err.to_string().contains("undeclared"), "{err}");
}

#[test]
fn calls_and_imports_become_named_relocations() {
    let (bin, an) = sample();
    let f = an.functions.iter().find(|f| f.addr == 0x1380).unwrap();
    let t = Target::new(&bin, 0x1380, f.size, "verify", &named(&an)).unwrap();
    let calls: Vec<_> = t
        .relocs
        .iter()
        .map(|r| (r.symbol.as_str(), r.kind, r.addend))
        .collect();
    assert!(
        calls.contains(&("parse_key", RelocKind::Branch, -4)),
        "{calls:?}"
    );
    assert!(
        calls.contains(&("checksum", RelocKind::Branch, -4)),
        "{calls:?}"
    );
    assert!(
        calls.contains(&("__stack_chk_fail", RelocKind::Branch, -4)),
        "{calls:?}"
    );
}

#[test]
fn verify_diffs_symbolically_against_the_whole_source() {
    let (bin, an) = sample();
    let f = an.functions.iter().find(|f| f.addr == 0x1380).unwrap();
    let t = Target::new(&bin, 0x1380, f.size, "verify", &named(&an)).unwrap();
    // The whole file: with its static callees and caller in view, gcc generates what it did for the sample.
    let src = std::fs::read_to_string(format!("{DIR}/licchk.c")).unwrap();
    let cand = compile(&src, &CompileOpts::for_func("verify")).unwrap();
    let report = diff(t.object(), &cand, "verify").unwrap();
    for r in &report.rows {
        println!("{:?}\t{:?}\t{:?}", r.kind, r.left, r.right);
    }
    println!("verify match: {}%", report.percent);
    assert_eq!(report.percent, 100.0);
}

#[test]
fn data_references_become_section_relative_relocations() {
    let (bin, an) = sample();
    let f = an.functions.iter().find(|f| f.addr == 0x10a0).unwrap();
    let mut names = named(&an);
    names.insert(0x1380, "verify".into());
    names.insert(0x1400, "decrypt".into());
    let t = Target::new(&bin, 0x10a0, f.size, "main", &names).unwrap();
    let data: Vec<_> = t
        .relocs
        .iter()
        .filter(|r| r.kind != RelocKind::Branch)
        .collect();
    assert!(!data.is_empty(), "{:?}", t.relocs);
    let src = std::fs::read_to_string(format!("{DIR}/licchk.c")).unwrap();
    let cand = compile(&src, &CompileOpts::for_func("main")).unwrap();
    let report = diff(t.object(), &cand, "main").unwrap();
    for r in &report.rows {
        println!("{:?}\t{:?}\t{:?}", r.kind, r.left, r.right);
    }
    println!("main match: {}%", report.percent);
    // Only operands that name things differently differ: the string symbols and `decrypt.constprop.0`.
    assert!(
        t.relocs.iter().any(|r| r.symbol == "stderr"),
        "{:?}",
        t.relocs
    );
    assert!(report.percent > 99.0, "{}", report.percent);
}

fn inputs() -> Vec<Vec<Arg>> {
    [
        "",
        "a",
        "alice",
        "hello world",
        "The quick brown fox jumps over the lazy dog",
    ]
    .iter()
    .map(|s| vec![Arg::cstr(s)])
    .collect()
}

#[test]
fn checksum_is_equivalent_by_emulation() {
    let (bin, _) = sample();
    let cand = compile(
        &function_source("checksum"),
        &CompileOpts::for_func("checksum"),
    )
    .unwrap();
    let rows = equivalent(&bin, 0x1240, &cand, "checksum", &inputs()).unwrap();
    assert_eq!(rows.len(), 5);
    for r in &rows {
        assert!(r.agrees(), "{r:?}");
    }
    // The djb2 of "" is its seed.
    assert_eq!(rows[0].orig_ret, 5381);
    assert_ne!(rows[1].orig_ret, rows[2].orig_ret);
}

#[test]
fn a_different_function_is_not_equivalent() {
    let (bin, _) = sample();
    let src = function_source("checksum").replace("(h << 5) + h", "(h << 3) + h");
    let cand = compile(&src, &CompileOpts::for_func("checksum")).unwrap();
    let rows = equivalent(&bin, 0x1240, &cand, "checksum", &inputs()).unwrap();
    assert!(
        rows[0].agrees(),
        "the empty string returns the seed either way"
    );
    assert!(rows[1..].iter().all(|r| !r.agrees()), "{rows:?}");
}

#[test]
fn verify_candidate_links_against_the_original() {
    let (bin, an) = sample();
    let names = named(&an);
    // Only `verify` is compiled; its callees stay in the original binary.
    let src = format!(
        "#include <stdint.h>\nuint32_t checksum(const char *s);\nint parse_key(const char *key, uint32_t parts[4]);\n{}",
        function_source("verify")
            .split_once("static int verify")
            .map(|(_, r)| format!("int verify{r}"))
            .unwrap()
    );
    let cand = compile(&src, &CompileOpts::for_func("verify")).unwrap();
    let ok = {
        let h = "alice".bytes().fold(5381u32, |h, c| {
            (h << 5).wrapping_add(h).wrapping_add(u32::from(c))
        });
        let (p1, p2) = (0x1234u32, 0x0010u32);
        format!(
            "{:04X}-{p1:04X}-{p2:04X}-{:04X}",
            p1 ^ (h & 0xffff),
            ((h >> 16).wrapping_sub(p2 * 33)) & 0xffff
        )
    };
    let cases = vec![
        vec![Arg::cstr("alice"), Arg::cstr(&ok)],
        vec![Arg::cstr("bob"), Arg::cstr(&ok)],
        vec![Arg::cstr("alice"), Arg::cstr("short")],
        vec![Arg::cstr("alice"), Arg::cstr("ZZZZ-ZZZZ-ZZZZ-ZZZZ")],
    ];
    let rows = equivalent_with_names(&bin, 0x1380, &cand, "verify", &cases, &names).unwrap();
    for r in &rows {
        assert!(r.agrees(), "{r:?}");
    }
    let rets: Vec<i32> = rows.iter().map(|r| r.orig_ret as i32).collect();
    assert_eq!(rets, [0, -4, -1, -3]);
    // Without the names the callees cannot be found.
    assert!(equivalent(&bin, 0x1380, &cand, "verify", &cases).is_err());
}

#[test]
fn unresolvable_calls_are_reported() {
    let (bin, _) = sample();
    let cand = compile(
        "int mystery(int); int f(int x) { return mystery(x); }",
        &CompileOpts::for_func("f"),
    )
    .unwrap();
    let err = equivalent(&bin, 0x1240, &cand, "f", &[vec![Arg::Int(1)]]).unwrap_err();
    assert!(err.to_string().contains("mystery"), "{err}");
}

/// `checksum` that also reads a zero-initialised array of `mib` MiB (volatile, so it stays in `.bss`).
fn checksum_with_bss(mib: usize) -> String {
    function_source("checksum").replace(
        "uint32_t h = 5381;",
        &format!("static volatile char big[{mib} << 20];\n    uint32_t h = 5381 + big[7];"),
    )
}

#[test]
fn zero_initialised_data_of_the_candidate_is_mapped_not_copied() {
    let (bin, _) = sample();
    let cand = compile(&checksum_with_bss(16), &CompileOpts::for_func("checksum")).unwrap();
    let rows = equivalent(&bin, 0x1240, &cand, "checksum", &inputs()).unwrap();
    assert_eq!(rows.len(), 5);
    for r in &rows {
        assert!(r.agrees(), "{r:?}");
    }
    assert_eq!(rows[0].cand_ret, 5381);
}

#[test]
fn a_candidate_with_huge_zero_initialised_data_is_refused() {
    let (bin, _) = sample();
    let cand = compile(&checksum_with_bss(512), &CompileOpts::for_func("checksum")).unwrap();
    let err = equivalent(&bin, 0x1240, &cand, "checksum", &inputs()).unwrap_err();
    assert!(
        matches!(err, sonda_match::Error::Link(ref m) if m.contains("zero-initialised")),
        "{err}"
    );
}
