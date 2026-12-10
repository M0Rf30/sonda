//! Matches functions of the stripped AArch64 licchk sample (`design/sample/licchk.arm64.stripped`).

use sonda_core::{Analysis, Arch, Binary};
use sonda_match::{CompileOpts, RelocKind, RowKind, Target, compile, diff};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../design/sample");

fn sample() -> (Binary, Analysis) {
    let bin = Binary::open(format!("{DIR}/licchk.arm64.stripped")).expect("sample");
    let an = Analysis::run(&bin);
    (bin, an)
}

/// Sonda names plus the real names of the stripped functions the tests need.
fn named(an: &Analysis) -> std::collections::BTreeMap<u64, String> {
    let mut names = (*an.names).clone();
    names.insert(0x9c0, "checksum".into());
    names.insert(0x9e4, "parse_key".into());
    names.insert(0xaa0, "verify".into());
    names
}

/// The sample's flags. It was built without a stack protector, so say so: distro cross compilers
/// disagree on the default (Arch's leaves it off, Ubuntu's turns it on).
fn opts(func: &str) -> CompileOpts {
    let mut opts = CompileOpts::for_arch_func(Arch::Aarch64, func);
    opts.flags.push("-fno-stack-protector".into());
    opts
}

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
    // The stripped binary names it `sub_9c0`; the candidate is the same source under that name.
    let target = Target::from_analysis(&bin, &an, 0x9c0, "sub_9c0").unwrap();
    let src = function_source("checksum").replace("checksum", "sub_9c0");
    let cand = compile(&src, &opts("sub_9c0")).unwrap();
    let report = diff(target.object(), &cand, "sub_9c0").unwrap();
    for r in &report.rows {
        println!("{:?}\t{:?}\t{:?}", r.kind, r.left, r.right);
    }
    assert_eq!(report.percent, 100.0);
    assert!(report.rows.iter().all(|r| r.kind == RowKind::Match));
}

#[test]
fn a_changed_function_scores_lower() {
    let (bin, an) = sample();
    let target = Target::from_analysis(&bin, &an, 0x9c0, "checksum").unwrap();
    let src = function_source("checksum").replace("(h << 5) + h", "(h << 3) + h");
    let cand = compile(&src, &opts("checksum")).unwrap();
    let report = diff(target.object(), &cand, "checksum").unwrap();
    assert!(report.percent < 100.0 && report.percent > 0.0);
    assert!(report.rows.iter().any(|r| r.kind != RowKind::Match));
}

#[test]
fn calls_become_named_relocations() {
    let (bin, an) = sample();
    let f = an.functions.iter().find(|f| f.addr == 0xaa0).unwrap();
    let t = Target::new(&bin, 0xaa0, f.size, "verify", &named(&an)).unwrap();
    let calls: Vec<_> = t
        .relocs
        .iter()
        .map(|r| (r.symbol.as_str(), r.kind))
        .collect();
    assert!(
        calls.contains(&("parse_key", RelocKind::Branch)),
        "{calls:?}"
    );
    assert!(
        calls.contains(&("checksum", RelocKind::Branch)),
        "{calls:?}"
    );
}

#[test]
fn verify_and_main_diff_symbolically_against_the_whole_source() {
    let (bin, an) = sample();
    let mut names = named(&an);
    names.insert(0xb0c, "decrypt.constprop.0".into());
    let src = std::fs::read_to_string(format!("{DIR}/licchk.c")).unwrap();
    for (addr, name) in [(0xaa0, "verify"), (0x800, "main")] {
        let f = an.functions.iter().find(|f| f.addr == addr).unwrap();
        let t = Target::new(&bin, addr, f.size, name, &names).unwrap();
        let cand = compile(&src, &opts(name)).unwrap();
        let report = diff(t.object(), &cand, name).unwrap();
        for r in &report.rows {
            println!("{:?}\t{:?}\t{:?}", r.kind, r.left, r.right);
        }
        println!("{name}: {}%", report.percent);
        // `main` names strings by section where the candidate has `.rodata.str1.8`.
        assert!(report.percent > 99.0, "{name}: {}", report.percent);
    }
}

#[test]
fn compile_errors_come_from_the_aarch64_compiler() {
    let err = compile("int f(void) { return x; }", &opts("f")).unwrap_err();
    assert!(
        err.to_string().starts_with("aarch64-linux-gnu-gcc failed"),
        "{err}"
    );
}

#[cfg(feature = "emu")]
mod emu {
    use sonda_match::{Arg, equivalent};

    use super::*;

    fn inputs() -> Vec<Vec<Arg>> {
        [
            "",
            "a",
            "alice",
            "The quick brown fox jumps over the lazy dog",
        ]
        .iter()
        .map(|s| vec![Arg::cstr(s)])
        .collect()
    }

    #[test]
    fn checksum_is_equivalent_by_emulation() {
        let (bin, _) = sample();
        let cand = compile(&function_source("checksum"), &opts("checksum")).unwrap();
        let rows = equivalent(&bin, 0x9c0, &cand, "checksum", &inputs()).unwrap();
        assert_eq!(rows.len(), 4);
        assert!(rows.iter().all(|r| r.agrees()), "{rows:?}");
        // The djb2 of "" is its seed.
        assert_eq!(rows[0].orig_ret, 5381);
        assert_ne!(rows[1].orig_ret, rows[2].orig_ret);
    }

    #[test]
    fn a_different_function_is_not_equivalent() {
        let (bin, _) = sample();
        let src = function_source("checksum").replace("(h << 5) + h", "(h << 3) + h");
        let cand = compile(&src, &opts("checksum")).unwrap();
        let rows = equivalent(&bin, 0x9c0, &cand, "checksum", &inputs()).unwrap();
        assert!(
            rows[0].agrees(),
            "the empty string returns the seed either way"
        );
        assert!(rows[1..].iter().all(|r| !r.agrees()), "{rows:?}");
    }

    #[test]
    fn verify_candidate_calls_back_into_the_original() {
        let (bin, an) = sample();
        // Only `verify` is compiled; `checksum` and `parse_key` stay in the original binary.
        let src = format!(
            "#include <stdint.h>\nuint32_t checksum(const char *s);\nint parse_key(const char *key, uint32_t parts[4]);\n{}",
            function_source("verify")
                .split_once("static int verify")
                .map(|(_, r)| format!("int verify{r}"))
                .unwrap()
        );
        let cand = compile(&src, &opts("verify")).unwrap();
        let cases = vec![
            vec![Arg::cstr("alice"), Arg::cstr("short")],
            vec![Arg::cstr("alice"), Arg::cstr("ZZZZ-ZZZZ-ZZZZ-ZZZZ")],
        ];
        let rows =
            sonda_match::equivalent_with_names(&bin, 0xaa0, &cand, "verify", &cases, &named(&an))
                .unwrap();
        assert!(rows.iter().all(|r| r.agrees()), "{rows:?}");
        let rets: Vec<i32> = rows.iter().map(|r| r.orig_ret as i32).collect();
        assert_eq!(rets, [-1, -3]);
    }

    #[test]
    fn candidate_imports_and_out_parameters_work() {
        let (bin, _) = sample();
        // `strlen` and `strtoul` are imports reached through trampolines.
        let cand = compile(&function_source("parse_key"), &opts("parse_key")).unwrap();
        let cases: Vec<_> = ["1A2B-3C4D-5E6F-7A8B", "short", "ZZZZ-ZZZZ-ZZZZ-ZZZZ"]
            .iter()
            .map(|k| vec![Arg::cstr(k), Arg::Bytes(vec![0; 16])])
            .collect();
        let rows = equivalent(&bin, 0x9e4, &cand, "parse_key", &cases).unwrap();
        assert!(rows.iter().all(|r| r.agrees()), "{rows:?}");
        assert_eq!(rows[0].orig_bufs[1][..4], 0x1a2bu32.to_le_bytes());
        assert_ne!(rows[0].orig_ret, rows[1].orig_ret);
    }
}
