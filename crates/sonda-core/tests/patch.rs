//! The patch model on the stripped licchk sample.

use sonda_core::{Analysis, Arch, Binary, Error, fit_patch};

const SAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../design/sample/licchk.stripped"
);

#[test]
fn patch_revert_and_merge_keep_original_bytes() {
    let mut bin = Binary::open(SAMPLE).unwrap();
    let orig = bin.data.clone();
    let at = bin.bytes_at(0x1380).unwrap()[..8].to_vec();

    let p = bin.patch(0x1382, &[0xcc, 0xcc]).unwrap();
    assert_eq!(
        (p.addr, p.old.as_slice(), p.new.as_slice()),
        (0x1382, &at[2..4], &[0xcc, 0xcc][..])
    );
    // Overlapping and extending: one patch spanning both, `old` still pristine.
    let m = bin.patch(0x1380, &[1, 2, 3]).unwrap();
    assert_eq!(
        (m.addr, m.old.as_slice(), m.new.as_slice()),
        (0x1380, &at[..4], &[1, 2, 3, 0xcc][..])
    );
    assert_eq!(bin.patches().len(), 1);
    // Touching but not overlapping stays separate.
    bin.patch(0x1384, &[9]).unwrap();
    assert_eq!(bin.patches().len(), 2);
    assert_eq!(&bin.bytes_at(0x1380).unwrap()[..5], &[1, 2, 3, 0xcc, 9]);

    assert!(bin.revert(0x1383).is_some());
    assert!(bin.revert(0x1383).is_none());
    assert_eq!(bin.patches().len(), 1);
    bin.revert(0x1384).unwrap();
    assert_eq!(bin.data, orig);
}

#[test]
fn patch_rejects_unbacked_and_out_of_section_ranges() {
    let mut bin = Binary::open(SAMPLE).unwrap();
    assert!(matches!(bin.patch(0x10, &[0]), Err(Error::Patch(_))));
    let text = bin.section(".text").unwrap().clone();
    assert!(matches!(
        bin.patch(text.end() - 1, &[0, 0]),
        Err(Error::Patch(_))
    ));
    if let Some(bss) = bin.section(".bss").cloned() {
        assert!(matches!(bin.patch(bss.addr, &[0]), Err(Error::Patch(_))));
    }
    assert!(bin.patches().is_empty());
}

#[test]
fn patch_insns_covers_whole_instructions_and_pads_with_nops() {
    let mut bin = Binary::open(SAMPLE).unwrap();
    let analysis = Analysis::run(&bin);
    let f = analysis.function_at(0x1380).unwrap();
    let total: usize = f.insns[..2].iter().map(|i| i.bytes.len()).sum();
    assert!(total > 3);

    let p = bin.patch_insns(&f.insns[..2], &[0x31, 0xc0, 0xc3]).unwrap();
    assert_eq!(
        p.old,
        f.insns[..2]
            .iter()
            .flat_map(|i| i.bytes.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(p.new.len(), total);
    assert_eq!(&p.new[..3], &[0x31, 0xc0, 0xc3]);
    assert!(p.new[3..].iter().all(|&b| b == 0x90));

    let too_long = vec![0x90; total + 5];
    assert!(matches!(
        bin.patch_insns(&f.insns[..2], &too_long),
        Err(Error::PatchOverflow { overflow: 5 })
    ));
    assert!(matches!(
        bin.patch_insns(&[f.insns[0].clone(), f.insns[2].clone()], &[0x90]),
        Err(Error::Patch(_))
    ));
    assert_eq!(
        fit_patch(Arch::X86_64, 4, &[1]).unwrap(),
        [1, 0x90, 0x90, 0x90]
    );
}

#[test]
fn save_and_reload_round_trip() {
    let mut bin = Binary::open(SAMPLE).unwrap();
    bin.patch(0x1380, &[0x31, 0xc0, 0xc3]).unwrap();
    let out = std::env::temp_dir().join(format!("sonda-patch-{}", std::process::id()));
    bin.save(&out).unwrap();
    let back = Binary::open(&out).unwrap();
    std::fs::remove_file(&out).unwrap();
    assert_eq!(back.data, bin.data);
    assert_eq!(&back.bytes_at(0x1380).unwrap()[..3], &[0x31, 0xc0, 0xc3]);
    assert!(back.patches().is_empty());
}

#[test]
fn rerun_keeps_functions_a_patch_orphans() {
    let mut bin = Binary::open(SAMPLE).unwrap();
    let before = Analysis::run(&bin);
    // `xor eax,eax; ret` over sub_1380: its calls to sub_1280 and sub_1240 become dead code.
    let insns = before.function("sub_1380").unwrap().insns[..2].to_vec();
    bin.patch_insns(&insns, &[0x31, 0xc0, 0xc3]).unwrap();
    assert!(Analysis::run(&bin).function("sub_1280").is_none());
    let after = Analysis::rerun(&bin, &before, &Default::default());
    let names = |a: &Analysis| {
        a.functions
            .iter()
            .map(|f| (f.addr, f.name.clone(), f.size))
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&after), names(&before));
}
