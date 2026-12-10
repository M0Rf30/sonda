use std::path::PathBuf;

use sonda_decomp::Kuna;

#[test]
fn licchk_pseudocode_and_line_maps() {
    let Some(kuna) = Kuna::locate() else {
        eprintln!("skipping: kuna not found (set KUNA or add it to PATH)");
        return;
    };
    println!("using {}", kuna.version().unwrap());
    let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../design/sample/licchk.stripped");
    let d = kuna.decompile_all(&bin).unwrap();

    let main = &d.functions[&0x10a0];
    assert_eq!(main.name, "main");
    assert!(main.error.is_none() && main.code.contains("main"));
    assert!(!main.lines.is_empty());

    let f = &d.functions[&0x1380];
    assert_eq!(f.name, "sub_1380");
    assert!(f.error.is_none());
    let (idx, text) = f
        .code
        .lines()
        .enumerate()
        .find(|(_, l)| l.contains("sub_1280("))
        .expect("call to sub_1280");
    let line = idx + 1;
    assert_eq!(f.addrs_for_line(line), [0x1384, 0x139c], "{text}");
    assert_eq!(f.lines_for_addr(0x139c).collect::<Vec<_>>(), [line]);
    assert!(f.addrs_for_line(1).is_empty());

    // Same expectations as the design data (design/sample/sonda.json).
    let sonda: serde_json::Value =
        serde_json::from_slice(&std::fs::read(bin.with_file_name("sonda.json")).unwrap()).unwrap();
    let expected = sonda["functions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["addr"] == 0x1380)
        .unwrap();
    for m in expected["lines"].as_array().unwrap() {
        let addrs: Vec<u64> = m["addrs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_u64().unwrap())
            .collect();
        assert_eq!(
            f.addrs_for_line(m["line"].as_u64().unwrap() as usize),
            addrs
        );
    }
    assert_eq!(f.lines.len(), expected["lines"].as_array().unwrap().len());
}

#[test]
fn aarch64_licchk_pseudocode_and_line_maps() {
    let Some(kuna) = Kuna::locate() else {
        eprintln!("skipping: kuna not found (set KUNA or add it to PATH)");
        return;
    };
    let bin =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../design/sample/licchk.arm64.stripped");
    let d = kuna.decompile_all(&bin).unwrap();

    let main = &d.functions[&0x800];
    assert_eq!(main.name, "main");
    assert!(main.error.is_none() && main.code.contains("main") && !main.lines.is_empty());

    let f = &d.functions[&0xaa0];
    assert_eq!(f.name, "sub_aa0");
    assert!(f.error.is_none());
    let (idx, text) = f
        .code
        .lines()
        .enumerate()
        .find(|(_, l)| l.contains("sub_9e4("))
        .expect("call to sub_9e4");
    assert_eq!(f.addrs_for_line(idx + 1), [0xab4, 0xab8], "{text}");
    assert!(f.addrs_for_line(1).is_empty());
}
