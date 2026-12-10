//! Targets and compiler runs built from hand-made bytes, so they need no sample and no cross compiler.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use sonda_core::Binary;
use sonda_match::{CompileOpts, Error, RelocKind, Target, compile};

const TEXT: u64 = 0x1000;
const DATA: u64 = 0x3000;

/// A minimal ELF64 executable: `.text` at 0x1000 holding `text` (padded to 0x200 bytes) and
/// 0x40 bytes of `.data` at 0x3000.
fn elf(machine: u16, text: &[u8]) -> Binary {
    let mut text = text.to_vec();
    text.resize(0x200, 0);
    let (text_off, data_off) = (0x40u64, 0x40 + 0x200);
    let shstr = b"\0.text\0.data\0.shstrtab\0";
    let shstr_off = data_off + 0x40;
    let sh_off = (shstr_off + shstr.len() as u64).next_multiple_of(8);

    let mut out = Vec::new();
    out.extend([0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.extend(2u16.to_le_bytes()); // ET_EXEC
    out.extend(machine.to_le_bytes());
    out.extend(1u32.to_le_bytes());
    out.extend(TEXT.to_le_bytes()); // entry
    out.extend(0u64.to_le_bytes()); // phoff
    out.extend(sh_off.to_le_bytes());
    out.extend(0u32.to_le_bytes());
    out.extend([64, 0, 0, 0, 0, 0, 64, 0, 4, 0, 3, 0]); // ehsize, phentsize, phnum, shentsize, shnum, shstrndx
    assert_eq!(out.len() as u64, text_off);
    out.extend(&text);
    out.extend([0u8; 0x40]);
    out.extend(shstr);
    out.resize(sh_off as usize, 0);

    let mut section = |name: u32, ty: u32, flags: u64, addr: u64, off: u64, size: u64| {
        out.extend(name.to_le_bytes());
        out.extend(ty.to_le_bytes());
        out.extend(flags.to_le_bytes());
        out.extend(addr.to_le_bytes());
        out.extend(off.to_le_bytes());
        out.extend(size.to_le_bytes());
        out.extend([0u8; 8]); // link, info
        out.extend(16u64.to_le_bytes());
        out.extend(0u64.to_le_bytes());
    };
    section(0, 0, 0, 0, 0, 0);
    section(1, 1, 0x6, TEXT, text_off, 0x200); // PROGBITS, ALLOC | EXEC
    section(7, 1, 0x3, DATA, data_off, 0x40); // PROGBITS, ALLOC | WRITE
    section(13, 3, 0, 0, shstr_off, shstr.len() as u64);
    Binary::parse("synthetic".into(), out).unwrap()
}

fn a64(words: &[u32]) -> Binary {
    elf(
        183,
        &words
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect::<Vec<_>>(),
    )
}

const ADRP_X0_DATA: u32 = 0xd000_0000; // adrp x0, 0x3000 from 0x1000: two pages up
const ADD_X0_X0_16: u32 = 0x9100_4000; // add x0, x0, #16
const RET: u32 = 0xd65f_03c0;

fn kinds(bin: &Binary, words: usize) -> Vec<(u64, RelocKind, String, i64)> {
    let t = Target::new(bin, TEXT, 4 * words as u64, "f", &BTreeMap::new()).unwrap();
    t.relocs
        .iter()
        .map(|r| (r.offset, r.kind, r.symbol.clone(), r.addend))
        .collect()
}

#[test]
fn a_page_register_survives_instructions_that_do_not_write_it() {
    // adrp x0, <.data>; <something not touching x0>; add x0, x0, #16; ret
    let paired = |between: u32| {
        let want = vec![
            (0, RelocKind::Page, ".data".to_owned(), 0x10),
            (8, RelocKind::AddLo12, ".data".to_owned(), 0x10),
        ];
        let bin = a64(&[ADRP_X0_DATA, between, ADD_X0_X0_16, RET]);
        assert_eq!(kinds(&bin, 4), want, "after {between:#010x}");
    };
    paired(0x5400_0040); // b.eq +8: the low bits are the condition, not x0
    paired(0xf900_07e0); // str x0, [sp, #8]
    paired(0xb400_0040); // cbz x0, +8
    paired(0x2a1f_03e1); // mov w1, wzr: another register
    paired(0xa900_07e0); // stp x0, x1, [sp]
    paired(0xf100_001f); // cmp x0, #0
    paired(0x7a40_0820); // ccmp w1, #0, #0, eq: nzcv bits

    // Writing x0 does end the pairing: the add is then ordinary arithmetic.
    for clobber in [
        0xd280_0000u32, /* mov x0, #0 */
        0xf940_03e0,    /* ldr x0, [sp] */
        0xa940_07e0,    /* ldp x0, x1, [sp] */
    ] {
        let bin = a64(&[ADRP_X0_DATA, clobber, ADD_X0_X0_16, RET]);
        assert!(
            kinds(&bin, 4).iter().all(|r| r.1 != RelocKind::AddLo12),
            "{clobber:#x}"
        );
    }
}

#[test]
fn a_hung_compiler_is_killed_at_the_deadline() {
    // `sh -c 'exec sleep 30' sh -x c -c -o …`: the extra arguments are only $0 and positionals.
    let opts = CompileOpts {
        cc: "sh".into(),
        flags: ["-c", "exec sleep 30", "sh"].map(String::from).into(),
        func: String::new(),
        timeout: Duration::from_millis(300),
    };
    let start = Instant::now();
    let err = compile("int f(void) { return 0; }", &opts).unwrap_err();
    assert!(matches!(err, Error::Timeout { .. }), "{err}");
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn a_missing_function_is_reported_as_such_not_as_the_injected_line() {
    let Ok(obj) = compile(
        "int other(void) { return 1; }",
        &CompileOpts::for_func("other"),
    ) else {
        eprintln!("no C compiler, skipping");
        return;
    };
    assert!(!obj.is_empty());
    match compile(
        "static int other(void) { return 1; }",
        &CompileOpts::for_func("missing"),
    ) {
        Err(Error::NoSymbol(name)) => assert_eq!(name, "missing"),
        other => panic!("{other:?}"),
    }
}
