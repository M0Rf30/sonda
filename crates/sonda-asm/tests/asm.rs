//! Assembling, and the crack demo: patch licchk's `verify` to always succeed and run it.

use sonda_asm::Assembler;
use sonda_core::{Analysis, Binary};
use sonda_emu::{Arg, Emulator, Stop};

const SAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../design/sample/licchk.stripped"
);

#[test]
fn assembles_intel_statements() {
    let asm = Assembler::x86_64().unwrap();
    assert_eq!(
        asm.assemble("xor eax,eax; ret", 0x1000).unwrap(),
        [0x31, 0xc0, 0xc3]
    );
    assert_eq!(
        asm.assemble("xor eax, eax\nret\n", 0).unwrap(),
        [0x31, 0xc0, 0xc3]
    );
    assert!(asm.assemble("notamnemonic eax", 0).is_err());
    assert!(asm.assemble("  ", 0).is_err());
}

#[test]
fn relative_branches_resolve_against_the_address() {
    let asm = Assembler::x86_64().unwrap();
    // jmp rel32 from 0x13ee: target - (addr + 5) = 0x13a7 - 0x13f3 = -0x4c; short form fits too.
    let short = asm.assemble("jmp 0x13a7", 0x13ee).unwrap();
    assert_eq!(short, [0xeb, 0xb7]);
    let far = asm.assemble("call 0x1280", 0x13ee).unwrap();
    assert_eq!(far, [0xe8, 0x8d, 0xfe, 0xff, 0xff]);
    assert_eq!(
        asm.assemble("jmp 0x13a7", 0x1000).unwrap(),
        [0xe9, 0xa2, 0x03, 0x00, 0x00]
    );
}

#[test]
fn sonda_names_are_substituted() {
    let asm = Assembler::x86_64().unwrap();
    let names = |n: &str| match n {
        "sub_1280" => Some(0x1280),
        "loc_13bf" => Some(0x13bf),
        _ => None,
    };
    assert_eq!(
        asm.assemble_with("call sub_1280", 0x13ee, &names).unwrap(),
        [0xe8, 0x8d, 0xfe, 0xff, 0xff]
    );
    assert_eq!(
        asm.assemble_with("jmp loc_13bf", 0x13ee, &names).unwrap(),
        asm.assemble("jmp 0x13bf", 0x13ee).unwrap()
    );
    // Registers, immediates and unknown identifiers are not touched.
    assert_eq!(
        asm.assemble_with("mov eax, 0x1280; ret", 0, &names)
            .unwrap(),
        asm.assemble("mov eax, 0x1280; ret", 0).unwrap()
    );
    assert!(asm.assemble_with("call nowhere", 0, &names).is_err());
}

#[test]
fn crack_verify_by_patching_it_to_return_zero() {
    let asm = Assembler::x86_64().unwrap();
    let mut bin = Binary::open(SAMPLE).unwrap();
    let user = "alice";
    let wrong = [Arg::cstr(user), Arg::cstr("0000-0000-0000-0000")];

    let before = Emulator::new(&bin).unwrap().call(0x1380, &wrong).unwrap();
    assert_eq!(before.stop, Stop::Returned);
    assert_ne!(before.ret as u32, 0);

    let analysis = Analysis::run(&bin);
    let f = analysis.function_at(0x1380).unwrap();
    let code = asm.assemble("xor eax,eax; ret", 0x1380).unwrap();
    bin.patch_insns(&f.insns[..2], &code).unwrap();

    let after = Emulator::new(&bin).unwrap().call(0x1380, &wrong).unwrap();
    assert_eq!(after.stop, Stop::Returned);
    assert_eq!(after.ret as u32, 0);
}

const ARM64_SAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../design/sample/licchk.arm64.stripped"
);

#[test]
fn assembles_aarch64_statements() {
    let asm = Assembler::aarch64().unwrap();
    assert_eq!(
        asm.assemble("mov w0, #0; ret", 0xaa0).unwrap(),
        [0x00, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]
    );
    assert_eq!(
        asm.assemble("mov w0, #0", 0).unwrap(),
        [0x00, 0x00, 0x80, 0x52]
    );
    assert_eq!(asm.assemble("ret", 0).unwrap(), [0xc0, 0x03, 0x5f, 0xd6]);
    assert_eq!(asm.assemble("nop", 0).unwrap(), [0x1f, 0x20, 0x03, 0xd5]);
    assert!(asm.assemble("xor eax, eax", 0).is_err());
    assert!(
        Assembler::for_arch(sonda_core::Arch::Aarch64)
            .unwrap()
            .assemble("ret", 0)
            .is_ok()
    );
}

#[test]
fn aarch64_branches_resolve_against_the_address() {
    let asm = Assembler::aarch64().unwrap();
    // The `bl 0x9c0` of verify at 0xad0 in the sample.
    assert_eq!(
        asm.assemble("bl 0x9c0", 0xad0).unwrap(),
        0x97ff_ffbcu32.to_le_bytes()
    );
    let names = |n: &str| (n == "sub_9c0").then_some(0x9c0);
    assert_eq!(
        asm.assemble_with("bl sub_9c0", 0xad0, &names).unwrap(),
        0x97ff_ffbcu32.to_le_bytes()
    );
    assert_eq!(
        asm.assemble_with("mov x0, #0x10", 0, &names).unwrap(),
        asm.assemble("mov x0, #0x10", 0).unwrap()
    );
}

#[test]
fn crack_aarch64_verify_by_patching_it_to_return_zero() {
    let asm = Assembler::aarch64().unwrap();
    let mut bin = Binary::open(ARM64_SAMPLE).unwrap();
    let wrong = [Arg::cstr("alice"), Arg::cstr("0000-0000-0000-0000")];

    let before = Emulator::new(&bin).unwrap().call(0xaa0, &wrong).unwrap();
    assert_eq!(
        (before.stop, before.ret as u32 as i32),
        (Stop::Returned, -4)
    );

    let analysis = Analysis::run(&bin);
    let f = analysis.function_at(0xaa0).unwrap();
    let code = asm.assemble("mov w0, #0; ret", 0xaa0).unwrap();
    bin.patch_insns(&f.insns[..2], &code).unwrap();

    let after = Emulator::new(&bin).unwrap().call(0xaa0, &wrong).unwrap();
    assert_eq!((after.stop, after.ret as u32), (Stop::Returned, 0));
}
