//! Emulates functions of the stripped licchk sample (`design/sample/licchk.c`) and checks them
//! against the C logic computed in Rust.

use sonda_core::Binary;
use sonda_emu::{Arg, Emulator, Stop, decoded_strings};

const SAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../design/sample/licchk.stripped");

const K_BLOB: [u8; 25] = [
    0x13, 0x36, 0x3c, 0x3a, 0x31, 0x2c, 0x3a, 0x7f, 0x10, 0x14, 0x73, 0x7f, 0x28, 0x3a, 0x33, 0x3c, 0x30, 0x32, 0x3a, 0x7f, 0x3d,
    0x3e, 0x3c, 0x34, 0x71,
];

/// `checksum` in licchk.c.
fn checksum(s: &str) -> u32 {
    s.bytes().fold(5381u32, |h, c| (h << 5).wrapping_add(h).wrapping_add(u32::from(c)))
}

/// A key `verify` in licchk.c accepts for `user`.
fn valid_key(user: &str) -> String {
    let h = checksum(user);
    let (p1, p2) = (0x1234u32, 0x0010u32);
    let p0 = p1 ^ (h & 0xffff);
    let p3 = ((h >> 16).wrapping_sub(p2 * 33)) & 0xffff;
    format!("{p0:04X}-{p1:04X}-{p2:04X}-{p3:04X}")
}

fn emulator() -> Emulator {
    Emulator::new(&Binary::open(SAMPLE).expect("sample binary")).expect("emulator")
}

#[test]
fn decrypt_writes_the_license_string() {
    let mut emu = emulator();
    // sub_1400 is decrypt(out): the key and blob are baked in; it writes 26 bytes to `out`.
    let run = emu.call(0x1400, &[Arg::buffer(64)]).unwrap();
    assert_eq!(run.stop, Stop::Returned);
    let out = run.args[0];
    let text = emu.read_cstr(out).unwrap();
    assert!(text.starts_with("License OK"), "{text:?}");
    let expected: String = K_BLOB.iter().map(|b| (b ^ 0x5f) as char).collect();
    assert_eq!(text, expected);

    // 4 setup + nop + 9 loop iterations of 6 + terminator store + ret.
    assert_eq!((run.insns, run.trace.len()), (61, 61));
    assert_eq!(run.trace[0], 0x1400);
    assert!(run.writes.iter().any(|w| w.addr <= out && out + 26 <= w.addr + w.len as u64));
    let strings = decoded_strings(&run, &emu);
    assert!(strings.contains(&(out, expected)), "{strings:?}");
    assert!(emu.regs().iter().any(|&(n, v)| n == "rip" && v == sonda_emu::STUB_BASE));
}

#[test]
fn checksum_matches_c() {
    let mut emu = emulator();
    for input in ["", "a", "alice", "Gianluca Pacchiella 2026"] {
        let run = emu.call(0x1240, &[Arg::cstr(input)]).unwrap();
        assert_eq!(run.stop, Stop::Returned);
        assert_eq!(run.ret as u32, checksum(input), "{input:?}");
    }
}

#[test]
fn verify_runs_through_imports() {
    let mut emu = emulator();
    // sub_1380 is verify(user, key): strlen and strtoul are libc stubs, the stack canary is checked.
    let user = "alice";
    let ok = emu.call(0x1380, &[Arg::cstr(user), Arg::cstr(&valid_key(user))]).unwrap();
    assert_eq!((ok.stop, ok.ret as u32 as i32), (Stop::Returned, 0));

    let bad = emu.call(0x1380, &[Arg::cstr(user), Arg::cstr("0000-0000-0000-0000")]).unwrap();
    assert_eq!(bad.ret as u32 as i32, -4);
    let short = emu.call(0x1380, &[Arg::cstr(user), Arg::cstr("nope")]).unwrap();
    assert_eq!(short.ret as u32 as i32, -1);
    let sep = emu.call(0x1380, &[Arg::cstr(user), Arg::cstr("0000+0000-0000-0000")]).unwrap();
    assert_eq!(sep.ret as u32 as i32, -2);
}

#[test]
fn main_prints_through_stubs() {
    let mut emu = emulator();
    let user = "alice";
    let mut argv = |key: &str| {
        let ptrs = [emu.alloc_bytes(b"licchk\0").unwrap(), emu.alloc_bytes(format!("{user}\0").as_bytes()).unwrap(), emu.alloc_bytes(format!("{key}\0").as_bytes()).unwrap()];
        let table: Vec<u8> = ptrs.iter().flat_map(|p| p.to_le_bytes()).collect();
        emu.alloc_bytes(&table).unwrap()
    };
    let good = argv(&valid_key(user));
    let bad = argv("0000-0000-0000-0000");
    let run = emu.call(0x10a0, &[Arg::Int(3), Arg::Int(good)]).unwrap();
    assert_eq!((&run.stop, run.ret as u32), (&Stop::Returned, 0));
    assert_eq!(run.stdout, "License OK, welcome back.\n");
    let strings = decoded_strings(&run, &emu);
    assert!(strings.iter().any(|(_, s)| s == "License OK, welcome back."), "{strings:?}");

    let run = emu.call(0x10a0, &[Arg::Int(3), Arg::Int(bad)]).unwrap();
    assert_eq!(run.ret as u32, 1);
    assert_eq!(run.stdout, "invalid key (-4)\n");
}

#[test]
fn limits_are_reported() {
    let mut emu = emulator();
    emu.set_budget(50);
    let run = emu.call(0x1240, &[Arg::cstr(&"x".repeat(1000))]).unwrap();
    assert_eq!(run.stop, Stop::Budget);
    assert_eq!(run.insns, 50);

    emu.set_budget(1_000_000);
    emu.set_trace_cap(10);
    let run = emu.call(0x1240, &[Arg::cstr("hello")]).unwrap();
    assert_eq!((run.stop, run.trace.len()), (Stop::Returned, 10));
    assert!(run.insns > 10);
}

#[test]
fn faults_are_reported() {
    let mut emu = emulator();
    let run = emu.call(0x1240, &[Arg::Int(0xdead_0000)]).unwrap();
    assert!(matches!(run.stop, Stop::Fault(_)), "{:?}", run.stop);
}

#[test]
fn records_register_effects() {
    let mut emu = emulator();
    emu.set_record(true);
    let run = emu.call(0x1400, &[Arg::buffer(64)]).unwrap();
    assert_eq!(run.steps.len(), 61);
    assert_eq!(run.steps[1].addr, 0x1408);
    assert_eq!(run.last_values_at(0x1408), vec![("rax", 0x10)]);
    let last = run.last_values_at(0x1420);
    assert!(last.contains(&("rdx", u64::from(K_BLOB[24]))), "{last:?}");
    let store = run.steps.iter().rev().find(|s| s.addr == 0x1427).unwrap();
    assert_eq!(store.mem, vec![(run.args[0] + 24, vec![K_BLOB[24] ^ 0x5f])]);
    assert!(run.last_values_at(0xdead).is_empty());

    emu.set_step_cap(5);
    assert_eq!(emu.call(0x1400, &[Arg::buffer(64)]).unwrap().steps.len(), 5);
    emu.set_record(false);
    assert!(emu.call(0x1400, &[Arg::buffer(64)]).unwrap().steps.is_empty());
}

#[test]
fn arg_parse_forms() {
    assert_eq!(Arg::parse(" 0x10 ").unwrap(), Arg::Int(16));
    assert_eq!(Arg::parse("42").unwrap(), Arg::Int(42));
    assert_eq!(Arg::parse("-1").unwrap(), Arg::Int(u64::MAX));
    assert_eq!(Arg::parse(r#""a\n\x41\101\"b""#).unwrap(), Arg::Bytes(b"a\nAA\"b\0".to_vec()));
    assert_eq!(Arg::parse("buf:3").unwrap(), Arg::Bytes(vec![0; 3]));
    assert_eq!(Arg::parse("hex:de ad_BE").unwrap(), Arg::Bytes(vec![0xde, 0xad, 0xbe]));
    for bad in ["", "abc", "\"open", "hex:abc", "hex:zz", "buf:x", r#""\q""#] {
        assert!(Arg::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn call_text_splits_quoted_commas() {
    let mut emu = emulator();
    let key = valid_key("alice");
    let ok = emu.call_text(0x1380, &format!("\"alice\", \"{key}\"")).unwrap();
    assert_eq!((ok.stop, ok.ret as u32), (Stop::Returned, 0));
    let run = emu.call_text(0x1240, r#""a,b\",c""#).unwrap();
    assert_eq!(run.ret as u32, checksum("a,b\",c"));
    assert!(emu.call_text(0x1240, "").is_ok());
}

#[test]
fn usage_goes_to_stderr_only() {
    let mut emu = emulator();
    let name = emu.alloc_bytes(b"licchk\0").unwrap();
    let argv = emu.alloc_bytes(&name.to_le_bytes()).unwrap();
    let run = emu.call(0x10a0, &[Arg::Int(1), Arg::Int(argv)]).unwrap();
    assert_eq!(run.stop, Stop::Returned);
    assert_eq!(run.stdout, "");
    assert_eq!(run.stderr, "usage: licchk <user> <XXXX-XXXX-XXXX-XXXX>\n");
}

#[test]
fn indirect_branches_none_in_sample() {
    // licchk has no indirect call/jmp into its own code (PLT slots resolve to libc stubs, which are omitted).
    let mut emu = emulator();
    let run = emu.call_text(0x1380, "\"alice\", \"nope\"").unwrap();
    assert!(run.indirect.is_empty());
}
