//! The same emulation checks as `licchk.rs`, on the AArch64 build of the sample.

use sonda_core::Binary;
use sonda_emu::{Arg, EmuEvent, EmuSession, Emulator, STUB_BASE, Stop, decoded_strings};

const SAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../design/sample/licchk.arm64.stripped"
);

const MAIN: u64 = 0x800;
const CHECKSUM: u64 = 0x9c0;
const PARSE_KEY: u64 = 0x9e4;
const VERIFY: u64 = 0xaa0;
const DECRYPT: u64 = 0xb0c;
/// The instruction after `bl parse_key` in `verify`.
const AFTER_PARSE: u64 = 0xabc;
const KEY: &str = "AAAA-BBBB-CCCC-DDDD";
const LICENSE: &str = "License OK, welcome back.";

fn checksum(s: &str) -> u32 {
    s.bytes().fold(5381u32, |h, c| {
        (h << 5).wrapping_add(h).wrapping_add(u32::from(c))
    })
}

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

fn reg(emu: &Emulator, name: &str) -> u64 {
    emu.regs().iter().find(|r| r.0 == name).unwrap().1
}

#[test]
fn decrypt_writes_the_license_string() {
    let mut emu = emulator();
    // decrypt(out): the key and blob are baked in; the 16-byte head is copied with a SIMD store.
    let run = emu.call(DECRYPT, &[Arg::buffer(64)]).unwrap();
    assert_eq!(run.stop, Stop::Returned);
    let out = run.args[0];
    assert_eq!(emu.read_cstr(out).unwrap(), LICENSE);
    assert_eq!(run.trace[0], DECRYPT);
    assert_eq!(run.insns, 7 + 9 * 6 + 2);
    assert!(
        run.writes
            .iter()
            .any(|w| w.addr <= out && out + 26 <= w.addr + w.len as u64)
    );
    let strings = decoded_strings(&run, &emu);
    assert!(strings.contains(&(out, LICENSE.into())), "{strings:?}");
    assert_eq!(reg(&emu, "pc"), STUB_BASE);
}

#[test]
fn checksum_matches_c() {
    let mut emu = emulator();
    for input in ["", "a", "alice", "Gianluca Pacchiella 2026"] {
        let run = emu.call(CHECKSUM, &[Arg::cstr(input)]).unwrap();
        assert_eq!(run.stop, Stop::Returned);
        assert_eq!(run.ret as u32, checksum(input), "{input:?}");
    }
}

#[test]
fn verify_runs_through_imports() {
    let mut emu = emulator();
    let user = "alice";
    let ok = emu
        .call(VERIFY, &[Arg::cstr(user), Arg::cstr(&valid_key(user))])
        .unwrap();
    assert_eq!((ok.stop, ok.ret as u32 as i32), (Stop::Returned, 0));
    let x = emu.call(VERIFY, &[Arg::cstr("x"), Arg::cstr(KEY)]).unwrap();
    assert_eq!((x.stop, x.ret as u32 as i32), (Stop::Returned, -4));
    let bad = emu
        .call(VERIFY, &[Arg::cstr(user), Arg::cstr("0000-0000-0000-0000")])
        .unwrap();
    assert_eq!(bad.ret as u32 as i32, -4);
    let short = emu
        .call(VERIFY, &[Arg::cstr(user), Arg::cstr("nope")])
        .unwrap();
    assert_eq!(short.ret as u32 as i32, -1);
    let sep = emu
        .call(VERIFY, &[Arg::cstr(user), Arg::cstr("0000+0000-0000-0000")])
        .unwrap();
    assert_eq!(sep.ret as u32 as i32, -2);
    let hex = emu
        .call(VERIFY, &[Arg::cstr(user), Arg::cstr("000g-0000-0000-0000")])
        .unwrap();
    assert_eq!(hex.ret as u32 as i32, -3);
}

#[test]
fn main_prints_through_stubs() {
    let mut emu = emulator();
    let user = "alice";
    let mut argv = |key: &str| {
        let ptrs = [
            emu.alloc_bytes(b"licchk\0").unwrap(),
            emu.alloc_bytes(format!("{user}\0").as_bytes()).unwrap(),
            emu.alloc_bytes(format!("{key}\0").as_bytes()).unwrap(),
        ];
        let table: Vec<u8> = ptrs.iter().flat_map(|p| p.to_le_bytes()).collect();
        emu.alloc_bytes(&table).unwrap()
    };
    let good = argv(&valid_key(user));
    let bad = argv("0000-0000-0000-0000");
    let run = emu.call(MAIN, &[Arg::Int(3), Arg::Int(good)]).unwrap();
    assert_eq!((&run.stop, run.ret as u32), (&Stop::Returned, 0));
    assert_eq!(run.stdout, format!("{LICENSE}\n"));

    let run = emu.call(MAIN, &[Arg::Int(3), Arg::Int(bad)]).unwrap();
    assert_eq!(run.ret as u32, 1);
    assert_eq!(run.stdout, "invalid key (-4)\n");

    let name = emu.alloc_bytes(b"licchk\0").unwrap();
    let argv = emu.alloc_bytes(&name.to_le_bytes()).unwrap();
    let run = emu.call(MAIN, &[Arg::Int(1), Arg::Int(argv)]).unwrap();
    assert_eq!(
        (run.stdout.as_str(), run.stderr.as_str()),
        ("", "usage: licchk <user> <XXXX-XXXX-XXXX-XXXX>\n")
    );
}

#[test]
fn limits_faults_and_records() {
    let mut emu = emulator();
    emu.set_budget(50);
    let run = emu.call(CHECKSUM, &[Arg::cstr(&"x".repeat(1000))]).unwrap();
    assert_eq!((run.stop, run.insns), (Stop::Budget, 50));
    emu.set_budget(1_000_000);

    let run = emu.call(CHECKSUM, &[Arg::Int(0xdead_0000)]).unwrap();
    assert!(matches!(run.stop, Stop::Fault(_)), "{:?}", run.stop);

    emu.set_record(true);
    let run = emu.call(DECRYPT, &[Arg::buffer(64)]).unwrap();
    assert_eq!(run.steps.len() as u64, run.insns);
    assert_eq!(run.last_values_at(0xb10), vec![("x1", 0x10)]);
    let store = run.steps.iter().rev().find(|s| s.addr == 0xb30).unwrap();
    assert_eq!(
        store.mem,
        vec![(run.args[0] + 24, vec![LICENSE.as_bytes()[24]])]
    );
}

#[test]
fn call_text_and_indirect() {
    let mut emu = emulator();
    let key = valid_key("alice");
    let ok = emu
        .call_text(VERIFY, &format!("\"alice\", \"{key}\""))
        .unwrap();
    assert_eq!((ok.stop, ok.ret as u32), (Stop::Returned, 0));
    assert!(ok.indirect.is_empty());
}

mod interactive {
    use super::*;

    fn started() -> Emulator {
        let mut emu = emulator();
        emu.start(VERIFY, &[Arg::cstr("x"), Arg::cstr(KEY)])
            .unwrap();
        emu
    }

    fn step_to(emu: &mut Emulator, pc: u64) {
        while emu.pc() != pc {
            assert!(matches!(emu.step().unwrap(), EmuEvent::Step(_)));
        }
    }

    #[test]
    fn breakpoint_step_over_and_finish() {
        let mut emu = started();
        emu.add_breakpoint(AFTER_PARSE);
        assert_eq!(emu.breakpoints(), [AFTER_PARSE]);
        assert_eq!(emu.cont().unwrap(), EmuEvent::Breakpoint(AFTER_PARSE));
        assert_eq!(emu.pc(), AFTER_PARSE);
        assert_eq!(emu.backtrace(), [AFTER_PARSE]);

        // step_over the bl lands on the next instruction; a breakpoint there is not hit again.
        let mut emu = started();
        emu.add_breakpoint(AFTER_PARSE);
        step_to(&mut emu, AFTER_PARSE - 4);
        assert_eq!(emu.step_over().unwrap(), EmuEvent::Breakpoint(AFTER_PARSE));

        let mut emu = started();
        step_to(&mut emu, AFTER_PARSE - 4);
        assert_eq!(emu.step_over().unwrap(), EmuEvent::Step(AFTER_PARSE));

        // Step into parse_key: backtrace is [pc in parse_key, return address in verify].
        let mut emu = started();
        step_to(&mut emu, AFTER_PARSE - 4);
        assert_eq!(emu.step().unwrap(), EmuEvent::Step(PARSE_KEY));
        assert_eq!(emu.backtrace(), [PARSE_KEY, AFTER_PARSE]);
        assert_eq!(reg(&emu, "x30"), AFTER_PARSE);
        emu.step().unwrap();
        emu.step().unwrap();
        let bt = emu.backtrace();
        assert_eq!((bt.len(), bt[1]), (2, AFTER_PARSE));
        assert!((PARSE_KEY..VERIFY).contains(&bt[0]), "{bt:x?}");
        assert_eq!(emu.finish().unwrap(), EmuEvent::Step(AFTER_PARSE));
        assert_eq!(emu.backtrace(), [AFTER_PARSE]);

        // Backtrace inside a libc stub reached from parse_key.
        let mut emu = started();
        step_to(&mut emu, AFTER_PARSE - 4);
        emu.step().unwrap();
        while emu.pc() < STUB_BASE {
            emu.step().unwrap();
        }
        let bt = emu.backtrace();
        assert_eq!(bt.len(), 3, "{bt:x?}");
        assert_eq!(bt[2], AFTER_PARSE);
        assert!((PARSE_KEY..VERIFY).contains(&(bt[1] - 4)), "{bt:x?}");

        // cont to the end: verify returns -4.
        let mut emu = started();
        let EmuEvent::Returned(ret) = emu.cont().unwrap() else {
            panic!()
        };
        assert_eq!(ret as u32 as i32, -4);
        assert!(!emu.is_running());
        assert!(matches!(emu.step(), Err(sonda_emu::Error::NotRunning)));
    }

    #[test]
    fn state_accessors() {
        let mut emu = emulator();
        emu.start(DECRYPT, &[Arg::buffer(64)]).unwrap();
        let names: Vec<_> = emu.regs().iter().map(|r| r.0).collect();
        assert_eq!(
            (names[0], names[30], names[31], names[32], names[33]),
            ("x0", "x30", "sp", "pc", "nzcv")
        );
        assert_eq!(reg(&emu, "x30"), STUB_BASE);
        assert_eq!(reg(&emu, "sp") % 16, 0);
        assert_eq!(reg(&emu, "pc"), DECRYPT);
        emu.set_reg("x5", 7).unwrap();
        assert_eq!(reg(&emu, "x5"), 7);
        assert!(emu.set_reg("rax", 1).is_err());
        assert!(matches!(emu.cont().unwrap(), EmuEvent::Returned(_)));
    }

    #[test]
    fn stepping_a_libc_stub_is_one_step() {
        let mut emu = started();
        let (mut steps, mut seen_stub) = (0, false);
        loop {
            match emu.step().unwrap() {
                EmuEvent::Step(pc) => seen_stub |= pc >= STUB_BASE,
                EmuEvent::Returned(_) => break,
                e => panic!("{e:?}"),
            }
            steps += 1;
            assert!(steps < 10_000);
        }
        assert!(seen_stub);
        assert_eq!(emu.output(), (String::new(), String::new()));
    }

    #[test]
    fn session_runs_on_its_own_thread() {
        let s = EmuSession::spawn(
            std::path::Path::new(SAMPLE),
            VERIFY,
            vec![Arg::cstr("x"), Arg::cstr(KEY)],
            vec![AFTER_PARSE],
        )
        .unwrap();
        assert_eq!(s.cont().unwrap(), EmuEvent::Breakpoint(AFTER_PARSE));
        assert_eq!(s.backtrace().unwrap(), [AFTER_PARSE]);
        let EmuEvent::Returned(ret) = s.cont().unwrap() else {
            panic!()
        };
        assert_eq!(ret as u32 as i32, -4);
    }
}
