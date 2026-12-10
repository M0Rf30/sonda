#![cfg(target_arch = "x86_64")]

use std::path::PathBuf;

use sonda_debug::{Debugger, Event};

const KEY: &str = "AAAA-BBBB-CCCC-DDDD";

fn licchk() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../design/sample/licchk.stripped")
}

fn start(user: &str) -> Debugger {
    Debugger::spawn(licchk(), &[user.to_owned(), KEY.to_owned()], None).expect("spawn licchk")
}

fn reg(d: &Debugger, name: &str) -> u64 {
    d.regs()
        .unwrap()
        .into_iter()
        .find(|(n, _)| *n == name)
        .unwrap()
        .1
}

#[test]
fn breakpoint_at_verify_sees_both_args() {
    let d = start("x");
    assert_ne!(d.base(), 0, "PIE with ASLR disabled has a non-zero base");
    d.add_breakpoint(0x1380).unwrap();
    assert_eq!(d.breakpoints().unwrap(), vec![0x1380]);
    assert_eq!(d.cont().unwrap(), Event::Breakpoint(0x1380));
    assert_eq!(d.pc().unwrap(), 0x1380);
    assert_eq!(reg(&d, "rip"), 0x1380);
    // verify(user, key): rdi = argv[1], rsi = argv[2].
    assert_eq!(d.read_cstring(reg(&d, "rdi"), 64).unwrap(), "x");
    assert_eq!(d.read_cstring(reg(&d, "rsi"), 64).unwrap(), KEY);
    // The inserted int3 is invisible to memory reads.
    assert_eq!(d.read_mem(0x1380, 1).unwrap(), vec![0x53]);
    let names: Vec<_> = d.regs().unwrap().iter().map(|r| r.0).collect();
    assert_eq!(names[0], "rax");
    assert_eq!(names[16], "rip");
    assert_eq!(names[17], "eflags");
    // The return address on the stack points back into main.
    let ret = d.stack(1).unwrap()[0].1;
    let ret_file = ret - d.base();
    assert!((0x10a0..0x1240).contains(&ret_file), "{ret_file:#x}");
}

#[test]
fn step_over_call_then_run_to_exit() {
    let d = start("x");
    d.add_breakpoint(0x1380).unwrap();
    assert_eq!(d.cont().unwrap(), Event::Breakpoint(0x1380));
    d.remove_breakpoint(0x1380).unwrap();
    // 0x1380..0x139c: 7 non-call instructions.
    let mut ev = d.step().unwrap();
    while d.pc().unwrap() != 0x139c {
        ev = d.step().unwrap();
        assert!(matches!(ev, Event::Step(_)), "{ev:?}");
    }
    assert_eq!(ev, Event::Step(0x139c));
    assert_eq!(d.step_over().unwrap(), Event::Step(0x13a1));
    assert_eq!(reg(&d, "rax"), 0, "parse_key succeeded");
    assert_eq!(d.cont().unwrap(), Event::Exited(1));
    let (out, err) = d.take_output().unwrap();
    assert!(
        out.contains("invalid key (-4)"),
        "stdout={out:?} stderr={err:?}"
    );
    assert!(d.regs().is_err());
}

#[test]
fn finish_returns_to_caller() {
    let d = start("x");
    d.add_breakpoint(0x1280).unwrap(); // parse_key
    assert_eq!(d.cont().unwrap(), Event::Breakpoint(0x1280));
    assert_eq!(d.finish().unwrap(), Event::Step(0x13a1));
    assert_eq!(reg(&d, "rax"), 0);
    d.remove_breakpoint(0x1280).unwrap();
    assert_eq!(d.cont().unwrap(), Event::Exited(1));
    let (out, _) = d.take_output().unwrap();
    assert_eq!(out, "invalid key (-4)\n");
}

#[test]
fn breakpoint_in_loop_hits_every_iteration() {
    // checksum("abc") iterates its 0x1260 loop body three times.
    let d = start("abc");
    d.add_breakpoint(0x1260).unwrap();
    let mut seen = Vec::new();
    for _ in 0..3 {
        assert_eq!(d.cont().unwrap(), Event::Breakpoint(0x1260));
        assert_eq!(d.pc().unwrap(), 0x1260);
        seen.push(reg(&d, "rdi"));
    }
    assert_eq!(seen[1], seen[0] + 1);
    assert_eq!(seen[2], seen[0] + 2);
    assert_eq!(d.read_mem(0x1260, 2).unwrap(), vec![0x89, 0xc1]);
    assert_eq!(d.cont().unwrap(), Event::Exited(1));
    assert!(d.take_output().unwrap().0.contains("invalid key"));
}

#[test]
fn set_reg_changes_control_flow() {
    // Force parse_key's caller to see rax == 0, then skip to the failure path with rax set.
    let d = start("x");
    d.add_breakpoint(0x13a1).unwrap();
    assert_eq!(d.cont().unwrap(), Event::Breakpoint(0x13a1));
    d.set_reg("rax", 0xfffffffe).unwrap();
    assert_eq!(reg(&d, "rax"), 0xfffffffe);
    d.set_reg("rip", 0x13a1).unwrap();
    assert_eq!(d.pc().unwrap(), 0x13a1);
    assert!(d.set_reg("nope", 1).is_err());
    assert_eq!(d.cont().unwrap(), Event::Exited(1));
    assert!(d.take_output().unwrap().0.contains("invalid key (-2)"));
}

#[test]
fn stdin_is_fed_and_signals_are_reported() {
    let d = Debugger::spawn("/bin/cat", &[], Some(b"hello\n".to_vec())).unwrap();
    assert_eq!(d.cont().unwrap(), Event::Exited(0));
    assert_eq!(d.take_output().unwrap().0, "hello\n");

    let d = Debugger::spawn("/bin/sh", &["-c".into(), "kill -SEGV $$".into()], None).unwrap();
    match d.cont().unwrap() {
        Event::Signal(s, _) => assert_eq!(s, "SIGSEGV"),
        other => panic!("{other:?}"),
    }
    assert_eq!(d.cont().unwrap(), Event::Signaled("SIGSEGV".into()));
}

#[test]
fn interrupt_stops_a_running_debuggee() {
    let d = std::sync::Arc::new(
        Debugger::spawn(
            "/bin/sh",
            &["-c".into(), "while :; do :; done".into()],
            None,
        )
        .unwrap(),
    );
    let d2 = d.clone();
    let t = std::thread::spawn(move || d2.cont().unwrap());
    std::thread::sleep(std::time::Duration::from_millis(200));
    d.interrupt().unwrap();
    assert!(matches!(t.join().unwrap(), Event::Signal(s, _) if s == "SIGSTOP"));
    d.kill().unwrap();
    assert!(!d.is_alive().unwrap());
}
