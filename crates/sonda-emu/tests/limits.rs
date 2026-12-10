//! Guest-controlled sizes, stub addresses, run limits and heap reuse: none of them may abort the host
//! or let a run grow without bound. The libc stubs are called directly (`call` on a stub address)
//! on the licchk sample with its imports replaced by the ones a test names.

use std::time::Duration;

use sonda_core::Binary;
use sonda_emu::{Arg, EmuEvent, Emulator, Error, STUB_BASE, Stop};

const SAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../design/sample/licchk.stripped"
);

/// An emulator whose only imports are `names`; returns the address of each one's stub.
fn with_imports(names: &[&str]) -> (Emulator, Vec<u64>) {
    let mut bin = Binary::open(SAMPLE).expect("sample binary");
    bin.jump_slots.clear();
    bin.got_slots.clear();
    let slots = bin
        .sections
        .iter()
        .find(|s| s.write && s.size >= 8 * names.len() as u64)
        .expect("writable section")
        .addr;
    for (i, n) in names.iter().enumerate() {
        bin.jump_slots.insert(slots + 8 * i as u64, (*n).to_owned());
    }
    let stubs = (1..=names.len() as u64)
        .map(|i| STUB_BASE + 16 * i)
        .collect();
    (Emulator::new(&bin).expect("emulator"), stubs)
}

fn stdout_of(emu: &mut Emulator, printf: u64, fmt: &str, args: &[Arg]) -> String {
    let mut all = vec![Arg::cstr(fmt)];
    all.extend_from_slice(args);
    let run = emu.call(printf, &all).unwrap();
    assert_eq!(run.stop, Stop::Returned, "{fmt}");
    run.stdout
}

#[test]
fn oversized_lengths_fault_instead_of_aborting() {
    let (mut emu, s) = with_imports(&["memcpy", "memset", "strncpy", "memcmp"]);
    let huge = |n: u64| [Arg::buffer(16), Arg::buffer(16), Arg::Int(n)];
    for stub in &s {
        for n in [u64::MAX, 1 << 40, 17 << 20] {
            let run = emu.call(*stub, &huge(n)).unwrap();
            assert!(
                matches!(run.stop, Stop::Fault(_)),
                "stub {stub:#x} n={n:#x}: {:?}",
                run.stop
            );
        }
    }
    // The bound does not get in the way of an ordinary copy.
    let run = emu
        .call(
            s[0],
            &[Arg::buffer(8), Arg::Bytes(b"abcd".to_vec()), Arg::Int(4)],
        )
        .unwrap();
    assert_eq!(run.stop, Stop::Returned);
    assert_eq!(emu.read(run.args[0], 4).unwrap(), b"abcd");
}

#[test]
fn printf_widths_and_precisions_are_bounded() {
    let (mut emu, s) = with_imports(&["printf"]);
    let out = stdout_of(&mut emu, s[0], "%999999999999d|", &[Arg::Int(5)]);
    assert!(out.len() <= 4097 && out.ends_with("5|"), "{}", out.len());
    let out = stdout_of(&mut emu, s[0], "%.1000000d", &[Arg::Int(5)]);
    assert_eq!(out.len(), 4096);
    assert!(out.ends_with('5'));
    // A string of fields cannot add up to an unbounded output either.
    let run = emu
        .call(s[0], &[Arg::cstr(&"%4096d".repeat(8192)), Arg::Int(1)])
        .unwrap();
    assert!(matches!(run.stop, Stop::Fault(_)), "{:?}", run.stop);
}

#[test]
fn printf_star_width_and_alternate_forms_follow_c() {
    let (mut emu, s) = with_imports(&["printf"]);
    // A negative `*` width left-justifies.
    assert_eq!(
        stdout_of(
            &mut emu,
            s[0],
            "%*d|",
            &[Arg::Int((-5i64) as u64), Arg::Int(7)]
        ),
        "7    |"
    );
    assert_eq!(
        stdout_of(&mut emu, s[0], "%*d|", &[Arg::Int(3), Arg::Int(7)]),
        "  7|"
    );
    // A negative `*` precision is no precision.
    assert_eq!(
        stdout_of(
            &mut emu,
            s[0],
            "%.*d|",
            &[Arg::Int((-1i64) as u64), Arg::Int(7)]
        ),
        "7|"
    );
    assert_eq!(
        stdout_of(
            &mut emu,
            s[0],
            "%#x %#X %#x",
            &[Arg::Int(255), Arg::Int(255), Arg::Int(0)]
        ),
        "0xff 0XFF 0"
    );
    assert_eq!(
        stdout_of(&mut emu, s[0], "%#o %#o", &[Arg::Int(8), Arg::Int(0)]),
        "010 0"
    );
    assert_eq!(
        stdout_of(&mut emu, s[0], "%p %p", &[Arg::Int(0), Arg::Int(0x1234)]),
        "(nil) 0x1234"
    );
}

#[test]
fn stack_arguments_at_the_top_of_memory_fault() {
    let (mut emu, s) = with_imports(&["printf"]);
    emu.start(s[0], &[Arg::cstr("%d%d%d%d%d%d")]).unwrap();
    emu.set_reg("rsp", u64::MAX - 3).unwrap();
    assert!(matches!(
        emu.cont().unwrap(),
        EmuEvent::Stopped(Stop::Fault(_))
    ));
}

#[test]
fn jumping_into_the_stub_page_outside_a_stub_is_a_fault() {
    let (mut emu, s) = with_imports(&["strlen"]);
    // The padding after the last stub, a point inside a stub and the far end of the page.
    for addr in [s[0] + 16, s[0] + 8, STUB_BASE + 0xff0] {
        let run = emu.call(addr, &[]).unwrap();
        assert!(
            matches!(run.stop, Stop::Fault(_)),
            "{addr:#x}: {:?}",
            run.stop
        );
    }
    let run = emu.call(s[0], &[Arg::cstr("four")]).unwrap();
    assert_eq!((run.stop, run.ret), (Stop::Returned, 4));
}

#[test]
fn code_in_the_heap_counts_against_budget_and_timeout() {
    let (mut emu, _) = with_imports(&[]);
    let spin = emu.alloc_bytes(&[0xeb, 0xfe]).unwrap(); // jmp $
    emu.set_budget(10_000);
    let run = emu.call(spin, &[]).unwrap();
    assert_eq!((run.stop, run.insns), (Stop::Budget, 10_000));

    emu.set_budget(u64::MAX);
    emu.set_timeout(Duration::from_millis(50));
    let started = std::time::Instant::now();
    assert_eq!(emu.call(spin, &[]).unwrap().stop, Stop::Timeout);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn output_is_capped() {
    let (mut emu, s) = with_imports(&["puts"]);
    let text = emu
        .alloc_bytes(&[[b'a'; 600_000].as_slice(), &[0]].concat())
        .unwrap();
    // Heap code: three `puts(text)` calls, then `ret`.
    let mut code = Vec::new();
    for _ in 0..3 {
        code.extend([0x48, 0xbf]); // mov rdi, imm64
        code.extend(text.to_le_bytes());
        code.extend([0x48, 0xb8]); // mov rax, imm64
        code.extend(s[0].to_le_bytes());
        code.extend([0xff, 0xd0]); // call rax
    }
    code.push(0xc3);
    let entry = emu.alloc_bytes(&code).unwrap();
    let run = emu.call(entry, &[]).unwrap();
    assert_eq!(run.stop, Stop::Returned);
    assert_eq!(run.stdout.len(), 1 << 20);
    assert_eq!(run.insns, 10, "instructions run from the heap are counted");
}

#[test]
fn run_allocations_are_released_but_alloc_bytes_stays() {
    let (mut emu, s) = with_imports(&["malloc", "calloc"]);
    let ret = emu.alloc_bytes(&[0xc3]).unwrap();
    // Each run's by-value buffer is released for the next one: ten of half the heap fit.
    for _ in 0..10 {
        let run = emu.call(ret, &[Arg::buffer(8 << 20)]).unwrap();
        assert_eq!(run.stop, Stop::Returned);
    }
    assert_eq!(
        emu.read(ret, 1).unwrap(),
        [0xc3],
        "the explicit allocation survives"
    );
    assert!(
        Arg::parse("buf:16777217").is_err(),
        "a buffer cannot be larger than the heap"
    );

    // A block malloc handed out before is reused, and `calloc` still zeroes it.
    let p = emu.call(s[0], &[Arg::Int(64)]).unwrap().ret;
    emu.write(p, &[0x41; 64]).unwrap();
    let run = emu.call(s[1], &[Arg::Int(8), Arg::Int(8)]).unwrap();
    assert_eq!(run.ret, p);
    assert_eq!(emu.read(p, 64).unwrap(), [0u8; 64]);
}

#[test]
fn writing_code_drops_the_cached_instruction_classes() {
    let mut bin = Binary::open(SAMPLE).unwrap();
    bin.patch(0x1380, &[0x90, 0xc3]).unwrap(); // nop; ret
    let mut emu = Emulator::new(&bin).unwrap();
    assert_eq!(emu.call(0x1380, &[]).unwrap().stop, Stop::Returned);
    // `call +0` over the same address: a stale "not a call" class would leave no frame behind.
    emu.write(0x1380, &[0xe8, 0, 0, 0, 0, 0xc3]).unwrap();
    emu.start(0x1380, &[]).unwrap();
    assert_eq!(emu.step().unwrap(), EmuEvent::Step(0x1385));
    assert_eq!(emu.backtrace(), [0x1385, 0x1385]);
}

#[test]
fn libc_results_follow_c() {
    let (mut emu, s) = with_imports(&["mempcpy", "strtol", "strtoul", "atoi"]);
    let run = emu
        .call(
            s[0],
            &[Arg::buffer(8), Arg::Bytes(b"abc".to_vec()), Arg::Int(3)],
        )
        .unwrap();
    assert_eq!(
        run.ret,
        run.args[0] + 3,
        "mempcpy returns the end of the copy"
    );

    let strtol = |emu: &mut Emulator, stub: u64, text: &str| {
        emu.call(stub, &[Arg::cstr(text), Arg::Int(0), Arg::Int(10)])
            .unwrap()
            .ret
    };
    assert_eq!(
        strtol(&mut emu, s[1], "9223372036854775808"),
        i64::MAX as u64
    );
    assert_eq!(
        strtol(&mut emu, s[1], "-9223372036854775809"),
        i64::MIN as u64
    );
    assert_eq!(
        strtol(&mut emu, s[1], "-9223372036854775808"),
        i64::MIN as u64
    );
    assert_eq!(strtol(&mut emu, s[1], "-42"), (-42i64) as u64);
    assert_eq!(strtol(&mut emu, s[2], "18446744073709551616"), u64::MAX);
    assert_eq!(strtol(&mut emu, s[2], "18446744073709551615"), u64::MAX);
    // `atoi` returns an `int`: the low 32 bits, nothing above.
    let ret = emu.call(s[3], &[Arg::cstr("-5")]).unwrap().ret;
    assert_eq!(ret, u64::from((-5i32) as u32));
}

#[test]
fn memory_reads_are_bounded_and_typed() {
    let (emu, _) = with_imports(&[]);
    assert!(matches!(emu.read(0, usize::MAX), Err(Error::Arg(_))));
    assert!(matches!(
        emu.read_cstr(0x1_0000_0000_0000),
        Err(Error::Memory(_))
    ));
}
