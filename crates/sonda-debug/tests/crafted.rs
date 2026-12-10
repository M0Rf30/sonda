//! Debuggees assembled by hand into tiny static ELF files: recursion, `fork` and threads.

#![cfg(target_arch = "x86_64")]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use sonda_debug::{Debugger, Event};

const BASE: u64 = 0x40_0000;
/// File offset (and `BASE`-relative address) of the first code byte.
const CODE_OFF: u64 = 0x78;
const CODE: u64 = BASE + CODE_OFF;

/// Machine code under construction; label offsets are relative to [`CODE`].
#[derive(Default)]
struct Asm(Vec<u8>);

impl Asm {
    fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }

    fn here(&self) -> usize {
        self.0.len()
    }

    fn addr(&self, label: usize) -> u64 {
        CODE + label as u64
    }

    /// `jcc rel8` (opcode `op`) to a label that is not known yet; returns the displacement slot.
    fn jcc(&mut self, op: u8) -> usize {
        self.bytes(&[op, 0]);
        self.here() - 1
    }

    fn patch_here(&mut self, slot: usize) {
        self.0[slot] = (self.here() - slot - 1) as u8;
    }

    /// `call rel32` to `target`.
    fn call(&mut self, target: usize) -> &mut Self {
        let rel = target as i64 - (self.here() as i64 + 5);
        self.bytes(&[0xe8]).bytes(&(rel as i32).to_le_bytes())
    }

    /// `write(1, <byte at label>, 1)` then `exit_group(0)`.
    fn say_and_exit(&mut self, msg: usize) -> &mut Self {
        self.bytes(&[0xbf, 1, 0, 0, 0]); // mov edi, 1
        let rel = msg as i64 - (self.here() as i64 + 7);
        self.bytes(&[0x48, 0x8d, 0x35])
            .bytes(&(rel as i32).to_le_bytes()); // lea rsi, [rip+msg]
        self.bytes(&[0xba, 1, 0, 0, 0]); // mov edx, 1
        self.bytes(&[0xb8, 1, 0, 0, 0, 0x0f, 0x05]); // mov eax, 1; syscall
        self.exit_group()
    }

    fn exit_group(&mut self) -> &mut Self {
        self.bytes(&[0x31, 0xff, 0xb8, 0xe7, 0, 0, 0, 0x0f, 0x05]) // xor edi, edi; mov eax, 231; syscall
    }
}

/// A static ELF64 with one RWX segment holding `code` and 64 KiB of zeroed memory after it.
fn write_elf(name: &str, entry: usize, code: &[u8]) -> PathBuf {
    let size = CODE_OFF + code.len() as u64;
    let mut f = Vec::new();
    f.extend_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    f.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    f.extend_from_slice(&62u16.to_le_bytes()); // x86-64
    f.extend_from_slice(&1u32.to_le_bytes());
    f.extend_from_slice(&(CODE + entry as u64).to_le_bytes());
    f.extend_from_slice(&64u64.to_le_bytes()); // phoff
    f.extend_from_slice(&0u64.to_le_bytes()); // shoff
    f.extend_from_slice(&0u32.to_le_bytes());
    f.extend_from_slice(&64u16.to_le_bytes());
    f.extend_from_slice(&56u16.to_le_bytes());
    f.extend_from_slice(&1u16.to_le_bytes()); // phnum
    f.extend_from_slice(&[0; 6]); // shentsize, shnum, shstrndx
    f.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    f.extend_from_slice(&7u32.to_le_bytes()); // RWX
    f.extend_from_slice(&0u64.to_le_bytes());
    f.extend_from_slice(&BASE.to_le_bytes());
    f.extend_from_slice(&BASE.to_le_bytes());
    f.extend_from_slice(&size.to_le_bytes());
    f.extend_from_slice(&(size + 0x10000).to_le_bytes());
    f.extend_from_slice(&0x1000u64.to_le_bytes());
    assert_eq!(f.len() as u64, CODE_OFF);
    f.extend_from_slice(code);

    let path = std::env::temp_dir().join(format!("sonda-debug-{}-{name}", std::process::id()));
    std::fs::write(&path, f).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn reg(d: &Debugger, name: &str) -> u64 {
    d.regs()
        .unwrap()
        .into_iter()
        .find(|(n, _)| *n == name)
        .unwrap()
        .1
}

/// `f(n)` calls itself `n` times deep; `main` calls `f(3)`. Returns the path and the address of the
/// recursive `call` (whose return address is `+5`, also the `ret`) and the address after `main`'s call.
fn recursion(name: &str) -> (PathBuf, u64, u64) {
    let mut a = Asm::default();
    a.bytes(&[0x85, 0xff]); // f: test edi, edi
    let done = a.jcc(0x74); // jz done
    a.bytes(&[0xff, 0xcf]); // dec edi
    let site = a.here();
    a.call(0); // call f
    a.patch_here(done);
    a.bytes(&[0xc3]); // done: ret
    let main = a.here();
    a.bytes(&[0xbf, 3, 0, 0, 0]); // mov edi, 3
    a.call(0);
    let after = a.here();
    a.exit_group();
    (
        write_elf(name, main, &a.0),
        a.addr(site),
        a.addr(after),
    )
}

#[test]
fn step_over_survives_recursion_through_the_call_site() {
    let (path, site, _) = recursion("step-over-recursion");
    let d = Debugger::spawn(&path, &[], None).unwrap();
    d.add_breakpoint(site).unwrap();
    // First arrival: f(3), about to call f(2), which calls f(1), f(0) through the same site.
    assert_eq!(d.cont().unwrap(), Event::Breakpoint(site));
    assert_eq!(reg(&d, "rdi"), 2);
    let sp = reg(&d, "rsp");
    d.remove_breakpoint(site).unwrap();
    // The inner returns land on `site + 5` with deeper stacks first; only the outermost one counts.
    assert_eq!(d.step_over().unwrap(), Event::Step(site + 5));
    assert_eq!(reg(&d, "rsp"), sp);
    assert_eq!(d.cont().unwrap(), Event::Exited(0));
}

#[test]
fn finish_survives_recursion_through_the_call_site() {
    let (path, site, after) = recursion("finish-recursion");
    let d = Debugger::spawn(&path, &[], None).unwrap();
    d.add_breakpoint(site).unwrap();
    assert_eq!(d.cont().unwrap(), Event::Breakpoint(site));
    d.remove_breakpoint(site).unwrap();
    // f(3) returns into `main`.
    assert_eq!(d.finish().unwrap(), Event::Step(after));
    assert_eq!(d.cont().unwrap(), Event::Exited(0));
}

#[test]
fn a_breakpoint_in_a_forked_child_does_not_kill_it() {
    let mut a = Asm::default();
    a.bytes(b"pc"); // msgs
    let entry = a.here();
    a.bytes(&[0xb8, 57, 0, 0, 0, 0x0f, 0x05]); // fork
    a.bytes(&[0x41, 0x89, 0xc4]); // mov r12d, eax
    let bp = a.here();
    a.bytes(&[0x90]); // nop: both the parent and the child run it
    a.bytes(&[0x45, 0x85, 0xe4]); // test r12d, r12d
    let child = a.jcc(0x74); // jz child
    // Parent: wait4(-1, 0, 0, 0), then say `p`.
    a.bytes(&[
        0xbf, 0xff, 0xff, 0xff, 0xff, 0x31, 0xf6, 0x31, 0xd2, 0x45, 0x31, 0xd2, 0xb8, 61, 0, 0, 0,
        0x0f, 0x05,
    ]);
    a.say_and_exit(0);
    a.patch_here(child);
    a.say_and_exit(1);
    let path = write_elf("fork", entry, &a.0);

    let d = Debugger::spawn(&path, &[], None).unwrap();
    d.add_breakpoint(a.addr(bp)).unwrap();
    assert_eq!(d.cont().unwrap(), Event::Breakpoint(a.addr(bp)));
    // The child's exit is reported as a SIGCHLD stop of the parent; it is delivered on the next resume.
    let mut ev = d.cont().unwrap();
    if matches!(&ev, Event::Signal(s, _) if s == "SIGCHLD") {
        ev = d.cont().unwrap();
    }
    assert_eq!(ev, Event::Exited(0));
    let (out, _) = d.take_output().unwrap();
    // The child said `c` before the parent's wait4 returned; without the fix it died of SIGTRAP.
    assert_eq!(out, "cp");
}

#[test]
fn a_breakpoint_in_another_thread_does_not_kill_the_process() {
    let mut a = Asm::default();
    a.bytes(b"pt");
    let entry = a.here();
    // clone(CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM, stack, 0, 0, 0)
    a.bytes(&[0xbf, 0x00, 0x0f, 0x05, 0x00]);
    a.bytes(&[0xbe])
        .bytes(&((BASE + 0x8000) as u32).to_le_bytes()); // mov esi, stack inside the bss
    a.bytes(&[0x31, 0xd2, 0x45, 0x31, 0xd2, 0x45, 0x31, 0xc0]); // xor edx; xor r10d; xor r8d
    a.bytes(&[0xb8, 56, 0, 0, 0, 0x0f, 0x05]);
    a.bytes(&[0x85, 0xc0]); // test eax, eax
    let thread = a.jcc(0x74);
    // Main thread: nanosleep({0, 300 ms}) so the other thread is done, then say `p`.
    a.bytes(&[0x68]).bytes(&300_000_000u32.to_le_bytes()); // push nsec
    a.bytes(&[0x6a, 0x00]); // push sec
    a.bytes(&[0x48, 0x89, 0xe7, 0x31, 0xf6, 0xb8, 35, 0, 0, 0, 0x0f, 0x05]);
    a.say_and_exit(0);
    a.patch_here(thread);
    let bp = a.here();
    a.bytes(&[0x90]); // the thread's breakpoint
    // write(1, "t", 1) then exit(0) of the thread alone.
    a.bytes(&[0xbf, 1, 0, 0, 0]);
    let rel = 1i64 - (a.here() as i64 + 7);
    a.bytes(&[0x48, 0x8d, 0x35])
        .bytes(&(rel as i32).to_le_bytes());
    a.bytes(&[0xba, 1, 0, 0, 0, 0xb8, 1, 0, 0, 0, 0x0f, 0x05]);
    a.bytes(&[0x31, 0xff, 0xb8, 60, 0, 0, 0, 0x0f, 0x05]);
    let path = write_elf("thread", entry, &a.0);

    let d = Debugger::spawn(&path, &[], None).unwrap();
    d.add_breakpoint(a.addr(bp)).unwrap();
    assert_eq!(d.cont().unwrap(), Event::Exited(0));
    let (out, _) = d.take_output().unwrap();
    assert_eq!(out, "tp");
}

#[test]
fn interrupt_stops_a_spinning_debuggee_and_leaves_no_stale_stop() {
    let mut a = Asm::default();
    a.bytes(&[0xeb, 0xfe]); // jmp $
    let path = write_elf("spin", 0, &a.0);
    let d = Debugger::spawn(&path, &[], None).unwrap();
    let ev = std::thread::scope(|t| {
        let run = t.spawn(|| d.cont().unwrap());
        while !run.is_finished() {
            d.interrupt().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        run.join().unwrap()
    });
    assert_eq!(ev, Event::Signal("SIGSTOP".into(), CODE));
    // Interrupts that arrive while stopped do nothing, and the next resume is not cut short.
    d.interrupt().unwrap();
    assert_eq!(d.step().unwrap(), Event::Step(CODE));
}
