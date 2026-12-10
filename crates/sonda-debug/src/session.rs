use std::collections::BTreeMap;
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::marker::PhantomData;
use std::os::fd::AsFd;
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;

use iced_x86::{Decoder, DecoderOptions, FlowControl};
use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::libc::user_regs_struct;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::personality::{self, Persona};
use nix::sys::ptrace;
use nix::sys::signal::{self, Signal};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::Pid;

use crate::interrupt::Interrupt;
use crate::{Error, Result};

const INT3: u8 = 0xcc;
const PAGE: u64 = 0x1000;
/// Most memory one read returns (`read_mem`, `stack`): longer requests are shortened.
const MAX_READ: usize = 16 << 20;
/// Largest program header table `load_image` accepts.
const MAX_PHDRS: usize = 1 << 20;

/// Register names, in the same order as `sonda-emu`'s `regs()`.
const REG_NAMES: [&str; 18] = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15", "rip", "eflags",
];

fn reg_slot<'a>(r: &'a mut user_regs_struct, name: &str) -> Option<&'a mut u64> {
    Some(match name {
        "rax" => &mut r.rax,
        "rbx" => &mut r.rbx,
        "rcx" => &mut r.rcx,
        "rdx" => &mut r.rdx,
        "rsi" => &mut r.rsi,
        "rdi" => &mut r.rdi,
        "rbp" => &mut r.rbp,
        "rsp" => &mut r.rsp,
        "r8" => &mut r.r8,
        "r9" => &mut r.r9,
        "r10" => &mut r.r10,
        "r11" => &mut r.r11,
        "r12" => &mut r.r12,
        "r13" => &mut r.r13,
        "r14" => &mut r.r14,
        "r15" => &mut r.r15,
        "rip" => &mut r.rip,
        "eflags" => &mut r.eflags,
        _ => return None,
    })
}

/// Why the debuggee stopped (or ended) after a control command.
/// Addresses are file vaddrs (absolute outside the main image).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A user breakpoint was hit; `pc` is the breakpoint address.
    Breakpoint(u64),
    /// A step, step-over or finish completed; the value is the new `pc`.
    Step(u64),
    /// The debuggee exited with this status.
    Exited(i32),
    /// The debuggee was killed by this signal (e.g. `"SIGSEGV"`).
    Signaled(String),
    /// The debuggee stopped on a signal (name, `pc`). The signal is delivered
    /// to the debuggee on the next resume, except `SIGSTOP`/`SIGTRAP`.
    Signal(String, u64),
}

/// One line of `/proc/<pid>/maps`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Map {
    pub start: u64,
    pub end: u64,
    /// e.g. `"r-xp"`.
    pub perms: String,
    pub offset: u64,
    /// Backing file, `[stack]`, `[heap]`, … or empty for anonymous memory.
    pub path: String,
}

impl Map {
    pub fn executable(&self) -> bool {
        self.perms.as_bytes().get(2) == Some(&b'x')
    }
}

/// One look at the main thread's wait status.
enum Polled {
    Status(WaitStatus),
    /// A `SIGSTOP` left over from an interrupt of an earlier resume; already consumed.
    StaleStop,
}

enum Stop {
    Exited(i32),
    Signaled(Signal),
    Stopped(Signal),
}

/// Span of the main executable's image in file-vaddr space.
struct Image {
    base: u64,
    min: u64,
    end: u64,
}

/// A thread or forked child the debuggee created, traced so that breakpoints do not kill it.
struct Other {
    /// A `fork` child (its own address space) rather than a thread of the debuggee.
    fork: bool,
    /// Its initial `SIGSTOP` was seen.
    started: bool,
}

/// A live, ptrace-attached debuggee. `!Send`: all calls must come from the
/// thread that created it (use [`crate::Debugger`] to drive one from anywhere).
pub struct Session {
    pid: Pid,
    alive: bool,
    image: Image,
    mem: File,
    /// Inserted user breakpoints: runtime address -> original byte.
    bps: BTreeMap<u64, u8>,
    /// Temporary breakpoints inserted for the resume in progress: runtime address -> original byte.
    temps: BTreeMap<u64, u8>,
    /// Threads and fork children created by the debuggee. Only the main thread is controlled; the others
    /// run freely and breakpoints they reach are stepped over without a stop.
    others: BTreeMap<Pid, Other>,
    intr: Arc<Interrupt>,
    pending: Option<Signal>,
    stdin: Option<ChildStdin>,
    stdin_buf: Vec<u8>,
    stdin_off: usize,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    out_buf: Vec<u8>,
    err_buf: Vec<u8>,
    _not_send: PhantomData<*const ()>,
}

fn set_nonblocking(fd: &impl AsFd) -> Result<()> {
    let flags = OFlag::from_bits_retain(fcntl(fd, FcntlArg::F_GETFL)?);
    fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    Ok(())
}

fn drain<R: Read>(r: &mut Option<R>, buf: &mut Vec<u8>) {
    let Some(f) = r else { return };
    let mut chunk = [0u8; 8192];
    loop {
        match f.read(&mut chunk) {
            Ok(0) => break *r = None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => break *r = None,
        }
    }
}

fn sig_name(s: Signal) -> String {
    s.as_str().to_owned()
}

pub(crate) fn parse_maps(pid: Pid) -> Result<Vec<Map>> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/maps"))?;
    Ok(text
        .lines()
        .filter_map(|l| {
            let mut it = l.splitn(6, ' ');
            let (range, perms, off) = (it.next()?, it.next()?, it.next()?);
            let _dev = it.next()?;
            let _inode = it.next()?;
            let path = it.next().unwrap_or("").trim_start().to_owned();
            let (s, e) = range.split_once('-')?;
            Some(Map {
                start: u64::from_str_radix(s, 16).ok()?,
                end: u64::from_str_radix(e, 16).ok()?,
                perms: perms.to_owned(),
                offset: u64::from_str_radix(off, 16).ok()?,
                path,
            })
        })
        .collect())
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// Reads the ELF program headers of `/proc/<pid>/exe` and locates the main
/// image in `/proc/<pid>/maps`.
fn load_image(pid: Pid) -> Result<Image> {
    let exe = File::open(format!("/proc/{pid}/exe"))?;
    let mut hdr = [0u8; 64];
    exe.read_exact_at(&mut hdr, 0)?;
    if &hdr[..4] != b"\x7fELF" || hdr[4] != 2 || hdr[5] != 1 {
        return Err(Error::Elf("not a little-endian ELF64 file".into()));
    }
    let e_type = u16_at(&hdr, 16);
    let phoff = u64_at(&hdr, 32);
    let phentsize = u16_at(&hdr, 54) as usize;
    let phnum = u16_at(&hdr, 56) as usize;
    if phentsize < 56 || phentsize * phnum > MAX_PHDRS {
        return Err(Error::Elf("bad program header table".into()));
    }
    let mut ph = vec![0u8; phentsize * phnum];
    exe.read_exact_at(&mut ph, phoff)?;
    let (mut min, mut end) = (u64::MAX, 0u64);
    for p in ph.chunks_exact(phentsize) {
        if u32_at(p, 0) == 1 {
            let (vaddr, memsz) = (u64_at(p, 16), u64_at(p, 40));
            let seg_end = vaddr
                .checked_add(memsz)
                .and_then(|e| e.checked_add(PAGE - 1))
                .ok_or_else(|| Error::Elf("PT_LOAD segment wraps the address space".into()))?;
            min = min.min(vaddr & !(PAGE - 1));
            end = end.max(seg_end & !(PAGE - 1));
        }
    }
    if min == u64::MAX {
        return Err(Error::Elf("no PT_LOAD segment".into()));
    }
    let base = if e_type == 3 {
        let path = std::fs::read_link(format!("/proc/{pid}/exe"))?;
        let path = path.to_string_lossy();
        let first = parse_maps(pid)?
            .into_iter()
            .filter(|m| m.path == path)
            .map(|m| m.start)
            .min()
            .ok_or_else(|| Error::Elf("main image not found in /proc/pid/maps".into()))?;
        first.wrapping_sub(min)
    } else {
        0
    };
    Ok(Image { base, min, end })
}

impl Session {
    /// Starts `path` under ptrace with ASLR disabled and stops at exec.
    /// `stdin` is fed to the debuggee (then closed); `None` gives it `/dev/null`.
    /// stdout/stderr are captured, see [`Session::take_output`].
    pub fn spawn(
        path: impl AsRef<Path>,
        args: &[String],
        stdin: Option<Vec<u8>>,
    ) -> Result<Session> {
        let mut cmd = Command::new(path.as_ref());
        cmd.args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: only raw syscalls (ptrace, personality) run between fork and exec.
        unsafe {
            cmd.pre_exec(|| {
                ptrace::traceme()?;
                let p = personality::get()?;
                personality::set(p | Persona::ADDR_NO_RANDOMIZE)?;
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        let pid = Pid::from_raw(child.id() as i32);

        match waitpid(pid, Some(WaitPidFlag::__WALL))? {
            WaitStatus::Stopped(_, Signal::SIGTRAP) => {}
            other => return Err(Error::Unexpected(format!("at exec: {other:?}"))),
        }
        // From here on the Session owns the tracee: its Drop kills it.
        let stdin_pipe = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let mem = match File::options()
            .read(true)
            .write(true)
            .open(format!("/proc/{pid}/mem"))
        {
            Ok(f) => f,
            Err(e) => {
                // No Session exists yet to kill the stopped tracee on drop.
                let _ = signal::kill(pid, Signal::SIGKILL);
                let _ = waitpid(pid, Some(WaitPidFlag::__WALL));
                return Err(e.into());
            }
        };
        let mut s = Session {
            pid,
            alive: true,
            image: Image {
                base: 0,
                min: 0,
                end: 0,
            },
            mem,
            bps: BTreeMap::new(),
            temps: BTreeMap::new(),
            others: BTreeMap::new(),
            intr: Arc::new(Interrupt::default()),
            pending: None,
            stdin: stdin_pipe,
            stdin_buf: stdin.unwrap_or_default(),
            stdin_off: 0,
            stdout,
            stderr,
            out_buf: Vec::new(),
            err_buf: Vec::new(),
            _not_send: PhantomData,
        };
        ptrace::setoptions(
            pid,
            ptrace::Options::PTRACE_O_EXITKILL
                | ptrace::Options::PTRACE_O_TRACECLONE
                | ptrace::Options::PTRACE_O_TRACEFORK,
        )?;
        s.image = load_image(pid)?;
        if let Some(f) = &s.stdin {
            set_nonblocking(f)?;
        }
        if let Some(f) = &s.stdout {
            set_nonblocking(f)?;
        }
        if let Some(f) = &s.stderr {
            set_nonblocking(f)?;
        }
        Ok(s)
    }

    pub fn pid(&self) -> i32 {
        self.pid.as_raw()
    }

    pub(crate) fn interrupt_handle(&self) -> Arc<Interrupt> {
        self.intr.clone()
    }

    /// Load base of the main image (`runtime address = base + file vaddr`; 0 for non-PIE).
    pub fn base(&self) -> u64 {
        self.image.base
    }

    pub fn is_alive(&self) -> bool {
        self.alive
    }

    fn ensure_alive(&self) -> Result<()> {
        self.alive.then_some(()).ok_or(Error::NotRunning)
    }

    /// File vaddr -> runtime address. Addresses outside the image are absolute.
    fn to_abs(&self, a: u64) -> u64 {
        if (self.image.min..self.image.end).contains(&a) {
            a.wrapping_add(self.image.base)
        } else {
            a
        }
    }

    /// Runtime address -> file vaddr when inside the main image.
    fn to_file(&self, a: u64) -> u64 {
        let (lo, hi) = (
            self.image.base + self.image.min,
            self.image.base + self.image.end,
        );
        if (lo..hi).contains(&a) {
            a - self.image.base
        } else {
            a
        }
    }

    // ---- output ------------------------------------------------------------

    fn pump(&mut self, wait: bool) {
        if wait {
            let mut fds = Vec::with_capacity(3);
            if let Some(f) = &self.stdout {
                fds.push(PollFd::new(f.as_fd(), PollFlags::POLLIN));
            }
            if let Some(f) = &self.stderr {
                fds.push(PollFd::new(f.as_fd(), PollFlags::POLLIN));
            }
            if let Some(f) = &self.stdin {
                fds.push(PollFd::new(f.as_fd(), PollFlags::POLLOUT));
            }
            // An empty set simply sleeps; EINTR just means "look again".
            let _ = poll(&mut fds, PollTimeout::from(1u8));
        }
        drain(&mut self.stdout, &mut self.out_buf);
        drain(&mut self.stderr, &mut self.err_buf);
        if let Some(w) = &mut self.stdin {
            let done = loop {
                if self.stdin_off >= self.stdin_buf.len() {
                    break true;
                }
                match w.write(&self.stdin_buf[self.stdin_off..]) {
                    Ok(n) => self.stdin_off += n,
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break false,
                    Err(_) => break true,
                }
            };
            if done {
                self.stdin = None; // closes the pipe: EOF for the debuggee
            }
        }
    }

    /// Returns and clears the captured `(stdout, stderr)` text so far.
    pub fn take_output(&mut self) -> (String, String) {
        self.pump(false);
        let take = |b: &mut Vec<u8>| String::from_utf8_lossy(&std::mem::take(b)).into_owned();
        (take(&mut self.out_buf), take(&mut self.err_buf))
    }

    // ---- waiting -----------------------------------------------------------

    /// Waits for the main thread to stop or end, servicing the debuggee's other threads and its output
    /// meanwhile. `step`: the main thread was resumed with a single step (an event stop is resumed the same way).
    fn wait(&mut self, step: bool) -> Result<Stop> {
        let mut spins = 0u32;
        loop {
            let polled = {
                let mut g = self.intr.lock();
                self.poll_main(&mut g)?
            };
            let st = match polled {
                Polled::Status(st) => st,
                Polled::StaleStop => {
                    self.resume_main(step)?;
                    continue;
                }
            };
            match st {
                WaitStatus::StillAlive => {
                    self.service_others()?;
                    if spins < 200 {
                        spins += 1;
                        std::thread::yield_now();
                    } else {
                        self.pump(true);
                    }
                }
                WaitStatus::PtraceEvent(_, _, event) => {
                    self.on_event(self.pid, event)?;
                    self.resume_main(step)?;
                }
                WaitStatus::Stopped(_, sig) => return Ok(Stop::Stopped(sig)),
                WaitStatus::Exited(_, code) => {
                    self.died();
                    return Ok(Stop::Exited(code));
                }
                WaitStatus::Signaled(_, sig, _) => {
                    self.died();
                    return Ok(Stop::Signaled(sig));
                }
                other => return Err(Error::Unexpected(format!("{other:?}"))),
            }
        }
    }

    /// One non-blocking look at the main thread, under the interrupt lock so a reaped pid is never signalled.
    fn poll_main(&self, g: &mut crate::interrupt::State) -> Result<Polled> {
        let st = loop {
            match waitpid(self.pid, Some(WaitPidFlag::WNOHANG | WaitPidFlag::__WALL)) {
                Err(Errno::EINTR) => continue,
                r => break r?,
            }
        };
        match st {
            WaitStatus::Exited(..) | WaitStatus::Signaled(..) => {
                g.target = None;
                g.sent = None;
            }
            // A `SIGSTOP` sent for an earlier resume that stopped for another reason first.
            WaitStatus::Stopped(_, Signal::SIGSTOP) => {
                if let Some(generation) = g.sent.take()
                    && generation != g.generation
                {
                    return Ok(Polled::StaleStop);
                }
            }
            _ => {}
        }
        Ok(Polled::Status(st))
    }

    /// Resumes the main thread the way the current `wait` was started.
    fn resume_main(&self, step: bool) -> Result<()> {
        if step {
            ptrace::step(self.pid, None)
        } else {
            ptrace::cont(self.pid, None)
        }?;
        Ok(())
    }

    /// Resumes the main thread (`step`: for one instruction) and waits for it to stop or end.
    fn run(&mut self, step: bool, sig: Option<Signal>) -> Result<Stop> {
        self.intr.arm(self.pid);
        let go = if step {
            ptrace::step(self.pid, sig)
        } else {
            ptrace::cont(self.pid, sig)
        };
        if let Err(e) = go {
            self.intr.disarm();
            return Err(e.into());
        }
        let stop = self.wait(step);
        self.intr.disarm();
        stop
    }

    /// A `clone`/`fork` stop of `tid`: starts tracking the new task (it stops with `SIGSTOP` on its own).
    fn on_event(&mut self, tid: Pid, event: i32) -> Result<()> {
        use ptrace::Event::{PTRACE_EVENT_CLONE, PTRACE_EVENT_FORK};
        if event == PTRACE_EVENT_CLONE as i32 || event == PTRACE_EVENT_FORK as i32 {
            let new = Pid::from_raw(ptrace::getevent(tid)? as i32);
            self.others.insert(
                new,
                Other {
                    fork: event == PTRACE_EVENT_FORK as i32,
                    started: false,
                },
            );
        }
        Ok(())
    }

    /// The original byte under one of our breakpoints (user or temporary) at `abs`.
    fn orig_byte(&self, abs: u64) -> Option<u8> {
        self.bps.get(&abs).or_else(|| self.temps.get(&abs)).copied()
    }

    /// Handles pending stops of the debuggee's other threads and fork children.
    fn service_others(&mut self) -> Result<()> {
        let tids: Vec<Pid> = self.others.keys().copied().collect();
        for tid in tids {
            let st = match waitpid(tid, Some(WaitPidFlag::WNOHANG | WaitPidFlag::__WALL)) {
                Ok(st) => st,
                Err(Errno::EINTR) => continue,
                Err(Errno::ECHILD | Errno::ESRCH) => {
                    self.others.remove(&tid);
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            match st {
                WaitStatus::Exited(..) | WaitStatus::Signaled(..) => {
                    self.others.remove(&tid);
                }
                WaitStatus::PtraceEvent(_, _, event) => {
                    self.on_event(tid, event)?;
                    let _ = ptrace::cont(tid, None);
                }
                WaitStatus::Stopped(_, sig) => self.other_stop(tid, sig),
                _ => {}
            }
        }
        Ok(())
    }

    /// A stop of a thread or fork child that is not the controlled main thread.
    fn other_stop(&mut self, tid: Pid, sig: Signal) {
        let Some(other) = self.others.get_mut(&tid) else {
            return;
        };
        if !other.started && sig == Signal::SIGSTOP {
            other.started = true;
            if other.fork {
                self.release_fork_child(tid);
            } else {
                let _ = ptrace::cont(tid, None);
            }
            return;
        }
        if sig == Signal::SIGTRAP {
            // One of our breakpoints in this thread: run the original instruction and go on, unreported.
            if let Ok(mut regs) = ptrace::getregs(tid) {
                let bp = regs.rip.wrapping_sub(1);
                if let Some(orig) = self.orig_byte(bp) {
                    regs.rip = bp;
                    if ptrace::setregs(tid, regs).is_ok() && self.poke(bp, orig).is_ok() {
                        if ptrace::step(tid, None).is_ok() {
                            let _ = waitpid(tid, Some(WaitPidFlag::__WALL));
                        }
                        let _ = self.poke(bp, INT3);
                    }
                }
            }
            let _ = ptrace::cont(tid, None);
            return;
        }
        let _ = ptrace::cont(tid, (sig != Signal::SIGSTOP).then_some(sig));
    }

    /// A fork child inherited our breakpoint bytes: restore the original code in it and let it go.
    fn release_fork_child(&mut self, tid: Pid) {
        if let Ok(mem) = File::options().write(true).open(format!("/proc/{tid}/mem")) {
            for (&addr, &orig) in self.bps.iter().chain(&self.temps) {
                let _ = mem.write_all_at(&[orig], addr);
            }
        }
        let _ = ptrace::detach(tid, None);
        self.others.remove(&tid);
    }

    fn died(&mut self) {
        self.alive = false;
        self.bps.clear();
        self.temps.clear();
        self.others.clear();
        self.pending = None;
        self.pump(false);
    }

    // ---- registers ---------------------------------------------------------

    fn raw_regs(&self) -> Result<user_regs_struct> {
        self.ensure_alive()?;
        Ok(ptrace::getregs(self.pid)?)
    }

    fn rip_abs(&self) -> Result<u64> {
        Ok(self.raw_regs()?.rip)
    }

    fn set_rip_abs(&self, rip: u64) -> Result<()> {
        let mut r = self.raw_regs()?;
        r.rip = rip;
        Ok(ptrace::setregs(self.pid, r)?)
    }

    /// Registers as `(name, value)` in `sonda-emu` order: rax rbx rcx rdx rsi rdi
    /// rbp rsp r8..r15 rip eflags. `rip` is a file vaddr inside the main image.
    pub fn regs(&self) -> Result<Vec<(&'static str, u64)>> {
        let mut regs = self.regs_raw()?;
        for (n, v) in &mut regs {
            if *n == "rip" {
                *v = self.to_file(*v);
            }
        }
        Ok(regs)
    }

    /// Same as [`Session::regs`] but `rip` is the raw runtime address.
    pub fn regs_raw(&self) -> Result<Vec<(&'static str, u64)>> {
        let mut r = self.raw_regs()?;
        Ok(REG_NAMES
            .iter()
            .map(|&n| (n, *reg_slot(&mut r, n).expect("known register")))
            .collect())
    }

    /// Sets a register by name (case-insensitive). `rip` takes a file vaddr
    /// inside the main image, otherwise an absolute address.
    pub fn set_reg(&mut self, name: &str, value: u64) -> Result<()> {
        let lower = name.to_ascii_lowercase();
        let mut r = self.raw_regs()?;
        let slot = reg_slot(&mut r, &lower).ok_or_else(|| Error::BadRegister(name.to_owned()))?;
        *slot = if lower == "rip" {
            self.to_abs(value)
        } else {
            value
        };
        Ok(ptrace::setregs(self.pid, r)?)
    }

    /// Current program counter as a file vaddr.
    pub fn pc(&self) -> Result<u64> {
        Ok(self.to_file(self.rip_abs()?))
    }

    // ---- memory ------------------------------------------------------------

    fn read_raw(&self, abs: u64, len: usize) -> Result<Vec<u8>> {
        self.ensure_alive()?;
        let len = len.min(MAX_READ);
        let mut buf = vec![0u8; len];
        let mut done = 0;
        while done < len {
            match self
                .mem
                .read_at(&mut buf[done..], abs.wrapping_add(done as u64))
            {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        if done == 0 && len > 0 {
            return Err(Error::Mem(abs));
        }
        buf.truncate(done);
        Ok(buf)
    }

    /// Memory with breakpoint bytes replaced by the original code.
    fn read_abs(&self, abs: u64, len: usize) -> Result<Vec<u8>> {
        let mut buf = self.read_raw(abs, len)?;
        let hi = abs.saturating_add(buf.len() as u64);
        for (&a, &orig) in self.bps.range(abs..hi) {
            buf[(a - abs) as usize] = orig;
        }
        Ok(buf)
    }

    fn poke(&self, abs: u64, byte: u8) -> Result<()> {
        self.mem
            .write_all_at(&[byte], abs)
            .map_err(|_| Error::Mem(abs))
    }

    /// Reads up to `len` bytes at a file vaddr (or absolute address). Inserted
    /// breakpoints are hidden. May return fewer bytes if the range runs into
    /// unmapped memory or exceeds 16 MiB; errors only if the first byte is unreadable.
    pub fn read_mem(&self, addr: u64, len: usize) -> Result<Vec<u8>> {
        self.read_abs(self.to_abs(addr), len)
    }

    /// Reads a NUL-terminated string (at most `max` bytes, lossy UTF-8).
    pub fn read_cstring(&self, addr: u64, max: usize) -> Result<String> {
        let abs = self.to_abs(addr);
        let mut out = Vec::new();
        while out.len() < max {
            let want = (max - out.len()).min(256);
            let Ok(chunk) = self.read_abs(abs.wrapping_add(out.len() as u64), want) else {
                break;
            };
            if let Some(i) = chunk.iter().position(|&b| b == 0) {
                out.extend_from_slice(&chunk[..i]);
                return Ok(String::from_utf8_lossy(&out).into_owned());
            }
            let short = chunk.len() < want;
            out.extend_from_slice(&chunk);
            if short {
                break;
            }
        }
        if out.is_empty() && max > 0 {
            return Err(Error::Mem(abs));
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    /// Writes bytes (can patch read-only code). Breakpoints inside the range stay
    /// inserted; their saved original byte is updated.
    pub fn write_mem(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        self.ensure_alive()?;
        let abs = self.to_abs(addr);
        let mut buf = data.to_vec();
        let hi = abs.saturating_add(data.len() as u64);
        for (&a, orig) in self.bps.range_mut(abs..hi) {
            let i = (a - abs) as usize;
            *orig = buf[i];
            buf[i] = INT3;
        }
        self.mem
            .write_all_at(&buf, abs)
            .map_err(|_| Error::Mem(abs))
    }

    /// `n` qwords from `rsp`: `(absolute address, value)`. Stops early at unreadable memory.
    pub fn stack(&self, n: usize) -> Result<Vec<(u64, u64)>> {
        let rsp = self.raw_regs()?.rsp;
        let data = self.read_raw(rsp, n.saturating_mul(8)).unwrap_or_default();
        Ok(data
            .as_chunks::<8>()
            .0
            .iter()
            .enumerate()
            .map(|(i, c)| (rsp.wrapping_add(i as u64 * 8), u64::from_le_bytes(*c)))
            .collect())
    }

    /// Best-effort call stack as file vaddrs, innermost first (starting with `pc`).
    /// Follows the `rbp` frame-pointer chain and keeps only return addresses in
    /// executable mappings, so code compiled without frame pointers (and a `pc`
    /// at a function's first instructions) yields a truncated stack.
    pub fn backtrace(&self) -> Result<Vec<u64>> {
        let r = self.raw_regs()?;
        let maps = parse_maps(self.pid)?;
        let exec = |a: u64| {
            maps.iter()
                .any(|m| m.executable() && (m.start..m.end).contains(&a))
        };
        let mut out = vec![self.to_file(r.rip)];
        let mut rbp = r.rbp;
        for _ in 0..64 {
            if rbp == 0 || rbp % 8 != 0 {
                break;
            }
            let Ok(f) = self.read_raw(rbp, 16) else { break };
            if f.len() < 16 {
                break;
            }
            let (next, ret) = (u64_at(&f, 0), u64_at(&f, 8));
            if !exec(ret) {
                break;
            }
            out.push(self.to_file(ret));
            if next <= rbp {
                break;
            }
            rbp = next;
        }
        Ok(out)
    }

    pub fn maps(&self) -> Result<Vec<Map>> {
        self.ensure_alive()?;
        parse_maps(self.pid)
    }

    // ---- breakpoints -------------------------------------------------------

    /// Inserts a software breakpoint at a file vaddr (or absolute address).
    /// Adding the same address twice is a no-op.
    pub fn add_breakpoint(&mut self, vaddr: u64) -> Result<()> {
        self.ensure_alive()?;
        let abs = self.to_abs(vaddr);
        if self.bps.contains_key(&abs) {
            return Ok(());
        }
        let orig = self.read_raw(abs, 1)?[0];
        self.poke(abs, INT3)?;
        self.bps.insert(abs, orig);
        Ok(())
    }

    /// Removes a breakpoint; returns whether one existed.
    pub fn remove_breakpoint(&mut self, vaddr: u64) -> Result<bool> {
        self.ensure_alive()?;
        let abs = self.to_abs(vaddr);
        match self.bps.remove(&abs) {
            Some(orig) => {
                self.poke(abs, orig)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Breakpoint addresses (file vaddrs), ascending by runtime address.
    pub fn breakpoints(&self) -> Vec<u64> {
        self.bps.keys().map(|&a| self.to_file(a)).collect()
    }

    // ---- control -----------------------------------------------------------

    fn stop_event(&mut self, stop: Stop) -> Result<Event> {
        Ok(match stop {
            Stop::Exited(c) => Event::Exited(c),
            Stop::Signaled(s) => Event::Signaled(sig_name(s)),
            Stop::Stopped(Signal::SIGTRAP) => Event::Step(self.pc()?),
            Stop::Stopped(s) => {
                if !matches!(s, Signal::SIGSTOP | Signal::SIGTRAP) {
                    self.pending = Some(s);
                }
                Event::Signal(sig_name(s), self.pc()?)
            }
        })
    }

    /// Executes exactly one instruction, stepping over a breakpoint at `pc`.
    fn step_raw(&mut self) -> Result<Stop> {
        self.ensure_alive()?;
        let pc = self.rip_abs()?;
        let lifted = self.bps.get(&pc).copied();
        if let Some(orig) = lifted {
            self.poke(pc, orig)?;
        }
        let sig = self.pending.take();
        let r = self.run(true, sig);
        if lifted.is_some() && self.alive {
            self.poke(pc, INT3)?;
        }
        r
    }

    /// Single-steps one instruction (calls are entered).
    pub fn step(&mut self) -> Result<Event> {
        let stop = self.step_raw()?;
        self.stop_event(stop)
    }

    /// Runs until a user breakpoint, one of the temporary `temps` (runtime
    /// addresses; reported as `Step`), a signal, or the end of the debuggee.
    fn resume(&mut self, temps: &[u64]) -> Result<Event> {
        self.ensure_alive()?;
        // Step off a breakpoint at `pc`; also off a temporary one, or a step-over at a recursive call
        // site would re-trigger the breakpoint it just reported.
        let rip = self.rip_abs()?;
        if self.bps.contains_key(&rip) || temps.contains(&rip) {
            match self.step_raw()? {
                Stop::Stopped(Signal::SIGTRAP) => {}
                other => return self.stop_event(other),
            }
        }
        for &t in temps {
            if self.bps.contains_key(&t) || self.temps.contains_key(&t) {
                continue;
            }
            let placed = self
                .read_raw(t, 1)
                .and_then(|b| self.poke(t, INT3).map(|()| b[0]));
            match placed {
                Ok(orig) => {
                    self.temps.insert(t, orig);
                }
                Err(e) => {
                    self.remove_temps();
                    return Err(e);
                }
            }
        }
        let sig = self.pending.take();
        let stop = self.run(false, sig);
        self.remove_temps();
        match stop? {
            Stop::Stopped(Signal::SIGTRAP) => {
                let pc = self.rip_abs()?;
                let bp = pc.wrapping_sub(1);
                let user = self.bps.contains_key(&bp);
                if user || temps.contains(&bp) {
                    self.set_rip_abs(bp)?;
                    let f = self.to_file(bp);
                    Ok(if user {
                        Event::Breakpoint(f)
                    } else {
                        Event::Step(f)
                    })
                } else {
                    Ok(Event::Signal(sig_name(Signal::SIGTRAP), self.to_file(pc)))
                }
            }
            other => self.stop_event(other),
        }
    }

    /// Takes the temporary breakpoints out again.
    fn remove_temps(&mut self) {
        if self.alive {
            for (&a, &o) in &self.temps {
                let _ = self.poke(a, o);
            }
        }
        self.temps.clear();
    }

    /// Continues until a breakpoint, signal or exit.
    pub fn cont(&mut self) -> Result<Event> {
        self.resume(&[])
    }

    fn decode_at(&self, abs: u64) -> Result<iced_x86::Instruction> {
        let bytes = self.read_abs(abs, 15)?;
        let insn = Decoder::with_ip(64, &bytes, abs, DecoderOptions::NONE).decode();
        if insn.is_invalid() {
            Err(Error::Decode(self.to_file(abs)))
        } else {
            Ok(insn)
        }
    }

    /// Like [`Session::step`], but a call is run to completion: a temporary
    /// breakpoint at the next instruction (recursion-safe via `rsp`). A user
    /// breakpoint, signal or exit inside the callee ends the step with that event.
    pub fn step_over(&mut self) -> Result<Event> {
        let pc = self.rip_abs()?;
        let insn = match self.decode_at(pc) {
            Ok(i) if i.flow_control() == FlowControl::Call => i,
            _ => return self.step(),
        };
        let next = pc + insn.len() as u64;
        let sp = self.raw_regs()?.rsp;
        loop {
            let ev = self.resume(&[next])?;
            match ev {
                Event::Step(_) if self.raw_regs()?.rsp != sp => {} // deeper recursion frame
                other => return Ok(other),
            }
        }
    }

    /// Runs until the current function returns, wherever `pc` is inside it:
    /// single-steps (running calls to completion) until a `ret` has executed, so
    /// it works without frame pointers but is slow in long loops. A user
    /// breakpoint reached on the way stops it with [`Event::Breakpoint`].
    pub fn finish(&mut self) -> Result<Event> {
        loop {
            let pc = self.rip_abs()?;
            let flow = self
                .decode_at(pc)
                .map(|i| i.flow_control())
                .unwrap_or(FlowControl::Next);
            let ev = match flow {
                FlowControl::Call => self.step_over()?,
                FlowControl::Return => return self.step(),
                _ => self.step()?,
            };
            if !matches!(ev, Event::Step(_)) {
                return Ok(ev);
            }
            if self.bps.contains_key(&self.rip_abs()?) {
                return Ok(Event::Breakpoint(self.pc()?));
            }
        }
    }

    /// Kills the debuggee and reaps it. Idempotent.
    pub fn kill(&mut self) -> Result<()> {
        if !self.alive {
            return Ok(());
        }
        match signal::kill(self.pid, Signal::SIGKILL) {
            Ok(()) | Err(Errno::ESRCH) => {}
            Err(e) => return Err(e.into()),
        }
        loop {
            match self.wait(false) {
                Ok(Stop::Stopped(_)) => {
                    let _ = ptrace::cont(self.pid, Signal::SIGKILL);
                }
                Ok(_) => return Ok(()),
                Err(Error::Sys(Errno::ECHILD)) => {
                    self.died();
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.kill();
    }
}
