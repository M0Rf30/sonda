//! Function-level emulation of a [`sonda_core::Binary`] on Unicorn.
//!
//! [`Emulator::new`] maps the binary at base 0 (emulated addresses equal file virtual addresses),
//! applies its `RELATIVE` relocations, points every PLT/GOT slot at a stub and gives the guest a
//! stack, a heap and an `fs` segment with a stack canary. Calls into imported functions land in the
//! stubs, which model a small subset of libc (see [`Stop::UnknownImport`] for the rest).
//! [`Emulator::call`] then runs one function with SysV arguments and reports what it did.

mod libc;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use sonda_core::Binary;
use unicorn_engine::{Arch, HookType, Mode, Prot, RegisterX86, Unicorn, uc_error};

use crate::libc::Imp;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("emulator: {0}")]
    Unicorn(#[from] uc_error),
    #[error("cannot lay out the binary: {0}")]
    Layout(String),
}

/// Where the image is loaded; section addresses are file virtual addresses plus this.
pub const LOAD_BASE: u64 = 0;
/// Imports resolve to 16-byte `ret` stubs here; the first slot is the call's return address.
pub const STUB_BASE: u64 = 0x7ff0_0000_0000;
pub const STACK_TOP: u64 = 0x7ffe_0000_0000;
pub const STACK_SIZE: u64 = 1 << 20;
/// Thread control block; `fs` points 0x1000 bytes into it.
pub const TLS_BASE: u64 = 0x7fe0_0000_0000;
pub const HEAP_BASE: u64 = 0x6000_0000_0000;
pub const HEAP_SIZE: u64 = 16 << 20;
/// The stack canary at `fs:0x28`.
pub const CANARY: u64 = 0x2f1a_c3d5_9b6e_7800;

const PAGE: u64 = 0x1000;
const STUB_STRIDE: u64 = 16;
const TLS_SIZE: u64 = 2 * PAGE;
const DEFAULT_BUDGET: u64 = 1_000_000;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_TRACE_CAP: usize = 100_000;

/// A SysV integer/pointer argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Arg {
    Int(u64),
    /// Copied to a fresh emulator heap buffer; the callee receives its address.
    Bytes(Vec<u8>),
}

impl Arg {
    /// A NUL-terminated copy of `s`.
    pub fn cstr(s: &str) -> Self {
        let mut v = Vec::with_capacity(s.len() + 1);
        v.extend_from_slice(s.as_bytes());
        v.push(0);
        Arg::Bytes(v)
    }

    /// A zero-filled buffer of `len` bytes.
    pub fn buffer(len: usize) -> Self {
        Arg::Bytes(vec![0; len])
    }
}

impl From<u64> for Arg {
    fn from(v: u64) -> Self {
        Arg::Int(v)
    }
}

/// Why a run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The function returned to its caller.
    Returned,
    /// `exit(code)`.
    Exit(i32),
    Abort,
    /// `__stack_chk_fail` was reached (stack smash detected).
    StackCheckFail,
    /// A call to an import the libc model does not implement.
    UnknownImport(String),
    /// The instruction budget was exhausted.
    Budget,
    Timeout,
    /// The guest or a stub touched unmapped memory, or hit an invalid instruction.
    Fault(String),
}

/// A merged range of guest memory written during a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemWrite {
    pub addr: u64,
    pub len: usize,
}

#[derive(Clone, Debug)]
pub struct Run {
    /// `rax` when the run ended.
    pub ret: u64,
    pub stop: Stop,
    /// Instructions executed in the binary (stub bodies excluded).
    pub insns: u64,
    /// Executed addresses in order, capped (see [`Emulator::set_trace_cap`]).
    pub trace: Vec<u64>,
    /// Sorted, merged ranges the run wrote to (data, stack, heap), including libc stub output.
    pub writes: Vec<MemWrite>,
    /// Text the guest sent to stdout (`puts`, `printf`, `putchar`).
    pub stdout: String,
    /// Text from `fprintf`/`fputs`: imported `FILE*` objects are not modelled, so all stream output lands here.
    pub stderr: String,
    /// The values the arguments were passed as: pointers for [`Arg::Bytes`].
    pub args: Vec<u64>,
}

/// Mutable state shared with the Unicorn hooks.
pub(crate) struct State {
    stubs: Vec<(String, Option<Imp>)>,
    budget: u64,
    pub(crate) insns: u64,
    trace_cap: usize,
    trace: Vec<u64>,
    /// start -> end of merged written ranges.
    writes: BTreeMap<u64, u64>,
    pub(crate) stop: Option<Stop>,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    heap_next: u64,
    pub(crate) allocs: BTreeMap<u64, u64>,
}

impl State {
    pub(crate) fn note_write(&mut self, addr: u64, len: u64) {
        if len == 0 {
            return;
        }
        let mut start = addr;
        let mut end = addr.saturating_add(len);
        if let Some((&s, &e)) = self.writes.range(..=start).next_back()
            && e >= start
        {
            start = s;
            end = end.max(e);
        }
        while let Some((&s, &e)) = self.writes.range(start..).next() {
            if s > end {
                break;
            }
            end = end.max(e);
            self.writes.remove(&s);
        }
        self.writes.insert(start, end);
    }

    /// Bump-allocates `size` bytes (16-aligned) from the heap; `None` when exhausted.
    pub(crate) fn alloc(&mut self, size: u64) -> Option<u64> {
        let size = size.max(1).checked_add(15)? & !15;
        let addr = self.heap_next;
        if addr.checked_add(size)? > HEAP_BASE + HEAP_SIZE {
            return None;
        }
        self.heap_next = addr + size;
        self.allocs.insert(addr, size);
        Some(addr)
    }
}

pub(crate) type Uc<'a> = Unicorn<'a, State>;

pub struct Emulator {
    uc: Uc<'static>,
    budget: u64,
    timeout: Duration,
    trace_cap: usize,
}

fn page_down(a: u64) -> u64 {
    a & !(PAGE - 1)
}

fn page_up(a: u64) -> u64 {
    a.div_ceil(PAGE) * PAGE
}

impl Emulator {
    /// Maps `bin`, applies its relocations and prepares the stack, heap, `fs` and import stubs.
    pub fn new(bin: &Binary) -> Result<Self> {
        let mut uc = Unicorn::new_with_data(
            Arch::X86,
            Mode::MODE_64,
            State {
                stubs: Vec::new(),
                budget: DEFAULT_BUDGET,
                insns: 0,
                trace_cap: DEFAULT_TRACE_CAP,
                trace: Vec::new(),
                writes: BTreeMap::new(),
                stop: None,
                stdout: Vec::new(),
                stderr: Vec::new(),
                heap_next: HEAP_BASE,
                allocs: BTreeMap::new(),
            },
        )?;

        // Image: union of the page ranges of all sections, then the file bytes.
        let mut pages: Vec<(u64, u64)> = bin
            .sections
            .iter()
            .filter(|s| s.size > 0)
            .map(|s| (page_down(LOAD_BASE + s.addr), page_up(LOAD_BASE + s.end())))
            .collect();
        pages.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (s, e) in pages {
            match merged.last_mut() {
                Some(last) if s <= last.1 => last.1 = last.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        let (lo, hi) = (merged.first().map_or(0, |r| r.0), merged.last().map_or(0, |r| r.1));
        if hi > TLS_BASE.min(HEAP_BASE) {
            return Err(Error::Layout(format!("image ends at {hi:#x}, inside the emulator's reserved regions")));
        }
        for &(s, e) in &merged {
            uc.mem_map(s, e - s, Prot::ALL)?;
        }
        for s in &bin.sections {
            let bytes = bin.section_bytes(s);
            if !bytes.is_empty() {
                uc.mem_write(LOAD_BASE + s.addr, bytes)?;
            }
        }
        for (&slot, &value) in &bin.relative {
            uc.mem_write(LOAD_BASE + slot, &(LOAD_BASE + value).to_le_bytes())?;
        }

        // Import stubs: one `ret` per distinct name; slot 0 is the return sentinel.
        let mut stub_of: BTreeMap<&str, u64> = BTreeMap::new();
        let mut stubs: Vec<(String, Option<Imp>)> = Vec::new();
        for (&slot, name) in bin.jump_slots.iter().chain(bin.got_slots.iter()) {
            let addr = *stub_of.entry(name.as_str()).or_insert_with(|| {
                stubs.push((name.clone(), Imp::from_name(name)));
                STUB_BASE + STUB_STRIDE * stubs.len() as u64
            });
            uc.mem_write(LOAD_BASE + slot, &addr.to_le_bytes())?;
        }
        let stub_len = page_up(STUB_STRIDE * (stubs.len() as u64 + 1));
        uc.mem_map(STUB_BASE, stub_len, Prot::ALL)?;
        for i in 0..=stubs.len() as u64 {
            uc.mem_write(STUB_BASE + i * STUB_STRIDE, &[0xc3])?;
        }
        uc.get_data_mut().stubs = stubs;

        // Stack, heap, thread control block.
        uc.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE, Prot::ALL)?;
        uc.mem_map(HEAP_BASE, HEAP_SIZE, Prot::ALL)?;
        uc.mem_map(TLS_BASE, TLS_SIZE, Prot::ALL)?;
        let fs = TLS_BASE + PAGE;
        uc.mem_write(fs, &fs.to_le_bytes())?;
        uc.mem_write(fs + 0x28, &CANARY.to_le_bytes())?;
        uc.reg_write(RegisterX86::FS_BASE, fs)?;

        // Hooks: execution trace/budget over the image, import dispatch over the stubs, write tracking.
        uc.add_code_hook(lo, hi.max(lo + 1) - 1, |uc, addr, _| {
            let s = uc.get_data_mut();
            if s.insns >= s.budget {
                s.stop.get_or_insert(Stop::Budget);
                let _ = uc.emu_stop();
                return;
            }
            s.insns += 1;
            if s.trace.len() < s.trace_cap {
                s.trace.push(addr);
            }
        })?;
        uc.add_code_hook(STUB_BASE + STUB_STRIDE, STUB_BASE + stub_len - 1, |uc, addr, _| libc::dispatch(uc, addr))?;
        uc.add_mem_hook(HookType::MEM_WRITE, 1, 0, |uc, _, addr, size, _| {
            uc.get_data_mut().note_write(addr, size as u64);
            true
        })?;

        Ok(Self { uc, budget: DEFAULT_BUDGET, timeout: DEFAULT_TIMEOUT, trace_cap: DEFAULT_TRACE_CAP })
    }

    /// Instruction budget per [`call`](Self::call) (default 1,000,000).
    pub fn set_budget(&mut self, insns: u64) {
        self.budget = insns;
    }

    /// Wall-clock limit per [`call`](Self::call) (default 5 s).
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// Maximum number of addresses kept in [`Run::trace`] (default 100,000).
    pub fn set_trace_cap(&mut self, cap: usize) {
        self.trace_cap = cap;
    }

    /// Copies `data` to a fresh heap buffer and returns its address.
    pub fn alloc_bytes(&mut self, data: &[u8]) -> Result<u64> {
        let addr = self
            .uc
            .get_data_mut()
            .alloc(data.len() as u64)
            .ok_or_else(|| Error::Layout("emulator heap exhausted".into()))?;
        self.uc.mem_write(addr, data)?;
        Ok(addr)
    }

    /// Writes `data` to guest memory (not recorded as a run write).
    pub fn write(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        Ok(self.uc.mem_write(addr, data)?)
    }

    /// Runs the function at `func` with SysV arguments until it returns, stops, or exhausts the
    /// budget/timeout. Memory and heap persist across calls; the stack, trace, writes and output
    /// are per call. Faults and limits are reported in [`Run::stop`]; `Err` means the call could
    /// not be set up.
    pub fn call(&mut self, func: u64, args: &[Arg]) -> Result<Run> {
        {
            let s = self.uc.get_data_mut();
            s.insns = 0;
            s.budget = self.budget;
            s.trace_cap = self.trace_cap;
            s.trace.clear();
            s.writes.clear();
            s.stop = None;
            s.stdout.clear();
            s.stderr.clear();
        }

        let mut values = Vec::with_capacity(args.len());
        for a in args {
            values.push(match a {
                Arg::Int(v) => *v,
                Arg::Bytes(b) => self.alloc_bytes(b)?,
            });
        }

        const REGS: [RegisterX86; 6] =
            [RegisterX86::RDI, RegisterX86::RSI, RegisterX86::RDX, RegisterX86::RCX, RegisterX86::R8, RegisterX86::R9];
        for (reg, v) in REGS.iter().zip(&values) {
            self.uc.reg_write(*reg, *v)?;
        }
        let on_stack = values.get(REGS.len()..).unwrap_or(&[]);
        let area = (on_stack.len() as u64 * 8).next_multiple_of(16);
        let base = STACK_TOP - PAGE - area;
        for (i, v) in on_stack.iter().enumerate() {
            self.uc.mem_write(base + i as u64 * 8, &v.to_le_bytes())?;
        }
        let rsp = base - 8;
        self.uc.mem_write(rsp, &STUB_BASE.to_le_bytes())?;
        self.uc.reg_write(RegisterX86::RSP, rsp)?;
        self.uc.reg_write(RegisterX86::RAX, 0)?;

        let started = Instant::now();
        let outcome = self.uc.emu_start(func, STUB_BASE, self.timeout.as_micros() as u64, 0);
        let rip = self.uc.reg_read(RegisterX86::RIP).unwrap_or(0);

        let s = self.uc.get_data_mut();
        let stop = match (s.stop.take(), outcome) {
            (Some(stop), _) => stop,
            (None, Err(e)) => Stop::Fault(format!("{e} at {rip:#x}")),
            (None, Ok(())) if rip == STUB_BASE => Stop::Returned,
            (None, Ok(())) if started.elapsed() >= self.timeout => Stop::Timeout,
            (None, Ok(())) => Stop::Budget,
        };
        let run = Run {
            ret: 0,
            stop,
            insns: s.insns,
            trace: std::mem::take(&mut s.trace),
            writes: s.writes.iter().map(|(&a, &e)| MemWrite { addr: a, len: (e - a) as usize }).collect(),
            stdout: String::from_utf8_lossy(&s.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&s.stderr).into_owned(),
            args: values,
        };
        let ret = self.uc.reg_read(RegisterX86::RAX)?;
        Ok(Run { ret, ..run })
    }

    /// Reads `len` bytes of guest memory.
    pub fn read(&self, addr: u64, len: usize) -> Result<Vec<u8>> {
        Ok(self.uc.mem_read_as_vec(addr, len)?)
    }

    /// Reads the NUL-terminated string at `addr` (lossy UTF-8, at most 1 MiB).
    pub fn read_cstr(&self, addr: u64) -> Result<String> {
        Ok(String::from_utf8_lossy(&libc::read_cstr(&self.uc, addr, 1 << 20).map_err(|s| match s {
            Stop::Fault(m) => Error::Layout(m),
            _ => unreachable!("read_cstr only faults"),
        })?)
        .into_owned())
    }

    /// The general-purpose registers, `rip` and `eflags` as they are now (after the last run).
    pub fn regs(&self) -> Vec<(&'static str, u64)> {
        use RegisterX86::*;
        [
            ("rax", RAX),
            ("rbx", RBX),
            ("rcx", RCX),
            ("rdx", RDX),
            ("rsi", RSI),
            ("rdi", RDI),
            ("rbp", RBP),
            ("rsp", RSP),
            ("r8", R8),
            ("r9", R9),
            ("r10", R10),
            ("r11", R11),
            ("r12", R12),
            ("r13", R13),
            ("r14", R14),
            ("r15", R15),
            ("rip", RIP),
            ("eflags", EFLAGS),
        ]
        .into_iter()
        .map(|(n, r)| (n, self.uc.reg_read(r).unwrap_or(0)))
        .collect()
    }
}

/// Printable NUL-terminated strings of at least 4 characters inside the ranges `run` wrote:
/// what a function decrypted or formatted into memory.
pub fn decoded_strings(run: &Run, emu: &Emulator) -> Vec<(u64, String)> {
    const MIN: usize = 4;
    const MAX_RANGE: usize = 1 << 20;
    let mut out = Vec::new();
    for w in &run.writes {
        let len = w.len.min(MAX_RANGE);
        // One byte past the range, so a terminator written just outside (or before) it is seen.
        let Ok(buf) = emu.read(w.addr, len + 1).or_else(|_| emu.read(w.addr, len)) else { continue };
        let mut start = None;
        for (i, &b) in buf.iter().enumerate() {
            let printable = matches!(b, 0x20..=0x7e | b'\t' | b'\n' | b'\r');
            match (printable, start) {
                (true, None) => start = Some(i),
                (false, Some(s)) => {
                    if b == 0 && i - s >= MIN {
                        out.push((w.addr + s as u64, String::from_utf8_lossy(&buf[s..i]).into_owned()));
                    }
                    start = None;
                }
                _ => {}
            }
        }
    }
    out
}
