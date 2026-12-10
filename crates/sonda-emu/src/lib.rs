//! Function-level emulation of a [`sonda_core::Binary`] on Unicorn.
//!
//! [`Emulator::new`] maps the binary at base 0 (emulated addresses equal file virtual addresses),
//! applies its `RELATIVE` relocations, points every PLT/GOT slot at a stub and gives the guest a
//! stack, a heap and thread-local storage with a stack canary (`fs:0x28` on x86-64, the
//! `__stack_chk_guard` cell on AArch64). Calls into imported functions land in the
//! stubs, which model a small subset of libc (see [`Stop::UnknownImport`] for the rest).
//! x86-64 and AArch64 binaries are both supported, chosen by [`Binary::arch`].
//! `stdout`/`stderr` (COPY or GLOB_DAT relocated) point at fake `FILE` objects, so stream output is split.
//! [`Emulator::call`] then runs one function with C-ABI arguments and reports what it did.

mod isa;
mod libc;
mod session;

pub use session::EmuSession;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use sonda_core::{Arch, Binary};
use unicorn_engine::{HookType, Prot, RegisterARM64, RegisterX86, Unicorn, uc_error};

use iced_x86::{Decoder, DecoderOptions, FlowControl};
use object::{Object, ObjectSymbol, RelocationFlags, RelocationTarget};

use crate::isa::{Isa, MAX_GPRS};
use crate::libc::Imp;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("emulator: {0}")]
    Unicorn(#[from] uc_error),
    #[error("bad argument: {0}")]
    Arg(String),
    #[error("cannot lay out the binary: {0}")]
    Layout(String),
    /// A read of guest memory that is unmapped.
    #[error("guest memory: {0}")]
    Memory(String),
    /// A stepping call on an emulator that is not started or already ran to its end.
    #[error("no function is running; call start() first")]
    NotRunning,
    /// The [`EmuSession`] thread is gone.
    #[error("emulator session ended")]
    SessionEnded,
}

/// Where the image is loaded; section addresses are file virtual addresses plus this.
pub const LOAD_BASE: u64 = 0;
/// Imports resolve to 16-byte stubs holding a `ret` here; the first slot is the call's return address.
pub const STUB_BASE: u64 = 0x7ff0_0000_0000;
pub const STACK_TOP: u64 = 0x7ffe_0000_0000;
pub const STACK_SIZE: u64 = 1 << 20;
/// Thread control block; `fs` (x86-64) or `tpidr_el0` (AArch64) points 0x1000 bytes into it.
pub const TLS_BASE: u64 = 0x7fe0_0000_0000;
pub const HEAP_BASE: u64 = 0x6000_0000_0000;
pub const HEAP_SIZE: u64 = 16 << 20;
/// The stack canary at `fs:0x28` and in the `__stack_chk_guard` cell.
pub const CANARY: u64 = 0x2f1a_c3d5_9b6e_7800;

/// The fake `FILE *` the guest sees as `stdout`; any other stream is treated as stderr.
pub const STDOUT_FILE: u64 = TLS_BASE + 0x100;
/// The fake `FILE *` the guest sees as `stderr`.
pub const STDERR_FILE: u64 = TLS_BASE + 0x200;
/// Cells holding the `FILE *` for GLOB_DAT-style `stdout`/`stderr` imports.
const STDOUT_CELL: u64 = TLS_BASE + 0x110;
const STDERR_CELL: u64 = TLS_BASE + 0x210;
/// Cell the `__stack_chk_guard` import resolves to (AArch64 reads the canary through the GOT).
const GUARD_CELL: u64 = TLS_BASE + 0x300;
/// `CPACR_EL1.FPEN`: without it AArch64 SIMD/FP instructions trap.
const CPACR_FPEN: u64 = 0x30_0000;

const PAGE: u64 = 0x1000;
const STUB_STRIDE: u64 = 16;
const TLS_SIZE: u64 = 2 * PAGE;
const DEFAULT_BUDGET: u64 = 1_000_000;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_TRACE_CAP: usize = 100_000;
const DEFAULT_STEP_CAP: usize = 100_000;
/// Longest stdout (and, separately, stderr) kept per run; later output is dropped.
const MAX_OUTPUT: usize = 1 << 20;
/// Most bytes one [`Emulator::read`] returns: the heap's size, as no mapped region is larger.
const MAX_READ: usize = HEAP_SIZE as usize;
/// Longest memory write kept per [`Step::mem`] entry.
const MAX_STEP_MEM: u64 = 4096;
/// An integer/pointer argument of the C ABI.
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

impl Arg {
    /// Parses one argument: `0x..`/decimal integer (negative wraps), `"quoted string"` (C escapes,
    /// NUL-terminated), `buf:N` (zeroed buffer) or `hex:deadbeef` (raw bytes).
    /// A comma-separated argument list (commas inside quotes stay), as `call_text` takes it.
    pub fn parse_list(text: &str) -> Result<Vec<Self>> {
        split_args(text).into_iter().map(Arg::parse).collect()
    }

    pub fn parse(text: &str) -> Result<Self> {
        let t = text.trim();
        let bad = |m: &str| Error::Arg(format!("{m}: {t}"));
        if let Some(body) = t.strip_prefix('"') {
            let body = body
                .strip_suffix('"')
                .ok_or_else(|| bad("unterminated string"))?;
            let mut out = unescape(body).map_err(|m| bad(&m))?;
            out.push(0);
            return Ok(Arg::Bytes(out));
        }
        if let Some(n) = t.strip_prefix("buf:") {
            let n = parse_u64(n.trim()).ok_or_else(|| bad("bad buffer length"))?;
            let n = usize::try_from(n)
                .ok()
                .filter(|&n| n as u64 <= HEAP_SIZE)
                .ok_or_else(|| bad("buffer larger than the emulator heap"))?;
            return Ok(Arg::buffer(n));
        }
        if let Some(h) = t.strip_prefix("hex:") {
            let digits: Vec<u8> = h
                .bytes()
                .filter(|b| !b.is_ascii_whitespace() && *b != b'_')
                .collect();
            if !digits.len().is_multiple_of(2) {
                return Err(bad("odd number of hex digits"));
            }
            let nib = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
            let bytes = digits
                .chunks(2)
                .map(|p| Some(nib(p[0])? << 4 | nib(p[1])?))
                .collect::<Option<Vec<u8>>>()
                .ok_or_else(|| bad("bad hex digit"))?;
            return Ok(Arg::Bytes(bytes));
        }
        if let Some(neg) = t.strip_prefix('-') {
            return parse_u64(neg)
                .map(|v| Arg::Int(v.wrapping_neg()))
                .ok_or_else(|| bad("bad integer"));
        }
        parse_u64(t)
            .map(Arg::Int)
            .ok_or_else(|| bad("expected integer, \"string\", buf:N or hex:..."))
    }
}

fn parse_u64(s: &str) -> Option<u64> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// Decodes C escapes (`\n \t \r \a \b \f \v \e \0 \\ \" \' \xHH`, octal `\NNN`); other bytes are literal UTF-8.
fn unescape(s: &str) -> std::result::Result<Vec<u8>, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        i += 1;
        let c = *b.get(i).ok_or("trailing backslash")?;
        i += 1;
        out.push(match c {
            b'n' => b'\n',
            b't' => b'\t',
            b'r' => b'\r',
            b'a' => 7,
            b'b' => 8,
            b'f' => 12,
            b'v' => 11,
            b'e' => 27,
            b'\\' | b'"' | b'\'' | b'?' => c,
            b'x' => {
                let digits: Vec<u32> = b[i..]
                    .iter()
                    .take(2)
                    .map_while(|&d| (d as char).to_digit(16))
                    .collect();
                if digits.is_empty() {
                    return Err("\\x needs hex digits".into());
                }
                i += digits.len();
                digits.iter().fold(0, |a, d| a * 16 + d) as u8
            }
            b'0'..=b'7' => {
                let mut v = u32::from(c - b'0');
                for _ in 0..2 {
                    match b.get(i) {
                        Some(&d @ b'0'..=b'7') => {
                            v = v * 8 + u32::from(d - b'0');
                            i += 1;
                        }
                        _ => break,
                    }
                }
                v as u8
            }
            _ => return Err(format!("unknown escape \\{}", c as char)),
        });
    }
    Ok(out)
}

/// Splits a comma list at top level, keeping commas inside `"quoted"` strings.
fn split_args(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut start, mut quoted, mut esc) = (0, false, false);
    for (i, c) in text.char_indices() {
        match c {
            _ if esc => esc = false,
            '\\' if quoted => esc = true,
            '"' => quoted = !quoted,
            ',' if !quoted => {
                parts.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    if parts.len() == 1 && parts[0].trim().is_empty() {
        parts.clear();
    }
    parts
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

/// What one executed instruction changed (see [`Emulator::set_record`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub addr: u64,
    /// General-purpose registers (including the stack pointer) whose value differs after the instruction (including effects of a
    /// libc stub it called), with the new value.
    pub writes: Vec<(&'static str, u64)>,
    /// Memory written by the instruction (or the stub it called): address and the bytes now there
    /// (at most 4096 per entry).
    pub mem: Vec<(u64, Vec<u8>)>,
}

#[derive(Clone, Debug)]
pub struct Run {
    /// The return register (`rax`/`x0`) when the run ended.
    pub ret: u64,
    pub stop: Stop,
    /// Instructions executed in the binary or in code the guest placed in the heap, stack or TLS (stub bodies excluded).
    pub insns: u64,
    /// Executed addresses in order, capped (see [`Emulator::set_trace_cap`]).
    pub trace: Vec<u64>,
    /// Sorted, merged ranges the run wrote to (data, stack, heap), including libc stub output.
    pub writes: Vec<MemWrite>,
    /// Text the guest sent to stdout (`puts`, `printf`, `putchar`, and the `stdout` stream), at most 1 MiB.
    pub stdout: String,
    /// Text the guest sent to `stderr` or to any stream other than `stdout` (`fprintf`, `fputs`), at most 1 MiB.
    pub stderr: String,
    /// The values the arguments were passed as: pointers for [`Arg::Bytes`].
    pub args: Vec<u64>,
    /// Per-instruction effects; empty unless [`Emulator::set_record`] is on, capped by [`Emulator::set_step_cap`].
    pub steps: Vec<Step>,
    /// Every distinct `(from, to)` of an executed indirect `call`/`jmp` whose target is in the
    /// binary (calls into libc stubs are omitted), in first-seen order.
    pub indirect: Vec<(u64, u64)>,
}

impl Run {
    /// The register values written by the last execution of the instruction at `addr`
    /// (empty if it never ran, was not recorded, or changed nothing).
    pub fn last_values_at(&self, addr: u64) -> Vec<(&'static str, u64)> {
        self.steps
            .iter()
            .rev()
            .find(|s| s.addr == addr)
            .map(|s| s.writes.clone())
            .unwrap_or_default()
    }
}

/// Instructions between deadline checks in the code hook (reading the clock is not free).
const TIMEOUT_CHECK_EVERY: u64 = 1024;

/// Mutable state shared with the Unicorn hooks.
pub(crate) struct State {
    pub(crate) isa: &'static Isa,
    stubs: Vec<(String, Option<Imp>)>,
    budget: u64,
    /// When the current run times out. Enforced here rather than by Unicorn's own timeout,
    /// whose watchdog thread spuriously stops runs when several engines run at once.
    deadline: Option<Instant>,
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
    record: bool,
    step_cap: usize,
    steps: Vec<Step>,
    cur: Option<(u64, [u64; MAX_GPRS])>,
    pending_mem: Vec<(u64, u64)>,
    insn_cache: HashMap<u64, InsnInfo>,
    /// Pages holding bytes `insn_cache` entries were decoded from; a write to one flushes the cache.
    cached_pages: HashSet<u64>,
    /// Heap position after the buffers [`Emulator::alloc_bytes`] returned: runs release everything above it.
    heap_floor: u64,
    /// Shadow call stack: one frame per active call, outermost first (see [`Emulator::backtrace`]).
    frames: Vec<Frame>,
    /// Return address of a call just executed; becomes a frame at the next instruction hook.
    pending_call: Option<u64>,
    /// A return was just executed; its frame is popped at the next instruction hook.
    pending_ret: bool,
    /// Whether breakpoints and depth limits apply (interactive session, not [`Emulator::call`]).
    interactive: bool,
    /// Breakpoint addresses.
    bps: HashSet<u64>,
    /// The next hook is the run's first instruction: breakpoints are skipped there.
    first: bool,
    /// Stop as soon as the shadow stack is shallower than this.
    until_depth: Option<usize>,
    hit: Hit,
    pending_indirect: Option<u64>,
    indirect: Vec<(u64, u64)>,
    indirect_seen: HashSet<(u64, u64)>,
}

/// A shadow-stack frame.
#[derive(Clone, Copy)]
struct Frame {
    /// Address of the callee's first instruction.
    #[allow(dead_code)]
    entry: u64,
    /// Where the call returns to.
    ret: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Other,
    Call,
    Ret,
}

#[derive(Clone, Copy)]
struct InsnInfo {
    len: u8,
    kind: Kind,
    indirect: bool,
}

/// Why an interactive run stopped on its own.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hit {
    None,
    Breakpoint,
    Depth,
}

impl State {
    /// Applies the frame change of the previous instruction; `pc` is the instruction about to run.
    fn settle(&mut self, pc: u64) {
        if let Some(ret) = self.pending_call.take() {
            self.frames.push(Frame { entry: pc, ret });
        }
        if std::mem::take(&mut self.pending_ret) {
            self.frames.pop();
        }
    }

    /// Whether an interactive run must stop before the instruction at `addr`.
    fn must_stop(&mut self, addr: u64) -> bool {
        if !self.interactive {
            return false;
        }
        let first = std::mem::take(&mut self.first);
        if !first && self.bps.contains(&addr) {
            self.hit = Hit::Breakpoint;
            return true;
        }
        if self.until_depth.is_some_and(|n| self.frames.len() < n) {
            self.hit = Hit::Depth;
            return true;
        }
        false
    }

    /// Appends to stdout or stderr, dropping what exceeds [`MAX_OUTPUT`].
    pub(crate) fn emit(&mut self, to_stdout: bool, bytes: &[u8]) {
        let buf = if to_stdout {
            &mut self.stdout
        } else {
            &mut self.stderr
        };
        let room = MAX_OUTPUT.saturating_sub(buf.len());
        buf.extend_from_slice(&bytes[..bytes.len().min(room)]);
    }

    /// Drops the cached instruction classes when `[addr, addr+len)` overlaps code that was decoded.
    fn invalidate_code(&mut self, addr: u64, len: u64) {
        if len == 0 || self.cached_pages.is_empty() {
            return;
        }
        let (first, last) = (page_down(addr), page_down(addr.saturating_add(len - 1)));
        let hit = if (last - first) / PAGE < self.cached_pages.len() as u64 {
            (first..=last)
                .step_by(PAGE as usize)
                .any(|p| self.cached_pages.contains(&p))
        } else {
            self.cached_pages.iter().any(|p| (first..=last).contains(p))
        };
        if hit {
            self.insn_cache.clear();
            self.cached_pages.clear();
        }
    }

    pub(crate) fn note_write(&mut self, addr: u64, len: u64) {
        if len == 0 {
            return;
        }
        self.invalidate_code(addr, len);
        if self.cur.is_some() {
            self.pending_mem.push((addr, len));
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

fn snapshot(uc: &Uc) -> [u64; MAX_GPRS] {
    let mut out = [0; MAX_GPRS];
    for (v, &(_, r)) in out.iter_mut().zip(uc.get_data().isa.gprs) {
        *v = uc.reg_read(r).unwrap_or(0);
    }
    out
}

/// Closes the step opened by the previous instruction hook, if any.
fn finish_step(uc: &mut Uc) {
    let Some((addr, before)) = uc.get_data_mut().cur.take() else {
        return;
    };
    let after = snapshot(uc);
    let writes = uc
        .get_data()
        .isa
        .gprs
        .iter()
        .zip(before.iter().zip(&after))
        .filter(|(_, (b, a))| b != a)
        .map(|(&(n, _), (_, &a))| (n, a))
        .collect();
    let ranges = std::mem::take(&mut uc.get_data_mut().pending_mem);
    let mem = ranges
        .into_iter()
        .filter_map(|(a, l)| Some((a, uc.mem_read_as_vec(a, l.min(MAX_STEP_MEM) as usize).ok()?)))
        .collect();
    uc.get_data_mut().steps.push(Step { addr, writes, mem });
}

/// Counts one executed instruction; stops the run and returns true once the budget or the deadline is exhausted.
fn limit_hit(uc: &mut Uc) -> bool {
    let s = uc.get_data_mut();
    let stop = if s.insns >= s.budget {
        Some(Stop::Budget)
    } else if s.insns.is_multiple_of(TIMEOUT_CHECK_EVERY)
        && s.deadline.is_some_and(|d| Instant::now() >= d)
    {
        Some(Stop::Timeout)
    } else {
        s.insns += 1;
        None
    };
    let Some(stop) = stop else { return false };
    s.stop.get_or_insert(stop);
    let _ = uc.emu_stop();
    true
}

/// Length and control-flow class of the instruction at `addr` (cached).
fn insn_info(uc: &mut Uc, addr: u64) -> InsnInfo {
    if let Some(&v) = uc.get_data().insn_cache.get(&addr) {
        return v;
    }
    let other = InsnInfo {
        len: 1,
        kind: Kind::Other,
        indirect: false,
    };
    let v = match uc.get_data().isa.arch {
        Arch::X86_64 => {
            let bytes = uc.mem_read_as_vec(addr, 15).or_else(|_| {
                uc.mem_read_as_vec(addr, (PAGE - (addr & (PAGE - 1))).min(15) as usize)
            });
            bytes.map_or(other, |b| {
                let insn = Decoder::with_ip(64, &b, addr, DecoderOptions::NONE).decode();
                let flow = insn.flow_control();
                InsnInfo {
                    len: insn.len() as u8,
                    kind: match flow {
                        FlowControl::Call | FlowControl::IndirectCall => Kind::Call,
                        FlowControl::Return => Kind::Ret,
                        _ => Kind::Other,
                    },
                    indirect: matches!(
                        flow,
                        FlowControl::IndirectCall | FlowControl::IndirectBranch
                    ),
                }
            })
        }
        Arch::Aarch64 => uc
            .mem_read_as_vec(addr, 4)
            .map_or(InsnInfo { len: 4, ..other }, |b| {
                let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                let (kind, indirect) = match w {
                    _ if w & 0xfc00_0000 == 0x9400_0000 => (Kind::Call, false), // bl
                    _ if w & 0xffff_fc1f == 0xd63f_0000 || w & 0xfeff_f800 == 0xd63f_0800 => {
                        (Kind::Call, true)
                    } // blr, blra*
                    _ if w & 0xffff_fc1f == 0xd65f_0000 || w & 0xffff_fbff == 0xd65f_0bff => {
                        (Kind::Ret, false)
                    } // ret, reta*
                    _ if w & 0xffff_fc1f == 0xd61f_0000 || w & 0xfeff_f800 == 0xd61f_0800 => {
                        (Kind::Other, true)
                    } // br, bra*
                    _ => (Kind::Other, false),
                };
                InsnInfo {
                    len: 4,
                    kind,
                    indirect,
                }
            }),
    };
    let s = uc.get_data_mut();
    s.insn_cache.insert(addr, v);
    s.cached_pages.insert(page_down(addr));
    s.cached_pages
        .insert(page_down(addr + u64::from(v.len.max(1)) - 1));
    v
}

pub struct Emulator {
    uc: Uc<'static>,
    budget: u64,
    timeout: Duration,
    trace_cap: usize,
    step_cap: usize,
    record: bool,
    /// An interactive run started by [`start`](Self::start) can still be resumed.
    running: bool,
    isa: &'static Isa,
}

/// What one stepping command did (see [`Emulator::step`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmuEvent {
    /// Execution paused at this address, before the instruction there ran.
    Step(u64),
    /// A breakpoint at this address was reached.
    Breakpoint(u64),
    /// The started function returned; the value is `rax`/`x0` (a C `int` is in the low 32 bits).
    Returned(u64),
    /// The run ended or hit a limit; only [`Stop::Budget`] and [`Stop::Timeout`] can be resumed.
    Stopped(Stop),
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
        let isa = Isa::of(bin.arch);
        let mut uc = Unicorn::new_with_data(
            isa.uc_arch,
            isa.uc_mode,
            State {
                isa,
                stubs: Vec::new(),
                budget: DEFAULT_BUDGET,
                deadline: None,
                insns: 0,
                trace_cap: DEFAULT_TRACE_CAP,
                trace: Vec::new(),
                writes: BTreeMap::new(),
                stop: None,
                stdout: Vec::new(),
                stderr: Vec::new(),
                heap_next: HEAP_BASE,
                allocs: BTreeMap::new(),
                record: false,
                step_cap: DEFAULT_STEP_CAP,
                steps: Vec::new(),
                cur: None,
                pending_mem: Vec::new(),
                insn_cache: HashMap::new(),
                cached_pages: HashSet::new(),
                heap_floor: HEAP_BASE,
                frames: Vec::new(),
                pending_call: None,
                pending_ret: false,
                interactive: false,
                bps: HashSet::new(),
                first: false,
                until_depth: None,
                hit: Hit::None,
                pending_indirect: None,
                indirect: Vec::new(),
                indirect_seen: HashSet::new(),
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
        let (lo, hi) = (
            merged.first().map_or(0, |r| r.0),
            merged.last().map_or(0, |r| r.1),
        );
        if hi > TLS_BASE.min(HEAP_BASE) {
            return Err(Error::Layout(format!(
                "image ends at {hi:#x}, inside the emulator's reserved regions"
            )));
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
        let base_name = |n: &str| n.split('@').next().unwrap_or(n).to_owned();
        for (&slot, name) in bin.jump_slots.iter().chain(bin.got_slots.iter()) {
            match base_name(name).as_str() {
                "stdout" => {
                    uc.mem_write(LOAD_BASE + slot, &STDOUT_CELL.to_le_bytes())?;
                    continue;
                }
                "stderr" => {
                    uc.mem_write(LOAD_BASE + slot, &STDERR_CELL.to_le_bytes())?;
                    continue;
                }
                "__stack_chk_guard" => {
                    uc.mem_write(LOAD_BASE + slot, &GUARD_CELL.to_le_bytes())?;
                    continue;
                }
                _ => {}
            }
            let addr = *stub_of.entry(name.as_str()).or_insert_with(|| {
                stubs.push((name.clone(), Imp::from_name(name)));
                STUB_BASE + STUB_STRIDE * stubs.len() as u64
            });
            uc.mem_write(LOAD_BASE + slot, &addr.to_le_bytes())?;
        }
        let stub_len = page_up(STUB_STRIDE * (stubs.len() as u64 + 1));
        uc.mem_map(STUB_BASE, stub_len, Prot::ALL)?;
        for i in 0..=stubs.len() as u64 {
            uc.mem_write(STUB_BASE + i * STUB_STRIDE, isa.ret_insn)?;
        }
        uc.get_data_mut().stubs = stubs;

        // Stack, heap, thread control block.
        uc.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE, Prot::ALL)?;
        uc.mem_map(HEAP_BASE, HEAP_SIZE, Prot::ALL)?;
        uc.mem_map(TLS_BASE, TLS_SIZE, Prot::ALL)?;
        let fs = TLS_BASE + PAGE;
        uc.mem_write(fs, &fs.to_le_bytes())?;
        uc.mem_write(fs + 0x28, &CANARY.to_le_bytes())?;
        uc.mem_write(GUARD_CELL, &CANARY.to_le_bytes())?;
        uc.mem_write(STDOUT_CELL, &STDOUT_FILE.to_le_bytes())?;
        uc.mem_write(STDERR_CELL, &STDERR_FILE.to_le_bytes())?;
        // COPY-relocated `stdout`/`stderr` objects (the binary's own bss copy of the libc `FILE *`).
        if let Ok(file) = object::File::parse(&*bin.data)
            && let Some(relocs) = file.dynamic_relocations()
        {
            for (addr, reloc) in relocs {
                let (RelocationFlags::Elf { r_type }, RelocationTarget::Symbol(idx)) =
                    (reloc.flags(), reloc.target())
                else {
                    continue;
                };
                if r_type != isa.copy_reloc {
                    continue;
                }
                let Some(name) = file
                    .symbol_by_index(idx)
                    .ok()
                    .and_then(|s| s.name().ok().map(base_name))
                else {
                    continue;
                };
                let ptr = match name.as_str() {
                    "stdout" => STDOUT_FILE,
                    "stderr" => STDERR_FILE,
                    _ => continue,
                };
                uc.mem_write(LOAD_BASE + addr, &ptr.to_le_bytes())?;
            }
        }
        match isa.arch {
            Arch::X86_64 => uc.reg_write(RegisterX86::FS_BASE, fs)?,
            Arch::Aarch64 => {
                uc.reg_write(RegisterARM64::TPIDR_EL0, fs)?;
                uc.reg_write(RegisterARM64::CPACR_EL1, CPACR_FPEN)?;
            }
        }

        // Hooks: execution trace/budget over the image, import dispatch over the stubs, write tracking.
        uc.add_code_hook(lo, hi.max(lo + 1) - 1, |uc, addr, _| {
            finish_step(uc);
            let s = uc.get_data_mut();
            s.settle(addr);
            if s.must_stop(addr) {
                let _ = uc.emu_stop();
                return;
            }
            if limit_hit(uc) {
                return;
            }
            let s = uc.get_data_mut();
            if s.trace.len() < s.trace_cap {
                s.trace.push(addr);
            }
            if let Some(from) = s.pending_indirect.take()
                && s.indirect_seen.insert((from, addr))
            {
                s.indirect.push((from, addr));
            }
            let info = insn_info(uc, addr);
            let s = uc.get_data_mut();
            if info.indirect {
                s.pending_indirect = Some(addr);
            }
            match info.kind {
                Kind::Call => s.pending_call = Some(addr + u64::from(info.len)),
                Kind::Ret => s.pending_ret = true,
                Kind::Other => {}
            }
            if uc.get_data().record && uc.get_data().steps.len() < uc.get_data().step_cap {
                let snap = snapshot(uc);
                uc.get_data_mut().cur = Some((addr, snap));
            }
        })?;
        // Code the guest runs from the heap, stack or TLS counts against the same budget and timeout.
        for (from, to) in [
            (HEAP_BASE, TLS_BASE + TLS_SIZE - 1),
            (STACK_TOP - STACK_SIZE, STACK_TOP - 1),
        ] {
            uc.add_code_hook(from, to, |uc, _, _| {
                limit_hit(uc);
            })?;
        }
        uc.add_code_hook(
            STUB_BASE + STUB_STRIDE,
            STUB_BASE + stub_len - 1,
            |uc, addr, _| {
                let s = uc.get_data_mut();
                s.settle(addr);
                if s.must_stop(addr) {
                    let _ = uc.emu_stop();
                    return;
                }
                uc.get_data_mut().pending_indirect = None;
                libc::dispatch(uc, addr);
                // The stub's `ret` runs next.
                uc.get_data_mut().pending_ret = true;
            },
        )?;
        uc.add_mem_hook(HookType::MEM_WRITE, 1, 0, |uc, _, addr, size, _| {
            uc.get_data_mut().note_write(addr, size as u64);
            true
        })?;

        Ok(Self {
            uc,
            budget: DEFAULT_BUDGET,
            timeout: DEFAULT_TIMEOUT,
            trace_cap: DEFAULT_TRACE_CAP,
            step_cap: DEFAULT_STEP_CAP,
            record: false,
            running: false,
            isa,
        })
    }

    /// When a run starting now times out; none for a zero timeout.
    fn deadline(&self) -> Option<Instant> {
        (!self.timeout.is_zero()).then(|| Instant::now() + self.timeout)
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

    /// Records per-instruction register/memory effects into [`Run::steps`] (default off; slows runs).
    pub fn set_record(&mut self, on: bool) {
        self.record = on;
    }

    /// Maximum number of [`Run::steps`] kept (default 100,000); later instructions are not recorded.
    pub fn set_step_cap(&mut self, cap: usize) {
        self.step_cap = cap;
    }

    /// Copies `data` to a fresh heap buffer and returns its address. The buffer stays valid across
    /// runs; buffers made by a run itself (`malloc`, [`Arg::Bytes`]) are released when the next one starts.
    pub fn alloc_bytes(&mut self, data: &[u8]) -> Result<u64> {
        let addr = self.place(data)?;
        let s = self.uc.get_data_mut();
        s.heap_floor = s.heap_next;
        Ok(addr)
    }

    fn place(&mut self, data: &[u8]) -> Result<u64> {
        let addr = self
            .uc
            .get_data_mut()
            .alloc(data.len() as u64)
            .ok_or_else(|| Error::Layout("emulator heap exhausted".into()))?;
        self.write(addr, data)?;
        Ok(addr)
    }

    /// Writes `data` to guest memory (not recorded as a run write).
    pub fn write(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        self.uc.mem_write(addr, data)?;
        if !data.is_empty() {
            // Unicorn keeps translated blocks of code it ran; a host write does not drop them.
            self.uc
                .ctl_remove_cache(addr, addr.saturating_add(data.len() as u64))?;
            self.uc
                .get_data_mut()
                .invalidate_code(addr, data.len() as u64);
        }
        Ok(())
    }

    /// Resets the per-run state, copies `args` in and lays out stack and registers for `func`.
    fn prepare(&mut self, func: u64, args: &[Arg], interactive: bool) -> Result<Vec<u64>> {
        {
            let s = self.uc.get_data_mut();
            s.insns = 0;
            s.budget = self.budget;
            s.trace_cap = self.trace_cap;
            s.record = self.record;
            s.step_cap = self.step_cap;
            s.steps.clear();
            s.cur = None;
            s.pending_mem.clear();
            s.pending_indirect = None;
            s.indirect.clear();
            s.indirect_seen.clear();
            s.trace.clear();
            s.writes.clear();
            s.stop = None;
            s.stdout.clear();
            s.stderr.clear();
            s.heap_next = s.heap_floor;
            let floor = s.heap_floor;
            s.allocs.split_off(&floor);
        }

        let mut values = Vec::with_capacity(args.len());
        for a in args {
            values.push(match a {
                Arg::Int(v) => *v,
                Arg::Bytes(b) => self.place(b)?,
            });
        }

        let isa = self.isa;
        self.uc.reg_write(isa.ret, 0)?;
        for (&reg, v) in isa.args.iter().zip(&values) {
            self.uc.reg_write(reg, *v)?;
        }
        let on_stack = values.get(isa.args.len()..).unwrap_or(&[]);
        let area = (on_stack.len() as u64 * 8).next_multiple_of(16);
        let base = STACK_TOP - PAGE - area;
        for (i, v) in on_stack.iter().enumerate() {
            self.uc.mem_write(base + i as u64 * 8, &v.to_le_bytes())?;
        }
        let sp = match isa.link {
            Some(link) => {
                self.uc.reg_write(link, STUB_BASE)?;
                base
            }
            None => {
                self.uc.mem_write(base - 8, &STUB_BASE.to_le_bytes())?;
                base - 8
            }
        };
        self.uc.reg_write(isa.sp, sp)?;
        self.uc.reg_write(isa.pc, func)?;
        {
            let s = self.uc.get_data_mut();
            s.frames.clear();
            s.pending_call = None;
            s.pending_ret = false;
            s.interactive = interactive;
            s.until_depth = None;
            s.hit = Hit::None;
        }
        self.running = interactive;
        Ok(values)
    }

    /// Runs the function at `func` with SysV arguments until it returns, stops, or exhausts the
    /// budget/timeout (checked every 1024 instructions). Memory persists across calls; the stack,
    /// trace, writes, output and the heap blocks the run itself allocated (`malloc`, [`Arg::Bytes`])
    /// are per call. Faults and limits are reported in [`Run::stop`]; `Err` means the call could
    /// not be set up.
    pub fn call(&mut self, func: u64, args: &[Arg]) -> Result<Run> {
        let values = self.prepare(func, args, false)?;
        self.uc.get_data_mut().deadline = self.deadline();
        let outcome = self.uc.emu_start(func, STUB_BASE, 0, 0);
        let rip = self.pc();
        finish_step(&mut self.uc);

        let s = self.uc.get_data_mut();
        let stop = match (s.stop.take(), outcome) {
            (Some(stop), _) => stop,
            (None, Err(e)) => Stop::Fault(format!("{e} at {rip:#x}")),
            (None, Ok(())) if rip == STUB_BASE => Stop::Returned,
            (None, Ok(())) => Stop::Budget,
        };
        let run = Run {
            ret: 0,
            stop,
            insns: s.insns,
            trace: std::mem::take(&mut s.trace),
            writes: s
                .writes
                .iter()
                .map(|(&a, &e)| MemWrite {
                    addr: a,
                    len: (e - a) as usize,
                })
                .collect(),
            stdout: String::from_utf8_lossy(&s.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&s.stderr).into_owned(),
            args: values,
            steps: std::mem::take(&mut s.steps),
            indirect: std::mem::take(&mut s.indirect),
        };
        let ret = self.uc.reg_read(self.isa.ret)?;
        Ok(Run { ret, ..run })
    }

    /// [`call`](Self::call) with arguments written as text: a comma list of [`Arg::parse`] items,
    /// e.g. `"\"alice\", \"ABCD-1234\", buf:64, 0x10"`.
    pub fn call_text(&mut self, func: u64, args: &str) -> Result<Run> {
        let args = Arg::parse_list(args)?;
        self.call(func, &args)
    }

    /// Sets up `func(args)` like [`call`](Self::call) but does not run it: drive it with
    /// [`step`](Self::step), [`step_over`](Self::step_over), [`finish`](Self::finish) and
    /// [`cont`](Self::cont). Output, stack and the shadow call stack restart; breakpoints are kept.
    pub fn start(&mut self, func: u64, args: &[Arg]) -> Result<()> {
        self.prepare(func, args, true)?;
        Ok(())
    }

    /// Whether [`start`](Self::start)ed execution can still be resumed.
    pub fn is_running(&self) -> bool {
        self.running
    }

    pub fn add_breakpoint(&mut self, addr: u64) {
        self.uc.get_data_mut().bps.insert(addr);
    }

    pub fn remove_breakpoint(&mut self, addr: u64) {
        self.uc.get_data_mut().bps.remove(&addr);
    }

    /// The breakpoint addresses, ascending.
    pub fn breakpoints(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self.uc.get_data().bps.iter().copied().collect();
        v.sort_unstable();
        v
    }

    /// Runs at most `count` instructions (0 = unlimited) from the current `rip`.
    /// `until_depth`: also stop once the shadow stack is shallower than that.
    /// `skip_bp`: ignore a breakpoint on the first instruction.
    fn resume(
        &mut self,
        count: usize,
        until_depth: Option<usize>,
        skip_bp: bool,
    ) -> Result<EmuEvent> {
        if !self.running {
            return Err(Error::NotRunning);
        }
        let pc = self.pc();
        let deadline = if count == 0 { self.deadline() } else { None };
        {
            let s = self.uc.get_data_mut();
            s.insns = 0;
            s.budget = self.budget;
            s.stop = None;
            s.hit = Hit::None;
            s.first = skip_bp;
            s.until_depth = until_depth;
            s.deadline = deadline;
        }
        let outcome = self.uc.emu_start(pc, STUB_BASE, 0, count);
        let rip = self.pc();
        finish_step(&mut self.uc);
        let s = self.uc.get_data_mut();
        s.settle(rip);
        let (stop, hit) = (s.stop.take(), std::mem::replace(&mut s.hit, Hit::None));
        let ended = |emu: &mut Self, ev: EmuEvent| {
            emu.running = false;
            ev
        };
        if let Some(stop) = stop {
            if matches!(stop, Stop::Budget | Stop::Timeout) {
                return Ok(EmuEvent::Stopped(stop));
            }
            return Ok(ended(self, EmuEvent::Stopped(stop)));
        }
        Ok(match hit {
            Hit::Breakpoint => EmuEvent::Breakpoint(rip),
            Hit::Depth => EmuEvent::Step(rip),
            Hit::None if rip == STUB_BASE => {
                let ret = self.uc.reg_read(self.isa.ret)?;
                ended(self, EmuEvent::Returned(ret))
            }
            Hit::None => match outcome {
                Err(e) => ended(
                    self,
                    EmuEvent::Stopped(Stop::Fault(format!("{e} at {rip:#x}"))),
                ),
                Ok(()) => EmuEvent::Step(rip),
            },
        })
    }

    /// Executes one instruction. A call into a libc stub (and the stub's `ret`) counts as one step each.
    pub fn step(&mut self) -> Result<EmuEvent> {
        self.resume(1, None, true)
    }

    /// Like [`step`](Self::step), but a `call` runs until it returns (a breakpoint inside still stops it).
    pub fn step_over(&mut self) -> Result<EmuEvent> {
        let depth = self.uc.get_data().frames.len();
        let ev = self.resume(1, None, true)?;
        if matches!(ev, EmuEvent::Step(_)) && self.uc.get_data().frames.len() > depth {
            return self.resume(0, Some(depth + 1), false);
        }
        Ok(ev)
    }

    /// Runs until the current function returns to its caller (a breakpoint stops it earlier).
    /// At the outermost level this is [`cont`](Self::cont).
    pub fn finish(&mut self) -> Result<EmuEvent> {
        let depth = self.uc.get_data().frames.len();
        self.resume(0, (depth > 0).then_some(depth), true)
    }

    /// Runs until a breakpoint, the function's return, a stop, or the budget/timeout.
    pub fn cont(&mut self) -> Result<EmuEvent> {
        self.resume(0, None, true)
    }

    /// The address of the next instruction to run.
    pub fn pc(&self) -> u64 {
        self.uc.reg_read(self.isa.pc).unwrap_or(0)
    }

    /// Sets a register by its [`regs`](Self::regs) name (`rax`..`r15`, `rip`, `eflags` on x86-64;
    /// `x0`..`x30`, `sp`, `pc`, `nzcv` on AArch64).
    pub fn set_reg(&mut self, name: &str, value: u64) -> Result<()> {
        let reg = self
            .isa
            .reg(name)
            .ok_or_else(|| Error::Arg(format!("unknown register {name}")))?;
        Ok(self.uc.reg_write(reg, value)?)
    }

    /// Up to `n` quadwords from the stack pointer upward as `(address, value)`; stops at unmapped memory.
    pub fn stack(&self, n: usize) -> Vec<(u64, u64)> {
        let sp = self.uc.reg_read(self.isa.sp).unwrap_or(0);
        (0..n as u64)
            .map_while(|i| {
                let addr = sp.checked_add(i * 8)?;
                let b = self.uc.mem_read_as_vec(addr, 8).ok()?;
                Some((addr, u64::from_le_bytes(b.try_into().ok()?)))
            })
            .collect()
    }

    /// `(stdout, stderr)` produced since [`start`](Self::start).
    pub fn output(&self) -> (String, String) {
        let s = self.uc.get_data();
        (
            String::from_utf8_lossy(&s.stdout).into_owned(),
            String::from_utf8_lossy(&s.stderr).into_owned(),
        )
    }

    /// The current `pc` followed by the return addresses of the active calls, innermost first, from a
    /// shadow stack kept by the execution hooks (the started function's own return is not listed).
    pub fn backtrace(&self) -> Vec<u64> {
        let mut v = vec![self.pc()];
        v.extend(self.uc.get_data().frames.iter().rev().map(|f| f.ret));
        v
    }

    /// Reads `len` bytes of guest memory (at most 16 MiB at once).
    pub fn read(&self, addr: u64, len: usize) -> Result<Vec<u8>> {
        if len > MAX_READ {
            return Err(Error::Arg(format!(
                "cannot read {len} bytes at once (limit {MAX_READ})"
            )));
        }
        Ok(self.uc.mem_read_as_vec(addr, len)?)
    }

    /// Reads the NUL-terminated string at `addr` (lossy UTF-8, at most 1 MiB).
    pub fn read_cstr(&self, addr: u64) -> Result<String> {
        Ok(
            String::from_utf8_lossy(&libc::read_cstr(&self.uc, addr, 1 << 20).map_err(
                |s| match s {
                    Stop::Fault(m) => Error::Memory(m),
                    _ => unreachable!("read_cstr only faults"),
                },
            )?)
            .into_owned(),
        )
    }

    /// The general-purpose registers (with the stack pointer), then the program counter and flags
    /// (`rip`, `eflags` / `pc`, `nzcv`) as they are now (after the last run).
    pub fn regs(&self) -> Vec<(&'static str, u64)> {
        self.isa
            .gprs
            .iter()
            .chain(self.isa.extra)
            .map(|&(n, r)| (n, self.uc.reg_read(r).unwrap_or(0)))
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
        let Ok(buf) = emu.read(w.addr, len + 1).or_else(|_| emu.read(w.addr, len)) else {
            continue;
        };
        let mut start = None;
        for (i, &b) in buf.iter().enumerate() {
            let printable = matches!(b, 0x20..=0x7e | b'\t' | b'\n' | b'\r');
            match (printable, start) {
                (true, None) => start = Some(i),
                (false, Some(s)) => {
                    if b == 0 && i - s >= MIN {
                        out.push((
                            w.addr + s as u64,
                            String::from_utf8_lossy(&buf[s..i]).into_owned(),
                        ));
                    }
                    start = None;
                }
                _ => {}
            }
        }
    }
    out
}
