//! Function-level emulation of a [`sonda_core::Binary`] on Unicorn.
//!
//! [`Emulator::new`] maps the binary at base 0 (emulated addresses equal file virtual addresses),
//! applies its `RELATIVE` relocations, points every PLT/GOT slot at a stub and gives the guest a
//! stack, a heap and an `fs` segment with a stack canary. Calls into imported functions land in the
//! stubs, which model a small subset of libc (see [`Stop::UnknownImport`] for the rest).
//! `stdout`/`stderr` (COPY or GLOB_DAT relocated) point at fake `FILE` objects, so stream output is split.
//! [`Emulator::call`] then runs one function with SysV arguments and reports what it did.

mod libc;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use sonda_core::Binary;
use unicorn_engine::{Arch, HookType, Mode, Prot, RegisterX86, Unicorn, uc_error};
use RegisterX86::*;

use iced_x86::{Decoder, DecoderOptions, FlowControl};
use object::{Object, ObjectSymbol, RelocationFlags, RelocationTarget};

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

/// The fake `FILE *` the guest sees as `stdout`; any other stream is treated as stderr.
pub const STDOUT_FILE: u64 = TLS_BASE + 0x100;
/// The fake `FILE *` the guest sees as `stderr`.
pub const STDERR_FILE: u64 = TLS_BASE + 0x200;
/// Cells holding the `FILE *` for GLOB_DAT-style `stdout`/`stderr` imports.
const STDOUT_CELL: u64 = TLS_BASE + 0x110;
const STDERR_CELL: u64 = TLS_BASE + 0x210;

const PAGE: u64 = 0x1000;
const STUB_STRIDE: u64 = 16;
const TLS_SIZE: u64 = 2 * PAGE;
const DEFAULT_BUDGET: u64 = 1_000_000;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_TRACE_CAP: usize = 100_000;
const DEFAULT_STEP_CAP: usize = 100_000;
/// Longest memory write kept per [`Step::mem`] entry.
const MAX_STEP_MEM: u64 = 4096;
const GPRS: [(&str, RegisterX86); 16] = [
    ("rax", RAX), ("rbx", RBX), ("rcx", RCX), ("rdx", RDX), ("rsi", RSI), ("rdi", RDI), ("rbp", RBP), ("rsp", RSP),
    ("r8", R8), ("r9", R9), ("r10", R10), ("r11", R11), ("r12", R12), ("r13", R13), ("r14", R14), ("r15", R15),
];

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
            let body = body.strip_suffix('"').ok_or_else(|| bad("unterminated string"))?;
            let mut out = unescape(body).map_err(|m| bad(&m))?;
            out.push(0);
            return Ok(Arg::Bytes(out));
        }
        if let Some(n) = t.strip_prefix("buf:") {
            let n = parse_u64(n.trim()).ok_or_else(|| bad("bad buffer length"))?;
            let n = usize::try_from(n).ok().filter(|&n| n <= 64 << 20).ok_or_else(|| bad("buffer too large"))?;
            return Ok(Arg::buffer(n));
        }
        if let Some(h) = t.strip_prefix("hex:") {
            let digits: Vec<u8> = h.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b'_').collect();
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
            return parse_u64(neg).map(|v| Arg::Int(v.wrapping_neg())).ok_or_else(|| bad("bad integer"));
        }
        parse_u64(t).map(Arg::Int).ok_or_else(|| bad("expected integer, \"string\", buf:N or hex:..."))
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
                let digits: Vec<u32> = b[i..].iter().take(2).map_while(|&d| (d as char).to_digit(16)).collect();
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
    /// General-purpose registers whose value differs after the instruction (including effects of a
    /// libc stub it called), with the new value.
    pub writes: Vec<(&'static str, u64)>,
    /// Memory written by the instruction (or the stub it called): address and the bytes now there
    /// (at most 4096 per entry).
    pub mem: Vec<(u64, Vec<u8>)>,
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
        self.steps.iter().rev().find(|s| s.addr == addr).map(|s| s.writes.clone()).unwrap_or_default()
    }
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
    record: bool,
    step_cap: usize,
    steps: Vec<Step>,
    cur: Option<(u64, [u64; 16])>,
    pending_mem: Vec<(u64, u64)>,
    indirect_cache: HashMap<u64, bool>,
    pending_indirect: Option<u64>,
    indirect: Vec<(u64, u64)>,
    indirect_seen: HashSet<(u64, u64)>,
}

impl State {
    pub(crate) fn note_write(&mut self, addr: u64, len: u64) {
        if len == 0 {
            return;
        }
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

fn snapshot(uc: &Uc) -> [u64; 16] {
    GPRS.map(|(_, r)| uc.reg_read(r).unwrap_or(0))
}

/// Closes the step opened by the previous instruction hook, if any.
fn finish_step(uc: &mut Uc) {
    let Some((addr, before)) = uc.get_data_mut().cur.take() else { return };
    let after = snapshot(uc);
    let writes = GPRS.iter().zip(before.iter().zip(&after)).filter(|(_, (b, a))| b != a).map(|(&(n, _), (_, &a))| (n, a)).collect();
    let ranges = std::mem::take(&mut uc.get_data_mut().pending_mem);
    let mem = ranges.into_iter().filter_map(|(a, l)| Some((a, uc.mem_read_as_vec(a, l.min(MAX_STEP_MEM) as usize).ok()?))).collect();
    uc.get_data_mut().steps.push(Step { addr, writes, mem });
}

/// Whether the instruction at `addr` is an indirect `call`/`jmp` (cached).
fn is_indirect(uc: &mut Uc, addr: u64) -> bool {
    if let Some(&v) = uc.get_data().indirect_cache.get(&addr) {
        return v;
    }
    let bytes = uc.mem_read_as_vec(addr, 15).or_else(|_| uc.mem_read_as_vec(addr, (PAGE - (addr & (PAGE - 1))).min(15) as usize));
    let v = bytes.is_ok_and(|b| {
        matches!(Decoder::with_ip(64, &b, addr, DecoderOptions::NONE).decode().flow_control(), FlowControl::IndirectCall | FlowControl::IndirectBranch)
    });
    uc.get_data_mut().indirect_cache.insert(addr, v);
    v
}

pub struct Emulator {
    uc: Uc<'static>,
    budget: u64,
    timeout: Duration,
    trace_cap: usize,
    step_cap: usize,
    record: bool,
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
                record: false,
                step_cap: DEFAULT_STEP_CAP,
                steps: Vec::new(),
                cur: None,
                pending_mem: Vec::new(),
                indirect_cache: HashMap::new(),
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
        uc.mem_write(STDOUT_CELL, &STDOUT_FILE.to_le_bytes())?;
        uc.mem_write(STDERR_CELL, &STDERR_FILE.to_le_bytes())?;
        // COPY-relocated `stdout`/`stderr` objects (the binary's own bss copy of the libc `FILE *`).
        if let Ok(file) = object::File::parse(&*bin.data)
            && let Some(relocs) = file.dynamic_relocations()
        {
            for (addr, reloc) in relocs {
                let (RelocationFlags::Elf { r_type: object::elf::R_X86_64_COPY }, RelocationTarget::Symbol(idx)) =
                    (reloc.flags(), reloc.target())
                else {
                    continue;
                };
                let Some(name) = file.symbol_by_index(idx).ok().and_then(|s| s.name().ok().map(base_name)) else { continue };
                let ptr = match name.as_str() {
                    "stdout" => STDOUT_FILE,
                    "stderr" => STDERR_FILE,
                    _ => continue,
                };
                uc.mem_write(LOAD_BASE + addr, &ptr.to_le_bytes())?;
            }
        }
        uc.reg_write(RegisterX86::FS_BASE, fs)?;

        // Hooks: execution trace/budget over the image, import dispatch over the stubs, write tracking.
        uc.add_code_hook(lo, hi.max(lo + 1) - 1, |uc, addr, _| {
            finish_step(uc);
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
            if let Some(from) = s.pending_indirect.take()
                && s.indirect_seen.insert((from, addr))
            {
                s.indirect.push((from, addr));
            }
            if is_indirect(uc, addr) {
                uc.get_data_mut().pending_indirect = Some(addr);
            }
            if uc.get_data().record && uc.get_data().steps.len() < uc.get_data().step_cap {
                let snap = snapshot(uc);
                uc.get_data_mut().cur = Some((addr, snap));
            }
        })?;
        uc.add_code_hook(STUB_BASE + STUB_STRIDE, STUB_BASE + stub_len - 1, |uc, addr, _| {
            uc.get_data_mut().pending_indirect = None;
            libc::dispatch(uc, addr)
        })?;
        uc.add_mem_hook(HookType::MEM_WRITE, 1, 0, |uc, _, addr, size, _| {
            uc.get_data_mut().note_write(addr, size as u64);
            true
        })?;

        Ok(Self { uc, budget: DEFAULT_BUDGET, timeout: DEFAULT_TIMEOUT, trace_cap: DEFAULT_TRACE_CAP, step_cap: DEFAULT_STEP_CAP, record: false })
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
        finish_step(&mut self.uc);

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
            steps: std::mem::take(&mut s.steps),
            indirect: std::mem::take(&mut s.indirect),
        };
        let ret = self.uc.reg_read(RegisterX86::RAX)?;
        Ok(Run { ret, ..run })
    }

    /// [`call`](Self::call) with arguments written as text: a comma list of [`Arg::parse`] items,
    /// e.g. `"\"alice\", \"ABCD-1234\", buf:64, 0x10"`.
    pub fn call_text(&mut self, func: u64, args: &str) -> Result<Run> {
        let args = Arg::parse_list(args)?;
        self.call(func, &args)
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
