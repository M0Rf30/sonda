//! The main workspace of `design/mockups/main.html`: function list, listing ‖ pseudocode with
//! Kuna's line mappings linked both ways, status bar. Functions and listing come from sonda-core,
//! pseudocode from Kuna run in the background (sonda-decomp).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use gpui::{
    AnyElement, Context, FocusHandle, InteractiveElement, IntoElement, KeyBinding, ParentElement, Render,
    Rgba, SharedString, StatefulInteractiveElement, Styled, StyledText, Window, actions, div, px,
    ScrollStrategy, UniformListScrollHandle, uniform_list,
};
use sonda_core::{Analysis, Binary, EdgeKind, Function, FunctionKind};

use sonda_decomp::{Decompiled, Kuna, Pseudocode};
use sonda_symbols::{SymbolSource, Symbols};
use crate::syntax::{self, Role, Spans};
use crate::tour::{Did, Panel, Tour};
use crate::theme::{FONT_UI, MonoExt, Theme, ThemeExt, metric as mt, weight};

actions!(sonda, [ToggleTheme, SelectNext, SelectPrevious, Emulate, EmulateWith, Assemble, Save, ToggleGraph, ExportWarp, ToggleMatch, ZoomIn, ZoomOut, ZoomReset, OpenPalette, DebugRun, DebugRunWith, DebugStop, DebugStepOver, DebugStepInto, DebugFinish, ToggleBreakpoint, ToggleTour, CloseTour, DebugEmulated, ToggleHex, Publish, Quit, OpenFile, OpenSample]);

pub fn bind_keys(cx: &mut gpui::App) {
    cx.bind_keys([
        KeyBinding::new("ctrl-shift-t", ToggleTheme, Some("Workbench")),
        KeyBinding::new("down", SelectNext, Some("Workbench")),
        KeyBinding::new("up", SelectPrevious, Some("Workbench")),
        KeyBinding::new("e", Emulate, Some("Workbench")),
        KeyBinding::new("shift-e", EmulateWith, Some("Workbench")),
        KeyBinding::new("a", Assemble, Some("Workbench")),
        KeyBinding::new("ctrl-s", Save, Some("Workbench")),
        KeyBinding::new("space", ToggleGraph, Some("Workbench")),
        KeyBinding::new("ctrl-shift-w", ExportWarp, Some("Workbench")),
        KeyBinding::new("m", ToggleMatch, Some("Workbench")),
        KeyBinding::new("ctrl-=", ZoomIn, None),
        KeyBinding::new("ctrl-+", ZoomIn, None),
        KeyBinding::new("ctrl--", ZoomOut, None),
        KeyBinding::new("ctrl-0", ZoomReset, None),
        KeyBinding::new("ctrl-p", OpenPalette, Some("Workbench")),
        KeyBinding::new("f5", DebugRun, Some("Workbench")),
        KeyBinding::new("ctrl-f5", DebugRunWith, Some("Workbench")),
        KeyBinding::new("shift-f5", DebugStop, Some("Workbench")),
        KeyBinding::new("f10", DebugStepOver, Some("Workbench")),
        KeyBinding::new("f11", DebugStepInto, Some("Workbench")),
        KeyBinding::new("shift-f11", DebugFinish, Some("Workbench")),
        KeyBinding::new("f9", ToggleBreakpoint, Some("Workbench")),
        KeyBinding::new("f1", ToggleTour, Some("Workbench")),
        KeyBinding::new("h", ToggleHex, Some("Workbench")),
        KeyBinding::new("p", Publish, Some("Workbench")),
        KeyBinding::new("ctrl-shift-e", DebugEmulated, Some("Workbench")),
        KeyBinding::new("escape", CloseTour, Some("Workbench")),
        KeyBinding::new("ctrl-shift-p", OpenPalette, Some("Workbench")),
        KeyBinding::new("ctrl-q", Quit, None),
        KeyBinding::new("ctrl-o", OpenFile, None),
    ]);
}

/// What is selected and what it links to on the other side.
#[derive(Default)]
struct Selection {
    /// The instruction the cursor is on (status bar, keyboard stepping).
    cursor: Option<u64>,
    addrs: BTreeSet<u64>,
    lines: BTreeSet<usize>,
}

pub struct Workbench {
    bin: Binary,
    analysis: Analysis,
    /// How each name in code is coloured.
    roles: HashMap<String, Role>,
    decomp: Decomp,
    /// The file as opened.
    path: std::path::PathBuf,
    /// What background work (Kuna, emulation) reads: `path`, or a scratch copy once patched.
    work_path: std::path::PathBuf,
    /// Arguments for `E` in `Arg::parse` syntax; empty means empty buffers.
    args: String,
    prompt: Option<Prompt>,
    /// Names from symbols and signatures, applied over sonda's own.
    names: BTreeMap<u64, String>,
    /// Where each name in `names` came from.
    name_sources: HashMap<u64, SymbolSource>,
    symbols: SymState,
    /// The Match tab: the C source being matched against the current function.
    matching: Option<Matching>,
    /// UI scale: every dimension is in rems of 16px × `scale` (Ctrl =/-/0).
    scale: f32,
    debug: Option<Debug>,
    breakpoints: BTreeSet<u64>,
    /// Program arguments for debug runs (space separated, double quotes group).
    run_args: String,
    debug_error: Option<String>,
    tour: Option<Tour>,
    /// Result of the last save, shown in the status bar.
    saved: Option<String>,
    emu: Emu,
    /// Listing rows of the current function.
    rows: Vec<Row>,
    listing_scroll: UniformListScrollHandle,
    /// Graph view instead of the listing (Space).
    view: View,
    hex_scroll: UniformListScrollHandle,
    /// Block layout of the current function.
    layout: sonda_core::cfg::Layout,
    /// Index into `analysis.functions`.
    current: usize,
    sel: Selection,
    focus: FocusHandle,
}

/// Where the decompiler is.
enum Decomp {
    Missing,
    Running { version: String },
    Ready { version: String, out: Decompiled },
    Failed { version: String, error: String },
}

impl Decomp {
    fn label(&self) -> SharedString {
        match self {
            Decomp::Missing => "Kuna not found".into(),
            Decomp::Running { version } => format!("{version} · decompiling").into(),
            Decomp::Ready { version, .. } => version.clone().into(),
            Decomp::Failed { version, .. } => format!("{version} · failed").into(),
        }
    }
}

/// Symbol discovery: debug info (own symtab, /usr/lib/debug, debuginfod), then WARP files.
enum SymState {
    Looking,
    Found(String),
    None,
    Failed(String),
}

/// Matching decompilation of one function: the user edits `source` in any editor; sonda
/// recompiles on save, diffs with objdiff and checks equivalence by emulation.
struct Matching {
    func: u64,
    name: String,
    source: std::path::PathBuf,
    /// Modification time of `source` when it was last compiled.
    seen: Option<std::time::SystemTime>,
    state: MatchState,
}

enum MatchState {
    Compiling,
    Done(Box<MatchResult>),
    Failed(String),
}

/// One equivalence run: arguments as typed, whether both sides agree, both return values.
struct EquivRun {
    args: String,
    agrees: bool,
    original: u64,
    yours: u64,
}

struct MatchResult {
    report: sonda_match::Report,
    /// Equivalence runs: inputs as typed, whether both sides agree, both return values.
    equiv: Option<Result<Vec<EquivRun>, String>>,
}

/// Compiles `source`, diffs `name` against the function at `addr` of `path`, and, when
/// `args` is set, runs both on those arguments.
fn run_match(path: &std::path::Path, addr: u64, name: &str, source: &std::path::Path, args: &str, names: &BTreeMap<u64, String>) -> Result<MatchResult, String> {
    let bin = Binary::open(path).map_err(|e| e.to_string())?;
    let analysis = Analysis::rerun(&bin, &Analysis::run(&bin), names);
    let target = sonda_match::Target::from_analysis(&bin, &analysis, addr, name).map_err(|e| e.to_string())?;
    let c = std::fs::read_to_string(source).map_err(|e| format!("{}: {e}", source.display()))?;
    let obj = sonda_match::compile(&c, &sonda_match::CompileOpts::for_arch_func(bin.arch, name)).map_err(|e| e.to_string())?;
    let report = sonda_match::diff(target.object(), &obj, name).map_err(|e| e.to_string())?;
    let equiv = (!args.is_empty()).then(|| {
        let input = sonda_emu::Arg::parse_list(args).map_err(|e| e.to_string())?;
        let all: BTreeMap<u64, String> = analysis.names.iter().map(|(a, n)| (*a, n.clone())).collect();
        let rows = sonda_match::equivalent_with_names(&bin, addr, &obj, name, &[input], &all).map_err(|e| e.to_string())?;
        Ok(rows
            .iter()
            .map(|r| EquivRun { args: args.to_owned(), agrees: r.agrees(), original: r.orig_ret, yours: r.cand_ret })
            .collect())
    });
    Ok(MatchResult { report, equiv })
}

/// Splits program arguments on spaces; double quotes group words.
#[cfg(target_arch = "x86_64")]
fn split_words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut any = false;
    for c in text.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(cur);
    }
    out
}

/// Kuna names functions `sub_<hex>`; replaces each whole-word one `name_of` knows.
fn rename_subs<'a>(line: &str, name_of: impl Fn(u64) -> Option<&'a str>) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(at) = rest.find("sub_") {
        let boundary = !rest[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
        let digits = &rest[at + 4..];
        let hex_len = digits.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(digits.len());
        let word = &rest[at..at + 4 + hex_len];
        let name = boundary
            .then(|| u64::from_str_radix(&digits[..hex_len], 16).ok())
            .flatten()
            .and_then(&name_of);
        out.push_str(&rest[..at]);
        out.push_str(name.unwrap_or(word));
        rest = &rest[at + 4 + hex_len..];
    }
    out.push_str(rest);
    out
}

/// Where sonda looks for `.warp` signature files.
fn signature_dir() -> std::path::PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".local/share")))
        .unwrap_or_default();
    base.join("sonda/signatures")
}

/// Commits a proven match's source (and the binary's WARP file) to the git repository of
/// matches beside the signature dir, so it can be pushed and shared.
fn commit_match(bin: &str, name: &str, addr: u64, source: &std::path::Path, warp: &std::path::Path) -> Result<std::path::PathBuf, String> {
    let repo = signature_dir().with_file_name("matches");
    std::fs::create_dir_all(repo.join(bin)).map_err(|e| e.to_string())?;
    std::fs::copy(source, repo.join(bin).join(format!("{name}.c"))).map_err(|e| e.to_string())?;
    if warp.exists() {
        std::fs::copy(warp, repo.join(bin).join(format!("{bin}.warp"))).map_err(|e| e.to_string())?;
    }
    let git = |e: git2::Error| e.message().to_owned();
    let handle = git2::Repository::init(&repo).map_err(git)?;
    let mut index = handle.index().map_err(git)?;
    index.add_all([bin], git2::IndexAddOption::DEFAULT, None).map_err(git)?;
    index.write().map_err(git)?;
    let tree = handle.find_tree(index.write_tree().map_err(git)?).map_err(git)?;
    let parent = handle.head().ok().and_then(|h| h.peel_to_commit().ok());
    if parent.as_ref().is_some_and(|p| p.tree_id() == tree.id()) {
        return Err("nothing new to commit".to_owned());
    }
    // No git identity configured (as in a sandbox): commit as sonda.
    let sig = handle.signature().or_else(|_| git2::Signature::now("sonda", "sonda@localhost")).map_err(git)?;
    let message = format!("{bin}: {name} at {addr:x} (proven)");
    handle.commit(Some("HEAD"), &sig, &sig, &message, &tree, &parent.iter().collect::<Vec<_>>()).map_err(git)?;
    Ok(repo)
}

/// Names for `path`: real symbols if any source has them, else WARP matches.
fn find_symbols(path: &std::path::Path) -> Result<Option<(Symbols, String)>, String> {
    let bin = Binary::open(path).map_err(|e| e.to_string())?;
    let debug = sonda_symbols::lookup(path, &bin.data);
    if let Ok(Some(s)) = debug {
        let what = match s.functions.values().next().map(|f| &f.source) {
            Some(SymbolSource::Binary) => "symtab".to_owned(),
            Some(SymbolSource::LocalDebug) => "local debug info".to_owned(),
            Some(SymbolSource::Debuginfod(url)) => format!("debuginfod {url}"),
            _ => "symbols".to_owned(),
        };
        return Ok(Some((s, what)));
    }
    let analysis = Analysis::run(&bin);
    let mut found = Symbols { functions: Default::default() };
    let mut files = 0;
    for entry in std::fs::read_dir(signature_dir()).into_iter().flatten().flatten() {
        if entry.path().extension().is_some_and(|e| e == "warp")
            && let Ok(db) = sonda_symbols::signatures::SignatureDb::open(&entry.path())
        {
            files += 1;
            found.functions.extend(db.identify(&bin, &analysis).functions);
        }
    }
    if !found.is_empty() {
        return Ok(Some((found, format!("WARP ({files} files)"))));
    }
    debug.map(|_| None).map_err(|e| e.to_string())
}

/// Name colours: functions and labels, imports.
fn roles(analysis: &Analysis) -> HashMap<String, Role> {
    analysis
        .names
        .iter()
        .map(|(addr, name)| {
            let import = name.ends_with("@got")
                || analysis.function_at(*addr).is_some_and(|f| f.kind == FunctionKind::Import);
            (name.clone(), if import { Role::Import } else { Role::Name })
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq)]
enum PromptKind {
    /// Arguments for emulating the current function.
    Args,
    /// Assembly replacing the instruction at `addr`.
    Asm { addr: u64 },
    /// The command palette: commands, functions, addresses.
    Palette,
    /// Command-line arguments for a debug run.
    RunArgs,
    /// A new value for a register of the stopped program (click a value in the Debug tab).
    SetReg { reg: &'static str },
    /// A new qword at a stack address (click a value in the Debug tab's stack).
    SetMem { addr: u64 },
    /// Bytes at an address from the hex view: live memory when debugging, else a patch.
    HexBytes { addr: u64 },
    /// The name to publish a matched function under.
    Publish { addr: u64 },
}

/// A live debug session (sonda-debug over ptrace).
struct Debug {
    dbg: Backend,
    /// A cont/step is in flight on the tracer thread.
    busy: bool,
    /// What the last stop was, in words.
    status: String,
    pc: Option<u64>,
    regs: Vec<(&'static str, u64)>,
    /// Registers whose value changed at the last stop.
    changed: BTreeSet<&'static str>,
    stack: Vec<(u64, u64)>,
    backtrace: Vec<u64>,
    output: String,
    exited: bool,
    /// The current section as it is in the stopped program: `(start, bytes)`, read at each stop
    /// for the hex view.
    live: Option<(u64, Vec<u8>)>,
}

/// Most of a section the hex view mirrors from a stopped program.
const LIVE_MAX: u64 = 1 << 20;

/// What runs the code under the Debug tab: the real process, or the emulator.
#[derive(Clone)]
enum Backend {
    /// x86-64 hosts only: the native debugger has no other architecture yet.
    #[cfg(target_arch = "x86_64")]
    Native(std::sync::Arc<sonda_debug::Debugger>),
    /// Emulating one function from its entry; `func` is where it started.
    Emu { session: std::sync::Arc<sonda_emu::EmuSession>, func: u64 },
}

impl Backend {
    fn label(&self) -> String {
        match self {
            #[cfg(target_arch = "x86_64")]
            Backend::Native(d) => format!("pid {}", d.pid()),
            Backend::Emu { func, .. } => format!("emulating from {func:x}"),
        }
    }

    fn add_breakpoint(&self, addr: u64) -> Result<(), String> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Backend::Native(d) => d.add_breakpoint(addr).map_err(|e| e.to_string()),
            Backend::Emu { session, .. } => session.add_breakpoint(addr).map(|_| ()).map_err(|e| e.to_string()),
        }
    }

    fn remove_breakpoint(&self, addr: u64) -> Result<(), String> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Backend::Native(d) => d.remove_breakpoint(addr).map(|_| ()).map_err(|e| e.to_string()),
            Backend::Emu { session, .. } => session.remove_breakpoint(addr).map(|_| ()).map_err(|e| e.to_string()),
        }
    }

    fn read(&self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Backend::Native(d) => d.read_mem(addr, len).map_err(|e| e.to_string()),
            Backend::Emu { session, .. } => session.read(addr, len).map_err(|e| e.to_string()),
        }
    }

    fn write(&self, addr: u64, bytes: &[u8]) -> Result<(), String> {
        match self {
            #[cfg(target_arch = "x86_64")]
            Backend::Native(d) => d.write_mem(addr, bytes).map_err(|e| e.to_string()),
            Backend::Emu { session, .. } => session.write(addr, bytes.to_vec()).map_err(|e| e.to_string()),
        }
    }

    fn stop(&self) {
        #[cfg(target_arch = "x86_64")]
        if let Backend::Native(d) = self {
            d.interrupt().ok();
            d.kill().ok();
        }
    }
}

/// Everything the UI shows after a stop, fetched on the tracer's side.
struct Stop {
    status: String,
    pc: Option<u64>,
    regs: Vec<(&'static str, u64)>,
    stack: Vec<(u64, u64)>,
    backtrace: Vec<u64>,
    output: String,
    exited: bool,
    /// `output` is everything so far rather than new output.
    replace_output: bool,
}

#[cfg(target_arch = "x86_64")]
fn describe(ev: &sonda_debug::Event) -> (String, bool) {
    use sonda_debug::Event;
    match ev {
        Event::Breakpoint(a) => (format!("breakpoint at {a:x}"), false),
        Event::Step(a) => (format!("stopped at {a:x}"), false),
        Event::Exited(c) => (format!("exited with code {c}"), true),
        Event::Signaled(s) => (format!("killed by {s}"), true),
        Event::Signal(s, a) => (format!("{s} at {a:x}"), false),
    }
}

/// User-typed bytes: hex pairs, spaces optional (`90 90`, `c3`, `31c0`).
fn parse_hex_bytes(text: &str) -> Result<Vec<u8>, String> {
    let digits: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return Err("hex bytes, two digits each".to_owned());
    }
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).map_err(|_| format!("not hex: {}", &digits[i..i + 2])))
        .collect()
}

/// A user-typed number: `0x…` hex, else signed decimal.
fn parse_value(text: &str) -> Result<u64, String> {
    let t = text.trim();
    match t.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16),
        None => t.parse::<i64>().map(|v| v as u64),
    }
    .map_err(|_| format!("not a number: {t}"))
}

/// Runs one control command on either backend and collects the stop state.
fn debug_step(backend: &Backend, cmd: DebugCmd) -> Result<Stop, String> {
    match backend {
        #[cfg(target_arch = "x86_64")]
        Backend::Native(d) => native_step(d, cmd),
        Backend::Emu { session, .. } => emu_step(session, cmd),
    }
}

fn emu_step(s: &sonda_emu::EmuSession, cmd: DebugCmd) -> Result<Stop, String> {
    use sonda_emu::EmuEvent;
    let ev = match cmd {
        DebugCmd::Cont => s.cont(),
        DebugCmd::Over => s.step_over(),
        DebugCmd::Into => s.step(),
        DebugCmd::Finish => s.finish(),
    }
    .map_err(|e| e.to_string())?;
    let (status, exited) = match &ev {
        EmuEvent::Step(a) => (format!("stopped at {a:x}"), false),
        EmuEvent::Breakpoint(a) => (format!("breakpoint at {a:x}"), false),
        EmuEvent::Returned(r) => (format!("returned 0x{r:x} ({})", *r as u32 as i32), true),
        EmuEvent::Stopped(stop) => (format!("stopped: {stop:?}"), !matches!(stop, sonda_emu::Stop::Budget | sonda_emu::Stop::Timeout)),
    };
    let (out, err) = s.output().unwrap_or_default();
    if exited {
        return Ok(Stop { status, pc: None, regs: Vec::new(), stack: Vec::new(), backtrace: Vec::new(), output: out + &err, exited, replace_output: true });
    }
    Ok(Stop {
        status,
        pc: s.pc().ok(),
        regs: s.regs().unwrap_or_default(),
        stack: s.stack(16).unwrap_or_default(),
        backtrace: s.backtrace().unwrap_or_default(),
        output: out + &err,
        exited,
        // The emulator reports all output since the start, not just new output.
        replace_output: true,
    })
}

#[cfg(target_arch = "x86_64")]
fn native_step(dbg: &sonda_debug::Debugger, cmd: DebugCmd) -> Result<Stop, String> {
    let ev = match cmd {
        DebugCmd::Cont => dbg.cont(),
        DebugCmd::Over => dbg.step_over(),
        DebugCmd::Into => dbg.step(),
        DebugCmd::Finish => dbg.finish(),
    }
    .map_err(|e| e.to_string())?;
    let (status, exited) = describe(&ev);
    let (out, err) = dbg.take_output().unwrap_or_default();
    if exited {
        return Ok(Stop { status, pc: None, regs: Vec::new(), stack: Vec::new(), backtrace: Vec::new(), output: out + &err, exited, replace_output: false });
    }
    Ok(Stop {
        status,
        pc: dbg.pc().ok(),
        regs: dbg.regs().unwrap_or_default(),
        stack: dbg.stack(16).unwrap_or_default(),
        backtrace: dbg.backtrace().unwrap_or_default(),
        output: out + &err,
        exited,
        replace_output: false,
    })
}

#[derive(Clone, Copy)]
enum DebugCmd {
    Cont,
    Over,
    Into,
    Finish,
}

/// The middle panel's tabs, in header order.
#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Listing = 0,
    Graph = 1,
    Hex = 2,
}

/// Bytes per hex row.
const HEX_ROW: u64 = 16;

/// What a palette entry does.
enum PaletteAct {
    Run(Box<dyn gpui::Action>),
    Goto(u64),
}

struct PaletteItem {
    label: String,
    hint: String,
    act: PaletteAct,
}

/// Commands the palette lists, with their shortcuts.
fn palette_commands() -> Vec<(&'static str, &'static str, Box<dyn gpui::Action>)> {
    vec![
        ("Toggle graph view", "Space", Box::new(ToggleGraph)),
        ("Toggle hex view", "H", Box::new(ToggleHex)),
        ("Match: publish proven function", "P", Box::new(Publish)),
        ("Emulate function", "E", Box::new(Emulate)),
        ("Emulate function with arguments", "Shift E", Box::new(EmulateWith)),
        ("Assemble over selected instruction", "A", Box::new(Assemble)),
        ("Save patched binary", "Ctrl S", Box::new(Save)),
        ("Match: open matching decompilation", "M", Box::new(ToggleMatch)),
        ("Export WARP signatures", "Ctrl Shift W", Box::new(ExportWarp)),
        ("Toggle light/dark theme", "Ctrl Shift T", Box::new(ToggleTheme)),
        ("Zoom in", "Ctrl =", Box::new(ZoomIn)),
        ("Zoom out", "Ctrl -", Box::new(ZoomOut)),
        ("Reset zoom", "Ctrl 0", Box::new(ZoomReset)),
        ("Debug: run / continue", "F5", Box::new(DebugRun)),
        ("Debug: run with arguments", "Ctrl F5", Box::new(DebugRunWith)),
        ("Debug: stop", "Shift F5", Box::new(DebugStop)),
        ("Debug: step over", "F10", Box::new(DebugStepOver)),
        ("Debug: step into", "F11", Box::new(DebugStepInto)),
        ("Debug: step out", "Shift F11", Box::new(DebugFinish)),
        ("Toggle breakpoint", "F9", Box::new(ToggleBreakpoint)),
        ("Debug in emulator: current function", "Ctrl Shift E", Box::new(DebugEmulated)),
        ("Walkthrough", "F1", Box::new(ToggleTour)),
        ("Quit", "Ctrl Q", Box::new(Quit)),
    ]
}

/// Subsequence match of `query` in `label`, case-insensitive; higher is better: consecutive
/// runs and matches at word starts score, gaps cost. `None` when not a subsequence.
fn fuzzy(query: &str, label: &str) -> Option<i32> {
    let mut score = 0;
    let mut prev: Option<usize> = None;
    let chars: Vec<char> = label.chars().collect();
    let mut i = 0;
    for q in query.chars().filter(|c| !c.is_whitespace()) {
        let q = q.to_ascii_lowercase();
        let at = (i..chars.len()).find(|&j| chars[j].to_ascii_lowercase() == q)?;
        let word_start = at == 0 || !chars[at - 1].is_ascii_alphanumeric();
        score += match prev {
            Some(p) if p + 1 == at => 8,
            _ if word_start => 6,
            Some(p) => -((at - p) as i32).min(5),
            None => -(at as i32).min(5),
        };
        prev = Some(at);
        i = at + 1;
    }
    Some(score)
}

/// The one-line input at the bottom of the listing.
struct Prompt {
    kind: PromptKind,
    text: String,
    error: Option<String>,
    /// Highlighted palette entry.
    pick: usize,
}

/// The last emulation of a function (`E`).
enum Emu {
    Idle,
    Running(u64),
    Done(Box<Emulated>),
    Failed(u64, String),
}

/// What one emulated call did.
struct Emulated {
    func: u64,
    /// The arguments as typed (empty: empty buffers).
    args: String,
    values: HashMap<u64, Vec<(&'static str, u64)>>,
    /// Indirect calls and jumps taken: from, to.
    indirect: Vec<(u64, u64)>,
    stop: String,
    insns: u64,
    ret: u64,
    executed: BTreeSet<u64>,
    strings: Vec<(u64, String)>,
    output: String,
}

/// Emulates `func` in a fresh emulator: pointer arguments get zeroed 256-byte buffers, so
/// functions that fill an output buffer (like a string decryptor) can run with no setup.
fn emulate(path: &std::path::Path, func: u64, args: &str) -> Result<Emulated, String> {
    let bin = Binary::open(path).map_err(|e| e.to_string())?;
    let mut emu = sonda_emu::Emulator::new(&bin).map_err(|e| e.to_string())?;
    emu.set_record(true);
    let run = if args.is_empty() {
        let bufs: Vec<sonda_emu::Arg> = (0..6).map(|_| sonda_emu::Arg::buffer(256)).collect();
        emu.call(func, &bufs)
    } else {
        emu.call_text(func, args)
    }
    .map_err(|e| e.to_string())?;
    let strings = sonda_emu::decoded_strings(&run, &emu);
    let stop = match &run.stop {
        sonda_emu::Stop::Returned => "returned".to_owned(),
        other => format!("{other:?}"),
    };
    // The registers each instruction last wrote, for inline values.
    let mut values: HashMap<u64, Vec<(&'static str, u64)>> = HashMap::new();
    for step in &run.steps {
        let w: Vec<_> = step.writes.iter().filter(|(r, _)| !matches!(*r, "rip" | "rsp" | "eflags" | "pc" | "sp" | "nzcv")).copied().collect();
        values.insert(step.addr, w);
    }
    Ok(Emulated {
        func,
        args: args.to_owned(),
        stop,
        insns: run.insns,
        ret: run.ret,
        executed: run.trace.iter().copied().collect(),
        values,
        indirect: run.indirect.clone(),
        strings,
        output: format!("{}{}", run.stdout, run.stderr),
    })
}

/// One listing row: a label line or an instruction.
enum Row {
    Label(u64),
    Insn(usize),
}

impl Workbench {
    pub fn new(path: std::path::PathBuf, bin: Binary, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let analysis = Analysis::run(&bin);
        let start = analysis.function("main").or_else(|| analysis.function_containing(bin.entry));
        let current = start.and_then(|s| analysis.functions.iter().position(|f| f.addr == s.addr)).unwrap_or(0);
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        let mut this = Self {
            roles: roles(&analysis),
            bin,
            analysis,
            decomp: Decomp::Missing,
            work_path: path.clone(),
            path,
            emu: Emu::Idle,
            args: String::new(),
            prompt: None,
            names: BTreeMap::new(),
            name_sources: HashMap::new(),
            symbols: SymState::Looking,
            matching: None,
            scale: initial_scale(),
            debug: None,
            breakpoints: BTreeSet::new(),
            run_args: String::new(),
            debug_error: None,
            tour: crate::tour::first_launch().then(Tour::new),
            saved: None,
            rows: Vec::new(),
            listing_scroll: UniformListScrollHandle::new(),
            view: View::Listing,
            hex_scroll: UniformListScrollHandle::new(),
            layout: Default::default(),
            current,
            sel: Selection::default(),
            focus,
        };
        this.decompile(cx);
        this.find_symbols(cx);
        this.open_function(current);
        this
    }

    /// Runs Kuna on `work_path` in the background.
    fn decompile(&mut self, cx: &mut Context<Self>) {
        let Some(kuna) = Kuna::locate() else {
            self.decomp = Decomp::Missing;
            return;
        };
        let version = kuna.version().unwrap_or_else(|_| "kuna".to_owned());
        let p = self.work_path.clone();
        cx.spawn(async move |this, cx| {
            let result = cx.background_executor().spawn(async move { kuna.decompile_all(&p) }).await;
            this.update(cx, |w, cx| w.decompiled(result, cx)).ok();
        })
        .detach();
        self.decomp = Decomp::Running { version };
    }

    fn find_symbols(&mut self, cx: &mut Context<Self>) {
        let path = self.path.clone();
        cx.spawn(async move |this, cx| {
            let result = cx.background_executor().spawn(async move { find_symbols(&path) }).await;
            this.update(cx, |w, cx| {
                w.symbols = match result {
                    Ok(Some((syms, what))) => {
                        let n = w.apply_symbols(&syms);
                        SymState::Found(format!("{n} names from {what}"))
                    }
                    Ok(None) => SymState::None,
                    Err(e) => SymState::Failed(e),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Applies symbol names that differ from sonda's and re-analyses; returns how many changed.
    fn apply_symbols(&mut self, syms: &Symbols) -> usize {
        let mut n = 0;
        for (addr, sym) in &syms.functions {
            if self.analysis.function_at(*addr).is_some_and(|f| f.kind != FunctionKind::Code) {
                continue;
            }
            if self.analysis.names.get(addr) != Some(&sym.name) {
                n += 1;
            }
            self.names.insert(*addr, sym.name.clone());
            self.name_sources.insert(*addr, sym.source.clone());
        }
        let func = self.function().addr;
        self.analysis = Analysis::rerun(&self.bin, &self.analysis, &self.names);
        self.roles = roles(&self.analysis);
        self.current = self.analysis.functions.iter().position(|f| f.addr == func).unwrap_or(0);
        self.rows = self.build_rows();
        self.layout = graph_layout(self.function());
        n
    }

    /// Ctrl-Shift-W: signatures of every named function to `<signature dir>/<file>.warp`.
    fn export_warp(&mut self) {
        let named = Symbols {
            functions: self
                .analysis
                .functions
                .iter()
                .filter(|f| f.kind == FunctionKind::Code && !f.name.starts_with("sub_"))
                .map(|f| {
                    let sym = sonda_symbols::Sym { name: f.name.clone(), size: f.size, prototype: None, source: SymbolSource::User };
                    (f.addr, sym)
                })
                .collect(),
        };
        let out = signature_dir().join(format!("{}.warp", self.bin.name));
        let result = sonda_symbols::signatures::write(&self.bin, &self.analysis, &named)
            .map_err(|e| e.to_string())
            .and_then(|bytes| {
                std::fs::create_dir_all(signature_dir()).map_err(|e| e.to_string())?;
                std::fs::write(&out, bytes).map_err(|e| e.to_string())
            });
        self.saved = Some(match result {
            Ok(()) => format!("{} signatures → {}", named.functions.len(), out.display()),
            Err(e) => format!("WARP export failed: {e}"),
        });
    }

    /// M: opens the Match tab for the current function, creating its source from Kuna's
    /// pseudocode on first use, and starts watching it.
    fn toggle_match(&mut self, cx: &mut Context<Self>) {
        if self.matching.take().is_some() {
            return;
        }
        self.saw(Did::Match);
        let f = self.function();
        let (func, name) = (f.addr, f.name.clone());
        let mut dir = self.path.clone().into_os_string();
        dir.push(".sonda");
        let source = std::path::PathBuf::from(dir).join("match").join(format!("{name}.c"));
        if !source.exists() {
            let body = self.pseudocode().map_or_else(String::new, |p| p.code.lines().map(|l| self.rename_kuna(l) + "\n").collect());
            let text = format!(
                "// Matching source for {name} at 0x{func:x}. Edit and save: sonda recompiles and diffs.\n\
                 // Define `{name}` here; other functions may stay as declarations.\n\n{body}\n"
            );
            let written = std::fs::create_dir_all(source.parent().unwrap_or(&source)).and_then(|()| std::fs::write(&source, text));
            if let Err(e) = written {
                self.matching = Some(Matching { func, name, source, seen: None, state: MatchState::Failed(e.to_string()) });
                return;
            }
        }
        self.matching = Some(Matching { func, name, source, seen: None, state: MatchState::Compiling });
        // Poll the file once a second while the tab is open.
        cx.spawn(async move |this, cx| {
            loop {
                let job = this
                    .update(cx, |w, _| {
                        let m = w.matching.as_mut().filter(|m| m.func == func)?;
                        let mtime = std::fs::metadata(&m.source).and_then(|md| md.modified()).ok();
                        if mtime == m.seen {
                            return Some(None);
                        }
                        m.seen = mtime;
                        m.state = MatchState::Compiling;
                        Some(Some((w.work_path.clone(), m.name.clone(), m.source.clone(), w.args.clone(), w.names.clone())))
                    })
                    .ok()
                    .flatten();
                let Some(job) = job else { break };
                if let Some((path, name, source, args, names)) = job {
                    let result = cx
                        .background_executor()
                        .spawn(async move { run_match(&path, func, &name, &source, &args, &names) })
                        .await;
                    let alive = this
                        .update(cx, |w, cx| {
                            if let Some(m) = w.matching.as_mut().filter(|m| m.func == func) {
                                m.state = match result {
                                    Ok(r) => MatchState::Done(Box::new(r)),
                                    Err(e) => MatchState::Failed(e),
                                };
                                cx.notify();
                            }
                        })
                        .is_ok();
                    if !alive {
                        break;
                    }
                }
                cx.background_executor().timer(std::time::Duration::from_secs(1)).await;
            }
        })
        .detach();
    }

    fn rename_kuna(&self, line: &str) -> String {
        rename_subs(line, |a| self.analysis.function_at(a).map(|f| f.name.as_str()))
    }

    fn match_view(&self, m: &Matching, t: &Theme) -> AnyElement {
        let head = div()
            .flex_none()
            .px(u(mt::SPACE_3))
            .py(u(mt::SPACE_2))
            .border_b_1()
            .border_color(t.border)
            .text_size(u(mt::TEXT_XS))
            .text_color(t.muted)
            .child(format!("{}  (edit in any editor; recompiles on save)", m.source.display()));
        let body = match &m.state {
            MatchState::Compiling => div().p(u(mt::SPACE_3)).child("Compiling and diffing…"),
            MatchState::Failed(e) => div().p(u(mt::SPACE_3)).mono().text_size(u(mt::TEXT_XS)).text_color(t.danger).child(e.clone()),
            MatchState::Done(r) => {
                let pct = r.report.percent;
                let summary = div()
                    .px(u(mt::SPACE_3))
                    .py(u(mt::SPACE_2))
                    .flex()
                    .gap(u(mt::SPACE_4))
                    .child(div().text_color(if pct >= 100.0 { t.success } else { t.fg }).font_weight(weight::STRONG).child(format!("{pct:.1}% match")))
                    .children(r.equiv.as_ref().map(|e| match e {
                        Ok(rows) => {
                            let ok = rows.iter().all(|r| r.agrees);
                            let detail: Vec<String> = rows
                                .iter()
                                .map(|r| format!("({}) original 0x{:x}, yours 0x{:x}", r.args, r.original, r.yours))
                                .collect();
                            div().text_color(if ok { t.success } else { t.danger }).child(format!(
                                "{} by emulation: {}",
                                if ok { "equivalent" } else { "differs" },
                                detail.join("; ")
                            ))
                        }
                        Err(e) => div().text_color(t.danger).child(format!("emulation: {e}")),
                    }))
                    .children(r.equiv.is_none().then(|| div().text_color(t.muted).child("Shift E sets arguments for an equivalence run")))
                    .child(div().text_color(t.muted).child("P publishes once proven"));
                let rows = r.report.rows.iter().map(|row| {
                    use sonda_match::RowKind;
                    let color = match row.kind {
                        RowKind::Match => t.syn_text,
                        RowKind::Replace | RowKind::ArgMismatch => t.warn,
                        RowKind::Insert => t.success,
                        RowKind::Delete => t.danger,
                    };
                    let cell = |s: &Option<String>| div().flex_1().min_w_0().overflow_hidden().whitespace_nowrap().child(s.clone().unwrap_or_default());
                    div().h(u(mt::ROW_CODE)).flex().gap(u(mt::SPACE_3)).px(u(mt::SPACE_3)).text_color(color).child(cell(&row.left)).child(cell(&row.right))
                });
                div()
                    .flex()
                    .flex_col()
                    .child(summary)
                    .child(
                        div()
                            .flex()
                            .gap(u(mt::SPACE_3))
                            .px(u(mt::SPACE_3))
                            .text_size(u(mt::TEXT_XS))
                            .text_color(t.muted)
                            .child(div().flex_1().child("original"))
                            .child(div().flex_1().child("your build")),
                    )
                    .child(div().mono().text_size(u(mt::CODE)).line_height(u(mt::ROW_CODE)).children(rows))
            }
        };
        div().id("match").flex_1().overflow_y_scroll().flex().flex_col().child(head).child(body).into_any_element()
    }

    fn emulate_current(&mut self, cx: &mut Context<Self>) {
        let func = self.function().addr;
        if matches!(self.emu, Emu::Running(_)) {
            return;
        }
        self.emu = Emu::Running(func);
        let path = self.work_path.clone();
        let args = self.args.clone();
        cx.spawn(async move |this, cx| {
            let result = cx.background_executor().spawn(async move { emulate(&path, func, &args) }).await;
            this.update(cx, |w, cx| {
                if result.is_ok() {
                    w.saw(Did::Emulate);
                }
                w.emu = match result {
                    Ok(e) => Emu::Done(Box::new(e)),
                    Err(e) => Emu::Failed(func, e),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Opens the prompt: arguments for `E`, or assembly replacing the selected instruction.
    fn open_prompt(&mut self, kind: PromptKind) {
        let text = match kind {
            PromptKind::Args => self.args.clone(),
            PromptKind::Palette => String::new(),
            PromptKind::RunArgs => self.run_args.clone(),
            PromptKind::SetReg { reg } => self
                .debug
                .as_ref()
                .and_then(|d| d.regs.iter().find(|(r, _)| *r == reg))
                .map_or_else(String::new, |(_, v)| format!("0x{v:x}")),
            PromptKind::SetMem { addr } => self
                .debug
                .as_ref()
                .and_then(|d| d.stack.iter().find(|(a, _)| *a == addr))
                .map_or_else(String::new, |(_, v)| format!("0x{v:x}")),
            PromptKind::HexBytes { addr } => self.hex_default(addr),
            PromptKind::Publish { addr } => self.analysis.function_at(addr).map_or_else(String::new, |f| f.name.clone()),
            PromptKind::Asm { addr } => self
                .function()
                .insns
                .iter()
                .find(|i| i.addr == addr)
                .map(|i| format!("{} {}", i.mnemonic, i.operands).trim_end().to_owned())
                .unwrap_or_default(),
        };
        self.prompt = Some(Prompt { kind, text, error: None, pick: 0 });
    }

    fn prompt_key(&mut self, ev: &gpui::KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let Some(prompt) = &mut self.prompt else { return };
        let k = &ev.keystroke;
        match k.key.as_str() {
            "escape" => self.prompt = None,
            "enter" => self.submit_prompt(window, cx),
            "up" => prompt.pick = prompt.pick.saturating_sub(1),
            "down" => prompt.pick += 1,
            "u" if k.modifiers.control => {
                prompt.text.clear();
                prompt.pick = 0;
            }
            "backspace" if k.modifiers.control => {
                let kept = prompt.text.trim_end().rfind(char::is_whitespace).map_or(0, |i| i + 1);
                prompt.text.truncate(kept);
                prompt.pick = 0;
            }
            "backspace" => {
                prompt.text.pop();
                prompt.pick = 0;
            }
            _ if k.modifiers.control || k.modifiers.alt => return,
            _ => match &k.key_char {
                Some(c) => {
                    prompt.text.push_str(c);
                    prompt.pick = 0;
                }
                None => return,
            },
        }
        cx.stop_propagation();
        cx.notify();
    }

    /// Palette entries for `query`, best first: an address, then commands and functions.
    fn palette_items(&self, query: &str) -> Vec<PaletteItem> {
        let q = query.trim();
        let mut items: Vec<(i32, PaletteItem)> = Vec::new();
        let hex = q.strip_prefix("0x").unwrap_or(q);
        if let Ok(addr) = u64::from_str_radix(hex, 16)
            && let Some(f) = self.analysis.function_containing(addr)
        {
            let label = format!("Go to {addr:x}");
            items.push((i32::MAX, PaletteItem { label, hint: format!("{}+0x{:x}", f.name, addr - f.addr), act: PaletteAct::Goto(addr) }));
        }
        for (label, hint, action) in palette_commands() {
            if let Some(score) = fuzzy(q, label) {
                items.push((score + 2, PaletteItem { label: label.to_owned(), hint: hint.to_owned(), act: PaletteAct::Run(action) }));
            }
        }
        for f in &self.analysis.functions {
            if let Some(score) = fuzzy(q, &f.name) {
                let item = PaletteItem { label: f.name.clone(), hint: format!("function {:x}", f.addr), act: PaletteAct::Goto(f.addr) };
                items.push((score, item));
            }
        }
        items.sort_by_key(|(score, _)| std::cmp::Reverse(*score));
        items.into_iter().take(14).map(|(_, i)| i).collect()
    }

    /// The palette overlay, when open.
    fn palette(&self, t: &Theme, cx: &mut Context<Self>) -> Option<AnyElement> {
        let p = self.prompt.as_ref().filter(|p| p.kind == PromptKind::Palette)?;
        let items = self.palette_items(&p.text);
        let pick = p.pick.min(items.len().saturating_sub(1));
        let list = items.into_iter().enumerate().map(|(ix, item)| {
            div()
                .id(("pal", ix))
                .h(u(mt::ROW_LIST + 4.0))
                .flex()
                .items_center()
                .px(u(mt::SPACE_3))
                .cursor_pointer()
                .when_selected(ix == pick, t)
                .child(div().flex_1().text_color(t.fg).child(item.label))
                .child(div().text_size(u(mt::TEXT_XS)).text_color(t.muted).child(item.hint))
                .on_click(cx.listener(move |this, _, window, cx| {
                    if let Some(prompt) = &mut this.prompt {
                        prompt.pick = ix;
                    }
                    this.submit_prompt(window, cx);
                    cx.notify();
                }))
        });
        Some(
            div()
                .absolute()
                .top(u(72.0))
                .left_0()
                .right_0()
                .flex()
                .justify_center()
                .child(
                    div()
                        .w(u(560.0))
                        .flex()
                        .flex_col()
                        .bg(t.surface)
                        .border_1()
                        .border_color(t.border)
                        .rounded(u(mt::RADIUS_SM))
                        .shadow_lg()
                        .child(
                            div()
                                .px(u(mt::SPACE_3))
                                .py(u(mt::SPACE_2))
                                .border_b_1()
                                .border_color(t.border)
                                .text_color(if p.text.is_empty() { t.muted } else { t.fg })
                                .child(if p.text.is_empty() {
                                    "Command, function or address…".to_owned()
                                } else {
                                    format!("{}▏", p.text)
                                }),
                        )
                        .child(div().py(u(mt::SPACE_1)).children(list)),
                )
                .into_any_element(),
        )
    }

    /// F5: starts the program under the debugger (stopping at breakpoints), or continues.
    fn debug_run(&mut self, cx: &mut Context<Self>) {
        match &self.debug {
            Some(d) if !d.exited => self.debug_cmd(DebugCmd::Cont, cx),
            _ => self.debug_start(cx),
        }
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn debug_start(&mut self, cx: &mut Context<Self>) {
        self.debug_error =
            Some("native debugging needs an x86-64 machine for now; Ctrl Shift E debugs in the emulator".to_owned());
        cx.notify();
    }

    #[cfg(target_arch = "x86_64")]
    fn debug_start(&mut self, cx: &mut Context<Self>) {
        if self.bin.arch != sonda_core::Arch::X86_64 {
            self.debug_error =
                Some(format!("{} binaries can't run on this machine; Ctrl Shift E debugs them in the emulator", self.bin.machine));
            cx.notify();
            return;
        }
        let args = split_words(&self.run_args);
        let dbg = match sonda_debug::Debugger::spawn(&self.work_path, &args, None) {
            Ok(d) => Backend::Native(std::sync::Arc::new(d)),
            Err(e) => {
                self.debug_error = Some(format!("cannot start: {e}"));
                return;
            }
        };
        self.debug_error = None;
        for &bp in &self.breakpoints {
            if let Err(e) = dbg.add_breakpoint(bp) {
                self.debug_error = Some(format!("breakpoint {bp:x}: {e}"));
            }
        }
        self.debug = Some(Debug {
            dbg,
            busy: false,
            status: "started".to_owned(),
            pc: None,
            regs: Vec::new(),
            changed: BTreeSet::new(),
            stack: Vec::new(),
            backtrace: Vec::new(),
            output: String::new(),
            exited: false,
            live: None,
        });
        self.debug_cmd(DebugCmd::Cont, cx);
    }

    /// Ctrl Shift E: debugs the current function in the emulator, from its entry, with the
    /// `Shift E` arguments (empty buffers when none) and the breakpoints set.
    fn debug_emulated(&mut self, cx: &mut Context<Self>) {
        self.debug_stop();
        let func = self.function().addr;
        let args = if self.args.is_empty() {
            Ok((0..6).map(|_| sonda_emu::Arg::buffer(256)).collect())
        } else {
            sonda_emu::Arg::parse_list(&self.args)
        };
        let started = args
            .map_err(|e| e.to_string())
            .and_then(|args| {
                sonda_emu::EmuSession::spawn(&self.work_path, func, args, self.breakpoints.iter().copied().collect())
                    .map_err(|e| e.to_string())
            });
        let session = match started {
            Ok(s) => std::sync::Arc::new(s),
            Err(e) => {
                self.debug_error = Some(format!("cannot emulate: {e}"));
                return;
            }
        };
        self.debug_error = None;
        let pc = session.pc().ok();
        self.debug = Some(Debug {
            dbg: Backend::Emu { session: session.clone(), func },
            busy: false,
            status: format!("at entry {func:x}"),
            pc,
            regs: session.regs().unwrap_or_default(),
            changed: BTreeSet::new(),
            stack: session.stack(16).unwrap_or_default(),
            backtrace: session.backtrace().unwrap_or_default(),
            output: String::new(),
            exited: false,
            live: None,
        });
        if let Some(pc) = pc {
            self.goto(pc);
        }
        self.refresh_live();
        cx.notify();
    }

    fn debug_cmd(&mut self, cmd: DebugCmd, cx: &mut Context<Self>) {
        let Some(d) = self.debug.as_mut().filter(|d| !d.busy && !d.exited) else { return };
        d.busy = true;
        d.status = "running…".to_owned();
        let dbg = d.dbg.clone();
        cx.spawn(async move |this, cx| {
            let result = cx.background_executor().spawn(async move { debug_step(&dbg, cmd) }).await;
            this.update(cx, |w, cx| {
                w.debug_stopped(result);
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    fn debug_stopped(&mut self, result: Result<Stop, String>) {
        let Some(d) = self.debug.as_mut() else { return };
        d.busy = false;
        match result {
            Err(e) => d.status = format!("error: {e}"),
            Ok(stop) => {
                d.changed = stop
                    .regs
                    .iter()
                    .filter(|(r, v)| d.regs.iter().any(|(pr, pv)| pr == r && pv != v))
                    .map(|(r, _)| *r)
                    .collect();
                d.status = stop.status;
                d.pc = stop.pc;
                d.regs = stop.regs;
                d.stack = stop.stack;
                d.backtrace = stop.backtrace;
                if stop.replace_output {
                    d.output = stop.output;
                } else {
                    d.output.push_str(&stop.output);
                }
                d.exited = stop.exited;
                let stopped = !stop.exited;
                if let Some(pc) = stop.pc
                    && self.analysis.function_containing(pc).is_some()
                {
                    self.goto(pc);
                }
                if stopped {
                    self.saw(Did::DebugStop);
                }
                self.refresh_live();
            }
        }
    }

    fn debug_stop(&mut self) {
        if let Some(d) = self.debug.take() {
            d.dbg.stop();
        }
    }

    fn set_mem(&mut self, addr: u64, text: &str) -> Result<(), String> {
        let value = parse_value(text)?;
        let d = self.debug.as_mut().filter(|d| !d.exited && !d.busy).ok_or("the program isn't stopped")?;
        d.dbg.write(addr, &value.to_le_bytes())?;
        if let Some(slot) = d.stack.iter_mut().find(|(a, _)| *a == addr) {
            slot.1 = value;
        }
        self.refresh_live();
        Ok(())
    }

    /// The stopped program, when there is one to read and write.
    fn live_debug(&mut self) -> Option<&mut Debug> {
        self.debug.as_mut().filter(|d| !d.exited && !d.busy)
    }

    /// Re-reads the current section from the stopped program for the hex view.
    fn refresh_live(&mut self) {
        let span = self.bin.section_at(self.function().addr).map(|s| (s.addr, s.size.min(LIVE_MAX) as usize));
        let Some(d) = self.live_debug() else { return };
        d.live = span.and_then(|(a, n)| d.dbg.read(a, n).ok().map(|b| (a, b)));
    }

    /// Writes hex bytes at `addr`: into the stopped program when debugging, else as a patch.
    fn hex_write(&mut self, addr: u64, text: &str, cx: &mut Context<Self>) -> Result<(), String> {
        let bytes = parse_hex_bytes(text)?;
        if let Some(d) = self.live_debug() {
            d.dbg.write(addr, &bytes)?;
            self.refresh_live();
            return Ok(());
        }
        self.bin.patch(addr, &bytes).map_err(|e| e.to_string())?;
        self.after_patch(addr, cx)
    }

    /// What the hex view shows at `addr`: the stopped program's byte, else the file's.
    fn hex_default(&self, addr: u64) -> String {
        let live = self.debug.as_ref().and_then(|d| d.live.as_ref()).and_then(|(a, b)| b.get(addr.checked_sub(*a)? as usize..));
        let bytes = live.or_else(|| self.bin.bytes_at(addr)).unwrap_or(&[]);
        bytes.iter().take(8).map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
    }

    fn set_reg(&mut self, reg: &'static str, text: &str) -> Result<(), String> {
        let value = parse_value(text)?;
        let d = self.debug.as_mut().filter(|d| !d.exited && !d.busy).ok_or("the program isn't stopped")?;
        match &d.dbg {
            #[cfg(target_arch = "x86_64")]
            Backend::Native(n) => n.set_reg(reg, value).map_err(|e| e.to_string())?,
            Backend::Emu { session, .. } => session.set_reg(reg, value).map_err(|e| e.to_string())?,
        }
        if let Some(slot) = d.regs.iter_mut().find(|(r, _)| *r == reg) {
            slot.1 = value;
        }
        d.changed = BTreeSet::from([reg]);
        Ok(())
    }

    /// P in the Match tab, once the match is proven (100%, or equivalent by emulation): names
    /// the function as the user's and adds it to their WARP signatures.
    fn try_publish(&mut self) {
        let Some(m) = &self.matching else { return };
        let MatchState::Done(r) = &m.state else {
            self.saved = Some("Publish needs a finished match".to_owned());
            return;
        };
        let proven = r.report.percent >= 100.0 || r.equiv.as_ref().is_some_and(|e| e.as_ref().is_ok_and(|rows| rows.iter().all(|x| x.agrees)));
        if !proven {
            self.saved = Some(format!("Not proven yet: {:.1}% and no agreeing equivalence run", r.report.percent));
            return;
        }
        self.open_prompt(PromptKind::Publish { addr: m.func });
    }

    fn publish(&mut self, addr: u64, name: String) {
        self.names.insert(addr, name.clone());
        self.name_sources.insert(addr, SymbolSource::User);
        let func = self.function().addr;
        self.analysis = Analysis::rerun(&self.bin, &self.analysis, &self.names);
        self.roles = roles(&self.analysis);
        self.current = self.analysis.functions.iter().position(|f| f.addr == func).unwrap_or(0);
        self.rows = self.build_rows();
        self.export_warp();
        if let Some(m) = &mut self.matching {
            m.name = name.clone();
            let warp = signature_dir().join(format!("{}.warp", self.bin.name));
            self.saved = Some(match commit_match(&self.bin.name, &name, addr, &m.source, &warp) {
                Ok(repo) => format!("published {name} → {} (git)", repo.display()),
                Err(e) => format!("published {name}; git commit failed: {e}"),
            });
        }
    }

    fn toggle_breakpoint(&mut self) {
        let Some(addr) = self.sel.cursor else { return };
        let added = self.breakpoints.insert(addr);
        if added {
            self.saw(Did::Breakpoint);
        }
        if !added {
            self.breakpoints.remove(&addr);
        }
        if let Some(d) = self.debug.as_ref().filter(|d| !d.exited && !d.busy) {
            let r = if added { d.dbg.add_breakpoint(addr) } else { d.dbg.remove_breakpoint(addr) };
            self.debug_error = r.err();
        }
    }

    /// The Debug tab: status, registers, stack, backtrace, program output.
    fn debug_view(&self, d: &Debug, t: &Theme, cx: &mut Context<Self>) -> AnyElement {
        let section = |title: &'static str| {
            div().px(u(mt::SPACE_3)).pt(u(mt::SPACE_3)).pb(u(mt::SPACE_1)).font_family(FONT_UI).text_size(u(mt::TEXT_XS)).text_color(t.muted).child(title)
        };
        let regs = d.regs.chunks(2).map(|pair| {
            div().flex().px(u(mt::SPACE_3)).children(pair.iter().map(|(r, v)| {
                let color = if d.changed.contains(r) { t.warn } else { t.syn_text };
                div()
                    .flex_1()
                    .flex()
                    .gap(u(mt::SPACE_2))
                    .child(div().w(u(56.0)).text_color(t.syn_register).child(*r))
                    .child(
                        div()
                            .id(*r)
                            .text_color(color)
                            .cursor_pointer()
                            .hover(|s| s.bg(t.surface_2))
                            .child(format!("{v:016x}"))
                            .on_click({
                                let r: &'static str = r;
                                cx.listener(move |this, _, _, cx| {
                                    this.open_prompt(PromptKind::SetReg { reg: r });
                                    cx.notify();
                                })
                            }),
                    )
            }))
        });
        let names = &self.analysis.names;
        let stack = d.stack.iter().map(|(a, v)| {
            let note = names.get(v).cloned().unwrap_or_default();
            div()
                .flex()
                .gap(u(mt::SPACE_3))
                .px(u(mt::SPACE_3))
                .child(div().text_color(t.meta).child(format!("{a:x}")))
                .child(
                    div()
                        .id(("stack", *a))
                        .cursor_pointer()
                        .hover(|s| s.bg(t.surface_2))
                        .child(format!("{v:016x}"))
                        .on_click({
                            let addr = *a;
                            cx.listener(move |this, _, _, cx| {
                                this.open_prompt(PromptKind::SetMem { addr });
                                cx.notify();
                            })
                        }),
                )
                .child(div().text_color(t.syn_name).child(note))
        });
        let frames = d.backtrace.iter().map(|a| {
            let place = self.analysis.function_containing(*a).map(|f| format!("{}+0x{:x}", f.name, a - f.addr)).unwrap_or_default();
            div().flex().gap(u(mt::SPACE_3)).px(u(mt::SPACE_3)).child(div().text_color(t.meta).child(format!("{a:x}"))).child(div().child(place))
        });
        div()
            .id("debug")
            .flex_1()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .mono()
            .text_size(u(mt::CODE))
            .line_height(u(mt::ROW_CODE))
            .child(
                div()
                    .px(u(mt::SPACE_3))
                    .py(u(mt::SPACE_2))
                    .border_b_1()
                    .border_color(t.border)
                    .font_family(FONT_UI)
                    .text_size(u(mt::TEXT_SM))
                    .text_color(if d.exited { t.muted } else { t.fg })
                    .child(format!("{} · {} · {}", self.bin.name, d.dbg.label(), d.status)),
            )
            .children(self.debug_error.clone().map(|e| div().px(u(mt::SPACE_3)).text_color(t.danger).child(e)))
            .children((!d.regs.is_empty()).then(|| section("Registers")))
            .children(regs)
            .children((!d.stack.is_empty()).then(|| section("Stack")))
            .children(stack)
            .children((!d.backtrace.is_empty()).then(|| section("Backtrace")))
            .children(frames)
            .child(section("Output"))
            .child(div().px(u(mt::SPACE_3)).child(if d.output.is_empty() { "(none yet)".to_owned() } else { d.output.clone() }))
            .child(
                div()
                    .px(u(mt::SPACE_3))
                    .py(u(mt::SPACE_3))
                    .font_family(FONT_UI)
                    .text_size(u(mt::TEXT_XS))
                    .text_color(t.muted)
                    .child("F5 continue · F10 step over · F11 step into · Shift F11 step out · F9 breakpoint · Shift F5 stop"),
            )
            .into_any_element()
    }

    /// Opens the function holding `addr` with the cursor on it.
    fn goto(&mut self, addr: u64) {
        let Some(ix) = self.analysis.functions.iter().position(|f| f.contains(addr)) else { return };
        self.open_function(ix);
        self.select_addr(addr);
        if let Some(row) = self.rows.iter().position(|r| matches!(r, Row::Insn(i) if self.function().insns[*i].addr == addr)) {
            self.listing_scroll.scroll_to_item(row, ScrollStrategy::Center);
        }
    }

    fn submit_prompt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(prompt) = self.prompt.take() else { return };
        match prompt.kind {
            PromptKind::SetReg { reg } => {
                if let Err(error) = self.set_reg(reg, &prompt.text) {
                    self.prompt = Some(Prompt { error: Some(error), ..prompt });
                }
            }
            PromptKind::HexBytes { addr } => {
                if let Err(error) = self.hex_write(addr, &prompt.text, cx) {
                    self.prompt = Some(Prompt { error: Some(error), ..prompt });
                }
            }
            PromptKind::SetMem { addr } => {
                if let Err(error) = self.set_mem(addr, &prompt.text) {
                    self.prompt = Some(Prompt { error: Some(error), ..prompt });
                }
            }
            PromptKind::Publish { addr } => {
                let name = prompt.text.trim().to_owned();
                if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    self.prompt = Some(Prompt { error: Some("a C identifier, please".to_owned()), ..prompt });
                } else {
                    self.publish(addr, name);
                }
            }
            PromptKind::RunArgs => {
                self.run_args = prompt.text.trim().to_owned();
                self.debug_stop();
                self.debug_start(cx);
            }
            PromptKind::Palette => {
                let mut items = self.palette_items(&prompt.text);
                if items.is_empty() {
                    self.prompt = Some(prompt);
                    return;
                }
                let pick = prompt.pick.min(items.len() - 1);
                match items.swap_remove(pick).act {
                    PaletteAct::Run(action) => window.dispatch_action(action, cx),
                    PaletteAct::Goto(addr) => {
                        self.goto(addr);
                        self.saw(Did::PaletteGoto);
                    }
                }
            }
            PromptKind::Args => {
                self.args = prompt.text.trim().to_owned();
                self.emulate_current(cx);
            }
            PromptKind::Asm { addr } => {
                if let Err(error) = self.assemble_at(addr, &prompt.text, cx) {
                    self.prompt = Some(Prompt { error: Some(error), ..prompt });
                }
            }
        }
    }

    /// Assembles `text` over the instruction at `addr` (spilling into the following ones when
    /// longer, NOP-padding when shorter), then re-analyses, re-decompiles and keeps the cursor.
    fn assemble_at(&mut self, addr: u64, text: &str, cx: &mut Context<Self>) -> Result<(), String> {
        let asm = sonda_asm::Assembler::for_arch(self.bin.arch).map_err(|e| e.to_string())?;
        let names: HashMap<&str, u64> = self.analysis.names.iter().map(|(a, n)| (n.as_str(), *a)).collect();
        let bytes = asm.assemble_with(text, addr, &|w| names.get(w).copied()).map_err(|e| e.to_string())?;
        let f = self.function();
        let first = f.insns.iter().position(|i| i.addr == addr).ok_or("no instruction there")?;
        // Cover as many whole instructions as the new code needs.
        let mut covered = 0;
        let mut n = 0;
        for i in &f.insns[first..] {
            if covered >= bytes.len() {
                break;
            }
            covered += i.bytes.len();
            n += 1;
        }
        if covered < bytes.len() {
            return Err(format!("{} bytes past the end of {}", bytes.len() - covered, f.name));
        }
        let insns = f.insns[first..first + n].to_vec();
        self.bin.patch_insns(&insns, &bytes).map_err(|e| e.to_string())?;
        self.after_patch(addr, cx)
    }

    /// Writes the patched binary to a scratch file, re-analyses it and re-runs Kuna on it.
    fn after_patch(&mut self, addr: u64, cx: &mut Context<Self>) -> Result<(), String> {
        let scratch = std::env::temp_dir().join(format!("sonda-{}-{}.patched", std::process::id(), self.bin.name));
        self.bin.save(&scratch).map_err(|e| e.to_string())?;
        self.work_path = scratch;
        let func = self.function().addr;
        self.analysis = Analysis::rerun(&self.bin, &self.analysis, &self.names);
        self.roles = roles(&self.analysis);
        self.current = self.analysis.functions.iter().position(|f| f.addr == func).unwrap_or(0);
        self.rows = self.build_rows();
        self.layout = graph_layout(self.function());
        self.emu = Emu::Idle;
        self.select_addr(addr);
        self.decompile(cx);
        self.saw(Did::Patch);
        Ok(())
    }

    /// Ctrl-S: writes the patched binary next to the original as `<name>.patched`.
    fn save_patched(&mut self) {
        if self.bin.patches().is_empty() {
            return;
        }
        let mut out = self.path.clone().into_os_string();
        out.push(".patched");
        let note = match self.bin.save(&out) {
            Ok(()) => format!("Saved {}", std::path::Path::new(&out).display()),
            Err(e) => format!("Save failed: {e}"),
        };
        self.prompt = None;
        self.saved = Some(note);
    }

    /// The emulation result for the current function, if any.
    fn emulated(&self) -> Option<&Emulated> {
        match &self.emu {
            Emu::Done(e) if e.func == self.function().addr => Some(e),
            _ => None,
        }
    }

    fn decompiled(&mut self, result: sonda_decomp::Result<Decompiled>, cx: &mut Context<Self>) {
        let version = match &mut self.decomp {
            Decomp::Running { version } => std::mem::take(version),
            _ => return,
        };
        self.decomp = match result {
            Ok(out) => Decomp::Ready { version, out },
            Err(e) => Decomp::Failed { version, error: e.to_string() },
        };
        // Re-link the selection now that line mappings exist.
        if let Some(a) = self.sel.cursor {
            self.select_addr(a);
        }
        cx.notify();
    }

    fn function(&self) -> &Function {
        &self.analysis.functions[self.current]
    }

    /// Kuna's pseudocode of the current function.
    fn pseudocode(&self) -> Option<&Pseudocode> {
        match &self.decomp {
            Decomp::Ready { out, .. } => out.functions.get(&self.function().addr).filter(|p| !p.code.is_empty()),
            _ => None,
        }
    }

    fn select_addr(&mut self, addr: u64) {
        let (lines, mut addrs) = match self.pseudocode() {
            Some(p) => {
                let lines: BTreeSet<usize> = p.lines_for_addr(addr).collect();
                let addrs = lines.iter().flat_map(|&l| p.addrs_for_line(l).iter().copied()).collect();
                (lines, addrs)
            }
            None => (BTreeSet::new(), BTreeSet::new()),
        };
        addrs.insert(addr);
        self.sel = Selection { cursor: Some(addr), addrs, lines };
    }

    fn select_line(&mut self, line: usize) {
        self.saw(Did::ClickLine);
        let addrs: BTreeSet<u64> =
            self.pseudocode().map(|p| p.addrs_for_line(line).iter().copied().collect()).unwrap_or_default();
        self.sel = Selection { cursor: addrs.first().copied(), addrs, lines: BTreeSet::from([line]) };
    }

    fn open_function(&mut self, ix: usize) {
        self.current = ix;
        self.rows = self.build_rows();
        self.layout = graph_layout(self.function());
        self.listing_scroll.scroll_to_item(0, ScrollStrategy::Top);
        match self.analysis.functions[ix].insns.first().map(|i| i.addr) {
            Some(a) => self.select_addr(a),
            None => self.sel = Selection::default(),
        }
    }

    /// Tells the walkthrough the user did `did`.
    fn saw(&mut self, did: Did) {
        if let Some(t) = &mut self.tour {
            t.saw(did);
        }
    }

    fn close_tour(&mut self) {
        if self.tour.take().is_some() {
            crate::tour::mark_done();
        }
    }

    /// The panel the walkthrough points at.
    fn tour_panel(&self) -> Panel {
        self.tour.as_ref().map_or(Panel::None, |t| t.current().panel)
    }

    /// The walkthrough card, bottom right.
    fn tour_card(&self, t: &Theme, cx: &mut Context<Self>) -> Option<AnyElement> {
        let tour = self.tour.as_ref()?;
        let step = tour.current();
        let n = crate::tour::STEPS.len();
        let last = tour.step + 1 == n;
        let button = |id: &'static str, label: &'static str, primary: bool| {
            div()
                .id(id)
                .px(u(mt::SPACE_3))
                .py(u(mt::SPACE_1))
                .rounded(u(mt::RADIUS_SM))
                .cursor_pointer()
                .when_primary(primary, t)
                .child(label)
        };
        let waiting = step.wait.map(|_| "Waiting for you to try it…");
        Some(
            div()
                .absolute()
                .right(u(mt::SPACE_4))
                .bottom(u(mt::H_STATUS + mt::SPACE_4))
                .w(u(380.0))
                .p(u(mt::SPACE_4))
                .flex()
                .flex_col()
                .gap(u(mt::SPACE_2))
                .bg(t.surface)
                .border_1()
                .border_color(t.accent)
                .rounded(u(mt::RADIUS_SM))
                .shadow_lg()
                .child(div().text_size(u(mt::TEXT_XS)).text_color(t.muted).child(format!("Walkthrough · {} of {n}", tour.step + 1)))
                .child(div().text_color(t.fg).font_weight(weight::STRONG).child(step.title))
                .child(div().text_size(u(mt::TEXT_SM)).text_color(t.fg_2).child(step.body))
                .children(waiting.map(|w| div().text_size(u(mt::TEXT_XS)).text_color(t.muted).child(w)))
                .child(
                    div()
                        .flex()
                        .gap(u(mt::SPACE_2))
                        .text_size(u(mt::TEXT_SM))
                        .child(button("tour-close", "Close", false).on_click(cx.listener(|this, _, _, cx| {
                            this.close_tour();
                            cx.notify();
                        })))
                        .child(div().flex_1())
                        .children((tour.step > 0).then(|| {
                            button("tour-back", "Back", false).on_click(cx.listener(|this, _, _, cx| {
                                if let Some(t) = &mut this.tour {
                                    t.back();
                                }
                                cx.notify();
                            }))
                        }))
                        .child(button("tour-next", if last { "Finish" } else { "Next" }, true).on_click(cx.listener(|this, _, _, cx| {
                            let more = this.tour.as_mut().is_some_and(Tour::next);
                            if !more {
                                this.close_tour();
                            }
                            cx.notify();
                        }))),
                )
                .into_any_element(),
        )
    }

    fn step(&mut self, delta: isize) {
        self.saw(Did::MoveCursor);
        let insns = &self.function().insns;
        let at = self.sel.cursor.and_then(|c| insns.iter().position(|i| i.addr == c)).unwrap_or(0);
        let next = (at as isize + delta).clamp(0, insns.len() as isize - 1) as usize;
        if insns.is_empty() {
            return;
        }
        let addr = insns[next].addr;
        self.select_addr(addr);
        if let Some(row) = self.rows.iter().position(|r| matches!(r, Row::Insn(i) if *i == next)) {
            self.listing_scroll.scroll_to_item(row, ScrollStrategy::Center);
        }
    }

    /// How a name in code reads: a function or label, or an import.
    fn symbol_role(&self, word: &str) -> Option<Role> {
        self.roles.get(word).copied()
    }

    fn build_rows(&self) -> Vec<Row> {
        let f = self.function();
        let mut rows = vec![Row::Label(f.addr)];
        for (ix, insn) in f.insns.iter().enumerate() {
            if insn.addr != f.addr && self.analysis.names.contains_key(&insn.addr) {
                rows.push(Row::Label(insn.addr));
            }
            rows.push(Row::Insn(ix));
        }
        rows
    }
}

/// The 2px accent bar plus tint of a selected or linked code row.
fn code_row(t: &Theme, selected: bool, linked: bool) -> gpui::Div {
    let row = div().h(u(mt::ROW_CODE)).flex().items_center().border_l_2().whitespace_nowrap();
    if selected {
        row.bg(t.accent_tint_2).border_color(t.accent)
    } else if linked {
        row.bg(t.accent_tint).border_color(t.accent)
    } else {
        row.border_color(gpui::transparent_black())
    }
}

fn styled(text: String, spans: Spans, t: &Theme) -> StyledText {
    StyledText::new(text).with_highlights(spans.into_iter().map(|(r, role)| (r, role.style(t))))
}

/// A panel header with tabs; the first is active.
/// One design pixel (the unit of `metric` and the tokens) as a rem, so the whole UI follows
/// the window's rem size.
pub(crate) fn u(v: f32) -> gpui::Rems {
    gpui::rems(v / 16.0)
}

const SCALE_STEPS: [f32; 9] = [0.75, 0.85, 1.0, 1.1, 1.25, 1.5, 1.75, 2.0, 2.5];

/// `SONDA_SCALE` (e.g. `1.25`), else 1.
fn initial_scale() -> f32 {
    std::env::var("SONDA_SCALE").ok().and_then(|s| s.parse().ok()).filter(|s: &f32| (0.5..=3.0).contains(s)).unwrap_or(1.0)
}

/// The next zoom step above (`dir` 1) or below (`dir` -1) `scale`.
fn zoom_step(scale: f32, dir: i32) -> f32 {
    if dir > 0 {
        SCALE_STEPS.iter().copied().find(|&s| s > scale + 0.001).unwrap_or(scale)
    } else {
        SCALE_STEPS.iter().rev().copied().find(|&s| s < scale - 0.001).unwrap_or(scale)
    }
}

/// Monospace advance of `metric::CODE` text (JetBrains Mono is 0.6 em wide).
const CODE_CHAR_W: f32 = mt::CODE * 0.6;

fn graph_layout(f: &Function) -> sonda_core::cfg::Layout {
    sonda_core::cfg::layout(f, &sonda_core::cfg::Metrics::new(mt::ROW_CODE, CODE_CHAR_W))
}

fn panel_header(t: &Theme, tabs: &[&'static str], right: Option<AnyElement>) -> gpui::Div {
    panel_header_at(t, tabs, 0, right)
}

/// A panel header whose tab `active` is current.
fn panel_header_at(t: &Theme, tabs: &[&'static str], active_ix: usize, right: Option<AnyElement>) -> gpui::Div {
    div()
        .h(u(mt::H_PANELHD))
        .flex_none()
        .flex()
        .items_end()
        .gap(u(mt::SPACE_4))
        .px(u(mt::SPACE_3))
        .bg(t.surface)
        .border_b_1()
        .border_color(t.border)
        .text_size(u(mt::TEXT_SM))
        .children(tabs.iter().enumerate().map(|(i, &tab)| {
            let active = i == active_ix;
            div()
                .h_full()
                .flex()
                .items_center()
                .border_b_2()
                .border_color(if active { t.accent } else { gpui::rgba(0) })
                .text_color(if active { t.fg } else { t.muted })
                .font_weight(if active { weight::MEDIUM } else { weight::REGULAR })
                .child(tab)
        }))
        .child(div().flex_1())
        .children(right.map(|r| div().h_full().flex().items_center().child(r)))
}

fn badge(t: &Theme, text: &'static str, color: Rgba) -> gpui::Div {
    div()
        .px(u(4.0))
        .rounded(u(mt::RADIUS_XS))
        .bg(t.surface_3)
        .text_color(color)
        .text_size(u(mt::TEXT_MICRO))
        .font_weight(weight::MEDIUM)
        .child(text)
}

impl Workbench {
    fn decomp_color(&self, t: &Theme) -> Rgba {
        match self.decomp {
            Decomp::Ready { .. } => t.success,
            Decomp::Running { .. } => t.warn,
            Decomp::Failed { .. } => t.danger,
            Decomp::Missing => t.meta,
        }
    }

    fn titlebar(&self, t: &Theme, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .h(u(mt::H_TITLEBAR))
            .flex_none()
            .flex()
            .items_center()
            .gap(u(mt::SPACE_4))
            .px(u(mt::SPACE_3))
            .bg(t.surface)
            .border_b_1()
            .border_color(t.border)
            .child(div().text_color(t.fg).font_weight(weight::STRONG).child("sonda"))
            .child(div().text_color(t.fg_2).child(SharedString::from(self.bin.name.clone())))
            .child(div().flex_1())
            .child(
                div()
                    .id("theme")
                    .px(u(mt::SPACE_2))
                    .py(u(2.0))
                    .rounded(u(mt::RADIUS_SM))
                    .text_size(u(mt::TEXT_SM))
                    .text_color(t.muted)
                    .cursor_pointer()
                    .hover(|s| s.bg(t.surface_2).text_color(t.fg))
                    .child(if t.dark { "Light theme  Ctrl Shift T" } else { "Dark theme  Ctrl Shift T" })
                    .on_click(cx.listener(|_, _, window, cx| window.dispatch_action(Box::new(ToggleTheme), cx))),
            )
    }

    /// The overview band: every function of the file, coloured by kind, the current one marked.
    fn band(&self, t: &Theme) -> impl IntoElement {
        div()
            .h(u(mt::H_BAND))
            .flex_none()
            .flex()
            .bg(t.band_undef)
            .children(self.analysis.functions.iter().enumerate().map(|(ix, f)| {
                let color = match f.kind {
                    FunctionKind::Code => t.band_code,
                    FunctionKind::Thunk => t.band_lib,
                    FunctionKind::Import => t.band_ext,
                };
                div()
                    .flex_grow(f.size.max(1) as f32)
                    .flex_basis(u(0.0))
                    .bg(color)
                    .border_r_1()
                    .border_color(t.bg)
                    .when_current(ix == self.current, t)
            }))
    }

    fn function_list(&self, t: &Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let count = self.analysis.functions.len();
        div()
            .tour_ring(self.tour_panel() == Panel::Functions, t)
            .w(u(240.0))
            .flex_none()
            .flex()
            .flex_col()
            .bg(t.panel)
            .border_r_1()
            .border_color(t.border)
            .child(panel_header(
                t,
                &["Functions", "Names", "Segments"],
                Some(div().text_color(t.meta).text_size(u(mt::TEXT_XS)).child(format!("{count}")).into_any_element()),
            ))
            .child(
                div()
                    .id("functions")
                    .flex_1()
                    .overflow_y_scroll()
                    .py(u(mt::SPACE_1))
                    .children(self.analysis.functions.iter().enumerate().map(|(ix, f)| {
                        let current = ix == self.current;
                        let name_color = if f.kind == FunctionKind::Import { t.syn_import } else { t.fg_2 };
                        div()
                            .id(("fn", ix))
                            .h(u(mt::ROW_LIST))
                            .flex()
                            .items_center()
                            .gap(u(mt::SPACE_2))
                            .px(u(mt::SPACE_2))
                            .text_size(u(mt::TEXT_SM))
                            .cursor_pointer()
                            .when_selected(current, t)
                            .children(match f.kind {
                                FunctionKind::Import => Some(badge(t, "IMP", t.syn_import)),
                                FunctionKind::Thunk => Some(badge(t, "THUNK", t.muted)),
                                FunctionKind::Code => match self.name_sources.get(&f.addr) {
                                    Some(SymbolSource::Warp(_)) => Some(badge(t, "WARP", t.accent_fg)),
                                    Some(SymbolSource::Debuginfod(_) | SymbolSource::LocalDebug) => Some(badge(t, "DBG", t.success)),
                                    Some(SymbolSource::User) => Some(badge(t, "USER", t.fg_2)),
                                    Some(SymbolSource::Binary) | None => None,
                                },
                            })
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_color(name_color)
                                    .child(SharedString::from(f.name.clone())),
                            )
                            .child(
                                div()
                                    .mono()
                                    .text_color(t.meta)
                                    .child(format!("{:x}", f.addr)),
                            )
                            .child(
                                div()
                                    .w(u(32.0))
                                    .flex()
                                    .justify_end()
                                    .mono()
                                    .text_color(t.meta)
                                    .child(format!("{}", f.size)),
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_function(ix);
                                this.saw(Did::OpenFunction);
                                cx.notify();
                            }))
                    })),
            )
    }

    /// One listing row, built only when it scrolls into view.
    fn listing_row(&self, row_ix: usize, t: &Theme, cx: &mut Context<Self>) -> AnyElement {
        let f = self.function();
        let symbol = |w: &str| self.symbol_role(w);
        let section = self.bin.section_at(f.addr).map_or("", |s| s.name.as_str());
        match self.rows[row_ix] {
            Row::Label(a) => {
                let prefix = format!("{section}:{a:016x}  ");
                let name = self.analysis.names.get(&a).map_or("", String::as_str);
                let text = format!("{prefix}{name}:");
                let spans = vec![(0..prefix.len(), Role::Addr), (prefix.len()..prefix.len() + name.len(), Role::Name)];
                code_row(t, false, false).pl(u(mt::GUTTER_W)).child(styled(text, spans, t)).into_any_element()
            }
            Row::Insn(ix) => {
                let insn = &f.insns[ix];
                let addr = insn.addr;
                let prefix = format!("{section}:{addr:016x}  ");
                let ops = &insn.operands;
                let mnem = format!("{:<7} ", insn.mnemonic);
                let mut spans: Spans = vec![(0..prefix.len(), Role::Addr)];
                let m_start = prefix.len();
                let m_role = if syntax::is_flow(&insn.mnemonic) { Role::Flow } else { Role::Text };
                spans.push((m_start..m_start + insn.mnemonic.len(), m_role));
                syntax::operands(ops, m_start + mnem.len(), &symbol, &mut spans);
                let mut text = format!("{prefix}{mnem}{ops}");
                if let Some(vals) = self.emulated().and_then(|e| e.values.get(&addr)).filter(|v| !v.is_empty()) {
                    let pad = 34usize.saturating_sub(mnem.len() + ops.len());
                    let note: Vec<String> = vals.iter().map(|(r, v)| format!("{r}=0x{v:x}")).collect();
                    let start = text.len() + pad;
                    text.push_str(&" ".repeat(pad));
                    text.push_str("; ");
                    text.push_str(&note.join(" "));
                    spans.push((start..text.len(), Role::Comment));
                }
                let selected = self.sel.cursor == Some(addr);
                let linked = self.sel.addrs.contains(&addr);
                let ran = self.emulated().is_some_and(|e| e.executed.contains(&addr));
                let patched = self.bin.patches().iter().any(|p| p.contains(addr));
                let bp = self.breakpoints.contains(&addr);
                let at_pc = self.debug.as_ref().and_then(|d| d.pc) == Some(addr);
                let row = code_row(t, selected, linked);
                let row = if at_pc { row.bg(t.warn_tint).border_color(t.warn) } else { row };
                row
                    .id(("insn", ix))
                    .cursor_pointer()
                    .child(
                        div()
                            .w(u(mt::GUTTER_W))
                            .flex_none()
                            .flex()
                            .justify_center()
                            .children(bp.then(|| div().size(u(8.0)).rounded_full().bg(t.danger)))
                            .children((at_pc && !bp).then(|| div().text_color(t.warn).child("▶")))
                            .children((ran && !bp && !at_pc).then(|| div().size(u(5.0)).rounded_full().bg(t.success)))
                            .children(patched.then(|| div().w(u(2.0)).h(u(mt::ROW_CODE - 4.0)).bg(t.warn))),
                    )
                    .child(styled(text, spans, t))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.select_addr(addr);
                        this.saw(Did::MoveCursor);
                        cx.notify();
                    }))
                    .into_any_element()
            }
        }
    }

    fn listing(&self, t: &Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let f = self.function();
        let section = self.bin.section_at(f.addr).map_or("", |s| s.name.as_str());
        let rows = uniform_list(
            "listing",
            self.rows.len(),
            cx.processor(|this, range: std::ops::Range<usize>, _window, cx| {
                let t = *cx.theme();
                range.map(|ix| this.listing_row(ix, &t, cx)).collect::<Vec<_>>()
            }),
        )
        .track_scroll(&self.listing_scroll)
        .flex_1()
        .py(u(mt::SPACE_2));
        div()
            .tour_ring(self.tour_panel() == Panel::Listing, t)
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .bg(t.panel)
            .border_r_1()
            .border_color(t.border)
            .child(panel_header_at(
                t,
                &["Listing", "Graph", "Hex"],
                self.view as usize,
                Some(
                    div()
                        .text_size(u(mt::TEXT_XS))
                        .text_color(t.muted)
                        .child(format!("{section} › {}", f.name))
                        .into_any_element(),
                ),
            ))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .mono()
                    .text_size(u(mt::CODE))
                    .line_height(u(mt::ROW_CODE))
                    .text_color(t.syn_text)
                    .child(match self.view {
                        View::Listing => rows.into_any_element(),
                        View::Graph => self.graph_view(t, cx).into_any_element(),
                        View::Hex => self.hex_view(cx).into_any_element(),
                    }),
            )
            .child(self.emu_strip(t))
    }

    /// The section holding the current function, 16 bytes a row: the selected instruction's
    /// bytes in the selection tint, patched bytes in amber, ASCII on the right.
    fn hex_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let rows = self.bin.section_at(self.function().addr).map_or(0, |s| s.size.div_ceil(HEX_ROW) as usize);
        uniform_list(
            "hex",
            rows,
            cx.processor(|this, range: std::ops::Range<usize>, _window, cx| {
                let t = *cx.theme();
                range.map(|ix| this.hex_row(ix, &t, cx)).collect::<Vec<_>>()
            }),
        )
        .track_scroll(&self.hex_scroll)
        .flex_1()
        .py(u(mt::SPACE_2))
    }

    fn hex_row(&self, ix: usize, t: &Theme, cx: &mut Context<Self>) -> AnyElement {
        let Some(sec) = self.bin.section_at(self.function().addr) else { return div().into_any_element() };
        let start = sec.addr + ix as u64 * HEX_ROW;
        let end = (start + HEX_ROW).min(sec.end());
        let len = (end - start) as usize;
        let file = self.bin.bytes_at(start).map_or(&[][..], |b| &b[..b.len().min(len)]);
        let live = self
            .debug
            .as_ref()
            .and_then(|d| d.live.as_ref())
            .and_then(|(a, b)| b.get(start.checked_sub(*a)? as usize..))
            .map(|b| &b[..b.len().min(len)]);
        let bytes = live.unwrap_or(file);
        let sel = self
            .sel
            .cursor
            .and_then(|c| self.function().insns.iter().find(|i| i.addr == c))
            .map(|i| i.addr..i.end());
        let cells = (0..HEX_ROW).map(|k| {
            let a = start + k;
            let cell = div().w(u(CODE_CHAR_W * 3.0)).flex_none();
            let Some(&b) = bytes.get(k as usize) else { return cell.into_any_element() };
            // Amber: patched in the file, or different in the running program (breakpoints,
            // self-modifying code, your writes).
            let changed = self.bin.patches().iter().any(|p| p.contains(a)) || file.get(k as usize).is_some_and(|&f| f != b);
            let selected = sel.as_ref().is_some_and(|r| r.contains(&a));
            let cell = if selected { cell.bg(t.accent_tint_2) } else { cell };
            cell.id(("hexb", a))
                .hover(|s| s.bg(t.surface_2))
                .text_color(if changed { t.warn } else if b == 0 { t.meta } else { t.syn_text })
                .child(format!("{b:02x}"))
                .on_click(cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    this.open_prompt(PromptKind::HexBytes { addr: a });
                    cx.notify();
                }))
                .into_any_element()
        });
        let ascii: String = bytes.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
        div()
            .id(("hex", ix))
            .h(u(mt::ROW_CODE))
            .flex()
            .items_center()
            .pl(u(mt::GUTTER_W))
            .whitespace_nowrap()
            .cursor_pointer()
            .child(div().w(u(CODE_CHAR_W * (sec.name.len() as f32 + 11.0))).flex_none().text_color(t.syn_addr).child(format!("{}:{start:08x}", sec.name)))
            .children(cells)
            .child(div().pl(u(CODE_CHAR_W)).text_color(t.fg_2).child(ascii))
            .on_click(cx.listener(move |this, _, _, cx| {
                // Selects the instruction this row starts in, when it is code.
                if this.analysis.function_containing(start).is_some() {
                    let addr = this
                        .analysis
                        .function_containing(start)
                        .and_then(|f| f.insns.iter().find(|i| i.end() > start).map(|i| i.addr))
                        .unwrap_or(start);
                    this.goto(addr);
                    this.view = View::Hex;
                    this.scroll_hex();
                    cx.notify();
                }
            }))
            .into_any_element()
    }

    /// Scrolls the hex view to the cursor's row.
    fn scroll_hex(&self) {
        if let (Some(c), Some(sec)) = (self.sel.cursor, self.bin.section_at(self.function().addr)) {
            self.hex_scroll.scroll_to_item(((c - sec.addr) / HEX_ROW) as usize, ScrollStrategy::Center);
        }
    }

    /// Basic blocks laid out by `sonda_core::cfg::layout`, edges in IDA's colours: green taken,
    /// red fall-through, blue unconditional or switch, amber back edges.
    fn graph_view(&self, t: &Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let f = self.function();
        let l = &self.layout;
        let margin = mt::SPACE_4;
        let scale = self.scale;
        let edges: Vec<(Vec<(f32, f32)>, Rgba)> = l
            .edges
            .iter()
            .map(|e| {
                let back = l.nodes[e.to].y <= l.nodes[e.from].y;
                let color = match e.kind {
                    _ if back => t.edge_back,
                    EdgeKind::Taken => t.edge_taken,
                    EdgeKind::FallThrough => t.edge_fallthrough,
                    EdgeKind::Jump | EdgeKind::Switch => t.edge_always,
                };
                (e.points.clone(), color)
            })
            .collect();
        let edges = gpui::canvas(
            |_, _, _| {},
            move |bounds, _, window, _| {
                for (points, color) in edges {
                    let mut path = gpui::PathBuilder::stroke(px(scale));
                    let at = |(x, y): (f32, f32)| gpui::point(bounds.origin.x + px((x + margin) * scale), bounds.origin.y + px((y + margin) * scale));
                    let Some(first) = points.first() else { continue };
                    path.move_to(at(*first));
                    for p in &points[1..] {
                        path.line_to(at(*p));
                    }
                    if let Ok(path) = path.build() {
                        window.paint_path(path, color);
                    }
                    // Arrowhead into the target's top edge.
                    if let [.., (x, y)] = points[..] {
                        let mut head = gpui::PathBuilder::fill();
                        head.move_to(at((x, y)));
                        head.line_to(at((x - 4.0, y - 6.0)));
                        head.line_to(at((x + 4.0, y - 6.0)));
                        head.close();
                        if let Ok(head) = head.build() {
                            window.paint_path(head, color);
                        }
                    }
                }
            },
        )
        .absolute()
        .size_full();
        let nodes = l.nodes.iter().map(|n| {
            let block = &f.blocks[n.block];
            div()
                .absolute()
                .left(u(n.x + margin))
                .top(u(n.y + margin))
                .w(u(n.w))
                .h(u(n.h))
                .bg(t.surface)
                .border_1()
                .border_color(if block.contains(self.sel.cursor.unwrap_or(u64::MAX)) { t.accent } else { t.border })
                .rounded(u(mt::RADIUS_SM))
                .opacity(if block.reachable { 1.0 } else { 0.5 })
                .flex()
                .flex_col()
                .justify_center()
                .children(f.insns[block.insns.clone()].iter().map(|insn| {
                    let addr = insn.addr;
                    let mnem = format!("{:<7} ", insn.mnemonic);
                    let ops = &insn.operands;
                    let mut spans: Spans = Vec::new();
                    let m_role = if syntax::is_flow(&insn.mnemonic) { Role::Flow } else { Role::Text };
                    spans.push((0..insn.mnemonic.len(), m_role));
                    syntax::operands(ops, mnem.len(), &|w: &str| self.symbol_role(w), &mut spans);
                    let selected = self.sel.cursor == Some(addr);
                    let linked = self.sel.addrs.contains(&addr);
                    div()
                        .id(("g", addr as usize))
                        .h(u(mt::ROW_CODE))
                        .px(u(CODE_CHAR_W))
                        .whitespace_nowrap()
                        .cursor_pointer()
                        .when_selected(selected || linked, t)
                        .child(styled(format!("{mnem}{ops}"), spans, t))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.select_addr(addr);
                            this.saw(Did::MoveCursor);
                            cx.notify();
                        }))
                }))
        });
        div().id("graph").flex_1().overflow_scroll().child(
            div()
                .relative()
                .w(u(l.width + 2.0 * margin))
                .h(u(l.height + 2.0 * margin))
                .child(edges)
                .children(nodes),
        )
    }

    /// The result of `E` on the current function: how it stopped, what it wrote and printed.
    fn emu_strip(&self, t: &Theme) -> gpui::Div {
        let strip = div()
            .flex_none()
            .flex()
            .flex_col()
            .gap(u(2.0))
            .px(u(mt::SPACE_3))
            .py(u(mt::SPACE_2))
            .bg(t.surface)
            .border_t_1()
            .border_color(t.border)
            .text_size(u(mt::TEXT_XS))
            .text_color(t.muted);
        let here = self.function().addr;
        if let Some(p) = self.prompt.as_ref().filter(|p| p.kind != PromptKind::Palette) {
            let label = match p.kind {
                PromptKind::Palette => String::new(),
                PromptKind::SetReg { reg } => format!("New value for {reg} (hex 0x… or decimal)"),
                PromptKind::HexBytes { addr } => {
                    if self.debug.as_ref().is_some_and(|d| !d.exited) {
                        format!("Bytes at {addr:x}, written to the running program")
                    } else {
                        format!("Bytes at {addr:x}, as a patch")
                    }
                }
                PromptKind::SetMem { addr } => format!("New qword at {addr:x} (hex 0x… or decimal)"),
                PromptKind::Publish { addr } => format!("Publish {addr:x} as (name; also written to your WARP signatures)"),
                PromptKind::RunArgs => "Program arguments (Enter runs under the debugger, Esc cancels)".to_owned(),
                PromptKind::Args => "Arguments (\"text\", 0x10, buf:64, hex:dead; empty = buffers)".to_owned(),
                PromptKind::Asm { addr } => format!("Assemble at {addr:x} (Enter patches, Esc cancels)"),
            };
            return strip
                .child(label)
                .child(
                    div()
                        .mono()
                        .px(u(mt::SPACE_2))
                        .py(u(2.0))
                        .rounded(u(mt::RADIUS_SM))
                        .bg(t.panel)
                        .border_1()
                        .border_color(t.accent)
                        .text_color(t.fg)
                        .child(format!("{}▏", p.text)),
                )
                .children(p.error.as_ref().map(|e| div().text_color(t.danger).child(e.clone())));
        }
        match &self.emu {
            Emu::Running(f) if *f == here => strip.child("Emulating…"),
            Emu::Failed(f, e) if *f == here => strip.child(div().text_color(t.danger).child(format!("Emulation failed: {e}"))),
            Emu::Done(e) if e.func == here => strip
                .child(format!(
                    "Emulated({}): {} after {} instructions · returned 0x{:x} · {} addresses executed",
                    if e.args.is_empty() { "buffers" } else { &e.args },
                    e.stop,
                    e.insns,
                    e.ret,
                    e.executed.len()
                ))
                .children(e.indirect.iter().map(|(from, to)| {
                    let name = self.analysis.names.get(to).cloned().unwrap_or_else(|| format!("{to:x}"));
                    div().mono().text_color(t.fg_2).child(format!("{from:x}  indirect → {name}"))
                }))
                .children(e.strings.iter().map(|(a, s)| {
                    div()
                        .mono()
                        .text_color(t.fg_2)
                        .child(format!("{a:x}  wrote \"{}\"", s.escape_debug()))
                }))
                .children((!e.output.is_empty()).then(|| {
                    div().mono().text_color(t.fg_2).child(format!("output  \"{}\"", e.output.escape_debug()))
                })),
            _ => strip.child("E emulate · Shift E emulate with arguments · A assemble over the selected instruction · Ctrl S save patched"),
        }
    }

    fn pseudocode_panel(&self, t: &Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let f = self.function();
        let pseudo = self.pseudocode();

        let symbol = |w: &str| self.symbol_role(w);
        let header_right = div()
            .flex()
            .items_center()
            .gap(u(6.0))
            .text_size(u(mt::TEXT_XS))
            .text_color(t.muted)
            .child(div().size(u(6.0)).rounded_full().bg(self.decomp_color(t)))
            .child(self.decomp.label());
        let body: AnyElement = match pseudo {
            Some(p) => div()
                .id("pseudocode")
                .flex_1()
                .overflow_y_scroll()
                .py(u(mt::SPACE_2))
                .mono()
                .text_size(u(mt::CODE))
                .line_height(u(mt::ROW_CODE))
                .text_color(t.syn_text)
                .children(p.code.lines().enumerate().map(|(i, line)| {
                    let n = i + 1;
                    let linked = self.sel.lines.contains(&n);
                    let mapped = !p.addrs_for_line(n).is_empty();
                    let row = code_row(t, false, linked).id(("line", n));
                    // Only lines Kuna mapped to instructions link somewhere.
                    let row = if mapped { row.cursor_pointer() } else { row };
                    row.child(
                            div()
                                .w(u(40.0))
                                .flex_none()
                                .flex()
                                .justify_end()
                                .pr(u(mt::SPACE_3))
                                .text_color(if linked { t.fg_2 } else { t.meta })
                                .child(format!("{n}")),
                        )
                        .child({
                            let line = self.rename_kuna(line);
                            let spans = syntax::pseudocode(&line, &symbol);
                            styled(line, spans, t)
                        })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if mapped {
                                this.select_line(n);
                                cx.notify();
                            }
                        }))
                }))
                .into_any_element(),
            None => div()
                .flex_1()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap(u(mt::SPACE_1))
                .child(div().text_color(t.fg).font_weight(weight::MEDIUM).child("No pseudocode"))
                .child(div().text_color(t.muted).text_size(u(mt::TEXT_SM)).child(match f.kind {
                    FunctionKind::Import => SharedString::from("Imported function: its code lives in a shared library."),
                    FunctionKind::Thunk => "PLT thunk: a jump to an imported function.".into(),
                    FunctionKind::Code => match &self.decomp {
                        Decomp::Missing => "Kuna isn't installed: put kuna on PATH or set KUNA.".to_owned(),
                        Decomp::Running { .. } => "Decompiling…".to_owned(),
                        Decomp::Failed { error, .. } => error.clone(),
                        Decomp::Ready { out, .. } => match out.functions.get(&f.addr).and_then(|p| p.error.clone()) {
                            Some(e) => format!("Kuna failed on this function: {e}"),
                            None => "Kuna produced no output for this function.".to_owned(),
                        },
                    }
                    .into(),
                }))
                .into_any_element(),
        };
        div()
            .tour_ring(self.tour_panel() == Panel::Pseudocode, t)
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .bg(t.panel)
            .child(panel_header_at(
                t,
                &["Pseudocode", "Match", "Debug"],
                if self.debug.is_some() { 2 } else { usize::from(self.matching.is_some()) },
                Some(header_right.into_any_element()),
            ))
            .child(match (&self.debug, &self.matching) {
                (Some(d), _) => self.debug_view(d, t, cx),
                (None, Some(m)) => self.match_view(m, t),
                (None, None) => body,
            })
    }

    fn status_bar(&self, t: &Theme) -> impl IntoElement {
        let (addr, place) = match self.sel.cursor {
            Some(a) => {
                let place = self
                    .analysis
                    .function_containing(a)
                    .map(|f| format!("{}+0x{:x}", f.name, a - f.addr))
                    .unwrap_or_default();
                (format!("{a:016x}"), place)
            }
            None => (String::new(), String::new()),
        };
        let linked = match self.sel.lines.len() {
            0 => String::new(),
            1 => format!("linked: line {}", self.sel.lines.first().unwrap_or(&0)),
            n => format!("linked: {n} lines"),
        };
        div()
            .tour_ring(self.tour_panel() == Panel::Status, t)
            .h(u(mt::H_STATUS))
            .flex_none()
            .flex()
            .items_center()
            .gap(u(mt::SPACE_4))
            .px(u(mt::SPACE_3))
            .bg(t.surface)
            .border_t_1()
            .border_color(t.border)
            .text_size(u(mt::TEXT_XS))
            .text_color(t.muted)
            .child(div().mono().text_color(t.fg_2).child(addr))
            .child(div().mono().child(place))
            .child(div().child(linked))
            .children((!self.bin.patches().is_empty()).then(|| {
                let n = self.bin.patches().len();
                div().text_color(t.warn).child(format!("{n} patch{}", if n == 1 { "" } else { "es" }))
            }))
            .children(self.saved.clone().map(|s| div().child(s)))
            // Start failures have no Debug tab to show in.
            .children(self.debug.is_none().then(|| self.debug_error.clone()).flatten().map(|e| div().text_color(t.danger).child(e)))
            .children(((self.scale - 1.0).abs() > 0.001).then(|| div().child(format!("{:.0}%", self.scale * 100.0))))
            .child(div().child(match &self.symbols {
                SymState::Looking => "symbols: looking…".to_owned(),
                SymState::Found(s) => s.clone(),
                SymState::None => "no symbols found".to_owned(),
                SymState::Failed(e) => format!("symbols: {e}"),
            }))
            .child(div().flex_1())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(u(6.0))
                    .child(div().size(u(6.0)).rounded_full().bg(self.decomp_color(t)))
                    .child(self.decomp.label()),
            )
            .child(div().child(format!("{} {}", self.bin.format, self.bin.machine)))
    }
}

/// Small styling helpers for the states this view uses.
trait StateExt: Styled + Sized {
    /// The selected row of a list: focused selection tint, hover otherwise.
    fn when_selected(self, selected: bool, t: &Theme) -> Self {
        if selected {
            self.bg(t.accent_tint_2)
        } else {
            self
        }
    }

    /// A walkthrough-highlighted panel: a 2px accent ring.
    fn tour_ring(self, on: bool, t: &Theme) -> Self {
        if on { self.border_2().border_color(t.accent) } else { self }
    }

    /// The primary button fill (accent), else a quiet hover button.
    fn when_primary(self, primary: bool, t: &Theme) -> Self {
        if primary { self.bg(t.accent).text_color(t.accent_on) } else { self.text_color(t.muted) }
    }

    /// The current function in the overview band: drawn in the accent.
    fn when_current(self, current: bool, t: &Theme) -> Self {
        if current { self.bg(t.accent_fg) } else { self }
    }
}

impl<E: Styled> StateExt for E {}

impl Render for Workbench {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = *cx.theme();
        window.set_rem_size(px(16.0 * self.scale));
        div()
            .track_focus(&self.focus)
            .key_context(if self.prompt.is_some() { "Prompt" } else { "Workbench" })
            .on_key_down(cx.listener(|this, ev: &gpui::KeyDownEvent, window, cx| this.prompt_key(ev, window, cx)))
            .on_action(cx.listener(|this, _: &ToggleTour, _, cx| {
                if this.tour.is_some() {
                    this.close_tour();
                } else {
                    this.tour = Some(Tour::new());
                }
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &CloseTour, _, cx| {
                this.close_tour();
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &DebugEmulated, _, cx| this.debug_emulated(cx)))
            .on_action(cx.listener(|this, _: &Publish, _, cx| {
                this.try_publish();
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ToggleHex, _, cx| {
                this.view = if this.view == View::Hex { View::Listing } else { View::Hex };
                this.scroll_hex();
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &DebugRun, _, cx| {
                this.debug_run(cx);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &DebugRunWith, _, cx| {
                this.open_prompt(PromptKind::RunArgs);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &DebugStop, _, cx| {
                this.debug_stop();
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &DebugStepOver, _, cx| this.debug_cmd(DebugCmd::Over, cx)))
            .on_action(cx.listener(|this, _: &DebugStepInto, _, cx| this.debug_cmd(DebugCmd::Into, cx)))
            .on_action(cx.listener(|this, _: &DebugFinish, _, cx| this.debug_cmd(DebugCmd::Finish, cx)))
            .on_action(cx.listener(|this, _: &ToggleBreakpoint, _, cx| {
                this.toggle_breakpoint();
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &OpenPalette, _, cx| {
                this.open_prompt(PromptKind::Palette);
                cx.notify();
            }))
            .on_action(cx.listener(|_, _: &ToggleTheme, _, cx| {
                let next = cx.theme().toggled();
                cx.set_global(next);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &SelectNext, _, cx| {
                this.step(1);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &SelectPrevious, _, cx| {
                this.step(-1);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &Emulate, _, cx| {
                this.emulate_current(cx);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &EmulateWith, _, cx| {
                this.open_prompt(PromptKind::Args);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &Assemble, _, cx| {
                if let Some(addr) = this.sel.cursor {
                    this.open_prompt(PromptKind::Asm { addr });
                    cx.notify();
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleGraph, _, cx| {
                this.view = if this.view == View::Graph { View::Listing } else { View::Graph };
                this.saw(Did::Graph);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ZoomIn, _, cx| {
                this.scale = zoom_step(this.scale, 1);
                this.saw(Did::Zoom);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ZoomOut, _, cx| {
                this.scale = zoom_step(this.scale, -1);
                this.saw(Did::Zoom);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ZoomReset, _, cx| {
                this.scale = 1.0;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ToggleMatch, _, cx| {
                this.toggle_match(cx);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ExportWarp, _, cx| {
                this.export_warp();
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &Save, _, cx| {
                this.save_patched();
                cx.notify();
            }))
            .size_full()
            .relative()
            .flex()
            .flex_col()
            .bg(t.bg)
            .font_family(FONT_UI)
            .text_size(u(mt::TEXT_BASE))
            .text_color(t.fg_2)
            .child(self.titlebar(&t, cx))
            .child(self.band(&t))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .child(self.function_list(&t, cx))
                    .child(self.listing(&t, cx))
                    .child(self.pseudocode_panel(&t, cx)),
            )
            .child(self.status_bar(&t))
            .children(self.tour_card(&t, cx))
            .children(self.palette(&t, cx))
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_hex_bytes, parse_value, rename_subs};

    #[test]
    fn renames_whole_word_sub_names_only() {
        let names = |a: u64| match a {
            0x1380 => Some("verify"),
            0x1400 => Some("decrypt"),
            _ => None,
        };
        assert_eq!(rename_subs("v1 = sub_1380(argv[1],sub_1400);", names), "v1 = verify(argv[1],decrypt);");
        // Unknown address, part of a longer identifier, or not hex: left alone.
        assert_eq!(rename_subs("sub_9999(); my_sub_1380; sub_1380x; sub_", names), "sub_9999(); my_sub_1380; sub_1380x; sub_");
    }

    #[test]
    fn commit_match_commits_without_a_git_identity_and_refuses_repeats() {
        let dir = std::env::temp_dir().join(format!("sonda-commit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Neither a user nor a system git config: the commit must still work.
        unsafe {
            std::env::set_var("XDG_DATA_HOME", dir.join("data"));
            std::env::set_var("HOME", &dir);
            std::env::set_var("GIT_CONFIG_GLOBAL", "/dev/null");
            std::env::set_var("GIT_CONFIG_SYSTEM", "/dev/null");
        }
        let source = dir.join("verify.c");
        std::fs::write(&source, "int verify(void) { return 0; }\n").unwrap();
        let none = dir.join("none.warp");
        let repo = super::commit_match("licchk", "verify", 0x1380, &source, &none).unwrap();
        assert_eq!(repo, dir.join("data/sonda/matches"));
        let handle = git2::Repository::open(&repo).unwrap();
        let head = handle.head().unwrap().peel_to_commit().unwrap();
        assert_eq!(head.message().unwrap(), "licchk: verify at 1380 (proven)");
        assert!(repo.join("licchk/verify.c").is_file());
        assert!(super::commit_match("licchk", "verify", 0x1380, &source, &none).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn zoom_steps_clamp_at_both_ends() {
        use super::zoom_step;
        assert_eq!(zoom_step(1.0, 1), 1.1);
        assert_eq!(zoom_step(1.0, -1), 0.85);
        assert_eq!(zoom_step(2.5, 1), 2.5);
        assert_eq!(zoom_step(0.75, -1), 0.75);
        // A SONDA_SCALE between steps snaps to the neighbouring step.
        assert_eq!(zoom_step(1.3, 1), 1.5);
        assert_eq!(zoom_step(1.3, -1), 1.25);
    }

    #[test]
    fn fuzzy_prefers_contiguous_and_word_starts() {
        use super::fuzzy;
        assert!(fuzzy("xyz", "verify").is_none());
        assert!(fuzzy("graph", "Toggle graph view") > fuzzy("graph", "Go to main replace hex"));
        assert!(fuzzy("emu", "Emulate function") > fuzzy("emu", "some main use"));
        assert!(fuzzy("", "anything").is_some());
    }

    #[test]
    fn parse_hex_bytes_accepts_spaced_and_packed() {
        assert_eq!(parse_hex_bytes("90 90"), Ok(vec![0x90, 0x90]));
        assert_eq!(parse_hex_bytes("31c0c3"), Ok(vec![0x31, 0xc0, 0xc3]));
        assert!(parse_hex_bytes("9").is_err());
        assert!(parse_hex_bytes("zz").is_err());
    }

    #[test]
    fn parse_value_takes_hex_and_negative_decimal() {
        assert_eq!(parse_value(" 0x1f "), Ok(0x1f));
        assert_eq!(parse_value("-1"), Ok(u64::MAX));
        assert!(parse_value("zz").is_err());
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn split_words_groups_quotes() {
        use super::split_words;
        assert_eq!(split_words("x  \"AAAA BBBB\" \"\""), ["x", "AAAA BBBB", ""]);
        assert!(split_words("   ").is_empty());
    }
}
