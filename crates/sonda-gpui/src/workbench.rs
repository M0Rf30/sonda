//! The main workspace of `design/mockups/main.html`: function list, listing ‖ pseudocode with
//! Kuna's line mappings linked both ways, status bar. Functions and listing come from sonda-core,
//! pseudocode from Kuna run in the background (sonda-decomp).

use std::collections::{BTreeSet, HashMap};

use gpui::{
    AnyElement, Context, FocusHandle, InteractiveElement, IntoElement, KeyBinding, ParentElement, Render,
    Rgba, SharedString, StatefulInteractiveElement, Styled, StyledText, Window, actions, div, px,
};
use sonda_core::{Analysis, Binary, Function, FunctionKind};

use sonda_decomp::{Decompiled, Kuna, Pseudocode};
use crate::syntax::{self, Role, Spans};
use crate::theme::{FONT_UI, MonoExt, Theme, ThemeExt, metric as mt, weight};

actions!(sonda, [ToggleTheme, SelectNext, SelectPrevious, Emulate, Quit]);

pub fn bind_keys(cx: &mut gpui::App) {
    cx.bind_keys([
        KeyBinding::new("ctrl-shift-t", ToggleTheme, Some("Workbench")),
        KeyBinding::new("down", SelectNext, Some("Workbench")),
        KeyBinding::new("up", SelectPrevious, Some("Workbench")),
        KeyBinding::new("e", Emulate, Some("Workbench")),
        KeyBinding::new("ctrl-q", Quit, None),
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
    /// The open file, for work that reloads it on another thread.
    path: std::path::PathBuf,
    emu: Emu,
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
    stop: String,
    insns: u64,
    ret: u64,
    executed: BTreeSet<u64>,
    strings: Vec<(u64, String)>,
    output: String,
}

/// Emulates `func` in a fresh emulator: pointer arguments get zeroed 256-byte buffers, so
/// functions that fill an output buffer (like a string decryptor) can run with no setup.
fn emulate(path: &std::path::Path, func: u64) -> Result<Emulated, String> {
    let bin = Binary::open(path).map_err(|e| e.to_string())?;
    let mut emu = sonda_emu::Emulator::new(&bin).map_err(|e| e.to_string())?;
    let args: Vec<sonda_emu::Arg> = (0..6).map(|_| sonda_emu::Arg::buffer(256)).collect();
    let run = emu.call(func, &args).map_err(|e| e.to_string())?;
    let strings = sonda_emu::decoded_strings(&run, &emu);
    let stop = match &run.stop {
        sonda_emu::Stop::Returned => "returned".to_owned(),
        other => format!("{other:?}"),
    };
    Ok(Emulated {
        func,
        stop,
        insns: run.insns,
        ret: run.ret,
        executed: run.trace.iter().copied().collect(),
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
        let roles = analysis
            .names
            .iter()
            .map(|(addr, name)| {
                let import = name.ends_with("@got")
                    || analysis.function_at(*addr).is_some_and(|f| f.kind == FunctionKind::Import);
                (name.clone(), if import { Role::Import } else { Role::Name })
            })
            .collect();
        let start = analysis.function("main").or_else(|| analysis.function_containing(bin.entry));
        let current = start.and_then(|s| analysis.functions.iter().position(|f| f.addr == s.addr)).unwrap_or(0);
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        let decomp = match Kuna::locate() {
            None => Decomp::Missing,
            Some(kuna) => {
                let version = kuna.version().unwrap_or_else(|_| "kuna".to_owned());
                let p = path.clone();
                cx.spawn(async move |this, cx| {
                    let result = cx.background_executor().spawn(async move { kuna.decompile_all(&p) }).await;
                    this.update(cx, |w, cx| w.decompiled(result, cx)).ok();
                })
                .detach();
                Decomp::Running { version }
            }
        };
        let mut this = Self {
            bin,
            analysis,
            roles,
            decomp,
            path,
            emu: Emu::Idle,
            current,
            sel: Selection::default(),
            focus,
        };
        this.open_function(current);
        this
    }

    fn emulate_current(&mut self, cx: &mut Context<Self>) {
        let func = self.function().addr;
        if matches!(self.emu, Emu::Running(_)) {
            return;
        }
        self.emu = Emu::Running(func);
        let path = self.path.clone();
        cx.spawn(async move |this, cx| {
            let result = cx.background_executor().spawn(async move { emulate(&path, func) }).await;
            this.update(cx, |w, cx| {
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
        let addrs: BTreeSet<u64> =
            self.pseudocode().map(|p| p.addrs_for_line(line).iter().copied().collect()).unwrap_or_default();
        self.sel = Selection { cursor: addrs.first().copied(), addrs, lines: BTreeSet::from([line]) };
    }

    fn open_function(&mut self, ix: usize) {
        self.current = ix;
        match self.analysis.functions[ix].insns.first().map(|i| i.addr) {
            Some(a) => self.select_addr(a),
            None => self.sel = Selection::default(),
        }
    }

    fn step(&mut self, delta: isize) {
        let insns = &self.function().insns;
        let at = self.sel.cursor.and_then(|c| insns.iter().position(|i| i.addr == c)).unwrap_or(0);
        let next = (at as isize + delta).clamp(0, insns.len() as isize - 1) as usize;
        if let Some(i) = insns.get(next) {
            self.select_addr(i.addr);
        }
    }

    /// How a name in code reads: a function or label, or an import.
    fn symbol_role(&self, word: &str) -> Option<Role> {
        self.roles.get(word).copied()
    }

    fn rows(&self) -> Vec<Row> {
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
    let row = div().h(px(mt::ROW_CODE)).flex().items_center().border_l_2().whitespace_nowrap();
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
fn panel_header(t: &Theme, tabs: &[&'static str], right: Option<AnyElement>) -> gpui::Div {
    div()
        .h(px(mt::H_PANELHD))
        .flex_none()
        .flex()
        .items_end()
        .gap(px(mt::SPACE_4))
        .px(px(mt::SPACE_3))
        .bg(t.surface)
        .border_b_1()
        .border_color(t.border)
        .text_size(px(mt::TEXT_SM))
        .children(tabs.iter().enumerate().map(|(i, &tab)| {
            let active = i == 0;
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
        .px(px(4.0))
        .rounded(px(mt::RADIUS_XS))
        .bg(t.surface_3)
        .text_color(color)
        .text_size(px(mt::TEXT_MICRO))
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
            .h(px(mt::H_TITLEBAR))
            .flex_none()
            .flex()
            .items_center()
            .gap(px(mt::SPACE_4))
            .px(px(mt::SPACE_3))
            .bg(t.surface)
            .border_b_1()
            .border_color(t.border)
            .child(div().text_color(t.fg).font_weight(weight::STRONG).child("sonda"))
            .child(div().text_color(t.fg_2).child(SharedString::from(self.bin.name.clone())))
            .child(div().flex_1())
            .child(
                div()
                    .id("theme")
                    .px(px(mt::SPACE_2))
                    .py(px(2.0))
                    .rounded(px(mt::RADIUS_SM))
                    .text_size(px(mt::TEXT_SM))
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
            .h(px(mt::H_BAND))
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
                    .flex_basis(px(0.0))
                    .bg(color)
                    .border_r_1()
                    .border_color(t.bg)
                    .when_current(ix == self.current, t)
            }))
    }

    fn function_list(&self, t: &Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let count = self.analysis.functions.len();
        div()
            .w(px(240.0))
            .flex_none()
            .flex()
            .flex_col()
            .bg(t.panel)
            .border_r_1()
            .border_color(t.border)
            .child(panel_header(
                t,
                &["Functions", "Names", "Segments"],
                Some(div().text_color(t.meta).text_size(px(mt::TEXT_XS)).child(format!("{count}")).into_any_element()),
            ))
            .child(
                div()
                    .id("functions")
                    .flex_1()
                    .overflow_y_scroll()
                    .py(px(mt::SPACE_1))
                    .children(self.analysis.functions.iter().enumerate().map(|(ix, f)| {
                        let current = ix == self.current;
                        let name_color = if f.kind == FunctionKind::Import { t.syn_import } else { t.fg_2 };
                        div()
                            .id(("fn", ix))
                            .h(px(mt::ROW_LIST))
                            .flex()
                            .items_center()
                            .gap(px(mt::SPACE_2))
                            .px(px(mt::SPACE_2))
                            .text_size(px(mt::TEXT_SM))
                            .cursor_pointer()
                            .when_selected(current, t)
                            .children(match f.kind {
                                FunctionKind::Import => Some(badge(t, "IMP", t.syn_import)),
                                FunctionKind::Thunk => Some(badge(t, "THUNK", t.muted)),
                                FunctionKind::Code => None,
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
                                    .w(px(32.0))
                                    .flex()
                                    .justify_end()
                                    .mono()
                                    .text_color(t.meta)
                                    .child(format!("{}", f.size)),
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_function(ix);
                                cx.notify();
                            }))
                    })),
            )
    }

    fn listing(&self, t: &Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let f = self.function();
        let symbol = |w: &str| self.symbol_role(w);
        let section = self.bin.section_at(f.addr).map_or("", |s| s.name.as_str());
        let rows = self.rows().into_iter().map(|row| match row {
            Row::Label(a) => {
                let prefix = format!("{section}:{a:016x}  ");
                let name = self.analysis.names.get(&a).map_or("", String::as_str);
                let text = format!("{prefix}{name}:");
                let spans = vec![(0..prefix.len(), Role::Addr), (prefix.len()..prefix.len() + name.len(), Role::Name)];
                code_row(t, false, false).pl(px(mt::GUTTER_W)).child(styled(text, spans, t)).into_any_element()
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
                let text = format!("{prefix}{mnem}{ops}");
                let selected = self.sel.cursor == Some(addr);
                let linked = self.sel.addrs.contains(&addr);
                let ran = self.emulated().is_some_and(|e| e.executed.contains(&addr));
                code_row(t, selected, linked)
                    .id(("insn", ix))
                    .cursor_pointer()
                    .child(
                        div()
                            .w(px(mt::GUTTER_W))
                            .flex_none()
                            .flex()
                            .justify_center()
                            .children(ran.then(|| div().size(px(5.0)).rounded_full().bg(t.success))),
                    )
                    .child(styled(text, spans, t))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.select_addr(addr);
                        cx.notify();
                    }))
                    .into_any_element()
            }
        });
        div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .bg(t.panel)
            .border_r_1()
            .border_color(t.border)
            .child(panel_header(
                t,
                &["Listing", "Graph", "Hex"],
                Some(
                    div()
                        .text_size(px(mt::TEXT_XS))
                        .text_color(t.muted)
                        .child(format!("{section} › {}", f.name))
                        .into_any_element(),
                ),
            ))
            .child(
                div()
                    .id("listing")
                    .flex_1()
                    .overflow_y_scroll()
                    .py(px(mt::SPACE_2))
                    .mono()
                    .text_size(px(mt::CODE))
                    .line_height(px(mt::ROW_CODE))
                    .text_color(t.syn_text)
                    .children(rows),
            )
            .child(self.emu_strip(t))
    }

    /// The result of `E` on the current function: how it stopped, what it wrote and printed.
    fn emu_strip(&self, t: &Theme) -> gpui::Div {
        let strip = div()
            .flex_none()
            .flex()
            .flex_col()
            .gap(px(2.0))
            .px(px(mt::SPACE_3))
            .py(px(mt::SPACE_2))
            .bg(t.surface)
            .border_t_1()
            .border_color(t.border)
            .text_size(px(mt::TEXT_XS))
            .text_color(t.muted);
        let here = self.function().addr;
        match &self.emu {
            Emu::Running(f) if *f == here => strip.child("Emulating…"),
            Emu::Failed(f, e) if *f == here => strip.child(div().text_color(t.danger).child(format!("Emulation failed: {e}"))),
            Emu::Done(e) if e.func == here => strip
                .child(format!(
                    "Emulated: {} after {} instructions · rax 0x{:x} · {} addresses executed",
                    e.stop,
                    e.insns,
                    e.ret,
                    e.executed.len()
                ))
                .children(e.strings.iter().map(|(a, s)| {
                    div()
                        .mono()
                        .text_color(t.fg_2)
                        .child(format!("{a:x}  wrote \"{}\"", s.escape_debug()))
                }))
                .children((!e.output.is_empty()).then(|| {
                    div().mono().text_color(t.fg_2).child(format!("output  \"{}\"", e.output.escape_debug()))
                })),
            _ => strip.child("E  emulate this function (pointer arguments get empty 256-byte buffers)"),
        }
    }

    fn pseudocode_panel(&self, t: &Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let f = self.function();
        let pseudo = self.pseudocode();

        let symbol = |w: &str| self.symbol_role(w);
        let header_right = div()
            .flex()
            .items_center()
            .gap(px(6.0))
            .text_size(px(mt::TEXT_XS))
            .text_color(t.muted)
            .child(div().size(px(6.0)).rounded_full().bg(self.decomp_color(t)))
            .child(self.decomp.label());
        let body: AnyElement = match pseudo {
            Some(p) => div()
                .id("pseudocode")
                .flex_1()
                .overflow_y_scroll()
                .py(px(mt::SPACE_2))
                .mono()
                .text_size(px(mt::CODE))
                .line_height(px(mt::ROW_CODE))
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
                                .w(px(40.0))
                                .flex_none()
                                .flex()
                                .justify_end()
                                .pr(px(mt::SPACE_3))
                                .text_color(if linked { t.fg_2 } else { t.meta })
                                .child(format!("{n}")),
                        )
                        .child(styled(line.to_owned(), syntax::pseudocode(line, &symbol), t))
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
                .gap(px(mt::SPACE_1))
                .child(div().text_color(t.fg).font_weight(weight::MEDIUM).child("No pseudocode"))
                .child(div().text_color(t.muted).text_size(px(mt::TEXT_SM)).child(match f.kind {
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
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .bg(t.panel)
            .child(panel_header(t, &["Pseudocode"], Some(header_right.into_any_element())))
            .child(body)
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
            .h(px(mt::H_STATUS))
            .flex_none()
            .flex()
            .items_center()
            .gap(px(mt::SPACE_4))
            .px(px(mt::SPACE_3))
            .bg(t.surface)
            .border_t_1()
            .border_color(t.border)
            .text_size(px(mt::TEXT_XS))
            .text_color(t.muted)
            .child(div().mono().text_color(t.fg_2).child(addr))
            .child(div().mono().child(place))
            .child(div().child(linked))
            .child(div().flex_1())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(div().size(px(6.0)).rounded_full().bg(self.decomp_color(t)))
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

    /// The current function in the overview band: drawn in the accent.
    fn when_current(self, current: bool, t: &Theme) -> Self {
        if current { self.bg(t.accent_fg) } else { self }
    }
}

impl<E: Styled> StateExt for E {}

impl Render for Workbench {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = *cx.theme();
        div()
            .track_focus(&self.focus)
            .key_context("Workbench")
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
            .size_full()
            .flex()
            .flex_col()
            .bg(t.bg)
            .font_family(FONT_UI)
            .text_size(px(mt::TEXT_BASE))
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
    }
}
