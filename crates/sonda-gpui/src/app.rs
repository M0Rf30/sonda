//! The window's root view: the workbench once a file is open, otherwise a start screen with
//! Open (Ctrl+O, a file chooser through the desktop portal when sandboxed). Opening failures
//! are shown here and never end the process.

use std::path::PathBuf;

use gpui::{
    AnyElement, AppContext, Context, Entity, ExternalPaths, FocusHandle, InteractiveElement,
    IntoElement, ParentElement, PathPromptOptions, Render, SharedString,
    StatefulInteractiveElement, Styled, Window, div,
};
use sonda_decomp::Kuna;

use crate::theme::{MonoExt, Theme, ThemeExt, font_ui, metric as mt, weight};
use crate::workbench::{OpenFile, OpenSample, Workbench, open_binary, u};

pub struct Root {
    workbench: Option<Entity<Workbench>>,
    /// The last file that failed to open, with why.
    error: Option<(PathBuf, String)>,
    /// A file chooser is showing.
    choosing: bool,
    /// A file being parsed and analysed in the background.
    opening: Option<PathBuf>,
    /// Counts opens, so that only the latest one lands.
    open_gen: u64,
    /// Kuna as found at startup: its version line and path. `None` while still looking,
    /// `Some(None)` when there is none.
    kuna: Option<Option<(String, PathBuf)>>,
    sample: Option<PathBuf>,
    focus: FocusHandle,
}

/// The licchk sample the tour uses: `<prefix>/share/sonda/sample` for an installed build
/// (`<prefix>/bin/sonda`), `design/sample` for a run from the source tree (`target/*/sonda`).
fn find_sample() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    [
        dir.join("../share/sonda/sample"),
        dir.join("../../design/sample"),
    ]
    .into_iter()
    .map(|d| d.join("licchk.stripped"))
    .find(|p| p.is_file())
}

impl Root {
    /// `initial`: the path given on the command line, if any.
    pub fn new(initial: Option<PathBuf>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        // `kuna --version` runs a process: not on the UI thread.
        cx.spawn(async move |this, cx| {
            let found = cx
                .background_executor()
                .spawn(async {
                    Kuna::locate().map(|k| {
                        (
                            k.version().unwrap_or_else(|_| "kuna".to_owned()),
                            k.path.clone(),
                        )
                    })
                })
                .await;
            this.update(cx, |root, cx| {
                root.kuna = Some(found);
                cx.notify();
            })
            .ok();
        })
        .detach();
        let mut this = Self {
            workbench: None,
            error: None,
            choosing: false,
            opening: None,
            open_gen: 0,
            kuna: None,
            sample: find_sample(),
            focus,
        };
        if let Some(path) = initial {
            this.open(path, window, cx);
        }
        this
    }

    /// Opens `path` in the background; the window keeps responding, and a newer open
    /// supersedes this one.
    fn open(&mut self, path: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        self.open_gen += 1;
        let run_id = self.open_gen;
        self.error = None;
        self.opening = Some(path.clone());
        let from = path.clone();
        cx.spawn_in(window, async move |this, cx| {
            let opened = cx
                .background_executor()
                .spawn(async move { open_binary(&from) })
                .await;
            this.update_in(cx, |root, window, cx| {
                if run_id != root.open_gen {
                    return;
                }
                root.opening = None;
                match opened {
                    Ok(opened) => {
                        root.workbench = Some(cx.new(|cx| Workbench::new(path, opened, window, cx)))
                    }
                    Err(e) => {
                        // Keyboard focus goes back to whatever is on screen: the workbench
                        // behind the error toast, or the start screen.
                        let focus = match &root.workbench {
                            Some(w) => w.read(cx).focus_handle().clone(),
                            None => root.focus.clone(),
                        };
                        window.focus(&focus, cx);
                        root.error = Some((path, e));
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    fn choose(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.choosing {
            return;
        }
        self.choosing = true;
        let picked = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: None,
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = picked.await;
            this.update_in(cx, |root, window, cx| {
                root.choosing = false;
                match result {
                    Ok(Ok(Some(paths))) => {
                        if let Some(path) = paths.into_iter().next() {
                            root.open(path, window, cx);
                        }
                    }
                    Ok(Ok(None)) => {}
                    Ok(Err(e)) => {
                        root.error = Some((
                            PathBuf::new(),
                            format!("the file chooser could not open: {e}"),
                        ))
                    }
                    Err(_) => {}
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn button(
        &self,
        id: &'static str,
        label: &'static str,
        hint: &'static str,
        primary: bool,
        t: &Theme,
    ) -> gpui::Stateful<gpui::Div> {
        let (bg, fg, hover) = if primary {
            (t.accent, t.accent_on, t.accent_hover)
        } else {
            (t.surface, t.fg_2, t.surface_2)
        };
        div()
            .id(id)
            .flex()
            .items_center()
            .gap(u(mt::SPACE_2))
            .px(u(mt::SPACE_3))
            .py(u(mt::SPACE_2))
            .rounded(u(mt::RADIUS_SM))
            .border_1()
            .border_color(if primary { bg } else { t.border })
            .bg(bg)
            .text_color(fg)
            .font_weight(weight::MEDIUM)
            .cursor_pointer()
            .hover(move |s| s.bg(hover))
            .child(label)
            .child(div().text_size(u(mt::TEXT_XS)).opacity(0.7).child(hint))
    }

    /// "Opening <file>…" while a file loads.
    fn opening_card(&self, t: &Theme) -> Option<AnyElement> {
        let path = self.opening.as_ref()?;
        let name = path.file_name().map_or_else(
            || path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        Some(
            div()
                .w_full()
                .flex()
                .items_center()
                .gap(u(mt::SPACE_3))
                .p(u(mt::SPACE_4))
                .rounded(u(mt::RADIUS_MD))
                .border_1()
                .border_color(t.border)
                .bg(t.surface)
                .child(div().size(u(8.0)).rounded_full().bg(t.warn))
                .child(
                    div()
                        .text_color(t.fg)
                        .child(SharedString::from(format!("Opening {name}…"))),
                )
                .into_any_element(),
        )
    }

    fn error_card(&self, t: &Theme, cx: &mut Context<Self>) -> Option<AnyElement> {
        let (path, message) = self.error.as_ref()?;
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
        let title = match name {
            Some(n) => format!("Could not open {n}"),
            None => "Could not open the file".to_owned(),
        };
        Some(
            div()
                .id("error")
                .w_full()
                .flex()
                .flex_col()
                .gap(u(mt::SPACE_2))
                .p(u(mt::SPACE_4))
                .rounded(u(mt::RADIUS_MD))
                .border_1()
                .border_color(t.danger)
                .bg(t.danger_tint)
                .child(
                    div()
                        .text_size(u(mt::TEXT_LG))
                        .text_color(t.fg)
                        .child(SharedString::from(title)),
                )
                .child(
                    div()
                        .text_color(t.fg_2)
                        .child(SharedString::from(message.clone())),
                )
                .children((!path.as_os_str().is_empty()).then(|| {
                    div()
                        .mono()
                        .text_size(u(mt::TEXT_SM))
                        .text_color(t.muted)
                        .child(SharedString::from(path.display().to_string()))
                }))
                .child(
                    div()
                        .id("dismiss")
                        .text_size(u(mt::TEXT_SM))
                        .text_color(t.muted)
                        .cursor_pointer()
                        .hover(|s| s.text_color(t.fg))
                        .child("Dismiss")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.error = None;
                            cx.notify();
                        })),
                )
                .into_any_element(),
        )
    }

    fn environment_row(
        &self,
        label: &'static str,
        ok: bool,
        value: SharedString,
        t: &Theme,
    ) -> impl IntoElement {
        div()
            .flex()
            .items_center()
            .gap(u(mt::SPACE_3))
            .px(u(mt::SPACE_4))
            .py(u(mt::SPACE_2))
            .child(
                div()
                    .size(u(8.0))
                    .rounded_full()
                    .bg(if ok { t.success } else { t.warn }),
            )
            .child(div().w(u(160.0)).text_color(t.fg).child(label))
            .child(div().text_color(t.fg_2).child(value))
    }

    fn start(&self, t: &Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let kuna = match &self.kuna {
            Some(Some((version, path))) => self.environment_row(
                "Kuna decompiler",
                true,
                format!("Found · {version} · {}", path.display()).into(),
                t,
            ),
            Some(None) => self.environment_row(
                "Kuna decompiler",
                false,
                "Not found: pseudocode is unavailable (set KUNA or put kuna on PATH)".into(),
                t,
            ),
            None => self.environment_row("Kuna decompiler", true, "Looking…".into(), t),
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .items_center()
            .overflow_hidden()
            .child(
                div()
                    .w(u(700.0))
                    .mt(u(96.0))
                    .flex()
                    .flex_col()
                    .gap(u(mt::SPACE_5))
                    .child(
                        div()
                            .text_size(u(mt::TEXT_2XL))
                            .text_color(t.fg)
                            .font_weight(weight::STRONG)
                            .child("sonda"),
                    )
                    .child(
                        div().text_size(u(mt::TEXT_LG)).text_color(t.muted).child(
                            "Disassemble, decompile and debug native binaries in one window.",
                        ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(u(mt::SPACE_2))
                            .child(
                                self.button("open", "Open file…", "Ctrl O", true, t)
                                    .on_click(
                                        cx.listener(|this, _, window, cx| this.choose(window, cx)),
                                    ),
                            )
                            .children(self.sample.is_some().then(|| {
                                self.button("sample", "Open the sample", "", false, t)
                                    .on_click(cx.listener(|_, _, window, cx| {
                                        window.dispatch_action(Box::new(OpenSample), cx)
                                    }))
                            })),
                    )
                    .children(self.opening_card(t))
                    .children(self.error_card(t, cx))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .items_center()
                            .justify_center()
                            .gap(u(mt::SPACE_1))
                            .h(u(80.0))
                            .rounded(u(mt::RADIUS_MD))
                            .border_1()
                            .border_dashed()
                            .border_color(t.border)
                            .child(div().text_color(t.fg).child("Drop an ELF file here"))
                            .child(
                                div()
                                    .text_size(u(mt::TEXT_SM))
                                    .text_color(t.muted)
                                    .child("Or press Ctrl O to browse."),
                            ),
                    )
                    .child(
                        div()
                            .text_size(u(mt::TEXT_LG))
                            .text_color(t.fg)
                            .child("Environment"),
                    )
                    .child(
                        div()
                            .rounded(u(mt::RADIUS_MD))
                            .border_1()
                            .border_color(t.border)
                            .child(kuna)
                            .child(self.environment_row(
                                "Shortcuts",
                                true,
                                "Press F1 in a workbench for the tour".into(),
                                t,
                            )),
                    ),
            )
    }
}

impl Render for Root {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = *cx.theme();
        let root = div()
            .id("root")
            .size_full()
            .relative()
            .bg(t.bg)
            .font_family(font_ui())
            .text_size(u(mt::TEXT_BASE))
            .text_color(t.fg_2)
            .on_action(cx.listener(|this, _: &OpenFile, window, cx| this.choose(window, cx)))
            .on_action(cx.listener(|this, _: &OpenSample, window, cx| {
                if let Some(path) = this.sample.clone() {
                    this.open(path, window, cx);
                }
            }))
            .on_drop(cx.listener(|this, paths: &ExternalPaths, window, cx| {
                if let Some(path) = paths.paths().first() {
                    this.open(path.clone(), window, cx);
                }
            }));
        match &self.workbench {
            Some(workbench) => {
                let toast = self
                    .opening_card(&t)
                    .or_else(|| self.error_card(&t, cx))
                    .map(|card| {
                        div()
                            .absolute()
                            .bottom(u(40.0))
                            .right(u(16.0))
                            .w(u(460.0))
                            .child(card)
                    });
                root.child(workbench.clone()).children(toast)
            }
            None => {
                window.set_rem_size(gpui::px(16.0 * cx.text_scale_factor()));
                root.track_focus(&self.focus)
                    .key_context("Start")
                    .child(self.start(&t, cx))
            }
        }
    }
}
