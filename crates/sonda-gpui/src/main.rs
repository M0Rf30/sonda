//! sonda on gpui: the main workspace over sonda-core's analysis.
//!
//! `sonda [BINARY]`; without an argument it opens a start screen with a file chooser (Ctrl+O).

mod app;
mod fonts;
mod syntax;
mod system_look;
// The whole token set mirrors tokens.css; screens pick roles up as they are ported.
#[allow(dead_code)]
mod theme;
mod tour;
mod workbench;

use gpui::{
    App, AppContext, Bounds, TaskExt, TitlebarOptions, WindowBounds, WindowOptions, px, size,
};
use gpui_platform::application;
use tracing_subscriber::EnvFilter;

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,wgpu=warn,naga=warn")),
        )
        .init();

    let initial = std::env::args_os().nth(1).map(std::path::PathBuf::from);

    application().run(move |cx: &mut App| {
        fonts::install(cx);
        // `SONDA_THEME=light|dark` pins a built-in theme; otherwise the desktop's look.
        let explicit = match std::env::var("SONDA_THEME").as_deref() {
            Ok("light") => Some(false),
            Ok("dark") => Some(true),
            _ => None,
        };
        system_look::init(explicit, cx);
        workbench::bind_keys(cx);
        cx.on_action(|_: &workbench::Quit, cx| cx.quit());
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();

        let options = WindowOptions {
            titlebar: Some(TitlebarOptions {
                title: Some("sonda".into()),
                ..Default::default()
            }),
            window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                None,
                size(px(1440.0), px(900.0)),
                cx,
            ))),
            window_min_size: Some(size(px(800.0), px(480.0))),
            app_id: Some("io.github.m0rf30.sonda".into()),
            ..Default::default()
        };
        cx.open_window(options, move |window, cx| {
            cx.new(|cx| app::Root::new(initial.clone(), window, cx))
        })
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
