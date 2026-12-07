//! sonda on gpui-ce: the main workspace over sonda-core's analysis.
//!
//! `sonda-gpui [BINARY]`; without an argument it opens the licchk sample (`design/sample`).

mod fonts;
mod syntax;
// The whole token set mirrors tokens.css; screens pick roles up as they are ported.
#[allow(dead_code)]
mod theme;
mod tour;
mod workbench;

use gpui::{App, AppContext, Bounds, TitlebarOptions, WindowBounds, WindowOptions, px, size};
use gpui_platform::application;
use tracing_subscriber::EnvFilter;

use crate::theme::Theme;

/// The stripped licchk sample, the binary the design was drawn from.
const SAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../design/sample/licchk.stripped");

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,wgpu=warn,naga=warn")),
        )
        .init();

    let path = std::env::args_os().nth(1).unwrap_or_else(|| SAMPLE.into());
    let bin = match sonda_core::Binary::open(&path) {
        Ok(bin) => bin,
        Err(e) => {
            eprintln!("sonda: {e}");
            std::process::exit(1);
        }
    };

    application().run(move |cx: &mut App| {
        fonts::install(cx);
        let theme = match std::env::var("SONDA_THEME").as_deref() {
            Ok("light") => Theme::light(),
            _ => Theme::dark(),
        };
        cx.set_global(theme);
        workbench::bind_keys(cx);
        cx.on_action(|_: &workbench::Quit, cx| cx.quit());
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();

        let options = WindowOptions {
            titlebar: Some(TitlebarOptions { title: Some("sonda".into()), ..Default::default() }),
            window_bounds: Some(WindowBounds::Windowed(Bounds::centered(None, size(px(1440.0), px(900.0)), cx))),
            window_min_size: Some(size(px(800.0), px(480.0))),
            app_id: Some("sonda".into()),
            ..Default::default()
        };
        cx.open_window(options, |window, cx| cx.new(|cx| workbench::Workbench::new(path.clone().into(), bin, window, cx)))
            .expect("open window");
        cx.activate(true);
    });
}
