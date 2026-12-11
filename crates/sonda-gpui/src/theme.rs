//! The sonda design system (`design/system/sonda/tokens.css`) as gpui values.
//!
//! Every colour custom property has a field of the same name in snake_case; the test at the
//! bottom parses `tokens.css` and fails when the two drift apart.

use std::sync::{Arc, RwLock};

use gpui::{App, FontFeatures, FontWeight, Global, Rgba, SharedString, Styled, rgb};

/// `rgba(r, g, b, alpha)` from CSS, with the channels as one `0xRRGGBB`.
fn rgba(hex: u32, alpha: f32) -> Rgba {
    rgb(hex).alpha(alpha)
}

macro_rules! tokens {
    ($($(#[$doc:meta])* $field:ident = $css:literal),* $(,)?) => {
        /// One theme: the colour roles of `tokens.css`.
        #[derive(Clone, Copy, Debug)]
        pub struct Theme {
            pub dark: bool,
            $($(#[$doc])* pub $field: Rgba,)*
        }

        impl Theme {
            /// Every colour with its custom-property name, in declaration order.
            pub fn colors(&self) -> Vec<(&'static str, Rgba)> {
                vec![$(($css, self.$field)),*]
            }
        }
    };
}

tokens! {
    /// Window canvas, behind panels.
    bg = "bg",
    /// Panel bodies: listing, pseudocode, lists.
    panel = "panel",
    /// Panel headers, toolbars, inputs.
    surface = "surface",
    /// Hover rows, popovers, menus.
    surface_2 = "surface-2",
    /// Pressed, selected-unfocused.
    surface_3 = "surface-3",
    /// Title bar.
    titlebar = "titlebar",
    /// Scrim behind modal dialogs.
    overlay = "overlay",
    /// Primary text, flow mnemonics.
    fg = "fg",
    /// Body, mnemonics, pseudocode text.
    fg_2 = "fg-2",
    /// Labels, comments, metadata.
    muted = "muted",
    /// Addresses, bytes, disabled (13px mono and up only).
    meta = "meta",
    border = "border",
    border_soft = "border-soft",
    border_strong = "border-strong",
    /// Fills: primary button, active tab bar.
    accent = "accent",
    /// Accent as text or icon.
    accent_fg = "accent-fg",
    /// Text on an `accent` fill.
    accent_on = "accent-on",
    accent_hover = "accent-hover",
    /// Selection and linked lines.
    accent_tint = "accent-tint",
    /// Selection under focus.
    accent_tint_2 = "accent-tint-2",
    success = "success",
    warn = "warn",
    danger = "danger",
    success_tint = "success-tint",
    warn_tint = "warn-tint",
    danger_tint = "danger-tint",
    /// Instruction pointer marker.
    pc = "pc",
    /// Current line.
    pc_tint = "pc-tint",
    /// Breakpoint dot.
    bp = "bp",
    /// Breakpoint line.
    bp_tint = "bp-tint",
    /// Register or memory changed since the last stop.
    changed = "changed",
    syn_text = "syn-text",
    syn_flow = "syn-flow",
    syn_keyword = "syn-keyword",
    syn_register = "syn-register",
    syn_name = "syn-name",
    syn_import = "syn-import",
    syn_number = "syn-number",
    syn_string = "syn-string",
    syn_type = "syn-type",
    syn_local = "syn-local",
    syn_comment = "syn-comment",
    syn_addr = "syn-addr",
    syn_unknown = "syn-unknown",
    edge_taken = "edge-taken",
    edge_fallthrough = "edge-fallthrough",
    edge_always = "edge-always",
    edge_back = "edge-back",
    band_code = "band-code",
    band_lib = "band-lib",
    band_data = "band-data",
    band_undef = "band-undef",
    band_ext = "band-ext",
}

impl Theme {
    pub fn dark() -> Self {
        let (fg, fg_2, muted, meta) = (rgb(0xf7f8f8), rgb(0xd0d6e0), rgb(0x8a8f98), rgb(0x6c717a));
        let (success, warn, danger) = (rgb(0x3fb950), rgb(0xe3b341), rgb(0xf0524f));
        Self {
            dark: true,
            bg: rgb(0x08090a),
            panel: rgb(0x0f1011),
            surface: rgb(0x16171a),
            surface_2: rgb(0x1d1e21),
            surface_3: rgb(0x26272b),
            titlebar: rgb(0x16171a),
            overlay: rgba(0x000000, 0.62),
            fg,
            fg_2,
            muted,
            meta,
            border: rgba(0xffffff, 0.08),
            border_soft: rgba(0xffffff, 0.05),
            border_strong: rgba(0xffffff, 0.14),
            accent: rgb(0x5e6ad2),
            accent_fg: rgb(0x8a93ff),
            accent_on: rgb(0xffffff),
            accent_hover: rgb(0x828fff),
            accent_tint: rgba(0x7170ff, 0.16),
            accent_tint_2: rgba(0x7170ff, 0.28),
            success,
            warn,
            danger,
            success_tint: rgba(0x3fb950, 0.14),
            warn_tint: rgba(0xe3b341, 0.14),
            danger_tint: rgba(0xf0524f, 0.14),
            pc: rgb(0xe3b341),
            pc_tint: rgba(0xe3b341, 0.16),
            bp: rgb(0xf0524f),
            bp_tint: rgba(0xf0524f, 0.12),
            changed: rgb(0xf0883e),
            syn_text: fg_2,
            syn_flow: fg,
            syn_keyword: fg,
            syn_register: rgb(0xb4bccb),
            syn_name: rgb(0x79b8ff),
            syn_import: rgb(0xc39bff),
            syn_number: rgb(0x6fd3b8),
            syn_string: rgb(0xe8c37b),
            syn_type: rgb(0x8fcf9a),
            syn_local: rgb(0xf0b4cf),
            syn_comment: muted,
            syn_addr: meta,
            syn_unknown: rgb(0xf0883e),
            edge_taken: success,
            edge_fallthrough: danger,
            edge_always: rgb(0x79b8ff),
            edge_back: warn,
            band_code: rgb(0x4a78c2),
            band_lib: rgb(0x3f8f87),
            band_data: rgb(0x8a8f98),
            band_undef: rgb(0x3a2f25),
            band_ext: rgb(0x8a68c8),
        }
    }

    pub fn light() -> Self {
        let (fg, fg_2, muted, meta) = (rgb(0x111214), rgb(0x2c3036), rgb(0x646a73), rgb(0x737881));
        let (success, warn, danger) = (rgb(0x1f883d), rgb(0x9a6700), rgb(0xcf222e));
        Self {
            dark: false,
            bg: rgb(0xeceef0),
            panel: rgb(0xffffff),
            surface: rgb(0xf6f7f8),
            surface_2: rgb(0xeef0f2),
            surface_3: rgb(0xe3e6ea),
            titlebar: rgb(0xf6f7f8),
            overlay: rgba(0x14161a, 0.32),
            fg,
            fg_2,
            muted,
            meta,
            border: rgba(0x0f1216, 0.10),
            border_soft: rgba(0x0f1216, 0.06),
            border_strong: rgba(0x0f1216, 0.18),
            accent: rgb(0x5e6ad2),
            accent_fg: rgb(0x4a55c0),
            accent_on: rgb(0xffffff),
            accent_hover: rgb(0x4d58c4),
            accent_tint: rgba(0x5e6ad2, 0.11),
            accent_tint_2: rgba(0x5e6ad2, 0.20),
            success,
            warn,
            danger,
            success_tint: rgba(0x1f883d, 0.10),
            warn_tint: rgba(0x9a6700, 0.10),
            danger_tint: rgba(0xcf222e, 0.09),
            pc: rgb(0xb07d00),
            pc_tint: rgba(0xd4a72c, 0.20),
            bp: rgb(0xcf222e),
            bp_tint: rgba(0xcf222e, 0.08),
            changed: rgb(0xbc4c00),
            syn_text: fg_2,
            syn_flow: fg,
            syn_keyword: fg,
            syn_register: rgb(0x4b5563),
            syn_name: rgb(0x0b5cad),
            syn_import: rgb(0x7a3fc0),
            syn_number: rgb(0x0a7a63),
            syn_string: rgb(0x8a5a00),
            syn_type: rgb(0x2d7a3a),
            syn_local: rgb(0xa3336b),
            syn_comment: muted,
            syn_addr: meta,
            syn_unknown: rgb(0xbc4c00),
            edge_taken: success,
            edge_fallthrough: danger,
            edge_always: rgb(0x0b5cad),
            edge_back: warn,
            band_code: rgb(0x5b8bd6),
            band_lib: rgb(0x3f9f95),
            band_data: rgb(0x9aa0a8),
            band_undef: rgb(0xe3d6c3),
            band_ext: rgb(0x9a7ad6),
        }
    }
}

impl Global for Theme {}

/// `cx.theme()` wherever an `App` (or a `Context`) is at hand.
pub trait ThemeExt {
    fn theme(&self) -> &Theme;
}

impl ThemeExt for App {
    fn theme(&self) -> &Theme {
        self.global::<Theme>()
    }
}

/// The bundled font families, registered in `fonts.rs`.
pub const FONT_UI: &str = "Inter Variable";
pub const FONT_MONO: &str = "JetBrains Mono";

/// The system's UI and monospace families when they are installed and usable
/// (`system_look::apply_fonts`); `None` keeps the bundled ones.
static SYSTEM_UI: RwLock<Option<SharedString>> = RwLock::new(None);
static SYSTEM_MONO: RwLock<Option<SharedString>> = RwLock::new(None);

pub fn set_system_fonts(ui: Option<SharedString>, mono: Option<SharedString>) {
    *SYSTEM_UI.write().unwrap_or_else(|e| e.into_inner()) = ui;
    *SYSTEM_MONO.write().unwrap_or_else(|e| e.into_inner()) = mono;
}

/// The family of UI text.
pub fn font_ui() -> SharedString {
    let system = SYSTEM_UI.read().unwrap_or_else(|e| e.into_inner());
    system.clone().unwrap_or_else(|| FONT_UI.into())
}

/// The family of code text.
pub fn font_mono() -> SharedString {
    let system = SYSTEM_MONO.read().unwrap_or_else(|e| e.into_inner());
    system.clone().unwrap_or_else(|| FONT_MONO.into())
}

/// Code text (`--font-mono` with `--mono-features`): JetBrains Mono (or the system's monospace
/// font), no ligatures (`!=` stays two glyphs), slashed zero.
pub trait MonoExt: Styled + Sized {
    fn mono(self) -> Self {
        self.font_family(font_mono())
            .font_features(FontFeatures(Arc::new(vec![
                ("calt".into(), 0),
                ("zero".into(), 1),
            ])))
    }
}

impl<E: Styled> MonoExt for E {}

/// linear-app's three weights.
pub mod weight {
    use super::FontWeight;
    pub const REGULAR: FontWeight = FontWeight(400.0);
    pub const MEDIUM: FontWeight = FontWeight(510.0);
    pub const STRONG: FontWeight = FontWeight(590.0);
}

/// Type sizes, spacing, radii and row heights (logical px), as `px` values of `tokens.css`.
pub mod metric {
    pub const TEXT_MICRO: f32 = 10.0;
    pub const TEXT_XS: f32 = 11.0;
    pub const TEXT_SM: f32 = 12.0;
    pub const TEXT_BASE: f32 = 13.0;
    pub const TEXT_LG: f32 = 15.0;
    pub const TEXT_XL: f32 = 20.0;
    pub const TEXT_2XL: f32 = 28.0;
    pub const CODE: f32 = 13.0;

    pub const ROW_CODE: f32 = 20.0;
    pub const ROW_LIST: f32 = 24.0;
    pub const H_TITLEBAR: f32 = 40.0;
    pub const H_TOOLBAR: f32 = 34.0;
    pub const H_PANELHD: f32 = 28.0;
    pub const H_STATUS: f32 = 24.0;
    pub const H_BAND: f32 = 10.0;
    pub const GUTTER_W: f32 = 14.0;

    pub const SPACE_1: f32 = 4.0;
    pub const SPACE_2: f32 = 8.0;
    pub const SPACE_3: f32 = 12.0;
    pub const SPACE_4: f32 = 16.0;
    pub const SPACE_5: f32 = 20.0;
    pub const SPACE_6: f32 = 24.0;
    pub const SPACE_8: f32 = 32.0;

    pub const RADIUS_XS: f32 = 4.0;
    pub const RADIUS_SM: f32 = 6.0;
    pub const RADIUS_MD: f32 = 8.0;
    pub const RADIUS_LG: f32 = 12.0;

    /// Hover and press (seconds).
    pub const MOTION_FAST: f32 = 0.09;
    /// Popovers and palette (seconds).
    pub const MOTION_BASE: f32 = 0.16;

    /// Every px metric with its custom-property name, for the drift test.
    pub const ALL: &[(&str, f32)] = &[
        ("text-micro", TEXT_MICRO),
        ("text-xs", TEXT_XS),
        ("text-sm", TEXT_SM),
        ("text-base", TEXT_BASE),
        ("text-lg", TEXT_LG),
        ("text-xl", TEXT_XL),
        ("text-2xl", TEXT_2XL),
        ("code", CODE),
        ("row-code", ROW_CODE),
        ("row-list", ROW_LIST),
        ("h-titlebar", H_TITLEBAR),
        ("h-toolbar", H_TOOLBAR),
        ("h-panelhd", H_PANELHD),
        ("h-status", H_STATUS),
        ("h-band", H_BAND),
        ("gutter-w", GUTTER_W),
        ("space-1", SPACE_1),
        ("space-2", SPACE_2),
        ("space-3", SPACE_3),
        ("space-4", SPACE_4),
        ("space-5", SPACE_5),
        ("space-6", SPACE_6),
        ("space-8", SPACE_8),
        ("radius-xs", RADIUS_XS),
        ("radius-sm", RADIUS_SM),
        ("radius-md", RADIUS_MD),
        ("radius-lg", RADIUS_LG),
    ];
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    const TOKENS: &str = include_str!("../../../design/system/sonda/tokens.css");

    /// `selector -> [(name, raw value)]` for every rule block, comments stripped.
    fn blocks() -> Vec<(String, Vec<(String, String)>)> {
        let mut css = TOKENS.to_owned();
        while let Some(start) = css.find("/*") {
            let end = css[start..].find("*/").expect("unterminated comment") + start + 2;
            css.replace_range(start..end, "");
        }
        css.split('}')
            .filter_map(|block| {
                let (selector, body) = block.split_once('{')?;
                let decls = body
                    .split(';')
                    .filter_map(|d| {
                        let (name, value) = d.trim().strip_prefix("--")?.split_once(':')?;
                        Some((name.trim().to_owned(), value.trim().to_owned()))
                    })
                    .collect();
                Some((selector.trim().to_owned(), decls))
            })
            .collect()
    }

    fn parse_color(value: &str, vars: &HashMap<String, String>) -> Option<Rgba> {
        if let Some(name) = value
            .strip_prefix("var(--")
            .and_then(|v| v.strip_suffix(')'))
        {
            return parse_color(vars.get(name)?, vars);
        }
        if let Some(hex) = value.strip_prefix('#') {
            return Some(rgb(u32::from_str_radix(hex, 16).ok()?));
        }
        let args = value.strip_prefix("rgba(")?.strip_suffix(')')?;
        let p: Vec<f32> = args
            .split(',')
            .map(|a| a.trim().parse().ok())
            .collect::<Option<_>>()?;
        let mut c = rgb(((p[0] as u32) << 16) | ((p[1] as u32) << 8) | p[2] as u32);
        c.a = p[3];
        Some(c)
    }

    fn assert_theme(theme: &Theme, vars: &HashMap<String, String>, label: &str) {
        for (name, ours) in theme.colors() {
            let raw = vars
                .get(name)
                .unwrap_or_else(|| panic!("{label}: --{name} missing in tokens.css"));
            let css = parse_color(raw, vars)
                .unwrap_or_else(|| panic!("{label}: cannot parse --{name}: {raw}"));
            let close = |a: f32, b: f32| (a - b).abs() < 0.5 / 255.0;
            assert!(
                close(ours.r, css.r)
                    && close(ours.g, css.g)
                    && close(ours.b, css.b)
                    && close(ours.a, css.a),
                "{label}: --{name} is {raw} in tokens.css but {ours:?} in theme.rs"
            );
        }
    }

    #[test]
    fn themes_match_tokens_css() {
        let blocks = blocks();
        let find = |sel: &str| -> HashMap<String, String> {
            blocks
                .iter()
                .filter(|(s, _)| s.contains(sel))
                .flat_map(|(_, d)| d.clone())
                .collect()
        };
        let dark = find("[data-theme=\"dark\"]");
        // Light overrides dark: properties it doesn't set fall through to `:root`.
        let mut light = dark.clone();
        light.extend(find("[data-theme=\"light\"]"));
        assert_theme(&Theme::dark(), &dark, "dark");
        assert_theme(&Theme::light(), &light, "light");
    }

    #[test]
    fn metrics_match_tokens_css() {
        let root: HashMap<String, String> = blocks()
            .into_iter()
            .filter(|(s, _)| s == ":root")
            .flat_map(|(_, d)| d)
            .collect();
        for &(name, ours) in metric::ALL {
            let raw = root
                .get(name)
                .unwrap_or_else(|| panic!("--{name} missing in tokens.css"));
            let css: f32 = raw
                .strip_suffix("px")
                .and_then(|v| v.parse().ok())
                .expect(raw);
            assert_eq!(ours, css, "--{name}");
        }
    }
}
