//! sonda follows the desktop's look: colour scheme, accent, the Mandara palette and the UI and
//! monospace fonts, read from the Settings portal and kept live (`Settings` →
//! `SettingChanged`). The text scale is gpui's own (`App::text_scale_factor`), so there is one
//! source for it.
//!
//! The portal absent, or a key missing, leaves the built-in look; `SONDA_THEME` (or the theme
//! toggle) is an explicit choice of one built-in theme and wins over the system. Linux only;
//! other platforms keep the built-in look.

use gpui::{App, Global, Rgba, SharedString, px};

use crate::theme::{self, Theme};

/// The `io.github.m0rf30.Palette` namespace of the portal (`#rrggbb` or `#rrggbbaa` strings).
/// Only `bg` and `fg` are required; the rest is derived from them when missing.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SystemPalette {
    pub bg: Rgba,
    pub fg: Rgba,
    pub panel: Option<Rgba>,
    pub surface: Option<Rgba>,
    pub surface_raised: Option<Rgba>,
    pub titlebar: Option<Rgba>,
    pub border: Option<Rgba>,
    pub accent: Option<Rgba>,
    pub accent_fg: Option<Rgba>,
    pub success: Option<Rgba>,
    pub warning: Option<Rgba>,
    pub error: Option<Rgba>,
}

/// What the portal says, as far as sonda uses it. `dark` is the colour scheme (`None`: no
/// preference), the fonts are family names with the size stripped, not yet checked against the
/// installed ones.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SystemLook {
    pub dark: Option<bool>,
    pub accent: Option<Rgba>,
    pub palette: Option<SystemPalette>,
    pub ui_font: Option<String>,
    pub mono_font: Option<String>,
}

impl Global for SystemLook {}

/// An explicit light/dark choice (`SONDA_THEME`, the theme toggle): the built-in theme of that
/// scheme, whatever the system says.
#[derive(Clone, Copy)]
struct Choice(Option<bool>);

impl Global for Choice {}

/// Sets up the globals (`Theme`, `SystemLook`) and starts following the portal.
/// `explicit`: `Some(true)` dark, `Some(false)` light, `None` follow the system.
pub fn init(explicit: Option<bool>, cx: &mut App) {
    cx.set_global(SystemLook::default());
    cx.set_global(Choice(explicit));
    apply(cx);
    cx.on_text_scale_factor_change(|cx| cx.refresh_windows())
        .detach();
    #[cfg(target_os = "linux")]
    portal::follow(cx);
}

/// Pins the theme to the built-in light (`Some(false)`) or dark (`Some(true)`) one, or goes
/// back to the system's (`None`).
pub fn choose(explicit: Option<bool>, cx: &mut App) {
    cx.set_global(Choice(explicit));
    apply(cx);
}

/// Recomputes the theme and the fonts from the choice and the portal's values, and redraws.
fn apply(cx: &mut App) {
    let look = cx.global::<SystemLook>().clone();
    let explicit = cx.global::<Choice>().0;
    cx.set_global(resolve(explicit, &look));
    apply_fonts(&look, cx);
    cx.refresh_windows();
}

fn apply_fonts(look: &SystemLook, cx: &App) {
    let system = cx.text_system();
    let installed = system.all_font_names();
    let has = |family: &&str| installed.iter().any(|n| n == family);
    let ui = look.ui_font.as_deref().filter(has);
    // The hex grid and the graph layout are sized from the bundled mono font's advance, so
    // only a monospace font with the same advance is a drop-in.
    let mono = look.mono_font.as_deref().filter(has).filter(|family| {
        let id = system.resolve_font(&gpui::font(SharedString::from(family.to_string())));
        system
            .advance(id, px(100.0), 'm')
            .is_ok_and(|a| advance_fits(f32::from(a.width) / 100.0))
    });
    theme::set_system_fonts(
        ui.map(|f| SharedString::from(f.to_owned())),
        mono.map(|f| SharedString::from(f.to_owned())),
    );
}

/// JetBrains Mono's advance is 0.6 em; accept 3% around it.
fn advance_fits(em: f32) -> bool {
    (em - 0.6).abs() <= 0.018
}

/// The built-in theme of a scheme.
fn builtin(dark: bool) -> Theme {
    if dark { Theme::dark() } else { Theme::light() }
}

/// The theme for a choice and what the portal says: an explicit choice is the built-in theme;
/// otherwise the Mandara palette when there is one (the scheme follows the palette's
/// background), else the scheme with the system accent. Without any information, the built-in
/// dark theme.
pub fn resolve(explicit: Option<bool>, look: &SystemLook) -> Theme {
    if let Some(dark) = explicit {
        return builtin(dark);
    }
    match &look.palette {
        Some(p) => palette_theme(&builtin(is_dark(p.bg)), p, look.accent),
        None => {
            let base = builtin(look.dark.unwrap_or(true));
            match look.accent {
                Some(accent) => accent_theme(&base, accent),
                None => base,
            }
        }
    }
}

// ── Colour maths ────────────────────────────────────────────────────────────────────────────

fn rgb(r: f32, g: f32, b: f32) -> Rgba {
    Rgba { r, g, b, a: 1.0 }
}

fn to_linear(c: f32) -> f32 {
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

fn from_linear(c: f32) -> f32 {
    let c = c.clamp(0.0, 1.0);
    if c <= 0.003_130_8 {
        c * 12.92
    } else {
        1.055 * c.powf(1.0 / 2.4) - 0.055
    }
}

fn to_oklab(c: Rgba) -> [f32; 3] {
    let (r, g, b) = (to_linear(c.r), to_linear(c.g), to_linear(c.b));
    let l = (0.412_221_47 * r + 0.536_332_55 * g + 0.051_445_995 * b).cbrt();
    let m = (0.211_903_5 * r + 0.680_699_5 * g + 0.107_396_96 * b).cbrt();
    let s = (0.088_302_46 * r + 0.281_718_85 * g + 0.629_978_7 * b).cbrt();
    [
        0.210_454_26 * l + 0.793_617_8 * m - 0.004_072_047 * s,
        1.977_998_5 * l - 2.428_592_2 * m + 0.450_593_7 * s,
        0.025_904_037 * l + 0.782_771_77 * m - 0.808_675_77 * s,
    ]
}

fn from_oklab([lightness, a, b]: [f32; 3], alpha: f32) -> Rgba {
    let l = (lightness + 0.396_337_78 * a + 0.215_803_76 * b).powi(3);
    let m = (lightness - 0.105_561_346 * a - 0.063_854_17 * b).powi(3);
    let s = (lightness - 0.089_484_18 * a - 1.291_485_5 * b).powi(3);
    Rgba {
        r: from_linear(4.076_741_7 * l - 3.307_711_6 * m + 0.230_969_94 * s),
        g: from_linear(-1.268_438 * l + 2.609_757_4 * m - 0.341_319_4 * s),
        b: from_linear(-0.004_196_086_3 * l - 0.703_418_6 * m + 1.707_614_7 * s),
        a: alpha,
    }
}

/// `a` moved `t` (0–1) of the way to `b`, in Oklab; alpha mixes linearly.
pub fn mix(a: Rgba, b: Rgba, t: f32) -> Rgba {
    let (la, lb) = (to_oklab(a), to_oklab(b));
    let lab = [0, 1, 2].map(|i| la[i] + (lb[i] - la[i]) * t);
    from_oklab(lab, a.a + (b.a - a.a) * t)
}

/// WCAG relative luminance.
fn luminance(c: Rgba) -> f32 {
    0.2126 * to_linear(c.r) + 0.7152 * to_linear(c.g) + 0.0722 * to_linear(c.b)
}

/// WCAG contrast ratio of two opaque colours.
pub fn contrast(a: Rgba, b: Rgba) -> f32 {
    let (la, lb) = (luminance(a), luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

/// Whether text should be light on `bg`.
fn is_dark(bg: Rgba) -> bool {
    luminance(bg) < 0.179
}

/// `c` composited over the opaque `under`.
fn solid(c: Rgba, under: Rgba) -> Rgba {
    rgb(
        c.r * c.a + under.r * (1.0 - c.a),
        c.g * c.a + under.g * (1.0 - c.a),
        c.b * c.a + under.b * (1.0 - c.a),
    )
}

/// `c`, moved towards `toward` until it reads on `bg` (contrast 4.5).
fn legible(c: Rgba, bg: Rgba, toward: Rgba) -> Rgba {
    (0..=10)
        .map(|step| mix(c, toward, step as f32 / 10.0))
        .find(|c| contrast(*c, bg) >= 4.5)
        .unwrap_or(toward)
}

/// Black or white, whichever reads better on `bg`.
fn black_or_white(bg: Rgba) -> Rgba {
    let (black, white) = (rgb(0.0, 0.0, 0.0), rgb(1.0, 1.0, 1.0));
    if contrast(white, bg) >= contrast(black, bg) {
        white
    } else {
        black
    }
}

/// Text on an `accent` fill: `preferred` if it is readable enough, else black or white.
fn on_accent(accent: Rgba, preferred: Option<Rgba>) -> Rgba {
    match preferred {
        Some(c) if contrast(c, accent) >= 3.0 => c,
        _ => black_or_white(accent),
    }
}

fn alpha(c: Rgba, a: f32) -> Rgba {
    Rgba { a, ..c }
}

// ── Mapping onto the theme roles ────────────────────────────────────────────────────────────

/// The accent roles for `accent` on top of `base`.
fn accent_theme(base: &Theme, accent: Rgba) -> Theme {
    let accent = solid(accent, base.bg);
    Theme {
        accent,
        accent_fg: legible(accent, base.panel, base.fg),
        accent_on: on_accent(accent, None),
        accent_hover: mix(accent, base.fg, 0.12),
        accent_tint: alpha(accent, base.accent_tint.a),
        accent_tint_2: alpha(accent, base.accent_tint_2.a),
        ..*base
    }
}

/// The whole theme from a Mandara palette; roles the palette lacks are derived from `bg`/`fg`,
/// or taken from `base` (the built-in theme of the palette's scheme). `accent`: the portal's
/// accent colour, used when the palette has none.
fn palette_theme(base: &Theme, p: &SystemPalette, accent: Option<Rgba>) -> Theme {
    let bg = solid(p.bg, base.bg);
    let fg = solid(p.fg, bg);
    let pick = |c: Option<Rgba>, fallback: Rgba| c.map_or(fallback, |c| solid(c, bg));

    let panel = pick(p.panel, mix(bg, fg, 0.02));
    let surface = pick(p.surface, mix(bg, fg, 0.05));
    let (surface_2, surface_3) = match p.surface_raised {
        Some(raised) => {
            let raised = solid(raised, bg);
            (raised, mix(raised, fg, 0.04))
        }
        None => (mix(surface, fg, 0.04), mix(surface, fg, 0.08)),
    };
    let titlebar = pick(p.titlebar, surface);
    let border = p.border.unwrap_or(base.border);
    let (border_soft, border_strong) = if border.a < 1.0 {
        // A translucent border keeps its colour and scales its strength.
        (
            alpha(border, border.a * 0.6),
            alpha(border, (border.a * 1.7).min(1.0)),
        )
    } else {
        (mix(border, bg, 0.4), mix(border, fg, 0.35))
    };

    let fg_2 = mix(fg, bg, 0.35);
    let muted = mix(fg, bg, 0.45);
    let meta = mix(fg, bg, 0.55);

    let accent = pick(p.accent.or(accent), base.accent);
    let accent_fg = legible(accent, panel, fg);
    let success = pick(p.success, base.success);
    let warn = pick(p.warning, base.warn);
    let danger = pick(p.error, base.danger);
    let changed = mix(warn, danger, 0.5);
    let readable = |c: Rgba| legible(c, panel, fg);

    Theme {
        dark: is_dark(bg),
        bg,
        panel,
        surface,
        surface_2,
        surface_3,
        titlebar,
        overlay: base.overlay,
        fg,
        fg_2,
        muted,
        meta,
        border,
        border_soft,
        border_strong,
        accent,
        accent_fg,
        accent_on: on_accent(accent, p.accent_fg.map(|c| solid(c, accent))),
        accent_hover: mix(accent, fg, 0.12),
        accent_tint: alpha(accent, base.accent_tint.a),
        accent_tint_2: alpha(accent, base.accent_tint_2.a),
        success,
        warn,
        danger,
        success_tint: alpha(success, base.success_tint.a),
        warn_tint: alpha(warn, base.warn_tint.a),
        danger_tint: alpha(danger, base.danger_tint.a),
        pc: warn,
        pc_tint: alpha(warn, base.pc_tint.a),
        bp: danger,
        bp_tint: alpha(danger, base.bp_tint.a),
        changed,
        syn_text: fg_2,
        syn_flow: fg,
        syn_keyword: fg,
        syn_register: mix(fg, bg, 0.25),
        syn_name: accent_fg,
        syn_import: readable(base.syn_import),
        syn_number: readable(success),
        syn_string: readable(warn),
        syn_type: readable(base.syn_type),
        syn_local: readable(base.syn_local),
        syn_comment: muted,
        syn_addr: meta,
        syn_unknown: changed,
        edge_taken: success,
        edge_fallthrough: danger,
        edge_always: accent_fg,
        edge_back: warn,
        band_code: accent,
        band_lib: success,
        band_data: meta,
        band_undef: mix(panel, warn, 0.25),
        band_ext: mix(accent, danger, 0.5),
    }
}

// ── Parsing the portal's values ─────────────────────────────────────────────────────────────

/// `#rrggbb` or `#rrggbbaa`.
pub fn parse_hex(s: &str) -> Option<Rgba> {
    let hex = s.trim().strip_prefix('#')?;
    if !hex.is_ascii() || !matches!(hex.len(), 6 | 8) {
        return None;
    }
    let byte = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).ok().map(f32::from);
    Some(Rgba {
        r: byte(0)? / 255.0,
        g: byte(2)? / 255.0,
        b: byte(4)? / 255.0,
        a: if hex.len() == 8 {
            byte(6)? / 255.0
        } else {
            1.0
        },
    })
}

/// The palette from the namespace's key/value strings; `None` without a usable `bg` and `fg`.
pub fn parse_palette(get: impl Fn(&str) -> Option<String>) -> Option<SystemPalette> {
    let color = |key: &str| get(key).and_then(|v| parse_hex(&v));
    Some(SystemPalette {
        bg: color("bg")?,
        fg: color("fg")?,
        panel: color("panel"),
        surface: color("surface"),
        surface_raised: color("surface-raised"),
        titlebar: color("titlebar"),
        border: color("border"),
        accent: color("accent"),
        accent_fg: color("accent-fg"),
        success: color("success"),
        warning: color("warning"),
        error: color("error"),
    })
}

/// `color-scheme`: 1 dark, 2 light, anything else no preference.
pub fn parse_scheme(value: u32) -> Option<bool> {
    match value {
        1 => Some(true),
        2 => Some(false),
        _ => None,
    }
}

/// `accent-color`: components in 0–1; anything outside means no accent.
pub fn parse_accent(r: f64, g: f64, b: f64) -> Option<Rgba> {
    [r, g, b]
        .iter()
        .all(|c| (0.0..=1.0).contains(c))
        .then(|| rgb(r as f32, g as f32, b as f32))
}

/// The family of a GNOME font string: `"Inter Variable 11"` → `"Inter Variable"`.
pub fn parse_family(font_name: &str) -> Option<String> {
    let name = font_name.trim();
    let family = match name.rsplit_once(' ') {
        Some((family, size)) if size.parse::<f32>().is_ok() => family,
        _ => name,
    };
    let family = family.trim();
    (!family.is_empty()).then(|| family.to_owned())
}

#[cfg(target_os = "linux")]
mod portal {
    //! The Settings portal: `ReadAll` at startup, then `SettingChanged`.

    use std::collections::HashMap;

    use ashpd::desktop::settings::Settings;
    use ashpd::zvariant::{OwnedValue, Value};
    use futures_util::StreamExt;
    use gpui::{App, AsyncApp};

    use super::{SystemLook, parse_accent, parse_family, parse_palette, parse_scheme};

    const APPEARANCE: &str = "org.freedesktop.appearance";
    const INTERFACE: &str = "org.gnome.desktop.interface";
    const PALETTE: &str = "io.github.m0rf30.Palette";

    /// The portal's values as received, folded into a `SystemLook`.
    #[derive(Default)]
    struct State {
        look: SystemLook,
        palette: HashMap<String, String>,
    }

    impl State {
        /// Takes one setting in; whether it changed the look.
        fn set(&mut self, namespace: &str, key: &str, value: &OwnedValue) -> bool {
            let before = self.look.clone();
            let mut value: &Value<'_> = value;
            while let Value::Value(inner) = value {
                value = inner;
            }
            match (namespace, key, value) {
                (APPEARANCE, "color-scheme", Value::U32(n)) => self.look.dark = parse_scheme(*n),
                (APPEARANCE, "accent-color", Value::Structure(s)) => {
                    self.look.accent = match s.fields() {
                        [Value::F64(r), Value::F64(g), Value::F64(b)] => parse_accent(*r, *g, *b),
                        _ => None,
                    }
                }
                (INTERFACE, "font-name", Value::Str(s)) => self.look.ui_font = parse_family(s),
                (INTERFACE, "monospace-font-name", Value::Str(s)) => {
                    self.look.mono_font = parse_family(s)
                }
                (PALETTE, key, Value::Str(s)) => {
                    self.palette.insert(key.to_owned(), s.to_string());
                    self.look.palette = parse_palette(|k| self.palette.get(k).cloned());
                }
                _ => {}
            }
            self.look != before
        }
    }

    /// Reads the portal and follows its changes, on the UI thread's executor.
    pub fn follow(cx: &mut App) {
        cx.spawn(async move |cx| {
            if let Err(e) = run(cx).await {
                log::debug!("not following the desktop portal settings: {e}");
            }
        })
        .detach();
    }

    async fn run(cx: &mut AsyncApp) -> ashpd::Result<()> {
        let settings = Settings::new().await?;
        // Subscribe first, so that nothing between the read and the subscription is lost.
        let mut changes = settings.receive_setting_changed().await?;
        let mut state = State::default();
        for (namespace, values) in settings.read_all(&[APPEARANCE, INTERFACE, PALETTE]).await? {
            for (key, value) in &values {
                state.set(&namespace, key, value);
            }
        }
        publish(&state, cx);
        while let Some(setting) = changes.next().await {
            if state.set(setting.namespace(), setting.key(), setting.value()) {
                publish(&state, cx);
            }
        }
        Ok(())
    }

    fn publish(state: &State, cx: &mut AsyncApp) {
        cx.update(|cx| {
            cx.set_global(state.look.clone());
            super::apply(cx);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Rgba {
        parse_hex(s).expect(s)
    }

    fn close(a: Rgba, b: Rgba) -> bool {
        let c = |x: f32, y: f32| (x - y).abs() < 0.01;
        c(a.r, b.r) && c(a.g, b.g) && c(a.b, b.b) && c(a.a, b.a)
    }

    /// A dark Mandara-like palette.
    fn mandara_dark() -> SystemPalette {
        let map: std::collections::HashMap<&str, &str> = [
            ("bg", "#1c1b22"),
            ("fg", "#e5e1e9"),
            ("panel", "#17161d"),
            ("surface", "#24232b"),
            ("surface-raised", "#2d2c35"),
            ("titlebar", "#201f27"),
            ("border", "#ffffff1f"),
            ("accent", "#c9bfff"),
            ("accent-fg", "#30285f"),
            ("success", "#7bd88f"),
            ("warning", "#f0c674"),
            ("error", "#ffb4ab"),
        ]
        .into();
        parse_palette(|k| map.get(k).map(|v| v.to_string())).expect("palette")
    }

    #[test]
    fn hex_with_and_without_alpha() {
        assert!(close(hex("#ff8000"), rgb(1.0, 128.0 / 255.0, 0.0)));
        let c = hex("#00000080");
        assert!((c.a - 128.0 / 255.0).abs() < 1e-6);
        for bad in ["ff8000", "#ff80", "#gg0000", "#ff800", "", "#ff8000é"] {
            assert!(parse_hex(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn palette_needs_bg_and_fg() {
        let only = |k: &'static str| move |q: &str| (q == k).then(|| "#112233".to_owned());
        assert!(parse_palette(only("bg")).is_none());
        let p = mandara_dark();
        assert!(close(p.accent.unwrap(), hex("#c9bfff")));
        assert!(close(p.border.unwrap(), hex("#ffffff1f")));
    }

    #[test]
    fn scheme_accent_and_fonts() {
        assert_eq!(parse_scheme(1), Some(true));
        assert_eq!(parse_scheme(2), Some(false));
        assert_eq!(parse_scheme(0), None);
        assert!(parse_accent(0.2, 0.4, 0.6).is_some());
        assert!(parse_accent(-1.0, 0.4, 0.6).is_none());
        assert_eq!(
            parse_family("Inter Variable 11").as_deref(),
            Some("Inter Variable")
        );
        assert_eq!(parse_family("Cantarell 11.5").as_deref(), Some("Cantarell"));
        assert_eq!(
            parse_family("JetBrains Mono").as_deref(),
            Some("JetBrains Mono")
        );
        assert_eq!(parse_family("Iosevka 2").as_deref(), Some("Iosevka"));
        assert_eq!(parse_family("  "), None);
    }

    #[test]
    fn oklab_round_trips_and_mixes() {
        let c = hex("#5e6ad2");
        assert!(close(from_oklab(to_oklab(c), 1.0), c));
        let (black, white) = (rgb(0.0, 0.0, 0.0), rgb(1.0, 1.0, 1.0));
        assert!(close(mix(black, white, 0.0), black));
        assert!(close(mix(black, white, 1.0), white));
        let mid = mix(black, white, 0.5);
        assert!(
            mid.r > 0.3 && mid.r < 0.5,
            "Oklab midpoint is darker than sRGB's: {mid:?}"
        );
    }

    #[test]
    fn palette_maps_onto_the_roles() {
        let p = mandara_dark();
        let t = resolve(
            None,
            &SystemLook {
                palette: Some(p),
                ..Default::default()
            },
        );
        assert!(t.dark);
        assert!(close(t.bg, hex("#1c1b22")));
        assert!(close(t.panel, hex("#17161d")));
        assert!(close(t.surface, hex("#24232b")));
        assert!(close(t.surface_2, hex("#2d2c35")));
        assert!(close(t.titlebar, hex("#201f27")));
        assert!(close(t.accent, hex("#c9bfff")));
        assert!(close(t.accent_on, hex("#30285f")));
        assert!(close(t.success, hex("#7bd88f")));
        assert!(close(t.warn, hex("#f0c674")));
        assert!(close(t.danger, hex("#ffb4ab")));
        assert!(close(t.fg, hex("#e5e1e9")));
        // Text steps fade from fg towards bg and stay readable.
        assert!(contrast(t.fg, t.bg) > contrast(t.fg_2, t.bg));
        assert!(contrast(t.fg_2, t.bg) > contrast(t.muted, t.bg));
        assert!(contrast(t.fg_2, t.bg) >= 4.5 && contrast(t.accent_fg, t.panel) >= 4.5);
        assert!(contrast(t.accent_on, t.accent) >= 3.0);
        // Tints keep the built-in alphas.
        assert_eq!(t.accent_tint.a, Theme::dark().accent_tint.a);
    }

    #[test]
    fn a_light_palette_selects_the_light_scheme_and_derives_missing_roles() {
        let p = SystemPalette {
            bg: hex("#fbf8ff"),
            fg: hex("#1b1b21"),
            ..Default::default()
        };
        let look = SystemLook {
            dark: Some(true),
            palette: Some(p),
            ..Default::default()
        };
        let t = resolve(None, &look);
        assert!(!t.dark, "the palette's background decides, not the scheme");
        assert!(close(t.bg, p.bg));
        assert!(contrast(t.muted, t.bg) >= 3.0);
        assert!(contrast(t.syn_name, t.panel) >= 4.5);
        // No palette accent, no portal accent: the built-in one.
        assert!(close(t.accent, Theme::light().accent));
    }

    #[test]
    fn a_translucent_palette_background_is_flattened() {
        let p = SystemPalette {
            bg: hex("#10101080"),
            fg: hex("#ffffff"),
            ..Default::default()
        };
        let t = resolve(
            None,
            &SystemLook {
                palette: Some(p),
                ..Default::default()
            },
        );
        assert_eq!(t.bg.a, 1.0);
        assert_eq!(t.fg.a, 1.0);
    }

    #[test]
    fn accent_alone_recolours_only_the_accent_roles() {
        let accent = hex("#e91e63");
        let look = SystemLook {
            dark: Some(false),
            accent: Some(accent),
            ..Default::default()
        };
        let t = resolve(None, &look);
        let base = Theme::light();
        assert!(close(t.accent, accent));
        assert!(contrast(t.accent_fg, base.panel) >= 4.5);
        assert!(contrast(t.accent_on, t.accent) >= 3.0);
        assert_eq!(t.bg, base.bg);
        assert_eq!(t.surface, base.surface);
        assert_eq!(t.success, base.success);
    }

    #[test]
    fn explicit_choice_and_no_information_use_the_built_in_themes() {
        let look = SystemLook {
            dark: Some(false),
            accent: Some(hex("#e91e63")),
            palette: Some(mandara_dark()),
            ..Default::default()
        };
        let t = resolve(Some(false), &look);
        assert_eq!(t.bg, Theme::light().bg);
        assert_eq!(t.accent, Theme::light().accent);
        let t = resolve(Some(true), &look);
        assert_eq!(t.bg, Theme::dark().bg);
        let t = resolve(None, &SystemLook::default());
        assert_eq!(t.bg, Theme::dark().bg);
        let t = resolve(
            None,
            &SystemLook {
                dark: Some(false),
                ..Default::default()
            },
        );
        assert_eq!(t.bg, Theme::light().bg);
    }

    #[test]
    fn monospace_advance_must_match_the_bundled_font() {
        assert!(advance_fits(0.6));
        assert!(advance_fits(0.602));
        assert!(!advance_fits(0.55));
        assert!(!advance_fits(0.5));
    }
}
