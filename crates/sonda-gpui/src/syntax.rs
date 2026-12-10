//! Syntax roles for listing operands and Kuna pseudocode (DESIGN.md §2, code roles).

use std::ops::Range;

use gpui::{HighlightStyle, Hsla, Rgba};

use crate::theme::{Theme, weight};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Text,
    Flow,
    Keyword,
    Register,
    Name,
    Import,
    Number,
    String,
    Type,
    Local,
    Comment,
    Addr,
}

impl Role {
    pub fn color(self, t: &Theme) -> Rgba {
        match self {
            Role::Text => t.syn_text,
            Role::Flow => t.syn_flow,
            Role::Keyword => t.syn_keyword,
            Role::Register => t.syn_register,
            Role::Name => t.syn_name,
            Role::Import => t.syn_import,
            Role::Number => t.syn_number,
            Role::String => t.syn_string,
            Role::Type => t.syn_type,
            Role::Local => t.syn_local,
            Role::Comment => t.syn_comment,
            Role::Addr => t.syn_addr,
        }
    }

    pub fn style(self, t: &Theme) -> HighlightStyle {
        HighlightStyle {
            color: Some(Hsla::from(self.color(t))),
            font_weight: match self {
                Role::Flow => Some(weight::MEDIUM),
                Role::Keyword => Some(weight::STRONG),
                _ => None,
            },
            ..Default::default()
        }
    }
}

pub type Spans = Vec<(Range<usize>, Role)>;

/// call / jmp / jcc / ret / loop: the instructions that move control.
pub fn is_flow(mnemonic: &str) -> bool {
    matches!(mnemonic, "call" | "ret" | "jmp" | "loop" | "syscall")
        || (mnemonic.starts_with('j') && mnemonic.len() <= 4)
}

fn is_register(word: &str) -> bool {
    const BASE: &[&str] = &[
        "ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "ip", "al", "bl", "cl", "dl", "ah", "bh",
        "ch", "dh", "sil", "dil", "bpl", "spl",
    ];
    let w = word.trim_start_matches(['r', 'e']);
    BASE.contains(&word)
        || ((word.starts_with('r') || word.starts_with('e')) && BASE.contains(&w))
        || word.strip_prefix('r').is_some_and(|n| {
            let n = n.trim_end_matches(['d', 'w', 'b']);
            matches!(n.parse::<u8>(), Ok(8..=15))
        })
        || word
            .strip_prefix("xmm")
            .or_else(|| word.strip_prefix("ymm"))
            .is_some_and(|n| n.parse::<u8>().is_ok())
        || matches!(word, "cs" | "ds" | "es" | "fs" | "gs" | "ss")
        || is_a64_register(word)
}

/// AArch64: `x0`–`x30`, `w0`–`w30`, SIMD `v`/`q`/`d`/`s`/`h`/`b` 0–31, and the named ones.
fn is_a64_register(word: &str) -> bool {
    matches!(word, "sp" | "wsp" | "xzr" | "wzr" | "lr" | "fp" | "nzcv")
        || word
            .strip_prefix(['x', 'w', 'v', 'q', 'd', 's', 'h', 'b'])
            .is_some_and(|n| !n.starts_with('0') || n == "0")
            && word[1..].parse::<u8>().is_ok_and(|n| n <= 31)
}

/// Decimal or `0x` hex, with an optional C `U`/`L` suffix.
fn is_number(word: &str) -> bool {
    let w = word.trim_end_matches(['U', 'L', 'u', 'l']);
    match w.strip_prefix("0x") {
        Some(h) => !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()),
        None => !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// Splits `s` into identifier-like words and single other bytes, calling `f(range, word)`
/// for each word.
fn words(s: &str, mut f: impl FnMut(Range<usize>, &str)) {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_alphanumeric() || b[i] == b'_' {
            let start = i;
            // `@` keeps GOT slot names (`setlocale@got`) whole.
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'@') {
                i += 1;
            }
            f(start..i, &s[start..i]);
        } else {
            i += 1;
        }
    }
}

/// Operand spans, offset by `base`. `symbol` classifies names (functions, imports, labels).
pub fn operands(ops: &str, base: usize, symbol: &impl Fn(&str) -> Option<Role>, out: &mut Spans) {
    words(ops, |r, w| {
        let role = if is_register(w) {
            Role::Register
        } else if is_number(w) {
            Role::Number
        } else if let Some(role) = symbol(w) {
            role
        } else {
            return; // PTR, QWORD …: plain text
        };
        out.push((r.start + base..r.end + base, role));
    });
}

const KEYWORDS: &[&str] = &[
    "if", "else", "while", "for", "do", "return", "break", "continue", "goto", "switch", "case",
    "default", "true", "false", "sizeof",
];
const TYPES: &[&str] = &[
    "void", "char", "short", "int", "long", "unsigned", "signed", "float", "double", "bool",
    "const", "struct", "union", "enum", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t",
    "int16_t", "int32_t", "int64_t", "size_t",
];

/// Spans of one pseudocode line.
pub fn pseudocode(line: &str, symbol: &impl Fn(&str) -> Option<Role>) -> Spans {
    let mut out = Spans::new();
    let (code, comment) = match line.find("//") {
        Some(i) => (&line[..i], Some(i)),
        None => (line, None),
    };
    // Strings first, so words inside them aren't classified.
    let mut strings: Vec<Range<usize>> = Vec::new();
    let mut open = None;
    for (i, c) in code.char_indices() {
        if c == '"' && !code[..i].ends_with('\\') {
            match open.take() {
                Some(s) => strings.push(s..i + 1),
                None => open = Some(i),
            }
        }
    }
    words(code, |r, w| {
        if strings.iter().any(|s| s.contains(&r.start)) {
            return;
        }
        let local =
            w.len() > 1 && w.starts_with(['a', 'v']) && w[1..].bytes().all(|b| b.is_ascii_digit());
        let role = if KEYWORDS.contains(&w) {
            Role::Keyword
        } else if TYPES.contains(&w) {
            Role::Type
        } else if is_number(w) {
            Role::Number
        } else if local {
            Role::Local
        } else if let Some(role) = symbol(w) {
            role
        } else {
            return;
        };
        out.push((r, role));
    });
    out.extend(strings.into_iter().map(|r| (r, Role::String)));
    if let Some(i) = comment {
        out.push((i..line.len(), Role::Comment));
    }
    out.sort_by_key(|(r, _)| r.start);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a64_registers() {
        for r in ["x0", "w30", "sp", "xzr", "v31", "q0"] {
            assert!(is_register(r), "{r}");
        }
        for w in ["x32", "x01", "b", "bl", "str", "sub"] {
            assert!(!is_a64_register(w), "{w}");
        }
    }

    fn sym(w: &str) -> Option<Role> {
        match w {
            "sub_1280" => Some(Role::Name),
            "strlen" | "setlocale@got" => Some(Role::Import),
            _ => None,
        }
    }

    fn roles(spans: &Spans, s: &str) -> Vec<(String, Role)> {
        spans
            .iter()
            .map(|(r, role)| (s[r.clone()].to_owned(), *role))
            .collect()
    }

    #[test]
    fn operands_split_registers_numbers_and_names() {
        let ops = "rdi,QWORD PTR fs:0x28";
        let mut out = Spans::new();
        operands(ops, 0, &sym, &mut out);
        assert_eq!(
            roles(&out, ops),
            [
                ("rdi".into(), Role::Register),
                ("fs".into(), Role::Register),
                ("0x28".into(), Role::Number)
            ]
        );
        let mut out = Spans::new();
        operands("r12d,strlen", 0, &sym, &mut out);
        assert_eq!(
            roles(&out, "r12d,strlen"),
            [
                ("r12d".into(), Role::Register),
                ("strlen".into(), Role::Import)
            ]
        );
        let ops = "QWORD PTR [setlocale@got]";
        let mut out = Spans::new();
        operands(ops, 0, &sym, &mut out);
        assert_eq!(roles(&out, ops), [("setlocale@got".into(), Role::Import)]);
    }

    #[test]
    fn flow_mnemonics() {
        assert!(
            ["call", "ret", "jmp", "je", "jne", "jbe"]
                .iter()
                .all(|m| is_flow(m))
        );
        assert!(!["mov", "push", "test"].iter().any(|m| is_flow(m)));
    }

    #[test]
    fn pseudocode_roles_and_trailing_comment() {
        let line = "  unsigned int v1; // eax | esi";
        let spans = pseudocode(line, &sym);
        assert_eq!(
            roles(&spans, line),
            [
                ("unsigned".into(), Role::Type),
                ("int".into(), Role::Type),
                ("v1".into(), Role::Local),
                ("// eax | esi".into(), Role::Comment),
            ]
        );
        let line = "if (strlen(a0) != 0x13) return \"a0 x\";";
        let r = roles(&pseudocode(line, &sym), line);
        assert!(r.contains(&("strlen".into(), Role::Import)));
        assert!(r.contains(&("0x13".into(), Role::Number)));
        assert!(r.contains(&("\"a0 x\"".into(), Role::String)));
        assert_eq!(
            r.iter().filter(|(_, role)| *role == Role::Local).count(),
            1,
            "a0 inside the string is not a local"
        );
    }
}
