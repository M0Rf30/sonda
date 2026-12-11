# sonda Design System

> Category: Developer Tools
> Disassembler, decompiler (Kuna) and debugger on gpui. Derived from OpenDesign's `linear-app` package: dark-native, luminance-stepped surfaces, whisper borders, one indigo-violet accent. The chrome is achromatic; colour belongs to the code and to debugger state.

## 1. Visual Theme & Atmosphere

A precision instrument for reading machine code for hours. IDA's information architecture (listing as the source of truth, names everywhere, xrefs one key away) in Linear's visual language: near-black panels separated by luminance steps and 1px translucent borders, not boxes and shadows.

- **Mood:** professional, quiet, exact. Nothing moves unless the program state moved.
- **Density:** compact. A 1440×900 window shows ~38 listing lines next to ~38 pseudocode lines, with the function list and a side panel open.
- **The one move:** the code skeleton is achromatic. Mnemonics, keywords and punctuation are grey; only things you can *act on* carry hue (names, imports, numbers, strings, types, locals). The eye lands on data and references, not on syntax.
- **Signature detail:** linked lines. Hovering a pseudocode line tints the instructions it came from (Kuna `line_mappings`) in the listing, and the other way round; the overview band always shows where those instructions sit in the whole address space.
- **Prior art:** IDA Pro (layout, keymap, overview band), Binary Ninja (linked views), x64dbg (debugger panes), ceasta (one window, nothing floating), Linear (visual language), Zed (gpui chrome).

## 2. Color Palette & Roles

Tokens live in `tokens.css`; both themes define the same roles. Values below are the dark theme.

### Surfaces (deepest first)
| Token | Dark | Role |
|---|---|---|
| `--bg` | `#08090a` | Window canvas, gaps between panels |
| `--panel` | `#0f1011` | Panel bodies: listing, pseudocode, lists |
| `--surface` | `#16171a` | Panel headers, toolbars, inputs, status bar |
| `--surface-2` | `#1d1e21` | Row hover, menus, popovers |
| `--surface-3` | `#26272b` | Pressed, selection when the panel is unfocused |
| `--titlebar` | `--surface` | Title bar background |

### Text
| Token | Dark | Role |
|---|---|---|
| `--fg` | `#f7f8f8` | Primary text, flow mnemonics, pseudocode keywords |
| `--fg-2` | `#d0d6e0` | Body text, plain mnemonics |
| `--muted` | `#8a8f98` | Labels, comments, metadata |
| `--meta` | `#6c717a` | Addresses and bytes (mono ≥13px only), disabled |

### Accent: "where you are"
`--accent` `#5e6ad2` (fills), `--accent-fg` `#8a93ff` (text and icons), `--accent-tint` (selection, linked lines). The accent marks focus, the active tab, the cursor line, the current token, and at most one primary button. Never decoration, never a second accent.

### Semantic and debugger state
`--success` `#3fb950`, `--warn` `#e3b341`, `--danger` `#f0524f`. Debugger: `--pc` (amber, current instruction), `--bp` (red, breakpoints), `--changed` (orange, value changed since the last stop). The current instruction is the only amber thing on screen during a session.

### Code syntax roles
| Token | Dark | Applies to |
|---|---|---|
| `--syn-text` | `--fg-2` | Plain mnemonics, operators, punctuation |
| `--syn-flow` | `--fg`, weight 510 | `call`, `jmp`, `jcc`, `ret` |
| `--syn-keyword` | `--fg`, weight 590 | `if`, `while`, `return`, `break` |
| `--syn-register` | `#b4bccb` | Registers |
| `--syn-name` | `#79b8ff` | Functions, labels, globals |
| `--syn-import` | `#c39bff` | Imported symbols |
| `--syn-number` | `#6fd3b8` | Immediates, displacements, numeric literals |
| `--syn-string` | `#e8c37b` | String literals, string comments |
| `--syn-type` | `#8fcf9a` | C types |
| `--syn-local` | `#f0b4cf` | Locals and parameters in pseudocode |
| `--syn-comment` | `--muted` | `;` and `//` comments, xref notes |
| `--syn-addr` | `--meta` | Address and byte columns |
| `--syn-unknown` | `#f0883e` | Undefined bytes, unresolved jumps, decompiler warnings |

### Graph edges
Taken `--success`, fall-through `--danger`, unconditional `--edge-always` (blue), back edges `--warn`. Same as IDA, so muscle memory transfers.

### Overview band
Code `--band-code`, library code `--band-lib`, data `--band-data`, imports `--band-ext`, unexplored `--band-undef`. The viewport is a 1px `--fg` outline; the cursor is a 2px `--accent-fg` tick.

## 3. Typography Rules

- **UI:** Inter Variable with `"cv01", "ss03"`. Weights 400 / 510 / 590 only; 510 is the default emphasis.
- **Code:** JetBrains Mono (OFL, shipped inside the binary), ligatures off, slashed zero, tabular by nature. Berkeley Mono (linear-app's choice) is commercial, so it is not used.

| Role | Font | Size | Weight | Notes |
|---|---|---|---|---|
| Wordmark (start screen) | Inter | 28px | 590 | letter-spacing −0.6px |
| Section heading (start, dialogs) | Inter | 20px / 15px | 510 | −0.2px |
| UI default | Inter | 13px | 400 | dialogs, inspector |
| Panel lists, menus, buttons | Inter | 12px | 400 / 510 | |
| Column headers, status bar | Inter | 11px | 510 | `--muted` |
| Overline labels, badges | Inter | 10px | 510 | uppercase, +0.4px |
| Code | JetBrains Mono | 13px | 400 / 510 | 20px row; user-scalable with ctrl +/− (11–20px) |

Numbers in UI tables (sizes, counts, offsets) use `font-variant-numeric: tabular-nums`.

## 4. Component Stylings

### Window chrome
Client-side title bar (40px, `--titlebar`, which is `--surface` unless the system palette says otherwise): app mark, open-file tabs, menu, then window controls. Toolbar (34px) with grouped icon buttons: navigation (back/forward), view (listing/graph/pseudocode/hex), debugger (run, pause, step into/over/out, run to cursor), then a search field that opens the command palette. Under the toolbar the overview band (10px), full width.

### Panels
Body `--panel`; header 28px `--surface` with tabs; 1px `--border-soft` separators; 4px drag handles that show `--border-strong` on hover. No rounded panels; the window is a grid.

### Tabs
12px weight 510, `--muted`; active tab `--fg` with a 2px `--accent` bar at the bottom. Close button only on hover or when the tab is active.

### Buttons
- **Icon button** (toolbar): 26×26, transparent, radius 6px, icon 16px 1.5px stroke `currentColor`, hover `--surface-2`, pressed `--surface-3`, toggled-on `--accent-tint` with `--accent-fg` icon. Tooltip shows the name and the key.
- **Ghost button:** `rgba(255,255,255,0.02)` bg, 1px `--border`, radius 6px, 12px 510.
- **Primary button:** `--accent` bg, `--accent-on` text. One per dialog at most.
- **Danger button:** ghost with `--danger` text; filled `--danger` only for irreversible actions.

### Inputs
28px high, `--surface` bg, 1px `--border`, radius 6px; focus: `--focus-ring`. Mono inputs for addresses, expressions, types.

### Lists and tables
24px rows, 12px text; hover `--surface-2`; selection `--accent-tint-2` when focused, `--surface-3` when not. Column headers 11px 510 `--muted`, sortable with a chevron.

### Code views
- **Listing line anatomy:** gutter (14px: breakpoint dot / pc arrow) · segment:address (`--syn-addr`) · optional bytes (`--syn-addr`, off by default) · label lines above (`--syn-name`, followed by `:`) · mnemonic column at 8ch · operands · comment column right of operands (`; …` in `--syn-comment`, xrefs as `; XREF: main+0x2c ↑`).
- **Function header:** a full-width block above the entry: `; ===== sub_1380 =====`, prototype, frame size, xref count, in `--syn-comment`.
- **Pseudocode:** same row height, 2-space indent guides as 1px `--border-soft` lines, Kuna's storage comments (`// rax | stack - 0x28`) in `--syn-comment`.
- **Cursor line:** `--surface-2` bg. **Linked lines:** `--accent-tint` bg plus a 2px `--accent-fg` bar in the gutter. **Current token:** every occurrence gets a 1px `--accent-fg` underline-box.
- **PC line:** `--pc-tint` bg, amber `▶` in the gutter. **Breakpoint:** `--bp` dot, `--bp-tint` bg. Disabled breakpoint: hollow dot.

### Graph nodes
Basic block = `--panel` box, 1px `--border`, radius 4px, header strip with the block label (`loc_12b0`). Entry block: 2px `--accent-fg` top border. Edges 1.5px orthogonal, arrowheads 6px, colours from §2.

### Popovers, menus, palette, dialogs
`--surface-2` bg, radius 8px (menus) / 12px (palette, dialogs), `--elev-popover`. Backdrop `--overlay` only for modal dialogs; the palette does not dim the window. Menu items 26px, shortcut right-aligned as `kbd`.

### kbd
10px Inter 510, `--muted`, 1px `--border`, radius 4px, padding 0 4px, bg `--surface`.

### Badges
10px 510 uppercase, radius 4px, tinted bg of the semantic colour with the solid colour as text: `LIB`, `THUNK`, `IMPORT`, `NORET`, `AI`.

### Icons
Monoline, 16px grid, 1.5px stroke, `currentColor`, square caps. Lucide-compatible shapes; no emoji anywhere.

## 5. Layout Principles

The default layout (1440×900):

| Region | Size | Content |
|---|---|---|
| Title bar + toolbar + band | 40 + 34 + 10px | |
| Left | 240px (160–480) | Functions (filter, kind badges, size), Names, Segments |
| Center | flexible | Tabs: Listing · Pseudocode · Graph · Hex; Shift+F5 splits listing ‖ pseudocode |
| Right | 300px (220–520), collapsible | Xrefs · Strings · Imports · Exports · Info; in a debug session: Registers above Stack |
| Bottom | 180px (0–50%), collapsible | Output · Lua · Breakpoints · Call stack · Memory map |
| Status bar | 24px | cursor address, function+offset, section, analysis/Kuna state, debugger state |

- 4px base grid; 8px between controls; 12px dialog padding inside sections, 16px around.
- No free-floating windows. Every panel lives in this grid and can be hidden.
- Minimum window 1024×640: the right panel collapses to a tab rail first, then the bottom panel.

## 6. Depth & Elevation

| Level | Treatment | Use |
|---|---|---|
| 0 | `--bg` | Canvas |
| 1 | `--panel` + `--border-soft` separators | Panels |
| 2 | `--surface` | Headers, toolbars, inputs |
| 3 | `--surface-2` + `--elev-popover` | Menus, popovers, palette, dialogs |

Depth comes from luminance, not shadow. Shadows appear only on level 3.

## 7. Do's and Don'ts

### Do
- Keep the listing the source of truth: every pseudocode line, graph node, xref, string and register value navigates to an address.
- Show names instead of addresses everywhere a name exists.
- Put a keyboard shortcut on every action and show it in tooltips, menus and the palette.
- Show all five states (loading, empty, error, populated, edge) for every list and view. Kuna running is a loading state of the pseudocode view, not a spinner over the window.
- Use real data in mockups (this package's mockups come from a real binary, real Kuna output and a real gdb stop).

### Don't
- Don't colour the chrome. No coloured panels, headers or gradients.
- Don't use more than one accent use per region beyond focus and selection.
- Don't animate code views: scrolling, navigation and stepping are instant. Motion is for popovers (160ms fade+2px) and hover (90ms).
- Don't use pure white or pure black text.
- Don't use rounded cards with a coloured left border, emoji, or invented numbers.
- Don't truncate addresses; truncate names in the middle (`std::…::parse_key`).

## 8. Responsive Behavior

Desktop application; no breakpoints in the web sense.

| Window width | Behavior |
|---|---|
| ≥ 1280px | Full layout |
| 1024–1279px | Right panel collapses to a 28px tab rail; opens as an overlay |
| < 1024px | Not supported (minimum size) |

Code font scales 11–20px with ctrl +/−; the UI font follows the OS text scale. HiDPI through gpui's scale factor.

## 9. Agent Prompt Guide

### Quick reference
- Canvas `--bg`, panels `--panel`, headers `--surface`, hover `--surface-2`.
- Text `--fg` / `--fg-2`, labels `--muted`, addresses `--meta`.
- Accent: focus, active tab, selection, one primary button. Nothing else.
- Code colours: only names, imports, numbers, strings, types, locals carry hue.
- Debugger: amber = PC, red = breakpoint, orange = changed.

### Example prompts
- "Listing row: 20px, JetBrains Mono 13px. Gutter 14px, address `--syn-addr` `.text:0000000000001380`, mnemonic at column 8ch in `--syn-text`, `call` in `--syn-flow` weight 510, target `sub_1280` in `--syn-name`, comment `; XREF` in `--syn-comment`."
- "Command palette: 640px wide, `--surface-2`, radius 12px, `--elev-popover`, input 15px Inter, results 26px rows with a kind badge, the name, the address in mono `--meta`, and the shortcut as kbd on the right."

### gpui mapping
Implemented in `crates/sonda-gpui/src/theme.rs`. Each colour custom property becomes a field of the `Theme` struct (`--syn-name` → `theme.syn_name: Rgba`), set as a gpui global and read with `cx.theme()`. Px metrics live in `theme::metric` (`--row-code` → `metric::ROW_CODE`), weights in `theme::weight`, and `--mono-features` in the `.mono()` style helper. `cargo test` parses this package's `tokens.css` and fails when a colour or metric differs from the Rust values, so change both together. Rows map to `uniform_list` item heights (`--row-code`, `--row-list`). Inter and JetBrains Mono are embedded with `cx.text_system().add_fonts` (`crates/sonda-gpui/assets/fonts`, OFL).
