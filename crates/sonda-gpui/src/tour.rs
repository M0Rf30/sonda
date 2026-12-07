//! The interactive walkthrough (F1, and on first launch): each step points at a panel, says
//! what to do, and completes itself when the workbench reports that action.

use std::collections::HashSet;
use std::path::PathBuf;

/// Panels a step can point at.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Panel {
    None,
    Functions,
    Listing,
    Pseudocode,
    Status,
}

/// Things the user does that steps wait for; the workbench records them as they happen.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Did {
    OpenFunction,
    MoveCursor,
    ClickLine,
    Graph,
    PaletteGoto,
    Emulate,
    Patch,
    Breakpoint,
    DebugStop,
    Match,
    Zoom,
}

pub struct Step {
    pub title: &'static str,
    pub body: &'static str,
    pub panel: Panel,
    /// `None`: an explanation, advanced with Next.
    pub wait: Option<Did>,
}

pub const STEPS: &[Step] = &[
    Step {
        title: "Welcome to sonda",
        body: "A disassembler, decompiler, emulator and debugger in one window. This tour has you try each part on the open binary; every step moves on by itself once you do what it asks. Next skips a step, Esc closes the tour, F1 brings it back.",
        panel: Panel::None,
        wait: None,
    },
    Step {
        title: "Functions",
        body: "Every function sonda found: entry points, init/fini arrays, main, direct call targets and PLT imports. Badges say what a name is: IMP for imports, DBG or WARP when a name came from debug info or signatures. Click another function.",
        panel: Panel::Functions,
        wait: Some(Did::OpenFunction),
    },
    Step {
        title: "Listing",
        body: "The disassembly, with labels and names resolved. Move the cursor with the Down and Up keys, or click an instruction.",
        panel: Panel::Listing,
        wait: Some(Did::MoveCursor),
    },
    Step {
        title: "Pseudocode, linked",
        body: "Kuna decompiles in the background. Its line mappings link both ways: the instructions of a line light up when you click it, and the line lights up when you select an instruction. Click a statement in the body (an assignment, call or if); declarations and braces have no instructions.",
        panel: Panel::Pseudocode,
        wait: Some(Did::ClickLine),
    },
    Step {
        title: "Graph",
        body: "Press Space for the control-flow graph: green edges are taken branches, red fall-throughs, blue unconditional jumps, amber loops back. Space again returns to the listing; H shows the raw bytes, with the selected instruction and patches marked.",
        panel: Panel::Listing,
        wait: Some(Did::Graph),
    },
    Step {
        title: "Command palette",
        body: "Ctrl P finds commands, functions and addresses. Open it, type part of a function name (or an address like 1400) and press Enter to jump there.",
        panel: Panel::None,
        wait: Some(Did::PaletteGoto),
    },
    Step {
        title: "Emulate",
        body: "E runs the current function in an emulator without running the program. Pointer arguments get empty buffers; Shift E lets you type them. Executed rows get a dot, register values appear inline, and strings the function wrote are listed below. Press E (on the licchk sample, sub_1400 decrypts a string).",
        panel: Panel::Listing,
        wait: Some(Did::Emulate),
    },
    Step {
        title: "Patch",
        body: "A assembles over the selected instruction; sonda re-analyses, re-decompiles and can re-emulate the patched code. Ctrl S saves <file>.patched. Try A, type an instruction such as `xor eax,eax` (or `mov w0, #0` on ARM64) and press Enter, or press Next to skip.",
        panel: Panel::Listing,
        wait: Some(Did::Patch),
    },
    Step {
        title: "Breakpoint",
        body: "The debugger runs the real program under ptrace. Put the cursor on an instruction and press F9 to set a breakpoint.",
        panel: Panel::Listing,
        wait: Some(Did::Breakpoint),
    },
    Step {
        title: "Debug",
        body: "Ctrl F5 asks for program arguments and runs (F5 runs without asking, or continues). When the breakpoint hits, the Debug tab shows registers, stack, backtrace and output; F10 and F11 step, Shift F11 steps out, Shift F5 stops. Ctrl Shift E does the same inside the emulator, from the current function's entry, without running the program. Run either until it stops.",
        panel: Panel::Pseudocode,
        wait: Some(Did::DebugStop),
    },
    Step {
        title: "Match",
        body: "M opens matching decompilation: sonda writes the function's pseudocode to a .c file you edit in any editor, recompiles on save, diffs against the original with objdiff and checks equivalence by emulation. Press M (and M again to close).",
        panel: Panel::Pseudocode,
        wait: Some(Did::Match),
    },
    Step {
        title: "Scale",
        body: "Ctrl = and Ctrl - zoom the whole interface, Ctrl 0 resets; SONDA_SCALE sets the starting size. Zoom once.",
        panel: Panel::Status,
        wait: Some(Did::Zoom),
    },
    Step {
        title: "That's the tour",
        body: "Also worth knowing: Ctrl Shift W exports WARP signatures of named functions, Ctrl Shift T switches theme, and the palette lists every command with its shortcut. F1 reopens this tour.",
        panel: Panel::None,
        wait: None,
    },
];

pub struct Tour {
    pub step: usize,
    /// Actions seen since the current step began.
    seen: HashSet<Did>,
}

impl Tour {
    pub fn new() -> Self {
        Self { step: 0, seen: HashSet::new() }
    }

    pub fn current(&self) -> &'static Step {
        &STEPS[self.step]
    }

    /// Records `did`; returns whether that completed the current step (and moved on).
    pub fn saw(&mut self, did: Did) -> bool {
        self.seen.insert(did);
        if self.current().wait == Some(did) && self.step + 1 < STEPS.len() {
            self.go(self.step + 1);
            return true;
        }
        false
    }

    pub fn next(&mut self) -> bool {
        if self.step + 1 < STEPS.len() {
            self.go(self.step + 1);
            true
        } else {
            false
        }
    }

    pub fn back(&mut self) {
        self.go(self.step.saturating_sub(1));
    }

    fn go(&mut self, step: usize) {
        self.step = step;
        self.seen.clear();
    }
}

/// Marker that the tour was finished or dismissed once, so it doesn't open by itself again.
fn marker() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("sonda/tour-done"))
}

pub fn first_launch() -> bool {
    marker().is_some_and(|m| !m.exists())
}

pub fn mark_done() {
    if let Some(m) = marker() {
        if let Some(dir) = m.parent() {
            std::fs::create_dir_all(dir).ok();
        }
        std::fs::write(m, "").ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_advance_only_on_their_own_action() {
        let mut t = Tour::new();
        assert!(!t.saw(Did::OpenFunction), "the welcome step waits for Next");
        assert!(t.next());
        assert!(!t.saw(Did::Emulate));
        assert!(t.saw(Did::OpenFunction));
        assert_eq!(t.current().wait, Some(Did::MoveCursor));
        t.back();
        assert_eq!(t.current().wait, Some(Did::OpenFunction));
    }

    #[test]
    fn last_step_stays() {
        let mut t = Tour::new();
        while t.next() {}
        assert_eq!(t.step, STEPS.len() - 1);
        assert!(!t.next());
    }
}
