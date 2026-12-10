//! Control-flow graphs: basic blocks per function, jump-table resolution and a layered
//! (Sugiyama-style) graph layout for the UI.
//!
//! Blocks start at the function start, at every in-function branch or jump target and after
//! every branch, jump, `ret`, `ud2`/`int3` and call to a function that never returns. Edges to
//! other functions (tail jumps) are not recorded; the jump is still an [`Xref`](crate::Xref).
//! Unreachable blocks are kept and marked, except for the alignment padding that trails the
//! last reachable block (and the edges that lead into it).
//!
//! On x86-64, indirect jumps are resolved when they match the position-independent switch idiom
//! of GCC and Clang (AArch64 indirect jumps end their block with no successors):
//!
//! ```text
//! cmp   idx, N ; ja default
//! lea   rX, [rip + table]
//! movsxd rY, DWORD PTR [rX + rZ*4]
//! add   rY, rX
//! jmp   rY
//! ```

use std::collections::BTreeSet;
use std::ops::Range;

use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::analysis::Function;
use crate::binary::Binary;
use crate::disasm::{self, Decoded, Flow, Raw};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeKind {
    /// The branch is taken (conditional jumps).
    Taken,
    /// Control falls into the next block: the not-taken side of a branch, or a block that ends
    /// because the next one is a jump target.
    FallThrough,
    /// Unconditional direct jump.
    Jump,
    /// One target of a resolved jump table.
    Switch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Edge {
    /// Start address of the target block.
    pub to: u64,
    pub kind: EdgeKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub start: u64,
    /// Address after the last instruction.
    pub end: u64,
    /// Indices into [`Function::insns`].
    pub insns: Range<usize>,
    pub succs: Vec<Edge>,
    /// Whether control can reach the block from the function's entry.
    pub reachable: bool,
}

impl Block {
    pub fn contains(&self, addr: u64) -> bool {
        (self.start..self.end).contains(&addr)
    }
}

/// Blocks of one function and the jump tables found in it.
pub(crate) struct Built {
    pub blocks: Vec<Block>,
    /// `(address of the indirect jump, sorted distinct targets)`.
    pub switches: Vec<(u64, Vec<u64>)>,
}

/// How far back from an indirect jump the idiom's instructions are searched for.
const IDIOM_WINDOW: usize = 48;
/// Larger tables are taken for a misdetection.
const MAX_CASES: u64 = 1 << 16;

/// Splits a function, given as its decoded instructions, into blocks.
pub(crate) fn build(bin: &Binary, insns: &[Decoded], noreturn: &BTreeSet<u64>) -> Built {
    let n = insns.len();
    if n == 0 {
        return Built {
            blocks: Vec::new(),
            switches: Vec::new(),
        };
    }
    let ix_of = |a: u64| insns.binary_search_by_key(&a, |i| i.ip).ok();
    let flows: Vec<Flow> = insns.iter().map(|i| i.flow).collect();
    let ends_noreturn = |ix: usize| match flows[ix] {
        Flow::Call(t) => t
            .or(insns[ix].mem_ref)
            .is_some_and(|a| noreturn.contains(&a)),
        _ => false,
    };

    let lo = insns[0].ip;
    let hi = insns[n - 1].next_ip();
    let mut switches = Vec::new();
    let mut leader = vec![false; n];
    leader[0] = true;
    for (ix, &flow) in flows.iter().enumerate() {
        let mut ends = true;
        match flow {
            Flow::Branch(t) | Flow::Jump(Some(t)) => {
                if let Some(t) = ix_of(t) {
                    leader[t] = true;
                }
            }
            Flow::Jump(None) => {
                if let Some(targets) = jump_table(bin, insns, ix, lo, hi) {
                    for &t in &targets {
                        leader[ix_of(t).expect("validated by jump_table")] = true;
                    }
                    switches.push((insns[ix].ip, targets));
                }
            }
            Flow::Return | Flow::Stop => {}
            Flow::Call(_) => ends = ends_noreturn(ix),
            Flow::Next => ends = false,
        }
        if ends && ix + 1 < n {
            leader[ix + 1] = true;
        }
    }

    let starts: Vec<usize> = (0..n).filter(|&ix| leader[ix]).collect();
    let mut blocks: Vec<Block> = starts
        .iter()
        .enumerate()
        .map(|(b, &first)| {
            let next = starts.get(b + 1).copied().unwrap_or(n);
            let last = next - 1;
            let fall = || {
                (next < n).then(|| Edge {
                    to: insns[next].ip,
                    kind: EdgeKind::FallThrough,
                })
            };
            let to = |t: u64, kind| ix_of(t).map(|_| Edge { to: t, kind });
            let mut succs = Vec::new();
            match flows[last] {
                Flow::Branch(t) => {
                    succs.extend(to(t, EdgeKind::Taken));
                    succs.extend(fall());
                }
                Flow::Jump(Some(t)) => succs.extend(to(t, EdgeKind::Jump)),
                Flow::Jump(None) => {
                    let table = switches.iter().find(|(a, _)| *a == insns[last].ip);
                    succs.extend(table.into_iter().flat_map(|(_, ts)| ts).map(|&t| Edge {
                        to: t,
                        kind: EdgeKind::Switch,
                    }));
                }
                Flow::Return | Flow::Stop => {}
                Flow::Call(_) if ends_noreturn(last) => {}
                Flow::Call(_) | Flow::Next => succs.extend(fall()),
            }
            Block {
                start: insns[first].ip,
                end: insns[last].next_ip(),
                insns: first..next,
                succs,
                reachable: false,
            }
        })
        .collect();

    // Reachability from the entry.
    let mut work = vec![0usize];
    blocks[0].reachable = true;
    while let Some(b) = work.pop() {
        for e in 0..blocks[b].succs.len() {
            let to = blocks[b].succs[e].to;
            let t = blocks
                .binary_search_by_key(&to, |x| x.start)
                .expect("edges end at block starts");
            if !blocks[t].reachable {
                blocks[t].reachable = true;
                work.push(t);
            }
        }
    }

    // Alignment padding after the last reachable block is not part of the graph.
    while let Some(last) = blocks.last() {
        if last.reachable || !insns[last.insns.clone()].iter().all(is_padding) {
            break;
        }
        blocks.pop();
    }
    // Dead code just before the padding can still branch or fall into it.
    let ends = blocks.last().map_or(0, |b| b.end);
    for b in &mut blocks {
        b.succs.retain(|e| e.to < ends);
    }
    Built { blocks, switches }
}

fn is_padding(d: &Decoded) -> bool {
    match &d.raw {
        Raw::X86(i) => match i.mnemonic() {
            Mnemonic::Nop | Mnemonic::Int3 => true,
            Mnemonic::Xchg => {
                i.op0_kind() == OpKind::Register
                    && i.op1_kind() == OpKind::Register
                    && i.op0_register() == i.op1_register()
            }
            _ => false,
        },
        Raw::A64(word) => *word == A64_NOP,
    }
}

const A64_NOP: u32 = 0xd503_201f;

/// Targets of the table the indirect jump `insns[at]` goes through, when it follows the idiom
/// in the module docs and every entry lands on an instruction of the function `[lo, hi)`.
fn jump_table(bin: &Binary, insns: &[Decoded], at: usize, lo: u64, hi: u64) -> Option<Vec<u64>> {
    let jmp = insns[at].x86()?;
    if jmp.op0_kind() != OpKind::Register {
        return None;
    }
    let window: Vec<&Instruction> = insns[at.saturating_sub(IDIOM_WINDOW)..at]
        .iter()
        .filter_map(Decoded::x86)
        .collect();
    let reg_op = |i: &Instruction| {
        (i.op0_kind() == OpKind::Register).then(|| i.op0_register().full_register())
    };

    // add rY, rX
    let y = jmp.op0_register().full_register();
    let (add_ix, x) = window.iter().enumerate().rev().find_map(|(ix, i)| {
        let is_add = i.mnemonic() == Mnemonic::Add
            && reg_op(i) == Some(y)
            && i.op1_kind() == OpKind::Register;
        is_add
            .then(|| (ix, i.op1_register().full_register()))
            .filter(|&(_, x)| x != y)
    })?;
    // movsxd rY, [rX + idx*4]
    let load_ix = window[..add_ix].iter().rposition(|&i| {
        i.mnemonic() == Mnemonic::Movsxd
            && reg_op(i) == Some(y)
            && i.op1_kind() == OpKind::Memory
            && i.memory_base().full_register() == x
            && i.memory_index() != Register::None
            && i.memory_index_scale() == 4
            && i.memory_displacement64() == 0
    })?;
    // lea rX, [rip + table]
    let table = window[..load_ix]
        .iter()
        .rev()
        .find_map(|&i| disasm::address_into(i, x).filter(|_| i.mnemonic() == Mnemonic::Lea))?;

    // cmp idx, N ; ja/jae/jbe/jb: the bound on the index.
    let cases = window.windows(2).rev().find_map(|w| {
        let (cmp, branch) = (w[0], w[1]);
        if cmp.mnemonic() != Mnemonic::Cmp || !is_immediate(cmp.op1_kind()) {
            return None;
        }
        let bound = cmp.immediate(1);
        match branch.mnemonic() {
            Mnemonic::Ja | Mnemonic::Jbe => bound.checked_add(1),
            Mnemonic::Jae | Mnemonic::Jb => Some(bound),
            _ => None,
        }
    })?;
    if cases == 0 || cases > MAX_CASES {
        return None;
    }

    let bytes = bin
        .bytes_at(table)
        .filter(|b| b.len() / 4 >= cases as usize)?;
    let mut targets = BTreeSet::new();
    for entry in bytes.as_chunks::<4>().0.iter().take(cases as usize) {
        let off = i32::from_le_bytes(*entry);
        let t = table.wrapping_add_signed(i64::from(off));
        if !(lo..hi).contains(&t) || insns.binary_search_by_key(&t, |i| i.ip).is_err() {
            return None;
        }
        targets.insert(t);
    }
    Some(targets.into_iter().collect())
}

fn is_immediate(k: OpKind) -> bool {
    matches!(
        k,
        OpKind::Immediate8
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate32to64
            | OpKind::Immediate64
    )
}

impl Function {
    /// Index into [`Function::blocks`] of the block containing `addr`.
    pub fn block_index_at(&self, addr: u64) -> Option<usize> {
        let ix = self
            .blocks
            .partition_point(|b| b.start <= addr)
            .checked_sub(1)?;
        self.blocks[ix].contains(addr).then_some(ix)
    }

    /// The block containing `addr`.
    pub fn block_at(&self, addr: u64) -> Option<&Block> {
        self.block_index_at(addr).map(|ix| &self.blocks[ix])
    }
}

// ---- Layout ----

/// Sizes the layout works with, in the UI's units (pixels).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Metrics {
    pub row_height: f32,
    pub char_width: f32,
    /// Characters drawn before the mnemonic of each line (address column and the like).
    pub gutter_chars: f32,
    /// Space between a block's border and its text, on each side.
    pub padding: f32,
    /// Minimum horizontal space between blocks.
    pub gap_x: f32,
    /// Vertical space between layers; edges run in the middle of it.
    pub gap_y: f32,
}

impl Metrics {
    pub fn new(row_height: f32, char_width: f32) -> Self {
        Self {
            row_height,
            char_width,
            gutter_chars: 0.0,
            padding: char_width,
            gap_x: 4.0 * char_width,
            gap_y: 2.0 * row_height,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NodePos {
    /// Index into [`Function::blocks`].
    pub block: usize,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct EdgePath {
    /// Block indices.
    pub from: usize,
    pub to: usize,
    pub kind: EdgeKind,
    /// Orthogonal polyline from the bottom of `from` to the top of `to`. Back edges leave
    /// the source, run left of every block and come into the target from above.
    pub points: Vec<(f32, f32)>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Layout {
    /// One per block, in block order.
    pub nodes: Vec<NodePos>,
    /// One per block successor, in block then successor order.
    pub edges: Vec<EdgePath>,
    pub width: f32,
    pub height: f32,
}

struct Item {
    layer: usize,
    w: f32,
    h: f32,
}

/// Lays out the blocks of `f` in layers: layer = longest path from the entry ignoring back
/// edges, order within a layer from barycenter sweeps, edges spanning several layers routed
/// through per-layer waypoints.
pub fn layout(f: &Function, m: &Metrics) -> Layout {
    let n = f.blocks.len();
    if n == 0 {
        return Layout::default();
    }
    let lane = m.gap_x / 2.0;

    let mut edges: Vec<(usize, usize, EdgeKind)> = Vec::new();
    for (b, block) in f.blocks.iter().enumerate() {
        for e in &block.succs {
            let to = f
                .blocks
                .binary_search_by_key(&e.to, |x| x.start)
                .expect("edges end at block starts");
            edges.push((b, to, e.kind));
        }
    }
    let reachable: Vec<bool> = f.blocks.iter().map(|b| b.reachable).collect();
    // Edges out of dead code don't pull live blocks down.
    let used: Vec<bool> = edges
        .iter()
        .map(|&(a, b, _)| reachable[a] || !reachable[b])
        .collect();

    // Break cycles: DFS edges onto the stack are back edges.
    let mut out: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (e, &(a, _, _)) in edges.iter().enumerate().filter(|&(e, _)| used[e]) {
        out[a].push(e);
    }
    let mut back = vec![false; edges.len()];
    let mut color = vec![0u8; n];
    for root in 0..n {
        if color[root] != 0 {
            continue;
        }
        color[root] = 1;
        let mut stack = vec![(root, 0usize)];
        while let Some(top) = stack.last_mut() {
            let v = top.0;
            if let Some(&e) = out[v].get(top.1) {
                top.1 += 1;
                let w = edges[e].1;
                match color[w] {
                    0 => {
                        color[w] = 1;
                        stack.push((w, 0));
                    }
                    1 => back[e] = true,
                    _ => {}
                }
            } else {
                color[v] = 2;
                stack.pop();
            }
        }
    }

    // Longest-path layering over the acyclic remainder.
    let mut indeg = vec![0usize; n];
    for (e, &(_, b, _)) in edges.iter().enumerate() {
        if used[e] && !back[e] {
            indeg[b] += 1;
        }
    }
    let mut layer = vec![0usize; n];
    let mut ready: Vec<usize> = (0..n).filter(|&v| indeg[v] == 0).collect();
    while let Some(v) = ready.pop() {
        for &e in &out[v] {
            if back[e] {
                continue;
            }
            let w = edges[e].1;
            layer[w] = layer[w].max(layer[v] + 1);
            indeg[w] -= 1;
            if indeg[w] == 0 {
                ready.push(w);
            }
        }
    }

    // Items: blocks, then the waypoints of long edges. `chain[e]` is the item path of a forward edge.
    let mut items: Vec<Item> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(b, block)| {
            let chars = insn_chars(f, block, m);
            Item {
                layer: layer[b],
                w: chars * m.char_width + 2.0 * m.padding,
                h: block.insns.len() as f32 * m.row_height + 2.0 * m.padding,
            }
        })
        .collect();
    let mut chain: Vec<Option<Vec<usize>>> = Vec::with_capacity(edges.len());
    let mut up: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut down: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &(a, b, _) in &edges {
        if layer[b] <= layer[a] {
            chain.push(None);
            continue;
        }
        let mut path = vec![a];
        for l in layer[a] + 1..layer[b] {
            items.push(Item {
                layer: l,
                w: 0.0,
                h: 0.0,
            });
            up.push(Vec::new());
            down.push(Vec::new());
            path.push(items.len() - 1);
        }
        path.push(b);
        for w in path.windows(2) {
            down[w[0]].push(w[1]);
            up[w[1]].push(w[0]);
        }
        chain.push(Some(path));
    }

    let layers_n = items.iter().map(|i| i.layer).max().unwrap_or(0) + 1;
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); layers_n];
    for (id, it) in items.iter().enumerate() {
        layers[it.layer].push(id);
    }

    // Order within layers: barycenter sweeps.
    let mut pos = vec![0usize; items.len()];
    for l in &layers {
        for (p, &id) in l.iter().enumerate() {
            pos[id] = p;
        }
    }
    for _ in 0..4 {
        for l in layers.iter_mut().skip(1) {
            reorder(l, &mut pos, &up);
        }
        for l in layers.iter_mut().rev().skip(1) {
            reorder(l, &mut pos, &down);
        }
    }

    // Horizontal placement.
    let sep = |a: usize, b: usize| {
        if items[a].w == 0.0 && items[b].w == 0.0 {
            lane
        } else {
            m.gap_x
        }
    };
    let mut x = vec![0f32; items.len()];
    for l in &layers {
        let mut at = 0.0;
        for (p, &id) in l.iter().enumerate() {
            if p > 0 {
                at += sep(l[p - 1], id);
            }
            x[id] = at;
            at += items[id].w;
        }
    }
    let center = |x: &[f32], id: usize| x[id] + items[id].w / 2.0;
    let settle = |l: usize, nbrs: &[Vec<usize>], x: &mut [f32]| {
        let ids = &layers[l];
        let want: Vec<f32> = ids
            .iter()
            .map(|&id| match nbrs[id].as_slice() {
                [] => x[id],
                ns => {
                    ns.iter().map(|&o| center(x, o)).sum::<f32>() / ns.len() as f32
                        - items[id].w / 2.0
                }
            })
            .collect();
        let k = ids.len();
        let mut left = want.clone();
        for p in 1..k {
            left[p] = left[p].max(left[p - 1] + items[ids[p - 1]].w + sep(ids[p - 1], ids[p]));
        }
        let mut right = want;
        for p in (0..k.saturating_sub(1)).rev() {
            right[p] = right[p].min(right[p + 1] - items[ids[p]].w - sep(ids[p], ids[p + 1]));
        }
        for p in 0..k {
            x[ids[p]] = (left[p] + right[p]) / 2.0;
        }
    };
    for _ in 0..4 {
        for l in 1..layers_n {
            settle(l, &up, &mut x);
        }
        for l in (0..layers_n - 1).rev() {
            settle(l, &down, &mut x);
        }
    }

    // Back-edge lanes, the widest span outermost.
    let mut back_edges: Vec<usize> = (0..edges.len()).filter(|&e| chain[e].is_none()).collect();
    back_edges.sort_by_key(|&e| {
        (
            std::cmp::Reverse(layer[edges[e].0] - layer[edges[e].1].min(layer[edges[e].0])),
            e,
        )
    });
    let mut lane_x = vec![0f32; edges.len()];
    for (k, &e) in back_edges.iter().enumerate() {
        lane_x[e] = (k + 1) as f32 * lane;
    }
    let min_x = x.iter().copied().fold(f32::INFINITY, f32::min);
    let shift = if back_edges.is_empty() {
        -min_x
    } else {
        (back_edges.len() + 1) as f32 * lane - min_x
    };
    for v in &mut x {
        *v += shift;
    }

    // Vertical placement: layers top-aligned in bands, edges run in the middle of the gaps.
    let top = if back_edges.is_empty() {
        0.0
    } else {
        m.gap_y / 2.0
    };
    let mut band_y = vec![0f32; layers_n];
    let mut band_h = vec![0f32; layers_n];
    for it in &items {
        band_h[it.layer] = band_h[it.layer].max(it.h);
    }
    let mut at = top;
    for l in 0..layers_n {
        band_y[l] = at;
        at += band_h[l] + m.gap_y;
    }
    let below = |l: usize| band_y[l] + band_h[l] + m.gap_y / 2.0;
    let above = |l: usize| band_y[l] - m.gap_y / 2.0;
    let y_of = |id: usize| band_y[items[id].layer];

    // Ports: where each edge touches its blocks, ordered by where it comes from or goes to.
    let hop_after = |e: usize| match &chain[e] {
        Some(p) => center(&x, p[1]),
        None => lane_x[e],
    };
    let hop_before = |e: usize| match &chain[e] {
        Some(p) => center(&x, p[p.len() - 2]),
        None => lane_x[e],
    };
    let mut leave: Vec<Vec<(f32, usize)>> = vec![Vec::new(); n];
    let mut enter: Vec<Vec<(f32, usize)>> = vec![Vec::new(); n];
    for (e, &(a, b, _)) in edges.iter().enumerate() {
        leave[a].push((hop_after(e), e));
        enter[b].push((hop_before(e), e));
    }
    let mut port_out = vec![0f32; edges.len()];
    let mut port_in = vec![0f32; edges.len()];
    for b in 0..n {
        for (list, ports) in [
            (&mut leave[b], &mut port_out),
            (&mut enter[b], &mut port_in),
        ] {
            list.sort_by(|p, q| p.0.total_cmp(&q.0).then(p.1.cmp(&q.1)));
            for (rank, &(_, e)) in list.iter().enumerate() {
                ports[e] = x[b] + items[b].w * (rank + 1) as f32 / (list.len() + 1) as f32;
            }
        }
    }

    let paths: Vec<EdgePath> = edges
        .iter()
        .enumerate()
        .map(|(e, &(a, b, kind))| {
            let mut pts = vec![(port_out[e], y_of(a) + items[a].h)];
            match &chain[e] {
                Some(path) => {
                    let mut cur = port_out[e];
                    for (i, w) in path.windows(2).enumerate() {
                        let ym = below(items[w[0]].layer);
                        let next = if i + 2 == path.len() {
                            port_in[e]
                        } else {
                            center(&x, w[1])
                        };
                        pts.push((cur, ym));
                        pts.push((next, ym));
                        cur = next;
                    }
                }
                None => {
                    let (below_a, above_b) = (below(items[a].layer), above(items[b].layer));
                    pts.extend([
                        (port_out[e], below_a),
                        (lane_x[e], below_a),
                        (lane_x[e], above_b),
                        (port_in[e], above_b),
                    ]);
                }
            }
            pts.push((port_in[e], y_of(b)));
            EdgePath {
                from: a,
                to: b,
                kind,
                points: simplify(pts),
            }
        })
        .collect();

    let nodes: Vec<NodePos> = (0..n)
        .map(|b| NodePos {
            block: b,
            x: x[b],
            y: y_of(b),
            w: items[b].w,
            h: items[b].h,
        })
        .collect();
    let width = items
        .iter()
        .enumerate()
        .map(|(id, it)| x[id] + it.w)
        .fold(0.0, f32::max);
    let height = band_y[layers_n - 1]
        + band_h[layers_n - 1]
        + if back_edges.is_empty() {
            0.0
        } else {
            m.gap_y / 2.0
        };
    Layout {
        nodes,
        edges: paths,
        width,
        height,
    }
}

/// Widest line of `block`, in characters.
fn insn_chars(f: &Function, block: &Block, m: &Metrics) -> f32 {
    let widest = f.insns[block.insns.clone()]
        .iter()
        .map(|i| i.mnemonic.len() + usize::from(!i.operands.is_empty()) + i.operands.len())
        .max()
        .unwrap_or(0);
    m.gutter_chars + widest as f32
}

/// Orders `layer` by the mean position of each item's neighbours, keeping items without
/// neighbours where they are.
fn reorder(layer: &mut [usize], pos: &mut [usize], nbrs: &[Vec<usize>]) {
    let key = |id: usize| match nbrs[id].as_slice() {
        [] => pos[id] as f32,
        ns => ns.iter().map(|&o| pos[o] as f32).sum::<f32>() / ns.len() as f32,
    };
    let keys: Vec<f32> = layer.iter().map(|&id| key(id)).collect();
    let mut order: Vec<usize> = (0..layer.len()).collect();
    order.sort_by(|&a, &b| keys[a].total_cmp(&keys[b]));
    let sorted: Vec<usize> = order.iter().map(|&p| layer[p]).collect();
    layer.copy_from_slice(&sorted);
    for (p, &id) in layer.iter().enumerate() {
        pos[id] = p;
    }
}

/// Drops repeated points and the middle of every straight run.
fn simplify(pts: Vec<(f32, f32)>) -> Vec<(f32, f32)> {
    let mut out: Vec<(f32, f32)> = Vec::with_capacity(pts.len());
    for p in pts {
        if out.last() == Some(&p) {
            continue;
        }
        while let [.., a, b] = out[..] {
            if (a.0 == b.0 && b.0 == p.0) || (a.1 == b.1 && b.1 == p.1) {
                out.pop();
            } else {
                break;
            }
        }
        out.push(p);
    }
    out
}
