// sonda mockups: shared chrome + code renderers over window.SONDA (data.js, real licchk sample).
(() => {
  const D = window.SONDA;
  const $ = (s, r = document) => r.querySelector(s);
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const hex = (n, w = 0) => n.toString(16).padStart(w, "0");

  // ─── Theme ──────────────────────────────────────────────────────
  const q = new URLSearchParams(location.search);
  const theme = q.get("theme") || localStorage.getItem("sonda-theme") || "dark";
  document.documentElement.dataset.theme = theme;
  function toggleTheme() {
    const t = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = t;
    localStorage.setItem("sonda-theme", t);
  }

  // ─── Icons (16px grid, 1.5 stroke, currentColor) ───────────────
  const P = {
    brand: '<path d="M7 4H4v16h3M17 4h3v16h-3"/><circle cx="12" cy="12" r="2.4" fill="currentColor" stroke="none"/>',
    back: '<path d="M19 12H5M11 18l-6-6 6-6"/>', fwd: '<path d="M5 12h14M13 6l6 6-6 6"/>',
    search: '<circle cx="11" cy="11" r="6.5"/><path d="M20 20l-4.2-4.2"/>',
    listing: '<path d="M9 6h11M9 12h11M9 18h11M4 6h1M4 12h1M4 18h1"/>',
    graph: '<rect x="3" y="3" width="7" height="5" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="8.5" y="16" width="7" height="5" rx="1"/><path d="M6.5 8v2.5a2 2 0 002 2h7a2 2 0 002-2V8M12 12.5V16"/>',
    pseudo: '<path d="M15 17l5-5-5-5M9 7l-5 5 5 5"/>',
    hexv: '<rect x="3.5" y="3.5" width="17" height="17" rx="1.5"/><path d="M3.5 9.5h17M3.5 14.5h17M9.5 3.5v17M14.5 3.5v17"/>',
    play: '<path d="M7 4.5v15l12-7.5z" fill="currentColor" fill-opacity=".15"/>', pause: '<path d="M8 5v14M16 5v14"/>',
    stop: '<rect x="6" y="6" width="12" height="12" rx="1.5"/>',
    restart: '<path d="M4 12a8 8 0 108-8 8.2 8.2 0 00-5.7 2.3L4 8.5M4 4v4.5h4.5"/>',
    stepinto: '<path d="M12 3v11M7.5 9.5L12 14l4.5-4.5"/><circle cx="12" cy="19.5" r="1.6"/>',
    stepover: '<path d="M4 14a8 8 0 0115.2-3.5M20 6v4.8h-4.8"/><circle cx="12" cy="19.5" r="1.6"/>',
    stepout: '<path d="M12 15V4M7.5 8.5L12 4l4.5 4.5"/><circle cx="12" cy="19.5" r="1.6"/>',
    runcursor: '<path d="M3 12h12M11 7.5l4.5 4.5-4.5 4.5M20 5v14"/>',
    stepback: '<path d="M20 12H8M12.5 7.5L8 12l4.5 4.5M4 5v14"/>',
    x: '<path d="M17 7L7 17M7 7l10 10"/>', min: '<path d="M6 12h12"/>', max: '<rect x="6" y="6" width="12" height="12" rx="1"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4"/>',
    moon: '<path d="M20 13.5A8 8 0 1110.5 4a6.3 6.3 0 009.5 9.5z"/>',
    pleft: '<rect x="3.5" y="4.5" width="17" height="15" rx="1.5"/><path d="M9.5 4.5v15"/>',
    pright: '<rect x="3.5" y="4.5" width="17" height="15" rx="1.5"/><path d="M14.5 4.5v15"/>',
    pbottom: '<rect x="3.5" y="4.5" width="17" height="15" rx="1.5"/><path d="M3.5 14.5h17"/>',
    split: '<rect x="3.5" y="4.5" width="17" height="15" rx="1.5"/><path d="M12 4.5v15"/>',
    folder: '<path d="M3.5 7.5a2 2 0 012-2h4l2 2h7a2 2 0 012 2v1.5"/><path d="M3.5 10.5h17l-1.7 8H5.2z"/>',
    file: '<path d="M14 3.5H7a2 2 0 00-2 2v13a2 2 0 002 2h10a2 2 0 002-2V8.5z"/><path d="M14 3.5v5h5"/>',
    bug: '<rect x="8" y="8" width="8" height="11" rx="4"/><path d="M12 8V5M9 5.5l1.5 2M15 5.5l-1.5 2M4 13h4M16 13h4M5 18.5l3-1.5M19 18.5l-3-1.5M5 7.5l3 2M19 7.5l-3 2"/>',
    ai: '<rect x="4.5" y="8" width="15" height="11" rx="2.5"/><path d="M12 4.5V8M9.5 13v1.5M14.5 13v1.5M2.5 12.5v3M21.5 12.5v3"/>',
    fn: '<path d="M15 4.5c-2.2-.4-3.4.6-3.8 2.8L9 17.5c-.4 2-1.6 2.8-3.5 2.4M7.5 10h8"/>',
    link: '<path d="M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1"/>',
    gear: '<circle cx="12" cy="12" r="3"/><path d="M12 3v2.5M12 18.5V21M3 12h2.5M18.5 12H21M5.6 5.6l1.8 1.8M16.6 16.6l1.8 1.8M5.6 18.4l1.8-1.8M16.6 7.4l1.8-1.8"/>',
    check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>', alert: '<path d="M12 4l9 16H3z"/><path d="M12 10v4.5M12 17.5v.01"/>',
    chevd: '<path d="M7 10l5 5 5-5"/>', chevr: '<path d="M10 7l5 5-5 5"/>', dots: '<path d="M6 12h.01M12 12h.01M18 12h.01"/>',
    term: '<path d="M5 7l4 5-4 5M12 17h7"/>', clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    str: '<path d="M7 7h4v4c0 2.5-1.5 4-4 5M14 7h4v4c0 2.5-1.5 4-4 5"/>', xref: '<path d="M7 7h10v10M17 7L6 18"/>',
    pin: '<path d="M12 17v4M8 3.5h8l-1 6 3 3.5H6l3-3.5z"/>', filter: '<path d="M4 5.5h16l-6.2 7.2v5.8l-3.6 1.5v-7.3z"/>',
    cpu: '<rect x="6.5" y="6.5" width="11" height="11" rx="1.5"/><path d="M10 3v3.5M14 3v3.5M10 17.5V21M14 17.5V21M3 10h3.5M3 14h3.5M17.5 10H21M17.5 14H21"/>',
    refresh: '<path d="M20 12a8 8 0 01-14.3 4.9M4 12a8 8 0 0114.3-4.9M18.5 3.5v4h-4M5.5 20.5v-4h4"/>',
    keyb: '<rect x="3" y="6.5" width="18" height="11" rx="1.5"/><path d="M7 10h.01M10.5 10h.01M14 10h.01M17.5 10h.01M8 14h8"/>',
    plus: '<path d="M12 5v14M5 12h14"/>', edit: '<path d="M14.5 5.5l4 4L8 20H4v-4z"/>',
  };
  const icon = (n, cls = "") => `<svg class="${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${P[n] || ""}</svg>`;

  // ─── Model helpers ──────────────────────────────────────────────
  const funcs = D.functions;
  const fnByName = Object.fromEntries(funcs.map((f) => [f.name, f]));
  const fnByAddr = new Map(funcs.map((f) => [f.addr, f]));
  const IMPORT_DATA = { 0x4010: "stderr" };
  const imports = new Set(funcs.filter((f) => f.kind === "import").map((f) => f.name).concat(["stderr"]));
  const strAt = new Map(D.strings.map((s) => [s.addr, s]));
  const secOf = (a) => D.sections.find((s) => a >= s.addr && a < s.addr + Math.max(s.size, 1)) || { name: "seg" };
  const funcAt = (a) => funcs.find((f) => a >= f.addr && a < f.addr + f.size);
  const strLabel = (s) => "a" + s.s.replace(/%\w/g, "").split(/[^A-Za-z0-9]+/).filter(Boolean).slice(0, 3).map((w) => w[0].toUpperCase() + w.slice(1).toLowerCase()).join("");
  let NAMES = {};       // display renames: { sub_1380: "verify", v3: "part0", ... } (global, per page)
  const disp = (n) => NAMES[n] || n;
  const nameFor = (a) => {
    if (fnByAddr.has(a)) return { n: disp(fnByAddr.get(a).name), cls: fnByAddr.get(a).kind === "import" ? "t-imp" : "t-name" };
    if (IMPORT_DATA[a]) return { n: IMPORT_DATA[a], cls: "t-imp" };
    if (strAt.has(a)) return { n: strLabel(strAt.get(a)), cls: "t-name" };
    const f = funcAt(a);
    if (f) return { n: a === f.addr ? disp(f.name) : `loc_${hex(a)}`, cls: "t-name" };
    return { n: `dat_${hex(a)}`, cls: "t-name" };
  };
  const xrefsTo = (a) => D.xrefs.filter((x) => x.to === a);
  const fmtRef = (a) => { const f = funcAt(a); return f ? `${disp(f.name)}+0x${hex(a - f.addr)}` : `0x${hex(a)}`; };
  const addrCol = (a) => `${secOf(a).name}:${hex(a, 16)}`;

  // ─── Listing ────────────────────────────────────────────────────
  const REG = /\b(r(?:[abcd]x|[sd]i|[sb]p|ip|\d{1,2}[dwb]?)|e(?:[abcd]x|[sd]i|[sb]p)|[abcd][lhx]|[sd]il|[sb]pl|[sd]i|[sb]p|xmm\d+|[cdefgs]s)\b/g;
  function opsHtml(ins) {
    let o = esc(ins.o);
    const isBr = /^(call|j)/.test(ins.m);
    if (isBr && /^[0-9a-f]+$/.test(ins.o)) {
      const t = parseInt(ins.o, 16); const r = nameFor(t);
      return { html: `<span class="${r.cls}" data-ref="${t}">${esc(r.n)}</span>`, target: t };
    }
    let target = null;
    if (ins.c) {
      const m = /^([0-9a-f]+)/.exec(ins.c);
      if (m) {
        target = parseInt(m[1], 16); const r = nameFor(target);
        o = o.replace(/\[rip\+0x[0-9a-f]+\]/, `<span class="${r.cls}" data-ref="${target}">${esc(r.n)}</span>`);
      }
    }
    o = o.replace(/(QWORD|DWORD|WORD|BYTE) PTR /g, '<span class="t-cm">$1 PTR </span>');
    o = o.replace(/(?<![\w">])(0x[0-9a-f]+|\b\d+\b)(?![^<]*<\/span>)/g, '<span class="t-num">$1</span>');
    o = o.replace(REG, '<span class="t-reg">$1</span>');
    return { html: o, target };
  }

  // lines: [{kind, addr, html, cls}]
  function listingLines(fname, opt = {}) {
    const f = fnByName[fname]; const out = [];
    const firstLine = (f.code || "").split("\n")[0].replace(/\s*\/\/.*$/, "");
    const callers = xrefsTo(f.addr);
    out.push({ kind: "blank", addr: f.addr });
    out.push({ kind: "fhead", addr: f.addr, html: `<span class="t-cm">; ─────────────── ${esc(disp(f.name))} ───────────────</span>` });
    if (firstLine) out.push({ kind: "fhead", addr: f.addr, html: `<span class="t-cm">; ${esc(firstLine)}</span>` });
    out.push({ kind: "fhead", addr: f.addr, html: `<span class="t-cm">; size 0x${hex(f.size)} · ${f.insns.length} insns · ${callers.length} xref${callers.length === 1 ? "" : "s"}</span>` });
    const local = new Set();
    f.insns.forEach((i) => { if (/^j/.test(i.m) && /^[0-9a-f]+$/.test(i.o)) local.add(parseInt(i.o, 16)); });
    f.insns.forEach((i, k) => {
      if (k === 0) {
        const xr = callers.map((x) => fmtRef(x.from)).join(", ");
        out.push({ kind: "label", addr: i.a, html: `<span class="lb">${esc(disp(f.name))}</span>:${xr ? `<span class="cm">; XREF: ${esc(xr)}</span>` : ""}` });
      } else if (local.has(i.a)) {
        const xr = D.xrefs.filter((x) => x.to === i.a).map((x) => (x.from < i.a ? "↑ " : "↓ ") + fmtRef(x.from)).join(", ");
        out.push({ kind: "blank", addr: i.a });
        out.push({ kind: "label", addr: i.a, html: `<span class="lb">loc_${hex(i.a)}</span>:<span class="cm">; ${esc(xr)}</span>` });
      }
      const o = opsHtml(i);
      let cm = "";
      if (o.target != null && strAt.has(o.target)) cm = `<span class="t-str">"${esc(strAt.get(o.target).s)}"</span>`;
      else if (opt.comments && opt.comments[i.a]) cm = esc(opt.comments[i.a]);
      const mcls = /^(call|j|ret)/.test(i.m) ? "t-flow" : "";
      out.push({ kind: "insn", addr: i.a, bytes: i.b, html: `<span class="mn ${mcls}">${esc(i.m)}</span><span class="op">${o.html}</span>${cm ? `<span class="cm">; ${cm}</span>` : ""}` });
      if (/^(ret|jmp)/.test(i.m)) out.push({ kind: "blank", addr: i.a, sep: true });
    });
    return out;
  }

  // opt: { bytes, cursor, linked:Set, pc, bps:{addr:"on"|"off"}, hitToken, comments, from, to }
  function renderListing(el, fname, opt = {}) {
    const lines = listingLines(fname, opt);
    const linked = opt.linked || new Set();
    const bps = opt.bps || {};
    el.innerHTML = `<div class="code">${lines.map((l) => {
      const c = ["ln", l.kind];
      if (l.kind === "insn") {
        if (linked.has(l.addr)) c.push("linked");
        if (opt.cursor === l.addr) c.push("cursor");
        if (opt.pc === l.addr) c.push("pc");
        if (bps[l.addr]) c.push("bp");
      }
      const g = l.kind !== "insn" ? "" :
        (bps[l.addr] ? `<span class="bpdot ${bps[l.addr] === "off" ? "off" : ""}"></span>` : "") +
        (opt.pc === l.addr ? `<svg class="pcarrow" viewBox="0 0 10 10"><path d="M1 1l8 4-8 4z" fill="currentColor"/></svg>` : "");
      const a = l.kind === "blank" ? "" : addrCol(l.addr);
      const by = opt.bytes ? `<span class="by">${l.kind === "insn" ? l.bytes : ""}</span>` : "";
      let html = l.html || "";
      if (opt.hitToken) html = html.replace(new RegExp(`>(${opt.hitToken})<`, "g"), `><span class="t-hit">$1</span><`);
      return `<div class="${c.join(" ")}" data-addr="${l.addr}"><span class="g">${g}</span><span class="a">${a}</span>${by}${html}</div>`;
    }).join("")}</div>`;
    return lines;
  }

  // ─── Pseudocode ────────────────────────────────────────────────
  const KW = new Set("if else while do for return break continue switch case default goto true false sizeof".split(" "));
  const TY = /^(void|char|short|int|long|unsigned|signed|float|double|bool|struct|struct_\d+|u?int\d+_t|size_t)$/;
  function tokC(line, f, opt) {
    const locals = new Set(f.vars.map((v) => v.name));
    let out = "", m;
    const re = /(\/\/.*$)|("(?:[^"\\]|\\.)*")|('(?:[^'\\]|\\.)*')|(\b0x[0-9a-fA-F]+U?\b|\b\d+U?\b)|([A-Za-z_]\w*)|(\s+)|(.)/g;
    while ((m = re.exec(line))) {
      const [t, cm, s, ch, num, id] = m;
      if (cm) out += `<span class="t-cm">${esc(cm)}</span>`;
      else if (s || ch) out += `<span class="t-str">${esc(s || ch)}</span>`;
      else if (num) out += `<span class="t-num">${num}</span>`;
      else if (id) {
        let cls = "", shown = disp(id);
        if (KW.has(id)) cls = "t-kw";
        else if (TY.test(id)) cls = "t-type";
        else if (imports.has(id)) cls = "t-imp";
        else if (fnByName[id] || /^(sub|dat|loc)_/.test(id)) cls = "t-name";
        else if (locals.has(id) || /^(a|v)\d+$/.test(id) || /^param_\d+$/.test(id) || /^field_/.test(id)) cls = "t-local";
        if (opt.hitToken && (id === opt.hitToken || shown === opt.hitToken)) cls += opt.hitStrong ? " t-hit-strong" : " t-hit";
        if (opt.renamed && opt.renamed.has(id)) cls += " t-renamed";
        out += cls ? `<span class="${cls.trim()}" data-tok="${id}">${esc(shown)}</span>` : esc(shown);
      } else out += esc(t);
    }
    return out;
  }
  // opt: { linkedLine, cursorLine, pcLine, bpLines:Set, hitToken, lineNumbers }
  function renderPseudo(el, fname, opt = {}) {
    const f = fnByName[fname];
    const lines = (f.code || "").split("\n");
    el.innerHTML = `<div class="code">${lines.map((raw, k) => {
      const n = k + 1; const c = ["ln"];
      if (opt.linkedLine === n) c.push("linked");
      if (opt.cursorLine === n) c.push("cursor");
      if (opt.pcLine === n) c.push("pc");
      if (opt.bpLines && opt.bpLines.has(n)) c.push("bp");
      const ind = /^ */.exec(raw)[0].length;
      const guides = ind ? `<span class="indent"></span>`.repeat(Math.floor(ind / 2)) : "";
      const g = (opt.bpLines && opt.bpLines.has(n) ? `<span class="bpdot"></span>` : "") +
        (opt.pcLine === n ? `<svg class="pcarrow" viewBox="0 0 10 10"><path d="M1 1l8 4-8 4z" fill="currentColor"/></svg>` : "");
      return `<div class="${c.join(" ")}" data-line="${n}"><span class="g">${g}</span>${opt.lineNumbers === false ? "" : `<span class="lineno">${n}</span>`}${guides}<span class="tx">${tokC(raw.slice(ind - (ind % 2)), f, opt)}</span></div>`;
    }).join("")}</div>`;
  }
  const linkedAddrs = (fname, line) => new Set((fnByName[fname].lines.find((l) => l.line === line) || { addrs: [] }).addrs);
  const lineForAddr = (fname, a) => (fnByName[fname].lines.find((l) => l.addrs.includes(a)) || {}).line;

  // ─── Chrome ─────────────────────────────────────────────────────
  const SCREENS = [["index.html", "All"], ["start.html", "Start"], ["main.html", "Listing ‖ F5"], ["graph.html", "Graph"], ["debug.html", "Debugger"], ["palette.html", "Palette & dialogs"], ["ai.html", "AI review"]];
  function titlebar(opt) {
    const files = opt.files || [{ name: D.file.name, active: true, dirty: !!opt.dirty }];
    return `<div class="brand">${icon("brand")}<span>sonda</span></div>
      <nav class="menu">${["File", "Edit", "Jump", "Search", "View", "Debugger", "AI", "Help"].map((m) => `<span>${m}</span>`).join("")}</nav>
      <div class="filetabs">${files.map((f) => `<div class="filetab ${f.active ? "active" : ""}">${icon("file").replace("<svg", '<svg width="13" height="13"')}${esc(f.name)}${f.dirty ? '<span class="dirty" title="unsaved changes"></span>' : ""}</div>`).join("")}</div>
      <div class="spacer"></div>
      <button class="ibtn" id="themebtn" title="Toggle theme">${icon(theme === "dark" ? "sun" : "moon")}</button>
      <div class="tsep"></div>
      <div class="winctl"><button class="ibtn" title="Minimize">${icon("min")}</button><button class="ibtn" title="Maximize">${icon("max")}</button><button class="ibtn" title="Close">${icon("x")}</button></div>`;
  }
  function toolbar(opt) {
    const v = opt.view || "listing"; const dbg = opt.debug; // "stopped" | "running" | undefined
    const b = (n, t, k, cls = "", dis = false) => `<button class="ibtn ${cls}" title="${t}${k ? ` (${k})` : ""}" ${dis ? "disabled" : ""}>${icon(n)}</button>`;
    return `<div class="tgroup">${b("back", "Back", "Esc")}${b("fwd", "Forward", "Ctrl+Enter")}</div><div class="tsep"></div>
      <div class="tgroup">${b("listing", "Listing", "", v === "listing" ? "on" : "")}${b("graph", "Graph", "Space", v === "graph" ? "on" : "")}${b("pseudo", "Pseudocode", "F5", v === "pseudo" ? "on" : "")}${b("split", "Listing ‖ pseudocode", "Shift+F5", v === "split" ? "on" : "")}${b("hexv", "Hex", "", v === "hex" ? "on" : "")}</div><div class="tsep"></div>
      <div class="tgroup">${dbg === "running" ? b("pause", "Pause", "F12") : b("play", dbg ? "Continue" : "Start debugging", "F9", "go")}${b("stop", "Stop", "Shift+F9", "stop", !dbg)}${b("restart", "Restart", "Ctrl+Shift+F9", "", !dbg)}<div class="tsep"></div>${b("stepinto", "Step into", "F7", "", dbg !== "stopped")}${b("stepover", "Step over", "F8", "", dbg !== "stopped")}${b("stepout", "Step out", "Ctrl+F9", "", dbg !== "stopped")}${b("runcursor", "Run to cursor", "F4", "", !dbg)}${b("stepback", "Step back", "Shift+F7", "", dbg !== "stopped")}</div>
      <div class="searchbox">${icon("search").replace("<svg", '<svg width="14" height="14"')}<span>Search names, strings, actions…</span><span class="kbd">Ctrl Shift P</span></div>
      <div class="tsep"></div><div class="tgroup">${b("pleft", "Left panel", "", "on")}${b("pbottom", "Bottom panel", "", opt.bottom === false ? "" : "on")}${b("pright", "Right panel", "", opt.right === false ? "" : "on")}</div>`;
  }
  function band(opt) {
    const lo = 0, hi = 0x4020, W = (a) => ((a - lo) / (hi - lo) * 100).toFixed(3) + "%";
    const seg = (a, b, v) => `<i style="left:${W(a)};width:calc(${W(b)} - ${W(a)});background:var(${v})"></i>`;
    let h = "";
    for (const s of D.sections) {
      if (!s.size || s.addr === 0) continue;
      const v = /x/.test(s.flags) ? (/plt/.test(s.name) ? "--band-ext" : "--band-code") : /A/.test(s.flags) ? "--band-data" : null;
      if (v) h += seg(s.addr, s.addr + s.size, v);
    }
    const cur = opt.cursor ?? 0x1380;
    h += `<span class="view" style="left:${W(opt.viewFrom ?? cur - 0x60)};width:calc(${W(opt.viewTo ?? cur + 0xa0)} - ${W(opt.viewFrom ?? cur - 0x60)})"></span>`;
    if (opt.pc != null) h += `<span class="pcmark" style="left:${W(opt.pc)}"></span>`;
    h += `<span class="cur" style="left:${W(cur)}"></span>`;
    return h;
  }
  function statusbar(opt) {
    const a = opt.cursor ?? 0x1380; const f = funcAt(a);
    const items = opt.items || [];
    return `<span class="stat mono">${hex(a, 16)}</span>
      <span class="stat">${f ? `<span class="mono">${esc(disp(f.name))}+0x${hex(a - f.addr)}</span>` : ""}</span>
      <span class="stat">${esc(secOf(a).name)}</span>
      ${items.map((i) => `<span class="stat">${i}</span>`).join("")}
      <span class="spacer"></span>
      <span class="stat">${opt.analysis || '<span class="dot ok"></span>Analysis done · 18 functions'}</span>
      <span class="stat">${opt.kuna || `<span class="dot ok"></span>${esc(D.file.kuna)}`}</span>
      <span class="stat">${esc(D.file.format)} ${esc(D.file.machine)}</span>`;
  }
  function mount(opt = {}) {
    const tb = $("#titlebar"), tl = $("#toolbar"), bd = $("#band"), sb = $("#statusbar");
    if (tb) tb.innerHTML = titlebar(opt);
    if (tl) tl.innerHTML = toolbar(opt);
    if (bd) bd.innerHTML = band(opt);
    if (sb) sb.innerHTML = statusbar(opt);
    const here = location.pathname.split("/").pop() || "index.html";
    const nav = document.createElement("nav");
    nav.className = "mock-nav";
    nav.innerHTML = SCREENS.map(([h, t]) => `<a href="${h}${location.search}" class="${h === here ? "cur" : ""}">${t}</a>`).join("") + `<a href="#" id="mocktheme">theme</a>`;
    document.body.appendChild(nav);
    const t = () => { toggleTheme(); location.reload(); };
    $("#themebtn")?.addEventListener("click", t);
    $("#mocktheme").addEventListener("click", (e) => { e.preventDefault(); t(); });
  }

  window.Sonda = {
    D, esc, hex, icon, mount, funcs, fnByName, fnByAddr, funcAt, nameFor, xrefsTo, fmtRef, addrCol, secOf, strLabel,
    renderListing, listingLines, renderPseudo, linkedAddrs, lineForAddr, imports,
    setNames: (m) => { NAMES = m || {}; }, disp,
  };
})();
