#!/usr/bin/env python3
"""Build mockups/data.js from the real licchk sample: objdump, kuna, nm, strings, gdb.

`gen.py --build-arm64` instead (re)builds the AArch64 samples, licchk.arm64 and
licchk.arm64.stripped, from licchk.c with the flags of the x86 sample (-O2 -fno-inline -fPIE),
without a stack protector (spelled out, since cross compilers disagree on the default).
"""
import hashlib, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "licchk.stripped")
OUT = os.path.join(HERE, "..", "mockups", "data.js")
BASE = 0x555555554000


def sh(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, cwd=HERE).stdout


def build_arm64():
    sh("aarch64-linux-gnu-gcc", "-O2", "-fno-inline", "-fPIE", "-fno-stack-protector", "-pie", "-o", "licchk.arm64", "licchk.c")
    sh("aarch64-linux-gnu-strip", "-o", "licchk.arm64.stripped", "licchk.arm64")


if sys.argv[1:] == ["--build-arm64"]:
    build_arm64()
    sys.exit(0)


# ---- functions (kuna inventory on the stripped binary) ----
inv = json.load(open(os.path.join(HERE, "functions.json")))["functions"]
# real names from the unstripped build: what an analyst (or an AI pass) would end up with
real = {}
for line in sh("nm", "licchk").splitlines():
    p = line.split()
    if len(p) == 3 and p[1] in "tT":
        real[int(p[0], 16)] = p[2].split(".")[0]

decomp = {f["name"]: f for f in json.load(open(os.path.join(HERE, "decomp.json")))["functions"]}

# ---- disassembly (intel, with bytes) ----
dis = sh("objdump", "-d", "-M", "intel", "-w", BIN)
insns = []
cur_sec = None
for line in dis.splitlines():
    m = re.match(r"Disassembly of section (\S+):", line)
    if m:
        cur_sec = m.group(1)
        continue
    m = re.match(r"\s+([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$", line)
    if m:
        addr = int(m.group(1), 16)
        text = m.group(3).strip()
        cmt = None
        if "#" in text:
            text, cmt = [s.strip() for s in text.split("#", 1)]
        text = re.sub(r"<[^>]*>", "", text).strip()
        # objdump prints padding prefixes before the mnemonic (`cs nop WORD PTR …`).
        text = re.sub(r"^((cs|ds|es|ss|data16)\s+)+", "", text)
        mn, _, ops = text.partition(" ")
        insns.append({"a": addr, "b": m.group(2).strip(), "m": mn, "o": " ".join(ops.split()), "c": cmt, "s": cur_sec})

fn_of = {}
funcs = []
for f in inv:
    a, n = f["address"], f["size"]
    body = [i for i in insns if a <= i["a"] < a + n]
    for i in body:
        fn_of[i["a"]] = f["name"]
    d = decomp.get(f["name"], {})
    funcs.append({
        "addr": a, "size": n, "name": f["name"],
        "real": real.get(a),
        "insns": body,
        "code": d.get("code"),
        "lines": [{"line": m["line_number"], "addrs": m["addresses"]} for m in d.get("line_mappings", [])],
        "vars": [{"name": v["name"], "type": v["type"], "kind": v["kind"]} for v in d.get("variables", [])],
        "kind": "import" if 0x1030 <= a < 0x10a0 else ("thunk" if a == 0x1020 else "code"),
    })

# ---- xrefs: branch/call targets and rip-relative data refs ----
xrefs = []
for i in insns:
    m = re.match(r"([0-9a-f]+)$", i["o"].split(",")[-1].strip())
    if i["m"].startswith(("call", "j")) and m:
        t = int(m.group(1), 16)
        xrefs.append({"from": i["a"], "to": t, "kind": "call" if i["m"].startswith("call") else "jump"})
    if i["c"]:
        m = re.match(r"([0-9a-f]+)", i["c"])
        if m:
            xrefs.append({"from": i["a"], "to": int(m.group(1), 16), "kind": "data"})

# ---- sections ----
sections = []
for line in sh("readelf", "-SW", BIN).splitlines():
    m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+\S+\s+(\S*)", line)
    if m and m.group(1) != "NULL":
        sections.append({"name": m.group(1), "type": m.group(2), "addr": int(m.group(3), 16), "size": int(m.group(5), 16), "flags": m.group(6)})

# ---- strings in .rodata (file offset == vaddr for this PIE's first segments) ----
ro = next(s for s in sections if s["name"] == ".rodata")
strings = []
for line in sh("strings", "-a", "-t", "x", "-n", "5", BIN).splitlines():
    off, _, s = line.strip().partition(" ")
    off = int(off, 16)
    if ro["addr"] <= off < ro["addr"] + ro["size"]:
        strings.append({"addr": off, "s": s, "refs": [x["from"] for x in xrefs if x["to"] == off]})

# ---- CFG of the key-parser (sub_1280) ----
def cfg(fname):
    f = next(x for x in funcs if x["name"] == fname)
    body = f["insns"]
    lo, hi = f["addr"], f["addr"] + f["size"]
    leaders = {body[0]["a"]}
    for k, i in enumerate(body):
        if i["m"].startswith("j") or i["m"] == "ret":
            if k + 1 < len(body):
                leaders.add(body[k + 1]["a"])
            m = re.match(r"([0-9a-f]+)$", i["o"])
            if m and lo <= int(m.group(1), 16) < hi:
                leaders.add(int(m.group(1), 16))
    blocks, cur = [], None
    for i in body:
        if i["a"] in leaders:
            cur = {"start": i["a"], "insns": []}
            blocks.append(cur)
        cur["insns"].append(i)
    edges = []
    for k, b in enumerate(blocks):
        last = b["insns"][-1]
        m = re.match(r"([0-9a-f]+)$", last["o"])
        nxt = blocks[k + 1]["start"] if k + 1 < len(blocks) else None
        if last["m"] == "ret":
            continue
        if last["m"] == "jmp":
            if m:
                edges.append({"from": b["start"], "to": int(m.group(1), 16), "kind": "always"})
        elif last["m"].startswith("j"):
            edges.append({"from": b["start"], "to": int(m.group(1), 16), "kind": "taken"})
            if nxt:
                edges.append({"from": b["start"], "to": nxt, "kind": "fallthrough"})
        elif nxt:
            edges.append({"from": b["start"], "to": nxt, "kind": "always"})
    return {"func": fname, "blocks": [{"start": b["start"], "insns": [x["a"] for x in b["insns"]]} for b in blocks], "edges": edges}

# ---- debugger snapshot (gdb, ASLR off) ----
g = open(os.path.join(HERE, "gdb.out")).read()
regs = []
for m in re.finditer(r"^(r[a-z0-9]+|eflags)\s+(0x[0-9a-f]+)\s+(.*)$", g, re.M):
    regs.append({"name": m.group(1), "value": m.group(2), "note": m.group(3).strip()})
stack = []
for m in re.finditer(r"^(0x[0-9a-f]+):\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)", g, re.M):
    a = int(m.group(1), 16)
    # 64-bit values stay hex strings: JS numbers would round them
    stack.append({"addr": f"0x{a:016x}", "value": m.group(2)})
    stack.append({"addr": f"0x{a + 8:016x}", "value": m.group(3)})
bt = re.findall(r"^#(\d+)\s+(0x[0-9a-f]+) in (\S+)(?: \(\))?(?: from (\S+))?", g, re.M)
pid = re.search(r"^process (\d+)", g, re.M)
maps = []
for m in re.finditer(r"^[ \t]*(0x[0-9a-f]+)[ \t]+(0x[0-9a-f]+)[ \t]+(0x[0-9a-f]+)[ \t]+(0x[0-9a-f]+)[ \t]+(\S{4})[ \t]*(\S*)", g, re.M):
    maps.append({"start": m.group(1), "end": m.group(2), "size": m.group(3), "perms": m.group(5), "file": os.path.basename(m.group(6)) or ""})

data = {
    "file": {
        "name": "licchk.stripped", "format": "ELF64", "machine": "x86-64", "type": "DYN (PIE)",
        "size": os.path.getsize(BIN), "sha256": hashlib.sha256(open(BIN, "rb").read()).hexdigest(),
        "entry": int(re.search(r"Entry point address:\s+(0x[0-9a-f]+)", sh("readelf", "-h", BIN)).group(1), 16),
        "kuna": sh("kuna", "--version").strip(),
    },
    "sections": sections,
    "functions": funcs,
    "xrefs": xrefs,
    "strings": strings,
    "cfg": cfg("sub_1280"),
    "debug": {
        "base": BASE, "pc": BASE + 0x1380, "regs": regs, "stack": stack,
        "bt": [{"n": int(n), "pc": pc, "sym": s, "lib": os.path.basename(l) if l else ""} for n, pc, s, l in bt],
        "maps": maps, "args": ["alice", "1A2B-1A2B-0042-0F00"], "pid": int(pid.group(1)) if pid else None,
    },
}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w") as fh:
    fh.write("// Generated by design/sample/gen.py from the real licchk sample (objdump, kuna, nm, strings, gdb). Do not edit.\n")
    fh.write("window.SONDA = " + json.dumps(data, separators=(",", ":")) + ";\n")
# The same data as plain JSON, embedded by the sonda-gpui theme preview.
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "sonda.json"), "w") as fh:
    json.dump(data, fh, separators=(",", ":"))
print(f"{OUT}: {len(funcs)} functions, {len(insns)} insns, {len(xrefs)} xrefs, {len(strings)} strings, "
      f"{len(data['cfg']['blocks'])} blocks, {len(regs)} regs, {len(maps)} maps")
