use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use sonda_core::{Analysis, Binary};
use sonda_symbols::signatures::{self, SignatureDb, Signer};
use sonda_symbols::{Debuginfod, SymbolSource, Symbols, build_id_hex, extract, lookup};

fn sample(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../design/sample").join(name)
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sonda-symbols-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const STRIPPED_BUILD_ID: &str = "d7de71b71208ad329aa00b97caef936dbba7db7c";

#[test]
fn build_id_matches_readelf() {
    let data = std::fs::read(sample("licchk.stripped")).unwrap();
    assert_eq!(build_id_hex(&data).unwrap().as_deref(), Some(STRIPPED_BUILD_ID));
    // The same string `readelf -n` prints, when readelf is around.
    if let Ok(out) = Command::new("readelf").arg("-n").arg(sample("licchk.stripped")).output() {
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains(&format!("Build ID: {STRIPPED_BUILD_ID}")), "{text}");
    }
}

#[test]
fn symtab_of_unstripped_sample() {
    let data = std::fs::read(sample("licchk")).unwrap();
    let syms = extract(&data, SymbolSource::Binary).unwrap();
    for (addr, name) in [(0x1240, "checksum"), (0x1280, "parse_key"), (0x1380, "verify")] {
        let s = &syms.functions[&addr];
        assert_eq!(s.name, name);
        assert_eq!(s.source, SymbolSource::Binary);
    }
    assert_eq!(syms.functions[&0x1240].size, 57);
    assert_eq!(syms.functions[&0x1400].name, "decrypt.constprop.0");
    // Imports have no address and must not appear.
    assert!(syms.functions.values().all(|s| s.name != "puts"));
    let names: Vec<_> = syms.apply_names().filter(|(a, _)| *a == 0x1380).collect();
    assert_eq!(names, [(0x1380, "verify")]);
}

#[test]
fn lookup_uses_the_binary_own_symbols() {
    let path = sample("licchk");
    let syms = lookup(&path, &std::fs::read(&path).unwrap()).unwrap().unwrap();
    assert_eq!(syms.functions[&0x1380].name, "verify");
}

#[test]
fn warp_round_trip_recovers_names_on_stripped() {
    let full = Binary::open(sample("licchk")).unwrap();
    let stripped = Binary::open(sample("licchk.stripped")).unwrap();
    let full_an = Analysis::run(&full);
    let stripped_an = Analysis::run(&stripped);
    let symbols = extract(&full.data, SymbolSource::Binary).unwrap();

    let bytes = signatures::write(&full, &full_an, &symbols).unwrap();
    let db = SignatureDb::from_bytes("licchk.warp", &bytes).unwrap();
    assert!(db.len() >= 4);

    let found = db.identify(&stripped, &stripped_an);
    for (addr, name) in [(0x1240, "checksum"), (0x1280, "parse_key"), (0x1380, "verify"), (0x1400, "decrypt.constprop.0")] {
        let s = found.functions.get(&addr).unwrap_or_else(|| panic!("{name} at {addr:#x} not matched: {found:?}"));
        assert_eq!(s.name, name);
        assert_eq!(s.source, SymbolSource::Warp("licchk.warp".into()));
    }
    // And the stripped binary really had no names of its own for them.
    assert!(!extract(&stripped.data, SymbolSource::Binary).unwrap().functions.contains_key(&0x1380));
}

#[test]
fn distinct_functions_have_distinct_guids() {
    let bin = Binary::open(sample("licchk")).unwrap();
    let an = Analysis::run(&bin);
    let guids = Signer::new(&bin).all(&an);
    // Different functions, different GUIDs.
    let distinct: std::collections::HashSet<_> = [0x1240, 0x1280, 0x1380, 0x1400].iter().map(|a| guids[a]).collect();
    assert_eq!(distinct.len(), 4);
}

#[test]
fn guid_is_independent_of_relocated_operands() {
    // `call rel32` / `lea rip+disp` / `mov eax, imm` into the image differ only by operand
    // values after relinking at another place; the GUID must not see them.
    let bin = Binary::open(sample("licchk")).unwrap();
    let an = Analysis::run(&bin);
    let signer = Signer::new(&bin);
    let verify = an.function_at(0x1380).unwrap();
    // `verify` calls parse_key and checksum: rewrite their rel32 displacements.
    let mut moved = verify.clone();
    let mut changed = 0;
    for insn in &mut moved.insns {
        if insn.bytes.first() == Some(&0xe8) {
            insn.bytes[1] ^= 0x10;
            changed += 1;
        }
    }
    assert!(changed >= 2);
    assert_eq!(signer.function_guid(verify), signer.function_guid(&moved));
    // Changing an opcode changes it.
    let mut other = verify.clone();
    other.insns[3].bytes[0] ^= 0x01;
    assert_ne!(signer.function_guid(verify), signer.function_guid(&other));
}

#[test]
fn aarch64_symtab_and_build_id() {
    let data = std::fs::read(sample("licchk.arm64")).unwrap();
    let syms = extract(&data, SymbolSource::Binary).unwrap();
    for name in ["checksum", "parse_key", "verify", "main"] {
        assert!(syms.functions.values().any(|s| s.name == name), "{name} missing: {syms:?}");
    }
    let stripped = std::fs::read(sample("licchk.arm64.stripped")).unwrap();
    let id = build_id_hex(&stripped).unwrap().expect("build id");
    assert_eq!(id.len(), 40);
    if let Ok(out) = Command::new("readelf").arg("-n").arg(sample("licchk.arm64.stripped")).output() {
        assert!(String::from_utf8_lossy(&out.stdout).contains(&format!("Build ID: {id}")));
    }
    assert!(!extract(&stripped, SymbolSource::Binary).unwrap().functions.contains_key(&0xaa0));
}

#[test]
fn aarch64_warp_round_trip_recovers_names_on_stripped() {
    let full = Binary::open(sample("licchk.arm64")).unwrap();
    let stripped = Binary::open(sample("licchk.arm64.stripped")).unwrap();
    let full_an = Analysis::run(&full);
    let stripped_an = Analysis::run(&stripped);
    let symbols = extract(&full.data, SymbolSource::Binary).unwrap();

    let bytes = signatures::write(&full, &full_an, &symbols).unwrap();
    let file = ::warp::WarpFile::from_bytes(&bytes).unwrap();
    assert!(file.chunks.iter().all(|c| {
        let t = &c.header.target;
        t.architecture.as_deref() == Some("aarch64") && t.platform.as_deref() == Some("linux-aarch64")
    }));
    let db = SignatureDb::from_bytes("licchk.warp", &bytes).unwrap();

    let found = db.identify(&stripped, &stripped_an);
    for (addr, name) in [(0x800, "main"), (0x9c0, "checksum"), (0x9e4, "parse_key"), (0xaa0, "verify"), (0xb0c, "decrypt.constprop.0")] {
        let s = found.functions.get(&addr).unwrap_or_else(|| panic!("{name} at {addr:#x} not matched: {found:?}"));
        assert_eq!(s.name, name);
        assert_eq!(s.source, SymbolSource::Warp("licchk.warp".into()));
    }
}

#[test]
fn aarch64_guid_is_independent_of_relocated_operands() {
    let bin = Binary::open(sample("licchk.arm64")).unwrap();
    let an = Analysis::run(&bin);
    let signer = Signer::new(&bin);
    let word = |i: &sonda_core::Insn| u32::from_le_bytes(i.bytes[..4].try_into().unwrap());
    let set = |i: &mut sonda_core::Insn, w: u32| i.bytes = w.to_le_bytes().to_vec();

    // `verify` calls parse_key and checksum with `bl`: change their displacements.
    let verify = an.functions.iter().find(|f| f.insns.iter().filter(|i| i.mnemonic == "bl").count() >= 2).unwrap();
    let mut moved = verify.clone();
    let mut changed = 0;
    for insn in &mut moved.insns {
        if insn.mnemonic == "bl" {
            set(insn, word(insn) ^ 0x10);
            changed += 1;
        }
    }
    assert!(changed >= 1);
    assert_eq!(signer.function_guid(verify), signer.function_guid(&moved));

    // `decrypt` builds the address of its table with adrp + ldr + add: the page and the low 12
    // bits move with the layout (its page is 0 here, so it can only move up).
    let decrypt = an
        .functions
        .iter()
        .find(|f| f.insns.iter().any(|i| i.mnemonic == "adrp") && f.insns.iter().any(|i| i.mnemonic == "add" && i.mem_ref.is_some()))
        .unwrap();
    let mut moved = decrypt.clone();
    let mut changed = 0;
    for insn in &mut moved.insns {
        let w = word(insn);
        if insn.mnemonic == "adrp" {
            // Retarget the page into the data segment (0x1f000, where it stays a pointer).
            set(insn, w ^ (3 << 29) ^ (7 << 5));
            changed += 1;
        } else if insn.mem_ref.is_some() && insn.mnemonic == "add" {
            set(insn, w ^ (0x10 << 10));
            changed += 1;
        }
    }
    assert!(changed >= 2);
    assert_eq!(signer.function_guid(decrypt), signer.function_guid(&moved));

    // Changing an ordinary instruction changes it.
    let mut other = decrypt.clone();
    let i = other.insns.iter().position(|i| i.mem_ref.is_none() && i.mnemonic != "adrp" && i.flow == sonda_core::Flow::Next).unwrap();
    let w = word(&other.insns[i]);
    set(&mut other.insns[i], w ^ 0x1);
    assert_ne!(signer.function_guid(decrypt), signer.function_guid(&other));
}

fn serve(buildid: &str, body: Vec<u8>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let (counter, want) = (hits.clone(), format!("/b/buildid/{buildid}/debuginfo"));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { break };
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            counter.fetch_add(1, Ordering::SeqCst);
            let line = String::from_utf8_lossy(&req);
            let path = line.split_whitespace().nth(1).unwrap_or("");
            let _ = if path == want {
                s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes())
                    .and_then(|_| s.write_all(&body))
            } else {
                s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            };
        }
    });
    (base, hits)
}

#[test]
fn debuginfod_downloads_once_and_reads_cache() {
    let data = std::fs::read(sample("licchk")).unwrap();
    let (base, hits) = serve(STRIPPED_BUILD_ID, data.clone());
    let cache = scratch("cache");
    // The first server doesn't have it; the second does.
    let client = Debuginfod::new(vec![format!("{base}/a"), format!("{base}/b/")], cache.clone());

    let got = client.fetch(STRIPPED_BUILD_ID).unwrap().unwrap();
    assert_eq!(got.path, cache.join(STRIPPED_BUILD_ID).join("debuginfo"));
    assert_eq!(got.url, format!("{base}/b/"));
    assert_eq!(std::fs::read(&got.path).unwrap(), data);
    let after_first = hits.load(Ordering::SeqCst);
    assert_eq!(after_first, 2);

    let again = client.fetch(STRIPPED_BUILD_ID).unwrap().unwrap();
    assert_eq!(again.url, got.url);
    assert_eq!(hits.load(Ordering::SeqCst), after_first, "cache must be respected");

    // Unknown id: every server says 404, which is "not found", not a failure.
    assert!(client.fetch("0123456789abcdef").unwrap().is_none());
    assert!(client.fetch("../etc").is_err());
    let _ = std::fs::remove_dir_all(cache);
}

#[test]
fn debuginfod_unreachable_is_an_error() {
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let cache = scratch("down");
    let client = Debuginfod::new(vec![format!("http://127.0.0.1:{port}")], cache.clone());
    assert!(client.fetch(STRIPPED_BUILD_ID).is_err());
    let _ = std::fs::remove_dir_all(cache);
}

#[test]
fn dwarf_prototypes() {
    let dir = scratch("dwarf");
    let src = dir.join("p.c");
    std::fs::write(
        &src,
        "#include <stdarg.h>\n\
         struct node { int v; };\n\
         typedef unsigned long usz;\n\
         int add(int a, const char *s) { return a + s[0]; }\n\
         usz sum(struct node **n, int k[4], int (*cb)(int), ...) { return (usz)n + k[0] + cb(1); }\n\
         void nop(void) {}\n\
         int main(void) { return add(1, \"x\") + (int)sum(0, 0, 0) ; }\n",
    )
    .unwrap();
    let exe = dir.join("p");
    let ok = Command::new("gcc").args(["-g", "-O0", "-fno-pie", "-no-pie", "-o"]).arg(&exe).arg(&src).status();
    let Ok(status) = ok else {
        eprintln!("gcc not available, skipping DWARF test");
        return;
    };
    assert!(status.success());
    let syms = extract(&std::fs::read(&exe).unwrap(), SymbolSource::LocalDebug).unwrap();
    let proto = |name: &str| {
        syms.functions.values().find(|s| s.name == name).and_then(|s| s.prototype.clone()).unwrap_or_else(|| panic!("{name}: {syms:?}"))
    };
    assert_eq!(proto("add"), "int add(int a, const char *s)");
    assert_eq!(proto("nop"), "void nop(void)");
    assert_eq!(proto("sum"), "usz sum(struct node **n, int *k, int (*cb)(int), ...)");
    assert!(syms.functions.values().any(|s| s.name == "add" && s.size > 0));
    let _ = std::fs::remove_dir_all(dir);
}

/// Needs network access and a debuginfod server: `cargo test -p sonda-symbols -- --ignored`.
#[test]
#[ignore = "network"]
fn debuginfod_archlinux_returns_symbols_for_system_binary() {
    let path = Path::new("/usr/bin/true");
    let data = std::fs::read(path).unwrap();
    let id = build_id_hex(&data).unwrap().expect("system binaries carry a build-id");
    let cache = scratch("net");
    let client = Debuginfod::new(vec!["https://debuginfod.archlinux.org/".into()], cache.clone());
    let fetched = client.fetch(&id).unwrap().unwrap_or_else(|| panic!("debuginfod.archlinux.org has no {id}"));
    let syms: Symbols = extract(&std::fs::read(&fetched.path).unwrap(), SymbolSource::Debuginfod(fetched.url)).unwrap();
    eprintln!("{} functions, e.g. {:?}", syms.functions.len(), syms.functions.iter().next());
    assert!(syms.functions.values().any(|s| s.name == "main"), "{} symbols", syms.functions.len());
    assert!(syms.functions.values().any(|s| s.prototype.is_some()));
    let _ = std::fs::remove_dir_all(cache);
}
