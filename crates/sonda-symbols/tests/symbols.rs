use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use sonda_core::{Analysis, Binary};
use sonda_symbols::signatures::{self, SignatureDb, Signer};
use sonda_symbols::{
    AltLink, Debuginfod, SymbolSource, Symbols, build_id_hex, extract, extract_with, lookup,
    lookup_with,
};

fn sample(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../design/sample")
        .join(name)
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
    assert_eq!(
        build_id_hex(&data).unwrap().as_deref(),
        Some(STRIPPED_BUILD_ID)
    );
    // The same string `readelf -n` prints, when readelf is around.
    if let Ok(out) = Command::new("readelf")
        .arg("-n")
        .arg(sample("licchk.stripped"))
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains(&format!("Build ID: {STRIPPED_BUILD_ID}")),
            "{text}"
        );
    }
}

#[test]
fn symtab_of_unstripped_sample() {
    let data = std::fs::read(sample("licchk")).unwrap();
    let syms = extract(&data, SymbolSource::Binary).unwrap();
    for (addr, name) in [
        (0x1240, "checksum"),
        (0x1280, "parse_key"),
        (0x1380, "verify"),
    ] {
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
    let syms = lookup(&path, &std::fs::read(&path).unwrap())
        .unwrap()
        .unwrap();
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
    for (addr, name) in [
        (0x1240, "checksum"),
        (0x1280, "parse_key"),
        (0x1380, "verify"),
        (0x1400, "decrypt.constprop.0"),
    ] {
        let s = found
            .functions
            .get(&addr)
            .unwrap_or_else(|| panic!("{name} at {addr:#x} not matched: {found:?}"));
        assert_eq!(s.name, name);
        assert_eq!(s.source, SymbolSource::Warp("licchk.warp".into()));
    }
    // And the stripped binary really had no names of its own for them.
    assert!(
        !extract(&stripped.data, SymbolSource::Binary)
            .unwrap()
            .functions
            .contains_key(&0x1380)
    );
}

#[test]
fn distinct_functions_have_distinct_guids() {
    let bin = Binary::open(sample("licchk")).unwrap();
    let an = Analysis::run(&bin);
    let guids = Signer::new(&bin).all(&an);
    // Different functions, different GUIDs.
    let distinct: std::collections::HashSet<_> = [0x1240, 0x1280, 0x1380, 0x1400]
        .iter()
        .map(|a| guids[a])
        .collect();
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
        assert!(
            syms.functions.values().any(|s| s.name == name),
            "{name} missing: {syms:?}"
        );
    }
    let stripped = std::fs::read(sample("licchk.arm64.stripped")).unwrap();
    let id = build_id_hex(&stripped).unwrap().expect("build id");
    assert_eq!(id.len(), 40);
    if let Ok(out) = Command::new("readelf")
        .arg("-n")
        .arg(sample("licchk.arm64.stripped"))
        .output()
    {
        assert!(String::from_utf8_lossy(&out.stdout).contains(&format!("Build ID: {id}")));
    }
    assert!(
        !extract(&stripped, SymbolSource::Binary)
            .unwrap()
            .functions
            .contains_key(&0xaa0)
    );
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
        t.architecture.as_deref() == Some("aarch64")
            && t.platform.as_deref() == Some("linux-aarch64")
    }));
    let db = SignatureDb::from_bytes("licchk.warp", &bytes).unwrap();

    let found = db.identify(&stripped, &stripped_an);
    for (addr, name) in [
        (0x800, "main"),
        (0x9c0, "checksum"),
        (0x9e4, "parse_key"),
        (0xaa0, "verify"),
        (0xb0c, "decrypt.constprop.0"),
    ] {
        let s = found
            .functions
            .get(&addr)
            .unwrap_or_else(|| panic!("{name} at {addr:#x} not matched: {found:?}"));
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
    let verify = an
        .functions
        .iter()
        .find(|f| f.insns.iter().filter(|i| i.mnemonic == "bl").count() >= 2)
        .unwrap();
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
        .find(|f| {
            f.insns.iter().any(|i| i.mnemonic == "adrp")
                && f.insns
                    .iter()
                    .any(|i| i.mnemonic == "add" && i.mem_ref.is_some())
        })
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
    let i = other
        .insns
        .iter()
        .position(|i| {
            i.mem_ref.is_none() && i.mnemonic != "adrp" && i.flow == sonda_core::Flow::Next
        })
        .unwrap();
    let w = word(&other.insns[i]);
    set(&mut other.insns[i], w ^ 0x1);
    assert_ne!(signer.function_guid(decrypt), signer.function_guid(&other));
}

fn serve(buildid: &str, body: Vec<u8>) -> (String, Arc<AtomicUsize>) {
    serve_all(&[(buildid, body)])
}

/// A debuginfod server for `/b/buildid/<id>/debuginfo` that has these bodies and says 404 to the rest.
fn serve_all(files: &[(&str, Vec<u8>)]) -> (String, Arc<AtomicUsize>) {
    let files: Vec<(String, Vec<u8>)> = files
        .iter()
        .map(|(id, body)| (format!("/b/buildid/{id}/debuginfo"), body.clone()))
        .collect();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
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
            let _ = if let Some((_, body)) = files.iter().find(|(want, _)| want == path) {
                s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .and_then(|_| s.write_all(body))
            } else {
                s.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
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
    let client = Debuginfod::new(
        vec![format!("{base}/a"), format!("{base}/b/")],
        cache.clone(),
    );

    let got = client.fetch(STRIPPED_BUILD_ID).unwrap().unwrap();
    assert_eq!(got.path, cache.join(STRIPPED_BUILD_ID).join("debuginfo"));
    assert_eq!(got.url, format!("{base}/b/"));
    assert_eq!(std::fs::read(&got.path).unwrap(), data);
    let after_first = hits.load(Ordering::SeqCst);
    assert_eq!(after_first, 2);

    let again = client.fetch(STRIPPED_BUILD_ID).unwrap().unwrap();
    assert_eq!(again.url, got.url);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        after_first,
        "cache must be respected"
    );

    // Unknown id: every server says 404, which is "not found", not a failure.
    assert!(client.fetch("0123456789abcdef").unwrap().is_none());
    assert!(client.fetch("../etc").is_err());
    let _ = std::fs::remove_dir_all(cache);
}

#[test]
fn debuginfod_unreachable_is_an_error() {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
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
    let ok = Command::new("gcc")
        .args(["-g", "-O0", "-fno-pie", "-no-pie", "-o"])
        .arg(&exe)
        .arg(&src)
        .status();
    let Ok(status) = ok else {
        eprintln!("gcc not available, skipping DWARF test");
        return;
    };
    assert!(status.success());
    let syms = extract(&std::fs::read(&exe).unwrap(), SymbolSource::LocalDebug).unwrap();
    let proto = |name: &str| {
        syms.functions
            .values()
            .find(|s| s.name == name)
            .and_then(|s| s.prototype.clone())
            .unwrap_or_else(|| panic!("{name}: {syms:?}"))
    };
    assert_eq!(proto("add"), "int add(int a, const char *s)");
    assert_eq!(proto("nop"), "void nop(void)");
    assert_eq!(
        proto("sum"),
        "usz sum(struct node **n, int *k, int (*cb)(int), ...)"
    );
    assert!(
        syms.functions
            .values()
            .any(|s| s.name == "add" && s.size > 0)
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// Needs network access and a debuginfod server: `cargo test -p sonda-symbols -- --ignored`.
#[test]
#[ignore = "network"]
fn debuginfod_archlinux_returns_symbols_for_system_binary() {
    let path = Path::new("/usr/bin/true");
    let data = std::fs::read(path).unwrap();
    let id = build_id_hex(&data)
        .unwrap()
        .expect("system binaries carry a build-id");
    let cache = scratch("net");
    let client = Debuginfod::new(
        vec!["https://debuginfod.archlinux.org/".into()],
        cache.clone(),
    );
    let fetched = client
        .fetch(&id)
        .unwrap()
        .unwrap_or_else(|| panic!("debuginfod.archlinux.org has no {id}"));
    let syms: Symbols = extract(
        &std::fs::read(&fetched.path).unwrap(),
        SymbolSource::Debuginfod(fetched.url),
    )
    .unwrap();
    eprintln!(
        "{} functions, e.g. {:?}",
        syms.functions.len(),
        syms.functions.iter().next()
    );
    assert!(
        syms.functions.values().any(|s| s.name == "main"),
        "{} symbols",
        syms.functions.len()
    );
    assert!(syms.functions.values().any(|s| s.prototype.is_some()));
    let _ = std::fs::remove_dir_all(cache);
}

// --- debuginfod: what is accepted into the cache ---

#[test]
fn debuginfod_rejects_bodies_that_are_not_the_requested_debug_file() {
    let wrong_id = std::fs::read(sample("licchk.arm64")).unwrap();
    for (what, body) in [
        (
            "an HTML page",
            b"<html>Sign in to the guest network</html>".to_vec(),
        ),
        ("another binary", wrong_id),
        (
            "a truncated ELF",
            std::fs::read(sample("licchk")).unwrap()[..200].to_vec(),
        ),
    ] {
        let (base, _) = serve(STRIPPED_BUILD_ID, body);
        let cache = scratch("reject");
        let client = Debuginfod::new(vec![format!("{base}/b")], cache.clone());
        assert!(
            client.fetch(STRIPPED_BUILD_ID).is_err(),
            "{what} was accepted"
        );
        let dir = cache.join(STRIPPED_BUILD_ID);
        assert!(!dir.join("debuginfo").exists(), "{what} was cached");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert!(leftovers.is_empty(), "{what} left {leftovers:?}");
        let _ = std::fs::remove_dir_all(cache);
    }
}

#[test]
fn debuginfod_remembers_ids_no_server_has() {
    let (base, hits) = serve(STRIPPED_BUILD_ID, Vec::new());
    let cache = scratch("negative");
    let client = Debuginfod::new(vec![format!("{base}/b")], cache.clone());
    assert!(client.fetch("0123456789abcdef").unwrap().is_none());
    let after_first = hits.load(Ordering::SeqCst);
    assert_eq!(after_first, 1);
    assert!(client.fetch("0123456789abcdef").unwrap().is_none());
    assert_eq!(
        hits.load(Ordering::SeqCst),
        after_first,
        "a known miss must not be asked again"
    );
    let _ = std::fs::remove_dir_all(cache);
}

#[test]
fn debuginfod_concurrent_fetches_of_one_id_do_not_clobber_each_other() {
    let data = std::fs::read(sample("licchk")).unwrap();
    let (base, _) = serve(STRIPPED_BUILD_ID, data.clone());
    let cache = scratch("concurrent");
    let threads: Vec<_> = (0..6)
        .map(|_| {
            let client = Debuginfod::new(vec![format!("{base}/b")], cache.clone());
            std::thread::spawn(move || client.fetch(STRIPPED_BUILD_ID).unwrap().unwrap().path)
        })
        .collect();
    for t in threads {
        assert_eq!(std::fs::read(t.join().unwrap()).unwrap(), data);
    }
    let _ = std::fs::remove_dir_all(cache);
}

#[test]
fn lookup_replaces_a_damaged_cache_entry() {
    let path = sample("licchk.stripped");
    let stripped = std::fs::read(&path).unwrap();
    let (base, hits) = serve(STRIPPED_BUILD_ID, std::fs::read(sample("licchk")).unwrap());
    let cache = scratch("poisoned");
    let entry = cache.join(STRIPPED_BUILD_ID);
    std::fs::create_dir_all(&entry).unwrap();
    std::fs::write(entry.join("debuginfo"), b"<html>captive portal</html>").unwrap();
    let client = Debuginfod::new(vec![format!("{base}/b")], cache.clone());
    let no_debug = scratch("no-debug-dir");

    let syms = lookup_with(&path, &stripped, &client, &no_debug)
        .unwrap()
        .expect("symbols after refetching");
    assert_eq!(syms.functions[&0x1380].name, "verify");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let _ = std::fs::remove_dir_all(cache);
    let _ = std::fs::remove_dir_all(no_debug);
}

#[test]
fn lookup_continues_past_a_corrupt_local_debug_file() {
    let path = sample("licchk.stripped");
    let stripped = std::fs::read(&path).unwrap();
    let (base, _) = serve(STRIPPED_BUILD_ID, std::fs::read(sample("licchk")).unwrap());
    let cache = scratch("local-corrupt-cache");
    let client = Debuginfod::new(vec![format!("{base}/b")], cache.clone());
    let debug_dir = scratch("local-corrupt");
    let (head, rest) = STRIPPED_BUILD_ID.split_at(2);
    let local = debug_dir
        .join(".build-id")
        .join(head)
        .join(format!("{rest}.debug"));
    std::fs::create_dir_all(local.parent().unwrap()).unwrap();
    // Garbage, then another binary's debug file under this build-id.
    for body in [
        b"not an ELF file".to_vec(),
        std::fs::read(sample("licchk.arm64")).unwrap(),
    ] {
        std::fs::write(&local, body).unwrap();
        let syms = lookup_with(&path, &stripped, &client, &debug_dir)
            .unwrap()
            .expect("debuginfod must still be tried");
        assert_eq!(syms.functions[&0x1380].name, "verify");
        assert!(matches!(
            syms.functions[&0x1380].source,
            SymbolSource::Debuginfod(_)
        ));
    }
    let _ = std::fs::remove_dir_all(cache);
    let _ = std::fs::remove_dir_all(debug_dir);
}

/// A shared object with debug info and the same one stripped of everything but `.dynsym`;
/// `None` without a C compiler and objcopy.
fn shared_object_pair(dir: &Path) -> Option<(Vec<u8>, Vec<u8>)> {
    let src = dir.join("t.c");
    std::fs::write(
        &src,
        "int api(int a) { return a + 1; }\n\
         static int hidden(int a) { return a * 7; }\n\
         int api2(int a) { return hidden(a); }\n",
    )
    .unwrap();
    let (full, stripped) = (dir.join("libt.so"), dir.join("libt.stripped.so"));
    let built = Command::new("gcc")
        .args(["-g", "-O0", "-shared", "-fPIC", "-Wl,--build-id", "-o"])
        .arg(&full)
        .arg(&src)
        .status()
        .ok()?;
    let cut = Command::new("objcopy")
        .arg("--strip-all")
        .arg(&full)
        .arg(&stripped)
        .status()
        .ok()?;
    (built.success() && cut.success()).then(|| {
        (
            std::fs::read(&full).unwrap(),
            std::fs::read(&stripped).unwrap(),
        )
    })
}

#[test]
fn lookup_asks_debuginfod_for_a_stripped_library_that_still_exports_symbols() {
    let dir = scratch("dynsym");
    let Some((full, stripped)) = shared_object_pair(&dir) else {
        eprintln!("gcc/objcopy not available, skipping");
        return;
    };
    let own = extract(&stripped, SymbolSource::Binary).unwrap();
    assert!(
        own.functions.values().any(|s| s.name == "api"),
        "the stripped library exports api: {own:?}"
    );
    assert!(
        own.functions.values().all(|s| s.name != "hidden"),
        "static functions are gone: {own:?}"
    );

    let id = build_id_hex(&stripped).unwrap().expect("build-id");
    let (base, hits) = serve(&id, full);
    let cache = scratch("dynsym-cache");
    let client = Debuginfod::new(vec![format!("{base}/b")], cache.clone());
    let no_debug = scratch("dynsym-nodebug");
    let syms = lookup_with(&dir.join("libt.stripped.so"), &stripped, &client, &no_debug)
        .unwrap()
        .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1, "debuginfod must be asked");
    let proto = |name: &str| {
        syms.functions
            .values()
            .find(|s| s.name == name)
            .and_then(|s| s.prototype.clone())
    };
    assert_eq!(proto("api").as_deref(), Some("int api(int a)"));
    assert!(
        proto("hidden").is_some(),
        "local functions come back from the debug file: {syms:?}"
    );

    // A library that does carry its symtab is answered without any lookup.
    let (base, hits) = serve(&id, Vec::new());
    let client = Debuginfod::new(vec![format!("{base}/b")], scratch("dynsym-cache2"));
    let own_full = lookup_with(
        &dir.join("libt.so"),
        &std::fs::read(dir.join("libt.so")).unwrap(),
        &client,
        &no_debug,
    )
    .unwrap()
    .unwrap();
    assert!(own_full.functions.values().any(|s| s.name == "hidden"));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(cache);
    let _ = std::fs::remove_dir_all(no_debug);
}

#[test]
fn lookup_keeps_the_exports_when_debuginfod_is_down() {
    let dir = scratch("dynsym-offline");
    let Some((_, stripped)) = shared_object_pair(&dir) else {
        eprintln!("gcc/objcopy not available, skipping");
        return;
    };
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let client = Debuginfod::new(
        vec![format!("http://127.0.0.1:{port}")],
        scratch("dynsym-offline-cache"),
    );
    let no_debug = scratch("dynsym-offline-nodebug");
    let syms = lookup_with(&dir.join("libt.stripped.so"), &stripped, &client, &no_debug)
        .unwrap()
        .unwrap();
    assert!(syms.functions.values().any(|s| s.name == "api"));
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(no_debug);
}

// --- DWARF types outside the compilation unit ---

fn uleb(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

const FORM_REF_ADDR: u64 = 0x10;
const FORM_GNU_REF_ALT: u64 = 0x1f20;

/// `.debug_abbrev` for [`Info`]; every `DW_AT_type` is encoded with `type_form`.
fn abbrevs(type_form: u64) -> Vec<u8> {
    let name = (0x03, 0x08); // DW_AT_name, DW_FORM_string
    let ty = (0x49, type_form);
    let low = (0x11, 0x01); // DW_AT_low_pc, DW_FORM_addr
    let high = (0x12, 0x06); // DW_AT_high_pc, DW_FORM_data4
    let mut out = Vec::new();
    let mut add = |code: u8, tag: u8, children: bool, attrs: &[(u64, u64)]| {
        out.extend([code, tag, children as u8]);
        for &(at, form) in attrs {
            uleb(&mut out, at);
            uleb(&mut out, form);
        }
        out.extend([0, 0]);
    };
    add(1, 0x11, true, &[name]); // compile unit
    add(2, 0x24, false, &[name, (0x0b, 0x0b)]); // base type, byte_size data1
    add(3, 0x0f, false, &[ty]); // pointer
    add(4, 0x26, false, &[ty]); // const
    add(5, 0x2e, true, &[name, low, high, ty]); // subprogram returning something
    add(6, 0x05, false, &[name, ty]); // formal parameter
    add(7, 0x01, true, &[ty]); // array
    add(8, 0x21, false, &[(0x2f, 0x07)]); // subrange, upper_bound data8
    add(9, 0x15, true, &[ty]); // subroutine type
    add(10, 0x05, false, &[ty]); // unnamed formal parameter
    add(11, 0x2e, true, &[name, low, high]); // subprogram returning void
    out.push(0);
    out
}

/// A tiny DWARF 4 `.debug_info` writer; DIE references are absolute section offsets.
struct Info {
    buf: Vec<u8>,
    cu: usize,
}

impl Info {
    fn new() -> Self {
        Info {
            buf: Vec::new(),
            cu: 0,
        }
    }
    fn die(&mut self, code: u8) -> u32 {
        let at = self.buf.len() as u32;
        self.buf.push(code);
        at
    }
    fn string(&mut self, s: &str) {
        self.buf.extend(s.bytes());
        self.buf.push(0);
    }
    fn begin(&mut self, name: &str) {
        self.cu = self.buf.len();
        self.buf.extend([0; 4]);
        self.buf.extend(4u16.to_le_bytes());
        self.buf.extend(0u32.to_le_bytes()); // abbrev offset
        self.buf.push(8);
        self.die(1);
        self.string(name);
    }
    fn end(&mut self) {
        self.buf.push(0);
    }
    fn end_cu(&mut self) {
        self.end();
        let len = (self.buf.len() - self.cu - 4) as u32;
        self.buf[self.cu..self.cu + 4].copy_from_slice(&len.to_le_bytes());
    }
    fn base(&mut self, name: &str, size: u8) -> u32 {
        let at = self.die(2);
        self.string(name);
        self.buf.push(size);
        at
    }
    fn typed(&mut self, code: u8, to: u32) -> u32 {
        let at = self.die(code);
        self.buf.extend(to.to_le_bytes());
        at
    }
    fn ptr(&mut self, to: u32) -> u32 {
        self.typed(3, to)
    }
    fn konst(&mut self, to: u32) -> u32 {
        self.typed(4, to)
    }
    /// Opens an array, a subroutine type (`children` follow, then [`Info::end`]).
    fn array(&mut self, of: u32) -> u32 {
        self.typed(7, of)
    }
    fn subr(&mut self, ret: u32) -> u32 {
        self.typed(9, ret)
    }
    fn range(&mut self, upper_bound: u64) {
        self.die(8);
        self.buf.extend(upper_bound.to_le_bytes());
    }
    fn sparam(&mut self, ty: u32) {
        self.typed(10, ty);
    }
    /// Opens a subprogram (params follow, then [`Info::end`]).
    fn sub(&mut self, name: &str, low: u64, size: u32, ret: Option<u32>) {
        self.die(if ret.is_some() { 5 } else { 11 });
        self.string(name);
        self.buf.extend(low.to_le_bytes());
        self.buf.extend(size.to_le_bytes());
        if let Some(ret) = ret {
            self.buf.extend(ret.to_le_bytes());
        }
    }
    fn param(&mut self, name: &str, ty: u32) {
        self.die(6);
        self.string(name);
        self.buf.extend(ty.to_le_bytes());
    }
}

fn dwarf_elf(info: &Info, abbrev: &[u8], altlink: Option<(&str, &[u8])>) -> Vec<u8> {
    use object::write::Object;
    use object::{Architecture, BinaryFormat, Endianness, SectionKind};
    let mut obj = Object::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
    let mut section = |name: &str, data: Vec<u8>| {
        let id = obj.add_section(Vec::new(), name.as_bytes().to_vec(), SectionKind::Debug);
        obj.set_section_data(id, data, 1);
    };
    section(".debug_info", info.buf.clone());
    section(".debug_abbrev", abbrev.to_vec());
    if let Some((path, id)) = altlink {
        section(".gnu_debugaltlink", [path.as_bytes(), &[0], id].concat());
    }
    obj.write().unwrap()
}

fn prototypes(elf: &[u8], alt: &dyn Fn(&AltLink) -> Option<Vec<u8>>) -> Symbols {
    extract_with(elf, SymbolSource::LocalDebug, alt).unwrap()
}

fn proto_of(syms: &Symbols, name: &str) -> Option<String> {
    syms.functions
        .values()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("{name} missing: {syms:?}"))
        .prototype
        .clone()
}

#[test]
fn prototypes_follow_types_in_other_units() {
    let mut t = Info::new();
    t.begin("types.c");
    let ch = t.base("char", 1);
    let int = t.base("int", 4);
    let cch = t.konst(ch);
    let pch = t.ptr(ch);
    let pcch = t.ptr(cch);
    // int (*const)(int)
    let sub = t.subr(int);
    t.sparam(int);
    t.end();
    let fp = t.ptr(sub);
    let cfp = t.konst(fp);
    // int (*)[3]
    let arr = t.array(int);
    t.range(2);
    t.end();
    let parr = t.ptr(arr);
    // int[], upper bound u64::MAX (an overflow when adding one)
    let flex = t.array(int);
    t.range(u64::MAX);
    t.end();
    t.end_cu();

    // A second unit that uses them through DW_FORM_ref_addr, as LTO and dwz output do.
    t.begin("funcs.c");
    t.sub("dup", 0x1000, 0x20, Some(pch));
    t.param("s", pcch);
    t.end();
    t.sub("flex", 0x2000, 0x10, None);
    t.param("k", flex);
    t.end();
    t.sub("misc", 0x3000, 0x10, None);
    t.param("cb", cfp);
    t.param("p", parr);
    t.end();
    t.end_cu();

    let syms = prototypes(&dwarf_elf(&t, &abbrevs(FORM_REF_ADDR), None), &|_| None);
    assert_eq!(
        proto_of(&syms, "dup").as_deref(),
        Some("char *dup(const char *s)")
    );
    assert_eq!(
        proto_of(&syms, "flex").as_deref(),
        Some("void flex(int k[])")
    );
    assert_eq!(
        proto_of(&syms, "misc").as_deref(),
        Some("void misc(int (* const cb)(int), int (*p)[3])")
    );
}

#[test]
fn prototypes_follow_types_in_the_dwz_supplementary_file() {
    let mut sup = Info::new();
    sup.begin("shared");
    let ch = sup.base("char", 1);
    let cch = sup.konst(ch);
    let pch = sup.ptr(ch);
    let pcch = sup.ptr(cch);
    sup.end_cu();
    let sup_elf = dwarf_elf(&sup, &abbrevs(FORM_REF_ADDR), None);

    let mut main = Info::new();
    main.begin("main.c");
    main.sub("dup", 0x1000, 0x20, Some(pch));
    main.param("s", pcch);
    main.end();
    main.end_cu();
    let link_id = [0xab; 20];
    let elf = dwarf_elf(
        &main,
        &abbrevs(FORM_GNU_REF_ALT),
        Some(("/usr/lib/debug/.dwz/shared.debug", &link_id)),
    );

    let asked = std::cell::RefCell::new(Vec::new());
    let syms = prototypes(&elf, &|link| {
        asked
            .borrow_mut()
            .push((link.path.clone(), link.build_id.clone()));
        Some(sup_elf.clone())
    });
    assert_eq!(
        proto_of(&syms, "dup").as_deref(),
        Some("char *dup(const char *s)")
    );
    assert_eq!(
        asked.into_inner(),
        [(
            PathBuf::from("/usr/lib/debug/.dwz/shared.debug"),
            link_id.to_vec()
        )]
    );

    // Without the supplementary file the function keeps its name and gets no prototype, rather
    // than `void dup(int s)`.
    let syms = prototypes(&elf, &|_| None);
    assert_eq!(syms.functions[&0x1000].name, "dup");
    assert_eq!(syms.functions[&0x1000].prototype, None);
}
