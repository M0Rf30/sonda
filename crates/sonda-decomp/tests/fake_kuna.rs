//! The Kuna bridge against stand-in executables: failure reporting, timeout and cancellation.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sonda_decomp::{Cancel, Error, Kuna};

/// Writing an executable and running it while another thread forks can fail with ETXTBSY.
static SERIAL: Mutex<()> = Mutex::new(());

fn fake(dir: &str, script: &str) -> Kuna {
    let dir = std::env::temp_dir().join(format!("sonda-fake-kuna-{}-{dir}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("kuna");
    std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    Kuna::new(path)
}

fn run(kuna: &Kuna) -> Result<sonda_decomp::Decompiled, Error> {
    kuna.decompile_all(Path::new("/bin/true"))
}

#[test]
fn failing_exit_is_an_error_whatever_the_json_looks_like() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let kuna = fake(
        "status",
        r#"echo '{"status":"error"}'; echo 'bad input' >&2; exit 3"#,
    );
    match run(&kuna) {
        Err(Error::Failed { stderr, .. }) => assert_eq!(stderr, "bad input"),
        other => panic!("{other:?}"),
    }
    let kuna = fake("reason", r#"echo '{"error":"no functions"}'; exit 1"#);
    assert!(matches!(run(&kuna), Err(Error::Kuna(m)) if m == "no functions"));
}

#[test]
fn json_without_a_function_list_is_an_error() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let kuna = fake("shape", r#"echo '{"version":2}'"#);
    assert!(matches!(run(&kuna), Err(Error::NoFunctions)));
}

#[test]
fn large_output_and_dash_paths() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // 600 kB of code on stdout: more than a pipe holds, so the reader must keep up.
    let kuna = fake(
        "large",
        r#"printf '{"functions":[{"name":"%s","address":1,"code":"' "$2"; head -c 600000 /dev/zero | tr '\0' a; printf '"}]}'"#,
    );
    let d = kuna.decompile_all(Path::new("-x")).unwrap();
    let f = &d.functions[&1];
    assert_eq!(
        f.name, "./-x",
        "a leading dash must not reach kuna as an option"
    );
    assert_eq!(f.code.len(), 600_000);
}

#[test]
fn a_run_past_the_timeout_is_killed() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let kuna = fake("timeout", "exec sleep 30");
    let started = Instant::now();
    let r = kuna.decompile_all_with(
        Path::new("/bin/true"),
        Duration::from_millis(200),
        &Cancel::new(),
    );
    assert!(matches!(r, Err(Error::TimedOut(_))), "{r:?}");
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn cancelling_stops_a_running_kuna() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let kuna = fake("cancel", "exec sleep 30");
    let cancel = Cancel::new();
    let stopper = {
        let cancel = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            cancel.cancel();
        })
    };
    let started = Instant::now();
    let r = kuna.decompile_all_with(Path::new("/bin/true"), Duration::from_secs(60), &cancel);
    stopper.join().unwrap();
    assert!(matches!(r, Err(Error::Cancelled)), "{r:?}");
    assert!(started.elapsed() < Duration::from_secs(10));
}
