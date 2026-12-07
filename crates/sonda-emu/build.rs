//! Unicorn's QEMU core uses 128-bit atomics, which on Linux come from libatomic (gcc/clang do not
//! inline them); the Rust bindings do not link it themselves.

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "linux") {
        println!("cargo:rustc-link-lib=atomic");
    }
}
