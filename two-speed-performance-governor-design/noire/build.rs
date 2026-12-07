//! Link the Win32 import libraries that the hand-written `extern "system"`
//! blocks in `v5_common::ffi` need. Works for both `x86_64-pc-windows-gnu`
//! (MinGW ships lib*.a import libraries for every name below) and
//! `x86_64-pc-windows-msvc`.
//!
//! `setupapi`/`cfgmgr32`/`wevtapi` are linked so downstream code (device
//! enumeration for the IRQ advisor GUI, channel diagnostics) can use them
//! without touching build.rs again; the linker drops unused imports.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }
    for lib in [
        "kernel32", "user32", "advapi32", "ntdll", "pdh", "tdh", "powrprof", "wevtapi", "setupapi",
        "cfgmgr32",
    ] {
        println!("cargo:rustc-link-lib=dylib={lib}");
    }
}
