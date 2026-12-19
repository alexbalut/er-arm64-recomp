//! Compile the AppKit window shim. No objc crate: clang builds one .m file
//! into a static library that the runtime links with Cocoa.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "macos" {
        panic!("the runtime window shim builds on macOS (found {target_os})");
    }
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let src = manifest.join("objc/window.m");
    let obj = out_dir.join("window.o");
    let lib = out_dir.join("liberwindow.a");

    run(
        "clang",
        &[
            "-fobjc-arc",
            "-Wno-deprecated-declarations",
            "-c",
            "-O2",
            src.to_str().unwrap(),
            "-o",
            obj.to_str().unwrap(),
        ],
    );
    run(
        "libtool",
        &["-static", "-o", lib.to_str().unwrap(), obj.to_str().unwrap()],
    );

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=erwindow");
    println!("cargo:rustc-link-lib=framework=Cocoa");
    println!("cargo:rerun-if-changed=objc/window.m");
}

fn run(cmd: &str, args: &[&str]) {
    let output = Command::new(cmd)
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("failed to start {cmd}: {err}"));
    if !output.status.success() {
        panic!(
            "{cmd} {}\n{}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
