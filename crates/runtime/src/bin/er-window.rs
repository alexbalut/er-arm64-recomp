//! Load a synthetic PE32+, install a TEB, and open an AppKit window.
//!
//! `er-window --check` orders the window front, confirms it is visible, and
//! closes it. The image is built by the runtime. No game file is read.

use std::env;
use std::process::ExitCode;

use runtime::loader::{demo_image, load, DEMO_PREFERRED_BASE};
use runtime::teb::{self, TEB_SELF};
use runtime::window::open_window;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        usage();
        return ExitCode::SUCCESS;
    }
    let mut check = false;
    let mut seconds: i32 = 2;
    let mut width = 960u32;
    let mut height = 540u32;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--check" => check = true,
            "--seconds" => {
                index += 1;
                let Some(value) = args.get(index).and_then(|s| s.parse::<i32>().ok()) else {
                    eprintln!("error: --seconds needs an integer");
                    return ExitCode::from(2);
                };
                seconds = value;
            }
            "--width" => {
                index += 1;
                let Some(value) = args.get(index).and_then(|s| s.parse::<u32>().ok()) else {
                    eprintln!("error: --width needs an integer");
                    return ExitCode::from(2);
                };
                width = value;
            }
            "--height" => {
                index += 1;
                let Some(value) = args.get(index).and_then(|s| s.parse::<u32>().ok()) else {
                    eprintln!("error: --height needs an integer");
                    return ExitCode::from(2);
                };
                height = value;
            }
            other => {
                eprintln!("error: unknown argument '{other}'");
                usage();
                return ExitCode::from(2);
            }
        }
        index += 1;
    }
    if check {
        seconds = 0;
    }

    let actual = DEMO_PREFERRED_BASE + 0x0100_0000;
    let image = match load(&demo_image(), Some(actual)) {
        Ok(image) => image,
        Err(err) => {
            eprintln!("error: load failed: {err}");
            return ExitCode::from(1);
        }
    };
    let self_va = teb::with_current(|teb| teb.get_u64(TEB_SELF));
    println!("loaded preferred 0x{pref:x} actual 0x{act:x}", pref = image.preferred_base, act = image.actual_base);
    println!(
        "relocs applied {}  tls callbacks {} (not called)  teb self 0x{self_va:x}",
        image.relocs_applied,
        image.tls_callbacks.len()
    );
    match open_window("er-arm64-recomp", width, height, seconds) {
        Ok(()) => {
            println!("window: visible");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn usage() {
    println!(
        "er-window [--check] [--seconds N] [--width W] [--height H]\n\
         \n\
         Loads a synthetic PE32+, prints the relocated image and TEB, then opens a window.\n\
         --check orders the window front and closes it without waiting."
    );
}
