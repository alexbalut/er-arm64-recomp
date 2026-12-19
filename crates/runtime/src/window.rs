//! AppKit window. The implementation is objc/window.m, compiled by build.rs.
//!
//! `seconds == 0` is the check used by `er-window --check`: order front, pump
//! one turn, require the window to be visible, then close. A non-zero status
//! means the window server did not show it. Loader tests do not call this.
//!
//! AppKit creates the window on the main thread. `er-window` is that thread.
//! A caller on another thread, including a unit test, runs the same
//! `er_open_window` in a short helper process.

use std::ffi::{CString, c_char};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

extern "C" {
    fn er_open_window(title: *const c_char, width: i32, height: i32, seconds: i32) -> i32;
    fn pthread_main_np() -> i32;
}

pub fn open_window(title: &str, width: u32, height: u32, seconds: i32) -> Result<(), String> {
    if unsafe { pthread_main_np() } != 0 {
        open_window_here(title, width, height, seconds)
    } else {
        open_window_helper(title, width, height, seconds)
    }
}

fn open_window_here(title: &str, width: u32, height: u32, seconds: i32) -> Result<(), String> {
    let c_title = CString::new(title).map_err(|_| "window title contains an interior NUL".to_string())?;
    let status = unsafe { er_open_window(c_title.as_ptr(), width as i32, height as i32, seconds) };
    if status == 0 {
        Ok(())
    } else {
        Err(format!(
            "window server did not show a window (status {status}). The image loader does not depend on this."
        ))
    }
}

fn open_window_helper(title: &str, width: u32, height: u32, seconds: i32) -> Result<(), String> {
    let bin = helper_bin()?;
    let output = Command::new(bin)
        .args([title, &width.to_string(), &height.to_string(), &seconds.to_string()])
        .output()
        .map_err(|err| format!("window helper failed to start: {err}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "window server did not show a window (status {}). The image loader does not depend on this.\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

fn helper_bin() -> Result<PathBuf, String> {
    static BIN: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    BIN.get_or_init(compile_helper).clone()
}

fn compile_helper() -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("er-window-helper-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|err| err.to_string())?;
    let caller = dir.join("caller.c");
    let bin = dir.join("open");
    std::fs::write(
        &caller,
        r#"#include <stdlib.h>
int er_open_window(const char *title, int width, int height, int seconds);
int main(int argc, char **argv) {
  if (argc != 5) return 3;
  return er_open_window(argv[1], atoi(argv[2]), atoi(argv[3]), atoi(argv[4]));
}
"#,
    )
    .map_err(|err| err.to_string())?;
    let window_m = Path::new(env!("CARGO_MANIFEST_DIR")).join("objc/window.m");
    let output = Command::new("clang")
        .args([
            "-arch",
            "arm64",
            "-fobjc-arc",
            "-O2",
            "-Wno-deprecated-declarations",
            "-framework",
            "Cocoa",
            "-o",
        ])
        .arg(&bin)
        .arg(&caller)
        .arg(&window_m)
        .output()
        .map_err(|err| format!("clang failed to start: {err}"))?;
    if !output.status.success() {
        return Err(format!("clang failed to build the window helper\n{}", String::from_utf8_lossy(&output.stderr)));
    }
    Ok(bin)
}
