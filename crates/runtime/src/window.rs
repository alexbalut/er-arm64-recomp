//! AppKit window. The implementation is objc/window.m, compiled by build.rs.
//!
//! `seconds == 0` is the check used by `er-window --check`: order front, pump
//! one turn, require the window to be visible, then close. A non-zero status
//! means the window server did not show it. Loader tests do not call this.

use std::ffi::{CString, c_char};

extern "C" {
    fn er_open_window(title: *const c_char, width: i32, height: i32, seconds: i32) -> i32;
}

pub fn open_window(title: &str, width: u32, height: u32, seconds: i32) -> Result<(), String> {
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
