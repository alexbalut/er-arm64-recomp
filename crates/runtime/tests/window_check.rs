//! The window check runs in its own process so AppKit is on the main thread.
//! Loader failures and window-server failures are different messages.

use std::process::Command;

#[test]
fn check_loads_an_image_and_opens_a_window() {
    let output = Command::new(env!("CARGO_BIN_EXE_er-window"))
        .arg("--check")
        .output()
        .expect("er-window");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.contains("loaded preferred"), "{stdout}");
    assert!(stdout.contains("tls callbacks 1 (not called)"), "{stdout}");
    assert!(
        output.status.success(),
        "window server:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("window: visible"), "{stdout}");
}
