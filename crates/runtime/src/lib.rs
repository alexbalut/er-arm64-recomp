//! Host runtime for recompiled Windows x64 code (Phase 3).
//!
//! Implemented here: an image loader (sections, DIR64 and HIGHLOW relocations,
//! TLS template, recorded TLS callbacks), a per-thread TEB, a kernel32 subset
//! (4 KiB guest pages against the host page size, files, timing), an import
//! thunk table that logs unimplemented imports, a thread and an event, a CRT
//! startup hook, a range-only exception dispatcher, an offline Steam stand-in,
//! and an AppKit window.
//!
//! Not started: full .xdata unwind, D3D12/Metal, shaders, input, and audio.
//! Thunks call host implementations. Guest bytes from a loaded image are
//! never executed. No Easy Anti-Cheat work.

pub mod clock;
pub mod crt;
pub mod files;
pub mod imports;
pub mod loader;
pub mod memory;
pub mod seh;
pub mod steam;
pub mod teb;
pub mod threads;
pub mod window;

/// Runtime subsystems. D3D12, shaders, input, and audio stay planned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subsystem {
    Loader,
    Win32,
    Crt,
    SteamStub,
    D3D12Metal,
    Shaders,
    Input,
    Audio,
}

/// Lists the planned runtime subsystems. The length stays 8.
pub fn planned_subsystems() -> Vec<Subsystem> {
    vec![
        Subsystem::Loader,
        Subsystem::Win32,
        Subsystem::Crt,
        Subsystem::SteamStub,
        Subsystem::D3D12Metal,
        Subsystem::Shaders,
        Subsystem::Input,
        Subsystem::Audio,
    ]
}

/// Human-readable status of this crate.
pub fn status() -> &'static str {
    "runtime: phase 3 (loader, TEB, kernel32 subset, import thunks, offline Steam stub, window). D3D12/Metal is not started."
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_planned_subsystems() {
        let subsystems = planned_subsystems();
        assert_eq!(subsystems.len(), 8);
        assert!(subsystems.contains(&Subsystem::D3D12Metal));
        assert!(status().contains("phase 3"));
        assert!(status().contains("not started"));
    }
}
