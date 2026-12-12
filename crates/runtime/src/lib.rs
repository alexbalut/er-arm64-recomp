//! Skeleton for the host runtime that recompiled code links against (Phase 3+).
//!
//! Planned modules (see docs/ARCHITECTURE.md):
//! - loader: map the original image layout (sections, relocations, TLS) into
//!   the macOS process at a compatible address;
//! - win32: kernel32/user32/etc. shims (files, virtual memory, sync, threads);
//! - crt: MSVC CRT startup, TLS callbacks, SEH/C++ exception support;
//! - steam: offline single-player Steamworks stub (no online features);
//! - d3d12 / dxgi: Direct3D 12 and DXGI translation onto Metal;
//! - shaders: DXBC/DXIL -> Metal translation and pipeline cache;
//! - input / audio: GameController/keyboard/mouse, CoreAudio.
//!
//! Out of scope by policy: any Easy Anti-Cheat (EAC) bypass or tampering.

/// Runtime subsystems that later phases will implement.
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

/// Lists the planned runtime subsystems.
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
    "runtime: skeleton only (Phase 3+)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_planned_subsystems() {
        let s = planned_subsystems();
        assert_eq!(s.len(), 8);
        assert!(s.contains(&Subsystem::D3D12Metal));
        assert!(status().contains("skeleton"));
    }
}
