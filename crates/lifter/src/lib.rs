//! Skeleton for the x86-64 -> IR lifting pipeline (Phase 2+).
//!
//! Planned responsibilities (see docs/ARCHITECTURE.md and docs/ROADMAP.md):
//! - function discovery from .pdata/.xdata unwind info, the entry point,
//!   exports and user-supplied symbol manifests;
//! - x86-64 instruction decoding (including VEX/EVEX SIMD used by the game);
//! - control-flow graph construction, jump-table recovery, indirect-branch
//!   resolution;
//! - lifting to a target-independent IR with explicit flags and memory-order
//!   annotations;
//! - code generation to ARM64 (via C++ or LLVM IR) for a Mach-O link.
//!
//! Nothing here lifts code yet; this crate only fixes the workspace layout.

/// Pipeline stages, in execution order. Used by docs and future drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Discover,
    Decode,
    BuildCfg,
    Lift,
    Optimize,
    Codegen,
}

/// Returns the planned stage order.
pub fn planned_stages() -> [Stage; 6] {
    [Stage::Discover, Stage::Decode, Stage::BuildCfg, Stage::Lift, Stage::Optimize, Stage::Codegen]
}

/// Human-readable status of this crate.
pub fn status() -> &'static str {
    "lifter: skeleton only (Phase 2+)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_order_starts_with_discovery_and_ends_with_codegen() {
        let s = planned_stages();
        assert_eq!(s[0], Stage::Discover);
        assert_eq!(s[s.len() - 1], Stage::Codegen);
    }

    #[test]
    fn depends_on_pe64_parser() {
        // The lifter will consume pe64 output; make sure the dependency links.
        assert!(pe64::parse(&[]).is_err());
        assert!(status().contains("skeleton"));
    }
}
