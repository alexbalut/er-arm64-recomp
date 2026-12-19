//! x86-64 to IR lifting pipeline (Phase 2).
//!
//! Discovers functions, decodes a core integer / SSE / AVX subset, lifts it
//! to an IR with explicit flags and memory order, interprets that IR, and
//! emits C++ that can be compiled for ARM64. Inputs are synthetic programs
//! or a PE the user already has locally. Detour stubs are left opaque.
//! Nothing here patches, decrypts, or talks to anti-cheat.

pub mod cpp;
pub mod decode;
pub mod discover;
pub mod image;
pub mod interp;
pub mod ir;
pub mod lift;

use std::collections::{BTreeMap, BTreeSet};

use ir::{fn_name, IrFunc};

pub use cpp::{emit_suite, Case};
pub use image::{image_base, map_flat, synthetic_pe};
pub use interp::{interpret, Cpu};

/// Pipeline stages, in execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Discover,
    Decode,
    BuildCfg,
    Lift,
    Optimize,
    Codegen,
}

pub fn planned_stages() -> [Stage; 6] {
    [Stage::Discover, Stage::Decode, Stage::BuildCfg, Stage::Lift, Stage::Optimize, Stage::Codegen]
}

pub fn status() -> &'static str {
    "lifter: phase 2 prototype (decode, lift, interpret, C++ codegen)"
}

#[derive(Debug, Clone)]
pub struct Module {
    pub image_base: u64,
    pub entry: u32,
    pub functions: Vec<IrFunc>,
    /// Guest RVA to host symbol. This is the indirect-branch dispatch table.
    pub dispatch: BTreeMap<u32, String>,
    pub opaque: Vec<(u32, u32)>,
}

pub fn lift_image(data: &[u8]) -> Result<Module, String> {
    let img = pe64::parse(data).map_err(|e| e.to_string())?;
    let found = discover::discover(&img, data)?;
    let iat = import_slots(&img, data);
    let mut functions = Vec::with_capacity(found.functions.len());
    let mut dispatch = BTreeMap::new();
    for func in &found.functions {
        let ir = lift::lift_function(func, found.image_base, &iat);
        dispatch.insert(ir.rva, fn_name(ir.rva));
        functions.push(ir);
    }
    Ok(Module {
        image_base: found.image_base,
        entry: found.entry,
        functions,
        dispatch,
        opaque: found.opaque,
    })
}

/// IAT slot RVAs from the import and delay-import directories.
/// Symbol `i` is `iat_rva + i * 8` when every thunk in that DLL was parsed.
fn import_slots(img: &pe64::PeImage, data: &[u8]) -> BTreeSet<u32> {
    let report = pe64::imports::parse_import_report(img, data);
    let mut slots = BTreeSet::new();
    for table in [&report.imports, &report.delay_imports] {
        for dll in &table.dlls {
            if dll.iat_rva == 0 {
                continue;
            }
            for (index, _) in dll.symbols.iter().enumerate() {
                let Some(slot) = (index as u32).checked_mul(8).and_then(|off| dll.iat_rva.checked_add(off)) else {
                    continue;
                };
                slots.insert(slot);
            }
        }
    }
    slots
}

pub fn function_map(module: &Module) -> BTreeMap<u32, IrFunc> {
    module.functions.iter().cloned().map(|f| (f.rva, f)).collect()
}

/// Run the lifted entry point. `mem` is the flat guest image indexed by RVA.
pub fn run_entry(module: &Module, mem: Vec<u8>, cpu: &mut Cpu) -> Result<u64, String> {
    let _ = mem;
    interpret(&function_map(module), module.entry, cpu)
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
        assert!(pe64::parse(&[]).is_err());
        assert!(status().contains("phase 2"));
    }

    #[test]
    fn indirect_call_outside_the_iat_is_unsupported() {
        let image = synthetic_pe(&[0xFF, 0x15, 0x00, 0x00, 0x00, 0x00, 0xC3]);
        let module = lift_image(&image).expect("lift");
        let unsupported: usize = module.functions.iter().map(|f| f.unsupported).sum();
        assert!(unsupported > 0, "rip-relative call with no import slot");
    }

    #[test]
    fn interpreter_refuses_an_import_slot() {
        use std::collections::BTreeMap;

        use ir::{Ir, IrFunc, IrInsn};
        let func = IrFunc {
            rva: 0x1000,
            name: "f_1000".into(),
            insns: vec![IrInsn {
                rva: 0x1000,
                len: 6,
                ops: vec![Ir::Import { iat_rva: 0x2058 }, Ir::Ret],
                fallthrough: None,
            }],
            unsupported: 0,
        };
        let mut funcs = BTreeMap::new();
        funcs.insert(func.rva, func);
        let mut cpu = Cpu::new(0, vec![0; 0x200]);
        let err = interpret(&funcs, 0x1000, &mut cpu).unwrap_err();
        assert!(err.contains("import slot 0x2058"), "{err}");
    }
}
