//! Recompile a synthetic Windows x64 program and run it on ARM64.
//! The program is not a game binary. Guest bytes are not executed as x86.

use std::process::Command;

use lifter::ir::Ir;
use lifter::{emit_suite, function_map, lift_image, map_flat, Case};
use runtime::imports::{
    guest_program, guest_program_os, GUEST_ENTRY_RVA, GUEST_IAT_DOES_NOT_EXIST, GUEST_IAT_GET_LAST_ERROR,
    GUEST_IAT_SET_LAST_ERROR, OS_FREQ_RVA, OS_IAT_GET_MODULE_HANDLE_A, OS_IAT_GET_PROC_ADDRESS, OS_IAT_LOAD_LIBRARY_A,
    OS_IAT_QPC, OS_IAT_QPF, OS_IAT_VIRTUAL_ALLOC, ThunkTable,
};

#[test]
fn synthetic_guest_recompiles_and_returns_42() {
    let image = guest_program();
    let table = ThunkTable::from_pe(&image).expect("thunks");
    let module = lift_image(&image).unwrap_or_else(|e| panic!("lift: {e}"));
    let unsupported: usize = module.functions.iter().map(|f| f.unsupported).sum();
    assert_eq!(unsupported, 0, "{:?}", module.functions);
    assert_eq!(module.entry, GUEST_ENTRY_RVA);

    let mut imports = Vec::new();
    for func in &module.functions {
        for insn in &func.insns {
            for op in &insn.ops {
                if let Ir::Import { iat_rva } = op {
                    imports.push(*iat_rva);
                }
            }
        }
    }
    assert_eq!(imports, vec![GUEST_IAT_SET_LAST_ERROR, GUEST_IAT_GET_LAST_ERROR, GUEST_IAT_DOES_NOT_EXIST]);

    let (base, mem) = map_flat(&image).expect("map");
    let case = Case {
        name: "guest".into(),
        funcs: function_map(&module),
        entry: module.entry,
        image_base: module.image_base,
        gpr: [0; 16],
        xmm0: 0,
        xmm1: 0,
        xmm2: 0,
        mem,
        mem_base: base,
        gs30: 0,
        expect_rax: Some(42),
        expect_rdx: None,
        expect_xmm0: None,
        expect_mem: None,
    };
    let mut cpp = String::from("#include <time.h>\n");
    cpp.push_str(&emit_suite(&[case]));
    cpp.push_str(&table.emit_host_import());
    assert!(cpp.contains("host_import(g, 0x2058u)"));
    assert!(cpp.contains(&format!("static void guest_f_{GUEST_ENTRY_RVA:x}")));

    let dir = std::env::temp_dir().join(format!("er-recomp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("guest.cpp");
    let bin = dir.join("guest");
    std::fs::write(&src, &cpp).unwrap();
    let compile = Command::new("clang")
        .args(["-arch", "arm64", "-O2", "-std=c++17", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("clang");
    assert!(compile.status.success(), "clang failed\n{}", String::from_utf8_lossy(&compile.stderr));
    let run = Command::new(&bin).output().expect("run");
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "guest failed\nstderr {stderr}\nstdout {}", String::from_utf8_lossy(&run.stdout));
    assert!(stderr.contains("unimplemented import: KERNEL32.dll!DoesNotExist"), "{stderr}");
}

#[test]
fn os_guest_recompiles_and_checks_pointer_thunks() {
    let image = guest_program_os();
    let table = ThunkTable::from_pe(&image).expect("thunks");
    let module = lift_image(&image).unwrap_or_else(|e| panic!("lift: {e}"));
    let unsupported: usize = module.functions.iter().map(|f| f.unsupported).sum();
    assert_eq!(unsupported, 0, "{:?}", module.functions);
    assert_eq!(module.entry, GUEST_ENTRY_RVA);

    let mut imports = Vec::new();
    for func in &module.functions {
        for insn in &func.insns {
            for op in &insn.ops {
                if let Ir::Import { iat_rva } = op {
                    imports.push(*iat_rva);
                }
            }
        }
    }
    assert_eq!(
        imports,
        vec![
            OS_IAT_QPF,
            OS_IAT_QPC,
            OS_IAT_VIRTUAL_ALLOC,
            OS_IAT_GET_MODULE_HANDLE_A,
            OS_IAT_GET_PROC_ADDRESS,
            OS_IAT_LOAD_LIBRARY_A,
        ]
    );

    let (base, mem) = map_flat(&image).expect("map");
    let freq = runtime::clock::query_performance_frequency();
    let case = Case {
        name: "osguest".into(),
        funcs: function_map(&module),
        entry: module.entry,
        image_base: module.image_base,
        gpr: [0; 16],
        xmm0: 0,
        xmm1: 0,
        xmm2: 0,
        mem,
        mem_base: base,
        gs30: 0,
        expect_rax: Some(42),
        expect_rdx: None,
        expect_xmm0: None,
        expect_mem: Some((base + OS_FREQ_RVA as u64, freq)),
    };
    let mut cpp = String::from("#include <time.h>\n");
    cpp.push_str(&emit_suite(&[case]));
    cpp.push_str(&table.emit_host_import());

    let dir = std::env::temp_dir().join(format!("er-recomp-os-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("guest.cpp");
    let bin = dir.join("guest");
    std::fs::write(&src, &cpp).unwrap();
    let compile = Command::new("clang")
        .args(["-arch", "arm64", "-O2", "-std=c++17", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("clang");
    assert!(compile.status.success(), "clang failed\n{}", String::from_utf8_lossy(&compile.stderr));
    let run = Command::new(&bin).output().expect("run");
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success(),
        "guest failed\nstderr {stderr}\nstdout {}",
        String::from_utf8_lossy(&run.stdout)
    );
    assert!(!stderr.contains("unimplemented import"), "{stderr}");
}
