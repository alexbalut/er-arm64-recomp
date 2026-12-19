//! Lift a synthetic program, or a PE32+ the user points at, and print the IR.
//!
//! `er-lift --self-test` runs the built-in add program through the interpreter.
//! A path argument lifts only the entry function and its direct callees. The
//! tool never writes the input file.

use std::collections::BTreeMap;
use std::env;
use std::process::ExitCode;

use lifter::decode::format_insn;
use lifter::interp::Cpu;
use lifter::{function_map, image_base, interpret, lift_image, map_flat, synthetic_pe};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "er-lift --self-test\n    er-lift <pe32+>   (read-only; entry function and direct callees)\n"
        );
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--self-test") {
        return self_test();
    }
    let path = &args[0];
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: cannot read '{path}': {e}");
            return ExitCode::from(1);
        }
    };
    match lift_image(&data) {
        Ok(module) => {
            println!("image base 0x{:x}", module.image_base);
            println!("entry rva 0x{:x}", module.entry);
            println!("dispatch entries {}", module.dispatch.len());
            for func in &module.functions {
                println!(
                    "function {} rva 0x{:x}  insns {}  unsupported {}",
                    func.name,
                    func.rva,
                    func.insns.len(),
                    func.unsupported
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn self_test() -> ExitCode {
    // mov rax, rcx; add rax, rdx; ret
    let code = [0x48, 0x89, 0xC8, 0x48, 0x01, 0xD0, 0xC3];
    let image = synthetic_pe(&code);
    let module = match lift_image(&image) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("self-test lift failed: {e}");
            return ExitCode::from(1);
        }
    };
    let (base, mem) = match map_flat(&image) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("self-test map failed: {e}");
            return ExitCode::from(1);
        }
    };
    if base != image_base() {
        eprintln!("self-test base 0x{base:x}");
        return ExitCode::from(1);
    }
    let mut cpu = Cpu::new(base, mem);
    cpu.gpr[1] = 20;
    cpu.gpr[2] = 22;
    let map: BTreeMap<_, _> = function_map(&module);
    match interpret(&map, module.entry, &mut cpu) {
        Ok(rax) if rax == 42 => {
            println!("self-test ok  (rax {rax})");
            let _ = format_insn;
            ExitCode::SUCCESS
        }
        Ok(rax) => {
            eprintln!("self-test rax {rax}, expected 42");
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("self-test exec failed: {e}");
            ExitCode::from(1)
        }
    }
}
