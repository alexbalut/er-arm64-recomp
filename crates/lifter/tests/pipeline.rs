//! Synthetic x86-64 programs: lift, interpret, emit C++, compile for ARM64.
//! No game bytes.

use std::process::Command;

use lifter::cpp::{emit_suite, Case};
use lifter::decode::format_insn;
use lifter::interp::Cpu;
use lifter::{function_map, image_base, interpret, lift_image, map_flat, synthetic_pe};

fn i32s(values: [u32; 4]) -> u128 {
    let mut out = 0u128;
    for (i, v) in values.iter().enumerate() {
        out |= (*v as u128) << (i * 32);
    }
    out
}

fn f32s(values: [f32; 4]) -> u128 {
    let mut out = 0u128;
    for (i, v) in values.iter().enumerate() {
        out |= (v.to_bits() as u128) << (i * 32);
    }
    out
}

fn run_interp(code: &[u8], prep: impl FnOnce(&mut Cpu)) -> (lifter::Module, Cpu, u64) {
    let image = synthetic_pe(code);
    let module = lift_image(&image).unwrap_or_else(|e| panic!("lift: {e}"));
    assert!(module.unsupported_count() == 0, "unsupported in {:?}", module.functions.iter().map(|f| f.unsupported).collect::<Vec<_>>());
    let (base, mem) = map_flat(&image).unwrap();
    let mut cpu = Cpu::new(base, mem);
    prep(&mut cpu);
    let rax = interpret(&function_map(&module), module.entry, &mut cpu).unwrap_or_else(|e| {
        for f in &module.functions {
            eprintln!("function 0x{:x}", f.rva);
            for insn in &f.insns {
                eprintln!("  {:04x} {:?}", insn.rva, insn.ops);
            }
        }
        panic!("interp: {e}");
    });
    (module, cpu, rax)
}

trait Unsup {
    fn unsupported_count(&self) -> usize;
}
impl Unsup for lifter::Module {
    fn unsupported_count(&self) -> usize {
        self.functions.iter().map(|f| f.unsupported).sum()
    }
}

fn case_from(name: &str, code: &[u8], prep_gpr: [u64; 16], xmm: [u128; 3], gs30: u64, expect_rax: Option<u64>, expect_xmm0: Option<u128>, expect_mem: Option<(u64, u64)>) -> Case {
    let image = synthetic_pe(code);
    let module = lift_image(&image).expect(name);
    assert_eq!(module.unsupported_count(), 0, "{name}");
    let (base, mem) = map_flat(&image).unwrap();
    assert!(module.dispatch.contains_key(&module.entry), "{name} dispatch");
    assert!(module.dispatch.values().any(|s| s.starts_with("f_")), "{name}");
    Case {
        name: name.into(),
        funcs: function_map(&module),
        entry: module.entry,
        image_base: module.image_base,
        gpr: prep_gpr,
        xmm0: xmm[0],
        xmm1: xmm[1],
        xmm2: xmm[2],
        mem,
        mem_base: base,
        gs30,
        expect_rax,
        expect_rdx: None,
        expect_xmm0,
        expect_mem,
    }
}

#[test]
fn add_and_flags_match_the_interpreter() {
    let code = [0x48, 0x89, 0xC8, 0x48, 0x01, 0xD0, 0xC3];
    let (_m, _c, rax) = run_interp(&code, |cpu| {
        cpu.gpr[1] = 20;
        cpu.gpr[2] = 22;
    });
    assert_eq!(rax, 42);
}

#[test]
fn conditional_move_of_control_flow() {
    // test rcx, rcx; jz L1; mov eax, 2; ret; mov eax, 1; ret
    let mut code = vec![0x48, 0x85, 0xC9, 0x74];
    let jz_at = code.len();
    code.push(0); // rel8 placeholder
    code.extend_from_slice(&[0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3]);
    let target = code.len();
    code[jz_at] = (target as i32 - (jz_at as i32 + 1)) as u8;
    code.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
    let (_m, _, rax) = run_interp(&code, |cpu| cpu.gpr[1] = 0);
    assert_eq!(rax, 1, "zero rcx takes the je");
    let (_m, _, rax) = run_interp(&code, |cpu| cpu.gpr[1] = 5);
    assert_eq!(rax, 2, "nonzero rcx falls through");
}

#[test]
fn memory_increment_and_gs_teb() {
    // mov rax, [rip+disp]; add rax, 1; mov [rip+disp], rax; mov rcx, gs:[0x30]; add rax, rcx; ret
    // data qword lives at rva 0x1100, value 41.
    let mut code = vec![0u8; 0x120];
    // 0x00: 48 8B 05 disp32   mov rax, [rip+disp]  next=7, target=0x100
    code[0] = 0x48;
    code[1] = 0x8B;
    code[2] = 0x05;
    let disp = 0x100i32 - 7;
    code[3..7].copy_from_slice(&disp.to_le_bytes());
    // 0x07: add rax, 1
    code[7..11].copy_from_slice(&[0x48, 0x83, 0xC0, 0x01]);
    // 0x0B: mov [rip+disp], rax  next=0x12, target=0x100, disp=0x100-0x12
    code[0x0B] = 0x48;
    code[0x0C] = 0x89;
    code[0x0D] = 0x05;
    let disp = 0x100i32 - 0x12;
    code[0x0E..0x12].copy_from_slice(&disp.to_le_bytes());
    // 0x12: mov rax, gs:[0x30]   we'll add it into rcx instead so rax stays the stored value
    // 65 48 8B 0C 25 30 00 00 00   mov rcx, gs:[0x30]
    let gs = [0x65, 0x48, 0x8B, 0x0C, 0x25, 0x30, 0x00, 0x00, 0x00];
    code[0x12..0x12 + gs.len()].copy_from_slice(&gs);
    code[0x1B] = 0xC3;
    code[0x100..0x108].copy_from_slice(&41u64.to_le_bytes());

    let (module, cpu, rax) = run_interp(&code, |cpu| cpu.set_gs_u64(0x30, 0x1111_2222_3333_4444));
    assert_eq!(rax, 42, "41+1");
    assert_eq!(cpu.gpr[1], 0x1111_2222_3333_4444, "gs:[0x30]");
    let slot = u64::from_le_bytes(cpu.mem[0x1100..0x1108].try_into().unwrap());
    assert_eq!(slot, 42);
    let load = module.functions[0].insns.iter().find(|i| i.rva == 0x1000).unwrap();
    let stores_ordered = format!("{:?}", load.ops);
    assert!(stores_ordered.contains("Acquire") || module.functions[0].insns.iter().any(|i| format!("{:?}", i.ops).contains("Acquire")));
    assert!(module.functions[0].insns.iter().any(|i| format!("{:?}", i.ops).contains("Release")));
}

#[test]
fn call_push_sse_and_avx() {
    // entry at 0x1000: call +1; ret; mov eax, 7; ret   so callee returns 7
    let call = vec![0xE8, 0x01, 0x00, 0x00, 0x00, 0xC3, 0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3];
    let (_m, _, rax) = run_interp(&call, |_| {});
    assert_eq!(rax, 7);

    // push rcx; pop rax; ret
    let (_m, _, rax) = run_interp(&[0x51, 0x58, 0xC3], |cpu| cpu.gpr[1] = 99);
    assert_eq!(rax, 99);

    let (_m, cpu, _) = run_interp(&[0x0F, 0x58, 0xC1, 0xC3], |cpu| {
        cpu.xmm[0] = f32s([1.0, 2.0, 3.0, 4.0]);
        cpu.xmm[1] = f32s([1.0, 1.0, 1.0, 1.0]);
    });
    assert_eq!(cpu.xmm[0], f32s([2.0, 3.0, 4.0, 5.0]));

    // vaddps xmm0, xmm1, xmm2
    let (_m, cpu, _) = run_interp(&[0xC5, 0xF0, 0x58, 0xC2, 0xC3], |cpu| {
        cpu.xmm[1] = f32s([1.0, 2.0, 3.0, 4.0]);
        cpu.xmm[2] = f32s([10.0, 20.0, 30.0, 40.0]);
    });
    assert_eq!(cpu.xmm[0], f32s([11.0, 22.0, 33.0, 44.0]));
    assert_eq!(cpu.xmm[1], f32s([1.0, 2.0, 3.0, 4.0]), "avx is non-destructive");
}

#[test]
fn jump_table_switch() {
    // Layout relative to the code buffer, which is placed at RVA 0x1000.
    // 0000 cmp ecx, 3
    // 0003 jae default
    // 0005 lea rdx, [rip+table]
    // 000C movsxd rax, dword [rdx+rcx*4]
    // 0010 add rax, rdx
    // 0013 jmp rax
    // 0015 mov eax, 10 / ret
    // 001B mov eax, 20 / ret
    // 0021 mov eax, 30 / ret
    // 0027 xor eax, eax / ret
    // then pad to 0x35 and a rel32 table.
    let mut code = vec![0u8; 0x50];
    code[0x00..0x03].copy_from_slice(&[0x83, 0xF9, 0x03]);
    let jae_next = 0x05i32;
    let default_at = 0x27i32;
    code[0x03] = 0x73;
    code[0x04] = (default_at - jae_next) as u8;
    code[0x05..0x08].copy_from_slice(&[0x48, 0x8D, 0x15]);
    let lea_next = 0x0Ci32;
    let table = 0x35i32;
    code[0x08..0x0C].copy_from_slice(&(table - lea_next).to_le_bytes());
    code[0x0C..0x10].copy_from_slice(&[0x48, 0x63, 0x04, 0x8A]);
    code[0x10..0x13].copy_from_slice(&[0x48, 0x01, 0xD0]);
    code[0x13..0x15].copy_from_slice(&[0xFF, 0xE0]);
    let cases = [(0x15i32, 10u8), (0x1B, 20), (0x21, 30)];
    for (at, imm) in cases {
        code[at as usize] = 0xB8;
        code[at as usize + 1] = imm;
        code[at as usize + 5] = 0xC3;
    }
    code[0x27] = 0x33;
    code[0x28] = 0xC0;
    code[0x29] = 0xC3;
    for (i, (at, _)) in cases.iter().enumerate() {
        let rel = at - table;
        code[table as usize + i * 4..table as usize + i * 4 + 4].copy_from_slice(&rel.to_le_bytes());
    }

    let image = synthetic_pe(&code);
    let module = lift_image(&image).unwrap();
    let entry = module.functions.iter().find(|f| f.rva == 0x1000).unwrap();
    assert!(entry.insns.iter().any(|i| format!("{:?}", i.ops).contains("Switch")), "recovered jump table:\n{}", 
        entry.insns.iter().map(|i| format!("{:04x} {:?}", i.rva, i.ops)).collect::<Vec<_>>().join("\n"));
    for (idx, expect) in [(0u64, 10u64), (1, 20), (2, 30), (3, 0)] {
        let (_m, _, rax) = run_interp(&code, |cpu| cpu.gpr[1] = idx);
        assert_eq!(rax, expect, "index {idx}");
    }
    let _ = format_insn;
}

#[test]
fn cpp_backend_matches_on_arm64() {
    let add = {
        let mut gpr = [0u64; 16];
        gpr[1] = 20;
        gpr[2] = 22;
        case_from("add", &[0x48, 0x89, 0xC8, 0x48, 0x01, 0xD0, 0xC3], gpr, [0, 0, 0], 0, Some(42), None, None)
    };
    let mut cond = vec![0x48, 0x85, 0xC9, 0x74, 0x00];
    // jz at byte 3. Fallthrough is 6 bytes, so the rel8 to the taken path is 6.
    let fallthrough = [0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3];
    cond.extend_from_slice(&fallthrough);
    cond[4] = 6;
    cond.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
    let mut gpr = [0u64; 16];
    gpr[1] = 0;
    let cond_case = case_from("cond", &cond, gpr, [0, 0, 0], 0, Some(1), None, None);

    let sse = case_from(
        "sse",
        &[0x0F, 0x58, 0xC1, 0xC3],
        [0; 16],
        [f32s([1.0, 2.0, 3.0, 4.0]), f32s([1.0, 1.0, 1.0, 1.0]), 0],
        0,
        None,
        Some(f32s([2.0, 3.0, 4.0, 5.0])),
        None,
    );
    let avx = case_from(
        "avx",
        &[0xC5, 0xF0, 0x58, 0xC2, 0xC3],
        [0; 16],
        [0, f32s([1.0, 2.0, 3.0, 4.0]), f32s([10.0, 20.0, 30.0, 40.0])],
        0,
        None,
        Some(f32s([11.0, 22.0, 33.0, 44.0])),
        None,
    );
    let gs = case_from(
        "teb",
        &[0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00, 0xC3],
        [0; 16],
        [0, 0, 0],
        0xABCDu64,
        Some(0xABCD),
        None,
        None,
    );

    let table = absolute_jump_table();
    let mut gpr = [0u64; 16];
    gpr[1] = 1;
    let absjt = case_from("absjt", &table, gpr, [0, 0, 0], 0, Some(20), None, None);

    let mut gpr = [0u64; 16];
    gpr[0] = 7;
    gpr[1] = 6;
    let mut mul = case_from("mul", &[0x48, 0xF7, 0xE1, 0xC3], gpr, [0, 0, 0], 0, Some(42), None, None);
    mul.expect_rdx = Some(0);

    let mut gpr = [0u64; 16];
    gpr[0] = 20;
    gpr[1] = 6;
    let mut div = case_from("div", &[0x48, 0xF7, 0xF1, 0xC3], gpr, [0, 0, 0], 0, Some(3), None, None);
    div.expect_rdx = Some(2);

    let mut gpr = [0u64; 16];
    gpr[0] = 0xFFFF_FFFF;
    let cdqe = case_from("cdqe", &[0x48, 0x98, 0xC3], gpr, [0, 0, 0], 0, Some(u64::MAX), None, None);

    let mut gpr = [0u64; 16];
    gpr[0] = 1;
    gpr[1] = 2;
    let xchg = case_from("xchg", &[0x48, 0x91, 0xC3], gpr, [0, 0, 0], 0, Some(2), None, None);

    let mut gpr = [0u64; 16];
    gpr[5] = 0x1111;
    gpr[1] = 99;
    let leave = case_from(
        "leave",
        &[0x55, 0x48, 0x89, 0xE5, 0x51, 0xC9, 0x48, 0x89, 0xE8, 0xC3],
        gpr,
        [0, 0, 0],
        0,
        Some(0x1111),
        None,
        None,
    );

    let and_a = i32s([0xFFFF_0000, 0x0000_FFFF, 0xFFFF_FFFF, 0x1234_5678]);
    let and_b = i32s([0x0F0F_0F0F, 0x00FF_00FF, 0xF0F0_F0F0, 0xFFFF_FFFF]);
    let andps = case_from(
        "andps",
        &[0x0F, 0x54, 0xC1, 0xC3],
        [0; 16],
        [and_a, and_b, 0],
        0,
        None,
        Some(i32s([0x0F0F_0000, 0x0000_00FF, 0xF0F0_F0F0, 0x1234_5678])),
        None,
    );
    let paddd = case_from(
        "paddd",
        &[0x66, 0x0F, 0xFE, 0xC1, 0xC3],
        [0; 16],
        [i32s([1, 2, 3, 0xFFFF_FFFF]), i32s([10, 20, 30, 2]), 0],
        0,
        None,
        Some(i32s([11, 22, 33, 1])),
        None,
    );

    let cpp = emit_suite(&[add, cond_case, sse, avx, gs, absjt, mul, div, cdqe, xchg, leave, andps, paddd]);
    assert!(cpp.contains("er_dispatch"), "indirect dispatch table must be emitted");
    assert!(cpp.contains("memory_order_acquire") || cpp.contains("memory_order_seq_cst"));

    let dir = std::env::temp_dir().join(format!("er-lift-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("lifted.cpp");
    let bin = dir.join("lifted");
    std::fs::write(&src, &cpp).unwrap();
    let compile = Command::new("clang")
        .args(["-arch", "arm64", "-O2", "-std=c++17", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("clang");
    assert!(
        compile.status.success(),
        "clang failed\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(&bin).output().expect("run");
    assert!(
        run.status.success(),
        "lifted program failed\nstderr {}\nstdout {}",
        String::from_utf8_lossy(&run.stderr),
        String::from_utf8_lossy(&run.stdout)
    );
}

fn absolute_jump_table() -> Vec<u8> {
    // cmp ecx, 3; jae default; lea rax, [rip+table]; jmp qword [rax+rcx*8]
    // Cases return 10, 20, 30. The table holds absolute guest addresses.
    let mut code = vec![0u8; 0x80];
    code[0x00..0x03].copy_from_slice(&[0x83, 0xF9, 0x03]);
    code[0x03] = 0x73;
    code[0x04] = (0x21i32 - 0x05) as u8;
    code[0x05..0x08].copy_from_slice(&[0x48, 0x8D, 0x05]);
    code[0x08..0x0C].copy_from_slice(&(0x30i32 - 0x0C).to_le_bytes());
    code[0x0C..0x0F].copy_from_slice(&[0xFF, 0x24, 0xC8]);
    let cases = [(0x0Fi32, 10u8), (0x15, 20), (0x1B, 30)];
    for (at, imm) in cases {
        code[at as usize] = 0xB8;
        code[at as usize + 1] = imm;
        code[at as usize + 5] = 0xC3;
    }
    code[0x21] = 0x33;
    code[0x22] = 0xC0;
    code[0x23] = 0xC3;
    let base = image_base() + 0x1000;
    for (i, (at, _)) in cases.iter().enumerate() {
        let va = base + *at as u64;
        let slot = 0x30 + i * 8;
        code[slot..slot + 8].copy_from_slice(&va.to_le_bytes());
    }
    code
}

#[test]
fn wider_integer_and_packed_ops_match_hand_results() {
    let (_m, cpu, rax) = run_interp(&[0x48, 0xF7, 0xE1, 0xC3], |cpu| {
        cpu.gpr[0] = 7;
        cpu.gpr[1] = 6;
    });
    assert_eq!(rax, 42);
    assert_eq!(cpu.gpr[2], 0);
    assert!(!cpu.cf, "7*6 fits in rax");

    let (_m, cpu, rax) = run_interp(&[0xF7, 0xE1, 0xC3], |cpu| {
        cpu.gpr[0] = 0xFFFF_FFFF_8000_0000;
        cpu.gpr[1] = 2;
        cpu.gpr[2] = 0xFFFF_FFFF_0000_0000;
    });
    assert_eq!(rax, 0, "32-bit mul zero-extends eax");
    assert_eq!(cpu.gpr[2], 1, "high half of 0x80000000*2");
    assert!(cpu.cf);

    let (_m, cpu, _) = run_interp(&[0xF6, 0xE1, 0xC3], |cpu| {
        cpu.gpr[0] = 0x1111_0000_0000_0007;
        cpu.gpr[1] = 6;
    });
    assert_eq!(cpu.gpr[0], 0x1111_0000_0000_002A, "8-bit mul writes ax");

    let (_m, cpu, rax) = run_interp(&[0x48, 0xF7, 0xF1, 0xC3], |cpu| {
        cpu.gpr[0] = 20;
        cpu.gpr[1] = 6;
    });
    assert_eq!(rax, 3);
    assert_eq!(cpu.gpr[2], 2);

    let (_m, cpu, rax) = run_interp(&[0x48, 0x99, 0x48, 0xF7, 0xF9, 0xC3], |cpu| {
        cpu.gpr[0] = (-20i64) as u64;
        cpu.gpr[1] = 6;
        cpu.gpr[2] = 5;
    });
    assert_eq!(rax, (-3i64) as u64);
    assert_eq!(cpu.gpr[2], (-2i64) as u64);

    let (_m, _, rax) = run_interp(&[0xF6, 0xF1, 0xC3], |cpu| {
        cpu.gpr[0] = 20;
        cpu.gpr[1] = 6;
    });
    assert_eq!(rax, 0x0203, "8-bit div writes ah:al");

    let (_m, cpu, rax) = run_interp(&[0x69, 0xC0, 0x07, 0x00, 0x00, 0x00, 0xC3], |cpu| cpu.gpr[0] = 6);
    assert_eq!(rax, 42, "three-operand imul");
    assert!(!cpu.cf);

    let (_m, cpu, rax) = run_interp(&[0x48, 0x98, 0xC3], |cpu| {
        cpu.gpr[0] = 0xFFFF_FFFF;
        cpu.zf = true;
        cpu.cf = true;
        cpu.sf = false;
    });
    assert_eq!(rax, u64::MAX);
    assert!(cpu.zf && cpu.cf && !cpu.sf, "cdqe leaves flags alone");

    let (_m, _, rax) = run_interp(&[0x98, 0xC3], |cpu| cpu.gpr[0] = 0xFFFF);
    assert_eq!(rax, 0xFFFF_FFFF, "cwde sign-extends ax into eax");

    let (_m, cpu, _) = run_interp(&[0x66, 0xF7, 0xE1, 0xC3], |cpu| {
        cpu.gpr[0] = 0x1111_0000_0000_0007;
        cpu.gpr[1] = 6;
        cpu.gpr[2] = 0x2222_0000_0000_0099;
    });
    assert_eq!(cpu.gpr[0], 0x1111_0000_0000_002A, "16-bit mul writes ax");
    assert_eq!(cpu.gpr[2], 0x2222_0000_0000_0000, "16-bit mul writes dx");

    let (_m, cpu, _) = run_interp(&[0x66, 0xF7, 0xF1, 0xC3], |cpu| {
        cpu.gpr[0] = 20;
        cpu.gpr[1] = 6;
        cpu.gpr[2] = 0;
    });
    assert_eq!(cpu.gpr[0] & 0xFFFF, 3);
    assert_eq!(cpu.gpr[2] & 0xFFFF, 2);

    let (_m, cpu, _) = run_interp(&[0x66, 0x99, 0xC3], |cpu| {
        cpu.gpr[0] = 0xFFFF;
        cpu.gpr[2] = 0x1111_0000_0000_0000;
    });
    assert_eq!(cpu.gpr[2], 0x1111_0000_0000_FFFF, "cwd sign-fills dx");

    let (_m, cpu, _) = run_interp(&[0x48, 0x99, 0xC3], |cpu| {
        cpu.gpr[0] = u64::MAX;
        cpu.gpr[2] = 7;
        cpu.zf = true;
        cpu.of_ = true;
    });
    assert_eq!(cpu.gpr[2], u64::MAX);
    assert!(cpu.zf && cpu.of_, "cqo leaves flags alone");

    let (_m, cpu, _) = run_interp(&[0x99, 0xC3], |cpu| {
        cpu.gpr[0] = 0xFFFF_FFFF;
        cpu.gpr[2] = 0x2222_0000_0000_0000;
    });
    assert_eq!(cpu.gpr[2], 0xFFFF_FFFF, "cdq writes edx and clears the high half");

    let (_m, cpu, rax) = run_interp(&[0x48, 0x91, 0xC3], |cpu| {
        cpu.gpr[0] = 1;
        cpu.gpr[1] = 2;
    });
    assert_eq!(rax, 2);
    assert_eq!(cpu.gpr[1], 1);

    let (_m, cpu, rax) = run_interp(&[0x91, 0xC3], |cpu| {
        cpu.gpr[0] = 0x1111_1111_1111_1111;
        cpu.gpr[1] = 0x2222_2222_2222_2222;
    });
    assert_eq!(rax, 0x2222_2222);
    assert_eq!(cpu.gpr[1], 0x1111_1111);

    let (_m, cpu, rax) = run_interp(&[0x55, 0x48, 0x89, 0xE5, 0x51, 0xC9, 0x48, 0x89, 0xE8, 0xC3], |cpu| {
        cpu.gpr[5] = 0x1111;
        cpu.gpr[1] = 99;
    });
    assert_eq!(rax, 0x1111, "leave restores rbp");
    assert_eq!(cpu.gpr[5], 0x1111);

    let mut mem_code = vec![0u8; 0x40];
    mem_code[0..4].copy_from_slice(&[0x48, 0x87, 0x10, 0xC3]);
    mem_code[0x20..0x28].copy_from_slice(&99u64.to_le_bytes());
    let slot = image_base() + 0x1020;
    let (_m, cpu, rax) = run_interp(&mem_code, |cpu| {
        cpu.gpr[0] = slot;
        cpu.gpr[2] = 7;
    });
    assert_eq!(rax, slot);
    assert_eq!(cpu.gpr[2], 99);
    assert_eq!(u64::from_le_bytes(cpu.mem[0x1020..0x1028].try_into().unwrap()), 7);
    assert!(cpu.fences >= 1, "xchg with memory is locked");

    let (_m, cpu, _) = run_interp(&[0x0F, 0x54, 0xC1, 0xC3], |cpu| {
        cpu.xmm[0] = i32s([0xFFFF_0000, 0x0000_FFFF, 0xFFFF_FFFF, 0x1234_5678]);
        cpu.xmm[1] = i32s([0x0F0F_0F0F, 0x00FF_00FF, 0xF0F0_F0F0, 0xFFFF_FFFF]);
    });
    assert_eq!(cpu.xmm[0], i32s([0x0F0F_0000, 0x0000_00FF, 0xF0F0_F0F0, 0x1234_5678]));

    let (_m, cpu, _) = run_interp(&[0xC5, 0xF0, 0x54, 0xC2, 0xC3], |cpu| {
        cpu.xmm[1] = i32s([0xFF, 0, 0, 0]);
        cpu.xmm[2] = i32s([0x0F, 0, 0, 0]);
    });
    assert_eq!(cpu.xmm[0], i32s([0x0F, 0, 0, 0]));
    assert_eq!(cpu.xmm[1], i32s([0xFF, 0, 0, 0]), "vandps is non-destructive");

    let (_m, cpu, _) = run_interp(&[0x0F, 0x56, 0xC1, 0xC3], |cpu| {
        cpu.xmm[0] = i32s([0x0F0F_0000, 0, 0, 0]);
        cpu.xmm[1] = i32s([0x00F0_00FF, 0, 0, 0]);
    });
    assert_eq!(cpu.xmm[0], i32s([0x0FFF_00FF, 0, 0, 0]));

    let (_m, cpu, _) = run_interp(&[0x66, 0x0F, 0xFE, 0xC1, 0xC3], |cpu| {
        cpu.xmm[0] = i32s([1, 2, 3, 0xFFFF_FFFF]);
        cpu.xmm[1] = i32s([10, 20, 30, 2]);
    });
    assert_eq!(cpu.xmm[0], i32s([11, 22, 33, 1]));

    let (_m, cpu, _) = run_interp(&[0x66, 0x0F, 0xFA, 0xC1, 0xC3], |cpu| {
        cpu.xmm[0] = i32s([1, 2, 3, 0xFFFF_FFFF]);
        cpu.xmm[1] = i32s([10, 20, 30, 2]);
    });
    assert_eq!(cpu.xmm[0], i32s([(-9i32) as u32, (-18i32) as u32, (-27i32) as u32, (-3i32) as u32]));

    let (_m, cpu, _) = run_interp(&[0xC5, 0xF1, 0xFE, 0xC2, 0xC3], |cpu| {
        cpu.xmm[1] = i32s([1, 2, 3, 4]);
        cpu.xmm[2] = i32s([10, 20, 30, 40]);
    });
    assert_eq!(cpu.xmm[0], i32s([11, 22, 33, 44]));
    assert_eq!(cpu.xmm[1], i32s([1, 2, 3, 4]));
}

#[test]
fn division_by_zero_and_overflow_are_errors() {
    let err = lift_and_fail(&[0x48, 0xF7, 0xF1, 0xC3], |cpu| {
        cpu.gpr[0] = 1;
        cpu.gpr[1] = 0;
    });
    assert!(err.contains("division"), "{err}");

    let err = lift_and_fail(&[0x48, 0xF7, 0xF1, 0xC3], |cpu| {
        cpu.gpr[0] = 0;
        cpu.gpr[1] = 1;
        cpu.gpr[2] = 1;
    });
    assert!(err.contains("overflow"), "{err}");

    let err = lift_and_fail(&[0x48, 0xF7, 0xF9, 0xC3], |cpu| {
        cpu.gpr[0] = 0;
        cpu.gpr[1] = u64::MAX;
        cpu.gpr[2] = 0x8000_0000_0000_0000;
    });
    assert!(err.contains("overflow"), "{err}");
}

fn lift_and_fail(code: &[u8], prep: impl FnOnce(&mut Cpu)) -> String {
    let image = synthetic_pe(code);
    let module = lift_image(&image).unwrap();
    assert_eq!(module.unsupported_count(), 0);
    let (base, mem) = map_flat(&image).unwrap();
    let mut cpu = Cpu::new(base, mem);
    prep(&mut cpu);
    interpret(&function_map(&module), module.entry, &mut cpu).unwrap_err()
}

#[test]
fn absolute_jump_table_switch() {
    let code = absolute_jump_table();
    let image = synthetic_pe(&code);
    let module = lift_image(&image).unwrap();
    let entry = module.functions.iter().find(|f| f.rva == 0x1000).unwrap();
    assert!(
        entry.insns.iter().any(|insn| format!("{:?}", insn.ops).contains("Switch")),
        "recovered absolute jump table:\n{}",
        entry.insns.iter().map(|insn| format!("{:04x} {:?}", insn.rva, insn.ops)).collect::<Vec<_>>().join("\n")
    );
    for (idx, expect) in [(0u64, 10u64), (1, 20), (2, 30), (3, 0)] {
        let (_m, _, rax) = run_interp(&code, |cpu| cpu.gpr[1] = idx);
        assert_eq!(rax, expect, "index {idx}");
    }
}
