//! Interpreter for the IR. Used to check lifted programs against the C++
//! lowering. One guest thread; memory orders are recorded and otherwise
//! behave as plain accesses.

use std::collections::BTreeMap;

use crate::ir::*;

#[derive(Clone, Debug)]
pub struct Cpu {
    pub gpr: [u64; 16],
    pub xmm: [u128; 16],
    pub zf: bool,
    pub sf: bool,
    pub cf: bool,
    pub of_: bool,
    pub pf: bool,
    pub mem: Vec<u8>,
    pub mem_base: u64,
    /// Flat GS block. Offset 0x30 is the TEB self pointer in the Windows ABI.
    pub gs: [u8; 256],
    pub fences: u32,
    pub steps: u32,
}

impl Cpu {
    pub fn new(mem_base: u64, mem: Vec<u8>) -> Self {
        let mut cpu = Cpu {
            gpr: [0; 16],
            xmm: [0; 16],
            zf: false,
            sf: false,
            cf: false,
            of_: false,
            pf: false,
            mem,
            mem_base,
            gs: [0; 256],
            fences: 0,
            steps: 0,
        };
        let top = cpu.mem_base.wrapping_add(cpu.mem.len() as u64).saturating_sub(0x100);
        cpu.gpr[4] = top;
        cpu
    }

    pub fn set_gs_u64(&mut self, off: usize, value: u64) {
        self.gs[off..off + 8].copy_from_slice(&value.to_le_bytes());
    }
}

pub fn interpret(funcs: &BTreeMap<u32, IrFunc>, entry: u32, cpu: &mut Cpu) -> Result<u64, String> {
    exec(funcs, entry, cpu, 0)?;
    Ok(cpu.gpr[0])
}

fn exec(funcs: &BTreeMap<u32, IrFunc>, entry: u32, cpu: &mut Cpu, depth: u32) -> Result<(), String> {
    if depth > 16 {
        return Err("call depth exceeded".into());
    }
    let insns = funcs
        .get(&entry)
        .ok_or_else(|| format!("no lifted function at rva 0x{entry:x}"))?
        .insns
        .clone();
    let mut pc = insns.first().map(|i| i.rva).ok_or_else(|| format!("empty function 0x{entry:x}"))?;
    for _ in 0..100_000 {
        cpu.steps += 1;
        if cpu.steps > 100_000 {
            return Err("step limit".into());
        }
        let insn = insns.iter().find(|i| i.rva == pc).ok_or_else(|| format!("no ir at 0x{pc:x}"))?.clone();
        let mut jumped = false;
        for op in &insn.ops {
            match op {
                Ir::Unsupported { reason } => return Err(reason.clone()),
                Ir::Ret => return Ok(()),
                Ir::Jmp { target } => {
                    pc = *target;
                    jumped = true;
                }
                Ir::Jcc { cond, target } => {
                    if cond.holds(cpu.zf, cpu.sf, cpu.cf, cpu.of_, cpu.pf) {
                        pc = *target;
                    } else {
                        pc = insn.fallthrough.ok_or("jcc without fallthrough")?;
                    }
                    jumped = true;
                }
                Ir::Switch { index, cases, default_rva } => {
                    let v = read_val(cpu, index)?;
                    pc = cases.iter().find(|(n, _)| *n == v).map(|(_, t)| *t).unwrap_or(*default_rva);
                    jumped = true;
                }
                Ir::Call { target } => {
                    exec(funcs, *target, cpu, depth + 1)?;
                }
                other => exec_op(cpu, other)?,
            }
        }
        if !jumped {
            if insn.ops.iter().any(|op| matches!(op, Ir::Ret)) {
                return Ok(());
            }
            pc = insn.fallthrough.ok_or_else(|| format!("no fallthrough at 0x{:x}", insn.rva))?;
        }
    }
    Err("step limit".into())
}

fn exec_op(cpu: &mut Cpu, op: &Ir) -> Result<(), String> {
    match op {
        Ir::Mov { dst, src } => {
            let v = read_val(cpu, src)?;
            write_dst(cpu, dst, v)
        }
        Ir::Lea { dst, addr } => {
            let v = eval_addr(cpu, addr);
            write_dst(cpu, dst, v)
        }
        Ir::Bin { op, dst, lhs, rhs } => exec_bin(cpu, *op, dst, lhs, rhs),
        Ir::Un { op, dst, src } => exec_un(cpu, *op, dst, src),
        Ir::Cmp { lhs, rhs } => {
            let size = val_size(lhs);
            let a = read_val(cpu, lhs)?;
            let b = read_val(cpu, rhs)?;
            let (res, cf) = sub_bits(a, b, size);
            flags_sub(cpu, a, b, res, cf, size);
            Ok(())
        }
        Ir::Test { lhs, rhs } => {
            let size = val_size(lhs);
            let res = (read_val(cpu, lhs)? & read_val(cpu, rhs)?) & mask(size);
            flags_logic(cpu, res, size);
            Ok(())
        }
        Ir::Setcc { dst, cond } => {
            let v = if cond.holds(cpu.zf, cpu.sf, cpu.cf, cpu.of_, cpu.pf) { 1 } else { 0 };
            write_dst(cpu, dst, v)
        }
        Ir::Cmov { dst, src, cond } => {
            if cond.holds(cpu.zf, cpu.sf, cpu.cf, cpu.of_, cpu.pf) {
                let v = read_val(cpu, src)?;
                write_dst(cpu, dst, v)?;
            }
            Ok(())
        }
        Ir::Xchg { a, b } => {
            let va = read_dst(cpu, a)?;
            let vb = read_dst(cpu, b)?;
            write_dst(cpu, a, vb)?;
            write_dst(cpu, b, va)
        }
        Ir::WideMul { src, size, signed } => exec_wide_mul(cpu, src, *size, *signed),
        Ir::WideDiv { src, size, signed } => exec_wide_div(cpu, src, *size, *signed),
        Ir::Cqo { size } => exec_cqo(cpu, *size),
        Ir::Import { iat_rva } => Err(format!("import slot 0x{iat_rva:x} is resolved by the runtime thunk table")),
        Ir::Jmp { .. } | Ir::Jcc { .. } | Ir::Call { .. } | Ir::Switch { .. } | Ir::Ret | Ir::Unsupported { .. } => Ok(()),
    }
}

fn exec_bin(cpu: &mut Cpu, op: BinOp, dst: &Dst, lhs: &Val, rhs: &Val) -> Result<(), String> {
    if matches!(
        op,
        BinOp::AddPs
            | BinOp::SubPs
            | BinOp::MulPs
            | BinOp::DivPs
            | BinOp::XorPs
            | BinOp::AndPs
            | BinOp::OrPs
            | BinOp::AddD
            | BinOp::SubD
    ) {
        let a = read_xmm_val(cpu, lhs)?;
        let b = read_xmm_val(cpu, rhs)?;
        let r = match op {
            BinOp::XorPs => a ^ b,
            BinOp::AndPs => a & b,
            BinOp::OrPs => a | b,
            BinOp::AddD => packed_i32(a, b, false),
            BinOp::SubD => packed_i32(a, b, true),
            other => packed_f32(a, b, other)?,
        };
        return write_dst_xmm(cpu, dst, r);
    }
    let size = dst_size(dst).max(val_size(lhs));
    let a = read_val(cpu, lhs)?;
    let b = read_val(cpu, rhs)?;
    let count_mask = if size == 8 { 63 } else { 31 };
    match op {
        BinOp::Add => {
            let (res, cf) = add_bits(a, b, size);
            flags_add(cpu, a, b, res, cf, size);
            write_dst(cpu, dst, res)
        }
        BinOp::Sub => {
            let (res, cf) = sub_bits(a, b, size);
            flags_sub(cpu, a, b, res, cf, size);
            write_dst(cpu, dst, res)
        }
        BinOp::Adc => {
            let (r1, c1) = add_bits(a, b, size);
            let (res, c2) = add_bits(r1, if cpu.cf { 1 } else { 0 }, size);
            flags_add(cpu, a, b, res, c1 || c2, size);
            write_dst(cpu, dst, res)
        }
        BinOp::Sbb => {
            let (r1, c1) = sub_bits(a, b, size);
            let (res, c2) = sub_bits(r1, if cpu.cf { 1 } else { 0 }, size);
            flags_sub(cpu, a, b, res, c1 || c2, size);
            write_dst(cpu, dst, res)
        }
        BinOp::And => {
            let res = (a & b) & mask(size);
            flags_logic(cpu, res, size);
            write_dst(cpu, dst, res)
        }
        BinOp::Or => {
            let res = (a | b) & mask(size);
            flags_logic(cpu, res, size);
            write_dst(cpu, dst, res)
        }
        BinOp::Xor => {
            let res = (a ^ b) & mask(size);
            flags_logic(cpu, res, size);
            write_dst(cpu, dst, res)
        }
        BinOp::Imul => {
            let sa = sign_extend(a, size);
            let sb = sign_extend(b, size);
            let full = sa.wrapping_mul(sb);
            let res = (full as u64) & mask(size);
            let fits = full == sign_extend(res, size);
            cpu.cf = !fits;
            cpu.of_ = !fits;
            flags_zs(cpu, res, size);
            write_dst(cpu, dst, res)
        }
        BinOp::Shl | BinOp::Shr | BinOp::Sar => {
            let n = (b & count_mask) as u32;
            if n == 0 {
                return write_dst(cpu, dst, a & mask(size));
            }
            let (res, cf) = shift_bits(a, n, size, op);
            cpu.cf = cf;
            if n == 1 {
                let sign = sign_mask(size);
                cpu.of_ = match op {
                    BinOp::Shl => ((a ^ res) & sign) != 0,
                    _ => (a & sign) != 0 && matches!(op, BinOp::Sar).then_some(false).is_none() && (a & sign) != 0,
                };
                if matches!(op, BinOp::Sar) {
                    cpu.of_ = false;
                }
            }
            flags_zs(cpu, res, size);
            write_dst(cpu, dst, res)
        }
        BinOp::AddPs
        | BinOp::SubPs
        | BinOp::MulPs
        | BinOp::DivPs
        | BinOp::XorPs
        | BinOp::AndPs
        | BinOp::OrPs
        | BinOp::AddD
        | BinOp::SubD => unreachable!(),
    }
}

fn exec_cqo(cpu: &mut Cpu, size: u8) -> Result<(), String> {
    let src = cpu.gpr[0] & mask(size);
    let neg = src & sign_mask(size) != 0;
    let fill = if neg { mask(size) } else { 0 };
    match size {
        2 => cpu.gpr[2] = (cpu.gpr[2] & !0xFFFF) | fill,
        4 => cpu.gpr[2] = fill,
        _ => cpu.gpr[2] = if neg { u64::MAX } else { 0 },
    }
    Ok(())
}

fn exec_wide_mul(cpu: &mut Cpu, src: &Val, size: u8, signed: bool) -> Result<(), String> {
    let rhs = read_val(cpu, src)? & mask(size);
    if size == 1 {
        let lhs = cpu.gpr[0] & 0xFF;
        let (lo, hi, cf) = if signed {
            let p = (lhs as i8 as i16).wrapping_mul(rhs as i8 as i16);
            let fits = (p as i8 as i16) == p;
            (p as u8 as u64, ((p as u16) >> 8) as u64, !fits)
        } else {
            let p = (lhs as u16).wrapping_mul(rhs as u16);
            let hi = (p >> 8) as u64;
            ((p & 0xFF) as u64, hi, hi != 0)
        };
        cpu.gpr[0] = (cpu.gpr[0] & !0xFFFF) | lo | (hi << 8);
        cpu.cf = cf;
        cpu.of_ = cf;
        return Ok(());
    }
    let lhs = cpu.gpr[0] & mask(size);
    let (lo, hi, cf) = if signed {
        match size {
            2 => {
                let p = (lhs as i16 as i32).wrapping_mul(rhs as i16 as i32);
                ((p as u16) as u64, ((p as u32) >> 16) as u64, (p as i16 as i32) != p)
            }
            4 => {
                let p = (lhs as i32 as i64).wrapping_mul(rhs as i32 as i64);
                (p as u32 as u64, (p as u64) >> 32, (p as i32 as i64) != p)
            }
            _ => {
                let p = (lhs as i64 as i128).wrapping_mul(rhs as i64 as i128);
                (p as u64, (p >> 64) as u64, (p as i64 as i128) != p)
            }
        }
    } else {
        match size {
            2 => {
                let p = (lhs as u32).wrapping_mul(rhs as u32);
                ((p & 0xFFFF) as u64, (p >> 16) as u64, p >> 16 != 0)
            }
            4 => {
                let p = (lhs as u32 as u64).wrapping_mul(rhs as u32 as u64);
                (p & 0xFFFF_FFFF, p >> 32, p >> 32 != 0)
            }
            _ => {
                let p = (lhs as u128).wrapping_mul(rhs as u128);
                let hi = (p >> 64) as u64;
                (p as u64, hi, hi != 0)
            }
        }
    };
    write_pair(cpu, size, lo, hi);
    cpu.cf = cf;
    cpu.of_ = cf;
    Ok(())
}

fn exec_wide_div(cpu: &mut Cpu, src: &Val, size: u8, signed: bool) -> Result<(), String> {
    let divisor = read_val(cpu, src)? & mask(size);
    if divisor == 0 {
        return Err("division by zero".into());
    }
    if size == 1 {
        let dividend = cpu.gpr[0] & 0xFFFF;
        if signed {
            let d = dividend as i16;
            let v = divisor as i8 as i16;
            if v == -1 && d == i16::MIN {
                return Err("divide overflow".into());
            }
            let q = d / v;
            let r = d % v;
            if q != q as i8 as i16 {
                return Err("divide overflow".into());
            }
            cpu.gpr[0] = (cpu.gpr[0] & !0xFFFF) | (q as u8 as u64) | ((r as u8 as u64) << 8);
        } else {
            let q = dividend / divisor;
            if q > 0xFF {
                return Err("divide overflow".into());
            }
            let r = dividend % divisor;
            cpu.gpr[0] = (cpu.gpr[0] & !0xFFFF) | q | (r << 8);
        }
        return Ok(());
    }
    let lo = cpu.gpr[0] & mask(size);
    let hi = cpu.gpr[2] & mask(size);
    if signed {
        let dividend: i128 = match size {
            2 => (((hi as u32) << 16) | lo as u32) as i32 as i128,
            4 => (((hi as u64) << 32) | lo) as i64 as i128,
            _ => (((hi as u128) << 64) | lo as u128) as i128,
        };
        let divs: i128 = match size {
            2 => divisor as i16 as i128,
            4 => divisor as i32 as i128,
            _ => divisor as i64 as i128,
        };
        if divs == -1 && dividend == i128::MIN {
            return Err("divide overflow".into());
        }
        let q = dividend / divs;
        let r = dividend % divs;
        let fits = match size {
            2 => q == q as i16 as i128,
            4 => q == q as i32 as i128,
            _ => q == q as i64 as i128,
        };
        if !fits {
            return Err("divide overflow".into());
        }
        write_pair(cpu, size, q as u64, r as u64);
    } else {
        let dividend: u128 = match size {
            2 => ((hi as u128) << 16) | lo as u128,
            4 => ((hi as u128) << 32) | lo as u128,
            _ => ((hi as u128) << 64) | lo as u128,
        };
        let q = dividend / divisor as u128;
        if q > mask(size) as u128 {
            return Err("divide overflow".into());
        }
        let r = dividend % divisor as u128;
        write_pair(cpu, size, q as u64, r as u64);
    }
    Ok(())
}

fn write_pair(cpu: &mut Cpu, size: u8, lo: u64, hi: u64) {
    match size {
        2 => {
            cpu.gpr[0] = (cpu.gpr[0] & !0xFFFF) | (lo & 0xFFFF);
            cpu.gpr[2] = (cpu.gpr[2] & !0xFFFF) | (hi & 0xFFFF);
        }
        4 => {
            cpu.gpr[0] = lo & 0xFFFF_FFFF;
            cpu.gpr[2] = hi & 0xFFFF_FFFF;
        }
        _ => {
            cpu.gpr[0] = lo;
            cpu.gpr[2] = hi;
        }
    }
}

fn read_dst(cpu: &mut Cpu, dst: &Dst) -> Result<u64, String> {
    match dst {
        Dst::Gpr(id, sz) => Ok(cpu.gpr[*id as usize] & mask(*sz)),
        Dst::Xmm(id) => Ok(cpu.xmm[*id as usize] as u64),
        Dst::Mem(addr) => read_mem(cpu, addr),
    }
}

fn exec_un(cpu: &mut Cpu, op: UnOp, dst: &Dst, src: &Val) -> Result<(), String> {
    let src_size = val_size(src);
    let v = read_val(cpu, src)?;
    match op {
        UnOp::Not => {
            let size = dst_size(dst);
            write_dst(cpu, dst, !v & mask(size))
        }
        UnOp::Neg => {
            let size = dst_size(dst);
            let (res, _) = sub_bits(0, v, size);
            flags_sub(cpu, 0, v, res, v & mask(size) != 0, size);
            write_dst(cpu, dst, res)
        }
        UnOp::Inc => {
            let size = dst_size(dst);
            let (res, _) = add_bits(v, 1, size);
            let cf = cpu.cf;
            flags_add(cpu, v, 1, res, cf, size);
            cpu.cf = cf;
            write_dst(cpu, dst, res)
        }
        UnOp::Dec => {
            let size = dst_size(dst);
            let (res, _) = sub_bits(v, 1, size);
            let cf = cpu.cf;
            flags_sub(cpu, v, 1, res, cf, size);
            cpu.cf = cf;
            write_dst(cpu, dst, res)
        }
        UnOp::Movzx => write_dst(cpu, dst, v & mask(src_size)),
        UnOp::Movsx => write_dst(cpu, dst, sign_extend(v, src_size) as u64),
    }
}

fn packed_f32(a: u128, b: u128, op: BinOp) -> Result<u128, String> {
    let mut out = 0u128;
    for lane in 0..4 {
        let shift = lane * 32;
        let fa = f32::from_bits((a >> shift) as u32);
        let fb = f32::from_bits((b >> shift) as u32);
        let fr = match op {
            BinOp::AddPs => fa + fb,
            BinOp::SubPs => fa - fb,
            BinOp::MulPs => fa * fb,
            BinOp::DivPs => fa / fb,
            _ => return Err("not a packed op".into()),
        };
        out |= (fr.to_bits() as u128) << shift;
    }
    Ok(out)
}

fn packed_i32(a: u128, b: u128, sub: bool) -> u128 {
    let mut out = 0u128;
    for lane in 0..4 {
        let shift = lane * 32;
        let ia = (a >> shift) as u32;
        let ib = (b >> shift) as u32;
        let r = if sub { ia.wrapping_sub(ib) } else { ia.wrapping_add(ib) };
        out |= (r as u128) << shift;
    }
    out
}

fn shift_bits(a: u64, n: u32, size: u8, op: BinOp) -> (u64, bool) {
    let width = size as u32 * 8;
    let a = a & mask(size);
    match op {
        BinOp::Shl => {
            let cf = ((a >> (width - n)) & 1) != 0;
            ((a << n) & mask(size), cf)
        }
        BinOp::Shr => {
            let cf = ((a >> (n - 1)) & 1) != 0;
            (a >> n, cf)
        }
        _ => {
            let signed = sign_extend(a, size);
            let cf = ((a >> (n - 1)) & 1) != 0;
            let res = (signed >> n) as u64 & mask(size);
            (res, cf)
        }
    }
}

fn mask(size: u8) -> u64 {
    match size {
        1 => 0xFF,
        2 => 0xFFFF,
        4 => 0xFFFF_FFFF,
        _ => u64::MAX,
    }
}

fn sign_mask(size: u8) -> u64 {
    1u64 << (size as u32 * 8 - 1)
}

fn sign_extend(v: u64, size: u8) -> i128 {
    let bits = size as u32 * 8;
    let m = mask(size);
    let v = v & m;
    let sign = sign_mask(size);
    if v & sign != 0 {
        (v | !m) as i64 as i128
    } else {
        v as i128
    }
    .wrapping_shl(0)
    .wrapping_shr(0)
    | {
        let _ = bits;
        0
    }
}

fn add_bits(a: u64, b: u64, size: u8) -> (u64, bool) {
    match size {
        1 => {
            let (r, c) = (a as u8).overflowing_add(b as u8);
            (r as u64, c)
        }
        2 => {
            let (r, c) = (a as u16).overflowing_add(b as u16);
            (r as u64, c)
        }
        4 => {
            let (r, c) = (a as u32).overflowing_add(b as u32);
            (r as u64, c)
        }
        _ => a.overflowing_add(b),
    }
}

fn sub_bits(a: u64, b: u64, size: u8) -> (u64, bool) {
    match size {
        1 => {
            let (r, c) = (a as u8).overflowing_sub(b as u8);
            (r as u64, c)
        }
        2 => {
            let (r, c) = (a as u16).overflowing_sub(b as u16);
            (r as u64, c)
        }
        4 => {
            let (r, c) = (a as u32).overflowing_sub(b as u32);
            (r as u64, c)
        }
        _ => a.overflowing_sub(b),
    }
}

fn flags_zs(cpu: &mut Cpu, res: u64, size: u8) {
    let res = res & mask(size);
    cpu.zf = res == 0;
    cpu.sf = res & sign_mask(size) != 0;
    cpu.pf = (res as u8).count_ones() % 2 == 0;
}

fn flags_logic(cpu: &mut Cpu, res: u64, size: u8) {
    cpu.cf = false;
    cpu.of_ = false;
    flags_zs(cpu, res, size);
}

fn flags_add(cpu: &mut Cpu, a: u64, b: u64, res: u64, cf: bool, size: u8) {
    let sign = sign_mask(size);
    cpu.cf = cf;
    cpu.of_ = ((a ^ res) & (b ^ res) & sign) != 0;
    flags_zs(cpu, res, size);
}

fn flags_sub(cpu: &mut Cpu, a: u64, b: u64, res: u64, cf: bool, size: u8) {
    let sign = sign_mask(size);
    cpu.cf = cf;
    cpu.of_ = ((a ^ b) & (a ^ res) & sign) != 0;
    flags_zs(cpu, res, size);
}

fn val_size(v: &Val) -> u8 {
    match v {
        Val::Gpr(_, sz) => *sz,
        Val::Xmm(_) => 16,
        Val::Imm(_) => 8,
        Val::Mem(a) => a.size,
    }
}

fn dst_size(d: &Dst) -> u8 {
    match d {
        Dst::Gpr(_, sz) => *sz,
        Dst::Xmm(_) => 16,
        Dst::Mem(a) => a.size,
    }
}

fn note_order(cpu: &mut Cpu, order: Order) {
    if order == Order::SeqCst {
        cpu.fences += 1;
    }
}

fn read_val(cpu: &mut Cpu, v: &Val) -> Result<u64, String> {
    match v {
        Val::Gpr(id, sz) => Ok(cpu.gpr[*id as usize] & mask(*sz)),
        Val::Imm(imm) => Ok(*imm as u64),
        Val::Xmm(id) => Ok(cpu.xmm[*id as usize] as u64),
        Val::Mem(addr) => read_mem(cpu, addr),
    }
}

fn read_xmm_val(cpu: &mut Cpu, v: &Val) -> Result<u128, String> {
    match v {
        Val::Xmm(id) => Ok(cpu.xmm[*id as usize]),
        Val::Mem(addr) => {
            let bytes = read_mem_bytes(cpu, addr, 16)?;
            let mut a = [0u8; 16];
            a.copy_from_slice(&bytes);
            Ok(u128::from_le_bytes(a))
        }
        other => Err(format!("xmm source expected, got {other:?}")),
    }
}

fn write_dst(cpu: &mut Cpu, dst: &Dst, value: u64) -> Result<(), String> {
    match dst {
        Dst::Gpr(id, sz) => {
            let id = *id as usize;
            cpu.gpr[id] = match sz {
                1 => (cpu.gpr[id] & !0xFF) | (value & 0xFF),
                2 => (cpu.gpr[id] & !0xFFFF) | (value & 0xFFFF),
                4 => value & 0xFFFF_FFFF,
                _ => value,
            };
            Ok(())
        }
        Dst::Xmm(id) => {
            cpu.xmm[*id as usize] = value as u128;
            Ok(())
        }
        Dst::Mem(addr) => write_mem(cpu, addr, value),
    }
}

fn write_dst_xmm(cpu: &mut Cpu, dst: &Dst, value: u128) -> Result<(), String> {
    match dst {
        Dst::Xmm(id) => {
            cpu.xmm[*id as usize] = value;
            Ok(())
        }
        Dst::Mem(addr) => {
            let bytes = value.to_le_bytes();
            write_mem_bytes(cpu, addr, &bytes)
        }
        Dst::Gpr(id, _) => {
            cpu.gpr[*id as usize] = value as u64;
            Ok(())
        }
    }
}

fn eval_addr(cpu: &Cpu, addr: &Addr) -> u64 {
    if addr.absolute {
        return addr.disp as u64;
    }
    let mut a = addr.disp as u64;
    if let Some(b) = addr.base {
        a = a.wrapping_add(cpu.gpr[b as usize]);
    }
    if let Some(i) = addr.index {
        a = a.wrapping_add(cpu.gpr[i as usize].wrapping_mul(addr.scale as u64));
    }
    a
}

fn read_mem(cpu: &mut Cpu, addr: &Addr) -> Result<u64, String> {
    let bytes = read_mem_bytes(cpu, addr, addr.size as usize)?;
    let mut v = 0u64;
    for (i, b) in bytes.iter().enumerate() {
        v |= (*b as u64) << (8 * i);
    }
    Ok(v)
}

fn read_mem_bytes(cpu: &mut Cpu, addr: &Addr, size: usize) -> Result<Vec<u8>, String> {
    note_order(cpu, addr.order);
    let ea = eval_addr(cpu, addr);
    if addr.seg == Seg::Gs || addr.seg == Seg::Fs {
        let off = ea as usize;
        if off + size > cpu.gs.len() {
            return Err(format!("gs offset 0x{off:x} is outside the TEB block"));
        }
        return Ok(cpu.gs[off..off + size].to_vec());
    }
    if ea < cpu.mem_base {
        return Err(format!("guest address 0x{ea:x} is below the image"));
    }
    let off = (ea - cpu.mem_base) as usize;
    if off + size > cpu.mem.len() {
        return Err(format!("guest address 0x{ea:x} is outside the image"));
    }
    Ok(cpu.mem[off..off + size].to_vec())
}

fn write_mem(cpu: &mut Cpu, addr: &Addr, value: u64) -> Result<(), String> {
    let size = addr.size as usize;
    let mut bytes = vec![0u8; size];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = (value >> (8 * i)) as u8;
    }
    write_mem_bytes(cpu, addr, &bytes)
}

fn write_mem_bytes(cpu: &mut Cpu, addr: &Addr, bytes: &[u8]) -> Result<(), String> {
    note_order(cpu, addr.order);
    let ea = eval_addr(cpu, addr);
    if addr.seg == Seg::Gs || addr.seg == Seg::Fs {
        let off = ea as usize;
        if off + bytes.len() > cpu.gs.len() {
            return Err(format!("gs store 0x{off:x} is outside the TEB block"));
        }
        cpu.gs[off..off + bytes.len()].copy_from_slice(bytes);
        return Ok(());
    }
    if ea < cpu.mem_base {
        return Err(format!("guest store 0x{ea:x} is below the image"));
    }
    let off = (ea - cpu.mem_base) as usize;
    if off + bytes.len() > cpu.mem.len() {
        return Err(format!("guest store 0x{ea:x} is outside the image"));
    }
    cpu.mem[off..off + bytes.len()].copy_from_slice(bytes);
    Ok(())
}
