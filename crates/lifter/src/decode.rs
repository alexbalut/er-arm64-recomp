//! x86-64 decoder for the integer core, a SSE subset, and VEX-encoded AVX.
//!
//! Coverage is the prototype subset Phase 2 lifts. Unknown opcodes become a
//! one-byte `Kind::Unknown` so a walk can stop without panicking. A truncated
//! instruction is an error.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cond(pub u8);

impl Cond {
    pub fn holds(self, zf: bool, sf: bool, cf: bool, of_: bool, pf: bool) -> bool {
        match self.0 & 0xF {
            0 => of_,
            1 => !of_,
            2 => cf,
            3 => !cf,
            4 => zf,
            5 => !zf,
            6 => cf || zf,
            7 => !cf && !zf,
            8 => sf,
            9 => !sf,
            10 => pf,
            11 => !pf,
            12 => sf != of_,
            13 => sf == of_,
            14 => zf || (sf != of_),
            _ => !zf && (sf == of_),
        }
    }

    pub fn name(self) -> &'static str {
        match self.0 & 0xF {
            0 => "o",
            1 => "no",
            2 => "b",
            3 => "ae",
            4 => "e",
            5 => "ne",
            6 => "be",
            7 => "a",
            8 => "s",
            9 => "ns",
            10 => "p",
            11 => "np",
            12 => "l",
            13 => "ge",
            14 => "le",
            _ => "g",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Seg {
    #[default]
    None,
    Fs,
    Gs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegClass {
    Gpr,
    Xmm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mem {
    pub base: Option<u8>,
    pub index: Option<u8>,
    pub scale: u8,
    pub disp: i32,
    pub size: u8,
    pub rip_relative: bool,
    pub seg: Seg,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Reg { id: u8, size: u8, class: RegClass },
    Imm(i64),
    Rel(i32),
    Mem(Mem),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Unknown,
    Nop,
    Ret,
    Leave,
    Int3,
    Hlt,
    Ud2,
    Cdqe,
    Cqo,
    Mov,
    Movzx,
    Movsx,
    Movsxd,
    Lea,
    Add,
    Sub,
    Adc,
    Sbb,
    And,
    Or,
    Xor,
    Cmp,
    Test,
    Inc,
    Dec,
    Neg,
    Not,
    Imul,
    Mul,
    Div,
    Idiv,
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
    Push,
    Pop,
    Call,
    Jmp,
    Jcc(Cond),
    Cmov(Cond),
    Setcc(Cond),
    Xchg,
    Movaps,
    Movups,
    Movdqa,
    Movdqu,
    Addps,
    Subps,
    Mulps,
    Divps,
    Xorps,
    Pxor,
    Paddd,
    Psubd,
    Andps,
    Orps,
    Vmovaps,
    Vmovups,
    Vmovdqa,
    Vmovdqu,
    Vaddps,
    Vsubps,
    Vmulps,
    Vdivps,
    Vxorps,
    Vpxor,
    Vandps,
    Vorps,
    Vpaddd,
    Vpsubd,
}

impl Kind {
    pub fn name(self) -> String {
        match self {
            Kind::Jcc(c) => format!("j{}", c.name()),
            Kind::Cmov(c) => format!("cmov{}", c.name()),
            Kind::Setcc(c) => format!("set{}", c.name()),
            other => format!("{other:?}").to_ascii_lowercase(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Insn {
    pub len: u8,
    pub kind: Kind,
    pub ops: Vec<Op>,
    /// Index of the destination operand, when the instruction writes one.
    pub dest: Option<u8>,
    pub lock: bool,
    pub op_size: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    Truncated,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::Truncated => write!(f, "truncated instruction"),
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Pref {
    lock: bool,
    op66: bool,
    addr32: bool,
    rep: u8,
    rex_w: bool,
    rex_r: bool,
    rex_x: bool,
    rex_b: bool,
    seg: Seg,
}

fn osz(p: &Pref) -> u8 {
    if p.rex_w {
        8
    } else if p.op66 {
        2
    } else {
        4
    }
}

fn gpr(id: u8, size: u8) -> Op {
    Op::Reg { id, size, class: RegClass::Gpr }
}

fn xmm(id: u8) -> Op {
    Op::Reg { id, size: 16, class: RegClass::Xmm }
}

struct Rm {
    reg: u8,
    op: Op,
}

fn take<'a>(code: &'a [u8], i: &mut usize, n: usize) -> Result<&'a [u8], DecodeError> {
    let s = code.get(*i..*i + n).ok_or(DecodeError::Truncated)?;
    *i += n;
    Ok(s)
}

fn read_i8(code: &[u8], i: &mut usize) -> Result<i32, DecodeError> {
    Ok(take(code, i, 1)?[0] as i8 as i32)
}

fn read_i32(code: &[u8], i: &mut usize) -> Result<i32, DecodeError> {
    let b = take(code, i, 4)?;
    Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_disp(code: &[u8], i: &mut usize, mod_: u8) -> Result<i32, DecodeError> {
    match mod_ {
        1 => read_i8(code, i),
        2 => read_i32(code, i),
        _ => Ok(0),
    }
}

fn read_rm(code: &[u8], i: &mut usize, p: &Pref, class: RegClass, size: u8) -> Result<Rm, DecodeError> {
    let b = take(code, i, 1)?[0];
    let mod_ = b >> 6;
    let reg = ((b >> 3) & 7) | if p.rex_r { 8 } else { 0 };
    let rm_low = b & 7;
    let rm = rm_low | if p.rex_b { 8 } else { 0 };
    if mod_ == 3 {
        let op = match class {
            RegClass::Gpr => gpr(rm, size),
            RegClass::Xmm => xmm(rm),
        };
        return Ok(Rm { reg, op });
    }
    let mut base = None;
    let mut index = None;
    let mut scale = 1u8;
    let disp;
    let mut rip = false;
    if rm_low == 4 {
        let sib = take(code, i, 1)?[0];
        scale = 1 << (sib >> 6);
        let idx = ((sib >> 3) & 7) | if p.rex_x { 8 } else { 0 };
        let base_r = (sib & 7) | if p.rex_b { 8 } else { 0 };
        if !((idx & 7) == 4 && !p.rex_x) {
            index = Some(idx);
        }
        if mod_ == 0 && (base_r & 7) == 5 {
            disp = read_i32(code, i)?;
        } else {
            base = Some(base_r);
            disp = read_disp(code, i, mod_)?;
        }
    } else if mod_ == 0 && rm_low == 5 {
        disp = read_i32(code, i)?;
        rip = !p.addr32;
    } else {
        base = Some(rm);
        disp = read_disp(code, i, mod_)?;
    }
    Ok(Rm {
        reg,
        op: Op::Mem(Mem { base, index, scale, disp, size, rip_relative: rip, seg: p.seg }),
    })
}

fn finish(_op_at: usize, i: usize, kind: Kind, ops: Vec<Op>, dest: Option<u8>, p: &Pref, op_size: u8) -> Result<Insn, DecodeError> {
    // `code` starts at the first prefix, so `i` is the full instruction length.
    let len = i;
    if len == 0 || len > 15 {
        return Ok(Insn { len: 1, kind: Kind::Unknown, ops: Vec::new(), dest: None, lock: p.lock, op_size: 0 });
    }
    Ok(Insn { len: len as u8, kind, ops, dest, lock: p.lock, op_size })
}

pub fn decode_at(code: &[u8]) -> Result<Insn, DecodeError> {
    if code.is_empty() {
        return Err(DecodeError::Truncated);
    }
    let mut i = 0usize;
    let mut p = Pref::default();
    for _ in 0..14 {
        let b = *code.get(i).ok_or(DecodeError::Truncated)?;
        match b {
            0xF0 => { p.lock = true; i += 1; }
            0xF2 => { p.rep = 2; i += 1; }
            0xF3 => { p.rep = 1; i += 1; }
            0x66 => { p.op66 = true; i += 1; }
            0x67 => { p.addr32 = true; i += 1; }
            0x64 => { p.seg = Seg::Fs; i += 1; }
            0x65 => { p.seg = Seg::Gs; i += 1; }
            0x26 | 0x2E | 0x36 | 0x3E => { i += 1; }
            0x40..=0x4F => {
                p.rex_w = b & 8 != 0;
                p.rex_r = b & 4 != 0;
                p.rex_x = b & 2 != 0;
                p.rex_b = b & 1 != 0;
                i += 1;
                break;
            }
            _ => break,
        }
    }
    let op_at = i;
    let op = *code.get(i).ok_or(DecodeError::Truncated)?;
    if op == 0xC4 || op == 0xC5 {
        return decode_vex(code, op_at, &p);
    }
    i += 1;
    if op == 0x0F {
        return decode_0f(code, op_at, i, &p);
    }
    decode_primary(code, op_at, i, op, &p)
}

fn unknown(op_at: usize) -> Result<Insn, DecodeError> {
    Ok(Insn { len: 1, kind: Kind::Unknown, ops: Vec::new(), dest: None, lock: false, op_size: 0 })
        .map(|insn| {
            let _ = op_at;
            insn
        })
}

fn decode_primary(code: &[u8], op_at: usize, mut i: usize, op: u8, p: &Pref) -> Result<Insn, DecodeError> {
    let size = osz(p);
    let reg3 = (op & 7) | if p.rex_b { 8 } else { 0 };
    match op {
        0x90 if !p.rex_b => finish(op_at, i, Kind::Nop, Vec::new(), None, p, size),
        0x90..=0x97 => {
            let r = (op & 7) | if p.rex_b { 8 } else { 0 };
            finish(op_at, i, Kind::Xchg, vec![gpr(0, size), gpr(r, size)], Some(0), p, size)
        }
        0xC3 => finish(op_at, i, Kind::Ret, Vec::new(), None, p, size),
        0xC9 => finish(op_at, i, Kind::Leave, Vec::new(), None, p, size),
        0xCC => finish(op_at, i, Kind::Int3, Vec::new(), None, p, size),
        0xF4 => finish(op_at, i, Kind::Hlt, Vec::new(), None, p, size),
        0x98 => finish(op_at, i, Kind::Cdqe, Vec::new(), None, p, size),
        0x99 => finish(op_at, i, Kind::Cqo, Vec::new(), None, p, size),
        0x50..=0x57 => finish(op_at, i, Kind::Push, vec![gpr(reg3, if p.op66 { 2 } else { 8 })], None, p, if p.op66 { 2 } else { 8 }),
        0x58..=0x5F => finish(op_at, i, Kind::Pop, vec![gpr(reg3, if p.op66 { 2 } else { 8 })], Some(0), p, if p.op66 { 2 } else { 8 }),
        0xB0..=0xB7 => {
            let imm = read_i8(code, &mut i)? as i64;
            finish(op_at, i, Kind::Mov, vec![gpr(reg3, 1), Op::Imm(imm)], Some(0), p, 1)
        }
        0xB8..=0xBF => {
            if p.rex_w {
                let b = take(code, &mut i, 8)?;
                let mut a = [0u8; 8];
                a.copy_from_slice(b);
                let imm = i64::from_le_bytes(a);
                finish(op_at, i, Kind::Mov, vec![gpr(reg3, 8), Op::Imm(imm)], Some(0), p, 8)
            } else {
                let imm = read_i32(code, &mut i)? as i64;
                let sz = if p.op66 { 2 } else { 4 };
                let imm = if p.op66 { imm as i16 as i64 } else { imm as u32 as i64 };
                finish(op_at, i, Kind::Mov, vec![gpr(reg3, sz), Op::Imm(imm)], Some(0), p, sz)
            }
        }
        0xE8 | 0xE9 => {
            let rel = read_i32(code, &mut i)?;
            let kind = if op == 0xE8 { Kind::Call } else { Kind::Jmp };
            finish(op_at, i, kind, vec![Op::Rel(rel)], None, p, size)
        }
        0xEB => {
            let rel = read_i8(code, &mut i)?;
            finish(op_at, i, Kind::Jmp, vec![Op::Rel(rel)], None, p, size)
        }
        0x70..=0x7F => {
            let rel = read_i8(code, &mut i)?;
            finish(op_at, i, Kind::Jcc(Cond(op & 0xF)), vec![Op::Rel(rel)], None, p, size)
        }
        0x68 => {
            let imm = read_i32(code, &mut i)? as i64;
            finish(op_at, i, Kind::Push, vec![Op::Imm(imm)], None, p, 8)
        }
        0x6A => {
            let imm = read_i8(code, &mut i)? as i64;
            finish(op_at, i, Kind::Push, vec![Op::Imm(imm)], None, p, 8)
        }
        _ => decode_modrm_op(code, op_at, i, op, p),
    }
}

fn alu_kind(nibble: u8) -> Option<Kind> {
    Some(match nibble {
        0x00 => Kind::Add,
        0x08 => Kind::Or,
        0x10 => Kind::Adc,
        0x18 => Kind::Sbb,
        0x20 => Kind::And,
        0x28 => Kind::Sub,
        0x30 => Kind::Xor,
        0x38 => Kind::Cmp,
        _ => return None,
    })
}

fn group_kind(reg: u8) -> Kind {
    match reg & 7 {
        0 => Kind::Add,
        1 => Kind::Or,
        2 => Kind::Adc,
        3 => Kind::Sbb,
        4 => Kind::And,
        5 => Kind::Sub,
        6 => Kind::Xor,
        _ => Kind::Cmp,
    }
}

fn decode_modrm_op(code: &[u8], op_at: usize, mut i: usize, op: u8, p: &Pref) -> Result<Insn, DecodeError> {
    let size = osz(p);
    if let Some(kind) = alu_kind(op & 0xF8) {
        let eight = op & 1 == 0;
        let to_reg = op & 2 != 0;
        let sz = if eight { 1 } else { size };
        let rm = read_rm(code, &mut i, p, RegClass::Gpr, sz)?;
        let reg_op = gpr(rm.reg, sz);
        let (ops, dest) = if to_reg {
            (vec![reg_op, rm.op], if kind == Kind::Cmp { None } else { Some(0) })
        } else {
            (vec![rm.op, reg_op], if kind == Kind::Cmp { None } else { Some(0) })
        };
        return finish(op_at, i, kind, ops, dest, p, sz);
    }
    match op {
        0x63 => {
            let rm = read_rm(code, &mut i, p, RegClass::Gpr, 4)?;
            let sz = if p.rex_w { 8 } else { 4 };
            finish(op_at, i, Kind::Movsxd, vec![gpr(rm.reg, sz), rm.op], Some(0), p, sz)
        }
        0x69 | 0x6B => {
            let rm = read_rm(code, &mut i, p, RegClass::Gpr, size)?;
            let imm = if op == 0x6B { read_i8(code, &mut i)? as i64 } else { read_i32(code, &mut i)? as i64 };
            finish(op_at, i, Kind::Imul, vec![gpr(rm.reg, size), rm.op, Op::Imm(imm)], Some(0), p, size)
        }
        0x84 | 0x85 => {
            let sz = if op == 0x84 { 1 } else { size };
            let rm = read_rm(code, &mut i, p, RegClass::Gpr, sz)?;
            finish(op_at, i, Kind::Test, vec![rm.op, gpr(rm.reg, sz)], None, p, sz)
        }
        0x86 | 0x87 => {
            let sz = if op == 0x86 { 1 } else { size };
            let rm = read_rm(code, &mut i, p, RegClass::Gpr, sz)?;
            finish(op_at, i, Kind::Xchg, vec![rm.op, gpr(rm.reg, sz)], Some(0), p, sz)
        }
        0x88 | 0x89 | 0x8A | 0x8B => {
            let sz = if op & 1 == 0 { 1 } else { size };
            let rm = read_rm(code, &mut i, p, RegClass::Gpr, sz)?;
            let to_rm = op & 2 == 0;
            let (ops, dest) = if to_rm {
                (vec![rm.op, gpr(rm.reg, sz)], Some(0))
            } else {
                (vec![gpr(rm.reg, sz), rm.op], Some(0))
            };
            finish(op_at, i, Kind::Mov, ops, dest, p, sz)
        }
        0x8D => {
            let rm = read_rm(code, &mut i, p, RegClass::Gpr, size)?;
            finish(op_at, i, Kind::Lea, vec![gpr(rm.reg, size), rm.op], Some(0), p, size)
        }
        0xFF => {
            let rm = read_rm(code, &mut i, p, RegClass::Gpr, size)?;
            let (kind, dest, sz) = match rm.reg & 7 {
                0 => (Kind::Inc, Some(0), size),
                1 => (Kind::Dec, Some(0), size),
                2 => (Kind::Call, None, size),
                4 => (Kind::Jmp, None, size),
                6 => (Kind::Push, None, 8),
                _ => (Kind::Unknown, None, size),
            };
            if kind == Kind::Unknown {
                return finish(op_at, i, Kind::Unknown, Vec::new(), None, p, 0);
            }
            finish(op_at, i, kind, vec![rm.op], dest.map(|_| 0), p, sz)
        }
        0x80 | 0x81 | 0x83 => {
            let sz = if op == 0x80 { 1 } else { size };
            let rm = read_rm(code, &mut i, p, RegClass::Gpr, sz)?;
            let kind = group_kind(rm.reg);
            let imm = if op == 0x81 && sz != 1 {
                read_i32(code, &mut i)? as i64
            } else {
                read_i8(code, &mut i)? as i64
            };
            let dest = if kind == Kind::Cmp { None } else { Some(0) };
            finish(op_at, i, kind, vec![rm.op, Op::Imm(imm)], dest, p, sz)
        }
        0xC6 | 0xC7 => {
            let sz = if op == 0xC6 { 1 } else { size };
            let rm = read_rm(code, &mut i, p, RegClass::Gpr, sz)?;
            if rm.reg & 7 != 0 {
                return finish(op_at, i, Kind::Unknown, Vec::new(), None, p, 0);
            }
            let imm = if op == 0xC7 { read_i32(code, &mut i)? as i64 } else { read_i8(code, &mut i)? as i64 };
            finish(op_at, i, Kind::Mov, vec![rm.op, Op::Imm(imm)], Some(0), p, sz)
        }
        0xF6 | 0xF7 => {
            let sz = if op == 0xF6 { 1 } else { size };
            let rm = read_rm(code, &mut i, p, RegClass::Gpr, sz)?;
            let sub = rm.reg & 7;
            let (kind, dest) = match sub {
                0 | 1 => (Kind::Test, None),
                2 => (Kind::Not, Some(0u8)),
                3 => (Kind::Neg, Some(0)),
                4 => (Kind::Mul, None),
                5 => (Kind::Imul, None),
                6 => (Kind::Div, None),
                _ => (Kind::Idiv, None),
            };
            let mut ops = vec![rm.op];
            if sub <= 1 {
                let imm = if op == 0xF7 { read_i32(code, &mut i)? as i64 } else { read_i8(code, &mut i)? as i64 };
                ops.push(Op::Imm(imm));
            }
            finish(op_at, i, kind, ops, dest, p, sz)
        }
        0xC0 | 0xC1 | 0xD0 | 0xD1 | 0xD2 | 0xD3 => {
            let sz = if op & 1 == 0 { 1 } else { size };
            let rm = read_rm(code, &mut i, p, RegClass::Gpr, sz)?;
            let kind = match rm.reg & 7 {
                0 => Kind::Rol,
                1 => Kind::Ror,
                4 => Kind::Shl,
                5 => Kind::Shr,
                7 => Kind::Sar,
                _ => Kind::Unknown,
            };
            let count = match op & 0xFE {
                0xC0 => Op::Imm(read_i8(code, &mut i)? as i64),
                0xD0 => Op::Imm(1),
                _ => gpr(1, 1), // CL
            };
            if kind == Kind::Unknown {
                return finish(op_at, i, Kind::Unknown, Vec::new(), None, p, 0);
            }
            finish(op_at, i, kind, vec![rm.op, count], Some(0), p, sz)
        }
        0xA8 => {
            let imm = read_i8(code, &mut i)? as i64;
            finish(op_at, i, Kind::Test, vec![gpr(0, 1), Op::Imm(imm)], None, p, 1)
        }
        0xA9 => {
            let imm = read_i32(code, &mut i)? as i64;
            finish(op_at, i, Kind::Test, vec![gpr(0, size), Op::Imm(imm)], None, p, size)
        }
        0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D => {
            let kind = group_kind(match op {
                0x05 => 0,
                0x0D => 1,
                0x15 => 2,
                0x1D => 3,
                0x25 => 4,
                0x2D => 5,
                0x35 => 6,
                _ => 7,
            });
            let imm = read_i32(code, &mut i)? as i64;
            let dest = if kind == Kind::Cmp { None } else { Some(0) };
            finish(op_at, i, kind, vec![gpr(0, size), Op::Imm(imm)], dest, p, size)
        }
        _ => unknown(op_at),
    }
}

fn decode_0f(code: &[u8], op_at: usize, mut i: usize, p: &Pref) -> Result<Insn, DecodeError> {
    let op = *code.get(i).ok_or(DecodeError::Truncated)?;
    i += 1;
    let size = osz(p);
    if op == 0x0B {
        return finish(op_at, i, Kind::Ud2, Vec::new(), None, p, 0);
    }
    if op == 0x1F {
        let _ = read_rm(code, &mut i, p, RegClass::Gpr, size)?;
        return finish(op_at, i, Kind::Nop, Vec::new(), None, p, size);
    }
    if (0x80..=0x8F).contains(&op) {
        let rel = read_i32(code, &mut i)?;
        return finish(op_at, i, Kind::Jcc(Cond(op & 0xF)), vec![Op::Rel(rel)], None, p, size);
    }
    if (0x40..=0x4F).contains(&op) {
        let rm = read_rm(code, &mut i, p, RegClass::Gpr, size)?;
        return finish(op_at, i, Kind::Cmov(Cond(op & 0xF)), vec![gpr(rm.reg, size), rm.op], Some(0), p, size);
    }
    if (0x90..=0x9F).contains(&op) {
        let rm = read_rm(code, &mut i, p, RegClass::Gpr, 1)?;
        return finish(op_at, i, Kind::Setcc(Cond(op & 0xF)), vec![rm.op], Some(0), p, 1);
    }
    match op {
        0xAF => {
            let rm = read_rm(code, &mut i, p, RegClass::Gpr, size)?;
            finish(op_at, i, Kind::Imul, vec![gpr(rm.reg, size), rm.op], Some(0), p, size)
        }
        0xB6 | 0xB7 | 0xBE | 0xBF => {
            let src = if op & 1 == 0 { 1 } else { 2 };
            let rm = read_rm(code, &mut i, p, RegClass::Gpr, src)?;
            let kind = if op <= 0xB7 { Kind::Movzx } else { Kind::Movsx };
            finish(op_at, i, kind, vec![gpr(rm.reg, size), rm.op], Some(0), p, size)
        }
        _ => decode_sse(code, op_at, i, op, p),
    }
}

fn sse_kind(op: u8, rep: u8, op66: bool) -> Option<(Kind, bool)> {
    // bool is true when dest is the reg operand (load / compute form).
    let pd = op66 && rep == 0;
    let ps = !op66 && rep == 0;
    let ss = rep == 1;
    let _ = (pd, ss);
    Some(match op {
        0x28 if ps => (Kind::Movaps, true),
        0x29 if ps => (Kind::Movaps, false),
        0x10 if ps => (Kind::Movups, true),
        0x11 if ps => (Kind::Movups, false),
        0x10 if ss => (Kind::Movups, true),
        0x58 if ps => (Kind::Addps, true),
        0x59 if ps => (Kind::Mulps, true),
        0x5C if ps => (Kind::Subps, true),
        0x5E if ps => (Kind::Divps, true),
        0x57 if ps => (Kind::Xorps, true),
        0x54 if ps => (Kind::Andps, true),
        0x56 if ps => (Kind::Orps, true),
        0x6F if op66 && rep == 0 => (Kind::Movdqa, true),
        0x7F if op66 && rep == 0 => (Kind::Movdqa, false),
        0x6F if rep == 1 => (Kind::Movdqu, true),
        0x7F if rep == 1 => (Kind::Movdqu, false),
        0xEF if op66 => (Kind::Pxor, true),
        0xFE if op66 => (Kind::Paddd, true),
        0xFA if op66 => (Kind::Psubd, true),
        _ => return None,
    })
}

fn decode_sse(code: &[u8], op_at: usize, mut i: usize, op: u8, p: &Pref) -> Result<Insn, DecodeError> {
    let Some((kind, dest_reg)) = sse_kind(op, p.rep, p.op66) else {
        return finish(op_at, i.max(op_at + 1), Kind::Unknown, Vec::new(), None, p, 0).or_else(|_| unknown(op_at));
    };
    let rm = read_rm(code, &mut i, p, RegClass::Xmm, 16)?;
    let reg_op = xmm(rm.reg);
    let (ops, dest) = if dest_reg {
        (vec![reg_op, rm.op], Some(0))
    } else {
        (vec![rm.op, reg_op], Some(0))
    };
    finish(op_at, i, kind, ops, dest, p, 16)
}

struct Vex {
    r: bool,
    x: bool,
    b: bool,
    w: bool,
    vvvv: u8,
    pp: u8,
    map: u8,
}

fn decode_vex(code: &[u8], op_at: usize, legacy: &Pref) -> Result<Insn, DecodeError> {
    let mut i = op_at;
    let marker = take(code, &mut i, 1)?[0];
    let vex = if marker == 0xC5 {
        let b1 = take(code, &mut i, 1)?[0];
        let vvvv = (b1 >> 3) & 0xF;
        Vex {
            r: b1 & 0x80 == 0,
            x: false,
            b: false,
            w: false,
            vvvv: vvvv ^ 0xF,
            pp: b1 & 3,
            map: 1,
        }
    } else {
        let b1 = take(code, &mut i, 1)?[0];
        let b2 = take(code, &mut i, 1)?[0];
        let vvvv = (b2 >> 3) & 0xF;
        Vex {
            r: b1 & 0x80 == 0,
            x: b1 & 0x40 == 0,
            b: b1 & 0x20 == 0,
            w: b2 & 0x80 != 0,
            vvvv: vvvv ^ 0xF,
            pp: b2 & 3,
            map: b1 & 0x1F,
        }
    };
    if vex.map != 1 {
        return unknown(op_at);
    }
    let op = take(code, &mut i, 1)?[0];
    let pref = Pref {
        lock: legacy.lock,
        op66: vex.pp == 1,
        addr32: legacy.addr32,
        rep: match vex.pp {
            2 => 1,
            3 => 2,
            _ => 0,
        },
        rex_w: vex.w,
        rex_r: vex.r,
        rex_x: vex.x,
        rex_b: vex.b,
        seg: legacy.seg,
    };
    let (kind, dest_reg, three) = match (op, vex.pp) {
        (0x28, 0) => (Kind::Vmovaps, true, false),
        (0x29, 0) => (Kind::Vmovaps, false, false),
        (0x10, 0) => (Kind::Vmovups, true, false),
        (0x11, 0) => (Kind::Vmovups, false, false),
        (0x6F, 1) => (Kind::Vmovdqa, true, false),
        (0x7F, 1) => (Kind::Vmovdqa, false, false),
        (0x6F, 2) => (Kind::Vmovdqu, true, false),
        (0x7F, 2) => (Kind::Vmovdqu, false, false),
        (0x58, 0) => (Kind::Vaddps, true, true),
        (0x5C, 0) => (Kind::Vsubps, true, true),
        (0x59, 0) => (Kind::Vmulps, true, true),
        (0x5E, 0) => (Kind::Vdivps, true, true),
        (0x57, 0) => (Kind::Vxorps, true, true),
        (0x54, 0) => (Kind::Vandps, true, true),
        (0x56, 0) => (Kind::Vorps, true, true),
        (0xEF, 1) => (Kind::Vpxor, true, true),
        (0xFE, 1) => (Kind::Vpaddd, true, true),
        (0xFA, 1) => (Kind::Vpsubd, true, true),
        _ => return finish(op_at, i, Kind::Unknown, Vec::new(), None, &pref, 0),
    };
    let rm = read_rm(code, &mut i, &pref, RegClass::Xmm, 16)?;
    let dest = xmm(rm.reg);
    let src = rm.op;
    // A vvvv nibble of 1111 is xmm0 on a 3-operand form, and "unused" on a
    // 2-operand form. The opcode, not the nibble, decides which.
    let ops = if three {
        vec![dest, xmm(vex.vvvv), src]
    } else if dest_reg {
        vec![dest, src]
    } else {
        vec![src, dest]
    };
    finish(op_at, i, kind, ops, Some(0), &pref, 16)
}

pub fn format_insn(insn: &Insn) -> String {
    let mut s = insn.kind.name();
    for (n, op) in insn.ops.iter().enumerate() {
        s.push(if n == 0 { ' ' } else { ',' });
        s.push(' ');
        s.push_str(&format_op(op));
    }
    s
}

fn format_op(op: &Op) -> String {
    match op {
        Op::Reg { id, class, .. } => match class {
            RegClass::Gpr => gpr_name(*id).to_string(),
            RegClass::Xmm => format!("xmm{id}"),
        },
        Op::Imm(v) => format!("0x{v:x}"),
        Op::Rel(v) => format!("rel {v:+}"),
        Op::Mem(m) => {
            let mut inner = String::new();
            if let Some(b) = m.base {
                inner.push_str(gpr_name(b));
            }
            if let Some(ix) = m.index {
                if !inner.is_empty() {
                    inner.push('+');
                }
                inner.push_str(gpr_name(ix));
                if m.scale != 1 {
                    inner.push_str(&format!("*{}", m.scale));
                }
            }
            if m.rip_relative {
                if !inner.is_empty() {
                    inner.push('+');
                }
                inner.push_str("rip");
            }
            if m.disp != 0 || inner.is_empty() {
                if m.disp >= 0 && !inner.is_empty() {
                    inner.push('+');
                }
                inner.push_str(&format!("0x{:x}", m.disp));
            }
            let seg = match m.seg {
                Seg::None => "",
                Seg::Fs => "fs:",
                Seg::Gs => "gs:",
            };
            format!("{seg}[{inner}]")
        }
    }
}

pub fn gpr_name(id: u8) -> &'static str {
    ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
        .get(id as usize)
        .copied()
        .unwrap_or("r?")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(bytes: &[u8]) -> Insn {
        decode_at(bytes).unwrap_or_else(|e| panic!("{e}: {bytes:02x?}"))
    }

    #[test]
    fn integer_encodings_used_by_the_prototype() {
        let i = dec(&[0x48, 0x89, 0xC8]);
        assert_eq!(i.kind, Kind::Mov);
        assert_eq!(i.len, 3);
        assert_eq!(i.dest, Some(0));

        let i = dec(&[0x48, 0x01, 0xD0]);
        assert_eq!(i.kind, Kind::Add);
        assert_eq!(i.ops.len(), 2);

        assert_eq!(dec(&[0xC3]).kind, Kind::Ret);
        assert_eq!(dec(&[0x48, 0x85, 0xC9]).kind, Kind::Test);
        assert_eq!(dec(&[0x74, 0x09]).kind, Kind::Jcc(Cond(4)));
        let i = dec(&[0xB8, 0x02, 0x00, 0x00, 0x00]);
        assert_eq!(i.kind, Kind::Mov);
        assert_eq!(i.op_size, 4);
        assert_eq!(dec(&[0x33, 0xC0]).kind, Kind::Xor);
        assert_eq!(dec(&[0x48, 0x83, 0xC0, 0x01]).kind, Kind::Add);
        assert_eq!(dec(&[0x51]).kind, Kind::Push);
        assert_eq!(dec(&[0x58]).kind, Kind::Pop);
        assert_eq!(dec(&[0xE8, 0x01, 0x00, 0x00, 0x00]).kind, Kind::Call);
        assert_eq!(dec(&[0x83, 0xF9, 0x03]).kind, Kind::Cmp);
        assert_eq!(dec(&[0x73, 0x22]).kind, Kind::Jcc(Cond(3)));
        assert_eq!(dec(&[0x48, 0x8D, 0x15, 0x29, 0x00, 0x00, 0x00]).kind, Kind::Lea);
        let i = dec(&[0x48, 0x63, 0x04, 0x8A]);
        assert_eq!(i.kind, Kind::Movsxd);
        assert_eq!(i.len, 4);
        assert_eq!(dec(&[0xFF, 0xE0]).kind, Kind::Jmp);
        assert_eq!(dec(&[0x48, 0xF7, 0xE1]).kind, Kind::Mul);
        assert_eq!(dec(&[0x48, 0xF7, 0xF1]).kind, Kind::Div);
        assert_eq!(dec(&[0x48, 0xF7, 0xF9]).kind, Kind::Idiv);
        assert_eq!(dec(&[0x48, 0x98]).kind, Kind::Cdqe);
        assert_eq!(dec(&[0x48, 0x98]).op_size, 8);
        assert_eq!(dec(&[0x98]).kind, Kind::Cdqe);
        assert_eq!(dec(&[0x98]).op_size, 4);
        assert_eq!(dec(&[0x48, 0x99]).kind, Kind::Cqo);
        assert_eq!(dec(&[0xC9]).kind, Kind::Leave);
        assert_eq!(dec(&[0x48, 0x91]).kind, Kind::Xchg);
        let i = dec(&[0x69, 0xC0, 0x07, 0x00, 0x00, 0x00]);
        assert_eq!(i.kind, Kind::Imul);
        assert_eq!(i.ops.len(), 3);
        let i = dec(&[0xFF, 0x24, 0xC8]);
        assert_eq!(i.kind, Kind::Jmp);
        match &i.ops[0] {
            Op::Mem(m) => {
                assert_eq!(m.base, Some(0));
                assert_eq!(m.index, Some(1));
                assert_eq!(m.scale, 8);
                assert_eq!(m.disp, 0);
            }
            other => panic!("{other:?}"),
        }
        let i = dec(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00]);
        assert_eq!(i.kind, Kind::Mov);
        assert_eq!(i.len, 9);
        match &i.ops[1] {
            Op::Mem(m) => {
                assert_eq!(m.seg, Seg::Gs);
                assert_eq!(m.disp, 0x30);
                assert!(m.base.is_none());
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn sse_and_avx_encodings() {
        let i = dec(&[0x0F, 0x58, 0xC1]);
        assert_eq!(i.kind, Kind::Addps);
        assert_eq!(i.len, 3);
        let i = dec(&[0xC5, 0xF0, 0x58, 0xC2]);
        assert_eq!(i.kind, Kind::Vaddps);
        assert_eq!(i.len, 4);
        assert_eq!(i.ops.len(), 3, "{}", format_insn(&i));
        let i = dec(&[0xC5, 0xF9, 0xEF, 0xC0]);
        assert_eq!(i.kind, Kind::Vpxor);
        assert_eq!(i.ops.len(), 3);
        let i = dec(&[0x0F, 0x57, 0xC1]);
        assert_eq!(i.kind, Kind::Xorps);
        assert_eq!(dec(&[0x0F, 0x54, 0xC1]).kind, Kind::Andps);
        assert_eq!(dec(&[0x0F, 0x56, 0xC1]).kind, Kind::Orps);
        assert_eq!(dec(&[0x66, 0x0F, 0xFE, 0xC1]).kind, Kind::Paddd);
        assert_eq!(dec(&[0x66, 0x0F, 0xFA, 0xC1]).kind, Kind::Psubd);
        let i = dec(&[0xC5, 0xF0, 0x54, 0xC2]);
        assert_eq!(i.kind, Kind::Vandps);
        assert_eq!(i.len, 4);
        assert_eq!(i.ops.len(), 3, "{}", format_insn(&i));
        let i = dec(&[0xC5, 0xF1, 0xFE, 0xC2]);
        assert_eq!(i.kind, Kind::Vpaddd);
        assert_eq!(i.ops.len(), 3);
        assert_eq!(dec(&[0xC5, 0xF1, 0xFA, 0xC2]).kind, Kind::Vpsubd);
        assert_eq!(dec(&[0xC5, 0xF0, 0x56, 0xC2]).kind, Kind::Vorps);
    }

    #[test]
    fn truncated_instruction_errors() {
        assert_eq!(decode_at(&[0xE9, 0x00, 0x00]), Err(DecodeError::Truncated));
        assert_eq!(decode_at(&[]), Err(DecodeError::Truncated));
    }
}
