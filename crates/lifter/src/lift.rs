//! Lower decoded instructions into IR.
//!
//! Direct calls become host calls: the guest return address is not pushed.
//! A rip-relative call whose target is an IAT slot becomes an import.
//! Indirect jumps stay unresolved unless discovery recovered a jump table.

use std::collections::BTreeSet;

use crate::decode::{Insn, Kind, Op, RegClass, Seg as DecSeg};
use crate::discover::{Function, Switch};
use crate::ir::*;

pub fn lift_function(func: &Function, image_base: u64, iat: &BTreeSet<u32>) -> IrFunc {
    let name = fn_name(func.rva);
    if func.opaque {
        return IrFunc {
            rva: func.rva,
            name,
            insns: vec![IrInsn {
                rva: func.rva,
                len: 1,
                ops: vec![Ir::Unsupported { reason: func.reason.clone() }],
                fallthrough: None,
            }],
            unsupported: 1,
        };
    }
    let mut insns = Vec::new();
    let mut unsupported = 0usize;
    let mut i = 0usize;
    while i < func.insns.len() {
        let (rva, decoded) = &func.insns[i];
        if let Some(sw) = func.switches.iter().find(|s| s.at == *rva) {
            let op = lower_switch(sw);
            if matches!(op, Ir::Unsupported { .. }) {
                unsupported += 1;
            }
            insns.push(IrInsn {
                rva: *rva,
                len: sw.skip_until.wrapping_sub(*rva) as u8,
                ops: vec![op],
                fallthrough: None,
            });
            while i < func.insns.len() && func.insns[i].0 < sw.skip_until {
                i += 1;
            }
            continue;
        }
        let (ops, falls) = lower_insn(*rva, decoded, image_base, iat);
        unsupported += ops.iter().filter(|op| matches!(op, Ir::Unsupported { .. })).count();
        let next = rva.wrapping_add(decoded.len as u32);
        insns.push(IrInsn {
            rva: *rva,
            len: decoded.len,
            ops,
            fallthrough: if falls { Some(next) } else { None },
        });
        i += 1;
    }
    IrFunc { rva: func.rva, name, insns, unsupported }
}

fn lower_switch(sw: &Switch) -> Ir {
    Ir::Switch {
        index: Val::Gpr(sw.index_reg, sw.index_size),
        cases: sw.cases.clone(),
        default_rva: sw.default_rva,
    }
}

fn lower_insn(rva: u32, insn: &Insn, image_base: u64, iat: &BTreeSet<u32>) -> (Vec<Ir>, bool) {
    let fail = |reason: String| (vec![Ir::Unsupported { reason }], false);
    match insn.kind {
        Kind::Nop => (Vec::new(), true),
        Kind::Ret => (vec![Ir::Ret], false),
        Kind::Mov | Kind::Movaps | Kind::Movups | Kind::Movdqa | Kind::Movdqu | Kind::Vmovaps | Kind::Vmovups | Kind::Vmovdqa | Kind::Vmovdqu => {
            let Some(dst) = dst_op(insn, rva, image_base, true) else {
                return fail(format!("mov at 0x{rva:x} has no destination"));
            };
            let Some(src) = src_val(insn, 1, rva, image_base, false) else {
                return fail(format!("mov at 0x{rva:x} has no source"));
            };
            (vec![Ir::Mov { dst, src }], true)
        }
        Kind::Movzx => un_sized(insn, rva, image_base, UnOp::Movzx),
        Kind::Movsx | Kind::Movsxd => un_sized(insn, rva, image_base, UnOp::Movsx),
        Kind::Lea => {
            let Some(dst) = dst_op(insn, rva, image_base, true) else {
                return fail(format!("lea at 0x{rva:x}"));
            };
            let Some(Op::Mem(mem)) = insn.ops.get(1) else {
                return fail(format!("lea at 0x{rva:x} is not a memory operand"));
            };
            let addr = addr_of(rva, insn.len, mem, Order::Relaxed, image_base);
            (vec![Ir::Lea { dst, addr }], true)
        }
        Kind::Add | Kind::Sub | Kind::And | Kind::Or | Kind::Xor | Kind::Adc | Kind::Sbb => {
            bin_kind(insn, rva, image_base, bin_of(insn.kind))
        }
        Kind::Addps | Kind::Vaddps => bin_kind(insn, rva, image_base, BinOp::AddPs),
        Kind::Subps | Kind::Vsubps => bin_kind(insn, rva, image_base, BinOp::SubPs),
        Kind::Mulps | Kind::Vmulps => bin_kind(insn, rva, image_base, BinOp::MulPs),
        Kind::Divps | Kind::Vdivps => bin_kind(insn, rva, image_base, BinOp::DivPs),
        Kind::Xorps | Kind::Pxor | Kind::Vxorps | Kind::Vpxor => bin_kind(insn, rva, image_base, BinOp::XorPs),
        Kind::Andps | Kind::Vandps => bin_kind(insn, rva, image_base, BinOp::AndPs),
        Kind::Orps | Kind::Vorps => bin_kind(insn, rva, image_base, BinOp::OrPs),
        Kind::Paddd | Kind::Vpaddd => bin_kind(insn, rva, image_base, BinOp::AddD),
        Kind::Psubd | Kind::Vpsubd => bin_kind(insn, rva, image_base, BinOp::SubD),
        Kind::Cmp => match (val_at(insn, 0, rva, image_base, false), val_at(insn, 1, rva, image_base, false)) {
            (Some(lhs), Some(rhs)) => (vec![Ir::Cmp { lhs, rhs }], true),
            _ => fail(format!("cmp at 0x{rva:x}")),
        },
        Kind::Test => match (val_at(insn, 0, rva, image_base, false), val_at(insn, 1, rva, image_base, false)) {
            (Some(lhs), Some(rhs)) => (vec![Ir::Test { lhs, rhs }], true),
            _ => fail(format!("test at 0x{rva:x}")),
        },
        Kind::Shl | Kind::Shr | Kind::Sar => {
            let op = match insn.kind {
                Kind::Shl => BinOp::Shl,
                Kind::Shr => BinOp::Shr,
                _ => BinOp::Sar,
            };
            bin_kind(insn, rva, image_base, op)
        }
        Kind::Inc => un_sized(insn, rva, image_base, UnOp::Inc),
        Kind::Dec => un_sized(insn, rva, image_base, UnOp::Dec),
        Kind::Neg => un_sized(insn, rva, image_base, UnOp::Neg),
        Kind::Not => un_sized(insn, rva, image_base, UnOp::Not),
        Kind::Imul if insn.ops.len() >= 2 => bin_kind(insn, rva, image_base, BinOp::Imul),
        Kind::Mul => lower_wide(insn, rva, image_base, false, false),
        Kind::Imul => lower_wide(insn, rva, image_base, true, false),
        Kind::Div => lower_wide(insn, rva, image_base, false, true),
        Kind::Idiv => lower_wide(insn, rva, image_base, true, true),
        Kind::Cdqe => lower_cdqe(insn),
        Kind::Cqo => (vec![Ir::Cqo { size: insn.op_size.max(2) }], true),
        Kind::Leave => lower_leave(insn),
        Kind::Xchg => lower_xchg(insn, rva, image_base),
        Kind::Push => lower_push(insn, rva, image_base),
        Kind::Pop => lower_pop(insn, rva, image_base),
        Kind::Jmp => match insn.ops.first() {
            Some(Op::Rel(rel)) => {
                let target = rva.wrapping_add(insn.len as u32).wrapping_add(*rel as u32);
                (vec![Ir::Jmp { target }], false)
            }
            _ => fail(format!("unresolved indirect jump at 0x{rva:x}")),
        },
        Kind::Jcc(cond) => match insn.ops.first() {
            Some(Op::Rel(rel)) => {
                let target = rva.wrapping_add(insn.len as u32).wrapping_add(*rel as u32);
                (vec![Ir::Jcc { cond, target }], true)
            }
            _ => fail(format!("jcc at 0x{rva:x}")),
        },
        Kind::Call => match insn.ops.first() {
            Some(Op::Rel(rel)) => {
                let target = rva.wrapping_add(insn.len as u32).wrapping_add(*rel as u32);
                (vec![Ir::Call { target }], true)
            }
            Some(Op::Mem(mem)) if mem.rip_relative => {
                let slot = rva.wrapping_add(insn.len as u32).wrapping_add(mem.disp as u32);
                if iat.contains(&slot) {
                    (vec![Ir::Import { iat_rva: slot }], true)
                } else {
                    fail(format!("indirect call at 0x{rva:x}"))
                }
            }
            _ => fail(format!("indirect call at 0x{rva:x}")),
        },
        Kind::Setcc(cond) => {
            let Some(dst) = dst_op(insn, rva, image_base, true) else {
                return fail(format!("setcc at 0x{rva:x}"));
            };
            (vec![Ir::Setcc { dst, cond }], true)
        }
        Kind::Cmov(cond) => {
            let Some(dst) = dst_op(insn, rva, image_base, true) else {
                return fail(format!("cmov at 0x{rva:x}"));
            };
            let Some(src) = src_val(insn, 1, rva, image_base, false) else {
                return fail(format!("cmov at 0x{rva:x}"));
            };
            (vec![Ir::Cmov { dst, src, cond }], true)
        }
        Kind::Unknown => fail(format!("undecoded opcode at 0x{rva:x}")),
        other => fail(format!("{other:?} at 0x{rva:x} is outside the prototype subset")),
    }
}

fn bin_of(kind: Kind) -> BinOp {
    match kind {
        Kind::Sub => BinOp::Sub,
        Kind::And => BinOp::And,
        Kind::Or => BinOp::Or,
        Kind::Xor => BinOp::Xor,
        Kind::Adc => BinOp::Adc,
        Kind::Sbb => BinOp::Sbb,
        _ => BinOp::Add,
    }
}

fn bin_kind(insn: &Insn, rva: u32, image_base: u64, op: BinOp) -> (Vec<Ir>, bool) {
    let lhs_idx = if insn.ops.len() == 3 { 1 } else { 0 };
    let rhs_idx = if insn.ops.len() == 3 { 2 } else { 1 };
    let Some(dst) = dst_op(insn, rva, image_base, true) else {
        return (vec![Ir::Unsupported { reason: format!("binary op at 0x{rva:x}") }], false);
    };
    let Some(lhs) = val_at(insn, lhs_idx, rva, image_base, false) else {
        return (vec![Ir::Unsupported { reason: format!("binary op at 0x{rva:x}") }], false);
    };
    let Some(rhs) = val_at(insn, rhs_idx, rva, image_base, false) else {
        return (vec![Ir::Unsupported { reason: format!("binary op at 0x{rva:x}") }], false);
    };
    (vec![Ir::Bin { op, dst, lhs, rhs }], true)
}

fn un_sized(insn: &Insn, rva: u32, image_base: u64, op: UnOp) -> (Vec<Ir>, bool) {
    let Some(dst) = dst_op(insn, rva, image_base, true) else {
        return (vec![Ir::Unsupported { reason: format!("unary op at 0x{rva:x}") }], false);
    };
    let src_idx = if insn.ops.len() > 1 { 1 } else { 0 };
    let Some(src) = val_at(insn, src_idx, rva, image_base, false) else {
        return (vec![Ir::Unsupported { reason: format!("unary op at 0x{rva:x}") }], false);
    };
    (vec![Ir::Un { op, dst, src }], true)
}

fn lower_wide(insn: &Insn, rva: u32, image_base: u64, signed: bool, div: bool) -> (Vec<Ir>, bool) {
    let Some(src) = val_at(insn, 0, rva, image_base, false) else {
        return (vec![Ir::Unsupported { reason: format!("wide op at 0x{rva:x}") }], false);
    };
    let size = insn.op_size.max(1);
    let op = if div {
        Ir::WideDiv { src, size, signed }
    } else {
        Ir::WideMul { src, size, signed }
    };
    (vec![op], true)
}

fn lower_cdqe(insn: &Insn) -> (Vec<Ir>, bool) {
    // 48 98 is cdqe, 98 is cwde, 66 98 is cbw. None of them write flags.
    let (src_size, dst_size) = match insn.op_size {
        8 => (4u8, 8u8),
        2 => (1, 2),
        _ => (2, 4),
    };
    (
        vec![Ir::Un {
            op: UnOp::Movsx,
            dst: Dst::Gpr(0, dst_size),
            src: Val::Gpr(0, src_size),
        }],
        true,
    )
}

fn lower_leave(insn: &Insn) -> (Vec<Ir>, bool) {
    // Long mode `leave` is 64-bit. A 66 prefix selects the 16-bit form.
    let size = if insn.op_size == 2 { 2u8 } else { 8 };
    let copy = Ir::Mov { dst: Dst::Gpr(4, size), src: Val::Gpr(5, size) };
    let load = Ir::Mov { dst: Dst::Gpr(5, size), src: Val::Mem(stack_slot(size, Order::Acquire)) };
    let step = if size == 2 { 2i64 } else { 8 };
    let add = Ir::Bin {
        op: BinOp::Add,
        dst: Dst::Gpr(4, 8),
        lhs: Val::Gpr(4, 8),
        rhs: Val::Imm(step),
    };
    (vec![copy, load, add], true)
}

fn lower_xchg(insn: &Insn, rva: u32, image_base: u64) -> (Vec<Ir>, bool) {
    let Some(a) = xchg_dst(insn, 0, rva, image_base) else {
        return (vec![Ir::Unsupported { reason: format!("xchg at 0x{rva:x}") }], false);
    };
    let Some(b) = xchg_dst(insn, 1, rva, image_base) else {
        return (vec![Ir::Unsupported { reason: format!("xchg at 0x{rva:x}") }], false);
    };
    (vec![Ir::Xchg { a, b }], true)
}

fn xchg_dst(insn: &Insn, idx: usize, rva: u32, image_base: u64) -> Option<Dst> {
    match insn.ops.get(idx)? {
        Op::Reg { id, size, class: RegClass::Gpr } => Some(Dst::Gpr(*id, *size)),
        Op::Reg { id, class: RegClass::Xmm, .. } => Some(Dst::Xmm(*id)),
        Op::Mem(mem) => Some(Dst::Mem(addr_of(rva, insn.len, mem, Order::SeqCst, image_base))),
        Op::Imm(_) | Op::Rel(_) => None,
    }
}

fn lower_push(insn: &Insn, rva: u32, image_base: u64) -> (Vec<Ir>, bool) {
    let Some(src) = val_at(insn, 0, rva, image_base, false) else {
        return (vec![Ir::Unsupported { reason: format!("push at 0x{rva:x}") }], false);
    };
    let size = match &src {
        Val::Gpr(_, sz) => *sz,
        Val::Imm(_) => 8,
        _ => 8,
    };
    let step = if size == 2 { 2i64 } else { 8 };
    let sub = Ir::Bin {
        op: BinOp::Sub,
        dst: Dst::Gpr(4, 8),
        lhs: Val::Gpr(4, 8),
        rhs: Val::Imm(step),
    };
    let store = Ir::Mov {
        dst: Dst::Mem(stack_slot(size, Order::Release)),
        src,
    };
    (vec![sub, store], true)
}

fn lower_pop(insn: &Insn, rva: u32, image_base: u64) -> (Vec<Ir>, bool) {
    let Some(dst) = dst_op(insn, rva, image_base, true) else {
        return (vec![Ir::Unsupported { reason: format!("pop at 0x{rva:x}") }], false);
    };
    let size = match &dst {
        Dst::Gpr(_, sz) => *sz,
        _ => 8,
    };
    let step = if size == 2 { 2i64 } else { 8 };
    let load = Ir::Mov { dst, src: Val::Mem(stack_slot(size, Order::Acquire)) };
    let add = Ir::Bin {
        op: BinOp::Add,
        dst: Dst::Gpr(4, 8),
        lhs: Val::Gpr(4, 8),
        rhs: Val::Imm(step),
    };
    (vec![load, add], true)
}

fn stack_slot(size: u8, order: Order) -> Addr {
    Addr {
        base: Some(4),
        index: None,
        scale: 1,
        disp: 0,
        absolute: false,
        size,
        order,
        seg: Seg::None,
    }
}

fn dst_op(insn: &Insn, rva: u32, image_base: u64, store: bool) -> Option<Dst> {
    let idx = insn.dest? as usize;
    match insn.ops.get(idx)? {
        Op::Reg { id, size, class: RegClass::Gpr } => Some(Dst::Gpr(*id, *size)),
        Op::Reg { id, class: RegClass::Xmm, .. } => Some(Dst::Xmm(*id)),
        Op::Mem(mem) => Some(Dst::Mem(addr_of(rva, insn.len, mem, order_for(insn.lock, store), image_base))),
        Op::Imm(_) | Op::Rel(_) => None,
    }
}

fn src_val(insn: &Insn, idx: usize, rva: u32, image_base: u64, store: bool) -> Option<Val> {
    val_at(insn, idx, rva, image_base, store)
}

fn val_at(insn: &Insn, idx: usize, rva: u32, image_base: u64, store: bool) -> Option<Val> {
    match insn.ops.get(idx)? {
        Op::Reg { id, size, class: RegClass::Gpr } => Some(Val::Gpr(*id, *size)),
        Op::Reg { id, class: RegClass::Xmm, .. } => Some(Val::Xmm(*id)),
        Op::Imm(v) => Some(Val::Imm(*v)),
        Op::Mem(mem) => Some(Val::Mem(addr_of(rva, insn.len, mem, order_for(insn.lock, store), image_base))),
        Op::Rel(_) => None,
    }
}

fn order_for(lock: bool, store: bool) -> Order {
    if lock {
        Order::SeqCst
    } else if store {
        Order::Release
    } else {
        Order::Acquire
    }
}

fn addr_of(rva: u32, len: u8, mem: &crate::decode::Mem, order: Order, image_base: u64) -> Addr {
    let seg = match mem.seg {
        DecSeg::None => Seg::None,
        DecSeg::Fs => Seg::Fs,
        DecSeg::Gs => Seg::Gs,
    };
    if mem.rip_relative {
        let target = rva.wrapping_add(len as u32).wrapping_add(mem.disp as u32);
        Addr {
            base: None,
            index: None,
            scale: 1,
            disp: image_base.wrapping_add(target as u64) as i64,
            absolute: true,
            size: mem.size,
            order,
            seg,
        }
    } else {
        Addr {
            base: mem.base,
            index: mem.index,
            scale: mem.scale,
            disp: mem.disp as i64,
            absolute: false,
            size: mem.size,
            order,
            seg,
        }
    }
}
