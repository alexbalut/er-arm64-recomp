//! Function discovery from the entry point, `.pdata`, and direct branches.
//!
//! Two jump tables are recovered into switch cases. The first is
//! `cmp idx, n; jae default; lea base, [rip+table]; movsxd dst, [base+idx*4];
//! add dst, base; jmp dst`, with rel32 entries. The second is
//! `cmp idx, n; jae default; lea base, [rip+table]; jmp qword [base+idx*8]`,
//! with absolute guest addresses. Detour stubs from `pe64::opaque` are marked
//! opaque and are not rewritten.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use pe64::opaque::opaque_ranges;
use pe64::functions::parse_functions;
use pe64::PeImage;

use crate::decode::{decode_at, Cond, Insn, Kind, Op, RegClass};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switch {
    pub at: u32,
    pub skip_until: u32,
    pub index_reg: u8,
    pub index_size: u8,
    pub cases: Vec<(u64, u32)>,
    pub default_rva: u32,
}

#[derive(Debug, Clone)]
pub struct Function {
    pub rva: u32,
    pub insns: Vec<(u32, Insn)>,
    pub calls: Vec<u32>,
    pub switches: Vec<Switch>,
    pub opaque: bool,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct Discovered {
    pub entry: u32,
    pub image_base: u64,
    pub functions: Vec<Function>,
    pub opaque: Vec<(u32, u32)>,
}

pub fn discover(img: &PeImage, data: &[u8]) -> Result<Discovered, String> {
    let entry = img.optional.address_of_entry_point;
    let opaque = opaque_ranges(img, data);
    let mut seeds = vec![entry];
    for e in &parse_functions(img, data).entries {
        if e.begin < e.end {
            seeds.push(e.begin);
        }
    }
    let mut seen = BTreeSet::new();
    let mut functions = Vec::new();
    let mut qi = 0usize;
    while qi < seeds.len() && functions.len() < 64 {
        let start = seeds[qi];
        qi += 1;
        if !seen.insert(start) || !in_exec(img, start) {
            continue;
        }
        if let Some((a, b)) = opaque.iter().copied().find(|(a, b)| start >= *a && start < *b) {
            functions.push(Function {
                rva: start,
                insns: Vec::new(),
                calls: Vec::new(),
                switches: Vec::new(),
                opaque: true,
                reason: format!("opaque range 0x{a:x}..0x{b:x} (not repaired)"),
            });
            continue;
        }
        let func = decode_function(img, data, start, &opaque)?;
        for &c in &func.calls {
            if in_exec(img, c) {
                seeds.push(c);
            }
        }
        functions.push(func);
    }
    Ok(Discovered { entry, image_base: img.optional.image_base, functions, opaque })
}

fn in_exec(img: &PeImage, rva: u32) -> bool {
    match img.section_index_for_rva(rva) {
        Some(i) => {
            let s = &img.sections[i];
            s.is_executable() || s.characteristics & pe64::SCN_CNT_CODE != 0
        }
        None => false,
    }
}

fn region_end(img: &PeImage, data: &[u8], start: u32) -> u32 {
    let sec_end = img
        .section_for_rva(start)
        .map(|s| s.virtual_address.saturating_add(s.size_of_raw_data.max(1)))
        .unwrap_or(start.saturating_add(1));
    for e in &parse_functions(img, data).entries {
        if start >= e.begin && start < e.end {
            return e.end.min(sec_end);
        }
    }
    sec_end
}

fn bytes_from<'a>(img: &PeImage, data: &'a [u8], rva: u32) -> &'a [u8] {
    let Some(off) = img.rva_to_offset(rva) else { return &[] };
    let Some(s) = img.section_for_rva(rva) else { return &[] };
    let n = s.virtual_address.saturating_add(s.size_of_raw_data).saturating_sub(rva) as usize;
    data.get(off..).map(|rest| &rest[..n.min(rest.len())]).unwrap_or(&[])
}

fn rel_target(rva: u32, len: u8, rel: i32) -> u32 {
    rva.wrapping_add(len as u32).wrapping_add(rel as u32)
}

fn reg_id(op: &Op) -> Option<u8> {
    match op {
        Op::Reg { id, class: RegClass::Gpr, .. } => Some(*id),
        _ => None,
    }
}

fn direct_target(rva: u32, insn: &Insn) -> Option<u32> {
    match insn.ops.first() {
        Some(Op::Rel(rel)) => Some(rel_target(rva, insn.len, *rel)),
        _ => None,
    }
}

fn decode_function(img: &PeImage, data: &[u8], start: u32, opaque: &[(u32, u32)]) -> Result<Function, String> {
    let end = region_end(img, data, start);
    let mut insns: BTreeMap<u32, Insn> = BTreeMap::new();
    let mut queue = VecDeque::new();
    queue.push_back(start);
    let mut calls = Vec::new();
    let mut steps = 0usize;
    while let Some(rva) = queue.pop_front() {
        steps += 1;
        if steps > 8192 || insns.len() > 4096 || insns.contains_key(&rva) {
            continue;
        }
        if rva >= end || !in_exec(img, rva) {
            continue;
        }
        if rva != start && opaque.iter().any(|(a, b)| rva >= *a && rva < *b) {
            continue;
        }
        let Ok(insn) = decode_at(bytes_from(img, data, rva)) else { continue };
        let next = rva.wrapping_add(insn.len as u32);
        match insn.kind {
            Kind::Unknown => {
                insns.insert(rva, insn);
            }
            Kind::Call => {
                if let Some(t) = direct_target(rva, &insn) {
                    calls.push(t);
                }
                queue.push_back(next);
                insns.insert(rva, insn);
            }
            Kind::Jmp => {
                if let Some(t) = direct_target(rva, &insn) {
                    if t >= start && t < end {
                        queue.push_back(t);
                    } else {
                        calls.push(t);
                    }
                }
                insns.insert(rva, insn);
            }
            Kind::Jcc(_) => {
                if let Some(t) = direct_target(rva, &insn) {
                    queue.push_back(t);
                }
                queue.push_back(next);
                insns.insert(rva, insn);
            }
            Kind::Ret | Kind::Hlt | Kind::Int3 | Kind::Ud2 => {
                insns.insert(rva, insn);
            }
            _ => {
                queue.push_back(next);
                insns.insert(rva, insn);
            }
        }
    }

    let switches = find_switches(img, data, &insns);
    for sw in &switches {
        for &(_, t) in &sw.cases {
            if t >= start && t < end && !insns.contains_key(&t) {
                queue.push_back(t);
            }
        }
        if sw.default_rva >= start && sw.default_rva < end && !insns.contains_key(&sw.default_rva) {
            queue.push_back(sw.default_rva);
        }
    }
    while let Some(rva) = queue.pop_front() {
        if insns.contains_key(&rva) || rva >= end || !in_exec(img, rva) || insns.len() > 4096 {
            continue;
        }
        let Ok(insn) = decode_at(bytes_from(img, data, rva)) else { continue };
        let next = rva.wrapping_add(insn.len as u32);
        match &insn.kind {
            Kind::Jcc(_) => {
                if let Some(t) = direct_target(rva, &insn) {
                    queue.push_back(t);
                }
                queue.push_back(next);
            }
            Kind::Jmp => {
                if let Some(t) = direct_target(rva, &insn) {
                    queue.push_back(t);
                }
            }
            Kind::Ret | Kind::Hlt | Kind::Int3 | Kind::Ud2 | Kind::Unknown => {}
            Kind::Call => {
                if let Some(t) = direct_target(rva, &insn) {
                    calls.push(t);
                }
                queue.push_back(next);
            }
            _ => queue.push_back(next),
        }
        insns.insert(rva, insn);
    }

    Ok(Function {
        rva: start,
        insns: insns.into_iter().collect(),
        calls,
        switches,
        opaque: false,
        reason: String::new(),
    })
}

fn find_switches(img: &PeImage, data: &[u8], insns: &BTreeMap<u32, Insn>) -> Vec<Switch> {
    let mut out = Vec::new();
    for (&rva, lea) in insns {
        if lea.kind != Kind::Lea {
            continue;
        }
        let Some(base_reg) = lea.ops.first().and_then(reg_id) else { continue };
        let Some(Op::Mem(mem)) = lea.ops.get(1) else { continue };
        if !mem.rip_relative {
            continue;
        }
        let table = rel_target(rva, lea.len, mem.disp);
        let next_rva = rva.wrapping_add(lea.len as u32);
        if let Some(jmp) = insns.get(&next_rva).filter(|insn| insn.kind == Kind::Jmp).cloned() {
            if let Some(sw) = absolute_table(img, data, insns, rva, base_reg, table, next_rva, &jmp) {
                out.push(sw);
            }
            continue;
        }
        let Some(mov) = insns.get(&next_rva) else { continue };
        if mov.kind != Kind::Movsxd {
            continue;
        }
        let Some(Op::Mem(slot)) = mov.ops.get(1) else { continue };
        if slot.base != Some(base_reg) || slot.scale != 4 {
            continue;
        }
        let Some(index) = slot.index else { continue };
        let Some(dst) = mov.ops.first().and_then(reg_id) else { continue };
        let add_rva = rva.wrapping_add(lea.len as u32).wrapping_add(mov.len as u32);
        let Some(add) = insns.get(&add_rva) else { continue };
        if add.kind != Kind::Add {
            continue;
        }
        let jmp_rva = add_rva.wrapping_add(add.len as u32);
        let Some(jmp) = insns.get(&jmp_rva) else { continue };
        if jmp.kind != Kind::Jmp || jmp.ops.first().and_then(reg_id) != Some(dst) {
            continue;
        }
        let Some((count, default_rva, index_size)) = jae_bound(insns, rva, index) else { continue };
        if count == 0 || count > 64 {
            continue;
        }
        let mut cases = Vec::with_capacity(count as usize);
        let mut ok = true;
        for n in 0..count {
            let Some(bytes) = img.bytes_at_rva(data, table.wrapping_add(n * 4), 4) else {
                ok = false;
                break;
            };
            let rel = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let target = table.wrapping_add(rel as u32);
            if !in_exec(img, target) {
                ok = false;
                break;
            }
            cases.push((n as u64, target));
        }
        if !ok || cases.is_empty() {
            continue;
        }
        out.push(Switch {
            at: rva,
            skip_until: jmp_rva.wrapping_add(jmp.len as u32),
            index_reg: index,
            index_size,
            cases,
            default_rva,
        });
    }
    out
}

/// `lea base, [rip+table]; jmp qword [base+idx*8]`. Each table slot is an
/// absolute guest virtual address.
fn absolute_table(
    img: &PeImage,
    data: &[u8],
    insns: &BTreeMap<u32, Insn>,
    lea_rva: u32,
    base_reg: u8,
    table: u32,
    jmp_rva: u32,
    jmp: &Insn,
) -> Option<Switch> {
    let Op::Mem(slot) = jmp.ops.first()? else { return None };
    if slot.base != Some(base_reg) || slot.scale != 8 || slot.disp != 0 {
        return None;
    }
    let index = slot.index?;
    let (count, default_rva, index_size) = jae_bound(insns, lea_rva, index)?;
    if count == 0 || count > 64 {
        return None;
    }
    let image_base = img.optional.image_base;
    let mut cases = Vec::with_capacity(count as usize);
    for n in 0..count {
        let bytes = img.bytes_at_rva(data, table.wrapping_add(n.wrapping_mul(8)), 8)?;
        let value = u64::from_le_bytes(bytes.try_into().ok()?);
        if value < image_base {
            return None;
        }
        let off = value - image_base;
        if off > u32::MAX as u64 {
            return None;
        }
        let target = off as u32;
        if !in_exec(img, target) {
            return None;
        }
        cases.push((n as u64, target));
    }
    if cases.is_empty() {
        return None;
    }
    Some(Switch {
        at: lea_rva,
        skip_until: jmp_rva.wrapping_add(jmp.len as u32),
        index_reg: index,
        index_size,
        cases,
        default_rva,
    })
}

/// `cmp idx, n; jae default` in the few instructions before the lea.
/// `n` is the exclusive case count.
fn jae_bound(insns: &BTreeMap<u32, Insn>, lea_rva: u32, index: u8) -> Option<(u32, u32, u8)> {
    let mut cmp_imm = None;
    let mut cmp_size = 4u8;
    let mut default_rva = None;
    for (&rva, insn) in insns.iter().rev() {
        if rva >= lea_rva {
            continue;
        }
        if lea_rva.saturating_sub(rva) > 32 {
            break;
        }
        if let Kind::Jcc(Cond(3)) = insn.kind {
            if let Some(Op::Rel(rel)) = insn.ops.first() {
                default_rva = Some(rel_target(rva, insn.len, *rel));
            }
        }
        if insn.kind == Kind::Cmp && insn.ops.first().and_then(reg_id) == Some(index) {
            if let Some(Op::Imm(imm)) = insn.ops.get(1) {
                if *imm >= 0 {
                    cmp_imm = Some(*imm as u32);
                    cmp_size = insn.op_size.max(1);
                }
            }
        }
    }
    Some((cmp_imm?, default_rva?, cmp_size))
}
