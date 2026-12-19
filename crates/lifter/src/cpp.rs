//! C++ lowering of lifted IR, for an ARM64 host compile.
//!
//! The prelude matches the interpreter's flag and memory rules. Direct calls
//! are host calls. Import slots call `host_import`, which the runtime defines.
//! `er_dispatch` is the indirect-branch table: known guest addresses call the
//! lifted function, everything else is unresolved.

use std::collections::BTreeMap;

use crate::ir::*;

pub struct Case {
    pub name: String,
    pub funcs: BTreeMap<u32, IrFunc>,
    pub entry: u32,
    pub image_base: u64,
    pub gpr: [u64; 16],
    pub xmm0: u128,
    pub xmm1: u128,
    pub xmm2: u128,
    pub mem: Vec<u8>,
    pub mem_base: u64,
    pub gs30: u64,
    pub expect_rax: Option<u64>,
    pub expect_rdx: Option<u64>,
    pub expect_xmm0: Option<u128>,
    pub expect_mem: Option<(u64, u64)>,
}

pub fn emit_suite(cases: &[Case]) -> String {
    let mut out = String::from(PRELUDE);
    for case in cases {
        out.push_str(&emit_case(case));
    }
    out.push_str("int main() {\n  int failed = 0;\n");
    for case in cases {
        out.push_str(&format!("  failed |= run_{}();\n", case.name));
    }
    out.push_str("  return failed ? 1 : 0;\n}\n");
    out
}

fn emit_case(case: &Case) -> String {
    let mut s = String::new();
    let p = &case.name;
    s.push_str(&format!("/* dispatch table for {p} */\n"));
    for f in case.funcs.values() {
        s.push_str(&format!("static void {p}_{}(Guest* g);\n", f.name));
    }
    s.push_str(&format!("static int {p}_er_dispatch(Guest* g, uint64_t target) {{\n  switch (target) {{\n"));
    for f in case.funcs.values() {
        let va = case.image_base.wrapping_add(f.rva as u64);
        s.push_str(&format!("    case {va}ull: {p}_{}(g); return 1;\n", f.name));
    }
    s.push_str("    default: g->cf = 1; g->gpr[0] = target; return 0;\n  }\n}\n");
    for f in case.funcs.values() {
        s.push_str(&emit_func_fixed(p, f));
    }
    s.push_str(&emit_runner(case));
    s
}

fn emit_op(prefix: &str, op: &Ir) -> String {
    match op {
        Ir::Mov { dst, src } => format!("  {}\n", emit_mov(dst, src)),
        Ir::Lea { dst, addr } => format!("  {};\n", write_u64(dst, &c_ea(addr))),
        Ir::Bin { op, dst, lhs, rhs } => emit_bin(*op, dst, lhs, rhs),
        Ir::Un { op, dst, src } => emit_un(*op, dst, src),
        Ir::Cmp { lhs, rhs } => {
            let size = val_size(lhs);
            format!("  do {{ uint64_t a = {a}; uint64_t b = {b}; uint64_t r; int cf; sub_bits(&r, &cf, a, b, {size}); flags_sub(g, a, b, r, cf, {size}); }} while (0);\n", a = read_u64(lhs), b = read_u64(rhs))
        }
        Ir::Test { lhs, rhs } => {
            let size = val_size(lhs);
            format!("  do {{ uint64_t r = ({a} & {b}) & mask_of({size}); flags_logic(g, r, {size}); }} while (0);\n", a = read_u64(lhs), b = read_u64(rhs))
        }
        Ir::Setcc { dst, cond } => format!(
            "  {};\n",
            write_u64(dst, &format!("(uint64_t)cond_holds(g, {})", cond.0))
        ),
        Ir::Cmov { dst, src, cond } => {
            format!("  if (cond_holds(g, {})) {{ {} }}\n", cond.0, emit_mov(dst, src))
        }
        Ir::Jmp { target } => format!("  goto L_{prefix}_{target:x};\n"),
        Ir::Jcc { cond, target } => format!(
            "  if (cond_holds(g, {})) goto L_{prefix}_{target:x};\n",
            cond.0
        ),
        Ir::Call { target } => format!("  {prefix}_f_{target:x}(g);\n"),
        Ir::Import { iat_rva } => format!("  host_import(g, 0x{iat_rva:x}u);\n"),
        Ir::Xchg { a, b } => format!(
            "  do {{ uint64_t va = {va}; uint64_t vb = {vb}; {wa}; {wb}; }} while (0);\n",
            va = read_dst(a),
            vb = read_dst(b),
            wa = write_u64(a, "vb"),
            wb = write_u64(b, "va"),
        ),
        Ir::WideMul { src, size, signed } => {
            format!("  wide_mul(g, {rhs}, {size}, {sg});\n", rhs = read_u64(src), sg = u8::from(*signed))
        }
        Ir::WideDiv { src, size, signed } => format!(
            "  if (wide_div(g, {rhs}, {size}, {sg})) return;\n",
            rhs = read_u64(src),
            sg = u8::from(*signed)
        ),
        Ir::Cqo { size } => format!("  do_cqo(g, {size});\n"),
        Ir::Switch { index, cases, default_rva } => {
            let mut s = format!("  switch ({}) {{\n", read_u64(index));
            for (n, t) in cases {
                s.push_str(&format!("    case {n}ull: goto L_{prefix}_{t:x};\n"));
            }
            s.push_str(&format!("    default: goto L_{prefix}_{default_rva:x};\n  }}\n"));
            s
        }
        Ir::Ret => "  return;\n".into(),
        Ir::Unsupported { reason } => format!("  /* unsupported: {} */\n  g->cf = 1;\n  return;\n", reason.replace("*/", "")),
    }
}

fn emit_func_fixed(prefix: &str, func: &IrFunc) -> String {
    let mut s = format!("static void {prefix}_{}(Guest* g) {{\n", func.name);
    for insn in &func.insns {
        s.push_str(&format!("  L_{prefix}_{:x}:\n", insn.rva));
        s.push_str("  if (++g->steps > 100000u) return;\n");
        for op in &insn.ops {
            if let Ir::Jcc { cond, target } = op {
                let fall = insn.fallthrough.unwrap_or(*target);
                s.push_str(&format!(
                    "  if (cond_holds(g, {})) goto L_{prefix}_{target:x};\n  goto L_{prefix}_{fall:x};\n",
                    cond.0
                ));
            } else {
                s.push_str(&emit_op(prefix, op));
            }
        }
        let terminal = insn.ops.iter().any(|op| {
            matches!(op, Ir::Jmp { .. } | Ir::Jcc { .. } | Ir::Switch { .. } | Ir::Ret | Ir::Unsupported { .. })
        });
        if !terminal {
            if let Some(next) = insn.fallthrough {
                s.push_str(&format!("  goto L_{prefix}_{next:x};\n"));
            } else if !insn.ops.is_empty() {
                s.push_str("  return;\n");
            }
        }
    }
    s.push_str("}\n");
    s
}

fn emit_bin(op: BinOp, dst: &Dst, lhs: &Val, rhs: &Val) -> String {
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
        let which = match op {
            BinOp::AddPs => "addps",
            BinOp::SubPs => "subps",
            BinOp::MulPs => "mulps",
            BinOp::DivPs => "divps",
            BinOp::AndPs => "andps",
            BinOp::OrPs => "orps",
            BinOp::AddD => "paddd",
            BinOp::SubD => "psubd",
            _ => "xorps",
        };
        return format!(
            "  do {{ uint8_t a[16], b[16], d[16]; {la}; {lb}; {which}(d, a, b); {st}; }} while (0);\n",
            la = read_xmm_into(lhs, "a"),
            lb = read_xmm_into(rhs, "b"),
            st = write_xmm_from(dst, "d")
        );
    }
    let size = dst_size(dst).max(val_size(lhs));
    let name = match op {
        BinOp::Add => "do_add",
        BinOp::Sub => "do_sub",
        BinOp::And => "do_and",
        BinOp::Or => "do_or",
        BinOp::Xor => "do_xor",
        BinOp::Adc => "do_adc",
        BinOp::Sbb => "do_sbb",
        BinOp::Imul => "do_imul",
        BinOp::Shl => "do_shl",
        BinOp::Shr => "do_shr",
        BinOp::Sar => "do_sar",
        _ => "do_add",
    };
    format!(
        "  do {{ uint64_t r = {name}(g, {a}, {b}, {size}); {st}; }} while (0);\n",
        a = read_u64(lhs),
        b = read_u64(rhs),
        st = write_u64(dst, "r")
    )
}

fn emit_un(op: UnOp, dst: &Dst, src: &Val) -> String {
    let src_size = val_size(src);
    let expr = match op {
        UnOp::Not => format!("(~({a})) & mask_of({sz})", a = read_u64(src), sz = dst_size(dst)),
        UnOp::Neg => format!("do_neg(g, {a}, {sz})", a = read_u64(src), sz = dst_size(dst)),
        UnOp::Inc => format!("do_inc(g, {a}, {sz})", a = read_u64(src), sz = dst_size(dst)),
        UnOp::Dec => format!("do_dec(g, {a}, {sz})", a = read_u64(src), sz = dst_size(dst)),
        UnOp::Movzx => format!("({a}) & mask_of({src_size})", a = read_u64(src)),
        UnOp::Movsx => format!("(uint64_t)sext(({a}) & mask_of({src_size}), {src_size})", a = read_u64(src)),
    };
    format!("  {};\n", write_u64(dst, &expr))
}

fn emit_mov(dst: &Dst, src: &Val) -> String {
    if let Dst::Xmm(_) = dst {
        return format!(
            "do {{ uint8_t a[16]; {la}; {st}; }} while (0);",
            la = read_xmm_into(src, "a"),
            st = write_xmm_from(dst, "a")
        );
    }
    if let Val::Xmm(_) = src {
        return format!(
            "do {{ uint8_t a[16]; {la}; uint64_t r; memcpy(&r, a, 8); {st}; }} while (0);",
            la = read_xmm_into(src, "a"),
            st = write_u64(dst, "r")
        );
    }
    format!("{};", write_u64(dst, &read_u64(src)))
}

fn read_dst(dst: &Dst) -> String {
    match dst {
        Dst::Gpr(id, sz) => format!("read_gpr(g, {id}, {sz})"),
        Dst::Xmm(id) => format!("xmm_lo(g, {id})"),
        Dst::Mem(addr) => read_mem_expr(addr),
    }
}

fn read_u64(v: &Val) -> String {
    match v {
        Val::Gpr(id, sz) => format!("read_gpr(g, {id}, {sz})"),
        Val::Imm(imm) => format!("({}ull)", *imm as u64),
        Val::Xmm(id) => format!("xmm_lo(g, {id})"),
        Val::Mem(addr) => read_mem_expr(addr),
    }
}

fn read_mem_expr(addr: &Addr) -> String {
    let order = order_num(addr.order);
    if addr.seg != Seg::None {
        format!("gs_load(g, {}, {})", c_ea(addr), addr.size)
    } else if addr.absolute {
        format!("guest_load(g, {}ull, {}, {order})", addr.disp as u64, addr.size)
    } else {
        format!("guest_load(g, {}, {}, {order})", c_ea(addr), addr.size)
    }
}

fn write_u64(dst: &Dst, expr: &str) -> String {
    match dst {
        Dst::Gpr(id, sz) => format!("write_gpr(g, {id}, {sz}, {expr})"),
        Dst::Xmm(id) => format!("xmm_set_lo(g, {id}, {expr})"),
        Dst::Mem(addr) => {
            let order = order_num(addr.order);
            if addr.seg != Seg::None {
                format!("gs_store(g, {}, {}, {expr})", c_ea(addr), addr.size)
            } else if addr.absolute {
                format!("guest_store(g, {}ull, {}, {expr}, {order})", addr.disp as u64, addr.size)
            } else {
                format!("guest_store(g, {}, {}, {expr}, {order})", c_ea(addr), addr.size)
            }
        }
    }
}

fn read_xmm_into(v: &Val, dest: &str) -> String {
    match v {
        Val::Xmm(id) => format!("memcpy({dest}, g->xmm[{id}], 16)"),
        Val::Mem(addr) => format!("guest_load_bytes(g, {ea}, {dest}, 16, {ord})", ea = ea_guest(addr), ord = order_num(addr.order)),
        other => format!("memset({dest}, 0, 16); /* bad xmm src {other:?} */"),
    }
}

fn write_xmm_from(dst: &Dst, src: &str) -> String {
    match dst {
        Dst::Xmm(id) => format!("memcpy(g->xmm[{id}], {src}, 16)"),
        Dst::Mem(addr) => format!("guest_store_bytes(g, {ea}, {src}, 16, {ord})", ea = ea_guest(addr), ord = order_num(addr.order)),
        Dst::Gpr(id, _) => format!("memcpy(&g->gpr[{id}], {src}, 8)"),
    }
}

fn ea_guest(addr: &Addr) -> String {
    if addr.absolute {
        format!("{}ull", addr.disp as u64)
    } else {
        c_ea(addr)
    }
}

fn c_ea(addr: &Addr) -> String {
    let mut parts = vec![format!("(uint64_t)({}ll)", addr.disp)];
    if let Some(b) = addr.base {
        parts.push(format!("g->gpr[{b}]"));
    }
    if let Some(i) = addr.index {
        parts.push(format!("g->gpr[{i}] * {}ull", addr.scale));
    }
    parts.join(" + ")
}

fn order_num(o: Order) -> u8 {
    match o {
        Order::Relaxed => 0,
        Order::Acquire => 1,
        Order::Release => 2,
        Order::SeqCst => 3,
    }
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

fn emit_runner(case: &Case) -> String {
    let p = &case.name;
    let mut bytes = String::new();
    for (i, b) in case.mem.iter().enumerate() {
        if i > 0 {
            bytes.push(',');
            if i % 32 == 0 {
                bytes.push('\n');
            }
        }
        bytes.push_str(&format!("0x{b:02x}"));
    }
    let mut checks = String::new();
    if let Some(rax) = case.expect_rax {
        checks.push_str(&format!(
            "  if (g.gpr[0] != {rax}ull) {{ fprintf(stderr, \"{p}: rax %llu\\n\", (unsigned long long)g.gpr[0]); return 1; }}\n"
        ));
    }
    if let Some(rdx) = case.expect_rdx {
        checks.push_str(&format!(
            "  if (g.gpr[2] != {rdx}ull) {{ fprintf(stderr, \"{p}: rdx %llu\\n\", (unsigned long long)g.gpr[2]); return 1; }}\n"
        ));
    }
    if let Some(x) = case.expect_xmm0 {
        checks.push_str(&format!(
            "  {{ uint8_t want[16] = {{ {bytes} }}; if (memcmp(g.xmm[0], want, 16) != 0) {{ fprintf(stderr, \"{p}: xmm0\\n\"); return 1; }} }}\n",
            bytes = xmm_bytes(x)
        ));
    }
    if let Some((addr, value)) = case.expect_mem {
        let off = addr.wrapping_sub(case.mem_base);
        checks.push_str(&format!(
            "  {{ uint64_t got = 0; memcpy(&got, g.mem + {off}, 8); if (got != {value}ull) {{ fprintf(stderr, \"{p}: mem\\n\"); return 1; }} }}\n"
        ));
    }
    format!(
        r#"static int run_{p}() {{
  static uint8_t image[] = {{ {bytes} }};
  Guest g;
  memset(&g, 0, sizeof(g));
  g.mem = image;
  g.mem_base = {base}ull;
  g.mem_size = {len};
  g.gpr[4] = g.mem_base + g.mem_size - 0x100;
  {gprs}
  memcpy(g.xmm[0], (uint8_t[]){{ {x0} }}, 16);
  memcpy(g.xmm[1], (uint8_t[]){{ {x1} }}, 16);
  memcpy(g.xmm[2], (uint8_t[]){{ {x2} }}, 16);
  uint64_t self = {gs}ull;
  memcpy(g.gs + 0x30, &self, 8);
  {p}_f_{entry:x}(&g);
  (void){p}_er_dispatch;
{checks}  return 0;
}}
"#,
        base = case.mem_base,
        len = case.mem.len(),
        gprs = emit_gprs(&case.gpr),
        x0 = xmm_bytes(case.xmm0),
        x1 = xmm_bytes(case.xmm1),
        x2 = xmm_bytes(case.xmm2),
        gs = case.gs30,
        entry = case.entry,
    )
}

fn emit_gprs(gpr: &[u64; 16]) -> String {
    let mut s = String::new();
    for (i, v) in gpr.iter().enumerate() {
        if *v != 0 && i != 4 {
            s.push_str(&format!("g.gpr[{i}] = {v}ull;\n  "));
        }
    }
    s
}

fn xmm_bytes(v: u128) -> String {
    let b = v.to_le_bytes();
    b.iter().map(|x| format!("0x{x:02x}")).collect::<Vec<_>>().join(",")
}

const PRELUDE: &str = r#"/* Generated by er-arm64-recomp. Do not edit. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct Guest {
    uint64_t gpr[16];
    uint8_t xmm[16][16];
    uint32_t zf, sf, cf, of_, pf;
    uint8_t* mem;
    uint64_t mem_base;
    uint64_t mem_size;
    uint8_t gs[256];
    uint32_t steps;
};

static void host_import(Guest* g, uint32_t iat_rva);

static uint64_t mask_of(int size) {
    if (size == 1) return 0xffull;
    if (size == 2) return 0xffffull;
    if (size == 4) return 0xffffffffull;
    return ~0ull;
}
static uint64_t sign_mask(int size) { return 1ull << (size * 8 - 1); }
/* memory_order_acquire / memory_order_release / memory_order_seq_cst */
static void fence_order(int order) {
    if (order == 3) __atomic_thread_fence(__ATOMIC_SEQ_CST);
    else if (order == 1) __atomic_thread_fence(__ATOMIC_ACQUIRE);
    else if (order == 2) __atomic_thread_fence(__ATOMIC_RELEASE);
}
static uint64_t read_gpr(Guest* g, int id, int size) { return g->gpr[id] & mask_of(size); }
static void write_gpr(Guest* g, int id, int size, uint64_t v) {
    if (size == 1) g->gpr[id] = (g->gpr[id] & ~0xffull) | (v & 0xffull);
    else if (size == 2) g->gpr[id] = (g->gpr[id] & ~0xffffull) | (v & 0xffffull);
    else if (size == 4) g->gpr[id] = v & 0xffffffffull;
    else g->gpr[id] = v;
}
static void flags_zs(Guest* g, uint64_t res, int size) {
    res &= mask_of(size);
    g->zf = res == 0;
    g->sf = (res & sign_mask(size)) != 0;
    uint8_t low = (uint8_t)res;
    int ones = 0; for (int i = 0; i < 8; i++) ones += (low >> i) & 1;
    g->pf = (ones % 2) == 0;
}
static void flags_logic(Guest* g, uint64_t res, int size) { g->cf = 0; g->of_ = 0; flags_zs(g, res, size); }
static void flags_add(Guest* g, uint64_t a, uint64_t b, uint64_t res, int cf, int size) {
    uint64_t sign = sign_mask(size);
    g->cf = cf;
    g->of_ = ((a ^ res) & (b ^ res) & sign) != 0;
    flags_zs(g, res, size);
}
static void flags_sub(Guest* g, uint64_t a, uint64_t b, uint64_t res, int cf, int size) {
    uint64_t sign = sign_mask(size);
    g->cf = cf;
    g->of_ = ((a ^ b) & (a ^ res) & sign) != 0;
    flags_zs(g, res, size);
}
static void add_bits(uint64_t* r, int* c, uint64_t a, uint64_t b, int size) {
    if (size == 1) { uint8_t x = (uint8_t)a + (uint8_t)b; *c = x < (uint8_t)a; *r = x; }
    else if (size == 2) { uint16_t x = (uint16_t)a + (uint16_t)b; *c = x < (uint16_t)a; *r = x; }
    else if (size == 4) { uint32_t x = (uint32_t)a + (uint32_t)b; *c = x < (uint32_t)a; *r = x; }
    else { *r = a + b; *c = *r < a; }
}
static void sub_bits(uint64_t* r, int* c, uint64_t a, uint64_t b, int size) {
    if (size == 1) { *r = (uint8_t)((uint8_t)a - (uint8_t)b); *c = (uint8_t)a < (uint8_t)b; }
    else if (size == 2) { *r = (uint16_t)((uint16_t)a - (uint16_t)b); *c = (uint16_t)a < (uint16_t)b; }
    else if (size == 4) { *r = (uint32_t)((uint32_t)a - (uint32_t)b); *c = (uint32_t)a < (uint32_t)b; }
    else { *r = a - b; *c = a < b; }
}
static uint64_t do_add(Guest* g, uint64_t a, uint64_t b, int size) {
    uint64_t r; int c; add_bits(&r, &c, a, b, size); flags_add(g, a, b, r, c, size); return r;
}
static uint64_t do_sub(Guest* g, uint64_t a, uint64_t b, int size) {
    uint64_t r; int c; sub_bits(&r, &c, a, b, size); flags_sub(g, a, b, r, c, size); return r;
}
static uint64_t do_adc(Guest* g, uint64_t a, uint64_t b, int size) {
    uint64_t r1; int c1; add_bits(&r1, &c1, a, b, size);
    uint64_t r; int c2; add_bits(&r, &c2, r1, g->cf ? 1 : 0, size);
    flags_add(g, a, b, r, c1 || c2, size); return r;
}
static uint64_t do_sbb(Guest* g, uint64_t a, uint64_t b, int size) {
    uint64_t r1; int c1; sub_bits(&r1, &c1, a, b, size);
    uint64_t r; int c2; sub_bits(&r, &c2, r1, g->cf ? 1 : 0, size);
    flags_sub(g, a, b, r, c1 || c2, size); return r;
}
static uint64_t do_and(Guest* g, uint64_t a, uint64_t b, int size) { uint64_t r = (a & b) & mask_of(size); flags_logic(g, r, size); return r; }
static uint64_t do_or(Guest* g, uint64_t a, uint64_t b, int size) { uint64_t r = (a | b) & mask_of(size); flags_logic(g, r, size); return r; }
static uint64_t do_xor(Guest* g, uint64_t a, uint64_t b, int size) { uint64_t r = (a ^ b) & mask_of(size); flags_logic(g, r, size); return r; }
static int64_t sext(uint64_t v, int size) {
    uint64_t m = mask_of(size); v &= m;
    if (v & sign_mask(size)) return (int64_t)(v | ~m);
    return (int64_t)v;
}
static uint64_t do_imul(Guest* g, uint64_t a, uint64_t b, int size) {
    __int128 full = (__int128)sext(a, size) * (__int128)sext(b, size);
    uint64_t r = (uint64_t)full & mask_of(size);
    int fits = full == (__int128)sext(r, size);
    g->cf = !fits; g->of_ = !fits; flags_zs(g, r, size); return r;
}
static uint64_t do_shl(Guest* g, uint64_t a, uint64_t count, int size) {
    int nmask = size == 8 ? 63 : 31; int n = (int)(count & nmask);
    a &= mask_of(size);
    if (n == 0) return a;
    int cf = (int)((a >> (size * 8 - n)) & 1);
    uint64_t r = (a << n) & mask_of(size);
    g->cf = cf; if (n == 1) g->of_ = ((a ^ r) & sign_mask(size)) != 0;
    flags_zs(g, r, size); return r;
}
static uint64_t do_shr(Guest* g, uint64_t a, uint64_t count, int size) {
    int nmask = size == 8 ? 63 : 31; int n = (int)(count & nmask);
    a &= mask_of(size);
    if (n == 0) return a;
    int cf = (int)((a >> (n - 1)) & 1);
    uint64_t r = a >> n;
    g->cf = cf; if (n == 1) g->of_ = (a & sign_mask(size)) != 0;
    flags_zs(g, r, size); return r;
}
static uint64_t do_sar(Guest* g, uint64_t a, uint64_t count, int size) {
    int nmask = size == 8 ? 63 : 31; int n = (int)(count & nmask);
    a &= mask_of(size);
    if (n == 0) return a;
    int cf = (int)((a >> (n - 1)) & 1);
    uint64_t r = ((uint64_t)(sext(a, size) >> n)) & mask_of(size);
    g->cf = cf; if (n == 1) g->of_ = 0;
    flags_zs(g, r, size); return r;
}
static uint64_t do_neg(Guest* g, uint64_t v, int size) {
    uint64_t r; int c; sub_bits(&r, &c, 0, v, size);
    flags_sub(g, 0, v, r, (v & mask_of(size)) != 0, size); return r;
}
static uint64_t do_inc(Guest* g, uint64_t v, int size) {
    uint64_t r; int c; add_bits(&r, &c, v, 1, size);
    int keep = g->cf; flags_add(g, v, 1, r, keep, size); g->cf = keep; return r;
}
static uint64_t do_dec(Guest* g, uint64_t v, int size) {
    uint64_t r; int c; sub_bits(&r, &c, v, 1, size);
    int keep = g->cf; flags_sub(g, v, 1, r, keep, size); g->cf = keep; return r;
}
static int cond_holds(Guest* g, int cc) {
    int z = g->zf, s = g->sf, c = g->cf, o = g->of_, p = g->pf;
    switch (cc & 15) {
        case 0: return o; case 1: return !o; case 2: return c; case 3: return !c;
        case 4: return z; case 5: return !z; case 6: return c || z; case 7: return !c && !z;
        case 8: return s; case 9: return !s; case 10: return p; case 11: return !p;
        case 12: return s != o; case 13: return s == o; case 14: return z || (s != o);
        default: return !z && (s == o);
    }
}
static uint64_t guest_load(Guest* g, uint64_t addr, int size, int order) {
    fence_order(order);
    if (addr < g->mem_base || addr + (uint64_t)size > g->mem_base + g->mem_size) return 0;
    uint64_t v = 0; memcpy(&v, g->mem + (addr - g->mem_base), size); return v;
}
static void guest_store(Guest* g, uint64_t addr, int size, uint64_t v, int order) {
    fence_order(order);
    if (addr < g->mem_base || addr + (uint64_t)size > g->mem_base + g->mem_size) return;
    memcpy(g->mem + (addr - g->mem_base), &v, size);
}
static void guest_load_bytes(Guest* g, uint64_t addr, uint8_t* dst, int size, int order) {
    fence_order(order);
    memset(dst, 0, size);
    if (addr < g->mem_base || addr + (uint64_t)size > g->mem_base + g->mem_size) return;
    memcpy(dst, g->mem + (addr - g->mem_base), size);
}
static void guest_store_bytes(Guest* g, uint64_t addr, const uint8_t* src, int size, int order) {
    fence_order(order);
    if (addr < g->mem_base || addr + (uint64_t)size > g->mem_base + g->mem_size) return;
    memcpy(g->mem + (addr - g->mem_base), src, size);
}
static uint64_t gs_load(Guest* g, uint64_t off, int size) {
    if (off + (uint64_t)size > 256) return 0;
    uint64_t v = 0; memcpy(&v, g->gs + off, size); return v;
}
static void gs_store(Guest* g, uint64_t off, int size, uint64_t v) {
    if (off + (uint64_t)size > 256) return;
    memcpy(g->gs + off, &v, size);
}
static void addps(uint8_t* d, const uint8_t* a, const uint8_t* b) {
    float fa[4], fb[4]; memcpy(fa, a, 16); memcpy(fb, b, 16);
    for (int i = 0; i < 4; i++) fa[i] += fb[i]; memcpy(d, fa, 16);
}
static void subps(uint8_t* d, const uint8_t* a, const uint8_t* b) {
    float fa[4], fb[4]; memcpy(fa, a, 16); memcpy(fb, b, 16);
    for (int i = 0; i < 4; i++) fa[i] -= fb[i]; memcpy(d, fa, 16);
}
static void mulps(uint8_t* d, const uint8_t* a, const uint8_t* b) {
    float fa[4], fb[4]; memcpy(fa, a, 16); memcpy(fb, b, 16);
    for (int i = 0; i < 4; i++) fa[i] *= fb[i]; memcpy(d, fa, 16);
}
static void divps(uint8_t* d, const uint8_t* a, const uint8_t* b) {
    float fa[4], fb[4]; memcpy(fa, a, 16); memcpy(fb, b, 16);
    for (int i = 0; i < 4; i++) fa[i] /= fb[i]; memcpy(d, fa, 16);
}
static void xorps(uint8_t* d, const uint8_t* a, const uint8_t* b) {
    for (int i = 0; i < 16; i++) d[i] = a[i] ^ b[i];
}
static void andps(uint8_t* d, const uint8_t* a, const uint8_t* b) {
    for (int i = 0; i < 16; i++) d[i] = a[i] & b[i];
}
static void orps(uint8_t* d, const uint8_t* a, const uint8_t* b) {
    for (int i = 0; i < 16; i++) d[i] = a[i] | b[i];
}
static void paddd(uint8_t* d, const uint8_t* a, const uint8_t* b) {
    uint32_t ia[4], ib[4]; memcpy(ia, a, 16); memcpy(ib, b, 16);
    for (int i = 0; i < 4; i++) ia[i] += ib[i];
    memcpy(d, ia, 16);
}
static void psubd(uint8_t* d, const uint8_t* a, const uint8_t* b) {
    uint32_t ia[4], ib[4]; memcpy(ia, a, 16); memcpy(ib, b, 16);
    for (int i = 0; i < 4; i++) ia[i] -= ib[i];
    memcpy(d, ia, 16);
}
static void write_pair(Guest* g, int size, uint64_t lo, uint64_t hi) {
    if (size == 2) {
        g->gpr[0] = (g->gpr[0] & ~0xffffull) | (lo & 0xffffull);
        g->gpr[2] = (g->gpr[2] & ~0xffffull) | (hi & 0xffffull);
    } else if (size == 4) {
        g->gpr[0] = lo & 0xffffffffull;
        g->gpr[2] = hi & 0xffffffffull;
    } else {
        g->gpr[0] = lo;
        g->gpr[2] = hi;
    }
}
static void do_cqo(Guest* g, int size) {
    uint64_t src = g->gpr[0] & mask_of(size);
    int neg = (src & sign_mask(size)) != 0;
    uint64_t fill = neg ? mask_of(size) : 0;
    if (size == 2) g->gpr[2] = (g->gpr[2] & ~0xffffull) | fill;
    else if (size == 4) g->gpr[2] = fill;
    else g->gpr[2] = neg ? ~0ull : 0ull;
}
static void wide_mul(Guest* g, uint64_t rhs, int size, int is_signed) {
    rhs &= mask_of(size);
    if (size == 1) {
        uint64_t lhs = g->gpr[0] & 0xffull;
        uint64_t lo, hi; int cf;
        if (is_signed) {
            int16_t p = (int16_t)((int)(int8_t)lhs * (int)(int8_t)rhs);
            lo = (uint8_t)p; hi = (uint8_t)((uint16_t)p >> 8);
            cf = p != (int16_t)(int8_t)p;
        } else {
            uint16_t p = (uint16_t)((unsigned)lhs * (unsigned)rhs);
            lo = (uint8_t)p; hi = (uint8_t)(p >> 8); cf = hi != 0;
        }
        g->gpr[0] = (g->gpr[0] & ~0xffffull) | lo | (hi << 8);
        g->cf = cf; g->of_ = cf; return;
    }
    uint64_t lhs = g->gpr[0] & mask_of(size);
    uint64_t lo, hi; int cf;
    if (is_signed) {
        if (size == 2) {
            int32_t p = (int32_t)(int16_t)lhs * (int32_t)(int16_t)rhs;
            lo = (uint16_t)p; hi = (uint16_t)((uint32_t)p >> 16); cf = p != (int32_t)(int16_t)lo;
        } else if (size == 4) {
            int64_t p = (int64_t)(int32_t)lhs * (int64_t)(int32_t)rhs;
            lo = (uint32_t)p; hi = (uint64_t)p >> 32; cf = p != (int64_t)(int32_t)lo;
        } else {
            __int128 p = (__int128)(int64_t)lhs * (__int128)(int64_t)rhs;
            lo = (uint64_t)p; hi = (uint64_t)(p >> 64); cf = p != (__int128)(int64_t)lo;
        }
    } else if (size == 2) {
        uint32_t p = (uint32_t)(uint16_t)lhs * (uint32_t)(uint16_t)rhs;
        lo = (uint16_t)p; hi = p >> 16; cf = hi != 0;
    } else if (size == 4) {
        uint64_t p = (uint64_t)(uint32_t)lhs * (uint64_t)(uint32_t)rhs;
        lo = (uint32_t)p; hi = p >> 32; cf = hi != 0;
    } else {
        unsigned __int128 p = (unsigned __int128)lhs * (unsigned __int128)rhs;
        lo = (uint64_t)p; hi = (uint64_t)(p >> 64); cf = hi != 0;
    }
    write_pair(g, size, lo, hi);
    g->cf = cf; g->of_ = cf;
}
static int wide_div(Guest* g, uint64_t rhs, int size, int is_signed) {
    rhs &= mask_of(size);
    if (rhs == 0) return 1;
    if (size == 1) {
        uint32_t ax = (uint32_t)(g->gpr[0] & 0xffffull);
        if (is_signed) {
            int32_t d = (int16_t)ax;
            int32_t v = (int8_t)rhs;
            if (v == -1 && d == -32768) return 1;
            int32_t q = d / v;
            int32_t r = d % v;
            if (q != (int32_t)(int8_t)q) return 1;
            g->gpr[0] = (g->gpr[0] & ~0xffffull) | (uint64_t)(uint8_t)q | ((uint64_t)(uint8_t)r << 8);
        } else {
            uint32_t q = ax / (uint32_t)rhs;
            if (q > 0xffu) return 1;
            uint32_t r = ax % (uint32_t)rhs;
            g->gpr[0] = (g->gpr[0] & ~0xffffull) | q | ((uint64_t)r << 8);
        }
        return 0;
    }
    uint64_t lo = g->gpr[0] & mask_of(size);
    uint64_t hi = g->gpr[2] & mask_of(size);
    if (is_signed) {
        __int128 dividend, divs;
        if (size == 2) {
            uint32_t u = ((uint32_t)hi << 16) | (uint32_t)lo;
            dividend = (int32_t)u; divs = (int16_t)rhs;
        } else if (size == 4) {
            uint64_t u = (hi << 32) | lo;
            dividend = (int64_t)u; divs = (int32_t)rhs;
        } else {
            unsigned __int128 u = ((unsigned __int128)hi << 64) | lo;
            dividend = (__int128)u; divs = (int64_t)rhs;
        }
        unsigned __int128 min128 = (unsigned __int128)1 << 127;
        if (divs == -1 && (unsigned __int128)dividend == min128) return 1;
        __int128 q = dividend / divs;
        __int128 r = dividend % divs;
        int bits = size * 8;
        __int128 minq = -(((__int128)1) << (bits - 1));
        __int128 maxq = (((__int128)1) << (bits - 1)) - 1;
        if (q < minq || q > maxq) return 1;
        write_pair(g, size, (uint64_t)q, (uint64_t)r);
    } else {
        unsigned __int128 dividend;
        if (size == 2) dividend = ((unsigned __int128)hi << 16) | lo;
        else if (size == 4) dividend = ((unsigned __int128)hi << 32) | lo;
        else dividend = ((unsigned __int128)hi << 64) | lo;
        unsigned __int128 q = dividend / rhs;
        if (q > mask_of(size)) return 1;
        write_pair(g, size, (uint64_t)q, (uint64_t)(dividend % rhs));
    }
    return 0;
}
static uint64_t xmm_lo(Guest* g, int id) { uint64_t v = 0; memcpy(&v, g->xmm[id], 8); return v; }
static void xmm_set_lo(Guest* g, int id, uint64_t v) { memcpy(g->xmm[id], &v, 8); }

"#;

