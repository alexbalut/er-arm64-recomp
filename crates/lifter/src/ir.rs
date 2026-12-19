//! Target-independent IR. Flags, registers, memory operands and a memory
//! order are explicit so an ARM64 lowering does not have to rediscover them.
//!
//! Plain guest loads are `Acquire` and plain stores are `Release`, which is a
//! correct (slow) approximation of x86-64 TSO on ARM64's weaker model. A
//! LOCK prefix is `SeqCst`.

use crate::decode::Cond;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    Relaxed,
    Acquire,
    Release,
    SeqCst,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seg {
    None,
    Fs,
    Gs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Addr {
    pub base: Option<u8>,
    pub index: Option<u8>,
    pub scale: u8,
    pub disp: i64,
    /// `disp` is a guest virtual address. Base and index are ignored.
    pub absolute: bool,
    pub size: u8,
    pub order: Order,
    pub seg: Seg,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Val {
    Gpr(u8, u8),
    Xmm(u8),
    Imm(i64),
    Mem(Addr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dst {
    Gpr(u8, u8),
    Xmm(u8),
    Mem(Addr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    And,
    Or,
    Xor,
    Adc,
    Sbb,
    Shl,
    Shr,
    Sar,
    Imul,
    AddPs,
    SubPs,
    MulPs,
    DivPs,
    XorPs,
    AndPs,
    OrPs,
    /// Four wrapping i32 lanes. This is `paddd`, not `addps`.
    AddD,
    /// Four wrapping i32 lanes. This is `psubd`, not `subps`.
    SubD,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnOp {
    Not,
    Neg,
    Inc,
    Dec,
    Movzx,
    Movsx,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ir {
    Mov { dst: Dst, src: Val },
    Bin { op: BinOp, dst: Dst, lhs: Val, rhs: Val },
    Un { op: UnOp, dst: Dst, src: Val },
    Cmp { lhs: Val, rhs: Val },
    Test { lhs: Val, rhs: Val },
    Setcc { dst: Dst, cond: Cond },
    Cmov { dst: Dst, src: Val, cond: Cond },
    Lea { dst: Dst, addr: Addr },
    Jmp { target: u32 },
    Jcc { cond: Cond, target: u32 },
    /// Direct call. The guest return address is not pushed; the lowering is a
    /// host call. Code that inspects that slot is unsupported.
    Call { target: u32 },
    /// Rip-relative call through an IAT slot. The runtime defines `host_import`.
    /// The interpreter does not execute it.
    Import { iat_rva: u32 },
    Switch { index: Val, cases: Vec<(u64, u32)>, default_rva: u32 },
    /// Both sides are read before either is written. A memory operand is `SeqCst`
    /// because x86 `xchg` with memory has an implicit lock.
    Xchg { a: Dst, b: Dst },
    /// `rdx:rax` (or `dx:ax`, or `ax` when `size == 1`) product. `mul` / one-operand `imul`.
    WideMul { src: Val, size: u8, signed: bool },
    /// `rdx:rax` dividend. Quotient in `rax`, remainder in `rdx`. Size 1 uses `ax`.
    /// Division by zero or a quotient that does not fit is an error.
    WideDiv { src: Val, size: u8, signed: bool },
    /// Fill `rdx` from the sign of `rax`. Flags stay as they are. Not a `sar`.
    Cqo { size: u8 },
    Ret,
    Unsupported { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrInsn {
    pub rva: u32,
    pub len: u8,
    pub ops: Vec<Ir>,
    pub fallthrough: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrFunc {
    pub rva: u32,
    pub name: String,
    pub insns: Vec<IrInsn>,
    pub unsupported: usize,
}

impl Ir {
    pub fn is_terminator(&self) -> bool {
        matches!(self, Ir::Jmp { .. } | Ir::Jcc { .. } | Ir::Switch { .. } | Ir::Ret | Ir::Unsupported { .. })
    }
}

pub fn fn_name(rva: u32) -> String {
    format!("f_{rva:x}")
}
