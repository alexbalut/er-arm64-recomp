//! Small x86-64 instruction length decoder and normalizer (heuristic).
//!
//! Covers common opcodes only. Unknown opcodes stop decoding. Used to build
//! masked byte patterns of short windows for clustering.

/// Result of decoding one instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Insn {
    pub len: usize,
    /// Byte offsets (relative to instruction start) of fields to mask.
    pub mask: Vec<usize>,
    /// Short mnemonic sketch.
    pub mnemonic: &'static str,
}

fn modrm_len(b: &[u8], p: usize, addr16: bool, mask: &mut Vec<usize>) -> Option<usize> {
    // returns bytes consumed by modrm+sib+disp, starting at p
    let m = *b.get(p)?;
    let md = m >> 6;
    let rm = m & 7;
    let mut n = 1;
    if md == 3 {
        return Some(n);
    }
    if addr16 {
        // 16-bit addressing: rare; handle disp only
        match (md, rm) {
            (0, 6) => {
                mask.push(p + n);
                mask.push(p + n + 1);
                n += 2;
            }
            (1, _) => n += 1,
            (2, _) => {
                mask.push(p + n);
                mask.push(p + n + 1);
                n += 2;
            }
            _ => {}
        }
        if p + n > b.len() {
            return None;
        }
        return Some(n);
    }
    let mut base_is_bp_like = rm == 5;
    if rm == 4 {
        let sib = *b.get(p + 1)?;
        n += 1;
        base_is_bp_like = (sib & 7) == 5;
    }
    match md {
        0 => {
            if base_is_bp_like {
                for k in 0..4 {
                    mask.push(p + n + k);
                }
                n += 4;
            }
        }
        1 => n += 1,
        2 => {
            for k in 0..4 {
                mask.push(p + n + k);
            }
            n += 4;
        }
        _ => {}
    }
    if p + n > b.len() {
        return None;
    }
    Some(n)
}

/// Decode one instruction at the start of b. None = unknown or truncated.
pub fn decode(b: &[u8]) -> Option<Insn> {
    let mut p = 0usize;
    let mut opsize66 = false;
    let mut addr67 = false;
    let mut rex_w = false;
    // prefixes
    loop {
        let c = *b.get(p)?;
        match c {
            0x66 => {
                opsize66 = true;
                p += 1;
            }
            0x67 => {
                addr67 = true;
                p += 1;
            }
            0xF2 | 0xF3 | 0xF0 | 0x2E | 0x3E | 0x26 | 0x64 | 0x65 | 0x36 => p += 1,
            0x40..=0x4F => {
                rex_w = c & 8 != 0;
                p += 1;
                break;
            }
            _ => break,
        }
        if p > 14 {
            return None;
        }
    }
    let _ = opsize66;
    let op = *b.get(p)?;
    let mut mask = Vec::new();
    let len: usize;
    let mnemonic: &'static str;

    // helper closures not possible easily; inline
    let imm32_len = |p: usize, mask: &mut Vec<usize>| -> usize {
        for k in 0..4 {
            mask.push(p + k);
        }
        4
    };

    if op == 0x0F {
        let op2 = *b.get(p + 1)?;
        match op2 {
            0x80..=0x8F => {
                // jcc rel32
                let s = p + 2;
                for k in 0..4 {
                    mask.push(s + k);
                }
                len = s + 4;
                mnemonic = "jcc rel32";
            }
            0x1F => {
                let n = modrm_len(b, p + 2, addr67, &mut mask)?;
                len = p + 2 + n;
                mnemonic = "nop";
            }
            0xB6 | 0xB7 | 0xBE | 0xBF | 0xAF | 0x40..=0x4F | 0x90..=0x9F => {
                let n = modrm_len(b, p + 2, addr67, &mut mask)?;
                len = p + 2 + n;
                mnemonic = "0f xx";
            }
            0x05 | 0x0B | 0x31 | 0xA2 | 0x34 | 0x35 => {
                len = p + 2;
                mnemonic = "0f xx";
            }
            _ => return None,
        }
        if len > b.len() {
            return None;
        }
        return Some(Insn { len, mask, mnemonic });
    }

    match op {
        0x50..=0x57 => { len = p + 1; mnemonic = "push"; }
        0x58..=0x5F => { len = p + 1; mnemonic = "pop"; }
        0x90 => { len = p + 1; mnemonic = "nop/xchg"; }
        0x91..=0x97 => { len = p + 1; mnemonic = "xchg"; }
        0x9C => { len = p + 1; mnemonic = "pushfq"; }
        0x9D => { len = p + 1; mnemonic = "popfq"; }
        0xC3 => { len = p + 1; mnemonic = "ret"; }
        0xCB => { len = p + 1; mnemonic = "retf"; }
        0xC9 => { len = p + 1; mnemonic = "leave"; }
        0xCC => { len = p + 1; mnemonic = "int3"; }
        0xC2 => { len = p + 3; mnemonic = "ret imm16"; }
        0x6A => { len = p + 2; mnemonic = "push imm8"; }
        0x68 => {
            let s = p + 1;
            imm32_len(s, &mut mask);
            len = s + 4;
            mnemonic = "push imm32";
        }
        0xEB => { mask.push(p + 1); len = p + 2; mnemonic = "jmp rel8"; }
        0x70..=0x7F => { mask.push(p + 1); len = p + 2; mnemonic = "jcc rel8"; }
        0xE8 | 0xE9 => {
            let s = p + 1;
            for k in 0..4 { mask.push(s + k); }
            len = s + 4;
            mnemonic = if op == 0xE8 { "call rel32" } else { "jmp rel32" };
        }
        0xB0..=0xB7 => { len = p + 2; mnemonic = "mov r8, imm8"; }
        0xB8..=0xBF => {
            let s = p + 1;
            if rex_w {
                for k in 0..8 { mask.push(s + k); }
                len = s + 8;
                mnemonic = "mov r64, imm64";
            } else {
                imm32_len(s, &mut mask);
                len = s + 4;
                mnemonic = "mov r, imm32";
            }
        }
        0xA8 => { len = p + 2; mnemonic = "test al, imm8"; }
        0xA9 => {
            let s = p + 1;
            imm32_len(s, &mut mask);
            len = s + 4;
            mnemonic = "test eax, imm32";
        }
        // ALU al/eax, imm
        0x04 | 0x0C | 0x14 | 0x1C | 0x24 | 0x2C | 0x34 | 0x3C => { len = p + 2; mnemonic = "alu al, imm8"; }
        0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D => {
            let s = p + 1;
            imm32_len(s, &mut mask);
            len = s + 4;
            mnemonic = "alu eax, imm32";
        }
        // ALU r/m, r / r, r/m
        0x00..=0x03 | 0x08..=0x0B | 0x10..=0x13 | 0x18..=0x1B | 0x20..=0x23 | 0x28..=0x2B | 0x30..=0x33 | 0x38..=0x3B
        | 0x84 | 0x85 | 0x86 | 0x87 | 0x88 | 0x89 | 0x8A | 0x8B | 0x8D | 0x63 => {
            let n = modrm_len(b, p + 1, addr67, &mut mask)?;
            len = p + 1 + n;
            mnemonic = match op {
                0x8D => "lea",
                0x88 | 0x89 | 0x8A | 0x8B => "mov",
                0x84 | 0x85 => "test",
                0x86 | 0x87 => "xchg",
                _ => "alu",
            };
        }
        0x80 | 0x82 | 0x83 => {
            let n = modrm_len(b, p + 1, addr67, &mut mask)?;
            len = p + 1 + n + 1;
            mnemonic = "alu r/m, imm8";
        }
        0x81 => {
            let n = modrm_len(b, p + 1, addr67, &mut mask)?;
            let s = p + 1 + n;
            imm32_len(s, &mut mask);
            len = s + 4;
            mnemonic = "alu r/m, imm32";
        }
        0xC6 => {
            let n = modrm_len(b, p + 1, addr67, &mut mask)?;
            len = p + 1 + n + 1;
            mnemonic = "mov r/m8, imm8";
        }
        0xC7 => {
            let n = modrm_len(b, p + 1, addr67, &mut mask)?;
            let s = p + 1 + n;
            imm32_len(s, &mut mask);
            len = s + 4;
            mnemonic = "mov r/m, imm32";
        }
        0xF6 => {
            let m = *b.get(p + 1)?;
            let n = modrm_len(b, p + 1, addr67, &mut mask)?;
            len = p + 1 + n + if (m >> 3) & 7 <= 1 { 1 } else { 0 };
            mnemonic = "f6 grp";
        }
        0xF7 => {
            let m = *b.get(p + 1)?;
            let n = modrm_len(b, p + 1, addr67, &mut mask)?;
            let s = p + 1 + n;
            if (m >> 3) & 7 <= 1 {
                imm32_len(s, &mut mask);
                len = s + 4;
            } else {
                len = s;
            }
            mnemonic = "f7 grp";
        }
        0xFF => {
            let n = modrm_len(b, p + 1, addr67, &mut mask)?;
            len = p + 1 + n;
            mnemonic = "ff grp (inc/dec/call/jmp/push)";
        }
        0x8F => {
            let n = modrm_len(b, p + 1, addr67, &mut mask)?;
            len = p + 1 + n;
            mnemonic = "pop r/m";
        }
        _ => return None,
    }
    if len > b.len() || len == 0 {
        return None;
    }
    Some(Insn { len, mask, mnemonic })
}

/// Normalized window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Normalized {
    /// Pattern bytes; masked positions hold None.
    pub bytes: Vec<Option<u8>>,
    /// Opcode/ModRM skeleton: for each decoded instruction, opcode bytes and modrm.
    pub skeleton: Vec<u8>,
    pub fully_decoded: bool,
    pub mnemonics: Vec<&'static str>,
}

pub fn normalize(win: &[u8]) -> Normalized {
    let mut bytes: Vec<Option<u8>> = win.iter().map(|&b| Some(b)).collect();
    let mut skeleton = Vec::new();
    let mut mnemonics = Vec::new();
    let mut p = 0usize;
    let mut full = true;
    while p < win.len() {
        match decode(&win[p..]) {
            Some(ins) if ins.len > 0 => {
                for &m in ins.mask.iter() {
                    if p + m < bytes.len() {
                        bytes[p + m] = None;
                    }
                }
                // skeleton: raw opcode bytes (including prefixes) - use mnemonic hash-ish: store bytes not masked
                for k in 0..ins.len {
                    if p + k < win.len() && !ins.mask.contains(&k) {
                        skeleton.push(win[p + k]);
                    }
                }
                skeleton.push(0xFF);
                mnemonics.push(ins.mnemonic);
                p += ins.len;
            }
            _ => {
                full = false;
                // Heuristic fallback: the rest of the window cannot be decoded,
                // so mask it entirely; partial windows then cluster by their
                // decoded prefix only.
                for b in bytes.iter_mut().skip(p) {
                    *b = None;
                }
                break;
            }
        }
    }
    Normalized { bytes, skeleton, fully_decoded: full, mnemonics }
}

pub fn pattern_string(bytes: &[Option<u8>]) -> String {
    bytes.iter().map(|b| match b {
        Some(v) => format!("{v:02X}"),
        None => "??".to_string(),
    }).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn len(b: &[u8]) -> usize {
        decode(b).unwrap_or_else(|| panic!("decode failed for {b:x?}")).len
    }

    #[test]
    fn simple_lengths() {
        assert_eq!(len(&[0x90]), 1);
        assert_eq!(len(&[0xC3]), 1);
        assert_eq!(len(&[0x55]), 1);
        assert_eq!(len(&[0x9C]), 1);
        assert_eq!(len(&[0x9D]), 1);
        assert_eq!(len(&[0xC2, 0x10, 0x00]), 3);
        assert_eq!(len(&[0xEB, 0x05]), 2);
        assert_eq!(len(&[0x74, 0x05]), 2);
        assert_eq!(len(&[0xE8, 1, 2, 3, 4]), 5);
        assert_eq!(len(&[0xE9, 1, 2, 3, 4]), 5);
        assert_eq!(len(&[0x0F, 0x85, 1, 2, 3, 4]), 6);
    }

    #[test]
    fn modrm_forms() {
        assert_eq!(len(&[0x48, 0x89, 0xE5]), 3); // mov rbp, rsp
        assert_eq!(len(&[0x48, 0x8B, 0x05, 1, 2, 3, 4]), 7); // mov rax, [rip+d32]
        assert_eq!(len(&[0x48, 0x8D, 0x64, 0x24, 0x08]), 5); // lea rsp, [rsp+8]
        assert_eq!(len(&[0x8B, 0x45, 0x08]), 3); // mov eax, [rbp+8]
        assert_eq!(len(&[0x8B, 0x85, 1, 2, 3, 4]), 6); // mov eax, [rbp+d32]
        assert_eq!(len(&[0x8B, 0x04, 0x25, 1, 2, 3, 4]), 7); // mov eax, [disp32]
        assert_eq!(len(&[0xFF, 0x25, 1, 2, 3, 4]), 6); // jmp [rip+d32]
        assert_eq!(len(&[0x41, 0xFF, 0xE0]), 3); // jmp r8
    }

    #[test]
    fn immediates() {
        assert_eq!(len(&[0xB8, 1, 2, 3, 4]), 5);
        assert_eq!(len(&[0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8]), 10);
        assert_eq!(len(&[0x48, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00]), 7); // sub rsp, 0x100
        assert_eq!(len(&[0x48, 0x83, 0xEC, 0x20]), 4); // sub rsp, 0x20
        assert_eq!(len(&[0x68, 1, 2, 3, 4]), 5);
        assert_eq!(len(&[0x6A, 0x01]), 2);
        assert_eq!(len(&[0xC7, 0x45, 0xFC, 1, 2, 3, 4]), 7);
        assert_eq!(len(&[0x3D, 1, 2, 3, 4]), 5);
        assert_eq!(len(&[0xF7, 0xC1, 1, 2, 3, 4]), 6); // test ecx, imm32
        assert_eq!(len(&[0xF7, 0xD1]), 2); // not ecx
    }

    #[test]
    fn masks_rel_disp_imm() {
        let d = decode(&[0xE9, 1, 2, 3, 4]).unwrap();
        assert_eq!(d.mask, vec![1, 2, 3, 4]);
        let d = decode(&[0x48, 0x8B, 0x05, 1, 2, 3, 4]).unwrap();
        assert_eq!(d.mask, vec![3, 4, 5, 6]);
        let d = decode(&[0xB8, 1, 2, 3, 4]).unwrap();
        assert_eq!(d.mask, vec![1, 2, 3, 4]);
        let d = decode(&[0xEB, 0x10]).unwrap();
        assert_eq!(d.mask, vec![1]);
    }

    #[test]
    fn unknown_and_truncated() {
        assert!(decode(&[0xD9, 0x00]).is_none()); // x87
        assert!(decode(&[0xE8, 1, 2]).is_none()); // truncated
        assert!(decode(&[]).is_none());
        let n = normalize(&[0x90, 0xD9, 0x11, 0x22]);
        assert!(!n.fully_decoded);
        let n = normalize(&[0x90, 0xC3]);
        assert!(n.fully_decoded);
    }

    #[test]
    fn normalization_masks_different_rel32() {
        let a = normalize(&[0xE9, 1, 0, 0, 0, 0x90]);
        let b = normalize(&[0xE9, 9, 8, 7, 6, 0x90]);
        assert_eq!(a.bytes, b.bytes);
        assert_eq!(pattern_string(&a.bytes), "E9 ?? ?? ?? ?? 90");
    }

    #[test]
    fn unknown_opcode_masks_remainder() {
        let n = normalize(&[0x90, 0xD9, 0x11, 0x22, 0x33]);
        assert!(!n.fully_decoded);
        assert_eq!(pattern_string(&n.bytes), "90 ?? ?? ?? ??");
        let m = normalize(&[0x90, 0xD9, 0x99, 0x88, 0x77]);
        assert_eq!(n.bytes, m.bytes);
    }

    #[test]
    fn prefixes_and_more_encodings() {
        assert_eq!(len(&[0x66, 0x90]), 2); // operand-size prefix + nop
        assert_eq!(len(&[0xF3, 0x90]), 2); // pause
        assert_eq!(len(&[0x0F, 0x1F, 0x44, 0x00, 0x00]), 5); // multi-byte nop
        assert_eq!(len(&[0x87, 0xC1]), 2); // xchg eax, ecx
        assert_eq!(len(&[0x48, 0x83, 0xC4, 0x08]), 4); // add rsp, 8
        assert_eq!(len(&[0x48, 0x31, 0xC0]), 3); // xor rax, rax
        assert_eq!(len(&[0x48, 0x85, 0xC0]), 3); // test rax, rax
        assert_eq!(len(&[0x0F, 0xB6, 0xC1]), 3); // movzx eax, cl
        assert_eq!(len(&[0x80, 0x3D, 1, 2, 3, 4, 5]), 7); // cmp byte [rip+d32], imm8
    }
}
