//! Synthetic fixture for round 4: detours, stub shapes, buckets and pairing.
#![allow(dead_code)]

pub fn p16(b: &mut [u8], o: usize, v: u16) { b[o..o + 2].copy_from_slice(&v.to_le_bytes()); }
pub fn p32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }
pub fn p64(b: &mut [u8], o: usize, v: u64) { b[o..o + 8].copy_from_slice(&v.to_le_bytes()); }

pub struct Section { pub name: &'static str, pub va: u32, pub raw: u32, pub size: u32, pub chars: u32 }

// #0 .text (code, .pdata), #1 .rdata, #2 .text (code, no .pdata), #3 .pdata
pub fn sections() -> Vec<Section> {
    vec![
        Section { name: ".text", va: 0x1000, raw: 0x400, size: 0x2000, chars: 0x6000_0020 },
        Section { name: ".rdata", va: 0x3000, raw: 0x2400, size: 0x1000, chars: 0x4000_0040 },
        Section { name: ".text", va: 0x4000, raw: 0x3400, size: 0x2000, chars: 0x6000_0020 },
        Section { name: ".pdata", va: 0x6000, raw: 0x5400, size: 0x200, chars: 0x4000_0040 },
    ]
}

pub fn fo(rva: u32) -> usize {
    for s in sections() {
        if rva >= s.va && rva < s.va + s.size {
            return (s.raw + (rva - s.va)) as usize;
        }
    }
    panic!("unmapped {rva:x}");
}
pub fn wb(b: &mut [u8], r: u32, v: &[u8]) { let o = fo(r); b[o..o + v.len()].copy_from_slice(v); }

pub fn rel(b: &mut [u8], site: u32, target: u32, op: u8) {
    let o = fo(site);
    b[o] = op;
    let r = target as i64 - (site as i64 + 5);
    b[o + 1..o + 5].copy_from_slice(&(r as i32).to_le_bytes());
}

/// Shape A: lea rsp,[rsp-8]; pushfq; push rax; jmp rel32.
pub fn shape_a(rel: i32) -> Vec<u8> {
    let mut v = vec![0x48, 0x8D, 0x64, 0x24, 0xF8, 0x9C, 0x50, 0xE9];
    v.extend_from_slice(&rel.to_le_bytes());
    v.extend_from_slice(&[0x90, 0x90, 0xC3]);
    v
}
/// Shape B: push rax; push rcx; mov rax, imm64; jmp rel32.
pub fn shape_b(rel: i32) -> Vec<u8> {
    let mut v = vec![0x50, 0x51, 0x48, 0xB8];
    v.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    v.push(0xE9);
    v.extend_from_slice(&rel.to_le_bytes());
    v.push(0xC3);
    v
}

pub fn build() -> Vec<u8> {
    let secs = sections();
    let mut b = vec![0u8; 0x5600];
    p16(&mut b, 0, 0x5A4D);
    p32(&mut b, 0x3C, 0x80);
    p32(&mut b, 0x80, 0x4550);
    let c = 0x84;
    p16(&mut b, c, 0x8664);
    p16(&mut b, c + 2, secs.len() as u16);
    p16(&mut b, c + 16, 240);
    p16(&mut b, c + 18, 0x22);
    let oh = c + 20;
    p16(&mut b, oh, 0x20B);
    p32(&mut b, oh + 16, 0x1000);
    p64(&mut b, oh + 24, 0x1_4000_0000);
    p32(&mut b, oh + 32, 0x1000);
    p32(&mut b, oh + 36, 0x200);
    p32(&mut b, oh + 56, 0x7000);
    p32(&mut b, oh + 60, 0x400);
    p16(&mut b, oh + 68, 2);
    p32(&mut b, oh + 108, 16);
    let dd = oh + 112;
    let ents: Vec<(u32, u32, u32)> = vec![
        (0x1000, 0x1040, 0x3000), // clean
        (0x1040, 0x1080, 0x3000), // entry site
        (0x1080, 0x10C0, 0x3000), // near entry
        (0x10C0, 0x1140, 0x3000), // mid, 2 sites
        (0x1140, 0x1180, 0x3000), // primary with chained fragment
        (0x1180, 0x11C0, 0x3010), // chained fragment
        (0x1200, 0x1280, 0x3000), // primary overlapped by chained entry
        (0x1220, 0x1260, 0x3020), // chained, overlaps previous, contains a site
        (0x1300, 0x1500, 0x3000), // 4 sites
    ];
    p32(&mut b, dd + 3 * 8, 0x6000);
    p32(&mut b, dd + 3 * 8 + 4, 12 * ents.len() as u32);
    let so = oh + 240;
    for (i, s) in secs.iter().enumerate() {
        let p = so + i * 40;
        b[p..p + s.name.len()].copy_from_slice(s.name.as_bytes());
        p32(&mut b, p + 8, s.size);
        p32(&mut b, p + 12, s.va);
        p32(&mut b, p + 16, s.size);
        p32(&mut b, p + 20, s.raw);
        p32(&mut b, p + 36, s.chars);
    }
    for r in 0x1000..0x3000 { let o = fo(r); b[o] = 0x90; }
    for r in 0x4000..0x6000 { let o = fo(r); b[o] = 0x90; }

    wb(&mut b, 0x3000, &[0x01, 0, 0, 0]);
    // chained, 0 codes: flags in bits 3..7 = 4 -> 0x21
    wb(&mut b, 0x3010, &[0x21, 0, 0, 0]);
    p32(&mut b, fo(0x3014), 0x1140);
    p32(&mut b, fo(0x3018), 0x1180);
    p32(&mut b, fo(0x301C), 0x3000);
    wb(&mut b, 0x3020, &[0x21, 0, 0, 0]);
    p32(&mut b, fo(0x3024), 0x1200);
    p32(&mut b, fo(0x3028), 0x1280);
    p32(&mut b, fo(0x302C), 0x3000);
    for (i, (a, e, u)) in ents.iter().enumerate() {
        let o = fo(0x6000 + i as u32 * 12);
        p32(&mut b, o, *a);
        p32(&mut b, o + 4, *e);
        p32(&mut b, o + 8, *u);
    }

    let stubs: Vec<(u32, Vec<u8>)> = vec![
        (0x4000, shape_a(0x1111)),
        (0x4020, shape_a(0x2222_3333)),
        (0x4040, shape_a(-77)),
        (0x4060, shape_b(0x5555)),
        (0x4080, shape_b(-9)),
        (0x4100, vec![0x90, 0xD9, 0x01, 0xAB, 0xAB, 0xAB, 0xAB]), // partial: unknown opcode
        (0x5100, shape_a(0x0101)), // in second 4 KiB block
    ];
    for (at, v) in &stubs {
        wb(&mut b, *at, v);
    }
    // high-entropy second block of #2: pseudo-random bytes
    let mut x: u32 = 0x1234_5678;
    for r in 0x5000..0x6000 {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        let o = fo(r);
        b[o] = (x >> 24) as u8;
    }
    wb(&mut b, 0x5100, &shape_a(0x0101));
    for r in 0x510F..0x5121 { let o = fo(r); b[o] = 0x90; }

    // forward sites #0 -> #2
    rel(&mut b, 0x1040, 0x4000, 0xE9); // entry
    rel(&mut b, 0x1084, 0x4020, 0xE9); // near entry (offset 4)
    rel(&mut b, 0x10E0, 0x4040, 0xE8); // mid
    rel(&mut b, 0x1100, 0x4060, 0xE9); // mid
    rel(&mut b, 0x1190, 0x4080, 0xE9); // in chained fragment
    rel(&mut b, 0x1230, 0x4100, 0xE9); // in overlapping chained entry
    for k in 0..4 { rel(&mut b, 0x1310 + k * 0x20, 0x5100, 0xE9); } // 4 sites
    rel(&mut b, 0x1900, 0x4000, 0xE9); // outside any function

    // reverse sites #2 -> #0
    rel(&mut b, 0x4400, 0x1045, 0xE9); // paired: 0x1040 + 5
    rel(&mut b, 0x4420, 0x1089, 0xE9); // paired: 0x1084 + 5
    rel(&mut b, 0x4440, 0x10E8, 0xE9); // near miss: 0x10E0 + 5 + 3
    rel(&mut b, 0x4200, 0x1600, 0xE9); // unpaired
    rel(&mut b, 0x5300, 0x1700, 0xE8); // unpaired, in 0x5000 bucket
    b
}
