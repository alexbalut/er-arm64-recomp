//! Synthetic fixture with exports, relocations, TLS, debug/CodeView, version
//! resource, certificate table and cross-section call sites.
#![allow(dead_code)]

pub fn p16(b: &mut [u8], o: usize, v: u16) { b[o..o + 2].copy_from_slice(&v.to_le_bytes()); }
pub fn p32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }
pub fn p64(b: &mut [u8], o: usize, v: u64) { b[o..o + 8].copy_from_slice(&v.to_le_bytes()); }

pub const IMAGE_BASE: u64 = 0x1_4000_0000;

pub struct Section { pub name: &'static str, pub va: u32, pub raw: u32, pub size: u32, pub chars: u32 }

pub fn sections() -> Vec<Section> {
    vec![
        Section { name: ".text", va: 0x1000, raw: 0x400, size: 0x1000, chars: 0x6000_0020 },
        Section { name: ".rdata", va: 0x2000, raw: 0x1400, size: 0x1000, chars: 0x4000_0040 },
        Section { name: ".rsrc", va: 0x3000, raw: 0x2400, size: 0x800, chars: 0x4000_0040 },
        Section { name: ".text", va: 0x4000, raw: 0x2C00, size: 0x800, chars: 0x6000_0020 },
        Section { name: ".pdata", va: 0x5000, raw: 0x3400, size: 0x200, chars: 0x4000_0040 },
        Section { name: ".reloc", va: 0x6000, raw: 0x3600, size: 0x200, chars: 0x4200_0040 },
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
pub fn w32(b: &mut [u8], r: u32, v: u32) { let o = fo(r); p32(b, o, v); }
pub fn w64(b: &mut [u8], r: u32, v: u64) { let o = fo(r); p64(b, o, v); }
pub fn w16(b: &mut [u8], r: u32, v: u16) { let o = fo(r); p16(b, o, v); }
pub fn wb(b: &mut [u8], r: u32, v: &[u8]) { let o = fo(r); b[o..o + v.len()].copy_from_slice(v); }

fn utf16(s: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for u in s.encode_utf16() { v.extend_from_slice(&u.to_le_bytes()); }
    v.extend_from_slice(&[0, 0]);
    v
}
fn align4(v: &mut Vec<u8>) { while v.len() % 4 != 0 { v.push(0); } }

/// Build a version-info node: header + key + value + children.
fn vnode(key: &str, value: &[u8], text: bool, children: &[Vec<u8>]) -> Vec<u8> {
    let mut v = vec![0, 0, 0, 0, 0, 0];
    v.extend(utf16(key));
    align4(&mut v);
    let vlen = if text { (value.len() / 2) as u16 } else { value.len() as u16 };
    v.extend_from_slice(value);
    align4(&mut v);
    for c in children { v.extend_from_slice(c); align4(&mut v); }
    let len = v.len() as u16;
    v[0..2].copy_from_slice(&len.to_le_bytes());
    v[2..4].copy_from_slice(&vlen.to_le_bytes());
    v[4..6].copy_from_slice(&(if text { 1u16 } else { 0u16 }).to_le_bytes());
    v
}

pub fn version_blob() -> Vec<u8> {
    let mut fixed = Vec::new();
    for x in [0xFEEF_04BDu32, 0x0001_0000, (1 << 16) | 2, (3 << 16) | 4, (5 << 16) | 6, (7 << 16) | 8] {
        fixed.extend_from_slice(&x.to_le_bytes());
    }
    fixed.extend_from_slice(&[0u8; 52 - 24]);
    let strs: Vec<Vec<u8>> = [
        ("CompanyName", "Example Corp"),
        ("FileDescription", "Synthetic Fixture"),
        ("FileVersion", "1.2.3.4"),
        ("ProductVersion", "5.6.7.8"),
        ("ProductName", "Fixture Product"),
        ("OriginalFilename", "fixture.exe"),
        ("InternalName", "fixture"),
        ("Comments", "ignored"),
    ]
    .iter()
    .map(|(k, v)| vnode(k, &utf16(v), true, &[]))
    .collect();
    let table = vnode("040904B0", &[], true, &strs);
    let sfi = vnode("StringFileInfo", &[], true, &[table]);
    vnode("VS_VERSION_INFO", &fixed, false, &[sfi])
}

pub const CERT_SIZE: usize = 0x40;

/// Build the image. The certificate table is appended after the sections.
pub fn build() -> Vec<u8> {
    let secs = sections();
    let end_raw = 0x3800usize;
    let mut b = vec![0u8; end_raw + CERT_SIZE];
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
    p64(&mut b, oh + 24, IMAGE_BASE);
    p32(&mut b, oh + 32, 0x1000);
    p32(&mut b, oh + 36, 0x200);
    p32(&mut b, oh + 56, 0x7000);
    p32(&mut b, oh + 60, 0x400);
    p16(&mut b, oh + 68, 2);
    p32(&mut b, oh + 108, 16);
    let dd = oh + 112;
    let mut sd = |i: usize, r: u32, s: u32| { p32(&mut b, dd + i * 8, r); p32(&mut b, dd + i * 8 + 4, s); };
    sd(0, 0x2000, 0x80); // exports
    sd(2, 0x3000, 0x800); // resource
    sd(3, 0x5000, 12 * 4); // pdata
    sd(4, end_raw as u32, CERT_SIZE as u32); // certificate: file offset, ends at EOF
    sd(5, 0x6000, 8 + 8 + 8 + 6); // relocs: see below
    sd(6, 0x2800, 28 * 3); // debug
    sd(9, 0x2900, 40); // tls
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

    // ---- code in first .text
    // functions: [0x1000,0x1040), [0x1040,0x1080) ; second .text: [0x4000,0x4040)
    let call = |b: &mut Vec<u8>, site: u32, target: u32, op: u8| {
        let o = fo(site);
        b[o] = op;
        let rel = target as i64 - (site as i64 + 5);
        b[o + 1..o + 5].copy_from_slice(&(rel as i32).to_le_bytes());
    };
    // from 0x1000 function: 3 calls to second .text 0x4000, 1 call to 0x4010 (not a function start)
    call(&mut b, 0x1000, 0x4000, 0xE8);
    call(&mut b, 0x1005, 0x4000, 0xE8);
    call(&mut b, 0x100A, 0x4010, 0xE8);
    // from 0x1040 function: 1 jmp to 0x4000
    call(&mut b, 0x1040, 0x4000, 0xE9);
    // call from second .text back to first .text
    call(&mut b, 0x4000, 0x1000, 0xE8);
    // call to .rdata (non-exec)
    call(&mut b, 0x1010, 0x2100, 0xE8);
    // call outside image
    call(&mut b, 0x1015, 0x7000_0000, 0xE8);
    // indirect: FF 15 -> slot 0x2200 which holds VA of 0x1040 ; FF 25 -> slot 0x2210 holding 0 (import)
    let indirect = |b: &mut Vec<u8>, site: u32, slot: u32, op2: u8| {
        let o = fo(site);
        b[o] = 0xFF;
        b[o + 1] = op2;
        let d = slot as i64 - (site as i64 + 6);
        b[o + 2..o + 6].copy_from_slice(&(d as i32).to_le_bytes());
    };
    indirect(&mut b, 0x1020, 0x2200, 0x15);
    indirect(&mut b, 0x1026, 0x2210, 0x25);
    w64(&mut b, 0x2200, IMAGE_BASE + 0x1040);
    w64(&mut b, 0x2210, 0);

    // ---- pdata
    let ents: [(u32, u32); 3] = [(0x1000, 0x1040), (0x1040, 0x1080), (0x4000, 0x4040)];
    for (i, (a, e)) in ents.iter().enumerate() {
        let r = 0x5000 + i as u32 * 12;
        w32(&mut b, r, *a);
        w32(&mut b, r + 4, *e);
        w32(&mut b, r + 8, 0x2700);
    }

    // ---- exports at 0x2000
    // header 40 bytes; functions at 0x2040 (3 * 4), names 0x2050 (2 * 4), ordinals 0x2060 (2 * 2)
    w32(&mut b, 0x2000 + 12, 0x20A0); // name
    w32(&mut b, 0x2000 + 16, 1); // base
    w32(&mut b, 0x2000 + 20, 3); // functions
    w32(&mut b, 0x2000 + 24, 2); // names
    w32(&mut b, 0x2000 + 28, 0x2040);
    w32(&mut b, 0x2000 + 32, 0x2050);
    w32(&mut b, 0x2000 + 36, 0x2060);
    w32(&mut b, 0x2040, 0x1100); // ordinal 1
    w32(&mut b, 0x2044, 0x2070); // ordinal 2: forwarder (inside dir 0x2000..0x2080)
    w32(&mut b, 0x2048, 0x1200); // ordinal 3, unnamed
    w32(&mut b, 0x2050, 0x20B0);
    w32(&mut b, 0x2054, 0x20C0);
    w16(&mut b, 0x2060, 0);
    w16(&mut b, 0x2062, 1);
    wb(&mut b, 0x2070, b"OTHERDLL.Func\0");
    wb(&mut b, 0x20A0, b"fixture.dll\0");
    wb(&mut b, 0x20B0, b"ExportedOne\0");
    wb(&mut b, 0x20C0, b"ExportedTwo\0");

    // ---- debug at 0x2800: CODEVIEW, POGO, REPRO
    let dbg = |b: &mut Vec<u8>, i: u32, kind: u32, size: u32, ptr: u32| {
        let r = 0x2800 + i * 28;
        w32(b, r + 4, 0x6500_0000);
        w32(b, r + 12, kind);
        w32(b, r + 16, size);
        w32(b, r + 24, ptr);
    };
    dbg(&mut b, 0, 2, 0x30, fo(0x2A00) as u32);
    dbg(&mut b, 1, 13, 0x10, 0);
    dbg(&mut b, 2, 16, 0x4, 0);
    // RSDS record at 0x2A00
    wb(&mut b, 0x2A00, b"RSDS");
    wb(&mut b, 0x2A04, &[0x78, 0x56, 0x34, 0x12, 0xBC, 0x9A, 0xF0, 0xDE, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    w32(&mut b, 0x2A14, 3);
    wb(&mut b, 0x2A18, b"C:\\build\\fixture.pdb\0");

    // ---- TLS at 0x2900
    w64(&mut b, 0x2900, IMAGE_BASE + 0x2400);
    w64(&mut b, 0x2908, IMAGE_BASE + 0x2410);
    w64(&mut b, 0x2910, IMAGE_BASE + 0x2420);
    w64(&mut b, 0x2918, IMAGE_BASE + 0x2B00); // callbacks array
    w64(&mut b, 0x2B00, IMAGE_BASE + 0x1000);
    w64(&mut b, 0x2B08, IMAGE_BASE + 0x4000);
    w64(&mut b, 0x2B10, 0);

    // ---- relocs at 0x6000
    // block 1: page 0x1000, size 8 + 8 = 16: DIR64 at +0x10, ABSOLUTE
    w32(&mut b, 0x6000, 0x1000);
    w32(&mut b, 0x6004, 16);
    w16(&mut b, 0x6008, (10 << 12) | 0x10);
    w16(&mut b, 0x600A, 0);
    w16(&mut b, 0x600C, (10 << 12) | 0x20);
    w16(&mut b, 0x600E, (3 << 12) | 0x30);
    // block 2: page 0x2000, size 8+4=12: DIR64, HIGHLOW? use DIR64 and HIGHLOW
    w32(&mut b, 0x6010, 0x2000);
    w32(&mut b, 0x6014, 12);
    w16(&mut b, 0x6018, (10 << 12) | 0x40);
    w16(&mut b, 0x601A, (3 << 12) | 0x50);

    // fix directory size to match: 16 + 12 = 28
    p32(&mut b, dd + 5 * 8 + 4, 28);

    // ---- resources at 0x3000
    // root dir: 1 id entry (type 16) -> subdir at 0x18
    // subdir: 1 id entry -> subdir at 0x30
    // lang dir: 1 entry -> data entry at 0x48
    // data entry: rva 0x3100
    w16(&mut b, 0x3000 + 14, 1);
    w32(&mut b, 0x3010, 16);
    w32(&mut b, 0x3014, 0x8000_0018);
    w16(&mut b, 0x3018 + 14, 1);
    w32(&mut b, 0x3028, 1);
    w32(&mut b, 0x302C, 0x8000_0030);
    w16(&mut b, 0x3030 + 14, 1);
    w32(&mut b, 0x3040, 0x409);
    w32(&mut b, 0x3044, 0x48);
    let blob = version_blob();
    w32(&mut b, 0x3048, 0x3100);
    w32(&mut b, 0x304C, blob.len() as u32);
    wb(&mut b, 0x3100, &blob);

    // certificate bytes (content irrelevant)
    for x in &mut b[end_raw..] { *x = 0xAB; }
    b
}
