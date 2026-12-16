//! Rich synthetic PE64 fixture shared by the analysis tests.
#![allow(dead_code)]

pub fn p16(b: &mut [u8], o: usize, v: u16) { b[o..o + 2].copy_from_slice(&v.to_le_bytes()); }
pub fn p32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }
pub fn p64(b: &mut [u8], o: usize, v: u64) { b[o..o + 8].copy_from_slice(&v.to_le_bytes()); }

pub const IMAGE_BASE: u64 = 0x1_4000_0000;

pub struct Section {
    pub name: &'static str,
    pub va: u32,
    pub raw: u32,
    pub size: u32,
    pub chars: u32,
}

/// Sections laid out like a game binary in miniature: two .text sections with
/// the same name, .interpr between them, plus .rdata, .pdata and .reloc.
pub fn sections() -> Vec<Section> {
    vec![
        Section { name: ".text", va: 0x1000, raw: 0x400, size: 0x400, chars: 0x6000_0020 },
        Section { name: ".rdata", va: 0x2000, raw: 0x800, size: 0xC00, chars: 0x4000_0040 },
        Section { name: ".interpr", va: 0x3000, raw: 0x1400, size: 0x200, chars: 0x6000_0020 },
        Section { name: ".text", va: 0x4000, raw: 0x1600, size: 0x400, chars: 0x6000_0020 },
        Section { name: ".pdata", va: 0x5000, raw: 0x1A00, size: 0x200, chars: 0x4000_0040 },
        Section { name: ".reloc", va: 0x6000, raw: 0x1C00, size: 0x200, chars: 0x4200_0040 },
    ]
}

pub fn file_off(rva: u32) -> usize {
    for s in sections() {
        if rva >= s.va && rva < s.va + s.size {
            return (s.raw + (rva - s.va)) as usize;
        }
    }
    panic!("rva {rva:x} not mapped");
}

pub fn w32(b: &mut [u8], rva: u32, v: u32) { let o = file_off(rva); p32(b, o, v); }
pub fn w64(b: &mut [u8], rva: u32, v: u64) { let o = file_off(rva); p64(b, o, v); }
pub fn w16(b: &mut [u8], rva: u32, v: u16) { let o = file_off(rva); p16(b, o, v); }
pub fn wbytes(b: &mut [u8], rva: u32, v: &[u8]) { let o = file_off(rva); b[o..o + v.len()].copy_from_slice(v); }

pub const ORD: u64 = 0x8000_0000_0000_0000;

/// Options controlling the fixture.
#[derive(Clone, Copy)]
pub struct Opts {
    pub delay_rva_based: bool,
    pub reloc_rva: u32,
    pub kernel32_oft: u32,
    pub user32_oft: u32,
    pub user32_ft: u32,
}

impl Default for Opts {
    fn default() -> Self {
        Opts { delay_rva_based: true, reloc_rva: 0x4010, kernel32_oft: 0x2100, user32_oft: 0, user32_ft: 0x2240 }
    }
}

// Layout inside .rdata (VA 0x2000):
//  0x2000 import descriptors (3 x 20)
//  0x2080 delay descriptors (2 x 32)
//  0x2100 INT kernel32, 0x2140 IAT kernel32
//  0x2200 INT user32? see opts, 0x2240 IAT user32
//  0x2300 delay INT, 0x2340 delay IAT
//  names at 0x2400..
pub fn build() -> Vec<u8> { build_with(&Opts::default()) }

pub fn build_with(o: &Opts) -> Vec<u8> {
    let secs = sections();
    let mut b = vec![0u8; 0x1E00];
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
    p32(&mut b, oh + 16, 0x1010); // entry point in first .text
    p64(&mut b, oh + 24, IMAGE_BASE);
    p32(&mut b, oh + 32, 0x1000);
    p32(&mut b, oh + 36, 0x200);
    p32(&mut b, oh + 56, 0x7000);
    p32(&mut b, oh + 60, 0x400);
    p16(&mut b, oh + 68, 2);
    p32(&mut b, oh + 108, 16);
    let dd = oh + 112;
    let mut setdir = |i: usize, rva: u32, size: u32| { p32(&mut b, dd + i * 8, rva); p32(&mut b, dd + i * 8 + 4, size); };
    setdir(1, 0x2000, 60);
    setdir(3, 0x5000, 12 * 8);
    setdir(5, o.reloc_rva, 0x40);
    setdir(13, 0x2080, 64);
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

    // ---- imports
    // descriptor 0: KERNEL32.dll via INT at 0x2100
    w32(&mut b, 0x2000, o.kernel32_oft);
    w32(&mut b, 0x2000 + 12, 0x2400);
    w32(&mut b, 0x2000 + 16, 0x2140);
    // descriptor 1: USER32.dll, INT absent -> IAT fallback
    w32(&mut b, 0x2014, o.user32_oft);
    w32(&mut b, 0x2014 + 12, 0x2410);
    w32(&mut b, 0x2014 + 16, o.user32_ft);
    // descriptor 2: null terminator (already zero)

    wbytes(&mut b, 0x2400, b"KERNEL32.dll\0");
    wbytes(&mut b, 0x2410, b"USER32.dll\0");
    wbytes(&mut b, 0x2420, b"SHELL32.dll\0");

    // hint/name entries
    w16(&mut b, 0x2500, 0x0123); wbytes(&mut b, 0x2502, b"CreateFileW\0");
    w16(&mut b, 0x2520, 7); wbytes(&mut b, 0x2522, b"CloseHandle\0");
    w16(&mut b, 0x2540, 0x0200); wbytes(&mut b, 0x2542, b"MessageBoxW\0");
    w16(&mut b, 0x2560, 42); wbytes(&mut b, 0x2562, b"ShellExecuteW\0");

    // KERNEL32 INT: CreateFileW, ordinal 7, CloseHandle, 0
    if o.kernel32_oft != 0 {
        w64(&mut b, 0x2100, 0x2500);
        w64(&mut b, 0x2108, ORD | 7);
        w64(&mut b, 0x2110, 0x2520);
        w64(&mut b, 0x2118, 0);
    }
    // KERNEL32 IAT mirrors
    w64(&mut b, 0x2140, 0x2500);
    // USER32 IAT: MessageBoxW, ordinal 0x1234, 0
    w64(&mut b, 0x2240, 0x2540);
    w64(&mut b, 0x2248, ORD | 0x1234);
    w64(&mut b, 0x2250, 0);

    // ---- delay imports
    // VA-based delay descriptors store 32-bit VAs; the VA-based test lowers ImageBase to 0x400000.
    let conv = |rva: u32| -> u32 { if o.delay_rva_based { rva } else { 0x40_0000 + rva } };
    w32(&mut b, 0x2080, if o.delay_rva_based { 1 } else { 0 });
    w32(&mut b, 0x2084, conv(0x2420)); // DllName
    w32(&mut b, 0x2088, conv(0x2600)); // module handle
    w32(&mut b, 0x208C, conv(0x2340)); // IAT
    w32(&mut b, 0x2090, conv(0x2300)); // INT
    let name_thunk = |rva: u64| -> u64 { if o.delay_rva_based { rva } else { 0x40_0000 + rva } };
    w64(&mut b, 0x2300, name_thunk(0x2560));
    w64(&mut b, 0x2308, ORD | 9);
    w64(&mut b, 0x2310, 0);

    // ---- unwind info for chained detection
    // 0x2700: version 1, flags 0 (not chained)
    wbytes(&mut b, 0x2700, &[0x01, 0, 0, 0]);
    // 0x2710: version 1, flags UNW_FLAG_CHAININFO (0x4) => byte 0x21
    wbytes(&mut b, 0x2710, &[0x21, 0, 0, 0]);

    // ---- .pdata at 0x5000: 8 entries
    let entries: [(u32, u32, u32); 8] = [
        (0x1010, 0x1050, 0x2700), // section 0 .text
        (0x1060, 0x1100, 0x2710), // section 0 .text, chained
        (0x3010, 0x3040, 0x2700), // section 2 .interpr
        (0x4010, 0x4100, 0x2700), // section 3 .text
        (0x4050, 0x4080, 0x2700), // section 3 .text
        (0x4020, 0x4030, 0x2700), // out of order (begin < previous)
        (0x4100, 0x4100, 0x2700), // begin >= end
        (0x9000, 0x9010, 0x2700), // outside any section
    ];
    for (i, (beg, end, un)) in entries.iter().enumerate() {
        let rva = 0x5000 + (i as u32) * 12;
        w32(&mut b, rva, *beg);
        w32(&mut b, rva + 4, *end);
        w32(&mut b, rva + 8, *un);
    }
    b
}
