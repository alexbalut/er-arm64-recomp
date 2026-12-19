//! Phase 1.5 leftovers and the read-only measurements that start Phase 2.
//! Fixtures are synthetic. Nothing here is a game binary.

use pe64::entropy::entropy_map;
use pe64::opaque::{analyze_flow, opaque_ranges, scan_detours, scan_pairs, scan_stubs};
use pe64::density::xref_density;
use pe64::key::version_key;
use pe64::sha256::sha256_hex;
use pe64::*;

fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

/// .text at 0x1000, .text2 at 0x2000, .pdata at 0x3000.
fn fixture() -> Vec<u8> {
    let lfanew = 0x80usize;
    let opt_size = PE32PLUS_FIXED_SIZE + 16 * DATA_DIRECTORY_SIZE;
    let sec_off = lfanew + 4 + COFF_HEADER_SIZE + opt_size;
    let nsec = 3usize;
    let headers = 0x400usize;
    assert!(sec_off + nsec * SECTION_HEADER_SIZE <= headers);
    let mut b = vec![0u8; 0x900];
    put16(&mut b, 0, DOS_MAGIC);
    put32(&mut b, 0x3C, lfanew as u32);
    put32(&mut b, lfanew, PE_SIGNATURE);
    let c = lfanew + 4;
    put16(&mut b, c, MACHINE_AMD64);
    put16(&mut b, c + 2, nsec as u16);
    put32(&mut b, c + 4, 0x6600_0001);
    put16(&mut b, c + 16, opt_size as u16);
    put16(&mut b, c + 18, 0x0022);
    let o = c + COFF_HEADER_SIZE;
    put16(&mut b, o, MAGIC_PE32_PLUS);
    put32(&mut b, o + 16, 0x1000);
    put32(&mut b, o + 20, 0x1000);
    put64(&mut b, o + 24, 0x1_4000_0000);
    put32(&mut b, o + 32, 0x1000);
    put32(&mut b, o + 36, 0x200);
    put32(&mut b, o + 56, 0x4000);
    put32(&mut b, o + 60, headers as u32);
    put16(&mut b, o + 68, 3);
    put32(&mut b, o + 108, 16);
    // Exception directory.
    let d = o + PE32PLUS_FIXED_SIZE + DIR_EXCEPTION * 8;
    put32(&mut b, d, 0x3000);
    put32(&mut b, d + 4, 48);

    let chars_x = SCN_CNT_CODE | SCN_MEM_EXECUTE | SCN_MEM_READ;
    let chars_r = SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ;
    let secs = [
        (".text", 0x200u32, 0x1000u32, 0x200u32, 0x400u32, chars_x),
        (".text", 0x200, 0x2000, 0x200, 0x600, chars_x),
        (".pdata", 0x100, 0x3000, 0x100, 0x800, chars_r),
    ];
    for (i, (name, vs, va, rs, raw, ch)) in secs.iter().enumerate() {
        let p = sec_off + i * SECTION_HEADER_SIZE;
        b[p..p + name.len()].copy_from_slice(name.as_bytes());
        put32(&mut b, p + 8, *vs);
        put32(&mut b, p + 12, *va);
        put32(&mut b, p + 16, *rs);
        put32(&mut b, p + 20, *raw);
        put32(&mut b, p + 36, *ch);
    }

    // Short jmp stub 0x1000 -> 0x2000 (cross-section). rel = 0x2000 - 0x1005 = 0x0FFB.
    b[0x400] = 0xE9;
    put32(&mut b, 0x401, 0x0FFB);
    // Pair site 0x1010 -> stub 0x1100. rel = 0x1100 - 0x1015 = 0xEB.
    b[0x410] = 0xE9;
    put32(&mut b, 0x411, 0xEB);
    // Identical 5-byte stubs at 0x1040 and 0x1050.
    b[0x440] = 0xE9;
    b[0x450] = 0xE9;
    // Outside-range site.
    b[0x480] = 0xE9;
    // Jump-back stub at 0x1100 -> 0x1015. rel = 0x1015 - 0x1105 = -0xF0.
    b[0x500] = 0xE9;
    put32(&mut b, 0x501, (-0xF0i32) as u32);
    // Target section starts with a ret, not another branch.
    b[0x600] = 0xC3;

    // RUNTIME_FUNCTION entries at file 0x800: (begin, end, unwind).
    let funcs = [(0x1000u32, 0x1005u32), (0x1010, 0x1015), (0x1040, 0x1045), (0x1050, 0x1055)];
    for (i, (begin, end)) in funcs.iter().enumerate() {
        let p = 0x800 + i * 12;
        put32(&mut b, p, *begin);
        put32(&mut b, p + 4, *end);
    }
    b
}

#[test]
fn version_key_matches_file_hash() {
    let b = fixture();
    let img = parse(&b).unwrap();
    let k = version_key(&img, &b);
    assert_eq!(k.sha256, sha256_hex(&b));
    assert_eq!(k.time_date_stamp, 0x6600_0001);
    assert_eq!(k.image_base, 0x1_4000_0000);
}

#[test]
fn entropy_map_tiles_sections_and_exports() {
    let b = fixture();
    let img = parse(&b).unwrap();
    let map = entropy_map(&img, &b);
    assert_eq!(map.sha256, sha256_hex(&b));
    assert!(map.blocks.len() >= 3);
    let text = map.blocks.iter().find(|bl| bl.rva == 0x1000).unwrap();
    assert!(text.executable);
    assert_eq!(text.file_offset, 0x400);
    let csv = map.to_csv();
    assert!(csv.starts_with("sha256,time_date_stamp,section_index"));
    assert!(csv.contains(&map.sha256));
    let json = map.to_json();
    assert!(json.contains("\"block_size\": 4096"));
    assert!(json.contains(&map.sha256));
}

#[test]
fn xref_density_splits_pdata_ranges() {
    let b = fixture();
    let img = parse(&b).unwrap();
    let d = xref_density(&img, &b);
    assert_eq!(d.key.sha256, sha256_hex(&b));
    assert_eq!(d.pdata_ranges, 4);
    assert_eq!(d.inside_bytes, 20);
    assert_eq!(d.inside_sites, 4, "sites inside .pdata");
    assert_eq!(d.outside_sites, 2, "0x1080 and the jump-back stub");
    assert!(d.inside_per_kb > d.outside_per_kb);
    assert!(d.to_json().contains(&d.key.sha256));
}

#[test]
fn detours_stubs_and_pairs_are_read_only() {
    let b = fixture();
    let before = b.clone();
    let img = parse(&b).unwrap();
    let flow = analyze_flow(&img, &b);
    assert_eq!(b, before, "flow analysis must not modify the image");

    assert_eq!(flow.detours.short_stubs, 4);
    assert_eq!(flow.detours.cross_section_jumps, 1);
    assert!(flow.detours.note.contains("not patched"));
    assert_eq!(scan_detours(&img, &b).short_stubs, 4);

    assert_eq!(flow.stubs.groups.len(), 1);
    assert_eq!(flow.stubs.groups[0].count, 2);
    assert_eq!(flow.stubs.groups[0].length, 5);
    assert_eq!(flow.stubs.functions_considered, 4);
    assert_eq!(scan_stubs(&img, &b).groups.len(), 1);

    assert_eq!(flow.pairs.pairs, 1);
    let p = &flow.pairs.examples[0];
    assert_eq!(p.site_rva, 0x1010);
    assert_eq!(p.stub_rva, 0x1100);
    assert_eq!(p.back_rva, 0x1015);
    assert!(flow.pairs.note.contains("not repaired"));
    assert_eq!(scan_pairs(&img, &b).pairs, 1);

    let opaque = opaque_ranges(&img, &b);
    assert!(opaque.iter().any(|&(a, e)| a == 0x1000 && e == 0x1005));
    assert!(opaque.iter().any(|&(a, e)| a == 0x1100 && e == 0x1105));
}
