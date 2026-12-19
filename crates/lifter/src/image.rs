//! Synthetic PE32+ images for the lifter. These are built in memory by tests.
//! Game binaries are never embedded.

use pe64::*;

const TEXT_RVA: u32 = 0x1000;

pub fn image_base() -> u64 {
    0x1_4000_0000
}

/// Build a PE32+ whose `.text` starts at RVA 0x1000 and holds `code`.
pub fn synthetic_pe(code: &[u8]) -> Vec<u8> {
    let lfanew = 0x80usize;
    let opt_size = PE32PLUS_FIXED_SIZE + 16 * DATA_DIRECTORY_SIZE;
    let sec_off = lfanew + 4 + COFF_HEADER_SIZE + opt_size;
    let headers = 0x200usize;
    assert!(sec_off + SECTION_HEADER_SIZE <= headers, "headers overlap .text");
    let raw_size = (code.len().max(1).saturating_add(0x1FF)) & !0x1FF;
    let mut b = vec![0u8; headers + raw_size];
    b[0] = 0x4D;
    b[1] = 0x5A;
    put32(&mut b, 0x3C, lfanew as u32);
    put32(&mut b, lfanew, PE_SIGNATURE);
    let c = lfanew + 4;
    put16(&mut b, c, MACHINE_AMD64);
    put16(&mut b, c + 2, 1);
    put32(&mut b, c + 4, 0x6600_00AA);
    put16(&mut b, c + 16, opt_size as u16);
    put16(&mut b, c + 18, 0x0022);
    let o = c + COFF_HEADER_SIZE;
    put16(&mut b, o, MAGIC_PE32_PLUS);
    put32(&mut b, o + 4, raw_size as u32);
    put32(&mut b, o + 16, TEXT_RVA);
    put32(&mut b, o + 20, TEXT_RVA);
    put64(&mut b, o + 24, image_base());
    put32(&mut b, o + 32, 0x1000);
    put32(&mut b, o + 36, 0x200);
    put16(&mut b, o + 40, 6);
    put16(&mut b, o + 48, 6);
    let virt = 0x1000u32 + ((raw_size as u32).saturating_add(0xFFF) & !0xFFF);
    put32(&mut b, o + 56, virt.max(0x2000));
    put32(&mut b, o + 60, headers as u32);
    put16(&mut b, o + 68, 3); // WINDOWS_CUI
    put16(&mut b, o + 70, 0x8160);
    put64(&mut b, o + 72, 0x100000);
    put64(&mut b, o + 80, 0x1000);
    put64(&mut b, o + 88, 0x100000);
    put64(&mut b, o + 96, 0x1000);
    put32(&mut b, o + 108, 16);
    let p = sec_off;
    b[p..p + 5].copy_from_slice(b".text");
    put32(&mut b, p + 8, raw_size as u32);
    put32(&mut b, p + 12, TEXT_RVA);
    put32(&mut b, p + 16, raw_size as u32);
    put32(&mut b, p + 20, headers as u32);
    put32(&mut b, p + 36, SCN_CNT_CODE | SCN_MEM_EXECUTE | SCN_MEM_READ);
    b[headers..headers + code.len()].copy_from_slice(code);
    b
}

/// Map section bytes into a flat guest image indexed by RVA.
pub fn map_flat(data: &[u8]) -> Result<(u64, Vec<u8>), String> {
    let img = parse(data).map_err(|e| e.to_string())?;
    let mut size = img.optional.size_of_image as usize;
    for s in &img.sections {
        let end = s.virtual_address as usize + s.virtual_size.max(s.size_of_raw_data) as usize;
        size = size.max(end);
    }
    size = size.max(0x2000);
    let mut mem = vec![0u8; size];
    for s in &img.sections {
        if s.size_of_raw_data == 0 {
            continue;
        }
        let raw = entropy_raw(&img, data, s);
        let dest = s.virtual_address as usize;
        let n = raw.len().min(mem.len().saturating_sub(dest));
        mem[dest..dest + n].copy_from_slice(&raw[..n]);
    }
    Ok((img.optional.image_base, mem))
}

fn entropy_raw<'a>(img: &PeImage, data: &'a [u8], s: &SectionHeader) -> &'a [u8] {
    let start = s.pointer_to_raw_data as usize;
    let end = start.saturating_add(s.size_of_raw_data as usize).min(data.len());
    if start >= data.len() || s.size_of_raw_data == 0 {
        &[]
    } else {
        let _ = img;
        &data[start..end]
    }
}

fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
