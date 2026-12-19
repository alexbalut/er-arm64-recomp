//! Map a PE32+ image, apply base relocations, and record TLS.
//!
//! TLS callbacks are copied as addresses. Their bytes are not executed.
//! The input buffer is not modified. `demo_image` is a synthetic PE built in
//! this file; it is not a game binary.

use pe64::{
    parse, PeImage, COFF_HEADER_SIZE, DATA_DIRECTORY_SIZE, DIR_BASERELOC, DIR_TLS, MACHINE_AMD64,
    MAGIC_PE32_PLUS, PE32PLUS_FIXED_SIZE, PE_SIGNATURE, SCN_CNT_CODE, SCN_CNT_INITIALIZED_DATA,
    SCN_MEM_DISCARDABLE, SCN_MEM_EXECUTE, SCN_MEM_READ, SCN_MEM_WRITE, SECTION_HEADER_SIZE,
};

pub const DEMO_PREFERRED_BASE: u64 = 0x1_4000_0000;
pub const DEMO_TEXT_RVA: u32 = 0x1000;
pub const DEMO_HIGHLOW_RVA: u32 = 0x1008;
pub const DEMO_SENTINEL_RVA: u32 = 0x1010;
pub const DEMO_TLS_RVA: u32 = 0x3000;
pub const GUEST_PAGE: u32 = 4096;

const RELOC_ABSOLUTE: u16 = 0;
const RELOC_HIGHLOW: u16 = 3;
const RELOC_DIR64: u16 = 10;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestPage {
    pub rva: u32,
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

#[derive(Clone, Debug)]
pub struct MappedImage {
    pub preferred_base: u64,
    pub actual_base: u64,
    pub bytes: Vec<u8>,
    pub entry_rva: u32,
    pub size: u32,
    pub relocs_applied: usize,
    pub relocs_skipped: usize,
    pub tls_template: Vec<u8>,
    pub tls_callbacks: Vec<u64>,
    pub tls_callbacks_invoked: bool,
    pub pages: Vec<GuestPage>,
    pub warnings: Vec<String>,
}

impl MappedImage {
    pub fn read_u32(&self, rva: u32) -> Option<u32> {
        let i = rva as usize;
        self.bytes.get(i..i + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }

    pub fn read_u64(&self, rva: u32) -> Option<u64> {
        let i = rva as usize;
        self.bytes.get(i..i + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }
}

pub fn load(file: &[u8], actual_base: Option<u64>) -> Result<MappedImage, String> {
    let img = parse(file).map_err(|err| err.to_string())?;
    let preferred = img.optional.image_base;
    let actual = actual_base.unwrap_or(preferred);
    let delta = actual.wrapping_sub(preferred);
    let size = img.optional.size_of_image as usize;
    if size == 0 {
        return Err("SizeOfImage is 0".into());
    }
    let mut bytes = vec![0u8; size];
    let mut warnings = Vec::new();
    let header_n = (img.optional.size_of_headers as usize).min(file.len()).min(size);
    bytes[..header_n].copy_from_slice(&file[..header_n]);
    for section in &img.sections {
        if section.size_of_raw_data == 0 {
            continue;
        }
        let src = section.pointer_to_raw_data as usize;
        let dest = section.virtual_address as usize;
        if src >= file.len() || dest >= bytes.len() {
            warnings.push(format!("section {} is outside the file or image", section.name()));
            continue;
        }
        let n = (section.size_of_raw_data as usize)
            .min(file.len() - src)
            .min(bytes.len() - dest);
        bytes[dest..dest + n].copy_from_slice(&file[src..src + n]);
    }
    let (applied, skipped, reloc_warnings) = apply_relocs(&img, &mut bytes, delta);
    warnings.extend(reloc_warnings);
    let (template, callbacks, tls_warnings) = take_tls(&img, file, &bytes, preferred, delta);
    warnings.extend(tls_warnings);
    Ok(MappedImage {
        preferred_base: preferred,
        actual_base: actual,
        bytes,
        entry_rva: img.optional.address_of_entry_point,
        size: img.optional.size_of_image,
        relocs_applied: applied,
        relocs_skipped: skipped,
        tls_template: template,
        tls_callbacks: callbacks,
        tls_callbacks_invoked: false,
        pages: page_table(&img),
        warnings,
    })
}

fn apply_relocs(img: &PeImage, mapped: &mut [u8], delta: u64) -> (usize, usize, Vec<String>) {
    let mut applied = 0;
    let mut skipped = 0;
    let mut warnings = Vec::new();
    let Some(dir) = img.optional.directory(DIR_BASERELOC) else {
        return (0, 0, warnings);
    };
    if !dir.is_present() {
        return (0, 0, warnings);
    }
    let end = dir.virtual_address as u64 + dir.size as u64;
    let mut cur = dir.virtual_address as u64;
    while cur + 8 <= end {
        let Some(page) = read_u32(mapped, cur as u32) else { break };
        let Some(block_size) = read_u32(mapped, cur as u32 + 4) else { break };
        if block_size < 8 {
            break;
        }
        if cur + block_size as u64 > end {
            warnings.push(format!("reloc block at 0x{cur:x} extends past the directory"));
            break;
        }
        let entries = (block_size as usize - 8) / 2;
        for i in 0..entries {
            let off = cur as u32 + 8 + (i as u32) * 2;
            let Some(word) = read_u16(mapped, off) else {
                warnings.push("reloc entry is unreadable".into());
                break;
            };
            let kind = word >> 12;
            let target = page.wrapping_add((word & 0x0FFF) as u32);
            match kind {
                RELOC_ABSOLUTE => skipped += 1,
                RELOC_HIGHLOW => match read_u32(mapped, target) {
                    Some(value) => {
                        write_u32(mapped, target, value.wrapping_add(delta as u32));
                        applied += 1;
                    }
                    None => {
                        skipped += 1;
                        warnings.push(format!("HIGHLOW target 0x{target:x} is outside the image"));
                    }
                },
                RELOC_DIR64 => match read_u64(mapped, target) {
                    Some(value) => {
                        write_u64(mapped, target, value.wrapping_add(delta));
                        applied += 1;
                    }
                    None => {
                        skipped += 1;
                        warnings.push(format!("DIR64 target 0x{target:x} is outside the image"));
                    }
                },
                other => {
                    skipped += 1;
                    warnings.push(format!("reloc type {other} at 0x{target:x} is not applied"));
                }
            }
        }
        cur += block_size as u64;
    }
    (applied, skipped, warnings)
}

fn take_tls(
    img: &PeImage,
    file: &[u8],
    mapped: &[u8],
    preferred: u64,
    delta: u64,
) -> (Vec<u8>, Vec<u64>, Vec<String>) {
    let report = pe64::meta::parse_tls(img, file);
    let mut warnings = report.warnings;
    if !report.present {
        return (Vec::new(), Vec::new(), warnings);
    }
    let mut template = Vec::new();
    if report.raw_data_end_va >= report.raw_data_start_va && report.raw_data_start_va >= preferred {
        let start = (report.raw_data_start_va - preferred) as usize;
        let end = (report.raw_data_end_va - preferred) as usize;
        if end <= mapped.len() && start <= end {
            template.extend_from_slice(&mapped[start..end]);
        } else {
            warnings.push("tls template is outside the mapped image".into());
        }
    }
    template.resize(template.len() + report.size_of_zero_fill as usize, 0);
    let callbacks = report
        .callbacks
        .iter()
        .map(|callback| callback.va.wrapping_add(delta))
        .collect();
    (template, callbacks, warnings)
}

fn page_table(img: &PeImage) -> Vec<GuestPage> {
    let pages = (img.optional.size_of_image as usize + GUEST_PAGE as usize - 1) / GUEST_PAGE as usize;
    let mut out = Vec::with_capacity(pages);
    for i in 0..pages {
        let rva = i as u32 * GUEST_PAGE;
        let mut read = rva < img.optional.size_of_headers;
        let mut write = false;
        let mut execute = false;
        if let Some(section) = img.section_for_rva(rva) {
            read |= section.is_readable();
            write |= section.is_writable();
            execute |= section.is_executable();
        }
        out.push(GuestPage { rva, read, write, execute });
    }
    out
}

fn read_u16(bytes: &[u8], rva: u32) -> Option<u16> {
    let i = rva as usize;
    bytes.get(i..i + 2).map(|b| u16::from_le_bytes(b.try_into().unwrap()))
}
fn read_u32(bytes: &[u8], rva: u32) -> Option<u32> {
    let i = rva as usize;
    bytes.get(i..i + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
}
fn read_u64(bytes: &[u8], rva: u32) -> Option<u64> {
    let i = rva as usize;
    bytes.get(i..i + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
}
fn write_u32(bytes: &mut [u8], rva: u32, value: u32) {
    let i = rva as usize;
    if let Some(slot) = bytes.get_mut(i..i + 4) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
}
fn write_u64(bytes: &mut [u8], rva: u32, value: u64) {
    let i = rva as usize;
    if let Some(slot) = bytes.get_mut(i..i + 8) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
}

/// Synthetic PE32+ with one DIR64, one HIGHLOW, one ABSOLUTE, and a TLS template.
pub fn demo_image() -> Vec<u8> {
    let lfanew = 0x80usize;
    let opt_size = PE32PLUS_FIXED_SIZE + 16 * DATA_DIRECTORY_SIZE;
    let sec_off = lfanew + 4 + COFF_HEADER_SIZE + opt_size;
    let headers = 0x400usize;
    let text_raw = 0x400usize;
    let reloc_raw = 0x600usize;
    let tls_raw = 0x800usize;
    let raw_size = 0x200usize;
    let mut file = vec![0u8; tls_raw + raw_size];

    file[0] = 0x4D;
    file[1] = 0x5A;
    put32(&mut file, 0x3C, lfanew as u32);
    put32(&mut file, lfanew, PE_SIGNATURE);
    let coff = lfanew + 4;
    put16(&mut file, coff, MACHINE_AMD64);
    put16(&mut file, coff + 2, 3);
    put16(&mut file, coff + 16, opt_size as u16);
    put16(&mut file, coff + 18, 0x0022);
    let opt = coff + COFF_HEADER_SIZE;
    put16(&mut file, opt, MAGIC_PE32_PLUS);
    put32(&mut file, opt + 16, DEMO_TEXT_RVA);
    put64(&mut file, opt + 24, DEMO_PREFERRED_BASE);
    put32(&mut file, opt + 32, 0x1000);
    put32(&mut file, opt + 36, 0x200);
    put32(&mut file, opt + 56, 0x4000);
    put32(&mut file, opt + 60, headers as u32);
    put16(&mut file, opt + 68, 2);
    put16(&mut file, opt + 70, 0x8160);
    put32(&mut file, opt + 108, 16);

    let reloc = reloc_bytes();
    put32(&mut file, opt + 112 + DIR_BASERELOC * 8, 0x2000);
    put32(&mut file, opt + 112 + DIR_BASERELOC * 8 + 4, reloc.len() as u32);
    put32(&mut file, opt + 112 + DIR_TLS * 8, 0x3100);
    put32(&mut file, opt + 112 + DIR_TLS * 8 + 4, 40);

    write_section(
        &mut file,
        sec_off,
        b".text",
        0x1000,
        text_raw,
        raw_size,
        SCN_CNT_CODE | SCN_MEM_EXECUTE | SCN_MEM_READ,
    );
    write_section(
        &mut file,
        sec_off + SECTION_HEADER_SIZE,
        b".reloc",
        0x2000,
        reloc_raw,
        raw_size,
        SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_DISCARDABLE,
    );
    write_section(
        &mut file,
        sec_off + 2 * SECTION_HEADER_SIZE,
        b".tls",
        0x3000,
        tls_raw,
        raw_size,
        SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE,
    );

    put64(&mut file, text_raw, DEMO_PREFERRED_BASE);
    put32(&mut file, text_raw + 8, 0x1000);
    put64(&mut file, text_raw + 0x10, 0x1122_3344_5566_7788);
    file[reloc_raw..reloc_raw + reloc.len()].copy_from_slice(&reloc);

    file[tls_raw..tls_raw + 4].copy_from_slice(b"TLS!");
    put64(&mut file, tls_raw + 0x20, DEMO_PREFERRED_BASE + DEMO_TEXT_RVA as u64);
    let dir = tls_raw + 0x100;
    put64(&mut file, dir, DEMO_PREFERRED_BASE + DEMO_TLS_RVA as u64);
    put64(&mut file, dir + 8, DEMO_PREFERRED_BASE + DEMO_TLS_RVA as u64 + 4);
    put64(&mut file, dir + 16, DEMO_PREFERRED_BASE + 0x3010);
    put64(&mut file, dir + 24, DEMO_PREFERRED_BASE + 0x3020);
    put32(&mut file, dir + 32, 8);
    file
}

fn reloc_bytes() -> Vec<u8> {
    let mut out = Vec::new();
    push_block(&mut out, 0x1000, &[(RELOC_DIR64, 0), (RELOC_HIGHLOW, 8), (RELOC_ABSOLUTE, 0x10)]);
    push_block(
        &mut out,
        0x3000,
        &[
            (RELOC_DIR64, 0x20),
            (RELOC_DIR64, 0x100),
            (RELOC_DIR64, 0x108),
            (RELOC_DIR64, 0x110),
            (RELOC_DIR64, 0x118),
        ],
    );
    out
}

fn push_block(out: &mut Vec<u8>, page: u32, entries: &[(u16, u16)]) {
    let mut words: Vec<u16> = entries.iter().map(|(kind, offset)| (kind << 12) | (offset & 0x0FFF)).collect();
    if words.len() % 2 == 1 {
        words.push(0);
    }
    let size = (8 + words.len() * 2) as u32;
    out.extend_from_slice(&page.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    for word in words {
        out.extend_from_slice(&word.to_le_bytes());
    }
}

fn write_section(file: &mut [u8], at: usize, name: &[u8], va: u32, raw: usize, raw_size: usize, chars: u32) {
    file[at..at + name.len()].copy_from_slice(name);
    put32(file, at + 8, raw_size as u32);
    put32(file, at + 12, va);
    put32(file, at + 16, raw_size as u32);
    put32(file, at + 20, raw as u32);
    put32(file, at + 36, chars);
}

fn put16(buf: &mut [u8], at: usize, value: u16) {
    buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(buf: &mut [u8], at: usize, value: u64) {
    buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebasing_applies_dir64_and_highlow_and_leaves_the_file_alone() {
        let file = demo_image();
        let original = file.clone();
        let delta = 0x0100_0000u64;
        let actual = DEMO_PREFERRED_BASE + delta;
        let mapped = load(&file, Some(actual)).unwrap();
        assert_eq!(file, original);
        assert!(!mapped.tls_callbacks_invoked);
        assert_eq!(mapped.relocs_applied, 7);
        assert_eq!(mapped.read_u64(DEMO_TEXT_RVA), Some(actual));
        assert_eq!(mapped.read_u32(DEMO_HIGHLOW_RVA), Some(0x1000 + delta as u32));
        assert_eq!(mapped.read_u64(DEMO_SENTINEL_RVA), Some(0x1122_3344_5566_7788));
        assert_eq!(mapped.tls_template[..4], *b"TLS!");
        assert_eq!(mapped.tls_template.len(), 12);
        assert_eq!(mapped.tls_callbacks, vec![actual + DEMO_TEXT_RVA as u64]);
        assert_eq!(mapped.read_u64(0x3020), Some(actual + DEMO_TEXT_RVA as u64));
        let text = mapped.pages.iter().find(|p| p.rva == DEMO_TEXT_RVA).unwrap();
        assert!(text.execute && text.read && !text.write);
        let tls = mapped.pages.iter().find(|p| p.rva == DEMO_TLS_RVA).unwrap();
        assert!(tls.read && tls.write && !tls.execute);
        assert!(mapped.warnings.is_empty(), "{:?}", mapped.warnings);
    }
}
