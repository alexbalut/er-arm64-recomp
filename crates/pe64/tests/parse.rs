use pe64::*;

/// Description of one synthetic section.
struct Sec {
    name: &'static str,
    vsize: u32,
    va: u32,
    raw_size: u32,
    raw_ptr: u32,
    chars: u32,
}

fn put16(b: &mut Vec<u8>, off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut Vec<u8>, off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut Vec<u8>, off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

const LFANEW: usize = 0x80;

/// Build a valid synthetic PE32+ image with a DOS stub, 16 data directories
/// and the given sections. Section raw data is appended as zero bytes.
fn build(opt_magic: u16, machine: u16, dirs: &[(u32, u32)], secs: &[Sec]) -> Vec<u8> {
    let opt_size = PE32PLUS_FIXED_SIZE + 16 * DATA_DIRECTORY_SIZE; // 240
    let sec_off = LFANEW + 4 + COFF_HEADER_SIZE + opt_size;
    let headers_end = sec_off + secs.len() * SECTION_HEADER_SIZE;
    let mut total = headers_end;
    for s in secs {
        total = total.max((s.raw_ptr + s.raw_size) as usize);
    }
    let mut b = vec![0u8; total.max(headers_end)];

    // DOS header
    put16(&mut b, 0, DOS_MAGIC);
    put32(&mut b, 0x3C, LFANEW as u32);
    b[0x40..0x4E].copy_from_slice(b"DOS stub......");

    // PE signature + COFF
    put32(&mut b, LFANEW, PE_SIGNATURE);
    let c = LFANEW + 4;
    put16(&mut b, c, machine);
    put16(&mut b, c + 2, secs.len() as u16);
    put32(&mut b, c + 4, 0x6500_0000);
    put16(&mut b, c + 16, opt_size as u16);
    put16(&mut b, c + 18, 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    // Optional header (PE32+)
    let o = c + COFF_HEADER_SIZE;
    put16(&mut b, o, opt_magic);
    b[o + 2] = 14;
    b[o + 3] = 0;
    put32(&mut b, o + 4, 0x1000); // SizeOfCode
    put32(&mut b, o + 8, 0x800);
    put32(&mut b, o + 16, 0x1010); // AddressOfEntryPoint
    put32(&mut b, o + 20, 0x1000); // BaseOfCode
    put64(&mut b, o + 24, 0x1_4000_0000); // ImageBase
    put32(&mut b, o + 32, 0x1000); // SectionAlignment
    put32(&mut b, o + 36, 0x200); // FileAlignment
    put16(&mut b, o + 40, 6);
    put16(&mut b, o + 48, 6);
    put32(&mut b, o + 56, 0x6000); // SizeOfImage
    put32(&mut b, o + 60, 0x400); // SizeOfHeaders
    put32(&mut b, o + 64, 0x1234_5678);
    put16(&mut b, o + 68, 2); // WINDOWS_GUI
    put16(&mut b, o + 70, 0x8160); // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE
    put64(&mut b, o + 72, 0x10_0000);
    put64(&mut b, o + 80, 0x1000);
    put64(&mut b, o + 88, 0x10_0000);
    put64(&mut b, o + 96, 0x1000);
    put32(&mut b, o + 108, 16);
    for (i, (rva, size)) in dirs.iter().enumerate().take(16) {
        let d = o + PE32PLUS_FIXED_SIZE + i * 8;
        put32(&mut b, d, *rva);
        put32(&mut b, d + 4, *size);
    }

    // Sections
    for (i, s) in secs.iter().enumerate() {
        let p = sec_off + i * SECTION_HEADER_SIZE;
        let n = s.name.as_bytes();
        b[p..p + n.len()].copy_from_slice(n);
        put32(&mut b, p + 8, s.vsize);
        put32(&mut b, p + 12, s.va);
        put32(&mut b, p + 16, s.raw_size);
        put32(&mut b, p + 20, s.raw_ptr);
        put32(&mut b, p + 36, s.chars);
    }
    b
}

fn default_sections() -> Vec<Sec> {
    vec![
        Sec { name: ".text", vsize: 0xF00, va: 0x1000, raw_size: 0x1000, raw_ptr: 0x400, chars: SCN_CNT_CODE | SCN_MEM_EXECUTE | SCN_MEM_READ },
        Sec { name: ".rdata", vsize: 0x700, va: 0x2000, raw_size: 0x800, raw_ptr: 0x1400, chars: SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ },
        Sec { name: ".data", vsize: 0x900, va: 0x3000, raw_size: 0x400, raw_ptr: 0x1C00, chars: SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE },
        Sec { name: ".pdata", vsize: 0x180, va: 0x4000, raw_size: 0x200, raw_ptr: 0x2000, chars: SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ },
    ]
}

fn default_dirs() -> Vec<(u32, u32)> {
    let mut d = vec![(0, 0); 16];
    d[DIR_IMPORT] = (0x2100, 0x78);
    d[DIR_EXCEPTION] = (0x4000, 0x180);
    d[DIR_BASERELOC] = (0x5000, 0x40);
    d[DIR_TLS] = (0x2200, 0x28);
    d[DIR_DEBUG] = (0x2300, 0x1C);
    d
}

fn good() -> Vec<u8> {
    build(MAGIC_PE32_PLUS, MACHINE_AMD64, &default_dirs(), &default_sections())
}

#[test]
fn parses_valid_synthetic_pe64() {
    let img = parse(&good()).expect("valid image");
    assert_eq!(img.e_lfanew, 0x80);
    assert_eq!(img.coff.machine, MACHINE_AMD64);
    assert_eq!(img.coff.machine_name(), "AMD64 / x86-64");
    assert_eq!(img.coff.number_of_sections, 4);
    assert_eq!(img.coff.time_date_stamp, 0x6500_0000);
    assert_eq!(img.coff.size_of_optional_header, 240);
    assert!(img.coff.characteristic_flags().contains(&"EXECUTABLE_IMAGE"));
    assert!(!img.coff.is_dll());

    let o = &img.optional;
    assert_eq!(o.magic, MAGIC_PE32_PLUS);
    assert_eq!(o.address_of_entry_point, 0x1010);
    assert_eq!(o.image_base, 0x1_4000_0000);
    assert_eq!(o.section_alignment, 0x1000);
    assert_eq!(o.file_alignment, 0x200);
    assert_eq!(o.subsystem, 2);
    assert_eq!(o.subsystem_name(), "WINDOWS_GUI");
    assert_eq!(o.size_of_stack_reserve, 0x10_0000);
    assert_eq!(o.checksum, 0x1234_5678);
    let dll = o.dll_characteristic_flags();
    assert!(dll.contains(&"DYNAMIC_BASE") && dll.contains(&"NX_COMPAT") && dll.contains(&"HIGH_ENTROPY_VA"));
    assert_eq!((o.major_linker_version, o.minor_linker_version), (14, 0));

    assert_eq!(o.data_directories.len(), 16);
    assert_eq!(o.directory(DIR_IMPORT), Some(DataDirectory { virtual_address: 0x2100, size: 0x78 }));
    assert_eq!(o.directory(DIR_EXCEPTION), Some(DataDirectory { virtual_address: 0x4000, size: 0x180 }));
    assert_eq!(o.directory(DIR_TLS), Some(DataDirectory { virtual_address: 0x2200, size: 0x28 }));
    assert_eq!(o.directory(DIR_DEBUG), Some(DataDirectory { virtual_address: 0x2300, size: 0x1C }));
    assert!(!o.directory(DIR_EXPORT).unwrap().is_present());
    assert!(o.directory(DIR_BASERELOC).unwrap().is_present());
    assert_eq!(o.directory(16), None);

    let names: Vec<String> = img.sections.iter().map(|s| s.name()).collect();
    assert_eq!(names, vec![".text", ".rdata", ".data", ".pdata"]);
    assert!(img.warnings.is_empty(), "{:?}", img.warnings);
}

#[test]
fn section_permissions_are_decoded() {
    let img = parse(&good()).unwrap();
    let perms: Vec<String> = img.sections.iter().map(|s| s.permissions()).collect();
    assert_eq!(perms, vec!["r-x", "r--", "rw-", "r--"]);
    let text = &img.sections[0];
    assert!(text.is_executable() && text.is_readable() && !text.is_writable());
    assert!(text.characteristic_flags().contains(&"CNT_CODE"));
    assert!(text.characteristic_flags().contains(&"MEM_EXECUTE"));
    assert_eq!(text.virtual_size, 0xF00);
    assert_eq!(text.pointer_to_raw_data, 0x400);
}

#[test]
fn rva_mapping_and_entry_section() {
    let img = parse(&good()).unwrap();
    assert_eq!(img.entry_section().map(|s| s.name()), Some(".text".to_string()));
    assert_eq!(img.rva_to_offset(0x1010), Some(0x410));
    assert_eq!(img.rva_to_offset(0x2000), Some(0x1400));
    assert_eq!(img.rva_to_offset(0x10), Some(0x10)); // in headers
    assert_eq!(img.rva_to_offset(0x9000), None);
    // .data: virtual size 0x900 > raw size 0x400, tail is zero-fill (BSS-like)
    assert_eq!(img.section_for_rva(0x3800).map(|s| s.name()), Some(".data".to_string()));
    assert_eq!(img.rva_to_offset(0x3800), None);
}

#[test]
fn rejects_empty_and_short_files() {
    assert!(matches!(parse(&[]), Err(PeError::Truncated { .. })));
    assert!(matches!(parse(&[0x4D, 0x5A, 0x90]), Err(PeError::Truncated { .. })));
}

#[test]
fn rejects_bad_dos_magic() {
    let mut b = good();
    b[0] = b'X';
    assert_eq!(parse(&b), Err(PeError::BadDosMagic(0x5A58)));
    let err = parse(&b).unwrap_err().to_string();
    assert!(err.contains("bad DOS magic"), "{err}");
}

#[test]
fn rejects_bad_pe_signature() {
    let mut b = good();
    b[LFANEW] = b'X';
    assert!(matches!(parse(&b), Err(PeError::BadPeSignature(_))));
}

#[test]
fn rejects_invalid_lfanew() {
    let mut b = good();
    put32(&mut b, 0x3C, 0x10); // inside DOS header
    assert_eq!(parse(&b), Err(PeError::InvalidLfanew(0x10)));
    put32(&mut b, 0x3C, 0x7FFF_FFFF); // way past EOF
    assert_eq!(parse(&b), Err(PeError::InvalidLfanew(0x7FFF_FFFF)));
    put32(&mut b, 0x3C, u32::MAX);
    assert_eq!(parse(&b), Err(PeError::InvalidLfanew(u32::MAX)));
}

#[test]
fn rejects_truncated_headers() {
    let b = good();
    // Cut inside the COFF header
    let cut = &b[..LFANEW + 4 + 10];
    assert!(matches!(parse(cut), Err(PeError::Truncated { .. })));
    // Cut inside the optional header
    let cut = &b[..LFANEW + 4 + COFF_HEADER_SIZE + 50];
    assert!(matches!(parse(cut), Err(PeError::Truncated { .. })));
    // Cut right after the signature
    let cut = &b[..LFANEW + 2];
    assert!(matches!(parse(cut), Err(PeError::Truncated { .. })));
}

#[test]
fn rejects_pe32_and_rom_images() {
    let b32 = build(MAGIC_PE32, MACHINE_I386, &default_dirs(), &default_sections());
    assert_eq!(parse(&b32), Err(PeError::Pe32NotSupported));
    let rom = build(MAGIC_ROM, MACHINE_AMD64, &default_dirs(), &default_sections());
    assert_eq!(parse(&rom), Err(PeError::RomImageNotSupported));
    let unk = build(0x1234, MACHINE_AMD64, &default_dirs(), &default_sections());
    assert_eq!(parse(&unk), Err(PeError::UnknownOptionalMagic(0x1234)));
}

#[test]
fn rejects_too_small_optional_header() {
    let mut b = good();
    put16(&mut b, LFANEW + 4 + 16, 100);
    assert_eq!(parse(&b), Err(PeError::OptionalHeaderTooSmall(100)));
}

#[test]
fn rejects_out_of_bounds_section_table() {
    let b = good();
    let sec_off = LFANEW + 4 + COFF_HEADER_SIZE + 240;
    // Cut so that only 2 of 4 section headers remain.
    let cut = &b[..sec_off + 2 * SECTION_HEADER_SIZE + 5];
    match parse(cut) {
        Err(PeError::Truncated { what, .. }) => assert_eq!(what, "section table"),
        other => panic!("expected truncated section table, got {other:?}"),
    }
    // Absurd section count.
    let mut b2 = good();
    put16(&mut b2, LFANEW + 4 + 2, 0xFFFF);
    assert_eq!(parse(&b2), Err(PeError::TooManySections(0xFFFF)));
}

#[test]
fn warns_on_non_amd64_machine() {
    let b = build(MAGIC_PE32_PLUS, MACHINE_ARM64, &default_dirs(), &default_sections());
    let img = parse(&b).unwrap();
    assert_eq!(img.warnings.len(), 1);
    assert!(img.warnings[0].contains("ARM64"));
}

#[test]
fn warns_when_section_raw_data_exceeds_file() {
    let mut secs = default_sections();
    secs[1].raw_size = 0x10_0000;
    let b = build(MAGIC_PE32_PLUS, MACHINE_AMD64, &default_dirs(), &secs);
    // build() grows the buffer to fit raw_ptr+raw_size; truncate it back.
    let b = &b[..b.len() - 0x1000];
    let img = parse(b).unwrap();
    assert!(img.warnings.iter().any(|w| w.contains(".rdata")), "{:?}", img.warnings);
}

#[test]
fn handles_fewer_than_16_data_directories() {
    let mut b = good();
    // Optional header holds only the fixed part + 4 directories (144 bytes), sections follow.
    let new_opt = PE32PLUS_FIXED_SIZE + 4 * 8;
    put16(&mut b, LFANEW + 4 + 16, new_opt as u16);
    put32(&mut b, LFANEW + 4 + COFF_HEADER_SIZE + 108, 4);
    // Section table now starts earlier; the old bytes are whatever, but 0 sections avoids garbage.
    put16(&mut b, LFANEW + 4 + 2, 0);
    let img = parse(&b).unwrap();
    assert_eq!(img.optional.data_directories.len(), 4);
    assert!(img.sections.is_empty());
}

#[test]
fn warns_when_rva_count_exceeds_header_space() {
    let mut b = good();
    put32(&mut b, LFANEW + 4 + COFF_HEADER_SIZE + 108, 0xFFFF_FFFF);
    let img = parse(&b).unwrap();
    assert_eq!(img.optional.data_directories.len(), 16);
    assert!(img.warnings.iter().any(|w| w.contains("NumberOfRvaAndSizes")));
    assert_eq!(img.sections.len(), 4);
}

#[test]
fn json_output_contains_expected_fields() {
    let img = parse(&good()).unwrap();
    let j = img.to_json();
    for needle in [
        "\"format\": \"PE32+\"",
        "\"machine_name\": \"AMD64 / x86-64\"",
        "\"address_of_entry_point\": 4112",
        "\"image_base\": 5368709120",
        "\"name\": \"Exception\", \"virtual_address\": 16384, \"size\": 384",
        "\"name\": \"Import\", \"virtual_address\": 8448, \"size\": 120",
        "\"name\": \".text\"",
        "\"permissions\": \"r-x\"",
        "\"permissions\": \"rw-\"",
        "\"subsystem_name\": \"WINDOWS_GUI\"",
        "\"warnings\": []",
    ] {
        assert!(j.contains(needle), "missing {needle} in:\n{j}");
    }
    assert!(j.starts_with("{\n"));
    assert!(j.ends_with("}\n"));
    // Balanced braces/brackets ( crude structural check ).
    let count = |c: char| j.chars().filter(|&x| x == c).count();
    assert_eq!(count('{'), count('}'));
    assert_eq!(count('['), count(']'));
    assert_eq!(j.matches("\"index\":").count(), 16);
}

#[test]
fn json_escapes_section_names() {
    let mut secs = default_sections();
    secs[0].name = "a\"b\\c";
    let b = build(MAGIC_PE32_PLUS, MACHINE_AMD64, &default_dirs(), &secs);
    let j = parse(&b).unwrap().to_json();
    assert!(j.contains(r#""name": "a\"b\\c""#), "{j}");
}

#[test]
fn eight_char_section_name_without_nul() {
    let mut secs = default_sections();
    secs[0].name = "12345678";
    let b = build(MAGIC_PE32_PLUS, MACHINE_AMD64, &default_dirs(), &secs);
    let img = parse(&b).unwrap();
    assert_eq!(img.sections[0].name(), "12345678");
}

#[test]
fn parse_file_roundtrip_and_missing_file() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("pe64-test-{}.bin", std::process::id()));
    std::fs::write(&path, good()).unwrap();
    let img = parse_file(&path).unwrap().unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(img.sections.len(), 4);
    assert!(parse_file(&dir.join("pe64-definitely-missing.bin")).is_err());
}
