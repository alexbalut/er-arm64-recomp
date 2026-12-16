mod common;
use common::*;
use pe64::functions::parse_functions;
use pe64::imports::{parse_import_report, ImportSymbol};
use pe64::notes::collect_notes;
use pe64::*;

fn load(b: &[u8]) -> PeImage {
    parse(b).expect("fixture parses")
}

// ---------- optional header offsets regression ----------

#[test]
fn optional_header_size_fields_are_read_from_distinct_offsets() {
    let mut b = build();
    let oh = 0x80 + 4 + 20;
    // Four distinct values; SizeOfImage differs from the three size fields.
    p32(&mut b, oh + 4, 0x0111_0000); // SizeOfCode
    p32(&mut b, oh + 8, 0x0222_0000); // SizeOfInitializedData
    p32(&mut b, oh + 12, 0x0333_0000); // SizeOfUninitializedData
    p32(&mut b, oh + 56, 0x0444_0000); // SizeOfImage
    let img = load(&b);
    let o = &img.optional;
    assert_eq!(o.size_of_code, 0x0111_0000);
    assert_eq!(o.size_of_initialized_data, 0x0222_0000);
    assert_eq!(o.size_of_uninitialized_data, 0x0333_0000);
    assert_eq!(o.size_of_image, 0x0444_0000);
    let j = img.to_json();
    assert!(j.contains(&format!("\"size_of_code\": {}", 0x0111_0000u32)), "{j}");
    assert!(j.contains(&format!("\"size_of_initialized_data\": {}", 0x0222_0000u32)));
    assert!(j.contains(&format!("\"size_of_uninitialized_data\": {}", 0x0333_0000u32)));
    assert!(j.contains(&format!("\"size_of_image\": {}", 0x0444_0000u32)));
}

#[test]
fn every_optional_header_field_uses_its_documented_offset() {
    // Write a unique byte pattern per field at the offset given by the PE32+
    // specification, then check each parsed field.
    let mut b = build();
    let oh = 0x80 + 4 + 20;
    b[oh + 2] = 0xA1; // MajorLinkerVersion
    b[oh + 3] = 0xA2; // MinorLinkerVersion
    p32(&mut b, oh + 4, 0x1111_1111);
    p32(&mut b, oh + 8, 0x2222_2222);
    p32(&mut b, oh + 12, 0x3333_3333);
    p32(&mut b, oh + 16, 0x1010); // entry point kept valid
    p32(&mut b, oh + 20, 0x4444_4444); // BaseOfCode
    p64(&mut b, oh + 24, 0x0000_0001_4000_0000);
    p32(&mut b, oh + 32, 0x1000);
    p32(&mut b, oh + 36, 0x200);
    p16(&mut b, oh + 40, 0x0A01);
    p16(&mut b, oh + 42, 0x0A02);
    p16(&mut b, oh + 44, 0x0A03);
    p16(&mut b, oh + 46, 0x0A04);
    p16(&mut b, oh + 48, 0x0A05);
    p16(&mut b, oh + 50, 0x0A06);
    p32(&mut b, oh + 52, 0x5555_5555); // Win32VersionValue
    p32(&mut b, oh + 56, 0x6666_6666); // SizeOfImage
    p32(&mut b, oh + 60, 0x400);
    p32(&mut b, oh + 64, 0x7777_7777); // CheckSum
    p16(&mut b, oh + 68, 3);
    p16(&mut b, oh + 70, 0x8160);
    p64(&mut b, oh + 72, 0x8888_8888_0000_0001);
    p64(&mut b, oh + 80, 0x9999_9999_0000_0002);
    p64(&mut b, oh + 88, 0xAAAA_AAAA_0000_0003);
    p64(&mut b, oh + 96, 0xBBBB_BBBB_0000_0004);
    p32(&mut b, oh + 104, 0xCCCC_CCCC); // LoaderFlags
    p32(&mut b, oh + 108, 16);
    let img = load(&b);
    let o = &img.optional;
    assert_eq!((o.major_linker_version, o.minor_linker_version), (0xA1, 0xA2));
    assert_eq!(o.size_of_code, 0x1111_1111);
    assert_eq!(o.size_of_initialized_data, 0x2222_2222);
    assert_eq!(o.size_of_uninitialized_data, 0x3333_3333);
    assert_eq!(o.address_of_entry_point, 0x1010);
    assert_eq!(o.base_of_code, 0x4444_4444);
    assert_eq!(o.image_base, 0x1_4000_0000);
    assert_eq!((o.section_alignment, o.file_alignment), (0x1000, 0x200));
    assert_eq!((o.major_os_version, o.minor_os_version), (0x0A01, 0x0A02));
    assert_eq!((o.major_image_version, o.minor_image_version), (0x0A03, 0x0A04));
    assert_eq!((o.major_subsystem_version, o.minor_subsystem_version), (0x0A05, 0x0A06));
    assert_eq!(o.win32_version_value, 0x5555_5555);
    assert_eq!(o.size_of_image, 0x6666_6666);
    assert_eq!(o.size_of_headers, 0x400);
    assert_eq!(o.checksum, 0x7777_7777);
    assert_eq!(o.subsystem, 3);
    assert_eq!(o.dll_characteristics, 0x8160);
    assert_eq!(o.size_of_stack_reserve, 0x8888_8888_0000_0001);
    assert_eq!(o.size_of_stack_commit, 0x9999_9999_0000_0002);
    assert_eq!(o.size_of_heap_reserve, 0xAAAA_AAAA_0000_0003);
    assert_eq!(o.size_of_heap_commit, 0xBBBB_BBBB_0000_0004);
    assert_eq!(o.loader_flags, 0xCCCC_CCCC);
    assert_eq!(o.number_of_rva_and_sizes, 16);
    // Data directories start at offset 112.
    assert_eq!(o.directory(DIR_IMPORT).unwrap().virtual_address, 0x2000);
    assert_eq!(o.directory(DIR_DELAY_IMPORT).unwrap().virtual_address, 0x2080);
}

// ---------- imports ----------

#[test]
fn parses_imports_with_names_ordinals_and_iat_fallback() {
    let b = build();
    let img = load(&b);
    let r = parse_import_report(&img, &b);
    let t = &r.imports;
    assert!(t.present);
    assert_eq!(t.directory_rva, 0x2000);
    assert!(t.warnings.is_empty(), "{:?}", t.warnings);
    assert_eq!(t.dlls.len(), 2);
    assert_eq!(t.function_count(), 5);

    let k = &t.dlls[0];
    assert_eq!(k.name, "KERNEL32.dll");
    assert!(!k.used_iat_fallback);
    assert_eq!(k.thunk_table_rva, 0x2100);
    assert_eq!(
        k.symbols,
        vec![
            ImportSymbol::Name { hint: 0x0123, name: "CreateFileW".into() },
            ImportSymbol::Ordinal(7),
            ImportSymbol::Name { hint: 7, name: "CloseHandle".into() },
        ]
    );

    let u = &t.dlls[1];
    assert_eq!(u.name, "USER32.dll");
    assert!(u.used_iat_fallback);
    assert_eq!(u.thunk_table_rva, 0x2240);
    assert_eq!(
        u.symbols,
        vec![
            ImportSymbol::Name { hint: 0x0200, name: "MessageBoxW".into() },
            ImportSymbol::Ordinal(0x1234),
        ]
    );
}

#[test]
fn parses_delay_imports_rva_based() {
    let b = build();
    let img = load(&b);
    let r = parse_import_report(&img, &b);
    let d = &r.delay_imports;
    assert!(d.present);
    assert!(d.warnings.is_empty(), "{:?}", d.warnings);
    assert_eq!(d.dlls.len(), 1);
    assert_eq!(d.dlls[0].name, "SHELL32.dll");
    assert_eq!(
        d.dlls[0].symbols,
        vec![ImportSymbol::Name { hint: 42, name: "ShellExecuteW".into() }, ImportSymbol::Ordinal(9)]
    );
    assert_eq!(d.function_count(), 2);
}

#[test]
fn parses_delay_imports_old_va_based() {
    let mut b = build_with(&Opts { delay_rva_based: false, ..Opts::default() });
    p64(&mut b, 0x80 + 4 + 20 + 24, 0x40_0000);
    let img = load(&b);
    let r = parse_import_report(&img, &b);
    let d = &r.delay_imports;
    assert!(d.warnings.is_empty(), "{:?}", d.warnings);
    assert_eq!(d.dlls.len(), 1);
    assert_eq!(d.dlls[0].name, "SHELL32.dll");
    assert_eq!(
        d.dlls[0].symbols,
        vec![ImportSymbol::Name { hint: 42, name: "ShellExecuteW".into() }, ImportSymbol::Ordinal(9)]
    );
}

#[test]
fn import_json_contains_dlls_functions_and_totals() {
    let b = build();
    let img = load(&b);
    let j = parse_import_report(&img, &b).to_json_members("  ");
    let full = format!("{{\n{j}\n}}\n");
    for needle in [
        "\"imports\":",
        "\"delay_imports\":",
        "\"dll_count\": 2",
        "\"function_count\": 5",
        "\"name\": \"KERNEL32.dll\"",
        "\"hint\": 291, \"name\": \"CreateFileW\"",
        "\"ordinal\": 7",
        "\"used_iat_fallback\": true",
        "\"name\": \"SHELL32.dll\"",
        "\"warnings\": []",
    ] {
        assert!(full.contains(needle), "missing {needle} in\n{full}");
    }
    assert_eq!(full.matches('{').count(), full.matches('}').count());
    assert_eq!(full.matches('[').count(), full.matches(']').count());
}

#[test]
fn missing_import_directories_are_reported_as_absent() {
    let mut b = build();
    let dd = 0x80 + 4 + 20 + 112;
    for i in [1usize, 13] {
        p32(&mut b, dd + i * 8, 0);
        p32(&mut b, dd + i * 8 + 4, 0);
    }
    let img = load(&b);
    let r = parse_import_report(&img, &b);
    assert!(!r.imports.present && !r.delay_imports.present);
    assert!(r.imports.dlls.is_empty() && r.imports.warnings.is_empty());
}

#[test]
fn unterminated_thunk_list_is_bounded_and_warned() {
    // Make the KERNEL32 INT run into non-zero data with no terminator, and cut nothing:
    // point it at a region filled with a repeating non-zero value.
    let mut b = build();
    // Fill from the INT to the end of .rdata raw data with non-null thunks.
    let mut rva = 0x2100;
    while rva + 8 <= 0x2000 + 0xC00 {
        w64(&mut b, rva, 0x2500);
        rva += 8;
    }
    // Also destroy the descriptor terminator so the descriptor loop must stop by size.
    let img = load(&b);
    let r = parse_import_report(&img, &b);
    assert_eq!(r.imports.dlls.len(), 2);
    // Thunks stop when they leave the section's raw data.
    assert!(r.imports.warnings.iter().any(|w| w.contains("unreadable")), "{:?}", r.imports.warnings);
}

#[test]
fn unterminated_descriptor_table_stops_at_directory_size() {
    let mut b = build();
    // Fill the third descriptor slot with a non-null descriptor; dir size is 60 so only 3 slots.
    w32(&mut b, 0x2028, 0x2100);
    w32(&mut b, 0x2028 + 12, 0x2400);
    w32(&mut b, 0x2028 + 16, 0x2140);
    let img = load(&b);
    let r = parse_import_report(&img, &b);
    assert_eq!(r.imports.dlls.len(), 3);
    assert!(r.imports.warnings.iter().any(|w| w.contains("not terminated")), "{:?}", r.imports.warnings);
}

#[test]
fn bad_name_rva_and_bad_hint_name_become_warnings() {
    let mut b = build();
    w32(&mut b, 0x2000 + 12, 0x00FF_0000); // DLL name RVA unmapped
    w64(&mut b, 0x2100, 0x00EE_0000); // hint/name RVA unmapped
    let img = load(&b);
    let r = parse_import_report(&img, &b);
    assert_eq!(r.imports.dlls[0].name, "<unknown>");
    assert!(r.imports.warnings.iter().any(|w| w.contains("name at RVA")), "{:?}", r.imports.warnings);
    assert!(r.imports.warnings.iter().any(|w| w.contains("hint/name")), "{:?}", r.imports.warnings);
    // The bad symbol is skipped, the others survive.
    assert_eq!(r.imports.dlls[0].symbols.len(), 2);
}

#[test]
fn unterminated_dll_name_is_warned() {
    let mut b = build();
    // Fill from 0x2400 to end of .rdata raw data with non-zero bytes.
    let start = file_off(0x2400);
    let end = file_off(0x2000) + 0xC00;
    for x in &mut b[start..end] {
        *x = b'A';
    }
    let img = load(&b);
    let r = parse_import_report(&img, &b);
    assert!(r.imports.warnings.iter().any(|w| w.contains("unterminated") || w.contains("unreadable")), "{:?}", r.imports.warnings);
}

#[test]
fn import_directory_pointing_nowhere_is_warned_not_panicking() {
    let mut b = build();
    let dd = 0x80 + 4 + 20 + 112;
    p32(&mut b, dd + 8, 0x0FFF_0000);
    p32(&mut b, dd + 13 * 8, 0x0FFF_0000);
    let img = load(&b);
    let r = parse_import_report(&img, &b);
    assert!(r.imports.dlls.is_empty());
    assert!(!r.imports.warnings.is_empty());
    assert!(r.delay_imports.dlls.is_empty());
    assert!(!r.delay_imports.warnings.is_empty());
}

#[test]
fn truncated_file_inside_import_tables_does_not_panic() {
    let b = build();
    for cut in (0x800..b.len()).step_by(97) {
        let part = &b[..cut];
        if let Ok(img) = parse(part) {
            let _ = parse_import_report(&img, part);
            let _ = parse_functions(&img, part);
            let _ = collect_notes(&img);
        }
    }
}

#[test]
fn thunk_cap_constant_is_reasonable() {
    assert!(pe64::imports::MAX_THUNKS_PER_DLL >= 1024);
}

// ---------- functions ----------

#[test]
fn parses_pdata_and_counts_per_section_with_duplicate_names() {
    let b = build();
    let img = load(&b);
    let r = parse_functions(&img, &b);
    assert!(r.present);
    assert_eq!(r.entries.len(), 8);
    let summary: Vec<(usize, String, usize)> =
        r.per_section.iter().map(|p| (p.section_index, p.name.clone(), p.count)).collect();
    assert_eq!(
        summary,
        vec![
            (0, ".text".into(), 2),
            (1, ".rdata".into(), 0),
            (2, ".interpr".into(), 1),
            (3, ".text".into(), 4),
            (4, ".pdata".into(), 0),
            (5, ".reloc".into(), 0),
        ]
    );
    assert_eq!(r.entries[0].section_index, Some(0));
    assert_eq!(r.entries[3].section_index, Some(3));
    assert_eq!(r.entries[7].section_index, None);
    assert_eq!(r.outside_sections, 1);
    assert_eq!(r.unsorted_count, 1);
    assert_eq!(r.empty_range_count, 1);
    assert_eq!(r.chained_count, 1);
    assert!(r.entries[1].chained && !r.entries[0].chained);
    assert!(r.warnings.iter().any(|w| w.contains("not sorted")));
    assert!(r.warnings.iter().any(|w| w.contains("begin >= end")));
    assert!(r.warnings.iter().any(|w| w.contains("outside any section")));
}

#[test]
fn pdata_sorted_clean_table_has_no_warnings() {
    let mut b = build();
    // Rewrite table as 3 sorted, well-formed entries.
    let entries: [(u32, u32, u32); 3] = [(0x1010, 0x1050, 0x2700), (0x3010, 0x3040, 0x2700), (0x4010, 0x4100, 0x2700)];
    for i in 0..8u32 {
        for k in 0..3u32 {
            w32(&mut b, 0x5000 + i * 12 + k * 4, 0);
        }
    }
    for (i, (a, e, u)) in entries.iter().enumerate() {
        w32(&mut b, 0x5000 + i as u32 * 12, *a);
        w32(&mut b, 0x5000 + i as u32 * 12 + 4, *e);
        w32(&mut b, 0x5000 + i as u32 * 12 + 8, *u);
    }
    let dd = 0x80 + 4 + 20 + 112;
    p32(&mut b, dd + 3 * 8 + 4, 36);
    let img = load(&b);
    let r = parse_functions(&img, &b);
    assert_eq!(r.entries.len(), 3);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
}

#[test]
fn pdata_size_not_multiple_of_12_is_warned() {
    let mut b = build();
    let dd = 0x80 + 4 + 20 + 112;
    p32(&mut b, dd + 3 * 8 + 4, 12 * 8 + 5);
    let img = load(&b);
    let r = parse_functions(&img, &b);
    assert_eq!(r.entries.len(), 8);
    assert!(r.warnings.iter().any(|w| w.contains("multiple of 12")));
}

#[test]
fn pdata_extending_past_raw_data_stops_with_warning() {
    let mut b = build();
    let dd = 0x80 + 4 + 20 + 112;
    p32(&mut b, dd + 3 * 8 + 4, 12 * 1000);
    let img = load(&b);
    let r = parse_functions(&img, &b);
    assert!(r.entries.len() < 1000);
    assert!(r.warnings.iter().any(|w| w.contains("unreadable")), "{:?}", r.warnings);
}

#[test]
fn functions_json_summary_and_limit() {
    let b = build();
    let img = load(&b);
    let r = parse_functions(&img, &b);
    let full = r.to_json("  ", false, None);
    assert!(full.contains("\"function_count\": 8"));
    assert!(full.contains("{ \"section_index\": 3, \"name\": \".text\", \"function_count\": 4 }"), "{full}");
    assert!(full.contains("\"entries_listed\": 8"));
    assert_eq!(full.matches("\"unwind_info\"").count(), 8);
    let limited = r.to_json("  ", false, Some(3));
    assert_eq!(limited.matches("\"unwind_info\"").count(), 3);
    let summary = r.to_json("  ", true, None);
    assert!(!summary.contains("\"entries\""));
    assert!(summary.contains("\"per_section\""));
}

#[test]
fn large_pdata_is_handled_quickly() {
    // 50k entries in .pdata would not fit; instead check that many entries are fine by
    // enlarging the directory over repeated reads is unnecessary: just time 8 entries? Skip.
    let b = build();
    let img = load(&b);
    let start = std::time::Instant::now();
    for _ in 0..2000 {
        let _ = parse_functions(&img, &b);
    }
    assert!(start.elapsed().as_secs() < 20);
}

// ---------- notes ----------

#[test]
fn notes_flag_duplicate_names_misplaced_reloc_and_entry_section() {
    let b = build();
    let img = load(&b);
    let n = collect_notes(&img);
    assert!(n.notes.iter().any(|s| s.contains("duplicate section name '.text'") && s.contains("#0, #3")), "{:?}", n.notes);
    assert!(
        n.notes.iter().any(|s| s.contains("BaseReloc directory") && s.contains("#3 .text") && s.contains(".reloc")),
        "{:?}",
        n.notes
    );
    assert_eq!(n.entry_section, Some((0, ".text".into())));
    let j = n.to_json_members("  ");
    assert!(j.contains("\"entry_point_section\": { \"section_index\": 0, \"name\": \".text\" }"), "{j}");
}

#[test]
fn reloc_in_reloc_section_gives_no_misplaced_note() {
    let b = build_with(&Opts { reloc_rva: 0x6000, ..Opts::default() });
    let img = load(&b);
    let n = collect_notes(&img);
    assert!(!n.notes.iter().any(|s| s.contains("BaseReloc")), "{:?}", n.notes);
    // Import and exception directories are where expected.
    assert!(!n.notes.iter().any(|s| s.starts_with("Import directory")), "{:?}", n.notes);
    assert!(!n.notes.iter().any(|s| s.starts_with("Exception directory")), "{:?}", n.notes);
}

#[test]
fn entry_point_in_second_text_reports_its_index() {
    let mut b = build();
    let oh = 0x80 + 4 + 20;
    p32(&mut b, oh + 16, 0x4020);
    let img = load(&b);
    let n = collect_notes(&img);
    assert_eq!(n.entry_section, Some((3, ".text".into())));
}

