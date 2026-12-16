#[path = "common/rich.rs"]
mod rich;
use pe64::*;
use rich::*;

fn img_of(b: &[u8]) -> PeImage { parse(b).expect("parse") }

#[test]
fn certificate_directory_is_a_file_offset() {
    let b = build();
    let img = img_of(&b);
    let d = img.optional.directory(DIR_CERTIFICATE).unwrap();
    assert_eq!(d.virtual_address as usize + d.size as usize, b.len());
    let j = img.to_json();
    assert!(j.contains("\"name\": \"Certificate\", \"file_offset\": 14336, \"size\": 64, \"within_file\": true, \"ends_at_eof\": true"), "{j}");
    assert!(!j.contains("\"name\": \"Certificate\", \"virtual_address\""));
    let notes = notes::collect_notes(&img);
    assert!(!notes.notes.iter().any(|n| n.contains("Certificate")), "{:?}", notes.notes);
}

#[test]
fn certificate_past_eof_is_flagged_in_json() {
    let mut b = build();
    let dd = 0x80 + 4 + 20 + 112;
    p32(&mut b, dd + 4 * 8 + 4, 0x1000);
    let j = img_of(&b).to_json();
    assert!(j.contains("\"within_file\": false, \"ends_at_eof\": false"), "{j}");
}

#[test]
fn exports_names_ordinals_forwarders() {
    let b = build();
    let img = img_of(&b);
    let r = meta::parse_exports(&img, &b);
    assert!(r.present);
    assert_eq!(r.dll_name.as_deref(), Some("fixture.dll"));
    assert_eq!(r.ordinal_base, 1);
    assert_eq!(r.entries.len(), 3);
    assert_eq!(r.entries[0].names, vec!["ExportedOne".to_string()]);
    assert_eq!(r.entries[0].ordinal, 1);
    assert_eq!(r.entries[0].rva, 0x1100);
    assert_eq!(r.entries[1].forwarder.as_deref(), Some("OTHERDLL.Func"));
    assert!(r.entries[2].names.is_empty());
    assert_eq!(r.forwarder_count, 1);
    assert_eq!(r.named_count, 2);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
}

#[test]
fn relocations_types_and_targets() {
    let b = build();
    let img = img_of(&b);
    let r = meta::parse_relocs(&img, &b);
    assert!(r.present);
    assert_eq!(r.block_count, 2);
    assert_eq!(r.entry_count, 6);
    assert_eq!(r.type_counts[10], 3); // DIR64
    assert_eq!(r.type_counts[3], 2); // HIGHLOW
    assert_eq!(r.type_counts[0], 1); // ABSOLUTE
    assert_eq!(r.directory_section.map(|i| img.sections[i].name()), Some(".reloc".to_string()));
    // fixups: page 0x1000 -> section 0 twice (DIR64) + once HIGHLOW = 3; page 0x2000 -> .rdata twice
    assert_eq!(r.per_section[0], 3);
    assert_eq!(r.per_section[1], 2);
    assert_eq!(r.outside_sections, 0);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
}

#[test]
fn reloc_bad_block_size_is_warned() {
    let mut b = build();
    w32(&mut b, 0x6004, 4);
    let img = img_of(&b);
    let r = meta::parse_relocs(&img, &b);
    assert!(r.warnings.iter().any(|w| w.contains("invalid SizeOfBlock")), "{:?}", r.warnings);
}

#[test]
fn tls_callbacks() {
    let b = build();
    let img = img_of(&b);
    let r = meta::parse_tls(&img, &b);
    assert!(r.present);
    assert_eq!(r.raw_data_start_va, IMAGE_BASE + 0x2400);
    assert_eq!(r.callbacks_va, IMAGE_BASE + 0x2B00);
    assert_eq!(r.callbacks.len(), 2);
    assert_eq!(r.callbacks[0].rva, Some(0x1000));
    assert_eq!(r.callbacks[0].section_index, Some(0));
    assert_eq!(r.callbacks[1].rva, Some(0x4000));
    assert_eq!(r.callbacks[1].section_index, Some(3));
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
}

#[test]
fn tls_unterminated_callbacks_stop_at_section_end() {
    let mut b = build();
    for i in 0..0x100u32 { w64(&mut b, 0x2B00 + i * 8, IMAGE_BASE + 0x1000); }
    let img = img_of(&b);
    let r = meta::parse_tls(&img, &b);
    assert!(r.callbacks.len() <= 1024);
    assert!(!r.warnings.is_empty());
}

#[test]
fn debug_entries_and_codeview() {
    let b = build();
    let img = img_of(&b);
    let r = meta::parse_debug(&img, &b);
    assert_eq!(r.entries.len(), 3);
    assert_eq!(r.entries[0].type_name, "CODEVIEW");
    assert_eq!(r.entries[1].type_name, "POGO");
    assert_eq!(r.entries[2].type_name, "REPRO");
    let cv = r.entries[0].codeview.as_ref().expect("rsds");
    assert_eq!(cv.guid, "12345678-9ABC-DEF0-1122-334455667788");
    assert_eq!(cv.age, 3);
    assert_eq!(cv.pdb_path, "C:\\build\\fixture.pdb");
    assert_eq!(meta::debug_type_name(12), "VC_FEATURE");
    assert_eq!(meta::debug_type_name(20), "EX_DLLCHARACTERISTICS");
}

#[test]
fn debug_bad_pointer_is_warned() {
    let mut b = build();
    w32(&mut b, 0x2800 + 24, 0x7FFF_0000);
    let img = img_of(&b);
    let r = meta::parse_debug(&img, &b);
    assert!(r.entries[0].codeview.is_none());
    assert!(!r.warnings.is_empty());
}

#[test]
fn version_resource_strings() {
    let b = build();
    let img = img_of(&b);
    let r = meta::parse_version(&img, &b);
    assert!(r.present && r.found, "{:?}", r);
    assert_eq!(r.fixed_file_version.as_deref(), Some("1.2.3.4"));
    assert_eq!(r.fixed_product_version.as_deref(), Some("5.6.7.8"));
    let get = |k: &str| r.strings.iter().find(|(a, _)| a == k).map(|(_, v)| v.clone());
    assert_eq!(get("CompanyName").as_deref(), Some("Example Corp"));
    assert_eq!(get("FileDescription").as_deref(), Some("Synthetic Fixture"));
    assert_eq!(get("FileVersion").as_deref(), Some("1.2.3.4"));
    assert_eq!(get("ProductVersion").as_deref(), Some("5.6.7.8"));
    assert_eq!(get("ProductName").as_deref(), Some("Fixture Product"));
    assert_eq!(get("OriginalFilename").as_deref(), Some("fixture.exe"));
    assert_eq!(get("InternalName").as_deref(), Some("fixture"));
    assert_eq!(get("Comments"), None);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
}

#[test]
fn version_resource_truncated_does_not_panic() {
    let b = build();
    for cut in (0x2400..b.len()).step_by(53) {
        let part = &b[..cut];
        if let Ok(img) = parse(part) {
            let _ = meta::parse_version(&img, part);
            let _ = meta::parse_exports(&img, part);
            let _ = meta::parse_relocs(&img, part);
            let _ = meta::parse_tls(&img, part);
            let _ = meta::parse_debug(&img, part);
            let _ = xrefs::scan_xrefs(&img, part, &xrefs::XrefOptions::default());
            let _ = entropy::section_entropies(&img, part);
        }
    }
}

#[test]
fn entropy_basic_properties() {
    assert_eq!(entropy::shannon(&[]), 0.0);
    assert_eq!(entropy::shannon(&[7u8; 1000]), 0.0);
    let all: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
    assert!((entropy::shannon(&all) - 8.0).abs() < 1e-9);
    let b = build();
    let img = img_of(&b);
    let rows = entropy::section_entropies(&img, &b);
    assert_eq!(rows.len(), 6);
    assert!(rows[0].executable && rows[0].blocks.is_some());
    assert!(!rows[1].executable && rows[1].blocks.is_none());
}

fn pair<'a>(r: &'a xrefs::XrefReport, f: usize, t: usize) -> Option<&'a xrefs::PairCount> {
    r.pairs.iter().find(|p| p.from == f && p.to == t)
}

#[test]
fn xrefs_counts_edges_between_sections() {
    let b = build();
    let img = img_of(&b);
    let r = xrefs::scan_xrefs(&img, &b, &xrefs::XrefOptions::default());
    let p = pair(&r, 0, 3).expect("edge #0 -> #3");
    assert_eq!((p.calls, p.jumps), (3, 1));
    let back = pair(&r, 3, 0).expect("edge #3 -> #0");
    assert_eq!(back.calls, 1);
    assert_eq!(r.target_non_exec[0], 1);
    assert_eq!(r.target_outside_image[0], 1);
    assert_eq!(r.indirect.call_sites, 1);
    assert_eq!(r.indirect.jmp_sites, 1);
    assert_eq!(r.indirect.resolved_targets, 1);
    assert_eq!(r.indirect.import_slots, 1);
    // default detail: largest exec section (#0) -> other exec sections (#3)
    assert_eq!(r.details.len(), 1);
    let d = &r.details[0];
    assert_eq!((d.from, d.to), (0, 3));
    assert_eq!(d.sites, 4);
    assert_eq!(d.distinct_targets, 2);
    assert_eq!(d.sites_in_known_function, 4);
    // top source: function 0x1000 has 3 sites, 0x1040 has 1
    assert_eq!(d.top_sources[0].begin, 0x1000);
    assert_eq!(d.top_sources[0].sites, 3);
    assert_eq!(d.top_sources[1].begin, 0x1040);
    assert_eq!(d.top_sources[1].sites, 1);
}

#[test]
fn xrefs_plausible_filter_and_top_and_pair_selection() {
    let b = build();
    let img = img_of(&b);
    let opts = xrefs::XrefOptions { plausible: true, top: 1, detail_from: Some(0), detail_to: Some(3), ..Default::default() };
    let r = xrefs::scan_xrefs(&img, &b, &opts);
    let d = &r.details[0];
    // 3 of 4 sites target 0x4000 which is a function start; 0x4010 is not
    assert_eq!(d.plausible_sites, 3);
    assert_eq!(d.top_sources.len(), 1);
    let p = pair(&r, 0, 3).unwrap();
    assert_eq!(p.plausible, 3);
}

#[test]
fn xrefs_pdata_only_mode() {
    let mut b = build();
    // put an E8 outside any pdata range (after 0x1080) targeting 0x4000
    let o = fo(0x1500);
    b[o] = 0xE8;
    let rel = 0x4000i64 - (0x1500 + 5);
    b[o + 1..o + 5].copy_from_slice(&(rel as i32).to_le_bytes());
    let img = img_of(&b);
    let all = xrefs::scan_xrefs(&img, &b, &xrefs::XrefOptions::default());
    let po = xrefs::scan_xrefs(&img, &b, &xrefs::XrefOptions { mode: xrefs::ScanMode::PdataOnly, ..Default::default() });
    let a = pair(&all, 0, 3).unwrap();
    let p = pair(&po, 0, 3).unwrap();
    assert_eq!(a.calls + a.jumps, 5);
    assert_eq!(p.calls + p.jumps, 4);
    assert!(po.mode.contains(".pdata"));
}

#[test]
fn xrefs_invalid_detail_indices_warn() {
    let b = build();
    let img = img_of(&b);
    let r = xrefs::scan_xrefs(&img, &b, &xrefs::XrefOptions { detail_from: Some(99), ..Default::default() });
    assert!(r.warnings.iter().any(|w| w.contains("--xrefs-from")));
    assert!(r.details.is_empty());
}

#[test]
fn sha256_of_sections_is_stable() {
    let b = build();
    let img = img_of(&b);
    let raw = entropy::section_raw(&img, &b, 0);
    assert_eq!(raw.len(), 0x1000);
    assert_eq!(sha256::sha256_hex(&b).len(), 64);
}
