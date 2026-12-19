//! End-to-end tests for the er-pe-inspect binary using synthetic PE64 files.
use std::path::PathBuf;
use std::process::Command;

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Minimal synthetic PE32+ with .text (r-x) and .data (rw-) sections.
fn synthetic_pe64() -> Vec<u8> {
    let lfanew = 0x80usize;
    let opt_size = 240usize;
    let sec_off = lfanew + 4 + 20 + opt_size;
    let mut b = vec![0u8; 0xC00];
    put16(&mut b, 0, 0x5A4D);
    put32(&mut b, 0x3C, lfanew as u32);
    put32(&mut b, lfanew, 0x0000_4550);
    let c = lfanew + 4;
    put16(&mut b, c, 0x8664);
    put16(&mut b, c + 2, 2);
    put16(&mut b, c + 16, opt_size as u16);
    put16(&mut b, c + 18, 0x0022);
    let o = c + 20;
    put16(&mut b, o, 0x20B);
    put32(&mut b, o + 16, 0x1000);
    put64(&mut b, o + 24, 0x1_4000_0000);
    put32(&mut b, o + 32, 0x1000);
    put32(&mut b, o + 36, 0x200);
    put32(&mut b, o + 56, 0x4000);
    put32(&mut b, o + 60, 0x400);
    put16(&mut b, o + 68, 2);
    put16(&mut b, o + 70, 0x8160);
    put32(&mut b, o + 108, 16);
    // Import directory and Exception (.pdata) directory
    put32(&mut b, o + 112 + 8, 0x2010);
    put32(&mut b, o + 112 + 12, 0x50);
    put32(&mut b, o + 112 + 3 * 8, 0x3000);
    put32(&mut b, o + 112 + 3 * 8 + 4, 0xC0);
    let secs: [(&[u8], u32, u32, u32, u32, u32); 2] = [
        (b".text", 0x300, 0x1000, 0x400, 0x400, 0x6000_0020),
        (b".data", 0x200, 0x2000, 0x400, 0x800, 0xC000_0040),
    ];
    for (i, (n, vs, va, rs, rp, ch)) in secs.iter().enumerate() {
        let p = sec_off + i * 40;
        b[p..p + n.len()].copy_from_slice(n);
        put32(&mut b, p + 8, *vs);
        put32(&mut b, p + 12, *va);
        put32(&mut b, p + 16, *rs);
        put32(&mut b, p + 20, *rp);
        put32(&mut b, p + 36, *ch);
    }
    b
}

fn temp(name: &str, bytes: &[u8]) -> PathBuf {
    let p = std::env::temp_dir().join(format!("er-pe-inspect-{}-{name}", std::process::id()));
    std::fs::write(&p, bytes).unwrap();
    p
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_er-pe-inspect")).args(args).output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn prints_text_report() {
    let p = temp("text.bin", &synthetic_pe64());
    let (code, out, _) = run(&[p.to_str().unwrap()]);
    std::fs::remove_file(&p).ok();
    assert_eq!(code, 0);
    assert!(out.contains("Optional header (PE32+)"), "{out}");
    assert!(out.contains("AMD64 / x86-64"), "{out}");
    assert!(out.contains(".text"), "{out}");
    assert!(out.contains("r-x"), "{out}");
    assert!(out.contains("rw-"), "{out}");
    assert!(out.contains("Exception"), "{out}");
}

#[test]
fn prints_json_report() {
    let p = temp("json.bin", &synthetic_pe64());
    let (code, out, _) = run(&[p.to_str().unwrap(), "--json"]);
    std::fs::remove_file(&p).ok();
    assert_eq!(code, 0);
    assert!(out.starts_with('{'), "{out}");
    assert!(out.contains("\"format\": \"PE32+\""));
    assert!(out.contains("\"name\": \".data\""));
}

#[test]
fn missing_file_fails_cleanly() {
    let (code, _, err) = run(&["/nonexistent/er-pe-inspect-missing.exe"]);
    assert_eq!(code, 1);
    assert!(err.contains("cannot read"), "{err}");
}

#[test]
fn invalid_file_fails_cleanly() {
    let p = temp("bad.bin", b"this is not a PE file at all, but it is long enough to hold a DOS header....");
    let (code, _, err) = run(&[p.to_str().unwrap()]);
    std::fs::remove_file(&p).ok();
    assert_eq!(code, 1);
    assert!(err.contains("bad DOS magic"), "{err}");
}

#[test]
fn usage_errors_exit_2() {
    assert_eq!(run(&[]).0, 2);
    assert_eq!(run(&["--bogus"]).0, 2);
    assert_eq!(run(&["a", "b"]).0, 2);
    assert_eq!(run(&["--help"]).0, 0);
    assert_eq!(run(&["--version"]).0, 0);
}


#[path = "../../pe64/tests/common/mod.rs"]
mod common;

fn rich(name: &str) -> std::path::PathBuf {
    temp(name, &common::build())
}

#[test]
fn default_report_has_sizes_notes_and_entry_section() {
    let p = rich("rich.bin");
    let (code, out, _) = run(&[p.to_str().unwrap()]);
    let (jcode, jout, _) = run(&[p.to_str().unwrap(), "--json"]);
    std::fs::remove_file(&p).ok();
    assert_eq!(code, 0);
    assert!(out.contains("SizeOfInitData"), "{out}");
    assert!(out.contains("SizeOfUninitData"), "{out}");
    assert!(out.contains("EntryPointSection  #0 .text"), "{out}");
    assert!(out.contains("duplicate section name '.text'"), "{out}");
    assert!(out.contains("BaseReloc directory"), "{out}");
    assert_eq!(jcode, 0);
    assert!(jout.contains("\"entry_point_section\""), "{jout}");
    assert!(jout.trim_end().ends_with('}'));
    assert_eq!(jout.matches('{').count(), jout.matches('}').count());
}

#[test]
fn imports_text_and_json() {
    let p = rich("imp.bin");
    let (code, out, _) = run(&[p.to_str().unwrap(), "--imports"]);
    let (jcode, jout, _) = run(&[p.to_str().unwrap(), "--imports", "--json"]);
    std::fs::remove_file(&p).ok();
    assert_eq!(code, 0);
    assert!(out.contains("KERNEL32.dll (3 functions"), "{out}");
    assert!(out.contains("CreateFileW"), "{out}");
    assert!(out.contains("(ordinal 7)"), "{out}");
    assert!(out.contains("USER32.dll (2 functions") && out.contains("IAT"), "{out}");
    assert!(out.contains("SHELL32.dll"), "{out}");
    assert!(out.contains("Total: 2 DLLs, 5 functions"), "{out}");
    assert!(out.contains("Grand total: 3 DLLs, 7 functions"), "{out}");
    assert_eq!(jcode, 0);
    assert!(jout.contains("\"delay_imports\""), "{jout}");
}

#[test]
fn functions_summary_limit_all_json() {
    let p = rich("fun.bin");
    let path = p.to_str().unwrap().to_string();
    let (code, out, _) = run(&[&path, "--functions"]);
    assert_eq!(code, 0);
    assert!(out.contains("RUNTIME_FUNCTION entries  8"), "{out}");
    assert!(out.contains("entry listing omitted"), "{out}");
    assert!(!out.contains("Index"), "{out}");
    assert!(out.contains("Per section"), "{out}");

    let (_, out, _) = run(&[&path, "--functions", "--limit", "3"]);
    assert!(out.contains("Entries (showing 3 of 8)"), "{out}");

    let (_, out, _) = run(&[&path, "--functions", "--limit=2"]);
    assert!(out.contains("Entries (showing 2 of 8)"), "{out}");

    let (_, out, _) = run(&[&path, "--functions", "--all"]);
    assert!(out.contains("Entries (showing 8 of 8)"), "{out}");

    let (_, out, _) = run(&[&path, "--functions", "--json"]);
    assert!(out.contains("\"entries_listed\": 8"), "{out}");
    let (_, out, _) = run(&[&path, "--functions", "--json", "--summary-only"]);
    assert!(!out.contains("\"entries\""), "{out}");
    assert!(out.contains("\"per_section\""), "{out}");
    let (_, out, _) = run(&[&path, "--functions", "--imports", "--json"]);
    assert!(out.contains("\"functions\"") && out.contains("\"imports\""), "{out}");
    std::fs::remove_file(&p).ok();
}

#[test]
fn functions_option_usage_errors() {
    let p = rich("usage.bin");
    let path = p.to_str().unwrap().to_string();
    assert_eq!(run(&[&path, "--limit", "3"]).0, 2);
    assert_eq!(run(&[&path, "--functions", "--limit"]).0, 2);
    assert_eq!(run(&[&path, "--functions", "--limit", "x"]).0, 2);
    assert_eq!(run(&[&path, "--functions", "--summary-only", "--all"]).0, 2);
    std::fs::remove_file(&p).ok();
    let (_, out, _) = run(&["--help"]);
    assert!(out.contains("--imports") && out.contains("--functions") && out.contains("--summary-only"));
}

#[path = "../../pe64/tests/common/rich.rs"]
mod rich;

#[test]
fn round3_flags_text_and_json() {
    let p = temp("rich3.bin", &rich::build());
    let path = p.to_str().unwrap().to_string();
    let (code, out, _) = run(&[&path]);
    assert_eq!(code, 0);
    assert!(out.contains("(file offset, ends at EOF)"), "{out}");

    let checks: [(&str, &str); 7] = [
        ("--exports", "fixture.dll"),
        ("--relocs", "DIR64 (10)"),
        ("--tls", "Callbacks (2)"),
        ("--debug", "RSDS GUID 12345678-9ABC-DEF0-1122-334455667788"),
        ("--version-info", "Example Corp"),
        ("--hash", "SHA-256"),
        ("--entropy", "Section entropy"),
    ];
    for (flag, needle) in checks {
        let (code, out, _) = run(&[&path, flag]);
        assert_eq!(code, 0, "{flag}");
        assert!(out.contains(needle), "{flag}: missing {needle}\n{out}");
        let (jc, jout, _) = run(&[&path, flag, "--json"]);
        assert_eq!(jc, 0);
        assert!(jout.trim_start().starts_with('{') && jout.trim_end().ends_with('}'), "{jout}");
        assert_eq!(jout.matches('{').count(), jout.matches('}').count(), "{flag}");
    }
    let (_, out, _) = run(&[&path, "--xrefs", "--xrefs-plausible"]);
    assert!(out.contains("HEURISTIC"), "{out}");
    assert!(out.contains("Detail: #0 .text -> #3 .text"), "{out}");
    let (_, out, _) = run(&[&path, "--all-analysis"]);
    assert!(out.contains("Exports (directory 0)") && out.contains("Cross-references"), "{out}");
    let (_, jout, _) = run(&[&path, "--all-analysis", "--json"]);
    for k in ["\"imports\"", "\"functions\"", "\"exports\"", "\"relocations\"", "\"tls\"", "\"debug\"", "\"version_info\"", "\"sha256\"", "\"entropy\"", "\"xrefs\""] {
        assert!(jout.contains(k), "missing {k}");
    }
    assert_eq!(run(&[&path, "--xrefs-from", "1"]).0, 2);
    assert_eq!(run(&[&path, "--top", "3"]).0, 2);
    std::fs::remove_file(&p).ok();
}

#[path = "../../pe64/tests/common/round4.rs"]
mod fx4;

fn r4(name: &str) -> std::path::PathBuf {
    temp(name, &fx4::build())
}

#[test]
fn round4_detours_text_and_json() {
    let p = r4("r4-detours.exe");
    let path = p.to_str().unwrap().to_string();
    let (c, out, err) = run(&[&path, "--detours"]);
    assert_eq!(c, 0, "{err}");
    assert!(out.contains("Detours (HEURISTIC"), "{out}");
    assert!(out.contains("Source: #0 .text   target: #2 .text"), "{out}");
    assert!(out.contains("primary functions: 7"), "{out}");
    assert!(out.contains("Clean functions (0 sites):          1 (14.29%)"), "{out}");
    assert!(out.contains("Patched functions (1+ site):        6 (85.71%)"), "{out}");
    assert!(out.contains("outside any .pdata function 1"), "{out}");
    assert!(out.contains("patched-function list omitted"), "{out}");
    assert!(!out.contains("Offsets"), "{out}");
    let (_, out, _) = run(&[&path, "--detours", "--list-patched"]);
    assert!(out.contains("Patched functions: 6"), "{out}");
    assert!(out.contains("0x00001140  0x000011c0       1  80"), "{out}");
    let (_, out, _) = run(&[&path, "--detours", "--summary-only"]);
    assert!(!out.contains("Patched functions: 6"), "{out}");
    let (c, out, err) = run(&[&path, "--detours", "--json"]);
    assert_eq!(c, 0, "{err}");
    assert!(out.contains("\"counting_unit\": \"primary_functions\""), "{out}");
    assert!(out.contains("\"patched_functions\": [{ \"begin\": 4160"), "{out}");
    let (_, out, _) = run(&[&path, "--detours", "--json", "--summary-only"]);
    assert!(!out.contains("\"patched_functions\""), "{out}");
    std::fs::remove_file(&p).ok();
}

#[test]
fn round4_stubs_text_and_json() {
    let p = r4("r4-stubs.exe");
    let path = p.to_str().unwrap().to_string();
    let (c, out, err) = run(&[&path, "--stubs", "--top", "5", "--stub-window", "32"]);
    assert_eq!(c, 0, "{err}");
    assert!(out.contains("Stub shapes (HEURISTIC"), "{out}");
    assert!(out.contains("Distinct targets: 7"), "{out}");
    assert!(out.contains("partially (unknown/truncated opcode, rest masked):        1"), "{out}");
    assert!(out.contains("#1          4"), "{out}");
    assert!(out.contains("48 8D 64 24 F8 9C 50 E9 ?? ?? ?? ??"), "{out}");
    let (c, out, err) = run(&[&path, "--stubs", "--json"]);
    assert_eq!(c, 0, "{err}");
    assert!(out.contains("\"pattern_clusters\""), "{out}");
    assert!(out.contains("\"skeleton_clusters\""), "{out}");
    std::fs::remove_file(&p).ok();
}

#[test]
fn round4_buckets_and_pairing() {
    let p = r4("r4-pair.exe");
    let path = p.to_str().unwrap().to_string();
    let (c, out, err) = run(&[&path, "--xrefs", "--xrefs-from", "2", "--xrefs-to", "0", "--bucket", "4096"]);
    assert_eq!(c, 0, "{err}");
    assert!(out.contains("Detail: #2 .text -> #0 .text"), "{out}");
    assert!(out.contains("grouping sources into 4096-byte address buckets"), "{out}");
    assert!(out.contains("Buckets with sites: 2   sites 5   distinct targets 5"), "{out}");
    assert!(!out.contains("Top 20 source functions"), "{out}");
    assert!(out.contains("Reverse sites paired (T == S + 5):            2 (40.00%)"), "{out}");
    assert!(out.contains("Near-misses"), "{out}");
    let (_, out, _) = run(&[&path, "--xrefs", "--xrefs-from", "0", "--xrefs-to", "2"]);
    assert!(out.contains("Top 20 source functions by site count"), "{out}");
    assert!(!out.contains("Return pairing"), "{out}");
    let (c, out, err) = run(&[&path, "--pairing"]);
    assert_eq!(c, 0, "{err}");
    assert!(out.contains("Forward #0 .text -> #2 .text: 11 sites   reverse #2 .text -> #0 .text: 5 sites"), "{out}");
    assert!(out.contains("Forward sites with a matching return:         2 (18.18%)"), "{out}");
    let (c, out, err) = run(&[&path, "--xrefs", "--xrefs-from", "2", "--xrefs-to", "0", "--json"]);
    assert_eq!(c, 0, "{err}");
    assert!(out.contains("\"source_buckets\""), "{out}");
    assert!(out.contains("\"pairing\""), "{out}");
    let (_, out, _) = run(&[&path, "--pairing", "--json"]);
    assert!(out.contains("\"reverse_sites_paired\": 2"), "{out}");
    std::fs::remove_file(&p).ok();
}

#[test]
fn round4_usage_errors() {
    let p = r4("r4-usage.exe");
    let path = p.to_str().unwrap().to_string();
    assert_eq!(run(&[&path, "--list-patched"]).0, 2);
    assert_eq!(run(&[&path, "--stub-window", "16"]).0, 2);
    assert_eq!(run(&[&path, "--stubs", "--stub-window", "0"]).0, 2);
    assert_eq!(run(&[&path, "--stubs", "--stub-window", "300"]).0, 2);
    assert_eq!(run(&[&path, "--bucket", "4096"]).0, 2);
    assert_eq!(run(&[&path, "--xrefs", "--bucket", "5000"]).0, 2);
    assert_eq!(run(&[&path, "--xrefs", "--bucket", "2048"]).0, 2);
    assert_eq!(run(&[&path, "--xrefs", "--bucket", "8192"]).0, 0);
    assert_eq!(run(&[&path, "--summary-only"]).0, 2);
    assert_eq!(run(&[&path, "--top", "3"]).0, 2);
    assert_eq!(run(&[&path, "--stubs", "--top", "3"]).0, 0);
    assert_eq!(run(&[&path, "--detours", "--xrefs-from", "0", "--xrefs-to", "2"]).0, 0);
    let (_, out, _) = run(&["--help"]);
    for f in ["--detours", "--list-patched", "--stubs", "--stub-window", "--pairing", "--bucket N"] {
        assert!(out.contains(f), "help missing {f}");
    }
    std::fs::remove_file(&p).ok();
}

#[test]
fn phase15_flags_are_keyed_and_csv_is_a_document() {
    let p = temp("phase15.bin", &rich::build());
    let path = p.to_str().unwrap().to_string();
    let flags = [
        ("--entropy-map", "json", "Entropy map"),
        ("--xref-density", "", "Xref density"),
    ];
    for (flag, extra, needle) in flags {
        let mut args = vec![path.as_str(), flag];
        if !extra.is_empty() {
            args.push(extra);
        }
        let (code, out, _) = run(&args);
        assert_eq!(code, 0, "{flag}\n{out}");
        assert!(out.contains("Version key"), "{flag}\n{out}");
        assert!(out.contains(needle), "{flag}\n{out}");
    }
    let (code, out, _) = run(&[&path, "--entropy-map", "csv"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("sha256,time_date_stamp,section_index,section_name,executable,file_offset,rva,length,entropy\n"), "{out}");
    assert!(!out.contains("Version key"), "{out}");
    assert_eq!(run(&[&path, "--entropy-map"]).0, 2);
    assert_eq!(run(&[&path, "--entropy-map", "foo"]).0, 2);
    let (_, jout, _) = run(&[&path, "--all-analysis", "--json"]);
    for key in ["\"version_key\"", "\"entropy_map\"", "\"xref_density\"", "\"detours\"", "\"stubs\"", "\"pairing\""] {
        assert!(jout.contains(key), "missing {key}");
    }
    assert_eq!(jout.matches('{').count(), jout.matches('}').count(), "{jout}");
    let (_, help, _) = run(&["--help"]);
    assert!(help.contains("--entropy-map") && help.contains("--xref-density") && help.contains("--pairing"));
    std::fs::remove_file(&p).ok();
}
