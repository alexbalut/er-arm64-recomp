//! er-pe-inspect: inspect the headers, data directories, sections, imports and
//! exception-directory functions of a PE32+ (64-bit) executable.

use std::path::Path;
use std::process::ExitCode;

use pe64::functions::{parse_functions, FunctionReport};
use pe64::imports::{parse_import_report, ImportSymbol, ImportTable};
use pe64::notes::{collect_notes, has_duplicate_section_names, section_label};
use pe64::{PeImage, DATA_DIRECTORY_NAMES};

const USAGE: &str = "\
er-pe-inspect - PE32+ (64-bit) header, directory, section and code analysis inspector

USAGE:
    er-pe-inspect <path> [OPTIONS]
    er-pe-inspect --help | --version

OPTIONS:
    --imports          List imported DLLs and functions (import directory and
                       delay-load import directory), with totals
    --functions        Summarize RUNTIME_FUNCTION entries from the exception
                       directory (.pdata): total count and count per section.
                       Text output lists entries only with --limit N or --all
    --summary-only     With --functions: omit the entry listing (also in JSON);
                       with --detours: omit the patched-function list
    --limit N          With --functions: list at most N entries
    --all              With --functions: list every entry in text output
    --exports          Export directory: DLL name, ordinal base, names,
                       ordinals, RVAs and forwarders
    --relocs           Base relocations: blocks, entry counts by type, fixup
                       targets per section, section holding the directory
    --tls              TLS directory and callback list
    --debug            Debug directory entries; CodeView RSDS GUID, age, PDB path
    --version-info     RT_VERSION resource: fixed versions and StringFileInfo
    --hash             SHA-256 of the file and of each section's raw data
    --entropy          Shannon entropy per section, 4 KiB block histogram for
                       executable sections (heuristic)
    --entropy-map FMT  Per-block entropy map for plotting. FMT is json or csv.
                       csv alone prints a CSV document; with other reports the
                       map is included in the text or JSON result
    --xrefs            Heuristic scan for direct/indirect calls and jumps
                       between executable sections
    --xref-density     Compare E8/E9 site density inside and outside .pdata
    --xrefs-pdata-only With --xrefs: scan only bytes inside .pdata ranges
    --xrefs-plausible  With --xrefs: also count direct targets that are .pdata
                       function starts
    --xrefs-from N     Source section index for --xrefs detail, --detours,
                       --stubs and --pairing
    --xrefs-to M       Target section index for --xrefs detail, --detours,
                       --stubs and --pairing
    --top N            With --xrefs: number of top source functions or source
                       buckets; with --stubs: number of clusters (default 20)
    --detours          Heuristic: per .pdata function in the source section,
                       count direct E8/E9 sites that target the target section
                       (clean = 0, patched = 1+). Source defaults to the
                       largest .pdata-covered code section, target to the
                       largest other executable section without .pdata
    --list-patched     With --detours: list every patched function (begin, end,
                       site count, site offsets); JSON always includes it
    --stubs            Heuristic: cluster distinct source->target site targets
                       by a normalized N-byte window (length-decoder masking)
    --stub-window N    With --stubs: window size in bytes (default 32, max 256)
    --pairing          Heuristic: how many reverse (target->source) direct
                       jumps land exactly after a forward site (site + 5)
    --bucket N         Source bucket size for the --xrefs detail view when the
                       source section has no .pdata (default 65536; power of
                       two, at least 4096)
    --all-analysis     Run every analysis; full listings are omitted for
                       functions and exports unless --functions/--exports given
    --json             Print the result as JSON
    -h, --help         Show this help
    -V, --version      Show version

Without any analysis option, the header, data directory and section report is
printed, including informational notes (duplicate section names, data
directories outside their usual section, entry point section). The Certificate
directory is reported as a file offset.

EXIT CODES:
    0  success
    1  the file could not be read or is not a valid PE32+ image
    2  invalid command-line usage
";

fn hex(v: u64, width: usize) -> String {
    format!("0x{:0width$x}", v, width = width)
}

fn flags(list: &[&str]) -> String {
    if list.is_empty() { "-".to_string() } else { list.join(" | ") }
}

fn print_text(path: &str, img: &PeImage) {
    let c = &img.coff;
    let o = &img.optional;
    println!("File: {path} ({} bytes)", img.file_size);
    println!();
    println!("DOS header");
    println!("  e_magic            MZ");
    println!("  e_lfanew           {}", hex(img.e_lfanew as u64, 8));
    println!();
    println!("COFF file header");
    println!("  Machine            {} ({})", hex(c.machine as u64, 4), c.machine_name());
    println!("  NumberOfSections   {}", c.number_of_sections);
    println!("  TimeDateStamp      {} ({})", hex(c.time_date_stamp as u64, 8), c.time_date_stamp);
    println!("  SizeOfOptionalHdr  {}", c.size_of_optional_header);
    println!("  Characteristics    {} [{}]", hex(c.characteristics as u64, 4), flags(&c.characteristic_flags()));
    println!();
    println!("Optional header (PE32+)");
    println!("  Magic              {} (PE32+)", hex(o.magic as u64, 4));
    println!("  LinkerVersion      {}.{}", o.major_linker_version, o.minor_linker_version);
    println!("  SizeOfCode         {}", hex(o.size_of_code as u64, 8));
    println!("  SizeOfInitData     {}", hex(o.size_of_initialized_data as u64, 8));
    println!("  SizeOfUninitData   {}", hex(o.size_of_uninitialized_data as u64, 8));
    println!("  AddressOfEntryPnt  {}", hex(o.address_of_entry_point as u64, 8));
    if let Some(si) = img.section_index_for_rva(o.address_of_entry_point) {
        println!("  EntryPointSection  {}", section_label(img, si));
    } else if o.address_of_entry_point != 0 {
        println!("  EntryPointSection  (not in any section)");
    }
    println!("  BaseOfCode         {}", hex(o.base_of_code as u64, 8));
    println!("  ImageBase          {}", hex(o.image_base, 16));
    println!("  SectionAlignment   {}", hex(o.section_alignment as u64, 0));
    println!("  FileAlignment      {}", hex(o.file_alignment as u64, 0));
    println!("  SizeOfImage        {}", hex(o.size_of_image as u64, 8));
    println!("  SizeOfHeaders      {}", hex(o.size_of_headers as u64, 8));
    println!("  CheckSum           {}", hex(o.checksum as u64, 8));
    println!("  Subsystem          {} ({})", o.subsystem, o.subsystem_name());
    println!("  DllCharacteristics {} [{}]", hex(o.dll_characteristics as u64, 4), flags(&o.dll_characteristic_flags()));
    println!("  StackReserve/Commit {} / {}", hex(o.size_of_stack_reserve, 0), hex(o.size_of_stack_commit, 0));
    println!("  HeapReserve/Commit  {} / {}", hex(o.size_of_heap_reserve, 0), hex(o.size_of_heap_commit, 0));
    println!("  NumberOfRvaAndSizes {}", o.number_of_rva_and_sizes);
    println!();
    println!("Data directories");
    println!("  {:>3}  {:<17} {:>10} {:>10}  Section", "#", "Name", "RVA/Off", "Size");
    for (i, d) in o.data_directories.iter().enumerate() {
        let name = DATA_DIRECTORY_NAMES.get(i).copied().unwrap_or("Unknown");
        let (sizes, sec) = if d.is_present() && i == pe64::DIR_CERTIFICATE {
            let end = d.virtual_address as u64 + d.size as u64;
            let status = if end > img.file_size as u64 {
                "extends past end of file".to_string()
            } else if end == img.file_size as u64 {
                "ends at EOF".to_string()
            } else {
                "within file".to_string()
            };
            ((hex(d.virtual_address as u64, 8), hex(d.size as u64, 8)), format!("(file offset, {status})"))
        } else if d.is_present() {
            let sec = if d.virtual_address == 0 {
                "(file offset)".to_string()
            } else {
                match img.section_index_for_rva(d.virtual_address) {
                    Some(si) => section_label(img, si),
                    None => "(not in any section)".to_string(),
                }
            };
            ((hex(d.virtual_address as u64, 8), hex(d.size as u64, 8)), sec)
        } else {
            ((hex(0, 8), hex(0, 8)), "(not present)".to_string())
        };
        println!("  {:>3}  {:<17} {:>10} {:>10}  {}", i, name, sizes.0, sizes.1, sec);
    }
    println!();
    let dup = has_duplicate_section_names(img);
    println!("Sections ({})", img.sections.len());
    println!(
        "  {:>3}  {:<8} {:>10} {:>10} {:>10} {:>10} {:>4}  {:<10} Flags",
        "#", "Name", "VirtSize", "VirtAddr", "RawSize", "RawPtr", "Perm", "Characteristics"
    );
    for (i, s) in img.sections.iter().enumerate() {
        println!(
            "  {:>3}  {:<8} {:>10} {:>10} {:>10} {:>10} {:>4}  {:<10} {}",
            i,
            s.name(),
            hex(s.virtual_size as u64, 8),
            hex(s.virtual_address as u64, 8),
            hex(s.size_of_raw_data as u64, 8),
            hex(s.pointer_to_raw_data as u64, 8),
            s.permissions(),
            hex(s.characteristics as u64, 8),
            s.characteristic_flags().join(" | ")
        );
    }
    let _ = dup;
    let notes = collect_notes(img);
    if !notes.notes.is_empty() {
        println!();
        println!("Notes");
        for n in &notes.notes {
            println!("  - {n}");
        }
    }
    if !img.warnings.is_empty() {
        println!();
        println!("Warnings");
        for w in &img.warnings {
            println!("  - {w}");
        }
    }
}

fn print_import_table(title: &str, t: &ImportTable) {
    println!("{title}");
    if !t.present {
        println!("  (directory not present)");
        println!();
        return;
    }
    println!(
        "  Directory RVA {} size {}",
        hex(t.directory_rva as u64, 8),
        hex(t.directory_size as u64, 0)
    );
    for d in &t.dlls {
        let fb = if d.used_iat_fallback { ", thunks from IAT (no INT)" } else { "" };
        println!("  {} ({} functions, thunks at {}{})", d.name, d.symbols.len(), hex(d.thunk_table_rva as u64, 8), fb);
        for s in &d.symbols {
            match s {
                ImportSymbol::Name { hint, name } => println!("      {:>5}  {}", hint, name),
                ImportSymbol::Ordinal(o) => println!("      {:>5}  (ordinal {})", "", o),
            }
        }
    }
    println!("  Total: {} DLLs, {} functions", t.dlls.len(), t.function_count());
    if !t.warnings.is_empty() {
        println!("  Warnings:");
        for w in &t.warnings {
            println!("    - {w}");
        }
    }
    println!();
}


fn sec_name(img: &PeImage, idx: Option<usize>) -> String {
    match idx {
        Some(i) => section_label(img, i),
        None => "(none)".to_string(),
    }
}

fn print_functions(_path: &str, img: &PeImage, r: &FunctionReport, summary_only: bool, limit: Option<usize>, all: bool) {
    println!("Functions (exception directory / .pdata)");
    if !r.present {
        println!("  (exception directory not present)");
        return;
    }
    println!(
        "  Directory RVA {} size {} ({} entries of 12 bytes)",
        hex(r.directory_rva as u64, 8),
        hex(r.directory_size as u64, 0),
        r.directory_size / 12
    );
    println!("  RUNTIME_FUNCTION entries  {}", r.entries.len());
    println!("  Chained unwind entries    {}", r.chained_count);
    println!("  Unsorted entries          {}", r.unsorted_count);
    println!("  Entries with begin >= end {}", r.empty_range_count);
    println!("  Entries outside sections  {}", r.outside_sections);
    println!();
    println!("  Per section");
    println!("  {:>3}  {:<8} {:>10}", "#", "Name", "Functions");
    for p in &r.per_section {
        println!("  {:>3}  {:<8} {:>10}", p.section_index, p.name, p.count);
    }
    if r.outside_sections > 0 {
        println!("  {:>3}  {:<8} {:>10}", "-", "(none)", r.outside_sections);
    }

    let list_n = if summary_only {
        0
    } else if let Some(n) = limit {
        n.min(r.entries.len())
    } else if all {
        r.entries.len()
    } else {
        0
    };
    if list_n > 0 {
        println!();
        println!("  Entries (showing {} of {})", list_n, r.entries.len());
        println!("  {:>7}  {:>10}  {:>10}  {:>10}  {:<12} Chained", "Index", "Begin", "End", "Unwind", "Section");
        for (i, e) in r.entries.iter().take(list_n).enumerate() {
            println!(
                "  {:>7}  {:>10}  {:>10}  {:>10}  {:<12} {}",
                i,
                hex(e.begin as u64, 8),
                hex(e.end as u64, 8),
                hex(e.unwind_info as u64, 8),
                sec_name(img, e.section_index),
                if e.chained { "yes" } else { "no" }
            );
        }
    } else if !summary_only && !r.entries.is_empty() {
        println!();
        println!("  (entry listing omitted: use --limit N or --all to list entries)");
    }
    if !r.warnings.is_empty() {
        println!();
        println!("Warnings");
        for w in &r.warnings {
            println!("  - {w}");
        }
    }
}

fn usage_error(msg: &str) -> ExitCode {
    eprintln!("error: {msg}\n\n{USAGE}");
    ExitCode::from(2)
}

fn label(img: &PeImage, idx: Option<usize>) -> String {
    match idx {
        Some(i) => section_label(img, i),
        None => "(none)".to_string(),
    }
}

fn warn_list(w: &[String]) {
    if !w.is_empty() {
        println!("  Warnings:");
        for x in w {
            println!("    - {x}");
        }
    }
}

fn json_warns(w: &[String]) -> String {
    let v: Vec<String> = w.iter().map(|s| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))).collect();
    format!("[{}]", v.join(", "))
}

fn jstr(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    format!("\"{o}\"")
}

// ------------------------------------------------------------ text printers

fn print_exports(r: &pe64::meta::ExportReport, full: bool) {
    println!("Exports (directory 0)");
    if !r.present {
        println!("  (directory not present)");
        return;
    }
    println!("  Directory RVA {} size {}", hex(r.directory_rva as u64, 8), hex(r.directory_size as u64, 0));
    println!("  DLL name     {}", r.dll_name.as_deref().unwrap_or("(unreadable)"));
    println!("  Ordinal base {}", r.ordinal_base);
    println!("  Entries {} ({} names, {} forwarders)", r.entries.len(), r.named_count, r.forwarder_count);
    if full {
        for e in &r.entries {
            let names = if e.names.is_empty() { "(no name)".to_string() } else { e.names.join(", ") };
            match &e.forwarder {
                Some(f) => println!("  {:>6}  {}  -> forwarder {}", e.ordinal, names, f),
                None => println!("  {:>6}  {}  RVA {}", e.ordinal, names, hex(e.rva as u64, 8)),
            }
        }
    } else if !r.entries.is_empty() {
        println!("  (entry listing omitted in --all-analysis)");
    }
    warn_list(&r.warnings);
}

fn print_relocs(img: &PeImage, r: &pe64::meta::RelocReport) {
    println!("Base relocations (directory 5)");
    if !r.present {
        println!("  (directory not present)");
        return;
    }
    println!("  Directory RVA {} size {}", hex(r.directory_rva as u64, 8), hex(r.directory_size as u64, 0));
    println!("  Directory located in {}", label(img, r.directory_section));
    println!("  Blocks {}  entries {}", r.block_count, r.entry_count);
    println!("  Entries by type");
    for (t, c) in r.type_counts.iter().enumerate() {
        if *c > 0 {
            println!("    {:<24} {}", format!("{} ({})", pe64::meta::reloc_type_name(t as u16), t), c);
        }
    }
    println!("  Fixup targets (non-ABSOLUTE) by section");
    for (i, c) in r.per_section.iter().enumerate() {
        if *c > 0 {
            println!("    {:<16} {}", section_label(img, i), c);
        }
    }
    if r.outside_sections > 0 {
        println!("    {:<16} {}", "(none)", r.outside_sections);
    }
    warn_list(&r.warnings);
}

fn print_tls(img: &PeImage, r: &pe64::meta::TlsReport) {
    println!("TLS directory (directory 9)");
    if !r.present {
        println!("  (directory not present)");
        return;
    }
    println!("  Directory RVA {} size {}", hex(r.directory_rva as u64, 8), hex(r.directory_size as u64, 0));
    println!("  RawDataStart VA  {}", hex(r.raw_data_start_va, 16));
    println!("  RawDataEnd VA    {}", hex(r.raw_data_end_va, 16));
    println!("  AddressOfIndex   {}", hex(r.index_va, 16));
    println!("  AddressOfCallBacks {}", hex(r.callbacks_va, 16));
    println!("  SizeOfZeroFill {}  Characteristics {}", hex(r.size_of_zero_fill as u64, 0), hex(r.characteristics as u64, 8));
    println!("  Callbacks ({})", r.callbacks.len());
    for (i, c) in r.callbacks.iter().enumerate() {
        let rva = c.rva.map(|x| hex(x as u64, 8)).unwrap_or_else(|| "(below image base)".into());
        println!("    [{i}] VA {}  RVA {}  {}", hex(c.va, 16), rva, label(img, c.section_index));
    }
    warn_list(&r.warnings);
}

fn print_debug(r: &pe64::meta::DebugReport) {
    println!("Debug directory (directory 6)");
    if !r.present {
        println!("  (directory not present)");
        return;
    }
    println!("  Directory RVA {} size {}", hex(r.directory_rva as u64, 8), hex(r.directory_size as u64, 0));
    for (i, e) in r.entries.iter().enumerate() {
        println!(
            "  [{i}] {:<22} type {:<2} timestamp {} ({}) size {} RVA {} file ptr {}",
            e.type_name,
            e.kind,
            hex(e.timestamp as u64, 8),
            e.timestamp,
            hex(e.size_of_data as u64, 0),
            hex(e.address_of_raw_data as u64, 8),
            hex(e.pointer_to_raw_data as u64, 8)
        );
        if let Some(cv) = &e.codeview {
            println!("       RSDS GUID {}  age {}", cv.guid, cv.age);
            println!("       PDB path  {}", cv.pdb_path);
        }
    }
    warn_list(&r.warnings);
}

fn print_version(r: &pe64::meta::VersionReport) {
    println!("Version resource (RT_VERSION)");
    if !r.present {
        println!("  (resource directory not present)");
        return;
    }
    if !r.found {
        println!("  (no RT_VERSION resource found)");
        warn_list(&r.warnings);
        return;
    }
    println!("  Fixed FileVersion     {}", r.fixed_file_version.as_deref().unwrap_or("(absent)"));
    println!("  Fixed ProductVersion  {}", r.fixed_product_version.as_deref().unwrap_or("(absent)"));
    for (k, v) in &r.strings {
        println!("  {:<18} {}", k, v);
    }
    warn_list(&r.warnings);
}

fn print_hash(img: &PeImage, data: &[u8]) {
    println!("SHA-256");
    println!("  file  {}  ({} bytes)", pe64::sha256::sha256_hex(data), data.len());
    println!("  Per section raw data");
    for i in 0..img.sections.len() {
        let raw = pe64::entropy::section_raw(img, data, i);
        println!("    {:<16} {:>10} bytes  {}", section_label(img, i), raw.len(), pe64::sha256::sha256_hex(raw));
    }
}

fn print_entropy(rows: &[pe64::entropy::SectionEntropy]) {
    println!("Section entropy (Shannon, bits/byte) - heuristic");
    println!("  {:>3}  {:<8} {:>10}  {:>7}  Exec", "#", "Name", "RawBytes", "Entropy");
    for r in rows {
        println!(
            "  {:>3}  {:<8} {:>10}  {:>7.3}  {}",
            r.index,
            r.name,
            r.raw_size,
            r.entropy,
            if r.executable { "yes" } else { "" }
        );
    }
    for r in rows {
        if let Some(b) = &r.blocks {
            println!();
            println!("  {} : 4 KiB block entropy ({} blocks)", section_label_raw(r.index, &r.name), b.blocks);
            if b.blocks > 0 {
                println!(
                    "    min {:.3}  max {:.3}  mean {:.3}  blocks > 7.2: {} ({:.1}%)",
                    b.min,
                    b.max,
                    b.mean,
                    b.above_threshold,
                    100.0 * b.above_threshold as f64 / b.blocks as f64
                );
                for (k, c) in b.histogram.iter().enumerate() {
                    println!("    {:<8} {:>8}", pe64::entropy::BUCKET_LABELS[k], c);
                }
            }
        }
    }
    println!();
    println!("  Hint (heuristic): typical x86-64 code is around 5.5-6.5 bits/byte; compressed or");
    println!("  encrypted data is usually above 7.5. High entropy alone does not prove encryption.");
}

fn section_label_raw(i: usize, n: &str) -> String {
    format!("#{i} {n}")
}

fn print_xrefs_ext(
    img: &PeImage,
    r: &pe64::xrefs::XrefReport,
    top: usize,
    extras: &[(usize, Option<pe64::flow::BucketReport>, Option<pe64::flow::PairingReport>)],
) {
    println!("Cross-references (HEURISTIC byte-pattern scan; not a disassembly)");
    println!("  Scan mode: {}", r.mode);
    println!("  Executable sections: {}", r.exec_sections.iter().map(|&i| section_label(img, i)).collect::<Vec<_>>().join(", "));
    println!("  Bytes scanned: {}", r.bytes_scanned);
    println!("  Direct calls (E8): {}   direct jumps (E9): {}", r.direct_calls, r.direct_jmps);
    println!();
    println!("  Direct call/jmp sites by (source -> target), executable targets");
    println!("  {:<16} {:<16} {:>10} {:>10} {:>10}{}", "From", "To", "Calls", "Jmps", "Total", if r.plausible_enabled { "  Plausible" } else { "" });
    for p in &r.pairs {
        let pl = if r.plausible_enabled { format!("  {:>10}", p.plausible) } else { String::new() };
        println!(
            "  {:<16} {:<16} {:>10} {:>10} {:>10}{}",
            section_label(img, p.from),
            section_label(img, p.to),
            p.calls,
            p.jumps,
            p.calls + p.jumps,
            pl
        );
    }
    println!();
    println!("  Direct sites whose target is outside the image / in a non-executable section, by source");
    for &s in &r.exec_sections {
        println!(
            "    {:<16} outside image {:>8}   non-executable target {:>8}",
            section_label(img, s), r.target_outside_image[s], r.target_non_exec[s]
        );
    }
    let ind = &r.indirect;
    println!();
    println!(
        "  Indirect: FF 15 (call) {} sites, FF 25 (jmp) {} sites; slot in image {}, slot outside image {}, slot resolves to image pointer {}, unresolved/import slot {}",
        ind.call_sites, ind.jmp_sites, ind.slot_in_image, ind.slot_outside_image, ind.resolved_targets, ind.import_slots
    );
    println!();
    println!("  False-positive estimate (heuristic)");
    let fp = &r.fp;
    let rate = if fp.direct_opcode_bytes > 0 { 100.0 * fp.direct_in_exec as f64 / fp.direct_opcode_bytes as f64 } else { 0.0 };
    println!("    E8/E9 candidate bytes in scanned code: {}", fp.direct_opcode_bytes);
    println!("    of which target an executable section:  {} ({:.2}%)", fp.direct_in_exec, rate);
    println!(
        "    expected if rel32 were random:          {:.1} ({:.4}% = total executable size / 2^32)",
        fp.expected_random_in_exec,
        if fp.direct_opcode_bytes > 0 { 100.0 * fp.expected_random_in_exec / fp.direct_opcode_bytes as f64 } else { 0.0 }
    );
    for (i, p) in &fp.per_target_probability {
        println!("    chance a random rel32 lands in {:<14} {:.6}%", section_label(img, *i), p * 100.0);
    }
    let crate_ = if fp.control_opcode_bytes > 0 { 100.0 * fp.control_in_exec as f64 / fp.control_opcode_bytes as f64 } else { 0.0 };
    println!(
        "    control (non-executable sections): {} E8/E9 bytes, {} land in executable sections ({:.2}%)",
        fp.control_opcode_bytes, fp.control_in_exec, crate_
    );
    if r.plausible_enabled {
        println!("    Plausible = direct target is a .pdata function start (only meaningful where .pdata covers the target section).");
    }
    for (di, d) in r.details.iter().enumerate() {
        println!();
        println!("  Detail: {} -> {}", section_label(img, d.from), section_label(img, d.to));
        println!("    sites {}   distinct target addresses {}", d.sites, d.distinct_targets);
        if r.plausible_enabled {
            println!("    plausible sites (target is .pdata function start) {}", d.plausible_sites);
        }
        println!(
            "    sites inside a .pdata function {}   outside any .pdata function {}   target section covered by .pdata: {}",
            d.sites_in_known_function, d.sites_outside_functions, if d.target_section_has_pdata { "yes" } else { "no" }
        );
        let ex = extras.get(di);
        match ex.and_then(|e| e.1.as_ref()) {
            Some(b) => print_buckets(img, b, top),
            None => {
                println!("    Top {} source functions by site count", top);
                println!("    {:>10}  {:>10}  {:>8}{}", "Begin", "End", "Sites", if r.plausible_enabled { "  Plausible" } else { "" });
                for s in &d.top_sources {
                    let pl = if r.plausible_enabled { format!("  {:>9}", s.plausible_sites) } else { String::new() };
                    println!("    {:>10}  {:>10}  {:>8}{}", hex(s.begin as u64, 8), hex(s.end as u64, 8), s.sites, pl);
                }
            }
        }
        if let Some(p) = ex.and_then(|e| e.2.as_ref()) {
            println!();
            for line in pairing_lines(img, p) {
                println!("    {line}");
            }
        }
    }
    if !r.warnings.is_empty() {
        println!();
        warn_list(&r.warnings);
    }
}

fn pct(a: usize, b: usize) -> f64 {
    if b == 0 { 0.0 } else { 100.0 * a as f64 / b as f64 }
}

fn print_detours(img: &PeImage, r: &pe64::flow::DetourReport, list: bool) {
    println!("Detours (HEURISTIC: direct E8/E9 byte-pattern sites per .pdata function; not a disassembly)");
    println!("  Source: {}   target: {}", label(img, r.from), label(img, r.to));
    println!("  Counting unit: primary functions (chained .pdata fragments merged into the entry they chain to)");
    println!(
        "  .pdata entries in source: {} ({} chained, {} unresolved chains)   primary functions: {}",
        r.raw_pdata_entries, r.chained_entries, r.unresolved_chains, r.functions
    );
    println!("  Clean functions (0 sites):   {:>8} ({:.2}%)", r.clean, pct(r.clean, r.functions));
    println!("  Patched functions (1+ site): {:>8} ({:.2}%)", r.patched, pct(r.patched, r.functions));
    let tb = r.clean_bytes + r.patched_bytes;
    println!("  Code bytes in clean functions:   {:>10} ({:.2}%)", r.clean_bytes, pct(r.clean_bytes as usize, tb as usize));
    println!("  Code bytes in patched functions: {:>10} ({:.2}%)", r.patched_bytes, pct(r.patched_bytes as usize, tb as usize));
    println!("  Sites per patched function:");
    for (i, l) in pe64::flow::HIST_LABELS.iter().enumerate() {
        println!("    {:<6} {:>8} ({:.2}%)", l, r.histogram[i], pct(r.histogram[i], r.patched));
    }
    let inside = r.sites_total - r.sites_outside_functions;
    println!("  Direct sites {} -> {}: {}   inside a function {}   outside any .pdata function {}",
        label(img, r.from), label(img, r.to), r.sites_total, inside, r.sites_outside_functions);
    println!("  Site position within its primary function (offsets from the primary begin):");
    println!("    at entry (offset 0):   {:>8} ({:.2}%)", r.sites_at_entry, pct(r.sites_at_entry, inside));
    println!("    near entry (1-15):     {:>8} ({:.2}%)", r.sites_near_entry, pct(r.sites_near_entry, inside));
    println!("    mid-function (16+):    {:>8} ({:.2}%)", r.sites_mid, pct(r.sites_mid, inside));
    println!(
        "  Double counting: {} sites lie in more than one raw .pdata entry ({:.2}% of sites); {} lie in more than one primary function",
        r.sites_in_multiple_raw_entries, pct(r.sites_in_multiple_raw_entries, r.sites_total), r.sites_in_multiple_primaries
    );
    if list {
        println!("  Patched functions: {}", r.patched_functions.len());
        println!("  {:>10}  {:>10}  {:>6}  Offsets", "Begin", "End", "Sites");
        for f in &r.patched_functions {
            let offs: Vec<String> = f.offsets.iter().map(|o| o.to_string()).collect();
            println!("  {:>10}  {:>10}  {:>6}  {}", hex(f.begin as u64, 8), hex(f.end as u64, 8), f.site_count, offs.join(","));
        }
    } else if !r.patched_functions.is_empty() {
        println!("  (patched-function list omitted; use --list-patched or --json)");
    }
    warn_list(&r.warnings);
}

fn detours_json(r: &pe64::flow::DetourReport, list: bool) -> String {
    let mut s = String::from("{\n");
    s.push_str("    \"heuristic\": true,\n    \"counting_unit\": \"primary_functions\",\n");
    s.push_str(&format!("    \"from_index\": {},\n    \"to_index\": {},\n",
        r.from.map(|v| v.to_string()).unwrap_or("null".into()), r.to.map(|v| v.to_string()).unwrap_or("null".into())));
    s.push_str(&format!("    \"raw_pdata_entries\": {},\n    \"chained_entries\": {},\n    \"unresolved_chains\": {},\n",
        r.raw_pdata_entries, r.chained_entries, r.unresolved_chains));
    s.push_str(&format!("    \"functions\": {},\n    \"clean\": {},\n    \"patched\": {},\n",
        r.functions, r.clean, r.patched));
    s.push_str(&format!("    \"clean_bytes\": {},\n    \"patched_bytes\": {},\n", r.clean_bytes, r.patched_bytes));
    let h: Vec<String> = pe64::flow::HIST_LABELS.iter().enumerate()
        .map(|(i, l)| format!("{{ \"sites\": {}, \"functions\": {} }}", jstr(l), r.histogram[i])).collect();
    s.push_str(&format!("    \"sites_per_patched_function\": [{}],\n", h.join(", ")));
    s.push_str(&format!("    \"sites_total\": {},\n    \"sites_at_entry\": {},\n    \"sites_near_entry\": {},\n    \"sites_mid_function\": {},\n    \"sites_outside_functions\": {},\n",
        r.sites_total, r.sites_at_entry, r.sites_near_entry, r.sites_mid, r.sites_outside_functions));
    s.push_str(&format!("    \"sites_in_multiple_raw_entries\": {},\n    \"sites_in_multiple_primaries\": {},\n",
        r.sites_in_multiple_raw_entries, r.sites_in_multiple_primaries));
    if list {
        let fs: Vec<String> = r.patched_functions.iter().map(|f| format!(
            "{{ \"begin\": {}, \"end\": {}, \"site_count\": {}, \"offsets\": [{}] }}",
            f.begin, f.end, f.site_count, f.offsets.iter().map(|o| o.to_string()).collect::<Vec<_>>().join(", "))).collect();
        s.push_str(&format!("    \"patched_functions\": [{}],\n", fs.join(", ")));
    }
    s.push_str(&format!("    \"warnings\": {}\n  }}", json_warns(&r.warnings)));
    s
}

fn print_stubs(img: &PeImage, r: &pe64::flow::StubReport) {
    println!("Stub shapes (HEURISTIC: normalized windows from a small length decoder; not a disassembly)");
    println!("  Source: {}   target: {}   window: {} bytes", label(img, r.from), label(img, r.to), r.window);
    println!("  Distinct targets: {}   readable windows: {}", r.distinct_targets, r.readable_targets);
    println!("  Windows decoded fully: {:>8} ({:.2}%)   partially (unknown/truncated opcode, rest masked): {:>8} ({:.2}%)",
        r.fully_decoded, pct(r.fully_decoded, r.readable_targets), r.partially_decoded, pct(r.partially_decoded, r.readable_targets));
    println!("  Clusters by {}: {}", r.approach, r.pattern_clusters);
    println!("  Clusters by opcode/ModRM skeleton (comparison only): {}", r.skeleton_clusters);
    println!("  Share of targets in top 10 clusters: {:.2}%   top 50: {:.2}%", r.top10_share * 100.0, r.top50_share * 100.0);
    println!("  Targets in high-entropy (>7.2) 4 KiB blocks: {}   in normal blocks: {}",
        r.targets_high_entropy_blocks, r.targets_normal_blocks);
    println!("  Top {} clusters:", r.clusters.len());
    for (i, c) in r.clusters.iter().enumerate() {
        println!("  #{:<3} {:>8} ({:.2}%){}  {}", i + 1, c.count, pct(c.count, r.readable_targets),
            if c.fully_decoded { "      " } else { " part " }, c.pattern);
        if !c.mnemonics.is_empty() {
            println!("            {}", c.mnemonics.join("; "));
        }
    }
    println!("  (masked samples are read from the local input file at runtime)");
    warn_list(&r.warnings);
}

fn stubs_json(r: &pe64::flow::StubReport) -> String {
    let mut s = String::from("{\n");
    s.push_str("    \"heuristic\": true,\n");
    s.push_str(&format!("    \"from_index\": {},\n    \"to_index\": {},\n    \"window\": {},\n",
        r.from.map(|v| v.to_string()).unwrap_or("null".into()), r.to.map(|v| v.to_string()).unwrap_or("null".into()), r.window));
    s.push_str(&format!("    \"distinct_targets\": {},\n    \"readable_targets\": {},\n    \"fully_decoded\": {},\n    \"partially_decoded\": {},\n",
        r.distinct_targets, r.readable_targets, r.fully_decoded, r.partially_decoded));
    s.push_str(&format!("    \"cluster_approach\": {},\n    \"pattern_clusters\": {},\n    \"skeleton_clusters\": {},\n",
        jstr(r.approach), r.pattern_clusters, r.skeleton_clusters));
    s.push_str(&format!("    \"top10_share\": {:.4},\n    \"top50_share\": {:.4},\n", r.top10_share, r.top50_share));
    s.push_str(&format!("    \"targets_high_entropy_blocks\": {},\n    \"targets_normal_blocks\": {},\n",
        r.targets_high_entropy_blocks, r.targets_normal_blocks));
    let cs: Vec<String> = r.clusters.iter().map(|c| format!(
        "{{ \"count\": {}, \"pattern\": {}, \"mnemonics\": [{}], \"fully_decoded\": {} }}",
        c.count, jstr(&c.pattern), c.mnemonics.iter().map(|m| jstr(m)).collect::<Vec<_>>().join(", "), c.fully_decoded)).collect();
    s.push_str(&format!("    \"clusters\": [{}],\n", cs.join(", ")));
    s.push_str(&format!("    \"warnings\": {}\n  }}", json_warns(&r.warnings)));
    s
}

fn print_buckets(img: &PeImage, b: &pe64::flow::BucketReport, top: usize) {
    println!("    Source section has no .pdata: grouping sources into {}-byte address buckets", b.bucket);
    println!("    Buckets with sites: {}   sites {}   distinct targets {}", b.buckets_with_sites, b.sites, b.distinct_targets);
    println!("    Top {} buckets by site count", top.min(b.top.len()).max(b.top.len()));
    println!("    {:>10}  {:>8}  {:>8}", "Bucket", "Sites", "Targets");
    for (start, sites, tg) in &b.top {
        println!("    {:>10}  {:>8}  {:>8}", hex(*start as u64, 8), sites, tg);
    }
    let _ = img;
}

fn pairing_lines(img: &PeImage, p: &pe64::flow::PairingReport) -> Vec<String> {
    let mut v = Vec::new();
    v.push("Return pairing (HEURISTIC: reverse direct targets compared with forward site + 5)".to_string());
    v.push(format!(
        "  Forward {} -> {}: {} sites   reverse {} -> {}: {} sites",
        label(img, p.a), label(img, p.b), p.forward_sites, label(img, p.b), label(img, p.a), p.reverse_sites
    ));
    v.push(format!("  Reverse sites paired (T == S + 5):     {:>8} ({:.2}%)", p.reverse_sites_paired, pct(p.reverse_sites_paired, p.reverse_sites)));
    v.push(format!(
        "  Reverse distinct targets: {}   paired: {} ({:.2}%)",
        p.reverse_distinct_targets, p.reverse_distinct_paired, pct(p.reverse_distinct_paired, p.reverse_distinct_targets)
    ));
    v.push(format!("  Forward sites with a matching return:  {:>8} ({:.2}%)", p.forward_sites_with_return, pct(p.forward_sites_with_return, p.forward_sites)));
    v.push(format!(
        "  Near-misses (T in S+5+1 ..= S+5+16), unpaired: sites {} ({:.2}%)   distinct targets {}",
        p.reverse_sites_near_miss, pct(p.reverse_sites_near_miss, p.reverse_sites), p.reverse_distinct_near_miss
    ));
    v
}

fn print_pairing(img: &PeImage, p: &pe64::flow::PairingReport) {
    for line in pairing_lines(img, p) {
        println!("{line}");
    }
    warn_list(&p.warnings);
}

fn pairing_json(p: &pe64::flow::PairingReport) -> String {
    let mut s = String::from("{\n    \"heuristic\": true,\n");
    s.push_str(&format!("    \"forward_from_index\": {},\n    \"forward_to_index\": {},\n",
        p.a.map(|v| v.to_string()).unwrap_or("null".into()), p.b.map(|v| v.to_string()).unwrap_or("null".into())));
    s.push_str(&format!("    \"forward_sites\": {},\n    \"reverse_sites\": {},\n    \"reverse_sites_paired\": {},\n",
        p.forward_sites, p.reverse_sites, p.reverse_sites_paired));
    s.push_str(&format!("    \"reverse_distinct_targets\": {},\n    \"reverse_distinct_paired\": {},\n    \"forward_sites_with_return\": {},\n",
        p.reverse_distinct_targets, p.reverse_distinct_paired, p.forward_sites_with_return));
    s.push_str(&format!("    \"reverse_sites_near_miss\": {},\n    \"reverse_distinct_near_miss\": {},\n",
        p.reverse_sites_near_miss, p.reverse_distinct_near_miss));
    s.push_str(&format!("    \"warnings\": {}\n  }}", json_warns(&p.warnings)));
    s
}

// ------------------------------------------------------------ JSON builders

fn exports_json(r: &pe64::meta::ExportReport, full: bool) -> String {
    let mut s = String::from("{\n");
    s.push_str(&format!("    \"present\": {},\n", r.present));
    s.push_str(&format!("    \"dll_name\": {},\n", r.dll_name.as_deref().map(jstr).unwrap_or_else(|| "null".into())));
    s.push_str(&format!("    \"ordinal_base\": {},\n", r.ordinal_base));
    s.push_str(&format!("    \"entry_count\": {},\n", r.entries.len()));
    s.push_str(&format!("    \"named_count\": {},\n", r.named_count));
    s.push_str(&format!("    \"forwarder_count\": {},\n", r.forwarder_count));
    if full {
        s.push_str("    \"entries\": [");
        for (i, e) in r.entries.iter().enumerate() {
            if i > 0 { s.push(','); }
            let names: Vec<String> = e.names.iter().map(|n| jstr(n)).collect();
            let fwd = e.forwarder.as_deref().map(jstr).unwrap_or_else(|| "null".into());
            s.push_str(&format!("\n      {{ \"ordinal\": {}, \"rva\": {}, \"names\": [{}], \"forwarder\": {} }}", e.ordinal, e.rva, names.join(", "), fwd));
        }
        s.push_str(if r.entries.is_empty() { "],\n" } else { "\n    ],\n" });
    }
    s.push_str(&format!("    \"warnings\": {}\n  }}", json_warns(&r.warnings)));
    s
}

fn relocs_json(img: &PeImage, r: &pe64::meta::RelocReport) -> String {
    let mut s = String::from("{\n");
    s.push_str(&format!("    \"present\": {},\n", r.present));
    s.push_str(&format!("    \"directory_rva\": {},\n    \"directory_size\": {},\n", r.directory_rva, r.directory_size));
    s.push_str(&format!(
        "    \"directory_section\": {},\n",
        r.directory_section.map(|i| format!("{{ \"section_index\": {i}, \"name\": {} }}", jstr(&img.sections[i].name()))).unwrap_or_else(|| "null".into())
    ));
    s.push_str(&format!("    \"block_count\": {},\n    \"entry_count\": {},\n", r.block_count, r.entry_count));
    let types: Vec<String> = (0..16).filter(|&t| r.type_counts[t] > 0).map(|t| format!("{{ \"type\": {t}, \"name\": {}, \"count\": {} }}", jstr(pe64::meta::reloc_type_name(t as u16)), r.type_counts[t])).collect();
    s.push_str(&format!("    \"types\": [{}],\n", types.join(", ")));
    let per: Vec<String> = (0..r.per_section.len()).map(|i| format!("{{ \"section_index\": {i}, \"name\": {}, \"fixups\": {} }}", jstr(&img.sections[i].name()), r.per_section[i])).collect();
    s.push_str(&format!("    \"fixups_per_section\": [{}],\n", per.join(", ")));
    s.push_str(&format!("    \"fixups_outside_sections\": {},\n", r.outside_sections));
    s.push_str(&format!("    \"warnings\": {}\n  }}", json_warns(&r.warnings)));
    s
}

fn tls_json(r: &pe64::meta::TlsReport) -> String {
    let mut s = String::from("{\n");
    s.push_str(&format!("    \"present\": {},\n", r.present));
    s.push_str(&format!("    \"raw_data_start_va\": {},\n    \"raw_data_end_va\": {},\n", r.raw_data_start_va, r.raw_data_end_va));
    s.push_str(&format!("    \"index_va\": {},\n    \"callbacks_va\": {},\n", r.index_va, r.callbacks_va));
    s.push_str(&format!("    \"size_of_zero_fill\": {},\n    \"characteristics\": {},\n", r.size_of_zero_fill, r.characteristics));
    let cbs: Vec<String> = r.callbacks.iter().map(|c| format!(
        "{{ \"va\": {}, \"rva\": {}, \"section_index\": {} }}",
        c.va,
        c.rva.map(|x| x.to_string()).unwrap_or_else(|| "null".into()),
        c.section_index.map(|x| x.to_string()).unwrap_or_else(|| "null".into())
    )).collect();
    s.push_str(&format!("    \"callbacks\": [{}],\n", cbs.join(", ")));
    s.push_str(&format!("    \"warnings\": {}\n  }}", json_warns(&r.warnings)));
    s
}

fn debug_json(r: &pe64::meta::DebugReport) -> String {
    let mut s = String::from("{\n");
    s.push_str(&format!("    \"present\": {},\n", r.present));
    let es: Vec<String> = r.entries.iter().map(|e| {
        let cv = match &e.codeview {
            Some(c) => format!("{{ \"guid\": {}, \"age\": {}, \"pdb_path\": {} }}", jstr(&c.guid), c.age, jstr(&c.pdb_path)),
            None => "null".into(),
        };
        format!(
            "{{ \"type\": {}, \"type_name\": {}, \"timestamp\": {}, \"size_of_data\": {}, \"rva\": {}, \"file_pointer\": {}, \"codeview\": {} }}",
            e.kind, jstr(e.type_name), e.timestamp, e.size_of_data, e.address_of_raw_data, e.pointer_to_raw_data, cv
        )
    }).collect();
    s.push_str(&format!("    \"entries\": [{}],\n", es.join(", ")));
    s.push_str(&format!("    \"warnings\": {}\n  }}", json_warns(&r.warnings)));
    s
}

fn version_json(r: &pe64::meta::VersionReport) -> String {
    let mut s = String::from("{\n");
    s.push_str(&format!("    \"present\": {},\n    \"found\": {},\n", r.present, r.found));
    s.push_str(&format!("    \"fixed_file_version\": {},\n", r.fixed_file_version.as_deref().map(jstr).unwrap_or_else(|| "null".into())));
    s.push_str(&format!("    \"fixed_product_version\": {},\n", r.fixed_product_version.as_deref().map(jstr).unwrap_or_else(|| "null".into())));
    let kv: Vec<String> = r.strings.iter().map(|(k, v)| format!("{}: {}", jstr(k), jstr(v))).collect();
    s.push_str(&format!("    \"strings\": {{ {} }},\n", kv.join(", ")));
    s.push_str(&format!("    \"warnings\": {}\n  }}", json_warns(&r.warnings)));
    s
}

fn hash_json(img: &PeImage, data: &[u8]) -> String {
    let mut s = String::from("{\n");
    s.push_str(&format!("    \"file\": {},\n", jstr(&pe64::sha256::sha256_hex(data))));
    let secs: Vec<String> = (0..img.sections.len()).map(|i| {
        let raw = pe64::entropy::section_raw(img, data, i);
        format!("{{ \"section_index\": {i}, \"name\": {}, \"raw_size\": {}, \"sha256\": {} }}", jstr(&img.sections[i].name()), raw.len(), jstr(&pe64::sha256::sha256_hex(raw)))
    }).collect();
    s.push_str(&format!("    \"sections\": [{}]\n  }}", secs.join(", ")));
    s
}

fn entropy_json(rows: &[pe64::entropy::SectionEntropy]) -> String {
    let mut items = Vec::new();
    for r in rows {
        let blocks = match &r.blocks {
            Some(b) => {
                let h: Vec<String> = (0..9).map(|k| format!("{{ \"range\": {}, \"count\": {} }}", jstr(pe64::entropy::BUCKET_LABELS[k]), b.histogram[k])).collect();
                format!(
                    "{{ \"blocks\": {}, \"min\": {:.4}, \"max\": {:.4}, \"mean\": {:.4}, \"above_7_2\": {}, \"histogram\": [{}] }}",
                    b.blocks, b.min, b.max, b.mean, b.above_threshold, h.join(", ")
                )
            }
            None => "null".into(),
        };
        items.push(format!(
            "{{ \"section_index\": {}, \"name\": {}, \"raw_size\": {}, \"executable\": {}, \"entropy\": {:.4}, \"block_stats\": {} }}",
            r.index, jstr(&r.name), r.raw_size, r.executable, r.entropy, blocks
        ));
    }
    format!("{{\n    \"sections\": [{}]\n  }}", items.join(", "))
}

fn xrefs_json_ext(
    img: &PeImage,
    r: &pe64::xrefs::XrefReport,
    extras: &[(usize, Option<pe64::flow::BucketReport>, Option<pe64::flow::PairingReport>)],
) -> String {
    let mut s = String::from("{\n");
    s.push_str("    \"heuristic\": true,\n");
    s.push_str(&format!("    \"scan_mode\": {},\n", jstr(r.mode)));
    s.push_str(&format!("    \"bytes_scanned\": {},\n", r.bytes_scanned));
    s.push_str(&format!("    \"direct_calls\": {},\n    \"direct_jmps\": {},\n", r.direct_calls, r.direct_jmps));
    let ps: Vec<String> = r.pairs.iter().map(|p| format!(
        "{{ \"from\": {{}}, \"to\": {{}}, \"from_index\": {}, \"to_index\": {}, \"calls\": {}, \"jumps\": {}, \"plausible\": {} }}",
        p.from, p.to, p.calls, p.jumps, p.plausible
    ).replacen("{}", &jstr(&img.sections[p.from].name()), 1).replacen("{}", &jstr(&img.sections[p.to].name()), 1)).collect();
    s.push_str(&format!("    \"pairs\": [{}],\n", ps.join(", ")));
    let outs: Vec<String> = r.exec_sections.iter().map(|&i| format!("{{ \"section_index\": {i}, \"outside_image\": {}, \"non_executable_target\": {} }}", r.target_outside_image[i], r.target_non_exec[i])).collect();
    s.push_str(&format!("    \"other_targets_by_source\": [{}],\n", outs.join(", ")));
    let ind = &r.indirect;
    s.push_str(&format!(
        "    \"indirect\": {{ \"call_sites\": {}, \"jmp_sites\": {}, \"slot_in_image\": {}, \"slot_outside_image\": {}, \"resolved_targets\": {}, \"unresolved_or_import_slots\": {} }},\n",
        ind.call_sites, ind.jmp_sites, ind.slot_in_image, ind.slot_outside_image, ind.resolved_targets, ind.import_slots
    ));
    let fp = &r.fp;
    s.push_str(&format!(
        "    \"false_positive_estimate\": {{ \"e8_e9_bytes\": {}, \"in_executable_target\": {}, \"expected_random_in_executable\": {:.2}, \"control_e8_e9_bytes\": {}, \"control_in_executable\": {} }},\n",
        fp.direct_opcode_bytes, fp.direct_in_exec, fp.expected_random_in_exec, fp.control_opcode_bytes, fp.control_in_exec
    ));
    let mut ds = Vec::new();
    for d in &r.details {
        let tops: Vec<String> = d.top_sources.iter().map(|t| format!("{{ \"begin\": {}, \"end\": {}, \"sites\": {}, \"plausible_sites\": {} }}", t.begin, t.end, t.sites, t.plausible_sites)).collect();
        let mut item = format!(
            "{{ \"from_index\": {}, \"to_index\": {}, \"sites\": {}, \"plausible_sites\": {}, \"distinct_targets\": {}, \"sites_in_known_function\": {}, \"sites_outside_functions\": {}, \"top_sources\": [{}]",
            d.from, d.to, d.sites, d.plausible_sites, d.distinct_targets, d.sites_in_known_function, d.sites_outside_functions, tops.join(", ")
        );
        if let Some((_, b, pr)) = extras.get(ds.len()) {
            if let Some(b) = b {
                let bs: Vec<String> = b.top.iter().map(|(st, c, t)| format!("{{ \"start\": {st}, \"sites\": {c}, \"distinct_targets\": {t} }}")).collect();
                item.push_str(&format!(", \"source_buckets\": {{ \"bucket_size\": {}, \"buckets_with_sites\": {}, \"sites\": {}, \"distinct_targets\": {}, \"top\": [{}] }}",
                    b.bucket, b.buckets_with_sites, b.sites, b.distinct_targets, bs.join(", ")));
            }
            if let Some(p) = pr {
                let pj = pairing_json(p).replace('\n', " ");
                item.push_str(&format!(", \"pairing\": {pj}"));
            }
        }
        item.push_str(" }");
        ds.push(item);
    }
    s.push_str(&format!("    \"plausible_enabled\": {},\n", r.plausible_enabled));
    s.push_str(&format!("    \"details\": [{}],\n", ds.join(", ")));
    s.push_str(&format!("    \"warnings\": {}\n  }}", json_warns(&r.warnings)));
    s
}

// ------------------------------------------------------------ main

#[derive(Default)]
struct Opts {
    json: bool,
    imports: bool,
    functions: bool,
    summary_only: bool,
    all: bool,
    limit: Option<usize>,
    exports: bool,
    relocs: bool,
    tls: bool,
    debug: bool,
    version: bool,
    hash: bool,
    entropy: bool,
    entropy_map: Option<String>,
    xrefs: bool,
    xref_density: bool,
    all_analysis: bool,
    pdata_only: bool,
    plausible: bool,
    xfrom: Option<usize>,
    xto: Option<usize>,
    top: usize,
    detours: bool,
    list_patched: bool,
    stubs: bool,
    stub_window: usize,
    pairing: bool,
    bucket: u32,
}

fn parse_num(v: &str, what: &str) -> Result<usize, String> {
    v.parse::<usize>().map_err(|_| format!("invalid {what} value '{v}'"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut o = Opts { top: 20, stub_window: 32, bucket: 65536, ..Default::default() };
    let mut path: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let take_num = |i: &mut usize, what: &str| -> Result<usize, String> {
            *i += 1;
            match args.get(*i) {
                Some(v) => parse_num(v, what),
                None => Err(format!("{what} requires a number")),
            }
        };
        match a {
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("er-pe-inspect {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--json" => o.json = true,
            "--imports" => o.imports = true,
            "--functions" => o.functions = true,
            "--summary-only" => o.summary_only = true,
            "--all" => o.all = true,
            "--exports" => o.exports = true,
            "--relocs" => o.relocs = true,
            "--tls" => o.tls = true,
            "--debug" => o.debug = true,
            "--version-info" => o.version = true,
            "--hash" => o.hash = true,
            "--entropy" => o.entropy = true,
            "--entropy-map" => {
                i += 1;
                match args.get(i).map(|s| s.as_str()) {
                    Some(fmt @ ("json" | "csv")) => o.entropy_map = Some(fmt.to_string()),
                    Some(fmt) => return usage_error(&format!("--entropy-map format must be json or csv, got '{fmt}'")),
                    None => return usage_error("--entropy-map requires json or csv"),
                }
            }
            "--xrefs" => o.xrefs = true,
            "--xref-density" => o.xref_density = true,
            "--all-analysis" => o.all_analysis = true,
            "--detours" => o.detours = true,
            "--list-patched" => o.list_patched = true,
            "--stubs" => o.stubs = true,
            "--pairing" => o.pairing = true,
            "--stub-window" => match take_num(&mut i, "--stub-window") { Ok(n) => o.stub_window = n, Err(e) => return usage_error(&e) },
            "--bucket" => match take_num(&mut i, "--bucket") { Ok(n) => o.bucket = n as u32, Err(e) => return usage_error(&e) },
            "--xrefs-pdata-only" => o.pdata_only = true,
            "--xrefs-plausible" => o.plausible = true,
            "--limit" => match take_num(&mut i, "--limit") { Ok(n) => o.limit = Some(n), Err(e) => return usage_error(&e) },
            "--top" => match take_num(&mut i, "--top") { Ok(n) => o.top = n, Err(e) => return usage_error(&e) },
            "--xrefs-from" => match take_num(&mut i, "--xrefs-from") { Ok(n) => o.xfrom = Some(n), Err(e) => return usage_error(&e) },
            "--xrefs-to" => match take_num(&mut i, "--xrefs-to") { Ok(n) => o.xto = Some(n), Err(e) => return usage_error(&e) },
            s if s.starts_with("--limit=") => match parse_num(&s[8..], "--limit") { Ok(n) => o.limit = Some(n), Err(e) => return usage_error(&e) },
            s if s.starts_with('-') && s.len() > 1 => return usage_error(&format!("unknown option '{s}'")),
            s => {
                if path.is_some() {
                    return usage_error(&format!("unexpected extra argument '{s}'"));
                }
                path = Some(s.to_string());
            }
        }
        i += 1;
    }
    let Some(path) = path else { return usage_error("missing <path>") };
    if o.list_patched && !o.detours {
        return usage_error("--list-patched requires --detours");
    }
    if o.stub_window != 32 && !o.stubs {
        return usage_error("--stub-window requires --stubs");
    }
    if o.stubs && (o.stub_window == 0 || o.stub_window > 256) {
        return usage_error("--stub-window must be between 1 and 256");
    }
    if o.bucket != 65536 {
        if !o.xrefs && !o.all_analysis {
            return usage_error("--bucket requires --xrefs");
        }
        if o.bucket < 4096 || !o.bucket.is_power_of_two() {
            return usage_error("--bucket must be a power of two and at least 4096");
        }
    }
    if (o.summary_only || o.all || o.limit.is_some()) && !o.functions && !(o.summary_only && o.detours && !o.all && o.limit.is_none()) {
        return usage_error("--summary-only, --limit and --all require --functions");
    }
    if o.summary_only && (o.all || o.limit.is_some()) {
        return usage_error("--summary-only cannot be combined with --limit or --all");
    }
    let newflow = o.detours || o.stubs || o.pairing;
    if (o.pdata_only || o.plausible) && !o.xrefs && !o.all_analysis {
        return usage_error("--xrefs-pdata-only and --xrefs-plausible require --xrefs");
    }
    if o.top != 20 && !o.xrefs && !o.all_analysis && !o.stubs {
        return usage_error("--top requires --xrefs or --stubs");
    }
    let xref_mods = o.xfrom.is_some() || o.xto.is_some();
    if xref_mods && !o.xrefs && !o.all_analysis && !newflow {
        return usage_error("--xrefs-pdata-only, --xrefs-plausible, --xrefs-from, --xrefs-to and --top require --xrefs");
    }

    // Read-only access to the input file.
    let data = match std::fs::read(Path::new(&path)) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: cannot read '{path}': {e}");
            return ExitCode::from(1);
        }
    };
    let img = match pe64::parse(&data) {
        Ok(img) => img,
        Err(e) => {
            if o.json {
                let msg = e.to_string().replace('\\', "\\\\").replace('"', "\\\"");
                println!("{{\n  \"error\": \"{msg}\"\n}}");
            }
            eprintln!("error: '{path}': {e}");
            return ExitCode::from(1);
        }
    };

    let any_new = newflow
        || o.exports
        || o.relocs
        || o.tls
        || o.debug
        || o.version
        || o.hash
        || o.entropy
        || o.entropy_map.is_some()
        || o.xrefs
        || o.xref_density
        || o.all_analysis;
    if !o.imports && !o.functions && !any_new {
        if o.json {
            let base = img.to_json();
            let trimmed = base.trim_end().trim_end_matches('}').trim_end();
            let notes = collect_notes(&img);
            println!("{trimmed},\n{}\n}}", notes.to_json_members("  "));
        } else {
            print_text(&path, &img);
        }
        return ExitCode::SUCCESS;
    }

    let aa = o.all_analysis;
    let want_imports = o.imports || aa;
    let want_functions = o.functions || aa;
    let want_exports = o.exports || aa;
    let want_relocs = o.relocs || aa;
    let want_tls = o.tls || aa;
    let want_debug = o.debug || aa;
    let want_version = o.version || aa;
    let want_hash = o.hash || aa;
    let want_entropy = o.entropy || aa;
    let want_entropy_map = o.entropy_map.is_some() || aa;
    let want_xrefs = o.xrefs || aa;
    let want_density = o.xref_density || aa;
    let want_detours = o.detours || aa;
    let want_stubs = o.stubs || aa;
    let want_pairs = o.pairing || aa;
    let map_fmt = o.entropy_map.as_deref().unwrap_or("json");
    let only_csv = want_entropy_map
        && map_fmt == "csv"
        && !o.json
        && !aa
        && !o.imports
        && !o.functions
        && !o.exports
        && !o.relocs
        && !o.tls
        && !o.debug
        && !o.version
        && !o.hash
        && !o.entropy
        && !o.xrefs
        && !o.xref_density
        && !o.detours
        && !o.stubs
        && !o.pairing;
    if only_csv {
        println!("{}", pe64::entropy::entropy_map(&img, &data).to_csv());
        return ExitCode::SUCCESS;
    }
    let keyed = want_entropy_map || want_density || want_detours || want_stubs || want_pairs;

    // Collect (key, json, text-printer) in a stable order.
    let mut json_parts: Vec<String> = Vec::new();
    macro_rules! sep {
        () => {
            if !o.json {
                println!();
            }
        };
    }
    if !o.json {
        println!("File: {path}");
        println!();
        if keyed {
            print!("{}", pe64::key::version_key(&img, &data).to_text());
            println!();
        }
    } else if keyed {
        json_parts.push(format!("  \"version_key\": {}", pe64::key::version_key(&img, &data).to_json()));
    }

    if want_imports {
        let r = parse_import_report(&img, &data);
        if o.json {
            json_parts.push(r.to_json_members("  "));
        } else {
            print_import_table("Imports (directory 1)", &r.imports);
            print_import_table("Delay-load imports (directory 13)", &r.delay_imports);
            println!(
                "Grand total: {} DLLs, {} functions",
                r.imports.dlls.len() + r.delay_imports.dlls.len(),
                r.imports.function_count() + r.delay_imports.function_count()
            );
        }
    }
    if want_functions {
        sep!();
        let r = parse_functions(&img, &data);
        // In --all-analysis, omit the full entry listing unless --functions was also requested.
        let summary = o.summary_only || (aa && !o.functions);
        if o.json {
            json_parts.push(format!("  \"functions\": {}", r.to_json("  ", summary, o.limit)));
        } else {
            print_functions(&path, &img, &r, summary, o.limit, o.all);
        }
    }
    if want_exports {
        sep!();
        let r = pe64::meta::parse_exports(&img, &data);
        let full = !aa || o.exports;
        if o.json { json_parts.push(format!("  \"exports\": {}", exports_json(&r, full))); } else { print_exports(&r, full); }
    }
    if want_relocs {
        sep!();
        let r = pe64::meta::parse_relocs(&img, &data);
        if o.json { json_parts.push(format!("  \"relocations\": {}", relocs_json(&img, &r))); } else { print_relocs(&img, &r); }
    }
    if want_tls {
        sep!();
        let r = pe64::meta::parse_tls(&img, &data);
        if o.json { json_parts.push(format!("  \"tls\": {}", tls_json(&r))); } else { print_tls(&img, &r); }
    }
    if want_debug {
        sep!();
        let r = pe64::meta::parse_debug(&img, &data);
        if o.json { json_parts.push(format!("  \"debug\": {}", debug_json(&r))); } else { print_debug(&r); }
    }
    if want_version {
        sep!();
        let r = pe64::meta::parse_version(&img, &data);
        if o.json { json_parts.push(format!("  \"version_info\": {}", version_json(&r))); } else { print_version(&r); }
    }
    if want_hash {
        sep!();
        if o.json { json_parts.push(format!("  \"sha256\": {}", hash_json(&img, &data))); } else { print_hash(&img, &data); }
    }
    if want_entropy {
        sep!();
        let rows = pe64::entropy::section_entropies(&img, &data);
        if o.json { json_parts.push(format!("  \"entropy\": {}", entropy_json(&rows))); } else { print_entropy(&rows); }
    }
    if want_entropy_map {
        sep!();
        let map = pe64::entropy::entropy_map(&img, &data);
        if o.json {
            json_parts.push(format!("  \"entropy_map\": {}", map.to_json()));
        } else if map_fmt == "csv" {
            println!("{}", map.to_csv());
        } else {
            print!("{}", map.to_text());
        }
    }
    if want_density {
        sep!();
        let d = pe64::density::xref_density(&img, &data);
        if o.json { json_parts.push(format!("  \"xref_density\": {}", d.to_json())); } else { print!("{}", d.to_text()); }
    }
    if want_xrefs {
        sep!();
        let xo = pe64::xrefs::XrefOptions {
            mode: if o.pdata_only { pe64::xrefs::ScanMode::PdataOnly } else { pe64::xrefs::ScanMode::All },
            detail_from: o.xfrom,
            detail_to: o.xto,
            top: o.top,
            plausible: o.plausible,
        };
        let r = pe64::xrefs::scan_xrefs(&img, &data, &xo);
        let mut extras: Vec<(usize, Option<pe64::flow::BucketReport>, Option<pe64::flow::PairingReport>)> = Vec::new();
        for d in &r.details {
            let src_pd = pe64::flow::section_has_pdata(&img, &data, d.from);
            let dst_pd = pe64::flow::section_has_pdata(&img, &data, d.to);
            let buckets = if !src_pd { Some(pe64::flow::analyze_buckets(&img, &data, d.from, d.to, o.bucket, o.top)) } else { None };
            let pairing = if !src_pd && dst_pd { Some(pe64::flow::analyze_pairing(&img, &data, Some(d.to), Some(d.from))) } else { None };
            extras.push((0, buckets, pairing));
        }
        if o.json {
            json_parts.push(format!("  \"xrefs\": {}", xrefs_json_ext(&img, &r, &extras)));
        } else {
            print_xrefs_ext(&img, &r, o.top, &extras);
        }
    }
    if want_detours {
        sep!();
        let r = pe64::flow::analyze_detours(&img, &data, o.xfrom, o.xto);
        let list = !o.summary_only;
        if o.json { json_parts.push(format!("  \"detours\": {}", detours_json(&r, list))); } else { print_detours(&img, &r, o.list_patched && !o.summary_only); }
    }
    if want_stubs {
        sep!();
        let r = pe64::flow::analyze_stubs(&img, &data, o.xfrom, o.xto, o.stub_window, o.top);
        if o.json { json_parts.push(format!("  \"stubs\": {}", stubs_json(&r))); } else { print_stubs(&img, &r); }
    }
    if want_pairs {
        sep!();
        let r = pe64::flow::analyze_pairing(&img, &data, o.xfrom, o.xto);
        if o.json { json_parts.push(format!("  \"pairing\": {}", pairing_json(&r))); } else { print_pairing(&img, &r); }
    }
    if o.json {
        println!("{{\n{}\n}}", json_parts.join(",\n"));
    }
    ExitCode::SUCCESS
}
