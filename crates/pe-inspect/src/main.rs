//! er-pe-inspect: inspect the headers, data directories, sections, imports and
//! exception-directory functions of a PE32+ (64-bit) executable.

use std::path::Path;
use std::process::ExitCode;

use pe64::functions::{parse_functions, FunctionReport};
use pe64::imports::{parse_import_report, ImportReport, ImportSymbol, ImportTable};
use pe64::notes::{collect_notes, has_duplicate_section_names, section_label};
use pe64::{PeImage, DATA_DIRECTORY_NAMES};

const USAGE: &str = "\
er-pe-inspect - PE32+ (64-bit) header, data directory and section inspector

USAGE:
    er-pe-inspect <path> [OPTIONS]
    er-pe-inspect --help | --version

OPTIONS:
    --imports        List imported DLLs and functions (import directory and
                     delay-load import directory), with totals
    --functions      Summarize RUNTIME_FUNCTION entries from the exception
                     directory (.pdata): total count and count per section.
                     Text output lists entries only with --limit N or --all
    --summary-only   With --functions: omit the entry listing (also in JSON)
    --limit N        With --functions: list at most N entries
    --all            With --functions: list every entry in text output
    --json           Print the result as JSON
    -h, --help       Show this help
    -V, --version    Show version

Without --imports or --functions, the header, data directory and section
report is printed, including informational notes (duplicate section names,
data directories outside their usual section, entry point section).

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
    println!("  {:>3}  {:<17} {:>10} {:>10}  Section", "#", "Name", "RVA", "Size");
    for (i, d) in o.data_directories.iter().enumerate() {
        let name = DATA_DIRECTORY_NAMES.get(i).copied().unwrap_or("Unknown");
        let (sizes, sec) = if d.is_present() {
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

fn print_imports(path: &str, r: &ImportReport) {
    println!("File: {path}");
    println!();
    print_import_table("Imports (directory 1)", &r.imports);
    print_import_table("Delay-load imports (directory 13)", &r.delay_imports);
    println!(
        "Grand total: {} DLLs, {} functions",
        r.imports.dlls.len() + r.delay_imports.dlls.len(),
        r.imports.function_count() + r.delay_imports.function_count()
    );
}

fn sec_name(img: &PeImage, idx: Option<usize>) -> String {
    match idx {
        Some(i) => section_label(img, i),
        None => "(none)".to_string(),
    }
}

fn print_functions(path: &str, img: &PeImage, r: &FunctionReport, summary_only: bool, limit: Option<usize>, all: bool) {
    println!("File: {path}");
    println!();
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut json = false;
    let mut imports = false;
    let mut functions = false;
    let mut summary_only = false;
    let mut all = false;
    let mut limit: Option<usize> = None;
    let mut path: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("er-pe-inspect {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--json" => json = true,
            "--imports" => imports = true,
            "--functions" => functions = true,
            "--summary-only" => summary_only = true,
            "--all" => all = true,
            "--limit" => {
                i += 1;
                let Some(v) = args.get(i) else { return usage_error("--limit requires a number") };
                match v.parse::<usize>() {
                    Ok(n) => limit = Some(n),
                    Err(_) => return usage_error(&format!("invalid --limit value '{v}'")),
                }
            }
            s if s.starts_with("--limit=") => {
                let v = &s["--limit=".len()..];
                match v.parse::<usize>() {
                    Ok(n) => limit = Some(n),
                    Err(_) => return usage_error(&format!("invalid --limit value '{v}'")),
                }
            }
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
    if (summary_only || all || limit.is_some()) && !functions {
        return usage_error("--summary-only, --limit and --all require --functions");
    }
    if summary_only && (all || limit.is_some()) {
        return usage_error("--summary-only cannot be combined with --limit or --all");
    }

    let data = match std::fs::read(Path::new(&path)) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: cannot read '{path}': {e}");
            return ExitCode::from(1);
        }
    };
    match pe64::parse(&data) {
        Ok(img) => {
            if !imports && !functions {
                if json {
                    // Insert notes before the closing brace of the base report.
                    let base = img.to_json();
                    let trimmed = base.trim_end().trim_end_matches('}').trim_end();
                    let notes = collect_notes(&img);
                    println!("{trimmed},\n{}\n}}", notes.to_json_members("  "));
                } else {
                    print_text(&path, &img);
                }
                return ExitCode::SUCCESS;
            }
            let imp = if imports { Some(parse_import_report(&img, &data)) } else { None };
            let fun = if functions { Some(parse_functions(&img, &data)) } else { None };
            if json {
                let mut parts = Vec::new();
                if let Some(r) = &imp {
                    parts.push(r.to_json_members("  "));
                }
                if let Some(r) = &fun {
                    parts.push(format!("  \"functions\": {}", r.to_json("  ", summary_only, limit)));
                }
                println!("{{\n{}\n}}", parts.join(",\n"));
            } else {
                if let Some(r) = &imp {
                    print_imports(&path, r);
                    if fun.is_some() {
                        println!();
                    }
                }
                if let Some(r) = &fun {
                    print_functions(&path, &img, r, summary_only, limit, all);
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            if json {
                let msg = e.to_string().replace('\\', "\\\\").replace('"', "\\\"");
                println!("{{\n  \"error\": \"{msg}\"\n}}");
            }
            eprintln!("error: '{path}': {e}");
            ExitCode::from(1)
        }
    }
}
