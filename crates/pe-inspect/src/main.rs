//! er-pe-inspect: inspect the headers, data directories and sections of a
//! PE32+ (64-bit) executable.

use std::path::Path;
use std::process::ExitCode;

use pe64::{PeImage, DATA_DIRECTORY_NAMES};

const USAGE: &str = "\
er-pe-inspect - PE32+ (64-bit) header, data directory and section inspector

USAGE:
    er-pe-inspect <path> [--json]
    er-pe-inspect --help | --version

OPTIONS:
    --json       Print the result as JSON
    -h, --help   Show this help
    -V, --version  Show version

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
    println!("  AddressOfEntryPnt  {}", hex(o.address_of_entry_point as u64, 8));
    if let Some(s) = img.entry_section() {
        println!("  EntryPointSection  {}", s.name());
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
    println!("  SizeOfCode         {}", hex(o.size_of_code as u64, 8));
    println!();
    println!("Data directories");
    println!("  {:>3}  {:<17} {:>10} {:>10}", "#", "Name", "RVA", "Size");
    for (i, d) in o.data_directories.iter().enumerate() {
        let name = DATA_DIRECTORY_NAMES.get(i).copied().unwrap_or("Unknown");
        let note = if d.is_present() { "" } else { "  (not present)" };
        println!(
            "  {:>3}  {:<17} {:>10} {:>10}{}",
            i,
            name,
            hex(d.virtual_address as u64, 8),
            hex(d.size as u64, 8),
            note
        );
    }
    println!();
    println!("Sections ({})", img.sections.len());
    println!(
        "  {:<8} {:>10} {:>10} {:>10} {:>10} {:>4}  {:<10} Flags",
        "Name", "VirtSize", "VirtAddr", "RawSize", "RawPtr", "Perm", "Characteristics"
    );
    for s in &img.sections {
        println!(
            "  {:<8} {:>10} {:>10} {:>10} {:>10} {:>4}  {:<10} {}",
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
    if !img.warnings.is_empty() {
        println!();
        println!("Warnings");
        for w in &img.warnings {
            println!("  - {w}");
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut json = false;
    let mut path: Option<String> = None;
    for a in &args {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("er-pe-inspect {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--json" => json = true,
            s if s.starts_with('-') && s.len() > 1 => {
                eprintln!("error: unknown option '{s}'\n\n{USAGE}");
                return ExitCode::from(2);
            }
            s => {
                if path.is_some() {
                    eprintln!("error: unexpected extra argument '{s}'\n\n{USAGE}");
                    return ExitCode::from(2);
                }
                path = Some(s.to_string());
            }
        }
    }
    let Some(path) = path else {
        eprintln!("error: missing <path>\n\n{USAGE}");
        return ExitCode::from(2);
    };

    let data = match std::fs::read(Path::new(&path)) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: cannot read '{path}': {e}");
            return ExitCode::from(1);
        }
    };
    match pe64::parse(&data) {
        Ok(img) => {
            if json {
                print!("{}", img.to_json());
            } else {
                print_text(&path, &img);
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
