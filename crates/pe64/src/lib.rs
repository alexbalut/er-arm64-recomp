//! Zero-dependency parser for PE32+ (64-bit) Portable Executable images.
//!
//! Parses the DOS header, PE signature, COFF file header, PE32+ optional
//! header (including the data directories) and the section table. All reads
//! are bounds-checked; malformed input yields a [PeError] instead of a panic.
//!
//! Only PE32+ (OptionalHeader.Magic == 0x20b) is accepted. PE32 (32-bit,
//! 0x10b) and ROM images (0x107) are rejected with a descriptive error.

use std::fmt;

pub mod density;
pub mod entropy;
pub mod flow;
pub mod functions;
pub mod imports;
pub mod key;
pub mod ldec;
pub mod meta;
pub mod opaque;
pub mod notes;
pub mod sha256;
pub mod xrefs;


/// Size of the DOS header (IMAGE_DOS_HEADER), in bytes.
pub const DOS_HEADER_SIZE: usize = 64;
/// Size of the COFF file header, in bytes.
pub const COFF_HEADER_SIZE: usize = 20;
/// Minimum size of the fixed part of a PE32+ optional header, in bytes.
pub const PE32PLUS_FIXED_SIZE: usize = 112;
/// Size of one data directory entry, in bytes.
pub const DATA_DIRECTORY_SIZE: usize = 8;
/// Size of one section header, in bytes.
pub const SECTION_HEADER_SIZE: usize = 40;
/// Maximum number of data directories defined by the PE format.
pub const MAX_DATA_DIRECTORIES: usize = 16;

pub const DOS_MAGIC: u16 = 0x5A4D; // "MZ"
pub const PE_SIGNATURE: u32 = 0x0000_4550; // "PE\0\0"
pub const MAGIC_PE32: u16 = 0x10B;
pub const MAGIC_PE32_PLUS: u16 = 0x20B;
pub const MAGIC_ROM: u16 = 0x107;

pub const MACHINE_AMD64: u16 = 0x8664;
pub const MACHINE_ARM64: u16 = 0xAA64;
pub const MACHINE_I386: u16 = 0x014C;

/// Errors produced while parsing a PE image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeError {
    /// The file is too small to contain the structure named.
    Truncated { what: &'static str, offset: usize, needed: usize, available: usize },
    /// e_magic is not MZ.
    BadDosMagic(u16),
    /// e_lfanew points before the end of the DOS header or outside the file.
    InvalidLfanew(u32),
    /// The 4-byte signature at e_lfanew is not PE\0\0.
    BadPeSignature([u8; 4]),
    /// Optional header magic is PE32 (32-bit).
    Pe32NotSupported,
    /// Optional header magic is a ROM image.
    RomImageNotSupported,
    /// Optional header magic is unknown.
    UnknownOptionalMagic(u16),
    /// SizeOfOptionalHeader is too small to hold a PE32+ fixed header.
    OptionalHeaderTooSmall(u16),
    /// The COFF header declares more sections than could fit in the file.
    TooManySections(u16),
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeError::Truncated { what, offset, needed, available } => write!(
                f,
                "truncated file: {what} at offset 0x{offset:x} needs {needed} bytes, only {available} available"
            ),
            PeError::BadDosMagic(m) => write!(f, "not a PE file: bad DOS magic 0x{m:04x} (expected 0x5a4d 'MZ')"),
            PeError::InvalidLfanew(v) => write!(f, "invalid e_lfanew 0x{v:x}: PE header offset is out of range"),
            PeError::BadPeSignature(s) => write!(
                f,
                "bad PE signature {:02x} {:02x} {:02x} {:02x} (expected 50 45 00 00 'PE\\0\\0')",
                s[0], s[1], s[2], s[3]
            ),
            PeError::Pe32NotSupported => write!(f, "PE32 (32-bit, magic 0x10b) image: only PE32+ (64-bit, 0x20b) is supported"),
            PeError::RomImageNotSupported => write!(f, "ROM image (magic 0x107): only PE32+ (64-bit, 0x20b) is supported"),
            PeError::UnknownOptionalMagic(m) => write!(f, "unknown optional header magic 0x{m:04x}"),
            PeError::OptionalHeaderTooSmall(s) => {
                write!(f, "SizeOfOptionalHeader is {s}, too small for a PE32+ header ({PE32PLUS_FIXED_SIZE} bytes minimum)")
            }
            PeError::TooManySections(n) => write!(f, "COFF header declares {n} sections, which cannot fit in the file"),
        }
    }
}

impl std::error::Error for PeError {}

fn need(data: &[u8], offset: usize, len: usize, what: &'static str) -> Result<(), PeError> {
    match offset.checked_add(len) {
        Some(e) if e <= data.len() => Ok(()),
        _ => Err(PeError::Truncated {
            what,
            offset,
            needed: len,
            available: data.len().saturating_sub(offset.min(data.len())),
        }),
    }
}

fn u16_at(data: &[u8], off: usize, what: &'static str) -> Result<u16, PeError> {
    need(data, off, 2, what)?;
    Ok(u16::from_le_bytes([data[off], data[off + 1]]))
}

fn u32_at(data: &[u8], off: usize, what: &'static str) -> Result<u32, PeError> {
    need(data, off, 4, what)?;
    Ok(u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]))
}

fn u64_at(data: &[u8], off: usize, what: &'static str) -> Result<u64, PeError> {
    need(data, off, 8, what)?;
    let mut b = [0u8; 8];
    b.copy_from_slice(&data[off..off + 8]);
    Ok(u64::from_le_bytes(b))
}

/// COFF file header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoffHeader {
    pub machine: u16,
    pub number_of_sections: u16,
    pub time_date_stamp: u32,
    pub pointer_to_symbol_table: u32,
    pub number_of_symbols: u32,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
}

impl CoffHeader {
    pub fn machine_name(&self) -> &'static str {
        machine_name(self.machine)
    }
    pub fn characteristic_flags(&self) -> Vec<&'static str> {
        decode_flags(self.characteristics as u32, COFF_CHARACTERISTICS)
    }
    pub fn is_dll(&self) -> bool {
        self.characteristics & 0x2000 != 0
    }
}

pub fn machine_name(m: u16) -> &'static str {
    match m {
        MACHINE_AMD64 => "AMD64 / x86-64",
        MACHINE_ARM64 => "ARM64",
        MACHINE_I386 => "I386 / x86",
        0x01C4 => "ARMNT (Thumb-2)",
        0x5064 => "RISCV64",
        0x0000 => "UNKNOWN",
        _ => "other",
    }
}

const COFF_CHARACTERISTICS: &[(u32, &str)] = &[
    (0x0001, "RELOCS_STRIPPED"),
    (0x0002, "EXECUTABLE_IMAGE"),
    (0x0004, "LINE_NUMS_STRIPPED"),
    (0x0008, "LOCAL_SYMS_STRIPPED"),
    (0x0020, "LARGE_ADDRESS_AWARE"),
    (0x0080, "BYTES_REVERSED_LO"),
    (0x0100, "32BIT_MACHINE"),
    (0x0200, "DEBUG_STRIPPED"),
    (0x0400, "REMOVABLE_RUN_FROM_SWAP"),
    (0x0800, "NET_RUN_FROM_SWAP"),
    (0x1000, "SYSTEM"),
    (0x2000, "DLL"),
    (0x4000, "UP_SYSTEM_ONLY"),
    (0x8000, "BYTES_REVERSED_HI"),
];

const DLL_CHARACTERISTICS: &[(u32, &str)] = &[
    (0x0020, "HIGH_ENTROPY_VA"),
    (0x0040, "DYNAMIC_BASE"),
    (0x0080, "FORCE_INTEGRITY"),
    (0x0100, "NX_COMPAT"),
    (0x0200, "NO_ISOLATION"),
    (0x0400, "NO_SEH"),
    (0x0800, "NO_BIND"),
    (0x1000, "APPCONTAINER"),
    (0x2000, "WDM_DRIVER"),
    (0x4000, "GUARD_CF"),
    (0x8000, "TERMINAL_SERVER_AWARE"),
];

fn decode_flags(value: u32, table: &'static [(u32, &'static str)]) -> Vec<&'static str> {
    table.iter().filter(|(bit, _)| value & bit != 0).map(|(_, n)| *n).collect()
}

pub fn subsystem_name(s: u16) -> &'static str {
    match s {
        0 => "UNKNOWN",
        1 => "NATIVE",
        2 => "WINDOWS_GUI",
        3 => "WINDOWS_CUI",
        5 => "OS2_CUI",
        7 => "POSIX_CUI",
        9 => "WINDOWS_CE_GUI",
        10 => "EFI_APPLICATION",
        11 => "EFI_BOOT_SERVICE_DRIVER",
        12 => "EFI_RUNTIME_DRIVER",
        13 => "EFI_ROM",
        14 => "XBOX",
        16 => "WINDOWS_BOOT_APPLICATION",
        _ => "other",
    }
}

/// Names of the 16 standard data directories, in index order.
pub const DATA_DIRECTORY_NAMES: [&str; MAX_DATA_DIRECTORIES] = [
    "Export",
    "Import",
    "Resource",
    "Exception",
    "Certificate",
    "BaseReloc",
    "Debug",
    "Architecture",
    "GlobalPtr",
    "TLS",
    "LoadConfig",
    "BoundImport",
    "IAT",
    "DelayImport",
    "CLRRuntimeHeader",
    "Reserved",
];

pub const DIR_EXPORT: usize = 0;
pub const DIR_IMPORT: usize = 1;
pub const DIR_RESOURCE: usize = 2;
/// Exception directory: the .pdata table of RUNTIME_FUNCTION entries on x64.
pub const DIR_EXCEPTION: usize = 3;
pub const DIR_CERTIFICATE: usize = 4;
pub const DIR_BASERELOC: usize = 5;
pub const DIR_DEBUG: usize = 6;
pub const DIR_TLS: usize = 9;
pub const DIR_LOAD_CONFIG: usize = 10;
pub const DIR_IAT: usize = 12;
pub const DIR_DELAY_IMPORT: usize = 13;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

impl DataDirectory {
    pub fn is_present(&self) -> bool {
        self.virtual_address != 0 || self.size != 0
    }
}

/// PE32+ optional header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionalHeader64 {
    pub magic: u16,
    pub major_linker_version: u8,
    pub minor_linker_version: u8,
    pub size_of_code: u32,
    pub size_of_initialized_data: u32,
    pub size_of_uninitialized_data: u32,
    pub address_of_entry_point: u32,
    pub base_of_code: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub major_os_version: u16,
    pub minor_os_version: u16,
    pub major_image_version: u16,
    pub minor_image_version: u16,
    pub major_subsystem_version: u16,
    pub minor_subsystem_version: u16,
    pub win32_version_value: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub size_of_stack_reserve: u64,
    pub size_of_stack_commit: u64,
    pub size_of_heap_reserve: u64,
    pub size_of_heap_commit: u64,
    pub loader_flags: u32,
    pub number_of_rva_and_sizes: u32,
    /// Data directories actually present in the header (may be fewer than 16).
    pub data_directories: Vec<DataDirectory>,
}

impl OptionalHeader64 {
    /// Returns the directory at index, or None if the header does not
    /// contain that many directories.
    pub fn directory(&self, index: usize) -> Option<DataDirectory> {
        self.data_directories.get(index).copied()
    }
    pub fn dll_characteristic_flags(&self) -> Vec<&'static str> {
        decode_flags(self.dll_characteristics as u32, DLL_CHARACTERISTICS)
    }
    pub fn subsystem_name(&self) -> &'static str {
        subsystem_name(self.subsystem)
    }
}

/// Section header characteristics bits.
pub const SCN_CNT_CODE: u32 = 0x0000_0020;
pub const SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
pub const SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
pub const SCN_MEM_NOT_CACHED: u32 = 0x0400_0000;
pub const SCN_MEM_NOT_PAGED: u32 = 0x0800_0000;
pub const SCN_MEM_SHARED: u32 = 0x1000_0000;
pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const SCN_MEM_READ: u32 = 0x4000_0000;
pub const SCN_MEM_WRITE: u32 = 0x8000_0000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionHeader {
    /// Raw 8-byte name (NUL padded).
    pub raw_name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub pointer_to_relocations: u32,
    pub pointer_to_linenumbers: u32,
    pub number_of_relocations: u16,
    pub number_of_linenumbers: u16,
    pub characteristics: u32,
}

impl SectionHeader {
    /// Section name decoded as UTF-8 lossily, trailing NULs removed.
    pub fn name(&self) -> String {
        let end = self.raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        String::from_utf8_lossy(&self.raw_name[..end]).into_owned()
    }
    pub fn is_readable(&self) -> bool {
        self.characteristics & SCN_MEM_READ != 0
    }
    pub fn is_writable(&self) -> bool {
        self.characteristics & SCN_MEM_WRITE != 0
    }
    pub fn is_executable(&self) -> bool {
        self.characteristics & SCN_MEM_EXECUTE != 0
    }
    /// Compact permission string such as r-x, rw-, r--.
    pub fn permissions(&self) -> String {
        format!(
            "{}{}{}",
            if self.is_readable() { 'r' } else { '-' },
            if self.is_writable() { 'w' } else { '-' },
            if self.is_executable() { 'x' } else { '-' },
        )
    }
    pub fn characteristic_flags(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        let c = self.characteristics;
        for (bit, name) in [
            (SCN_CNT_CODE, "CNT_CODE"),
            (SCN_CNT_INITIALIZED_DATA, "CNT_INITIALIZED_DATA"),
            (SCN_CNT_UNINITIALIZED_DATA, "CNT_UNINITIALIZED_DATA"),
            (SCN_MEM_DISCARDABLE, "MEM_DISCARDABLE"),
            (SCN_MEM_NOT_CACHED, "MEM_NOT_CACHED"),
            (SCN_MEM_NOT_PAGED, "MEM_NOT_PAGED"),
            (SCN_MEM_SHARED, "MEM_SHARED"),
            (SCN_MEM_EXECUTE, "MEM_EXECUTE"),
            (SCN_MEM_READ, "MEM_READ"),
            (SCN_MEM_WRITE, "MEM_WRITE"),
        ] {
            if c & bit != 0 {
                v.push(name);
            }
        }
        v
    }
    /// True if rva falls within this section's virtual extent
    /// (the larger of virtual size and raw size, as the loader maps it).
    pub fn contains_rva(&self, rva: u32) -> bool {
        let span = self.virtual_size.max(self.size_of_raw_data);
        rva >= self.virtual_address && (rva - self.virtual_address) < span
    }
}

/// A parsed PE32+ image (headers only; section contents are not copied).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeImage {
    pub file_size: usize,
    pub e_lfanew: u32,
    pub coff: CoffHeader,
    pub optional: OptionalHeader64,
    pub sections: Vec<SectionHeader>,
    /// Non-fatal anomalies (e.g. unusual machine type, section raw data past EOF).
    pub warnings: Vec<String>,
}

impl PeImage {
    /// Find the section containing rva.
    pub fn section_for_rva(&self, rva: u32) -> Option<&SectionHeader> {
        self.sections.iter().find(|s| s.contains_rva(rva))
    }
    /// Index of the section containing rva.
    pub fn section_index_for_rva(&self, rva: u32) -> Option<usize> {
        self.sections.iter().position(|s| s.contains_rva(rva))
    }

    /// Read len bytes starting at rva, requiring the whole range to be backed
    /// by file data (inside the headers or within one section's raw data).
    pub fn bytes_at_rva<'a>(&self, data: &'a [u8], rva: u32, len: usize) -> Option<&'a [u8]> {
        let start = if rva < self.optional.size_of_headers {
            let end_rva = (rva as u64).checked_add(len as u64)?;
            if end_rva > self.optional.size_of_headers as u64 {
                return None;
            }
            rva as usize
        } else {
            let s = self.section_for_rva(rva)?;
            let delta = (rva - s.virtual_address) as u64;
            if delta.checked_add(len as u64)? > s.size_of_raw_data as u64 {
                return None;
            }
            (s.pointer_to_raw_data as u64 + delta) as usize
        };
        let end = start.checked_add(len)?;
        data.get(start..end)
    }

    pub fn read_u32_rva(&self, data: &[u8], rva: u32) -> Option<u32> {
        let b = self.bytes_at_rva(data, rva, 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_u64_rva(&self, data: &[u8], rva: u32) -> Option<u64> {
        let b = self.bytes_at_rva(data, rva, 8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Some(u64::from_le_bytes(a))
    }

    /// Translate an RVA to a file offset, if it maps into the headers or a section's raw data.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        if rva < self.optional.size_of_headers {
            return Some(rva as usize);
        }
        let s = self.section_for_rva(rva)?;
        let delta = rva - s.virtual_address;
        if delta >= s.size_of_raw_data {
            return None;
        }
        Some((s.pointer_to_raw_data + delta) as usize)
    }
    /// Section containing the entry point, if any.
    pub fn entry_section(&self) -> Option<&SectionHeader> {
        self.section_for_rva(self.optional.address_of_entry_point)
    }
}

/// Parse a PE32+ image from an in-memory byte slice.
pub fn parse(data: &[u8]) -> Result<PeImage, PeError> {
    let mut warnings = Vec::new();

    // DOS header
    need(data, 0, DOS_HEADER_SIZE, "DOS header")?;
    let magic = u16_at(data, 0, "DOS header")?;
    if magic != DOS_MAGIC {
        return Err(PeError::BadDosMagic(magic));
    }
    let e_lfanew = u32_at(data, 0x3C, "DOS header")?;
    if (e_lfanew as usize) < DOS_HEADER_SIZE {
        return Err(PeError::InvalidLfanew(e_lfanew));
    }
    let pe_off = e_lfanew as usize;
    if pe_off >= data.len() {
        return Err(PeError::InvalidLfanew(e_lfanew));
    }

    // PE signature + COFF header
    need(data, pe_off, 4 + COFF_HEADER_SIZE, "PE signature and COFF header")?;
    let sig = u32_at(data, pe_off, "PE signature")?;
    if sig != PE_SIGNATURE {
        return Err(PeError::BadPeSignature(data[pe_off..pe_off + 4].try_into().unwrap()));
    }
    let c = pe_off + 4;
    let coff = CoffHeader {
        machine: u16_at(data, c, "COFF header")?,
        number_of_sections: u16_at(data, c + 2, "COFF header")?,
        time_date_stamp: u32_at(data, c + 4, "COFF header")?,
        pointer_to_symbol_table: u32_at(data, c + 8, "COFF header")?,
        number_of_symbols: u32_at(data, c + 12, "COFF header")?,
        size_of_optional_header: u16_at(data, c + 16, "COFF header")?,
        characteristics: u16_at(data, c + 18, "COFF header")?,
    };
    if coff.machine != MACHINE_AMD64 {
        warnings.push(format!(
            "machine is 0x{:04x} ({}); this toolchain targets AMD64 (0x8664)",
            coff.machine,
            coff.machine_name()
        ));
    }

    // Optional header
    let o = c + COFF_HEADER_SIZE;
    need(data, o, 2, "optional header magic")?;
    let opt_magic = u16_at(data, o, "optional header magic")?;
    match opt_magic {
        MAGIC_PE32_PLUS => {}
        MAGIC_PE32 => return Err(PeError::Pe32NotSupported),
        MAGIC_ROM => return Err(PeError::RomImageNotSupported),
        m => return Err(PeError::UnknownOptionalMagic(m)),
    }
    if (coff.size_of_optional_header as usize) < PE32PLUS_FIXED_SIZE {
        return Err(PeError::OptionalHeaderTooSmall(coff.size_of_optional_header));
    }
    need(data, o, coff.size_of_optional_header as usize, "optional header")?;

    let mut optional = OptionalHeader64 {
        magic: opt_magic,
        major_linker_version: data[o + 2],
        minor_linker_version: data[o + 3],
        size_of_code: u32_at(data, o + 4, "optional header")?,
        size_of_initialized_data: u32_at(data, o + 8, "optional header")?,
        size_of_uninitialized_data: u32_at(data, o + 12, "optional header")?,
        address_of_entry_point: u32_at(data, o + 16, "optional header")?,
        base_of_code: u32_at(data, o + 20, "optional header")?,
        image_base: u64_at(data, o + 24, "optional header")?,
        section_alignment: u32_at(data, o + 32, "optional header")?,
        file_alignment: u32_at(data, o + 36, "optional header")?,
        major_os_version: u16_at(data, o + 40, "optional header")?,
        minor_os_version: u16_at(data, o + 42, "optional header")?,
        major_image_version: u16_at(data, o + 44, "optional header")?,
        minor_image_version: u16_at(data, o + 46, "optional header")?,
        major_subsystem_version: u16_at(data, o + 48, "optional header")?,
        minor_subsystem_version: u16_at(data, o + 50, "optional header")?,
        win32_version_value: u32_at(data, o + 52, "optional header")?,
        size_of_image: u32_at(data, o + 56, "optional header")?,
        size_of_headers: u32_at(data, o + 60, "optional header")?,
        checksum: u32_at(data, o + 64, "optional header")?,
        subsystem: u16_at(data, o + 68, "optional header")?,
        dll_characteristics: u16_at(data, o + 70, "optional header")?,
        size_of_stack_reserve: u64_at(data, o + 72, "optional header")?,
        size_of_stack_commit: u64_at(data, o + 80, "optional header")?,
        size_of_heap_reserve: u64_at(data, o + 88, "optional header")?,
        size_of_heap_commit: u64_at(data, o + 96, "optional header")?,
        loader_flags: u32_at(data, o + 104, "optional header")?,
        number_of_rva_and_sizes: u32_at(data, o + 108, "optional header")?,
        data_directories: Vec::new(),
    };

    // Data directories: bounded by SizeOfOptionalHeader.
    let dir_space = coff.size_of_optional_header as usize - PE32PLUS_FIXED_SIZE;
    let max_dirs_in_header = dir_space / DATA_DIRECTORY_SIZE;
    let declared = optional.number_of_rva_and_sizes as usize;
    if declared > max_dirs_in_header {
        warnings.push(format!(
            "NumberOfRvaAndSizes is {declared} but the optional header only has room for {max_dirs_in_header} directories; reading {max_dirs_in_header}"
        ));
    }
    let n_dirs = declared.min(max_dirs_in_header);
    if n_dirs > MAX_DATA_DIRECTORIES {
        warnings.push(format!("NumberOfRvaAndSizes is {n_dirs}, more than the {MAX_DATA_DIRECTORIES} standard directories"));
    }
    for i in 0..n_dirs {
        let d = o + PE32PLUS_FIXED_SIZE + i * DATA_DIRECTORY_SIZE;
        optional.data_directories.push(DataDirectory {
            virtual_address: u32_at(data, d, "data directory")?,
            size: u32_at(data, d + 4, "data directory")?,
        });
    }
    if optional.image_base % 0x10000 != 0 {
        warnings.push(format!("ImageBase 0x{:x} is not 64KB aligned", optional.image_base));
    }

    // Section table
    let sec_off = o + coff.size_of_optional_header as usize;
    let n_sec = coff.number_of_sections as usize;
    let table_len = n_sec * SECTION_HEADER_SIZE;
    if need(data, sec_off, table_len, "section table").is_err() {
        if n_sec > data.len() / SECTION_HEADER_SIZE + 1 {
            return Err(PeError::TooManySections(coff.number_of_sections));
        }
        need(data, sec_off, table_len, "section table")?;
    }
    let mut sections = Vec::with_capacity(n_sec);
    for i in 0..n_sec {
        let s = sec_off + i * SECTION_HEADER_SIZE;
        let mut raw_name = [0u8; 8];
        raw_name.copy_from_slice(&data[s..s + 8]);
        let sh = SectionHeader {
            raw_name,
            virtual_size: u32_at(data, s + 8, "section header")?,
            virtual_address: u32_at(data, s + 12, "section header")?,
            size_of_raw_data: u32_at(data, s + 16, "section header")?,
            pointer_to_raw_data: u32_at(data, s + 20, "section header")?,
            pointer_to_relocations: u32_at(data, s + 24, "section header")?,
            pointer_to_linenumbers: u32_at(data, s + 28, "section header")?,
            number_of_relocations: u16_at(data, s + 32, "section header")?,
            number_of_linenumbers: u16_at(data, s + 34, "section header")?,
            characteristics: u32_at(data, s + 36, "section header")?,
        };
        let raw_end = sh.pointer_to_raw_data as u64 + sh.size_of_raw_data as u64;
        if sh.size_of_raw_data != 0 && raw_end > data.len() as u64 {
            warnings.push(format!(
                "section '{}' raw data (0x{:x}..0x{:x}) extends past end of file (0x{:x})",
                sh.name(),
                sh.pointer_to_raw_data,
                raw_end,
                data.len()
            ));
        }
        sections.push(sh);
    }

    Ok(PeImage { file_size: data.len(), e_lfanew, coff, optional, sections, warnings })
}

/// Parse a PE32+ image from a file on disk.
pub fn parse_file(path: &std::path::Path) -> std::io::Result<Result<PeImage, PeError>> {
    let data = std::fs::read(path)?;
    Ok(parse(&data))
}

pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn json_strs(v: &[&str]) -> String {
    let parts: Vec<String> = v.iter().map(|s| format!("\"{}\"", json_escape(s))).collect();
    format!("[{}]", parts.join(", "))
}

impl PeImage {
    /// Serialize the parsed headers to pretty-printed JSON (no external crates).
    pub fn to_json(&self) -> String {
        let mut s = String::new();
        let o = &self.optional;
        s.push_str("{\n");
        s.push_str(&format!("  \"file_size\": {},\n", self.file_size));
        s.push_str(&format!("  \"e_lfanew\": {},\n", self.e_lfanew));
        s.push_str("  \"coff_header\": {\n");
        s.push_str(&format!("    \"machine\": {},\n", self.coff.machine));
        s.push_str(&format!("    \"machine_name\": \"{}\",\n", json_escape(self.coff.machine_name())));
        s.push_str(&format!("    \"number_of_sections\": {},\n", self.coff.number_of_sections));
        s.push_str(&format!("    \"time_date_stamp\": {},\n", self.coff.time_date_stamp));
        s.push_str(&format!("    \"pointer_to_symbol_table\": {},\n", self.coff.pointer_to_symbol_table));
        s.push_str(&format!("    \"number_of_symbols\": {},\n", self.coff.number_of_symbols));
        s.push_str(&format!("    \"size_of_optional_header\": {},\n", self.coff.size_of_optional_header));
        s.push_str(&format!("    \"characteristics\": {},\n", self.coff.characteristics));
        s.push_str(&format!("    \"characteristic_flags\": {}\n", json_strs(&self.coff.characteristic_flags())));
        s.push_str("  },\n");
        s.push_str("  \"optional_header\": {\n");
        s.push_str(&format!("    \"magic\": {},\n", o.magic));
        s.push_str("    \"format\": \"PE32+\",\n");
        s.push_str(&format!("    \"linker_version\": \"{}.{}\",\n", o.major_linker_version, o.minor_linker_version));
        s.push_str(&format!("    \"size_of_code\": {},\n", o.size_of_code));
        s.push_str(&format!("    \"size_of_initialized_data\": {},\n", o.size_of_initialized_data));
        s.push_str(&format!("    \"size_of_uninitialized_data\": {},\n", o.size_of_uninitialized_data));
        s.push_str(&format!("    \"address_of_entry_point\": {},\n", o.address_of_entry_point));
        s.push_str(&format!("    \"base_of_code\": {},\n", o.base_of_code));
        s.push_str(&format!("    \"image_base\": {},\n", o.image_base));
        s.push_str(&format!("    \"section_alignment\": {},\n", o.section_alignment));
        s.push_str(&format!("    \"file_alignment\": {},\n", o.file_alignment));
        s.push_str(&format!("    \"os_version\": \"{}.{}\",\n", o.major_os_version, o.minor_os_version));
        s.push_str(&format!("    \"image_version\": \"{}.{}\",\n", o.major_image_version, o.minor_image_version));
        s.push_str(&format!(
            "    \"subsystem_version\": \"{}.{}\",\n",
            o.major_subsystem_version, o.minor_subsystem_version
        ));
        s.push_str(&format!("    \"win32_version_value\": {},\n", o.win32_version_value));
        s.push_str(&format!("    \"size_of_image\": {},\n", o.size_of_image));
        s.push_str(&format!("    \"size_of_headers\": {},\n", o.size_of_headers));
        s.push_str(&format!("    \"checksum\": {},\n", o.checksum));
        s.push_str(&format!("    \"subsystem\": {},\n", o.subsystem));
        s.push_str(&format!("    \"subsystem_name\": \"{}\",\n", json_escape(o.subsystem_name())));
        s.push_str(&format!("    \"dll_characteristics\": {},\n", o.dll_characteristics));
        s.push_str(&format!("    \"dll_characteristic_flags\": {},\n", json_strs(&o.dll_characteristic_flags())));
        s.push_str(&format!("    \"size_of_stack_reserve\": {},\n", o.size_of_stack_reserve));
        s.push_str(&format!("    \"size_of_stack_commit\": {},\n", o.size_of_stack_commit));
        s.push_str(&format!("    \"size_of_heap_reserve\": {},\n", o.size_of_heap_reserve));
        s.push_str(&format!("    \"size_of_heap_commit\": {},\n", o.size_of_heap_commit));
        s.push_str(&format!("    \"loader_flags\": {},\n", o.loader_flags));
        s.push_str(&format!("    \"number_of_rva_and_sizes\": {}\n", o.number_of_rva_and_sizes));
        s.push_str("  },\n");
        s.push_str("  \"data_directories\": [\n");
        for (i, d) in o.data_directories.iter().enumerate() {
            let name = DATA_DIRECTORY_NAMES.get(i).copied().unwrap_or("Unknown");
            let comma = if i + 1 < o.data_directories.len() { "," } else { "" };
            if i == DIR_CERTIFICATE {
                // The Certificate directory holds a file offset, not an RVA.
                let end = d.virtual_address as u64 + d.size as u64;
                let within = d.is_present() && end <= self.file_size as u64;
                let ends = d.is_present() && end == self.file_size as u64;
                s.push_str(&format!(
                    "    {{ \"index\": {i}, \"name\": \"{name}\", \"file_offset\": {}, \"size\": {}, \"within_file\": {within}, \"ends_at_eof\": {ends} }}{comma}\n",
                    d.virtual_address, d.size
                ));
            } else {
                s.push_str(&format!(
                    "    {{ \"index\": {i}, \"name\": \"{name}\", \"virtual_address\": {}, \"size\": {} }}{comma}\n",
                    d.virtual_address, d.size
                ));
            }
        }
        s.push_str("  ],\n");
        s.push_str("  \"sections\": [\n");
        for (i, sec) in self.sections.iter().enumerate() {
            let comma = if i + 1 < self.sections.len() { "," } else { "" };
            s.push_str("    {\n");
            s.push_str(&format!("      \"name\": \"{}\",\n", json_escape(&sec.name())));
            s.push_str(&format!("      \"virtual_size\": {},\n", sec.virtual_size));
            s.push_str(&format!("      \"virtual_address\": {},\n", sec.virtual_address));
            s.push_str(&format!("      \"size_of_raw_data\": {},\n", sec.size_of_raw_data));
            s.push_str(&format!("      \"pointer_to_raw_data\": {},\n", sec.pointer_to_raw_data));
            s.push_str(&format!("      \"characteristics\": {},\n", sec.characteristics));
            s.push_str(&format!("      \"permissions\": \"{}\",\n", sec.permissions()));
            s.push_str(&format!("      \"characteristic_flags\": {}\n", json_strs(&sec.characteristic_flags())));
            s.push_str(&format!("    }}{comma}\n"));
        }
        s.push_str("  ],\n");
        let warns: Vec<&str> = self.warnings.iter().map(|w| w.as_str()).collect();
        s.push_str(&format!("  \"warnings\": {}\n", json_strs(&warns)));
        s.push_str("}\n");
        s
    }
}
