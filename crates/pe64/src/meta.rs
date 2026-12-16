//! Exports, base relocations, TLS directory, debug directory and version
//! resource parsing. Every read is bounds-checked; malformed structures
//! produce warnings in the returned report instead of panics.

use crate::{PeImage, DIR_BASERELOC, DIR_DEBUG, DIR_EXPORT, DIR_RESOURCE, DIR_TLS};

const MAX_EXPORTS: usize = 1_000_000;
const MAX_RELOC_BLOCKS: usize = 1_000_000;
const MAX_TLS_CALLBACKS: usize = 1024;
const MAX_DEBUG_ENTRIES: usize = 4096;
const MAX_NAME: usize = 4096;

fn cstr_rva(img: &PeImage, data: &[u8], rva: u32) -> Option<String> {
    let mut v = Vec::new();
    for i in 0..MAX_NAME {
        let off = img.rva_to_offset(rva.checked_add(i as u32)?)?;
        let b = *data.get(off)?;
        if b == 0 {
            return Some(String::from_utf8_lossy(&v).into_owned());
        }
        v.push(b);
    }
    None
}

fn cstr_off(data: &[u8], off: usize, max: usize) -> Option<String> {
    let mut v = Vec::new();
    for i in 0..max {
        let b = *data.get(off.checked_add(i)?)?;
        if b == 0 {
            return Some(String::from_utf8_lossy(&v).into_owned());
        }
        v.push(b);
    }
    None
}

fn u16_off(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}
fn u32_off(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

// ---------------------------------------------------------------- exports

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportEntry {
    pub ordinal: u32,
    pub rva: u32,
    pub names: Vec<String>,
    /// Forwarder string ("DLL.Function") if the RVA points inside the export directory.
    pub forwarder: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExportReport {
    pub present: bool,
    pub directory_rva: u32,
    pub directory_size: u32,
    pub dll_name: Option<String>,
    pub ordinal_base: u32,
    pub timestamp: u32,
    pub entries: Vec<ExportEntry>,
    pub named_count: usize,
    pub forwarder_count: usize,
    pub warnings: Vec<String>,
}

pub fn parse_exports(img: &PeImage, data: &[u8]) -> ExportReport {
    let mut r = ExportReport::default();
    let Some(dir) = img.optional.directory(DIR_EXPORT) else { return r };
    if !dir.is_present() {
        return r;
    }
    r.present = true;
    r.directory_rva = dir.virtual_address;
    r.directory_size = dir.size;
    let base = dir.virtual_address;
    let rd = |o: u32| base.checked_add(o).and_then(|x| img.read_u32_rva(data, x));
    let (Some(ts), Some(name_rva), Some(ord_base), Some(n_funcs), Some(n_names), Some(funcs), Some(names), Some(ords)) =
        (rd(4), rd(12), rd(16), rd(20), rd(24), rd(28), rd(32), rd(36))
    else {
        r.warnings.push("exports: export directory header is unreadable or truncated".into());
        return r;
    };
    r.timestamp = ts;
    r.ordinal_base = ord_base;
    r.dll_name = cstr_rva(img, data, name_rva);
    if r.dll_name.is_none() {
        r.warnings.push(format!("exports: DLL name at RVA 0x{name_rva:x} is unreadable or unterminated"));
    }
    if n_funcs as usize > MAX_EXPORTS || n_names as usize > MAX_EXPORTS {
        r.warnings.push(format!("exports: unreasonable counts (functions {n_funcs}, names {n_names}); capped"));
    }
    let n_funcs = (n_funcs as usize).min(MAX_EXPORTS);
    let n_names = (n_names as usize).min(MAX_EXPORTS);
    let dir_end = (base as u64) + dir.size as u64;

    let mut entries: Vec<ExportEntry> = Vec::with_capacity(n_funcs);
    for i in 0..n_funcs {
        let Some(rva) = (i as u32).checked_mul(4).and_then(|d| funcs.checked_add(d)).and_then(|x| img.read_u32_rva(data, x)) else {
            r.warnings.push(format!("exports: function table unreadable at entry {i}; stopped"));
            break;
        };
        let forwarder = if rva != 0 && (rva as u64) >= base as u64 && (rva as u64) < dir_end {
            match cstr_rva(img, data, rva) {
                Some(s) => Some(s),
                None => {
                    r.warnings.push(format!("exports: forwarder string at RVA 0x{rva:x} is unterminated"));
                    Some("<unreadable forwarder>".into())
                }
            }
        } else {
            None
        };
        if forwarder.is_some() {
            r.forwarder_count += 1;
        }
        entries.push(ExportEntry { ordinal: ord_base.wrapping_add(i as u32), rva, names: Vec::new(), forwarder });
    }
    for i in 0..n_names {
        let name_ptr = (i as u32).checked_mul(4).and_then(|d| names.checked_add(d)).and_then(|x| img.read_u32_rva(data, x));
        let ord_idx = (i as u32).checked_mul(2).and_then(|d| ords.checked_add(d)).and_then(|x| {
            img.bytes_at_rva(data, x, 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
        });
        let (Some(np), Some(oi)) = (name_ptr, ord_idx) else {
            r.warnings.push(format!("exports: name/ordinal tables unreadable at entry {i}; stopped"));
            break;
        };
        let name = cstr_rva(img, data, np).unwrap_or_else(|| {
            r.warnings.push(format!("exports: name at RVA 0x{np:x} is unreadable or unterminated"));
            "<unreadable>".into()
        });
        match entries.get_mut(oi as usize) {
            Some(e) => e.names.push(name),
            None => r.warnings.push(format!("exports: name '{name}' refers to ordinal index {oi}, beyond the function table")),
        }
    }
    r.named_count = entries.iter().map(|e| e.names.len()).sum();
    // Drop empty slots (rva 0 and no name) from the listing.
    r.entries = entries.into_iter().filter(|e| e.rva != 0 || !e.names.is_empty()).collect();
    r
}

// ---------------------------------------------------------------- relocations

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RelocReport {
    pub present: bool,
    pub directory_rva: u32,
    pub directory_size: u32,
    /// Section holding the relocation directory itself, by index.
    pub directory_section: Option<usize>,
    pub block_count: usize,
    pub entry_count: usize,
    /// Counts indexed by relocation type (0..16).
    pub type_counts: [usize; 16],
    /// Fixup targets (non-ABSOLUTE entries) per section index; last slot = outside any section.
    pub per_section: Vec<usize>,
    pub outside_sections: usize,
    pub warnings: Vec<String>,
}

pub fn reloc_type_name(t: u16) -> &'static str {
    match t {
        0 => "ABSOLUTE",
        1 => "HIGH",
        2 => "LOW",
        3 => "HIGHLOW",
        4 => "HIGHADJ",
        5 => "MIPS_JMPADDR/ARM_MOV32",
        7 => "THUMB_MOV32",
        10 => "DIR64",
        _ => "other",
    }
}

pub fn parse_relocs(img: &PeImage, data: &[u8]) -> RelocReport {
    let mut r = RelocReport { per_section: vec![0; img.sections.len()], ..Default::default() };
    let Some(dir) = img.optional.directory(DIR_BASERELOC) else { return r };
    if !dir.is_present() {
        return r;
    }
    r.present = true;
    r.directory_rva = dir.virtual_address;
    r.directory_size = dir.size;
    r.directory_section = img.section_index_for_rva(dir.virtual_address);
    let end = (dir.virtual_address as u64) + dir.size as u64;
    let mut cur = dir.virtual_address as u64;
    while cur + 8 <= end {
        if r.block_count >= MAX_RELOC_BLOCKS {
            r.warnings.push("relocs: block limit reached; stopped".into());
            break;
        }
        let cur32 = cur as u32;
        let (Some(page), Some(size)) = (img.read_u32_rva(data, cur32), img.read_u32_rva(data, cur32 + 4)) else {
            r.warnings.push(format!("relocs: block header at RVA 0x{cur:x} is unreadable; stopped"));
            break;
        };
        if size < 8 {
            if page == 0 && size == 0 {
                break; // padding
            }
            r.warnings.push(format!("relocs: block at RVA 0x{cur:x} has invalid SizeOfBlock {size}; stopped"));
            break;
        }
        if cur + size as u64 > end {
            r.warnings.push(format!("relocs: block at RVA 0x{cur:x} (size {size}) extends past the directory end; stopped"));
            break;
        }
        r.block_count += 1;
        let n = (size as usize - 8) / 2;
        for i in 0..n {
            let off = cur32 + 8 + (i as u32) * 2;
            let Some(w) = img.bytes_at_rva(data, off, 2).map(|b| u16::from_le_bytes([b[0], b[1]])) else {
                r.warnings.push(format!("relocs: entry unreadable in block at RVA 0x{cur:x}; stopped block"));
                break;
            };
            r.entry_count += 1;
            let ty = (w >> 12) as usize;
            r.type_counts[ty] += 1;
            if ty == 0 {
                continue;
            }
            let target = page.wrapping_add((w & 0x0FFF) as u32);
            match img.section_index_for_rva(target) {
                Some(s) => r.per_section[s] += 1,
                None => r.outside_sections += 1,
            }
        }
        cur += size as u64;
    }
    r
}

// ---------------------------------------------------------------- TLS

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsCallback {
    pub va: u64,
    pub rva: Option<u32>,
    pub section_index: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TlsReport {
    pub present: bool,
    pub directory_rva: u32,
    pub directory_size: u32,
    pub raw_data_start_va: u64,
    pub raw_data_end_va: u64,
    pub index_va: u64,
    pub callbacks_va: u64,
    pub size_of_zero_fill: u32,
    pub characteristics: u32,
    pub callbacks: Vec<TlsCallback>,
    pub warnings: Vec<String>,
}

pub fn parse_tls(img: &PeImage, data: &[u8]) -> TlsReport {
    let mut r = TlsReport::default();
    let Some(dir) = img.optional.directory(DIR_TLS) else { return r };
    if !dir.is_present() {
        return r;
    }
    r.present = true;
    r.directory_rva = dir.virtual_address;
    r.directory_size = dir.size;
    let b = dir.virtual_address;
    let q = |o: u32| b.checked_add(o).and_then(|x| img.read_u64_rva(data, x));
    let (Some(s), Some(e), Some(idx), Some(cb)) = (q(0), q(8), q(16), q(24)) else {
        r.warnings.push("tls: TLS directory is unreadable or truncated".into());
        return r;
    };
    r.raw_data_start_va = s;
    r.raw_data_end_va = e;
    r.index_va = idx;
    r.callbacks_va = cb;
    r.size_of_zero_fill = b.checked_add(32).and_then(|x| img.read_u32_rva(data, x)).unwrap_or(0);
    r.characteristics = b.checked_add(36).and_then(|x| img.read_u32_rva(data, x)).unwrap_or(0);
    if cb == 0 {
        return r;
    }
    let ib = img.optional.image_base;
    if cb < ib || cb - ib > u32::MAX as u64 {
        r.warnings.push(format!("tls: AddressOfCallBacks 0x{cb:x} is below ImageBase or out of range"));
        return r;
    }
    let table = (cb - ib) as u32;
    let mut terminated = false;
    for i in 0..=MAX_TLS_CALLBACKS {
        if i == MAX_TLS_CALLBACKS {
            break;
        }
        let Some(va) = (i as u32).checked_mul(8).and_then(|d| table.checked_add(d)).and_then(|x| img.read_u64_rva(data, x)) else {
            r.warnings.push(format!("tls: callback array unreadable at entry {i}; stopped"));
            terminated = true;
            break;
        };
        if va == 0 {
            terminated = true;
            break;
        }
        let rva = if va >= ib && va - ib <= u32::MAX as u64 { Some((va - ib) as u32) } else { None };
        if rva.is_none() {
            r.warnings.push(format!("tls: callback {i} VA 0x{va:x} is below ImageBase"));
        }
        let section_index = rva.and_then(|x| img.section_index_for_rva(x));
        r.callbacks.push(TlsCallback { va, rva, section_index });
    }
    if !terminated {
        r.warnings.push(format!("tls: callback list not terminated within {MAX_TLS_CALLBACKS} entries; truncated"));
    }
    r
}

// ---------------------------------------------------------------- debug

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeView {
    pub guid: String,
    pub age: u32,
    pub pdb_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugEntry {
    pub characteristics: u32,
    pub timestamp: u32,
    pub major: u16,
    pub minor: u16,
    pub kind: u32,
    pub type_name: &'static str,
    pub size_of_data: u32,
    pub address_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub codeview: Option<CodeView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DebugReport {
    pub present: bool,
    pub directory_rva: u32,
    pub directory_size: u32,
    pub entries: Vec<DebugEntry>,
    pub warnings: Vec<String>,
}

pub fn debug_type_name(t: u32) -> &'static str {
    match t {
        0 => "UNKNOWN",
        1 => "COFF",
        2 => "CODEVIEW",
        3 => "FPO",
        4 => "MISC",
        5 => "EXCEPTION",
        6 => "FIXUP",
        7 => "OMAP_TO_SRC",
        8 => "OMAP_FROM_SRC",
        9 => "BORLAND",
        10 => "RESERVED10",
        11 => "CLSID",
        12 => "VC_FEATURE",
        13 => "POGO",
        14 => "ILTCG",
        15 => "MPX",
        16 => "REPRO",
        20 => "EX_DLLCHARACTERISTICS",
        _ => "other",
    }
}

fn format_guid(g: &[u8]) -> String {
    let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let d2 = u16::from_le_bytes([g[4], g[5]]);
    let d3 = u16::from_le_bytes([g[6], g[7]]);
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    )
}

pub fn parse_debug(img: &PeImage, data: &[u8]) -> DebugReport {
    let mut r = DebugReport::default();
    let Some(dir) = img.optional.directory(DIR_DEBUG) else { return r };
    if !dir.is_present() {
        return r;
    }
    r.present = true;
    r.directory_rva = dir.virtual_address;
    r.directory_size = dir.size;
    let n = ((dir.size as usize) / 28).min(MAX_DEBUG_ENTRIES);
    if dir.size as usize % 28 != 0 {
        r.warnings.push(format!("debug: directory size {} is not a multiple of 28", dir.size));
    }
    for i in 0..n {
        let Some(b) = (i as u32).checked_mul(28).and_then(|d| dir.virtual_address.checked_add(d)) else { break };
        let f32 = |o: u32| b.checked_add(o).and_then(|x| img.read_u32_rva(data, x));
        let f16 = |o: u32| {
            b.checked_add(o).and_then(|x| img.bytes_at_rva(data, x, 2)).map(|s| u16::from_le_bytes([s[0], s[1]]))
        };
        let (Some(ch), Some(ts), Some(maj), Some(min), Some(kind), Some(sz), Some(addr), Some(ptr)) =
            (f32(0), f32(4), f16(8), f16(10), f32(12), f32(16), f32(20), f32(24))
        else {
            r.warnings.push(format!("debug: entry {i} is unreadable; stopped"));
            break;
        };
        let mut codeview = None;
        if kind == 2 && ptr != 0 {
            let p = ptr as usize;
            let sig = data.get(p..p.saturating_add(4));
            match sig {
                Some(b"RSDS") => {
                    let guid = data.get(p + 4..p + 20);
                    let age = u32_off(data, p + 20);
                    let path = cstr_off(data, p + 24, MAX_NAME);
                    match (guid, age, path) {
                        (Some(g), Some(a), Some(pth)) => {
                            codeview = Some(CodeView { guid: format_guid(g), age: a, pdb_path: pth })
                        }
                        _ => r.warnings.push(format!("debug: entry {i} RSDS record is truncated")),
                    }
                }
                Some(b"NB10") => r.warnings.push(format!("debug: entry {i} uses older NB10 CodeView format (not decoded)")),
                Some(_) => r.warnings.push(format!("debug: entry {i} CodeView signature not recognised")),
                None => r.warnings.push(format!("debug: entry {i} raw data pointer 0x{ptr:x} is outside the file")),
            }
        }
        r.entries.push(DebugEntry {
            characteristics: ch,
            timestamp: ts,
            major: maj,
            minor: min,
            kind,
            type_name: debug_type_name(kind),
            size_of_data: sz,
            address_of_raw_data: addr,
            pointer_to_raw_data: ptr,
            codeview,
        });
    }
    r
}

// ---------------------------------------------------------------- version resource

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VersionReport {
    pub present: bool,
    pub found: bool,
    pub fixed_file_version: Option<String>,
    pub fixed_product_version: Option<String>,
    pub strings: Vec<(String, String)>,
    pub warnings: Vec<String>,
}

const RT_VERSION: u32 = 16;
const MAX_RESOURCE_DEPTH: usize = 8;
const MAX_RESOURCE_ENTRIES: usize = 100_000;

struct Rsrc<'a> {
    img: &'a PeImage,
    data: &'a [u8],
    base: u32,
    visited: usize,
}

impl Rsrc<'_> {
    fn u16(&self, off: u32) -> Option<u16> {
        self.base.checked_add(off).and_then(|x| self.img.bytes_at_rva(self.data, x, 2)).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&self, off: u32) -> Option<u32> {
        self.base.checked_add(off).and_then(|x| self.img.read_u32_rva(self.data, x))
    }
    /// Find the first leaf data entry under a directory at offset dir_off whose
    /// id equals want (None = any id). Returns (data RVA, size).
    fn find(&mut self, dir_off: u32, depth: usize, want: Option<u32>) -> Option<(u32, u32)> {
        if depth > MAX_RESOURCE_DEPTH {
            return None;
        }
        let named = self.u16(dir_off.checked_add(12)?)? as u32;
        let ids = self.u16(dir_off.checked_add(14)?)? as u32;
        let total = named + ids;
        for i in 0..total {
            self.visited += 1;
            if self.visited > MAX_RESOURCE_ENTRIES {
                return None;
            }
            let e = dir_off.checked_add(16)?.checked_add(i.checked_mul(8)?)?;
            let name = self.u32(e)?;
            let off = self.u32(e.checked_add(4)?)?;
            // At the top level, match the type id; deeper levels take the first entry.
            if depth == 0 {
                if let Some(w) = want {
                    if name & 0x8000_0000 != 0 || name != w {
                        continue;
                    }
                }
            }
            if off & 0x8000_0000 != 0 {
                if let Some(r) = self.find(off & 0x7FFF_FFFF, depth + 1, None) {
                    return Some(r);
                }
            } else {
                let rva = self.u32(off)?;
                let size = self.u32(off.checked_add(4)?)?;
                return Some((rva, size));
            }
        }
        None
    }
}

fn utf16_at(b: &[u8], pos: &mut usize, end: usize) -> Option<String> {
    let mut units = Vec::new();
    loop {
        if *pos + 2 > end {
            return None;
        }
        let u = u16::from_le_bytes([b[*pos], b[*pos + 1]]);
        *pos += 2;
        if u == 0 {
            break;
        }
        units.push(u);
        if units.len() > MAX_NAME {
            return None;
        }
    }
    Some(String::from_utf16_lossy(&units))
}

fn align4(x: usize) -> usize {
    (x + 3) & !3
}

const WANTED_STRINGS: [&str; 7] = [
    "FileVersion",
    "ProductVersion",
    "CompanyName",
    "ProductName",
    "FileDescription",
    "OriginalFilename",
    "InternalName",
];

pub fn parse_version(img: &PeImage, data: &[u8]) -> VersionReport {
    let mut r = VersionReport::default();
    let Some(dir) = img.optional.directory(DIR_RESOURCE) else { return r };
    if !dir.is_present() {
        return r;
    }
    r.present = true;
    let mut rs = Rsrc { img, data, base: dir.virtual_address, visited: 0 };
    let Some((data_rva, size)) = rs.find(0, 0, Some(RT_VERSION)) else {
        return r;
    };
    let Some(off) = img.rva_to_offset(data_rva) else {
        r.warnings.push(format!("version: resource data RVA 0x{data_rva:x} is unmapped"));
        return r;
    };
    let size = (size as usize).min(1 << 20);
    let Some(blob) = data.get(off..off.saturating_add(size)) else {
        r.warnings.push("version: resource data extends past end of file".into());
        return r;
    };
    r.found = true;
    parse_version_blob(blob, &mut r);
    r
}

fn parse_version_blob(b: &[u8], r: &mut VersionReport) {
    let end = b.len();
    let Some(w_length) = u16_off(b, 0) else {
        r.warnings.push("version: VS_VERSIONINFO header truncated".into());
        return;
    };
    let end = end.min(w_length as usize);
    let value_len = u16_off(b, 2).unwrap_or(0) as usize;
    let mut pos = 6;
    let Some(key) = utf16_at(b, &mut pos, end) else {
        r.warnings.push("version: VS_VERSIONINFO key truncated".into());
        return;
    };
    if key != "VS_VERSION_INFO" {
        r.warnings.push(format!("version: unexpected root key '{key}'"));
    }
    pos = align4(pos);
    if value_len >= 52 && pos + 52 <= end {
        if u32_off(b, pos) == Some(0xFEEF_04BD) {
            let fv_ms = u32_off(b, pos + 8).unwrap_or(0);
            let fv_ls = u32_off(b, pos + 12).unwrap_or(0);
            let pv_ms = u32_off(b, pos + 16).unwrap_or(0);
            let pv_ls = u32_off(b, pos + 20).unwrap_or(0);
            let fmt = |ms: u32, ls: u32| format!("{}.{}.{}.{}", ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF);
            r.fixed_file_version = Some(fmt(fv_ms, fv_ls));
            r.fixed_product_version = Some(fmt(pv_ms, pv_ls));
        } else {
            r.warnings.push("version: VS_FIXEDFILEINFO signature mismatch".into());
        }
        pos += value_len;
    } else if value_len > 0 {
        r.warnings.push("version: fixed file info truncated".into());
        return;
    }
    pos = align4(pos);
    // Children: StringFileInfo / VarFileInfo
    let mut guard = 0;
    while pos + 6 <= end && guard < 64 {
        guard += 1;
        let len = u16_off(b, pos).unwrap_or(0) as usize;
        if len < 6 || pos + len > end {
            break;
        }
        let node_end = pos + len;
        let mut p = pos + 6;
        let key = utf16_at(b, &mut p, node_end).unwrap_or_default();
        if key == "StringFileInfo" {
            p = align4(p);
            let mut g2 = 0;
            while p + 6 <= node_end && g2 < 64 {
                g2 += 1;
                let tlen = u16_off(b, p).unwrap_or(0) as usize;
                if tlen < 6 || p + tlen > node_end {
                    break;
                }
                let table_end = p + tlen;
                let mut q = align4(p + 6 + {
                    let mut t = p + 6;
                    utf16_at(b, &mut t, table_end);
                    t - (p + 6)
                });
                let mut g3 = 0;
                while q + 6 <= table_end && g3 < 4096 {
                    g3 += 1;
                    let slen = u16_off(b, q).unwrap_or(0) as usize;
                    let vlen = u16_off(b, q + 2).unwrap_or(0) as usize;
                    let stype = u16_off(b, q + 4).unwrap_or(0);
                    if slen < 6 || q + slen > table_end {
                        break;
                    }
                    let send = q + slen;
                    let mut k = q + 6;
                    let skey = utf16_at(b, &mut k, send).unwrap_or_default();
                    k = align4(k);
                    let value = if stype == 1 {
                        let mut v = Vec::new();
                        for _ in 0..vlen {
                            if k + 2 > send {
                                break;
                            }
                            let u = u16::from_le_bytes([b[k], b[k + 1]]);
                            k += 2;
                            if u == 0 {
                                break;
                            }
                            v.push(u);
                        }
                        String::from_utf16_lossy(&v)
                    } else {
                        String::new()
                    };
                    if WANTED_STRINGS.contains(&skey.as_str()) {
                        r.strings.push((skey, value));
                    }
                    q = align4(q + slen);
                }
                p = align4(p + tlen);
            }
        }
        pos = align4(pos + len);
    }
}
