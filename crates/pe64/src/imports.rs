//! Import directory (dir 1) and delay-load import directory (dir 13) parsing.
//!
//! All reads are bounds-checked. Malformed or truncated structures produce
//! warnings in the returned report instead of errors or panics.

use crate::{json_escape, PeImage, DIR_DELAY_IMPORT, DIR_IMPORT};

/// Safety cap on thunks read per DLL.
pub const MAX_THUNKS_PER_DLL: usize = 65_536;
/// Safety cap on import descriptors (DLLs) per directory.
pub const MAX_DESCRIPTORS: usize = 4_096;
/// Safety cap on imported symbol name length.
pub const MAX_NAME_LEN: usize = 4_096;

const ORDINAL_FLAG64: u64 = 0x8000_0000_0000_0000;
const IMPORT_DESCRIPTOR_SIZE: usize = 20;
const DELAYLOAD_DESCRIPTOR_SIZE: usize = 32;

/// One imported symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportSymbol {
    Name { hint: u16, name: String },
    Ordinal(u16),
}

/// Imports from one DLL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedDll {
    pub name: String,
    /// RVA of the thunk table that was walked (INT, or IAT as fallback).
    pub thunk_table_rva: u32,
    /// RVA of the IAT (`FirstThunk`). Zero when the descriptor has no address table.
    /// Symbol `i` occupies `iat_rva + i * 8` when every thunk was parsed.
    pub iat_rva: u32,
    /// True if OriginalFirstThunk was zero and FirstThunk (IAT) was used.
    pub used_iat_fallback: bool,
    pub symbols: Vec<ImportSymbol>,
}

/// Result of parsing one import directory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImportTable {
    /// True if the data directory is present.
    pub present: bool,
    pub directory_rva: u32,
    pub directory_size: u32,
    pub dlls: Vec<ImportedDll>,
    pub warnings: Vec<String>,
}

impl ImportTable {
    pub fn function_count(&self) -> usize {
        self.dlls.iter().map(|d| d.symbols.len()).sum()
    }
}

/// Normal and delay-load imports.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImportReport {
    pub imports: ImportTable,
    pub delay_imports: ImportTable,
}

fn read_cstr(img: &PeImage, data: &[u8], rva: u32) -> Option<String> {
    let mut bytes = Vec::new();
    for i in 0..MAX_NAME_LEN {
        let r = rva.checked_add(i as u32)?;
        let off = img.rva_to_offset(r)?;
        let b = *data.get(off)?;
        if b == 0 {
            return Some(String::from_utf8_lossy(&bytes).into_owned());
        }
        bytes.push(b);
    }
    None
}

fn read_hint_name(img: &PeImage, data: &[u8], rva: u32) -> Option<(u16, String)> {
    let off = img.rva_to_offset(rva)?;
    let hint = u16::from_le_bytes([*data.get(off)?, *data.get(off + 1)?]);
    let name = read_cstr(img, data, rva.checked_add(2)?)?;
    Some((hint, name))
}

/// Walk a 64-bit thunk table starting at thunk_rva.
fn walk_thunks(
    img: &PeImage,
    data: &[u8],
    thunk_rva: u32,
    label: &str,
    dll: &str,
    warnings: &mut Vec<String>,
    va_base: Option<u64>,
) -> Vec<ImportSymbol> {
    let mut out = Vec::new();
    for i in 0..=MAX_THUNKS_PER_DLL {
        if i == MAX_THUNKS_PER_DLL {
            warnings.push(format!(
                "{label}: '{dll}': thunk limit of {MAX_THUNKS_PER_DLL} reached without a null terminator; truncated"
            ));
            break;
        }
        let Some(rva) = (i as u32).checked_mul(8).and_then(|d| thunk_rva.checked_add(d)) else {
            warnings.push(format!("{label}: '{dll}': thunk address overflow"));
            break;
        };
        let Some(t) = img.read_u64_rva(data, rva) else {
            warnings.push(format!(
                "{label}: '{dll}': thunk {i} at RVA 0x{rva:x} is unreadable (truncated or unmapped); stopping"
            ));
            break;
        };
        if t == 0 {
            break;
        }
        if t & ORDINAL_FLAG64 != 0 {
            out.push(ImportSymbol::Ordinal((t & 0xFFFF) as u16));
        } else {
            // Old VA-based delay-load tables store VAs in the name table.
            let t = match va_base {
                Some(base) if t & ORDINAL_FLAG64 == 0 => {
                    if t < base {
                        warnings.push(format!(
                            "{label}: '{dll}': thunk {i} VA 0x{t:x} is below ImageBase 0x{base:x}; skipped"
                        ));
                        continue;
                    }
                    t - base
                }
                _ => t,
            };
            if t > u32::MAX as u64 {
                warnings.push(format!(
                    "{label}: '{dll}': thunk {i} value 0x{t:x} is not a valid hint/name RVA; skipped"
                ));
                continue;
            }
            match read_hint_name(img, data, t as u32) {
                Some((hint, name)) => out.push(ImportSymbol::Name { hint, name }),
                None => {
                    warnings.push(format!(
                        "{label}: '{dll}': thunk {i} hint/name at RVA 0x{t:x} is unreadable or unterminated; skipped"
                    ));
                }
            }
        }
    }
    out
}

fn parse_dll_name(img: &PeImage, data: &[u8], rva: u32, label: &str, idx: usize, warnings: &mut Vec<String>) -> String {
    if rva == 0 {
        warnings.push(format!("{label}: descriptor {idx} has a null name RVA"));
        return "<unknown>".to_string();
    }
    match read_cstr(img, data, rva) {
        Some(n) if !n.is_empty() => n,
        _ => {
            warnings.push(format!("{label}: descriptor {idx} name at RVA 0x{rva:x} is unreadable or unterminated"));
            "<unknown>".to_string()
        }
    }
}

fn parse_imports(img: &PeImage, data: &[u8]) -> ImportTable {
    let mut t = ImportTable::default();
    let Some(dir) = img.optional.directory(DIR_IMPORT) else { return t };
    if !dir.is_present() {
        return t;
    }
    t.present = true;
    t.directory_rva = dir.virtual_address;
    t.directory_size = dir.size;
    let label = "imports";
    if dir.virtual_address == 0 {
        t.warnings.push("imports: directory has size but null RVA".into());
        return t;
    }
    // Number of descriptors bounded by directory size when it is plausible.
    let max_by_size = if dir.size as usize >= IMPORT_DESCRIPTOR_SIZE {
        dir.size as usize / IMPORT_DESCRIPTOR_SIZE
    } else {
        MAX_DESCRIPTORS
    };
    let limit = max_by_size.min(MAX_DESCRIPTORS);
    let mut terminated = false;
    for i in 0..limit {
        let Some(base) = (i as u32).checked_mul(IMPORT_DESCRIPTOR_SIZE as u32).and_then(|d| dir.virtual_address.checked_add(d)) else {
            t.warnings.push("imports: descriptor address overflow".into());
            terminated = true;
            break;
        };
        let fields: Option<[u32; 5]> = (|| {
            let mut f = [0u32; 5];
            for (k, v) in f.iter_mut().enumerate() {
                *v = img.read_u32_rva(data, base.checked_add((k * 4) as u32)?)?;
            }
            Some(f)
        })();
        let Some([oft, _ts, _fwd, name_rva, ft]) = fields else {
            t.warnings.push(format!("imports: descriptor {i} at RVA 0x{base:x} is unreadable (truncated or unmapped)"));
            terminated = true;
            break;
        };
        if [oft, _ts, _fwd, name_rva, ft] == [0; 5] {
            terminated = true;
            break;
        }
        let name = parse_dll_name(img, data, name_rva, label, i, &mut t.warnings);
        let (thunk_rva, fallback) = if oft != 0 { (oft, false) } else { (ft, true) };
        let symbols = if thunk_rva == 0 {
            t.warnings.push(format!("imports: '{name}' has neither INT nor IAT RVA"));
            Vec::new()
        } else {
            walk_thunks(img, data, thunk_rva, label, &name, &mut t.warnings, None)
        };
        t.dlls.push(ImportedDll {
            name,
            thunk_table_rva: thunk_rva,
            iat_rva: ft,
            used_iat_fallback: fallback,
            symbols,
        });
    }
    if !terminated {
        t.warnings.push(format!(
            "imports: descriptor list not terminated within {limit} entries (directory size 0x{:x})",
            dir.size
        ));
    }
    t
}

fn parse_delay_imports(img: &PeImage, data: &[u8]) -> ImportTable {
    let mut t = ImportTable::default();
    let Some(dir) = img.optional.directory(DIR_DELAY_IMPORT) else { return t };
    if !dir.is_present() {
        return t;
    }
    t.present = true;
    t.directory_rva = dir.virtual_address;
    t.directory_size = dir.size;
    let label = "delay imports";
    if dir.virtual_address == 0 {
        t.warnings.push("delay imports: directory has size but null RVA".into());
        return t;
    }
    let max_by_size = if dir.size as usize >= DELAYLOAD_DESCRIPTOR_SIZE {
        dir.size as usize / DELAYLOAD_DESCRIPTOR_SIZE
    } else {
        MAX_DESCRIPTORS
    };
    let limit = max_by_size.min(MAX_DESCRIPTORS);
    let image_base = img.optional.image_base;
    // Convert a descriptor field to an RVA. Attributes bit 0 set => RVA-based.
    let to_rva = |v: u32, rva_based: bool, what: &str, idx: usize, warnings: &mut Vec<String>| -> Option<u32> {
        if v == 0 || rva_based {
            return Some(v);
        }
        let va = v as u64;
        if va < image_base || va - image_base > u32::MAX as u64 {
            warnings.push(format!(
                "delay imports: descriptor {idx} {what} VA 0x{va:x} is below ImageBase 0x{image_base:x}"
            ));
            return None;
        }
        Some((va - image_base) as u32)
    };
    let mut terminated = false;
    for i in 0..limit {
        let Some(base) = (i as u32).checked_mul(DELAYLOAD_DESCRIPTOR_SIZE as u32).and_then(|d| dir.virtual_address.checked_add(d)) else {
            t.warnings.push("delay imports: descriptor address overflow".into());
            terminated = true;
            break;
        };
        let fields: Option<[u32; 8]> = (|| {
            let mut f = [0u32; 8];
            for (k, v) in f.iter_mut().enumerate() {
                *v = img.read_u32_rva(data, base.checked_add((k * 4) as u32)?)?;
            }
            Some(f)
        })();
        let Some(f) = fields else {
            t.warnings.push(format!("delay imports: descriptor {i} at RVA 0x{base:x} is unreadable (truncated or unmapped)"));
            terminated = true;
            break;
        };
        if f.iter().all(|&v| v == 0) {
            terminated = true;
            break;
        }
        let attrs = f[0];
        if attrs & !1 != 0 {
            t.warnings.push(format!("delay imports: descriptor {i} has unknown attribute bits 0x{attrs:x}"));
        }
        let rva_based = attrs & 1 != 0;
        let name_rva = to_rva(f[1], rva_based, "DllName", i, &mut t.warnings);
        let iat = to_rva(f[3], rva_based, "ImportAddressTable", i, &mut t.warnings).unwrap_or(0);
        let int = to_rva(f[4], rva_based, "ImportNameTable", i, &mut t.warnings).unwrap_or(0);
        let name = match name_rva {
            Some(r) => parse_dll_name(img, data, r, label, i, &mut t.warnings),
            None => "<unknown>".to_string(),
        };
        let (thunk_rva, fallback) = if int != 0 { (int, false) } else { (iat, true) };
        let symbols = if thunk_rva == 0 {
            t.warnings.push(format!("delay imports: '{name}' has neither name table nor address table RVA"));
            Vec::new()
        } else {
            walk_thunks(img, data, thunk_rva, label, &name, &mut t.warnings, if rva_based { None } else { Some(image_base) })
        };
        t.dlls.push(ImportedDll {
            name,
            thunk_table_rva: thunk_rva,
            iat_rva: iat,
            used_iat_fallback: fallback,
            symbols,
        });
    }
    if !terminated {
        t.warnings.push(format!(
            "delay imports: descriptor list not terminated within {limit} entries (directory size 0x{:x})",
            dir.size
        ));
    }
    t
}

/// Parse the import and delay-load import directories.
pub fn parse_import_report(img: &PeImage, data: &[u8]) -> ImportReport {
    ImportReport { imports: parse_imports(img, data), delay_imports: parse_delay_imports(img, data) }
}

fn symbol_json(s: &ImportSymbol) -> String {
    match s {
        ImportSymbol::Name { hint, name } => {
            format!("{{ \"hint\": {hint}, \"name\": \"{}\" }}", json_escape(name))
        }
        ImportSymbol::Ordinal(o) => format!("{{ \"ordinal\": {o} }}"),
    }
}

fn table_json(t: &ImportTable, indent: &str) -> String {
    let i1 = format!("{indent}  ");
    let i2 = format!("{indent}    ");
    let i3 = format!("{indent}      ");
    let mut s = String::new();
    let _ = indent;
    s.push_str("{\n");
    s.push_str(&format!("{i1}\"present\": {},\n", t.present));
    s.push_str(&format!("{i1}\"directory_rva\": {},\n", t.directory_rva));
    s.push_str(&format!("{i1}\"directory_size\": {},\n", t.directory_size));
    s.push_str(&format!("{i1}\"dll_count\": {},\n", t.dlls.len()));
    s.push_str(&format!("{i1}\"function_count\": {},\n", t.function_count()));
    s.push_str(&format!("{i1}\"dlls\": ["));
    if t.dlls.is_empty() {
        s.push_str("],\n");
    } else {
        s.push('\n');
        for (di, d) in t.dlls.iter().enumerate() {
            s.push_str(&format!("{i2}{{\n"));
            s.push_str(&format!("{i3}\"name\": \"{}\",\n", json_escape(&d.name)));
            s.push_str(&format!("{i3}\"thunk_table_rva\": {},\n", d.thunk_table_rva));
            s.push_str(&format!("{i3}\"used_iat_fallback\": {},\n", d.used_iat_fallback));
            s.push_str(&format!("{i3}\"function_count\": {},\n", d.symbols.len()));
            s.push_str(&format!("{i3}\"functions\": ["));
            if d.symbols.is_empty() {
                s.push_str("]\n");
            } else {
                s.push('\n');
                for (si, sym) in d.symbols.iter().enumerate() {
                    let comma = if si + 1 < d.symbols.len() { "," } else { "" };
                    s.push_str(&format!("{i3}  {}{comma}\n", symbol_json(sym)));
                }
                s.push_str(&format!("{i3}]\n"));
            }
            let comma = if di + 1 < t.dlls.len() { "," } else { "" };
            s.push_str(&format!("{i2}}}{comma}\n"));
        }
        s.push_str(&format!("{i1}],\n"));
    }
    let w: Vec<&str> = t.warnings.iter().map(|x| x.as_str()).collect();
    s.push_str(&format!("{i1}\"warnings\": {}", crate::json_strs(&w)));
    s.push('\n');
    s.push_str(&format!("{indent}}}"));
    s
}

impl ImportReport {
    /// JSON object with "imports" and "delay_imports" members (no outer braces).
    pub fn to_json_members(&self, indent: &str) -> String {
        format!(
            "{indent}\"imports\": {},\n{indent}\"delay_imports\": {}",
            table_json(&self.imports, indent),
            table_json(&self.delay_imports, indent)
        )
    }
}
