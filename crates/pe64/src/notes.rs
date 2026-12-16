//! Informational notes about the image layout: duplicate section names,
//! data directories that live outside their conventional section, and the
//! entry point's owning section.

use crate::{json_escape, PeImage, DIR_BASERELOC, DIR_DELAY_IMPORT, DIR_EXCEPTION, DIR_EXPORT, DIR_IAT, DIR_IMPORT, DIR_RESOURCE, DIR_TLS};

/// Expected section names for selected data directories (conventional linker output).
fn expected_sections(dir_index: usize) -> Option<&'static [&'static str]> {
    Some(match dir_index {
        DIR_EXPORT => &[".edata", ".rdata"],
        DIR_IMPORT => &[".idata", ".rdata"],
        DIR_RESOURCE => &[".rsrc"],
        DIR_EXCEPTION => &[".pdata"],
        DIR_BASERELOC => &[".reloc"],
        DIR_TLS => &[".tls", ".rdata", ".data"],
        DIR_IAT => &[".idata", ".rdata", ".text"],
        DIR_DELAY_IMPORT => &[".didat", ".rdata", ".idata"],
        _ => return None,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Notes {
    pub notes: Vec<String>,
    /// Entry point section index and name, if the entry point lies in a section.
    pub entry_section: Option<(usize, String)>,
}

/// True if any section shares its name with another section.
fn name_is_duplicated(img: &PeImage, idx: usize) -> bool {
    let n = img.sections[idx].name();
    img.sections.iter().enumerate().any(|(i, s)| i != idx && s.name() == n)
}

/// Format a section reference as "#index name".
pub fn section_label(img: &PeImage, idx: usize) -> String {
    format!("#{idx} {}", img.sections[idx].name())
}

/// True if the image has at least two sections with the same name.
pub fn has_duplicate_section_names(img: &PeImage) -> bool {
    (0..img.sections.len()).any(|i| name_is_duplicated(img, i))
}

pub fn collect_notes(img: &PeImage) -> Notes {
    let mut notes = Vec::new();

    // Duplicate section names.
    let mut seen: Vec<(String, Vec<usize>)> = Vec::new();
    for (i, s) in img.sections.iter().enumerate() {
        let n = s.name();
        match seen.iter_mut().find(|(name, _)| *name == n) {
            Some((_, v)) => v.push(i),
            None => seen.push((n, vec![i])),
        }
    }
    for (name, idxs) in &seen {
        if idxs.len() > 1 {
            let list: Vec<String> = idxs.iter().map(|i| format!("#{i}")).collect();
            notes.push(format!(
                "duplicate section name '{}' used by {} sections ({})",
                name,
                idxs.len(),
                list.join(", ")
            ));
        }
    }

    // Data directories outside their conventional section.
    for (i, d) in img.optional.data_directories.iter().enumerate() {
        if !d.is_present() || d.virtual_address == 0 {
            continue;
        }
        let Some(expected) = expected_sections(i) else { continue };
        let dname = crate::DATA_DIRECTORY_NAMES.get(i).copied().unwrap_or("Unknown");
        match img.section_index_for_rva(d.virtual_address) {
            Some(si) => {
                let sname = img.sections[si].name();
                if !expected.contains(&sname.as_str()) {
                    notes.push(format!(
                        "{dname} directory (RVA 0x{:x}) is in section {}, not in {}",
                        d.virtual_address,
                        section_label(img, si),
                        expected.join("/")
                    ));
                }
            }
            None => {
                if d.virtual_address >= img.optional.size_of_headers {
                    notes.push(format!(
                        "{dname} directory (RVA 0x{:x}) is not inside any section",
                        d.virtual_address
                    ));
                }
            }
        }
    }

    // Entry point.
    let ep = img.optional.address_of_entry_point;
    let entry_section = if ep == 0 {
        notes.push("entry point RVA is 0 (typical for DLLs)".to_string());
        None
    } else {
        match img.section_index_for_rva(ep) {
            Some(si) => {
                let s = &img.sections[si];
                if !s.is_executable() {
                    notes.push(format!(
                        "entry point RVA 0x{ep:x} is in non-executable section {}",
                        section_label(img, si)
                    ));
                }
                Some((si, s.name()))
            }
            None => {
                notes.push(format!("entry point RVA 0x{ep:x} is not inside any section"));
                None
            }
        }
    };

    Notes { notes, entry_section }
}

impl Notes {
    pub fn to_json_members(&self, indent: &str) -> String {
        let entry = match &self.entry_section {
            Some((i, n)) => format!("{{ \"section_index\": {i}, \"name\": \"{}\" }}", json_escape(n)),
            None => "null".to_string(),
        };
        let v: Vec<&str> = self.notes.iter().map(|s| s.as_str()).collect();
        format!(
            "{indent}\"entry_point_section\": {entry},\n{indent}\"notes\": {}",
            crate::json_strs(&v)
        )
    }
}
