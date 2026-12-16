//! Exception directory (dir 3) parsing: .pdata RUNTIME_FUNCTION entries.

use crate::{json_escape, PeImage, DIR_EXCEPTION};

/// Size of one RUNTIME_FUNCTION entry on x64.
pub const RUNTIME_FUNCTION_SIZE: usize = 12;
/// UNW_FLAG_CHAININFO in the unwind info flags field.
pub const UNW_FLAG_CHAININFO: u8 = 0x4;
/// Cap on distinct warning messages kept per category (counts are still exact).
const MAX_DETAIL_WARNINGS: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeFunction {
    pub begin: u32,
    pub end: u32,
    pub unwind_info: u32,
    /// Index of the section containing begin, if any.
    pub section_index: Option<usize>,
    /// True if the unwind info has UNW_FLAG_CHAININFO.
    pub chained: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionFunctionCount {
    pub section_index: usize,
    pub name: String,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FunctionReport {
    pub present: bool,
    pub directory_rva: u32,
    pub directory_size: u32,
    pub entries: Vec<RuntimeFunction>,
    /// Per-section counts, keyed by section index (names can repeat). Includes
    /// sections with zero functions.
    pub per_section: Vec<SectionFunctionCount>,
    pub outside_sections: usize,
    pub chained_count: usize,
    pub unsorted_count: usize,
    pub empty_range_count: usize,
    pub warnings: Vec<String>,
}

/// Parse the exception directory into RUNTIME_FUNCTION entries.
pub fn parse_functions(img: &PeImage, data: &[u8]) -> FunctionReport {
    let mut r = FunctionReport::default();
    let Some(dir) = img.optional.directory(DIR_EXCEPTION) else { return r };
    if !dir.is_present() {
        return r;
    }
    r.present = true;
    r.directory_rva = dir.virtual_address;
    r.directory_size = dir.size;
    if dir.virtual_address == 0 {
        r.warnings.push("functions: exception directory has size but null RVA".into());
        return r;
    }
    let mut size = dir.size as usize;
    if size % RUNTIME_FUNCTION_SIZE != 0 {
        r.warnings.push(format!(
            "functions: exception directory size 0x{:x} is not a multiple of {RUNTIME_FUNCTION_SIZE}; ignoring trailing bytes",
            dir.size
        ));
        size -= size % RUNTIME_FUNCTION_SIZE;
    }
    let count = size / RUNTIME_FUNCTION_SIZE;
    r.entries.reserve(count);

    // Section lookup: sections are few, so a linear scan per entry is fine, but
    // entries are usually sorted, so try the previous section first.
    let mut last_sec: Option<usize> = None;
    let find_section = |rva: u32, last: &mut Option<usize>| -> Option<usize> {
        if let Some(i) = *last {
            if img.sections[i].contains_rva(rva) {
                return Some(i);
            }
        }
        let f = img.section_index_for_rva(rva);
        if f.is_some() {
            *last = f;
        }
        f
    };

    let mut counts = vec![0usize; img.sections.len()];
    let mut prev_begin: Option<u32> = None;
    let mut detail = 0usize;
    let mut truncated = false;
    for i in 0..count {
        let Some(rva) = (i as u32).checked_mul(RUNTIME_FUNCTION_SIZE as u32).and_then(|d| dir.virtual_address.checked_add(d)) else {
            truncated = true;
            break;
        };
        let (Some(begin), Some(end), Some(unwind)) = (
            img.read_u32_rva(data, rva),
            rva.checked_add(4).and_then(|x| img.read_u32_rva(data, x)),
            rva.checked_add(8).and_then(|x| img.read_u32_rva(data, x)),
        ) else {
            r.warnings.push(format!(
                "functions: entry {i} at RVA 0x{rva:x} is unreadable (truncated or unmapped); stopped after {} entries",
                r.entries.len()
            ));
            truncated = true;
            break;
        };
        if begin == 0 && end == 0 && unwind == 0 {
            // Padding at the end of .pdata.
            continue;
        }
        let section_index = find_section(begin, &mut last_sec);
        match section_index {
            Some(s) => counts[s] += 1,
            None => {
                r.outside_sections += 1;
                if detail < MAX_DETAIL_WARNINGS {
                    detail += 1;
                    r.warnings.push(format!("functions: entry {i} begin 0x{begin:x} is outside any section"));
                }
            }
        }
        if begin >= end {
            r.empty_range_count += 1;
            if detail < MAX_DETAIL_WARNINGS {
                detail += 1;
                r.warnings.push(format!("functions: entry {i} has begin 0x{begin:x} >= end 0x{end:x}"));
            }
        }
        if let Some(p) = prev_begin {
            if begin < p {
                r.unsorted_count += 1;
                if detail < MAX_DETAIL_WARNINGS {
                    detail += 1;
                    r.warnings.push(format!(
                        "functions: entry {i} begin 0x{begin:x} is out of order (previous begin 0x{p:x})"
                    ));
                }
            }
        }
        prev_begin = Some(begin);

        // Chained unwind info: low 3 bits version, next 5 bits flags.
        let mut chained = false;
        if unwind != 0 {
            if let Some(b) = img.rva_to_offset(unwind).and_then(|o| data.get(o)) {
                chained = (b >> 3) & UNW_FLAG_CHAININFO != 0;
            }
        }
        if chained {
            r.chained_count += 1;
        }
        r.entries.push(RuntimeFunction { begin, end, unwind_info: unwind, section_index, chained });
    }
    let _ = truncated;
    if detail >= MAX_DETAIL_WARNINGS {
        r.warnings.push("functions: further per-entry warnings suppressed (see counts)".into());
    }
    if r.outside_sections > 0 {
        r.warnings.push(format!("functions: {} entries begin outside any section", r.outside_sections));
    }
    if r.unsorted_count > 0 {
        r.warnings.push(format!("functions: {} entries are not sorted by BeginAddress", r.unsorted_count));
    }
    if r.empty_range_count > 0 {
        r.warnings.push(format!("functions: {} entries have begin >= end", r.empty_range_count));
    }
    r.per_section = img
        .sections
        .iter()
        .enumerate()
        .map(|(i, s)| SectionFunctionCount { section_index: i, name: s.name(), count: counts[i] })
        .collect();
    r
}

impl FunctionReport {
    /// JSON object for the report. Entries are included unless summary_only.
    pub fn to_json(&self, indent: &str, summary_only: bool, limit: Option<usize>) -> String {
        let i1 = format!("{indent}  ");
        let i2 = format!("{indent}    ");
        let mut s = String::new();
        s.push_str("{\n");
        s.push_str(&format!("{i1}\"present\": {},\n", self.present));
        s.push_str(&format!("{i1}\"directory_rva\": {},\n", self.directory_rva));
        s.push_str(&format!("{i1}\"directory_size\": {},\n", self.directory_size));
        s.push_str(&format!("{i1}\"function_count\": {},\n", self.entries.len()));
        s.push_str(&format!("{i1}\"chained_unwind_entries\": {},\n", self.chained_count));
        s.push_str(&format!("{i1}\"unsorted_entries\": {},\n", self.unsorted_count));
        s.push_str(&format!("{i1}\"begin_ge_end_entries\": {},\n", self.empty_range_count));
        s.push_str(&format!("{i1}\"entries_outside_sections\": {},\n", self.outside_sections));
        s.push_str(&format!("{i1}\"per_section\": ["));
        if self.per_section.is_empty() {
            s.push_str("],\n");
        } else {
            s.push('\n');
            for (k, p) in self.per_section.iter().enumerate() {
                let comma = if k + 1 < self.per_section.len() { "," } else { "" };
                s.push_str(&format!(
                    "{i2}{{ \"section_index\": {}, \"name\": \"{}\", \"function_count\": {} }}{comma}\n",
                    p.section_index,
                    json_escape(&p.name),
                    p.count
                ));
            }
            s.push_str(&format!("{i1}],\n"));
        }
        if !summary_only {
            let n = limit.unwrap_or(self.entries.len()).min(self.entries.len());
            s.push_str(&format!("{i1}\"entries_listed\": {n},\n"));
            s.push_str(&format!("{i1}\"entries\": ["));
            if n == 0 {
                s.push_str("],\n");
            } else {
                s.push('\n');
                for (k, e) in self.entries.iter().take(n).enumerate() {
                    let comma = if k + 1 < n { "," } else { "" };
                    let sec = match e.section_index {
                        Some(i) => i.to_string(),
                        None => "null".to_string(),
                    };
                    s.push_str(&format!(
                        "{i2}{{ \"begin\": {}, \"end\": {}, \"unwind_info\": {}, \"section_index\": {sec}, \"chained\": {} }}{comma}\n",
                        e.begin, e.end, e.unwind_info, e.chained
                    ));
                }
                s.push_str(&format!("{i1}],\n"));
            }
        }
        let w: Vec<&str> = self.warnings.iter().map(|x| x.as_str()).collect();
        s.push_str(&format!("{i1}\"warnings\": {}\n", crate::json_strs(&w)));
        s.push_str(&format!("{indent}}}"));
        s
    }
}
