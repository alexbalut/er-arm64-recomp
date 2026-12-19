//! Compare E8/E9 site density inside and outside .pdata function ranges.
//!
//! This is the same byte-pattern heuristic as the xref scan, not a
//! disassembly. The report is keyed by the file SHA-256.

use crate::functions::parse_functions;
use crate::key::{version_key, VersionKey};
use crate::{PeImage, SCN_CNT_CODE};

#[derive(Debug, Clone, PartialEq)]
pub struct XrefDensity {
    pub key: VersionKey,
    pub heuristic: &'static str,
    pub inside_sites: u64,
    pub outside_sites: u64,
    pub inside_bytes: u64,
    pub outside_bytes: u64,
    pub inside_per_kb: f64,
    pub outside_per_kb: f64,
    pub pdata_ranges: usize,
    pub warnings: Vec<String>,
}

fn per_kb(sites: u64, bytes: u64) -> f64 {
    if bytes == 0 {
        0.0
    } else {
        sites as f64 * 1024.0 / bytes as f64
    }
}

fn is_exec(img: &PeImage, i: usize) -> bool {
    let s = &img.sections[i];
    s.is_executable() || s.characteristics & SCN_CNT_CODE != 0
}

fn in_ranges(ranges: &[(u32, u32)], rva: u32) -> bool {
    let idx = ranges.partition_point(|&(b, _)| b <= rva);
    if idx == 0 {
        return false;
    }
    let mut k = idx;
    let mut steps = 0;
    while k > 0 && steps < 64 {
        k -= 1;
        steps += 1;
        let (b, e) = ranges[k];
        if rva >= b && rva < e {
            return true;
        }
    }
    false
}

pub fn xref_density(img: &PeImage, data: &[u8]) -> XrefDensity {
    let key = version_key(img, data);
    let funcs = parse_functions(img, data);
    let mut ranges: Vec<(u32, u32)> = funcs
        .entries
        .iter()
        .filter(|e| e.begin < e.end)
        .map(|e| (e.begin, e.end))
        .collect();
    ranges.sort_by_key(|r| r.0);
    let mut warnings = Vec::new();
    if ranges.is_empty() {
        warnings.push("xref density: no .pdata ranges; every site is counted as outside".into());
    }

    let mut inside_sites = 0u64;
    let mut outside_sites = 0u64;
    let mut inside_bytes = 0u64;
    let mut outside_bytes = 0u64;

    for i in 0..img.sections.len() {
        if !is_exec(img, i) {
            continue;
        }
        let raw = crate::entropy::section_raw(img, data, i);
        let va = img.sections[i].virtual_address;
        for (off, _) in raw.iter().enumerate() {
            let rva = va.wrapping_add(off as u32);
            let inside = in_ranges(&ranges, rva);
            if inside {
                inside_bytes += 1;
            } else {
                outside_bytes += 1;
            }
            if off + 5 > raw.len() {
                continue;
            }
            let op = raw[off];
            if op != 0xE8 && op != 0xE9 {
                continue;
            }
            if inside {
                inside_sites += 1;
            } else {
                outside_sites += 1;
            }
        }
    }

    XrefDensity {
        key,
        heuristic: "E8/E9 byte pattern, not a disassembly",
        inside_sites,
        outside_sites,
        inside_bytes,
        outside_bytes,
        inside_per_kb: per_kb(inside_sites, inside_bytes),
        outside_per_kb: per_kb(outside_sites, outside_bytes),
        pdata_ranges: ranges.len(),
        warnings,
    }
}

impl XrefDensity {
    pub fn to_text(&self) -> String {
        format!(
            "Xref density (inside vs outside .pdata) - heuristic\n  {}\n  ranges {}  inside {} sites / {} bytes ({:.3}/KiB)  outside {} sites / {} bytes ({:.3}/KiB)\n",
            self.heuristic,
            self.pdata_ranges,
            self.inside_sites,
            self.inside_bytes,
            self.inside_per_kb,
            self.outside_sites,
            self.outside_bytes,
            self.outside_per_kb
        )
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{ \"sha256\": \"{}\", \"time_date_stamp\": {}, \"heuristic\": \"{}\", \"pdata_ranges\": {}, \"inside_sites\": {}, \"inside_bytes\": {}, \"inside_per_kb\": {:.6}, \"outside_sites\": {}, \"outside_bytes\": {}, \"outside_per_kb\": {:.6} }}",
            self.key.sha256,
            self.key.time_date_stamp,
            self.heuristic,
            self.pdata_ranges,
            self.inside_sites,
            self.inside_bytes,
            self.inside_per_kb,
            self.outside_sites,
            self.outside_bytes,
            self.outside_per_kb
        )
    }
}
