//! Heuristic cross-reference scan of executable sections.
//!
//! Scans for E8 rel32 (call), E9 rel32 (jmp), FF 15 disp32 and FF 25 disp32
//! (RIP-relative indirect call/jmp). This is a byte-pattern heuristic: data,
//! immediates and instruction tails can look like these opcodes.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::functions::parse_functions;
use crate::{PeImage, SCN_CNT_CODE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    /// Scan every byte of every executable section.
    All,
    /// Scan only bytes inside .pdata function ranges.
    PdataOnly,
}

#[derive(Debug, Clone)]
pub struct XrefOptions {
    pub mode: ScanMode,
    pub detail_from: Option<usize>,
    pub detail_to: Option<usize>,
    pub top: usize,
    /// Additionally count direct sites whose target is a .pdata function start.
    pub plausible: bool,
}

impl Default for XrefOptions {
    fn default() -> Self {
        XrefOptions { mode: ScanMode::All, detail_from: None, detail_to: None, top: 20, plausible: false }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PairCount {
    pub from: usize,
    pub to: usize,
    pub calls: usize,
    pub jumps: usize,
    /// Direct sites whose target is a .pdata function start (only if plausible).
    pub plausible: usize,
}

#[derive(Debug, Clone, Default)]
pub struct SourceFunctionCount {
    pub begin: u32,
    pub end: u32,
    pub sites: usize,
    pub plausible_sites: usize,
}

#[derive(Debug, Clone, Default)]
pub struct PairDetail {
    pub from: usize,
    pub to: usize,
    pub sites: usize,
    pub plausible_sites: usize,
    pub distinct_targets: usize,
    pub sites_in_known_function: usize,
    pub sites_outside_functions: usize,
    pub top_sources: Vec<SourceFunctionCount>,
    pub target_section_has_pdata: bool,
}

#[derive(Debug, Clone, Default)]
pub struct IndirectStats {
    pub call_sites: usize, // FF 15
    pub jmp_sites: usize,  // FF 25
    pub slot_in_image: usize,
    pub slot_outside_image: usize,
    pub resolved_targets: usize,
    pub import_slots: usize,
}

#[derive(Debug, Clone, Default)]
pub struct FpEstimate {
    /// Number of E8/E9 candidate bytes examined.
    pub direct_opcode_bytes: usize,
    /// Of those, targets landing in any executable section.
    pub direct_in_exec: usize,
    /// Expected number of random rel32 targets landing in executable sections.
    pub expected_random_in_exec: f64,
    /// Expected random hits per executable target section: size / 2^32.
    pub per_target_probability: Vec<(usize, f64)>,
    /// Control: E8/E9 bytes in non-executable sections, and how many land in executable sections.
    pub control_opcode_bytes: usize,
    pub control_in_exec: usize,
}

#[derive(Debug, Clone, Default)]
pub struct XrefReport {
    pub mode: &'static str,
    pub exec_sections: Vec<usize>,
    pub bytes_scanned: u64,
    pub direct_calls: usize,
    pub direct_jmps: usize,
    /// (source section, target section) -> counts, executable targets only.
    pub pairs: Vec<PairCount>,
    /// Direct sites per source section whose target is outside the image.
    pub target_outside_image: Vec<usize>,
    /// Direct sites per source section whose target is in a non-executable section.
    pub target_non_exec: Vec<usize>,
    pub indirect: IndirectStats,
    pub details: Vec<PairDetail>,
    pub fp: FpEstimate,
    pub plausible_enabled: bool,
    pub pdata_available: bool,
    pub warnings: Vec<String>,
}

fn is_exec(img: &PeImage, i: usize) -> bool {
    let s = &img.sections[i];
    s.is_executable() || s.characteristics & SCN_CNT_CODE != 0
}

/// Section raw bytes clipped to file, with the section's starting RVA.
fn raw_of<'a>(img: &PeImage, data: &'a [u8], i: usize) -> (&'a [u8], u32) {
    (crate::entropy::section_raw(img, data, i), img.sections[i].virtual_address)
}

fn read_i32(b: &[u8], at: usize) -> Option<i32> {
    let s = b.get(at..at + 4)?;
    Some(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Find the function range containing rva. ranges sorted by begin.
fn containing(ranges: &[(u32, u32)], rva: u32) -> Option<usize> {
    let idx = ranges.partition_point(|&(b, _)| b <= rva);
    if idx == 0 {
        return None;
    }
    // Walk back over possibly overlapping/chained ranges (bounded).
    let mut k = idx;
    let mut steps = 0;
    while k > 0 && steps < 64 {
        k -= 1;
        steps += 1;
        let (b, e) = ranges[k];
        if rva >= b && rva < e {
            return Some(k);
        }
        if e <= b {
            continue;
        }
    }
    None
}

pub fn scan_xrefs(img: &PeImage, data: &[u8], opts: &XrefOptions) -> XrefReport {
    let n = img.sections.len();
    let mut r = XrefReport {
        mode: match opts.mode {
            ScanMode::All => "all bytes of executable sections",
            ScanMode::PdataOnly => "only bytes inside .pdata function ranges",
        },
        plausible_enabled: opts.plausible,
        target_outside_image: vec![0; n],
        target_non_exec: vec![0; n],
        ..Default::default()
    };
    r.exec_sections = (0..n).filter(|&i| is_exec(img, i)).collect();

    // pdata ranges
    let funcs = parse_functions(img, data);
    r.pdata_available = !funcs.entries.is_empty();
    let mut ranges: Vec<(u32, u32)> = funcs.entries.iter().map(|e| (e.begin, e.end)).collect();
    ranges.sort_unstable();
    let starts: HashSet<u32> = funcs.entries.iter().map(|e| e.begin).collect();
    let mut pdata_sections: HashSet<usize> = HashSet::new();
    for e in &funcs.entries {
        if let Some(s) = e.section_index {
            pdata_sections.insert(s);
        }
    }
    if opts.mode == ScanMode::PdataOnly && !r.pdata_available {
        r.warnings.push("xrefs: --xrefs-pdata-only requested but no .pdata entries found; scanned all bytes instead".into());
    }
    let pdata_only = opts.mode == ScanMode::PdataOnly && r.pdata_available;
    if opts.plausible && !r.pdata_available {
        r.warnings.push("xrefs: plausibility filter requested but no .pdata entries found".into());
    }

    // Import slot set: IAT addresses from imports and delay imports.
    let imp = crate::imports::parse_import_report(img, data);
    let mut import_slots: HashSet<u32> = HashSet::new();
    for t in [&imp.imports, &imp.delay_imports] {
        // IAT directory and per-dll thunk tables are approximations; the IAT directory is authoritative.
        let _ = t;
    }
    if let Some(d) = img.optional.directory(crate::DIR_IAT) {
        if d.is_present() {
            let mut a = d.virtual_address;
            while (a as u64) < d.virtual_address as u64 + d.size as u64 {
                import_slots.insert(a);
                a += 8;
            }
        }
    }
    if let Some(d) = img.optional.directory(crate::DIR_IMPORT) {
        // FirstThunk of each descriptor: mark generous range is not known; record the IAT starts.
        let _ = d;
    }

    let image_end = img.optional.size_of_image;
    let exec_total: u64 = r.exec_sections.iter().map(|&i| img.sections[i].virtual_size.max(img.sections[i].size_of_raw_data) as u64).sum();

    let mut pairs: BTreeMap<(usize, usize), PairCount> = BTreeMap::new();

    // Detail pair selection
    let largest = r
        .exec_sections
        .iter()
        .cloned()
        .map(|i| (img.sections[i].virtual_size.max(img.sections[i].size_of_raw_data), std::cmp::Reverse(i)))
        .max()
        .map(|(_, std::cmp::Reverse(i))| i);
    let detail_from = opts.detail_from.or(largest);
    let mut detail_targets: Vec<usize> = Vec::new();
    if let Some(f) = detail_from {
        if f >= n {
            r.warnings.push(format!("xrefs: --xrefs-from {f} is not a valid section index"));
        } else if let Some(t) = opts.detail_to {
            if t >= n {
                r.warnings.push(format!("xrefs: --xrefs-to {t} is not a valid section index"));
            } else {
                detail_targets.push(t);
            }
        } else {
            detail_targets = r.exec_sections.iter().cloned().filter(|&i| i != f).collect();
        }
    }
    // detail accumulators keyed by target
    struct Acc {
        sites: usize,
        plausible: usize,
        targets: HashSet<u32>,
        by_func: HashMap<usize, (usize, usize)>,
        outside: usize,
    }
    let mut acc: HashMap<usize, Acc> = HashMap::new();
    for &t in &detail_targets {
        acc.insert(t, Acc { sites: 0, plausible: 0, targets: HashSet::new(), by_func: HashMap::new(), outside: 0 });
    }

    for &si in &r.exec_sections {
        let (raw, va) = raw_of(img, data, si);
        let len = raw.len();
        let mut p = 0usize;
        while p < len {
            let b0 = raw[p];
            if b0 != 0xE8 && b0 != 0xE9 && b0 != 0xFF {
                p += 1;
                continue;
            }
            let site_rva = va.wrapping_add(p as u32);
            if pdata_only && containing(&ranges, site_rva).is_none() {
                p += 1;
                continue;
            }
            if b0 == 0xE8 || b0 == 0xE9 {
                if let Some(rel) = read_i32(raw, p + 1) {
                    r.fp.direct_opcode_bytes += 1;
                    let target = (site_rva as i64) + 5 + rel as i64;
                    let is_call = b0 == 0xE8;
                    if is_call { r.direct_calls += 1 } else { r.direct_jmps += 1 }
                    if target < 0 || target >= image_end as i64 {
                        r.target_outside_image[si] += 1;
                    } else {
                        let t = target as u32;
                        match img.section_index_for_rva(t) {
                            Some(ti) if is_exec(img, ti) => {
                                r.fp.direct_in_exec += 1;
                                let e = pairs.entry((si, ti)).or_insert(PairCount { from: si, to: ti, ..Default::default() });
                                if is_call { e.calls += 1 } else { e.jumps += 1 }
                                let plausible = pdata_sections.contains(&ti) && starts.contains(&t);
                                if opts.plausible && plausible {
                                    e.plausible += 1;
                                }
                                if Some(si) == detail_from {
                                    if let Some(a) = acc.get_mut(&ti) {
                                        a.sites += 1;
                                        if plausible { a.plausible += 1 }
                                        a.targets.insert(t);
                                        match containing(&ranges, site_rva) {
                                            Some(fi) => {
                                                let c = a.by_func.entry(fi).or_insert((0, 0));
                                                c.0 += 1;
                                                if plausible { c.1 += 1 }
                                            }
                                            None => a.outside += 1,
                                        }
                                    }
                                }
                            }
                            Some(_) => r.target_non_exec[si] += 1,
                            None => r.target_outside_image[si] += 1,
                        }
                    }
                }
            } else if p + 1 < len && (raw[p + 1] == 0x15 || raw[p + 1] == 0x25) {
                if let Some(disp) = read_i32(raw, p + 2) {
                    if raw[p + 1] == 0x15 { r.indirect.call_sites += 1 } else { r.indirect.jmp_sites += 1 }
                    let slot = (site_rva as i64) + 6 + disp as i64;
                    if slot < 0 || slot >= image_end as i64 || img.section_index_for_rva(slot as u32).is_none() {
                        r.indirect.slot_outside_image += 1;
                    } else {
                        r.indirect.slot_in_image += 1;
                        let s = slot as u32;
                        match img.read_u64_rva(data, s) {
                            Some(v) if v != 0 && v >= img.optional.image_base && v - img.optional.image_base < image_end as u64 => {
                                r.indirect.resolved_targets += 1
                            }
                            _ => r.indirect.import_slots += 1,
                        }
                        let _ = import_slots.contains(&s);
                    }
                }
            }
            p += 1;
        }
        r.bytes_scanned += len as u64;
    }

    // Control scan over non-executable sections.
    for i in 0..n {
        if is_exec(img, i) {
            continue;
        }
        let (raw, va) = raw_of(img, data, i);
        for p in 0..raw.len() {
            if raw[p] == 0xE8 || raw[p] == 0xE9 {
                if let Some(rel) = read_i32(raw, p + 1) {
                    r.fp.control_opcode_bytes += 1;
                    let site = va.wrapping_add(p as u32) as i64;
                    let t = site + 5 + rel as i64;
                    if t >= 0 && t < image_end as i64 {
                        if let Some(ti) = img.section_index_for_rva(t as u32) {
                            if is_exec(img, ti) {
                                r.fp.control_in_exec += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    r.fp.expected_random_in_exec = r.fp.direct_opcode_bytes as f64 * exec_total as f64 / 4294967296.0;
    r.fp.per_target_probability = r
        .exec_sections
        .iter()
        .map(|&i| (i, img.sections[i].virtual_size.max(img.sections[i].size_of_raw_data) as f64 / 4294967296.0))
        .collect();

    r.pairs = pairs.into_values().collect();

    if let Some(f) = detail_from {
        if f < n {
            for t in detail_targets {
                let a = acc.remove(&t).unwrap();
                let mut top: Vec<SourceFunctionCount> = a
                    .by_func
                    .iter()
                    .map(|(&fi, &(c, pc))| SourceFunctionCount { begin: ranges[fi].0, end: ranges[fi].1, sites: c, plausible_sites: pc })
                    .collect();
                top.sort_by(|x, y| y.sites.cmp(&x.sites).then(x.begin.cmp(&y.begin)));
                top.truncate(opts.top);
                let in_known: usize = a.sites - a.outside;
                r.details.push(PairDetail {
                    from: f,
                    to: t,
                    sites: a.sites,
                    plausible_sites: a.plausible,
                    distinct_targets: a.targets.len(),
                    sites_in_known_function: in_known,
                    sites_outside_functions: a.outside,
                    top_sources: top,
                    target_section_has_pdata: pdata_sections.contains(&t),
                });
            }
        }
    }
    r
}
