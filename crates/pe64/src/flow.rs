//! Heuristic analyses built on direct E8/E9 cross-section sites:
//! detour-style function statistics, stub shape clustering, source buckets and
//! return pairing. Everything here is a byte-pattern heuristic, read-only.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::functions::parse_functions;
use crate::ldec::{normalize, pattern_string};
use crate::{PeImage, SCN_CNT_CODE};

#[derive(Debug, Clone, Copy)]
pub struct Site {
    pub site: u32,
    pub target: u32,
    pub is_call: bool,
}

pub fn is_exec(img: &PeImage, i: usize) -> bool {
    let s = &img.sections[i];
    s.is_executable() || s.characteristics & SCN_CNT_CODE != 0
}

/// All direct E8/E9 sites in section `from` whose target lies in section `to`.
pub fn direct_sites(img: &PeImage, data: &[u8], from: usize, to: usize) -> Vec<Site> {
    let mut out = Vec::new();
    if from >= img.sections.len() || to >= img.sections.len() {
        return out;
    }
    let raw = crate::entropy::section_raw(img, data, from);
    let va = img.sections[from].virtual_address;
    let ts = &img.sections[to];
    let t_start = ts.virtual_address as u64;
    let t_end = t_start + ts.virtual_size.max(ts.size_of_raw_data) as u64;
    for p in 0..raw.len() {
        let b0 = raw[p];
        if b0 != 0xE8 && b0 != 0xE9 {
            continue;
        }
        let Some(rel) = raw.get(p + 1..p + 5) else { continue };
        let rel = i32::from_le_bytes([rel[0], rel[1], rel[2], rel[3]]);
        let site = va.wrapping_add(p as u32);
        let t = site as i64 + 5 + rel as i64;
        if t >= 0 && (t as u64) >= t_start && (t as u64) < t_end {
            out.push(Site { site, target: t as u32, is_call: b0 == 0xE8 });
        }
    }
    out
}

pub struct PairSel {
    pub from: usize,
    pub to: usize,
    pub warnings: Vec<String>,
}

fn pdata_counts(img: &PeImage, data: &[u8]) -> Vec<usize> {
    let f = parse_functions(img, data);
    let mut c = vec![0usize; img.sections.len()];
    for e in &f.entries {
        if let Some(s) = e.section_index {
            c[s] += 1;
        }
    }
    c
}

/// True if the section has any .pdata entries.
pub fn section_has_pdata(img: &PeImage, data: &[u8], sec: usize) -> bool {
    pdata_counts(img, data).get(sec).copied().unwrap_or(0) > 0
}

fn size_of(img: &PeImage, i: usize) -> u32 {
    img.sections[i].virtual_size.max(img.sections[i].size_of_raw_data)
}

/// Default: source = largest executable section covered by .pdata; target =
/// largest other executable section without .pdata (fallback: largest other
/// executable section). Overridden by explicit indices.
pub fn select_pair(img: &PeImage, data: &[u8], from: Option<usize>, to: Option<usize>) -> Option<PairSel> {
    let n = img.sections.len();
    let mut warnings = Vec::new();
    let pc = pdata_counts(img, data);
    let exec: Vec<usize> = (0..n).filter(|&i| is_exec(img, i)).collect();
    let f = match from {
        Some(f) if f < n => f,
        Some(_) => return None,
        None => {
            let covered: Vec<usize> = exec.iter().cloned().filter(|&i| pc[i] > 0).collect();
            let pool = if covered.is_empty() { exec.clone() } else { covered };
            *pool.iter().max_by_key(|&&i| (size_of(img, i), std::cmp::Reverse(i)))?
        }
    };
    let t = match to {
        Some(t) if t < n => t,
        Some(_) => return None,
        None => {
            let others: Vec<usize> = exec.iter().cloned().filter(|&i| i != f).collect();
            let nopd: Vec<usize> = others.iter().cloned().filter(|&i| pc[i] == 0).collect();
            let pool = if nopd.is_empty() {
                warnings.push("no other executable section without .pdata; using largest other executable section".into());
                others
            } else {
                nopd
            };
            *pool.iter().max_by_key(|&&i| (size_of(img, i), std::cmp::Reverse(i)))?
        }
    };
    Some(PairSel { from: f, to: t, warnings })
}

// ------------------------------------------------------------------ primary functions

/// A primary function: a non-chained .pdata entry merged with chained
/// fragments that chain (directly or indirectly) to it.
#[derive(Debug, Clone)]
pub struct Primary {
    pub begin: u32,
    pub end: u32,
    pub ranges: Vec<(u32, u32)>,
}

fn chain_parent(img: &PeImage, data: &[u8], unwind: u32) -> Option<(u32, u32)> {
    let b0 = *data.get(img.rva_to_offset(unwind)?)?;
    if (b0 >> 3) & 0x4 == 0 {
        return None;
    }
    let count = *data.get(img.rva_to_offset(unwind.checked_add(2)?)?)? as u32;
    let slots = (count + 1) & !1;
    let off = unwind.checked_add(4)?.checked_add(slots * 2)?;
    let b = img.read_u32_rva(data, off)?;
    let e = img.read_u32_rva(data, off.checked_add(4)?)?;
    Some((b, e))
}

pub struct PrimarySet {
    pub primaries: Vec<Primary>,
    ranges: Vec<(u32, u32, usize)>,
    pub raw_entries: usize,
    pub chained_entries: usize,
    pub unresolved_chains: usize,
}

impl PrimarySet {
    /// Distinct primary indices of ranges containing rva.
    pub fn containing(&self, rva: u32) -> Vec<usize> {
        let mut out = Vec::new();
        let idx = self.ranges.partition_point(|&(b, _, _)| b <= rva);
        let mut k = idx;
        let mut steps = 0;
        while k > 0 && steps < 256 {
            k -= 1;
            steps += 1;
            let (b, e, pi) = self.ranges[k];
            if rva >= b && rva < e && !out.contains(&pi) {
                out.push(pi);
            }
        }
        out
    }
}

/// Build primary functions for entries whose begin is in section `sec` (None = all).
pub fn build_primaries(img: &PeImage, data: &[u8], sec: Option<usize>) -> PrimarySet {
    let f = parse_functions(img, data);
    let entries: Vec<_> = f.entries.iter().filter(|e| sec.is_none() || e.section_index == sec).collect();
    let mut by_range: HashMap<(u32, u32), usize> = HashMap::new();
    for (i, e) in entries.iter().enumerate() {
        by_range.entry((e.begin, e.end)).or_insert(i);
    }
    let mut parent: Vec<Option<usize>> = vec![None; entries.len()];
    let mut chained = 0;
    let mut unresolved = 0;
    for (i, e) in entries.iter().enumerate() {
        if e.chained {
            chained += 1;
            match chain_parent(img, data, e.unwind_info).and_then(|r| by_range.get(&r).copied()) {
                Some(p) if p != i => parent[i] = Some(p),
                _ => unresolved += 1,
            }
        }
    }
    let root = |mut i: usize| -> usize {
        let mut steps = 0;
        while let Some(p) = parent[i] {
            i = p;
            steps += 1;
            if steps > 32 {
                break;
            }
        }
        i
    };
    let mut prim_index: HashMap<usize, usize> = HashMap::new();
    let mut primaries: Vec<Primary> = Vec::new();
    let mut ranges = Vec::new();
    for i in 0..entries.len() {
        let r = root(i);
        let pi = *prim_index.entry(r).or_insert_with(|| {
            primaries.push(Primary { begin: entries[r].begin, end: entries[r].end, ranges: Vec::new() });
            primaries.len() - 1
        });
        primaries[pi].ranges.push((entries[i].begin, entries[i].end));
        ranges.push((entries[i].begin, entries[i].end, pi));
    }
    for p in &mut primaries {
        if let Some(m) = p.ranges.iter().map(|r| r.1).max() {
            p.end = p.end.max(m);
        }
        if let Some(m) = p.ranges.iter().map(|r| r.0).min() {
            p.begin = p.begin.min(m);
        }
    }
    ranges.sort_unstable();
    PrimarySet { primaries, ranges, raw_entries: entries.len(), chained_entries: chained, unresolved_chains: unresolved }
}

// ------------------------------------------------------------------ detours

#[derive(Debug, Clone, Default)]
pub struct PatchedFunction {
    pub begin: u32,
    pub end: u32,
    pub site_count: usize,
    pub offsets: Vec<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct DetourReport {
    pub from: Option<usize>,
    pub to: Option<usize>,
    pub functions: usize,
    pub clean: usize,
    pub patched: usize,
    pub clean_bytes: u64,
    pub patched_bytes: u64,
    pub sites_total: usize,
    pub sites_at_entry: usize,
    pub sites_near_entry: usize,
    pub sites_mid: usize,
    pub sites_outside_functions: usize,
    pub histogram: [usize; 6],
    pub raw_pdata_entries: usize,
    pub chained_entries: usize,
    pub unresolved_chains: usize,
    /// Sites inside more than one primary function (genuine overlap).
    pub sites_in_multiple_primaries: usize,
    /// Sites that fall in more than one raw .pdata entry (chained/overlapping).
    pub sites_in_multiple_raw_entries: usize,
    pub patched_functions: Vec<PatchedFunction>,
    pub warnings: Vec<String>,
}

pub const HIST_LABELS: [&str; 6] = ["1", "2", "3", "4-7", "8-15", "16+"];

fn hist_bucket(n: usize) -> usize {
    match n {
        1 => 0,
        2 => 1,
        3 => 2,
        4..=7 => 3,
        8..=15 => 4,
        _ => 5,
    }
}

pub fn analyze_detours(img: &PeImage, data: &[u8], from: Option<usize>, to: Option<usize>) -> DetourReport {
    let mut r = DetourReport::default();
    let Some(sel) = select_pair(img, data, from, to) else {
        r.warnings.push("detours: could not select source/target sections (bad index or no executable section)".into());
        return r;
    };
    r.warnings.extend(sel.warnings);
    r.from = Some(sel.from);
    r.to = Some(sel.to);
    let ps = build_primaries(img, data, Some(sel.from));
    r.raw_pdata_entries = ps.raw_entries;
    r.chained_entries = ps.chained_entries;
    r.unresolved_chains = ps.unresolved_chains;
    if ps.primaries.is_empty() {
        r.warnings.push("detours: source section has no .pdata functions".into());
    }
    let sites = direct_sites(img, data, sel.from, sel.to);
    r.sites_total = sites.len();

    let mut per: Vec<Vec<u32>> = vec![Vec::new(); ps.primaries.len()];
    let f = parse_functions(img, data);
    let mut raw_ranges: Vec<(u32, u32)> = f
        .entries
        .iter()
        .filter(|e| e.section_index == Some(sel.from))
        .map(|e| (e.begin, e.end))
        .collect();
    raw_ranges.sort_unstable();

    for s in &sites {
        let prims = ps.containing(s.site);
        if prims.is_empty() {
            r.sites_outside_functions += 1;
            continue;
        }
        if prims.len() > 1 {
            r.sites_in_multiple_primaries += 1;
        }
        let mut raw_hits = 0;
        let idx = raw_ranges.partition_point(|&(b, _)| b <= s.site);
        let mut k = idx;
        let mut steps = 0;
        while k > 0 && steps < 256 {
            k -= 1;
            steps += 1;
            let (b, e) = raw_ranges[k];
            if s.site >= b && s.site < e {
                raw_hits += 1;
            }
        }
        if raw_hits > 1 {
            r.sites_in_multiple_raw_entries += 1;
        }
        // Attribute once, to the primary with the lowest begin.
        let pi = *prims.iter().min_by_key(|&&p| ps.primaries[p].begin).unwrap();
        let p = &ps.primaries[pi];
        let off = s.site.saturating_sub(p.begin);
        match off {
            0 => r.sites_at_entry += 1,
            1..=15 => r.sites_near_entry += 1,
            _ => r.sites_mid += 1,
        }
        per[pi].push(off);
    }
    for (i, p) in ps.primaries.iter().enumerate() {
        let bytes = p.ranges.iter().map(|&(b, e)| e.saturating_sub(b) as u64).sum::<u64>();
        if per[i].is_empty() {
            r.clean += 1;
            r.clean_bytes += bytes;
        } else {
            r.patched += 1;
            r.patched_bytes += bytes;
            r.histogram[hist_bucket(per[i].len())] += 1;
            let mut offs = per[i].clone();
            offs.sort_unstable();
            r.patched_functions.push(PatchedFunction { begin: p.begin, end: p.end, site_count: offs.len(), offsets: offs });
        }
    }
    r.functions = ps.primaries.len();
    r.patched_functions.sort_by_key(|p| p.begin);
    r
}

// ------------------------------------------------------------------ stubs

#[derive(Debug, Clone, Default)]
pub struct Cluster {
    pub count: usize,
    pub pattern: String,
    pub mnemonics: Vec<String>,
    pub fully_decoded: bool,
}

#[derive(Debug, Clone, Default)]
pub struct StubReport {
    pub from: Option<usize>,
    pub to: Option<usize>,
    pub window: usize,
    pub distinct_targets: usize,
    pub readable_targets: usize,
    pub fully_decoded: usize,
    pub partially_decoded: usize,
    pub approach: &'static str,
    pub pattern_clusters: usize,
    pub skeleton_clusters: usize,
    pub clusters: Vec<Cluster>,
    pub top10_share: f64,
    pub top50_share: f64,
    pub targets_high_entropy_blocks: usize,
    pub targets_normal_blocks: usize,
    pub warnings: Vec<String>,
}

/// Read up to n bytes starting at rva, stopping at the first unreadable byte.
pub fn read_window(img: &PeImage, data: &[u8], rva: u32, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let Some(rr) = rva.checked_add(i as u32) else { break };
        match img.rva_to_offset(rr).and_then(|o| data.get(o)) {
            Some(&b) => out.push(b),
            None => break,
        }
    }
    out
}

pub fn analyze_stubs(
    img: &PeImage,
    data: &[u8],
    from: Option<usize>,
    to: Option<usize>,
    window: usize,
    top: usize,
) -> StubReport {
    let mut r = StubReport {
        approach: "normalized masked bytes (opcode/ModRM skeleton reported for comparison)",
        ..Default::default()
    };
    let Some(sel) = select_pair(img, data, from, to) else {
        r.warnings.push("stubs: could not select source/target sections".into());
        return r;
    };
    r.warnings.extend(sel.warnings);
    r.from = Some(sel.from);
    r.to = Some(sel.to);
    let window = window.clamp(1, 256);
    r.window = window;
    let sites = direct_sites(img, data, sel.from, sel.to);
    let mut targets: Vec<u32> = sites.iter().map(|s| s.target).collect::<HashSet<_>>().into_iter().collect();
    targets.sort_unstable();
    r.distinct_targets = targets.len();

    let traw = crate::entropy::section_raw(img, data, sel.to);
    let tva = img.sections[sel.to].virtual_address;
    let block_entropy: Vec<f64> = traw.chunks(4096).map(crate::entropy::shannon).collect();

    let mut groups: HashMap<Vec<Option<u8>>, (usize, Vec<&'static str>, bool)> = HashMap::new();
    let mut skel: HashSet<Vec<u8>> = HashSet::new();
    for t in targets {
        let win = read_window(img, data, t, window);
        if win.is_empty() {
            continue;
        }
        r.readable_targets += 1;
        let nrm = normalize(&win);
        if nrm.fully_decoded {
            r.fully_decoded += 1;
        } else {
            r.partially_decoded += 1;
        }
        skel.insert(nrm.skeleton.clone());
        let e = groups.entry(nrm.bytes.clone()).or_insert((0, nrm.mnemonics.clone(), nrm.fully_decoded));
        e.0 += 1;
        if t >= tva {
            let bi = ((t - tva) / 4096) as usize;
            if let Some(&h) = block_entropy.get(bi) {
                if h > crate::entropy::HIGH_ENTROPY_THRESHOLD {
                    r.targets_high_entropy_blocks += 1;
                } else {
                    r.targets_normal_blocks += 1;
                }
            }
        }
    }
    r.pattern_clusters = groups.len();
    r.skeleton_clusters = skel.len();
    let mut all: Vec<(String, (usize, Vec<&'static str>, bool))> =
        groups.into_iter().map(|(k, v)| (pattern_string(&k), v)).collect();
    all.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then(a.0.cmp(&b.0)));
    let total = r.readable_targets.max(1) as f64;
    let sum_top = |n: usize| -> f64 { all.iter().take(n).map(|c| c.1 .0).sum::<usize>() as f64 / total };
    r.top10_share = if r.readable_targets == 0 { 0.0 } else { sum_top(10) };
    r.top50_share = if r.readable_targets == 0 { 0.0 } else { sum_top(50) };
    r.clusters = all
        .into_iter()
        .take(top)
        .map(|(pattern, (count, mn, full))| Cluster {
            count,
            pattern,
            mnemonics: mn.into_iter().map(|m| m.to_string()).collect(),
            fully_decoded: full,
        })
        .collect();
    r
}

// ------------------------------------------------------------------ buckets

#[derive(Debug, Clone, Default)]
pub struct BucketReport {
    pub from: usize,
    pub to: usize,
    pub bucket: u32,
    pub sites: usize,
    pub distinct_targets: usize,
    pub buckets_with_sites: usize,
    /// (bucket start RVA, sites, distinct targets)
    pub top: Vec<(u32, usize, usize)>,
}

pub fn analyze_buckets(img: &PeImage, data: &[u8], from: usize, to: usize, bucket: u32, top: usize) -> BucketReport {
    let bucket = bucket.max(1);
    let sites = direct_sites(img, data, from, to);
    let mut map: BTreeMap<u32, (usize, HashSet<u32>)> = BTreeMap::new();
    let mut all_t: HashSet<u32> = HashSet::new();
    for s in &sites {
        let b = s.site / bucket * bucket;
        let e = map.entry(b).or_insert((0, HashSet::new()));
        e.0 += 1;
        e.1.insert(s.target);
        all_t.insert(s.target);
    }
    let mut v: Vec<(u32, usize, usize)> = map.iter().map(|(&b, (c, t))| (b, *c, t.len())).collect();
    let buckets_with_sites = v.len();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(top);
    BucketReport { from, to, bucket, sites: sites.len(), distinct_targets: all_t.len(), buckets_with_sites, top: v }
}

// ------------------------------------------------------------------ pairing

#[derive(Debug, Clone, Default)]
pub struct PairingReport {
    /// Forward: .pdata-covered source A -> B. Reverse: B -> A.
    pub a: Option<usize>,
    pub b: Option<usize>,
    pub forward_sites: usize,
    pub reverse_sites: usize,
    pub reverse_sites_paired: usize,
    pub reverse_distinct_targets: usize,
    pub reverse_distinct_paired: usize,
    pub forward_sites_with_return: usize,
    pub reverse_sites_near_miss: usize,
    pub reverse_distinct_near_miss: usize,
    pub warnings: Vec<String>,
}

pub fn analyze_pairing(img: &PeImage, data: &[u8], from: Option<usize>, to: Option<usize>) -> PairingReport {
    let mut r = PairingReport::default();
    let Some(sel) = select_pair(img, data, from, to) else {
        r.warnings.push("pairing: could not select sections".into());
        return r;
    };
    r.warnings.extend(sel.warnings);
    let (a, b) = (sel.from, sel.to);
    r.a = Some(a);
    r.b = Some(b);
    let fwd = direct_sites(img, data, a, b);
    let rev = direct_sites(img, data, b, a);
    r.forward_sites = fwd.len();
    r.reverse_sites = rev.len();
    let returns: HashSet<u32> = fwd.iter().map(|s| s.site + 5).collect();
    let mut fsites: Vec<u32> = fwd.iter().map(|s| s.site).collect();
    fsites.sort_unstable();
    fsites.dedup();
    let mut rev_targets: HashSet<u32> = HashSet::new();
    let mut paired_targets: HashSet<u32> = HashSet::new();
    let mut near_targets: HashSet<u32> = HashSet::new();
    for s in &rev {
        let t = s.target;
        rev_targets.insert(t);
        if returns.contains(&t) {
            r.reverse_sites_paired += 1;
            paired_targets.insert(t);
        } else {
            // near miss: some forward S with S+5 < T <= S+5+16, i.e. S in [T-21, T-6]
            let lo = t.saturating_sub(21);
            if t >= 6 {
                let hi = t - 6;
                let idx = fsites.partition_point(|&x| x < lo);
                if idx < fsites.len() && fsites[idx] <= hi {
                    r.reverse_sites_near_miss += 1;
                    near_targets.insert(t);
                }
            }
        }
    }
    r.reverse_distinct_targets = rev_targets.len();
    r.reverse_distinct_paired = paired_targets.len();
    r.reverse_distinct_near_miss = near_targets.len();
    r.forward_sites_with_return = fwd.iter().filter(|s| rev_targets.contains(&(s.site + 5))).count();
    r
}
