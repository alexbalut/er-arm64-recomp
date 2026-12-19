//! Read-only short-stub and jump-back ranges for the lifter.
//!
//! The inspector's `--detours`, `--stubs` and `--pairing` live in `flow`.
//! This module marks short `.pdata` bodies and jump-out/jump-back pairs so
//! discovery can refuse them. It never writes the image, never patches a
//! branch, and never stitches bytes back together.

use std::collections::BTreeMap;

use crate::functions::parse_functions;
use crate::key::{version_key, VersionKey};
use crate::{PeImage, SCN_CNT_CODE};

const MAX_EXAMPLES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detour {
    pub rva: u32,
    pub kind: &'static str,
    pub target_rva: Option<u32>,
    pub length: u32,
    pub section_index: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetourReport {
    pub key: VersionKey,
    pub short_stubs: usize,
    pub cross_section_jumps: usize,
    pub examples: Vec<Detour>,
    pub note: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubGroup {
    pub length: u32,
    pub count: usize,
    pub pattern_sha256: String,
    pub rvas: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubReport {
    pub key: VersionKey,
    pub groups: Vec<StubGroup>,
    pub functions_considered: usize,
    pub note: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumpPair {
    pub site_rva: u32,
    pub site_kind: &'static str,
    pub stub_rva: u32,
    pub back_rva: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairReport {
    pub key: VersionKey,
    pub pairs: usize,
    pub examples: Vec<JumpPair>,
    pub note: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowReport {
    pub detours: DetourReport,
    pub stubs: StubReport,
    pub pairs: PairReport,
}

fn is_exec(img: &PeImage, i: usize) -> bool {
    let s = &img.sections[i];
    s.is_executable() || s.characteristics & SCN_CNT_CODE != 0
}

fn rel_target(site: u32, rel: i32) -> u32 {
    site.wrapping_add(5).wrapping_add(rel as u32)
}

fn read_i32(img: &PeImage, data: &[u8], rva: u32) -> Option<i32> {
    let b = img.bytes_at_rva(data, rva, 4)?;
    Some(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Direct E9 sites, direct E8 sites, and FF 25 sites, as raw pattern hits.
struct Site {
    rva: u32,
    kind: &'static str,
    target: Option<u32>,
    section: Option<usize>,
}

fn scan_sites(img: &PeImage, data: &[u8]) -> Vec<Site> {
    let mut out = Vec::new();
    for i in 0..img.sections.len() {
        if !is_exec(img, i) {
            continue;
        }
        let raw = crate::entropy::section_raw(img, data, i);
        let va = img.sections[i].virtual_address;
        let mut off = 0;
        while off + 5 <= raw.len() {
            let rva = va.wrapping_add(off as u32);
            if raw[off] == 0xE8 || raw[off] == 0xE9 {
                let rel = i32::from_le_bytes([raw[off + 1], raw[off + 2], raw[off + 3], raw[off + 4]]);
                let kind = if raw[off] == 0xE8 { "call-rel32" } else { "jmp-rel32" };
                out.push(Site { rva, kind, target: Some(rel_target(rva, rel)), section: Some(i) });
                off += 1;
                continue;
            }
            if off + 6 <= raw.len() && raw[off] == 0xFF && raw[off + 1] == 0x25 {
                let rel = i32::from_le_bytes([raw[off + 2], raw[off + 3], raw[off + 4], raw[off + 5]]);
                let slot = rva.wrapping_add(6).wrapping_add(rel as u32);
                let target = img.read_u64_rva(data, slot).map(|va| va.wrapping_sub(img.optional.image_base) as u32);
                out.push(Site { rva, kind: "jmp-rip-indirect", target, section: Some(i) });
            }
            off += 1;
        }
    }
    out
}

pub fn scan_detours(img: &PeImage, data: &[u8]) -> DetourReport {
    let key = version_key(img, data);
    let funcs = parse_functions(img, data);
    let mut examples = Vec::new();
    let mut short_stubs = 0usize;
    for e in &funcs.entries {
        let len = e.end.wrapping_sub(e.begin);
        if len == 0 || len > 16 {
            continue;
        }
        let Some(bytes) = img.bytes_at_rva(data, e.begin, len as usize) else { continue };
        let (kind, target) = if bytes.len() >= 5 && bytes[0] == 0xE9 {
            let rel = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
            ("short-jmp-stub", Some(rel_target(e.begin, rel)))
        } else if bytes.len() >= 6 && bytes[0] == 0xFF && bytes[1] == 0x25 {
            ("short-indirect-stub", None)
        } else {
            continue;
        };
        short_stubs += 1;
        if examples.len() < MAX_EXAMPLES {
            examples.push(Detour {
                rva: e.begin,
                kind,
                target_rva: target,
                length: len,
                section_index: e.section_index,
            });
        }
    }

    let mut cross_section_jumps = 0usize;
    for s in scan_sites(img, data) {
        if s.kind != "jmp-rel32" {
            continue;
        }
        let Some(t) = s.target else { continue };
        let ts = img.section_index_for_rva(t);
        if ts.is_some() && ts != s.section {
            cross_section_jumps += 1;
            if examples.len() < MAX_EXAMPLES {
                examples.push(Detour {
                    rva: s.rva,
                    kind: "cross-section-jmp",
                    target_rva: Some(t),
                    length: 5,
                    section_index: s.section,
                });
            }
        }
    }

    DetourReport {
        key,
        short_stubs,
        cross_section_jumps,
        examples,
        note: "read-only classification; stubs are not patched or rewritten",
    }
}

pub fn scan_stubs(img: &PeImage, data: &[u8]) -> StubReport {
    let key = version_key(img, data);
    let funcs = parse_functions(img, data);
    let mut groups: BTreeMap<Vec<u8>, Vec<u32>> = BTreeMap::new();
    let mut considered = 0usize;
    for e in &funcs.entries {
        let len = e.end.wrapping_sub(e.begin);
        if !(5..=32).contains(&len) {
            continue;
        }
        let Some(bytes) = img.bytes_at_rva(data, e.begin, len as usize) else { continue };
        considered += 1;
        groups.entry(bytes.to_vec()).or_default().push(e.begin);
    }
    let mut out: Vec<StubGroup> = groups
        .into_iter()
        .filter(|(_, rvas)| rvas.len() >= 2)
        .map(|(bytes, rvas)| StubGroup {
            length: bytes.len() as u32,
            count: rvas.len(),
            pattern_sha256: crate::sha256::sha256_hex(&bytes),
            rvas: rvas.into_iter().take(8).collect(),
        })
        .collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then(a.length.cmp(&b.length)));
    StubReport {
        key,
        groups: out,
        functions_considered: considered,
        note: "identical .pdata bodies of 5 to 32 bytes, grouped by bytes",
    }
}

pub fn scan_pairs(img: &PeImage, data: &[u8]) -> PairReport {
    let key = version_key(img, data);
    let mut pairs = 0usize;
    let mut examples = Vec::new();
    for s in scan_sites(img, data) {
        if s.kind != "jmp-rel32" && s.kind != "call-rel32" {
            continue;
        }
        let Some(stub) = s.target else { continue };
        if img.bytes_at_rva(data, stub, 1).map(|b| b[0]) != Some(0xE9) {
            continue;
        }
        let Some(rel) = read_i32(img, data, stub.wrapping_add(1)) else { continue };
        let back = rel_target(stub, rel);
        if back != s.rva.wrapping_add(5) {
            continue;
        }
        pairs += 1;
        if examples.len() < MAX_EXAMPLES {
            examples.push(JumpPair { site_rva: s.rva, site_kind: s.kind, stub_rva: stub, back_rva: back });
        }
    }
    PairReport {
        key,
        pairs,
        examples,
        note: "jump-back pairs are measured only; the image is not repaired",
    }
}

pub fn analyze_flow(img: &PeImage, data: &[u8]) -> FlowReport {
    FlowReport { detours: scan_detours(img, data), stubs: scan_stubs(img, data), pairs: scan_pairs(img, data) }
}

/// RVAs the lifter should not treat as ordinary code. Derived from the
/// measurements above. This does not reconstruct hidden bytes.
pub fn opaque_ranges(img: &PeImage, data: &[u8]) -> Vec<(u32, u32)> {
    let mut ranges = Vec::new();
    let d = scan_detours(img, data);
    for ex in &d.examples {
        if ex.kind == "short-jmp-stub" || ex.kind == "short-indirect-stub" {
            ranges.push((ex.rva, ex.rva.wrapping_add(ex.length)));
        }
    }
    let p = scan_pairs(img, data);
    for pair in &p.examples {
        ranges.push((pair.stub_rva, pair.stub_rva.wrapping_add(5)));
    }
    ranges.sort_by_key(|r| r.0);
    ranges
}

impl DetourReport {
    pub fn to_text(&self) -> String {
        let mut s = format!(
            "Detours (read-only)\n  {}\n  short stubs {}  cross-section jumps {}\n",
            self.note, self.short_stubs, self.cross_section_jumps
        );
        for e in &self.examples {
            s.push_str(&format!(
                "  0x{:08x}  {:<22} len {}  target {}\n",
                e.rva,
                e.kind,
                e.length,
                e.target_rva.map(|t| format!("0x{t:08x}")).unwrap_or_else(|| "-".into())
            ));
        }
        s
    }

    pub fn to_json(&self) -> String {
        let ex: Vec<String> = self
            .examples
            .iter()
            .map(|e| {
                format!(
                    "{{ \"rva\": {}, \"kind\": \"{}\", \"target_rva\": {}, \"length\": {} }}",
                    e.rva,
                    e.kind,
                    e.target_rva.map(|t| t.to_string()).unwrap_or_else(|| "null".into()),
                    e.length
                )
            })
            .collect();
        format!(
            "{{ \"sha256\": \"{}\", \"short_stubs\": {}, \"cross_section_jumps\": {}, \"note\": \"{}\", \"examples\": [{}] }}",
            self.key.sha256,
            self.short_stubs,
            self.cross_section_jumps,
            crate::json_escape(self.note),
            ex.join(", ")
        )
    }
}

impl StubReport {
    pub fn to_text(&self) -> String {
        let mut s = format!(
            "Stub groups (read-only)\n  {}\n  considered {}  groups {}\n",
            self.note, self.functions_considered, self.groups.len()
        );
        for g in self.groups.iter().take(16) {
            s.push_str(&format!(
                "  len {:<3} count {:<4} {}\n",
                g.length, g.count, g.pattern_sha256
            ));
        }
        s
    }

    pub fn to_json(&self) -> String {
        let g: Vec<String> = self
            .groups
            .iter()
            .map(|g| {
                let rvas: Vec<String> = g.rvas.iter().map(|r| r.to_string()).collect();
                format!(
                    "{{ \"length\": {}, \"count\": {}, \"pattern_sha256\": \"{}\", \"rvas\": [{}] }}",
                    g.length,
                    g.count,
                    g.pattern_sha256,
                    rvas.join(", ")
                )
            })
            .collect();
        format!(
            "{{ \"sha256\": \"{}\", \"functions_considered\": {}, \"groups\": [{}] }}",
            self.key.sha256, self.functions_considered, g.join(", ")
        )
    }
}

impl PairReport {
    pub fn to_text(&self) -> String {
        let mut s = format!("Jump-back pairs (read-only)\n  {}\n  pairs {}\n", self.note, self.pairs);
        for p in &self.examples {
            s.push_str(&format!(
                "  0x{:08x}  {:<12} stub 0x{:08x}  back 0x{:08x}\n",
                p.site_rva, p.site_kind, p.stub_rva, p.back_rva
            ));
        }
        s
    }

    pub fn to_json(&self) -> String {
        let ex: Vec<String> = self
            .examples
            .iter()
            .map(|p| {
                format!(
                    "{{ \"site_rva\": {}, \"site_kind\": \"{}\", \"stub_rva\": {}, \"back_rva\": {} }}",
                    p.site_rva, p.site_kind, p.stub_rva, p.back_rva
                )
            })
            .collect();
        format!(
            "{{ \"sha256\": \"{}\", \"pairs\": {}, \"note\": \"{}\", \"examples\": [{}] }}",
            self.key.sha256,
            self.pairs,
            crate::json_escape(self.note),
            ex.join(", ")
        )
    }
}
