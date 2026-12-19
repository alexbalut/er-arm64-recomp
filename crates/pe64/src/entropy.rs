//! Shannon entropy measurement per section and per 4 KiB block (heuristic).

use crate::PeImage;

pub const BLOCK_SIZE: usize = 4096;
pub const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;

/// Shannon entropy in bits per byte (0..=8).
pub fn shannon(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut h = 0.0;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f64 / n;
            h -= p * p.log2();
        }
    }
    h
}

#[derive(Debug, Clone, PartialEq)]
pub struct BlockStats {
    pub blocks: usize,
    pub min: f64,
    pub max: f64,
    pub mean: f64,
    pub above_threshold: usize,
    /// Histogram buckets: [0,1), [1,2), ..., [6,7), [7,7.5), [7.5,8].
    pub histogram: [usize; 9],
}

pub const BUCKET_LABELS: [&str; 9] =
    ["0.0-1.0", "1.0-2.0", "2.0-3.0", "3.0-4.0", "4.0-5.0", "5.0-6.0", "6.0-7.0", "7.0-7.5", "7.5-8.0"];

fn bucket(h: f64) -> usize {
    if h < 7.0 {
        (h.floor() as usize).min(6)
    } else if h < 7.5 {
        7
    } else {
        8
    }
}

pub fn block_stats(data: &[u8]) -> BlockStats {
    let mut vals = Vec::new();
    for chunk in data.chunks(BLOCK_SIZE) {
        // Ignore a tiny trailing block (< 256 bytes) which is not meaningful.
        if chunk.len() < 256 && !vals.is_empty() {
            continue;
        }
        vals.push(shannon(chunk));
    }
    let mut hist = [0usize; 9];
    for &v in &vals {
        hist[bucket(v)] += 1;
    }
    let blocks = vals.len();
    let (min, max) = if blocks == 0 {
        (0.0, 0.0)
    } else {
        (vals.iter().cloned().fold(f64::INFINITY, f64::min), vals.iter().cloned().fold(f64::NEG_INFINITY, f64::max))
    };
    let mean = if blocks == 0 { 0.0 } else { vals.iter().sum::<f64>() / blocks as f64 };
    BlockStats {
        blocks,
        min,
        max,
        mean,
        above_threshold: vals.iter().filter(|&&v| v > HIGH_ENTROPY_THRESHOLD).count(),
        histogram: hist,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SectionEntropy {
    pub index: usize,
    pub name: String,
    pub raw_size: usize,
    pub executable: bool,
    pub entropy: f64,
    pub blocks: Option<BlockStats>,
}

/// Raw bytes of a section, clipped to the file.
pub fn section_raw<'a>(img: &PeImage, data: &'a [u8], idx: usize) -> &'a [u8] {
    let s = &img.sections[idx];
    let start = (s.pointer_to_raw_data as usize).min(data.len());
    let end = (s.pointer_to_raw_data as u64 + s.size_of_raw_data as u64).min(data.len() as u64) as usize;
    if s.size_of_raw_data == 0 || start >= end {
        &[]
    } else {
        &data[start..end]
    }
}

/// One 4 KiB (or shorter tail) block of a section, for plotting.
#[derive(Debug, Clone, PartialEq)]
pub struct EntropyBlock {
    pub section_index: usize,
    pub name: String,
    pub executable: bool,
    pub file_offset: usize,
    pub rva: u32,
    pub len: usize,
    pub entropy: f64,
}

/// Per-block entropy map, keyed by the file SHA-256.
///
/// Unlike [block_stats], the tail block is kept so the blocks tile the
/// section. Every section is included; `executable` marks code sections.
#[derive(Debug, Clone, PartialEq)]
pub struct EntropyMap {
    pub sha256: String,
    pub time_date_stamp: u32,
    pub blocks: Vec<EntropyBlock>,
}

pub fn entropy_map(img: &PeImage, data: &[u8]) -> EntropyMap {
    let mut blocks = Vec::new();
    for i in 0..img.sections.len() {
        let s = &img.sections[i];
        let raw = section_raw(img, data, i);
        if raw.is_empty() {
            continue;
        }
        let executable = s.is_executable() || s.characteristics & crate::SCN_CNT_CODE != 0;
        let name = s.name();
        for (n, chunk) in raw.chunks(BLOCK_SIZE).enumerate() {
            let off = n * BLOCK_SIZE;
            blocks.push(EntropyBlock {
                section_index: i,
                name: name.clone(),
                executable,
                file_offset: s.pointer_to_raw_data as usize + off,
                rva: s.virtual_address.wrapping_add(off as u32),
                len: chunk.len(),
                entropy: shannon(chunk),
            });
        }
    }
    EntropyMap {
        sha256: crate::sha256::sha256_hex(data),
        time_date_stamp: img.coff.time_date_stamp,
        blocks,
    }
}

fn csv_cell(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

impl EntropyMap {
    pub fn to_csv(&self) -> String {
        let mut s = String::from(
            "sha256,time_date_stamp,section_index,section_name,executable,file_offset,rva,length,entropy\n",
        );
        for b in &self.blocks {
            s.push_str(&format!(
                "{},{},{},{},{},{},{},{},{:.6}\n",
                self.sha256,
                self.time_date_stamp,
                b.section_index,
                csv_cell(&b.name),
                if b.executable { 1 } else { 0 },
                b.file_offset,
                b.rva,
                b.len,
                b.entropy
            ));
        }
        s
    }

    pub fn to_json(&self) -> String {
        let mut blocks = Vec::with_capacity(self.blocks.len());
        for b in &self.blocks {
            blocks.push(format!(
                "{{ \"section_index\": {}, \"name\": \"{}\", \"executable\": {}, \"file_offset\": {}, \"rva\": {}, \"length\": {}, \"entropy\": {:.6} }}",
                b.section_index,
                crate::json_escape(&b.name),
                if b.executable { "true" } else { "false" },
                b.file_offset,
                b.rva,
                b.len,
                b.entropy
            ));
        }
        format!(
            "{{ \"sha256\": \"{}\", \"time_date_stamp\": {}, \"block_size\": {}, \"blocks\": [{}] }}",
            self.sha256,
            self.time_date_stamp,
            BLOCK_SIZE,
            blocks.join(", ")
        )
    }

    pub fn to_text(&self) -> String {
        let mut mins = f64::INFINITY;
        let mut maxs = f64::NEG_INFINITY;
        for b in &self.blocks {
            mins = mins.min(b.entropy);
            maxs = maxs.max(b.entropy);
        }
        if self.blocks.is_empty() {
            mins = 0.0;
            maxs = 0.0;
        }
        let mut s = String::new();
        s.push_str(&format!(
            "Entropy map ({} blocks of up to {BLOCK_SIZE} bytes)\n  sha256  {}\n  blocks  {}  min {:.3}  max {:.3}\n",
            self.blocks.len(),
            self.sha256,
            self.blocks.len(),
            mins,
            maxs
        ));
        let show = 4;
        for b in self.blocks.iter().take(show) {
            s.push_str(&format!(
                "  #{:<3} {:<8} rva 0x{:08x}  {:>5} bytes  {:.3}\n",
                b.section_index, b.name, b.rva, b.len, b.entropy
            ));
        }
        if self.blocks.len() > show {
            s.push_str(&format!("  ... {} more blocks (use JSON or CSV for the full map)\n", self.blocks.len() - show));
        }
        s
    }
}

pub fn section_entropies(img: &PeImage, data: &[u8]) -> Vec<SectionEntropy> {
    (0..img.sections.len())
        .map(|i| {
            let s = &img.sections[i];
            let raw = section_raw(img, data, i);
            let executable = s.is_executable() || s.characteristics & crate::SCN_CNT_CODE != 0;
            SectionEntropy {
                index: i,
                name: s.name(),
                raw_size: raw.len(),
                executable,
                entropy: shannon(raw),
                blocks: if executable { Some(block_stats(raw)) } else { None },
            }
        })
        .collect()
}
