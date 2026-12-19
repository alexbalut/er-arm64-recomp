//! Identity of a binary version. Analysis summaries carry this so two builds
//! can be compared without storing the binaries themselves.

use crate::sha256::sha256_hex;
use crate::PeImage;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionKey {
    pub sha256: String,
    pub time_date_stamp: u32,
    pub file_size: usize,
    pub image_base: u64,
}

pub fn version_key(img: &PeImage, data: &[u8]) -> VersionKey {
    VersionKey {
        sha256: sha256_hex(data),
        time_date_stamp: img.coff.time_date_stamp,
        file_size: data.len(),
        image_base: img.optional.image_base,
    }
}

impl VersionKey {
    pub fn to_text(&self) -> String {
        format!(
            "Version key\n  sha256           {}\n  time_date_stamp  0x{:08x}\n  file_size        {}\n  image_base       0x{:x}\n",
            self.sha256, self.time_date_stamp, self.file_size, self.image_base
        )
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{ \"sha256\": \"{}\", \"time_date_stamp\": {}, \"file_size\": {}, \"image_base\": {} }}",
            self.sha256, self.time_date_stamp, self.file_size, self.image_base
        )
    }
}
