//! Win32 path and file reads.
//!
//! Backslashes become slashes, a drive prefix is dropped, and a missing exact
//! name is matched case-insensitively under a caller-supplied root. The root
//! is the user's local install or a test directory. Nothing here bundles game files.

use std::io;
use std::path::{Path, PathBuf};

pub fn normalize_win_path(path: &str) -> String {
    let slash = path.replace('\\', "/");
    let stripped = if slash.len() >= 2 && slash.as_bytes()[1] == b':' && slash.as_bytes()[0].is_ascii_alphabetic()
    {
        slash[2..].trim_start_matches('/')
    } else {
        slash.trim_start_matches('/')
    };
    let mut parts = Vec::new();
    for part in stripped.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            parts.pop();
            continue;
        }
        parts.push(part);
    }
    parts.join("/")
}

pub fn read_under(root: &Path, win_path: &str) -> io::Result<Vec<u8>> {
    std::fs::read(lookup_under(root, win_path)?)
}

/// `FILE_ATTRIBUTE_DIRECTORY` (0x10) or `FILE_ATTRIBUTE_ARCHIVE` (0x20).
pub fn attributes_under(root: &Path, win_path: &str) -> io::Result<u32> {
    let path = lookup_under(root, win_path)?;
    if std::fs::metadata(&path)?.is_dir() {
        Ok(0x10)
    } else {
        Ok(0x20)
    }
}

fn lookup_under(root: &Path, win_path: &str) -> io::Result<PathBuf> {
    let rel = normalize_win_path(win_path);
    if rel.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    }
    let mut cur = root.to_path_buf();
    for part in rel.split('/') {
        cur = match_component(&cur, part)?;
    }
    Ok(cur)
}

fn match_component(dir: &Path, name: &str) -> io::Result<PathBuf> {
    let exact = dir.join(name);
    if exact.exists() {
        return Ok(exact);
    }
    let want = name.to_ascii_lowercase();
    let entries = std::fs::read_dir(dir)?;
    for entry in entries {
        let entry = entry?;
        if entry.file_name().to_string_lossy().eq_ignore_ascii_case(&want) {
            return Ok(entry.path());
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, name.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backslash_paths_read_case_insensitively() {
        assert_eq!(normalize_win_path(r"C:\Game\Data\..\Save.DAT"), "Game/Save.DAT");
        let root = std::env::temp_dir().join(format!("er-runtime-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("Game")).unwrap();
        std::fs::write(root.join("Game").join("Save.DAT"), b"slot").unwrap();
        let bytes = read_under(&root, r"game\save.dat").unwrap();
        assert_eq!(bytes, b"slot");
        assert_eq!(attributes_under(&root, r"game\save.dat").unwrap(), 0x20);
        assert_eq!(attributes_under(&root, "Game").unwrap(), 0x10);
        let _ = std::fs::remove_dir_all(&root);
    }
}
