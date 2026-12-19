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

/// Absolute path of an existing file or directory under `root`.
pub fn path_under(root: &Path, win_path: &str) -> io::Result<PathBuf> {
    lookup_under(root, win_path)
}

/// Create or replace a file under `root`. A `..` that leaves the root is rejected.
/// An existing final component keeps the on-disk name.
pub fn write_under(root: &Path, win_path: &str, bytes: &[u8]) -> io::Result<PathBuf> {
    let rel = normalize_strict(win_path)?;
    let mut parts = rel.split('/').collect::<Vec<_>>();
    let Some(file_name) = parts.pop() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    };
    let mut cur = root.to_path_buf();
    for part in parts {
        cur = match_component(&cur, part)?;
    }
    let dest = match match_component(&cur, file_name) {
        Ok(path) => path,
        Err(err) if err.kind() == io::ErrorKind::NotFound => cur.join(file_name),
        Err(err) => return Err(err),
    };
    std::fs::write(&dest, bytes)?;
    Ok(dest)
}

/// Create one directory. The parent must already exist. A `..` that leaves the root is rejected.
pub fn create_dir_under(root: &Path, win_path: &str) -> io::Result<PathBuf> {
    let (parent, name) = parent_and_name(root, win_path)?;
    match match_component(&parent, &name) {
        Ok(_) => Err(io::Error::new(io::ErrorKind::AlreadyExists, "exists")),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let dest = parent.join(name);
            std::fs::create_dir(&dest)?;
            Ok(dest)
        }
        Err(err) => Err(err),
    }
}

/// Remove an empty directory under `root`.
pub fn remove_dir_under(root: &Path, win_path: &str) -> io::Result<()> {
    let path = existing_strict(root, win_path)?;
    if !std::fs::metadata(&path)?.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotADirectory, "not a directory"));
    }
    std::fs::remove_dir(path)
}

/// Delete one file under `root`. A directory is refused.
pub fn delete_file_under(root: &Path, win_path: &str) -> io::Result<()> {
    let path = existing_strict(root, win_path)?;
    if std::fs::metadata(&path)?.is_dir() {
        return Err(io::Error::new(io::ErrorKind::IsADirectory, "directory"));
    }
    std::fs::remove_file(path)
}

/// Copy one file under `root`. A directory is refused.
/// `fail_if_exists` reports an existing destination as `AlreadyExists`.
pub fn copy_under(root: &Path, src: &str, dst: &str, fail_if_exists: bool) -> io::Result<u64> {
    let src_path = existing_strict(root, src)?;
    if std::fs::metadata(&src_path)?.is_dir() {
        return Err(io::Error::new(io::ErrorKind::IsADirectory, "directory"));
    }
    let dest = dest_path(root, dst, fail_if_exists)?;
    std::fs::copy(&src_path, dest)
}

/// Rename one path under `root`. `replace` removes an existing file destination first.
/// An existing directory is refused.
pub fn move_under(root: &Path, src: &str, dst: &str, replace: bool) -> io::Result<()> {
    let src_path = existing_strict(root, src)?;
    let dest = dest_path(root, dst, !replace)?;
    if replace && dest.exists() {
        if std::fs::metadata(&dest)?.is_dir() {
            return Err(io::Error::new(io::ErrorKind::IsADirectory, "directory"));
        }
        std::fs::remove_file(&dest)?;
    }
    std::fs::rename(src_path, dest)
}

/// An existing directory under `root`. A `..` that leaves the root is rejected.
pub fn dir_under(root: &Path, win_path: &str) -> io::Result<PathBuf> {
    let path = existing_strict(root, win_path)?;
    if !std::fs::metadata(&path)?.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotADirectory, "not a directory"));
    }
    Ok(path)
}

fn dest_path(root: &Path, win_path: &str, fail_if_exists: bool) -> io::Result<PathBuf> {
    let (parent, name) = parent_and_name(root, win_path)?;
    match match_component(&parent, &name) {
        Ok(path) => {
            if fail_if_exists {
                Err(io::Error::new(io::ErrorKind::AlreadyExists, "exists"))
            } else if std::fs::metadata(&path)?.is_dir() {
                Err(io::Error::new(io::ErrorKind::IsADirectory, "directory"))
            } else {
                Ok(path)
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(parent.join(name)),
        Err(err) => Err(err),
    }
}

fn existing_strict(root: &Path, win_path: &str) -> io::Result<PathBuf> {
    let rel = normalize_strict(win_path)?;
    lookup_under(root, &rel)
}

fn parent_and_name(root: &Path, win_path: &str) -> io::Result<(PathBuf, String)> {
    let rel = normalize_strict(win_path)?;
    let mut parts: Vec<&str> = rel.split('/').collect();
    let Some(name) = parts.pop() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    };
    let mut cur = root.to_path_buf();
    for part in parts {
        cur = match_component(&cur, part)?;
    }
    Ok((cur, name.to_string()))
}

fn normalize_strict(path: &str) -> io::Result<String> {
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
            if parts.pop().is_none() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "path escapes root"));
            }
            continue;
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    }
    Ok(parts.join("/"))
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedFile {
    pub name: String,
    pub directory: bool,
    pub size: u64,
}

/// Names under `win_path`. `*`, `*.*`, and a trailing `\*` list that directory.
/// A path to one file returns that file. Results are sorted case-insensitively.
pub fn list_under(root: &Path, win_path: &str) -> io::Result<Vec<ListedFile>> {
    let slash = win_path.replace('\\', "/");
    let bare = slash.trim().trim_end_matches('/');
    if bare.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    }
    if bare == "*" || bare == "*.*" {
        return list_dir(root);
    }
    let (dir_text, listing) = if let Some(dir) = bare.strip_suffix("/*.*") {
        (dir, true)
    } else if let Some(dir) = bare.strip_suffix("/*") {
        (dir, true)
    } else {
        (bare, false)
    };
    if listing {
        if dir_text.is_empty() {
            return list_dir(root);
        }
        let path = lookup_under(root, dir_text)?;
        if !std::fs::metadata(&path)?.is_dir() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a directory"));
        }
        return list_dir(&path);
    }
    let path = lookup_under(root, dir_text)?;
    let meta = std::fs::metadata(&path)?;
    if meta.is_dir() {
        return list_dir(&path);
    }
    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    if name.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty name"));
    }
    Ok(vec![ListedFile { name, directory: false, size: meta.len() }])
}

fn list_dir(dir: &Path) -> io::Result<Vec<ListedFile>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "." || name == ".." {
            continue;
        }
        let meta = entry.metadata()?;
        let directory = meta.is_dir();
        out.push(ListedFile { name, directory, size: if directory { 0 } else { meta.len() } });
    }
    out.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
    Ok(out)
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
    let mut found = None;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let text = file_name.to_string_lossy();
        if text.eq_ignore_ascii_case(name) {
            if text == name {
                return Ok(entry.path());
            }
            found = Some(entry.path());
        }
    }
    found.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, name.to_string()))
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
        let listed = list_under(&root, "*").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "Game");
        assert!(listed[0].directory);
        let saved = list_under(&root, r"Game\*").unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].name, "Save.DAT");
        assert_eq!(saved[0].size, 4);
        let one = list_under(&root, r"game\save.dat").unwrap();
        assert_eq!(one[0].name, "Save.DAT");
        let written = write_under(&root, r"game\save.dat", b"slot").unwrap();
        assert_eq!(written.file_name().unwrap(), "Save.DAT");
        assert_eq!(std::fs::read(path_under(&root, r"game\save.dat").unwrap()).unwrap(), b"slot");
        assert!(write_under(&root, r"..\..\nope", b"x").is_err());
        let made = create_dir_under(&root, "Slot").unwrap();
        assert!(made.is_dir());
        assert!(create_dir_under(&root, "Slot").is_err());
        std::fs::write(made.join("a.txt"), b"z").unwrap();
        assert!(remove_dir_under(&root, "Slot").is_err());
        delete_file_under(&root, r"Slot\a.txt").unwrap();
        remove_dir_under(&root, "Slot").unwrap();
        assert!(delete_file_under(&root, "Game").is_err());
        let copied = copy_under(&root, r"game\save.dat", "copy.dat", true).unwrap();
        assert_eq!(copied, 4);
        assert!(copy_under(&root, r"game\save.dat", "copy.dat", true).is_err());
        assert!(copy_under(&root, "Game", "nope.dat", false).is_err());
        move_under(&root, "copy.dat", "final.dat", false).unwrap();
        assert_eq!(std::fs::read(root.join("final.dat")).unwrap(), b"slot");
        assert!(!root.join("copy.dat").exists());
        assert!(move_under(&root, r"..\..\nope", "x", false).is_err());
        assert!(dir_under(&root, "Game").unwrap().is_dir());
        assert!(dir_under(&root, r"game\save.dat").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
