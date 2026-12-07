//! File system access: the walk (Go filepath.Walk order), and the safe read
//! (no symlinks followed, root containment, size limit).

use crate::gostr::clean_path;
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const MAX_FILE: u64 = 2 << 20;

#[cfg(unix)]
pub fn os_bytes(s: &OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    s.as_bytes().to_vec()
}
#[cfg(not(unix))]
pub fn os_bytes(s: &OsStr) -> Vec<u8> {
    s.to_string_lossy().into_owned().into_bytes()
}

#[cfg(unix)]
pub fn path_from_bytes(b: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(OsStr::from_bytes(b))
}
#[cfg(not(unix))]
pub fn path_from_bytes(b: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(b).into_owned())
}

pub const SEP: u8 = if cfg!(windows) { b'\\' } else { b'/' };

/// filepath.Abs
pub fn abs(p: &Path) -> PathBuf {
    if cfg!(unix) {
        let b = os_bytes(p.as_os_str());
        if b.first() == Some(&b'/') {
            return path_from_bytes(&clean_path(&b));
        }
        let mut cwd = match std::env::current_dir() {
            Ok(c) => os_bytes(c.as_os_str()),
            Err(_) => return p.to_path_buf(),
        };
        cwd.push(b'/');
        cwd.extend_from_slice(&b);
        path_from_bytes(&clean_path(&cwd))
    } else {
        std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf())
    }
}

/// filepath.EvalSymlinks on an absolute path
pub fn real_path(p: &Path) -> Option<Vec<u8>> {
    fs::canonicalize(p).ok().map(|r| os_bytes(r.as_os_str()))
}

#[cfg(unix)]
fn open_nofollow(p: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    // Do not follow a symlink at open time; do not block on FIFOs.
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
}

#[cfg(not(unix))]
fn open_nofollow(p: &Path) -> std::io::Result<fs::File> {
    // Windows: no O_NOFOLLOW. Symlinks and reparse points are still excluded by the walk
    // (regular files only), the root containment check, and the post-open regular-file check.
    fs::OpenOptions::new().read(true).open(p)
}

/// safeRead opens a regular file without following symlinks and only if it resolves inside the scan root.
pub fn safe_read(abs: &Path, root: &[u8]) -> Option<Vec<u8>> {
    let real = real_path(abs)?;
    if !root.is_empty()
        && real != root
        && !(real.starts_with(root) && real.get(root.len()) == Some(&SEP))
    {
        return None; // outside root
    }
    let mut fh = open_nofollow(abs).ok()?;
    let st = fh.metadata().ok()?;
    if !st.file_type().is_file() || st.len() > MAX_FILE {
        return None; // not a small regular file
    }
    let mut buf = Vec::with_capacity(st.len() as usize);
    (&mut fh).take(MAX_FILE).read_to_end(&mut buf).ok()?;
    Some(buf)
}

pub struct WalkOut {
    /// (rel slash path, path to open)
    pub files: Vec<(Vec<u8>, PathBuf)>,
    pub limit_hit: bool,
}

struct W {
    max_files: i64,
    max_bytes: i64,
    total: i64,
    out: WalkOut,
}

enum Ctl {
    Go,
    SkipAll,
}

fn skip_dir(name: &[u8]) -> bool {
    matches!(
        name,
        b"node_modules" | b".git" | b"vendor" | b"target" | b"dist" | b"build"
    ) || (name.starts_with(b".") && name != b"." && name != b".github")
}

impl W {
    fn file(&mut self, rel: Vec<u8>, open: PathBuf, md: &fs::Metadata) -> Ctl {
        if !md.file_type().is_file() {
            return Ctl::Go; // symlinks, devices, sockets, pipes: never read
        }
        let size = md.len() as i64;
        if size > MAX_FILE as i64 {
            return Ctl::Go;
        }
        if self.out.files.len() as i64 >= self.max_files
            || self.total.wrapping_add(size) > self.max_bytes
        {
            self.out.limit_hit = true;
            return Ctl::SkipAll;
        }
        self.total = self.total.wrapping_add(size);
        self.out.files.push((rel, open));
        Ctl::Go
    }

    fn dir(&mut self, path: &Path, abs: &Path, rel: &[u8]) -> Ctl {
        let rd = match fs::read_dir(path) {
            Ok(r) => r,
            Err(_) => return Ctl::Go,
        };
        let mut names = Vec::new();
        for e in rd {
            match e {
                Ok(e) => names.push(e.file_name()),
                Err(_) => return Ctl::Go, // Go: readDirNames error -> directory skipped
            }
        }
        names.sort_by_key(|a| os_bytes(a));
        for name in names {
            let nb = os_bytes(&name);
            let child = path.join(&name);
            let child_abs = abs.join(&name);
            let mut crel = rel.to_vec();
            if !crel.is_empty() {
                crel.push(b'/');
            }
            crel.extend_from_slice(&nb);
            let md = match fs::symlink_metadata(&child) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let ctl = if md.is_dir() {
                if skip_dir(&nb) {
                    continue;
                }
                self.dir(&child, &child_abs, &crel)
            } else {
                self.file(crel, child_abs, &md)
            };
            if let Ctl::SkipAll = ctl {
                return Ctl::SkipAll;
            }
        }
        Ctl::Go
    }
}

/// filepath.Walk(root) with the scanner's walk function.
pub fn walk(root: &Path, root_abs: &Path, max_files: i64, max_bytes: i64) -> WalkOut {
    let mut w = W {
        max_files,
        max_bytes,
        total: 0,
        out: WalkOut {
            files: Vec::new(),
            limit_hit: false,
        },
    };
    if let Ok(md) = fs::symlink_metadata(root) {
        if md.is_dir() {
            w.dir(root, root_abs, b"");
        } else {
            w.file(b".".to_vec(), root_abs.to_path_buf(), &md);
        }
    }
    w.out
}
