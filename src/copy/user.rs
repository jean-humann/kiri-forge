//! `--chown` by id or by name.
//!
//! Ported from github.com/moby/buildkit solver/llbsolver/ops/user_linux.go
//! (readUser, openUserFile), v0.33.1, Apache-2.0, Copyright The BuildKit
//! Authors, with github.com/moby/sys/user's passwd and group parsing.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! BuildKit is Copyright The BuildKit Authors, licensed under the Apache
//! License 2.0; moby/sys is the work of the Moby authors, licensed under
//! the Apache License 2.0. Licence texts and upstream notices are in
//! NOTICE, section "Code ported into Kiri".

use std::io::Read;
use std::path::Path;

use super::error::Error;
use super::rootpath::root_path;
use super::{ChownOpt, User, UserOpt};

const MAX_USER_FILE_BYTES: u64 = 10 << 20;

/// Resolves `--chown` to ids. Names are looked up in `/etc/passwd` of
/// `user_root` and `/etc/group` of `group_root` (the destination as it was
/// before the copy). A missing file or name gives 0, as in BuildKit; a
/// numeric user with no group gives that number for both.
pub fn read_user(chown: Option<&ChownOpt>, user_root: Option<&Path>, group_root: Option<&Path>) -> Result<Option<User>, Error> {
    let Some(c) = chown else { return Ok(None) };
    let mut u = User { uid: 0, gid: 0 };
    match &c.user {
        Some(UserOpt::ByName(name)) => {
            let root = user_root.ok_or_else(|| Error::msg("invalid missing user mount"))?;
            if let Some(dt) = open_user_file(root, "/etc/passwd")?
                && let Some(f) = find(&dt, name, true)? {
                    u.uid = atoi(f.get(2).copied().unwrap_or(""));
                    u.gid = atoi(f.get(3).copied().unwrap_or(""));
                }
        }
        Some(UserOpt::ById(id)) => {
            u.uid = *id;
            u.gid = *id;
        }
        None => {}
    }
    match &c.group {
        Some(UserOpt::ByName(name)) => {
            let root = group_root.ok_or_else(|| Error::msg("invalid missing group mount"))?;
            if let Some(dt) = open_user_file(root, "/etc/group")?
                && let Some(f) = find(&dt, name, false)? {
                    u.gid = atoi(f.get(2).copied().unwrap_or(""));
                }
        }
        Some(UserOpt::ById(id)) => u.gid = *id,
        None => {}
    }
    Ok(Some(u))
}

/// Reads a user database file inside `root`. None when it is missing or a
/// component is not a directory (BuildKit then finds no name); an error
/// when it is not a regular file or too large.
fn open_user_file(root: &Path, orig: &str) -> Result<Option<Vec<u8>>, Error> {
    let root = root.to_str().ok_or_else(|| Error::msg("root path is not UTF-8"))?;
    let p = root_path(root, orig).map_err(|e| e.set_path(orig))?;
    let (md, f) = match super::sys::open_read(&p) {
        Ok(f) => f,
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT) | Some(libc::ENOTDIR)) => return Ok(None),
        Err(e) => return Err(Error::io("open", orig, &e)),
    };
    if !md.is_reg() {
        return Err(Error::msg(format!("open {orig}: not a regular file")));
    }
    if md.size() as u64 > MAX_USER_FILE_BYTES {
        return Err(Error::msg(format!("{orig:?} exceeds {MAX_USER_FILE_BYTES} bytes")));
    }
    let mut dt = Vec::new();
    f.take(MAX_USER_FILE_BYTES + 1).read_to_end(&mut dt).map_err(|e| Error::io("read", orig, &e))?;
    if dt.len() as u64 > MAX_USER_FILE_BYTES {
        return Err(Error::msg(format!("{orig:?} exceeds {MAX_USER_FILE_BYTES} bytes")));
    }
    Ok(Some(dt))
}

/// The fields of the first line whose name is `name`. Go's bufio.Scanner
/// gives up on a line over 64 KiB for passwd (1 MiB for group).
fn find<'a>(dt: &'a [u8], name: &str, passwd: bool) -> Result<Option<Vec<&'a str>>, Error> {
    let limit = if passwd { 64 * 1024 } else { 1024 * 1024 };
    for raw in dt.split(|&b| b == b'\n') {
        if raw.len() >= limit {
            return Err(Error::msg("bufio.Scanner: token too long"));
        }
        let line = String::from_utf8_lossy(raw);
        let line = line.trim_end_matches('\r').trim();
        if line.is_empty() || (!passwd && line.starts_with('#')) {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields[0] == name {
            // the line borrowed from a temporary: re-split the original bytes
            let s = std::str::from_utf8(raw).unwrap_or("").trim();
            return Ok(Some(s.split(':').collect()));
        }
    }
    Ok(None)
}

/// Go's strconv.Atoi with the error ignored (0), as moby/sys/user does.
fn atoi(s: &str) -> u32 {
    s.parse::<i64>().map(|n| n as u32).unwrap_or(0)
}
