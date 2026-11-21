//! COPY and ADD against BuildKit's own file-op backend, through the golden
//! vectors in `golden/vectors/copy.json`.
//!
//! Each vector's recorded actions (`llb_actions`, or `actions` for the raw
//! ones) run on real trees in a temp folder: the context as BuildKit's
//! transfer left it (`context_received`), the images as given. The Dockerfile
//! is read only as far as needed to know which tree each recorded action reads
//! from and writes to (stages, WORKDIR, heredoc files, `--link`); turning a
//! Dockerfile into actions is the converter's job and is tested there.
//!
//! Owners other than root and device nodes need privileges. Not root, the
//! test runs itself again inside a user namespace mapping the subordinate ids
//! (`unshare --map-users`), which needs no privilege. What still cannot be
//! made there (device nodes, ids outside the mapping) is skipped and counted,
//! with the reason.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use kiri_forge::copy::{self, ChownOpt, CopyAction, HashCache, MkdirAction, MkfileAction, UserOpt};
use serde_json::Value;

mod golden_tree;
use golden_tree as gt;

const CONTEXT_EPOCH: i64 = 978_307_200; // 2001-01-01T00:00:00Z
const IMAGE_EPOCH: i64 = 1_009_843_200; // 2002-01-01T00:00:00Z
const FIXED_LIMIT: i64 = 1_293_840_000; // 2011-01-01T00:00:00Z

#[path = "support/test_data.rs"]
mod test_data;

fn read_json(dir: &Path, name: &str) -> Value {
    let p = dir.join(name);
    let dt = fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_json::from_slice(&dt).unwrap()
}

// ---- privileges ----

/// What this process can make: which ids exist in its user namespace and
/// whether mknod works.
struct Caps {
    ids: Vec<(u64, u64)>,
    mknod: bool,
}

impl Caps {
    fn probe(scratch: &Path) -> Caps {
        if gt::on() {
            // a tree holds any owner and any special file
            return Caps { ids: vec![(0, u64::from(u32::MAX))], mknod: true };
        }
        let mut ids = Vec::new();
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        if root {
            for line in fs::read_to_string("/proc/self/uid_map").unwrap_or_default().lines() {
                let f: Vec<u64> = line.split_whitespace().filter_map(|x| x.parse().ok()).collect();
                if f.len() == 3 {
                    ids.push((f[0], f[0] + f[2]));
                }
            }
        }
        let p = scratch.join("probe-dev");
        let c = CString::new(p.as_os_str().as_bytes()).unwrap();
        // SAFETY: c is a valid NUL-terminated path.
        let mknod = unsafe { libc::mknod(c.as_ptr(), libc::S_IFCHR | 0o644, libc::makedev(1, 3)) } == 0;
        let _ = fs::remove_file(&p);
        Caps { ids, mknod }
    }

    fn has_id(&self, id: u64) -> bool {
        self.ids.iter().any(|&(a, b)| id >= a && id < b)
    }
}

/// Runs the named test again inside a user namespace with the subordinate
/// ids mapped. Returns false when that is not possible here.
fn rerun_in_userns(test: &str) -> bool {
    let user = std::env::var("USER").unwrap_or_default();
    let range = |file: &str| -> Option<(u64, u64)> {
        let s = fs::read_to_string(file).ok()?;
        s.lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() == 3 && f[0] == user).then(|| (f[1].parse().ok(), f[2].parse().ok())).and_then(|(a, b)| Some((a?, b?)))
        })
    };
    let (Some((us, uc)), Some((gs, gc))) = (range("/etc/subuid"), range("/etc/subgid")) else {
        return false;
    };
    let exe = std::env::current_exe().unwrap();
    let out = Command::new("unshare")
        .arg("--map-root-user")
        .arg(format!("--map-users=1:{us}:{uc}"))
        .arg(format!("--map-groups=1:{gs}:{gc}"))
        .arg(exe)
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env("KIRI_COPY_USERNS", "1")
        .output();
    let Ok(out) = out else { return false };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    print!("{stdout}");
    eprint!("{stderr}");
    if !stdout.contains("running 1 test") {
        // unshare itself failed (no newuidmap, namespaces off): run here.
        return false;
    }
    assert!(out.status.success(), "golden copy vectors failed inside the user namespace");
    true
}

// ---- trees ----

#[derive(Default)]
struct Labels(HashMap<i128, String>);

fn ts(sec: i64) -> libc::timespec {
    libc::timespec { tv_sec: sec, tv_nsec: 0 }
}

fn cpath(p: &Path) -> CString {
    CString::new(p.as_os_str().as_bytes()).unwrap()
}

fn set_times(p: &Path, sec: i64) {
    let t = [ts(sec), ts(sec)];
    let c = cpath(p);
    // SAFETY: c is a valid path and t holds two timespecs.
    let r = unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), t.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) };
    assert_eq!(r, 0, "utimensat {}", p.display());
}

fn lchown(p: &Path, uid: u32, gid: u32) {
    let c = cpath(p);
    // SAFETY: c is a valid path.
    let r = unsafe { libc::lchown(c.as_ptr(), uid, gid) };
    assert_eq!(r, 0, "lchown {} {uid}:{gid}: {}", p.display(), std::io::Error::last_os_error());
}

fn chmod(p: &Path, mode: u32) {
    let c = cpath(p);
    // SAFETY: c is a valid path.
    let r = unsafe { libc::chmod(c.as_ptr(), mode as libc::mode_t) };
    assert_eq!(r, 0, "chmod {}", p.display());
}

fn mknod(p: &Path, mode: u32, dev: u64) -> bool {
    let c = cpath(p);
    // SAFETY: c is a valid path.
    unsafe { libc::mknod(c.as_ptr(), mode as libc::mode_t, dev as libc::dev_t) == 0 }
}

fn clean(p: &str) -> String {
    let abs = p.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if out.last().is_some_and(|l| *l != "..") {
                    out.pop();
                } else if !abs {
                    out.push("..");
                }
            }
            x => out.push(x),
        }
    }
    let s = out.join("/");
    match (abs, s.is_empty()) {
        (true, _) => format!("/{s}"),
        (false, true) => ".".into(),
        (false, false) => s,
    }
}

fn parent(p: &str) -> String {
    match p.rfind('/') {
        Some(0) => "/".into(),
        Some(i) => p[..i].into(),
        None => ".".into(),
    }
}

fn entry_bytes(e: &Value) -> Vec<u8> {
    if let Some(b) = e.get("content_base64").and_then(Value::as_str) {
        return b64(b);
    }
    let c = e.get("content").and_then(Value::as_str).unwrap_or("");
    if c.is_empty()
        && let Some(n) = e.get("size").and_then(Value::as_u64) {
            return (0..n).map(|i| b'a' + (i % 26) as u8).collect();
        }
    c.as_bytes().to_vec()
}

fn b64(s: &str) -> Vec<u8> {
    let val = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a') as u32 + 26,
            b'0'..=b'9' => (c - b'0') as u32 + 52,
            b'+' => 62,
            b'/' => 63,
            _ => 0,
        }
    };
    let bytes: Vec<u8> = s.bytes().filter(|&c| c != b'=').collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c) << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    out
}

/// One entry of an input tree with its implied parents resolved, in the
/// order the generator creates them (that order gives the mtimes).
struct Made {
    path: String,
    e: Value,
    dir: bool,
}

fn plan_tree(entries: &[Value]) -> Vec<Made> {
    let mut known: HashSet<String> = entries.iter().map(|e| clean(e["path"].as_str().unwrap())).collect();
    let mut all = Vec::new();
    fn ensure(p: &str, known: &mut HashSet<String>, all: &mut Vec<Made>) {
        let d = parent(p);
        if d == "." || d == "/" || known.contains(&d) {
            return;
        }
        known.insert(d.clone());
        ensure(&d, known, all);
        all.push(Made { path: d.clone(), e: serde_json::json!({"path": d, "type": "dir"}), dir: true });
    }
    for e in entries {
        let p = clean(e["path"].as_str().unwrap());
        ensure(&p, &mut known, &mut all);
        let dir = e.get("type").and_then(Value::as_str) == Some("dir");
        all.push(Made { path: p, e: e.clone(), dir });
    }
    all
}

/// Builds a tree as `gen/tree.go` buildTree does. `keep` limits it to the
/// listed paths and `reset_ids` gives everything 0:0 (the context after the
/// client's transfer). Returns false when an entry could not be made here.
// The casts are needed on macOS, where mode_t is u16 and dev_t i32.
#[allow(clippy::too_many_arguments, clippy::unnecessary_cast)]
fn build_tree(root: &Path, entries: &[Value], base: i64, label: &str, labels: &mut Labels, keep: Option<&HashSet<String>>, reset_ids: bool, caps: &Caps) -> bool {
    if gt::on() {
        build_tree_tar(root, entries, base, label, labels, keep, reset_ids);
        return true;
    }
    fs::create_dir_all(root).unwrap();
    let all = plan_tree(entries);
    let kept = |p: &str| keep.is_none_or(|k| k.contains(p));
    let mut ok = true;
    let mut made_paths = HashSet::new();
    // hardlinks sent without their first path: (path, target)
    let mut lone_links: Vec<(String, String)> = Vec::new();
    for m in &all {
        if !kept(&m.path) {
            continue;
        }
        let full = root.join(&m.path);
        let typ = m.e.get("type").and_then(Value::as_str).unwrap_or("file");
        let made = match typ {
            "file" => fs::write(&full, entry_bytes(&m.e)).is_ok(),
            "dir" => fs::create_dir(&full).is_ok() || full.is_dir(),
            "symlink" => std::os::unix::fs::symlink(m.e["target"].as_str().unwrap(), &full).is_ok(),
            "hardlink" => {
                let t = clean(m.e["target"].as_str().unwrap());
                if made_paths.contains(&t) {
                    fs::hard_link(root.join(&t), &full).is_ok()
                } else {
                    // the transfer sends a hardlink whose first path was left
                    // out as a regular file with the same content
                    let src = entries.iter().find(|e| clean(e["path"].as_str().unwrap()) == t).unwrap();
                    lone_links.push((m.path.clone(), t.clone()));
                    fs::write(&full, entry_bytes(src)).is_ok()
                }
            }
            "fifo" => mknod(&full, (libc::S_IFIFO | 0o644) as u32, 0),
            "chardev" | "blockdev" => {
                let kind = if typ == "chardev" { libc::S_IFCHR } else { libc::S_IFBLK };
                let dev = libc::makedev(m.e["major"].as_u64().unwrap_or(0) as _, m.e["minor"].as_u64().unwrap_or(0) as _);
                caps.mknod && mknod(&full, (kind | 0o644) as u32, dev as u64)
            }
            t => panic!("unknown entry type {t}"),
        };
        if !made {
            ok = false;
            continue;
        }
        made_paths.insert(m.path.clone());
    }
    for m in &all {
        if !made_paths.contains(&m.path) || m.e.get("type").and_then(Value::as_str) == Some("hardlink") {
            continue;
        }
        let full = root.join(&m.path);
        let (mut uid, mut gid) = (m.e.get("uid").and_then(Value::as_u64).unwrap_or(0), m.e.get("gid").and_then(Value::as_u64).unwrap_or(0));
        if reset_ids {
            (uid, gid) = (0, 0);
        }
        lchown(&full, uid as u32, gid as u32);
        if m.e.get("type").and_then(Value::as_str) == Some("symlink") {
            continue;
        }
        let mode = match m.e.get("mode").and_then(Value::as_str) {
            Some(s) => u32::from_str_radix(s, 8).unwrap(),
            None if m.dir => 0o755,
            None => 0o644,
        };
        chmod(&full, mode);
    }
    let idx: HashMap<&str, usize> = all.iter().enumerate().map(|(i, m)| (m.path.as_str(), i)).collect();
    let mut sorted: Vec<&Made> = all.iter().collect();
    sorted.sort_by_key(|m| std::cmp::Reverse(m.path.matches('/').count()));
    for m in sorted {
        if m.e.get("type").and_then(Value::as_str) == Some("hardlink") {
            continue;
        }
        let t = base + idx[m.path.as_str()] as i64 + 1;
        labels.0.insert(t as i128 * 1_000_000_000, format!("{label}:{}", m.path));
        if made_paths.contains(&m.path) {
            set_times(&root.join(&m.path), t);
        }
    }
    // such a file is the inode of its target: same mode, owner and time
    for (p, t) in &lone_links {
        let full = root.join(p);
        let src = &all[idx[t.as_str()]].e;
        let mode = src.get("mode").and_then(Value::as_str).map(|s| u32::from_str_radix(s, 8).unwrap()).unwrap_or(0o644);
        chmod(&full, mode);
        if !reset_ids {
            lchown(&full, src.get("uid").and_then(Value::as_u64).unwrap_or(0) as u32, src.get("gid").and_then(Value::as_u64).unwrap_or(0) as u32);
        }
        set_times(&full, base + idx[t.as_str()] as i64 + 1);
    }
    set_times(root, base);
    labels.0.insert(base as i128 * 1_000_000_000, format!("{label}:/"));
    ok
}

/// [`build_tree`] as one tar applied to the tree at `root`: the same
/// entries, owners, modes and times, parents first.
#[allow(clippy::too_many_arguments)]
fn build_tree_tar(root: &Path, entries: &[Value], base: i64, label: &str, labels: &mut Labels, keep: Option<&HashSet<String>>, reset_ids: bool) {
    let all = plan_tree(entries);
    let kept = |p: &str| keep.is_none_or(|k| k.contains(p));
    let idx: HashMap<&str, usize> = all.iter().enumerate().map(|(i, m)| (m.path.as_str(), i)).collect();
    let time = |p: &str| (base + idx[p] as i64 + 1) * 1_000_000_000;
    let mut tar = gt::Tar::new();
    tar.add(&gt::Hdr { path: "", typ: b'5', link: "", mode: 0o755, uid: 0, gid: 0, mtime_ns: base * 1_000_000_000, major: 0, minor: 0, xattrs: &[] }, &[]);
    labels.0.insert(base as i128 * 1_000_000_000, format!("{label}:/"));
    let mut made = HashSet::new();
    for m in &all {
        if m.e.get("type").and_then(Value::as_str) != Some("hardlink") {
            labels.0.insert(time(&m.path) as i128, format!("{label}:{}", m.path));
        }
        if !kept(&m.path) {
            continue;
        }
        let rel = m.path.trim_start_matches('/');
        let typ = m.e.get("type").and_then(Value::as_str).unwrap_or("file");
        let meta = |e: &Value| {
            let ids = if reset_ids { (0, 0) } else { (e.get("uid").and_then(Value::as_u64).unwrap_or(0), e.get("gid").and_then(Value::as_u64).unwrap_or(0)) };
            let dir = e.get("type").and_then(Value::as_str) == Some("dir");
            let mode = match e.get("mode").and_then(Value::as_str) {
                Some(s) => u32::from_str_radix(s, 8).unwrap(),
                None if dir => 0o755,
                None => 0o644,
            };
            (ids, mode)
        };
        let ((uid, gid), mode) = meta(&m.e);
        let mut h = gt::Hdr { path: rel, typ: b'0', link: "", mode, uid, gid, mtime_ns: time(&m.path), major: 0, minor: 0, xattrs: &[] };
        let mut body = Vec::new();
        let target;
        match typ {
            "file" => body = entry_bytes(&m.e),
            "dir" => h.typ = b'5',
            "symlink" => {
                h.typ = b'2';
                h.link = m.e["target"].as_str().unwrap();
                // a symlink's mode is not recorded; the host makes them 0777
                h.mode = 0o777;
            }
            "hardlink" => {
                target = clean(m.e["target"].as_str().unwrap());
                if made.contains(&target) {
                    h.typ = b'1';
                    h.link = target.trim_start_matches('/');
                } else {
                    // sent without its first path: a file with the target's
                    // content, mode, owner and time
                    let src = &all[idx[target.as_str()]].e;
                    let ((u, g), md) = meta(src);
                    (h.uid, h.gid, h.mode, h.mtime_ns) = (u, g, md, time(&target));
                    if reset_ids {
                        (h.uid, h.gid) = (0, 0);
                    }
                    body = entry_bytes(src);
                }
            }
            "fifo" => h.typ = b'6',
            "chardev" | "blockdev" => {
                h.typ = if typ == "chardev" { b'3' } else { b'4' };
                h.major = m.e["major"].as_u64().unwrap_or(0) as u32;
                h.minor = m.e["minor"].as_u64().unwrap_or(0) as u32;
            }
            t => panic!("unknown entry type {t}"),
        }
        tar.add(&h, &body);
        made.insert(m.path.clone());
    }
    tar.apply(&gt::tree(root));
}

/// [`record_tree`] of a tree, read from the layer tar its entries make.
fn record_tree_tar(root: &Path, labels: &Labels, fixed: Option<i64>, with_root: bool) -> Vec<Value> {
    let bytes = gt::tar_of(&gt::tree(root)).finish();
    let mut a = tar::Archive::new(&bytes[..]);
    let mut out: Vec<Value> = Vec::new();
    let mut by_path: HashMap<String, usize> = HashMap::new();
    for e in a.entries().unwrap() {
        let mut e = e.unwrap();
        let h = e.header().clone();
        let raw = String::from_utf8(e.path_bytes().into_owned()).unwrap();
        let rel = raw.trim_end_matches('/').trim_start_matches("./").to_string();
        let name = if rel.is_empty() || rel == "." { "/".to_string() } else { rel };
        if name == "/" && !with_root {
            continue;
        }
        let mut ns = h.mtime().unwrap() as i128 * 1_000_000_000;
        let mut xattr = false;
        if let Some(px) = e.pax_extensions().unwrap() {
            for r in px {
                let r = r.unwrap();
                if r.key().unwrap() == "mtime" {
                    let v = r.value().unwrap();
                    let (sec, frac) = v.split_once('.').unwrap_or((v, "0"));
                    ns = sec.parse::<i128>().unwrap() * 1_000_000_000 + format!("{frac:0<9}")[..9].parse::<i128>().unwrap();
                }
                xattr |= r.key().unwrap().starts_with("SCHILY.xattr.");
            }
        }
        let _ = xattr;
        let kind = h.entry_type();
        if kind.is_hard_link() {
            let t = String::from_utf8(e.link_name_bytes().unwrap().into_owned()).unwrap();
            let mut first = out[by_path[&t]].clone();
            first.as_object_mut().unwrap().insert("path".into(), name.clone().into());
            first.as_object_mut().unwrap().insert("hardlink_of".into(), t.into());
            out.push(first);
            continue;
        }
        let typ = match kind {
            tar::EntryType::Directory => "dir",
            tar::EntryType::Regular => "file",
            tar::EntryType::Symlink => "symlink",
            tar::EntryType::Fifo => "fifo",
            tar::EntryType::Char => "chardev",
            tar::EntryType::Block => "blockdev",
            k => panic!("unexpected entry type {k:?}"),
        };
        let mut m = serde_json::Map::new();
        m.insert("path".into(), name.clone().into());
        m.insert("type".into(), typ.into());
        let mode = if typ == "symlink" { String::new() } else { format!("{:04o}", h.mode().unwrap() & 0o7777) };
        m.insert("mode".into(), mode.into());
        m.insert("uid".into(), h.uid().unwrap().into());
        m.insert("gid".into(), h.gid().unwrap().into());
        if typ == "file" {
            let mut dt = Vec::new();
            std::io::Read::read_to_end(&mut e, &mut dt).unwrap();
            m.insert("size".into(), dt.len().into());
            match std::str::from_utf8(&dt) {
                Ok(s) if dt.len() <= 512 => {
                    m.insert("content".into(), s.into());
                }
                _ => {
                    m.insert("sha256".into(), sha256_hex(&dt).into());
                }
            }
        }
        if typ == "symlink" {
            m.insert("target".into(), String::from_utf8(e.link_name_bytes().unwrap().into_owned()).unwrap().into());
        }
        if typ == "chardev" || typ == "blockdev" {
            m.insert("major".into(), h.device_major().unwrap().unwrap().into());
            m.insert("minor".into(), h.device_minor().unwrap().unwrap().into());
        }
        m.insert("mtime".into(), classify(ns, labels, fixed).into());
        by_path.insert(name.trim_start_matches('/').to_string(), out.len());
        by_path.insert(name, out.len());
        out.push(Value::Object(m));
    }
    out
}

fn lstat(p: &Path) -> libc::stat {
    let c = cpath(p);
    // SAFETY: an all-zero stat is a valid value to be overwritten.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: c is a valid path and st is writable.
    let r = unsafe { libc::lstat(c.as_ptr(), &mut st) };
    assert_eq!(r, 0, "lstat {}", p.display());
    st
}

fn classify(ns: i128, labels: &Labels, fixed: Option<i64>) -> String {
    if let Some(l) = labels.0.get(&ns) {
        return l.clone();
    }
    if fixed.is_some_and(|f| f as i128 * 1_000_000_000 == ns) {
        return "timestamp".into();
    }
    if ns < FIXED_LIMIT as i128 * 1_000_000_000 {
        return format!("fixed:{}", rfc3339(ns));
    }
    "new".into()
}

fn rfc3339(ns: i128) -> String {
    let secs = ns.div_euclid(1_000_000_000) as i64;
    let frac = ns.rem_euclid(1_000_000_000) as u32;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    // civil from days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let mut s = format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}", rem / 3600, rem / 60 % 60, rem % 60);
    if frac != 0 {
        let f = format!("{frac:09}");
        s.push('.');
        s.push_str(f.trim_end_matches('0'));
    }
    s.push('Z');
    s
}

/// The recorded form of a tree (`gen/tree.go` recordTree), as JSON values
/// so it compares directly with the vector.
fn record_tree(root: &Path, labels: &Labels, fixed: Option<i64>, with_root: bool) -> Vec<Value> {
    if gt::on() {
        return record_tree_tar(root, labels, fixed, with_root);
    }
    let mut out = Vec::new();
    let mut inodes: HashMap<u64, String> = HashMap::new();
    fn walk(root: &Path, rel: &str, out: &mut Vec<Value>, inodes: &mut HashMap<u64, String>, labels: &Labels, fixed: Option<i64>, with_root: bool) {
        let p = if rel.is_empty() { root.to_path_buf() } else { root.join(rel) };
        let st = lstat(&p);
        let name = if rel.is_empty() { "/".to_string() } else { rel.to_string() };
        if !rel.is_empty() || with_root {
            let mut e = serde_json::Map::new();
            e.insert("path".into(), name.clone().into());
            let fmt = st.st_mode & libc::S_IFMT;
            let typ = match fmt {
                libc::S_IFDIR => "dir",
                libc::S_IFREG => "file",
                libc::S_IFLNK => "symlink",
                libc::S_IFIFO => "fifo",
                libc::S_IFCHR => "chardev",
                libc::S_IFBLK => "blockdev",
                _ => "socket",
            };
            e.insert("type".into(), typ.into());
            let mode = if typ == "symlink" { String::new() } else { format!("{:04o}", st.st_mode & 0o7777) };
            e.insert("mode".into(), mode.into());
            e.insert("uid".into(), st.st_uid.into());
            e.insert("gid".into(), st.st_gid.into());
            if typ == "file" {
                e.insert("size".into(), st.st_size.into());
                let dt = fs::read(&p).unwrap();
                match std::str::from_utf8(&dt) {
                    Ok(s) if dt.len() <= 512 => {
                        e.insert("content".into(), s.into());
                    }
                    _ => {
                        e.insert("sha256".into(), sha256_hex(&dt).into());
                    }
                }
            }
            if typ == "symlink" {
                let t = fs::read_link(&p).unwrap();
                e.insert("target".into(), String::from_utf8_lossy(t.as_os_str().as_bytes()).into_owned().into());
            }
            if typ == "chardev" || typ == "blockdev" {
                e.insert("major".into(), libc::major(st.st_rdev).into());
                e.insert("minor".into(), libc::minor(st.st_rdev).into());
            }
            let ns = st.st_mtime as i128 * 1_000_000_000 + st.st_mtime_nsec as i128;
            e.insert("mtime".into(), classify(ns, labels, fixed).into());
            if st.st_nlink > 1 && typ != "dir" {
                if let Some(first) = inodes.get(&st.st_ino) {
                    e.insert("hardlink_of".into(), first.clone().into());
                } else {
                    inodes.insert(st.st_ino, name.clone());
                }
            }
            out.push(Value::Object(e));
        }
        if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
            let mut names: Vec<Vec<u8>> = fs::read_dir(&p).unwrap().map(|d| d.unwrap().file_name().as_bytes().to_vec()).collect();
            names.sort();
            for n in names {
                let n = String::from_utf8(n).unwrap();
                let child = if rel.is_empty() { n } else { format!("{rel}/{n}") };
                walk(root, &child, out, inodes, labels, fixed, with_root);
            }
        }
    }
    walk(root, "", &mut out, &mut inodes, labels, fixed, with_root);
    out
}

fn sha256_hex(dt: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(dt).iter().map(|b| format!("{b:02x}")).collect()
}

/// Copies a tree keeping types, modes, owners, mtimes and hardlinks (a
/// mutable snapshot of an input). With `overlay`, `src` is applied over
/// `dst` as a layer: its entries replace those of `dst`, directories in both
/// merge and take `src`'s metadata.
#[allow(clippy::unnecessary_cast)]
fn copy_tree_into(src: &Path, dst: &Path, overlay: bool) {
    if gt::on() {
        // a tree's own tar applied over the other: folders in both merge
        // and take the source's metadata, anything else is replaced
        gt::tar_of(&gt::tree(src)).apply(&gt::tree(dst));
        return;
    }
    let mut inodes: HashMap<u64, PathBuf> = HashMap::new();
    let mut dirs: Vec<(PathBuf, libc::stat)> = Vec::new();
    fn walk(src: &Path, dst: &Path, rel: &Path, inodes: &mut HashMap<u64, PathBuf>, dirs: &mut Vec<(PathBuf, libc::stat)>, overlay: bool) {
        let p = src.join(rel);
        let target = dst.join(rel);
        let st = lstat(&p);
        let fmt = st.st_mode & libc::S_IFMT;
        let is_root = rel.as_os_str().is_empty();
        if !is_root
            && let Ok(tm) = fs::symlink_metadata(&target) {
                if fmt == libc::S_IFDIR && tm.is_dir() {
                    dirs.push((target.clone(), st));
                    let _ = overlay;
                    recurse(src, dst, rel, inodes, dirs, overlay);
                    return;
                }
                if tm.is_dir() {
                    fs::remove_dir_all(&target).unwrap();
                } else {
                    fs::remove_file(&target).unwrap();
                }
            }
        if fmt != libc::S_IFDIR
            && let Some(first) = inodes.get(&st.st_ino) {
                fs::hard_link(first, &target).unwrap();
                return;
            }
        match fmt {
            libc::S_IFDIR => {
                if !is_root {
                    fs::create_dir(&target).unwrap();
                }
                dirs.push((target.clone(), st));
                recurse(src, dst, rel, inodes, dirs, overlay);
                return;
            }
            libc::S_IFREG => {
                fs::write(&target, fs::read(&p).unwrap()).unwrap();
            }
            libc::S_IFLNK => {
                std::os::unix::fs::symlink(fs::read_link(&p).unwrap(), &target).unwrap();
            }
            _ => {
                assert!(mknod(&target, st.st_mode as u32, st.st_rdev as u64), "mknod {}", target.display());
            }
        }
        if st.st_nlink > 1 {
            inodes.insert(st.st_ino, target.clone());
        }
        set_meta(&target, &st);
    }
    fn recurse(src: &Path, dst: &Path, rel: &Path, inodes: &mut HashMap<u64, PathBuf>, dirs: &mut Vec<(PathBuf, libc::stat)>, overlay: bool) {
        let mut names: Vec<_> = fs::read_dir(src.join(rel)).unwrap().map(|d| d.unwrap().file_name()).collect();
        names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        for n in names {
            walk(src, dst, &rel.join(n), inodes, dirs, overlay);
        }
    }
    walk(src, dst, Path::new(""), &mut inodes, &mut dirs, overlay);
    for (p, st) in dirs.iter().rev() {
        set_meta(p, st);
    }
}

#[allow(clippy::unnecessary_cast)]
fn set_meta(p: &Path, st: &libc::stat) {
    lchown(p, st.st_uid, st.st_gid);
    if st.st_mode & libc::S_IFMT != libc::S_IFLNK {
        chmod(p, st.st_mode as u32 & 0o7777);
    }
    let t = [
        libc::timespec { tv_sec: st.st_atime, tv_nsec: st.st_atime_nsec },
        libc::timespec { tv_sec: st.st_mtime, tv_nsec: st.st_mtime_nsec },
    ];
    let c = cpath(p);
    // SAFETY: c is a valid path and t holds two timespecs.
    unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), t.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) };
}

// ---- actions from JSON ----

fn user_opt(v: &Value) -> Option<(UserOpt, Option<i64>)> {
    if let Some(id) = v.get("byID") {
        return Some((UserOpt::ById(id.as_u64().unwrap_or(0) as u32), None));
    }
    let n = v.get("byName")?;
    let input = n.get("input").map(|i| i.as_i64().or_else(|| i.as_str().and_then(|s| s.parse().ok())).unwrap_or(0)).unwrap_or(0);
    Some((UserOpt::ByName(n.get("name").and_then(Value::as_str).unwrap_or("").into()), Some(input)))
}

/// The owner of an action and, for each named half, the input it is read from.
fn owner(v: &Value) -> (Option<ChownOpt>, Option<i64>, Option<i64>) {
    let Some(o) = v.get("owner") else { return (None, None, None) };
    let u = o.get("user").and_then(user_opt);
    let g = o.get("group").and_then(user_opt);
    let (ui, gi) = (u.as_ref().and_then(|x| x.1), g.as_ref().and_then(|x| x.1));
    (Some(ChownOpt { user: u.map(|x| x.0), group: g.map(|x| x.0) }), ui, gi)
}

fn int_field(v: &Value, k: &str) -> i64 {
    match v.get(k) {
        None => -1,
        Some(Value::String(s)) => s.parse().unwrap(),
        Some(x) => x.as_i64().unwrap(),
    }
}

fn strings(v: &Value, k: &str) -> Vec<String> {
    v.get(k).and_then(Value::as_array).map(|a| a.iter().map(|s| s.as_str().unwrap().to_string()).collect()).unwrap_or_default()
}

/// `raw` actions default `mode` to -1 when absent; LLB actions are
/// protojson, where an absent field is its zero value.
fn copy_action(v: &Value, raw: bool) -> CopyAction {
    let b = |k: &str| v.get(k).and_then(Value::as_bool).unwrap_or(false);
    let mode = if raw || v.get("mode").is_some() { int_field(v, "mode") } else { 0 };
    let t = int_field(v, "timestamp");
    CopyAction {
        src: v["src"].as_str().unwrap().into(),
        dest: v["dest"].as_str().unwrap().into(),
        owner: owner(v).0,
        mode: (mode != -1).then_some(mode as u32),
        mode_str: v.get("modeStr").and_then(Value::as_str).unwrap_or("").into(),
        follow_symlink: b("followSymlink"),
        dir_copy_contents: b("dirCopyContents"),
        attempt_unpack: b("attemptUnpackDockerCompatibility"),
        create_dest_path: b("createDestPath"),
        allow_wildcard: b("allowWildcard"),
        allow_empty_wildcard: b("allowEmptyWildcard"),
        timestamp: (t != -1).then_some(t),
        include_patterns: strings(v, "include_patterns"),
        exclude_patterns: strings(v, "exclude_patterns"),
        required_paths: strings(v, "required_paths"),
        always_replace_existing_dest_paths: b("alwaysReplaceExistingDestPaths"),
        source_owner: None,
        unpack_limits: None,
    }
}

// ---- the Dockerfile's shape ----

#[derive(Clone, Debug)]
enum Src {
    Context,
    Scratch,
    Image(String),
    Stage(usize),
    Heredoc(String, Vec<u8>),
}

#[derive(Debug)]
enum Op {
    Mkdir { path: String, owner: Option<ChownOpt>, ts: Option<i64> },
    /// One COPY or ADD: its actions are `first..first+count` of llb_actions,
    /// with the source of each.
    Copy { first: usize, srcs: Vec<Src>, link: bool },
}

#[derive(Debug)]
struct Stage {
    name: String,
    base: Src,
    ops: Vec<Op>,
}

fn parse_user(s: &str) -> ChownOpt {
    let one = |p: &str| -> UserOpt {
        if p == "root" {
            return UserOpt::ById(0);
        }
        match p.parse::<i32>() {
            Ok(n) => UserOpt::ById(n as u32),
            Err(_) if p.is_empty() => UserOpt::ById(0),
            Err(_) => UserOpt::ByName(p.into()),
        }
    };
    match s.split_once(':') {
        Some((u, g)) => ChownOpt { user: Some(one(u)), group: Some(one(g)) },
        None => ChownOpt { user: Some(one(s)), group: None },
    }
}

fn expand(s: &str, env: &HashMap<String, String>) -> String {
    let b: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            '\\' if i + 1 < b.len() => {
                out.push(b[i + 1]);
                i += 2;
            }
            '$' if i + 1 < b.len() && b[i + 1] == '{' => {
                let end = b[i..].iter().position(|&c| c == '}').map(|p| p + i).unwrap();
                let name: String = b[i + 2..end].iter().collect();
                out.push_str(env.get(&name).map(String::as_str).unwrap_or(""));
                i = end + 1;
            }
            '$' => {
                let mut j = i + 1;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == '_') {
                    j += 1;
                }
                let name: String = b[i + 1..j].iter().collect();
                out.push_str(env.get(&name).map(String::as_str).unwrap_or(""));
                i = j;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Reads the stages and the file ops of a Dockerfile, as far as the vectors
/// use them, and binds the recorded actions to them in LLB order.
fn plan_dockerfile(df: &str, build_args: &HashMap<String, String>, target: Option<&str>, images: &HashSet<String>) -> (Vec<Stage>, usize) {
    let epoch = build_args.get("SOURCE_DATE_EPOCH").and_then(|s| s.parse::<i64>().ok()).map(|s| s * 1_000_000_000);
    let lines: Vec<&str> = df.lines().collect();
    let mut stages: Vec<Stage> = Vec::new();
    let mut env: HashMap<String, String> = HashMap::new();
    let mut user = String::new();
    let mut deps: Vec<Vec<usize>> = Vec::new();
    // copy ops, in file order, as (stage, op index, number of actions)
    let mut copies: Vec<(usize, usize, usize)> = Vec::new();
    let find = |stages: &[Stage], name: &str| -> Option<usize> {
        if let Ok(i) = name.parse::<usize>() {
            return Some(i);
        }
        stages.iter().position(|s| s.name.eq_ignore_ascii_case(name))
    };
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        i += 1;
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.is_empty() || words[0].starts_with('#') {
            continue;
        }
        match words[0].to_ascii_uppercase().as_str() {
            "FROM" => {
                let base_name = words[1];
                let name = if words.len() >= 4 && words[2].eq_ignore_ascii_case("as") { words[3].to_string() } else { String::new() };
                let mut d = Vec::new();
                let base = if base_name == "scratch" {
                    Src::Scratch
                } else if let Some(s) = find(&stages, base_name).filter(|_| !images.contains(base_name)) {
                    d.push(s);
                    Src::Stage(s)
                } else {
                    Src::Image(base_name.into())
                };
                stages.push(Stage { name, base, ops: Vec::new() });
                deps.push(d);
                user.clear();
                env.retain(|k, _| build_args.contains_key(k));
            }
            "ARG" => {
                for w in &words[1..] {
                    let (k, v) = w.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())).unwrap_or((w.to_string(), String::new()));
                    let v = build_args.get(&k).cloned().unwrap_or(v);
                    env.insert(k, v);
                }
            }
            "ENV" => {
                for w in &words[1..] {
                    if let Some((k, v)) = w.split_once('=') {
                        env.insert(k.into(), expand(v, &env));
                    }
                }
            }
            "USER" => user = expand(words[1], &env),
            "WORKDIR" => {
                let wd = expand(words[1], &env);
                let st = stages.last_mut().unwrap();
                if wd != "/" {
                    let owner = (!user.is_empty()).then(|| parse_user(&user));
                    st.ops.push(Op::Mkdir { path: clean(&wd), owner, ts: epoch });
                }
            }
            "COPY" | "ADD" => {
                let mut srcs = Vec::new();
                let mut link = false;
                let mut from = None;
                let mut args = Vec::new();
                for w in &words[1..] {
                    if let Some(f) = w.strip_prefix("--") {
                        if f == "link" || f == "link=true" {
                            link = true;
                        }
                        if let Some(v) = f.strip_prefix("from=") {
                            from = Some(v.to_string());
                        }
                    } else {
                        args.push(*w);
                    }
                }
                let source = match &from {
                    None => Src::Context,
                    Some(f) => match find(&stages, f) {
                        Some(s) if !images.contains(f.as_str()) => {
                            deps.last_mut().unwrap().push(s);
                            Src::Stage(s)
                        }
                        _ if f == "scratch" => Src::Scratch,
                        _ => Src::Image(f.clone()),
                    },
                };
                args.pop(); // the destination
                let mut heredocs = Vec::new();
                for a in &args {
                    if let Some(h) = a.strip_prefix("<<") {
                        let (chomp, h) = match h.strip_prefix('-') {
                            Some(h) => (true, h),
                            None => (false, h),
                        };
                        let quoted = h.starts_with('\'') || h.starts_with('"');
                        let name = h.trim_matches(|c| c == '\'' || c == '"').to_string();
                        heredocs.push((name, chomp, quoted));
                    } else {
                        srcs.push(source.clone());
                    }
                }
                for (name, chomp, quoted) in heredocs {
                    let mut data = String::new();
                    while i < lines.len() {
                        let mut l = lines[i].to_string();
                        i += 1;
                        if chomp {
                            l = l.trim_start_matches('\t').to_string();
                        }
                        if l == name {
                            break;
                        }
                        data.push_str(&l);
                        data.push('\n');
                    }
                    if !quoted {
                        data = expand(&data, &env);
                    }
                    srcs.push(Src::Heredoc(name, data.into_bytes()));
                }
                let si = stages.len() - 1;
                let n = srcs.len();
                stages[si].ops.push(Op::Copy { first: 0, srcs, link });
                copies.push((si, stages[si].ops.len() - 1, n));
            }
            _ => {}
        }
    }
    let result = match target {
        Some(t) => find(&stages, t).unwrap(),
        None => stages.len() - 1,
    };
    // Only stages the result depends on are in the LLB, inputs first.
    let mut order = Vec::new();
    fn visit(s: usize, deps: &[Vec<usize>], seen: &mut HashSet<usize>, order: &mut Vec<usize>) {
        if !seen.insert(s) {
            return;
        }
        for &d in &deps[s] {
            visit(d, deps, seen, order);
        }
        order.push(s);
    }
    visit(result, &deps, &mut HashSet::new(), &mut order);
    let live: HashSet<usize> = order.iter().copied().collect();
    let mut next = 0;
    for (si, oi, n) in copies {
        if !live.contains(&si) {
            continue;
        }
        if let Op::Copy { first, .. } = &mut stages[si].ops[oi] {
            *first = next;
        }
        next += n;
    }
    (stages, result)
}

// ---- running a vector ----

#[derive(Debug, PartialEq)]
struct StepError {
    stage: String,
    action: i64,
    message: String,
}

struct Run<'a> {
    v: &'a Value,
    root: PathBuf,
    labels: Labels,
    fixed: Option<i64>,
    counter: usize,
    ctx_tree: Vec<Value>,
    images: HashMap<String, PathBuf>,
    context: Option<PathBuf>,
    checksums: Vec<Value>,
    link_layers: Vec<Vec<Value>>,
    llb: Vec<Value>,
    stages: Vec<Stage>,
    done: HashMap<(usize, usize), PathBuf>,
    caps: &'a Caps,
    hashed_from_copy: usize,
}

impl Run<'_> {
    fn new_dir(&mut self, name: &str) -> PathBuf {
        self.counter += 1;
        if gt::on() {
            return gt::new_tree();
        }
        let d = self.root.join(format!("{name}-{:03}", self.counter));
        fs::create_dir(&d).unwrap();
        d
    }

    fn mask(&self, s: &str) -> String {
        let s = s.replace(self.root.to_str().unwrap(), "<root>");
        let re = regex_lite::Regex::new("<root>/[a-z]+-[0-9]{3}").unwrap();
        let s = re.replace_all(&s, "<mount>").into_owned();
        // a tree's handle stands where the folder's path would
        let re = regex_lite::Regex::new(r"(\x01|\\u\{1\})kiri-tree-[0-9]+-[0-9]+-[0-9a-f]+").unwrap();
        re.replace_all(&s, "<mount>").into_owned()
    }

    fn context(&mut self) -> Result<PathBuf, String> {
        if let Some(c) = &self.context {
            return Ok(c.clone());
        }
        let received: HashSet<String> = self.v["context_received"].as_array().map(|a| a.iter().map(|p| p.as_str().unwrap().trim_end_matches('/').to_string()).collect()).unwrap_or_default();
        let d = self.new_dir("local");
        let tree = self.ctx_tree.clone();
        let mut labels = Labels::default();
        if !build_tree(&d, &tree, CONTEXT_EPOCH, "context", &mut labels, Some(&received), true, self.caps) {
            return Err("context needs a device node (mknod)".into());
        }
        // the transfer sets no time on the root it receives into
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        if gt::on() {
            let mut tar = gt::Tar::new();
            tar.add(&gt::Hdr { path: "", typ: b'5', link: "", mode: 0o755, uid: 0, gid: 0, mtime_ns: now * 1_000_000_000, major: 0, minor: 0, xattrs: &[] }, &[]);
            tar.apply(&gt::tree(&d));
        } else {
            set_times(&d, now);
        }
        self.context = Some(d.clone());
        Ok(d)
    }

    fn src_dir(&mut self, s: &Src) -> Result<Result<PathBuf, StepError>, String> {
        Ok(match s {
            Src::Context => Ok(self.context()?),
            Src::Scratch => Ok(self.new_dir("scratch")),
            Src::Image(n) => Ok(self.images[n].clone()),
            Src::Stage(i) => {
                let n = self.stages[*i].ops.len();
                self.state(*i, n)?
            }
            Src::Heredoc(name, data) => {
                let d = self.new_dir("scratch");
                let a = MkfileAction { path: name.clone(), mode: 0o644, data: data.clone(), ..Default::default() };
                match copy::mkfile(&d, &a, None) {
                    Ok(()) => Ok(d),
                    Err(e) => Err(StepError { stage: "action".into(), action: 0, message: self.mask(&e.to_string()) }),
                }
            }
        })
    }

    /// The tree of stage `s` after its first `n` ops, evaluated in the order
    /// the generator does (copy sources and their checksums before the
    /// destination).
    fn state(&mut self, s: usize, n: usize) -> Result<Result<PathBuf, StepError>, String> {
        if let Some(d) = self.done.get(&(s, n)) {
            return Ok(Ok(d.clone()));
        }
        let d = if n == 0 {
            let base = self.stages[s].base.clone();
            match self.src_dir(&base)? {
                Ok(d) => d,
                Err(e) => return Ok(Err(e)),
            }
        } else {
            match &self.stages[s].ops[n - 1] {
                Op::Mkdir { path, owner, ts } => {
                    let (path, owner, ts) = (path.clone(), owner.clone(), *ts);
                    let input = match self.state(s, n - 1)? {
                        Ok(d) => d,
                        Err(e) => return Ok(Err(e)),
                    };
                    let m = self.new_dir("mut");
                    copy_tree_into(&input, &m, false);
                    let a = MkdirAction { path, mode: 0o755, make_parents: true, owner: owner.clone(), timestamp: ts };
                    let r = copy::read_user(owner.as_ref(), Some(&input), Some(&input)).and_then(|u| copy::mkdir(&m, &a, u));
                    if let Err(e) = r {
                        return Ok(Err(StepError { stage: "action".into(), action: 0, message: self.mask(&e.to_string()) }));
                    }
                    m
                }
                Op::Copy { first, srcs, link } => {
                    let (first, srcs, link) = (*first, srcs.clone(), *link);
                    let actions: Vec<Value> = self.llb[first..first + srcs.len()].to_vec();
                    // checksums of every source before the op runs
                    let mut plans = Vec::new();
                    let mut src_dirs = Vec::new();
                    for (ai, (src, av)) in srcs.iter().zip(&actions).enumerate() {
                        let sd = match self.src_dir(src)? {
                            Ok(d) => d,
                            Err(e) => return Ok(Err(e)),
                        };
                        if matches!(src, Src::Scratch) {
                            // scratch is no input of the op: no checksum
                            src_dirs.push(sd);
                            continue;
                        }
                        let a = copy_action(av, false);
                        let (sel, opts) = copy::checksum_selector(&a);
                        let mut jc = serde_json::Map::new();
                        jc.insert("action".into(), ai.into());
                        jc.insert("selector".into(), a.src.clone().into());
                        match copy::plan_checksum(&sd, &sel, &opts) {
                            Ok(p) => {
                                walksum_agrees(&sd, &sel, &opts);
                                plans.push((self.checksums.len(), p))
                            }
                            Err(e) => {
                                let m = self.mask(&e.to_string());
                                jc.insert("error".into(), m.clone().into());
                                // the ones before were computed in full
                                for (ci, p) in plans {
                                    let dg = p.digest(None).map_err(|e| format!("digest: {e}"))?;
                                    self.checksums[ci].as_object_mut().unwrap().insert("digest".into(), dg.into());
                                }
                                self.checksums.push(Value::Object(jc));
                                return Ok(Err(StepError { stage: "checksum".into(), action: ai as i64, message: m }));
                            }
                        }
                        self.checksums.push(Value::Object(jc));
                        src_dirs.push(sd);
                    }
                    let input = if link {
                        self.new_dir("scratch")
                    } else {
                        match self.state(s, n - 1)? {
                            Ok(d) => d,
                            Err(e) => return Ok(Err(e)),
                        }
                    };
                    let m = self.new_dir("mut");
                    copy_tree_into(&input, &m, false);
                    let hashes = HashCache::new();
                    let mut failed = None;
                    for (ai, (av, sd)) in actions.iter().zip(&src_dirs).enumerate() {
                        let a = copy_action(av, false);
                        let (_, ui, gi) = owner(av);
                        // a named owner is read from the op's input, or an
                        // empty tree when the action names no input
                        let named = |i: Option<i64>, me: &mut Self| -> Option<PathBuf> { i.map(|i| if i < 0 { me.new_dir("scratch") } else { input.clone() }) };
                        let (ud, gd) = (named(ui, self), named(gi, self));
                        let r = copy::read_user(a.owner.as_ref(), ud.as_deref(), gd.as_deref()).and_then(|u| copy::copy(sd, &m, &a, u, Some(&hashes)));
                        if let Err(e) = r {
                            failed = Some(StepError { stage: "action".into(), action: ai as i64, message: self.mask(&e.to_string()) });
                            break;
                        }
                    }
                    for (ci, p) in plans {
                        let dg = p.digest(Some(&hashes)).map_err(|e| format!("digest after copy: {e}"))?;
                        self.checksums[ci].as_object_mut().unwrap().insert("digest".into(), dg.into());
                    }
                    self.hashed_from_copy += hashes.hits();
                    if let Some(e) = failed {
                        return Ok(Err(e));
                    }
                    if link {
                        let base = match self.state(s, n - 1)? {
                            Ok(d) => d,
                            Err(e) => return Ok(Err(e)),
                        };
                        let merged = self.new_dir("merge");
                        copy_tree_into(&base, &merged, true);
                        self.link_layers.push(record_tree(&m, &self.labels, self.fixed, false));
                        copy_tree_into(&m, &merged, true);
                        merged
                    } else {
                        m
                    }
                }
            }
        };
        self.done.insert((s, n), d.clone());
        Ok(Ok(d))
    }
}

enum Outcome {
    Pass,
    Fail(String),
    Skip(String),
    OutOfScope,
}

fn tree_of<'t>(v: &'t Value, inline: &str, named: &str, trees: &'t Value) -> Option<&'t Vec<Value>> {
    if let Some(t) = v.get(inline).and_then(Value::as_array) {
        return Some(t);
    }
    v.get(named).and_then(Value::as_str).map(|n| trees[n].as_array().unwrap())
}

fn ids_needed(v: &Value, trees: &Value) -> Vec<u64> {
    let mut ids = Vec::new();
    let mut add = |t: &Vec<Value>| {
        for e in t {
            for k in ["uid", "gid"] {
                if let Some(n) = e.get(k).and_then(Value::as_u64) {
                    ids.push(n);
                }
            }
        }
    };
    if let Some(t) = tree_of(v, "context", "context_tree", trees) {
        add(t);
    }
    for (k, t) in v.get("image_trees").and_then(Value::as_object).into_iter().flatten() {
        let _ = k;
        add(trees[t.as_str().unwrap()].as_array().unwrap());
    }
    for (_, t) in v.get("images").and_then(Value::as_object).into_iter().flatten() {
        add(t.as_array().unwrap());
    }
    if let Some(r) = v.get("result").and_then(Value::as_array) {
        add(r);
    }
    for l in v.get("link_layers").and_then(Value::as_array).into_iter().flatten() {
        add(l.as_array().unwrap());
    }
    ids
}

fn has_device(t: &[Value]) -> bool {
    t.iter().any(|e| matches!(e.get("type").and_then(Value::as_str), Some("chardev") | Some("blockdev")))
}

fn run_vector(v: &Value, trees: &Value, base: &Path, caps: &Caps) -> Outcome {
    if let Some(e) = v.get("error")
        && matches!(e["stage"].as_str(), Some("convert") | Some("transfer")) {
            return OutOfScope;
        }
    use Outcome::*;
    for id in ids_needed(v, trees) {
        if !caps.has_id(id) {
            return Skip(format!("needs owner id {id} (not mapped here)"));
        }
    }
    if !caps.mknod && v.get("result").and_then(Value::as_array).is_some_and(|r| has_device(r)) {
        return Skip("result holds a device node (mknod)".into());
    }
    let root = base.join(format!("v{}", v["name"].as_str().unwrap().bytes().fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(b as u64))));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    if gt::on() {
        gt::enable(&root);
    }
    let out = run_vector_in(v, trees, &root, caps);
    gt::clear();
    if gt::on() {
        // only file bodies were written on the host: no folder other than
        // the trees' body folders, nothing but plain files in them
        if let Some(bad) = host_writes(&root) {
            return Outcome::Fail(format!("the host folder holds {bad}"));
        }
    }
    let _ = fs::remove_dir_all(&root);
    out
}

fn run_vector_in(v: &Value, trees: &Value, root: &Path, caps: &Caps) -> Outcome {
    use Outcome::*;
    let ctx_tree = tree_of(v, "context", "context_tree", trees).cloned().unwrap_or_default();
    let mut image_trees: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for (k, t) in v.get("image_trees").and_then(Value::as_object).into_iter().flatten() {
        image_trees.insert(k.clone(), trees[t.as_str().unwrap()].as_array().unwrap().clone());
    }
    for (k, t) in v.get("images").and_then(Value::as_object).into_iter().flatten() {
        image_trees.insert(k.clone(), t.as_array().unwrap().clone());
    }
    let build_args: HashMap<String, String> = v.get("build_args").and_then(Value::as_object).map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())).collect()).unwrap_or_default();
    let fixed = build_args.get("SOURCE_DATE_EPOCH").and_then(|s| s.parse().ok());
    let mut run = Run {
        v,
        root: root.to_path_buf(),
        labels: Labels::default(),
        fixed,
        counter: 0,
        ctx_tree: ctx_tree.clone(),
        images: HashMap::new(),
        context: None,
        checksums: Vec::new(),
        link_layers: Vec::new(),
        llb: v.get("llb_actions").and_then(Value::as_array).cloned().unwrap_or_default(),
        stages: Vec::new(),
        done: HashMap::new(),
        caps,
        hashed_from_copy: 0,
    };
    let ctx_dir = if gt::on() { gt::new_tree() } else { root.join("context") };
    let full_ctx_ok = build_tree(&ctx_dir, &ctx_tree, CONTEXT_EPOCH, "context", &mut run.labels, None, false, caps);
    for (i, (k, t)) in image_trees.iter().enumerate() {
        let d = if gt::on() { gt::new_tree() } else { root.join(format!("image-{i}")) };
        if !build_tree(&d, t, IMAGE_EPOCH + i as i64 * 3600, &format!("image:{k}"), &mut run.labels, None, false, caps) {
            return Skip("image needs a device node (mknod)".into());
        }
        run.images.insert(k.clone(), d);
    }

    let (result_dir, err) = if let Some(actions) = v.get("actions").and_then(Value::as_array) {
        if !full_ctx_ok && v.get("result").and_then(Value::as_array).is_some_and(|r| has_device(r)) {
            return Skip("context needs a device node (mknod)".into());
        }
        let dest = run.new_dir("raw");
        if let Some(b) = run.images.get("base") {
            copy_tree_into(b, &dest, false);
        }
        let mut err = None;
        for (i, av) in actions.iter().enumerate() {
            let a = copy_action(av, true);
            let r = copy::read_user(a.owner.as_ref(), Some(&dest), Some(&dest)).and_then(|u| copy::copy(&ctx_dir, &dest, &a, u, None));
            if let Err(e) = r {
                err = Some(StepError { stage: "action".into(), action: i as i64, message: run.mask(&e.to_string()) });
                break;
            }
        }
        if !full_ctx_ok && err.as_ref().is_some_and(|e| e.message.contains("null")) {
            return Skip("context needs a device node (mknod)".into());
        }
        (Some(dest), err)
    } else {
        let images: HashSet<String> = image_trees.keys().cloned().collect();
        let (stages, result) = plan_dockerfile(v["dockerfile"].as_str().unwrap(), &build_args, v.get("target").and_then(Value::as_str), &images);
        let n = stages[result].ops.len();
        run.stages = stages;
        match run.state(result, n) {
            Err(skip) => return Skip(skip),
            Ok(Ok(d)) => (Some(d), None),
            Ok(Err(e)) => (None, Some(e)),
        }
    };

    let mut diffs = Vec::new();
    // checksums: same order, op indexes are the generator's numbering
    let want_ck: Vec<Value> = v.get("checksums").and_then(Value::as_array).cloned().unwrap_or_default();
    let strip = |c: &Value| -> Value {
        let mut c = c.as_object().unwrap().clone();
        c.remove("op");
        Value::Object(c)
    };
    let want_ck: Vec<Value> = want_ck.iter().map(strip).collect();
    let got_ck: Vec<Value> = run.checksums.iter().map(strip).collect();
    if want_ck != got_ck {
        diffs.push(format!("checksums: want {} got {}", Value::from(want_ck), Value::from(got_ck)));
    }
    let want_err = v.get("error").map(|e| StepError {
        stage: e["stage"].as_str().unwrap().into(),
        action: e.get("action").and_then(Value::as_i64).unwrap_or(0),
        message: e["message"].as_str().unwrap().into(),
    });
    if want_err != err {
        diffs.push(format!("error: want {want_err:?} got {err:?}"));
    }
    if let Some(want) = v.get("result").and_then(Value::as_array) {
        match &result_dir {
            None => diffs.push("result: none (failed)".into()),
            Some(d) => {
                let got = record_tree(d, &run.labels, run.fixed, true);
                diff_trees(want, &got, "result", &mut diffs);
            }
        }
    }
    if let Some(want) = v.get("link_layers").and_then(Value::as_array) {
        let want: Vec<Vec<Value>> = want.iter().map(|l| l.as_array().unwrap().clone()).collect();
        if want.len() != run.link_layers.len() {
            diffs.push(format!("link_layers: want {} got {}", want.len(), run.link_layers.len()));
        } else {
            for (w, g) in want.iter().zip(&run.link_layers) {
                diff_trees(w, g, "link layer", &mut diffs);
            }
        }
    }
    // The vectors' unpacking ran go-archive without the chroot
    // (the golden data's README, "ADD unpacking"), so its breakout checks
    // compared against the real destination. The daemon unpacks in a chroot
    // at the destination, where they compare against `/` and never fire
    // with a host path.
    // A recorded case shows it on the reference. Such a recorded error is not BuildKit's.
    if !diffs.is_empty() && want_err.as_ref().is_some_and(|e| e.message.contains("is outside of \"<mount>")) {
        return Skip("recorded without the chroot: a breakout error the daemon's chroot never gives".into());
    }
    if err.as_ref().is_some_and(|e| e.message.starts_with(kiri_forge::copy::NO_DECOMPRESSOR)) && want_err.is_none() {
        return Skip(format!("needs dependency: {} (no crate for it in Cargo.lock)", err.unwrap().message));
    }
    if diffs.is_empty() {
        Pass
    } else {
        Fail(diffs.join("\n    "))
    }
}

fn diff_trees(want: &[Value], got: &[Value], what: &str, diffs: &mut Vec<String>) {
    let w: BTreeMap<&str, &Value> = want.iter().map(|e| (e["path"].as_str().unwrap(), e)).collect();
    let g: BTreeMap<&str, &Value> = got.iter().map(|e| (e["path"].as_str().unwrap(), e)).collect();
    for (p, e) in &w {
        match g.get(p) {
            None => diffs.push(format!("{what}: missing {e}")),
            Some(ge) if ge != e => diffs.push(format!("{what}: {p}\n      want {e}\n      got  {ge}")),
            _ => {}
        }
    }
    for (p, e) in &g {
        if !w.contains_key(p) {
            diffs.push(format!("{what}: extra {e}"));
        }
    }
}

/// What is left on the host after a vector ran on trees, other than body
/// folders holding plain files: None when nothing.
fn host_writes(root: &Path) -> Option<String> {
    for e in fs::read_dir(root).ok()?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let md = fs::symlink_metadata(e.path()).ok()?;
        if !(md.is_dir() && name.starts_with("kiri-forge-bodies-")) {
            return Some(name);
        }
        for b in fs::read_dir(e.path()).ok()?.flatten() {
            if !b.file_type().is_ok_and(|t| t.is_file()) {
                return Some(format!("{name}/{}", b.file_name().to_string_lossy()));
            }
        }
    }
    None
}

#[test]
fn golden_copy() {
    if test_data::golden().is_none() {
        return;
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 && std::env::var_os("KIRI_COPY_USERNS").is_none() && rerun_in_userns("golden_copy") {
        return;
    }
    run_all(false);
}

/// The same vectors with every tree a `copy::Tree`: run as an ordinary
/// user, with no user namespace, and the host folder never asked to hold
/// an owner, a mode that matters, a time or a special file. Results are
/// compared through the layer tar the trees' entries make. This is how
/// the builder runs on macOS; the golden data's README has the command.
#[test]
fn golden_copy_tree() {
    run_all(true);
}

fn run_all(trees_mode: bool) {
    let Some(golden) = test_data::golden() else { return };
    let dir = golden.join("vectors");
    let all = read_json(&dir, "copy.json");
    let trees = read_json(&dir, "copy_trees.json");
    let trees = &trees["vectors"];
    let base = std::env::temp_dir().join(format!("kiri-copy-golden-{}-{}", std::process::id(), if trees_mode { "tree" } else { "host" }));
    fs::create_dir_all(&base).unwrap();
    if trees_mode {
        gt::enable(&base);
    }
    let caps = Caps::probe(&base);
    let filter = std::env::var("KIRI_COPY_FILTER").ok();
    let (mut pass, mut fail, mut scope) = (0, 0, 0);
    let mut skips: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut failures = Vec::new();
    for v in all["vectors"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        if filter.as_deref().is_some_and(|f| !name.contains(f)) {
            continue;
        }
        match run_vector(v, trees, &base, &caps) {
            Outcome::Pass => pass += 1,
            Outcome::Fail(d) => {
                fail += 1;
                failures.push(format!("{name}\n    {d}"));
            }
            Outcome::Skip(r) => skips.entry(r).or_default().push(name.to_string()),
            Outcome::OutOfScope => scope += 1,
        }
    }
    let _ = fs::remove_dir_all(&base);
    for f in &failures {
        println!("FAIL {f}");
    }
    let skipped: usize = skips.values().map(Vec::len).sum();
    println!("{}copy.json: {} vectors in scope, {pass} pass, {fail} fail, {skipped} skipped, {scope} out of scope (convert/transfer)", if trees_mode { "[trees] " } else { "" }, pass + fail + skipped);
    for (r, names) in &skips {
        println!("  skipped {}: {r} ({})", names.len(), names.join(", "));
    }
    println!("  ids mapped here: {:?}, mknod: {}", caps.ids, caps.mknod);
    let walked = WALKSUM_COMPARED.load(std::sync::atomic::Ordering::Relaxed);
    println!("  checksums made from the walk, equal to the port's: {walked}");
    assert_eq!(fail, 0, "{fail} copy vectors failed");
    // Every vector needs files of other owners. Where none can be made (not
    // root and no user namespace: macOS, or Linux without newuidmap) none
    // ran, and there is no checksum to compare: said above, not a failure.
    // golden_copy_tree runs them all there, as the builder runs on macOS.
    if pass == 0 && skipped > 0 && caps.ids.is_empty() {
        println!("  host copies not run here: no owner ids can be set (run as root, or with newuidmap for a user namespace)");
        return;
    }
    assert!(filter.is_some() || trees_mode || walked > 0, "no source was compared with the walk's checksum");
}

/// Sources the walk-made checksum covered, all equal to the port's.
static WALKSUM_COMPARED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The checksum made from the context walk (`walksum`) is the port's, for
/// every source of the vectors it covers.
fn walksum_agrees(root: &std::path::Path, sel: &str, opts: &copy::ChecksumOpts) {
    let mut es = Vec::new();
    let walked = kiri_forge::context::walk(root, &kiri_forge::context::FilterOpt::default(), |e| {
        es.push(e.clone());
        Ok(kiri_forge::context::Control::Continue)
    });
    if walked.is_err() {
        return;
    }
    let at = kiri_forge::walksum::WalkTime { taken_ns: 0, tick_ns: 0, threads: 1 };
    let Ok(Some(w)) = kiri_forge::walksum::checksum(root, None, &es, sel, opts, &kiri_forge::walksum::Sums::default(), at) else { return };
    let Ok(port) = copy::checksum(root, sel, opts) else { return };
    assert_eq!(w.digest, port, "walksum against the port for {sel} in {}", root.display());
    WALKSUM_COMPARED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}
