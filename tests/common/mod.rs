//! Shared by the golden tests: reading vector files and building the input
//! trees of the golden data's README ("Trees") on disk.

#![allow(dead_code)]

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;

#[path = "../support/test_data.rs"]
pub mod test_data;

/// The vectors of one golden file, or `None` when the test data is absent
/// (the skip is printed; see `test_data`).
#[track_caller]
pub fn vectors(name: &str) -> Option<Vec<Value>> {
    let path = test_data::golden()?.join("vectors").join(format!("{name}.json"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let file: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(file["schema"], "kiri-golden/1");
    assert_eq!(file["buildkit_version"], "v0.33.1");
    let list = file["vectors"].as_array().unwrap().clone();
    assert_eq!(file["count"].as_u64().unwrap() as usize, list.len());
    Some(list)
}

pub fn b64(s: &str) -> Vec<u8> {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.bytes() {
        if c == b'=' {
            break;
        }
        let v = ALPHA.iter().position(|&a| a == c).expect("base64") as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

pub fn strings(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().map(|s| s.as_str().unwrap().to_string()).collect()).unwrap_or_default()
}

/// A fresh, empty folder under the system temp folder; removed on drop.
#[derive(Debug)]
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> TempDir {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("kiri-forge-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn is_root() -> bool {
    let out = Command::new("id").arg("-u").output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim() == "0"
}

/// Entries of an input tree that only root can make as given: device nodes,
/// and owners other than the caller's.
pub fn needs_root(tree: &Value) -> Vec<String> {
    let mut me = String::from_utf8(Command::new("id").arg("-u").output().unwrap().stdout).unwrap();
    me = me.trim().to_string();
    let mut out = Vec::new();
    for e in tree.as_array().unwrap() {
        let ty = e["type"].as_str().unwrap_or("file");
        let owned = ["uid", "gid"].iter().any(|k| e.get(*k).is_some_and(|v| *v != me.as_str()));
        if ty == "chardev" || ty == "blockdev" || owned {
            out.push(e["path"].as_str().unwrap().to_string());
        }
    }
    out
}

/// path, type, mode, uid, gid
type Made = (String, String, Option<String>, Option<u64>, Option<u64>);

/// Builds an input tree under `root` as the generator's `buildTree` does,
/// leaving out the paths in `skip` (and not changing owners unless root).
/// Returns mtime (ns) -> "<label>:<path>".
pub fn build_tree(root: &Path, tree: &Value, base_secs: i64, label: &str, skip: &[String]) -> HashMap<i64, String> {
    let root_user = is_root();
    std::fs::create_dir_all(root).unwrap();
    let entries: Vec<&Value> =
        tree.as_array().unwrap().iter().filter(|e| !skip.iter().any(|s| s == e["path"].as_str().unwrap())).collect();
    let clean = |p: &str| p.trim_end_matches('/').to_string();
    let mut known: std::collections::HashSet<String> = entries.iter().map(|e| clean(e["path"].as_str().unwrap())).collect();
    // in creation order
    let mut all: Vec<Made> = Vec::new();
    for e in &entries {
        let p = clean(e["path"].as_str().unwrap());
        let mut parents = Vec::new();
        let mut d = Path::new(&p).parent().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
        while !d.is_empty() && !known.contains(&d) {
            known.insert(d.clone());
            parents.push(d.clone());
            d = Path::new(&d).parent().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
        }
        for d in parents.into_iter().rev() {
            std::fs::create_dir_all(root.join(&d)).unwrap();
            all.push((d, "dir".into(), None, None, None));
        }
        let full = root.join(&p);
        let ty = e["type"].as_str().unwrap_or("file").to_string();
        match ty.as_str() {
            "file" => {
                let data = if let Some(b) = e["content_base64"].as_str() {
                    b64(b)
                } else if let Some(c) = e["content"].as_str().filter(|c| !c.is_empty()) {
                    c.as_bytes().to_vec()
                } else {
                    let n = e["size"].as_u64().unwrap_or(0) as usize;
                    (0..n).map(|i| b'a' + (i % 26) as u8).collect()
                };
                std::fs::write(&full, data).unwrap();
            }
            "dir" => std::fs::create_dir_all(&full).unwrap(),
            "symlink" => std::os::unix::fs::symlink(e["target"].as_str().unwrap(), &full).unwrap(),
            "hardlink" => std::fs::hard_link(root.join(clean(e["target"].as_str().unwrap())), &full).unwrap(),
            "fifo" => run(Command::new("mkfifo").arg("-m").arg("0644").arg(&full)),
            "chardev" | "blockdev" => {
                let kind = if ty == "chardev" { "c" } else { "b" };
                run(Command::new("mknod").arg(&full).arg(kind).arg(e["major"].to_string()).arg(e["minor"].to_string()));
            }
            other => panic!("unknown entry type {other}"),
        }
        all.push((p, ty, e["mode"].as_str().map(String::from), e["uid"].as_u64(), e["gid"].as_u64()));
    }
    for (p, ty, mode, uid, gid) in &all {
        if ty == "hardlink" {
            continue;
        }
        let full = root.join(p);
        if root_user {
            let owner = format!("{}:{}", uid.unwrap_or(0), gid.unwrap_or(0));
            run(Command::new("chown").arg("-h").arg(owner).arg(&full));
        }
        if ty == "symlink" {
            continue;
        }
        let m = match mode {
            Some(m) => u32::from_str_radix(m, 8).unwrap(),
            None if ty == "dir" => 0o755,
            None => 0o644,
        };
        std::fs::set_permissions(&full, std::fs::Permissions::from_mode(m)).unwrap();
    }
    let mut labels = HashMap::new();
    let mut order: Vec<usize> = (0..all.len()).collect();
    // deepest first, so directories keep theirs
    order.sort_by_key(|&i| std::cmp::Reverse(all[i].0.matches('/').count()));
    for i in order {
        let (p, ty, ..) = &all[i];
        if ty == "hardlink" {
            continue;
        }
        let t = base_secs + i as i64 + 1;
        set_mtime(&root.join(p), t);
        labels.insert(t * 1_000_000_000, format!("{label}:{p}"));
    }
    set_mtime(root, base_secs);
    labels.insert(base_secs * 1_000_000_000, format!("{label}:/"));
    labels
}

/// `touch -h -d @secs`, without GNU touch (macOS's has no `@secs`): the
/// access and modify times of `p` itself, a link not followed.
fn set_mtime(p: &Path, secs: i64) {
    use std::os::unix::ffi::OsStrExt as _;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
    let t = libc::timespec { tv_sec: secs, tv_nsec: 0 };
    // SAFETY: c is NUL-terminated; two timespecs, as utimensat takes.
    let r = unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), [t, t].as_ptr(), libc::AT_SYMLINK_NOFOLLOW) };
    assert_eq!(r, 0, "set the times of {}: {}", p.display(), std::io::Error::last_os_error());
}

fn run(c: &mut Command) {
    let st = c.status().unwrap();
    assert!(st.success(), "{c:?} failed");
}

/// 2001-01-01T00:00:00Z, the base time of context trees.
pub const CONTEXT_BASE: i64 = 978_307_200;
