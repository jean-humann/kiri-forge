//! The checksum made from the walk (`walksum`) is the port's
//! (`copy::checksum`) byte for byte: on generated trees (random depth,
//! names that sort close together, modes, empty folders, symlinks in and
//! out, hardlinks, fifos, xattrs), under a `.dockerignore`, for the root,
//! every folder and every file as selector, and again after changes with
//! the kept entry digests.

mod support;

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use kiri_forge::context::{Control, Entry, FilterOpt, Kind, walk};
use kiri_forge::copy::{self, CopyAction};
use kiri_forge::walksum::{self, Sums, WalkTime};
use support::TempDir;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len() as u64) as usize]
    }
}

const NAMES: &[&str] = &["a", "a-b", "a.b", "ab", "A", "a b", "z", "_x", "a0", "é", "a~", "b", "c.txt", "node_modules", ".hidden"];

fn xattr(p: &Path, k: &str, v: &[u8]) {
    let c = CString::new(p.as_os_str().as_bytes()).unwrap();
    let k = CString::new(k).unwrap();
    // SAFETY: valid C strings and a buffer of the stated length.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::lsetxattr(c.as_ptr(), k.as_ptr(), v.as_ptr().cast(), v.len(), 0);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (c, k, v);
}

fn grow(r: &mut Rng, dir: &Path, depth: u32, files: &mut Vec<PathBuf>) {
    fs::create_dir_all(dir).unwrap();
    for _ in 0..r.below(7) {
        let name = *r.pick(NAMES);
        let p = dir.join(name);
        if fs::symlink_metadata(&p).is_ok() {
            continue;
        }
        match r.below(10) {
            0..=3 => {
                let n = r.below(3000) as usize;
                fs::write(&p, (0..n).map(|i| (i as u64 * 31 + r.0) as u8).collect::<Vec<_>>()).unwrap();
                fs::set_permissions(&p, fs::Permissions::from_mode(*r.pick(&[0o644, 0o755, 0o600, 0o640, 0o4755]))).unwrap();
                if r.below(5) == 0 {
                    xattr(&p, "user.note", b"kept in the checksum");
                }
                files.push(p);
            }
            4..=6 if depth < 4 => {
                grow(r, &p, depth + 1, files);
                fs::set_permissions(&p, fs::Permissions::from_mode(*r.pick(&[0o755, 0o700, 0o775, 0o1777]))).unwrap();
            }
            7 => std::os::unix::fs::symlink(*r.pick(&["a", "../a", "/etc/passwd", "nowhere", "b/c.txt", "."]), &p).unwrap(),
            8 if !files.is_empty() => {
                let first = r.pick(files).clone();
                fs::hard_link(first, &p).unwrap();
            }
            9 => {
                let c = CString::new(p.as_os_str().as_bytes()).unwrap();
                // SAFETY: a valid C string.
                unsafe { libc::mkfifo(c.as_ptr(), 0o644) };
            }
            _ => fs::write(&p, b"").unwrap(),
        }
    }
}

fn entries(root: &Path, excludes: &[&str]) -> Vec<Entry> {
    let opt = FilterOpt { exclude_patterns: excludes.iter().map(|p| p.as_bytes().to_vec()).collect(), ..FilterOpt::default() };
    let mut out = Vec::new();
    walk(root, &opt, |e| {
        out.push(e.clone());
        Ok(Control::Continue)
    })
    .unwrap();
    out
}

/// The port's digest for `src`, seen through the walk's entries as the
/// driver's context view sees the folder.
fn port(root: &Path, es: &[Entry], src: &str) -> Result<String, String> {
    let mut visible: BTreeSet<Vec<u8>> = BTreeSet::new();
    for e in es {
        let mut p = e.path.as_slice();
        visible.insert(p.to_vec());
        while let Some(i) = p.iter().rposition(|b| *b == b'/') {
            p = &p[..i];
            visible.insert(p.to_vec());
        }
    }
    let filter = move |rel: &Path, _: bool| {
        let b = rel.as_os_str().as_bytes();
        b.is_empty() || b == b"." || visible.contains(b)
    };
    let a = CopyAction { src: src.into(), dest: "/x/".into(), ..CopyAction::default() };
    let (sel, opts) = copy::checksum_selector(&a);
    copy::plan_checksum_filtered(root, &sel, &opts, Some(&filter)).and_then(|p| p.digest(None)).map_err(|e| e.to_string())
}

const AT: WalkTime = WalkTime { taken_ns: i64::MAX, tick_ns: 0, threads: 4 };

fn ours(root: &Path, es: &[Entry], src: &str, kept: &Sums) -> Option<(String, Sums, usize)> {
    let a = CopyAction { src: src.into(), dest: "/x/".into(), ..CopyAction::default() };
    let (sel, opts) = copy::checksum_selector(&a);
    walksum::checksum(root, None, es, &sel, &opts, kept, AT).unwrap().map(|w| (w.digest, w.keep, w.read))
}

fn selectors(es: &[Entry]) -> Vec<String> {
    let mut out = vec![".".to_string(), "/".to_string()];
    out.extend(es.iter().filter(|e| e.kind != Kind::Symlink).map(|e| String::from_utf8(e.path.clone()).unwrap()));
    out
}

fn compare(root: &Path, es: &[Entry], kept: &Sums) -> (usize, Sums) {
    let mut checked = 0;
    let mut keep = Sums::default();
    for src in selectors(es) {
        let Some((d, k, _)) = ours(root, es, &src, kept) else { continue };
        assert_eq!(Ok(d), port(root, es, &src), "selector {src:?} in {}", root.display());
        if src == "." {
            keep = k;
        }
        checked += 1;
    }
    (checked, keep)
}

#[test]
fn the_walk_checksum_is_the_ports_on_generated_trees() {
    let dir = TempDir::new("walksum");
    let mut total = 0;
    for seed in 1..=40u64 {
        let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let root = dir.path().join(format!("t{seed}"));
        let mut files = Vec::new();
        grow(&mut r, &root, 0, &mut files);
        let root = fs::canonicalize(&root).unwrap();
        let excludes: &[&str] = if seed % 3 == 0 { &["**/node_modules", "*.txt", "!c.txt", ".hidden"] } else { &[] };
        let es = entries(&root, excludes);
        let (n, kept) = compare(&root, &es, &Sums::default());
        total += n;

        // Changes, then the same with what the first round kept.
        for (i, f) in files.iter().enumerate() {
            match i % 4 {
                0 => {
                    let _ = fs::write(f, b"changed");
                }
                1 => {
                    let _ = fs::set_permissions(f, fs::Permissions::from_mode(0o700));
                }
                2 => {
                    let _ = fs::remove_file(f);
                }
                _ => {}
            }
        }
        fs::write(root.join("new file"), b"new").unwrap();
        let es = entries(&root, excludes);
        let (n, _) = compare(&root, &es, &kept);
        total += n;
        let (d, _, read) = ours(&root, &es, ".", &kept).unwrap();
        assert_eq!(Ok(d), port(&root, &es, "."));
        assert!(read < es.len().max(1) || es.len() < 4, "kept digests are used ({read} of {} read)", es.len());
    }
    assert!(total > 400, "{total} selectors compared");
}

#[test]
fn what_it_does_not_cover_goes_to_the_port() {
    let dir = TempDir::new("walksum-not");
    let root = dir.path().join("t");
    fs::create_dir_all(root.join("d")).unwrap();
    fs::write(root.join("d/f"), b"x").unwrap();
    std::os::unix::fs::symlink("d", root.join("l")).unwrap();
    let root = fs::canonicalize(&root).unwrap();
    let es = entries(&root, &[]);
    assert!(ours(&root, &es, "l", &Sums::default()).is_none(), "a symlink");
    assert!(ours(&root, &es, "l/f", &Sums::default()).is_none(), "through a symlink");
    assert!(ours(&root, &es, "missing", &Sums::default()).is_none(), "the port says what is missing");
    let a = CopyAction { src: "d/*".into(), dest: "/x/".into(), allow_wildcard: true, ..CopyAction::default() };
    let (sel, opts) = copy::checksum_selector(&a);
    assert!(walksum::checksum(&root, None, &es, &sel, &opts, &Sums::default(), AT).unwrap().is_none(), "a wildcard");
    assert!(ours(&root, &es, "d/f", &Sums::default()).is_some());
}
