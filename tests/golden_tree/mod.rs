//! The golden copy vectors run with every tree a `copy::Tree`: inputs are
//! made from tars, the copy rules write into trees, and results are read
//! back through the layer tar a tree's entries make. Nothing about owners,
//! modes, times or special files is ever asked of the host folder, which is
//! how the builder runs as an ordinary user (macOS, a CI runner).

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use kiri_forge::copy::{Tree, TreeEntry, TreeKind};

thread_local! {
    static TREES: RefCell<Option<(PathBuf, HashMap<PathBuf, Tree>)>> = const { RefCell::new(None) };
}

/// Switches this thread to trees, with their bodies kept under `work`.
pub fn enable(work: &Path) {
    TREES.with(|t| *t.borrow_mut() = Some((work.to_path_buf(), HashMap::new())));
}

pub fn on() -> bool {
    TREES.with(|t| t.borrow().is_some())
}

/// Drops the trees made for one vector.
pub fn clear() {
    TREES.with(|t| {
        if let Some((_, m)) = t.borrow_mut().as_mut() {
            m.clear();
        }
    });
}

/// A new empty tree; its handle stands for a folder in the harness.
pub fn new_tree() -> PathBuf {
    TREES.with(|t| {
        let mut t = t.borrow_mut();
        let (work, m) = t.as_mut().expect("tree mode");
        let tree = Tree::new(work);
        let p = tree.path().to_path_buf();
        m.insert(p.clone(), tree);
        p
    })
}

pub fn tree(p: &Path) -> Tree {
    TREES.with(|t| t.borrow().as_ref().and_then(|(_, m)| m.get(p).cloned())).unwrap_or_else(|| panic!("no tree at {p:?}"))
}

// ---- a small tar writer: always PAX, so names, ns times and xattrs pass whole ----

pub struct Tar(pub Vec<u8>);

pub struct Hdr<'a> {
    pub path: &'a str,
    pub typ: u8,
    pub link: &'a str,
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
    pub mtime_ns: i64,
    pub major: u32,
    pub minor: u32,
    pub xattrs: &'a [(String, Vec<u8>)],
}

fn octal(b: &mut [u8], v: u64) {
    let s = format!("{:0w$o}", v, w = b.len() - 1);
    let s = &s.as_bytes()[s.len() - (b.len() - 1)..];
    b[..s.len()].copy_from_slice(s);
}

fn record(out: &mut Vec<u8>, k: &str, v: &[u8]) {
    let body = 1 + k.len() + 1 + v.len() + 1;
    let mut n = body + 1;
    while body + n.to_string().len() != n {
        n = body + n.to_string().len();
    }
    out.extend_from_slice(format!("{n} {k}=").as_bytes());
    out.extend_from_slice(v);
    out.push(b'\n');
}

impl Tar {
    pub fn new() -> Tar {
        Tar(Vec::new())
    }

    fn block(&mut self, name: &[u8], typ: u8, h: &Hdr<'_>, size: u64) {
        let mut b = [0u8; 512];
        let n = name.len().min(99);
        b[..n].copy_from_slice(&name[..n]);
        octal(&mut b[100..108], u64::from(h.mode));
        octal(&mut b[108..116], h.uid.min(0o7777777));
        octal(&mut b[116..124], h.gid.min(0o7777777));
        octal(&mut b[124..136], size);
        octal(&mut b[136..148], h.mtime_ns.div_euclid(1_000_000_000).max(0) as u64);
        b[156] = typ;
        let l = h.link.len().min(99);
        b[157..157 + l].copy_from_slice(&h.link.as_bytes()[..l]);
        b[257..263].copy_from_slice(b"ustar\0");
        b[263..265].copy_from_slice(b"00");
        octal(&mut b[329..337], u64::from(h.major));
        octal(&mut b[337..345], u64::from(h.minor));
        b[148..156].fill(b' ');
        let sum: u32 = b.iter().map(|&c| u32::from(c)).sum();
        octal(&mut b[148..155], u64::from(sum));
        b[155] = b' ';
        self.0.extend_from_slice(&b);
    }

    fn data(&mut self, d: &[u8]) {
        self.0.extend_from_slice(d);
        self.0.resize(self.0.len().div_ceil(512) * 512, 0);
    }

    pub fn add(&mut self, h: &Hdr<'_>, body: &[u8]) {
        let mut pax = Vec::new();
        let name = if h.typ == b'5' && !h.path.is_empty() { format!("{}/", h.path) } else if h.path.is_empty() { "./".into() } else { h.path.to_string() };
        record(&mut pax, "path", name.as_bytes());
        if !h.link.is_empty() {
            record(&mut pax, "linkpath", h.link.as_bytes());
        }
        let t = h.mtime_ns;
        record(&mut pax, "mtime", format!("{}.{:09}", t.div_euclid(1_000_000_000), t.rem_euclid(1_000_000_000)).as_bytes());
        record(&mut pax, "uid", h.uid.to_string().as_bytes());
        record(&mut pax, "gid", h.gid.to_string().as_bytes());
        for (k, v) in h.xattrs {
            record(&mut pax, &format!("SCHILY.xattr.{k}"), v);
        }
        self.block(b"PaxHeaders/x", b'x', h, pax.len() as u64);
        self.data(&pax);
        self.block(name.as_bytes(), h.typ, h, body.len() as u64);
        self.data(body);
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.0.extend_from_slice(&[0u8; 1024]);
        self.0
    }

    pub fn apply(self, onto: &Tree) {
        let bytes = self.finish();
        onto.apply_layer(&mut |w| w.write_all(&bytes)).expect("apply tar");
    }
}

/// A tree's entries as one tar, root first: the layer a manifest makes.
pub fn tar_of(t: &Tree) -> Tar {
    let mut tar = Tar::new();
    for e in t.entries() {
        add_entry(&mut tar, &e);
    }
    tar
}

fn add_entry(tar: &mut Tar, e: &TreeEntry) {
    let mut h = Hdr { path: &e.path, typ: b'0', link: "", mode: e.mode, uid: u64::from(e.uid), gid: u64::from(e.gid), mtime_ns: i64::try_from(e.mtime).unwrap_or(i64::MAX), major: 0, minor: 0, xattrs: &e.xattrs };
    let mut body = Vec::new();
    match &e.kind {
        TreeKind::Dir => h.typ = b'5',
        TreeKind::File(b) => {
            b.open().unwrap().read_to_end(&mut body).unwrap();
        }
        TreeKind::Symlink { target } => {
            h.typ = b'2';
            h.link = target;
        }
        TreeKind::Hardlink { target } => {
            h.typ = b'1';
            h.link = target;
        }
        TreeKind::Char { major, minor } => (h.typ, h.major, h.minor) = (b'3', *major, *minor),
        TreeKind::Block { major, minor } => (h.typ, h.major, h.minor) = (b'4', *major, *minor),
        TreeKind::Fifo => h.typ = b'6',
        // a layer cannot hold a socket
        TreeKind::Socket => return,
    }
    tar.add(&h, &body);
}


