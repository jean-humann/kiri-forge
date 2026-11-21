//! Contexts as Windows folders give them to the native builder in WSL:
//! a Windows drive under `/mnt/c` (drvfs over 9p). There every file and
//! folder shows mode 0777 and chmod does nothing (no `metadata` mount
//! option, as Kiri Linux mounts its drives), names are looked up without
//! regard to case, Windows editors write CRLF and a UTF-8 BOM, a junction
//! shows as a link to an absolute `/mnt/...` path, and times set from
//! Linux keep whole seconds only.
//!
//! The tests run anywhere on a Linux folder that imitates what a plain
//! user can imitate (0777 modes, CRLF, BOM, absolute links). With
//! `KIRI_WSL_CTX` set to a folder on a Windows drive (`/mnt/c/...`) they
//! make their contexts there instead, and the ones only a Windows folder
//! can show (case, the 9p walk speed) run too.

mod support;

use std::fs;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use kiri_forge::build::{self, BuildError, Event, Options, Outcome, Plain};
use kiri_forge::cache::StepCache;
use kiri_forge::ports::{Digest, LayerId, LayerStore, Platform};
use support::TempDir;
use support::oci::{OciLayout, TestImage, write_layout};
use support::runner::FakeRunner;
use support::store::DirStore;

const BASE: &str = "localhost:1/base:1";

fn amd64() -> Platform {
    Platform { os: "linux".into(), architecture: "amd64".into(), variant: String::new() }
}

fn base_layer() -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_ustar();
    h.set_size(0);
    h.set_mode(0o755);
    h.set_mtime(1_700_000_000);
    h.set_entry_type(tar::EntryType::Directory);
    b.append_data(&mut h, "etc/", &b""[..]).unwrap();
    b.into_inner().unwrap()
}

/// The folder contexts are made in: under `KIRI_WSL_CTX` (which must be
/// a 9p mount, a Windows drive), else a temp folder on Linux.
enum Place {
    Windows(PathBuf),
    Linux(TempDir),
}

impl Place {
    fn path(&self) -> &Path {
        match self {
            Place::Windows(p) => p,
            Place::Linux(t) => t.path(),
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Place::Windows(p) = self {
            let _ = fs::remove_dir_all(p);
        }
    }
}

/// statfs's f_type for 9p, which WSL's drvfs is.
const V9FS_MAGIC: i64 = 0x0102_1997;

fn fs_type(p: &Path) -> i64 {
    use std::os::unix::ffi::OsStrExt as _;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
    // SAFETY: zeroed storage for statfs to fill, a NUL-terminated path.
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    assert_eq!(unsafe { libc::statfs(c.as_ptr(), &mut s) }, 0, "statfs {}", p.display());
    s.f_type as i64
}

fn place(label: &str) -> Place {
    match std::env::var_os("KIRI_WSL_CTX").filter(|v| !v.is_empty()) {
        Some(dir) => {
            static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p = PathBuf::from(dir).join(format!("{label}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            assert_eq!(fs_type(&p), V9FS_MAGIC, "KIRI_WSL_CTX must be a folder on a Windows drive (9p): {}", p.display());
            Place::Windows(p)
        }
        None => Place::Linux(TempDir::new(&format!("wsl-{label}"))),
    }
}

fn on_windows() -> bool {
    std::env::var_os("KIRI_WSL_CTX").is_some_and(|v| !v.is_empty())
}

/// Base images, a store and a cache on Linux (where the engine keeps
/// them); the context wherever [`place`] puts it.
struct Bench {
    dir: TempDir,
    ctx: Place,
    source: OciLayout,
    store: DirStore,
    runner: FakeRunner,
}

impl Bench {
    fn new(label: &str) -> Bench {
        let dir = TempDir::new(&format!("wsl-bench-{label}"));
        let image = TestImage { name: BASE.into(), platform: amd64(), layers: vec![base_layer()], gzip: true, env: vec![], on_build: vec![] };
        write_layout(&dir.path().join("layout"), &[image], None);
        let source = OciLayout::open(&dir.path().join("layout"));
        let store = DirStore::open(&dir.path().join("store")).unwrap();
        let runner = FakeRunner::new(&dir.path().join("work"));
        fs::create_dir_all(dir.path().join("copies")).unwrap();
        Bench { dir, ctx: place(label), source, store, runner }
    }

    fn ctx(&self) -> &Path {
        self.ctx.path()
    }

    /// A file of the context with the modes a Windows drive shows.
    fn file(&self, rel: &str, data: &[u8]) {
        let p = self.ctx().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, data).unwrap();
        let mut d = p.as_path();
        while d != self.ctx() {
            let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o777));
            d = d.parent().unwrap();
        }
    }

    fn build_text(&self, dockerfile: &[u8]) -> (Result<Outcome, BuildError>, String) {
        let cache = StepCache::open(&self.dir.path().join("steps")).unwrap();
        let ports = build::Ports { runner: &self.runner, store: &self.store, images: &self.source, cache: &cache };
        let opts = Options { host: amd64(), dockerfile_name: "Dockerfile".into(), tags: vec!["localhost:1/app:latest".into()], work: self.dir.path().join("copies"), ..Options::default() };
        let mut plain = Plain::new();
        let mut text = String::new();
        let r = build::build(dockerfile, self.ctx(), &opts, ports, &mut |e: Event<'_>| text.push_str(&plain.render(&e)));
        (r, text)
    }

    fn build(&self, dockerfile: &[u8]) -> build::Built {
        match self.build_text(dockerfile) {
            (Ok(Outcome::Built(b)), _) => b,
            (other, text) => panic!("{other:?}\n{text}"),
        }
    }

    fn config(&self, id: &Digest) -> serde_json::Value {
        let rec = self.store.image(id).expect("image recorded");
        serde_json::from_str(rec["config"].as_str().unwrap()).unwrap()
    }

    /// The last layer's entries: name, mode, mtime, link target, bytes.
    fn last_layer(&self, id: &Digest) -> Vec<(String, u32, u64, String, Vec<u8>)> {
        let rec = self.store.image(id).unwrap();
        let layers = rec["layers"].as_array().unwrap();
        let layer = LayerId(layers[layers.len() - 1].as_str().unwrap().into());
        let mut bytes = Vec::new();
        self.store.read_layer(&layer, &mut bytes).unwrap();
        let mut a = tar::Archive::new(bytes.as_slice());
        a.entries()
            .unwrap()
            .map(|e| {
                let mut e = e.unwrap();
                let name = String::from_utf8(e.path_bytes().into_owned()).unwrap();
                let h = e.header().clone();
                let link = e.link_name_bytes().map(|l| String::from_utf8_lossy(&l).into_owned()).unwrap_or_default();
                let mut data = Vec::new();
                e.read_to_end(&mut data).unwrap();
                (name, h.mode().unwrap(), h.mtime().unwrap(), link, data)
            })
            .collect()
    }

    fn entry(&self, id: &Digest, name: &str) -> Option<(String, u32, u64, String, Vec<u8>)> {
        self.last_layer(id).into_iter().find(|e| e.0 == name)
    }
}

// What a Windows drive shows as the mode is what the image gets: 0777
// for every file and folder, as buildx run inside WSL sends the same
// folder. A Windows docker CLI (fsutil's stat.go on
// Windows) gives (mode | 0111) & 0755 instead; that is for a build from
// kiri.exe, when it asks the native builder.
#[test]
fn a_file_on_a_drive_keeps_the_mode_the_drive_shows() {
    let b = Bench::new("modes");
    b.file("app/run.sh", b"#!/bin/sh\necho hi\n");
    let built = b.build(format!("FROM {BASE}\nCOPY app /app\n").as_bytes());
    let (_, mode, ..) = b.entry(&built.id, "app/run.sh").expect("copied");
    assert_eq!(mode & 0o7777, 0o777);
}

// Notepad's line ends and byte order mark: BuildKit's parser takes CRLF
// lines (a `\` before CRLF continues the line) and skips a BOM.
#[test]
fn a_dockerfile_with_crlf_and_a_bom_reads_as_with_lf() {
    let b = Bench::new("crlf-df");
    b.file("a.txt", b"a\n");
    let df = format!("\u{feff}# syntax note\r\nFROM {BASE}\r\nENV A=1 \\\r\n    B=2\r\nLABEL x=\"y\"\r\nCOPY a.txt /a.txt\r\nCMD [\"run\"]\r\n");
    let built = b.build(df.as_bytes());
    let c = b.config(&built.id);
    let env: Vec<&str> = c["config"]["Env"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert!(env.contains(&"A=1") && env.contains(&"B=2"), "{env:?}");
    assert_eq!(c["config"]["Labels"]["x"], "y");
    assert_eq!(c["config"]["Cmd"], serde_json::json!(["run"]));
}

// A script written on Windows is copied byte for byte: the builder never
// changes line ends (BuildKit does not either; `RUN ./x.sh` then fails in
// the image as it would there, with `\r` in the interpreter's name).
#[test]
fn crlf_in_context_files_is_kept() {
    let b = Bench::new("crlf-file");
    b.file("x.sh", b"#!/bin/sh\r\necho hi\r\n");
    let built = b.build(format!("FROM {BASE}\nCOPY x.sh /x.sh\n").as_bytes());
    assert_eq!(b.entry(&built.id, "x.sh").unwrap().4, b"#!/bin/sh\r\necho hi\r\n");
}

// A `.dockerignore` saved by a Windows editor: BOM and CRLF. Its patterns
// still match (BuildKit's ignorefile reads lines with bufio's ScanLines,
// which drops the `\r`, and skips the BOM).
#[test]
fn a_dockerignore_with_crlf_and_a_bom_still_excludes() {
    let b = Bench::new("crlf-ignore");
    b.file(".dockerignore", "\u{feff}secret.txt\r\nlogs\r\n!logs/keep.log\r\n".as_bytes());
    b.file("secret.txt", b"s\n");
    b.file("logs/a.log", b"a\n");
    b.file("logs/keep.log", b"k\n");
    b.file("app.txt", b"x\n");
    let built = b.build(format!("FROM {BASE}\nCOPY . /c/\n").as_bytes());
    let names: Vec<String> = b.last_layer(&built.id).into_iter().map(|e| e.0).collect();
    assert!(names.iter().any(|n| n == "c/app.txt"), "{names:?}");
    assert!(names.iter().any(|n| n == "c/logs/keep.log"), "{names:?}");
    assert!(!names.iter().any(|n| n == "c/secret.txt" || n == "c/logs/a.log"), "{names:?}");
}

// A junction (or a link WSL made) shows as a link to an absolute
// `/mnt/c/...` path. Copied as part of a folder it stays the link it is;
// as a COPY source it is resolved inside the context, as every link is,
// and so is not found there: never the Windows folder it points at.
#[test]
fn a_junction_to_a_windows_path_never_reaches_outside_the_context() {
    let b = Bench::new("junction");
    b.file("d/f.txt", b"f\n");
    std::os::unix::fs::symlink("/mnt/c/Users", b.ctx().join("d/users")).unwrap();
    let built = b.build(format!("FROM {BASE}\nCOPY d /d\n").as_bytes());
    let e = b.entry(&built.id, "d/users").expect("the link is copied");
    assert_eq!(e.3, "/mnt/c/Users");
    let (r, text) = b.build_text(format!("FROM {BASE}\nCOPY d/users/ /u/\n").as_bytes());
    assert!(!matches!(r, Ok(Outcome::Built(_))), "a link out of the context was followed:\n{text}");
}

// Names Windows does not allow (`:` here) are stored by drvfs under other
// characters and shown to Linux as written; a path past Windows' 260
// characters still reads (WSL does not have MAX_PATH). The relative path
// is kept under 256 bytes: a longer one needs a PAX header, which the
// native layer writer does not make yet (the build goes to BuildKit).
#[test]
fn odd_and_long_names_are_copied_as_linux_sees_them() {
    let b = Bench::new("names");
    b.file("a:b.txt", b"colon\n");
    let deep = ["d".repeat(75), "e".repeat(75), "f".repeat(90)].join("/");
    b.file(&format!("{deep}/f.txt"), b"deep\n");
    let built = b.build(format!("FROM {BASE}\nCOPY . /c/\n").as_bytes());
    assert_eq!(b.entry(&built.id, "c/a:b.txt").expect("colon name").4, b"colon\n");
    assert_eq!(b.entry(&built.id, &format!("c/{deep}/f.txt")).expect("long path").4, b"deep\n");
}

// A file changed between two builds, same size, within the same second:
// the second build must see the new bytes (the stat index must not take
// the old hash on a drive whose times another system writes).
#[test]
fn a_change_between_builds_is_seen() {
    let b = Bench::new("change");
    b.file("v.txt", b"one\n");
    let df = format!("FROM {BASE}\nCOPY v.txt /v.txt\n");
    let first = b.build(df.as_bytes());
    b.file("v.txt", b"two\n");
    let second = b.build(df.as_bytes());
    assert_eq!(b.entry(&first.id, "v.txt").unwrap().4, b"one\n");
    assert_eq!(b.entry(&second.id, "v.txt").unwrap().4, b"two\n");
}

// A file's time on the drive is the image's (whole seconds in the tar
// header).
#[test]
fn file_times_on_a_drive_reach_the_image() {
    let b = Bench::new("times");
    b.file("t.txt", b"t\n");
    let p = b.ctx().join("t.txt");
    let want = 1_600_000_000;
    let f = fs::File::options().write(true).open(&p).unwrap();
    f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(want)).unwrap();
    drop(f);
    let built = b.build(format!("FROM {BASE}\nCOPY t.txt /t.txt\n").as_bytes());
    assert_eq!(b.entry(&built.id, "t.txt").unwrap().2, want);
}

// Only a Windows folder shows this: names are looked up without regard to
// case. A COPY source spelled in another case than the file must fail as
// it does with BuildKit (which sees the names the client sent), not find
// the file through the drive.
#[test]
fn a_source_in_another_case_is_not_found_on_a_drive() {
    if !on_windows() {
        eprintln!("needs KIRI_WSL_CTX (a case-insensitive Windows folder)");
        return;
    }
    let b = Bench::new("case");
    b.file("main.go", b"package main\n");
    assert!(b.ctx().join("MAIN.GO").exists(), "the folder is not case-insensitive");
    let (r, text) = b.build_text(format!("FROM {BASE}\nCOPY MAIN.GO /src/\n").as_bytes());
    assert!(!matches!(r, Ok(Outcome::Built(_))), "MAIN.GO was found through the drive:\n{text}");
}

// The walk over 9p: how long a context of many small files takes to read
// on a drive, against the same on Linux. Printed, not judged.
#[test]
fn walk_time_of_many_files() {
    let b = Bench::new("speed");
    let n = std::env::var("KIRI_WSL_FILES").ok().and_then(|v| v.parse().ok()).unwrap_or(if on_windows() { 2000 } else { 200 });
    for i in 0..n {
        b.file(&format!("src/m{}/f{i}.txt", i % 20), format!("{i}\n").as_bytes());
    }
    // Older than the index's tick, as files edited a while ago are: the
    // rebuilds then read only what changed.
    std::thread::sleep(std::time::Duration::from_millis(2200));
    let df = format!("FROM {BASE}\nCOPY src /src\n");
    let timed = || {
        kiri_forge::timing::start();
        let t = Instant::now();
        let built = b.build(df.as_bytes());
        (built, t.elapsed(), kiri_forge::timing::take().unwrap_or_default())
    };
    let (first, cold, cold_stages) = timed();
    let (again, warm, warm_stages) = timed();
    assert_eq!(first.id, again.id);
    b.file("src/m3/f3.txt", b"3 changed\n");
    let (changed, one, one_stages) = timed();
    assert_ne!(first.id, changed.id);
    let on = if on_windows() { "a Windows drive" } else { "Linux" };
    eprintln!("{n} files on {on}: first build {cold:?}, no-change rebuild {warm:?}, one file changed {one:?}\nfirst: {cold_stages}\nrebuild: {warm_stages}\none changed: {one_stages}");
}
