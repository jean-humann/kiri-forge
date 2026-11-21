//! A build context nested very deep (`d/d/d/.../f`) is built on a thread with an ordinary stack, as far as
//! the reference builds it, and refused with an error past that: never a crash,
//! since a crash of the builder takes the whole engine with it.
//!
//! The reference (BuildKit v0.33.1 with buildx on Linux) builds and
//! exports a context 2000 folders deep (a 4000-byte path) and refuses one
//! whose paths no longer fit in PATH_MAX (`lstat ...: file name too long`).
//!
//! The trees are made and removed one folder at a time, relative to the
//! one above, so the test itself never hands the system a long path.

mod support;

use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use kiri_forge::build::{self, Options, Outcome, Ports};
use kiri_forge::cache::StepCache;
use kiri_forge::ports::{LayerId, Platform};
use support::TempDir;
use support::oci::{OciLayout, write_layout};
use support::runner::FakeRunner;
use support::store::DirStore;

/// A thread's stack as the engine gives its connection threads (Rust's
/// default, 2 MiB): the build runs on one of those.
const STACK: usize = 2 << 20;

fn on_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new().stack_size(STACK).spawn(f).unwrap().join().unwrap()
}

fn own(fd: libc::c_int) -> OwnedFd {
    assert!(fd >= 0, "{}", std::io::Error::last_os_error());
    // SAFETY: a descriptor just returned by the kernel, owned by nobody else.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn open_dir(at: libc::c_int, name: &CString) -> OwnedFd {
    // SAFETY: valid descriptor (or AT_FDCWD) and NUL-terminated name.
    own(unsafe { libc::openat(at, name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) })
}

/// `root/d/d/.../d/f` with `depth` folders named `d` and "deep\n" in `f`.
fn deep_tree(root: &Path, depth: usize) {
    let d = CString::new("d").unwrap();
    let mut cur = open_dir(libc::AT_FDCWD, &CString::new(root.as_os_str().as_bytes()).unwrap());
    for _ in 0..depth {
        // SAFETY: valid descriptor and NUL-terminated name.
        assert_eq!(unsafe { libc::mkdirat(cur.as_raw_fd(), d.as_ptr(), 0o755) }, 0, "{}", std::io::Error::last_os_error());
        cur = open_dir(cur.as_raw_fd(), &d);
    }
    let f = CString::new("f").unwrap();
    // SAFETY: valid descriptor and NUL-terminated name.
    let file = own(unsafe { libc::openat(cur.as_raw_fd(), f.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o644 as libc::c_uint) });
    std::io::Write::write_all(&mut fs::File::from(file), b"deep\n").unwrap();
}

/// The first name in the folder `fd` and whether it is a folder.
fn first_entry(fd: &OwnedFd) -> Option<(CString, bool)> {
    // SAFETY: dup of a valid descriptor; fdopendir takes the copy.
    let dir = unsafe { libc::fdopendir(libc::dup(fd.as_raw_fd())) };
    assert!(!dir.is_null());
    // the copy shares its offset with `fd`: from the start each time
    // SAFETY: a stream fdopendir just gave.
    unsafe { libc::rewinddir(dir) };
    let mut found = None;
    loop {
        // SAFETY: a stream fdopendir just gave.
        let e = unsafe { libc::readdir(dir) };
        if e.is_null() {
            break;
        }
        // SAFETY: readdir's entry holds a NUL-terminated name.
        let name = unsafe { std::ffi::CStr::from_ptr((*e).d_name.as_ptr()) }.to_owned();
        if name.as_bytes() == b"." || name.as_bytes() == b".." {
            continue;
        }
        // SAFETY: zeroed storage for fstatat to fill; valid descriptor and name.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstatat(fd.as_raw_fd(), name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }, 0);
        found = Some((name, st.st_mode & libc::S_IFMT == libc::S_IFDIR));
        break;
    }
    // SAFETY: the stream opened above, closed once.
    unsafe { libc::closedir(dir) };
    found
}

/// Removes `root` and everything in it holding one descriptor at a time.
fn remove_tree(root: &Path) {
    let Ok(md) = fs::symlink_metadata(root) else { return };
    if !md.is_dir() {
        fs::remove_file(root).unwrap();
        return;
    }
    let mut names: Vec<CString> = Vec::new();
    let mut cur = open_dir(libc::AT_FDCWD, &CString::new(root.as_os_str().as_bytes()).unwrap());
    loop {
        match first_entry(&cur) {
            Some((n, true)) => {
                cur = open_dir(cur.as_raw_fd(), &n);
                names.push(n);
            }
            Some((n, false)) => {
                // SAFETY: valid descriptor and NUL-terminated name.
                assert_eq!(unsafe { libc::unlinkat(cur.as_raw_fd(), n.as_ptr(), 0) }, 0);
            }
            None => {
                let Some(n) = names.pop() else { break };
                cur = open_dir(cur.as_raw_fd(), &CString::new("..").unwrap());
                // SAFETY: valid descriptor and NUL-terminated name.
                assert_eq!(unsafe { libc::unlinkat(cur.as_raw_fd(), n.as_ptr(), libc::AT_REMOVEDIR) }, 0);
            }
        }
    }
    drop(cur);
    fs::remove_dir(root).unwrap();
}

/// Removes the deep trees before the temp folder's own removal.
struct Cleanup(TempDir);

impl Drop for Cleanup {
    fn drop(&mut self) {
        remove_tree(self.0.path());
    }
}

struct Engine {
    source: OciLayout,
    store: DirStore,
    runner: FakeRunner,
    steps: std::path::PathBuf,
    opts: Options,
}

impl Engine {
    fn new(dir: &Path) -> Engine {
        write_layout(&dir.join("layout"), &[], None);
        fs::create_dir_all(dir.join("copies")).unwrap();
        Engine {
            source: OciLayout::open(&dir.join("layout")),
            store: DirStore::open(&dir.join("store")).unwrap(),
            runner: FakeRunner::new(&dir.join("work")),
            steps: dir.join("cache/steps"),
            opts: Options {
                host: Platform { os: "linux".into(), architecture: "amd64".into(), variant: String::new() },
                dockerfile_name: "Dockerfile".into(),
                work: dir.join("copies"),
                ..Options::default()
            },
        }
    }

    fn build(&self, dockerfile: &[u8], ctx: &Path) -> Result<LayerId, String> {
        let cache = StepCache::open(&self.steps).unwrap();
        let ports = Ports { runner: &self.runner, store: &self.store, images: &self.source, cache: &cache };
        match build::build(dockerfile, ctx, &self.opts, ports, &mut |_| {}) {
            Ok(Outcome::Built(b)) => {
                let rec = self.store.image(&b.id).unwrap();
                Ok(LayerId(rec["layers"][0].as_str().unwrap().into()))
            }
            Ok(Outcome::Unsupported(why)) => Err(format!("unsupported: {why}")),
            Err(e) => Err(e.0),
        }
    }
}

/// (folders, the deepest file's path and body) of a layer tar.
fn deepest(tar_bytes: &[u8]) -> (usize, String, Vec<u8>) {
    let mut a = tar::Archive::new(tar_bytes);
    let (mut dirs, mut file) = (0, (String::new(), Vec::new()));
    for e in a.entries().unwrap() {
        let mut e = e.unwrap();
        let path = String::from_utf8_lossy(&e.path_bytes()).into_owned();
        if e.header().entry_type().is_dir() {
            dirs += 1;
        } else if path.len() > file.0.len() {
            let mut body = Vec::new();
            std::io::Read::read_to_end(&mut e, &mut body).unwrap();
            file = (path, body);
        }
    }
    (dirs, file.0, file.1)
}

/// Builds `COPY d /x/d` from a context `depth` folders deep.
fn build_deep(label: &str, depth: usize) -> (Cleanup, Engine, Result<LayerId, String>) {
    let dir = Cleanup(TempDir::new(label));
    let ctx = dir.0.path().join("ctx");
    fs::create_dir(&ctx).unwrap();
    deep_tree(&ctx, depth);
    let engine = Engine::new(&dir.0.path().join("engine"));
    let r = engine.build(b"FROM scratch\nCOPY d /x/d\n", &ctx);
    (dir, engine, r)
}

fn builds_whole(depth: usize) {
    on_small_stack(move || {
        let (_dir, engine, r) = build_deep(&format!("deep-{depth}"), depth);
        let layer = r.unwrap_or_else(|e| panic!("a context {depth} folders deep: {e}"));
        let (dirs, path, body) = deepest(&engine.store.layer_bytes(&layer));
        // x/ and the `depth` folders named d
        assert_eq!(dirs, depth + 1);
        assert_eq!(path, format!("x/{}f", "d/".repeat(depth)));
        assert_eq!(body, b"deep\n");
    });
}

/// macOS takes paths of at most 1024 bytes, through any call, so a build
/// client there sends nothing deeper (and the copy reads xattrs by path).
#[test]
fn a_context_400_folders_deep_builds_on_an_ordinary_stack() {
    builds_whole(400);
}

#[cfg(target_os = "linux")]
#[test]
fn a_context_1000_folders_deep_builds_on_an_ordinary_stack() {
    builds_whole(1000);
}

/// As deep as the reference builds: a 4000-byte path.
#[cfg(target_os = "linux")]
#[test]
fn a_context_2000_folders_deep_builds_as_the_reference_builds_it() {
    builds_whole(2000);
}

/// Deeper than any path the system takes (PATH_MAX: 4096 on Linux, 1024
/// on macOS, where the context's own path counts too): an error for this
/// build, the same short one on both, and the process goes on.
#[test]
fn a_context_deeper_than_path_max_is_refused_with_an_error_not_a_crash() {
    let depth = libc::PATH_MAX as usize / 2 + 64;
    on_small_stack(move || {
        let (_dir, _engine, r) = build_deep("deep-past-max", depth);
        let e = r.expect_err("a path past PATH_MAX is refused");
        assert!(e.contains("the path is too deep: d/d/d/"), "{e}");
        assert!(e.ends_with("file name too long"), "{e}");
        assert!(e.len() < 400, "the message stays short: {e}");
    });
}

/// `depth` stages, each one `FROM` the one before.
fn chained_stages(depth: usize) -> String {
    let mut df = String::from("FROM scratch AS s0\nCOPY f /f\n");
    for i in 1..depth {
        df.push_str(&format!("FROM s{} AS s{i}\n", i - 1));
    }
    df
}

/// A chain of stages is followed with a list, not a recursion per stage
/// (the reference builds a chain of 100000; before, 1000 overflowed).
#[test]
fn a_chain_of_5000_stages_builds_on_an_ordinary_stack() {
    on_small_stack(|| {
        let dir = Cleanup(TempDir::new("stages"));
        let ctx = dir.0.path().join("ctx");
        fs::create_dir(&ctx).unwrap();
        fs::write(ctx.join("f"), b"top\n").unwrap();
        let engine = Engine::new(&dir.0.path().join("engine"));
        let layer = engine.build(chained_stages(5000).as_bytes(), &ctx).unwrap();
        let (_, path, body) = deepest(&engine.store.layer_bytes(&layer));
        assert_eq!((path.as_str(), body.as_slice()), ("f", &b"top\n"[..]));
    });
}

/// `depth` stages, each one copying from the one before.
#[cfg(target_os = "linux")]
fn copied_stages(depth: usize) -> String {
    let mut df = String::from("FROM scratch AS s0\nCOPY f /f\n");
    for i in 1..depth {
        df.push_str(&format!("FROM scratch AS s{i}\nCOPY --from=s{} /f /f\n", i - 1));
    }
    df
}

/// Each stage here is built and stored: on macOS every layer and cache
/// entry is written with a full fsync (F_FULLFSYNC), 1000 of them take
/// most of a minute, so this runs on Linux, where the same code is
/// checked. Before, 600 such stages overflowed while being planned.
#[cfg(target_os = "linux")]
#[test]
fn a_chain_of_1000_stages_copying_from_each_other_builds_on_an_ordinary_stack() {
    on_small_stack(|| {
        let dir = Cleanup(TempDir::new("copied"));
        let ctx = dir.0.path().join("ctx");
        fs::create_dir(&ctx).unwrap();
        fs::write(ctx.join("f"), b"top\n").unwrap();
        let engine = Engine::new(&dir.0.path().join("engine"));
        let layer = engine.build(copied_stages(1000).as_bytes(), &ctx).unwrap();
        let (_, path, body) = deepest(&engine.store.layer_bytes(&layer));
        assert_eq!((path.as_str(), body.as_slice()), ("f", &b"top\n"[..]));
    });
}

/// A tar in the context holding `d/.../f`, `depth` folders deep.
fn deep_archive(ctx: &Path, depth: usize) {
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Regular);
    h.set_mode(0o644);
    h.set_size(5);
    h.set_mtime(0);
    b.append_data(&mut h, format!("{}f", "d/".repeat(depth)), &b"deep\n"[..]).unwrap();
    fs::write(ctx.join("a.tar"), b.into_inner().unwrap()).unwrap();
}

fn add_deep(depth: usize) -> (Engine, Result<LayerId, String>, Cleanup) {
    let dir = Cleanup(TempDir::new(&format!("add-{depth}")));
    let ctx = dir.0.path().join("ctx");
    fs::create_dir(&ctx).unwrap();
    deep_archive(&ctx, depth);
    let engine = Engine::new(&dir.0.path().join("engine"));
    let r = engine.build(b"FROM scratch\nADD a.tar /x/\n", &ctx);
    (engine, r, dir)
}

/// ADD unpacks an archive whose entry is 1000 folders deep.
#[test]
fn an_archive_entry_1000_folders_deep_is_unpacked_on_an_ordinary_stack() {
    on_small_stack(|| {
        let (engine, r, _dir) = add_deep(1000);
        let layer = r.unwrap_or_else(|e| panic!("{e}"));
        let (dirs, path, body) = deepest(&engine.store.layer_bytes(&layer));
        assert_eq!(dirs, 1001);
        assert_eq!(path, format!("x/{}f", "d/".repeat(1000)));
        assert_eq!(body, b"deep\n");
    });
}

/// One deeper than any path the system takes: an error for this build.
#[test]
fn an_archive_entry_5000_folders_deep_is_refused_with_an_error_not_a_crash() {
    on_small_stack(|| {
        let (_engine, r, _dir) = add_deep(5000);
        let e = r.expect_err("a 10000-byte name is refused");
        assert!(e.contains("too deep") || e.contains("too long"), "{e}");
        assert!(e.len() < 400, "the message stays short: {e}");
    });
}
