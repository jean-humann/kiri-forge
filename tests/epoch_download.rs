//! A `SOURCE_DATE_EPOCH` source stage's download is read during planning
//! (its `Last-Modified`, else the newest file of the archive it is). The
//! body is spooled to the build's work folder and read from there: the
//! builder's memory does not grow with the size of the download.
//!
//! One test in its own binary: it reads the process's peak memory, which
//! another test running beside it would move.

mod support;

use std::sync::atomic::{AtomicU64, Ordering};

use kiri_forge::build::{self, Options, Ports};
use kiri_forge::cache::StepCache;
use kiri_forge::ports::{Error, HttpReply, ImageSource, LayerBlob, Platform, ResolvedImage};
use support::TempDir;
use support::runner::FakeRunner;
use support::store::DirStore;

/// A server that sends BODY bytes of zeros, a MiB at a time.
struct Big<'a> {
    taken: &'a AtomicU64,
    asked: &'a AtomicU64,
}

const BODY: u64 = 32 << 20;

impl ImageSource for Big<'_> {
    fn resolve(&self, r: &str, _: &Platform) -> Result<ResolvedImage, Error> {
        Err(Error::NotFound(r.to_owned()))
    }
    fn fetch_config(&self, _: &ResolvedImage) -> Result<Vec<u8>, Error> {
        Err(Error::NotFound("config".into()))
    }
    fn fetch_layer(&self, _: &ResolvedImage, _: &LayerBlob, _: &mut dyn std::io::Write) -> Result<(), Error> {
        Err(Error::NotFound("layer".into()))
    }
    fn fetch_url(&self, _url: &str, out: &mut dyn std::io::Write) -> Result<HttpReply, Error> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let chunk = vec![0u8; 1 << 20];
        let mut left = BODY;
        while left > 0 {
            out.write_all(&chunk)?;
            self.taken.fetch_add(chunk.len() as u64, Ordering::SeqCst);
            left -= chunk.len() as u64;
        }
        Ok(HttpReply { status: 200, last_modified: None })
    }
}

/// The process's peak resident memory, in MiB.
fn peak_rss_mib() -> u64 {
    // SAFETY: getrusage fills the zeroed struct it is given.
    let mut u: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: as above; RUSAGE_SELF is always valid.
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) };
    let max = u.ru_maxrss as u64;
    if cfg!(target_os = "macos") { max >> 20 } else { max >> 10 }
}

#[test]
fn a_source_date_epoch_download_is_spooled_not_held_in_memory() {
    let dir = TempDir::new("epoch-download");
    let store = DirStore::open(&dir.path().join("store")).unwrap();
    let runner = FakeRunner::new(&dir.path().join("work"));
    std::fs::create_dir_all(dir.path().join("ctx")).unwrap();
    std::fs::create_dir_all(dir.path().join("copies")).unwrap();
    let cache = StepCache::open(&dir.path().join("steps")).unwrap();
    let (taken, asked) = (AtomicU64::new(0), AtomicU64::new(0));
    let images = Big { taken: &taken, asked: &asked };
    let df = "ARG SOURCE_DATE_EPOCH=src\nFROM scratch AS src\nADD http://example.invalid/big /\nFROM scratch\nCOPY --from=src / /\n";
    let opts = Options {
        host: Platform { os: "linux".into(), architecture: "amd64".into(), variant: String::new() },
        dockerfile_name: "Dockerfile".into(),
        work: dir.path().join("copies"),
        fetch_urls: true,
        ..Options::default()
    };
    let before = peak_rss_mib();
    let r = build::build(df.as_bytes(), &dir.path().join("ctx"), &opts, Ports { runner: &runner, store: &store, images: &images, cache: &cache }, &mut |_| {});
    let after = peak_rss_mib();
    assert!(r.is_ok(), "{:?}", r.err());
    assert!(asked.load(Ordering::SeqCst) >= 1 && taken.load(Ordering::SeqCst) >= BODY, "the download was read");
    let grew = after.saturating_sub(before);
    // Half the body: held in memory it grows by twice the body or more;
    // spooled, by a few MiB of buffers (up to 8 seen).
    assert!(grew < (BODY >> 20) / 2, "peak memory grew by {grew} MiB for a {} MiB download: it was held in memory", BODY >> 20);
    // Nothing of the spool is left in the work folder.
    let left: Vec<_> = std::fs::read_dir(dir.path().join("copies")).unwrap().flatten().map(|e| e.file_name()).collect();
    assert!(left.is_empty(), "left in the work folder: {left:?}");
}
