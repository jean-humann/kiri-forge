//! Every download a build makes through its image source (`ADD <url>`, a
//! SOURCE_DATE_EPOCH source) stays within the build's bounds: a body past
//! `fetch::Limits::download`, a download past `download_time`, and a
//! cancelled build each end the fetch and fail the build with a message
//! that says which.

mod support;

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use kiri_forge::build::{self, Options, Ports};
use kiri_forge::cache::StepCache;
use kiri_forge::fetch::Limits;
use kiri_forge::ports::{Cancel, Error, HttpReply, ImageSource, LayerBlob, Platform, ResolvedImage};
use support::TempDir;
use support::runner::FakeRunner;
use support::store::DirStore;

/// A server with no end to its body: a MiB at a time until a write is
/// refused; it cancels `cancel` once `cancel_after` bytes were taken.
struct Endless<'a> {
    taken: &'a AtomicU64,
    cancel: Option<(&'a Cancel, u64)>,
}

impl ImageSource for Endless<'_> {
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
        let chunk = vec![0u8; 1 << 20];
        // A guard against a test that never ends: 256 MiB.
        for _ in 0..256 {
            if let Some((c, after)) = self.cancel
                && self.taken.load(Ordering::SeqCst) >= after
            {
                c.cancel();
            }
            // As an engine reports a write that failed: in its own words.
            out.write_all(&chunk).map_err(|e| Error::Io(std::io::Error::other(format!("Get \"http://h/x\": {e}"))))?;
            self.taken.fetch_add(chunk.len() as u64, Ordering::SeqCst);
        }
        Ok(HttpReply { status: 200, last_modified: None })
    }
}

fn run(df: &str, limits: Limits, images: &dyn ImageSource, cancel: Cancel) -> Result<(), String> {
    let dir = TempDir::new("fetch-bounds");
    let store = DirStore::open(&dir.path().join("store")).unwrap();
    let runner = FakeRunner::new(&dir.path().join("work"));
    std::fs::create_dir_all(dir.path().join("ctx")).unwrap();
    std::fs::create_dir_all(dir.path().join("copies")).unwrap();
    let cache = StepCache::open(&dir.path().join("steps")).unwrap();
    let opts = Options {
        host: Platform { os: "linux".into(), architecture: "amd64".into(), variant: String::new() },
        dockerfile_name: "Dockerfile".into(),
        work: dir.path().join("copies"),
        fetch_urls: true,
        fetch_limits: limits,
        cancel,
        ..Options::default()
    };
    build::build(df.as_bytes(), &dir.path().join("ctx"), &opts, Ports { runner: &runner, store: &store, images, cache: &cache }, &mut |_| {}).map(drop).map_err(|e| e.0)
}

const ADD: &str = "FROM scratch\nADD http://h/x /\n";
const EPOCH: &str = "ARG SOURCE_DATE_EPOCH=src\nFROM scratch AS src\nADD http://h/x /\nFROM scratch\nCOPY --from=src / /\n";

fn small(bytes: u64) -> Limits {
    Limits { download: bytes, ..Limits::default() }
}

#[test]
fn an_add_url_past_the_size_limit_fails_the_build() {
    let taken = AtomicU64::new(0);
    let e = run(ADD, small(4 << 20), &Endless { taken: &taken, cancel: None }, Cancel::default()).unwrap_err();
    assert!(e.contains("the download is larger than the limit of 4194304 bytes"), "{e}");
    assert_eq!(taken.load(Ordering::SeqCst), 4 << 20);
}

#[test]
fn a_source_date_epoch_download_past_the_size_limit_fails_the_build() {
    let taken = AtomicU64::new(0);
    let e = run(EPOCH, small(4 << 20), &Endless { taken: &taken, cancel: None }, Cancel::default()).unwrap_err();
    assert!(e.contains("the download is larger than the limit of 4194304 bytes"), "{e}");
    assert_eq!(taken.load(Ordering::SeqCst), 4 << 20);
}

#[test]
fn a_download_past_its_time_fails_the_build() {
    for df in [ADD, EPOCH] {
        let taken = AtomicU64::new(0);
        let limits = Limits { download_time: Duration::ZERO, ..Limits::default() };
        let e = run(df, limits, &Endless { taken: &taken, cancel: None }, Cancel::default()).unwrap_err();
        assert!(e.contains("the download took longer than the limit of 0 s"), "{df}: {e}");
        assert_eq!(taken.load(Ordering::SeqCst), 0, "{df}");
    }
}

#[test]
fn a_cancelled_build_ends_its_download() {
    for df in [ADD, EPOCH] {
        let taken = AtomicU64::new(0);
        let cancel = Cancel::default();
        let e = run(df, Limits::default(), &Endless { taken: &taken, cancel: Some((&cancel, 2 << 20)) }, cancel.clone()).unwrap_err();
        assert!(e.contains("context canceled"), "{df}: {e}");
        assert_eq!(taken.load(Ordering::SeqCst), 2 << 20, "{df}: the download went on after the cancel");
    }
}
