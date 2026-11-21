//! `ADD` of a local archive unpacks within the build's budget, the same
//! one a URL context's archive gets (`fetch::Limits`: entries, bytes of
//! the decompressed stream, time, and the build's cancel): past any of
//! them the build fails, saying which.

mod support;

use std::time::Duration;

use kiri_forge::build::{self, Options, Ports};
use kiri_forge::cache::StepCache;
use kiri_forge::fetch::Limits;
use kiri_forge::ports::{Error, ImageSource, LayerBlob, Platform, ResolvedImage};
use support::TempDir;
use support::runner::FakeRunner;
use support::store::DirStore;

struct NoImages;

impl ImageSource for NoImages {
    fn resolve(&self, r: &str, _: &Platform) -> Result<ResolvedImage, Error> {
        Err(Error::NotFound(r.to_owned()))
    }
    fn fetch_config(&self, _: &ResolvedImage) -> Result<Vec<u8>, Error> {
        Err(Error::NotFound("config".into()))
    }
    fn fetch_layer(&self, _: &ResolvedImage, _: &LayerBlob, _: &mut dyn std::io::Write) -> Result<(), Error> {
        Err(Error::NotFound("layer".into()))
    }
}

/// A tar of `files` regular files of `size` zero bytes each.
fn tar_of(files: usize, size: usize) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    let body = vec![0u8; size];
    for i in 0..files {
        let mut h = tar::Header::new_ustar();
        h.set_size(size as u64);
        h.set_mode(0o644);
        h.set_mtime(1_700_000_000);
        h.set_entry_type(tar::EntryType::Regular);
        b.append_data(&mut h, format!("f{i}"), &body[..]).unwrap();
    }
    b.into_inner().unwrap()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut gz, data).unwrap();
    gz.finish().unwrap()
}

fn add(archive: &[u8], limits: Limits) -> Result<(), String> {
    let dir = TempDir::new("add-archive");
    let store = DirStore::open(&dir.path().join("store")).unwrap();
    let runner = FakeRunner::new(&dir.path().join("work"));
    std::fs::create_dir_all(dir.path().join("ctx")).unwrap();
    std::fs::create_dir_all(dir.path().join("copies")).unwrap();
    std::fs::write(dir.path().join("ctx/a.tar"), archive).unwrap();
    let cache = StepCache::open(&dir.path().join("steps")).unwrap();
    let opts = Options {
        host: Platform { os: "linux".into(), architecture: "amd64".into(), variant: String::new() },
        dockerfile_name: "Dockerfile".into(),
        work: dir.path().join("copies"),
        fetch_limits: limits,
        ..Options::default()
    };
    let df = "FROM scratch\nADD a.tar /x/\n";
    build::build(df.as_bytes(), &dir.path().join("ctx"), &opts, Ports { runner: &runner, store: &store, images: &NoImages, cache: &cache }, &mut |_| {}).map(drop).map_err(|e| e.0)
}

#[test]
fn an_archive_within_the_budget_unpacks() {
    add(&tar_of(20, 10), Limits { entries: 21, bytes: 1 << 20, ..Limits::default() }).unwrap();
}

#[test]
fn an_archive_with_more_entries_than_the_budget_fails_the_build() {
    let e = add(&tar_of(50, 0), Limits { entries: 10, ..Limits::default() }).unwrap_err();
    assert!(e.contains("has more than 10 entries"), "{e}");
}

#[test]
fn a_small_archive_that_unpacks_past_the_byte_budget_fails_the_build() {
    // 32 MiB of zeros in one file: a few dozen KiB compressed.
    let bomb = gzip(&tar_of(1, 32 << 20));
    assert!(bomb.len() < 256 << 10, "{}", bomb.len());
    let e = add(&bomb, Limits { bytes: 1 << 20, ..Limits::default() }).unwrap_err();
    assert!(e.contains("unpacks to more than 1048576 bytes"), "{e}");
}

#[test]
fn an_archive_that_takes_longer_than_the_budget_fails_the_build() {
    let e = add(&tar_of(3, 10), Limits { total_time: Duration::ZERO, ..Limits::default() }).unwrap_err();
    assert!(e.contains("took longer than the limit of 0 s"), "{e}");
}
