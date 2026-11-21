//! Timing of the context scan on a generated 100k-file tree (hashing with
//! 1, 2, 4 and 8 threads, then with an index). Not a check:
//! run by hand on an idle machine with
//! `cargo test --profile fast -j 4 -p kiri-forge --test context_bench -- --ignored --nocapture`.

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::TempDir;
use kiri_forge::context::{Control, FilterOpt, ScanOptions, scan, walk};

const FILES: usize = 100_000;

fn make_tree(root: &Path) -> u64 {
    let mut bytes = 0;
    for i in 0..FILES {
        // 1000 folders two deep, sizes 0 to 8 KiB like a source tree
        let d = root.join(format!("d{}/e{}", i % 50, i % 1000));
        if i < 1000 {
            std::fs::create_dir_all(&d).unwrap();
        }
        let n = (i * 7919) % 8192;
        let data: Vec<u8> = (0..n).map(|k| (k + i) as u8).collect();
        std::fs::write(d.join(format!("f{i}.txt")), &data).unwrap();
        bytes += n as u64;
    }
    bytes
}

fn best<T>(runs: usize, mut f: impl FnMut() -> T) -> (Duration, T) {
    let mut best = Duration::MAX;
    let mut last = None;
    for _ in 0..runs {
        let t = Instant::now();
        let r = f();
        best = best.min(t.elapsed());
        last = Some(r);
    }
    (best, last.unwrap())
}

#[test]
#[ignore]
fn scan_100k() {
    let tmp = TempDir::new("bench");
    let root = tmp.0.join("ctx");
    let bytes = make_tree(&root);
    eprintln!("tree: {FILES} files, {} MiB (page cache warm)", bytes >> 20);
    // past the racy tick, so the index trusts every file
    std::thread::sleep(Duration::from_millis(2200));
    let opt = FilterOpt::default();

    let (t, n) = best(3, || {
        let mut n = 0;
        walk(&root, &opt, |_| {
            n += 1;
            Ok(Control::Continue)
        })
        .unwrap();
        n
    });
    eprintln!("walk only:                 {:>7.1} ms ({n} entries)", t.as_secs_f64() * 1e3);

    let mut index = None;
    for threads in [1, 2, 4, 8] {
        let so = ScanOptions { threads, ..ScanOptions::default() };
        let (t, s) = best(3, || scan(&root, &opt, None, &so).unwrap());
        eprintln!("scan, no index, {threads} thread(s): {:>7.1} ms (hashed {})", t.as_secs_f64() * 1e3, s.hashed);
        index = Some(s.index);
    }
    let index = index.unwrap();
    let so = ScanOptions::default();
    let (t, s) = best(3, || scan(&root, &opt, Some(&index), &so).unwrap());
    eprintln!("scan, unchanged index:     {:>7.1} ms (hashed {}, reused {})", t.as_secs_f64() * 1e3, s.hashed, s.reused);

    std::fs::write(root.join("d7/e7/f7.txt"), b"changed").unwrap();
    let (t, s) = best(3, || scan(&root, &opt, Some(&index), &so).unwrap());
    eprintln!("scan, one file changed:    {:>7.1} ms (hashed {}, reused {})", t.as_secs_f64() * 1e3, s.hashed, s.reused);

    let t = Instant::now();
    s.index.save(&tmp.0).unwrap();
    eprintln!("index save:                {:>7.1} ms", t.elapsed().as_secs_f64() * 1e3);
    let t = Instant::now();
    let loaded = kiri_forge::context::StatIndex::load(&tmp.0, &s.root).unwrap();
    eprintln!("index load:                {:>7.1} ms ({} entries)", t.elapsed().as_secs_f64() * 1e3, loaded.entries.len());
}
