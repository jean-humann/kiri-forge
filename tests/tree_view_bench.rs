//! Time and memory of a stage root held as a manifest (`copy::Tree`) for
//! a big base image, against unpacking it into a folder (the old default
//! `root_view`). Not a check: run by hand on an idle machine with the
//! image's uncompressed layer tars, bottom first:
//! `KIRI_TREE_BENCH_LAYERS="l1.tar l2.tar ..." cargo test --profile fast -j 2 -p kiri-forge --test tree_view_bench -- --ignored --nocapture`.

mod common;

use std::io::Write as _;
use std::time::Instant;

use kiri_forge::copy::{Tree, TreeKind};

fn rss_kib(field: &str) -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines().find(|l| l.starts_with(field)).and_then(|l| l.split_whitespace().nth(1)).and_then(|n| n.parse().ok()).unwrap_or(0)
}

#[test]
#[ignore]
fn tree_view_of_a_big_base() {
    let Ok(list) = std::env::var("KIRI_TREE_BENCH_LAYERS") else {
        println!("KIRI_TREE_BENCH_LAYERS not set");
        return;
    };
    let layers: Vec<&str> = list.split_whitespace().collect();
    let bytes: u64 = layers.iter().map(|l| std::fs::metadata(l).unwrap().len()).sum();
    let work = common::TempDir::new("tree-bench");
    let before = rss_kib("VmRSS:");
    let t = Instant::now();
    let tree = Tree::new(&work.0);
    for l in &layers {
        let mut f = std::fs::File::open(l).unwrap();
        tree.apply_layer(&mut |w| std::io::copy(&mut f, w).map(|_| ())).unwrap();
    }
    let took = t.elapsed();
    let after = rss_kib("VmRSS:");
    let entries = tree.entries();
    let files = entries.iter().filter(|e| matches!(e.kind, TreeKind::File(_))).count();
    println!("tree: {} layers, {:.2} GB of tar, {} entries ({files} files) in {:.2}s, RSS +{} MiB", layers.len(), bytes as f64 / 1e9, entries.len(), took.as_secs_f64(), after.saturating_sub(before) / 1024);
    drop(entries);
    drop(tree);

    // The same layers read in place, headers only (a store that keeps
    // uncompressed layer files).
    let before = rss_kib("VmRSS:");
    let t = Instant::now();
    let tree = Tree::new(&work.0);
    for l in &layers {
        tree.apply_layer_file(std::path::Path::new(l)).unwrap();
    }
    let took = t.elapsed();
    let after = rss_kib("VmRSS:");
    println!("tree in place: {} entries in {:.2}s, RSS +{} MiB", tree.entries().len(), took.as_secs_f64(), after.saturating_sub(before) / 1024);
    drop(tree);

    // The old default: every layer unpacked into one folder.
    let dir = work.0.join("unpacked");
    std::fs::create_dir_all(&dir).unwrap();
    let t = Instant::now();
    for l in &layers {
        let f = std::fs::File::open(l).unwrap();
        kiri_forge::ports::apply_layer(&dir, f).unwrap();
    }
    println!("folder: unpacked in {:.2}s", t.elapsed().as_secs_f64());
    std::io::stdout().flush().unwrap();
}
