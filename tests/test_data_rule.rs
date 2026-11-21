//! The rule that finds the builder test data (`tests/support/test_data.rs`):
//! `KIRI_TEST_DATA` first, then the repository's cache, else absent; absent
//! is a skip, or a failure when the data is required.

#[path = "support/test_data.rs"]
mod test_data;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use test_data::{Found, SKIP_LINE, resolve};

/// A fresh folder under the system temp folder; removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!("kiri-test-data-rule-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Scratch(p)
    }

    /// A folder here that holds the data's shape.
    fn data(&self, name: &str) -> PathBuf {
        let d = self.0.join(name);
        std::fs::create_dir_all(d.join("golden/vectors")).unwrap();
        std::fs::create_dir_all(d.join("wire/vectors")).unwrap();
        d
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_environment_comes_first() {
    let s = Scratch::new();
    let (env, cache) = (s.data("env"), s.data("cache"));
    assert_eq!(resolve(Some(&env), &cache, false), Ok(Found::At(env.clone())));
    assert_eq!(resolve(Some(&env), &cache, true), Ok(Found::At(env)));
}

#[test]
fn the_cache_is_used_without_the_environment() {
    let s = Scratch::new();
    let cache = s.data("cache");
    assert_eq!(resolve(None, &cache, true), Ok(Found::At(cache.clone())));
    // an empty KIRI_TEST_DATA is the same as none
    assert_eq!(resolve(Some(Path::new("")), &cache, false), Ok(Found::At(cache)));
}

#[test]
fn absent_data_skips_unless_required() {
    let s = Scratch::new();
    let cache = s.0.join("data-cache");
    assert_eq!(resolve(None, &cache, false), Ok(Found::Absent));
    let err = resolve(None, &cache, true).unwrap_err();
    assert!(err.contains("KIRI_TEST_DATA_REQUIRED=1") && err.contains("scripts/fetch-test-data.sh"), "{err}");
    assert!(SKIP_LINE.starts_with("SKIPPED: ") && SKIP_LINE.contains("scripts/fetch-test-data.sh"));
}

#[test]
fn a_cache_with_only_half_the_data_is_absent() {
    let s = Scratch::new();
    let cache = s.0.join("data-cache");
    std::fs::create_dir_all(cache.join("golden/vectors")).unwrap();
    assert_eq!(resolve(None, &cache, false), Ok(Found::Absent));
}

#[test]
fn a_wrong_environment_value_fails_even_when_not_required() {
    let s = Scratch::new();
    let cache = s.data("cache");
    let wrong = s.0.join("nothing-here");
    let err = resolve(Some(&wrong), &cache, false).unwrap_err();
    assert!(err.contains("KIRI_TEST_DATA=") && err.contains("nothing-here"), "{err}");
}
