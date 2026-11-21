//! The small local implementation of the builder's three plug-in points,
//! for the core's tests: layers as tar files in a folder, base images from
//! an OCI image layout, and steps either scripted or run as plain local
//! processes. It is the seed of the standalone builder, so it keeps the
//! contracts of `kiri_forge::ports` wherever it can and says where it can't.

// Each test binary uses its own part of this.
#![allow(dead_code)]

pub mod oci;
pub mod runner;
pub mod store;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// A folder under cargo's per-target temp folder, removed on drop.
#[derive(Debug)]
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(label: &str) -> TempDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("kiri-forge-{label}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("temp dir");
        TempDir(p)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// For a test that needs root (owners): true when it should run here, as
/// root; otherwise reruns `test` of this binary as root of a user namespace
/// with the user's subordinate ids and returns false (the rerun's result
/// is asserted; if no namespace can be made, the test does not run).
pub fn as_root(test: &str) -> bool {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    if std::env::var_os("KIRI_COPY_USERNS").is_some() {
        return false;
    }
    let user = std::env::var("USER").unwrap_or_default();
    let range = |file: &str| -> Option<(u64, u64)> {
        std::fs::read_to_string(file).ok()?.lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() == 3 && f[0] == user).then(|| Some((f[1].parse().ok()?, f[2].parse().ok()?))).flatten()
        })
    };
    let (Some((us, uc)), Some((gs, gc))) = (range("/etc/subuid"), range("/etc/subgid")) else { return false };
    let out = std::process::Command::new("unshare")
        .args(["--map-root-user", &format!("--map-users=1:{us}:{uc}"), &format!("--map-groups=1:{gs}:{gc}")])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env("KIRI_COPY_USERNS", "1")
        .output();
    let Ok(out) = out else { return false };
    let stdout = String::from_utf8_lossy(&out.stdout);
    print!("{stdout}");
    eprint!("{}", String::from_utf8_lossy(&out.stderr));
    if stdout.contains("running 1 test") {
        assert!(out.status.success(), "{test} failed inside the user namespace");
    }
    false
}
