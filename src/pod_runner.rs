//! In-container `StepRunner` for ephemeral, locked-down Linux build pods
//! (Kubernetes Pod Security `baseline`, `seccompProfile: RuntimeDefault`,
//! `allowPrivilegeEscalation: false`, no `CAP_SYS_ADMIN`).
//!
//! Unlike [`crate::sandbox`], which creates nested Linux namespaces and calls
//! `mount(2)` / `pivot_root(2)`, this runner relies on the surrounding
//! disposable container as the isolation boundary (the same execution model as
//! Kaniko): it materializes the active stage's layers directly onto the
//! container's root filesystem (preserving kernel/pod mounts and builder
//! state), runs each `RUN` step as a child process with dropped capabilities
//! and the image's `USER`/`WORKDIR`, and diffs the filesystem into an OCI
//! layer tar.
//!
//! Because it mutates `/`, this runner is strictly opt-in: callers must pass
//! `--in-container`, set `KIRI_FORGE_IN_CONTAINER=1`, and run inside an
//! isolated Linux container. It never activates automatically.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::atomic::Ordering;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use sha2::{Digest as _, Sha256};

use crate::layertar::{self, Entry, Kind};
#[cfg(target_os = "linux")]
use crate::ports::{Removals, Ulimit, WritableFolder};
use crate::ports::{
    Digest, Error, LayerId, LayerStore, MountKind, Network, Platform, StepOutcome,
    StepRequest, StepRunner, Stream,
};
use crate::standalone::LocalStore;

const PREBUILT_TAR: &str = ".prebuilt.tar";
const PREBUILT_DIFF_ID: &str = ".prebuilt.diff_id";
#[cfg(target_os = "linux")]
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Standard Docker/BuildKit capability keep-list (identical to `sandbox.rs`).
/// `CAP_SYS_ADMIN` is intentionally excluded.
#[cfg(target_os = "linux")]
const KEEP_CAPS: [u32; 14] = [
    0,  // CAP_CHOWN
    1,  // CAP_DAC_OVERRIDE
    3,  // CAP_FOWNER
    4,  // CAP_FSETID
    5,  // CAP_KILL
    6,  // CAP_SETGID
    7,  // CAP_SETUID
    8,  // CAP_SETPCAP
    10, // CAP_NET_BIND_SERVICE
    13, // CAP_NET_RAW
    18, // CAP_SYS_CHROOT
    27, // CAP_MKNOD
    29, // CAP_AUDIT_WRITE
    31, // CAP_SETFCAP
];
#[cfg(target_os = "linux")]
const LAST_CAP: u32 = 40;

/// Normalized relative paths (no leading or trailing `/`) that must never be
/// overwritten, deleted, or included in generated image layers.
#[derive(Debug, Clone, Default)]
pub struct ProtectedPaths {
    entries: BTreeSet<String>,
}

impl ProtectedPaths {
    /// Core kernel and runtime paths that always stay untouched inside a pod.
    pub fn container_defaults() -> Self {
        let mut p = ProtectedPaths::default();
        for rel in [
            "proc",
            "sys",
            "dev",
            "etc/resolv.conf",
            "etc/hosts",
            "etc/hostname",
            "etc/mtab",
        ] {
            p.insert_rel(rel);
        }
        p
    }

    /// Adds a relative or absolute path under `root` to the protected set.
    pub fn insert_path(&mut self, root: &Path, path: &Path) {
        let rel = match path.strip_prefix(root) {
            Ok(r) => r,
            Err(_) if path.is_absolute() => return,
            Err(_) => path,
        };
        if let Some(norm) = normalize_rel_path(rel) {
            self.insert_rel(&norm);
        }
    }

    /// Adds an already-relative path (`"workspace"`, `"var/lib/kiri-forge"`).
    pub fn insert_rel(&mut self, rel: &str) {
        let trimmed = rel.trim_matches('/');
        if !trimmed.is_empty() {
            self.entries.insert(trimmed.to_owned());
        }
    }

    /// Parses Linux `/proc/self/mountinfo` and protects every non-root mount point.
    pub fn add_mountinfo(&mut self, mountinfo: &str) {
        for line in mountinfo.lines() {
            let Some(raw_mp) = line.split(' ').nth(4) else {
                continue;
            };
            let mp = unescape_mountinfo(raw_mp);
            let trimmed = mp.trim_matches('/');
            if !trimmed.is_empty() {
                self.entries.insert(trimmed.to_owned());
            }
        }
    }

    /// True when `rel` is itself protected or lies beneath a protected prefix.
    pub fn is_protected(&self, rel: &str) -> bool {
        let rel = rel.trim_matches('/');
        if rel.is_empty() {
            return false;
        }
        if self.entries.contains(rel) {
            return true;
        }
        for prot in &self.entries {
            if let Some(rest) = rel.strip_prefix(prot.as_str())
                && rest.starts_with('/')
            {
                return true;
            }
        }
        false
    }

    /// True when `rel` is a strict ancestor directory of at least one protected path
    /// (for example `"etc"` when `"etc/resolv.conf"` is protected).
    pub fn is_ancestor_of_protected(&self, rel: &str) -> bool {
        let rel = rel.trim_matches('/');
        if rel.is_empty() {
            return !self.entries.is_empty();
        }
        let prefix = format!("{rel}/");
        self.entries.iter().any(|p| p.starts_with(&prefix))
    }
}

fn unescape_mountinfo(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4].iter().all(|b| matches!(b, b'0'..=b'7'))
        {
            let val = ((bytes[i + 1] - b'0') << 6)
                | ((bytes[i + 2] - b'0') << 3)
                | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn normalize_rel_path(path: &Path) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(n) => parts.push(n.to_string_lossy().into_owned()),
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                parts.pop();
            }
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// Checks whether the current process is running inside a Linux container
/// environment, preventing accidental invocation of `--in-container` on a host.
#[cfg(target_os = "linux")]
pub fn is_running_in_container() -> bool {
    if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
        return true;
    }
    if std::env::var_os("KUBERNETES_SERVICE_HOST").is_some_and(|v| !v.is_empty()) {
        return true;
    }
    if let Ok(cg) = fs::read_to_string("/proc/1/cgroup")
        && (cg.contains("kubepods")
            || cg.contains("docker")
            || cg.contains("containerd")
            || cg.contains("crio")
            || cg.contains("libpod"))
    {
        return true;
    }
    if let Ok(mi) = fs::read_to_string("/proc/self/mountinfo") {
        for line in mi.lines() {
            let fields: Vec<&str> = line.split(' ').collect();
            if fields.get(4) == Some(&"/")
                && let Some(sep) = fields.iter().position(|f| *f == "-")
                && let Some(fstype) = fields.get(sep + 1)
                && matches!(*fstype, "overlay" | "overlayfs")
            {
                return true;
            }
        }
    }
    false
}

/// Validates that `--in-container` was explicitly authorized and is executing
/// inside a Linux container.
pub fn verify_in_container_guard() -> Result<(), Error> {
    #[cfg(not(target_os = "linux"))]
    {
        Err(Error::Refused(
            "--in-container is only supported on Linux containers".into(),
        ))
    }
    #[cfg(target_os = "linux")]
    {
        let opted_in = matches!(
            std::env::var("KIRI_FORGE_IN_CONTAINER").as_deref(),
            Ok("1" | "true" | "TRUE")
        );
        if !opted_in {
            return Err(Error::Refused(
                "--in-container mutates / inside a disposable build pod and requires KIRI_FORGE_IN_CONTAINER=1".into(),
            ));
        }
        if !is_running_in_container() {
            return Err(Error::Refused(
                "--in-container refused: process does not appear to run inside a container (refusing to mutate host /)".into(),
            ));
        }
        Ok(())
    }
}

/// Prevents non-privileged child processes from attaching to or reading memory of
/// the builder process (`PR_SET_DUMPABLE=0`), protecting in-memory registry credentials.
pub fn harden_builder_process() {
    #[cfg(target_os = "linux")]
    // SAFETY: plain prctl flag with no pointer arguments.
    unsafe {
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

#[derive(Debug, Default)]
struct RootfsState {
    applied_layers: Option<Vec<LayerId>>,
}

/// Runs Dockerfile `RUN` steps directly inside the disposable pod container's
/// root filesystem, without `unshare(2)`, `mount(2)`, `pivot_root(2)`, or
/// `CAP_SYS_ADMIN`.
#[derive(Debug)]
pub struct InContainerStepRunner {
    root: PathBuf,
    work: PathBuf,
    store: Arc<LocalStore>,
    protected: ProtectedPaths,
    state: Mutex<RootfsState>,
    step_n: AtomicU64,
}

impl InContainerStepRunner {
    /// Creates an in-container runner targeting `/` and automatically protecting
    /// kernel paths, all active mount points in `/proc/self/mountinfo`, and `extra_protected`.
    pub fn new(
        work: PathBuf,
        store: Arc<LocalStore>,
        extra_protected: &[PathBuf],
    ) -> Result<Self, Error> {
        verify_in_container_guard()?;
        let root = PathBuf::from("/");
        let mut protected = ProtectedPaths::container_defaults();
        if let Ok(mi) = fs::read_to_string("/proc/self/mountinfo") {
            protected.add_mountinfo(&mi);
        }
        protected.insert_path(&root, &work);
        protected.insert_path(&root, store.root_path());
        if let Some(parent) = store.root_path().parent()
            && parent != Path::new("/")
        {
            protected.insert_path(&root, parent);
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
            && dir != Path::new("/")
            && dir != Path::new("/usr/bin")
            && dir != Path::new("/usr/local/bin")
            && dir != Path::new("/bin")
        {
            protected.insert_path(&root, dir);
        }
        for p in extra_protected {
            protected.insert_path(&root, p);
        }
        Ok(InContainerStepRunner {
            root,
            work,
            store,
            protected,
            state: Mutex::new(RootfsState::default()),
            step_n: AtomicU64::new(0),
        })
    }

    /// Creates a runner bound to a custom `root` directory (for hermetic tests).
    #[doc(hidden)]
    pub fn new_for_root(
        root: PathBuf,
        work: PathBuf,
        store: Arc<LocalStore>,
        protected: ProtectedPaths,
    ) -> Self {
        InContainerStepRunner {
            root,
            work,
            store,
            protected,
            state: Mutex::new(RootfsState::default()),
            step_n: AtomicU64::new(0),
        }
    }

    fn sync_rootfs_to_layers(
        &self,
        state: &mut RootfsState,
        target_layers: &[LayerId],
    ) -> Result<(), Error> {
        let delta_start = match &state.applied_layers {
            Some(cur) if target_layers.starts_with(cur.as_slice()) => cur.len(),
            _ => {
                wipe_non_protected(&self.root, "", &self.protected)?;
                0
            }
        };
        for layer_id in &target_layers[delta_start..] {
            apply_layer_from_store(&self.store, layer_id, &self.root, &self.protected)?;
        }
        state.applied_layers = Some(target_layers.to_vec());
        Ok(())
    }
}

impl StepRunner for InContainerStepRunner {
    fn run(
        &self,
        step: StepRequest,
        output: &mut dyn FnMut(Stream, &[u8]),
    ) -> Result<StepOutcome, Error> {
        if step.argv.is_empty() {
            return Err(Error::Refused("empty step argv".into()));
        }
        if step.insecure {
            return Err(Error::Refused(
                "RUN --security=insecure is not permitted in --in-container mode".into(),
            ));
        }
        if step.network == Network::None {
            return Err(Error::Unsupported(
                "RUN --network=none requires Linux network namespaces (unavailable in --in-container mode)".into(),
            ));
        }

        // Validate mounts up front before mutating rootfs.
        for m in &step.mounts {
            match &m.kind {
                MountKind::Secret { .. } | MountKind::Tmpfs | MountKind::TmpfsSized { .. } => {}
                MountKind::Bind { .. } | MountKind::HostBind { .. } => {
                    return Err(Error::Unsupported(
                        "RUN --mount=type=bind requires mount namespaces (unavailable in --in-container mode)".into(),
                    ));
                }
                MountKind::Cache { .. } | MountKind::CacheFolder { .. } => {
                    return Err(Error::Unsupported(
                        "RUN --mount=type=cache requires mount namespaces (unavailable in --in-container mode)".into(),
                    ));
                }
                MountKind::SshAgent { .. } => {
                    return Err(Error::Unsupported(
                        "RUN --mount=type=ssh requires mount namespaces (unavailable in --in-container mode)".into(),
                    ));
                }
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = output;
            Err(Error::Refused(
                "--in-container step execution is only supported on Linux".into(),
            ))
        }

        #[cfg(target_os = "linux")]
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            self.sync_rootfs_to_layers(&mut state, &step.root_layers)?;

            let mut step_protected = self.protected.clone();
            let staged_guard = stage_ephemeral_mounts(&self.root, &step.mounts, &mut step_protected)?;

            let mut before = BTreeMap::new();
            snapshot_tree(&self.root, "", &step_protected, &mut before)?;

            let (exit_code, failure) = exec_in_container_step(&step, output)?;
            drop(staged_guard);

            if step.cancel.is_cancelled() {
                state.applied_layers = None;
                return Ok(StepOutcome {
                    exit_code: 137,
                    changes: None,
                    failure: None,
                });
            }
            if exit_code != 0 || failure.is_some() {
                // Failed RUN may have partially mutated `/`; force a clean reset on next step.
                state.applied_layers = None;
                return Ok(StepOutcome {
                    exit_code: if exit_code == 0 { 1 } else { exit_code },
                    changes: None,
                    failure,
                });
            }

            let mut after = BTreeMap::new();
            snapshot_tree(&self.root, "", &step_protected, &mut after)?;

            let n = self.step_n.fetch_add(1, Ordering::Relaxed);
            fs::create_dir_all(&self.work)?;
            let out_dir = self
                .work
                .join(format!("pod-step-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&out_dir);
            fs::create_dir_all(&out_dir)?;
            let tar_path = out_dir.join(PREBUILT_TAR);
            let diff_path = out_dir.join(PREBUILT_DIFF_ID);

            let diff_id = write_diff_tar(&self.root, &before, &after, &tar_path)?;
            fs::write(&diff_path, diff_id.as_str())?;

            // Record the exact LayerId that `LocalStore::take_step_layer_mode` will assign
            // so the next step in this stage skips re-extracting `/`.
            if let Some(ref mut applied) = state.applied_layers {
                applied.push(LayerId(diff_id.to_string()));
            }

            Ok(StepOutcome {
                exit_code: 0,
                changes: Some(WritableFolder {
                    path: out_dir,
                    removals: Removals::Overlay,
                }),
                failure: None,
            })
        }
    }

    fn platforms(&self) -> Vec<Platform> {
        Vec::new()
    }
}

// ---- Ephemeral secret / tmpfs mount staging (no mount(2) syscall) ----

#[cfg(target_os = "linux")]
struct StagedMountsGuard {
    files: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
}

#[cfg(target_os = "linux")]
impl Drop for StagedMountsGuard {
    fn drop(&mut self) {
        for f in self.files.drain(..) {
            if let Ok(meta) = fs::symlink_metadata(&f)
                && meta.is_file()
            {
                let len = meta.len() as usize;
                if let Ok(mut file) = OpenOptions::new().write(true).open(&f) {
                    let zeros = vec![0u8; len.min(64 << 10)];
                    let mut left = len;
                    while left > 0 {
                        let chunk = left.min(zeros.len());
                        if file.write_all(&zeros[..chunk]).is_err() {
                            break;
                        }
                        left -= chunk;
                    }
                    let _ = file.sync_data();
                }
            }
            let _ = fs::remove_file(&f);
        }
        // Remove deepest directories first.
        for d in self.dirs.drain(..).rev() {
            let _ = fs::remove_dir_all(&d);
        }
    }
}

#[cfg(target_os = "linux")]
fn stage_ephemeral_mounts(
    root: &Path,
    mounts: &[crate::ports::Mount],
    protected: &mut ProtectedPaths,
) -> Result<StagedMountsGuard, Error> {
    let mut guard = StagedMountsGuard {
        files: Vec::new(),
        dirs: Vec::new(),
    };
    for m in mounts {
        let Some(rel) = normalize_rel_path(Path::new(&m.target)) else {
            return Err(Error::Refused(format!(
                "invalid mount target {:?}",
                m.target
            )));
        };
        if protected.is_protected(&rel) {
            return Err(Error::Refused(format!(
                "mount target {:?} overlaps a protected pod path",
                m.target
            )));
        }
        let target_path = root.join(&rel);
        match &m.kind {
            MountKind::Secret {
                data,
                uid,
                gid,
                mode,
            } => {
                if target_path.symlink_metadata().is_ok() {
                    return Err(Error::Refused(format!(
                        "secret mount target {:?} already exists in container rootfs",
                        m.target
                    )));
                }
                if let Some(parent) = target_path.parent() {
                    create_missing_dirs_tracking(parent, &mut guard.dirs)?;
                }
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&target_path)?;
                f.write_all(&data.0)?;
                drop(f);
                lchown_best_effort(&target_path, *uid, *gid);
                fs::set_permissions(&target_path, fs::Permissions::from_mode(*mode & 0o7777))?;
                guard.files.push(target_path);
                protected.insert_rel(&rel);
            }
            MountKind::Tmpfs | MountKind::TmpfsSized { .. } => {
                if target_path.symlink_metadata().is_ok() {
                    return Err(Error::Refused(format!(
                        "tmpfs mount target {:?} already exists in container rootfs",
                        m.target
                    )));
                }
                create_missing_dirs_tracking(&target_path, &mut guard.dirs)?;
                fs::set_permissions(&target_path, fs::Permissions::from_mode(0o1777))?;
                protected.insert_rel(&rel);
            }
            _ => {}
        }
    }
    Ok(guard)
}

#[cfg(target_os = "linux")]
fn create_missing_dirs_tracking(path: &Path, created: &mut Vec<PathBuf>) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = path;
    while !cur.exists() {
        missing.push(cur.to_path_buf());
        let Some(p) = cur.parent() else {
            break;
        };
        cur = p;
    }
    for d in missing.into_iter().rev() {
        fs::create_dir(&d)?;
        created.push(d);
    }
    Ok(())
}

// ---- Rootfs cleanup & confined layer extraction ----

fn wipe_non_protected(root: &Path, rel: &str, protected: &ProtectedPaths) -> io::Result<()> {
    let dir = if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    let rd = match fs::read_dir(&dir) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in rd {
        let entry = entry?;
        let name = entry.file_name();
        let child_rel = if rel.is_empty() {
            name.to_string_lossy().into_owned()
        } else {
            format!("{rel}/{}", name.to_string_lossy())
        };
        if protected.is_protected(&child_rel) {
            continue;
        }
        let child_path = entry.path();
        if protected.is_ancestor_of_protected(&child_rel) {
            if child_path.symlink_metadata().is_ok_and(|m| m.is_dir()) {
                wipe_non_protected(root, &child_rel, protected)?;
            }
            continue;
        }
        remove_entry_recursive(&child_path)?;
    }
    Ok(())
}

fn remove_entry_recursive(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.is_dir() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
        if let Ok(rd) = fs::read_dir(path) {
            for e in rd.flatten() {
                let _ = remove_entry_recursive(&e.path());
            }
        }
        let _ = fs::remove_dir(path);
    } else {
        let _ = fs::remove_file(path);
    }
    Ok(())
}

struct DeferredDirMeta {
    path: PathBuf,
    uid: u32,
    gid: u32,
    mode: u32,
    mtime: i64,
}

fn apply_layer_from_store(
    store: &LocalStore,
    layer_id: &LayerId,
    root: &Path,
    protected: &ProtectedPaths,
) -> Result<(), Error> {
    if let Some(tar_path) = store.layer_file(layer_id) {
        let file = File::open(&tar_path)?;
        return apply_tar_reader(file, root, protected);
    }
    let mut buf = Vec::new();
    store.read_layer(layer_id, &mut buf)?;
    apply_tar_reader(io::Cursor::new(buf), root, protected)
}

/// Applies an uncompressed OCI layer tar onto `root`, respecting `protected`,
/// OCI whiteouts (`.wh.*` and `.wh..wh..opq`), and confined symlink traversal
/// (for Debian/Ubuntu usrmerge layouts such as `/bin -> usr/bin`).
pub fn apply_tar_reader<R: Read>(
    reader: R,
    root: &Path,
    protected: &ProtectedPaths,
) -> Result<(), Error> {
    let mut archive = tar::Archive::new(reader);
    let mut deferred_dirs: Vec<DeferredDirMeta> = Vec::new();

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let raw_path = entry.path()?.into_owned();
        let Some(rel) = clean_tar_rel_path(&raw_path)? else {
            continue;
        };
        let (parent_rel, base_name) = match rel.rsplit_once('/') {
            Some((p, b)) => (p, b),
            None => ("", rel.as_str()),
        };

        // OCI opaque directory whiteout: remove all non-protected children.
        if base_name == ".wh..wh..opq" {
            if let Some(pr) = resolve_parent_in_root(root, parent_rel, false)?
                && !protected.is_protected(&pr)
            {
                wipe_non_protected(root, &pr, protected)?;
            }
            continue;
        }

        // OCI single-entry whiteout: `.wh.<name>`.
        if let Some(target_name) = base_name.strip_prefix(".wh.") {
            let Some(parent_resolved) = resolve_parent_in_root(root, parent_rel, false)? else {
                continue;
            };
            let target_rel = if parent_resolved.is_empty() {
                target_name.to_owned()
            } else {
                format!("{parent_resolved}/{target_name}")
            };
            if protected.is_protected(&target_rel) || protected.is_ancestor_of_protected(&target_rel)
            {
                continue;
            }
            remove_entry_recursive(&root.join(&target_rel))?;
            continue;
        }

        let Some(parent_resolved) = resolve_parent_in_root(root, parent_rel, true)? else {
            continue;
        };
        let target_rel = if parent_resolved.is_empty() {
            base_name.to_owned()
        } else {
            format!("{parent_resolved}/{base_name}")
        };
        if protected.is_protected(&target_rel) {
            continue;
        }

        let dst = root.join(&target_rel);
        let hdr = entry.header();
        let etype = hdr.entry_type();
        let mode = hdr.mode().unwrap_or(0o644) & 0o7777;
        let uid = hdr.uid().unwrap_or(0) as u32;
        let gid = hdr.gid().unwrap_or(0) as u32;
        let mtime = hdr.mtime().unwrap_or(0) as i64;

        match etype {
            tar::EntryType::Directory => {
                match fs::symlink_metadata(&dst) {
                    Ok(m) if m.is_dir() => {}
                    Ok(m) if m.file_type().is_symlink() => {
                        // Preserve usrmerge directory symlinks (e.g. `bin -> usr/bin`).
                        if fs::metadata(&dst).is_ok_and(|t| t.is_dir()) {
                            continue;
                        }
                        if !protected.is_ancestor_of_protected(&target_rel) {
                            remove_entry_recursive(&dst)?;
                            fs::create_dir(&dst)?;
                        }
                    }
                    Ok(_) => {
                        if !protected.is_ancestor_of_protected(&target_rel) {
                            remove_entry_recursive(&dst)?;
                            fs::create_dir(&dst)?;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        fs::create_dir(&dst)?;
                    }
                    Err(e) => return Err(e.into()),
                }
                // Temporarily ensure owner rwx so child entries can be extracted.
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(mode | 0o700));
                deferred_dirs.push(DeferredDirMeta {
                    path: dst,
                    uid,
                    gid,
                    mode,
                    mtime,
                });
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                if !protected.is_ancestor_of_protected(&target_rel) {
                    remove_entry_recursive(&dst)?;
                }
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(mode & 0o777)
                    .open(&dst)?;
                io::copy(&mut entry, &mut f)?;
                drop(f);
                lchown_best_effort(&dst, uid, gid);
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(mode));
                set_mtime_nofollow(&dst, mtime);
            }
            tar::EntryType::Symlink => {
                let Some(link_name) = entry.link_name()? else {
                    continue;
                };
                if !protected.is_ancestor_of_protected(&target_rel) {
                    remove_entry_recursive(&dst)?;
                    std::os::unix::fs::symlink(link_name.as_ref(), &dst)?;
                    lchown_best_effort(&dst, uid, gid);
                    set_mtime_nofollow(&dst, mtime);
                }
            }
            tar::EntryType::Link => {
                let Some(link_name) = entry.link_name()? else {
                    continue;
                };
                let Some(link_rel) = clean_tar_rel_path(link_name.as_ref())? else {
                    continue;
                };
                let src = resolve_existing_in_root(root, &link_rel)?;
                if !protected.is_ancestor_of_protected(&target_rel) {
                    remove_entry_recursive(&dst)?;
                    if fs::hard_link(&src, &dst).is_err() {
                        fs::copy(&src, &dst)?;
                        lchown_best_effort(&dst, uid, gid);
                        let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(mode));
                        set_mtime_nofollow(&dst, mtime);
                    }
                }
            }
            tar::EntryType::Fifo => {
                if !protected.is_ancestor_of_protected(&target_rel) {
                    remove_entry_recursive(&dst)?;
                    if let Ok(c) = std::ffi::CString::new(dst.as_os_str().as_bytes()) {
                        // SAFETY: valid CString path.
                        if unsafe { libc::mkfifo(c.as_ptr(), (mode & 0o7777) as libc::mode_t) } == 0
                        {
                            lchown_best_effort(&dst, uid, gid);
                            set_mtime_nofollow(&dst, mtime);
                        }
                    }
                }
            }
            tar::EntryType::Char | tar::EntryType::Block => {
                // Best-effort device creation (skipped if CAP_MKNOD is absent; `/dev` is protected).
                if let (Ok(Some(maj)), Ok(Some(min)), Ok(c)) = (
                    hdr.device_major(),
                    hdr.device_minor(),
                    std::ffi::CString::new(dst.as_os_str().as_bytes()),
                ) {
                    let kind_bit = if etype == tar::EntryType::Char {
                        libc::S_IFCHR
                    } else {
                        libc::S_IFBLK
                    };
                    if !protected.is_ancestor_of_protected(&target_rel) {
                        remove_entry_recursive(&dst)?;
                        // SAFETY: valid CString path.
                        if unsafe {
                            libc::mknod(
                                c.as_ptr(),
                                kind_bit | (mode & 0o7777) as libc::mode_t,
                                libc::makedev(maj as _, min as _),
                            )
                        } == 0
                        {
                            lchown_best_effort(&dst, uid, gid);
                            set_mtime_nofollow(&dst, mtime);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // Apply directory ownership, permissions, and mtimes bottom-up.
    for d in deferred_dirs.into_iter().rev() {
        lchown_best_effort(&d.path, d.uid, d.gid);
        let _ = fs::set_permissions(&d.path, fs::Permissions::from_mode(d.mode));
        set_mtime_nofollow(&d.path, d.mtime);
    }
    Ok(())
}

fn clean_tar_rel_path(raw: &Path) -> Result<Option<String>, Error> {
    let mut parts: Vec<String> = Vec::new();
    for c in raw.components() {
        match c {
            Component::Normal(n) => parts.push(n.to_string_lossy().into_owned()),
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                return Err(Error::Refused(format!(
                    "tar entry {:?} escapes rootfs via '..'",
                    raw
                )));
            }
        }
    }
    Ok((!parts.is_empty()).then(|| parts.join("/")))
}

/// Resolves a parent directory path strictly inside `root`, following symlinks
/// confined to `root` (matching chroot semantics) and optionally creating missing
/// intermediate directories.
fn resolve_parent_in_root(
    root: &Path,
    rel: &str,
    create_missing: bool,
) -> io::Result<Option<String>> {
    if rel.is_empty() {
        return Ok(Some(String::new()));
    }
    let mut todo: VecDeque<OsString> = Path::new(rel)
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_owned()),
            Component::ParentDir => Some(OsString::from("..")),
            _ => None,
        })
        .collect();
    let mut stack: Vec<OsString> = Vec::new();
    let mut hops = 0u32;

    while let Some(part) = todo.pop_front() {
        if part == ".." {
            stack.pop();
            continue;
        }
        let mut cur = root.to_path_buf();
        for s in &stack {
            cur.push(s);
        }
        cur.push(&part);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                hops += 1;
                if hops > 40 {
                    return Err(io::Error::from_raw_os_error(libc::ELOOP));
                }
                let link_target = fs::read_link(&cur)?;
                if link_target.is_absolute() {
                    stack.clear();
                }
                let extra: Vec<OsString> = link_target
                    .components()
                    .filter_map(|c| match c {
                        Component::Normal(n) => Some(n.to_owned()),
                        Component::ParentDir => Some(OsString::from("..")),
                        _ => None,
                    })
                    .collect();
                for comp in extra.into_iter().rev() {
                    todo.push_front(comp);
                }
            }
            Ok(m) if m.is_dir() => stack.push(part),
            Ok(_) => {
                if !create_missing {
                    return Ok(None);
                }
                remove_entry_recursive(&cur)?;
                fs::create_dir(&cur)?;
                stack.push(part);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !create_missing {
                    return Ok(None);
                }
                fs::create_dir(&cur)?;
                stack.push(part);
            }
            Err(e) => return Err(e),
        }
    }

    Ok(Some(
        stack
            .iter()
            .map(|s| s.to_string_lossy())
            .collect::<Vec<_>>()
            .join("/"),
    ))
}

fn resolve_existing_in_root(root: &Path, rel: &str) -> io::Result<PathBuf> {
    let (parent_rel, leaf) = match rel.rsplit_once('/') {
        Some((p, l)) => (p, l),
        None => ("", rel),
    };
    let Some(parent_resolved) = resolve_parent_in_root(root, parent_rel, false)? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("hardlink target {rel:?} not found"),
        ));
    };
    let mut dst = root.to_path_buf();
    if !parent_resolved.is_empty() {
        dst.push(&parent_resolved);
    }
    dst.push(leaf);
    Ok(dst)
}

// ---- Snapshot & direct diff-to-tar writer ----

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SnapEntry {
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ino: u64,
    dev: u64,
    link: String,
}

pub(crate) fn snapshot_tree(
    root: &Path,
    rel: &str,
    protected: &ProtectedPaths,
    out: &mut BTreeMap<String, SnapEntry>,
) -> io::Result<()> {
    let cur = if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    let rd = match fs::read_dir(&cur) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for e in rd {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        let path = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        if protected.is_protected(&path) {
            continue;
        }
        let m = match e.path().symlink_metadata() {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let link = if m.file_type().is_symlink() {
            fs::read_link(e.path())
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default()
        } else {
            String::new()
        };
        out.insert(
            path.clone(),
            SnapEntry {
                mode: m.mode(),
                uid: m.uid(),
                gid: m.gid(),
                size: m.len(),
                mtime: m.mtime(),
                mtime_nsec: m.mtime_nsec(),
                ino: m.ino(),
                dev: m.dev(),
                link,
            },
        );
        if m.is_dir() {
            snapshot_tree(root, &path, protected, out)?;
        }
    }
    Ok(())
}

enum DiffItem {
    Present { rel: String, full: PathBuf },
    Whiteout(String),
}

fn path_sort_key(rel: &str) -> Vec<Vec<u8>> {
    rel.split('/').map(|s| s.as_bytes().to_vec()).collect()
}

struct HashingWriter<W> {
    inner: W,
    hash: Sha256,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub(crate) fn write_diff_tar(
    root: &Path,
    before: &BTreeMap<String, SnapEntry>,
    after: &BTreeMap<String, SnapEntry>,
    tar_out: &Path,
) -> Result<Digest, Error> {
    let mut items: BTreeMap<Vec<Vec<u8>>, DiffItem> = BTreeMap::new();
    let mut added_or_modified_dirs: BTreeSet<String> = BTreeSet::new();

    for (path, st) in after {
        let unchanged = before.get(path).is_some_and(|old| {
            // POSIX file-type mask: S_IFMT (0o170000) / S_IFDIR (0o040000).
            if (st.mode & 0o170_000) == 0o040_000 {
                old.mode == st.mode && old.uid == st.uid && old.gid == st.gid
            } else {
                old == st
            }
        });
        if !unchanged {
            // Ensure parent directories exist in the layer when new entries appear inside them.
            let mut cur_parent = Path::new(path).parent();
            while let Some(p) = cur_parent.and_then(Path::to_str).filter(|s| !s.is_empty()) {
                if !added_or_modified_dirs.insert(p.to_owned()) {
                    break;
                }
                items
                    .entry(path_sort_key(p))
                    .or_insert_with(|| DiffItem::Present {
                        rel: p.to_owned(),
                        full: root.join(p),
                    });
                cur_parent = Path::new(p).parent();
            }
            items.insert(
                path_sort_key(path),
                DiffItem::Present {
                    rel: path.clone(),
                    full: root.join(path),
                },
            );
        }
    }

    let mut removed: Vec<String> = Vec::new();
    for path in before.keys().filter(|p| !after.contains_key(*p)) {
        if removed
            .iter()
            .any(|r| path.starts_with(&format!("{r}/")))
        {
            continue;
        }
        if let Some(parent) = Path::new(path)
            .parent()
            .and_then(Path::to_str)
            .filter(|s| !s.is_empty())
            && after.contains_key(parent)
        {
            items
                .entry(path_sort_key(parent))
                .or_insert_with(|| DiffItem::Present {
                    rel: parent.to_owned(),
                    full: root.join(parent),
                });
        }
        removed.push(path.clone());
    }
    for r in removed {
        items.insert(path_sort_key(&r), DiffItem::Whiteout(r));
    }

    let mut hw = HashingWriter {
        inner: BufWriter::new(File::create(tar_out)?),
        hash: Sha256::new(),
    };
    let mut head = Vec::with_capacity(3 * layertar::BLOCK);
    let mut seen_inodes: HashMap<(u64, u64), String> = HashMap::new();
    let zeros = [0u8; layertar::BLOCK];

    for item in items.values() {
        head.clear();
        match item {
            DiffItem::Whiteout(rel) => {
                let wh_name = match rel.rsplit_once('/') {
                    Some((dir, base)) => format!("{dir}/.wh.{base}"),
                    None => format!(".wh.{rel}"),
                };
                let entry = Entry::whiteout(wh_name.as_bytes());
                layertar::header(&mut head, &entry);
                hw.write_all(&head)?;
            }
            DiffItem::Present { rel, full } => {
                let meta = match fs::symlink_metadata(full) {
                    Ok(m) => m,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e.into()),
                };
                let ft = meta.file_type();
                let mode = meta.mode() & 0o7777;
                let uid = u64::from(meta.uid());
                let gid = u64::from(meta.gid());
                let mtime = meta.mtime();

                if ft.is_dir() {
                    let dir_name = format!("{rel}/");
                    let entry = Entry {
                        name: dir_name.as_bytes(),
                        kind: Kind::Dir,
                        link: b"",
                        mode,
                        uid,
                        gid,
                        size: 0,
                        mtime,
                        devmajor: 0,
                        devminor: 0,
                        records: &[],
                    };
                    layertar::header(&mut head, &entry);
                    hw.write_all(&head)?;
                } else if ft.is_symlink() {
                    let target = fs::read_link(full)?;
                    let entry = Entry {
                        name: rel.as_bytes(),
                        kind: Kind::Symlink,
                        link: target.as_os_str().as_bytes(),
                        mode,
                        uid,
                        gid,
                        size: 0,
                        mtime,
                        devmajor: 0,
                        devminor: 0,
                        records: &[],
                    };
                    layertar::header(&mut head, &entry);
                    hw.write_all(&head)?;
                } else if ft.is_file() {
                    let inode_key = (meta.dev(), meta.ino());
                    if meta.nlink() > 1
                        && let Some(first) = seen_inodes.get(&inode_key)
                    {
                        let entry = Entry {
                            name: rel.as_bytes(),
                            kind: Kind::HardLink,
                            link: first.as_bytes(),
                            mode,
                            uid,
                            gid,
                            size: 0,
                            mtime,
                            devmajor: 0,
                            devminor: 0,
                            records: &[],
                        };
                        layertar::header(&mut head, &entry);
                        hw.write_all(&head)?;
                        continue;
                    }
                    if meta.nlink() > 1 {
                        seen_inodes.insert(inode_key, rel.clone());
                    }
                    let size = meta.len();
                    let entry = Entry {
                        name: rel.as_bytes(),
                        kind: Kind::File,
                        link: b"",
                        mode,
                        uid,
                        gid,
                        size,
                        mtime,
                        devmajor: 0,
                        devminor: 0,
                        records: &[],
                    };
                    layertar::header(&mut head, &entry);
                    hw.write_all(&head)?;
                    let mut f = File::open(full)?;
                    let copied = io::copy(&mut f, &mut hw)?;
                    if copied != size {
                        return Err(Error::Mismatch(format!(
                            "file {rel} changed size while archiving ({copied} != {size})"
                        )));
                    }
                    let pad = layertar::padding(size);
                    if pad > 0 {
                        hw.write_all(&zeros[..pad])?;
                    }
                } else if ft.is_fifo() {
                    let entry = Entry {
                        name: rel.as_bytes(),
                        kind: Kind::Fifo,
                        link: b"",
                        mode,
                        uid,
                        gid,
                        size: 0,
                        mtime,
                        devmajor: 0,
                        devminor: 0,
                        records: &[],
                    };
                    layertar::header(&mut head, &entry);
                    hw.write_all(&head)?;
                }
            }
        }
    }

    hw.write_all(&layertar::END)?;
    hw.flush()?;
    Ok(Digest::from_hash(&hw.hash.finalize()))
}

// ---- Linux process execution (no unshare / mount / pivot_root) ----

#[cfg(target_os = "linux")]
fn exec_in_container_step(
    step: &StepRequest,
    output: &mut dyn FnMut(Stream, &[u8]),
) -> Result<(i32, Option<String>), Error> {
    use std::ffi::CString;
    use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
    use std::process::{Command, Stdio};
    use std::sync::{Condvar, mpsc};
    use std::time::Duration;

    let (uid, gid, groups) = resolve_user_in_root(&step.user).map_err(Error::Refused)?;

    let cwd = if step.workdir.is_empty() {
        "/".to_owned()
    } else {
        step.workdir.clone()
    };
    if !Path::new(&cwd).exists() {
        fs::create_dir_all(&cwd)?;
    }

    let mut env_pairs: Vec<(String, String)> = Vec::with_capacity(step.env.len() + 2);
    let mut has_path = false;
    let mut has_home = false;
    let mut path_val = DEFAULT_PATH.to_owned();
    for entry in &step.env {
        if let Some((k, v)) = entry.split_once('=') {
            if k == "PATH" {
                has_path = true;
                path_val = v.to_owned();
            } else if k == "HOME" {
                has_home = true;
            }
            env_pairs.push((k.to_owned(), v.to_owned()));
        }
    }
    if !has_path {
        env_pairs.push(("PATH".into(), DEFAULT_PATH.into()));
    }
    if !has_home {
        let home = lookup_home_for_uid(uid)
            .unwrap_or_else(|| if uid == 0 { "/root".into() } else { "/".into() });
        env_pairs.push(("HOME".into(), home));
    }

    let prog = &step.argv[0];
    let resolved_prog = find_in_path(prog, &path_val).ok_or_else(|| {
        Error::Refused(format!("exec: {prog:?}: executable file not found in $PATH"))
    })?;

    let ulimits = step.ulimits.clone();
    let cwd_c = CString::new(cwd.as_bytes())
        .map_err(|_| Error::Refused("workdir contains NUL byte".into()))?;

    let mut cmd = Command::new(&resolved_prog);
    cmd.arg0(prog)
        .args(&step.argv[1..])
        .env_clear()
        .envs(env_pairs)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // SAFETY: `pre_exec` runs in the forked child before `execve`, setting up
    // session, ulimits, capability bounding drops, user switch, and workdir.
    unsafe {
        cmd.pre_exec(move || {
            libc::setsid();
            apply_ulimits_best_effort(&ulimits);

            // Drop ambient and non-standard bounding capabilities.
            let _ = libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
                0,
                0,
                0,
            );
            let keep_mask = KEEP_CAPS.iter().fold(0u64, |m, &c| m | (1u64 << c));
            for cap in 0..=LAST_CAP {
                if keep_mask & (1u64 << cap) == 0 {
                    let _ = libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0);
                }
            }

            if uid != 0 || gid != 0 {
                if libc::setgroups(groups.len() as _, groups.as_ptr()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setgid(gid) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setuid(uid) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if libc::chdir(cwd_c.as_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn()?;
    let pid = child.id() as libc::pid_t;

    let cancel = step.cancel.clone();
    let done_pair: Arc<(Mutex<bool>, Condvar)> = Arc::new((Mutex::new(false), Condvar::new()));
    let done_k = Arc::clone(&done_pair);
    let killer = std::thread::Builder::new()
        .name("kiri-pod-cancel".into())
        .spawn(move || {
            let mut guard = done_k.0.lock().unwrap_or_else(|e| e.into_inner());
            while !*guard {
                if cancel.is_cancelled() {
                    // SAFETY: `pid` is our unreaped child process group leader.
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                        libc::kill(pid, libc::SIGKILL);
                    }
                    return;
                }
                guard = done_k
                    .1
                    .wait_timeout(guard, Duration::from_millis(20))
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
        })?;

    let (tx, rx) = mpsc::channel();
    if let Some(mut stdout) = child.stdout.take() {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            while let Ok(k) = stdout.read(&mut buf) {
                if k == 0 || tx.send((Stream::Stdout, buf[..k].to_vec())).is_err() {
                    break;
                }
            }
        });
    }
    if let Some(mut stderr) = child.stderr.take() {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            while let Ok(k) = stderr.read(&mut buf) {
                if k == 0 || tx.send((Stream::Stderr, buf[..k].to_vec())).is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);
    for (stream, bytes) in rx {
        output(stream, &bytes);
    }

    {
        let mut finished = done_pair.0.lock().unwrap_or_else(|e| e.into_inner());
        *finished = true;
        done_pair.1.notify_all();
    }
    let _ = killer.join();

    let status = child.wait()?;
    let code = match status.code() {
        Some(c) => c,
        None => status.signal().map_or(1, |s| 128 + s),
    };
    Ok((code, None))
}

#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
fn apply_ulimits_best_effort(ulimits: &[Ulimit]) {
    let map_name = |name: &str| -> Option<libc::c_int> {
        Some(match name {
            "core" => libc::RLIMIT_CORE as libc::c_int,
            "cpu" => libc::RLIMIT_CPU as libc::c_int,
            "data" => libc::RLIMIT_DATA as libc::c_int,
            "fsize" => libc::RLIMIT_FSIZE as libc::c_int,
            "locks" => libc::RLIMIT_LOCKS as libc::c_int,
            "memlock" => libc::RLIMIT_MEMLOCK as libc::c_int,
            "msgqueue" => libc::RLIMIT_MSGQUEUE as libc::c_int,
            "nice" => libc::RLIMIT_NICE as libc::c_int,
            "nofile" => libc::RLIMIT_NOFILE as libc::c_int,
            "nproc" => libc::RLIMIT_NPROC as libc::c_int,
            "rss" => libc::RLIMIT_RSS as libc::c_int,
            "rtprio" => libc::RLIMIT_RTPRIO as libc::c_int,
            "rttime" => libc::RLIMIT_RTTIME as libc::c_int,
            "sigpending" => libc::RLIMIT_SIGPENDING as libc::c_int,
            "stack" => libc::RLIMIT_STACK as libc::c_int,
            _ => return None,
        })
    };
    for u in ulimits {
        let Some(res) = map_name(&u.name) else {
            continue;
        };
        let to_rlim = |v: i64| -> libc::rlim_t {
            if v < 0 {
                libc::RLIM_INFINITY
            } else {
                v as libc::rlim_t
            }
        };
        let rl = libc::rlimit {
            rlim_cur: to_rlim(u.soft),
            rlim_max: to_rlim(u.hard),
        };
        // SAFETY: valid `rlimit` struct.
        unsafe {
            let _ = libc::setrlimit(res as _, &rl);
        }
    }
}

#[cfg(target_os = "linux")]
fn resolve_user_in_root(user: &str) -> Result<(u32, u32, Vec<u32>), String> {
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let group_file = fs::read_to_string("/etc/group").unwrap_or_default();
    if user.is_empty() {
        return Ok((0, 0, vec![0]));
    }
    let (u_part, g_part) = match user.split_once(':') {
        Some((u, g)) => (u, (!g.is_empty()).then_some(g)),
        None => (user, None),
    };
    let (uid, primary_gid, resolved_uname) = if let Ok(id) = u_part.parse::<u32>() {
        let found = passwd.lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() >= 4 && f[2].parse::<u32>().ok() == Some(id))
                .then(|| (f[3].parse::<u32>().unwrap_or(0), f[0].to_owned()))
        });
        match found {
            Some((pgid, name)) => (id, pgid, Some(name)),
            None => (id, 0, None),
        }
    } else {
        let found = passwd.lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() >= 4 && f[0] == u_part {
                let id = f[2].parse::<u32>().ok()?;
                let pgid = f[3].parse::<u32>().unwrap_or(id);
                Some((id, pgid))
            } else {
                None
            }
        });
        let Some((id, pgid)) = found else {
            return Err(format!(
                "unable to find user {u_part}: no matching entries in passwd file"
            ));
        };
        (id, pgid, Some(u_part.to_owned()))
    };
    let gid = match g_part {
        None => primary_gid,
        Some(g) => match g.parse::<u32>() {
            Ok(id) => id,
            Err(_) => group_file
                .lines()
                .find_map(|l| {
                    let f: Vec<&str> = l.split(':').collect();
                    (f.len() >= 3 && f[0] == g).then(|| f[2].parse::<u32>().ok())?
                })
                .ok_or_else(|| {
                    format!("unable to find group {g}: no matching entries in group file")
                })?,
        },
    };
    let mut groups = vec![gid];
    if g_part.is_none()
        && let Some(uname) = resolved_uname
    {
        for l in group_file.lines() {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() >= 4
                && f[3].split(',').any(|m| m.trim() == uname)
                && let Ok(g_id) = f[2].parse::<u32>()
            {
                groups.push(g_id);
            }
        }
    }
    groups.sort_unstable();
    groups.dedup();
    Ok((uid, gid, groups))
}

#[cfg(target_os = "linux")]
fn lookup_home_for_uid(uid: u32) -> Option<String> {
    let text = fs::read_to_string("/etc/passwd").ok()?;
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 6 && f[2].parse::<u32>().ok() == Some(uid))
            .then(|| f[5].to_owned())
            .filter(|h| !h.is_empty())
    })
}

#[cfg(target_os = "linux")]
fn find_in_path(prog: &str, path_env: &str) -> Option<PathBuf> {
    use std::ffi::CString;

    if prog.is_empty() {
        return None;
    }
    let is_exec = |p: &Path| {
        CString::new(p.as_os_str().as_bytes())
            .ok()
            // SAFETY: valid CString path.
            .is_some_and(|c| unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0)
    };
    if prog.contains('/') {
        let p = PathBuf::from(prog);
        return is_exec(&p).then_some(p);
    }
    for dir in path_env.split(':').filter(|d| !d.is_empty()) {
        let cand = Path::new(dir).join(prog);
        if is_exec(&cand) {
            return Some(cand);
        }
    }
    None
}

// ---- Low-level fs helpers ----

fn lchown_best_effort(path: &Path, uid: u32, gid: u32) {
    if let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
        // SAFETY: valid CString path.
        unsafe {
            let _ = libc::lchown(c.as_ptr(), uid as libc::uid_t, gid as libc::gid_t);
        }
    }
}

fn set_mtime_nofollow(path: &Path, mtime: i64) {
    if let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
        let ts = libc::timespec {
            tv_sec: mtime as _,
            tv_nsec: 0,
        };
        let times = [ts, ts];
        // SAFETY: `c` is a valid NUL-terminated path and `times` is a valid 2-element array.
        unsafe {
            let _ = libc::utimensat(
                libc::AT_FDCWD,
                c.as_ptr(),
                times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "kf-pod-runner-{tag}-{}-{}",
            std::process::id(),
            crate::private::random_hex(4)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn build_tar_bytes(entries: &[(&str, tar::EntryType, &[u8], Option<&str>)]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (path, etype, body, link) in entries {
            let mut h = tar::Header::new_ustar();
            h.set_entry_type(*etype);
            h.set_mode(if *etype == tar::EntryType::Directory {
                0o755
            } else {
                0o644
            });
            h.set_size(body.len() as u64);
            h.set_mtime(1_700_000_000);
            if let Some(l) = link {
                h.set_link_name(l).unwrap();
            }
            h.set_cksum();
            b.append_data(&mut h, path, *body).unwrap();
        }
        b.into_inner().unwrap()
    }

    #[test]
    fn protected_paths_parse_mountinfo_and_preserve_ancestors() {
        let mut prot = ProtectedPaths::container_defaults();
        prot.add_mountinfo(
            "100 99 0:42 / / rw,relatime - overlay overlay rw\n\
             101 100 0:43 / /workspace rw,relatime - tmpfs tmpfs rw\n\
             102 100 0:44 / /var/run/secrets/custom\\040dir ro - tmpfs tmpfs ro\n",
        );
        assert!(prot.is_protected("proc"));
        assert!(prot.is_protected("proc/self/mem"));
        assert!(prot.is_protected("etc/resolv.conf"));
        assert!(prot.is_protected("workspace"));
        assert!(prot.is_protected("workspace/Dockerfile"));
        assert!(prot.is_protected("var/run/secrets/custom dir/token"));
        assert!(!prot.is_protected("etc"));
        assert!(prot.is_ancestor_of_protected("etc"));
        assert!(!prot.is_protected("etc/passwd"));
        assert!(!prot.is_protected("app/main.py"));
    }

    #[test]
    fn extract_preserves_protected_handles_usrmerge_whiteouts_and_diffs_cleanly() {
        let dir = make_temp_dir("extract-diff");
        let root = dir.join("rootfs");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(root.join("workspace")).unwrap();
        fs::write(root.join("etc/resolv.conf"), b"nameserver 10.96.0.10\n").unwrap();
        fs::write(root.join("workspace/Dockerfile"), b"FROM scratch\n").unwrap();

        let mut prot = ProtectedPaths::container_defaults();
        prot.insert_rel("workspace");

        // Layer 1: usrmerge `/bin -> usr/bin`, a file in `bin/tool`, and an attempt to overwrite `/etc/resolv.conf`.
        let layer1 = build_tar_bytes(&[
            ("usr", tar::EntryType::Directory, b"", None),
            ("usr/bin", tar::EntryType::Directory, b"", None),
            ("bin", tar::EntryType::Symlink, b"", Some("usr/bin")),
            ("bin/tool", tar::EntryType::Regular, b"v1", None),
            ("etc/resolv.conf", tar::EntryType::Regular, b"evil", None),
            ("etc/app.conf", tar::EntryType::Regular, b"old", None),
            ("remove-me.txt", tar::EntryType::Regular, b"bye", None),
        ]);
        apply_tar_reader(io::Cursor::new(&layer1), &root, &prot).unwrap();
        assert_eq!(
            fs::read(root.join("etc/resolv.conf")).unwrap(),
            b"nameserver 10.96.0.10\n",
            "protected /etc/resolv.conf must never be overwritten"
        );
        assert_eq!(
            fs::read(root.join("usr/bin/tool")).unwrap(),
            b"v1",
            "bin/tool must land inside usr/bin via confined usrmerge symlink"
        );
        assert!(root.join("bin").symlink_metadata().unwrap().file_type().is_symlink());

        // Snapshot before a simulated RUN step, mutate files (add, edit, delete), then diff to tar.
        let mut before = BTreeMap::new();
        snapshot_tree(&root, "", &prot, &mut before).unwrap();
        assert!(!before.contains_key("etc/resolv.conf"));
        assert!(!before.contains_key("workspace/Dockerfile"));

        fs::write(root.join("etc/app.conf"), b"new-content").unwrap();
        fs::write(root.join("usr/bin/added"), b"hello").unwrap();
        fs::remove_file(root.join("remove-me.txt")).unwrap();

        let mut after = BTreeMap::new();
        snapshot_tree(&root, "", &prot, &mut after).unwrap();
        let tar_out = dir.join("diff.tar");
        let diff_id = write_diff_tar(&root, &before, &after, &tar_out).unwrap();
        assert!(diff_id.as_str().starts_with("sha256:"));

        let mut names = BTreeSet::new();
        for e in tar::Archive::new(File::open(&tar_out).unwrap())
            .entries()
            .unwrap()
        {
            let e = e.unwrap();
            names.insert(e.path().unwrap().to_string_lossy().into_owned());
        }
        assert!(names.contains("etc/app.conf"));
        assert!(names.contains("usr/bin/added"));
        assert!(names.contains(".wh.remove-me.txt"));
        assert!(!names.contains("etc/resolv.conf"));
        assert!(!names.contains("workspace/Dockerfile"));

        // Wipe between stages must preserve protected files and remove non-protected ones.
        wipe_non_protected(&root, "", &prot).unwrap();
        assert!(root.join("etc/resolv.conf").exists());
        assert!(root.join("workspace/Dockerfile").exists());
        assert!(!root.join("etc/app.conf").exists());
        assert!(!root.join("usr").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
