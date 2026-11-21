//! A stage's root as a plain folder, for what the builder has to read from
//! it: the source of `COPY --from`, `/etc/passwd` for `--chown` by name,
//! and the folders a WORKDIR or COPY lands in.
//!
//! [`unpack_view`] unpacks every layer into a private folder of the build's work folder: the whole image
//! written to disk once per view, fine for the core's tests and far too
//! slow for an engine. The default [`super::LayerStore::root_view`] is
//! [`tree_view`], a manifest of the layer tars' headers, reading each tar
//! in place where the store keeps one as a file
//! ([`super::LayerStore::layer_file`]); Kiri's store keeps one for every
//! layer, a pulled one unpacked once.

use std::fs;
use std::io::{self, Seek as _, SeekFrom};
use std::path::{Component, Path, PathBuf};

use super::{Error, LayerId, LayerStore};

/// A read-only folder holding a merged root. Nothing may write to it. What
/// it holds goes away when it is dropped.
pub struct RootView {
    path: PathBuf,
    release: Option<Box<dyn FnOnce() + Send>>,
    tree: Option<crate::copy::Tree>,
}

impl std::fmt::Debug for RootView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RootView").field("path", &self.path).finish_non_exhaustive()
    }
}

impl RootView {
    /// A view whose folder `release` frees (unmounts, removes) on drop.
    pub fn new(path: PathBuf, release: Box<dyn FnOnce() + Send>) -> RootView {
        RootView { path, release: Some(release), tree: None }
    }

    /// A view held as a manifest ([`crate::copy::Tree`]): its path is the
    /// tree's handle, read through the copy rules, never by the host.
    pub fn of_tree(tree: crate::copy::Tree) -> RootView {
        RootView { path: tree.path().to_path_buf(), release: None, tree: Some(tree) }
    }

    /// The tree, for a view held as one.
    pub fn tree(&self) -> Option<&crate::copy::Tree> {
        self.tree.as_ref()
    }

    /// A view of a folder someone else owns and keeps.
    pub fn borrowed(path: PathBuf) -> RootView {
        RootView { path, release: None, tree: None }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for RootView {
    fn drop(&mut self) {
        if let Some(r) = self.release.take() {
            r();
        }
    }
}

/// A `root_view` as a real folder: each layer's tar, bottom first,
/// unpacked into a new private folder (random name, made exclusively)
/// under the build's work folder `work`, with its whiteouts applied.
pub fn unpack_view(store: &(impl LayerStore + ?Sized), layers: &[LayerId], work: &Path) -> Result<RootView, Error> {
    let dir = crate::private::dir(work, "kiri-forge-view")?;
    fs::create_dir(dir.join("root"))?;
    let root = dir.join("root");
    let view = RootView::new(root.clone(), Box::new(move || {
        let _ = fs::remove_dir_all(&dir);
    }));
    let spool = view.path.with_file_name("layer.tar");
    let mut dir_times = Vec::new();
    for layer in layers {
        let mut f = fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&spool)?;
        store.read_layer(layer, &mut f)?;
        f.seek(SeekFrom::Start(0))?;
        dir_times.extend(apply_layer(&root, f)?);
    }
    let _ = fs::remove_file(&spool);
    // Entries written into a folder change its time, so folders get theirs
    // last, deepest first, as a whole unpack does.
    dir_times.sort_by(|a, b| b.0.cmp(&a.0));
    for (rel, mtime) in dir_times {
        let p = root.join(&rel);
        if fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
            let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(mtime);
            let _ = fs::File::open(&p).and_then(|f| f.set_modified(t));
        }
    }
    Ok(view)
}

/// A `root_view` held as a manifest: each layer's tar, bottom first,
/// applied to a [`crate::copy::Tree`]. Only the headers are kept in memory;
/// file bodies stay in the layer tars, spooled once under `work`. Owners,
/// modes, times, xattrs and device files come from the headers, so the
/// view is whole on any host and under any user. A layer the store keeps
/// as a file ([`LayerStore::layer_file`]) is not copied at all.
/// `times` are each layer's step's folder times ([`LayerStore::root_view`]).
pub fn tree_view(store: &(impl LayerStore + ?Sized), layers: &[LayerId], times: &[&[super::FolderTime]], work: &Path) -> Result<RootView, Error> {
    let tree = crate::copy::Tree::new(work);
    for (i, layer) in layers.iter().enumerate() {
        apply_one(store, &tree, layer)?;
        for t in times.get(i).copied().unwrap_or_default() {
            tree.set_folder_mtime(&t.path, t.mtime_ns);
        }
    }
    Ok(RootView::of_tree(tree))
}

fn apply_one(store: &(impl LayerStore + ?Sized), tree: &crate::copy::Tree, layer: &LayerId) -> Result<(), Error> {
    if let Some(f) = store.layer_file(layer) {
        return tree.apply_layer_file(&f).map_err(|e| Error::Refused(e.to_string()));
    }
    let mut failed = None;
    tree.apply_layer(&mut |w| {
        store.read_layer(layer, w).map(|_| ()).map_err(|e| {
            let m = e.to_string();
            failed = Some(e);
            io::Error::other(m)
        })
    })
    .map_err(|e| failed.take().unwrap_or_else(|| Error::Refused(e.to_string())))
}

/// Unpacks one layer tar onto `root`: `.wh.<name>` removes a name below,
/// `.wh..wh..opq` empties its folder, anything else replaces what is there.
/// Returns each folder's own time, for the caller to set once everything
/// below it is written.
pub fn apply_layer(root: &Path, tar_stream: impl io::Read) -> Result<Vec<(PathBuf, u64)>, Error> {
    let mut dir_times = Vec::new();
    let mut a = tar::Archive::new(tar_stream);
    a.set_preserve_permissions(true);
    a.set_preserve_mtime(true);
    a.set_overwrite(true);
    a.set_unpack_xattrs(false);
    // Owners are part of a stage's files (COPY --from keeps them); only
    // root can give them, so elsewhere (the core's tests) they are the
    // unpacker's.
    // SAFETY: geteuid has no preconditions.
    a.set_preserve_ownerships(unsafe { libc::geteuid() } == 0);
    for entry in a.entries()? {
        let mut e = entry?;
        let rel = e.path()?.into_owned();
        let rel = clean(&rel).ok_or_else(|| Error::Refused(format!("layer path leaves the root: {}", rel.display())))?;
        let Some(name) = rel.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
            // The root itself: nothing to unpack.
            continue;
        };
        let parent = rel.parent().unwrap_or(Path::new(""));
        if name == ".wh..wh..opq" {
            let dir = root.join(parent);
            if let Ok(rd) = fs::read_dir(&dir) {
                for child in rd.flatten() {
                    remove(&child.path())?;
                }
            }
            continue;
        }
        if let Some(gone) = name.strip_prefix(".wh.") {
            remove(&root.join(parent).join(gone))?;
            continue;
        }
        let target = root.join(&rel);
        let is_dir = e.header().entry_type().is_dir();
        if let Ok(m) = fs::symlink_metadata(&target)
            && (m.is_dir() != is_dir || m.file_type().is_symlink())
        {
            remove(&target)?;
        }
        if is_dir {
            dir_times.push((rel.clone(), e.header().mtime().unwrap_or(0)));
        }
        // unpack_in refuses `..` and links leading out of the root.
        let zero = e.header().mtime().ok() == Some(0) && !is_dir && !e.header().entry_type().is_hard_link();
        if e.unpack_in(root)? && zero {
            // The tar crate makes a time of 0 into 1; BuildKit's unpack
            // keeps the 0, and a step reads what the layer says.
            let t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            crate::copy::sys::lutimes(&target.to_string_lossy(), t, t).map_err(|errno| Error::Io(io::Error::from_raw_os_error(errno)))?;
        }
    }
    Ok(dir_times)
}

fn remove(p: &Path) -> Result<(), Error> {
    let r = match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(p),
        Ok(_) => fs::remove_file(p),
        Err(_) => return Ok(()),
    };
    r.or_else(|e| if e.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(e) }).map_err(Error::from)
}

/// The path relative to the root, with `.` dropped; None if it climbs out.
fn clean(p: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(n) => out.push(n),
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}
