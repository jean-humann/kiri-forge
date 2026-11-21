//! Resolving a path inside a root, following symlinks without leaving it.
//!
//! Ported from github.com/containerd/continuity fs/path.go (RootPath,
//! walkLink, walkLinks), v0.5.0, Apache-2.0, Copyright The containerd
//! Authors. Every COPY source and destination goes through this: an
//! absolute symlink target is taken from the root and `..` stops there, so
//! nothing a tree holds can point the copy at a file outside it.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! containerd/continuity is Copyright The containerd Authors, licensed
//! under the Apache License 2.0. Licence texts and upstream notices are in
//! NOTICE, section "Code ported into Kiri".

use super::error::Error;
use super::gopath::{join, split};
use super::sys::Visible;

const MAX_LINKS: usize = 255;

/// `fs.RootPath(root, path)`: `root` joined with `path` after every symlink
/// along it is resolved within `root`. The last component need not exist.
pub(crate) fn root_path(root: &str, path: &str) -> Result<String, Error> {
    root_path_v(root, path, Visible::ALL)
}

/// [`root_path`] with one walk when `root` is a folder of a tree: what an
/// unpack resolves for every entry, linear in the depth of the path.
pub(crate) fn root_path_scoped(root: &str, path: &str) -> Result<String, Error> {
    if let Some((t, r)) = super::tree::find(root)
        && let Some(found) = t.scoped_path(r, path, MAX_LINKS + 1)
    {
        return match found {
            super::tree::Scoped::Path(p) => Ok(join(&[root, &p])),
            super::tree::Scoped::Err(p, e) => Err(Error::path("lstat", &join(&[root, &p]), e)),
            super::tree::Scoped::TooManyLinks => Err(Error::msg("too many links")),
        };
    }
    root_path(root, path)
}

/// [`root_path`] over a source tree whose hidden entries do not exist.
pub(crate) fn root_path_v(root: &str, path: &str, vis: Visible) -> Result<String, Error> {
    if path.is_empty() {
        return Ok(root.to_string());
    }
    let mut path = path.to_string();
    let mut walked = 0usize;
    loop {
        let before = walked;
        let newpath = walk_links(root, &path, &mut walked, vis)?;
        path = newpath;
        if before == walked {
            let np = join(&["/", &path]);
            if path == np {
                return Ok(join(&[root, &np]));
            }
            path = np;
        }
    }
}

fn walk_link(root: &str, path: &str, walked: &mut usize, vis: Visible) -> Result<(String, bool), Error> {
    if *walked > MAX_LINKS {
        return Err(Error::msg("too many links"));
    }
    let path = join(&["/", path]);
    if path == "/" {
        return Ok((path, false));
    }
    let real = join(&[root, &path]);
    match vis.lstat(&real) {
        Err(libc::ENOENT) => Ok((path, false)),
        Err(e) => Err(Error::path("lstat", &real, e)),
        Ok(st) if !st.is_symlink() => Ok((path, false)),
        Ok(_) => {
            let target = vis.readlink(&real).map_err(|e| Error::path("readlink", &real, e))?;
            *walked += 1;
            Ok((target, true))
        }
    }
}

/// fsutil's `walkLinks`. Upstream recurses once per component, the
/// innermost first; a path has any number of components, so they are
/// gathered first and the links walked from the innermost out.
fn walk_links(root: &str, path: &str, walked: &mut usize, vis: Visible) -> Result<String, Error> {
    let mut files: Vec<&str> = Vec::new();
    let mut p = path;
    let mut newdir = loop {
        let (dir, file) = split(p);
        if dir.is_empty() {
            break walk_link(root, file, walked, vis)?.0;
        }
        if file.is_empty() {
            if dir.ends_with('/') {
                if dir == "/" {
                    break dir.to_string();
                }
                p = dir.strip_suffix('/').unwrap_or(dir);
                continue;
            }
            break walk_link(root, dir, walked, vis)?.0;
        }
        files.push(file);
        p = dir;
    };
    for file in files.into_iter().rev() {
        let (newpath, islink) = walk_link(root, &join(&[&newdir, file]), walked, vis)?;
        newdir = if !islink || newpath.starts_with('/') { newpath } else { join(&[&newdir, &newpath]) };
    }
    Ok(newdir)
}

/// fsutil copy's `rootPath`: like [`root_path`], but with `follow` false the
/// last component is taken as it is (a symlink there is not followed).
pub(crate) fn root_path_follow(root: &str, p: &str, follow: bool, vis: Visible) -> Result<String, Error> {
    let p = join(&["/", p]);
    if p == "/" {
        return Ok(root.to_string());
    }
    if follow {
        return root_path_v(root, &p, vis);
    }
    let (d, f) = split(&p);
    let pp = root_path_v(root, d, vis)?;
    Ok(join(&[&pp, f]))
}
