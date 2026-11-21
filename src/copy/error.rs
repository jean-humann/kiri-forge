//! Errors with BuildKit's texts.
//!
//! BuildKit's messages are Go error chains: wrapping prefixes around an
//! `*os.PathError` or a plain message. The backend rewrites the path inside
//! a PathError after the fact (it trims the snapshot root off it), while the
//! prefixes keep the full path, so the chain is kept apart until printed.

use std::fmt;
use std::io;

/// A failed file action. The text is the one BuildKit prints for the same
/// failure, so it can be shown to the user and compared in tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// Wrapping prefixes, outermost first.
    wraps: Vec<String>,
    cause: Cause,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Cause {
    Msg(String),
    /// Go's `*os.PathError`: "<op> <path>: <errno>".
    Path { op: String, path: String, errno: i32 },
    /// Go's `*os.LinkError`: "<op> <old> <new>: <errno>".
    Link { op: String, old: String, new: String, errno: i32 },
}

/// The text Go gives an errno (`syscall.Errno.Error()`), which is the C
/// library's with a lower-case first letter.
pub(crate) fn errno_text(errno: i32) -> String {
    let s = io::Error::from_raw_os_error(errno).to_string();
    let s = match s.rfind(" (os error ") {
        Some(i) => s[..i].to_string(),
        None => s,
    };
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().chain(c).collect(),
        None => s,
    }
}

impl Error {
    pub(crate) fn msg(s: impl Into<String>) -> Error {
        Error { wraps: Vec::new(), cause: Cause::Msg(s.into()) }
    }

    pub(crate) fn path(op: &str, path: &str, errno: i32) -> Error {
        Error { wraps: Vec::new(), cause: Cause::Path { op: op.into(), path: path.into(), errno } }
    }

    pub(crate) fn link(op: &str, old: &str, new: &str, errno: i32) -> Error {
        Error { wraps: Vec::new(), cause: Cause::Link { op: op.into(), old: old.into(), new: new.into(), errno } }
    }

    /// A PathError from a failed system call on `path`.
    pub(crate) fn io(op: &str, path: &str, e: &io::Error) -> Error {
        match e.raw_os_error() {
            Some(n) => Error::path(op, path, n),
            None => Error::msg(format!("{op} {path}: {e}")),
        }
    }

    /// `errors.Wrap(err, prefix)`.
    pub(crate) fn wrap(mut self, prefix: impl Into<String>) -> Error {
        self.wraps.insert(0, prefix.into());
        self
    }

    /// What BuildKit's deferred `osErr.Path = strings.TrimPrefix(...)` does
    /// to the PathError in the chain.
    pub(crate) fn trim_path(mut self, prefix: &str) -> Error {
        if let Cause::Path { path, .. } = &mut self.cause
            && let Some(rest) = path.strip_prefix(prefix) {
                *path = rest.to_string();
            }
        self
    }

    /// The error as a process chrooted at `root` would print it: every path
    /// under `root` shown from `/`, so no folder of the engine is named.
    pub(crate) fn in_root(mut self, root: &str) -> Error {
        let root = root.trim_end_matches('/');
        let fix = |p: &str| -> String { p.replace(&format!("{root}/"), "/").replace(root, "/") };
        for w in &mut self.wraps {
            *w = fix(w);
        }
        self.cause = match self.cause {
            Cause::Msg(m) => Cause::Msg(fix(&m)),
            Cause::Path { op, path, errno } => Cause::Path { op, path: fix(&path), errno },
            Cause::Link { op, old, new, errno } => Cause::Link { op, old: fix(&old), new: fix(&new), errno },
        };
        self
    }

    /// The operation, path and errno text of the PathError the chain
    /// holds, if it holds one.
    pub fn path_error(&self) -> Option<(&str, &str, String)> {
        match &self.cause {
            Cause::Path { op, path, errno } => Some((op, path, errno_text(*errno))),
            _ => None,
        }
    }

    /// `pathErr.Path = p` when the chain holds a PathError.
    pub(crate) fn set_path(mut self, p: &str) -> Error {
        if let Cause::Path { path, .. } = &mut self.cause {
            *path = p.to_string();
        }
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for w in &self.wraps {
            write!(f, "{w}: ")?;
        }
        match &self.cause {
            Cause::Msg(m) => f.write_str(m),
            // never a path of kilobytes: the short text the walk gives
            Cause::Path { path, errno: libc::ENAMETOOLONG, .. } => f.write_str(&crate::context::name_too_long(path.as_bytes())),
            Cause::Link { old, new, errno: libc::ENAMETOOLONG, .. } => {
                let long = if new.len() > old.len() { new } else { old };
                f.write_str(&crate::context::name_too_long(long.as_bytes()))
            }
            Cause::Path { op, path, errno } => write!(f, "{op} {path}: {}", errno_text(*errno)),
            Cause::Link { op, old, new, errno } => write!(f, "{op} {old} {new}: {}", errno_text(*errno)),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    /// A call that failed because its path was too long never prints that
    /// path whole: the short text the walk gives a path too deep.
    #[test]
    fn a_name_too_long_is_said_short() {
        let long = format!("/ctx/{}f", "d/".repeat(3000));
        for e in [Error::path("lstat", &long, libc::ENAMETOOLONG).wrap("failed to copy"), Error::link("symlink", "t", &long, libc::ENAMETOOLONG)] {
            let s = e.to_string();
            assert!(s.len() < 400, "{s}");
            assert!(s.contains("the path is too deep: /ctx/d/d/") && s.ends_with("file name too long"), "{s}");
        }
        assert_eq!(Error::path("lstat", "/x", libc::ENOENT).to_string(), "lstat /x: no such file or directory");
    }
}
