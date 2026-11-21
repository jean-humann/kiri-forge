//! What one walk of the context read, kept in walk order: every lstat,
//! link target and xattr list by path, and every folder's names. The
//! [`super::Root`] serves it to the reads after the walk (the key, the
//! copies), and the next build's walk starts from it (`super::warm`).
//!
//! Walk order is the order a depth-first walk with sorted names gives:
//! paths compared component by component, a folder before what it holds.
//! Lookups are binary searches in that order, so nothing is built per
//! entry to serve them.

use std::cmp::Ordering;

/// An entry's xattrs, by name.
pub(crate) type Xattrs = Vec<(Vec<u8>, Vec<u8>)>;

/// A folder's sorted names, with whether each is a folder.
pub(crate) type Names = Vec<(Vec<u8>, bool)>;

/// `a` against `b` in walk order.
pub(crate) fn walk_cmp(a: &[u8], b: &[u8]) -> Ordering {
    let mut x = a.split(|&c| c == b'/');
    let mut y = b.split(|&c| c == b'/');
    // The root ("") comes before everything.
    if a.is_empty() || b.is_empty() {
        return a.len().cmp(&b.len());
    }
    loop {
        match (x.next(), y.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(p), Some(q)) => match p.cmp(q) {
                Ordering::Equal => {}
                o => return o,
            },
        }
    }
}

/// Whether `p` is `dir` or inside it (`dir` empty: the root, which holds
/// everything).
pub(crate) fn within(p: &[u8], dir: &[u8]) -> bool {
    dir.is_empty() || p == dir || (p.len() > dir.len() && p.starts_with(dir) && p[dir.len()] == b'/')
}

/// One path the walk looked at.
#[derive(Clone)]
pub(crate) struct Visit {
    pub path: Vec<u8>,
    pub st: Option<libc::stat>,
    pub link: Option<Vec<u8>>,
    pub xattrs: Option<Xattrs>,
}

impl Visit {
    fn new(path: &[u8]) -> Visit {
        Visit { path: path.to_vec(), st: None, link: None, xattrs: None }
    }
}

#[derive(Clone, Default)]
pub(crate) struct Shot {
    pub visits: Vec<Visit>,
    /// Each folder listed, with its sorted names and whether each is a
    /// folder.
    pub dirs: Vec<(Vec<u8>, Names)>,
}

impl std::fmt::Debug for Shot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shot").field("visits", &self.visits.len()).field("dirs", &self.dirs.len()).finish()
    }
}

impl Shot {
    pub fn find(&self, rel: &[u8]) -> Option<usize> {
        self.visits.binary_search_by(|v| walk_cmp(&v.path, rel)).ok()
    }

    pub fn visit(&self, rel: &[u8]) -> Option<&Visit> {
        self.find(rel).map(|i| &self.visits[i])
    }

    pub fn dir(&self, rel: &[u8]) -> Option<&Names> {
        self.dirs.binary_search_by(|d| walk_cmp(&d.0, rel)).ok().map(|i| &self.dirs[i].1)
    }

    /// The visit of `rel` to record into: the last one if it is that path
    /// (a walk records an entry's stat, then its link and xattrs), else a
    /// new one; [`Shot::settle`] puts them in order after the walk.
    pub fn recording(&mut self, rel: &[u8]) -> &mut Visit {
        if self.visits.last().is_none_or(|v| v.path != rel) {
            self.visits.push(Visit::new(rel));
        }
        let n = self.visits.len();
        &mut self.visits[n - 1]
    }

    pub fn record_dir(&mut self, rel: &[u8], names: &[(Vec<u8>, bool)]) {
        self.dirs.push((rel.to_vec(), names.to_vec()));
    }

    /// Walk order, one visit per path (lookups made before the walk, for
    /// the follow paths, come first and are merged in).
    pub fn settle(&mut self) {
        let sorted = |v: &[Visit]| v.windows(2).all(|w| walk_cmp(&w[0].path, &w[1].path) == Ordering::Less);
        if !sorted(&self.visits) {
            self.visits.sort_by(|a, b| walk_cmp(&a.path, &b.path));
            let mut out: Vec<Visit> = Vec::with_capacity(self.visits.len());
            for v in self.visits.drain(..) {
                match out.last_mut() {
                    Some(l) if l.path == v.path => {
                        l.st = v.st.or(l.st);
                        l.link = v.link.or(l.link.take());
                        l.xattrs = v.xattrs.or(l.xattrs.take());
                    }
                    _ => out.push(v),
                }
            }
            self.visits = out;
        }
        if !self.dirs.windows(2).all(|w| walk_cmp(&w[0].0, &w[1].0) == Ordering::Less) {
            self.dirs.sort_by(|a, b| walk_cmp(&a.0, &b.0));
            self.dirs.dedup_by(|a, b| a.0 == b.0);
        }
    }
}

/// The index range of `v` (sorted in walk order by `path`) that `p` and
/// everything inside it take.
pub(crate) fn subtree<T>(v: &[T], path: impl Fn(&T) -> &[u8], p: &[u8]) -> std::ops::Range<usize> {
    let start = v.partition_point(|x| walk_cmp(path(x), p) == Ordering::Less);
    let mut end = start;
    while end < v.len() && within(path(&v[end]), p) {
        end += 1;
    }
    start..end
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_order_is_depth_first_by_name() {
        let mut v: Vec<&[u8]> = vec![b"a-b", b"a/b", b"a", b"", b"a/b/c", b"b", b"a/a", b"a.b"];
        v.sort_by(|a, b| walk_cmp(a, b));
        assert_eq!(v, vec![&b""[..], b"a", b"a/a", b"a/b", b"a/b/c", b"a-b", b"a.b", b"b"]);
        let r = subtree(&v, |x| x, b"a");
        assert_eq!(r, 1..5);
        assert_eq!(subtree(&v, |x| x, b"a/b"), 3..5);
        assert_eq!(subtree(&v, |x| x, b"zz"), 8..8);
        assert!(within(b"a/b", b"a") && !within(b"ab", b"a") && within(b"x", b""));
    }
}
