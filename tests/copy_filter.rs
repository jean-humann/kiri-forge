//! A copy that reads the context in place through a source filter (what
//! `.dockerignore` hides), and the checksum taken from the copy's own read.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use kiri_forge::copy::{self, CopyAction, HashCache};

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("kiri-copy-filter-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// src: a.txt, secret.txt, hidden/x.txt, keep/y.txt, keep/no.txt,
/// lsecret -> secret.txt, lhidden -> hidden
fn context(root: &Path) {
    fs::write(root.join("a.txt"), "a\n").unwrap();
    fs::write(root.join("secret.txt"), "s\n").unwrap();
    fs::create_dir(root.join("hidden")).unwrap();
    fs::write(root.join("hidden/x.txt"), "x\n").unwrap();
    fs::create_dir(root.join("keep")).unwrap();
    fs::write(root.join("keep/y.txt"), "y\n").unwrap();
    fs::write(root.join("keep/no.txt"), "no\n").unwrap();
    symlink("secret.txt", root.join("lsecret")).unwrap();
    symlink("hidden", root.join("lhidden")).unwrap();
}

fn ignore(p: &Path, _is_dir: bool) -> bool {
    let p = p.to_str().unwrap();
    !(p == "secret.txt" || p == "hidden" || p == "keep/no.txt")
}

fn action(src: &str, dest: &str) -> CopyAction {
    CopyAction {
        src: src.into(),
        dest: dest.into(),
        follow_symlink: true,
        dir_copy_contents: true,
        create_dest_path: true,
        allow_wildcard: true,
        allow_empty_wildcard: true,
        ..Default::default()
    }
}

fn names(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    fn walk(root: &Path, rel: &str, out: &mut Vec<String>) {
        let mut v: Vec<_> = fs::read_dir(root.join(rel)).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        v.sort();
        for n in v {
            let r = if rel.is_empty() { n } else { format!("{rel}/{n}") };
            out.push(r.clone());
            if fs::symlink_metadata(root.join(&r)).unwrap().is_dir() {
                walk(root, &r, out);
            }
        }
    }
    walk(root, "", &mut out);
    out
}

#[test]
fn filter_hides_entries_everywhere() {
    let base = tmp("hide");
    let (src, dst) = (base.join("src"), base.join("dst"));
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();
    context(&src);
    let f: &copy::SourceFilter = &ignore;

    copy::copy_filtered(&src, &dst, &action("/", "/all/"), None, None, Some(f)).unwrap();
    assert_eq!(names(&dst.join("all")), ["a.txt", "keep", "keep/y.txt", "lhidden", "lsecret"]);

    copy::copy_filtered(&src, &dst, &action("/*.txt", "/glob/"), None, None, Some(f)).unwrap();
    assert_eq!(names(&dst.join("glob")), ["a.txt"]);

    for hidden in ["/secret.txt", "/lsecret", "/hidden/x.txt", "/lhidden/x.txt", "/keep/no.txt"] {
        let e = copy::copy_filtered(&src, &dst, &action(hidden, "/x"), None, None, Some(f)).unwrap_err();
        assert!(e.to_string().contains("no such file or directory"), "{hidden}: {e}");
        let (sel, opts) = copy::checksum_selector(&action(hidden, "/x"));
        let e = copy::plan_checksum_filtered(&src, &sel, &opts, Some(f)).unwrap_err();
        assert_eq!(e.to_string(), format!("{hidden:?}: not found"));
    }

    // The checksum of the filtered tree is that of a tree without the
    // hidden entries.
    let pruned = base.join("pruned");
    copy::copy(&src, &base, &action("/", "/pruned/"), None, None).unwrap();
    fs::remove_file(pruned.join("secret.txt")).unwrap();
    fs::remove_file(pruned.join("keep/no.txt")).unwrap();
    fs::remove_dir_all(pruned.join("hidden")).unwrap();
    for sel in ["/", "/keep", "/*.txt"] {
        let (s, o) = copy::checksum_selector(&action(sel, "/x"));
        let filtered = copy::plan_checksum_filtered(&src, &s, &o, Some(f)).unwrap().digest(None).unwrap();
        let plain = copy::checksum(&pruned, &s, &o).unwrap();
        assert_eq!(filtered, plain, "{sel}");
    }
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn checksum_from_the_copy_read() {
    let base = tmp("same-read");
    let (src, dst) = (base.join("src"), base.join("dst"));
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();
    context(&src);
    let a = action("/", "/d/");
    let (sel, opts) = copy::checksum_selector(&a);
    let plan = copy::plan_checksum(&src, &sel, &opts).unwrap();
    let hashes = HashCache::new();
    copy::copy(&src, &dst, &a, None, Some(&hashes)).unwrap();
    // every regular file was hashed while copied
    assert_eq!(hashes.len(), 5);
    let d = plan.digest(Some(&hashes)).unwrap();
    assert_eq!(hashes.hits(), 5);
    assert_eq!(d, copy::checksum(&src, &sel, &opts).unwrap());

    // a file changed after the copy is read again, not taken from the copy
    fs::write(src.join("a.txt"), "changed\n").unwrap();
    let hashes2 = HashCache::new();
    copy::copy(&src, &dst, &action("/a.txt", "/e"), None, Some(&hashes2)).unwrap();
    fs::write(src.join("a.txt"), "changed again\n").unwrap();
    let (sel, opts) = copy::checksum_selector(&action("/a.txt", "/e"));
    let d = copy::plan_checksum(&src, &sel, &opts).unwrap().digest(Some(&hashes2)).unwrap();
    assert_eq!(hashes2.hits(), 0);
    assert_eq!(d, copy::checksum(&src, &sel, &opts).unwrap());
    let _ = fs::remove_dir_all(&base);
}
