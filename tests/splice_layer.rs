//! A COPY layer written from the previous layer plus the changed files is
//! byte for byte the layer a full copy writes, through edits, new files,
//! deletions, mode changes, a changed link and a damaged previous layer.

mod support;

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use kiri_forge::context::{Control, FilterOpt, Kind, walk};
use kiri_forge::ports::{Content, CopyEntry, CopyKind, CopyLayer, Digest, Error};
use support::TempDir;
use support::store::DirStore;

/// `COPY . /src` as the copy rules place it: every entry of the context
/// under `src/`, owned by root, at its own mode and time.
fn copy_layer(ctx: &Path) -> CopyLayer {
    let mut entries = vec![CopyEntry { path: "src".into(), mode: 0o755, uid: 0, gid: 0, mtime: 1_700_000_000, kind: CopyKind::Dir, xattrs: Vec::new() }];
    walk(ctx, &FilterOpt::default(), |e| {
        let rel = String::from_utf8(e.path.clone()).unwrap();
        let full = ctx.join(&rel);
        let kind = match e.kind {
            Kind::Dir => CopyKind::Dir,
            Kind::Symlink => CopyKind::Symlink { target: String::from_utf8(e.linkname.clone()).unwrap() },
            _ => CopyKind::File(Content::Context { sha256: Digest::of(&fs::read(&full).unwrap()), path: full }),
        };
        entries.push(CopyEntry { path: format!("src/{rel}"), mode: e.mode, uid: 0, gid: 0, mtime: e.mtime_ns.div_euclid(1_000_000_000), kind, xattrs: Vec::new() });
        Ok(Control::Continue)
    })
    .unwrap();
    CopyLayer { entries }
}

fn write(p: &Path, data: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

struct Case {
    _dir: TempDir,
    ctx: std::path::PathBuf,
    full: DirStore,
    spliced: DirStore,
}

impl Case {
    fn new() -> Case {
        let dir = TempDir::new("splice");
        let ctx = dir.path().join("ctx");
        for i in 0..60 {
            write(&ctx.join(format!("tree/d{}/f{i}.txt", i % 6)), format!("file {i}\n").repeat(i * 7 + 1).as_bytes());
        }
        write(&ctx.join("bin/run.sh"), b"#!/bin/sh\necho hi\n");
        fs::set_permissions(ctx.join("bin/run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        write(&ctx.join("empty"), b"");
        write(&ctx.join("big.bin"), &vec![7u8; 300_000]);
        std::os::unix::fs::symlink("tree/d1/f1.txt", ctx.join("link")).unwrap();
        let full = DirStore::open(&dir.path().join("full")).unwrap();
        let spliced = DirStore::open(&dir.path().join("spliced")).unwrap();
        Case { ctx, full, spliced, _dir: dir }
    }
}

#[test]
fn a_spliced_layer_is_the_full_layer_byte_for_byte() {
    let c = Case::new();
    let (first, bodies, s) = c.spliced.copy_layer_spliced(copy_layer(&c.ctx), None).unwrap();
    assert_eq!(s.reused, 0);
    assert_eq!(s.read, 63, "every file read on a first copy");

    // One file edited, one added, one removed, a mode changed, a link
    // pointed elsewhere, a folder added, a file now the same as another (f6 over with f0).
    write(&c.ctx.join("tree/d3/f3.txt"), b"edited\n");
    write(&c.ctx.join("tree/new/added.txt"), b"added\n");
    fs::remove_file(c.ctx.join("tree/d4/f4.txt")).unwrap();
    fs::set_permissions(c.ctx.join("tree/d5/f5.txt"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(c.ctx.join("link")).unwrap();
    std::os::unix::fs::symlink("big.bin", c.ctx.join("link")).unwrap();
    fs::copy(c.ctx.join("tree/d0/f0.txt"), c.ctx.join("tree/d0/f6.txt")).unwrap();

    let layer = copy_layer(&c.ctx);
    let (full, _, fs_) = c.full.copy_layer_spliced(layer.clone(), None).unwrap();
    let (spl, _, ss) = c.spliced.copy_layer_spliced(layer, Some((&first.id, &bodies))).unwrap();
    assert_eq!(c.full.layer_bytes(&full.id), c.spliced.layer_bytes(&spl.id));
    assert_eq!(full.id, spl.id, "same diff_id");
    assert_eq!(fs_.read, 63);
    // Only the edited and the added file are read; the mode change and the
    // copy of an existing body come from the previous layer.
    assert_eq!((ss.read, ss.reused), (2, 61));
}

#[test]
fn a_damaged_previous_layer_is_read_around() {
    let c = Case::new();
    let (first, bodies, _) = c.spliced.copy_layer_spliced(copy_layer(&c.ctx), None).unwrap();
    // A changed byte inside one body of the previous tar.
    let tar = c.spliced.layer_bytes(&first.id);
    let at = tar.windows(9).position(|w| w == b"file 10\nf").unwrap();
    let path = std::fs::read_dir(c._dir.path().join("spliced/layers")).unwrap().map(|e| e.unwrap().path()).find(|p| p.to_string_lossy().contains(first.id.0.trim_start_matches("sha256:"))).unwrap();
    let mut damaged = tar.clone();
    damaged[at] ^= 1;
    let mode = fs::metadata(&path).unwrap().mode();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&path, &damaged).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();

    let layer = copy_layer(&c.ctx);
    let (full, _, _) = c.full.copy_layer_spliced(layer.clone(), None).unwrap();
    let (spl, _, s) = c.spliced.copy_layer_spliced(layer, Some((&first.id, &bodies))).unwrap();
    assert_eq!(full.id, spl.id);
    assert_eq!(s.read, 1, "the damaged body is read from the context");
}

#[test]
fn a_layer_always_holds_the_bytes_its_key_was_made_of() {
    let c = Case::new();
    let (first, bodies, _) = c.spliced.copy_layer_spliced(copy_layer(&c.ctx), None).unwrap();
    let layer = copy_layer(&c.ctx);
    let keyed = c.spliced.layer_bytes(&first.id);
    // Changed after the layer's entries (and the key) were made.
    write(&c.ctx.join("tree/d2/f2.txt"), b"later, same size?\n");
    // Read from the context, the file is not what the key says: refused.
    let r = c.full.copy_layer_spliced(layer.clone(), None);
    assert!(matches!(r, Err(Error::Mismatch(_))), "{r:?}");
    // Taken from the previous layer, checked by its sha256: the keyed
    // bytes, never the changed file.
    let (again, _, s) = c.spliced.copy_layer_spliced(layer, Some((&first.id, &bodies))).unwrap();
    assert_eq!(s.read, 0);
    assert_eq!(c.spliced.layer_bytes(&again.id), keyed);
}

/// Each entry of a tar by path: its header block and body.
fn tar_entries(bytes: &[u8]) -> std::collections::BTreeMap<String, (Vec<u8>, Vec<u8>)> {
    let mut out = std::collections::BTreeMap::new();
    let mut a = tar::Archive::new(bytes);
    for e in a.entries().unwrap() {
        let mut e = e.unwrap();
        let path = String::from_utf8_lossy(&e.path_bytes()).trim_end_matches('/').to_owned();
        let h = e.header().as_bytes().to_vec();
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut e, &mut body).unwrap();
        out.insert(path, (h, body));
    }
    out
}

#[test]
fn the_delta_and_the_base_make_the_new_layer() {
    let c = Case::new();
    fs::hard_link(c.ctx.join("tree/d2/f2.txt"), c.ctx.join("tree/d2/hard.txt")).unwrap();
    let mut first_layer = copy_layer(&c.ctx);
    // The second path of the inode as a hard link to the first, as the
    // copy rules make it.
    for e in &mut first_layer.entries {
        if e.path == "src/tree/d2/hard.txt" {
            e.kind = CopyKind::Hardlink { target: "src/tree/d2/f2.txt".into() };
        }
    }
    let (first, bodies, _) = c.spliced.copy_layer_spliced(first_layer.clone(), None).unwrap();

    write(&c.ctx.join("tree/d3/f3.txt"), b"edited\n");
    write(&c.ctx.join("tree/new/added.txt"), b"added\n");
    fs::remove_file(c.ctx.join("tree/d4/f4.txt")).unwrap();
    fs::remove_dir_all(c.ctx.join("tree/d1")).unwrap();
    write(&c.ctx.join("tree/d1"), b"a file where a folder was\n");
    fs::set_permissions(c.ctx.join("tree/d5/f5.txt"), fs::Permissions::from_mode(0o600)).unwrap();
    // The hard link's target changes; the link's own header does not.
    let _ = fs::remove_file(c.ctx.join("tree/d2/hard.txt"));
    write(&c.ctx.join("tree/d2/f2.txt"), b"new target\n");
    fs::remove_file(c.ctx.join("link")).unwrap();
    std::os::unix::fs::symlink("big.bin", c.ctx.join("link")).unwrap();
    let mut layer = copy_layer(&c.ctx);
    let at = layer.entries.iter().position(|e| e.path == "src/tree/d2/f2.txt").unwrap();
    let mut link = layer.entries[at].clone();
    link.path = "src/tree/d2/hard.txt".into();
    link.kind = CopyKind::Hardlink { target: "src/tree/d2/f2.txt".into() };
    layer.entries.insert(at + 1, link);
    let (new, new_bodies, _) = c.spliced.copy_layer_spliced(layer, Some((&first.id, &bodies))).unwrap();

    let d = kiri_forge::splice::delta(&bodies, &new_bodies).unwrap();
    let new_tar = c.spliced.layer_bytes(&new.id);
    let mut delta_tar = Vec::new();
    for (a, b) in &d.ranges {
        delta_tar.extend_from_slice(&new_tar[*a as usize..*b as usize]);
    }
    delta_tar.extend_from_slice(&[0; 1024]);
    assert!(delta_tar.len() < new_tar.len() / 4, "the delta is small: {} of {}", delta_tar.len(), new_tar.len());
    assert!(d.removed.contains(&"src/tree/d4/f4.txt".to_string()));
    assert!(d.removed.contains(&"src/tree/d1".to_string()), "a folder that became a file");

    // What the guest does: the base without what is removed (a removed
    // folder takes what is under it), then the delta over it.
    let mut got = tar_entries(&c.spliced.layer_bytes(&first.id));
    got.retain(|p, _| !d.removed.iter().any(|r| p == r || p.starts_with(&format!("{r}/"))));
    got.extend(tar_entries(&delta_tar));
    let want = tar_entries(&new_tar);
    assert_eq!(got.keys().collect::<Vec<_>>(), want.keys().collect::<Vec<_>>());
    assert_eq!(got, want);
    assert!(tar_entries(&delta_tar).contains_key("src/tree/d2/hard.txt"), "hard links always go");
    assert!(d.unchanged > 40, "{d:?}");
}

/// Runs of entries the new layer has unchanged from `prev`, by index, as
/// the driver finds them.
fn runs_of(prev: &CopyLayer, new: &CopyLayer) -> Vec<kiri_forge::splice::Run> {
    let mut runs: Vec<kiri_forge::splice::Run> = Vec::new();
    for (i, e) in new.entries.iter().enumerate() {
        let Some(j) = prev.entries.iter().position(|p| p == e) else { continue };
        match runs.last_mut() {
            Some(r) if r.new + r.len == i && r.prev + r.len == j => r.len += 1,
            _ => runs.push(kiri_forge::splice::Run { new: i, prev: j, len: 1 }),
        }
    }
    runs
}

#[test]
fn a_layer_written_from_runs_is_the_whole_layer_and_its_delta_the_same() {
    let c = Case::new();
    let before = copy_layer(&c.ctx);
    let (first, bodies, _) = c.spliced.copy_layer_spliced(before.clone(), None).unwrap();
    write(&c.ctx.join("tree/d3/f3.txt"), b"edited\n");
    write(&c.ctx.join("tree/new/added.txt"), b"added\n");
    fs::remove_file(c.ctx.join("tree/d4/f4.txt")).unwrap();
    fs::remove_dir_all(c.ctx.join("tree/d1")).unwrap();
    write(&c.ctx.join("tree/d1"), b"a file where a folder was\n");
    fs::set_permissions(c.ctx.join("tree/d5/f5.txt"), fs::Permissions::from_mode(0o600)).unwrap();
    let after = copy_layer(&c.ctx);
    let runs = runs_of(&before, &after);
    assert!(runs.iter().map(|r| r.len).sum::<usize>() > after.entries.len() / 2, "{runs:?}");
    let (from_runs, run_bodies, s) = c.spliced.copy_layer_runs(&after, Some((&first.id, &bodies)), &runs).unwrap();
    assert!(s.carried > 0 && s.read < 10, "{s:?}");
    let (whole, whole_bodies, _) = c.full.copy_layer_spliced(after.clone(), None).unwrap();
    assert_eq!(c.spliced.layer_bytes(&from_runs.id), c.full.layer_bytes(&whole.id), "the same bytes");
    assert_eq!(from_runs.id, whole.id);
    assert_eq!(run_bodies, whole_bodies, "the same record");
    assert_eq!(kiri_forge::splice::delta_runs(&bodies, &run_bodies, &runs), kiri_forge::splice::delta(&bodies, &whole_bodies));

    // Runs that do not describe the previous layer are refused, and so
    // are bytes of it that are not the recorded ones.
    let wrong = vec![kiri_forge::splice::Run { new: 0, prev: 1, len: 2 }];
    assert!(matches!(c.spliced.copy_layer_runs(&after, Some((&first.id, &bodies)), &wrong), Err(Error::Mismatch(_))));
    let tar = c.spliced.layer_path_of(&first.id);
    let mut data = fs::read(&tar).unwrap();
    let n = data.len();
    data[n / 2] ^= 1;
    fs::set_permissions(&tar, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&tar, data).unwrap();
    assert!(matches!(c.spliced.copy_layer_runs(&after, Some((&first.id, &bodies)), &runs), Err(Error::Mismatch(_))));
}
