//! `CopyAction::source_owner`: the build context is read as root's, while
//! entries ADD unpacks from an archive keep the archive's owners. Giving
//! files other owners needs root, so as another user the test reruns itself
//! in a user namespace with the user's subordinate ids, as the golden copy
//! test does, and passes without checking if that is not possible.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, lchown};
use std::path::{Path, PathBuf};
use std::process::Command;

use kiri_forge::copy::{self, CopyAction, User};

fn temp(label: &str) -> PathBuf {
    let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("kiri-forge-srcowner-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn tar_with_owner(name: &str, uid: u64) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_ustar();
    h.set_size(2);
    h.set_mode(0o644);
    h.set_uid(uid);
    h.set_gid(uid);
    h.set_mtime(1_700_000_000);
    b.append_data(&mut h, name, &b"x\n"[..]).unwrap();
    b.into_inner().unwrap()
}

/// Reruns `test` as root of a user namespace; false if that cannot be done.
fn rerun_in_userns(test: &str) -> bool {
    let user = std::env::var("USER").unwrap_or_default();
    let range = |file: &str| -> Option<(u64, u64)> {
        fs::read_to_string(file).ok()?.lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() == 3 && f[0] == user).then(|| Some((f[1].parse().ok()?, f[2].parse().ok()?))).flatten()
        })
    };
    let (Some((us, uc)), Some((gs, gc))) = (range("/etc/subuid"), range("/etc/subgid")) else { return false };
    let out = Command::new("unshare")
        .args(["--map-root-user", &format!("--map-users=1:{us}:{uc}"), &format!("--map-groups=1:{gs}:{gc}")])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env("KIRI_COPY_USERNS", "1")
        .output();
    let Ok(out) = out else { return false };
    let stdout = String::from_utf8_lossy(&out.stdout);
    print!("{stdout}");
    eprint!("{}", String::from_utf8_lossy(&out.stderr));
    if !stdout.contains("running 1 test") {
        return false;
    }
    assert!(out.status.success(), "failed inside the user namespace");
    true
}

#[test]
fn context_files_read_as_root_and_archives_keep_their_owners() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        if std::env::var_os("KIRI_COPY_USERNS").is_none() {
            rerun_in_userns("context_files_read_as_root_and_archives_keep_their_owners");
        }
        return;
    }
    let src = temp("src");
    let dest = temp("dest");
    fs::write(src.join("f"), b"f\n").unwrap();
    lchown(src.join("f"), Some(1000), Some(1000)).unwrap();
    fs::write(src.join("a.tar"), tar_with_owner("in", 1234)).unwrap();
    let root = Some(User { uid: 0, gid: 0 });
    let act = |src: &str, dest: &str, unpack: bool, owner: Option<User>| CopyAction {
        src: src.into(),
        dest: dest.into(),
        create_dest_path: true,
        allow_wildcard: true,
        attempt_unpack: unpack,
        source_owner: owner,
        mode: None,
        ..CopyAction::default()
    };
    copy::copy(&src, &dest, &act("/f", "/as-root", false, root), None, None).unwrap();
    copy::copy(&src, &dest, &act("/f", "/as-is", false, None), None, None).unwrap();
    copy::copy(&src, &dest, &act("/a.tar", "/x/", true, root), None, None).unwrap();
    let owner = |p: &str| {
        let m = fs::symlink_metadata(dest.join(p)).unwrap();
        (m.uid(), m.gid())
    };
    assert_eq!(owner("as-root"), (0, 0));
    assert_eq!(owner("as-is"), (1000, 1000));
    assert_eq!(owner("x/in"), (1234, 1234), "an archive's entries keep its owners");
    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&dest);
}

/// BuildKit's file digest (`NewFileHash`, the tarsum header then the
/// bytes) of a regular file with no xattrs, mode 0644.
fn tarsum_file(uid: u32, gid: u32, data: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    let mut h = Sha256::new();
    for (k, v) in [
        ("name", String::new()),
        ("mode", "420".into()),
        ("uid", uid.to_string()),
        ("gid", gid.to_string()),
        ("size", data.len().to_string()),
        ("typeflag", "0".into()),
        ("linkname", String::new()),
        ("uname", String::new()),
        ("gname", String::new()),
        ("devmajor", "0".into()),
        ("devminor", "0".into()),
    ] {
        h.update(k.as_bytes());
        h.update(v.as_bytes());
    }
    h.update(data);
    format!("sha256:{}", h.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// The build context's owners are not in a COPY's key: BuildKit's client
/// sends every context file as 0:0 (`resetUIDAndGID` in its solve), so a
/// checkout owned by someone else keeps its steps cached. A tree read by path (a stage's files) keeps its
/// owners in the digest.
#[test]
fn the_contexts_owners_are_not_in_its_digest() {
    use std::os::unix::fs::PermissionsExt as _;
    let src = temp("key");
    fs::write(src.join("f"), b"f\n").unwrap();
    fs::set_permissions(src.join("f"), fs::Permissions::from_mode(0o644)).unwrap();
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        lchown(src.join("f"), Some(1234), Some(5678)).unwrap();
    }
    let m = fs::symlink_metadata(src.join("f")).unwrap();
    assert_ne!((m.uid(), m.gid()), (0, 0), "the file needs an owner other than root");
    let opts = copy::ChecksumOpts::default();
    let ctx = kiri_forge::context::Root::open(&src, None, &[]).unwrap();
    let in_context = copy::plan_checksum_in(&ctx, "/f", &opts, None).unwrap().digest(None).unwrap();
    assert_eq!(in_context, tarsum_file(0, 0, b"f\n"), "the context, as BuildKit's client sends it");
    let by_path = copy::checksum(&src, "/f", &opts).unwrap();
    assert_eq!(by_path, tarsum_file(m.uid(), m.gid(), b"f\n"), "a stage's file keeps its owner");
    let _ = fs::remove_dir_all(&src);
}
