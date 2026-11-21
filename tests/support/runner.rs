//! Step runners for tests: one that plays back scripted results, and one
//! that runs a real command as a plain local process.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use kiri_forge::ports::{Error, LayerStore, Platform, Removals, StepOutcome, StepRequest, StepRunner, Stream, WritableFolder};

/// What a scripted step does.
#[derive(Debug, Clone, Default)]
pub struct Script {
    pub exit_code: i32,
    pub output: Vec<(Stream, Vec<u8>)>,
    /// Files the step writes, relative to the root.
    pub files: Vec<(String, Vec<u8>)>,
    pub removed: Vec<String>,
    pub opaque: Vec<String>,
    /// How long the step takes, so builds running at once overlap in it.
    pub millis: u64,
}

/// Plays back a script per argv, and counts its calls.
#[derive(Debug)]
pub struct FakeRunner {
    work: PathBuf,
    scripts: Mutex<Vec<(Vec<String>, Script)>>,
    requests: Mutex<Vec<StepRequest>>,
    calls: AtomicUsize,
    /// What `platforms` answers: the others it runs, as an engine with Rosetta.
    pub also_runs: Mutex<Vec<Platform>>,
}

impl FakeRunner {
    pub fn new(work: &Path) -> FakeRunner {
        FakeRunner { work: work.to_owned(), scripts: Mutex::default(), requests: Mutex::default(), calls: AtomicUsize::new(0), also_runs: Mutex::default() }
    }

    pub fn script(&self, argv: &[&str], script: Script) {
        self.scripts.lock().unwrap().push((argv.iter().map(|s| s.to_string()).collect(), script));
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    pub fn requests(&self) -> Vec<StepRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl StepRunner for FakeRunner {
    fn platforms(&self) -> Vec<Platform> {
        self.also_runs.lock().unwrap().clone()
    }

    fn run(&self, step: StepRequest, output: &mut dyn FnMut(Stream, &[u8])) -> Result<StepOutcome, Error> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        self.requests.lock().unwrap().push(step.clone());
        let script = self.scripts.lock().unwrap().iter().find(|(a, _)| *a == step.argv).map(|(_, s)| s.clone());
        let script = script.ok_or_else(|| Error::NotFound(format!("no script for {:?}", step.argv)))?;
        for (s, bytes) in &script.output {
            output(*s, bytes);
        }
        std::thread::sleep(std::time::Duration::from_millis(script.millis));
        if script.exit_code != 0 {
            return Ok(StepOutcome { exit_code: script.exit_code, changes: None, failure: None });
        }
        let upper = self.work.join(format!("step-{n}"));
        fs::create_dir_all(&upper)?;
        for (path, bytes) in &script.files {
            let p = upper.join(path);
            fs::create_dir_all(p.parent().unwrap())?;
            fs::write(p, bytes)?;
        }
        // A removal copies up its parent folder, as an overlay does.
        for path in script.removed.iter().chain(&script.opaque) {
            if let Some(parent) = upper.join(path).parent() {
                fs::create_dir_all(parent)?;
            }
        }
        for dir in &script.opaque {
            fs::create_dir_all(upper.join(dir))?;
        }
        // A scripted step is the same step every time, down to its times, so
        // running it again makes the same layer.
        set_times(&upper, std::time::UNIX_EPOCH + std::time::Duration::from_secs(SCRIPT_TIME))?;
        Ok(StepOutcome {
            exit_code: 0,
            changes: Some(WritableFolder {
                path: upper,
                removals: Removals::Listed { removed: script.removed, opaque: script.opaque },
            }),
            failure: None,
        })
    }
}

/// The mtime of everything a scripted step writes.
pub const SCRIPT_TIME: u64 = 1_700_000_000;

fn set_times(dir: &Path, t: std::time::SystemTime) -> Result<(), Error> {
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        if p.is_dir() {
            set_times(&p, t)?;
        }
        fs::File::open(&p)?.set_modified(t)?;
    }
    Ok(())
}

/// Runs the step's argv as a plain process, in a folder holding the root
/// layers unpacked, and finds its changes by comparing the folder before
/// and after.
///
/// For tests only. It gives no isolation at all: no namespaces, no chroot,
/// the step runs as the test's own user with the host's network and sees
/// the whole host filesystem. Absolute paths in the command are host paths;
/// only the working directory is inside the unpacked root. USER, network
/// and mounts are ignored. Linux only.
pub struct LocalRunner {
    work: PathBuf,
    store: Arc<dyn LayerStore>,
    n: AtomicU64,
}

impl std::fmt::Debug for LocalRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalRunner").field("work", &self.work).finish_non_exhaustive()
    }
}

impl LocalRunner {
    pub fn new(work: &Path, store: Arc<dyn LayerStore>) -> LocalRunner {
        LocalRunner { work: work.to_owned(), store, n: AtomicU64::new(0) }
    }
}

/// What tells a path's state apart between the two walks.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stamp {
    kind: u32,
    size: u64,
    mtime: (i64, i64),
    mode: u32,
    link: Option<PathBuf>,
}

fn snapshot(root: &Path, rel: &str, out: &mut BTreeMap<String, Stamp>) -> Result<(), Error> {
    for e in fs::read_dir(root.join(rel))? {
        let e = e?;
        let name = e.file_name().into_string().map_err(|_| Error::Unsupported("non-UTF-8 name".into()))?;
        let path = if rel.is_empty() { name } else { format!("{rel}/{name}") };
        let m = fs::symlink_metadata(e.path())?;
        let link = m.file_type().is_symlink().then(|| fs::read_link(e.path())).transpose()?;
        out.insert(
            path.clone(),
            Stamp { kind: m.mode() & 0o170000, size: m.len(), mtime: (m.mtime(), m.mtime_nsec()), mode: m.mode(), link },
        );
        if m.is_dir() {
            snapshot(root, &path, out)?;
        }
    }
    Ok(())
}

/// Unpacks a layer tar onto `root`, applying its whiteouts.
fn apply_layer(root: &Path, tar_bytes: &[u8]) -> Result<(), Error> {
    let mut archive = tar::Archive::new(tar_bytes);
    for e in archive.entries()? {
        let mut e = e?;
        let path = String::from_utf8_lossy(&e.path_bytes()).trim_end_matches('/').to_owned();
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", &path));
        if name == ".wh..wh..opq" {
            for c in fs::read_dir(root.join(dir))? {
                let p = c?.path();
                if p.is_dir() { fs::remove_dir_all(p)? } else { fs::remove_file(p)? }
            }
        } else if let Some(gone) = name.strip_prefix(".wh.") {
            let p = root.join(dir).join(gone);
            match fs::symlink_metadata(&p) {
                Ok(m) if m.is_dir() => fs::remove_dir_all(p)?,
                Ok(_) => fs::remove_file(p)?,
                Err(_) => {}
            }
        } else {
            e.unpack_in(root)?;
        }
    }
    Ok(())
}

/// Copies one changed path into the upper folder, parents first.
fn copy_up(root: &Path, upper: &Path, path: &str) -> Result<(), Error> {
    let (src, dst) = (root.join(path), upper.join(path));
    if let Some(parent) = Path::new(path).parent().filter(|p| !p.as_os_str().is_empty())
        && !upper.join(parent).exists()
    {
        copy_up(root, upper, parent.to_str().unwrap())?;
    }
    let m = fs::symlink_metadata(&src)?;
    if m.is_dir() {
        fs::create_dir_all(&dst)?;
    } else if m.file_type().is_symlink() {
        std::os::unix::fs::symlink(fs::read_link(&src)?, &dst)?;
        return Ok(());
    } else {
        fs::copy(&src, &dst)?;
    }
    fs::set_permissions(&dst, fs::Permissions::from_mode(m.mode() & 0o7777))?;
    Ok(())
}

impl StepRunner for LocalRunner {
    fn run(&self, step: StepRequest, output: &mut dyn FnMut(Stream, &[u8])) -> Result<StepOutcome, Error> {
        let n = self.n.fetch_add(1, Ordering::Relaxed);
        let base = self.work.join(format!("step-{n}"));
        let (root, upper) = (base.join("root"), base.join("upper"));
        fs::create_dir_all(&root)?;
        for l in &step.root_layers {
            let mut bytes = Vec::new();
            self.store.read_layer(l, &mut bytes)?;
            apply_layer(&root, &bytes)?;
        }
        let mut before = BTreeMap::new();
        snapshot(&root, "", &mut before)?;

        let cwd = root.join(step.workdir.trim_start_matches('/'));
        fs::create_dir_all(&cwd)?;
        let (prog, args) = step.argv.split_first().ok_or_else(|| Error::Refused("empty argv".into()))?;
        let mut child = Command::new(prog)
            .args(args)
            .env_clear()
            .envs(step.env.iter().filter_map(|kv| kv.split_once('=')))
            .current_dir(&cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        // Both pipes are read at once so neither fills up and stalls the
        // step; the chunks reach `output` on this thread.
        let (tx, rx) = mpsc::channel();
        let pipes: [(Stream, Box<dyn Read + Send>); 2] = [
            (Stream::Stdout, Box::new(child.stdout.take().unwrap())),
            (Stream::Stderr, Box::new(child.stderr.take().unwrap())),
        ];
        for (s, mut pipe) in pipes {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                while let Ok(k) = pipe.read(&mut buf) {
                    if k == 0 || tx.send((s, buf[..k].to_vec())).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        for (s, bytes) in rx {
            output(s, &bytes);
        }
        let status = child.wait()?;
        let exit_code = status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
        if exit_code != 0 {
            fs::remove_dir_all(&base)?;
            return Ok(StepOutcome { exit_code, changes: None, failure: None });
        }

        let mut after = BTreeMap::new();
        snapshot(&root, "", &mut after)?;
        fs::create_dir_all(&upper)?;
        for (path, stamp) in &after {
            if before.get(path) != Some(stamp) {
                copy_up(&root, &upper, path)?;
            }
        }
        let mut removed: Vec<String> = Vec::new();
        for path in before.keys().filter(|p| !after.contains_key(*p)) {
            // Under a removed folder, the folder's whiteout says it all.
            if removed.iter().any(|r| path.starts_with(&format!("{r}/"))) {
                continue;
            }
            if let Some(parent) = Path::new(path).parent().and_then(|p| p.to_str()).filter(|p| !p.is_empty())
                && !upper.join(parent).exists()
            {
                copy_up(&root, &upper, parent)?;
            }
            removed.push(path.clone());
        }
        // The folder handed on is the upper; what it was compared with goes.
        let path = base.with_extension("upper");
        fs::rename(&upper, &path)?;
        fs::remove_dir_all(&base)?;
        Ok(StepOutcome { exit_code: 0, changes: Some(WritableFolder { path, removals: Removals::Listed { removed, opaque: vec![] } }), failure: None })
    }
}
