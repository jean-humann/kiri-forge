//! Dockerfiles made to take the engine down: by threads, by a loop that
//! never ends, by a panic, or by memory far out of proportion to their
//! size. Each one must fail its own build with an error (or build), within
//! the conversion's budgets, and never crash, hang or run away.
//!
//! Memory is measured with a counting allocator, so the tests of this file
//! run one at a time (`serial`).

#[path = "support/mod.rs"]
mod support;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

use kiri_forge::build::{self, Options as BuildOptions, Ports};
use kiri_forge::cache::StepCache;
use kiri_forge::convert::{self, Options, platform::Platform};
use kiri_forge::ports::{self, Digest, Error, ImageSource, LayerBlob, ResolvedImage};
use support::TempDir;
use support::runner::FakeRunner;
use support::store::DirStore;

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn add(n: usize) {
    let now = LIVE.fetch_add(n, Relaxed) + n;
    PEAK.fetch_max(now, Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        add(l.size());
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size(), Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        if new > l.size() {
            add(new - l.size());
        } else {
            LIVE.fetch_sub(l.size() - new, Relaxed);
        }
        unsafe { System.realloc(p, l, new) }
    }
}

#[global_allocator]
static A: Counting = Counting;

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// What `f` allocated at its peak above what was live when it began.
fn peak_of<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = LIVE.load(Relaxed);
    PEAK.store(before, Relaxed);
    let r = f();
    (r, PEAK.load(Relaxed).saturating_sub(before))
}

/// The most a conversion may hold at once: its budget and a little for
/// what is not counted (the parsed Dockerfile, small bookkeeping).
const MEMORY_BOUND: usize = (256 + 64) << 20;

fn opts() -> Options {
    Options { build_platform: Platform::new("linux", "amd64", ""), ..Options::default() }
}

struct NoImages;
impl ImageSource for NoImages {
    fn resolve(&self, r: &str, _: &ports::Platform) -> Result<ResolvedImage, Error> {
        Err(Error::NotFound(r.into()))
    }
    fn fetch_config(&self, _: &ResolvedImage) -> Result<Vec<u8>, Error> {
        Err(Error::NotFound("config".into()))
    }
    fn fetch_layer(&self, _: &ResolvedImage, _: &LayerBlob, _: &mut dyn std::io::Write) -> Result<(), Error> {
        Err(Error::NotFound("layer".into()))
    }
}

/// One image whatever is asked for, with this config; counts lookups and
/// fails after `stop_at` of them, so a runaway test still ends.
struct OneImage {
    config: Vec<u8>,
    calls: AtomicUsize,
    stop_at: usize,
}

impl OneImage {
    fn new(config: &[u8]) -> OneImage {
        OneImage { config: config.to_vec(), calls: AtomicUsize::new(0), stop_at: 100_000 }
    }
}

impl ImageSource for OneImage {
    fn resolve(&self, r: &str, _: &ports::Platform) -> Result<ResolvedImage, Error> {
        if self.calls.fetch_add(1, Relaxed) + 1 >= self.stop_at {
            return Err(Error::NotFound("the test stopped the loop".into()));
        }
        let d = Digest::parse(&format!("sha256:{}", "a".repeat(64))).unwrap();
        Ok(ResolvedImage { reference: r.to_owned(), root_digest: d.clone(), manifest_digest: d.clone(), config_digest: d, layers: Vec::new() })
    }
    fn fetch_config(&self, _: &ResolvedImage) -> Result<Vec<u8>, Error> {
        Ok(self.config.clone())
    }
    fn fetch_layer(&self, _: &ResolvedImage, _: &LayerBlob, _: &mut dyn std::io::Write) -> Result<(), Error> {
        Err(Error::NotFound("layer".into()))
    }
}

fn convert_with(df: &str, o: &Options, images: &dyn ImageSource) -> Result<convert::plan::Plan, String> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| convert::convert(df.as_bytes(), o, images).result)) {
        Ok(r) => r.map_err(|e| e.message),
        Err(_) => panic!("the conversion panicked on {:?}", df.chars().take(120).collect::<String>()),
    }
}

/// Threads of this process now.
fn threads() -> usize {
    #[cfg(target_os = "linux")]
    {
        let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        s.lines().find_map(|l| l.strip_prefix("Threads:")).and_then(|v| v.trim().parse().ok()).unwrap_or(0)
    }
    #[cfg(target_os = "macos")]
    {
        let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_taskinfo>() as i32;
        let n = unsafe { libc::proc_pidinfo(libc::getpid(), libc::PROC_PIDTASKINFO, 0, (&raw mut info).cast(), size) };
        if n <= 0 { 0 } else { info.pti_threadnum as usize }
    }
}

/// A build of `df` with no images, on a thread like the engine's, while a
/// watchdog samples the thread count; the outcome and the peak.
fn build_watched(df: &str, images: &dyn ImageSource, limit: Duration) -> (Result<String, String>, usize) {
    let dir = TempDir::new("hostile");
    let store = DirStore::open(&dir.path().join("store")).unwrap();
    let runner = FakeRunner::new(&dir.path().join("work"));
    std::fs::create_dir_all(dir.path().join("ctx")).unwrap();
    std::fs::create_dir_all(dir.path().join("copies")).unwrap();
    let cache = StepCache::open(&dir.path().join("steps")).unwrap();
    let opts = BuildOptions {
        host: ports::Platform { os: "linux".into(), architecture: "amd64".into(), variant: String::new() },
        dockerfile_name: "Dockerfile".into(),
        work: dir.path().join("copies"),
        ..BuildOptions::default()
    };
    let cancel = opts.cancel.clone();
    let done = std::sync::atomic::AtomicBool::new(false);
    let peak = AtomicUsize::new(0);
    let r = std::thread::scope(|s| {
        s.spawn(|| {
            let t = Instant::now();
            while !done.load(Relaxed) {
                let n = threads();
                peak.fetch_max(n, Relaxed);
                assert!(n < 200, "runaway: {n} threads");
                if t.elapsed() > limit {
                    cancel.cancel();
                }
                assert!(t.elapsed() < limit * 4, "the build did not end after its cancel");
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        let ports = Ports { runner: &runner, store: &store, images, cache: &cache };
        let (ctx, opts) = (dir.path().join("ctx"), &opts);
        let r = std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn_scoped(s, move || build::build(df.as_bytes(), &ctx, opts, ports, &mut |_| {}))
            .unwrap()
            .join();
        done.store(true, Relaxed);
        r
    });
    let r = match r {
        Ok(Ok(o)) => Ok(format!("{o:?}").chars().take(200).collect()),
        Ok(Err(e)) => Err(e.0),
        Err(_) => panic!("the build panicked"),
    };
    (r, peak.load(Relaxed))
}

/// Stages that each start FROM the stage before and COPY from another one
/// not built yet: they are built by a fixed number of threads, however
/// long the chain.
#[test]
fn a_chain_of_stages_each_needing_two_uses_a_fixed_number_of_threads() {
    let _s = serial();
    let n = 400;
    let mut df = String::from("FROM scratch AS a0\nFROM scratch AS b0\n");
    for i in 1..=n {
        df.push_str(&format!("FROM a{} AS a{i}\nCOPY --from=b{} / /\nFROM scratch AS b{i}\n", i - 1, i - 1));
    }
    df.push_str(&format!("FROM a{n}\n"));
    let before = threads();
    let (r, peak) = build_watched(&df, &NoImages, Duration::from_secs(60));
    assert!(r.is_ok(), "{r:?}");
    let max = before + 4 + build::MAX_STAGES_AT_ONCE;
    assert!(peak <= max, "{peak} threads at most, {max} allowed");
}

/// A wide fan-in (one stage reading from 300 others) is built by the same
/// fixed number of threads.
#[test]
fn a_stage_reading_from_hundreds_of_stages_uses_a_fixed_number_of_threads() {
    let _s = serial();
    let mut df = String::new();
    for i in 0..300 {
        df.push_str(&format!("FROM scratch AS s{i}\n"));
    }
    df.push_str("FROM scratch\n");
    for i in 0..300 {
        df.push_str(&format!("COPY --from=s{i} / /\n"));
    }
    let before = threads();
    let (r, peak) = build_watched(&df, &NoImages, Duration::from_secs(60));
    assert!(r.is_ok(), "{r:?}");
    assert!(peak <= before + 4 + build::MAX_STAGES_AT_ONCE, "{peak}");
}

/// An ONBUILD trigger that makes a stage read from itself is a cycle,
/// refused as BuildKit refuses one, before anything is built.
#[test]
fn an_onbuild_trigger_making_a_stage_its_own_source_is_a_cycle() {
    let _s = serial();
    let df = "FROM scratch AS a\nONBUILD COPY --from=b /x /y\nFROM a AS b\n";
    let e = convert_with(df, &opts(), &NoImages).unwrap_err();
    assert!(e.contains("circular dependency detected on stage: b"), "{e}");
    let (r, _) = build_watched(df, &NoImages, Duration::from_secs(20));
    assert!(r.unwrap_err().contains("circular dependency"));
    // the same through a mount, and through a longer ring
    let e = convert_with("FROM scratch AS a\nONBUILD RUN --mount=from=b,target=/m true\nFROM a AS b\n", &opts(), &NoImages).unwrap_err();
    assert!(e.contains("circular dependency"), "{e}");
    let e = convert_with("FROM scratch AS a\nONBUILD COPY --from=c /x /y\nFROM a AS b\nFROM b AS c\n", &opts(), &NoImages).unwrap_err();
    assert!(e.contains("circular dependency"), "{e}");
}

/// A base image whose ONBUILD copies from the image itself: refused after
/// a bounded number of lookups, and a cancelled build stops at once.
#[test]
fn an_image_whose_onbuild_copies_from_itself_ends() {
    let _s = serial();
    let cfg = br#"{"architecture":"amd64","os":"linux","config":{"OnBuild":["COPY --from=evil /x /x"]},"rootfs":{"type":"layers","diff_ids":[]}}"#;
    let img = OneImage::new(cfg);
    let t = Instant::now();
    let e = convert_with("FROM evil\n", &opts(), &img).unwrap_err();
    assert!(e.contains("ONBUILD"), "{e}");
    assert!(img.calls.load(Relaxed) <= 64, "{} lookups", img.calls.load(Relaxed));
    assert!(t.elapsed() < Duration::from_secs(5));
    let img = OneImage::new(cfg);
    let o = opts();
    o.cancel.cancel();
    let e = convert_with("FROM evil\n", &o, &img).unwrap_err();
    assert_eq!(e, "context canceled");
    assert!(img.calls.load(Relaxed) <= 1, "{} lookups after the cancel", img.calls.load(Relaxed));
}

/// Image lookups per build have a bound: a Dockerfile naming thousands of
/// images fails with an error naming it.
#[test]
fn image_lookups_have_a_bound() {
    let _s = serial();
    let cfg = br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
    let img = OneImage::new(cfg);
    let mut df = String::from("FROM scratch\n");
    for i in 0..2000 {
        df.push_str(&format!("COPY --from=img{i} /x /x{i}\n"));
    }
    let e = convert_with(&df, &opts(), &img).unwrap_err();
    assert!(e.contains("image lookups"), "{e}");
    assert!(img.calls.load(Relaxed) <= convert::MAX_IMAGE_LOOKUPS + 1);
}

/// A path starting with a multi-byte character in a Windows stage.
#[test]
fn a_windows_stage_and_a_non_ascii_path_do_not_panic() {
    let _s = serial();
    let img = OneImage::new(br#"{"architecture":"amd64","os":"windows","rootfs":{"type":"layers","diff_ids":[]}}"#);
    for df in [
        "FROM --platform=windows/amd64 img\nWORKDIR \u{20ac}x\n",
        "FROM --platform=windows/amd64 img\nCOPY a \u{20ac}x\n",
        "FROM --platform=windows/amd64 img\nCOPY <<\u{20ac}x /d/\nhi\n\u{20ac}x\n",
        "FROM --platform=windows/amd64 scratch\nWORKDIR \u{20ac}x\n",
        "FROM --platform=windows scratch\nWORKDIR \u{e9}\n",
        "FROM --platform=windows scratch\nWORKDIR \u{e9}:\\x\n",
        "FROM --platform=windows scratch\nWORKDIR c\u{e9}\n",
    ] {
        let _ = convert_with(df, &opts(), &img);
    }
}

/// `${V//*/$R}` with `$0` repeated in R: the replacement is bounded while it
/// grows, not after.
#[test]
fn a_replacement_template_is_bounded_as_it_grows() {
    let _s = serial();
    let r = vec!["$0".repeat(8192); 4].join("\\\n");
    let df = format!("FROM scratch\nENV V={}\nENV R='{r}'\nENV W=${{V//*/$R}}\n", "a".repeat(16 << 10));
    let (r, peak) = peak_of(|| convert_with(&df, &opts(), &NoImages));
    assert!(r.unwrap_err().contains("too large"));
    assert!(peak < 64 << 20, "peak {} MiB", peak >> 20);
}

/// A pattern of millions of stars costs within the budget.
#[test]
fn a_pattern_of_stars_is_within_the_budget() {
    let _s = serial();
    let df = format!("FROM scratch\nENV W=${{X/{}/}}\n", vec!["*".repeat(32768); 256].join("\\\n"));
    let (r, peak) = peak_of(|| convert_with(&df, &opts(), &NoImages));
    let _ = r;
    assert!(peak < MEMORY_BOUND, "peak {} MiB", peak >> 20);
}

/// EXPOSE with ranges: 65,536 ports per word, bounded in all.
#[test]
fn expose_ranges_are_within_the_budget() {
    let _s = serial();
    let df = format!("FROM scratch\nEXPOSE{}\n", " 0-65535".repeat(40));
    let (r, peak) = peak_of(|| convert_with(&df, &opts(), &NoImages));
    let _ = r;
    assert!(peak < MEMORY_BOUND, "peak {} MiB", peak >> 20);
    // one word of a full range is an ordinary EXPOSE and converts
    convert_with("FROM scratch\nEXPOSE 0-65535\n", &opts(), &NoImages).unwrap();
}

fn big_env() -> String {
    format!("FROM scratch AS s0\nENV A={}\nENV A=$A$A$A$A$A$A$A$A\nENV A=$A$A$A$A$A$A$A$A\n", "v".repeat(60_000))
}

/// Each RUN's copy of a large environment is counted.
#[test]
fn run_steps_copying_a_large_environment_are_within_the_budget() {
    let _s = serial();
    let df = format!("{}{}", big_env(), "RUN x\n".repeat(200));
    let (r, peak) = peak_of(|| convert_with(&df, &opts(), &NoImages));
    let _ = r;
    assert!(peak < MEMORY_BOUND, "peak {} MiB", peak >> 20);
}

/// A chain of empty stages, each copying the image of the one below.
#[test]
fn a_chain_of_empty_stages_is_within_the_budget() {
    let _s = serial();
    for line in ["", "LABEL a=$A\nENV A=\n"] {
        let mut df = format!("{}{line}", big_env());
        for i in 1..=200 {
            df.push_str(&format!("FROM s{} AS s{i}\n", i - 1));
        }
        let (r, peak) = peak_of(|| convert_with(&df, &opts(), &NoImages));
        let _ = r;
        assert!(peak < MEMORY_BOUND, "peak {} MiB", peak >> 20);
    }
}

/// ARGs piling up along a chain of stages, each RUN's history carrying all
/// of them: bounded, and quick.
#[test]
fn build_args_along_a_chain_of_stages_are_within_the_budget() {
    let _s = serial();
    let mut df = String::from("FROM scratch AS s0\nARG A0=1\n");
    for i in 1..=2000 {
        df.push_str(&format!("FROM s{} AS s{i}\nARG A{i}=1\nRUN x\n", i - 1));
    }
    let t = Instant::now();
    let (r, peak) = peak_of(|| convert_with(&df, &opts(), &NoImages));
    let _ = r;
    assert!(peak < MEMORY_BOUND, "peak {} MiB", peak >> 20);
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
}


/// An archive of folders, each with a large PAX record: what is kept per
/// folder until the end (to set its times) is its name and times, not the
/// whole header.
#[test]
fn folders_with_large_pax_records_are_not_held_whole() {
    let _s = serial();
    let dir = TempDir::new("pax-dirs");
    let mut b = tar::Builder::new(Vec::new());
    let big = "x".repeat(32 << 10);
    for i in 0..2000 {
        b.append_pax_extensions([("KIRI.note", big.as_bytes())]).unwrap();
        let mut h = tar::Header::new_ustar();
        h.set_entry_type(tar::EntryType::Directory);
        h.set_mode(0o755);
        h.set_mtime(1_700_000_000);
        h.set_size(0);
        b.append_data(&mut h, format!("d{i}/"), std::io::empty()).unwrap();
    }
    let archive = dir.path().join("a.tar");
    std::fs::write(&archive, b.into_inner().unwrap()).unwrap();
    std::fs::create_dir_all(dir.path().join("copies")).unwrap();
    let tree = kiri_forge::copy::Tree::new(&dir.path().join("copies"));
    let limits = kiri_forge::copy::ContextLimits { bytes: 1 << 30, entries: 100_000, time: Duration::from_secs(600), cancel: Default::default() };
    let (r, peak) = peak_of(|| kiri_forge::copy::unpack_context(&archive, &tree, &limits));
    r.unwrap();
    assert!(peak < 16 << 20, "peak {} MiB for 2000 folders", peak >> 20);
}
