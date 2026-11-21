//! Random hostile Dockerfiles, made from the constructs that took engines
//! down before: nested substitutions, stage graphs with fan-in, fan-out
//! and cycles through every kind of dependency (FROM, COPY --from, RUN
//! --mount from=, ONBUILD triggers of the Dockerfile and of base images),
//! huge counts, expansion bombs, odd Unicode, platform variants and mount
//! options. Each is read and planned under the conversion's budgets with
//! a watchdog: none may panic, run past its time, or hold more memory than
//! the budget allows.
//!
//! The seed is fixed and the corpus small enough for the pre-merge check;
//! `KIRI_FUZZ_CASES` and `KIRI_FUZZ_SEED` make a longer run.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

use kiri_forge::convert::{self, Options, platform::Platform};
use kiri_forge::ports::{self, Digest, Error, ImageSource, LayerBlob, ResolvedImage};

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

/// The conversion's budget and what it does not count.
const MEMORY_BOUND: usize = (256 + 64) << 20;
/// One case's time, far above what a conversion within its budgets takes.
const TIME_BOUND: Duration = Duration::from_secs(20);

/// A generated Dockerfile stops growing here: past a few MiB the
/// generator, not the builder, would be what the test measures.
const MAX_TEXT: usize = 8 << 20;

/// xorshift64*: the same cases for the same seed, everywhere.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn pick<'a>(&mut self, v: &[&'a str]) -> &'a str {
        v[self.below(v.len())]
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    /// A count, mostly small, now and then huge.
    fn count(&mut self) -> usize {
        match self.below(10) {
            0 => 1000 + self.below(20_000),
            1 | 2 => 50 + self.below(500),
            _ => self.below(8),
        }
    }
}

const ODD: &[&str] = &["€", "é", "e\u{301}", "\u{202e}x", "\u{feff}", "日本", "\u{10ffff}", "a\u{0}b", "😀", "\\", "\"", "'", "$", "${", "}", "/", "C:", "c:\\x", "//x", "\\\\x"];
const PLATFORMS: &[&str] = &["linux/amd64", "windows/amd64", "windows", "linux/arm/v7", "linux/arm64/v8", "$TARGETPLATFORM", "bogus/x", "linux//", "€/€"];

fn word(r: &mut Rng) -> String {
    let mut s = String::new();
    for _ in 0..1 + r.below(4) {
        if r.chance(30) {
            s.push_str(r.pick(ODD));
        } else {
            s.push_str(r.pick(&["a", "x", "dir", "app", "A", "_1"]));
        }
    }
    s
}

fn nested(r: &mut Rng, depth: usize) -> String {
    let ops = ["${A:-", "${A:+", "${A#", "${A%%", "${A/", "${A//", "\"${A:-"];
    let mut open = String::new();
    let mut close = String::new();
    for _ in 0..depth {
        let op = r.pick(&ops);
        open.push_str(op);
        close.insert_str(0, if op.starts_with('"') { "}\"" } else if op.ends_with('/') { "/x}" } else { "}" });
    }
    format!("{open}{}{close}", word(r))
}

fn expansion(r: &mut Rng) -> String {
    match r.below(9) {
        0 => {
            let depth = r.count();
            nested(r, depth)
        }
        1 => "$A".repeat(1 + r.below(64)),
        2 => format!("${{V//{}/{}}}", r.pick(&["*", "?", "a*", "**", "*a*b*"]), "$0".repeat(1 + r.below(2000))),
        3 => format!("${{V/{}/}}", "*".repeat(1 + r.count() * 10)),
        4 => format!("${{V%%{}}}", "*a".repeat(1 + r.count())),
        5 => format!("<<{}", word(r)),
        6 => word(r),
        7 => format!("${{{}}}", word(r)),
        _ => "${V:?boom}".into(),
    }
}

fn mount(r: &mut Rng, stages: usize) -> String {
    let from = if r.chance(60) && stages > 0 { format!("s{}", r.below(stages + 2)) } else { r.pick(&["img", "evil", "scratch", "x:1", "€"]).into() };
    let kind = r.pick(&["bind", "cache", "tmpfs", "secret", "ssh", "bogus"]);
    let mut m = format!("--mount=type={kind},target=/{}", word(r));
    if r.chance(70) {
        m.push_str(&format!(",from={from}"));
    }
    for _ in 0..r.below(4) {
        m.push_str(r.pick(&[",rw", ",source=/../..", ",sharing=locked", ",id=x", ",mode=0777", ",uid=-1", ",size=99999999999999", ",required", ",env=A"]));
    }
    m
}

/// One random Dockerfile and the base image config every lookup answers.
fn case(r: &mut Rng) -> (String, Vec<u8>) {
    let mut df = String::new();
    if r.chance(30) {
        df.push_str(&format!("ARG V={}\n", "v".repeat(r.count())));
    }
    let stages = 1 + if r.chance(15) { r.count() } else { r.below(6) };
    for i in 0..stages {
        let base = match r.below(6) {
            0 => format!("s{}", r.below(stages + 1)),
            1 => "scratch".into(),
            2 => "evil".into(),
            3 => format!("img:{}", word(r)),
            _ if i > 0 => format!("s{}", i - 1),
            _ => "scratch".into(),
        };
        let platform = if r.chance(20) { format!("--platform={} ", r.pick(PLATFORMS)) } else { String::new() };
        df.push_str(&format!("FROM {platform}{base} AS s{i}\n"));
        for _ in 0..if r.chance(10) { r.count() } else { r.below(6) } {
            let line = match r.below(14) {
                0 => format!("ENV A={}", expansion(r)),
                1 => format!("ARG B{}={}", r.below(1000), expansion(r)),
                2 => format!("RUN {} echo {}", mount(r, stages), expansion(r)),
                3 => format!("COPY --from=s{} /{} /{}", r.below(stages + 2), word(r), word(r)),
                4 => format!("COPY --from={} /x /y", r.pick(&["evil", "img", "0", "-1", "99999", "€"])),
                5 => format!("ONBUILD {}", r.pick(&["COPY --from=s0 /x /y", "RUN true", "ONBUILD RUN x", "FROM x", "RUN --mount=from=s1,target=/m true"])),
                6 => format!("EXPOSE{}", format!(" {}", r.pick(&["0-65535", "80", "1-2/udp", "x"])).repeat(1 + r.below(50))),
                7 => format!("WORKDIR {}", word(r)),
                8 => format!("LABEL {}={}", word(r), expansion(r)),
                9 => format!("COPY <<{w}\n{}\n{w}", expansion(r), w = word(r).replace(['\n', '\0'], "")),
                10 => format!("USER {}", word(r)),
                11 => format!("ADD {} /d/", r.pick(&["http://x/a.tar", "a.tar", "git@x:y", "€"])),
                12 => format!("CMD [\"{}\"]", word(r)),
                _ => format!("HEALTHCHECK CMD {}", word(r)),
            };
            df.push_str(&line);
            df.push('\n');
            if df.len() > MAX_TEXT {
                break;
            }
        }
        if df.len() > MAX_TEXT {
            break;
        }
    }
    let onbuild: Vec<String> = (0..r.below(4))
        .map(|_| r.pick(&["COPY --from=evil /x /x", "COPY --from=img /x /x", "RUN true", "RUN --mount=from=evil,target=/m true", "COPY --from=s0 /a /b", "ONBUILD RUN x"]).to_owned())
        .collect();
    let os = if r.chance(15) { "windows" } else { "linux" };
    let env = if r.chance(20) { format!(",\"Env\":[\"A={}\"]", "a".repeat(r.count() * 100)) } else { String::new() };
    let config = format!("{{\"architecture\":\"amd64\",\"os\":\"{os}\",\"config\":{{\"OnBuild\":{}{env}}},\"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[]}}}}", serde_json::to_string(&onbuild).unwrap());
    (df, config.into_bytes())
}

struct Images(Vec<u8>);

impl ImageSource for Images {
    fn resolve(&self, r: &str, _: &ports::Platform) -> Result<ResolvedImage, Error> {
        if r.contains("missing") {
            return Err(Error::NotFound(r.into()));
        }
        let d = Digest::parse(&format!("sha256:{}", "c".repeat(64))).unwrap();
        Ok(ResolvedImage { reference: r.to_owned(), root_digest: d.clone(), manifest_digest: d.clone(), config_digest: d, layers: Vec::new() })
    }
    fn fetch_config(&self, _: &ResolvedImage) -> Result<Vec<u8>, Error> {
        Ok(self.0.clone())
    }
    fn fetch_layer(&self, _: &ResolvedImage, _: &LayerBlob, _: &mut dyn std::io::Write) -> Result<(), Error> {
        Err(Error::NotFound("layer".into()))
    }
}

#[test]
fn random_hostile_dockerfiles_end_within_their_budgets() {
    let cases: usize = std::env::var("KIRI_FUZZ_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(2000);
    let seed: u64 = std::env::var("KIRI_FUZZ_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x6b69_7269_6275_696c);
    let mut r = Rng(seed);
    let began = Instant::now();
    let (mut ok, mut refused, mut worst_peak, mut worst_time) = (0usize, 0usize, 0usize, Duration::ZERO);
    for n in 0..cases {
        let (df, config) = case(&mut r);
        let images = Images(config);
        let opts = Options { build_platform: Platform::new("linux", "amd64", ""), ..Options::default() };
        // the watchdog: past the time bound the build is cancelled, and a
        // case that still does not end fails the test
        let cancel = opts.cancel.clone();
        let done = std::sync::atomic::AtomicBool::new(false);
        let before = LIVE.load(Relaxed);
        PEAK.store(before, Relaxed);
        let t = Instant::now();
        let result = std::thread::scope(|s| {
            s.spawn(|| {
                while !done.load(Relaxed) {
                    if t.elapsed() > TIME_BOUND {
                        cancel.cancel();
                    }
                    assert!(t.elapsed() < TIME_BOUND * 2, "case {n} (seed {seed}) did not end after its cancel:\n{}", df.chars().take(400).collect::<String>());
                    std::thread::sleep(Duration::from_millis(10));
                }
            });
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| convert::convert(df.as_bytes(), &opts, &images).result.map(drop).map_err(|e| e.message)));
            done.store(true, Relaxed);
            r
        });
        let took = t.elapsed();
        let peak = PEAK.load(Relaxed).saturating_sub(before);
        if peak >= MEMORY_BOUND || took >= TIME_BOUND || result.is_err() {
            let _ = std::fs::write(std::env::temp_dir().join("kiri-fuzz-case.txt"), &df);
            let _ = std::fs::write(std::env::temp_dir().join("kiri-fuzz-config.json"), &images.0);
        }
        let Ok(result) = result else { panic!("case {n} (seed {seed}) panicked:\n{}", df.chars().take(400).collect::<String>()) };
        assert!(peak < MEMORY_BOUND, "case {n} (seed {seed}) held {} MiB:\n{}", peak >> 20, df.chars().take(400).collect::<String>());
        assert!(took < TIME_BOUND, "case {n} (seed {seed}) took {took:?}:\n{}", df.chars().take(400).collect::<String>());
        if took > Duration::from_secs(1) || std::env::var_os("KIRI_FUZZ_VERBOSE").is_some() {
            eprintln!("case {n}: {took:?}, {} MiB, {} bytes: {:?}", peak >> 20, df.len(), result.as_ref().err().map(|e| e.chars().take(90).collect::<String>()));
        }
        worst_peak = worst_peak.max(peak);
        worst_time = worst_time.max(took);
        match result {
            Ok(()) => ok += 1,
            Err(_) => refused += 1,
        }
    }
    eprintln!("{cases} cases (seed {seed}): {ok} planned, {refused} refused; worst {} MiB, {worst_time:?}; {:?} in all", worst_peak >> 20, began.elapsed());
}
