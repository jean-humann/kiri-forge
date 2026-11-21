//! The build context against BuildKit's own results: `.dockerignore`
//! reading, pattern matching and the filtered walk
//! (`golden/vectors/{dockerignore_read,dockerignore_match,walk}.json`).
//!
//! Each test checks every vector, prints how many passed, failed and were
//! skipped, and fails if any vector failed.

mod common;

use std::collections::HashMap;
use std::path::Path;

use common::{TempDir, b64, build_tree, needs_root, strings, vectors};
use kiri_forge::context::{Entry, FilterOpt, Kind, MatchInfo, PatternMatcher, hardlink_reset, read_all, walk};
use serde_json::{Value, json};

fn report(area: &str, pass: usize, fails: &[String], skipped: &[String]) {
    eprintln!("{area}: {pass} passed, {} failed, {} skipped", fails.len(), skipped.len());
    for s in skipped {
        eprintln!("  skipped {s}");
    }
    for f in fails.iter().take(40) {
        eprintln!("  FAIL {f}");
    }
    assert!(fails.is_empty(), "{area}: {} of {} vectors failed", fails.len(), pass + fails.len());
}

fn compiled(pm: &PatternMatcher) -> Value {
    Value::Array(
        pm.patterns()
            .iter()
            .map(|p| json!({"string": String::from_utf8_lossy(p.text()), "exclusion": p.exclusion()}))
            .collect(),
    )
}

#[test]
fn dockerignore_read() {
    let mut pass = 0;
    let mut fails = Vec::new();
    let Some(all) = vectors("dockerignore_read") else { return };
    for v in all {
        let name = v["name"].as_str().unwrap();
        let input = b64(v["input_base64"].as_str().unwrap());
        let mut got = serde_json::Map::new();
        match read_all(&input) {
            Err(e) => {
                got.insert("patterns".into(), Value::Null);
                got.insert("error".into(), json!(e.to_string()));
            }
            Ok(p) => {
                let lossy: Vec<String> = p.iter().map(|x| String::from_utf8_lossy(x).into_owned()).collect();
                got.insert("patterns".into(), json!(lossy));
                if p.iter().any(|x| std::str::from_utf8(x).is_err()) {
                    let enc: Vec<Value> = p.iter().map(|x| json!(x)).collect();
                    got.insert("patterns_bytes".into(), Value::Array(enc));
                }
                match PatternMatcher::new(&p) {
                    // the generator writes `compiled` with omitempty
                    Ok(pm) if !pm.patterns().is_empty() => {
                        got.insert("compiled".into(), compiled(&pm));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        got.insert("compile_error".into(), json!(e.to_string()));
                    }
                }
            }
        }
        let mut want = serde_json::Map::new();
        want.insert("patterns".into(), v["patterns"].clone());
        if let Some(e) = v.get("error") {
            want.insert("error".into(), e.clone());
        }
        if let Some(pb) = v.get("patterns_base64") {
            let enc: Vec<Value> = strings(pb).iter().map(|x| json!(b64(x))).collect();
            want.insert("patterns_bytes".into(), Value::Array(enc));
        }
        for k in ["compiled", "compile_error"] {
            if let Some(x) = v.get(k) {
                want.insert(k.into(), x.clone());
            }
        }
        if got == want {
            pass += 1;
        } else {
            fails.push(format!("{name}: want {} got {}", Value::Object(want), Value::Object(got)));
        }
    }
    report("dockerignore_read", pass, &fails, &[]);
}

fn opt(include: &[String], exclude: &[String], follow: &[String]) -> FilterOpt {
    let b = |l: &[String]| l.iter().map(|s| s.as_bytes().to_vec()).collect();
    FilterOpt { include_patterns: b(include), exclude_patterns: b(exclude), follow_paths: b(follow) }
}

fn walk_all(root: &Path, opt: &FilterOpt) -> Result<Vec<Entry>, String> {
    let mut out = Vec::new();
    walk(root, opt, |e| {
        out.push(e.clone());
        Ok(kiri_forge::context::Control::Continue)
    })
    .map_err(|e| e.to_string())?;
    Ok(out)
}

#[test]
fn dockerignore_match() {
    let mut pass = 0;
    let mut fails = Vec::new();
    let Some(all) = vectors("dockerignore_match") else { return };
    for v in all {
        let name = v["name"].as_str().unwrap().to_string();
        let patterns = strings(&v["patterns"]);
        if let Some(di) = v.get("dockerignore") {
            let read: Vec<String> = match read_all(di.as_str().unwrap().as_bytes()) {
                Ok(l) => l.into_iter().map(|p| String::from_utf8_lossy(&p).into_owned()).collect(),
                Err(e) => vec![format!("<error {e}>")],
            };
            if read != patterns {
                fails.push(format!("{name}: read_all gave {read:?}, want {patterns:?}"));
                continue;
            }
        }
        let mut problems = Vec::new();
        let pm = match PatternMatcher::new(&patterns) {
            Ok(pm) => {
                if let Some(e) = v.get("compile_error") {
                    problems.push(format!("compiled, want error {e}"));
                }
                Some(pm)
            }
            Err(e) => {
                if v.get("compile_error").and_then(|x| x.as_str()) != Some(&e.to_string()) {
                    problems.push(format!("compile error {e:?}, want {:?}", v.get("compile_error")));
                }
                None
            }
        };

        // the tree holding every listed path, walked with the patterns as
        // excludes and as includes
        let tmp = TempDir::new("match");
        let tree: Vec<Value> = v["paths"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                let path = p["path"].as_str().unwrap();
                if p["is_dir"].as_bool().unwrap() {
                    json!({"path": path, "type": "dir"})
                } else {
                    json!({"path": path, "content": path})
                }
            })
            .collect();
        build_tree(&tmp.0, &Value::Array(tree), 1_000_000_000, "ctx", &[]);
        let ex = walk_all(&tmp.0, &opt(&[], &patterns, &[]));
        let inc = walk_all(&tmp.0, &opt(&patterns, &[], &[]));
        let want_err = v.get("walk_error").and_then(|x| x.as_str()).map(String::from);
        let got_err = match (&ex, &inc) {
            (Ok(_), Ok(_)) => None,
            _ => Some(format!(
                "{} / {}",
                ex.as_ref().err().map(String::as_str).unwrap_or("<nil>"),
                inc.as_ref().err().map(String::as_str).unwrap_or("<nil>")
            )),
        };
        if got_err != want_err {
            problems.push(format!("walk error {got_err:?}, want {want_err:?}"));
        }
        let visited = |r: &Result<Vec<Entry>, String>| -> Vec<String> {
            r.as_ref().map(|l| l.iter().map(|e| String::from_utf8_lossy(&e.path).into_owned()).collect()).unwrap_or_default()
        };
        let (vex, vin) = (visited(&ex), visited(&inc));

        for p in v["paths"].as_array().unwrap() {
            let path = p["path"].as_str().unwrap();
            if p["walk_visited_exclude"].as_bool().unwrap() != vex.iter().any(|x| x == path) {
                problems.push(format!("{path}: walk_visited_exclude want {}", p["walk_visited_exclude"]));
            }
            if p["walk_visited_include"].as_bool().unwrap() != vin.iter().any(|x| x == path) {
                problems.push(format!("{path}: walk_visited_include want {}", p["walk_visited_include"]));
            }
            let Some(pm) = &pm else { continue };
            let m1 = pm.matches(path.as_bytes());
            let m2 = pm.matches_or_parent_matches(path.as_bytes());
            let mut info = MatchInfo::default();
            let mut m3 = Ok(false);
            let parts: Vec<&str> = path.split('/').collect();
            for i in 0..parts.len() {
                match pm.matches_using_parent_results(parts[..=i].join("/").as_bytes(), &info) {
                    Ok((m, next)) => {
                        m3 = Ok(m);
                        info = next;
                    }
                    Err(e) => {
                        m3 = Err(e);
                        break;
                    }
                }
            }
            let errs: Vec<String> =
                [&m1, &m2, &m3].iter().filter_map(|r| r.as_ref().err().map(|e| e.to_string())).collect();
            if let Some(want) = p.get("match_error") {
                if errs.join("\n") != want.as_str().unwrap() {
                    problems.push(format!("{path}: errors {errs:?}, want {want}"));
                }
                continue;
            }
            if !errs.is_empty() {
                problems.push(format!("{path}: unexpected errors {errs:?}"));
                continue;
            }
            for (got, key) in [(m1, "matches"), (m2, "matches_or_parent_matches"), (m3, "matches_using_parent_results")] {
                let got = got.unwrap();
                if p[key].as_bool() != Some(got) {
                    problems.push(format!("{path}: {key} got {got}"));
                }
            }
        }
        if problems.is_empty() {
            pass += 1;
        } else {
            fails.push(format!("{name} {patterns:?}: {}", problems.join("; ")));
        }
    }
    report("dockerignore_match", pass, &fails, &[]);
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::File => "file",
        Kind::Dir => "dir",
        Kind::Symlink => "symlink",
        Kind::Fifo => "fifo",
        Kind::CharDev => "chardev",
        Kind::BlockDev => "blockdev",
    }
}

fn label(labels: &HashMap<i64, String>, ns: i64) -> String {
    labels.get(&ns).cloned().unwrap_or_else(|| format!("unlabelled:{ns}"))
}

/// The vectors were recorded on Linux, where a symlink's mode is always
/// 0777. On macOS a link has a mode of its own (0755 under the usual
/// umask) and lstat gives it, to BuildKit's client as to this walk; the
/// mode the walk is held to there is the link's own. (The copy rules and
/// the context checksum take a link as 0777 either way.)
fn host_link_modes(src: &Path, want: &mut Value) {
    if cfg!(target_os = "linux") {
        return;
    }
    use std::os::unix::fs::PermissionsExt as _;
    for e in want.as_array_mut().into_iter().flatten() {
        if e["type"] == "symlink"
            && let Some(p) = e["path"].as_str()
        {
            let m = std::fs::symlink_metadata(src.join(p)).unwrap().permissions().mode() & 0o7777;
            e["mode"] = json!(format!("{m:04o}"));
        }
    }
}

fn visited_json(entries: &[Entry], labels: &HashMap<i64, String>) -> Value {
    Value::Array(
        entries
            .iter()
            .map(|e| {
                let mut m = serde_json::Map::new();
                m.insert("path".into(), json!(String::from_utf8_lossy(&e.path)));
                m.insert("type".into(), json!(kind_name(e.kind)));
                m.insert("mode".into(), json!(format!("{:04o}", e.mode)));
                m.insert("uid".into(), json!(e.uid));
                m.insert("gid".into(), json!(e.gid));
                m.insert("size".into(), json!(e.size));
                if !e.linkname.is_empty() {
                    m.insert("linkname".into(), json!(String::from_utf8_lossy(&e.linkname)));
                }
                m.insert("mtime".into(), json!(label(labels, e.mtime_ns)));
                Value::Object(m)
            })
            .collect(),
    )
}

/// The tree `fsutil.Receive` writes from what the walk sends: the sender
/// resets hardlinks whose first path was filtered out, and the receiver
/// writes each entry with its walk-time metadata. Built from the walk
/// rather than by a transfer; contents come from the source tree.
fn received_json(root: &Path, entries: &[Entry], labels: &HashMap<i64, String>) -> Value {
    let mut sent = entries.to_vec();
    hardlink_reset(&mut sent);
    let mut first: HashMap<String, String> = HashMap::new();
    let mut out = Vec::new();
    for e in &sent {
        let path = String::from_utf8_lossy(&e.path).into_owned();
        let mut m = serde_json::Map::new();
        m.insert("path".into(), json!(path));
        m.insert("type".into(), json!(kind_name(e.kind)));
        let mode = if e.kind == Kind::Symlink { String::new() } else { format!("{:04o}", e.mode) };
        m.insert("mode".into(), json!(mode));
        m.insert("uid".into(), json!(e.uid));
        m.insert("gid".into(), json!(e.gid));
        let mut mtime = e.mtime_ns;
        match e.kind {
            Kind::File => {
                // a hardlink takes its data and times from the first path
                let src = if e.linkname.is_empty() { &e.path } else { &e.linkname };
                if let Some(o) = sent.iter().find(|o| &o.path == src) {
                    mtime = o.mtime_ns;
                }
                let data = std::fs::read(root.join(String::from_utf8_lossy(src).as_ref())).unwrap();
                m.insert("size".into(), json!(data.len()));
                match std::str::from_utf8(&data) {
                    Ok(s) if data.len() <= 512 => {
                        m.insert("content".into(), json!(s));
                    }
                    _ => {
                        use sha2::Digest;
                        let h = sha2::Sha256::digest(&data);
                        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
                        m.insert("sha256".into(), json!(hex));
                    }
                }
            }
            Kind::Symlink => {
                m.insert("target".into(), json!(String::from_utf8_lossy(&e.linkname)));
            }
            Kind::CharDev | Kind::BlockDev => {
                m.insert("major".into(), json!(e.dev_major));
                m.insert("minor".into(), json!(e.dev_minor));
            }
            _ => {}
        }
        m.insert("mtime".into(), json!(label(labels, mtime)));
        if e.kind == Kind::File {
            let key = if e.linkname.is_empty() { path.clone() } else { String::from_utf8_lossy(&e.linkname).into_owned() };
            if let Some(f) = first.get(&key) {
                m.insert("hardlink_of".into(), json!(f));
            } else {
                first.insert(key, path.clone());
            }
        }
        out.push(Value::Object(m));
    }
    Value::Array(out)
}

#[test]
fn walk_vectors() {
    let root_user = common::is_root();
    let mut pass = 0;
    let mut fails = Vec::new();
    let mut skipped = Vec::new();
    let mut reduced = 0;
    let mut received_checked = 0;
    let Some(all) = vectors("walk") else { return };
    for v in all {
        let name = v["name"].as_str().unwrap().to_string();
        // Entries only root can make. Without root the full vector is
        // skipped; the rest of the tree is still checked against the
        // recorded results for the paths that remain.
        let drop = if root_user { Vec::new() } else { needs_root(&v["tree"]) };
        let devices: Vec<String> = drop
            .iter()
            .filter(|p| {
                v["tree"].as_array().unwrap().iter().any(|e| {
                    e["path"].as_str() == Some(p.as_str())
                        && matches!(e["type"].as_str(), Some("chardev") | Some("blockdev"))
                })
            })
            .cloned()
            .collect();
        if !drop.is_empty() {
            skipped.push(format!("{name}: needs root for {drop:?}; checked without {devices:?}"));
            reduced += 1;
        }
        let tmp = TempDir::new("walk");
        let src = tmp.0.join("src");
        let labels = build_tree(&src, &v["tree"], common::CONTEXT_BASE, "context", &devices);
        let o = opt(&strings(&v["include_patterns"]), &strings(&v["exclude_patterns"]), &strings(&v["follow_paths"]));
        let mut problems = Vec::new();
        match walk_all(&src, &o) {
            Err(e) => {
                if v.get("error").and_then(|x| x.as_str()) != Some(e.as_str()) {
                    problems.push(format!("error {e:?}, want {:?}", v.get("error")));
                }
            }
            Ok(entries) => {
                if let Some(e) = v.get("error") {
                    problems.push(format!("no error, want {e}"));
                }
                let keep = |l: &Value| -> Value {
                    Value::Array(
                        l.as_array()
                            .map(|a| {
                                a.iter().filter(|e| !devices.iter().any(|d| e["path"].as_str() == Some(d))).cloned().collect()
                            })
                            .unwrap_or_default(),
                    )
                };
                let mut want = keep(&v["visited"]);
                host_link_modes(&src, &mut want);
                let got = visited_json(&entries, &labels);
                if got != want {
                    problems.push(format!("visited\n    want {want}\n    got  {got}"));
                }
                if v.get("transfer_error").is_none() {
                    let want = keep(&v["received"]);
                    let got = received_json(&src, &entries, &labels);
                    if got != want {
                        problems.push(format!("received\n    want {want}\n    got  {got}"));
                    } else {
                        received_checked += 1;
                    }
                }
            }
        }
        if problems.is_empty() {
            pass += 1;
        } else {
            fails.push(format!("{name}: {}", problems.join("; ")));
        }
    }
    eprintln!("walk: {reduced} vectors checked without their root-only entries, received checked for {received_checked}");
    report("walk", pass, &fails, &skipped);
}
