//! Instruction parsing against BuildKit's results
//! (golden/vectors/instructions.json): stages, every command's fields
//! with upstream's Go names, RUN flags and the linter warnings.

mod dockerfile_common;

use dockerfile_common::{error, input_bytes, ranges, vectors, Score};
use kiri_forge::dockerfile::instructions::{self, CommandInfo, Instruction, Mount, ShellDependantCmdLine};
use kiri_forge::dockerfile::linter::{LintConfig, Linter};
use kiri_forge::dockerfile::parser;
use serde_json::{json, Map, Value};

/// A list Go marshals as null when it is nil (no element was ever added).
fn nil_list<T: serde::Serialize>(v: &[T]) -> Value {
    if v.is_empty() {
        Value::Null
    } else {
        json!(v)
    }
}

fn shell_dependant(c: &ShellDependantCmdLine, nil_if_empty: bool, m: &mut Map<String, Value>) {
    m.insert("CmdLine".into(), if nil_if_empty { nil_list(&c.cmd_line) } else { json!(c.cmd_line) });
    let files: Vec<Value> = c.files.iter().map(|f| json!({"Name": f.name, "Data": f.data, "Chomp": f.chomp})).collect();
    m.insert("Files".into(), nil_list(&files));
    m.insert("PrependShell".into(), json!(c.prepend_shell));
}

fn kvps(v: &[instructions::KeyValuePair]) -> Value {
    Value::Array(v.iter().map(|p| json!({"Key": p.key, "Value": p.value, "NoDelim": p.no_delim})).collect())
}

fn sources(s: &instructions::SourcesAndDest, m: &mut Map<String, Value>) {
    m.insert("DestPath".into(), json!(s.dest_path));
    m.insert("SourcePaths".into(), nil_list(&s.source_paths));
    let c: Vec<Value> = s.source_contents.iter().map(|c| json!({"Path": c.path, "Data": c.data, "Expand": c.expand})).collect();
    m.insert("SourceContents".into(), nil_list(&c));
}

fn nanos(d: std::time::Duration) -> u128 {
    d.as_nanos()
}

fn fields(i: &Instruction) -> Value {
    let mut m = Map::new();
    match i {
        Instruction::Env(c) => {
            m.insert("Env".into(), kvps(&c.env));
        }
        Instruction::Label(c) => {
            m.insert("Labels".into(), kvps(&c.labels));
        }
        Instruction::Maintainer(c) => {
            m.insert("Maintainer".into(), json!(c.maintainer));
        }
        Instruction::Add(c) => {
            sources(&c.sources, &mut m);
            m.insert("Chown".into(), json!(c.chown));
            m.insert("Chmod".into(), json!(c.chmod));
            m.insert("Link".into(), json!(c.link));
            m.insert("ExcludePatterns".into(), nil_list(&c.exclude_patterns));
            m.insert("KeepGitDir".into(), json!(c.keep_git_dir));
            m.insert("Checksum".into(), json!(c.checksum));
            m.insert("Unpack".into(), json!(c.unpack));
        }
        Instruction::Copy(c) => {
            sources(&c.sources, &mut m);
            m.insert("From".into(), json!(c.from));
            m.insert("Chown".into(), json!(c.chown));
            m.insert("Chmod".into(), json!(c.chmod));
            m.insert("Link".into(), json!(c.link));
            m.insert("ExcludePatterns".into(), nil_list(&c.exclude_patterns));
            m.insert("Parents".into(), json!(c.parents));
        }
        Instruction::Onbuild(c) => {
            m.insert("Expression".into(), json!(c.expression));
        }
        Instruction::Workdir(c) => {
            m.insert("Path".into(), json!(c.path));
        }
        Instruction::Run(c) => {
            shell_dependant(&c.cmd, false, &mut m);
            m.insert("FlagsUsed".into(), json!(c.flags_used));
        }
        Instruction::Cmd(c) => shell_dependant(&c.cmd, false, &mut m),
        Instruction::Entrypoint(c) => shell_dependant(&c.cmd, true, &mut m),
        Instruction::HealthCheck(c) => {
            let h = &c.health;
            let mut hm = Map::new();
            if !h.test.is_empty() {
                hm.insert("Test".into(), json!(h.test));
            }
            for (k, d) in [("Interval", h.interval), ("Timeout", h.timeout), ("StartPeriod", h.start_period), ("StartInterval", h.start_interval)] {
                if !d.is_zero() {
                    hm.insert(k.into(), json!(nanos(d) as u64));
                }
            }
            if h.retries != 0 {
                hm.insert("Retries".into(), json!(h.retries));
            }
            m.insert("Health".into(), Value::Object(hm));
        }
        Instruction::Expose(c) => {
            m.insert("Ports".into(), json!(c.ports));
        }
        Instruction::User(c) => {
            m.insert("User".into(), json!(c.user));
        }
        Instruction::Volume(c) => {
            m.insert("Volumes".into(), json!(c.volumes));
        }
        Instruction::StopSignal(c) => {
            m.insert("Signal".into(), json!(c.signal));
        }
        Instruction::Arg(c) => {
            let a: Vec<Value> = c.args.iter().map(|a| json!({"Key": a.key, "Value": a.value, "DocComment": a.doc_comment})).collect();
            m.insert("Args".into(), Value::Array(a));
        }
        Instruction::Shell(c) => {
            m.insert("Shell".into(), json!(c.shell));
        }
    }
    Value::Object(m)
}

fn mount(mt: &Mount) -> Value {
    json!({
        "Type": mt.mount_type.as_str(), "From": mt.from, "Source": mt.source, "Target": mt.target,
        "ReadOnly": mt.read_only, "SizeLimit": mt.size_limit, "CacheID": mt.cache_id,
        "CacheSharing": mt.cache_sharing.map(|s| s.as_str()).unwrap_or(""), "Required": mt.required,
        "Env": mt.env, "Mode": mt.mode, "UID": mt.uid, "GID": mt.gid,
    })
}

fn command(info: &CommandInfo, i: &Instruction) -> Value {
    let mut m = Map::new();
    m.insert("type".into(), json!(i.type_name()));
    m.insert("name".into(), json!(info.name));
    m.insert("code".into(), json!(info.code));
    m.insert("location".into(), ranges(&info.location));
    m.insert("comments".into(), json!(info.comments));
    m.insert("fields".into(), fields(i));
    if let Instruction::Run(r) = i {
        if !r.mounts.is_empty() {
            m.insert("mounts".into(), Value::Array(r.mounts.iter().map(mount).collect()));
        }
        m.insert("network".into(), json!(r.network));
        m.insert("security".into(), json!(r.security));
        if !r.devices.is_empty() {
            let d: Vec<Value> = r.devices.iter().map(|d| json!({"Name": d.name, "Required": d.required})).collect();
            m.insert("devices".into(), Value::Array(d));
        }
    }
    Value::Object(m)
}

#[test]
fn instructions_vectors() {
    let mut score = Score::new("instructions.json");
    let Some(all) = vectors("instructions.json") else { return };
    for v in all {
        let input = input_bytes(&v);
        let mut got = Map::new();
        let mut lint = Linter::new(LintConfig::default());
        match parser::parse(&input) {
            Err(e) => {
                got.insert("parse_error".into(), error(&e));
            }
            Ok(res) => match instructions::parse(&res.ast, &mut lint) {
                Err(e) => {
                    got.insert("error".into(), error(&e));
                }
                Ok(df) => {
                    let stages: Vec<Value> = df
                        .stages
                        .iter()
                        .map(|s| {
                            json!({
                                "name": s.name, "base_name": s.base_name, "platform": s.platform,
                                "orig_cmd": s.orig_cmd, "source_code": s.source_code, "doc_comment": s.doc_comment,
                                "location": ranges(&s.location), "comments": s.comments,
                                "commands": s.commands.iter().map(|c| command(&c.info, &c.instruction)).collect::<Vec<_>>(),
                            })
                        })
                        .collect();
                    // The generator writes stages with omitempty: a file of
                    // only ARGs has no "stages" key.
                    if !stages.is_empty() {
                        got.insert("stages".into(), Value::Array(stages));
                    }
                    let meta: Vec<Value> =
                        df.meta_args.iter().map(|a| command(&a.info, &Instruction::Arg(a.arg.clone()))).collect();
                    got.insert("meta_args".into(), Value::Array(meta));
                }
            },
        }
        let lint: Vec<Value> = lint
            .warnings
            .iter()
            .map(|w| json!({"rule": w.rule, "description": w.description, "url": w.url, "message": w.message, "location": ranges(&w.location)}))
            .collect();
        got.insert("lint".into(), Value::Array(lint));

        let name = v["name"].as_str().unwrap_or("?").to_string();
        score.check(&name, &v, &Value::Object(got), &["parse_error", "error", "stages", "meta_args", "lint"]);
    }
    score.finish();
}
