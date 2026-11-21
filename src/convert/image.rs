//! The image config a build produces (`dockerspec.DockerOCIImage`), read
//! from a base image's config JSON and written back the way Go's
//! `encoding/json` writes it: struct field order inside `config`, map keys
//! sorted, empty fields left out, `<`, `>` and `&` escaped.
//!
//! The top-level keys are written sorted, as BuildKit's exporter re-marshals
//! them from a map; `created` is
//! never set by the frontend.

use std::collections::BTreeMap;

use serde_json::Value;

use super::platform::Platform;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Healthcheck {
    pub test: Vec<String>,
    /// Nanoseconds, as Go's `time.Duration`.
    pub interval: i64,
    pub timeout: i64,
    pub start_period: i64,
    pub start_interval: i64,
    pub retries: i64,
}

impl Healthcheck {
    /// The history text: Go's `%+v` of the struct.
    pub fn history_text(&self) -> String {
        use super::gofmt::{duration, list};
        format!(
            "HEALTHCHECK {{Test:{} Interval:{} Timeout:{} StartPeriod:{} StartInterval:{} Retries:{}}}",
            list(&self.test),
            duration(self.interval),
            duration(self.timeout),
            duration(self.start_period),
            duration(self.start_interval),
            self.retries
        )
    }
}

/// `config` of the image. Empty vectors and maps are "not set": every
/// field is `omitempty` in Go, so empty and absent write the same.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Config {
    pub user: String,
    pub exposed_ports: BTreeMap<String, ()>,
    pub env: Vec<String>,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub volumes: BTreeMap<String, ()>,
    pub working_dir: String,
    pub labels: BTreeMap<String, String>,
    pub stop_signal: String,
    pub args_escaped: bool,
    pub healthcheck: Option<Healthcheck>,
    pub on_build: Vec<String>,
    pub shell: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct History {
    /// RFC 3339 text, kept as given (base images) or set from SOURCE_DATE_EPOCH.
    pub created: Option<String>,
    pub created_by: String,
    pub author: String,
    pub comment: String,
    pub empty_layer: bool,
}

/// The comment BuildKit's Dockerfile frontend puts on its history entries.
pub const HISTORY_COMMENT: &str = "buildkit.dockerfile.v0";

impl History {
    /// An entry the frontend writes (`commitToHistory`).
    pub fn step(created_by: String, with_layer: bool, created: Option<String>) -> History {
        History { created, created_by, author: String::new(), comment: HISTORY_COMMENT.into(), empty_layer: !with_layer }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Image {
    pub created: Option<String>,
    pub author: String,
    pub platform: Platform,
    pub config: Config,
    pub rootfs_type: String,
    /// None writes `"diff_ids":null`, as Go writes a nil slice.
    pub diff_ids: Option<Vec<String>>,
    pub history: Vec<History>,
}

impl Image {
    /// About how many bytes a copy of this image takes: its strings and a
    /// little for each entry. What the conversion's budget is charged when
    /// a stage copies the image of the stage it is built on.
    pub fn bytes(&self) -> usize {
        let strs = |v: &[String]| v.iter().map(|s| s.len() + 24).sum::<usize>();
        let c = &self.config;
        let mut n = strs(&c.env) + strs(&c.entrypoint) + strs(&c.cmd) + strs(&c.on_build) + strs(&c.shell);
        n += c.exposed_ports.keys().chain(c.volumes.keys()).map(|k| k.len() + 48).sum::<usize>();
        n += c.labels.iter().map(|(k, v)| k.len() + v.len() + 72).sum::<usize>();
        n += c.healthcheck.as_ref().map_or(0, |h| strs(&h.test));
        n += self.diff_ids.as_deref().map_or(0, strs);
        n += self.history.iter().map(|h| std::mem::size_of::<History>() + h.created_by.len() + h.comment.len() + h.author.len() + h.created.as_ref().map_or(0, String::len) + 64).sum::<usize>();
        n + c.user.len() + c.working_dir.len() + 256
    }

    /// `emptyImage`: what `FROM scratch` starts from.
    pub fn empty(platform: &Platform) -> Image {
        let mut img = Image { platform: platform.clone(), rootfs_type: "layers".into(), ..Image::default() };
        img.config.working_dir = "/".into();
        if platform.os != "windows" {
            img.config.env = vec![format!("PATH={}", super::util::default_path_env(&platform.os))];
        }
        img
    }

    /// Reads an image config the way `json.Unmarshal` into DockerOCIImage
    /// does: unknown fields dropped, keys matched case-insensitively after
    /// an exact match, `null` the same as absent.
    pub fn from_json(data: &[u8]) -> Result<Image, String> {
        let v: Value = serde_json::from_slice(data).map_err(|e| format!("failed to parse image config: {e}"))?;
        let Value::Object(_) = &v else {
            if v.is_null() {
                return Ok(Image::default());
            }
            return Err("failed to parse image config: json: cannot unmarshal into Go value of type dockerspec.DockerOCIImage".into());
        };
        let mut img = Image {
            created: str_field(&v, "created")?.filter(|s| !s.is_empty()),
            author: str_field(&v, "author")?.unwrap_or_default(),
            ..Image::default()
        };
        img.platform.architecture = str_field(&v, "architecture")?.unwrap_or_default();
        img.platform.os = str_field(&v, "os")?.unwrap_or_default();
        img.platform.os_version = str_field(&v, "os.version")?.unwrap_or_default();
        img.platform.os_features = list_field(&v, "os.features")?;
        img.platform.variant = str_field(&v, "variant")?.unwrap_or_default();
        if let Some(c) = field(&v, "config").filter(|c| !c.is_null()) {
            img.config = config_from(c)?;
        }
        if let Some(r) = field(&v, "rootfs").filter(|r| !r.is_null()) {
            img.rootfs_type = str_field(r, "type")?.unwrap_or_default();
            img.diff_ids = match field(r, "diff_ids") {
                None | Some(Value::Null) => None,
                Some(_) => Some(list_field(r, "diff_ids")?),
            };
        }
        if let Some(Value::Array(h)) = field(&v, "history") {
            for e in h {
                img.history.push(History {
                    created: str_field(e, "created")?,
                    created_by: str_field(e, "created_by")?.unwrap_or_default(),
                    author: str_field(e, "author")?.unwrap_or_default(),
                    comment: str_field(e, "comment")?.unwrap_or_default(),
                    empty_layer: bool_field(e, "empty_layer")?,
                });
            }
        }
        Ok(img)
    }

    /// The config JSON, as the frontend hands it to the exporter: no
    /// `created` unless one is set.
    pub fn to_json(&self) -> String {
        self.write(false)
    }

    /// The config JSON as the exporter writes it into the image: `created`
    /// always, `null` when none is set (`patchImageConfig` marshals the
    /// last history time, a nil pointer when no entry has one).
    pub fn to_exported_json(&self) -> String {
        self.write(true)
    }

    fn write(&self, exported: bool) -> String {
        let mut w = Obj::default();
        // sorted top-level keys
        w.str("architecture", &self.platform.architecture, false);
        w.str("author", &self.author, true);
        w.raw("config", &config_json(&self.config));
        match &self.created {
            Some(c) => w.str("created", c, false),
            None if exported => w.raw("created", "null"),
            None => {}
        }
        let mut hist = String::from("[");
        for (i, h) in self.history.iter().enumerate() {
            if i > 0 {
                hist.push(',');
            }
            let mut e = Obj::default();
            if let Some(c) = &h.created {
                e.str("created", c, false);
            }
            e.str("created_by", &h.created_by, true);
            e.str("author", &h.author, true);
            e.str("comment", &h.comment, true);
            if h.empty_layer {
                e.raw("empty_layer", "true");
            }
            hist.push_str(&e.finish());
        }
        hist.push(']');
        if !self.history.is_empty() {
            w.raw("history", &hist);
        }
        w.str("os", &self.platform.os, false);
        w.list("os.features", &self.platform.os_features, true);
        w.str("os.version", &self.platform.os_version, true);
        let mut r = Obj::default();
        r.str("type", &self.rootfs_type, false);
        match &self.diff_ids {
            Some(d) => r.list("diff_ids", d, false),
            None => r.raw("diff_ids", "null"),
        }
        w.raw("rootfs", &r.finish());
        w.str("variant", &self.platform.variant, true);
        w.finish()
    }
}

fn config_json(c: &Config) -> String {
    let mut w = Obj::default();
    w.str("User", &c.user, true);
    w.set("ExposedPorts", &c.exposed_ports);
    w.list("Env", &c.env, true);
    w.list("Entrypoint", &c.entrypoint, true);
    w.list("Cmd", &c.cmd, true);
    w.set("Volumes", &c.volumes);
    w.str("WorkingDir", &c.working_dir, true);
    if !c.labels.is_empty() {
        let mut l = Obj::default();
        for (k, v) in &c.labels {
            l.str(k, v, false);
        }
        w.raw("Labels", &l.finish());
    }
    w.str("StopSignal", &c.stop_signal, true);
    if c.args_escaped {
        w.raw("ArgsEscaped", "true");
    }
    if let Some(h) = &c.healthcheck {
        let mut o = Obj::default();
        o.list("Test", &h.test, true);
        for (k, v) in [("Interval", h.interval), ("Timeout", h.timeout), ("StartPeriod", h.start_period), ("StartInterval", h.start_interval), ("Retries", h.retries)] {
            if v != 0 {
                o.raw(k, &v.to_string());
            }
        }
        w.raw("Healthcheck", &o.finish());
    }
    w.list("OnBuild", &c.on_build, true);
    w.list("Shell", &c.shell, true);
    w.finish()
}

/// A JSON object being written, keys in the order they are added.
#[derive(Default)]
struct Obj {
    out: String,
}

impl Obj {
    fn key(&mut self, k: &str) {
        self.out.push(if self.out.is_empty() { '{' } else { ',' });
        self.out.push_str(&json_string(k));
        self.out.push(':');
    }
    fn raw(&mut self, k: &str, v: &str) {
        self.key(k);
        self.out.push_str(v);
    }
    fn str(&mut self, k: &str, v: &str, omit_empty: bool) {
        if omit_empty && v.is_empty() {
            return;
        }
        self.raw(k, &json_string(v));
    }
    fn list(&mut self, k: &str, v: &[String], omit_empty: bool) {
        if omit_empty && v.is_empty() {
            return;
        }
        let items: Vec<String> = v.iter().map(|s| json_string(s)).collect();
        self.raw(k, &format!("[{}]", items.join(",")));
    }
    fn set(&mut self, k: &str, v: &BTreeMap<String, ()>) {
        if v.is_empty() {
            return;
        }
        let items: Vec<String> = v.keys().map(|s| format!("{}:{{}}", json_string(s))).collect();
        self.raw(k, &format!("{{{}}}", items.join(",")));
    }
    fn finish(self) -> String {
        if self.out.is_empty() { "{}".into() } else { self.out + "}" }
    }
}

/// A string as Go's `encoding/json` writes it, HTML escaping on.
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Go's field lookup: the exact key, else the first key equal ignoring case.
fn field<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    let o = v.as_object()?;
    o.get(name).or_else(|| o.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v))
}

fn type_err(name: &str, want: &str) -> String {
    format!("failed to parse image config: json: cannot unmarshal into field {name} of type {want}")
}

fn str_field(v: &Value, name: &str) -> Result<Option<String>, String> {
    match field(v, name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(type_err(name, "string")),
    }
}

fn bool_field(v: &Value, name: &str) -> Result<bool, String> {
    match field(v, name) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(type_err(name, "bool")),
    }
}

fn int_field(v: &Value, name: &str) -> Result<i64, String> {
    match field(v, name) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(n)) => n.as_i64().ok_or_else(|| type_err(name, "int64")),
        Some(_) => Err(type_err(name, "int64")),
    }
}

fn list_field(v: &Value, name: &str) -> Result<Vec<String>, String> {
    match field(v, name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|e| match e {
                Value::String(s) => Ok(s.clone()),
                Value::Null => Ok(String::new()),
                _ => Err(type_err(name, "string")),
            })
            .collect(),
        Some(_) => Err(type_err(name, "[]string")),
    }
}

fn set_field(v: &Value, name: &str) -> Result<BTreeMap<String, ()>, String> {
    match field(v, name) {
        None | Some(Value::Null) => Ok(BTreeMap::new()),
        Some(Value::Object(o)) => Ok(o.keys().map(|k| (k.clone(), ())).collect()),
        Some(_) => Err(type_err(name, "map[string]struct {}")),
    }
}

fn config_from(c: &Value) -> Result<Config, String> {
    let labels = match field(c, "Labels") {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(Value::Object(o)) => o
            .iter()
            .map(|(k, v)| match v {
                Value::String(s) => Ok((k.clone(), s.clone())),
                Value::Null => Ok((k.clone(), String::new())),
                _ => Err(type_err("Labels", "string")),
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(type_err("Labels", "map[string]string")),
    };
    let healthcheck = match field(c, "Healthcheck") {
        None | Some(Value::Null) => None,
        Some(h) => Some(Healthcheck {
            test: list_field(h, "Test")?,
            interval: int_field(h, "Interval")?,
            timeout: int_field(h, "Timeout")?,
            start_period: int_field(h, "StartPeriod")?,
            start_interval: int_field(h, "StartInterval")?,
            retries: int_field(h, "Retries")?,
        }),
    };
    Ok(Config {
        user: str_field(c, "User")?.unwrap_or_default(),
        exposed_ports: set_field(c, "ExposedPorts")?,
        env: list_field(c, "Env")?,
        entrypoint: list_field(c, "Entrypoint")?,
        cmd: list_field(c, "Cmd")?,
        volumes: set_field(c, "Volumes")?,
        working_dir: str_field(c, "WorkingDir")?.unwrap_or_default(),
        labels,
        stop_signal: str_field(c, "StopSignal")?.unwrap_or_default(),
        args_escaped: bool_field(c, "ArgsEscaped")?,
        healthcheck,
        on_build: list_field(c, "OnBuild")?,
        shell: list_field(c, "Shell")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scratch_config() {
        let img = Image::empty(&Platform::new("linux", "amd64", ""));
        assert_eq!(
            img.to_json(),
            r#"{"architecture":"amd64","config":{"Env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],"WorkingDir":"/"},"os":"linux","rootfs":{"type":"layers","diff_ids":null}}"#
        );
        let w = Image::empty(&Platform::new("windows", "amd64", ""));
        assert!(w.config.env.is_empty());
    }

    /// The exporter always writes `created`: the last history time, or
    /// `null` when no entry has one, as for `FROM scratch` + `ENV` with no
    /// epoch (`patchImageConfig` marshals a nil time).
    #[test]
    fn the_exported_config_has_a_null_created_when_no_history_has_a_time() {
        let mut img = Image::empty(&Platform::new("linux", "amd64", ""));
        img.history.push(History::step("ENV A=1".into(), false, None));
        assert_eq!(
            img.to_exported_json(),
            concat!(
                r#"{"architecture":"amd64","config":{"Env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],"WorkingDir":"/"},"created":null,"#,
                r#""history":[{"created_by":"ENV A=1","comment":"buildkit.dockerfile.v0","empty_layer":true}],"os":"linux","rootfs":{"type":"layers","diff_ids":null}}"#
            )
        );
        img.created = Some("2024-01-01T00:00:00Z".into());
        assert!(img.to_exported_json().contains(r#""created":"2024-01-01T00:00:00Z","history""#));
    }

    #[test]
    fn config_field_order_and_escaping() {
        let mut img = Image::empty(&Platform::new("linux", "arm64", "v8"));
        img.config.user = "app".into();
        img.config.exposed_ports.insert("80/tcp".into(), ());
        img.config.cmd = vec!["a && b".into()];
        img.config.labels.insert("b".into(), "<x>".into());
        img.config.labels.insert("a".into(), "1".into());
        img.config.args_escaped = true;
        img.config.healthcheck = Some(Healthcheck { test: vec!["NONE".into()], interval: 5, ..Healthcheck::default() });
        img.history.push(History::step("RUN a && b # buildkit".into(), true, None));
        img.history.push(History::step("ENV x=1".into(), false, None));
        assert_eq!(
            img.to_json(),
            concat!(
                r#"{"architecture":"arm64","config":{"User":"app","ExposedPorts":{"80/tcp":{}},"Env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],"#,
                r#""Cmd":["a \u0026\u0026 b"],"WorkingDir":"/","Labels":{"a":"1","b":"\u003cx\u003e"},"ArgsEscaped":true,"Healthcheck":{"Test":["NONE"],"Interval":5}},"#,
                r#""history":[{"created_by":"RUN a \u0026\u0026 b # buildkit","comment":"buildkit.dockerfile.v0"},{"created_by":"ENV x=1","comment":"buildkit.dockerfile.v0","empty_layer":true}],"#,
                r#""os":"linux","rootfs":{"type":"layers","diff_ids":null},"variant":"v8"}"#
            )
        );
    }

    #[test]
    fn reads_base_config() {
        let img = Image::from_json(br#"{"architecture":"amd64","os":"linux","created":"2020-01-01T00:00:00Z","container":"x",
            "config":{"Env":["PATH=/bin"],"cmd":["sh"],"Healthcheck":{"Test":["CMD","true"],"Interval":1000000000},"Volumes":{"/d":{}}},
            "rootfs":{"type":"layers","diff_ids":["sha256:1"]},"history":[{"created_by":"x","empty_layer":true}]}"#)
        .unwrap();
        assert_eq!(img.config.env, vec!["PATH=/bin"]);
        assert_eq!(img.config.cmd, vec!["sh"]);
        assert_eq!(img.config.healthcheck.as_ref().unwrap().interval, 1_000_000_000);
        assert!(img.config.volumes.contains_key("/d"));
        assert_eq!(img.diff_ids, Some(vec!["sha256:1".to_string()]));
        assert!(img.history[0].empty_layer);
        assert_eq!(img.created.as_deref(), Some("2020-01-01T00:00:00Z"));
    }

    #[test]
    fn healthcheck_history_text() {
        let h = Healthcheck { test: vec!["CMD-SHELL".into(), "curl x".into()], interval: 5_000_000_000, timeout: 2_000_000_000, start_period: 1_000_000_000, start_interval: 1_000_000_000, retries: 4 };
        assert_eq!(h.history_text(), "HEALTHCHECK {Test:[CMD-SHELL curl x] Interval:5s Timeout:2s StartPeriod:1s StartInterval:1s Retries:4}");
    }
}
