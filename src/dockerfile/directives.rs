//! Parser directives: `# syntax=`, `# escape=`, `# check=` at the top of a
//! Dockerfile, and the looser syntax detection used to pick a frontend.
//!
//! Ported from BuildKit v0.33.1 `frontend/dockerfile/parser/directives.go`
//! (Apache-2.0, Copyright The BuildKit Authors).
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! BuildKit is Copyright The BuildKit Authors, licensed under the Apache
//! License 2.0. Licence texts and upstream notices are in NOTICE, section
//! "Code ported into Kiri".

use super::json::{self, Value};
use super::parser::{go_string, scan_lines, trim_left_space, Range};

/// A directive found in the leading comment block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    /// Lowercased key: `syntax`, `escape` or `check`.
    pub name: String,
    pub value: String,
    pub location: Vec<Range>,
}

/// A directive found by `detect_syntax` or `parse_directive`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detected {
    /// The value's first space-separated word (the image ref for `syntax`).
    pub value: String,
    /// The whole value, passed on as the frontend's command line.
    pub cmdline: String,
    pub location: Vec<Range>,
}

/// Reads directives line by line with upstream's quirks: the first line
/// that is not a known directive ends the block for good, and a repeated
/// key is an error.
#[derive(Debug, Clone, Default)]
pub struct DirectiveParser {
    line: usize,
    comment: Option<Vec<u8>>,
    seen: Vec<String>,
    done: bool,
}

impl DirectiveParser {
    pub fn new() -> DirectiveParser {
        DirectiveParser::default()
    }

    /// A parser whose line count starts after `line` lines (a skipped shebang).
    pub fn starting_at(line: usize) -> DirectiveParser {
        DirectiveParser { line, ..DirectiveParser::default() }
    }

    /// Changes the comment prefix (`#` by default; `//` for syntax
    /// detection, empty for directives inside a comment's text).
    pub fn set_comment(&mut self, prefix: &str) {
        self.comment = Some(prefix.as_bytes().to_vec());
    }

    /// One line, without its line ending. The error is the exact upstream text.
    pub fn parse_line(&mut self, line: &[u8]) -> Result<Option<Directive>, String> {
        self.line += 1;
        if self.done {
            return Ok(None);
        }
        let prefix = self.comment.get_or_insert_with(|| b"#".to_vec());
        let Some(rest) = line.strip_prefix(prefix.as_slice()) else {
            self.done = true;
            return Ok(None);
        };
        let rest = trim_left_space(rest);
        let Some((key, value)) = match_directive(rest) else {
            self.done = true;
            return Ok(None);
        };
        let k = String::from_utf8_lossy(key).to_lowercase();
        if !matches!(k.as_str(), "syntax" | "escape" | "check") {
            self.done = true;
            return Ok(None);
        }
        if self.seen.contains(&k) {
            return Err(format!("only one {k} parser directive can be used"));
        }
        self.seen.push(k.clone());
        Ok(Some(Directive { name: k, value: go_string(value), location: vec![Range::line(self.line)] }))
    }

    /// Every directive of the leading block, and the error that stopped the
    /// reading if there was one (upstream returns both).
    pub fn parse_all(&mut self, data: &[u8]) -> (Vec<Directive>, Option<String>) {
        let mut out = Vec::new();
        for line in scan_lines(data).0 {
            if self.done {
                break;
            }
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            match self.parse_line(line) {
                Ok(Some(d)) => out.push(d),
                Ok(None) => {}
                Err(e) => return (out, Some(e)),
            }
        }
        (out, None)
    }
}

/// `^([a-zA-Z][a-zA-Z0-9]*)\s*=\s*(.+?)\s*$` as Go's regexp runs it:
/// `\s` is ASCII space, `.` stops at a newline, and the lazy value with a
/// greedy blank run before it means an all-blank value is its last blank.
fn match_directive(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let is_s = |b: u8| matches!(b, b'\t' | b'\n' | b'\x0c' | b'\r' | b' ');
    if !line.first()?.is_ascii_alphabetic() {
        return None;
    }
    let klen = line.iter().take_while(|b| b.is_ascii_alphanumeric()).count();
    let mut i = klen;
    while line.get(i).is_some_and(|&b| is_s(b)) {
        i += 1;
    }
    if line.get(i) != Some(&b'=') {
        return None;
    }
    let r = &line[i + 1..];
    let lead = r.iter().take_while(|&&b| is_s(b)).count();
    for start in (0..=lead).rev() {
        for end in start + 1..=r.len() {
            if r[end - 1] == b'\n' {
                break;
            }
            if r[end..].iter().all(|&b| is_s(b)) {
                return Some((&line[..klen], &r[start..end]));
            }
        }
    }
    None
}

/// The `syntax` directive as frontend selection sees it: also `// syntax=`
/// and a JSON document `{"syntax": "..."}`, after a skipped `#!` line.
pub fn detect_syntax(data: &[u8]) -> Option<Detected> {
    find_directive("syntax", data, true)
}

/// One `#` directive by key, after a skipped `#!` line.
pub fn parse_directive(key: &str, data: &[u8]) -> Option<Detected> {
    find_directive(key, data, false)
}

fn find_directive(key: &str, data: &[u8], any_format: bool) -> Option<Detected> {
    let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    let (data, line) = match data.split(|&b| b == b'\n').next() {
        Some(first) if first.starts_with(b"#!") => (data.get(first.len() + 1..).unwrap_or(b""), 1),
        _ => (data, 0),
    };
    let from_parser = |p: &mut DirectiveParser| {
        let (ds, _) = p.parse_all(data);
        ds.into_iter().find(|d| d.name == key).map(|d| Detected {
            value: d.value.split(' ').next().unwrap_or("").to_string(),
            cmdline: d.value,
            location: d.location,
        })
    };
    if let Some(d) = from_parser(&mut DirectiveParser::starting_at(line)) {
        return Some(d);
    }
    if !any_format {
        return None;
    }
    let mut p = DirectiveParser::starting_at(line);
    p.set_comment("//");
    if let Some(d) = from_parser(&mut p) {
        return Some(d);
    }
    // A repeated key keeps its last value, as in Go's map decoding.
    let Some(Value::Object(members)) = json::parse(&go_string(data)) else { return None };
    match members.iter().rev().find(|(k, _)| k == key) {
        Some((_, Value::String(v))) => Some(Detected { value: v.clone(), cmdline: v.clone(), location: vec![Range::line(line)] }),
        _ => None,
    }
}
