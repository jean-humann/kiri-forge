//! Shared by the Dockerfile golden tests: reading the vector files, the
//! JSON forms of locations and errors, and the per-file score.

#![allow(dead_code)]

use kiri_forge::dockerfile::{Error, Range};
use serde_json::{json, Value};

#[path = "../support/test_data.rs"]
pub mod test_data;

/// The vectors of one golden file, or `None` when the test data is absent
/// (the skip is printed; see `test_data`).
#[track_caller]
pub fn vectors(file: &str) -> Option<Vec<Value>> {
    let path = test_data::golden()?.join("vectors").join(file);
    let path = path.display().to_string();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let mut doc: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {path}: {e}"));
    let count = doc["count"].as_u64().expect("count") as usize;
    let Value::Array(v) = doc["vectors"].take() else { panic!("{path}: no vectors") };
    assert_eq!(v.len(), count, "{path}: count does not match the vectors");
    Some(v)
}

/// The exact input bytes of a Dockerfile vector.
pub fn input_bytes(v: &Value) -> Vec<u8> {
    base64(v["input_base64"].as_str().expect("input_base64"))
}

fn base64(s: &str) -> Vec<u8> {
    let val = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("bad base64 byte {c}"),
        }
    };
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for chunk in s.as_bytes().chunks(4) {
        let n = chunk.iter().take_while(|&&c| c != b'=').count();
        let mut acc = 0u32;
        for (i, &c) in chunk[..n].iter().enumerate() {
            acc |= val(c) << (18 - 6 * i);
        }
        let bytes = [(acc >> 16) as u8, (acc >> 8) as u8, acc as u8];
        out.extend_from_slice(&bytes[..n.saturating_sub(1)]);
    }
    out
}

pub fn range(r: &Range) -> Value {
    json!({"start_line": r.start.line, "start_char": r.start.character, "end_line": r.end.line, "end_char": r.end.character})
}

pub fn ranges(rs: &[Range]) -> Value {
    Value::Array(rs.iter().map(range).collect())
}

pub fn error(e: &Error) -> Value {
    json!({"message": e.message, "locations": e.locations.iter().map(|l| ranges(l)).collect::<Vec<_>>()})
}

/// Counts passes over one file and names the first failures.
pub struct Score {
    file: &'static str,
    total: usize,
    passed: usize,
    failures: Vec<String>,
}

impl Score {
    pub fn new(file: &'static str) -> Score {
        Score { file, total: 0, passed: 0, failures: Vec::new() }
    }

    /// Compares the listed fields of `want` with `got`; a field absent from
    /// both is equal.
    pub fn check(&mut self, name: &str, want: &Value, got: &Value, fields: &[&str]) {
        self.total += 1;
        for f in fields {
            let (w, g) = (&want[*f], &got[*f]);
            if w != g {
                self.failures.push(format!(
                    "{name}: field `{f}`\n    want {}\n    got  {}",
                    short(&w.to_string()),
                    short(&g.to_string())
                ));
                return;
            }
        }
        self.passed += 1;
    }

    pub fn finish(self) {
        println!("{}: {}/{} vectors pass", self.file, self.passed, self.total);
        for f in self.failures.iter().take(8) {
            println!("  FAIL {f}");
        }
        assert!(self.failures.is_empty(), "{}: {}/{} vectors pass, {} fail", self.file, self.passed, self.total, self.failures.len());
    }
}

fn short(s: &str) -> String {
    if s.chars().count() > 600 {
        let cut: String = s.chars().take(600).collect();
        format!("{cut}...")
    } else {
        s.to_string()
    }
}
