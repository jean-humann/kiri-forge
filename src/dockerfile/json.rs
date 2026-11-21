//! Just enough JSON for the exec form (`["a", "b"]`) and `{"syntax": ...}`
//! detection, with Go's `encoding/json` rules: the whole text must be one
//! valid value, and a bad `\u` surrogate becomes U+FFFD.

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    String(String),
    Array(Vec<Value>),
    /// Members in order; a repeated key keeps its last value when read.
    Object(Vec<(String, Value)>),
    /// Numbers, booleans and null, and an array or object inside another:
    /// the callers only need to know it is not a string.
    Other,
}

/// Parses `text` as one JSON value (surrounding whitespace allowed).
pub(crate) fn parse(text: &str) -> Option<Value> {
    let mut p = P { s: text.as_bytes(), i: 0, text };
    p.ws();
    let v = p.value()?;
    p.ws();
    (p.i == p.s.len()).then_some(v)
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
    text: &'a str,
}

impl P<'_> {
    fn ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.s.get(self.i) {
            self.i += 1;
        }
    }

    fn eat(&mut self, lit: &[u8]) -> bool {
        if self.s[self.i..].starts_with(lit) {
            self.i += lit.len();
            true
        } else {
            false
        }
    }

    /// One value. Arrays and objects open inside one another are a stack,
    /// not a recursion: the text nests as deep as Go's decoder allows
    /// (10000 levels) on any thread's stack. Only the outermost container
    /// keeps what it holds; a container inside it is checked whole and
    /// comes out as `Other` (no caller looks inside one), so nothing as
    /// deep as the text is built, nor dropped by a recursion.
    fn value(&mut self) -> Option<Value> {
        enum Open {
            Array(Vec<Value>),
            Object(Vec<(String, Value)>, String),
        }
        let mut open: Vec<Open> = Vec::new();
        loop {
            // Go's decoder stops at 10000 levels of nesting.
            if open.len() > 10000 {
                return None;
            }
            let mut v = match *self.s.get(self.i)? {
                b'"' => Value::String(self.string()?),
                b'[' => {
                    self.i += 1;
                    self.ws();
                    if self.eat(b"]") {
                        Value::Array(Vec::new())
                    } else {
                        open.push(Open::Array(Vec::new()));
                        self.ws();
                        continue;
                    }
                }
                b'{' => {
                    self.i += 1;
                    self.ws();
                    if self.eat(b"}") {
                        Value::Object(Vec::new())
                    } else {
                        let k = self.key()?;
                        open.push(Open::Object(Vec::new(), k));
                        continue;
                    }
                }
                b't' => self.eat(b"true").then_some(Value::Other)?,
                b'f' => self.eat(b"false").then_some(Value::Other)?,
                b'n' => self.eat(b"null").then_some(Value::Other)?,
                b'-' | b'0'..=b'9' => self.number()?,
                _ => return None,
            };
            // `v` goes into the container it ends, closing those it ends too.
            loop {
                if !open.is_empty() && matches!(v, Value::Array(_) | Value::Object(_)) {
                    v = Value::Other;
                }
                let keep = open.len() == 1;
                match open.last_mut() {
                    None => return Some(v),
                    Some(Open::Array(items)) => {
                        if keep {
                            items.push(v);
                        }
                        self.ws();
                        if self.eat(b",") {
                            self.ws();
                            break;
                        }
                        if !self.eat(b"]") {
                            return None;
                        }
                        let Some(Open::Array(items)) = open.pop() else { unreachable!("an open array") };
                        v = Value::Array(items);
                    }
                    Some(Open::Object(members, k)) => {
                        if keep {
                            members.push((std::mem::take(k), v));
                        }
                        self.ws();
                        if self.eat(b",") {
                            self.ws();
                            *k = self.key()?;
                            break;
                        }
                        if !self.eat(b"}") {
                            return None;
                        }
                        let Some(Open::Object(members, _)) = open.pop() else { unreachable!("an open object") };
                        v = Value::Object(members);
                    }
                }
            }
        }
    }

    /// An object member's key and its `:`, with the whitespace after it.
    fn key(&mut self) -> Option<String> {
        self.ws();
        if self.s.get(self.i) != Some(&b'"') {
            return None;
        }
        let k = self.string()?;
        self.ws();
        if !self.eat(b":") {
            return None;
        }
        self.ws();
        Some(k)
    }

    fn digits(&mut self) -> usize {
        let start = self.i;
        while let Some(b'0'..=b'9') = self.s.get(self.i) {
            self.i += 1;
        }
        self.i - start
    }

    fn number(&mut self) -> Option<Value> {
        let start = self.i;
        self.eat(b"-");
        match self.s.get(self.i)? {
            b'0' => self.i += 1,
            b'1'..=b'9' => {
                self.digits();
            }
            _ => return None,
        }
        if self.eat(b".") && self.digits() == 0 {
            return None;
        }
        if let Some(b'e' | b'E') = self.s.get(self.i) {
            self.i += 1;
            if let Some(b'+' | b'-') = self.s.get(self.i) {
                self.i += 1;
            }
            if self.digits() == 0 {
                return None;
            }
        }
        // Decoding into a float64 fails when the number does not fit.
        let n: f64 = self.text[start..self.i].parse().ok()?;
        n.is_finite().then_some(Value::Other)
    }

    fn hex4(&mut self) -> Option<u32> {
        let h = self.s.get(self.i..self.i + 4)?;
        let v = u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()?;
        if !h.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        self.i += 4;
        Some(v)
    }

    fn string(&mut self) -> Option<String> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let b = *self.s.get(self.i)?;
            match b {
                b'"' => {
                    self.i += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.i += 1;
                    let e = *self.s.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let mut c = self.hex4()?;
                            if (0xD800..0xDC00).contains(&c) {
                                // A high surrogate pairs with a following \u low one.
                                let save = self.i;
                                if self.eat(b"\\u") {
                                    match self.hex4() {
                                        Some(lo) if (0xDC00..0xE000).contains(&lo) => {
                                            c = 0x10000 + ((c - 0xD800) << 10) + (lo - 0xDC00);
                                        }
                                        Some(_) => {
                                            self.i = save;
                                            c = 0xFFFD;
                                        }
                                        None => return None,
                                    }
                                } else {
                                    c = 0xFFFD;
                                }
                            }
                            out.push(char::from_u32(c).unwrap_or('\u{FFFD}'));
                        }
                        _ => return None,
                    }
                }
                0..=0x1f => return None,
                _ => {
                    // Copy a run of plain characters at once.
                    let start = self.i;
                    while let Some(&b) = self.s.get(self.i) {
                        if b == b'"' || b == b'\\' || b < 0x20 {
                            break;
                        }
                        self.i += 1;
                    }
                    out.push_str(&self.text[start..self.i]);
                }
            }
        }
    }
}
