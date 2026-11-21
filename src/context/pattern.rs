//! `.dockerignore` pattern matching.
//!
//! Ported from github.com/moby/patternmatcher v0.6.1, `patternmatcher.go`
//! (`New`, `Matches`, `MatchesOrParentMatches`, `MatchesUsingParentResults`,
//! `Pattern.compile`, `Pattern.match`), Apache-2.0. The syntax check is Go's
//! `path/filepath.Match` (BSD-style, The Go Authors), which `New` calls on
//! every pattern.
//!
//! Upstream turns each pattern into a Go regexp and copies `[...]` into it
//! verbatim. There is no regexp crate here, so the regexp text is built the
//! same way and then run by the small matcher at the end of this file, which
//! understands the part of Go's RE2 syntax such text can hold.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! moby/patternmatcher is Copyright 2013-2018 Docker, Inc., licensed under
//! the Apache License 2.0; the Go standard library is Copyright 2009 The Go
//! Authors, licensed under a BSD 3-clause licence. Licence texts and
//! upstream notices are in NOTICE, section "Code ported into Kiri".

use super::gostr::{clean, decode_rune, dir, trim_space};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternError {
    /// `filepath.ErrBadPattern`.
    Bad,
    /// A pattern that is `!` alone.
    IllegalExclusion,
    /// `MatchesUsingParentResults` given a `MatchInfo` from another matcher.
    WrongParentCount,
}

impl std::fmt::Display for PatternError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PatternError::Bad => "syntax error in pattern",
            PatternError::IllegalExclusion => "illegal exclusion pattern: \"!\"",
            PatternError::WrongParentCount => "wrong number of values in parentMatched",
        })
    }
}

impl std::error::Error for PatternError {}

#[derive(Debug, Clone)]
enum Kind {
    Exact,
    Prefix,
    Suffix,
    Regexp(Result<Regex, PatternError>),
}

/// One compiled pattern.
#[derive(Debug, Clone)]
pub struct Pattern {
    cleaned: Vec<u8>,
    exclusion: bool,
    /// Number of path elements, for the deprecated `matches`.
    dirs: usize,
    kind: Kind,
}

impl Pattern {
    /// The cleaned pattern without its `!` (upstream `String()`).
    pub fn text(&self) -> &[u8] {
        &self.cleaned
    }

    pub fn exclusion(&self) -> bool {
        self.exclusion
    }

    fn is_match(&self, path: &[u8]) -> Result<bool, PatternError> {
        let p = &self.cleaned;
        Ok(match &self.kind {
            Kind::Exact => path == p.as_slice(),
            Kind::Prefix => path.starts_with(&p[..p.len() - 2]),
            Kind::Suffix => {
                let suffix = &p[2..];
                // `**/foo` also matches `foo`
                path.ends_with(suffix) || (suffix[0] == b'/' && path == &suffix[1..])
            }
            Kind::Regexp(Ok(re)) => re.is_match(path),
            Kind::Regexp(Err(e)) => return Err(e.clone()),
        })
    }
}

/// What a walk carries from a directory down to its children.
#[derive(Debug, Clone, Default)]
pub struct MatchInfo {
    parent_matched: Vec<bool>,
}

#[derive(Debug, Clone)]
pub struct PatternMatcher {
    patterns: Vec<Pattern>,
    exclusions: bool,
}

impl PatternMatcher {
    /// Upstream `New`: blank patterns are dropped, each is cleaned, a
    /// leading `!` makes an exclusion, and a pattern `filepath.Match`
    /// rejects fails here.
    pub fn new<P: AsRef<[u8]>>(patterns: &[P]) -> Result<PatternMatcher, PatternError> {
        let mut pm = PatternMatcher { patterns: Vec::with_capacity(patterns.len()), exclusions: false };
        for p in patterns {
            let p = trim_space(p.as_ref());
            if p.is_empty() {
                continue;
            }
            let mut p = clean(p);
            let mut exclusion = false;
            if p[0] == b'!' {
                if p.len() == 1 {
                    return Err(PatternError::IllegalExclusion);
                }
                exclusion = true;
                p.remove(0);
                pm.exclusions = true;
            }
            go_match_syntax(&p)?;
            let dirs = p.split(|&c| c == b'/').count();
            let kind = compile(&p);
            pm.patterns.push(Pattern { cleaned: p, exclusion, dirs, kind });
        }
        Ok(pm)
    }

    pub fn patterns(&self) -> &[Pattern] {
        &self.patterns
    }

    /// Whether any pattern starts with `!`.
    pub fn exclusions(&self) -> bool {
        self.exclusions
    }

    /// Upstream's deprecated `Matches`: only the parent prefix as long as
    /// the pattern is checked. Kept because the vectors record it.
    pub fn matches(&self, file: &[u8]) -> Result<bool, PatternError> {
        let mut matched = false;
        let parent = dir(file);
        let parent_dirs: Vec<&[u8]> = parent.split(|&c| c == b'/').collect();
        for pattern in &self.patterns {
            if pattern.exclusion != matched {
                continue;
            }
            let mut m = pattern.is_match(file)?;
            if !m && parent != b"." && pattern.dirs <= parent_dirs.len() {
                m = pattern.is_match(&parent_dirs[..pattern.dirs].join(&b'/')).unwrap_or(false);
            }
            if m {
                matched = !pattern.exclusion;
            }
        }
        Ok(matched)
    }

    /// The path or one of its parents matches, the last pattern deciding.
    pub fn matches_or_parent_matches(&self, file: &[u8]) -> Result<bool, PatternError> {
        let mut matched = false;
        let parent = dir(file);
        let parent_dirs: Vec<&[u8]> = parent.split(|&c| c == b'/').collect();
        for pattern in &self.patterns {
            if pattern.exclusion != matched {
                continue;
            }
            let mut m = pattern.is_match(file)?;
            if !m && parent != b"." {
                m = (1..=parent_dirs.len()).any(|i| pattern.is_match(&parent_dirs[..i].join(&b'/')).unwrap_or(false));
            }
            if m {
                matched = !pattern.exclusion;
            }
        }
        Ok(matched)
    }

    /// As the walker evaluates paths: `parent` is what the parent directory
    /// returned (or the default, which checks every parent itself).
    pub fn matches_using_parent_results(
        &self,
        file: &[u8],
        parent: &MatchInfo,
    ) -> Result<(bool, MatchInfo), PatternError> {
        let parent_matched = &parent.parent_matched;
        if !parent_matched.is_empty() && parent_matched.len() != self.patterns.len() {
            return Err(PatternError::WrongParentCount);
        }
        let mut matched = false;
        let mut info = MatchInfo { parent_matched: vec![false; self.patterns.len()] };
        for (i, pattern) in self.patterns.iter().enumerate() {
            let mut m = !parent_matched.is_empty() && parent_matched[i];
            if !m {
                if pattern.exclusion != matched {
                    continue;
                }
                m = pattern.is_match(file)?;
                if !m && parent_matched.is_empty() {
                    let parent = dir(file);
                    if parent != b"." {
                        let parts: Vec<&[u8]> = parent.split(|&c| c == b'/').collect();
                        m = (1..=parts.len()).any(|j| pattern.is_match(&parts[..j].join(&b'/')).unwrap_or(false));
                    }
                }
            }
            info.parent_matched[i] = m;
            if m {
                matched = !pattern.exclusion;
            }
        }
        Ok((matched, info))
    }
}

const ESCAPED: &[u8] = b".+()|{}$";

/// Upstream `Pattern.compile` with `/` as separator: the same match types
/// and, for a regexp, the same regexp text.
fn compile(pattern: &[u8]) -> Kind {
    #[derive(PartialEq)]
    enum T {
        Exact,
        Prefix,
        Suffix,
        Re,
    }
    let mut re: Vec<u8> = b"^".to_vec();
    let mut t = T::Exact;
    // Upstream walks the pattern with text/scanner, one rune at a time: an
    // invalid byte comes out as U+FFFD, and a BOM in front is skipped.
    let runes: Vec<Vec<u8>> = {
        let mut v = Vec::new();
        let mut i = 0;
        while i < pattern.len() {
            let (c, n) = decode_rune(&pattern[i..]);
            if !(i == 0 && c == '\u{FEFF}') {
                let mut buf = [0u8; 4];
                v.push(c.encode_utf8(&mut buf).as_bytes().to_vec());
            }
            i += n;
        }
        v
    };
    let mut i = 0;
    let mut first = true;
    while i < runes.len() {
        let ch = runes[i].as_slice();
        i += 1;
        let at_start = first;
        first = false;
        let peek = runes.get(i).map(Vec::as_slice);
        if ch == b"*" {
            if peek == Some(b"*") {
                i += 1;
                if runes.get(i).map(Vec::as_slice) == Some(b"/") {
                    i += 1;
                }
                if i >= runes.len() {
                    if t == T::Exact {
                        t = T::Prefix;
                    } else {
                        re.extend_from_slice(b".*");
                        t = T::Re;
                    }
                } else {
                    re.extend_from_slice(b"(.*/)?");
                    t = T::Re;
                }
                if at_start {
                    t = T::Suffix;
                }
            } else {
                re.extend_from_slice(b"[^/]*");
                t = T::Re;
            }
        } else if ch == b"?" {
            re.extend_from_slice(b"[^/]");
            t = T::Re;
        } else if ch.len() == 1 && ESCAPED.contains(&ch[0]) {
            re.push(b'\\');
            re.push(ch[0]);
        } else if ch == b"\\" {
            if i < runes.len() {
                re.push(b'\\');
                re.extend_from_slice(&runes[i]);
                i += 1;
                t = T::Re;
            } else {
                re.push(b'\\');
            }
        } else if ch == b"[" || ch == b"]" {
            re.extend_from_slice(ch);
            t = T::Re;
        } else {
            re.extend_from_slice(ch);
        }
    }
    match t {
        T::Exact => Kind::Exact,
        T::Prefix => Kind::Prefix,
        T::Suffix => Kind::Suffix,
        T::Re => {
            re.push(b'$');
            Kind::Regexp(Regex::parse(&re).map_err(|()| PatternError::Bad))
        }
    }
}

// ---- Go's filepath.Match, for its errors only ----

/// `filepath.Match(pattern, ".")` returns an error: `New` uses it as the
/// syntax check.
fn go_match_syntax(pattern: &[u8]) -> Result<(), PatternError> {
    go_match(pattern, b".").map(|_| ())
}

pub(crate) fn go_match(mut pattern: &[u8], mut name: &[u8]) -> Result<bool, PatternError> {
    'outer: while !pattern.is_empty() {
        let (star, chunk, rest) = scan_chunk(pattern);
        pattern = rest;
        if star && chunk.is_empty() {
            return Ok(!name.contains(&b'/'));
        }
        let (t, ok, err) = match_chunk(chunk, name);
        if ok && (t.is_empty() || !pattern.is_empty()) {
            name = t;
            continue;
        }
        if let Some(e) = err {
            return Err(e);
        }
        if star {
            let mut i = 0;
            while i < name.len() && name[i] != b'/' {
                let (t, ok, err) = match_chunk(chunk, &name[i + 1..]);
                if ok {
                    if pattern.is_empty() && !t.is_empty() {
                        i += 1;
                        continue;
                    }
                    name = t;
                    continue 'outer;
                }
                if let Some(e) = err {
                    return Err(e);
                }
                i += 1;
            }
        }
        while !pattern.is_empty() {
            let (_, chunk, rest) = scan_chunk(pattern);
            pattern = rest;
            if let (_, _, Some(e)) = match_chunk(chunk, b"") {
                return Err(e);
            }
        }
        return Ok(false);
    }
    Ok(name.is_empty())
}

fn scan_chunk(mut pattern: &[u8]) -> (bool, &[u8], &[u8]) {
    let mut star = false;
    while pattern.first() == Some(&b'*') {
        pattern = &pattern[1..];
        star = true;
    }
    let mut inrange = false;
    let mut i = 0;
    while i < pattern.len() {
        match pattern[i] {
            b'\\' => {
                if i + 1 < pattern.len() {
                    i += 1;
                }
            }
            b'[' => inrange = true,
            b']' => inrange = false,
            b'*' if !inrange => break,
            _ => {}
        }
        i += 1;
    }
    (star, &pattern[..i], &pattern[i..])
}

fn match_chunk<'a>(mut chunk: &[u8], mut s: &'a [u8]) -> (&'a [u8], bool, Option<PatternError>) {
    let bad = |s| (s, false, Some(PatternError::Bad));
    let mut failed = false;
    while !chunk.is_empty() {
        if !failed && s.is_empty() {
            failed = true;
        }
        match chunk[0] {
            b'[' => {
                let mut r = '\0';
                if !failed {
                    let (c, n) = decode_rune(s);
                    r = c;
                    s = &s[n..];
                }
                chunk = &chunk[1..];
                let mut negated = false;
                if chunk.first() == Some(&b'^') {
                    negated = true;
                    chunk = &chunk[1..];
                }
                let mut matched = false;
                let mut nrange = 0;
                loop {
                    if chunk.first() == Some(&b']') && nrange > 0 {
                        chunk = &chunk[1..];
                        break;
                    }
                    let Some((lo, rest)) = get_esc(chunk) else { return bad(s) };
                    chunk = rest;
                    let mut hi = lo;
                    if chunk[0] == b'-' {
                        let Some((h, rest)) = get_esc(&chunk[1..]) else { return bad(s) };
                        hi = h;
                        chunk = rest;
                    }
                    if lo <= r && r <= hi {
                        matched = true;
                    }
                    nrange += 1;
                }
                if matched == negated {
                    failed = true;
                }
            }
            b'?' => {
                if !failed {
                    if s[0] == b'/' {
                        failed = true;
                    }
                    let (_, n) = decode_rune(s);
                    s = &s[n..];
                }
                chunk = &chunk[1..];
            }
            c => {
                let mut c = c;
                if c == b'\\' {
                    chunk = &chunk[1..];
                    if chunk.is_empty() {
                        return bad(s);
                    }
                    c = chunk[0];
                }
                if !failed {
                    if c != s[0] {
                        failed = true;
                    }
                    s = &s[1..];
                }
                chunk = &chunk[1..];
            }
        }
    }
    if failed { (s, false, None) } else { (s, true, None) }
}

/// One character of a `[...]` class, `\` escaping the next; `None` is
/// `ErrBadPattern` (also when nothing follows it, as the `]` must).
fn get_esc(mut chunk: &[u8]) -> Option<(char, &[u8])> {
    if chunk.is_empty() || chunk[0] == b'-' || chunk[0] == b']' {
        return None;
    }
    if chunk[0] == b'\\' {
        chunk = &chunk[1..];
        if chunk.is_empty() {
            return None;
        }
    }
    let (r, n) = decode_rune(chunk);
    let rest = &chunk[n..];
    if (r == '\u{FFFD}' && n == 1) || rest.is_empty() {
        return None;
    }
    Some((r, rest))
}

// ---- the regexp subset ----

#[derive(Debug, Clone)]
enum Node {
    /// One rune, compared by value (an invalid byte is U+FFFD, as in Go).
    Char(char),
    /// `.`: any rune but `\n`.
    Any,
    /// A class: ranges, negated or not.
    Class(Vec<(char, char)>, bool),
    /// `^` (start of text) and `$` (end of text).
    Begin,
    End,
    /// `\b`, `\B`.
    WordBoundary(bool),
    /// `*`, `+` and `?`, lazy or not: laziness changes where a match is,
    /// not whether there is one, which is all a pattern asks.
    Star(Box<Node>),
    Plus(Box<Node>),
    Quest(Box<Node>),
    Group(Vec<Node>),
}

/// A regexp in Go's RE2 syntax, as much of it as pattern text can produce:
/// literals and escapes, `.`, classes (ranges, negation, `[:name:]`,
/// `\d\s\w`), `^` and `$`, `\b`, `*` `+` `?` (and their lazy forms), and
/// groups. Upstream escapes `(`, `)`, `|`, `{` and `}`, so the only group is
/// the `(.*/)?` it writes itself. Escapes Go has and this does not (`\pL`,
/// `\Q...\E`) fail as a syntax error; a pattern would need a backslash
/// before `p`, `P` or `Q` to reach them.
#[derive(Debug, Clone)]
pub(crate) struct Regex {
    /// The nodes compiled to a Thompson program: matched by stepping every
    /// live state over the text at once, so the time is the text's length
    /// times the program's, and no recursion follows the text (a path may
    /// be 4095 bytes; `.*` over it was a recursion of that depth).
    prog: Vec<Inst>,
}

/// The buffers of a [`Regex`] match.
#[derive(Default)]
struct Scratch {
    runes: Vec<char>,
    seen: Vec<usize>,
    stack: Vec<usize>,
    now: Vec<usize>,
    next: Vec<usize>,
}

/// One instruction of a [`Regex`] program.
#[derive(Debug, Clone)]
enum Inst {
    /// Consumes one rune that the node (`Char`, `Any` or `Class`) takes.
    Rune(Node),
    /// Goes on only where the assertion (`Begin`, `End`, `WordBoundary`)
    /// holds, consuming nothing.
    Assert(Node),
    Split(usize, usize),
    Jmp(usize),
    Match,
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn rune(&mut self) -> Result<char, ()> {
        // the text is valid UTF-8: compile() writes runes
        let (c, n) = decode_rune(&self.s[self.i..]);
        if n == 0 {
            return Err(());
        }
        self.i += n;
        Ok(c)
    }

    fn seq(&mut self, in_group: bool) -> Result<Vec<Node>, ()> {
        let mut out: Vec<Node> = Vec::new();
        while let Some(c) = self.peek() {
            match c {
                b')' if in_group => return Ok(out),
                b')' | b'|' => return Err(()),
                b'(' => {
                    self.i += 1;
                    let inner = self.seq(true)?;
                    if self.peek() != Some(b')') {
                        return Err(());
                    }
                    self.i += 1;
                    out.push(Node::Group(inner));
                }
                b'*' | b'+' | b'?' => {
                    self.i += 1;
                    // the lazy form
                    if self.peek() == Some(b'?') {
                        self.i += 1;
                    }
                    let Some(last) = out.pop() else { return Err(()) };
                    if matches!(last, Node::Star(..) | Node::Plus(..) | Node::Quest(..)) {
                        // Go: invalid nested repetition operator
                        return Err(());
                    }
                    let b = Box::new(last);
                    out.push(match c {
                        b'*' => Node::Star(b),
                        b'+' => Node::Plus(b),
                        _ => Node::Quest(b),
                    });
                }
                b'{' => return Err(()),
                b'.' => {
                    self.i += 1;
                    out.push(Node::Any);
                }
                b'^' => {
                    self.i += 1;
                    out.push(Node::Begin);
                }
                b'$' => {
                    self.i += 1;
                    out.push(Node::End);
                }
                b'[' => {
                    self.i += 1;
                    out.push(self.class()?);
                }
                b'\\' => {
                    self.i += 1;
                    out.push(self.escape(false)?);
                }
                _ => {
                    let r = self.rune()?;
                    out.push(Node::Char(r));
                }
            }
        }
        if in_group { Err(()) } else { Ok(out) }
    }

    /// After a `\`. In a class only characters and classes are allowed.
    fn escape(&mut self, in_class: bool) -> Result<Node, ()> {
        let Some(c) = self.peek() else { return Err(()) };
        self.i += 1;
        let perl = |set: &[(char, char)], neg| Ok(Node::Class(set.to_vec(), neg));
        match c {
            b'd' => perl(DIGIT, false),
            b'D' => perl(DIGIT, true),
            b's' => perl(SPACE, false),
            b'S' => perl(SPACE, true),
            b'w' => perl(WORD, false),
            b'W' => perl(WORD, true),
            b'b' if !in_class => Ok(Node::WordBoundary(true)),
            b'B' if !in_class => Ok(Node::WordBoundary(false)),
            b'A' if !in_class => Ok(Node::Begin),
            b'z' if !in_class => Ok(Node::End),
            b'a' => Ok(Node::Char('\x07')),
            b'f' => Ok(Node::Char('\x0C')),
            b't' => Ok(Node::Char('\t')),
            b'n' => Ok(Node::Char('\n')),
            b'r' => Ok(Node::Char('\r')),
            b'v' => Ok(Node::Char('\x0B')),
            b'0'..=b'7' => {
                // Go: up to three octal digits; a lone \1-\7 would be a
                // backreference, which RE2 rejects
                if c != b'0' && !matches!(self.peek(), Some(b'0'..=b'7')) {
                    return Err(());
                }
                let mut v = u32::from(c - b'0');
                for _ in 0..2 {
                    match self.peek() {
                        Some(d @ b'0'..=b'7') => {
                            v = v * 8 + u32::from(d - b'0');
                            self.i += 1;
                        }
                        _ => break,
                    }
                }
                Ok(Node::Char(char::from_u32(v).ok_or(())?))
            }
            b'x' => {
                let hex = |b: u8| (b as char).to_digit(16);
                let v = if self.peek() == Some(b'{') {
                    self.i += 1;
                    let mut v = 0u32;
                    let mut n = 0;
                    loop {
                        let Some(b) = self.peek() else { return Err(()) };
                        self.i += 1;
                        if b == b'}' {
                            break;
                        }
                        v = v.checked_mul(16).ok_or(())? + hex(b).ok_or(())?;
                        n += 1;
                    }
                    if n == 0 {
                        return Err(());
                    }
                    v
                } else {
                    let mut v = 0;
                    for _ in 0..2 {
                        let b = self.peek().ok_or(())?;
                        self.i += 1;
                        v = v * 16 + hex(b).ok_or(())?;
                    }
                    v
                };
                Ok(Node::Char(char::from_u32(v).ok_or(())?))
            }
            // any other ASCII that is not a letter or digit stands for itself
            c if c < 0x80 && !c.is_ascii_alphanumeric() => Ok(Node::Char(c as char)),
            _ => Err(()),
        }
    }

    fn class(&mut self) -> Result<Node, ()> {
        let mut neg = false;
        if self.peek() == Some(b'^') {
            neg = true;
            self.i += 1;
        }
        let mut ranges: Vec<(char, char)> = Vec::new();
        let mut first = true;
        loop {
            let Some(c) = self.peek() else { return Err(()) };
            if c == b']' && !first {
                self.i += 1;
                break;
            }
            // Go compiles with Perl flags: a `-` may stand anywhere
            first = false;
            if c == b'['
                && self.s.get(self.i + 1) == Some(&b':')
                && let Some(end) = self.s[self.i + 2..].windows(2).position(|w| w == b":]")
            {
                let name = &self.s[self.i + 2..self.i + 2 + end];
                let (name, negc) = match name.strip_prefix(b"^") {
                    Some(n) => (n, true),
                    None => (name, false),
                };
                let set = posix_class(name).ok_or(())?;
                self.i += 2 + end + 2;
                if negc {
                    ranges.extend(negate(set));
                } else {
                    ranges.extend_from_slice(set);
                }
                continue;
            }
            let lo = if c == b'\\' {
                self.i += 1;
                match self.escape(true)? {
                    Node::Char(r) => r,
                    Node::Class(set, n) => {
                        if n {
                            ranges.extend(negate(&set));
                        } else {
                            ranges.extend(set);
                        }
                        continue;
                    }
                    _ => return Err(()),
                }
            } else {
                self.rune()?
            };
            let mut hi = lo;
            if self.peek() == Some(b'-') && self.s.get(self.i + 1).is_some_and(|&b| b != b']') {
                self.i += 1;
                hi = if self.peek() == Some(b'\\') {
                    self.i += 1;
                    match self.escape(true)? {
                        Node::Char(r) => r,
                        _ => return Err(()),
                    }
                } else {
                    self.rune()?
                };
                if hi < lo {
                    return Err(());
                }
            }
            ranges.push((lo, hi));
        }
        Ok(Node::Class(ranges, neg))
    }
}

const DIGIT: &[(char, char)] = &[('0', '9')];
const SPACE: &[(char, char)] = &[('\t', '\n'), ('\x0C', '\r'), (' ', ' ')];
const WORD: &[(char, char)] = &[('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')];

fn posix_class(name: &[u8]) -> Option<&'static [(char, char)]> {
    Some(match name {
        b"alnum" => &[('0', '9'), ('A', 'Z'), ('a', 'z')],
        b"alpha" => &[('A', 'Z'), ('a', 'z')],
        b"ascii" => &[('\0', '\x7F')],
        b"blank" => &[('\t', '\t'), (' ', ' ')],
        b"cntrl" => &[('\0', '\x1F'), ('\x7F', '\x7F')],
        b"digit" => DIGIT,
        b"graph" => &[('!', '~')],
        b"lower" => &[('a', 'z')],
        b"print" => &[(' ', '~')],
        b"punct" => &[('!', '/'), (':', '@'), ('[', '`'), ('{', '~')],
        b"space" => &[('\t', '\r'), (' ', ' ')],
        b"upper" => &[('A', 'Z')],
        b"word" => WORD,
        b"xdigit" => &[('0', '9'), ('A', 'F'), ('a', 'f')],
        _ => return None,
    })
}

fn negate(set: &[(char, char)]) -> Vec<(char, char)> {
    let mut s = set.to_vec();
    s.sort();
    let mut out = Vec::new();
    let mut next = 0u32;
    for (lo, hi) in s {
        if (lo as u32) > next {
            out.push((char::from_u32(next).unwrap_or('\0'), prev_char(lo)));
        }
        next = next.max(hi as u32 + 1);
    }
    if next <= 0x10FFFF {
        out.push((char::from_u32(next).unwrap_or('\u{E000}'), char::MAX));
    }
    out
}

fn prev_char(c: char) -> char {
    let v = c as u32 - 1;
    char::from_u32(v).unwrap_or('\u{D7FF}')
}

fn is_word(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

impl Regex {
    fn parse(re: &[u8]) -> Result<Regex, ()> {
        let mut p = Parser { s: re, i: 0 };
        let nodes = p.seq(false)?;
        let mut prog = Vec::new();
        compile_seq(&nodes, &mut prog);
        prog.push(Inst::Match);
        Ok(Regex { prog })
    }

    /// Whether the regexp matches anywhere in `text` (Go's `MatchString`;
    /// the regexps here are anchored with `^...$` anyway). Laziness does
    /// not change whether there is a match, only where, so it is ignored.
    fn is_match(&self, text: &[u8]) -> bool {
        thread_local! {
            static SCRATCH: std::cell::RefCell<Scratch> = std::cell::RefCell::new(Scratch::default());
        }
        SCRATCH.with(|sc| match sc.try_borrow_mut() {
            Ok(mut sc) => self.run(text, &mut sc),
            Err(_) => self.run(text, &mut Scratch::default()),
        })
    }

    /// [`Regex::is_match`] with buffers kept from one call to the next:
    /// a pattern is matched against every path of a context.
    fn run(&self, text: &[u8], sc: &mut Scratch) -> bool {
        let Scratch { runes, seen, stack, now, next } = sc;
        runes.clear();
        let mut i = 0;
        while i < text.len() {
            let (c, n) = decode_rune(&text[i..]);
            runes.push(c);
            i += n;
        }
        // a regexp starting `^` (all those a pattern makes) starts at 0 only
        let anchored = matches!(self.prog.first(), Some(Inst::Assert(Node::Begin)));
        // the step each state was last added in, so it is added once
        seen.clear();
        seen.resize(self.prog.len(), usize::MAX);
        now.clear();
        for pos in 0..=runes.len() {
            if pos == 0 || !anchored {
                self.add(0, pos, runes, seen, stack, now);
            }
            if now.iter().any(|&s| matches!(self.prog[s], Inst::Match)) {
                return true;
            }
            let Some(&c) = runes.get(pos) else { break };
            if now.is_empty() && anchored {
                return false;
            }
            next.clear();
            for &s in now.iter() {
                if let Inst::Rune(node) = &self.prog[s]
                    && takes(node, c)
                {
                    self.add(s + 1, pos + 1, runes, seen, stack, next);
                }
            }
            std::mem::swap(now, next);
        }
        false
    }

    /// Adds state `s` at `pos` and every state it reaches consuming
    /// nothing, with a stack, to `list` (the states that consume a rune and
    /// `Match`).
    fn add(&self, s: usize, pos: usize, t: &[char], seen: &mut [usize], stack: &mut Vec<usize>, list: &mut Vec<usize>) {
        stack.push(s);
        while let Some(s) = stack.pop() {
            if seen[s] == pos {
                continue;
            }
            seen[s] = pos;
            match &self.prog[s] {
                Inst::Rune(_) | Inst::Match => list.push(s),
                Inst::Jmp(a) => stack.push(*a),
                // the first branch first, as a backtracking engine tries it
                Inst::Split(a, b) => {
                    stack.push(*b);
                    stack.push(*a);
                }
                Inst::Assert(node) => {
                    let holds = match node {
                        Node::Begin => pos == 0,
                        Node::End => pos == t.len(),
                        Node::WordBoundary(want) => {
                            let before = pos.checked_sub(1).and_then(|i| t.get(i)).copied();
                            (is_word(before) != is_word(t.get(pos).copied())) == *want
                        }
                        _ => false,
                    };
                    if holds {
                        stack.push(s + 1);
                    }
                }
            }
        }
    }
}

/// Appends the program of `nodes` to `prog`. A group nests only as deep
/// as the pattern text's own `(.*/)?` (upstream escapes `(`), so this
/// recursion is bounded by the regexp's shape, never by a path.
fn compile_seq(nodes: &[Node], prog: &mut Vec<Inst>) {
    for n in nodes {
        emit(n, prog);
    }
}

fn emit(node: &Node, prog: &mut Vec<Inst>) {
    match node {
        Node::Char(_) | Node::Any | Node::Class(..) => prog.push(Inst::Rune(node.clone())),
        Node::Begin | Node::End | Node::WordBoundary(_) => prog.push(Inst::Assert(node.clone())),
        Node::Group(inner) => compile_seq(inner, prog),
        Node::Quest(n) => {
            let split = prog.len();
            prog.push(Inst::Split(0, 0));
            emit(n, prog);
            let end = prog.len();
            prog[split] = Inst::Split(split + 1, end);
        }
        Node::Star(n) => {
            let split = prog.len();
            prog.push(Inst::Split(0, 0));
            emit(n, prog);
            prog.push(Inst::Jmp(split));
            let end = prog.len();
            prog[split] = Inst::Split(split + 1, end);
        }
        Node::Plus(n) => {
            let start = prog.len();
            emit(n, prog);
            let end = prog.len() + 1;
            prog.push(Inst::Split(start, end));
        }
    }
}

/// Whether the rune node takes `c`.
fn takes(node: &Node, c: char) -> bool {
    match node {
        Node::Char(x) => *x == c,
        Node::Any => c != '\n',
        Node::Class(ranges, neg) => ranges.iter().any(|&(lo, hi)| lo <= c && c <= hi) != *neg,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pm(p: &[&str]) -> PatternMatcher {
        PatternMatcher::new(p).unwrap()
    }

    #[test]
    fn regexp_text_and_kinds() {
        let p = pm(&["*.go", "**/x", "a**", "a/**", "x", "[!a]", "q\\?mark", "**"]);
        let kinds: Vec<&str> = p
            .patterns()
            .iter()
            .map(|p| match p.kind {
                Kind::Exact => "exact",
                Kind::Prefix => "prefix",
                Kind::Suffix => "suffix",
                Kind::Regexp(_) => "re",
            })
            .collect();
        assert_eq!(kinds, ["re", "suffix", "prefix", "prefix", "exact", "re", "re", "suffix"]);
    }

    #[test]
    fn classes_are_go_regexp_classes() {
        // `[!a]` is a class of `!` and `a`, not a negation
        let p = pm(&["[!a]"]);
        assert!(p.matches_or_parent_matches(b"a").unwrap());
        assert!(p.matches_or_parent_matches(b"!").unwrap());
        assert!(!p.matches_or_parent_matches(b"b").unwrap());
        // `[^a]` negates and can match `/`
        let p = pm(&["x[^a]y"]);
        assert!(p.matches_or_parent_matches(b"x/y").unwrap());
        let p = pm(&["[[:digit:]]*"]);
        assert!(p.matches_or_parent_matches(b"7up").unwrap());
        assert!(!p.matches_or_parent_matches(b"up").unwrap());
    }

    #[test]
    fn last_match_wins_and_parents() {
        let p = pm(&["ba*", "!bay"]);
        assert!(p.matches_or_parent_matches(b"bar").unwrap());
        assert!(!p.matches_or_parent_matches(b"bay").unwrap());
        let p = pm(&["dir"]);
        assert!(p.matches_or_parent_matches(b"dir/a/b").unwrap());
        assert!(!p.matches(b"x/dir/b").unwrap());
    }

    #[test]
    fn syntax_errors() {
        for bad in ["[", "a/[", "\\", "a\\", "[a-", "[]a]"] {
            assert_eq!(PatternMatcher::new(&[bad]).unwrap_err(), PatternError::Bad, "{bad}");
        }
        assert_eq!(PatternMatcher::new(&["!"]).unwrap_err(), PatternError::IllegalExclusion);
    }

    #[test]
    fn go_filepath_match() {
        assert!(go_match(b"a*", b"abc").unwrap());
        assert!(!go_match(b"a*", b"a/b").unwrap());
        assert!(go_match(b"[a-c]?", b"bz").unwrap());
        assert!(go_match(b"[^a]", b"b").unwrap());
        assert!(go_match(b"\\*", b"*").unwrap());
        assert!(go_match(b"*.txt", b"x.txt").unwrap());
    }
}
