//! Reading a `.dockerignore`.
//!
//! Ported from github.com/moby/patternmatcher v0.6.1, `ignorefile/ignorefile.go`
//! (`ReadAll`), Apache-2.0, with the line splitting of Go's `bufio.Scanner`.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! moby/patternmatcher is Copyright 2013-2018 Docker, Inc., licensed under
//! the Apache License 2.0; the Go standard library is Copyright 2009 The Go
//! Authors, licensed under a BSD 3-clause licence. Licence texts and
//! upstream notices are in NOTICE, section "Code ported into Kiri".

use super::gostr::{clean, trim_space};

/// The longest line Go's `bufio.Scanner` takes by default: a line of this
/// many bytes or more (not counting its `\n`) fails the read.
const MAX_LINE: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// A line of 64 KiB or more: BuildKit fails the build with this text.
    TooLong,
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::TooLong => f.write_str("bufio.Scanner: token too long"),
        }
    }
}

impl std::error::Error for ReadError {}

/// The patterns of an ignore file, as `ignorefile.ReadAll` returns them:
/// BOM stripped from the first line, `#` lines skipped only when `#` is the
/// very first byte, each line trimmed, `!` kept in front of a cleaned path,
/// one leading `/` dropped. Patterns are bytes, as Go strings are.
pub fn read_all(data: &[u8]) -> Result<Vec<Vec<u8>>, ReadError> {
    let mut out = Vec::new();
    let mut rest = data;
    let mut first = true;
    while !rest.is_empty() {
        let (mut line, next) = match rest.iter().position(|&c| c == b'\n') {
            Some(i) => (&rest[..i], &rest[i + 1..]),
            None => (rest, &rest[rest.len()..]),
        };
        // The scanner's buffer holds at most 64 KiB; a line that fills it
        // without a newline is an error, wherever it is in the file.
        if line.len() >= MAX_LINE {
            return Err(ReadError::TooLong);
        }
        rest = next;
        if let Some(l) = line.strip_suffix(b"\r") {
            line = l;
        }
        if first {
            first = false;
            if let Some(l) = line.strip_prefix(b"\xEF\xBB\xBF") {
                line = l;
            }
        }
        if line.first() == Some(&b'#') {
            continue;
        }
        let mut pattern = trim_space(line);
        if pattern.is_empty() {
            continue;
        }
        let invert = pattern[0] == b'!';
        if invert {
            pattern = trim_space(&pattern[1..]);
        }
        let mut p = Vec::new();
        if !pattern.is_empty() {
            p = clean(pattern);
            if p.len() > 1 && p[0] == b'/' {
                p.remove(0);
            }
        }
        if invert {
            p.insert(0, b'!');
        }
        out.push(p);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(s: &[u8]) -> Vec<String> {
        read_all(s).unwrap().into_iter().map(|p| String::from_utf8_lossy(&p).into_owned()).collect()
    }

    #[test]
    fn line_limit_is_64k() {
        let mut ok = vec![b'x'; MAX_LINE - 1];
        ok.push(b'\n');
        assert_eq!(read_all(&ok).unwrap().len(), 1);
        assert_eq!(read_all(&vec![b'x'; MAX_LINE - 1]).unwrap().len(), 1);
        assert_eq!(read_all(&vec![b'x'; MAX_LINE]), Err(ReadError::TooLong));
        let mut long = b"a\n".to_vec();
        long.extend(vec![b'y'; MAX_LINE]);
        long.extend_from_slice(b"\nb\n");
        assert_eq!(read_all(&long), Err(ReadError::TooLong));
    }

    #[test]
    fn bom_comments_and_negation() {
        assert_eq!(read(b"\xEF\xBB\xBF# c\nx\n"), ["x"]);
        assert_eq!(read(b" # x\n#y\n"), ["# x"]);
        assert_eq!(read(b"! /f/../g\r\n/\n"), ["!g", "/"]);
        assert_eq!(read(b"!\n"), ["!"]);
    }
}
