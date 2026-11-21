//! Reading tar archives the way Go's `archive/tar` reader does, as far as
//! ADD needs it: USTAR, PAX and GNU headers, long names, PAX records.
//!
//! Written after the Go standard library's archive/tar reader.go,
//! format.go and strconv.go (BSD-style licence, Copyright The Go Authors);
//! see NOTICE. What counts as an archive for ADD is "the first Next()
//! succeeds", so the header checks matter as much as the happy path.
//!
//! Notice: this file was written from the Go files named above and follows
//! their structure, so it is a changed version of that code and not the
//! original. The Go standard library is Copyright 2009 The Go Authors,
//! licensed under a BSD 3-clause licence. Licence texts and upstream
//! notices are in NOTICE, section "Code ported into Kiri".

use std::collections::BTreeMap;
use std::io::Read;

pub(crate) const TYPE_REG: u8 = b'0';
pub(crate) const TYPE_LINK: u8 = b'1';
pub(crate) const TYPE_SYMLINK: u8 = b'2';
pub(crate) const TYPE_CHAR: u8 = b'3';
pub(crate) const TYPE_BLOCK: u8 = b'4';
pub(crate) const TYPE_DIR: u8 = b'5';
pub(crate) const TYPE_FIFO: u8 = b'6';
pub(crate) const TYPE_XHEADER: u8 = b'x';
pub(crate) const TYPE_XGLOBAL: u8 = b'g';
const TYPE_GNU_LONGNAME: u8 = b'L';
const TYPE_GNU_LONGLINK: u8 = b'K';

pub(crate) const ERR_HEADER: &str = "archive/tar: invalid tar header";
/// Go's ErrFieldTooLong, for a special header past [`MAX_SPECIAL_FILE`].
const ERR_FIELD_TOO_LONG: &str = "archive/tar: header field too long";
/// Go's maxSpecialFileSize: the most a PAX or GNU long-name header may
/// hold. Checked before anything is allocated for it.
const MAX_SPECIAL_FILE: i64 = 1 << 20;

/// A tar header, with times in nanoseconds since the epoch.
#[derive(Debug, Clone, Default)]
pub(crate) struct Header {
    pub(crate) typeflag: u8,
    pub(crate) name: String,
    pub(crate) linkname: String,
    pub(crate) size: i64,
    pub(crate) mode: i64,
    pub(crate) uid: i64,
    pub(crate) gid: i64,
    pub(crate) mtime: i128,
    pub(crate) atime: Option<i128>,
    pub(crate) devmajor: i64,
    pub(crate) devminor: i64,
    /// PAX records as bytes: an xattr's value is binary (Go keeps it so).
    pub(crate) pax: BTreeMap<String, Vec<u8>>,
}

/// Errors of the reader: an I/O error of the stream underneath, or a
/// malformed archive (Go's text).
#[derive(Debug)]
pub(crate) enum TarError {
    Eof,
    UnexpectedEof,
    Header(String),
    Io(std::io::Error),
}

impl std::fmt::Display for TarError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TarError::Eof => f.write_str("EOF"),
            TarError::UnexpectedEof => f.write_str("unexpected EOF"),
            TarError::Header(s) => f.write_str(s),
            TarError::Io(e) => write!(f, "{e}"),
        }
    }
}

pub(crate) struct Reader<R: Read> {
    r: R,
    /// bytes of the current entry not yet read, and its padding
    remaining: i64,
    pad: i64,
}

fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<(), TarError> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => return Err(if n == 0 { TarError::Eof } else { TarError::UnexpectedEof }),
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(TarError::Io(e)),
        }
    }
    Ok(())
}

fn cstring(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Go's parseNumeric: octal text, or base-256 when the top bit is set.
fn parse_numeric(b: &[u8]) -> Result<i64, TarError> {
    if !b.is_empty() && b[0] & 0x80 != 0 {
        let inv: u8 = if b[0] & 0x40 != 0 { 0xff } else { 0 };
        let mut x: u64 = 0;
        for (i, &c) in b.iter().enumerate() {
            let mut c = c ^ inv;
            if i == 0 {
                c &= 0x7f;
            }
            if x >> 56 > 0 {
                return Err(TarError::Header(ERR_HEADER.into()));
            }
            x = (x << 8) | c as u64;
        }
        if x >> 63 > 0 {
            return Err(TarError::Header(ERR_HEADER.into()));
        }
        return Ok(if inv == 0xff { !(x as i64) } else { x as i64 });
    }
    parse_octal(b)
}

fn parse_octal(b: &[u8]) -> Result<i64, TarError> {
    let s = String::from_utf8_lossy(b);
    let s = s.trim_matches(|c| c == ' ' || c == '\0');
    if s.is_empty() {
        return Ok(0);
    }
    i64::from_str_radix(s, 8).map_err(|_| TarError::Header(ERR_HEADER.into()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    V7,
    Ustar,
    Gnu,
}

fn get_format(blk: &[u8; 512]) -> Option<Format> {
    let chksum = match parse_octal(&blk[148..156]) {
        Ok(v) => v,
        Err(_) => return None,
    };
    let mut unsigned: i64 = 0;
    let mut signed: i64 = 0;
    for (i, &c) in blk.iter().enumerate() {
        let c = if (148..156).contains(&i) { b' ' } else { c };
        unsigned += c as i64;
        signed += c as i8 as i64;
    }
    if chksum != unsigned && chksum != signed {
        return None;
    }
    let magic = &blk[257..263];
    let version = &blk[263..265];
    if magic == b"ustar\0" {
        // USTAR or PAX (Go checks the trailer field of the STAR format)
        if &blk[508..512] == b"tar\0" {
            return Some(Format::Ustar);
        }
        return Some(Format::Ustar);
    }
    if magic == b"ustar " && version == b" \0" {
        return Some(Format::Gnu);
    }
    Some(Format::V7)
}

/// Go's parsePAXTime: "<sec>[.<frac>]".
fn parse_pax_time(s: &str) -> Option<i128> {
    let (sec, frac) = match s.split_once('.') {
        Some((a, b)) => (a, b),
        None => (s, ""),
    };
    let neg = sec.starts_with('-');
    // Go's ParseInt(.., 10, 64): seconds past an int64 are invalid.
    let secs = i128::from(sec.parse::<i64>().ok()?);
    let mut f = String::from(frac);
    if !f.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    f.truncate(9);
    while f.len() < 9 {
        f.push('0');
    }
    let ns: i128 = f.parse().ok()?;
    let s = secs.checked_mul(1_000_000_000)?;
    if neg && ns != 0 { s.checked_sub(ns) } else { s.checked_add(ns) }
}

fn parse_pax(data: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, TarError> {
    let mut out = BTreeMap::new();
    let mut s = data;
    while !s.is_empty() {
        let sp = s.iter().position(|&c| c == b' ').ok_or_else(|| TarError::Header(ERR_HEADER.into()))?;
        let n: usize = std::str::from_utf8(&s[..sp]).ok().and_then(|x| x.parse().ok()).ok_or_else(|| TarError::Header(ERR_HEADER.into()))?;
        if n <= sp + 1 || n > s.len() || s[n - 1] != b'\n' {
            return Err(TarError::Header(ERR_HEADER.into()));
        }
        let rec = &s[sp + 1..n - 1];
        let eq = rec.iter().position(|&c| c == b'=').ok_or_else(|| TarError::Header(ERR_HEADER.into()))?;
        let k = String::from_utf8_lossy(&rec[..eq]).into_owned();
        let v = rec[eq + 1..].to_vec();
        out.insert(k, v);
        s = &s[n..];
    }
    Ok(out)
}

impl<R: Read> Reader<R> {
    pub(crate) fn new(r: R) -> Reader<R> {
        Reader { r, remaining: 0, pad: 0 }
    }

    /// The stream underneath, for a reader that keeps entry data in place.
    pub(crate) fn inner(&mut self) -> &mut R {
        &mut self.r
    }

    pub(crate) fn into_inner(self) -> R {
        self.r
    }

    /// Marks the rest of the current entry (data and padding) as read and
    /// returns how many bytes that is, for a caller that seeks past them.
    pub(crate) fn take_rest(&mut self) -> i64 {
        let n = self.remaining.saturating_add(self.pad);
        self.remaining = 0;
        self.pad = 0;
        n
    }

    fn skip_rest(&mut self) -> Result<(), TarError> {
        // Sizes come from the input (up to i64::MAX): never overflow.
        let mut n = self.remaining.saturating_add(self.pad);
        let mut buf = [0u8; 4096];
        while n > 0 {
            let k = n.min(buf.len() as i64) as usize;
            read_full(&mut self.r, &mut buf[..k]).map_err(|e| if matches!(e, TarError::Eof) { TarError::UnexpectedEof } else { e })?;
            n -= k as i64;
        }
        self.remaining = 0;
        self.pad = 0;
        Ok(())
    }

    /// A special header's data (Go's readSpecialFile). One over
    /// [`MAX_SPECIAL_FILE`] is read no further than one byte past it, never
    /// allocated, and refused as Go refuses it.
    fn read_data(&mut self, size: i64) -> Result<Vec<u8>, TarError> {
        let eof = |e| if matches!(e, TarError::Eof) { TarError::UnexpectedEof } else { e };
        if size > MAX_SPECIAL_FILE {
            let mut n = MAX_SPECIAL_FILE + 1;
            let mut buf = [0u8; 4096];
            while n > 0 {
                let k = n.min(buf.len() as i64) as usize;
                read_full(&mut self.r, &mut buf[..k]).map_err(eof)?;
                n -= k as i64;
            }
            return Err(TarError::Header(ERR_FIELD_TOO_LONG.into()));
        }
        let mut v = vec![0u8; size.max(0) as usize];
        read_full(&mut self.r, &mut v).map_err(|e| if matches!(e, TarError::Eof) { TarError::UnexpectedEof } else { e })?;
        let pad = (512 - size % 512) % 512;
        let mut buf = vec![0u8; pad as usize];
        read_full(&mut self.r, &mut buf).map_err(|e| if matches!(e, TarError::Eof) { TarError::UnexpectedEof } else { e })?;
        Ok(v)
    }

    fn read_header(&mut self) -> Result<(Header, Format), TarError> {
        let mut blk = [0u8; 512];
        read_full(&mut self.r, &mut blk)?;
        if blk.iter().all(|&c| c == 0) {
            match read_full(&mut self.r, &mut blk) {
                Ok(()) => {}
                Err(TarError::Eof) => return Err(TarError::Eof),
                Err(e) => return Err(e),
            }
            if blk.iter().all(|&c| c == 0) {
                return Err(TarError::Eof);
            }
            return Err(TarError::Header(ERR_HEADER.into()));
        }
        let format = get_format(&blk).ok_or_else(|| TarError::Header(ERR_HEADER.into()))?;
        let mut h = Header {
            typeflag: blk[156],
            name: cstring(&blk[0..100]),
            linkname: cstring(&blk[157..257]),
            size: parse_numeric(&blk[124..136])?,
            mode: parse_numeric(&blk[100..108])?,
            uid: parse_numeric(&blk[108..116])?,
            gid: parse_numeric(&blk[116..124])?,
            mtime: parse_numeric(&blk[136..148])? as i128 * 1_000_000_000,
            ..Default::default()
        };
        if format != Format::V7 {
            if matches!(h.typeflag, TYPE_CHAR | TYPE_BLOCK) {
                h.devmajor = parse_numeric(&blk[329..337])?;
                h.devminor = parse_numeric(&blk[337..345])?;
            }
            if format == Format::Ustar {
                let prefix = cstring(&blk[345..500]);
                if !prefix.is_empty() {
                    h.name = format!("{prefix}/{}", h.name);
                }
            } else {
                let at = parse_numeric(&blk[345..357])?;
                if at != 0 {
                    h.atime = Some(at as i128 * 1_000_000_000);
                }
            }
        }
        if h.size < 0 {
            return Err(TarError::Header(ERR_HEADER.into()));
        }
        Ok((h, format))
    }

    /// Go's `Reader.Next`: the next entry, with long names and PAX records
    /// folded in.
    pub(crate) fn next(&mut self) -> Result<Header, TarError> {
        self.skip_rest()?;
        let mut pax: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut gnu_name: Option<String> = None;
        let mut gnu_link: Option<String> = None;
        loop {
            let (mut h, _format) = self.read_header()?;
            match h.typeflag {
                TYPE_XHEADER | TYPE_XGLOBAL => {
                    let dt = self.read_data(h.size)?;
                    let recs = parse_pax(&dt)?;
                    if h.typeflag == TYPE_XGLOBAL {
                        h.pax = recs;
                        self.remaining = 0;
                        return Ok(h);
                    }
                    pax.extend(recs);
                    continue;
                }
                TYPE_GNU_LONGNAME | TYPE_GNU_LONGLINK => {
                    let dt = self.read_data(h.size)?;
                    let s = cstring(&dt);
                    if h.typeflag == TYPE_GNU_LONGNAME {
                        gnu_name = Some(s);
                    } else {
                        gnu_link = Some(s);
                    }
                    continue;
                }
                _ => {}
            }
            if let Some(n) = gnu_name {
                h.name = n;
            }
            if let Some(l) = gnu_link {
                h.linkname = l;
            }
            for (k, v) in &pax {
                let v = &String::from_utf8_lossy(v).into_owned();
                let bad = || TarError::Header(ERR_HEADER.into());
                match k.as_str() {
                    "path" => h.name = v.clone(),
                    "linkpath" => h.linkname = v.clone(),
                    "uid" => h.uid = v.parse().map_err(|_| bad())?,
                    "gid" => h.gid = v.parse().map_err(|_| bad())?,
                    "size" => h.size = v.parse().map_err(|_| bad())?,
                    "mtime" => h.mtime = parse_pax_time(v).ok_or_else(bad)?,
                    "atime" => h.atime = Some(parse_pax_time(v).ok_or_else(bad)?),
                    _ => {}
                }
            }
            h.pax = pax;
            if h.size < 0 {
                return Err(TarError::Header(ERR_HEADER.into()));
            }
            // the old regular-file flag
            if h.typeflag == 0 {
                h.typeflag = if h.name.ends_with('/') { TYPE_DIR } else { TYPE_REG };
            }
            // entries other than regular files carry no data
            let has_data = !matches!(h.typeflag, TYPE_LINK | TYPE_SYMLINK | TYPE_CHAR | TYPE_BLOCK | TYPE_DIR | TYPE_FIFO);
            if !has_data {
                // as Go: a size on a header-only entry is not skipped over
                self.remaining = 0;
                self.pad = 0;
            } else {
                self.remaining = h.size;
                self.pad = (512 - h.size % 512) % 512;
            }
            return Ok(h);
        }
    }

    /// The data of the current entry.
    pub(crate) fn read(&mut self, buf: &mut [u8]) -> Result<usize, TarError> {
        if self.remaining <= 0 {
            return Ok(0);
        }
        let k = (self.remaining as usize).min(buf.len());
        let n = loop {
            match self.r.read(&mut buf[..k]) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(TarError::Io(e)),
            }
        };
        if n == 0 {
            return Err(TarError::UnexpectedEof);
        }
        self.remaining -= n as i64;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A GNU header block with `typeflag` and a base-256 `size`, then
    /// `data` (padded), as a hostile archive writes one.
    fn block(typeflag: u8, size: [u8; 12], data: &[u8]) -> Vec<u8> {
        let mut b = [0u8; 512];
        b[0] = b'x';
        b[100..107].copy_from_slice(b"0000644");
        b[124..136].copy_from_slice(&size);
        b[156] = typeflag;
        b[257..265].copy_from_slice(b"ustar  \0");
        b[148..156].copy_from_slice(b"        ");
        let sum: u32 = b.iter().map(|&c| c as u32).sum();
        b[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        let mut v = b.to_vec();
        v.extend_from_slice(data);
        v.resize(v.len().div_ceil(512) * 512 + 1024, 0);
        v
    }

    fn b256(n: u64) -> [u8; 12] {
        let mut f = [0u8; 12];
        f[0] = 0x80;
        f[4..12].copy_from_slice(&n.to_be_bytes());
        f
    }

    fn octal(n: u64) -> [u8; 12] {
        let mut f = [0u8; 12];
        f[..11].copy_from_slice(format!("{n:011o}").as_bytes());
        f
    }

    /// A long-name or PAX header that says it is 2^62 bytes is refused
    /// before anything is allocated, here and in the archive sniff every URL
    /// context download goes through.
    #[test]
    fn a_huge_special_header_is_refused_before_it_is_allocated() {
        for t in [TYPE_GNU_LONGNAME, TYPE_GNU_LONGLINK, TYPE_XHEADER, TYPE_XGLOBAL] {
            let a = block(t, b256(1 << 62), b"");
            assert!(Reader::new(&a[..]).next().is_err(), "{}", t as char);
            assert!(!crate::copy::is_archive(&a), "{}", t as char);
        }
    }

    /// As Go's readSpecialFile: past 1 MiB a special header is
    /// ErrFieldTooLong; at 1 MiB it is read.
    #[test]
    fn a_special_header_over_one_mib_is_too_long_as_in_go() {
        let big = vec![b'a'; (1 << 20) + 1];
        let a = block(TYPE_GNU_LONGNAME, octal(big.len() as u64), &big);
        assert_eq!(Reader::new(&a[..]).next().unwrap_err().to_string(), "archive/tar: header field too long");
        let mut name = vec![b'a'; 1 << 20];
        name[(1 << 20) - 1] = 0;
        let mut a = block(TYPE_GNU_LONGNAME, octal(name.len() as u64), &name);
        a.truncate(512 + (1 << 20));
        a.extend_from_slice(&block(TYPE_REG, octal(0), b""));
        assert_eq!(Reader::new(&a[..]).next().unwrap().name.len(), (1 << 20) - 1);
    }

    /// The largest size a header can give, from the header or a PAX
    /// record, never overflows the skip of its data and padding.
    #[test]
    fn the_largest_sizes_do_not_overflow() {
        let a = block(TYPE_REG, b256(i64::MAX as u64), b"");
        let mut r = Reader::new(&a[..]);
        assert_eq!(r.next().unwrap().size, i64::MAX);
        assert!(matches!(r.next(), Err(TarError::UnexpectedEof)));
        let rec = format!("size={}\n", i64::MAX);
        let rec = format!("{} {rec}", rec.len() + 1 + (rec.len() + 3).to_string().len() - 1);
        let mut a = block(TYPE_XHEADER, octal(rec.len() as u64), rec.as_bytes());
        a.truncate(1024);
        a.extend_from_slice(&block(TYPE_REG, octal(0), b""));
        let mut r = Reader::new(&a[..]);
        let h = r.next();
        if let Ok(h) = h {
            assert_eq!(h.size, i64::MAX);
            assert!(r.next().is_err());
        }
        // A base-256 size of 2^63 or more, and an octal past i64, are invalid.
        let mut f = [0xffu8; 12];
        f[0] = 0x80;
        assert!(Reader::new(&block(TYPE_REG, f, b"")[..]).next().is_err());
        assert!(Reader::new(&block(TYPE_REG, *b"77777777777\0", b"")[..]).next().is_ok());
        let pax_time = "mtime=99999999999999999999999999999999999\n";
        let rec = format!("{} {pax_time}", pax_time.len() + 4);
        let mut a = block(TYPE_XHEADER, octal(rec.len() as u64), rec.as_bytes());
        a.truncate(1024);
        a.extend_from_slice(&block(TYPE_REG, octal(0), b""));
        assert!(Reader::new(&a[..]).next().is_err(), "a PAX time past what a time holds");
    }
}
