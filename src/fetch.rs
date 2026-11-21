//! What a download of a build may cost: a URL context (a Dockerfile, or an
//! archive unpacked as the context), an `ADD <url>` (a named URL context
//! too), a SOURCE_DATE_EPOCH download, and what an ADD unpacks from an
//! archive. The engine bounds every request again, whatever the build asks.

use std::io::{self, Write};
use std::time::{Duration, Instant};

use crate::ports::{Cancel, Error, HttpReply, ImageSource};

/// The limits of a build's downloads and of the archives it unpacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Bytes of a URL context's response body.
    pub response: u64,
    /// Files, links and folders an unpacked archive may hold.
    pub entries: u64,
    /// Bytes an unpacked archive may write.
    pub bytes: u64,
    /// How long a URL context's download, and then an unpacking, may take.
    pub total_time: Duration,
    /// How long one read of a response may wait for data (the engine's).
    pub read_time: Duration,
    /// Bytes of the body of any other download (`ADD <url>`, a named URL
    /// context, a SOURCE_DATE_EPOCH source). BuildKit sets none; the body
    /// goes to disk, never memory, so this only bounds the disk it takes.
    pub download: u64,
    /// How long one such download may take in all.
    pub download_time: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            response: 2 << 30,
            entries: 1_000_000,
            bytes: 8 << 30,
            total_time: Duration::from_secs(30 * 60),
            read_time: Duration::from_secs(60),
            download: 32 << 30,
            download_time: Duration::from_secs(2 * 60 * 60),
        }
    }
}

/// Go's `context canceled`, as BuildKit ends a cancelled build.
pub const CANCELED: &str = "context canceled";

/// `source.fetch_url(url)` into `out` within the build's bounds: at most
/// `limits.download` body bytes, all of it within `limits.download_time`,
/// and ended by `cancel` (the engine adds its own per-read limit). A bound
/// passed fails it with a message that says which, whatever error the
/// source made of the refused write.
pub(crate) fn fetch_bounded(source: &dyn ImageSource, url: &str, out: &mut dyn Write, limits: &Limits, cancel: &Cancel) -> Result<HttpReply, Error> {
    if cancel.is_cancelled() {
        return Err(Error::Io(io::Error::other(CANCELED)));
    }
    let mut w = Budget { out, left: limits.download, limit: limits.download, deadline: Instant::now().checked_add(limits.download_time), time: limits.download_time, cancel, stop: None };
    let r = source.fetch_url(url, &mut w);
    if let Some(m) = w.stop.take() {
        return Err(Error::Io(io::Error::other(m)));
    }
    if cancel.is_cancelled() {
        return Err(Error::Io(io::Error::other(CANCELED)));
    }
    r
}

/// A writer that refuses past its byte budget, its deadline or a cancel,
/// and remembers why.
struct Budget<'a> {
    out: &'a mut dyn Write,
    left: u64,
    limit: u64,
    deadline: Option<Instant>,
    time: Duration,
    cancel: &'a Cancel,
    stop: Option<String>,
}

impl Budget<'_> {
    fn refuse(&mut self, m: String) -> io::Error {
        let e = io::Error::other(m.clone());
        self.stop.get_or_insert(m);
        e
    }
}

impl Write for Budget<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.cancel.is_cancelled() {
            return Err(self.refuse(CANCELED.into()));
        }
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            let m = format!("the download took longer than the limit of {} s", self.time.as_secs());
            return Err(self.refuse(m));
        }
        if b.len() as u64 > self.left {
            let m = format!("the download is larger than the limit of {} bytes", self.limit);
            return Err(self.refuse(m));
        }
        let n = self.out.write(b)?;
        self.left -= n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}
