//! The bits of Go's `fmt`, `strconv` and `time` that BuildKit's history
//! texts are printed with. History entries are compared byte for byte, so
//! `CMD ["a" "b"]` has to come out quoted the way Go's `%q` quotes.
//!
//! `Duration.String` is ported from Go's standard library `time/time.go`
//! (BSD-style licence); quoting is the parser's (`dockerfile::quote`).
//!
//! Notice: `Duration.String` here is a translation into Rust of Go's
//! `time/time.go`, so it is a changed version of that code and not the
//! original. The Go standard library is Copyright 2009 The Go Authors,
//! licensed under a BSD 3-clause licence. Licence texts and upstream
//! notices are in NOTICE, section "Code ported into Kiri".

/// `%q` of a string: `strconv.Quote`, as the Dockerfile parser has it.
pub(crate) use crate::dockerfile::quote::go_quote as quote;

/// `%q` of a `[]string`: `["a" "b"]`, Go-quoted elements, one space apart.
pub fn quote_list(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|s| quote(s)).collect();
    format!("[{}]", parts.join(" "))
}

/// `%v` of a `[]string`: `[a b]`, nothing quoted.
pub fn list(items: &[String]) -> String {
    format!("[{}]", items.join(" "))
}

/// `time.Duration.String`: `1m30s`, `1.5s`, `300ms`, `0s`.
pub fn duration(ns: i64) -> String {
    // Largest form: "-2562047h47m16.854775808s" fits easily.
    let mut buf = [0u8; 32];
    let mut w = buf.len();
    let neg = ns < 0;
    let mut u = ns.unsigned_abs();
    if u < 1_000_000_000 {
        // Under a second: a smaller unit and a fraction.
        let prec;
        w -= 1;
        buf[w] = b's';
        w -= 1;
        if u == 0 {
            return "0s".into();
        } else if u < 1_000 {
            prec = 0;
            buf[w] = b'n';
        } else if u < 1_000_000 {
            prec = 3;
            // U+00B5 'µ' is two bytes in UTF-8.
            w -= 1;
            buf[w..w + 2].copy_from_slice("µ".as_bytes());
        } else {
            prec = 6;
            buf[w] = b'm';
        }
        let (nw, nu) = fmt_frac(&mut buf[..w], u, prec);
        w = nw;
        w = fmt_int(&mut buf[..w], nu);
    } else {
        w -= 1;
        buf[w] = b's';
        let (nw, nu) = fmt_frac(&mut buf[..w], u, 9);
        w = nw;
        u = nu;
        w = fmt_int(&mut buf[..w], u % 60);
        u /= 60;
        if u > 0 {
            w -= 1;
            buf[w] = b'm';
            w = fmt_int(&mut buf[..w], u % 60);
            u /= 60;
            if u > 0 {
                w -= 1;
                buf[w] = b'h';
                w = fmt_int(&mut buf[..w], u);
            }
        }
    }
    if neg {
        w -= 1;
        buf[w] = b'-';
    }
    String::from_utf8_lossy(&buf[w..]).into_owned()
}

/// Writes the fraction of v / 10^prec at the end of buf, dropping trailing
/// zeros (and the dot when nothing is left). Returns where it starts and v / 10^prec.
fn fmt_frac(buf: &mut [u8], mut v: u64, prec: usize) -> (usize, u64) {
    let mut w = buf.len();
    let mut print = false;
    for _ in 0..prec {
        let digit = v % 10;
        print = print || digit != 0;
        if print {
            w -= 1;
            buf[w] = digit as u8 + b'0';
        }
        v /= 10;
    }
    if print {
        w -= 1;
        buf[w] = b'.';
    }
    (w, v)
}

fn fmt_int(buf: &mut [u8], mut v: u64) -> usize {
    let mut w = buf.len();
    if v == 0 {
        w -= 1;
        buf[w] = b'0';
    } else {
        while v > 0 {
            w -= 1;
            buf[w] = (v % 10) as u8 + b'0';
            v /= 10;
        }
    }
    w
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_like_go() {
        assert_eq!(quote("echo hi"), r#""echo hi""#);
        assert_eq!(quote("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(quote("tab\there\nnl"), r#""tab\there\nnl""#);
        assert_eq!(quote("\u{1}"), r#""\x01""#);
        assert_eq!(quote("\u{a0}"), "\"\\u00a0\"");
        assert_eq!(quote("한국어"), "\"한국어\"");
        assert_eq!(quote_list(&["/bin/sh".into(), "-c".into(), "echo hi".into()]), r#"["/bin/sh" "-c" "echo hi"]"#);
        assert_eq!(list(&["/bin/zsh".into(), "-c".into()]), "[/bin/zsh -c]");
        assert_eq!(list(&[]), "[]");
    }

    #[test]
    fn durations_like_go() {
        assert_eq!(duration(0), "0s");
        assert_eq!(duration(1), "1ns");
        assert_eq!(duration(1_100), "1.1µs");
        assert_eq!(duration(2_200_000), "2.2ms");
        assert_eq!(duration(1_000_000_000), "1s");
        assert_eq!(duration(90_000_000_000), "1m30s");
        assert_eq!(duration(3_600_000_000_000), "1h0m0s");
        assert_eq!(duration(1_500_000_000), "1.5s");
        assert_eq!(duration(-1_000_000_000), "-1s");
        assert_eq!(duration(i64::MIN), "-2562047h47m16.854775808s");
    }
}
