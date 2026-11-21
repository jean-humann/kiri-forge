//! Symbolic `--chmod` modes (`u+x`, `go-w`, `a+X`), applied per entry.
//!
//! Ported from github.com/tonistiigi/dchapes-mode mode.go and bits.go
//! (ParseWithUmask, Set.Apply, addcmd, compress), as pinned by BuildKit
//! v0.33.1; itself a translation of BSD libc setmode.c. BSD licence,
//! Copyright The Regents of the University of California and Dave
//! Chapeskie; see NOTICE.
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! tonistiigi/dchapes-mode is Copyright 2016-2018 Dave Chapeskie, licensed
//! under a BSD 2-clause licence; the BSD libc `setmode.c` it was translated
//! from is Copyright 1989, 1993, 1994 The Regents of the University of
//! California, licensed under a BSD 3-clause licence. Licence texts and
//! upstream notices are in NOTICE, section "Code ported into Kiri".

const IS_UID: u16 = 0o4000;
const IS_GID: u16 = 0o2000;
const IS_TXT: u16 = 0o1000;
const RWXU: u16 = 0o700;
const RUSER: u16 = 0o400;
const WUSER: u16 = 0o200;
const XUSER: u16 = 0o100;
const RWXG: u16 = 0o070;
const RGROUP: u16 = 0o040;
const WGROUP: u16 = 0o020;
const XGROUP: u16 = 0o010;
const RWXO: u16 = 0o007;
const ROTHER: u16 = 0o004;
const WOTHER: u16 = 0o002;
const XOTHER: u16 = 0o001;
const STANDARD: u16 = IS_UID | IS_GID | RWXU | RWXG | RWXO;

const CMD2_CLEAR: u8 = 1;
const CMD2_SET: u8 = 2;
const CMD2_GBITS: u8 = 4;
const CMD2_OBITS: u8 = 8;
const CMD2_UBITS: u8 = 16;

#[derive(Debug, Clone, Copy)]
struct BitCmd {
    cmd: u8,
    cmd2: u8,
    bits: u16,
}

/// A parsed symbolic mode.
#[derive(Debug, Clone, Default)]
pub(crate) struct ModeSet {
    cmds: Vec<BitCmd>,
}

pub(crate) const ERR_SYNTAX: &str = "invalid syntax";

impl ModeSet {
    /// `mode.ParseWithUmask`. Errors carry Go's text.
    pub(crate) fn parse(s: &str, umask: u16) -> Result<ModeSet, String> {
        let mut m = ModeSet::default();
        let b = s.as_bytes();
        if b.is_empty() {
            return Err(ERR_SYNTAX.into());
        }
        if b[0].is_ascii_digit() {
            let v = parse_octal16(s)?;
            if v & !(STANDARD | IS_TXT) as i64 != 0 {
                return Err(ERR_SYNTAX.into());
            }
            m.addcmd(b'=', STANDARD | IS_TXT, v as u16, 0);
            return Ok(m);
        }
        let mask = !umask;
        let mut equal_op_done = false;
        let mut s = b;
        loop {
            let mut who: u16 = 0;
            loop {
                if s.is_empty() {
                    return Err(ERR_SYNTAX.into());
                }
                match s[0] {
                    b'a' => who |= STANDARD,
                    b'u' => who |= IS_UID | RWXU,
                    b'g' => who |= IS_GID | RWXG,
                    b'o' => who |= RWXO,
                    _ => break,
                }
                s = &s[1..];
            }
            'getop: loop {
                let op = s[0];
                s = &s[1..];
                match op {
                    b'+' | b'-' => {}
                    b'=' => equal_op_done = false,
                    _ => return Err(ERR_SYNTAX.into()),
                }
                who &= !IS_TXT;
                let (mut perm, mut perm_x) = (0u16, 0u16);
                loop {
                    let c = s.first().copied().unwrap_or(0);
                    match c {
                        b'r' => perm |= RUSER | RGROUP | ROTHER,
                        b's' => {
                            if who == 0 || who & !RWXO != 0 {
                                perm |= IS_UID | IS_GID;
                            }
                        }
                        b't' => {
                            if who == 0 || who & !RWXO != 0 {
                                who |= IS_TXT;
                                perm |= IS_TXT;
                            }
                        }
                        b'w' => perm |= WUSER | WGROUP | WOTHER,
                        b'X' => {
                            if op != b'-' {
                                perm_x = XUSER | XGROUP | XOTHER;
                            } else {
                                perm |= XUSER | XGROUP | XOTHER;
                            }
                        }
                        b'x' => perm |= XUSER | XGROUP | XOTHER,
                        b'u' | b'g' | b'o' => {
                            if perm != 0 {
                                m.addcmd(op, who, perm, mask);
                                perm = 0;
                            }
                            if op == b'=' {
                                equal_op_done = true;
                            }
                            if perm_x != 0 {
                                m.addcmd(b'X', who, perm_x, mask);
                                perm_x = 0;
                            }
                            m.addcmd(c, who, op as u16, mask);
                        }
                        _ => {
                            if perm != 0 || (op == b'=' && !equal_op_done) {
                                if op == b'=' {
                                    equal_op_done = true;
                                }
                                m.addcmd(op, who, perm, mask);
                            }
                            if perm_x != 0 {
                                m.addcmd(b'X', who, perm_x, mask);
                            }
                            break;
                        }
                    }
                    s = &s[1..];
                }
                if s.is_empty() {
                    m.compress();
                    return Ok(m);
                }
                if s[0] != b',' {
                    continue 'getop;
                }
                s = &s[1..];
                break;
            }
        }
    }

    fn addcmd(&mut self, op: u8, who: u16, oparg: u16, mask: u16) {
        let mut c = BitCmd { cmd: 0, cmd2: 0, bits: 0 };
        let mut op = op;
        match op {
            b'=' | b'+' | b'-' | b'X' => {
                if op == b'=' {
                    c.cmd = b'-';
                    c.bits = if who != 0 { who } else { STANDARD };
                    self.cmds.push(c);
                    op = b'+';
                }
                c.cmd = op;
                c.bits = if who != 0 { who & oparg } else { mask & oparg };
            }
            b'u' | b'g' | b'o' => {
                c.cmd = op;
                if who != 0 {
                    if who & RUSER != 0 {
                        c.cmd2 |= CMD2_UBITS;
                    }
                    if who & RGROUP != 0 {
                        c.cmd2 |= CMD2_GBITS;
                    }
                    if who & ROTHER != 0 {
                        c.cmd2 |= CMD2_OBITS;
                    }
                    c.bits = !0;
                } else {
                    c.cmd2 = CMD2_UBITS | CMD2_GBITS | CMD2_OBITS;
                    c.bits = mask;
                }
                match oparg as u8 {
                    b'+' => c.cmd2 |= CMD2_SET,
                    b'-' => c.cmd2 |= CMD2_CLEAR,
                    b'=' => c.cmd2 |= CMD2_SET | CMD2_CLEAR,
                    _ => {}
                }
            }
            _ => unreachable!("addcmd op"),
        }
        self.cmds.push(c);
    }

    fn compress(&mut self) {
        let cmds = &mut self.cmds;
        let mut j = 0;
        let mut i = 0;
        while i < cmds.len() {
            let c = cmds[i];
            if !b"+-X".contains(&c.cmd) {
                if i != j {
                    cmds[j] = c;
                }
                j += 1;
                i += 1;
                continue;
            }
            let (mut setbits, mut clrbits, mut xbits) = (0u16, 0u16, 0u16);
            while i < cmds.len() {
                let c = cmds[i];
                match c.cmd {
                    b'-' => {
                        clrbits |= c.bits;
                        setbits &= !c.bits;
                        xbits &= !c.bits;
                    }
                    b'+' => {
                        setbits |= c.bits;
                        clrbits &= !c.bits;
                        xbits &= !c.bits;
                    }
                    b'X' => xbits |= c.bits & !setbits,
                    _ => break,
                }
                i += 1;
            }
            // Go's loop leaves i on the last command it consumed and the
            // outer loop steps past it; here i is already past it.
            for (cmd, bits) in [(b'-', clrbits), (b'+', setbits), (b'X', xbits)] {
                if bits != 0 {
                    cmds[j] = BitCmd { cmd, cmd2: 0, bits };
                    j += 1;
                }
            }
        }
        cmds.truncate(j);
    }

    /// `Set.Apply` on permission bits (with setuid, setgid, sticky).
    pub(crate) fn apply(&self, perm: u32, is_dir: bool) -> u32 {
        let omode = (perm & 0o7777) as u16;
        let mut newmode = omode;
        let common = |c: &BitCmd, value: u16, newmode: &mut u16| {
            if c.cmd2 & CMD2_CLEAR != 0 {
                let clrval = if c.cmd2 & CMD2_SET != 0 { RWXO } else { value };
                if c.cmd2 & CMD2_UBITS != 0 {
                    *newmode &= !((clrval << 6) & c.bits);
                }
                if c.cmd2 & CMD2_GBITS != 0 {
                    *newmode &= !((clrval << 3) & c.bits);
                }
                if c.cmd2 & CMD2_OBITS != 0 {
                    *newmode &= !(clrval & c.bits);
                }
            }
            if c.cmd2 & CMD2_SET != 0 {
                if c.cmd2 & CMD2_UBITS != 0 {
                    *newmode |= (value << 6) & c.bits;
                }
                if c.cmd2 & CMD2_GBITS != 0 {
                    *newmode |= (value << 3) & c.bits;
                }
                if c.cmd2 & CMD2_OBITS != 0 {
                    *newmode |= value & c.bits;
                }
            }
        };
        for c in &self.cmds {
            match c.cmd {
                b'u' => {
                    let v = (newmode & RWXU) >> 6;
                    common(c, v, &mut newmode);
                }
                b'g' => {
                    let v = (newmode & RWXG) >> 3;
                    common(c, v, &mut newmode);
                }
                b'o' => {
                    let v = newmode & RWXO;
                    common(c, v, &mut newmode);
                }
                b'+' => newmode |= c.bits,
                b'-' => newmode &= !c.bits,
                b'X'
                    if (omode & (XUSER | XGROUP | XOTHER) != 0 || is_dir) => {
                        newmode |= c.bits;
                    }
                _ => {}
            }
        }
        (newmode & 0o7777) as u32
    }
}

/// `strconv.ParseInt(s, 8, 16)` with Go's error text.
fn parse_octal16(s: &str) -> Result<i64, String> {
    let syntax = || format!("strconv.ParseInt: parsing {s:?}: invalid syntax");
    let (neg, digits) = match s.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let digits = digits.replace('_', "");
    if digits.is_empty() || !digits.bytes().all(|c| (b'0'..=b'7').contains(&c)) {
        return Err(syntax());
    }
    let v = i64::from_str_radix(&digits, 8).map_err(|_| format!("strconv.ParseInt: parsing {s:?}: value out of range"))?;
    let v = if neg { -v } else { v };
    if !(-32768..=32767).contains(&v) {
        return Err(format!("strconv.ParseInt: parsing {s:?}: value out of range"));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ap(s: &str, perm: u32, dir: bool) -> u32 {
        ModeSet::parse(s, 0).unwrap().apply(perm, dir)
    }

    #[test]
    fn symbolic() {
        assert_eq!(ap("u+x", 0o644, false), 0o744);
        assert_eq!(ap("+x", 0o644, false), 0o755);
        assert_eq!(ap("a=r", 0o755, false), 0o444);
        assert_eq!(ap("g+w,o-rwx", 0o644, false), 0o660);
        assert_eq!(ap("u=rwx,g=rx,o=", 0o600, false), 0o750);
        assert_eq!(ap("a+X", 0o644, false), 0o644);
        assert_eq!(ap("a+X", 0o644, true), 0o755);
        assert_eq!(ap("a+X", 0o744, false), 0o755);
        assert_eq!(ap("u+s", 0o755, false), 0o4755);
        assert_eq!(ap("o=u", 0o640, false), 0o646);
        assert_eq!(ap("go-rwx", 0o755, true), 0o700);
        assert_eq!(ap("u+s,g-r", 0o755, false), 0o4715);
        assert!(ModeSet::parse("x+y", 0).is_err());
        assert!(ModeSet::parse("u+z", 0).is_err());
    }
}
