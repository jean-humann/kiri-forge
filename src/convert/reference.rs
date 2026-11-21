//! Image references the way Docker normalises them: `alpine` is
//! `docker.io/library/alpine:latest`. The error texts end up in build
//! errors (`failed to parse stage name "X": ...`), so they are kept word
//! for word.
//!
//! Ported from github.com/distribution/reference (Apache-2.0, as vendored
//! in BuildKit v0.33.1): `normalize.go` (`ParseNormalizedNamed`,
//! `splitDockerDomain`), `reference.go` (`Parse`, `WithDigest`, the error
//! values) and `helpers.go` (`TagNameOnly`); the digest checks follow
//! github.com/opencontainers/go-digest `digest.go` (`Validate`).
//!
//! Notice: this file is a translation into Rust of the upstream files named
//! above, so it is a changed version of that code and not the original.
//! distribution/reference is the work of the Distribution authors, licensed
//! under the Apache License 2.0; opencontainers/go-digest is Copyright
//! 2019, 2020 OCI Contributors and Copyright 2016, 2017 Docker, Inc.,
//! licensed under the Apache License 2.0. Licence texts and upstream
//! notices are in NOTICE, section "Code ported into Kiri".

use std::sync::OnceLock;

use regex_lite::Regex;

/// A parsed reference: domain, path, and the optional tag and digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub domain: String,
    pub path: String,
    pub tag: String,
    pub digest: String,
}

impl Reference {
    /// `domain/path`, the `Name()` of a reference.
    pub fn name(&self) -> String {
        if self.domain.is_empty() { self.path.clone() } else { format!("{}/{}", self.domain, self.path) }
    }

    /// `TagNameOnly`: a reference with neither tag nor digest gets `latest`.
    pub fn tag_name_only(mut self) -> Reference {
        if self.tag.is_empty() && self.digest.is_empty() {
            self.tag = "latest".into();
        }
        self
    }

    /// `FamiliarString`: `docker.io/library/alpine:3` as `alpine:3`.
    pub fn familiar(&self) -> String {
        let path = match self.domain.as_str() {
            "docker.io" => self.path.strip_prefix("library/").filter(|p| !p.contains('/')).unwrap_or(&self.path).to_owned(),
            "" => self.path.clone(),
            d => format!("{d}/{}", self.path),
        };
        let mut out = path;
        if !self.tag.is_empty() {
            out.push(':');
            out.push_str(&self.tag);
        }
        if !self.digest.is_empty() {
            out.push('@');
            out.push_str(&self.digest);
        }
        out
    }

    /// `WithDigest`: the tag stays, the digest is set.
    pub fn with_digest(mut self, digest: &str) -> Result<Reference, String> {
        if !regexes().digest.is_match(digest) {
            return Err("invalid digest format".into());
        }
        self.digest = digest.into();
        Ok(self)
    }
}

impl std::fmt::Display for Reference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name())?;
        if !self.tag.is_empty() {
            write!(f, ":{}", self.tag)?;
        }
        if !self.digest.is_empty() {
            write!(f, "@{}", self.digest)?;
        }
        Ok(())
    }
}

struct Regexes {
    reference: Regex,
    name: Regex,
    identifier: Regex,
    digest: Regex,
}

fn regexes() -> &'static Regexes {
    static R: OnceLock<Regexes> = OnceLock::new();
    R.get_or_init(|| {
        let alphanumeric = "[a-z0-9]+";
        let separator = "(?:[._]|__|[-]+)";
        let domain_component = "(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])";
        let optional_port = "(?::[0-9]+)?";
        let tag = r"[\w][\w.-]{0,127}";
        let digest = "[A-Za-z][A-Za-z0-9]*(?:[-_+.][A-Za-z][A-Za-z0-9]*)*[:][[:xdigit:]]{32,}";
        let ipv6 = r"\[(?:[a-fA-F0-9:]+)\]";
        let domain_name = format!(r"{domain_component}(?:\.{domain_component})*");
        let host = format!("(?:{domain_name}|{ipv6})");
        let domain_and_port = format!("{host}{optional_port}");
        let path_component = format!("{alphanumeric}(?:{separator}{alphanumeric})*");
        let remote_name = format!("{path_component}(?:/{path_component})*");
        let name_pat = format!("(?:{domain_and_port}/)?{remote_name}");
        #[allow(clippy::expect_used)] // built from constants, compiled by the tests
        let re = |s: String| Regex::new(&s).expect("reference pattern");
        Regexes {
            reference: re(format!("^({name_pat})(?::({tag}))?(?:@({digest}))?$")),
            name: re(format!("^(?:({domain_and_port})/)?({remote_name})$")),
            identifier: re("^([a-f0-9]{64})$".into()),
            digest: re(format!("^{digest}$")),
        }
    })
}

const NAME_TOTAL_LENGTH_MAX: usize = 255;

/// `ParseNormalizedNamed`.
pub fn parse_normalized_named(s: &str) -> Result<Reference, String> {
    let r = regexes();
    if r.identifier.is_match(s) {
        return Err(format!("invalid repository name ({s}), cannot specify 64-byte hexadecimal strings"));
    }
    let (domain, remainder) = split_docker_domain(s);
    let remote = match remainder.find(':') {
        Some(i) => &remainder[..i],
        None => remainder.as_str(),
    };
    if remote.to_lowercase() != remote {
        return Err(format!("invalid reference format: repository name ({remote}) must be lowercase"));
    }
    let r = parse(&format!("{domain}/{remainder}"))?;
    if r.path.is_empty() && r.domain.is_empty() {
        return Err(format!("reference {r} has no name"));
    }
    Ok(r)
}

fn split_docker_domain(name: &str) -> (String, String) {
    let (domain, mut remote) = match name.split_once('/') {
        None => return ("docker.io".into(), format!("library/{name}")),
        Some((d, r)) => {
            if d == "index.docker.io" {
                ("docker.io".to_string(), r.to_string())
            } else if d == "localhost" || d.contains(['.', ':']) || d.to_lowercase() != d {
                (d.to_string(), r.to_string())
            } else {
                ("docker.io".to_string(), name.to_string())
            }
        }
    };
    if domain == "docker.io" && !remote.contains('/') {
        remote = format!("library/{remote}");
    }
    (domain, remote)
}

/// `reference.Parse`.
pub fn parse(s: &str) -> Result<Reference, String> {
    let r = regexes();
    let Some(m) = r.reference.captures(s) else {
        if s.is_empty() {
            return Err("repository name must have at least one component".into());
        }
        if r.reference.is_match(&s.to_lowercase()) {
            return Err("repository name must be lowercase".into());
        }
        return Err("invalid reference format".into());
    };
    let full = m.get(1).map_or("", |x| x.as_str());
    let (domain, path) = match r.name.captures(full) {
        Some(n) => (n.get(1).map_or("", |x| x.as_str()).to_string(), n.get(2).map_or("", |x| x.as_str()).to_string()),
        None => (String::new(), full.to_string()),
    };
    if path.len() > NAME_TOTAL_LENGTH_MAX {
        return Err(format!("repository name must not be more than {NAME_TOTAL_LENGTH_MAX} characters"));
    }
    let digest = m.get(3).map_or("", |x| x.as_str()).to_string();
    if !digest.is_empty() {
        validate_digest(&digest)?;
    }
    Ok(Reference { domain, path, tag: m.get(2).map_or("", |x| x.as_str()).to_string(), digest })
}

/// go-digest `Digest.Validate` for the algorithms Go has linked in.
pub fn validate_digest(d: &str) -> Result<(), String> {
    let Some(i) = d.find(':').filter(|&i| i > 0 && i + 1 != d.len()) else {
        return Err("invalid checksum digest format".into());
    };
    let (alg, enc) = (&d[..i], &d[i + 1..]);
    let size = match alg {
        "sha256" => 32,
        "sha384" => 48,
        "sha512" => 64,
        _ => {
            let anchored = regexes().digest.is_match(d);
            return Err(if anchored { "unsupported digest algorithm" } else { "invalid checksum digest format" }.into());
        }
    };
    if enc.len() != size * 2 {
        return Err("invalid checksum digest length".into());
    }
    if !enc.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("invalid checksum digest format".into());
    }
    Ok(())
}

/// The `TagNameOnly(ParseNormalizedNamed(s))` string, the form base images
/// are looked up and shown by.
pub fn normalize(s: &str) -> Result<String, String> {
    Ok(parse_normalized_named(s)?.tag_name_only().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_like_docker() {
        assert_eq!(normalize("alpine").unwrap(), "docker.io/library/alpine:latest");
        assert_eq!(normalize("alpine:3.20").unwrap(), "docker.io/library/alpine:3.20");
        assert_eq!(normalize("user/img").unwrap(), "docker.io/user/img:latest");
        assert_eq!(normalize("index.docker.io/x").unwrap(), "docker.io/library/x:latest");
        assert_eq!(normalize("localhost:5000/a/b").unwrap(), "localhost:5000/a/b:latest");
        assert_eq!(normalize("ghcr.io/o/r:t").unwrap(), "ghcr.io/o/r:t");
        let d = format!("sha256:{}", "a".repeat(64));
        assert_eq!(normalize(&format!("busybox@{d}")).unwrap(), format!("docker.io/library/busybox@{d}"));
        assert_eq!(normalize(&format!("busybox:1@{d}")).unwrap(), format!("docker.io/library/busybox:1@{d}"));
    }

    #[test]
    fn errors_like_docker() {
        assert_eq!(normalize("Builder").unwrap_err(), "invalid reference format: repository name (library/Builder) must be lowercase");
        assert_eq!(normalize("a b").unwrap_err(), "invalid reference format");
        assert_eq!(normalize(&"g".repeat(64)).unwrap(), format!("docker.io/library/{}:latest", "g".repeat(64)));
        assert_eq!(
            normalize(&"0123456789abcdef".repeat(4)).unwrap_err(),
            format!("invalid repository name ({}), cannot specify 64-byte hexadecimal strings", "0123456789abcdef".repeat(4))
        );
        assert_eq!(normalize("x@sha256:abc").unwrap_err(), "invalid reference format");
        assert_eq!(normalize(&format!("x@sha256:{}", "a".repeat(40))).unwrap_err(), "invalid checksum digest length");
        assert_eq!(normalize(&format!("x@md5:{}", "a".repeat(32))).unwrap_err(), "unsupported digest algorithm");
        assert_eq!(normalize("").unwrap_err(), "invalid reference format");
    }
}
