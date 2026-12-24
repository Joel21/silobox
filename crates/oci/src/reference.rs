use std::fmt;
use std::str::FromStr;

use crate::Error;

/// Where an image lives: registry, repository, and tag or digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// Registry host, with its port if it has one.
    pub registry: String,
    /// Repository inside the registry.
    pub repository: String,
    /// Tag, or a digest with its `sha256:` prefix.
    pub version: String,
}

impl FromStr for Reference {
    type Err = Error;

    /// Follows Docker's rules: no registry means Docker Hub, and there a bare name is under
    /// `library/`. `nanoserver` and `servercore` are the exception, as Docker Hub does not have
    /// them: they mean Microsoft's.
    fn from_str(text: &str) -> Result<Self, Error> {
        let invalid = || Error::Reference(text.into());
        let (rest, digest) = match text.split_once('@') {
            Some((rest, digest)) => (rest, Some(digest)),
            None => (text, None),
        };
        // A colon after the last slash is a tag; before it, a port.
        let name_start = rest.rfind('/').map_or(0, |i| i + 1);
        let (name, tag) = match rest[name_start..].find(':') {
            Some(i) => (&rest[..name_start + i], Some(&rest[name_start + i + 1..])),
            None => (rest, None),
        };
        let (registry, repository) = match name.split_once('/') {
            Some((host, path)) if host.contains(['.', ':']) || host == "localhost" => {
                (host.to_owned(), path.to_owned())
            }
            Some(_) => ("docker.io".into(), name.to_owned()),
            None if name == "nanoserver" || name == "servercore" => {
                ("mcr.microsoft.com".into(), format!("windows/{name}"))
            }
            None => ("docker.io".into(), format!("library/{name}")),
        };
        let component = |c: &str| {
            !c.is_empty()
                && c.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
                && !c.contains("..")
        };
        let version = digest.or(tag).unwrap_or("latest");
        let version_ok = match digest {
            Some(d) => d.parse::<crate::Digest>().is_ok(),
            None => {
                !version.is_empty()
                    && version.len() <= 128
                    && version
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            }
        };
        if name.is_empty() || !repository.split('/').all(component) || !version_ok {
            return Err(invalid());
        }
        Ok(Self {
            registry,
            repository,
            version: version.into(),
        })
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mark = if self.version.contains(':') { '@' } else { ':' };
        write!(
            f,
            "{}/{}{mark}{}",
            self.registry, self.repository, self.version
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full(text: &str) -> String {
        text.parse::<Reference>().unwrap().to_string()
    }

    #[test]
    fn short_names_expand() {
        assert_eq!(full("alpine"), "docker.io/library/alpine:latest");
        assert_eq!(full("me/app:1.2"), "docker.io/me/app:1.2");
        assert_eq!(
            full("nanoserver:ltsc2025"),
            "mcr.microsoft.com/windows/nanoserver:ltsc2025"
        );
    }

    #[test]
    fn a_port_is_not_a_tag() {
        assert_eq!(full("localhost:5000/app"), "localhost:5000/app:latest");
        assert_eq!(full("localhost:5000/app:2"), "localhost:5000/app:2");
    }

    #[test]
    fn a_digest_wins_over_a_tag() {
        let digest = format!("sha256:{}", "a".repeat(64));
        assert_eq!(
            full(&format!("alpine:3@{digest}")),
            format!("docker.io/library/alpine@{digest}")
        );
    }

    #[test]
    fn bad_references_are_refused() {
        for bad in [
            "",
            "Alpine",
            "a/../b",
            "a//b",
            "app:",
            "app@sha256:12",
            "a b",
        ] {
            assert!(bad.parse::<Reference>().is_err(), "{bad:?}");
        }
    }
}
