use std::collections::HashMap;
use std::io::Read;
use std::sync::Mutex;

use serde::Deserialize;

use crate::{Digest, Error, Image, Manifest, Reference, Store};

const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json, \
    application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.v2+json";
/// No manifest or configuration comes near this.
const DOCUMENT_LIMIT: u64 = 8 << 20;

/// Which variant of an image to take.
#[derive(Debug, Clone)]
pub struct Platform {
    /// `windows` or `linux`.
    pub os: String,
    /// `amd64` or `arm64`.
    pub architecture: String,
    /// Highest Windows build that can run here; newer variants are skipped.
    pub max_build: Option<u32>,
}

#[derive(Deserialize)]
struct Index {
    manifests: Vec<IndexEntry>,
}

#[derive(Deserialize)]
struct IndexEntry {
    digest: Digest,
    platform: Option<EntryPlatform>,
}

#[derive(Deserialize)]
struct EntryPlatform {
    os: String,
    architecture: String,
    #[serde(rename = "os.version")]
    os_version: Option<String>,
}

impl Platform {
    /// The entry to use: right system and processor and, on Windows, the newest build that is
    /// not newer than the host.
    fn choose(&self, index: Index) -> Option<Digest> {
        let build = |p: &EntryPlatform| -> u32 {
            p.os_version
                .as_deref()
                .and_then(|v| v.split('.').nth(2)?.parse().ok())
                .unwrap_or(0)
        };
        index
            .manifests
            .into_iter()
            .filter_map(|e| Some((e.platform?, e.digest)))
            .filter(|(p, _)| p.os == self.os && p.architecture == self.architecture)
            .map(|(p, digest)| (build(&p), digest))
            .filter(|(b, _)| self.max_build.is_none_or(|max| *b <= max))
            // `max_by_key` keeps the last of equals; the first one is the publisher's choice.
            .rev()
            .max_by_key(|(b, _)| *b)
            .map(|(_, digest)| digest)
    }
}

/// Client for the registry protocol.
#[derive(Default)]
pub struct Registry {
    tokens: Mutex<HashMap<String, String>>,
}

type Response = ureq::http::Response<ureq::Body>;

impl Registry {
    /// A client that is not signed in anywhere.
    pub fn new() -> Self {
        Self::default()
    }

    /// Brings an image and all its blobs into `store`. `progress` hears about each layer that
    /// has to be downloaded.
    pub fn pull(
        &self,
        image: &Reference,
        platform: &Platform,
        store: &Store,
        mut progress: impl FnMut(&crate::Descriptor),
    ) -> Result<Image, Error> {
        let (top, body) = self.manifest(image, &image.version)?;
        let body = if top.manifests.is_some() {
            let chosen = platform
                .choose(serde_json::from_slice(&body)?)
                .ok_or_else(|| {
                    Error::Platform(format!("{}/{}", platform.os, platform.architecture))
                })?;
            self.manifest(image, &chosen.to_string())?.1
        } else {
            body
        };
        let manifest: Manifest = serde_json::from_slice(&body)?;
        for blob in std::iter::once(&manifest.config).chain(&manifest.layers) {
            if !store.contains(&blob.digest) {
                if blob.digest != manifest.config.digest {
                    progress(blob);
                }
                let mut response = self.get(image, &format!("blobs/{}", blob.digest), "*/*")?;
                // One byte over the announced size is enough to make the digest fail.
                let body = response.body_mut().as_reader().take(blob.size + 1);
                store.add(&blob.digest, body)?;
            }
        }
        let config: crate::ImageConfig =
            serde_json::from_slice(&std::fs::read(store.path(&manifest.config.digest))?)?;
        if config.os != platform.os {
            return Err(Error::Platform(platform.os.clone()));
        }
        store.remember(image, &body)?;
        Ok(Image { manifest, config })
    }

    fn manifest(&self, image: &Reference, version: &str) -> Result<(Kind, Vec<u8>), Error> {
        let mut response = self.get(image, &format!("manifests/{version}"), ACCEPT)?;
        let mut body = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take(DOCUMENT_LIMIT)
            .read_to_end(&mut body)?;
        if let Ok(expected) = version.parse::<Digest>() {
            let actual = Digest::of(&body);
            if actual != expected {
                return Err(Error::Mismatch { expected, actual });
            }
        }
        Ok((serde_json::from_slice(&body)?, body))
    }

    fn get(&self, image: &Reference, path: &str, accept: &str) -> Result<Response, Error> {
        let host = match image.registry.as_str() {
            "docker.io" => "registry-1.docker.io",
            other => other,
        };
        let local = host == "localhost" || host.starts_with("localhost:");
        let scheme = if local { "http" } else { "https" };
        let url = format!("{scheme}://{host}/v2/{}/{path}", image.repository);
        let scope = format!("{host}/{}", image.repository);

        let request = |token: Option<&String>| {
            let mut request = ureq::get(&url).header("Accept", accept);
            if let Some(token) = token {
                request = request.header("Authorization", format!("Bearer {token}"));
            }
            // A 401 carries the address to ask for a token, so it must not become an error yet.
            request
                .config()
                .http_status_as_error(false)
                .build()
                .call()
                .map_err(Box::new)
        };

        let known = self
            .tokens
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&scope)
            .cloned();
        let mut response = request(known.as_ref())?;
        if response.status() == 401 {
            let challenge = response
                .headers()
                .get("www-authenticate")
                .and_then(|v| v.to_str().ok())
                .and_then(parse_challenge)
                .ok_or_else(|| Error::Protocol(format!("{host} asks for an unknown sign-in")))?;
            let token = fetch_token(&challenge, &image.repository)?;
            response = request(Some(&token))?;
            self.tokens
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(scope, token);
        }
        if !response.status().is_success() {
            return Err(Error::Protocol(format!("{} for {url}", response.status())));
        }
        Ok(response)
    }
}

#[derive(Deserialize)]
struct Kind {
    manifests: Option<serde::de::IgnoredAny>,
}

#[derive(Debug, PartialEq)]
struct Challenge {
    realm: String,
    service: Option<String>,
}

/// Reads `Bearer realm="…",service="…"`.
fn parse_challenge(header: &str) -> Option<Challenge> {
    let fields = header.strip_prefix("Bearer ")?;
    let field = |name: &str| {
        let start = fields.find(&format!("{name}=\""))? + name.len() + 2;
        let end = start + fields[start..].find('"')?;
        Some(fields[start..end].to_owned())
    };
    Some(Challenge {
        realm: field("realm").filter(|r| r.starts_with("https://"))?,
        service: field("service"),
    })
}

fn fetch_token(challenge: &Challenge, repository: &str) -> Result<String, Error> {
    #[derive(Deserialize)]
    struct Token {
        // Docker Hub sends both names, other registries only one.
        token: Option<String>,
        access_token: Option<String>,
    }
    let mut request =
        ureq::get(&challenge.realm).query("scope", format!("repository:{repository}:pull"));
    if let Some(service) = &challenge.service {
        request = request.query("service", service);
    }
    let mut body = Vec::new();
    request
        .call()
        .map_err(Box::new)?
        .body_mut()
        .as_reader()
        .take(DOCUMENT_LIMIT)
        .read_to_end(&mut body)?;
    let answer: Token = serde_json::from_slice(&body)?;
    answer
        .token
        .or(answer.access_token)
        .ok_or_else(|| Error::Protocol("the sign-in answer has no token".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index() -> Index {
        let entry = |fill: &str, os: &str, version: &str| {
            format!(
                r#"{{"digest":"sha256:{}","platform":{{"os":"{os}","architecture":"amd64","os.version":"{version}"}}}}"#,
                fill.repeat(64)
            )
        };
        let entries = [
            entry("a", "windows", "10.0.20348.1"),
            entry("b", "windows", "10.0.26100.1"),
            entry("c", "windows", "10.0.29000.1"),
            entry("d", "linux", ""),
        ];
        serde_json::from_str(&format!(r#"{{"manifests":[{}]}}"#, entries.join(","))).unwrap()
    }

    fn choose(os: &str, max_build: Option<u32>) -> Option<String> {
        let platform = Platform {
            os: os.into(),
            architecture: "amd64".into(),
            max_build,
        };
        platform.choose(index()).map(|d| d.hex()[..1].to_owned())
    }

    #[test]
    fn windows_takes_the_newest_build_the_host_can_run() {
        assert_eq!(choose("windows", Some(26300)).as_deref(), Some("b"));
        assert_eq!(choose("windows", Some(20348)).as_deref(), Some("a"));
        assert_eq!(choose("windows", Some(19045)), None);
        assert_eq!(choose("linux", None).as_deref(), Some("d"));
    }

    #[test]
    fn a_token_is_only_asked_for_over_https() {
        let ok = parse_challenge(r#"Bearer realm="https://a.example/token",service="s""#);
        assert_eq!(
            ok,
            Some(Challenge {
                realm: "https://a.example/token".into(),
                service: Some("s".into())
            })
        );
        assert_eq!(
            parse_challenge(r#"Bearer realm="http://a.example/token""#),
            None
        );
        assert_eq!(parse_challenge("Basic realm=\"x\""), None);
    }

    #[test]
    #[ignore = "needs the network"]
    fn manifests_from_real_registries() {
        let registry = Registry::new();
        for name in ["nanoserver:ltsc2025", "alpine"] {
            let image: Reference = name.parse().unwrap();
            let (kind, _) = registry.manifest(&image, &image.version).unwrap();
            assert!(kind.manifests.is_some(), "{name}");
        }
    }
}
