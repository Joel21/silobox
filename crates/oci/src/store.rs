use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::Error;

/// A sha256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Digest(String);

impl Digest {
    /// The 64 hexadecimal digits, without the algorithm.
    pub fn hex(&self) -> &str {
        &self.0
    }

    /// Digest of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        Self::finish(Sha256::new_with_prefix(bytes))
    }

    /// Identifies the layer `self` when it sits on `parent`, itself identified in the same way;
    /// a base layer is identified by its own digest. The same layer on another parent unpacks
    /// to something else.
    pub fn on(&self, parent: &Self) -> Self {
        Self::of(format!("{parent} {self}").as_bytes())
    }

    fn finish(hasher: Sha256) -> Self {
        use fmt::Write as _;
        let mut hex = String::with_capacity(64);
        for byte in hasher.finalize() {
            let _ = write!(hex, "{byte:02x}");
        }
        Self(hex)
    }
}

impl FromStr for Digest {
    type Err = Error;

    /// Only accepts lowercase sha256, so a digest is always safe as a file name.
    fn from_str(text: &str) -> Result<Self, Error> {
        match text.strip_prefix("sha256:") {
            Some(hex)
                if hex.len() == 64
                    && hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
            {
                Ok(Self(hex.into()))
            }
            _ => Err(Error::Digest(text.into())),
        }
    }
}

impl TryFrom<String> for Digest {
    type Error = Error;

    fn try_from(text: String) -> Result<Self, Error> {
        text.parse()
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.0)
    }
}

/// Blobs on disk, each under its digest.
#[derive(Debug, Clone)]
pub struct Store {
    blobs: PathBuf,
}

impl Store {
    /// Opens the store under `root`, creating it if needed.
    pub fn open(root: &Path) -> Result<Self, Error> {
        let blobs = root.join("blobs");
        fs::create_dir_all(&blobs)?;
        Ok(Self { blobs })
    }

    /// Where a blob is, or would be.
    pub fn path(&self, digest: &Digest) -> PathBuf {
        self.blobs.join(digest.hex())
    }

    /// Whether the blob is here. Only whole, checked blobs ever get their final name.
    pub fn contains(&self, digest: &Digest) -> bool {
        self.path(digest).is_file()
    }

    /// Stores what `source` yields, if it is `expected`.
    pub fn add(&self, expected: &Digest, mut source: impl Read) -> Result<(), Error> {
        let partial = self
            .blobs
            .join(format!("{}.{}.partial", expected.hex(), std::process::id()));
        let result = (|| {
            let mut file = File::create(&partial)?;
            let mut hasher = Sha256::new();
            let mut buffer = vec![0; 1 << 20];
            loop {
                match source.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(n) => {
                        hasher.update(&buffer[..n]);
                        file.write_all(&buffer[..n])?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e.into()),
                }
            }
            let actual = Digest::finish(hasher);
            if actual != *expected {
                return Err(Error::Mismatch {
                    expected: expected.clone(),
                    actual,
                });
            }
            file.sync_all()?;
            drop(file);
            fs::rename(&partial, self.path(expected))?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&partial);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELLO: &str = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

    #[test]
    fn only_what_matches_its_digest_is_kept() {
        let root = std::env::temp_dir().join(format!("silobox-store-{}", std::process::id()));
        let store = Store::open(&root).unwrap();
        let digest: Digest = HELLO.parse().unwrap();

        let wrong = store.add(&digest, &b"other"[..]);
        assert!(matches!(wrong, Err(Error::Mismatch { .. })));
        assert!(!store.contains(&digest));
        assert_eq!(fs::read_dir(root.join("blobs")).unwrap().count(), 0);

        store.add(&digest, &b"hello"[..]).unwrap();
        assert_eq!(fs::read(store.path(&digest)).unwrap(), b"hello");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_digest_cannot_name_a_path() {
        assert!("sha256:../../x".parse::<Digest>().is_err());
        assert!(HELLO.to_uppercase().parse::<Digest>().is_err());
        assert_eq!(Digest::of(b"hello").to_string(), HELLO);
    }
}
