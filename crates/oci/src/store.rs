use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{Error, Image, Manifest, Reference};

/// A sha256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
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

impl From<Digest> for String {
    fn from(digest: Digest) -> Self {
        digest.to_string()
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
    images: PathBuf,
}

impl Store {
    /// Opens the store under `root`, creating it if needed.
    pub fn open(root: &Path) -> Result<Self, Error> {
        let blobs = root.join("blobs");
        let images = root.join("images");
        fs::create_dir_all(&blobs)?;
        fs::create_dir_all(&images)?;
        Ok(Self { blobs, images })
    }

    /// Where a blob is, or would be.
    pub fn path(&self, digest: &Digest) -> PathBuf {
        self.blobs.join(digest.hex())
    }

    /// Whether the blob is here. Only whole, checked blobs ever get their final name.
    pub fn contains(&self, digest: &Digest) -> bool {
        self.path(digest).is_file()
    }

    /// The image that `reference` meant when it was last pulled or built, if all of it is still
    /// here.
    pub fn image(&self, reference: &Reference) -> Result<Option<Image>, Error> {
        match read_record(&self.image_path(reference))? {
            Some(record) => self.load(&record.manifest),
            None => Ok(None),
        }
    }

    /// The manifest of an image, exactly as it was published.
    pub fn manifest(&self, reference: &Reference) -> Result<Option<String>, Error> {
        Ok(read_record(&self.image_path(reference))?.map(|record| record.manifest))
    }

    fn load(&self, manifest: &str) -> Result<Option<Image>, Error> {
        let manifest: Manifest = serde_json::from_str(manifest)?;
        let mut blobs = std::iter::once(&manifest.config).chain(&manifest.layers);
        if !blobs.all(|b| self.contains(&b.digest)) {
            return Ok(None);
        }
        let config = serde_json::from_slice(&fs::read(self.path(&manifest.config.digest))?)?;
        Ok(Some(Image { manifest, config }))
    }

    /// Every image that is whole, by name.
    pub fn images(&self) -> Result<Vec<Stored>, Error> {
        let mut images = Vec::new();
        for entry in fs::read_dir(&self.images)? {
            let entry = entry?;
            if entry.path().extension().is_some() {
                continue;
            }
            let Some(record) = read_record(&entry.path())? else {
                continue;
            };
            if let Some(image) = self.load(&record.manifest)? {
                images.push(Stored {
                    name: record.name,
                    image,
                    since: entry.metadata()?.modified()?,
                });
            }
        }
        images.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(images)
    }

    /// Records that `reference` means the image with this `manifest`, whose blobs are here.
    pub fn remember(&self, reference: &Reference, manifest: &str) -> Result<(), Error> {
        let path = self.image_path(reference);
        let partial = path.with_extension(format!("{}.partial", std::process::id()));
        let record = Record {
            name: reference.to_string(),
            manifest: manifest.into(),
        };
        fs::write(&partial, serde_json::to_vec(&record)?)?;
        fs::rename(&partial, &path)?;
        Ok(())
    }

    /// Forgets the image, but not its blobs. Tells whether it was there.
    pub fn forget(&self, reference: &Reference) -> Result<bool, Error> {
        match fs::remove_file(self.image_path(reference)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Deletes every blob that no image uses, and what is left of broken downloads. Returns the
    /// bytes freed. Nothing may be being pulled or built.
    pub fn collect(&self) -> Result<u64, Error> {
        let mut used = HashSet::new();
        for entry in fs::read_dir(&self.images)? {
            let path = entry?.path();
            match read_record(&path)? {
                Some(record) if path.extension().is_none() => {
                    let manifest: Manifest = serde_json::from_str(&record.manifest)?;
                    used.insert(manifest.config.digest.0);
                    used.extend(manifest.layers.into_iter().map(|l| l.digest.0));
                }
                // Half written, or from a version that did not note the name.
                _ => fs::remove_file(&path)?,
            }
        }
        let mut freed = 0;
        for entry in fs::read_dir(&self.blobs)? {
            let entry = entry?;
            if !entry.file_name().to_str().is_some_and(|n| used.contains(n)) {
                freed += entry.metadata()?.len();
                fs::remove_file(entry.path())?;
            }
        }
        Ok(freed)
    }

    fn image_path(&self, reference: &Reference) -> PathBuf {
        let name = Digest::of(reference.to_string().as_bytes());
        self.images.join(name.hex())
    }

    /// Starts a blob whose contents are made here.
    pub fn create(&self) -> Result<NewBlob, Error> {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let partial = self
            .blobs
            .join(format!("new-{}-{n}.partial", std::process::id()));
        Ok(NewBlob {
            file: Some(Hashing::new(File::create(&partial)?)),
            partial,
            blobs: self.blobs.clone(),
        })
    }

    /// Stores `bytes` and returns their digest.
    pub fn put(&self, bytes: &[u8]) -> Result<Digest, Error> {
        let digest = Digest::of(bytes);
        if !self.contains(&digest) {
            self.add(&digest, bytes)?;
        }
        Ok(digest)
    }

    /// Stores what `source` yields, if it is `expected`.
    pub fn add(&self, expected: &Digest, source: impl Read) -> Result<(), Error> {
        self.fetch(expected, |_| Ok((0, source)))
    }

    /// Stores the blob `expected`. `open` is told how many bytes an earlier attempt left here,
    /// and returns where its source starts, which is that or 0, and the source. What arrives
    /// before an error is kept for the next attempt.
    pub fn fetch<R: Read>(
        &self,
        expected: &Digest,
        open: impl FnOnce(u64) -> Result<(u64, R), Error>,
    ) -> Result<(), Error> {
        let partial = self.blobs.join(format!("{}.partial", expected.hex()));
        let mut file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&partial)?;
        // Another silobox may be bringing the same one.
        file.lock()?;
        if self.contains(expected) {
            return Ok(());
        }
        let (start, mut source) = open(file.metadata()?.len())?;
        file.set_len(start)?;
        let mut hasher = Sha256::new();
        copy(&mut (&file).take(start), &mut io::sink(), &mut hasher)?;
        file.seek(SeekFrom::Start(start))?;
        copy(&mut source, &mut file, &mut hasher)?;
        let actual = Digest::finish(hasher);
        if actual != *expected {
            file.set_len(0)?;
            return Err(Error::Mismatch {
                expected: expected.clone(),
                actual,
            });
        }
        file.sync_all()?;
        fs::rename(&partial, self.path(expected))?;
        Ok(())
    }
}

/// Passes on what is written, and works out its digest.
pub struct Hashing<W> {
    to: W,
    hasher: Sha256,
    size: u64,
}

impl<W: Write> Hashing<W> {
    /// Writes to `to`.
    pub fn new(to: W) -> Self {
        Self {
            to,
            hasher: Sha256::new(),
            size: 0,
        }
    }

    /// Where it wrote, and the digest and the size of all of it.
    pub fn finish(self) -> (W, Digest, u64) {
        (self.to, Digest::finish(self.hasher), self.size)
    }
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.to.write(bytes)?;
        self.hasher.update(&bytes[..n]);
        self.size += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.to.flush()
    }
}

/// A blob being made here, whose digest is known at the end. It goes away if it is not
/// finished.
pub struct NewBlob {
    file: Option<Hashing<File>>,
    partial: PathBuf,
    blobs: PathBuf,
}

impl NewBlob {
    /// Puts it in the store and returns its digest and size.
    pub fn finish(mut self) -> Result<(Digest, u64), Error> {
        let Some(file) = self.file.take() else {
            return Err(io::Error::other("a blob finished twice").into());
        };
        let (file, digest, size) = file.finish();
        file.sync_all()?;
        drop(file);
        fs::rename(&self.partial, self.blobs.join(digest.hex()))?;
        Ok((digest, size))
    }
}

impl Write for NewBlob {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match &mut self.file {
            Some(file) => file.write(bytes),
            None => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for NewBlob {
    fn drop(&mut self) {
        drop(self.file.take());
        // Not there if it was finished.
        let _ = fs::remove_file(&self.partial);
    }
}

/// An image with its name.
#[derive(Debug, Clone)]
pub struct Stored {
    /// What it was pulled or built as.
    pub name: String,
    /// The image.
    pub image: Image,
    /// When it was pulled or built.
    pub since: std::time::SystemTime,
}

#[derive(Serialize, Deserialize)]
struct Record {
    name: String,
    /// As it came, because its digest depends on every byte.
    manifest: String,
}

/// `None` if it is not there, or was written by a version that did not note the name.
fn read_record(path: &Path) -> Result<Option<Record>, Error> {
    match fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes).ok()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn copy(from: &mut impl Read, to: &mut impl Write, hasher: &mut Sha256) -> io::Result<()> {
    let mut buffer = vec![0; 1 << 20];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                hasher.update(&buffer[..n]);
                to.write_all(&buffer[..n])?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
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
        assert_eq!(store.collect().unwrap(), 0);
        assert_eq!(fs::read_dir(root.join("blobs")).unwrap().count(), 0);

        store.add(&digest, &b"hello"[..]).unwrap();
        assert_eq!(fs::read(store.path(&digest)).unwrap(), b"hello");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_image_is_found_only_while_it_is_whole() {
        let root = std::env::temp_dir().join(format!("silobox-images-{}", std::process::id()));
        let store = Store::open(&root).unwrap();
        let reference: Reference = "nanoserver:x".parse().unwrap();
        assert!(store.image(&reference).unwrap().is_none());

        let config = br#"{"os":"windows"}"#;
        let digest = Digest::of(config);
        let manifest = format!(
            r#"{{"config":{{"mediaType":"c","digest":"{digest}","size":16}},"layers":[]}}"#
        );
        store.remember(&reference, &manifest).unwrap();
        assert!(store.image(&reference).unwrap().is_none());
        store.add(&digest, &config[..]).unwrap();
        let image = store.image(&reference).unwrap().unwrap();
        assert_eq!(image.config.os, "windows");
        assert!(
            store
                .image(&"nanoserver:y".parse().unwrap())
                .unwrap()
                .is_none()
        );
        assert_eq!(store.images().unwrap()[0].name, reference.to_string());
        assert_eq!(store.collect().unwrap(), 0);
        assert!(store.forget(&reference).unwrap() && !store.forget(&reference).unwrap());
        assert_eq!(store.collect().unwrap(), config.len() as u64);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_broken_download_goes_on_where_it_was() {
        struct Broken(&'static [u8]);
        impl Read for Broken {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                match self.0.read(buffer)? {
                    0 => Err(io::Error::other("cut")),
                    n => Ok(n),
                }
            }
        }
        let root = std::env::temp_dir().join(format!("silobox-resume-{}", std::process::id()));
        let store = Store::open(&root).unwrap();
        let digest: Digest = HELLO.parse().unwrap();
        assert!(store.fetch(&digest, |_| Ok((0, Broken(b"hel")))).is_err());
        store
            .fetch(&digest, |have| {
                assert_eq!(have, 3);
                Ok((3, &b"lo"[..]))
            })
            .unwrap();
        assert_eq!(fs::read(store.path(&digest)).unwrap(), b"hello");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_new_blob_gets_its_name_at_the_end() {
        let root = std::env::temp_dir().join(format!("silobox-new-{}", std::process::id()));
        let store = Store::open(&root).unwrap();
        drop(store.create().unwrap());
        assert_eq!(fs::read_dir(root.join("blobs")).unwrap().count(), 0);
        let mut blob = store.create().unwrap();
        blob.write_all(b"hello").unwrap();
        let (digest, size) = blob.finish().unwrap();
        assert_eq!((digest.to_string().as_str(), size), (HELLO, 5));
        assert_eq!(store.put(b"hello").unwrap(), digest);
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
