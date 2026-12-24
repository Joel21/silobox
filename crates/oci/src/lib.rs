//! Container images: references, registries and the local blob store.

mod reference;
mod registry;
mod store;

pub use reference::Reference;
pub use registry::{Platform, Registry};
pub use store::{Digest, Store};

use serde::Deserialize;

/// What can go wrong with an image.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The text is not an image reference.
    #[error("invalid image reference: {0}")]
    Reference(String),
    /// The text is not a sha256 digest.
    #[error("invalid digest: {0}")]
    Digest(String),
    /// The registry could not be reached or refused.
    #[error("registry: {0}")]
    Http(#[from] Box<ureq::Error>),
    /// The registry answered something unexpected.
    #[error("registry: {0}")]
    Protocol(String),
    /// What arrived is not what was asked for.
    #[error("{expected} arrived as {actual}")]
    Mismatch {
        /// The digest asked for.
        expected: Digest,
        /// The digest of the bytes received.
        actual: Digest,
    },
    /// The image exists, but not for this platform.
    #[error("the image has no variant for {0}")]
    Platform(String),
    /// Reading or writing the store failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// A document from the registry is not valid.
    #[error("invalid image document: {0}")]
    Json(#[from] serde_json::Error),
}

/// A pointer to a blob.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Descriptor {
    /// Kind of document or layer.
    pub media_type: String,
    /// Digest of its bytes.
    pub digest: Digest,
    /// Size in bytes.
    pub size: u64,
}

/// An image for one platform.
#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    /// Where its configuration is.
    pub config: Descriptor,
    /// Its layers, from the base up.
    pub layers: Vec<Descriptor>,
}

/// The parts of an image configuration silobox uses.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ImageConfig {
    /// `windows` or `linux`.
    #[serde(default)]
    pub os: String,
    /// How to run it.
    #[serde(default)]
    pub config: RunConfig,
}

/// Defaults for the containers of an image.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct RunConfig {
    /// User the process runs as.
    pub user: String,
    /// `NAME=value` pairs.
    pub env: Option<Vec<String>>,
    /// Program that always runs.
    pub entrypoint: Option<Vec<String>>,
    /// Default arguments, or the program if there is no entrypoint.
    pub cmd: Option<Vec<String>>,
    /// Directory the process starts in.
    pub working_dir: String,
}

/// An image whose blobs are all in the store.
#[derive(Debug, Clone)]
pub struct Image {
    /// Its layers.
    pub manifest: Manifest,
    /// Its configuration.
    pub config: ImageConfig,
}
