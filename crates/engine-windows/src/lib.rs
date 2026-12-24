//! Runs Windows images with process isolation through the Host Compute Service.
//!
//! The call sequence and the layer format follow Microsoft's hcsshim and go-winio (MIT); no
//! code is taken from them.

mod backup;
mod compute;
mod layer;
mod storage;
mod win;

pub use compute::{Console, Exit, Process, ProcessSpec, System};
pub use layer::import_base_layer;
pub use storage::{Scratch, destroy_layer};
pub use win::{Error, create_private_dir, enable_layer_privileges};
