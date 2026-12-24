//! Runs Windows images with process isolation through the Host Compute Service.
//!
//! The call sequence and the layer format follow Microsoft's hcsshim and go-winio (MIT); no
//! code is taken from them.

mod backup;
mod compute;
mod interrupt;
mod layer;
mod network;
mod storage;
mod timing;
mod win;

pub use compute::{Console, Exit, Folder, Process, ProcessSpec, System};
pub use interrupt::{catch_interrupts, interrupted};
pub use layer::import;
pub use network::{Connection, Port, Protocol, discard_connection};
pub use storage::{Scratch, destroy_layer, discard_abandoned};
pub use timing::mark;
pub use win::{Error, create_private_dir, enable_layer_privileges, keep_console_private};
