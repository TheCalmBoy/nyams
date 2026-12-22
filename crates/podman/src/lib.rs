//! NYAMS Podman subprocess management. See [`podman`] — the whole
//! implementation is that single module, so it can also be copied into
//! another crate as `podman.rs` unchanged.

pub mod podman;

pub use podman::*;
