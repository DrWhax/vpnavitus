//! Linux namespace isolation primitives.
//!
//! These modules run inside the cloned child (see [`crate`] `isolation`) to build
//! a network namespace whose only egress is a TUN device, plus the mount and user
//! namespace scaffolding that makes it work rootlessly.

pub mod handles;
pub mod mount;
pub mod netlink;
pub mod tun;
pub mod user;
