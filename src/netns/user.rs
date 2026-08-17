//! Helpers for `user_namespaces(7)`.
//!
//! All functions require a working procfs mount at `/proc` and may only be
//! called once per user namespace. Ported from oniux's `src/user.rs`.
#![allow(clippy::unused_io_amount)]
use std::{
    fs::File,
    io::{self, Write},
};

use nix::unistd::{Gid, Uid};
use tracing::debug;

/// Perform a 1-to-1 mapping of an inner [`Uid`] onto an outer [`Uid`].
pub fn uid_map(inner: Uid, outer: Uid) -> Result<(), io::Error> {
    let mut f = File::create("/proc/self/uid_map")?;
    f.write(format!("\t{inner}\t{outer}\t1\n").as_bytes())?;
    debug!("mapped UID {inner} to {outer}");
    Ok(())
}

/// Perform a 1-to-1 mapping of an inner [`Gid`] onto an outer [`Gid`].
pub fn gid_map(inner: Gid, outer: Gid) -> Result<(), io::Error> {
    let mut f = File::create("/proc/self/gid_map")?;
    f.write(format!("\t{inner}\t{outer}\t1\n").as_bytes())?;
    debug!("mapped GID {inner} to {outer}");
    Ok(())
}

/// Allow or deny the `setgroups(2)` syscall in the current user namespace.
///
/// Must be denied before writing `gid_map` in an unprivileged user namespace.
pub fn setgroups(allow: bool) -> Result<(), io::Error> {
    let value: &[u8] = if allow { b"allow\n" } else { b"deny\n" };
    let mut f = File::create("/proc/self/setgroups")?;
    f.write(value)?;
    debug!("setgroups {allow}");
    Ok(())
}
