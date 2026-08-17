//! Helpers around `mount(2)`. Ported from oniux's `src/mount.rs`.

use std::path::Path;

use nix::mount::{self, MsFlags};
use tracing::debug;

/// Initialize a freshly created mount namespace by making `/` recursively
/// private, so mounts we perform do not propagate to other namespaces.
pub fn init_namespace() -> Result<(), nix::errno::Errno> {
    mount::mount(
        Some(""),
        "/",
        Some(""),
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        Some(""),
    )?;
    debug!("mounted `/` with `MS_REC | MS_PRIVATE`");
    Ok(())
}

/// Mount a fresh `procfs` at `path` (needed after entering a PID namespace).
pub fn procfs(path: &Path) -> Result<(), nix::errno::Errno> {
    mount::mount(Some("proc"), path, Some("proc"), MsFlags::empty(), Some(""))?;
    debug!("mounted procfs at {path:?}");
    Ok(())
}

/// Mount a private `tmpfs` at `path` with an explicit root mode.
pub fn tmpfs(path: &Path, mode: u32) -> Result<(), nix::errno::Errno> {
    let options = format!("mode={mode:o}");
    mount::mount(
        Some("tmpfs"),
        path,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some(options.as_str()),
    )?;
    debug!("mounted tmpfs at {path:?} (mode {mode:o})");
    Ok(())
}

/// Create a `MS_BIND` mount from `src` over `dst`.
pub fn bind(src: &Path, dst: &Path) -> Result<(), nix::errno::Errno> {
    mount::mount(Some(src), dst, Some(""), MsFlags::MS_BIND, Some(""))?;
    debug!("bind-mounted {src:?} -> {dst:?}");
    Ok(())
}
