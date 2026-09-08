//! Namespace handles pinned by the host-side daemon, not reopened through the
//! nondumpable holder. All reopened descriptors are type/identity checked before
//! any setns call and are closed before command execution.

use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;

use anyhow::{bail, Context, Result};
use nix::libc;

pub const COUNT: usize = 6;
pub const USER: usize = 0;
pub const NET: usize = 1;
pub const MNT: usize = 2;
pub const PID: usize = 3;
pub const IPC: usize = 4;
pub const UTS: usize = 5;
const NAMES: [&str; COUNT] = ["user", "net", "mnt", "pid", "ipc", "uts"];
const TYPES: [i32; COUNT] = [
    libc::CLONE_NEWUSER,
    libc::CLONE_NEWNET,
    libc::CLONE_NEWNS,
    libc::CLONE_NEWPID,
    libc::CLONE_NEWIPC,
    libc::CLONE_NEWUTS,
];
// _IO(0xb7, 0x3), from Linux uapi/linux/nsfs.h.
const NS_GET_NSTYPE: libc::c_ulong = 0xb703;

#[derive(Debug, Clone)]
pub struct Records {
    pub fds: [i32; COUNT],
    pub inodes: [u64; COUNT],
}

pub struct Handles {
    pub files: [File; COUNT],
}

impl Handles {
    pub fn capture() -> Result<Self> {
        let files = NAMES
            .iter()
            .map(|name| {
                File::open(format!("/proc/self/ns/{name}"))
                    .with_context(|| format!("pinning {name} namespace"))
            })
            .collect::<Result<Vec<_>>>()?;
        Self::from_files(files)
    }

    pub fn from_received(fds: Vec<OwnedFd>) -> Result<Self> {
        Self::from_files(fds.into_iter().map(File::from).collect())
    }

    fn from_files(files: Vec<File>) -> Result<Self> {
        let files: [File; COUNT] = files
            .try_into()
            .map_err(|_| anyhow::anyhow!("incomplete namespace descriptor set"))?;
        for (index, file) in files.iter().enumerate() {
            let actual = unsafe { libc::ioctl(file.as_raw_fd(), NS_GET_NSTYPE) };
            if actual != TYPES[index] {
                bail!("invalid {} namespace descriptor", NAMES[index]);
            }
        }
        Ok(Self { files })
    }

    pub fn raw_fds(&self) -> [i32; COUNT] {
        std::array::from_fn(|index| self.files[index].as_raw_fd())
    }

    pub fn records(&self) -> Result<Records> {
        let mut inodes = [0; COUNT];
        for (index, file) in self.files.iter().enumerate() {
            inodes[index] = file.metadata().context("stat pinned namespace")?.ino();
        }
        Ok(Records {
            fds: self.raw_fds(),
            inodes,
        })
    }

    /// Caller verifies daemon identity before this operation and rechecks its
    /// original pidfd afterwards, closing the pathname/PID-reuse race.
    pub fn reopen(daemon_pid: i32, records: &Records) -> Result<Self> {
        if daemon_pid <= 0 || records.fds.iter().any(|fd| *fd < 3) || records.inodes.contains(&0) {
            bail!("invalid pinned namespace records");
        }
        let files = records
            .fds
            .iter()
            .map(|fd| {
                File::open(format!("/proc/{daemon_pid}/fd/{fd}"))
                    .context("opening daemon-pinned namespace")
            })
            .collect::<Result<Vec<_>>>()?;
        let handles = Self::from_files(files)?;
        if handles.records()?.inodes != records.inodes {
            bail!("pinned namespace identity changed; recreate the session");
        }
        Ok(handles)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_handles_roundtrip_without_holder_access() {
        let handles = Handles::capture().expect("capture own namespaces");
        let records = handles.records().expect("record namespace identities");
        let reopened = Handles::reopen(std::process::id() as i32, &records)
            .expect("reopen own pinned handles");
        assert_eq!(
            reopened.records().expect("reopened identities").inodes,
            records.inodes
        );
    }

    #[test]
    fn wrong_descriptor_type_is_rejected() {
        let files: Vec<File> = (0..COUNT)
            .map(|_| File::open("/dev/null").expect("open null"))
            .collect();
        assert!(Handles::from_files(files).is_err());
    }

    #[test]
    fn changed_namespace_record_is_rejected() {
        let handles = Handles::capture().expect("capture own namespaces");
        let mut records = handles.records().expect("namespace identities");
        records.inodes[NET] ^= 1;
        assert!(Handles::reopen(std::process::id() as i32, &records).is_err());
    }
}
