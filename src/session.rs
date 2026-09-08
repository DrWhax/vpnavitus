//! Persistent-tunnel session state and process identity.
//!
//! State files are metadata, not process handles. Every reader validates the
//! runtime directory and state file, and every action on a recorded PID first
//! opens a pidfd and verifies immutable process identity fields.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use nix::libc;
use nix::sys::signal::Signal;
use nix::unistd::Uid;

use crate::netns::handles;

#[derive(Debug, Clone)]
pub struct State {
    pub holder_pid: i32,
    pub holder_start_time: u64,
    pub daemon_pid: i32,
    pub daemon_start_time: u64,
    /// Inode of the holder's network namespace, recorded at `up` time.
    pub netns_id: u64,
    /// New-format sessions pin namespace descriptors in the daemon. Legacy
    /// records remain readable for safe teardown, but are never accepted by exec.
    pub namespaces: Option<handles::Records>,
    /// Whether this session deliberately exposes host pathname UNIX sockets.
    pub share_host_sockets: bool,
    pub share_ipc: bool,
    pub endpoint: String,
}

impl State {
    pub fn holder_netns_check(&self) -> Option<u64> {
        // Nondumpable holders deny /proc/<holder>/ns traversal. Their immutable
        // process identity is checked with start time + pidfd; exec separately
        // verifies every daemon-pinned namespace's type and recorded inode.
        self.namespaces.is_none().then_some(self.netns_id)
    }
}

/// A stable handle to one verified process.
pub struct ProcessHandle {
    pidfd: OwnedFd,
}

/// Exclusive per-session lifecycle lock. Closing the file releases the lock.
pub struct SessionLock {
    _file: File,
}

impl ProcessHandle {
    pub fn ensure_running(&self) -> Result<()> {
        if pidfd_has_exited(&self.pidfd)? {
            bail!("verified process exited during namespace acquisition");
        }
        Ok(())
    }

    pub fn send_signal(&self, signal: Signal) -> Result<()> {
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.pidfd.as_raw_fd(),
                signal as i32,
                std::ptr::null::<libc::siginfo_t>(),
                0u32,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("sending {signal:?} through pidfd"));
        }
        Ok(())
    }
}

/// Inode of `/proc/<pid>/ns/net`, the stable identity of a network namespace.
pub fn netns_id_of(pid: i32) -> Result<u64> {
    let meta = fs::metadata(format!("/proc/{pid}/ns/net"))
        .with_context(|| format!("reading namespace identity of pid {pid}"))?;
    Ok(meta.ino())
}

/// Kernel start-time tick from field 22 of `/proc/<pid>/stat`.
pub fn process_start_time(pid: i32) -> Result<u64> {
    if pid <= 0 {
        bail!("invalid process id {pid}");
    }
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))
        .with_context(|| format!("reading start time of pid {pid}"))?;
    // The command name may contain spaces and parentheses. The final `) ` ends
    // field 2; starttime is field 22, index 19 in the remaining fields.
    let (_, fields) = stat
        .rsplit_once(") ")
        .ok_or_else(|| anyhow!("malformed /proc/{pid}/stat"))?;
    fields
        .split_whitespace()
        .nth(19)
        .ok_or_else(|| anyhow!("/proc/{pid}/stat has no starttime"))?
        .parse()
        .with_context(|| format!("parsing start time of pid {pid}"))
}

fn pidfd_has_exited(pidfd: &OwnedFd) -> Result<bool> {
    let mut pollfd = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pollfd, 1, 0) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error()).context("polling pidfd");
    }
    Ok(rc > 0)
}

fn caused_by_not_found(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
    })
}

/// Open a stable process handle and classify a missing/reused identity as stale.
/// Operational failures remain errors so callers never erase state on uncertainty.
pub fn try_open_verified_process(
    pid: i32,
    expected_start_time: u64,
    expected_netns: Option<u64>,
) -> Result<Option<ProcessHandle>> {
    if pid <= 0 || expected_start_time == 0 {
        return Ok(None);
    }
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
    if raw < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            return Ok(None);
        }
        return Err(error).with_context(|| format!("opening pidfd for pid {pid}"));
    }
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    if pidfd_has_exited(&pidfd)? {
        return Ok(None);
    }

    let start = match process_start_time(pid) {
        Ok(value) => value,
        Err(error) if caused_by_not_found(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    if start != expected_start_time {
        return Ok(None);
    }
    if let Some(expected) = expected_netns {
        let actual = match netns_id_of(pid) {
            Ok(value) => value,
            Err(error) if caused_by_not_found(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        if actual != expected {
            return Ok(None);
        }
    }
    let final_start = match process_start_time(pid) {
        Ok(value) => value,
        Err(error) if caused_by_not_found(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    if final_start != expected_start_time || pidfd_has_exited(&pidfd)? {
        return Ok(None);
    }
    Ok(Some(ProcessHandle { pidfd }))
}

/// Open a stable process handle, rejecting a missing or reused identity.
pub fn open_verified_process(
    pid: i32,
    expected_start_time: u64,
    expected_netns: Option<u64>,
) -> Result<ProcessHandle> {
    try_open_verified_process(pid, expected_start_time, expected_netns)?
        .ok_or_else(|| anyhow!("recorded process {pid} is missing or has a stale identity"))
}

pub fn process_matches(pid: i32, start_time: u64, netns: Option<u64>) -> bool {
    matches!(
        try_open_verified_process(pid, start_time, netns),
        Ok(Some(_))
    )
}

/// Root directory holding all sessions, e.g. `$XDG_RUNTIME_DIR/vpnavitus`.
pub fn runtime_root() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(dir).join("vpnavitus");
    }
    let uid = Uid::current().as_raw();
    let run_user = PathBuf::from(format!("/run/user/{uid}"));
    if run_user.is_dir() {
        run_user.join("vpnavitus")
    } else {
        PathBuf::from(format!("/tmp/vpnavitus-{uid}"))
    }
}

fn session_dir(name: &str) -> PathBuf {
    runtime_root().join(name)
}

/// Reject names that could escape the runtime directory.
pub fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        || name.starts_with('.')
    {
        bail!("invalid session name `{name}` (use letters, digits, `-`, `_`, `.`)");
    }
    Ok(())
}

fn validate_private_dir(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if !meta.file_type().is_dir() {
        bail!("{} is not a directory", path.display());
    }
    if meta.uid() != Uid::current().as_raw() {
        bail!(
            "{} is owned by uid {}, not by you — refusing session state",
            path.display(),
            meta.uid()
        );
    }
    if meta.mode() & 0o077 != 0 {
        bail!(
            "{} has unsafe mode {:o}; expected no group/other access",
            path.display(),
            meta.mode() & 0o777
        );
    }
    Ok(())
}

fn set_private(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if !meta.file_type().is_dir() {
        bail!("{} is not a directory", path.display());
    }
    if meta.uid() != Uid::current().as_raw() {
        bail!(
            "{} is owned by uid {}, not by you — refusing session state",
            path.display(),
            meta.uid()
        );
    }
    let mut permissions = meta.permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(path, permissions)
        .with_context(|| format!("restricting permissions on {}", path.display()))?;
    validate_private_dir(path)
}

/// Create (or ensure) the runtime root with private permissions.
pub fn ensure_root() -> Result<PathBuf> {
    let root = runtime_root();
    fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;
    set_private(&root)?;
    Ok(root)
}

pub fn lock_session(name: &str) -> Result<SessionLock> {
    validate_name(name)?;
    let root = ensure_root()?;
    let locks = root.join(".locks");
    fs::create_dir_all(&locks).with_context(|| format!("creating {}", locks.display()))?;
    set_private(&locks)?;
    let path = locks.join(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&path)
        .with_context(|| format!("opening lifecycle lock for `{name}`"))?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file()
        || meta.uid() != Uid::current().as_raw()
        || meta.mode() & 0o077 != 0
    {
        bail!("session `{name}` has an unsafe lifecycle lock");
    }
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            bail!("another lifecycle operation is active for tunnel `{name}`");
        }
        return Err(error).with_context(|| format!("locking tunnel `{name}`"));
    }
    Ok(SessionLock { _file: file })
}

/// Create (or ensure) the session directory with private permissions.
pub fn ensure_dir(name: &str) -> Result<PathBuf> {
    validate_name(name)?;
    ensure_root()?;
    let dir = session_dir(name);
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    set_private(&dir)?;
    Ok(dir)
}

fn existing_session_dir(name: &str) -> Result<PathBuf> {
    validate_name(name)?;
    let root = runtime_root();
    validate_private_dir(&root)?;
    let dir = session_dir(name);
    validate_private_dir(&dir)?;
    Ok(dir)
}

pub fn write_state(name: &str, state: &State) -> Result<()> {
    if state.endpoint.contains(['\n', '\r']) {
        bail!("endpoint contains a line break");
    }
    let namespaces = state
        .namespaces
        .as_ref()
        .ok_or_else(|| anyhow!("cannot publish a session without pinned namespaces"))?;
    let dir = ensure_dir(name)?;
    let mut body = format!(
        "holder_pid={}\nholder_start_time={}\ndaemon_pid={}\ndaemon_start_time={}\nnetns_id={}\nshare_host_sockets={}\nendpoint={}\n",
        state.holder_pid,
        state.holder_start_time,
        state.daemon_pid,
        state.daemon_start_time,
        state.netns_id,
        u8::from(state.share_host_sockets),
        state.endpoint,
    );
    let fds = namespaces
        .fds
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let inodes = namespaces
        .inodes
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    body.push_str(&format!(
        "format_version=2\nshare_ipc={}\nnamespace_fds={fds}\nnamespace_inodes={inodes}\n",
        u8::from(state.share_ipc),
    ));
    let temp = dir.join(format!("state.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&temp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&temp)
        .with_context(|| format!("creating state for `{name}`"))?;
    file.write_all(body.as_bytes())?;
    file.sync_all()?;
    fs::rename(&temp, dir.join("state"))
        .with_context(|| format!("publishing state for `{name}`"))?;
    File::open(&dir)
        .and_then(|directory| directory.sync_all())
        .with_context(|| format!("syncing state directory for `{name}`"))?;
    Ok(())
}

fn open_state_file(name: &str) -> Result<File> {
    let dir = existing_session_dir(name)?;
    let path = dir.join("state");
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|_| anyhow!("no such tunnel `{name}` (is it up?)"))?;
    let meta = file.metadata().context("stat session state")?;
    if !meta.file_type().is_file()
        || meta.uid() != Uid::current().as_raw()
        || meta.mode() & 0o077 != 0
    {
        bail!("session `{name}` has unsafe state-file ownership or permissions");
    }
    Ok(file)
}

pub fn read_state(name: &str) -> Result<State> {
    use std::io::Read;

    let mut text = String::new();
    open_state_file(name)?.read_to_string(&mut text)?;
    parse_state(name, &text)
}

fn parse_values<T: std::str::FromStr>(value: &str, field: &str) -> Result<[T; handles::COUNT]> {
    let values = value
        .split(',')
        .map(|part| part.parse().map_err(|_| anyhow!("invalid {field}")))
        .collect::<Result<Vec<_>>>()?;
    values.try_into().map_err(|_| anyhow!("incomplete {field}"))
}

fn parse_state(name: &str, text: &str) -> Result<State> {
    let mut format_version = 0;
    let mut namespace_fds = None;
    let mut namespace_inodes = None;
    let mut share_ipc = None;
    let mut holder_pid = 0;
    let mut holder_start_time = 0;
    let mut daemon_pid = 0;
    let mut daemon_start_time = 0;
    let mut netns_id = 0;
    let mut share_host_sockets = None;
    let mut endpoint = String::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once('=') {
            match key {
                "format_version" => {
                    format_version = value
                        .parse::<u32>()
                        .context("invalid state format version")?
                }
                "namespace_fds" => namespace_fds = Some(parse_values::<i32>(value, key)?),
                "namespace_inodes" => namespace_inodes = Some(parse_values::<u64>(value, key)?),
                "share_ipc" => {
                    share_ipc = match value {
                        "0" => Some(false),
                        "1" => Some(true),
                        _ => bail!("invalid share_ipc policy"),
                    }
                }
                "holder_pid" => holder_pid = value.parse().unwrap_or(0),
                "holder_start_time" => holder_start_time = value.parse().unwrap_or(0),
                "daemon_pid" => daemon_pid = value.parse().unwrap_or(0),
                "daemon_start_time" => daemon_start_time = value.parse().unwrap_or(0),
                "netns_id" => netns_id = value.parse().unwrap_or(0),
                "share_host_sockets" => {
                    share_host_sockets = match value {
                        "0" => Some(false),
                        "1" => Some(true),
                        _ => None,
                    }
                }
                "endpoint" => endpoint = value.to_string(),
                _ => {}
            }
        }
    }
    if holder_pid <= 0
        || holder_start_time == 0
        || daemon_pid <= 0
        || daemon_start_time == 0
        || netns_id == 0
        || share_host_sockets.is_none()
        || endpoint.is_empty()
    {
        bail!(
            "session `{name}` state is incomplete or predates the hardened format; remove and recreate it"
        );
    }
    let namespaces = match format_version {
        0 if namespace_fds.is_none() && namespace_inodes.is_none() && share_ipc.is_none() => None,
        2 => {
            let fds =
                namespace_fds.ok_or_else(|| anyhow!("missing pinned namespace descriptors"))?;
            let inodes =
                namespace_inodes.ok_or_else(|| anyhow!("missing pinned namespace identities"))?;
            if fds.iter().any(|fd| *fd < 3)
                || inodes.contains(&0)
                || inodes[handles::NET] != netns_id
                || share_ipc.is_none()
            {
                bail!("invalid pinned namespace state");
            }
            Some(handles::Records { fds, inodes })
        }
        _ => bail!("unsupported or incomplete session state format; recreate the session"),
    };
    Ok(State {
        holder_pid,
        holder_start_time,
        daemon_pid,
        daemon_start_time,
        netns_id,
        namespaces,
        share_host_sockets: share_host_sockets.unwrap_or(false),
        share_ipc: share_ipc.unwrap_or(false),
        endpoint,
    })
}

pub fn session_exists(name: &str) -> Result<bool> {
    validate_name(name)?;
    let root = runtime_root();
    match fs::symlink_metadata(&root) {
        Ok(_) => validate_private_dir(&root)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("stat {}", root.display())),
    }
    let dir = session_dir(name);
    match fs::symlink_metadata(&dir) {
        Ok(_) => {
            validate_private_dir(&dir)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("stat {}", dir.display())),
    }
}

pub fn remove_session(name: &str) -> Result<()> {
    validate_name(name)?;
    let root = runtime_root();
    match fs::symlink_metadata(&root) {
        Ok(_) => validate_private_dir(&root)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("stat {}", root.display())),
    }
    let dir = session_dir(name);
    match fs::symlink_metadata(&dir) {
        Ok(_) => validate_private_dir(&dir)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("stat {}", dir.display())),
    }
    fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))
}

/// Remove state only if it still names this daemon incarnation.
pub fn remove_session_if_matches(name: &str, daemon_pid: i32, daemon_start_time: u64) {
    let Ok(_lock) = lock_session(name) else {
        return;
    };
    if let Ok(state) = read_state(name) {
        if state.daemon_pid == daemon_pid && state.daemon_start_time == daemon_start_time {
            let _ = remove_session(name);
        }
    }
}

pub fn list_sessions() -> Result<Vec<(String, State)>> {
    let root = runtime_root();
    match fs::symlink_metadata(&root) {
        Ok(_) => validate_private_dir(&root)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("stat {}", root.display())),
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&root).with_context(|| format!("reading {}", root.display()))? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str().map(str::to_owned) {
            if name.starts_with('.') {
                continue;
            }
            validate_name(&name)?;
            out.push((name.clone(), read_state(&name)?));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEGACY: &str = "holder_pid=10\nholder_start_time=1\ndaemon_pid=11\ndaemon_start_time=2\nnetns_id=22\nshare_host_sockets=0\nendpoint=127.0.0.1:51820\n";
    const PINNED: &str = "format_version=2\nshare_ipc=0\nnamespace_fds=3,4,5,6,7,8\nnamespace_inodes=11,22,33,44,55,66\n";

    #[test]
    fn legacy_state_is_identifiable_for_teardown_only() {
        let state = parse_state("test", LEGACY).expect("legacy identity record");
        assert!(state.namespaces.is_none());
        assert_eq!(state.holder_netns_check(), Some(22));
    }

    #[test]
    fn pinned_state_has_complete_namespace_identities() {
        let state = parse_state("test", &format!("{LEGACY}{PINNED}")).expect("pinned state");
        assert_eq!(
            state.namespaces.as_ref().expect("handles").inodes[handles::NET],
            22
        );
        assert_eq!(state.holder_netns_check(), None);
        assert!(!state.share_ipc);
    }

    #[test]
    fn incomplete_or_inconsistent_pinned_state_is_rejected() {
        assert!(parse_state("test", &format!("{LEGACY}format_version=2\n")).is_err());
        assert!(parse_state(
            "test",
            &format!("{LEGACY}{PINNED}").replace("11,22,33", "11,99,33")
        )
        .is_err());
        assert!(parse_state(
            "test",
            &format!("{LEGACY}{PINNED}").replace("3,4,5,6,7,8", "3,4")
        )
        .is_err());
        assert!(parse_state(
            "test",
            &format!("{LEGACY}{PINNED}").replace("format_version=2", "format_version=3")
        )
        .is_err());
    }
}
