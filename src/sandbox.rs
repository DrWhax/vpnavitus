//! Final restrictions applied immediately before launching an untrusted command.
//!
//! Network namespaces isolate IP and abstract AF_UNIX sockets, but not pathname
//! AF_UNIX sockets on a shared filesystem.  Strict mode therefore denies creation
//! of host-capable socket families and io_uring socket bypasses. The compatibility
//! opt-in deliberately skips only that part of the filter; nested user namespaces
//! remain blocked.

use std::fs::OpenOptions;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::process::Command;

use anyhow::{anyhow, bail, Context, Result};
use nix::libc;

const SECCOMP_DATA_NR: u32 = 0;
const SECCOMP_DATA_ARCH: u32 = 4;
const SECCOMP_DATA_ARGS: u32 = 16;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_ALU_AND_K: u16 = 0x54;
const BPF_RET_K: u16 = 0x06;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_NATIVE: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_NATIVE: u32 = 0xc000_00b7;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("vpnavitus seccomp policy currently supports x86_64 and aarch64 Linux");

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

fn errno_action(errno: i32) -> u32 {
    SECCOMP_RET_ERRNO | (errno as u32 & 0xffff)
}

fn push_deny_syscall(filters: &mut Vec<libc::sock_filter>, syscall: libc::c_long, errno: i32) {
    filters.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR));
    filters.push(jump(BPF_JMP_JEQ_K, syscall as u32, 0, 1));
    filters.push(stmt(BPF_RET_K, errno_action(errno)));
}

fn push_socket_family_allowlist(filters: &mut Vec<libc::sock_filter>) {
    filters.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR));
    filters.push(jump(BPF_JMP_JEQ_K, libc::SYS_socket as u32, 0, 6));
    filters.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS));
    // IP sockets remain confined by the network namespace. NETLINK is scoped to
    // the child's namespaces and required by tools such as `ip`. AF_ALG is a
    // local kernel-crypto API with no egress path.
    filters.push(jump(BPF_JMP_JEQ_K, libc::AF_INET as u32, 4, 0));
    filters.push(jump(BPF_JMP_JEQ_K, libc::AF_INET6 as u32, 3, 0));
    filters.push(jump(BPF_JMP_JEQ_K, libc::AF_NETLINK as u32, 2, 0));
    filters.push(jump(BPF_JMP_JEQ_K, libc::AF_ALG as u32, 1, 0));
    filters.push(stmt(BPF_RET_K, errno_action(libc::EACCES)));
}

fn push_deny_arg_mask(
    filters: &mut Vec<libc::sock_filter>,
    syscall: libc::c_long,
    arg: u32,
    mask: u32,
    errno: i32,
) {
    filters.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR));
    filters.push(jump(BPF_JMP_JEQ_K, syscall as u32, 0, 4));
    filters.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARGS + arg * 8));
    filters.push(stmt(BPF_ALU_AND_K, mask));
    filters.push(jump(BPF_JMP_JEQ_K, 0, 1, 0));
    filters.push(stmt(BPF_RET_K, errno_action(errno)));
}

/// A working directory's identity, without retaining a directory descriptor.
/// Reopen it in the completed mount view rather than carrying a cwd underneath
/// a security-defining overmount into the command.
pub struct WorkingDirectory {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl WorkingDirectory {
    pub fn capture() -> Result<Self> {
        let path = std::env::current_dir().context("resolving command working directory")?;
        let metadata = std::fs::metadata(".").context("stat command working directory")?;
        Ok(Self {
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    pub fn restore(&self) -> Result<()> {
        // Discard the old cwd even if reopening or validation fails. O_PATH
        // permits searchable directories that do not grant directory read access.
        std::env::set_current_dir("/").context("discarding inherited working directory")?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(&self.path)
            .with_context(|| format!("reopening working directory {}", self.path.display()))?;
        let metadata = directory
            .metadata()
            .context("stat reopened working directory")?;
        if metadata.dev() != self.device || metadata.ino() != self.inode {
            bail!(
                "working directory {} was masked or replaced; launch from an unmasked directory",
                self.path.display()
            );
        }
        // Use the validated descriptor so a pathname change between validation
        // and chdir cannot redirect the command. It is closed on return.
        if unsafe { libc::fchdir(directory.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error()).context("entering validated working directory");
        }
        Ok(())
    }
}

/// Protect the namespace init's memory from capability-less jailed peers.
/// Rootless management uses namespace descriptors pinned in the daemon, not
/// the holder's now-inaccessible procfs links. Do not grant jailed peers tracing
/// capabilities to compensate for nondumpability.
pub fn protect_process_memory() -> Result<()> {
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error()).context("making namespace init nondumpable");
    }
    Ok(())
}

/// Remove environment variables that name common host IPC endpoints.
pub fn sanitize_command_environment(command: &mut Command, share_host_sockets: bool) {
    if share_host_sockets {
        return;
    }
    for key in [
        "DBUS_SESSION_BUS_ADDRESS",
        "DBUS_SYSTEM_BUS_ADDRESS",
        "DISPLAY",
        "DOCKER_HOST",
        "GPG_AGENT_INFO",
        "LISTEN_FDS",
        "LISTEN_FDNAMES",
        "LISTEN_PID",
        "NOTIFY_SOCKET",
        "SSH_AUTH_SOCK",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "XDG_RUNTIME_DIR",
    ] {
        command.env_remove(key);
    }
}

/// Set no-new-privileges and install the command sandbox.
pub fn install_command_filter(share_host_sockets: bool) -> Result<()> {
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("setting PR_SET_NO_NEW_PRIVS");
    }

    let mut filters = vec![
        stmt(BPF_LD_W_ABS, SECCOMP_DATA_ARCH),
        jump(BPF_JMP_JEQ_K, AUDIT_ARCH_NATIVE, 1, 0),
        stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS),
    ];

    // x32 reports AUDIT_ARCH_X86_64 but ORs this bit into every syscall number.
    // Reject it before native SYS_* comparisons so it cannot bypass the policy.
    #[cfg(target_arch = "x86_64")]
    {
        const X32_SYSCALL_BIT: u32 = 0x4000_0000;
        filters.push(stmt(BPF_LD_W_ABS, SECCOMP_DATA_NR));
        filters.push(stmt(BPF_ALU_AND_K, X32_SYSCALL_BIT));
        filters.push(jump(BPF_JMP_JEQ_K, 0, 1, 0));
        filters.push(stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
    }

    // clone3's pointed-to argument structure cannot be inspected by classic BPF.
    // ENOSYS makes libc fall back to clone(2), whose flags we can inspect.
    push_deny_syscall(&mut filters, libc::SYS_clone3, libc::ENOSYS);
    push_deny_arg_mask(
        &mut filters,
        libc::SYS_clone,
        0,
        libc::CLONE_NEWUSER as u32,
        libc::EPERM,
    );
    push_deny_arg_mask(
        &mut filters,
        libc::SYS_unshare,
        0,
        libc::CLONE_NEWUSER as u32,
        libc::EPERM,
    );
    // A zero namespace type means "join whatever this fd names", so deny setns
    // entirely for the untrusted command rather than checking only CLONE_NEWUSER.
    push_deny_syscall(&mut filters, libc::SYS_setns, libc::EPERM);

    if !share_host_sockets {
        push_socket_family_allowlist(&mut filters);
        push_deny_syscall(&mut filters, libc::SYS_socketpair, libc::EACCES);
        // io_uring socket/connect operations are not evaluated as ordinary
        // socket syscalls by seccomp; deny the interface in strict mode.
        push_deny_syscall(&mut filters, libc::SYS_io_uring_setup, libc::EACCES);
        push_deny_syscall(&mut filters, libc::SYS_io_uring_enter, libc::EACCES);
        push_deny_syscall(&mut filters, libc::SYS_io_uring_register, libc::EACCES);
    }

    filters.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    let mut program = libc::sock_fprog {
        len: filters
            .len()
            .try_into()
            .map_err(|_| anyhow!("seccomp program is too large"))?,
        filter: filters.as_mut_ptr(),
    };
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &mut program as *mut libc::sock_fprog,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("installing seccomp filter");
    }
    Ok(())
}

/// Close every descriptor other than stdin/stdout/stderr.
///
/// This runs after namespace setup and readiness signalling, when no internal fd
/// is still needed by the target.  It prevents a host-netns socket inherited by
/// vpnavitus from becoming a bypass inside the jail.
pub fn close_inherited_fds() -> Result<()> {
    let rc = unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) };
    if rc == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if !matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL)) {
        return Err(error).context("closing inherited descriptors with close_range");
    }

    // A process can lower RLIMIT_NOFILE below an already-open descriptor, so a
    // numeric loop bounded by the limit is not safe. Fresh procfs is mandatory
    // before this point; enumerate its fd directory and close the snapshot.
    let descriptors: Vec<i32> = std::fs::read_dir("/proc/self/fd")
        .context("enumerating inherited descriptors")?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().to_string_lossy().parse().ok())
        .filter(|fd| *fd > 2)
        .collect();
    for fd in descriptors {
        unsafe {
            libc::close(fd);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixDatagram;

    const CASE_ENV: &str = "VPNAVITUS_GUARD_TEST_CASE";

    // cwd and dumpability are process-wide; seccomp is irreversible. Each case
    // runs in a fresh test process, never in the shared cargo-test process.
    #[test]
    fn isolation_guards() {
        for case in [
            "cwd-preserved",
            "cwd-replaced",
            "cwd-missing",
            "strict",
            "compat",
        ] {
            let output = Command::new(std::env::current_exe().expect("test executable"))
                .args(["--exact", "sandbox::tests::guard_subprocess", "--nocapture"])
                .env(CASE_ENV, case)
                .output()
                .expect("start isolated guard test");
            assert!(
                output.status.success(),
                "{case}: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn guard_subprocess() {
        let Ok(case) = std::env::var(CASE_ENV) else {
            return;
        };
        if case.starts_with("cwd-") {
            let temp = tempfile::tempdir().expect("test directory");
            let path = temp.path().join("cwd");
            std::fs::create_dir(&path).expect("create cwd");
            std::env::set_current_dir(&path).expect("enter cwd");
            let saved = WorkingDirectory::capture().expect("capture cwd");
            std::env::set_current_dir("/").expect("leave cwd");
            match case.as_str() {
                "cwd-preserved" => {
                    // Reopening must not require directory read permission.
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o111))
                        .expect("make cwd searchable only");
                    saved.restore().expect("restore unchanged cwd");
                    assert_eq!(std::env::current_dir().expect("restored cwd"), path);
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                        .expect("restore permissions");
                }
                "cwd-replaced" => {
                    std::fs::rename(&path, temp.path().join("old")).expect("move original cwd");
                    std::fs::create_dir(&path).expect("replacement directory");
                    assert!(saved.restore().is_err(), "replacement cwd must be rejected");
                    assert_eq!(
                        std::env::current_dir().expect("safe cwd"),
                        PathBuf::from("/")
                    );
                }
                "cwd-missing" => {
                    std::fs::remove_dir(&path).expect("remove cwd");
                    assert!(saved.restore().is_err(), "missing cwd must be rejected");
                    assert_eq!(
                        std::env::current_dir().expect("safe cwd"),
                        PathBuf::from("/")
                    );
                }
                _ => panic!("unknown guard case"),
            }
            std::env::set_current_dir("/").expect("leave temporary directory");
        } else {
            assert!(matches!(case.as_str(), "strict" | "compat"));
            protect_process_memory().expect("protect holder memory");
            install_command_filter(case == "compat").expect("install holder filter");
            assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
            assert_eq!(
                unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) },
                1
            );
            assert_eq!(unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) }, 2);
            // No host endpoint is contacted: this checks only local creation.
            let pair = UnixDatagram::pair();
            if case == "strict" {
                assert_eq!(
                    pair.expect_err("strict socketpair denial").raw_os_error(),
                    Some(libc::EACCES)
                );
            } else {
                assert!(
                    pair.is_ok(),
                    "explicit socket compatibility remains available"
                );
            }
        }
    }
}
