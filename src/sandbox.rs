//! Final restrictions applied immediately before launching an untrusted command.
//!
//! Network namespaces isolate IP and abstract AF_UNIX sockets, but not pathname
//! AF_UNIX sockets on a shared filesystem.  Strict mode therefore denies creation
//! of host-capable socket families and io_uring socket bypasses. The compatibility
//! opt-in deliberately skips only that part of the filter; nested user namespaces
//! remain blocked.

use std::io;
use std::process::Command;

use anyhow::{anyhow, Context, Result};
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
