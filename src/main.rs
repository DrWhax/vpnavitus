//! vpnavitus — run commands inside a Linux network namespace whose only egress is
//! a fail-closed userspace WireGuard tunnel.
//!
//! Modes:
//!   * one-shot: `vpnavitus -c wg.conf -- <cmd>` (or `vpnavitus run ...`) — an
//!     ephemeral namespace + tunnel that lives only for that command.
//!   * persistent: `vpnavitus up -c wg.conf --name work` keeps a tunnel alive in the
//!     background; `vpnavitus exec work -- <cmd>` joins it; `vpnavitus down work`
//!     tears it down; `vpnavitus list` shows sessions.
//!
//! In both modes the isolated child builds a TUN as its sole route, drops all
//! capabilities, and the WireGuard datapath runs in the parent/daemon (host netns),
//! so encrypted UDP egresses via the real uplink and a dead datapath means no leak.
#![deny(clippy::unwrap_used)]

use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use caps::CapSet;
use clap::{Args, Parser, Subcommand};
use netlink_packet_route::AddressFamily;
use nix::libc;
use nix::sched::{self, CloneFlags};
use nix::sys::signal::{self, Signal};
use nix::sys::wait::{self, WaitStatus};
use nix::unistd::{self, ForkResult, Gid, Pid, Uid};
use sendfd::{RecvWithFd, SendWithFd};
use tempfile::NamedTempFile;
use tracing::{debug, error, level_filters::LevelFilter, warn};

mod config;
mod netns;
mod sandbox;
mod session;
mod wg;

use config::Config;
use netns::{mount, netlink, tun, user};

const STACK_SIZE: usize = 8 * 1024 * 1024;
const LOOPBACK_DEVICE: &str = "lo";
const DEVICE_NAME: &str = "wg0";
const DEFAULT_MTU: u32 = 1420;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Parser, Debug)]
#[command(
    about = "Isolate commands behind a fail-closed userspace WireGuard tunnel",
    version
)]
struct Cli {
    /// Log level (trace, debug, info, warn, error, off).
    #[arg(short = 'l', long, global = true, value_name = "LEVEL", default_value_t = LevelFilter::WARN)]
    log: LevelFilter,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run a single command in an ephemeral tunnel (same as the bare form).
    Run(RunArgs),
    /// Bring up a persistent named tunnel that stays alive in the background.
    Up(UpArgs),
    /// Run a command inside an existing persistent tunnel.
    Exec(ExecArgs),
    /// Tear down a persistent tunnel.
    Down(NameArg),
    /// List persistent tunnels.
    List,
}

#[derive(Args, Debug, Default)]
struct RunArgs {
    /// Path to a wg-quick(8) configuration file.
    #[arg(short = 'c', long = "config", value_name = "PATH", required = true)]
    config: PathBuf,
    /// The program (and arguments) to run inside the namespace.
    #[arg(trailing_var_arg = true, required = true)]
    cmd: Vec<String>,
    #[command(flatten)]
    iso: IsoArgs,
}

#[derive(Args, Debug)]
struct UpArgs {
    #[arg(short = 'c', long = "config", value_name = "PATH")]
    config: PathBuf,
    /// Name for the persistent tunnel.
    #[arg(short = 'n', long = "name", value_name = "NAME")]
    name: String,
    #[command(flatten)]
    iso: IsoArgs,
}

#[derive(Args, Debug)]
struct ExecArgs {
    /// Name of the persistent tunnel to join.
    name: String,
    /// The program (and arguments) to run inside it.
    #[arg(trailing_var_arg = true, required = true)]
    cmd: Vec<String>,
}

#[derive(Args, Debug)]
struct NameArg {
    /// Name of the persistent tunnel.
    name: String,
}

#[derive(Args, Debug, Default, Clone)]
struct IsoArgs {
    /// Do not mount a private tmpfs over /tmp inside the namespace.
    #[arg(long)]
    no_private_tmp: bool,
    /// Share host pathname UNIX sockets and runtime directories.
    ///
    /// This is a compatibility escape hatch for desktop IPC and host service
    /// integration. It weakens isolation and permits host-service egress.
    #[arg(long)]
    share_host_sockets: bool,
    /// Share the host IPC and UTS namespaces (weakens isolation slightly).
    #[arg(long)]
    share_ipc: bool,
}

/// The isolated child's job after the tunnel comes up.
enum ChildMode {
    Run(Vec<String>),
    Hold,
}

/// Handles to a freshly spawned isolated child.
struct Spawned {
    pid: Pid,
    tun_fd: OwnedFd,
    child_sock: UnixDatagram,
}

fn gen_stack() -> Vec<u8> {
    vec![0u8; STACK_SIZE]
}

// ---------------------------------------------------------------------------
// Isolated child
// ---------------------------------------------------------------------------

/// Runs inside the cloned child, inside all new namespaces. Builds the tunnel-only
/// network namespace, hands the TUN fd to the parent, waits for readiness, then
/// either runs a command or holds the namespaces open forever.
fn child_main(
    parent: UnixDatagram,
    uid: Uid,
    gid: Gid,
    config: &Config,
    iso: &IsoArgs,
    mode: &ChildMode,
) -> Result<i32> {
    // These mounts define the containment boundary. Continuing with the host's
    // mount propagation or procfs view would silently weaken the jail.
    let runtime_root = session::runtime_root();
    mount::init_namespace().context("making the mount namespace private")?;
    mount::procfs(Path::new("/proc")).context("mounting namespace-local procfs")?;

    // Session state must never be writable by a command inside a persistent
    // tunnel. Mask a custom runtime root even when host socket sharing is opted in.
    if runtime_root.is_dir() {
        mount::tmpfs(&runtime_root, 0o700).context("masking vpnavitus session state")?;
    }
    if !iso.share_host_sockets && Path::new("/run").is_dir() {
        mount::tmpfs(Path::new("/run"), 0o755).context("masking host runtime sockets")?;
    }
    if !iso.no_private_tmp {
        mount::tmpfs(Path::new("/tmp"), 0o1777).context("mounting private /tmp")?;
    }

    user::setgroups(false)?;
    user::uid_map(uid, uid)?;
    user::gid_map(gid, gid)?;

    // Keep the resolv.conf temp file alive for the lifetime of the child.
    let _resolv_guard = setup_resolv_conf(config, !iso.share_host_sockets)?;

    let lo = netlink::get_index(LOOPBACK_DEVICE)?;
    netlink::add_address(lo, IpAddr::V4(Ipv4Addr::LOCALHOST), 8)?;
    netlink::add_address(lo, IpAddr::V6(Ipv6Addr::LOCALHOST), 128)?;
    netlink::set_up(lo)?;

    let tun = tun::create(DEVICE_NAME)?;
    let tun_index = netlink::get_index(DEVICE_NAME)?;
    for cidr in &config.interface.addresses {
        netlink::add_address(tun_index, cidr.addr, cidr.prefix_len)?;
    }
    let mtu = config.interface.mtu.unwrap_or(DEFAULT_MTU);
    netlink::set_mtu(tun_index, mtu)?;
    netlink::set_up(tun_index)?;
    for cidr in &config.peer.allowed_ips {
        let af = match cidr.addr {
            IpAddr::V4(_) => AddressFamily::Inet,
            IpAddr::V6(_) => AddressFamily::Inet6,
        };
        let dest = if cidr.prefix_len == 0 {
            None
        } else {
            Some((cidr.addr, cidr.prefix_len))
        };
        netlink::add_route(tun_index, af, dest)?;
    }
    debug!(
        "configured {DEVICE_NAME} (mtu {mtu}) and {} route(s)",
        config.peer.allowed_ips.len()
    );

    caps::clear(None, CapSet::Permitted)?;
    caps::clear(None, CapSet::Effective)?;
    caps::clear(None, CapSet::Inheritable)?;
    caps::clear(None, CapSet::Ambient)?;
    debug!("dropped all capabilities");

    parent
        .send_with_fd(&[0u8; 1], &[tun.as_raw_fd()])
        .context("sending TUN fd to parent")?;
    drop(tun);

    // Block until the parent reports the tunnel is up (fail-closed startup gate).
    let mut buf = [0u8; 1];
    let n = parent
        .recv(&mut buf)
        .context("waiting for readiness signal")?;
    if n == 0 || buf[0] != 1 {
        bail!("tunnel failed to come up; refusing to proceed");
    }

    // The control socket and temporary source file are no longer needed. The
    // bind mount keeps resolv.conf alive after the source file is unlinked.
    drop(parent);
    drop(_resolv_guard);
    sandbox::close_inherited_fds()?;

    match mode {
        ChildMode::Run(cmd) => {
            sandbox::install_command_filter(iso.share_host_sockets)?;
            let mut command = Command::new(&cmd[0]);
            command.args(&cmd[1..]);
            sandbox::sanitize_command_environment(&mut command, iso.share_host_sockets);
            let status = command
                .spawn()
                .with_context(|| format!("failed to spawn `{}`", cmd[0]))?
                .wait()?;
            Ok(status.code().unwrap_or(127))
        }
        ChildMode::Hold => {
            // Keep the namespaces alive for `exec` to join. Sleep forever.
            loop {
                unsafe { libc::pause() };
            }
        }
    }
}

/// Clone the isolated child and receive its TUN fd. The child runs `mode` once the
/// tunnel is ready.
fn spawn_isolated(config: &Config, iso: &IsoArgs, mode: ChildMode) -> Result<Spawned> {
    let (parent, child) = UnixDatagram::pair()?;
    let uid = Uid::current();
    let gid = Gid::current();

    let mut flags = CloneFlags::CLONE_NEWNET
        | CloneFlags::CLONE_NEWNS
        | CloneFlags::CLONE_NEWPID
        | CloneFlags::CLONE_NEWUSER;
    if !iso.share_ipc {
        flags |= CloneFlags::CLONE_NEWIPC | CloneFlags::CLONE_NEWUTS;
    }

    let mut stack = gen_stack();
    let pid = unsafe {
        sched::clone(
            Box::new(|| {
                let parent = match parent.try_clone() {
                    Ok(p) => p,
                    Err(e) => {
                        error!("failed to clone IPC socket: {e}");
                        return 1;
                    }
                };
                match child_main(parent, uid, gid, config, iso, &mode) {
                    Ok(code) => code.clamp(0, 255) as isize,
                    Err(e) => {
                        error!("{e:#}");
                        1
                    }
                }
            }),
            &mut stack,
            flags,
            Some(libc::SIGCHLD),
        )
    }
    .map_err(|e| match e {
        nix::errno::Errno::EPERM => {
            anyhow!("clone(2) failed with EPERM — unprivileged user namespaces may be disabled")
        }
        e => anyhow!("clone(2) failed: {e}"),
    })?;
    drop(parent);

    let mut msg = [0u8; 1];
    let mut fds = [-1; 1];
    let (_, nfds) = child
        .recv_with_fd(&mut msg, &mut fds)
        .context("receiving TUN fd from child")?;
    if nfds != 1 || fds[0] < 0 {
        bail!("did not receive a valid TUN fd from the child");
    }
    let tun_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    Ok(Spawned {
        pid,
        tun_fd,
        child_sock: child,
    })
}

/// Start the WireGuard datapath thread for `tun_fd`, wait for the first handshake,
/// then release the child. Returns the datapath thread handle.
fn start_tunnel(
    tun_fd: OwnedFd,
    child_sock: &UnixDatagram,
    config: &Config,
) -> Result<thread::JoinHandle<()>> {
    let (ready_tx, ready_rx) = mpsc::sync_channel::<()>(1);
    let params = wg::engine::EngineParams::from_config(config, tun_fd);
    let handle = thread::Builder::new()
        .name("wg-datapath".into())
        .spawn(move || {
            if let Err(e) = wg::engine::run(params, ready_tx) {
                error!("WireGuard datapath stopped: {e:#}");
            }
        })
        .context("spawning datapath thread")?;

    match ready_rx.recv_timeout(HANDSHAKE_TIMEOUT) {
        Ok(()) => {
            child_sock.send(&[1u8]).context("signalling child")?;
            Ok(handle)
        }
        Err(_) => {
            let _ = child_sock.send(&[0u8]);
            bail!(
                "WireGuard handshake did not complete within {}s; check endpoint, keys, and \
                 connectivity",
                HANDSHAKE_TIMEOUT.as_secs()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Subcommand: run (one-shot)
// ---------------------------------------------------------------------------

fn cmd_run(a: RunArgs) -> Result<ExitCode> {
    precheck_tun()?;
    let config = load_config(&a.config)?;
    // Ensure the path exists before cloning so the mount namespace can mask it;
    // otherwise a jailed process could create a future session root itself.
    session::ensure_root()?;
    let sp = spawn_isolated(&config, &a.iso, ChildMode::Run(a.cmd))?;
    let _datapath = start_tunnel(sp.tun_fd, &sp.child_sock, &config)?;
    drop(sp.child_sock);
    let status = wait::waitpid(sp.pid, None)?;
    Ok(status_to_code(status))
}

// ---------------------------------------------------------------------------
// Subcommand: up / down / exec / list (persistent)
// ---------------------------------------------------------------------------

fn cmd_up(a: UpArgs) -> Result<ExitCode> {
    session::validate_name(&a.name)?;
    precheck_tun()?;
    let config = load_config(&a.config)?;
    let session_lock = session::lock_session(&a.name)?;

    if session::session_exists(&a.name)? {
        let existing = session::read_state(&a.name)?;
        let holder_live = session::process_matches(
            existing.holder_pid,
            existing.holder_start_time,
            Some(existing.netns_id),
        );
        let daemon_live =
            session::process_matches(existing.daemon_pid, existing.daemon_start_time, None);
        if holder_live || daemon_live {
            bail!(
                "tunnel `{}` still has a live holder or daemon; run `vpnavitus down {0}` first",
                a.name
            );
        }
        session::remove_session(&a.name)?;
    }
    let dir = session::ensure_dir(&a.name)?;
    let logfile = dir.join("log");

    // A pipe so the daemon can report readiness/failure back to the foreground.
    let (rd, wr) = unistd::pipe().context("creating readiness pipe")?;

    match unsafe { unistd::fork() }.context("fork for daemon")? {
        ForkResult::Parent { .. } => {
            drop(wr);
            let mut rd = File::from(rd);
            let mut byte = [0u8; 1];
            let n = rd.read(&mut byte).unwrap_or(0);
            if n == 1 && byte[0] == 1 {
                println!(
                    "tunnel `{}` is up (endpoint {})",
                    a.name, config.peer.endpoint
                );
                println!("  run commands with:  vpnavitus exec {} -- <cmd>", a.name);
                Ok(ExitCode::SUCCESS)
            } else {
                bail!(
                    "tunnel `{}` failed to come up; see {}",
                    a.name,
                    logfile.display()
                );
            }
        }
        ForkResult::Child => {
            drop(rd);
            drop(session_lock);
            // Detach into a background daemon.
            let _ = unistd::setsid();
            redirect_stdio(&logfile);
            let code = run_daemon(&a.name, &config, &a.iso, wr);
            std::process::exit(code);
        }
    }
}

/// The persistent-tunnel daemon body (runs in the host netns, detached).
fn run_daemon(name: &str, config: &Config, iso: &IsoArgs, ready_pipe: OwnedFd) -> i32 {
    let mut pipe = File::from(ready_pipe);
    let fail = |pipe: &mut File, holder: Option<Pid>, e: anyhow::Error| -> i32 {
        error!("failed to bring up tunnel `{name}`: {e:#}");
        let _ = pipe.write_all(&[0u8]);
        if let Some(pid) = holder {
            // This is our direct, unreaped child, so its PID cannot be reused until
            // waitpid below reaps it.
            let _ = signal::kill(pid, Signal::SIGKILL);
            let _ = wait::waitpid(pid, None);
        }
        let _ = session::remove_session(name);
        1
    };

    let sp = match spawn_isolated(config, iso, ChildMode::Hold) {
        Ok(sp) => sp,
        Err(e) => return fail(&mut pipe, None, e),
    };
    let holder_pid = sp.pid;
    // The datapath thread takes ownership of the TUN fd for the daemon's lifetime.
    let _datapath = match start_tunnel(sp.tun_fd, &sp.child_sock, config) {
        Ok(h) => h,
        Err(e) => return fail(&mut pipe, Some(holder_pid), e),
    };

    let daemon_pid = Pid::this().as_raw();
    let holder_start_time = match session::process_start_time(holder_pid.as_raw()) {
        Ok(value) => value,
        Err(e) => return fail(&mut pipe, Some(holder_pid), e),
    };
    let daemon_start_time = match session::process_start_time(daemon_pid) {
        Ok(value) => value,
        Err(e) => return fail(&mut pipe, Some(holder_pid), e),
    };
    let netns_id = match session::netns_id_of(holder_pid.as_raw()) {
        Ok(id) => id,
        Err(e) => return fail(&mut pipe, Some(holder_pid), e),
    };
    if let Err(e) = session::write_state(
        name,
        &session::State {
            holder_pid: holder_pid.as_raw(),
            holder_start_time,
            daemon_pid,
            daemon_start_time,
            netns_id,
            share_host_sockets: iso.share_host_sockets,
            endpoint: config.peer.endpoint.clone(),
        },
    ) {
        return fail(&mut pipe, Some(holder_pid), e);
    }

    // Signal the foreground that we are up, then wait until the holder is killed.
    let _ = pipe.write_all(&[1u8]);
    drop(pipe);
    drop(sp.child_sock);
    let _ = wait::waitpid(holder_pid, None);
    debug!("holder for `{name}` exited; daemon shutting down");
    session::remove_session_if_matches(name, daemon_pid, daemon_start_time);
    0
}

fn cmd_down(name: &str) -> Result<ExitCode> {
    session::validate_name(name)?;
    let _session_lock = session::lock_session(name)?;
    let state = session::read_state(name)?;
    let daemon =
        session::try_open_verified_process(state.daemon_pid, state.daemon_start_time, None)?;
    let holder = session::try_open_verified_process(
        state.holder_pid,
        state.holder_start_time,
        Some(state.netns_id),
    )?;

    // Open and validate both pidfds before signalling either process. Stale or
    // recycled PIDs are never signalled. Stop the datapath first, then PID 1 of
    // the jail; preserve state if a verified signal fails so teardown can retry.
    let mut signal_error = None;
    if let Some(handle) = daemon {
        if let Err(e) = handle.send_signal(Signal::SIGTERM) {
            signal_error = Some(e.context("stopping tunnel daemon"));
        }
    } else {
        warn!("not signalling stale daemon for `{name}`");
    }
    if let Some(handle) = holder {
        if let Err(e) = handle.send_signal(Signal::SIGKILL) {
            signal_error = Some(e.context("stopping namespace holder"));
        }
    } else {
        warn!("not signalling stale holder for `{name}`");
    }
    if let Some(error) = signal_error {
        return Err(error);
    }
    session::remove_session(name)?;
    println!("tunnel `{name}` is down");
    Ok(ExitCode::SUCCESS)
}

fn cmd_exec(a: ExecArgs) -> Result<ExitCode> {
    session::validate_name(&a.name)?;
    let state = session::read_state(&a.name)?;
    let holder_handle = session::open_verified_process(
        state.holder_pid,
        state.holder_start_time,
        Some(state.netns_id),
    )
    .with_context(|| format!("the namespace holder for `{}` is not running", a.name))?;
    let daemon_handle =
        session::open_verified_process(state.daemon_pid, state.daemon_start_time, None)
            .with_context(|| format!("the datapath for `{}` is not running", a.name))?;

    let base = format!("/proc/{}/ns", state.holder_pid);
    let open = |ns: &str| File::open(format!("{base}/{ns}"));

    // Join the user namespace first (grants capabilities in it), then the rest.
    let userns = open("user").context("opening user namespace")?;
    let netns = open("net").context("opening network namespace")?;
    let mntns = open("mnt").context("opening mount namespace")?;
    let pidns = open("pid").context("opening pid namespace")?;
    let ipcns = open("ipc").ok();
    let utsns = open("uts").ok();

    // Verify the namespace we are about to join is the one recorded at `up` time.
    // We stat the already-open fd rather than the path, so a PID recycled between
    // the check and the setns cannot swap the target underneath us. Without this,
    // a stale or tampered state file would silently run the command in another
    // process's namespaces — e.g. a different tunnel, or none at all.
    let actual = std::os::unix::fs::MetadataExt::ino(&netns.metadata().context("stat netns fd")?);
    if actual != state.netns_id {
        bail!(
            "tunnel `{}` does not match its recorded namespace (expected netns {}, found {}); \
             the session likely died and its PID was reused. Run `vpnavitus down {0}`.",
            a.name,
            state.netns_id,
            actual
        );
    }

    sched::setns(&userns, CloneFlags::CLONE_NEWUSER).context("joining user namespace")?;
    if let Some(f) = &utsns {
        let _ = sched::setns(f, CloneFlags::CLONE_NEWUTS);
    }
    if let Some(f) = &ipcns {
        let _ = sched::setns(f, CloneFlags::CLONE_NEWIPC);
    }
    sched::setns(&netns, CloneFlags::CLONE_NEWNET).context("joining network namespace")?;
    sched::setns(&mntns, CloneFlags::CLONE_NEWNS).context("joining mount namespace")?;
    // setns(pid) does not move us; children we fork will be in the pid namespace.
    sched::setns(&pidns, CloneFlags::CLONE_NEWPID).context("joining pid namespace")?;

    // Drop capabilities so the joined command cannot reconfigure the tunnel.
    caps::clear(None, CapSet::Permitted)?;
    caps::clear(None, CapSet::Effective)?;
    caps::clear(None, CapSet::Inheritable)?;
    caps::clear(None, CapSet::Ambient)?;

    // Namespace fds must be dropped before close_range: closing an OwnedFd behind
    // its back and then reusing that number could make its destructor close an
    // unrelated command fd later.
    drop(userns);
    drop(netns);
    drop(mntns);
    drop(pidns);
    drop(ipcns);
    drop(utsns);
    drop(holder_handle);
    drop(daemon_handle);

    sandbox::install_command_filter(state.share_host_sockets)?;
    sandbox::close_inherited_fds()?;

    // Command's fork lands the child in the joined pid namespace.
    let mut command = Command::new(&a.cmd[0]);
    command.args(&a.cmd[1..]);
    sandbox::sanitize_command_environment(&mut command, state.share_host_sockets);
    let status = command
        .status()
        .with_context(|| format!("failed to spawn `{}`", a.cmd[0]))?;
    Ok(status
        .code()
        .map(|c| ExitCode::from(c.clamp(0, 255) as u8))
        .unwrap_or(ExitCode::FAILURE))
}

fn cmd_list() -> Result<ExitCode> {
    let sessions = session::list_sessions()?;
    if sessions.is_empty() {
        println!("no persistent tunnels");
        return Ok(ExitCode::SUCCESS);
    }
    println!("{:<20} {:<8} ENDPOINT", "NAME", "STATUS");
    for (name, st) in sessions {
        let holder_up =
            session::process_matches(st.holder_pid, st.holder_start_time, Some(st.netns_id));
        let daemon_up = session::process_matches(st.daemon_pid, st.daemon_start_time, None);
        let status = if holder_up && daemon_up { "up" } else { "dead" };
        println!("{name:<20} {status:<8} {}", st.endpoint);
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn precheck_tun() -> Result<()> {
    if !std::path::Path::new("/dev/net/tun").exists() {
        bail!("/dev/net/tun is missing; the tun kernel module is not loaded");
    }
    Ok(())
}

fn load_config(path: &Path) -> Result<Config> {
    Config::from_file(path).with_context(|| format!("loading config {}", path.display()))
}

fn status_to_code(status: WaitStatus) -> ExitCode {
    match status {
        WaitStatus::Exited(_, code) => ExitCode::from(u8::try_from(code).unwrap_or(127)),
        WaitStatus::Signaled(_, sig, _) => ExitCode::from(128 + sig as u8),
        _ => ExitCode::FAILURE,
    }
}

/// Point stdout/stderr at `logfile` and stdin at /dev/null for the daemon.
fn redirect_stdio(logfile: &std::path::Path) {
    unsafe {
        if let Ok(f) = File::options().create(true).append(true).open(logfile) {
            libc::dup2(f.as_raw_fd(), 1);
            libc::dup2(f.as_raw_fd(), 2);
        }
        if let Ok(devnull) = File::open("/dev/null") {
            libc::dup2(devnull.as_raw_fd(), 0);
        }
    }
}

fn setup_resolv_conf(config: &Config, private_runtime: bool) -> Result<Option<NamedTempFile>> {
    if config.interface.dns.is_empty() {
        warn!(
            "no DNS specified in config; name resolution inside the namespace will likely fail. \
             Add `DNS = <resolver>` reachable via AllowedIPs."
        );
        return Ok(None);
    }
    for dns in &config.interface.dns {
        if !config
            .peer
            .allowed_ips
            .iter()
            .any(|cidr| cidr.contains(*dns))
        {
            warn!("DNS server {dns} is not within any AllowedIPs prefix; it will be unreachable");
        }
    }
    let mut file = NamedTempFile::new().context("creating temp resolv.conf")?;
    for dns in &config.interface.dns {
        writeln!(file, "nameserver {dns}").context("writing resolv.conf")?;
    }
    file.flush().ok();
    let resolv_conf = PathBuf::from("/etc/resolv.conf");
    let mount_target = match std::fs::read_link(&resolv_conf) {
        Ok(link) if link.is_absolute() => normalize_path(&link),
        Ok(link) => normalize_path(
            &resolv_conf
                .parent()
                .unwrap_or_else(|| Path::new("/"))
                .join(link),
        ),
        Err(_) => resolv_conf,
    };
    if !mount_target.exists() {
        if !private_runtime || !mount_target.starts_with("/run") {
            bail!(
                "resolver mount target {} does not exist; refusing to create it on the host filesystem",
                mount_target.display()
            );
        }
        let parent = mount_target
            .parent()
            .ok_or_else(|| anyhow!("resolv.conf target has no parent"))?;
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating private resolver directory {}", parent.display()))?;
        File::create(&mount_target).with_context(|| {
            format!(
                "creating private resolver target {}",
                mount_target.display()
            )
        })?;
    }
    mount::bind(file.path(), &mount_target)
        .with_context(|| format!("pinning DNS at {}", mount_target.display()))?;
    debug!("pinned DNS to {} resolver(s)", config.interface.dns.len());
    Ok(Some(file))
}

fn normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;

    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => normalized.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(part) => normalized.push(part),
            Component::Prefix(_) => unreachable!("Windows path prefix on Linux"),
        }
    }
    normalized
}

fn dispatch(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Cmd::Run(a) => cmd_run(a),
        Cmd::Up(a) => cmd_up(a),
        Cmd::Exec(a) => cmd_exec(a),
        Cmd::Down(a) => cmd_down(&a.name),
        Cmd::List => cmd_list(),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .compact()
        .with_max_level(cli.log)
        .with_writer(std::io::stderr)
        .init();

    match dispatch(cli) {
        Ok(code) => code,
        Err(e) => {
            error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}
