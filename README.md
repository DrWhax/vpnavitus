# vpnavitus

Run commands in a Linux network namespace whose IP egress is a userspace
WireGuard tunnel. Tunnel down means no IP traffic. The jail has no physical
interface, inherited descriptors are closed, and strict mode blocks pathname
UNIX sockets that could delegate traffic to host services.

WireGuard equivalent of the Tor Project's `oniux`. Rootless.

## Requirements

- Linux on x86_64 or aarch64, with `/dev/net/tun` and unprivileged user namespaces.
- Rust 1.80+ to build.
- No root at runtime.

### AppArmor (Ubuntu 24.04+)

`kernel.apparmor_restrict_unprivileged_userns=1` confines unprivileged user
namespaces and denies setup operations vpnavitus requires. Install the shipped
path-attached profile once:

```sh
sudo install -m644 packaging/apparmor/vpnavitus /etc/apparmor.d/vpnavitus
sudo apparmor_parser -r -W /etc/apparmor.d/vpnavitus
```

Edit the attachment path to match the installed binary. The AppArmor label is
otherwise unconfined and may be inherited by launched programs; vpnavitus
therefore installs `no_new_privs` and a seccomp filter before command execution.
The filter denies nested user namespaces and `setns`.

## Usage

Configuration is the supported security-safe subset of `wg-quick(8)` syntax.
Script and host-routing directives are rejected.

One-shot:

```sh
vpnavitus run -c wg.conf -- curl https://api.ipify.org
vpnavitus run -c wg.conf -- bash
```

Persistent:

```sh
vpnavitus up -c wg.conf --name work
vpnavitus exec work -- curl https://api.ipify.org
vpnavitus list
vpnavitus down work
```

Each persistent tunnel has a separate network namespace and process identity.
Session state is hidden from jailed commands, validated on every access, and
processes are signalled through verified pidfds.

`run` reopens its working directory after mount isolation and refuses to start
if that directory was masked, removed, or replaced. Launch from an unmasked
directory in that case. Persistent holders keep `/` as their working directory.
Recreate persistent sessions after upgrading: `exec` rejects sessions without
the new daemon-pinned namespace handles. Complete older identity records remain
usable by `down` for teardown.

### Host-socket compatibility

Strict mode is the default. It masks host runtime directories, removes common
IPC environment variables, permits only IP, netlink, and local kernel-crypto
socket families, and disables io_uring socket bypasses. This prevents a
jailed process from asking systemd, D-Bus, Docker, or another host service to
send traffic outside the tunnel, but it can break desktop applications and
other software that requires host IPC.

Use the explicit compatibility escape hatch only when that trade-off is
acceptable:

```sh
vpnavitus run -c wg.conf --share-host-sockets -- firefox
vpnavitus up -c wg.conf --name desktop --share-host-sockets
```

`--share-host-sockets` weakens hostile-application isolation and permits
host-service egress. It does not disable `no_new_privs`, nested-userns blocking,
FD closure, the network namespace, or WireGuard routing controls.

## Security design

- The child enters new user, network, mount, PID, IPC, and UTS namespaces.
- Security-defining mount setup is mandatory: failures stop before command exec.
- Inherited cwd references are discarded before masking; `run` restores only a
  freshly opened directory with the original filesystem identity.
- The jail exposes only `lo` and `wg0`; no veth, bridge, or physical NIC exists.
- Interface addresses use `NOPREFIXROUTE`; routes come only from `AllowedIPs`.
- The datapath checks outbound destinations and authenticated inbound sources
  against `AllowedIPs`.
- DNS is bind-pinned to configured tunnel resolvers; pinning failure is fatal.
- The boringtun UDP socket remains in the parent host namespace and is not
  inherited by the command.
- The command starts only after the first WireGuard handshake.
- All non-stdio inherited descriptors are closed before command execution.
- Capabilities are cleared, `PR_SET_NO_NEW_PRIVS` is set, and seccomp blocks
  namespace re-entry and, in strict mode, non-IP host socket families and
  io_uring. These restrictions cover persistent holders as well as commands.
- Namespace init processes are made nondumpable before TUN handoff, protecting
  their memory from capability-less jailed peers. Rootless management uses
  daemon-pinned namespace descriptors whose types and identities are validated;
  those descriptors are closed before command execution.

The direct IP topology remains fail-closed if the datapath exits: the TUN closes
and there is no fallback interface or route.

## Testing

Linux only.

```sh
cargo test --locked
bash test/leak_test.sh                 # IPv4, DNS, TunnelCrack, kill switch
bash test/ipv6_leak_test.sh            # vpwns IPv6 and dual-stack checks
bash test/security_test.sh             # namespace, seccomp, pidfd, state attacks
bash test/hardening_test.sh            # AF_UNIX, inherited FD, AllowedIPs regressions
bash test/cve_2019_14899_test.sh        # tunnel-IP probe with positive control
```

`test/lifecycle_test.sh` additionally checks rootless lifecycle, holder policy,
working-directory handling, descriptor closure, IPv4/IPv6 connectivity, and
existing-client failure after datapath termination against a controlled peer.
Supply `CONF`, `PEER_URL_V4`, and `PEER_URL_V6`; it creates no interfaces or host
policy and should run inside a disposable outer network namespace.

The dependency graph is committed in `Cargo.lock`; build with `--locked` and
run `cargo audit` when updating it. `netlink-packet-core` 0.8.2 is vendored with
unchanged Rust sources so its archived `paste` dependency can be replaced by
the maintained, API-compatible `pastey`; see the patch note under `vendor/`.

Detailed threat analysis: [`docs/adversarial-review.md`](docs/adversarial-review.md).
