# vpnavitus — Adversarial Security Review

Status: 2026-08-16. This document describes the hardened implementation and its
remaining boundaries. It intentionally distinguishes direct IP leak prevention
from broader sandboxing.

## 1. Threat model

### Security goal

In strict mode, a launched command must not create IPv4, IPv6, or DNS traffic
outside the configured WireGuard tunnel. It must also be unable to reuse an
inherited host-network socket or create a pathname AF_UNIX connection to ask a
host service to send traffic on its behalf.

A tunnel failure must stop traffic rather than expose another route.

### In scope

- A malicious local network: rogue router, DHCP, RA, or DNS.
- A buggy or hostile jailed application attempting network or host-service egress.
- Routing exception attacks, IPv4/IPv6 family gaps, startup/teardown gaps, stale
  session state, and PID reuse.
- On-path observers probing the physical interface.

### Out of scope

- Kernel, hypervisor, or host-root compromise.
- A malicious WireGuard peer or VPN provider.
- Traffic analysis of encrypted WireGuard packets.
- Application identity leaks such as cookies and browser fingerprinting.
- Data intentionally written to inherited stdin/stdout/stderr.
- A host application reacting to shared-file writes, such as a sync client or
  file watcher. vpnavitus is not a general filesystem sandbox.
- Host-service egress when `--share-host-sockets` is explicitly selected.

## 2. Trust boundaries

### Network topology

The command's network namespace contains only `lo` and a layer-3 `wg0` TUN.
There is no physical NIC, veth, bridge, local-subnet exception, or server-IP
exception. The encrypted UDP socket is created by the parent in the host network
namespace and is never passed to the target.

Interface addresses are installed with `IFA_F_NOPREFIXROUTE`; only explicit
`AllowedIPs` routes are added. The userspace datapath independently rejects:

- outbound IP packets whose destination is outside `AllowedIPs`; and
- authenticated inbound packets whose source is outside `AllowedIPs`.

The command is released only after the first WireGuard handshake. Closing the
last TUN descriptor removes the plaintext path, so datapath failure is
fail-closed.

### Mount and process boundary

Mount propagation is made private and a PID-namespace-local procfs is mounted.
These operations are mandatory. A requested private `/tmp` is also mandatory.
Configured DNS is bind-mounted into the private view; failure is fatal rather
than falling back silently.

The session runtime directory is masked inside every jail. In strict mode `/run`
is additionally replaced with a private tmpfs. Common IPC environment variables
are removed. Before overmounting paths, the child discards its inherited cwd.
A one-shot command reopens its original cwd in the completed mount view and
requires the original device/inode identity; a covered or replaced directory is
rejected. Persistent holders retain `/`, not a reference underneath a mask.

After setup, before handing the TUN to the parent, both one-shot namespace init
and persistent holders become nondumpable and receive `no_new_privs` and the
socket/namespace seccomp policy. Thus a published session cannot expose an
unhardened holder. The child opens its namespace handles before becoming
nondumpable, then transfers them with the TUN only after both hardening steps
succeed. The daemon retains those
handles for rootless management; it does not reopen the holder's now-inaccessible
procfs namespace links. Jailed commands receive none of these descriptors and
must not be granted tracing capabilities.

The command boundary additionally guarantees:

- empty permitted, effective, inheritable, and ambient capability sets;
- closure of every inherited descriptor above stderr;
- `PR_SET_NO_NEW_PRIVS` and a seccomp filter denying `setns`, nested user
  namespaces, and `clone3` fallback ambiguity; and
- in strict mode, only IP, netlink, and local kernel-crypto socket families,
  with `socketpair` and io_uring syscall bypasses denied.

Namespace setup errors are forwarded over the control socket with a bounded
diagnostic payload. A receive timeout also covers exits without a diagnostic;
failed setup is terminated and reaped instead of leaving the launcher blocked
forever on a datagram receive.

The seccomp filter currently supports x86_64 and aarch64 Linux. On x86_64 it
rejects x32-tagged syscall numbers before applying native syscall comparisons.

### Compatibility escape hatch

`--share-host-sockets` preserves host runtime directories, IPC environment, and
normal socket-family access. It exists for desktop/D-Bus/Wayland/systemd integration and is
an explicit weakening: a command may delegate cleartext egress to a host service.
Capabilities, FD closure, network isolation, `no_new_privs`, nested-userns denial,
and AllowedIPs enforcement remain active.

## 3. Attack analysis

| Attack | Strict-mode outcome | Regression coverage |
|---|---|---|
| IPv4 fallback / tunnel death | No alternate interface or route | `leak_test.sh` 5, 6, 8 |
| vpwns IPv6 leak | No physical v6 interface, address, or route | `ipv6_leak_test.sh` 1–8 |
| DNS leak | Configured resolver pinned; explicit off-tunnel DNS probes blackholed | `leak_test.sh` 4, 7; IPv6 6 |
| TunnelCrack LocalNet | No local-network exception | `leak_test.sh` 9 |
| TunnelCrack ServerIP | Endpoint socket exists only in parent host netns | `leak_test.sh` 10 |
| Route injection | Capabilities cleared; namespace mutation denied | `leak_test.sh` 11; security A4 |
| Implicit address-prefix route | `NOPREFIXROUTE`; explicit routes only | `hardening_test.sh` 4 |
| Peer source spoofing | Datapath source-prefix check drops packet | `hardening_test.sh` 5 |
| Host pathname AF_UNIX broker | `/run` masked and AF_UNIX creation denied | `hardening_test.sh` 1–2 |
| Inherited host socket | All non-stdio descriptors closed | `hardening_test.sh` 3 |
| Nested user namespace | Seccomp rejects `CLONE_NEWUSER`/`unshare` | `security_test.sh` A1 |
| Host namespace `setns` | Seccomp rejects `setns` | `security_test.sh` A2 |
| Session cross-join | State hidden from jail; process/netns identity verified | `security_test.sh` B1–B2 |
| PID reuse during teardown | Start time + netns validation followed by pidfd signalling | `security_test.sh` B5 |
| CVE-2019-14899 virtual-IP probe | Tunnel IP is not local to the physical namespace | `cve_2019_14899_test.sh` |

### CVE-2019-14899 scope

The adjacent attacker first identifies a tunnel IP by delivering a crafted TCP
packet over the physical link and observing a RST. vpnavitus breaks that first
step because the tunnel address exists only in the jailed network namespace.

The regression test contains:

- a positive control where a host-local dummy tunnel address returns five RSTs;
- a capture proving probes for the jailed address reach the victim's physical
  link; and
- an assertion that the jailed address returns no reply.

The suite does not claim a live-connection challenge-ACK test. Blocking virtual-IP
discovery is the structural client-side property under test.

## 4. Persistent-session integrity

State roots and session directories must be owned by the invoking UID with no
group/other access. State files are opened with `O_NOFOLLOW`, must be regular
UID-owned private files, are written mode 0600, and are published atomically.
All read/list/remove paths perform validation.

State records holder and daemon PIDs, `/proc/<pid>/stat` start times, and the
holder netns inode. Format 2 additionally records the six daemon-pinned namespace
fd numbers and inode identities, plus the explicit IPC-sharing policy. Before
joining any namespace, `exec` validates every reopened fd's namespace type and
inode, then rechecks the original holder and daemon pidfds to reject exit/PID
reuse during acquisition. Namespace descriptors are closed before target exec.

Per-session lifecycle locks serialize competing `up`/`down` operations. Process
identity is verified through start times and pidfds; legacy dumpable holders
also permit the old netns-path check. Current nondumpable holders cannot be
inspected through that path. `down` needs only verified process handles, so it
can stop an orphaned holder even after the daemon and its pinned fds disappear.
It signals only through pidfds, never through a possibly recycled numeric PID.

The runtime state mount is hidden inside the jail even when
`--share-host-sockets` is used. A hostile jailed command therefore cannot replace
a session's PID/netns tuple to redirect later `exec` calls.

State written in the older, incomplete identity format is rejected. Complete
legacy identity records remain readable for `down`, but `exec` requires format 2
and its pinned namespace records. Recreate old sessions after upgrading: process
restrictions are not retroactive.

### Focused hardening regressions

`cargo test --locked` uses fresh subprocesses for cwd identity checks and
irreversible dumpability/seccomp checks. It does not exercise peer tracing or
construct an escape payload. `test/lifecycle_test.sh` checks a newly created
holder's policy, normal rootless `exec`/`list`/`down`, masked-cwd rejection,
compatibility mode, descriptor closure, distinct session namespaces, IPv4/IPv6
connectivity, and existing-client failure after datapath termination. Run it in a
disposable outer network namespace; the script itself changes no host network
configuration. These checks are regression evidence, not proof of leak freedom.

## 5. Dependency integrity

The WireGuard engine uses boringtun 0.7 and patched curve25519/ring dependencies.
`Cargo.lock` is committed for reproducible binary builds. The lockfile is resolved
for the declared Rust 1.80 minimum and is tested under that toolchain.

Run `cargo audit` and the Linux suites whenever the dependency graph changes.

## 6. Honest limitations

1. **Endpoint metadata is pre-tunnel.** Hostname resolution and WireGuard
   handshakes occur on the physical network. Prefer an IP-literal endpoint when
   endpoint DNS privacy matters.
2. **The WireGuard peer is trusted.** It sees decrypted traffic and can redirect
   it. Client-side source filtering limits address spoofing but cannot make a
   malicious provider trustworthy.
3. **Strict AF_UNIX denial is intentionally disruptive.** Applications that need
   desktop IPC require `--share-host-sockets`, which permits host-service egress.
4. **The filesystem is shared except for masked runtime/tmp paths.** Host agents
   reacting to file writes remain outside this VPN-routing tool's boundary.
5. **stdio is preserved.** It is a user-requested control/data channel and can
   carry information outside the network namespace.
6. **AppArmor's path profile is otherwise unconfined.** Child hardening comes from
   seccomp, `no_new_privs`, capabilities, namespaces, and mount isolation—not from
   treating the AppArmor attachment as a complete sandbox.
7. **Single peer only.** Multiple `[Peer]` sections are rejected.
8. **Datapath-thread failure is fail-closed but may leave the daemon process alive.**
   The TUN disappears, so traffic stops; status reporting can still be improved.

## 7. Remaining hardening backlog

- Add a daemon health channel so a dead datapath thread immediately tears down
  the holder and updates session status.
- Add an optional IP-literal endpoint override to avoid pre-tunnel DNS.
- Replace or remove the unmaintained transitive `paste` dependency when the
  netlink ecosystem permits it.
- Consider a minimal filesystem/pivot-root mode for users who need protection
  from host file watchers and other non-socket confused deputies.
- Add multi-peer longest-prefix routing only with equivalent inbound/outbound
  cryptokey-routing enforcement.

## Sources

- Appelbaum, Ray, Koscher, Finder. *vpwns: Virtual Pwned Networks.* FOCI 2012.
- Vanhoef et al. *Bypassing Tunnels: Leaking VPN Client Traffic by Abusing Routing
  Tables.* USENIX Security 2023.
- Tolley et al. *CVE-2019-14899: Inferring and Hijacking VPN-Tunneled TCP.*
- Mixon-Baca et al. *Attacking Connection Tracking Frameworks as used by VPNs.*
- Linux `network_namespaces(7)`, `unix(7)`, `pid_namespaces(7)`,
  `pidfd_open(2)`, and `pidfd_send_signal(2)`.
