//! The userspace WireGuard datapath.
//!
//! Runs in the parent process (host netns). It owns:
//!   * the TUN fd received from the isolated child (plaintext side), and
//!   * the UDP socket to the WireGuard endpoint (ciphertext side).
//!
//! A single-threaded `mio` event loop drives boringtun's Noise state machine:
//!   TUN -> encapsulate -> UDP, and UDP -> decapsulate -> TUN, with a periodic
//!   timer tick for handshakes, keepalives, and rekeying.

use std::net::IpAddr;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::sync::mpsc::SyncSender;
use std::time::Duration;

use anyhow::{Context, Result};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use nix::errno::Errno;
use nix::libc;
use nix::unistd;
use tracing::{debug, error, trace, warn};

use crate::config::{Cidr, Config};
use crate::wg::socket;

const TUN: Token = Token(0);
const UDP: Token = Token(1);

/// Timer granularity. boringtun's timers operate at ~100ms resolution.
const TICK: Duration = Duration::from_millis(250);

/// Max plaintext/ciphertext buffer. TUN frames are bounded by the MTU, WG
/// transport packets are bounded similarly; 64 KiB is comfortably safe.
const BUF: usize = 65_536;
/// Encapsulation adds a WireGuard header + auth tag; give the destination slack.
const DST: usize = BUF + 128;

/// Everything the datapath needs, extracted from the parsed config.
pub struct EngineParams {
    pub tun_fd: OwnedFd,
    pub private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub keepalive: Option<u16>,
    pub endpoint: String,
    pub allowed_ips: Vec<Cidr>,
}

impl EngineParams {
    pub fn from_config(config: &Config, tun_fd: OwnedFd) -> Self {
        EngineParams {
            tun_fd,
            private_key: config.interface.private_key,
            peer_public_key: config.peer.public_key,
            preshared_key: config.peer.preshared_key,
            keepalive: config.peer.persistent_keepalive,
            endpoint: config.peer.endpoint.clone(),
            allowed_ips: config.peer.allowed_ips.clone(),
        }
    }
}

/// Run the datapath until a fatal error. `ready` is signalled exactly once, when
/// the first handshake completes, so the parent can release the child command.
pub fn run(params: EngineParams, ready: SyncSender<()>) -> Result<()> {
    let endpoint = socket::resolve_endpoint(&params.endpoint)?;
    debug!("resolved endpoint {} -> {endpoint}", params.endpoint);
    let mut udp = socket::connect(endpoint)?;

    let mut tunn = Tunn::new(
        StaticSecret::from(params.private_key),
        PublicKey::from(params.peer_public_key),
        params.preshared_key,
        params.keepalive,
        0,
        None,
    );

    let tun_fd: RawFd = params.tun_fd.as_raw_fd();
    set_nonblocking(tun_fd).context("making TUN fd non-blocking")?;

    let mut poll = Poll::new().context("creating mio poll")?;
    poll.registry()
        .register(&mut SourceFd(&tun_fd), TUN, Interest::READABLE)
        .context("registering TUN with poll")?;
    poll.registry()
        .register(&mut udp, UDP, Interest::READABLE)
        .context("registering UDP socket with poll")?;

    let mut events = Events::with_capacity(64);
    let mut src = vec![0u8; BUF];
    let mut dst = vec![0u8; DST];
    let mut ready_signalled = false;

    // Proactively initiate the handshake so the tunnel comes up before the
    // jailed command produces any traffic (the readiness gate depends on this).
    match tunn.format_handshake_initiation(&mut dst, false) {
        TunnResult::WriteToNetwork(packet) => send_udp(&mut udp, packet),
        TunnResult::Err(e) => warn!("initial handshake init failed: {e:?}"),
        _ => {}
    }

    loop {
        poll.poll(&mut events, Some(TICK)).or_else(|e| {
            // Poll can be interrupted by signals; treat EINTR as a spurious wake.
            if e.kind() == std::io::ErrorKind::Interrupted {
                Ok(())
            } else {
                Err(e)
            }
        })?;

        // Timer tick (also fires on the poll timeout with an empty event set).
        match tunn.update_timers(&mut dst) {
            TunnResult::WriteToNetwork(packet) => send_udp(&mut udp, packet),
            TunnResult::Err(e) => {
                // Connection-expiry style errors are recoverable: a fresh
                // handshake will be initiated on the next outbound packet.
                warn!("timer update: {e:?}");
            }
            _ => {}
        }

        for event in events.iter() {
            match event.token() {
                TUN => drain_tun(
                    tun_fd,
                    &mut udp,
                    &mut tunn,
                    &params.allowed_ips,
                    &mut src,
                    &mut dst,
                ),
                UDP => drain_udp(
                    tun_fd,
                    &mut udp,
                    &mut tunn,
                    &params.allowed_ips,
                    &mut src,
                    &mut dst,
                ),
                _ => unreachable!(),
            }
        }

        if !ready_signalled && tunn.time_since_last_handshake().is_some() {
            debug!("first WireGuard handshake complete; tunnel is up");
            // If the receiver is gone the parent already moved on; ignore.
            let _ = ready.try_send(());
            ready_signalled = true;
        }
    }
}

/// Read all queued plaintext packets from the TUN, encapsulate, and send.
fn drain_tun(
    tun_fd: RawFd,
    udp: &mut mio::net::UdpSocket,
    tunn: &mut Tunn,
    allowed_ips: &[Cidr],
    src: &mut [u8],
    dst: &mut [u8],
) {
    let borrowed = unsafe { BorrowedFd::borrow_raw(tun_fd) };
    loop {
        match unistd::read(borrowed, src) {
            Ok(0) => break,
            Ok(n) => {
                let packet = &src[..n];
                let Some(destination) = packet_destination(packet) else {
                    warn!("dropping malformed outbound IP packet from TUN");
                    continue;
                };
                if !allowed_ips.iter().any(|cidr| cidr.contains(destination)) {
                    warn!("dropping outbound packet to {destination}: outside AllowedIPs");
                    continue;
                }
                match tunn.encapsulate(packet, dst) {
                    TunnResult::WriteToNetwork(packet) => send_udp(udp, packet),
                    TunnResult::Err(e) => trace!("encapsulate: {e:?}"),
                    TunnResult::Done => {}
                    _ => {}
                }
            }
            // EWOULDBLOCK == EAGAIN on Linux.
            Err(Errno::EAGAIN) => break,
            Err(Errno::EINTR) => continue,
            Err(e) => {
                error!("TUN read error: {e}");
                break;
            }
        }
    }
}

/// Read all queued ciphertext datagrams from the UDP socket, decapsulate, and
/// write plaintext back to the TUN (flushing any queued handshake responses).
fn drain_udp(
    tun_fd: RawFd,
    udp: &mut mio::net::UdpSocket,
    tunn: &mut Tunn,
    allowed_ips: &[Cidr],
    src: &mut [u8],
    dst: &mut [u8],
) {
    loop {
        match udp.recv(src) {
            Ok(n) => handle_incoming(tun_fd, udp, tunn, allowed_ips, &src[..n], dst),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                error!("UDP recv error: {e}");
                break;
            }
        }
    }
}

fn handle_incoming(
    tun_fd: RawFd,
    udp: &mut mio::net::UdpSocket,
    tunn: &mut Tunn,
    allowed_ips: &[Cidr],
    datagram: &[u8],
    dst: &mut [u8],
) {
    match tunn.decapsulate(None, datagram, dst) {
        TunnResult::WriteToNetwork(packet) => {
            send_udp(udp, packet);
            // boringtun may have more queued packets after a handshake message;
            // flush them by calling decapsulate with an empty payload.
            loop {
                let mut flush = [0u8; DST];
                match tunn.decapsulate(None, &[], &mut flush) {
                    TunnResult::WriteToNetwork(p) => send_udp(udp, p),
                    _ => break,
                }
            }
        }
        TunnResult::WriteToTunnelV4(packet, source) => {
            let source = IpAddr::V4(source);
            if allowed_ips.iter().any(|cidr| cidr.contains(source)) {
                write_tun(tun_fd, packet);
            } else {
                warn!("dropping authenticated inbound packet from {source}: outside AllowedIPs");
            }
        }
        TunnResult::WriteToTunnelV6(packet, source) => {
            let source = IpAddr::V6(source);
            if allowed_ips.iter().any(|cidr| cidr.contains(source)) {
                write_tun(tun_fd, packet);
            } else {
                warn!("dropping authenticated inbound packet from {source}: outside AllowedIPs");
            }
        }
        TunnResult::Err(e) => trace!("decapsulate: {e:?}"),
        TunnResult::Done => {}
    }
}

fn packet_destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => {
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if header_len < 20 || total_len < header_len || total_len > packet.len() {
                return None;
            }
            Some(IpAddr::V4(std::net::Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            )))
        }
        Some(6) if packet.len() >= 40 => {
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if 40 + payload_len > packet.len() {
                return None;
            }
            let bytes: [u8; 16] = packet[24..40].try_into().ok()?;
            Some(IpAddr::V6(std::net::Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

fn send_udp(udp: &mut mio::net::UdpSocket, packet: &[u8]) {
    match udp.send(packet) {
        Ok(_) => {}
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            // Dropping an outbound WG packet is safe: handshakes retransmit and
            // data packets are the caller's responsibility to retransmit (TCP).
            trace!("UDP send would block; dropping packet");
        }
        Err(e) => warn!("UDP send error: {e}"),
    }
}

fn write_tun(tun_fd: RawFd, packet: &[u8]) {
    let borrowed = unsafe { BorrowedFd::borrow_raw(tun_fd) };
    match unistd::write(borrowed, packet) {
        Ok(_) => {}
        Err(Errno::EAGAIN) => trace!("TUN write would block; dropping"),
        Err(e) => warn!("TUN write error: {e}"),
    }
}

fn set_nonblocking(fd: RawFd) -> std::io::Result<()> {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ipv4_and_ipv6_destinations() {
        let mut v4 = [0u8; 20];
        v4[0] = 0x45;
        v4[2..4].copy_from_slice(&20u16.to_be_bytes());
        v4[16..20].copy_from_slice(&[203, 0, 113, 9]);
        assert_eq!(
            packet_destination(&v4),
            Some("203.0.113.9".parse().expect("test IPv4 should parse"))
        );

        let mut v6 = [0u8; 40];
        v6[0] = 0x60;
        let destination: std::net::Ipv6Addr =
            "2001:db8::9".parse().expect("test IPv6 should parse");
        v6[24..40].copy_from_slice(&destination.octets());
        assert_eq!(packet_destination(&v6), Some(IpAddr::V6(destination)));
    }

    #[test]
    fn rejects_malformed_ip_packets() {
        assert_eq!(packet_destination(&[]), None);
        assert_eq!(packet_destination(&[0x44; 20]), None);
        assert_eq!(packet_destination(&[0x60; 39]), None);
        assert_eq!(packet_destination(&[0x70; 40]), None);
    }
}
