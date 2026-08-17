//! Outbound UDP socket for the encrypted WireGuard transport.
//!
//! This socket is created and bound in the **host** network namespace (the parent
//! process never joins the child's netns), so encrypted packets egress via the
//! real uplink — never through the tunnel itself.

use std::net::{SocketAddr, ToSocketAddrs, UdpSocket as StdUdpSocket};

use anyhow::{anyhow, Context, Result};
use mio::net::UdpSocket;

/// Resolve `endpoint` (`host:port`) in the host netns, preferring an address
/// family that matches; returns the first usable address.
pub fn resolve_endpoint(endpoint: &str) -> Result<SocketAddr> {
    endpoint
        .to_socket_addrs()
        .with_context(|| format!("resolving endpoint `{endpoint}`"))?
        .next()
        .ok_or_else(|| anyhow!("endpoint `{endpoint}` resolved to no addresses"))
}

/// Bind an ephemeral UDP socket in the current (host) netns and `connect` it to
/// `endpoint`, returning a non-blocking `mio` socket ready for the event loop.
pub fn connect(endpoint: SocketAddr) -> Result<UdpSocket> {
    // Bind to the unspecified address of the same family as the endpoint.
    let bind_addr: SocketAddr = match endpoint {
        SocketAddr::V4(_) => "0.0.0.0:0".parse().expect("valid literal"),
        SocketAddr::V6(_) => "[::]:0".parse().expect("valid literal"),
    };
    let std_sock = StdUdpSocket::bind(bind_addr)
        .with_context(|| format!("binding UDP source socket ({bind_addr})"))?;
    std_sock
        .connect(endpoint)
        .with_context(|| format!("connecting UDP socket to {endpoint}"))?;
    std_sock
        .set_nonblocking(true)
        .context("setting UDP socket non-blocking")?;
    Ok(UdpSocket::from_std(std_sock))
}
