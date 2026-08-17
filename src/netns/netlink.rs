//! Minimal `rtnetlink(7)` client.
//!
//! Ported from oniux's `src/netlink.rs`. Each operation opens and closes its own
//! netlink socket so that no privileged socket lingers after capabilities are
//! dropped. `set_default_gateway` has been generalized into [`add_route`] so that
//! each WireGuard `AllowedIPs` entry can be installed as its own route.

use std::net::IpAddr;

use netlink_packet_core::{
    ErrorMessage, NetlinkDeserializable, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    NetlinkSerializable, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST,
};
use netlink_packet_route::{
    address::{AddressAttribute, AddressFlags, AddressMessage},
    link::{LinkAttribute, LinkFlags, LinkMessage},
    route::{RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteScope, RouteType},
    AddressFamily, RouteNetlinkMessage,
};
use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};
use thiserror::Error;
use tracing::debug;

const DEFAULT_BUF_SIZE: usize = 4096;

#[derive(Error, Debug)]
pub enum NetlinkError {
    #[error("I/O error: {0}")]
    IO(#[from] std::io::Error),
    #[error("netlink sent {found} bytes instead of {expected} bytes")]
    Send { expected: usize, found: usize },
    #[error("netlink message couldn't be deserialized: {0}")]
    Decode(String),
    #[error("{0}")]
    Internal(String),
    #[error("interface {name} does not seem to exist")]
    MissingInterface { name: String },
}

/// Create and bind a netlink socket.
fn create_socket(protocol: isize) -> Result<Socket, NetlinkError> {
    let mut socket = Socket::new(protocol)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    Ok(socket)
}

/// Send `msg`, ensuring the full buffer is written.
fn send<I: NetlinkSerializable>(
    socket: &mut Socket,
    msg: &NetlinkMessage<I>,
) -> Result<(), NetlinkError> {
    let mut buf = vec![0; msg.header.length as usize];
    msg.serialize(&mut buf);
    let n = socket.send(&buf[..], 0)?;
    if n != buf.len() {
        return Err(NetlinkError::Send {
            found: n,
            expected: buf.len(),
        });
    }
    Ok(())
}

/// Receive one message and deserialize it into `I`.
fn recv<I: NetlinkDeserializable>(socket: &mut Socket) -> Result<NetlinkMessage<I>, NetlinkError> {
    let mut buf = vec![0_u8; DEFAULT_BUF_SIZE];
    socket.recv(&mut &mut buf[..], 0)?;
    NetlinkMessage::deserialize(&buf).map_err(|e| NetlinkError::Decode(e.to_string()))
}

/// Check that a netlink response is a zero-code ACK.
fn expect_ack(resp: NetlinkMessage<RouteNetlinkMessage>, ctx: &str) -> Result<(), NetlinkError> {
    match resp.payload {
        NetlinkPayload::Error(ErrorMessage { code: None, .. }) => Ok(()),
        e => Err(NetlinkError::Internal(format!(
            "netlink failed while {ctx}: {e:?}"
        ))),
    }
}

/// Return the kernel index of the interface named `name`.
pub fn get_index(name: &str) -> Result<u32, NetlinkError> {
    let mut socket = create_socket(NETLINK_ROUTE)?;

    let mut link_msg = LinkMessage::default();
    link_msg.attributes.push(LinkAttribute::IfName(name.into()));
    let mut msg = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::from(RouteNetlinkMessage::GetLink(link_msg)),
    );
    msg.header.flags = NLM_F_REQUEST;
    msg.header.sequence_number = 1;
    msg.finalize();

    send(&mut socket, &msg)?;
    let resp: NetlinkMessage<RouteNetlinkMessage> = recv(&mut socket)?;

    let resp = match resp.payload {
        NetlinkPayload::InnerMessage(msg) => msg,
        _ => {
            return Err(NetlinkError::Internal(
                "did not receive NetlinkPayload::InnerMessage".to_string(),
            ))
        }
    };
    let resp = match resp {
        RouteNetlinkMessage::NewLink(msg) => msg,
        _ => {
            return Err(NetlinkError::Internal(
                "inner message is not RouteNetlinkMessage::NewLink".to_string(),
            ))
        }
    };

    let exists = resp.attributes.iter().any(|attr| match attr {
        LinkAttribute::IfName(iname) => iname == name,
        _ => false,
    });
    if !exists {
        return Err(NetlinkError::MissingInterface {
            name: name.to_string(),
        });
    }

    Ok(resp.header.index)
}

/// Bring the interface `index` up.
pub fn set_up(index: u32) -> Result<(), NetlinkError> {
    let mut socket = create_socket(NETLINK_ROUTE)?;

    let mut link_msg = LinkMessage::default();
    link_msg.header.index = index;
    link_msg.header.flags = LinkFlags::Up;
    link_msg.header.change_mask = LinkFlags::Up;
    let mut msg = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::from(RouteNetlinkMessage::SetLink(link_msg)),
    );
    msg.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE;
    msg.finalize();

    send(&mut socket, &msg)?;
    let resp: NetlinkMessage<RouteNetlinkMessage> = recv(&mut socket)?;
    expect_ack(resp, &format!("setting {index} UP"))?;
    debug!("set interface {index} UP");
    Ok(())
}

/// Set the MTU of interface `index`.
pub fn set_mtu(index: u32, mtu: u32) -> Result<(), NetlinkError> {
    let mut socket = create_socket(NETLINK_ROUTE)?;

    let mut link_msg = LinkMessage::default();
    link_msg.header.index = index;
    link_msg.attributes.push(LinkAttribute::Mtu(mtu));
    let mut msg = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::from(RouteNetlinkMessage::SetLink(link_msg)),
    );
    msg.header.flags = NLM_F_REQUEST | NLM_F_ACK;
    msg.finalize();

    send(&mut socket, &msg)?;
    let resp: NetlinkMessage<RouteNetlinkMessage> = recv(&mut socket)?;
    expect_ack(resp, &format!("setting MTU {mtu} on {index}"))?;
    debug!("set MTU {mtu} on {index}");
    Ok(())
}

/// Add address `addr/prefix_len` to interface `index`.
pub fn add_address(index: u32, addr: IpAddr, prefix_len: u8) -> Result<(), NetlinkError> {
    let mut socket = create_socket(NETLINK_ROUTE)?;

    let mut addr_msg = AddressMessage::default();
    addr_msg.header.prefix_len = prefix_len;
    addr_msg.header.index = index;
    addr_msg.header.family = match addr {
        IpAddr::V4(_) => AddressFamily::Inet,
        IpAddr::V6(_) => AddressFamily::Inet6,
    };
    addr_msg.attributes.push(AddressAttribute::Address(addr));
    addr_msg.attributes.push(AddressAttribute::Local(addr));
    // Kernel-generated connected routes can be broader than peer AllowedIPs.
    // Install only the explicit routes assembled by child_main.
    addr_msg
        .attributes
        .push(AddressAttribute::Flags(AddressFlags::Noprefixroute));

    let mut msg = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::from(RouteNetlinkMessage::NewAddress(addr_msg)),
    );
    msg.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE;
    msg.finalize();

    send(&mut socket, &msg)?;
    let resp: NetlinkMessage<RouteNetlinkMessage> = recv(&mut socket)?;
    expect_ack(resp, &format!("adding {addr}/{prefix_len} to {index}"))?;
    debug!("added {addr}/{prefix_len} to {index}");
    Ok(())
}

/// Install a device route out of interface `oif`.
///
/// `dest` is the destination prefix; `None` installs a default route
/// (`0.0.0.0/0` or `::/0`, selected by `af`). This is a device route with no
/// gateway address — appropriate for a point-to-point TUN.
pub fn add_route(
    oif: u32,
    af: AddressFamily,
    dest: Option<(IpAddr, u8)>,
) -> Result<(), NetlinkError> {
    let mut socket = create_socket(NETLINK_ROUTE)?;

    let mut route_msg = RouteMessage::default();
    route_msg.header.table = RouteHeader::RT_TABLE_MAIN;
    route_msg.header.protocol = RouteProtocol::Static;
    route_msg.header.scope = RouteScope::Universe;
    route_msg.header.kind = RouteType::Unicast;
    route_msg.header.address_family = af;

    if let Some((addr, prefix_len)) = dest {
        route_msg.header.destination_prefix_length = prefix_len;
        route_msg
            .attributes
            .push(RouteAttribute::Destination(route_destination(addr)));
    }
    route_msg.attributes.push(RouteAttribute::Oif(oif));

    let mut msg = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::from(RouteNetlinkMessage::NewRoute(route_msg)),
    );
    msg.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE;
    msg.finalize();

    send(&mut socket, &msg)?;
    let resp: NetlinkMessage<RouteNetlinkMessage> = recv(&mut socket)?;
    let what = dest
        .map(|(a, p)| format!("route {a}/{p} via if{oif}"))
        .unwrap_or_else(|| format!("default route via if{oif} ({af:?})"));
    expect_ack(resp, &format!("adding {what}"))?;
    debug!("added {what}");
    Ok(())
}

/// Wrap an [`IpAddr`] into the `RouteAddress` used by `RouteAttribute::Destination`.
fn route_destination(addr: IpAddr) -> netlink_packet_route::route::RouteAddress {
    use netlink_packet_route::route::RouteAddress;
    match addr {
        IpAddr::V4(v4) => RouteAddress::Inet(v4),
        IpAddr::V6(v6) => RouteAddress::Inet6(v6),
    }
}
