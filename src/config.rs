//! Parser for `wg-quick(8)` configuration files.
//!
//! Supports the `[Interface]` and `[Peer]` sections used by a typical VPN client
//! profile. Directives that would run scripts or alter host routing (and thus
//! undermine the fail-closed isolation) are rejected rather than ignored.

use std::net::IpAddr;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;

/// A parsed WireGuard key (32 bytes).
pub type Key = [u8; 32];

/// A CIDR: an address plus a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix_len: u8,
}

impl Cidr {
    pub fn network(self) -> Self {
        let addr = match self.addr {
            IpAddr::V4(address) => {
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix_len)
                };
                IpAddr::V4(std::net::Ipv4Addr::from(u32::from(address) & mask))
            }
            IpAddr::V6(address) => {
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix_len)
                };
                IpAddr::V6(std::net::Ipv6Addr::from(u128::from(address) & mask))
            }
        };
        Self { addr, ..self }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                prefix_match(&network.octets(), &address.octets(), self.prefix_len)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                prefix_match(&network.octets(), &address.octets(), self.prefix_len)
            }
            _ => false,
        }
    }
}

fn prefix_match(network: &[u8], address: &[u8], prefix_len: u8) -> bool {
    let whole_bytes = (prefix_len / 8) as usize;
    if network[..whole_bytes] != address[..whole_bytes] {
        return false;
    }
    let remaining = prefix_len % 8;
    if remaining == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - remaining);
    (network[whole_bytes] & mask) == (address[whole_bytes] & mask)
}

#[derive(Debug, Clone)]
pub struct Interface {
    pub private_key: Key,
    pub addresses: Vec<Cidr>,
    pub dns: Vec<IpAddr>,
    pub mtu: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct Peer {
    pub public_key: Key,
    pub preshared_key: Option<Key>,
    /// Endpoint as written in the config (`host:port`); resolved later in the
    /// host network namespace.
    pub endpoint: String,
    pub allowed_ips: Vec<Cidr>,
    pub persistent_keepalive: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub interface: Interface,
    pub peer: Peer,
}

/// Directives we deliberately refuse: they either execute shell commands or
/// reconfigure host routing, both of which can defeat the kill-switch.
const REJECTED_KEYS: &[&str] = &[
    "preup",
    "postup",
    "predown",
    "postdown",
    "table",
    "fwmark",
    "saveconfig",
];

impl Config {
    pub fn from_file(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        Config::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Config> {
        let mut section = Section::None;

        let mut private_key: Option<Key> = None;
        let mut addresses: Vec<Cidr> = Vec::new();
        let mut dns: Vec<IpAddr> = Vec::new();
        let mut mtu: Option<u32> = None;

        let mut public_key: Option<Key> = None;
        let mut preshared_key: Option<Key> = None;
        let mut endpoint: Option<String> = None;
        let mut allowed_ips: Vec<Cidr> = Vec::new();
        let mut keepalive: Option<u16> = None;
        let mut peer_seen = false;

        for (lineno, raw) in text.lines().enumerate() {
            let line = strip_comment(raw).trim();
            if line.is_empty() {
                continue;
            }

            if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                section = match name.trim().to_ascii_lowercase().as_str() {
                    "interface" => Section::Interface,
                    "peer" => {
                        if peer_seen {
                            bail!(
                                "line {}: multiple [Peer] sections are not supported yet",
                                lineno + 1
                            );
                        }
                        peer_seen = true;
                        Section::Peer
                    }
                    other => bail!("line {}: unknown section [{other}]", lineno + 1),
                };
                continue;
            }

            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| anyhow!("line {}: expected `Key = Value`", lineno + 1))?;
            let key_lc = key.trim().to_ascii_lowercase();
            let value = value.trim();

            if REJECTED_KEYS.contains(&key_lc.as_str()) {
                bail!(
                    "line {}: `{}` is not allowed — it can run scripts or alter host routing and \
                     would defeat the fail-closed guarantee",
                    lineno + 1,
                    key.trim()
                );
            }

            match (section, key_lc.as_str()) {
                (Section::Interface, "privatekey") => private_key = Some(parse_key(value)?),
                (Section::Interface, "address") => append_cidrs(&mut addresses, value)?,
                (Section::Interface, "dns") => append_dns(&mut dns, value)?,
                (Section::Interface, "mtu") => mtu = Some(value.parse().context("invalid MTU")?),
                (Section::Interface, "listenport") => {
                    tracing::warn!(
                        "ListenPort is ignored; vpnavitus binds an ephemeral source port"
                    )
                }

                (Section::Peer, "publickey") => public_key = Some(parse_key(value)?),
                (Section::Peer, "presharedkey") => preshared_key = Some(parse_key(value)?),
                (Section::Peer, "endpoint") => endpoint = Some(value.to_string()),
                (Section::Peer, "allowedips") => append_cidrs(&mut allowed_ips, value)?,
                (Section::Peer, "persistentkeepalive") => {
                    let v: u16 = value.parse().context("invalid PersistentKeepalive")?;
                    keepalive = if v == 0 { None } else { Some(v) };
                }

                (Section::None, _) => {
                    bail!(
                        "line {}: `{}` appears before any section header",
                        lineno + 1,
                        key.trim()
                    )
                }
                (_, other) => {
                    bail!("line {}: unknown or misplaced key `{other}`", lineno + 1)
                }
            }
        }

        let interface = Interface {
            private_key: private_key
                .ok_or_else(|| anyhow!("[Interface] PrivateKey is required"))?,
            addresses,
            dns,
            mtu,
        };
        if interface.addresses.is_empty() {
            bail!("[Interface] Address is required (the tunnel needs a source address)");
        }

        let mut normalized_allowed_ips = Vec::new();
        for cidr in allowed_ips.into_iter().map(Cidr::network) {
            if !normalized_allowed_ips.contains(&cidr) {
                normalized_allowed_ips.push(cidr);
            }
        }
        let peer = Peer {
            public_key: public_key.ok_or_else(|| anyhow!("[Peer] PublicKey is required"))?,
            preshared_key,
            endpoint: endpoint.ok_or_else(|| anyhow!("[Peer] Endpoint is required"))?,
            allowed_ips: normalized_allowed_ips,
            persistent_keepalive: keepalive,
        };
        if peer.allowed_ips.is_empty() {
            bail!("[Peer] AllowedIPs is required (with none, all traffic is blackholed)");
        }

        Ok(Config { interface, peer })
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Section {
    None,
    Interface,
    Peer,
}

/// Strip `#` and `;` comments, respecting neither quoting nor escapes (wg-quick
/// keys never contain those characters in valid configs).
fn strip_comment(line: &str) -> &str {
    let cut = line.find(['#', ';']).unwrap_or(line.len());
    &line[..cut]
}

fn parse_key(value: &str) -> Result<Key> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .context("key is not valid base64")?;
    let arr: Key = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("key must decode to 32 bytes, got {}", bytes.len()))?;
    Ok(arr)
}

fn append_cidrs(out: &mut Vec<Cidr>, value: &str) -> Result<()> {
    for item in value.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        out.push(parse_cidr(item)?);
    }
    Ok(())
}

fn parse_cidr(s: &str) -> Result<Cidr> {
    let (addr_str, prefix_str) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let addr: IpAddr = addr_str
        .parse()
        .with_context(|| format!("invalid IP address `{addr_str}`"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix_len = match prefix_str {
        Some(p) => p
            .parse::<u8>()
            .with_context(|| format!("invalid prefix length `{p}`"))?,
        None => max,
    };
    if prefix_len > max {
        bail!("prefix length /{prefix_len} out of range for {addr}");
    }
    Ok(Cidr { addr, prefix_len })
}

fn append_dns(out: &mut Vec<IpAddr>, value: &str) -> Result<()> {
    for item in value.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        match item.parse::<IpAddr>() {
            Ok(ip) => out.push(ip),
            // wg-quick allows search domains in DNS=; we only need resolvers.
            Err(_) => tracing::warn!("ignoring non-IP DNS entry `{item}` (search domains unused)"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
[Interface]
PrivateKey = QOlCgSI7Yv4E3f0z0oT1qZ4l0m8p9k7pQ2yQ0k4h1nc=
Address = 10.64.0.2/32, fc00:bbbb::2/128
DNS = 10.64.0.1, fc00:bbbb::1
MTU = 1420

[Peer]
PublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
";

    #[test]
    fn parses_a_full_config() {
        let c = Config::parse(SAMPLE).expect("sample config should parse");
        assert_eq!(c.interface.addresses.len(), 2);
        assert_eq!(c.interface.dns.len(), 2);
        assert_eq!(c.interface.mtu, Some(1420));
        assert_eq!(c.peer.endpoint, "vpn.example.com:51820");
        assert_eq!(c.peer.allowed_ips.len(), 2);
        assert_eq!(c.peer.persistent_keepalive, Some(25));
        assert!(c.peer.preshared_key.is_none());
    }

    #[test]
    fn rejects_postup() {
        let cfg = format!("{SAMPLE}PostUp = iptables -A FORWARD -j ACCEPT\n");
        let err = Config::parse(&cfg)
            .expect_err("PostUp must be rejected")
            .to_string();
        assert!(err.contains("PostUp"), "got: {err}");
    }

    #[test]
    fn rejects_table_directive() {
        let cfg = format!("{SAMPLE}Table = off\n");
        assert!(Config::parse(&cfg).is_err());
    }

    #[test]
    fn strips_comments() {
        let c = Config::parse(
            "[Interface]\nPrivateKey = QOlCgSI7Yv4E3f0z0oT1qZ4l0m8p9k7pQ2yQ0k4h1nc= # mine\n\
             Address = 10.0.0.2/32\n[Peer]\nPublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\n\
             Endpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n",
        )
        .expect("commented config should parse");
        assert_eq!(c.interface.addresses[0].prefix_len, 32);
    }

    #[test]
    fn requires_allowed_ips() {
        let cfg = "[Interface]\nPrivateKey = QOlCgSI7Yv4E3f0z0oT1qZ4l0m8p9k7pQ2yQ0k4h1nc=\n\
                   Address = 10.0.0.2/32\n[Peer]\n\
                   PublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\nEndpoint = 1.2.3.4:51820\n";
        assert!(Config::parse(cfg).is_err());
    }

    #[test]
    fn bare_ip_allowed_ip_gets_host_prefix() {
        let c = parse_cidr("10.0.0.5").expect("test CIDR should parse");
        assert_eq!(c.prefix_len, 32);
    }

    #[test]
    fn normalizes_and_deduplicates_allowed_ips() {
        let parsed = Config::parse(&SAMPLE.replace(
            "AllowedIPs = 0.0.0.0/0, ::/0",
            "AllowedIPs = 10.9.0.7/24, 10.9.0.0/24, ::/0",
        ))
        .expect("test config should parse");
        assert_eq!(parsed.peer.allowed_ips.len(), 2);
        assert_eq!(
            parsed.peer.allowed_ips[0].addr,
            "10.9.0.0".parse::<IpAddr>().expect("test IP")
        );
    }

    #[test]
    fn cidr_contains_only_matching_family_and_prefix() {
        let ip = |value: &str| value.parse().expect("test IP should parse");
        let v4 = parse_cidr("10.20.0.0/16").expect("test CIDR should parse");
        assert!(v4.contains(ip("10.20.4.5")));
        assert!(!v4.contains(ip("10.21.4.5")));
        assert!(!v4.contains(ip("2001:db8::1")));

        let v6 = parse_cidr("2001:db8:1::/48").expect("test CIDR should parse");
        assert!(v6.contains(ip("2001:db8:1::99")));
        assert!(!v6.contains(ip("2001:db8:2::99")));
    }
}
