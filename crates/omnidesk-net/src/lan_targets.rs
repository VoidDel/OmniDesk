//! The computers and ports a host forwards connections to.

use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::str::FromStr;

/// One allowed destination, written `host`, `host:port` or `host:first-last`. The host is an
/// address, a network (`192.168.1.0/24`), a name or `*`. IPv6 with a port needs brackets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanTarget {
    host: HostPattern,
    ports: RangeInclusive<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HostPattern {
    Any,
    Network { address: IpAddr, prefix: u8 },
    Name(String),
}

impl LanTarget {
    /// Whether a connection to `port` of `address` is allowed. `name` is the host as the
    /// controller asked for it.
    pub fn allows(&self, name: &str, address: IpAddr, port: u16) -> bool {
        self.ports.contains(&port)
            && match &self.host {
                HostPattern::Any => true,
                HostPattern::Name(allowed) => {
                    allowed.eq_ignore_ascii_case(name.trim_end_matches('.'))
                }
                HostPattern::Network {
                    address: network,
                    prefix,
                } => in_network(address.to_canonical(), *network, *prefix),
            }
    }
}

fn in_network(address: IpAddr, network: IpAddr, prefix: u8) -> bool {
    let differs = |a: u128, b: u128, width: u32| {
        (a ^ b)
            .checked_shr(width - u32::from(prefix))
            .unwrap_or_default()
            != 0
    };
    match (address, network) {
        (IpAddr::V4(a), IpAddr::V4(n)) => !differs(a.to_bits().into(), n.to_bits().into(), 32),
        (IpAddr::V6(a), IpAddr::V6(n)) => !differs(a.to_bits(), n.to_bits(), 128),
        _ => false,
    }
}

impl FromStr for LanTarget {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let text = text.trim();
        let (host, ports) = if let Some(rest) = text.strip_prefix('[') {
            let (host, rest) = rest.split_once(']').ok_or(())?;
            match rest {
                "" => (host, None),
                _ => (host, Some(rest.strip_prefix(':').ok_or(())?)),
            }
        } else {
            match text.split_once(':') {
                // Several colons without brackets: an IPv6 address or network.
                Some((_, rest)) if rest.contains(':') => (text, None),
                Some((host, ports)) => (host, Some(ports)),
                None => (text, None),
            }
        };
        Ok(Self {
            host: parse_host(host)?,
            ports: ports.map_or(Ok(1..=u16::MAX), parse_ports)?,
        })
    }
}

fn parse_host(host: &str) -> Result<HostPattern, ()> {
    if host == "*" {
        return Ok(HostPattern::Any);
    }
    let (address, prefix) = match host.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix.parse::<u8>().map_err(|_| ())?)),
        None => (host, None),
    };
    if let Ok(address) = address.parse::<IpAddr>() {
        let width = if address.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(width);
        return (prefix <= width)
            .then_some(HostPattern::Network { address, prefix })
            .ok_or(());
    }
    let is_name = prefix.is_none()
        && !address.is_empty()
        // A mistyped address must not pass for a name.
        && address.contains(|c: char| c.is_ascii_alphabetic())
        && address
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'));
    is_name
        .then(|| HostPattern::Name(address.trim_end_matches('.').to_owned()))
        .ok_or(())
}

fn parse_ports(ports: &str) -> Result<RangeInclusive<u16>, ()> {
    let (first, last) = ports.split_once('-').unwrap_or((ports, ports));
    let parse = |port: &str| port.trim().parse::<u16>().ok().filter(|p| *p > 0).ok_or(());
    let (first, last) = (parse(first)?, parse(last)?);
    (first <= last).then_some(first..=last).ok_or(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allows(target: &str, name: &str, address: &str, port: u16) -> bool {
        target
            .parse::<LanTarget>()
            .unwrap()
            .allows(name, address.parse().unwrap(), port)
    }

    #[test]
    fn addresses_networks_names_and_ports_are_matched() {
        assert!(allows("192.168.1.10", "192.168.1.10", "192.168.1.10", 22));
        assert!(!allows("192.168.1.10", "192.168.1.11", "192.168.1.11", 22));
        assert!(allows("10.0.0.0/8:3389", "pc", "10.200.3.4", 3389));
        assert!(!allows("10.0.0.0/8:3389", "pc", "10.200.3.4", 445));
        assert!(!allows("10.0.0.0/8", "pc", "11.0.0.1", 445));
        assert!(allows("0.0.0.0/0:80-90", "x", "1.2.3.4", 90));
        assert!(!allows("0.0.0.0/0:80-90", "x", "1.2.3.4", 91));
        assert!(allows("NAS.local:22", "nas.local.", "10.0.0.5", 22));
        assert!(!allows("nas.local", "nas", "10.0.0.5", 22));
        assert!(allows("[fd00::/8]:22", "x", "fd12::1", 22));
        assert!(allows("fd00::1", "x", "fd00::1", 22));
        assert!(!allows("fd00::/8", "x", "fe80::1", 22));
        // The same IPv4 address written as IPv6.
        assert!(allows("10.0.0.0/8", "x", "::ffff:10.1.1.1", 22));
        assert!(allows("*:443", "x", "10.0.0.5", 443));
    }

    #[test]
    fn mistakes_are_rejected_instead_of_allowing_more() {
        for text in [
            "",
            "10.0.0.0/33",
            "fd00::/129",
            "10.0.0.256",
            "nas.local/24",
            "pc:0",
            "pc:90-80",
            "pc:http",
            "pc:",
            "[fd00::1",
            "[fd00::1]22",
            "two words",
        ] {
            assert!(text.parse::<LanTarget>().is_err(), "{text}");
        }
    }
}
