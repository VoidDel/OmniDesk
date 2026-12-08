//! Lightweight pure-Rust Stage-L1 automatic port mapper supporting:
//! - **PCP (RFC 6887)** UDP port mapping (`gateway:5351/udp`)
//! - **NAT-PMP (RFC 6886)** UDP port mapping (`gateway:5351/udp`)
//! - **UPnP IGD (SSDP M-SEARCH + SOAP `AddPortMapping` / `GetExternalIPAddress`)**
//!
//! Includes background lease renewal (`PortMapLeaseGuard`) so mapped public endpoints
//! stay valid for long-lived unattended hosts and sessions without extra external crates.

use parking_lot::RwLock;
use rand::RngCore;
use rand::rngs::OsRng;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

const PCP_NATPMP_PORT: u16 = 5351;
const PCP_VERSION: u8 = 2;
const PCP_OPCODE_MAP: u8 = 1;
const PCP_OPCODE_MAP_RESP: u8 = 0x81;
const NATPMP_VERSION: u8 = 0;
const NATPMP_OPCODE_EXT_ADDR: u8 = 0;
const NATPMP_OPCODE_MAP_UDP: u8 = 1;
const SSDP_MULTICAST_V4: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);

/// Protocol that successfully provisioned an external UDP mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortMapProtocol {
    Pcp,
    NatPmp,
    UpnpIgd,
}

/// Active external port mapping lease returned by a gateway router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMappingLease {
    pub protocol: PortMapProtocol,
    pub gateway: IpAddr,
    pub internal_port: u16,
    pub external_addr: SocketAddr,
    pub lifetime_secs: u32,
    pub pcp_nonce: Option<[u8; 12]>,
    pub upnp_control_url: Option<String>,
    pub upnp_service_type: Option<String>,
}

/// RAII handle keeping a background port-mapping renewal task alive until dropped.
pub struct PortMapLeaseGuard {
    renew_task: Option<JoinHandle<()>>,
    mapped_addr: Arc<RwLock<Option<SocketAddr>>>,
    lease: Option<PortMappingLease>,
}

impl PortMapLeaseGuard {
    pub fn empty() -> Self {
        Self {
            renew_task: None,
            mapped_addr: Arc::new(RwLock::new(None)),
            lease: None,
        }
    }

    pub fn mapped_addr(&self) -> Option<SocketAddr> {
        *self.mapped_addr.read()
    }

    pub fn lease(&self) -> Option<&PortMappingLease> {
        self.lease.as_ref()
    }

    pub fn shared_addr(&self) -> Arc<RwLock<Option<SocketAddr>>> {
        Arc::clone(&self.mapped_addr)
    }
}

impl Drop for PortMapLeaseGuard {
    fn drop(&mut self) {
        if let Some(task) = self.renew_task.take() {
            task.abort();
        }
    }
}

/// Picks the best local private IPv4 address for gateway mapping requests.
pub fn primary_local_ipv4() -> Option<Ipv4Addr> {
    let ifs = if_addrs::get_if_addrs().ok()?;
    let mut fallback = None;
    for iface in ifs {
        if iface.is_loopback() {
            continue;
        }
        if let IpAddr::V4(v4) = iface.ip() {
            let o = v4.octets();
            if v4.is_link_local()
                || v4.is_unspecified()
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
            {
                continue;
            }
            if v4.is_private() {
                return Some(v4);
            }
            if fallback.is_none() {
                fallback = Some(v4);
            }
        }
    }
    fallback
}

/// Discovers candidate default IPv4 gateway addresses (Linux `/proc/net/route` + private subnet `.1`/`.254`).
pub fn discover_gateway_candidates() -> Vec<Ipv4Addr> {
    let mut gateways = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |ip: Ipv4Addr| {
        if !ip.is_unspecified() && !ip.is_loopback() && seen.insert(ip) {
            gateways.push(ip);
        }
    };

    #[cfg(target_os = "linux")]
    {
        if let Ok(route_table) = std::fs::read_to_string("/proc/net/route") {
            for line in route_table.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 3 && cols[1] == "00000000" {
                    if let Ok(raw) = u32::from_str_radix(cols[2], 16) {
                        // `/proc/net/route` stores IPv4 in host-endian hex on little-endian Linux.
                        let b = raw.to_le_bytes();
                        push(Ipv4Addr::new(b[0], b[1], b[2], b[3]));
                    }
                }
            }
        }
    }

    if let Ok(ifs) = if_addrs::get_if_addrs() {
        for iface in ifs {
            if iface.is_loopback() {
                continue;
            }
            if let IpAddr::V4(v4) = iface.ip() {
                let o = v4.octets();
                if v4.is_private() && !(o[0] == 198 && (o[1] == 18 || o[1] == 19)) {
                    push(Ipv4Addr::new(o[0], o[1], o[2], 1));
                    push(Ipv4Addr::new(o[0], o[1], o[2], 254));
                }
            }
        }
    }

    gateways
}

/// Encodes an RFC 6887 PCP MAP request (60 bytes) for a UDP port.
pub fn encode_pcp_map_request(
    client_ip: Ipv4Addr,
    nonce: [u8; 12],
    internal_port: u16,
    suggested_external_port: u16,
    lifetime_secs: u32,
) -> [u8; 60] {
    let mut pkt = [0u8; 60];
    pkt[0] = PCP_VERSION;
    pkt[1] = PCP_OPCODE_MAP;
    // bytes 2..4 reserved
    pkt[4..8].copy_from_slice(&lifetime_secs.to_be_bytes());
    // Client IP as IPv4-mapped IPv6 (`::ffff:a.b.c.d`)
    pkt[18] = 0xFF;
    pkt[19] = 0xFF;
    pkt[20..24].copy_from_slice(&client_ip.octets());
    // MAP opcode payload (36 bytes at 24..60)
    pkt[24..36].copy_from_slice(&nonce);
    pkt[36] = 17; // UDP
    // 37..40 reserved
    pkt[40..42].copy_from_slice(&internal_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&suggested_external_port.to_be_bytes());
    // Suggested external IP = ::ffff:0.0.0.0
    pkt[54] = 0xFF;
    pkt[55] = 0xFF;
    pkt
}

/// Parses an RFC 6887 PCP MAP response, returning `(external_addr, assigned_lifetime_secs)`.
pub fn decode_pcp_map_response(
    raw: &[u8],
    expected_nonce: &[u8; 12],
) -> Result<(SocketAddr, u32), String> {
    if raw.len() < 60 {
        return Err(format!("PCP response too short ({} bytes)", raw.len()));
    }
    if raw[0] != PCP_VERSION || raw[1] != PCP_OPCODE_MAP_RESP {
        return Err(format!(
            "unexpected PCP header version={} opcode=0x{:02x}",
            raw[0], raw[1]
        ));
    }
    if raw[3] != 0 {
        return Err(format!("PCP gateway returned error code {}", raw[3]));
    }
    if &raw[24..36] != expected_nonce {
        return Err("PCP response nonce mismatch".to_owned());
    }
    let lifetime = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let ext_port = u16::from_be_bytes([raw[42], raw[43]]);
    if ext_port == 0 {
        return Err("PCP returned external port 0".to_owned());
    }
    let ext_ip_bytes: [u8; 16] = raw[44..60]
        .try_into()
        .map_err(|_| "invalid PCP IP slice".to_owned())?;
    let v6 = std::net::Ipv6Addr::from(ext_ip_bytes);
    let ip = match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    };
    if ip.is_unspecified() {
        return Err("PCP returned unspecified external IP".to_owned());
    }
    Ok((SocketAddr::new(ip, ext_port), lifetime))
}

/// Attempts an RFC 6887 PCP UDP port mapping against `gateway_addr`.
pub async fn request_pcp_mapping(
    gateway_addr: SocketAddr,
    client_ip: Ipv4Addr,
    internal_port: u16,
    suggested_external_port: u16,
    lifetime_secs: u32,
    existing_nonce: Option<[u8; 12]>,
    timeout: Duration,
) -> Result<PortMappingLease, String> {
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("PCP UDP bind failed: {e}"))?;
    let mut nonce = existing_nonce.unwrap_or([0u8; 12]);
    if existing_nonce.is_none() {
        OsRng.fill_bytes(&mut nonce);
    }
    let req = encode_pcp_map_request(
        client_ip,
        nonce,
        internal_port,
        suggested_external_port,
        lifetime_secs,
    );
    sock.send_to(&req, gateway_addr)
        .await
        .map_err(|e| format!("PCP send failed: {e}"))?;
    let mut buf = [0u8; 128];
    let (n, _) = tokio::time::timeout(timeout, sock.recv_from(&mut buf))
        .await
        .map_err(|_| "PCP request timed out".to_owned())?
        .map_err(|e| format!("PCP recv failed: {e}"))?;
    let (external_addr, assigned_lifetime) = decode_pcp_map_response(&buf[..n], &nonce)?;
    Ok(PortMappingLease {
        protocol: PortMapProtocol::Pcp,
        gateway: gateway_addr.ip(),
        internal_port,
        external_addr,
        lifetime_secs: assigned_lifetime.max(60),
        pcp_nonce: Some(nonce),
        upnp_control_url: None,
        upnp_service_type: None,
    })
}

/// Attempts an RFC 6886 NAT-PMP UDP port mapping against `gateway_addr`.
pub async fn request_natpmp_mapping(
    gateway_addr: SocketAddr,
    internal_port: u16,
    suggested_external_port: u16,
    lifetime_secs: u32,
    timeout: Duration,
) -> Result<PortMappingLease, String> {
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("NAT-PMP UDP bind failed: {e}"))?;
    let half = timeout.div_f32(2.0).max(Duration::from_millis(80));

    // Step 1: Query external IPv4 address
    sock.send_to(&[NATPMP_VERSION, NATPMP_OPCODE_EXT_ADDR], gateway_addr)
        .await
        .map_err(|e| format!("NAT-PMP ext-addr send failed: {e}"))?;
    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(half, sock.recv_from(&mut buf))
        .await
        .map_err(|_| "NAT-PMP ext-addr timed out".to_owned())?
        .map_err(|e| format!("NAT-PMP ext-addr recv failed: {e}"))?;
    if n < 12 || buf[0] != NATPMP_VERSION || buf[1] != (0x80 | NATPMP_OPCODE_EXT_ADDR) {
        return Err("invalid NAT-PMP external address response".to_owned());
    }
    let rc = u16::from_be_bytes([buf[2], buf[3]]);
    if rc != 0 {
        return Err(format!("NAT-PMP external address error code {rc}"));
    }
    let ext_ip = Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]);
    if ext_ip.is_unspecified() {
        return Err("NAT-PMP returned 0.0.0.0 external IP".to_owned());
    }

    // Step 2: Request UDP port mapping
    let mut map_req = [0u8; 12];
    map_req[0] = NATPMP_VERSION;
    map_req[1] = NATPMP_OPCODE_MAP_UDP;
    map_req[4..6].copy_from_slice(&internal_port.to_be_bytes());
    map_req[6..8].copy_from_slice(&suggested_external_port.to_be_bytes());
    map_req[8..12].copy_from_slice(&lifetime_secs.to_be_bytes());
    sock.send_to(&map_req, gateway_addr)
        .await
        .map_err(|e| format!("NAT-PMP map send failed: {e}"))?;
    let (n2, _) = tokio::time::timeout(half, sock.recv_from(&mut buf))
        .await
        .map_err(|_| "NAT-PMP map timed out".to_owned())?
        .map_err(|e| format!("NAT-PMP map recv failed: {e}"))?;
    if n2 < 16 || buf[0] != NATPMP_VERSION || buf[1] != (0x80 | NATPMP_OPCODE_MAP_UDP) {
        return Err("invalid NAT-PMP mapping response".to_owned());
    }
    let rc2 = u16::from_be_bytes([buf[2], buf[3]]);
    if rc2 != 0 {
        return Err(format!("NAT-PMP mapping error code {rc2}"));
    }
    let ext_port = u16::from_be_bytes([buf[10], buf[11]]);
    let assigned_lifetime = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
    if ext_port == 0 {
        return Err("NAT-PMP returned external port 0".to_owned());
    }
    Ok(PortMappingLease {
        protocol: PortMapProtocol::NatPmp,
        gateway: gateway_addr.ip(),
        internal_port,
        external_addr: SocketAddr::new(IpAddr::V4(ext_ip), ext_port),
        lifetime_secs: assigned_lifetime.max(60),
        pcp_nonce: None,
        upnp_control_url: None,
        upnp_service_type: None,
    })
}

fn extract_header_value(headers: &str, name: &str) -> Option<String> {
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_owned())
}

/// Extracts `(service_type, absolute_control_url)` from a UPnP IGD device description XML.
pub fn parse_upnp_control_url(description_url: &str, xml: &str) -> Option<(String, String)> {
    const CANDIDATE_SERVICES: [&str; 3] = [
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];
    let base = url::Url::parse(description_url).ok()?;
    for svc in CANDIDATE_SERVICES {
        let mut cursor = 0usize;
        while let Some(pos) = xml[cursor..].find(svc) {
            let abs = cursor + pos;
            let svc_block = &xml[abs..];
            let block_end = svc_block.find("</service>").unwrap_or(svc_block.len());
            let slice = &svc_block[..block_end];
            if let Some(raw_ctrl) = extract_xml_tag_value(slice, "controlURL")
                && let Ok(resolved) = base.join(&raw_ctrl)
            {
                return Some((svc.to_owned(), resolved.to_string()));
            }
            cursor = abs + svc.len();
        }
    }
    None
}

/// Calls UPnP IGD SOAP `AddPortMapping` + `GetExternalIPAddress` directly on a known control URL.
pub async fn request_upnp_soap_mapping(
    control_url: &str,
    service_type: &str,
    client_ip: Ipv4Addr,
    internal_port: u16,
    external_port: u16,
    lifetime_secs: u32,
    timeout: Duration,
) -> Result<PortMappingLease, String> {
    let http = reqwest::Client::builder()
        .timeout(timeout)
        .build()
        .map_err(|e| format!("UPnP HTTP client build failed: {e}"))?;

    let add_body = format!(
        "<?xml version=\"1.0\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<s:Body><u:AddPortMapping xmlns:u=\"{service_type}\">\
<NewRemoteHost></NewRemoteHost>\
<NewExternalPort>{external_port}</NewExternalPort>\
<NewProtocol>UDP</NewProtocol>\
<NewInternalPort>{internal_port}</NewInternalPort>\
<NewInternalClient>{client_ip}</NewInternalClient>\
<NewEnabled>1</NewEnabled>\
<NewPortMappingDescription>OmniDesk P2P</NewPortMappingDescription>\
<NewLeaseDuration>{lifetime_secs}</NewLeaseDuration>\
</u:AddPortMapping></s:Body></s:Envelope>"
    );
    let add_resp = http
        .post(control_url)
        .header("Content-Type", "text/xml; charset=\"utf-8\"")
        .header("SOAPAction", format!("\"{service_type}#AddPortMapping\""))
        .body(add_body)
        .send()
        .await
        .map_err(|e| format!("UPnP AddPortMapping failed: {e}"))?;
    if !add_resp.status().is_success() {
        return Err(format!(
            "UPnP AddPortMapping HTTP {}",
            add_resp.status().as_u16()
        ));
    }

    let ip_body = format!(
        "<?xml version=\"1.0\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<s:Body><u:GetExternalIPAddress xmlns:u=\"{service_type}\"></u:GetExternalIPAddress></s:Body></s:Envelope>"
    );
    let ip_resp = http
        .post(control_url)
        .header("Content-Type", "text/xml; charset=\"utf-8\"")
        .header(
            "SOAPAction",
            format!("\"{service_type}#GetExternalIPAddress\""),
        )
        .body(ip_body)
        .send()
        .await
        .map_err(|e| format!("UPnP GetExternalIPAddress failed: {e}"))?;
    if !ip_resp.status().is_success() {
        return Err(format!(
            "UPnP GetExternalIPAddress HTTP {}",
            ip_resp.status().as_u16()
        ));
    }
    let xml = ip_resp.text().await.map_err(|e| e.to_string())?;
    let ip_str = extract_xml_tag_value(&xml, "NewExternalIPAddress")
        .ok_or_else(|| "UPnP response missing NewExternalIPAddress".to_owned())?;
    let ext_ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|e| format!("invalid UPnP external IP '{ip_str}': {e}"))?;
    if ext_ip.is_unspecified() {
        return Err("UPnP gateway returned 0.0.0.0 external IP".to_owned());
    }
    let gateway_ip = url::Url::parse(control_url)
        .ok()
        .and_then(|u| u.host_str().and_then(|h| h.parse::<IpAddr>().ok()))
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

    Ok(PortMappingLease {
        protocol: PortMapProtocol::UpnpIgd,
        gateway: gateway_ip,
        internal_port,
        external_addr: SocketAddr::new(IpAddr::V4(ext_ip), external_port),
        lifetime_secs: lifetime_secs.max(60),
        pcp_nonce: None,
        upnp_control_url: Some(control_url.to_owned()),
        upnp_service_type: Some(service_type.to_owned()),
    })
}

/// Discovers a UPnP IGD router via SSDP M-SEARCH and provisions a UDP mapping.
pub async fn request_upnp_igd_mapping(
    client_ip: Ipv4Addr,
    internal_port: u16,
    lifetime_secs: u32,
    timeout: Duration,
) -> Result<PortMappingLease, String> {
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("SSDP bind failed: {e}"))?;
    let search_targets = [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];
    for st in search_targets {
        let msg = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {st}\r\n\r\n"
        );
        let _ = sock.send_to(msg.as_bytes(), SSDP_MULTICAST_V4).await;
    }

    let ssdp_budget = timeout.mul_f32(0.45).max(Duration::from_millis(120));
    let mut location = None;
    let mut buf = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + ssdp_budget;
    while let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) {
        match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => {
                if let Ok(text) = std::str::from_utf8(&buf[..n])
                    && let Some(loc) = extract_header_value(text, "LOCATION")
                {
                    location = Some(loc);
                    break;
                }
            }
            _ => break,
        }
    }
    let desc_url = location.ok_or_else(|| "no UPnP IGD SSDP response".to_owned())?;

    let http_budget = timeout.mul_f32(0.55).max(Duration::from_millis(200));
    let http = reqwest::Client::builder()
        .timeout(http_budget)
        .build()
        .map_err(|e| e.to_string())?;
    let desc_xml = http
        .get(&desc_url)
        .send()
        .await
        .map_err(|e| format!("UPnP description fetch failed: {e}"))?
        .text()
        .await
        .map_err(|e| e.to_string())?;
    let (service_type, control_url) = parse_upnp_control_url(&desc_url, &desc_xml)
        .ok_or_else(|| "UPnP IGD XML missing WANIPConnection/WANPPPConnection".to_owned())?;

    request_upnp_soap_mapping(
        &control_url,
        &service_type,
        client_ip,
        internal_port,
        internal_port,
        lifetime_secs,
        http_budget,
    )
    .await
}

/// Attempts Stage-L1 automatic UDP port mapping in order: PCP (RFC 6887) -> NAT-PMP (RFC 6886) -> UPnP IGD.
/// Returns `None` cleanly if the local network gateway does not support any mapping protocol.
pub async fn try_map_udp_port(
    internal_port: u16,
    lifetime_secs: u32,
    total_timeout: Duration,
) -> Option<PortMappingLease> {
    if internal_port == 0 {
        return None;
    }
    let client_ip = primary_local_ipv4()?;
    let gateways = discover_gateway_candidates();
    let per_step = total_timeout.div_f32(3.0).max(Duration::from_millis(120));

    // 1. Try PCP (RFC 6887) then NAT-PMP (RFC 6886) on discovered gateways
    for gw in gateways.into_iter().take(2) {
        let gw_addr = SocketAddr::new(IpAddr::V4(gw), PCP_NATPMP_PORT);
        if let Ok(lease) = request_pcp_mapping(
            gw_addr,
            client_ip,
            internal_port,
            internal_port,
            lifetime_secs,
            None,
            per_step,
        )
        .await
        {
            return Some(lease);
        }
        if let Ok(lease) = request_natpmp_mapping(
            gw_addr,
            internal_port,
            internal_port,
            lifetime_secs,
            per_step,
        )
        .await
        {
            return Some(lease);
        }
    }

    // 2. Fallback to UPnP IGD via SSDP + SOAP
    request_upnp_igd_mapping(
        client_ip,
        internal_port,
        lifetime_secs,
        per_step.mul_f32(2.0),
    )
    .await
    .ok()
}

/// Provisions a Stage-L1 UDP port mapping and spawns an automatic lease renewal loop
/// (renewing at 50% of `lifetime_secs`, clamped to `60s..=1800s`).
pub async fn map_udp_port_with_renewal(
    internal_port: u16,
    lifetime_secs: u32,
    timeout: Duration,
) -> PortMapLeaseGuard {
    let Some(initial) = try_map_udp_port(internal_port, lifetime_secs, timeout).await else {
        return PortMapLeaseGuard::empty();
    };
    let mapped_addr = Arc::new(RwLock::new(Some(initial.external_addr)));
    let shared_for_task = Arc::clone(&mapped_addr);
    let mut active_lease = initial.clone();
    let client_ip = primary_local_ipv4().unwrap_or(Ipv4Addr::LOCALHOST);

    let renew_task = tokio::spawn(async move {
        loop {
            let sleep_secs = (u64::from(active_lease.lifetime_secs) / 2).clamp(60, 1800);
            tokio::time::sleep(Duration::from_secs(sleep_secs)).await;
            let renewed = match active_lease.protocol {
                PortMapProtocol::Pcp => {
                    let gw = SocketAddr::new(active_lease.gateway, PCP_NATPMP_PORT);
                    request_pcp_mapping(
                        gw,
                        client_ip,
                        active_lease.internal_port,
                        active_lease.external_addr.port(),
                        lifetime_secs,
                        active_lease.pcp_nonce,
                        Duration::from_secs(2),
                    )
                    .await
                    .ok()
                }
                PortMapProtocol::NatPmp => {
                    let gw = SocketAddr::new(active_lease.gateway, PCP_NATPMP_PORT);
                    request_natpmp_mapping(
                        gw,
                        active_lease.internal_port,
                        active_lease.external_addr.port(),
                        lifetime_secs,
                        Duration::from_secs(2),
                    )
                    .await
                    .ok()
                }
                PortMapProtocol::UpnpIgd => {
                    if let (Some(url), Some(svc)) = (
                        active_lease.upnp_control_url.as_deref(),
                        active_lease.upnp_service_type.as_deref(),
                    ) {
                        request_upnp_soap_mapping(
                            url,
                            svc,
                            client_ip,
                            active_lease.internal_port,
                            active_lease.external_addr.port(),
                            lifetime_secs,
                            Duration::from_secs(2),
                        )
                        .await
                        .ok()
                    } else {
                        None
                    }
                }
            };
            if let Some(next) = renewed {
                *shared_for_task.write() = Some(next.external_addr);
                active_lease = next;
            }
        }
    });

    PortMapLeaseGuard {
        renew_task: Some(renew_task),
        mapped_addr,
        lease: Some(initial),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn pcp_rfc6887_mapping_roundtrip_succeeds() {
        let gw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (n, src) = gw.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 60);
            assert_eq!(buf[0], PCP_VERSION);
            assert_eq!(buf[1], PCP_OPCODE_MAP);
            let mut resp = [0u8; 60];
            resp[0] = PCP_VERSION;
            resp[1] = PCP_OPCODE_MAP_RESP;
            resp[3] = 0; // SUCCESS
            resp[4..8].copy_from_slice(&1800u32.to_be_bytes());
            resp[24..36].copy_from_slice(&buf[24..36]); // echo nonce
            resp[36] = 17;
            resp[40..42].copy_from_slice(&buf[40..42]);
            resp[42..44].copy_from_slice(&45123u16.to_be_bytes());
            resp[54] = 0xFF;
            resp[55] = 0xFF;
            resp[56..60].copy_from_slice(&[203, 0, 113, 42]);
            gw.send_to(&resp, src).await.unwrap();
        });

        let lease = request_pcp_mapping(
            gw_addr,
            Ipv4Addr::new(192, 168, 1, 50),
            36580,
            36580,
            3600,
            None,
            Duration::from_secs(1),
        )
        .await
        .expect("PCP lease");
        assert_eq!(lease.protocol, PortMapProtocol::Pcp);
        assert_eq!(lease.external_addr, "203.0.113.42:45123".parse().unwrap());
        assert_eq!(lease.lifetime_secs, 1800);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn natpmp_rfc6886_mapping_roundtrip_succeeds() {
        let gw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n1, src1) = gw.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n1], &[0, 0]);
            let mut r1 = [0u8; 12];
            r1[0] = 0;
            r1[1] = 0x80;
            r1[8..12].copy_from_slice(&[198, 51, 100, 7]);
            gw.send_to(&r1, src1).await.unwrap();

            let (n2, src2) = gw.recv_from(&mut buf).await.unwrap();
            assert_eq!(n2, 12);
            assert_eq!(buf[1], NATPMP_OPCODE_MAP_UDP);
            let mut r2 = [0u8; 16];
            r2[0] = 0;
            r2[1] = 0x81;
            r2[8..10].copy_from_slice(&buf[4..6]);
            r2[10..12].copy_from_slice(&51234u16.to_be_bytes());
            r2[12..16].copy_from_slice(&3600u32.to_be_bytes());
            gw.send_to(&r2, src2).await.unwrap();
        });

        let lease = request_natpmp_mapping(gw_addr, 36580, 36580, 3600, Duration::from_secs(1))
            .await
            .expect("NAT-PMP lease");
        assert_eq!(lease.protocol, PortMapProtocol::NatPmp);
        assert_eq!(lease.external_addr, "198.51.100.7:51234".parse().unwrap());
        assert_eq!(lease.lifetime_secs, 3600);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn upnp_igd_xml_parse_and_soap_roundtrip_succeeds() {
        let xml = r#"<root><device><serviceList><service>
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
            <controlURL>/ctl/IPConn</controlURL>
        </service></serviceList></device></root>"#;
        let (svc, ctrl) = parse_upnp_control_url("http://192.168.1.1:5000/rootDesc.xml", xml)
            .expect("parsed control URL");
        assert_eq!(svc, "urn:schemas-upnp-org:service:WANIPConnection:1");
        assert_eq!(ctrl, "http://192.168.1.1:5000/ctl/IPConn");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock_http = tokio::spawn(async move {
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut req_buf = vec![0u8; 4096];
                let _ = stream.read(&mut req_buf).await.unwrap();
                let body = if idx == 0 {
                    "<AddPortMappingResponse/>"
                } else {
                    "<GetExternalIPAddressResponse><NewExternalIPAddress>203.0.113.99</NewExternalIPAddress></GetExternalIPAddressResponse>"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let lease = request_upnp_soap_mapping(
            &format!("http://{addr}/ctl/IPConn"),
            &svc,
            Ipv4Addr::new(192, 168, 1, 20),
            36580,
            36580,
            3600,
            Duration::from_secs(2),
        )
        .await
        .expect("UPnP SOAP lease");
        assert_eq!(lease.protocol, PortMapProtocol::UpnpIgd);
        assert_eq!(lease.external_addr, "203.0.113.99:36580".parse().unwrap());
        mock_http.await.unwrap();
    }
}
