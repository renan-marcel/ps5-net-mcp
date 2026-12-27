//! Shared `#![no_std]` protocol, schemas, and JSON serializers for `ps5-net-mcp`,
//! plus a pure-Rust `.pcap`/`.pcapng` L2-L7 dissector and UDP jitter analyzer under `std`.
#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "std")]
pub mod pcap;

use core::fmt::{self, Write};
use ps5_mcp_core::buf::write_json_escaped;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PS5_DEFAULT_PORT: u16 = 9106;
pub const HOST_DEFAULT_PORT: u16 = 8805;
pub const PROXY_DEFAULT_PORT: u16 = 8808;

pub const PS5_MCP_INSTRUCTIONS: &str = "\
Native PS5 network observability daemon (ps5-netd, Rust no_std). \
Use ps5_net_interfaces for live interface counters (calibrated PS5 if_data TX/RX bytes, packets, throughput, drops), \
ps5_net_info for libSceNetCtl IP/gateway/DNS/Wi-Fi RSSI/HTTP proxy config, \
ps5_net_routes for the kernel IPv4 routing table, \
ps5_net_arp for the LAN ARP neighbor table, and \
ps5_net_probe_tcp for console-side TCP reachability and RTT latency checks.";

pub const PS5_MCP_TOOLS_JSON: &str = r#"[
  {
    "name": "ps5_net_interfaces",
    "description": "List PS5 network interfaces (eth0, wlan0, wlan1, lo0) with MAC, IPv4, MTU, flags, calibrated TX/RX bytes & packets, errors, drops, and live KB/s throughput deltas.",
    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
    "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
  },
  {
    "name": "ps5_net_info",
    "description": "Read PS5 network configuration via libSceNetCtl: connection type (Wi-Fi/Ethernet), RSSI signal %, IP, gateway, primary/secondary DNS, MTU, and HTTP proxy configuration.",
    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
    "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
  },
  {
    "name": "ps5_net_routes",
    "description": "Dump the PS5 kernel IPv4 routing table (PF_ROUTE / NET_RT_DUMP) with destination, gateway, netmask, interface index/name, and route flags.",
    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
    "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
  },
  {
    "name": "ps5_net_arp",
    "description": "Read the PS5 kernel ARP neighbor table (PF_ROUTE / RTF_LLINFO) mapping LAN IPv4 addresses to MAC addresses.",
    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
    "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
  },
  {
    "name": "ps5_net_probe_tcp",
    "description": "Measure real console-side TCP reachability and connect RTT latency (ms) from the PS5 to a target IPv4 host:port (e.g., PC proxy, gateway, game server, or 127.0.0.1 local port).",
    "inputSchema": {
      "type": "object",
      "properties": {
        "host": { "type": "string", "description": "Target IPv4 address (e.g. '127.0.0.1' or '192.168.1.1')." },
        "port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "Target TCP port." },
        "timeout_ms": { "type": "integer", "minimum": 50, "maximum": 5000, "default": 1000, "description": "Connect timeout in milliseconds (50-5000)." }
      },
      "required": ["host", "port"],
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": true }
  }
]"#;

#[derive(Clone, Copy)]
pub struct NetIfaceSnapshot<'a> {
    pub name: &'a str,
    pub mac: &'a str,
    pub ipv4: &'a str,
    pub flags: u32,
    pub mtu: u64,
    pub ibytes: u64,
    pub obytes: u64,
    pub ipackets: u64,
    pub opackets: u64,
    pub ierrors: u64,
    pub oerrors: u64,
    pub iqdrops: u64,
    pub imcasts: u64,
    pub omcasts: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
}

pub fn write_iface_json<W: Write + ?Sized>(w: &mut W, iface: &NetIfaceSnapshot<'_>) -> fmt::Result {
    let up = (iface.flags & 0x1) != 0;
    let running = (iface.flags & 0x40) != 0;
    let loopback = (iface.flags & 0x8) != 0;
    w.write_str("{\"name\":\"")?;
    write_json_escaped(w, iface.name)?;
    w.write_str("\",\"mac\":\"")?;
    write_json_escaped(w, iface.mac)?;
    w.write_str("\",\"ipv4\":\"")?;
    write_json_escaped(w, iface.ipv4)?;
    write!(
        w,
        "\",\"up\":{},\"running\":{},\"loopback\":{},\"flags\":{},\"mtu\":{},\
\"ibytes\":{},\"obytes\":{},\"ipackets\":{},\"opackets\":{},\
\"ierrors\":{},\"oerrors\":{},\"iqdrops\":{},\"imcasts\":{},\"omcasts\":{},\
\"rx_bps\":{},\"tx_bps\":{}}}",
        up,
        running,
        loopback,
        iface.flags,
        iface.mtu,
        iface.ibytes,
        iface.obytes,
        iface.ipackets,
        iface.opackets,
        iface.ierrors,
        iface.oerrors,
        iface.iqdrops,
        iface.imcasts,
        iface.omcasts,
        iface.rx_bps,
        iface.tx_bps
    )
}

#[derive(Clone, Copy)]
pub struct NetCtlSnapshot<'a> {
    pub fw: &'a str,
    pub available: bool,
    pub device: &'a str,
    pub mtu: u32,
    pub rssi_pct: u32,
    pub ip: &'a str,
    pub gateway: &'a str,
    pub primary_dns: &'a str,
    pub secondary_dns: &'a str,
    pub http_proxy_enabled: bool,
    pub http_proxy_server: &'a str,
    pub http_proxy_port: u32,
}

pub fn write_netctl_json<W: Write + ?Sized>(w: &mut W, info: &NetCtlSnapshot<'_>) -> fmt::Result {
    w.write_str("{\"ok\":true,\"firmware\":\"")?;
    write_json_escaped(w, info.fw)?;
    w.write_str("\",\"netctl_available\":")?;
    write!(w, "{},\"device\":\"", info.available)?;
    write_json_escaped(w, info.device)?;
    write!(
        w,
        "\",\"mtu\":{},\"rssi_pct\":{},\"ip\":\"",
        info.mtu, info.rssi_pct
    )?;
    write_json_escaped(w, info.ip)?;
    w.write_str("\",\"gateway\":\"")?;
    write_json_escaped(w, info.gateway)?;
    w.write_str("\",\"primary_dns\":\"")?;
    write_json_escaped(w, info.primary_dns)?;
    w.write_str("\",\"secondary_dns\":\"")?;
    write_json_escaped(w, info.secondary_dns)?;
    write!(
        w,
        "\",\"http_proxy\":{{\"enabled\":{},\"server\":\"",
        info.http_proxy_enabled
    )?;
    write_json_escaped(w, info.http_proxy_server)?;
    write!(w, "\",\"port\":{}}}}}", info.http_proxy_port)
}

#[derive(Clone, Copy)]
pub struct RouteEntry<'a> {
    pub if_index: u16,
    pub flags: u32,
    pub dst: &'a str,
    pub gateway: &'a str,
    pub netmask: &'a str,
}

pub fn write_route_json<W: Write + ?Sized>(w: &mut W, r: &RouteEntry<'_>) -> fmt::Result {
    let is_default = r.dst == "0.0.0.0" && r.netmask == "0.0.0.0";
    write!(
        w,
        "{{\"if_index\":{},\"flags\":{},\"default\":{},\"dst\":\"",
        r.if_index, r.flags, is_default
    )?;
    write_json_escaped(w, r.dst)?;
    w.write_str("\",\"gateway\":\"")?;
    write_json_escaped(w, r.gateway)?;
    w.write_str("\",\"netmask\":\"")?;
    write_json_escaped(w, r.netmask)?;
    w.write_str("\"}")
}

#[derive(Clone, Copy)]
pub struct ArpEntry<'a> {
    pub if_index: u16,
    pub ip: &'a str,
    pub mac: &'a str,
}

pub fn write_arp_json<W: Write + ?Sized>(w: &mut W, a: &ArpEntry<'_>) -> fmt::Result {
    write!(w, "{{\"if_index\":{},\"ip\":\"", a.if_index)?;
    write_json_escaped(w, a.ip)?;
    w.write_str("\",\"mac\":\"")?;
    write_json_escaped(w, a.mac)?;
    w.write_str("\"}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ps5_mcp_core::buf::StackBuf;

    #[test]
    fn serialize_iface_and_netctl() {
        let mut buf: StackBuf<512> = StackBuf::new();
        let iface = NetIfaceSnapshot {
            name: "wlan0",
            mac: "1c:98:c1:32:ba:fc",
            ipv4: "192.168.1.10",
            flags: 0x8843,
            mtu: 1500,
            ibytes: 1_000_000,
            obytes: 500_000,
            ipackets: 1200,
            opackets: 800,
            ierrors: 0,
            oerrors: 0,
            iqdrops: 0,
            imcasts: 10,
            omcasts: 2,
            rx_bps: 4096,
            tx_bps: 2048,
        };
        write_iface_json(&mut buf, &iface).unwrap();
        let s = buf.as_str();
        assert!(s.contains(r#""name":"wlan0""#));
        assert!(s.contains(r#""up":true"#));
        assert!(s.contains(r#""rx_bps":4096"#));
    }

    #[test]
    fn serialize_route_default() {
        let mut buf: StackBuf<256> = StackBuf::new();
        let rt = RouteEntry {
            if_index: 3,
            flags: 0x803,
            dst: "0.0.0.0",
            gateway: "192.168.1.1",
            netmask: "0.0.0.0",
        };
        write_route_json(&mut buf, &rt).unwrap();
        assert!(buf.as_str().contains(r#""default":true"#));
    }
}
