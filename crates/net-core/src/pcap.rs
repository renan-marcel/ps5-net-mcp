//! Pure-Rust `.pcap` / `.pcapng` reader, writer, L2-L7 dissector, TCP stream reassembler,
//! and UDP game tick-rate / jitter analyzer (zero external dependencies, zero tshark/Python).

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as FmtWrite;

pub const DLT_NULL: u32 = 0;
pub const DLT_EN10MB: u32 = 1;
pub const DLT_RAW: u32 = 101;
pub const DLT_LINUX_SLL: u32 = 113;

#[derive(Clone, Debug)]
pub struct RawPacket {
    pub ts_us: u64,
    pub orig_len: u32,
    pub linktype: u32,
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportProto {
    Tcp,
    Udp,
    Icmp,
    Arp,
    Other(u8),
}

impl TransportProto {
    pub fn as_str(&self) -> &'static str {
        match self {
            TransportProto::Tcp => "TCP",
            TransportProto::Udp => "UDP",
            TransportProto::Icmp => "ICMP",
            TransportProto::Arp => "ARP",
            TransportProto::Other(_) => "OTHER",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ParsedPacket {
    pub index: usize,
    pub ts_us: u64,
    pub orig_len: u32,
    pub src_ip: String,
    pub dst_ip: String,
    pub proto: TransportProto,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub tcp_seq: u32,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub dns_query: Option<DnsEvent>,
    pub http_event: Option<HttpEvent>,
    pub tls_sni: Option<TlsEvent>,
}

#[derive(Clone, Debug)]
pub struct DnsEvent {
    pub is_response: bool,
    pub qname: String,
    pub qtype: u16,
    pub rcode: u8,
    pub answers: u16,
}

#[derive(Clone, Debug)]
pub struct HttpEvent {
    pub is_response: bool,
    pub summary: String,
    pub host: Option<String>,
}

#[derive(Clone, Debug)]
pub struct TlsEvent {
    pub version: String,
    pub sni: String,
    pub alpn: Option<String>,
}

/// Write a standard little-endian microsecond `.pcap` file (100% Wireshark-compatible).
pub fn encode_pcap(linktype: u32, packets: &[RawPacket]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + packets.len() * 80);
    // Global header (24 bytes)
    out.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes()); // magic (LE us)
    out.extend_from_slice(&2u16.to_le_bytes()); // version major
    out.extend_from_slice(&4u16.to_le_bytes()); // version minor
    out.extend_from_slice(&0i32.to_le_bytes()); // thiszone
    out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    out.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    out.extend_from_slice(&linktype.to_le_bytes());

    for pkt in packets {
        let ts_sec = (pkt.ts_us / 1_000_000) as u32;
        let ts_usec = (pkt.ts_us % 1_000_000) as u32;
        let incl_len = pkt.data.len() as u32;
        let orig_len = pkt.orig_len.max(incl_len);
        out.extend_from_slice(&ts_sec.to_le_bytes());
        out.extend_from_slice(&ts_usec.to_le_bytes());
        out.extend_from_slice(&incl_len.to_le_bytes());
        out.extend_from_slice(&orig_len.to_le_bytes());
        out.extend_from_slice(&pkt.data);
    }
    out
}

/// Read either classic `.pcap` (LE/BE, us/ns) or `.pcapng` (SHB + IDB + EPB/SPB).
pub fn decode_capture(bytes: &[u8]) -> Result<Vec<RawPacket>, String> {
    if bytes.len() < 4 {
        return Err("Capture file too short (< 4 bytes)".into());
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    match magic {
        0xa1b2c3d4 => decode_pcap(bytes, false, false),
        0xd4c3b2a1 => decode_pcap(bytes, true, false),
        0xa1b23c4d => decode_pcap(bytes, false, true),
        0x4d3cb2a1 => decode_pcap(bytes, true, true),
        0x0a0d0d0a => decode_pcapng(bytes),
        _ => Err(format!("Unknown capture magic: 0x{magic:08x} (expected .pcap or .pcapng)")),
    }
}

fn read_u16(b: &[u8], be: bool) -> u16 {
    if be {
        u16::from_be_bytes([b[0], b[1]])
    } else {
        u16::from_le_bytes([b[0], b[1]])
    }
}

fn read_u32(b: &[u8], be: bool) -> u32 {
    if be {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }
}

fn decode_pcap(bytes: &[u8], be: bool, nano: bool) -> Result<Vec<RawPacket>, String> {
    if bytes.len() < 24 {
        return Err("Truncated .pcap global header".into());
    }
    let linktype = read_u32(&bytes[20..24], be);
    let mut off = 24usize;
    let mut pkts = Vec::new();
    while off + 16 <= bytes.len() {
        let ts_sec = read_u32(&bytes[off..off + 4], be) as u64;
        let ts_sub = read_u32(&bytes[off + 4..off + 8], be) as u64;
        let incl_len = read_u32(&bytes[off + 8..off + 12], be) as usize;
        let orig_len = read_u32(&bytes[off + 12..off + 16], be);
        off += 16;
        if off + incl_len > bytes.len() {
            break;
        }
        let ts_us = ts_sec * 1_000_000 + if nano { ts_sub / 1000 } else { ts_sub };
        pkts.push(RawPacket {
            ts_us,
            orig_len,
            linktype,
            data: bytes[off..off + incl_len].to_vec(),
        });
        off += incl_len;
    }
    Ok(pkts)
}

fn decode_pcapng(bytes: &[u8]) -> Result<Vec<RawPacket>, String> {
    let mut off = 0usize;
    let mut be = false;
    let mut if_linktypes: Vec<u32> = Vec::new();
    let mut pkts = Vec::new();
    while off + 12 <= bytes.len() {
        let block_type = read_u32(&bytes[off..off + 4], be);
        if block_type == 0x0a0d0d0a && off + 12 <= bytes.len() {
            let bom = u32::from_le_bytes([bytes[off + 8], bytes[off + 9], bytes[off + 10], bytes[off + 11]]);
            be = bom == 0x4d3c2b1a;
        }
        let block_len = read_u32(&bytes[off + 4..off + 8], be) as usize;
        if block_len < 12 || off + block_len > bytes.len() {
            break;
        }
        let body = &bytes[off + 8..off + block_len - 4];
        match block_type {
            0x0000_0001 => {
                // Interface Description Block
                if body.len() >= 8 {
                    let lt = read_u16(&body[0..2], be) as u32;
                    if_linktypes.push(lt);
                }
            }
            0x0000_0006 => {
                // Enhanced Packet Block
                if body.len() >= 20 {
                    let if_id = read_u32(&body[0..4], be) as usize;
                    let ts_hi = read_u32(&body[4..8], be) as u64;
                    let ts_lo = read_u32(&body[8..12], be) as u64;
                    let cap_len = read_u32(&body[12..16], be) as usize;
                    let orig_len = read_u32(&body[16..20], be);
                    if 20 + cap_len <= body.len() {
                        let ts_us = (ts_hi << 32) | ts_lo;
                        let lt = if_linktypes.get(if_id).copied().unwrap_or(DLT_EN10MB);
                        pkts.push(RawPacket {
                            ts_us,
                            orig_len,
                            linktype: lt,
                            data: body[20..20 + cap_len].to_vec(),
                        });
                    }
                }
            }
            0x0000_0003 if body.len() >= 4 => {
                // Simple Packet Block
                let orig_len = read_u32(&body[0..4], be);
                let cap_len = (orig_len as usize).min(body.len() - 4);
                let lt = if_linktypes.first().copied().unwrap_or(DLT_EN10MB);
                pkts.push(RawPacket {
                    ts_us: 0,
                    orig_len,
                    linktype: lt,
                    data: body[4..4 + cap_len].to_vec(),
                });
            }
            _ => {}
        }
        off += block_len;
    }
    Ok(pkts)
}

/// Dissect a single captured frame across L2 -> L3 -> L4 -> L7 (DNS/HTTP/TLS SNI).
pub fn dissect_packet(index: usize, pkt: &RawPacket) -> Option<ParsedPacket> {
    let data = &pkt.data;
    let (l3_off, ethertype) = match pkt.linktype {
        DLT_EN10MB => {
            if data.len() < 14 {
                return None;
            }
            let mut et = u16::from_be_bytes([data[12], data[13]]);
            let mut off = 14usize;
            if et == 0x8100 && data.len() >= 18 {
                et = u16::from_be_bytes([data[16], data[17]]);
                off = 18;
            }
            (off, et)
        }
        DLT_RAW => {
            if data.is_empty() {
                return None;
            }
            let ver = data[0] >> 4;
            (0, if ver == 6 { 0x86dd } else { 0x0800 })
        }
        DLT_NULL => {
            if data.len() < 4 {
                return None;
            }
            let fam = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            (4, if fam == 24 || fam == 28 || fam == 30 { 0x86dd } else { 0x0800 })
        }
        DLT_LINUX_SLL => {
            if data.len() < 16 {
                return None;
            }
            (16, u16::from_be_bytes([data[14], data[15]]))
        }
        _ => return None,
    };

    if ethertype == 0x0806 {
        // ARP
        if data.len() < l3_off + 28 {
            return None;
        }
        let arp = &data[l3_off..];
        let src_ip = format!("{}.{}.{}.{}", arp[14], arp[15], arp[16], arp[17]);
        let dst_ip = format!("{}.{}.{}.{}", arp[24], arp[25], arp[26], arp[27]);
        return Some(ParsedPacket {
            index,
            ts_us: pkt.ts_us,
            orig_len: pkt.orig_len,
            src_ip,
            dst_ip,
            proto: TransportProto::Arp,
            src_port: 0,
            dst_port: 0,
            tcp_flags: 0,
            tcp_seq: 0,
            payload_offset: l3_off,
            payload_len: data.len() - l3_off,
            dns_query: None,
            http_event: None,
            tls_sni: None,
        });
    }

    let (src_ip, dst_ip, ip_proto, l4_off, l4_end) = match ethertype {
        0x0800 => {
            if data.len() < l3_off + 20 {
                return None;
            }
            let ip = &data[l3_off..];
            let ihl = ((ip[0] & 0x0f) as usize) * 4;
            if ihl < 20 || data.len() < l3_off + ihl {
                return None;
            }
            let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
            let end = (l3_off + total_len).min(data.len());
            let src = format!("{}.{}.{}.{}", ip[12], ip[13], ip[14], ip[15]);
            let dst = format!("{}.{}.{}.{}", ip[16], ip[17], ip[18], ip[19]);
            (src, dst, ip[9], l3_off + ihl, end.max(l3_off + ihl))
        }
        0x86dd => {
            if data.len() < l3_off + 40 {
                return None;
            }
            let ip6 = &data[l3_off..];
            let payload_len = u16::from_be_bytes([ip6[4], ip6[5]]) as usize;
            let src = format_ipv6(&ip6[8..24]);
            let dst = format_ipv6(&ip6[24..40]);
            let end = (l3_off + 40 + payload_len).min(data.len());
            (src, dst, ip6[6], l3_off + 40, end.max(l3_off + 40))
        }
        _ => return None,
    };

    let (proto, src_port, dst_port, tcp_flags, tcp_seq, payload_offset) = match ip_proto {
        6 => {
            if l4_off + 20 > data.len() {
                return None;
            }
            let tcp = &data[l4_off..];
            let sp = u16::from_be_bytes([tcp[0], tcp[1]]);
            let dp = u16::from_be_bytes([tcp[2], tcp[3]]);
            let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
            let doff = ((tcp[12] >> 4) as usize) * 4;
            let flags = tcp[13];
            let poff = (l4_off + doff.max(20)).min(l4_end);
            (TransportProto::Tcp, sp, dp, flags, seq, poff)
        }
        17 => {
            if l4_off + 8 > data.len() {
                return None;
            }
            let udp = &data[l4_off..];
            let sp = u16::from_be_bytes([udp[0], udp[1]]);
            let dp = u16::from_be_bytes([udp[2], udp[3]]);
            let poff = (l4_off + 8).min(l4_end);
            (TransportProto::Udp, sp, dp, 0, 0, poff)
        }
        1 | 58 => (TransportProto::Icmp, 0, 0, 0, 0, l4_off),
        other => (TransportProto::Other(other), 0, 0, 0, 0, l4_off),
    };

    let payload = if payload_offset <= l4_end && l4_end <= data.len() {
        &data[payload_offset..l4_end]
    } else {
        &[]
    };

    let dns_query = if proto == TransportProto::Udp && (src_port == 53 || dst_port == 53 || src_port == 5353 || dst_port == 5353) {
        parse_dns(payload)
    } else {
        None
    };

    let http_event = if proto == TransportProto::Tcp && !payload.is_empty() {
        parse_http(payload)
    } else {
        None
    };

    let tls_sni = if proto == TransportProto::Tcp && !payload.is_empty() {
        parse_tls_client_hello(payload)
    } else {
        None
    };

    Some(ParsedPacket {
        index,
        ts_us: pkt.ts_us,
        orig_len: pkt.orig_len,
        src_ip,
        dst_ip,
        proto,
        src_port,
        dst_port,
        tcp_flags,
        tcp_seq,
        payload_offset,
        payload_len: payload.len(),
        dns_query,
        http_event,
        tls_sni,
    })
}

fn format_ipv6(b: &[u8]) -> String {
    let mut s = String::with_capacity(39);
    for i in 0..8 {
        if i > 0 {
            s.push(':');
        }
        let g = u16::from_be_bytes([b[i * 2], b[i * 2 + 1]]);
        let _ = write!(s, "{g:x}");
    }
    s
}

fn parse_dns(buf: &[u8]) -> Option<DnsEvent> {
    if buf.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = (flags & 0x000f) as u8;
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    if qdcount == 0 {
        return None;
    }
    let mut off = 12usize;
    let mut labels = Vec::new();
    let mut guard = 0;
    while off < buf.len() && guard < 64 {
        guard += 1;
        let len = buf[off] as usize;
        if len == 0 {
            off += 1;
            break;
        }
        if (len & 0xc0) == 0xc0 {
            off += 2;
            break;
        }
        off += 1;
        if off + len > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[off..off + len]).into_owned());
        off += len;
    }
    if labels.is_empty() || off + 4 > buf.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([buf[off], buf[off + 1]]);
    Some(DnsEvent {
        is_response,
        qname: labels.join("."),
        qtype,
        rcode,
        answers: ancount,
    })
}

fn parse_http(payload: &[u8]) -> Option<HttpEvent> {
    const METHODS: &[&[u8]] = &[
        b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"PATCH ", b"OPTIONS ", b"CONNECT ",
    ];
    let is_resp = payload.starts_with(b"HTTP/1.");
    let is_req = !is_resp && METHODS.iter().any(|m| payload.starts_with(m));
    if !is_req && !is_resp {
        return None;
    }
    let text = String::from_utf8_lossy(&payload[..payload.len().min(1024)]);
    let mut lines = text.lines();
    let first = lines.next()?.trim().to_string();
    let mut host = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                host = Some(v.trim().to_string());
                break;
            }
        }
    }
    Some(HttpEvent {
        is_response: is_resp,
        summary: first,
        host,
    })
}

fn parse_tls_client_hello(payload: &[u8]) -> Option<TlsEvent> {
    // TLS Record: ContentType=22 (Handshake), Version=0x0301..0x0304, Length, HandshakeType=1 (ClientHello)
    if payload.len() < 44 || payload[0] != 0x16 || payload[1] != 0x03 || payload[5] != 0x01 {
        return None;
    }
    let ver_maj = payload[9];
    let ver_min = payload[10];
    let version = match (ver_maj, ver_min) {
        (3, 1) => "TLS 1.0",
        (3, 2) => "TLS 1.1",
        (3, 3) => "TLS 1.2/1.3",
        (3, 4) => "TLS 1.3",
        _ => "TLS",
    }
    .to_string();

    let mut off = 5 + 4 + 2 + 32; // record(5) + hs_hdr(4) + client_ver(2) + random(32) = 43
    if off >= payload.len() {
        return None;
    }
    let sid_len = payload[off] as usize;
    off += 1 + sid_len;
    if off + 2 > payload.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([payload[off], payload[off + 1]]) as usize;
    off += 2 + cs_len;
    if off + 1 > payload.len() {
        return None;
    }
    let comp_len = payload[off] as usize;
    off += 1 + comp_len;
    if off + 2 > payload.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([payload[off], payload[off + 1]]) as usize;
    off += 2;
    let ext_end = (off + ext_total).min(payload.len());

    let mut sni = None;
    let mut alpn = None;
    while off + 4 <= ext_end {
        let etype = u16::from_be_bytes([payload[off], payload[off + 1]]);
        let elen = u16::from_be_bytes([payload[off + 2], payload[off + 3]]) as usize;
        off += 4;
        if off + elen > ext_end {
            break;
        }
        let edata = &payload[off..off + elen];
        if etype == 0x0000 && edata.len() >= 5 {
            // server_name list
            let name_type = edata[2];
            let name_len = u16::from_be_bytes([edata[3], edata[4]]) as usize;
            if name_type == 0 && 5 + name_len <= edata.len() {
                sni = Some(String::from_utf8_lossy(&edata[5..5 + name_len]).into_owned());
            }
        } else if etype == 0x0010 && edata.len() >= 3 {
            // ALPN
            let plen = edata[2] as usize;
            if 3 + plen <= edata.len() {
                alpn = Some(String::from_utf8_lossy(&edata[3..3 + plen]).into_owned());
            }
        }
        off += elen;
    }

    Some(TlsEvent {
        version,
        sni: sni?,
        alpn,
    })
}

#[derive(Debug)]
pub struct UdpFlowJitter {
    pub flow: String,
    pub packets: usize,
    pub bytes: u64,
    pub avg_hz: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_gap_ms: f64,
}

#[derive(Debug)]
pub struct PcapReport {
    pub total_packets: usize,
    pub parsed_packets: usize,
    pub total_bytes: u64,
    pub duration_sec: f64,
    pub protocol_counts: BTreeMap<String, usize>,
    pub top_talkers: Vec<(String, usize, u64)>,
    pub dns_events: Vec<DnsEvent>,
    pub http_events: Vec<HttpEvent>,
    pub tls_snis: Vec<TlsEvent>,
    pub tcp_retransmissions: usize,
    pub tcp_resets: usize,
    pub udp_flows: Vec<UdpFlowJitter>,
    pub conversations: Vec<(String, usize, u64)>,
}

/// Inspect a slice of decoded packets and produce a rich Wireshark-style diagnostic summary.
pub fn analyze_capture(raw: &[RawPacket], filter_ip: Option<&str>, max_events: usize) -> PcapReport {
    let mut protocol_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut talkers: HashMap<String, (usize, u64)> = HashMap::new();
    let mut convs: HashMap<String, (usize, u64)> = HashMap::new();
    let mut dns_events = Vec::new();
    let mut http_events = Vec::new();
    let mut tls_snis = Vec::new();
    let mut tcp_seen_seq: HashMap<(String, u16, String, u16), u32> = HashMap::new();
    let mut tcp_retransmissions = 0usize;
    let mut tcp_resets = 0usize;
    let mut udp_ts: HashMap<String, (Vec<u64>, u64)> = HashMap::new();

    let mut parsed_packets = 0usize;
    let mut total_bytes = 0u64;
    let mut first_ts: Option<u64> = None;
    let mut last_ts: Option<u64> = None;

    for (idx, pkt) in raw.iter().enumerate() {
        let Some(p) = dissect_packet(idx, pkt) else {
            continue;
        };
        if let Some(ip) = filter_ip {
            if p.src_ip != ip && p.dst_ip != ip {
                continue;
            }
        }
        parsed_packets += 1;
        total_bytes += p.orig_len as u64;
        first_ts = Some(first_ts.map_or(p.ts_us, |v| v.min(p.ts_us)));
        last_ts = Some(last_ts.map_or(p.ts_us, |v| v.max(p.ts_us)));

        *protocol_counts.entry(p.proto.as_str().to_string()).or_default() += 1;
        let e1 = talkers.entry(p.src_ip.clone()).or_default();
        e1.0 += 1;
        e1.1 += p.orig_len as u64;
        let e2 = talkers.entry(p.dst_ip.clone()).or_default();
        e2.0 += 1;
        e2.1 += p.orig_len as u64;

        let conv_key = canonical_flow(&p.proto, &p.src_ip, p.src_port, &p.dst_ip, p.dst_port);
        let ce = convs.entry(conv_key).or_default();
        ce.0 += 1;
        ce.1 += p.orig_len as u64;

        if p.proto == TransportProto::Tcp {
            if (p.tcp_flags & 0x04) != 0 {
                tcp_resets += 1;
            }
            if p.payload_len > 0 {
                let dir_key = (p.src_ip.clone(), p.src_port, p.dst_ip.clone(), p.dst_port);
                let end_seq = p.tcp_seq.wrapping_add(p.payload_len as u32);
                if let Some(&prev_max) = tcp_seen_seq.get(&dir_key) {
                    // Wrap-aware sequence comparison: if packet seq is strictly behind prev_max
                    if (p.tcp_seq.wrapping_sub(prev_max) as i32) < 0 {
                        tcp_retransmissions += 1;
                    } else {
                        tcp_seen_seq.insert(dir_key, end_seq);
                    }
                } else {
                    tcp_seen_seq.insert(dir_key, end_seq);
                }
            }
        } else if p.proto == TransportProto::Udp {
            let dir = format!("{}:{} -> {}:{}", p.src_ip, p.src_port, p.dst_ip, p.dst_port);
            let entry = udp_ts.entry(dir).or_insert_with(|| (Vec::new(), 0));
            entry.0.push(p.ts_us);
            entry.1 += p.orig_len as u64;
        }

        if let Some(d) = p.dns_query {
            if dns_events.len() < max_events {
                dns_events.push(d);
            }
        }
        if let Some(h) = p.http_event {
            if http_events.len() < max_events {
                http_events.push(h);
            }
        }
        if let Some(t) = p.tls_sni {
            if tls_snis.len() < max_events {
                tls_snis.push(t);
            }
        }
    }

    let duration_sec = match (first_ts, last_ts) {
        (Some(a), Some(b)) if b > a => (b - a) as f64 / 1_000_000.0,
        _ => 0.0,
    };

    let mut top_talkers: Vec<(String, usize, u64)> =
        talkers.into_iter().map(|(ip, (c, b))| (ip, c, b)).collect();
    top_talkers.sort_by_key(|a| std::cmp::Reverse(a.2));
    top_talkers.truncate(12);

    let mut conversations: Vec<(String, usize, u64)> =
        convs.into_iter().map(|(k, (c, b))| (k, c, b)).collect();
    conversations.sort_by_key(|a| std::cmp::Reverse(a.2));
    conversations.truncate(20);

    let mut udp_flows = Vec::new();
    for (flow, (mut times, bytes)) in udp_ts {
        if times.len() < 2 {
            continue;
        }
        times.sort_unstable();
        let mut deltas_ms: Vec<f64> = times
            .windows(2)
            .map(|w| (w[1] - w[0]) as f64 / 1000.0)
            .collect();
        deltas_ms.sort_by(|a, b| a.total_cmp(b));
        let span_sec = (times[times.len() - 1] - times[0]) as f64 / 1_000_000.0;
        let avg_hz = if span_sec > 0.0 {
            (times.len() - 1) as f64 / span_sec
        } else {
            0.0
        };
        let pct = |p: f64| -> f64 {
            let idx = ((deltas_ms.len() - 1) as f64 * p).round() as usize;
            deltas_ms[idx.min(deltas_ms.len() - 1)]
        };
        udp_flows.push(UdpFlowJitter {
            flow,
            packets: times.len(),
            bytes,
            avg_hz,
            p50_ms: pct(0.50),
            p95_ms: pct(0.95),
            p99_ms: pct(0.99),
            max_gap_ms: *deltas_ms.last().unwrap_or(&0.0),
        });
    }
    udp_flows.sort_by_key(|a| std::cmp::Reverse(a.packets));
    udp_flows.truncate(10);

    PcapReport {
        total_packets: raw.len(),
        parsed_packets,
        total_bytes,
        duration_sec,
        protocol_counts,
        top_talkers,
        dns_events,
        http_events,
        tls_snis,
        tcp_retransmissions,
        tcp_resets,
        udp_flows,
        conversations,
    }
}

pub fn canonical_flow(proto: &TransportProto, ip1: &str, p1: u16, ip2: &str, p2: u16) -> String {
    let a = (ip1, p1);
    let b = (ip2, p2);
    if a <= b {
        format!("{} {}:{} <-> {}:{}", proto.as_str(), ip1, p1, ip2, p2)
    } else {
        format!("{} {}:{} <-> {}:{}", proto.as_str(), ip2, p2, ip1, p1)
    }
}

#[derive(Debug)]
pub struct StreamChunk {
    pub index: usize,
    pub ts_us: u64,
    pub direction: String,
    pub payload_hex: String,
    pub payload_ascii: String,
    pub bytes: usize,
}

/// Follow a TCP or UDP conversation matching optional host/port filters.
pub fn follow_stream(
    raw: &[RawPacket],
    host_filter: Option<&str>,
    port_filter: Option<u16>,
    max_chunks: usize,
    max_bytes_per_chunk: usize,
) -> Vec<StreamChunk> {
    let mut chunks = Vec::new();
    for (idx, pkt) in raw.iter().enumerate() {
        let Some(p) = dissect_packet(idx, pkt) else {
            continue;
        };
        if p.payload_len == 0 {
            continue;
        }
        if let Some(h) = host_filter {
            if p.src_ip != h && p.dst_ip != h {
                continue;
            }
        }
        if let Some(port) = port_filter {
            if p.src_port != port && p.dst_port != port {
                continue;
            }
        }
        let end = (p.payload_offset + p.payload_len).min(pkt.data.len());
        let slice = &pkt.data[p.payload_offset..end];
        let shown = &slice[..slice.len().min(max_bytes_per_chunk)];
        let mut hex = String::with_capacity(shown.len() * 2);
        let mut ascii = String::with_capacity(shown.len());
        for &b in shown {
            let _ = write!(hex, "{b:02x}");
            ascii.push(if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '.'
            });
        }
        chunks.push(StreamChunk {
            index: idx,
            ts_us: p.ts_us,
            direction: format!("{}:{} -> {}:{}", p.src_ip, p.src_port, p.dst_ip, p.dst_port),
            payload_hex: hex,
            payload_ascii: ascii,
            bytes: slice.len(),
        });
        if chunks.len() >= max_chunks {
            break;
        }
    }
    chunks
}

/// Helper to build a synthetic Ethernet + IPv4 + TCP/UDP packet for unit tests & diagnostics.
#[allow(clippy::too_many_arguments)]
pub fn build_test_ipv4_frame(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    src_port: u16,
    dst_port: u16,
    tcp_seq: u32,
    tcp_flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let l4_hdr_len = if proto == 6 { 20 } else { 8 };
    let ip_total = (20 + l4_hdr_len + payload.len()) as u16;
    let mut frame = Vec::with_capacity(14 + ip_total as usize);
    // Ethernet header
    frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    frame.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    // IPv4 header
    frame.push(0x45);
    frame.push(0x00);
    frame.extend_from_slice(&ip_total.to_be_bytes());
    frame.extend_from_slice(&[0, 1, 0, 0]);
    frame.push(64);
    frame.push(proto);
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&src_ip);
    frame.extend_from_slice(&dst_ip);
    // L4 header
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    if proto == 6 {
        frame.extend_from_slice(&tcp_seq.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes()); // ack
        frame.push(0x50); // data offset = 20 bytes
        frame.push(tcp_flags);
        frame.extend_from_slice(&65535u16.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 0]); // csum + urg
    } else {
        let ulen = (8 + payload.len()) as u16;
        frame.extend_from_slice(&ulen.to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
    }
    frame.extend_from_slice(payload);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        let mut ext_sni = Vec::new();
        let list_len = (3 + sni_bytes.len()) as u16;
        ext_sni.extend_from_slice(&list_len.to_be_bytes());
        ext_sni.push(0); // host_name
        ext_sni.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        ext_sni.extend_from_slice(sni_bytes);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(ext_sni.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ext_sni);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id_len
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]); // cipher suite
        body.push(1);
        body.push(0); // compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let blen = body.len();
        hs.push(((blen >> 16) & 0xff) as u8);
        hs.push(((blen >> 8) & 0xff) as u8);
        hs.push((blen & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn build_dns_query(name: &str) -> Vec<u8> {
        let mut p = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        for lbl in name.split('.') {
            p.push(lbl.len() as u8);
            p.extend_from_slice(lbl.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&1u16.to_be_bytes()); // A
        p.extend_from_slice(&1u16.to_be_bytes()); // IN
        p
    }

    #[test]
    fn roundtrip_pcap_dissect_dns_http_tls_udp_jitter_and_retrans() {
        let ps5 = [192, 168, 1, 50];
        let srv = [93, 184, 216, 34];
        let dns = [8, 8, 8, 8];

        let mut raw = Vec::new();
        // 1. DNS query
        let q = build_dns_query("api.game.example");
        raw.push(RawPacket {
            ts_us: 1_000_000,
            orig_len: 0,
            linktype: DLT_EN10MB,
            data: build_test_ipv4_frame(ps5, dns, 17, 50000, 53, 0, 0, &q),
        });
        // 2. HTTP GET
        let http = b"GET /v1/matchmaking HTTP/1.1\r\nHost: api.game.example\r\n\r\n";
        raw.push(RawPacket {
            ts_us: 1_020_000,
            orig_len: 0,
            linktype: DLT_EN10MB,
            data: build_test_ipv4_frame(ps5, srv, 6, 51000, 80, 1000, 0x18, http),
        });
        // 3. TCP Retransmission (same seq 1000!)
        raw.push(RawPacket {
            ts_us: 1_050_000,
            orig_len: 0,
            linktype: DLT_EN10MB,
            data: build_test_ipv4_frame(ps5, srv, 6, 51000, 80, 1000, 0x18, http),
        });
        // 4. TLS ClientHello with SNI
        let tls = build_tls_client_hello("telemetry.game.example");
        raw.push(RawPacket {
            ts_us: 1_100_000,
            orig_len: 0,
            linktype: DLT_EN10MB,
            data: build_test_ipv4_frame(ps5, srv, 6, 51001, 443, 1, 0x18, &tls),
        });
        // 5. 5 UDP game ticks at ~60Hz (16.6ms intervals)
        for i in 0..5u64 {
            raw.push(RawPacket {
                ts_us: 1_200_000 + i * 16_667,
                orig_len: 0,
                linktype: DLT_EN10MB,
                data: build_test_ipv4_frame(ps5, srv, 17, 52000, 7777, 0, 0, b"TICKDATA"),
            });
        }

        let encoded = encode_pcap(DLT_EN10MB, &raw);
        let decoded = decode_capture(&encoded).unwrap();
        assert_eq!(decoded.len(), raw.len());

        let rep = analyze_capture(&decoded, Some("192.168.1.50"), 20);
        assert_eq!(rep.parsed_packets, 9);
        assert_eq!(rep.tcp_retransmissions, 1);
        assert_eq!(rep.dns_events.len(), 1);
        assert_eq!(rep.dns_events[0].qname, "api.game.example");
        assert_eq!(rep.http_events.len(), 2);
        assert_eq!(rep.http_events[0].host.as_deref(), Some("api.game.example"));
        assert_eq!(rep.tls_snis.len(), 1);
        assert_eq!(rep.tls_snis[0].sni, "telemetry.game.example");
        assert_eq!(rep.udp_flows.len(), 1);
        assert!((rep.udp_flows[0].avg_hz - 60.0).abs() < 1.0);

        let stream = follow_stream(&decoded, Some("192.168.1.50"), Some(80), 10, 128);
        assert_eq!(stream.len(), 2);
        assert!(stream[0].payload_ascii.contains("GET /v1/matchmaking"));
    }
}
