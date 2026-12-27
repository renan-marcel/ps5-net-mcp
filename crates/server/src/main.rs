//! `ps5-net-mcp` — Pure-Rust PS5 Network Monitor, Built-in HTTP/HTTPS Proxy,
//! Wireshark `.pcap`/`.pcapng` Dissector, UDP Game Jitter Analyzer & PS5 Correlator.
//! Powered by `renan-marcel/ps5-mcp-core` (Streamable HTTP `2025-03-26` + single-line NDJSON `--transport stdio`).

mod live_cap;
mod proxy;

use live_cap::LiveCaptureManager;
use proxy::ProxyState;
use ps5_mcp_core::auth::{AuthGuard, AuthOutcome};
use ps5_mcp_core::http::{
    parse_content_length_header, parse_http_request_line, parse_pin_header, send_http_response,
    HttpMethod, HttpWriter,
};
use ps5_mcp_core::mcp::{handle_mcp_http, send_tool_text, McpServerInfo, McpToolHandler};
use ps5_net_core::pcap::{analyze_capture, decode_capture, follow_stream};
use ps5_net_core::{HOST_DEFAULT_PORT, PROXY_DEFAULT_PORT, VERSION};
use serde_json::{json, Value};
use std::env;
use std::io::{self, BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_HOST: &str = "127.0.0.1";

const HOST_MCP_INSTRUCTIONS: &str = "\
Pure-Rust PS5 network analyzer, built-in HTTP/HTTPS CONNECT (SNI) proxy, and Wireshark .pcap/.pcapng dissector (zero tshark/Python needed). \
Use ps5_net_proxy_start + ps5_net_proxy_log to monitor PS5 HTTP/HTTPS domains and endpoints with zero extra hardware; \
use ps5_net_list_nics + ps5_net_capture_start/stop for live NIC .pcap capture (when Npcap/libpcap is installed); \
use ps5_net_inspect_pcap and ps5_net_follow_stream to dissect any .pcap/.pcapng file (DNS, HTTP, TLS SNI, TCP retransmissions, UDP game tick-rate/jitter); \
and use ps5_net_correlate_ps5 to cross-reference captures with live ps5-netd (:9106) console telemetry.";

const HOST_MCP_TOOLS_JSON: &str = r#"[
  {
    "name": "ps5_net_proxy_start",
    "description": "Start the built-in pure-Rust HTTP + HTTPS CONNECT (TLS SNI) intercepting proxy for the PS5. Point PS5 Network Settings -> Proxy to <PC_IP>:<port> to inspect all HTTP requests and HTTPS SNI hosts without extra hardware.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "bind_host": { "type": "string", "default": "0.0.0.0", "description": "Local interface to bind (default '0.0.0.0' so PS5 on LAN can reach it)." },
        "port": { "type": "integer", "minimum": 1024, "maximum": 65535, "default": 8808, "description": "Proxy TCP port (default 8808)." }
      },
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true }
  },
  {
    "name": "ps5_net_proxy_stop",
    "description": "Stop the running PS5 HTTP/HTTPS proxy and return aggregate request/byte counters.",
    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
    "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
  },
  {
    "name": "ps5_net_proxy_log",
    "description": "Read captured HTTP requests and HTTPS CONNECT/SNI tunnels from the built-in proxy ring buffer.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "host_contains": { "type": "string", "description": "Optional case-insensitive substring filter on host or TLS SNI." },
        "method": { "type": "string", "description": "Optional HTTP method filter (e.g. GET, POST, CONNECT)." },
        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50, "description": "Max recent entries to return." },
        "clear": { "type": "boolean", "default": false, "description": "If true, clear the proxy log ring buffer after reading." }
      },
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false }
  },
  {
    "name": "ps5_net_list_nics",
    "description": "List local network interfaces available for live Wireshark .pcap capture (loads Npcap wpcap.dll / libpcap.so dynamically at runtime).",
    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
    "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
  },
  {
    "name": "ps5_net_capture_start",
    "description": "Start a live packet capture on a local NIC (requires Npcap/libpcap) writing a standard Wireshark .pcap file. Supports BPF filters such as 'host 192.168.1.50'.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "nic": { "type": "string", "description": "Interface name returned by ps5_net_list_nics." },
        "bpf_filter": { "type": "string", "default": "", "description": "Optional BPF filter (e.g. 'host 192.168.1.50 and (tcp or udp)')." },
        "output_path": { "type": "string", "description": "Destination .pcap path (defaults to temp directory)." },
        "max_packets": { "type": "integer", "minimum": 1, "maximum": 200000, "default": 50000 },
        "max_seconds": { "type": "integer", "minimum": 1, "maximum": 300, "default": 30 }
      },
      "required": ["nic"],
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true }
  },
  {
    "name": "ps5_net_capture_stop",
    "description": "Stop the active live packet capture, finalize the .pcap file, and return capture statistics.",
    "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
    "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
  },
  {
    "name": "ps5_net_inspect_pcap",
    "description": "Dissect any Wireshark .pcap or .pcapng file in pure Rust: protocol breakdown, top talkers, DNS queries, HTTP requests, TLS SNI hostnames, TCP retransmissions/resets, and UDP game tick-rate & jitter (p50/p95/p99).",
    "inputSchema": {
      "type": "object",
      "properties": {
        "path": { "type": "string", "description": "Absolute path to a .pcap or .pcapng file." },
        "filter_ip": { "type": "string", "description": "Optional IPv4/IPv6 filter (e.g. the PS5 console IP)." },
        "max_events": { "type": "integer", "minimum": 1, "maximum": 200, "default": 40, "description": "Max DNS/HTTP/TLS events per category." }
      },
      "required": ["path"],
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
  },
  {
    "name": "ps5_net_follow_stream",
    "description": "Reassemble and inspect TCP or UDP payload chunks from a .pcap/.pcapng conversation in hex and printable ASCII (Wireshark 'Follow Stream').",
    "inputSchema": {
      "type": "object",
      "properties": {
        "path": { "type": "string", "description": "Absolute path to a .pcap or .pcapng file." },
        "host": { "type": "string", "description": "Optional IP filter." },
        "port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "Optional TCP/UDP port filter." },
        "max_chunks": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20 },
        "max_bytes_per_chunk": { "type": "integer", "minimum": 16, "maximum": 4096, "default": 512 }
      },
      "required": ["path"],
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
  },
  {
    "name": "ps5_net_correlate_ps5",
    "description": "Query live ps5-netd (:9106) on the PS5 and correlate its active IP/interfaces/DNS/HTTP proxy settings with a local .pcap file and/or active host proxy log.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "ps5_host": { "type": "string", "description": "PS5 IP address." },
        "ps5_port": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 9106 },
        "pin": { "type": "string", "description": "6-digit PIN for ps5-netd." },
        "pcap_path": { "type": "string", "description": "Optional .pcap/.pcapng file to filter and correlate with the PS5 IP." }
      },
      "required": ["ps5_host", "pin"],
      "additionalProperties": false
    },
    "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": true }
  }
]"#;

struct NetHostHandler {
    proxy: Arc<ProxyState>,
    capture: Arc<LiveCaptureManager>,
}

impl NetHostHandler {
    fn new() -> Self {
        Self {
            proxy: ProxyState::new(),
            capture: LiveCaptureManager::new(),
        }
    }

    fn dispatch(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "ps5_net_proxy_start" => {
                let bind = args
                    .get("bind_host")
                    .and_then(|v| v.as_str())
                    .unwrap_or("0.0.0.0");
                let port = args
                    .get("port")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(PROXY_DEFAULT_PORT as u64) as u16;
                let bound = self.proxy.start(bind, port)?;
                Ok(json!({
                    "ok": true,
                    "listening": bound,
                    "port": port,
                    "ps5_setup_hint": format!(
                        "On PS5: Settings -> Network -> Settings -> Set Up Internet Connection -> Advanced Settings -> Proxy Server = Use, Address = <YOUR_PC_LAN_IP>, Port = {port}."
                    )
                }))
            }
            "ps5_net_proxy_stop" => {
                let was_running = self.proxy.stop();
                Ok(json!({
                    "ok": true,
                    "stopped": was_running,
                    "total_requests": self.proxy.total_requests.load(std::sync::atomic::Ordering::Relaxed),
                    "total_bytes_tx": self.proxy.total_bytes_tx.load(std::sync::atomic::Ordering::Relaxed),
                    "total_bytes_rx": self.proxy.total_bytes_rx.load(std::sync::atomic::Ordering::Relaxed)
                }))
            }
            "ps5_net_proxy_log" => {
                let host_filter = args
                    .get("host_contains")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_ascii_lowercase());
                let method_filter = args
                    .get("method")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_ascii_uppercase());
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(50)
                    .clamp(1, 500) as usize;
                let clear = args.get("clear").and_then(|v| v.as_bool()).unwrap_or(false);

                let mut guard = self.proxy.logs.lock().map_err(|_| "lock poisoned")?;
                let matched: Vec<_> = guard
                    .iter()
                    .rev()
                    .filter(|e| {
                        if let Some(ref hf) = host_filter {
                            let h_ok = e.host.to_ascii_lowercase().contains(hf);
                            let sni_ok = e
                                .tls_sni
                                .as_deref()
                                .map(|s| s.to_ascii_lowercase().contains(hf))
                                .unwrap_or(false);
                            if !h_ok && !sni_ok {
                                return false;
                            }
                        }
                        if let Some(ref mf) = method_filter {
                            if e.method.to_ascii_uppercase() != *mf {
                                return false;
                            }
                        }
                        true
                    })
                    .take(limit)
                    .cloned()
                    .collect();
                if clear {
                    guard.clear();
                }
                Ok(json!({
                    "ok": true,
                    "proxy_running": self.proxy.running.load(std::sync::atomic::Ordering::Relaxed),
                    "returned": matched.len(),
                    "total_requests": self.proxy.total_requests.load(std::sync::atomic::Ordering::Relaxed),
                    "entries": matched
                }))
            }
            "ps5_net_list_nics" => {
                match live_cap::list_nics() {
                    Ok(nics) => Ok(json!({
                        "ok": true,
                        "pcap_backend": "npcap_or_libpcap",
                        "count": nics.len(),
                        "nics": nics
                    })),
                    Err(msg) => Ok(json!({
                        "ok": false,
                        "pcap_backend": "unavailable",
                        "count": 0,
                        "nics": [],
                        "hint": msg
                    })),
                }
            }
            "ps5_net_capture_start" => {
                let nic = args
                    .get("nic")
                    .and_then(|v| v.as_str())
                    .ok_or("Missing required 'nic'")?;
                let bpf = args
                    .get("bpf_filter")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let max_packets = args
                    .get("max_packets")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(50_000);
                let max_seconds = args
                    .get("max_seconds")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(30);
                let out_path = if let Some(p) = args.get("output_path").and_then(|v| v.as_str()) {
                    PathBuf::from(p)
                } else {
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    env::temp_dir().join(format!("ps5-net-{ts}.pcap"))
                };
                let st = self
                    .capture
                    .start(nic, bpf, out_path, max_packets, max_seconds)?;
                Ok(json!({ "ok": true, "capture": st }))
            }
            "ps5_net_capture_stop" => {
                let st = self.capture.stop();
                Ok(json!({ "ok": true, "capture": st }))
            }
            "ps5_net_inspect_pcap" => {
                let path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or("Missing required 'path'")?;
                let filter_ip = args.get("filter_ip").and_then(|v| v.as_str());
                let max_events = args
                    .get("max_events")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(40)
                    .clamp(1, 200) as usize;
                let raw_bytes =
                    std::fs::read(path).map_err(|e| format!("Failed reading {path}: {e}"))?;
                let pkts = decode_capture(&raw_bytes)?;
                let rep = analyze_capture(&pkts, filter_ip, max_events);
                Ok(report_to_json(path, &rep))
            }
            "ps5_net_follow_stream" => {
                let path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or("Missing required 'path'")?;
                let host = args.get("host").and_then(|v| v.as_str());
                let port = args.get("port").and_then(|v| v.as_u64()).map(|v| v as u16);
                let max_chunks = args
                    .get("max_chunks")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(20)
                    .clamp(1, 100) as usize;
                let max_bytes = args
                    .get("max_bytes_per_chunk")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(512)
                    .clamp(16, 4096) as usize;
                let raw_bytes =
                    std::fs::read(path).map_err(|e| format!("Failed reading {path}: {e}"))?;
                let pkts = decode_capture(&raw_bytes)?;
                let chunks = follow_stream(&pkts, host, port, max_chunks, max_bytes);
                let items: Vec<Value> = chunks
                    .into_iter()
                    .map(|c| {
                        json!({
                            "packet_index": c.index,
                            "ts_us": c.ts_us,
                            "direction": c.direction,
                            "bytes": c.bytes,
                            "ascii": c.payload_ascii,
                            "hex": c.payload_hex
                        })
                    })
                    .collect();
                Ok(json!({
                    "ok": true,
                    "path": path,
                    "chunk_count": items.len(),
                    "chunks": items
                }))
            }
            "ps5_net_correlate_ps5" => {
                let host = args
                    .get("ps5_host")
                    .and_then(|v| v.as_str())
                    .ok_or("Missing required 'ps5_host'")?;
                let port = args
                    .get("ps5_port")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(9106) as u16;
                let pin = args
                    .get("pin")
                    .and_then(|v| v.as_str())
                    .ok_or("Missing required 'pin'")?;
                let pcap_path = args.get("pcap_path").and_then(|v| v.as_str());

                let ps5_info = call_ps5_netd(host, port, pin, "ps5_net_info")?;
                let ps5_ifaces = call_ps5_netd(host, port, pin, "ps5_net_interfaces")?;

                let proxy_hits: Vec<_> = self
                    .proxy
                    .logs
                    .lock()
                    .map(|g| {
                        g.iter()
                            .rev()
                            .filter(|e| e.client_ip == host)
                            .take(25)
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();

                let pcap_summary = if let Some(p) = pcap_path {
                    let bytes =
                        std::fs::read(p).map_err(|e| format!("Failed reading {p}: {e}"))?;
                    let pkts = decode_capture(&bytes)?;
                    let rep = analyze_capture(&pkts, Some(host), 25);
                    Some(report_to_json(p, &rep))
                } else {
                    None
                };

                Ok(json!({
                    "ok": true,
                    "ps5_host": host,
                    "ps5_netctl": ps5_info,
                    "ps5_interfaces": ps5_ifaces,
                    "proxy_entries_for_ps5": proxy_hits.len(),
                    "recent_proxy_entries": proxy_hits,
                    "pcap_correlation": pcap_summary
                }))
            }
            _ => Err(format!("Unknown tool: {name}")),
        }
    }
}

fn report_to_json(path: &str, rep: &ps5_net_core::pcap::PcapReport) -> Value {
    json!({
        "ok": true,
        "path": path,
        "total_packets": rep.total_packets,
        "parsed_packets": rep.parsed_packets,
        "total_bytes": rep.total_bytes,
        "duration_sec": (rep.duration_sec * 1000.0).round() / 1000.0,
        "protocols": rep.protocol_counts,
        "tcp_health": {
            "retransmissions": rep.tcp_retransmissions,
            "resets": rep.tcp_resets
        },
        "top_talkers": rep.top_talkers.iter().map(|(ip, p, b)| json!({"ip": ip, "packets": p, "bytes": b})).collect::<Vec<_>>(),
        "conversations": rep.conversations.iter().map(|(c, p, b)| json!({"flow": c, "packets": p, "bytes": b})).collect::<Vec<_>>(),
        "dns_events": rep.dns_events.iter().map(|d| json!({"is_response": d.is_response, "qname": d.qname, "qtype": d.qtype, "rcode": d.rcode, "answers": d.answers})).collect::<Vec<_>>(),
        "http_events": rep.http_events.iter().map(|h| json!({"is_response": h.is_response, "summary": h.summary, "host": h.host})).collect::<Vec<_>>(),
        "tls_snis": rep.tls_snis.iter().map(|t| json!({"version": t.version, "sni": t.sni, "alpn": t.alpn})).collect::<Vec<_>>(),
        "udp_game_flows": rep.udp_flows.iter().map(|u| json!({
            "flow": u.flow,
            "packets": u.packets,
            "bytes": u.bytes,
            "avg_hz": (u.avg_hz * 100.0).round() / 100.0,
            "p50_ms": (u.p50_ms * 100.0).round() / 100.0,
            "p95_ms": (u.p95_ms * 100.0).round() / 100.0,
            "p99_ms": (u.p99_ms * 100.0).round() / 100.0,
            "max_gap_ms": (u.max_gap_ms * 100.0).round() / 100.0
        })).collect::<Vec<_>>()
    })
}

fn call_ps5_netd(host: &str, port: u16, pin: &str, tool: &str) -> Result<Value, String> {
    let addr = format!("{host}:{port}");
    let mut stream = TcpStream::connect(&addr)
        .map_err(|e| format!("Failed to connect to ps5-netd at {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": tool, "arguments": {} }
    })
    .to_string();
    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {pin}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    io::Write::write_all(&mut stream, req.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;

    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .map_err(|e| format!("read failed: {e}"))?;
    let body = extract_http_body(&resp).ok_or("Malformed HTTP response from ps5-netd")?;
    let rpc: Value =
        serde_json::from_slice(body).map_err(|e| format!("Invalid JSON from ps5-netd: {e}"))?;
    let text = rpc
        .pointer("/result/content/0/text")
        .and_then(|v| v.as_str())
        .ok_or("Missing MCP text content from ps5-netd")?;
    serde_json::from_str(text).map_err(|e| format!("Invalid tool JSON from ps5-netd: {e}"))
}

impl McpToolHandler for NetHostHandler {
    fn server_info(&self) -> McpServerInfo {
        McpServerInfo {
            name: "ps5-net-mcp",
            version: VERSION,
            instructions: HOST_MCP_INSTRUCTIONS,
            tools_json: HOST_MCP_TOOLS_JSON,
        }
    }

    fn call_tool<W: HttpWriter>(
        &mut self,
        name: &str,
        arguments_json: &str,
        id_raw: &str,
        writer: &mut W,
    ) {
        let args: Value = serde_json::from_str(arguments_json).unwrap_or_else(|_| json!({}));
        match self.dispatch(name, &args) {
            Ok(val) => send_tool_text(writer, id_raw, &val.to_string(), false),
            Err(msg) => {
                let err_json = json!({ "ok": false, "error": msg }).to_string();
                send_tool_text(writer, id_raw, &err_json, true);
            }
        }
    }
}

struct CaptureWriter(Vec<u8>);
impl HttpWriter for CaptureWriter {
    fn write_all(&mut self, data: &[u8]) -> bool {
        self.0.extend_from_slice(data);
        true
    }
}

fn extract_http_body(raw: &[u8]) -> Option<&[u8]> {
    raw.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| &raw[pos + 4..])
}

fn run_stdio(handler: &mut NetHostHandler) -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cap = CaptureWriter(Vec::new());
        handle_mcp_http(HttpMethod::Post, trimmed, handler, &mut cap);
        if let Some(body) = extract_http_body(&cap.0) {
            if !body.is_empty() {
                // MCP stdio requires strictly single-line NDJSON (no embedded CR/LF).
                let single_line: Vec<u8> = body
                    .iter()
                    .map(|&b| if b == b'\n' || b == b'\r' { b' ' } else { b })
                    .collect();
                stdout.write_all(&single_line)?;
                stdout.write_all(b"\n")?;
                stdout.flush()?;
            }
        }
    }
    Ok(())
}

fn handle_http_conn(
    mut stream: TcpStream,
    handler: &mut NetHostHandler,
    auth: &mut Option<AuthGuard>,
    boot: Instant,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        match stream.read(&mut tmp) {
            Ok(0) => return,
            Ok(n) => {
                raw.extend_from_slice(&tmp[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if raw.len() > 65536 {
                    return;
                }
            }
            Err(_) => return,
        }
    };

    let (method, path, content_len, pin_hdr) = {
        let hdr_str = String::from_utf8_lossy(&raw[..header_end]);
        let mut lines = hdr_str.lines();
        let Some(req_line) = lines.next() else {
            return;
        };
        let Some(parsed) = parse_http_request_line(req_line) else {
            return;
        };

        let mut content_len = 0usize;
        let mut pin_hdr: Option<String> = None;
        for l in lines {
            if let Some(cl) = parse_content_length_header(l) {
                content_len = cl;
            }
            if let Some(p) = parse_pin_header(l) {
                pin_hdr = Some(p.to_string());
            }
        }
        (parsed.method, parsed.path.to_string(), content_len, pin_hdr)
    };

    while raw.len() < header_end + content_len && raw.len() < 4 * 1024 * 1024 {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => raw.extend_from_slice(&tmp[..n]),
        }
    }

    let body = String::from_utf8_lossy(&raw[header_end..(header_end + content_len).min(raw.len())]);
    let writer = &mut stream;

    if method == HttpMethod::Options {
        send_http_response(writer, "204 No Content", "text/plain", b"", false);
        return;
    }

    if path == "/health" {
        let s = json!({
            "ok": true,
            "service": "ps5-net-mcp",
            "version": VERSION,
            "proxy_running": handler.proxy.running.load(std::sync::atomic::Ordering::Relaxed)
        })
        .to_string();
        send_http_response(writer, "200 OK", "application/json", s.as_bytes(), false);
        return;
    }

    if let Some(ref mut guard) = auth {
        let now_ms = boot.elapsed().as_millis() as u64;
        let provided = pin_hdr.as_deref().unwrap_or("");
        match guard.verify(provided.as_bytes(), now_ms) {
            AuthOutcome::Accepted => {}
            AuthOutcome::Locked { .. } => {
                send_http_response(
                    writer,
                    "429 Too Many Requests",
                    "application/json",
                    b"{\"error\":\"PIN locked out\"}",
                    false,
                );
                return;
            }
            AuthOutcome::Rejected { .. } => {
                send_http_response(
                    writer,
                    "401 Unauthorized",
                    "application/json",
                    b"{\"error\":\"Invalid PIN\"}",
                    false,
                );
                return;
            }
        }
    }

    if path == "/mcp" {
        handle_mcp_http(method, &body, handler, writer);
    } else {
        send_http_response(
            writer,
            "404 Not Found",
            "application/json",
            b"{\"error\":\"Not found; MCP endpoint is POST /mcp\"}",
            false,
        );
    }
}

fn main() {
    let mut transport = env::var("PS5_NET_TRANSPORT").unwrap_or_else(|_| "http".into());
    let mut host = env::var("PS5_NET_HOST").unwrap_or_else(|_| DEFAULT_HOST.into());
    let mut port: u16 = env::var("PS5_NET_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(HOST_DEFAULT_PORT);
    let mut token = env::var("PS5_NET_PIN")
        .or_else(|_| env::var("PS5_NET_TOKEN"))
        .ok()
        .filter(|s| !s.is_empty());

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--transport" => {
                if let Some(v) = args.next() {
                    transport = v;
                }
            }
            "--host" => {
                if let Some(v) = args.next() {
                    host = v;
                }
            }
            "--port" => {
                if let Some(v) = args.next() {
                    if let Ok(p) = v.parse() {
                        port = p;
                    }
                }
            }
            "--token" => {
                token = args.next();
            }
            "--help" | "-h" => {
                println!("ps5-net-mcp {VERSION}");
                println!("Usage: ps5-net-mcp [--transport http|stdio] [--host 127.0.0.1] [--port {HOST_DEFAULT_PORT}] [--token PIN]");
                return;
            }
            _ => {}
        }
    }

    let mut handler = NetHostHandler::new();

    if transport == "stdio" {
        if let Err(e) = run_stdio(&mut handler) {
            eprintln!("ps5-net-mcp stdio error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let mut auth = token.and_then(|t| {
        if t.len() == 6 && t.bytes().all(|b| b.is_ascii_digit()) {
            let mut arr = [0u8; 6];
            arr.copy_from_slice(t.as_bytes());
            Some(AuthGuard::new(arr))
        } else {
            None
        }
    });

    let addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&addr).unwrap_or_else(|e| {
        eprintln!("Failed to bind {addr}: {e}");
        std::process::exit(1);
    });
    eprintln!("ps5-net-mcp {VERSION} listening on http://{addr}/mcp");

    let boot = Instant::now();
    for stream in listener.incoming().flatten() {
        handle_http_conn(stream, &mut handler, &mut auth, boot);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ps5_net_core::pcap::{build_test_ipv4_frame, encode_pcap, RawPacket, DLT_EN10MB};

    #[test]
    fn proxy_roundtrip_captures_http_request() {
        // Spawn tiny mock origin server
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = origin.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = io::Write::write_all(&mut s, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
            }
        });

        let mut h = NetHostHandler::new();
        let st = h
            .dispatch("ps5_net_proxy_start", &json!({"bind_host": "127.0.0.1", "port": 0}))
            .unwrap();
        let listen_addr = st["listening"].as_str().unwrap().to_string();

        // Send HTTP request through proxy
        let mut c = TcpStream::connect(&listen_addr).unwrap();
        let req = format!(
            "GET http://127.0.0.1:{origin_port}/test-path HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
        );
        io::Write::write_all(&mut c, req.as_bytes()).unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("hello"));

        let log = h.dispatch("ps5_net_proxy_log", &json!({"limit": 10})).unwrap();
        assert_eq!(log["returned"].as_u64(), Some(1));
        assert_eq!(log["entries"][0]["path"].as_str(), Some("/test-path"));
        assert_eq!(log["entries"][0]["status"].as_u64(), Some(200));

        let stopped = h.dispatch("ps5_net_proxy_stop", &json!({})).unwrap();
        assert_eq!(stopped["stopped"].as_bool(), Some(true));
    }

    #[test]
    fn inspect_and_follow_pcap_tool() {
        let tmp = env::temp_dir().join("ps5-net-mcp-unit-test.pcap");
        let pkt = RawPacket {
            ts_us: 1_000_000,
            orig_len: 0,
            linktype: DLT_EN10MB,
            data: build_test_ipv4_frame(
                [192, 168, 1, 77],
                [10, 0, 0, 1],
                6,
                55555,
                80,
                100,
                0x18,
                b"GET /status HTTP/1.1\r\nHost: ps5.test\r\n\r\n",
            ),
        };
        std::fs::write(&tmp, encode_pcap(DLT_EN10MB, &[pkt])).unwrap();

        let mut h = NetHostHandler::new();
        let ins = h
            .dispatch("ps5_net_inspect_pcap", &json!({"path": tmp.to_string_lossy()}))
            .unwrap();
        assert_eq!(ins["parsed_packets"].as_u64(), Some(1));
        assert_eq!(ins["http_events"][0]["host"].as_str(), Some("ps5.test"));

        let flw = h
            .dispatch(
                "ps5_net_follow_stream",
                &json!({"path": tmp.to_string_lossy(), "port": 80}),
            )
            .unwrap();
        assert_eq!(flw["chunk_count"].as_u64(), Some(1));
        assert!(flw["chunks"][0]["ascii"].as_str().unwrap().contains("GET /status"));

        let _ = std::fs::remove_file(&tmp);
    }
}
