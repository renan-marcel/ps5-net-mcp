//! `ps5-netd` — Native `#![no_std]` Rust PS5 Network Observability MCP Server.
//! Built on `renan-marcel/ps5-mcp-core` v0.2.0 + `renan-marcel/PS5_PayloadSDK`.
#![cfg_attr(not(test), no_std)]

use core::ffi::{c_char, c_int};
use core::fmt::Write;

use ps5_mcp_core::buf::{write_json_escaped, StackBuf};
use ps5_mcp_core::http::HttpWriter;
use ps5_mcp_core::json::{json_get_i64, json_get_str};
use ps5_mcp_core::mcp::{
    send_streaming_tool_text_fn, send_tool_text, McpServerInfo, McpToolHandler,
};
use ps5_mcp_runtime::{run_daemon, DaemonConfig, Ps5McpApp, RuntimeFirmware};
use ps5_net_core::{
    write_arp_json, write_iface_json, write_netctl_json, write_route_json, ArpEntry,
    NetCtlSnapshot, NetIfaceSnapshot, RouteEntry, PS5_DEFAULT_PORT, PS5_MCP_INSTRUCTIONS,
    PS5_MCP_TOOLS_JSON, VERSION,
};

const WEB_UI_HTML: &str = include_str!("web_ui.html");
const MAX_IFACES: usize = 8;
const MAX_ROUTES: usize = 32;
const MAX_ARPS: usize = 32;

#[repr(C)]
#[derive(Clone, Copy)]
struct Ps5NetIface {
    name: [u8; 16],
    mac: [u8; 24],
    ipv4: [u8; 24],
    flags: u32,
    _pad: u32,
    mtu: u64,
    ibytes: u64,
    obytes: u64,
    ipackets: u64,
    opackets: u64,
    ierrors: u64,
    oerrors: u64,
    iqdrops: u64,
    imcasts: u64,
    omcasts: u64,
}

impl Default for Ps5NetIface {
    fn default() -> Self {
        Self {
            name: [0; 16],
            mac: [0; 24],
            ipv4: [0; 24],
            flags: 0,
            _pad: 0,
            mtu: 0,
            ibytes: 0,
            obytes: 0,
            ipackets: 0,
            opackets: 0,
            ierrors: 0,
            oerrors: 0,
            iqdrops: 0,
            imcasts: 0,
            omcasts: 0,
        }
    }
}

#[repr(C)]
struct Ps5NetCtlInfo {
    available: i32,
    device: u32,
    mtu: u32,
    rssi_pct: u32,
    http_proxy_enabled: u32,
    http_proxy_port: u32,
    ip: [u8; 24],
    gateway: [u8; 24],
    primary_dns: [u8; 24],
    secondary_dns: [u8; 24],
    http_proxy_server: [u8; 96],
}

impl Default for Ps5NetCtlInfo {
    fn default() -> Self {
        Self {
            available: 0,
            device: 0,
            mtu: 0,
            rssi_pct: 0,
            http_proxy_enabled: 0,
            http_proxy_port: 0,
            ip: [0; 24],
            gateway: [0; 24],
            primary_dns: [0; 24],
            secondary_dns: [0; 24],
            http_proxy_server: [0; 96],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Ps5NetRoute {
    if_index: u16,
    _pad: u16,
    flags: u32,
    dst: [u8; 24],
    gateway: [u8; 24],
    netmask: [u8; 24],
}

impl Default for Ps5NetRoute {
    fn default() -> Self {
        Self {
            if_index: 0,
            _pad: 0,
            flags: 0,
            dst: [0; 24],
            gateway: [0; 24],
            netmask: [0; 24],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Ps5NetArp {
    if_index: u16,
    _pad: u16,
    ip: [u8; 24],
    mac: [u8; 24],
}

impl Default for Ps5NetArp {
    fn default() -> Self {
        Self {
            if_index: 0,
            _pad: 0,
            ip: [0; 24],
            mac: [0; 24],
        }
    }
}

#[repr(C)]
#[derive(Default)]
struct Ps5TcpProbeResult {
    reachable: i32,
    err_no: i32,
    rtt_us: u32,
}

extern "C" {
    fn ps5_net_monotonic_ms() -> u64;
    fn ps5_net_list_interfaces(out: *mut Ps5NetIface, max_count: c_int) -> c_int;
    fn ps5_net_get_netctl(out: *mut Ps5NetCtlInfo);
    fn ps5_net_list_routes(out: *mut Ps5NetRoute, max_count: c_int) -> c_int;
    fn ps5_net_list_arp(out: *mut Ps5NetArp, max_count: c_int) -> c_int;
    fn ps5_net_probe_tcp(
        host: *const c_char,
        port: u16,
        timeout_ms: u32,
        out: *mut Ps5TcpProbeResult,
    );
}

fn cstr_slice(buf: &[u8]) -> &str {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..len]).unwrap_or("")
}

#[derive(Clone, Copy)]
struct PrevSample {
    name: [u8; 16],
    ibytes: u64,
    obytes: u64,
    rx_bps: u64,
    tx_bps: u64,
}

impl PrevSample {
    const fn empty() -> Self {
        Self {
            name: [0; 16],
            ibytes: 0,
            obytes: 0,
            rx_bps: 0,
            tx_bps: 0,
        }
    }
}

struct NetApp {
    fw: RuntimeFirmware,
    last_sample_ms: u64,
    prev_count: usize,
    prev: [PrevSample; MAX_IFACES],
}

impl NetApp {
    const fn new() -> Self {
        Self {
            fw: RuntimeFirmware::new(),
            last_sample_ms: 0,
            prev_count: 0,
            prev: [PrevSample::empty(); MAX_IFACES],
        }
    }

    fn refresh_rates(&mut self, ifaces: &[Ps5NetIface], now_ms: u64) -> ([u64; MAX_IFACES], [u64; MAX_IFACES]) {
        let mut rx = [0u64; MAX_IFACES];
        let mut tx = [0u64; MAX_IFACES];
        let dt_ms = now_ms.saturating_sub(self.last_sample_ms);
        let can_delta = self.last_sample_ms > 0 && dt_ms >= 200;

        for (i, cur) in ifaces.iter().enumerate() {
            let mut found = None;
            for j in 0..self.prev_count {
                if self.prev[j].name == cur.name {
                    found = Some(j);
                    break;
                }
            }
            if let Some(j) = found {
                if can_delta {
                    let dib = cur.ibytes.saturating_sub(self.prev[j].ibytes);
                    let dob = cur.obytes.saturating_sub(self.prev[j].obytes);
                    rx[i] = dib.saturating_mul(1000) / dt_ms;
                    tx[i] = dob.saturating_mul(1000) / dt_ms;
                } else {
                    rx[i] = self.prev[j].rx_bps;
                    tx[i] = self.prev[j].tx_bps;
                }
            }
        }

        if self.last_sample_ms == 0 || dt_ms >= 200 {
            self.last_sample_ms = now_ms;
            self.prev_count = ifaces.len().min(MAX_IFACES);
            for i in 0..self.prev_count {
                self.prev[i] = PrevSample {
                    name: ifaces[i].name,
                    ibytes: ifaces[i].ibytes,
                    obytes: ifaces[i].obytes,
                    rx_bps: rx[i],
                    tx_bps: tx[i],
                };
            }
        }

        (rx, tx)
    }
}

impl McpToolHandler for NetApp {
    fn server_info(&self) -> McpServerInfo {
        McpServerInfo {
            name: "ps5-netd",
            version: VERSION,
            instructions: PS5_MCP_INSTRUCTIONS,
            tools_json: PS5_MCP_TOOLS_JSON,
        }
    }

    fn call_tool<W: HttpWriter>(
        &mut self,
        name: &str,
        arguments_json: &str,
        id_raw: &str,
        writer: &mut W,
    ) {
        match name {
            "ps5_net_interfaces" => {
                let mut raw = [Ps5NetIface::default(); MAX_IFACES];
                let count = unsafe { ps5_net_list_interfaces(raw.as_mut_ptr(), MAX_IFACES as c_int) }
                    .clamp(0, MAX_IFACES as c_int) as usize;
                let now_ms = unsafe { ps5_net_monotonic_ms() };
                let (rx_bps, tx_bps) = self.refresh_rates(&raw[..count], now_ms);
                let fw = self.firmware_str();

                send_streaming_tool_text_fn(writer, id_raw, false, |out| {
                    out.write_str("{\"ok\":true,\"firmware\":\"")?;
                    write_json_escaped(out, fw)?;
                    write!(out, "\",\"count\":{},\"interfaces\":[", count)?;
                    for i in 0..count {
                        if i > 0 {
                            out.write_str(",")?;
                        }
                        let snap = NetIfaceSnapshot {
                            name: cstr_slice(&raw[i].name),
                            mac: cstr_slice(&raw[i].mac),
                            ipv4: cstr_slice(&raw[i].ipv4),
                            flags: raw[i].flags,
                            mtu: raw[i].mtu,
                            ibytes: raw[i].ibytes,
                            obytes: raw[i].obytes,
                            ipackets: raw[i].ipackets,
                            opackets: raw[i].opackets,
                            ierrors: raw[i].ierrors,
                            oerrors: raw[i].oerrors,
                            iqdrops: raw[i].iqdrops,
                            imcasts: raw[i].imcasts,
                            omcasts: raw[i].omcasts,
                            rx_bps: rx_bps[i],
                            tx_bps: tx_bps[i],
                        };
                        write_iface_json(out, &snap)?;
                    }
                    out.write_str("]}")
                });
            }
            "ps5_net_info" => {
                let mut nc = Ps5NetCtlInfo::default();
                unsafe { ps5_net_get_netctl(&mut nc) };
                let snap = NetCtlSnapshot {
                    fw: self.firmware_str(),
                    available: nc.available != 0,
                    device: if nc.device == 1 { "wifi" } else { "ethernet" },
                    mtu: nc.mtu,
                    rssi_pct: nc.rssi_pct,
                    ip: cstr_slice(&nc.ip),
                    gateway: cstr_slice(&nc.gateway),
                    primary_dns: cstr_slice(&nc.primary_dns),
                    secondary_dns: cstr_slice(&nc.secondary_dns),
                    http_proxy_enabled: nc.http_proxy_enabled != 0,
                    http_proxy_server: cstr_slice(&nc.http_proxy_server),
                    http_proxy_port: nc.http_proxy_port,
                };
                send_streaming_tool_text_fn(writer, id_raw, false, |out| {
                    write_netctl_json(out, &snap)
                });
            }
            "ps5_net_routes" => {
                let mut routes = [Ps5NetRoute::default(); MAX_ROUTES];
                let count = unsafe { ps5_net_list_routes(routes.as_mut_ptr(), MAX_ROUTES as c_int) }
                    .clamp(0, MAX_ROUTES as c_int) as usize;
                send_streaming_tool_text_fn(writer, id_raw, false, |out| {
                    write!(out, "{{\"ok\":true,\"count\":{},\"routes\":[", count)?;
                    for i in 0..count {
                        if i > 0 {
                            out.write_str(",")?;
                        }
                        let r = RouteEntry {
                            if_index: routes[i].if_index,
                            flags: routes[i].flags,
                            dst: cstr_slice(&routes[i].dst),
                            gateway: cstr_slice(&routes[i].gateway),
                            netmask: cstr_slice(&routes[i].netmask),
                        };
                        write_route_json(out, &r)?;
                    }
                    out.write_str("]}")
                });
            }
            "ps5_net_arp" => {
                let mut arps = [Ps5NetArp::default(); MAX_ARPS];
                let count = unsafe { ps5_net_list_arp(arps.as_mut_ptr(), MAX_ARPS as c_int) }
                    .clamp(0, MAX_ARPS as c_int) as usize;
                send_streaming_tool_text_fn(writer, id_raw, false, |out| {
                    write!(out, "{{\"ok\":true,\"count\":{},\"neighbors\":[", count)?;
                    for i in 0..count {
                        if i > 0 {
                            out.write_str(",")?;
                        }
                        let a = ArpEntry {
                            if_index: arps[i].if_index,
                            ip: cstr_slice(&arps[i].ip),
                            mac: cstr_slice(&arps[i].mac),
                        };
                        write_arp_json(out, &a)?;
                    }
                    out.write_str("]}")
                });
            }
            "ps5_net_probe_tcp" => {
                let Some(host) = json_get_str(arguments_json, "host") else {
                    send_tool_text(writer, id_raw, "{\"error\":\"Missing required 'host' IPv4 string\"}", true);
                    return;
                };
                let port = json_get_i64(arguments_json, "port").unwrap_or(0);
                if !(1..=65535).contains(&port) {
                    send_tool_text(writer, id_raw, "{\"error\":\"'port' must be in 1..=65535\"}", true);
                    return;
                }
                let timeout_ms = json_get_i64(arguments_json, "timeout_ms").unwrap_or(1000).clamp(50, 5000) as u32;

                let mut host_c = [0u8; 65];
                let hbytes = host.as_bytes();
                let copy_len = hbytes.len().min(64);
                host_c[..copy_len].copy_from_slice(&hbytes[..copy_len]);
                host_c[copy_len] = 0;

                let mut res = Ps5TcpProbeResult::default();
                unsafe {
                    ps5_net_probe_tcp(host_c.as_ptr().cast(), port as u16, timeout_ms, &mut res);
                }

                let mut buf: StackBuf<256> = StackBuf::new();
                let _ = write!(buf, "{{\"ok\":true,\"host\":\"");
                let _ = write_json_escaped(&mut buf, host);
                let rtt_ms_whole = res.rtt_us / 1000;
                let rtt_ms_frac = (res.rtt_us % 1000) / 10;
                let _ = write!(
                    buf,
                    "\",\"port\":{},\"reachable\":{},\"rtt_us\":{},\"rtt_ms\":{}.{:02},\"errno\":{}}}",
                    port,
                    res.reachable != 0,
                    res.rtt_us,
                    rtt_ms_whole,
                    rtt_ms_frac,
                    res.err_no
                );
                send_tool_text(writer, id_raw, buf.as_str(), false);
            }
            _ => {
                send_tool_text(writer, id_raw, "{\"error\":\"Unknown tool\"}", true);
            }
        }
    }
}

impl Ps5McpApp for NetApp {
    fn web_ui_html(&self) -> Option<&'static str> {
        Some(WEB_UI_HTML)
    }

    fn on_start(&mut self, fw: &str) {
        self.fw.set(fw);
        let mut raw = [Ps5NetIface::default(); MAX_IFACES];
        let count = unsafe { ps5_net_list_interfaces(raw.as_mut_ptr(), MAX_IFACES as c_int) }
            .clamp(0, MAX_IFACES as c_int) as usize;
        let now_ms = unsafe { ps5_net_monotonic_ms() };
        let _ = self.refresh_rates(&raw[..count], now_ms);
    }

    fn firmware_str(&self) -> &str {
        self.fw.as_str()
    }

    fn status_json(&mut self, fw: &str, out: &mut StackBuf<512>) {
        let mut nc = Ps5NetCtlInfo::default();
        unsafe { ps5_net_get_netctl(&mut nc) };
        let mut raw = [Ps5NetIface::default(); MAX_IFACES];
        let count = unsafe { ps5_net_list_interfaces(raw.as_mut_ptr(), MAX_IFACES as c_int) }
            .clamp(0, MAX_IFACES as c_int) as usize;
        let now_ms = unsafe { ps5_net_monotonic_ms() };
        let (rx_bps, tx_bps) = self.refresh_rates(&raw[..count], now_ms);

        let mut total_rx = 0u64;
        let mut total_tx = 0u64;
        for i in 0..count {
            if (raw[i].flags & 0x8) == 0 {
                total_rx = total_rx.saturating_add(rx_bps[i]);
                total_tx = total_tx.saturating_add(tx_bps[i]);
            }
        }

        let _ = (|| -> core::fmt::Result {
            out.write_str("{\"ok\":true,\"name\":\"ps5-netd\",\"version\":\"")?;
            write_json_escaped(out, VERSION)?;
            out.write_str("\",\"fw\":\"")?;
            write_json_escaped(out, fw)?;
            write!(
                out,
                "\",\"device\":\"{}\",\"ip\":\"",
                if nc.device == 1 { "wifi" } else { "ethernet" }
            )?;
            write_json_escaped(out, cstr_slice(&nc.ip))?;
            write!(
                out,
                "\",\"rssi_pct\":{},\"http_proxy_enabled\":{},\"ifaces\":{},\"rx_bps\":{},\"tx_bps\":{}}}",
                nc.rssi_pct,
                nc.http_proxy_enabled != 0,
                count,
                total_rx,
                total_tx
            )
        })();
    }
}

const CONFIG: DaemonConfig = DaemonConfig {
    app_name: "ps5-netd",
    version: VERSION,
    comm_prefix: c"ps5-netd",
    data_dir: c"/data/ps5-net-mcp",
    pin_path: c"/data/ps5-net-mcp/pin.txt",
    quiet_path: c"/data/ps5-net-mcp/quiet",
    default_port: PS5_DEFAULT_PORT,
};

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn main(
    argc: c_int,
    argv: *const *const c_char,
    _envp: *const *const c_char,
) -> c_int {
    let mut app = NetApp::new();
    run_daemon(argc, argv, &CONFIG, &mut app)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    extern "C" {
        fn abort() -> !;
    }
    unsafe { abort() }
}
