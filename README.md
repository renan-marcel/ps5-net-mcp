# ps5-net-mcp

**Hybrid PS5 Network Monitor, Built-in HTTP/HTTPS Proxy & Pure-Rust Wireshark `.pcap` Dissector for AI Agents (MCP Streamable HTTP `2025-03-26` + `stdio`)**

Part of the [PS5 MCP Suite](https://renan-marcel.github.io/ps5-mcp-suite/). Built on [`ps5-mcp-core` v0.2.0](https://github.com/renan-marcel/ps5-mcp-core) and [`PS5_PayloadSDK`](https://github.com/renan-marcel/PS5_PayloadSDK) (`FW 1.00–14.42`).

## Architecture

Because the retail PS5 FreeBSD/Prospero kernel does not expose `/dev/bpf*` (verified in [docs/net-probe-findings.md](docs/net-probe-findings.md)), `ps5-net-mcp` uses a **two-part hybrid architecture** with zero kernel hooks and zero external Python/tshark dependencies:

1. **On-Console Daemon — `ps5-netd.elf` (`:9106/mcp` + Web UI, Rust `#![no_std]`)**
   - `ps5_net_interfaces` — Live interfaces (`eth0`, `wlan0`, `wlan1`, `lo0`), MAC, IPv4, MTU, PS5-calibrated TX/RX bytes & packets, errors, drops, and live KB/s throughput deltas.
   - `ps5_net_info` — `libSceNetCtl` Wi-Fi/Ethernet link, RSSI %, IP, gateway, DNS servers, MTU, and active PS5 HTTP proxy configuration.
   - `ps5_net_routes` — Full kernel IPv4 routing table (`PF_ROUTE / NET_RT_DUMP`).
   - `ps5_net_arp` — Kernel ARP neighbor table (`PF_ROUTE / RTF_LLINFO`).
   - `ps5_net_probe_tcp` — Console-side non-blocking TCP reachability & RTT latency (ms) probe.

2. **Host PC MCP Server — `ps5-net-mcp` (`:8805/mcp` or `--transport stdio`, pure Rust)**
   - **Zero-hardware HTTP/HTTPS (`CONNECT` + TLS SNI) Proxy (`:8808`):**
     - `ps5_net_proxy_start`, `ps5_net_proxy_stop`, `ps5_net_proxy_log`
   - **Wireshark `.pcap` / `.pcapng` Dissector & Live NIC Capture (dynamic Npcap/libpcap):**
     - `ps5_net_list_nics`, `ps5_net_capture_start`, `ps5_net_capture_stop`
     - `ps5_net_inspect_pcap` — Protocol counts, top talkers, DNS queries, HTTP requests, TLS SNI hostnames, TCP retransmissions/resets, and **UDP game tick-rate & p50/p95/p99 jitter**.
     - `ps5_net_follow_stream` — Hex + ASCII conversation reassembly.
   - **Cross-Correlation:**
     - `ps5_net_correlate_ps5` — Joins live `ps5-netd.elf` (`:9106`) console state with host proxy logs and/or `.pcap` captures.

## Quick Start

### Claude Code
```bash
# On-console PS5 daemon
claude mcp add -s user --transport http ps5-net http://<PS5_IP>:9106/mcp --header "Authorization: Bearer <PIN>"

# Host PC analyzer + proxy + .pcap dissector
claude mcp add -s user ps5-net-host -- /path/to/ps5-net-mcp --transport stdio
```

### Codex CLI
```toml
[mcp_servers.ps5-net]
url = "http://<PS5_IP>:9106/mcp"
http_headers = { Authorization = "Bearer <PIN>" }

[mcp_servers.ps5-net-host]
command = "/path/to/ps5-net-mcp"
args = ["--transport", "stdio"]
```

## License

GPL-3.0-only
