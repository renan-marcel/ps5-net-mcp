# Phase 0 Hardware Probe Findings — PS5 Network APIs (FW 13.60)

Before designing `ps5-netd.elf`, we ran read-only Phase 0 probes on real PS5 hardware (FW `13.60`, `elfldr` context) to establish ground truth on which FreeBSD/Prospero network interfaces exist and are safe.

## 1. `/dev` Device Nodes (228 entries on FW 13.60)

- `/dev/bpf*`: **Absent** (Sony compiles the retail Prospero kernel without `device bpf`).
- `/dev/pflog`, `/dev/tun*`, `/dev/tap*`, `/dev/netmap`: **Absent**.
- Conclusion: native on-console `libpcap`/`tcpdump` capture is not available without invasive kernel hooks (which would also violate HV/XOM compatibility on FW 14.x).

## 2. Verified Safe On-Console APIs (Used by `ps5-netd.elf`)

| API / Mechanism | Result on FW 13.60 | Notes |
| --- | --- | --- |
| `getifaddrs()` | `rc=0`, lists `eth0`, `lo0`, `wlan0`, `wlan1` | Returns flags, MAC (`AF_LINK`), IPv4 (`AF_INET`), IPv6, and `ifa_data` |
| PS5 `if_data` layout (raw `u64` dump) | Verified byte-exact offsets | Shifted vs stock FreeBSD 11 header: `0x08` MTU, `0x10` baudrate, `0x30` `ipackets`, `0x38` `ierrors`, `0x40` `opackets`, `0x48` `oerrors`, `0x58` `ibytes`, `0x60` `obytes`, `0x68` `imcasts`, `0x70` `omcasts`, `0x78` `iqdrops` |
| `sysctl(PF_ROUTE, NET_RT_IFLIST)` | `rc=0`, 1408 bytes | Full interface messages |
| `sysctl(PF_ROUTE, NET_RT_DUMP)` | `rc=0`, 6536 bytes | Complete kernel IPv4 routing table (`0.0.0.0/0 -> gw`, local subnet, multicast) |
| `sysctl(PF_ROUTE, NET_RT_FLAGS / RTF_LLINFO)` | `rc=0`, 720 bytes | Kernel ARP neighbor table (LAN IPv4 ↔ MAC) |
| `libSceNetCtl.sprx` (`sceNetCtlInit` + `sceNetCtlGetInfo`) | `rc=0x0` | Reports wired/Wi-Fi (`code=1`), MTU (`code=3`), Wi-Fi RSSI % (`code=9`), IP (`14`), gateway (`16`), primary/secondary DNS (`17`/`18`), HTTP proxy enabled/server/port (`19`/`20`/`21`) |
| Non-blocking `socket` + `connect` + `poll` | Safe standard POSIX | Console-side TCP reachability and connect RTT latency in microseconds |

## 3. Stripped / Unsafe APIs (Explicitly Excluded)

- `net.inet.tcp.pcblist`, `net.inet.udp.pcblist`, `net.inet.tcp.stats`, `net.inet.udp.stats`, `net.inet.ip.stats`, `KERN_PROC_FILEDESC`, `KERN_FILE`: return `ENOENT` (`errno=2`) on retail FW 13.60 (both by name and numeric MIB).
- `libSceNet.sprx` `sceNetShowNetstat()` / calling `sceNetInit()` from `elfldr` context: **unsafe** (disrupted network/console stability during Phase 0c probe) — explicitly **NOT** used by `ps5-netd.elf`.

## 4. Resulting Hybrid Architecture

1. **`ps5-netd.elf` (`:9106/mcp`, Rust `#![no_std]` + `ps5-mcp-core v0.2.0`):** zero-heap, zero kernel hooks, FW `1.00–14.42` safe observability (calibrated interface throughput/counters, NetCtl Wi-Fi RSSI/DNS/proxy config, routing table, ARP neighbors, and console-side TCP RTT probe).
2. **`ps5-net-mcp` (`:8805` + `--transport stdio`, pure Rust on PC):**
   - Built-in HTTP + HTTPS `CONNECT` (TLS SNI) proxy (`:8808`) requiring **zero extra hardware**.
   - Pure-Rust Wireshark `.pcap` / `.pcapng` reader, writer, L2–L7 dissector (DNS, HTTP, TLS SNI, TCP retransmissions/resets, stream reassembly, UDP game tick-rate & p50/p95/p99 jitter).
   - Dynamic runtime Npcap (`wpcap.dll`) / `libpcap.so` live NIC capture (zero compile-time C dependency).
   - Live correlation (`ps5_net_correlate_ps5`) joining console telemetry from `ps5-netd.elf` with host proxy/PCAP captures.
