//! Built-in pure-Rust HTTP + HTTPS `CONNECT` (TLS SNI) intercepting proxy for PS5.
//! Works out-of-the-box with zero Npcap, zero Wireshark, and zero extra hardware:
//! simply point PS5 Network Settings -> HTTP Proxy to `<PC_IP>:<port>`.

use serde::Serialize;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_LOG_ENTRIES: usize = 2000;

#[derive(Clone, Debug, Serialize)]
pub struct ProxyLogEntry {
    pub seq: u64,
    pub ts_ms: u64,
    pub client_ip: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub tls_sni: Option<String>,
    pub status: u16,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub duration_ms: u64,
    pub error: Option<String>,
}

pub struct ProxyState {
    pub running: AtomicBool,
    pub next_seq: AtomicU64,
    pub total_requests: AtomicU64,
    pub total_bytes_tx: AtomicU64,
    pub total_bytes_rx: AtomicU64,
    pub bind_addr: Mutex<String>,
    pub logs: Mutex<VecDeque<ProxyLogEntry>>,
    stop_flag: AtomicBool,
}

impl ProxyState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            running: AtomicBool::new(false),
            next_seq: AtomicU64::new(1),
            total_requests: AtomicU64::new(0),
            total_bytes_tx: AtomicU64::new(0),
            total_bytes_rx: AtomicU64::new(0),
            bind_addr: Mutex::new(String::new()),
            logs: Mutex::new(VecDeque::with_capacity(256)),
            stop_flag: AtomicBool::new(false),
        })
    }

    pub fn push_log(&self, entry: ProxyLogEntry) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.total_bytes_tx
            .fetch_add(entry.bytes_tx, Ordering::Relaxed);
        self.total_bytes_rx
            .fetch_add(entry.bytes_rx, Ordering::Relaxed);
        if let Ok(mut g) = self.logs.lock() {
            if g.len() >= MAX_LOG_ENTRIES {
                g.pop_front();
            }
            g.push_back(entry);
        }
    }

    pub fn start(self: &Arc<Self>, bind: &str, port: u16) -> Result<String, String> {
        if self.running.load(Ordering::SeqCst) {
            let cur = self.bind_addr.lock().map(|g| g.clone()).unwrap_or_default();
            return Err(format!("Proxy already running on {cur}"));
        }
        let addr_str = format!("{bind}:{port}");
        let listener =
            TcpListener::bind(&addr_str).map_err(|e| format!("Failed to bind {addr_str}: {e}"))?;
        let actual = listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or(addr_str);
        let _ = listener.set_nonblocking(true);

        self.stop_flag.store(false, Ordering::SeqCst);
        self.running.store(true, Ordering::SeqCst);
        if let Ok(mut g) = self.bind_addr.lock() {
            *g = actual.clone();
        }

        let state = Arc::clone(self);
        thread::spawn(move || {
            while !state.stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        let st = Arc::clone(&state);
                        thread::spawn(move || handle_client(stream, peer, st));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }
            state.running.store(false, Ordering::SeqCst);
        });

        Ok(actual)
    }

    pub fn stop(&self) -> bool {
        if !self.running.load(Ordering::SeqCst) {
            return false;
        }
        self.stop_flag.store(true, Ordering::SeqCst);
        // Wait briefly for accept loop to observe stop_flag
        for _ in 0..20 {
            if !self.running.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        true
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn handle_client(mut client: TcpStream, peer: SocketAddr, state: Arc<ProxyState>) {
    let t0 = Instant::now();
    let _ = client.set_nonblocking(false);
    let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(15)));

    let mut req_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        match client.read(&mut tmp) {
            Ok(0) => return,
            Ok(n) => {
                req_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if req_buf.len() > 65536 {
                    return;
                }
            }
            Err(_) => return,
        }
    };

    let header_str = String::from_utf8_lossy(&req_buf[..header_end]);
    let mut lines = header_str.lines();
    let Some(req_line) = lines.next() else {
        return;
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    let seq = state.next_seq.fetch_add(1, Ordering::Relaxed);
    let client_ip = peer.ip().to_string();

    if method.eq_ignore_ascii_case("CONNECT") {
        // HTTPS tunnel: CONNECT host:port HTTP/1.1
        let host_port = if target.contains(':') {
            target.clone()
        } else {
            format!("{target}:443")
        };
        let mut entry = ProxyLogEntry {
            seq,
            ts_ms: now_ms(),
            client_ip,
            method: "CONNECT".into(),
            host: host_port.clone(),
            path: String::new(),
            tls_sni: None,
            status: 200,
            bytes_tx: 0,
            bytes_rx: 0,
            duration_ms: 0,
            error: None,
        };

        let upstream = match TcpStream::connect(&host_port) {
            Ok(s) => s,
            Err(e) => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
                entry.status = 502;
                entry.error = Some(e.to_string());
                entry.duration_ms = t0.elapsed().as_millis() as u64;
                state.push_log(entry);
                return;
            }
        };

        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
        {
            return;
        }

        // Peek first TLS ClientHello packet from client to capture SNI
        let mut first_buf = [0u8; 2048];
        let mut up_clone = match upstream.try_clone() {
            Ok(s) => s,
            Err(_) => return,
        };
        let cl_clone = match client.try_clone() {
            Ok(s) => s,
            Err(_) => return,
        };

        let mut tx_bytes = 0u64;
        if let Ok(n) = client.read(&mut first_buf) {
            if n > 0 {
                entry.tls_sni = extract_sni(&first_buf[..n]);
                if up_clone.write_all(&first_buf[..n]).is_err() {
                    entry.duration_ms = t0.elapsed().as_millis() as u64;
                    state.push_log(entry);
                    return;
                }
                tx_bytes += n as u64;
            }
        }

        let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = upstream.set_read_timeout(Some(Duration::from_secs(30)));

        let t_up = thread::spawn(move || copy_stream(client, up_clone));
        let rx_bytes = copy_stream(upstream, cl_clone);
        tx_bytes += t_up.join().unwrap_or(0);

        entry.bytes_tx = tx_bytes;
        entry.bytes_rx = rx_bytes;
        entry.duration_ms = t0.elapsed().as_millis() as u64;
        state.push_log(entry);
        return;
    }

    // Plain HTTP proxy request: GET http://host[:port]/path HTTP/1.1
    let mut host_hdr = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                host_hdr = Some(v.trim().to_string());
                break;
            }
        }
    }

    let (host_port, rel_path) = parse_http_target(&target, host_hdr.as_deref());
    let mut entry = ProxyLogEntry {
        seq,
        ts_ms: now_ms(),
        client_ip,
        method: method.clone(),
        host: host_port.clone(),
        path: rel_path.clone(),
        tls_sni: None,
        status: 0,
        bytes_tx: req_buf.len() as u64,
        bytes_rx: 0,
        duration_ms: 0,
        error: None,
    };

    let mut upstream = match TcpStream::connect(&host_port) {
        Ok(s) => s,
        Err(e) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            entry.status = 502;
            entry.error = Some(e.to_string());
            entry.duration_ms = t0.elapsed().as_millis() as u64;
            state.push_log(entry);
            return;
        }
    };
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(15)));

    // Rewrite first line with relative path & force Connection: close for clean framing
    let mut forward = format!("{method} {rel_path} {version}\r\n");
    for l in header_str.lines().skip(1) {
        if l.is_empty() {
            break;
        }
        let lower = l.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") || lower.starts_with("connection:") {
            continue;
        }
        forward.push_str(l);
        forward.push_str("\r\n");
    }
    forward.push_str("Connection: close\r\n\r\n");

    let mut sent = forward.len() as u64;
    if upstream.write_all(forward.as_bytes()).is_err() {
        entry.error = Some("write upstream failed".into());
        entry.duration_ms = t0.elapsed().as_millis() as u64;
        state.push_log(entry);
        return;
    }
    if header_end < req_buf.len() {
        let rem = &req_buf[header_end..];
        let _ = upstream.write_all(rem);
        sent += rem.len() as u64;
    }
    entry.bytes_tx = sent;

    let mut first_chunk = true;
    let mut rx_total = 0u64;
    let mut buf = [0u8; 8192];
    loop {
        match upstream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if first_chunk {
                    first_chunk = false;
                    let s = String::from_utf8_lossy(&buf[..n.min(64)]);
                    if let Some(code_str) = s.split_whitespace().nth(1) {
                        entry.status = code_str.parse().unwrap_or(0);
                    }
                }
                if client.write_all(&buf[..n]).is_err() {
                    break;
                }
                rx_total += n as u64;
            }
            Err(_) => break,
        }
    }
    entry.bytes_rx = rx_total;
    entry.duration_ms = t0.elapsed().as_millis() as u64;
    state.push_log(entry);
}

fn copy_stream(mut from: TcpStream, mut to: TcpStream) -> u64 {
    let mut total = 0u64;
    let mut buf = [0u8; 8192];
    loop {
        match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
                total += n as u64;
            }
            Err(_) => break,
        }
    }
    let _ = to.shutdown(std::net::Shutdown::Write);
    total
}

fn parse_http_target(target: &str, host_hdr: Option<&str>) -> (String, String) {
    if let Some(rest) = target.strip_prefix("http://") {
        let (h, p) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let hp = if h.contains(':') {
            h.to_string()
        } else {
            format!("{h}:80")
        };
        return (hp, p.to_string());
    }
    let h = host_hdr.unwrap_or("127.0.0.1");
    let hp = if h.contains(':') {
        h.to_string()
    } else {
        format!("{h}:80")
    };
    let path = if target.is_empty() { "/" } else { target };
    (hp, path.to_string())
}

fn extract_sni(payload: &[u8]) -> Option<String> {
    if payload.len() < 44 || payload[0] != 0x16 || payload[1] != 0x03 || payload[5] != 0x01 {
        return None;
    }
    let mut off = 43usize;
    if off >= payload.len() {
        return None;
    }
    off += 1 + payload[off] as usize;
    if off + 2 > payload.len() {
        return None;
    }
    off += 2 + u16::from_be_bytes([payload[off], payload[off + 1]]) as usize;
    if off + 1 > payload.len() {
        return None;
    }
    off += 1 + payload[off] as usize;
    if off + 2 > payload.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([payload[off], payload[off + 1]]) as usize;
    off += 2;
    let ext_end = (off + ext_total).min(payload.len());
    while off + 4 <= ext_end {
        let etype = u16::from_be_bytes([payload[off], payload[off + 1]]);
        let elen = u16::from_be_bytes([payload[off + 2], payload[off + 3]]) as usize;
        off += 4;
        if off + elen > ext_end {
            break;
        }
        if etype == 0 && elen >= 5 {
            let edata = &payload[off..off + elen];
            let nlen = u16::from_be_bytes([edata[3], edata[4]]) as usize;
            if edata[2] == 0 && 5 + nlen <= edata.len() {
                return Some(String::from_utf8_lossy(&edata[5..5 + nlen]).into_owned());
            }
        }
        off += elen;
    }
    None
}
