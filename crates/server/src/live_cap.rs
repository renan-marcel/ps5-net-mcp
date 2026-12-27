//! Dynamic runtime loader for Npcap (`wpcap.dll` on Windows) / `libpcap.so` on Linux.
//! Zero compile-time C library dependency: builds and runs cleanly even without Npcap/libpcap,
//! and unlocks live Wireshark `.pcap` NIC capture automatically whenever Npcap/libpcap is present.

use ps5_net_core::pcap::{encode_pcap, RawPacket};
use serde::Serialize;
use std::ffi::{c_char, c_int, c_uchar, c_uint, c_void, CStr, CString};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize)]
pub struct NicInfo {
    pub name: String,
    pub description: String,
    pub flags: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct CaptureStatus {
    pub active: bool,
    pub nic: String,
    pub bpf_filter: String,
    pub output_path: String,
    pub packets_captured: u64,
    pub bytes_captured: u64,
    pub error: Option<String>,
}

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *const c_char,
    description: *const c_char,
    addresses: *mut c_void,
    flags: c_uint,
}

#[repr(C)]
struct PcapPktHdr {
    ts_sec: LibcLong,
    ts_usec: LibcLong,
    caplen: u32,
    len: u32,
}

#[cfg(windows)]
type LibcLong = i32;
#[cfg(not(windows))]
type LibcLong = isize;

#[repr(C)]
struct BpfProgram {
    bf_len: c_uint,
    bf_insns: *mut c_void,
}

type FnFindAllDevs = unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
type FnFreeAllDevs = unsafe extern "C" fn(*mut PcapIf);
type FnOpenLive =
    unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut c_void;
type FnClose = unsafe extern "C" fn(*mut c_void);
type FnDatalink = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnCompile =
    unsafe extern "C" fn(*mut c_void, *mut BpfProgram, *const c_char, c_int, u32) -> c_int;
type FnSetFilter = unsafe extern "C" fn(*mut c_void, *mut BpfProgram) -> c_int;
type FnFreeCode = unsafe extern "C" fn(*mut BpfProgram);
type FnNextEx =
    unsafe extern "C" fn(*mut c_void, *mut *const PcapPktHdr, *mut *const c_uchar) -> c_int;

struct PcapApi {
    find_all_devs: FnFindAllDevs,
    free_all_devs: FnFreeAllDevs,
    open_live: FnOpenLive,
    close: FnClose,
    datalink: FnDatalink,
    compile: FnCompile,
    set_filter: FnSetFilter,
    free_code: FnFreeCode,
    next_ex: FnNextEx,
}

#[cfg(windows)]
mod dynload {
    use std::ffi::{c_char, c_void, CString};

    extern "system" {
        fn LoadLibraryA(name: *const c_char) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
    }

    pub fn open_pcap_lib() -> Option<*mut c_void> {
        let candidates = [
            "C:\\Windows\\System32\\Npcap\\wpcap.dll",
            "wpcap.dll",
        ];
        for c in candidates {
            if let Ok(cs) = CString::new(c) {
                let h = unsafe { LoadLibraryA(cs.as_ptr()) };
                if !h.is_null() {
                    return Some(h);
                }
            }
        }
        None
    }

    pub unsafe fn sym(h: *mut c_void, name: &str) -> Option<*mut c_void> {
        let cs = CString::new(name).ok()?;
        let p = GetProcAddress(h, cs.as_ptr());
        if p.is_null() {
            None
        } else {
            Some(p)
        }
    }
}

#[cfg(not(windows))]
mod dynload {
    use std::ffi::{c_char, c_int, c_void, CString};

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    }

    pub fn open_pcap_lib() -> Option<*mut c_void> {
        let candidates = ["libpcap.so.1", "libpcap.so.0.8", "libpcap.so"];
        for c in candidates {
            if let Ok(cs) = CString::new(c) {
                let h = unsafe { dlopen(cs.as_ptr(), 1 /* RTLD_LAZY */) };
                if !h.is_null() {
                    return Some(h);
                }
            }
        }
        None
    }

    pub unsafe fn sym(h: *mut c_void, name: &str) -> Option<*mut c_void> {
        let cs = CString::new(name).ok()?;
        let p = dlsym(h, cs.as_ptr());
        if p.is_null() {
            None
        } else {
            Some(p)
        }
    }
}

fn load_pcap() -> Result<PcapApi, String> {
    let h = dynload::open_pcap_lib().ok_or_else(|| {
        "Npcap/libpcap not found on this machine. Install Npcap (https://npcap.com) on Windows or libpcap on Linux for live NIC packet capture, or use ps5_net_proxy_start (zero extra dependencies) / ps5_net_inspect_pcap on existing .pcap files.".to_string()
    })?;
    unsafe {
        Ok(PcapApi {
            find_all_devs: std::mem::transmute::<*mut c_void, FnFindAllDevs>(
                dynload::sym(h, "pcap_findalldevs").ok_or("missing pcap_findalldevs")?,
            ),
            free_all_devs: std::mem::transmute::<*mut c_void, FnFreeAllDevs>(
                dynload::sym(h, "pcap_freealldevs").ok_or("missing pcap_freealldevs")?,
            ),
            open_live: std::mem::transmute::<*mut c_void, FnOpenLive>(
                dynload::sym(h, "pcap_open_live").ok_or("missing pcap_open_live")?,
            ),
            close: std::mem::transmute::<*mut c_void, FnClose>(
                dynload::sym(h, "pcap_close").ok_or("missing pcap_close")?,
            ),
            datalink: std::mem::transmute::<*mut c_void, FnDatalink>(
                dynload::sym(h, "pcap_datalink").ok_or("missing pcap_datalink")?,
            ),
            compile: std::mem::transmute::<*mut c_void, FnCompile>(
                dynload::sym(h, "pcap_compile").ok_or("missing pcap_compile")?,
            ),
            set_filter: std::mem::transmute::<*mut c_void, FnSetFilter>(
                dynload::sym(h, "pcap_setfilter").ok_or("missing pcap_setfilter")?,
            ),
            free_code: std::mem::transmute::<*mut c_void, FnFreeCode>(
                dynload::sym(h, "pcap_freecode").ok_or("missing pcap_freecode")?,
            ),
            next_ex: std::mem::transmute::<*mut c_void, FnNextEx>(
                dynload::sym(h, "pcap_next_ex").ok_or("missing pcap_next_ex")?,
            ),
        })
    }
}

pub fn list_nics() -> Result<Vec<NicInfo>, String> {
    let api = load_pcap()?;
    let mut alldevs: *mut PcapIf = std::ptr::null_mut();
    let mut errbuf = [0 as c_char; 256];
    let rc = unsafe { (api.find_all_devs)(&mut alldevs, errbuf.as_mut_ptr()) };
    if rc != 0 {
        let msg = unsafe { CStr::from_ptr(errbuf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        return Err(format!("pcap_findalldevs failed: {msg}"));
    }
    let mut out = Vec::new();
    let mut cur = alldevs;
    while !cur.is_null() {
        let dev = unsafe { &*cur };
        let name = if dev.name.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(dev.name) }
                .to_string_lossy()
                .into_owned()
        };
        let description = if dev.description.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(dev.description) }
                .to_string_lossy()
                .into_owned()
        };
        out.push(NicInfo {
            name,
            description,
            flags: dev.flags,
        });
        cur = dev.next;
    }
    unsafe { (api.free_all_devs)(alldevs) };
    Ok(out)
}

pub struct LiveCaptureManager {
    active: AtomicBool,
    stop_flag: AtomicBool,
    packets: AtomicU64,
    bytes: AtomicU64,
    meta: Mutex<CaptureStatus>,
}

impl LiveCaptureManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            active: AtomicBool::new(false),
            stop_flag: AtomicBool::new(false),
            packets: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            meta: Mutex::new(CaptureStatus {
                active: false,
                nic: String::new(),
                bpf_filter: String::new(),
                output_path: String::new(),
                packets_captured: 0,
                bytes_captured: 0,
                error: None,
            }),
        })
    }

    pub fn start(
        self: &Arc<Self>,
        nic: &str,
        bpf_filter: &str,
        output_path: PathBuf,
        max_packets: u64,
        max_seconds: u64,
    ) -> Result<CaptureStatus, String> {
        if self.active.load(Ordering::SeqCst) {
            return Err("A live packet capture is already active. Call ps5_net_capture_stop first.".into());
        }
        let api = load_pcap()?;
        let nic_c = CString::new(nic).map_err(|_| "Invalid NIC name")?;
        let mut errbuf = [0 as c_char; 256];
        let handle = unsafe { (api.open_live)(nic_c.as_ptr(), 65535, 1, 100, errbuf.as_mut_ptr()) };
        if handle.is_null() {
            let msg = unsafe { CStr::from_ptr(errbuf.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            return Err(format!("pcap_open_live({nic}) failed: {msg}"));
        }

        if !bpf_filter.trim().is_empty() {
            let fc = CString::new(bpf_filter).map_err(|_| "Invalid BPF filter")?;
            let mut prog = BpfProgram {
                bf_len: 0,
                bf_insns: std::ptr::null_mut(),
            };
            let crc = unsafe { (api.compile)(handle, &mut prog, fc.as_ptr(), 1, 0xffff_ffff) };
            if crc != 0 {
                unsafe { (api.close)(handle) };
                return Err(format!("Invalid BPF filter '{bpf_filter}'"));
            }
            let src = unsafe { (api.set_filter)(handle, &mut prog) };
            unsafe { (api.free_code)(&mut prog) };
            if src != 0 {
                unsafe { (api.close)(handle) };
                return Err(format!("pcap_setfilter('{bpf_filter}') failed"));
            }
        }

        let linktype = unsafe { (api.datalink)(handle) }.max(0) as u32;
        self.stop_flag.store(false, Ordering::SeqCst);
        self.packets.store(0, Ordering::SeqCst);
        self.bytes.store(0, Ordering::SeqCst);
        self.active.store(true, Ordering::SeqCst);

        let st = CaptureStatus {
            active: true,
            nic: nic.to_string(),
            bpf_filter: bpf_filter.to_string(),
            output_path: output_path.display().to_string(),
            packets_captured: 0,
            bytes_captured: 0,
            error: None,
        };
        if let Ok(mut g) = self.meta.lock() {
            *g = st.clone();
        }

        let mgr = Arc::clone(self);
        let handle_usize = handle as usize;
        thread::spawn(move || {
            let h = handle_usize as *mut c_void;
            let mut pkts: Vec<RawPacket> = Vec::new();
            let t0 = Instant::now();
            let deadline = Duration::from_secs(max_seconds.clamp(1, 300));
            let mut err_msg: Option<String> = None;

            while !mgr.stop_flag.load(Ordering::Relaxed)
                && t0.elapsed() < deadline
                && (pkts.len() as u64) < max_packets.clamp(1, 200_000)
            {
                let mut hdr: *const PcapPktHdr = std::ptr::null();
                let mut data: *const c_uchar = std::ptr::null();
                let rc = unsafe { (api.next_ex)(h, &mut hdr, &mut data) };
                if rc == 1 && !hdr.is_null() && !data.is_null() {
                    let hd = unsafe { &*hdr };
                    let caplen = (hd.caplen as usize).min(65535);
                    let slice = unsafe { std::slice::from_raw_parts(data, caplen) };
                    let ts_us = (hd.ts_sec.max(0) as u64) * 1_000_000 + (hd.ts_usec.max(0) as u64);
                    pkts.push(RawPacket {
                        ts_us,
                        orig_len: hd.len,
                        linktype,
                        data: slice.to_vec(),
                    });
                    mgr.packets.fetch_add(1, Ordering::Relaxed);
                    mgr.bytes.fetch_add(caplen as u64, Ordering::Relaxed);
                } else if rc < 0 {
                    err_msg = Some(format!("pcap_next_ex ended with code {rc}"));
                    break;
                }
            }

            unsafe { (api.close)(h) };

            let encoded = encode_pcap(linktype, &pkts);
            if let Some(parent) = output_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Err(e) = std::fs::write(&output_path, &encoded) {
                err_msg = Some(format!("Failed writing {}: {e}", output_path.display()));
            }

            if let Ok(mut g) = mgr.meta.lock() {
                g.active = false;
                g.packets_captured = mgr.packets.load(Ordering::Relaxed);
                g.bytes_captured = mgr.bytes.load(Ordering::Relaxed);
                g.error = err_msg;
            }
            mgr.active.store(false, Ordering::SeqCst);
        });

        Ok(st)
    }

    pub fn stop(&self) -> CaptureStatus {
        self.stop_flag.store(true, Ordering::SeqCst);
        for _ in 0..40 {
            if !self.active.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        self.status()
    }

    pub fn status(&self) -> CaptureStatus {
        let mut s = self.meta.lock().map(|g| g.clone()).unwrap_or(CaptureStatus {
            active: false,
            nic: String::new(),
            bpf_filter: String::new(),
            output_path: String::new(),
            packets_captured: 0,
            bytes_captured: 0,
            error: None,
        });
        s.active = self.active.load(Ordering::Relaxed);
        s.packets_captured = self.packets.load(Ordering::Relaxed);
        s.bytes_captured = self.bytes.load(Ordering::Relaxed);
        s
    }
}
