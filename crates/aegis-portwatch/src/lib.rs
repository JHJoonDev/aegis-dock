//! Pure Win32 local listening port exposure & zombie agent server radar (`aegis-portwatch`).
//!
//! Security & Architecture Invariants:
//! - Zero network sockets opened by this crate (read-only OS kernel table queries via `iphlpapi`).
//! - Zero external subprocesses (no `netstat` or `taskkill` invocations).
//! - Zero extra third-party crates (direct `extern "system"` Win32 FFI).
//! - Protected Process Allowlist hard-blocks termination (`ERR_PROTECTED_PROCESS`) BEFORE
//!   opening any `PROCESS_TERMINATE` handle.

#![warn(missing_docs)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// Assessed exposure risk level for a listening port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PortRisk {
    /// Wildcard (`0.0.0.0` / `::`) binding on a dev server or database port.
    High = 0,
    /// Non-loopback binding on a non-dev/non-DB service.
    Medium = 1,
    /// Loopback-isolated binding (`127.x.x.x`, `::1`, `::ffff:127.x.x.x`).
    Safe = 2,
}

/// One listening TCP or UDP socket entry returned by `scan_listening_ports`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListeningPort {
    /// Transport protocol (`"TCP"` or `"UDP"`).
    pub protocol: String,
    /// Bound local IP address string (e.g. `"0.0.0.0"`, `"127.0.0.1"`, `"::"`, `"::1"`).
    pub local_addr: String,
    /// Bound local port number.
    pub port: u16,
    /// Owning process ID.
    pub pid: u32,
    /// Process executable basename (or `"System"` / `"unknown"` if inaccessible).
    pub process_name: String,
    /// Resident working set memory in KiB (`0` if inaccessible).
    pub memory_kb: u64,
    /// Assessed exposure risk level.
    pub risk: PortRisk,
    /// `true` if this PID / process is protected from termination by the allowlist.
    pub protected: bool,
    /// Human-readable classification reason.
    pub reason: String,
}

/// Aggregate snapshot of local listening ports and risk counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortWatchReport {
    /// Total listening entries scanned.
    pub total_count: usize,
    /// Count of `High` risk wildcard dev/DB listeners.
    pub high_count: usize,
    /// Count of `Medium` risk non-loopback listeners.
    pub medium_count: usize,
    /// Count of `Safe` loopback-only listeners.
    pub safe_count: usize,
    /// Sorted listening entries (highest risk first, then port, protocol, PID).
    pub ports: Vec<ListeningPort>,
}

/// Result returned when terminating an unprotected process via `terminate_pid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminateResult {
    /// Terminated process ID.
    pub pid: u32,
    /// Resolved process name prior to termination.
    pub process_name: String,
    /// Status string (`"terminated"`).
    pub status: String,
}

const DEV_SERVER_NAMES: [&str; 18] = [
    "node",
    "python",
    "python3",
    "uvicorn",
    "vite",
    "cargo",
    "ruby",
    "go",
    "bun",
    "deno",
    "php",
    "java",
    "dotnet",
    "esbuild",
    "next-server",
    "flask",
    "gunicorn",
    "rails",
];

const DB_PORTS: [u16; 9] = [3306, 5432, 6379, 27017, 9200, 1433, 1521, 5984, 8086];

const PROTECTED_PROCESS_NAMES: [&str; 27] = [
    "system",
    "registry",
    "idle",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "winlogon.exe",
    "dwm.exe",
    "explorer.exe",
    "taskmgr.exe",
    "spoolsv.exe",
    "searchindexer.exe",
    "openbot.exe",
    "openbot",
    "herdr.exe",
    "herdr-core.exe",
    "hc.exe",
    "aegis-dock.exe",
    "aegis-dock-settings.exe",
    "sshd.exe",
    "aside.exe",
    "antigravity.exe",
    "claude.exe",
    "codex.exe",
];

/// Extract a lowercase basename from a process name or full path (safe on arbitrary UTF-8).
pub fn normalize_process_basename(name_or_path: &str) -> String {
    let trimmed = name_or_path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let last = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    last.to_ascii_lowercase()
}

/// Safely truncate a UTF-8 string to at most `max_chars` Unicode scalar values without panicking.
pub fn safe_utf8_truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    s.chars().take(max_chars).collect()
}

/// Return `true` if `pid` or `process_name` is on the Protected Process Allowlist.
pub fn is_protected_process(pid: u32, process_name: &str) -> bool {
    if pid == 0 || pid == 4 || pid == std::process::id() {
        return true;
    }
    let base = normalize_process_basename(process_name);
    if base.is_empty() {
        return false;
    }
    PROTECTED_PROCESS_NAMES.contains(&base.as_str())
}

/// Return `true` if `addr` is a loopback address (`127.x.x.x`, `::1`, or IPv4-mapped `::ffff:127.x.x.x`).
pub fn is_loopback_addr(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return true;
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_loopback();
            }
            false
        }
    }
}

/// Return `true` if `addr` is an all-interfaces wildcard bind (`0.0.0.0` or `::`).
pub fn is_wildcard_addr(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_unspecified(),
    }
}

/// Return `true` if `process_name` matches a known local development server runtime.
pub fn is_dev_server_process(process_name: &str) -> bool {
    let base = normalize_process_basename(process_name);
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    DEV_SERVER_NAMES.contains(&stem)
}

/// Return `true` if `port` is a well-known database service port.
pub fn is_database_port(port: u16) -> bool {
    DB_PORTS.contains(&port)
}

/// Classify a listening socket's exposure risk and return `(PortRisk, reason)`.
pub fn classify_port_risk(addr: IpAddr, port: u16, process_name: &str) -> (PortRisk, String) {
    if is_loopback_addr(addr) {
        return (PortRisk::Safe, "Loopback-isolated local listener".into());
    }
    if is_wildcard_addr(addr) {
        if is_database_port(port) {
            return (
                PortRisk::High,
                format!("Wildcard {addr} exposure on database port {port}"),
            );
        }
        if is_dev_server_process(process_name) {
            return (
                PortRisk::High,
                format!("Wildcard {addr} exposure on dev server ({process_name})"),
            );
        }
        return (
            PortRisk::Medium,
            format!("Wildcard {addr} non-loopback listener"),
        );
    }
    (
        PortRisk::Medium,
        format!("Non-loopback interface listener ({addr})"),
    )
}

#[cfg(windows)]
mod win32 {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_LISTENER: u32 = 3;
    const UDP_TABLE_OWNER_PID: u32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const NO_ERROR: u32 = 0;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_TERMINATE: u32 = 0x0001;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcpRowOwnerPid {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcp6RowOwnerPid {
        uc_local_addr: [u8; 16],
        dw_local_scope_id: u32,
        dw_local_port: u32,
        uc_remote_addr: [u8; 16],
        dw_remote_scope_id: u32,
        dw_remote_port: u32,
        dw_state: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibUdpRowOwnerPid {
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibUdp6RowOwnerPid {
        uc_local_addr: [u8; 16],
        dw_local_scope_id: u32,
        dw_local_port: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            p_tcp_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;

        fn GetExtendedUdpTable(
            p_udp_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut c_void;

        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;

        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            ppsmem_counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;

        fn TerminateProcess(h_process: *mut c_void, u_exit_code: u32) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn GetCurrentProcessId() -> u32;
    }

    fn port_from_dw(dw_port: u32) -> u16 {
        u16::from_be((dw_port & 0xFFFF) as u16)
    }

    pub fn current_pid() -> u32 {
        unsafe { GetCurrentProcessId() }
    }

    pub fn query_process_info(pid: u32) -> (String, u64) {
        if pid == 0 {
            return ("Idle".into(), 0);
        }
        if pid == 4 {
            return ("System".into(), 0);
        }
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return (format!("pid-{pid}"), 0);
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let name = if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) != 0
                && len > 0
            {
                let full = String::from_utf16_lossy(&buf[..len as usize]);
                Path::new(&full)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| safe_utf8_truncate(s, 128))
                    .unwrap_or_else(|| format!("pid-{pid}"))
            } else {
                format!("pid-{pid}")
            };

            let mut mem = ProcessMemoryCounters {
                cb: size_of::<ProcessMemoryCounters>() as u32,
                ..Default::default()
            };
            let memory_kb = if K32GetProcessMemoryInfo(handle, &mut mem, mem.cb) != 0 {
                (mem.working_set_size / 1024) as u64
            } else {
                0
            };

            let _ = CloseHandle(handle);
            (name, memory_kb)
        }
    }

    fn query_table_bytes<F>(mut fetch: F) -> Vec<u8>
    where
        F: FnMut(*mut c_void, *mut u32) -> u32,
    {
        let mut size: u32 = 0;
        let first = fetch(std::ptr::null_mut(), &mut size);
        if first != ERROR_INSUFFICIENT_BUFFER && first != NO_ERROR {
            return Vec::new();
        }
        if size < 4 {
            return Vec::new();
        }
        for _ in 0..3 {
            let mut buf = vec![0u8; size as usize + 64];
            let mut cap = buf.len() as u32;
            let rc = fetch(buf.as_mut_ptr().cast(), &mut cap);
            if rc == NO_ERROR {
                buf.truncate(cap as usize);
                return buf;
            }
            if rc == ERROR_INSUFFICIENT_BUFFER {
                size = cap.saturating_add(256);
                continue;
            }
            break;
        }
        Vec::new()
    }

    fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
        let bytes: [u8; 4] = buf.get(offset..offset + 4)?.try_into().ok()?;
        Some(u32::from_ne_bytes(bytes))
    }

    pub fn collect_raw_sockets() -> Vec<(&'static str, IpAddr, u16, u32)> {
        let mut out = Vec::new();

        // 1. TCP IPv4 listeners
        let tcp4 = query_table_bytes(|ptr, sz| unsafe {
            GetExtendedTcpTable(ptr, sz, 1, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0)
        });
        if let Some(count) = read_u32_le(&tcp4, 0) {
            let row_sz = size_of::<MibTcpRowOwnerPid>();
            for i in 0..count as usize {
                let off = 4 + i * row_sz;
                if off + row_sz > tcp4.len() {
                    break;
                }
                let row = unsafe {
                    std::ptr::read_unaligned(tcp4.as_ptr().add(off).cast::<MibTcpRowOwnerPid>())
                };
                let ip = IpAddr::V4(Ipv4Addr::from(row.dw_local_addr.to_ne_bytes()));
                out.push(("TCP", ip, port_from_dw(row.dw_local_port), row.dw_owning_pid));
            }
        }

        // 2. TCP IPv6 listeners
        let tcp6 = query_table_bytes(|ptr, sz| unsafe {
            GetExtendedTcpTable(ptr, sz, 1, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, 0)
        });
        if let Some(count) = read_u32_le(&tcp6, 0) {
            let row_sz = size_of::<MibTcp6RowOwnerPid>();
            for i in 0..count as usize {
                let off = 4 + i * row_sz;
                if off + row_sz > tcp6.len() {
                    break;
                }
                let row = unsafe {
                    std::ptr::read_unaligned(tcp6.as_ptr().add(off).cast::<MibTcp6RowOwnerPid>())
                };
                let ip = IpAddr::V6(Ipv6Addr::from(row.uc_local_addr));
                out.push(("TCP", ip, port_from_dw(row.dw_local_port), row.dw_owning_pid));
            }
        }

        // 3. UDP IPv4 endpoints
        let udp4 = query_table_bytes(|ptr, sz| unsafe {
            GetExtendedUdpTable(ptr, sz, 1, AF_INET, UDP_TABLE_OWNER_PID, 0)
        });
        if let Some(count) = read_u32_le(&udp4, 0) {
            let row_sz = size_of::<MibUdpRowOwnerPid>();
            for i in 0..count as usize {
                let off = 4 + i * row_sz;
                if off + row_sz > udp4.len() {
                    break;
                }
                let row = unsafe {
                    std::ptr::read_unaligned(udp4.as_ptr().add(off).cast::<MibUdpRowOwnerPid>())
                };
                let ip = IpAddr::V4(Ipv4Addr::from(row.dw_local_addr.to_ne_bytes()));
                out.push(("UDP", ip, port_from_dw(row.dw_local_port), row.dw_owning_pid));
            }
        }

        // 4. UDP IPv6 endpoints
        let udp6 = query_table_bytes(|ptr, sz| unsafe {
            GetExtendedUdpTable(ptr, sz, 1, AF_INET6, UDP_TABLE_OWNER_PID, 0)
        });
        if let Some(count) = read_u32_le(&udp6, 0) {
            let row_sz = size_of::<MibUdp6RowOwnerPid>();
            for i in 0..count as usize {
                let off = 4 + i * row_sz;
                if off + row_sz > udp6.len() {
                    break;
                }
                let row = unsafe {
                    std::ptr::read_unaligned(udp6.as_ptr().add(off).cast::<MibUdp6RowOwnerPid>())
                };
                let ip = IpAddr::V6(Ipv6Addr::from(row.uc_local_addr));
                out.push(("UDP", ip, port_from_dw(row.dw_local_port), row.dw_owning_pid));
            }
        }

        out
    }

    pub fn terminate_unprotected(pid: u32, process_name: String) -> Result<TerminateResult, String> {
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if handle.is_null() {
                return Err(format!(
                    "ERR_OPEN_PROCESS: unable to open PID {pid} for termination"
                ));
            }
            let ok = TerminateProcess(handle, 1) != 0;
            let _ = CloseHandle(handle);
            if ok {
                Ok(TerminateResult {
                    pid,
                    process_name,
                    status: "terminated".into(),
                })
            } else {
                Err(format!("ERR_TERMINATE_FAILED: TerminateProcess failed for PID {pid}"))
            }
        }
    }
}

/// Scan all local listening TCP/UDP ports using pure Win32 IP Helper APIs (read-only, zero sockets opened).
pub fn scan_listening_ports() -> PortWatchReport {
    #[cfg(windows)]
    let raw = win32::collect_raw_sockets();
    #[cfg(not(windows))]
    let raw: Vec<(&'static str, IpAddr, u16, u32)> = Vec::new();

    let mut proc_cache: BTreeMap<u32, (String, u64)> = BTreeMap::new();
    let mut ports: Vec<ListeningPort> = Vec::with_capacity(raw.len());

    for (proto, addr, port, pid) in raw {
        let (process_name, memory_kb) = proc_cache
            .entry(pid)
            .or_insert_with(|| {
                #[cfg(windows)]
                {
                    win32::query_process_info(pid)
                }
                #[cfg(not(windows))]
                {
                    (format!("pid-{pid}"), 0)
                }
            })
            .clone();

        let (risk, reason) = classify_port_risk(addr, port, &process_name);
        let protected = is_protected_process(pid, &process_name);
        ports.push(ListeningPort {
            protocol: proto.to_owned(),
            local_addr: addr.to_string(),
            port,
            pid,
            process_name,
            memory_kb,
            risk,
            protected,
            reason,
        });
    }

    ports.sort_by(|a, b| {
        a.risk
            .cmp(&b.risk)
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.pid.cmp(&b.pid))
    });

    let high_count = ports.iter().filter(|p| p.risk == PortRisk::High).count();
    let medium_count = ports.iter().filter(|p| p.risk == PortRisk::Medium).count();
    let safe_count = ports.iter().filter(|p| p.risk == PortRisk::Safe).count();

    PortWatchReport {
        total_count: ports.len(),
        high_count,
        medium_count,
        safe_count,
        ports,
    }
}

/// Safely terminate an unprotected process by PID.
///
/// Hard-blocks with `Err("ERR_PROTECTED_PROCESS: ...")` BEFORE opening any termination handle
/// if the PID is `0`, `4`, the current process, or matches the Protected Process Allowlist.
pub fn terminate_pid(pid: u32) -> Result<TerminateResult, String> {
    #[cfg(windows)]
    let self_pid = win32::current_pid();
    #[cfg(not(windows))]
    let self_pid = std::process::id();

    if pid == 0 || pid == 4 || pid == self_pid || pid == std::process::id() {
        return Err(format!(
            "ERR_PROTECTED_PROCESS: refusing to terminate protected PID {pid}"
        ));
    }

    #[cfg(windows)]
    let (process_name, _) = win32::query_process_info(pid);
    #[cfg(not(windows))]
    let process_name = format!("pid-{pid}");

    if is_protected_process(pid, &process_name) {
        return Err(format!(
            "ERR_PROTECTED_PROCESS: refusing to terminate protected process '{process_name}' (PID {pid})"
        ));
    }

    #[cfg(windows)]
    {
        win32::terminate_unprotected(pid, process_name)
    }
    #[cfg(not(windows))]
    {
        Err(format!(
            "ERR_UNSUPPORTED_PLATFORM: terminate_pid is Windows-only (PID {pid})"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    struct SplitMix64(u64);
    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self(seed)
        }
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
            &items[(self.next_u64() as usize) % items.len()]
        }
    }

    #[test]
    fn classifies_ipv4_ipv6_loopback_wildcard_dev_and_db_ports() {
        // Loopback is always Safe, even for dev servers or DB ports
        for addr in ["127.0.0.1", "127.0.0.42", "::1", "::ffff:127.0.0.1"] {
            let ip = IpAddr::from_str(addr).unwrap();
            assert_eq!(classify_port_risk(ip, 5432, "node.exe").0, PortRisk::Safe);
            assert_eq!(classify_port_risk(ip, 3000, "python.exe").0, PortRisk::Safe);
        }

        // Wildcard + dev server -> High
        for addr in ["0.0.0.0", "::"] {
            let ip = IpAddr::from_str(addr).unwrap();
            for dev in ["node.exe", "python.exe", "uvicorn.exe", "vite", "cargo.exe", "bun.exe"] {
                assert_eq!(classify_port_risk(ip, 3000, dev).0, PortRisk::High);
            }
            // Wildcard + DB port -> High even for generic process name
            for db_port in DB_PORTS {
                assert_eq!(classify_port_risk(ip, db_port, "custom-db.exe").0, PortRisk::High);
            }
            // Wildcard + non-dev non-DB -> Medium
            assert_eq!(classify_port_risk(ip, 44444, "custom-daemon.exe").0, PortRisk::Medium);
        }

        // LAN IP -> Medium
        let lan = IpAddr::from_str("192.168.1.50").unwrap();
        assert_eq!(classify_port_risk(lan, 8080, "node.exe").0, PortRisk::Medium);
    }

    #[test]
    fn protected_process_allowlist_hard_blocks_all_critical_processes_and_pids() {
        // PID 0, 4, and self PID must be hard-blocked by terminate_pid
        for pid in [0u32, 4u32, std::process::id()] {
            assert!(is_protected_process(pid, "anything.exe"));
            let err = terminate_pid(pid).unwrap_err();
            assert!(
                err.starts_with("ERR_PROTECTED_PROCESS:"),
                "PID {pid} must return ERR_PROTECTED_PROCESS, got: {err}"
            );
        }

        // Every allowlisted process name (case-insensitive & with path prefix) must be protected
        for name in PROTECTED_PROCESS_NAMES {
            assert!(is_protected_process(99999, name), "{name} must be protected");
            let upper = name.to_ascii_uppercase();
            assert!(is_protected_process(99999, &upper), "{upper} must be protected");
            let with_path = format!("{}:\\Program Files\\Vendor\\{name}", 'C');
            assert!(
                is_protected_process(99999, &with_path),
                "{with_path} must be protected"
            );
        }

        // Ordinary dev server is not protected
        assert!(!is_protected_process(99999, "node.exe"));
        assert!(!is_protected_process(99999, "uvicorn.exe"));
    }

    #[test]
    fn live_scan_listening_ports_smoke_never_panics() {
        let report = scan_listening_ports();
        assert_eq!(
            report.total_count,
            report.high_count + report.medium_count + report.safe_count
        );
        assert_eq!(report.total_count, report.ports.len());
    }

    #[test]
    fn fuzz_512_seeds_risk_classification_protection_and_utf8_slicing() {
        let mut rng = SplitMix64::new(0x0047_A01C_0512);
        let loopback_addrs = ["127.0.0.1", "127.1.2.3", "::1", "::ffff:127.0.0.1"];
        let wildcard_addrs = ["0.0.0.0", "::"];
        let drive_node = format!("{}:\\경로\\node.exe", 'C');
        let utf8_names = [
            "한글프로세스.exe",
            "🚀dev-server.exe",
            drive_node.as_str(),
            "UPPER_SVCHOST.EXE",
            "테스트/OpenBot.exe",
            "python3.exe",
        ];

        for seed in 0..512usize {
            match seed % 4 {
                0 => {
                    let ip = IpAddr::from_str(rng.pick(&loopback_addrs)).unwrap();
                    let port = (rng.next_u64() as u16).max(1);
                    let dev = *rng.pick(&DEV_SERVER_NAMES);
                    assert_eq!(classify_port_risk(ip, port, dev).0, PortRisk::Safe);
                }
                1 => {
                    let ip = IpAddr::from_str(rng.pick(&wildcard_addrs)).unwrap();
                    let dev = *rng.pick(&DEV_SERVER_NAMES);
                    let port = (rng.next_u64() as u16).max(1);
                    let proc_name = if seed % 2 == 0 {
                        format!("{dev}.exe")
                    } else {
                        dev.to_ascii_uppercase()
                    };
                    assert_eq!(classify_port_risk(ip, port, &proc_name).0, PortRisk::High);
                }
                2 => {
                    let prot = *rng.pick(&PROTECTED_PROCESS_NAMES);
                    let styled = if seed % 2 == 0 {
                        prot.to_ascii_uppercase()
                    } else {
                        format!("{}:\\Sys\\{prot}", 'C')
                    };
                    assert!(is_protected_process(1000 + (seed as u32), &styled));
                }
                _ => {
                    let s = *rng.pick(&utf8_names);
                    let cap = (rng.next_u64() as usize) % 24;
                    let truncated = safe_utf8_truncate(s, cap);
                    assert!(truncated.chars().count() <= cap);
                    let _ = normalize_process_basename(&truncated);
                }
            }
        }
    }
}
