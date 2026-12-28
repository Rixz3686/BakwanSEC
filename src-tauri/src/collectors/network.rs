use crate::models::security::{NetworkConnection, NetworkMonitorSnapshot};
use chrono::Utc;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, OnceLock};
use sysinfo::{Networks, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[cfg(windows)]
use windows::Win32::Foundation::NO_ERROR;
#[cfg(windows)]
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
#[cfg(windows)]
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

static NETWORKS_STATE: OnceLock<Mutex<Networks>> = OnceLock::new();
static PROCESS_STATE: OnceLock<Mutex<System>> = OnceLock::new();

#[cfg(windows)]
fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

#[cfg(windows)]
fn dword_to_ipv4(val: u32) -> String {
    Ipv4Addr::from(val.to_ne_bytes()).to_string()
}

#[cfg(windows)]
fn dword_to_port(val: u32) -> u16 {
    u16::from_be((val & 0xFFFF) as u16)
}

fn is_local_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
}

fn is_local_ipv6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (ip.segments()[0] & 0xfe00) == 0xfc00
        || (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// Offline CIDR/prefix geo-hint so no remote IP ever leaks to external GeoIP APIs.
pub fn classify_ip(addr: &str) -> (bool, String, Option<f64>, Option<f64>) {
    if addr == "*" || addr.is_empty() {
        return (true, "Local Listener".to_string(), Some(-6.2), Some(106.8));
    }
    let Ok(ip) = addr.parse::<IpAddr>() else {
        return (false, "Unknown location".to_string(), None, None);
    };
    match ip {
        IpAddr::V6(v6) => {
            if is_local_ipv6(v6) {
                (true, "Local Network".to_string(), Some(-6.2), Some(106.8))
            } else {
                (false, "IPv6 Global".to_string(), None, None)
            }
        }
        IpAddr::V4(v4) => {
            if is_local_ipv4(v4) {
                return (true, "Local Network".to_string(), Some(-6.2), Some(106.8));
            }
            let [a, b, _, _] = v4.octets();
            let hit: Option<(&str, f64, f64)> = match (a, b) {
                (1, 1) | (1, 0) | (104, 16..=31) | (172, 64..=71) | (162, 158..=159) => {
                    Some(("Singapore (Cloudflare)", 1.35, 103.82))
                }
                (8, 8) | (142, 250..=251) | (172, 217) | (172, 253) | (74, 125) | (34, 64..=127) => {
                    Some(("US West (Google)", 37.42, -122.08))
                }
                (13, 64..=107) | (20, 0..=255) | (40, 64..=127) | (52, 96..=255) | (104, 40..=47) => {
                    Some(("US East (Microsoft)", 36.67, -78.37))
                }
                (3, 0..=255) | (18, 0..=255) | (52, 0..=95) | (54, 0..=255) => {
                    Some(("Singapore / AWS", 1.35, 103.82))
                }
                (140, 82) | (192, 30) | (185, 199) => {
                    Some(("US East (GitHub)", 38.9, -77.04))
                }
                (149, 154) | (91, 108) => {
                    Some(("Netherlands (Telegram)", 52.37, 4.9))
                }
                (157, 240) | (31, 13) | (179, 60) => {
                    Some(("Singapore (Meta)", 1.35, 103.82))
                }
                (151, 101) | (199, 232) => {
                    Some(("US West (Fastly)", 37.77, -122.42))
                }
                (23, 0..=15) | (23, 32..=63) | (23, 192..=223) | (104, 64..=127) => {
                    Some(("Hong Kong (Akamai)", 22.32, 114.17))
                }
                (162, 254) | (155, 133) => {
                    Some(("US West (Valve)", 47.61, -122.33))
                }
                _ => None,
            };
            match hit {
                Some((label, lat, lon)) => (false, label.to_string(), Some(lat), Some(lon)),
                None => (false, "Unknown location".to_string(), None, None),
            }
        }
    }
}

fn make_connection(
    protocol: &str,
    local: (String, u16),
    remote: (String, u16),
    state: String,
    pid: u32,
    proc_map: &HashMap<u32, (String, Option<String>)>,
) -> NetworkConnection {
    let (process_name, exe_path) = proc_map
        .get(&pid)
        .cloned()
        .unwrap_or_else(|| ("System".to_string(), None));
    let (is_local, region_label, lat, lon) = classify_ip(&remote.0);
    NetworkConnection {
        protocol: protocol.to_string(),
        local_address: local.0,
        local_port: local.1,
        remote_address: remote.0,
        remote_port: remote.1,
        state,
        pid,
        process_name,
        exe_path,
        is_local,
        region_label,
        lat,
        lon,
    }
}

pub fn collect_network_connections() -> Vec<NetworkConnection> {
    let proc_lock = PROCESS_STATE.get_or_init(|| Mutex::new(System::new()));
    let proc_map: HashMap<u32, (String, Option<String>)> = if let Ok(mut sys) = proc_lock.lock() {
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
        );
        sys.processes()
            .iter()
            .map(|(pid, p)| {
                (
                    pid.as_u32(),
                    (
                        p.name().to_string_lossy().into_owned(),
                        p.exe().map(|path| path.to_string_lossy().into_owned()),
                    ),
                )
            })
            .collect()
    } else {
        HashMap::new()
    };

    let mut conns = Vec::new();

    #[cfg(windows)]
    unsafe {
        // TCP IPv4
        let mut size = 0u32;
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size > 0 {
            let mut buf = vec![0u8; size as usize];
            if GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == NO_ERROR.0
            {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr(),
                    table.dwNumEntries as usize,
                );
                for row in rows {
                    conns.push(make_connection(
                        "TCP",
                        (dword_to_ipv4(row.dwLocalAddr), dword_to_port(row.dwLocalPort)),
                        (dword_to_ipv4(row.dwRemoteAddr), dword_to_port(row.dwRemotePort)),
                        tcp_state_name(row.dwState).to_string(),
                        row.dwOwningPid,
                        &proc_map,
                    ));
                }
            }
        }

        // TCP IPv6
        let mut size6 = 0u32;
        let _ = GetExtendedTcpTable(
            None,
            &mut size6,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size6 > 0 {
            let mut buf = vec![0u8; size6 as usize];
            if GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut size6,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == NO_ERROR.0
            {
                let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr(),
                    table.dwNumEntries as usize,
                );
                for row in rows {
                    conns.push(make_connection(
                        "TCP6",
                        (Ipv6Addr::from(row.ucLocalAddr).to_string(), dword_to_port(row.dwLocalPort)),
                        (Ipv6Addr::from(row.ucRemoteAddr).to_string(), dword_to_port(row.dwRemotePort)),
                        tcp_state_name(row.dwState).to_string(),
                        row.dwOwningPid,
                        &proc_map,
                    ));
                }
            }
        }

        // UDP IPv4
        let mut udp_size = 0u32;
        let _ = GetExtendedUdpTable(
            None,
            &mut udp_size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if udp_size > 0 {
            let mut buf = vec![0u8; udp_size as usize];
            if GetExtendedUdpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut udp_size,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            ) == NO_ERROR.0
            {
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr(),
                    table.dwNumEntries as usize,
                );
                for row in rows {
                    conns.push(make_connection(
                        "UDP",
                        (dword_to_ipv4(row.dwLocalAddr), dword_to_port(row.dwLocalPort)),
                        ("*".to_string(), 0),
                        "BOUND".to_string(),
                        row.dwOwningPid,
                        &proc_map,
                    ));
                }
            }
        }

        // UDP IPv6
        let mut udp6_size = 0u32;
        let _ = GetExtendedUdpTable(
            None,
            &mut udp6_size,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if udp6_size > 0 {
            let mut buf = vec![0u8; udp6_size as usize];
            if GetExtendedUdpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut udp6_size,
                false,
                AF_INET6.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            ) == NO_ERROR.0
            {
                let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr(),
                    table.dwNumEntries as usize,
                );
                for row in rows {
                    conns.push(make_connection(
                        "UDP6",
                        (Ipv6Addr::from(row.ucLocalAddr).to_string(), dword_to_port(row.dwLocalPort)),
                        ("*".to_string(), 0),
                        "BOUND".to_string(),
                        row.dwOwningPid,
                        &proc_map,
                    ));
                }
            }
        }
    }

    conns
}

pub fn collect_network_monitor_snapshot() -> NetworkMonitorSnapshot {
    let connections = collect_network_connections();
    let lock = NETWORKS_STATE.get_or_init(|| Mutex::new(Networks::new_with_refreshed_list()));
    let mut rx_delta = 0u64;
    let mut tx_delta = 0u64;
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;

    if let Ok(mut networks) = lock.lock() {
        networks.refresh(true);
        for data in networks.values() {
            rx_delta = rx_delta.saturating_add(data.received());
            tx_delta = tx_delta.saturating_add(data.transmitted());
            rx_total = rx_total.saturating_add(data.total_received());
            tx_total = tx_total.saturating_add(data.total_transmitted());
        }
    }

    NetworkMonitorSnapshot {
        connections,
        received_delta_bytes: rx_delta,
        transmitted_delta_bytes: tx_delta,
        total_received_bytes: rx_total,
        total_transmitted_bytes: tx_total,
        timestamp: Utc::now().to_rfc3339(),
    }
}

pub fn reset_network_cache() {
    if let Some(lock) = PROCESS_STATE.get() {
        if let Ok(mut sys) = lock.lock() {
            *sys = System::new();
        }
    }
    if let Some(lock) = NETWORKS_STATE.get() {
        if let Ok(mut nets) = lock.lock() {
            *nets = Networks::new();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_local_and_known_public_ips_offline() {
        let (local, label, lat, lon) = classify_ip("127.0.0.1");
        assert!(local);
        assert_eq!(label, "Local Network");
        assert!(lat.is_some() && lon.is_some());

        let (local_priv, _, _, _) = classify_ip("192.168.1.50");
        assert!(local_priv);

        let (cf_local, cf_label, cf_lat, cf_lon) = classify_ip("1.1.1.1");
        assert!(!cf_local);
        assert!(cf_label.contains("Cloudflare"));
        assert!(cf_lat.is_some() && cf_lon.is_some());

        let (unk_local, unk_label, unk_lat, unk_lon) = classify_ip("203.0.113.42");
        assert!(!unk_local);
        assert_eq!(unk_label, "Unknown location");
        assert!(unk_lat.is_none() && unk_lon.is_none());
    }

    #[test]
    fn reset_network_cache_clears_states_cleanly() {
        let _ = collect_network_monitor_snapshot();
        reset_network_cache();
        if let Some(lock) = PROCESS_STATE.get() {
            let sys = lock.lock().expect("lock network process state");
            assert!(sys.processes().is_empty());
        }
        if let Some(lock) = NETWORKS_STATE.get() {
            let nets = lock.lock().expect("lock networks state");
            assert_eq!(nets.list().len(), 0);
        }
        let after = collect_network_monitor_snapshot();
        assert!(!after.timestamp.is_empty());
        if let Some(lock) = NETWORKS_STATE.get() {
            let nets = lock.lock().expect("lock networks state after refresh");
            assert!(!nets.list().is_empty());
        }
    }
}
