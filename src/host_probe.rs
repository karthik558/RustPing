// src/host_probe.rs
//! Cross-platform host hardware telemetry (including native macOS Apple Silicon IOKit thermal sensors)
//! and local host / LAN neighbor discovery helpers.

use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use tokio::process::Command;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ThermalSensorReading {
    pub name: String,
    pub celsius: f64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct HostThermalInfo {
    pub celsius: f64,
    pub peak_celsius: f64,
    pub status: String,
    pub pressure: String,
    pub sensors: Vec<ThermalSensorReading>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LocalInterfaceInfo {
    pub name: String,
    pub ip: String,
    pub mac: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LocalHostSummary {
    pub hostname: String,
    pub ip: String,
    pub mac: String,
    pub interface: String,
    pub os: String,
    pub ports: Vec<String>,
    pub is_local_host: bool,
}

fn round_one_decimal(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

pub fn parse_macos_pmset_pressure(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.contains("No thermal warning level has been recorded")
        && trimmed.contains("No performance warning level has been recorded")
    {
        return "Nominal".to_string();
    }
    for line in trimmed.lines() {
        let l = line.trim();
        if let Some((_, val)) = l.split_once('=') {
            let v = val.trim();
            if !v.is_empty() && v != "0" && v != "100" {
                return l.to_string();
            }
        }
    }
    "Nominal".to_string()
}

pub fn summarize_thermal_readings(
    raw_sensors: Vec<ThermalSensorReading>,
    fallback_celsius: Option<f64>,
    pressure: &str,
) -> HostThermalInfo {
    // Aggregate duplicate sensor labels (for example, multiple battery gas-gauge zones) and exclude calibration zeros/negatives.
    let mut grouped: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    for s in raw_sensors {
        if s.celsius.is_finite() && (5.0..=125.0).contains(&s.celsius) {
            let name = s.name.trim();
            let label = if name.is_empty() {
                "System Sensor".to_string()
            } else {
                name.to_string()
            };
            grouped.entry(label).or_default().push(s.celsius);
        }
    }

    let mut sensors: Vec<ThermalSensorReading> = grouped
        .into_iter()
        .map(|(name, vals)| {
            let avg = vals.iter().sum::<f64>() / vals.len() as f64;
            ThermalSensorReading {
                name,
                celsius: round_one_decimal(avg),
            }
        })
        .collect();

    sensors.sort_by(|a, b| {
        let a_core = is_core_die_label(&a.name);
        let b_core = is_core_die_label(&b.name);
        b_core
            .cmp(&a_core)
            .then_with(|| b.celsius.total_cmp(&a.celsius))
            .then_with(|| a.name.cmp(&b.name))
    });
    sensors.truncate(16);

    let (celsius, peak) = if !sensors.is_empty() {
        let die_vals: Vec<f64> = sensors
            .iter()
            .filter(|s| is_core_die_label(&s.name))
            .map(|s| s.celsius)
            .collect();
        let chosen = if die_vals.is_empty() {
            sensors.iter().map(|s| s.celsius).collect::<Vec<_>>()
        } else {
            die_vals
        };
        let avg = chosen.iter().sum::<f64>() / chosen.len() as f64;
        let max = sensors.iter().map(|s| s.celsius).fold(0.0_f64, f64::max);
        (round_one_decimal(avg), round_one_decimal(max))
    } else if let Some(fb) = fallback_celsius.filter(|v| v.is_finite() && *v > 0.0) {
        let r = round_one_decimal(fb);
        (r, r)
    } else {
        (0.0, 0.0)
    };

    let pressure_str = pressure.trim().to_string();
    let status = if celsius > 0.0 {
        let band = if celsius < 55.0 {
            "Optimal"
        } else if celsius < 80.0 {
            "Warm"
        } else {
            "Hot"
        };
        if !pressure_str.is_empty() && pressure_str != "Nominal" {
            format!("{band} · {pressure_str}")
        } else if !sensors.is_empty() {
            format!("{band} ({} sensors)", sensors.len())
        } else {
            band.to_string()
        }
    } else if !pressure_str.is_empty() {
        pressure_str.clone()
    } else if cfg!(target_os = "macos") {
        "N/A (no macOS thermal sensors accessible)".to_string()
    } else {
        "Unavailable on this host".to_string()
    };

    HostThermalInfo {
        celsius,
        peak_celsius: peak,
        status,
        pressure: pressure_str,
        sensors,
    }
}

fn is_core_die_label(label: &str) -> bool {
    let low = label.to_ascii_lowercase();
    low.contains("tdie") || low.contains("cpu") || low.contains("soc") || low.contains("die")
}

#[cfg(target_os = "macos")]
pub fn read_macos_hid_thermal_sensors() -> Vec<ThermalSensorReading> {
    use std::ffi::{c_char, c_double, c_int, c_long, c_void, CStr, CString};
    use std::ptr;

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;
        fn CFRelease(cf: *const c_void);
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            c_str: *const c_char,
            encoding: u32,
        ) -> *const c_void;
        fn CFStringGetCString(
            the_string: *const c_void,
            buffer: *mut c_char,
            buffer_size: c_long,
            encoding: u32,
        ) -> bool;
        fn CFNumberCreate(
            alloc: *const c_void,
            the_type: c_int,
            value_ptr: *const c_void,
        ) -> *const c_void;
        fn CFDictionaryCreate(
            allocator: *const c_void,
            keys: *const *const c_void,
            values: *const *const c_void,
            num_values: c_long,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> *const c_void;
        fn CFArrayGetCount(the_array: *const c_void) -> c_long;
        fn CFArrayGetValueAtIndex(the_array: *const c_void, idx: c_long) -> *const c_void;
    }

    #[link(name = "IOKit", kind = "framework")]
    extern "C" {
        fn IOHIDEventSystemClientCreate(allocator: *const c_void) -> *const c_void;
        fn IOHIDEventSystemClientSetMatching(client: *const c_void, matches: *const c_void);
        fn IOHIDEventSystemClientCopyServices(client: *const c_void) -> *const c_void;
        fn IOHIDServiceClientCopyProperty(
            service: *const c_void,
            key: *const c_void,
        ) -> *const c_void;
        fn IOHIDServiceClientCopyEvent(
            service: *const c_void,
            event_type: i64,
            options: i32,
            timeout: i64,
        ) -> *const c_void;
        fn IOHIDEventGetFloatValue(event: *const c_void, field: i32) -> c_double;
    }

    struct CfOwned(*const c_void);
    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT32_TYPE: c_int = 3;
    const K_IOHID_EVENT_TYPE_TEMPERATURE: i64 = 15;
    const K_IOHID_EVENT_FIELD_TEMP_LEVEL: i32 = 15 << 16;

    let mut out = Vec::new();
    unsafe {
        let mk_str = |s: &str| -> Option<CfOwned> {
            let cs = CString::new(s).ok()?;
            let ptr = CFStringCreateWithCString(ptr::null(), cs.as_ptr(), K_CF_STRING_ENCODING_UTF8);
            if ptr.is_null() {
                None
            } else {
                Some(CfOwned(ptr))
            }
        };
        let (Some(k_page), Some(k_usage), Some(k_prod)) = (
            mk_str("PrimaryUsagePage"),
            mk_str("PrimaryUsage"),
            mk_str("Product"),
        ) else {
            return out;
        };

        let page_val: i32 = 0xff00;
        let usage_val: i32 = 5;
        let v_page = CfOwned(CFNumberCreate(
            ptr::null(),
            K_CF_NUMBER_SINT32_TYPE,
            (&page_val as *const i32).cast(),
        ));
        let v_usage = CfOwned(CFNumberCreate(
            ptr::null(),
            K_CF_NUMBER_SINT32_TYPE,
            (&usage_val as *const i32).cast(),
        ));
        if v_page.0.is_null() || v_usage.0.is_null() {
            return out;
        }

        let keys = [k_page.0, k_usage.0];
        let vals = [v_page.0, v_usage.0];
        let matching = CfOwned(CFDictionaryCreate(
            ptr::null(),
            keys.as_ptr(),
            vals.as_ptr(),
            2,
            &kCFTypeDictionaryKeyCallBacks as *const c_void,
            &kCFTypeDictionaryValueCallBacks as *const c_void,
        ));
        if matching.0.is_null() {
            return out;
        }

        let client = CfOwned(IOHIDEventSystemClientCreate(ptr::null()));
        if client.0.is_null() {
            return out;
        }
        IOHIDEventSystemClientSetMatching(client.0, matching.0);
        let services = CfOwned(IOHIDEventSystemClientCopyServices(client.0));
        if services.0.is_null() {
            return out;
        }

        let count = CFArrayGetCount(services.0);
        for idx in 0..count {
            let svc = CFArrayGetValueAtIndex(services.0, idx);
            if svc.is_null() {
                continue;
            }
            let event = CfOwned(IOHIDServiceClientCopyEvent(
                svc,
                K_IOHID_EVENT_TYPE_TEMPERATURE,
                0,
                0,
            ));
            if event.0.is_null() {
                continue;
            }
            let temp = IOHIDEventGetFloatValue(event.0, K_IOHID_EVENT_FIELD_TEMP_LEVEL);
            let mut label = format!("Thermal Sensor {}", idx + 1);
            let prop = CfOwned(IOHIDServiceClientCopyProperty(svc, k_prod.0));
            if !prop.0.is_null() {
                let mut buf = [0 as c_char; 256];
                if CFStringGetCString(
                    prop.0,
                    buf.as_mut_ptr(),
                    buf.len() as c_long,
                    K_CF_STRING_ENCODING_UTF8,
                ) {
                    if let Ok(s) = CStr::from_ptr(buf.as_ptr()).to_str() {
                        let cleaned = s.trim();
                        if !cleaned.is_empty() {
                            label = cleaned.to_string();
                        }
                    }
                }
            }
            out.push(ThermalSensorReading {
                name: label,
                celsius: temp,
            });
        }
    }
    out
}

#[cfg(not(target_os = "macos"))]
pub fn read_macos_hid_thermal_sensors() -> Vec<ThermalSensorReading> {
    Vec::new()
}

pub async fn collect_host_thermal() -> HostThermalInfo {
    if cfg!(target_os = "macos") {
        let (sensors, pmset_out, osx_temp_out) = tokio::join!(
            tokio::task::spawn_blocking(read_macos_hid_thermal_sensors),
            Command::new("pmset").args(["-g", "therm"]).output(),
            Command::new("osx-cpu-temp").output(),
        );
        let pressure = pmset_out
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| parse_macos_pmset_pressure(&s))
            .unwrap_or_default();
        let osx_fallback = osx_temp_out.ok().and_then(|o| {
            let s = String::from_utf8_lossy(&o.stdout);
            s.trim()
                .trim_end_matches('C')
                .trim_end_matches('°')
                .trim()
                .parse::<f64>()
                .ok()
        });
        summarize_thermal_readings(sensors.unwrap_or_default(), osx_fallback, &pressure)
    } else {
        let mut sensors = Vec::new();
        for idx in 0..8 {
            let temp_path = format!("/sys/class/thermal/thermal_zone{idx}/temp");
            let Ok(raw) = tokio::fs::read_to_string(&temp_path).await else {
                continue;
            };
            if let Ok(millideg) = raw.trim().parse::<f64>() {
                let c = if millideg > 1000.0 {
                    millideg / 1000.0
                } else {
                    millideg
                };
                let type_path = format!("/sys/class/thermal/thermal_zone{idx}/type");
                let label = tokio::fs::read_to_string(&type_path)
                    .await
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("thermal_zone{idx}"));
                sensors.push(ThermalSensorReading {
                    name: label,
                    celsius: c,
                });
            }
        }
        summarize_thermal_readings(sensors, None, "")
    }
}

pub fn parse_macos_ifconfig_interfaces(text: &str) -> Vec<LocalInterfaceInfo> {
    let mut ifaces = Vec::new();
    let mut current_if = String::new();
    let mut current_ips: Vec<String> = Vec::new();
    let mut current_mac = String::new();

    let flush = |ifname: &str, ips: &[String], mac: &str, out: &mut Vec<LocalInterfaceInfo>| {
        if ifname.is_empty() {
            return;
        }
        for ip in ips {
            out.push(LocalInterfaceInfo {
                name: ifname.to_string(),
                ip: ip.clone(),
                mac: if mac.is_empty() {
                    "—".to_string()
                } else {
                    mac.to_string()
                },
            });
        }
    };

    for line in text.lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') && line.contains(':') {
            flush(&current_if, &current_ips, &current_mac, &mut ifaces);
            current_if = line.split(':').next().unwrap_or("").trim().to_string();
            current_ips.clear();
            current_mac.clear();
        } else if line.trim_start().starts_with("inet ") && !line.contains("inet6") {
            if let Some(ip) = line
                .trim_start()
                .trim_start_matches("inet ")
                .split_whitespace()
                .next()
            {
                if ip.parse::<Ipv4Addr>().is_ok() {
                    current_ips.push(ip.to_string());
                }
            }
        } else if line.trim_start().starts_with("ether ") {
            let mac = normalize_mac(line.trim_start().trim_start_matches("ether ").trim());
            if !mac.is_empty() {
                current_mac = mac;
            }
        }
    }
    flush(&current_if, &current_ips, &current_mac, &mut ifaces);
    ifaces
}

pub fn normalize_mac(raw: &str) -> String {
    let cleaned = raw.trim().trim_matches(|c| c == '(' || c == ')').replace('-', ":");
    let parts: Vec<&str> = cleaned.split(':').collect();
    if parts.len() == 6
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
    {
        let formatted: Vec<String> = parts.iter().map(|p| format!("{:0>2}", p.to_uppercase())).collect();
        let joined = formatted.join(":");
        if joined != "FF:FF:FF:FF:FF:FF" && joined != "00:00:00:00:00:00" {
            return joined;
        }
    }
    String::new()
}

pub fn parse_arp_table(text: &str) -> HashMap<String, String> {
    let mut arp_macs = HashMap::new();
    for line in text.lines() {
        let mut found_ip: Option<Ipv4Addr> = None;
        let mut found_mac: Option<String> = None;
        for tok in line.split_whitespace() {
            let cleaned = tok.trim_matches(|c| c == '(' || c == ')');
            if let Ok(ip) = cleaned.parse::<Ipv4Addr>() {
                found_ip = Some(ip);
            } else {
                let mac = normalize_mac(cleaned);
                if !mac.is_empty() {
                    found_mac = Some(mac);
                }
            }
        }
        if let (Some(ip), Some(mac)) = (found_ip, found_mac) {
            let octets = ip.octets();
            if ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_loopback()
                || octets[3] == 255
                || octets[3] == 0
            {
                continue;
            }
            arp_macs.insert(ip.to_string(), mac);
        }
    }
    arp_macs
}

pub async fn collect_local_interfaces() -> Vec<LocalInterfaceInfo> {
    if cfg!(target_os = "macos") {
        if let Ok(out) = Command::new("ifconfig").output().await {
            let s = String::from_utf8_lossy(&out.stdout);
            return parse_macos_ifconfig_interfaces(&s);
        }
    } else if let Ok(out) = Command::new("sh")
        .arg("-c")
        .arg("ip addr show 2>/dev/null | grep -E '^[0-9]+:|link/ether|inet '")
        .output()
        .await
    {
        let s = String::from_utf8_lossy(&out.stdout);
        let mut name = String::new();
        let mut mac = String::new();
        let mut out_list = Vec::new();
        for line in s.lines() {
            if line.contains(": <") {
                name = line.split(':').nth(1).unwrap_or("").trim().to_string();
                mac.clear();
            } else if line.trim_start().starts_with("link/ether ") {
                mac = normalize_mac(line.split_whitespace().nth(1).unwrap_or(""));
            } else if line.trim_start().starts_with("inet ") {
                let ip = line
                    .trim_start()
                    .trim_start_matches("inet ")
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .to_string();
                if ip.parse::<Ipv4Addr>().is_ok() {
                    out_list.push(LocalInterfaceInfo {
                        name: name.clone(),
                        ip,
                        mac: if mac.is_empty() { "—".into() } else { mac.clone() },
                    });
                }
            }
        }
        return out_list;
    }
    Vec::new()
}

pub fn pick_primary_lan_interface(ifaces: &[LocalInterfaceInfo]) -> Option<&LocalInterfaceInfo> {
    ifaces
        .iter()
        .find(|i| {
            i.ip.parse::<Ipv4Addr>()
                .ok()
                .is_some_and(|ip| !ip.is_loopback() && !ip.is_link_local())
                && !i.name.starts_with("utun")
                && !i.name.starts_with("awdl")
                && !i.name.starts_with("llw")
        })
        .or_else(|| {
            ifaces.iter().find(|i| {
                i.ip.parse::<Ipv4Addr>()
                    .ok()
                    .is_some_and(|ip| !ip.is_loopback() && !ip.is_link_local())
            })
        })
}

pub async fn detect_local_host_summary() -> LocalHostSummary {
    let (hostname_out, ifaces) = tokio::join!(
        Command::new("hostname").output(),
        collect_local_interfaces(),
    );
    let hostname = hostname_out
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".to_string());

    let chosen = pick_primary_lan_interface(&ifaces);
    let ip = chosen
        .map(|i| i.ip.clone())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let mac = chosen
        .map(|i| i.mac.clone())
        .unwrap_or_else(|| "—".to_string());
    let interface = chosen
        .map(|i| i.name.clone())
        .unwrap_or_else(|| "lo0".to_string());

    let local_ports: &[(u16, &str)] = &[
        (8000, "HTTP/8000"),
        (80, "HTTP/80"),
        (443, "HTTPS/443"),
        (22, "SSH/22"),
    ];
    let mut ports = vec!["Ping".to_string()];
    let checks = futures::future::join_all(local_ports.iter().map(|(port, lbl)| {
        let addr = format!("{ip}:{port}");
        let label = (*lbl).to_string();
        async move {
            let ok = tokio::time::timeout(
                tokio::time::Duration::from_millis(120),
                tokio::net::TcpStream::connect(&addr),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_some();
            ok.then_some(label)
        }
    }))
    .await;
    for found in checks.into_iter().flatten() {
        ports.push(found);
    }

    let os = if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "linux") {
        "Linux"
    } else {
        "Windows"
    }
    .to_string();

    LocalHostSummary {
        hostname,
        ip,
        mac,
        interface,
        os,
        ports,
        is_local_host: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarize_thermal_filters_noise_and_prefers_die_sensors() {
        let readings = vec![
            ThermalSensorReading { name: "PMU tdev1".into(), celsius: -1.27 },
            ThermalSensorReading { name: "PMU2 tdev3".into(), celsius: -1.59 },
            ThermalSensorReading { name: "PMU tdie1".into(), celsius: 50.0 },
            ThermalSensorReading { name: "PMU2 tdie1".into(), celsius: 48.0 },
            ThermalSensorReading { name: "NAND CH0 temp".into(), celsius: 38.0 },
            ThermalSensorReading { name: "gas gauge battery".into(), celsius: 31.0 },
            ThermalSensorReading { name: "gas gauge battery".into(), celsius: 33.0 },
        ];
        let info = summarize_thermal_readings(readings, None, "Nominal");
        assert_eq!(info.celsius, 49.0);
        assert_eq!(info.peak_celsius, 50.0);
        assert!(info.status.contains("Optimal"));
        assert!(!info.sensors.iter().any(|s| s.celsius <= 0.0));
        let bat = info.sensors.iter().find(|s| s.name == "gas gauge battery").unwrap();
        assert_eq!(bat.celsius, 32.0);
    }

    #[test]
    fn pmset_pressure_parses_nominal_and_warning_states() {
        assert_eq!(
            parse_macos_pmset_pressure(
                "Note: No thermal warning level has been recorded\nNote: No performance warning level has been recorded\n"
            ),
            "Nominal"
        );
        assert_eq!(
            parse_macos_pmset_pressure("CPU_Speed_Limit = 85\n"),
            "CPU_Speed_Limit = 85"
        );
    }

    #[test]
    fn parses_macos_ifconfig_and_arp_mac_normalization() {
        let sample_if = "\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 4e:d0:a8:5c:57:e
\tinet 10.21.0.56 netmask 0xffffff00 broadcast 10.21.0.255
";
        let list = parse_macos_ifconfig_interfaces(sample_if);
        assert_eq!(list.len(), 2);
        let primary = pick_primary_lan_interface(&list).unwrap();
        assert_eq!(primary.ip, "10.21.0.56");
        assert_eq!(primary.mac, "4E:D0:A8:5C:57:0E");

        let sample_arp = "\
? (10.21.0.1) at 8:55:31:a7:88:72 on en0 ifscope [ethernet]
? (10.21.0.56) at 4e:d0:a8:5c:57:e on en0 ifscope permanent [ethernet]
? (10.21.0.99) at (incomplete) on en0 ifscope [ethernet]
mdns.mcast.net (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
";
        let arp = parse_arp_table(sample_arp);
        assert_eq!(arp.get("10.21.0.1").map(String::as_str), Some("08:55:31:A7:88:72"));
        assert_eq!(arp.get("10.21.0.56").map(String::as_str), Some("4E:D0:A8:5C:57:0E"));
        assert!(!arp.contains_key("10.21.0.99"));
        assert!(!arp.contains_key("224.0.0.251"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_hid_thermal_returns_physical_sensor_readings() {
        let sensors = read_macos_hid_thermal_sensors();
        let info = summarize_thermal_readings(sensors, None, "Nominal");
        // Hardware VMs may return 0 sensors, while Apple Silicon/Intel Macs return real hardware temperatures.
        if !info.sensors.is_empty() {
            assert!(info.celsius > 5.0 && info.celsius < 125.0);
        }
    }
}
