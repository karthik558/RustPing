// src/host_probe.rs
//! Cross-platform host hardware telemetry (including native macOS Apple Silicon IOKit thermal sensors)
//! and local host / LAN neighbor discovery helpers.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ThermalSensorReading {
    pub name: String,
    pub celsius: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HostThermalInfo {
    pub celsius: f64,
    pub peak_celsius: f64,
    pub status: String,
    pub pressure: String,
    pub sensors: Vec<ThermalSensorReading>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalInterfaceInfo {
    pub name: String,
    pub ip: String,
    pub mac: String,
    pub prefix: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalHostSummary {
    pub hostname: String,
    pub ip: String,
    pub mac: String,
    pub interface: String,
    pub os: String,
    pub ports: Vec<String>,
    pub is_local_host: bool,
}

#[cfg(target_os = "macos")]
extern "C" {
    fn sysctlbyname(
        name: *const std::ffi::c_char,
        old: *mut std::ffi::c_void,
        old_len: *mut usize,
        new: *const std::ffi::c_void,
        new_len: usize,
    ) -> std::ffi::c_int;
}

#[cfg(target_os = "macos")]
fn macos_sysctl(name: &std::ffi::CStr, buffer: &mut [u8]) -> Option<usize> {
    let mut len = buffer.len();
    // The name is nul-terminated and sysctl is given the exact writable buffer size.
    let result = unsafe {
        sysctlbyname(
            name.as_ptr(),
            buffer.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null(),
            0,
        )
    };
    (result == 0 && len <= buffer.len()).then_some(len)
}

#[cfg(not(target_os = "macos"))]
fn macos_sysctl(_name: &std::ffi::CStr, _buffer: &mut [u8]) -> Option<usize> {
    None
}

#[cfg(target_os = "macos")]
fn macos_uptime() -> Option<u64> {
    #[repr(C)]
    struct Timebase {
        numerator: u32,
        denominator: u32,
    }
    extern "C" {
        fn mach_continuous_time() -> u64;
        fn mach_timebase_info(info: *mut Timebase) -> i32;
    }
    let mut timebase = Timebase {
        numerator: 0,
        denominator: 0,
    };
    // Continuous Mach time includes sleep and uses the same timebase as absolute Mach time.
    unsafe {
        if mach_timebase_info(&mut timebase) != 0 || timebase.denominator == 0 {
            return None;
        }
        let nanos = u128::from(mach_continuous_time()) * u128::from(timebase.numerator)
            / u128::from(timebase.denominator);
        u64::try_from(nanos / 1_000_000_000).ok()
    }
}

#[cfg(not(target_os = "macos"))]
fn macos_uptime() -> Option<u64> {
    None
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
        if let Some((key, val)) = l.split_once('=') {
            let Some(value) = val.trim().parse::<u32>().ok() else {
                continue;
            };
            let warning = match key.trim() {
                "CPU_Scheduler_Limit" | "CPU_Speed_Limit" => value < 100,
                "CPU_Thermal_Level" | "CPU_Performance_Level" => value > 0,
                _ => false,
            };
            if warning {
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
    is_cpu_temperature_label(label) || label.to_ascii_lowercase().contains("die")
}

fn is_cpu_temperature_label(label: &str) -> bool {
    let low = label.to_ascii_lowercase();
    low.contains("tdie") || low.contains("cpu") || low.contains("soc") || low.contains("coretemp") || low.contains("k10temp")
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

async fn command_text(mut command: Command) -> Option<String> {
    let output = tokio::time::timeout(Duration::from_secs(6), command.kill_on_drop(true).output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

async fn stdout(program: &str, args: &[&str]) -> Option<String> {
    let mut command = Command::new(program);
    command.args(args).env("LC_ALL", "C");
    command_text(command).await
}

async fn powershell(script: &str) -> Option<String> {
    let script = format!("[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); {script}");
    stdout(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
    )
    .await
}

async fn collect_linux_thermal() -> Vec<ThermalSensorReading> {
    let mut sensors = Vec::new();
    if let Ok(mut dirs) = tokio::fs::read_dir("/sys/class/hwmon").await {
        while let Ok(Some(dir)) = dirs.next_entry().await {
            let path = dir.path();
            let chip = tokio::fs::read_to_string(path.join("name"))
                .await
                .unwrap_or_default();
            let Ok(mut files) = tokio::fs::read_dir(&path).await else {
                continue;
            };
            while let Ok(Some(file)) = files.next_entry().await {
                let filename = file.file_name();
                let Some(key) = filename
                    .to_str()
                    .and_then(|n| n.strip_suffix("_input"))
                    .filter(|n| n.starts_with("temp"))
                else {
                    continue;
                };
                let label = tokio::fs::read_to_string(path.join(format!("{key}_label")))
                    .await
                    .unwrap_or_else(|_| key.to_string());
                let id = tokio::fs::canonicalize(path.join("device"))
                    .await
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .unwrap_or_else(|| dir.file_name().to_string_lossy().into_owned());
                if let Some(value) = read_number(file.path()).await {
                    sensors.push(ThermalSensorReading {
                        name: format!("{} / {} ({id})", chip.trim(), label.trim()),
                        celsius: value / 1000.0,
                    });
                }
            }
        }
    }
    if let Ok(mut dirs) = tokio::fs::read_dir("/sys/class/thermal").await {
        while let Ok(Some(dir)) = dirs.next_entry().await {
            let zone = dir.file_name().to_string_lossy().into_owned();
            if !zone.starts_with("thermal_zone") {
                continue;
            }
            let path = dir.path();
            if let Some(value) = read_number(path.join("temp")).await {
                let label = tokio::fs::read_to_string(path.join("type"))
                    .await
                    .unwrap_or_default();
                sensors.push(ThermalSensorReading {
                    name: format!("{} ({zone})", label.trim()),
                    celsius: value / 1000.0,
                });
            }
        }
    }
    sensors
}

async fn read_number(path: std::path::PathBuf) -> Option<f64> {
    tokio::fs::read_to_string(path)
        .await
        .ok()?
        .trim()
        .parse()
        .ok()
}

pub async fn collect_host_thermal() -> HostThermalInfo {
    let (mut sensors, pressure) = if cfg!(target_os = "macos") {
        let (readings, pmset) = tokio::join!(
            tokio::task::spawn_blocking(read_macos_hid_thermal_sensors),
            stdout("/usr/bin/pmset", &["-g", "therm"]),
        );
        let mut readings = readings.unwrap_or_default();
        if !readings.iter().any(|s| (5.0..=125.0).contains(&s.celsius)) {
            if let Some(celsius) = stdout("osx-cpu-temp", &[]).await.and_then(|s| {
                s.trim()
                    .trim_end_matches('C')
                    .trim_end_matches('°')
                    .trim()
                    .parse()
                    .ok()
            }) {
                readings.push(ThermalSensorReading {
                    name: "CPU temperature".into(),
                    celsius,
                });
            }
        }
        (
            readings,
            parse_macos_pmset_pressure(pmset.as_deref().unwrap_or("")),
        )
    } else if cfg!(target_os = "windows") {
        let raw = powershell(
            r#"
            Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature |
                ForEach-Object { '{0}|{1}' -f $_.InstanceName, $_.CurrentTemperature }
        "#,
        )
        .await
        .unwrap_or_default();
        let readings = raw
            .lines()
            .filter_map(|line| {
                let (zone, value) = line.split_once('|')?;
                let tenths_kelvin = value.trim().parse::<f64>().ok()?;
                Some(ThermalSensorReading {
                    name: format!("ACPI {}", zone.trim()),
                    celsius: tenths_kelvin / 10.0 - 273.15,
                })
            })
            .collect();
        (readings, String::new())
    } else {
        (collect_linux_thermal().await, String::new())
    };
    // Keep physical readings separate when firmware reuses a display label.
    let mut names = HashMap::new();
    for sensor in &mut sensors {
        let count = names.entry(sensor.name.clone()).or_insert(0);
        *count += 1;
        if *count > 1 {
            sensor.name.push_str(&format!(" ({count})"));
        }
    }
    summarize_thermal_readings(sensors, None, &pressure)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostVolume {
    pub mount: String,
    pub label: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub percent: f64,
    pub primary: bool,
}

impl HostVolume {
    fn new(mount: &str, total_bytes: u64, available_bytes: u64, primary: bool) -> Option<Self> {
        if total_bytes == 0 || available_bytes > total_bytes {
            return None;
        }
        let used_bytes = total_bytes - available_bytes;
        Some(Self {
            mount: mount.into(),
            label: format!("Volume {mount}"),
            total_bytes,
            used_bytes,
            percent: round_one_decimal(used_bytes as f64 * 100.0 / total_bytes as f64),
            primary,
        })
    }
}

pub async fn collect_host_volumes() -> Vec<HostVolume> {
    if cfg!(target_os = "windows") {
        let raw = powershell(r#"
            Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' |
                ForEach-Object { '{0}|{1}|{2}|{3}' -f $_.DeviceID, $_.Size, $_.FreeSpace, ($_.DeviceID -eq $env:SystemDrive) }
        "#).await.unwrap_or_default();
        return raw
            .lines()
            .filter_map(|line| {
                let mut values = line.split('|').map(str::trim);
                HostVolume::new(
                    values.next()?,
                    values.next()?.parse().ok()?,
                    values.next()?.parse().ok()?,
                    values.next()? == "True",
                )
            })
            .collect();
    }

    // macOS df can return partial data and a failure status for an inaccessible mount.
    let args = if cfg!(target_os = "macos") {
        &["-kP"][..]
    } else {
        &["-kP", "-l"][..]
    };
    let raw = stdout("df", args).await.unwrap_or_default();
    parse_unix_volumes(&raw)
}

fn parse_unix_volumes(raw: &str) -> Vec<HostVolume> {
    let mac_data_primary = raw
        .lines()
        .any(|l| l.trim_end().ends_with(" /System/Volumes/Data"));
    raw.lines()
        .skip(1)
        .filter_map(|line| {
            let mut columns = line.split_whitespace();
            let device = columns.next()?;
            let total: u64 = columns.next()?.parse().ok()?;
            let used: u64 = columns.next()?.parse().ok()?;
            let available: u64 = columns.next()?.parse().ok()?;
            let capacity = columns.next()?;
            let mount = line.split_once(capacity)?.1.trim();
            if mount != "/" && !device.starts_with("/dev/") {
                return None;
            }
            // df reports the space reserved for root separately from used and available.
            let mut volume = HostVolume::new(
                mount,
                total.checked_mul(1024)?,
                available.min(total).checked_mul(1024)?,
                if mac_data_primary {
                    mount == "/System/Volumes/Data"
                } else {
                    mount == "/"
                },
            )?;
            volume.used_bytes = used.checked_mul(1024)?;
            volume.percent = capacity
                .strip_suffix('%')?
                .parse::<f64>()
                .ok()?
                .clamp(0.0, 100.0);
            Some(volume)
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostMemory {
    pub total_bytes: u64,
    pub used_bytes: u64,
}

impl HostMemory {
    pub fn percent(&self) -> f64 {
        round_one_decimal(self.used_bytes as f64 * 100.0 / self.total_bytes as f64)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostTelemetry {
    pub cpu_percent: Option<f64>,
    pub memory: Option<HostMemory>,
    pub volumes: Vec<HostVolume>,
    pub thermal: HostThermalInfo,
    pub uptime_secs: Option<u64>,
}

pub async fn collect_host_telemetry() -> Arc<HostTelemetry> {
    static CACHE: OnceLock<tokio::sync::Mutex<Option<(Instant, Arc<HostTelemetry>)>>> =
        OnceLock::new();
    let mut cache = CACHE.get_or_init(Default::default).lock().await;
    if let Some((at, snapshot)) = cache.as_ref() {
        if at.elapsed() < Duration::from_secs(2) {
            return snapshot.clone();
        }
    }

    let (cpu_percent, memory, volumes, thermal, uptime_secs) = tokio::join!(
        collect_cpu(),
        collect_memory(),
        collect_host_volumes(),
        collect_host_thermal(),
        collect_uptime()
    );
    let snapshot = Arc::new(HostTelemetry {
        cpu_percent,
        memory,
        volumes,
        thermal,
        uptime_secs,
    });
    *cache = Some((Instant::now(), snapshot.clone()));
    snapshot
}

pub const CPU_WARNING_PCT: f64 = 85.0;
pub const MEMORY_WARNING_PCT: f64 = 90.0;
pub const DISK_WARNING_PCT: f64 = 90.0;
pub const TEMPERATURE_WARNING_C: f64 = 80.0;

pub struct HostMetric {
    pub channel: &'static str,
    pub value: Option<f64>,
    pub unit: &'static str,
    detail: String,
    warning: bool,
}

impl HostMetric {
    pub fn unavailable(detail: &str) -> Self {
        Self {
            channel: "Host telemetry",
            value: None,
            unit: "",
            detail: detail.into(),
            warning: true,
        }
    }

    pub fn status(&self) -> &'static str {
        if self.warning {
            "Warning"
        } else {
            "Up"
        }
    }

    pub fn reading(&self) -> String {
        format!("{} · {}", self.status(), self.detail)
    }
}

pub fn host_metric(
    snapshot: &HostTelemetry,
    sensor: crate::models::SensorType,
    param: Option<&str>,
) -> HostMetric {
    use crate::models::SensorType::*;
    let (channel, unit, limit, value, detail) = match sensor {
        HostCpu => (
            "CPU utilization",
            "%",
            CPU_WARNING_PCT,
            snapshot.cpu_percent,
            String::new(),
        ),
        HostMemory => (
            "RAM used",
            "%",
            MEMORY_WARNING_PCT,
            snapshot.memory.as_ref().map(|memory| memory.percent()),
            String::new(),
        ),
        HostDisk => {
            let volume = snapshot
                .volumes
                .iter()
                .find(|v| match param.filter(|p| !p.is_empty()) {
                    Some(mount) => v.mount == mount,
                    None => v.primary,
                });
            (
                "Disk used",
                "%",
                DISK_WARNING_PCT,
                volume.map(|v| v.percent),
                volume
                    .map(|v| v.mount.clone())
                    .unwrap_or_else(|| param.unwrap_or("Primary volume").into()),
            )
        }
        HostThermal => {
            let value = if let Some(name) = param.filter(|p| !p.is_empty()) {
                snapshot
                    .thermal
                    .sensors
                    .iter()
                    .find(|p| p.name == name)
                    .map(|p| p.celsius)
            } else {
                snapshot.thermal.sensors.iter()
                    .filter(|sensor| is_cpu_temperature_label(&sensor.name))
                    .map(|sensor| sensor.celsius)
                    .max_by(f64::total_cmp)
                    .or_else(|| Some(snapshot.thermal.peak_celsius).filter(|v| *v > 0.0))
            };
            (
                "Temperature",
                "°C",
                TEMPERATURE_WARNING_C,
                value,
                snapshot.thermal.pressure.clone(),
            )
        }
        HostUptime => (
            "Uptime",
            "h",
            f64::INFINITY,
            snapshot
                .uptime_secs
                .map(|s| round_one_decimal(s as f64 / 3600.0)),
            String::new(),
        ),
        _ => return HostMetric::unavailable("Unknown host sensor"),
    };
    let warning = value.is_none_or(|n| n >= limit)
        || (sensor == HostThermal && !detail.is_empty() && detail != "Nominal");
    let reading = value
        .map(|v| format!("{channel} {v:.1} {unit}"))
        .unwrap_or_else(|| format!("{channel} unavailable"));
    let detail = if detail.is_empty() {
        reading
    } else {
        format!("{reading} ({detail})")
    };
    HostMetric {
        channel,
        value,
        unit,
        detail,
        warning,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostInventory {
    pub identity: LocalHostSummary,
    pub telemetry: HostTelemetry,
}

pub async fn collect_host_inventory() -> HostInventory {
    let (identity, telemetry) = tokio::join!(detect_local_host_summary(), collect_host_telemetry());
    HostInventory {
        identity,
        telemetry: telemetry.as_ref().clone(),
    }
}

async fn collect_cpu() -> Option<f64> {
    let busy = if cfg!(target_os = "macos") {
        let first = macos_cpu_ticks()?;
        tokio::time::sleep(Duration::from_millis(250)).await;
        let second = macos_cpu_ticks()?;
        let delta = std::array::from_fn::<_, 4, _>(|i| u64::from(second[i].wrapping_sub(first[i])));
        let total: u64 = delta.iter().sum();
        if total == 0 {
            return None;
        }
        (total - delta[2]) as f64 * 100.0 / total as f64
    } else if cfg!(target_os = "windows") {
        let output = powershell(r#"
            $cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
            if ($null -ne $cpu) { $cpu.ToString([Globalization.CultureInfo]::InvariantCulture) }
        "#).await?;
        output.trim().parse().ok()?
    } else {
        let first = linux_cpu_ticks(&tokio::fs::read_to_string("/proc/stat").await.ok()?)?;
        tokio::time::sleep(Duration::from_millis(250)).await;
        let second = linux_cpu_ticks(&tokio::fs::read_to_string("/proc/stat").await.ok()?)?;
        let total = second.0.checked_sub(first.0)?;
        if total == 0 {
            return None;
        }
        let idle = second.1.saturating_sub(first.1).min(total);
        100.0 * (total - idle) as f64 / total as f64
    };
    (0.0..=100.0)
        .contains(&busy)
        .then(|| round_one_decimal(busy))
}

#[cfg(target_os = "macos")]
fn macos_cpu_ticks() -> Option<[u32; 4]> {
    extern "C" {
        static mach_task_self_: u32;
        fn mach_host_self() -> u32;
        fn mach_port_deallocate(task: u32, port: u32) -> i32;
        fn host_statistics(host: u32, flavor: i32, info: *mut u32, count: *mut u32) -> i32;
    }
    let mut ticks = [0; 4];
    let mut count = 4;
    // HOST_CPU_LOAD_INFO returns four natural_t counters (user, system, idle, nice).
    unsafe {
        let host = mach_host_self();
        let result = host_statistics(host, 3, ticks.as_mut_ptr(), &mut count);
        mach_port_deallocate(mach_task_self_, host);
        (result == 0 && count == 4).then_some(ticks)
    }
}

#[cfg(not(target_os = "macos"))]
fn macos_cpu_ticks() -> Option<[u32; 4]> {
    None
}

fn linux_cpu_ticks(raw: &str) -> Option<(u64, u64)> {
    let fields = raw.lines().find_map(|line| line.strip_prefix("cpu "))?;
    // Guest time is included in user/nice and must not be counted twice.
    let ticks: Vec<u64> = fields
        .split_whitespace()
        .take(8)
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    Some((
        ticks.iter().sum(),
        *ticks.get(3)? + ticks.get(4).copied().unwrap_or(0),
    ))
}

async fn collect_memory() -> Option<HostMemory> {
    let (total, used): (u64, u64) = if cfg!(target_os = "macos") {
        let mut bytes = [0; 8];
        if macos_sysctl(c"hw.memsize", &mut bytes)? != bytes.len() {
            return None;
        }
        let total = u64::from_ne_bytes(bytes);
        let stats = stdout("/usr/bin/vm_stat", &[]).await?;
        let page_size: u64 = stats
            .lines()
            .next()?
            .split_once("page size of ")?
            .1
            .split_whitespace()
            .next()?
            .parse()
            .ok()?;
        let pages = [
            "Pages active",
            "Pages wired down",
            "Pages occupied by compressor",
        ]
        .into_iter()
        .try_fold(0u64, |pages, key| {
            let count: u64 = stats
                .lines()
                .find_map(|l| {
                    l.split_once(':')
                        .filter(|(label, _)| *label == key)
                        .map(|(_, val)| val.trim().trim_end_matches('.'))
                })?
                .parse()
                .ok()?;
            pages.checked_add(count)
        })?;
        (total, pages.checked_mul(page_size)?)
    } else if cfg!(target_os = "windows") {
        let output = powershell(
            r#"
            $os = Get-CimInstance Win32_OperatingSystem
            if ($os) { '{0}|{1}' -f $os.TotalVisibleMemorySize, $os.FreePhysicalMemory }
        "#,
        )
        .await?;
        let (total, free) = output.trim().split_once('|')?;
        let total: u64 = total.parse().ok()?;
        let free: u64 = free.parse().ok()?;
        (
            total.checked_mul(1024)?,
            total.checked_sub(free)?.checked_mul(1024)?,
        )
    } else {
        let raw = tokio::fs::read_to_string("/proc/meminfo").await.ok()?;
        let kb = |key: &str| -> Option<u64> {
            raw.lines()
                .find_map(|l| l.strip_prefix(key))?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        };
        let total = kb("MemTotal:")?;
        let available = kb("MemAvailable:")?;
        (
            total.checked_mul(1024)?,
            total.checked_sub(available)?.checked_mul(1024)?,
        )
    };
    (total > 0 && used <= total).then_some(HostMemory {
        total_bytes: total,
        used_bytes: used,
    })
}

async fn collect_uptime() -> Option<u64> {
    if cfg!(target_os = "macos") {
        macos_uptime()
    } else if cfg!(target_os = "windows") {
        powershell(
            r#"
            $os = Get-CimInstance Win32_OperatingSystem
            if ($os) { [long](((Get-Date) - $os.LastBootUpTime).TotalSeconds) }
        "#,
        )
        .await?
        .trim()
        .parse()
        .ok()
    } else {
        let raw = tokio::fs::read_to_string("/proc/uptime").await.ok()?;
        raw.split_whitespace()
            .next()?
            .split('.')
            .next()?
            .parse()
            .ok()
    }
}

pub fn parse_macos_ifconfig_interfaces(text: &str) -> Vec<LocalInterfaceInfo> {
    let mut ifaces = Vec::new();
    let mut current_if = String::new();
    let mut current_ips: Vec<(String, Option<u8>)> = Vec::new();
    let mut current_mac = String::new();

    let flush = |ifname: &str,
                 ips: &[(String, Option<u8>)],
                 mac: &str,
                 out: &mut Vec<LocalInterfaceInfo>| {
        if ifname.is_empty() {
            return;
        }
        for (ip, prefix) in ips {
            out.push(LocalInterfaceInfo {
                name: ifname.to_string(),
                ip: ip.clone(),
                prefix: *prefix,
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
            let mut fields = line.split_whitespace().skip(1);
            if let Some(ip) = fields.next().filter(|ip| ip.parse::<Ipv4Addr>().is_ok()) {
                let prefix = fields
                    .find(|f| *f == "netmask")
                    .and_then(|_| fields.next())
                    .and_then(|mask| {
                        let hex = mask.strip_prefix("0x")?;
                        let mask = u32::from_str_radix(hex, 16).ok()?;
                        let ones = mask.leading_ones();
                        (ones == mask.count_ones()).then_some(ones as u8)
                    });
                current_ips.push((ip.to_string(), prefix));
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
            if ip.is_multicast() || ip.is_broadcast() || ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            arp_macs.insert(ip.to_string(), mac);
        }
    }
    arp_macs
}

pub async fn collect_local_interfaces() -> Vec<LocalInterfaceInfo> {
    if cfg!(target_os = "macos") {
        return parse_macos_ifconfig_interfaces(
            &stdout("/sbin/ifconfig", &[]).await.unwrap_or_default(),
        );
    }
    if cfg!(target_os = "windows") {
        let raw = powershell(r#"
            $macs = @{}
            Get-NetAdapter | ForEach-Object { $macs[$_.ifIndex] = $_.MacAddress }
            Get-NetIPAddress -AddressFamily IPv4 |
                ForEach-Object { '{0}|{1}|{2}|{3}' -f $_.InterfaceAlias, $_.IPAddress, $macs[$_.InterfaceIndex], $_.PrefixLength }
        "#).await.unwrap_or_default();
        return raw
            .lines()
            .filter_map(|line| {
                let mut parts = line.split('|').map(str::trim);
                let name = parts.next()?.to_string();
                let ip = parts.next()?.parse::<Ipv4Addr>().ok()?.to_string();
                let mac = normalize_mac(parts.next()?);
                let prefix = parts.next().and_then(|p| p.parse().ok());
                Some(LocalInterfaceInfo {
                    name,
                    ip,
                    prefix,
                    mac: if mac.is_empty() { "—".into() } else { mac },
                })
            })
            .collect();
    }
    if let Some(s) = stdout("ip", &["addr", "show"]).await {
        let mut name = String::new();
        let mut mac = String::new();
        let mut out_list = Vec::new();
        for line in s.lines() {
            if line.contains(": <") {
                name = line
                    .split(':')
                    .nth(1)
                    .unwrap_or("")
                    .trim()
                    .split('@')
                    .next()
                    .unwrap_or("")
                    .to_string();
                mac.clear();
            } else if line.trim_start().starts_with("link/ether ") {
                mac = normalize_mac(line.split_whitespace().nth(1).unwrap_or(""));
            } else if line.trim_start().starts_with("inet ") {
                let cidr = line.split_whitespace().nth(1).unwrap_or("");
                let (ip, prefix) = cidr.split_once('/').unwrap_or((cidr, ""));
                if ip.parse::<Ipv4Addr>().is_ok() {
                    out_list.push(LocalInterfaceInfo {
                        name: name.clone(),
                        ip: ip.to_string(),
                        prefix: prefix.parse().ok(),
                        mac: if mac.is_empty() {
                            "—".into()
                        } else {
                            mac.clone()
                        },
                    });
                }
            }
        }
        return out_list;
    }
    Vec::new()
}

pub fn pick_primary_lan_interface(ifaces: &[LocalInterfaceInfo]) -> Option<&LocalInterfaceInfo> {
    let routable = |i: &&LocalInterfaceInfo| {
        i.ip.parse::<Ipv4Addr>()
            .is_ok_and(|ip| !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified())
    };
    let lan = |i: &&LocalInterfaceInfo| {
        routable(i)
            && i.mac != "—"
            && !["utun", "awdl", "llw"]
                .iter()
                .any(|p| i.name.starts_with(p))
    };
    let route_ip = std::net::UdpSocket::bind("0.0.0.0:0")
        .ok()
        .and_then(|socket| {
            socket.connect("8.8.8.8:80").ok()?;
            Some(socket.local_addr().ok()?.ip().to_string())
        });
    ifaces
        .iter()
        .filter(lan)
        .find(|i| Some(&i.ip) == route_ip.as_ref())
        .or_else(|| ifaces.iter().find(lan))
        .or_else(|| {
            ifaces
                .iter()
                .filter(routable)
                .find(|i| Some(&i.ip) == route_ip.as_ref())
        })
        .or_else(|| ifaces.iter().find(routable))
}

pub fn local_os() -> &'static str {
    if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "windows") {
        "Windows"
    } else {
        "Linux"
    }
}

pub async fn host_platform_facts() -> (String, String, String) {
    if cfg!(target_os = "macos") {
        let version = stdout("/usr/bin/sw_vers", &["-productVersion"])
            .await
            .unwrap_or_default();
        let mut brand = [0; 256];
        let processor = macos_sysctl(c"machdep.cpu.brand_string", &mut brand)
            .and_then(|len| std::ffi::CStr::from_bytes_until_nul(&brand[..len]).ok())
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        return ("macOS".into(), version.trim().into(), processor);
    }
    if cfg!(target_os = "windows") {
        let raw = powershell(
            r#"
            $os = Get-CimInstance Win32_OperatingSystem
            $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
            '{0}|{1}|{2}' -f $os.Caption, $os.Version, $cpu.Name
        "#,
        )
        .await
        .unwrap_or_default();
        let mut fields = raw.trim().split('|').map(str::trim);
        return (
            fields
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("Windows")
                .into(),
            fields.next().unwrap_or("").into(),
            fields.next().unwrap_or("").into(),
        );
    }
    let (os, cpu) = tokio::join!(
        tokio::fs::read_to_string("/etc/os-release"),
        tokio::fs::read_to_string("/proc/cpuinfo"),
    );
    let os = os.unwrap_or_default();
    let field = |key: &str| {
        os.lines()
            .find_map(|line| line.strip_prefix(key))
            .map(|value| value.trim_matches('"'))
    };
    let cpu = cpu.unwrap_or_default();
    let brand = cpu
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| matches!(key.trim(), "model name" | "Hardware"))
        .map(|(_, value)| value.trim())
        .unwrap_or("");
    (
        field("PRETTY_NAME=").unwrap_or("Linux").into(),
        field("VERSION_ID=").unwrap_or("").into(),
        brand.into(),
    )
}

pub async fn local_hostname() -> String {
    stdout("hostname", &[])
        .await
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".into())
}

pub async fn is_local_target(target: &str) -> bool {
    let target = target.trim().trim_end_matches('.');
    if target.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = target.trim_matches(['[', ']']).parse::<IpAddr>() {
        return ip.is_loopback()
            || collect_local_interfaces()
                .await
                .iter()
                .any(|i| i.ip == target);
    }
    if target.eq_ignore_ascii_case(local_hostname().await.trim_end_matches('.')) {
        return true;
    }
    if cfg!(target_os = "macos") {
        return stdout("/usr/sbin/scutil", &["--get", "LocalHostName"])
            .await
            .is_some_and(|name| target.eq_ignore_ascii_case(&format!("{}.local", name.trim())));
    }
    false
}

pub async fn detect_local_host_summary() -> LocalHostSummary {
    let (hostname, ifaces) = tokio::join!(local_hostname(), collect_local_interfaces());

    let chosen = pick_primary_lan_interface(&ifaces)
        .or_else(|| ifaces.iter().find(|iface| iface.ip == "127.0.0.1"));
    let ip = chosen
        .map(|i| i.ip.clone())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let mac = chosen
        .map(|i| i.mac.clone())
        .unwrap_or_else(|| "—".to_string());
    let interface = chosen
        .map(|i| i.name.clone())
        .unwrap_or_else(|| "—".to_string());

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

    LocalHostSummary {
        hostname,
        ip,
        mac,
        interface,
        os: local_os().into(),
        ports,
        is_local_host: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_host_metrics_flag_overload_and_do_not_invent_missing_measurements() {
        use crate::models::SensorType;
        let thermal = summarize_thermal_readings(
            vec![ThermalSensorReading {
                name: "CPU".into(),
                celsius: 90.0,
            }],
            None,
            "",
        );
        let snapshot = HostTelemetry {
            cpu_percent: Some(85.0),
            memory: Some(HostMemory {
                total_bytes: 100,
                used_bytes: 89,
            }),
            volumes: vec![HostVolume::new("C:", 100, 10, true).unwrap()],
            thermal,
            uptime_secs: Some(7_200),
        };
        for (sensor, param, status, value) in [
            (SensorType::HostCpu, None, "Warning", Some(85.0)),
            (SensorType::HostMemory, None, "Up", Some(89.0)),
            (SensorType::HostDisk, Some("C:"), "Warning", Some(90.0)),
            (SensorType::HostThermal, Some("CPU"), "Warning", Some(90.0)),
            (SensorType::HostThermal, Some("Missing"), "Warning", None),
            (SensorType::HostUptime, None, "Up", Some(2.0)),
        ] {
            let metric = host_metric(&snapshot, sensor, param);
            assert_eq!(metric.status(), status);
            assert_eq!(metric.value, value);
        }
    }

    #[test]
    fn native_host_disk_parsing_keeps_mount_spaces_and_selects_macos_data_volume() {
        let volumes = parse_unix_volumes(
            "Filesystem blocks used available capacity Mounted on\n/dev/disk1 100 50 40 56% /\n/dev/disk2 100 90 10 90% /System/Volumes/Data\n/dev/disk3 100 50 50 50% /Volumes/Test Disk\n",
        );
        assert_eq!(volumes.len(), 3);
        assert!(volumes[1].primary);
        assert!(!volumes[0].primary);
        assert_eq!(volumes[2].mount, "/Volumes/Test Disk");
        assert_eq!(volumes[1].percent, 90.0);
        assert_eq!(linux_cpu_ticks("cpu  1 2 3 4 5 6 7 8 9 10"), Some((36, 9)));
    }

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
        assert_eq!(primary.prefix, Some(24));

        let sample_arp = "\
? (10.21.0.1) at 8:55:31:a7:88:72 on en0 ifscope [ethernet]
? (10.21.0.56) at 4e:d0:a8:5c:57:e on en0 ifscope permanent [ethernet]
? (10.21.0.99) at (incomplete) on en0 ifscope [ethernet]
mdns.mcast.net (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
";
        let arp = parse_arp_table(sample_arp);
        assert_eq!(
            arp.get("10.21.0.1").map(String::as_str),
            Some("08:55:31:A7:88:72")
        );
        assert_eq!(
            arp.get("10.21.0.56").map(String::as_str),
            Some("4E:D0:A8:5C:57:0E")
        );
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
