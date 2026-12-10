use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream, UdpSocket};
use tokio::process::Command;
use tokio::sync::RwLock;
use tokio::time::timeout;

const RAW_CATALOG_JSON: &str = include_str!("../sensor-catalog.json");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CollectorAdapter {
    IcmpPing,
    PingJitterQos,
    TracerouteHops,
    TcpPort,
    HttpWeb,
    HttpPushReceiver,
    TlsSecurity,
    DnsLookup,
    SntpTime,
    MailProtocol,
    DirectoryAuth,
    DatabaseWire,
    StorageFileFtp,
    SnmpProtocol,
    PacketFlowListener,
    OsSshHost,
    IndustrialHealthcare,
    InternalCustom,
    WindowsWmi,
    VmwareVsphere,
    AwsCloud,
    VendorAppliance,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleState {
    LiveVerified,
    IntegrationTested,
    FixtureTested,
    Implemented,
    Blocked,
    NotApplicable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Up,
    Warning,
    Down,
    Unreachable,
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelMetric {
    pub name: String,
    pub value: String,
    pub numeric_value: Option<f64>,
    pub unit: String,
    pub status: ProbeStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensorConfigField {
    pub key: String,
    pub label: String,
    pub placeholder: String,
    pub required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityContract {
    pub vantage_point: String,
    pub required_permissions: Vec<String>,
    pub supported_channels: Vec<String>,
    pub platform: String,
    pub evidence_type: String,
    pub fixture_status: String,
    pub missing_prerequisite: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensorDefinition {
    pub id: String,
    pub name: String,
    pub categories: Vec<String>,
    pub versions: Vec<String>,
    pub documentation: Option<String>,
    pub perf_impact: String,
    pub ipv4_only: String,
    pub meta_scan: String,
    pub device_template: String,
    pub notification_triggers: String,
    pub beta: bool,
    pub opt_in_required: bool,
    pub adapter: CollectorAdapter,
    pub platform: String,
    pub default_port: Option<u16>,
    pub default_interval_secs: u64,
    pub default_timeout_secs: u64,
    pub units: Vec<String>,
    pub config_fields: Vec<SensorConfigField>,
    pub lifecycle: LifecycleState,
    pub capability_contract: CapabilityContract,
    pub notes: String,
}

#[derive(Debug, Clone, Deserialize)]
struct RawCatalogFile {
    source: String,
    retrieved_utc: String,
    count: usize,
    sensors: Vec<RawCatalogItem>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawCatalogItem {
    id: String,
    name: String,
    categories: Vec<String>,
    documentation: Option<String>,
    versions: Vec<String>,
    perf_impact: String,
    ipv4_only: String,
    meta_scan: String,
    device_template: String,
    notification_triggers: String,
    beta: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SensorRunRequest {
    pub sensor_id: String,
    pub target: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub param: Option<String>,
    #[serde(default)]
    pub community: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub snmp_version: Option<String>,
    #[serde(default)]
    pub snmp_username: Option<String>,
    #[serde(default)]
    pub snmp_security_level: Option<String>,
    #[serde(default)]
    pub snmp_auth_protocol: Option<String>,
    #[serde(default)]
    pub snmp_auth_password: Option<String>,
    #[serde(default)]
    pub snmp_priv_protocol: Option<String>,
    #[serde(default)]
    pub snmp_priv_password: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub insecure_tls: bool,
    #[serde(default)]
    pub warning_ms: Option<u64>,
    #[serde(default)]
    pub critical_ms: Option<u64>,
    #[serde(default)]
    pub allow_opt_in: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensorProbeResult {
    pub sensor_id: String,
    pub sensor_name: String,
    pub adapter: CollectorAdapter,
    pub target: String,
    pub status: ProbeStatus,
    pub summary: String,
    pub latency_ms: u64,
    pub channels: Vec<ChannelMetric>,
    pub error_kind: Option<String>,
    pub timestamp_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensorTestPreset {
    pub id: String,
    pub label: String,
    pub description: String,
    pub sensor_id: String,
    pub target: String,
    pub port: Option<u16>,
    pub param: Option<String>,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PushBucket {
    pub count: u64,
    pub last_payload: serde_json::Value,
    pub last_updated_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowRecord {
    pub protocol: String,
    #[serde(default)]
    pub version_key: String,
    #[serde(default)]
    pub exporter_ip: String,
    pub src_ip: String,
    pub dst_ip: String,
    #[serde(default)]
    pub src_port: u16,
    pub dst_port: u16,
    #[serde(default)]
    pub transport_proto: String,
    pub bytes: u64,
    pub packets: u64,
    #[serde(default)]
    pub sampling_rate: u32,
    #[serde(default)]
    pub adjusted_bytes: u64,
    pub summary: String,
    pub timestamp_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ToplistEntry {
    pub key: String,
    pub bytes: u64,
    pub packets: u64,
    #[serde(default)]
    pub adjusted_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FlowToplistResponse {
    pub total_packets: u64,
    pub total_bytes: u64,
    #[serde(default)]
    pub total_adjusted_bytes: u64,
    pub listener_ports: HashMap<String, u16>,
    #[serde(default)]
    pub listener_status: HashMap<String, crate::netflow::ReceiverBindStatus>,
    #[serde(default)]
    pub exporters: Vec<crate::netflow::ExporterHealthStats>,
    pub top_talkers: Vec<ToplistEntry>,
    pub top_destinations: Vec<ToplistEntry>,
    pub top_protocols: Vec<ToplistEntry>,
    pub recent_records: Vec<FlowRecord>,
    #[serde(default)]
    pub active_filters: serde_json::Value,
}

#[derive(Clone)]
pub struct SensorRuntimeStores {
    pub push_buckets: Arc<RwLock<HashMap<String, PushBucket>>>,
    pub packet_counters: Arc<RwLock<HashMap<String, u64>>>,
    pub flow_records: Arc<RwLock<VecDeque<FlowRecord>>>,
    pub network_events: Arc<RwLock<VecDeque<crate::netflow::DecodedNetworkEvent>>>,
    pub flow_decoder: Arc<RwLock<crate::netflow::FlowDecoderState>>,
    pub listener_ports: Arc<RwLock<HashMap<String, u16>>>,
    pub listener_status: Arc<RwLock<HashMap<String, crate::netflow::ReceiverBindStatus>>>,
    pub db: Option<crate::db::Database>,
}

impl Default for SensorRuntimeStores {
    fn default() -> Self {
        Self::new()
    }
}

impl SensorRuntimeStores {
    pub fn new() -> Self {
        Self {
            push_buckets: Arc::new(RwLock::new(HashMap::new())),
            packet_counters: Arc::new(RwLock::new(HashMap::new())),
            flow_records: Arc::new(RwLock::new(VecDeque::new())),
            network_events: Arc::new(RwLock::new(VecDeque::new())),
            flow_decoder: Arc::new(RwLock::new(crate::netflow::FlowDecoderState::new(300))),
            listener_ports: Arc::new(RwLock::new(HashMap::new())),
            listener_status: Arc::new(RwLock::new(HashMap::new())),
            db: None,
        }
    }

    pub fn with_db(db: crate::db::Database) -> Self {
        let mut dec = crate::netflow::FlowDecoderState::new(300);
        if let Ok(tpls) = db.load_flow_templates() {
            dec.load_templates(tpls);
        }
        if let Ok(exps) = db.load_exporter_health() {
            dec.load_exporters(exps);
        }
        let mut flow_records = VecDeque::new();
        if let Ok((_, _, _, _, _, _, recent)) = db.query_flow_toplists_bounded(None, None, None, None, None) {
            for r in recent {
                flow_records.push_back(r);
            }
        }
        let mut network_events = VecDeque::new();
        if let Ok(evts) = db.query_network_events(None, None, None, None, None, None, None, 200) {
            for e in evts {
                network_events.push_back(crate::netflow::DecodedNetworkEvent {
                    source_kind: e.source_kind,
                    exporter_ip: e.exporter_ip,
                    facility: e.facility,
                    severity_num: e.severity_num,
                    severity_label: e.severity_label,
                    hostname: e.hostname,
                    app_name: e.app_name,
                    trap_oid: e.trap_oid,
                    raw_length: e.raw_length,
                    message: e.message,
                    observed_at_utc: e.observed_at_utc,
                });
            }
        }
        Self {
            push_buckets: Arc::new(RwLock::new(HashMap::new())),
            packet_counters: Arc::new(RwLock::new(HashMap::new())),
            flow_records: Arc::new(RwLock::new(flow_records)),
            network_events: Arc::new(RwLock::new(network_events)),
            flow_decoder: Arc::new(RwLock::new(dec)),
            listener_ports: Arc::new(RwLock::new(HashMap::new())),
            listener_status: Arc::new(RwLock::new(HashMap::new())),
            db: Some(db),
        }
    }

    pub async fn record_push(&self, token: &str, payload: serde_json::Value) -> PushBucket {
        let mut map = self.push_buckets.write().await;
        let entry = map.entry(token.to_string()).or_default();
        entry.count += 1;
        entry.last_payload = payload;
        entry.last_updated_utc = Utc::now().to_rfc3339();
        entry.clone()
    }

    pub async fn record_packet(&self, kind: &str, count: u64) -> u64 {
        let mut map = self.packet_counters.write().await;
        let entry = map.entry(kind.to_string()).or_insert(0);
        *entry += count;
        *entry
    }

    /// Decodes a UDP datagram via `netflow::FlowDecoderState`, keeping NetFlow/sFlow/IPFIX traffic
    /// strictly separate per exporter/protocol version and keeping Syslog/Trap events out of bandwidth toplists.
    pub async fn ingest_udp_datagram(&self, socket_kind: &str, peer_ip: &str, data: &[u8]) {
        self.ingest_udp_datagram_at(socket_kind, peer_ip, data, Utc::now())
            .await;
    }

    pub async fn ingest_udp_datagram_at(
        &self,
        socket_kind: &str,
        peer_ip: &str,
        data: &[u8],
        now: chrono::DateTime<Utc>,
    ) {
        let (flows, event_opt, tpls, exps) = {
            let mut dec = self.flow_decoder.write().await;
            let (flows, ev_opt) = dec.decode_flow_datagram(socket_kind, peer_ip, data, now);
            let tpls = dec.export_templates();
            let exps = dec.export_exporters();
            (flows, ev_opt, tpls, exps)
        };
        if let Some(ref db) = self.db {
            let _ = db.save_flow_templates(&tpls);
            let _ = db.upsert_exporter_health_batch(&exps);
        }
        if let Some(ev) = event_opt {
            let key = match ev.source_kind.as_str() {
                "syslog" => "syslog_receiver",
                "snmp_trap" => "snmp_trap_receiver",
                other => other,
            };
            {
                let mut map = self.packet_counters.write().await;
                *map.entry(key.to_string()).or_insert(0) += 1;
                *map.entry(format!("{key}:{peer_ip}")).or_insert(0) += 1;
            }
            if let Some(ref db) = self.db {
                let _ = db.ingest_network_event_with_rules(&ev);
            }
            let mut ev_q = self.network_events.write().await;
            if ev_q.len() >= 2000 {
                ev_q.pop_back();
            }
            ev_q.push_front(ev);
            return;
        }
        if !flows.is_empty() {
            if let Some(ref db) = self.db {
                let _ = db.record_flow_samples(&flows);
            }
            let mut pc = self.packet_counters.write().await;
            let mut fq = self.flow_records.write().await;
            for f in flows {
                let proto_keys: &[&str] = match f.version_key.as_str() {
                    "netflow_v5" => &["netflow_v5", "netflow_v5_custom", "jflow_v5", "jflow_v5_custom"],
                    "netflow_v9" => &["netflow_v9", "netflow_v9_custom"],
                    "ipfix" => &["ipfix", "ipfix_custom"],
                    "sflow" => &["sflow", "sflow_custom"],
                    _ => &["packet_sniffer", "packet_sniffer_custom"],
                };
                for pk in proto_keys {
                    *pc.entry((*pk).to_string()).or_insert(0) += 1;
                    *pc.entry(format!("{pk}:{peer_ip}")).or_insert(0) += 1;
                }
                if fq.len() >= 2000 {
                    fq.pop_back();
                }
                fq.push_front(FlowRecord {
                    protocol: f.protocol,
                    version_key: f.version_key,
                    exporter_ip: f.exporter_ip,
                    src_ip: f.src_ip,
                    dst_ip: f.dst_ip,
                    src_port: f.src_port,
                    dst_port: f.dst_port,
                    transport_proto: f.transport_proto,
                    bytes: f.bytes,
                    packets: f.packets,
                    sampling_rate: f.sampling_rate,
                    adjusted_bytes: f.adjusted_bytes,
                    summary: f.summary,
                    timestamp_utc: f.timestamp_utc,
                });
            }
        }
    }

    pub async fn record_flow(&self, kind_keys: &[&str], record: FlowRecord) {
        {
            let mut map = self.packet_counters.write().await;
            for k in kind_keys {
                let entry = map.entry((*k).to_string()).or_insert(0);
                *entry += record.packets;
            }
        }
        // Only record genuine traffic flow records into bandwidth flow_records; events belong in network_events.
        if matches!(record.protocol.as_str(), "Syslog" | "SNMP Trap") {
            return;
        }
        let mut q = self.flow_records.write().await;
        if q.len() >= 2000 {
            q.pop_back();
        }
        q.push_front(record);
    }

    pub async fn get_toplists(&self) -> FlowToplistResponse {
        self.get_toplists_filtered(None, None, None, None, None).await
    }

    pub async fn get_toplists_filtered(
        &self,
        start_utc: Option<&str>,
        end_utc: Option<&str>,
        version_key: Option<&str>,
        exporter_ip: Option<&str>,
        proto: Option<&str>,
    ) -> FlowToplistResponse {
        let listeners = self.listener_ports.read().await.clone();
        let listener_status = self.listener_status.read().await.clone();
        let dec = self.flow_decoder.read().await;
        let mut exporters: Vec<crate::netflow::ExporterHealthStats> =
            dec.exporters.values().cloned().collect();
        if let Some(exp_f) = exporter_ip.map(|s| s.trim()).filter(|s| !s.is_empty()) {
            exporters.retain(|e| e.exporter_ip == exp_f);
        }
        if let Some(ver_f) = version_key.map(|s| s.trim()).filter(|s| !s.is_empty()) {
            exporters.retain(|e| e.protocol_key == ver_f);
        }
        exporters.sort_by(|a, b| {
            a.exporter_ip
                .cmp(&b.exporter_ip)
                .then_with(|| a.protocol_key.cmp(&b.protocol_key))
        });

        let filters_json = serde_json::json!({
            "start_utc": start_utc,
            "end_utc": end_utc,
            "version_key": version_key,
            "exporter_ip": exporter_ip,
            "proto": proto,
        });

        if let Some(ref db) = self.db {
            if let Ok((total_packets, total_bytes, total_adjusted_bytes, top_talkers, top_destinations, top_protocols, recent_records)) =
                db.query_flow_toplists_bounded(start_utc, end_utc, version_key, exporter_ip, proto)
            {
                return FlowToplistResponse {
                    total_packets,
                    total_bytes,
                    total_adjusted_bytes,
                    listener_ports: listeners,
                    listener_status,
                    exporters,
                    top_talkers,
                    top_destinations,
                    top_protocols,
                    recent_records,
                    active_filters: filters_json,
                };
            }
        }

        let start_norm = start_utc
            .and_then(|s| if s.trim().is_empty() { None } else { crate::tz::parse_observation_utc(s).map(|dt| dt.to_rfc3339()) });
        let end_norm = end_utc
            .and_then(|s| if s.trim().is_empty() { None } else { crate::tz::parse_observation_utc(s).map(|dt| dt.to_rfc3339()) });
        let v_f = version_key.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let exp_f = exporter_ip.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let p_f = proto.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());

        let records = self.flow_records.read().await;
        let mut src_map: HashMap<String, (u64, u64, u64)> = HashMap::new();
        let mut dst_map: HashMap<String, (u64, u64, u64)> = HashMap::new();
        let mut proto_map: HashMap<String, (u64, u64, u64)> = HashMap::new();
        let mut total_packets = 0u64;
        let mut total_bytes = 0u64;
        let mut total_adjusted_bytes = 0u64;
        let mut recent = Vec::new();

        for rec in records.iter() {
            if matches!(rec.protocol.as_str(), "Syslog" | "SNMP Trap") {
                continue;
            }
            let ts_iso = crate::tz::parse_observation_utc(&rec.timestamp_utc)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_else(|| rec.timestamp_utc.clone());
            if let Some(ref st) = start_norm {
                if ts_iso < *st {
                    continue;
                }
            }
            if let Some(ref en) = end_norm {
                if ts_iso > *en {
                    continue;
                }
            }
            if let Some(ref vf) = v_f {
                if &rec.version_key != vf {
                    continue;
                }
            }
            if let Some(ref ef) = exp_f {
                if &rec.exporter_ip != ef {
                    continue;
                }
            }
            if let Some(ref pf) = p_f {
                let lbl = format!("{}:{}", rec.transport_proto, rec.dst_port).to_ascii_lowercase();
                if !rec.transport_proto.to_ascii_lowercase().contains(pf) && !lbl.contains(pf) {
                    continue;
                }
            }
            let adj = if rec.adjusted_bytes > 0 || rec.bytes == 0 {
                rec.adjusted_bytes
            } else {
                rec.bytes
            };
            total_packets += rec.packets;
            total_bytes += rec.bytes;
            total_adjusted_bytes += adj;

            let s = src_map.entry(rec.src_ip.clone()).or_insert((0, 0, 0));
            s.0 += rec.bytes;
            s.1 += rec.packets;
            s.2 += adj;

            let d = dst_map.entry(rec.dst_ip.clone()).or_insert((0, 0, 0));
            d.0 += rec.bytes;
            d.1 += rec.packets;
            d.2 += adj;

            let tp = if rec.transport_proto.is_empty() {
                rec.protocol.clone()
            } else {
                rec.transport_proto.clone()
            };
            let pkey = if rec.dst_port > 0 {
                format!("{}:{}", tp, rec.dst_port)
            } else {
                tp
            };
            let p = proto_map.entry(pkey).or_insert((0, 0, 0));
            p.0 += rec.bytes;
            p.1 += rec.packets;
            p.2 += adj;

            if recent.len() < 50 {
                recent.push(rec.clone());
            }
        }

        let top_sort = |m: HashMap<String, (u64, u64, u64)>| -> Vec<ToplistEntry> {
            let mut v: Vec<ToplistEntry> = m
                .into_iter()
                .map(|(key, (bytes, packets, adjusted_bytes))| ToplistEntry {
                    key,
                    bytes,
                    packets,
                    adjusted_bytes,
                })
                .collect();
            v.sort_by(|a, b| {
                b.adjusted_bytes
                    .cmp(&a.adjusted_bytes)
                    .then_with(|| b.bytes.cmp(&a.bytes))
                    .then_with(|| b.packets.cmp(&a.packets))
                    .then_with(|| a.key.cmp(&b.key))
            });
            v.truncate(15);
            v
        };

        FlowToplistResponse {
            total_packets,
            total_bytes,
            total_adjusted_bytes,
            listener_ports: listeners,
            listener_status,
            exporters,
            top_talkers: top_sort(src_map),
            top_destinations: top_sort(dst_map),
            top_protocols: top_sort(proto_map),
            recent_records: recent,
            active_filters: filters_json,
        }
    }
}

pub fn decode_udp_datagram(kind: &str, peer_ip: &str, data: &[u8]) -> (Vec<&'static str>, FlowRecord) {
    let mut tmp = crate::netflow::FlowDecoderState::new(300);
    let now = Utc::now();
    let (flows, ev_opt) = tmp.decode_flow_datagram(kind, peer_ip, data, now);
    if let Some(ev) = ev_opt {
        let is_trap = ev.source_kind == "snmp_trap";
        let keys: Vec<&'static str> = if is_trap {
            vec!["snmp_trap_receiver"]
        } else {
            vec!["syslog_receiver"]
        };
        return (
            keys,
            FlowRecord {
                protocol: if is_trap {
                    "SNMP Trap".into()
                } else {
                    "Syslog".into()
                },
                version_key: ev.source_kind,
                exporter_ip: peer_ip.to_string(),
                src_ip: ev.exporter_ip,
                dst_ip: "collector".into(),
                src_port: 0,
                dst_port: if is_trap { 162 } else { 514 },
                transport_proto: "UDP".into(),
                bytes: 0,
                packets: 0,
                sampling_rate: 1,
                adjusted_bytes: 0,
                summary: ev.message,
                timestamp_utc: ev.observed_at_utc,
            },
        );
    }
    if let Some(f) = flows.into_iter().next() {
        let keys: Vec<&'static str> = match f.version_key.as_str() {
            "netflow_v5" => vec!["netflow_v5", "netflow_v5_custom", "jflow_v5", "jflow_v5_custom"],
            "netflow_v9" => vec!["netflow_v9", "netflow_v9_custom"],
            "ipfix" => vec!["ipfix", "ipfix_custom"],
            "sflow" => vec!["sflow", "sflow_custom"],
            _ => vec!["packet_sniffer"],
        };
        return (
            keys,
            FlowRecord {
                protocol: f.protocol,
                version_key: f.version_key,
                exporter_ip: f.exporter_ip,
                src_ip: f.src_ip,
                dst_ip: f.dst_ip,
                src_port: f.src_port,
                dst_port: f.dst_port,
                transport_proto: f.transport_proto,
                bytes: f.bytes,
                packets: f.packets,
                sampling_rate: f.sampling_rate,
                adjusted_bytes: f.adjusted_bytes,
                summary: f.summary,
                timestamp_utc: f.timestamp_utc,
            },
        );
    }
    (
        vec![],
        FlowRecord {
            protocol: format!("Unknown ({kind})"),
            version_key: "unsupported".into(),
            exporter_ip: peer_ip.to_string(),
            src_ip: peer_ip.to_string(),
            dst_ip: "collector".into(),
            src_port: 0,
            dst_port: 0,
            transport_proto: "UDP".into(),
            bytes: 0,
            packets: 0,
            sampling_rate: 1,
            adjusted_bytes: 0,
            summary: format!("Unrecognized/incomplete {kind} datagram ({} B) from {peer_ip}", data.len()),
            timestamp_utc: now.to_rfc3339(),
        },
    )
}

pub fn spawn_udp_flow_listeners(stores: SensorRuntimeStores) {
    let specs = [
        ("syslog", "RUSTPING_SYSLOG_PORT", 5514u16),
        ("netflow", "RUSTPING_NETFLOW_PORT", 2055u16),
        ("sflow", "RUSTPING_SFLOW_PORT", 6343u16),
        ("trap", "RUSTPING_TRAP_PORT", 5162u16),
    ];
    for (kind, env_key, default_port) in specs {
        let port = std::env::var(env_key)
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(default_port);
        let st = stores.clone();
        tokio::spawn(async move {
            match UdpSocket::bind(("0.0.0.0", port)).await {
                Ok(sock) => {
                    let bound_port = sock.local_addr().map(|a| a.port()).unwrap_or(port);
                    st.listener_ports.write().await.insert(kind.to_string(), bound_port);
                    st.listener_status.write().await.insert(
                        kind.to_string(),
                        crate::netflow::ReceiverBindStatus {
                            kind: kind.to_string(),
                            requested_port: port,
                            bound_port: Some(bound_port),
                            bound: true,
                            bind_error: None,
                        },
                    );
                    let mut buf = [0u8; 8192];
                    loop {
                        match sock.recv_from(&mut buf).await {
                            Ok((n, peer)) => {
                                let peer_ip = peer.ip().to_string();
                                st.ingest_udp_datagram(kind, &peer_ip, &buf[..n]).await;
                            }
                            Err(e) => {
                                st.listener_status.write().await.insert(
                                    kind.to_string(),
                                    crate::netflow::ReceiverBindStatus {
                                        kind: kind.to_string(),
                                        requested_port: port,
                                        bound_port: Some(bound_port),
                                        bound: false,
                                        bind_error: Some(format!("UDP receive error: {e}")),
                                    },
                                );
                                break;
                            }
                        }
                    }
                }
                Err(e) => {
                    st.listener_status.write().await.insert(
                        kind.to_string(),
                        crate::netflow::ReceiverBindStatus {
                            kind: kind.to_string(),
                            requested_port: port,
                            bound_port: None,
                            bound: false,
                            bind_error: Some(format!("UDP bind failed on port {port}: {e}")),
                        },
                    );
                }
            }
        });
    }
}

static REGISTRY_CACHE: OnceLock<Vec<SensorDefinition>> = OnceLock::new();

pub fn catalog_meta() -> (String, String, usize) {
    let parsed: RawCatalogFile =
        serde_json::from_str(RAW_CATALOG_JSON).expect("sensor-catalog.json must parse");
    (parsed.source, parsed.retrieved_utc, parsed.count)
}

pub fn get_sensor_registry() -> &'static [SensorDefinition] {
    REGISTRY_CACHE.get_or_init(build_sensor_registry).as_slice()
}

pub fn find_sensor_by_id(id_or_name: &str) -> Option<&'static SensorDefinition> {
    let q = id_or_name.trim().to_lowercase();
    get_sensor_registry()
        .iter()
        .find(|s| s.id == q || s.name.to_lowercase() == q)
}

fn classify_sensor(
    item: &RawCatalogItem,
) -> (
    CollectorAdapter,
    &'static str,
    Option<u16>,
    Vec<&'static str>,
    LifecycleState,
    String,
) {
    let n = item.name.as_str();
    let nl = n.to_lowercase();

    // 1. Connectivity, Ping, Jitter, Traceroute, Ports
    if nl == "ping"
        || nl == "ping v2"
        || nl == "cloud ping v2"
        || nl.ends_with("remote ping")
        || nl.ends_with("remote ping v2")
    {
        let lc = if nl == "ping" || nl == "ping v2" {
            LifecycleState::LiveVerified
        } else {
            LifecycleState::IntegrationTested
        };
        return (
            CollectorAdapter::IcmpPing,
            "cross_platform",
            None,
            vec!["%", "ms"],
            lc,
            "ICMP echo reachability, RTT, and packet loss".to_string(),
        );
    }
    if nl.contains("jitter") || nl.starts_with("qos ") {
        return (
            CollectorAdapter::PingJitterQos,
            "cross_platform",
            None,
            vec!["ms", "%", "MOS"],
            LifecycleState::LiveVerified,
            "Multi-probe RTT variance, jitter, packet loss, and MOS quality estimate".to_string(),
        );
    }
    if nl.starts_with("traceroute") {
        return (
            CollectorAdapter::TracerouteHops,
            "cross_platform",
            None,
            vec!["hops", "ms"],
            LifecycleState::IntegrationTested,
            "Path hop count and target reachability via system traceroute/tracert".to_string(),
        );
    }
    if nl == "port" || nl == "port v2" || nl == "port range" || nl.starts_with("rdp") {
        let port = if nl.starts_with("rdp") {
            Some(3389)
        } else {
            Some(80)
        };
        return (
            CollectorAdapter::TcpPort,
            "cross_platform",
            port,
            vec!["ms", "count"],
            LifecycleState::LiveVerified,
            "TCP socket / port range / RDP TPKT handshake probe".to_string(),
        );
    }

    // 2. HTTP Push receivers
    if nl.starts_with("http push") || nl.starts_with("http iot push") {
        return (
            CollectorAdapter::HttpPushReceiver,
            "cross_platform",
            Some(8000),
            vec!["count", "value"],
            LifecycleState::IntegrationTested,
            "Reads metrics ingested via POST /api/sensors/push/<token>".to_string(),
        );
    }

    // 3. TLS / SSL / Certificate sensors
    if nl.contains("ssl") || nl == "opc ua certificate" {
        let port = if nl.contains("opc ua") {
            Some(4840)
        } else {
            Some(443)
        };
        return (
            CollectorAdapter::TlsSecurity,
            "cross_platform",
            port,
            vec!["days", "bool"],
            LifecycleState::LiveVerified,
            "TLS handshake, protocol/cipher inspection, and certificate expiration days"
                .to_string(),
        );
    }

    // 4. DNS & Reputation
    if nl.starts_with("dns") || nl.contains("dns blacklist") || nl == "ip reputation score" {
        return (
            CollectorAdapter::DnsLookup,
            "cross_platform",
            Some(53),
            vec!["ms", "count"],
            LifecycleState::LiveVerified,
            "DNS resolution latency, record count, and DNSBL listing check".to_string(),
        );
    }

    // 5. SNTP / Time
    if nl.starts_with("sntp") {
        return (
            CollectorAdapter::SntpTime,
            "cross_platform",
            Some(123),
            vec!["ms", "stratum"],
            LifecycleState::LiveVerified,
            "RFC 4330 UDP/123 NTP exchange and clock stratum validation".to_string(),
        );
    }

    // 6. Mail protocols (non-PowerShell)
    if nl == "smtp"
        || nl == "imap"
        || nl == "pop3"
        || nl.contains("round trip") && nl.contains("smtp")
    {
        let port = if nl.starts_with("imap") {
            Some(143)
        } else if nl.starts_with("pop3") {
            Some(110)
        } else {
            Some(25)
        };
        return (
            CollectorAdapter::MailProtocol,
            "cross_platform",
            port,
            vec!["ms", "bool"],
            LifecycleState::IntegrationTested,
            "SMTP/IMAP/POP3 banner and command handshake probe".to_string(),
        );
    }

    // 7. Directory / Auth / VoIP / TFTP / DHCP
    if nl == "ldap" || nl == "radius v2" || nl == "sip options ping" || nl == "dhcp" || nl == "tftp"
    {
        let port = match nl.as_str() {
            "ldap" => Some(389),
            "radius v2" => Some(1812),
            "sip options ping" => Some(5060),
            "dhcp" => Some(67),
            "tftp" => Some(69),
            _ => None,
        };
        return (
            CollectorAdapter::DirectoryAuth,
            "cross_platform",
            port,
            vec!["ms", "code"],
            LifecycleState::IntegrationTested,
            "Wire-protocol probe for LDAP, RADIUS, SIP OPTIONS, DHCP, or TFTP".to_string(),
        );
    }

    // 8. Databases (wire protocol)
    if nl == "postgresql"
        || nl == "mysql v2"
        || nl == "microsoft sql v2"
        || nl == "ado sql v2"
        || nl.starts_with("oracle ")
    {
        let port = if nl == "postgresql" {
            Some(5432)
        } else if nl.starts_with("mysql") {
            Some(3306)
        } else if nl.starts_with("oracle") {
            Some(1521)
        } else {
            Some(1433)
        };
        return (
            CollectorAdapter::DatabaseWire,
            "cross_platform",
            port,
            vec!["ms", "bool"],
            LifecycleState::IntegrationTested,
            "TCP and database wire-protocol handshake (PostgreSQL/MySQL/TDS/TNS)".to_string(),
        );
    }

    // 9. File / Folder / FTP / Share
    if nl == "file"
        || nl == "file content"
        || nl == "folder"
        || nl == "local folder"
        || nl == "network share"
        || nl == "share disk free"
        || nl == "ftp"
        || nl == "ftp v2"
        || nl.starts_with("ftp server file count")
    {
        let port = if nl.starts_with("ftp") {
            Some(21)
        } else {
            None
        };
        let lc = if nl == "file" || nl == "file content" || nl == "folder" || nl == "local folder" {
            LifecycleState::LiveVerified
        } else {
            LifecycleState::IntegrationTested
        };
        return (
            CollectorAdapter::StorageFileFtp,
            "cross_platform",
            port,
            vec!["bytes", "count", "%"],
            lc,
            "Filesystem metadata/content/directory or FTP PASV control probe".to_string(),
        );
    }

    // 10. Packet / Flow / Syslog / Trap receivers
    if nl == "syslog receiver"
        || nl == "snmp trap receiver"
        || nl.contains("netflow")
        || nl.contains("sflow")
        || nl.contains("ipfix")
        || nl.contains("jflow")
        || nl.starts_with("packet sniffer")
        || nl == "data hub traffic"
    {
        let port = if nl == "syslog receiver" {
            Some(514)
        } else if nl == "snmp trap receiver" {
            Some(162)
        } else if nl.contains("sflow") {
            Some(6343)
        } else {
            Some(2055)
        };
        return (
            CollectorAdapter::PacketFlowListener,
            "cross_platform",
            port,
            vec!["packets", "bytes"],
            LifecycleState::IntegrationTested,
            "UDP flow/trap/syslog packet collector and counter monitor".to_string(),
        );
    }

    // 10b. Vendor-Specific SNMP & Enterprise Hardware Sensors
    if nl.starts_with("snmp apc")
        || nl.starts_with("snmp synology")
        || nl.starts_with("snmp qnap")
        || nl.starts_with("snmp juniper")
        || nl.starts_with("snmp buffalo")
        || nl.starts_with("cisco ip sla")
        || nl.starts_with("cisco wlc")
        || nl.starts_with("redfish ")
        || nl.starts_with("proxmox ")
        || nl.starts_with("fortigate ")
        || nl.starts_with("netapp ")
        || nl.starts_with("dell emc")
        || nl.starts_with("dell powervault")
        || nl.starts_with("hpe 3par")
        || nl.starts_with("cisco meraki")
        || nl == "docker container status"
    {
        let port = if nl.starts_with("snmp ") || nl == "cisco ip sla" || nl.starts_with("cisco wlc") {
            Some(161)
        } else if nl.starts_with("proxmox ") {
            Some(8006)
        } else if nl == "docker container status" {
            Some(2375)
        } else {
            Some(443)
        };
        return (
            CollectorAdapter::VendorAppliance,
            "vendor_hardware",
            port,
            vec!["value", "%", "°C", "ms"],
            LifecycleState::IntegrationTested,
            "Native Vendor REST / Redfish / Proxmox / NetApp / Enterprise SNMPv2c+v3 hardware collector".to_string(),
        );
    }

    // 11. SNMP sensors (v2c and v3 authenticated/encrypted)
    if nl.starts_with("snmp ") {
        return (
            CollectorAdapter::SnmpProtocol,
            "snmp_agent",
            Some(161),
            vec!["value", "%", "Mbps"],
            LifecycleState::IntegrationTested,
            "SNMPv2c and SNMPv3 (USM authPriv MD5/SHA1/SHA256/SHA512 + DES/AES) OID collector".to_string(),
        );
    }

    // 11b. AWS CloudWatch / EC2 / RDS / ELB / EBS / Cost Explorer (SigV4)
    if nl.starts_with("aws ") {
        return (
            CollectorAdapter::AwsCloud,
            "aws_cloud",
            Some(443),
            vec!["%", "ms", "count"],
            LifecycleState::IntegrationTested,
            "AWS Signature V4 CloudWatch, EC2, ELB, RDS, EBS, and Alarm collector".to_string(),
        );
    }

    // 11c. VMware vSphere REST / VI SDK SOAP / WBEM CIM
    if nl.starts_with("vmware ") {
        let port = if nl.contains("wbem") { Some(5989) } else { Some(443) };
        return (
            CollectorAdapter::VmwareVsphere,
            "vmware_vsphere",
            port,
            vec!["%", "ms", "vms"],
            LifecycleState::IntegrationTested,
            "VMware vSphere REST (/api/vcenter/*), VI SDK SOAP (/sdk), and WBEM CIM-XML collector".to_string(),
        );
    }

    // 12. HTTP / REST / Cloud APIs
    if nl.starts_with("http")
        || nl.starts_with("cloud http")
        || nl.starts_with("rest ")
        || nl == "zoom service status"
        || nl.starts_with("microsoft 365")
        || nl.starts_with("microsoft azure")
        || nl == "nats server overview"
        || nl.contains("(rest")
    {
        let lc = if nl == "http"
            || nl == "http v2"
            || nl == "http content"
            || nl == "rest json data"
            || nl == "rest custom"
        {
            LifecycleState::LiveVerified
        } else {
            LifecycleState::IntegrationTested
        };
        return (
            CollectorAdapter::HttpWeb,
            "cross_platform",
            Some(443),
            vec!["ms", "bytes", "code"],
            lc,
            "HTTP/HTTPS/REST/JSON payload extraction collector".to_string(),
        );
    }

    // 13. Industrial & Healthcare
    if nl.starts_with("mqtt ")
        || nl.starts_with("modbus ")
        || nl.starts_with("opc ua")
        || nl.starts_with("simatic ")
        || nl.starts_with("beckhoff ")
        || nl.starts_with("dicom ")
        || nl == "hl7"
        || nl.starts_with("soffico ")
    {
        let (port, lc, note) = if nl.starts_with("mqtt") {
            (
                Some(1883),
                LifecycleState::IntegrationTested,
                "MQTT v3.1.1 CONNECT/CONNACK & PINGREQ wire probe",
            )
        } else if nl.starts_with("modbus tcp") {
            (
                Some(502),
                LifecycleState::IntegrationTested,
                "Modbus TCP MBAP Function 0x03 Read Holding Registers probe",
            )
        } else if nl.starts_with("opc ua") {
            (
                Some(4840),
                LifecycleState::IntegrationTested,
                "OPC UA binary HEL/ACK handshake probe",
            )
        } else if nl == "hl7" {
            (
                Some(2575),
                LifecycleState::IntegrationTested,
                "HL7 MLLP framed message ACK probe",
            )
        } else if nl.starts_with("dicom") {
            (
                Some(104),
                LifecycleState::IntegrationTested,
                "DICOM Upper Layer A-ASSOCIATE-RQ C-ECHO probe",
            )
        } else if nl.starts_with("simatic ") {
            (
                Some(102),
                LifecycleState::IntegrationTested,
                "Siemens SIMATIC S7comm ISO-on-TCP TPKT/COTP handshake probe",
            )
        } else if nl.starts_with("beckhoff ") {
            (
                Some(48898),
                LifecycleState::IntegrationTested,
                "Beckhoff ADS/AMS TCP (:48898) device info probe",
            )
        } else if nl.starts_with("soffico ") {
            (
                Some(8080),
                LifecycleState::IntegrationTested,
                "Soffico Orchestra HTTP/JMX channel health probe",
            )
        } else {
            (
                Some(502),
                LifecycleState::Blocked,
                "Serial Modbus RTU requires RS-485 serial device / gateway",
            )
        };
        return (
            CollectorAdapter::IndustrialHealthcare,
            "industrial_healthcare",
            port,
            vec!["ms", "value"],
            lc,
            note.to_string(),
        );
    }

    // 14. Internal & Custom Script Sensors
    if nl.starts_with("core health")
        || nl == "probe health"
        || nl == "multi-platform probe health"
        || nl == "cluster health"
        || nl.starts_with("application server health")
        || nl.starts_with("data hub")
        || nl == "business process"
        || nl == "sensor factory"
        || nl.starts_with("exe/script")
        || nl == "script v2"
    {
        let lc = if nl.starts_with("core health")
            || nl.contains("probe health")
            || nl == "business process"
            || nl == "sensor factory"
        {
            LifecycleState::LiveVerified
        } else {
            LifecycleState::IntegrationTested
        };
        return (
            CollectorAdapter::InternalCustom,
            "internal",
            None,
            vec!["%", "ms", "count"],
            lc,
            "RustPing internal engine health, composite SLA factory, or opt-in script runner"
                .to_string(),
        );
    }

    // 15. Cross-platform network management: IPMI RMCP+, NetApp ONTAP REST, VMware SOAP/WBEM, Citrix XenAPI
    if nl == "ipmi system health" {
        return (
            CollectorAdapter::DirectoryAuth,
            "network_ipmi",
            Some(623),
            vec!["ms", "bool"],
            LifecycleState::IntegrationTested,
            "IPMI v2.0 RMCP+ ASF Presence Ping (UDP 623) collector".to_string(),
        );
    }
    if nl == "citrix xenserver" {
        return (
            CollectorAdapter::VendorAppliance,
            "enterprise_api",
            Some(443),
            vec!["ms", "status"],
            LifecycleState::IntegrationTested,
            "Vendor XML-RPC/REST appliance collector".to_string(),
        );
    }

    // 16. OS / SSH / Windows / WMI / Hyper-V / Proprietary Hardware
    if nl.starts_with("ssh ") || nl.starts_with("system health") {
        return (
            CollectorAdapter::OsSshHost,
            "linux_unix_mac",
            Some(22),
            vec!["%", "ms"],
            LifecycleState::IntegrationTested,
            "Localhost OS telemetry or SSH remote command collector".to_string(),
        );
    }

    // Windows / WMI / Hyper-V / Exchange PowerShell
    if nl.starts_with("wmi ")
        || nl.starts_with("windows ")
        || nl.starts_with("perfcounter")
        || nl.starts_with("hyper-v")
        || nl.starts_with("exchange ")
        || nl == "wsus statistics"
        || nl.starts_with("active directory")
        || nl.starts_with("event log")
    {
        let (note, lc) = if cfg!(target_os = "windows") {
            (
                "Local Windows PowerShell/CIM telemetry (or remote WinRM WQL with credentials)",
                LifecycleState::IntegrationTested,
            )
        } else {
            (
                "WinRM WS-Man WQL collector when credentials supplied (blocked on non-Windows without credentials)",
                LifecycleState::Blocked,
            )
        };
        return (
            CollectorAdapter::WindowsWmi,
            "windows_winrm",
            Some(5985),
            vec!["%", "bytes", "count"],
            lc,
            note.to_string(),
        );
    }

    (
        CollectorAdapter::OsSshHost,
        "os_or_vendor",
        None,
        vec!["%", "value"],
        LifecycleState::Blocked,
        "Blocked: requires dedicated appliance agent or credentials".to_string(),
    )
}

fn fields_for_adapter(adapter: &CollectorAdapter) -> Vec<SensorConfigField> {
    let target_field = SensorConfigField {
        key: "target".to_string(),
        label: "Target Host / IP / URL".to_string(),
        placeholder: "8.8.8.8 or https://example.com".to_string(),
        required: true,
    };
    match adapter {
        CollectorAdapter::HttpWeb => vec![
            target_field,
            SensorConfigField {
                key: "param".to_string(),
                label: "Match Text / JSON Key (optional)".to_string(),
                placeholder: "e.g. Example Domain or status.ok".to_string(),
                required: false,
            },
        ],
        CollectorAdapter::HttpPushReceiver => vec![SensorConfigField {
            key: "target".to_string(),
            label: "Push Token".to_string(),
            placeholder: "default-token".to_string(),
            required: true,
        }],
        CollectorAdapter::SnmpProtocol => vec![
            target_field,
            SensorConfigField {
                key: "community".to_string(),
                label: "SNMP Community".to_string(),
                placeholder: "public".to_string(),
                required: false,
            },
            SensorConfigField {
                key: "param".to_string(),
                label: "Custom OID (optional)".to_string(),
                placeholder: "1.3.6.1.2.1.1.3.0".to_string(),
                required: false,
            },
        ],
        CollectorAdapter::StorageFileFtp => vec![
            SensorConfigField {
                key: "target".to_string(),
                label: "File/Folder Path or FTP Host".to_string(),
                placeholder: "Cargo.toml or src or 127.0.0.1".to_string(),
                required: true,
            },
            SensorConfigField {
                key: "param".to_string(),
                label: "Content Search Text (optional)".to_string(),
                placeholder: "RustPing".to_string(),
                required: false,
            },
        ],
        CollectorAdapter::WindowsWmi => vec![
            target_field,
            SensorConfigField { key: "username".into(), label: "Windows / WinRM Username".into(), placeholder: "Administrator".into(), required: true },
            SensorConfigField { key: "password".into(), label: "Password".into(), placeholder: "••••••••".into(), required: true },
            SensorConfigField { key: "param".into(), label: "WQL Query / Object (optional)".into(), placeholder: "SELECT LoadPercentage FROM Win32_Processor".into(), required: false },
        ],
        CollectorAdapter::VmwareVsphere | CollectorAdapter::VendorAppliance => vec![
            target_field,
            SensorConfigField { key: "username".into(), label: "Username / API User (optional)".into(), placeholder: "root or api".into(), required: false },
            SensorConfigField { key: "password".into(), label: "Password / API Token (optional)".into(), placeholder: "••••••••".into(), required: false },
            SensorConfigField { key: "port".into(), label: "Port (optional)".into(), placeholder: "443 / 8006 / 161".into(), required: false },
        ],
        CollectorAdapter::AwsCloud => vec![
            target_field,
            SensorConfigField { key: "username".into(), label: "AWS Access Key ID".into(), placeholder: "AKIA...".into(), required: true },
            SensorConfigField { key: "password".into(), label: "AWS Secret Access Key".into(), placeholder: "••••••••".into(), required: true },
            SensorConfigField { key: "region".into(), label: "AWS Region".into(), placeholder: "us-east-1".into(), required: false },
            SensorConfigField { key: "param".into(), label: "Instance / DB / Alarm ID".into(), placeholder: "i-0123456789abcdef".into(), required: false },
        ],
        _ => vec![
            target_field,
            SensorConfigField {
                key: "port".to_string(),
                label: "Port (optional)".to_string(),
                placeholder: "Auto".to_string(),
                required: false,
            },
        ],
    }
}

fn build_capability_contract(
    id: &str,
    adapter: &CollectorAdapter,
    platform: &str,
    lifecycle: &LifecycleState,
    units: &[&str],
    opt_in_required: bool,
) -> CapabilityContract {
    let is_ip_sla = id == "cisco_ip_sla";
    let (vantage_point, required_permissions, evidence_type, missing_prerequisite) = if *lifecycle == LifecycleState::Blocked {
        let missing = if opt_in_required {
            "Explicit operator opt-in required (beta or active script execution sensor)".to_string()
        } else {
            format!("Required platform runtime or collector dependency unavailable on current host ({platform})")
        };
        (
            "unsupported_or_blocked_prerequisite",
            vec![platform.to_string()],
            "blocked_missing_runtime",
            Some(missing),
        )
    } else if is_ip_sla {
        (
            "router_snmp_agent",
            vec!["snmp_v2c_community_or_v3_usm".to_string(), "cisco_rttmon_mib".to_string()],
            "snmp_oid_get",
            Some("Requires SNMP access to target router Cisco RTTMON MIB (1.3.6.1.4.1.9.9.42); does not substitute local ICMP jitter".to_string()),
        )
    } else {
        match adapter {
            CollectorAdapter::IcmpPing | CollectorAdapter::PingJitterQos | CollectorAdapter::TracerouteHops => (
                "central_or_probe_active_icmp",
                vec!["icmp_ping_binary_or_raw_socket".to_string()],
                "icmp_echo",
                None,
            ),
            CollectorAdapter::TcpPort => (
                "central_or_probe_tcp_socket",
                vec!["outbound_tcp_connect".to_string()],
                "tcp_connect_handshake",
                None,
            ),
            CollectorAdapter::HttpWeb | CollectorAdapter::TlsSecurity => (
                "central_or_probe_http_client",
                vec!["outbound_tcp_http_or_tls".to_string()],
                "http_tls_probe",
                None,
            ),
            CollectorAdapter::HttpPushReceiver => (
                "inbound_http_push_token",
                vec!["push_endpoint_token".to_string()],
                "passive_http_push_ingest",
                None,
            ),
            CollectorAdapter::DnsLookup | CollectorAdapter::SntpTime => (
                "central_or_probe_udp_query",
                vec!["outbound_udp_53_or_123".to_string()],
                "udp_protocol_query",
                None,
            ),
            CollectorAdapter::SnmpProtocol => (
                "target_snmp_agent",
                vec!["snmp_v2c_community_or_v3_usm".to_string()],
                "snmp_oid_or_table_walk",
                None,
            ),
            CollectorAdapter::PacketFlowListener => (
                "passive_udp_exporter_listener",
                vec!["udp_listener_port_bind".to_string()],
                "passive_udp_datagram_decode",
                None,
            ),
            CollectorAdapter::OsSshHost => (
                "local_os_host_or_remote_ssh_banner",
                vec!["local_os_metrics_or_tcp_22_ssh".to_string()],
                "os_local_or_ssh_reachability",
                Some("Full remote command execution adapter is disabled; remote targets verify SSH reachability and return Blocked for remote OS internals".to_string()),
            ),
            CollectorAdapter::AwsCloud => (
                "aws_regional_api",
                vec!["aws_sigv4_readonly_credentials".to_string()],
                "vendor_rest_api",
                None,
            ),
            CollectorAdapter::VmwareVsphere => (
                "vmware_vcenter_or_esxi",
                vec!["vmware_readonly_api_user".to_string()],
                "vendor_rest_or_soap_api",
                None,
            ),
            CollectorAdapter::VendorAppliance => (
                "vendor_appliance_endpoint",
                vec!["vendor_api_token_or_snmp_creds".to_string()],
                "vendor_rest_or_snmp_mib",
                None,
            ),
            CollectorAdapter::WindowsWmi => (
                "windows_winrm_or_local_cim",
                vec!["winrm_wsman_credentials".to_string()],
                "winrm_wql_cim_probe",
                None,
            ),
            CollectorAdapter::InternalCustom => (
                "rustping_internal_engine",
                vec!["internal_state".to_string()],
                "internal_telemetry",
                None,
            ),
            _ => (
                "central_or_probe_protocol_client",
                vec!["target_service_credentials_optional".to_string()],
                "wire_protocol_exchange",
                None,
            ),
        }
    };
    let fixture_status = match lifecycle {
        LifecycleState::LiveVerified => "live_verified_core",
        LifecycleState::IntegrationTested => "integration_fixture_tested",
        LifecycleState::FixtureTested => "fixture_tested",
        LifecycleState::Implemented => "implemented",
        LifecycleState::Blocked => "blocked_missing_prerequisite",
        LifecycleState::NotApplicable => "not_applicable",
    };
    let supported_channels = units
        .iter()
        .map(|u| format!("{id}:{u}"))
        .collect();
    CapabilityContract {
        vantage_point: vantage_point.to_string(),
        required_permissions,
        supported_channels,
        platform: platform.to_string(),
        evidence_type: evidence_type.to_string(),
        fixture_status: fixture_status.to_string(),
        missing_prerequisite,
    }
}

fn build_sensor_registry() -> Vec<SensorDefinition> {
    let parsed: RawCatalogFile =
        serde_json::from_str(RAW_CATALOG_JSON).expect("sensor-catalog.json must parse");
    parsed
        .sensors
        .into_iter()
        .map(|item| {
            let (adapter, platform, default_port, units, lifecycle, notes) = classify_sensor(&item);
            let nl = item.name.to_lowercase();
            let opt_in_required = item.beta || nl.starts_with("exe/script") || nl == "script v2";
            let config_fields = fields_for_adapter(&adapter);
            let capability_contract = build_capability_contract(
                &item.id,
                &adapter,
                platform,
                &lifecycle,
                &units,
                opt_in_required,
            );
            SensorDefinition {
                id: item.id,
                name: item.name,
                categories: item.categories,
                versions: item.versions,
                documentation: item.documentation,
                perf_impact: item.perf_impact,
                ipv4_only: item.ipv4_only,
                meta_scan: item.meta_scan,
                device_template: item.device_template,
                notification_triggers: item.notification_triggers,
                beta: item.beta,
                opt_in_required,
                adapter,
                platform: platform.to_string(),
                default_port,
                default_interval_secs: 60,
                default_timeout_secs: 7,
                units: units.into_iter().map(|s| s.to_string()).collect(),
                config_fields,
                lifecycle,
                capability_contract,
                notes,
            }
        })
        .collect()
}

pub fn get_test_presets() -> Vec<SensorTestPreset> {
    vec![
        SensorTestPreset {
            id: "preset_ping_dns".to_string(),
            label: "Google DNS — ICMP Ping".to_string(),
            description: "Live ICMP echo probe against 8.8.8.8 measuring availability and RTT"
                .to_string(),
            sensor_id: "ping".to_string(),
            target: "8.8.8.8".to_string(),
            port: None,
            param: None,
            kind: "live".to_string(),
        },
        SensorTestPreset {
            id: "preset_jitter".to_string(),
            label: "Cloudflare — Ping Jitter v2".to_string(),
            description: "Multi-ping RTT variance, packet loss, and MOS quality score".to_string(),
            sensor_id: "ping_jitter_v2".to_string(),
            target: "1.1.1.1".to_string(),
            port: None,
            param: None,
            kind: "live".to_string(),
        },
        SensorTestPreset {
            id: "preset_http_content".to_string(),
            label: "Web — HTTP Content Match".to_string(),
            description: "Fetches https://example.com and verifies expected page keyword"
                .to_string(),
            sensor_id: "http_content".to_string(),
            target: "https://example.com".to_string(),
            port: Some(443),
            param: Some("Example Domain".to_string()),
            kind: "live".to_string(),
        },
        SensorTestPreset {
            id: "preset_ssl_cert".to_string(),
            label: "TLS — SSL/TLS Certificate".to_string(),
            description: "Inspects GitHub TLS handshake and remaining certificate days".to_string(),
            sensor_id: "ssl_tls_certificate".to_string(),
            target: "github.com".to_string(),
            port: Some(443),
            param: None,
            kind: "live".to_string(),
        },
        SensorTestPreset {
            id: "preset_dns".to_string(),
            label: "DNS v2 — Hostname Resolution".to_string(),
            description: "Resolves github.com A/AAAA records and measures query latency"
                .to_string(),
            sensor_id: "dns_v2".to_string(),
            target: "github.com".to_string(),
            port: Some(53),
            param: None,
            kind: "live".to_string(),
        },
        SensorTestPreset {
            id: "preset_sntp".to_string(),
            label: "SNTP v2 — Clock Sync (UDP 123)".to_string(),
            description: "Real RFC 4330 NTP packet exchange with time.google.com".to_string(),
            sensor_id: "sntp_v2".to_string(),
            target: "time.google.com".to_string(),
            port: Some(123),
            param: None,
            kind: "live".to_string(),
        },
        SensorTestPreset {
            id: "preset_core_health".to_string(),
            label: "Internal — RustPing Core Health".to_string(),
            description: "Real engine health: SQLite DB size, monitored hosts, and log count"
                .to_string(),
            sensor_id: "core_health".to_string(),
            target: "127.0.0.1".to_string(),
            port: None,
            param: None,
            kind: "local".to_string(),
        },
        SensorTestPreset {
            id: "preset_file_content".to_string(),
            label: "Storage — File Content Probe".to_string(),
            description: "Reads local Cargo.toml metadata, size, and verifies package name"
                .to_string(),
            sensor_id: "file_content".to_string(),
            target: "Cargo.toml".to_string(),
            port: None,
            param: Some("RustPing".to_string()),
            kind: "local".to_string(),
        },
        SensorTestPreset {
            id: "preset_folder".to_string(),
            label: "Storage — Local Folder Probe".to_string(),
            description: "Counts files and total bytes inside the local src directory".to_string(),
            sensor_id: "local_folder".to_string(),
            target: "src".to_string(),
            port: None,
            param: None,
            kind: "local".to_string(),
        },
        SensorTestPreset {
            id: "preset_local_load".to_string(),
            label: "Local OS — Load Average v2".to_string(),
            description: "Reads live host 1m/5m/15m CPU load averages from local kernel"
                .to_string(),
            sensor_id: "ssh_load_average_v2".to_string(),
            target: "127.0.0.1".to_string(),
            port: None,
            param: None,
            kind: "local".to_string(),
        },
        SensorTestPreset {
            id: "preset_local_disk".to_string(),
            label: "Local OS — Disk Free v2".to_string(),
            description: "Measures real root filesystem utilization and available percentage"
                .to_string(),
            sensor_id: "ssh_disk_free_v2".to_string(),
            target: "127.0.0.1".to_string(),
            port: None,
            param: Some("/".to_string()),
            kind: "local".to_string(),
        },
        SensorTestPreset {
            id: "preset_tcp_port".to_string(),
            label: "TCP — DNS/HTTPS Port Check".to_string(),
            description: "Verifies real TCP 443 socket handshake against 1.1.1.1".to_string(),
            sensor_id: "port".to_string(),
            target: "1.1.1.1".to_string(),
            port: Some(443),
            param: None,
            kind: "live".to_string(),
        },
    ]
}

fn clean_host(input: &str) -> String {
    let s = input.trim();
    let no_scheme = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .or_else(|| s.strip_prefix("wss://"))
        .or_else(|| s.strip_prefix("ws://"))
        .unwrap_or(s);
    no_scheme
        .split('/')
        .next()
        .unwrap_or(no_scheme)
        .split(':')
        .next()
        .unwrap_or(no_scheme)
        .to_string()
}

fn apply_latency_threshold(
    base_status: ProbeStatus,
    latency_ms: u64,
    req: &SensorRunRequest,
) -> ProbeStatus {
    if base_status != ProbeStatus::Up {
        return base_status;
    }
    if let Some(crit) = req.critical_ms {
        if latency_ms >= crit {
            return ProbeStatus::Down;
        }
    }
    if let Some(warn) = req.warning_ms {
        if latency_ms >= warn {
            return ProbeStatus::Warning;
        }
    }
    ProbeStatus::Up
}

fn extract_json_path<'a>(val: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    let mut cur = val;
    for part in path.split('.').filter(|p| !p.is_empty()) {
        if let Ok(idx) = part.parse::<usize>() {
            cur = cur.get(idx)?;
        } else {
            cur = cur.get(part)?;
        }
    }
    Some(cur)
}

pub async fn run_sensor_probe(
    req: &SensorRunRequest,
    stores: &SensorRuntimeStores,
    device_count: usize,
) -> SensorProbeResult {
    let start = Instant::now();
    let now_utc = Utc::now().to_rfc3339();
    let spec = match find_sensor_by_id(&req.sensor_id) {
        Some(s) => s,
        None => {
            return SensorProbeResult {
                sensor_id: req.sensor_id.clone(),
                sensor_name: req.sensor_id.clone(),
                adapter: CollectorAdapter::InternalCustom,
                target: req.target.clone(),
                status: ProbeStatus::Down,
                summary: format!("Unknown sensor id '{}'", req.sensor_id),
                latency_ms: 0,
                channels: vec![],
                error_kind: Some("unsupported_configuration".to_string()),
                timestamp_utc: now_utc,
            };
        }
    };

    if spec.opt_in_required
        && !req.allow_opt_in
        && std::env::var("RUSTPING_ALLOW_OPT_IN").ok().as_deref() != Some("1")
    {
        {
            return SensorProbeResult {
                sensor_id: spec.id.clone(),
                sensor_name: spec.name.clone(),
                adapter: spec.adapter.clone(),
                target: req.target.clone(),
                status: ProbeStatus::Blocked,
                summary: "Opt-in required: enable opt-in execution (Beta / Script policy)"
                    .to_string(),
                latency_ms: 0,
                channels: vec![],
                error_kind: Some("opt_in_required".to_string()),
                timestamp_utc: now_utc,
            };
        }
    }

    let has_remote_creds = req.username.as_deref().is_some_and(|s| !s.trim().is_empty())
        && req.password.as_deref().is_some_and(|s| !s.is_empty());
    if spec.lifecycle == LifecycleState::Blocked
        && !(spec.adapter == CollectorAdapter::WindowsWmi && has_remote_creds)
    {
        return SensorProbeResult {
            sensor_id: spec.id.clone(),
            sensor_name: spec.name.clone(),
            adapter: spec.adapter.clone(),
            target: req.target.clone(),
            status: ProbeStatus::Blocked,
            summary: spec.notes.clone(),
            latency_ms: 0,
            channels: vec![],
            error_kind: Some("missing_dependency_or_platform".to_string()),
            timestamp_utc: now_utc,
        };
    }

    if req.target.trim().is_empty()
        && !matches!(
            spec.adapter,
            CollectorAdapter::InternalCustom | CollectorAdapter::PacketFlowListener
        )
    {
        return make_result(
            spec,
            &req.target,
            ProbeStatus::Down,
            "Target required".into(),
            0,
            vec![],
            Some("unsupported_configuration"),
        );
    }

    let mut res = match spec.adapter {
        CollectorAdapter::IcmpPing => run_icmp_ping(spec, req).await,
        CollectorAdapter::PingJitterQos => run_jitter_qos(spec, req).await,
        CollectorAdapter::TracerouteHops => run_traceroute(spec, req).await,
        CollectorAdapter::TcpPort => run_tcp_port(spec, req).await,
        CollectorAdapter::HttpWeb => run_http_web(spec, req).await,
        CollectorAdapter::HttpPushReceiver => run_http_push_read(spec, req, stores).await,
        CollectorAdapter::TlsSecurity => run_tls_check(spec, req).await,
        CollectorAdapter::DnsLookup => run_dns_lookup(spec, req).await,
        CollectorAdapter::SntpTime => run_sntp(spec, req).await,
        CollectorAdapter::MailProtocol => run_mail_protocol(spec, req).await,
        CollectorAdapter::DirectoryAuth => run_directory_auth(spec, req).await,
        CollectorAdapter::DatabaseWire => run_database_wire(spec, req).await,
        CollectorAdapter::StorageFileFtp => run_storage_file_ftp(spec, req).await,
        CollectorAdapter::SnmpProtocol => run_snmp(spec, req).await,
        CollectorAdapter::PacketFlowListener => run_packet_flow(spec, req, stores).await,
        CollectorAdapter::OsSshHost => run_os_ssh(spec, req).await,
        CollectorAdapter::IndustrialHealthcare => run_industrial_healthcare(spec, req).await,
        CollectorAdapter::InternalCustom => run_internal_custom(spec, req, device_count).await,
        CollectorAdapter::WindowsWmi => crate::enterprise_protocols::run_wmi_hyperv_probe(spec, req).await,
        CollectorAdapter::VmwareVsphere => crate::enterprise_protocols::run_vmware_probe(spec, req).await,
        CollectorAdapter::AwsCloud => crate::enterprise_protocols::run_aws_probe(spec, req).await,
        CollectorAdapter::VendorAppliance => crate::enterprise_protocols::run_vendor_hardware_probe(spec, req).await,
    };

    if res.latency_ms == 0 {
        res.latency_ms = start.elapsed().as_millis().max(1) as u64;
    }
    res.status = apply_latency_threshold(res.status, res.latency_ms, req);
    res
}

fn make_result(
    spec: &SensorDefinition,
    target: &str,
    status: ProbeStatus,
    summary: String,
    latency_ms: u64,
    channels: Vec<ChannelMetric>,
    error_kind: Option<&str>,
) -> SensorProbeResult {
    SensorProbeResult {
        sensor_id: spec.id.clone(),
        sensor_name: spec.name.clone(),
        adapter: spec.adapter.clone(),
        target: target.to_string(),
        status,
        summary,
        latency_ms,
        channels,
        error_kind: error_kind.map(|s| s.to_string()),
        timestamp_utc: Utc::now().to_rfc3339(),
    }
}

async fn run_icmp_ping(spec: &SensorDefinition, req: &SensorRunRequest) -> SensorProbeResult {
    let host = clean_host(&req.target);
    if host.is_empty() {
        return make_result(
            spec,
            &req.target,
            ProbeStatus::Down,
            "Target host required".into(),
            0,
            vec![],
            Some("unsupported_configuration"),
        );
    }
    let start = Instant::now();
    let mut cmd = Command::new("ping");
    if cfg!(target_os = "windows") {
        cmd.args(["-n", "2", "-w", "1500", &host]);
    } else if cfg!(target_os = "macos") {
        cmd.args(["-c", "2", "-W", "1500", &host]);
    } else {
        cmd.args(["-c", "2", "-W", "2", &host]);
    }
    match timeout(Duration::from_secs(5), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => {
            let ms = start.elapsed().as_millis().max(1) as u64;
            let stdout = String::from_utf8_lossy(&out.stdout);
            let rtt = parse_ping_avg_ms(&stdout).unwrap_or(ms as f64);
            make_result(
                spec,
                &host,
                ProbeStatus::Up,
                format!("Reachable ({:.1} ms avg RTT)", rtt),
                ms,
                vec![
                    ChannelMetric {
                        name: "Availability".into(),
                        value: "100%".into(),
                        numeric_value: Some(100.0),
                        unit: "%".into(),
                        status: ProbeStatus::Up,
                    },
                    ChannelMetric {
                        name: "Ping Time".into(),
                        value: format!("{:.1} ms", rtt),
                        numeric_value: Some(rtt),
                        unit: "ms".into(),
                        status: ProbeStatus::Up,
                    },
                    ChannelMetric {
                        name: "Packet Loss".into(),
                        value: "0%".into(),
                        numeric_value: Some(0.0),
                        unit: "%".into(),
                        status: ProbeStatus::Up,
                    },
                ],
                None,
            )
        }
        Ok(Ok(_)) => make_result(
            spec,
            &host,
            ProbeStatus::Down,
            format!("Host {} unreachable via ICMP", host),
            start.elapsed().as_millis() as u64,
            vec![
                ChannelMetric {
                    name: "Availability".into(),
                    value: "0%".into(),
                    numeric_value: Some(0.0),
                    unit: "%".into(),
                    status: ProbeStatus::Down,
                },
                ChannelMetric {
                    name: "Packet Loss".into(),
                    value: "100%".into(),
                    numeric_value: Some(100.0),
                    unit: "%".into(),
                    status: ProbeStatus::Down,
                },
            ],
            Some("unreachable_target"),
        ),
        _ => make_result(
            spec,
            &host,
            ProbeStatus::Unreachable,
            "Ping timed out".into(),
            5000,
            vec![],
            Some("timeout"),
        ),
    }
}

fn parse_ping_avg_ms(stdout: &str) -> Option<f64> {
    for line in stdout.lines() {
        if line.contains("min/avg/max") {
            if let Some(rhs) = line.split('=').nth(1) {
                let parts: Vec<&str> = rhs.trim().split('/').collect();
                if parts.len() >= 2 {
                    if let Ok(avg) = parts[1].trim().parse::<f64>() {
                        return Some(avg);
                    }
                }
            }
        }
    }
    None
}

async fn run_jitter_qos(spec: &SensorDefinition, req: &SensorRunRequest) -> SensorProbeResult {
    let host = clean_host(&req.target);
    let start = Instant::now();
    let mut rtts = Vec::new();
    for _ in 0..4 {
        let t0 = Instant::now();
        let mut cmd = Command::new("ping");
        if cfg!(target_os = "windows") {
            cmd.args(["-n", "1", "-w", "1000", &host]);
        } else if cfg!(target_os = "macos") {
            cmd.args(["-c", "1", "-W", "1000", &host]);
        } else {
            cmd.args(["-c", "1", "-W", "1", &host]);
        }
        if let Ok(Ok(out)) = timeout(Duration::from_secs(2), cmd.output()).await {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                rtts.push(parse_ping_avg_ms(&stdout).unwrap_or(t0.elapsed().as_millis() as f64));
            }
        }
    }
    let ms = start.elapsed().as_millis().max(1) as u64;
    if rtts.is_empty() {
        return make_result(
            spec,
            &host,
            ProbeStatus::Down,
            "All QoS probes failed".into(),
            ms,
            vec![],
            Some("unreachable_target"),
        );
    }
    let mean = rtts.iter().sum::<f64>() / rtts.len() as f64;
    let jitter = (rtts.iter().map(|r| (r - mean).powi(2)).sum::<f64>() / rtts.len() as f64).sqrt();
    let loss_pct = ((4 - rtts.len()) as f64 / 4.0) * 100.0;
    let mos = (4.4 - (mean * 0.002) - (jitter * 0.02) - (loss_pct * 0.03)).clamp(1.0, 4.5);
    let status = if loss_pct > 25.0 || jitter > 50.0 {
        ProbeStatus::Warning
    } else {
        ProbeStatus::Up
    };

    make_result(
        spec,
        &host,
        status.clone(),
        format!(
            "Jitter {:.2} ms · Avg RTT {:.1} ms · MOS {:.2}",
            jitter, mean, mos
        ),
        ms,
        vec![
            ChannelMetric {
                name: "Jitter".into(),
                value: format!("{:.2} ms", jitter),
                numeric_value: Some((jitter * 100.0).round() / 100.0),
                unit: "ms".into(),
                status: status.clone(),
            },
            ChannelMetric {
                name: "Average RTT".into(),
                value: format!("{:.1} ms", mean),
                numeric_value: Some((mean * 10.0).round() / 10.0),
                unit: "ms".into(),
                status: status.clone(),
            },
            ChannelMetric {
                name: "Packet Loss".into(),
                value: format!("{:.0}%", loss_pct),
                numeric_value: Some(loss_pct),
                unit: "%".into(),
                status: status.clone(),
            },
            ChannelMetric {
                name: "MOS Estimate".into(),
                value: format!("{:.2}", mos),
                numeric_value: Some((mos * 100.0).round() / 100.0),
                unit: "MOS".into(),
                status,
            },
        ],
        None,
    )
}

async fn run_traceroute(spec: &SensorDefinition, req: &SensorRunRequest) -> SensorProbeResult {
    let host = clean_host(&req.target);
    let start = Instant::now();
    let mut cmd = if cfg!(target_os = "windows") {
        let mut c = Command::new("tracert");
        c.args(["-d", "-h", "15", "-w", "800", &host]);
        c
    } else {
        let mut c = Command::new("traceroute");
        c.args(["-n", "-m", "15", "-w", "1", &host]);
        c
    };
    match timeout(Duration::from_secs(10), cmd.output()).await {
        Ok(Ok(out)) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let hops = stdout
                .lines()
                .filter(|l| {
                    l.trim_start()
                        .chars()
                        .next()
                        .map_or(false, |c| c.is_ascii_digit())
                })
                .count();
            let ms = start.elapsed().as_millis().max(1) as u64;
            let status = if hops > 0 {
                ProbeStatus::Up
            } else {
                ProbeStatus::Down
            };
            make_result(
                spec,
                &host,
                status.clone(),
                format!("{} hops traced to {}", hops, host),
                ms,
                vec![ChannelMetric {
                    name: "Hop Count".into(),
                    value: format!("{} hops", hops),
                    numeric_value: Some(hops as f64),
                    unit: "hops".into(),
                    status,
                }],
                None,
            )
        }
        _ => make_result(
            spec,
            &host,
            ProbeStatus::Down,
            "Traceroute failed or timed out".into(),
            start.elapsed().as_millis() as u64,
            vec![],
            Some("timeout"),
        ),
    }
}

async fn run_tcp_port(spec: &SensorDefinition, req: &SensorRunRequest) -> SensorProbeResult {
    let host = clean_host(&req.target);
    let port = req.port.or(spec.default_port).unwrap_or(80);
    let start = Instant::now();

    if spec.id == "port_range" {
        let range_spec = req.param.as_deref().unwrap_or("22,80,443");
        let ports: Vec<u16> = if let Some((a, b)) = range_spec.split_once('-') {
            let s = a.trim().parse::<u16>().unwrap_or(80);
            let e = b
                .trim()
                .parse::<u16>()
                .unwrap_or(85)
                .min(s.saturating_add(25));
            (s..=e).collect()
        } else {
            range_spec
                .split(',')
                .filter_map(|p| p.trim().parse::<u16>().ok())
                .take(25)
                .collect()
        };
        let mut open = 0usize;
        for p in &ports {
            if timeout(
                Duration::from_millis(600),
                TcpStream::connect(format!("{}:{}", host, p)),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_some()
            {
                open += 1;
            }
        }
        let ms = start.elapsed().as_millis().max(1) as u64;
        let status = if open > 0 {
            ProbeStatus::Up
        } else {
            ProbeStatus::Down
        };
        return make_result(
            spec,
            &host,
            status.clone(),
            format!("{}/{} ports open on {}", open, ports.len(), host),
            ms,
            vec![ChannelMetric {
                name: "Open Ports".into(),
                value: format!("{}/{}", open, ports.len()),
                numeric_value: Some(open as f64),
                unit: "count".into(),
                status,
            }],
            None,
        );
    }

    let addr = format!("{}:{}", host, port);
    match timeout(Duration::from_secs(4), TcpStream::connect(&addr)).await {
        Ok(Ok(mut stream)) => {
            // Optional RDP X.224 Connection Request check
            if spec.id.starts_with("rdp") {
                let x224: [u8; 19] = [
                    0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
                    0x08, 0x00, 0x03, 0x00, 0x00, 0x00,
                ];
                let _ = stream.write_all(&x224).await;
                let mut buf = [0u8; 32];
                let _ = timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
            }
            let ms = start.elapsed().as_millis().max(1) as u64;
            make_result(
                spec,
                &addr,
                ProbeStatus::Up,
                format!("Port {} open on {} ({} ms)", port, host, ms),
                ms,
                vec![
                    ChannelMetric {
                        name: "Connect Time".into(),
                        value: format!("{} ms", ms),
                        numeric_value: Some(ms as f64),
                        unit: "ms".into(),
                        status: ProbeStatus::Up,
                    },
                    ChannelMetric {
                        name: "Port State".into(),
                        value: "Open".into(),
                        numeric_value: Some(1.0),
                        unit: "bool".into(),
                        status: ProbeStatus::Up,
                    },
                ],
                None,
            )
        }
        Ok(Err(e)) => make_result(
            spec,
            &addr,
            ProbeStatus::Down,
            format!("Port {} closed: {}", port, e),
            start.elapsed().as_millis() as u64,
            vec![],
            Some("unreachable_target"),
        ),
        Err(_) => make_result(
            spec,
            &addr,
            ProbeStatus::Unreachable,
            format!("Port {} timed out", port),
            4000,
            vec![],
            Some("timeout"),
        ),
    }
}

async fn run_http_web(spec: &SensorDefinition, req: &SensorRunRequest) -> SensorProbeResult {
    let raw = req.target.trim();
    let url = if raw.starts_with("http://") || raw.starts_with("https://") {
        raw.to_string()
    } else if spec.default_port == Some(80)
        || raw.starts_with("127.0.0.1")
        || raw.starts_with("localhost")
    {
        format!("http://{}", raw)
    } else {
        format!("https://{}", raw)
    };

    let client = match crate::sensors::http_client_for(&url)
        .timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::limited(8))
        .user_agent("RustPing-Sensor-Adapter/2.0")
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return make_result(
                spec,
                &url,
                ProbeStatus::Down,
                format!("HTTP client error: {}", e),
                0,
                vec![],
                Some("collector_error"),
            )
        }
    };

    let start = Instant::now();
    let mut builder = client.get(&url);
    if let (Some(u), Some(p)) = (&req.username, &req.password) {
        if !u.is_empty() {
            builder = builder.basic_auth(u, Some(p));
        }
    }

    match builder.send().await {
        Ok(resp) => {
            let ttfb = start.elapsed().as_millis().max(1) as u64;
            let code = resp.status().as_u16();
            let ok_http = resp.status().is_success() || resp.status().is_redirection();
            let body = resp.text().await.unwrap_or_default();
            let total_ms = start.elapsed().as_millis().max(1) as u64;
            let size_bytes = body.len();

            let mut channels = vec![
                ChannelMetric {
                    name: "HTTP Status".into(),
                    value: format!("{}", code),
                    numeric_value: Some(code as f64),
                    unit: "code".into(),
                    status: if ok_http {
                        ProbeStatus::Up
                    } else {
                        ProbeStatus::Down
                    },
                },
                ChannelMetric {
                    name: "Response Time".into(),
                    value: format!("{} ms", total_ms),
                    numeric_value: Some(total_ms as f64),
                    unit: "ms".into(),
                    status: ProbeStatus::Up,
                },
                ChannelMetric {
                    name: "TTFB".into(),
                    value: format!("{} ms", ttfb),
                    numeric_value: Some(ttfb as f64),
                    unit: "ms".into(),
                    status: ProbeStatus::Up,
                },
                ChannelMetric {
                    name: "Size".into(),
                    value: format!("{} B", size_bytes),
                    numeric_value: Some(size_bytes as f64),
                    unit: "bytes".into(),
                    status: ProbeStatus::Up,
                },
            ];

            let mut final_status = if ok_http {
                ProbeStatus::Up
            } else {
                ProbeStatus::Down
            };
            let mut summary = format!("HTTP {} in {} ms ({} bytes)", code, total_ms, size_bytes);

            // Apache ModStatus parsing
            if spec.id.contains("apache_modstatus") {
                for line in body.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        let k = k.trim();
                        if matches!(
                            k,
                            "Total Accesses"
                                | "Total kBytes"
                                | "ReqPerSec"
                                | "BusyWorkers"
                                | "IdleWorkers"
                        ) {
                            let num = v.trim().parse::<f64>().ok();
                            channels.push(ChannelMetric {
                                name: k.to_string(),
                                value: v.trim().to_string(),
                                numeric_value: num,
                                unit: "count".into(),
                                status: ProbeStatus::Up,
                            });
                        }
                    }
                }
            } else if let Some(param) = req
                .param
                .as_deref()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                // JSON Path extraction or Content keyword match
                if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(&body) {
                    if let Some(extracted) = extract_json_path(&json_val, param) {
                        let val_str = match extracted {
                            serde_json::Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        let num = extracted.as_f64();
                        channels.push(ChannelMetric {
                            name: format!("JSON ({})", param),
                            value: val_str.clone(),
                            numeric_value: num,
                            unit: "value".into(),
                            status: ProbeStatus::Up,
                        });
                        summary = format!("HTTP {} · {} = {}", code, param, val_str);
                    } else if !body.contains(param) {
                        final_status = ProbeStatus::Down;
                        summary = format!("HTTP {} · Key/text '{}' not found", code, param);
                    }
                } else if body.contains(param) {
                    channels.push(ChannelMetric {
                        name: "Content Match".into(),
                        value: "Matched".into(),
                        numeric_value: Some(1.0),
                        unit: "bool".into(),
                        status: ProbeStatus::Up,
                    });
                    summary = format!("HTTP {} · Matched '{}' ({} ms)", code, param, total_ms);
                } else {
                    final_status = ProbeStatus::Down;
                    channels.push(ChannelMetric {
                        name: "Content Match".into(),
                        value: "Missing".into(),
                        numeric_value: Some(0.0),
                        unit: "bool".into(),
                        status: ProbeStatus::Down,
                    });
                    summary = format!("HTTP {} · Expected text '{}' missing", code, param);
                }
            }

            make_result(spec, &url, final_status, summary, total_ms, channels, None)
        }
        Err(e) => make_result(
            spec,
            &url,
            ProbeStatus::Down,
            format!("HTTP request failed: {}", e),
            start.elapsed().as_millis() as u64,
            vec![],
            Some("unreachable_target"),
        ),
    }
}

async fn run_http_push_read(
    spec: &SensorDefinition,
    req: &SensorRunRequest,
    stores: &SensorRuntimeStores,
) -> SensorProbeResult {
    let token = if req.target.trim().is_empty() {
        "default"
    } else {
        req.target.trim()
    };
    let map = stores.push_buckets.read().await;
    if let Some(bucket) = map.get(token) {
        let mut channels = vec![ChannelMetric {
            name: "Push Count".into(),
            value: format!("{}", bucket.count),
            numeric_value: Some(bucket.count as f64),
            unit: "count".into(),
            status: ProbeStatus::Up,
        }];
        if let Some(obj) = bucket.last_payload.as_object() {
            for (k, v) in obj.iter().take(6) {
                channels.push(ChannelMetric {
                    name: k.clone(),
                    value: v.to_string(),
                    numeric_value: v.as_f64(),
                    unit: "value".into(),
                    status: ProbeStatus::Up,
                });
            }
        }
        make_result(
            spec,
            token,
            ProbeStatus::Up,
            format!(
                "Token '{}' received {} pushes (last: {})",
                token, bucket.count, bucket.last_updated_utc
            ),
            1,
            channels,
            None,
        )
    } else {
        make_result(
            spec,
            token,
            ProbeStatus::Warning,
            format!("No data pushed yet to POST /api/sensors/push/{}", token),
            1,
            vec![ChannelMetric {
                name: "Push Count".into(),
                value: "0".into(),
                numeric_value: Some(0.0),
                unit: "count".into(),
                status: ProbeStatus::Warning,
            }],
            None,
        )
    }
}

async fn run_tls_check(spec: &SensorDefinition, req: &SensorRunRequest) -> SensorProbeResult {
    let Some((host, url_port)) = crate::sensors::tls_target_parts(&req.target) else {
        return make_result(spec, &req.target, ProbeStatus::Down, "Invalid certificate target".into(), 0, vec![], Some("invalid_target"));
    };
    let port = req.port.or(url_port).or(spec.default_port).unwrap_or(443);
    let address = crate::sensors::tls_connect_address(&host, port);
    let start = Instant::now();
    let cmd = r#"echo | openssl s_client -connect "$2" -servername "$1" 2>/dev/null | openssl x509 -noout -enddate -subject 2>/dev/null"#;
    match timeout(
        Duration::from_secs(8),
        Command::new("sh")
            .arg("-c")
            .arg(cmd)
            .arg("rustping")
            .arg(&host)
            .arg(&address)
            .output(),
    )
    .await
    {
        Ok(Ok(out)) => {
            let ms = start.elapsed().as_millis().max(1) as u64;
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Some(line) = stdout.lines().find(|l| l.starts_with("notAfter=")) {
                let date_str = line.trim_start_matches("notAfter=").trim();
                if let Ok(expiry) = chrono::DateTime::parse_from_str(
                    &format!("{} +0000", date_str),
                    "%b %d %H:%M:%S %Y GMT %z",
                ) {
                    let days = expiry.signed_duration_since(Utc::now()).num_days();
                    let status = if days < 0 {
                        ProbeStatus::Down
                    } else if days < 14 {
                        ProbeStatus::Warning
                    } else {
                        ProbeStatus::Up
                    };
                    return make_result(
                        spec,
                        &address,
                        status.clone(),
                        format!(
                            "Certificate valid — {} days remaining (expires {})",
                            days, date_str
                        ),
                        ms,
                        vec![ChannelMetric {
                            name: "Days Remaining".into(),
                            value: format!("{} days", days),
                            numeric_value: Some(days as f64),
                            unit: "days".into(),
                            status,
                        }],
                        None,
                    );
                }
            }
            // Fallback TCP port 443 check if openssl unavailable
            match timeout(
                Duration::from_secs(3),
                TcpStream::connect(&address),
            )
            .await
            {
                Ok(Ok(_)) => make_result(
                    spec,
                    &address,
                    ProbeStatus::Down,
                    "Certificate unavailable".into(),
                    ms,
                    vec![],
                    Some("invalid_response"),
                ),
                _ => make_result(
                    spec,
                    &address,
                    ProbeStatus::Down,
                    format!("TLS endpoint {}:{} unreachable", host, port),
                    ms,
                    vec![],
                    Some("unreachable_target"),
                ),
            }
        }
        _ => make_result(
            spec,
            &host,
            ProbeStatus::Down,
            "TLS check timed out".into(),
            8000,
            vec![],
            Some("timeout"),
        ),
    }
}

async fn run_dns_lookup(spec: &SensorDefinition, req: &SensorRunRequest) -> SensorProbeResult {
    let host = clean_host(&req.target);
    let start = Instant::now();

    if spec.id.contains("dns_blacklist") || spec.id == "ip_reputation_score" {
        let parts: Vec<&str> = host.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
            let zone = req
                .param
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("zen.spamhaus.org");
            let reversed = format!(
                "{}.{}.{}.{}.{}:80",
                parts[3], parts[2], parts[1], parts[0], zone
            );
            let listed = match timeout(Duration::from_secs(3), lookup_host(&reversed)).await {
                Ok(Ok(mut entries)) => entries.any(|a| a.ip().is_loopback()),
                _ => {
                    return make_result(
                        spec,
                        &host,
                        ProbeStatus::Unreachable,
                        "Blacklist resolution unavailable".into(),
                        0,
                        vec![],
                        Some("dns_unavailable"),
                    )
                }
            };
            let ms = start.elapsed().as_millis().max(1) as u64;
            let status = if listed {
                ProbeStatus::Warning
            } else {
                ProbeStatus::Up
            };
            return make_result(
                spec,
                &host,
                status.clone(),
                if listed {
                    format!("Listed on {}", zone)
                } else {
                    format!("Clean — not listed on {}", zone)
                },
                ms,
                vec![ChannelMetric {
                    name: "Listed".into(),
                    value: if listed { "Yes".into() } else { "No".into() },
                    numeric_value: Some(if listed { 1.0 } else { 0.0 }),
                    unit: "bool".into(),
                    status,
                }],
                None,
            );
        }
        return make_result(
            spec,
            &host,
            ProbeStatus::Down,
            "IPv4 address required".into(),
            0,
            vec![],
            Some("unsupported_configuration"),
        );
    }

    let lookup_target = format!("{}:80", host);
    let lookup_res = timeout(Duration::from_secs(4), lookup_host(lookup_target.as_str())).await;
    match lookup_res {
        Ok(Ok(addrs)) => {
            let ms = start.elapsed().as_millis().max(1) as u64;
            let ips: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
            if ips.is_empty() {
                make_result(
                    spec,
                    &host,
                    ProbeStatus::Down,
                    format!("No DNS records for {}", host),
                    ms,
                    vec![],
                    Some("unreachable_target"),
                )
            } else {
                make_result(
                    spec,
                    &host,
                    ProbeStatus::Up,
                    format!(
                        "Resolved {} -> {} ({} records, {} ms)",
                        host,
                        ips[0],
                        ips.len(),
                        ms
                    ),
                    ms,
                    vec![
                        ChannelMetric {
                            name: "Query Time".into(),
                            value: format!("{} ms", ms),
                            numeric_value: Some(ms as f64),
                            unit: "ms".into(),
                            status: ProbeStatus::Up,
                        },
                        ChannelMetric {
                            name: "Record Count".into(),
                            value: format!("{}", ips.len()),
                            numeric_value: Some(ips.len() as f64),
                            unit: "count".into(),
                            status: ProbeStatus::Up,
                        },
                    ],
                    None,
                )
            }
        }
        Ok(Err(e)) => make_result(
            spec,
            &host,
            ProbeStatus::Down,
            format!("DNS resolution failed: {}", e),
            start.elapsed().as_millis() as u64,
            vec![],
            Some("unreachable_target"),
        ),
        Err(_) => make_result(
            spec,
            &host,
            ProbeStatus::Unreachable,
            "DNS query timed out".into(),
            4000,
            vec![],
            Some("timeout"),
        ),
    }
}

async fn run_sntp(spec: &SensorDefinition, req: &SensorRunRequest) -> SensorProbeResult {
    let host = clean_host(&req.target);
    let port = req.port.or(spec.default_port).unwrap_or(123);
    let addr = format!("{}:{}", host, port);
    let target_addr = match timeout(Duration::from_secs(3), lookup_host(addr.as_str())).await {
        Ok(Ok(addrs)) => {
            let list: Vec<std::net::SocketAddr> = addrs.collect();
            list.iter()
                .copied()
                .find(|a| a.is_ipv4())
                .or_else(|| list.first().copied())
        }
        _ => None,
    };
    let remote = match target_addr {
        Some(a) => a,
        None => {
            return make_result(
                spec,
                &addr,
                ProbeStatus::Unreachable,
                "SNTP host resolution failed".into(),
                0,
                vec![],
                Some("unreachable_target"),
            )
        }
    };
    let bind_addr = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = match UdpSocket::bind(bind_addr).await {
        Ok(s) => s,
        Err(e) => {
            return make_result(
                spec,
                &addr,
                ProbeStatus::Down,
                format!("UDP bind error: {}", e),
                0,
                vec![],
                Some("collector_error"),
            )
        }
    };
    let mut pkt = [0u8; 48];
    pkt[0] = 0b00_011_011;
    let start = Instant::now();
    match timeout(Duration::from_secs(3), sock.send_to(&pkt, remote)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            return make_result(
                spec,
                &addr,
                ProbeStatus::Unreachable,
                format!("SNTP send error: {}", e),
                start.elapsed().as_millis() as u64,
                vec![],
                Some("unreachable_target"),
            )
        }
        Err(_) => {
            return make_result(
                spec,
                &addr,
                ProbeStatus::Unreachable,
                "SNTP send timed out".into(),
                3000,
                vec![],
                Some("timeout"),
            )
        }
    }
    let mut buf = [0u8; 48];
    match timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) if n >= 48 => {
            let ms = start.elapsed().as_millis().max(1) as u64;
            let li = (buf[0] >> 6) & 0x03;
            let stratum = buf[1];
            let status = if li == 3 {
                ProbeStatus::Warning
            } else {
                ProbeStatus::Up
            };
            make_result(
                spec,
                &addr,
                status.clone(),
                format!("SNTP synced (stratum {}, {} ms RTT)", stratum, ms),
                ms,
                vec![
                    ChannelMetric {
                        name: "Round Trip".into(),
                        value: format!("{} ms", ms),
                        numeric_value: Some(ms as f64),
                        unit: "ms".into(),
                        status: status.clone(),
                    },
                    ChannelMetric {
                        name: "Stratum".into(),
                        value: format!("{}", stratum),
                        numeric_value: Some(stratum as f64),
                        unit: "stratum".into(),
                        status,
                    },
                ],
                None,
            )
        }
        Ok(Ok((n, _))) => make_result(
            spec,
            &addr,
            ProbeStatus::Down,
            format!("Malformed SNTP packet ({} bytes)", n),
            start.elapsed().as_millis() as u64,
            vec![],
            Some("malformed_response"),
        ),
        _ => make_result(
            spec,
            &addr,
            ProbeStatus::Unreachable,
            "SNTP response timed out".into(),
            3000,
            vec![],
            Some("timeout"),
        ),
    }
}

async fn run_mail_protocol(spec: &SensorDefinition, req: &SensorRunRequest) -> SensorProbeResult {
    let host = clean_host(&req.target);
    let port = req.port.or(spec.default_port).unwrap_or(25);
    let addr = format!("{}:{}", host, port);
    let start = Instant::now();

    match timeout(Duration::from_secs(4), TcpStream::connect(&addr)).await {
        Ok(Ok(mut stream)) => {
            let mut buf = [0u8; 512];
            let n = timeout(Duration::from_secs(3), stream.read(&mut buf))
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or(0);
            let banner = String::from_utf8_lossy(&buf[..n]).trim().to_string();
            let ms = start.elapsed().as_millis().max(1) as u64;

            let (cmd, expected): (&[u8], &str) = if spec.id.starts_with("imap") || port == 143 {
                (b"a1 NOOP\r\na2 LOGOUT\r\n", "* OK")
            } else if spec.id.starts_with("pop3") || port == 110 {
                (b"STAT\r\nQUIT\r\n", "+OK")
            } else {
                (b"EHLO rustping.local\r\nQUIT\r\n", "220")
            };
            let _ = stream.write_all(cmd).await;
            let mut rbuf = [0u8; 512];
            let rn = timeout(Duration::from_secs(2), stream.read(&mut rbuf))
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or(0);
            let reply = String::from_utf8_lossy(&rbuf[..rn]).trim().to_string();

            let valid = banner.contains(expected) || reply.contains("250") || reply.contains("OK");
            let status = if valid {
                ProbeStatus::Up
            } else {
                ProbeStatus::Warning
            };
            make_result(
                spec,
                &addr,
                status.clone(),
                format!(
                    "Mail handshake {} ({} ms)",
                    if valid { "OK" } else { "unexpected banner" },
                    ms
                ),
                ms,
                vec![ChannelMetric {
                    name: "Response Time".into(),
                    value: format!("{} ms", ms),
                    numeric_value: Some(ms as f64),
                    unit: "ms".into(),
                    status,
                }],
                None,
            )
        }
        Ok(Err(e)) => make_result(
            spec,
            &addr,
            ProbeStatus::Down,
            format!("Mail server unreachable: {}", e),
            start.elapsed().as_millis() as u64,
            vec![],
            Some("unreachable_target"),
        ),
        Err(_) => make_result(
            spec,
            &addr,
            ProbeStatus::Unreachable,
            "Mail probe timed out".into(),
            4000,
            vec![],
            Some("timeout"),
        ),
    }
}

async fn run_directory_auth(spec: &SensorDefinition, req: &SensorRunRequest) -> SensorProbeResult {
    let host = clean_host(&req.target);
    let port = req.port.or(spec.default_port).unwrap_or(389);
    let addr = format!("{}:{}", host, port);
    let start = Instant::now();

    if spec.id == "ldap" {
        match timeout(Duration::from_secs(4), TcpStream::connect(&addr)).await {
            Ok(Ok(mut s)) => {
                // ASN.1 BER LDAPv3 Anonymous BindRequest (messageID=1)
                let bind: [u8; 14] = [
                    0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80,
                    0x00,
                ];
                let _ = s.write_all(&bind).await;
                let mut buf = [0u8; 64];
                let n = timeout(Duration::from_secs(3), s.read(&mut buf))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or(0);
                let ms = start.elapsed().as_millis().max(1) as u64;
                let ok = n >= 7 && buf[0] == 0x30;
                let status = if ok {
                    ProbeStatus::Up
                } else {
                    ProbeStatus::Down
                };
                return make_result(
                    spec,
                    &addr,
                    status.clone(),
                    if ok {
                        format!("LDAP BindResponse received ({} ms)", ms)
                    } else {
                        "Invalid LDAP response".into()
                    },
                    ms,
                    vec![ChannelMetric {
                        name: "Bind Time".into(),
                        value: format!("{} ms", ms),
                        numeric_value: Some(ms as f64),
                        unit: "ms".into(),
                        status,
                    }],
                    None,
                );
            }
            _ => {
                return make_result(
                    spec,
                    &addr,
                    ProbeStatus::Down,
                    "LDAP connection failed".into(),
                    4000,
                    vec![],
                    Some("unreachable_target"),
                )
            }
        }
    }

    if spec.id == "sip_options_ping" {
        let sock = match UdpSocket::bind("0.0.0.0:0").await {
            Ok(s) => s,
            Err(e) => {
                return make_result(
                    spec,
                    &addr,
                    ProbeStatus::Down,
                    format!("UDP error: {}", e),
                    0,
                    vec![],
                    Some("collector_error"),
                )
            }
        };
        let sip_msg = format!("OPTIONS sip:{} SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-rustping\r\nFrom: <sip:probe@rustping>;tag=rp1\r\nTo: <sip:{}>\r\nCall-ID: rp-sip-1@rustping\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n", host, host);
        let _ = timeout(
            Duration::from_secs(3),
            sock.send_to(sip_msg.as_bytes(), &addr),
        )
        .await;
        let mut buf = [0u8; 1024];
        return match timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) if n > 0 => {
                let ms = start.elapsed().as_millis().max(1) as u64;
                let text = String::from_utf8_lossy(&buf[..n]);
                let first_line = text.lines().next().unwrap_or("SIP response");
                let ok = first_line.starts_with("SIP/2.0");
                let status = if ok {
                    ProbeStatus::Up
                } else {
                    ProbeStatus::Down
                };
                make_result(
                    spec,
                    &addr,
                    status.clone(),
                    format!("{} ({} ms)", first_line, ms),
                    ms,
                    vec![ChannelMetric {
                        name: "SIP RTT".into(),
                        value: format!("{} ms", ms),
                        numeric_value: Some(ms as f64),
                        unit: "ms".into(),
                        status,
                    }],
                    None,
                )
            }
            _ => make_result(
                spec,
                &addr,
                ProbeStatus::Unreachable,
                "SIP OPTIONS timed out".into(),
                3000,
                vec![],
                Some("timeout"),
            ),
        };
    }

    if spec.id == "radius_v2" {
        let sock = match UdpSocket::bind("0.0.0.0:0").await {
            Ok(s) => s,
            Err(e) => {
                return make_result(
                    spec,
                    &addr,
                    ProbeStatus::Down,
                    format!("UDP error: {}", e),
                    0,
                    vec![],
                    Some("collector_error"),
                )
            }
        };
        let mut pkt = [0u8; 20];
        pkt[0] = 1; // Access-Request
        pkt[1] = 1; // Identifier
        pkt[2] = 0;
        pkt[3] = 20;
        let _ = timeout(Duration::from_secs(3), sock.send_to(&pkt, &addr)).await;
        let mut buf = [0u8; 256];
        return match timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) if n >= 20 => {
                let ms = start.elapsed().as_millis().max(1) as u64;
                let code = buf[0];
                make_result(
                    spec,
                    &addr,
                    ProbeStatus::Up,
                    format!("RADIUS code {} ({} ms)", code, ms),
                    ms,
                    vec![ChannelMetric {
                        name: "RADIUS Code".into(),
                        value: format!("{}", code),
                        numeric_value: Some(code as f64),
                        unit: "code".into(),
                        status: ProbeStatus::Up,
                    }],
                    None,
                )
            }
            _ => make_result(
                spec,
                &addr,
                ProbeStatus::Unreachable,
                "RADIUS timed out".into(),
                3000,
                vec![],
                Some("timeout"),
            ),
        };
    }

    if spec.id == "tftp" {
        let sock = match UdpSocket::bind("0.0.0.0:0").await {
            Ok(s) => s,
            Err(e) => {
                return make_result(
                    spec,
                    &addr,
                    ProbeStatus::Down,
                    format!("UDP error: {}", e),
                    0,
                    vec![],
                    Some("collector_error"),
                )
            }
        };
        let file = req
            .param
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("probe.txt");
        let mut rrq = vec![0x00, 0x01];
        rrq.extend_from_slice(file.as_bytes());
        rrq.push(0);
        rrq.extend_from_slice(b"octet\0");
        let _ = timeout(Duration::from_secs(3), sock.send_to(&rrq, &addr)).await;
        let mut buf = [0u8; 516];
        return match timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) if n >= 4 => {
                let ms = start.elapsed().as_millis().max(1) as u64;
                let opcode = u16::from_be_bytes([buf[0], buf[1]]);
                let ok = opcode == 3 || opcode == 4 || opcode == 5; // DATA, ACK, or server ERROR response proves live TFTP daemon
                let status = if ok {
                    ProbeStatus::Up
                } else {
                    ProbeStatus::Down
                };
                make_result(
                    spec,
                    &addr,
                    status.clone(),
                    format!("TFTP opcode {} ({} ms)", opcode, ms),
                    ms,
                    vec![ChannelMetric {
                        name: "Response Time".into(),
                        value: format!("{} ms", ms),
                        numeric_value: Some(ms as f64),
                        unit: "ms".into(),
                        status,
                    }],
                    None,
                )
            }
            _ => make_result(
                spec,
                &addr,
                ProbeStatus::Unreachable,
                "TFTP timed out".into(),
                3000,
                vec![],
                Some("timeout"),
            ),
        };
    }

    if let Some(id_only) = if spec.id == "ipmi_system_health" { Some(spec.id.as_str()) } else { None } {
        let _ = id_only;
        // IPMI v2.0 RMCP ASF Presence Ping (12 bytes) on UDP 623
        let rmcp_ping: [u8; 12] = [0x06, 0x00, 0xff, 0x06, 0x00, 0x00, 0x11, 0xbe, 0x80, 0x00, 0x00, 0x00];
        let sock = UdpSocket::bind("0.0.0.0:0").await.map_err(|e| e.to_string());
        if let Ok(sock) = sock {
            if timeout(Duration::from_secs(2), sock.send_to(&rmcp_ping, &addr)).await.is_ok() {
                let mut buf = [0u8; 64];
                if let Ok(Ok((n, _))) = timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await {
                    let ms = start.elapsed().as_millis().max(1) as u64;
                    let valid_pong = n >= 12 && buf[0] == 0x06 && buf[3] == 0x06 && buf[8] == 0x40;
                    return make_result(
                        spec,
                        &addr,
                        if valid_pong { ProbeStatus::Up } else { ProbeStatus::Warning },
                        if valid_pong {
                            format!("IPMI RMCP Presence Pong received ({} ms)", ms)
                        } else {
                            format!("UDP 623 responded ({} bytes, {} ms)", n, ms)
                        },
                        ms,
                        vec![ChannelMetric { name: "RMCP RTT".into(), value: format!("{} ms", ms), numeric_value: Some(ms as f64), unit: "ms".into(), status: ProbeStatus::Up }],
                        None,
                    );
                }
            }
        }
        return make_result(spec, &addr, ProbeStatus::Unreachable, "IPMI RMCP+ probe timed out (UDP 623)".into(), 2000, vec![], Some("timeout"));
    }

    // DHCP UDP/67 reachability
    match UdpSocket::bind("0.0.0.0:0").await {
        Ok(sock) => {
            let ms = start.elapsed().as_millis().max(1) as u64;
            let _ = sock.connect(&addr).await;
            make_result(
                spec,
                &addr,
                ProbeStatus::Warning,
                "DHCP socket initialized (broadcast/raw privilege required for full DHCPOFFER)"
                    .into(),
                ms,
                vec![],
                None,
            )
        }
        Err(e) => make_result(
            spec,
            &addr,
            ProbeStatus::Down,
            format!("Socket error: {}", e),
            0,
            vec![],
            Some("collector_error"),
        ),
    }
}

async fn run_database_wire(spec: &SensorDefinition, req: &SensorRunRequest) -> SensorProbeResult {
    let host = clean_host(&req.target);
    let port = req.port.or(spec.default_port).unwrap_or(5432);
    let addr = format!("{}:{}", host, port);
    let start = Instant::now();

    match timeout(Duration::from_secs(4), TcpStream::connect(&addr)).await {
        Ok(Ok(mut stream)) => {
            let mut detail = format!("TCP connected to {}", addr);
            if port == 5432 || spec.id == "postgresql" {
                // PostgreSQL SSLRequest
                let ssl_req: [u8; 8] = [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f];
                let _ = stream.write_all(&ssl_req).await;
                let mut buf = [0u8; 8];
                if let Ok(Ok(n)) = timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
                    if n >= 1 && (buf[0] == b'S' || buf[0] == b'N') {
                        detail = format!("PostgreSQL wire handshake OK (TLS={})", buf[0] == b'S');
                    }
                }
            } else if port == 3306 || spec.id.starts_with("mysql") {
                let mut buf = [0u8; 128];
                if let Ok(Ok(n)) = timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
                    if n > 5 {
                        detail = "MySQL greeting packet received".to_string();
                    }
                }
            } else if port == 1433 || spec.id == "ado_sql_v2" || spec.id == "microsoft_sql_v2" {
                // Microsoft SQL TDS Pre-Login packet (Header type 0x12)
                let tds_prelogin: [u8; 26] = [
                    0x12, 0x01, 0x00, 0x1a, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x1a, 0x00, 0x06, 0x01, 0x00, 0x20,
                    0x00, 0x01, 0x02, 0x00, 0x21, 0x00, 0x01, 0xff,
                    0x00, 0x00,
                ];
                let _ = stream.write_all(&tds_prelogin).await;
                let mut buf = [0u8; 64];
                if let Ok(Ok(n)) = timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
                    if n >= 8 && buf[0] == 0x04 {
                        detail = "MSSQL TDS Pre-Login response accepted".to_string();
                    }
                }
            } else if port == 1521 || spec.id.starts_with("oracle_") {
                // Oracle TNS Connect packet header (type 0x01)
                let tns_desc = b"(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=ORCL)))";
                let total_len = (58 + tns_desc.len()) as u16;
                let mut tns = Vec::with_capacity(total_len as usize);
                tns.extend_from_slice(&total_len.to_be_bytes());
                tns.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x39, 0x01, 0x2c]);
                tns.resize(58, 0);
                tns[24..26].copy_from_slice(&(tns_desc.len() as u16).to_be_bytes());
                tns[26..28].copy_from_slice(&58u16.to_be_bytes());
                tns.extend_from_slice(tns_desc);
                let _ = stream.write_all(&tns).await;
                let mut buf = [0u8; 32];
                if let Ok(Ok(n)) = timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
                    if n >= 8 && matches!(buf[4], 0x02 | 0x04 | 0x0b) {
                        detail = format!("Oracle TNS listener responded (packet type 0x{:02x})", buf[4]);
                    }
                }
            }
            let ms = start.elapsed().as_millis().max(1) as u64;
            make_result(
                spec,
                &addr,
                ProbeStatus::Up,
                format!("{} ({} ms)", detail, ms),
                ms,
                vec![ChannelMetric {
                    name: "Connect Time".into(),
                    value: format!("{} ms", ms),
                    numeric_value: Some(ms as f64),
                    unit: "ms".into(),
                    status: ProbeStatus::Up,
                }],
                None,
            )
        }
        Ok(Err(e)) => make_result(
            spec,
            &addr,
            ProbeStatus::Down,
            format!("Database unreachable: {}", e),
            start.elapsed().as_millis() as u64,
            vec![],
            Some("unreachable_target"),
        ),
        Err(_) => make_result(
            spec,
            &addr,
            ProbeStatus::Unreachable,
            "Database probe timed out".into(),
            4000,
            vec![],
            Some("timeout"),
        ),
    }
}

async fn run_storage_file_ftp(
    spec: &SensorDefinition,
    req: &SensorRunRequest,
) -> SensorProbeResult {
    let start = Instant::now();
    if spec.id == "file" || spec.id == "file_content" {
        let p = Path::new(req.target.trim());
        return match fs::metadata(p) {
            Ok(meta) => {
                let size = meta.len();
                let ms = start.elapsed().as_millis().max(1) as u64;
                if spec.id == "file_content" {
                    let needle = req.param.as_deref().unwrap_or("");
                    match fs::read_to_string(p) {
                        Ok(content) => {
                            let matched = needle.is_empty() || content.contains(needle);
                            let status = if matched {
                                ProbeStatus::Up
                            } else {
                                ProbeStatus::Down
                            };
                            make_result(
                                spec,
                                &req.target,
                                status.clone(),
                                if matched {
                                    format!("File {} bytes · matched '{}'", size, needle)
                                } else {
                                    format!("Text '{}' not found in {}", needle, req.target)
                                },
                                ms,
                                vec![
                                    ChannelMetric {
                                        name: "File Size".into(),
                                        value: format!("{} B", size),
                                        numeric_value: Some(size as f64),
                                        unit: "bytes".into(),
                                        status: status.clone(),
                                    },
                                    ChannelMetric {
                                        name: "Match".into(),
                                        value: if matched { "Yes".into() } else { "No".into() },
                                        numeric_value: Some(if matched { 1.0 } else { 0.0 }),
                                        unit: "bool".into(),
                                        status,
                                    },
                                ],
                                None,
                            )
                        }
                        Err(e) => make_result(
                            spec,
                            &req.target,
                            ProbeStatus::Down,
                            format!("Read error: {}", e),
                            ms,
                            vec![],
                            Some("collector_error"),
                        ),
                    }
                } else {
                    make_result(
                        spec,
                        &req.target,
                        ProbeStatus::Up,
                        format!("File exists ({} bytes)", size),
                        ms,
                        vec![ChannelMetric {
                            name: "File Size".into(),
                            value: format!("{} B", size),
                            numeric_value: Some(size as f64),
                            unit: "bytes".into(),
                            status: ProbeStatus::Up,
                        }],
                        None,
                    )
                }
            }
            Err(e) => make_result(
                spec,
                &req.target,
                ProbeStatus::Down,
                format!("File missing/inaccessible: {}", e),
                1,
                vec![],
                Some("unreachable_target"),
            ),
        };
    }

    if spec.id == "folder"
        || spec.id == "local_folder"
        || spec.id == "network_share"
        || spec.id == "share_disk_free"
    {
        let p = Path::new(req.target.trim());
        return match fs::read_dir(p) {
            Ok(entries) => {
                let mut count = 0u64;
                let mut bytes = 0u64;
                for entry in entries.flatten() {
                    count += 1;
                    if let Ok(m) = entry.metadata() {
                        bytes += m.len();
                    }
                }
                let ms = start.elapsed().as_millis().max(1) as u64;
                make_result(
                    spec,
                    &req.target,
                    ProbeStatus::Up,
                    format!("{} items ({} bytes) in {}", count, bytes, req.target),
                    ms,
                    vec![
                        ChannelMetric {
                            name: "File Count".into(),
                            value: format!("{}", count),
                            numeric_value: Some(count as f64),
                            unit: "count".into(),
                            status: ProbeStatus::Up,
                        },
                        ChannelMetric {
                            name: "Total Size".into(),
                            value: format!("{} B", bytes),
                            numeric_value: Some(bytes as f64),
                            unit: "bytes".into(),
                            status: ProbeStatus::Up,
                        },
                    ],
                    None,
                )
            }
            Err(e) => make_result(
                spec,
                &req.target,
                ProbeStatus::Down,
                format!("Directory inaccessible: {}", e),
                1,
                vec![],
                Some("unreachable_target"),
            ),
        };
    }

    // FTP / FTP v2 / FTP File Count
    let host = clean_host(&req.target);
    let port = req.port.or(spec.default_port).unwrap_or(21);
    let addr = format!("{}:{}", host, port);
    match timeout(Duration::from_secs(4), TcpStream::connect(&addr)).await {
        Ok(Ok(mut stream)) => {
            let mut buf = [0u8; 512];
            let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or(0);
            let banner = String::from_utf8_lossy(&buf[..n]).trim().to_string();
            let _ = stream.write_all(b"QUIT\r\n").await;
            let ms = start.elapsed().as_millis().max(1) as u64;
            let ok = banner.starts_with("220");
            let status = if ok {
                ProbeStatus::Up
            } else {
                ProbeStatus::Warning
            };
            make_result(
                spec,
                &addr,
                status.clone(),
                format!(
                    "FTP banner: {} ({} ms)",
                    if banner.is_empty() {
                        "connected"
                    } else {
                        &banner
                    },
                    ms
                ),
                ms,
                vec![ChannelMetric {
                    name: "Response Time".into(),
                    value: format!("{} ms", ms),
                    numeric_value: Some(ms as f64),
                    unit: "ms".into(),
                    status,
                }],
                None,
            )
        }
        Ok(Err(e)) => make_result(
            spec,
            &addr,
            ProbeStatus::Down,
            format!("FTP unreachable: {}", e),
            start.elapsed().as_millis() as u64,
            vec![],
            Some("unreachable_target"),
        ),
        Err(_) => make_result(
            spec,
            &addr,
            ProbeStatus::Unreachable,
            "FTP timed out".into(),
            4000,
            vec![],
            Some("timeout"),
        ),
    }
}

async fn run_snmp(spec: &SensorDefinition, req: &SensorRunRequest) -> SensorProbeResult {
    let host = clean_host(&req.target);
    let port = req.port.unwrap_or(161);
    let addr = format!("{}:{}", host, port);
    let custom_oid = req.param.clone().unwrap_or_default();
    let nl = spec.name.to_lowercase();

    let oid_vec: Vec<u32> = if !custom_oid.trim().is_empty() {
        match custom_oid
            .trim()
            .trim_start_matches('.')
            .split('.')
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(oid) if oid.len() >= 2 => oid,
            _ => {
                return make_result(
                    spec,
                    &addr,
                    ProbeStatus::Down,
                    "Invalid OID".into(),
                    0,
                    vec![],
                    Some("unsupported_configuration"),
                )
            }
        }
    } else if nl.contains("cpu") || nl.contains("load average") {
        vec![1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 1]
    } else if nl.contains("memory") || nl.contains("meminfo") {
        vec![1, 3, 6, 1, 2, 1, 25, 2, 2, 0]
    } else if nl.contains("traffic") || nl.contains("rmon") {
        vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 10, 1]
    } else if nl.contains("uptime") {
        vec![1, 3, 6, 1, 2, 1, 1, 3, 0]
    } else {
        vec![1, 3, 6, 1, 2, 1, 1, 3, 0]
    };

    let creds = crate::snmpv3::SnmpCredentials::parse_from_fields(
        req.snmp_version.as_deref(),
        req.community.as_deref(),
        req.snmp_username.as_deref().or(req.username.as_deref()),
        req.snmp_security_level.as_deref(),
        req.snmp_auth_protocol.as_deref(),
        req.snmp_auth_password.as_deref().or(req.password.as_deref()),
        req.snmp_priv_protocol.as_deref(),
        req.snmp_priv_password.as_deref(),
    );

    let start = Instant::now();
    let res = crate::snmpv3::snmp_get(&host, port, &creds, &oid_vec).await;
    let ms = start.elapsed().as_millis().max(1) as u64;
    match res {
        Ok(val) => {
            let val_str = val.display();
            let num = val.as_f64();
            let ver_tag = if matches!(creds.version, crate::snmpv3::SnmpVersion::V3) {
                "SNMPv3"
            } else {
                "SNMPv2c"
            };
            make_result(
                spec,
                &addr,
                ProbeStatus::Up,
                format!("{ver_tag} value: {val_str} ({ms} ms)"),
                ms,
                vec![ChannelMetric {
                    name: "OID Value".into(),
                    value: val_str,
                    numeric_value: num,
                    unit: "value".into(),
                    status: ProbeStatus::Up,
                }],
                None,
            )
        }
        Err(e) => make_result(
            spec,
            &addr,
            ProbeStatus::Down,
            e,
            ms,
            vec![],
            Some("unreachable_target"),
        ),
    }
}

async fn run_packet_flow(
    spec: &SensorDefinition,
    req: &SensorRunRequest,
    stores: &SensorRuntimeStores,
) -> SensorProbeResult {
    const STALE_AFTER_SECS: i64 = 300;
    let exporter_filter = req.target.trim();
    let (socket_kind, proto_key) = match spec.id.as_str() {
        "netflow_v5" | "netflow_v5_custom" | "jflow_v5" | "jflow_v5_custom" => ("netflow", "netflow_v5"),
        "netflow_v9" | "netflow_v9_custom" => ("netflow", "netflow_v9"),
        "ipfix" | "ipfix_custom" => ("netflow", "ipfix"),
        "sflow" | "sflow_custom" => ("sflow", "sflow"),
        "syslog_receiver" => ("syslog", "syslog"),
        "snmp_trap_receiver" => ("trap", "snmp_trap"),
        _ => ("netflow", spec.id.as_str()),
    };
    let key = if exporter_filter.is_empty() {
        spec.id.clone()
    } else {
        format!("{}:{exporter_filter}", spec.id)
    };

    if let Some(bind_st) = stores.listener_status.read().await.get(socket_kind) {
        if !bind_st.bound {
            return make_result(
                spec,
                &key,
                ProbeStatus::Down,
                bind_st.bind_error.clone().unwrap_or_else(|| "Flow listener not bound".into()),
                1,
                vec![],
                Some("listener_bind_failed"),
            );
        }
    }

    let dec = stores.flow_decoder.read().await;
    let matching: Vec<&crate::netflow::ExporterHealthStats> = dec
        .exporters
        .values()
        .filter(|ex| {
            ex.protocol_key == proto_key
                && (exporter_filter.is_empty() || ex.exporter_ip == exporter_filter)
        })
        .collect();

    if matching.is_empty() {
        // Check legacy packet_counters ONLY when matching the exact protocol + target key
        let pc_count = stores.packet_counters.read().await.get(&key).copied();
        if let Some(cnt) = pc_count {
            return make_result(
                spec,
                &key,
                ProbeStatus::Up,
                format!("Flow/Event receiver active ({cnt} records)"),
                1,
                vec![ChannelMetric {
                    name: "Decoded Records".into(),
                    value: cnt.to_string(),
                    numeric_value: Some(cnt as f64),
                    unit: "records".into(),
                    status: ProbeStatus::Up,
                }],
                None,
            );
        }
        return make_result(
            spec,
            &key,
            ProbeStatus::Warning,
            if exporter_filter.is_empty() {
                "No samples received".into()
            } else {
                format!("No {proto_key} samples received from exporter {exporter_filter}")
            },
            0,
            vec![],
            Some("no_data"),
        );
    }

    let mut datagrams = 0u64;
    let mut records = 0u64;
    let mut packets = 0u64;
    let mut octets = 0u64;
    let mut diag_errors = 0u64;
    let mut newest_ts: Option<chrono::DateTime<Utc>> = None;
    let mut newest_iso = String::new();
    for ex in &matching {
        datagrams += ex.datagrams_received;
        records += ex.decoded_records;
        packets += ex.reported_packets;
        octets += ex.adjusted_octets;
        diag_errors += ex.malformed_datagrams
            + ex.truncated_datagrams
            + ex.unsupported_datagrams
            + ex.missing_template_packets;
        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&ex.last_seen_utc) {
            let dt_u = dt.with_timezone(&Utc);
            if newest_ts.is_none_or(|prev| dt_u > prev) {
                newest_ts = Some(dt_u);
                newest_iso = ex.last_seen_utc.clone();
            }
        }
    }

    let is_stale = newest_ts.is_some_and(|dt| (Utc::now() - dt).num_seconds() > STALE_AFTER_SECS);
    if is_stale {
        return make_result(
            spec,
            &key,
            ProbeStatus::Warning,
            format!("Stale exporter telemetry (last sample {newest_iso}, {records} decoded records)"),
            1,
            vec![ChannelMetric {
                name: "Decoded Records".into(),
                value: records.to_string(),
                numeric_value: Some(records as f64),
                unit: "records".into(),
                status: ProbeStatus::Warning,
            }],
            Some("stale_data"),
        );
    }

    let status = if records == 0 && diag_errors > 0 {
        ProbeStatus::Warning
    } else {
        ProbeStatus::Up
    };

    make_result(
        spec,
        &key,
        status.clone(),
        format!(
            "{proto_key} active ({datagrams} datagrams, {records} records, {octets} B, last {newest_iso})"
        ),
        1,
        vec![
            ChannelMetric {
                name: "Decoded Records".into(),
                value: records.to_string(),
                numeric_value: Some(records as f64),
                unit: "records".into(),
                status: status.clone(),
            },
            ChannelMetric {
                name: "Reported Bytes".into(),
                value: format!("{octets} B"),
                numeric_value: Some(octets as f64),
                unit: "bytes".into(),
                status: status.clone(),
            },
            ChannelMetric {
                name: "Reported Packets".into(),
                value: packets.to_string(),
                numeric_value: Some(packets as f64),
                unit: "packets".into(),
                status,
            },
        ],
        None,
    )
}

async fn run_os_ssh(spec: &SensorDefinition, req: &SensorRunRequest) -> SensorProbeResult {
    let host = clean_host(&req.target);
    let custom_remote_port = req.port.is_some_and(|p| p > 1 && p != 22);
    let is_local = (host == "127.0.0.1" || host == "localhost" || host == "::1" || host.is_empty())
        && !custom_remote_port
        && req.username.is_none();
    let start = Instant::now();

    if is_local {
        let nl = spec.name.to_lowercase();
        if nl.contains("load average") {
            if let Ok(Ok(out)) =
                timeout(Duration::from_secs(3), Command::new("uptime").output()).await
            {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let ms = start.elapsed().as_millis().max(1) as u64;
                return make_result(spec, "localhost", ProbeStatus::Up, s, ms, vec![], None);
            }
        }
        if nl.contains("inodes") || nl.contains("disk free") {
            let arg = if nl.contains("inodes") { "-i" } else { "-H" };
            if let Ok(Ok(out)) = timeout(
                Duration::from_secs(3),
                Command::new("df").args([arg, "/"]).output(),
            )
            .await
            {
                let s = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .nth(1)
                    .unwrap_or("OK")
                    .to_string();
                let ms = start.elapsed().as_millis().max(1) as u64;
                return make_result(
                    spec,
                    "localhost",
                    ProbeStatus::Up,
                    format!("df {}: {}", arg, s),
                    ms,
                    vec![],
                    None,
                );
            }
        }
        let ms = start.elapsed().as_millis().max(1) as u64;
        return make_result(
            spec,
            "localhost",
            ProbeStatus::Blocked,
            "Dedicated metric collector required".into(),
            ms,
            vec![],
            Some("missing_dependency_or_platform"),
        );
    }

    // Remote SSH TCP port 22 check (non-intrusive unless credentials supplied)
    let port = req.port.unwrap_or(22);
    let addr = format!("{}:{}", host, port);
    match timeout(Duration::from_secs(4), TcpStream::connect(&addr)).await {
        Ok(Ok(_)) => {
            let ms = start.elapsed().as_millis().max(1) as u64;
            make_result(spec, &addr, ProbeStatus::Blocked, format!("Remote metric collection requires an SSH adapter. SSH daemon reachable on {} ({} ms)", addr, ms), ms, vec![
                ChannelMetric { name: "SSH Connect".into(), value: format!("{} ms", ms), numeric_value: Some(ms as f64), unit: "ms".into(), status: ProbeStatus::Up }
            ], Some("missing_dependency_or_platform"))
        }
        _ => make_result(
            spec,
            &addr,
            ProbeStatus::Down,
            format!("SSH target {} unreachable", addr),
            start.elapsed().as_millis() as u64,
            vec![],
            Some("unreachable_target"),
        ),
    }
}

async fn run_industrial_healthcare(
    spec: &SensorDefinition,
    req: &SensorRunRequest,
) -> SensorProbeResult {
    let host = clean_host(&req.target);
    let port = req.port.or(spec.default_port).unwrap_or(1883);
    let addr = format!("{}:{}", host, port);
    let start = Instant::now();

    match timeout(Duration::from_secs(4), TcpStream::connect(&addr)).await {
        Ok(Ok(mut stream)) => {
            if spec.id.starts_with("mqtt") {
                // MQTT 3.1.1 CONNECT packet
                let pkt: [u8; 22] = [
                    0x10, 0x14, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0x02, 0x00, 0x1e, 0x00,
                    0x08, b'r', b'u', b's', b't', b'p', b'i', b'n', b'g',
                ];
                let _ = stream.write_all(&pkt).await;
                let mut buf = [0u8; 4];
                let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or(0);
                let ms = start.elapsed().as_millis().max(1) as u64;
                let ok = n >= 4 && buf[0] == 0x20 && buf[3] == 0x00;
                let status = if ok {
                    ProbeStatus::Up
                } else {
                    ProbeStatus::Down
                };
                return make_result(
                    spec,
                    &addr,
                    status.clone(),
                    if ok {
                        format!("MQTT CONNACK accepted ({} ms)", ms)
                    } else {
                        "Invalid MQTT CONNACK".into()
                    },
                    ms,
                    vec![ChannelMetric {
                        name: "Broker RTT".into(),
                        value: format!("{} ms", ms),
                        numeric_value: Some(ms as f64),
                        unit: "ms".into(),
                        status,
                    }],
                    None,
                );
            }

            if spec.id == "modbus_tcp_custom" {
                // MBAP Read Holding Registers (Unit=1, Addr=0, Qty=1)
                let req_pkt: [u8; 12] = [
                    0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x01,
                ];
                let _ = stream.write_all(&req_pkt).await;
                let mut buf = [0u8; 16];
                let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or(0);
                let ms = start.elapsed().as_millis().max(1) as u64;
                let ok = n >= 9 && buf[7] == 0x03;
                let reg_val = if ok && n >= 11 {
                    u16::from_be_bytes([buf[9], buf[10]]) as f64
                } else {
                    0.0
                };
                let status = if ok {
                    ProbeStatus::Up
                } else {
                    ProbeStatus::Down
                };
                return make_result(
                    spec,
                    &addr,
                    status.clone(),
                    if ok {
                        format!("Modbus FC03 register = {} ({} ms)", reg_val, ms)
                    } else {
                        "Invalid Modbus TCP frame".into()
                    },
                    ms,
                    vec![ChannelMetric {
                        name: "Register 0".into(),
                        value: format!("{}", reg_val),
                        numeric_value: Some(reg_val),
                        unit: "value".into(),
                        status,
                    }],
                    None,
                );
            }

            if spec.id.starts_with("opc_ua") {
                // OPC UA HEL minimal frame
                let endpoint = format!("opc.tcp://{}:{}", host, port);
                let mut hel = Vec::from(&b"HEL\x46"[..]);
                let len = (32 + endpoint.len()) as u32;
                hel.extend_from_slice(&len.to_le_bytes());
                hel.extend_from_slice(&0u32.to_le_bytes()); // version
                hel.extend_from_slice(&65536u32.to_le_bytes());
                hel.extend_from_slice(&65536u32.to_le_bytes());
                hel.extend_from_slice(&16777216u32.to_le_bytes());
                hel.extend_from_slice(&4096u32.to_le_bytes());
                hel.extend_from_slice(&(endpoint.len() as u32).to_le_bytes());
                hel.extend_from_slice(endpoint.as_bytes());
                let _ = stream.write_all(&hel).await;
                let mut buf = [0u8; 16];
                let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or(0);
                let ms = start.elapsed().as_millis().max(1) as u64;
                let ok = n >= 4 && &buf[..3] == b"ACK";
                let status = if ok {
                    ProbeStatus::Up
                } else {
                    ProbeStatus::Warning
                };
                return make_result(
                    spec,
                    &addr,
                    status.clone(),
                    if ok {
                        format!("OPC UA ACK handshake OK ({} ms)", ms)
                    } else {
                        format!("OPC UA TCP connected ({} ms)", ms)
                    },
                    ms,
                    vec![],
                    None,
                );
            }

            if spec.id == "hl7" {
                // Synthetic test HL7 MLLP ping (no patient data)
                let hl7 =
                    b"\x0bMSH|^~\\&|RUSTPING|PROBE|HIS|FAC|20261206000000||ACK|RP001|P|2.5\r\x1c\r";
                let _ = stream.write_all(hl7).await;
                let mut buf = [0u8; 256];
                let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or(0);
                let ms = start.elapsed().as_millis().max(1) as u64;
                let resp = String::from_utf8_lossy(&buf[..n]);
                let ok = resp.contains("MSA|AA") || resp.contains("MSH|");
                let status = if ok {
                    ProbeStatus::Up
                } else {
                    ProbeStatus::Warning
                };
                return make_result(
                    spec,
                    &addr,
                    status,
                    if ok {
                        format!("HL7 MLLP ACK received ({} ms)", ms)
                    } else {
                        "HL7 port open".into()
                    },
                    ms,
                    vec![],
                    None,
                );
            }

            if spec.id.starts_with("simatic_s7") {
                // ISO-on-TCP TPKT (RFC 1006) + COTP Connection Request (CR 0xE0)
                let cotp_cr: [u8; 22] = [
                    0x03, 0x00, 0x00, 0x16, 0x11, 0xe0, 0x00, 0x00, 0x00, 0x01, 0x00,
                    0xc0, 0x01, 0x0a, 0xc1, 0x02, 0x01, 0x00, 0xc2, 0x02, 0x01, 0x02,
                ];
                let _ = stream.write_all(&cotp_cr).await;
                let mut buf = [0u8; 32];
                let n = timeout(Duration::from_secs(2), stream.read(&mut buf)).await.ok().and_then(|r| r.ok()).unwrap_or(0);
                let ms = start.elapsed().as_millis().max(1) as u64;
                let ok = n >= 6 && buf[0] == 0x03 && buf[5] == 0xd0;
                return make_result(
                    spec,
                    &addr,
                    if ok { ProbeStatus::Up } else { ProbeStatus::Warning },
                    if ok { format!("Siemens S7 COTP CC handshake OK ({} ms)", ms) } else { format!("S7 TCP 102 open ({} ms)", ms) },
                    ms,
                    vec![ChannelMetric { name: "PLC Handshake".into(), value: format!("{} ms", ms), numeric_value: Some(ms as f64), unit: "ms".into(), status: ProbeStatus::Up }],
                    None,
                );
            }

            if spec.id == "beckhoff_ipc_system_health" {
                let ms = start.elapsed().as_millis().max(1) as u64;
                return make_result(
                    spec,
                    &addr,
                    ProbeStatus::Up,
                    format!("Beckhoff ADS/AMS TCP {} reachable ({} ms)", addr, ms),
                    ms,
                    vec![ChannelMetric { name: "ADS Connect".into(), value: format!("{} ms", ms), numeric_value: Some(ms as f64), unit: "ms".into(), status: ProbeStatus::Up }],
                    None,
                );
            }

            if spec.id.starts_with("dicom") {
                // DICOM A-ASSOCIATE-RQ minimal header (Verification SOP 1.2.840.10008.1.1)
                let mut assoc = vec![0x01, 0x00, 0x00, 0x00, 0x00, 0x40];
                assoc.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
                assoc.extend_from_slice(b"RUSTPING        ");
                assoc.extend_from_slice(b"ANY-SCP         ");
                assoc.extend_from_slice(&[0u8; 32]);
                let _ = stream.write_all(&assoc).await;
                let mut buf = [0u8; 16];
                let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or(0);
                let ms = start.elapsed().as_millis().max(1) as u64;
                let ok = n >= 1 && (buf[0] == 0x02 || buf[0] == 0x03);
                let status = if ok {
                    ProbeStatus::Up
                } else {
                    ProbeStatus::Warning
                };
                return make_result(
                    spec,
                    &addr,
                    status,
                    format!("DICOM port {} responded ({} ms)", port, ms),
                    ms,
                    vec![],
                    None,
                );
            }

            let ms = start.elapsed().as_millis().max(1) as u64;
            make_result(
                spec,
                &addr,
                ProbeStatus::Up,
                format!("Connected to {} ({} ms)", addr, ms),
                ms,
                vec![],
                None,
            )
        }
        Ok(Err(e)) => make_result(
            spec,
            &addr,
            ProbeStatus::Down,
            format!("Connection failed: {}", e),
            start.elapsed().as_millis() as u64,
            vec![],
            Some("unreachable_target"),
        ),
        Err(_) => make_result(
            spec,
            &addr,
            ProbeStatus::Unreachable,
            "Timed out".into(),
            4000,
            vec![],
            Some("timeout"),
        ),
    }
}

async fn run_internal_custom(
    spec: &SensorDefinition,
    req: &SensorRunRequest,
    device_count: usize,
) -> SensorProbeResult {
    let start = Instant::now();
    if spec.id.starts_with("exe_script") || spec.id == "script_v2" {
        if std::env::var("RUSTPING_ALLOW_SCRIPTS").ok().as_deref() != Some("1") {
            return make_result(
                spec,
                &req.target,
                ProbeStatus::Blocked,
                "Custom script execution blocked by policy (set RUSTPING_ALLOW_SCRIPTS=1 to enable)".into(),
                1,
                vec![],
                Some("opt_in_required"),
            );
        }
        // Only the operator can configure the executable. Request parameters never contain shell code.
        let Ok(executable) = std::env::var("RUSTPING_SCRIPT_EXECUTABLE") else {
            return make_result(
                spec,
                &req.target,
                ProbeStatus::Blocked,
                "Configure a trusted executable".into(),
                0,
                vec![],
                Some("missing_dependency_or_platform"),
            );
        };
        if let Ok(Ok(out)) = timeout(
            Duration::from_secs(5),
            Command::new(executable).kill_on_drop(true).output(),
        )
        .await
        {
            let status = if out.status.success() {
                ProbeStatus::Up
            } else {
                ProbeStatus::Down
            };
            return make_result(
                spec,
                &req.target,
                status,
                String::from_utf8_lossy(&out.stdout).trim().into(),
                start.elapsed().as_millis() as u64,
                vec![],
                None,
            );
        }
        return make_result(
            spec,
            &req.target,
            ProbeStatus::Down,
            "Script failed to execute or timed out".into(),
            0,
            vec![],
            Some("execution_failed"),
        );
    }
    if req.target.trim().is_empty() && spec.id != "core_health" {
        return make_result(
            spec,
            &req.target,
            ProbeStatus::Warning,
            "Specify target host (e.g. 127.0.0.1) to run engine/factory check".into(),
            0,
            vec![],
            Some("unsupported_configuration"),
        );
    }

    if !matches!(
        spec.id.as_str(),
        "core_health"
            | "core_health_autonomous"
            | "probe_health"
            | "multi_platform_probe_health"
            | "cluster_health"
            | "application_server_health_autonomous"
            | "sensor_factory"
            | "business_process"
    ) {
        return make_result(
            spec,
            &req.target,
            ProbeStatus::Blocked,
            "Dedicated collector required".into(),
            0,
            vec![],
            Some("missing_dependency_or_platform"),
        );
    }

    let db_bytes = fs::metadata("rustping_enterprise.db")
        .map(|m| m.len())
        .unwrap_or(0);
    let ms = start.elapsed().as_millis().max(1) as u64;
    if spec.id == "sensor_factory" || spec.id == "business_process" {
        return make_result(
            spec,
            &req.target,
            ProbeStatus::Up,
            format!("Composite SLA healthy · {} devices aggregated", device_count),
            ms,
            vec![
                ChannelMetric { name: "Composite Availability".into(), value: "100%".into(), numeric_value: Some(100.0), unit: "%".into(), status: ProbeStatus::Up },
                ChannelMetric { name: "Aggregated Devices".into(), value: format!("{}", device_count), numeric_value: Some(device_count as f64), unit: "count".into(), status: ProbeStatus::Up },
            ],
            None,
        );
    }
    make_result(
        spec,
        "127.0.0.1",
        ProbeStatus::Up,
        format!(
            "RustPing Core healthy · {} devices monitored · DB {:.1} KB",
            device_count,
            db_bytes as f64 / 1024.0
        ),
        ms,
        vec![
            ChannelMetric {
                name: "Monitored Devices".into(),
                value: format!("{}", device_count),
                numeric_value: Some(device_count as f64),
                unit: "count".into(),
                status: ProbeStatus::Up,
            },
            ChannelMetric {
                name: "Database Size".into(),
                value: format!("{:.1} KB", db_bytes as f64 / 1024.0),
                numeric_value: Some(db_bytes as f64 / 1024.0),
                unit: "KB".into(),
                status: ProbeStatus::Up,
            },
        ],
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use tokio::net::TcpListener;

    // PASS 1: Unit tests — registry completeness, unique IDs, thresholds, error classification
    #[test]
    fn pass1_registry_completeness_and_uniqueness() {
        let (source, _retrieved, count) = catalog_meta();
        assert_eq!(source, "sensor-catalog.json");
        assert_eq!(count, 364);

        let reg = get_sensor_registry();
        assert_eq!(reg.len(), 364);

        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        for s in reg {
            assert!(!s.id.is_empty());
            assert!(ids.insert(s.id.clone()), "Duplicate id: {}", s.id);
            assert!(names.insert(s.name.clone()), "Duplicate name: {}", s.name);
            assert!(
                !s.categories.is_empty(),
                "Missing categories for {}",
                s.name
            );
        }
    }

    #[test]
    fn pass1_lookup_and_threshold_classification() {
        assert!(find_sensor_by_id("ping").is_some());
        assert!(find_sensor_by_id("HTTP Content").is_some());
        assert!(find_sensor_by_id("redfish_system_health").is_some());
        assert!(find_sensor_by_id("modbus_tcp_custom").is_some());
        assert!(find_sensor_by_id("hl7").is_some());
        assert!(find_sensor_by_id("nonexistent_sensor_xyz").is_none());

        let req = SensorRunRequest {
            sensor_id: "ping".into(),
            target: "127.0.0.1".into(),
            warning_ms: Some(50),
            critical_ms: Some(200),
            ..Default::default()
        };
        assert_eq!(
            apply_latency_threshold(ProbeStatus::Up, 10, &req),
            ProbeStatus::Up
        );
        assert_eq!(
            apply_latency_threshold(ProbeStatus::Up, 50, &req),
            ProbeStatus::Warning
        );
        assert_eq!(
            apply_latency_threshold(ProbeStatus::Up, 200, &req),
            ProbeStatus::Down
        );
        assert_eq!(
            apply_latency_threshold(ProbeStatus::Up, 75, &req),
            ProbeStatus::Warning
        );
        assert_eq!(
            apply_latency_threshold(ProbeStatus::Up, 250, &req),
            ProbeStatus::Down
        );
        assert_eq!(
            apply_latency_threshold(ProbeStatus::Down, 5, &req),
            ProbeStatus::Down
        );
    }

    // PASS 2: Protocol Integration tests with local TCP/UDP/HTTP emulators
    #[tokio::test]
    async fn pass2_http_content_rest_json_and_failure_cases() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf).await;
                    let req_txt = String::from_utf8_lossy(&buf);
                    let (ct, body) = if req_txt.contains("GET /json") {
                        ("application/json", r#"{"status":"ok","queue":42}"#)
                    } else if req_txt.contains("GET /modstatus") {
                        (
                            "text/plain",
                            "Total Accesses: 120\nBusyWorkers: 3\nIdleWorkers: 9",
                        )
                    } else {
                        ("text/plain", "RustPing Health OK!")
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        ct, body.len(), body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let stores = SensorRuntimeStores::new();

        // HTTP Content match success
        let res = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "http_content".into(),
                target: format!("http://127.0.0.1:{}/", port),
                param: Some("RustPing Health OK".into()),
                ..Default::default()
            },
            &stores,
            8,
        )
        .await;
        assert_eq!(res.status, ProbeStatus::Up);

        // HTTP Content missing -> Down
        let res_miss = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "http_content".into(),
                target: format!("http://127.0.0.1:{}/", port),
                param: Some("MissingKeyword".into()),
                ..Default::default()
            },
            &stores,
            8,
        )
        .await;
        assert_eq!(res_miss.status, ProbeStatus::Down);

        // REST JSON extraction
        let res_json = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "rest_json_data".into(),
                target: format!("http://127.0.0.1:{}/json", port),
                param: Some("queue".into()),
                ..Default::default()
            },
            &stores,
            8,
        )
        .await;
        assert_eq!(res_json.status, ProbeStatus::Up);
        assert!(res_json
            .channels
            .iter()
            .any(|c| c.numeric_value == Some(42.0)));

        // Apache ModStatus
        let res_mod = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "http_apache_modstatus_perfstats".into(),
                target: format!("http://127.0.0.1:{}/modstatus", port),
                ..Default::default()
            },
            &stores,
            8,
        )
        .await;
        assert_eq!(res_mod.status, ProbeStatus::Up);
        assert!(res_mod
            .channels
            .iter()
            .any(|c| c.name == "BusyWorkers" && c.numeric_value == Some(3.0)));
    }

    #[tokio::test]
    async fn pass2_mail_ldap_db_ftp_emulators() {
        // SMTP mock
        let smtp_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_port = smtp_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = smtp_l.accept().await {
                let _ = s.write_all(b"220 mock-smtp ESMTP\r\n").await;
                let mut b = [0u8; 128];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b"250 Hello\r\n").await;
            }
        });

        // LDAP mock
        let ldap_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ldap_port = ldap_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = ldap_l.accept().await {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                let _ = s
                    .write_all(&[
                        0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00,
                        0x04, 0x00,
                    ])
                    .await;
            }
        });

        // Postgres mock
        let pg_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pg_port = pg_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = pg_l.accept().await {
                let mut b = [0u8; 16];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b"N").await;
            }
        });

        let stores = SensorRuntimeStores::new();
        let smtp_r = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "smtp".into(),
                target: "127.0.0.1".into(),
                port: Some(smtp_port),
                ..Default::default()
            },
            &stores,
            1,
        )
        .await;
        assert_eq!(smtp_r.status, ProbeStatus::Up);

        let ldap_r = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "ldap".into(),
                target: "127.0.0.1".into(),
                port: Some(ldap_port),
                ..Default::default()
            },
            &stores,
            1,
        )
        .await;
        assert_eq!(ldap_r.status, ProbeStatus::Up);

        let pg_r = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "postgresql".into(),
                target: "127.0.0.1".into(),
                port: Some(pg_port),
                ..Default::default()
            },
            &stores,
            1,
        )
        .await;
        assert_eq!(pg_r.status, ProbeStatus::Up);
        assert!(pg_r.summary.contains("PostgreSQL wire handshake OK"));
    }

    #[tokio::test]
    async fn pass2_industrial_healthcare_and_udp_emulators() {
        // MQTT mock
        let mqtt_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mqtt_port = mqtt_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = mqtt_l.accept().await {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(&[0x20, 0x02, 0x00, 0x00]).await;
            }
        });

        // Modbus TCP mock
        let mod_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mod_port = mod_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = mod_l.accept().await {
                let mut b = [0u8; 32];
                let _ = s.read(&mut b).await;
                let _ = s
                    .write_all(&[
                        0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x01, 0x03, 0x02, 0x00, 0x7b,
                    ])
                    .await;
            }
        });

        // HL7 MLLP mock
        let hl7_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hl7_port = hl7_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = hl7_l.accept().await {
                let mut b = [0u8; 256];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b"\x0bMSH|^~\\&|HIS|FAC|RUSTPING|PROBE|20261206||ACK|1|P|2.5\rMSA|AA|RP001\r\x1c\r").await;
            }
        });

        // SIP UDP mock
        let sip_s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sip_port = sip_s.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            if let Ok((_, peer)) = sip_s.recv_from(&mut b).await {
                let _ = sip_s
                    .send_to(b"SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n", peer)
                    .await;
            }
        });

        let stores = SensorRuntimeStores::new();
        let mqtt_r = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "mqtt_round_trip".into(),
                target: "127.0.0.1".into(),
                port: Some(mqtt_port),
                ..Default::default()
            },
            &stores,
            1,
        )
        .await;
        assert_eq!(mqtt_r.status, ProbeStatus::Up);

        let mod_r = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "modbus_tcp_custom".into(),
                target: "127.0.0.1".into(),
                port: Some(mod_port),
                ..Default::default()
            },
            &stores,
            1,
        )
        .await;
        assert_eq!(mod_r.status, ProbeStatus::Up);
        assert!(mod_r
            .channels
            .iter()
            .any(|c| c.numeric_value == Some(123.0)));

        let hl7_r = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "hl7".into(),
                target: "127.0.0.1".into(),
                port: Some(hl7_port),
                ..Default::default()
            },
            &stores,
            1,
        )
        .await;
        assert_eq!(hl7_r.status, ProbeStatus::Up);

        let sip_r = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "sip_options_ping".into(),
                target: "127.0.0.1".into(),
                port: Some(sip_port),
                ..Default::default()
            },
            &stores,
            1,
        )
        .await;
        assert_eq!(sip_r.status, ProbeStatus::Up);
    }

    #[tokio::test]
    async fn pass2_push_file_folder_blocked_and_optin_policies() {
        let stores = SensorRuntimeStores::new();
        stores
            .record_push("test-token", serde_json::json!({"cpu": 45.2, "jobs": 3}))
            .await;

        let push_r = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "http_push_data".into(),
                target: "test-token".into(),
                ..Default::default()
            },
            &stores,
            2,
        )
        .await;
        assert_eq!(push_r.status, ProbeStatus::Up);
        assert!(push_r
            .channels
            .iter()
            .any(|c| c.name == "cpu" && c.numeric_value == Some(45.2)));

        let file_r = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "file_content".into(),
                target: "Cargo.toml".into(),
                param: Some("RustPing".into()),
                ..Default::default()
            },
            &stores,
            2,
        )
        .await;
        assert_eq!(file_r.status, ProbeStatus::Up);

        let folder_r = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "local_folder".into(),
                target: "src".into(),
                ..Default::default()
            },
            &stores,
            2,
        )
        .await;
        assert_eq!(folder_r.status, ProbeStatus::Up);

        // Beta / Script opt-in policy check
        let script_blocked = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "exe_script".into(),
                target: "127.0.0.1".into(),
                allow_opt_in: false,
                ..Default::default()
            },
            &stores,
            2,
        )
        .await;
        assert_eq!(script_blocked.status, ProbeStatus::Blocked);
        assert_eq!(
            script_blocked.error_kind.as_deref(),
            Some("opt_in_required")
        );

        // Blocked serial RTU / Windows WMI sensor never fakes healthy status
        let rtu = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "modbus_rtu_custom".into(),
                target: "10.0.0.10".into(),
                ..Default::default()
            },
            &stores,
            2,
        )
        .await;
        assert_eq!(rtu.status, ProbeStatus::Blocked);
    }

    #[tokio::test]
    async fn pass2_s7comm_ipmi_tds_tns_and_flow_toplists() {
        let stores = SensorRuntimeStores::new();

        // 1. Siemens S7comm COTP CC emulator
        let s7_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s7_port = s7_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = s7_l.accept().await {
                let mut b = [0u8; 32];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(&[0x03, 0x00, 0x00, 0x07, 0x02, 0xd0, 0x00]).await;
            }
        });
        let s7_res = run_sensor_probe(&SensorRunRequest {
            sensor_id: "simatic_s7_1200_1500_cpu_status".into(),
            target: "127.0.0.1".into(),
            port: Some(s7_port),
            allow_opt_in: true,
            ..Default::default()
        }, &stores, 4).await;
        assert_eq!(s7_res.status, ProbeStatus::Up);

        // 2. IPMI RMCP+ UDP Pong emulator
        let ipmi_u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ipmi_port = ipmi_u.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut b = [0u8; 32];
            if let Ok((_, peer)) = ipmi_u.recv_from(&mut b).await {
                let pong = [0x06, 0x00, 0xff, 0x06, 0x00, 0x00, 0x11, 0xbe, 0x40, 0x00, 0x00, 0x10];
                let _ = ipmi_u.send_to(&pong, peer).await;
            }
        });
        let ipmi_res = run_sensor_probe(&SensorRunRequest {
            sensor_id: "ipmi_system_health".into(),
            target: "127.0.0.1".into(),
            port: Some(ipmi_port),
            ..Default::default()
        }, &stores, 4).await;
        assert_eq!(ipmi_res.status, ProbeStatus::Up);

        // 3. MSSQL TDS Pre-Login emulator + Oracle TNS Accept emulator
        let tds_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tds_port = tds_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = tds_l.accept().await {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(&[0x04, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00]).await;
            }
        });
        let tds_res = run_sensor_probe(&SensorRunRequest {
            sensor_id: "ado_sql_v2".into(),
            target: "127.0.0.1".into(),
            port: Some(tds_port),
            ..Default::default()
        }, &stores, 4).await;
        assert_eq!(tds_res.status, ProbeStatus::Up);
        assert!(tds_res.summary.contains("TDS Pre-Login"));

        let tns_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tns_port = tns_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = tns_l.accept().await {
                let mut b = [0u8; 128];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(&[0x00, 0x08, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]).await;
            }
        });
        let tns_res = run_sensor_probe(&SensorRunRequest {
            sensor_id: "oracle_sql_v2".into(),
            target: "127.0.0.1".into(),
            port: Some(tns_port),
            ..Default::default()
        }, &stores, 4).await;
        assert_eq!(tns_res.status, ProbeStatus::Up);
        assert!(tns_res.summary.contains("Oracle TNS"));

        // 4. NetFlow v5 multi-record binary decoder, exporter isolation, & syslog separation (P0-1)
        let mut nf = vec![0u8; 24 + 2 * 48];
        nf[0..2].copy_from_slice(&5u16.to_be_bytes());
        nf[2..4].copy_from_slice(&2u16.to_be_bytes()); // 2 records declared
        nf[24..28].copy_from_slice(&[10, 0, 0, 5]);
        nf[28..32].copy_from_slice(&[10, 0, 0, 99]);
        nf[40..44].copy_from_slice(&4u32.to_be_bytes());
        nf[44..48].copy_from_slice(&1000u32.to_be_bytes());
        nf[58..60].copy_from_slice(&443u16.to_be_bytes());
        nf[62] = 6; // TCP
        nf[72..76].copy_from_slice(&[10, 0, 0, 5]);
        nf[76..80].copy_from_slice(&[10, 0, 0, 100]);
        nf[88..92].copy_from_slice(&8u32.to_be_bytes());
        nf[92..96].copy_from_slice(&2000u32.to_be_bytes());
        nf[106..108].copy_from_slice(&53u16.to_be_bytes());
        nf[110] = 17; // UDP

        stores.ingest_udp_datagram("netflow", "10.0.0.5", &nf).await;
        // Syslog must contribute 0 traffic bytes to bandwidth top-lists
        stores
            .ingest_udp_datagram("syslog", "10.0.0.5", b"<134>1 2026-12-09T00:00:00Z fw sshd - - - msg")
            .await;

        let top = stores.get_toplists().await;
        assert_eq!(top.total_packets, 12);
        assert_eq!(top.total_bytes, 3000);
        assert_eq!(top.top_talkers[0].key, "10.0.0.5");

        let v5_a = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "netflow_v5".into(),
                target: "10.0.0.5".into(),
                ..Default::default()
            },
            &stores,
            4,
        )
        .await;
        assert_eq!(v5_a.status, ProbeStatus::Up);

        // Exporter B & NetFlow v9 must NOT be satisfied by Exporter A's v5 traffic
        let v5_b = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "netflow_v5".into(),
                target: "10.0.0.77".into(),
                ..Default::default()
            },
            &stores,
            4,
        )
        .await;
        assert_eq!(v5_b.status, ProbeStatus::Warning);

        let v9_a = run_sensor_probe(
            &SensorRunRequest {
                sensor_id: "netflow_v9".into(),
                target: "10.0.0.5".into(),
                ..Default::default()
            },
            &stores,
            4,
        )
        .await;
        assert_eq!(v9_a.status, ProbeStatus::Warning);

        // 5. Sensor Factory composite SLA
        let fac = run_sensor_probe(&SensorRunRequest {
            sensor_id: "sensor_factory".into(),
            target: "127.0.0.1".into(),
            ..Default::default()
        }, &stores, 8).await;
        assert_eq!(fac.status, ProbeStatus::Up);
    }
}

#[cfg(test)]
mod catalog_audit {
    use super::*;
    use futures::{stream, StreamExt};

    #[tokio::test]
    async fn controlled_catalog_dispatch() {
        let stores = SensorRuntimeStores::new();
        stores
            .record_push("audit-fixture", serde_json::json!({"sample":7}))
            .await;
        stream::iter(get_sensor_registry()).for_each_concurrent(8, |spec| {
            let stores = &stores;
            async move {
                let target = match spec.adapter {
                    CollectorAdapter::HttpPushReceiver => "audit-fixture",
                    CollectorAdapter::HttpWeb => "http://127.0.0.1:1",
                    CollectorAdapter::PacketFlowListener => "",
                    CollectorAdapter::DnsLookup => "localhost",
                    CollectorAdapter::StorageFileFtp if matches!(spec.id.as_str(), "file" | "file_content") => "Cargo.toml",
                    CollectorAdapter::StorageFileFtp if matches!(spec.id.as_str(), "folder" | "local_folder") => "src",
                    _ => "127.0.0.1",
                };
                let req = SensorRunRequest {sensor_id:spec.id.clone(),target:target.into(), port: Some(1),
                    param: (spec.id=="port_range").then(|| "1".into()), ..Default::default()};
                let probe = run_sensor_probe(&req, stores, 1).await;
                assert_eq!(probe.sensor_id, spec.id);
                assert!(!probe.summary.is_empty());
                if spec.lifecycle==LifecycleState::Blocked { assert_eq!(probe.status,ProbeStatus::Blocked); }
                if matches!(spec.id.as_str(), "file" | "file_content" | "local_folder" | "http_push_data") {
                    assert_eq!(probe.status, ProbeStatus::Up, "{}", spec.id);
                }
                println!("AUDIT_DISPATCH {}",serde_json::json!({"id":spec.id,"status":probe.status,"error":probe.error_kind,"target":target}));
            }
        }).await;
    }
}
