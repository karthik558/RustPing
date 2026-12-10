// src/netflow.rs
//! Multi-protocol flow decoder (NetFlow v5, template-aware NetFlow v9 / IPFIX,
//! sampled sFlow v5), exporter health diagnostics, and structured Syslog/SNMP-Trap
//! event parser separated cleanly from flow bandwidth rankings.

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedFlowRecord {
    pub protocol: String,
    pub version_key: String, // "netflow_v5" | "netflow_v9" | "ipfix" | "sflow"
    pub exporter_ip: String,
    pub observation_domain: u32,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub transport_proto: String,
    pub bytes: u64,
    pub packets: u64,
    pub sampling_rate: u32,
    pub adjusted_bytes: u64,
    pub summary: String,
    pub timestamp_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedNetworkEvent {
    pub source_kind: String, // "syslog" | "snmp_trap"
    pub exporter_ip: String,
    pub facility: Option<u8>,
    pub severity_num: u8, // 0=emerg..7=debug
    pub severity_label: String,
    pub hostname: String,
    pub app_name: String,
    pub trap_oid: Option<String>,
    pub raw_length: usize,
    pub message: String,
    pub observed_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReceiverBindStatus {
    pub kind: String,
    pub requested_port: u16,
    pub bound_port: Option<u16>,
    pub bound: bool,
    pub bind_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExporterHealthStats {
    pub exporter_ip: String,
    pub protocol_key: String, // e.g. "netflow_v5", "netflow_v9", "ipfix", "sflow", "syslog", "snmp_trap"
    pub datagrams_received: u64,
    pub decoded_records: u64,
    pub reported_packets: u64,
    pub reported_octets: u64,
    pub adjusted_octets: u64,
    pub malformed_datagrams: u64,
    pub truncated_datagrams: u64,
    pub unsupported_datagrams: u64,
    pub missing_template_packets: u64,
    pub active_templates: usize,
    #[serde(default)]
    pub expired_templates: u64,
    #[serde(default)]
    pub template_refreshes: u64,
    pub last_seen_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateFieldSpec {
    pub field_type: u16,
    pub length: u16,
    pub enterprise: u32,
}

#[derive(Debug, Clone)]
pub struct CachedFlowTemplate {
    pub exporter_ip: String,
    pub version: u16,
    pub domain_id: u32,
    pub template_id: u16,
    pub fields: Vec<TemplateFieldSpec>,
    pub sampling_rate: u32,
    pub is_options_template: bool,
    pub updated_at_utc: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct FlowDecoderState {
    pub templates: HashMap<(String, u16, u32, u16), CachedFlowTemplate>,
    pub template_ttl_secs: i64,
    pub exporters: HashMap<(String, String), ExporterHealthStats>,
    pub sampling_rates: HashMap<(String, u16, u32), u32>,
}

impl FlowDecoderState {
    pub fn new(template_ttl_secs: i64) -> Self {
        Self {
            templates: HashMap::new(),
            template_ttl_secs: template_ttl_secs.max(10),
            exporters: HashMap::new(),
            sampling_rates: HashMap::new(),
        }
    }

    pub fn export_templates(&self) -> Vec<CachedFlowTemplate> {
        self.templates.values().cloned().collect()
    }

    pub fn load_templates(&mut self, templates: Vec<CachedFlowTemplate>) {
        for t in templates {
            if t.sampling_rate > 1 {
                self.sampling_rates
                    .insert((t.exporter_ip.clone(), t.version, t.domain_id), t.sampling_rate);
            }
            self.templates
                .insert((t.exporter_ip.clone(), t.version, t.domain_id, t.template_id), t);
        }
        let mut counts: HashMap<(String, u16), usize> = HashMap::new();
        for ((exp, ver, _, _), _) in &self.templates {
            *counts.entry((exp.clone(), *ver)).or_default() += 1;
        }
        for ((exp, pkey), st) in self.exporters.iter_mut() {
            let ver = match pkey.as_str() {
                "netflow_v9" => 9,
                "ipfix" => 10,
                _ => 0,
            };
            if ver > 0 {
                st.active_templates = counts.get(&(exp.clone(), ver)).copied().unwrap_or(0);
            }
        }
    }

    pub fn export_exporters(&self) -> Vec<ExporterHealthStats> {
        self.exporters.values().cloned().collect()
    }

    pub fn load_exporters(&mut self, exporters: Vec<ExporterHealthStats>) {
        for e in exporters {
            self.exporters
                .insert((e.exporter_ip.clone(), e.protocol_key.clone()), e);
        }
    }

    fn exporter_mut(&mut self, exporter_ip: &str, proto_key: &str, now_iso: &str) -> &mut ExporterHealthStats {
        let e = self
            .exporters
            .entry((exporter_ip.to_string(), proto_key.to_string()))
            .or_insert_with(|| ExporterHealthStats {
                exporter_ip: exporter_ip.to_string(),
                protocol_key: proto_key.to_string(),
                ..Default::default()
            });
        e.last_seen_utc = now_iso.to_string();
        e
    }

    pub fn expire_stale_templates(&mut self, now: DateTime<Utc>) -> usize {
        let ttl = ChronoDuration::seconds(self.template_ttl_secs.max(10));
        let mut expired_counts: HashMap<(String, u16), u64> = HashMap::new();
        let mut total_expired = 0usize;
        self.templates.retain(|(exp, ver, _, _), t| {
            let keep = now - t.updated_at_utc <= ttl;
            if !keep {
                *expired_counts.entry((exp.clone(), *ver)).or_default() += 1;
                total_expired += 1;
            }
            keep
        });
        for ((exp, ver), cnt) in expired_counts {
            let pkey = match ver {
                9 => "netflow_v9",
                10 => "ipfix",
                _ => "netflow_unknown",
            };
            let entry = self
                .exporters
                .entry((exp.clone(), pkey.to_string()))
                .or_insert_with(|| ExporterHealthStats {
                    exporter_ip: exp,
                    protocol_key: pkey.to_string(),
                    ..Default::default()
                });
            entry.expired_templates = entry.expired_templates.saturating_add(cnt);
        }
        // Update active_templates counts
        let mut counts: HashMap<(String, u16), usize> = HashMap::new();
        for ((exp, ver, _, _), _) in &self.templates {
            *counts.entry((exp.clone(), *ver)).or_default() += 1;
        }
        for ((exp, pkey), st) in self.exporters.iter_mut() {
            let ver = match pkey.as_str() {
                "netflow_v9" => 9,
                "ipfix" => 10,
                _ => 0,
            };
            if ver > 0 {
                st.active_templates = counts.get(&(exp.clone(), ver)).copied().unwrap_or(0);
            }
        }
        total_expired
    }

    pub fn decode_flow_datagram(
        &mut self,
        socket_kind: &str,
        exporter_ip: &str,
        data: &[u8],
        now: DateTime<Utc>,
    ) -> (Vec<DecodedFlowRecord>, Option<DecodedNetworkEvent>) {
        self.expire_stale_templates(now);
        let now_iso = now.to_rfc3339();
        match socket_kind {
            "netflow" => (self.decode_netflow_or_ipfix(exporter_ip, data, now, &now_iso), None),
            "sflow" => (self.decode_sflow_v5(exporter_ip, data, &now_iso), None),
            "syslog" => {
                let ev = decode_syslog_packet(exporter_ip, data, &now_iso);
                let ex = self.exporter_mut(exporter_ip, "syslog", &now_iso);
                ex.datagrams_received += 1;
                ex.decoded_records += 1;
                (Vec::new(), Some(ev))
            }
            "trap" => {
                let ev = decode_snmp_trap_packet(exporter_ip, data, &now_iso);
                let ex = self.exporter_mut(exporter_ip, "snmp_trap", &now_iso);
                ex.datagrams_received += 1;
                ex.decoded_records += 1;
                (Vec::new(), Some(ev))
            }
            _ => {
                let ex = self.exporter_mut(exporter_ip, socket_kind, &now_iso);
                ex.datagrams_received += 1;
                ex.unsupported_datagrams += 1;
                (Vec::new(), None)
            }
        }
    }

    fn decode_netflow_or_ipfix(
        &mut self,
        exporter_ip: &str,
        data: &[u8],
        now: DateTime<Utc>,
        now_iso: &str,
    ) -> Vec<DecodedFlowRecord> {
        if data.len() < 2 {
            let ex = self.exporter_mut(exporter_ip, "netflow_unknown", now_iso);
            ex.datagrams_received += 1;
            ex.malformed_datagrams += 1;
            return Vec::new();
        }
        let ver = u16::from_be_bytes([data[0], data[1]]);
        match ver {
            5 => self.decode_netflow_v5(exporter_ip, data, now_iso),
            9 => self.decode_netflow_v9(exporter_ip, data, now, now_iso),
            10 => self.decode_ipfix(exporter_ip, data, now, now_iso),
            _ => {
                let ex = self.exporter_mut(exporter_ip, "netflow_unsupported", now_iso);
                ex.datagrams_received += 1;
                ex.unsupported_datagrams += 1;
                Vec::new()
            }
        }
    }

    fn decode_netflow_v5(
        &mut self,
        exporter_ip: &str,
        data: &[u8],
        now_iso: &str,
    ) -> Vec<DecodedFlowRecord> {
        if data.len() < 24 {
            let ex = self.exporter_mut(exporter_ip, "netflow_v5", now_iso);
            ex.datagrams_received += 1;
            ex.truncated_datagrams += 1;
            return Vec::new();
        }
        let declared_count = u16::from_be_bytes([data[2], data[3]]) as usize;
        let sampling_field = u16::from_be_bytes([data[22], data[23]]);
        let sampling_rate = (sampling_field & 0x3FFF).max(1) as u32;
        let body = &data[24..];
        let complete_in_pkt = body.len() / 48;
        let expected_exact = declared_count * 48;
        let is_truncated = declared_count == 0 || body.len() < expected_exact || body.len() % 48 != 0;

        let to_decode = complete_in_pkt.min(declared_count);
        let mut records = Vec::with_capacity(to_decode);
        let mut pkts_sum = 0u64;
        let mut bytes_sum = 0u64;
        let mut adj_sum = 0u64;

        for i in 0..to_decode {
            let rec = &body[i * 48..(i + 1) * 48];
            let src = Ipv4Addr::new(rec[0], rec[1], rec[2], rec[3]).to_string();
            let dst = Ipv4Addr::new(rec[4], rec[5], rec[6], rec[7]).to_string();
            let pkts = u32::from_be_bytes([rec[16], rec[17], rec[18], rec[19]]) as u64;
            let bytes = u32::from_be_bytes([rec[20], rec[21], rec[22], rec[23]]) as u64;
            let sport = u16::from_be_bytes([rec[32], rec[33]]);
            let dport = u16::from_be_bytes([rec[34], rec[35]]);
            let proto_num = rec[38];
            let transport = proto_name(proto_num);
            let adj_bytes = bytes.saturating_mul(sampling_rate as u64);

            pkts_sum = pkts_sum.saturating_add(pkts);
            bytes_sum = bytes_sum.saturating_add(bytes);
            adj_sum = adj_sum.saturating_add(adj_bytes);

            records.push(DecodedFlowRecord {
                protocol: "NetFlow v5".into(),
                version_key: "netflow_v5".into(),
                exporter_ip: exporter_ip.to_string(),
                observation_domain: 0,
                src_ip: src.clone(),
                dst_ip: dst.clone(),
                src_port: sport,
                dst_port: dport,
                transport_proto: transport.clone(),
                bytes,
                packets: pkts,
                sampling_rate,
                adjusted_bytes: adj_bytes,
                summary: format!("{src}:{sport} -> {dst}:{dport} ({transport}, {bytes} B, {pkts} pkts)"),
                timestamp_utc: now_iso.to_string(),
            });
        }

        let ex = self.exporter_mut(exporter_ip, "netflow_v5", now_iso);
        ex.datagrams_received += 1;
        ex.decoded_records += records.len() as u64;
        ex.reported_packets += pkts_sum;
        ex.reported_octets += bytes_sum;
        ex.adjusted_octets += adj_sum;
        if is_truncated {
            ex.truncated_datagrams += 1;
        }
        records
    }

    fn decode_netflow_v9(
        &mut self,
        exporter_ip: &str,
        data: &[u8],
        now: DateTime<Utc>,
        now_iso: &str,
    ) -> Vec<DecodedFlowRecord> {
        if data.len() < 20 {
            let ex = self.exporter_mut(exporter_ip, "netflow_v9", now_iso);
            ex.datagrams_received += 1;
            ex.truncated_datagrams += 1;
            return Vec::new();
        }
        let source_id = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
        let mut records = Vec::new();
        let mut missing_tpl = false;
        let mut malformed = false;
        let mut tpl_refreshes = 0u64;
        let mut pos = 20usize;

        while pos + 4 <= data.len() {
            let flowset_id = u16::from_be_bytes([data[pos], data[pos + 1]]);
            let flowset_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
            if flowset_len < 4 || pos + flowset_len > data.len() {
                malformed = true;
                break;
            }
            let body = &data[pos + 4..pos + flowset_len];
            pos += flowset_len;

            if flowset_id == 0 {
                // Template FlowSet
                let mut tpos = 0usize;
                while tpos + 4 <= body.len() {
                    let tpl_id = u16::from_be_bytes([body[tpos], body[tpos + 1]]);
                    let field_cnt = u16::from_be_bytes([body[tpos + 2], body[tpos + 3]]) as usize;
                    tpos += 4;
                    if tpl_id < 256 || tpos + field_cnt * 4 > body.len() {
                        break;
                    }
                    let mut fields = Vec::with_capacity(field_cnt);
                    for f in 0..field_cnt {
                        let base = tpos + f * 4;
                        let ft = u16::from_be_bytes([body[base], body[base + 1]]);
                        let fl = u16::from_be_bytes([body[base + 2], body[base + 3]]);
                        fields.push(TemplateFieldSpec {
                            field_type: ft,
                            length: fl,
                            enterprise: 0,
                        });
                    }
                    tpos += field_cnt * 4;
                    let key = (exporter_ip.to_string(), 9, source_id, tpl_id);
                    if self.templates.contains_key(&key) {
                        tpl_refreshes += 1;
                    }
                    let sr = self
                        .sampling_rates
                        .get(&(exporter_ip.to_string(), 9, source_id))
                        .copied()
                        .unwrap_or(1);
                    self.templates.insert(
                        key,
                        CachedFlowTemplate {
                            exporter_ip: exporter_ip.to_string(),
                            version: 9,
                            domain_id: source_id,
                            template_id: tpl_id,
                            fields,
                            sampling_rate: sr,
                            is_options_template: false,
                            updated_at_utc: now,
                        },
                    );
                }
            } else if flowset_id == 1 {
                // NetFlow v9 Options Template FlowSet (RFC 3954)
                let mut tpos = 0usize;
                while tpos + 6 <= body.len() {
                    let tpl_id = u16::from_be_bytes([body[tpos], body[tpos + 1]]);
                    let scope_len = u16::from_be_bytes([body[tpos + 2], body[tpos + 3]]) as usize;
                    let opt_len = u16::from_be_bytes([body[tpos + 4], body[tpos + 5]]) as usize;
                    tpos += 6;
                    if tpl_id < 256 || scope_len % 4 != 0 || opt_len % 4 != 0 || tpos + scope_len + opt_len > body.len() {
                        break;
                    }
                    let total_fields = (scope_len + opt_len) / 4;
                    let mut fields = Vec::with_capacity(total_fields);
                    for f in 0..total_fields {
                        let base = tpos + f * 4;
                        let ft = u16::from_be_bytes([body[base], body[base + 1]]);
                        let fl = u16::from_be_bytes([body[base + 2], body[base + 3]]);
                        fields.push(TemplateFieldSpec {
                            field_type: ft,
                            length: fl,
                            enterprise: 0,
                        });
                    }
                    tpos += scope_len + opt_len;
                    let key = (exporter_ip.to_string(), 9, source_id, tpl_id);
                    if self.templates.contains_key(&key) {
                        tpl_refreshes += 1;
                    }
                    let sr = self
                        .sampling_rates
                        .get(&(exporter_ip.to_string(), 9, source_id))
                        .copied()
                        .unwrap_or(1);
                    self.templates.insert(
                        key,
                        CachedFlowTemplate {
                            exporter_ip: exporter_ip.to_string(),
                            version: 9,
                            domain_id: source_id,
                            template_id: tpl_id,
                            fields,
                            sampling_rate: sr,
                            is_options_template: true,
                            updated_at_utc: now,
                        },
                    );
                }
            } else if flowset_id >= 256 {
                let tpl_opt = self
                    .templates
                    .get(&(exporter_ip.to_string(), 9, source_id, flowset_id))
                    .cloned();
                let Some(tpl) = tpl_opt else {
                    missing_tpl = true;
                    continue;
                };
                let rec_len: usize = tpl.fields.iter().map(|f| f.length as usize).sum();
                if rec_len == 0 {
                    malformed = true;
                    continue;
                }
                let count = body.len() / rec_len;
                if tpl.is_options_template {
                    for i in 0..count {
                        let slice = &body[i * rec_len..(i + 1) * rec_len];
                        if let Some(rate) = decode_options_sampling_rate(&tpl.fields, slice) {
                            self.sampling_rates
                                .insert((exporter_ip.to_string(), 9, source_id), rate);
                            for ((exp, ver, dom, _), cached) in self.templates.iter_mut() {
                                if exp == exporter_ip && *ver == 9 && *dom == source_id {
                                    cached.sampling_rate = rate;
                                }
                            }
                        }
                    }
                    continue;
                }
                let domain_rate = self
                    .sampling_rates
                    .get(&(exporter_ip.to_string(), 9, source_id))
                    .copied()
                    .unwrap_or(tpl.sampling_rate)
                    .max(1);
                for i in 0..count {
                    let slice = &body[i * rec_len..(i + 1) * rec_len];
                    if let Some(mut rec) = decode_templated_record(
                        "NetFlow v9",
                        "netflow_v9",
                        exporter_ip,
                        source_id,
                        &tpl.fields,
                        slice,
                        now_iso,
                    ) {
                        let effective_rate = rec.sampling_rate.max(domain_rate).max(1);
                        rec.sampling_rate = effective_rate;
                        rec.adjusted_bytes = rec.bytes.saturating_mul(effective_rate as u64);
                        records.push(rec);
                    }
                }
            }
        }

        let pkts_sum: u64 = records.iter().map(|r| r.packets).sum();
        let bytes_sum: u64 = records.iter().map(|r| r.bytes).sum();
        let adj_sum: u64 = records.iter().map(|r| r.adjusted_bytes).sum();
        let tpl_cnt = self
            .templates
            .keys()
            .filter(|(exp, ver, _, _)| exp == exporter_ip && *ver == 9)
            .count();

        let ex = self.exporter_mut(exporter_ip, "netflow_v9", now_iso);
        ex.datagrams_received += 1;
        ex.decoded_records += records.len() as u64;
        ex.reported_packets += pkts_sum;
        ex.reported_octets += bytes_sum;
        ex.adjusted_octets += adj_sum;
        ex.active_templates = tpl_cnt;
        ex.template_refreshes += tpl_refreshes;
        if missing_tpl {
            ex.missing_template_packets += 1;
        }
        if malformed {
            ex.malformed_datagrams += 1;
        }
        records
    }

    fn decode_ipfix(
        &mut self,
        exporter_ip: &str,
        data: &[u8],
        now: DateTime<Utc>,
        now_iso: &str,
    ) -> Vec<DecodedFlowRecord> {
        if data.len() < 16 {
            let ex = self.exporter_mut(exporter_ip, "ipfix", now_iso);
            ex.datagrams_received += 1;
            ex.truncated_datagrams += 1;
            return Vec::new();
        }
        let msg_len = u16::from_be_bytes([data[2], data[3]]) as usize;
        let domain_id = u32::from_be_bytes([data[12], data[13], data[14], data[15]]);
        let end = msg_len.min(data.len());
        let mut records = Vec::new();
        let mut missing_tpl = false;
        let mut malformed = msg_len > data.len();
        let mut tpl_refreshes = 0u64;
        let mut pos = 16usize;

        while pos + 4 <= end {
            let set_id = u16::from_be_bytes([data[pos], data[pos + 1]]);
            let set_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
            if set_len < 4 || pos + set_len > end {
                malformed = true;
                break;
            }
            let body = &data[pos + 4..pos + set_len];
            pos += set_len;

            if set_id == 2 || set_id == 3 {
                // IPFIX Template Set (2) or Options Template Set (3)
                let is_opts = set_id == 3;
                let hdr_size = if is_opts { 6 } else { 4 };
                let mut tpos = 0usize;
                while tpos + hdr_size <= body.len() {
                    let tpl_id = u16::from_be_bytes([body[tpos], body[tpos + 1]]);
                    let field_cnt = u16::from_be_bytes([body[tpos + 2], body[tpos + 3]]) as usize;
                    tpos += hdr_size;
                    if tpl_id < 256 {
                        break;
                    }
                    let mut fields = Vec::with_capacity(field_cnt);
                    for _ in 0..field_cnt {
                        if tpos + 4 > body.len() {
                            malformed = true;
                            break;
                        }
                        let raw_ft = u16::from_be_bytes([body[tpos], body[tpos + 1]]);
                        let fl = u16::from_be_bytes([body[tpos + 2], body[tpos + 3]]);
                        tpos += 4;
                        let is_ent = (raw_ft & 0x8000) != 0;
                        let ft = raw_ft & 0x7FFF;
                        let ent = if is_ent {
                            if tpos + 4 > body.len() {
                                malformed = true;
                                break;
                            }
                            let e = u32::from_be_bytes([body[tpos], body[tpos + 1], body[tpos + 2], body[tpos + 3]]);
                            tpos += 4;
                            e
                        } else {
                            0
                        };
                        fields.push(TemplateFieldSpec {
                            field_type: ft,
                            length: fl,
                            enterprise: ent,
                        });
                    }
                    let key = (exporter_ip.to_string(), 10, domain_id, tpl_id);
                    if self.templates.contains_key(&key) {
                        tpl_refreshes += 1;
                    }
                    let sr = self
                        .sampling_rates
                        .get(&(exporter_ip.to_string(), 10, domain_id))
                        .copied()
                        .unwrap_or(1);
                    self.templates.insert(
                        key,
                        CachedFlowTemplate {
                            exporter_ip: exporter_ip.to_string(),
                            version: 10,
                            domain_id,
                            template_id: tpl_id,
                            fields,
                            sampling_rate: sr,
                            is_options_template: is_opts,
                            updated_at_utc: now,
                        },
                    );
                }
            } else if set_id >= 256 {
                let tpl_opt = self
                    .templates
                    .get(&(exporter_ip.to_string(), 10, domain_id, set_id))
                    .cloned();
                let Some(tpl) = tpl_opt else {
                    missing_tpl = true;
                    continue;
                };
                let fixed_len: usize = tpl.fields.iter().map(|f| f.length as usize).sum();
                if fixed_len == 0 || tpl.fields.iter().any(|f| f.length == 0xFFFF) {
                    continue;
                }
                let count = body.len() / fixed_len;
                if tpl.is_options_template {
                    for i in 0..count {
                        let slice = &body[i * fixed_len..(i + 1) * fixed_len];
                        if let Some(rate) = decode_options_sampling_rate(&tpl.fields, slice) {
                            self.sampling_rates
                                .insert((exporter_ip.to_string(), 10, domain_id), rate);
                            for ((exp, ver, dom, _), cached) in self.templates.iter_mut() {
                                if exp == exporter_ip && *ver == 10 && *dom == domain_id {
                                    cached.sampling_rate = rate;
                                }
                            }
                        }
                    }
                    continue;
                }
                let domain_rate = self
                    .sampling_rates
                    .get(&(exporter_ip.to_string(), 10, domain_id))
                    .copied()
                    .unwrap_or(tpl.sampling_rate)
                    .max(1);
                for i in 0..count {
                    let slice = &body[i * fixed_len..(i + 1) * fixed_len];
                    if let Some(mut rec) = decode_templated_record(
                        "IPFIX",
                        "ipfix",
                        exporter_ip,
                        domain_id,
                        &tpl.fields,
                        slice,
                        now_iso,
                    ) {
                        let effective_rate = rec.sampling_rate.max(domain_rate).max(1);
                        rec.sampling_rate = effective_rate;
                        rec.adjusted_bytes = rec.bytes.saturating_mul(effective_rate as u64);
                        records.push(rec);
                    }
                }
            }
        }

        let pkts_sum: u64 = records.iter().map(|r| r.packets).sum();
        let bytes_sum: u64 = records.iter().map(|r| r.bytes).sum();
        let adj_sum: u64 = records.iter().map(|r| r.adjusted_bytes).sum();
        let tpl_cnt = self
            .templates
            .keys()
            .filter(|(exp, ver, _, _)| exp == exporter_ip && *ver == 10)
            .count();

        let ex = self.exporter_mut(exporter_ip, "ipfix", now_iso);
        ex.datagrams_received += 1;
        ex.decoded_records += records.len() as u64;
        ex.reported_packets += pkts_sum;
        ex.reported_octets += bytes_sum;
        ex.adjusted_octets += adj_sum;
        ex.active_templates = tpl_cnt;
        ex.template_refreshes += tpl_refreshes;
        if missing_tpl {
            ex.missing_template_packets += 1;
        }
        if malformed {
            ex.malformed_datagrams += 1;
        }
        records
    }

    fn decode_sflow_v5(
        &mut self,
        exporter_ip: &str,
        data: &[u8],
        now_iso: &str,
    ) -> Vec<DecodedFlowRecord> {
        // sFlow v5 header: version(4)=5, addr_type(4)=1(v4)|2(v6), addr(4 or 16), sub_agent(4), seq(4), uptime(4), num_samples(4)
        if data.len() < 28 {
            let ex = self.exporter_mut(exporter_ip, "sflow", now_iso);
            ex.datagrams_received += 1;
            ex.malformed_datagrams += 1;
            return Vec::new();
        }
        let ver = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        if ver != 5 {
            let ex = self.exporter_mut(exporter_ip, "sflow", now_iso);
            ex.datagrams_received += 1;
            ex.unsupported_datagrams += 1;
            return Vec::new();
        }
        let addr_type = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let mut pos = match addr_type {
            1 => 8 + 4,
            2 => 8 + 16,
            _ => {
                let ex = self.exporter_mut(exporter_ip, "sflow", now_iso);
                ex.datagrams_received += 1;
                ex.malformed_datagrams += 1;
                return Vec::new();
            }
        };
        if pos + 16 > data.len() {
            let ex = self.exporter_mut(exporter_ip, "sflow", now_iso);
            ex.datagrams_received += 1;
            ex.truncated_datagrams += 1;
            return Vec::new();
        }
        let sub_agent = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        pos += 12; // sub_agent + seq + uptime
        let num_samples = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;

        let mut records = Vec::new();
        let mut malformed = false;
        for _ in 0..num_samples.min(128) {
            if pos + 8 > data.len() {
                malformed = true;
                break;
            }
            let sample_format = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
            let sample_len = u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]) as usize;
            pos += 8;
            if pos + sample_len > data.len() {
                malformed = true;
                break;
            }
            let sbody = &data[pos..pos + sample_len];
            pos += sample_len;

            // Flow sample (enterprise=0, format=1)
            if sample_format == 1 && sbody.len() >= 32 {
                let sampling_rate = u32::from_be_bytes([sbody[8], sbody[9], sbody[10], sbody[11]]).max(1);
                let num_recs = u32::from_be_bytes([sbody[28], sbody[29], sbody[30], sbody[31]]) as usize;
                let mut rpos = 32usize;
                for _ in 0..num_recs.min(32) {
                    if rpos + 8 > sbody.len() {
                        break;
                    }
                    let rec_fmt = u32::from_be_bytes([sbody[rpos], sbody[rpos + 1], sbody[rpos + 2], sbody[rpos + 3]]);
                    let rec_len = u32::from_be_bytes([sbody[rpos + 4], sbody[rpos + 5], sbody[rpos + 6], sbody[rpos + 7]]) as usize;
                    rpos += 8;
                    if rpos + rec_len > sbody.len() {
                        break;
                    }
                    let fbody = &sbody[rpos..rpos + rec_len];
                    rpos += rec_len;
                    // Raw Packet Header (format == 1): header_protocol(4)=1(Ethernet), frame_len(4), stripped(4), header_len(4), bytes...
                    if rec_fmt == 1 && fbody.len() >= 16 {
                        let frame_len = u32::from_be_bytes([fbody[4], fbody[5], fbody[6], fbody[7]]) as u64;
                        let hdr_len = u32::from_be_bytes([fbody[12], fbody[13], fbody[14], fbody[15]]) as usize;
                        let pkt_bytes = &fbody[16..fbody.len().min(16 + hdr_len)];
                        let (src_ip, dst_ip, sport, dport, transport) = parse_ethernet_l3_l4(pkt_bytes, exporter_ip);
                        let adj_bytes = frame_len.saturating_mul(sampling_rate as u64);
                        records.push(DecodedFlowRecord {
                            protocol: "sFlow v5".into(),
                            version_key: "sflow".into(),
                            exporter_ip: exporter_ip.to_string(),
                            observation_domain: sub_agent,
                            src_ip: src_ip.clone(),
                            dst_ip: dst_ip.clone(),
                            src_port: sport,
                            dst_port: dport,
                            transport_proto: transport.clone(),
                            bytes: frame_len,
                            packets: 1,
                            sampling_rate,
                            adjusted_bytes: adj_bytes,
                            summary: format!("{src_ip}:{sport} -> {dst_ip}:{dport} ({transport}, {frame_len} B x {sampling_rate})"),
                            timestamp_utc: now_iso.to_string(),
                        });
                    }
                }
            }
        }

        let pkts_sum: u64 = records.iter().map(|r| r.packets).sum();
        let bytes_sum: u64 = records.iter().map(|r| r.bytes).sum();
        let adj_sum: u64 = records.iter().map(|r| r.adjusted_bytes).sum();
        let ex = self.exporter_mut(exporter_ip, "sflow", now_iso);
        ex.datagrams_received += 1;
        ex.decoded_records += records.len() as u64;
        ex.reported_packets += pkts_sum;
        ex.reported_octets += bytes_sum;
        ex.adjusted_octets += adj_sum;
        if malformed {
            ex.malformed_datagrams += 1;
        }
        records
    }
}

fn proto_name(num: u8) -> String {
    match num {
        1 => "ICMP".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        47 => "GRE".into(),
        50 => "ESP".into(),
        58 => "ICMPv6".into(),
        n => format!("PROTO_{n}"),
    }
}

fn read_uint_be(slice: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in slice.iter().take(8) {
        v = (v << 8) | b as u64;
    }
    v
}

fn decode_options_sampling_rate(fields: &[TemplateFieldSpec], slice: &[u8]) -> Option<u32> {
    let mut pos = 0usize;
    for f in fields {
        let len = f.length as usize;
        if pos + len > slice.len() {
            return None;
        }
        let val = &slice[pos..pos + len];
        pos += len;
        if f.enterprise == 0 && matches!(f.field_type, 34 | 50 | 305) {
            let v = read_uint_be(val);
            if v > 0 {
                return Some(u32::try_from(v).unwrap_or(u32::MAX));
            }
        }
    }
    None
}

fn decode_templated_record(
    protocol_label: &str,
    version_key: &str,
    exporter_ip: &str,
    domain_id: u32,
    fields: &[TemplateFieldSpec],
    slice: &[u8],
    now_iso: &str,
) -> Option<DecodedFlowRecord> {
    let mut pos = 0usize;
    let mut src_ip = String::new();
    let mut dst_ip = String::new();
    let mut sport = 0u16;
    let mut dport = 0u16;
    let mut bytes = 0u64;
    let mut packets = 0u64;
    let mut proto_num = 0u8;
    let mut sampling_rate = 1u32;

    for f in fields {
        let len = f.length as usize;
        if pos + len > slice.len() {
            return None;
        }
        let val = &slice[pos..pos + len];
        pos += len;
        if f.enterprise != 0 {
            continue;
        }
        match f.field_type {
            1 | 85 | 231 => bytes = bytes.saturating_add(read_uint_be(val)),
            2 | 86 => packets = packets.saturating_add(read_uint_be(val)),
            4 => {
                if !val.is_empty() {
                    proto_num = val[0];
                }
            }
            7 if len >= 2 => sport = u16::from_be_bytes([val[0], val[1]]),
            8 if len == 4 => src_ip = Ipv4Addr::new(val[0], val[1], val[2], val[3]).to_string(),
            11 if len >= 2 => dport = u16::from_be_bytes([val[0], val[1]]),
            12 if len == 4 => dst_ip = Ipv4Addr::new(val[0], val[1], val[2], val[3]).to_string(),
            27 if len == 16 => {
                let arr: [u8; 16] = val.try_into().unwrap();
                src_ip = Ipv6Addr::from(arr).to_string();
            }
            28 if len == 16 => {
                let arr: [u8; 16] = val.try_into().unwrap();
                dst_ip = Ipv6Addr::from(arr).to_string();
            }
            34 | 50 | 305 => {
                let v = read_uint_be(val);
                if v > 0 {
                    sampling_rate = u32::try_from(v).unwrap_or(u32::MAX);
                }
            }
            _ => {}
        }
    }
    if src_ip.is_empty() {
        src_ip = exporter_ip.to_string();
    }
    if dst_ip.is_empty() {
        dst_ip = "0.0.0.0".into();
    }
    let transport = proto_name(proto_num);
    let adjusted_bytes = bytes.saturating_mul(sampling_rate as u64);
    Some(DecodedFlowRecord {
        protocol: protocol_label.into(),
        version_key: version_key.into(),
        exporter_ip: exporter_ip.to_string(),
        observation_domain: domain_id,
        src_ip: src_ip.clone(),
        dst_ip: dst_ip.clone(),
        src_port: sport,
        dst_port: dport,
        transport_proto: transport.clone(),
        bytes,
        packets,
        sampling_rate,
        adjusted_bytes,
        summary: format!("{src_ip}:{sport} -> {dst_ip}:{dport} ({transport}, {bytes} B, {packets} pkts)"),
        timestamp_utc: now_iso.to_string(),
    })
}

fn parse_ethernet_l3_l4(pkt: &[u8], fallback_ip: &str) -> (String, String, u16, u16, String) {
    if pkt.len() < 14 {
        return (fallback_ip.to_string(), "unknown".into(), 0, 0, "ETH".into());
    }
    let mut off = 14usize;
    let mut ethertype = u16::from_be_bytes([pkt[12], pkt[13]]);
    if ethertype == 0x8100 && pkt.len() >= 18 {
        ethertype = u16::from_be_bytes([pkt[16], pkt[17]]);
        off = 18;
    }
    if ethertype == 0x0800 && pkt.len() >= off + 20 {
        let ihl = ((pkt[off] & 0x0F) as usize * 4).max(20);
        let proto = pkt[off + 9];
        let src = Ipv4Addr::new(pkt[off + 12], pkt[off + 13], pkt[off + 14], pkt[off + 15]).to_string();
        let dst = Ipv4Addr::new(pkt[off + 16], pkt[off + 17], pkt[off + 18], pkt[off + 19]).to_string();
        let l4 = off + ihl;
        let (sp, dp) = if (proto == 6 || proto == 17) && pkt.len() >= l4 + 4 {
            (
                u16::from_be_bytes([pkt[l4], pkt[l4 + 1]]),
                u16::from_be_bytes([pkt[l4 + 2], pkt[l4 + 3]]),
            )
        } else {
            (0, 0)
        };
        return (src, dst, sp, dp, proto_name(proto));
    }
    (fallback_ip.to_string(), "unknown".into(), 0, 0, format!("0x{ethertype:04x}"))
}

fn severity_name(sev: u8) -> &'static str {
    match sev {
        0 => "emergency",
        1 => "alert",
        2 => "critical",
        3 => "error",
        4 => "warning",
        5 => "notice",
        6 => "informational",
        _ => "debug",
    }
}

pub fn decode_syslog_packet(exporter_ip: &str, data: &[u8], now_iso: &str) -> DecodedNetworkEvent {
    let raw = String::from_utf8_lossy(data).trim().to_string();
    let (facility, severity_num, body) = if raw.starts_with('<') {
        if let Some(end_gt) = raw.find('>') {
            if let Ok(pri) = raw[1..end_gt].parse::<u16>() {
                (Some((pri >> 3) as u8), (pri & 7) as u8, raw[end_gt + 1..].trim())
            } else {
                (None, 5u8, raw.as_str())
            }
        } else {
            (None, 5u8, raw.as_str())
        }
    } else {
        (None, 5u8, raw.as_str())
    };

    let mut hostname = exporter_ip.to_string();
    let mut app_name = "syslog".to_string();
    let mut message = body.to_string();

    if let Some(after_ver) = body.strip_prefix("1 ") {
        // RFC 5424: TIMESTAMP HOST APP PROCID MSGID ...
        let parts: Vec<&str> = after_ver.splitn(6, ' ').collect();
        if parts.len() >= 3 {
            if parts[1] != "-" {
                hostname = parts[1].to_string();
            }
            if parts[2] != "-" {
                app_name = parts[2].to_string();
            }
            if parts.len() == 6 {
                message = parts[5].trim_start_matches("- ").to_string();
            }
        }
    } else if let Some((tag_part, msg_part)) = body.split_once(": ") {
        let words: Vec<&str> = tag_part.split_whitespace().collect();
        if let Some(last) = words.last() {
            app_name = last.split('[').next().unwrap_or(last).to_string();
        }
        if words.len() >= 4 {
            hostname = words[words.len() - 2].to_string();
        }
        message = msg_part.to_string();
    }

    DecodedNetworkEvent {
        source_kind: "syslog".into(),
        exporter_ip: exporter_ip.to_string(),
        facility,
        severity_num,
        severity_label: severity_name(severity_num).to_string(),
        hostname,
        app_name,
        trap_oid: None,
        raw_length: data.len(),
        message: message.chars().take(500).collect(),
        observed_at_utc: now_iso.to_string(),
    }
}

pub fn decode_snmp_trap_packet(exporter_ip: &str, data: &[u8], now_iso: &str) -> DecodedNetworkEvent {
    let mut trap_oid = None;
    // Scan BER OID tags (0x06, len) inside trap payload to extract well-known trap/enterprise OIDs.
    let mut i = 0usize;
    while i + 3 < data.len() {
        if data[i] == 0x06 {
            let len = data[i + 1] as usize;
            if len >= 2 && len <= 24 && i + 2 + len <= data.len() {
                if let Some(oid_str) = decode_ber_oid(&data[i + 2..i + 2 + len]) {
                    if oid_str != "1.3.6.1.2.1.1.3.0" && oid_str != "1.3.6.1.6.3.1.1.4.1.0" {
                        trap_oid = Some(oid_str);
                    }
                }
                i += 2 + len;
                continue;
            }
        }
        i += 1;
    }
    let summary = match &trap_oid {
        Some(oid) => format!("SNMP Trap OID {oid} ({} B) from {exporter_ip}", data.len()),
        None => format!("SNMP Trap BER ({} B) from {exporter_ip}", data.len()),
    };
    DecodedNetworkEvent {
        source_kind: "snmp_trap".into(),
        exporter_ip: exporter_ip.to_string(),
        facility: None,
        severity_num: 4,
        severity_label: "warning".into(),
        hostname: exporter_ip.to_string(),
        app_name: "snmptrap".into(),
        trap_oid,
        raw_length: data.len(),
        message: summary,
        observed_at_utc: now_iso.to_string(),
    }
}

fn decode_ber_oid(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let first = bytes[0];
    let mut parts = vec![(first / 40) as u32, (first % 40) as u32];
    let mut cur = 0u32;
    let mut in_sub = false;
    for &b in &bytes[1..] {
        cur = (cur << 7) | (b & 0x7F) as u32;
        if (b & 0x80) != 0 {
            in_sub = true;
        } else {
            parts.push(cur);
            cur = 0;
            in_sub = false;
        }
    }
    if in_sub {
        return None;
    }
    Some(
        parts
            .into_iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join("."),
    )
}

pub fn summarize_flow_records(
    records: &[DecodedFlowRecord],
    exporters: &HashMap<(String, String), ExporterHealthStats>,
    listeners: &HashMap<String, ReceiverBindStatus>,
) -> serde_json::Value {
    let mut src_map: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    let mut dst_map: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    let mut proto_map: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    let mut total_packets = 0u64;
    let mut total_bytes = 0u64;
    let mut total_adjusted_bytes = 0u64;

    for r in records {
        total_packets = total_packets.saturating_add(r.packets);
        total_bytes = total_bytes.saturating_add(r.bytes);
        total_adjusted_bytes = total_adjusted_bytes.saturating_add(r.adjusted_bytes);

        let s = src_map.entry(r.src_ip.clone()).or_default();
        s.0 += r.bytes;
        s.1 += r.packets;
        s.2 += r.adjusted_bytes;

        let d = dst_map.entry(r.dst_ip.clone()).or_default();
        d.0 += r.bytes;
        d.1 += r.packets;
        d.2 += r.adjusted_bytes;

        let pkey = if r.dst_port > 0 {
            format!("{}:{}", r.transport_proto, r.dst_port)
        } else {
            r.transport_proto.clone()
        };
        let p = proto_map.entry(pkey).or_default();
        p.0 += r.bytes;
        p.1 += r.packets;
        p.2 += r.adjusted_bytes;
    }

    let top_sort = |m: BTreeMap<String, (u64, u64, u64)>| -> Vec<serde_json::Value> {
        let mut v: Vec<(String, u64, u64, u64)> = m
            .into_iter()
            .map(|(k, (b, p, ab))| (k, b, p, ab))
            .collect();
        v.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| b.1.cmp(&a.1)).then_with(|| b.2.cmp(&a.2)));
        v.truncate(15);
        v.into_iter()
            .map(|(key, bytes, packets, adjusted_bytes)| {
                serde_json::json!({
                    "key": key,
                    "bytes": bytes,
                    "packets": packets,
                    "adjusted_bytes": adjusted_bytes
                })
            })
            .collect()
    };

    let mut exp_list: Vec<&ExporterHealthStats> = exporters.values().collect();
    exp_list.sort_by(|a, b| a.exporter_ip.cmp(&b.exporter_ip).then_with(|| a.protocol_key.cmp(&b.protocol_key)));

    let listener_ports: HashMap<String, u16> = listeners
        .iter()
        .filter_map(|(k, v)| v.bound_port.map(|p| (k.clone(), p)))
        .collect();

    serde_json::json!({
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "total_adjusted_bytes": total_adjusted_bytes,
        "listener_ports": listener_ports,
        "listener_status": listeners,
        "exporters": exp_list,
        "top_talkers": top_sort(src_map),
        "top_destinations": top_sort(dst_map),
        "top_protocols": top_sort(proto_map),
        "recent_records": records.iter().take(50).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn build_netflow_v5_packet(recs: &[([u8; 4], [u8; 4], u32, u32, u16, u8)]) -> Vec<u8> {
        let mut pkt = vec![0u8; 24 + recs.len() * 48];
        pkt[0..2].copy_from_slice(&5u16.to_be_bytes());
        pkt[2..4].copy_from_slice(&(recs.len() as u16).to_be_bytes());
        for (i, (src, dst, pkts, bytes, dport, proto)) in recs.iter().enumerate() {
            let r = &mut pkt[24 + i * 48..24 + (i + 1) * 48];
            r[0..4].copy_from_slice(src);
            r[4..8].copy_from_slice(dst);
            r[16..20].copy_from_slice(&pkts.to_be_bytes());
            r[20..24].copy_from_slice(&bytes.to_be_bytes());
            r[34..36].copy_from_slice(&dport.to_be_bytes());
            r[38] = *proto;
        }
        pkt
    }

    #[test]
    fn netflow_v5_decodes_all_records_exact_zeros_and_isolates_exporters() {
        let mut state = FlowDecoderState::new(300);
        let now = Utc::now();
        let pkt = build_netflow_v5_packet(&[
            ([10, 0, 0, 1], [10, 0, 0, 2], 5, 1000, 443, 6),
            ([10, 0, 0, 3], [10, 0, 0, 4], 8, 2000, 53, 17),
        ]);
        let (recs, ev) = state.decode_flow_datagram("netflow", "192.0.2.10", &pkt, now);
        assert!(ev.is_none());
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].bytes + recs[1].bytes, 3000);
        assert!(state.exporters.contains_key(&("192.0.2.10".into(), "netflow_v5".into())));
        assert!(!state.exporters.contains_key(&("192.0.2.10".into(), "netflow_v9".into())));
        assert!(!state.exporters.contains_key(&("192.0.2.99".into(), "netflow_v5".into())));

        // Zero counters stay zero (no max(data.len()) or max(1) inflation!)
        let zero_pkt = build_netflow_v5_packet(&[([10, 0, 0, 5], [10, 0, 0, 6], 0, 0, 80, 6)]);
        let (zrecs, _) = state.decode_flow_datagram("netflow", "192.0.2.11", &zero_pkt, now);
        assert_eq!(zrecs[0].bytes, 0);
        assert_eq!(zrecs[0].packets, 0);

        // Syslog contributes zero flow records
        let (srecs, sev) = state.decode_flow_datagram("syslog", "192.0.2.10", b"<134>1 2026-12-09T00:00:00Z fw1 sshd - - - Failed password", now);
        assert!(srecs.is_empty());
        assert_eq!(sev.unwrap().severity_label, "informational");

        // Truncated packet increments diagnostic counter
        let (_, _) = state.decode_flow_datagram("netflow", "192.0.2.10", &pkt[..40], now);
        assert_eq!(state.exporters[&("192.0.2.10".into(), "netflow_v5".into())].truncated_datagrams, 1);
    }

    #[test]
    fn netflow_v9_templates_isolate_exporters_and_count_missing_templates() {
        let mut state = FlowDecoderState::new(300);
        let now = Utc::now();
        // Template FlowSet (ID 0): template 256 -> src_ip(8,4), dst_ip(12,4), bytes(1,4), pkts(2,4)
        let mut tpl_pkt = vec![0u8; 20 + 24];
        tpl_pkt[0..2].copy_from_slice(&9u16.to_be_bytes());
        tpl_pkt[2..4].copy_from_slice(&1u16.to_be_bytes());
        tpl_pkt[16..20].copy_from_slice(&1u32.to_be_bytes()); // source_id = 1
        tpl_pkt[20..22].copy_from_slice(&0u16.to_be_bytes()); // FlowSet ID 0
        tpl_pkt[22..24].copy_from_slice(&24u16.to_be_bytes()); // length
        tpl_pkt[24..26].copy_from_slice(&256u16.to_be_bytes()); // template id 256
        tpl_pkt[26..28].copy_from_slice(&4u16.to_be_bytes()); // 4 fields
        let fields = [(8u16, 4u16), (12, 4), (1, 4), (2, 4)];
        for (i, (ft, fl)) in fields.iter().enumerate() {
            let off = 28 + i * 4;
            tpl_pkt[off..off + 2].copy_from_slice(&ft.to_be_bytes());
            tpl_pkt[off + 2..off + 4].copy_from_slice(&fl.to_be_bytes());
        }
        state.decode_flow_datagram("netflow", "10.1.1.1", &tpl_pkt, now);

        // Data FlowSet 256 for exporter A succeeds
        let mut data_pkt = vec![0u8; 20 + 20];
        data_pkt[0..2].copy_from_slice(&9u16.to_be_bytes());
        data_pkt[2..4].copy_from_slice(&1u16.to_be_bytes());
        data_pkt[16..20].copy_from_slice(&1u32.to_be_bytes());
        data_pkt[20..22].copy_from_slice(&256u16.to_be_bytes());
        data_pkt[22..24].copy_from_slice(&20u16.to_be_bytes());
        data_pkt[24..28].copy_from_slice(&[1, 2, 3, 4]);
        data_pkt[28..32].copy_from_slice(&[5, 6, 7, 8]);
        data_pkt[32..36].copy_from_slice(&4500u32.to_be_bytes());
        data_pkt[36..40].copy_from_slice(&9u32.to_be_bytes());

        let (a_recs, _) = state.decode_flow_datagram("netflow", "10.1.1.1", &data_pkt, now);
        assert_eq!(a_recs.len(), 1);
        assert_eq!(a_recs[0].bytes, 4500);

        // Same Data FlowSet 256 from exporter B (no template registered for B!) increments missing_template_packets
        let (b_recs, _) = state.decode_flow_datagram("netflow", "10.1.1.2", &data_pkt, now);
        assert!(b_recs.is_empty());
        assert_eq!(state.exporters[&("10.1.1.2".into(), "netflow_v9".into())].missing_template_packets, 1);

        // Template refresh + Options sampling interval + export/reload + expiry
        state.decode_flow_datagram("netflow", "10.1.1.1", &tpl_pkt, now);
        assert_eq!(state.exporters[&("10.1.1.1".into(), "netflow_v9".into())].template_refreshes, 1);

        // Options Template FlowSet (ID 1): tpl 260 -> scope=domain(1,4), option=sampling_interval(34,4)
        let mut opt_tpl = vec![0u8; 20 + 18];
        opt_tpl[0..2].copy_from_slice(&9u16.to_be_bytes());
        opt_tpl[2..4].copy_from_slice(&1u16.to_be_bytes());
        opt_tpl[16..20].copy_from_slice(&1u32.to_be_bytes());
        opt_tpl[20..22].copy_from_slice(&1u16.to_be_bytes()); // FlowSet ID 1
        opt_tpl[22..24].copy_from_slice(&18u16.to_be_bytes());
        opt_tpl[24..26].copy_from_slice(&260u16.to_be_bytes());
        opt_tpl[26..28].copy_from_slice(&4u16.to_be_bytes()); // scope_len
        opt_tpl[28..30].copy_from_slice(&4u16.to_be_bytes()); // opt_len
        opt_tpl[30..32].copy_from_slice(&1u16.to_be_bytes());
        opt_tpl[32..34].copy_from_slice(&4u16.to_be_bytes());
        opt_tpl[34..36].copy_from_slice(&34u16.to_be_bytes()); // SAMPLING_INTERVAL
        opt_tpl[36..38].copy_from_slice(&4u16.to_be_bytes());
        state.decode_flow_datagram("netflow", "10.1.1.1", &opt_tpl, now);

        // Options Data FlowSet 260: scope=1, sampling_interval=100
        let mut opt_data = vec![0u8; 20 + 12];
        opt_data[0..2].copy_from_slice(&9u16.to_be_bytes());
        opt_data[2..4].copy_from_slice(&1u16.to_be_bytes());
        opt_data[16..20].copy_from_slice(&1u32.to_be_bytes());
        opt_data[20..22].copy_from_slice(&260u16.to_be_bytes());
        opt_data[22..24].copy_from_slice(&12u16.to_be_bytes());
        opt_data[24..28].copy_from_slice(&1u32.to_be_bytes());
        opt_data[28..32].copy_from_slice(&100u32.to_be_bytes());
        let (opt_recs, _) = state.decode_flow_datagram("netflow", "10.1.1.1", &opt_data, now);
        assert!(opt_recs.is_empty(), "options records do not add traffic flows");

        let (sampled_recs, _) = state.decode_flow_datagram("netflow", "10.1.1.1", &data_pkt, now);
        assert_eq!(sampled_recs[0].sampling_rate, 100);
        assert_eq!(sampled_recs[0].adjusted_bytes, 450_000);

        // Simulate restart: export templates + exporters into fresh state
        let saved_tpls = state.export_templates();
        let saved_exps = state.export_exporters();
        let mut restarted = FlowDecoderState::new(300);
        restarted.load_templates(saved_tpls);
        restarted.load_exporters(saved_exps);
        let (post_restart, _) = restarted.decode_flow_datagram("netflow", "10.1.1.1", &data_pkt, now + ChronoDuration::seconds(5));
        assert_eq!(post_restart.len(), 1);
        assert_eq!(post_restart[0].adjusted_bytes, 450_000);

        // Expiry beyond TTL marks expired_templates
        let expired = restarted.expire_stale_templates(now + ChronoDuration::seconds(400));
        assert_eq!(expired, 2);
        assert_eq!(restarted.exporters[&("10.1.1.1".into(), "netflow_v9".into())].expired_templates, 2);
        assert_eq!(restarted.exporters[&("10.1.1.1".into(), "netflow_v9".into())].active_templates, 0);
    }
}
