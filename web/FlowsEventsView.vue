<script setup>
import { ref, computed, onMounted } from 'vue'
import CustomSelect from './CustomSelect.vue'

const props = defineProps({
  canViewLogs: { type: Boolean, default: true },
  canManageDevices: { type: Boolean, default: false }
})
const emit = defineEmits(['flash'])

const activeTab = ref('flows')
const loading = ref(false)
const toplists = ref({
  total_packets: 0,
  total_bytes: 0,
  total_adjusted_bytes: 0,
  listener_ports: {},
  listener_status: {},
  exporters: [],
  top_talkers: [],
  top_destinations: [],
  top_protocols: [],
  recent_records: []
})
const events = ref([])

const versionFilter = ref('')
const exporterFilter = ref('')
const protoFilter = ref('')
const flowStart = ref('')
const flowEnd = ref('')

const eventSourceFilter = ref('')
const eventSeverityMax = ref('')
const eventExporterFilter = ref('')
const eventTrapOidFilter = ref('')
const eventSearch = ref('')

function fmtBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  if (v < 1024 * 1024 * 1024) return `${(v / (1024 * 1024)).toFixed(2)} MB`
  return `${(v / (1024 * 1024 * 1024)).toFixed(2)} GB`
}

const knownExporters = computed(() => {
  const s = new Set()
  for (const e of toplists.value.exporters || []) {
    if (e.exporter_ip) s.add(e.exporter_ip)
  }
  for (const ev of events.value || []) {
    if (ev.exporter_ip) s.add(ev.exporter_ip)
  }
  return Array.from(s).sort()
})

const versionOptions = [
  { label: 'All Protocols', value: '' },
  { label: 'NetFlow v5', value: 'netflow_v5' },
  { label: 'NetFlow v9', value: 'netflow_v9' },
  { label: 'IPFIX', value: 'ipfix' },
  { label: 'sFlow v5', value: 'sflow' }
]

const exporterOptions = computed(() => [
  { label: 'All Exporters', value: '' },
  ...knownExporters.value.map(ip => ({ label: ip, value: ip }))
])

const eventSourceOptions = [
  { label: 'All Sources', value: '' },
  { label: 'Syslog', value: 'syslog' },
  { label: 'SNMP Trap', value: 'snmp_trap' }
]

const eventSeverityOptions = [
  { label: 'All Severities', value: '' },
  { label: '0 - Emergency', value: '0' },
  { label: '1 - Alert', value: '1' },
  { label: '2 - Critical', value: '2' },
  { label: '3 - Error & above', value: '3' },
  { label: '4 - Warning & above', value: '4' },
  { label: '6 - Informational & above', value: '6' }
]

const activeListenersText = computed(() => {
  const entries = Object.entries(toplists.value.listener_status || {})
  if (!entries.length) return 'None active'
  return entries.map(([k, st]) => `${k}:${st.bound_port || st.requested_port}`).join(' · ')
})

const boundListenersCount = computed(() =>
  Object.values(toplists.value.listener_status || {}).filter(st => st?.bound).length
)

async function loadFlows() {
  const params = new URLSearchParams()
  if (versionFilter.value) params.set('version_key', versionFilter.value)
  if (exporterFilter.value) params.set('exporter_ip', exporterFilter.value)
  if (protoFilter.value.trim()) params.set('proto', protoFilter.value.trim())
  if (flowStart.value.trim()) params.set('start_utc', flowStart.value.trim())
  if (flowEnd.value.trim()) params.set('end_utc', flowEnd.value.trim())
  const qs = params.toString()
  const r = await fetch(`/api/flows/toplists${qs ? `?${qs}` : ''}`)
  if (r.ok) toplists.value = await r.json()
}

async function loadEvents() {
  if (!props.canViewLogs) {
    events.value = []
    return
  }
  const params = new URLSearchParams()
  if (eventSourceFilter.value) params.set('source_kind', eventSourceFilter.value)
  if (eventSeverityMax.value !== '') params.set('severity_max', eventSeverityMax.value)
  if (eventExporterFilter.value) params.set('exporter_ip', eventExporterFilter.value)
  if (eventTrapOidFilter.value.trim()) params.set('trap_oid', eventTrapOidFilter.value.trim())
  if (eventSearch.value.trim()) params.set('q', eventSearch.value.trim())
  const qs = params.toString()
  const r = await fetch(`/api/events${qs ? `?${qs}` : ''}`)
  if (r.ok) events.value = await r.json()
}

async function loadAll() {
  loading.value = true
  try {
    await Promise.all([loadFlows(), loadEvents()])
  } catch (e) {
    emit('flash', e?.message || 'Failed to load flow telemetry')
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  loadAll()
})
</script>

<template>
  <div data-testid="flows-events-view">
    <div class="page-title">
      <div>
        <h1>Flows &amp; Syslog / Trap Events</h1>
        <p>NetFlow v5/v9, IPFIX, sFlow v5 collectors, exporter health diagnostics, and rule-linked syslog and SNMP trap streams.</p>
      </div>
      <div class="panel-actions">
        <button class="outline-button compact" :disabled="loading" @click="loadAll">
          {{ loading ? 'Refreshing...' : 'Refresh' }}
        </button>
      </div>
    </div>

    <div class="view-switch-bar" style="margin-bottom:16px">
      <button :class="{ active: activeTab === 'flows' }" @click="activeTab = 'flows'">
        Flow Collector &amp; Toplists
      </button>
      <button v-if="canViewLogs" :class="{ active: activeTab === 'events' }" @click="activeTab = 'events'">
        Syslog &amp; SNMP Traps ({{ events.length }})
      </button>
    </div>

    <template v-if="activeTab === 'flows'">
      <section class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div>
            <small>FLOW QUERY FILTERS</small>
            <h2>Filter Collected Flow Records</h2>
          </div>
        </div>
        <div class="field-grid enterprise-filter-grid">
          <label>Protocol / Version
            <CustomSelect v-model="versionFilter" min-width="100%" :options="versionOptions" @change="loadFlows" />
          </label>
          <label>Exporter IP
            <CustomSelect v-model="exporterFilter" min-width="100%" :options="exporterOptions" @change="loadFlows" />
          </label>
          <label>Transport / Port
            <input v-model="protoFilter" placeholder="e.g. TCP:443 or UDP" @change="loadFlows" />
          </label>
          <label>From (UTC ISO)
            <input v-model="flowStart" placeholder="2026-12-09T00:00:00Z" @change="loadFlows" />
          </label>
          <label>To (UTC ISO)
            <input v-model="flowEnd" placeholder="2026-12-09T23:59:59Z" @change="loadFlows" />
          </label>
          <button class="signal-button compact" @click="loadFlows">Apply Filters</button>
        </div>
      </section>

      <section class="metric-grid">
        <article>
          <div>
            <small>TOTAL PACKETS</small>
            <strong>{{ (toplists.total_packets || 0).toLocaleString() }}</strong>
          </div>
          <p><b>{{ (toplists.exporters || []).length }}</b> reporting exporters</p>
        </article>
        <article>
          <div>
            <small>REPORTED OCTETS</small>
            <strong>{{ fmtBytes(toplists.total_bytes) }}</strong>
          </div>
          <p>Raw decoded payload volume</p>
        </article>
        <article>
          <div>
            <small>SAMPLING-ADJUSTED OCTETS</small>
            <strong>{{ fmtBytes(toplists.total_adjusted_bytes) }}</strong>
          </div>
          <p>Scaled by Options template sampling</p>
        </article>
        <article>
          <div>
            <small>ACTIVE UDP LISTENERS</small>
            <strong>{{ boundListenersCount }}</strong>
          </div>
          <p class="mono">{{ activeListenersText }}</p>
        </article>
      </section>

      <section class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div>
            <small>EXPORTER DIAGNOSTICS</small>
            <h2>Exporter Health &amp; Template Diagnostics</h2>
          </div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1.2fr 0.9fr 0.8fr 0.8fr 1fr 1.1fr 1.1fr;gap:12px">
            <span>Exporter</span><span>Protocol</span><span>Datagrams</span><span>Records</span><span>Adj. Octets</span><span>Templates (Act/Exp/Ref)</span><span>Errors (Miss/Mal/Trunc)</span>
          </div>
          <div v-for="ex in toplists.exporters || []" :key="`${ex.exporter_ip}-${ex.protocol_key}`" class="table-row" style="grid-template-columns:1.2fr 0.9fr 0.8fr 0.8fr 1fr 1.1fr 1.1fr;gap:12px">
            <span class="mono">{{ ex.exporter_ip }}</span>
            <span class="mono">{{ ex.protocol_key }}</span>
            <span class="mono">{{ ex.datagrams_received }}</span>
            <span class="mono">{{ ex.decoded_records }}</span>
            <span class="mono">{{ fmtBytes(ex.adjusted_octets) }}</span>
            <span class="mono">{{ ex.active_templates }} / {{ ex.expired_templates || 0 }} / {{ ex.template_refreshes || 0 }}</span>
            <span class="mono">{{ ex.missing_template_packets }} / {{ ex.malformed_datagrams }} / {{ ex.truncated_datagrams }}</span>
          </div>
          <div v-if="!(toplists.exporters || []).length" class="empty-state" style="min-height:95px">
            <strong>No exporter statistics recorded yet</strong>
            <span>Send NetFlow v5/v9, IPFIX, or sFlow v5 datagrams to populate exporter diagnostics.</span>
          </div>
        </div>
      </section>

      <div class="enterprise-split-3">
        <section class="panel">
          <div class="panel-title">
            <div><small>TRAFFIC LEADERS</small><h2>Top Talkers</h2></div>
          </div>
          <div class="data-table">
            <div v-for="item in toplists.top_talkers || []" :key="item.key" class="table-row" style="grid-template-columns:1.2fr 1fr;gap:10px">
              <span class="mono">{{ item.key }}</span>
              <span class="mono" style="text-align:right">{{ fmtBytes(item.adjusted_bytes || item.bytes) }} ({{ item.packets }} pkts)</span>
            </div>
            <div v-if="!(toplists.top_talkers || []).length" class="empty-state" style="min-height:85px">
              <strong>No talkers in filter window</strong>
            </div>
          </div>
        </section>

        <section class="panel">
          <div class="panel-title">
            <div><small>TRAFFIC TARGETS</small><h2>Top Destinations</h2></div>
          </div>
          <div class="data-table">
            <div v-for="item in toplists.top_destinations || []" :key="item.key" class="table-row" style="grid-template-columns:1.2fr 1fr;gap:10px">
              <span class="mono">{{ item.key }}</span>
              <span class="mono" style="text-align:right">{{ fmtBytes(item.adjusted_bytes || item.bytes) }} ({{ item.packets }} pkts)</span>
            </div>
            <div v-if="!(toplists.top_destinations || []).length" class="empty-state" style="min-height:85px">
              <strong>No destinations in filter window</strong>
            </div>
          </div>
        </section>

        <section class="panel">
          <div class="panel-title">
            <div><small>APPLICATION MIX</small><h2>Top Protocols / Ports</h2></div>
          </div>
          <div class="data-table">
            <div v-for="item in toplists.top_protocols || []" :key="item.key" class="table-row" style="grid-template-columns:1.2fr 1fr;gap:10px">
              <span class="mono">{{ item.key }}</span>
              <span class="mono" style="text-align:right">{{ fmtBytes(item.adjusted_bytes || item.bytes) }} ({{ item.packets }} pkts)</span>
            </div>
            <div v-if="!(toplists.top_protocols || []).length" class="empty-state" style="min-height:85px">
              <strong>No protocols in filter window</strong>
            </div>
          </div>
        </section>
      </div>

      <section class="panel">
        <div class="panel-title">
          <div>
            <small>DECODED SAMPLES</small>
            <h2>Recent Decoded Flow Records</h2>
          </div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:0.8fr 1fr 1.2fr 1.2fr 0.7fr 0.9fr 1.1fr;gap:12px">
            <span>Version</span><span>Exporter</span><span>Source</span><span>Destination</span><span>Sampling</span><span>Adjusted</span><span>Observed UTC</span>
          </div>
          <div v-for="(rec, idx) in toplists.recent_records || []" :key="idx" class="table-row" style="grid-template-columns:0.8fr 1fr 1.2fr 1.2fr 0.7fr 0.9fr 1.1fr;gap:12px">
            <span class="mono">{{ rec.protocol }}</span>
            <span class="mono">{{ rec.exporter_ip }}</span>
            <span class="mono">{{ rec.src_ip }}:{{ rec.src_port }}</span>
            <span class="mono">{{ rec.dst_ip }}:{{ rec.dst_port }}</span>
            <span class="mono">1:{{ rec.sampling_rate || 1 }}</span>
            <span class="mono">{{ fmtBytes(rec.adjusted_bytes || rec.bytes) }}</span>
            <span class="mono">{{ rec.timestamp_utc }}</span>
          </div>
          <div v-if="!(toplists.recent_records || []).length" class="empty-state" style="min-height:95px">
            <strong>No flow records match active filters</strong>
          </div>
        </div>
      </section>
    </template>

    <template v-else-if="activeTab === 'events'">
      <section class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div>
            <small>EVENT STREAM FILTERS</small>
            <h2>Filter Syslog &amp; SNMP Trap Stream</h2>
          </div>
        </div>
        <div class="field-grid enterprise-filter-grid">
          <label>Source Kind
            <CustomSelect v-model="eventSourceFilter" min-width="100%" :options="eventSourceOptions" @change="loadEvents" />
          </label>
          <label>Max Severity
            <CustomSelect v-model="eventSeverityMax" min-width="100%" :options="eventSeverityOptions" @change="loadEvents" />
          </label>
          <label>Exporter IP
            <CustomSelect v-model="eventExporterFilter" min-width="100%" :options="exporterOptions" @change="loadEvents" />
          </label>
          <label>Trap OID
            <input v-model="eventTrapOidFilter" placeholder="e.g. 1.3.6.1.6.3.1.1.5" @change="loadEvents" />
          </label>
          <label>Message Search
            <input v-model="eventSearch" placeholder="Search message / app / host" @change="loadEvents" />
          </label>
          <button class="signal-button compact" @click="loadEvents">Filter Events</button>
        </div>
      </section>

      <section class="panel">
        <div class="panel-title">
          <div>
            <small>CORRELATED EVENT LOG ({{ events.length }})</small>
            <h2>Syslog &amp; SNMP Traps</h2>
          </div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:0.8fr 0.9fr 1fr 1.1fr 2fr 1.2fr 1.1fr;gap:12px">
            <span>Kind</span><span>Severity</span><span>Exporter / Host</span><span>App / Trap OID</span><span>Message</span><span>Rule / Ticket Link</span><span>Observed UTC</span>
          </div>
          <div v-for="ev in events" :key="ev.id" class="table-row" style="grid-template-columns:0.8fr 0.9fr 1fr 1.1fr 2fr 1.2fr 1.1fr;gap:12px">
            <span class="mono">{{ ev.source_kind }}</span>
            <span><em :class="['status-pill', { offline: ev.severity_num <= 3 }]"><i></i>{{ ev.severity_label }} ({{ ev.severity_num }})</em></span>
            <span><b>{{ ev.device_name || ev.hostname || ev.exporter_ip }}</b><br><small class="mono">{{ ev.exporter_ip }}</small></span>
            <span class="mono">{{ ev.trap_oid || ev.app_name || '-' }}<br v-if="ev.facility !== null"><small v-if="ev.facility !== null">fac={{ ev.facility }}</small></span>
            <span>{{ ev.message }}</span>
            <span class="mono">
              <span v-if="ev.matched_rule_name">Rule: {{ ev.matched_rule_name }}<br></span>
              <span v-if="ev.linked_ticket_id">Ticket: {{ ev.linked_ticket_id.slice(0, 8) }} </span>
              <span v-if="ev.linked_outbox_id">Outbox: {{ ev.linked_outbox_id.slice(0, 8) }}</span>
              <span v-if="!ev.matched_rule_name">No rule matched</span>
            </span>
            <span class="mono">{{ ev.observed_at_utc }}</span>
          </div>
          <div v-if="!events.length" class="empty-state" style="min-height:110px">
            <strong>No structured Syslog or SNMP Trap events match active filters</strong>
          </div>
        </div>
      </section>
    </template>
  </div>
</template>
