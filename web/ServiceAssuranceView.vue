<script setup>
import { ref, computed, onMounted } from 'vue'
import CustomSelect from './CustomSelect.vue'
import LiveIncidentsView from './LiveIncidentsView.vue'

const props = defineProps({
  devices: { type: Array, default: () => [] },
  canManageDevices: { type: Boolean, default: false },
  canManageSettings: { type: Boolean, default: false },
  canViewLogs: { type: Boolean, default: false },
  canOpenDevice: Boolean
})
const emit = defineEmits(['flash', 'openDevice'])

const activeTab = ref('live')
const loading = ref(false)

const slaCategory = ref('All')
const slaDeviceId = ref('')
const slaMaxStale = ref(300)
const slaHours = ref(24)
const slaSummary = ref({
  policy: 'observed_time',
  max_stale_secs: 300,
  total_up_secs: 0,
  total_down_secs: 0,
  total_maintenance_secs: 0,
  total_unknown_secs: 0,
  overall_availability_pct: null,
  overall_coverage_pct: 0,
  insufficient_data: true,
  devices: []
})

const windows = ref([])
const mTitle = ref('')
const mStart = ref(new Date().toISOString().slice(0, 19) + 'Z')
const mEnd = ref(new Date(Date.now() + 3600 * 1000).toISOString().slice(0, 19) + 'Z')
const mScopeType = ref('global')
const mScopeValue = ref('')
const mRecurrence = ref('')
const mTimezone = ref('UTC')

const tickets = ref([])
const selectedTicketId = ref('')
const timeline = ref([])
const commentText = ref('')

const paths = ref([])
const traceHost = ref('127.0.0.1')
const traceProtocol = ref('tcp')
const tracePort = ref(80)
const traceProbe = ref('local')
const compareLeftId = ref('')
const compareRightId = ref('')
const compareResult = ref(null)

const categoryOptions = computed(() => {
  const s = new Set(['All'])
  for (const d of props.devices || []) {
    if (d.category) s.add(d.category)
  }
  return Array.from(s).map(c => ({ label: c, value: c }))
})

const deviceOptions = computed(() => [
  { label: 'All Devices', value: '' },
  ...(props.devices || []).filter(d => d.id).map(d => ({ label: d.name, value: d.id }))
])

const scopeTypeOptions = [
  { label: 'Global', value: 'global' },
  { label: 'Device (ID/Name/IP)', value: 'device' },
  { label: 'Device Group / Category', value: 'category' },
  { label: 'Site', value: 'site' },
  { label: 'Remote Probe', value: 'probe' }
]

const recurrenceOptions = [
  { label: 'One-Time', value: '' },
  { label: 'Daily', value: 'daily' },
  { label: 'Weekly', value: 'weekly' },
  { label: 'Monthly', value: 'monthly' }
]

const traceProtocolOptions = [
  { label: 'TCP', value: 'tcp' },
  { label: 'ICMP / UDP', value: 'icmp' }
]

const leftTraceOptions = computed(() => [
  { label: 'Select Left Trace', value: '' },
  ...(paths.value || []).map(p => ({ label: `${p.target_host} (${(p.observed_at_utc || '').slice(0, 19)})`, value: p.id }))
])

const rightTraceOptions = computed(() => [
  { label: 'Select Right Trace', value: '' },
  ...(paths.value || []).map(p => ({ label: `${p.target_host} (${(p.observed_at_utc || '').slice(0, 19)})`, value: p.id }))
])

function fmtDuration(secs) {
  const n = Number(secs || 0)
  if (n < 60) return `${n}s`
  if (n < 3600) return `${Math.floor(n / 60)}m ${n % 60}s`
  return `${(n / 3600).toFixed(2)}h`
}

async function loadSla() {
  const endDt = new Date()
  const startDt = new Date(endDt.getTime() - Number(slaHours.value || 24) * 3600 * 1000)
  const params = new URLSearchParams({
    start_utc: startDt.toISOString(),
    end_utc: endDt.toISOString(),
    max_stale_secs: String(slaMaxStale.value || 300)
  })
  if (slaCategory.value && slaCategory.value !== 'All') params.set('category', slaCategory.value)
  if (slaDeviceId.value) params.set('device_id', slaDeviceId.value)
  const r = await fetch(`/api/sla/summary?${params.toString()}`)
  if (r.ok) slaSummary.value = await r.json()
}

async function loadMaintenance() {
  const r = await fetch('/api/maintenance')
  if (r.ok) windows.value = await r.json()
}

async function addMaintenance() {
  if (!mTitle.value.trim()) {
    emit('flash', 'Maintenance title is required')
    return
  }
  const r = await fetch('/api/maintenance', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      title: mTitle.value.trim(),
      start_time: mStart.value.trim(),
      end_time: mEnd.value.trim(),
      scope_type: mScopeType.value,
      scope_value: mScopeValue.value.trim() || null,
      recurrence_rule: mRecurrence.value || null,
      timezone: mTimezone.value.trim() || 'UTC'
    })
  })
  if (r.ok) {
    mTitle.value = ''
    emit('flash', 'Scoped maintenance window created')
    await loadMaintenance()
  } else {
    emit('flash', 'Failed to create maintenance window')
  }
}

async function deleteMaintenance(id) {
  const r = await fetch(`/api/maintenance/${encodeURIComponent(id)}`, { method: 'DELETE' })
  if (r.ok) {
    emit('flash', 'Maintenance window removed')
    await loadMaintenance()
  }
}

async function loadTickets() {
  if (!props.canViewLogs) {
    tickets.value = []
    return
  }
  const r = await fetch('/api/tickets')
  if (r.ok) tickets.value = await r.json()
}

async function viewTimeline(id) {
  selectedTicketId.value = id
  const r = await fetch(`/api/tickets/${encodeURIComponent(id)}/timeline`)
  if (r.ok) timeline.value = await r.json()
}

async function ackTicket(id) {
  const r = await fetch(`/api/tickets/${encodeURIComponent(id)}/acknowledge`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ note: 'Acknowledged via Service Assurance console' })
  })
  if (r.ok) {
    emit('flash', 'Incident acknowledged')
    await loadTickets()
    if (selectedTicketId.value === id) await viewTimeline(id)
  } else {
    emit('flash', 'Failed to acknowledge incident')
  }
}

async function escalateTicket(id) {
  const r = await fetch(`/api/tickets/${encodeURIComponent(id)}/escalate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target: 'oncall-tier2', reason: 'Manual escalation requested' })
  })
  if (r.ok) {
    emit('flash', 'Incident escalated')
    await loadTickets()
    if (selectedTicketId.value === id) await viewTimeline(id)
  } else {
    emit('flash', 'Failed to escalate incident')
  }
}

async function runEscalations() {
  const r = await fetch('/api/tickets/run-escalations', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ max_unacked_secs: 900, default_target: 'oncall-tier2' })
  })
  if (r.ok) {
    const res = await r.json()
    emit('flash', `Auto-escalation sweep completed (${res.escalated_count || 0} escalated)`)
    await loadTickets()
  } else {
    emit('flash', 'Auto-escalation sweep failed')
  }
}

async function submitComment() {
  if (!selectedTicketId.value || !commentText.value.trim()) {
    emit('flash', 'Enter an incident comment first.')
    return
  }
  const r = await fetch(`/api/tickets/${encodeURIComponent(selectedTicketId.value)}/comment`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ comment: commentText.value.trim() })
  })
  if (r.ok) {
    commentText.value = ''
    await viewTimeline(selectedTicketId.value)
  } else {
    emit('flash', 'Failed to post incident comment')
  }
}

async function loadPaths() {
  const r = await fetch('/api/service-paths')
  if (r.ok) paths.value = await r.json()
}

async function runTrace() {
  if (!traceHost.value.trim()) {
    emit('flash', 'Enter a target host or IP to trace.')
    return
  }
  loading.value = true
  try {
    const r = await fetch('/api/service-paths/trace', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        target_host: traceHost.value.trim(),
        protocol: traceProtocol.value,
        target_port: traceProtocol.value === 'tcp' ? Number(tracePort.value || 80) : null,
        source_probe_id: traceProbe.value.trim() || 'local'
      })
    })
    if (r.ok) {
      emit('flash', 'Service path trace recorded')
      await loadPaths()
    } else {
      emit('flash', 'Trace execution failed')
    }
  } finally {
    loading.value = false
  }
}

async function comparePaths() {
  if (!compareLeftId.value || !compareRightId.value) {
    emit('flash', 'Select left and right trace runs to compare.')
    return
  }
  const r = await fetch(
    `/api/service-paths/compare?left_id=${encodeURIComponent(compareLeftId.value)}&right_id=${encodeURIComponent(compareRightId.value)}`
  )
  if (r.ok) {
    compareResult.value = await r.json()
  } else {
    emit('flash', 'Failed to compare service path runs')
  }
}

async function loadAll() {
  loading.value = true
  try {
    await Promise.all([loadSla(), loadMaintenance(), loadTickets(), loadPaths()])
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  loadAll()
})
</script>

<template>
  <div data-testid="service-assurance-view">
    <div class="page-title">
      <div>
        <h1>Service Assurance &amp; SLA</h1>
        <p>Time-weighted observed availability, scoped recurring maintenance, incident lifecycle, and historical NetPath traces.</p>
      </div>
      <div class="panel-actions">
        <button class="outline-button compact" :disabled="loading" @click="loadAll">
          {{ loading ? 'Refreshing...' : 'Refresh' }}
        </button>
      </div>
    </div>

    <div class="view-switch-bar" style="margin-bottom:16px">
      <button :class="{ active: activeTab === 'live' }" @click="activeTab = 'live'">Live incidents</button>
      <button :class="{ active: activeTab === 'sla' }" @click="activeTab = 'sla'">
        Time-Weighted SLA
      </button>
      <button :class="{ active: activeTab === 'maintenance' }" @click="activeTab = 'maintenance'">
        Maintenance ({{ windows.length }})
      </button>
      <button :class="{ active: activeTab === 'incidents' }" @click="activeTab = 'incidents'">
        Tickets &amp; Timeline ({{ tickets.length }})
      </button>
      <button :class="{ active: activeTab === 'paths' }" @click="activeTab = 'paths'">
        Service Paths / NetPath ({{ paths.length }})
      </button>
    </div>

    <LiveIncidentsView v-if="activeTab === 'live'" :devices="devices" :can-open-device="canOpenDevice"
      @open-device="(id, key) => emit('openDevice', id, key)" />

    <template v-else-if="activeTab === 'sla'">
      <section class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div>
            <small>AVAILABILITY PARAMETERS</small>
            <h2>SLA Window &amp; Stale Telemetry Policy</h2>
          </div>
        </div>
        <div class="field-grid enterprise-filter-grid">
          <label>Category
            <CustomSelect v-model="slaCategory" min-width="100%" :options="categoryOptions" @change="loadSla" />
          </label>
          <label>Device
            <CustomSelect v-model="slaDeviceId" min-width="100%" :options="deviceOptions" @change="loadSla" />
          </label>
          <label>Lookback Hours
            <input v-model.number="slaHours" type="number" min="1" max="720" />
          </label>
          <label>Stale Cutoff (secs)
            <input v-model.number="slaMaxStale" type="number" min="30" max="86400" />
          </label>
          <button class="signal-button compact" @click="loadSla">Recalculate SLA</button>
        </div>
      </section>

      <section class="metric-grid">
        <article>
          <div>
            <small>OBSERVED AVAILABILITY</small>
            <strong>{{ slaSummary.insufficient_data ? 'Insufficient' : `${slaSummary.overall_availability_pct}%` }}</strong>
          </div>
          <p>{{ slaSummary.insufficient_data ? 'No valid samples in window' : 'Observed telemetry weighted' }}</p>
        </article>
        <article>
          <div>
            <small>TELEMETRY COVERAGE</small>
            <strong>{{ slaSummary.overall_coverage_pct }}%</strong>
          </div>
          <p>Window sampled within stale cutoff</p>
        </article>
        <article>
          <div>
            <small>UP / DOWN TIME</small>
            <strong>{{ fmtDuration(slaSummary.total_up_secs) }}</strong>
          </div>
          <p><b>Down:</b> {{ fmtDuration(slaSummary.total_down_secs) }}</p>
        </article>
        <article>
          <div>
            <small>MAINTENANCE / UNKNOWN</small>
            <strong>{{ fmtDuration(slaSummary.total_maintenance_secs) }}</strong>
          </div>
          <p><b>Unknown:</b> {{ fmtDuration(slaSummary.total_unknown_secs) }}</p>
        </article>
      </section>

      <section class="panel">
        <div class="panel-title">
          <div>
            <small>PER-DEVICE SLA LEDGER ({{ (slaSummary.devices || []).length }})</small>
            <h2>Device Availability Breakdown</h2>
          </div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1.2fr 0.9fr 0.9fr 0.8fr 0.9fr 0.9fr 0.8fr;gap:12px">
            <span>Device</span><span>Observed Avail</span><span>Coverage</span><span>Up</span><span>Down</span><span>Maint</span><span>Unknown</span>
          </div>
          <div v-for="d in slaSummary.devices || []" :key="d.device_id" class="table-row" style="grid-template-columns:1.2fr 0.9fr 0.9fr 0.8fr 0.9fr 0.9fr 0.8fr;gap:12px">
            <span><b>{{ d.device_name }}</b><br><small class="mono">{{ d.device_ip }}</small></span>
            <span class="mono">{{ d.insufficient_data ? 'Insufficient' : `${d.time_weighted_availability_pct}%` }}</span>
            <span class="mono">{{ d.coverage_pct }}%</span>
            <span class="mono">{{ fmtDuration(d.up_secs) }}</span>
            <span class="mono">{{ fmtDuration(d.down_secs) }}</span>
            <span class="mono">{{ fmtDuration(d.maintenance_secs) }}</span>
            <span class="mono">{{ fmtDuration(d.unknown_secs) }}</span>
          </div>
          <div v-if="!(slaSummary.devices || []).length" class="empty-state" style="min-height:95px">
            <strong>No devices in active SLA filter</strong>
          </div>
        </div>
      </section>
    </template>

    <template v-else-if="activeTab === 'maintenance'">
      <section v-if="canManageSettings" class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div>
            <small>SCOPED SUPPRESSION SCHEDULE</small>
            <h2>Create Maintenance Window</h2>
          </div>
        </div>
        <div class="field-grid enterprise-filter-grid">
          <label>Title
            <input v-model="mTitle" placeholder="e.g. Core Switch Firmware" />
          </label>
          <label>Scope Type
            <CustomSelect v-model="mScopeType" min-width="100%" :options="scopeTypeOptions" />
          </label>
          <label>Scope Target
            <input v-model="mScopeValue" placeholder="Optional scope value" />
          </label>
          <label>Recurrence
            <CustomSelect v-model="mRecurrence" min-width="100%" :options="recurrenceOptions" />
          </label>
          <label>Timezone
            <input v-model="mTimezone" placeholder="UTC or America/New_York" />
          </label>
          <label>Start UTC
            <input v-model="mStart" />
          </label>
          <label>End UTC
            <input v-model="mEnd" />
          </label>
          <button class="signal-button compact" @click="addMaintenance">Add Window</button>
        </div>
      </section>

      <section class="panel">
        <div class="panel-title">
          <div>
            <small>ACTIVE &amp; RECURRING WINDOWS ({{ windows.length }})</small>
            <h2>Configured Maintenance Windows</h2>
          </div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1.3fr 1fr 1fr 1fr 1fr 90px;gap:12px">
            <span>Title</span><span>Scope</span><span>Recurrence / TZ</span><span>Start</span><span>End</span><span style="text-align:right">Action</span>
          </div>
          <div v-for="w in windows" :key="w.id" class="table-row" style="grid-template-columns:1.3fr 1fr 1fr 1fr 1fr 90px;gap:12px">
            <span><b>{{ w.title }}</b></span>
            <span class="mono">{{ w.scope_type }}{{ w.scope_value ? `: ${w.scope_value}` : '' }}</span>
            <span class="mono">{{ w.recurrence_rule || 'once' }} · {{ w.timezone || 'UTC' }}</span>
            <span class="mono">{{ w.start_time }}</span>
            <span class="mono">{{ w.end_time }}</span>
            <span class="row-action-btns">
              <button v-if="canManageSettings" class="outline-button compact danger-button" @click="deleteMaintenance(w.id)">Remove</button>
            </span>
          </div>
          <div v-if="!windows.length" class="empty-state" style="min-height:95px">
            <strong>No maintenance windows configured</strong>
          </div>
        </div>
      </section>
    </template>

    <template v-else-if="activeTab === 'incidents'">
      <section class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div>
            <small>INCIDENT WORKFLOW ({{ tickets.length }})</small>
            <h2>Incident Queue &amp; Escalations</h2>
          </div>
          <div v-if="canManageSettings" class="panel-actions">
            <button class="outline-button compact" @click="runEscalations">Run Auto-Escalations</button>
          </div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1.4fr 0.9fr 0.8fr 1fr 220px;gap:12px">
            <span>Incident / Device</span><span>Status / Esc</span><span>Severity</span><span>Ack / Owner</span><span style="text-align:right">Actions</span>
          </div>
          <div v-for="t in tickets" :key="t.id" class="table-row" style="grid-template-columns:1.4fr 0.9fr 0.8fr 1fr 220px;gap:12px">
            <span><b>{{ t.title }}</b><br><small class="mono">{{ t.device_name }} ({{ t.device_ip }})</small></span>
            <span class="mono">{{ t.status }} · L{{ t.escalation_level || 0 }}</span>
            <span><em :class="['status-pill', { offline: t.severity === 'critical' }]"><i></i>{{ t.severity }}</em></span>
            <span class="mono">{{ t.acknowledged_by || t.assignee || 'Unassigned' }}</span>
            <span class="row-action-btns">
              <button v-if="canManageDevices && !t.acknowledged_at" class="signal-button compact" @click="ackTicket(t.id)">Acknowledge</button>
              <button v-if="canManageDevices" class="outline-button compact" @click="escalateTicket(t.id)">Escalate</button>
              <button class="outline-button compact" @click="viewTimeline(t.id)">Timeline</button>
            </span>
          </div>
          <div v-if="!tickets.length" class="empty-state" style="min-height:95px">
            <strong>No incident tickets recorded</strong>
          </div>
        </div>
      </section>

      <section v-if="selectedTicketId" class="panel">
        <div class="panel-title">
          <div>
            <small>AUDIT TRAIL</small>
            <h2>Incident Timeline ({{ selectedTicketId.slice(0, 8) }})</h2>
          </div>
        </div>
        <div v-if="canManageDevices" class="enterprise-toolbar" style="margin-bottom:14px">
          <input v-model="commentText" class="rp-inline-input" style="flex:1 1 260px" placeholder="Add timeline note..." />
          <button class="signal-button compact" @click="submitComment">Post Note</button>
        </div>
        <div class="data-table">
          <div v-for="ev in timeline" :key="ev.id" class="table-row" style="grid-template-columns:0.8fr 1fr 2fr 1.1fr;gap:12px">
            <span class="mono">{{ ev.event_type }}</span>
            <span class="mono">{{ ev.actor }}</span>
            <span>{{ ev.detail }}</span>
            <span class="mono">{{ ev.created_at_utc }}</span>
          </div>
          <div v-if="!timeline.length" class="empty-state" style="min-height:70px">
            <strong>No timeline events yet</strong>
          </div>
        </div>
      </section>
    </template>

    <template v-else-if="activeTab === 'paths'">
      <section v-if="canManageDevices" class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div>
            <small>ACTIVE HOP PROBING</small>
            <h2>Run Service Path Trace (NetPath)</h2>
          </div>
        </div>
        <div class="field-grid enterprise-filter-grid">
          <label>Target Host / IP
            <input v-model="traceHost" placeholder="e.g. 127.0.0.1" />
          </label>
          <label>Protocol
            <CustomSelect v-model="traceProtocol" min-width="100%" :options="traceProtocolOptions" />
          </label>
          <label>Port (TCP)
            <input v-model.number="tracePort" type="number" />
          </label>
          <label>Source Probe
            <input v-model="traceProbe" />
          </label>
          <button class="signal-button compact" :disabled="loading" @click="runTrace">Run Path Trace</button>
        </div>
      </section>

      <section class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div>
            <small>HOP DIFF COMPARISON</small>
            <h2>Compare Path Runs</h2>
          </div>
        </div>
        <div class="field-grid enterprise-filter-grid" style="margin-bottom:14px">
          <label>Left Trace Run
            <CustomSelect v-model="compareLeftId" min-width="100%" :options="leftTraceOptions" />
          </label>
          <label>Right Trace Run
            <CustomSelect v-model="compareRightId" min-width="100%" :options="rightTraceOptions" />
          </label>
          <button class="outline-button compact" @click="comparePaths">Compare Hops</button>
        </div>
        <div v-if="compareResult" class="data-table">
          <div class="table-row table-head" style="grid-template-columns:0.5fr 1.1fr 1.1fr 0.8fr 0.8fr;gap:12px">
            <span>TTL</span><span>Left Hop</span><span>Right Hop</span><span>RTT Delta</span><span>Changed</span>
          </div>
          <div v-for="d in compareResult.hop_diffs || []" :key="d.hop_ttl" class="table-row" style="grid-template-columns:0.5fr 1.1fr 1.1fr 0.8fr 0.8fr;gap:12px">
            <span class="mono">#{{ d.hop_ttl }}</span>
            <span class="mono">{{ d.left_ip || '* (timeout)' }} ({{ d.left_rtt_ms ?? '-' }} ms)</span>
            <span class="mono">{{ d.right_ip || '* (timeout)' }} ({{ d.right_rtt_ms ?? '-' }} ms)</span>
            <span class="mono">{{ d.delta_rtt_ms !== null ? `${d.delta_rtt_ms} ms` : '-' }}</span>
            <span class="mono">{{ d.changed ? 'CHANGED' : 'same' }}</span>
          </div>
        </div>
      </section>

      <section class="panel">
        <div class="panel-title">
          <div>
            <small>HISTORICAL TRACES ({{ paths.length }})</small>
            <h2>Recorded Service Path History</h2>
          </div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1.2fr 0.9fr 0.9fr 0.8fr 0.9fr 1.1fr;gap:12px">
            <span>Target</span><span>Probe</span><span>Hops</span><span>Total RTT</span><span>Path Change</span><span>Observed UTC</span>
          </div>
          <div v-for="p in paths" :key="p.id" class="table-row" style="grid-template-columns:1.2fr 0.9fr 0.9fr 0.8fr 0.9fr 1.1fr;gap:12px">
            <span class="mono">{{ p.target_host }} ({{ p.protocol }})</span>
            <span class="mono">{{ p.source_probe_id }}</span>
            <span class="mono">{{ p.total_hops }} ({{ p.reached_destination ? 'dest' : 'partial' }})</span>
            <span class="mono">{{ p.total_rtt_ms !== null ? `${p.total_rtt_ms} ms` : 'timeout' }}</span>
            <span class="mono">{{ p.path_changed_from_prev ? 'CHANGED' : 'stable' }}</span>
            <span class="mono">{{ p.observed_at_utc }}</span>
          </div>
          <div v-if="!paths.length" class="empty-state" style="min-height:95px">
            <strong>No service path traces recorded yet</strong>
          </div>
        </div>
      </section>
    </template>
  </div>
</template>
