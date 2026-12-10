<script setup>
import { ref, reactive, computed, onMounted, watch } from 'vue'
import CustomSelect from './CustomSelect.vue'
import { askConfirm } from './confirmDialog.js'
import { Bell, ShieldAlert, Activity, Database } from 'lucide-vue-next'

const props = defineProps({
  devices: { type: Array, default: () => [] },
  deviceGroups: { type: Array, default: () => [] },
  canManage: { type: Boolean, default: true },
  sensorDraft: { type: Object, default: null }
})

const emit = defineEmits(['flash'])

const rules = ref([])
const states = ref([])
const volumeRows = ref([])
const volumeWindowMinutes = ref(1440)
const loading = ref(false)
const saving = ref(false)
const editingId = ref('')

const form = reactive({
  name: '',
  enabled: true,
  device_id: '',
  device_category: '',
  sensor_key: '',
  metric: 'ping_latency_ms',
  operator: 'gt',
  threshold_value: 200,
  threshold_text: '',
  window_minutes: 60,
  sustained_seconds: 60,
  consecutive_breaches: 2,
  cooldown_minutes: 15,
  severity: 'critical',
  notify_email: true,
  notify_webhook: true,
  create_ticket: true
})

const metrics = [
  { value: 'ping_latency_ms', label: 'Ping Latency (ms)' },
  { value: 'http_latency_ms', label: 'HTTP Latency TTFB (ms)' },
  { value: 'traffic_rate_mbps', label: 'Traffic Rate (Mbps)' },
  { value: 'transferred_volume_mb', label: 'Rolling Transferred Volume (MB)' },
  { value: 'bandwidth_pct', label: 'Interface Utilization (%)' },
  { value: 'cpu_pct', label: 'CPU Utilization (%)' },
  { value: 'disk_pct', label: 'Disk Utilization (%)' },
  { value: 'jitter_ms', label: 'Jitter (ms)' },
  { value: 'packet_loss_pct', label: 'Packet Loss (%)' },
  { value: 'device_down', label: 'Host Reachability Down (1 = down)' },
  { value: 'sensor_status', label: 'Sensor Status' },
  { value: 'channel_value', label: 'Custom Sensor Channel Value' },
  { value: 'syslog_severity', label: 'Syslog Severity Level (0=emerg..7=debug)' },
  { value: 'snmp_trap_oid', label: 'SNMP Trap OID Match' }
]

const operatorOptions = [
  { value: 'gt', label: '> Greater than' },
  { value: 'gte', label: '>= Greater or equal' },
  { value: 'lt', label: '< Less than' },
  { value: 'lte', label: '<= Less or equal' },
  { value: 'eq', label: '== Equals' }
]

const sensorStatuses = [
  { label: 'Warning or Down', value: 'Warning or Down' },
  { label: 'Down', value: 'Down' },
  { label: 'Warning', value: 'Warning' },
  { label: 'Blocked', value: 'Blocked' }
]

const severityOptions = [
  { value: 'critical', label: 'Critical' },
  { value: 'warning', label: 'Warning' },
  { value: 'info', label: 'Info' }
]

const windowOptions = [
  { value: 15, label: 'Last 15 min' },
  { value: 60, label: 'Last 1 hour' },
  { value: 360, label: 'Last 6 hours' },
  { value: 1440, label: 'Last 24 hours' },
  { value: 10080, label: 'Last 7 days' }
]

const deviceOptions = computed(() => [
  { label: 'All Monitored Devices', value: '' },
  ...props.devices.map(d => ({ label: `${d.name} (${d.ip})`, value: d.id }))
])

const categoryOptions = computed(() => {
  const s = new Set(props.deviceGroups.map(g => g.name))
  props.devices.forEach(d => d.category && s.add(d.category))
  return [
    { label: 'All Device Groups', value: '' },
    ...Array.from(s).map(c => ({ label: c, value: c }))
  ]
})

const firingCount = computed(() => states.value.filter(s => s.active_alert).length)
const enabledCount = computed(() => rules.value.filter(r => r.enabled).length)
const totalTransferredMb = computed(() => volumeRows.value.reduce((acc, r) => acc + Number(r.transferred_mb || 0), 0).toFixed(2))

function ruleNameById(id) {
  return rules.value.find(r => r.id === id)?.name || id
}

function resetForm() {
  editingId.value = ''
  Object.assign(form, {
    name: '',
    enabled: true,
    device_id: '',
    device_category: '',
    sensor_key: '',
    metric: 'ping_latency_ms',
    operator: 'gt',
    threshold_value: 200,
    threshold_text: '',
    window_minutes: 60,
    sustained_seconds: 60,
    consecutive_breaches: 2,
    cooldown_minutes: 15,
    severity: 'critical',
    notify_email: true,
    notify_webhook: true,
    create_ticket: true
  })
}

function applySensorDraft(draft) {
  if (!draft || !props.canManage) return
  resetForm()
  Object.assign(form, {
    name: `${draft.deviceName} · ${draft.sensorName}`,
    device_id: draft.deviceId,
    sensor_key: draft.sensorKey,
    metric: 'sensor_status',
    operator: 'eq',
    threshold_text: 'Warning or Down',
    sustained_seconds: 0,
    consecutive_breaches: 1,
    severity: 'warning',
    create_ticket: false
  })
}

watch(() => props.sensorDraft, applySensorDraft, { immediate: true })
watch(() => form.metric, metric => {
  if (metric === 'sensor_status') {
    form.operator = 'eq'
    if (!sensorStatuses.some(option => option.value === form.threshold_text)) form.threshold_text = 'Warning or Down'
  }
})

function editRule(r) {
  editingId.value = r.id
  Object.assign(form, {
    name: r.name,
    enabled: Boolean(r.enabled),
    device_id: r.device_id || '',
    device_category: r.device_category || '',
    sensor_key: r.sensor_key || '',
    metric: r.metric,
    operator: r.operator,
    threshold_value: Number(r.threshold_value),
    threshold_text: r.threshold_text || '',
    window_minutes: Number(r.window_minutes || 60),
    sustained_seconds: Number(r.sustained_seconds || 0),
    consecutive_breaches: Number(r.consecutive_breaches || 1),
    cooldown_minutes: Number(r.cooldown_minutes || 15),
    severity: r.severity || 'critical',
    notify_email: Boolean(r.notify_email),
    notify_webhook: Boolean(r.notify_webhook),
    create_ticket: Boolean(r.create_ticket)
  })
}

async function loadAll() {
  loading.value = true
  try {
    const [rRes, vRes] = await Promise.all([
      fetch('/api/alert-rules'),
      fetch(`/api/analytics/traffic-volume?window_minutes=${volumeWindowMinutes.value}`)
    ])
    if (rRes.ok) {
      const body = await rRes.json()
      rules.value = body.rules || []
      states.value = body.states || []
    }
    if (vRes.ok) {
      volumeRows.value = await vRes.json()
    }
  } finally {
    loading.value = false
  }
}

async function saveRule() {
  if (!form.name.trim()) {
    emit('flash', 'Alert rule name is required.')
    return
  }
  saving.value = true
  try {
    const payload = {
      name: form.name.trim(),
      enabled: form.enabled,
      device_id: form.device_id || null,
      device_category: form.device_category || null,
      sensor_key: form.sensor_key.trim() || null,
      metric: form.metric,
      operator: form.operator,
      threshold_value: Number(form.threshold_value),
      threshold_text: form.threshold_text.trim() || null,
      window_minutes: Number(form.window_minutes || 60),
      sustained_seconds: Number(form.sustained_seconds || 0),
      consecutive_breaches: Math.max(1, Number(form.consecutive_breaches || 1)),
      cooldown_minutes: Number(form.cooldown_minutes || 15),
      severity: form.severity,
      notify_email: form.notify_email,
      notify_webhook: form.notify_webhook,
      create_ticket: form.create_ticket
    }
    const url = editingId.value ? `/api/alert-rules/${encodeURIComponent(editingId.value)}` : '/api/alert-rules'
    const res = await fetch(url, {
      method: editingId.value ? 'PUT' : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    emit('flash', `Saved alert rule "${payload.name}".`)
    resetForm()
    await loadAll()
  } catch (e) {
    emit('flash', `Could not save rule: ${e.message || 'error'}`)
  } finally {
    saving.value = false
  }
}

async function toggleRuleEnabled(r) {
  const res = await fetch(`/api/alert-rules/${encodeURIComponent(r.id)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...r, enabled: !r.enabled })
  })
  if (res.ok) {
    await loadAll()
    emit('flash', `${r.name} ${!r.enabled ? 'enabled' : 'disabled'}.`)
  }
}

async function deleteRule(id) {
  if (!(await askConfirm({ title: 'Delete Alert Rule', message: 'Remove this alert rule? Existing history stays intact.', confirmText: 'Remove', danger: true }))) return
  const res = await fetch(`/api/alert-rules/${encodeURIComponent(id)}`, { method: 'DELETE' })
  if (res.ok) {
    if (editingId.value === id) resetForm()
    await loadAll()
    emit('flash', 'Deleted alert rule.')
  }
}

onMounted(loadAll)
</script>

<template>
  <div data-testid="alert-rules-view">
    <div class="page-title">
      <div>
        <h1>Advanced Alert Rules &amp; Volume Thresholds</h1>
        <p>Configure per-sensor thresholds, sustained outage timers, traffic rate alerts, and rolling transferred volume triggers.</p>
      </div>
      <div class="panel-actions">
        <button class="outline-button compact" :disabled="loading" @click="loadAll">
          {{ loading ? 'Refreshing...' : 'Refresh Rules & Ledger' }}
        </button>
      </div>
    </div>

    <section class="metric-grid">
      <article>
        <div><small>CONFIGURED RULES</small><strong>{{ rules.length }}</strong></div>
        <span><ShieldAlert :size="18" /></span>
        <p><b>{{ enabledCount }}</b> active evaluation rules</p>
      </article>
      <article>
        <div><small>ACTIVE FIRING ALERTS</small><strong :style="firingCount ? 'color:var(--danger)' : ''">{{ firingCount }}</strong></div>
        <span class="warn"><Bell :size="18" /></span>
        <p :class="{ danger: firingCount > 0 }">{{ firingCount ? 'Threshold breach active' : 'All thresholds clear' }}</p>
      </article>
      <article>
        <div><small>TRACKED BREACH STATES</small><strong>{{ states.length }}</strong></div>
        <span><Activity :size="18" /></span>
        <p><b>Sustained</b> consecutive counters</p>
      </article>
      <article>
        <div><small>WINDOW VOLUME LEDGER</small><strong>{{ totalTransferredMb }} <sup>MB</sup></strong></div>
        <span><Database :size="18" /></span>
        <p>Rolling traffic ledger total</p>
      </article>
    </section>

    <section v-if="canManage" class="panel" style="margin-bottom:16px">
      <div class="panel-title">
        <div>
          <small>{{ editingId ? 'EDIT EXISTING RULE' : 'NEW THRESHOLD / SUSTAINED / VOLUME RULE' }}</small>
          <h2>{{ editingId ? 'Update Alert Rule' : 'Create Alert Rule' }}</h2>
        </div>
        <div class="panel-actions">
          <button v-if="editingId" type="button" class="outline-button compact" @click="resetForm">Cancel Edit</button>
        </div>
      </div>

      <div class="field-grid">
        <label>Rule Name
          <input v-model="form.name" placeholder="e.g. WAN High Traffic Volume" />
        </label>
        <label>Evaluated Metric
          <CustomSelect v-model="form.metric" min-width="100%" :options="metrics" />
        </label>
        <label v-if="form.metric !== 'sensor_status'">Condition Operator
          <CustomSelect v-model="form.operator" min-width="100%" :options="operatorOptions" />
        </label>
        <label v-if="form.metric !== 'sensor_status'">Threshold Value
          <input type="number" step="0.1" v-model.number="form.threshold_value" />
        </label>
        <label v-if="form.metric === 'sensor_status'">Alert when status is
          <CustomSelect v-model="form.threshold_text" min-width="100%" :options="sensorStatuses" />
        </label>
        <label v-else>Trap OID / Text Filter (Optional)
          <input v-model="form.threshold_text" placeholder="e.g. 1.3.6.1.6.3.1.1.5.3 or Failed password" />
        </label>
        <label>Target Scope: Device
          <CustomSelect v-model="form.device_id" min-width="100%" :options="deviceOptions" />
        </label>
        <label>Target Scope: Device Group
          <CustomSelect v-model="form.device_category" min-width="100%" :options="categoryOptions" />
        </label>
        <label>Sensor / Channel Key (Optional)
          <input v-model="form.sensor_key" placeholder="e.g. Bandwidth, core:Ping, or channel name" />
        </label>
        <label>Alert Severity
          <CustomSelect v-model="form.severity" min-width="100%" :options="severityOptions" />
        </label>
        <label>Sustained Duration (seconds)
          <input type="number" min="0" v-model.number="form.sustained_seconds" />
        </label>
        <label>Consecutive Breaches Required
          <input type="number" min="1" v-model.number="form.consecutive_breaches" />
        </label>
        <label>Rolling Window (minutes for Volume)
          <input type="number" min="1" v-model.number="form.window_minutes" />
        </label>
        <label>Notification Cooldown (minutes)
          <input type="number" min="0" v-model.number="form.cooldown_minutes" />
        </label>
      </div>

      <div class="alerts-form-footer">
        <div class="rp-toggle-row">
          <label class="rp-toggle-box"><input type="checkbox" v-model="form.enabled" /><span>Rule Enabled</span></label>
          <label class="rp-toggle-box"><input type="checkbox" v-model="form.notify_email" /><span>Notify SMTP Email</span></label>
          <label class="rp-toggle-box"><input type="checkbox" v-model="form.notify_webhook" /><span>Trigger Webhook</span></label>
          <label class="rp-toggle-box"><input type="checkbox" v-model="form.create_ticket" /><span>Auto-Create Incident Ticket</span></label>
        </div>
        <button class="signal-button compact" :disabled="saving" @click="saveRule">
          {{ saving ? 'Saving...' : editingId ? 'Update Rule' : 'Save Alert Rule' }}
        </button>
      </div>
    </section>

    <section class="panel" style="margin-bottom:16px">
      <div class="panel-title">
        <div><small>RULE DEFINITIONS ({{ rules.length }})</small><h2>Configured Alert Rules</h2></div>
      </div>
      <div class="data-table">
        <div class="table-row table-head alert-rule-row">
          <span>Rule Name</span><span>Condition</span><span>Sustained / Window</span><span>Scope</span><span>Severity</span><span style="text-align:right">Actions</span>
        </div>
        <div v-for="r in rules" :key="r.id" class="table-row alert-rule-row">
          <span><b>{{ r.name }}</b></span>
          <span class="mono">{{ r.metric }} {{ r.operator }} {{ r.threshold_text || r.threshold_value }}</span>
          <span class="mono">{{ r.sustained_seconds }}s · {{ r.consecutive_breaches }}x · {{ r.window_minutes }}m</span>
          <span class="mono">{{ r.device_category || (r.device_id ? 'Specific Device' : 'All Devices') }}</span>
          <span><em :class="['status-pill', { offline: r.severity === 'critical' && r.enabled, warning: r.severity === 'warning' && r.enabled }]"><i></i>{{ r.enabled ? r.severity : 'off' }}</em></span>
          <span class="row-action-btns">
            <button v-if="canManage" class="outline-button compact" @click="toggleRuleEnabled(r)">{{ r.enabled ? 'Pause' : 'Enable' }}</button>
            <button v-if="canManage" class="outline-button compact" @click="editRule(r)">Edit</button>
            <button v-if="canManage" class="outline-button compact danger-button" @click="deleteRule(r.id)">Remove</button>
          </span>
        </div>
        <div v-if="!rules.length" class="empty-state" style="min-height:95px">
          <strong>No custom alert rules configured yet</strong>
          <span>Use the form above to add sustained latency, downtime, traffic rate, or transferred volume triggers.</span>
        </div>
      </div>
    </section>

    <div class="alerts-split-grid">
      <section class="panel">
        <div class="panel-title">
          <div><small>SUSTAINED EVALUATION STATE</small><h2>Rule States &amp; Active Breaches</h2></div>
        </div>
        <div class="data-table">
          <div class="table-row table-head alert-state-row">
            <span>Device / Rule</span><span>Evaluation</span><span>Breaches</span><span>State</span>
          </div>
          <div v-for="s in states" :key="s.rule_id + s.target_key" class="table-row alert-state-row">
            <span><b>{{ s.device_name }}</b><br><small class="mono" style="color:var(--muted)">{{ ruleNameById(s.rule_id) }}</small></span>
            <span class="mono">{{ s.last_message }}</span>
            <span class="mono">{{ s.breach_count }}</span>
            <span><em :class="['status-pill', { offline: s.active_alert, warning: !s.active_alert && s.breach_count > 0 }]"><i></i>{{ s.active_alert ? 'FIRING' : s.breach_count ? 'ARMED' : 'OK' }}</em></span>
          </div>
          <div v-if="!states.length" class="empty-state" style="min-height:95px">
            <strong>All alert rules nominal</strong>
          </div>
        </div>
      </section>

      <section class="panel">
        <div class="panel-title">
          <div><small>ROLLING TRANSFER LEDGER</small><h2>Traffic Rate &amp; Volume</h2></div>
          <div class="panel-actions">
            <CustomSelect v-model="volumeWindowMinutes" compact min-width="140px" :options="windowOptions" @change="loadAll" />
          </div>
        </div>
        <div class="data-table">
          <div class="table-row table-head volume-ledger-row">
            <span>Device</span><span>Sensor</span><span>Transferred</span><span>Peak Rate</span>
          </div>
          <div v-for="v in volumeRows" :key="v.device_name + v.sensor_key" class="table-row volume-ledger-row">
            <span><b>{{ v.device_name }}</b></span>
            <span class="mono">{{ v.sensor_key }}</span>
            <span class="mono"><b>{{ v.transferred_mb }} MB</b></span>
            <span class="mono">{{ v.peak_mbps }} Mbps</span>
          </div>
          <div v-if="!volumeRows.length" class="empty-state" style="min-height:95px">
            <strong>No traffic volume samples in this window</strong>
          </div>
        </div>
      </section>
    </div>
  </div>
</template>
