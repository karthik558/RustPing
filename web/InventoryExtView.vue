<script setup>
import { ref, computed, onMounted } from 'vue'
import CustomSelect from './CustomSelect.vue'

const props = defineProps({
  devices: { type: Array, default: () => [] },
  canManageDevices: { type: Boolean, default: false },
  canManageSettings: { type: Boolean, default: false },
  canViewLogs: { type: Boolean, default: false }
})
const emit = defineEmits(['flash'])

const activeTab = ref('ipam')
const loading = ref(false)

const subnets = ref([])
const leases = ref([])
const selectedSubnetId = ref('')
const subName = ref('')
const subCidr = ref('10.90.0.0/24')
const subSite = ref('HQ')
const subVlan = ref('')

const leaseIp = ref('')
const leaseMac = ref('')
const leaseHost = ref('')
const leaseSource = ref('dhcp_lease')

const portMappings = ref([])
const portSearch = ref('')

const revisions = ref([])
const cfgDeviceId = ref('')
const cfgRaw = ref('')
const diffLeftId = ref('')
const diffRightId = ref('')
const diffResult = ref(null)

const endpointOverview = ref({ connectors: [], links: [] })
const epName = ref('Corporate Intune')
const epProvider = ref('intune')
const epUrl = ref('https://graph.microsoft.com/v1.0')
const epToken = ref('')
const epConsent = ref(false)

const subnetOptions = computed(() => {
  if (!subnets.value.length) return [{ label: 'Select a Subnet', value: '' }]
  return subnets.value.map(s => ({ label: `${s.name} (${s.cidr})`, value: s.id }))
})

const leaseSourceOptions = [
  { label: 'DHCP Lease', value: 'dhcp_lease' },
  { label: 'ARP / Ping', value: 'ping_arp' },
  { label: 'Static Assignment', value: 'manual' }
]

const cfgDeviceOptions = computed(() => [
  { label: 'Select Device', value: '' },
  ...(props.devices || []).filter(d => d.id).map(d => ({ label: d.name, value: d.id }))
])

const leftRevisionOptions = computed(() => [
  { label: 'Left Revision', value: '' },
  ...(revisions.value || []).map(r => ({
    label: `${r.device_name} · ${(r.retrieved_at_utc || '').slice(0, 19)}`,
    value: r.id
  }))
])

const rightRevisionOptions = computed(() => [
  { label: 'Right Revision', value: '' },
  ...(revisions.value || []).map(r => ({
    label: `${r.device_name} · ${(r.retrieved_at_utc || '').slice(0, 19)}`,
    value: r.id
  }))
])

const endpointProviderOptions = [
  { label: 'Microsoft Intune (Read-Only)', value: 'intune' },
  { label: 'Microsoft MECM (Read-Only)', value: 'mecm' }
]

async function loadIpam() {
  const [sRes, lRes] = await Promise.all([
    fetch('/api/ipam/subnets'),
    fetch(`/api/ipam/leases${selectedSubnetId.value ? `?subnet_id=${encodeURIComponent(selectedSubnetId.value)}` : ''}`)
  ])
  if (sRes.ok) {
    subnets.value = await sRes.json()
    if (!selectedSubnetId.value && subnets.value.length) selectedSubnetId.value = subnets.value[0].id
  }
  if (lRes.ok) leases.value = await lRes.json()
}

async function addSubnet() {
  if (!subName.value.trim() || !subCidr.value.trim()) {
    emit('flash', 'Subnet name and CIDR are required.')
    return
  }
  const r = await fetch('/api/ipam/subnets', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: subName.value.trim(),
      cidr: subCidr.value.trim(),
      site_name: subSite.value.trim(),
      vlan_id: subVlan.value ? Number(subVlan.value) : null
    })
  })
  if (r.ok) {
    subName.value = ''
    emit('flash', 'IPAM subnet saved')
    await loadIpam()
  } else {
    const err = await r.json().catch(() => ({}))
    emit('flash', err.error || 'Failed to save subnet')
  }
}

async function deleteSubnet(id) {
  const r = await fetch(`/api/ipam/subnets/${encodeURIComponent(id)}`, { method: 'DELETE' })
  if (r.ok) {
    emit('flash', 'IPAM subnet removed')
    await loadIpam()
  } else {
    emit('flash', 'Failed to delete subnet')
  }
}

async function addLease() {
  if (!selectedSubnetId.value || !leaseIp.value.trim()) {
    emit('flash', 'Select a subnet and enter an IP address.')
    return
  }
  const r = await fetch('/api/ipam/leases', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      subnet_id: selectedSubnetId.value,
      ip_address: leaseIp.value.trim(),
      mac_address: leaseMac.value.trim(),
      hostname: leaseHost.value.trim(),
      evidence_source: leaseSource.value
    })
  })
  if (r.ok) {
    leaseIp.value = ''
    leaseMac.value = ''
    leaseHost.value = ''
    emit('flash', 'IPAM observation recorded')
    await loadIpam()
  } else {
    const err = await r.json().catch(() => ({}))
    emit('flash', err.error || 'Failed to record lease')
  }
}

async function loadPorts() {
  const q = portSearch.value.trim()
  const r = await fetch(`/api/switch-ports${q ? `?q=${encodeURIComponent(q)}` : ''}`)
  if (r.ok) portMappings.value = await r.json()
}

async function loadConfigs() {
  if (!props.canViewLogs) {
    revisions.value = []
    return
  }
  const r = await fetch(`/api/configs/revisions${cfgDeviceId.value ? `?device_id=${encodeURIComponent(cfgDeviceId.value)}` : ''}`)
  if (r.ok) revisions.value = await r.json()
}

async function captureConfig() {
  if (!cfgDeviceId.value) {
    emit('flash', 'Select a device first.')
    return
  }
  const r = await fetch('/api/configs/capture', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      device_id: cfgDeviceId.value,
      retrieved_via: 'manual',
      raw_config: cfgRaw.value
    })
  })
  if (r.ok) {
    cfgRaw.value = ''
    emit('flash', 'Config revision captured & secrets redacted')
    await loadConfigs()
  } else {
    const err = await r.json().catch(() => ({}))
    emit('flash', err.error || 'Failed to capture configuration revision')
  }
}

async function runDiff() {
  if (!diffLeftId.value || !diffRightId.value) {
    emit('flash', 'Select two configuration revisions to compare.')
    return
  }
  const r = await fetch(`/api/configs/diff?left_id=${encodeURIComponent(diffLeftId.value)}&right_id=${encodeURIComponent(diffRightId.value)}`)
  if (r.ok) {
    diffResult.value = await r.json()
  } else {
    emit('flash', 'Failed to compute configuration diff')
  }
}

async function loadEndpoints() {
  const r = await fetch('/api/endpoints')
  if (r.ok) endpointOverview.value = await r.json()
}

async function saveEndpointConnector() {
  const r = await fetch('/api/endpoints/connectors', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      provider: epProvider.value,
      name: epName.value.trim(),
      base_url: epUrl.value.trim(),
      consent_confirmed: epConsent.value,
      enabled: epConsent.value,
      bearer_token: epToken.value
    })
  })
  if (r.ok) {
    epToken.value = ''
    emit('flash', 'Read-only endpoint link saved')
    await loadEndpoints()
  } else {
    const err = await r.json().catch(() => ({}))
    emit('flash', err.error || 'Consent or fields invalid')
  }
}

async function syncEndpoint(id) {
  const r = await fetch(`/api/endpoints/connectors/${encodeURIComponent(id)}/sync`, { method: 'POST' })
  if (r.ok) {
    const res = await r.json()
    emit('flash', `Endpoint sync: ${res.status} (${res.links_synced || 0} devices)`)
    await loadEndpoints()
  } else {
    const err = await r.json().catch(() => ({}))
    emit('flash', err.error || 'Endpoint synchronization failed')
  }
}

async function loadAll() {
  loading.value = true
  try {
    await Promise.all([loadIpam(), loadPorts(), loadConfigs(), loadEndpoints()])
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  loadAll()
})
</script>

<template>
  <div data-testid="inventory-ext-view">
    <div class="page-title">
      <div>
        <h1>Infrastructure Inventory &amp; Config</h1>
        <p>IPAM subnet utilization with DHCP churn guard, switch-port MAC correlation, redacted config history/diff, and consented read-only Intune/MECM links.</p>
      </div>
      <div class="panel-actions">
        <button class="outline-button compact" :disabled="loading" @click="loadAll">
          {{ loading ? 'Refreshing...' : 'Refresh' }}
        </button>
      </div>
    </div>

    <div class="view-switch-bar" style="margin-bottom:16px">
      <button :class="{ active: activeTab === 'ipam' }" @click="activeTab = 'ipam'">IPAM ({{ subnets.length }})</button>
      <button :class="{ active: activeTab === 'ports' }" @click="activeTab = 'ports'">Switch-Port MACs ({{ portMappings.length }})</button>
      <button v-if="canViewLogs" :class="{ active: activeTab === 'configs' }" @click="activeTab = 'configs'">Config Diff ({{ revisions.length }})</button>
      <button :class="{ active: activeTab === 'endpoints' }" @click="activeTab = 'endpoints'">Intune / MECM ({{ (endpointOverview.links || []).length }})</button>
    </div>

    <template v-if="activeTab === 'ipam'">
      <section v-if="canManageDevices" class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div>
            <small>SUBNETS &amp; LEASE OBSERVATIONS</small>
            <h2>Register IPAM Subnet &amp; Record Address Mapping</h2>
          </div>
        </div>
        <div class="field-grid enterprise-filter-grid" style="margin-bottom:14px">
          <label>Subnet Name<input v-model="subName" placeholder="Corp Users VLAN10" /></label>
          <label>CIDR<input v-model="subCidr" placeholder="10.90.0.0/24" /></label>
          <label>Site<input v-model="subSite" /></label>
          <label>VLAN ID<input v-model="subVlan" type="number" /></label>
          <button class="signal-button compact" @click="addSubnet">Add Subnet</button>
        </div>
        <div class="enterprise-subsection">
          <div class="field-grid enterprise-filter-grid">
            <label>Subnet
              <CustomSelect v-model="selectedSubnetId" min-width="100%" :options="subnetOptions" @change="loadIpam" />
            </label>
            <label>IP Address<input v-model="leaseIp" placeholder="10.90.0.15" /></label>
            <label>MAC Address<input v-model="leaseMac" placeholder="aa:bb:cc:dd:ee:01" /></label>
            <label>Hostname<input v-model="leaseHost" /></label>
            <label>Source
              <CustomSelect v-model="leaseSource" min-width="100%" :options="leaseSourceOptions" />
            </label>
            <button class="outline-button compact" @click="addLease">Record IP/MAC</button>
          </div>
        </div>
      </section>

      <section class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div><small>ADDRESS UTILIZATION ({{ subnets.length }})</small><h2>Registered Subnets</h2></div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1.2fr 1fr 0.8fr 0.8fr 0.8fr 90px;gap:12px">
            <span>Subnet</span><span>CIDR</span><span>Usable</span><span>Util %</span><span>DHCP Churn</span><span style="text-align:right">Action</span>
          </div>
          <div v-for="s in subnets" :key="s.id" class="table-row" style="grid-template-columns:1.2fr 1fr 0.8fr 0.8fr 0.8fr 90px;gap:12px">
            <span><b>{{ s.name }}</b><br><small class="mono">{{ s.site_name }} {{ s.vlan_id ? `· VLAN ${s.vlan_id}` : '' }}</small></span>
            <span class="mono">{{ s.cidr }}</span>
            <span class="mono">{{ s.assigned_count }} / {{ s.total_usable_hosts }}</span>
            <span class="mono">{{ s.utilization_pct }}%</span>
            <span class="mono">{{ s.churn_count }}</span>
            <span class="row-action-btns"><button v-if="canManageDevices" class="outline-button compact danger-button" @click="deleteSubnet(s.id)">Remove</button></span>
          </div>
          <div v-if="!subnets.length" class="empty-state" style="min-height:90px">
            <strong>No IPAM subnets registered</strong>
          </div>
        </div>
      </section>

      <section class="panel">
        <div class="panel-title">
          <div><small>TRACKED LEASES ({{ leases.length }})</small><h2>IP / MAC Assignments</h2></div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1fr 1fr 1fr 1fr 0.9fr 1fr;gap:12px">
            <span>IP</span><span>MAC</span><span>Hostname</span><span>State / Conf</span><span>Churn / MAC Hist</span><span>Last Seen</span>
          </div>
          <div v-for="l in leases" :key="l.id" class="table-row" style="grid-template-columns:1fr 1fr 1fr 1fr 0.9fr 1fr;gap:12px">
            <span class="mono">{{ l.ip_address }}</span>
            <span class="mono">{{ l.mac_address || '-' }}</span>
            <span class="mono">{{ l.hostname || '-' }}</span>
            <span><em :class="['status-pill', { offline: l.state === 'dhcp_churn' }]"><i></i>{{ l.state }} ({{ l.confidence }})</em></span>
            <span class="mono">{{ l.dhcp_churn_count }}x ({{ (l.mac_history || []).length }} MACs)</span>
            <span class="mono">{{ l.last_seen_utc }}</span>
          </div>
          <div v-if="!leases.length" class="empty-state" style="min-height:90px">
            <strong>No IPAM leases recorded</strong>
          </div>
        </div>
      </section>
    </template>

    <template v-else-if="activeTab === 'ports'">
      <section class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div><small>CAM / FDB CORRELATION</small><h2>Filter Switch-Port MAC Mappings</h2></div>
        </div>
        <div class="enterprise-toolbar">
          <input v-model="portSearch" class="rp-inline-input" style="max-width:340px" placeholder="Filter by MAC, IP, hostname, or port..." @change="loadPorts" />
          <button class="signal-button compact" @click="loadPorts">Filter FDB</button>
        </div>
      </section>

      <section class="panel">
        <div class="panel-title">
          <div><small>FORWARDING DATABASE ({{ portMappings.length }})</small><h2>Switch-Port MAC Table</h2></div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1.1fr 0.9fr 1fr 1.1fr 0.9fr 0.9fr;gap:12px">
            <span>Switch</span><span>Port / VLAN</span><span>MAC Address</span><span>Resolved Host / IP</span><span>Confidence</span><span>Type</span>
          </div>
          <div v-for="m in portMappings" :key="m.id" class="table-row" style="grid-template-columns:1.1fr 0.9fr 1fr 1.1fr 0.9fr 0.9fr;gap:12px">
            <span class="mono">{{ m.switch_device_name }}</span>
            <span class="mono">{{ m.port_name }} {{ m.vlan_id ? `(VLAN ${m.vlan_id})` : '' }}</span>
            <span class="mono">{{ m.mac_address }}</span>
            <span class="mono">{{ m.resolved_ip || '-' }} {{ m.resolved_hostname ? `(${m.resolved_hostname})` : '' }}</span>
            <span class="mono">{{ m.confidence }}</span>
            <span class="mono">{{ m.is_uplink ? 'UPLINK / MULTI-MAC' : 'access' }}</span>
          </div>
          <div v-if="!portMappings.length" class="empty-state" style="min-height:95px">
            <strong>No switch-port MAC mappings recorded yet</strong>
          </div>
        </div>
      </section>
    </template>

    <template v-else-if="activeTab === 'configs'">
      <section v-if="canManageDevices" class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div><small>BACKUP CAPTURE &amp; SECRET MASKING</small><h2>Capture Configuration Revision</h2></div>
        </div>
        <div class="field-grid">
          <label>Device
            <CustomSelect v-model="cfgDeviceId" min-width="100%" :options="cfgDeviceOptions" @change="loadConfigs" />
          </label>
          <div class="field-action">
            <button class="signal-button compact" @click="captureConfig">Capture Revision</button>
          </div>
          <label style="grid-column:1 / -1">Config Snapshot (Secrets Redacted Before Save)
            <textarea v-model="cfgRaw" rows="3" placeholder="Paste or capture device configuration..."></textarea>
          </label>
        </div>
      </section>

      <section class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div><small>REVISION COMPARISON</small><h2>Compute Redacted Line Diff</h2></div>
        </div>
        <div class="field-grid enterprise-filter-grid">
          <label>Left Revision
            <CustomSelect v-model="diffLeftId" min-width="100%" :options="leftRevisionOptions" />
          </label>
          <label>Right Revision
            <CustomSelect v-model="diffRightId" min-width="100%" :options="rightRevisionOptions" />
          </label>
          <button class="outline-button compact" @click="runDiff">Compute Line Diff</button>
        </div>
        <div v-if="diffResult" class="config-diff-box">
          <div style="margin-bottom:8px;font-weight:600">
            +{{ diffResult.added_lines }} added · -{{ diffResult.removed_lines }} removed · {{ diffResult.unchanged_lines }} unchanged
          </div>
          <div
            v-for="(l, idx) in diffResult.lines"
            :key="idx"
            :class="l.kind === 'add' ? 'diff-line-add' : l.kind === 'del' ? 'diff-line-del' : 'diff-line-ctx'"
          >
            {{ l.kind === 'add' ? '+' : l.kind === 'del' ? '-' : ' ' }} {{ l.text }}
          </div>
        </div>
      </section>

      <section class="panel">
        <div class="panel-title">
          <div><small>STORED SNAPSHOTS ({{ revisions.length }})</small><h2>Configuration Revision History</h2></div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1.1fr 0.8fr 0.9fr 0.8fr 1fr 1.1fr;gap:12px">
            <span>Device</span><span>Status</span><span>Lines / Redactions</span><span>SHA-256</span><span>Actor</span><span>Captured UTC</span>
          </div>
          <div v-for="r in revisions" :key="r.id" class="table-row" style="grid-template-columns:1.1fr 0.8fr 0.9fr 0.8fr 1fr 1.1fr;gap:12px">
            <span class="mono">{{ r.device_name }} ({{ r.retrieved_via }})</span>
            <span class="mono">{{ r.status }}</span>
            <span class="mono">{{ r.line_count }} lines · {{ r.secret_redactions_count }} masked</span>
            <span class="mono">{{ r.content_sha256 ? r.content_sha256.slice(0, 12) : '-' }}</span>
            <span class="mono">{{ r.retrieved_by }}</span>
            <span class="mono">{{ r.retrieved_at_utc }}</span>
          </div>
          <div v-if="!revisions.length" class="empty-state" style="min-height:90px">
            <strong>No configuration revisions captured yet</strong>
          </div>
        </div>
      </section>
    </template>

    <template v-else-if="activeTab === 'endpoints'">
      <section v-if="canManageSettings" class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div><small>CONSENTED READ-ONLY MDM</small><h2>Configure Intune / MECM Endpoint Link</h2></div>
        </div>
        <div class="field-grid enterprise-filter-grid">
          <label>Provider
            <CustomSelect v-model="epProvider" min-width="100%" :options="endpointProviderOptions" />
          </label>
          <label>Name<input v-model="epName" /></label>
          <label>API Base URL<input v-model="epUrl" /></label>
          <label>Bearer Token<input v-model="epToken" type="password" autocomplete="new-password" /></label>
        </div>
        <div class="alerts-form-footer">
          <label class="rp-toggle-box">
            <input type="checkbox" v-model="epConsent" />
            <span>Confirm Read-Only Consent</span>
          </label>
          <button class="signal-button compact" @click="saveEndpointConnector">Save Opt-In Link</button>
        </div>
      </section>

      <section class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div><small>CONFIGURED ENDPOINT LINKS ({{ (endpointOverview.connectors || []).length }})</small><h2>Endpoint Connectors</h2></div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1fr 1.2fr 0.8fr 0.9fr 90px;gap:12px">
            <span>Connector</span><span>Base URL</span><span>Consent</span><span>Sync Age</span><span style="text-align:right">Action</span>
          </div>
          <div v-for="c in endpointOverview.connectors || []" :key="c.id" class="table-row" style="grid-template-columns:1fr 1.2fr 0.8fr 0.9fr 90px;gap:12px">
            <span class="mono">{{ c.name }} ({{ c.provider }})</span>
            <span class="mono">{{ c.base_url }}</span>
            <span class="mono">{{ c.consent_confirmed ? 'consented' : 'pending' }}</span>
            <span class="mono">{{ c.sync_age_secs !== null ? `${c.sync_age_secs}s (${c.last_status})` : c.last_status }}</span>
            <span class="row-action-btns"><button v-if="canManageDevices" class="outline-button compact" @click="syncEndpoint(c.id)">Sync</button></span>
          </div>
          <div v-if="!(endpointOverview.connectors || []).length" class="empty-state" style="min-height:80px">
            <strong>No endpoint connectors configured</strong>
          </div>
        </div>
      </section>

      <section class="panel">
        <div class="panel-title">
          <div><small>MATCHED ENDPOINTS ({{ (endpointOverview.links || []).length }})</small><h2>External Device Compliance &amp; User Correlation</h2></div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1.1fr 0.9fr 0.9fr 0.8fr 1fr 1fr;gap:12px">
            <span>Endpoint</span><span>OS Version</span><span>Compliance</span><span>Match Conf.</span><span>User</span><span>Synced UTC</span>
          </div>
          <div v-for="l in endpointOverview.links || []" :key="l.id" class="table-row" style="grid-template-columns:1.1fr 0.9fr 0.9fr 0.8fr 1fr 1fr;gap:12px">
            <span><b>{{ l.device_name }}</b><br><small class="mono">{{ l.serial_number }} · {{ l.mac_address }}</small></span>
            <span class="mono">{{ l.os_version }}</span>
            <span class="mono">{{ l.compliance_state }}</span>
            <span class="mono">{{ l.match_confidence }}</span>
            <span class="mono">{{ l.user_principal }}</span>
            <span class="mono">{{ l.last_sync_utc }}</span>
          </div>
          <div v-if="!(endpointOverview.links || []).length" class="empty-state" style="min-height:90px">
            <strong>No external endpoint identities synced</strong>
          </div>
        </div>
      </section>
    </template>
  </div>
</template>
