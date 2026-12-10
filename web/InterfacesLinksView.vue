<script setup>
import { ref, computed, onMounted } from 'vue'
import CustomSelect from './CustomSelect.vue'
import { Network, RefreshCw, Activity, GitBranch, AlertTriangle, CheckCircle2, Play } from 'lucide-vue-next'

const props = defineProps({
  devices: { type: Array, default: () => [] },
  canManageDevices: { type: Boolean, default: true }
})

const emit = defineEmits(['flash'])

const interfaces = ref([])
const lldpLinks = ref([])
const depGraph = ref({ edges: [], suppressed_device_ids: [] })
const selectedDeviceId = ref('all')
const activeTab = ref('interfaces')
const loading = ref(false)
const pollingId = ref(null)

const deviceOptions = computed(() => [
  { label: 'All Monitored Devices', value: 'all' },
  ...props.devices.filter(d => d.id).map(d => ({ label: `${d.name} (${d.ip})`, value: d.id }))
])

const deviceNameById = computed(() => {
  const m = new Map()
  props.devices.forEach(d => { if (d.id) m.set(d.id, d.name) })
  return m
})

const filteredInterfaces = computed(() => {
  if (selectedDeviceId.value === 'all') return interfaces.value
  return interfaces.value.filter(i => i.device_id === selectedDeviceId.value)
})

function formatRate(bps) {
  if (bps === null || bps === undefined) return 'Waiting baseline'
  const mbps = Number(bps) / 1_000_000
  if (mbps >= 1) return `${mbps.toFixed(2)} Mbps`
  const kbps = Number(bps) / 1000
  return `${kbps.toFixed(1)} Kbps`
}

async function loadAll() {
  loading.value = true
  try {
    const [ifRes, lldpRes, depRes] = await Promise.all([
      fetch('/api/interfaces'),
      fetch('/api/topology/lldp-links'),
      fetch('/api/dependencies/graph')
    ])
    if (ifRes.ok) interfaces.value = await ifRes.json()
    if (lldpRes.ok) lldpLinks.value = await lldpRes.json()
    if (depRes.ok) depGraph.value = await depRes.json()
  } finally {
    loading.value = false
  }
}

async function pollDevice(devId) {
  if (!devId || devId === 'all') {
    emit('flash', 'Select a specific device to poll SNMP interfaces & LLDP.')
    return
  }
  pollingId.value = devId
  try {
    const res = await fetch(`/api/devices/${encodeURIComponent(devId)}/interfaces/poll`, { method: 'POST' })
    const data = await res.json().catch(() => ({}))
    if (!res.ok) {
      emit('flash', data.error || 'Interface SNMP poll failed.')
      return
    }
    await loadAll()
    emit('flash', `Reconciled ${(data.interfaces || []).length} interfaces & ${(data.lldp_links || []).length} LLDP neighbors.`)
  } finally {
    pollingId.value = null
  }
}

onMounted(loadAll)
</script>

<template>
  <div data-testid="interfaces-links-view">
    <div class="page-title">
      <div>
        <h1>Interfaces, LLDP Neighbors &amp; Transitive Dependencies</h1>
        <p>Durable IF-MIB interface identity across index shifts, bidirectional counters, errors/discards, physical LLDP links, and site-aware transitive suppression.</p>
      </div>
      <div class="panel-actions" style="gap:8px;flex-wrap:wrap">
        <CustomSelect v-model="selectedDeviceId" min-width="220px" :options="deviceOptions" />
        <button v-if="canManageDevices && selectedDeviceId !== 'all'" class="signal-button compact" :disabled="pollingId === selectedDeviceId" @click="pollDevice(selectedDeviceId)">
          <Play :size="13" /> {{ pollingId ? 'Polling...' : 'Poll SNMP & LLDP' }}
        </button>
        <button class="outline-button compact" :disabled="loading" @click="loadAll">
          <RefreshCw :class="{ spin: loading }" :size="14" /> Refresh
        </button>
      </div>
    </div>

    <div class="view-switch-bar" style="margin-bottom:16px">
      <button :class="{ active: activeTab === 'interfaces' }" @click="activeTab = 'interfaces'">Interfaces ({{ filteredInterfaces.length }})</button>
      <button :class="{ active: activeTab === 'lldp' }" @click="activeTab = 'lldp'">LLDP Neighbors ({{ lldpLinks.length }})</button>
      <button :class="{ active: activeTab === 'dependencies' }" @click="activeTab = 'dependencies'">Dependency Chains ({{ (depGraph.edges || []).length }})</button>
    </div>

    <section v-if="activeTab === 'interfaces'" class="panel">
      <div class="data-table">
        <div class="table-row table-head" style="grid-template-columns:1.2fr 1.2fr 0.6fr 0.9fr 0.8fr 1.2fr 0.9fr 0.8fr">
          <span>Device</span><span>Interface / MAC</span><span>Idx</span><span>State</span><span>Speed</span><span>In / Out Rate</span><span>Err / Disc</span><span>Flaps</span>
        </div>
        <div v-for="iface in filteredInterfaces" :key="iface.interface_id" class="table-row" style="grid-template-columns:1.2fr 1.2fr 0.6fr 0.9fr 0.8fr 1.2fr 0.9fr 0.8fr;align-items:center">
          <span><b>{{ deviceNameById.get(iface.device_id) || iface.device_id }}</b><br><small class="mono" style="color:var(--muted)">{{ iface.interface_id }}</small></span>
          <span><b>{{ iface.if_name || iface.if_descr }}</b><br><small class="mono" style="color:var(--muted)">{{ iface.mac_address || iface.if_alias || iface.stable_key }}</small></span>
          <span class="mono">#{{ iface.if_index }}</span>
          <span>
            <em :class="['status-pill', { offline: iface.oper_status !== 'up' }]"><i></i>{{ iface.admin_status }}/{{ iface.oper_status }}</em>
            <small v-if="iface.discontinuity_detected" style="display:block;color:var(--warn)">Discontinuity</small>
          </span>
          <span class="mono">{{ iface.speed_mbps ? `${iface.speed_mbps} Mbps` : 'Unknown' }}</span>
          <span class="mono" style="font-size:11px">
            Rx: {{ formatRate(iface.in_bps) }} {{ iface.in_util_pct !== null && iface.in_util_pct !== undefined ? `(${iface.in_util_pct}%)` : '' }}<br>
            Tx: {{ formatRate(iface.out_bps) }} {{ iface.out_util_pct !== null && iface.out_util_pct !== undefined ? `(${iface.out_util_pct}%)` : '' }}
          </span>
          <span class="mono" style="font-size:11px">{{ iface.last_in_errors }}/{{ iface.last_out_errors }} err · {{ iface.last_in_discards }}/{{ iface.last_out_discards }} disc</span>
          <span class="mono">{{ iface.flap_count }}</span>
        </div>
        <div v-if="!filteredInterfaces.length" class="empty-state" style="min-height:110px">
          <strong>No interfaces polled yet</strong>
          <span>Select a switch or router above and click Poll SNMP &amp; LLDP.</span>
        </div>
      </div>
    </section>

    <section v-if="activeTab === 'lldp'" class="panel">
      <div class="data-table">
        <div class="table-row table-head" style="grid-template-columns:1.2fr 1fr 1.2fr 1fr 0.8fr 1fr 1.2fr">
          <span>Local Device</span><span>Local Port</span><span>Remote Neighbor</span><span>Remote Port</span><span>State</span><span>Confidence</span><span>Last Observed</span>
        </div>
        <div v-for="l in lldpLinks" :key="l.link_id" class="table-row" style="grid-template-columns:1.2fr 1fr 1.2fr 1fr 0.8fr 1fr 1.2fr;align-items:center">
          <span><b>{{ l.local_device_name }}</b><br><small class="mono" style="color:var(--muted)">{{ l.local_device_id }}</small></span>
          <span class="mono">{{ l.local_port_name }}</span>
          <span><b>{{ l.remote_sys_name || 'Unknown' }}</b><br><small class="mono" style="color:var(--muted)">{{ l.remote_chassis_id || l.remote_device_id || '-' }}</small></span>
          <span class="mono">{{ l.remote_port_id }} {{ l.remote_port_desc ? `(${l.remote_port_desc})` : '' }}</span>
          <span><em :class="['status-pill', { offline: l.link_state !== 'up' }]"><i></i>{{ l.link_state }}</em></span>
          <span class="mono" style="font-size:11px">{{ l.confidence }}</span>
          <span class="mono" style="font-size:11px">{{ l.last_observed_utc }}</span>
        </div>
        <div v-if="!lldpLinks.length" class="empty-state" style="min-height:110px">
          <strong>No LLDP neighbors discovered yet</strong>
          <span>LLDP adjacencies appear here after polling SNMP switches implementing IEEE 802.1AB.</span>
        </div>
      </div>
    </section>

    <section v-if="activeTab === 'dependencies'" class="panel">
      <div class="data-table">
        <div class="table-row table-head" style="grid-template-columns:1.2fr 1.2fr 0.9fr 0.9fr 1.6fr">
          <span>Child Device</span><span>Resolved Upstream Parent</span><span>Site Scope</span><span>Suppression</span><span>Transitive Upstream Chain</span>
        </div>
        <div v-for="e in (depGraph.edges || [])" :key="e.child_id" class="table-row" style="grid-template-columns:1.2fr 1.2fr 0.9fr 0.9fr 1.6fr;align-items:center">
          <span><b>{{ e.child_name }}</b><br><small class="mono" style="color:var(--muted)">ref: {{ e.parent_ref }}</small></span>
          <span>{{ e.resolved_parent_name || 'Unresolved parent' }}<br><small v-if="e.resolved_parent_id" class="mono" style="color:var(--muted)">{{ e.resolved_parent_id }}</small></span>
          <span class="mono">{{ e.site_key }}</span>
          <span>
            <em v-if="e.suppressed" class="status-pill offline"><i></i>Suppressed ({{ e.suppressed_by }})</em>
            <em v-else class="status-pill"><i></i>Active</em>
            <small v-if="e.cycle_detected" style="display:block;color:var(--warn)">Cycle Broken</small>
          </span>
          <span class="mono" style="font-size:11px">{{ (e.dependency_chain || []).join(' -> ') || '-' }}</span>
        </div>
        <div v-if="!(depGraph.edges || []).length" class="empty-state" style="min-height:110px">
          <strong>No parent dependency links configured</strong>
          <span>Assign a Parent Device on child devices to enable transitive outage suppression.</span>
        </div>
      </div>
    </section>
  </div>
</template>
