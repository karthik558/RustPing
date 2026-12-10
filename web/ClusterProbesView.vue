<script setup>
import { ref, reactive, onMounted } from 'vue'
import CustomSelect from './CustomSelect.vue'
import { Server, ShieldCheck, Activity, Radio, RefreshCw, Plus, Trash2, Copy, ArrowRightLeft, Save } from 'lucide-vue-next'

const props = defineProps({
  deviceGroups: { type: Array, default: () => [] },
  canManageSettings: { type: Boolean, default: true },
  canManageDevices: { type: Boolean, default: true }
})

const emit = defineEmits(['flash', 'probesUpdated'])

const clusterStatus = ref(null)
const schedulerHealth = ref(null)
const probes = ref([])
const loading = ref(false)
const savingCluster = ref(false)
const newlyIssuedProbe = ref(null)

const roleModeOptions = [
  { label: 'Automatic Election (Primary / Standby)', value: 'auto' },
  { label: 'Prefer Primary', value: 'prefer_primary' },
  { label: 'Standby Only', value: 'standby_only' }
]

const defaultAdvertiseUrl = (typeof window !== 'undefined' && window.location?.origin) || 'http://127.0.0.1:8000'

const clusterForm = reactive({
  enabled: false,
  cluster_id: 'rustping-ha-cluster',
  node_id: 'node-primary-01',
  node_name: 'RustPing Primary Node',
  role_mode: 'auto',
  priority: 10,
  advertise_url: defaultAdvertiseUrl,
  peersText: '',
  shared_secret: '',
  heartbeat_interval_secs: 3,
  failover_timeout_secs: 10
})

const peerNodeForm = reactive({
  node_id: '',
  node_name: '',
  advertise_url: '',
  priority: 20
})

const probeForm = reactive({
  id: '',
  name: '',
  location: '',
  assignedGroupsText: '',
  capabilitiesText: 'icmp, http, snmpv3, wmi, vmware, aws, docker'
})

function formatShortTs(iso) {
  if (!iso) return 'Never'
  return String(iso).replace('T', ' ').replace(/\.\d+/, '').replace(/\+00:00|Z$/, ' UTC')
}

async function loadAll() {
  loading.value = true
  try {
    const [cRes, pRes, sRes] = await Promise.all([
      fetch('/api/cluster/status'),
      fetch('/api/probes'),
      fetch('/api/system/scheduler-health')
    ])
    if (sRes.ok) {
      schedulerHealth.value = await sRes.json()
    }
    if (cRes.ok) {
      const c = await cRes.json()
      clusterStatus.value = c
      const s = c.settings || {}
      Object.assign(clusterForm, {
        enabled: Boolean(s.enabled),
        cluster_id: s.cluster_id || 'rustping-ha-cluster',
        node_id: s.node_id || 'node-primary-01',
        node_name: s.node_name || 'RustPing Primary Node',
        role_mode: s.role_mode || 'auto',
        priority: Number(s.priority ?? 10),
        advertise_url: s.advertise_url || defaultAdvertiseUrl,
        peersText: (s.peers || []).join(', '),
        shared_secret: '',
        heartbeat_interval_secs: Number(s.heartbeat_interval_secs || 3),
        failover_timeout_secs: Number(s.failover_timeout_secs || 10)
      })
    }
    if (pRes.ok) {
      probes.value = await pRes.json()
    }
  } finally {
    loading.value = false
  }
}

async function saveClusterConfig() {
  savingCluster.value = true
  try {
    const peers = clusterForm.peersText.split(',').map(s => s.trim()).filter(Boolean)
    const res = await fetch('/api/cluster/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        enabled: clusterForm.enabled,
        cluster_id: clusterForm.cluster_id.trim(),
        node_id: clusterForm.node_id.trim(),
        node_name: clusterForm.node_name.trim(),
        role_mode: clusterForm.role_mode,
        priority: Number(clusterForm.priority || 10),
        advertise_url: clusterForm.advertise_url.trim(),
        peers,
        shared_secret: clusterForm.shared_secret.trim() || null,
        heartbeat_interval_secs: Number(clusterForm.heartbeat_interval_secs || 3),
        failover_timeout_secs: Number(clusterForm.failover_timeout_secs || 10)
      })
    })
    if (!res.ok) throw new Error()
    clusterStatus.value = await res.json()
    clusterForm.shared_secret = ''
    emit('flash', 'High Availability cluster settings updated.')
  } catch {
    emit('flash', 'Could not update HA cluster configuration.')
  } finally {
    savingCluster.value = false
  }
}

async function registerPeerNode() {
  if (!peerNodeForm.node_id.trim() || !peerNodeForm.node_name.trim()) {
    emit('flash', 'Peer Node ID and Name are required.')
    return
  }
  const res = await fetch('/api/cluster/nodes', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      node_id: peerNodeForm.node_id.trim(),
      node_name: peerNodeForm.node_name.trim(),
      advertise_url: peerNodeForm.advertise_url.trim() || 'http://127.0.0.1:8001',
      priority: Number(peerNodeForm.priority || 20)
    })
  })
  if (res.ok) {
    Object.assign(peerNodeForm, { node_id: '', node_name: '', advertise_url: '', priority: 20 })
    await loadAll()
    emit('flash', 'Cluster standby/peer node registered.')
  } else {
    emit('flash', 'Failed to register cluster node.')
  }
}

async function triggerFailover(targetNodeId = null) {
  const label = targetNodeId || 'highest-priority eligible node'
  if (!window.confirm(`Promote ${label} to cluster Primary leader?`)) return
  const res = await fetch('/api/cluster/failover', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target_node_id: targetNodeId })
  })
  if (res.ok) {
    clusterStatus.value = await res.json()
    emit('flash', `Cluster leader elected: ${clusterStatus.value.active_leader_id} (Term ${clusterStatus.value.term}).`)
  } else {
    emit('flash', 'Failover could not be completed.')
  }
}

async function registerProbe() {
  if (!probeForm.name.trim()) {
    emit('flash', 'Remote probe name is required.')
    return
  }
  const assigned_groups = probeForm.assignedGroupsText.split(',').map(s => s.trim()).filter(Boolean)
  const capabilities = probeForm.capabilitiesText.split(',').map(s => s.trim()).filter(Boolean)
  const res = await fetch('/api/probes', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      id: probeForm.id.trim(),
      name: probeForm.name.trim(),
      location: probeForm.location.trim() || 'Branch Site',
      assigned_groups,
      capabilities
    })
  })
  if (!res.ok) {
    emit('flash', 'Failed to register remote probe.')
    return
  }
  newlyIssuedProbe.value = await res.json()
  Object.assign(probeForm, { id: '', name: '', location: '', assignedGroupsText: '' })
  await loadAll()
  emit('probesUpdated', probes.value)
  emit('flash', `Provisioned remote probe "${newlyIssuedProbe.value.probe.name}" — copy deploy command now.`)
}

async function deleteProbe(id) {
  if (!window.confirm(`Remove remote probe "${id}"?`)) return
  const res = await fetch(`/api/probes/${encodeURIComponent(id)}`, { method: 'DELETE' })
  if (res.ok) {
    await loadAll()
    emit('probesUpdated', probes.value)
    emit('flash', `Removed remote probe ${id}.`)
  }
}

async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(text)
    emit('flash', `Copied ${label} to clipboard.`)
  } catch {
    emit('flash', `Select and copy the ${label} manually.`)
  }
}

onMounted(loadAll)
</script>

<template>
  <div data-testid="cluster-probes-view">
    <div class="page-title">
      <div>
        <h1>High Availability Cluster &amp; Distributed Probes</h1>
        <p>Configure multi-server HA failover leases with monotonic fencing terms and deploy remote branch monitoring probes.</p>
      </div>
      <div class="panel-actions">
        <button class="outline-button compact" :disabled="loading" @click="loadAll">
          <RefreshCw :class="{ spin: loading }" :size="14" /> Refresh Cluster &amp; Probes
        </button>
      </div>
    </div>

    <section v-if="clusterStatus" class="metric-grid">
      <article>
        <div><small>HA CLUSTERING</small><strong>{{ clusterStatus.settings?.enabled ? 'ACTIVE' : 'STANDALONE' }}</strong></div>
        <span><ShieldCheck :size="18" /></span>
        <p><b>{{ clusterStatus.online_nodes ?? (clusterStatus.nodes || []).length }}</b> / {{ clusterStatus.total_nodes ?? (clusterStatus.nodes || []).length }} reachable (quorum {{ clusterStatus.quorum_required ?? 1 }})</p>
      </article>
      <article>
        <div><small>LOCAL NODE ROLE</small><strong style="color:var(--lime)">{{ clusterStatus.local_role?.toUpperCase() }}</strong></div>
        <span><Activity :size="18" /></span>
        <p>Leader: <b>{{ clusterStatus.active_leader_id || 'None (quorum blocked)' }}</b> · Term #{{ clusterStatus.term }}</p>
      </article>
      <article>
        <div><small>REPLICATION &amp; READINESS</small><strong :style="{ color: clusterStatus.failover_ready || clusterStatus.is_active_leader ? 'var(--lime)' : 'var(--warn)' }">{{ (clusterStatus.replication_status || 'standalone').toUpperCase() }}</strong></div>
        <span><Server :size="18" /></span>
        <p>Config v{{ clusterStatus.config_version ?? 1 }} · {{ clusterStatus.readiness_reason || 'Ready' }}</p>
      </article>
      <article>
        <div><small>DISTRIBUTED PROBES</small><strong>{{ probes.length }}</strong></div>
        <span><Radio :size="18" /></span>
        <p><b>{{ probes.filter(p => p.status === 'online').length }}</b> branch probes online</p>
      </article>
    </section>

    <div v-if="clusterStatus?.settings?.enabled" class="panel" style="margin-bottom:16px;padding:12px 16px;font-size:12px;color:var(--muted)">
      <strong style="color:var(--ink)">Cluster Failure Model &amp; Sync Health:</strong>
      {{ clusterStatus.failure_model }}
      <span v-if="clusterStatus.last_replication_utc" class="mono"> · Last sync: {{ clusterStatus.last_replication_utc }}</span>
      <span v-if="clusterStatus.replication_lag_secs !== null && clusterStatus.replication_lag_secs !== undefined" class="mono"> · Lag: {{ clusterStatus.replication_lag_secs }}s</span>
      <span v-if="clusterStatus.last_recoverable_obs_utc" class="mono"> · Last recoverable obs: {{ clusterStatus.last_recoverable_obs_utc }}</span>
      <span v-if="clusterStatus.last_replication_error" style="color:var(--danger)"> · Sync Error: {{ clusterStatus.last_replication_error }}</span>
    </div>

    <section v-if="schedulerHealth" class="panel" style="margin-bottom:16px">
      <div class="panel-title">
        <div>
          <small>SCHEDULER OBSERVABILITY &amp; SLOW-TARGET ISOLATION</small>
          <h2>Polling, Report &amp; Ingest Pipeline Health</h2>
        </div>
      </div>
      <div class="metric-grid" style="margin-bottom:0">
        <article>
          <div><small>LAST POLL DURATION</small><strong>{{ schedulerHealth.last_poll_duration_ms || 0 }} ms</strong></div>
          <p>Due lag: <b>{{ schedulerHealth.scheduler_lag_ms || 0 }} ms</b> · Budget: {{ schedulerHealth.slow_target_budget_ms || 12000 }} ms</p>
        </article>
        <article>
          <div><small>IN-FLIGHT / SLOW TARGETS</small><strong>{{ schedulerHealth.in_flight_polls || 0 }} / {{ schedulerHealth.slow_targets_isolated || 0 }}</strong></div>
          <p>Queue depth: <b>{{ schedulerHealth.queued_ingest_items || 0 }}</b></p>
        </article>
        <article>
          <div><small>WRITER FAILURES</small><strong :style="{ color: schedulerHealth.writer_failures ? 'var(--danger)' : 'var(--lime)' }">{{ schedulerHealth.writer_failures || 0 }}</strong></div>
          <p>Last ok: {{ formatShortTs(schedulerHealth.last_success_utc) }}</p>
        </article>
        <article>
          <div><small>REPORT SCHEDULER LAG</small><strong>{{ schedulerHealth.report_scheduler_lag_ms || 0 }} ms</strong></div>
          <p>Last tick: {{ formatShortTs(schedulerHealth.last_report_tick_utc) }}</p>
        </article>
      </div>
    </section>

    <section v-if="(clusterStatus?.per_table_contract || []).length" class="panel" style="margin-bottom:16px">
      <div class="panel-title">
        <div>
          <small>HA PER-TABLE OWNERSHIP &amp; RECOVERY OBJECTIVES</small>
          <h2>Data-Class Replication Contract (RPO / RTO)</h2>
        </div>
      </div>
      <div class="data-table">
        <div class="table-row table-head" style="grid-template-columns:1.2fr 1fr 1.2fr 1.4fr 1.8fr">
          <span>Data Class</span><span>Ownership</span><span>RPO</span><span>RTO</span><span>Tables</span>
        </div>
        <div v-for="c in clusterStatus.per_table_contract" :key="c.data_class" class="table-row" style="grid-template-columns:1.2fr 1fr 1.2fr 1.4fr 1.8fr;align-items:start">
          <span><b>{{ c.data_class }}</b><br><small style="color:var(--muted)">{{ c.notes }}</small></span>
          <span class="mono" style="font-size:11px">{{ c.ownership_model }}</span>
          <span class="mono" style="font-size:11px">{{ c.rpo_description }}</span>
          <span class="mono" style="font-size:11px">{{ c.rto_description }}</span>
          <span class="mono" style="font-size:11px">{{ (c.tables || []).join(', ') }}</span>
        </div>
      </div>
    </section>

    <div class="ha-split-grid" style="margin-bottom:16px">
      <section class="panel">
        <div class="panel-title">
          <div><small>FAILOVER &amp; ELECTION POLICY</small><h2>Local Node HA Configuration</h2></div>
          <div class="panel-actions">
            <button v-if="canManageSettings" class="outline-button compact" @click="triggerFailover(null)">
              <ArrowRightLeft :size="13" /> Failover Election
            </button>
          </div>
        </div>
        <div class="field-grid">
          <label>Cluster ID <input v-model="clusterForm.cluster_id" /></label>
          <label>Local Node ID <input v-model="clusterForm.node_id" /></label>
          <label>Local Node Name <input v-model="clusterForm.node_name" /></label>
          <label>Role Mode
            <CustomSelect v-model="clusterForm.role_mode" min-width="100%" :options="roleModeOptions" />
          </label>
          <label>Election Priority (lower wins) <input type="number" v-model.number="clusterForm.priority" /></label>
          <label>Advertise Base URL <input v-model="clusterForm.advertise_url" placeholder="http://10.0.0.10:8000" /></label>
          <label>Heartbeat Interval (sec) <input type="number" min="2" v-model.number="clusterForm.heartbeat_interval_secs" /></label>
          <label>Failover Timeout (sec) <input type="number" min="4" v-model.number="clusterForm.failover_timeout_secs" /></label>
          <label style="grid-column:span 2">Peer Server URLs (comma-separated)
            <input v-model="clusterForm.peersText" placeholder="http://standby-01:8000, http://standby-02:8000" />
          </label>
          <label style="grid-column:span 2">Cluster Shared Secret (X-Cluster-Secret)
            <input v-model="clusterForm.shared_secret" type="password" autocomplete="new-password" :placeholder="clusterStatus?.settings?.secret_configured ? 'Secret configured — leave blank to keep existing' : 'Enter cluster shared secret'" />
          </label>
        </div>
        <div v-if="canManageSettings" class="alerts-form-footer">
          <label class="rp-toggle-box">
            <input type="checkbox" v-model="clusterForm.enabled" />
            <span>Enable Clustered Polling &amp; Auto-Failover</span>
          </label>
          <button class="signal-button compact" :disabled="savingCluster" @click="saveClusterConfig">
            <Save :size="13" /> Save HA Config
          </button>
        </div>
      </section>

      <section class="panel">
        <div class="panel-title">
          <div><small>QUORUM MEMBERSHIP &amp; PROMOTION</small><h2>Cluster Nodes &amp; Failover Events</h2></div>
        </div>
        <div v-if="canManageSettings" class="field-grid ha-peer-add-grid">
          <label>Peer Node ID <input v-model="peerNodeForm.node_id" placeholder="node-standby-02" /></label>
          <label>Name <input v-model="peerNodeForm.node_name" placeholder="Standby DR" /></label>
          <label>Advertise URL <input v-model="peerNodeForm.advertise_url" placeholder="http://10.0.1.10:8000" /></label>
          <label>Priority <input type="number" v-model.number="peerNodeForm.priority" /></label>
          <button class="outline-button compact" style="height:40px" @click="registerPeerNode"><Plus :size="13" /> Add Peer</button>
        </div>
        <div class="data-table" style="margin-bottom:14px">
          <div class="table-row table-head ha-node-row"><span>Node</span><span>Role</span><span>Priority</span><span>Status</span><span style="text-align:right">Promote</span></div>
          <div v-for="n in (clusterStatus?.nodes || [])" :key="n.node_id" class="table-row ha-node-row">
            <span><b>{{ n.node_name }}</b><br><small class="mono" style="color:var(--muted)">{{ n.node_id }}</small></span>
            <span class="mono">{{ n.role }}</span>
            <span class="mono">{{ n.priority }}</span>
            <span><em :class="['status-pill', { offline: n.status !== 'online' }]"><i></i>{{ n.status }}</em></span>
            <span class="row-action-btns">
              <button v-if="canManageSettings && n.node_id !== clusterStatus?.active_leader_id" class="outline-button compact" @click="triggerFailover(n.node_id)">Promote</button>
              <span v-else class="mono" style="font-size:10px;color:var(--lime)">ACTIVE</span>
            </span>
          </div>
        </div>
        <span class="enterprise-kicker" style="color:var(--muted);margin-bottom:6px">Recent Failover &amp; Election Audit Log</span>
        <div class="ha-audit-feed">
          <div v-for="ev in (clusterStatus?.events || []).slice(0, 8)" :key="ev.id" class="ha-audit-item">
            <span class="mono">[Term {{ ev.term }}] {{ ev.event_type }}</span> · <b>{{ ev.to_node || '-' }}</b> — {{ ev.reason }}
          </div>
          <div v-if="!(clusterStatus?.events || []).length" style="color:var(--muted);padding:8px 0">No failover events recorded.</div>
        </div>
      </section>
    </div>

    <section class="panel">
      <div class="panel-title">
        <div>
          <small>DISTRIBUTED EDGE &amp; BRANCH MONITORING PROBES ({{ probes.length }})</small>
          <h2>Remote Probe Deployment &amp; Fleet</h2>
        </div>
      </div>

      <div v-if="canManageDevices" class="field-grid" style="margin-bottom:14px">
        <label>Probe Name <input v-model="probeForm.name" placeholder="e.g. NYC Branch Office Probe" /></label>
        <label>Probe ID (Optional) <input v-model="probeForm.id" placeholder="Auto-generated if blank" /></label>
        <label>Site Location <input v-model="probeForm.location" placeholder="New York HQ / eu-central-1" /></label>
        <label>Assigned Groups (comma-separated) <input v-model="probeForm.assignedGroupsText" placeholder="Branch-NYC, DMZ" /></label>
        <label>Supported Capabilities <input v-model="probeForm.capabilitiesText" /></label>
        <div style="display:flex;align-items:flex-end">
          <button class="signal-button compact" style="width:100%;height:40px" @click="registerProbe"><Plus :size="14" /> Provision Probe Token</button>
        </div>
      </div>

      <div v-if="newlyIssuedProbe" class="probe-token-banner">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;flex-wrap:wrap;gap:8px">
          <strong style="color:var(--lime)">Probe Provisioned: {{ newlyIssuedProbe.probe.name }} ({{ newlyIssuedProbe.probe.id }})</strong>
          <button class="outline-button compact" @click="newlyIssuedProbe = null">Dismiss</button>
        </div>
        <div class="probe-token-copy-row">
          <input :value="newlyIssuedProbe.deploy_token" readonly />
          <button class="outline-button compact" @click="copyText(newlyIssuedProbe.deploy_token, 'probe token')"><Copy :size="13" /> Copy Token</button>
        </div>
        <div class="probe-token-copy-row" style="margin-bottom:0">
          <input :value="newlyIssuedProbe.launch_command" readonly />
          <button class="signal-button compact" @click="copyText(newlyIssuedProbe.launch_command, 'launch command')"><Copy :size="13" /> Copy CLI Command</button>
        </div>
      </div>

      <div class="data-table">
        <div class="table-row table-head probe-fleet-row">
          <span>Probe</span><span>Location</span><span>Status</span><span>RTT / Spool</span><span>Cfg Ver</span><span>Assigned Groups</span><span>Last Seen</span><span style="text-align:right">Del</span>
        </div>
        <div v-for="p in probes" :key="p.id" class="table-row probe-fleet-row">
          <span><b>{{ p.name }}</b><br><small class="mono" style="color:var(--muted)">{{ p.id }}</small></span>
          <span class="mono">{{ p.location }}</span>
          <span><em :class="['status-pill', { offline: p.status !== 'online' }]"><i></i>{{ p.status }}</em></span>
          <span class="mono">{{ p.latency_ms }} ms · q={{ p.queue_depth || 0 }}{{ (p.discarded_count || 0) ? ` · drop=${p.discarded_count}` : '' }}{{ (p.oldest_queued_age_secs || 0) ? ` · age=${p.oldest_queued_age_secs}s` : '' }}</span>
          <span class="mono">v{{ p.config_version }}</span>
          <span class="mono">{{ (p.assigned_groups || []).join(', ') || 'Direct devices only' }}</span>
          <span class="mono">{{ formatShortTs(p.last_seen_utc) }}</span>
          <span class="row-action-btns">
            <button v-if="canManageDevices" class="outline-button compact danger-button" aria-label="Delete probe" @click="deleteProbe(p.id)"><Trash2 :size="12" /></button>
          </span>
        </div>
        <div v-if="!probes.length" class="empty-state" style="min-height:95px">
          <strong>No remote probes deployed yet</strong>
          <span>Provision a probe token above and run the binary with <code>--probe</code> on any branch host.</span>
        </div>
      </div>
    </section>
  </div>
</template>
