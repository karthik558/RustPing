<script setup>
import { ref, computed, onMounted } from 'vue'
import CustomSelect from './CustomSelect.vue'

const props = defineProps({
  canManageDevices: { type: Boolean, default: false },
  canManageSettings: { type: Boolean, default: false }
})
const emit = defineEmits(['flash'])

const activeTab = ref('sites')
const loading = ref(false)
const syncingId = ref('')
const showCustomPaths = ref(false)
const overview = ref({
  connectors: [],
  sites: [],
  aps: [],
  radios: [],
  total_clients: 0,
  stage_failure_clients: 0,
  telemetry_unavailable_count: 0
})

const selectedSite = ref('')
const clientQuery = ref('')
const failureStageFilter = ref('')
const clientSearch = ref({ clients: [], ambiguous: false, ambiguous_reason: null })
const selectedClientKey = ref('')
const clientEvents = ref([])

const vendorPresets = {
  aruba_central: {
    label: 'HPE Aruba Central',
    name: 'HPE Aruba Central',
    baseUrl: 'https://apigw-prod2.central.arubanetworks.com',
    oauthUrl: 'https://apigw-prod2.central.arubanetworks.com/oauth2/token',
    version: 'v2',
    authHeader: 'Authorization',
    siteHint: 'Optional site filter',
    insecureTls: false
  },
  tplink_omada: {
    label: 'TP-Link Omada SDN',
    name: 'TP-Link Omada Controller',
    baseUrl: 'https://omada.local:8043',
    oauthUrl: '',
    version: 'v1',
    authHeader: 'Authorization',
    siteHint: 'default or omadacId/siteId',
    insecureTls: true
  },
  unifi: {
    label: 'Ubiquiti UniFi',
    name: 'UniFi Network Controller',
    baseUrl: 'https://unifi.local',
    oauthUrl: '',
    version: 'v1',
    authHeader: 'X-API-KEY',
    siteHint: 'default',
    insecureTls: true
  },
  cisco_meraki: {
    label: 'Cisco Meraki',
    name: 'Cisco Meraki Wireless',
    baseUrl: 'https://api.meraki.com',
    oauthUrl: '',
    version: 'v1',
    authHeader: 'X-Cisco-Meraki-API-Key',
    siteHint: 'Network ID (e.g. L_123456)',
    insecureTls: false
  },
  cisco_wlc: {
    label: 'Cisco Catalyst / WLC',
    name: 'Cisco C9800 WLC',
    baseUrl: 'https://c9800.local',
    oauthUrl: '',
    version: 'v1',
    authHeader: 'Authorization',
    siteHint: 'default',
    insecureTls: true
  },
  ruckus: {
    label: 'Ruckus SmartZone / RUCKUS One',
    name: 'Ruckus Wireless',
    baseUrl: 'https://smartzone.local:8443',
    oauthUrl: '',
    version: 'v11_1',
    authHeader: 'Authorization',
    siteHint: 'domain / zone ID',
    insecureTls: true
  },
  juniper_mist: {
    label: 'Juniper Mist',
    name: 'Juniper Mist Cloud',
    baseUrl: 'https://api.mist.com',
    oauthUrl: '',
    version: 'v1',
    authHeader: 'Authorization',
    siteHint: 'Mist Site UUID',
    insecureTls: false
  },
  generic_json: {
    label: 'Generic REST Controller (Any Vendor)',
    name: 'Wireless Controller',
    baseUrl: 'https://controller.local',
    oauthUrl: '',
    version: 'v1',
    authHeader: 'Authorization',
    siteHint: 'default',
    insecureTls: false
  }
}

const vendorOptions = Object.entries(vendorPresets).map(([value, p]) => ({
  label: p.label,
  value
}))

const cVendor = ref('aruba_central')
const cName = ref(vendorPresets.aruba_central.name)
const cBaseUrl = ref(vendorPresets.aruba_central.baseUrl)
const cVersion = ref(vendorPresets.aruba_central.version)
const cSiteId = ref('')
const cAuthHeader = ref(vendorPresets.aruba_central.authHeader)
const cInsecureTls = ref(false)
const cCustomApsPath = ref('')
const cCustomClientsPath = ref('')
const cCustomSitesPath = ref('')
const cOauthUrl = ref(vendorPresets.aruba_central.oauthUrl)
const cClientId = ref('')
const cClientSecret = ref('')
const cRefreshToken = ref('')
const cAccessToken = ref('')

function vendorLabel(v) {
  return vendorPresets[v]?.label || v || 'Wireless Controller'
}

function applyVendorPreset(nextVendor) {
  const p = vendorPresets[nextVendor] || vendorPresets.generic_json
  cName.value = p.name
  cBaseUrl.value = p.baseUrl
  cOauthUrl.value = p.oauthUrl
  cVersion.value = p.version
  cAuthHeader.value = p.authHeader
  cInsecureTls.value = p.insecureTls
  if (nextVendor === 'generic_json') showCustomPaths.value = true
}

const siteDropdownOptions = computed(() => {
  const s = new Set()
  for (const st of overview.value.sites || []) {
    if (st.site_name) s.add(st.site_name)
  }
  return [
    { label: 'All Wireless Sites', value: '' },
    ...Array.from(s).sort().map(name => ({ label: name, value: name }))
  ]
})

const failureStageOptions = [
  { label: 'All Stages', value: '' },
  { label: 'Association', value: 'association' },
  { label: 'Authentication', value: 'auth' },
  { label: 'DHCP', value: 'dhcp' },
  { label: 'DNS', value: 'dns' }
]

async function loadOverview() {
  const params = new URLSearchParams()
  if (selectedSite.value) params.set('site', selectedSite.value)
  const qs = params.toString()
  const r = await fetch(`/api/wireless/overview${qs ? `?${qs}` : ''}`)
  if (r.ok) overview.value = await r.json()
}

async function searchClients() {
  const params = new URLSearchParams()
  if (selectedSite.value) params.set('site', selectedSite.value)
  if (clientQuery.value.trim()) params.set('q', clientQuery.value.trim())
  if (failureStageFilter.value) params.set('failure_stage', failureStageFilter.value)
  const qs = params.toString()
  const r = await fetch(`/api/wireless/clients${qs ? `?${qs}` : ''}`)
  if (r.ok) clientSearch.value = await r.json()
}

async function loadClientEvents(ckey) {
  selectedClientKey.value = ckey
  const r = await fetch(`/api/wireless/clients/${encodeURIComponent(ckey)}/events`)
  if (r.ok) clientEvents.value = await r.json()
}

async function saveConnector() {
  if (!cName.value.trim() || !cBaseUrl.value.trim()) {
    emit('flash', 'Connector name and controller base URL are required')
    return
  }
  const r = await fetch('/api/wireless/connectors', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      vendor: cVendor.value,
      name: cName.value.trim(),
      base_url: cBaseUrl.value.trim(),
      api_version: cVersion.value.trim() || 'v1',
      controller_site_id: cSiteId.value.trim(),
      auth_header_name: cAuthHeader.value.trim() || 'Authorization',
      insecure_tls: cInsecureTls.value,
      custom_aps_path: cCustomApsPath.value.trim(),
      custom_clients_path: cCustomClientsPath.value.trim(),
      custom_sites_path: cCustomSitesPath.value.trim(),
      oauth_token_url: cOauthUrl.value.trim(),
      client_id: cClientId.value.trim(),
      client_secret: cClientSecret.value,
      refresh_token: cRefreshToken.value,
      access_token: cAccessToken.value,
      enabled: true
    })
  })
  if (r.ok) {
    cClientSecret.value = ''
    cRefreshToken.value = ''
    cAccessToken.value = ''
    emit('flash', `${vendorLabel(cVendor.value)} read-only connector saved`)
    await loadAll()
  } else {
    emit('flash', 'Failed to save wireless connector')
  }
}

async function syncConnector(id) {
  syncingId.value = id
  try {
    const r = await fetch(`/api/wireless/connectors/${encodeURIComponent(id)}/sync`, { method: 'POST' })
    if (r.ok) {
      const sum = await r.json()
      emit('flash', `Wireless sync (${sum.status}): ${sum.aps_synced} APs, ${sum.clients_synced} clients`)
      await loadAll()
    } else {
      const err = await r.json().catch(() => ({}))
      emit('flash', err.error || 'Wireless controller sync failed')
    }
  } finally {
    syncingId.value = ''
  }
}

async function deleteConnector(id) {
  const r = await fetch(`/api/wireless/connectors/${encodeURIComponent(id)}`, { method: 'DELETE' })
  if (r.ok) {
    emit('flash', 'Wireless connector removed')
    await loadAll()
  } else {
    emit('flash', 'Failed to remove wireless connector')
  }
}

async function loadAll() {
  loading.value = true
  try {
    await Promise.all([loadOverview(), searchClients()])
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  loadAll()
})
</script>

<template>
  <div data-testid="wireless-view">
    <div class="page-title">
      <div>
        <h1>Wireless Controllers &amp; Telemetry</h1>
        <p>Multi-vendor read-only controller sync for HPE Aruba, TP-Link Omada, Ubiquiti UniFi, Cisco Meraki/WLC, Ruckus, Juniper Mist, and custom REST endpoints.</p>
      </div>
      <div class="panel-actions">
        <CustomSelect v-model="selectedSite" compact min-width="200px" :options="siteDropdownOptions" @change="loadAll" />
        <button class="outline-button compact" :disabled="loading" @click="loadAll">
          {{ loading ? 'Refreshing...' : 'Refresh' }}
        </button>
      </div>
    </div>

    <section class="metric-grid">
      <article>
        <div>
          <small>SITES / APS / RADIOS</small>
          <strong>{{ (overview.sites || []).length }} / {{ (overview.aps || []).length }} / {{ (overview.radios || []).length }}</strong>
        </div>
        <p>Synchronized wireless topology</p>
      </article>
      <article>
        <div>
          <small>WIRELESS CLIENTS</small>
          <strong>{{ overview.total_clients || 0 }}</strong>
        </div>
        <p>Associated station count</p>
      </article>
      <article>
        <div>
          <small>ONBOARDING STAGE FAILURES</small>
          <strong :style="overview.stage_failure_clients ? 'color:var(--danger)' : ''">{{ overview.stage_failure_clients || 0 }}</strong>
        </div>
        <p>Association, auth, DHCP, or DNS</p>
      </article>
      <article>
        <div>
          <small>TELEMETRY UNAVAILABLE</small>
          <strong>{{ overview.telemetry_unavailable_count || 0 }}</strong>
        </div>
        <p>Explicit uncollected stations</p>
      </article>
    </section>

    <section class="panel" style="margin-bottom:16px">
      <div class="panel-title">
        <div>
          <small>MULTI-VENDOR READ-ONLY CONNECTORS ({{ (overview.connectors || []).length }})</small>
          <h2>Configured Wireless Controllers</h2>
        </div>
        <div v-if="canManageSettings" class="panel-actions">
          <button type="button" class="outline-button compact" @click="showCustomPaths = !showCustomPaths">
            {{ showCustomPaths ? 'Hide Custom Endpoints' : 'Custom Endpoints' }}
          </button>
        </div>
      </div>

      <template v-if="canManageSettings">
        <div class="field-grid enterprise-filter-grid">
          <label>Vendor / Platform
            <CustomSelect v-model="cVendor" min-width="100%" :options="vendorOptions" @change="applyVendorPreset" />
          </label>
          <label>Connector Name<input v-model="cName" /></label>
          <label>Controller Base URL<input v-model="cBaseUrl" /></label>
          <label>Site / Network / Org ID
            <input v-model="cSiteId" :placeholder="vendorPresets[cVendor]?.siteHint || 'default'" />
          </label>
          <label>API Version<input v-model="cVersion" /></label>
          <label>Auth Header<input v-model="cAuthHeader" placeholder="Authorization or X-Cisco-Meraki-API-Key" /></label>
          <label>OAuth Token URL (Optional)<input v-model="cOauthUrl" /></label>
          <label>Client ID (Optional)<input v-model="cClientId" /></label>
          <label>Client Secret<input v-model="cClientSecret" type="password" autocomplete="new-password" /></label>
          <label>Refresh Token<input v-model="cRefreshToken" type="password" autocomplete="new-password" /></label>
          <label>Access Token / API Key<input v-model="cAccessToken" type="password" autocomplete="new-password" /></label>
        </div>

        <div v-if="showCustomPaths || cVendor === 'generic_json'" class="field-grid enterprise-filter-grid" style="margin-top:12px">
          <label>Custom Sites Path<input v-model="cCustomSitesPath" placeholder="e.g. api/v2/sites" /></label>
          <label>Custom APs Path<input v-model="cCustomApsPath" placeholder="e.g. api/v2/sites/default/eaps" /></label>
          <label>Custom Clients Path<input v-model="cCustomClientsPath" placeholder="e.g. api/v2/sites/default/clients" /></label>
        </div>

        <div class="alerts-form-footer" style="margin-bottom:14px">
          <label class="rp-toggle-box">
            <input type="checkbox" v-model="cInsecureTls" />
            <span>Allow self-signed controller TLS</span>
          </label>
          <button class="signal-button compact" @click="saveConnector">Save Read-Only Connector</button>
        </div>
      </template>

      <div class="data-table">
        <div class="table-row table-head" style="grid-template-columns:1.1fr 0.9fr 1.3fr 0.8fr 1fr 160px;gap:12px">
          <span>Name</span><span>Vendor</span><span>Base URL / Site</span><span>Status</span><span>Last Sync</span><span style="text-align:right">Actions</span>
        </div>
        <div v-for="c in overview.connectors || []" :key="c.id" class="table-row" style="grid-template-columns:1.1fr 0.9fr 1.3fr 0.8fr 1fr 160px;gap:12px">
          <span><b>{{ c.name }}</b><br><small class="mono">API {{ c.api_version }} · secret={{ c.client_secret_configured || c.access_token_configured ? 'set' : 'no' }}</small></span>
          <span class="mono">{{ vendorLabel(c.vendor) }}</span>
          <span class="mono">{{ c.base_url }}<br v-if="c.controller_site_id"><small v-if="c.controller_site_id">site: {{ c.controller_site_id }}</small></span>
          <span><em :class="['status-pill', { offline: c.last_status !== 'ok' && c.last_status !== 'idle' }]"><i></i>{{ c.last_status }}</em><br v-if="c.last_error"><small class="mono">{{ c.last_error }}</small></span>
          <span class="mono">{{ c.last_sync_utc || 'Never' }}</span>
          <span class="row-action-btns">
            <button v-if="canManageDevices" class="signal-button compact" :disabled="syncingId === c.id" @click="syncConnector(c.id)">{{ syncingId === c.id ? 'Syncing...' : 'Sync' }}</button>
            <button v-if="canManageSettings" class="outline-button compact danger-button" @click="deleteConnector(c.id)">Remove</button>
          </span>
        </div>
        <div v-if="!(overview.connectors || []).length" class="empty-state" style="min-height:90px">
          <strong>No wireless controller connectors configured</strong>
        </div>
      </div>
    </section>

    <div class="view-switch-bar" style="margin-bottom:16px">
      <button :class="{ active: activeTab === 'sites' }" @click="activeTab = 'sites'">Sites &amp; Access Points ({{ (overview.aps || []).length }})</button>
      <button :class="{ active: activeTab === 'radios' }" @click="activeTab = 'radios'">Radios ({{ (overview.radios || []).length }})</button>
      <button :class="{ active: activeTab === 'clients' }" @click="activeTab = 'clients'">Clients &amp; Roaming ({{ (clientSearch.clients || []).length }})</button>
    </div>

    <template v-if="activeTab === 'sites'">
      <section class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div><small>SITE SUMMARY</small><h2>Wireless Sites</h2></div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1.2fr 0.8fr 0.8fr 0.8fr 0.8fr 1fr;gap:12px">
            <span>Site</span><span>Status</span><span>Total APs</span><span>Down APs</span><span>Clients</span><span>Stage Failures</span>
          </div>
          <div v-for="s in overview.sites || []" :key="s.site_id" class="table-row" style="grid-template-columns:1.2fr 0.8fr 0.8fr 0.8fr 0.8fr 1fr;gap:12px">
            <span><b>{{ s.site_name }}</b></span>
            <span><em :class="['status-pill', { offline: s.status === 'down' || s.status === 'degraded' }]"><i></i>{{ s.status }}</em></span>
            <span class="mono">{{ s.total_aps }}</span>
            <span class="mono">{{ s.down_aps }}</span>
            <span class="mono">{{ s.connected_clients }}</span>
            <span class="mono">{{ s.failed_clients }}</span>
          </div>
          <div v-if="!(overview.sites || []).length" class="empty-state" style="min-height:90px">
            <strong>No wireless sites synchronized</strong>
          </div>
        </div>
      </section>

      <section class="panel">
        <div class="panel-title">
          <div><small>ACCESS POINT INVENTORY ({{ (overview.aps || []).length }})</small><h2>Managed Access Points</h2></div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1.2fr 1fr 0.8fr 1fr 0.8fr 0.9fr;gap:12px">
            <span>Access Point</span><span>Site</span><span>Status</span><span>IP / Model</span><span>Clients</span><span>CPU / Free Mem</span>
          </div>
          <div v-for="ap in overview.aps || []" :key="ap.serial" class="table-row" style="grid-template-columns:1.2fr 1fr 0.8fr 1fr 0.8fr 0.9fr;gap:12px">
            <span><b>{{ ap.ap_name }}</b><br><small class="mono">{{ ap.serial }}</small></span>
            <span class="mono">{{ ap.site_name }}</span>
            <span><em :class="['status-pill', { offline: ap.status !== 'Up' }]"><i></i>{{ ap.status }}</em></span>
            <span class="mono">{{ ap.ip_address }} · {{ ap.model }}</span>
            <span class="mono">{{ ap.client_count }}</span>
            <span class="mono">{{ ap.cpu_pct ?? '-' }}% / {{ ap.mem_free_pct ?? '-' }}%</span>
          </div>
          <div v-if="!(overview.aps || []).length" class="empty-state" style="min-height:90px">
            <strong>No access points recorded</strong>
          </div>
        </div>
      </section>
    </template>

    <template v-else-if="activeTab === 'radios'">
      <section class="panel">
        <div class="panel-title">
          <div><small>RF SPECTRUM TELEMETRY ({{ (overview.radios || []).length }})</small><h2>AP Radio Health</h2></div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1fr 1fr 0.9fr 0.7fr 0.9fr 0.9fr 0.8fr;gap:12px">
            <span>AP Serial</span><span>Site</span><span>Band / Ch</span><span>Status</span><span>Util %</span><span>Tx / Noise</span><span>Clients</span>
          </div>
          <div v-for="r in overview.radios || []" :key="r.radio_id" class="table-row" style="grid-template-columns:1fr 1fr 0.9fr 0.7fr 0.9fr 0.9fr 0.8fr;gap:12px">
            <span class="mono">{{ r.ap_serial }}</span>
            <span class="mono">{{ r.site_name }}</span>
            <span class="mono">{{ r.band }} (ch {{ r.channel ?? '-' }})</span>
            <span class="mono">{{ r.status }}</span>
            <span class="mono">{{ r.utilization_pct !== null ? `${r.utilization_pct}%` : 'unavailable' }}</span>
            <span class="mono">{{ r.tx_power_dbm ?? '-' }} / {{ r.noise_floor_dbm ?? '-' }} dBm</span>
            <span class="mono">{{ r.client_count }}</span>
          </div>
          <div v-if="!(overview.radios || []).length" class="empty-state" style="min-height:90px">
            <strong>No radio metrics recorded</strong>
          </div>
        </div>
      </section>
    </template>

    <template v-else-if="activeTab === 'clients'">
      <section class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div><small>STATION LOOKUP</small><h2>Search Wireless Clients &amp; Onboarding Failures</h2></div>
        </div>
        <div class="field-grid enterprise-filter-grid">
          <label>Search Client (MAC / IP / User / SSID)
            <input v-model="clientQuery" placeholder="e.g. aa:bb:cc or alice" @change="searchClients" />
          </label>
          <label>Failure Stage
            <CustomSelect v-model="failureStageFilter" min-width="100%" :options="failureStageOptions" @change="searchClients" />
          </label>
          <button class="signal-button compact" @click="searchClients">Search</button>
        </div>
        <div v-if="clientSearch.ambiguous" class="enterprise-notice-bar warning">
          <b>Ambiguous Client Query:</b> {{ clientSearch.ambiguous_reason }}
        </div>
      </section>

      <section class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div><small>MATCHED CLIENTS ({{ (clientSearch.clients || []).length }})</small><h2>Client Connectivity &amp; Onboarding Stages</h2></div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1.2fr 1fr 1fr 1.1fr 1.1fr 90px;gap:12px">
            <span>Client (MAC / User / IP)</span><span>Site / AP</span><span>SSID / RSSI</span><span>Stages (Assoc/Auth/DHCP/DNS)</span><span>Telemetry / Failure</span><span style="text-align:right">History</span>
          </div>
          <div v-for="cl in clientSearch.clients || []" :key="cl.client_key" class="table-row" style="grid-template-columns:1.2fr 1fr 1fr 1.1fr 1.1fr 90px;gap:12px">
            <span><b>{{ cl.username || cl.mac_address }}</b><br><small class="mono">{{ cl.mac_address }} · {{ cl.ip_address || '-' }}</small></span>
            <span class="mono">{{ cl.site_name }}<br>{{ cl.ap_name || cl.ap_serial }}</span>
            <span class="mono">{{ cl.ssid }} ({{ cl.band }})<br>{{ cl.rssi_dbm ?? '-' }} dBm / SNR {{ cl.snr_db ?? '-' }}</span>
            <span class="mono">{{ cl.association_state }}/{{ cl.auth_state }}/{{ cl.dhcp_state }}/{{ cl.dns_state }}</span>
            <span>
              <em :class="['status-pill', { offline: cl.telemetry_state !== 'ok' }]"><i></i>{{ cl.failure_stage ? `fail:${cl.failure_stage}` : cl.telemetry_state }}</em>
            </span>
            <span class="row-action-btns">
              <button class="outline-button compact" @click="loadClientEvents(cl.client_key)">Roaming</button>
            </span>
          </div>
          <div v-if="!(clientSearch.clients || []).length" class="empty-state" style="min-height:95px">
            <strong>No wireless clients match active filters</strong>
          </div>
        </div>
      </section>

      <section v-if="selectedClientKey" class="panel">
        <div class="panel-title">
          <div><small>ROAMING TRACE</small><h2>Site &rarr; AP &rarr; Client Roaming History ({{ selectedClientKey }})</h2></div>
        </div>
        <div class="data-table">
          <div v-for="ev in clientEvents" :key="ev.id" class="table-row" style="grid-template-columns:0.8fr 1fr 1fr 2fr 1.1fr;gap:12px">
            <span class="mono">{{ ev.event_type }}</span>
            <span class="mono">{{ ev.site_name }}</span>
            <span class="mono">{{ ev.ap_name || ev.ap_serial }}</span>
            <span>{{ ev.detail }}</span>
            <span class="mono">{{ ev.occurred_at_utc }}</span>
          </div>
          <div v-if="!clientEvents.length" class="empty-state" style="min-height:70px">
            <strong>No roaming events recorded for this client yet</strong>
          </div>
        </div>
      </section>
    </template>
  </div>
</template>
