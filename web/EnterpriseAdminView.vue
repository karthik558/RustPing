<script setup>
import { ref, onMounted } from 'vue'
import CustomSelect from './CustomSelect.vue'

const props = defineProps({
  canManageUsers: { type: Boolean, default: false },
  canManageIdentityProviders: { type: Boolean, default: false },
  canManageSettings: { type: Boolean, default: false },
  canViewLogs: { type: Boolean, default: false }
})
const emit = defineEmits(['flash'])

const activeTab = ref('oidc')
const loading = ref(false)

const oidcProviders = ref([])
const pName = ref('Corporate Okta OIDC')
const pIssuer = ref('')
const pAuthUrl = ref('')
const pTokenUrl = ref('')
const pUserinfoUrl = ref('')
const pClientId = ref('')
const pClientSecret = ref('')
const pGroupRoleMapJson = ref('{"Network-Admins":"admin","Site-Ops":"operator"}')
const pAllowedSitesMapJson = ref('{"Site-Ops":["Site-HQ"]}')

const serviceIds = ref([])
const sName = ref('')
const sRole = ref('operator')
const sSitesCsv = ref('')
const sExpires = ref('')
const issuedToken = ref('')

const roleOptions = [
  { label: 'Viewer (Read-Only)', value: 'viewer' },
  { label: 'Operator (Devices/Probes)', value: 'operator' },
  { label: 'Admin', value: 'admin' }
]

const auditAction = ref('')
const compat = ref({})
const backupInfo = ref(null)
const benchMetrics = ref(null)
const benchRunning = ref(false)

async function loadAll() {
  loading.value = true
  try {
    const calls = [fetch('/api/sso/oidc/providers'), fetch('/api/system/compatibility')]
    if (props.canManageUsers) calls.push(fetch('/api/service-identities'))
    const res = await Promise.all(calls)
    if (res[0]?.ok) oidcProviders.value = await res[0].json()
    if (res[1]?.ok) compat.value = await res[1].json()
    if (res[2]?.ok) serviceIds.value = await res[2].json()
  } finally {
    loading.value = false
  }
}

async function saveOidcProvider() {
  if (!pName.value.trim() || !pAuthUrl.value.trim() || !pTokenUrl.value.trim() || !pClientId.value.trim()) {
    emit('flash', 'Name, OIDC endpoints, and Client ID are required')
    return
  }
  let groupRoleMap = {}
  let allowedSitesMap = {}
  try {
    groupRoleMap = JSON.parse(pGroupRoleMapJson.value || '{}')
    allowedSitesMap = JSON.parse(pAllowedSitesMapJson.value || '{}')
  } catch {
    emit('flash', 'Invalid JSON in group_role_map or allowed_sites_map')
    return
  }
  const r = await fetch('/api/sso/oidc/providers', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: pName.value.trim(),
      issuer_url: pIssuer.value.trim(),
      authorization_endpoint: pAuthUrl.value.trim(),
      token_endpoint: pTokenUrl.value.trim(),
      userinfo_endpoint: pUserinfoUrl.value.trim(),
      client_id: pClientId.value.trim(),
      client_secret: pClientSecret.value,
      group_role_map: groupRoleMap,
      allowed_sites_map: allowedSitesMap,
      enabled: true
    })
  })
  if (r.ok) {
    pClientSecret.value = ''
    emit('flash', 'OIDC SSO provider saved with PKCE')
    await loadAll()
  } else {
    emit('flash', 'Failed to save OIDC provider')
  }
}

async function deleteOidc(id) {
  const r = await fetch(`/api/sso/oidc/providers/${encodeURIComponent(id)}`, { method: 'DELETE' })
  if (r.ok) {
    emit('flash', 'OIDC provider removed')
    await loadAll()
  } else {
    emit('flash', 'Failed to remove OIDC provider')
  }
}

async function createServiceId() {
  if (!sName.value.trim()) {
    emit('flash', 'Enter a service identity name.')
    return
  }
  const sites = sSitesCsv.value.split(',').map(s => s.trim()).filter(Boolean)
  const r = await fetch('/api/service-identities', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: sName.value.trim(),
      role: sRole.value,
      allowed_sites: sites,
      expires_at_utc: sExpires.value.trim() || null
    })
  })
  if (r.ok) {
    const res = await r.json()
    issuedToken.value = res.token || ''
    sName.value = ''
    emit('flash', 'Service identity token issued — copy it now; it cannot be viewed again.')
    await loadAll()
  } else {
    emit('flash', 'Failed to issue service identity token')
  }
}

async function toggleService(s) {
  const r = await fetch(`/api/service-identities/${encodeURIComponent(s.id)}/toggle`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled: !s.enabled })
  })
  if (r.ok) {
    await loadAll()
  } else {
    emit('flash', 'Failed to update service identity state')
  }
}

async function deleteService(id) {
  const r = await fetch(`/api/service-identities/${encodeURIComponent(id)}`, { method: 'DELETE' })
  if (r.ok) {
    emit('flash', 'Service identity revoked')
    await loadAll()
  } else {
    emit('flash', 'Failed to revoke service identity')
  }
}

function downloadAudit(fmt) {
  const params = new URLSearchParams({ format: fmt })
  if (auditAction.value.trim()) params.set('action', auditAction.value.trim())
  window.open(`/api/audit-logs/export?${params.toString()}`, '_blank')
}

async function runBackup() {
  const r = await fetch('/api/system/backup', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({})
  })
  if (r.ok) {
    backupInfo.value = await r.json()
    emit('flash', `Verified backup created (${backupInfo.value.size_bytes} bytes)`)
  } else {
    emit('flash', 'SQLite backup verification failed')
  }
}

async function runBenchmark() {
  benchRunning.value = true
  try {
    const r = await fetch('/api/system/benchmark', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ device_count: 100, cycles: 4 })
    })
    if (r.ok) {
      benchMetrics.value = await r.json()
      emit('flash', 'Benchmark completed')
    } else {
      emit('flash', 'Benchmark execution failed')
    }
  } finally {
    benchRunning.value = false
  }
}

onMounted(() => {
  loadAll()
})
</script>

<template>
  <div data-testid="enterprise-admin-view">
    <div class="page-title">
      <div>
        <h1>Enterprise Auth, Governance &amp; Ops</h1>
        <p>PKCE OIDC SSO providers, scoped service identities, compliance audit export, SQLite backup verification, and scaling benchmark.</p>
      </div>
      <div class="panel-actions">
        <button class="outline-button compact" :disabled="loading" @click="loadAll">
          {{ loading ? 'Refreshing...' : 'Refresh' }}
        </button>
      </div>
    </div>

    <div class="view-switch-bar" style="margin-bottom:16px">
      <button :class="{ active: activeTab === 'oidc' }" @click="activeTab = 'oidc'">OIDC SSO ({{ oidcProviders.length }})</button>
      <button v-if="canManageUsers" :class="{ active: activeTab === 'tokens' }" @click="activeTab = 'tokens'">Service Identities ({{ serviceIds.length }})</button>
      <button :class="{ active: activeTab === 'ops' }" @click="activeTab = 'ops'">Audit, Backup &amp; Benchmark</button>
    </div>

    <template v-if="activeTab === 'oidc'">
      <section v-if="canManageIdentityProviders" class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div>
            <small>SINGLE SIGN-ON WITH PKCE (S256)</small>
            <h2>Configure OIDC Provider &amp; Group-to-Site Mapping</h2>
          </div>
        </div>
        <div class="field-grid enterprise-filter-grid">
          <label>Provider Name<input v-model="pName" /></label>
          <label>Issuer URL<input v-model="pIssuer" placeholder="https://idp.example.com" /></label>
          <label>Authorization Endpoint<input v-model="pAuthUrl" placeholder="https://idp.example.com/authorize" /></label>
          <label>Token Endpoint<input v-model="pTokenUrl" placeholder="https://idp.example.com/oauth/token" /></label>
          <label>Userinfo Endpoint<input v-model="pUserinfoUrl" placeholder="https://idp.example.com/userinfo" /></label>
          <label>Client ID<input v-model="pClientId" /></label>
          <label>Client Secret<input v-model="pClientSecret" type="password" autocomplete="new-password" /></label>
          <label>Group-&gt;Role Map JSON<input v-model="pGroupRoleMapJson" class="mono" /></label>
          <label>Group-&gt;Allowed Sites JSON<input v-model="pAllowedSitesMapJson" class="mono" /></label>
        </div>
        <div class="alerts-form-footer" style="justify-content:flex-end">
          <button class="signal-button compact" @click="saveOidcProvider">Save OIDC Provider</button>
        </div>
      </section>

      <section class="panel">
        <div class="panel-title">
          <div><small>IDENTITY PROVIDERS ({{ oidcProviders.length }})</small><h2>Configured OIDC Providers</h2></div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1.1fr 1.3fr 1fr 0.8fr 90px;gap:12px">
            <span>Provider</span><span>Issuer / Auth URL</span><span>Client ID</span><span>Status</span><span style="text-align:right">Action</span>
          </div>
          <div v-for="p in oidcProviders" :key="p.id" class="table-row" style="grid-template-columns:1.1fr 1.3fr 1fr 0.8fr 90px;gap:12px">
            <span><b>{{ p.name }}</b><br><small class="mono">PKCE S256 · claim={{ p.group_claim }}</small></span>
            <span class="mono">{{ p.issuer_url || p.authorization_endpoint }}</span>
            <span class="mono">{{ p.client_id }}</span>
            <span class="mono">{{ p.enabled ? 'enabled' : 'disabled' }}</span>
            <span class="row-action-btns"><button v-if="canManageIdentityProviders" class="outline-button compact danger-button" @click="deleteOidc(p.id)">Remove</button></span>
          </div>
          <div v-if="!oidcProviders.length" class="empty-state" style="min-height:90px">
            <strong>No OIDC SSO providers configured</strong>
            <span>Local admin break-glass login remains enabled.</span>
          </div>
        </div>
      </section>
    </template>

    <template v-else-if="activeTab === 'tokens'">
      <section class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div>
            <small>AUTOMATION &amp; CI TOKENS</small>
            <h2>Issue Site-Scoped Service Identity</h2>
          </div>
        </div>
        <div class="field-grid enterprise-filter-grid">
          <label>Service Identity Name<input v-model="sName" placeholder="e.g. ansible-inventory-ci" /></label>
          <label>Role
            <CustomSelect v-model="sRole" min-width="100%" :options="roleOptions" />
          </label>
          <label>Allowed Sites (CSV, blank=all)<input v-model="sSitesCsv" placeholder="Site-HQ, Site-East" /></label>
          <label>Expires UTC (Optional)<input v-model="sExpires" placeholder="2027-01-01T00:00:00Z" /></label>
          <button class="signal-button compact" @click="createServiceId">Issue Service Token</button>
        </div>
        <div v-if="issuedToken" class="probe-token-banner" style="margin-top:14px;margin-bottom:0">
          <div style="margin-bottom:8px">
            <strong style="color:var(--lime)">Issued Bearer Token (copy once):</strong>
          </div>
          <div class="probe-token-copy-row" style="margin-bottom:0">
            <input :value="issuedToken" readonly />
          </div>
        </div>
      </section>

      <section class="panel">
        <div class="panel-title">
          <div><small>ACTIVE IDENTITIES ({{ serviceIds.length }})</small><h2>Service Tokens &amp; Site Scopes</h2></div>
        </div>
        <div class="data-table">
          <div class="table-row table-head" style="grid-template-columns:1.1fr 0.7fr 1fr 0.9fr 0.8fr 170px;gap:12px">
            <span>Name</span><span>Role</span><span>Allowed Sites</span><span>Prefix</span><span>State</span><span style="text-align:right">Actions</span>
          </div>
          <div v-for="s in serviceIds" :key="s.id" class="table-row" style="grid-template-columns:1.1fr 0.7fr 1fr 0.9fr 0.8fr 170px;gap:12px">
            <span><b>{{ s.name }}</b><br><small class="mono">last={{ s.last_used_utc || 'never' }}</small></span>
            <span class="mono">{{ s.role }}</span>
            <span class="mono">{{ (s.allowed_sites || []).length ? s.allowed_sites.join(', ') : 'All Sites' }}</span>
            <span class="mono">{{ s.token_prefix }}...</span>
            <span><em :class="['status-pill', { offline: !s.enabled }]"><i></i>{{ s.enabled ? 'active' : 'revoked' }}</em></span>
            <span class="row-action-btns">
              <button class="outline-button compact" @click="toggleService(s)">{{ s.enabled ? 'Disable' : 'Enable' }}</button>
              <button class="outline-button compact danger-button" @click="deleteService(s.id)">Remove</button>
            </span>
          </div>
          <div v-if="!serviceIds.length" class="empty-state" style="min-height:90px">
            <strong>No API service identities issued</strong>
          </div>
        </div>
      </section>
    </template>

    <template v-else-if="activeTab === 'ops'">
      <section class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div><small>VERSIONING &amp; RECOVERY</small><h2>Runtime Compatibility &amp; Break-Glass Contract</h2></div>
        </div>
        <div class="mono" style="font-size:12px">
          App v{{ compat.app_version || '0.1.0' }} · Probe Protocol {{ compat.probe_protocol_version || '2.0.0' }} · Schema v{{ compat.schema_version || 8 }} · {{ compat.storage_mode || 'sqlite-wal' }} · Local Admin Recovery: {{ compat.break_glass_local_login_enabled ? 'ENABLED' : 'disabled' }}
        </div>
      </section>

      <section v-if="canViewLogs" class="panel" style="margin-bottom:16px">
        <div class="panel-title">
          <div><small>GOVERNANCE TRAIL</small><h2>Compliance Audit Log Export</h2></div>
        </div>
        <div class="enterprise-toolbar">
          <input v-model="auditAction" class="rp-inline-input" style="max-width:260px" placeholder="Filter action (optional)" />
          <button class="signal-button compact" @click="downloadAudit('csv')">Export CSV</button>
          <button class="outline-button compact" @click="downloadAudit('json')">Export JSON</button>
        </div>
      </section>

      <section v-if="canManageSettings" class="panel">
        <div class="panel-title">
          <div><small>OPERATIONAL VERIFICATION</small><h2>Hot SQLite Backup &amp; Realistic Benchmark Harness</h2></div>
        </div>
        <div class="enterprise-toolbar" style="margin-bottom:12px">
          <button class="signal-button compact" @click="runBackup">Create &amp; Verify SQLite Backup</button>
          <button class="outline-button compact" :disabled="benchRunning" @click="runBenchmark">{{ benchRunning ? 'Running 100-device benchmark...' : 'Run Realistic Benchmark (100 devices)' }}</button>
        </div>
        <div v-if="backupInfo" class="enterprise-notice-bar mono">
          Backup: {{ backupInfo.backup_path }} ({{ backupInfo.size_bytes }} B, integrity_ok={{ backupInfo.integrity_ok }})
        </div>
        <div v-if="benchMetrics" class="enterprise-notice-bar mono">
          Devices={{ benchMetrics.device_count }} · Obs={{ benchMetrics.total_observations }} · p50={{ benchMetrics.p50_ingest_lag_ms }}ms · p95={{ benchMetrics.p95_ingest_lag_ms }}ms · p99={{ benchMetrics.p99_ingest_lag_ms }}ms · MissedDeadlines={{ benchMetrics.missed_deadlines }} · Report={{ benchMetrics.report_generation_ms }}ms · Disk={{ benchMetrics.total_disk_bytes }} B · RSS={{ Math.round((benchMetrics.rss_bytes || 0) / (1024 * 1024)) }} MB
        </div>
      </section>
    </template>
  </div>
</template>
