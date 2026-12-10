<script setup>
import { ref, reactive, computed, watch } from 'vue'
import CustomSelect from './CustomSelect.vue'

const props = defineProps({
  deviceGroups: { type: Array, default: () => [] },
  remoteProbes: { type: Array, default: () => [] },
  initialTarget: { type: String, default: '' },
  initialName: { type: String, default: '' },
  initialCategory: { type: String, default: 'Network' },
  initialSnmpVersion: { type: String, default: 'v2c' },
  initialSnmpUsername: { type: String, default: '' },
  initialProbeId: { type: String, default: '' },
  initialHostHardware: { type: Boolean, default: false },
  selectedHostInventory: { type: Object, default: null },
  canManage: { type: Boolean, default: true }
})

const emit = defineEmits(['flash', 'provisioned'])

const discoveryProfile = ref(props.initialHostHardware ? 'host' : props.initialSnmpVersion === 'v3' ? 'snmpv3' : 'basic')
const inspecting = ref(false)
const provisioning = ref(false)
const kindFilter = ref('all')
const result = ref(null)
const error = ref('')
const inspectedProbe = ref('')

const form = reactive({
  target: props.initialTarget || '',
  device_name: props.initialName || '',
  category: props.initialCategory || 'Network',
  probe_id: props.initialProbeId,
  snmp_version: props.initialSnmpVersion || 'v2c',
  community: 'public',
  snmp_username: props.initialSnmpUsername || '',
  snmp_security_level: 'authPriv',
  snmp_auth_protocol: 'SHA256',
  snmp_auth_password: '',
  snmp_priv_protocol: 'AES128',
  snmp_priv_password: '',
  username: '',
  password: '',
  winrm_port: null,
  vmware_port: null,
  proxmox_port: null,
  docker_port: null,
  insecure_tls: false,
  create_child_vms: true
})

watch(
  () => [props.initialTarget, props.initialName, props.initialCategory, props.initialSnmpVersion, props.initialSnmpUsername],
  ([t, n, c, sv, su]) => {
    if (t) form.target = t
    if (n) form.device_name = n
    if (c) form.category = c
    if (sv) {
      form.snmp_version = sv
      if (sv === 'v3') discoveryProfile.value = 'snmpv3'
    }
    if (su) form.snmp_username = su
  }
)

watch(() => props.selectedHostInventory, (selection) => {
  if (!selection?.host) return
  const { host, probeId } = selection
  discoveryProfile.value = 'host'
  form.probe_id = probeId
  form.target = host.target
  form.device_name = host.hostname
  form.category = 'Servers'
  result.value = { ...host, objects: host.objects.map(obj => ({ ...obj })) }
  inspectedProbe.value = probeId
  kindFilter.value = 'all'
  error.value = ''
}, { immediate: true })

function selectProfile(mode) {
  discoveryProfile.value = mode
  result.value = null
  error.value = ''
  if (mode === 'snmpv3') form.snmp_version = 'v3'
  else if (mode === 'snmpv2') form.snmp_version = 'v2c'
}

const categoryOptions = computed(() => {
  const names = new Set(['Network', 'Servers', 'Cloud', 'VMware', 'Hyper-V', 'Security', 'Storage'])
  props.deviceGroups.forEach(g => g?.name && names.add(g.name))
  return Array.from(names).map(c => ({ label: c, value: c }))
})

const probeOptions = computed(() => [
  { label: 'Central Primary Server', value: '' },
  ...props.remoteProbes.map(p => ({ label: `${p.name} (${p.location})`, value: p.id }))
])

const filteredObjects = computed(() => {
  const list = result.value?.objects || []
  if (kindFilter.value === 'all') return list
  return list.filter(o => o.kind === kindFilter.value)
})

const selectedCount = computed(() => (result.value?.objects || []).filter(o => o.selected).length)

const objectKindCounts = computed(() => {
  const counts = { all: 0, interface: 0, vm: 0, container: 0, service: 0, disk: 0, storage: 0, tls: 0, port: 0 }
  for (const o of (result.value?.objects || [])) {
    counts.all++
    counts[o.kind] = (counts[o.kind] || 0) + 1
  }
  return counts
})

async function runInspect() {
  const target = form.target.trim()
  const mode = discoveryProfile.value
  const probeId = form.probe_id
  if (!target && mode !== 'host') {
    emit('flash', 'Enter an IP address, hostname, or URL to inspect.')
    return
  }
  inspecting.value = true
  result.value = null
  error.value = ''
  try {
    const res = await fetch('/api/discovery/inspect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        target,
        probe_id: probeId || null,
        host_hardware: mode === 'host',
        snmp_version: ['snmpv2', 'snmpv3'].includes(mode) ? form.snmp_version : null,
        community: ['snmpv2', 'snmpv3'].includes(mode) ? form.community.trim() || null : null,
        snmp_username: mode === 'snmpv3' ? form.snmp_username.trim() || null : null,
        snmp_security_level: form.snmp_security_level,
        snmp_auth_protocol: form.snmp_auth_protocol,
        snmp_auth_password: form.snmp_auth_password || null,
        snmp_priv_protocol: form.snmp_priv_protocol,
        snmp_priv_password: form.snmp_priv_password || null,
        username: mode === 'hypervisor' ? form.username.trim() || null : null,
        password: mode === 'hypervisor' ? form.password || null : null,
        winrm_port: mode === 'hypervisor' && form.winrm_port ? Number(form.winrm_port) : null,
        vmware_port: mode === 'hypervisor' && form.vmware_port ? Number(form.vmware_port) : null,
        proxmox_port: mode === 'hypervisor' && form.proxmox_port ? Number(form.proxmox_port) : null,
        docker_port: mode === 'hypervisor' && form.docker_port ? Number(form.docker_port) : null,
        insecure_tls: mode === 'hypervisor' && form.insecure_tls
      })
    })
    if (res.status === 503 && mode === 'host') throw new Error('No recent hardware data from this probe. Check that the current RustPing agent is online.')
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const data = await res.json()
    if (mode !== discoveryProfile.value || probeId !== form.probe_id) return
    result.value = data
    inspectedProbe.value = probeId
    if (mode === 'host') form.target = data.target
    kindFilter.value = 'all'
    if (mode === 'host' || !form.device_name.trim()) {
      form.device_name = data.hostname || target
    }
    emit('flash', `Deep discovery identified ${(data.objects || []).length} monitorable objects on ${target}.`)
  } catch (e) {
    error.value = e.message || 'Discovery failed.'
  } finally {
    inspecting.value = false
  }
}

function setAllSelected(selected) {
  if (!result.value?.objects) return
  for (const obj of filteredObjects.value) {
    obj.selected = selected
  }
}

async function provisionSelected() {
  if (!result.value || !selectedCount.value || !inspectionCurrent.value) return
  const target = result.value.target
  error.value = ''
  const devName = form.device_name.trim() || result.value.hostname || target
  provisioning.value = true
  try {
    const res = await fetch('/api/discovery/provision', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        device_name: devName,
        ip: target,
        category: form.category || 'Network',
        probe_id: form.probe_id || null,
        snmp_version: form.snmp_version,
        snmp_community: form.community.trim() || null,
        snmp_username: form.snmp_username.trim() || null,
        snmp_security_level: form.snmp_security_level,
        snmp_auth_protocol: form.snmp_auth_protocol,
        snmp_auth_password: form.snmp_auth_password || null,
        snmp_priv_protocol: form.snmp_priv_protocol,
        snmp_priv_password: form.snmp_priv_password || null,
        credential_username: form.username.trim() || null,
        credential_password: form.password || null,
        insecure_tls: form.insecure_tls,
        create_child_vms: form.create_child_vms,
        objects: result.value.objects
      })
    })
    if (res.status === 409) throw new Error('The selected host or execution probe changed. Inspect the host again before provisioning.')
    if (res.status === 503) throw new Error('The assigned probe has no recent hardware data.')
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const body = await res.json()
    const childCount = body.children_created || 0
    emit('flash', `Provisioned ${devName} (${selectedCount.value} sensors${childCount ? `, ${childCount} child VMs` : ''}).`)
    emit('provisioned', body)
  } catch (e) {
    error.value = e.message || 'Provisioning failed.'
  } finally {
    provisioning.value = false
  }
}

const inspectionCurrent = computed(() => Boolean(result.value &&
  inspectedProbe.value === form.probe_id && result.value.target === form.target.trim()))

function kindLabel(kind) {
  switch (kind) {
    case 'interface': return 'Interface'
    case 'hardware': return 'Host metric'
    case 'thermal': return 'Temperature'
    case 'vm': return 'Virtual Machine'
    case 'container': return 'Container'
    case 'storage':
    case 'disk': return 'Storage / Disk'
    case 'tls': return 'TLS Cert'
    case 'port':
    case 'service': return 'Service / Port'
    default: return kind || 'Object'
  }
}
</script>

<template>
  <section class="panel" data-testid="deep-discovery-panel">
    <div class="panel-title">
      <div>
        <small>DEEPER AUTO-DISCOVERY · SNMPv2c / v3 INTERFACES · VMWARE / PROXMOX / HYPER-V / DOCKER</small>
        <h2>Object &amp; Service Auto-Discovery</h2>
      </div>
      <div class="panel-actions">
        <button type="button" class="signal-button compact" :disabled="inspecting || !canManage" @click="runInspect">
          {{ inspecting ? 'Inspecting Host...' : 'Deep Inspect Host' }}
        </button>
      </div>
    </div>

    <div class="field-grid">
      <label v-if="discoveryProfile !== 'host'">Target Host / IP / URL
        <input v-model="form.target" placeholder="e.g. 127.0.0.1 or vcenter.corp.local" @keyup.enter="runInspect" />
      </label>
      <label>Device Name (On Provision)
        <input v-model="form.device_name" placeholder="Auto-detected hostname" />
      </label>
      <label>Target Device Group
        <CustomSelect v-model="form.category" min-width="100%" :options="categoryOptions" />
      </label>
      <label>Assigned Execution Probe
        <CustomSelect v-model="form.probe_id" min-width="100%" :options="probeOptions" />
      </label>
    </div>

    <p v-if="error" role="alert" class="empty-inline">{{ error }}</p>

    <div class="enterprise-subsection">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px">
        <span class="enterprise-kicker" style="margin:0">Discovery Protocol Profile</span>
        <div class="view-switch-bar" role="tablist" aria-label="Discovery profile">
          <button type="button" role="tab" :aria-selected="discoveryProfile === 'host'" :class="{ active: discoveryProfile === 'host' }" @click="selectProfile('host')">Host Hardware</button>
          <button type="button" role="tab" :aria-selected="discoveryProfile === 'basic'" :class="{ active: discoveryProfile === 'basic' }" @click="selectProfile('basic')">Standard (OS / Ports / TLS)</button>
          <button type="button" role="tab" :aria-selected="discoveryProfile === 'snmpv2'" :class="{ active: discoveryProfile === 'snmpv2' }" @click="selectProfile('snmpv2')">SNMPv2c</button>
          <button type="button" role="tab" :aria-selected="discoveryProfile === 'snmpv3'" :class="{ active: discoveryProfile === 'snmpv3' }" @click="selectProfile('snmpv3')">SNMPv3 USM</button>
          <button type="button" role="tab" :aria-selected="discoveryProfile === 'hypervisor'" :class="{ active: discoveryProfile === 'hypervisor' }" @click="selectProfile('hypervisor')">WMI / VMware / Proxmox / Docker</button>
        </div>
      </div>

      <p v-if="discoveryProfile === 'host'">Choose the central server or a RustPing probe running on the host you want to monitor.</p>
      <div v-else-if="discoveryProfile !== 'basic'" class="discovery-creds-box">
        <div v-if="discoveryProfile === 'snmpv2'" class="field-grid">
          <label>SNMPv2c Community String
            <input v-model="form.community" placeholder="public" />
          </label>
        </div>

        <div v-else-if="discoveryProfile === 'snmpv3'" class="field-grid">
          <label>SNMPv3 Username
            <input v-model="form.snmp_username" placeholder="snmpv3-monitor" />
          </label>
          <label>Security Level
            <CustomSelect
              v-model="form.snmp_security_level"
              min-width="100%"
              :options="[
                { label: 'authPriv (Auth + Encrypt)', value: 'authPriv' },
                { label: 'authNoPriv (Auth Only)', value: 'authNoPriv' },
                { label: 'noAuthNoPriv', value: 'noAuthNoPriv' }
              ]"
            />
          </label>
          <label v-if="form.snmp_security_level !== 'noAuthNoPriv'">Auth Protocol
            <CustomSelect
              v-model="form.snmp_auth_protocol"
              min-width="100%"
              :options="['SHA256', 'SHA1', 'MD5', 'SHA512']"
            />
          </label>
          <label v-if="form.snmp_security_level !== 'noAuthNoPriv'">Auth Passphrase
            <input v-model="form.snmp_auth_password" type="password" autocomplete="new-password" placeholder="••••••••" />
          </label>
          <label v-if="form.snmp_security_level === 'authPriv'">Privacy Protocol
            <CustomSelect
              v-model="form.snmp_priv_protocol"
              min-width="100%"
              :options="['AES128', 'AES192', 'AES256', 'DES']"
            />
          </label>
          <label v-if="form.snmp_security_level === 'authPriv'">Privacy Passphrase
            <input v-model="form.snmp_priv_password" type="password" autocomplete="new-password" placeholder="••••••••" />
          </label>
        </div>

        <div v-else-if="discoveryProfile === 'hypervisor'" class="field-grid">
          <label>Hypervisor / WinRM Username
            <input v-model="form.username" placeholder="administrator@vsphere.local or root@pam" />
          </label>
          <label>Password / API Token Secret
            <input v-model="form.password" type="password" autocomplete="new-password" placeholder="••••••••" />
          </label>
          <label>VMware Port (Optional)
            <input type="number" v-model.number="form.vmware_port" placeholder="443" />
          </label>
          <label>Proxmox VE Port (Optional)
            <input type="number" v-model.number="form.proxmox_port" placeholder="8006" />
          </label>
          <label>WinRM / WMI Port (Optional)
            <input type="number" v-model.number="form.winrm_port" placeholder="5985 / 5986" />
          </label>
          <label>Docker Engine Port (Optional)
            <input type="number" v-model.number="form.docker_port" placeholder="2375 / 2376" />
          </label>
        </div>
      </div>

      <div v-if="discoveryProfile !== 'host'" class="rp-toggle-row" style="margin-top:12px">
        <label class="rp-toggle-box">
          <input type="checkbox" v-model="form.create_child_vms" />
          <span>Auto-create child VM / Container devices linked to parent host</span>
        </label>
        <label class="rp-toggle-box">
          <input type="checkbox" v-model="form.insecure_tls" />
          <span>Allow self-signed TLS on vSphere / Proxmox / WinRM HTTPS</span>
        </label>
      </div>
    </div>

    <div v-if="result" class="enterprise-subsection">
      <div class="discovery-summary-bar">
        <div style="font-size:12px">
          <b>{{ result.hostname || result.target }}</b>
          <span v-if="result.snmp_version_used" class="mono" style="margin-left:8px;color:var(--muted)">{{ result.snmp_version_used }}</span>
          <span v-if="result.os_info" class="mono" style="margin-left:8px;color:var(--muted)">· {{ result.os_info }}</span>
          <span v-if="result.protocols_detected?.length" class="mono" style="margin-left:8px;color:var(--lime)">
            [{{ result.protocols_detected.join(', ') }}]
          </span>
        </div>
        <div class="panel-actions">
          <button type="button" class="outline-button compact" @click="setAllSelected(true)">Select Visible</button>
          <button type="button" class="outline-button compact" @click="setAllSelected(false)">Deselect Visible</button>
          <button type="button" class="signal-button compact" :disabled="provisioning || !selectedCount || !canManage || !inspectionCurrent" @click="provisionSelected">
            {{ provisioning ? 'Provisioning...' : `Provision ${selectedCount} Selected Objects` }}
          </button>
        </div>
      </div>

      <p v-if="!inspectionCurrent" class="empty-inline">Inspect again to use the current target and probe.</p>
      <div class="view-switch-bar" style="margin-bottom:12px;flex-wrap:wrap">
        <button v-for="(cnt, k) in objectKindCounts" :key="k" v-show="k === 'all' || cnt > 0" :class="{ active: kindFilter === k }" @click="kindFilter = k">
          {{ k === 'all' ? 'All Objects' : kindLabel(k) }} ({{ cnt }})
        </button>
      </div>

      <div class="data-table" style="max-height:380px;overflow-y:auto">
        <div class="table-row table-head discovery-obj-row">
          <span>Use</span><span>Kind</span><span>Discovered Object</span><span>Details / Target</span><span>Mapped Sensor</span><span>Status</span>
        </div>
        <div v-for="obj in filteredObjects" :key="obj.object_id" class="table-row discovery-obj-row" @click="obj.selected = !obj.selected">
          <span><input type="checkbox" v-model="obj.selected" :aria-label="`Use ${obj.name}`" @click.stop style="width:15px;height:15px;margin:0" /></span>
          <span class="mono">{{ kindLabel(obj.kind) }}</span>
          <span><b>{{ obj.name }}</b></span>
          <span class="mono" style="color:var(--muted)">{{ obj.detail }} <template v-if="obj.port">:{{ obj.port }}</template></span>
          <span class="mono">{{ obj.recommended_sensor_kind }}:{{ obj.recommended_sensor_id }}</span>
          <span><em :class="['status-pill', { offline: obj.status === 'down' }]"><i></i>{{ obj.status || 'ok' }}</em></span>
        </div>
        <div v-if="!filteredObjects.length" class="empty-state" style="min-height:90px">
          <strong>No objects match this filter</strong>
        </div>
      </div>
    </div>
  </section>
</template>
