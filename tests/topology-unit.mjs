import assert from 'node:assert/strict'
import { computeLogicalTopologyLayout } from '../web/topology.mjs'

const inventory = [
  { id: 'd-root', name: 'Core-GW', ip: '10.0.0.1', category: 'Core', health_status: 'Up' },
  { id: 'd-agg', name: 'Agg-Switch', ip: '10.0.1.1', category: 'Network', parent_device: 'Core-GW', health_status: 'Up' },
  { id: 'd-acc', name: 'Access-Switch', ip: '10.0.2.1', category: 'Network', parent_device: 'Agg-Switch', health_status: 'Up' },
  { id: 'd-leaf', name: 'Branch-AP', ip: '10.0.3.1', category: 'Wireless', parent_device: 'Access-Switch', health_status: 'Down' },
  { id: 'd-badp', name: 'Orphan-Sensor', ip: '10.0.4.1', category: 'IoT', parent_device: 'NonExistent-Parent', health_status: 'Up' },
  { id: 'd-iso', name: 'Isolated-Server', ip: '10.0.5.1', category: 'Servers', health_status: 'Up' }
]

// 1. Reversing array produces IDENTICAL edge set and level assignment across views
for (const mode of ['tree', 'star', 'ring', 'grid']) {
  const fwd = computeLogicalTopologyLayout(inventory, mode, '')
  const rev = computeLogicalTopologyLayout([...inventory].reverse(), mode, '')
  assert.deepEqual(
    fwd.links.map((l) => `${l.fromId}->${l.toId}`).sort(),
    rev.links.map((l) => `${l.fromId}->${l.toId}`).sort(),
    `edge set mismatch on reversed array for mode=${mode}`
  )
  assert.ok(fwd.logicalViewLabel.includes('Logical'))
}

// 2. Multi-level tree (depth >= 3), missing parent, and isolated node semantics
const tree = computeLogicalTopologyLayout(inventory, 'tree', '')
const byId = new Map(tree.nodes.map((n) => [n.id, n]))
assert.equal(byId.get('d-root').treeLevel, 0)
assert.equal(byId.get('d-agg').treeLevel, 1)
assert.equal(byId.get('d-acc').treeLevel, 2)
assert.equal(byId.get('d-leaf').treeLevel, 3)

const edgeIds = new Set(tree.links.map((l) => l.id))
assert.ok(edgeIds.has('dep-d-root->d-agg'))
assert.ok(edgeIds.has('dep-d-agg->d-acc'))
assert.ok(edgeIds.has('dep-d-acc->d-leaf'))

// No spurious fallback edge to nodes[0] for unresolved parent or isolated device!
assert.equal(byId.get('d-badp').unresolvedParent, true)
assert.equal(byId.get('d-iso').isolated, true)
assert.equal(tree.links.filter((l) => l.toId === 'd-badp' || l.toId === 'd-iso').length, 0)

console.log('PASS: topology layout invariants verified (4-level tree, reversal invariance, unresolved parent, isolated node)')
