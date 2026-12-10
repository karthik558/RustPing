export function makeCurvedPath(x1, y1, x2, y2, curveOffset = 22) {
  const mx = (x1 + x2) / 2
  const my = (y1 + y2) / 2
  const dx = x2 - x1
  const dy = y2 - y1
  const len = Math.hypot(dx, dy) || 1
  const nx = -dy / len
  const ny = dx / len
  const cx = mx + nx * curveOffset
  const cy = my + ny * curveOffset
  return `M ${x1.toFixed(1)} ${y1.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}`
}

export function resolveParentDevice(list, child) {
  const ref = String(child?.parent_device || '').trim()
  if (!ref) return null
  const exactByIdOrName = list.find(
    (p) => p !== child && (String(p.id || '') === ref || String(p.name || '') === ref)
  )
  if (exactByIdOrName) return exactByIdOrName
  const byIp = list.filter((p) => p !== child && String(p.ip || '') === ref)
  return byIp.length === 1 ? byIp[0] : null
}

function canonicalDeviceKey(d) {
  return `${String(d.name || '').toLowerCase()}|${String(d.ip || '')}|${String(d.id || '')}`
}

/**
 * Deterministic Logical Inventory View builder (P1-8).
 * - Order-invariant across reversed/permuted inventory arrays.
 * - Strictly resolves parent_device before drawing any hierarchy edge (never falls back to nodes[0]).
 * - Supports arbitrary depth >= 3 trees, isolated devices, and unresolved parent badges.
 */
export function computeLogicalTopologyLayout(
  deviceList,
  mapView = 'star',
  searchQuery = '',
  deviceStateFn = (d) => (String(d?.health_status || '').toLowerCase() === 'down' ? 'down' : 'up'),
  topoIconFn = () => null
) {
  const sorted = [...(deviceList || [])].sort((a, b) =>
    canonicalDeviceKey(a).localeCompare(canonicalDeviceKey(b))
  )
  const total = sorted.length
  if (!total) {
    return {
      nodes: [],
      links: [],
      center: null,
      logicalViewLabel: 'Logical Inventory View',
      unresolvedParents: 0,
      isolatedNodes: 0,
    }
  }

  const width = 1200
  const height = 640
  const cx = width / 2
  const cy = height / 2
  const q = String(searchQuery || '').trim().toLowerCase()

  const onlineCount = sorted.filter((d) => deviceStateFn(d) === 'up').length
  const offlineCount = sorted.filter((d) => deviceStateFn(d) === 'down').length

  const decorate = (d, x, y, extra = {}) => ({
    ...d,
    x,
    y,
    icon: topoIconFn(d.category),
    highlighted:
      !q ||
      String(d.name || '').toLowerCase().includes(q) ||
      String(d.ip || '').toLowerCase().includes(q) ||
      String(d.category || '').toLowerCase().includes(q),
    ...extra,
  })

  if (mapView === 'ring') {
    const rx = total > 8 ? 440 : 390
    const ry = total > 8 ? 235 : 215
    const nodes = sorted.map((d, i) => {
      const angle = (i / total) * 2 * Math.PI - Math.PI / 2
      return decorate(d, cx + rx * Math.cos(angle), cy + ry * Math.sin(angle))
    })
    const links =
      total > 1
        ? nodes.map((n, i) => {
            const next = nodes[(i + 1) % total]
            const isUp = deviceStateFn(n) === 'up' && deviceStateFn(next) === 'up'
            return {
              id: `ring-${n.id || n.ip}-${next.id || next.ip}`,
              fromId: n.id || n.name,
              toId: next.id || next.name,
              fromIp: n.ip,
              toIp: next.ip,
              d: makeCurvedPath(n.x, n.y, next.x, next.y, 18),
              active: isUp,
              down: deviceStateFn(n) === 'down' || deviceStateFn(next) === 'down',
              edgeKind: 'logical_layout',
              evidenceSource: 'inventory_ring_layout',
              confidence: 'visual_grouping_only',
            }
          })
        : []
    return {
      nodes,
      links,
      center: { x: cx, y: cy, label: 'LOGICAL INVENTORY RING', sub: `${onlineCount}/${total} Operational` },
      logicalViewLabel: 'Logical Inventory View (Ring Grouping — not physical L2 links)',
      unresolvedParents: 0,
      isolatedNodes: total === 1 ? 1 : 0,
    }
  }

  if (mapView === 'star') {
    const rx = total > 8 ? 445 : 405
    const ry = total > 8 ? 235 : 215
    const nodes = sorted.map((d, i) => {
      const angle = (i / total) * 2 * Math.PI - Math.PI / 2
      return decorate(d, cx + rx * Math.cos(angle), cy + ry * Math.sin(angle))
    })
    const links = nodes.map((n, i) => ({
      id: `star-${n.id || n.name}`,
      fromId: 'HUB',
      toId: n.id || n.name,
      fromIp: 'HUB',
      toIp: n.ip,
      d: makeCurvedPath(cx, cy, n.x, n.y, (i % 2 === 0 ? 1 : -1) * 16),
      active: deviceStateFn(n) === 'up',
      down: deviceStateFn(n) === 'down',
      edgeKind: 'logical_layout',
      evidenceSource: 'inventory_star_layout',
      confidence: 'visual_grouping_only',
    }))
    return {
      nodes,
      links,
      center: { x: cx, y: cy, label: 'LOGICAL INVENTORY HUB', sub: `${onlineCount} Online · ${offlineCount} Down` },
      logicalViewLabel: 'Logical Inventory View (Star Grouping — not physical L2 links)',
      unresolvedParents: 0,
      isolatedNodes: 0,
    }
  }

  if (mapView === 'grid') {
    const cols = Math.min(total, 4)
    const rows = Math.ceil(total / cols)
    const paddingX = 270
    const paddingY = rows > 2 ? 155 : 195
    const startX = cx - ((cols - 1) * paddingX) / 2
    const startY = cy - ((rows - 1) * paddingY) / 2
    const nodes = sorted.map((d, i) => {
      const col = i % cols
      const row = Math.floor(i / cols)
      return decorate(d, startX + col * paddingX, startY + row * paddingY)
    })
    const links = []
    nodes.forEach((n, i) => {
      if ((i + 1) % cols !== 0 && i + 1 < total) {
        const next = nodes[i + 1]
        links.push({
          id: `gh-${n.id || n.name}-${next.id || next.name}`,
          fromId: n.id || n.name,
          toId: next.id || next.name,
          fromIp: n.ip,
          toIp: next.ip,
          d: makeCurvedPath(n.x, n.y, next.x, next.y, 0),
          active: deviceStateFn(n) === 'up' && deviceStateFn(next) === 'up',
          down: deviceStateFn(n) === 'down' || deviceStateFn(next) === 'down',
          edgeKind: 'logical_layout',
          evidenceSource: 'inventory_grid_layout',
          confidence: 'visual_grouping_only',
        })
      }
      if (i + cols < total) {
        const below = nodes[i + cols]
        links.push({
          id: `gv-${n.id || n.name}-${below.id || below.name}`,
          fromId: n.id || n.name,
          toId: below.id || below.name,
          fromIp: n.ip,
          toIp: below.ip,
          d: makeCurvedPath(n.x, n.y, below.x, below.y, 0),
          active: deviceStateFn(n) === 'up' && deviceStateFn(below) === 'up',
          down: deviceStateFn(n) === 'down' || deviceStateFn(below) === 'down',
          edgeKind: 'logical_layout',
          evidenceSource: 'inventory_grid_layout',
          confidence: 'visual_grouping_only',
        })
      }
    })
    return {
      nodes,
      links,
      center: null,
      logicalViewLabel: 'Logical Inventory View (Grid Grouping — not physical L2 links)',
      unresolvedParents: 0,
      isolatedNodes: total === 1 ? 1 : 0,
    }
  }

  // Hierarchy / Dependency Tree View (multi-level BFS, zero fallback to nodes[0])
  const resolvedParentByKey = new Map()
  const childrenByParentKey = new Map()
  const keyOf = (d) => String(d.id || d.name || d.ip)

  sorted.forEach((d) => {
    const k = keyOf(d)
    childrenByParentKey.set(k, [])
  })

  let unresolvedParents = 0
  sorted.forEach((d) => {
    const k = keyOf(d)
    const hasRef = String(d.parent_device || '').trim().length > 0
    const parent = resolveParentDevice(sorted, d)
    if (parent) {
      resolvedParentByKey.set(k, parent)
      childrenByParentKey.get(keyOf(parent)).push(d)
    } else if (hasRef) {
      unresolvedParents += 1
    }
  })

  // Cycle-safe BFS level assignment from roots (no resolved parent) BEFORE breaking any pure cycles
  const levelByKey = new Map()
  const queue = []
  const drainBfs = () => {
    while (queue.length > 0) {
      const cur = queue.shift()
      const ck = keyOf(cur)
      const nextLvl = (levelByKey.get(ck) || 0) + 1
      for (const child of childrenByParentKey.get(ck) || []) {
        const chK = keyOf(child)
        if (!levelByKey.has(chK)) {
          levelByKey.set(chK, nextLvl)
          queue.push(child)
        }
      }
    }
  }
  sorted.forEach((d) => {
    const k = keyOf(d)
    if (!resolvedParentByKey.has(k)) {
      levelByKey.set(k, 0)
      queue.push(d)
    }
  })
  drainBfs()
  // Break any remaining isolated cycle deterministically one component at a time
  sorted.forEach((d) => {
    const k = keyOf(d)
    if (!levelByKey.has(k)) {
      levelByKey.set(k, 0)
      queue.push(d)
      drainBfs()
    }
  })

  const levelsMap = new Map()
  sorted.forEach((d) => {
    const lvl = levelByKey.get(keyOf(d)) || 0
    if (!levelsMap.has(lvl)) levelsMap.set(lvl, [])
    levelsMap.get(lvl).push(d)
  })
  const maxLevel = Math.max(0, ...levelsMap.keys())
  const tierSpacing = maxLevel > 0 ? Math.min(185, 480 / maxLevel) : 0
  const baseTop = maxLevel === 0 ? 300 : 120

  const nodes = []
  const nodeByKey = new Map()
  let isolatedNodes = 0

  for (let lvl = 0; lvl <= maxLevel; lvl++) {
    const tier = levelsMap.get(lvl) || []
    const step = Math.min(250, (width - 140) / Math.max(tier.length, 1))
    const startX = cx - ((tier.length - 1) * step) / 2
    const y = baseTop + lvl * tierSpacing
    tier.forEach((d, idx) => {
      const dk = keyOf(d)
      const hasRef = String(d.parent_device || '').trim().length > 0
      const resolvedParent = resolvedParentByKey.get(dk)
      const unresolvedParent = hasRef && !resolvedParent
      const childCount = (childrenByParentKey.get(dk) || []).length
      const isolated = !resolvedParent && childCount === 0
      if (isolated) isolatedNodes += 1
      const decorated = decorate(d, startX + idx * step, y, {
        treeLevel: lvl,
        isRoot: !resolvedParent && childCount > 0,
        unresolvedParent,
        isolated,
      })
      nodes.push(decorated)
      nodeByKey.set(dk, decorated)
    })
  }

  const links = []
  nodes.forEach((child) => {
    const p = resolvedParentByKey.get(keyOf(child))
    if (!p) return
    const parentNode = nodeByKey.get(keyOf(p))
    if (!parentNode) return
    const pKey = keyOf(parentNode)
    const cKey = keyOf(child)
    links.push({
      id: `dep-${pKey}->${cKey}`,
      fromId: pKey,
      toId: cKey,
      fromIp: parentNode.ip,
      toIp: child.ip,
      d: `M ${parentNode.x.toFixed(1)} ${(parentNode.y + 26).toFixed(1)} C ${parentNode.x.toFixed(1)} ${((parentNode.y + child.y) / 2).toFixed(1)}, ${child.x.toFixed(1)} ${((parentNode.y + child.y) / 2).toFixed(1)}, ${child.x.toFixed(1)} ${(child.y - 26).toFixed(1)}`,
      active: deviceStateFn(child) === 'up' && deviceStateFn(parentNode) === 'up',
      down: deviceStateFn(child) === 'down' || deviceStateFn(parentNode) === 'down',
      edgeKind: 'logical_hierarchy',
      evidenceSource: 'parent_device_tag',
      confidence: 'configured_dependency',
    })
  })

  return {
    nodes,
    links,
    center: null,
    logicalViewLabel: 'Logical Dependency Hierarchy (parent_device — not discovered physical cabling)',
    unresolvedParents,
    isolatedNodes,
  }
}
