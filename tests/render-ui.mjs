// Exercise Vue's render functions without opening a network listener.
import { build } from 'vite'
import { createSSRApp } from 'vue'
import { renderToString } from 'vue/server-renderer'
import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { resolve, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import assert from 'node:assert/strict'

const dir = await mkdtemp(join(tmpdir(), 'rustping-ui-audit-'))
const routes = ['home', 'login', 'dashboard', 'devices', 'interfaces', 'flows_events', 'assurance', 'wireless', 'inventory_ext', 'enterprise_admin', 'sensors', 'boards', 'alerts', 'ha_cluster', 'map', 'reports', 'integrations', 'logs', 'settings', 'users', 'discovery', 'system_health', 'terms', 'privacy', 'help', 'guide', 'how-to-use', 'unknown-page']
try {
  await build({ build: { ssr: 'web/App.vue', outDir: dir, emptyOutDir: false, copyPublicDir: false }, logLevel: 'error' })
  await symlink(resolve('node_modules'), join(dir, 'node_modules'))
  await writeFile(join(dir, 'package.json'), '{"type":"module"}')
  const { default: App } = await import(pathToFileURL(join(dir, 'App.js')))
  for (const theme of ['light', 'dark']) {
    globalThis.localStorage = { getItem: key => key === 'rustping-theme' ? theme : null, removeItem() {} }
    for (const route of routes) {
      globalThis.window = { location: { hash: '#/' + route } }
      const html = await renderToString(createSSRApp(App))
      if (route === 'unknown-page') {
        assert.match(html, /<h1>Page not found<\/h1>/)
      } else {
        assert.ok(html.length > 1000, route)
        assert.ok(!html.includes('Page not found'), route)
      }
      assert.ok(!html.includes('NaN'), route)
      console.log(theme, route, html.length)
    }
  }
} finally {
  await rm(dir, { recursive: true, force: true })
}
