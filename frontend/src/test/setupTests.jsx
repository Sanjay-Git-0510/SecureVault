import '@testing-library/jest-dom/vitest'
import { cleanup, configure } from '@testing-library/react'
import { afterEach, beforeAll } from 'vitest'

// ------------------------------------------------------------------ browser APIs jsdom lacks

// jsdom has no layout engine. Recharts' ResponsiveContainer measures its parent with
// ResizeObserver, so report a fixed 800x300 box, as a real browser would after layout.
// (No module mock of Recharts: mocking it raced with concurrent lazy imports.)
class SizedResizeObserver {
  constructor(callback) {
    this.callback = callback
  }

  observe(target) {
    const rect = { width: 800, height: 300, top: 0, left: 0, right: 800, bottom: 300, x: 0, y: 0 }
    this.callback([{ target, contentRect: rect, borderBoxSize: [{ inlineSize: 800, blockSize: 300 }] }], this)
  }

  unobserve() {}

  disconnect() {}
}
globalThis.ResizeObserver = SizedResizeObserver

if (!window.matchMedia) {
  window.matchMedia = (query) => ({
    matches: false, media: query, onchange: null,
    addListener() {}, removeListener() {}, addEventListener() {}, removeEventListener() {}, dispatchEvent: () => false,
  })
}

if (!URL.createObjectURL) URL.createObjectURL = () => 'blob:mock'
if (!URL.revokeObjectURL) URL.revokeObjectURL = () => {}

// ------------------------------------------------------------------ test lifecycle

// Pages are lazy-loaded (React.lazy). Load them once per test file before the tests
// run, so a slow first import of Recharts on an NTFS/WSL disk is not counted against
// one test's wait timeout.
beforeAll(async () => {
  for (const load of [
    () => import('../pages/Dashboard'), () => import('../pages/EncryptPage'), () => import('../pages/DecryptPage'),
    () => import('../pages/KeyManagementPage'), () => import('../pages/IntegrityPage'), () => import('../pages/HistoryPage'),
    () => import('../pages/PerformancePage'), () => import('../pages/SettingsPage'), () => import('../pages/NotFoundPage'),
  ]) {
    await load()
  }
})

configure({ asyncUtilTimeout: 5000 })

afterEach(() => {
  cleanup()
  localStorage.clear()
  document.documentElement.className = ''
})
