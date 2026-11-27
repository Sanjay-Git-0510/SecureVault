import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

// FastAPI backend. Override with VITE_BACKEND_URL if it runs elsewhere.
const BACKEND_URL = process.env.VITE_BACKEND_URL || 'http://127.0.0.1:8000'

// A 25 MiB upload, server-side crypto and a ~33 MiB package download (or a
// 1/5/10/20 MB x 3 benchmark) can take far longer than default proxy timeouts on
// slow machines. Five minutes leaves ample headroom. It must match the Axios
// LONG_TIMEOUT_MS in src/services/api.js.
const PROXY_TIMEOUT_MS = 5 * 60 * 1000

// When the proxy itself fails, reply with SecureVault's JSON error envelope so the UI
// shows a precise message instead of a bare "502 Bad Gateway".
//  - ECONNREFUSED: the backend is not running.
//  - ECONNRESET / EPIPE during an upload: FastAPI rejected an oversized body early
//    (413, from Content-Length) and closed the socket while the proxy was still
//    sending, so the proxy never forwarded the 413.
function proxyErrorEnvelope(err, req) {
  if (err.code === 'ECONNREFUSED') {
    return {
      code: 'BACKEND_UNREACHABLE',
      message: `Cannot reach the SecureVault backend at ${BACKEND_URL}. Start it with: uvicorn app.main:app --port 8000`,
    }
  }
  if ((err.code === 'ECONNRESET' || err.code === 'EPIPE') && req.method === 'POST') {
    return {
      code: 'PAYLOAD_TOO_LARGE',
      message: 'The backend closed the connection during the upload, most likely because it exceeds the server size limit (25 MiB per file).',
    }
  }
  if (err.code === 'ETIMEDOUT' || err.code === 'ECONNABORTED') {
    return { code: 'TIMEOUT', message: 'The backend did not respond in time.' }
  }
  return { code: 'PROXY_ERROR', message: `Development proxy error (${err.code || err.message}).` }
}

const apiProxy = {
  '/api': {
    target: BACKEND_URL,
    changeOrigin: false,
    timeout: PROXY_TIMEOUT_MS, // incoming socket timeout
    proxyTimeout: PROXY_TIMEOUT_MS, // outgoing request to FastAPI
    configure(proxy) {
      proxy.on('error', (err, req, res) => {
        if (!res || typeof res.writeHead !== 'function' || res.headersSent) return
        const error = proxyErrorEnvelope(err, req)
        res.writeHead(error.code === 'PAYLOAD_TOO_LARGE' ? 413 : 502, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error }))
      })
    },
  },
}

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    proxy: apiProxy,
  },
  preview: {
    port: 4173,
    proxy: apiProxy,
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setupTests.jsx'],
    css: false,
    restoreMocks: true,
    testTimeout: 30000,
    hookTimeout: 120000, // page preloading in src/test/setupTests.jsx
  },
})
