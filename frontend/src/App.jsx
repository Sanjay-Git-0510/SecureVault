import { lazy, Suspense } from 'react'
import { Route, Routes } from 'react-router-dom'
import AppLayout from './layouts/AppLayout'
import { LoadingBlock } from './components/ui'

// Pages are code-split so the chart library (Recharts) is only downloaded with the
// pages that use it.
const Dashboard = lazy(() => import('./pages/Dashboard'))
const EncryptPage = lazy(() => import('./pages/EncryptPage'))
const DecryptPage = lazy(() => import('./pages/DecryptPage'))
const KeyManagementPage = lazy(() => import('./pages/KeyManagementPage'))
const IntegrityPage = lazy(() => import('./pages/IntegrityPage'))
const HistoryPage = lazy(() => import('./pages/HistoryPage'))
const PerformancePage = lazy(() => import('./pages/PerformancePage'))
const SettingsPage = lazy(() => import('./pages/SettingsPage'))
const NotFoundPage = lazy(() => import('./pages/NotFoundPage'))

const page = (Component) => (
  <Suspense fallback={<LoadingBlock label="Loading page…" />}>
    <Component />
  </Suspense>
)

// The router itself is provided by main.jsx (BrowserRouter) or by tests (MemoryRouter).
export default function App() {
  return (
    <Routes>
      <Route element={<AppLayout />}>
        <Route index element={page(Dashboard)} />
        <Route path="encrypt" element={page(EncryptPage)} />
        <Route path="decrypt" element={page(DecryptPage)} />
        <Route path="keys" element={page(KeyManagementPage)} />
        <Route path="integrity" element={page(IntegrityPage)} />
        <Route path="history" element={page(HistoryPage)} />
        <Route path="performance" element={page(PerformancePage)} />
        <Route path="settings" element={page(SettingsPage)} />
        <Route path="*" element={page(NotFoundPage)} />
      </Route>
    </Routes>
  )
}
