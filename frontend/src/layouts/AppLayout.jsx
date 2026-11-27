import { useEffect, useState } from 'react'
import { NavLink, Outlet, useLocation } from 'react-router-dom'
import { Lock, Menu, X } from 'lucide-react'
import { NAV_ITEMS } from '../utils/navigation'
import ThemeToggle from '../components/ThemeToggle'
import ConnectionStatus from '../components/ConnectionStatus'

function Brand({ collapsed = false }) {
  return (
    <div className="flex items-center gap-2.5 px-1">
      <div className="rounded-xl bg-linear-to-br from-blue-600 via-cyan-500 to-violet-600 p-2 shadow-lg shadow-blue-900/30">
        <Lock className="h-5 w-5 text-white" aria-hidden />
      </div>
      <div className={collapsed ? 'lg:block hidden' : ''}>
        <p className="text-base font-semibold leading-tight">SecureVault</p>
        <p className="text-[11px] leading-tight text-muted">AES-256-GCM · RSA-OAEP</p>
      </div>
    </div>
  )
}

function NavItems({ onNavigate, rail = false }) {
  return (
    <ul className="space-y-1">
      {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
        <li key={to}>
          <NavLink
            to={to}
            end={to === '/'}
            onClick={onNavigate}
            title={label}
            className={({ isActive }) =>
              `group flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition-colors ${
                rail ? 'md:justify-center lg:justify-start' : ''
              } ${
                isActive
                  ? 'bg-linear-to-r from-blue-600/15 via-cyan-500/10 to-transparent text-fg ring-1 ring-blue-500/25'
                  : 'text-muted hover:bg-surface-2 hover:text-fg'
              }`
            }
          >
            {({ isActive }) => (
              <>
                <Icon className={`h-5 w-5 shrink-0 ${isActive ? 'text-cyan-500' : ''}`} aria-hidden />
                <span className={rail ? 'md:sr-only lg:not-sr-only' : ''}>{label}</span>
              </>
            )}
          </NavLink>
        </li>
      ))}
    </ul>
  )
}

/**
 * Responsive shell:
 *  - desktop (lg+): full sidebar with labels
 *  - tablet (md):   icon rail
 *  - mobile (<md):  top bar with a slide-in drawer
 */
export default function AppLayout() {
  const [drawerOpen, setDrawerOpen] = useState(false)
  const location = useLocation()
  const current = NAV_ITEMS.find((n) => (n.to === '/' ? location.pathname === '/' : location.pathname.startsWith(n.to)))

  useEffect(() => setDrawerOpen(false), [location.pathname])
  useEffect(() => {
    document.title = current ? `${current.label} · SecureVault` : 'SecureVault'
  }, [current])

  return (
    <div className="min-h-full">
      {/* Sidebar: icon rail on tablet, full on desktop */}
      <aside className="fixed inset-y-0 left-0 z-30 hidden flex-col border-r border-line bg-surface md:flex md:w-20 lg:w-64">
        <div className="flex h-16 items-center px-4 md:justify-center lg:justify-start">
          <Brand collapsed />
        </div>
        <nav aria-label="Main navigation" className="flex-1 overflow-y-auto px-3 py-4">
          <NavItems rail />
        </nav>
        <div className="hidden border-t border-line p-4 lg:block">
          <ConnectionStatus />
          <p className="mt-2 text-[11px] leading-snug text-muted">
            Academic prototype. Private keys are processed in memory by the local backend and never stored.
          </p>
        </div>
      </aside>

      {/* Mobile drawer */}
      {drawerOpen && (
        <div className="fixed inset-0 z-40 md:hidden" role="dialog" aria-modal="true" aria-label="Navigation menu">
          <div className="absolute inset-0 bg-slate-950/60 backdrop-blur-sm" onClick={() => setDrawerOpen(false)} aria-hidden />
          <div className="absolute inset-y-0 left-0 flex w-72 animate-fade-in flex-col border-r border-line bg-surface">
            <div className="flex h-16 items-center justify-between px-4">
              <Brand />
              <button type="button" className="btn btn-ghost px-2 py-2" onClick={() => setDrawerOpen(false)} aria-label="Close menu">
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav aria-label="Mobile navigation" className="flex-1 overflow-y-auto px-3 py-2">
              <NavItems onNavigate={() => setDrawerOpen(false)} />
            </nav>
          </div>
        </div>
      )}

      <div className="md:pl-20 lg:pl-64">
        <header className="sticky top-0 z-20 flex h-16 items-center gap-3 border-b border-line bg-bg/80 px-4 backdrop-blur sm:px-6">
          <button
            type="button"
            className="btn btn-ghost px-2 py-2 md:hidden"
            onClick={() => setDrawerOpen(true)}
            aria-label="Open menu"
          >
            <Menu className="h-5 w-5" />
          </button>
          <div className="min-w-0 flex-1">
            <p className="truncate text-sm font-medium">{current?.label ?? 'SecureVault'}</p>
            <p className="hidden truncate text-xs text-muted sm:block">{current?.description}</p>
          </div>
          <ConnectionStatus compact />
          <ThemeToggle />
        </header>
        <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:py-8">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
