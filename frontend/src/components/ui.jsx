// Small presentational building blocks shared by every page.

import { AlertTriangle, CheckCircle2, CircleDashed, Info, Loader2, XCircle } from 'lucide-react'
import { OPERATION_LABELS } from '../utils/format'

export function PageHeader({ icon: Icon, title, description, actions }) {
  return (
    <div className="mb-6 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
      <div className="flex items-start gap-3">
        {Icon && (
          <div className="mt-0.5 rounded-xl bg-linear-to-br from-blue-500/15 via-cyan-500/15 to-violet-500/15 p-2.5 ring-1 ring-blue-500/20">
            <Icon className="h-6 w-6 text-cyan-500" aria-hidden />
          </div>
        )}
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
          {description && <p className="mt-1 text-sm text-muted">{description}</p>}
        </div>
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  )
}

export function Card({ title, subtitle, icon: Icon, actions, children, className = '', bodyClassName = '' }) {
  return (
    <section className={`card animate-fade-in ${className}`}>
      {(title || actions) && (
        <header className="flex flex-wrap items-start justify-between gap-3 border-b border-line px-5 py-4">
          <div className="flex items-start gap-2.5">
            {Icon && <Icon className="mt-0.5 h-5 w-5 shrink-0 text-blue-500" aria-hidden />}
            <div>
              {title && <h2 className="text-base font-semibold">{title}</h2>}
              {subtitle && <p className="mt-0.5 text-xs text-muted">{subtitle}</p>}
            </div>
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={`p-5 ${bodyClassName}`}>{children}</div>
    </section>
  )
}

export function Spinner({ className = 'h-4 w-4', label }) {
  return (
    <span role="status" className="inline-flex items-center gap-2">
      <Loader2 className={`animate-spin ${className}`} aria-hidden />
      {label ? <span>{label}</span> : <span className="sr-only">Loading</span>}
    </span>
  )
}

export function LoadingBlock({ label = 'Loading…' }) {
  return (
    <div className="flex items-center justify-center py-12 text-sm text-muted">
      <Spinner className="h-5 w-5" label={label} />
    </div>
  )
}

/** Determinate when `value` (0–100) is given, indeterminate otherwise. */
export function ProgressBar({ value, label }) {
  const determinate = typeof value === 'number'
  return (
    <div>
      {label && (
        <div className="mb-1.5 flex justify-between text-xs text-muted">
          <span>{label}</span>
          {determinate && <span>{Math.round(value)}%</span>}
        </div>
      )}
      <div
        className="h-2 overflow-hidden rounded-full bg-surface-2"
        role="progressbar"
        aria-label={label || 'Progress'}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={determinate ? Math.round(value) : undefined}
      >
        {determinate ? (
          <div
            className="h-full rounded-full bg-linear-to-r from-blue-500 via-cyan-500 to-violet-500 transition-[width] duration-200"
            style={{ width: `${Math.max(2, Math.min(100, value))}%` }}
          />
        ) : (
          <div className="h-full w-1/3 animate-[sv-indeterminate_1.2s_ease-in-out_infinite] rounded-full bg-linear-to-r from-blue-500 via-cyan-500 to-violet-500" />
        )}
      </div>
    </div>
  )
}

const ALERT_STYLES = {
  info: { icon: Info, cls: 'border-blue-500/30 bg-blue-500/10', iconCls: 'text-blue-500' },
  success: { icon: CheckCircle2, cls: 'border-emerald-500/30 bg-emerald-500/10', iconCls: 'text-emerald-500' },
  warning: { icon: AlertTriangle, cls: 'border-amber-500/30 bg-amber-500/10', iconCls: 'text-amber-500' },
  danger: { icon: XCircle, cls: 'border-red-500/30 bg-red-500/10', iconCls: 'text-red-500' },
}

export function Alert({ variant = 'info', title, children, className = '', role }) {
  const style = ALERT_STYLES[variant]
  const Icon = style.icon
  return (
    <div
      className={`flex gap-3 rounded-xl border p-4 text-sm ${style.cls} ${className}`}
      role={role || (variant === 'danger' ? 'alert' : undefined)}
    >
      <Icon className={`mt-0.5 h-5 w-5 shrink-0 ${style.iconCls}`} aria-hidden />
      <div className="min-w-0">
        {title && <p className="font-semibold">{title}</p>}
        {children && <div className={`${title ? 'mt-1' : ''} text-fg/85`}>{children}</div>}
      </div>
    </div>
  )
}

export function EmptyState({ icon: Icon = CircleDashed, title, description, action }) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-12 text-center">
      <div className="mb-3 rounded-2xl bg-surface-2 p-3 ring-1 ring-line">
        <Icon className="h-7 w-7 text-muted" aria-hidden />
      </div>
      <p className="font-medium">{title}</p>
      {description && <p className="mt-1 max-w-md text-sm text-muted">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  )
}

export function StatusBadge({ status }) {
  const ok = status === 'SUCCESS'
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium ${
        ok ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400' : 'bg-red-500/10 text-red-600 dark:text-red-400'
      }`}
    >
      {ok ? <CheckCircle2 className="h-3.5 w-3.5" aria-hidden /> : <XCircle className="h-3.5 w-3.5" aria-hidden />}
      {ok ? 'Success' : 'Failed'}
    </span>
  )
}

const OP_DOT = {
  ENCRYPT: 'bg-series-1',
  DECRYPT: 'bg-series-2',
  INTEGRITY_CHECK: 'bg-series-3',
  KEY_GENERATE: 'bg-violet-500',
}

export function OperationBadge({ type }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-sm">
      <span className={`h-2 w-2 rounded-full ${OP_DOT[type] || 'bg-muted'}`} aria-hidden />
      {OPERATION_LABELS[type] || type}
    </span>
  )
}

export function KeyValueList({ items, className = '' }) {
  return (
    <dl className={`divide-y divide-line text-sm ${className}`}>
      {items
        .filter(Boolean)
        .map(({ label, value, mono, hint }) => (
          <div key={label} className="grid grid-cols-1 gap-1 py-2.5 sm:grid-cols-[minmax(0,11rem)_1fr] sm:gap-4">
            <dt className="text-muted">
              {label}
              {hint && <span className="block text-[11px] text-muted/80">{hint}</span>}
            </dt>
            <dd className={`min-w-0 ${mono ? 'mono' : 'font-medium'}`}>{value ?? '—'}</dd>
          </div>
        ))}
    </dl>
  )
}

export function StatCard({ label, value, hint, icon: Icon, accent = 'blue' }) {
  const accents = {
    blue: 'text-blue-500 bg-blue-500/10 ring-blue-500/20',
    cyan: 'text-cyan-500 bg-cyan-500/10 ring-cyan-500/20',
    violet: 'text-violet-500 bg-violet-500/10 ring-violet-500/20',
    green: 'text-emerald-500 bg-emerald-500/10 ring-emerald-500/20',
    red: 'text-red-500 bg-red-500/10 ring-red-500/20',
  }
  return (
    <div className="card animate-fade-in p-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs font-medium uppercase tracking-wide text-muted">{label}</p>
          <p className="mt-2 truncate text-2xl font-semibold tabular-nums">{value}</p>
          {hint && <p className="mt-1 text-xs text-muted">{hint}</p>}
        </div>
        {Icon && (
          <div className={`rounded-xl p-2 ring-1 ${accents[accent]}`}>
            <Icon className="h-5 w-5" aria-hidden />
          </div>
        )}
      </div>
    </div>
  )
}
