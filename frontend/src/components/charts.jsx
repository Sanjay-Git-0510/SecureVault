// Shared Recharts styling, following the dataviz mark specs: recessive grid (horizontal
// only), muted axis text, 2px lines, >= 8px markers, 4px rounded bar ends, 2px
// surface gaps between stacked segments, and a hover tooltip on every chart.

// Recharts animates in JavaScript, so the CSS prefers-reduced-motion rule does not reach it.
const prefersReducedMotion =
  typeof window !== 'undefined' &&
  typeof window.matchMedia === 'function' &&
  window.matchMedia('(prefers-reduced-motion: reduce)').matches
export const markAnimation = { isAnimationActive: !prefersReducedMotion }

/** Axis ticks for MiB values without duplicates: 0.25, 0.5, 1.5, 2, 12 (never "2" twice). */
export function formatMibTick(value) {
  const v = Number(value)
  return String(Number(v.toFixed(v < 1 ? 2 : v < 10 ? 1 : 0)))
}

export const SERIES = {
  encrypt: { color: 'var(--series-1)', label: 'Encrypt' },
  decrypt: { color: 'var(--series-2)', label: 'Decrypt' },
  integrity: { color: 'var(--series-3)', label: 'Integrity check' },
}

export const axisProps = {
  stroke: 'var(--line)',
  tick: { fill: 'var(--muted)', fontSize: 12 },
  tickLine: false,
  axisLine: { stroke: 'var(--line)' },
}

export const gridProps = {
  stroke: 'var(--grid)',
  strokeDasharray: '0',
  vertical: false,
}

export function ChartTooltip({ active, payload, label, labelFormatter, valueFormatter }) {
  if (!active || !payload?.length) return null
  return (
    <div className="rounded-lg border border-line bg-surface px-3 py-2 text-xs shadow-lg">
      {label !== undefined && label !== null && (
        <p className="mb-1 font-medium text-fg">{labelFormatter ? labelFormatter(label, payload) : label}</p>
      )}
      <ul className="space-y-0.5">
        {payload.map((entry) => (
          <li key={`${entry.dataKey}-${entry.name}`} className="flex items-center gap-2 text-fg/85">
            <span className="h-2 w-2 rounded-sm" style={{ background: entry.color || entry.fill }} aria-hidden />
            <span className="text-muted">{entry.name}</span>
            <span className="ml-auto pl-3 font-medium tabular-nums text-fg">
              {valueFormatter ? valueFormatter(entry.value, entry) : entry.value}
            </span>
          </li>
        ))}
      </ul>
    </div>
  )
}
