import { useState } from 'react'
import { LineChart as LineIcon, Table2 } from 'lucide-react'
import { Card } from './ui'

/**
 * Chart container with a Chart/Table toggle. The table view is the accessible
 * alternative to the chart, and is required because some light-mode series colours
 * fall below 3:1 contrast.
 */
export default function ChartCard({ title, subtitle, icon, legend, table, children, actions }) {
  const [view, setView] = useState('chart')
  return (
    <Card
      title={title}
      subtitle={subtitle}
      icon={icon}
      actions={
        <div className="flex items-center gap-2">
          {actions}
          {table && (
            <div className="flex rounded-lg border border-line bg-surface-2 p-0.5 text-xs" role="group" aria-label={`${title} view`}>
              {[
                ['chart', 'Chart', LineIcon],
                ['table', 'Table', Table2],
              ].map(([key, text, Icon]) => (
                <button
                  key={key}
                  type="button"
                  aria-pressed={view === key}
                  onClick={() => setView(key)}
                  className={`flex items-center gap-1 rounded-md px-2 py-1 ${view === key ? 'bg-surface text-fg shadow-sm' : 'text-muted hover:text-fg'}`}
                >
                  <Icon className="h-3.5 w-3.5" aria-hidden />
                  {text}
                </button>
              ))}
            </div>
          )}
        </div>
      }
    >
      {legend && view === 'chart' && <Legend items={legend} />}
      {view === 'chart' ? children : <DataTable {...table} />}
    </Card>
  )
}

export function Legend({ items }) {
  return (
    <ul className="mb-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted" aria-label="Legend">
      {items.map((item) => (
        <li key={item.label} className="flex items-center gap-1.5">
          <span
            className={item.shape === 'line' ? 'h-0.5 w-4 rounded' : 'h-2.5 w-2.5 rounded-sm'}
            style={{ background: item.color }}
            aria-hidden
          />
          <span className="text-fg/80">{item.label}</span>
        </li>
      ))}
    </ul>
  )
}

export function DataTable({ columns = [], rows = [], empty = 'No data' }) {
  if (!rows.length) return <p className="py-6 text-center text-sm text-muted">{empty}</p>
  return (
    <div className="relative overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead>
          <tr className="border-b border-line text-xs uppercase tracking-wide text-muted">
            {columns.map((c) => (
              <th key={c.key} className={`px-3 py-2 font-medium ${c.align === 'right' ? 'text-right' : ''}`}>
                {c.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {rows.map((row, i) => (
            <tr key={row.id ?? i}>
              {columns.map((c) => (
                <td key={c.key} className={`px-3 py-2 tabular-nums ${c.align === 'right' ? 'text-right' : ''}`}>
                  {c.format ? c.format(row[c.key], row) : row[c.key]}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
