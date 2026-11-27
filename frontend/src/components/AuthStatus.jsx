import { ShieldCheck, ShieldX } from 'lucide-react'

/** Large pass/fail panel for AES-GCM authentication results. */
export default function AuthStatus({ ok, title, children }) {
  const Icon = ok ? ShieldCheck : ShieldX
  return (
    <div
      className={`flex gap-4 rounded-2xl border p-5 ${ok ? 'border-emerald-500/30 bg-emerald-500/10' : 'border-red-500/30 bg-red-500/10'}`}
      role={ok ? 'status' : 'alert'}
      data-testid={ok ? 'auth-success' : 'auth-failure'}
    >
      <Icon className={`h-10 w-10 shrink-0 ${ok ? 'text-emerald-500' : 'text-red-500'}`} aria-hidden />
      <div>
        <p className="text-lg font-semibold">{title}</p>
        <div className="mt-1 text-sm text-fg/85">{children}</div>
      </div>
    </div>
  )
}
