import { useId, useState } from 'react'
import { Eye, EyeOff } from 'lucide-react'

export default function PassphraseField({ label = 'Private key passphrase', value, onChange, disabled, hint, autoComplete = 'off' }) {
  const id = useId()
  const [visible, setVisible] = useState(false)
  return (
    <div>
      <label htmlFor={id} className="label">
        {label}
      </label>
      <div className="relative">
        <input
          id={id}
          type={visible ? 'text' : 'password'}
          className="input pr-10"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          disabled={disabled}
          autoComplete={autoComplete}
          spellCheck={false}
        />
        <button
          type="button"
          className="absolute inset-y-0 right-0 flex items-center px-3 text-muted hover:text-fg"
          onClick={() => setVisible((v) => !v)}
          aria-label={visible ? 'Hide passphrase' : 'Show passphrase'}
        >
          {visible ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
        </button>
      </div>
      {hint && <p className="mt-1 text-xs text-muted">{hint}</p>}
    </div>
  )
}
