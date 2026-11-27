import { useEffect, useId, useMemo, useRef, useState } from 'react'
import { CheckCircle2, ClipboardPaste, KeyRound, Upload, X, XCircle } from 'lucide-react'
import { checkPemFor, MAX_KEY_BYTES } from '../utils/pem'

/**
 * PEM key input: upload a .pem file or paste the key. The key text stays in the
 * browser until submit. Runs a format check as the user types and reports
 * {text, check} through onChange.
 */
export default function KeyInput({ label, expected, value, onChange, disabled = false, testId }) {
  const id = useId()
  const fileRef = useRef(null)
  const [mode, setMode] = useState('upload')
  const [fileName, setFileName] = useState(null)
  const [readError, setReadError] = useState(null)
  const check = useMemo(() => (value ? checkPemFor(value, expected) : null), [value, expected])

  useEffect(() => {
    if (!value) setFileName(null)
  }, [value])

  async function handleFile(file) {
    if (!file) return
    setReadError(null)
    if (file.size > MAX_KEY_BYTES) {
      setReadError(`"${file.name}" is too large to be a PEM key (max 16 KiB).`)
      return
    }
    const text = await file.text()
    setFileName(file.name)
    onChange(text)
  }

  const kindWord = expected === 'public' ? 'public' : expected === 'private' ? 'private' : ''

  return (
    <div>
      <div className="mb-1.5 flex items-center justify-between gap-2">
        <span className="label mb-0" id={`${id}-label`}>
          {label}
        </span>
        <div className="flex rounded-lg border border-line bg-surface-2 p-0.5 text-xs" role="tablist" aria-label={`${label} input method`}>
          {[
            ['upload', 'Upload .pem', Upload],
            ['paste', 'Paste PEM', ClipboardPaste],
          ].map(([key, text, Icon]) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={mode === key}
              disabled={disabled}
              onClick={() => setMode(key)}
              className={`flex items-center gap-1 rounded-md px-2 py-1 transition-colors ${
                mode === key ? 'bg-surface text-fg shadow-sm' : 'text-muted hover:text-fg'
              }`}
            >
              <Icon className="h-3.5 w-3.5" aria-hidden />
              {text}
            </button>
          ))}
        </div>
      </div>

      {mode === 'upload' ? (
        value && fileName ? (
          <div className="flex items-center gap-3 rounded-xl border border-line bg-surface-2 p-3">
            <div className="rounded-lg bg-violet-500/10 p-2 text-violet-500">
              <KeyRound className="h-5 w-5" aria-hidden />
            </div>
            <p className="min-w-0 flex-1 truncate text-sm font-medium">{fileName}</p>
            <button
              type="button"
              className="btn btn-ghost px-2 py-2"
              onClick={() => {
                onChange('')
                if (fileRef.current) fileRef.current.value = ''
              }}
              aria-label="Remove key file"
              disabled={disabled}
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        ) : (
          <div
            role="button"
            tabIndex={disabled ? -1 : 0}
            onClick={() => !disabled && fileRef.current?.click()}
            onKeyDown={(e) => {
              if ((e.key === 'Enter' || e.key === ' ') && !disabled) {
                e.preventDefault()
                fileRef.current?.click()
              }
            }}
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault()
              if (!disabled) handleFile(e.dataTransfer?.files?.[0])
            }}
            className="flex cursor-pointer items-center gap-3 rounded-xl border-2 border-dashed border-line px-4 py-4 text-sm transition-colors hover:border-violet-500/60"
            data-testid={testId}
          >
            <KeyRound className="h-6 w-6 text-muted" aria-hidden />
            <span>
              <span className="font-medium text-violet-500">Choose a {kindWord} key file</span>
              <span className="text-muted"> or drop it here (.pem)</span>
            </span>
          </div>
        )
      ) : (
        <textarea
          aria-labelledby={`${id}-label`}
          className="input min-h-36 font-mono text-xs"
          placeholder={`-----BEGIN ${expected === 'private' ? 'PRIVATE' : 'PUBLIC'} KEY-----\n…\n-----END ${expected === 'private' ? 'PRIVATE' : 'PUBLIC'} KEY-----`}
          value={value}
          onChange={(e) => {
            setFileName(null)
            onChange(e.target.value)
          }}
          disabled={disabled}
          spellCheck={false}
          data-testid={testId && `${testId}-text`}
        />
      )}
      <input
        ref={fileRef}
        type="file"
        accept=".pem,.key,.pub,.txt,application/x-pem-file"
        className="sr-only"
        onChange={(e) => handleFile(e.target.files?.[0])}
        disabled={disabled}
        aria-label={`${label} file`}
        data-testid={testId && `${testId}-input`}
      />

      {(readError || check) && (
        <p
          className={`mt-2 flex items-start gap-1.5 text-sm ${readError || !check?.ok ? 'text-red-500' : 'text-emerald-600 dark:text-emerald-400'}`}
          role={readError || !check?.ok ? 'alert' : 'status'}
        >
          {readError || !check?.ok ? (
            <XCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
          ) : (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
          )}
          {readError || check.message}
        </p>
      )}
    </div>
  )
}
