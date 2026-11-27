import { useId, useRef, useState } from 'react'
import { FileUp, X } from 'lucide-react'
import { formatBytes } from '../utils/format'
import { describeFile } from '../utils/fileType'

/**
 * Drag-and-drop or click-to-browse file picker with size validation.
 * Calls onChange(file | null). Rejected files show an inline error and are not selected.
 */
export default function FileDropzone({
  label,
  file,
  onChange,
  accept,
  maxSize,
  hint,
  icon: Icon = FileUp,
  disabled = false,
  validate,
  testId,
}) {
  const inputId = useId()
  const inputRef = useRef(null)
  const [dragging, setDragging] = useState(false)
  const [error, setError] = useState(null)

  function select(candidate) {
    if (!candidate) return
    if (maxSize && candidate.size > maxSize) {
      setError(`"${candidate.name}" is ${formatBytes(candidate.size)}; the maximum is ${formatBytes(maxSize)}.`)
      return
    }
    const custom = validate?.(candidate)
    if (custom) {
      setError(custom)
      return
    }
    setError(null)
    onChange(candidate)
  }

  function onDrop(event) {
    event.preventDefault()
    setDragging(false)
    if (disabled) return
    select(event.dataTransfer?.files?.[0])
  }

  function clear() {
    setError(null)
    onChange(null)
    if (inputRef.current) inputRef.current.value = ''
  }

  return (
    <div>
      {label && (
        <label htmlFor={inputId} className="label">
          {label}
        </label>
      )}
      {file ? (
        <div className="flex items-center gap-3 rounded-xl border border-line bg-surface-2 p-3" data-testid={testId && `${testId}-selected`}>
          <div className="rounded-lg bg-blue-500/10 p-2 text-blue-500">
            <Icon className="h-5 w-5" aria-hidden />
          </div>
          <div className="min-w-0 flex-1">
            <p className="truncate text-sm font-medium" title={file.name}>
              {file.name}
            </p>
            <p className="text-xs text-muted">
              {formatBytes(file.size)} · {describeFile(file)}
            </p>
          </div>
          <button
            type="button"
            className="btn-ghost btn px-2 py-2"
            onClick={clear}
            disabled={disabled}
            aria-label={`Remove ${file.name}`}
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      ) : (
        <div
          onDragOver={(e) => {
            e.preventDefault()
            if (!disabled) setDragging(true)
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={onDrop}
          onClick={() => !disabled && inputRef.current?.click()}
          onKeyDown={(e) => {
            if ((e.key === 'Enter' || e.key === ' ') && !disabled) {
              e.preventDefault()
              inputRef.current?.click()
            }
          }}
          role="button"
          tabIndex={disabled ? -1 : 0}
          aria-disabled={disabled}
          aria-describedby={`${inputId}-hint`}
          data-testid={testId}
          className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-4 py-8 text-center transition-colors ${
            dragging ? 'border-cyan-500 bg-cyan-500/5' : 'border-line hover:border-blue-500/60 hover:bg-surface-2/60'
          } ${disabled ? 'pointer-events-none opacity-60' : ''}`}
        >
          <Icon className={`mb-2 h-8 w-8 ${dragging ? 'text-cyan-500' : 'text-muted'}`} aria-hidden />
          <p className="text-sm font-medium">
            <span className="text-blue-500">Click to browse</span> or drag and drop
          </p>
          <p id={`${inputId}-hint`} className="mt-1 text-xs text-muted">
            {hint || (maxSize ? `Maximum ${formatBytes(maxSize)}` : 'Any file')}
          </p>
        </div>
      )}
      <input
        ref={inputRef}
        id={inputId}
        type="file"
        className="sr-only"
        accept={accept}
        disabled={disabled}
        onChange={(e) => select(e.target.files?.[0])}
        data-testid={testId && `${testId}-input`}
      />
      {error && (
        <p className="mt-2 text-sm text-red-500" role="alert">
          {error}
        </p>
      )}
    </div>
  )
}
