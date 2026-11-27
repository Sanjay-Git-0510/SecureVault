import { useCallback, useMemo, useState } from 'react'

/**
 * Tracks honest progress for an upload -> server processing -> download round trip.
 * stage: 'idle' | 'uploading' | 'processing' | 'downloading'
 */
export function useTransfer() {
  const [stage, setStage] = useState('idle')
  const [uploadPct, setUploadPct] = useState(0)
  const [downloadPct, setDownloadPct] = useState(null)

  const start = useCallback(() => {
    setStage('uploading')
    setUploadPct(0)
    setDownloadPct(null)
  }, [])

  const reset = useCallback(() => {
    setStage('idle')
    setUploadPct(0)
    setDownloadPct(null)
  }, [])

  const onUploadProgress = useCallback((event) => {
    if (event.total) {
      const pct = (event.loaded / event.total) * 100
      setUploadPct(pct)
      if (event.loaded >= event.total) setStage('processing')
    }
  }, [])

  const onDownloadProgress = useCallback((event) => {
    setStage('downloading')
    if (event.total) setDownloadPct((event.loaded / event.total) * 100)
  }, [])

  const view = useMemo(() => {
    switch (stage) {
      case 'uploading':
        return { label: 'Uploading to the local backend…', value: uploadPct }
      case 'processing':
        return { label: 'Processing on the server (cryptography running)…', value: undefined }
      case 'downloading':
        return { label: 'Receiving result…', value: downloadPct ?? undefined }
      default:
        return null
    }
  }, [stage, uploadPct, downloadPct])

  return { stage, busy: stage !== 'idle', view, start, reset, onUploadProgress, onDownloadProgress }
}
