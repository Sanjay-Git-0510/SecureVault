import { useCallback, useState } from 'react'
import { readPackageHeader } from '../utils/svault'

/** Selected .svault file plus its parsed header preview. */
export function usePackageFile() {
  const [packageFile, setPackageFile] = useState(null)
  const [preview, setPreview] = useState(null)

  const select = useCallback(async (file) => {
    setPackageFile(file)
    setPreview(null)
    if (file) setPreview(await readPackageHeader(file))
  }, [])

  return { packageFile, preview, select }
}
