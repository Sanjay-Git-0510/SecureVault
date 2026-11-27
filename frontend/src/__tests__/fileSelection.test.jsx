import { useState } from 'react'
import { describe, expect, it } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import FileDropzone from '../components/FileDropzone'

function Harness({ maxSize = 1024 }) {
  const [file, setFile] = useState(null)
  return <FileDropzone label="File to encrypt" file={file} onChange={setFile} maxSize={maxSize} testId="dz" />
}

describe('file selection', () => {
  it('selects a file via the file browser and shows name, size and type', async () => {
    const user = userEvent.setup()
    render(<Harness />)
    await user.upload(screen.getByTestId('dz-input'), new File(['%PDF-1.7 hello'], 'report.pdf', { type: 'application/pdf' }))
    const selected = screen.getByTestId('dz-selected')
    expect(selected).toHaveTextContent('report.pdf')
    expect(selected).toHaveTextContent('14 B')
    expect(selected).toHaveTextContent('PDF document')
  })

  it('accepts drag and drop', () => {
    render(<Harness />)
    const zone = screen.getByTestId('dz')
    const file = new File(['abc'], 'dropped.txt', { type: 'text/plain' })
    fireEvent.dragOver(zone, { dataTransfer: { files: [file] } })
    fireEvent.drop(zone, { dataTransfer: { files: [file] } })
    expect(screen.getByTestId('dz-selected')).toHaveTextContent('dropped.txt')
  })

  it('rejects files over the size limit without selecting them', async () => {
    const user = userEvent.setup()
    render(<Harness maxSize={10} />)
    await user.upload(screen.getByTestId('dz-input'), new File(['x'.repeat(11)], 'big.bin'))
    expect(screen.getByRole('alert')).toHaveTextContent('"big.bin" is 11 B; the maximum is 10 B.')
    expect(screen.queryByTestId('dz-selected')).not.toBeInTheDocument()
  })

  it('removes a selected file', async () => {
    const user = userEvent.setup()
    render(<Harness />)
    await user.upload(screen.getByTestId('dz-input'), new File(['a'], 'a.txt'))
    await user.click(screen.getByRole('button', { name: 'Remove a.txt' }))
    expect(screen.queryByTestId('dz-selected')).not.toBeInTheDocument()
    expect(screen.getByText('Click to browse')).toBeInTheDocument()
  })
})
