import { describe, expect, it } from 'vitest'
import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { mockBackend, renderApp, rsaPems } from '../test/helpers'

async function pasteKey(user, pem) {
  await user.click(screen.getByRole('tab', { name: /Paste PEM/ }))
  const area = screen.getByRole('textbox')
  await user.click(area)
  await user.paste(pem)
}

describe('form validation', () => {
  it('keeps Encrypt disabled until a file and a valid public key are provided', async () => {
    const { calls } = mockBackend()
    const user = userEvent.setup()
    renderApp('/encrypt')
    const button = await screen.findByRole('button', { name: /Encrypt file/ })
    expect(button).toBeDisabled()
    expect(screen.getByText('Select a file to encrypt.')).toBeInTheDocument()

    await user.upload(screen.getByTestId('encrypt-file-input'), new File(['data'], 'notes.txt'))
    expect(button).toBeDisabled()
    expect(screen.getByText("Provide the recipient's public key.")).toBeInTheDocument()

    await pasteKey(user, 'not a key')
    expect(screen.getByRole('alert')).toHaveTextContent('Not PEM format')
    expect(button).toBeDisabled()

    await user.clear(screen.getByRole('textbox'))
    await user.paste(rsaPems().publicKey)
    expect(screen.getByText('PEM public key detected.')).toBeInTheDocument()
    expect(button).toBeEnabled()
    expect(calls.some((c) => c.url === '/encrypt')).toBe(false) // nothing submitted yet
  })

  it('refuses a private key in the public-key field before submitting', async () => {
    const { calls } = mockBackend()
    const user = userEvent.setup()
    renderApp('/encrypt')
    await screen.findByRole('heading', { level: 1, name: 'Encrypt File' })
    await user.upload(screen.getByTestId('encrypt-file-input'), new File(['data'], 'notes.txt'))
    await pasteKey(user, rsaPems().privateKey)
    expect(screen.getByRole('alert')).toHaveTextContent('This is a PRIVATE key')
    expect(screen.getByRole('button', { name: /Encrypt file/ })).toBeDisabled()
    expect(calls.some((c) => c.url === '/encrypt')).toBe(false)
  })

  it('blocks decryption of a file that is not a .svault package', async () => {
    mockBackend()
    const user = userEvent.setup()
    renderApp('/decrypt')
    await screen.findByRole('heading', { level: 1, name: 'Decrypt File' })
    await user.upload(screen.getByTestId('decrypt-package-input'), new File(['{"hello": 1}'], 'fake.svault'))
    expect(await screen.findByText('Invalid package')).toBeInTheDocument()
    await pasteKey(user, rsaPems().privateKey)
    expect(screen.getByRole('button', { name: /Decrypt file/ })).toBeDisabled()
    expect(screen.getByText('The selected file is not a valid package.')).toBeInTheDocument()
  })

  it('requires matching passphrases before generating a protected key pair', async () => {
    mockBackend()
    const user = userEvent.setup()
    renderApp('/keys')
    await screen.findByRole('heading', { level: 1, name: 'Key Management' })
    await user.click(screen.getByRole('checkbox', { name: /Protect the private key/ }))
    await user.type(screen.getByLabelText('Passphrase'), 'short')
    expect(screen.getByRole('alert')).toHaveTextContent('at least 8 characters')
    expect(screen.getByRole('button', { name: /Generate key pair/ })).toBeDisabled()
    await user.type(screen.getByLabelText('Passphrase'), '-but-long')
    await user.type(screen.getByLabelText('Confirm passphrase'), 'different!!')
    expect(screen.getByRole('alert')).toHaveTextContent('do not match')
  })
})

describe('empty form submissions', () => {
  it('sends no request when the empty Encrypt, Decrypt and Integrity forms are submitted', async () => {
    const { calls } = mockBackend()
    const { fireEvent } = await import('@testing-library/react')
    for (const [route, heading, button] of [
      ['/encrypt', 'Encrypt File', /Encrypt file/],
      ['/decrypt', 'Decrypt File', /Decrypt file/],
      ['/integrity', 'Integrity Verification', /Verify integrity/],
    ]) {
      const { unmount } = renderApp(route)
      await screen.findByRole('heading', { level: 1, name: heading })
      const submit = screen.getByRole('button', { name: button })
      expect(submit).toBeDisabled()
      fireEvent.submit(submit.closest('form')) // bypass the disabled button
      unmount()
    }
    expect(calls.filter((c) => c.method === 'post')).toHaveLength(0)
  })
})
