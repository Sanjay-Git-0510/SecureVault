// Turns any Axios/network failure into an ApiError with a real, human-readable message.
//
// The binary endpoints (/api/encrypt, /api/decrypt) use responseType: 'blob', so on
// failure the JSON error body {"error": {"code", "message"}} arrives as a Blob.
// Without reading it (await blob.text()), toasts would show a blank or generic
// "Request failed with status code 400" instead of e.g. "AUTHENTICATION_FAILED".

export class ApiError extends Error {
  constructor({ message, code = 'UNKNOWN_ERROR', status = null }) {
    super(message)
    this.name = 'ApiError'
    this.code = code
    this.status = status
  }
}

function tryParseJson(text) {
  try {
    return JSON.parse(text)
  } catch {
    return text
  }
}

async function readBody(data) {
  if (data === null || data === undefined) return null
  // Detect by shape, not instanceof: Blob and ArrayBuffer can come from another realm
  // (iframes, test environments), where instanceof checks fail.
  if (typeof data.text === 'function' && typeof data.size === 'number') {
    const text = await data.text()
    return text ? tryParseJson(text) : null
  }
  if (Object.prototype.toString.call(data) === '[object ArrayBuffer]') {
    return tryParseJson(new TextDecoder().decode(data))
  }
  if (typeof data === 'string') return data ? tryParseJson(data) : null
  return data
}

const STATUS_MESSAGES = {
  400: 'The request was rejected by the server.',
  404: 'The requested resource was not found.',
  413: 'The upload is larger than the server allows.',
  422: 'Some required fields are missing or invalid.',
  500: 'The server reported an internal error (or the backend is not running behind the dev proxy).',
  502: 'The SecureVault backend is unreachable (bad gateway).',
  503: 'The SecureVault backend is unavailable.',
  504: 'The SecureVault backend did not respond in time.',
}

export async function parseApiError(error) {
  if (error instanceof ApiError) return error

  if (error?.name === 'CanceledError' || error?.code === 'ERR_CANCELED') {
    return new ApiError({ code: 'CANCELLED', message: 'The request was cancelled.' })
  }

  const response = error?.response
  if (!response) {
    if (error?.code === 'ECONNABORTED' || error?.code === 'ETIMEDOUT') {
      return new ApiError({ code: 'TIMEOUT', message: 'The request timed out. Large files can take a while; please try again.' })
    }
    if (error?.code === 'ERR_NETWORK' || error?.request) {
      return new ApiError({
        code: 'NETWORK_ERROR',
        message: 'Cannot reach the SecureVault backend. Make sure it is running (uvicorn app.main:app --port 8000).',
      })
    }
    return new ApiError({ code: 'CLIENT_ERROR', message: error?.message || 'An unexpected error occurred.' })
  }

  const status = response.status
  let body = null
  try {
    body = await readBody(response.data)
  } catch {
    body = null
  }

  if (body && typeof body === 'object') {
    if (body.error && typeof body.error.message === 'string') {
      return new ApiError({ code: body.error.code || `HTTP_${status}`, message: body.error.message, status })
    }
    if (typeof body.detail === 'string') {
      return new ApiError({ code: `HTTP_${status}`, message: body.detail, status })
    }
    if (Array.isArray(body.detail)) {
      const message = body.detail.map((d) => d?.msg).filter(Boolean).join('; ')
      return new ApiError({ code: 'VALIDATION_ERROR', message: message || STATUS_MESSAGES[422], status })
    }
  }
  if (typeof body === 'string') {
    const text = body.trim()
    if (text && text.length < 300 && !text.startsWith('<')) {
      return new ApiError({ code: `HTTP_${status}`, message: text, status })
    }
  }
  return new ApiError({
    code: `HTTP_${status}`,
    message: STATUS_MESSAGES[status] || `Request failed (HTTP ${status}).`,
    status,
  })
}
