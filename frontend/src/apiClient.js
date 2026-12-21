export const API_BASE = (
  import.meta.env.VITE_API_BASE_URL ||
  'http://127.0.0.1:8000'
).replace(/\/+$/, '')

let accessToken = ''
let generation = 0

export function setAccessToken(token) {
  accessToken = String(token || '').trim()
  generation++
}

export function clearAccessToken() {
  accessToken = ''
  generation++
}

function trustedDestination(url) {
  const destination = new URL(url, `${API_BASE}/`)

  if (destination.origin !== new URL(API_BASE).origin) {
    throw new Error('Untrusted API destination.')
  }

  return destination.href
}

export async function authenticatedFetch(url, options = {}) {
  const destination = trustedDestination(url)
  const requestGeneration = generation
  const token = accessToken

  const headers = new Headers(options.headers || {})

  headers.delete('Authorization')

  if (token) {
    headers.set('Authorization', `Bearer ${token}`)
  }

  const response = await fetch(destination, {
    ...options,
    headers,
    credentials: 'omit',
    redirect: 'error',
    cache: 'no-store'
  })

  if (
    response.status === 401 &&
    token &&
    requestGeneration === generation
  ) {
    clearAccessToken()

    window.dispatchEvent(
      new Event('phishguard:unauthorized')
    )
  }

  return response
}

async function publicPost(path, payload) {
  const response = await fetch(
    trustedDestination(`${API_BASE}${path}`),
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(payload),
      credentials: 'omit',
      redirect: 'error',
      cache: 'no-store'
    }
  )

  if (!response.ok) {
    if (response.status === 429) {
      throw new Error(
        'Too many requests. Please try again later.'
      )
    }

    if (response.status === 403) {
      throw new Error(
        'This service is currently unavailable.'
      )
    }

    throw new Error('Request could not be completed.')
  }

  return response.json()
}

export async function verifyToken(token) {
  setAccessToken(token)

  const requestGeneration = generation

  try {
    const response = await authenticatedFetch(
      `${API_BASE}/api/auth/verify`
    )

    if (!response.ok) {
      throw new Error('Authentication failed.')
    }

    const result = await response.json()

    if (
      !result.authenticated ||
      result.role !== 'admin' ||
      requestGeneration !== generation
    ) {
      throw new Error('Authentication failed.')
    }

    return result

  } catch (error) {
    if (requestGeneration === generation) {
      clearAccessToken()
    }

    throw error
  }
}

export async function loginUser(email, password) {
  const requestGeneration = generation

  const result = await publicPost(
    '/api/auth/login',
    { email, password }
  )

  if (
    result.role !== 'user' ||
    typeof result.access_token !== 'string' ||
    !result.access_token ||
    requestGeneration !== generation
  ) {
    throw new Error('Authentication failed.')
  }

  setAccessToken(result.access_token)

  return { role: 'user' }
}

export function requestRegistration(email) {
  return publicPost(
    '/api/auth/register',
    { email }
  )
}

export function resendVerification(email) {
  return publicPost(
    '/api/auth/resend',
    { email }
  )
}

export function completeRegistration(details) {
  return publicPost(
    '/api/auth/verify-email',
    details
  )
}

export async function logoutUser() {
  const token = accessToken

  clearAccessToken()

  if (!token) return

  const response = await fetch(
    trustedDestination(`${API_BASE}/api/auth/logout`),
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`
      },
      credentials: 'omit',
      redirect: 'error',
      cache: 'no-store'
    }
  )

  if (!response.ok && response.status !== 401) {
    throw new Error('Session revocation failed.')
  }
}


// Authenticated password management

export async function changePassword(
  currentPassword,
  newPassword,
  confirmPassword
) {
  const requestGeneration = generation

  const response = await authenticatedFetch(
    `${API_BASE}/api/auth/change-password`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        current_password: currentPassword,
        new_password: newPassword,
        confirm_password: confirmPassword
      })
    }
  )

  if (response.status === 429) {
    throw new Error(
      'Too many attempts. Please try again later.'
    )
  }

  if (!response.ok) {
    throw new Error(
      'Password change failed. Check your current password and requirements.'
    )
  }

  const result = await response.json()

  if (
    result.password_changed !== true ||
    result.sessions_revoked !== true
  ) {
    throw new Error(
      'Unable to confirm password change.'
    )
  }

  if (requestGeneration === generation) {
    clearAccessToken()

    window.dispatchEvent(
      new Event('phishguard:unauthorized')
    )
  }

  return result
}


// Password recovery

export function requestPasswordReset(email) {
  return publicPost(
    '/api/auth/forgot-password',
    { email }
  )
}

export function completePasswordReset(
  token,
  newPassword,
  confirmPassword
) {
  return publicPost(
    '/api/auth/reset-password',
    {
      token,
      new_password: newPassword,
      confirm_password: confirmPassword
    }
  )
}
