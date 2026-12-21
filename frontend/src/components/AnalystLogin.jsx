import { useState } from 'react'

import {
  ShieldCheck,
  KeyRound,
  Eye,
  EyeOff,
  LockKeyhole
} from 'lucide-react'

import { verifyToken } from '../apiClient'

import './AnalystLogin.css'

export default function AnalystLogin({ onLogin, onBack }) {
  const [token, setToken] = useState('')
  const [visible, setVisible] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  async function handleLogin(event) {
    event.preventDefault()

    if (loading) return

    setError('')
    setLoading(true)

    try {
      await verifyToken(token)

      setToken('')
      onLogin()

    } catch {
      setError(
        'Access denied or backend unavailable. Verify your token and connection.'
      )

    } finally {
      setLoading(false)
    }
  }

  return (
    <main className="analyst-login">
      <div className="login-card">

        <div className="login-brand">
          <ShieldCheck size={56} />

          <h1>PhishGuard</h1>

          <span>SECURE SOC INTELLIGENCE PLATFORM</span>
        </div>

        <div className="login-divider" />

        <h2>Analyst Authentication</h2>

        <p>Authorized personnel only.</p>

        <form onSubmit={handleLogin}>

          <label htmlFor="analyst-token">
            Secure access token
          </label>

          <div className="login-input">
            <KeyRound size={20} />

            <input
              id="analyst-token"
              type={visible ? 'text' : 'password'}
              value={token}
              onChange={event =>
                setToken(event.target.value)
              }
              placeholder="Enter your access token"
              autoComplete="off"
              spellCheck={false}
              required
              maxLength={512}
            />

            <button
              type="button"
              aria-label={
                visible ? 'Hide token' : 'Show token'
              }
              onClick={() => setVisible(value => !value)}
            >
              {visible ? <EyeOff /> : <Eye />}
            </button>
          </div>

          {error && (
            <div className="login-error" role="alert">
              {error}
            </div>
          )}

          <button
            type="submit"
            className="login-submit"
            disabled={loading || !token.trim()}
          >
            <LockKeyhole size={18} />

            {loading
              ? 'Verifying access...'
              : 'Secure Sign In'}
          </button>

        </form>

        {onBack && (
          <button
            type="button"
            className="auth-back-button"
            onClick={onBack}
            disabled={loading}
          >
            Back to portal selection
          </button>
        )}

        <div className="login-footer">
          <ShieldCheck size={16} />
          Restricted SOC workspace
        </div>

      </div>
    </main>
  )
}
