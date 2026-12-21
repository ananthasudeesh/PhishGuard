import { useState } from 'react'

import {
  ShieldCheck,
  Mail,
  Send
} from 'lucide-react'

import {
  requestRegistration,
  resendVerification
} from '../apiClient'

import './AnalystLogin.css'
import './UserAuth.css'

export default function UserRegistration({
  onBack
}) {
  const [email, setEmail] = useState('')
  const [loading, setLoading] = useState(false)
  const [sent, setSent] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')

  async function sendVerification(resend = false) {
    if (loading) return

    setLoading(true)
    setError('')
    setMessage('')

    try {
      const response = resend
        ? await resendVerification(email.trim())
        : await requestRegistration(email.trim())

      if (!response.accepted) {
        throw new Error('Request could not be completed.')
      }

      setSent(true)

      setMessage(
        'If your email is eligible, a verification link will be sent. Check your inbox.'
      )

    } catch (err) {
      setError(err.message)

    } finally {
      setLoading(false)
    }
  }

  function handleSubmit(event) {
    event.preventDefault()
    sendVerification(false)
  }

  return (
    <main className="analyst-login">
      <div className="login-card">

        <div className="login-brand">
          <ShieldCheck size={56} />
          <h1>PhishGuard</h1>
          <span>ACCOUNT REGISTRATION</span>
        </div>

        <div className="login-divider" />

        <h2>Create Account</h2>

        <p>Verify your email to get started.</p>

        <form onSubmit={handleSubmit}>

          <label htmlFor="registration-email">
            Email address
          </label>

          <div className="login-input">
            <Mail size={20} />

            <input
              id="registration-email"
              type="email"
              value={email}
              onChange={event => {
                setEmail(event.target.value)
                setSent(false)
                setMessage('')
                setError('')
              }}
              placeholder="Enter your email"
              autoComplete="email"
              maxLength={254}
              disabled={loading}
              required
            />
          </div>

          {error && (
            <div className="login-error" role="alert">
              {error}
            </div>
          )}

          {message && (
            <div className="auth-success" role="status">
              {message}
            </div>
          )}

          <button
            type="submit"
            className="login-submit"
            disabled={loading || sent}
          >
            <Send size={18} />

            {loading
              ? 'Processing...'
              : 'Send Verification Link'}
          </button>

        </form>

        {sent && (
          <button
            type="button"
            className="auth-text-button"
            disabled={loading}
            onClick={() => sendVerification(true)}
          >
            Resend verification email
          </button>
        )}

        <button
          type="button"
          className="auth-back-button"
          disabled={loading}
          onClick={onBack}
        >
          Already registered? Sign in
        </button>

      </div>
    </main>
  )
}
