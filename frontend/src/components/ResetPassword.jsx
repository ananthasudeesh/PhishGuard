import { useState } from 'react'

import {
  LockKeyhole,
  ShieldCheck,
  Eye,
  EyeOff,
  CheckCircle2,
  Circle
} from 'lucide-react'

import { completePasswordReset } from '../apiClient'
import './PasswordRecovery.css'

export default function ResetPassword({ token, onBack }) {
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [visible, setVisible] = useState(false)
  const [loading, setLoading] = useState(false)
  const [success, setSuccess] = useState(false)
  const [error, setError] = useState('')

  const length = Array.from(password).length

  const requirements = [
    [length >= 15, 'Minimum 15 characters'],
    [length <= 128, 'Maximum 128 characters'],
    [/[A-Z]/.test(password), 'Uppercase letter'],
    [/[a-z]/.test(password), 'Lowercase letter'],
    [/[0-9]/.test(password), 'Number'],
    [
      /[\x21-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E]/.test(password),
      'Special character'
    ],
    [
      password !== '' && password === confirm,
      'Passwords match'
    ]
  ]

  const validToken =
    typeof token === 'string' &&
    /^[A-Za-z0-9_-]{32,128}$/.test(token)

  const valid =
    validToken &&
    requirements.every(([passed]) => passed)

  async function handleSubmit(event) {
    event.preventDefault()

    if (!valid || loading || success) return

    setLoading(true)
    setError('')

    try {
      const result = await completePasswordReset(
        token,
        password,
        confirm
      )

      if (
        result.password_reset !== true ||
        result.sessions_revoked !== true
      ) {
        throw new Error('Unable to confirm password reset.')
      }

      setPassword('')
      setConfirm('')
      setSuccess(true)

    } catch (err) {
      setError(err.message || 'Password reset failed.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <main className="pg-recovery-page">
      <section className="pg-recovery-card">

        <div className="pg-recovery-icon">
          <LockKeyhole size={32} />
        </div>

        <small>PHISHGUARD SECURITY</small>

        <h1>Reset Password</h1>

        {success ? (
          <div className="pg-recovery-success" role="status">
            <ShieldCheck size={32} />
            <h3>Password Successfully Reset</h3>
            <p>
              All previous sessions have been revoked.
              Sign in using your new password.
            </p>
          </div>
        ) : !validToken ? (
          <p className="pg-recovery-error" role="alert">
            Invalid recovery link. Request a new link
            from the sign-in page.
          </p>
        ) : (
          <form onSubmit={handleSubmit}>

            <label>
              New Password
              <input
                type={visible ? 'text' : 'password'}
                value={password}
                onChange={e => setPassword(e.target.value)}
                autoComplete="new-password"
                maxLength={256}
                disabled={loading}
                required
              />
            </label>

            <label>
              Confirm New Password
              <input
                type={visible ? 'text' : 'password'}
                value={confirm}
                onChange={e => setConfirm(e.target.value)}
                autoComplete="new-password"
                maxLength={256}
                disabled={loading}
                required
              />
            </label>

            <button
              type="button"
              className="pg-recovery-back"
              onClick={() => setVisible(value => !value)}
            >
              {visible ? <EyeOff size={16} /> : <Eye size={16} />}
              {visible ? 'Hide Passwords' : 'Show Passwords'}
            </button>

            <div className="pg-recovery-rules">
              <strong>Password Requirements</strong>

              {requirements.map(([passed, label]) => (
                <div
                  key={label}
                  className={passed ? 'passed' : ''}
                >
                  {passed
                    ? <CheckCircle2 size={16} />
                    : <Circle size={16} />}
                  {label}
                </div>
              ))}
            </div>

            {error && (
              <p className="pg-recovery-error" role="alert">
                {error}
              </p>
            )}

            <button
              type="submit"
              className="pg-recovery-submit"
              disabled={!valid || loading}
            >
              {loading ? 'Resetting...' : 'Reset Password'}
            </button>

          </form>
        )}

        <button
          type="button"
          className="pg-recovery-back"
          onClick={onBack}
          disabled={loading}
        >
          {success ? 'Continue to Sign In' : 'Back to Sign In'}
        </button>

      </section>
    </main>
  )
}
