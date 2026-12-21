import { useState } from 'react'
import { Mail, ArrowLeft, ShieldCheck } from 'lucide-react'
import { requestPasswordReset } from '../apiClient'
import './PasswordRecovery.css'

export default function ForgotPassword({ onBack }) {
  const [email, setEmail] = useState('')
  const [loading, setLoading] = useState(false)
  const [sent, setSent] = useState(false)
  const [error, setError] = useState('')

  async function handleSubmit(event) {
    event.preventDefault()

    if (loading || sent) return

    setLoading(true)
    setError('')

    try {
      await requestPasswordReset(email.trim())
      setSent(true)
      setEmail('')
    } catch (err) {
      setError(err.message || 'Request failed.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <main className="pg-recovery-page">
      <section className="pg-recovery-card">

        <div className="pg-recovery-icon">
          <Mail size={32} />
        </div>

        <small>PHISHGUARD SECURITY</small>

        <h1>Forgot Password?</h1>

        <p>
          Enter your registered email address to
          request a secure password recovery link.
        </p>

        {sent ? (
          <div className="pg-recovery-success" role="status">
            <ShieldCheck size={28} />
            <h3>Check Your Inbox</h3>
            <p>
              If an eligible account exists, a recovery
              link will be sent to your email address.
            </p>
            <p>
              Check your inbox and spam folder.
              The link expires in 15 minutes.
            </p>
          </div>
        ) : (
          <form onSubmit={handleSubmit}>

            <label>
              Registered Email Address
              <input
                type="email"
                value={email}
                onChange={e => setEmail(e.target.value)}
                placeholder="Enter your email address"
                autoComplete="email"
                maxLength={254}
                disabled={loading}
                required
              />
            </label>

            {error && (
              <p className="pg-recovery-error" role="alert">
                {error}
              </p>
            )}

            <button
              type="submit"
              className="pg-recovery-submit"
              disabled={loading}
            >
              {loading ? 'Processing...' : 'Send Recovery Link'}
            </button>

          </form>
        )}

        <button
          type="button"
          className="pg-recovery-back"
          onClick={onBack}
          disabled={loading}
        >
          <ArrowLeft size={16} />
          Back to Sign In
        </button>

      </section>
    </main>
  )
}
