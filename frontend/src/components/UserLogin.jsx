import { useState } from 'react'

import {
  ShieldCheck,
  Mail,
  LockKeyhole,
  Eye,
  EyeOff
} from 'lucide-react'

import { loginUser } from '../apiClient'

import './AnalystLogin.css'
import './UserAuth.css'

export default function UserLogin({onLogin,
  onRegister,
  onBack, onForgotPassword}) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [visible, setVisible] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  async function handleLogin(event) {
    event.preventDefault()

    if (loading) return

    setLoading(true)
    setError('')

    try {
      await loginUser(email.trim(), password)

      setPassword('')
      onLogin()

    } catch (err) {
      setError(
        err.message === 'Request could not be completed.'
          ? 'Invalid credentials or unavailable account.'
          : err.message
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
          <span>SECURE THREAT ANALYSIS PLATFORM</span>
        </div>

        <div className="login-divider" />

        <h2>Welcome Back</h2>
        <p>Sign in to your PhishGuard account.</p>

        <form onSubmit={handleLogin}>

          <label htmlFor="user-email">
            Email address
          </label>

          <div className="login-input">
            <Mail size={20} />

            <input
              id="user-email"
              type="email"
              value={email}
              onChange={e => setEmail(e.target.value)}
              placeholder="Enter your email"
              autoComplete="email"
              maxLength={254}
              required
            />
          </div>

          <label htmlFor="user-password">
            Password
          </label>

          <div className="login-input">
            <LockKeyhole size={20} />

            <input
              id="user-password"
              type={visible ? 'text' : 'password'}
              value={password}
              onChange={e => setPassword(e.target.value)}
              placeholder="Enter your password"
              autoComplete="current-password"
              maxLength={128}
              required
            />

            <button
              type="button"
              aria-label={
                visible ? 'Hide password' : 'Show password'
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
            className="login-submit"
            type="submit"
            disabled={loading}
          >
            <LockKeyhole size={18} />
            {loading ? 'Signing in...' : 'Secure Sign In'}
          </button>

        
        <button
          type="button"
          className="pg-forgot-password-link"
          onClick={onForgotPassword}
          disabled={loading}
        >
          Forgot Password?
        </button>
      </form>

        <button
          className="auth-text-button"
          onClick={onRegister}
          disabled={loading}
        >
          Create an account
        </button>

        <button
          className="auth-back-button"
          onClick={onBack}
          disabled={loading}
        >
          Back to portal selection
        </button>

      </div>
    </main>
  )
}
