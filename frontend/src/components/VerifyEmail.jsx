import { useState } from 'react'

import {
  ShieldCheck,
  UserRound,
  CalendarDays,
  LockKeyhole
} from 'lucide-react'

import { completeRegistration } from '../apiClient'
import PasswordRequirements, { isPasswordValid } from './PasswordRequirements'

import './AnalystLogin.css'
import './UserAuth.css'

export default function VerifyEmail({
  token,
  onBack
}) {
  const [fullName, setFullName] = useState('')
  const [dob, setDob] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [acceptTerms, setAcceptTerms] = useState(false)
  const [acceptUse, setAcceptUse] = useState(false)
  const [loading, setLoading] = useState(false)
  const [success, setSuccess] = useState(false)
  const [error, setError] = useState('')

  function calculateAge(value) {
    const parts = value.split('-').map(Number)

    if (parts.length !== 3) return -1

    const [year, month, day] = parts
    const today = new Date()

    let age = today.getUTCFullYear() - year

    const currentMonth = today.getUTCMonth() + 1
    const currentDay = today.getUTCDate()

    if (
      currentMonth < month ||
      (currentMonth === month && currentDay < day)
    ) {
      age--
    }

    return age
  }

  async function handleRegistration(event) {
    event.preventDefault()

    if (loading || success) return

    setError('')

    if (!token || token.length < 32 || token.length > 128) {
      setError('Invalid verification link.')
      return
    }

    if (calculateAge(dob) < 20) {
      setError('You do not meet the registration age requirement.')
      return
    }

    if (password.length < 15) {
      setError('Use a password with at least 15 characters.')
      return
    }

    if (!isPasswordValid(password)) {
      setError('Please satisfy all password requirements.')
      return
    }

    if (password !== confirmPassword) {
      setError('Passwords do not match.')
      return
    }

    if (!acceptTerms || !acceptUse) {
      setError('Please accept the required policies.')
      return
    }

    setLoading(true)

    try {
      const response = await completeRegistration({
        token,
        full_name: fullName.trim(),
        date_of_birth: dob,
        password,
        confirm_password: confirmPassword,
        accept_terms: acceptTerms,
        accept_responsible_use: acceptUse
      })

      if (!response.registered || !response.email_verified) {
        throw new Error('Account activation failed.')
      }

      setSuccess(true)
      setFullName('')
      setDob('')
      setPassword('')
      setConfirmPassword('')

    } catch (err) {
      setError(
        err.message === 'Request could not be completed.'
          ? 'Registration failed. Check your details or request a new verification link.'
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
          <span>SECURE ACCOUNT ACTIVATION</span>
        </div>

        <div className="login-divider" />

        {success ? (
          <>
            <h2>Account Activated</h2>

            <div className="auth-success" role="status">
              Your email has been verified and your
              account has been created successfully.
            </div>

            <button
              type="button"
              className="login-submit"
              onClick={onBack}
            >
              Continue to Sign In
            </button>
          </>
        ) : (
          <>
            <h2>Complete Registration</h2>

            <p>Enter your details to activate your account.</p>

            <form onSubmit={handleRegistration}>

              <label htmlFor="register-name">
                Full name
              </label>

              <div className="login-input">
                <UserRound size={20} />

                <input
                  id="register-name"
                  value={fullName}
                  onChange={e => setFullName(e.target.value)}
                  autoComplete="name"
                  minLength={2}
                  maxLength={100}
                  required
                />
              </div>

              <label htmlFor="register-dob">
                Date of birth
              </label>

              <div className="login-input">
                <CalendarDays size={20} />

                <input
                  id="register-dob"
                  type="date"
                  value={dob}
                  onChange={e => setDob(e.target.value)}
                  max={new Date().toISOString().slice(0, 10)}
                  required
                />
              </div>

              <label htmlFor="register-password">
                Create password
              </label>

              <div className="login-input">
                <LockKeyhole size={20} />

                <input
                  id="register-password"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  autoComplete="new-password"
                  minLength={15}
                  maxLength={128}
                  required
                />
              </div>

              <p className="auth-field-hint">
                Use at least 15 characters.
              </p>

              <label htmlFor="confirm-password">
                Confirm password
              </label>

              <div className="login-input">
                <LockKeyhole size={20} />

                <input
                  id="confirm-password"
                  type="password"
                  value={confirmPassword}
                  onChange={e => setConfirmPassword(e.target.value)}
                  autoComplete="new-password"
                  minLength={15}
                  maxLength={128}
                  required
                />
              </div>

              <label className="auth-policy-check">
                <input
                  type="checkbox"
                  checked={acceptTerms}
                  onChange={e => setAcceptTerms(e.target.checked)}
                  required
                />

                <span>
                  I confirm that my registration details
                  are accurate and accept the account
                  eligibility requirements.
                </span>
              </label>

              <label className="auth-policy-check">
                <input
                  type="checkbox"
                  checked={acceptUse}
                  onChange={e => setAcceptUse(e.target.checked)}
                  required
                />

                <span>
                  I agree to use PhishGuard only for
                  lawful and authorized defensive
                  security investigations.
                </span>
              </label>

              {error && (
                <div className="login-error" role="alert">
                  {error}
                </div>
              )}

              <button
                type="submit"
                
className="login-submit"
                disabled={loading || !acceptTerms || !acceptUse}
              >
                <ShieldCheck size={18} />

                {loading
                  ? 'Activating account...'
                  : 'Activate Account'}
              </button>

            </form>

            <button
              type="button"
              className="auth-back-button"
              disabled={loading}
              onClick={onBack}
            >
               {showPassword ? 'Hide passwords' : 'Show passwords'}
            </button>

            <PasswordRequirements
              password={password}
              confirmPassword={confirmPassword}
            />

          </>
        )}

      </div>
    </main>
  )
}
