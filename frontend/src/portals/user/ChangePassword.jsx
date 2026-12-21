import { useState } from 'react'
import {
  Eye,
  EyeOff,
  CheckCircle2,
  Circle,
  ShieldAlert
} from 'lucide-react'

import { changePassword } from '../../apiClient'

export default function ChangePassword({ onCancel }) {
  const [current, setCurrent] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [visible, setVisible] = useState(false)
  const [loading, setLoading] = useState(false)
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
    ]
  ]

  const matches = password !== '' && password === confirm

  const valid =
    requirements.every(([passed]) => passed) &&
    matches &&
    current !== '' &&
    current !== password

  async function handleSubmit(event) {
    event.preventDefault()

    if (!valid || loading) return

    setLoading(true)
    setError('')

    try {
      await changePassword(current, password, confirm)

      setCurrent('')
      setPassword('')
      setConfirm('')

    } catch (err) {
      setError(err.message || 'Password change failed.')
      setCurrent('')
    } finally {
      setLoading(false)
    }
  }

  return (
    <form
      className="pg-password-form"
      onSubmit={handleSubmit}
    >
      <h2>Change Password</h2>

      <p>Update your PhishGuard account password.</p>

      <label>
        Current Password
        <input
          type={visible ? 'text' : 'password'}
          value={current}
          onChange={e => setCurrent(e.target.value)}
          autoComplete="current-password"
          maxLength={128}
          disabled={loading}
          required
        />
      </label>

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

      <div className="pg-password-rules">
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

      <div className="pg-password-rules">
        <div className={matches ? 'passed' : ''}>
          {matches
            ? <CheckCircle2 size={16} />
            : <Circle size={16} />}

          Passwords match
        </div>
      </div>

      <button
        type="button"
        className="pg-profile-button"
        onClick={() => setVisible(value => !value)}
      >
        {visible ? <EyeOff size={16} /> : <Eye size={16} />}
        {visible ? 'Hide Passwords' : 'Show Passwords'}
      </button>

      <div className="pg-password-warning">
        <ShieldAlert size={22} />
        <span>
          All existing sessions will be signed out
          after a successful password change.
        </span>
      </div>

      {error && (
        <p className="pg-profile-error" role="alert">
          {error}
        </p>
      )}

      <div className="pg-password-actions">
        <button
          type="button"
          className="pg-profile-button"
          onClick={onCancel}
          disabled={loading}
        >
          Cancel
        </button>

        <button
          type="submit"
          className="pg-password-submit"
          disabled={!valid || loading}
        >
          {loading ? 'Updating...' : 'Update Password'}
        </button>
      </div>
    </form>
  )
}
