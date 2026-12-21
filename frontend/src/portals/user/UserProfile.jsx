import ChangePassword from './ChangePassword'
import { useEffect, useState } from 'react'

import {
  UserRound,
  ShieldCheck,
  Mail,
  CalendarDays,
  Clock,
  LockKeyhole,
  RefreshCw,
  LogOut
} from 'lucide-react'

import {
  API_BASE,
  authenticatedFetch
} from '../../apiClient'

function formatDate(value) {
  if (!value) return 'Not available'

  const date = new Date(value)

  return Number.isNaN(date.getTime())
    ? 'Not available'
    : date.toLocaleString()
}

export default function UserProfile({ onLogout }) {
  const [profile, setProfile] = useState(null)
  const [showChangePassword, setShowChangePassword] = useState(false)

  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [refresh, setRefresh] = useState(0)

  useEffect(() => {
    const controller = new AbortController()

    async function loadProfile() {
      setLoading(true)
      setError('')
      setProfile(null)

      try {
        const response = await authenticatedFetch(
          `${API_BASE}/api/auth/profile`,
          { signal: controller.signal }
        )

        if (!response.ok) {
          throw new Error('Profile unavailable')
        }

        const data = await response.json()

        if (!controller.signal.aborted) {
          setProfile(data)
        }

      } catch {
        if (!controller.signal.aborted) {
          setError('Unable to retrieve your profile.')
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false)
        }
      }
    }

    loadProfile()

    return () => controller.abort()
  }, [refresh])

  if (showChangePassword) {
    return (
      <ChangePassword
        onCancel={() => setShowChangePassword(false)}
      />
    )
  }

  return (
    <section className="pg-profile">

      <div className="pg-profile-heading">
        <div>
          <small>PERSONAL WORKSPACE</small>
          <h1>Account & Security</h1>
          <p>Manage your identity and account protection.</p>
        </div>

        <button
          type="button"
          className="pg-profile-button"
          disabled={loading}
          onClick={() => setRefresh(value => value + 1)}
        >
          <RefreshCw size={16} />
          Refresh
        </button>
      </div>

      {loading && (
        <p role="status">Loading your profile...</p>
      )}

      {error && (
        <p className="pg-profile-error" role="alert">
          {error}
        </p>
      )}

      {!loading && profile && (
        <>
          <article className="pg-profile-card">

            <div className="pg-profile-identity">
              <div className="pg-profile-avatar">
                <UserRound size={38} />
              </div>

              <div>
                <h2>{profile.full_name}</h2>

                <span className="pg-profile-verified">
                  <ShieldCheck size={16} />
                  {profile.email_verified
                    ? 'Email Verified'
                    : 'Email Not Verified'}
                </span>
              </div>
            </div>

            <div className="pg-profile-details">

              <div>
                <UserRound size={18} />
                <span>Full Name</span>
                <strong>{profile.full_name}</strong>
              </div>

              <div>
                <Mail size={18} />
                <span>Email Address</span>
                <strong>{profile.email}</strong>
              </div>

              <div>
                <ShieldCheck size={18} />
                <span>Account Status</span>
                <strong>{profile.status}</strong>
              </div>

              <div>
                <UserRound size={18} />
                <span>Account Role</span>
                <strong>Registered User</strong>
              </div>

              <div>
                <CalendarDays size={18} />
                <span>Member Since</span>
                <strong>
                  {formatDate(profile.created_at)}
                </strong>
              </div>

              <div>
                <Clock size={18} />
                <span>Last Login</span>
                <strong>
                  {formatDate(profile.last_login_at)}
                </strong>
              </div>

            </div>
          </article>

          <h2 className="pg-profile-section-title">
            Account Security
          </h2>

          <article className="pg-profile-card">
            <div className="pg-profile-security">
              <LockKeyhole size={26} />

              <div>
                <h3>Change Password</h3>
                <p>
                  Update your existing account password.
                </p>
              </div>

              <button
                type="button"
                className="pg-profile-button"
                onClick={() => setShowChangePassword(true)}
              >
                Change Password
              </button>
            </div>

            <div className="pg-profile-security">
              <LogOut size={26} />

              <div>
                <h3>Current Session</h3>
                <p>Sign out of your current account.</p>
              </div>

              <button
                type="button"
                className="pg-profile-button"
                onClick={onLogout}
              >
                Sign Out
              </button>
            </div>
          </article>
        </>
      )}

    </section>
  )
}
