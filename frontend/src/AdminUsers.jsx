import { useEffect, useState } from 'react'
import {
  Users,
  UserCheck,
  UserX,
  Clock,
  RefreshCw,
  ShieldCheck
} from 'lucide-react'

import {
  API_BASE,
  authenticatedFetch
} from './apiClient'

import './AdminUsers.css'

const PAGE_SIZE = 25

export default function AdminUsers() {
  const [users, setUsers] = useState([])
  const [summary, setSummary] = useState({})
  const [total, setTotal] = useState(0)
  const [offset, setOffset] = useState(0)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')

  async function loadUsers(pageOffset = offset) {
    setLoading(true)
    setError('')

    try {
      const [usersResponse, summaryResponse] =
        await Promise.all([
          authenticatedFetch(
            `${API_BASE}/api/admin/users?limit=${PAGE_SIZE}&offset=${pageOffset}`
          ),
          authenticatedFetch(
            `${API_BASE}/api/admin/users/summary`
          )
        ])

      if (!usersResponse.ok || !summaryResponse.ok) {
        throw new Error('Unable to retrieve accounts.')
      }

      const data = await usersResponse.json()
      const statistics = await summaryResponse.json()

      setUsers(data.users || [])
      setTotal(data.total || 0)
      setSummary(statistics)
      setOffset(pageOffset)

    } catch {
      setError('Unable to load registered users.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadUsers(0)
  }, [])

  async function updateStatus(user) {
    const status =
      user.status === 'active'
        ? 'suspended'
        : 'active'

    const confirmed = window.confirm(
      `Change this account to ${status}? Existing sessions will be revoked.`
    )

    if (!confirmed) return

    setBusy(true)
    setError('')
    setMessage('')

    try {
      const response = await authenticatedFetch(
        `${API_BASE}/api/admin/users/${encodeURIComponent(user.user_id)}/status`,
        {
          method: 'PATCH',
          headers: {
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({ status })
        }
      )

      if (!response.ok) {
        throw new Error('Account update failed.')
      }

      setMessage(
        status === 'suspended'
          ? 'Account suspended. Sessions revoked.'
          : 'Account restored. User may sign in again.'
      )

      await loadUsers(offset)

    } catch {
      setError('Unable to update account status.')
    } finally {
      setBusy(false)
    }
  }

  function formatDate(value) {
    if (!value) return 'Never'

    const date = new Date(value)

    return Number.isNaN(date.getTime())
      ? 'Unavailable'
      : date.toLocaleString()
  }

  const metrics = [
    {
      label: 'Total Users',
      value: summary.total_users,
      icon: Users,
      color: 'cyan'
    },
    {
      label: 'Active Accounts',
      value: summary.active_users,
      icon: UserCheck,
      color: 'green'
    },
    {
      label: 'Suspended Accounts',
      value: summary.suspended_users,
      icon: UserX,
      color: 'red'
    },
    {
      label: 'Pending Accounts',
      value: summary.pending_users,
      icon: Clock,
      color: 'amber'
    }
  ]

  return (
    <section className="admin-users">

      <header className="admin-users-header">
        <div>
          <h1>User Management</h1>
          <p>
            Account administration and access control
          </p>
        </div>

        <button
          className="admin-refresh"
          disabled={loading || busy}
          onClick={() => loadUsers(offset)}
        >
          <RefreshCw size={17} />
          Refresh
        </button>
      </header>

      <div className="admin-security-label">
        <ShieldCheck size={18} />
        Administrator-only workspace
      </div>

      <div className="admin-metrics">
        {metrics.map(metric => {
          const Icon = metric.icon

          return (
            <article
              key={metric.label}
              className={`admin-metric ${metric.color}`}
            >
              <Icon size={25} />
              <span>{metric.label}</span>
              <strong>{metric.value ?? '—'}</strong>
            </article>
          )
        })}
      </div>

      {error && (
        <div className="admin-error" role="alert">
          {error}
        </div>
      )}

      {message && (
        <div className="admin-success" role="status">
          {message}
        </div>
      )}

      <div className="admin-table-panel">

        <h2>Registered Accounts</h2>

        {loading ? (
          <p>Loading registered accounts...</p>
        ) : users.length === 0 ? (
          <div className="admin-empty">
            <Users size={42} />
            <h3>No registered accounts</h3>
            <p>
              Verified accounts will appear here.
            </p>
          </div>
        ) : (
          <div className="admin-table-scroll">
            <table className="admin-table">
              <thead>
                <tr>
                  <th>Full Name</th>
                  <th>Email</th>
                  <th>Email Verified</th>
                  <th>Age Eligible</th>
                  <th>Status</th>
                  <th>Registered</th>
                  <th>Last Login</th>
                  <th>Action</th>
                </tr>
              </thead>

              <tbody>
                {users.map(user => (
                  <tr key={user.user_id}>
                    <td>{user.full_name}</td>
                    <td>{user.email}</td>
                    <td>
                      {user.email_verified ? 'Yes' : 'No'}
                    </td>
                    <td>
                      {user.age_verified ? 'Yes' : 'No'}
                    </td>
                    <td>
                      <span className={`admin-status ${user.status}`}>
                        {user.status}
                      </span>
                    </td>
                    <td>{formatDate(user.created_at)}</td>
                    <td>{formatDate(user.last_login_at)}</td>
                    <td>
                      {user.email_verified &&
                        ['active', 'suspended'].includes(
                          user.status
                        ) && (
                          <button
                            className={
                              user.status === 'active'
                                ? 'admin-suspend'
                                : 'admin-restore'
                            }
                            disabled={busy || loading}
                            onClick={() => updateStatus(user)}
                          >
                            {user.status === 'active'
                              ? 'Suspend'
                              : 'Restore'}
                          </button>
                        )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="admin-pagination">
          <button
            disabled={offset === 0 || loading || busy}
            onClick={() =>
              loadUsers(Math.max(0, offset - PAGE_SIZE))
            }
          >
            Previous
          </button>

          <span>
            {total ? offset + 1 : 0}–
            {Math.min(offset + PAGE_SIZE, total)}
            {' of '}{total}
          </span>

          <button
            disabled={
              offset + PAGE_SIZE >= total ||
              loading || busy
            }
            onClick={() =>
              loadUsers(offset + PAGE_SIZE)
            }
          >
            Next
          </button>
        </div>

      </div>
    </section>
  )
}
