import { useEffect, useState } from 'react'

import {
  Users,
  UserCheck,
  UserX,
  FolderOpen,
  ShieldAlert,
  Activity,
  RefreshCw,
  ArrowUpRight
} from 'lucide-react'

import {
  API_BASE,
  authenticatedFetch
} from '../../apiClient'

export default function AdminOverview({ onNavigate }) {
  const [users, setUsers] = useState(null)
  const [analytics, setAnalytics] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [refresh, setRefresh] = useState(0)

  useEffect(() => {
    const controller = new AbortController()

    async function loadOverview() {
      setLoading(true)
      setError('')

      try {
        const responses = await Promise.all([
          authenticatedFetch(
            `${API_BASE}/api/admin/users/summary`,
            { signal: controller.signal }
          ),
          authenticatedFetch(
            `${API_BASE}/api/analytics/summary`,
            { signal: controller.signal }
          )
        ])

        if (responses.some(response => !response.ok)) {
          throw new Error('Overview unavailable')
        }

        const [userData, analyticsData] =
          await Promise.all(
            responses.map(response => response.json())
          )

        if (!controller.signal.aborted) {
          setUsers(userData)
          setAnalytics(analyticsData)
        }

      } catch {
        if (!controller.signal.aborted) {
          setUsers(null)
          setAnalytics(null)
          setError(
            'Unable to retrieve security statistics.'
          )
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false)
        }
      }
    }

    loadOverview()

    return () => controller.abort()
  }, [refresh])

  const metrics = [
    {
      label: 'Registered Users',
      value: users?.total_users,
      icon: Users,
      color: '#a78bfa'
    },
    {
      label: 'Active Accounts',
      value: users?.active_users,
      icon: UserCheck,
      color: '#4ade80'
    },
    {
      label: 'Suspended Accounts',
      value: users?.suspended_users,
      icon: UserX,
      color: '#f87171'
    },
    {
      label: 'Pending Accounts',
      value: users?.pending_users,
      icon: Activity,
      color: '#fbbf24'
    }
  ]

  return (
    <section className="pg-admin-overview">

      <div className="pg-admin-overview-heading">
        <div>
          <small>SECURITY OPERATIONS CENTER</small>
          <h1>SOC Command Center</h1>
          <p>
            Centralized account management,
            investigation analytics and incident response.
          </p>
        </div>

        <button
          type="button"
          className="pg-admin-refresh"
          disabled={loading}
          onClick={() => setRefresh(value => value + 1)}
        >
          <RefreshCw size={16} />
          {loading ? 'Loading...' : 'Refresh Data'}
        </button>
      </div>

      {error && (
        <div className="pg-admin-error" role="alert">
          {error}
        </div>
      )}

      <div className="pg-admin-metrics">
        {metrics.map(({ label, value, icon: Icon, color }) => (
          <article
            key={label}
            className="pg-admin-metric"
          >
            <Icon size={25} color={color} />
            <span>{label}</span>
            <strong style={{ color }}>
              {loading ? '...' : value ?? '—'}
            </strong>
          </article>
        ))}
      </div>

      <div className="pg-admin-operations">
        <article className="pg-admin-panel">
          <Activity size={26} color="#a78bfa" />
          <h2>Threat Analytics</h2>

          <p>
            Review saved investigation trends,
            risk scores and threat classifications.
          </p>

          <small>
            {loading
              ? 'Loading analytics...'
              : analytics
                ? 'Analytics data available'
                : 'Analytics unavailable'}
          </small>

          <button
            type="button"
            onClick={() => onNavigate('SOC Analytics')}
          >
            Open Analytics
            <ArrowUpRight size={16} />
          </button>
        </article>

        <article className="pg-admin-panel">
          <FolderOpen size={26} color="#22d3ee" />
          <h2>Incident Management</h2>

          <p>
            Review investigation cases, analyst notes,
            severity and incident status.
          </p>

          <button
            type="button"
            onClick={() =>
              onNavigate('SOC Case Management')
            }
          >
            Open Cases
            <ArrowUpRight size={16} />
          </button>
        </article>

        <article className="pg-admin-panel">
          <ShieldAlert size={26} color="#fbbf24" />
          <h2>Account Administration</h2>

          <p>
            Review registered accounts and manage
            user access permissions.
          </p>

          <button
            type="button"
            onClick={() => onNavigate('User Management')}
          >
            Manage Users
            <ArrowUpRight size={16} />
          </button>
        </article>
      </div>

      <div className="pg-admin-notice">
        <Activity size={18} />
        <span>
          Statistics are retrieved from the PhishGuard API.
          Refresh to retrieve updated information.
        </span>
      </div>

    </section>
  )
}
