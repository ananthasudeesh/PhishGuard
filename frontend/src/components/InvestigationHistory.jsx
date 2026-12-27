import { API_BASE as PHISHGUARD_API_BASE } from '../apiClient'
import { authenticatedFetch } from '../apiClient'
import { useEffect, useState } from 'react'
import {
  History,
  Filter,
  ChevronLeft,
  ChevronRight,
  RotateCcw
} from 'lucide-react'

import './InvestigationHistory.css'

const API = (
  import.meta.env.VITE_API_BASE_URL ||
  PHISHGUARD_API_BASE
).replace(/\/+$/, '')

const INITIAL_FILTERS = {
  analyzer: '',
  verdict: '',
  severity: '',
  status: '',
  category: '',
  start_date: '',
  end_date: ''
}

const OPTIONS = {
  analyzer: ['url', 'email', 'qr', 'file', 'social'],
  verdict: ['likely_safe', 'suspicious', 'malicious', 'unknown'],
  severity: ['low', 'medium', 'high', 'critical', 'unknown'],
  status: ['open', 'investigating', 'escalated', 'resolved', 'closed'],
  category: [
    'credential_phishing',
    'impersonation',
    'suspicious_file',
    'suspicious_link',
    'suspicious_activity',
    'low_risk',
    'inconclusive',
    'unclassified'
  ]
}

const format = value =>
  String(value || '').replaceAll('_', ' ')

export default function InvestigationHistory({ refresh = 0 }) {
  const [filters, setFilters] = useState(INITIAL_FILTERS)
  const [applied, setApplied] = useState(INITIAL_FILTERS)
  const [page, setPage] = useState(1)
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    const controller = new AbortController()

    async function loadHistory() {
      setLoading(true)
      setError('')
      setData(null)

      const params = new URLSearchParams({
        page: String(page),
        limit: '25'
      })

      Object.entries(applied).forEach(([key, value]) => {
        if (value) params.set(key, value)
      })

      try {
        const response = await authenticatedFetch(
          `${API}/api/analytics/history?${params}`,
          { signal: controller.signal }
        )

        if (!response.ok) {
          throw new Error(
            `History request failed: ${response.status}`
          )
        }

        const result = await response.json()

        if (!controller.signal.aborted) {
          setData(result)
        }
      } catch (err) {
        if (!controller.signal.aborted) {
          setError(err.message)
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false)
        }
      }
    }

    loadHistory()

    return () => controller.abort()
  }, [applied, page, refresh])

  function updateFilter(key, value) {
    setFilters(previous => ({
      ...previous,
      [key]: value
    }))
  }

  function applyFilters(event) {
    event.preventDefault()

    if (
      filters.start_date &&
      filters.end_date &&
      filters.start_date > filters.end_date
    ) {
      setError('Start date must be before or equal to end date.')
      return
    }

    setPage(1)
    setApplied({ ...filters })
  }

  function resetFilters() {
    setFilters({ ...INITIAL_FILTERS })
    setApplied({ ...INITIAL_FILTERS })
    setPage(1)
  }

  return (
    <section className="history-panel">
      <div className="history-heading">
        <History size={24} />
        <div>
          <h2>Investigation History</h2>
          <p>Review and filter saved SOC investigations.</p>
        </div>
      </div>

      <form onSubmit={applyFilters}>
        <div className="history-filters">
          {Object.entries(OPTIONS).map(([key, values]) => (
            <label key={key}>
              {format(key)}

              <select
                value={filters[key]}
                onChange={event =>
                  updateFilter(key, event.target.value)
                }
              >
                <option value="">All</option>

                {values.map(value => (
                  <option key={value} value={value}>
                    {format(value)}
                  </option>
                ))}
              </select>
            </label>
          ))}

          <label>
            Start date (UTC)
            <input
              type="date"
              value={filters.start_date}
              onChange={event =>
                updateFilter('start_date', event.target.value)
              }
            />
          </label>

          <label>
            End date (UTC)
            <input
              type="date"
              value={filters.end_date}
              onChange={event =>
                updateFilter('end_date', event.target.value)
              }
            />
          </label>
        </div>

        <div className="history-actions">
          <button type="submit" disabled={loading}>
            <Filter size={16} />
            Apply Filters
          </button>

          <button
            type="button"
            onClick={resetFilters}
          >
            <RotateCcw size={16} />
            Reset
          </button>
        </div>
      </form>

      {loading && (
        <p role="status">Loading investigations...</p>
      )}

      {error && (
        <p className="history-error" role="alert">
          {error}
        </p>
      )}

      {data && (
        <>
          <p className="history-muted">
            {data.total} matching investigations
          </p>

          <div className="history-table-scroll">
            <table className="history-table">
              <thead>
                <tr>
                  <th>Case ID</th>
                  <th>Analyzer</th>
                  <th>Risk</th>
                  <th>Verdict</th>
                  <th>Classification</th>
                  <th>Severity</th>
                  <th>Priority</th>
                  <th>Status</th>
                  <th>Created (UTC)</th>
                </tr>
              </thead>

              <tbody>
                {data.investigations.map(item => (
                  <tr key={item.case_id}>
                    <td>{item.case_id}</td>
                    <td>{item.analyzer.toUpperCase()}</td>
                    <td>{item.risk_score}/100</td>
                    <td className={`history-${item.verdict}`}>
                      {format(item.verdict)}
                    </td>
                    <td>{item.incident_label}</td>
                    <td>{format(item.severity)}</td>
                    <td>{item.priority}</td>
                    <td>{format(item.status)}</td>
                    <td>{item.created_at.slice(0, 10)}</td>
                  </tr>
                ))}

                {data.investigations.length === 0 && (
                  <tr>
                    <td colSpan={9}>
                      No matching investigations.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <div className="history-pagination">
            <button
              disabled={loading || page <= 1}
              onClick={() => setPage(value => value - 1)}
            >
              <ChevronLeft size={16} />
              Previous
            </button>

            <span>
              Page {data.total_pages ? page : 0}
              {' '}of {data.total_pages}
            </span>

            <button
              disabled={
                loading || page >= data.total_pages
              }
              onClick={() => setPage(value => value + 1)}
            >
              Next
              <ChevronRight size={16} />
            </button>
          </div>
        </>
      )}
    </section>
  )
}
