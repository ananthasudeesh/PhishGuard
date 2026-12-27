import { API_BASE as PHISHGUARD_API_BASE } from './apiClient'
import { authenticatedFetch } from './apiClient'
import { useEffect, useState } from 'react'
import {
  FolderOpen,
  ShieldAlert,
  Activity,
  CheckCircle2,
  RefreshCw,
  Search,
  Save,
  X
} from 'lucide-react'

import ThreatClassification from './components/ThreatClassification'
import './SOCCases.css'

const API = PHISHGUARD_API_BASE

const TRANSITIONS = {
  open: ['investigating'],
  investigating: ['escalated', 'resolved'],
  escalated: ['investigating', 'resolved'],
  resolved: ['closed', 'investigating'],
  closed: ['investigating']
}

const STATUSES = [
  'open',
  'investigating',
  'escalated',
  'resolved',
  'closed'
]

export default function SOCCases() {
  const [cases, setCases] = useState([])
  const [filter, setFilter] = useState('all')
  const [search, setSearch] = useState('')
  const [selected, setSelected] = useState(null)
  const [status, setStatus] = useState('')
  const [notes, setNotes] = useState('')
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')

  async function loadCases() {
    setLoading(true)
    setError('')

    try {
      const response = await authenticatedFetch(
        `${API}/api/cases?limit=500`
      )

      if (!response.ok) {
        throw new Error('Unable to retrieve cases.')
      }

      const data = await response.json()
      setCases(data.cases)

    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadCases()
  }, [])

  function selectCase(item) {
    setSelected(item)
    setStatus(item.status)
    setNotes(item.analyst_notes || '')
    setMessage('')
    setError('')
  }

  async function updateCase() {
    if (!selected || saving) return

    setSaving(true)
    setError('')
    setMessage('')

    try {
      const response = await authenticatedFetch(
        `${API}/api/cases/${selected.case_id}`,
        {
          method: 'PATCH',
          headers: {
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            status,
            analyst_notes: notes
          })
        }
      )

      const data = await response.json()

      if (!response.ok) {
        throw new Error(
          typeof data.detail === 'string'
            ? data.detail
            : 'Case update failed.'
        )
      }

      setSelected(data)

      setCases(previous =>
        previous.map(item =>
          item.case_id === data.case_id
            ? data
            : item
        )
      )

      setMessage('Case updated successfully.')

    } catch (err) {
      setError(err.message)
    } finally {
      setSaving(false)
    }
  }

  const filteredCases = cases.filter(item => {
    const matchesStatus =
      filter === 'all' || item.status === filter

    const query = search.toLowerCase().trim()

    const matchesSearch = [
      item.case_id,
      item.target,
      item.analyzer,
      item.priority
    ].some(value =>
      String(value).toLowerCase().includes(query)
    )

    return matchesStatus && matchesSearch
  })

  const metrics = [
    {
      label: 'Loaded Cases',
      value: cases.length,
      Icon: FolderOpen
    },
    {
      label: 'Open',
      value: cases.filter(c => c.status === 'open').length,
      Icon: ShieldAlert
    },
    {
      label: 'Investigating',
      value: cases.filter(
        c => c.status === 'investigating'
      ).length,
      Icon: Activity
    },
    {
      label: 'Resolved / Closed',
      value: cases.filter(
        c => ['resolved', 'closed'].includes(c.status)
      ).length,
      Icon: CheckCircle2
    }
  ]

  return (
    <section className="soc-page">

      <div className="soc-heading">
        <div>
          <span className="soc-kicker">
            SECURITY OPERATIONS CENTER
          </span>

          <h1>SOC Case Management</h1>

          <p>
            Investigate, prioritize and manage
            phishing security cases.
          </p>
        </div>

        <button
          className="soc-button"
          onClick={loadCases}
          disabled={loading || saving}
        >
          <RefreshCw size={17} />
          Refresh
        </button>
      </div>

      <div className="soc-metrics">
        {metrics.map(({ label, value, Icon }) => (
          <div
            className="soc-metric glass-panel"
            key={label}
          >
            <Icon size={25} />
            <span>{label}</span>
            <strong>{value}</strong>
          </div>
        ))}
      </div>

      <div className="soc-workspace glass-panel">

        <div className="soc-toolbar">

          <div className="soc-search">
            <Search size={18} />
            <input
              aria-label="Search cases"
              placeholder="Search cases..."
              value={search}
              onChange={e => setSearch(e.target.value)}
            />
          </div>

          <select
            aria-label="Filter case status"
            value={filter}
            onChange={e => setFilter(e.target.value)}
          >
            <option value="all">All statuses</option>

            {STATUSES.map(value => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>

        </div>

        {error && (
          <p className="soc-error" role="alert">
            {error}
          </p>
        )}

        {loading ? (
          <p className="soc-empty">Loading cases...</p>
        ) : filteredCases.length === 0 ? (
          <div className="soc-empty">
            <FolderOpen size={38} />
            <h3>No matching investigation cases</h3>
            <p>
              Save an investigation from any analyzer
              to create a SOC case.
            </p>
          </div>
        ) : (
          <div className="soc-table-scroll">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Case ID</th>
                  <th>Analyzer</th>
                  <th>Target</th>
                  <th>Risk</th>
                  <th>Priority</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>

              <tbody>
                {filteredCases.map(item => (
                  <tr key={item.case_id}>
                    <td className="soc-case-id">
                      {item.case_id}
                    </td>
                    <td>{item.analyzer.toUpperCase()}</td>
                    <td>{item.target}</td>
                    <td>{item.risk_score}/100</td>
                    <td>
                      <span className={
                        `soc-priority ${item.priority}`
                      }>
                        {item.priority}
                      </span>
                    </td>
                    <td>{item.status}</td>
                    <td>
                      <button
                        className="soc-button"
                        onClick={() => selectCase(item)}
                        disabled={saving}
                      >
                        View
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {selected && (
        <div className="soc-detail glass-panel">

          <div className="soc-heading">
            <h2>Investigation Details</h2>

            <button
              className="soc-button"
              aria-label="Close case details"
              disabled={saving}
              onClick={() => setSelected(null)}
            >
              <X size={18} />
            </button>
          </div>

          <p className="soc-case-id">
            {selected.case_id}
          </p>

          <div className="soc-detail-grid">
            <p>Target: {selected.target}</p>
            <p>Analyzer: {selected.analyzer}</p>
            <p>Verdict: {selected.verdict}</p>
            <p>Severity: {selected.severity}</p>
            <p>Priority: {selected.priority}</p>
            <p>Risk: {selected.risk_score}/100</p>
            <p>
              Confidence:
              {' '}
              {Math.round(selected.confidence * 100)}%
            </p>
          </div>

          <ThreatClassification
            classification={{
              category: selected.incident_category,
              label: selected.incident_label,
              mitre_techniques: selected.mitre_techniques || []
            }}
          />

          <label htmlFor="soc-status">
            Investigation Status
          </label>

          <select
            id="soc-status"
            value={status}
            disabled={saving}
            onChange={e => setStatus(e.target.value)}
          >
            {[
              selected.status,
              ...(TRANSITIONS[selected.status] || [])
            ].map(value => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>

          <label htmlFor="soc-notes">
            Analyst Notes
          </label>

          <textarea
            id="soc-notes"
            rows={6}
            maxLength={5000}
            disabled={saving}
            value={notes}
            placeholder="Document investigation findings..."
            onChange={e => setNotes(e.target.value)}
          />

          <small>
            {notes.length}/5000 characters.
            Do not include credentials or sensitive data.
          </small>

          <button
            className="soc-button"
            onClick={updateCase}
            disabled={saving}
          >
            <Save size={18} />
            {saving ? 'Saving...' : 'Update Case'}
          </button>

          {message && (
            <p className="soc-success" role="status">
              {message}
            </p>
          )}

        </div>
      )}

    </section>
  )
}
