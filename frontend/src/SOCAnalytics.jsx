import { API_BASE as PHISHGUARD_API_BASE } from './apiClient'
import { authenticatedFetch } from './apiClient'
import { useEffect, useState } from 'react'
import {
  Activity,
  ShieldAlert,
  FolderOpen,
  CheckCircle2,
  Gauge,
  Crosshair,
  RefreshCw,
  BarChart3
} from 'lucide-react'

import InvestigationHistory from './components/InvestigationHistory'
import './SOCAnalytics.css'

const API = (
  import.meta.env.VITE_API_BASE_URL ||
  PHISHGUARD_API_BASE
).replace(/\/+$/, '')

const formatLabel = value =>
  value.replaceAll('_', ' ').replace(
    /\b\w/g,
    character => character.toUpperCase()
  )

function Metric({ label, value, Icon, color }) {
  return (
    <article className="analytics-metric">
      <Icon size={24} style={{ color }} />
      <span>{label}</span>
      <strong style={{ color }}>{value}</strong>
    </article>
  )
}

function Distribution({ title, values = {} }) {
  const entries = Object.entries(values)
    .sort((a, b) => b[1] - a[1])

  const total = entries.reduce(
    (sum, [, count]) => sum + count, 0
  )

  return (
    <section className="analytics-panel">
      <h3>{title}</h3>

      {entries.length === 0 && (
        <p className="analytics-muted">
          No investigation data available.
        </p>
      )}

      {entries.map(([label, count]) => {
        const percent = total ? count / total * 100 : 0

        return (
          <div className="analytics-distribution" key={label}>
            <div className="analytics-bar-label">
              <span>{formatLabel(label)}</span>
              <span>{count} · {percent.toFixed(1)}%</span>
            </div>

            <div className="analytics-track">
              <div
                className="analytics-fill"
                style={{ width: `${percent}%` }}
              />
            </div>
          </div>
        )
      })}
    </section>
  )
}

function Timeline({ timeline = [] }) {
  const max = Math.max(
    1, ...timeline.map(item => item.count)
  )

  return (
    <section className="analytics-panel">
      <h3>Investigation Activity</h3>

      <p className="analytics-muted">
        Saved investigations · Last 30 days · UTC
      </p>

      <div className="analytics-timeline">
        {timeline.map(item => (
          <div
            className="analytics-day"
            key={item.date}
            title={`${item.date}: ${item.count} investigations`}
          >
            <div
              className="analytics-day-bar"
              style={{
                height: `${item.count / max * 100}%`
              }}
            />
          </div>
        ))}
      </div>

      <div className="analytics-dates">
        <span>{timeline[0]?.date}</span>
        <span>{timeline.at(-1)?.date}</span>
      </div>
    </section>
  )
}

export default function SOCAnalytics() {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [refresh, setRefresh] = useState(0)

  useEffect(() => {
    const controller = new AbortController()

    async function loadAnalytics() {
      setLoading(true)
      setError('')

      try {
        const response = await authenticatedFetch(
          `${API}/api/analytics/summary`,
          { signal: controller.signal }
        )

        if (!response.ok) {
          throw new Error(
            `Analytics request failed: ${response.status}`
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

    loadAnalytics()

    return () => controller.abort()
  }, [refresh])

  const summary = data?.summary
  const distributions = data?.distributions || {}

  return (
    <section className="soc-analytics">
      <header className="analytics-header">
        <div>
          <span className="analytics-kicker">
            PHISHGUARD INTELLIGENCE CENTER
          </span>

          <h1>SOC Analytics Dashboard</h1>

          <p>
            Investigation trends and threat intelligence
            from saved SOC cases.
          </p>
        </div>

        <button
          className="analytics-refresh"
          disabled={loading}
          onClick={() => setRefresh(value => value + 1)}
        >
          <RefreshCw size={18} />
          Refresh
        </button>

        <button
          type="button"
          className="analytics-refresh"
          onClick={downloadSecureCSV}
        >
          Export CSV
        </button>
      </header>

      {loading && (
        <p role="status">Loading SOC analytics...</p>
      )}

      {error && (
        <p className="analytics-error" role="alert">
          {error}
        </p>
      )}

      {summary && (
        <>
          <div className="analytics-metrics">
            <Metric
              label="Total Investigations"
              value={summary.total_investigations}
              Icon={FolderOpen}
              color="#22d3ee"
            />

            <Metric
              label="Malicious Cases"
              value={summary.malicious_cases}
              Icon={ShieldAlert}
              color="#f87171"
            />

            <Metric
              label="Suspicious Cases"
              value={summary.suspicious_cases}
              Icon={ShieldAlert}
              color="#fbbf24"
            />

            <Metric
              label="Active Cases"
              value={summary.active_cases}
              Icon={Activity}
              color="#a78bfa"
            />

            <Metric
              label="Resolved / Closed"
              value={summary.resolved_cases}
              Icon={CheckCircle2}
              color="#4ade80"
            />

            <Metric
              label="Average Risk Score"
              value={`${summary.average_risk_score}/100`}
              Icon={Gauge}
              color="#38bdf8"
            />

            <Metric
              label="Resolution Rate"
              value={`${summary.resolution_rate}%`}
              Icon={BarChart3}
              color="#4ade80"
            />
          </div>

          <Timeline timeline={data.timeline} />

          <div className="analytics-distributions">
            <Distribution
              title="Incident Categories"
              values={distributions.incident_category}
            />

            <Distribution
              title="Severity Distribution"
              values={distributions.severity}
            />

            <Distribution
              title="Analyzer Distribution"
              values={distributions.analyzer}
            />

            <Distribution
              title="Verdict Distribution"
              values={distributions.verdict}
            />

            <Distribution
              title="Priority Distribution"
              values={distributions.priority}
            />

            <Distribution
              title="Case Status Distribution"
              values={distributions.status}
            />
          </div>

          <section className="analytics-panel">
            <h3 className="analytics-section-heading">
              <Crosshair size={20} />
              Top MITRE ATT&CK Techniques
            </h3>

            {data.top_mitre_techniques.length === 0 ? (
              <p className="analytics-muted">
                No saved technique mappings available.
              </p>
            ) : (
              data.top_mitre_techniques.map(item => (
                <div
                  className="analytics-technique"
                  key={item.technique_id}
                >
                  <div>
                    <strong>{item.technique_id}</strong>
                    <p>{item.name}</p>
                  </div>

                  <span>{item.count} cases</span>
                </div>
              ))
            )}

            <p className="analytics-muted">
              Technique counts represent potential mappings,
              not confirmed attacker activity.
            </p>
          </section>

          <InvestigationHistory refresh={refresh} />

          <footer className="analytics-muted">
            Data generated: {data.generated_at}
          </footer>
        </>
      )}
    </section>
  )
}


async function downloadSecureCSV() {
  try {
    const response = await authenticatedFetch(
      `${API}/api/analytics/export/csv`
    )

    if (!response.ok) {
      throw new Error('CSV export failed.')
    }

    const blob = await response.blob()
    const objectURL = URL.createObjectURL(blob)

    try {
      const link = document.createElement('a')
      link.href = objectURL
      link.download = 'phishguard-investigations.csv'

      document.body.appendChild(link)

      try {
        link.click()
      } finally {
        link.remove()
      }
    } finally {
      setTimeout(() => URL.revokeObjectURL(objectURL), 1000)
    }

  } catch {
    window.alert(
      'CSV export failed. Verify your authentication and connection.'
    )
  }
}
