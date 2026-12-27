import { API_BASE as PHISHGUARD_API_BASE } from './apiClient'
import { authenticatedFetch } from './apiClient'
import ThreatClassification from './components/ThreatClassification'
import SaveCaseButton from './components/SaveCaseButton'

import { useState } from 'react'
import { motion } from 'motion/react'
import {
  Share2,
  ShieldCheck,
  AlertTriangle,
  LoaderCircle,
  CheckCircle2,
  Download,
  Link2,
  Activity,
  Target,
  MessageSquare,
  Hash,
  AtSign,
  Search,
} from 'lucide-react'

const API = PHISHGUARD_API_BASE
const MAX_LENGTH = 50000

const PLATFORMS = [
  'WhatsApp',
  'Telegram',
  'Instagram',
  'Facebook',
  'LinkedIn',
  'X (Twitter)',
  'Discord',
  'SMS',
  'Other',
]

function formatEvidence(value) {
  if (value == null) return ''
  return typeof value === 'string'
    ? value
    : JSON.stringify(value)
}

export default function SocialAnalyzer() {

  const [platform, setPlatform] = useState('WhatsApp')
  const [message, setMessage] = useState('')
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [downloading, setDownloading] = useState(false)
  const [error, setError] = useState('')

  const busy = loading || downloading

  // INPUT HANDLING

  function changePlatform(event) {
    setPlatform(event.target.value)
    setResult(null)
    setError('')
  }

  function changeMessage(event) {
    setMessage(event.target.value)
    setResult(null)
    setError('')
  }

  // SOCIAL MEDIA ANALYSIS

  async function analyzeMessage(event) {

    event.preventDefault()

    if (busy) return

    if (!message.trim()) {
      setError('Please enter a message to investigate.')
      return
    }

    if (message.length > MAX_LENGTH) {
      setError('Message exceeds the maximum length.')
      return
    }

    setLoading(true)
    setResult(null)
    setError('')

    try {

      const response = await authenticatedFetch(
        `${API}/api/analyze/social`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            text: message.trim(),
            platform,
          }),
        }
      )

      const data = await response.json()

      if (!response.ok || data.error) {
        throw new Error(
          data.error ||
          (typeof data.detail === 'string'
            ? data.detail
            : `Analysis failed: HTTP ${response.status}`)
        )
      }

      setResult(data)

    } catch (err) {

      setError(
        err.message || 'Message analysis failed.'
      )

    } finally {

      setLoading(false)

    }
  }

  // PDF REPORT GENERATION

  async function downloadReport() {

    if (!result || busy) return

    setDownloading(true)
    setError('')

    try {

      const response = await authenticatedFetch(
        `${API}/api/report/social`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            text: message.trim(),
            platform,
          }),
        }
      )

      if (!response.ok) {
        throw new Error(
          `PDF generation failed: HTTP ${response.status}`
        )
      }

      const contentType =
        response.headers.get('content-type') || ''

      if (!contentType.includes('application/pdf')) {
        throw new Error('Invalid PDF response.')
      }

      const blob = await response.blob()

      if (!blob.size) {
        throw new Error('Generated PDF is empty.')
      }

      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')

      link.href = url
      link.download = 'PhishGuard_Social_Report.pdf'

      document.body.appendChild(link)
      link.click()
      link.remove()

      setTimeout(
        () => URL.revokeObjectURL(url),
        1000
      )

    } catch (err) {

      setError(err.message || 'PDF download failed.')

    } finally {

      setDownloading(false)

    }
  }

  // RESULT PROCESSING

  const metadata = result?.metadata || {}
  const signals = result?.signals || []
  const recommendations = result?.recommendations || []
  const urlReports = metadata.url_reports || []
  const hashtags = metadata.hashtags || []
  const mentions = metadata.mentions || []

  const score = Math.max(
    0,
    Math.min(100, Number(result?.score) || 0)
  )

  const confidence = Math.round(
    (Number(result?.confidence) || 0) * 100
  )

  const verdict =
    result?.verdict_label ||
    result?.verdict ||
    'Unknown'

  const fieldStyle = {
    width: '100%',
    boxSizing: 'border-box',
    padding: '14px',
    background: 'rgba(8, 15, 30, 0.85)',
    color: '#e2e8f0',
    border: '1px solid rgba(34, 211, 238, 0.25)',
    borderRadius: '10px',
    fontFamily: 'inherit',
    fontSize: '14px',
    lineHeight: '1.6',
    marginTop: '10px',
  }

  return (

    <motion.div
      className="analyzer-view"
      initial={{ opacity: 0, y: 16 }}
      animate={{ opacity: 1, y: 0 }}
    >

      {/* HERO SECTION */}

      <div className="hero">

        <div className="hero-title-row">

          <div className="hero-icon">
            <Share2 size={30} />
          </div>

          <div>

            <h1>
              Social Media <em>Analyzer</em>
            </h1>

            <p>
              Investigate suspicious messages,
              social engineering scams and
              shared phishing links.
            </p>

          </div>

        </div>

        <div className="hero-chips">

          <span>
            <MessageSquare size={15} />
            Message Analysis
          </span>

          <span>
            <ShieldCheck size={15} />
            Scam Detection
          </span>

          <span>
            <Link2 size={15} />
            URL Investigation
          </span>

          <span>
            <Activity size={15} />
            Risk Assessment
          </span>

        </div>

      </div>

      {/* MESSAGE INPUT SECTION */}

      <form
        className="scan-panel glass-panel"
        onSubmit={analyzeMessage}
      >

        <label htmlFor="social-platform">
          Select Communication Platform
        </label>

        <select
          id="social-platform"
          value={platform}
          onChange={changePlatform}
          disabled={busy}
          style={{
            ...fieldStyle,
            marginBottom: '20px',
          }}
        >

          {PLATFORMS.map((item) => (

            <option key={item} value={item}>
              {item}
            </option>

          ))}

        </select>

        <label htmlFor="social-message">
          Suspicious Message or Social Media Post
        </label>

        <textarea
          id="social-message"
          value={message}
          onChange={changeMessage}
          maxLength={MAX_LENGTH}
          disabled={busy}
          placeholder="Paste a suspicious message, post or conversation here..."
          rows={8}
          style={{
            ...fieldStyle,
            resize: 'vertical',
            minHeight: '180px',
          }}
        />

        <p
          style={{
            textAlign: 'right',
            fontSize: '12px',
            opacity: 0.7,
            marginTop: '6px',
          }}
        >
          {message.length.toLocaleString()} /
          {' '}{MAX_LENGTH.toLocaleString()} characters
        </p>

        <button
          className="scan-button"
          type="submit"
          disabled={!message.trim() || busy}
        >

          {loading ? (

            <>
              <LoaderCircle
                size={20}
                className="spin"
              />
              Investigating Message...
            </>

          ) : (

            <>
              <Search size={20} />
              Analyze Message
            </>

          )}

        </button>

        <p className="scan-note">
          Passive message analysis only.
          No social media scraping or external
          threat intelligence requests.
        </p>

      </form>

      {/* ERROR MESSAGE */}

      {error && (

        <div className="error-panel" role="alert">

          <AlertTriangle size={20} />
          {error}

        </div>

      )}

      {/* INVESTIGATION REPORT */}

      {result && (

        <motion.section
          className="report-panel glass-panel"
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
        >

          <div className="report-heading">

            <div>

              <span className="section-kicker">
                SOCIAL MEDIA INVESTIGATION REPORT
              </span>

              <h2>Analysis Results</h2>

              <p className="report-target">
                Platform: {metadata.platform || platform}
              </p>

            </div>

            <span className="completed">
              <CheckCircle2 size={16} />
              Completed
            </span>

          </div>

          {/* RISK METRICS */}

          <div className="report-metrics">

            <div className="metric-card metric-blue">

              <ShieldCheck size={25} />
              <span>Risk Score</span>
              <strong>{score}/100</strong>

            </div>

            <div
              className={`metric-card ${
                result?.verdict === 'likely_safe'
                  ? 'verdict-safe'
                  : 'verdict-warning'
              }`}
            >

              <AlertTriangle size={25} />
              <span>Verdict</span>
              <strong>{verdict}</strong>

            </div>

            <div className="metric-card metric-blue">

              <Target size={25} />
              <span>Confidence</span>
              <strong>{confidence}%</strong>

            </div>

            <div className="metric-card metric-blue">

              <Link2 size={25} />
              <span>Extracted URLs</span>
              <strong>{metadata.url_count ?? 0}</strong>

            </div>

          </div>

          {/* MESSAGE INFORMATION */}

          <div className="report-details">

            <div className="detail-card">

              <h3>
                <MessageSquare size={21} />
                Message Information
              </h3>

              <p>
                <strong>Platform: </strong>
                {metadata.platform || platform}
              </p>

              <p>
                <strong>Message Length: </strong>
                {metadata.text_length ?? 0} characters
              </p>

              <p>
                <strong>Indicators: </strong>
                {signals.length}
              </p>

              <p>
                <strong>Extracted URLs: </strong>
                {metadata.url_count ?? 0}
              </p>

              <p>
                <strong>Investigated URLs: </strong>
                {urlReports.length}
              </p>

            </div>

            {/* DETECTION SIGNALS */}

            <div className="detail-card">

              <h3>
                <AlertTriangle size={21} />
                Detected Threat Indicators
              </h3>

              {signals.length ? (

                <ul>

                  {signals.map((signal, index) => (

                    <li key={`${signal.id}-${index}`}>

                      <strong>{signal.title}</strong>

                      <p>
                        Severity: {signal.severity}
                      </p>

                      <p>
                        Risk contribution: +{signal.weight ?? 0}
                      </p>

                      <p>{signal.description}</p>

                      {signal.evidence != null && (

                        <small
                          style={{
                            overflowWrap: 'anywhere',
                          }}
                        >
                          Evidence: {
                            formatEvidence(signal.evidence)
                          }
                        </small>

                      )}

                    </li>

                  ))}

                </ul>

              ) : (

                <p>No threat indicators returned.</p>

              )}

            </div>

          </div>

          {/* HASHTAGS AND MENTIONS */}

          <div className="report-details">

            <div className="detail-card">

              <h3>
                <Hash size={21} />
                Extracted Hashtags
              </h3>

              {hashtags.length ? (

                <ul>

                  {hashtags.map((item, index) => (

                    <li key={index}>{item}</li>

                  ))}

                </ul>

              ) : (

                <p>No hashtags detected.</p>

              )}

            </div>

            <div className="detail-card">

              <h3>
                <AtSign size={21} />
                Account Mentions
              </h3>

              {mentions.length ? (

                <ul>

                  {mentions.map((item, index) => (

                    <li key={index}>{item}</li>

                  ))}

                </ul>

              ) : (

                <p>No account mentions detected.</p>

              )}

            </div>

          </div>

          {/* EMBEDDED URL INVESTIGATION */}

          <div className="detail-card">

            <h3>
              <Link2 size={21} />
              Embedded URL Investigation
            </h3>

            {urlReports.length ? (

              urlReports.map((report, index) => (

                <div
                  key={index}
                  style={{
                    padding: '16px',
                    marginTop: '12px',
                    borderRadius: '10px',
                    border: '1px solid rgba(34, 211, 238, 0.2)',
                    overflowWrap: 'anywhere',
                  }}
                >

                  <strong>
                    URL Investigation #{index + 1}
                  </strong>

                  <p
                    style={{
                      fontFamily: 'monospace',
                      marginTop: '8px',
                      overflowWrap: 'anywhere',
                    }}
                  >
                    {report.target}
                  </p>

                  <p>
                    <strong>Domain: </strong>
                    {report.metadata?.registered_domain || 'Unknown'}
                  </p>

                  <p>
                    <strong>Risk Score: </strong>
                    {report.score ?? 0}/100
                  </p>

                  <p>
                    <strong>Verdict: </strong>
                    {report.verdict_label || report.verdict}
                  </p>

                  <p>
                    <strong>Investigation Type: </strong>
                    {report.metadata?.checks || 'Passive'}
                  </p>

                  <ul>

                    {(report.signals || []).map(
                      (signal, signalIndex) => (

                        <li key={signalIndex}>

                          <strong>{signal.title}</strong>

                          <p>
                            Severity: {signal.severity}
                          </p>

                          <p>{signal.description}</p>

                        </li>

                      )
                    )}

                  </ul>

                </div>

              ))

            ) : (

              <p>No embedded URL reports available.</p>

            )}

            {metadata.url_count > urlReports.length && (

              <p>
                Some extracted URLs were not investigated
                because of the analysis limit.
              </p>

            )}

          </div>

          {/* INVESTIGATION SUMMARY */}

          <div className="detail-card">

            <h3>
              <Activity size={21} />
              Investigation Summary
            </h3>

            <p>{result.summary}</p>

          </div>

          {/* SECURITY RECOMMENDATIONS */}

          <div className="recommendations">

            <h3>
              <ShieldCheck size={21} />
              Security Recommendations
            </h3>

            <ul>

              {recommendations.map((item, index) => (

                <li key={index}>
                  <CheckCircle2 size={17} />
                  {item}
                </li>

              ))}

            </ul>

          </div>

          <p className="report-disclaimer">
            Results are based on heuristic indicators.
            A low risk score does not guarantee safety.
            Account identities have not been independently
            verified. Review the evidence before acting.
          </p>

          {/* PDF DOWNLOAD */}

          <ThreatClassification
                  classification={result?.incident_classification}
                />
                <SaveCaseButton result={result} />

          <div className="report-actions">

            <button
              type="button"
              className="download-report-button"
              onClick={downloadReport}
              disabled={busy}
            >

              {downloading ? (

                <>
                  <LoaderCircle
                    size={18}
                    className="spin"
                  />
                  Generating PDF...
                </>

              ) : (

                <>
                  <Download size={18} />
                  Download PDF Report
                </>

              )}

            </button>

          </div>

        </motion.section>

      )}

    </motion.div>

  )
}
