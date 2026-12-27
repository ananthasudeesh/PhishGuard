import { API_BASE as PHISHGUARD_API_BASE } from './apiClient'
import { authenticatedFetch } from './apiClient'
import ThreatClassification from './components/ThreatClassification'
import SaveCaseButton from './components/SaveCaseButton'

import { useState } from 'react'
import { motion } from 'motion/react'
import {
  FileSearch,
  UploadCloud,
  ShieldCheck,
  AlertTriangle,
  LoaderCircle,
  CheckCircle2,
  Download,
  Fingerprint,
  Activity,
  HardDrive,
  FileType,
  Target,
} from 'lucide-react'

const API = PHISHGUARD_API_BASE
const MAX_SIZE = 25 * 1024 * 1024

export default function FileAnalyzer() {

  const [file, setFile] = useState(null)
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [downloading, setDownloading] = useState(false)
  const [error, setError] = useState('')

  // FILE VALIDATION

  function selectFile(event) {

    const selected = event.target.files?.[0]

    setFile(null)
    setResult(null)
    setError('')

    if (!selected) return

    if (selected.size === 0) {
      setError('The selected file is empty.')
      event.target.value = ''
      return
    }

    if (selected.size > MAX_SIZE) {
      setError('Maximum file size is 25 MiB.')
      event.target.value = ''
      return
    }

    setFile(selected)
  }

  // FILE ANALYSIS

  async function analyzeFile(event) {

    event.preventDefault()

    if (!file || loading || downloading) return

    setLoading(true)
    setResult(null)
    setError('')

    try {

      const formData = new FormData()
      formData.append('file', file)

      const response = await authenticatedFetch(
        `${API}/api/analyze/file`,
        {
          method: 'POST',
          body: formData,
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

      setError(err.message || 'File analysis failed.')

    } finally {

      setLoading(false)

    }
  }

  // PDF REPORT DOWNLOAD

  async function downloadReport() {

    if (!file || !result || loading || downloading) return

    setDownloading(true)
    setError('')

    try {

      const formData = new FormData()
      formData.append('file', file)

      const response = await authenticatedFetch(
        `${API}/api/report/file`,
        {
          method: 'POST',
          body: formData,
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
      link.download = 'PhishGuard_File_Report.pdf'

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
  const hashes = metadata.hashes || {}
  const signals = result?.signals || []
  const recommendations = result?.recommendations || []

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
            <FileSearch size={30} />
          </div>

          <div>

            <h1>
              File <em>Analyzer</em>
            </h1>

            <p>
              Investigate suspicious files through
              static analysis and file fingerprinting.
            </p>

          </div>

        </div>

        <div className="hero-chips">

          <span>
            <Fingerprint size={15} /> Hash Analysis
          </span>

          <span>
            <FileType size={15} /> MIME Detection
          </span>

          <span>
            <Activity size={15} /> Entropy Analysis
          </span>

          <span>
            <ShieldCheck size={15} /> Static Inspection
          </span>

        </div>

      </div>

      {/* UPLOAD SECTION */}

      <form
        className="scan-panel glass-panel"
        onSubmit={analyzeFile}
      >

        <label htmlFor="analysis-file">
          Upload File for Investigation
        </label>

        <div className="email-upload-zone">

          <UploadCloud size={38} />

          <input
            id="analysis-file"
            type="file"
            onChange={selectFile}
            disabled={loading || downloading}
          />

          <p>
            {file
              ? file.name
              : 'Choose a file for investigation'}
          </p>

          <small>Maximum file size: 25 MiB</small>

        </div>

        <button
          className="scan-button"
          type="submit"
          disabled={!file || loading || downloading}
        >

          {loading ? (

            <>
              <LoaderCircle
                size={20}
                className="spin"
              />
              Investigating File...
            </>

          ) : (

            <>
              <FileSearch size={20} />
              Analyze File
            </>

          )}

        </button>

        <p className="scan-note">
          Static analysis only. Files are not executed.
          External threat intelligence is disabled.
        </p>

      </form>

      {/* ERROR MESSAGE */}

      {error && (

        <div className="error-panel" role="alert">

          <AlertTriangle size={20} />
          {error}

        </div>

      )}

      {/* INVESTIGATION RESULTS */}

      {result && (

        <motion.section
          className="report-panel glass-panel"
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
        >

          <div className="report-heading">

            <div>

              <span className="section-kicker">
                FILE INVESTIGATION REPORT
              </span>

              <h2>Analysis Results</h2>

              <p className="report-target">
                File: {metadata.filename || file?.name}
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

              <Activity size={25} />
              <span>Entropy</span>
              <strong>{metadata.entropy ?? 'N/A'}</strong>
              <small>Bits per byte</small>

            </div>

          </div>

          {/* FILE INFORMATION */}

          <div className="report-details">

            <div className="detail-card">

              <h3>
                <HardDrive size={21} />
                File Information
              </h3>

              <p>
                <strong>Filename: </strong>
                {metadata.filename || file?.name}
              </p>

              <p>
                <strong>Size: </strong>
                {metadata.size || 'Unknown'}
              </p>

              <p>
                <strong>Extension: </strong>
                {metadata.extension || 'None'}
              </p>

              <p>
                <strong>MIME Type: </strong>
                {metadata.mime || 'Unknown'}
              </p>

              <p>
                <strong>Indicators: </strong>
                {signals.length}
              </p>

            </div>

            {/* DETECTION SIGNALS */}

            <div className="detail-card">

              <h3>
                <AlertTriangle size={21} />
                Detected Signals
              </h3>

              {signals.length > 0 ? (

                <ul>

                  {signals.map((signal, index) => (

                    <li key={signal.id || index}>

                      <strong>{signal.title}</strong>

                      <p>
                        Severity: {signal.severity}
                      </p>

                      <p>{signal.description}</p>

                      {signal.evidence && (

                        <small
                          style={{
                            overflowWrap: 'anywhere'
                          }}
                        >
                          Evidence: {
                            typeof signal.evidence === 'string'
                              ? signal.evidence
                              : JSON.stringify(signal.evidence)
                          }
                        </small>

                      )}

                    </li>

                  ))}

                </ul>

              ) : (

                <p>No signals returned.</p>

              )}

            </div>

          </div>

          {/* FILE FINGERPRINTS */}

          <div className="detail-card">

            <h3>
              <Fingerprint size={21} />
              File Fingerprints
            </h3>

            {Object.entries(hashes).map(
              ([algorithm, value]) => (

                <div
                  key={algorithm}
                  style={{
                    marginBottom: '16px',
                    overflowWrap: 'anywhere',
                  }}
                >

                  <strong>
                    {algorithm.toUpperCase()}
                  </strong>

                  <p
                    style={{
                      fontFamily: 'monospace',
                      overflowWrap: 'anywhere',
                      marginTop: '6px',
                    }}
                  >
                    {String(value)}
                  </p>

                </div>

              )
            )}

          </div>

          {/* SUMMARY */}

          <div className="detail-card">

            <h3>Investigation Summary</h3>

            <p>{result.summary}</p>

          </div>

          {/* RECOMMENDATIONS */}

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
            A low risk score does not guarantee file safety.
            High entropy alone does not prove malware.
            Always review the investigation evidence.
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
              disabled={loading || downloading}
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
