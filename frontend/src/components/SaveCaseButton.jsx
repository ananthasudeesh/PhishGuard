import { API_BASE as PHISHGUARD_API_BASE } from '../apiClient'
import { useAuth } from '../AuthContext'
import { authenticatedFetch } from '../apiClient'
import './SaveCaseButton.css'
import { useState } from 'react'
import {
  FolderPlus,
  CheckCircle2,
  Loader2,
  AlertCircle
} from 'lucide-react'

const API_BASE = (
  import.meta.env.VITE_API_BASE_URL ||
  PHISHGUARD_API_BASE
).replace(/\/+$/, '')

export default function SaveCaseButton({ result }) {
  const { role } = useAuth()

  if (role !== 'admin') return null

  return <AdminSaveCaseButton result={result} />
}

function AdminSaveCaseButton({ result }) {
  const token = result?.investigation_token

  if (!token) return null

  return (
    <SaveCaseAction
      key={token}
      token={token}
    />
  )
}

function SaveCaseAction({ token }) {
  const [saving, setSaving] = useState(false)
  const [savedCase, setSavedCase] = useState(null)
  const [error, setError] = useState('')

  async function saveCase() {
    if (saving || savedCase) return

    setSaving(true)
    setError('')

    try {
      const response = await authenticatedFetch(
        `${API_BASE}/api/cases`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            investigation_token: token
          })
        }
      )

      const data = await response.json()

      if (!response.ok) {
        throw new Error(
          typeof data.detail === 'string'
            ? data.detail
            : 'Unable to save investigation.'
        )
      }

      setSavedCase(data)

    } catch (err) {
      setError(
        err.message || 'Case creation failed.'
      )

    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="save-case-container">

      <button
        type="button"
        className={`save-case-button ${
          savedCase ? 'case-saved' : ''
        }`}
        onClick={saveCase}
        disabled={saving || Boolean(savedCase)}
      >
        {saving ? (
          <Loader2
            size={18}
            className="case-spinner"
          />
        ) : savedCase ? (
          <CheckCircle2 size={18} />
        ) : (
          <FolderPlus size={18} />
        )}

        {saving
          ? 'Saving Investigation...'
          : savedCase
            ? 'SOC Case Saved'
            : 'Save as SOC Case'}
      </button>

      {savedCase && (
        <div
          className="case-success-message"
          role="status"
        >
          <strong>{savedCase.case_id}</strong>

          <span>
            Priority: {savedCase.priority}
            {' | '}
            Severity: {savedCase.severity}
          </span>
        </div>
      )}

      {error && (
        <div
          className="case-error-message"
          role="alert"
        >
          <AlertCircle size={16} />
          <span>{error}</span>
        </div>
      )}

      {!savedCase && (
        <small className="case-privacy-note">
          Saves sanitized investigation metadata
          to the local case database.
          Investigation tokens expire after 15 minutes.
        </small>
      )}

    </div>
  )
}
