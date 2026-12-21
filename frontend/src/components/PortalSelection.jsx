import {
  ShieldCheck,
  UserRound,
  ChevronRight
} from 'lucide-react'

import './AnalystLogin.css'
import './UserAuth.css'

export default function PortalSelection({
  onAdmin,
  onUser
}) {
  return (
    <main className="analyst-login">
      <div className="login-card">

        <div className="login-brand">
          <ShieldCheck size={56} />
          <h1>PhishGuard</h1>
          <span>
            MULTI-CHANNEL THREAT INTELLIGENCE
          </span>
        </div>

        <div className="login-divider" />

        <h2>Secure Access Portal</h2>

        <p>Select your authentication method.</p>

        <button
          type="button"
          className="auth-portal-button"
          onClick={onUser}
        >
          <UserRound size={28} />

          <div>
            <strong>User Portal</strong>
            <small>
              Email and password authentication
            </small>
          </div>

          <ChevronRight size={18} />
        </button>

        <button
          type="button"
          className="auth-portal-button auth-portal-admin"
          onClick={onAdmin}
        >
          <ShieldCheck size={28} />

          <div>
            <strong>Administrator Portal</strong>
            <small>Restricted SOC workspace</small>
          </div>

          <ChevronRight size={18} />
        </button>

        <div className="login-footer">
          <ShieldCheck size={16} />
          Secure access and threat analysis
        </div>

      </div>
    </main>
  )
}
