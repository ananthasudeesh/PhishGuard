import {
  ShieldCheck,
  Activity,
  ChevronRight
} from 'lucide-react'

import AdminSidebar from './AdminSidebar'
import './AdminDashboard.css'

export default function AdminDashboard({
  activePage = 'Dashboard',
  onNavigate,
  onLogout,
  children
}) {
  return (
    <div className="pg-admin-shell">
      <AdminSidebar
        activePage={activePage}
        onNavigate={onNavigate}
        onLogout={onLogout}
      />

      <main className="pg-admin-main">
        <header className="pg-admin-header">
          <div className="pg-admin-breadcrumb">
            <Activity size={18} />
            <span>Security Operations</span>
            <ChevronRight size={16} />
            <strong>
              {activePage === 'Dashboard'
                ? 'Overview'
                : activePage}
            </strong>
          </div>

          <div className="pg-admin-session">
            <ShieldCheck size={17} />
            Administrator Session
          </div>
        </header>

        <div className="pg-admin-content">
          {children}
        </div>

        <footer className="pg-admin-footer">
          PhishGuard • Restricted SOC Workspace
        </footer>
      </main>
    </div>
  )
}
