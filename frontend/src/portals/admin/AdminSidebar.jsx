import {
  ShieldCheck,
  LayoutDashboard,
  BarChart3,
  FolderOpen,
  Users,
  Link,
  Mail,
  QrCode,
  FileSearch,
  Globe,
  LogOut
} from 'lucide-react'

const groups = [
  {
    label: 'SECURITY OPERATIONS',
    items: [
      ['Dashboard', LayoutDashboard],
      ['SOC Analytics', BarChart3],
      ['SOC Case Management', FolderOpen],
      ['User Management', Users]
    ]
  },
  {
    label: 'INVESTIGATION TOOLS',
    items: [
      ['URL Analyzer', Link],
      ['Email Analyzer', Mail],
      ['QR Code Analyzer', QrCode],
      ['File Analyzer', FileSearch],
      ['Social Media Analyzer', Globe]
    ]
  }
]

export default function AdminSidebar({
  activePage,
  onNavigate,
  onLogout
}) {
  return (
    <aside className="pg-admin-sidebar">
      <div className="pg-admin-brand">
        <ShieldCheck size={34} />
        <div>
          <strong>PhishGuard</strong>
          <small>SOC COMMAND CENTER</small>
        </div>
      </div>

      <nav aria-label="Administrator navigation">
        {groups.map(group => (
          <section key={group.label}>
            <div className="pg-admin-nav-label">
              {group.label}
            </div>

            {group.items.map(([name, Icon]) => (
              <button
                type="button"
                key={name}
                className={
                  activePage === name ? 'active' : ''
                }
                aria-current={
                  activePage === name ? 'page' : undefined
                }
                onClick={() => onNavigate(name)}
              >
                <Icon size={18} />
                <span>
                  {name === 'Dashboard' ? 'Overview' : name}
                </span>
              </button>
            ))}
          </section>
        ))}
      </nav>

      <div className="pg-admin-sidebar-footer">
        <div className="pg-admin-restricted">
          <ShieldCheck size={16} />
          Restricted Workspace
        </div>

        <button
          type="button"
          className="pg-admin-logout"
          onClick={onLogout}
        >
          <LogOut size={18} />
          Sign Out
        </button>
      </div>
    </aside>
  )
}
