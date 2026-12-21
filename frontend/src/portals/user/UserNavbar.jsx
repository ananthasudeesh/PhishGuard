import {
  ShieldCheck,
  LayoutDashboard,
  UserRound,
  LogOut
} from 'lucide-react'

export default function UserNavbar({
  activePage = 'Dashboard',
  onNavigate,
  onLogout
}) {
  return (
    <header className="pg-user-navbar">
      <button
        type="button"
        className="pg-user-brand"
        onClick={() => onNavigate('Dashboard')}
      >
        <ShieldCheck size={34} />

        <div>
          <strong>PhishGuard</strong>
          <small>THREAT INVESTIGATION HUB</small>
        </div>
      </button>

      <nav className="pg-user-nav">
        <button
          type="button"
          className={
            activePage === 'Dashboard' ? 'active' : ''
          }
          onClick={() => onNavigate('Dashboard')}
        >
          <LayoutDashboard size={17} />
          Home
        </button>

        <button
          type="button"
          className={
            activePage === 'Profile' ? 'active' : ''
          }
          onClick={() => onNavigate('Profile')}
        >
          <UserRound size={17} />
          My Account
        </button>
      </nav>

      <button
        type="button"
        className="pg-user-logout"
        onClick={onLogout}
      >
        <LogOut size={17} />
        Sign Out
      </button>
    </header>
  )
}
