import {
  Link,
  Mail,
  QrCode,
  FileSearch,
  Globe,
  ShieldCheck,
  ArrowUpRight
} from 'lucide-react'

import UserNavbar from './UserNavbar'
import './UserDashboard.css'

const tools = [
  {
    name: 'URL Analyzer',
    description: 'Investigate suspicious website links.',
    icon: Link
  },
  {
    name: 'Email Analyzer',
    description: 'Identify phishing indicators in emails.',
    icon: Mail
  },
  {
    name: 'QR Code Analyzer',
    description: 'Inspect potentially unsafe QR codes.',
    icon: QrCode
  },
  {
    name: 'File Analyzer',
    description: 'Inspect suspicious file indicators.',
    icon: FileSearch
  },
  {
    name: 'Social Media Analyzer',
    description: 'Investigate suspicious social content.',
    icon: Globe
  }
]

export default function UserDashboard({
  activePage = 'Dashboard',
  onNavigate,
  onLogout,
  children
}) {
  return (
    <div className="pg-user-shell">
      <UserNavbar
        activePage={activePage}
        onNavigate={onNavigate}
        onLogout={onLogout}
      />

      <main className="pg-user-main">
        {activePage === 'Dashboard' ? (
          <>
            <section className="pg-user-hero">

              <div
                className="pg-user-globe"
                aria-hidden="true"
              >
                <div className="pg-globe-ring ring-one" />
                <div className="pg-globe-ring ring-two" />
                <div className="pg-globe-ring ring-three" />
                <ShieldCheck size={80} />
              </div>

              <div className="pg-user-eyebrow">
                DIGITAL THREAT INVESTIGATION
              </div>

              <h1>
                Investigate. Detect.
                <span> Stay Secure.</span>
              </h1>

              <p>
                A unified workspace for investigating
                suspicious links, emails, QR codes,
                files and social media content.
              </p>

              <button
                type="button"
                className="pg-user-primary"
                onClick={() => onNavigate('URL Analyzer')}
              >
                Start Investigation
                <ArrowUpRight size={18} />
              </button>

            </section>

            <section className="pg-user-tools">
              <h2>Investigation Tools</h2>

              <div className="pg-user-tool-grid">
                {tools.map(({ name, description, icon: Icon }) => (
                  <button
                    type="button"
                    key={name}
                    className="pg-user-tool-card"
                    onClick={() => onNavigate(name)}
                  >
                    <Icon size={30} />
                    <h3>{name}</h3>
                    <p>{description}</p>
                    <span>Start Analysis →</span>
                  </button>
                ))}
              </div>
            </section>
          </>
        ) : (
          <section className="pg-user-workspace">
            {children}
          </section>
        )}
      </main>

      <footer className="pg-user-footer">
        PhishGuard • Responsible Cybersecurity Investigation
      </footer>
    </div>
  )
}
