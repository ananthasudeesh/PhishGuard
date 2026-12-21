import { useState } from 'react'

import { URLAnalyzer } from '../../App'
import EmailAnalyzer from '../../EmailAnalyzer'
import QRAnalyzer from '../../QRAnalyzer'
import FileAnalyzer from '../../FileAnalyzer'
import SocialAnalyzer from '../../SocialAnalyzer'

import UserDashboard from './UserDashboard'
import UserProfile from './UserProfile'

const analyzers = {
  'URL Analyzer': URLAnalyzer,
  'Email Analyzer': EmailAnalyzer,
  'QR Code Analyzer': QRAnalyzer,
  'File Analyzer': FileAnalyzer,
  'Social Media Analyzer': SocialAnalyzer
}

export default function UserPortal({ onLogout }) {
  const [activePage, setActivePage] =
    useState('Dashboard')

  function navigate(page) {
    if (
      page === 'Dashboard' ||
      page === 'Profile' ||
      Object.hasOwn(analyzers, page)
    ) {
      setActivePage(page)
    }
  }

  const Analyzer = Object.hasOwn(analyzers, activePage)
    ? analyzers[activePage]
    : null

  return (
    <UserDashboard
      activePage={activePage}
      onNavigate={navigate}
      onLogout={onLogout}
    >
      {Analyzer && (
        <>
          <button
            type="button"
            className="pg-user-back"
            onClick={() => navigate('Dashboard')}
          >
            ← Back to Investigation Hub
          </button>

          <Analyzer key={activePage} />
        </>
      )}

      {activePage === 'Profile' && (
        <UserProfile onLogout={onLogout} />
      )}
    </UserDashboard>
  )
}
