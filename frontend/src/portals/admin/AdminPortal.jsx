import { useState } from 'react'
import { useAuth } from '../../AuthContext'

import { URLAnalyzer } from '../../App'
import EmailAnalyzer from '../../EmailAnalyzer'
import QRAnalyzer from '../../QRAnalyzer'
import FileAnalyzer from '../../FileAnalyzer'
import SocialAnalyzer from '../../SocialAnalyzer'

import SOCAnalytics from '../../SOCAnalytics'
import SOCCases from '../../SOCCases'
import AdminUsers from '../../AdminUsers'

import AdminDashboard from './AdminDashboard'
import AdminOverview from './AdminOverview'

const pages = {
  'URL Analyzer': URLAnalyzer,
  'Email Analyzer': EmailAnalyzer,
  'QR Code Analyzer': QRAnalyzer,
  'File Analyzer': FileAnalyzer,
  'Social Media Analyzer': SocialAnalyzer,
  'SOC Analytics': SOCAnalytics,
  'SOC Case Management': SOCCases,
  'User Management': AdminUsers
}

export default function AdminPortal({ onLogout }) {
  const { role } = useAuth()

  const [activePage, setActivePage] =
    useState('Dashboard')

  function navigate(page) {
    if (
      page === 'Dashboard' ||
      Object.hasOwn(pages, page)
    ) {
      setActivePage(page)
    }
  }

  if (role !== 'admin') {
    return (
      <section role="alert">
        <h1>Access Denied</h1>
        <p>Administrator authorization required.</p>

        <button type="button" onClick={onLogout}>
          Sign Out
        </button>
      </section>
    )
  }

  const Page = Object.hasOwn(pages, activePage)
    ? pages[activePage]
    : null

  return (
    <AdminDashboard
      activePage={activePage}
      onNavigate={navigate}
      onLogout={onLogout}
    >
      {activePage === 'Dashboard' ? (
        <AdminOverview onNavigate={navigate} />
      ) : Page ? (
        <Page key={activePage} />
      ) : null}
    </AdminDashboard>
  )
}
