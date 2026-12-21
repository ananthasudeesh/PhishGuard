import ForgotPassword from './components/ForgotPassword'
import ResetPassword from './components/ResetPassword'
import { useEffect, useState } from 'react'

import AdminPortal from './portals/admin/AdminPortal'
import UserPortal from './portals/user/UserPortal'

import AnalystLogin from './components/AnalystLogin'
import UserLogin from './components/UserLogin'
import UserRegistration from './components/UserRegistration'
import VerifyEmail from './components/VerifyEmail'
import PortalSelection from './components/PortalSelection'

import { AuthContext } from './AuthContext'

import {
  clearAccessToken,
  logoutUser
} from './apiClient'

import './AuthGateway.css'
import './components/UserAuth.css'

const recoveryRoute =
  window.location.pathname === '/reset-password'

let initialRecoveryToken = recoveryRoute
  ? new URLSearchParams(
      window.location.hash.slice(1)
    ).get('token') || ''
  : ''

if (recoveryRoute) {
  window.history.replaceState(null, '', '/')
}

const verificationRoute =
  window.location.pathname === '/verify-email'

const initialVerificationToken = verificationRoute
  ? new URLSearchParams(
      window.location.hash.slice(1)
    ).get('token') || ''
  : ''

if (verificationRoute) {
  window.history.replaceState(null, '', '/')
}

export default function AuthGateway() {
  const [role, setRole] = useState(null)

  const [recoveryToken, setRecoveryToken] =
    useState(initialRecoveryToken)

  useEffect(() => {
    initialRecoveryToken = ''
  }, [])


  const [screen, setScreen] = useState(
    recoveryRoute ? 'reset' :
    verificationRoute ? 'verify' : 'portal'
  )

  const [verificationToken, setVerificationToken] =
    useState(initialVerificationToken)

  const [logoutWarning, setLogoutWarning] = useState('')

  function navigate(nextScreen) {
    clearAccessToken()
    setVerificationToken('')
    setRole(null)
    setScreen(nextScreen)
  }

  function handleLogin(authenticatedRole) {
    if (
      authenticatedRole !== 'admin' &&
      authenticatedRole !== 'user'
    ) {
      clearAccessToken()
      return
    }

    setVerificationToken('')
    setLogoutWarning('')
    setRole(authenticatedRole)
  }

  async function logout() {
    const previousRole = role

    setRole(null)
    setVerificationToken('')
    setScreen('portal')
    setLogoutWarning('')

    if (previousRole === 'admin') {
      clearAccessToken()
      return
    }

    try {
      await logoutUser()

    } catch {
      setLogoutWarning(
        'Signed out locally. Server session revocation could not be confirmed.'
      )
    }
  }

  useEffect(() => {
    function handleUnauthorized() {
      clearAccessToken()
      setRole(null)
      setVerificationToken('')
      setScreen(current =>
        current === 'admin' || current === 'user'
          ? current
          : 'portal'
      )
    }

    window.addEventListener(
      'phishguard:unauthorized',
      handleUnauthorized
    )

    return () => {
      window.removeEventListener(
        'phishguard:unauthorized',
        handleUnauthorized
      )
    }
  }, [])

  if (!role) {
    let content

    switch (screen) {
      case 'admin':
        content = (
          <AnalystLogin
            onLogin={() => handleLogin('admin')}
            onBack={() => navigate('portal')}
          />
        )
        break

      case 'user':
        content = (
          <UserLogin
          onForgotPassword={() => navigate('forgot')}
            onLogin={() => handleLogin('user')}
            onRegister={() => navigate('register')}
            onBack={() => navigate('portal')}
          />
        )
        break

      case 'register':
        content = (
          <UserRegistration
            onBack={() => navigate('user')}
          />
        )
        break

      
      case 'forgot':
        return (
          <ForgotPassword
            onBack={() => navigate('user')}
          />
        )

      case 'reset':
        return (
          <ResetPassword
            token={recoveryToken}
            onBack={() => {
              setRecoveryToken('')
              navigate('user')
            }}
          />
        )

      case 'verify':
        content = (
          <VerifyEmail
            token={verificationToken}
            onBack={() => navigate('user')}
          />
        )
        break

      default:
        content = (
          <PortalSelection
            onAdmin={() => navigate('admin')}
            onUser={() => navigate('user')}
          />
        )
    }

    return (
      <>
        {logoutWarning && (
          <div
            className="session-warning"
            role="alert"
          >
            {logoutWarning}
          </div>
        )}

        {content}
      </>
    )
  }

  if (role === 'user') {
    return (
      <AuthContext.Provider value={{ role }}>
        <UserPortal onLogout={logout} />
      </AuthContext.Provider>
    )
  }

  if (role === 'admin') {
    return (
      <AuthContext.Provider value={{ role }}>
        <AdminPortal onLogout={logout} />
      </AuthContext.Provider>
    )
  }

  return (
    <section role="alert">
      <h1>Access Denied</h1>
      <button type="button" onClick={logout}>
        Return to Sign In
      </button>
    </section>
  )
}
