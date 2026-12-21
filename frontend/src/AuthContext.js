import { createContext, useContext } from 'react'

export const AuthContext = createContext({
  role: null
})

export function useAuth() {
  return useContext(AuthContext)
}
