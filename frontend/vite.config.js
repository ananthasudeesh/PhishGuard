import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import {
  securityHeaders,
  productionSecurityHeaders
} from './security-headers.js'

export default defineConfig({
  plugins: [react()],

  server: {
    headers: securityHeaders,
  },

  preview: {
    headers: productionSecurityHeaders,
  },
})
