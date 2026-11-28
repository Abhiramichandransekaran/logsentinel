import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// In dev, the Go API runs on :8080 and Vite proxies /v1 to it.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { '/v1': 'http://127.0.0.1:8080', '/healthz': 'http://127.0.0.1:8080' } },
  build: {
    outDir: 'dist',
    sourcemap: false,
    // Never inline fonts as data: URIs; the server's CSP only allows same-origin files.
    assetsInlineLimit: (file: string) => (/\.(woff2?|ttf|otf)$/.test(file) ? false : undefined),
  },
})
