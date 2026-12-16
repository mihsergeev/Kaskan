import { fileURLToPath } from 'node:url'
import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import { buildId } from './scripts/build-id.ts'

// номер сборки интерфейса (scripts/build-id.ts): вшивается в код и кладется в dist/version.json.
// Открытая вкладка сравнивает свой номер с version.json и узнает, что панель обновилась.
const BUILD = buildId(fileURLToPath(new URL('.', import.meta.url)))

function versionFile(): Plugin {
  return {
    name: 'kaskan-version-file',
    apply: 'build',
    generateBundle() {
      this.emitFile({ type: 'asset', fileName: 'version.json', source: `${JSON.stringify({ build: BUILD })}\n` })
    },
  }
}

export default defineConfig({
  plugins: [react(), versionFile()],
  define: {
    __KASKAN_BUILD__: JSON.stringify(BUILD),
  },
  build: {
    // карты исходников в рабочем образе не нужны: это лишняя карта кода наружу
    sourcemap: false,
  },
  server: {
    proxy: {
      '/api': { target: 'http://localhost:8000', changeOrigin: true },
    },
  },
})
