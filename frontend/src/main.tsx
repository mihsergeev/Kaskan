import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
// шрифты лежат в сборке: внешние шрифты строгий CSP не пустит
import '@fontsource/ibm-plex-sans/latin-400.css'
import '@fontsource/ibm-plex-sans/cyrillic-400.css'
import '@fontsource/ibm-plex-sans/latin-500.css'
import '@fontsource/ibm-plex-sans/cyrillic-500.css'
import '@fontsource/ibm-plex-sans/latin-600.css'
import '@fontsource/ibm-plex-sans/cyrillic-600.css'
import '@fontsource/ibm-plex-sans/latin-700.css'
import '@fontsource/ibm-plex-sans/cyrillic-700.css'
import '@fontsource/ibm-plex-mono/latin-400.css'
import '@fontsource/ibm-plex-mono/cyrillic-400.css'
import '@fontsource/ibm-plex-mono/latin-500.css'
import '@fontsource/ibm-plex-mono/cyrillic-500.css'
import './index.css'
import App from './App.tsx'
import { startBuildWatch } from './buildWatch'
import { installFrontErrors } from './frontErrors'
import { I18nProvider, loadEnglish, savedLang } from './i18n'
import { applyPageWidth, savedPageWidth } from './pageWidth'

// Тему ставим до первого рендера, чтобы не мигало. По умолчанию темная;
// светлая - только если ее выбрали кнопкой (запоминается в браузере).
let saved: string | null = null
try {
  saved = localStorage.getItem('kaskan_theme')
} catch {
  saved = null
}
const theme = saved === 'light' ? 'light' : 'dark'
document.documentElement.setAttribute('data-theme', theme)
// ширина страницы - тоже до рендера, чтобы раскладка не прыгала
applyPageWidth(savedPageWidth())

installFrontErrors()
startBuildWatch()

const root = createRoot(document.getElementById('root')!)
const render = () => root.render(
  <StrictMode>
    <I18nProvider>
      <App />
    </I18nProvider>
  </StrictMode>,
)
// английский словарь - своим чанком: при английском языке ждем его, чтобы не мигал русский текст
if (savedLang() === 'en') void loadEnglish().then(render)
else render()
