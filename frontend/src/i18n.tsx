import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react'

export type Lang = 'ru' | 'en'

// Английский словарь (src/i18n.en.ts, ~200 КБ) - отдельный чанк: русскому интерфейсу он не нужен.
// Если язык английский, main.tsx загружает его до первой отрисовки, при переключении - перед сменой.
let EN: Record<string, string> | null = null
let loading: Promise<Record<string, string> | null> | null = null

// eslint-disable-next-line react-refresh/only-export-components
export function loadEnglish(): Promise<Record<string, string> | null> {
  if (EN) return Promise.resolve(EN)
  loading ??= import('./i18n.en').then((m) => {
    EN = m.default
    return EN
  }).catch(() => {
    // нет связи: остаемся на русском, следующее переключение попробует снова
    loading = null
    return null
  })
  return loading
}

type Ctx = {
  lang: Lang
  setLang: (l: Lang) => void
  t: (s: string, params?: Record<string, string | number>) => string
}

const I18nContext = createContext<Ctx>({ lang: 'ru', setLang: () => {}, t: (s) => s })

function fill(s: string, params?: Record<string, string | number>): string {
  // подпись из справочника по коду, которого интерфейс не знает (API новее вкладки): пусто, а не сбой
  if (typeof s !== 'string') return ''
  if (!params) return s
  return s.replace(/\{(\w+)\}/g, (_, k) => (k in params ? String(params[k]) : `{${k}}`))
}

// eslint-disable-next-line react-refresh/only-export-components
export function savedLang(): Lang {
  try {
    const v = localStorage.getItem('kaskan_lang')
    if (v === 'ru' || v === 'en') return v
  } catch {
    // хранилище недоступно - берем язык браузера
  }
  return navigator.language.toLowerCase().startsWith('ru') ? 'ru' : 'en'
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(savedLang)
  const [dict, setDict] = useState<Record<string, string> | null>(EN)
  const setLang = useCallback((l: Lang) => {
    try {
      localStorage.setItem('kaskan_lang', l)
    } catch {
      // не запомнится, но переключится
    }
    if (l !== 'en') {
      setLangState(l)
      return
    }
    void loadEnglish().then((d) => {
      if (d) setDict(d)
      setLangState('en')
    })
  }, [])
  useEffect(() => {
    document.documentElement.lang = lang
    // английский выбран, а словарь еще не пришел (сбой загрузки до отрисовки): догружаем
    if (lang === 'en' && !dict) void loadEnglish().then((d) => { if (d) setDict(d) })
  }, [lang, dict])
  const t = useCallback(
    (s: string, params?: Record<string, string | number>) => fill(lang === 'en' ? dict?.[s] ?? s : s, params),
    [lang, dict],
  )
  return <I18nContext.Provider value={{ lang, setLang, t }}>{children}</I18nContext.Provider>
}

// eslint-disable-next-line react-refresh/only-export-components
export const useI18n = () => useContext(I18nContext)
