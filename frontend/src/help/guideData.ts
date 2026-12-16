// Загрузка справки: markdown на языке интерфейса отдельным чанком, разбор один раз.
// Общая для страницы справки и боковой панели.
import { useEffect, useState } from 'react'
import type { Lang } from '../i18n'
import type { IconName, Tone } from '../icons'
import { parseGuide, type Guide } from './markdown'

const cache: Partial<Record<Lang, Promise<Guide>>> = {}

export function loadGuide(lang: Lang): Promise<Guide> {
  cache[lang] ??= (lang === 'en' ? import('./guide.en.md?raw') : import('./guide.ru.md?raw'))
    .then((m) => parseGuide(m.default))
    .catch((err) => {
      delete cache[lang]
      throw err
    })
  return cache[lang]
}

/** Справка на текущем языке: null - грузится, 'error' - не загрузилась. */
export function useGuide(lang: Lang): Guide | null | 'error' {
  const [state, setState] = useState<{ lang: Lang; data: Guide | 'error' } | null>(null)
  useEffect(() => {
    let current = true
    loadGuide(lang).then((data) => { if (current) setState({ lang, data }) })
      .catch(() => { if (current) setState({ lang, data: 'error' }) })
    return () => { current = false }
  }, [lang])
  return state && state.lang === lang ? state.data : null
}

/** Пиктограмма и цвет раздела справки; id - из guide.*.md. */
export const SECTION_LOOK: Record<string, { icon: IconName; tone: Tone }> = {
  start: { icon: 'rocket', tone: 'info' },
  overview: { icon: 'gauge', tone: 'ok' },
  assets: { icon: 'server', tone: 'info' },
  findings: { icon: 'flag', tone: 'high' },
  vulns: { icon: 'bug', tone: 'danger' },
  scans: { icon: 'radar', tone: 'info' },
  events: { icon: 'bell', tone: 'medium' },
  reports: { icon: 'report', tone: 'ok' },
  settings: { icon: 'users', tone: 'violet' },
  security: { icon: 'shieldCheck', tone: 'ok' },
  requirements: { icon: 'cpu', tone: 'neutral' },
}

export const DEFAULT_LOOK: { icon: IconName; tone: Tone } = { icon: 'book', tone: 'neutral' }

/** Блоки центра справки: статьи по id (названия берутся из самой справки). */
export const HOME_QUICK = ['add-asset', 'connect-server', 'first-check', 'tasks']
export const HOME_NEW = ['waiting', 'exposure', 'agent-and-external', 'ai-brief', 'agent-update']
export const HOME_ADMIN = ['requirements', 'network', 'verify-installer', 'roles', 'settings-panel']
/** «Часто ищут» под поиском: подзаголовки и статьи. */
export const HOME_POPULAR = ['connect-server', 'priorities', 'close-port', 'show', 'agent-silent']
