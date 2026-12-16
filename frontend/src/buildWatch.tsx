import { useSyncExternalStore } from 'react'
import { BUILD, isStale, parseBuild, shouldAutoReload } from './buildInfo'
import { useI18n } from './i18n'

// Вкладка узнает, что панель обновилась: спрашивает маленький /version.json (его кладет сборка,
// nginx отдает его с no-cache) раз в 5 минут, при возврате во вкладку и при ошибке интерфейса, и
// сравнивает со своим номером. Отдельный файл, а не разбор index.html: формат свой и не зависит
// от того, как Vite называет скрипты; не заголовок API: у бэкенда своя сборка, а важна сборка
// интерфейса, которую вкладка уже не получит без перезагрузки.

export type BuildState = { latest: string | null; stale: boolean }

const POLL_MS = 5 * 60_000
const MIN_GAP_MS = 30_000
const TIMEOUT_MS = 5_000
const RELOADED_KEY = 'kaskan_reloaded_for'

let state: BuildState = { latest: null, stale: false }
const listeners = new Set<() => void>()
let inflight: Promise<BuildState> | null = null
let lastAt = 0

function set(next: BuildState) {
  if (next.latest === state.latest && next.stale === state.stale) return
  state = next
  for (const fn of listeners) fn()
}

export function buildState(): BuildState {
  return state
}

/** Спросить сервер, какая сборка интерфейса сейчас. Без force - не чаще раза в MIN_GAP_MS.
 *  Никогда не бросает: нет связи - остаемся при прежнем знании. */
export function checkBuild(force = false): Promise<BuildState> {
  if (!BUILD) return Promise.resolve(state)
  if (inflight) return inflight
  if (!force && Date.now() - lastAt < MIN_GAP_MS) return Promise.resolve(state)
  lastAt = Date.now()
  inflight = (async () => {
    const ctl = new AbortController()
    const timer = window.setTimeout(() => ctl.abort(), TIMEOUT_MS)
    try {
      const res = await fetch('/version.json', { cache: 'no-store', credentials: 'same-origin', signal: ctl.signal })
      const latest = res.ok ? parseBuild(await res.json().catch(() => null)) : null
      if (latest) set({ latest, stale: isStale(BUILD, latest) })
    } catch {
      // нет связи или таймаут: спросим в следующий раз
    } finally {
      window.clearTimeout(timer)
      inflight = null
    }
    return state
  })()
  return inflight
}

function readReloaded(): string | null {
  try {
    return sessionStorage.getItem(RELOADED_KEY)
  } catch {
    return null
  }
}

/** Переход между разделами у устаревшей вкладки: перезагрузить страницу (адрес уже новый, откроется
 *  нужный раздел), если нет открытого окна. true - перезагрузка началась. */
export function reloadIfStale(): boolean {
  const dialogOpen = !!document.querySelector('[aria-modal="true"]')
  if (!shouldAutoReload({ ...state, dialogOpen, reloadedFor: readReloaded() })) return false
  try {
    sessionStorage.setItem(RELOADED_KEY, state.latest ?? '')
  } catch {
    // без хранилища: без защиты от повтора не перезагружаем, остается плашка
    return false
  }
  window.location.reload()
  return true
}

/** Опрос: при запуске, по таймеру и при возврате во вкладку. */
export function startBuildWatch() {
  if (!BUILD) return
  void checkBuild(true)
  window.setInterval(() => {
    if (document.visibilityState === 'visible') void checkBuild()
  }, POLL_MS)
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') void checkBuild()
  })
  window.addEventListener('focus', () => void checkBuild())
  window.addEventListener('online', () => void checkBuild(true))
}

function subscribe(fn: () => void) {
  listeners.add(fn)
  return () => {
    listeners.delete(fn)
  }
}

export function useBuildState(): BuildState {
  return useSyncExternalStore(subscribe, buildState)
}

/** Плашка над шапкой: панель обновилась, эта вкладка работает со старым интерфейсом. */
export function UpdateBanner() {
  const { t } = useI18n()
  const { stale } = useBuildState()
  if (!stale) return null
  return (
    <div className="update-bar" role="status">
      <span>{t('Панель обновилась. Обновите страницу')}</span>
      <button type="button" className="small-btn" onClick={() => window.location.reload()}>{t('Обновить')}</button>
    </div>
  )
}
