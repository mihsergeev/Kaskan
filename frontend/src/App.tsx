import { Suspense, useCallback, useEffect, useState } from 'react'
import { health, logout, me as fetchMe, queueState, UNAUTHORIZED_EVENT, type Me, type QueueState } from './api'
import { checkBuild, reloadIfStale, UpdateBanner } from './buildWatch'
import { ElevationProvider } from './elevation'
import { ErrorBoundary, setFrontErrorsEnabled } from './frontErrors'
import { GearMenu, savedIdle, useIdleLogout, type IdleMinutes } from './GearMenu'
import { HeaderIcon } from './HeaderIcon'
import { useI18n } from './i18n'
import { LoginPage } from './LoginPage'
import { Modal } from './Modal'
import { BrandingProvider, OrgLogo, useBranding } from './OrgLogo'
import { lazyPage } from './lazyPage'
import { OverviewPage } from './pages/OverviewPage'
import { StubPage } from './pages/StubPage'
import { UnseenBadge } from './pages/alerts/unseen'
import { isMac, SearchIcon } from './searchKeys'
import { SystemProvider } from './system'
import { HelpProvider } from './help/HelpContext'
import { FullViewNotice, SimpleModeChip, UiModeProvider, uiModeOf } from './uiMode'
import './App.css'

// Главная (обзор) - в основном чанке, остальные разделы и поиск грузятся при первом открытии
const AssetDetail = lazyPage(() => import('./pages/assets/AssetDetail').then((m) => m.AssetDetail))
const AssetsPage = lazyPage(() => import('./pages/assets/AssetsPage').then((m) => m.AssetsPage))
const FindingsPage = lazyPage(() => import('./pages/findings/FindingsPage').then((m) => m.FindingsPage))
const VulnsPage = lazyPage(() => import('./pages/vulns/VulnsPage').then((m) => m.VulnsPage))
const ScansPage = lazyPage(() => import('./pages/scans/ScansPage').then((m) => m.ScansPage))
const SettingsPage = lazyPage(() => import('./pages/SettingsPage').then((m) => m.SettingsPage))
const AlertsPage = lazyPage(() => import('./pages/alerts/AlertsPage').then((m) => m.AlertsPage))
const ReportsPage = lazyPage(() => import('./pages/reports/ReportsPage').then((m) => m.ReportsPage))
const HelpPage = lazyPage(() => import('./help/HelpPage').then((m) => m.HelpPage))
const SearchPalette = lazyPage(() => import('./SearchPalette').then((m) => m.SearchPalette))

type View = 'overview' | 'assets' | 'findings' | 'vulns' | 'scans' | 'alerts' | 'reports' | 'settings' | 'help'

const NAV: [Exclude<View, 'settings' | 'help'>, string][] = [
  ['overview', 'Обзор'],
  ['assets', 'Объекты'],
  ['findings', 'Находки'],
  ['vulns', 'Уязвимости'],
  ['scans', 'Сканы'],
  ['alerts', 'События'],
  ['reports', 'Отчеты'],
]

/** Меню простого вида: что плохо и что сделать. Уязвимости (каталог CVE), сканы (очередь и задачи) и события
 *  (лента для специалиста) - только в полном виде; по прямой ссылке открываются с плашкой FullViewNotice. */
const SIMPLE_NAV = new Set<View>(['overview', 'assets', 'findings', 'reports'])

const STUBS: Record<string, { stage: number; text: string; icon: string }> = {}

const VIEWS = new Set<View>(['overview', 'assets', 'findings', 'vulns', 'scans', 'alerts', 'reports', 'settings', 'help'])

type Route = { view: View; id: number | null; key: string | null }

/** #/assets, #/assets/12, #/scans, ... Параметры после ? (#/assets?type=site) читает сама страница. */
function routeFromHash(): Route {
  const [v, id] = window.location.hash.replace(/^#\/?/, '').split('?')[0].split('/') as [View, string | undefined]
  const view = VIEWS.has(v) ? v : 'overview'
  const num = id && /^\d+$/.test(id) ? Number(id) : null
  // второй сегмент как есть: #/vulns/CVE-2026-1234
  const key = id && /^[A-Za-z0-9._-]{1,64}$/.test(id) ? id : null
  return { view, id: num, key }
}

function QueueStatus({ onOpen }: { onOpen: () => void }) {
  const { t } = useI18n()
  const [queue, setQueue] = useState<QueueState | null>(null)

  useEffect(() => {
    let active = true
    let timer: number | undefined
    async function load() {
      try {
        const next = await queueState()
        if (active) setQueue(next)
      } catch {
        if (active) setQueue(null)
      }
      if (active) timer = window.setTimeout(load, 30000)
    }
    void load()
    return () => {
      active = false
      window.clearTimeout(timer)
    }
  }, [])

  if (!queue) return null
  const running = t('{n} в работе', { n: queue.running })
  const queued = t('{n} в очереди', { n: queue.queued })
  const state = queue.paused ? 'paused' : queue.running > 0 ? 'running' : queue.queued > 0 ? 'queued' : 'idle'
  const summary = { paused: t('сканы на паузе'), running, queued, idle: t('очередь пуста') }[state]
  const status = state === 'paused' || state === 'idle' ? summary : t('Сканы')
  const details = `${status} · ${running} · ${queued}`

  return (
    <button type="button" className="queue-status" data-state={state} title={details} aria-label={details} onClick={onOpen}>
      <span className="queue-dot"><HeaderIcon name="alerts" /></span>
      <span className="queue-summary">{summary}</span>
    </button>
  )
}

/** Название организации во вкладке браузера, в том числе до входа: «ACME · Kaskan». */
/** Поиск упал при отрисовке: окно с объяснением вместо пустоты. Закрытие убирает и сбой: следующее открытие
 *  поиска - заново. */
function SearchFailed({ onClose }: { onClose: () => void }) {
  const { t } = useI18n()
  return (
    <Modal title={t('Поиск по панели')} onClose={onClose}>
      <p role="alert">{t('Поиск не открылся. Ошибка записана в журнал ошибок панели.')}</p>
      <div className="actions"><button type="button" onClick={onClose}>{t('Закрыть')}</button></div>
    </Modal>
  )
}

function useTabTitle() {
  const company = useBranding().branding?.company_name
  useEffect(() => {
    document.title = company ? `${company} · Kaskan` : 'Kaskan'
  }, [company])
  return company
}

function App() {
  return (
    <BrandingProvider>
      <Shell />
    </BrandingProvider>
  )
}

function Shell() {
  const { t, lang, setLang } = useI18n()
  const company = useTabTitle()
  // undefined - еще не знаем, есть ли сессия; null - нет
  const [me, setMe] = useState<Me | null | undefined>(undefined)
  const [route, setRoute] = useState<Route>(routeFromHash)
  const view = route.view
  const [version, setVersion] = useState<string | null>(null)
  const [serverBuild, setServerBuild] = useState('')
  const [theme, setTheme] = useState<'dark' | 'light'>(() =>
    document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark',
  )
  const [idle, setIdle] = useState<IdleMinutes>(savedIdle)
  const [searchOpen, setSearchOpen] = useState(false)

  useEffect(() => {
    // без сессии (или без связи) показываем форму входа
    fetchMe().then(setMe).catch(() => setMe(null))
    health().then((h) => { setVersion(h.version); setServerBuild(h.build ?? '') }).catch(() => {})
  }, [])

  useEffect(() => {
    const onUnauthorized = () => setMe(null)
    const onHash = () => {
      // вкладка устарела: переход между разделами - удобный момент тихо взять новый интерфейс
      if (reloadIfStale()) return
      setRoute(routeFromHash())
      void checkBuild()
    }
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized)
    window.addEventListener('hashchange', onHash)
    return () => {
      window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized)
      window.removeEventListener('hashchange', onHash)
    }
  }, [])

  const go = useCallback((v: View, id: number | null = null) => {
    window.location.hash = v === 'overview' ? '' : `/${v}${id !== null ? `/${id}` : ''}`
    setRoute({ view: v, id, key: id !== null ? String(id) : null })
    window.scrollTo(0, 0)
  }, [])

  function applyTheme(next: 'dark' | 'light') {
    setTheme(next)
    document.documentElement.setAttribute('data-theme', next)
    try {
      localStorage.setItem('kaskan_theme', next)
    } catch {
      // приватный режим: тема просто не запомнится
    }
  }

  function toggleTheme() {
    applyTheme(theme === 'dark' ? 'light' : 'dark')
  }

  const signOut = useCallback(async () => {
    try {
      await logout()
    } finally {
      setMe(null)
    }
  }, [])

  useIdleLogout(idle, !!me, signOut)

  // поиск: Ctrl+K / Cmd+K на любой раскладке (по коду клавиши); поверх другого окна не открываем
  useEffect(() => {
    if (!me) {
      setSearchOpen(false)
      return
    }
    function onKey(e: KeyboardEvent) {
      if (!(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey || e.code !== 'KeyK') return
      if (document.querySelector('[aria-modal="true"]:not(.palette)')) return
      e.preventDefault()
      setSearchOpen(true)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [me])

  const closeSearch = useCallback(() => setSearchOpen(false), [])
  const openFromSearch = useCallback((hash: string) => {
    window.location.hash = hash
    window.scrollTo(0, 0)
  }, [])
  const searchKeys = isMac() ? '⌘ K' : 'Ctrl K'
  const simple = uiModeOf(me) === 'simple'
  const nav = simple ? NAV.filter(([id]) => SIMPLE_NAV.has(id)) : NAV

  // ошибки интерфейса уходят в журнал только у вошедшего
  useEffect(() => setFrontErrorsEnabled(!!me), [me])

  function toggleLanguage() {
    setLang(lang === 'ru' ? 'en' : 'ru')
  }

  const versionLink = version && (
    <a className="version-link" href="https://github.com/mihsergeev/Kaskan"
      target="_blank" rel="noopener noreferrer" title={t('Исходный код (BSD-3-Clause)')}>
      v{version}
    </a>
  )

  return (
    <SystemProvider enabled={me?.role === 'admin'}>
    <UiModeProvider me={me} onMe={setMe}>
    <div className="shell" data-ui-mode={simple ? 'simple' : 'full'}>
      <ErrorBoundary fallback={null}><UpdateBanner /></ErrorBoundary>
      <header className="topbar">
        <div className="topbar-inner">
          {me && (
            <>
              <button type="button" className="brand" onClick={() => go('overview')} title={t('На главную')} aria-label={company || 'Kaskan'}>
                <OrgLogo where="header" />
              </button>
              <nav className="topnav" aria-label={t('Разделы')}>
                {nav.map(([id, label]) => {
                  const name = t(label)
                  return (
                    <button key={id} type="button" className={view === id ? 'navlink navlink-active' : 'navlink'}
                      title={name} aria-label={name} aria-current={view === id ? 'page' : undefined} onClick={() => go(id)}>
                      <HeaderIcon name={id} />
                      <span className="navlink-label">{name}</span>
                      {id === 'alerts' && <UnseenBadge key={me.id} />}
                    </button>
                  )
                })}
              </nav>
            </>
          )}
          <div className="header-right">
            {me ? (
              <>
                <button type="button" className="ghost search-trigger" onClick={() => setSearchOpen(true)}
                  title={t('Поиск') + ' · ' + searchKeys} aria-label={t('Поиск')} aria-haspopup="dialog"
                  aria-keyshortcuts="Control+K Meta+K">
                  <SearchIcon />
                  <kbd>{searchKeys}</kbd>
                </button>
                {/* очередь сканов - для специалиста; в простом виде вместо нее метка вида с возвратом в полный */}
                {simple ? <SimpleModeChip /> : (
                  <ErrorBoundary fallback={null}><QueueStatus key={me.id} onOpen={() => go('scans')} /></ErrorBoundary>
                )}
                <ErrorBoundary fallback={null}>
                  <GearMenu me={me} version={version} serverBuild={serverBuild} theme={theme} onTheme={applyTheme} idle={idle} onIdle={setIdle}
                    onSignOut={signOut} />
                </ErrorBoundary>
              </>
            ) : (
              <>
                {versionLink}
                <button type="button" className="ghost icon-btn" onClick={toggleTheme} title={t('Тема')} aria-label={t('Тема')}>
                  {theme === 'dark' ? '☀' : '☾'}
                </button>
                <button type="button" className="ghost icon-btn" onClick={toggleLanguage} title={t('Язык')} aria-label={t('Язык')}>
                  {lang === 'ru' ? 'EN' : 'RU'}
                </button>
              </>
            )}
          </div>
        </div>
      </header>

      <main className="page">

      {me === undefined ? (
        <p className="muted" role="status">{t('Загрузка…')}</p>
      ) : me === null ? (
        <LoginPage onLogin={(m) => setMe(m)} />
      ) : (
        <ElevationProvider needOtp={me.totp_enabled}>
          <HelpProvider>
          <ErrorBoundary resetKey={`${view}/${route.key ?? ''}`}>
          <Suspense fallback={<p className="muted" role="status">{t('Загрузка…')}</p>}>
          {simple && NAV.some(([id]) => id === view) && !SIMPLE_NAV.has(view) && <FullViewNotice />}
          {view === 'overview' && <OverviewPage me={me} onGo={(v, id) => go(v as View, id ?? null)} />}
          {view === 'assets' && route.id === null && <AssetsPage me={me} onOpen={(id) => go('assets', id)} />}
          {view === 'assets' && route.id !== null && (
            <AssetDetail key={route.id} id={route.id} me={me} onBack={() => go('assets')} />
          )}
          {view === 'findings' && <FindingsPage key={route.key ?? ''} me={me} preset={route.key} />}
          {view === 'vulns' && <VulnsPage key={route.key ?? ''} openId={route.key} onOpenAsset={(id) => go('assets', id)} />}
          {view === 'scans' && <ScansPage key={route.id ?? 0} me={me} openId={route.id} onOpenAsset={(id) => go('assets', id)} />}
          {view === 'alerts' && <AlertsPage me={me} onOpen={(link) => { window.location.hash = link.replace(/^#/, '') }} />}
          {view === 'reports' && <ReportsPage />}
          {view === 'settings' && <SettingsPage me={me} onMe={setMe} tabKey={route.key} />}
          {view === 'help' && <HelpPage section={route.key} />}
          {STUBS[view] && <StubPage title={NAV.find(([id]) => id === view)![1]} {...STUBS[view]} />}
          </Suspense>
          </ErrorBoundary>
          </HelpProvider>
        </ElevationProvider>
      )}
      </main>
      {me && searchOpen && (
        <ErrorBoundary fallback={<SearchFailed onClose={closeSearch} />}>
          <Suspense fallback={null}>
            <SearchPalette me={me} sections={nav} onGo={openFromSearch} onClose={closeSearch} />
          </Suspense>
        </ErrorBoundary>
      )}
    </div>
    </UiModeProvider>
    </SystemProvider>
  )
}

export default App
