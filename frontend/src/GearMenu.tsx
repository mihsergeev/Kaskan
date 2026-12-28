import { useEffect, useState } from 'react'
import type { Me } from './api'
import { BUILD, shortBuild } from './buildInfo'
import { fmtDate } from './format'
import { useI18n } from './i18n'
import { Menu, type MenuItem } from './Menu'
import { savedPageWidth, savePageWidth, type PageWidth } from './pageWidth'
import { ROLE_LABEL } from './roles'
import { ago, placeHref, useSystem, type Place } from './system'
import { useUiModeSwitch } from './uiMode'

export type IdleMinutes = 'off' | '15' | '60'

const IDLE_KEY = 'kaskan_idle'
const ACTIVE_KEY = 'kaskan_last_active'

export function savedIdle(): IdleMinutes {
  try {
    const v = localStorage.getItem(IDLE_KEY)
    if (v === '15' || v === '60') return v
  } catch {
    // хранилище недоступно - выход по бездействию выключен
  }
  return 'off'
}

function saveIdle(v: IdleMinutes) {
  try {
    localStorage.setItem(IDLE_KEY, v)
  } catch {
    // не запомнится
  }
}

/** Выход при бездействии. Активность общая для вкладок: метка в localStorage. */
export function useIdleLogout(idle: IdleMinutes, active: boolean, onIdle: () => void) {
  useEffect(() => {
    if (!active || idle === 'off') return
    const limit = Number(idle) * 60_000
    let last = Date.now()
    const touch = () => {
      const now = Date.now()
      if (now - last < 5000) return
      last = now
      try {
        localStorage.setItem(ACTIVE_KEY, String(now))
      } catch {
        // считаем только по этой вкладке
      }
    }
    touch()
    const events = ['pointerdown', 'keydown', 'wheel', 'touchstart', 'mousemove'] as const
    events.forEach((e) => window.addEventListener(e, touch, { passive: true }))
    const id = window.setInterval(() => {
      let shared = last
      try {
        shared = Math.max(last, Number(localStorage.getItem(ACTIVE_KEY)) || 0)
      } catch {
        // берем свою метку
      }
      if (Date.now() - shared > limit) onIdle()
    }, 20_000)
    return () => {
      events.forEach((e) => window.removeEventListener(e, touch))
      window.clearInterval(id)
    }
  }, [idle, active, onIdle])
}

function Segmented<V extends string>({ value, options, onChange, label }: {
  value: V
  options: [V, string][]
  onChange: (v: V) => void
  label: string
}) {
  return (
    <span className="segmented gear-seg" role="radiogroup" aria-label={label}>
      {options.map(([id, text]) => (
        <button key={id} type="button" role="radio" aria-checked={value === id}
          className={value === id ? 'seg seg-active' : 'seg'} onClick={() => onChange(id)}>{text}</button>
      ))}
    </span>
  )
}

export function GearMenu({ me, version, serverBuild = '', theme, onTheme, idle, onIdle, onSignOut }: {
  me: Me
  version: string | null
  /** сборка бэкенда из /api/health: рядом со сборкой интерфейса видно, что именно открыто */
  serverBuild?: string
  theme: 'dark' | 'light'
  onTheme: (v: 'dark' | 'light') => void
  idle: IdleMinutes
  onIdle: (v: IdleMinutes) => void
  onSignOut: () => void
}) {
  const { t, lang, setLang } = useI18n()
  const { status, cards, problems } = useSystem()
  const [now, setNow] = useState(() => Date.now())
  const [width, setWidth] = useState<PageWidth>(savedPageWidth)
  const isAdmin = me.role === 'admin'
  const view = useUiModeSwitch()
  const open = (hash: string) => { window.location.hash = hash }
  const count = (place: Place) => problems.filter((p) => p.place === place).length

  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), 60_000)
    return () => window.clearInterval(id)
  }, [])

  const badge = (n: number) => (n > 0 ? <span className="count-badge">{n}</span> : null)
  const okCards = cards.filter((c) => c.state === 'ok').length

  const items: MenuItem[] = isAdmin
    ? [
        {
          label: t('Система'), onClick: () => open('/settings/system'),
          note: cards.length ? <span className={okCards < cards.length ? 'menu-note-warn' : undefined}>{t('{ok} из {n} в порядке', { ok: okCards, n: cards.length })}</span> : null,
        },
        { label: t('Ошибки панели'), onClick: () => open('/settings/errors'), note: badge(status?.errors?.open ?? 0) },
        { label: t('Бэкапы'), onClick: () => open('/settings/backups'), note: count('backups') ? badge(count('backups')) : status?.backup?.at ? ago(status.backup.at, t, now) : null },
        { label: t('Оповещения'), onClick: () => open('/settings/notify'), note: badge(count('notify')) },
        { label: t('Источники уязвимостей'), onClick: () => open('/settings/feeds'), note: badge(count('feeds')) },
        { label: t('Пользователи'), onClick: () => open('/settings/users') },
        { label: t('API-токены'), onClick: () => open('/settings/tokens') },
        { label: t('Журнал действий'), onClick: () => open('/settings/audit') },
        { label: t('Профиль и безопасность'), onClick: () => open('/settings/profile') },
        { label: t('Справка'), onClick: () => open('/help') },
      ]
    : [
        // коллектор, источники и токены - для специалиста: в простом виде они в настройках, в «Расширенных»
        ...(me.role === 'operator' && !view.simple
          ? [
              { label: t('Коллектор'), onClick: () => open('/settings/collector') },
              { label: t('Источники уязвимостей'), onClick: () => open('/settings/feeds') },
            ]
          : []),
        ...(view.simple ? [] : [{ label: t('API-токены'), onClick: () => open('/settings/tokens') }]),
        { label: t('Профиль и безопасность'), onClick: () => open('/settings/profile') },
        { label: t('Справка'), onClick: () => open('/help') },
      ]

  return (
    <Menu
      className="ghost icon-btn account-menu-trigger"
      popClassName="gear-pop"
      title={problems.length ? t('Меню панели: требует внимания {n}', { n: problems.length }) : t('Меню панели')}
      label={<><span className="menu-gear" aria-hidden="true">{'⚙︎'}</span>{isAdmin && problems.length > 0 && <span className="gear-badge">{problems.length}</span>}</>}
      header={(close) => (
        <>
          <div className="account-card">
            <span className="account-avatar" aria-hidden="true">{me.username.slice(0, 1).toUpperCase()}</span>
            <span className="account-text">
              <span className="account-name">{me.username} <span className="muted account-role">· {t(ROLE_LABEL[me.role])}</span></span>
              <span className="small muted">
                <span className={me.totp_enabled ? 'text-ok' : 'text-warn'}>{me.totp_enabled ? t('2FA вкл') : t('2FA выкл')}</span>
                {me.last_login_at && <> · <span title={fmtDate(me.last_login_at, lang)}>{t('вход {ago}', { ago: ago(me.last_login_at, t, now) })}</span></>}
                {me.session_ip && <> · <span className="mono">{me.session_ip}</span></>}
              </span>
            </span>
          </div>
          {isAdmin && problems.length > 0 && (
            <div className="gear-attention">
              <span className="gear-attention-title">{t('Требует внимания')}</span>
              {problems.slice(0, 4).map((p, i) => (
                <a key={i} role="menuitem" href={placeHref(p.place)} className={`gear-problem health-${p.level}`} onClick={close}>
                  <span className="health-dot" aria-hidden="true" />
                  <span>
                    <span className="gear-problem-title">{p.title}</span>
                    {p.detail && <span className="small muted gear-problem-detail">{p.detail}</span>}
                  </span>
                </a>
              ))}
              {problems.length > 4 && (
                <a className="small gear-more" href="#/settings/system" onClick={close}>{t('и еще {n}', { n: problems.length - 4 })}</a>
              )}
            </div>
          )}
        </>
      )}
      items={items}
      footer={(close) => (
        <>
          <div className="gear-prefs">
            <span className="gear-pref" title={t('Простой вид прячет разделы и подробности для специалиста. Права не меняются.')}>
              <span className="muted">{t('Вид интерфейса')}</span>
              <Segmented value={view.mode} label={t('Вид интерфейса')} onChange={(v) => { void view.change(v) }}
                options={[['full', t('полный')], ['simple', t('простой')]]} />
            </span>
            {view.error && <span role="alert" className="form-error small">{view.error}</span>}
            <span className="gear-pref"><span className="muted">{t('Тема')}</span>
              <Segmented value={theme} label={t('Тема')} onChange={onTheme}
                options={[['dark', t('темная')], ['light', t('светлая')]]} />
            </span>
            <span className="gear-pref"><span className="muted">{t('Язык')}</span>
              <Segmented value={lang} label={t('Язык')} onChange={setLang} options={[['ru', 'RU'], ['en', 'EN']]} />
            </span>
            <span className="gear-pref"><span className="muted">{t('Выход при бездействии')}</span>
              <Segmented value={idle} label={t('Выход при бездействии')} onChange={(v) => { saveIdle(v); onIdle(v) }}
                options={[['off', t('выкл')], ['15', t('15 мин')], ['60', t('60 мин')]]} />
            </span>
            <span className="gear-pref"><span className="muted">{t('Ширина страницы')}</span>
              <Segmented value={width} label={t('Ширина страницы')} onChange={(v) => { savePageWidth(v); setWidth(v) }}
                options={[['narrow', t('узкая')], ['medium', t('средняя')], ['wide', t('широкая')]]} />
            </span>
          </div>
          <div className="gear-foot">
            {version ? (
              <a className="small muted" href="https://github.com/mihsergeev/Kaskan" target="_blank" rel="noopener noreferrer"
                title={[t('Исходный код (BSD-3-Clause)'),
                  t('Сборка: интерфейс {f}, сервер {b}', { f: shortBuild(BUILD) || '—', b: shortBuild(serverBuild) || '—' }),
                ].join('\n')}>Kaskan v{version}</a>
            ) : <span />}
            <button type="button" className="ghost small-btn" onClick={() => { close(); onSignOut() }}>{t('Выйти')}</button>
          </div>
        </>
      )}
    />
  )
}
