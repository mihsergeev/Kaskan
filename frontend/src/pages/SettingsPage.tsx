import { useEffect, useRef } from 'react'
import type { Me } from '../api'
import { HelpLink } from '../help/HelpLink'
import { useI18n } from '../i18n'
import { useSystem, type Place } from '../system'
import { AuditTab } from './settings/AuditTab'
import { BackupsTab } from './settings/BackupsTab'
import { BrandingTab } from './settings/BrandingTab'
import { CollectorTab } from './settings/CollectorTab'
import { FeedsTab } from './settings/FeedsTab'
import { NotifyTab } from './settings/NotifyTab'
import { ProbeTab } from './settings/ProbeTab'
import { ProfileTab } from './settings/ProfileTab'
import { RetentionTab } from './settings/RetentionTab'
import { ShowTab } from './settings/ShowTab'
import { ErrorsTab } from './settings/ErrorsTab'
import { SystemTab } from './settings/SystemTab'
import { TokensTab } from './settings/TokensTab'
import { UsersTab } from './settings/UsersTab'

export type SettingsTab =
  | 'profile' | 'tokens' | 'system' | 'errors' | 'backups' | 'retention' | 'notify' | 'feeds' | 'collector' | 'users'
  | 'audit' | 'branding' | 'show' | 'probes'

type Item = { id: SettingsTab; label: string; admin?: boolean }

/** Разделы настроек и их права; по ним же ищет окно поиска (SearchPalette). */
export const SETTINGS_GROUPS: { title: string; admin?: boolean; items: Item[] }[] = [
  { title: 'Личное', items: [{ id: 'profile', label: 'Профиль и безопасность' }, { id: 'tokens', label: 'API-токены' }] },
  {
    title: 'Панель',
    items: [
      { id: 'system', label: 'Система', admin: true },
      // общий порог меняет админ, свои значения групп и объектов - оператор; зритель видит
      { id: 'show', label: 'Что показывать' },
      { id: 'errors', label: 'Ошибки панели', admin: true },
      { id: 'backups', label: 'Бэкапы', admin: true },
      { id: 'retention', label: 'Хранение данных', admin: true },
      { id: 'notify', label: 'Оповещения', admin: true },
      { id: 'branding', label: 'Оформление', admin: true },
      { id: 'feeds', label: 'Источники уязвимостей' },
      { id: 'collector', label: 'Коллектор' },
      // узлы проверки: машины с другим адресом, откуда проверяются порты серверов (как подключения агентов - админ)
      { id: 'probes', label: 'Узлы проверки', admin: true },
    ],
  },
  { title: 'Доступ', admin: true, items: [{ id: 'users', label: 'Пользователи' }, { id: 'audit', label: 'Журнал действий' }] },
]

/** Раздел по умолчанию: админу - состояние панели, остальным - профиль. */
export function defaultSettingsTab(me: Me): SettingsTab {
  return me.role === 'admin' ? 'system' : 'profile'
}

export function SettingsPage({ me, onMe, tabKey }: {
  me: Me
  onMe: (me: Me) => void
  tabKey: string | null
}) {
  const { t } = useI18n()
  const { problems, status } = useSystem()
  const isAdmin = me.role === 'admin'
  const groups = SETTINGS_GROUPS.filter((g) => isAdmin || !g.admin)
    .map((g) => ({ ...g, items: g.items.filter((i) => isAdmin || !i.admin) }))
  const all = groups.flatMap((g) => g.items)
  // #/settings/advanced - блок «Дополнительно» в «Системе» (ручные правила, окно глубокого скана);
  // #/settings/scope - старый адрес отдельного раздела, ведет туда же
  const advanced = isAdmin && (tabKey === 'advanced' || tabKey === 'scope')
  const tab = advanced ? 'system' : all.find((i) => i.id === tabKey)?.id ?? defaultSettingsTab(me)

  // счетчик проблем у пункта меню; проблемы очереди сканов показываем у «Системы»
  // на узком экране меню - горизонтальная лента: показываем в ней выбранный раздел
  const nav = useRef<HTMLElement>(null)
  useEffect(() => {
    const el = nav.current
    const active = el?.querySelector<HTMLElement>('.settings-nav-active')
    if (!el || !active || el.scrollWidth <= el.clientWidth) return
    el.scrollLeft = active.offsetLeft - (el.clientWidth - active.offsetWidth) / 2
  }, [tab])

  const badge = (id: SettingsTab) => id === 'errors'
    ? status?.errors?.open ?? 0
    : problems.filter((p) => (p.place === 'scans' ? 'system' : p.place) === (id as Place)).length

  return (
    <section>
      <div className="page-title">
        <span className="title-help"><h1>{t('Настройки')}</h1><HelpLink section="settings" name={t('Настройки')} /></span>
      </div>
      <div className="settings-layout">
        <nav ref={nav} className="settings-nav" aria-label={t('Разделы настроек')}>
          {groups.map((g) => (
            <div key={g.title} className="settings-nav-group">
              <span className="settings-nav-title">{t(g.title)}</span>
              {g.items.map((i) => {
                const n = badge(i.id)
                return (
                  <a key={i.id} href={`#/settings/${i.id}`} aria-current={tab === i.id ? 'page' : undefined}
                    className={tab === i.id ? 'settings-nav-item settings-nav-active' : 'settings-nav-item'}>
                    <span>{t(i.label)}</span>
                    {n > 0 && <span className="count-badge" title={t('Требует внимания')}>{n}</span>}
                  </a>
                )
              })}
            </div>
          ))}
        </nav>
        <div className="settings-body">
          {tab === 'profile' && <ProfileTab me={me} onMe={onMe} />}
          {tab === 'tokens' && <TokensTab me={me} />}
          {tab === 'system' && isAdmin && <SystemTab me={me} advanced={advanced} />}
          {tab === 'errors' && isAdmin && <ErrorsTab />}
          {tab === 'backups' && isAdmin && <BackupsTab />}
          {tab === 'retention' && isAdmin && <RetentionTab />}
          {tab === 'notify' && isAdmin && <NotifyTab />}
          {tab === 'branding' && isAdmin && <BrandingTab />}
          {tab === 'show' && <ShowTab me={me} />}
          {tab === 'feeds' && <FeedsTab me={me} />}
          {tab === 'collector' && <CollectorTab me={me} />}
          {tab === 'probes' && isAdmin && <ProbeTab />}
          {tab === 'users' && isAdmin && <UsersTab me={me} />}
          {tab === 'audit' && isAdmin && <AuditTab />}
        </div>
      </div>
    </section>
  )
}
