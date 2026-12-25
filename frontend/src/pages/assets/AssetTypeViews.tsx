// Вкладки списка объектов по типу и мелкие индикаторы строк: кольцо срока TLS, гистограмма
// находок, точки заголовков безопасности, состояние сбора. Данные и пороги - в assetTypes.ts.
import { Fragment } from 'react'
import type { Asset, AssetKind, Severity, SiteLink } from '../../api'
import { fmtDay, pluralKey } from '../../format'
import { HelpLink } from '../../help/HelpLink'
import { useI18n } from '../../i18n'
import { Icon, IconChip, type IconName, type Tone } from '../../icons'
import { EmptyState, type IllustrationName } from '../../illustrations'
import { SEVERITY_LABEL } from '../../labels'
import { agentNeedsUpdate, agentUpdateTitle } from './agentBuild'
import { agentNeedFromFacts, connectHash } from './agentNeed'
import { PROBLEM_STATES, shortStateText } from './collectorState'
import { breakParts, expiryGauge, headersScore, severityBars, TYPE_TABS, type AssetTab } from './assetTypes'
import './AssetTypeViews.css'
import { tabListKeys } from '../../ui'

/** Значок и цвет типа: вкладки, строки, связи сайт - сервер. */
export const TAB_ICON: Record<AssetTab, IconName> = {
  host: 'server', site: 'globe', network: 'network', cluster: 'cluster', panel: 'shieldCheck',
}
export const TAB_TONE: Record<AssetTab, Tone> = {
  host: 'info', site: 'ok', network: 'violet', cluster: 'high', panel: 'ok',
}
export const TAB_LABEL: Record<AssetTab, string> = {
  host: 'Серверы', site: 'Сайты', network: 'Подсети', cluster: 'Кластеры', panel: 'Панель Kaskan',
}
export const ADD_LABEL: Record<AssetKind, string> = {
  host: 'Добавить сервер', site: 'Добавить сайт', network: 'Добавить подсеть', cluster: 'Добавить кластер',
}

/** Имя хоста, адрес или ядро с местами переноса только после знаков из after: строка не рвется посреди слова. */
export function Breakable({ text, after }: { text: string; after?: string }) {
  return <>{breakParts(text, after).map((part, i) => <Fragment key={i}>{i > 0 && <wbr />}{part}</Fragment>)}</>
}

/** Фишка типа в строке. */
export function TypeChip({ tab, size = 'sm' }: { tab: AssetTab; size?: 'sm' | 'md' }) {
  return <IconChip name={TAB_ICON[tab]} tone={TAB_TONE[tab]} size={size} />
}

/** Вкладки над таблицей: типы слева, объект панели справа. Пустые - приглушены. */
export function AssetTypeTabs({ tab, counts, onSelect, loading }: {
  tab: AssetTab | null
  counts: Record<AssetTab, number> | null
  onSelect: (tab: AssetTab) => void
  loading?: boolean
}) {
  const { t } = useI18n()
  const item = (k: AssetTab) => {
    const n = counts?.[k] ?? 0
    const active = tab === k
    return (
      <button key={k} type="button" role="tab" aria-selected={active} tabIndex={active ? 0 : -1} data-asset-tab={k}
        className={`asset-type-tab tone-${TAB_TONE[k]}${active ? ' asset-type-tab-active' : ''}${counts && !n ? ' asset-type-tab-empty' : ''}${k === 'panel' ? ' asset-type-tab-panel' : ''}`}
        onClick={() => onSelect(k)}>
        <span className="asset-type-tab-icon"><Icon name={TAB_ICON[k]} size={16} /></span>
        <span className="asset-type-tab-label">{t(TAB_LABEL[k])}</span>
        {k !== 'panel' && <span className="asset-type-tab-count" aria-label={t('объектов: {n}', { n })}>{counts ? n : '·'}</span>}
      </button>
    )
  }
  return (
    <nav className="asset-type-tabs" role="tablist" aria-label={t('Тип объектов')} aria-busy={loading || undefined} onKeyDown={tabListKeys}>
      {TYPE_TABS.map(item)}
      {(counts?.panel ?? 0) > 0 && item('panel')}
    </nav>
  )
}

const LEVEL_TONE = { ok: 'ok', warn: 'warn', bad: 'bad', expired: 'bad', none: 'none' } as const

/** Кольцо срока (TLS, домен): заполнено на долю от 90 дней, цвет по порогам 30 и 7 дней. */
export function ExpiryRing({ iso, now, kind }: { iso: string | null | undefined; now: number; kind: 'tls' | 'domain' }) {
  const { t, lang } = useI18n()
  const g = expiryGauge(iso, now)
  if (g.level === 'none') return <span className="muted">{t('Нет данных')}</span>
  const date = fmtDay(iso, lang)
  const days = g.days ?? 0
  const left = g.level === 'expired' ? t('истек') : t(pluralKey(days, lang, ['{n} день', '{n} дня', '{n} дней']), { n: days })
  const what = kind === 'tls' ? t('Сертификат TLS действует до {date}', { date }) : t('Домен оплачен до {date}', { date })
  const r = 7
  const c = 2 * Math.PI * r
  return (
    <span className={`expiry expiry-${LEVEL_TONE[g.level]}`} title={`${what} · ${left}`}>
      <svg className="expiry-ring" width="20" height="20" viewBox="0 0 20 20" aria-hidden="true" focusable="false">
        <circle className="expiry-track" cx="10" cy="10" r={r} />
        <circle className="expiry-fill" cx="10" cy="10" r={r} strokeDasharray={`${(c * Math.max(g.fill, 0.06)).toFixed(2)} ${c.toFixed(2)}`}
          transform="rotate(-90 10 10)" />
        {g.level === 'expired' && <path className="expiry-x" d="M7.5 7.5l5 5M12.5 7.5l-5 5" />}
      </svg>
      <span className="expiry-text">
        <span className="expiry-date">{date}</span>
        <span className="expiry-left small">{left}</span>
      </span>
    </span>
  )
}

/** Мини-гистограмма находок сканов по важности: четыре столбика, высота по корню от максимума. */
export function SeverityBars({ findings }: { findings: Partial<Record<Severity, number>> }) {
  const { t } = useI18n()
  const bars = severityBars(findings)
  const total = bars.reduce((n, b) => n + b.count, 0)
  const label = total
    ? bars.filter((b) => b.count).map((b) => `${t(SEVERITY_LABEL[b.level])}: ${b.count}`).join(', ')
    : t('Находок сканов нет')
  return (
    <svg className="sev-bars" width="38" height="20" viewBox="0 0 38 20" role="img" aria-label={label}>
      <title>{label}</title>
      {bars.map((b, i) => {
        const h = b.count ? 3 + 15 * b.height : 1.5
        return <rect key={b.level} className={`sev-bar sev-${b.level}${b.count ? '' : ' sev-bar-zero'}`}
          x={i * 10} y={20 - h} width="7" height={h} rx="1.5" />
      })}
    </svg>
  )
}

/** Заголовки безопасности: точки «есть/нет» и «N из M». */
export function HeadersDots({ present }: { present: string[] | null | undefined }) {
  const { t } = useI18n()
  const s = headersScore(present)
  if (!s) return <span className="muted">{t('Нет данных')}</span>
  const tone = s.n === s.m ? 'ok' : s.n >= s.m / 2 ? 'warn' : 'bad'
  const hint = s.missing.length ? t('Нет заголовков: {list}', { list: s.missing.join(', ') }) : t('Все заголовки на месте')
  return (
    <span className={`headers-dots headers-${tone}`} title={hint}>
      <span className="headers-dot-row" aria-hidden="true">
        {Array.from({ length: s.m }, (_, i) => <span key={i} className={i < s.n ? 'headers-dot headers-dot-on' : 'headers-dot'} />)}
      </span>
      <span>{t('{n} из {m}', { n: s.n, m: s.m })}</span>
    </span>
  )
}

/** Сбор данных сервера: агент на связи, проблема со сбором, SSH, ждем агента или «без агента» (ссылка на мастер). */
export function CollectCell({ asset, now }: { asset: Asset; now: number }) {
  const { t } = useI18n()
  const f = asset.facts
  const st = f?.collector_state
  const need = agentNeedFromFacts(asset)
  if (st && PROBLEM_STATES.includes(st.code)) {
    return <span className={`collect collect-${st.tone === 'bad' ? 'bad' : 'warn'}`}
      title={t('Сбор данных: {s}. Подробности в карточке объекта', { s: shortStateText(st.code, st.since, t, now) })}>
      <Icon name="alert" size={14} />{shortStateText(st.code, st.since, t, now)}
    </span>
  }
  if (need === 'agent') {
    const agent = <span className="collect collect-ok"><span className="collect-dot" aria-hidden="true" />{t('агент')}</span>
    if (!agentNeedsUpdate(asset)) return agent
    // сборка устарела, самообновления нет или обновление откатилось: подробности в карточке
    return <span className="collect-stack">
      {agent}
      <span className="collect-update" title={agentUpdateTitle(asset, t)}><Icon name="refresh" size={12} />{t('обновление')}</span>
    </span>
  }
  if (need === 'pending') return <span className="collect collect-muted"><Icon name="clock" size={14} />{t('ждем агента')}</span>
  if (need === 'ssh') return <span className="collect collect-ok"><Icon name="terminal" size={14} />SSH</span>
  if (need === 'none') {
    return <a className="collect collect-none" href={connectHash(asset.id)}
      title={t('Агент не подключен: пакеты, ядро, контейнеры и настройки изнутри сервера не собираются. Нажмите, чтобы подключить')}>
      <Icon name="plug" size={14} />{t('без агента')}
    </a>
  }
  return <span className="muted">—</span>
}

const EMPTY: Record<AssetTab, { art: IllustrationName; title: string; text: string }> = {
  host: { art: 'start', title: 'Добавьте первый сервер',
    text: 'Агент на сервере соберет пакеты, ядро, контейнеры и настройки, а внешний скан покажет, что открыто из интернета. Панель найдет уязвимые пакеты и оценит защищенность.' },
  site: { art: 'web', title: 'Добавьте первый сайт',
    text: 'Панель проверит сертификат TLS и его срок, срок регистрации домена, заголовки безопасности, имена в журналах сертификатов и открытые порты. Если сайт работает на вашем сервере, здесь будет видно, на каком.' },
  network: { art: 'mesh', title: 'Добавьте первую подсеть',
    text: 'Панель найдет ответившие хосты и открытые порты в подсети и покажет, что из этого стоит закрыть.' },
  cluster: { art: 'mesh', title: 'Добавьте первый кластер',
    text: 'Панель проверит API Kubernetes снаружи, а с токеном только для чтения - поды, права и опасные настройки.' },
  panel: { art: 'noData', title: 'Объекта панели нет', text: 'Он появится после первой самопроверки панели.' },
}

/** Пустая вкладка: картинка типа, что панель проверяет и кнопка добавить. */
export function TypeEmpty({ tab, onAdd }: { tab: AssetTab; onAdd?: () => void }) {
  const { t } = useI18n()
  const e = EMPTY[tab]
  return (
    <EmptyState kind={e.art} title={t(e.title)} text={t(e.text)}
      actions={onAdd && tab !== 'panel' ? <button type="button" onClick={onAdd}>{t(ADD_LABEL[tab])}</button> : undefined} />
  )
}

type Tr = (s: string, p?: Record<string, string | number>) => string

/** Адрес повторяет имя: у сайта https://bakery.example.com и bakery.example.com - одно и то же. */
function sameAsName(link: Pick<SiteLink, 'name' | 'target'>): boolean {
  return [link.target, link.target.replace(/^https?:\/\//, '').replace(/\/$/, '')].includes(link.name)
}

/** «через caddy на 443». */
export function viaText(link: Pick<SiteLink, 'via' | 'port'>, t: Tr): string {
  if (!link.via) return ''
  return link.port ? t('через {via} на {port}', { via: link.via, port: link.port }) : t('через {via}', { via: link.via })
}

/** Карточка объекта: «Сайты на сервере» у сервера и «Работает на» у сайта. Связи нет - блока нет. */
export function SiteLinksCard({ asset }: { asset: Asset }) {
  const { t } = useI18n()
  const now = Date.now()
  const f = asset.facts
  const site = asset.kind === 'site'
  const items = (site ? f?.runs_on : asset.kind === 'host' ? f?.sites : undefined) ?? []
  if (!items.length) return null
  return (
    <div className="card site-links-card" data-site-links="">
      <div className="card-head">
        <h3 className="card-title-icon"><Icon name={site ? 'server' : 'globe'} />
          {site ? t('Работает на') : t('Сайты на сервере: {n}', { n: items.length })}
          <HelpLink section="site-links" name={t('Сайт и сервер')} /></h3>
      </div>
      <ul className="site-links">
        {items.map((link) => (
          <li key={link.id}>
            <TypeChip tab={site ? 'host' : 'site'} />
            <span className="site-links-name">
              <a href={`#/assets/${link.id}`}>{link.name}</a>
              <span className="small">{[sameAsName(link) ? '' : link.target, viaText(link, t)].filter(Boolean).join(' · ')}</span>
            </span>
            {!site && <ExpiryRing iso={link.tls_not_after} now={now} kind="tls" />}
          </li>
        ))}
      </ul>
      {site && items.length > 1 && <p className="small muted">{t('Один адрес у нескольких серверов: NAT или балансировщик.')}</p>}
    </div>
  )
}
