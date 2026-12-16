import type { Asset } from '../../api'
import { fmtDay, pluralKey } from '../../format'
import { useI18n } from '../../i18n'
import { Icon, type IconName, type Tone } from '../../icons'
import { PROBLEM_STATES, shortStateText } from './collectorState'
import { agentNeedFromFacts, connectHash } from './agentNeed'
import { errorsLine } from './matchIssue'

const MAX_BADGES = 3
const DAY = 86_400_000

type Badge = { key: string; icon: IconName; tone: Tone; text: string; title?: string; href?: string }

const COLLECTOR: Record<string, [IconName, string, string]> = {
  agent: ['activity', 'Агент', 'Сбор агентом на сервере'],
  ssh: ['terminal', 'SSH', 'Сбор по SSH'],
  once: ['terminal', 'Разовый сбор', 'Разовый запуск коллектора'],
  cluster: ['activity', 'Помощник', 'Помощник в кластере сам присылает снимок'],
  api: ['plug', 'API', 'Сбор через API Kubernetes'],
}

/** Что на объекте: способ сбора, контейнеры, срок TLS, имена сайта, хосты подсети, поды. */
export function AssetBadges({ asset, now = Date.now() }: { asset: Asset; now?: number }) {
  const { t, lang } = useI18n()
  const f = asset.facts
  if (!f) return null
  const many = (n: number, forms: readonly [string, string, string]) => t(pluralKey(n, lang, forms), { n })
  const items: Badge[] = []
  // сервер без агента и без сбора по SSH: значок первым, по клику - карточка на мастере агента
  if (agentNeedFromFacts(asset) === 'none') {
    items.push({ key: 'no-agent', icon: 'plug', tone: 'neutral', text: t('без агента'), href: connectHash(asset.id),
      title: t('Агент не подключен: пакеты, ядро, контейнеры и настройки изнутри сервера не собираются. Нажмите, чтобы подключить') })
  }
  const first = items.length
  for (const mode of f.collector) {
    const [icon, text, title] = COLLECTOR[mode] ?? ['plug', mode, mode]
    items.push({ key: `c-${mode}`, icon, tone: 'ok', text: t(text), title: t(title) })
  }
  // агент молчит, сбор с ошибкой или давно не было отчета: значок сразу за способом сбора
  const st = f.collector_state
  if (st && PROBLEM_STATES.includes(st.code)) {
    const text = shortStateText(st.code, st.since, t, now)
    items.splice(first + f.collector.length, 0, { key: 'c-state', icon: 'alert', tone: st.tone === 'bad' ? 'danger' : 'high', text,
      title: st.mode === 'agent' && st.code !== 'error'
        ? t('Агент: {s}. Проверьте службу на сервере: systemctl status kaskan-agent', { s: text })
        : st.mode === 'cluster' && st.code !== 'error'
          ? t('Помощник в кластере: {s}. Проверьте под: kubectl -n kaskan logs deploy/kaskan-agent', { s: text })
          : t('Сбор данных: {s}. Подробности в карточке объекта', { s: text }) })
  }
  // сопоставление неполное: движки сервера упали - тревожно, только образы - мягче (подробности в карточке)
  const mi = f.match_issue
  if (mi && (mi.engines.length > 0 || mi.images.length > 0)) {
    const hard = mi.engines.length > 0
    items.splice(first, 0, { key: 'match', icon: 'alert', tone: hard ? 'danger' : 'medium', href: `#/assets/${asset.id}/packages`,
      text: hard ? t('сопоставление неполное') : t('образы проверены не полностью'),
      title: errorsLine(hard ? mi.engines : mi.images) })
  }
  if (f.containers) {
    items.push({ key: 'containers', icon: 'container', tone: 'violet',
      text: many(f.containers, ['{n} контейнер', '{n} контейнера', '{n} контейнеров']) })
  }
  if (f.pods) items.push({ key: 'pods', icon: 'container', tone: 'violet', text: many(f.pods, ['{n} под', '{n} пода', '{n} подов']) })
  if (f.hosts_up != null && asset.kind === 'network') {
    items.push({ key: 'hosts', icon: 'server', tone: 'info', text: many(f.hosts_up, ['{n} хост', '{n} хоста', '{n} хостов']),
      title: t('Хосты, ответившие при последнем скане') })
  }
  if (f.tls_not_after) {
    const days = Math.floor((Date.parse(f.tls_not_after) - now) / DAY)
    const date = fmtDay(f.tls_not_after, lang)
    items.push({ key: 'tls', icon: 'lock', tone: days < 0 ? 'danger' : days <= 14 ? 'high' : days <= 30 ? 'medium' : 'neutral',
      text: days < 0 ? t('TLS истек') : t('TLS до {date}', { date }),
      title: t('Сертификат TLS действует до {date}', { date }) })
  }
  if (f.cert_names) {
    items.push({ key: 'names', icon: 'globe', tone: 'info', text: many(f.cert_names, ['{n} имя', '{n} имени', '{n} имен']),
      title: t('Имена в журналах сертификатов') })
  }
  if (!items.length) return null
  const shown = items.length > MAX_BADGES + 1 ? items.slice(0, MAX_BADGES) : items
  const rest = items.slice(shown.length)
  return (
    <ul className="asset-badges" aria-label={t('Что на объекте')}>
      {shown.map((b) => b.href ? (
        <li key={b.key} className={`asset-badge asset-badge-link tone-${b.tone}`}>
          <a href={b.href} title={b.title}><Icon name={b.icon} size={13} />{b.text}</a>
        </li>
      ) : (
        <li key={b.key} className={`asset-badge tone-${b.tone}`} title={b.title}>
          <Icon name={b.icon} size={13} />{b.text}
        </li>
      ))}
      {rest.length > 0 && (
        <li className="asset-badge asset-badge-more" title={rest.map((b) => b.text).join(', ')}>
          <span aria-hidden="true">+{rest.length}</span>
          <span className="visually-hidden">{rest.map((b) => b.text).join(', ')}</span>
        </li>
      )}
    </ul>
  )
}
