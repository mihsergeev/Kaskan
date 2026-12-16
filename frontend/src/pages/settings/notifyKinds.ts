// Что присылать каналу: группы видов событий, быстрые наборы и короткая сводка для списка каналов.
// Чистые функции без React: их проверяет npm test (scripts/notify-kinds.test.mjs).
import type { AlertKind, Severity } from '../../api'

/** Выбор KEV у канала: off - вида kev_added нет в kinds, mine и all - значение kev_scope. */
export type KevChoice = 'off' | 'mine' | 'all'
export type KevScope = 'mine' | 'all'
export type PresetId = 'urgent' | 'recommended' | 'all'
export type GroupId = 'assets' | 'world' | 'panel'

/** Выбор в форме: виды без kev_added, KEV отдельно, порог важности. */
export type Selection = { kinds: AlertKind[]; kev: KevChoice; minSev: Severity }

export const KIND_GROUPS: { id: GroupId; title: string; kinds: AlertKind[] }[] = [
  {
    id: 'assets',
    title: 'На моих объектах',
    kinds: ['finding_new', 'vulns_new', 'fix_available', 'port_opened', 'port_closed', 'listener_new',
      'hardening_drop', 'subdomain_new', 'cluster_app_new', 'domain_expiring'],
  },
  { id: 'world', title: 'Новое в мире уязвимостей', kinds: ['hot_cve', 'kev_added', 'cve_radar'] },
  { id: 'panel', title: 'Панель', kinds: ['agent_silent', 'match_incomplete', 'backup'] },
]

export const ALL_KINDS: AlertKind[] = KIND_GROUPS.flatMap((g) => g.kinds)
const ASSET_KINDS = KIND_GROUPS[0].kinds
const PLAIN_KINDS = ALL_KINDS.filter((k) => k !== 'kev_added')

/** Пояснение одной строкой под видом события. */
export const KIND_HINT: Record<AlertKind, string> = {
  finding_new: 'Сканы нашли новую проблему: уязвимая служба, ошибка настройки, слабый TLS',
  vulns_new: 'Новые уязвимости в установленных пакетах и образах контейнеров',
  fix_available: 'Для пакета, который ждал исправления, вышла исправленная версия: его можно обновить',
  port_opened: 'На объекте появился открытый порт, которого раньше не было',
  port_closed: 'Ранее открытый порт закрылся (для сведения)',
  listener_new: 'На сервере начала слушать новая служба, открытая наружу - высокая важность',
  hardening_drop: 'Оценка защищенности сервера снизилась',
  subdomain_new: 'В журналах сертификатов появились новые имена ваших доменов',
  cluster_app_new: 'В маршрутах кластера (Ingress, HTTPRoute) появилось новое публичное имя приложения, которого нет среди сайтов',
  domain_expiring: 'Регистрация домена сайта истекает в ближайшие 30 дней',
  hot_cve: 'Уязвимость, которую уже атакуют, нашлась на ваших объектах',
  kev_added: 'CVE внесли в каталог эксплуатируемых уязвимостей CISA KEV',
  cve_radar: 'Свежие CVE по словам из списка наблюдения (раздел События)',
  agent_silent: 'Агент на сервере перестал выходить на связь или не прислал отчет после команды собирать',
  backup: 'Сбой резервного копирования базы панели и его исправление',
  match_incomplete: 'Движок сопоставления (OSV, Grype, Trivy) падает на сервере дольше 6 часов: находки не закрываются автоматически',
}

/** Самая высокая важность, с которой приходит событие этого вида: если она ниже порога канала, вид молчит. */
export const KIND_MAX_SEV: Partial<Record<AlertKind, Severity>> = {
  port_closed: 'info',
  subdomain_new: 'low',
  cluster_app_new: 'medium',
}

export const KEV_CHOICES: { id: KevChoice; label: string }[] = [
  { id: 'mine', label: 'только если CVE есть на моих объектах' },
  { id: 'all', label: 'все новые записи KEV' },
  { id: 'off', label: 'не присылать' },
]

export const PRESETS: { id: PresetId; label: string; hint: string; sel: Selection }[] = [
  {
    id: 'urgent',
    label: 'Только срочное',
    hint: 'Высокие и критичные события на объектах, горячее, KEV по моим объектам, сбой бэкапа',
    sel: {
      kinds: ['finding_new', 'vulns_new', 'port_opened', 'listener_new', 'hardening_drop', 'domain_expiring',
        'hot_cve', 'agent_silent', 'match_incomplete', 'backup'],
      kev: 'mine',
      minSev: 'high',
    },
  },
  {
    id: 'recommended',
    label: 'Рекомендуемое',
    hint: 'Все на объектах от средней важности, горячее, радар CVE, KEV по моим объектам, бэкап',
    sel: { kinds: PLAIN_KINDS, kev: 'mine', minSev: 'medium' },
  },
  {
    id: 'all',
    label: 'Все',
    hint: 'Все виды любой важности, включая все новые записи KEV',
    sel: { kinds: PLAIN_KINDS, kev: 'all', minSev: 'info' },
  },
]

const SEV_ORDER: Severity[] = ['info', 'low', 'medium', 'high', 'critical']

/** Событие этого вида не дотягивает до порога канала и не придет. */
export function belowThreshold(kind: AlertKind, minSev: Severity): boolean {
  const max = KIND_MAX_SEV[kind]
  return max !== undefined && SEV_ORDER.indexOf(max) < SEV_ORDER.indexOf(minSev)
}

function ordered(kinds: Iterable<AlertKind>): AlertKind[] {
  const set = new Set(kinds)
  return ALL_KINDS.filter((k) => set.has(k))
}

/** Канал -> выбор в форме. Пустой kinds у канала значит «все виды». */
export function fromChannel(kinds: AlertKind[], kevScope: KevScope | undefined, minSev: Severity): Selection {
  const all = kinds.length === 0
  const kev: KevChoice = all || kinds.includes('kev_added') ? (kevScope === 'all' ? 'all' : 'mine') : 'off'
  return { kinds: all ? [...PLAIN_KINDS] : ordered(kinds.filter((k) => k !== 'kev_added')), kev, minSev }
}

/** Выбор в форме -> поля канала. Все виды сразу сохраняются пустым списком: так канал получит
 * и виды, которые появятся позже. Пустой выбор - null: сохранить нечего (пустой kinds значил бы «все»). */
export function toChannel(sel: Selection): { kinds: AlertKind[]; kev_scope: KevScope; min_severity: Severity } | null {
  const kinds = ordered([...sel.kinds.filter((k) => k !== 'kev_added'), ...(sel.kev === 'off' ? [] : ['kev_added' as const])])
  if (kinds.length === 0) return null
  return {
    kinds: kinds.length === ALL_KINDS.length ? [] : kinds,
    kev_scope: sel.kev === 'all' ? 'all' : 'mine',
    min_severity: sel.minSev,
  }
}

function same(a: Selection, b: Selection): boolean {
  const x = ordered(a.kinds.filter((k) => k !== 'kev_added'))
  const y = ordered(b.kinds.filter((k) => k !== 'kev_added'))
  return a.kev === b.kev && a.minSev === b.minSev && x.length === y.length && x.every((k, i) => k === y[i])
}

/** Какой быстрый набор совпадает с выбором; null - свой выбор. */
export function presetOf(sel: Selection): PresetId | null {
  return PRESETS.find((p) => same(p.sel, sel))?.id ?? null
}

export function applyPreset(id: PresetId): Selection {
  const p = PRESETS.find((x) => x.id === id) ?? PRESETS[1]
  return { kinds: [...p.sel.kinds], kev: p.sel.kev, minSev: p.sel.minSev }
}

/** Части сводки для строки канала: ключи перевода и параметры, без React.
 * preset - название набора; иначе - что выбрано по группам, длинный список свернут в «и еще N». */
export type SummaryPart = { key: string; sev?: Severity; kinds?: AlertKind[] }

export function summarize(sel: Selection): SummaryPart[] {
  const preset = PRESETS.find((p) => same(p.sel, sel))
  if (preset) return [{ key: preset.label }]
  const parts: SummaryPart[] = [{ key: 'от: {s}', sev: sel.minSev }]
  const chosen = new Set(sel.kinds)
  const assets = ASSET_KINDS.filter((k) => chosen.has(k) && !belowThreshold(k, sel.minSev))
  const assetsAll = ASSET_KINDS.every((k) => chosen.has(k) || belowThreshold(k, sel.minSev))
  if (assets.length > 0 && assetsAll) parts.push({ key: 'все на объектах' })
  else if (assets.length > 0) parts.push({ key: 'на объектах: {list}', kinds: assets })
  if (chosen.has('hot_cve')) parts.push({ key: 'горячее' })
  if (sel.kev === 'mine') parts.push({ key: 'KEV по моим объектам' })
  if (sel.kev === 'all') parts.push({ key: 'все записи KEV' })
  if (chosen.has('cve_radar')) parts.push({ key: 'радар CVE' })
  if (chosen.has('agent_silent')) parts.push({ key: 'агент без связи' })
  if (chosen.has('match_incomplete')) parts.push({ key: 'неполное сопоставление' })
  if (chosen.has('backup')) parts.push({ key: 'бэкап' })
  return parts
}
