// «Что найдено» в задаче вкладки «Задачи»: улика каждой находки группы одной строкой (backend tasks.Evidence,
// тот же текст, что tasks.evidence_parts в HTML-отчете). Данные скана - недоверенный ввод: только текст, React их
// экранирует. Чистые функции без React: их проверяет npm test (scripts/evidence-view.test.mjs).
import type { TaskEvidence } from '../../api'

type T = (s: string, p?: Record<string, string | number>) => string

export type EvidenceLine = {
  where: string
  /** что найдено: «заголовок Server: nginx/1.18.0», «nginx 1.18.0 · CVE (3): ... · исправлено в 1.20.1» */
  what: string
  /** что сделать с этим местом (у уязвимой службы), "" - общий совет задачи */
  action: string
}

const MAX_TEXT = 300

function clip(s: string, n: number): string {
  const x = (s || '').replace(/\s+/g, ' ').trim()
  return x.length <= n ? x : `${x.slice(0, n - 1)}…`
}

/** Порт из «192.0.2.10:443» (или все место, если порта нет). */
export function portOf(where: string): string {
  const i = where.lastIndexOf(':')
  return i >= 0 ? where.slice(i + 1) : where
}

export function evidenceLine(ev: TaskEvidence, t: T): EvidenceLine {
  const where = clip(ev.where, 200)
  if (ev.kind === 'header') return { where, what: t('заголовок {x}', { x: clip(`${ev.name}: ${ev.value}`, MAX_TEXT) }), action: '' }
  if (ev.kind === 'missing') return { where, what: t('нет заголовка {x}', { x: ev.name }), action: '' }
  if (ev.kind === 'service') {
    const product = [ev.name, ev.value].filter(Boolean).join(' ') || '—'
    const what = [ev.likely
      ? t('{x} (версия скрыта)', { x: ev.name || '—' })
      : ev.seen
        ? t('{x} (версия скрыта, последняя известная от {d}, не подтверждена)', { x: product, d: ev.seen })
        : product]
    if (ev.cves.length > 0) {
      const more = ev.total > ev.cves.length ? ` +${ev.total - ev.cves.length}` : ''
      what.push(t('CVE ({n}): {list}', { n: ev.total, list: ev.cves.join(', ') + more }))
    }
    if (ev.fix) what.push(t('исправлено в {x}', { x: ev.fix }))
    const name = ev.name || '—'
    const port = portOf(ev.where)
    const action = ev.likely || ev.seen
      ? t('проверьте установленную версию {name} на сервере и обновите, если она затронута', { name })
      : ev.fix && ev.value
        ? t('обновите {name} с {old} до {new} или закройте порт {port} от интернета', { name, old: ev.value, new: ev.fix, port })
        : t('обновите {name} до версии с исправлением из бюллетеня или закройте порт {port} от интернета', { name, port })
    return { where, what: what.join(' · '), action }
  }
  if (ev.kind === 'lib') {
    // JS-библиотека сайта: версия, CVE, исправление и файл; закрыть порт тут не совет - обновить библиотеку
    const what = [[ev.name, ev.value].filter(Boolean).join(' ') || '—']
    if (ev.cves.length > 0) {
      const more = ev.total > ev.cves.length ? ` +${ev.total - ev.cves.length}` : ''
      what.push(t('CVE ({n}): {list}', { n: ev.total, list: ev.cves.join(', ') + more }))
    }
    if (ev.fix) what.push(t('исправлено в {x}', { x: ev.fix }))
    if (ev.text) what.push(t('файл {x}', { x: clip(ev.text, 200) }))
    const name = ev.name || '—'
    const action = ev.fix && ev.value
      ? t('обновите {name} с {old} до {new} или новее', { name, old: ev.value, new: ev.fix })
      : t('обновите {name} до версии с исправлением из бюллетеня', { name })
    return { where, what: what.join(' · '), action }
  }
  if (ev.kind === 'ciphers') {
    const parts: string[] = []
    if (ev.items.length > 0) parts.push(t('слабые наборы шифров ({n}): {list}', { n: ev.items.length, list: ev.items.join(', ') }))
    if (ev.text) parts.push(clip(ev.text, MAX_TEXT))
    return { where, what: parts.join(' · '), action: '' }
  }
  return { where, what: ev.kind === 'place' ? '' : clip(ev.text, MAX_TEXT), action: '' }
}

/** Строки «Что найдено»: одинаковые подряд не повторяются. */
export function evidenceLines(list: TaskEvidence[] | undefined, t: T): EvidenceLine[] {
  const seen = new Set<string>()
  const out: EvidenceLine[] = []
  for (const ev of list ?? []) {
    const line = evidenceLine(ev, t)
    const key = `${line.where}|${line.what}|${line.action}`
    if (seen.has(key)) continue
    seen.add(key)
    out.push(line)
  }
  return out
}
