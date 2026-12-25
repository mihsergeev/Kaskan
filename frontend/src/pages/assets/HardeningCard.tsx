import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  assetHardening,
  deleteHardeningWaiver,
  hardeningCatalog,
  setHardeningWaiver,
  type AssetHardening,
  type HardeningCatalog,
  type HardeningResult,
  type Me,
} from '../../api'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { GradeHex } from '../../glyphs'
import { HARDENING_HINT } from './assetCounts'
import { CopyBox } from './HostPanel'
import { useI18n } from '../../i18n'

type Filter = 'fail' | 'all' | 'waived' | 'unknown'
type RowStatus = 'pass' | 'fail' | 'na' | 'unknown' | 'waived'

export const STATUS_TEXT: Record<RowStatus, string> = {
  pass: 'выполнено',
  fail: 'не выполнено',
  na: 'неприменимо',
  unknown: 'нет данных',
  waived: 'принято',
}
const STATUS_CLASS: Record<RowStatus, string> = {
  pass: 'pill pill-ok',
  fail: 'pill pill-danger',
  na: 'pill',
  unknown: 'pill',
  waived: 'pill pill-warn',
}
const WEIGHT_TEXT: Record<number, string> = { 1: 'желательно', 2: 'важно', 3: 'критично' }

export function gradeClass(grade: string): string {
  if (grade === 'A' || grade === 'B') return 'grade grade-good'
  if (grade === 'C') return 'grade grade-mid'
  return grade ? 'grade grade-bad' : 'grade'
}

function rowStatus(r: HardeningResult): RowStatus {
  return r.waiver && (r.status === 'pass' || r.status === 'fail') ? 'waived' : r.status
}

/** Мини-график балла по снимкам. */
function Spark({ points }: { points: { at: string; score: number | null }[] }) {
  const vals = points.map((p) => p.score).filter((v): v is number => v !== null)
  if (vals.length < 2) return null
  const w = 120
  const h = 32
  const step = w / (vals.length - 1)
  const line = vals.map((v, i) => `${(i * step).toFixed(1)},${(h - (v / 100) * h).toFixed(1)}`).join(' ')
  return (
    <svg className="spark" viewBox={`0 0 ${w} ${h}`} width={w} height={h} aria-hidden="true">
      <polyline points={line} fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" />
    </svg>
  )
}

/** Оценка защищенности сервера или кластера: балл, категории, проверки, принятые отклонения. */
export function HardeningCard({ assetId, me, refresh, onData, host = false }: {
  assetId: number; me: Me; refresh: number; onData?: (value: AssetHardening | null) => void
  /** сервер: в пояснении ссылка на его уязвимости пакетов (у кластера такой вкладки нет) */
  host?: boolean
}) {
  const { t, lang } = useI18n()
  const canWaive = me.role !== 'viewer'
  const [cat, setCat] = useState<HardeningCatalog | null>(null)
  const [data, setData] = useState<AssetHardening | null | undefined>(undefined)
  const [filter, setFilter] = useState<Filter>('fail')
  const [category, setCategory] = useState('')
  const [open, setOpen] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(() => {
    assetHardening(assetId).then((value) => {
      setData(value)
      onData?.(value)
      setError(null)
    }).catch((err) => { setData(null); onData?.(null); setError(errorText(err, t)) })
  }, [assetId, t, onData])
  useEffect(() => {
    hardeningCatalog().then(setCat).catch(() => {})
  }, [])
  useEffect(load, [load, refresh])

  const defs = useMemo(() => new Map((cat?.checks ?? []).map((c) => [c.id, c])), [cat])
  const catTitle = useMemo(() => new Map((cat?.categories ?? []).map((c) => [c.id, c.title[lang]])), [cat, lang])

  if (data === undefined || cat === null) return null
  if (data === null) {
    return (
      <div className="card">
        <div className="card-head"><h3>{t('Защищенность')}</h3></div>
        {error ? <p role="alert" className="form-error">{error}</p> : <p className="muted">{t('Оценка появится после первого сбора.')}</p>}
      </div>
    )
  }

  const rows = data.checks
    .map((r) => ({ r, d: defs.get(r.id), s: rowStatus(r) }))
    .filter(({ d }) => d !== undefined)
    .filter(({ d }) => !category || d!.category === category)
    .filter(({ s }) => filter === 'all' || s === filter)
    .sort((a, b) => (b.d!.weight - a.d!.weight) || a.d!.id.localeCompare(b.d!.id))
  const counts = data.counts
  const filters: [Filter, string, number | null][] = [
    ['fail', 'Не выполнено', counts.fail ?? 0],
    ['all', 'Все', null],
    ['waived', 'Принято', counts.waived ?? 0],
    ['unknown', 'Нет данных', counts.unknown ?? 0],
  ]

  async function waive(checkId: string, note: string) {
    setError(null)
    try {
      await setHardeningWaiver(assetId, checkId, note)
      load()
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  async function unwaive(checkId: string) {
    setError(null)
    try {
      await deleteHardeningWaiver(assetId, checkId)
      load()
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  return (
    <div className="card">
      <div className="card-head">
        <h3>{t('Защищенность')}</h3>
        <span className="muted small">
          {t('проверки в духе CIS')} · {t('по снимку {date}', { date: fmtDate(data.collected_at ?? data.computed_at, lang) })}
        </span>
      </div>
      <p className="muted small hard-note">
        {t(HARDENING_HINT)}
        {host && <> <a href={`#/assets/${assetId}/packages`}>{t('Уязвимости пакетов')}</a></>}
      </p>
      <div className="hard-top">
        <GradeHex grade={data.grade} score={data.score} size={52} />
        <div>
          <div className="hard-score">{data.score ?? '—'}<span className="muted small"> / 100</span></div>
          <div className="muted small">
            {t('выполнено {p} из {n}', { p: counts.pass ?? 0, n: (counts.pass ?? 0) + (counts.fail ?? 0) })}
            {(counts.waived ?? 0) > 0 && <> · {t('принято: {n}', { n: counts.waived })}</>}
          </div>
        </div>
        <Spark points={data.history} />
      </div>
      <div className="hard-cats">
        {data.categories.map((c) => (
          <button key={c.id} type="button" className={category === c.id ? 'hard-cat hard-cat-active' : 'hard-cat'}
            aria-pressed={category === c.id} onClick={() => setCategory(category === c.id ? '' : c.id)}>
            <span className="hard-cat-name">{catTitle.get(c.id) ?? c.id}</span>
            <span className="progress"><span className="progress-bar" style={{ width: `${c.score ?? 0}%` }} /></span>
            <span className="small">{c.score ?? '—'}</span>
            {c.fail > 0 && <span className="small hard-fail">{t('не выполнено: {n}', { n: c.fail })}</span>}
          </button>
        ))}
      </div>
      <div className="segmented hard-filter" role="radiogroup" aria-label={t('Что показать')}>
        {filters.map(([id, label, n]) => (
          <button key={id} type="button" role="radio" aria-checked={filter === id}
            className={filter === id ? 'seg seg-active' : 'seg'} onClick={() => setFilter(id)}>
            {t(label)}{n !== null && ` (${n})`}
          </button>
        ))}
      </div>
      {error && <p role="alert" className="form-error">{error}</p>}
      {rows.length === 0 ? (
        <p className="muted">{filter === 'fail' ? t('Все применимые проверки выполнены.') : t('Нет проверок.')}</p>
      ) : (
        <ul className="hard-list">
          {rows.map(({ r, d, s }) => (
            <li key={r.id} className={open === r.id ? 'hard-row hard-row-open' : 'hard-row'}>
              <button type="button" className="hard-row-head" aria-expanded={open === r.id}
                onClick={() => setOpen(open === r.id ? null : r.id)}>
                <span className={STATUS_CLASS[s]}>{t(STATUS_TEXT[s])}</span>
                <span className="hard-title">{d!.title[lang]}</span>
                <span className="muted small nowrap">{t(WEIGHT_TEXT[d!.weight])}</span>
              </button>
              {open === r.id && (
                <div className="hard-detail">
                  {r.evidence && <p className="mono small break">{r.evidence}</p>}
                  {r.id === 'sys.firewall' && r.evidence?.includes(NO_NET_RAW) && <NetRawHint />}
                  <p className="small"><strong>{t('Зачем')}:</strong> {d!.why[lang]}</p>
                  <p className="small"><strong>{t('Как исправить')}:</strong> {d!.fix[lang]}</p>
                  <p className="muted small mono">{r.id} · {catTitle.get(d!.category)}</p>
                  {r.waiver ? (
                    <div className="note small">
                      <strong>{t('Отклонение принято')}</strong>: {r.waiver.note}
                      <div className="muted">{r.waiver.created_by} · {fmtDate(r.waiver.created_at, lang)}</div>
                      {canWaive && <button className="ghost small-btn" onClick={() => unwaive(r.id)}>{t('Снять')}</button>}
                    </div>
                  ) : canWaive && r.status === 'fail' ? (
                    <WaiveForm onSave={(note) => waive(r.id, note)} />
                  ) : null}
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

function WaiveForm({ onSave }: { onSave: (note: string) => void }) {
  const { t } = useI18n()
  const [editing, setEditing] = useState(false)
  const [note, setNote] = useState('')
  if (!editing) {
    return <button className="ghost small-btn" onClick={() => setEditing(true)}>{t('Принять отклонение')}</button>
  }
  return (
    <div className="form-stack small">
      <label>
        {t('Почему это допустимо (видно в журнале и карточке)')}
        <input value={note} maxLength={500} onChange={(e) => setNote(e.target.value)}
          placeholder={t('например: порт закрыт внешним фаерволом')} />
      </label>
      <div className="actions">
        <button className="ghost small-btn" onClick={() => setEditing(false)}>{t('Отмена')}</button>
        <button className="small-btn" disabled={note.trim().length < 3} onClick={() => onSave(note.trim())}>{t('Принять')}</button>
      </div>
    </div>
  )
}

// метка бэкенда (app/collector/checks.py LEGACY_NO_NET_RAW): агент со старым юнитом не читает iptables-legacy
const NO_NET_RAW = 'agent lacks CAP_NET_RAW'
// drop-in переживает переустановку и самообновление; права только на чтение правил через raw-сокет
const NET_RAW_FIX = [
  'mkdir -p /etc/systemd/system/kaskan-agent.service.d',
  "printf '[Service]\\nCapabilityBoundingSet=CAP_NET_RAW\\n' > /etc/systemd/system/kaskan-agent.service.d/net-raw.conf",
  'systemctl daemon-reload && systemctl restart kaskan-agent',
].join('\n')

function NetRawHint() {
  const { t } = useI18n()
  return (
    <div className="note small">
      <p><strong>{t('Агент не может прочитать правила iptables-legacy.')}</strong>{' '}
        {t('Он поставлен до 29.11.2026, и у его службы нет права CAP_NET_RAW: самообновление меняет программу агента, но не службу. Выполните на сервере от root (или переустановите агента), затем нажмите «Проверить сейчас»:')}</p>
      <CopyBox text={NET_RAW_FIX} pre />
    </div>
  )
}
