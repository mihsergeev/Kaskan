import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from 'react'
import {
  assetShowPreview, clearAssetShow, clearGroupShow, getShowSettings, groupShowPreview, setAssetShow, setGroupShow,
  type Asset, type Group, type Severity, type ShowInput, type ShowLevel, type ShowPreview, type ShowThreshold,
  type ShowValue,
} from '../../api'
import { errorText } from '../../errors'
import { fmtDay, pluralKey } from '../../format'
import { SeverityMark } from '../../glyphs'
import { Icon, IconChip } from '../../icons'
import { useI18n, type Lang } from '../../i18n'
import { Modal } from '../../Modal'

type T = (s: string, p?: Record<string, string | number>) => string

export const SHOW_LEVELS: ShowLevel[] = ['all', 'medium', 'high', 'critical', 'pause']
export const LEVEL_LABEL: Record<ShowLevel, string> = {
  all: 'Все', medium: 'Средние и выше', high: 'Высокие и выше', critical: 'Только критичные', pause: 'Пауза',
}
/** со строчной - внутри фразы: «по умолчанию: средние и выше» */
export const LEVEL_LOWER: Record<ShowLevel, string> = {
  all: 'все', medium: 'средние и выше', high: 'высокие и выше', critical: 'только критичные', pause: 'пауза',
}
/** коротко - значок в списке объектов */
const LEVEL_SHORT: Record<ShowLevel, string> = {
  all: 'все', medium: 'от средних', high: 'от высоких', critical: 'только критичные', pause: 'пауза',
}
const LEVEL_MARKS: Record<ShowThreshold, Severity[]> = {
  all: ['critical', 'high', 'medium', 'low'], medium: ['critical', 'high', 'medium'], high: ['critical', 'high'],
  critical: ['critical'],
}
/** какие приоритеты уязвимостей пакетов видны на уровне (находки сканов - по важности) */
export const LEVEL_PRIO: Record<ShowThreshold, string> = { all: '', medium: 'P1-P3', high: 'P1-P2', critical: 'P1' }
export const FINDINGS_FORMS = ['{n} находка', '{n} находки', '{n} находок'] as const

type Span = 'forever' | '7' | '30' | 'date'
const SPANS: [Span, string][] = [['forever', 'Пока не сниму'], ['7', '7 дней'], ['30', '30 дней'], ['date', 'До даты…']]
const DAY = 86_400_000

function isoDate(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

/** «до 02.12» или «постоянно». */
export function untilText(until: string | null, t: T, lang: Lang): string {
  return until ? t('до {date}', { date: fmtDay(until, lang) }) : t('постоянно')
}

/** Откуда уровень: общий порог или группа. */
export function sourceText(source: 'group' | 'global', groupName: string, t: T): string {
  return source === 'group' ? t('группа {g}', { g: groupName }) : t('общий порог')
}

/** Подпись кнопки в шапке карточки: свое значение коротко, иначе «Что показывать». */
export function showButtonLabel(asset: Asset, t: T, lang: Lang): string {
  const s = asset.show
  if (!s || s.source !== 'own') return t('Что показывать')
  if (s.level === 'pause') return s.until ? t('Пауза до {d}', { d: fmtDay(s.until, lang) }) : t('Пауза')
  return t(LEVEL_LABEL[s.level])
}

/** Значок в списке объектов: свое значение объекта (унаследованное не показывается, чтобы не шуметь). */
export function ShowBadge({ asset }: { asset: Asset }) {
  const { t, lang } = useI18n()
  const s = asset.show
  if (!s || s.source !== 'own') return null
  const pause = s.level === 'pause'
  const text = pause && s.until ? t('пауза до {d}', { d: fmtDay(s.until, lang) }) : t(LEVEL_SHORT[s.level])
  const title = [
    pause ? t('Объект на паузе: находки и оповещения не показываются') : t('Свой порог: {what}', { what: t(LEVEL_LOWER[s.level]) }),
    untilText(s.until, t, lang),
    asset.muted_open > 0 ? t('скрыто находок: {n}', { n: asset.muted_open }) : '',
    s.reason,
  ].filter(Boolean).join(' · ')
  return (
    <span className={pause ? 'show-badge show-badge-pause' : 'show-badge'} title={title}>
      <Icon name={pause ? 'pause' : 'filter'} size={13} />{text}
      <span className="visually-hidden">{title}</span>
    </span>
  )
}

/** Плашка в карточке: свой порог объекта или пауза (в том числе от группы). Унаследованный порог - без плашки. */
export function ShowBanner({ asset, canEdit, onEdit, onShowHidden, onChanged }: {
  asset: Asset
  canEdit: boolean
  onEdit: () => void
  onShowHidden: () => void
  onChanged: (a: Asset) => void
}) {
  const { t, lang } = useI18n()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const s = asset.show
  if (!s || s.source === 'global' || (s.source === 'group' && s.level !== 'pause')) return null
  const pause = s.level === 'pause'
  const own = s.source === 'own'
  const day = s.until ? fmtDay(s.until, lang) : ''

  async function resume() {
    setBusy(true)
    setError(null)
    try {
      onChanged(await clearAssetShow(asset.id))
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  let head: string
  let text: string
  if (pause) {
    head = own
      ? (day ? t('Объект на паузе до {d}.', { d: day }) : t('Объект на паузе.'))
      : (day ? t('Группа {g} на паузе до {d}.', { g: s.group_name, d: day }) : t('Группа {g} на паузе.', { g: s.group_name }))
    text = t('Проверки идут, находки и оповещения не показываются.')
  } else {
    head = s.level === 'all' ? t('Показываются все находки.') : t('Показываются {what}.', { what: t(LEVEL_LOWER[s.level]) })
    text = s.level === 'all'
      ? t('Свое значение объекта вместо «{what}» ({src}).', {
        what: t(LEVEL_LOWER[s.inherited]), src: sourceText(s.inherited_source, s.inherited_group_name, t) })
      : asset.muted_open > 0
        ? t(pluralKey(asset.muted_open, lang, ['Скрыта {n} находка ниже порога.', 'Скрыто {n} находки ниже порога.',
          'Скрыто {n} находок ниже порога.']), { n: asset.muted_open })
        : t('Ниже порога ничего не скрыто.')
  }
  const who = s.by ? t('Установил {who} {date}, {until}.', {
    who: s.by, date: fmtDay(s.at, lang), until: untilText(s.until, t, lang) }) : ''
  const reason = s.reason ? t('Причина: {r}.', { r: s.reason }) : ''

  return (
    <div className={pause ? 'show-banner show-banner-pause' : 'show-banner'} role="status">
      <Icon name={pause ? 'pause' : 'filter'} size={20} className="show-banner-icon" />
      <div className="show-banner-body">
        <strong>{head}</strong>{' '}
        <span className="muted">{[text, who, reason].filter(Boolean).join(' ')}</span>
        {error && <span role="alert" className="form-error">{error}</span>}
      </div>
      <div className="actions show-banner-actions">
        {!pause && asset.muted_open > 0 && <button type="button" className="link" onClick={onShowHidden}>{t('Показать скрытые')}</button>}
        {canEdit && pause && own
          ? <button type="button" className="show-resume" onClick={resume} disabled={busy}>{t('Снять паузу объекта')}</button>
          : canEdit && <button type="button" className="ghost small-btn" onClick={onEdit} disabled={busy}>{t('Изменить')}</button>}
      </div>
    </div>
  )
}

type Inherited = { level: ShowLevel; source: 'group' | 'global'; groupName: string }

/** Диалог «Что показывать»: 5 уровней карточками со счетчиками, срок и причина. */
function ShowDialog({ title, intro, own, inherited, loadPreview, save, onClose }: {
  title: string
  intro: string
  own: ShowValue | null
  /** что действует без своего значения; null - еще грузится */
  inherited: Inherited | null
  loadPreview: () => Promise<ShowPreview>
  /** null - снять свое значение (наследовать) */
  save: (body: ShowInput | null) => Promise<void>
  onClose: () => void
}) {
  const { t, lang } = useI18n()
  const [choice, setChoice] = useState<ShowLevel | 'inherit'>(own ? own.level : 'inherit')
  const [span, setSpan] = useState<Span>(own?.until ? 'date' : 'forever')
  const [date, setDate] = useState(own?.until ? isoDate(new Date(own.until)) : '')
  const [reason, setReason] = useState(own?.reason ?? '')
  const [preview, setPreview] = useState<ShowPreview | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const cards = useRef<(HTMLButtonElement | null)[]>([])
  const tomorrow = isoDate(new Date(Date.now() + DAY))

  useEffect(() => {
    let current = true
    loadPreview().then((p) => { if (current) setPreview(p) }).catch(() => {})
    return () => { current = false }
  }, [loadPreview])

  const level: ShowLevel | null = choice === 'inherit' ? inherited?.level ?? null : choice
  // карточка с уровнем «по умолчанию» означает «наследовать»: свое значение, равное ему, ничего не меняет
  function pick(l: ShowLevel) {
    setChoice(inherited && l === inherited.level ? 'inherit' : l)
  }
  function onKey(e: KeyboardEvent<HTMLDivElement>) {
    const i = SHOW_LEVELS.indexOf(level ?? 'all')
    const step = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 0
    const next = e.key === 'Home' ? 0 : e.key === 'End' ? SHOW_LEVELS.length - 1
      : step ? (i + step + SHOW_LEVELS.length) % SHOW_LEVELS.length : -1
    if (next < 0) return
    e.preventDefault()
    pick(SHOW_LEVELS[next])
    cards.current[next]?.focus()
  }

  function count(l: ShowLevel): string {
    if (l === 'pause') return t('ничего не видно')
    if (!preview) return '…'
    const n = preview.levels[l]
    const prio = LEVEL_PRIO[l]
    return t(pluralKey(n, lang, FINDINGS_FORMS), { n }) + (prio ? ` · ${prio}` : '')
  }

  const total = preview?.total ?? 0
  const visible = level === null || level === 'pause' ? 0 : preview?.levels[level] ?? 0
  const share = total ? Math.round((visible / total) * 100) : 0

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (choice === 'inherit') {
      if (!own) {
        onClose()
        return
      }
      setBusy(true)
      setError(null)
      try {
        await save(null)
      } catch (err) {
        setError(errorText(err, t))
        setBusy(false)
      }
      return
    }
    let until: string | null = null
    if (span === 'date') {
      const end = date ? new Date(`${date}T23:59:59`) : null
      if (!end || Number.isNaN(end.getTime()) || end.getTime() <= Date.now()) {
        setError(t('Выберите дату в будущем'))
        return
      }
      until = end.toISOString()
    } else if (span !== 'forever') {
      until = new Date(Date.now() + Number(span) * DAY).toISOString()
    }
    setBusy(true)
    setError(null)
    try {
      await save({ level: choice, until, reason: reason.trim() })
    } catch (err) {
      setError(errorText(err, t))
      setBusy(false)
    }
  }

  const resetLabel = inherited?.source === 'group' ? t('Сбросить к группе') : t('Сбросить к общему')
  return (
    <Modal title={title} onClose={onClose} wide bare>
      <form className="show-dialog" onSubmit={submit}>
        <div className="show-dialog-head">
          <IconChip name="filter" />
          <div>
            <h2>{title}</h2>
            <p className="muted small">{intro}</p>
          </div>
        </div>
        <div className="show-levels" role="radiogroup" aria-label={t('Что показывать')} onKeyDown={onKey}>
          {SHOW_LEVELS.map((l, i) => {
            const checked = l === level
            return (
              <button key={l} ref={(el) => { cards.current[i] = el }} type="button" role="radio" aria-checked={checked}
                tabIndex={checked || (level === null && i === 0) ? 0 : -1}
                className={`show-level${checked ? ' show-level-on' : ''}${l === 'pause' ? ' show-level-pause' : ''}`}
                onClick={() => pick(l)}>
                <span className="show-level-marks" aria-hidden="true">
                  {l === 'pause' ? <Icon name="pause" size={14} />
                    : LEVEL_MARKS[l].map((m) => <SeverityMark key={m} level={m} size={11} decorative />)}
                </span>
                <span className="show-level-name">{t(LEVEL_LABEL[l])}</span>
                <span className="show-level-count">{count(l)}</span>
                {inherited && l === inherited.level && <span className="show-level-default">{t('по умолчанию')}</span>}
              </button>
            )
          })}
        </div>
        <p className="show-default small muted">
          {inherited ? t('По умолчанию: {what} ({src}).', {
            what: t(LEVEL_LOWER[inherited.level]), src: sourceText(inherited.source, inherited.groupName, t) }) : '…'}
          {choice !== 'inherit' && inherited && <> <button type="button" className="link" onClick={() => setChoice('inherit')}>{resetLabel}</button></>}
        </p>
        <div className="show-meter">
          <span className="show-meter-bar" aria-hidden="true"><span style={{ width: `${share}%` }} /></span>
          <span>
            {level === 'pause'
              ? t('Ничего не будет видно, оповещений не будет. Проверки идут как обычно.')
              : preview ? <>{t('Будет видно')} <b>{t('{n} из {m}', { n: visible, m: total })}</b>. {t('Оповещения - только по ним.')}</> : '…'}
          </span>
        </div>
        {choice !== 'inherit' && <>
          <fieldset className="show-fieldset">
            <legend>{t('Как долго')}</legend>
            <div className="segmented" role="radiogroup" aria-label={t('Как долго')}>
              {SPANS.map(([s, label]) => (
                <button key={s} type="button" role="radio" aria-checked={span === s}
                  className={span === s ? 'seg seg-active' : 'seg'} onClick={() => setSpan(s)}>{t(label)}</button>
              ))}
            </div>
            {span === 'date' && <input type="date" value={date} min={tomorrow} aria-label={t('До даты')}
              onChange={(e) => setDate(e.target.value)} required />}
          </fieldset>
          <label>
            {t('Зачем (необязательно)')}
            <input type="text" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500}
              placeholder={t('например, тестовый сервер: мелочь не интересна')} />
          </label>
        </>}
        {error && <p role="alert" className="form-error">{error}</p>}
        <div className="actions">
          <button type="button" className="ghost" onClick={onClose}>{t('Отмена')}</button>
          <button type="submit" disabled={busy || inherited === null}>{t('Применить')}</button>
        </div>
      </form>
    </Modal>
  )
}

/** Что показывать по объекту. */
export function AssetShowDialog({ asset, onClose, onSaved }: {
  asset: Asset
  onClose: () => void
  onSaved: (a: Asset) => void
}) {
  const { t } = useI18n()
  const s = asset.show
  const id = asset.id
  const [loadPreview] = useState(() => () => assetShowPreview(id))
  return (
    <ShowDialog title={t('Что показывать по {name}', { name: asset.name })}
      intro={t('Проверки идут как обычно. Ниже порога находки не видны в списках, отчетах и оповещениях, но хранятся.')}
      own={s?.source === 'own' ? s : null}
      inherited={s ? { level: s.inherited, source: s.inherited_source, groupName: s.inherited_group_name }
        : { level: 'all', source: 'global', groupName: '' }}
      loadPreview={loadPreview}
      save={async (body) => onSaved(body ? await setAssetShow(id, body) : await clearAssetShow(id))}
      onClose={onClose} />
  )
}

/** Что показывать в группе: действует на объекты группы и подгрупп без своего значения. */
export function GroupShowDialog({ group, groups, onClose, onSaved }: {
  group: Group
  /** все группы: от кого группа наследует */
  groups: Group[]
  onClose: () => void
  onSaved: (g: Group) => void
}) {
  const { t } = useI18n()
  const [inherited, setInherited] = useState<Inherited | null>(null)
  const id = group.id
  const [loadPreview] = useState(() => () => groupShowPreview(id))
  useEffect(() => {
    const byId = new Map(groups.map((g) => [g.id, g]))
    const seen = new Set<number>()
    let parent = group.parent_id !== null ? byId.get(group.parent_id) : undefined
    while (parent && !seen.has(parent.id)) {
      seen.add(parent.id)
      if (parent.show) {
        setInherited({ level: parent.show.level, source: 'group', groupName: parent.name })
        return
      }
      parent = parent.parent_id !== null ? byId.get(parent.parent_id) : undefined
    }
    let current = true
    getShowSettings().then((s) => { if (current) setInherited({ level: s.level, source: 'global', groupName: '' }) })
      .catch(() => { if (current) setInherited({ level: 'all', source: 'global', groupName: '' }) })
    return () => { current = false }
  }, [group.parent_id, groups])
  return (
    <ShowDialog title={t('Что показывать в группе {name}', { name: group.name })}
      intro={t('Действует на объекты группы и подгрупп без своего значения. Проверки идут как обычно, скрытые находки хранятся.')}
      own={group.show ?? null}
      inherited={inherited}
      loadPreview={loadPreview}
      save={async (body) => onSaved(body ? await setGroupShow(id, body) : await clearGroupShow(id))}
      onClose={onClose} />
  )
}
