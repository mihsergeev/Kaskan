import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { ApiError, checkTargets, createAsset, listAssets, updateAsset, type Asset, type AssetKind, type Criticality, type Group, type Role } from '../../api'
import { useElevation } from '../../elevation'
import { ElevationCancelled, errorText } from '../../errors'
import { useI18n } from '../../i18n'
import { CRIT_LABEL, KIND_LABEL } from '../../labels'
import { Modal } from '../../Modal'
import { Icon } from '../../icons'
import { AfterAdd } from './AfterAdd'
import { AssetGroupField, useAssetGroupField } from './AssetGroupField'
import { OrbitHeader } from './OrbitHeader'
import { KIND_ICON } from './assetView'
import { looksLikeName, parseTarget, type ParsedTarget } from './targetParse'
import { tabListKeys } from '../../ui'

const KINDS: AssetKind[] = ['site', 'host', 'network', 'cluster']
const CRITS: Criticality[] = ['critical', 'high', 'medium', 'low']

const KIND_DESC: Record<AssetKind, string> = {
  site: 'Домен или URL',
  host: 'IP или хост',
  network: 'Диапазон CIDR',
  cluster: 'Kubernetes',
}

const KIND_PLACEHOLDER: Record<AssetKind, string> = {
  site: 'shop.example.com или https://example.com:8443',
  host: '203.0.113.10 или server.example.com',
  network: '192.0.2.0/24',
  cluster: 'https://k8s.example.com:6443',
}

const ACTIVE_WAIT_HINT = 'Активные проверки начнутся после разрешения администратора, пассивные - сразу.'

const KIND_NEXT: Partial<Record<AssetKind, string>> = {
  site: 'Пассивная проверка доступна сразу.',
  host: 'Коллектор для пакетов подключается на странице объекта.',
  cluster: 'Токен и CA задаются на странице объекта: панель сгенерирует роль только на чтение.',
}

const CRIT_DESC: Record<Criticality, string> = {
  critical: 'Деньги или данные клиентов. Сроки исправления короче, P1 чаще.',
  high: 'Продакшен, на котором держится работа.',
  medium: 'Внутренние сервисы и инструменты.',
  low: 'Стенды, тесты, временное.',
}

export function KindIcon({ kind }: { kind: AssetKind }) {
  return <Icon name={KIND_ICON[kind]} size={22} />
}

/** Критичность: список с цветной полосой и пояснением, что она значит. */
function CritPicker({ value, onChange, compact }: { value: Criticality; onChange: (c: Criticality) => void; compact?: boolean }) {
  const { t } = useI18n()
  return (
    <div className={compact ? 'crit-list crit-list-compact' : 'crit-list'} role="radiogroup" aria-label={t('Критичность')}>
      {CRITS.map((c) => (
        <button key={c} type="button" role="radio" aria-checked={value === c}
          className={value === c ? `crit-opt critopt-${c} crit-opt-active` : `crit-opt critopt-${c}`} onClick={() => onChange(c)}>
          <span className="crit-bar" aria-hidden="true" />
          <span className="crit-text">
            <span className="crit-name">{t(CRIT_LABEL[c])}</span>
            {!compact && <span className="crit-desc">{t(CRIT_DESC[c])}</span>}
          </span>
        </button>
      ))}
    </div>
  )
}

function parseLine(p: ParsedTarget | 'bad' | null, kind: AssetKind, t: ReturnType<typeof useI18n>['t']): { tone: string; text: string; suggest?: AssetKind } {
  if (p === null) return { tone: 'idle', text: t('Вставьте адрес: тип и порт определим сами') }
  if (p === 'bad') return { tone: 'bad', text: t('Не похоже на адрес: нужен домен, URL, IP, подсеть CIDR или адрес API Kubernetes') }
  if (!p.kinds.includes(kind)) {
    return { tone: 'warn', suggest: p.kind,
      text: t('Похоже на «{a}», а выбран тип «{b}».', { a: t(KIND_LABEL[p.kind]), b: t(KIND_LABEL[kind]) }) }
  }
  if (kind === 'site') return { tone: 'ok', text: t('Сайт {host} · {scheme} · порт {port}', { host: p.host, scheme: p.scheme ?? 'https', port: p.port ?? 443 }) }
  if (kind === 'host') return { tone: 'ok', text: t('Сервер {host}', { host: p.host }) }
  if (kind === 'network') {
    return { tone: 'ok', text: p.size ? t('Подсеть {net}, адресов: {n}', { net: p.normalized.network, n: p.size.toLocaleString('ru-RU') }) : t('Подсеть {net}', { net: p.normalized.network }) }
  }
  return { tone: 'ok', text: t('API Kubernetes {addr}', { addr: p.normalized.cluster.replace('https://', '') }) }
}

type Props = {
  asset?: Asset
  groups: Group[]
  onClose: () => void
  onSaved: (a: Asset) => void
  onExisting?: (id: number) => void
  /** после пакетного добавления: обновить список */
  onBatchDone?: () => void
  /** роль: от нее зависит, можно ли сразу подключить коллектор */
  role?: Role
  /** тип нового объекта (кнопка «Добавить сайт» на вкладке «Сайты»): сразу выбран и не меняется по адресу */
  kind?: AssetKind
}

/** Добавление и правка объекта. Тип после создания не меняется. */
export function AssetForm({ asset, groups, onClose, onSaved, onExisting, onBatchDone, role = 'operator', kind }: Props) {
  const { t } = useI18n()
  const [mode, setMode] = useState<'one' | 'batch'>('one')
  // после добавления окно не закрывается: «что сделать сейчас»
  const [added, setAdded] = useState<Asset | null>(null)
  if (added) {
    return (
      <Modal title={t('Новый объект')} onClose={() => { onBatchDone?.(); onClose() }} size="xl" bare>
        <AfterAdd asset={added} role={role} onOpen={() => onSaved(added)} onClose={() => { onBatchDone?.(); onClose() }} />
      </Modal>
    )
  }
  const modeTabs = !asset && (
    <div className="segmented asset-mode" role="tablist" aria-label={t('Режим')} onKeyDown={tabListKeys}>
      <button type="button" role="tab" aria-selected={mode === 'one'} tabIndex={mode === 'one' ? 0 : -1} className={mode === 'one' ? 'seg seg-active' : 'seg'}
        onClick={() => setMode('one')}>{t('Один объект')}</button>
      <button type="button" role="tab" aria-selected={mode === 'batch'} tabIndex={mode === 'batch' ? 0 : -1} className={mode === 'batch' ? 'seg seg-active' : 'seg'}
        onClick={() => setMode('batch')}>{t('Списком')}</button>
    </div>
  )
  return (
    <Modal title={asset ? t('Изменить объект') : t('Новый объект')} onClose={onClose} size="xl" bare={!asset && mode === 'one'}>
      {mode === 'one' || asset
        ? <SingleForm asset={asset} groups={groups} role={role} onClose={onClose} onSaved={asset ? onSaved : setAdded} onExisting={onExisting}
          kind={kind} modeTabs={modeTabs} />
        : <>{modeTabs}<BatchForm groups={groups} role={role} onClose={onClose} onSaved={onBatchDone} /></>}
    </Modal>
  )
}

/** Только админ и только для внутренней цели: явное согласие на активные проверки внутренней сети. */
function InternalCheck({ checked, onChange, many = false }: { checked: boolean; onChange: (v: boolean) => void; many?: boolean }) {
  const { t } = useI18n()
  return (
    <label className="check internal-check">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>
        {many ? t('Среди адресов есть внутренние. Это моя внутренняя сеть, разрешить проверки') : t('Это моя внутренняя сеть, разрешить проверки')}
        <span className="muted small"> - {t('без галочки по внутренним адресам идут только пассивные проверки.')}</span>
      </span>
    </label>
  )
}

/** Админу: во внутренней ли сети цели (имя - по DNS на сервере). Ключ - чтобы не показать старый ответ. */
function useInternal(items: { kind: AssetKind; target: string }[], enabled: boolean): boolean {
  const key = enabled && items.length ? JSON.stringify(items) : ''
  const [check, setCheck] = useState<{ key: string; internal: boolean } | null>(null)
  useEffect(() => {
    if (!key) return
    let current = true
    const id = window.setTimeout(() => {
      checkTargets(JSON.parse(key)).then((rows) => {
        if (current) setCheck({ key, internal: rows.some((r) => r.internal) })
      }).catch(() => {})
    }, 400)
    return () => { current = false; window.clearTimeout(id) }
  }, [key])
  return key !== '' && check?.key === key && check.internal
}

function SingleForm({ asset, groups, role = 'operator', onClose, onSaved, onExisting, kind: initialKind, modeTabs }:
  Omit<Props, 'onBatchDone'> & { modeTabs: ReactNode }) {
  const { t } = useI18n()
  // объект админа одобряется сразу (и при смене адреса): бэкенд просит подтвердить пароль
  const { run } = useElevation()
  const group = useAssetGroupField(groups, asset)
  const critDescription = useId()
  const [kind, setKind] = useState<AssetKind>(asset?.kind ?? initialKind ?? 'site')
  // пока тип не выбран руками, он следует за адресом: IP - сервер, CIDR - подсеть
  const [kindTouched, setKindTouched] = useState(!!asset || !!initialKind)
  const [name, setName] = useState(asset?.kind === 'host' && asset.name === asset.target ? '' : asset?.name ?? '')
  const [target, setTarget] = useState(asset?.target ?? '')
  // название, которое по ошибке ввели в поле адреса и форма перенесла в «Название»
  const [movedName, setMovedName] = useState('')
  const targetRef = useRef<HTMLInputElement>(null)
  const panel = asset?.system === 'panel'
  const [crit, setCrit] = useState<Criticality>(asset?.criticality ?? 'medium')
  const [tags, setTags] = useState((asset?.tags ?? []).join(' '))
  const [owner, setOwner] = useState(asset?.owner ?? '')
  const [notes, setNotes] = useState(asset?.notes ?? '')
  const [more, setMore] = useState(!!asset && !!(asset.tags.length || asset.owner || asset.notes))
  const [allowInternal, setAllowInternal] = useState(asset?.allow_internal ?? false)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const mounted = useRef(false)

  useLayoutEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])

  const parsed = useMemo(() => parseTarget(target), [target])
  const line = movedName && !target.trim()
    ? { tone: 'bad', text: t('Название «{name}» перенесли в поле справа. Введите IP или имя хоста сервера', { name: movedName }) }
    : parseLine(parsed, kind, t)
  const isAdmin = role === 'admin'
  // новая цель (или смена адреса) у админа: внутренняя ли она - тогда нужна галочка
  const targetChanged = !asset || target.trim() !== asset.target
  const checkable = parsed !== null && parsed !== 'bad' && parsed.kinds.includes(kind)
  const items = useMemo(() => (checkable ? [{ kind, target: target.trim() }] : []), [checkable, kind, target])
  const internal = useInternal(items, isAdmin && targetChanged)
  const nextHint = !asset ? (isAdmin && kind !== 'cluster' && (!internal || allowInternal)
    ? 'Стандартная и глубокая проверки будут доступны сразу.' : KIND_NEXT[kind]) : kind === 'host' || kind === 'cluster'
    ? 'После смены адреса подключение нужно настроить заново.' : undefined

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (busy || group.field.invalid) return
    setBusy(true)
    setError(null)
    const body = {
      name: name.trim() || target.trim(),
      target: target.trim(),
      criticality: crit,
      ...group.change,
      tags: tags.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean),
      owner: owner.trim(),
      notes,
    }
    const internalFlag = isAdmin && targetChanged ? { allow_internal: internal && allowInternal } : {}
    try {
      const saved = await run(() => asset
        ? updateAsset(asset.id, { ...body, ...internalFlag })
        : createAsset({ ...body, kind, ...internalFlag }))
      if (mounted.current) onSaved(saved)
    } catch (err) {
      if (!mounted.current) return
      if (!asset && onExisting && err instanceof ApiError && err.existingAssetId !== undefined) {
        onExisting(err.existingAssetId)
        return
      }
      setError(errorText(err, t))
      setBusy(false)
    }
  }

  const nameField = kind === 'host' ? (
    <label className="target-field">
      <span>{t(panel ? 'Название' : 'Название сервера')} <span className="small muted">{t('(необязательно)')}</span></span>
      <input className="asset-server-name-input" value={name} onChange={(e) => setName(e.target.value)}
        maxLength={128} placeholder={t('Например, сервер БД')} />
    </label>
  ) : (
    <label>
      {t('Название')}
      <input value={name} onChange={(e) => setName(e.target.value)} placeholder={t('по умолчанию - адрес')} />
    </label>
  )
  const extraFields = (
    <>
      <button type="button" className="more-toggle" aria-expanded={more} onClick={() => setMore(!more)}>
        <Icon name="chevronRight" size={16} className={more ? 'chev chev-open' : 'chev'} />
        {t('Теги, ответственный, заметки')}
      </button>
      {more && (
        <>
          <div className="form-row">
            <label>
              {t('Теги')}
              <input value={tags} onChange={(e) => setTags(e.target.value)} placeholder="prod web" />
            </label>
            <label>
              {t('Ответственный')}
              <input value={owner} onChange={(e) => setOwner(e.target.value)} />
            </label>
          </div>
          <label>
            {t('Заметки')}
            <textarea value={notes} onChange={(e) => setNotes(e.target.value)} rows={3} maxLength={5000} />
          </label>
        </>
      )}
    </>
  )

  return (
    <form className={asset ? 'form-stack asset-form' : 'form-stack asset-form orbit-form'} onSubmit={submit}>
      {!asset ? (
        <>
          <OrbitHeader step={1} title={t('Добавить объект')} kind={kind}>
            {t('Добавьте сайт, сервер, подсеть или кластер.')}
          </OrbitHeader>
          {modeTabs}
          <div className="kind-cards" role="radiogroup" aria-label={t('Тип')}>
            {KINDS.map((k) => (
              <button key={k} type="button" role="radio" aria-checked={kind === k}
                className="kind-card" onClick={() => { setKind(k); setKindTouched(true) }}>
                <span className={`kind-icon orbit-kind-${k}`}><Icon name={KIND_ICON[k]} size={17} /></span>
                <span className="kind-title">{t(KIND_LABEL[k])}</span>
                <span className="kind-desc">{t(KIND_DESC[k])}</span>
                {kind === k && <Icon name="check" size={14} className="orbit-kind-check" />}
              </button>
            ))}
          </div>
        </>
      ) : (
        <div className="kind-fixed">
          <span className="kind-icon kind-icon-sm"><KindIcon kind={kind} /></span>
          <span>{t(panel ? 'Эта панель' : KIND_LABEL[kind])}</span>
        </div>
      )}

      <div className={!asset ? 'orbit-fields' : kind === 'host' ? 'asset-address-fields' : undefined}>
        {/* у объекта панели адрес служебный (kaskan-panel.invalid): его не показываем и не меняем */}
        {!panel && <label className="target-field">
          {t('Адрес')}
          <input ref={targetRef} className="target-input" value={target} required autoFocus={!asset}
            onBlur={() => {
              // промахнулись полем: имя сервера ушло в адрес. Переносим в «Название» и возвращаем курсор в адрес
              if (asset || kind !== 'host' || name.trim() || !looksLikeName(target)) return
              setName(target.trim())
              setMovedName(target.trim())
              setTarget('')
              requestAnimationFrame(() => targetRef.current?.focus())
            }}
            onChange={(e) => {
              setMovedName('')
              setTarget(e.target.value)
              const p = parseTarget(e.target.value)
              if (!kindTouched && p && p !== 'bad') setKind(p.kind)
            }}
            autoComplete="off" spellCheck={false} placeholder={t(KIND_PLACEHOLDER[kind])} />
          <span className={`parse-line parse-${line.tone}`} role="status">
            <span className="parse-dot" aria-hidden="true" />
            <span>{line.text}</span>
            {line.suggest && !asset && (
              <button type="button" className="link" onClick={() => { setKind(line.suggest!); setKindTouched(true) }}>
                {t('Переключить на «{k}»', { k: t(KIND_LABEL[line.suggest]) })}
              </button>
            )}
          </span>
        </label>}
        {(!asset || kind === 'host') && nameField}
      </div>

      {asset ? (
        <div className="asset-form-cols">
          <div className="form-stack">
            <span className="field-label" id="crit-label">{t('Критичность')}</span>
            <CritPicker value={crit} onChange={setCrit} />
            <span className="muted small">{t('Влияет на приоритет уязвимостей и сроки исправления.')}</span>
          </div>
          <div className="form-stack">
            <AssetGroupField {...group.field} disabled={busy} />
            {kind !== 'host' && nameField}
            {extraFields}
          </div>
        </div>
      ) : (
        <>
          <div className="orbit-fields">
            <div>
              <label>
                {t('Критичность')}
                <select value={crit} aria-describedby={critDescription} onChange={(e) => setCrit(e.target.value as Criticality)}>
                  {CRITS.map((c) => <option key={c} value={c}>{t(CRIT_LABEL[c])}</option>)}
                </select>
              </label>
              <span id={critDescription} className="muted small">{t(CRIT_DESC[crit])}</span>
            </div>
            <AssetGroupField {...group.field} disabled={busy} />
          </div>
          {extraFields}
        </>
      )}

      {isAdmin && targetChanged && internal && <InternalCheck checked={allowInternal} onChange={setAllowInternal} />}
      {error && <p role="alert" className="form-error">{error}</p>}
      <div className="asset-form-foot">
        <p className="muted small">{!isAdmin && targetChanged && t(ACTIVE_WAIT_HINT)}{nextHint && <> {t(nextHint)}</>}</p>
        <div className="actions">
          <button type="button" className="ghost" onClick={onClose}>{t('Отмена')}</button>
          <button type="submit" disabled={busy || group.field.invalid || parsed === null || parsed === 'bad'}>
            {asset ? t('Сохранить') : t('Добавить объект')}
            {!asset && <Icon name="arrowRight" size={16} />}
          </button>
        </div>
      </div>
    </form>
  )
}

type Row = { line: string; parsed: ParsedTarget | null; kind: AssetKind | null; state: 'ok' | 'bad' | 'exists' | 'dup' }
type Result = { status: 'added' | 'failed'; error?: string }

function BatchForm({ groups, role, onClose, onSaved }: { groups: Group[]; role: Role; onClose: () => void; onSaved?: () => void }) {
  const { t } = useI18n()
  const { run } = useElevation()
  const group = useAssetGroupField(groups)
  const [text, setText] = useState('')
  const [crit, setCrit] = useState<Criticality>('medium')
  const [tags, setTags] = useState('')
  const [kinds, setKinds] = useState<Record<number, AssetKind>>({})
  const [existing, setExisting] = useState<Set<string>>(new Set())
  const [results, setResults] = useState<Record<number, Result> | null>(null)
  const [busy, setBusy] = useState(false)
  const [allowInternal, setAllowInternal] = useState(false)

  useEffect(() => {
    listAssets().then((all) => setExisting(new Set(all.map((a) => `${a.kind}:${a.target.toLowerCase()}`)))).catch(() => {})
  }, [])

  const rows: Row[] = useMemo(() => {
    const seen = new Set<string>()
    return text.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#')).slice(0, 200).map((line, i) => {
      const p = parseTarget(line)
      if (p === null || p === 'bad') return { line, parsed: null, kind: null, state: 'bad' as const }
      const kind = kinds[i] && p.kinds.includes(kinds[i]) ? kinds[i] : p.kind
      const key = `${kind}:${p.normalized[kind].toLowerCase()}`
      const state = existing.has(key) ? 'exists' as const : seen.has(key) ? 'dup' as const : 'ok' as const
      seen.add(key)
      return { line, parsed: p, kind, state }
    })
  }, [text, kinds, existing])

  const ready = rows.filter((r) => r.state === 'ok')
  const done = results !== null
  const items = useMemo(() => rows.filter((r) => r.state === 'ok' && r.kind)
    .map((r) => ({ kind: r.kind as AssetKind, target: r.line })), [rows])
  const internal = useInternal(items, role === 'admin')

  async function submit() {
    if (busy || group.field.invalid) return
    setBusy(true)
    const out: Record<number, Result> = {}
    const tagList = tags.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean)
    let groupInput = group.change
    for (const [i, r] of rows.entries()) {
      const kind = r.kind
      if (r.state !== 'ok' || !kind) continue
      try {
        const asset = await run(() => createAsset({ kind, target: r.line, name: r.line, criticality: crit,
          ...groupInput, tags: tagList, owner: '', notes: '',
          // сервер сохранит флаг только у внутренних целей
          ...(role === 'admin' && internal && allowInternal ? { allow_internal: true } : {}) }))
        if (groupInput.group_name && asset.group_id != null) groupInput = { group_id: asset.group_id }
        out[i] = { status: 'added' }
      } catch (err) {
        // пароль не подтвердили: остальные строки не добавляются (иначе окно спрашивало бы на каждой)
        if (err instanceof ElevationCancelled) break
        out[i] = { status: 'failed', error: errorText(err, t) }
      }
      setResults({ ...out })
    }
    setResults({ ...out })
    setBusy(false)
    if (Object.values(out).some((result) => result.status === 'added')) onSaved?.()
  }

  const stateText = (r: Row, i: number): [string, string] => {
    const res = results?.[i]
    if (res) return res.status === 'added' ? ['ok', t('добавлен')] : ['bad', res.error ?? t('ошибка')]
    if (r.state === 'bad') return ['bad', t('не адрес')]
    if (r.state === 'exists') return ['skip', t('уже есть')]
    if (r.state === 'dup') return ['skip', t('повтор')]
    return ['ok', t('добавим')]
  }
  const added = results ? Object.values(results).filter((r) => r.status === 'added').length : 0

  return (
    <div className="form-stack asset-form">
      <div className="batch-grid">
        <label className="batch-input">
          {t('Адреса, по одному в строке')}
          <textarea value={text} onChange={(e) => { setText(e.target.value); setResults(null) }} spellCheck={false} disabled={busy}
            placeholder={'shop.example.com\n203.0.113.10\n192.0.2.0/24\nhttps://k8s.example.com:6443'} />
          <span className="muted small">{t('Тип определяется сам, его можно поменять в таблице. Пустые строки и строки с # пропускаются, за раз не больше 200.')}</span>
          {role !== 'admin' && <span className="muted small">{t(ACTIVE_WAIT_HINT)}</span>}
        </label>
        <div className="batch-table-wrap">
          {rows.length === 0 ? (
            <p className="muted batch-empty">{t('Здесь появится разбор: тип каждого адреса и что с ним будет.')}</p>
          ) : (
            <table className="data batch-table">
              <thead>
                <tr><th>{t('Адрес')}</th><th>{t('Тип')}</th><th>{t('Состояние')}</th></tr>
              </thead>
              <tbody>
                {rows.map((r, i) => {
                  const [tone, label] = stateText(r, i)
                  return (
                    <tr key={i}>
                      <td className="mono batch-addr">{r.line}</td>
                      <td>
                        {r.parsed && r.kind && r.parsed.kinds.length > 1 && !done ? (
                          <select value={r.kind} aria-label={t('Тип')} onChange={(e) => setKinds({ ...kinds, [i]: e.target.value as AssetKind })}>
                            {r.parsed.kinds.map((k) => <option key={k} value={k}>{t(KIND_LABEL[k])}</option>)}
                          </select>
                        ) : r.kind ? t(KIND_LABEL[r.kind]) : '—'}
                      </td>
                      <td><span className={`parse-line parse-${tone}`}><span className="parse-dot" aria-hidden="true" />{label}</span></td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <div className="batch-common">
        <div className="form-stack">
          <span className="field-label">{t('Критичность для всех')}</span>
          <CritPicker value={crit} onChange={setCrit} compact />
        </div>
        <AssetGroupField {...group.field} disabled={busy} />
        <label>
          {t('Теги')}
          <input value={tags} onChange={(e) => setTags(e.target.value)} placeholder="import" />
        </label>
      </div>
      {role === 'admin' && internal && <InternalCheck checked={allowInternal} onChange={setAllowInternal} many />}

      <div className="asset-form-foot">
        <p className="small">
          {done
            ? t('Добавлено {n} из {m}', { n: added, m: ready.length })
            : t('Будет добавлено {n} из {m}', { n: ready.length, m: rows.length })}
        </p>
        <div className="actions">
          {done ? (
            <button type="button" onClick={onClose} disabled={busy}>{t('Готово')}</button>
          ) : (
            <>
              <button type="button" className="ghost" onClick={onClose} disabled={busy}>{t('Отмена')}</button>
              <button type="button" onClick={submit} disabled={busy || group.field.invalid || ready.length === 0}>
                {busy ? t('Добавляем…') : ready.length ? t('Добавить {n}', { n: ready.length }) : t('Добавить')}
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  )
}
