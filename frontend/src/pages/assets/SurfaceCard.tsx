import { useEffect, useState } from 'react'
import {
  ApiError, assetSurface, surfaceAdd, surfaceResolve,
  type Me, type Surface, type SurfaceAddResult, type SurfaceDns, type SurfaceName,
} from '../../api'
import { useElevation } from '../../elevation'
import { ERROR_TEXT, errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { Modal } from '../../Modal'
import {
  canAddName, DNS_STATE_HINT, DNS_STATE_TEXT, filterCounts, filterNames, goneFromCluster, lastResolved,
  latestClusterSeen, MAX_ADD, NOT_PUBLIC_HINT, NOT_PUBLIC_TEXT, pruneSelection, scanState, SKIP_REASON_TEXT,
  surfaceFilters, toggleAll, type SurfaceFilter,
} from './surfaceView'
import './SurfaceCard.css'

const PAGE = 20

const DNS_PILL: Record<Exclude<SurfaceDns['state'], 'public'>, string> = {
  private: 'pill pill-info',
  forbidden: 'pill pill-warn',
  none: 'pill pill-muted',
  error: 'pill pill-warn',
}

/** Поверхность атаки сайта (имена из журналов сертификатов и срок регистрации домена) или кластера (имена
 *  приложений из маршрутов Ingress и HTTPRoute) и куда эти имена резолвятся. Имена сами не сканируются:
 *  админ отмечает нужные и добавляет их объектами-сайтами. Данные crt.sh, снимка кластера и DNS -
 *  недоверенный ввод, выводятся только текстом. */
export function SurfaceCard({ assetId, me, refresh }: { assetId: number; me: Me; refresh: number }) {
  const { t, lang } = useI18n()
  const [s, setS] = useState<Surface | null>(null)
  const [reload, setReload] = useState(0)
  const [all, setAll] = useState(false)
  const [filter, setFilter] = useState<SurfaceFilter>('all')
  const [selected, setSelected] = useState<Set<string>>(() => new Set())
  const [resolving, setResolving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [adding, setAdding] = useState<string[] | null>(null)

  useEffect(() => {
    let current = true
    assetSurface(assetId).then((v) => {
      if (!current) return
      setS(v)
      setSelected((prev) => pruneSelection(prev, v.names ?? []))
    }).catch(() => { if (current) setS(null) })
    return () => { current = false }
  }, [assetId, refresh, reload])

  const cluster = s?.asset_kind === 'cluster'
  if (!s || (!s.domain && !cluster)) return null
  const canResolve = me.role !== 'viewer'
  const pick = s.can_add === true
  const days = s.expires_at ? Math.floor((new Date(s.expires_at).getTime() - Date.now()) / 86400000) : null
  const counts = filterCounts(s.names)
  const rows = filterNames(s.names, filter)
  const shown = all ? rows : rows.slice(0, PAGE)
  const addable = rows.filter(canAddName)
  const pickedHere = addable.filter((n) => selected.has(n.name)).length
  const n = selected.size
  const tooMany = n > MAX_ADD
  const resolved = lastResolved(s.names)
  const unchecked = s.names.some((x) => !x.not_public) && s.names.every((x) => !x.dns)
  const latest = latestClusterSeen(s.names)
  const filters = surfaceFilters(cluster)

  async function resolve() {
    if (resolving) return
    setResolving(true)
    setError(null)
    try {
      const next = await surfaceResolve(assetId)
      setS(next)
      setSelected((prev) => pruneSelection(prev, next.names ?? []))
    } catch (err) {
      setError(err instanceof ApiError && err.status === 429
        ? t('DNS проверяли меньше минуты назад, повторите через минуту.') : errorText(err, t))
    } finally {
      setResolving(false)
    }
  }

  function toggle(name: string) {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(name)) next.delete(name)
      else next.add(name)
      return next
    })
  }

  return (
    <div className="card surface-card">
      <div className="card-head">
        <h3>{t('Поверхность атаки')}</h3>
        <span className="muted small">{cluster
          ? t('пассивно: имена из маршрутов кластера (Ingress, HTTPRoute), к приложениям запросов нет')
          : t('пассивно: журналы сертификатов (crt.sh) и RDAP, к сайту запросов нет')}</span>
      </div>
      {cluster ? (
        <dl className="kv">
          <dt>{t('Имена в маршрутах')}</dt>
          <dd>{s.names.length === 0 ? <span className="muted">{t('пока нет: маршруты приходят со снимком кластера')}</span> : s.names.length}</dd>
          {s.names.length > 0 && <>
            <dt>{t('DNS проверен')}</dt>
            <dd>{resolved ? fmtDate(resolved, lang) : <span className="muted">{t('еще не проверялся')}</span>}</dd>
          </>}
        </dl>
      ) : (
        <dl className="kv">
          <dt>{t('Домен')}</dt><dd className="mono break">{s.domain}</dd>
          <dt>{t('Регистрация до')}</dt>
          <dd>
            {s.expires_at ? (<>
              {fmtDate(s.expires_at, lang)}{' '}
              {days !== null && days <= 30 && <span className={days <= 7 ? 'pill pill-danger' : 'pill pill-warn'}>{days < 0 ? t('истекла') : t('осталось {n} дн.', { n: days })}</span>}
              {s.registrar && <span className="muted small"> · {s.registrar}</span>}
            </>) : <span className="muted">{s.checked_at ? (s.error || t('нет данных')) : t('еще не проверялся')}</span>}
          </dd>
          <dt>{t('Имена в сертификатах')}</dt>
          <dd>{s.names.length === 0 ? <span className="muted">{t('еще не проверялись')}</span> : s.names.length}</dd>
          {s.names.length > 0 && <>
            <dt>{t('DNS проверен')}</dt>
            <dd>{resolved ? fmtDate(resolved, lang) : <span className="muted">{t('еще не проверялся')}</span>}</dd>
          </>}
        </dl>
      )}

      {s.names.length > 0 && (<>
        <p className="muted small surface-lead">
          {cluster
            ? t('Имена приложений сами не сканируются. Администратор отмечает нужные и добавляет их объектами-сайтами: дальше они проверяются как обычные сайты, на них можно включить активные проверки. Шаблоны, IP и внутренние имена (.test, .local) не предлагаются.')
            : t('Имена сами не сканируются. Администратор отмечает нужные и добавляет их объектами-сайтами, дальше они проверяются как обычные сайты.')}
        </p>
        <div className="surface-toolbar">
          <div className="segmented surface-filter" role="radiogroup" aria-label={t('Какие имена показать')}>
            {filters.map(([id, label]) => (
              <button key={id} type="button" role="radio" aria-checked={filter === id}
                className={filter === id ? 'seg seg-active' : 'seg'} onClick={() => { setFilter(id); setAll(false) }}>
                {t(label)} ({counts[id]})
              </button>
            ))}
          </div>
          {canResolve && (
            <button type="button" className="ghost small-btn" onClick={() => { void resolve() }} disabled={resolving}
              aria-busy={resolving}>
              {resolving ? t('Проверяем DNS…') : t('Проверить DNS')}
            </button>
          )}
        </div>
        {unchecked && canResolve && !resolving && (
          <p className="muted small">{t('Куда указывают имена, еще не проверялось: нажмите «Проверить DNS».')}</p>
        )}
        {error && <p className="form-error" role="alert">{error}</p>}

        {pick && (
          <div className="surface-pickbar" role="region" aria-label={t('Добавление имен объектами')}>
            <label className="check">
              <input type="checkbox" checked={addable.length > 0 && pickedHere === addable.length}
                disabled={addable.length === 0}
                ref={(input) => { if (input) input.indeterminate = pickedHere > 0 && pickedHere < addable.length }}
                onChange={(e) => setSelected((prev) => toggleAll(prev, addable, e.target.checked))} />
              <span>{t('Выбрать все доступные ({n})', { n: addable.length })}</span>
            </label>
            <span className="small" aria-live="polite">{t('Выбрано: {n}', { n })}</span>
            <button type="button" className="small-btn" disabled={n === 0 || tooMany}
              title={tooMany ? t('За один раз можно добавить не больше {max} имен', { max: MAX_ADD }) : undefined}
              onClick={() => setAdding([...selected].sort())}>
              {t('Добавить выбранные ({n})', { n })}
            </button>
            {tooMany && (
              <span className="small surface-limit" role="note">
                {t('За один раз можно добавить не больше {max} имен: снимите лишние отметки.', { max: MAX_ADD })}
              </span>
            )}
          </div>
        )}

        {rows.length === 0 ? (
          <p className="muted">{t('Под фильтр не попало ни одного имени.')}</p>
        ) : (
          <div className="table-wrap">
            <table className={pick ? 'data surface-table surface-pick' : 'data surface-table'}>
              <thead>
                <tr>
                  {pick && <th className="surface-check" aria-label={t('Выбор')} />}
                  <th>{t('Имя')}</th>
                  {cluster && <th>{t('Пространство имен')}</th>}
                  <th>{t('Куда указывает')}</th>
                  <th>{t('В панели')}</th>
                  <th>{t('Впервые замечено')}</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((row) => (
                  <SurfaceRow key={row.name} row={row} pick={pick} checked={selected.has(row.name)}
                    cluster={cluster} gone={goneFromCluster(row, latest)} onToggle={() => toggle(row.name)} />
                ))}
              </tbody>
            </table>
          </div>
        )}
        {rows.length > PAGE && !all && (
          <div className="actions"><button className="ghost" onClick={() => setAll(true)}>{t('Показать все ({n})', { n: rows.length })}</button></div>
        )}
      </>)}

      {adding && (
        <SurfaceAddDialog assetId={assetId} names={adding} onClose={() => setAdding(null)}
          onDone={() => { setSelected(new Set()); setReload((x) => x + 1) }} />
      )}
    </div>
  )
}

function SurfaceRow({ row, pick, checked, cluster, gone, onToggle }: {
  row: SurfaceName
  pick: boolean
  checked: boolean
  cluster: boolean
  gone: boolean
  onToggle: () => void
}) {
  const { t, lang } = useI18n()
  const addable = canAddName(row)
  return (
    <tr data-surface-name={row.name}>
      {pick && (
        <td className="surface-check">
          {addable && (
            <input type="checkbox" aria-label={t('Выбрать {name}', { name: row.name })}
              checked={checked} onChange={onToggle} />
          )}
        </td>
      )}
      <td className="mono small surface-name">
        {row.name}
        {gone && <div className="muted small surface-gone" title={t('Маршрута с этим именем нет в последнем снимке кластера. Имя удалится, если не появится 30 дней.')}>{t('нет в последнем снимке')}</div>}
      </td>
      {cluster && (
        <td className="small surface-ns" data-label={t('Пространство имен')}>
          <span className="mono break">{row.namespace || '—'}</span>
          {(row.routes ?? []).length > 0 && <div className="muted mono break">{(row.routes ?? []).join(', ')}</div>}
        </td>
      )}
      <td className="small surface-dns" data-label={t('Куда указывает')}>
        {row.not_public
          ? <span className="pill pill-muted" title={t(NOT_PUBLIC_HINT[row.not_public])}>{t(NOT_PUBLIC_TEXT[row.not_public])}</span>
          : <DnsCell dns={row.dns} />}
      </td>
      <td className="small surface-asset" data-label={t('В панели')}>
        {row.asset ? <a className="break" href={`#/assets/${row.asset.id}`}>{row.asset.name}</a>
          : <span className="muted">—</span>}
      </td>
      <td className="small nowrap" data-label={t('Впервые замечено')}>{fmtDate(row.first_seen_at, lang)}</td>
    </tr>
  )
}

function DnsCell({ dns }: { dns: SurfaceDns | null }) {
  const { t } = useI18n()
  if (!dns) return <span className="muted">{t('не проверялось')}</span>
  const cname = dns.cname ? <span className="mono surface-cname">CNAME {dns.cname}</span> : null
  if (dns.state === 'public') {
    return (
      <span className="surface-addrs">
        {dns.addresses.map((a) => <span key={a} className="mono">{a}</span>)}
        {cname}
      </span>
    )
  }
  return (
    <span className="surface-addrs">
      <span className={DNS_PILL[dns.state] ?? 'pill pill-muted'} title={DNS_STATE_HINT[dns.state] ? t(DNS_STATE_HINT[dns.state]) : undefined}>
        {DNS_STATE_TEXT[dns.state] ? t(DNS_STATE_TEXT[dns.state]) : dns.state}
      </span>
      {cname}
    </span>
  )
}

/** Подтверждение добавления имен объектами-сайтами и итог: что создано, что пропущено и почему. */
function SurfaceAddDialog({ assetId, names, onClose, onDone }: {
  assetId: number
  names: string[]
  onClose: () => void
  onDone: () => void
}) {
  const { t } = useI18n()
  // объекты из поверхности одобрены сразу: бэкенд просит подтвердить пароль
  const { run } = useElevation()
  const [scan, setScan] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<SurfaceAddResult | null>(null)

  async function confirm() {
    if (busy) return
    setBusy(true)
    setError(null)
    try {
      const r = await run(() => surfaceAdd(assetId, names, scan))
      setResult(r)
      onDone()
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  if (result) {
    const created = result.created ?? []
    const skipped = result.skipped ?? []
    return (
      <Modal title={t('Имена добавлены')} onClose={onClose}>
        <div className="surface-add">
          <p>{t('Создано объектов: {n}', { n: created.length })}</p>
          {created.length > 0 && (
            <ul className="surface-add-names" data-surface-created="">
              {created.map((c) => {
                const st = scanState(c.scan)
                return (
                  <li key={c.id}>
                    <a className="break" href={`#/assets/${c.id}`} onClick={onClose}>{c.name}</a>
                    {st && (st.queued
                      ? <span className="muted small"> · {t('скан в очереди')}</span>
                      : <span className="muted small"> · {t('скан не запущен')}{st.reason && <>: {ERROR_TEXT[st.reason] ? t(ERROR_TEXT[st.reason]) : st.reason}</>}</span>)}
                  </li>
                )
              })}
            </ul>
          )}
          {skipped.length > 0 && (<>
            <p>{t('Пропущено: {n}', { n: skipped.length })}</p>
            <ul className="surface-add-names" data-surface-skipped="">
              {skipped.map((x) => (
                <li key={x.name}>
                  <span className="mono break">{x.name}</span>
                  <span className="muted small"> - {SKIP_REASON_TEXT[x.reason] ? t(SKIP_REASON_TEXT[x.reason]) : x.reason}</span>
                </li>
              ))}
            </ul>
          </>)}
          <div className="actions">
            <button type="button" onClick={onClose} autoFocus>{t('Закрыть')}</button>
          </div>
        </div>
      </Modal>
    )
  }

  return (
    <Modal title={t('Добавить имена объектами')} onClose={() => { if (!busy) onClose() }}>
      <div className="surface-add">
        <p>{t('Будут добавлены объекты-сайты: {n}.', { n: names.length })}</p>
        <ul className="surface-add-names surface-add-list">
          {names.map((name) => <li key={name} className="mono break">{name}</li>)}
        </ul>
        <label className="check">
          <input type="checkbox" checked={scan} onChange={(e) => setScan(e.target.checked)} disabled={busy} />
          <span>{t('Сразу запустить стандартный скан')}</span>
        </label>
        <p className="note small" role="note">
          {t('Объекты будут одобрены для активных проверок от вашего имени: панель будет сканировать их порты и веб-службы. Добавляйте только то, что принадлежит вам.')}
        </p>
        {error && <p className="form-error" role="alert">{error}</p>}
        <div className="actions">
          <button type="button" className="ghost" onClick={onClose} disabled={busy} autoFocus>{t('Отмена')}</button>
          <button type="button" onClick={() => { void confirm() }} disabled={busy}>
            {busy ? t('Добавляем…') : t('Добавить: {n}', { n: names.length })}
          </button>
        </div>
      </div>
    </Modal>
  )
}
