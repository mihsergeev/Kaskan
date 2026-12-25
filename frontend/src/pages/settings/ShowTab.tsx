import { useCallback, useEffect, useState, type KeyboardEvent } from 'react'
import {
  clearAssetShow, clearGroupShow, getAsset, getShowSettings, listGroups, listShowOverrides, saveShowSettings,
  showSettingsPreview, type Asset, type Group, type Me, type ShowOverride, type ShowPreview, type ShowSettings,
  type ShowThreshold,
} from '../../api'
import { errorText } from '../../errors'
import { pluralKey } from '../../format'
import { Icon } from '../../icons'
import { useI18n } from '../../i18n'
import { HelpLink } from '../../help/HelpLink'
import { KIND_LABEL } from '../../labels'
import {
  AssetShowDialog, FINDINGS_FORMS, GroupShowDialog, LEVEL_LABEL, LEVEL_PRIO, untilText,
} from '../assets/ShowThreshold'

const THRESHOLDS: ShowThreshold[] = ['all', 'medium', 'high', 'critical']
const ASSETS_FORMS = ['{n} объект', '{n} объекта', '{n} объектов'] as const

/** «Что показывать»: общий порог панели (только админ) и свои значения групп и объектов. */
export function ShowTab({ me }: { me: Me }) {
  const { t, lang } = useI18n()
  const isAdmin = me.role === 'admin'
  const canEdit = me.role !== 'viewer'
  const [settings, setSettings] = useState<ShowSettings | null>(null)
  const [preview, setPreview] = useState<ShowPreview | null>(null)
  const [rows, setRows] = useState<ShowOverride[] | null>(null)
  const [groups, setGroups] = useState<Group[]>([])
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)
  const [busy, setBusy] = useState(false)
  const [editGroup, setEditGroup] = useState<Group | null>(null)
  const [editAsset, setEditAsset] = useState<Asset | null>(null)
  const [pickGroup, setPickGroup] = useState('')

  const load = useCallback(() => {
    getShowSettings().then(setSettings).catch((err) => setError(errorText(err, t)))
    showSettingsPreview().then(setPreview).catch(() => {})
    listShowOverrides().then(setRows).catch((err) => setError(errorText(err, t)))
    listGroups().then(setGroups).catch(() => {})
  }, [t])
  useEffect(load, [load])

  async function save(next: ShowSettings) {
    if (!isAdmin || busy) return
    setBusy(true)
    setError(null)
    setSaved(false)
    try {
      setSettings(await saveShowSettings(next))
      setSaved(true)
      showSettingsPreview().then(setPreview).catch(() => {})
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  function onKey(e: KeyboardEvent<HTMLDivElement>) {
    if (!settings) return
    const i = THRESHOLDS.indexOf(settings.level)
    const step = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 0
    if (!step) return
    e.preventDefault()
    const next = THRESHOLDS[(i + step + THRESHOLDS.length) % THRESHOLDS.length]
    void save({ ...settings, level: next })
    document.getElementById(`show-global-${next}`)?.focus()
  }

  async function clear(row: ShowOverride) {
    setError(null)
    try {
      if (row.kind === 'group') await clearGroupShow(row.id)
      else await clearAssetShow(row.id)
      load()
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  async function edit(row: ShowOverride) {
    setError(null)
    if (row.kind === 'group') {
      setEditGroup(groups.find((g) => g.id === row.id) ?? null)
      return
    }
    try {
      setEditAsset(await getAsset(row.id))
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  const counts = settings && preview ? (settings.kev ? preview.levels : preview.levels_no_kev ?? preview.levels) : null
  const free = groups.filter((g) => !g.show)

  return (
    <>
      <div className="card show-global">
        <h3>{t('Порог по умолчанию для всех объектов')}<HelpLink section="show" name={t('Что показывать')} /></h3>
        <p className="small muted">
          {t('Находки ниже порога не показываются в списках, отчетах и на обзоре, по ним не приходят оповещения. Они хранятся: порог можно снизить в любой момент.')}
        </p>
        {!settings ? <p className="muted">{error ?? t('Загрузка…')}</p> : <>
          <div className="show-segments" role="radiogroup" aria-label={t('Порог по умолчанию для всех объектов')} onKeyDown={onKey}>
            {THRESHOLDS.map((l) => {
              const on = settings.level === l
              const n = counts?.[l]
              const hidden = counts && preview ? preview.total - (n ?? 0) : 0
              return (
                <button key={l} id={`show-global-${l}`} type="button" role="radio" aria-checked={on} tabIndex={on ? 0 : -1}
                  className={on ? 'show-segment show-segment-on' : 'show-segment'} disabled={!isAdmin && !on}
                  aria-disabled={!isAdmin} onClick={() => save({ ...settings, level: l })}>
                  <span className="show-segment-name">{t(LEVEL_LABEL[l])}</span>
                  <span className="show-segment-count">
                    {n === undefined ? '…' : hidden > 0 ? t('{n} · скрыто {h}', { n, h: hidden })
                      : l === 'all' ? t(pluralKey(n, lang, FINDINGS_FORMS), { n }) : String(n)}
                    {LEVEL_PRIO[l] && <span className="muted"> · {LEVEL_PRIO[l]}</span>}
                  </span>
                </button>
              )
            })}
          </div>
          <label className="check small">
            <input type="checkbox" checked={settings.kev} disabled={!isAdmin || busy}
              onChange={(e) => save({ ...settings, kev: e.target.checked })} />
            {t('Уязвимости из каталога KEV и горячие показывать всегда, даже ниже порога')}
          </label>
          <p className="small muted">
            {t('Объекты на паузе не показывают ничего, в том числе KEV. Находки сканов сравниваются по важности, уязвимости пакетов - по приоритету.')}
          </p>
          {!isAdmin && <p className="small muted">{t('Менять общий порог может только администратор.')}</p>}
          {saved && <p className="form-ok" role="status">{t('Порог сохранен')}</p>}
        </>}
      </div>

      <div className="card">
        <div className="card-head">
          <h3>{t('Свой порог у групп и объектов')}</h3>
          <span className="muted small">{t('остальные наследуют общий')}</span>
        </div>
        {error && <p role="alert" className="form-error">{error}</p>}
        {rows === null ? <p className="muted">{t('Загрузка…')}</p> : rows.length === 0 ? (
          <p className="muted small">{t('Своих значений нет: все объекты показывают находки по общему порогу.')}</p>
        ) : (
          <div className="table-wrap">
            <table className="data show-table">
              <thead>
                <tr><th>{t('Группа или объект')}</th><th>{t('Что показывать')}</th><th>{t('Срок')}</th><th /></tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={`${r.kind}-${r.id}`}>
                    <td>
                      {r.kind === 'asset' ? <a href={`#/assets/${r.id}`}><b>{r.name}</b></a> : <b>{r.name}</b>}{' '}
                      <span className="muted small">
                        {r.kind === 'group'
                          ? t('группа · {n}', { n: t(pluralKey(r.asset_count, lang, ASSETS_FORMS), { n: r.asset_count }) })
                          : r.asset_kind ? t(KIND_LABEL[r.asset_kind]) : ''}
                      </span>
                      {r.reason && <div className="small muted break">{r.reason}</div>}
                    </td>
                    <td>
                      {r.level === 'pause'
                        ? <span className="show-pause-text"><Icon name="pause" size={13} />{t('Пауза')}</span>
                        : t(LEVEL_LABEL[r.level])}
                    </td>
                    <td className="nowrap muted">{untilText(r.until, t, lang)}</td>
                    <td className="nowrap">
                      {canEdit && <span className="actions show-row-actions">
                        <button type="button" className="link" onClick={() => edit(r)}>{t('Изменить')}</button>
                        <button type="button" className="link" onClick={() => clear(r)}>{t('Снять')}</button>
                      </span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {canEdit && free.length > 0 && (
          <div className="show-add">
            <select value={pickGroup} onChange={(e) => setPickGroup(e.target.value)} aria-label={t('Группа')}>
              <option value="">{t('Выберите группу')}</option>
              {free.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
            </select>
            <button type="button" className="ghost" disabled={!pickGroup}
              onClick={() => setEditGroup(groups.find((g) => String(g.id) === pickGroup) ?? null)}>
              {t('Задать порог группе')}
            </button>
          </div>
        )}
        <p className="small muted">
          {t('Порог объекта задается в его карточке: кнопка «Что показывать». Свое значение объекта важнее группы, группа - важнее общего порога.')}
        </p>
      </div>

      {editGroup && <GroupShowDialog group={editGroup} groups={groups} onClose={() => setEditGroup(null)}
        onSaved={() => { setEditGroup(null); setPickGroup(''); load() }} />}
      {editAsset && <AssetShowDialog asset={editAsset} onClose={() => setEditAsset(null)}
        onSaved={() => { setEditAsset(null); load() }} />}
    </>
  )
}
