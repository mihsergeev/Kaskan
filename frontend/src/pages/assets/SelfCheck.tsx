import { useEffect, useState } from 'react'
import { ApiError, getSelfcheck, linkSelfcheck, runSelfcheck, type Me, type Selfcheck, type SelfcheckComponent } from '../../api'
import { errorText } from '../../errors'
import { fmtDate, fmtDay, pluralKey } from '../../format'
import { HelpLink } from '../../help/HelpLink'
import { useI18n } from '../../i18n'
import { Icon } from '../../icons'
import { panelSummary } from './assetCounts'
import './SelfCheck.css'

// Компоненты панели (backend/app/selfcheck/__init__.py SPECS) и откуда берется их SBOM
const COMPONENT_LABEL: Record<string, string> = {
  backend: 'Бэкенд',
  frontend: 'Веб-сервер интерфейса (nginx)',
  'frontend-npm': 'Библиотеки интерфейса (npm)',
  scanner: 'Сканер',
  db: 'База данных (PostgreSQL)',
  collector: 'Коллектор kaskan-agent',
}
const SOURCE_LABEL: Record<string, string> = {
  build: 'SBOM собран при сборке образа',
  fetch: 'SBOM из образа фронтенда',
  push: 'SBOM присылает сканер при старте',
  db: 'SBOM из образа базы',
  runtime: 'модули Go из сборок коллектора',
}
const ERROR_LABEL: Record<string, string> = {
  no_sbom: 'в образе нет SBOM',
  no_access: 'нет прав прочитать SBOM',
  bad_sbom: 'SBOM поврежден',
  too_large: 'SBOM слишком большой',
  bad_artifact: 'сборка не совпадает с подписанным манифестом',
}

/** Пометка системного объекта: это сама панель. */
export function PanelPill() {
  const { t } = useI18n()
  return <span className="pill pill-ok panel-pill" title={t('Объект самой панели: Kaskan проверяет свои компоненты')}>
    <Icon name="shieldCheck" size={13} />{t('эта панель')}
  </span>
}

function errorLabel(code: string, t: (s: string) => string): string {
  const known = ERROR_LABEL[code]
  if (known) return t(known)
  if (code.startsWith('unreachable')) return t('источник недоступен')
  return code
}

function ComponentRow({ c }: { c: SelfcheckComponent }) {
  const { t, lang } = useI18n()
  const ok = c.status === 'ok'
  return (
    <li className="selfcheck-row">
      <span className={ok ? 'selfcheck-dot selfcheck-ok' : 'selfcheck-dot'} aria-hidden="true" />
      <div className="selfcheck-main">
        <b>{t(COMPONENT_LABEL[c.name] ?? c.name)}</b>
        <span className="small muted">{t(SOURCE_LABEL[c.source] ?? c.source)} · {c.services.join(', ')}</span>
        {c.error && <span className="small selfcheck-warn">
          {ok ? t('сейчас не обновился: {why}; используется прошлый SBOM', { why: errorLabel(c.error, t) }) : errorLabel(c.error, t)}
        </span>}
      </div>
      <span className="small selfcheck-state">
        {ok ? <>
          <span className="selfcheck-nowrap">{t(pluralKey(c.packages, lang, ['{n} пакет', '{n} пакета', '{n} пакетов']), { n: c.packages })}</span>
          {(c.generated_at || c.received_at) && <> <span className="muted selfcheck-nowrap">· {fmtDate(c.generated_at || c.received_at, lang)}</span></>}
        </> : <span className="muted">{t('нет данных')}</span>}
      </span>
    </li>
  )
}

/** Плитка полосы под шапкой объекта панели: компоненты с SBOM и дата свежего SBOM, ссылка на самопроверку. */
export function PanelComponentsTile({ assetId }: { assetId: number }) {
  const { t, lang } = useI18n()
  const [data, setData] = useState<Selfcheck | null>(null)
  useEffect(() => {
    let current = true
    getSelfcheck().then((v) => { if (current) setData(v) }).catch(() => {})
    return () => { current = false }
  }, [assetId])
  const s = data ? panelSummary(data.components) : null

  function open() {
    // карточка самопроверки есть на обзоре и в задачах; на других вкладках - на «Настройках»
    const card = document.getElementById('selfcheck')
    if (card) card.scrollIntoView({ behavior: 'smooth', block: 'start' })
    else window.location.hash = `/assets/${assetId}/settings`
  }

  return (
    <div>
      <span className="strip-label">{t('Компоненты')}</span>
      <b className={s && s.ok < s.total ? 'strip-mid' : undefined}>{s ? (s.ok === s.total ? s.total : `${s.ok} / ${s.total}`) : '—'}</b>
      <button type="button" className="link strip-note strip-link" onClick={open}>
        {s?.sbomAt ? t('SBOM от {date}', { date: fmtDay(s.sbomAt, lang) }) : t('самопроверка')}
      </button>
    </div>
  )
}

/** Карточка объекта панели: компоненты и их SBOM, сервер и адрес панели как отдельные объекты. */
export function SelfCheckCard({ me, refresh, onChanged }: { me: Me; refresh: number; onChanged: () => void }) {
  const { t, lang } = useI18n()
  const canEdit = me.role !== 'viewer'
  const [data, setData] = useState<Selfcheck | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [msg, setMsg] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let current = true
    getSelfcheck().then((v) => { if (current) { setData(v); setError(null) } })
      .catch((err) => { if (current) setError(errorText(err, t)) })
    return () => { current = false }
  }, [refresh, t])

  async function run() {
    setBusy(true)
    setMsg(null)
    setError(null)
    try {
      setData(await runSelfcheck())
      setMsg(t('SBOM компонентов собраны. Сопоставление с базами уязвимостей займет несколько минут.'))
      onChanged()
    } catch (err) {
      setError(err instanceof ApiError && err.status === 429
        ? t('Самопроверку только что запускали, повторите через минуту.') : errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  async function link(kind: 'host' | 'site') {
    setBusy(true)
    setError(null)
    try {
      const r = await linkSelfcheck(kind, kind === 'host' ? t('Сервер панели') : t('Адрес панели'))
      // на вкладке настроек сервера - подключение коллектора, у сайта - разрешение активных проверок
      window.location.hash = `/assets/${r.asset_id}/settings`
    } catch (err) {
      setError(errorText(err, t))
      setBusy(false)
    }
  }

  const missing = data ? data.components.filter((c) => c.status !== 'ok').length : 0
  return (
    <div className="card selfcheck-card" id="selfcheck">
      <div className="card-head">
        <h3 className="card-title-icon"><Icon name="shieldCheck" />{t('Самопроверка')}</h3>
        <HelpLink section="selfcheck" name={t('Самопроверка')} />
      </div>
      {error && <p className="form-error" role="alert">{error}</p>}
      {msg && <p className="form-ok" role="status">{msg}</p>}
      {data === null ? (!error && <p className="muted">{t('Загрузка…')}</p>) : <>
        <p className="muted small">
          {t('Kaskan {v}: компоненты панели сверяются с базами уязвимостей так же, как образы контейнеров на серверах - после старта, раз в сутки и после обновления баз.', { v: data.version })}
        </p>
        {!data.enabled && <p className="small selfcheck-warn">{t('Самопроверка выключена в настройках панели (KASKAN_SELFCHECK)')}</p>}
        <ul className="selfcheck-list">
          {data.components.map((c) => <ComponentRow key={c.name} c={c} />)}
        </ul>
        <p className="small muted">
          {data.pending ? t('Сопоставление идет.')
            : data.matched_at ? t('Сопоставлено {date}.', { date: fmtDate(data.matched_at, lang) })
              : t('Сопоставления еще не было.')}
          {missing > 0 && <> {t('Без SBOM: {n}. Для них уязвимости не ищутся - это «нет данных», а не «чисто».', { n: missing })}</>}
        </p>
        {canEdit && data.enabled && <div className="actions">
          <button type="button" className="ghost" disabled={busy} onClick={() => void run()}>{t('Собрать SBOM сейчас')}</button>
        </div>}

        <h4 className="selfcheck-sub">{t('Сервер панели')}</h4>
        <p className="small muted">{t('Контейнер не видит пакеты, ядро и порты хоста. Сервер проверяется как любой другой: отдельный объект с коллектором на нем самом.')}</p>
        <div className="actions">
          {data.host
            ? <a className="button ghost" href={`#/assets/${data.host.id}`}>{t('Открыть: {name}', { name: data.host.name })}</a>
            : canEdit && data.enabled && <button type="button" disabled={busy} onClick={() => void link('host')}>{t('Проверить сервер панели')}</button>}
        </div>

        <h4 className="selfcheck-sub">{t('Адрес панели снаружи')}</h4>
        <p className="small muted">{t('Порты, TLS и заголовки по публичному адресу - обычный объект-сайт. Он создается без разрешения активных проверок: сканировать себя панель начнет, только когда администратор разрешит это на карточке сайта.')}</p>
        <div className="actions">
          {data.site
            ? <a className="button ghost" href={`#/assets/${data.site.id}`}>{t('Открыть: {name}', { name: data.site.name })}</a>
            : canEdit && data.enabled && <button type="button" className="ghost" disabled={busy} onClick={() => void link('site')}>{t('Проверить адрес панели снаружи')}</button>}
        </div>
      </>}
    </div>
  )
}
