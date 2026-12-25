import { useCallback, useEffect, useId, useState, type FormEvent } from 'react'
import {
  channelAction,
  channelDeliveries,
  createChannel,
  deleteChannel,
  listChannels,
  updateChannel,
  type AlertKind,
  type ChannelInput,
  type ChannelMode,
  type ChannelType,
  type Delivery,
  type NotifyChannel,
  type Severity,
} from '../../api'
import { IconChip, type IconName, type Tone } from '../../icons'
import { useElevation } from '../../elevation'
import { EmptyState } from '../../illustrations'
import { errorText } from '../../errors'
import { pollVisible } from '../../poll'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { ALERT_KIND_LABEL, CHANNEL_TYPE_LABEL, SEVERITIES, SEVERITY_LABEL, reasonText } from '../../labels'
import { HelpLink } from '../../help/HelpLink'
import { Modal } from '../../Modal'
import {
  KEV_CHOICES,
  KIND_GROUPS,
  KIND_HINT,
  PRESETS,
  applyPreset,
  belowThreshold,
  fromChannel,
  presetOf,
  summarize,
  toChannel,
  type GroupId,
  type Selection,
} from './notifyKinds'

const GROUP_ICON: Record<GroupId, { name: IconName; tone: Tone }> = {
  assets: { name: 'server', tone: 'info' },
  world: { name: 'radar', tone: 'violet' },
  panel: { name: 'gear', tone: 'neutral' },
}
// в строке канала видно столько видов, остальное - «и еще N»
const SUMMARY_KINDS = 2

/** Человеческая сводка «что присылать» для строки канала. */
function channelSummary(c: NotifyChannel, t: (k: string, v?: Record<string, string | number>) => string): string {
  return summarize(fromChannel(c.kinds, c.kev_scope, c.min_severity)).map((p) => {
    if (p.sev) return t(p.key, { s: t(SEVERITY_LABEL[p.sev]) })
    if (p.kinds) {
      const shown = p.kinds.slice(0, SUMMARY_KINDS).map((k) => t(ALERT_KIND_LABEL[k]))
      const rest = p.kinds.length - shown.length
      return t(p.key, { list: shown.join(', ') + (rest > 0 ? ' ' + t('и еще {n}', { n: rest }) : '') })
    }
    return t(p.key)
  }).join(' · ')
}

// вход по SMTP (AUTH PLAIN и LOGIN) принимает только ASCII: иначе notifier упадет на кодировке
const isAscii = (s: string) => [...s].every((c) => c.charCodeAt(0) < 128)

// notifier забирает действие за проход (раз в ~5 с): 2 минуты без ответа - сервис не работает
const PENDING_MAX_MS = 120_000

/** Каналы оповещений: Telegram, email, webhook. Отправляет сервис notifier. */
export function NotifyTab() {
  const { t, lang } = useI18n()
  const { run } = useElevation()
  const [rows, setRows] = useState<NotifyChannel[] | null>(null)
  const [editing, setEditing] = useState<NotifyChannel | 'new' | null>(null)
  const [log, setLog] = useState<{ id: number; rows: Delivery[] } | null>(null)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(() => {
    listChannels().then(setRows).catch((err) => setError(errorText(err, t)))
  }, [t])
  useEffect(load, [load])

  // тест и поиск чатов выполняет notifier: ждем, пока действие не отработает, но не дольше PENDING_MAX_MS -
  // если notifier остановлен, действие не выполнится никогда, и опрос раз в 2 с шел бы бесконечно
  const pending = rows?.some((c) => c.pending_action) ?? false
  const [stalled, setStalled] = useState(false)
  useEffect(() => {
    if (!pending) return
    return pollVisible(load, 2000, { maxMs: PENDING_MAX_MS, onTimeout: () => setStalled(true) })
  }, [pending, load])

  async function act(fn: () => Promise<unknown>) {
    setError(null)
    setStalled(false)
    try {
      await fn()
      load()
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  async function showLog(id: number) {
    if (log?.id === id) {
      setLog(null)
      return
    }
    try {
      setLog({ id, rows: await channelDeliveries(id) })
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  return (
    <div className="card">
      <div className="card-head">
        <h3>{t('Оповещения')}</h3>
        <button onClick={() => setEditing('new')}>{t('Добавить канал')}</button>
      </div>
      <p className="muted small">
        {t('События (новые находки и порты, уязвимости пакетов, радар CVE, сроки доменов) уходят в каналы через отдельный сервис notifier: у бэкенда нет выхода в интернет. Токены и пароли каналов хранятся в базе панели и в интерфейсе не показываются.')}
      </p>
      {error && <p role="alert" className="form-error">{error}</p>}
      {stalled && pending && <p className="form-error">{t('Сервис notifier не выполнил действие за 2 минуты. Проверьте, что он запущен, и обновите страницу.')}</p>}
      {rows === null ? <p className="muted">{t('Загрузка…')}</p> : rows.length === 0 ? (
        <EmptyState kind="noData" size="sm" title={t('Каналов пока нет')}
          text={t('Добавьте Telegram, почту или вебхук: срочные события придут сразу, остальное - сводкой раз в день.')}
          actions={<button type="button" className="ghost small-btn" onClick={() => setEditing('new')}>{t('Добавить канал')}</button>} />
      ) : (
        <ul className="channel-list">
          {rows.map((c) => (
            <li key={c.id}>
              <div className="channel-head">
                <strong>{c.name}</strong>
                <span className="pill">{CHANNEL_TYPE_LABEL[c.type]}</span>
                {!c.enabled && <span className="pill pill-warn">{t('выключен')}</span>}
                {c.pending_action && <span className="pill">{t('выполняется…')}</span>}
              </div>
              <div className="muted small">
                {c.type === 'telegram' && <>{t('бот')} {String(c.config.bot)} · chat {String(c.config.chat_id || '—')} · </>}
                {c.type === 'telegram' && c.config.api_url ? <span className="mono">API {String(c.config.api_url)} · </span> : null}
                {c.type === 'email' && <>{(c.config.to as string[] | undefined)?.join(', ')} · </>}
                {c.type === 'webhook' && <span className="mono">{String(c.config.url)} · </span>}
                {channelSummary(c, t)}
                {' · '}{c.mode === 'digest' ? t('сводка раз в сутки в {h}:00 UTC', { h: c.digest_hour })
                  : c.mode === 'smart' ? t('срочное сразу, остальное сводкой в {h}:00 UTC', { h: c.digest_hour }) : t('сразу')}
              </div>
              <div className="small">
                {c.last_ok_at && <span className="muted">{t('последняя отправка {date}', { date: fmtDate(c.last_ok_at, lang) })}</span>}
                {c.last_error && <div className="form-error break">{reasonText(c.last_error, t)}</div>}
              </div>
              {c.discovered.length > 0 && c.type === 'telegram' && (
                <div className="note small">
                  <strong>{t('Чаты, из которых писали боту')}:</strong>
                  {c.discovered.map((d) => (
                    <div key={d.id}>
                      <span className="mono">{d.id}</span> {d.title} <span className="muted">({d.type})</span>{' '}
                      {String(c.config.chat_id) !== d.id && (
                        <button className="ghost small-btn" onClick={() => act(() => run(() => updateChannel(c.id, { config: { chat_id: d.id } })))}>
                          {t('Отправлять сюда')}
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
              <div className="actions">
                <button className="ghost small-btn" disabled={!!c.pending_action} onClick={() => act(() => run(() => channelAction(c.id, 'test')))}>{t('Тест')}</button>
                {c.type === 'telegram' && (
                  <button className="ghost small-btn" disabled={!!c.pending_action} onClick={() => act(() => run(() => channelAction(c.id, 'discover')))}>{t('Найти чат')}</button>
                )}
                <button className="ghost small-btn" onClick={() => setEditing(c)}>{t('Изменить')}</button>
                <button className="ghost small-btn" onClick={() => act(() => run(() => updateChannel(c.id, { enabled: !c.enabled })))}>
                  {c.enabled ? t('Выключить') : t('Включить')}
                </button>
                <button className="ghost small-btn" onClick={() => showLog(c.id)}>{t('Журнал')}</button>
                <button className="ghost danger small-btn" onClick={() => {
                  if (confirm(t('Удалить канал {name}?', { name: c.name }))) act(() => run(() => deleteChannel(c.id)))
                }}>{t('Удалить')}</button>
              </div>
              {log?.id === c.id && (
                log.rows.length === 0 ? <p className="muted small">{t('Отправок еще не было.')}</p> : (
                  <div className="table-wrap">
                    <table className="data">
                      <tbody>
                        {log.rows.map((d) => (
                          <tr key={d.id}>
                            <td className="nowrap small">{fmtDate(d.created_at, lang)}</td>
                            <td className="small">{d.kind}{d.alert_id ? ` #${d.alert_id}` : ''}</td>
                            <td><span className={d.status === 'ok' ? 'pill pill-ok' : 'pill pill-danger'}>{d.status}</span></td>
                            <td className="small break">{d.error}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )
              )}
            </li>
          ))}
        </ul>
      )}
      {editing && (
        <ChannelForm channel={editing === 'new' ? null : editing} onClose={() => setEditing(null)}
          onSaved={() => { setEditing(null); load() }} />
      )}
    </div>
  )
}

function ChannelForm({ channel, onClose, onSaved }: {
  channel: NotifyChannel | null
  onClose: () => void
  onSaved: () => void
}) {
  const { t } = useI18n()
  const { run } = useElevation()
  const cfg = channel?.config ?? {}
  const [type, setType] = useState<ChannelType>(channel?.type ?? 'telegram')
  const [name, setName] = useState(channel?.name ?? '')
  // новый канал - рекомендуемый набор, как у каналов по умолчанию
  const [sel, setSel] = useState<Selection>(() => channel
    ? fromChannel(channel.kinds, channel.kev_scope, channel.min_severity) : applyPreset('recommended'))
  const [mode, setMode] = useState<ChannelMode>(channel?.mode ?? 'smart')
  const [hour, setHour] = useState(channel?.digest_hour ?? 8)
  const [language, setLanguage] = useState<'ru' | 'en'>(channel?.language ?? 'ru')
  const [token, setToken] = useState('')
  const [chatId, setChatId] = useState(String(cfg.chat_id ?? ''))
  const [apiUrl, setApiUrl] = useState(String(cfg.api_url ?? ''))
  const [host, setHost] = useState(String(cfg.host ?? ''))
  const [port, setPort] = useState(Number(cfg.port ?? 587))
  const [security, setSecurity] = useState(String(cfg.security ?? 'starttls'))
  const [username, setUsername] = useState(String(cfg.username ?? ''))
  const [password, setPassword] = useState('')
  const [from, setFrom] = useState(String(cfg.from ?? ''))
  const [to, setTo] = useState(((cfg.to as string[] | undefined) ?? []).join(', '))
  // URL webhook - секрет (ключ часто в пути): панель отдает только схему и хост
  const [url, setUrl] = useState('')
  const [secret, setSecret] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const keep = channel ? t('оставьте пустым, чтобы не менять') : ''

  function config(): Record<string, unknown> {
    if (type === 'telegram') return { token, chat_id: chatId.trim(), api_url: apiUrl.trim() }
    if (type === 'email') {
      return { host: host.trim(), port, security, username: username.trim(), password, from: from.trim(),
        to: to.split(/[,\s]+/).filter(Boolean) }
    }
    return { url: url.trim(), secret }
  }

  async function submit(e: FormEvent) {
    e.preventDefault()
    const what = toChannel(sel)
    if (!what) {
      setError(t('Выберите хотя бы один вид событий.'))
      return
    }
    setBusy(true)
    setError(null)
    const body: ChannelInput = { name: name.trim(), config: config(), ...what, mode, digest_hour: hour, language }
    try {
      await run(() => (channel ? updateChannel(channel.id, body) : createChannel({ ...body, type })))
      onSaved()
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal title={channel ? t('Канал {name}', { name: channel.name }) : t('Новый канал')} onClose={onClose} size="xl">
      <form className="form-stack" onSubmit={submit}>
        <div className="form-row">
          <label>
            {t('Тип')}
            <select value={type} disabled={!!channel} onChange={(e) => setType(e.target.value as ChannelType)}>
              {(['telegram', 'email', 'webhook'] as ChannelType[]).map((k) => <option key={k} value={k}>{CHANNEL_TYPE_LABEL[k]}</option>)}
            </select>
          </label>
          <label className="grow">
            {t('Название')}
            <input value={name} maxLength={64} required onChange={(e) => setName(e.target.value)} />
          </label>
        </div>
        {type === 'telegram' && (<>
          <label>
            {t('Токен бота (от @BotFather)')}
            <input type="password" autoComplete="off" value={token} placeholder={keep} onChange={(e) => setToken(e.target.value)} />
          </label>
          <label>
            chat_id
            <input value={chatId} placeholder="-1001234567890" onChange={(e) => setChatId(e.target.value)} />
            <span className="muted small">{t('Можно оставить пустым: напишите боту /start и нажмите «Найти чат» в списке каналов.')}</span>
          </label>
          <label>
            {t('Адрес API Telegram')}
            <input value={apiUrl} autoComplete="off" placeholder="https://api.telegram.org" maxLength={300}
              onChange={(e) => setApiUrl(e.target.value)} />
            <span className="muted small">{t('Пусто - api.telegram.org. Свой адрес нужен, когда Telegram недоступен напрямую. Токен бота уходит на этот адрес, поэтому указывайте только свой доверенный прокси (https).')}</span>
          </label>
        </>)}
        {type === 'email' && (<>
          <div className="form-row">
            <label className="grow">{t('SMTP-сервер')}<input value={host} required onChange={(e) => setHost(e.target.value)} /></label>
            <label>{t('Порт')}<input type="number" min={1} max={65535} value={port} onChange={(e) => setPort(Number(e.target.value))} /></label>
            <label>
              {t('Шифрование')}
              <select value={security} onChange={(e) => setSecurity(e.target.value)}>
                <option value="starttls">STARTTLS</option>
                <option value="ssl">SSL/TLS</option>
                <option value="none">{t('нет')}</option>
              </select>
            </label>
          </div>
          <div className="form-row">
            <label className="grow">{t('Логин')}<input value={username} autoComplete="off" onChange={(e) => setUsername(e.target.value)} /></label>
            <label className="grow">{t('Пароль')}<input type="password" autoComplete="new-password" value={password} placeholder={keep} onChange={(e) => setPassword(e.target.value)} /></label>
          </div>
          {security === 'none' && username.trim() && <p className="form-error">{t('Без шифрования логин и пароль уйдут по сети открытым текстом: панель такой канал не сохранит. Выберите STARTTLS или SSL/TLS.')}</p>}
          {!isAscii(username + password) && <p className="form-error">{t('Логин и пароль SMTP - только латиница, цифры и знаки ASCII: так требует вход по SMTP.')}</p>}
          <label>{t('От кого')}<input value={from} required placeholder="kaskan@example.com" onChange={(e) => setFrom(e.target.value)} /></label>
          <label>{t('Кому (через запятую)')}<input value={to} required onChange={(e) => setTo(e.target.value)} /></label>
        </>)}
        {type === 'webhook' && (<>
          <label>URL<input value={url} required={!channel} autoComplete="off"
            placeholder={channel ? `${String(cfg.url ?? '')}/... - ${keep}` : 'https://hooks.example.com/kaskan'}
            onChange={(e) => setUrl(e.target.value)} /></label>
          {(url.trim() || String(cfg.url ?? '')).toLowerCase().startsWith('http://') && (
            <p className="form-error">{t('Адрес по http: события, ключ в адресе и подпись идут по сети открытым текстом. Используйте https, если получатель его поддерживает.')}</p>
          )}
          <label>
            {t('Секрет для подписи (HMAC-SHA256 в заголовке X-Kaskan-Signature)')}
            <input type="password" autoComplete="off" value={secret} placeholder={keep} onChange={(e) => setSecret(e.target.value)} />
          </label>
        </>)}
        <div className="form-row">
          <label>
            {t('Когда')}
            <select value={mode} onChange={(e) => setMode(e.target.value as ChannelMode)}>
              <option value="smart">{t('срочное сразу, остальное сводкой')}</option>
              <option value="instant">{t('сразу')}</option>
              <option value="digest">{t('сводка раз в сутки')}</option>
            </select>
          </label>
          {mode !== 'instant' && (
            <label>{t('Час (UTC)')}<input type="number" min={0} max={23} value={hour} onChange={(e) => setHour(Number(e.target.value))} /></label>
          )}
          <label>
            {t('Язык')}
            <select value={language} onChange={(e) => setLanguage(e.target.value as 'ru' | 'en')}>
              <option value="ru">{t('Русский')}</option>
              <option value="en">English</option>
            </select>
          </label>
        </div>
        {mode === 'smart' && <p className="muted small">{t('Срочное (высокая и критическая важность, горячие уязвимости на ваших объектах) уходит сразу. Одинаковые события на нескольких объектах приходят одним сообщением, поток событий - одной пачкой. Остальное - в сводке раз в сутки, пустая сводка не приходит.')}</p>}
        <WhatToSend sel={sel} onChange={setSel} />
        {error && <p role="alert" className="form-error">{error}</p>}
        <div className="actions">
          <button type="button" className="ghost" onClick={onClose}>{t('Отмена')}</button>
          <button type="submit" disabled={busy}>{t('Сохранить')}</button>
        </div>
      </form>
    </Modal>
  )
}

/** Раздел «Что присылать»: быстрые наборы, порог важности, виды по группам и выбор KEV. */
function WhatToSend({ sel, onChange }: { sel: Selection; onChange: (s: Selection) => void }) {
  const { t } = useI18n()
  const id = useId()
  const preset = presetOf(sel)
  const hint = PRESETS.find((p) => p.id === preset)?.hint
  const toggle = (k: AlertKind, on: boolean) =>
    onChange({ ...sel, kinds: on ? [...sel.kinds, k] : sel.kinds.filter((x) => x !== k) })

  return (
    <section className="notify-what" aria-labelledby={`${id}-title`}>
      <div className="notify-what-head">
        <span className="title-help"><h4 id={`${id}-title`}>{t('Что присылать')}</h4><HelpLink section="notify-what" name={t('Что присылать')} /></span>
        <div className="segmented" role="group" aria-label={t('Быстрые наборы')}>
          {PRESETS.map((p) => (
            <button key={p.id} type="button" className={`seg${preset === p.id ? ' seg-active' : ''}`}
              aria-pressed={preset === p.id} title={t(p.hint)} onClick={() => onChange(applyPreset(p.id))}>
              {t(p.label)}
            </button>
          ))}
        </div>
      </div>
      <p className="muted small">{hint ? t(hint) : t('Свой выбор. Кнопка набора заново расставит галочки и порог.')}</p>
      <label className="notify-sev">
        {t('Присылать события важности не ниже')}
        <select value={sel.minSev} onChange={(e) => onChange({ ...sel, minSev: e.target.value as Severity })}>
          {SEVERITIES.map((s) => <option key={s} value={s}>{t(SEVERITY_LABEL[s])}</option>)}
        </select>
        <span className="muted small">{t('Событие ниже порога не придет ни сразу, ни в сводке. Порог действует на все виды ниже.')}</span>
      </label>
      <div className="notify-groups">
        {KIND_GROUPS.map((g) => (
          <fieldset key={g.id} className={`notify-group notify-group-${g.id}`}>
            <legend>
              <IconChip name={GROUP_ICON[g.id].name} tone={GROUP_ICON[g.id].tone} size="sm" />
              {t(g.title)}
            </legend>
            {g.kinds.map((k) => k === 'kev_added' ? (
              <div key={k} className="notify-kind" role="radiogroup" aria-labelledby={`${id}-kev`}>
                <span className="notify-kind-text">
                  <span className="notify-kind-name" id={`${id}-kev`}>{t(ALERT_KIND_LABEL[k])}</span>
                  <span className="muted small">{t(KIND_HINT[k])}</span>
                </span>
                <span className="notify-kev">
                  {KEV_CHOICES.map((c) => (
                    <label key={c.id} className="check small">
                      <input type="radio" name={`${id}-kev`} value={c.id} checked={sel.kev === c.id}
                        onChange={() => onChange({ ...sel, kev: c.id })} />
                      {t(c.label)}
                    </label>
                  ))}
                </span>
              </div>
            ) : (
              <label key={k} className="check notify-kind">
                <input type="checkbox" checked={sel.kinds.includes(k)} onChange={(e) => toggle(k, e.target.checked)} />
                <span className="notify-kind-text">
                  <span className="notify-kind-name">
                    {t(ALERT_KIND_LABEL[k])}
                    {sel.kinds.includes(k) && belowThreshold(k, sel.minSev) && (
                      <span className="pill notify-below">{t('ниже порога, не придет')}</span>
                    )}
                  </span>
                  <span className="muted small">{t(KIND_HINT[k])}</span>
                </span>
              </label>
            ))}
          </fieldset>
        ))}
      </div>
    </section>
  )
}
