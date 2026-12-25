import { useCallback, useEffect, useState, type FormEvent } from 'react'
import {
  createProbeNode, deleteProbeNode, probeNodes, reissueProbeToken, setProbeInterval,
  type ProbeNode, type ProbeNodeCreated, type ProbeNodes,
} from '../../api'
import { useElevation } from '../../elevation'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { REASON_TEXT } from '../../labels'
import { ago } from '../../system'
import { CopyBox } from '../assets/HostPanel'

const STATE: Record<ProbeNode['state'], string> = {
  pending: 'ждет установки',
  not_installed: 'не установлен',
  online: 'на связи',
  checking: 'проверяет',
  late: 'опаздывает',
  silent: 'молчит',
  error: 'ошибка',
}

const TONE: Record<ProbeNode['state_tone'], string> = { ok: 'pill-ok', warn: 'pill-warn', bad: 'pill-danger', muted: 'pill-muted' }

const INTERVALS = [1, 3, 6, 12, 24, 48, 168]

/** Почему узел не уложился или в чем ошибка: partial:12/40 - проверено 12 из 40 портов. */
function errorLine(n: ProbeNode, t: (s: string, p?: Record<string, string | number>) => string): string {
  const m = /^partial:(\d+)\/(\d+)$/.exec(n.last_error)
  if (m) return t('в прошлый раз проверено {done} из {total} портов: не хватило времени, остальные - в следующий раз', { done: m[1], total: m[2] })
  return n.last_error
}

/** Узлы проверки: машины с другим адресом, откуда панель проверяет TCP-порты серверов. */
export function ProbeTab() {
  const { t, lang } = useI18n()
  const { run } = useElevation()
  const [data, setData] = useState<ProbeNodes | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [form, setForm] = useState(false)
  const [name, setName] = useState('')
  const [busy, setBusy] = useState(false)
  const [created, setCreated] = useState<ProbeNodeCreated | null>(null)
  const [removed, setRemoved] = useState<ProbeNode | null>(null)

  const load = useCallback(() => {
    probeNodes().then(setData).catch((err) => setError(errorText(err, t)))
  }, [t])
  useEffect(load, [load])

  async function act(fn: () => Promise<void>) {
    setBusy(true)
    setError(null)
    try {
      await fn()
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  function submit(e: FormEvent) {
    e.preventDefault()
    void act(async () => {
      setCreated(await run(() => createProbeNode(name.trim())))
      setRemoved(null)
      setForm(false)
      setName('')
      load()
    })
  }

  function remove(n: ProbeNode) {
    if (!confirm(t('Удалить узел {name}? Его токен перестанет действовать, результаты узла удалятся. Службу на самом узле удалите командой, которую панель покажет.', { name: n.name }))) return
    void act(async () => {
      await run(() => deleteProbeNode(n.id))
      setRemoved(n)
      if (created?.node.id === n.id) setCreated(null)
      load()
    })
  }

  function interval(hours: number) {
    void act(async () => {
      await run(() => setProbeInterval(hours))
      load()
    })
  }

  const now = Date.now()
  return (
    <>
      <div className="settings-head">
        <div>
          <h2>{t('Узлы проверки')}</h2>
          <p className="muted small">
            {t('Скан панели идет с ее адреса, а он часто в белом списке серверов: скан видит открытым то, что для остальных закрыто. Узел проверки - kaskan-agent на другой машине (другой провайдер, другой адрес). Он сам забирает у панели задания и проверяет TCP-порты серверов простым соединением, ничего не слушает и команд не принимает. Результат узла - главный ответ «Снаружи» в карточке сервера.')}
          </p>
        </div>
        {!form && <button type="button" onClick={() => { setForm(true); setCreated(null) }} disabled={data !== null && !data.available}>{t('Добавить узел')}</button>}
      </div>

      {data !== null && !data.available && (
        <p className="form-error">{t('Подписанные сборки коллектора недоступны: узел не поставить.')} {t(REASON_TEXT[data.error] ?? data.error)}</p>
      )}

      {form && (
        <form className="card token-form" onSubmit={submit}>
          <h3>{t('Новый узел')}</h3>
          <div className="token-form-row">
            <input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} autoFocus
              placeholder={t('например, probe-de-hetzner')} aria-label={t('Имя узла')} />
          </div>
          <p className="muted small">{t('Имя видно в карточке сервера: «с узла <имя>: открыт». Удобно назвать по стране или провайдеру.')}</p>
          {error && <p role="alert" className="form-error">{error}</p>}
          <div className="actions">
            <button type="submit" disabled={busy || !name.trim()}>{t('Получить команду установки')}</button>
            <button type="button" className="ghost" onClick={() => { setForm(false); setError(null) }}>{t('Отмена')}</button>
          </div>
        </form>
      )}

      {created && (
        <div className="card token-created">
          <h3>{t('Команда установки узла {name}', { name: created.node.name })}</h3>
          <p className="small">{t('Выполните на машине узла (Linux с systemd 248+, нужен sudo). Токен в команде одноразовый и действует до {date}.', { date: fmtDate(created.expires_at, lang) })}</p>
          <CopyBox pre text={created.command} secret={created.token} />
          {created.verified_command && (
            <details className="small">
              <summary>{t('Установщик из релиза на GitHub')}</summary>
              <p className="muted">{t('Команда загружает установщик из релиза Kaskan на GitHub и сверяет SHA256SUMS. Установщик проверяет сборки ключами релиза.')}</p>
              <CopyBox pre text={created.verified_command} secret={created.token} />
            </details>
          )}
          <p className="muted small">{t('Установщик проверит подпись и SHA-256 сборки и поставит службу kaskan-probe@<имя панели>: без привилегий, только исходящие соединения к панели и к адресам из заданий. На одном сервере можно держать узлы нескольких панелей: узлы других панелей установка не трогает. Самообновление - одним таймером на все узлы сервера.')}</p>
          <div className="actions">
            <button type="button" className="ghost" onClick={() => setCreated(null)}>{t('Готово')}</button>
          </div>
        </div>
      )}

      {removed && (
        <div className="card">
          {removed.uninstall_command ? (
            <>
              <p className="small">{t('Узел {name} удален в панели. На самом узле удалите службу:', { name: removed.name })}</p>
              <CopyBox text={removed.uninstall_command} />
            </>
          ) : (
            <p className="small">{t('Узел {name} удален в панели. На самом узле удалите службу командой uninstall probe --panel <адрес этой панели>.', { name: removed.name })}</p>
          )}
          <div className="actions">
            <button type="button" className="ghost" onClick={() => setRemoved(null)}>{t('Готово')}</button>
          </div>
        </div>
      )}

      {!form && error && <p role="alert" className="form-error">{error}</p>}

      <div className="card">
        {data === null ? <p className="muted">{t('Загрузка…')}</p> : data.nodes.length === 0 ? (
          <p className="muted">{t('Узлов пока нет. Без них «Снаружи» в карточке сервера - по правилам фаервола и скану с адреса панели, как раньше.')}</p>
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>{t('Узел')}</th>
                  <th>{t('Адрес узла')}</th>
                  <th>{t('Сборка')}</th>
                  <th>{t('На связи')}</th>
                  <th>{t('Проверено')}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {data.nodes.map((n) => (
                  <tr key={n.id}>
                    <td>
                      <b>{n.name}</b>{' '}
                      <span className={`pill ${TONE[n.state_tone] ?? ''}`}>{t(STATE[n.state] ?? n.state)}</span>
                      {n.hostname && <div className="muted small mono">{n.hostname}</div>}
                      {n.last_error && <div className={n.last_error.startsWith('partial:') ? 'muted small' : 'form-error small'}>{errorLine(n, t)}</div>}
                      {n.state === 'pending' && n.enroll_expires_at && (
                        <div className="muted small">{t('токен установки действует до {date}', { date: fmtDate(n.enroll_expires_at, lang) })}</div>
                      )}
                    </td>
                    <td className="mono small">{n.remote_ip || '—'}</td>
                    <td className="small">
                      {n.version ? <span className="mono">{n.version}{n.build ? ` · ${n.build}` : ''}{n.arch ? ` · ${n.arch}` : ''}</span> : '—'}
                      {n.available_version && <div className="muted">{t('панель раздает {v}', { v: n.available_version })}</div>}
                      {n.auto_update === false && <div className="muted">{t('самообновление выключено')}</div>}
                      {n.update_status === 'rolled_back' && <div className="form-error">{t('обновление откатилось: {error}', { error: n.update_error })}</div>}
                    </td>
                    <td className="small" title={n.last_seen_at ? fmtDate(n.last_seen_at, lang) : undefined}>
                      {n.last_seen_at ? ago(n.last_seen_at, t, now) : <span className="muted">{t('еще не выходил на связь')}</span>}
                    </td>
                    <td className="small">
                      {n.last_report_at
                        ? <span title={fmtDate(n.last_report_at, lang)}>{ago(n.last_report_at, t, now)} · {t('серверов: {n}, открытых портов: {p}', { n: n.servers, p: n.open_ports })}</span>
                        : <span className="muted">{t('еще не проверял')}</span>}
                    </td>
                    <td className="actions-cell nowrap">
                      {n.status === 'pending' && (
                        <button type="button" className="ghost small-btn" disabled={busy}
                          onClick={() => void act(async () => { setCreated(await run(() => reissueProbeToken(n.id))); load() })}>
                          {t('Новая команда')}
                        </button>
                      )}
                      <button type="button" className="ghost danger small-btn" disabled={busy} onClick={() => remove(n)}>{t('Удалить')}</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {data !== null && (
        <div className="card">
          <h3>{t('Как часто проверять')}</h3>
          <p className="muted small">
            {t('Узел проверяет каждый сервер раз в столько часов, а также после нового снимка агента и после скана портов («Проверить снова» в карточке). Узел спрашивает панель раз в {n} с.', { n: data.poll_seconds })}
          </p>
          <div className="segmented" role="radiogroup" aria-label={t('Как часто проверять')}>
            {INTERVALS.map((h) => (
              <button key={h} type="button" role="radio" aria-checked={data.interval_hours === h} disabled={busy}
                className={data.interval_hours === h ? 'seg seg-active' : 'seg'} onClick={() => interval(h)}>
                {h === 168 ? t('раз в неделю') : t('{n} ч', { n: h })}
              </button>
            ))}
          </div>
          <p className="muted small">
            {t('Что проверяет узел: TCP-порты, которые по снимку агента слушают на всех интерфейсах, и открытые по последнему скану - только у серверов, которым разрешены активные проверки, и только по публичным адресам. UDP с узла не проверяется. Узел делает только соединение и сразу его закрывает: на сервере ничего не меняется.')}
          </p>
        </div>
      )}
    </>
  )
}
