import { useEffect, useState, type FormEvent } from 'react'
import { collectorInfo, setCollectorSshFrom, type CollectorInfo, type Me } from '../../api'
import { useElevation } from '../../elevation'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { REASON_TEXT } from '../../labels'

export function CollectorTab({ me }: { me: Me }) {
  const { t, lang } = useI18n()
  const [info, setInfo] = useState<CollectorInfo | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    collectorInfo().then(setInfo).catch((err) => setError(errorText(err, t)))
  }, [t])

  if (error) return <div className="card"><p className="form-error">{error}</p></div>
  if (!info) return <div className="card"><p className="muted">{t('Загрузка…')}</p></div>
  return (
    <>
      <div className="card">
        <div className="card-head">
          <h3>{t('Сборки коллектора')}</h3>
          {info.available
            ? <span className="pill pill-ok">{t('Подпись проверена')}</span>
            : <span className="pill pill-warn">{t('коллектор недоступен')}</span>}
        </div>
        <p className="muted small">
          {t('Подписанные сборки kaskan-agent, которые панель раздает серверам. Панель проверяет подпись манифеста перед раздачей, установочный скрипт - еще раз на сервере.')}
        </p>
        {!info.available && <p className="form-error">{t(REASON_TEXT[info.error] ?? info.error)}</p>}
        <dl className="kv">
          <dt>{t('Версия')}</dt><dd className="mono">{info.version || '—'}</dd>
          <dt>{t('Выпущена')}</dt><dd>{info.released ? fmtDate(info.released, lang) : '—'}</dd>
          <dt>{t('Ключ подписи')}</dt><dd className="mono break">{info.fingerprint || '—'}</dd>
        </dl>
        <p className="muted small">{t('Агент спрашивает панель раз в {n} с, токен установки живет {m} мин.', { n: info.poll_seconds, m: info.enroll_minutes })}</p>
      </div>
      <div className="card">
        <h3>{t('Ключ SSH панели')}</h3>
        <p className="muted small">
          {t('Этот открытый ключ установщик кладет в authorized_keys учетки kaskan-audit с ограничением restrict,command=... Закрытый ключ хранится в базе панели и наружу не отдается.')}
        </p>
        <code className="secret-box mono">{info.ssh_public_key}</code>
      </div>
      <SshFromCard me={me} initial={info.ssh_from ?? ''} />
    </>
  )
}

/** Адреса, с которых сканер панели ходит на серверы по SSH: from= по умолчанию
 *  в окне подключения сервера. Панель сама свой внешний адрес не угадывает. */
function SshFromCard({ me, initial }: { me: Me; initial: string }) {
  const { t } = useI18n()
  const { run } = useElevation()
  const [value, setValue] = useState(initial)
  const [saved, setSaved] = useState(initial)
  const [error, setError] = useState<string | null>(null)

  async function save(e: FormEvent) {
    e.preventDefault()
    setError(null)
    try {
      const r = await run(() => setCollectorSshFrom(value.trim()))
      setSaved(r.ssh_from)
      setValue(r.ssh_from)
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  return (
    <div className="card">
      <h3>{t('Адрес панели для SSH (from=)')}</h3>
      <p className="muted small">
        {t('С каких адресов сканер панели подключается к серверам по SSH: внешний адрес панели, а за NAT - адрес выхода в интернет. Окно подключения сервера подставит его в from= ключа панели в authorized_keys: даже утекший ключ не сработает с другого адреса. Неверный адрес сломает подключение, поэтому панель его не угадывает. Пусто - from= не добавляется. Уже подключенные серверы не меняются.')}
      </p>
      {me.role === 'admin' ? (
        <form className="toolbar" onSubmit={save}>
          <input value={value} onChange={(e) => setValue(e.target.value)} placeholder="203.0.113.10"
            aria-label={t('Адрес панели для SSH (from=)')} maxLength={255} />
          <button type="submit" disabled={value.trim() === saved}>{t('Сохранить')}</button>
        </form>
      ) : <p className="mono">{saved || t('не задан')}</p>}
      {error && <p role="alert" className="form-error">{error}</p>}
    </div>
  )
}
