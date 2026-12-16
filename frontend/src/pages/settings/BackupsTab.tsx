import { useEffect, useState } from 'react'
import { backupStatus, type BackupStatus } from '../../api'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { fmtSize } from '../../system'
import { CopyBox } from '../assets/HostPanel'

const CRON = '17 3 * * * root cd /opt/kaskan && ops/backup.sh >> /var/log/kaskan-backup.log 2>&1'

/** Бэкапы базы: их делает ops/backup.sh на хосте, панель только показывает статус. */
export function BackupsTab() {
  const { t, lang } = useI18n()
  const [st, setSt] = useState<BackupStatus | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    backupStatus().then(setSt).catch((err) => setError(errorText(err, t)))
  }, [t])

  if (error) return <div className="card"><p className="form-error">{error}</p></div>
  if (!st) return <div className="card"><p className="muted">{t('Загрузка…')}</p></div>

  const state = !st.configured ? 'off' : !st.ok ? 'failed' : st.stale ? 'stale' : 'ok'
  const title = {
    off: t('Бэкапы не настроены'),
    failed: t('Последний бэкап не удался'),
    stale: t('Бэкап давно не делался'),
    ok: t('Бэкапы в порядке'),
  }[state]

  return (
    <>
      <div className={`card backup-status backup-${state}`}>
        <div className="backup-status-head">
          <span className="backup-dot" aria-hidden="true" />
          <h3>{title}</h3>
        </div>
        {st.configured ? (
          <dl className="kv">
            <dt>{t('Последний запуск')}</dt><dd>{st.at ? fmtDate(st.at, lang) : '—'}</dd>
            {st.file && <><dt>{t('Файл')}</dt><dd className="mono break">{st.file}{st.size ? ` · ${fmtSize(st.size)}` : ''}</dd></>}
            <dt>{t('Хранится')}</dt><dd>{t('{n} последних, сейчас {m}', { n: st.keep || '—', m: st.files.length })}</dd>
            <dt>{t('Копия на другой сервер')}</dt>
            <dd>{st.offsite === 'ok' ? t('отправлена') : st.offsite === 'failed' ? t('не отправлена') : t('не настроена')}</dd>
            {st.detail && <><dt>{t('Ошибка')}</dt><dd className="form-error break">{st.detail}</dd></>}
          </dl>
        ) : (
          <div className="form-stack">
            <p className="small">{t('Бэкап делает скрипт ops/backup.sh на сервере с панелью: pg_dump базы, шифрование на лету, проверка, ротация и, по желанию, копия на другой сервер. Запустите его один раз от root из каталога установки, затем добавьте в расписание:')}</p>
            <CopyBox text={CRON} pre />
            <p className="small muted">{t('При первом запуске скрипт создаст ключ шифрования secret/backup.key. Сохраните копию ключа в менеджере паролей: без него бэкап не открыть.')}</p>
          </div>
        )}
        {st.configured && (state !== 'ok') && (
          <p className="small muted">{t('Панель поднимает тревогу, если удачного бэкапа нет больше {h} ч или последний запуск упал.', { h: st.max_age_hours })}</p>
        )}
      </div>

      {st.files.length > 0 && (
        <div className="card">
          <h3>{t('Файлы бэкапов')}</h3>
          <div className="table-wrap">
            <table className="data">
              <thead><tr><th>{t('Файл')}</th><th>{t('Размер')}</th><th>{t('Создан')}</th></tr></thead>
              <tbody>
                {st.files.map((f) => (
                  <tr key={f.name}>
                    <td className="mono small">{f.name}</td>
                    <td className="nowrap">{fmtSize(f.size)}</td>
                    <td className="nowrap">{fmtDate(f.mtime, lang)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="card">
        <h3>{t('Проверка и восстановление')}</h3>
        <p className="small">{t('Раз в месяц проверяйте, что бэкап действительно восстанавливается: скрипт поднимет одноразовую базу без сети, зальет в нее свежий бэкап и сверит число записей с рабочей. Рабочую базу он не трогает.')}</p>
        <CopyBox text="ops/restore-test.sh" />
        <p className="small">{t('Восстановление: скрипт сделает страховочный бэкап текущей базы, остановит службы, зальет выбранный бэкап одной транзакцией и запустит службы снова.')}</p>
        <CopyBox text="ops/restore.sh backups/kaskan-YYYYMMDD-HHMMSS.dump.sealed" />
      </div>
    </>
  )
}
