import { useEffect, useState } from 'react'
import { listConnections, type ConnectionCreated, type HostConnection } from '../../api'
import { useI18n } from '../../i18n'
import { Icon } from '../../icons'
import './AfterAddConnection.css'
import { pollVisible } from '../../poll'

type ConnectionView = {
  state: 'ready' | 'waiting' | 'connected' | 'expired' | 'revoked' | 'missing' | 'offline' | 'error' | 'late'
  title: string
  detail?: string
}

type PollResult = {
  id: number
  connection: HostConnection | null
  offline: boolean
}

const POLL_INTERVAL = 4000

function connectionView(c: HostConnection | null, expired: boolean, offline: boolean, copied: boolean): ConnectionView {
  if (!c) return { state: 'missing', title: 'Подключение не найдено' }
  if (c.status === 'revoked') return { state: 'revoked', title: 'Подключение отозвано' }
  if (c.status === 'expired') return { state: 'expired', title: 'Срок подключения истек' }
  if (c.status === 'pending' && (expired || c.state === 'not_installed')) {
    return { state: 'expired', title: 'Токен истек', detail: 'Получите команду установки заново в настройках объекта.' }
  }
  if (offline) return { state: 'offline', title: 'Не удалось обновить статус подключения', detail: 'Повторяем проверку автоматически.' }
  if (c.last_error || c.state === 'error') return { state: 'error', title: 'Ошибка подключения' }
  if (c.state === 'late' || c.state === 'silent') return { state: 'late', title: 'Агент давно не выходил на связь' }
  if (c.state === 'no_report') return { state: 'late', title: 'нет отчета' }
  if (c.state === 'interrupted') return { state: 'late', title: 'сбор прерван' }
  if (c.state === 'stale') return { state: 'late', title: 'давно не собирали' }

  if (c.mode === 'once' && c.status === 'done' && c.last_report_at) {
    return { state: 'connected', title: 'Отчет получен' }
  }
  if (c.mode === 'ssh' && c.status === 'active') {
    return c.last_report_at
      ? { state: 'connected', title: 'Подключение по SSH подтверждено', detail: 'Отчет получен' }
      : { state: 'waiting', title: 'Ждем первый отчет по SSH' }
  }
  if (c.mode === 'agent' && c.status === 'active') {
    // Регистрация выставляет оба времени одновременно. Опрос обновляет last_seen_at и выдает команду сбора.
    const checkedIn = c.last_seen_at && c.installed_at && Date.parse(c.last_seen_at) > Date.parse(c.installed_at)
    return checkedIn || c.collect_started_at || c.last_report_at
      ? { state: 'connected', title: 'Агент подключен', detail: c.last_report_at ? 'Отчет получен' : undefined }
      : { state: 'waiting', title: 'Ждем первый опрос агента' }
  }

  if (copied || c.last_seen_at) {
    const running = c.mode === 'once' ? 'сервер на связи, идет сбор данных' : 'сервер на связи, идет установка'
    return {
      state: 'waiting',
      title: c.mode === 'once' ? 'Ждем отчет с сервера' : 'Ждем ответа сервера',
      detail: c.last_seen_at ? running : 'Выполните команду на сервере',
    }
  }
  return { state: 'ready', title: 'Команда готова', detail: 'Скопируйте команду и выполните ее на сервере.' }
}

export function useAfterAddConnection(created: ConnectionCreated | null) {
  const [copiedId, setCopiedId] = useState<number | null>(null)
  const [poll, setPoll] = useState<PollResult | null>(null)
  const [now, setNow] = useState(Date.now)
  const id = created?.connection.id
  const latest = poll?.id === id ? poll : null
  const connection = latest ? latest.connection : created?.connection ?? null
  const copied = id !== undefined && copiedId === id
  const expired = !!created && now >= Date.parse(created.expires_at)
  const view = created ? connectionView(connection, expired, latest?.offline === true, copied) : null

  useEffect(() => {
    if (!created) return
    const initial = created.connection
    let disposed = false
    let request: AbortController | null = null

    async function refresh() {
      setNow(Date.now())
      if (request) return
      request = new AbortController()
      const timeout = setTimeout(() => request?.abort(), 2 * POLL_INTERVAL)
      try {
        const rows = await listConnections(initial.asset_id, request.signal)
        const current = rows.find((row) => row.id === initial.id && row.asset_id === initial.asset_id && row.mode === initial.mode)
        if (!disposed) setPoll({ id: initial.id, connection: current ?? null, offline: false })
      } catch {
        if (!disposed) {
          setPoll((last) => ({
            id: initial.id, connection: last?.id === initial.id ? last.connection : initial, offline: true,
          }))
        }
      } finally {
        clearTimeout(timeout)
        request = null
      }
    }

    void refresh()
    const stop = pollVisible(() => void refresh(), POLL_INTERVAL)
    return () => {
      disposed = true
      stop()
      request?.abort()
    }
  }, [created])

  return {
    view,
    animate: copied && view?.state === 'waiting',
    commandAvailable: connection?.status === 'pending' && view?.state !== 'expired',
    markCopied: () => setCopiedId(id ?? null),
  }
}

export function AfterAddConnection({ view, animate }: { view: ConnectionView; animate: boolean }) {
  const { t } = useI18n()
  return (
    <div className="after-connection" data-state={view.state} role="status" aria-atomic="true">
      <span className="after-connection-copy">
        <strong>{t(view.title)}</strong>
        {view.detail && <span className="small muted">{t(view.detail)}</span>}
      </span>
      <span className="after-connection-wire" aria-hidden="true">
        <span className="after-connection-node"><Icon name="server" size={20} />{t('Сервер')}</span>
        <span className="after-connection-line">{animate && <span className="after-connection-packet" />}</span>
        <span className="after-connection-node"><Icon name="monitor" size={20} />{t('Панель')}</span>
      </span>
    </div>
  )
}
