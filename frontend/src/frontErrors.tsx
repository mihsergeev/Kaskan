import { Component, type ErrorInfo, type ReactNode } from 'react'
import { ApiError, currentPage, reportFrontError } from './api'
import { BUILD } from './buildInfo'
import { checkBuild, useBuildState } from './buildWatch'
import { useI18n } from './i18n'

// Ошибки интерфейса уходят в журнал ошибок панели. Только у вошедшего (без входа запрос не
// пройдет), одинаковая - не чаще раза в минуту, не больше MAX за загрузку страницы.
const MAX = 15
const seen = new Map<string, number>()
let sent = 0
let enabled = false

export function setFrontErrorsEnabled(on: boolean) {
  enabled = on
}

function send(kind: 'error' | 'rejection' | 'render', message: string, stack: string) {
  if (!enabled || sent >= MAX) return
  const key = `${kind}|${message}`
  const now = Date.now()
  if (now - (seen.get(key) ?? 0) < 60_000) return
  seen.set(key, now)
  sent += 1
  const page = currentPage()
  // перед отправкой - какая сборка интерфейса сейчас на сервере: ошибка вкладки, открытой до
  // выката, попадет в журнал с пометкой «старая вкладка», а не как сбой текущего кода
  void checkBuild(true).then((s) => reportFrontError({
    kind, message: message.slice(0, 2000), stack: stack.slice(0, 8000), page, build: BUILD, latest: s.latest ?? '',
  })).catch(() => {})
}

export function installFrontErrors() {
  window.addEventListener('error', (e) => {
    // ошибка загрузки картинки или скрипта приходит без текста - это не сбой кода
    if (!e.message && !e.error) return
    const err = e.error as Error | undefined
    send('error', e.message || String(err), err?.stack ?? `${e.filename}:${e.lineno}:${e.colno}`)
  })
  window.addEventListener('unhandledrejection', (e) => {
    const r = e.reason as unknown
    // отказ API интерфейс показывает сам, а сбой бэкенда пишет бэкенд
    if (r instanceof ApiError) return
    const err = r instanceof Error ? r : null
    send('rejection', err ? `${err.name}: ${err.message}` : String(r), err?.stack ?? '')
  })
}

function Fallback({ onRetry }: { onRetry: () => void }) {
  const { t } = useI18n()
  const { stale } = useBuildState()
  if (stale) {
    // старый код против нового API: чинит перезагрузка, а не повтор
    return (
      <div className="card notice">
        <strong>{t('Панель обновилась, перезагрузите страницу.')}</strong>{' '}
        <span className="muted">{t('Эта вкладка открыта до обновления и работает со старой версией интерфейса.')}</span>
        <div className="actions">
          <button type="button" onClick={() => window.location.reload()}>{t('Перезагрузить')}</button>
        </div>
      </div>
    )
  }
  return (
    <div className="card notice notice-danger">
      <strong>{t('Интерфейс не смог показать эту страницу.')}</strong>{' '}
      <span className="muted">{t('Ошибка записана в журнал ошибок панели. Попробуйте открыть страницу снова.')}</span>
      <div className="actions">
        <button type="button" onClick={onRetry}>{t('Открыть снова')}</button>
        <button type="button" className="ghost" onClick={() => window.location.reload()}>{t('Перезагрузить')}</button>
      </div>
    </div>
  )
}

type BoundaryProps = {
  children: ReactNode
  resetKey?: string
  /** что показать вместо упавшего блока; по умолчанию - сообщение о странице. Мелким блокам шапки (поиск,
   *  меню, очередь) - null: сбой одного из них не должен закрывать панель целиком */
  fallback?: ReactNode
}

/** Сбой отрисовки: вместо пустого экрана - сообщение и запись в журнал. */
export class ErrorBoundary extends Component<BoundaryProps, { failed: boolean; key?: string }> {
  state: { failed: boolean; key?: string } = { failed: false }

  static getDerivedStateFromError() {
    return { failed: true }
  }

  static getDerivedStateFromProps(props: { resetKey?: string }, state: { failed: boolean; key?: string }) {
    // переход на другую страницу снимает упавшее состояние
    if (props.resetKey !== state.key) return { failed: false, key: props.resetKey }
    return null
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    send('render', `${error.name}: ${error.message}`, `${error.stack ?? ''}\n\ncomponent:${info.componentStack ?? ''}`)
  }

  render() {
    if (this.state.failed) {
      return this.props.fallback !== undefined ? this.props.fallback : <Fallback onRetry={() => this.setState({ failed: false })} />
    }
    return this.props.children
  }
}
