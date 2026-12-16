// Фоновые опросы страниц. Пока вкладка скрыта, запросы не идут: открытая в фоне панель не должна
// весь день дергать API. При возврате на вкладку - сразу один опрос и дальше по интервалу.

type VisibilityDoc = Pick<Document, 'visibilityState' | 'addEventListener' | 'removeEventListener'>

export type PollOptions = {
  /** Прекратить опрос через столько миллисекунд от старта (время скрытой вкладки тоже считается). */
  maxMs?: number
  /** Вызывается один раз, когда опрос остановлен по maxMs. */
  onTimeout?: () => void
  doc?: VisibilityDoc
  now?: () => number
}

/** Запускает tick каждые ms, пока вкладка видима. Первый вызов делает сам компонент. Возвращает остановку. */
export function pollVisible(tick: () => void, ms: number, opts: PollOptions = {}): () => void {
  const doc = opts.doc ?? document
  const now = opts.now ?? Date.now
  const deadline = opts.maxMs === undefined ? Infinity : now() + opts.maxMs
  let timer: ReturnType<typeof setInterval> | undefined
  let stopped = false

  const stop = () => {
    stopped = true
    clearInterval(timer)
    timer = undefined
    doc.removeEventListener('visibilitychange', onVisibility)
  }
  const expired = () => {
    if (now() < deadline) return false
    stop()
    opts.onTimeout?.()
    return true
  }
  const step = () => {
    if (!expired()) tick()
  }
  const arm = () => {
    if (timer === undefined) timer = setInterval(step, ms)
  }
  function onVisibility() {
    if (stopped) return
    if (doc.visibilityState === 'hidden') {
      clearInterval(timer)
      timer = undefined
    } else if (timer === undefined) {
      step()
      if (!stopped) arm()
    }
  }

  if (doc.visibilityState !== 'hidden') arm()
  doc.addEventListener('visibilitychange', onVisibility)
  return stop
}

/** Ответ 4xx: повтор того же запроса ничего не изменит (задачи нет, прав нет), опрос надо остановить.
 * 408 и 429 - временные, их можно повторять. */
export function isFinalError(err: unknown): boolean {
  const status = (err as { status?: unknown } | null)?.status
  return typeof status === 'number' && status >= 400 && status < 500 && status !== 408 && status !== 429
}
