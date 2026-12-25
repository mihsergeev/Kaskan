import { useEffect, useState } from 'react'
import { getDeepWindow, runJobNow, type Job } from '../../api'
import { errorText } from '../../errors'
import { useI18n } from '../../i18n'

// Окно глубокого скана меняется редко: один запрос на минуту для всех списков и карточек.
let cache: { at: number; value: Promise<string | null> } | null = null

function loadWindow(): Promise<string | null> {
  if (!cache || Date.now() - cache.at > 60_000) {
    cache = { at: Date.now(), value: getDeepWindow().then((w) => w.window).catch(() => null) }
  }
  return cache.value
}

export function useDeepWindow(): string | null {
  const [value, setValue] = useState<string | null>(null)
  useEffect(() => {
    let alive = true
    void loadWindow().then((w) => { if (alive) setValue(w) })
    return () => { alive = false }
  }, [])
  return value
}

/** Минут до начала окна "ЧЧ:ММ-ЧЧ:ММ" (UTC); 0 - окно открыто, null - окно не разобрать. */
export function minutesToWindow(span: string, now = new Date()): number | null {
  const m = /^(\d{2}):(\d{2})-(\d{2}):(\d{2})$/.exec(span)
  if (!m) return null
  const start = Number(m[1]) * 60 + Number(m[2])
  const end = Number(m[3]) * 60 + Number(m[4])
  const cur = now.getUTCHours() * 60 + now.getUTCMinutes()
  const open = start < end ? cur >= start && cur < end : cur >= start || cur < end
  if (open) return 0
  return (start - cur + 1440) % 1440
}

/** Глубокая задача в очереди, которую сканер возьмет только в окно. */
export function waitsForWindow(job: Pick<Job, 'status' | 'profile' | 'skip_window'>, span: string | null): boolean {
  if (job.status !== 'queued' || job.profile !== 'deep' || job.skip_window || !span) return false
  return (minutesToWindow(span) ?? 0) > 0
}

function untilText(minutes: number, t: (s: string, p?: Record<string, string | number>) => string): string {
  const h = Math.floor(minutes / 60)
  const m = minutes % 60
  return h > 0 ? t('через {h} ч {m} мин', { h, m }) : t('через {m} мин', { m })
}

/** Почему глубокая задача ждет и кнопка запуска вне окна (только админу). */
export function DeepWait({ job, span, isAdmin, compact = false, onStarted }: {
  job: Pick<Job, 'id' | 'status' | 'profile' | 'skip_window'>
  span: string | null
  isAdmin: boolean
  compact?: boolean
  onStarted: () => void
}) {
  const { t } = useI18n()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  if (job.status === 'queued' && job.profile === 'deep' && job.skip_window) {
    return <span className="muted small">{t('Запущена вне окна, сканер возьмет ее, как только у него будет свободное место.')}</span>
  }
  if (!span || !waitsForWindow(job, span)) return null
  const minutes = minutesToWindow(span) ?? 0

  async function start() {
    setBusy(true)
    setError(null)
    try {
      await runJobNow(job.id)
      onStarted()
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  const text = compact
    ? t('ждет окна, {when}', { when: untilText(minutes, t) })
    : t('Ждет окна глубокого скана {window} UTC, начнется {when}.', { window: span, when: untilText(minutes, t) })
  return (
    <span className={compact ? 'deep-wait deep-wait--compact' : 'deep-wait'}>
      <span className={compact ? 'small' : undefined}>{text}</span>
      {isAdmin && (
        <button type="button" className={compact ? 'ghost small-btn' : 'small-btn'} disabled={busy}
          onClick={(e) => { e.stopPropagation(); void start() }}>
          {t('Запустить сейчас')}
        </button>
      )}
      {error && <span role="alert" className="form-error small">{error}</span>}
    </span>
  )
}
