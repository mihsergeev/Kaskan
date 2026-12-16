import { useEffect, useState } from 'react'
import { alertsUnseen } from '../../api'
import { useI18n } from '../../i18n'

/** Раздел «События» отметил прочитанное: бейдж в меню перечитывает счетчик сразу. */
export const ALERTS_SEEN_EVENT = 'kaskan:alerts-seen'

export function notifyAlertsSeen() {
  window.dispatchEvent(new Event(ALERTS_SEEN_EVENT))
}

const POLL_MS = 60000

/** Число новых событий у пункта «События» в верхнем меню. */
export function UnseenBadge() {
  const { t } = useI18n()
  const [count, setCount] = useState(0)

  useEffect(() => {
    let active = true
    let timer: number | undefined
    // ответ на устаревший запрос (опрос и отметка пересеклись) не применяется
    let seq = 0
    async function load() {
      const mine = ++seq
      window.clearTimeout(timer)
      // скрытая вкладка не опрашивает: при возврате на нее счетчик перечитывается сразу
      if (document.visibilityState === 'hidden') return
      try {
        const next = await alertsUnseen()
        if (active && mine === seq) setCount(next.count)
      } catch {
        // нет связи - бейдж остается прежним до следующей попытки
      }
      if (active && mine === seq) timer = window.setTimeout(load, POLL_MS)
    }
    const onSeen = () => void load()
    const onVisible = () => { if (document.visibilityState === 'visible') void load() }
    void load()
    window.addEventListener(ALERTS_SEEN_EVENT, onSeen)
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      active = false
      window.clearTimeout(timer)
      window.removeEventListener(ALERTS_SEEN_EVENT, onSeen)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [])

  if (count <= 0) return null
  const label = t('Новых событий: {n}', { n: count })
  return <span className="count-badge navlink-badge" title={label} aria-label={label}>{count > 99 ? '99+' : count}</span>
}
