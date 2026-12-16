// Предложение внешних проверок по расписанию после подключения агента: плашка на «Обзоре»
// карточки сервера и галочка на последнем шаге мастера подключения. Когда показывать и что
// будет создано, решает бэкенд (GET /api/assets/{id}/schedules/recommended), здесь - только
// какой вариант текста показать.
//
// Модуль без JSX: его проверяет node --test (scripts/schedule-offer.test.mjs).
import type { ScheduleHint } from '../../api'

/** both - пассивная раз в сутки и стандартная раз в неделю; passive - только пассивная
 *  (активные проверки не разрешены); null - предлагать нечего. */
export type HintOffer = 'both' | 'passive' | null

type HintLike = Pick<ScheduleHint, 'show' | 'items'>

export function hintOffer(hint: HintLike | null | undefined): HintOffer {
  if (!hint?.show) return null
  const fresh = hint.items.filter((i) => !i.exists)
  const passive = fresh.some((i) => i.profile === 'passive')
  const standard = fresh.some((i) => i.profile === 'standard')
  if (passive && standard) return 'both'
  return passive ? 'passive' : null
}

/** Первый запуск каждой проверки предложения: для подписи «первый запуск ...». */
export function firstRuns(hint: HintLike): { passive: string | null; standard: string | null } {
  const at = (p: string) => hint.items.find((i) => i.profile === p && !i.exists)?.next_run_at ?? null
  return { passive: at('passive'), standard: at('standard') }
}
