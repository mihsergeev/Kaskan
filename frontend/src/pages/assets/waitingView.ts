// Блок «Ждем исправления» вкладки «Задачи»: разделы по статусу поставщика и что можно сделать уже сейчас.
// Чистые функции без React: их проверяет npm test (scripts/waiting-view.test.mjs).
import type { WaitItem, WaitSection } from '../../api'

export const WAIT_SECTIONS: WaitSection[] = ['waiting', 'vendor', 'eol', 'foreign']

/** Заголовок раздела и пояснение (ключи перевода). У «ждем» пояснение не нужно: оно в подписи блока. */
export const WAIT_SECTION_TEXT: Record<WaitSection, { title: string; note: string }> = {
  waiting: { title: 'Ждут исправления', note: '' },
  vendor: {
    title: 'Поставщик не будет исправлять',
    note: 'Поставщик решил не выпускать исправление (wont-fix) или отложил его (deferred). Ждать нечего: если пакет не нужен - удалите его, если нужен - ограничьте доступ к службе или примите риск.',
  },
  eol: {
    title: 'Выпуск ОС больше не поддерживается',
    note: 'Для этого выпуска ОС исправлений не будет: обновите ОС до поддерживаемого выпуска (задача про окончание поддержки ОС).',
  },
  // сторонняя сборка пакета ОС (nginx из nginx.org): «нет исправления» дистрибутива - о его пакете (backend thirdparty.py)
  foreign: {
    title: 'Сторонняя сборка: решение дистрибутива не применимо',
    note: 'Пакет поставлен не из архива дистрибутива (например, nginx из nginx.org), а «исправления нет» дистрибутива - о его собственном пакете. Записи апстрима об этой версии нет: проверьте бюллетень того, кто собрал пакет, и обновляйте из его репозитория.',
  },
}

export const WAIT_STATE_LABEL: Record<WaitItem['state'], string> = {
  affected: 'ждем исправления',
  wont_fix: 'не будет исправлено',
  deferred: 'отложено',
  eol: 'выпуск без поддержки',
  third_party: 'сторонняя сборка',
}

export type WaitGroup = { id: WaitSection; items: WaitItem[]; cves: number; open: boolean }

/** Непустые разделы по порядку. Открыт сразу только «ждут исправления»; решения поставщика и EOL свернуты. */
export function waitSections(items: WaitItem[]): WaitGroup[] {
  return WAIT_SECTIONS.map((id) => {
    const rows = items.filter((i) => i.section === id)
    return { id, items: rows, cves: rows.reduce((s, i) => s + i.total, 0), open: id === 'waiting' }
  }).filter((g) => g.items.length > 0)
}

/** Сколько пакетов можно убрать или закрыть уже сейчас: есть подсказка «лишний» или служба открыта наружу. */
export function actionable(items: WaitItem[]): { extra: number; exposed: number } {
  return {
    extra: items.filter((i) => i.hints.some((h) => h.kind === 'extra')).length,
    exposed: items.filter((i) => i.exposed).length,
  }
}
