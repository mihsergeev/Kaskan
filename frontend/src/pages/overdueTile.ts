// Плитка «Просрочено» обзора: то же число, что в заголовке героя (все открытые видимые находки со сроком в
// прошлом из предпросмотра отчета), и из чего оно складывается. Раньше плитка показывала только уязвимости
// пакетов (сводка находок), и рядом стояли два разных «просрочено». Чистая функция: ее проверяет npm test
// (scripts/overdue-tile.test.mjs).

export interface OverdueSplit {
  /** число на плитке; null - данных еще нет */
  value: number | null
  /** просроченные уязвимости пакетов */
  packages: number
  /** просроченные находки сканов и сбора (остальное от общего числа) */
  scans: number
}

/** total - overdue предпросмотра отчета (null - не загружен), packages - packages_overdue сводки находок. */
export function overdueSplit(total: number | null | undefined, packages: number | null | undefined): OverdueSplit {
  const pkg = Math.max(0, packages ?? 0)
  if (total === null || total === undefined) {
    return { value: packages ?? null, packages: pkg, scans: 0 }
  }
  // сводка и отчет читаются разными запросами: если пакетов вдруг больше общего числа, общее не меньше них
  const value = Math.max(total, pkg)
  return { value, packages: pkg, scans: value - pkg }
}
