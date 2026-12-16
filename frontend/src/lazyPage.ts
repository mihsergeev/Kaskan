import { lazy, type ComponentType } from 'react'
import { checkBuild, reloadIfStale } from './buildWatch'

// Разделы грузятся отдельными чанками: главная не ждет код настроек, справки, отчетов и карточки
// объекта. У вкладки, открытой до выката, чанков ее сборки на сервере уже нет: если панель
// обновилась, страница один раз тихо перезагружается (как при переходе между разделами,
// buildWatch.reloadIfStale), иначе ошибка уходит в ErrorBoundary с плашкой «Панель обновилась».

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function lazyPage<P extends ComponentType<any>>(load: () => Promise<P>) {
  return lazy(async () => {
    try {
      return { default: await load() }
    } catch (err) {
      const s = await checkBuild(true)
      if (s.stale && reloadIfStale()) return new Promise<never>(() => {})
      throw err
    }
  })
}
