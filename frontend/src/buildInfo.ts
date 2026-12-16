// Номер сборки интерфейса и решения по нему - чистые функции без браузера, их проверяет npm test
// (scripts/build-info.test.mjs). Сам опрос /version.json и плашка - в buildWatch.tsx.

// подставляет Vite из vite.config.ts (scripts/build-id.ts); вне сборки (тесты Node) его нет
declare const __KASKAN_BUILD__: string | undefined

/** Сборка этой вкладки: хэш исходников интерфейса, '' - неизвестна. */
export const BUILD: string = typeof __KASKAN_BUILD__ === 'string' ? __KASKAN_BUILD__ : ''

const BUILD_RE = /^[A-Za-z0-9._+-]{1,32}$/

/** Номер сборки из ответа /version.json. Не JSON, другой формат или мусор - null: например, когда
 *  вместо файла nginx отдал index.html (сборка старее version.json или dev-сервер). */
export function parseBuild(data: unknown): string | null {
  if (!data || typeof data !== 'object') return null
  const b = (data as { build?: unknown }).build
  return typeof b === 'string' && BUILD_RE.test(b) ? b : null
}

/** Устарела ли вкладка: панель уже раздает другую сборку интерфейса. Без своего номера или без
 *  ответа сервера - не устарела: лучше промолчать, чем перезагружать зря. */
export function isStale(own: string, latest: string | null): boolean {
  return !!own && !!latest && own !== latest
}

/** Тихая перезагрузка при переходе между разделами: вкладка устарела, нет открытого окна (в нем
 *  может быть несохраненный ввод) и ради этой же сборки страницу еще не перезагружали - иначе
 *  закэшированный где-то по пути index.html перезагружал бы страницу на каждом переходе. */
export function shouldAutoReload(p: { stale: boolean; dialogOpen: boolean; latest: string | null; reloadedFor: string | null }): boolean {
  return p.stale && !p.dialogOpen && !!p.latest && p.reloadedFor !== p.latest
}

/** Короткий вид номера для подписей. */
export function shortBuild(b: string): string {
  return b.slice(0, 8)
}
