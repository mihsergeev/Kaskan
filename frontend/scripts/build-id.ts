// Номер сборки интерфейса: хэш всего, из чего Vite собирает бандл (исходники, public, index.html,
// lock-файл, настройки сборки). Тот же код - тот же номер, любая правка интерфейса - новый, а выкат
// с правкой только бэкенда номер интерфейса не меняет и плашку «Панель обновилась» не вызывает.
// Git и аргументы docker build не нужны: считается из файлов, которые и так есть при сборке.
// vite.config.ts вшивает номер в код (__KASKAN_BUILD__) и кладет его в dist/version.json.
import { createHash } from 'node:crypto'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative, sep } from 'node:path'

export const BUILD_ID_LENGTH = 12

/** Что входит в сборку: файлы и каталоги относительно frontend/. */
export const BUILD_INPUTS = [
  'index.html', 'package.json', 'package-lock.json', 'vite.config.ts',
  'tsconfig.json', 'tsconfig.app.json', 'tsconfig.node.json', 'src', 'public',
]

function walk(path: string): string[] {
  if (!existsSync(path)) return []
  if (!statSync(path).isDirectory()) return [path]
  return readdirSync(path).flatMap((name) => walk(join(path, name)))
}

/** Хэш путей и содержимого. Переводы строк приводятся к \n: копия с Windows дает тот же номер. */
export function buildId(root: string, inputs: string[] = BUILD_INPUTS): string {
  const files = inputs.flatMap((p) => walk(join(root, p)))
    .map((f) => ({ f, rel: relative(root, f).split(sep).join('/') }))
    .sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0))
  const h = createHash('sha256')
  for (const { f, rel } of files) {
    const data = readFileSync(f)
    h.update(`${rel}\0`)
    h.update(data.includes(13) ? Buffer.from(data.toString('latin1').replaceAll('\r\n', '\n'), 'latin1') : data)
    h.update('\0')
  }
  return h.digest('hex').slice(0, BUILD_ID_LENGTH)
}
