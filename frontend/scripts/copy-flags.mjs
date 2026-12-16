// Кладет SVG-флаги из flag-icons (MIT) в public/flags: их отдает статика панели со своего
// origin (CSP img-src 'self'), браузер качает только показанные флаги. Берется раскладка
// 4x3, без CSS пакета: тот тянет и 1x1, это вдвое больше файлов в образе.
// Рядом кладется лицензия пакета: /flags/LICENSE.txt.
import { cp, mkdir } from 'node:fs/promises'

const pkg = 'node_modules/flag-icons'
const dst = 'public/flags'
await mkdir(dst, { recursive: true })
await cp(`${pkg}/flags/4x3`, dst, { recursive: true })
await cp(`${pkg}/LICENSE`, `${dst}/LICENSE.txt`)
console.log(`flags: ${pkg}/flags/4x3 -> ${dst}`)
