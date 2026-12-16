// Проверка переводов: каждая строка с кириллицей в исходниках интерфейса должна
// иметь ключ в словаре EN (src/i18n.en.ts), а в словаре не должно быть повторов
// и ключей, которые нигде не используются.
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'

const SRC = new URL('../src/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')
const CYR = /[А-Яа-яЁё]/

function files(dir) {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name)
    if (statSync(p).isDirectory()) return files(p)
    return /\.(tsx?|mjs)$/.test(name) ? [p] : []
  })
}

function stripComments(code) {
  return code.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"\\])\/\/.*$/gm, '$1')
}

function literals(code) {
  const out = []
  const re = /'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\]|\\.)*)`/g
  for (const m of code.matchAll(re)) out.push(m[1] ?? m[2] ?? m[3])
  return out
}

const i18nPath = join(SRC, 'i18n.en.ts')
const i18n = readFileSync(i18nPath, 'utf8')
const dictBody = i18n.slice(i18n.indexOf('const EN'), i18n.indexOf('\n}\n', i18n.indexOf('const EN')))
const keys = [...dictBody.matchAll(/^\s*'((?:[^'\\]|\\.)*)':/gm)].map((m) => m[1])

let failed = false
const seen = new Set()
for (const k of keys) {
  if (seen.has(k)) {
    console.error(`повтор ключа: ${k}`)
    failed = true
  }
  seen.add(k)
}

const used = new Set()
for (const file of files(SRC)) {
  if (file === i18nPath) continue
  const code = stripComments(readFileSync(file, 'utf8'))
  for (const lit of literals(code)) {
    if (!CYR.test(lit)) continue
    used.add(lit)
    if (!seen.has(lit)) {
      console.error(`нет перевода (${file.slice(SRC.length)}): ${lit}`)
      failed = true
    }
  }
  // кириллица прямо в JSX-тексте мимо t() не переводится вовсе
  for (const m of code.matchAll(/>([^<>{}\n=;()'"`]*[А-Яа-яЁё][^<>{}\n=;()'"`]*)</g)) {
    console.error(`текст без t() (${file.slice(SRC.length)}): ${m[1].trim()}`)
    failed = true
  }
}

for (const k of keys) {
  if (!used.has(k)) console.warn(`ключ не используется: ${k}`)
}

if (failed) process.exit(1)
console.log(`i18n: ${keys.length} ключей, все строки переведены`)
