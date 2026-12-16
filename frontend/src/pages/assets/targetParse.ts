import type { AssetKind } from '../../api'

/** Разбор введенного адреса в форме добавления: какой это тип и как он будет
 *  сохранен. Правила повторяют backend/app/targets.py настолько, чтобы
 *  подсказать тип и найти дубли; окончательно адрес проверяет бэкенд. */
export type ParsedTarget = {
  kind: AssetKind
  /** типы, для которых адрес тоже годится (домен - и сайт, и сервер) */
  kinds: AssetKind[]
  host: string
  port?: number
  scheme?: 'http' | 'https'
  /** число адресов подсети IPv4 */
  size?: number
  /** как адрес будет записан у объекта этого типа */
  normalized: Record<AssetKind, string>
}

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
const DOMAIN = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}[a-z0-9]\.?$/i

function ipv4(s: string): number[] | null {
  const m = IPV4.exec(s)
  if (!m) return null
  const parts = m.slice(1).map(Number)
  return parts.every((p) => p <= 255) ? parts : null
}

function isIpv6(s: string): boolean {
  return s.includes(':') && /^[0-9a-f:.]+$/i.test(s) && s.split(':').length >= 3
}

function urlForms(scheme: 'http' | 'https', host: string, port: number | undefined): Record<AssetKind, string> {
  const shown = host.includes(':') ? `[${host}]` : host
  const std = scheme === 'https' ? 443 : 80
  return {
    site: `${scheme}://${shown}${port && port !== std ? `:${port}` : ''}`,
    host,
    network: host,
    cluster: `https://${shown}:${port ?? 6443}`,
  }
}

/** null - пусто, 'bad' - не похоже на адрес. */
export function parseTarget(raw: string): ParsedTarget | 'bad' | null {
  const s = raw.trim()
  if (!s) return null

  const cidr = /^(.+)\/(\d{1,3})$/.exec(s)
  if (cidr && !s.includes('://')) {
    const v4 = ipv4(cidr[1])
    const prefix = Number(cidr[2])
    if (v4 && prefix <= 32) {
      const n = s.toLowerCase()
      return { kind: 'network', kinds: ['network'], host: cidr[1], size: 2 ** (32 - prefix),
        normalized: { site: n, host: n, network: n, cluster: n } }
    }
    if (isIpv6(cidr[1]) && prefix <= 128) {
      const n = s.toLowerCase()
      return { kind: 'network', kinds: ['network'], host: cidr[1],
        normalized: { site: n, host: n, network: n, cluster: n } }
    }
    return 'bad'
  }

  const v4 = ipv4(s)
  if (v4) {
    return { kind: 'host', kinds: ['host', 'site'], host: s, normalized: urlForms('https', s, undefined) }
  }
  if (isIpv6(s)) {
    const h = s.toLowerCase()
    return { kind: 'host', kinds: ['host', 'site'], host: h, normalized: urlForms('https', h, undefined) }
  }

  // со схемой или host:port
  const url = /^(?:(https?):\/\/)?(\[[0-9a-f:.]+\]|[^/:?#\s]+)(?::(\d{1,5}))?(?:[/?#].*)?$/i.exec(s)
  if (!url) return 'bad'
  const scheme = (url[1]?.toLowerCase() as 'http' | 'https' | undefined) ?? 'https'
  const host = url[2].replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '')
  const port = url[3] ? Number(url[3]) : undefined
  if (port !== undefined && (port < 1 || port > 65535)) return 'bad'
  const hostOk = DOMAIN.test(host) || ipv4(host) !== null || isIpv6(host)
  if (!hostOk) return 'bad'
  const forms = urlForms(scheme, host, port)
  if (port === 6443) {
    return { kind: 'cluster', kinds: ['cluster', 'site'], host, port, scheme, normalized: forms }
  }
  if (url[1] || port !== undefined) {
    return { kind: 'site', kinds: ['site', 'cluster'], host, port: port ?? (scheme === 'https' ? 443 : 80), scheme, normalized: forms }
  }
  // голое имя: сайт или сервер
  return { kind: 'site', kinds: ['site', 'host'], host, port: 443, scheme: 'https', normalized: forms }
}

/** В поле адреса ввели название сервера, а не адрес: «web-prod-01», «сервер БД».
 *  Адресом это не разбирается, а на имя похоже - форма переносит его в поле «Название». */
export function looksLikeName(raw: string): boolean {
  const s = raw.trim()
  if (!s || s.length > 128 || parseTarget(s) !== 'bad') return false
  return /^[\p{L}\p{N}][\p{L}\p{N} ._-]*$/u.test(s)
}
