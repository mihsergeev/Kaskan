// Нужен ли серверу агент: призыв «Подключить агент» в карточке объекта, значок «без агента»
// в списке объектов и строка «Серверы без агента» на обзоре.
//
// Агент - основной способ сбора с сервера, SSH и разовый запуск - запасные. Признак считается
// только для серверов (kind=host), кроме объекта самой панели (system='panel'): у него свой сбор.
//
// Модуль без JSX: его проверяет node --test (scripts/agent-need.test.mjs).
import type { Asset, HostConnection } from '../../api'

/** na - не сервер или объект панели; agent - агент подключен; pending - команда выдана, агент еще
 *  не пришел; ssh - агента нет, но сбор идет по SSH; none - агента нет. */
export type AgentNeed = 'na' | 'agent' | 'pending' | 'ssh' | 'none'

type AssetLike = Pick<Asset, 'kind' | 'system' | 'facts'>
type ConnLike = Pick<HostConnection, 'mode' | 'status' | 'enroll_expires_at'>

const host = (a: AssetLike) => a.kind === 'host' && !a.system

/** По подключениям сервера (карточка объекта). Ожидающая установка с истекшим токеном не считается. */
export function agentNeed(asset: AssetLike, conns: readonly ConnLike[], now = Date.now()): AgentNeed {
  if (!host(asset)) return 'na'
  if (conns.some((c) => c.mode === 'agent' && c.status === 'active')) return 'agent'
  if (conns.some((c) => c.mode === 'agent' && c.status === 'pending' && c.enroll_expires_at
    && Date.parse(c.enroll_expires_at) > now)) return 'pending'
  if (conns.some((c) => c.mode === 'ssh' && c.status === 'active')) return 'ssh'
  return 'none'
}

/** По фактам списка объектов (facts.agent считает бэкенд, app/asset_facts.py). */
export function agentNeedFromFacts(asset: AssetLike): AgentNeed {
  const f = asset.facts
  if (!host(asset) || !f?.agent) return 'na'
  if (f.agent === 'active') return 'agent'
  if (f.agent === 'pending') return 'pending'
  return f.collector.includes('ssh') ? 'ssh' : 'none'
}

/** Серверы без агента и без сбора изнутри: значок в списке и строка на обзоре.
 *  Серверы со сбором по SSH сюда не входят: им карточка лишь мягко предлагает агент. */
export function withoutAgent<A extends AssetLike>(assets: readonly A[]): A[] {
  return assets.filter((a) => agentNeedFromFacts(a) === 'none')
}

/** Адрес карточки сразу с мастером подключения агента. */
export function connectHash(assetId: number): string {
  return `#/assets/${assetId}/connect`
}
