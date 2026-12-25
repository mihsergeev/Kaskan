// Ошибки подключения коллектора с адресом в last_error (backend app/api/collector.py): «ip_denied:<ip>» - панель
// не пустила агента с этого адреса, «cluster_busy:<ip>» - помощник кластера уже работает с другого адреса, и
// повторная регистрация с <ip> отклонена, пока прежний под на связи. Без импортов значений, чтобы проверять в
// npm test (scripts/collector-notes.test.mjs).

export type ConnErrorCode = 'ip_denied' | 'cluster_busy'

/** Адрес из last_error вида «<code>:<ip>»; другая ошибка или пустой адрес - пустая строка. */
export function connErrorIp(raw: string | null | undefined, code: ConnErrorCode): string {
  if (typeof raw !== 'string' || !raw.startsWith(`${code}:`)) return ''
  return raw.slice(code.length + 1).trim().slice(0, 64)
}

export const CLUSTER_BUSY_TEXT = 'Помощник уже работает с другого адреса (IP): регистрация с {ip} отклонена, пока прежний под на связи.'
