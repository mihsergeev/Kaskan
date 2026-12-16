// Штатные сообщения агента в errors снимка: так задумано, а не сбой сбора. Агент Windows шлет их в каждом
// снимке (collector/collect_windows.go), и клиент видел их по-английски под заголовком «Предупреждения
// коллектора». Распознаются здесь, на панели, по точному началу строки: такие сообщения уже лежат в принятых
// снимках старых агентов. Все остальное, в том числе «running as» от другой учетной записи, - предупреждения.

const NOTES: [RegExp, string][] = [
  // агент-служба с минимальными правами (виртуальная учетная запись службы)
  [/^privileges: running as NT SERVICE\\kaskan-agent without administrator rights\b/i,
    'Агент работает от своей учетной записи службы NT SERVICE\\kaskan-agent без прав администратора - так задумано. Не видно только, от чьего имени запущены процессы других служб.'],
  [/^sbom: not collected on Windows yet\b/i,
    'SBOM на Windows не строится и не нужен: уязвимости ищутся по сборке Windows (бюллетени Microsoft) и по установленным программам.'],
  [/^docker: containers on Windows are not collected yet$/i,
    'Контейнеры Docker на Windows пока не проверяются.'],
  // агент обновился сам, а юнит службы остался от прежнего install.sh (collector/tmpsandbox_linux.go):
  // сбор работает, но без предела /tmp и новой песочницы. Не сбой - повод переустановить при случае
  [/^tmp: the service unit has no size-limited \/tmp\b/i,
    'Служба агента установлена прежней версией install.sh: сбор работает, но без предела временных файлов и новых ограничений песочницы. Чтобы их включить, переустановите агента командой установки.'],
]

export type CollectorErrors = { notes: string[]; warnings: string[] }

/** errors снимка -> штатные сведения о сборе (ключи перевода) и настоящие предупреждения (как прислал агент). */
export function splitCollectorErrors(errors: readonly string[] | null | undefined): CollectorErrors {
  const notes: string[] = []
  const warnings: string[] = []
  for (const e of errors ?? []) {
    const note = NOTES.find(([re]) => re.test(e))?.[1]
    if (!note) warnings.push(e)
    else if (!notes.includes(note)) notes.push(note)
  }
  return { notes, warnings }
}
