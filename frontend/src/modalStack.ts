// Открытые окна по порядку открытия. Окна бывают вложенными: карточка CVE над находкой, находка
// над списком находок задачи, подтверждение входа над формой. Escape закрывает только верхнее,
// иначе одно нажатие закрыло бы всю стопку вместе с введенным в нижнее окно.

const open: object[] = []

export function pushModal(): object {
  const id = {}
  open.push(id)
  return id
}

export function popModal(id: object): void {
  const i = open.lastIndexOf(id)
  if (i >= 0) open.splice(i, 1)
}

export function isTopModal(id: object): boolean {
  return open.length > 0 && open[open.length - 1] === id
}
