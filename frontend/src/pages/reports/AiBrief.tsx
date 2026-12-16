import { useEffect, useState } from 'react'
import { ApiError, aiBriefText, aiBriefUrl, type ReportScope } from '../../api'
import { useI18n } from '../../i18n'
import { Icon } from '../../icons'
import { Menu } from '../../Menu'

/** Скачать файл по ссылке с Content-Disposition: attachment (страница остается на месте). */
export function downloadUrl(url: string) {
  const a = document.createElement('a')
  a.href = url
  a.download = ''
  document.body.appendChild(a)
  a.click()
  a.remove()
}

/** Копирует задание для ИИ в буфер. ClipboardItem с обещанием - чтобы браузер (Safari) не потерял жест
 *  пользователя, пока файл скачивается; без него - writeText после загрузки. */
export async function copyAiBrief(scope: ReportScope, id: number | null, lang: string): Promise<void> {
  const text = aiBriefText(scope, id, lang)
  if (typeof ClipboardItem !== 'undefined' && navigator.clipboard?.write) {
    try {
      await navigator.clipboard.write([
        new ClipboardItem({ 'text/plain': text.then((s) => new Blob([s], { type: 'text/plain' })) }),
      ])
      return
    } catch (e) {
      if (e instanceof ApiError) throw e
      // запасной путь ниже
    }
  }
  if (!navigator.clipboard) throw new Error('clipboard')
  await navigator.clipboard.writeText(await text)
}

/** Кнопка «Передать ИИ» с меню: скачать .md или скопировать в буфер. */
export function AiBriefMenu({ scope, id }: { scope: ReportScope; id: number | null }) {
  const { t, lang } = useI18n()
  const [state, setState] = useState<'' | 'busy' | 'copied' | 'failed'>('')
  useEffect(() => {
    if (state !== 'copied' && state !== 'failed') return
    const timer = setTimeout(() => setState(''), 2500)
    return () => clearTimeout(timer)
  }, [state])
  const copy = () => {
    setState('busy')
    copyAiBrief(scope, id, lang).then(() => setState('copied')).catch(() => setState('failed'))
  }
  const label = state === 'copied' ? t('Скопировано') : state === 'failed' ? t('Не удалось скопировать')
    : state === 'busy' ? t('Готовлю…') : t('Передать ИИ')
  return (
    <Menu
      label={<><Icon name="terminal" size={16} />{label}</>}
      title={t('Задание для ИИ-агента: задачи с командами исправления и проверки (Markdown)')}
      items={[
        { label: t('Скачать .md'), onClick: () => downloadUrl(aiBriefUrl(scope, id, lang)) },
        { label: t('Скопировать в буфер'), onClick: copy, disabled: state === 'busy' },
      ]}
    />
  )
}
