// Призыв подключить агент на вкладке «Обзор» карточки сервера. Агент - основной способ сбора
// с сервера, SSH и разовый запуск - запасные (см. agentNeed.ts). Подключение выдает только
// администратор (API подключений - AdminDep), остальным плашка объясняет, кто подключает.
import { useI18n } from '../../i18n'
import { IconChip } from '../../icons'
import type { AgentNeed } from './agentNeed'

export function AgentBanner({ need, canConnect, ready, unavailable, onConnect, onOther, onShow }: {
  need: AgentNeed
  /** может ли пользователь выдать команду установки (администратор) */
  canConnect: boolean
  /** сведения о сборках коллектора загружены и сборки есть: мастер можно открыть */
  ready: boolean
  /** сборки коллектора не настроены: причина вместо кнопки */
  unavailable: string
  onConnect: () => void
  onOther: () => void
  onShow: () => void
}) {
  const { t } = useI18n()
  if (need !== 'none' && need !== 'pending' && need !== 'ssh') return null
  const soft = need === 'ssh'
  // данные изнутри уже есть: мягкое предложение только тому, кто может подключить
  if (soft && !canConnect) return null
  let head: string
  let text: string
  if (need === 'pending') {
    head = t('Ждем агента.')
    text = t('Команда установки выдана, агент еще не вышел на связь. Выполните ее на сервере от root: окно покажет, когда агент подключится.')
  } else if (soft) {
    head = t('Сбор идет по SSH.')
    text = t('Можно перейти на агент: ему не нужен входящий SSH и учетка kaskan-audit, отчеты приходят сами, а если агент замолчит, панель это покажет.')
  } else {
    head = t('Подключите агент:')
    text = t('пакеты, ядро, контейнеры и настройки изнутри сервера. Одна команда, агент только читает и сам ничего не меняет.')
  }
  return (
    <div className={soft ? 'agent-banner agent-banner-soft' : 'agent-banner'} role="status">
      <IconChip name={need === 'pending' ? 'clock' : 'activity'} tone={soft ? 'neutral' : 'info'} />
      <div className="agent-banner-body">
        <strong>{head}</strong>{' '}
        <span className="muted">{text}</span>
        {!canConnect && <span className="muted small agent-banner-note">{t('Подключает администратор.')}</span>}
        {canConnect && unavailable && <span className="small fact-warn agent-banner-note">{unavailable}</span>}
      </div>
      {canConnect && ready && (
        <div className="actions agent-banner-actions">
          {need === 'pending' ? (
            <button type="button" className="ghost" onClick={onShow}>{t('Показать команду')}</button>
          ) : (
            <button type="button" className={soft ? 'ghost small-btn' : undefined} onClick={onConnect}>{t('Подключить агент')}</button>
          )}
          {need === 'none' && (
            <button type="button" className="link small" onClick={onOther}>{t('другие способы (SSH, разовый запуск)')}</button>
          )}
        </div>
      )}
    </div>
  )
}
