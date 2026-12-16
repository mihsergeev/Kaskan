import type { AssetTask, TaskCategory, TaskPlace } from '../../api'
import { IconChip, type IconName, type Tone } from '../../icons'
import { placeIcon } from '../findings/pkgWhere'

// Отдельный легкий модуль: значок задачи нужен и обзору, а AssetTasks тянет таблицы находок и окна,
// которые главной не нужны (обзор грузится отдельным маленьким чанком).

/** Значок по типу задачи: пакеты и ядро, образ и контейнеры, SSH, TLS, сеть и доступ, прочие правила. */
export function taskIcon(kind: AssetTask['kind'], category: TaskCategory, key: string, place?: TaskPlace | null): IconName {
  if (kind === 'image') return 'container'
  // зависимости приложения: значок по виду места (кластер k0s, бинарник, проект)
  if (place) return placeIcon(place.kind, place.hint)
  if (key.startsWith('app:')) return 'cpu'
  if (kind !== 'rule' || category === 'packages') return 'package'
  if (key.startsWith('host.ssh_') || key.startsWith('ssh.')) return 'terminal'
  if (key.startsWith('tls.') || key.startsWith('testssl.')) return 'lock'
  if (category === 'containers') return 'container'
  if (key.startsWith('http.') || key.startsWith('dns.')) return 'globe'
  if (category === 'network' || category === 'access') return 'lock'
  return 'shield'
}

/** Тон фишки по уровню задачи: срочно, важно, средне, остальное. */
export function levelTone(level: number): Tone {
  return level <= 0 ? 'danger' : level === 1 ? 'high' : level === 2 ? 'medium' : 'neutral'
}

/** Фишка типа задачи для строк «Что сделать». */
export function TaskChip({ kind, category, taskKey, level, place }: {
  kind: AssetTask['kind']
  category: TaskCategory
  taskKey: string
  level: number
  place?: TaskPlace | null
}) {
  return <IconChip name={taskIcon(kind, category, taskKey, place)} tone={levelTone(level)} size="sm" />
}
