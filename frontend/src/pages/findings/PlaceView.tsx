import type { PkgWhere, TaskPlace } from '../../api'
import { useI18n } from '../../i18n'
import { Icon, IconChip } from '../../icons'
import { PLACE_KIND_LABEL, groupWhere, placeIcon, shortList } from './pkgWhere'
import './PlaceView.css'

// Где лежат пакеты и что обновлять: приложение крупно, путь монофонтом, значок вида места.
// Данные из SBOM и снимка - недоверенный ввод: только текстом, React экранирует.

/** Блок «Что обновлять» в раскрытой задаче: приложение, его бинарники и пути или образ с контейнерами. */
export function PlaceBlock({ place }: { place: TaskPlace }) {
  const { t } = useI18n()
  const image = place.kind === 'image'
  const paths = place.paths.filter((p) => p !== place.app)
  return (
    <div className="place">
      <IconChip name={placeIcon(place.kind, place.hint)} tone="info" />
      <div className="place-main">
        <span className="place-label">{image ? t('Образ контейнеров') : t('Что обновлять')} · {t(PLACE_KIND_LABEL[place.kind] ?? place.kind)}</span>
        <strong className="place-app">{place.app}</strong>
        {place.parts.length > 0 && <span className="small">{t('бинарники: {list}', { list: place.parts.join(', ') })}</span>}
        {place.os_packages.length > 0 && <span className="small">{t('из пакета ОС: {list}', { list: place.os_packages.join(', ') })}</span>}
        {image && (place.containers.length > 0 ? (
          <div className="place-chips">
            {place.containers.map((c) => <span key={c} className="place-chip"><Icon name="container" size={13} />{c}</span>)}
            {place.compose.map((c) => <span key={`c:${c}`} className="place-chip place-chip-soft">compose: {c}</span>)}
          </div>
        ) : <span className="small muted">{t('Запущенных контейнеров на образе нет.')}</span>)}
        {paths.length > 0 && (
          <ul className="place-paths">
            {paths.map((p) => <li key={p} className="mono">{p}</li>)}
          </ul>
        )}
      </div>
    </div>
  )
}

/** Строка под задачей в «Что сделать»: путь приложения или контейнеры образа. */
export function PlaceLine({ place }: { place: TaskPlace }) {
  const { t } = useI18n()
  if (place.kind === 'image') {
    if (place.containers.length === 0) return null
    return (
      <span className="place-line">
        <Icon name="container" size={14} className="place-ico" />
        <span>{t('контейнеры: {list}', { list: shortList(place.containers, 4) })}</span>
        {place.compose.length > 0 && <span className="muted">compose: {shortList(place.compose, 2)}</span>}
      </span>
    )
  }
  const path = place.paths.find((p) => p !== place.app)
  if (!path) return null
  return (
    <span className="place-line">
      <Icon name={placeIcon(place.kind, place.hint)} size={14} className="place-ico" />
      <span className="mono break">{path}</span>
      {place.paths.length > 1 && <span className="muted">+{place.paths.length - 1}</span>}
    </span>
  )
}

/** Где лежит пакет на вкладке «Пакеты»: по строке на приложение или образ. */
export function WhereList({ where }: { where: PkgWhere[] }) {
  const { t } = useI18n()
  return (
    <ul className="where-list">
      {groupWhere(where).map((g) => (
        <li key={g.key}>
          <Icon name={placeIcon(g.kind, g.hint)} size={14} className="place-ico" />
          <span className="where-body">
            <strong>{g.kind === 'image' ? t('образ') : g.app}</strong>
            {g.parts.length > 0 && <span className="muted"> ({shortList(g.parts, 4)})</span>}
            {g.os_packages.length > 0 && <span className="muted"> · {t('из пакета ОС: {list}', { list: g.os_packages.join(', ') })}</span>}
            {g.kind === 'image' ? (g.containers.length > 0 && (
              <span className="where-path">{t('контейнеры: {list}', { list: shortList(g.containers, 5) })}
                {g.compose.length > 0 && <> · compose: {g.compose.join(', ')}</>}</span>
            )) : g.paths.filter((p) => p !== g.app).slice(0, 3).map((p) => <span key={p} className="where-path mono">{p}</span>)}
            {g.paths.length > 3 && <span className="where-path muted">+{g.paths.length - 3}</span>}
          </span>
        </li>
      ))}
    </ul>
  )
}
