// Одна проблема общей службы (backend/app/shared_place.py): подпись строки списка и блок карточки
// «На других объектах». Логика - в sharedPlace.ts.
import type { RelatedFinding } from '../../api'
import { pluralKey } from '../../format'
import { useI18n } from '../../i18n'
import { FINDING_STATUS_LABEL } from '../../labels'
import { SeverityPill } from '../../ui'
import { relatedGroups, sharedNames, type FindingRow } from './sharedPlace'
import './SharedPlace.css'

const SAME_FORMS = ['та же служба еще у {n} объекта', 'та же служба еще у {n} объектов', 'та же служба еще у {n} объектов'] as const

const WHY_TITLE: Record<RelatedFinding['why'], string> = {
  place: 'Та же находка на других объектах',
  host: 'Та же CVE на сервере, где работает сайт',
  site: 'Та же CVE на сайтах этого сервера',
}

const WHY_HINT: Record<RelatedFinding['why'], string> = {
  place: 'Тот же адрес и порт службы: одно исправление закроет находку на всех объектах.',
  host: 'Сайт работает на этом сервере (общий адрес). Версия по баннеру снаружи и пакет внутри могут расходиться.',
  site: 'Эти сайты работают на сервере (общий адрес) и показывают ту же уязвимую версию снаружи.',
}

/** Подпись под названием находки: «та же служба еще у 7 объектов: beta, gamma +5». */
export function SharedLine({ row }: { row: FindingRow }) {
  const { t, lang } = useI18n()
  const { names, more, total } = sharedNames(row)
  if (total <= 0) return null
  const tail = names.length ? `: ${names.join(', ')}${more ? ` +${more}` : ''}` : ''
  return (
    <div className="muted small shared-line" data-shared="">
      {t(pluralKey(total, lang, SAME_FORMS), { n: total })}{tail}
    </div>
  )
}

/** Ячейка объекта свернутой строки: первый объект и «+N» с именами остальных в подсказке. */
export function SharedAssets({ row }: { row: FindingRow }) {
  const { t } = useI18n()
  const rest = row.members.slice(1)
  return (
    <>
      {row.f.asset_name}
      {rest.length > 0 && (
        <> <span className="pill shared-more" title={rest.map((m) => m.asset_name).join('\n')}
          aria-label={t('еще объектов: {n}', { n: rest.length })}>+{rest.length}</span></>
      )}
    </>
  )
}

/** Блок карточки: та же проблема на других объектах по виду связи. onOpen - открыть ту находку. */
export function RelatedFindings({ items, onOpen }: { items: RelatedFinding[]; onOpen: (id: number) => void }) {
  const { t } = useI18n()
  return (
    <div className="related-findings">
      {relatedGroups(items).map(([why, list]) => (
        <div key={why} className="related-group">
          <h4>{t(WHY_TITLE[why])}</h4>
          <p className="small muted">{t(WHY_HINT[why])}</p>
          <ul className="fm-list">
            {list.map((x) => (
              <li key={x.id}>
                <a href={`#/assets/${x.asset_id}`}>{x.asset_name}</a>
                <span className={x.status === 'open' ? 'pill pill-warn' : x.status === 'fixed' ? 'pill pill-ok' : 'pill'}>
                  {t(FINDING_STATUS_LABEL[x.status])}
                </span>
                {why !== 'place' && <SeverityPill value={x.severity} />}
                <button type="button" className="link small break" onClick={() => onOpen(x.id)}>
                  {why === 'place' ? t('открыть находку') : x.title}
                </button>
                {why !== 'place' && x.location && <div className="mono small muted break">{x.location}</div>}
              </li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  )
}
