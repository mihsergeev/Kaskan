import type { DiscoveryResult } from '../../api'
import { fmtDate } from '../../format'
import { useI18n, type Lang } from '../../i18n'
import { SOURCE_LABEL } from '../../labels'
import { stageLabel } from './JobRoute'
import {
  coverageGaps, durationParts, mailView, nucleiView, productViews, sourceStage, stageTimes,
  type ApiHit, type GapReason, type MailView, type NucleiView, type ProductView, type StageTime, type StorageState,
  waybackView, type WaybackKind, type WaybackView,
  jsapiView, type JsapiState, type JsapiView,
  scanLimits,
} from './scanSummary'
import './ScanHow.css'

type T = (s: string, p?: Record<string, string | number>) => string

// сколько этапов показывать сразу: остальные - под «Остальные этапы»
const TOP_STAGES = 6

const GAP_REASON: Record<GapReason, string> = {
  timeout: 'не уложилась в отведенное время',
  failed: 'инструмент завершился с ошибкой',
  partial: 'проверены не все цели или часть ответов не получена',
}

// ответ облачного хранилища на GET списка файлов
const STORAGE_STATE: Record<StorageState, string> = {
  open: 'список файлов открыт',
  missing: 'бакета нет',
  closed: 'доступ закрыт',
  unknown: 'нет ответа',
}

// что за адрес из веб-архива (scanner wayback.py Candidate.kind)
const WAYBACK_KIND: Record<WaybackKind, string> = {
  dump: 'дамп базы',
  archive: 'архив',
  key: 'ключ',
  env: 'файл .env',
  config: 'настройки или исходный код',
  vcs: 'метаданные .git или .svn',
  log: 'лог',
  service: 'служебная страница',
  admin: 'админка',
  api: 'API',
}

// ответ пути API из JS-файлов сайта (scanner jsapi.py scan_port)
const JSAPI_STATE: Record<JsapiState, string> = {
  found: 'отдает данные без входа',
  auth: 'требует вход',
  empty: 'данных нет',
  other: 'другой ответ',
}

function duration(seconds: number, t: T): string {
  const { h, m, s } = durationParts(seconds)
  if (h > 0) return t('{h} ч {m} мин', { h, m })
  if (m > 0) return s > 0 ? t('{m} мин {s} с', { m, s }) : t('{n} мин', { n: m })
  return t('{s} с', { s })
}

function sourceLabel(source: string, t: T): string {
  const label = SOURCE_LABEL[source] ?? stageLabel(sourceStage(source) ?? '')
  return label ? t(label) : source
}

/** «Как проверяли»: что и как проверил внешний скан. Все значения из результата - только текст. */
export function ScanHow({ result }: { result: DiscoveryResult }) {
  const { t, lang } = useI18n()
  const fmt = new Intl.NumberFormat(lang)
  const times = stageTimes(result.timings)
  const gaps = coverageGaps(result)
  const nuclei = nucleiView(result.nuclei_http)
  const mail = mailView(result.mail)
  const products = productViews(result)
  const wayback = waybackView(result.wayback)
  const jsapi = jsapiView(result.jsapi)
  const limits = scanLimits(result)
  if (times.length === 0 && gaps.length === 0 && !nuclei && !mail && products.length === 0 && !wayback && !jsapi && !limits) {
    return null
  }
  const covered = Array.isArray(result.coverage) && result.coverage.includes('mta_sts')
  return (
    <section className="scan-how" aria-labelledby="scan-how-title">
      <h3 id="scan-how-title">{t('Как проверяли')}</h3>
      {limits && <LimitsPart result={result} />}
      {times.length > 0 && <StageTimes times={times} t={t} />}
      {gaps.length > 0 && (
        <div className="scan-how__part scan-how__gaps">
          <h4>{t('Проверено не полностью')}</h4>
          <ul>
            {gaps.map((gap) => (
              <li key={gap.source}><strong>{sourceLabel(gap.source, t)}</strong>: {t(GAP_REASON[gap.reason])}</li>
            ))}
          </ul>
          <p className="muted small">{t('Прошлые находки этих проверок не закрыты: панель закрывает их только после полной проверки.')}</p>
        </div>
      )}
      {nuclei && <NucleiPart nuclei={nuclei} failed={gaps.some((g) => g.source === 'nuclei')} fmt={fmt} t={t} />}
      {mail && <MailPart mail={mail} stsCovered={covered} fmt={fmt} t={t} />}
      {products.length > 0 && <ProductsPart products={products} t={t} />}
      {wayback && <WaybackPart wayback={wayback} fmt={fmt} t={t} lang={lang} />}
      {jsapi && <JsapiPart jsapi={jsapi} fmt={fmt} t={t} />}
    </section>
  )
}

/** Что скан не проверил или урезал: только веб-порты, адреса без маршрута, отброшенные и сокращенные находки.
 *  Быстрая проверка показывает его отдельно (у нее нет «Как проверяли»). */
export function LimitsPart({ result, standalone = false }: { result: DiscoveryResult; standalone?: boolean }) {
  const { t } = useI18n()
  const limits = scanLimits(result)
  if (!limits) return null
  if (standalone) return <div className="scan-how"><LimitsPart result={result} /></div>
  return (
    <div className="scan-how__part scan-how__gaps">
      <h4>{t('Ограничения проверки')}</h4>
      <ul>
        {limits.webOnly && (
          <li>{t('Проверены только веб-порты: к проверкам сервер по имени допущен только подтверждением владения, а оно открывает лишь веб-порты.')}</li>
        )}
        {limits.skippedIps.length > 0 && (
          <li>
            {t('Не проверены адреса без маршрута от сканера ({n}):', { n: limits.skippedIps.length })}{' '}
            <span className="mono break">{limits.skippedIps.join(', ')}</span>
            <span className="muted"> · {t('обычно это IPv6, а в сети сканера IPv6 выключен')}</span>
          </li>
        )}
        {limits.dropped > 0 && (
          <li>
            {t('Отброшено находок сверх предела: {n}.', { n: limits.dropped })}
            {limits.droppedSources.length > 0 && <> {t('Источники')}: <span className="mono">{limits.droppedSources.join(', ')}</span>.</>}
            {' '}{t('Их прошлые находки не закрыты.')}
          </li>
        )}
        {limits.trimmed && <li>{t('Итог не влезал в предел размера: длинные тексты находок сокращены.')}</li>}
      </ul>
    </div>
  )
}

function StageTimes({ times, t }: { times: StageTime[]; t: T }) {
  const longest = times[0].seconds
  const row = ({ stage, seconds }: StageTime) => {
    const label = stageLabel(stage)
    return (
      <li key={stage}>
        <span className={label ? 'scan-how__stage' : 'scan-how__stage mono'}>{label ? t(label) : stage}</span>
        <span className="scan-how__bar" aria-hidden="true">
          <span style={{ width: `${Math.max(2, Math.round((seconds / longest) * 100))}%` }} />
        </span>
        <span className="scan-how__sec">{duration(seconds, t)}</span>
      </li>
    )
  }
  const rest = times.slice(TOP_STAGES)
  return (
    <div className="scan-how__part">
      <h4>{t('Время этапов')}</h4>
      <ol className="scan-how__times" aria-label={t('Время этапов')}>{times.slice(0, TOP_STAGES).map(row)}</ol>
      {rest.length > 0 && (
        <details className="scan-how__more">
          <summary>{t('Остальные этапы ({n})', { n: rest.length })}</summary>
          <ol className="scan-how__times">{rest.map(row)}</ol>
        </details>
      )}
    </div>
  )
}

function NucleiPart({ nuclei, failed, fmt, t }: { nuclei: NucleiView; failed: boolean; fmt: Intl.NumberFormat; t: T }) {
  const counts = nuclei.templates !== undefined
    ? t('Проверено шаблонов: {n} · отправлено запросов: {r}', {
      n: fmt.format(nuclei.templates), r: nuclei.requests === undefined ? '—' : fmt.format(nuclei.requests),
    })
    : ''
  return (
    <div className="scan-how__part">
      <h4>{t('Шаблоны Nuclei')}</h4>
      {nuclei.mode === 'selected' ? (
        nuclei.runs.length === 0 ? (
          !failed && <p>{t('Основной прогон не запускался: веб-служб для проверки нет.')}</p>
        ) : (<>
          {counts && <p>{counts}</p>}
          <p>{nuclei.skipped.length > 0
            ? t('Пропущены семейства: {list} - на объекте их не видно.', { list: nuclei.skipped.join(', ') })
            : t('Запущены все семейства шаблонов: признаки каждого найдены на объекте.')}</p>
          {nuclei.runs.length > 1 && (
            <ul className="small">
              {nuclei.runs.map((run, n) => (
                <li key={n}>
                  {t('Целей: {n} · шаблонов: {t}', {
                    n: run.targets ?? '—', t: run.templates === undefined ? '—' : fmt.format(run.templates),
                  })}
                  {run.skipped.length > 0 && <> · {t('пропущены: {list}', { list: run.skipped.join(', ') })}</>}
                </li>
              ))}
            </ul>
          )}
          {nuclei.probes !== undefined && nuclei.probes > 0 && (
            <p className="muted small">{t('Для отбора сделано своих запросов: {n}', { n: fmt.format(nuclei.probes) })}</p>
          )}
        </>)
      ) : (<>
        <p>{t(nuclei.mode === 'deep' ? 'Полный набор шаблонов без отбора (глубокий скан).'
          : nuclei.mode === 'incomplete' ? 'Полный набор шаблонов без отбора: определение продуктов прошло не полностью.'
            : 'Полный набор шаблонов без отбора.')}</p>
        {counts && <p>{counts}</p>}
      </>)}
    </div>
  )
}

function MailPart({ mail, stsCovered, fmt, t }: { mail: MailView; stsCovered: boolean; fmt: Intl.NumberFormat; t: T }) {
  const sts = mail.mtaSts
  let stsText = ''
  if (sts?.mode) {
    stsText = sts.maxAge !== undefined
      ? t('режим {mode}, max_age {age}', { mode: sts.mode, age: sts.maxAge >= 86400 ? t('{n} дн.', { n: Math.floor(sts.maxAge / 86400) }) : t('{s} с', { s: fmt.format(sts.maxAge) }) })
      : t('режим {mode}', { mode: sts.mode })
  } else if (sts) {
    stsText = t(sts.policy === 'unavailable' ? 'запись есть, политика недоступна'
      : sts.policy === 'invalid' ? 'запись есть, политика с ошибкой' : 'запись есть, политика не запрашивалась')
  } else if (mail.mx.length > 0 && stsCovered) {
    stsText = t('не настроен')
  }
  return (
    <div className="scan-how__part">
      <h4>{t('Почта домена')}</h4>
      <dl className="scan-how__kv">
        <dt>MX</dt>
        <dd>{mail.nullMx ? t('null MX: домен не принимает почту')
          : mail.mx.length > 0 ? <span className="mono">{mail.mx.join(', ')}</span> : t('нет')}</dd>
        <dt>DMARC</dt>
        <dd>
          {mail.dmarc ? (<>
            <span className="mono">{mail.dmarc.policy ? `p=${mail.dmarc.policy}` : '—'}</span>
            {' · '}<span className="mono">{mail.dmarc.from}</span>
            {mail.dmarc.inherited && <> · {t('запись родительского домена')}</>}
          </>) : t(mail.dnsErrors.length > 0 ? 'не получен' : 'записи нет')}
        </dd>
        {mail.spfLookups !== undefined && (<>
          <dt>SPF</dt>
          <dd>{t('DNS-запросов при проверке: {n} из 10', { n: mail.spfLookups })}</dd>
        </>)}
        {mail.dkim && (<>
          <dt>DKIM</dt>
          <dd>
            {mail.dkim.length === 0 ? t('распространенные селекторы не найдены') : mail.dkim.map((key, n) => (
              <span key={key.selector} className="scan-how__dkim">
                {n > 0 && ', '}
                <span className="mono">{key.selector}</span>
                {key.key && <> ({key.key.toUpperCase()})</>}
                {key.revoked && <> · {t('ключ отозван')}</>}
                {key.testing && <> · {t('тестовый режим')}</>}
                {key.error && <> · {t('ошибка в записи')}</>}
              </span>
            ))}
          </dd>
        </>)}
        {stsText && (<>
          <dt>MTA-STS</dt>
          <dd>{stsText}</dd>
        </>)}
      </dl>
      {(mail.dnsQueries !== undefined || mail.dnsErrors.length > 0) && (
        <div className="muted small">
          {mail.dnsQueries !== undefined && <p>{t('Запросов к DNS: {n}', { n: fmt.format(mail.dnsQueries) })}</p>}
          {mail.dnsErrors.length > 0 && (<>
            <p>{t('Сбои DNS')}:</p>
            <ul>{mail.dnsErrors.map((e, n) => <li key={n} className="mono break">{e}</li>)}</ul>
          </>)}
        </div>
      )}
    </div>
  )
}

function ProductsPart({ products, t }: { products: ProductView[]; t: T }) {
  return (
    <div className="scan-how__part">
      <h4>{t('Продукты на веб-портах')}</h4>
      {products.map((view) => (
        <div key={view.source} className="scan-how__product">
          <p>
            <strong>{t(SOURCE_LABEL[view.source])}</strong>
            {view.hits.length === 0 ? <> · {t('не найден, но проверка прошла не полностью')}</>
              : !view.complete && <> · <span className="pill pill-warn">{t('проверка прошла не полностью')}</span></>}
          </p>
          {view.hits.length > 0 && (
            <ul>
              {view.hits.map((hit, n) => (
                <li key={`${hit.where}-${n}`}>
                  <span className="mono break">{hit.where}</span>
                  {hit.text.length > 0 && <> · <span className={view.source === 'onec' ? 'mono' : undefined}>{hit.text.join(', ')}</span></>}
                  {hit.api && <> · <ApiLine api={hit.api} t={t} /></>}
                  {hit.admin && <> <span className="pill pill-warn">{t('открыт вход в управление')}</span></>}
                  {hit.state && (
                    <> <span className={hit.state === 'open' || hit.state === 'missing' ? 'pill pill-warn' : 'pill'}>
                      {t(STORAGE_STATE[hit.state])}
                    </span>
                    {hit.state === 'open' && hit.keys !== undefined && <> · {t('имен: {n}', { n: hit.keys })}</>}</>
                  )}
                  {!hit.checked && <> <span className="pill pill-warn">{t('проверен не полностью')}</span></>}
                </li>
              ))}
            </ul>
          )}
        </div>
      ))}
    </div>
  )
}

// Строка проверки документации API: путь - как текст, числа - в переводимом шаблоне
function ApiLine({ api, t }: { api: ApiHit; t: T }) {
  switch (api.kind) {
    case 'openapi': {
      const name = `${api.spec === 'swagger' ? 'Swagger' : 'OpenAPI'}${api.version ? ` ${api.version}` : ''}`
      return (<>
        <span className="mono break">{api.path}</span> · {name}
        {api.operations !== undefined
          ? <> · {t('путей: {paths}, операций: {ops}, меняют данные: {write}, без авторизации: {noauth}',
            { paths: api.paths ?? 0, ops: api.operations, write: api.write ?? 0, noauth: api.noauth ?? 0 })}</>
          : <> · {t('не разобрана')}</>}
        {(api.noauth ?? 0) > 0 && <> <span className="pill pill-warn">{t('операции без авторизации')}</span></>}
      </>)
    }
    case 'graphql':
      return (<>
        <span className="mono break">{api.path}</span> · GraphQL · {api.introspection
          ? <>{t('интроспекция открыта: типов {types}, мутаций {mutations}', { types: api.types, mutations: api.mutations })}</>
          : t('интроспекция закрыта')}
      </>)
    case 'actuator':
      return (<><span className="mono break">{api.path}</span> · Spring Boot Actuator · <span className="mono break">{api.endpoints.join(', ')}</span></>)
    case 'debug':
      return (<>{t('режим отладки {framework}: маршрутов {n}', { framework: api.framework === 'django' ? 'Django' : 'Rails', n: api.patterns })} <span className="pill pill-warn">{t('отладка')}</span></>)
  }
}

// Старые адреса из веб-архива: адреса и ошибка - как текст, числа - в переводимом шаблоне
function WaybackPart({ wayback, fmt, t, lang }: { wayback: WaybackView; fmt: Intl.NumberFormat; t: T; lang: Lang }) {
  return (
    <div className="scan-how__part">
      <h4>{t('Старые адреса из веб-архива')}</h4>
      {wayback.error ? (<>
        <p>{t('Ни веб-архив, ни Common Crawl не ответили: адреса не проверялись, прошлые находки этой проверки не закрыты.')}</p>
        <p className="muted small mono break">{wayback.error}</p>
      </>) : (<>
        <p>
          {t('Адресов сайта в архиве: {n}', { n: fmt.format(wayback.archived) })}
          {wayback.host && <> · <span className="mono break">{wayback.host}</span></>}
          {wayback.truncated && <> · {t('ответ архива обрезан по лимиту')}</>}
        </p>
        {wayback.origin === 'archive' && <p className="muted small">{t('Список адресов - ответ веб-архива (web.archive.org).')}</p>}
        {wayback.origin === 'cache' && (
          <p className="muted small">{t('Список адресов - из кэша: ответ веб-архива от {date}, архив повторно не спрашивали.', { date: fmtDate(wayback.cachedAt, lang) })}</p>
        )}
        {wayback.origin === 'commoncrawl' && (<>
          <p className="muted small">
            {t('Веб-архив не ответил, список адресов - из Common Crawl')}
            {wayback.index && <> (<span className="mono">{wayback.index}</span>)</>}
            . {t('Он беднее архива: новые находки добавлены, прошлые находки этой проверки не закрыты.')}
          </p>
          {wayback.archiveError && <p className="muted small mono break">{wayback.archiveError}</p>}
        </>)}
        <p>{t('Отобрано для проверки: {c} · проверено: {k} · отвечают: {l} · запросов к сайту: {r}', {
          c: fmt.format(wayback.candidates), k: fmt.format(wayback.checked), l: fmt.format(wayback.live), r: fmt.format(wayback.requests),
        })}</p>
        {(wayback.js > 0 || wayback.params > 0) && (
          <p className="muted small">{t('Старых JS-файлов проверено на ключи: {js} · адресов с параметрами для активных проверок: {p}', {
            js: fmt.format(wayback.js), p: fmt.format(wayback.params),
          })}</p>
        )}
        {wayback.items.length > 0 && (
          <ul>
            {wayback.items.map((item, n) => (
              <li key={`${item.url}-${n}`}>
                <span className="mono break">{item.url}</span> · {t(WAYBACK_KIND[item.kind])}
                {item.found && <> <span className="pill pill-warn">{t('находка')}</span></>}
              </li>
            ))}
          </ul>
        )}
      </>)}
    </div>
  )
}

// Пути API из JS-файлов сайта: адреса - как текст, числа - в переводимом шаблоне
function JsapiPart({ jsapi, fmt, t }: { jsapi: JsapiView; fmt: Intl.NumberFormat; t: T }) {
  return (
    <div className="scan-how__part">
      <h4>{t('Пути API из JS-файлов сайта')}</h4>
      <p>{t('JS-файлов разобрано: {f} · путей API в них: {p} · проверено: {k} · запросов к сайту: {r}', {
        f: fmt.format(jsapi.files), p: fmt.format(jsapi.paths), k: fmt.format(jsapi.checked), r: fmt.format(jsapi.requests),
      })}</p>
      {jsapi.checked > 0 && (
        <p className="muted small">{t('Требуют вход: {a} · отдают данные без входа: {n}', {
          a: fmt.format(jsapi.auth), n: fmt.format(jsapi.found),
        })}</p>
      )}
      {jsapi.items.length > 0 && (
        <ul>
          {jsapi.items.map((item, n) => (
            <li key={`${item.url}-${n}`}>
              <span className="mono break">{item.url}</span> · {t(JSAPI_STATE[item.state])}
              {item.status !== undefined && <span className="muted"> ({item.status})</span>}
              {item.state === 'found' && <> <span className="pill pill-warn">{t('находка')}</span></>}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
