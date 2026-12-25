import { useEffect, useState, type ReactNode } from 'react'
import type { JobDetail } from '../../api'
import { useI18n } from '../../i18n'
import { reasonText } from '../../labels'

const PHASES = {
  sources: { title: 'Внешние источники', detail: 'Собираем сведения из открытых источников.' },
  dns: { title: 'DNS', detail: 'Запрашиваем DNS-записи.' },
  ports: { title: 'Порты', detail: 'Проверяем доступность портов.' },
  services: { title: 'Службы', detail: 'Определяем службы и проверяем доступные HTTP- и TLS-сервисы.' },
  security: { title: 'Дополнительные проверки', detail: '' },
  ssh: { title: 'Сбор по SSH', detail: 'Получаем отчет с сервера.' },
  api: { title: 'API Kubernetes', detail: 'Подключаемся к API кластера.' },
  resources: { title: 'Ресурсы кластера', detail: 'Читаем списки ресурсов Kubernetes.' },
  summary: { title: 'Сводка', detail: 'Собираем результаты проверки.' },
}

type PhaseId = keyof typeof PHASES
type PhaseReport = { id: PhaseId; title?: string; detail?: string }

function routePhases(job: JobDetail, passive: boolean): PhaseId[] {
  if (passive) return ['sources', 'summary']
  if (job.kind === 'external') return ['dns', 'ports', 'services', 'security', 'summary']
  if (job.kind === 'discovery') return ['dns', 'ports', 'services', 'summary']
  if (job.kind === 'k8s') return ['api', 'resources', 'summary']
  if (job.kind === 'collect' && job.requested_by !== 'matcher') {
    // Отчеты агента, разового запуска и загрузки файла сохраняются без задания SSH.
    const mode = job.result && 'mode' in job.result ? job.result.mode : undefined
    if (mode === 'agent' || mode === 'once' || mode === 'file') return ['summary']
    return ['ssh', 'summary']
  }
  return []
}

// Процент служит сводкой. Текущий этап определяет сообщение, потому что шкалы
// разных профилей перекрываются, а некоторые проверки могут пропускаться.
function reportedPhase(message: string, passive: boolean): PhaseReport | undefined {
  const [step] = message.split(' ', 1)
  switch (step) {
    case 'dns':
      if (message === 'dns axfr') return { id: 'dns', title: 'Передача зоны DNS', detail: 'Проверяем, отдают ли NS-серверы зону целиком (AXFR).' }
      if (message === 'dns mail') return { id: passive ? 'sources' : 'dns', title: 'Почта домена', detail: 'Проверяем SPF, DMARC, DKIM, MTA-STS и TLS-RPT домена по записям DNS.' }
      if (message === 'dns ct') return { id: passive ? 'sources' : 'dns', title: 'Сертификаты из журналов CT', detail: 'Сверяем удостоверяющие центры действующих сертификатов домена с записями CAA.' }
      if (message === 'dns dangling') return { id: passive ? 'sources' : 'dns', title: 'Висящие MX и NS', detail: 'Ищем MX и NS, которые указывают на несуществующие имена или свободные домены, и NS, которые не отвечают за зону.' }
      if (message === 'dns takeover') return { id: passive ? 'sources' : 'dns', title: 'Захват поддоменов', detail: 'Ищем CNAME-записи на удаленные ресурсы облачных сервисов.' }
      return { id: passive ? 'sources' : 'dns' }
    case 'ports': return { id: 'ports' }
    case 'services': return { id: 'services' }
    case 'ssh-audit': return { id: 'security', title: 'Проверки SSH', detail: 'Проверяем параметры доступных SSH-служб.' }
    case 'testssl': return { id: 'security', title: 'Проверки TLS', detail: 'Проверяем параметры TLS с помощью testssl.sh.' }
    case 'nuclei':
      if (message === 'nuclei http') return { id: 'security', title: 'Проверки HTTP', detail: 'Проверяем веб-службы с помощью Nuclei.' }
      if (message === 'nuclei panels') return { id: 'security', title: 'Поиск панелей управления', detail: 'Ищем страницы входа в панели управления, видные из интернета.' }
      if (message === 'nuclei tech') return { id: 'security', title: 'Версии CMS и плагинов', detail: 'Определяем CMS, плагины WordPress и веб-приложения с версиями, чтобы найти по ним CVE.' }
      if (message === 'nuclei expose') return { id: 'security', title: 'Открытые файлы, API и секреты', detail: 'Ищем открытые служебные файлы, логи, описания API и ключи в коде страниц.' }
      if (message === 'nuclei network') return { id: 'security', title: 'Проверки сетевых служб', detail: 'Проверяем сетевые службы с помощью Nuclei.' }
      return undefined
    case 'onec': return { id: 'security', title: 'Проверки 1С:Предприятия', detail: 'Ищем опубликованные базы 1С на веб-портах: веб-клиент, список пользователей, OData и сервисы без пароля, файл публикации default.vrd.' }
    case 'edge': return { id: 'security', title: 'Пограничные устройства и почта', detail: 'Определяем шлюзы VPN, межсетевые экраны, MikroTik, Exchange, Zimbra и VMware на веб-портах, чтобы найти по версиям CVE и открытые интерфейсы управления.' }
    case 'apidocs': return { id: 'security', title: 'Документация API и служебные эндпоинты', detail: 'Ищем на веб-портах открытые описания API (OpenAPI, Swagger), интроспекцию GraphQL, Spring Boot Actuator и режим отладки фреймворков. Только чтение: операции API не вызываются.' }
    case 'bitrix': return { id: 'security', title: 'Проверки 1С-Битрикс', detail: 'Ищем на сайтах 1С-Битрикс оставленные служебные скрипты, файлы настроек и резервных копий, открытую админку и уязвимые модули.' }
    case 'web':
      if (message === 'web crawl') return { id: 'security', title: 'Обход сайта', detail: 'Обходим страницы сайта и его JS-файлы: ищем ключи в коде и открытые карты исходников.' }
      if (message === 'web storage') return { id: 'security', title: 'Облачные хранилища', detail: 'Проверяем бакеты, на которые ссылаются страницы и JS-файлы сайта: отдают ли они список файлов и существуют ли они.' }
      if (message === 'web jsapi') return { id: 'security', title: 'Пути API из JS-файлов сайта', detail: 'Берем из JS-файлов сайта пути его API и одним GET без входа проверяем, отдают ли они данные. Только чтение: параметры не подставляются, изменяющие запросы не отправляются.' }
      if (message === 'web wayback') return { id: 'security', title: 'Старые адреса из веб-архива', detail: 'Берем из веб-архива старые адреса сайта и одним GET проверяем, отдает ли сайт до сих пор резервные копии, настройки, логи и старые админки.' }
      return undefined
    case 'ssh': return { id: 'ssh' }
    case 'API': return { id: 'api' }
    case 'list': return { id: 'resources' }
    case 'report':
    case 'done': return { id: 'summary' }
    default: return undefined
  }
}

// этапы активных проверок не показываются в ходе скана отдельным сообщением, но есть во времени этапов
const EXTRA_STAGES: Record<string, string> = {
  'active crawl': 'Активные проверки: обход сайта',
  dast: 'Активные проверки (DAST)',
}

/** Название этапа сканера по ключу из result.timings («nuclei http», «testssl»); undefined - этап не известен. */
export function stageLabel(stage: string): string | undefined {
  const report = reportedPhase(stage, false)
  return report ? report.title ?? PHASES[report.id].title : EXTRA_STAGES[stage]
}

const MARKERS = {
  done: { symbol: '✓', text: 'Этап пройден' },
  current: { symbol: '●', text: 'Текущий этап' },
  pending: { symbol: '○', text: 'Этап не начат' },
  stopped: { symbol: '×', text: 'Этап прерван' },
  unconfirmed: { symbol: '—', text: 'Нет данных о прохождении этапа' },
}

type PhaseState = keyof typeof MARKERS

function phaseState(job: JobDetail, id: PhaseId, index: number, reportedIndex: number, preparing: boolean): PhaseState {
  if (job.status === 'queued') return 'pending'
  if (job.status === 'succeeded') {
    if (id === 'summary') return job.result ? 'done' : 'unconfirmed'
    // Ошибка внутри группы означает, что статус задачи не подтверждает все ее проверки.
    if (job.result?.errors?.length && (id === 'sources' || id === 'security' || id === 'ssh' || id === 'resources')) {
      return 'unconfirmed'
    }
    const passed = index < reportedIndex || (job.result && (index === reportedIndex || id === 'sources'))
    return passed ? 'done' : 'unconfirmed'
  }
  if (reportedIndex === -1) return !job.started_at || preparing ? 'pending' : 'unconfirmed'
  if (index < reportedIndex) return 'done'
  if (index === reportedIndex) return job.status === 'running' ? 'current' : 'stopped'
  return 'pending'
}

function stageTitle(status: JobDetail['status'], phaseTitle: string | undefined, preparing: boolean) {
  switch (status) {
    case 'queued': return 'Ожидает запуска'
    case 'succeeded': return 'Проверка завершена'
    case 'failed': return 'Проверка завершилась с ошибкой'
    case 'cancelled': return 'Проверка отменена'
    case 'running': return phaseTitle ?? (preparing ? 'Подготовка' : 'Проверка выполняется')
  }
}

export function JobRoute({ job, passive, waitNote }: { job: JobDetail; passive: boolean; waitNote?: ReactNode }) {
  const { t, lang } = useI18n()
  const phases = routePhases(job, passive)
  const message = job.message ?? ''
  const preparing = message === 'start' || (!message && job.progress === 0)
  const report = reportedPhase(message, passive)
  const current = report && phases.includes(report.id) ? report : undefined
  const index = current ? phases.indexOf(current.id) : -1
  const running = job.status === 'running'
  const terminal = !running && job.status !== 'queued'
  const showMissingResult = terminal && !job.result && (passive || job.status === 'succeeded')
  const title = stageTitle(job.status, current && (current.title ?? PHASES[current.id].title), preparing)
  const phaseDetail = current && (current.detail ?? PHASES[current.id].detail)

  return (
    <section className="job-route__body">
      <div className="job-route__focus">
        <div className="job-route__bar">
          <span className="muted small">{t(terminal ? 'Итог' : 'Текущий этап')}</span>
          <div className="job-route__clock-group">
            {job.started_at && job.status !== 'queued' && <JobClock job={job} passive={passive} />}
            {running && (
              <span className="job-route__progress" role="progressbar" aria-label={t('Выполнение проверки')}
                aria-valuenow={job.progress} aria-valuemin={0} aria-valuemax={100}>
                {new Intl.NumberFormat(lang, { style: 'percent' }).format(job.progress / 100)}
              </span>
            )}
          </div>
        </div>
        <div aria-live="polite" aria-atomic="true">
          <h3>{t(title)}</h3>
          {job.status === 'queued' && waitNote}
          {running && phaseDetail && <p className="muted">{t(phaseDetail)}</p>}
          {job.status === 'succeeded' && job.result && <p className="muted">{t('Результат сохранен')}</p>}
          {job.result?.active && <ActiveSummary active={job.result.active} />}
          {job.error && <p className="form-error">{reasonText(job.error, t)}</p>}
          {showMissingResult && <p className="muted">{t('Результаты задачи не сохранены.')}</p>}
        </div>
      </div>
      {phases.length > 0 && (
        <ol role="list" aria-label={t('Ход проверки')} className="job-route__phases">
          {phases.map((id, n) => {
            const state = phaseState(job, id, n, index, preparing)
            const marker = MARKERS[state]
            return (
              <li key={id} className="job-route__phase" data-state={state} aria-current={state === 'current' ? 'step' : undefined}>
                <span className="job-route__marker" role="img" aria-label={t(marker.text)}>{marker.symbol}</span>{' '}
                <span>{t(PHASES[id].title)}</span>
              </li>
            )
          })}
        </ol>
      )}
    </section>
  )
}

// Сводка активных проверок (DAST) из результата сканера: данные недоверенные, числа проверяются
function ActiveSummary({ active }: { active: NonNullable<NonNullable<JobDetail['result']>['active']> }) {
  const { t } = useI18n()
  const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0)
  const error = typeof active.error === 'string' ? active.error : ''
  return <>
    <p className="muted">{t('Активные проверки: страниц {pages}, адресов с параметрами {urls}, проверено {fuzzed}', {
      pages: num(active.pages), urls: num(active.urls), fuzzed: num(active.fuzzed),
    })}</p>
    {error && <p role="alert" className="form-error">{t('Ошибка активных проверок: {error}', { error })}</p>}
  </>
}

function JobClock({ job, passive }: { job: JobDetail; passive: boolean }) {
  const { t, lang } = useI18n()
  const running = job.status === 'running'
  const started = job.started_at ? Date.parse(job.started_at) : NaN
  const finished = job.finished_at ? Date.parse(job.finished_at) : NaN
  const [now, setNow] = useState(() => Date.now())

  useEffect(() => {
    if (!running || !Number.isFinite(started)) return
    const id = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(id)
  }, [running, started])

  const elapsed = (running ? Math.max(now, started) : finished) - started
  if (!Number.isFinite(elapsed) || elapsed < 0) return null

  const seconds = Math.floor(elapsed / 1000)
  const minutes = Math.floor(seconds / 60)
  const pad = (n: number) => String(n).padStart(2, '0')
  const clock = minutes >= 60 ? `${pad(Math.floor(minutes / 60))}:${pad(minutes % 60)}:${pad(seconds % 60)}`
    : `${pad(minutes)}:${pad(seconds % 60)}`
  const duration = passive && !running
    ? t('{s} с', { s: new Intl.NumberFormat(lang, { maximumFractionDigits: 3 }).format(elapsed / 1000) })
    : clock
  return <time className="job-route__clock" title={t('Время выполнения')} dateTime={`PT${elapsed / 1000}S`}>{duration}</time>
}
