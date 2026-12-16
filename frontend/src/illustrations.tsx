// Иллюстрации пустых и «чистых» состояний и компонент EmptyState.
// Рисунки декоративные (aria-hidden): смысл несут заголовок и текст рядом.
// Цвета - только через CSS-переменные темы (illustrations.css), чтобы обе темы читались.
import type { ReactNode } from 'react'
import './illustrations.css'

export type IllustrationName = 'start' | 'allClear' | 'scanning' | 'notFound' | 'noData' | 'error' | 'guide' | 'web' | 'mesh'
type Size = 'sm' | 'md' | 'lg'

/** Радар над двумя серверами и щит: первые шаги, объектов еще нет. */
function Start() {
  return (
    <>
      <circle className="ill-disc" cx="130" cy="100" r="92" />
      <circle className="ill-ring ill-dash" cx="130" cy="100" r="70" />
      <circle className="ill-ring" cx="130" cy="100" r="46" />
      <path className="ill-beam" d="M130 100L130 8A92 92 0 0 1 209 54Z" />
      <rect className="ill-panel" x="92" y="62" width="76" height="26" rx="6" />
      <rect className="ill-panel" x="92" y="94" width="76" height="26" rx="6" />
      <circle className="ill-led" cx="104" cy="75" r="3" />
      <circle className="ill-led" cx="104" cy="107" r="3" />
      <path className="ill-bar" d="M116 75h40M116 107h28" />
      <path className="ill-shield" d="M182 120l20 8v16c0 12-8 20-20 24-12-4-20-12-20-24v-16z" />
      <path className="ill-check" d="M174 144l6 6 11-12" />
      <circle className="ill-dot-warm" cx="52" cy="54" r="4" />
      <circle className="ill-dot-accent" cx="212" cy="40" r="3" />
      <circle className="ill-dot-violet" cx="60" cy="150" r="3" />
    </>
  )
}

/** Щит с галочкой: открытых проблем нет. */
function AllClear() {
  return (
    <>
      <circle className="ill-disc" cx="75" cy="60" r="52" />
      <path className="ill-shield" d="M75 18l30 12v24c0 20-13 32-30 38-17-6-30-18-30-38V30z" />
      <path className="ill-check ill-check-lg" d="M62 58l9 9 17-19" />
      <path className="ill-spark" d="M122 22v8M118 26h8M28 86v6M25 89h6" />
    </>
  )
}

/** Радар с разверткой: идет проверка. Развертка мягко вращается, без анимации при reduced motion. */
function Scanning() {
  return (
    <>
      <circle className="ill-disc" cx="75" cy="60" r="52" />
      <circle className="ill-ring" cx="75" cy="60" r="38" />
      <circle className="ill-ring" cx="75" cy="60" r="22" />
      <g className="ill-sweep">
        <path className="ill-beam ill-beam-strong" d="M75 60L75 8A52 52 0 0 1 120 34Z" />
        <path className="ill-line-accent" d="M75 60L120 34" />
      </g>
      <circle className="ill-dot-warm" cx="96" cy="44" r="4" />
      <circle className="ill-dot-accent" cx="58" cy="78" r="3" />
      <circle className="ill-dot-accent" cx="88" cy="86" r="3" />
      <circle className="ill-dot-accent" cx="75" cy="60" r="4" />
    </>
  )
}

/** Документ и лупа: под условия ничего не попало. */
function NotFound() {
  return (
    <>
      <circle className="ill-disc" cx="75" cy="60" r="52" />
      <rect className="ill-panel ill-panel-muted" x="40" y="34" width="56" height="62" rx="8" />
      <path className="ill-bar" d="M52 50h32M52 62h24M52 74h28" />
      <circle className="ill-lens" cx="98" cy="74" r="16" />
      <path className="ill-line-accent ill-handle" d="M110 86l12 12" />
    </>
  )
}

/** Сервер с пустыми строками и неподключенный штекер: данных еще нет. */
function NoData() {
  return (
    <>
      <circle className="ill-disc" cx="75" cy="60" r="52" />
      <rect className="ill-panel ill-panel-muted" x="30" y="32" width="66" height="24" rx="6" />
      <rect className="ill-panel ill-panel-muted" x="30" y="62" width="66" height="24" rx="6" />
      <circle className="ill-led-off" cx="42" cy="44" r="3" />
      <circle className="ill-led-off" cx="42" cy="74" r="3" />
      <path className="ill-bar ill-bar-dash" d="M54 44h30M54 74h22" />
      <path className="ill-cable" d="M96 74c12 0 10 22 20 22" />
      <rect className="ill-plug" x="116" y="89" width="12" height="14" rx="3" />
      <path className="ill-line-accent" d="M128 93h5M128 99h5" />
      <circle className="ill-dot-violet" cx="118" cy="30" r="3" />
    </>
  )
}

/** Разомкнутое соединение: данные не загрузились. Спокойно, без тревожных цветов. */
function LoadError() {
  return (
    <>
      <circle className="ill-disc" cx="75" cy="60" r="52" />
      <path className="ill-bar" d="M24 64h20M106 64h20" />
      <rect className="ill-plug" x="44" y="53" width="20" height="22" rx="5" />
      <path className="ill-line-accent" d="M64 59h7M64 69h7" />
      <rect className="ill-panel ill-panel-muted" x="86" y="53" width="20" height="22" rx="5" />
      <path className="ill-bar ill-bar-thin" d="M92 59h3M92 69h3" />
      <path className="ill-ring ill-dash" d="M75 46v36" />
      <path className="ill-retry" d="M75 22a8 8 0 1 1-6.9 4M65.2 25.3l3.9-1 1 3.8" />
    </>
  )
}

/** Раскрытая книга, лупа и вопрос в облачке: шапка центра справки. */
function Guide() {
  return (
    <>
      <circle className="ill-disc" cx="130" cy="104" r="90" />
      <circle className="ill-ring ill-dash" cx="130" cy="104" r="72" />
      <path className="ill-panel" d="M56 74c24-9 48-8 72 5v88c-24-13-48-14-72-5z" />
      <path className="ill-panel" d="M128 79c24-13 48-14 72-5v88c-24-9-48-8-72 5z" />
      <path className="ill-bar ill-bar-thin" d="M70 94c14-4 30-4 44 2M70 110c14-4 30-4 44 2M70 126c10-3 22-3 32 0" />
      <path className="ill-bar ill-bar-thin" d="M142 96c14-6 30-6 44-2M142 112c10-4 22-4 30-3" />
      <circle className="ill-lens" cx="174" cy="134" r="19" />
      <path className="ill-line-accent ill-handle" d="M188 148l15 15" />
      <path className="ill-check" d="M166 134l6 6 10-11" />
      <rect className="ill-panel" x="168" y="22" width="44" height="34" rx="10" />
      <path className="ill-panel" d="M180 55l-5 11 13-11" />
      <path className="ill-line-accent" d="M184 33a6 6 0 1 1 7 6.5v3.5M191 49h.01" />
      <circle className="ill-dot-warm" cx="50" cy="52" r="4" />
      <circle className="ill-dot-violet" cx="222" cy="150" r="3" />
      <circle className="ill-dot-accent" cx="66" cy="168" r="3" />
    </>
  )
}

/** Окно браузера с глобусом и щит с замком: сайты (TLS, домен, заголовки). */
function Web() {
  return (
    <>
      <circle className="ill-disc" cx="75" cy="60" r="52" />
      <rect className="ill-panel" x="24" y="26" width="94" height="66" rx="7" />
      <path className="ill-bar ill-bar-thin" d="M24 39h94" />
      <circle className="ill-dot-warm" cx="32" cy="32.5" r="2.2" />
      <circle className="ill-dot-violet" cx="39.5" cy="32.5" r="2.2" />
      <circle className="ill-led" cx="47" cy="32.5" r="2.2" />
      <rect className="ill-panel ill-panel-muted" x="56" y="29.5" width="54" height="6" rx="3" />
      <circle className="ill-lens" cx="52" cy="64" r="14" />
      <path className="ill-line-accent ill-thin" d="M38 64h28M52 50c5 4 7 9 7 14s-2 10-7 14c-5-4-7-9-7-14s2-10 7-14z" />
      <path className="ill-bar" d="M76 56h28M76 65h20M76 74h24" />
      <path className="ill-shield" d="M116 68l15 6v11c0 9-6 14-15 17-9-3-15-8-15-17V74z" />
      <rect className="ill-led" x="110" y="83" width="12" height="9" rx="2" />
      <path className="ill-check" d="M112.5 83v-3a3.5 3.5 0 017 0v3" />
      <path className="ill-spark" d="M18 20v6M15 23h6" />
    </>
  )
}

/** Узлы, связанные в сеть: подсети и кластеры. */
function Mesh() {
  const nodes: [number, number][] = [[75, 28], [42, 52], [108, 52], [56, 90], [94, 90]]
  return (
    <>
      <circle className="ill-disc" cx="75" cy="60" r="52" />
      <path className="ill-bar ill-bar-thin" d="M75 28L42 52M75 28l33 24M42 52l14 38M108 52L94 90M56 90h38M42 52h66M75 28v62" />
      {nodes.map(([x, y], i) => (
        <g key={i}>
          <rect className="ill-panel" x={x - 11} y={y - 8} width="22" height="16" rx="4" />
          <circle className={i === 0 ? 'ill-dot-accent' : 'ill-led'} cx={x - 4} cy={y} r="2.3" />
          <path className="ill-bar ill-bar-thin" d={`M${x + 1} ${y}h5`} />
        </g>
      ))}
      <circle className="ill-dot-warm" cx="124" cy="26" r="3" />
      <circle className="ill-dot-violet" cx="24" cy="92" r="3" />
    </>
  )
}

const ART: Record<IllustrationName, { view: string; draw: () => ReactNode }> = {
  start: { view: '0 0 260 200', draw: Start },
  allClear: { view: '0 0 150 120', draw: AllClear },
  scanning: { view: '0 0 150 120', draw: Scanning },
  notFound: { view: '0 0 150 120', draw: NotFound },
  noData: { view: '0 0 150 120', draw: NoData },
  error: { view: '0 0 150 120', draw: LoadError },
  guide: { view: '0 0 260 200', draw: Guide },
  web: { view: '0 0 150 120', draw: Web },
  mesh: { view: '0 0 150 120', draw: Mesh },
}

export function Illustration({ name, size = 'md' }: { name: IllustrationName; size?: Size }) {
  const art = ART[name]
  return (
    <svg className={`ill ill-${size} ill-${name}`} viewBox={art.view} aria-hidden="true" focusable="false">
      {art.draw()}
    </svg>
  )
}

type EmptyStateProps = {
  kind: IllustrationName
  title: string
  text?: ReactNode
  /** надпись над заголовком в баннере: «Первые шаги» */
  kicker?: string
  /** кнопки или ссылки-кнопки */
  actions?: ReactNode
  /** sm - в узких карточках и окне поиска, md - в списках, lg - баннер с картинкой слева */
  size?: Size
  heading?: 'h2' | 'h3' | 'p'
  role?: 'status' | 'alert'
  /** дополнительное содержимое под текстом, например полоса прогресса */
  children?: ReactNode
}

/** Пустое состояние: иллюстрация, заголовок, короткий текст и действия. */
export function EmptyState({ kind, title, text, kicker, actions, size = 'md', heading, role, children }: EmptyStateProps) {
  const Heading = heading ?? (size === 'sm' ? 'h3' : 'h2')
  return (
    <div className={`es es-${size}`} role={role}>
      <div className="es-art"><Illustration name={kind} size={size} /></div>
      <div className="es-body">
        {kicker && <p className="es-kicker">{kicker}</p>}
        <Heading className="es-title">{title}</Heading>
        {text && <p className="es-text">{text}</p>}
        {children}
        {actions && <div className="es-actions">{actions}</div>}
      </div>
    </div>
  )
}
