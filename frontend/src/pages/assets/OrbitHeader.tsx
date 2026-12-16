import { useEffect, useRef, type ReactNode } from 'react'
import type { AssetKind } from '../../api'
import { useI18n } from '../../i18n'
import { Icon, type IconName } from '../../icons'
import './OrbitHeader.css'

type Step = 1 | 2 | 3

const STEPS: { number: Step; label: string; icon: IconName }[] = [
  { number: 1, label: 'Объект', icon: 'grid' },
  { number: 2, label: 'Действия', icon: 'list' },
  { number: 3, label: 'Подключение', icon: 'plug' },
]

function ServerIllustration() {
  return (
    <svg className="orbit-art" viewBox="0 0 165 119" aria-hidden="true" focusable="false">
      <path className="orbit-art-grid" d="m3 83 79 33 77-40-77-34Z M3 68l80 33 76-40M3 97l38-19m72 28 40-21" />
      {[22, 9, -4].map((y) => (
        <g key={y} transform={`translate(0 ${y})`} className="orbit-art-layer">
          <path d="M26 43 78 15 136 40 83 69Z" />
          <path d="M26 43 83 69V81L26 55Z" />
          <path d="M83 69 136 40V52L83 81Z" />
          <path className="orbit-art-vents" d="m34 50 17 8m4 2 5 2" />
          <path className="orbit-art-lights" d="m104 62 4-2m3-2 4-2" />
        </g>
      ))}
      <path className="orbit-art-vents" d="m61 42 16-9 20 8-16 9z" />
    </svg>
  )
}

// изометрия как у сервера: блок - верхняя грань (a вдоль «вверх-вправо», b вдоль «вниз-вправо») и две
// видимые боковые грани высотой h; порядок граней задает их заливку в CSS (nth-child)
type Pt = [number, number]
const pts = (list: Pt[]) => list.map(([x, y]) => `${x} ${y}`).join(' ')

function Block({ x, y, a, b, h, lights = true }: { x: number; y: number; a: number; b: number; h: number; lights?: boolean }) {
  const p = (i: number, j: number, dz = 0): Pt => [x + i + j, y - i / 2 + j / 2 + dz]
  const [fx, fy] = p(0, b)
  return (
    <g className="orbit-art-layer">
      <path d={`M${pts([p(0, 0), p(a, 0), p(a, b), p(0, b)])}Z`} />
      <path d={`M${pts([p(0, 0), p(0, b), p(0, b, h), p(0, 0, h)])}Z`} />
      <path d={`M${pts([p(0, b), p(a, b), p(a, b, h), p(0, b, h)])}Z`} />
      {lights && <path className="orbit-art-lights" d={`M${fx + 5} ${fy + h / 2 - 2.5}l4-2m3-1.5 4-2`} />}
    </g>
  )
}

const GRID = 'm3 83 79 33 77-40-77-34Z M3 68l80 33 76-40M3 97l38-19m72 28 40-21'

function SiteIllustration() {
  // страница сайта лежит на плите, над ней глобус
  const p = (i: number, j: number): Pt => [28 + i + j, 69 - i / 2 + j / 2]
  const line = (i1: number, j1: number, i2: number, j2: number) => `M${pts([p(i1, j1), p(i2, j2)])}`
  return (
    <svg className="orbit-art" viewBox="0 0 165 119" aria-hidden="true" focusable="false">
      <path className="orbit-art-grid" d={GRID} />
      <Block x={28} y={69} a={64} b={44} h={8} lights={false} />
      <path className="orbit-art-vents" d={[
        line(6, 9, 46, 9), line(6, 4, 52, 4),
        line(6, 18, 34, 18), line(6, 25, 26, 25), line(6, 32, 30, 32),
        `M${pts([p(40, 18), p(58, 18), p(58, 36), p(40, 36)])}Z`,
      ].join(' ')} />
      <path className="orbit-art-lights" d={`${line(52, 9, 54, 9)} ${line(57, 9, 59, 9)}`} />
      <g className="orbit-art-globe">
        <circle cx="128" cy="28" r="15" />
        <path d="M113 28h30M128 13v30M128 13c-9 8-9 22 0 30M128 13c9 8 9 22 0 30M116 20h24M116 36h24" />
      </g>
    </svg>
  )
}

function NetworkIllustration() {
  // четыре узла подсети на плите, связи по полу
  const nodes: Pt[] = [[82, 48], [46, 66], [118, 66], [82, 84]]
  const s = 13
  const h = 12
  const base = (n: Pt) => `${n[0]} ${n[1] + h}`
  return (
    <svg className="orbit-art" viewBox="0 0 165 119" aria-hidden="true" focusable="false">
      <path className="orbit-art-grid" d={GRID} />
      <path className="orbit-art-links" d={[
        `M${base(nodes[0])}L${base(nodes[1])}L${base(nodes[3])}L${base(nodes[2])}Z`,
        `M${base(nodes[0])}L${base(nodes[3])}M${base(nodes[1])}L${base(nodes[2])}`,
      ].join(' ')} />
      {nodes.map(([cx, cy]) => <Block key={`${cx}-${cy}`} x={cx - s} y={cy} a={s} b={s} h={h} />)}
    </svg>
  )
}

function ClusterIllustration() {
  // узел управления в центре и рабочие узлы вокруг
  const pods: Pt[] = [[40, 64], [124, 64], [60, 88], [104, 88]]
  const c: Pt = [82, 54]
  const s = 8
  const big = 15
  const hex = Array.from({ length: 6 }, (_, k): Pt => {
    const r = (Math.PI / 3) * k + Math.PI / 6
    return [c[0] + 8 * Math.cos(r), c[1] + 4 * Math.sin(r)]
  })
  return (
    <svg className="orbit-art" viewBox="0 0 165 119" aria-hidden="true" focusable="false">
      <path className="orbit-art-grid" d={GRID} />
      <path className="orbit-art-links" d={pods.map(([x, y]) => `M${c[0]} ${c[1] + 18}L${x} ${y + 10}`).join(' ')} />
      {pods.slice(0, 2).map(([x, y]) => <Block key={x} x={x - s} y={y} a={s} b={s} h={10} lights={false} />)}
      <Block x={c[0] - big} y={c[1]} a={big} b={big} h={18} />
      <path className="orbit-art-vents" d={`M${pts(hex)}Z`} />
      {pods.slice(2).map(([x, y]) => <Block key={x} x={x - s} y={y} a={s} b={s} h={10} lights={false} />)}
    </svg>
  )
}

const ILLUSTRATIONS: Record<AssetKind, () => ReactNode> = {
  site: SiteIllustration,
  host: ServerIllustration,
  network: NetworkIllustration,
  cluster: ClusterIllustration,
}

export function OrbitHeader({ step, title, children, kind }: {
  step: Step
  title: string
  children: ReactNode
  kind: AssetKind
}) {
  const { t } = useI18n()
  const heading = useRef<HTMLHeadingElement>(null)

  useEffect(() => {
    if (step > 1) heading.current?.focus()
  }, [step])

  return (
    <header className="orbit-header" data-step={step}>
      <ol className="orbit-steps" aria-label={t('Этап мастера')}>
        {STEPS.map(({ number, label, icon }) => (
          <li key={number} aria-current={number === step ? 'step' : undefined}>
            <Icon name={icon} size={15} />{t(label)}
          </li>
        ))}
      </ol>
      <div className="orbit-cover">
        <div className="orbit-dial" aria-hidden="true"><span>0{step}<small>/3</small></span></div>
        <div className="orbit-heading">
          <span className="orbit-eyebrow">{t('Настройка объекта')}</span>
          <h2 ref={heading} tabIndex={step > 1 ? -1 : undefined}>{title}</h2>
          <p>{children}</p>
        </div>
        {ILLUSTRATIONS[kind]?.()}
      </div>
    </header>
  )
}
