// Схемы экранов для справки: упрощенные макеты на SVG с номерами-маркерами. Это не
// скриншоты: цвета берутся из токенов темы (help.css), подписи - через t(), поэтому схема
// не устаревает от смены темы и языка. Подписи к номерам - нумерованный список в markdown
// сразу после {figure:имя}. Данные в макетах синтетические (документационные адреса).
import { useState, type ReactNode } from 'react'
import { useI18n } from '../i18n'
import type { Inline } from './markdown'
import { Inlines } from './Blocks'

type T = (s: string, p?: Record<string, string | number>) => string
type Tone = 'crit' | 'high' | 'med' | 'ok' | 'muted' | 'info'

function Txt({ x, y, s = 11, c = 'fg-text', w, anchor, mono, children }: {
  x: number; y: number; s?: number; c?: string; w?: number; anchor?: 'middle' | 'end'; mono?: boolean; children: ReactNode
}) {
  return (
    <text x={x} y={y} fontSize={s} className={`${c}${mono ? ' fg-mono' : ''}`} fontWeight={w} textAnchor={anchor}>{children}</text>
  )
}

const Box = ({ x, y, w, h, r = 8, c = 'fg-card' }: { x: number; y: number; w: number; h: number; r?: number; c?: string }) =>
  <rect x={x} y={y} width={w} height={h} rx={r} className={c} />

const Bar = ({ x, y, w, h = 6 }: { x: number; y: number; w: number; h?: number }) =>
  <rect x={x} y={y} width={w} height={h} rx={h / 2} className="fg-bar" />

function Pill({ x, y, w, label, tone, h = 18 }: { x: number; y: number; w: number; label: string; tone: Tone; h?: number }) {
  return (
    <g>
      <rect x={x} y={y} width={w} height={h} rx={h / 2} className={`fg-soft-${tone}`} />
      <Txt x={x + w / 2} y={y + h / 2 + 3.5} s={9.5} c={`fg-${tone}`} w={600} anchor="middle">{label}</Txt>
    </g>
  )
}

function Btn({ x, y, w, label, primary, h = 24 }: { x: number; y: number; w: number; label: string; primary?: boolean; h?: number }) {
  return (
    <g>
      <rect x={x} y={y} width={w} height={h} rx={7} className={primary ? 'fg-btn' : 'fg-ghost'} />
      <Txt x={x + w / 2} y={y + h / 2 + 3.5} s={10} c={primary ? 'fg-btn-ink' : 'fg-text'} w={primary ? 600 : 500} anchor="middle">{label}</Txt>
    </g>
  )
}

/** Фигура важности, как в glyphs.tsx: ромб, треугольник, квадрат. */
function Sev({ x, y, level }: { x: number; y: number; level: 'crit' | 'high' | 'med' }) {
  if (level === 'crit') return <path d={`M${x} ${y - 5}l5 5-5 5-5-5z`} className="fg-crit" />
  if (level === 'high') return <path d={`M${x} ${y - 5}l5 9.5h-10z`} className="fg-high" />
  return <rect x={x - 4.5} y={y - 4.5} width={9} height={9} rx={2} className="fg-med" />
}

function Mark({ n, x, y, active, onHover }: { n: number; x: number; y: number; active: boolean; onHover: (n: number | null) => void }) {
  return (
    <g className={active ? 'fg-mark fg-mark-active' : 'fg-mark'} onMouseEnter={() => onHover(n)} onMouseLeave={() => onHover(null)}>
      {active && <circle cx={x} cy={y} r={15} className="fg-mark-halo" />}
      <circle cx={x} cy={y} r={10.5} className="fg-mark-dot" />
      <text x={x} y={y + 4} fontSize={11.5} fontWeight={700} textAnchor="middle" className="fg-mark-ink">{n}</text>
    </g>
  )
}

/** Карточка объекта: шапка, кнопки, строка цифр, вкладки, блоки обзора. */
function AssetCard({ t }: { t: T }) {
  const tiles: [string, string, Tone | 'text'][] = [
    [t('Оценка'), '61', 'high'], [t('Срочно'), '2', 'crit'], [t('Важно'), '9', 'high'], [t('Пакеты'), '31', 'text'], [t('Порты'), '9', 'text'],
  ]
  const tw = (448 - 4 * 8) / 5
  return (
    <>
      <Box x={0} y={0} w={480} h={300} r={12} c="fg-frame" />
      <Box x={16} y={16} w={34} h={34} r={9} c="fg-chip" />
      <path d="M26 25h14a2 2 0 012 2v3a2 2 0 01-2 2H26a2 2 0 01-2-2v-3a2 2 0 012-2zM26 35h14" className="fg-icon" />
      <Txt x={60} y={31} s={15} w={600}>web-1</Txt>
      <Txt x={60} y={46} s={9.5} c="fg-muted" mono>192.0.2.10 · Ubuntu 24.04</Txt>
      <Btn x={222} y={20} w={52} label={t('Отчет')} />
      <Btn x={280} y={20} w={78} label={t('Что показывать')} />
      <Btn x={364} y={20} w={100} label={t('Проверить сейчас')} primary />
      {tiles.map(([label, value, tone], i) => (
        <g key={label}>
          <Box x={16 + i * (tw + 8)} y={66} w={tw} h={48} r={8} c="fg-inset" />
          <Txt x={26 + i * (tw + 8)} y={83} s={9} c="fg-muted">{label}</Txt>
          <Txt x={26 + i * (tw + 8)} y={104} s={17} w={700} c={tone === 'text' ? 'fg-text' : `fg-${tone}`}>{value}</Txt>
        </g>
      ))}
      <Txt x={16} y={140} s={10.5} w={600}>{t('Обзор')}</Txt>
      <rect x={16} y={146} width={34} height={2} className="fg-accent" />
      <Txt x={68} y={140} s={10.5} c="fg-muted">{t('Задачи')} 18</Txt>
      <Txt x={130} y={140} s={10.5} c="fg-muted">{t('Пакеты')} 31</Txt>
      <Txt x={196} y={140} s={10.5} c="fg-muted">{t('Защищенность')}</Txt>
      <Txt x={290} y={140} s={10.5} c="fg-muted">{t('История')}</Txt>
      <rect x={16} y={148} width={448} height={1} className="fg-line" />
      <Box x={16} y={160} w={262} h={124} />
      <Txt x={28} y={180} s={11} w={600}>{t('Что сделать')}</Txt>
      {(['crit', 'high', 'med'] as const).map((lv, i) => (
        <g key={lv}>
          <Sev x={34} y={203 + i * 26} level={lv} />
          <Bar x={46} y={198 + i * 26} w={150 - i * 22} />
          <Bar x={220} y={198 + i * 26} w={44} />
        </g>
      ))}
      <Box x={288} y={160} w={176} h={124} />
      <Txt x={300} y={180} s={11} w={600}>{t('Что видно из интернета')}</Txt>
      {([['5432', 'crit', t('опасно')], ['9100', 'med', t('проверить')], ['443', 'ok', t('ожидаемо')]] as const).map(([port, tone, label], i) => (
        <g key={port}>
          <Txt x={300} y={207 + i * 26} s={11} w={600} mono>{port}</Txt>
          <Pill x={384} y={194 + i * 26} w={68} label={label} tone={tone} />
        </g>
      ))}
    </>
  )
}

/** «Что видно из интернета»: капсулы, таблица портов и панель порта. */
function Exposure({ t }: { t: T }) {
  const rows: [string, string, Tone, string][] = [
    ['5432', 'postgres', 'crit', t('опасно')],
    ['2375', 'dockerd', 'crit', t('опасно')],
    ['9100', 'node-exporter', 'med', t('проверить')],
    ['443', 'caddy', 'ok', t('ожидаемо')],
    ['22', 'sshd', 'ok', t('ожидаемо')],
  ]
  return (
    <>
      <Box x={0} y={0} w={480} h={300} r={12} c="fg-frame" />
      <circle cx={27} cy={25} r={8} className="fg-icon" />
      <path d="M19 25h16M27 17c3 3 3 13 0 16c-3-3-3-13 0-16" className="fg-icon" />
      <Txt x={42} y={29} s={12.5} w={600}>{t('Что видно из интернета')}</Txt>
      <Btn x={352} y={13} w={112} label={t('Проверить снаружи')} />
      {([[t('Все'), 52, true], [t('Опасно'), 62, false], [t('Проверить'), 72, false], [t('Ожидаемо'), 72, false]] as const)
        .reduce<{ x: number; els: ReactNode[] }>((acc, [label, w, on]) => {
          acc.els.push(
            <g key={label}>
              <rect x={acc.x} y={48} width={w} height={20} rx={10} className={on ? 'fg-seg-on' : 'fg-ghost'} />
              <Txt x={acc.x + w / 2} y={61.5} s={9.5} anchor="middle" w={on ? 600 : 400} c={on ? 'fg-text' : 'fg-muted'}>{label}</Txt>
            </g>,
          )
          acc.x += w + 6
          return acc
        }, { x: 16, els: [] }).els}
      {rows.map(([port, svc, tone, label], i) => {
        const y = 82 + i * 38
        return (
          <g key={port}>
            <rect x={16} y={y} width={280} height={32} rx={7} className={i === 0 ? 'fg-row-sel' : tone === 'crit' ? 'fg-soft-crit' : 'fg-inset'} />
            <circle cx={30} cy={y + 16} r={4} className={`fg-${tone}`} />
            <Txt x={42} y={y + 20.5} s={13} w={700} mono>{port}</Txt>
            <Txt x={90} y={y + 20} s={10.5}>{svc}</Txt>
            <Pill x={222} y={y + 7} w={64} label={label} tone={tone} />
          </g>
        )
      })}
      <Box x={308} y={82} w={156} h={204} />
      <Txt x={320} y={102} s={12} w={700} mono>5432</Txt>
      <Txt x={356} y={102} s={10.5}>postgres</Txt>
      <Bar x={320} y={114} w={120} />
      <Bar x={320} y={128} w={96} />
      <Txt x={320} y={156} s={10} w={600}>{t('Как закрыть')}</Txt>
      <Box x={320} y={164} w={132} h={40} r={6} c="fg-code" />
      <Txt x={328} y={180} s={8.5} mono c="fg-muted">ports:</Txt>
      <Txt x={328} y={195} s={8.5} mono>127.0.0.1:5432:5432</Txt>
      <Btn x={320} y={214} w={132} h={22} label={t('Копировать')} />
      <Btn x={320} y={244} w={132} h={22} label={t('Нужен снаружи')} />
    </>
  )
}

/** Задачи объекта: фильтр по разделам, карточки задач, «Ждем исправления». */
function Tasks({ t }: { t: T }) {
  const tasks: ['crit' | 'high' | 'med', number, string][] = [['crit', 150, 'P1 · 48 h'], ['high', 120, 'P2 · 7 d'], ['med', 170, 'P3 · 30 d']]
  return (
    <>
      <Box x={0} y={0} w={480} h={300} r={12} c="fg-frame" />
      {([[t('Все'), 44, true], [t('Контейнеры'), 82, false], [t('Пакеты'), 62, false], [t('Сеть'), 48, false], [t('Доступ'), 58, false]] as const)
        .reduce<{ x: number; els: ReactNode[] }>((acc, [label, w, on]) => {
          acc.els.push(
            <g key={label}>
              <rect x={acc.x} y={16} width={w} height={22} rx={11} className={on ? 'fg-seg-on' : 'fg-ghost'} />
              <Txt x={acc.x + w / 2} y={30.5} s={10} anchor="middle" w={on ? 600 : 400} c={on ? 'fg-text' : 'fg-muted'}>{label}</Txt>
            </g>,
          )
          acc.x += w + 6
          return acc
        }, { x: 16, els: [] }).els}
      <Box x={16} y={50} w={448} h={102} c="fg-card-sel" />
      <Sev x={34} y={70} level="crit" />
      <Bar x={48} y={64} w={190} h={8} />
      <Pill x={382} y={60} w={70} label="P1 · 48 h" tone="crit" />
      <Bar x={48} y={82} w={250} />
      <Bar x={48} y={96} w={210} />
      <Box x={48} y={108} w={250} h={14} r={4} c="fg-code" />
      <Btn x={48} y={126} w={100} h={20} label={t('Принять риск')} />
      <Btn x={154} y={126} w={74} h={20} label={t('Находки')} />
      {tasks.slice(1).map(([lv, w, chip], i) => {
        const y = 162 + i * 42
        return (
          <g key={lv}>
            <Box x={16} y={y} w={448} h={34} />
            <Sev x={34} y={y + 17} level={lv} />
            <Bar x={48} y={y + 10} w={w} h={7} />
            <Bar x={48} y={y + 22} w={w - 40} h={5} />
            <Pill x={382} y={y + 8} w={70} label={chip} tone={lv} />
          </g>
        )
      })}
      <Box x={16} y={252} w={448} h={34} c="fg-inset" />
      <circle cx={34} cy={269} r={8} className="fg-icon" />
      <path d="M34 265v4l2.5 2" className="fg-icon" />
      <Txt x={50} y={273} s={10.5} c="fg-muted">{t('Ждем исправления')} · 12 CVE</Txt>
      <path d="M448 265l4 4-4 4" className="fg-icon" />
    </>
  )
}

/** Окно «Что показывать»: уровни со счетчиками, срок, сброс. */
function Show({ t }: { t: T }) {
  const levels: [string, string, boolean, boolean][] = [
    [t('Все'), '248', false, false],
    [t('Средние и выше'), '120', false, true],
    [t('Высокие и выше'), '42', true, false],
    [t('Только критичные'), '7', false, false],
    [t('Пауза'), '0', false, false],
  ]
  return (
    <>
      <Box x={0} y={0} w={480} h={300} r={12} c="fg-frame" />
      <Box x={40} y={14} w={400} h={272} r={12} c="fg-card" />
      <Txt x={58} y={40} s={14} w={600}>{t('Что показывать')}</Txt>
      <path d="M416 30l8 8M424 30l-8 8" className="fg-icon" />
      {levels.map(([label, n, on, def], i) => {
        const y = 54 + i * 32
        return (
          <g key={label}>
            <rect x={58} y={y} width={240} height={26} rx={7} className={on ? 'fg-row-sel' : 'fg-inset'} />
            <circle cx={72} cy={y + 13} r={5} className={on ? 'fg-radio-on' : 'fg-ghost'} />
            <Txt x={84} y={y + 17} s={10.5} w={on ? 600 : 400}>{label}</Txt>
            <Txt x={290} y={y + 17} s={10.5} w={600} anchor="end" mono>{n}</Txt>
            {def && <Pill x={186} y={y + 5} w={76} h={16} label={t('по умолчанию')} tone="muted" />}
          </g>
        )
      })}
      <Txt x={316} y={70} s={9.5} c="fg-muted">{t('Срок')}</Txt>
      <Box x={316} y={78} w={106} h={24} r={6} c="fg-ghost" />
      <Txt x={324} y={94} s={9.5}>{t('Пока не сниму')}</Txt>
      <Txt x={316} y={124} s={9.5} c="fg-muted">{t('Причина')}</Txt>
      <Box x={316} y={132} w={106} h={24} r={6} c="fg-ghost" />
      <Btn x={58} y={226} w={140} label={t('Сбросить к общему')} />
      <Btn x={330} y={226} w={92} label={t('Сохранить')} primary />
    </>
  )
}

/** Окно подключения сервера: способ, вид установки, команда, ожидание. */
function Connect({ t }: { t: T }) {
  const ways: [string, boolean][] = [[t('Агент'), true], [t('SSH-учетка'), false], [t('Разовый запуск'), false]]
  return (
    <>
      <Box x={0} y={0} w={480} h={300} r={12} c="fg-frame" />
      <Box x={24} y={12} w={432} h={276} r={12} c="fg-card" />
      <Txt x={42} y={38} s={14} w={600}>{t('Подключить сервер')}</Txt>
      {ways.map(([label, on], i) => {
        const x = 42 + i * 136
        return (
          <g key={label}>
            <rect x={x} y={52} width={128} height={54} rx={9} className={on ? 'fg-card-sel' : 'fg-inset'} />
            <Txt x={x + 12} y={74} s={11} w={600}>{label}</Txt>
            {on ? <Pill x={x + 12} y={82} w={82} h={16} label={t('рекомендуем')} tone="ok" /> : <Bar x={x + 12} y={86} w={80} h={5} />}
          </g>
        )
      })}
      <rect x={42} y={120} width={236} height={24} rx={12} className="fg-ghost" />
      <rect x={44} y={122} width={116} height={20} rx={10} className="fg-seg-on" />
      <Txt x={102} y={136} s={9.5} w={600} anchor="middle">{t('Проверенный')}</Txt>
      <Txt x={219} y={136} s={9.5} c="fg-muted" anchor="middle">{t('Быстрый')}</Txt>
      <Box x={42} y={156} w={396} h={52} r={8} c="fg-code" />
      <Txt x={54} y={176} s={9} mono c="fg-muted">$ sha256sum -c kaskan-install.sh.sha256</Txt>
      <Txt x={54} y={194} s={9} mono>$ sudo sh kaskan-install.sh --token ••••••</Txt>
      <Btn x={360} y={168} w={70} h={22} label={t('Копировать')} />
      <circle cx={52} cy={238} r={8} className="fg-spin" />
      <path d="M52 230a8 8 0 018 8" className="fg-spin-arc" />
      <Txt x={68} y={242} s={11}>{t('Ждем агента')}…</Txt>
      <Bar x={68} y={252} w={180} h={5} />
    </>
  )
}

/** Обзор: кольцо оценки, вердикт, действия, плитки. */
function Overview({ t }: { t: T }) {
  const r = 38
  const len = 2 * Math.PI * r
  const tiles: [string, string, Tone][] = [
    ['7', t('Объекты'), 'info'], ['3', t('Срочно'), 'crit'], ['12', t('Критичные и высокие'), 'high'],
    ['1', t('Просрочено'), 'med'], ['72', t('Защищенность'), 'ok'], ['45', 'CVE', 'info'],
  ]
  const tw = (448 - 5 * 8) / 6
  return (
    <>
      <Box x={0} y={0} w={480} h={260} r={12} c="fg-frame" />
      <Box x={16} y={16} w={448} h={130} r={12} c="fg-card" />
      <circle cx={80} cy={81} r={r} className="fg-ring-bg" />
      <circle cx={80} cy={81} r={r} className="fg-ring" strokeDasharray={`${len * 0.72} ${len}`} transform="rotate(-90 80 81)" />
      <Txt x={80} y={84} s={22} w={700} anchor="middle">72</Txt>
      <Txt x={80} y={100} s={10} w={600} anchor="middle" c="fg-med">C</Txt>
      <Pill x={140} y={32} w={110} label={t('Нужно внимание')} tone="high" />
      <Bar x={140} y={62} w={230} h={10} />
      <Bar x={140} y={82} w={180} h={6} />
      <Btn x={140} y={106} w={112} label={t('Открыть задачи')} primary />
      <Btn x={258} y={106} w={60} label={t('Отчет')} />
      {tiles.map(([v, label, tone], i) => {
        const x = 16 + i * (tw + 8)
        return (
          <g key={label}>
            <Box x={x} y={160} w={tw} h={84} r={9} />
            <rect x={x + 8} y={170} width={18} height={18} rx={5} className={`fg-soft-${tone}`} />
            <circle cx={x + 17} cy={179} r={3} className={`fg-${tone}`} />
            <Txt x={x + 8} y={214} s={17} w={700}>{v}</Txt>
            <Bar x={x + 8} y={226} w={tw - 22} h={5} />
          </g>
        )
      })}
    </>
  )
}

type Art = { view: [number, number]; draw: (t: T) => ReactNode; marks: [number, number][] }

const ART: Record<string, Art> = {
  'asset-card': { view: [480, 300], draw: (t) => <AssetCard t={t} />, marks: [[12, 12], [216, 16], [12, 64], [352, 136], [284, 158]] },
  exposure: { view: [480, 300], draw: (t) => <Exposure t={t} />, marks: [[14, 46], [14, 80], [306, 80], [350, 12]] },
  tasks: { view: [480, 300], draw: (t) => <Tasks t={t} />, marks: [[14, 14], [14, 50], [240, 136], [14, 250]] },
  show: { view: [480, 300], draw: (t) => <Show t={t} />, marks: [[54, 54], [186, 84], [428, 80], [56, 226]] },
  connect: { view: [480, 300], draw: (t) => <Connect t={t} />, marks: [[38, 50], [38, 120], [38, 156], [38, 238]] },
  overview: { view: [480, 260], draw: (t) => <Overview t={t} />, marks: [[38, 40], [264, 41], [330, 118], [14, 158]] },
}


/** Схема экрана с маркерами и подписи к ним. Наведение на номер или подпись подсвечивает пару. */
export function Figure({ name, items }: { name: string; items: Inline[][] }) {
  const { t } = useI18n()
  const [active, setActive] = useState<number | null>(null)
  const art = ART[name]
  if (!art) return null
  const marks = art.marks.slice(0, Math.max(items.length, 0) || art.marks.length)
  return (
    <figure className="help-figure">
      <div className="help-figure-art">
        <svg viewBox={`0 0 ${art.view[0]} ${art.view[1]}`} aria-hidden="true" focusable="false">
          {art.draw(t)}
          {marks.map(([x, y], i) => <Mark key={i} n={i + 1} x={x} y={y} active={active === i + 1} onHover={setActive} />)}
        </svg>
      </div>
      {items.length > 0 && (
        <figcaption>
          <ol className="help-figure-legend">
            {items.map((it, i) => (
              <li key={i} className={active === i + 1 ? 'help-legend-active' : undefined}
                onMouseEnter={() => setActive(i + 1)} onMouseLeave={() => setActive(null)}>
                <span className="help-legend-n" aria-hidden="true">{i + 1}</span>
                <span><Inlines items={it} /></span>
              </li>
            ))}
          </ol>
        </figcaption>
      )}
    </figure>
  )
}
