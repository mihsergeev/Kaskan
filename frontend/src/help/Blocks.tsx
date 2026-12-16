// Вывод разобранной справки через React: никакого innerHTML, текст из файла всегда текст.
import { Fragment, type ReactNode } from 'react'
import { SeverityMark } from '../glyphs'
import { useI18n } from '../i18n'
import { Icon, IconChip, type IconName } from '../icons'
import { Figure } from './figures'
import type { Block, CalloutTone, Inline } from './markdown'

const ICON_OK = (name: string): name is IconName => /^[A-Za-z]{2,24}$/.test(name)

export function Inlines({ items }: { items: Inline[] }) {
  return items.map((it, i): ReactNode => {
    switch (it.kind) {
      case 'strong': return <strong key={i}>{it.text}</strong>
      case 'code': return <code key={i}>{it.text}</code>
      case 'kbd': return <kbd key={i} className="help-kbd">{it.text}</kbd>
      case 'badge': return <span key={i} className={`help-badge help-badge-${it.tone}`}>{it.text}</span>
      case 'sev': return <SeverityMark key={i} level={it.level} decorative className="help-sev" />
      case 'icon': return ICON_OK(it.name) ? <Icon key={i} name={it.name} size={16} className="help-inline-icon" /> : null
      case 'link':
        return it.external
          ? <a key={i} href={it.href} target="_blank" rel="noopener noreferrer">{it.text}</a>
          : <a key={i} href={it.href}>{it.text}</a>
      default: return <Fragment key={i}>{it.text}</Fragment>
    }
  })
}

const CALLOUT: Record<CalloutTone, { icon: IconName; label: string }> = {
  note: { icon: 'info', label: 'Заметка' },
  tip: { icon: 'lightbulb', label: 'Совет' },
  warn: { icon: 'alert', label: 'Важно' },
}

/** Карточка «что здесь есть»: {icon:...} в начале пункта становится цветной фишкой. */
function Card({ item }: { item: Inline[] }) {
  const [first, ...rest] = item
  const icon = first?.kind === 'icon' && ICON_OK(first.name) ? first.name : null
  const body = icon ? rest : item
  const strongAt = body.findIndex((x) => x.kind === 'strong')
  const title = strongAt >= 0 ? body[strongAt] : null
  const after = strongAt >= 0 ? body.slice(strongAt + 1) : body
  // " - текст" после названия: тире убираем, это подпись
  const text = after.map((x, i) => (i === 0 && x.kind === 'text' ? { ...x, text: x.text.replace(/^\s*-\s*/, '') } : x))
  return (
    <li className="help-card">
      {icon && <IconChip name={icon} tone="info" size="sm" />}
      <span className="help-card-text">
        {title && <strong>{title.kind === 'strong' ? title.text : ''}</strong>}
        <span className="help-card-note"><Inlines items={text} /></span>
      </span>
    </li>
  )
}

export function Cards({ items }: { items: Inline[][] }) {
  if (!items.length) return null
  return <ul className="help-cards">{items.map((it, i) => <Card key={i} item={it} />)}</ul>
}

function Table({ b }: { b: Extract<Block, { kind: 'table' }> }) {
  return (
    <div className="help-table">
      <table className="data">
        <thead><tr>{b.head.map((c, j) => <th key={j} scope="col"><Inlines items={c} /></th>)}</tr></thead>
        <tbody>
          {b.rows.map((r, j) => (
            <tr key={j}>{r.map((c, k) => (k === 0
              ? <th key={k} scope="row"><Inlines items={c} /></th>
              : <td key={k}><Inlines items={c} /></td>))}</tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function Blocks({ blocks, headingLevel = 2 }: { blocks: Block[]; headingLevel?: 2 | 3 }) {
  const { t } = useI18n()
  return blocks.map((b, i): ReactNode => {
    switch (b.kind) {
      case 'heading': {
        const H = headingLevel === 2 ? 'h2' : 'h3'
        return <H key={i} id={`help-${b.id}`} className="help-h"><Inlines items={b.inline} /></H>
      }
      case 'paragraph': return <p key={i}><Inlines items={b.inline} /></p>
      case 'table': return <Table key={i} b={b} />
      case 'list': {
        const L = b.ordered ? 'ol' : 'ul'
        return <L key={i} className={b.ordered ? 'help-steps' : undefined}>{b.items.map((it, j) => <li key={j}><Inlines items={it} /></li>)}</L>
      }
      case 'callout': {
        const look = CALLOUT[b.tone]
        return (
          <aside key={i} className={`help-callout help-callout-${b.tone}`}>
            <Icon name={look.icon} size={18} className="help-callout-icon" />
            <div className="help-callout-body">
              <span className="visually-hidden">{t(look.label)}: </span>
              <Blocks blocks={b.blocks} headingLevel={headingLevel} />
            </div>
          </aside>
        )
      }
      case 'details':
        return (
          <details key={i} className="help-details">
            <summary>
              <Icon name="chevronRight" size={16} className="help-details-arrow" />
              {b.summary.length ? <Inlines items={b.summary} /> : t('Подробнее')}
            </summary>
            <div className="help-details-body"><Blocks blocks={b.blocks} headingLevel={headingLevel} /></div>
          </details>
        )
      case 'cards': return <Cards key={i} items={b.items} />
      case 'figure': return <Figure key={i} name={b.name} items={b.items} />
      default: return null
    }
  })
}
