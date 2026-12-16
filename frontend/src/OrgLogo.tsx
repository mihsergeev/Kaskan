import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react'
import { brandingLogoUrl, getBranding, type Branding } from './api'
import { logoView, type LogoMode, type LogoSource, type LogoView } from './logoAdapt'
import { BrandLogo } from './Logo'

// Логотип организации вместо штатного Kaskan.
//
// Чужая картинка не должна выглядеть наклейкой. Типовые беды:
//   1) JPEG/PNG с белым фоном на темной теме - белый прямоугольник;
//   2) темный логотип на прозрачном фоне - на темной теме почти не виден;
//   3) любые пропорции, от узкой полоски до квадрата.
// Первую решает подложка (светлая карточка со скруглением), вторую - перекраска под тему
// (logoAdapt.ts), третью - жесткая высота и object-fit: contain с ограниченной шириной.

// undefined - еще не знаем (первый заход, ответа нет), null - запрос не удался
type BrandingState = Branding | null | undefined
type Ctx = { branding: BrandingState; apply: (next: Branding) => void }

const BrandingContext = createContext<Ctx>({ branding: null, apply: () => {} })

// Последний ответ /api/branding: со следующего захода логотип рисуется сразу, без мигания
// штатного перед своим. Нет localStorage - просто ждем ответа с пустым местом.
const CACHE_KEY = 'kaskan_branding'

function cached(): BrandingState {
  try {
    const raw = localStorage.getItem(CACHE_KEY)
    const v = raw ? (JSON.parse(raw) as Branding) : undefined
    return v && typeof v === 'object' && typeof v.version === 'number' ? v : undefined
  } catch {
    return undefined
  }
}

export function BrandingProvider({ children }: { children: ReactNode }) {
  const [branding, setBranding] = useState<BrandingState>(cached)
  const apply = useCallback((next: Branding) => {
    setBranding(next)
    try {
      localStorage.setItem(CACHE_KEY, JSON.stringify(next))
    } catch {
      // без кэша оформление появится после ответа сервера
    }
  }, [])
  useEffect(() => {
    let alive = true
    getBranding()
      .then((b) => alive && apply(b))
      // не ответил - оставляем кэш; кэша нет - штатный логотип
      .catch(() => alive && setBranding((cur) => (cur === undefined ? null : cur)))
    return () => {
      alive = false
    }
  }, [apply])
  return <BrandingContext.Provider value={{ branding, apply }}>{children}</BrandingContext.Provider>
}

export function useBranding(): Ctx {
  return useContext(BrandingContext)
}

/** Как показать логотип на обеих темах; null - еще считается. */
export function useLogoViews(
  main: LogoSource | null,
  dark: LogoSource | null,
  mode: LogoMode,
): { dark: LogoView | null; light: LogoView | null } {
  const [views, setViews] = useState<{ key: string; dark: LogoView; light: LogoView } | null>(null)
  const key = main ? `${mode}|${main.url}|${dark?.url ?? ''}` : ''
  useEffect(() => {
    if (!main) return
    let alive = true
    Promise.all([logoView(dark ?? main, 'dark', mode), logoView(main, 'light', mode)])
      .then(([d, l]) => alive && setViews({ key, dark: d, light: l }))
      .catch(() => undefined)
    return () => {
      alive = false
    }
    // источники меняются вместе с ключом, сами объекты пересоздаются на каждой отрисовке
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key])
  return views && views.key === key ? views : { dark: null, light: null }
}

type Where = 'header' | 'login'

/** Логотип панели: свой, если загружен, иначе штатный Kaskan. */
export function OrgLogo({ where }: { where: Where }) {
  const { branding } = useBranding()
  // Файл мог пропасть или не открыться: битая картинка хуже честного логотипа Kaskan
  const [brokenAt, setBrokenAt] = useState<number | null>(null)
  const has = !!branding?.logo && brokenAt !== branding.version
  const main = has && branding ? { url: brandingLogoUrl(branding.version) } : null
  const dark = has && branding?.dark_logo ? { url: brandingLogoUrl(branding.version, true) } : null
  const views = useLogoViews(main, dark, branding?.plate ?? 'auto')

  // Пока не знаем, свой ли логотип, место пустое: штатный Kaskan на секунду перед своим
  // выглядел бы как чужая панель
  if (branding === undefined) return <span className={`org-logo org-${where} org-pending`} aria-hidden />
  if (!has || !branding) return where === 'header' ? <BrandLogo compactOnMobile /> : <BrandLogo />
  const alt = branding.title || branding.company_name || 'logo'
  // Две версии, тему выбирает CSS: переключение темы не ждет перерисовки. Пока перекраска
  // считается, картинка скрыта: темная надпись на темной шапке хуже, чем появиться чуть позже
  const variants = [
    { cls: 'org-when-dark', view: views.dark, fallback: (dark ?? main)?.url ?? '' },
    { cls: 'org-when-light', view: views.light, fallback: main?.url ?? '' },
  ]
  return (
    <>
      {variants.map((v) => (
        <span key={v.cls} className={`org-logo org-${where} ${v.cls}${v.view?.plate ? ' org-plate' : ''}`}>
          <img src={v.view?.src ?? v.fallback} alt={alt} className={v.view ? undefined : 'org-pending'}
            onError={() => setBrokenAt(branding.version)} />
        </span>
      ))}
      {where === 'login' && branding.title && <span className="org-title">{branding.title}</span>}
    </>
  )
}
