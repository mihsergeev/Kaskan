import { useEffect, useState, type FormEvent } from 'react'
import { brandingLogoUrl, deleteBranding, getBranding, putBranding, putCompanyName, type Branding } from '../../api'
import { errorText } from '../../errors'
import { useI18n } from '../../i18n'
import type { LogoSource } from '../../logoAdapt'
import { useBranding, useLogoViews } from '../../OrgLogo'

const MAX_KB = 512
const ACCEPT = 'image/png,image/jpeg,image/gif,image/webp,image/svg+xml'

type Picked = { url: string; svg: string | null }

/** Оформление: название организации во вкладке и свой логотип. Только админ. */
export function BrandingTab() {
  const { t } = useI18n()
  const { branding, apply } = useBranding()
  const [error, setError] = useState<string | null>(null)

  // свежее состояние с сервера: кэш браузера мог отстать, если оформление менял другой админ
  useEffect(() => {
    getBranding().then(apply).catch((err) => setError(errorText(err, t)))
  }, [apply, t])

  if (!branding) {
    return <div className="card">{error ? <p role="alert" className="form-error">{error}</p> : <p className="muted">{t('Загрузка…')}</p>}</div>
  }
  return (
    <>
      <CompanyCard branding={branding} onSaved={apply} />
      <LogoCard branding={branding} onSaved={apply} />
    </>
  )
}

function CompanyCard({ branding, onSaved }: { branding: Branding; onSaved: (b: Branding) => void }) {
  const { t } = useI18n()
  const [draft, setDraft] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)
  const name = draft ?? branding.company_name
  const tab = name.trim() ? `${name.trim()} · Kaskan` : 'Kaskan'

  async function save(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    setSaved(false)
    try {
      onSaved(await putCompanyName(name.trim()))
      setDraft(null)
      setSaved(true)
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form className="card org-card" onSubmit={save}>
      <h3>{t('Название организации')}</h3>
      <p className="small muted">
        {t('Показывается в заголовке вкладки браузера, в том числе на экране входа. Пустое поле - просто «Kaskan».')}
      </p>
      <label>
        {t('Название')}
        <input value={name} maxLength={64} placeholder="ACME" disabled={busy}
          onChange={(e) => { setDraft(e.target.value); setSaved(false); setError(null) }} />
      </label>
      <p className="small muted">{t('Вкладка: {tab}', { tab })}</p>
      {error && <p className="form-error" role="alert">{error}</p>}
      <div className="actions">
        {saved && <span className="muted small" role="status">{t('Название сохранено')}</span>}
        <button type="submit" disabled={busy || draft === null || draft.trim() === branding.company_name}>
          {busy ? t('Сохранение…') : t('Сохранить')}
        </button>
      </div>
    </form>
  )
}

function LogoCard({ branding, onSaved }: { branding: Branding; onSaved: (b: Branding) => void }) {
  const { t } = useI18n()
  // новый файл (data URL) и его текст, если это SVG; null - файл не меняется
  const [main, setMain] = useState<Picked | null>(null)
  const [dark, setDark] = useState<Picked | null>(null)
  const [darkRemove, setDarkRemove] = useState(false)
  const [plate, setPlate] = useState<Branding['plate'] | null>(null)
  const [title, setTitle] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [note, setNote] = useState<string | null>(null)

  const mode = plate ?? branding.plate
  const caption = title ?? branding.title
  const storedDark = branding.dark_logo && !darkRemove
  const hasDark = !!dark || storedDark
  const mainSrc: LogoSource | null = main ?? (branding.logo ? { url: brandingLogoUrl(branding.version) } : null)
  const darkSrc: LogoSource | null = dark ?? (storedDark ? { url: brandingLogoUrl(branding.version, true) } : null)
  const views = useLogoViews(mainSrc, darkSrc, mode)
  const dirty = !!main || !!dark || darkRemove || (plate !== null && plate !== branding.plate)
    || (title !== null && title.trim() !== branding.title)

  async function read(file: File | undefined): Promise<Picked | null> {
    setError(null)
    setNote(null)
    if (!file) return null
    if (file.size > MAX_KB * 1024) {
      setError(t('Файл больше {n} КБ, уменьшите логотип', { n: MAX_KB }))
      return null
    }
    const url = await new Promise<string>((resolve, reject) => {
      const fr = new FileReader()
      fr.onload = () => resolve(String(fr.result))
      fr.onerror = () => reject(fr.error)
      fr.readAsDataURL(file)
    }).catch(() => '')
    if (!url) {
      setError(t('Не удалось прочитать файл'))
      return null
    }
    // текст SVG нужен для перекраски по цветам; у растровой картинки его нет
    const svg = file.type === 'image/svg+xml' || /\.svg$/i.test(file.name) ? await file.text().catch(() => null) : null
    return { url, svg }
  }

  function reset() {
    setMain(null)
    setDark(null)
    setDarkRemove(false)
    setPlate(null)
    setTitle(null)
  }

  async function run(action: () => Promise<Branding>, done: string) {
    setBusy(true)
    setError(null)
    setNote(null)
    try {
      onSaved(await action())
      reset()
      setNote(done)
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  const save = () => run(() => putBranding({
    data: main?.url,
    dark: dark?.url,
    dark_remove: darkRemove && !dark,
    plate: mode,
    title: caption.trim(),
  }), t('Логотип сохранен'))

  const remove = () => {
    if (!confirm(t('Удалить логотип организации? В шапке и на экране входа снова будет логотип Kaskan.'))) return
    void run(() => deleteBranding(), t('Логотип удален'))
  }

  const resetAll = () => {
    if (!confirm(t('Вернуть стандартное оформление? Логотип, подпись и название организации будут удалены.'))) return
    void run(() => deleteBranding(true), t('Оформление сброшено'))
  }

  const previews = [
    { theme: 'dark' as const, view: views.dark, fallback: (darkSrc ?? mainSrc)?.url ?? '', label: t('Темная тема') },
    { theme: 'light' as const, view: views.light, fallback: mainSrc?.url ?? '', label: t('Светлая тема') },
  ]

  const hints: string[] = []
  if (views.dark && views.light) {
    const d = views.dark
    if (hasDark) hints.push(t('На темной теме - отдельный вариант логотипа.'))
    else if (d.adapted) hints.push(t('На темной теме цвета логотипа подстроены под тему.'))
    else if (d.plate) hints.push(t('На темной теме логотип на подложке: у картинки свой фон или ее нельзя перекрасить.'))
    else hints.push(t('На темной теме логотип показан как есть.'))
    const l = views.light
    if (l.adapted) hints.push(t('На светлой теме цвета логотипа подстроены под тему.'))
    else if (l.plate) hints.push(t('На светлой теме логотип на подложке: у картинки свой фон.'))
    else hints.push(t('На светлой теме логотип показан как есть.'))
  }

  return (
    <div className="card org-card">
      <h3>{t('Логотип')}</h3>
      <p className="small muted">
        {t('Заменяет логотип Kaskan в шапке, на экране входа и в HTML-отчетах. PNG, SVG, WebP, JPEG или GIF до {n} КБ. SVG без скриптов и внешних ссылок.', { n: MAX_KB })}
      </p>
      <label>
        {t('Файл логотипа')}
        <input type="file" accept={ACCEPT} disabled={busy}
          onChange={async (e) => { const got = await read(e.target.files?.[0]); e.target.value = ''; if (got) setMain(got) }} />
      </label>

      {mainSrc && (
        <>
          <div className="org-preview-row">
            {previews.map((pv) => (
              <div key={pv.theme} className={`org-preview org-preview-${pv.theme}`}>
                <span className="org-preview-label">{pv.label}</span>
                <span className={`org-logo org-preview-logo${pv.view?.plate ? ' org-plate' : ''}`}>
                  <img src={pv.view?.src ?? pv.fallback} alt="" className={pv.view ? undefined : 'org-pending'} />
                </span>
              </div>
            ))}
          </div>
          {hints.map((h) => <p key={h} className="small muted org-hint">{h}</p>)}

          <label>
            {t('Вариант для темной темы (необязательно)')}
            <input type="file" accept={ACCEPT} disabled={busy}
              onChange={async (e) => {
                const got = await read(e.target.files?.[0])
                e.target.value = ''
                if (got) {
                  setDark(got)
                  setDarkRemove(false)
                }
              }} />
            <span className="small muted">
              {t('Нужен, только если у логотипа есть своя версия для темного фона: цвета основного панель подстраивает под тему сама.')}
            </span>
          </label>
          {hasDark && (
            <div>
              <button type="button" className="ghost small-btn" disabled={busy}
                onClick={() => { setDark(null); setDarkRemove(true) }}>
                {t('Убрать вариант для темной темы')}
              </button>
            </div>
          )}
        </>
      )}

      <div className="org-fields">
        <label>
          {t('Подложка')}
          <select value={mode} disabled={busy} onChange={(e) => setPlate(e.target.value as Branding['plate'])}>
            <option value="auto">{t('Авто: подстроить цвета под тему')}</option>
            <option value="always">{t('Всегда на светлой подложке')}</option>
            <option value="never">{t('Как есть')}</option>
          </select>
        </label>
        <label>
          {t('Подпись под логотипом на экране входа')}
          <input value={caption} maxLength={64} disabled={busy} placeholder={t('Необязательно')}
            onChange={(e) => setTitle(e.target.value)} />
        </label>
      </div>

      {error && <p className="form-error" role="alert">{error}</p>}
      <div className="actions">
        {note && <span className="muted small" role="status">{note}</span>}
        {(branding.logo || branding.company_name || branding.title) && (
          <button type="button" className="ghost" disabled={busy} onClick={resetAll}
            title={t('Вернуть стандартное оформление: логотип, подпись и название организации')}>
            {t('Сбросить')}
          </button>
        )}
        {branding.logo && (
          <button type="button" className="ghost danger" disabled={busy} onClick={remove}>
            {t('Удалить логотип')}
          </button>
        )}
        {dirty && (
          <button type="button" className="ghost" disabled={busy} onClick={reset}>{t('Отменить')}</button>
        )}
        <button type="button" disabled={busy || !dirty || !mainSrc} onClick={() => void save()}>
          {busy ? t('Сохранение…') : t('Сохранить логотип')}
        </button>
      </div>
    </div>
  )
}
