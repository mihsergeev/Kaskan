// Ширина страницы - личная настройка в браузере, как тема и язык.
// Сама ширина задается CSS-переменной --page-max по атрибуту data-width на <html>,
// компоненты не перерисовываются. По умолчанию узкая (прежние 1480px).

export type PageWidth = 'narrow' | 'medium' | 'wide'

const WIDTH_KEY = 'kaskan_width'

export function savedPageWidth(): PageWidth {
  try {
    const v = localStorage.getItem(WIDTH_KEY)
    if (v === 'medium' || v === 'wide') return v
  } catch {
    // хранилище недоступно - узкая
  }
  return 'narrow'
}

export function applyPageWidth(v: PageWidth) {
  if (v === 'narrow') document.documentElement.removeAttribute('data-width')
  else document.documentElement.setAttribute('data-width', v)
}

export function savePageWidth(v: PageWidth) {
  applyPageWidth(v)
  try {
    localStorage.setItem(WIDTH_KEY, v)
  } catch {
    // не запомнится
  }
}
