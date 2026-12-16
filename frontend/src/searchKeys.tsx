// Кнопка поиска в шапке: значок и подсказка клавиш. Отдельно от окна поиска, которое грузится
// своим чанком при первом открытии.

export const isMac = () => /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent)

export function SearchIcon() {
  return (
    <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"
      strokeLinecap="round" aria-hidden="true" focusable="false">
      <circle cx="10.5" cy="10.5" r="6.5" />
      <path d="M15.5 15.5 20.5 20.5" />
    </svg>
  )
}
