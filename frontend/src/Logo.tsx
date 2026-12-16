import onDark from './assets/kaskan-wordmark-on-dark.svg'
import onLight from './assets/kaskan-wordmark-on-light.svg'
import compactDark from './assets/kaskan-k-on-dark.svg'
import compactLight from './assets/kaskan-k-on-light.svg'

export function BrandLogo({ compactOnMobile = false }: { compactOnMobile?: boolean }) {
  const wordmark = (
    <>
      <img className="brand-img when-dark" src={onDark} alt="Kaskan" width={557} height={114} />
      <img className="brand-img when-light" src={onLight} alt="Kaskan" width={557} height={114} />
    </>
  )
  if (!compactOnMobile) return wordmark
  return (
    <>
      <span className="brand-full">{wordmark}</span>
      <span className="brand-compact">
        <img className="brand-img when-dark" src={compactDark} alt="Kaskan" width={128} height={128} />
        <img className="brand-img when-light" src={compactLight} alt="Kaskan" width={128} height={128} />
      </span>
    </>
  )
}
