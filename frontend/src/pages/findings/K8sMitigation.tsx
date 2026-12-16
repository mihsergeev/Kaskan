import type { K8sMitigation } from '../../api'
import { useI18n } from '../../i18n'

// Смягчение настройкой для CVE Kubernetes без исправления кода (backend/app/k8s_mitigation.py).
// Справка: находку не закрывает, статус меняет человек. Gate работает в своем компоненте
// (GitRepoVolumeDriver - kubelet, OrderedNamespaceDeletion - kube-apiserver и kube-controller-manager):
// версия другого компонента (kubelet рабочего узла) о нем ничего не говорит.

type T = (s: string, v?: Record<string, string | number>) => string

function what(m: K8sMitigation, t: T): string {
  if (m.gate === 'GitRepoVolumeDriver') return t('том gitRepo не подключается: kubelet отказывается его монтировать')
  if (m.gate === 'OrderedNamespaceDeletion') return t('при удалении namespace сначала удаляются поды, потом сетевые политики')
  return ''
}

const list = (xs: string[] | undefined) => (xs ?? []).join(', ')

function verdictText(m: K8sMitigation, t: T): string {
  const v = { gate: m.gate, state: m.protective ? t('включен') : t('выключен'), version: m.version,
    since: m.locked_since.replace(/\.0$/, ''), dflt: m.default_since.replace(/\.0$/, ''),
    where: list(m.gate_components), found: list(m.components) }
  if (m.verdict === 'other_component') return t('{version} найдена в {found}, а gate {gate} работает в {where}: по этой копии его положение не определить', v)
  if (m.verdict === 'locked') return t('в {version} gate {gate} {state} и закреплен (LockToDefault с {since}): флагом его не переключить', v)
  if (m.verdict === 'default') return t('в {version} gate {gate} {state} по умолчанию (с {dflt}), но флаг --feature-gates может это изменить: проверьте флаги {where}', v)
  if (m.verdict === 'before') return t('в {version} gate {gate} по умолчанию не дает защиты: она появляется с {dflt}', v)
  if (m.verdict === 'dirty') return t('{version} собран из измененных исходников: вывод о gate {gate} для чистого тега не переносится', v)
  return t('версию {version} разобрать не удалось: положение gate {gate} неизвестно', v)
}

function advice(m: K8sMitigation, t: T): string {
  const where = list(m.gate_components)
  if (m.verdict === 'other_component') return t('проверьте версию и флаги {where} этого кластера: у управляемого кластера control plane бывает другой версии', { where })
  if (m.verdict === 'locked' && m.applies === true) return t('это защита настройкой, а не исправление: если она устраивает, примите риск с причиной')
  if (m.verdict === 'locked') return t('компонент по пути не определить: защита есть, только если это {where} той же версии, проверьте до решения', { where })
  return m.needs_review
    ? t('без проверки флагов и сборки находка остается на разборе')
    : t('без проверки флагов и сборки находка остается открытой')
}

export function K8sMitigationView({ m }: { m: K8sMitigation }) {
  const { t } = useI18n()
  const ok = m.verdict === 'locked' && m.applies === true
  return (
    <section className="fm-ubuntu" aria-label={t('Смягчение настройкой')}>
      <p className="fm-ubuntu-head">{t('Смягчение настройкой')} · <span className="muted small">{t('исправления кода нет, защищает feature gate: находка остается видимой')}</span></p>
      <ul className="fm-ubuntu-copies">
        <li className={ok ? 'ok' : 'bad'}>
          <div>{verdictText(m, t)}</div>
          {what(m, t) && <div className="small muted">{t('защита: {what}', { what: what(m, t) })}</div>}
          {!!m.gate_components?.length && <div className="small muted">{t('gate работает в: {where}', { where: list(m.gate_components) })}</div>}
          {!!m.paths?.length && <div className="small muted">{t('версия найдена: {paths}', { paths: m.paths.join(', ') })}</div>}
          <div className="small muted">{advice(m, t)}</div>
        </li>
      </ul>
    </section>
  )
}
