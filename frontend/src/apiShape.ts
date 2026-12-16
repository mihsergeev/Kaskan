// Ответы API для карточки объекта приводятся к ожидаемой форме на входе: списки, которых нет в
// ответе (бэкенд другой сборки, поле добавили позже, старая запись), становятся пустыми. Вкладка,
// открытая до выката, ходит в новый API - без этого один отсутствующий список ронял всю карточку
// на .map. Это вторая линия защиты: первая - плашка «Панель обновилась» (buildWatch.tsx).
// Чистые функции без браузера: их проверяет npm test (scripts/api-shape.test.mjs).
import type {
  Asset, AssetExposure, AssetFixTask, AssetHardening, AssetTask, AssetTasks, Selfcheck, TaskPlace, Updates,
} from './api'

/** Список или пустой список вместо undefined, null и чего угодно другого. */
export function list<T>(x: readonly T[] | null | undefined): T[] {
  return Array.isArray(x) ? (x as T[]) : []
}

/** Значение из справочника по коду из API; неизвестный код - запасное значение, а не undefined. */
export function lookup<K extends string, V>(table: Record<K, V>, key: string | null | undefined, fallback: V): V {
  return key != null && Object.hasOwn(table, key) ? table[key as K] : fallback
}

export function shapeAsset(a: Asset): Asset {
  return {
    ...a,
    tags: list(a.tags),
    findings: a.findings ?? {},
    packages: a.packages ?? {},
    facts: a.facts ? {
      ...a.facts, collector: list(a.facts.collector), web: list(a.facts.web), runs_on: list(a.facts.runs_on),
      sites: list(a.facts.sites),
      // null - «нет данных», а не пустой список
      sec_headers: Array.isArray(a.facts.sec_headers) ? a.facts.sec_headers : null,
      open_ports: Array.isArray(a.facts.open_ports) ? a.facts.open_ports : null,
    } : a.facts,
  }
}

export function shapeExposure(e: AssetExposure): AssetExposure {
  return {
    ...e,
    egress: list(e.egress),
    ports: list(e.ports).map((p) => ({
      ...p, rules: list(p.rules), allow: list(p.allow), ifaces: list(p.ifaces), reach: p.reach ?? '',
      firewall: p.firewall ?? '', scan_note: p.scan_note ?? '', allow_more: p.allow_more ?? 0,
      probe: p.probe ?? '', probe_node: p.probe_node ?? '', probe_at: p.probe_at ?? null, probe_ms: p.probe_ms ?? null,
      probe_allowed: p.probe_allowed ?? false, probe_note: p.probe_note ?? '', probes: list(p.probes),
      version_hidden: p.version_hidden ?? false, cdn: p.cdn ?? '', nat_open: p.nat_open ?? false,
    })),
    nodes: e.nodes ?? 0,
    place: e.place ?? '',
    addresses: list(e.addresses),
    nat_ip: e.nat_ip ?? '',
    scan_foreign: e.scan_foreign ?? false,
    os: e.os ?? '',
    probe_at: e.probe_at ?? null,
    scan: e.scan ? { ...e.scan, services: list(e.scan.services), more: e.scan.more ?? 0 } : null,
  }
}

export function shapeTasks(x: AssetTasks): AssetTasks {
  const tasks = list(x.tasks).map((t) => ({
    ...t,
    where: list(t.where),
    finding_ids: list(t.finding_ids),
    items: list(t.items).map((i) => ({ ...i, cves: list(i.cves), where: list(i.where) })),
    place: t.place ? shapePlace(t.place) : null,
    evidence: list(t.evidence).map((v) => ({ ...v, cves: list(v.cves), items: list(v.items) })),
  }))
  return {
    ...x,
    tasks,
    fix_tasks: Array.isArray(x.fix_tasks)
      ? x.fix_tasks.map((f) => ({ ...f, items: list(f.items), groups: list(f.groups) }))
      : groupsAsTasks(tasks),
  }
}

/** Ответ без задач к исправлению (бэкенд до 0.11.0): каждая группа - своя задача, как раньше. */
export function groupsAsTasks(tasks: AssetTask[]): AssetFixTask[] {
  let n = 0
  return tasks.map((t) => {
    const counted = t.level <= 1
    if (counted) n += 1
    const kind = t.kind === 'rule' || t.kind === 'mitigate' || t.kind === 'oldkernel' ? t.kind
      : t.kind === 'image' ? 'images' : t.kind === 'lang' ? 'app' : 'os'
    const section = kind === 'rule' ? 'settings' : kind === 'mitigate' ? 'nofix' : kind === 'oldkernel' ? 'cleanup' : 'updates'
    return {
      number: counted ? n : null, key: t.key, kind, section, category: t.category, level: t.level, counted,
      title: t.title, fix: '', code: '', items: [], kernel: t.kernel, groups: [t.key], count: t.count, cves: t.cves,
    }
  })
}

function shapePlace(p: TaskPlace): TaskPlace {
  return { ...p, parts: list(p.parts), paths: list(p.paths), os_packages: list(p.os_packages),
    containers: list(p.containers), compose: list(p.compose) }
}

export function shapeHardening(h: AssetHardening | null): AssetHardening | null {
  if (!h) return h
  return { ...h, categories: list(h.categories), checks: list(h.checks), history: list(h.history), counts: h.counts ?? {} }
}

export function shapeUpdates(u: Updates): Updates {
  return {
    ...u,
    commands: u.commands ?? {},
    items: list(u.items).map((i) => ({
      ...i, binaries: list(i.binaries), locations: list(i.locations), old_kernels: list(i.old_kernels),
      where: list(i.where).map((w) => ({ ...w, os_packages: list(w.os_packages), containers: list(w.containers),
        compose: list(w.compose) })),
    })),
  }
}

export function shapeSelfcheck(s: Selfcheck): Selfcheck {
  return { ...s, components: list(s.components).map((c) => ({ ...c, services: list(c.services) })) }
}
