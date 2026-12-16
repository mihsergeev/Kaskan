"""Сборка агента и что с ней делать: последняя ли она, обновится ли агент сам.

Номер версии меняется только при релизе, а исправления выходят пересборками той же версии:
в подписанном манифесте другой SHA-256 и более поздняя дата `released`. Агент при опросе
сообщает SHA-256 своего бинарника, архитектуру и, если знает, дату выпуска (collector/update.go,
selfBuild); панель сравнивает это с манифестом, который раздает (app/collector/dist.py).

Только для показа. Панель не может приказать агенту обновиться: он ставит сборку сам, своим
таймером (на Windows - задачей планировщика от SYSTEM) и только с подписью ключа, вшитого в него.
Поэтому «обновить сейчас» - команда, которую человек выполняет на сервере.

Сборка (build):
- latest  - та же сборка, что раздает панель, или новее (версия выше, сборка выпущена позже);
- build   - та же версия, панель раздает другую сборку, выпущенную позже;
- version - панель раздает версию выше;
- unknown - версия та же, а сборку агент не сообщает (агент до этой возможности);
- ''      - не агент, не на связи или панель не раздает подписанные сборки.

Состояние (state) - что показать одной строкой, по важности:
- rolled_back - обновление не запустилось и откатилось, а сборка по-прежнему не последняя
  (по таймеру эту сборку агент больше не ставит, только руками);
- no_timer    - таймера самообновления нет (агент поставлен до него): сам не обновится никогда;
- disabled    - самообновление выключил владелец сервера;
- manual      - агент Windows без задачи самообновления (поставлен до нее, auto_update не сообщает):
  сборка устарела, ее ставит человек повторной командой установки (она поставит и задачу); на
  последней сборке - просто latest, без «переустановите». Агент Windows с задачей сообщает
  auto_update и показывается как на Linux;
- иначе - сборка (latest, build, version, unknown) или ''.
"""

from dataclasses import dataclass
from datetime import datetime

from app.collector import dist as dist_mod

OUTDATED = ("build", "version")


@dataclass(frozen=True)
class AgentBuild:
    build: str = ""
    state: str = ""
    # что раздает панель, если агент отстал: версия, первые 12 знаков SHA-256, дата выпуска
    available_version: str = ""
    available_build: str = ""
    available_released: str = ""

    @property
    def outdated(self) -> bool:
        return self.build in OUTDATED


def _released(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else None


def served(d: dist_mod.Dist, arch: str, build: str) -> tuple[str, int] | None:
    """Сборка панели для этой архитектуры. Архитектура не известна - та, что совпала по хэшу
    (иначе первая): у старых записей arch пустой."""
    if arch in d.artifacts:
        return d.artifacts[arch]
    for art in d.artifacts.values():
        if art[0] == build:
            return art
    return next(iter(d.artifacts.values()), None)


def released_for(d: dist_mod.Dist, arch: str, build: str) -> datetime | None:
    """Дата выпуска сборки агента по манифесту панели, если агент работает именно на ней."""
    if not d.ok or not build:
        return None
    art = served(d, arch, build)
    return _released(d.released) if art is not None and art[0] == build else None


def build_state(*, version: str, build: str, arch: str, released: datetime | None, d: dist_mod.Dist) -> str:
    if not version or not d.ok:
        return ""
    if dist_mod.version_less(version, d.version):
        return "version"
    if dist_mod.version_less(d.version, version):
        return "latest"
    if not build:
        return "unknown"
    art = served(d, arch, build)
    if art is None or art[0] == build:
        return "latest"
    served_at = _released(d.released)
    # панель раздает сборку не позже установленной: агент ее не поставит (анти-откат), и она не новее
    if released is not None and served_at is not None and served_at <= released:
        return "latest"
    return "build"


def evaluate(*, mode: str, status: str, version: str, build: str, arch: str, released: datetime | None,
             auto_update: bool | None, update_status: str, d: dist_mod.Dist, self_update: bool = True) -> AgentBuild:
    """Сборка и состояние агента сервера (mode=agent) на связи; у остальных - пусто."""
    if mode != "agent" or status != "active" or not version:
        return AgentBuild()
    b = build_state(version=version, build=build, arch=arch, released=released, d=d)
    if not self_update:
        # Windows без задачи самообновления: auto_update агент не сообщает
        state = "manual" if b in OUTDATED else b
    elif update_status == "rolled_back" and b != "latest":
        state = "rolled_back"
    elif auto_update is None:
        state = "no_timer"
    elif auto_update is False:
        state = "disabled"
    else:
        state = b
    if b not in OUTDATED:
        return AgentBuild(build=b, state=state)
    art = served(d, arch, build)
    return AgentBuild(build=b, state=state, available_version=d.version,
                      available_build=art[0][:12] if art else "", available_released=d.released)


def for_connection(conn, d: dist_mod.Dist) -> AgentBuild:
    """d - сборки платформы агента (dist_mod.agent_platform(conn.agent_arch)). Агент Windows обновляется сам,
    если сообщает auto_update (задача планировщика установлена); без него - «повторите команду установки»."""
    platform, arch = dist_mod.agent_platform(conn.agent_arch)
    self_update = platform == dist_mod.LINUX or conn.agent_auto_update is not None
    return evaluate(mode=conn.mode, status=conn.status, version=conn.agent_version, build=conn.agent_build,
                    arch=arch, released=conn.agent_released, auto_update=conn.agent_auto_update,
                    update_status=conn.agent_update_status, d=d, self_update=self_update)
