"""체크리스트(YAML) 로더.

checks 원소는 플러그인 이름 문자열 또는 `{name|check, params, interval, timeout}` 매핑이다.
- interval: 초 단위 주기(없으면 1회성).
- timeout: 플러그인 1회 실행 시간 상한(초, 정수 5 이상, 기본 120 = models.DEFAULT_CHECK_TIMEOUT). 엔진이 초과 시 error 결과로
  대체하고 실행 슬롯을 해제한다. 상한(3600)은 저작 시 scripts/validate_checklist.py 가 검사한다.

항목의 manual_list: true 는 도구가 확정할 수 없으므로 취약이나 오류가 아닌 동안 결과가 아니라 수동 점검표에 두라는 표시이다 (findings.lane). 의심 근거가 나와도
옮기지 않고 점검표에 그 수를 적는다. 없으면 모두 결과에 둔다.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .models import CheckItem, CheckSpec

try:  # timeout 필드·정규화 함수는 models 쪽에서 정의한다 (병렬 개발 중 없으면 로더가 같은 규칙으로 대체)
    from .models import MIN_CHECK_TIMEOUT, parse_check_timeout
except ImportError:  # pragma: no cover - models 가 timeout 을 아직 모르는 경우
    MIN_CHECK_TIMEOUT = 5

    def parse_check_timeout(value: Any, default: int = 120) -> int:
        if value is None or value == "":
            return int(default)
        if isinstance(value, bool):
            raise ValueError(f"timeout 은 {MIN_CHECK_TIMEOUT} 이상의 정수(초): {value!r}")
        try:
            seconds = int(value)
        except (TypeError, ValueError):
            raise ValueError(f"timeout 은 {MIN_CHECK_TIMEOUT} 이상의 정수(초): {value!r}") from None
        if seconds < MIN_CHECK_TIMEOUT:
            raise ValueError(f"timeout 은 {MIN_CHECK_TIMEOUT} 이상의 정수(초): {value!r}")
        return seconds

# CheckSpec.timeout 이 모델에 있을 때만 로더가 값을 넘긴다 (없으면 YAML 의 timeout 은 검증만 하고 버린다)
_SPEC_HAS_TIMEOUT = "timeout" in getattr(CheckSpec, "__dataclass_fields__", {})

VALID_METHODS = {"manual", "auto", "hybrid"}
VALID_SEVERITY = {"high", "medium", "low", "info"}


@dataclass
class Checklist:
    name: str
    version: str
    groups: list[dict[str, Any]]
    items: list[CheckItem]
    source: str = ""

    def by_id(self) -> dict[str, CheckItem]:
        return {it.id: it for it in self.items}

    def group_title(self, group_id: str) -> str:
        for g in self.groups:
            if g["id"] == group_id:
                return g.get("title", group_id)
        return group_id

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "groups": self.groups,
            "source": self.source,
        }


class ChecklistError(ValueError):
    pass


def builtin_checklists() -> list[str]:
    """패키지에 포함된 체크리스트 이름 목록."""
    pkg = resources.files("xraygun") / "checklists"
    return sorted(p.name[:-5] for p in pkg.iterdir() if p.name.endswith(".yaml"))


def resolve_checklist_path(name_or_path: str) -> Path:
    p = Path(str(name_or_path)).expanduser()
    if p.exists():
        return p
    builtin = resources.files("xraygun") / "checklists" / f"{name_or_path}.yaml"
    if builtin.is_file():
        return Path(str(builtin))
    raise ChecklistError(f"체크리스트 없음: {name_or_path} (내장: {', '.join(builtin_checklists())}; 또는 YAML 파일 경로 지정)")


def _parse_checks(raw: Any, item_id: str) -> list[CheckSpec]:
    specs: list[CheckSpec] = []
    if raw is None:
        return specs
    if isinstance(raw, (str, dict)):
        raw = [raw]
    for entry in raw:
        if isinstance(entry, str):
            specs.append(CheckSpec(name=entry))
        elif isinstance(entry, dict):
            name = entry.get("name") or entry.get("check")
            if not name:
                raise ChecklistError(f"{item_id}: check 항목에 name 누락")
            interval = entry.get("interval")
            try:
                timeout = parse_check_timeout(entry.get("timeout"))
            except ValueError as e:
                raise ChecklistError(f"{item_id}: {name}: {e}") from None
            kwargs: dict[str, Any] = {"name": name, "params": dict(entry.get("params") or {}),
                                      "interval": int(interval) if interval else None}
            if _SPEC_HAS_TIMEOUT:
                kwargs["timeout"] = timeout
            specs.append(CheckSpec(**kwargs))
        else:
            raise ChecklistError(f"{item_id}: 잘못된 check 정의: {entry!r}")
    return specs


def load_checklist(name_or_path: str) -> Checklist:
    path = resolve_checklist_path(name_or_path)
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict) or "items" not in data:
        raise ChecklistError(f"{path}: items 키 없음")

    groups = []
    for g in data.get("groups", []) or []:
        if not isinstance(g, dict) or "id" not in g:
            raise ChecklistError(f"{path}: id 없는 group 정의")
        groups.append({"id": str(g["id"]), "title": g.get("title", g["id"]),
                       "description": g.get("description", ""), "refs": list(g.get("refs", []))})
    group_ids = {g["id"] for g in groups}

    items: list[CheckItem] = []
    seen: set[str] = set()
    for raw in data["items"] or []:
        if not isinstance(raw, dict):
            raise ChecklistError(f"{path}: 항목 정의가 매핑이 아님: {raw!r}")
        iid = str(raw.get("id") or "").strip()
        if not iid:
            raise ChecklistError(f"{path}: id 없는 항목 존재")
        if iid in seen:
            raise ChecklistError(f"중복된 항목 id: {iid}")
        seen.add(iid)
        group = str(raw.get("group") or iid.split("-")[0])
        if group not in group_ids:
            groups.append({"id": group, "title": group, "description": "", "refs": []})
            group_ids.add(group)
        method = raw.get("method", "manual")
        if method not in VALID_METHODS:
            raise ChecklistError(f"{iid}: method 는 {sorted(VALID_METHODS)} 중 하나 (현재 값: {method!r})")
        severity = raw.get("severity", "medium")
        if severity not in VALID_SEVERITY:
            raise ChecklistError(f"{iid}: severity 는 {sorted(VALID_SEVERITY)} 중 하나 (현재 값: {severity!r})")
        checks = _parse_checks(raw.get("checks", raw.get("check")), iid)
        if method == "manual" and checks:
            method = "hybrid"
        if method == "auto" and not checks:
            raise ChecklistError(f"{iid}: method=auto 항목에 checks 필요")
        platform = raw.get("platform", ["android", "ios"])
        if isinstance(platform, str):
            platform = [platform]

        manual_list = raw.get("manual_list", False)
        if not isinstance(manual_list, bool):
            raise ChecklistError(f"{iid}: manual_list 는 true 또는 false (현재 값: {manual_list!r})")

        def _ids(key: str) -> list[str]:
            v = raw.get(key) or []
            if isinstance(v, str):
                v = [v]
            return [str(x).strip().upper() for x in v if str(x).strip()]

        items.append(CheckItem(
            id=iid, group=group, title=str(raw.get("title", iid)),
            description=str(raw.get("description", "")).strip(),
            severity=severity, platform=[str(p) for p in platform], method=method,
            checks=checks, refs=[str(r) for r in raw.get("refs", [])],
            howto=str(raw.get("howto", "")).strip(),
            masvs=str(raw.get("masvs", "")).strip().upper(),
            maswe=_ids("maswe"), mastg=_ids("mastg"), mtop10=_ids("mtop10"),
            tags=[str(t) for t in (raw.get("tags") or [])]
                 + [f"covers:{str(c).strip().upper()}" for c in (raw.get("covers") or [])],
            manual_list=manual_list,
        ))

    return Checklist(name=str(data.get("name", path.stem)), version=str(data.get("version", "1")),
                     groups=groups, items=items, source=str(path))
