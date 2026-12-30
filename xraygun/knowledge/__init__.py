"""취약점 설명과 [수동] 저장소 안내: 대시보드, TUI, 명령줄, 리포트가 함께 쓰는 문구.

- items/*.yaml: 항목 ID 별 설명 (무엇, 왜, 악용 방법, 고치는 방법). 기본 문장은 Android 또는 공통이고 ios 아래의 값이 iOS 에서 덮어쓴다
- manual_stores.yaml: 도구가 읽을 수 없는 저장 위치와 직접 확인하는 방법. 파일의 순서가 화면에 보이는 순서와 번호다
- tools.yaml: 직접 확인할 때 쓰는 도구

문구는 앱과 무관하다. 발견한 값은 findings 가 다룬다. 파일은 처음 부를 때 한 번 읽는다.
"""
from __future__ import annotations

import shutil
from copy import deepcopy
from functools import lru_cache
from importlib import resources
from typing import Any

import yaml

PLATFORMS = ("android", "ios")
PACKAGE_UNKNOWN = {"android": "<패키지 이름>", "ios": "<번들 ID>"}       # 대상 앱이 정해지지 않았을 때 {pkg} 자리에 넣는 말
ITEM_FIELDS = {"title_fail": str, "title_review": str, "risk": str, "what": str, "why": str, "attack": list, "impact": str,
               "fix": list, "retest": str, "basis": str, "ease": int, "cwe": list}
CODE_FIELDS = {"lang": str, "bad": str, "good": str}
MANUAL_FIELDS = {"id": str, "platform": str, "name": str, "short": str, "group": str, "paths": list, "why": str, "steps": list,
                 "bad": str, "good": str, "items": list, "tools": list}
# 없어도 되는 값과 기본값. maybe: 확인필요 판정 기준, when: 이 안내가 필요한 조건(문장), go: 함께 열 덤프 종류,
# only: 같은 조건의 코드. 화면이 연결한 기기와 비교해 해당 없는 안내를 흐리게 표시할 때 쓴다 (값은 ONLY)
MANUAL_OPTIONAL: dict[str, Any] = {"store": None, "maybe": "", "when": "", "only": "", "go": ""}
ONLY = ("no_data_access", "no_keystore_list", "other_user", "sd_card", "no_jailbreak")
TOOL_FIELDS = {"install": str, "use": str, "probe": list}
_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)                  # safe_load 와 같은 규칙의 C 구현 (없으면 파이썬 구현)


class KnowledgeError(ValueError):
    """설명 파일이 없거나 형식이 틀림 (파일과 항목 이름을 문구에 담는다)."""


def explain(item_id: str, platform: str) -> dict[str, Any] | None:
    """항목 설명. platform 이 ios 이면 ios 값을 덮어쓰고, code 는 그 플랫폼의 {lang, bad, good} 또는 None."""
    entry = _items().get(item_id)
    if entry is None:
        return None
    out = {k: v for k, v in entry.items() if k not in ("ios", "code")}
    if platform == "ios":
        out.update(entry.get("ios") or {})
    out["code"] = (entry.get("code") or {}).get(platform)
    return deepcopy(out)


def all_items(platform: str) -> dict[str, dict[str, Any]]:
    return {item_id: explain(item_id, platform) or {} for item_id in _items()}


def manual_stores(platform: str, package: str = "") -> list[dict[str, Any]]:
    """그 플랫폼의 [수동] 안내. {pkg} 는 대상 앱의 패키지 이름(번들 ID)으로 바꾼다."""
    package = package or PACKAGE_UNKNOWN.get(platform, "")
    return [_fill(entry, package) for entry in _manual() if entry["platform"] == platform]


def manual_tools() -> list[dict[str, Any]]:
    """직접 확인할 때 쓰는 도구와 설치 여부. 실행 중에 설치할 수 있으므로 부를 때마다 PATH 를 다시 찾는다."""
    out = []
    for name, tool in _tools().items():
        path = next((p for p in map(shutil.which, tool["probe"]) if p), None)
        out.append({"name": name, "install": tool["install"], "use": tool["use"], "found": path is not None, "path": path})
    return out


def _fill(value: Any, package: str) -> Any:
    if isinstance(value, str):
        return value.replace("{pkg}", package)
    if isinstance(value, list):
        return [_fill(v, package) for v in value]
    if isinstance(value, dict):
        return {k: _fill(v, package) for k, v in value.items()}
    return value


@lru_cache(maxsize=None)
def _items() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for name in _item_files():
        path = f"items/{name}"
        for item_id, entry in _mapping(_read(path), path).items():
            where = f"{path}: {item_id}"
            if item_id in out:
                raise KnowledgeError(f"{where}: 같은 항목이 두 번 정의됨")
            _check(entry, ITEM_FIELDS, where)
            for platform, code in _mapping(entry.get("code") or {}, f"{where}: code").items():
                _check(code, CODE_FIELDS, f"{where}: code.{platform}")
            for key, value in _mapping(entry.get("ios") or {}, f"{where}: ios").items():
                if key not in ITEM_FIELDS:
                    raise KnowledgeError(f"{where}: ios 에서 바꿀 수 없는 값 {key}")
                _check({key: value}, {key: ITEM_FIELDS[key]}, f"{where}: ios")
            out[str(item_id)] = entry
    return out


@lru_cache(maxsize=None)
def _manual() -> list[dict[str, Any]]:
    path = "manual_stores.yaml"
    data = _read(path)
    if not isinstance(data, list):
        raise KnowledgeError(f"{path}: 목록이 아님")
    out: list[dict[str, Any]] = []
    for number, entry in enumerate(data, 1):
        where = f"{path}: {entry.get('id') if isinstance(entry, dict) else None or f'{number}번째'}"
        _check(entry, MANUAL_FIELDS, where)
        if any(entry["id"] == done["id"] for done in out):
            raise KnowledgeError(f"{where}: 같은 안내가 두 번 정의됨")
        if entry["platform"] not in PLATFORMS or entry["group"] not in ("blocked", "pending"):
            raise KnowledgeError(f"{where}: platform 은 android 또는 ios, group 은 blocked 또는 pending")
        for step in entry["steps"]:
            _check(step, {"text": str}, f"{where}: steps")
        out.append({**MANUAL_OPTIONAL, **entry, "steps": [{"text": s["text"], "cmd": s.get("cmd") or ""} for s in entry["steps"]]})
    return out


@lru_cache(maxsize=None)
def _tools() -> dict[str, dict[str, Any]]:
    path = "tools.yaml"
    data = _mapping(_read(path), path)
    for name, tool in data.items():
        _check(tool, TOOL_FIELDS, f"{path}: {name}")
    return data


def _item_files() -> list[str]:
    try:
        return sorted(p.name for p in resources.files(__name__).joinpath("items").iterdir() if p.name.endswith(".yaml"))
    except OSError as e:
        raise KnowledgeError(f"설명 파일을 읽지 못함: items ({e})") from e


def _read(path: str) -> Any:
    try:
        return yaml.load(resources.files(__name__).joinpath(path).read_text(encoding="utf-8"), Loader=_LOADER)     # noqa: S506
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        raise KnowledgeError(f"설명 파일을 읽지 못함: {path} ({e})") from e


def _mapping(data: Any, where: str) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise KnowledgeError(f"{where}: 이름과 값의 묶음이 아님")
    return data


def _check(entry: Any, fields: dict[str, type], where: str) -> None:
    """필요한 값이 모두 있고 형식이 맞는지. 목록은 비어 있어도 된다."""
    entry = _mapping(entry, where)
    for key, kind in fields.items():
        value = entry.get(key)
        if value is None or value == "":
            raise KnowledgeError(f"{where}: {key} 값 누락")
        if not isinstance(value, kind) or isinstance(value, bool):
            raise KnowledgeError(f"{where}: {key} 형식 오류 ({type(value).__name__} → {kind.__name__} 필요)")


__all__ = ["KnowledgeError", "all_items", "explain", "manual_stores", "manual_tools"]
