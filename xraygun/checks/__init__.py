"""자동 점검 플러그인 패키지. import 시 모든 플러그인이 레지스트리에 등록된다.

후킹(xraygun.hooks)·트래픽(xraygun.flows) 서비스 팩토리 make_hooks / make_traffic 은 모듈 속성 접근 시점에 해당 패키지를
가져오며(지연·보호 import), 패키지가 아직 없으면 None 이다 (병렬 개발 중 또는 선택 기능 미설치). 패키지는 있으나 내부 import 가
실패하면(예: 모듈 수준 frida import) 오류를 숨기지 않고 그대로 전파한다.
"""
from __future__ import annotations

import importlib
from typing import Any

from . import adb, android_manifest, network, source_grep  # noqa: F401
from .base import REGISTRY, CheckContext, get_check, list_checks, register  # noqa: F401
from .demo import make_adb  # noqa: F401
from .ios import make_ios  # noqa: F401

# 선택 모듈: 존재할 때만 등록 (병렬 개발 중 누락되어도 패키지 import 는 유지)
for _mod in ("android_extra", "ios_static", "ios_dynamic", "ios_storage", "secrets", "sca", "native_libs", "apk_signing", "hook", "flow"):
    try:
        __import__(f"{__name__}.{_mod}")
    except ImportError as _e:  # pragma: no cover
        if _mod in str(_e) or "No module named" in str(_e):
            continue
        raise

# 서비스 팩토리 이름 → (패키지, 함수). 패키지가 없으면 속성 값은 None
_SERVICE_FACTORIES: dict[str, tuple[str, str]] = {
    "make_hooks": ("xraygun.hooks", "make_hooks"),
    "make_traffic": ("xraygun.flows", "make_traffic"),
}


def _optional_factory(package: str, name: str) -> Any:
    """package 의 name 함수. 패키지(또는 그 하위 모듈)가 없으면 None, 그 밖의 import 오류는 전파."""
    try:
        module = importlib.import_module(package)
    except ModuleNotFoundError as e:
        missing = str(e.name or "")
        if missing == package or missing.startswith(package + "."):
            return None
        raise
    return getattr(module, name, None)


def __getattr__(name: str) -> Any:
    try:
        package, func = _SERVICE_FACTORIES[name]
    except KeyError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None
    return _optional_factory(package, func)


__all__ = ["REGISTRY", "CheckContext", "get_check", "list_checks", "register", "make_adb", "make_ios", "make_hooks",
           "make_traffic"]
