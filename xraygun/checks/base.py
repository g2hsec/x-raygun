"""자동 점검 플러그인 공통 인터페이스 및 레지스트리."""
from __future__ import annotations

import os
import threading
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Protocol

from ..models import RESULT_SKIP, CheckItem, CheckResult, Target


class LogFn(Protocol):
    def __call__(self, msg: str, level: str = "info") -> None: ...


@dataclass
class CheckContext:
    """플러그인 실행에 필요한 컨텍스트.

    - state: (항목, 플러그인)별로 유지되는 상태. JSON 직렬화 가능한 값은 state.json 의 plugin_state 에 저장되어 재시작 후
      복원되며, 직렬화 불가 값(객체·집합 등)은 프로세스 안에서만 유지된다. 항목 초기화(pending) 시 비워진다.
    - log: 엔진 로그 함수. 엔진이 항목 ID 를 바인딩하므로 로그 패널에서 항목으로 이동할 수 있다.
    - cancel_event / cancelled(): 엔진이 시간 초과(CheckSpec.timeout) 또는 종료 시 설정하는 협조 중단 신호. 스레드는 강제
      종료되지 않으므로 긴 반복·대기를 수행하는 플러그인은 주기적으로 cancelled() 를 확인해 조기 종료한다.
    - hooks / traffic: Frida 후킹 서비스(hooks.HookService)·프록시 트래픽 서비스(flows.FlowService). 서비스가 비활성이면 None 이며
      hook.* / flow.* 플러그인은 skip 결과를 돌려준다. 플러그인은 워커 스레드에서 실행되므로 동기·잠금 보호 메서드
      (status/snapshot/events/ensure_loaded/resolve_scripts, snapshot_for/select_session/stats)만 호출한다.
    """

    target: Target
    item: CheckItem
    state: dict[str, Any]          # (항목, 플러그인)별로 유지되는 상태 (예: logcat 커서)
    adb: Any = None                # Android 기기 백엔드 (checks.adb.Adb 또는 checks.demo.DemoAdb)
    ios: Any = None                # iOS 기기 백엔드 (checks.ios.Ios 또는 checks.ios.DemoIos)
    evidence_dir: str | None = None  # 스크린샷/추출 파일 등 증적 저장 디렉터리
    log: Callable[..., None] = field(default=lambda *a, **k: None)
    cancel_event: threading.Event = field(default_factory=threading.Event)
    hooks: Any = None              # Frida 후킹 서비스 (hooks.HookService / 시뮬레이션 DemoFrida), 비활성이면 None
    traffic: Any = None            # 프록시 트래픽 서비스 (flows.FlowService / 시뮬레이션 DemoTraffic), 비활성이면 None

    def cancelled(self) -> bool:
        """엔진이 중단을 요청했는지 (시간 초과·엔진 종료). True 이면 플러그인은 가능한 빨리 결과를 돌려준다."""
        return self.cancel_event.is_set()


CheckFn = Callable[[CheckContext, dict[str, Any]], CheckResult]


@dataclass
class CheckInfo:
    name: str
    fn: CheckFn
    description: str = ""
    platforms: tuple[str, ...] = ("android", "ios", "web")


REGISTRY: dict[str, CheckInfo] = {}


def register(name: str, description: str = "", platforms: tuple[str, ...] = ("android", "ios", "web")):
    def deco(fn: CheckFn) -> CheckFn:
        REGISTRY[name] = CheckInfo(name=name, fn=fn, description=description, platforms=platforms)
        return fn
    return deco


def get_check(name: str) -> CheckInfo:
    try:
        return REGISTRY[name]
    except KeyError:
        raise KeyError(f"등록되지 않은 점검 플러그인: {name}") from None


def list_checks() -> list[CheckInfo]:
    return [REGISTRY[k] for k in sorted(REGISTRY)]


# adb.* 와 hook.* 는 기기 플러그인으로 예약된다. hook.* 의 보류 판단은 엔진(Engine._deferred_now)이 맡아 후킹 서비스 자체가
# 도달 가능(reachable)하면 adb/libimobiledevice 백엔드가 없어도 실행한다. flow.* 는 호스트 측 분석이므로 기기 플러그인이 아니다
DEVICE_PLUGIN_PREFIXES: tuple[str, ...] = ("adb.", "hook.")
DEVICE_PLUGIN_MODULES: tuple[str, ...] = ("ios_dynamic",)   # ios.* 중 기기 백엔드를 쓰는 동적 플러그인이 정의된 모듈


def is_device_check(name: str) -> bool:
    """기기 연결이 필요한 플러그인 여부.

    adb.* 와 hook.* 는 전부 기기 플러그인이고, ios.* 는 기기 백엔드(libimobiledevice)를 쓰는 동적 플러그인(ios_dynamic 모듈)만 해당한다.
    ios.plist_ats 등 번들·IPA 를 읽는 정적 플러그인과 flow.* 는 기기 없이 실행되므로 제외한다. 레지스트리에 없는 이름은 접두사로만
    판정한다. 엔진은 기기 연결 해제 중 이 플러그인들의 실행을 보류한다(오류 결과를 쌓지 않음). hook.* 는 후킹 서비스가 도달 가능하면
    기기 백엔드와 무관하게 실행한다 (Engine._deferred_now).
    """
    if name.startswith(DEVICE_PLUGIN_PREFIXES):
        return True
    if not name.startswith("ios."):
        return False
    info = REGISTRY.get(name)
    if info is None:
        return True
    module = str(getattr(info.fn, "__module__", "") or "")
    return module.rsplit(".", 1)[-1] in DEVICE_PLUGIN_MODULES


def evidence_relpath(evidence_dir: str | os.PathLike[str] | None, path: str | os.PathLike[str]) -> str:
    """evidence_dir 기준 상대 경로를 POSIX 구분자로 돌려준다 (GET /evidence/<상대 경로> 와 CheckResult.data['files'] 참조용).

    evidence_dir 이 비어 있거나 상대 경로를 만들 수 없으면(Windows 의 다른 드라이브 등) 파일의 상위 디렉터리 이름과 파일명만
    남긴다 (예: screenshots/ios_001.png). 결과에는 역슬래시가 들어가지 않는다.
    """
    p = Path(path)
    if evidence_dir:
        try:
            rel = os.path.relpath(str(p), str(evidence_dir))
        except ValueError:
            rel = None
        if rel is not None and Path(rel).parts and Path(rel).parts[0] != "..":
            return PurePosixPath(*Path(rel).parts).as_posix()
    parent = p.parent.name
    return PurePosixPath(parent, p.name).as_posix() if parent else PurePosixPath(p.name).as_posix()


# --- 결과 생성 헬퍼 -------------------------------------------------------

def passed(summary: str, evidence: list[str] | None = None, **data: Any) -> CheckResult:
    return CheckResult(status="pass", summary=summary, evidence=evidence or [], data=data)


def failed(summary: str, evidence: list[str] | None = None, **data: Any) -> CheckResult:
    return CheckResult(status="fail", summary=summary, evidence=evidence or [], data=data)


def review(summary: str, evidence: list[str] | None = None, **data: Any) -> CheckResult:
    return CheckResult(status="review", summary=summary, evidence=evidence or [], data=data)


def skipped(summary: str, **data: Any) -> CheckResult:
    return CheckResult(status=RESULT_SKIP, summary=summary, data=data)


def errored(summary: str, evidence: list[str] | None = None, **data: Any) -> CheckResult:
    return CheckResult(status="error", summary=summary, evidence=evidence or [], data=data)


def mask(value: str, keep: int = 4) -> str:
    """증적에 남길 때 민감값 일부를 마스킹 (길이 유지, 양끝 k 자만 노출).

    k 는 길이 구간별 상한과 keep 중 작은 값: 6자 이하 0, 8자 이하 1, 12자 이하 2, 그 이상 min(keep, len // 4).
    짧은 비밀값은 대부분이 가려지고(노출 문자 수 ≤ 길이의 절반), 16자 이상·keep=4 인 값은 종전과 같이 앞뒤 4자를 남긴다.
    """
    n = len(value)
    if n <= 6:
        cap = 0
    elif n <= 8:
        cap = 1
    elif n <= 12:
        cap = 2
    else:
        cap = n // 4
    k = max(0, min(int(keep), cap))
    if k == 0:
        return "*" * max(1, n)
    return value[:k] + "*" * (n - 2 * k) + value[-k:]


def ensure_judgement(summary: str, default: str) -> str:
    """요약에 판단 절(→)이 없으면 ' → <default>' 를 덧붙인다 (표현 규칙 <관찰 사실> → <영향/판단>).

    이미 화살표가 있으면 그대로 돌려주어 판단 절을 중복하지 않는다. 체크리스트 작성자가 fail_summary/pass_summary 에
    관찰 사실만 적어도 플러그인 결과가 표현 규칙을 만족하도록 결과 생성 직전에 적용한다.
    """
    text = str(summary).strip()
    if not text:
        return default
    return text if "→" in text else f"{text} → {default}"
