"""자동 점검 플러그인 공통 인터페이스 및 레지스트리."""
from __future__ import annotations

import functools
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


SUPPORT_KEY = "support_only"      # CheckResult.data 표시: 이 pass 는 보조 근거이며 단독으로 항목을 양호로 만들지 않는다


def supported(summary: str, evidence: list[str] | None = None, **data: Any) -> CheckResult:
    """보조 근거 pass: 관측 범위에서 발견되지 않음, 다른 점검의 결과로 확정해야 하는 정적 패턴 미발견, 일부 대상만 본 긍정 관측.

    행 상태는 pass 이지만 항목 집계(Engine._aggregate)는 확정 근거 pass 가 하나도 없으면 항목을 확인필요로 둔다.
    점검하지 못한 범위가 분명한 경우(파일 미해석, 스크립트 미적용, 코드 미확보 등)는 이 함수가 아니라 review 를 쓴다.
    """
    data[SUPPORT_KEY] = True
    return passed(summary, evidence, **data)


def is_support_only(result: Any) -> bool:
    """결과(dict 또는 CheckResult)가 보조 근거 pass 인지."""
    get = result.get if isinstance(result, dict) else lambda k: getattr(result, k, None)
    data = get("data")
    return get("status") == "pass" and isinstance(data, dict) and bool(data.get(SUPPORT_KEY))


# 판정 규칙의 버전. 같은 앱을 점검해도 pass 의 의미나 결과가 달라지는 변경을 하면 1 올린다: 플러그인이 pass·보조 근거·review 를 나누는 기준,
# 내장 체크리스트 행의 params(support_only, 패턴 등), 엔진의 집계 규칙. 문구·표시만 바꾸면 올리지 않는다.
# 엔진은 결과 행마다 이 값을 저장하고, 값이 다른 행의 pass 는 그 행을 다시 실행할 때까지 양호의 근거로 쓰지 않는다 (Engine._reassess).
# 5: 문장으로 적은 자격증명과 로그의 INSERT 문 값을 찾음, 화면에 보이지 않는 창의 FLAG_SECURE 를 세지 않음, 명시적 Intent 만 관측한 행은 미관측으로 봄,
#    후킹 메시지를 수집 상한에서 버린 행의 미관측은 양호의 근거가 아님
# 6: 시크릿 이름의 주소·경로·알고리즘 이름은 자격증명으로 세지 않음, 공개용 앱 키와 라이브러리의 개인키는 확인필요, 요청의 머리글에 넣는 Google 서버 키를 찾음
# 7: 등록·학습한 시험 값과 같은 값, 로마자로 적은 한국어와 줄임 이름, 프로젝트가 지정한 이름을 찾음, 뜻을 알 수 없는 이름의 임의 값이 있으면 양호가 아니라 확인필요
# 8: 상태·날짜·가린 값은 세지 않고 암호문·해시로 보이는 값, 이름 없는 번호, 기기 안·에뮬레이터 주소만의 평문 허용은 확인필요, FLAG_SECURE 는 본 화면을 모두 기록해
#    민감 화면의 미설정만 취약, 소스 검색은 디버그 빌드에서만 실행하는 로그와 자격증명이 아닌 토큰을 취약으로 세지 않음
# 9: 로그의 암호화·해시 이름에 적은 읽을 수 있는 값(enc_pin=123456)은 취약, 비밀번호 이름의 해시와 암호문은 확인필요. 기기 파일은 암호화 이름에 그대로 적은 번호와 키를 취약으로 봄
RULES_VERSION = 11

STALE_KEY = "stale"               # 저장된 결과 행의 표시 문구 (예: 이전 빌드 결과). 현재 앱·판정 기준에서 나온 결과이면 키가 없다


def is_proof(result: dict[str, Any]) -> bool:
    """항목을 양호로 만들 수 있는 행인지: 보조 근거가 아니고 현재 앱·판정 기준에서 실행한 pass."""
    return result.get("status") == "pass" and not is_support_only(result) and not result.get(STALE_KEY)


def failed(summary: str, evidence: list[str] | None = None, **data: Any) -> CheckResult:
    return CheckResult(status="fail", summary=summary, evidence=evidence or [], data=data)


def review(summary: str, evidence: list[str] | None = None, **data: Any) -> CheckResult:
    return CheckResult(status="review", summary=summary, evidence=evidence or [], data=data)


# 검색 점검(source.grep, ios.binary_strings, secrets.scan)이 무엇이든 찾은 건수를 적는 data 의 키. 센 일치(counts) 말고도 라이브러리·주석·시험 소스의 일치, 안전한지 알 수
# 없는 호출, 네이티브 코드의 이름, 링크된 시스템 프레임워크, 키 저장소와 키 후보 문자열은 점검자가 열어 볼 자리이다
FOUND_KEYS = ("library_hits", "framework_hits", "review_hits", "usage_hits", "aside_hits", "doubt_hits", "excluded_hits", "native_hits", "linked",
              "containers", "candidates")


def searched(fn: CheckFn) -> CheckFn:
    """코드에서 찾아보는 점검: 나온 것이 하나도 없는 결과에 quiet 를 적는다. '흔적 없음' 은 앱에 대해 알려 주는 것이 없으므로 근거로 보이지 않는다.
    판정은 바꾸지 않는다. 일치가 없다는 사실로 취약인 결과와 검색하지 못한 결과(암호화된 실행 파일, 설정 오류)는 그대로 보인다."""
    @functools.wraps(fn)
    def run(ctx: CheckContext, params: dict[str, Any]) -> CheckResult:
        res = fn(ctx, params)
        found = [*(res.data.get("counts") or {}).values(), *(res.data.get(key) for key in FOUND_KEYS)]
        res.quiet = res.status in ("pass", "review") and "counts" in res.data and not any(found)
        return res
    return run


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
