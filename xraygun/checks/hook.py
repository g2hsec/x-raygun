"""hook.* 플러그인: Frida 후킹 서비스의 관측 버퍼를 항목 판정으로 바꾼다 (DESIGN §5).

- hook.observe: 스크립트가 보낸 evidence 의 태그·정규식 패턴과 finding/verdict 메시지를 체크리스트 파라미터의 규칙으로 분류해
  fail > review > pass 로 집계한다. 사용자(custom) 스크립트의 verdict 는 분류된 관측 증적과 함께 최악값으로 합쳐진다 (verdict 가 더 나쁘면
  그 요약이 앞서고, 더 좋으면 관측 증적이 판정을 정하고 verdict 는 증적 줄로 남는다, SEM-02). 관측이 없으면 세션 길이와 앱 이벤트 수를
  근거로 absent_status 를 돌려준다 (스크립트가 progress.partial 로 부분 관측을 알리면 pass 대신 review).
- hook.probe: 후킹 탐지 프로브(RESILIENCE-10). 프로브 콜백 수신 → fail, 프로브 적용 직후 세션 종료 → pass, 민감 API 미호출 → review.
  앱이 부착 직후(프로브 전) 세션을 끝낸 경우도 계측 탐지 대응으로 보고 pass (SEM-08).

서비스는 ctx.hooks 로 받는다 (덕 타이핑: status/snapshot/ensure_loaded/resolve_scripts/scripts/probe_gate/command). 이 모듈은 선택
의존성(frida, xraygun.hooks)을 import 하지 않으며 플러그인은 워커 스레드에서 실행되므로 서비스의 동기·잠금 보호 메서드만 호출한다.
결과 data 키는 고정이다: session_id, restored_from, scripts, events, unique, dropped, counts, tags, bypass_active, signals, files.
"""
from __future__ import annotations

import asyncio
import fnmatch
import functools
import hashlib
import inspect
import re
import time
from collections import Counter
from datetime import datetime
from typing import TYPE_CHECKING, Any, Callable

from ..models import CheckResult, now_iso, single_line
from .adb import since_line
from .base import CheckContext, ensure_judgement, errored, failed, passed, register, review, skipped

if TYPE_CHECKING:  # 타입 전용: 런타임에는 xraygun.hooks 를 import 하지 않는다 (선택 패키지)
    from ..hooks.protocol import BufferSnapshot, HookEvent  # noqa: F401

STATUS_ORDER: dict[str, int] = {"fail": 0, "review": 1, "pass": 2}
UNATTACHED_STATES: tuple[str, ...] = ("idle", "connecting", "waiting", "spawned")
BUFFER_KINDS: tuple[str, ...] = ("evidence", "finding", "verdict", "log", "file", "progress")
# 서비스 status() 에 state_ko 가 없을 때의 대체 라벨 (xraygun.hooks.STATE_KO 와 같은 값; 선택 패키지를 import 하지 않기 위한 사본)
_STATE_KO: dict[str, str] = {"idle": "미부착", "connecting": "연결 중", "waiting": "앱 대기", "spawned": "기동 후 부착 중",
                             "attached": "부착됨", "detached": "분리됨", "error": "오류"}
_SCRIPT_STATE_KO: dict[str, str] = {"pending": "대기", "loading": "로드 중", "loaded": "로드됨", "unloaded": "해제", "error": "오류",
                                    "destroyed": "소멸", "disabled": "비활성", "unsupported-platform": "플랫폼 미지원"}

PLATFORM_LABEL: dict[str, str] = {"android": "Android", "ios": "iOS"}
DEFAULT_KEEP = 30
KEEP_RANGE = (1, 200)
SEEN_LIMIT = 500                       # ctx.state["seen"] 에 보관하는 이벤트 키(sha1 접두 16자) 상한
DEFAULT_MIN_SESSION_SECONDS = 120
TOP_TAGS = 10
DEFAULT_SUMMARIES: dict[str, str] = {
    "fail": "후킹 관찰 {n}건 중 취약 패턴 {k}건 ({tags}; {apis}) → 취약 동작 관측",
    "review": "후킹 관찰 {n}건 (판정 보류 패턴 {k}건; {tags}) → 증적 수동 확인",
    "pass": "후킹 관찰 {n}건, 취약 패턴 없음 → 관측 범위 내 이상 없음",
}
DEFAULT_ABSENT_SUMMARY = "관련 API 호출 미관측(세션 {s}초) → 기능 수행 후 재점검"
DEFAULT_JUDGEMENT: dict[str, str] = {"fail": "취약 동작 관측", "review": "증적 수동 확인", "pass": "관측 범위 내 이상 없음"}
ABSENT_JUDGEMENT = "기능 수행 후 재점검"
SCRIPT_JUDGEMENT = "스크립트 판정"
WAIT_SUMMARY = "관찰 {s}초, 앱 이벤트 {n}건 → 세션 지속 후 재평가"

# hook.probe 기본 대상 (MASTG-TEST-0341 / MASTG-TEST-0354 의 민감 API 목록, R5 §2.2 #31 / §2.3 #28)
PROBE_TARGETS: dict[str, list[str]] = {
    "android": [
        "android.accounts.AccountManager.getPassword", "android.accounts.AccountManager.getAuthToken",
        "android.accounts.AccountManager.peekAuthToken", "java.security.KeyStore.getKey", "java.security.KeyStore.getCertificate",
        "java.security.KeyStore.getEntry", "javax.crypto.Cipher.doFinal", "android.database.sqlite.SQLiteDatabase.rawQuery",
        "android.database.sqlite.SQLiteDatabase.query", "android.database.sqlite.SQLiteDatabase.execSQL",
        "android.database.sqlite.SQLiteDatabase.insert", "androidx.security.crypto.EncryptedSharedPreferences.getString",
        "androidx.security.crypto.EncryptedSharedPreferences$Editor.putString",
        "android.security.keystore.KeyGenParameterSpec$Builder.setUserAuthenticationRequired",
    ],
    "ios": [
        "SecItemCopyMatching", "SecItemAdd", "SecItemUpdate", "SecKeyCreateSignature", "SecKeyCreateDecryptedData", "CCCrypt",
        "-[LAContext evaluatePolicy:localizedReason:reply:]", "-[LAContext evaluateAccessControl:operation:localizedReason:reply:]",
        "-[NSURLSession dataTaskWithRequest:completionHandler:]", "-[NSURLSession uploadTaskWithRequest:fromData:completionHandler:]",
        "-[NSURLSession downloadTaskWithRequest:completionHandler:]", "-[NSURLSessionTask resume]",
    ],
}
PROBE_DEFAULTS: dict[str, int] = {"grace_seconds": 20, "delay_seconds": 120}
PROBE_NOT_LOADED = "프로브 미적용 → xraygun hooks probe 또는 대시보드 프로브 실행 후 재평가 (런타임 보호 앱은 세션 종료 가능)"
PROBE_SILENT = "대상 민감 API 미호출 → 로그인·암복호화 기능 수행 후 재점검"
PROBE_TELEMETRY_NOTE = "flow.* 에서 부착 직후 서버 통보 요청 여부 확인"
PROBE_REQUEST_WAITS = 2                # auto_load 요청 후 적용을 기다리는 주기 수 (넘으면 요청을 다시 보낸다)
NO_EVIDENCE_FILE = "증적 파일 없음 (이벤트 미수신)"
STARTUP_TERMINATED_SUMMARY = "계측 탐지 대응(RESILIENCE-10)으로 부착 직후 세션 종료, 관측 불가 → 우회 스크립트 적용 후 재시도"
STARTUP_TERMINATED_PROBE = "앱 시작 직후 세션 종료(process-terminated, 프로브 적용 전) → 계측 탐지 대응 관측 (크래시 원인·우회 가능성은 별도 평가)"
PACKAGE_MISSING_SKIP = ("후킹 세션 미부착(패키지 미검출: {package}) → 패키지명 오타 또는 미설치, adb shell pm list packages / frida-ps -Uai 로 확인")
PARTIAL_SUMMARY = "관찰 스크립트 부분 관측({shown}) → spawn 모드로 재평가"


# --- 공통 헬퍼 ----------------------------------------------------------------

def _single_line_result(result: Any) -> Any:
    """요약·증적 줄을 한 줄(줄바꿈 \\n·\\r 표기, 제어 문자 \\xNN 표기)로 정리한다: 앱이 보낸 인자·API 이름·판정 문구가 Markdown 리포트의
    코드 블록을 닫거나 CLI·TUI 출력에 줄·제어 시퀀스를 끼워 넣지 못한다 (표면 쪽 이스케이프와 별개의 생성 지점 방어)."""
    if isinstance(result, CheckResult):
        result.summary = single_line(result.summary)
        result.evidence = [single_line(line) for line in result.evidence]
    return result


def _safe(fn: Callable[[CheckContext, dict], Any]) -> Callable[[CheckContext, dict], Any]:
    """플러그인 내부 예외를 errored 결과로 변환 (엔진 밖으로 예외를 내보내지 않음; adb._safe 와 같은 모양). 결과의 요약·증적은 한 줄로 정리."""

    @functools.wraps(fn)
    def wrapper(ctx: CheckContext, params: dict) -> Any:
        try:
            return _single_line_result(fn(ctx, params))
        except Exception as e:  # noqa: BLE001
            return errored(f"플러그인 내부 오류({fn.__name__}): {type(e).__name__}: {e}")

    return wrapper


def _get(obj: Any, key: str, default: Any = None) -> Any:
    """사전 또는 객체(HookEvent/BufferSnapshot/SessionSignals)에서 필드를 읽는다."""
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _as_dict(obj: Any) -> dict[str, Any]:
    if isinstance(obj, dict):
        return obj
    if obj is None:
        return {}
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        try:
            value = to_dict()
            if isinstance(value, dict):
                return value
        except Exception:  # noqa: BLE001
            pass
    return {k: getattr(obj, k) for k in dir(obj) if not k.startswith("_") and not callable(getattr(obj, k, None))}


def _str_list(value: Any) -> list[str]:
    """문자열 또는 문자열 목록 → 공백 제거·중복 제거한 목록 (순서 유지)."""
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    out: list[str] = []
    try:
        items = list(value)
    except TypeError:
        items = [value]
    for v in items:
        s = str(v).strip()
        if s and s not in out:
            out.append(s)
    return out


def _int(value: Any, default: int, lo: int | None = None, hi: int | None = None) -> int:
    if isinstance(value, bool):
        n = default
    else:
        try:
            n = int(value)
        except (TypeError, ValueError):
            n = default
    if lo is not None:
        n = max(lo, n)
    if hi is not None:
        n = min(hi, n)
    return n


def _choice(value: Any, allowed: tuple[str, ...], default: str) -> str:
    text = str(value).strip().lower() if value is not None else ""
    return text if text in allowed else default


def _worst(statuses: list[str]) -> str:
    return min(statuses, key=lambda s: STATUS_ORDER.get(s, 9))


def _cut(text: Any, n: int) -> str:
    """한 줄로 정리한 뒤 절단 (줄바꿈은 \\n·\\r 표기, 제어 문자는 \\xNN 표기: 앱이 만든 값이 증적 줄을 끼워 넣지 못하게)."""
    s = single_line(text)
    return s if len(s) <= n else s[: max(1, n - 1)] + "…"


def _posix(path: Any) -> str:
    s = str(path).replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s.lstrip("/")


def _short_api(api: Any) -> str:
    """요약용 짧은 API 표기: 점으로 구분된 3개 이상의 이름은 마지막 두 요소만 (javax.crypto.Cipher.getInstance → Cipher.getInstance)."""
    text = str(api or "").strip()
    if text.startswith(("-[", "+[")) or "." not in text:
        return text
    parts = text.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 3 else text


def _stamp(ts_ms: float) -> str:
    try:
        return datetime.fromtimestamp(float(ts_ms) / 1000).strftime("%H:%M:%S")
    except (OverflowError, OSError, ValueError, TypeError):
        return "--:--:--"


class _SafeDict(dict):
    """format_map 용: 모르는 자리표시자는 그대로 남긴다."""

    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


def _render(template: Any, values: dict[str, Any], judgement: str) -> str:
    try:
        text = str(template).format_map(_SafeDict(values))
    except (ValueError, IndexError, KeyError, AttributeError):
        text = str(template)
    return ensure_judgement(text, judgement)


def _call_command(svc: Any, action: str, **kw: Any) -> Any:
    """svc.command(action) 호출. 코루틴이면 서비스가 쓰는 루프(svc.loop / bridge.loop)에 스레드 안전하게 예약하고 기다리지 않는다.

    반환: 예약했으면 완료를 알려 주는 Future/Task (호출자가 실패를 기록할 수 있게), 동기로 끝났으면 결과. 루프를 알 수 없고 현재
    스레드에 실행 중인 루프도 없으면(오프라인 테스트의 가짜 서비스) 전용 루프로 즉시 실행한다.
    """
    result = svc.command(action, **kw)
    if not inspect.isawaitable(result):
        return result
    loop = getattr(svc, "loop", None)
    if loop is None:
        for attr in ("bridge", "_bridge"):
            bridge = getattr(svc, attr, None)
            loop = getattr(bridge, "loop", None)
            if loop is not None:
                break
    try:
        running = asyncio.get_running_loop()
    except RuntimeError:
        running = None
    if running is not None:
        return running.create_task(result)  # type: ignore[arg-type]
    if loop is not None and getattr(loop, "is_running", lambda: False)():
        return asyncio.run_coroutine_threadsafe(result, loop)  # type: ignore[arg-type]
    return asyncio.run(result)  # type: ignore[arg-type]


def _command_error_text(exc: BaseException) -> str:
    detail = getattr(exc, "detail", None)
    return str(detail or exc or type(exc).__name__).strip() or type(exc).__name__


def _watch_command(pending: Any, record: dict[str, Any]) -> None:
    """예약된 명령(Future/Task)이 실패하면 record['error'] 에 사유를 남긴다 (다음 주기에 요청을 다시 보내기 위한 근거)."""
    add = getattr(pending, "add_done_callback", None)
    if not callable(add):
        return

    def done(fut: Any) -> None:
        try:
            exc = fut.exception()
        except BaseException as e:  # noqa: BLE001 - 취소도 실패로 기록
            exc = e
        if exc is not None:
            record["error"] = _command_error_text(exc)
    add(done)


# --- 서비스 머리말 (§5.1) ----------------------------------------------------------------

def _buffer_total(status: dict[str, Any]) -> int:
    counts = status.get("counts") or {}
    total = 0
    for kind in BUFFER_KINDS:
        try:
            total += int(counts.get(kind) or 0)
        except (TypeError, ValueError):
            continue
    return total


def _preamble(ctx: CheckContext, *, probe: bool = False) -> tuple[Any, dict[str, Any], CheckResult | None]:
    """서비스·상태·조기 결과. 순서: 비활성 → 서비스 오류 → 미부착(버퍼 비어 있음) → 시작 직후 종료 (hook.probe 는 직접 판정)."""
    svc = ctx.hooks
    if svc is None:
        return None, {}, skipped("후킹 서비스 비활성(hooks.enabled: false) → 후킹 점검 미수행")
    status = _as_dict(svc.status())
    state = str(status.get("state") or "idle")
    if state == "error":
        reason = status.get("diagnostic") or status.get("detail") or status.get("message") or "원인 미상"
        return None, status, errored(f"후킹 서비스 오류: {reason}")
    restored = bool(status.get("restored_from"))
    if state != "attached" and not restored and _buffer_total(status) == 0:
        state_ko = str(status.get("state_ko") or _STATE_KO.get(state, state))
        if state == "waiting":
            package = status.get("process") or ctx.target.package or "대상 앱"
            if status.get("app_installed") is False:            # 기기 앱 목록에 없는 패키지: 실행을 기다려도 소용없다 (RD-04)
                return None, status, skipped(PACKAGE_MISSING_SKIP.format(package=package))
            return None, status, skipped(f"후킹 세션 미부착(앱 대기: {package} 미실행) → 앱 실행 후 재평가")
        detail = str(status.get("detail") or status.get("message") or "세션 없음")
        if state == "idle":                                   # '미부착(미부착: …)' 중복을 피한다: 부착 전·요청 분리 뒤는 사유만 (E2E-12)
            return None, status, skipped(f"후킹 세션 미부착({detail}) → 부착 후 재평가 (xraygun hooks attach)")
        return None, status, skipped(f"후킹 세션 미부착({state_ko}: {detail}) → 부착 후 재평가")
    signals = status.get("signals") or {}
    if _get(signals, "startup_terminated") and not probe:
        return None, status, review(STARTUP_TERMINATED_SUMMARY)
    return svc, status, None


def _get_hooks(ctx: CheckContext) -> tuple[Any, None] | tuple[None, CheckResult]:
    """adb._get_adb 와 같은 모양의 머리말: (서비스, None) 또는 (None, 조기 결과)."""
    svc, _status, err = _preamble(ctx)
    if err is not None:
        return None, err
    return svc, None


# --- 스크립트 해석·적용 ----------------------------------------------------------------

def _script_refs(params: dict[str, Any]) -> list[str]:
    refs = params.get("scripts")
    if refs is None or (isinstance(refs, (list, tuple)) and not refs):
        single = params.get("script")
        refs = [single] if single else []
    return _str_list(refs)


def _failing_ref(svc: Any, refs: list[str], platform: str, exc: BaseException) -> str:
    for ref in refs:
        try:
            svc.resolve_scripts([ref], platform)
        except KeyError:
            return ref
        except Exception:  # noqa: BLE001
            continue
    text = str(exc.args[0]) if getattr(exc, "args", None) else str(exc)
    text = text.split("→", 1)[0]
    if ":" in text:
        text = text.split(":", 1)[1]
    return text.strip() or "(알 수 없음)"


def _resolve_scripts(svc: Any, refs: list[str], platform: str) -> tuple[list[str], CheckResult | None]:
    try:
        names = _str_list(svc.resolve_scripts(list(refs), platform))
    except KeyError as e:
        excluded = _str_list(getattr(e, "excluded", None))
        if excluded:          # hooks.builtin(none·목록) 설정으로 카탈로그에서 뺀 내장 스크립트: 오류가 아니라 설정에 의한 미수행
            return [], skipped(f"내장 스크립트 hooks.builtin 설정으로 제외: {', '.join(excluded)} → hooks.builtin 에 추가 또는 auto")
        return [], errored(f"스크립트 없음: {_failing_ref(svc, refs, platform, e)} → xraygun hooks list 또는 hooks/ 디렉터리 확인")
    if not names:
        # 참조한 스크립트는 모두 있지만 이 플랫폼용이 아닌 경우(양 플랫폼 항목에 한쪽 플랫폼 스크립트만 지정, 없는 참조는 위의 KeyError):
        # 설정 오류가 아니라 이 플랫폼에서는 후킹 관측이 없다는 뜻이므로 howto 의 수동 절차로 안내한다
        label = PLATFORM_LABEL.get(platform, platform)
        return [], skipped(f"{label} 대상 스크립트 없음 (스펙 scripts: {', '.join(refs)}) → {label} 는 howto 의 수동 절차로 점검")
    return names, None


def _catalogue(svc: Any) -> list[dict[str, Any]]:
    scripts = getattr(svc, "scripts", None)
    if not callable(scripts):
        return []
    try:
        entries = scripts()
    except Exception:  # noqa: BLE001
        return []
    return [_as_dict(e) for e in (entries or [])]


def _progress_detail(entry: dict[str, Any]) -> tuple[str | None, str | None]:
    progress = entry.get("progress")
    if isinstance(progress, dict):
        phase = str(progress.get("phase") or "")
        detail = str(progress.get("detail") or "").strip()
        return (phase or None), (detail or None)
    return None, None


def _error_reason(entry: dict[str, Any]) -> str:
    phase, detail = _progress_detail(entry)
    if phase == "error" and detail:
        return detail
    lint = entry.get("lint")
    if isinstance(lint, dict) and _int(lint.get("errors"), 0) > 0:
        return f"구문 검사 오류 {lint.get('errors')}건 (xraygun hooks lint 로 확인)"
    return "스크립트 로드 오류 (xraygun hooks list 로 상태 확인)"


def _apply_scripts(svc: Any, names: list[str], args: dict[str, Any] | None,
                   catalogue: list[dict[str, Any]]) -> tuple[dict[str, str], list[str], CheckResult | None]:
    """ensure_loaded(비차단) 결과를 증적 줄로 바꾼다. 전부 비활성 → skip, 전부 실패 → error."""
    raw = svc.ensure_loaded(list(names), dict(args or {}))
    states = {str(k): str(v) for k, v in (raw or {}).items()}
    by_name = {str(e.get("name")): e for e in catalogue}
    lines: list[str] = []
    for name in names:
        state = states.get(name, "loaded")
        entry = by_name.get(name, {})
        if state == "error":
            lines.append(f"[{name}] 적용 실패: {_error_reason(entry)}")
            continue
        if state == "disabled":
            lines.append(f"[{name}] hooks.disabled 로 비활성")
        elif state == "unloaded":
            lines.append(f"[{name}] 수동 해제됨 (xraygun hooks load {name})")
        elif state == "unsupported-platform":
            lines.append(f"[{name}] 대상 플랫폼 미지원 → 이 플랫폼에서는 적용 대상 아님")
        elif state in ("pending", "loading"):
            if str(entry.get("mode")) in ("probe", "technique") and not entry.get("autorun", False):
                lines.append(f"[{name}] 수동 적용 대상 (xraygun hooks load {name})")
            else:
                lines.append(f"[{name}] {_SCRIPT_STATE_KO.get(state, state)} → 적용 완료 후 재평가")
        phase, detail = _progress_detail(entry)
        if phase in ("error", "unsupported") and detail:
            lines.append(f"[{name}] {detail}")
        elif detail and isinstance(entry.get("progress"), dict) and entry["progress"].get("partial"):
            lines.append(f"[{name}] 부분 관측: {detail}")
    if names and all(states.get(n) == "disabled" for n in names):
        return states, lines, skipped("스펙의 스크립트 전부 hooks.disabled → 후킹 점검 미수행")
    if names and all(states.get(n) == "error" for n in names):
        return states, lines, errored("후킹 스크립트 적용 실패 → xraygun hooks lint 로 구문·브리지 확인", lines)
    return states, lines, None


def _suspended_by(status: dict[str, Any], catalogue: list[dict[str, Any]], suspend_on: list[str], item_id: str) -> list[str]:
    """판정을 보류시키는 우회 스크립트: (a) bypass_active 중 suspend_on 의 이름·fnmatch 글롭과 일치, (b) 활성 technique 스크립트의
    머리말 items 가 이 항목을 지정 (D1)."""
    active = _str_list(status.get("bypass_active"))
    patterns = [p.lower() for p in suspend_on]
    hits: list[str] = []
    for name in active:
        low = name.lower()
        if any(low == pat or fnmatch.fnmatchcase(low, pat) for pat in patterns):
            hits.append(name)
    for entry in catalogue:
        if str(entry.get("mode")) != "technique":
            continue
        name = str(entry.get("name") or "")
        if not name or name in hits:
            continue
        is_active = name in active or str(entry.get("state")) == "loaded"
        if is_active and item_id in _str_list(entry.get("items")):
            hits.append(name)
    return hits


# --- 이벤트 분류 (§5.2) ----------------------------------------------------------------

def _event_kind(e: Any) -> str:
    return str(_get(e, "kind", "evidence") or "evidence")


def _event_tags(e: Any) -> list[str]:
    return _str_list(_get(e, "tags"))


def _event_items(e: Any) -> list[str]:
    return _str_list(_get(e, "items"))


def _event_ts_ms(e: Any) -> float:
    for key in ("last_ts", "ts"):
        value = _get(e, key)
        if value is None:
            continue
        try:
            return float(value)
        except (TypeError, ValueError):
            continue
    return 0.0


def _event_count(e: Any) -> int:
    return _int(_get(e, "count", 1), 1, 1)


def _event_seq(e: Any) -> int:
    return _int(_get(e, "seq", 0), 0)


def _event_key(e: Any) -> str:
    raw = f"{_get(e, 'session') or ''}:{_event_seq(e)}:{_get(e, 'script') or ''}:{_get(e, 'api') or ''}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def _compile_patterns(raw: Any) -> list[tuple[re.Pattern[str], str]]:
    """patterns 파라미터([{regex, desc}]) 컴파일. 형식·정규식 오류는 ValueError."""
    if not raw:
        return []
    if isinstance(raw, dict):
        raw = [raw]
    out: list[tuple[re.Pattern[str], str]] = []
    for i, entry in enumerate(raw):
        if not isinstance(entry, dict) or not entry.get("regex"):
            raise ValueError(f"patterns[{i}] 은 regex·desc 매핑이어야 함")
        try:
            rx = re.compile(str(entry["regex"]))
        except re.error as e:
            raise ValueError(f"patterns[{i}] 정규식 오류 ({entry['regex']}): {e}") from None
        out.append((rx, str(entry.get("desc") or rx.pattern)))
    return out


def _pattern_hit(e: Any, patterns: list[tuple[re.Pattern[str], str]]) -> str | None:
    parts = [str(_get(e, "api") or "")] + [str(a) for a in (_get(e, "args") or [])]
    ret = _get(e, "ret")
    if ret not in (None, ""):
        parts.append(str(ret))
    text = " ".join(parts)
    for rx, desc in patterns:
        if rx.search(text):
            return desc
    return None


class _Rules:
    """hook.observe 의 분류 규칙 (파라미터 해석 결과)."""

    def __init__(self, params: dict[str, Any]) -> None:
        self.fail_tags = set(_str_list(params.get("fail_tags")))
        self.review_tags = set(_str_list(params.get("review_tags")))
        self.pass_tags = set(_str_list(params.get("pass_tags")))
        self.unless_tags = set(_str_list(params.get("fail_tags_unless")))
        self.other_status = _choice(params.get("other_status"), ("review", "pass", "ignore"), "review")
        self.pattern_status = _choice(params.get("pattern_status"), ("fail", "review"), "fail")
        self.absent_status = _choice(params.get("absent_status"), ("pass", "review", "fail"), "review")
        self.min_session_seconds = _int(params.get("min_session_seconds"), DEFAULT_MIN_SESSION_SECONDS, 0)
        self.duration = _int(params.get("duration"), 0, 0)
        self.keep = _int(params.get("keep"), DEFAULT_KEEP, KEEP_RANGE[0], KEEP_RANGE[1])
        self.evidence_only = bool(params.get("evidence_only", False))
        self.suspend_on = _str_list(params.get("suspend_on"))
        self.patterns = _compile_patterns(params.get("patterns"))
        args = params.get("args")
        self.args: dict[str, Any] = dict(args) if isinstance(args, dict) else {}

    def classify(self, e: Any, unless_hit: bool) -> tuple[str | None, str, list[str]]:
        """(status|None, 근거, 표시용 추가 태그). 순서: finding → fail_tags(+unless) → patterns → review_tags → pass_tags → other."""
        if _event_kind(e) == "finding":
            st = str(_get(e, "status") or "review").lower()
            return (st if st in STATUS_ORDER else "review"), "finding", []
        tags = set(_event_tags(e))
        if tags & self.fail_tags:
            return ("review", "fail_tags_unless", []) if unless_hit else ("fail", "fail_tags", [])
        if self.patterns:
            desc = _pattern_hit(e, self.patterns)
            if desc is not None:
                return self.pattern_status, "pattern", [f"패턴:{desc}"]
        if tags & self.review_tags:
            return "review", "review_tags", []
        if tags & self.pass_tags:
            return "pass", "pass_tags", []
        if self.other_status == "ignore":
            return None, "other", []
        return self.other_status, "other", []


def _candidates(snap: Any, item_id: str) -> list[Any]:
    """항목 후보 이벤트: evidence/finding 중 items 가 비어 있거나 이 항목을 포함하는 것."""
    out: list[Any] = []
    for e in _get(snap, "events", None) or []:
        if _event_kind(e) not in ("evidence", "finding"):
            continue
        items = _event_items(e)
        if items and item_id not in items:
            continue
        out.append(e)
    return out


def _item_verdicts(snap: Any, names: list[str], item_id: str) -> list[Any]:
    verdicts = _get(snap, "verdicts", None) or {}
    out: list[Any] = []
    pairs = verdicts.items() if isinstance(verdicts, dict) else [((_get(v, "script"), _get(v, "item")), v) for v in verdicts]
    for key, ev in pairs:
        if isinstance(key, tuple) and len(key) >= 2:
            script, item = key[0], key[1]
        else:
            script, item = _get(ev, "script"), _get(ev, "item")
        if str(script) in names and str(item) == item_id:
            out.append(ev)
    return out


def _top_tags(events: list[Any]) -> dict[str, int]:
    counter: Counter[str] = Counter()
    for e in events:
        for tag in _event_tags(e):
            counter[tag] += _event_count(e)
    return dict(counter.most_common(TOP_TAGS))


def _top_apis(events: list[Any], limit: int = 3) -> list[str]:
    counter: Counter[str] = Counter()
    for e in events:
        api = _get(e, "api")
        if api:
            counter[_short_api(api)] += _event_count(e)
    return [api for api, _ in counter.most_common(limit)]


def _event_lines(e: Any, new: bool, extra_tags: list[str], skew_ms: int = 0) -> list[str]:
    """`[hh:mm:ss] api(args) → ret [tags] ×count` + 들여쓴 백트레이스 3줄 이하. 복원 이벤트는 '복원', 복원 뒤 이 세션에서 다시 관측된
    이벤트는 '복원+신규', 처음 보는 이벤트는 '신규' 표기. 시각은 기기 시각에서 hello 로 잰 시각 차이(skew_ms)를 빼 호스트 시각으로
    맞춘다 (플로우 줄과 같은 기준, D12)."""
    extra = _get(e, "extra") or {}
    restored_count = _int(extra.get("restored_count") if isinstance(extra, dict) else 0, 0, 0)
    marker = " 복원" if _get(e, "restored") else (" 복원+신규" if restored_count else "")
    head = f"[{_stamp(_event_ts_ms(e) - skew_ms)}]" + marker + (" 신규" if new and marker != " 복원+신규" else "")
    if _event_kind(e) == "finding":
        body = f"판정 메시지({_get(e, 'status') or 'review'}) {_cut(_get(e, 'summary') or '', 160)}"
        api = _get(e, "api")
        if api:
            body += f" ({_cut(api, 80)})"
    else:
        raw_args = list(_get(e, "args") or [])
        args = [_cut(a, 80) for a in raw_args[:6]]
        if len(raw_args) > 6:
            args.append("…")
        body = f"{_get(e, 'api') or 'send'}({', '.join(args)})"
        ret = _get(e, "ret")
        if ret not in (None, ""):
            body += f" → {_cut(ret, 80)}"
    tags = _event_tags(e) + list(extra_tags)
    if tags:
        body += f" [{', '.join(tags)}]"
    count = _event_count(e)
    if count > 1:
        body += f" ×{count}"
        if restored_count and not _get(e, "restored"):
            body += f" (복원 {restored_count}건 포함)"
    lines = [f"{head} {body}"]
    for frame in list(_get(e, "backtrace") or [])[:3]:
        lines.append(f"    {_cut(frame, 160)}")
    return lines


def _snapshot_files(snap: Any, names: list[str]) -> list[str]:
    """data['files']: 세션의 <script>.jsonl 과 file 이벤트 경로 (evidence_dir 기준 POSIX 상대 경로, 중복 제거).

    서비스가 준 목록(빈 목록 = 파일 없음)을 그대로 쓴다. 경로를 지어내지 않는다 (없는 파일 링크는 404). files 필드가 아예 없는
    스냅샷이면 file 이벤트의 기록 경로만 쓴다.
    """
    raw = _get(snap, "files", None)
    files: list[str]
    if raw is not None:
        files = [_posix(p) for p in raw if str(p).strip()]
    else:
        files = [_posix(_get(e, "path")) for e in (_get(snap, "events", None) or []) if _event_kind(e) == "file" and _get(e, "path")]
    out: list[str] = []
    for f in files:
        if f and f not in out:
            out.append(f)
    return out


def _signals_data(signals: Any) -> dict[str, Any]:
    last = _get(signals, "last_detach")
    return {
        "startup_terminated": bool(_get(signals, "startup_terminated")),
        "probe_outcome": _get(signals, "probe_outcome"),
        "last_detach": dict(last) if isinstance(last, dict) else None,
        "restored_seconds": _int(_get(signals, "restored_seconds"), 0, 0),
    }


def _absence_basis(snap: Any, status: dict[str, Any], names: list[str], states: dict[str, str]) -> bool:
    """부재 판정의 관찰 근거: 스펙의 스크립트 중 하나라도 지금 로드되어 관찰 중이거나, 복원 세션(restored_from)의 관찰 시간이 있다.
    스크립트가 로드되지 않은(대기·로드 중·수동 해제) 동안의 '미관측' 은 부재 근거가 아니다."""
    if any(states.get(n) == "loaded" for n in names) or not states:
        return True
    return bool(_get(snap, "restored_from") or status.get("restored_from"))


def _partial_scripts(names: list[str], catalogue: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """progress.partial 을 보고한 스펙 스크립트 (이름, 사유): attach 모드에서 Application.onCreate 구간을 보지 못하는 스크립트, 비JVM
    네트워크 스택을 감지한 스크립트 등. 이들의 '미관측' 은 부재 pass 의 근거가 아니다 (SEM-09)."""
    by_name = {str(e.get("name")): e for e in catalogue}
    out: list[tuple[str, str]] = []
    for name in names:
        progress = by_name.get(name, {}).get("progress")
        if isinstance(progress, dict) and progress.get("partial"):
            out.append((name, str(progress.get("detail") or "부분 관측").strip()))
    return out


def _sync_state(state: dict[str, Any], session_id: str) -> None:
    """세션이 바뀌면(hooks restart) 신규 표시용 seen·last_seq 와 프로브 적용 요청 기록을 비운다. 집계 시작(since)은 항목 초기화 때만
    다시 시작한다."""
    previous = state.get("session_id")
    if previous and session_id and previous != session_id:
        state["seen"] = []
        state["last_seq"] = 0
        state.pop("probe_requested", None)
    state["session_id"] = session_id
    if not isinstance(state.get("seen"), list):
        state["seen"] = []


def _result_data(snap: Any, status: dict[str, Any], names: list[str], n: int, u: int, counts: dict[str, int],
                 tags: dict[str, int], files: list[str]) -> dict[str, Any]:
    session_id = _get(snap, "session_id") or status.get("session_id")
    return {
        "session_id": str(session_id) if session_id else None,
        "restored_from": _get(snap, "restored_from") or status.get("restored_from") or None,
        "scripts": list(names),
        "events": n,
        "unique": u,
        "dropped": _int(_get(snap, "dropped"), 0, 0),
        "counts": counts,
        "tags": tags,
        "bypass_active": _str_list(_get(snap, "bypass_active") if _get(snap, "bypass_active") is not None else status.get("bypass_active")),
        "signals": _signals_data(_get(snap, "signals")),
        "files": files,
    }


def _header_lines(ctx: CheckContext, snap: Any, status: dict[str, Any], n: int, u: int) -> list[str]:
    session_id = _get(snap, "session_id") or status.get("session_id") or "없음"
    attached = _int(_get(snap, "attached_seconds"), 0, 0)
    dropped = _int(_get(snap, "dropped"), 0, 0)
    evicted = _int(_get(snap, "evicted"), 0, 0)
    buffer_note = f", 버퍼 밖 {evicted}건 (파일 보존)" if evicted else ""
    lines = [f"{since_line(ctx.state)} | 세션 {session_id} | 관측 {attached}초 | 이벤트 {n}건 (중복 제거 {u}건, 폐기 {dropped}건{buffer_note})"]
    detached = status.get("detached") if str(status.get("state")) == "detached" else None
    if isinstance(detached, dict) and detached:
        reason = detached.get("reason_ko") or detached.get("reason") or "원인 미상"
        lines.append(f"세션 분리({reason}, {detached.get('ts') or '시각 미상'}) → 분리 전 관측 버퍼로 평가")
    restored_from = _get(snap, "restored_from") or status.get("restored_from")
    if restored_from:
        counts = _as_dict(_get(snap, "counts"))
        lines.append(f"복원 세션 {restored_from} 포함 ({_int(counts.get('restored'), 0, 0)}건)")
    return lines


# --- hook.observe ----------------------------------------------------------------

@register("hook.observe", "후킹 스크립트 관측 메시지의 태그·패턴·판정 메시지로 항목 판정", ("android", "ios"))
@_safe
def hook_observe(ctx: CheckContext, params: dict[str, Any]) -> CheckResult:
    svc, status, err = _preamble(ctx)
    if err is not None:
        return err
    try:
        rules = _Rules(params)
    except ValueError as e:
        return errored(f"patterns 파라미터 오류: {e} → 체크리스트 스펙 확인")
    item_id = ctx.item.id
    platform = ctx.target.platform
    refs = _script_refs(params)
    if not refs:
        return errored("스펙에 scripts 또는 script 없음 → 체크리스트 hook.observe 스펙 확인")
    names, err = _resolve_scripts(svc, refs, platform)
    if err is not None:
        return err
    catalogue = _catalogue(svc)
    suspended = _suspended_by(status, catalogue, rules.suspend_on, item_id)
    if suspended and not rules.evidence_only:
        active = _str_list(status.get("bypass_active"))
        return review(f"우회 스크립트 {', '.join(suspended)} 적용 중 → 판정 보류, 해제 후 재평가",
                      [since_line(ctx.state), f"bypass_active: {', '.join(active) or '없음'}"],
                      scripts=list(names), bypass_active=active)
    states, problem_lines, err = _apply_scripts(svc, names, rules.args, catalogue)
    if err is not None:
        return err
    snap = svc.snapshot(list(names))
    session_id = str(_get(snap, "session_id") or status.get("session_id") or "")
    _sync_state(ctx.state, session_id)

    candidates = _candidates(snap, item_id)
    skew = _int(_get(snap, "skew_ms"), 0)
    if rules.duration > 0:
        cutoff = time.time() * 1000 - rules.duration * 1000
        window = [e for e in candidates if _event_ts_ms(e) - skew >= cutoff]
    else:
        window = list(candidates)
    # fail_tags_unless 는 항목 힌트와 무관하게 세션 전체(스펙 스크립트들의 evidence)에서 찾는다 (§5.2 "anywhere in the session")
    unless_hit = bool(rules.unless_tags) and any(
        _event_kind(e) == "evidence" and set(_event_tags(e)) & rules.unless_tags for e in (_get(snap, "events", None) or []))
    classified = [(e, *rules.classify(e, unless_hit)) for e in window]
    counts = {"fail": 0, "review": 0, "pass": 0, "other": 0}
    for e, st, source, _extra in classified:
        if st in counts:
            counts[st] += _event_count(e)
        if source == "other":
            counts["other"] += _event_count(e)
    n = sum(_event_count(e) for e in window)
    u = len(window)
    attached = _int(_get(snap, "attached_seconds"), 0, 0)
    events_total = _int(_get(snap, "events_total"), 0, 0)
    verdicts = _item_verdicts(snap, names, item_id)
    partial = _partial_scripts(names, catalogue)

    # 판정: verdict 와 분류된 이벤트의 최악값(fail > review > pass) > 부재. verdict 가 (공동) 최악이면 그 요약이 앞서고, 관측 증적이
    # 더 나쁘면 증적이 판정을 정하고 verdict 는 증적 줄로 남는다 (사용자 스크립트의 review 가 내장 스크립트의 fail 을 가리지 않음, SEM-02)
    absent = False
    partial_review = False
    verdict_summary: str | None = None
    verdict_notes: list[str] = []
    verdict_statuses = [str(_get(v, "status") or "review").lower() if str(_get(v, "status") or "").lower() in STATUS_ORDER else "review"
                        for v in verdicts]
    statuses = [st for _e, st, _s, _x in classified if st]
    if verdict_statuses or statuses:
        final = _worst(verdict_statuses + statuses)
        leading = [v for v, st in zip(verdicts, verdict_statuses) if st == final]
        if leading:
            chosen = max(leading, key=_event_seq)
            verdict_summary = ensure_judgement(str(_get(chosen, "summary") or ""), SCRIPT_JUDGEMENT)
        for v, st in zip(verdicts, verdict_statuses):
            if st != final:
                verdict_notes.append(f"스크립트 판정({st}) {_cut(_get(v, 'summary') or '', 160)} ({_get(v, 'script')}) → 관측 증적({final})이 우선")
    else:
        absent = True
        final = rules.absent_status if (_absence_basis(snap, status, names, states) and attached >= rules.min_session_seconds
                                        and events_total >= 1) else "review"
        if final == "pass" and partial:               # 부분 관측 스크립트의 '미관측' 은 양호의 근거가 아니다 (SEM-09)
            final = "review"
            partial_review = True
    forced_review = rules.evidence_only and final != "review"
    if forced_review:
        final = "review"
    tags_top = _top_tags(window)
    values = {"n": n, "k": counts.get(final, 0), "u": u, "d": _int(_get(snap, "dropped"), 0, 0), "e": _int(_get(snap, "evicted"), 0, 0),
              "s": attached, "tags": ", ".join(list(tags_top)[:3]) or "태그 없음", "apis": ", ".join(_top_apis(window)) or "API 없음",
              "scripts": ", ".join(names)}
    if verdict_summary is not None:
        summary = verdict_summary
    elif absent:
        if not _absence_basis(snap, status, names, states):
            shown = ", ".join(f"{n} {_SCRIPT_STATE_KO.get(states.get(n, ''), states.get(n) or '상태 미상')}" for n in names)
            summary = f"관찰 스크립트 미적용({shown}) → 적용 후 재평가"
        elif partial_review:
            summary = PARTIAL_SUMMARY.format(shown="; ".join(f"{name}: {detail}" for name, detail in partial))
        elif attached >= rules.min_session_seconds and events_total >= 1:
            summary = _render(params.get("absent_summary") or DEFAULT_ABSENT_SUMMARY, values, ABSENT_JUDGEMENT)
        else:
            summary = WAIT_SUMMARY.format(s=attached, n=events_total)
    else:
        template = params.get(f"summary_{final}")
        finding = None
        if not template and not forced_review:
            finding = max((e for e, st, src, _x in classified if st == final and src == "finding"), key=_event_seq, default=None)
        if template:
            summary = _render(template, values, DEFAULT_JUDGEMENT[final])
        elif finding is not None:
            summary = ensure_judgement(str(_get(finding, "summary") or ""), SCRIPT_JUDGEMENT)
        else:
            summary = _render(DEFAULT_SUMMARIES[final], values, DEFAULT_JUDGEMENT[final])

    # 증적: 머리말 → 스크립트 문제 → 이벤트(최신순, keep 건) → 증적 파일
    lines = _header_lines(ctx, snap, status, n, u)
    if suspended:
        lines.append(f"우회 스크립트 {', '.join(suspended)} 적용 중 → 증적 전용 행, 판정 영향 없음")
    lines.extend(problem_lines)
    lines.extend(verdict_notes)
    seen_before = set(ctx.state.get("seen") or [])
    ordered = sorted(classified, key=lambda c: (_event_ts_ms(c[0]), _event_seq(c[0])), reverse=True)
    new_keys: list[str] = []
    shown = 0
    for e, _st, _src, extra in ordered:
        key = _event_key(e)
        new_keys.append(key)
        if shown >= rules.keep:
            continue
        lines.extend(_event_lines(e, key not in seen_before, extra, skew))
        shown += 1
    files = _snapshot_files(snap, names)
    jsonl = [f for f in files if f.endswith(".jsonl")]
    lines.append("증적 파일: " + ", ".join(jsonl) if jsonl else NO_EVIDENCE_FILE)
    known = set(new_keys)
    ctx.state["seen"] = (new_keys + [k for k in (ctx.state.get("seen") or []) if k not in known])[:SEEN_LIMIT]
    ctx.state["last_seq"] = max([_event_seq(e) for e in (_get(snap, "events", None) or [])] + [_int(ctx.state.get("last_seq"), 0, 0)])
    data = _result_data(snap, status, names, n, u, counts, tags_top, files)
    return CheckResult(status=final, summary=summary, evidence=lines, data=data)


# --- hook.probe ----------------------------------------------------------------

def _elapsed_ms(start: Any, end: Any) -> int | None:
    """ISO 8601 문자열 또는 epoch(초·밀리초) 두 시각의 차이(ms). 해석 불가 → None."""

    def to_ms(value: Any) -> float | None:
        if value is None:
            return None
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            v = float(value)
            return v if v > 1e11 else v * 1000
        try:
            return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp() * 1000
        except ValueError:
            return None

    a, b = to_ms(start), to_ms(end)
    if a is None or b is None:
        return None
    return max(0, int(round(b - a)))


@register("hook.probe", "후킹 탐지 프로브 (MASTG-TEST-0341/0354): 민감 API 후킹 성공 여부와 방어 반응", ("android", "ios"))
@_safe
def hook_probe(ctx: CheckContext, params: dict[str, Any]) -> CheckResult:
    svc, status, err = _preamble(ctx, probe=True)
    if err is not None:
        return err
    platform = ctx.target.platform
    script = str(params.get("script") or f"hook_detection_probe_{platform}").strip()
    targets = _str_list(params.get("targets")) or list(PROBE_TARGETS.get(platform, []))
    grace = _int(params.get("grace_seconds"), PROBE_DEFAULTS["grace_seconds"], 1)
    delay = _int(params.get("delay_seconds"), PROBE_DEFAULTS["delay_seconds"], 0)
    keep = _int(params.get("keep"), DEFAULT_KEEP, KEEP_RANGE[0], KEEP_RANGE[1])
    auto_load = bool(params.get("auto_load", False))
    names, err = _resolve_scripts(svc, [script], platform)
    if err is not None:
        return err
    name = names[0]
    catalogue = _catalogue(svc)
    entry = next((e for e in catalogue if str(e.get("name")) == name), {})
    raw_states = svc.ensure_loaded([name], {"targets": list(targets), "grace_seconds": grace}) or {}
    state = str(raw_states.get(name, "pending"))
    snap = svc.snapshot([name])
    session_id = str(_get(snap, "session_id") or status.get("session_id") or "")
    _sync_state(ctx.state, session_id)
    attached = _int(_get(snap, "attached_seconds"), 0, 0)
    signals = _get(snap, "signals")
    outcome = str(_get(signals, "probe_outcome") or "pending")
    shown_targets = ", ".join(_short_api(t) for t in targets[:6]) + ("…" if len(targets) > 6 else "")
    header = [f"{since_line(ctx.state)} | 세션 {session_id or '없음'} | 관측 {attached}초 | 프로브 {name} {_SCRIPT_STATE_KO.get(state, state)}",
              f"대상 API {len(targets)}종: {shown_targets}"]
    files = _snapshot_files(snap, [name])
    base_counts = {"fail": 0, "review": 0, "pass": 0, "other": 0}
    data = _result_data(snap, status, [name], 0, 0, base_counts, {}, files)
    if _get(signals, "startup_terminated") and outcome not in ("terminated", "callbacks"):
        # 프로브 전에 앱이 부착 직후 세션을 끝냈다: MASTG-TEST-0341/0354 가 찾는 가장 강한 대응 (RESILIENCE-10 의 긍정 결과, SEM-08)
        last = _get(signals, "last_detach")
        last = dict(last) if isinstance(last, dict) else {}
        detail = f"세션 종료 reason={last.get('reason') or 'process-terminated'}"
        crash = last.get("crash_summary") or last.get("crash")
        if crash:
            detail += f", 크래시 요약: {_cut(crash, 120)}"
        return passed(STARTUP_TERMINATED_PROBE, header + [detail], **data)
    if state == "disabled":
        return skipped("프로브 스크립트 hooks.disabled → 후킹 탐지 프로브 미수행")
    if state == "error":
        return errored(f"프로브 스크립트 적용 실패: {_error_reason(entry)}", header + [f"[{name}] 적용 실패: {_error_reason(entry)}"], **data)
    loaded = state == "loaded" or bool(_get(snap, "probe_active")) or outcome in ("terminated", "callbacks", "silent")
    if not loaded:
        if state == "unloaded":            # 운영자가 해제한 프로브는 자동으로 다시 적용하지 않는다
            return review(PROBE_NOT_LOADED, header + [f"[{name}] 수동 해제됨 (xraygun hooks load {name})"], **data)
        if auto_load:
            notes: list[str] = []
            requested = ctx.state.get("probe_requested")
            if isinstance(requested, dict) and requested.get("session") == session_id and not requested.get("error"):
                waits = _int(requested.get("waits"), 0, 0) + 1
                if waits <= PROBE_REQUEST_WAITS:
                    requested["waits"] = waits
                    return review("프로브 적용 대기 → 다음 주기에 콜백·세션 종료 여부 재평가",
                                  header + [f"프로브 적용 요청 {requested.get('ts') or '-'} → 적용 대기 ({waits}/{PROBE_REQUEST_WAITS}주기)"],
                                  **data)
                notes.append(f"프로브 적용 요청 {requested.get('ts') or '-'} 이후 {PROBE_REQUEST_WAITS}주기 미적용 → 다시 요청")
            elif isinstance(requested, dict) and requested.get("error"):
                notes.append(f"프로브 적용 요청 실패: {requested.get('error')} → 조건 충족 시 다시 요청")
            ctx.state.pop("probe_requested", None)
            gate = bool(svc.probe_gate())
            if gate and attached >= delay:
                record: dict[str, Any] = {"session": session_id, "ts": now_iso(), "waits": 0, "error": None}
                ctx.state["probe_requested"] = record
                try:
                    pending = _call_command(svc, "probe", params={"targets": list(targets), "grace_seconds": grace})
                except Exception as e:  # noqa: BLE001 - 동기 실행 경로의 거부(409 등)
                    record["error"] = _command_error_text(e)
                    pending = None
                _watch_command(pending, record)
                if record.get("error"):
                    return review(f"프로브 자동 적용 요청 실패({record['error']}) → 다음 주기에 다시 요청", header + notes, **data)
                return review("프로브 자동 적용 요청 → 다음 주기에 콜백·세션 종료 여부 평가",
                              header + notes + [f"프로브 자동 적용 요청 (관측 {attached}초, 지연 {delay}초 충족, 관측 스크립트 로드 완료)"],
                              **data)
            why = f"관측 {attached}초 < 지연 {delay}초" if gate else "관측 스크립트 로드 미완료"
            return review(f"프로브 자동 적용 대기({why}) → 조건 충족 후 자동 적용", header + notes, **data)
        return review(PROBE_NOT_LOADED, header + [f"[{name}] 수동 적용 대상 (xraygun hooks load {name})"], **data)

    events = [e for e in (_get(snap, "events", None) or []) if str(_get(e, "script")) == name]
    findings = [e for e in events if _event_kind(e) == "finding" and str(_get(e, "status") or "").lower() == "fail"]
    callbacks = [e for e in events if _event_kind(e) == "evidence" and "probe-callback" in _event_tags(e)]
    apis: list[str] = []
    for e in findings + callbacks:
        api = _short_api(_get(e, "api") or "")
        if api and api not in apis:
            apis.append(api)
    n_callbacks = sum(_event_count(e) for e in callbacks) or len(findings)
    lines = list(header)
    seen_before = set(ctx.state.get("seen") or [])
    ordered = sorted(events, key=lambda e: (_event_ts_ms(e), _event_seq(e)), reverse=True)
    new_keys = [_event_key(e) for e in ordered]
    skew = _int(_get(snap, "skew_ms"), 0)
    for e in ordered[:keep]:
        if _event_kind(e) in ("evidence", "finding"):
            lines.extend(_event_lines(e, _event_key(e) not in seen_before, [], skew))
    probe_jsonl = [f for f in files if f.endswith(".jsonl")]
    lines.append("증적 파일: " + ", ".join(probe_jsonl) if probe_jsonl else NO_EVIDENCE_FILE)
    known = set(new_keys)
    ctx.state["seen"] = (new_keys + [k for k in (ctx.state.get("seen") or []) if k not in known])[:SEEN_LIMIT]
    ctx.state["last_seq"] = max([_event_seq(e) for e in events] + [_int(ctx.state.get("last_seq"), 0, 0)])
    counts = {"fail": n_callbacks, "review": 0, "pass": 0,
              "other": sum(_event_count(e) for e in events if e not in findings and e not in callbacks)}
    data = _result_data(snap, status, [name], sum(_event_count(e) for e in events), len(events), counts, _top_tags(events), files)
    if outcome == "terminated":
        last = _get(signals, "last_detach")
        last = dict(last) if isinstance(last, dict) else {}
        reason = str(last.get("reason") or "process-terminated")
        ms = _elapsed_ms(_get(signals, "probe_loaded_at"), last.get("ts"))
        ms_text = f"{ms}ms" if ms is not None else f"{grace}초 이내"
        detail = f"세션 종료 reason={reason}"
        crash = last.get("crash_summary") or last.get("crash")
        if crash:
            detail += f", 크래시 요약: {_cut(crash, 120)}"
        lines.insert(2, detail)
        if ms is not None and ms > grace * 1000:          # 스펙 유예 밖의 종료는 프로브에 대한 반응으로 단정하지 않는다
            return review(f"프로브 적용 {ms // 1000}초 후 세션 종료(reason={reason}, 유예 {grace}초 초과) → 방어 대응으로 단정 불가, "
                          f"재부착 후 프로브 재적용", lines, **data)
        return passed(f"프로브 적용 직후 세션 종료(reason={reason}, {ms_text}) → 방어 대응 관측 (우회 가능성은 별도 평가)", lines, **data)
    if findings or callbacks or outcome == "callbacks":
        lines.insert(2, PROBE_TELEMETRY_NOTE)
        apis_text = ", ".join(apis[:3]) if apis else "대상 API"
        return failed(f"민감 API {apis_text} 후킹 성공, 콜백 데이터 수신 {n_callbacks}건 → 런타임 무결성 검증 부재", lines, **data)
    if outcome == "silent":
        return review(PROBE_SILENT, lines, **data)
    return review(f"프로브 적용 후 콜백 대기(유예 {grace}초) → 세션 종료·민감 API 호출 여부 관찰 중", lines, **data)


__all__ = ["hook_observe", "hook_probe", "PROBE_TARGETS", "PROBE_DEFAULTS", "DEFAULT_SUMMARIES", "DEFAULT_ABSENT_SUMMARY", "STATUS_ORDER",
           "STARTUP_TERMINATED_SUMMARY", "STARTUP_TERMINATED_PROBE", "PACKAGE_MISSING_SKIP", "PARTIAL_SUMMARY"]
