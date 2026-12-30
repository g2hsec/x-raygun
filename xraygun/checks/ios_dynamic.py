"""iOS 동적 점검 (libimobiledevice 백엔드 `checks.ios.Ios` 또는 시뮬레이션 `DemoIos`).

탈옥 없이 가능한 범위(기기 정보, 설치 앱 목록, 시스템 로그 표본, 스크린샷)를 대상으로 한다.
"""
from __future__ import annotations

import functools
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

# 공통 민감 패턴·증적 표기·집계 시각 재사용
from .adb import _ALIKE_LOG, SQL_LABEL, _count_owned, _drop_removed, alike_lines, column_note, found_names, pair_label, pair_note, raw_pairs, searched_names, show_line, since_line, sql_fields, value_spans
from .base import CheckContext, CheckResult, errored, evidence_relpath, failed, register, review, skipped, supported
from .ios import DDI_MARKERS, IosError, filter_syslog
from .ios_static import resolve_bundle


def _safe(fn: Callable[[CheckContext, dict], Any]) -> Callable[[CheckContext, dict], Any]:
    """플러그인 내부 예외를 errored 결과로 변환한다 (백엔드 오류·예상 밖 예외 모두 엔진 밖으로 내보내지 않음)."""

    @functools.wraps(fn)
    def wrapper(ctx: CheckContext, params: dict) -> Any:
        try:
            return fn(ctx, params)
        except IosError as e:
            return errored(f"libimobiledevice 명령 실패: {e}")
        except Exception as e:  # noqa: BLE001
            return errored(f"플러그인 내부 오류({fn.__name__}): {type(e).__name__}: {e}")

    return wrapper

# 탈옥 스토어·도구의 번들 ID (소문자) 와 표시명. 일반 명사와 겹치는 이름(zebra, odyssey, chimera, electra)은 번들 ID 로만 인정.
JAILBREAK_BUNDLE_IDS: dict[str, str] = {
    "com.saurik.cydia": "Cydia",
    "org.coolstar.sileostore": "Sileo",
    "org.coolstar.sileo": "Sileo",
    "org.coolstar.sileonightly": "Sileo",
    "xyz.willy.zebra": "Zebra",
    "com.opa334.dopamine": "Dopamine",
    "science.xnu.undecimus": "unc0ver",
    "org.coolstar.odyssey": "Odyssey",
    "org.coolstar.taurine": "Taurine",
    "com.electrateam.chimera": "Chimera",
    "com.electrateam.electra": "Electra",
    "org.palera1n.loader": "palera1n",
    "com.tigisoftware.filza": "Filza",
    "ws.hbang.terminal": "NewTerm",
}
# 번들 ID 에 포함되면 탈옥 도구로 보는 고유 토큰 (일반 명사 "jailbreak" 는 탈옥 탐지 라이브러리·점검 앱과 겹치므로 제외)
JAILBREAK_ID_TOKENS: tuple[str, ...] = ("cydia", "sileo", "dopamine", "undecimus", "unc0ver", "taurine", "palera1n",
                                        "checkra1n", "filza")
# 표시명 단독 일치를 인정하는 고유명 (zebra·odyssey·chimera·electra 는 일반 앱 이름과 겹치므로 제외)
JAILBREAK_NAMES: set[str] = {"cydia", "sileo", "dopamine", "unc0ver", "taurine", "palera1n", "checkra1n", "filza", "newterm"}
# 탈옥 없이 동작하는 사이드로드 도구 (permasign 설치기): 별도 표기하고 탈옥 판정에서 제외
SIDELOAD_BUNDLE_IDS: dict[str, str] = {"com.opa334.trollstore": "TrollStore"}
SIDELOAD_ID_TOKENS: tuple[str, ...] = ("trollstore",)

_BACKEND_ERRORS = (IosError, OSError, RuntimeError, ValueError)

# 결과 data 에 남기는 기기·앱 정보 (전화번호·IMEI·IMSI·ICCID·MEID 등 점검에 쓰지 않는 식별자는 제외)
DEVICE_INFO_KEYS: tuple[str, ...] = ("ProductType", "ProductName", "ProductVersion", "BuildVersion", "DeviceName", "DeviceClass",
                                     "HardwareModel", "CPUArchitecture", "ModelNumber", "ActivationState", "PasswordProtected")
DEVICE_ID_KEYS: tuple[str, ...] = ("UniqueDeviceID", "SerialNumber", "WiFiAddress", "BluetoothAddress")
APP_INFO_KEYS: tuple[str, ...] = ("CFBundleIdentifier", "CFBundleShortVersionString", "CFBundleVersion", "CFBundleDisplayName",
                                  "CFBundleName", "CFBundleExecutable", "ApplicationType", "MinimumOSVersion", "SignerIdentity")

# 프로세스명 출처 표시
PROCESS_SOURCE_KO: dict[str, str] = {"bundle": "번들 CFBundleExecutable", "extra": "target.extra.process",
                                     "device": "기기 설치 앱 목록", "package": "패키지명 추정"}

# unified logging 의 비공개 값 마스킹 토큰: 로깅 프로파일 없이는 os_log 동적 인자가 <private> 또는 <mask.hash: '...'> 로 치환된다
MASK_TOKEN_RX = re.compile(r"<private>|<mask\.hash:\s*'[^']*'>")
_SEPARATOR_TAIL_RX = re.compile(r"[:=](?:bearer|basic|token)?$", re.I)
_NOISE_RX = re.compile(r"[\s\"'`,;.)\]}]+")

# ios.screenshot: iOS 17 이상은 screenshotr 가 lockdownd 서비스로 노출되지 않아 idevicescreenshot 으로 캡처할 수 없다
IOS17_SCREENSHOT_NOTE = ("iOS 17 이상은 libimobiledevice screenshotr 미지원(personalized DDI + RSD 터널 필요) → "
                         "pymobiledevice3 developer dvt screenshot 또는 수동 캡처")
DDI_HINT = "개발자 디스크 이미지(DeveloperDiskImage) 마운트와 페어링 상태 확인"


def _get_ios(ctx: CheckContext) -> tuple[Any, CheckResult | None]:
    if ctx.target.platform != "ios":
        return None, skipped("iOS 대상에서만 수행")
    ios = ctx.ios
    if ios is None:
        return None, skipped("iOS 백엔드가 설정되지 않음 (target.device 확인)")
    ok, why = ios.available()
    if not ok:
        return None, errored(f"libimobiledevice 사용 불가: {why}")
    return ios, None


def _installed_apps(ios: Any, options: tuple[str, ...] = ("list_all", "list_user")) -> tuple[list[dict[str, Any]], str]:
    """설치 앱 목록. list_all(사용자+시스템 앱, 탈옥 스토어 포함)을 조회하고 실패 시에만 다음 옵션으로 대체.

    반환: (앱 목록, 오류 메시지; 모든 옵션이 실패했을 때만 비어 있지 않음).
    """
    err = ""
    for opt in options:
        try:
            raw = ios.installed_apps(opt) or []
        except _BACKEND_ERRORS as e:
            err = str(e)
            continue
        apps: list[dict[str, Any]] = []
        seen: set[str] = set()
        for app in raw:
            if not isinstance(app, dict):
                continue
            bid = str(app.get("CFBundleIdentifier") or "")
            if bid and bid not in seen:
                seen.add(bid)
                apps.append(app)
        return apps, ""
    return [], err


def _find_app(apps: list[dict[str, Any]], bundle_id: str) -> dict[str, Any] | None:
    for app in apps:
        if str(app.get("CFBundleIdentifier") or "") == bundle_id:
            return app
    return None


def _lookup_installed_app(ctx: CheckContext, bundle_id: str) -> dict[str, Any] | None:
    """기기 설치 앱 목록(ideviceinstaller)에서 번들 ID 에 해당하는 항목. 백엔드가 없거나 실패하면 None."""
    ios = ctx.ios
    if ios is None or not hasattr(ios, "installed_apps"):
        return None
    try:
        apps, _err = _installed_apps(ios)
    except Exception:  # noqa: BLE001 - 보조 조회 실패는 다음 후보로 넘어간다
        return None
    return _find_app(apps, bundle_id)


def resolve_process_name(ctx: CheckContext, apps: list[dict[str, Any]] | None = None) -> str:
    """로그 필터용 프로세스명 (idevicesyslog -p 는 CFBundleExecutable 과 정확히 일치해야 한다).

    우선순위: 번들(app_dir/ipa) CFBundleExecutable > target.extra.process > 기기 설치 앱 목록의 CFBundleExecutable
    (apps 가 주어지면 그 목록, 아니면 ctx.ios 로 조회) > 번들 ID 의 마지막 요소(추정). 확정된 이름은 ctx.state["process"] 에
    캐시하고, 추정 이름은 다음 실행에서 다시 조회하도록 캐시하지 않는다. 출처는 ctx.state["process_source"] 에 남긴다.
    """
    state = ctx.state if isinstance(ctx.state, dict) else None
    if state:
        cached = state.get("process")
        if cached:
            return str(cached)
    name, source = "", ""
    if ctx.target.app_dir or ctx.target.ipa:
        try:
            name, source = resolve_bundle(ctx).executable_name, "bundle"
        except Exception:  # noqa: BLE001 - 번들 미해석 시 다음 후보 사용
            name = ""
    if not name:
        extra = str((ctx.target.extra or {}).get("process") or "")
        if extra:
            name, source = extra, "extra"
    pkg = str(ctx.target.package or "")
    if not name and pkg:
        app = _find_app(apps, pkg) if apps is not None else _lookup_installed_app(ctx, pkg)
        exe = str((app or {}).get("CFBundleExecutable") or "")
        if exe:
            name, source = exe, "device"
    if not name and pkg:
        name, source = pkg.rsplit(".", 1)[-1], "package"
    if state is not None:
        state["process_source"] = source
        if name and source != "package":
            state["process"] = name
    return name


def _process_label(ctx: CheckContext, process: str) -> str:
    """증적용 프로세스 표기. 추정 이름에는 출처를 병기한다."""
    if not process:
        return "전체"
    source = ctx.state.get("process_source") if isinstance(ctx.state, dict) else ""
    return f"{process} ({PROCESS_SOURCE_KO['package']})" if source == "package" else process


def _app_version(app: dict[str, Any]) -> str:
    ver = app.get("CFBundleShortVersionString") or app.get("CFBundleVersion") or ""
    return f" {ver}" if ver else ""


def jailbreak_indicators(apps: list[dict[str, Any]]) -> list[str]:
    """설치 앱 목록에서 탈옥 스토어·도구 흔적을 찾는다 (사이드로드 도구는 제외, sideload_indicators 참조).

    번들 ID 사전 일치 > 번들 ID 의 고유 토큰 > 표시명 단독 일치(고유명만). 일반 명사와 겹치는 이름(Zebra·Odyssey·Chimera·Electra)은
    번들 ID 로만 인정한다.
    """
    ev: list[str] = []
    for app in apps:
        bid = str(app.get("CFBundleIdentifier") or "")
        name = str(app.get("CFBundleDisplayName") or app.get("CFBundleName") or "")
        low = bid.lower()
        if low in SIDELOAD_BUNDLE_IDS or any(tok in low for tok in SIDELOAD_ID_TOKENS):
            continue
        label = JAILBREAK_BUNDLE_IDS.get(low)
        if not label and any(tok in low for tok in JAILBREAK_ID_TOKENS):
            label = name or bid
        if not label and name.strip().lower() in JAILBREAK_NAMES:
            label = name
        if label:
            ev.append(f"탈옥 앱 번들: {bid} ({label}{_app_version(app)})")
    return ev


def sideload_apps(apps: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """탈옥 없이 동작하는 사이드로드 도구(TrollStore) 목록: [(번들 ID, 표시명·버전)]."""
    found: list[tuple[str, str]] = []
    for app in apps:
        bid = str(app.get("CFBundleIdentifier") or "")
        low = bid.lower()
        label = SIDELOAD_BUNDLE_IDS.get(low)
        if not label and any(tok in low for tok in SIDELOAD_ID_TOKENS):
            label = str(app.get("CFBundleDisplayName") or app.get("CFBundleName") or bid)
        if label:
            found.append((bid, f"{label}{_app_version(app)}"))
    return found


def sideload_indicators(apps: list[dict[str, Any]]) -> list[str]:
    """사이드로드 도구 흔적의 증적 줄. 탈옥 판정에는 포함하지 않고 정보로만 기록한다."""
    return [f"사이드로드 도구(비탈옥): {bid} ({label})" for bid, label in sideload_apps(apps)]


def _evidence_base(ctx: CheckContext) -> Path:
    return Path(ctx.evidence_dir or ctx.target.evidence_dir or os.path.join(tempfile.gettempdir(), "xraygun"))


def _evidence_relpath(ctx: CheckContext, path: str | Path) -> str:
    """evidence_dir 기준 상대 경로(POSIX 구분자): 공통 헬퍼 base.evidence_relpath 에 컨텍스트의 증적 디렉터리를 넘기는 별칭."""
    return evidence_relpath(_evidence_base(ctx), path)


def _plain(v: Any) -> str:
    if v is True:
        return "true"
    if v is False:
        return "false"
    return str(v)


def _device_data(info: dict[str, Any]) -> dict[str, str]:
    """상태 파일·API 페이로드·리포트에 남길 기기 정보 (허용 목록 키만)."""
    return {k: _plain(info[k]) for k in DEVICE_INFO_KEYS + DEVICE_ID_KEYS if k in info and (k in DEVICE_INFO_KEYS or info[k])}


def _app_data(app: dict[str, Any] | None) -> dict[str, str] | None:
    return {k: _plain(app[k]) for k in APP_INFO_KEYS if k in app} if app else None


# --- 민감정보 스캔 (unified logging 마스킹 토큰 인식) ---------------------------------


def _masked_only(line: str, start: int, end: int, tokens: list[tuple[int, int]]) -> bool:
    """일치 구간(start..end)의 값 부분이 마스킹 토큰뿐인지.

    구간에 걸친 토큰 부분을 제거한 나머지가 비어 있거나 키·구분자(`password=`, `Authorization: Bearer`)로 끝나면 값이 노출되지
    않은 일치로 본다. `password=<private>abc` 처럼 토큰 외의 값이 남으면 노출로 본다.
    """
    overlap = sorted((max(s, start), min(e, end)) for s, e in tokens if s < end and e > start)
    if not overlap:
        return False
    pieces: list[str] = []
    pos = start
    for s, e in overlap:
        pieces.append(line[pos:s])
        pos = e
    pieces.append(line[pos:end])
    rest = _NOISE_RX.sub("", "".join(pieces))
    return rest == "" or _SEPARATOR_TAIL_RX.search(rest) is not None


def scan_syslog_sensitive(lines: list[str], patterns: list[dict[str, str]] | None = None,
                          max_hits: int = 30) -> tuple[list[str], int]:
    """로그 줄의 민감 패턴 스캔. 증적 형식은 adb.scan_sensitive 와 같은 `[desc] <줄 원문>`.

    값 부분이 unified logging 마스킹 토큰(<private>, <mask.hash: '...'>)뿐인 일치는 값이 노출되지 않았으므로 증적(hit)에서
    제외하고 private_hits 로 센다. 기본 패턴이면 이름과 값, INSERT·REPLACE 문의 비밀 컬럼에 적힌 값도 adb.scan_sensitive 와 같은 규칙으로 본다.
    반환: (증적 목록(최대 max_hits), private_hits).
    """
    compiled = [(re.compile(p["regex"]), p["desc"]) for p in patterns or ()]
    hits: list[str] = []
    private = 0
    # 마스킹 토큰 안의 따옴표가 값의 끝으로 읽히지 않게 같은 길이의 표기로 바꾼다
    plain = [MASK_TOKEN_RX.sub(lambda m: f"<{'_' * (len(m.group()) - 2)}>", line) for line in lines] if not patterns else lines
    fields = sql_fields(plain) if not patterns else {}
    for number, line in enumerate(lines):
        tokens = [(m.start(), m.end()) for m in MASK_TOKEN_RX.finditer(line)]
        # (종류, 시작, 끝, 평문 비밀값인지). 암호문과 해시로 보이는 값은 alike_lines 가 따로 적는다
        found = [(desc, m.start(), m.end(), True) for rx, desc in compiled for m in rx.finditer(line) if m.end() > m.start()]
        if not patterns:
            found += [(f"{SQL_LABEL}: {column}", start, end, column_note(column, value) == "") for column, value, start, end in fields.get(number, ())]
            found += [(pair_label(noun), start, end, pair_note(noun, name, value, prose) == "") for noun, name, value, prose, start, end in raw_pairs(plain[number])]
            found += [(desc, start, end, True) for desc, start, end in value_spans(line)]
        masked = [bool(tokens) and _masked_only(line, start, end, tokens) for _, start, end, _ in found]
        private += sum(masked)
        shown = [(desc, start, end) for (desc, start, end, secret), hidden in zip(found, masked) if secret and not hidden]
        if shown and len(hits) < max_hits:
            hits.append(f"[{shown[0][0]}] {show_line(line, *min((start, end) for _, start, end in shown))}")
    return hits, private


# --- 플러그인 ---------------------------------------------------------------

@register("ios.device_info", "기기 정보·앱 설치 상태 수집 (정보성)", ("ios",))
@_safe
def device_info(ctx: CheckContext, params: dict) -> Any:
    ios, r = _get_ios(ctx)
    if r:
        return r
    try:
        info = ios.info() or {}
    except _BACKEND_ERRORS as e:
        return errored(f"ideviceinfo 실패: {e}")
    if not isinstance(info, dict):
        info = {}
    ev: list[str] = []
    for key in ("ProductType", "ProductName", "ProductVersion", "BuildVersion", "DeviceName", "CPUArchitecture",
                "ModelNumber", "ActivationState", "PasswordProtected"):
        if key in info:
            ev.append(f"{key}={_plain(info[key])}")
    for key in DEVICE_ID_KEYS:
        if info.get(key):
            ev.append(f"{key}={_plain(info[key])}")
    if info.get("PasswordProtected") is False:
        ev.append("기기 패스코드 미설정 → 데이터 보호 클래스(Complete 등)의 보호 효과 제한")
    device = _device_data(info)
    pkg = ctx.target.package or ""
    apps, err = _installed_apps(ios)
    if err and not apps:
        ev.append(f"설치 앱 목록 조회 실패: {err}")
        return review("기기 정보 수집 완료, 설치 앱 목록 조회 불가 → ideviceinstaller 설치·페어링 상태 확인", ev,
                      device=device, app=None)
    app = _find_app(apps, pkg) if pkg else None
    if app is None:
        ev.append(f"앱 {pkg or '?'} 미설치 (설치 앱 {len(apps)}개 중 없음)")
        return review(f"대상 앱 {pkg or '?'} 미설치 → 설치 후 재점검 (기기 정보 수집 완료)", ev,
                      device=device, app=None, installed=len(apps))
    ev.append(f"앱 {pkg}: 버전 {app.get('CFBundleShortVersionString', '?')} ({app.get('CFBundleVersion', '?')}), "
              f"표시명 {app.get('CFBundleDisplayName', '?')}, 실행파일 {app.get('CFBundleExecutable', '?')}")
    return review("기기 정보·앱 설치 상태 수집 완료 → 판정 없음 (정보 항목)", ev,
                  device=device, app=_app_data(app), installed=len(apps))


def _judge_syslog(lines: list[str]) -> tuple[list[str], list[str]]:
    hits = scan_syslog_sensitive(lines, max_hits=len(lines))[0]
    return hits, alike_lines(lines, hits)


@register("ios.syslog_sensitive", "idevicesyslog 표본에서 민감정보 노출 모니터링 (주기 실행 권장)", ("ios",))
@_safe
def syslog_sensitive(ctx: CheckContext, params: dict) -> Any:
    """evidence_only: true 는 로그 노출 자체를 다른 항목에서 판정할 때 쓴다. 일치한 줄은 증적으로 두고 확인필요로 보고한다."""
    ios, r = _get_ios(ctx)
    if r:
        return r
    since = since_line(ctx.state)   # 누적 수치의 기준 시각 (첫 실행에 기록, 초기화 시 재시작) → 모든 결과의 첫 증적 줄
    process = resolve_process_name(ctx)
    seconds = float(params.get("seconds", 4))
    try:
        text = ios.syslog_sample(seconds=seconds, process=process or None) or ""
    except _BACKEND_ERRORS as e:
        return errored(f"로그 표본 수집 실패: {e}", [since])
    # 도구 상태 줄([connected] 등)·빈 줄은 스캔 라인에 세지 않는다 (백엔드가 제거하지 않았더라도)
    lines = filter_syslog(text).splitlines()
    patterns = params.get("patterns")
    hits, private_new = scan_syslog_sensitive(lines, patterns)
    _drop_removed(ctx.state, _judge_syslog)
    recent, alike = list(ctx.state.get("recent", [])), list(ctx.state.get("alike", []))          # alike: 아는 값과 같지만 확정할 수 없는 줄
    if not patterns:
        more = alike_lines(lines, [*recent, *hits, *alike])
        _count_owned(ctx.state, hits, more)
        shown = {hit.partition("] ")[2] for hit in hits}
        ctx.state["alike"] = alike = ([hit for hit in alike if hit.partition("] ")[2] not in shown] + more)[-int(params.get("keep", 30)):]
    total = int(ctx.state.get("total_hits", 0)) + len(hits)
    ctx.state["total_hits"] = total
    private_total = int(ctx.state.get("private_hits", 0)) + private_new
    ctx.state["private_hits"] = private_total
    recent = (recent + hits)[-int(params.get("keep", 30)):]
    ctx.state["recent"] = recent
    scanned = int(ctx.state.get("scanned", 0)) + len(lines)
    ctx.state["scanned"] = scanned
    samples = int(ctx.state.get("samples", 0)) + 1
    ctx.state["samples"] = samples
    label = _process_label(ctx, process)
    ev = [since, f"프로세스 {label}, 표본 {samples}회({seconds:g}초), 스캔 라인 {scanned}, 누적 탐지 {total}건"]
    if private_total:
        ev.append(f"비공개(<private>) 마스킹 {private_total}건 → 로깅 프로파일 미설치 시 값 확인 불가")
    ev += recent + alike
    data = {"process": process, "private": private_total}
    if total:
        found = f"지정 패턴({found_names(recent) or searched_names(patterns)}) 일치" if patterns else "민감정보 추정 문자열"
        if params.get("evidence_only"):
            return review(f"시스템 로그에 {found} {total}건 (신규 {len(hits)}건) → 값의 용도와 전송 여부 확인", ev, new=len(hits), total=total, **data)
        return failed(f"시스템 로그에 {found} {total}건 (신규 {len(hits)}건) → 로그를 통한 {'해당 내용' if patterns else '민감정보'} 노출", ev,
                      new=len(hits), total=total, **data)
    if alike:
        return review(f"{_ALIKE_LOG} {len(alike)}건 → 값의 뜻 수동 확인", ev, new=0, total=0, alike=len(alike), **data)
    searched = f"지정 패턴({searched_names(patterns)})" if patterns else "민감정보 패턴"
    if private_total:
        return review(f"{searched if patterns else '민감정보 키'} {private_total}건의 값이 unified logging 마스킹(<private>)으로 비공개 → 노출 여부 미확정, "
                      "로깅 프로파일(os_log 비공개 데이터 공개) 설치 후 재점검", ev, new=0, total=0, **data)
    if scanned == 0:
        ev.append("수집된 로그 줄 없음 (앱 미실행, 프로세스명 불일치 또는 idevicesyslog 연결 문제 가능성)")
        return review(f"로그 표본 {samples}회 모두 0라인 → 판정 보류, idevicesyslog 연결 상태와 프로세스명({label}) 확인 후 "
                      "앱 실행 상태에서 재점검", ev, new=0, total=0, scanned=0, **data)
    return supported(f"표본 {samples}회(스캔 {scanned}라인)에서 {searched} 없음 → 관측한 구간에서 {'해당 로그' if patterns else '노출'} 미발견, 민감 기능 수행 중의 로그로 확정",
                     ev, new=0, total=0, **data)


@register("ios.jailbreak_detection", "탈옥 흔적(탈옥 스토어 번들)과 앱 로그 활성 여부 수집 (탈옥 탐지 동작의 확인 자료)", ("ios",))
@_safe
def jailbreak_detection(ctx: CheckContext, params: dict) -> Any:
    """로그를 남기는 앱도 경고나 기능 제한을 할 수 있고, 재부팅으로 탈옥이 풀린 기기에도 탈옥 스토어는 남는다. 사실만 모으고 판정은 점검자가 한다."""
    ios, r = _get_ios(ctx)
    if r:
        return r
    apps, err = _installed_apps(ios)
    if err and not apps:
        return errored(f"설치 앱 목록 조회 실패: {err}")
    indicators = jailbreak_indicators(apps)
    sideload = sideload_indicators(apps)
    process = resolve_process_name(ctx, apps=apps)
    active = False
    log_note = ""
    if process:
        try:
            sample = ios.syslog_sample(seconds=float(params.get("seconds", 2)), process=process) or ""
            # 도구 상태 줄([connected] 등)은 앱 로그가 아니다
            active = bool(filter_syslog(sample, process).strip())
        except _BACKEND_ERRORS as e:
            log_note = f"로그 표본 수집 실패: {e}"
        state = f"앱 로그: {'활성' if active else '미관측'} (프로세스 {_process_label(ctx, process)})"
    else:
        state = "앱 로그: 프로세스명 미확정 (번들 ID·app_dir/ipa 미설정) → 앱 실행 여부 판단 보류"
    data = {"sideload": [bid for bid, _label in sideload_apps(apps)]}
    if not indicators:
        note = f", 사이드로드 도구 {len(sideload)}개는 탈옥 지표에서 제외" if sideload else ""
        ev = [f"설치 앱 {len(apps)}개 중 탈옥 스토어·도구 번들 없음{note}"] + sideload + [state] + ([log_note] if log_note else [])
        return review("설치 앱 목록에 탈옥 흔적 없음 → 탈옥 탐지 동작은 탈옥 기기에서 재점검", ev, jailbroken=False, active=active,
                      **data)
    ev = indicators + sideload + [state] + ([log_note] if log_note else [])
    if not process:
        return review("탈옥 흔적이 있는 기기, 대상 앱 프로세스명 미확정 → 앱 실행 여부와 탐지 동작 수동 확인", ev,
                      jailbroken=True, active=False, **data)
    if log_note:
        return review("탈옥 흔적이 있는 기기, 로그 표본 수집 실패 → idevicesyslog 연결 확인 후 재점검", ev,
                      jailbroken=True, active=False, **data)
    if active:
        return review("탈옥 흔적이 있는 기기에서 앱 로그 활성 → 현재 탈옥 상태인지, 경고·차단·기능 제한이 있는지 화면에서 확인", ev,
                      jailbroken=True, active=True, **data)
    return review("탈옥 기기에서 앱 로그 미관측 → 탐지로 종료된 것인지 단순 미실행인지 앱을 실행해 확인", ev,
                  jailbroken=True, active=False, **data)


def _product_major(ctx: CheckContext, ios: Any, refresh: bool = False) -> tuple[int | None, str]:
    """기기 iOS 주 버전. ProductVersion 은 상태에 1회 캐시한다 (조회 실패 시 (None, '') 이고 다음 실행에서 재조회)."""
    version = ctx.state.get("product_version")
    if refresh or not isinstance(version, str) or not version:
        try:
            version = str(ios.info("ProductVersion") or "").strip()
        except _BACKEND_ERRORS:
            version = ""
        ctx.state["product_version"] = version
    m = re.match(r"(\d+)", version)
    return (int(m.group(1)) if m else None), version


def _screenshot_unsupported(ctx: CheckContext, version: str, ev: list[str]) -> CheckResult:
    """iOS 17 이상: 상태 플래그를 세워 다음 주기부터 캡처를 시도하지 않는다 (결과는 동일한 확인필요)."""
    ctx.state["unsupported"] = True
    ctx.state["product_version"] = version
    return review(IOS17_SCREENSHOT_NOTE, ev + ["idevicescreenshot 재시도 중단 (항목 상태 초기화 전까지)"],
                  unsupported=True, version=version, files=[])


@register("ios.screenshot", "idevicescreenshot 으로 화면 캡처 후 증적 저장 (민감정보 노출 수동 확인)", ("ios",))
@_safe
def screenshot(ctx: CheckContext, params: dict) -> Any:
    ios, r = _get_ios(ctx)
    if r:
        return r
    if ctx.state.get("unsupported"):
        version = str(ctx.state.get("product_version") or "?")
        return review(IOS17_SCREENSHOT_NOTE, [f"기기 iOS {version} (ProductVersion)", "idevicescreenshot 재시도 중단 (항목 상태 초기화 전까지)"],
                      unsupported=True, version=version, files=[])
    major, version = _product_major(ctx, ios)
    if major is not None and major >= 17:
        ctx.log(f"ios.screenshot: 기기 iOS {version} → libimobiledevice screenshotr 미지원, 캡처 재시도 중단", "warn")
        return _screenshot_unsupported(ctx, version, [f"기기 iOS {version} (ProductVersion)"])
    keep = max(1, int(params.get("keep", 20)))
    base = _evidence_base(ctx) / "screenshots"
    try:
        base.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        return errored(f"증적 디렉터리 생성 실패: {e}")
    count = int(ctx.state.get("count", 0)) + 1
    dest = base / f"ios_{time.strftime('%Y%m%d_%H%M%S')}_{count:03d}.png"
    try:
        ok = ios.screenshot(str(dest))
    except _BACKEND_ERRORS as e:
        msg = str(e)
        if any(marker in msg.lower() for marker in DDI_MARKERS):
            if major is None:
                major, version = _product_major(ctx, ios, refresh=True)
            if major is not None and major >= 17:
                ctx.log(f"ios.screenshot: 기기 iOS {version} 에서 screenshotr 시작 실패 → 캡처 재시도 중단", "warn")
                return _screenshot_unsupported(ctx, version, [f"기기 iOS {version} (ProductVersion)", f"idevicescreenshot: {msg}"])
        return errored(f"{msg} → {DDI_HINT}")
    if not ok or not dest.is_file():
        return errored(f"idevicescreenshot 실패 (캡처 파일 미생성) → {DDI_HINT}")
    ctx.state["count"] = count
    files = [f for f in ctx.state.get("files", []) if Path(f).is_file()] + [str(dest)]
    while len(files) > keep:
        old = files.pop(0)
        try:
            Path(old).unlink()
        except OSError:
            pass
    ctx.state["files"] = files
    rel_files = [_evidence_relpath(ctx, f) for f in files]
    size = dest.stat().st_size
    ev = [f"저장 경로: {dest}", f"파일 크기 {size} 바이트", f"보관 {len(files)}/{keep}장 (누적 캡처 {count}회)"]
    if version:
        ev.append(f"기기 iOS {version} (ProductVersion)")
    return review(f"스크린샷 저장 ({len(files)}장 보관) → 화면 내 민감정보 노출·마스킹 여부 수동 확인", ev,
                  path=str(dest), count=count, kept=len(files), files=rel_files)
