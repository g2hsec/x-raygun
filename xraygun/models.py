"""공통 데이터 모델."""
from __future__ import annotations

import enum
import re
from dataclasses import asdict, dataclass, field
from datetime import date, datetime
from typing import Any

# 리포트·단말(CLI·TUI)·증적 줄에 실리면 안 되는 제어 문자(C0·DEL·C1, 줄바꿈·탭 제외)와 양방향 서식 문자: 앱이 만든 값(후킹 인자·로그·URL 경로 등)이
# 단말에서 제어 시퀀스로 동작하거나 표시 순서를 뒤바꾸지 못하도록 \\xNN / \\uNNNN 표기로 바꾼다. report.escape_controls 와 같은 객체
# (checks 의 증적 빌더와 수집기가 report 를 import 하지 않도록 여기에 둔다).
CONTROL_CHARS_RX = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
# 저장 단계(후킹 수집기·플로우 미리보기)용: 줄 구조를 보존하려고 CR(0x0d)도 남긴다 (표면 출력은 CONTROL_CHARS_RX 로 CR 까지 표기)
TEXT_CONTROL_CHARS_RX = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")

# 증적은 앱이 가진 값을 원문 그대로 남긴다. 값을 보여 주거나 파일로 내보내는 화면(대시보드·CLI·TUI·리포트)에 함께 싣는 경고
RAW_VALUES_WARNING = ("경고: 증적에 비밀번호·토큰·개인정보 원문 포함 → 상태 파일·보고서·증적 폴더에도 원문 저장, "
                      "화면 공유·파일 전달 전 확인, 점검 종료 후 삭제")
RAW_VALUES_WARNING_SHORT = "경고: 증적에 비밀번호·토큰·개인정보 원문 포함 → 화면 공유·파일 전달 전 확인"       # 한 줄 폭이 좁은 TUI 용


def escape_controls(text: Any, rx: re.Pattern[str] = CONTROL_CHARS_RX) -> str:
    """제어 문자·양방향 서식 문자를 \\xNN / \\uNNNN 표기로 (줄바꿈·탭 유지, 반복 적용해도 같은 결과). rx 로 대상 집합을 바꾼다
    (TEXT_CONTROL_CHARS_RX: CR 유지)."""
    def escape(m: re.Match[str]) -> str:
        code = ord(m.group(0))
        return f"\\x{code:02x}" if code <= 0xFF else f"\\u{code:04x}"

    return rx.sub(escape, str(text))


def single_line(text: Any) -> str:
    """증적·요약 1줄: 줄바꿈은 \\n·\\r 표기로, 그 밖의 제어 문자는 escape_controls 로 바꾼다 (멱등). 앱이 만든 값이 Markdown 코드 블록을
    닫거나 단말 출력에 줄을 끼워 넣지 못하게 하는 공통 규칙 (report.evidence_line, checks.hook/flow 의 증적 빌더)."""
    return escape_controls(str(text).replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\r"))


class Status(str, enum.Enum):
    """점검 항목의 상태."""

    PENDING = "pending"   # 미점검
    RUNNING = "running"   # 점검중
    PASS = "pass"         # 양호
    FAIL = "fail"         # 취약
    REVIEW = "review"     # 자동 점검 결과 수동 확인 필요
    NA = "na"             # 해당 없음
    ERROR = "error"       # 자동 점검 실행 오류


STATUS_KO: dict[str, str] = {
    "pending": "미점검",
    "running": "점검중",
    "pass": "양호",
    "fail": "취약",
    "review": "확인필요",
    "na": "해당없음",
    "error": "오류",
}

SEVERITY_KO: dict[str, str] = {"high": "상", "medium": "중", "low": "하", "info": "정보"}
METHOD_KO: dict[str, str] = {"auto": "자동", "manual": "수동", "hybrid": "자동+수동"}

# 자동 점검 결과(CheckResult)에서만 쓰이는 추가 상태
RESULT_SKIP = "skip"

PINNED_LIMIT = 50             # ItemState.pinned 상한 (항목당 수동 지정 증적 건수)
PINNED_KINDS: tuple[str, ...] = ("flow", "hook")   # 수동 지정 증적 종류: 트래픽 플로우 id / 후킹 이벤트 참조(<세션>:<seq>)


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


DEFAULT_CHECK_TIMEOUT = 120   # 플러그인 1회 실행 시간 상한(초). YAML check 정의의 timeout 키 기본값
MIN_CHECK_TIMEOUT = 5         # timeout 하한(초): 백엔드 1회 호출(adb get-state 10초 등)보다 짧은 값은 의미 없음


def parse_check_timeout(value: Any, default: int = DEFAULT_CHECK_TIMEOUT) -> int:
    """YAML check 정의의 timeout 값을 정수(초)로 정규화. None·빈 값은 기본값, bool·비정수·5 미만은 ValueError."""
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


@dataclass
class CheckSpec:
    """체크리스트 항목에 연결된 자동 점검 플러그인 정의."""

    name: str
    params: dict[str, Any] = field(default_factory=dict)
    interval: int | None = None  # 초 단위 주기. None이면 1회성(시작 시/요청 시만 실행)
    timeout: int = DEFAULT_CHECK_TIMEOUT  # 1회 실행 시간 상한(초). 초과 시 엔진이 error 결과로 대체하고 실행 슬롯을 해제

    def __post_init__(self) -> None:
        self.timeout = parse_check_timeout(self.timeout)


@dataclass
class CheckItem:
    """체크리스트 항목 정의(YAML에서 로드)."""

    id: str
    group: str
    title: str
    description: str = ""
    severity: str = "medium"
    platform: list[str] = field(default_factory=lambda: ["android", "ios"])
    method: str = "manual"  # manual | auto | hybrid
    checks: list[CheckSpec] = field(default_factory=list)
    refs: list[str] = field(default_factory=list)
    howto: str = ""
    masvs: str = ""                                  # 예: MASVS-STORAGE-1
    maswe: list[str] = field(default_factory=list)   # 예: [MASWE-0006]
    mastg: list[str] = field(default_factory=list)   # 예: [MASTG-TEST-0200]
    mtop10: list[str] = field(default_factory=list)  # OWASP Mobile Top 10 2024, 예: [M9]
    tags: list[str] = field(default_factory=list)    # 자유 태그 (예: android-manifest, ios-ats)
    manual_list: bool = False                        # 취약이나 오류가 아닌 동안 결과가 아니라 수동 점검표에 두는 항목 (findings.lane)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d


@dataclass
class CheckResult:
    """자동 점검 플러그인 1회 실행 결과."""

    status: str  # pass | fail | review | error | skip
    summary: str = ""
    evidence: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    check: str = ""
    ts: str = field(default_factory=now_iso)
    quiet: bool = False  # 코드에서 찾아보았으나 나온 것이 없는 결과. 판정에는 그대로 쓰고 근거로는 보이지 않는다 (checks.base.searched)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ItemState:
    """점검 항목의 현재 상태(진단 진행 중 변경되는 부분).

    note 는 표시용 비고 문자열이다. 점검자가 비고를 입력하면(note_manual=True) 자동 점검이 note 를 덮어쓰지 않고
    auto_summary 에만 집계 요약을 기록한다. 점검자 비고가 없으면 note 는 auto_summary 를 그대로 반영한다.
    """

    status: Status = Status.PENDING
    note: str = ""
    evidence: list[str] = field(default_factory=list)
    results: dict[str, dict[str, Any]] = field(default_factory=dict)  # check name -> CheckResult.to_dict()
    updated_at: str | None = None   # 판정 근거(상태, 수동 판정·비고, 실행 결과의 상태·요약)가 마지막으로 바뀐 시각
    updated_by: str = ""
    # 자동 점검 플러그인이 마지막으로 실행된 시각 (결과가 같아도 실행마다 갱신, skip 포함; 수동 판정·비고는 바꾸지 않음)
    evaluated_at: str | None = None
    locked: bool = False  # 수동 판정으로 고정(자동 점검이 덮어쓰지 않음)
    # 이력 항목 {ts, status, by, note, kind}. kind: auto(자동 점검 상태 변화) / manual(수동 판정 변경) /
    # confirm(같은 상태로 수동 확정) / note(비고만 변경). 최근 50건 보관
    history: list[dict[str, Any]] = field(default_factory=list)
    auto_summary: str = ""      # 최근 자동 점검 집계 요약 (자동 점검만 갱신)
    note_manual: bool = False   # note 가 점검자 입력인지 여부 (True 이면 자동 점검이 note 를 보존)
    # 점검자가 항목에 직접 연결한 증적(플로우·후킹 이벤트) 목록. 항목 {kind: flow|hook, ref, label, note, ts, by: "manual"},
    # 최대 PINNED_LIMIT 건. 자동 점검 집계·미점검 초기화(pending)가 evidence/results 를 다시 쓰더라도 pinned 는 건드리지 않는다
    pinned: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ItemState":
        if not isinstance(d, dict):
            raise TypeError(f"항목 상태는 매핑이어야 함: {type(d).__name__}")
        st = cls()
        st.status = Status(d.get("status") or "pending")
        st.note = str(d.get("note") or "")
        st.evidence = [str(e) for e in (d.get("evidence") or [])]
        st.results = dict(d.get("results") or {})
        st.updated_at = d.get("updated_at") or None
        st.updated_by = str(d.get("updated_by") or "")
        st.evaluated_at = str(d["evaluated_at"]) if d.get("evaluated_at") else None   # 이전 형식에는 없음
        st.locked = bool(d.get("locked", False))
        st.history = [h for h in (d.get("history") or []) if isinstance(h, dict)]
        st.auto_summary = str(d.get("auto_summary") or "")
        manual = d.get("note_manual")
        if manual is None:
            # 이전 형식(note 단일 필드): 자동 점검이 기록한 비고가 아니면 점검자 입력으로 간주
            manual = bool(st.note) and not st.updated_by.startswith("auto(")
            if not manual and not st.auto_summary:
                st.auto_summary = st.note
        st.note_manual = bool(manual)
        # 이전 형식에는 pinned 가 없으므로 누락을 허용하고, 매핑이 아닌 원소는 버린다
        st.pinned = [p for p in (d.get("pinned") or []) if isinstance(p, dict)]
        return st


VALID_PLATFORMS: tuple[str, ...] = ("android", "ios")
# Android 패키지명: 점으로 구분된 2개 이상의 Java 식별자 (영문 시작, 영문/숫자/밑줄)
ANDROID_PACKAGE_RX = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")
# iOS 번들 ID: 영문/숫자로 시작, 영문/숫자/마침표/하이픈 (Android 패키지명 형식도 허용)
IOS_BUNDLE_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*$")
_PACKAGE_RULE_KO = {
    "android": "영문/숫자/밑줄/마침표로 된 패키지명(점으로 구분된 2개 이상 구간, 영문 시작)만 허용",
    "ios": "영문/숫자/마침표/하이픈으로 된 번들 ID(또는 Android 패키지명 형식)만 허용",
}


def validate_package(value: str, platform: str) -> str:
    """target.package 형식 검증 (비어 있으면 그대로 통과). 셸 메타문자·공백·따옴표 등은 ValueError.

    값은 adb shell / run-as 인자와 파일 경로 조합에 그대로 쓰이므로 플랫폼별 식별자 문법 밖의 문자는 받지 않는다.
    """
    if not value:
        return value
    ok = ANDROID_PACKAGE_RX.match(value) is not None
    if platform == "ios":
        ok = ok or IOS_BUNDLE_RX.match(value) is not None
    if not ok:
        raise ValueError(f"target.package 형식 오류: {value!r} → {_PACKAGE_RULE_KO.get(platform, _PACKAGE_RULE_KO['android'])}")
    return value


def _scalar(value: Any, key: str) -> str | None:
    """YAML 스칼라를 문자열로 정규화 (정수 시리얼 등). 비어 있으면 None, 매핑·목록은 오류."""
    if value is None:
        return None
    if isinstance(value, bool) or isinstance(value, (dict, list, tuple, set)):
        raise ValueError(f"target.{key} 값은 문자열이어야 함: {value!r}")
    text = str(value).strip()
    return text or None


def json_compatible(value: Any, key: str) -> Any:
    """설정 파일(YAML) 값을 JSON 으로 표현 가능한 값으로 정규화한다. key 는 오류 문구에 쓰는 설정 경로.

    target 보조 키(extra)와 hooks.params 는 WS 스냅샷·doctor --json·스크립트 xr.params 로 그대로 JSON 직렬화되므로 읽는 시점에
    바꾼다: 날짜·시각(YAML 타임스탬프) → ISO 8601 문자열, 집합(!!set) → 정렬한 목록, 튜플 → 목록, 매핑 키 → 문자열.
    그 밖의 형식(!!binary 의 bytes 등)은 ValueError.
    """
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): json_compatible(v, f"{key}.{k}") for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_compatible(v, f"{key}[{i}]") for i, v in enumerate(value)]
    if isinstance(value, (set, frozenset)):
        return sorted((json_compatible(v, key) for v in value), key=lambda v: (type(v).__name__, str(v)))
    raise ValueError(f"{key} 는 JSON 값(문자열·숫자·true/false·null·목록·매핑)이어야 함 (현재 형식: {type(value).__name__})")


@dataclass
class Target:
    """진단 대상 정보."""

    platform: str = "android"          # android | ios (VALID_PLATFORMS)
    package: str = ""                   # Android 패키지명 / iOS 번들 ID
    apk: str | None = None              # APK 경로 (androguard 필요)
    manifest: str | None = None         # apktool 등으로 디코딩된 AndroidManifest.xml 경로
    source_dir: str | None = None       # jadx/apktool 출력 디렉터리 또는 소스 디렉터리
    device: str | None = None           # Android: adb 시리얼 / iOS: UDID. "demo"면 시뮬레이션 백엔드 사용
    api_hosts: list[str] = field(default_factory=list)
    ipa: str | None = None              # iOS: IPA 경로
    app_dir: str | None = None          # iOS: 추출된 .app 번들 디렉터리 (ipa 가 있으면 자동 추출)
    evidence_dir: str | None = None     # 스크린샷 등 증적 파일 저장 디렉터리
    # 플랫폼 공통 보조 키 (target 매핑의 알 수 없는 키가 그대로 들어온다):
    # - process: 계측 대상 프로세스. 두 플랫폼 공통으로 후킹 서비스가 읽으며 프로세스명(fnmatch, device.get_process) 또는 pid 정수.
    #   비우면 target.package 로 앱 프로세스를 찾는다. iOS 에서는 시스템 로그 필터용 프로세스명으로도 쓰인다
    #   (번들의 CFBundleExecutable 을 읽지 못할 때). 검증: 문자열 또는 정수 (target.extra.process 는 프로세스명 또는 pid 정수)
    # - user (Android run-as 사용자), manifests/res_dir (매니페스트 보조 입력), entitlements (iOS), sca_files (SCA 입력)
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Target":
        """xraygun.yaml 의 target 매핑을 정규화한다.

        - extra.process: 프로세스명(문자열) 또는 pid(정수)만 허용 (bool·매핑·목록은 ValueError). 숫자만으로 된 문자열("12345")은 pid
          정수로 바꾼다. 두 플랫폼 공통 (후킹 서비스의 부착 대상 선택, iOS 로그 필터)
        - extra 의 그 밖의 값: json_compatible 로 정규화 (날짜 → ISO 8601 문자열, 집합 → 목록, bytes 등은 ValueError)

        - platform: 공백 제거·소문자화 후 android|ios 만 허용 (대소문자·오타 시 ValueError)
        - package: 비어 있지 않으면 플랫폼별 형식 검증 (Android 패키지명 / iOS 번들 ID, validate_package)
        - device/package/경로: 정수 등 YAML 스칼라를 문자열로 변환 (숫자만으로 된 adb 시리얼 대응)
        - api_hosts: 문자열 하나도 목록으로 수용, 원소는 문자열화
        """
        if not isinstance(d, dict):
            raise ValueError(f"target 은 매핑이어야 함: {type(d).__name__}")
        known = {f for f in cls.__dataclass_fields__}
        kwargs: dict[str, Any] = {k: v for k, v in d.items() if k in known and k != "extra"}
        extra = {k: v for k, v in d.items() if k not in known}
        raw_extra = d.get("extra") or {}
        if not isinstance(raw_extra, dict):
            raise ValueError("target.extra 는 매핑이어야 함")
        extra.update(raw_extra)
        process = extra.get("process")
        if process is not None:
            if isinstance(process, bool) or not isinstance(process, (str, int)) or (isinstance(process, str) and not process.strip()):
                raise ValueError(f"target.extra.process 는 프로세스명 또는 pid 정수 (현재 값: {process!r})")
            if isinstance(process, str):
                # 따옴표로 적은 숫자("12345")는 프로세스명이 아니라 pid: 후킹 서비스(_identifier)와 같은 규칙으로 정수화한다 (RT-01)
                process = int(process.strip()) if re.fullmatch(r"[0-9]{1,10}", process.strip()) else process.strip()
            extra["process"] = int(process) if isinstance(process, int) else process
        # 보조 키는 WS 스냅샷·상태 파일·doctor --json 에 그대로 실리므로 YAML 고유 형식(날짜·집합)은 JSON 값으로 바꾼다
        extra = {str(k): json_compatible(v, f"target.extra.{k}") for k, v in extra.items()}

        platform = str(kwargs.get("platform") or "android").strip().lower()
        if platform not in VALID_PLATFORMS:
            raise ValueError(f"target.platform 은 {' 또는 '.join(VALID_PLATFORMS)} 중 하나 (현재 값: {kwargs.get('platform')!r})")
        kwargs["platform"] = platform
        kwargs["package"] = validate_package(_scalar(kwargs.get("package"), "package") or "", platform)
        for key in ("device", "apk", "manifest", "source_dir", "ipa", "app_dir", "evidence_dir"):
            if key in kwargs:
                kwargs[key] = _scalar(kwargs[key], key)
        hosts = kwargs.get("api_hosts")
        if hosts is None or hosts == "":
            hosts_list: list[str] = []
        elif isinstance(hosts, (str, int)):
            hosts_list = [str(hosts).strip()]
        elif isinstance(hosts, (list, tuple, set)):
            hosts_list = [str(h).strip() for h in hosts if h is not None and str(h).strip()]
        else:
            raise ValueError(f"target.api_hosts 는 호스트 목록이어야 함: {hosts!r}")
        kwargs["api_hosts"] = [h for h in hosts_list if h]
        return cls(extra=extra, **kwargs)
