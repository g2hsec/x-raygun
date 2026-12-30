"""프로젝트 설정(xraygun.yaml) 로더."""
from __future__ import annotations

import base64
import ipaddress
import os
import re
import shutil
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .models import Target, json_compatible

DEFAULT_PROJECT_FILE = "xraygun.yaml"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_MAX_PARALLEL = 4     # engine.max_parallel: 동시에 실행하는 플러그인 스레드 수
DEFAULT_DEVICE_POLL = 5      # engine.device_poll: 기기 연결 상태 확인 주기(초), 0 이면 감시 비활성
MAX_PARALLEL_LIMIT = 64
DEFAULT_STORE_INTERVAL = 3.0   # stores.interval: 저장소 변경 확인 주기(초)

# hooks: 블록 열거값
HOOK_MODES: tuple[str, ...] = ("attach", "spawn")
HOOK_BUILTIN_MODES: tuple[str, ...] = ("auto", "all", "none")
HOOK_BRIDGES: tuple[str, ...] = ("lazy", "prepend", "none")
HOOK_RUNTIMES: tuple[str, ...] = ("default", "qjs", "v8")
HOOK_VERSION_POLICIES: tuple[str, ...] = ("strict", "warn", "ignore")
SPAWN_AUX_KEYS: tuple[str, ...] = ("activity", "receiver", "action", "uid")
BRIDGE_FILES: tuple[str, ...] = ("java.js", "objc.js", "swift.js")
# traffic: 블록 열거값
PROXY_TOOLS: tuple[str, ...] = ("mitmproxy", "burp", "caido")
TRANSPORTS: tuple[str, ...] = ("usb", "wifi", "wireguard", "manual")
MASK_MODES: tuple[str, ...] = ("off", "partial", "full")
LOOPBACK_HOSTS: tuple[str, ...] = ("127.0.0.1", "localhost", "::1")
INGEST_TOKEN_ENV = "XRAYGUN_INGEST_TOKEN"   # 설정 파일의 traffic.ingest_token 보다 우선하는 환경 변수
INGEST_TOKEN_MIN = 16
PII_MARKER_MIN = 4
_MARKER_PARAM_KEY = "pii_markers"          # 스크립트 파라미터 중 점검자 입력 테스트 값 목록 (sdk_data_* 머리말 params, hooks.params)

PROJECT_TEMPLATE = """# x-raygun 프로젝트 설정
name: "{name}"
checklist: mobile_masvs_ko        # 내장 체크리스트 이름 또는 YAML 경로 (내장: {builtins}; 목록은 xraygun checklists)
state_file: .xraygun/state.json    # 점검 상태 저장 파일 (프로젝트 파일 기준 상대 경로, 홈 디렉터리 기호(물결표)로 시작하는 경로 사용 가능)
run_on_start: true                # 서버 시작 시 자동 점검 1회 실행

server:
  host: 127.0.0.1                 # 대시보드/API 바인드 주소. 0.0.0.0 지정 시 인증 없이 네트워크에 노출됨
  port: 8765

engine:
  max_parallel: 4                 # 동시에 실행하는 자동 점검 플러그인 수 (1–64). 나머지 항목은 실행 슬롯 대기
  device_poll: 5                  # 기기 연결 상태 확인 주기(초). 연결 해제 중에는 기기 플러그인(adb.*, ios 동적) 실행 보류. 0 이면 감시 안 함
  watch_inputs: true              # target 의 manifest/apk/ipa/source_dir/app_dir 변경 시 정적 점검 자동 재실행 (3초 디바운스)

hooks:
  enabled: false                  # Frida 런타임 계측 서비스 사용 여부 (루팅/탈옥 점검 기기 + 호스트 frida 와 동일 버전의 frida-server 필요, xraygun doctor 로 확인)
  scripts_dir: hooks              # 저장 후킹 스크립트(*.js) 디렉터리 (프로젝트 파일 기준 상대 경로). 머리말 '// @xraygun autorun: true' 스크립트는 부착 시 자동 적용
  mode: attach                    # attach: 실행 중인 앱 프로세스에 부착 | spawn: 앱 재기동 후 초기화 구간(onCreate)부터 관측
  autostart: true                 # 엔진 시작·기기 재연결 시 자동 부착. false 면 xraygun hooks attach 또는 대시보드 후킹 탭에서 시작
  autobind: true                  # 저장 스크립트 머리말 items 의 항목에 hook.observe 점검 행 자동 연결
  builtin: auto                   # 내장 관측 스크립트 선택: auto(체크리스트가 참조하는 것만) | all | none | [이름 목록] (xraygun hooks list --builtin)
  bridges: lazy                   # Java/ObjC/Swift 브리지 주입: lazy(접근 시 로드) | prepend(스크립트 앞에 결합) | none(ESM 번들 자체 포함)
  runtime: default                # GumJS 런타임: default | qjs | v8 (v8 은 기기 frida-server 빌드가 지원할 때만)
  remote:                         # 원격 frida-server 주소 host:port (비우면 target.device 의 USB 기기: adb 서버 또는 usbmuxd 경유)
  version_policy: warn            # 호스트 frida 와 기기 frida-server 버전 비교: strict(불일치 시 오류) | warn(경고) | ignore
  keep_sessions: 20               # 서비스 시작 시 남길 후킹 세션 디렉터리 수 (1–1000). 초과분은 오래된 순으로 삭제, 항목이 참조하는 증적·복원에 쓰는 세션은 보존
  params: {{}}                      # 스크립트별 파라미터 덮어쓰기 {{스크립트 이름: {{키: 값}}}}

traffic:
  enabled: false                  # 프록시 트래픽 수집·분석 사용 여부 (POST /api/flows 수신, 파일 가져오기, 감시 디렉터리, flow.* 플러그인)
  proxy_tool: mitmproxy           # 사용 프록시 도구: mitmproxy | burp | caido (CA 내려받기 주소·기본 포트 안내에 사용)
  proxy_listen: 127.0.0.1:8080    # 기기가 접속할 프록시 리스너 host:port
  transport: usb                  # 기기 → 프록시 경로: usb(adb reverse + 127.0.0.1) | wifi | wireguard(mitmproxy 전용) | manual
  wireguard_apps: []              # transport: wireguard 에서 WireGuard 앱 Included Applications 로 지정한 패키지. 대상 앱 하나면 터널 플로우 귀속 확정
  ca_file:                        # 프록시 CA 인증서 경로 (mitmproxy 기본값은 홈 디렉터리의 .mitmproxy/mitmproxy-ca-cert.pem, Burp cacert.der, Caido ca.crt)
  ingest_token:                   # POST /api/flows 공유 토큰 (16자 이상, 환경 변수 XRAYGUN_INGEST_TOKEN 우선). 비우면 127.0.0.1 요청만 수락
  watch_dir:                      # 프록시 내보내기 파일 감시 디렉터리 (HAR, Burp 저장 항목 XML, Caido JSON/CSV, .mitm). 생성·변경 시 자동 가져오기
  auto_session: true              # 서버 시작 시 활성 캡처 세션이 없으면 자동 시작 (ca_trust=unknown). 신뢰 상태는 xraygun flows session update --ca-trust 로 기록
  first_party_hosts: []           # 1차(개발사 통제) 도메인 목록, 와일드카드 가능 (비우면 target.api_hosts, 그다음 정적 분석 호스트)
  pii_markers: []                 # 점검자가 앱에 입력한 테스트 값(이메일·전화번호 등). 트래픽에서 일치 시 마커 이름(marker:번호) 기록
  mask_mode: "off"                # 트래픽·후킹 값의 저장 방식: off(원문 저장) | partial(JWT 헤더·클레임 유지, 서명만 마스킹) | full(비밀값·개인정보 전체 마스킹)

stores:
  watch: true                     # 서버를 켜 둔 동안 저장소(앱이 저장한 파일과 DB)의 변경을 계속 확인. 바뀐 파일만 다시 읽어 새로 저장된 값 표시, 기기에는 쓰지 않음. false 면 화면에서 켠 동안만 확인
  interval: 3                     # 변경 확인 주기(초, 0.5–3600). 루팅 기기의 파일 목록을 이 간격으로 확인

target:
  platform: android               # android | ios (소문자)
  package: com.example.app        # Android 패키지명 / iOS 번들 ID
  device:                         # Android: adb 시리얼, iOS: UDID (비우면 연결된 기기가 하나일 때 그 기기, 2대 이상이면 지정할 때까지 점검 보류). "demo": 시뮬레이션. 0 으로 시작하는 숫자 시리얼은 YAML 8진수 해석 방지를 위해 "따옴표"로 감쌈
  ssh:                            # iOS: xraygun ssh add 로 등록한 SSH 계정 이름 (탈옥 기기의 저장소를 바로 읽음). 비우면 등록한 계정이 하나일 때 그 계정, false 이면 저장한 덤프만 사용
  api_hosts: []                   # TLS 점검 대상 API 호스트 목록 (host 또는 host:port)
  sensitive_names: []             # 이 앱에서 비밀값을 담는 이름 (저장 키·컬럼·로그 이름). 난독화한 이름을 확인했을 때 추가, * 사용 가능. 예: [k7, "usr_*_cd"]
  # --- Android 정적 분석 입력 ---
  apk:                            # APK 경로 (androguard 설치 시 매니페스트/META-INF 자동 분석)
  manifest:                       # apktool 로 디코딩한 AndroidManifest.xml 경로
  source_dir:                     # jadx / apktool 출력 디렉터리 (패턴 점검, 난독화, SDK 인벤토리)
  # --- iOS 정적 분석 입력 ---
  ipa:                            # IPA 경로 (Payload/*.app 자동 추출)
  app_dir:                        # 추출된 .app 번들 디렉터리 (ipa 대신 직접 지정 가능)
  # --- 증적 ---
  evidence_dir:                   # 스크린샷/추출 파일 저장 위치 (기본: state_file 과 같은 디렉터리의 evidence/)
"""


@dataclass
class EngineConfig:
    """xraygun.yaml 의 engine 매핑: 실행 동시성·기기 감시·입력 감시 설정 (Engine(...) 인자로 그대로 전달)."""

    max_parallel: int = DEFAULT_MAX_PARALLEL   # 동시 실행 플러그인 스레드 수 (1–64)
    device_poll: int = DEFAULT_DEVICE_POLL     # 기기 연결 확인 주기(초), 0 이면 감시 비활성
    watch_inputs: bool = True                  # 정적 입력(manifest/apk/ipa/source_dir/app_dir) 변경 감시

    def to_dict(self) -> dict[str, Any]:
        return {"max_parallel": self.max_parallel, "device_poll": self.device_poll, "watch_inputs": self.watch_inputs}

    @classmethod
    def from_dict(cls, raw: Any) -> "EngineConfig":
        """engine 매핑 정규화. 누락 키는 기본값, 알 수 없는 키·형식 오류는 ValueError (CLI 가 설정 해석 실패로 표시)."""
        if raw is None:
            return cls()
        if not isinstance(raw, dict):
            raise ValueError("engine 은 max_parallel/device_poll/watch_inputs 매핑이어야 함")
        unknown = sorted(k for k in raw if k not in cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"engine 에 알 수 없는 키: {', '.join(unknown)} (허용: max_parallel, device_poll, watch_inputs)")
        cfg = cls()
        if raw.get("max_parallel") is not None:
            cfg.max_parallel = _int_option("engine.max_parallel", raw["max_parallel"], 1, MAX_PARALLEL_LIMIT)
        if raw.get("device_poll") is not None:
            cfg.device_poll = _int_option("engine.device_poll", raw["device_poll"], 0, 86400)
        if raw.get("watch_inputs") is not None:
            v = raw["watch_inputs"]
            if not isinstance(v, bool):
                raise ValueError(f"engine.watch_inputs 는 true 또는 false (현재 값: {v!r})")
            cfg.watch_inputs = v
        return cfg


@dataclass
class StoresConfig:
    """xraygun.yaml 의 stores 매핑: 저장소 화면의 변경 확인 설정 (stores.service.StoreService 가 interval 을, 엔진이 watch 를 사용)."""

    watch: bool = True                         # 서버를 켜 둔 동안 변경 확인
    interval: float = DEFAULT_STORE_INTERVAL   # 변경 확인 주기(초) 0.5 이상 3600 이하

    def to_dict(self) -> dict[str, Any]:
        return {"watch": self.watch, "interval": self.interval}

    @classmethod
    def from_dict(cls, raw: Any) -> "StoresConfig":
        """stores 매핑 정규화. 누락 키는 기본값, 알 수 없는 키·형식 오류는 ValueError."""
        if raw is None:
            return cls()
        if not isinstance(raw, dict):
            raise ValueError("stores 는 watch/interval 매핑이어야 함")
        unknown = sorted(str(k) for k in raw if k not in cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"stores 에 알 수 없는 키: {', '.join(unknown)} (허용: watch, interval)")
        cfg = cls()
        if raw.get("watch") is not None:
            cfg.watch = _bool_option("stores.watch", raw["watch"])
        if raw.get("interval") is not None:
            cfg.interval = _float_option("stores.interval", raw["interval"], 0.5, 3600)
        return cfg


def _int_option(key: str, value: Any, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{key} 은 {lo} 이상 {hi} 이하의 정수 (현재 값: {value!r})")
    if value < lo or value > hi:
        raise ValueError(f"{key} 은 {lo} 이상 {hi} 이하의 정수 (현재 값: {value!r})")
    return int(value)


def _float_option(key: str, value: Any, lo: float, hi: float) -> float:
    """실수 옵션 정규화: 정수·실수를 받고(bool 제외) lo 이상 hi 이하 범위를 벗어나면 ValueError."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{key} 은 {lo} 이상 {hi} 이하의 실수 (현재 값: {value!r})")
    if not lo <= value <= hi:                                                   # 숫자가 아닌 값(.nan)도 거부한다
        raise ValueError(f"{key} 은 {lo} 이상 {hi} 이하의 실수 (현재 값: {value!r})")
    return float(value)


def _bool_option(key: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{key} 는 true 또는 false (현재 값: {value!r})")
    return value


def _choices_ko(choices: tuple[str, ...]) -> str:
    """열거값 안내 문구: 'a, b 또는 c'."""
    if len(choices) == 1:
        return choices[0]
    return ", ".join(choices[:-1]) + " 또는 " + choices[-1]


def _enum_option(key: str, value: Any, choices: tuple[str, ...]) -> str:
    if not isinstance(value, str) or value.strip().lower() not in choices:
        raise ValueError(f"{key} 는 {_choices_ko(choices)} (현재 값: {value!r})")
    return value.strip().lower()


def _str_option(key: str, value: Any) -> str | None:
    """문자열 옵션: 비어 있으면 None, bool·매핑·목록은 ValueError, 그 밖의 스칼라는 문자열화."""
    if value is None:
        return None
    if isinstance(value, bool) or isinstance(value, (dict, list, tuple, set)):
        raise ValueError(f"{key} 는 문자열 (현재 값: {value!r})")
    text = str(value).strip()
    return text or None


def _str_list_option(key: str, value: Any) -> list[str]:
    """문자열 목록 옵션: 문자열 하나도 목록으로 수용(target.api_hosts 와 같은 규칙), 원소는 문자열화·공백 제거."""
    if value is None or value == "":
        return []
    if isinstance(value, bool) or isinstance(value, dict):
        raise ValueError(f"{key} 는 문자열 목록이어야 함: {value!r}")
    if isinstance(value, (str, int)):
        return [str(value).strip()] if str(value).strip() else []
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        for v in value:
            if v is None or isinstance(v, bool) or isinstance(v, (dict, list, tuple, set)):
                raise ValueError(f"{key} 는 문자열 목록이어야 함: {value!r}")
            text = str(v).strip()
            if text:
                out.append(text)
        return out
    raise ValueError(f"{key} 는 문자열 목록이어야 함: {value!r}")


_HOST_RX = re.compile(r"^[A-Za-z0-9._-]+$")
_V6_HOSTPORT_RX = re.compile(r"^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$")


def _hostport(value: Any) -> tuple[str, int] | None:
    """'host:port' 또는 '[IPv6]:port' 를 (host, port) 로 해석. 형식 오류·포트 범위(1 이상 65535 이하) 밖이면 None."""
    if value is None or isinstance(value, bool) or not isinstance(value, str):
        return None
    text = value.strip()
    m = _V6_HOSTPORT_RX.match(text)
    if m:
        host, port_text = m.group(1), m.group(2)
    else:
        if text.count(":") != 1:
            return None
        host, port_text = text.rsplit(":", 1)
        if not host or not _HOST_RX.match(host) or not port_text.isdigit():
            return None
    port = int(port_text)
    if port < 1 or port > 65535:
        return None
    return host, port


def bind_host(host: Any) -> str:
    """바인드·소켓용 호스트: 앞뒤 공백과 IPv6 대괄호 한 쌍 제거 ('[::1]' → '::1'). socket.getaddrinfo·uvicorn 은 대괄호 표기를 해석하지 못한다."""
    text = "" if host is None else str(host).strip()
    if len(text) >= 2 and text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    return text


def url_host(host: Any) -> str:
    """URL·host:port 표기용 호스트: IPv6 리터럴은 대괄호 ('::1' → '[::1]', 이미 대괄호면 그대로), 그 밖은 바인드 표기와 같음."""
    text = bind_host(host)
    return f"[{text}]" if ":" in text else text


def is_wildcard_host(host: Any) -> bool:
    """모든 인터페이스 바인드 (빈 값, 0.0.0.0, ::): 같은 장비의 접속 주소는 루프백, 네트워크 노출 경고 대상."""
    text = bind_host(host)
    if not text:
        return True
    try:
        return ipaddress.ip_address(text).is_unspecified
    except ValueError:
        return False


def connect_host(host: Any) -> str:
    """host 에 바인드한 서버로 같은 장비의 클라이언트(브라우저·mitmdump 애드온·CLI)가 접속할 URL 호스트.

    모든 인터페이스 바인드는 루프백: 빈 값·0.0.0.0 → 127.0.0.1, IPv6 미지정 주소(::) → [::1] (asyncio·uvicorn 이 IPv6 소켓을 V6ONLY 로 열어
    IPv4 루프백으로는 닿지 않음). 그 밖은 url_host (IPv6 대괄호)."""
    text = bind_host(host)
    if is_wildcard_host(text):
        return "[::1]" if ":" in text else "127.0.0.1"
    return url_host(text)


def _redact_secret(value: str | None) -> str | None:
    """비밀값은 길이만 노출: '설정됨 (N자)'. doctor --json 등 설정 출력에서 토큰 원문이 나가지 않도록 한다."""
    return f"설정됨 ({len(value)}자)" if value else None


def _display_scalar(value: Any) -> Any:
    """출력용 스칼라: JSON 값은 그대로, 날짜·시각은 ISO 8601 문자열, 그 밖의 형식은 문자열 (설정 출력은 실패하지 않는다)."""
    try:
        return json_compatible(value, "")
    except ValueError:
        return str(value)


def _marker_placeholders(value: Any) -> Any:
    """pii_markers 값 → <marker:k> 자리표시자 (개수·형태 유지, 값은 출력되지 않음).

    목록 → [<marker:1>, …], {k: 값} → {k: <marker:k>} (k 가 정수가 아니면 순번), 값 1개 → <marker:1>, 비어 있으면 그대로.
    """
    if isinstance(value, dict):
        out: dict[str, str] = {}
        for pos, key in enumerate(value, start=1):
            try:
                idx = int(key)
            except (TypeError, ValueError):
                idx = pos
            out[str(key)] = f"<marker:{idx}>"
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        return [f"<marker:{i}>" for i in range(1, len(value) + 1)]
    if value is None or value == "":
        return value
    return "<marker:1>"


def _redact_secret_value(value: Any) -> Any:
    """이름이 민감한 키의 값: 스칼라는 '설정됨 (N자)', 목록·매핑은 형태를 유지한 채 원소마다 같은 규칙. None·bool 은 그대로 (비밀값 아님)."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, dict):
        return {str(k): _redact_secret_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = sorted(value, key=str) if isinstance(value, (set, frozenset)) else value
        return [_redact_secret_value(v) for v in items]
    return _redact_secret(str(_display_scalar(value)))


def _redact_params(params: dict[str, Any]) -> dict[str, Any]:
    """hooks.params 출력용 사본 (doctor --json). 실제 설정값은 바뀌지 않는다.

    스크립트 파라미터는 자유 형식이라 점검자 테스트 개인정보·자격증명이 들어갈 수 있으므로 traffic 블록과 같은 규칙으로 가린다:
    pii_markers 키(깊이 무관) → <marker:k> 자리표시자, 이름이 민감한 키(checks.adb.sensitive_name: password·api_key·auth_token·pin 등)
    → '설정됨 (N자)'. 그 밖의 값은 하위 매핑·목록까지 같은 규칙을 적용한 JSON 호환 사본.
    """
    if not params:
        return {}
    # 지연 import: 설정 모듈을 읽을 때 점검 플러그인 패키지를 적재하지 않는다
    from .checks.adb import sensitive_name

    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for key, value in node.items():
                name = str(key)
                if name.strip().lower() == _MARKER_PARAM_KEY:
                    out[name] = _marker_placeholders(value)
                elif sensitive_name(name) is not None:
                    out[name] = _redact_secret_value(value)
                else:
                    out[name] = walk(value)
            return out
        if isinstance(node, (list, tuple)):
            return [walk(v) for v in node]
        if isinstance(node, (set, frozenset)):
            return [walk(v) for v in sorted(node, key=str)]
        return _display_scalar(node)

    return {str(script): walk(values) for script, values in params.items()}


def _builtin_script_names() -> set[str] | None:
    """내장 후킹 스크립트 이름 집합 (xraygun/hooks/builtin/*.js 의 파일 이름, _ 로 시작하는 프리루드 제외). 디렉터리가 없으면 None."""
    try:
        root = resources.files("xraygun") / "hooks" / "builtin"
        if not root.is_dir():
            return None
        names = {p.name[:-3] for p in root.iterdir() if p.name.endswith(".js") and not p.name.startswith("_")}
    except (OSError, TypeError, AttributeError, ModuleNotFoundError):
        return None
    return names or None


@dataclass
class HooksConfig:
    """xraygun.yaml 의 hooks 매핑: Frida 런타임 계측 서비스 설정 (hooks.HookService 가 그대로 사용).

    경로 키(scripts_dir, bridges_dir)는 load_project 가 프로젝트 파일 기준으로 절대 경로로 바꾼다. 후킹 페이로드의 저장 방식은
    traffic.mask_mode 를 따르며 hooks 에는 따로 키가 없다.
    """

    enabled: bool = False              # 후킹 서비스 생성 여부. false 면 hook.* 플러그인은 skip
    scripts_dir: str = "hooks"         # 저장 후킹 스크립트(*.js) 디렉터리 (상대 경로는 프로젝트 파일 기준)
    mode: str = "attach"               # attach | spawn
    autostart: bool = True             # 엔진 시작·기기 재연결 시 자동 부착
    autobind: bool = True              # 저장 스크립트 머리말 items 를 hook.observe 스펙에 자동 연결
    builtin: str | list[str] = "auto"  # auto | all | none | [내장 스크립트 이름]
    disabled: list[str] = field(default_factory=list)   # 절대 로드하지 않는 스크립트 이름 (내장·프로젝트)
    bridges: str = "lazy"              # lazy | prepend | none
    bridges_dir: str | None = None     # java.js/objc.js/swift.js 를 담은 디렉터리 (내장 번들 대체)
    runtime: str = "default"           # default | qjs | v8
    remote: str | None = None          # 원격 frida-server host:port
    remote_token: str | None = None    # add_remote_device(token=)
    device_timeout: int = 10           # 기기 탐색 대기(초) 1 이상 120 이하
    attach_timeout: int = 20           # 프로세스 탐색 + attach/spawn 예산(초) 5 이상 300 이하
    script_timeout: int = 30           # 스크립트 1개 create+load+init 예산(초) 5 이상 300 이하
    resume_grace: int = 7              # spawn 모드 재개 유예(초) 0 이상 60 이하. Android 는 시작 뒤 10초 안에 재개하지 않은 앱을 강제 종료
    reconnect: bool = True             # attach 모드 재부착
    reconnect_delay: int = 5           # 첫 백오프(초) 1 이상 300 이하 (2배 증가, 상한 60초)
    reconnect_max: int = 10            # 연속 재부착 시도 상한 0 이상 100 이하 (0 이면 재부착 비활성)
    max_events: int = 5000             # 스크립트별 링 버퍼 100 이상 100000 이하
    max_file_bytes: int = 5242880      # file 종류 메시지 크기 상한 1024 이상 104857600 이하
    version_policy: str = "warn"       # strict | warn | ignore
    params: dict[str, dict[str, Any]] = field(default_factory=dict)   # {스크립트 이름: {파라미터: 값}}
    spawn_aux: dict[str, Any] = field(default_factory=dict)           # activity/receiver/action/uid
    wait_for_app: bool = True          # attach 모드: 앱 미실행 시 waiting 상태로 3초 주기 재확인
    load_budget: int = 120             # 초기 순차 로드 총 예산(초) 30 이상 900 이하
    restore_hours: int = 24            # 이전 세션 관측 복원 허용 시간 0 이상 720 이하 (0 이면 비활성)
    keep_sessions: int = 20            # 서비스 시작 시 남길 후킹 세션 디렉터리 수 1 이상 1000 이하 (항목이 참조하는 증적·복원에 쓰는 세션은 개수 외 보존)

    def to_dict(self) -> dict[str, Any]:
        """설정 출력용 사전 (doctor --json). remote_token 은 '설정됨 (N자)', params 의 pii_markers 는 <marker:k> 자리표시자,
        params 의 민감 이름 키(password·api_key·auth_token 등)는 '설정됨 (N자)' 로 가린다 (값은 출력되지 않음, _redact_params)."""
        return {
            "enabled": self.enabled, "scripts_dir": self.scripts_dir, "mode": self.mode, "autostart": self.autostart,
            "autobind": self.autobind, "builtin": list(self.builtin) if isinstance(self.builtin, list) else self.builtin,
            "disabled": list(self.disabled), "bridges": self.bridges, "bridges_dir": self.bridges_dir, "runtime": self.runtime,
            "remote": self.remote, "remote_token": _redact_secret(self.remote_token), "device_timeout": self.device_timeout,
            "attach_timeout": self.attach_timeout, "script_timeout": self.script_timeout, "resume_grace": self.resume_grace,
            "reconnect": self.reconnect, "reconnect_delay": self.reconnect_delay, "reconnect_max": self.reconnect_max,
            "max_events": self.max_events, "max_file_bytes": self.max_file_bytes, "version_policy": self.version_policy,
            "params": _redact_params(self.params), "spawn_aux": dict(self.spawn_aux),
            "wait_for_app": self.wait_for_app, "load_budget": self.load_budget, "restore_hours": self.restore_hours,
            "keep_sessions": self.keep_sessions,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "HooksConfig":
        """hooks 매핑 정규화. None 은 기본값, 누락 키는 기본값, 알 수 없는 키·형식 오류는 ValueError."""
        allowed = tuple(cls.__dataclass_fields__)
        if raw is None:
            return cls()
        if not isinstance(raw, dict):
            raise ValueError(f"hooks 는 매핑이어야 함 (허용 키: {', '.join(allowed)})")
        unknown = sorted(k for k in raw if k not in cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"hooks 에 알 수 없는 키: {', '.join(unknown)} (허용: {', '.join(allowed)})")
        cfg = cls()
        for key in ("enabled", "autostart", "autobind", "reconnect", "wait_for_app"):
            if raw.get(key) is not None:
                setattr(cfg, key, _bool_option(f"hooks.{key}", raw[key]))
        if raw.get("scripts_dir") is not None:
            cfg.scripts_dir = _str_option("hooks.scripts_dir", raw["scripts_dir"]) or "hooks"
        if raw.get("mode") is not None:
            cfg.mode = _enum_option("hooks.mode", raw["mode"], HOOK_MODES)
        if raw.get("builtin") is not None:
            cfg.builtin = _builtin_option(raw["builtin"])
        if raw.get("disabled") is not None:
            cfg.disabled = _str_list_option("hooks.disabled", raw["disabled"])
        if raw.get("bridges") is not None:
            cfg.bridges = _enum_option("hooks.bridges", raw["bridges"], HOOK_BRIDGES)
        if raw.get("bridges_dir") is not None:
            cfg.bridges_dir = _str_option("hooks.bridges_dir", raw["bridges_dir"])
        if raw.get("runtime") is not None:
            cfg.runtime = _enum_option("hooks.runtime", raw["runtime"], HOOK_RUNTIMES)
        if raw.get("remote") is not None:
            remote = _str_option("hooks.remote", raw["remote"]) if isinstance(raw["remote"], str) else raw["remote"]
            if remote is not None:
                if _hostport(remote) is None:
                    raise ValueError(f"hooks.remote 는 host:port 형식 (현재 값: {raw['remote']!r})")
                cfg.remote = remote
        if raw.get("remote_token") is not None:
            cfg.remote_token = _str_option("hooks.remote_token", raw["remote_token"])
        for key, lo, hi in (("device_timeout", 1, 120), ("attach_timeout", 5, 300), ("script_timeout", 5, 300),
                            ("resume_grace", 0, 60), ("reconnect_delay", 1, 300), ("reconnect_max", 0, 100),
                            ("max_events", 100, 100000), ("max_file_bytes", 1024, 104857600), ("load_budget", 30, 900),
                            ("restore_hours", 0, 720), ("keep_sessions", 1, 1000)):
            if raw.get(key) is not None:
                setattr(cfg, key, _int_option(f"hooks.{key}", raw[key], lo, hi))
        if raw.get("version_policy") is not None:
            cfg.version_policy = _enum_option("hooks.version_policy", raw["version_policy"], HOOK_VERSION_POLICIES)
        if raw.get("params") is not None:
            cfg.params = _params_option(raw["params"])
        if raw.get("spawn_aux") is not None:
            cfg.spawn_aux = _spawn_aux_option(raw["spawn_aux"])
        return cfg


def _builtin_option(value: Any) -> str | list[str]:
    if isinstance(value, str) and value.strip().lower() in HOOK_BUILTIN_MODES:
        return value.strip().lower()
    if isinstance(value, (list, tuple)) and all(isinstance(v, str) and v.strip() for v in value):
        names = [v.strip() for v in value]
        known = _builtin_script_names()
        if known is not None:
            bad = [n for n in names if n not in known]
            if bad:
                raise ValueError(f"hooks.builtin 에 알 수 없는 내장 스크립트: {', '.join(bad)} → xraygun hooks list --builtin")
        return names
    raise ValueError(f"hooks.builtin 은 {', '.join(HOOK_BUILTIN_MODES)} 또는 내장 스크립트 이름 목록 (현재 값: {value!r})")


def _params_option(value: Any) -> dict[str, dict[str, Any]]:
    """hooks.params 정규화. 값은 스크립트에 JSON(xr.params)으로 전달되므로 json_compatible 로 바꾼다
    (YAML 날짜 → ISO 8601 문자열, 집합 → 목록, bytes 등은 ValueError)."""
    if not isinstance(value, dict):
        raise ValueError(f"hooks.params 는 {{스크립트 이름: {{파라미터: 값}}}} 매핑 (현재 값: {value!r})")
    out: dict[str, dict[str, Any]] = {}
    for name, params in value.items():
        if params is None:
            params = {}
        if not isinstance(name, str) or not name.strip() or not isinstance(params, dict):
            raise ValueError(f"hooks.params 는 {{스크립트 이름: {{파라미터: 값}}}} 매핑 (현재 값: {value!r})")
        out[name.strip()] = json_compatible({str(k): v for k, v in params.items()}, f"hooks.params.{name.strip()}")
    return out


def _spawn_aux_option(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or any(k not in SPAWN_AUX_KEYS for k in value):
        raise ValueError(f"hooks.spawn_aux 허용 키: {', '.join(SPAWN_AUX_KEYS)} (현재 값: {value!r})")
    return {str(k): v for k, v in value.items() if v is not None}


@dataclass
class TrafficConfig:
    """xraygun.yaml 의 traffic 매핑: 프록시 트래픽 수집·분석 설정 (flows.FlowService 가 그대로 사용).

    경로 키(ca_file, watch_dir, import_dirs, tracker_list)는 load_project 가 프로젝트 파일 기준으로 절대 경로로 바꾼다.
    ingest_token 은 환경 변수 XRAYGUN_INGEST_TOKEN 이 설정 파일 값보다 우선한다.
    """

    enabled: bool = False                  # 트래픽 서비스·/api/flows* 라우트·flow.* 플러그인·대시보드 트래픽 탭 사용 여부
    proxy_tool: str = "mitmproxy"          # mitmproxy | burp | caido
    proxy_listen: str = "127.0.0.1:8080"   # 기기가 접속할 프록시 리스너 host:port
    transport: str = "usb"                 # usb | wifi | wireguard | manual
    ca_file: str | None = None             # 프록시 CA 인증서 (PEM/DER). null 이면 mitmproxy 기본 경로 (CLI 에서 해석)
    ingest_token: str | None = None        # POST /api/flows Bearer 토큰 (16자 이상)
    allow_remote_ingest: bool = False      # 루프백 외 피어 수락 (ingest_token 필수)
    max_flows: int = 5000                  # 메모리 링 100 이상 200000 이하
    body_limit: int = 262144               # 메시지별 디스크 보존 본문 바이트 0 이상 4194304 이하
    body_preview: int = 4096               # 메모리·목록 응답 미리보기 바이트 0 이상 65536 이하
    persist: bool = True                   # evidence_dir/flows/flows.jsonl 기록
    watch_dir: str | None = None           # 프록시 내보내기 감시 디렉터리
    import_dirs: list[str] = field(default_factory=list)        # POST /api/flows/import 가 읽을 수 있는 추가 디렉터리
    first_party_hosts: list[str] = field(default_factory=list)  # 1차 도메인 (와일드카드 허용), 비우면 target.api_hosts
    ignore_hosts: list[str] = field(default_factory=list)       # 저장·판정에서 제외하는 호스트 글롭
    min_attribution: float = 0.6           # 귀속 점수 판정 임계 0.0 이상 1.0 이하
    mask_mode: str = "off"                 # 트래픽·후킹 값의 저장 방식: off(원문) | partial | full
    pii_markers: list[str] = field(default_factory=list)        # 점검자 입력 테스트 값 (각 4자 이상), 값은 출력되지 않음
    tracker_list: str | None = None        # DuckDuckGo TDS / Exodus JSON 파일 (flow.hosts)
    foreground_sampler: bool = False       # 캡처 세션 중 1초 전면 앱 샘플링 (선택)
    auto_session: bool = True              # 서비스 시작 시 활성 캡처 세션이 없으면 자동 시작 (ca_trust=unknown)
    import_max_mb: int = 64                # json.load 기반 가져오기 파일 상한(MB) 8 이상 2048 이하
    bodies_max_mb: int = 1024              # evidence_dir/flows/bodies/ 상한(MB) 64 이상 65536 이하
    scan_binary: bool = True               # 바이너리 본문의 출력 가능 구간을 마커·민감 패턴으로 검사
    uid_lookup: bool = True                # 소켓 소유자 UID 조회 (Android, 캡처 세션 중 비루프백 클라이언트 플로우 → adb /proc/net/tcp·tcp6 + pm list packages -U)
    wireguard_apps: list[str] = field(default_factory=list)     # transport: wireguard 에서 WireGuard 앱 Included Applications 로 지정한 패키지
    wireguard_peer: str = "10.0.0.1"       # WireGuard 기기 피어 주소 (mitmproxy 가 생성한 클라이언트 설정의 Address)

    def to_dict(self) -> dict[str, Any]:
        """설정 출력용 사전. ingest_token 은 '설정됨 (N자)', pii_markers 는 <marker:k> 자리표시자로 가린다 (값은 출력되지 않음)."""
        return {
            "enabled": self.enabled, "proxy_tool": self.proxy_tool, "proxy_listen": self.proxy_listen, "transport": self.transport,
            "ca_file": self.ca_file, "ingest_token": _redact_secret(self.ingest_token), "allow_remote_ingest": self.allow_remote_ingest,
            "max_flows": self.max_flows, "body_limit": self.body_limit, "body_preview": self.body_preview, "persist": self.persist,
            "watch_dir": self.watch_dir, "import_dirs": list(self.import_dirs), "first_party_hosts": list(self.first_party_hosts),
            "ignore_hosts": list(self.ignore_hosts), "min_attribution": self.min_attribution, "mask_mode": self.mask_mode,
            "pii_markers": [f"<marker:{i}>" for i in range(1, len(self.pii_markers) + 1)], "tracker_list": self.tracker_list,
            "foreground_sampler": self.foreground_sampler, "auto_session": self.auto_session, "import_max_mb": self.import_max_mb,
            "bodies_max_mb": self.bodies_max_mb, "scan_binary": self.scan_binary, "uid_lookup": self.uid_lookup,
            "wireguard_apps": list(self.wireguard_apps), "wireguard_peer": self.wireguard_peer,
        }

    @property
    def listen_host(self) -> str:
        return (_hostport(self.proxy_listen) or ("127.0.0.1", 8080))[0]

    @property
    def listen_port(self) -> int:
        return (_hostport(self.proxy_listen) or ("127.0.0.1", 8080))[1]

    @property
    def listen_is_loopback(self) -> bool:
        return self.listen_host.lower() in LOOPBACK_HOSTS

    @classmethod
    def from_dict(cls, raw: Any) -> "TrafficConfig":
        """traffic 매핑 정규화. None 은 기본값, 누락 키는 기본값, 알 수 없는 키·형식 오류·키 간 제약 위반은 ValueError."""
        allowed = tuple(cls.__dataclass_fields__)
        if raw is None:
            return cls()
        if not isinstance(raw, dict):
            raise ValueError(f"traffic 은 매핑이어야 함 (허용 키: {', '.join(allowed)})")
        unknown = sorted(k for k in raw if k not in cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"traffic 에 알 수 없는 키: {', '.join(unknown)} (허용: {', '.join(allowed)})")
        cfg = cls()
        for key in ("enabled", "allow_remote_ingest", "persist", "foreground_sampler", "auto_session", "scan_binary", "uid_lookup"):
            if raw.get(key) is not None:
                setattr(cfg, key, _bool_option(f"traffic.{key}", raw[key]))
        if raw.get("wireguard_apps") is not None:
            cfg.wireguard_apps = _package_list_option("traffic.wireguard_apps", raw["wireguard_apps"])
        if raw.get("wireguard_peer") is not None:
            cfg.wireguard_peer = _wireguard_peer_option("traffic.wireguard_peer", raw["wireguard_peer"])
        if raw.get("proxy_tool") is not None:
            cfg.proxy_tool = _enum_option("traffic.proxy_tool", raw["proxy_tool"], PROXY_TOOLS)
        if raw.get("proxy_listen") is not None:
            if _hostport(raw["proxy_listen"]) is None:
                raise ValueError(f"traffic.proxy_listen 는 host:port 형식 (현재 값: {raw['proxy_listen']!r})")
            cfg.proxy_listen = raw["proxy_listen"].strip()
        if raw.get("transport") is not None:
            cfg.transport = _enum_option("traffic.transport", raw["transport"], TRANSPORTS)
        for key in ("ca_file", "watch_dir", "tracker_list"):
            if raw.get(key) is not None:
                setattr(cfg, key, _str_option(f"traffic.{key}", raw[key]))
        if raw.get("ingest_token") is not None:
            cfg.ingest_token = _ingest_token_option(raw["ingest_token"])
        for key, lo, hi in (("max_flows", 100, 200000), ("body_limit", 0, 4194304), ("body_preview", 0, 65536),
                            ("import_max_mb", 8, 2048), ("bodies_max_mb", 64, 65536)):
            if raw.get(key) is not None:
                setattr(cfg, key, _int_option(f"traffic.{key}", raw[key], lo, hi))
        for key in ("import_dirs", "first_party_hosts", "ignore_hosts"):
            if raw.get(key) is not None:
                values = _str_list_option(f"traffic.{key}", raw[key]) if key == "import_dirs" else _hosts_option(f"traffic.{key}", raw[key])
                setattr(cfg, key, values)
        if raw.get("min_attribution") is not None:
            cfg.min_attribution = _float_option("traffic.min_attribution", raw["min_attribution"], 0.0, 1.0)
        if raw.get("mask_mode") is not None:
            mode = "off" if raw["mask_mode"] is False else raw["mask_mode"]      # YAML 1.1 은 따옴표 없는 off 를 false 로 읽는다
            cfg.mask_mode = _enum_option("traffic.mask_mode", mode, MASK_MODES)
        if raw.get("pii_markers") is not None:
            cfg.pii_markers = _pii_markers_option(raw["pii_markers"])
        if cfg.allow_remote_ingest and not cfg.ingest_token:
            raise ValueError("traffic.allow_remote_ingest 는 ingest_token 설정 시에만 true 가능")
        return cfg

    def startup_warnings(self, target: Any = None) -> list[str]:
        """키 간 제약 중 오류가 아닌 경고: Wi-Fi/WireGuard 전송에 루프백 리스너 (애드온 --listen-host 로 대체 가능), WireGuard 포함 앱 선언이
        적용되지 않는 조합 (transport 가 wireguard 아님, target 이 주어지면 iOS 대상·대상 앱 미포함)."""
        out: list[str] = []
        if self.transport in ("wifi", "wireguard") and self.listen_is_loopback:
            out.append(f"transport: {self.transport} 에서 proxy_listen 이 루프백 → 기기 도달 불가, proxy_listen 을 호스트 LAN 주소로 지정")
        if self.wireguard_apps and self.transport != "wireguard":
            out.append(f"traffic.wireguard_apps 는 transport: wireguard 에서만 적용 → 현재 {self.transport}, 앱별 터널 귀속 미적용")
        elif self.wireguard_apps and target is not None:
            platform = str(getattr(target, "platform", "") or "")
            package = str(getattr(target, "package", "") or "")
            if platform == "ios":
                out.append("iOS WireGuard 앱은 앱별 터널(Included Applications) 미지원 → traffic.wireguard_apps 는 Android 대상에만 적용")
            elif package and package not in self.wireguard_apps:
                out.append(f"traffic.wireguard_apps 에 대상 앱 {package} 없음 → 터널 플로우 귀속 상향 없음 (근거만 기록)")
        return out


_PACKAGE_NAME_RX = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_][A-Za-z0-9_-]*)+$")
WIREGUARD_APPS_MAX = 64


def _package_list_option(key: str, value: Any) -> list[str]:
    """패키지 이름 목록 (Android 패키지·iOS 번들 ID 형식, 점으로 구분된 2개 이상 구간, 중복 제거, 최대 64개). 문자열 하나도 목록으로."""
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)) or any(v is None or isinstance(v, bool) or not isinstance(v, str) for v in value):
        raise ValueError(f"{key} 는 패키지 이름 목록 (현재 값: {value!r})")
    out: list[str] = []
    for item in value:
        name = item.strip()
        if not _PACKAGE_NAME_RX.match(name):
            raise ValueError(f"{key} 원소는 패키지 이름 형식 (예: com.example.app, 현재 값: {item!r})")
        if name not in out:
            out.append(name)
    if len(out) > WIREGUARD_APPS_MAX:
        raise ValueError(f"{key} 는 {WIREGUARD_APPS_MAX}개 이하 (현재 {len(out)}개)")
    return out


def _ip_option(key: str, value: Any) -> str:
    """IP 주소 리터럴 (IPv4·IPv6, 대괄호·포트 없음) → 정규 표기 문자열."""
    if isinstance(value, bool) or not isinstance(value, str):
        raise ValueError(f"{key} 는 IP 주소 (예: 10.0.0.1, 현재 값: {value!r})")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise ValueError(f"{key} 는 IP 주소 (예: 10.0.0.1, 현재 값: {value!r})") from None


def _wireguard_peer_option(key: str, value: Any) -> str:
    """WireGuard 기기 피어 주소: 유니캐스트 IP 만 (루프백·미지정·멀티캐스트·브로드캐스트는 기기 터널 주소가 될 수 없고, 루프백이면 호스트 도구·
    adb reverse 의 루프백 플로우까지 터널 플로우로 귀속된다)."""
    text = _ip_option(key, value)
    addr = ipaddress.ip_address(text)
    mapped = getattr(addr, "ipv4_mapped", None)            # ::ffff:a.b.c.d 는 IPv4 기준으로도 본다 (사상 주소 판정은 Python 버전마다 다름)
    if any(a.is_loopback or a.is_unspecified or a.is_multicast or str(a) == "255.255.255.255" for a in (addr, mapped) if a is not None):
        raise ValueError(f"{key} 는 기기 WireGuard 터널 주소(유니캐스트 IP, 예: 10.0.0.1) → 루프백·미지정·멀티캐스트·브로드캐스트 주소 불가 "
                         f"(현재 값: {value!r})")
    return text


def _hosts_option(key: str, value: Any) -> list[str]:
    """호스트 목록: target.api_hosts 와 같은 수용 규칙 (문자열 하나도 목록으로)."""
    if value is None or value == "":
        return []
    if isinstance(value, (str, int)) and not isinstance(value, bool):
        return [str(value).strip()] if str(value).strip() else []
    if isinstance(value, (list, tuple, set)):
        return [str(h).strip() for h in value if h is not None and str(h).strip()]
    raise ValueError(f"{key} 는 호스트 목록이어야 함: {value!r}")


def _ingest_token_option(value: Any) -> str | None:
    if isinstance(value, bool) or isinstance(value, (dict, list, tuple, set)):
        raise ValueError(f"traffic.ingest_token 은 {INGEST_TOKEN_MIN}자 이상 문자열 (현재 값: {value!r})")
    text = str(value).strip()
    if not text:
        return None
    if len(text) < INGEST_TOKEN_MIN:
        raise ValueError(f"traffic.ingest_token 은 {INGEST_TOKEN_MIN}자 이상 문자열 (현재 길이: {len(text)})")
    return text


def _pii_markers_option(value: Any) -> list[str]:
    if isinstance(value, (str, int)) and not isinstance(value, bool):
        value = [value]
    if not isinstance(value, (list, tuple)) or any(v is None or isinstance(v, bool) or isinstance(v, (dict, list, tuple, set)) for v in value):
        raise ValueError(f"traffic.pii_markers 는 문자열 목록이어야 함: {value!r}")
    markers = [str(v).strip() for v in value]
    if any(len(m) < PII_MARKER_MIN for m in markers):
        raise ValueError(f"traffic.pii_markers 원소는 {PII_MARKER_MIN}자 이상")
    return markers


SENSITIVE_NAMES_MAX = 200


def _sensitive_names_option(value: Any) -> list[str]:
    """target.sensitive_names: 비밀값을 담는 이름의 목록 (* 는 아무 글자). 모든 이름에 맞는 표기는 받지 않는다."""
    if isinstance(value, (str, int)) and not isinstance(value, bool):
        value = [value]
    if not isinstance(value, (list, tuple)) or any(not isinstance(v, (str, int)) or isinstance(v, bool) for v in value):
        raise ValueError(f"target.sensitive_names 는 이름 목록이어야 함: {value!r}")
    names = list(dict.fromkeys(name for v in value if (name := str(v).strip())))
    if wide := [n for n in names if not n.replace("*", "")]:
        raise ValueError(f"target.sensitive_names 에 모든 이름과 일치하는 표기({wide[0]}) → 이름의 일부라도 지정")
    if len(names) > SENSITIVE_NAMES_MAX or any(len(n) > 200 for n in names):
        raise ValueError(f"target.sensitive_names 는 {SENSITIVE_NAMES_MAX}개, 이름마다 200자까지")
    return names


_PEM_CERT_RX = re.compile(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S)


def _der_certificate(data: bytes) -> bool:
    """DER 인코딩 X.509 인증서 외형 검사: SEQUENCE 길이가 파일 크기와 일치하고 첫 원소(tbsCertificate)도 SEQUENCE."""
    if len(data) < 4 or data[0] != 0x30:
        return False
    first = data[1]
    if first < 0x80:
        length, header = first, 2
    else:
        n = first & 0x7F
        if n == 0 or n > 4 or len(data) < 2 + n:
            return False
        length, header = int.from_bytes(data[2:2 + n], "big"), 2 + n
    if header + length != len(data.rstrip(b"\r\n\t ")) and header + length != len(data):
        return False
    return data[header] == 0x30


def looks_like_certificate(data: bytes) -> bool:
    """PEM(CERTIFICATE 블록) 또는 DER X.509 인증서로 해석 가능한지. 외부 암호 라이브러리 없이 ASN.1 외형만 확인한다."""
    m = _PEM_CERT_RX.search(data)
    if m:
        try:
            der = base64.b64decode(b"".join(m.group(1).split()), validate=True)
        except (ValueError, TypeError):
            return False
        return _der_certificate(der)
    return _der_certificate(data)


@dataclass
class ProjectConfig:
    name: str = "앱 취약점 진단"
    checklist: str = "mobile_masvs_ko"
    state_file: str | None = ".xraygun/state.json"
    run_on_start: bool = True
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    target: Target = field(default_factory=Target)
    base_dir: Path = field(default_factory=Path.cwd)
    path: Path | None = None                    # 읽은 xraygun.yaml (시뮬레이션이면 없음)
    demo: bool = False
    engine: EngineConfig = field(default_factory=EngineConfig)
    hooks: HooksConfig = field(default_factory=HooksConfig)
    traffic: TrafficConfig = field(default_factory=TrafficConfig)
    stores: StoresConfig = field(default_factory=StoresConfig)
    # load_project 가 모은 시작 경고 (오류가 아닌 설정 상태: 스크립트 디렉터리 없음, 감시 디렉터리 없음, 루프백 리스너 등).
    # CLI 는 serve/run 전에 출력하고, 엔진은 warnings= 로 받으면 시작 시 1회 로그로 남긴다
    warnings: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        # host 는 바인드 표기(대괄호 없음)로 보관: '--host [::1]'·server.host: "[::1]" 도 '::1' 로 바인드하고, URL 은 server_url 이 대괄호를 붙인다.
        # 빈 값·null 은 기본 주소 (CLI 의 빈 --host 와 같은 규칙; 빈 문자열을 uvicorn 에 넘기면 경고 없이 모든 인터페이스에 바인드됨)
        self.host = bind_host(self.host) or DEFAULT_HOST

    def resolve(self, p: str | None) -> str | None:
        """경로 정규화: 홈 디렉터리 경로(~/) 확장 후 상대 경로는 프로젝트 파일 디렉터리(base_dir) 기준으로 해석."""
        if not p:
            return None
        path = Path(str(p)).expanduser()
        if not path.is_absolute():
            path = self.base_dir / path
        return str(path)

    @property
    def state_path(self) -> Path | None:
        return Path(self.resolve(self.state_file)) if self.state_file else None

    @property
    def server_url(self) -> str:
        """같은 장비에서 이 서버에 접속하는 주소 (대시보드 안내, 표식 .server.json, 중복 서버 확인, mitmdump 애드온 xraygun_url 공용).
        CLI 세션 갱신은 cli.running_project_server 가 표식의 주소, 그다음 이 주소를 확인한다.
        IPv6 는 대괄호('::1' → http://[::1]:8765), 모든 인터페이스 바인드는 루프백(0.0.0.0 → 127.0.0.1, :: → [::1])."""
        return f"http://{connect_host(self.host)}:{self.port}"

    @property
    def listen_address(self) -> str:
        """바인드 주소 표기 host:port (IPv6 는 [주소]:포트): 노출 경고·수신 주소 안내·바인드 오류 문구용."""
        return f"{url_host(self.host)}:{self.port}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "checklist": self.checklist, "state_file": self.state_file,
            "run_on_start": self.run_on_start, "server": {"host": self.host, "port": self.port},
            "engine": self.engine.to_dict() if isinstance(self.engine, EngineConfig) else self.engine,
            "hooks": self.hooks.to_dict() if isinstance(self.hooks, HooksConfig) else self.hooks,
            "traffic": self.traffic.to_dict() if isinstance(self.traffic, TrafficConfig) else self.traffic,
            "stores": self.stores.to_dict(),
            "target": self.target.to_dict(), "demo": self.demo, "warnings": list(self.warnings),
        }


def demo_dir(platform: str = "android") -> Path:
    return Path(str(resources.files("xraygun") / "demo" / platform))


def demo_work_dir(platform: str = "android") -> Path:
    """데모 작업 디렉터리 (임시 디렉터리 아래, 쓰기 가능): evidence/ 와 hooks/ 가 이 아래에 놓인다. 패키지 디렉터리는 읽기 전용."""
    import tempfile
    return Path(tempfile.gettempdir()) / f"xraygun-demo-{platform}"


def demo_project(platform: str = "android", host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> ProjectConfig:
    """기기/바이너리 없이 동작을 확인할 수 있는 시뮬레이션 프로젝트 (android | ios). 후킹·트래픽 서비스도 시뮬레이션으로 켠다."""
    if platform not in ("android", "ios"):
        raise ValueError(f"데모 플랫폼은 android 또는 ios 중 하나 (현재 값: {platform!r})")
    d = demo_dir(platform)
    work = demo_work_dir(platform)
    if platform == "android":
        target = Target(platform="android", package="com.example.demoapp",
                        manifest=str(d / "AndroidManifest.xml"), source_dir=str(d / "src"),
                        device="demo", api_hosts=[], evidence_dir=str(work / "evidence"))
    else:
        target = Target(platform="ios", package="com.example.demoapp",
                        app_dir=str(d / "DemoApp.app"), source_dir=str(d / "src"),
                        device="demo", api_hosts=[], evidence_dir=str(work / "evidence"))
    hooks = HooksConfig(enabled=True, autostart=True, mode="attach", builtin="auto", scripts_dir=str(work / "hooks"))
    traffic = TrafficConfig(enabled=True, first_party_hosts=["*.demo.test"], pii_markers=["alice@demo.test"])
    return ProjectConfig(
        name=f"시뮬레이션 프로젝트 ({'Android' if platform == 'android' else 'iOS'})",
        checklist="mobile_masvs_ko",
        state_file=None,
        run_on_start=True,
        host=host, port=port,
        target=target,
        base_dir=d, demo=True,
        hooks=hooks, traffic=traffic,
    )


def _resolve_service_paths(cfg: ProjectConfig) -> list[str]:
    """hooks/traffic 의 경로 키를 프로젝트 기준 절대 경로로 바꾸고 존재·내용 조건을 검사한다.

    오류(ValueError): bridges_dir 에 번들 파일 없음, ca_file 없음·인증서 해석 실패, tracker_list 없음.
    경고(반환값): scripts_dir 없음(hooks.enabled 일 때), watch_dir 없음(traffic.enabled 일 때), 루프백 리스너 + Wi-Fi/WireGuard 전송.
    """
    warnings: list[str] = []
    hooks, traffic = cfg.hooks, cfg.traffic
    hooks.scripts_dir = cfg.resolve(hooks.scripts_dir) or cfg.resolve("hooks") or "hooks"
    if hooks.enabled and not Path(hooks.scripts_dir).is_dir():
        warnings.append(f"후킹 스크립트 디렉터리 없음: {hooks.scripts_dir} → xraygun hooks init 으로 생성")
    if hooks.bridges_dir:
        hooks.bridges_dir = cfg.resolve(hooks.bridges_dir)
        bridge_root = Path(hooks.bridges_dir)
        if not all((bridge_root / name).is_file() for name in BRIDGE_FILES):
            raise ValueError(f"hooks.bridges_dir 에 {'/'.join(BRIDGE_FILES)} 없음: {hooks.bridges_dir}")
    if traffic.ca_file:
        traffic.ca_file = cfg.resolve(traffic.ca_file)
        ca_path = Path(traffic.ca_file)
        if not ca_path.is_file():
            raise ValueError(f"traffic.ca_file 없음: {traffic.ca_file} → 프록시 CA 인증서 경로 확인")
        try:
            data = ca_path.read_bytes()
        except OSError as e:
            raise ValueError(f"traffic.ca_file 인증서 해석 실패: {traffic.ca_file} ({e})") from e
        if not looks_like_certificate(data):
            raise ValueError(f"traffic.ca_file 인증서 해석 실패: {traffic.ca_file}")
    if traffic.watch_dir:
        traffic.watch_dir = cfg.resolve(traffic.watch_dir)
        if traffic.enabled and not Path(traffic.watch_dir).is_dir():
            warnings.append(f"트래픽 감시 디렉터리 없음: {traffic.watch_dir} → traffic.watch_dir 경로 확인 또는 디렉터리 생성")
    traffic.import_dirs = [cfg.resolve(p) or p for p in traffic.import_dirs]
    if traffic.tracker_list:
        traffic.tracker_list = cfg.resolve(traffic.tracker_list)
        if not Path(traffic.tracker_list).is_file():
            raise ValueError(f"traffic.tracker_list 파일 없음: {traffic.tracker_list}")
    if traffic.enabled:
        warnings.extend(traffic.startup_warnings(cfg.target))
    return warnings


def load_project(path: str | Path | None = None, *, demo: str | bool | None = None,
                 host: str | None = None, port: int | None = None) -> ProjectConfig:
    if demo:
        platform = demo if isinstance(demo, str) else "android"
        return demo_project(platform, host or DEFAULT_HOST, port or DEFAULT_PORT)
    p = Path(str(path or DEFAULT_PROJECT_FILE)).expanduser()
    if not p.exists():
        raise FileNotFoundError(f"프로젝트 설정 파일 없음: {p} → xraygun init 으로 생성 또는 --demo 로 실행")
    with open(p, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError(f"프로젝트 설정 파일 형식 오류: {p} (최상위가 매핑이 아님)")
    server = data.get("server") or {}
    if not isinstance(server, dict):
        raise ValueError("server 는 host/port 매핑이어야 함")
    raw_target = data.get("target") or {}
    if not isinstance(raw_target, dict):
        raise ValueError("target 은 매핑이어야 함")
    # platform·package 형식 등 target 검증 오류는 ValueError 로 전파되어 CLI 가 "프로젝트 설정 파일 해석 실패: ..." 로 표시
    target = Target.from_dict(raw_target)
    ssh = target.extra.get("ssh")
    if ssh is True or not isinstance(ssh, (str, int, float, type(None))):
        raise ValueError("target.ssh 는 xraygun ssh add 로 등록한 계정 이름이나 false → 주소와 비밀번호는 설정 파일에 적지 않음")     # 잘못 적은 비밀번호를 되풀이하지 않는다
    if target.extra.get("sensitive_names") is not None:
        target.extra["sensitive_names"] = _sensitive_names_option(target.extra["sensitive_names"])
    engine = EngineConfig.from_dict(data.get("engine"))
    stores = StoresConfig.from_dict(data.get("stores"))
    hooks = HooksConfig.from_dict(data.get("hooks"))
    raw_traffic = data.get("traffic")
    env_token = os.environ.get(INGEST_TOKEN_ENV, "").strip()
    if env_token:
        # 환경 변수가 설정 파일의 토큰보다 우선 (파일에 비밀값을 남기지 않는 경로). 길이 규칙은 같은 검증을 거친다
        if raw_traffic is None:
            raw_traffic = {}
        if not isinstance(raw_traffic, dict):
            raise ValueError(f"traffic 은 매핑이어야 함 (허용 키: {', '.join(TrafficConfig.__dataclass_fields__)})")
        raw_traffic = dict(raw_traffic, ingest_token=env_token)
    traffic = TrafficConfig.from_dict(raw_traffic)
    state_file = data.get("state_file", ".xraygun/state.json")
    cfg = ProjectConfig(
        name=str(data.get("name", "앱 취약점 진단")),
        checklist=str(data.get("checklist", "mobile_masvs_ko")),
        state_file=str(state_file) if state_file else None,
        run_on_start=bool(data.get("run_on_start", True)),
        host=host or (DEFAULT_HOST if server.get("host") is None else str(server.get("host"))),
        port=port or int(server.get("port", DEFAULT_PORT)),
        target=target,
        base_dir=p.resolve().parent,
        path=p.resolve(),
        engine=engine,
        hooks=hooks,
        traffic=traffic,
        stores=stores,
    )
    # 상대 경로는 프로젝트 파일 기준으로 해석 (홈 디렉터리 경로 ~/ 확장 포함)
    for attr in ("apk", "manifest", "source_dir", "ipa", "app_dir", "evidence_dir"):
        v = getattr(cfg.target, attr)
        if v:
            setattr(cfg.target, attr, cfg.resolve(v))
    extra = cfg.target.extra
    for key in ("res_dir", "entitlements"):
        if isinstance(extra.get(key), str) and extra[key]:
            extra[key] = cfg.resolve(extra[key])
    if isinstance(extra.get("sca_files"), list):
        extra["sca_files"] = [cfg.resolve(str(f)) for f in extra["sca_files"] if f]
    source = Path(cfg.target.source_dir) if cfg.target.source_dir else None
    if source is not None and source.name == "sources" and (source.parent / "resources" / "AndroidManifest.xml").is_file():
        cfg.target.source_dir = str(source.parent)            # jadx 출력의 sources 만 적으면 resources 의 문자열과 스크립트를 점검하지 못하므로 출력 폴더 전체를 본다
    if not cfg.target.evidence_dir:
        # 기본 증적 위치: state_file 과 같은 디렉터리의 evidence/, state_file 이 없으면 프로젝트 기준 .xraygun/evidence
        sp = cfg.state_path
        cfg.target.evidence_dir = str(sp.parent / "evidence") if sp else cfg.resolve(".xraygun/evidence")
    cfg.warnings.extend(_resolve_service_paths(cfg))
    checklist_path = Path(cfg.checklist).expanduser()
    if checklist_path != Path(cfg.checklist):
        cfg.checklist = str(checklist_path)
    if not checklist_path.is_absolute() and (cfg.base_dir / checklist_path).exists():
        cfg.checklist = str(cfg.base_dir / checklist_path)
    return cfg


def render_project_template(name: str = "앱 취약점 진단") -> str:
    """내장 체크리스트 목록을 반영한 프로젝트 설정 템플릿 문자열."""
    from .checklist import builtin_checklists
    builtins = ", ".join(builtin_checklists()) or "mobile_masvs_ko"
    return PROJECT_TEMPLATE.format(name=name, builtins=builtins)


def write_project_template(path: str | Path, name: str = "앱 취약점 진단") -> Path:
    p = Path(str(path)).expanduser()
    if p.exists():
        raise FileExistsError(f"이미 존재하는 파일: {p}")
    p.write_text(render_project_template(name), encoding="utf-8")
    return p


def save_target_ssh(path: str | Path, name: str) -> None:
    """xraygun.yaml 의 target.ssh 만 바꾼다. 주석과 다른 줄은 그대로 두고, 바꾼 내용을 다시 해석해 다른 값이 달라지면 저장하지 않는다 (ValueError)."""
    file = Path(path)
    raw = file.read_bytes().decode("utf-8")
    lines = raw.splitlines(keepends=True)
    by_hand = f"xraygun.yaml 의 target 항목을 자동으로 고칠 수 없음 → target 아래에 ssh: \"{name}\" 을 직접 입력"
    start = next((i for i, line in enumerate(lines) if re.match(r"target\s*:\s*(?:#.*)?$", line.rstrip())), None)
    if start is None:
        raise ValueError(by_hand)
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"[^\s#]", lines[i])), len(lines))
    child = next((m[1] for line in lines[start + 1:end] if (m := re.match(r"([ ]+)[^\s#]", line))), "  ")
    at = next((i for i in range(start + 1, end) if re.match(rf"{child}ssh\s*:", lines[i])), None)
    newline = "\r\n" if lines[start].endswith("\r\n") else "\n"
    if at is None:
        after = next((i for i in range(start + 1, end) if re.match(rf"{child}device\s*:", lines[i])), start)
        lines[after] = lines[after].rstrip("\r\n") + newline
        lines.insert(after + 1, f'{child}ssh: "{name}"{newline}')
    else:
        comment = re.search(r"\s#.*$", lines[at].rstrip())
        lines[at] = f'{child}ssh: "{name}"'.ljust(33 if comment else 0) + (comment[0] if comment else "") + newline
    text = "".join(lines)
    before, after_edit = yaml.safe_load(raw), yaml.safe_load(text)
    if not isinstance(before, dict) or {**before, "target": {**(before.get("target") or {}), "ssh": name}} != after_edit:
        raise ValueError(by_hand)
    temporary = file.with_name(f".{file.name}.tmp")
    temporary.write_bytes(text.encode("utf-8"))
    shutil.copymode(file, temporary)
    os.replace(temporary, file)
