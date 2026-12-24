"""플로우 귀속 (DESIGN §6.5): 세션 창·리스너·클라이언트 IP·전면 앱 샘플·호스트 분류·UA·SNI 신호의 점수 사다리 + 상향 근거 3종.

상향 근거 (§6.5 예약 경로, R2 §5 D·I·E). 어느 근거도 기존 수준을 낮추지 않으며, 세션 밖 플로우(session=None)는 근거만 기록하고 weak 상한을
유지한다 (미세션 플로우는 귀속 최대 weak 규칙). 근거는 attribution 의 선택 키(model.ATTRIBUTION_EVIDENCE_KEYS)와 methods 에 남는다.
- 소켓 소유자 UID (D): 기기 /proc/net/tcp·tcp6 행(로컬 포트·원격 주소·uid)과 플로우의 클라이언트 소스 포트(client.port)·리스너(sockname,
  source.listener)를 맞춘다. 관측 시각이 플로우 시작 −5초부터 끝 +60초 안이어야 하고, 창 안 관측이 서로 다른 소켓(inode·uid 상이)을
  가리키면 플로우 수명 구간([시작, 끝]) 안의 관측만 쓰며 그것도 없거나 엇갈리면 판단하지 않는다 (포트 재사용 오인 방지). uid → 패키지가
  대상 앱 하나면 exact (methods `uid:<패키지>`), 공유 UID 에 대상 앱이 들어 있으면 strong (`uid_shared:<uid>`), 다른 앱이면 근거만
  (`uid_other:<패키지>`). 표에 없는 앱 대역 uid(appId 10000–19999)는 그 uid 로 패키지 표를 다시 읽은 뒤에도 없을 때(mark_unmapped)만
  'unknown' 근거(`uid_other:<uid>`)가 되고 그 전에는 판단 보류(근거 없음): 재설치로 uid 가 바뀐 대상 앱을 다른 앱으로 굳히지 않는다.
- WireGuard 앱별 터널 (I): transport: wireguard 에서 기기 피어 주소(client.ip)·WireGuard 모드(client.mode, 알 수 없으면 생략)로 온 플로우.
  점검자가 선언한 포함 앱(Included Applications)이 대상 앱 하나면 exact (`wireguard:<피어>`), 다른 앱도 포함하면 근거만 (`wireguard_shared:<피어>`).
  선언은 운영자 설정이므로 측정한 소켓 소유자가 다른 앱·모르는 uid 면 올리지 않는다 (WireGuard 앱이 모든 앱 터널로 남은 경우 오인 방지).
- 후킹 접속 조인 (E): network_apis_* 의 url·connect 이벤트(호스트·포트·기기 시각)를 skew_ms 로 보정(host_ts = (ts − skew_ms)/1000)한 뒤
  플로우의 호스트·포트와 ±2초 창으로 맞추면 strong (`hook_connect`). 서버 IP 비교는 후킹 기록과 플로우 중 한쪽에 호스트 이름이 없을 때만
  쓴다 (둘 다 이름이 있으면 이름 일치 필수: 같은 CDN 주소의 다른 호스트 오인 방지). 연결 단위 로컬 포트가 없는 호스트·시각 일치라 exact 가
  아니다.
- 연결 단위 근거 우선: 소켓 소유자가 다른 앱·모르는 uid 면 WireGuard 선언·후킹 조인은 근거만 남기고 올리지 않으며(WireGuard 포함 앱에 대상 앱이
  없을 때의 후킹 조인도 같음), 소켓 조회를 기다리는 플로우(hold)는 소유자 근거가 생기거나 조회가 끝날 때까지 두 상향을 미룬다 (수준은 낮아지지
  않으므로 먼저 올리면 되돌릴 수 없다). 상향 수준은 기록된 근거 전체로 매번 다시 계산한다 (근거 키는 첫 값 유지, reapply 는 새 근거 없이 재계산).

Attributor 는 순수 계산 객체다: 소켓 표·패키지 표·후킹 기록은 FlowService 가 adb·후킹 서비스에서 읽어 넣는다. 내부 표는 잠금으로 보호되어
수집 워커 스레드의 attribute() 와 이벤트 루프의 add_*() 가 함께 불려도 안전하다. 소켓 관측·uid 표는 기기 단위 상태라 기기가 바뀌면
(boot_id 변경·재연결) FlowService 가 reset_device() 로 비운다.
"""
from __future__ import annotations

import bisect
import fnmatch
import ipaddress
import re
import threading
from collections import OrderedDict
from typing import Any, Iterable

from .model import (
    ATTRIBUTION_EVIDENCE_KEYS,
    ATTRIBUTION_SCORES,
    ATTRIBUTION_SOURCE_LEVELS,
)

FOREGROUND_WINDOW_S = 2.0
HOOK_JOIN_WINDOW_S = 2.0
SAMPLE_LIMIT = 7200          # 1초 샘플 2시간
HOOK_CONNECT_LIMIT = 5000
SOCKET_MATCH_BEFORE_S = 5.0  # 소켓 관측이 플로우 시작보다 이를 수 있는 폭 (keep-alive 연결 재사용)
SOCKET_MATCH_AFTER_S = 60.0  # 소켓 관측이 플로우 끝보다 늦을 수 있는 폭 (응답 완료 뒤 조회 지연)
SOCKET_KEEP_S = 180.0        # 소켓 관측 보관 시간 (마지막 관측 기준)
SOCKET_PER_PORT = 4          # 로컬 포트별 최근 관측 수
HOOK_JOIN_SCRIPTS: tuple[str, ...] = ("network_apis_android", "network_apis_ios")
UNSESSIONED_CAP = "weak"     # 세션 밖 플로우의 귀속 상한 (§6.1 미세션 규칙)
PER_USER_RANGE = 100000      # UserHandle.PER_USER_RANGE: uid = 사용자 번호 × 100000 + appId
APP_ID_FIRST, APP_ID_LAST = 10000, 19999   # Process.FIRST_APPLICATION_UID·LAST_APPLICATION_UID (설치 앱 appId 대역)
SDK_SANDBOX_FIRST, SDK_SANDBOX_LAST = 20000, 29999   # Process.FIRST_SDK_SANDBOX_UID·LAST_SDK_SANDBOX_UID (Android 13 이상 SDK 런타임)
SDK_SANDBOX_OFFSET = SDK_SANDBOX_FIRST - APP_ID_FIRST   # Process.getSdkSandboxUid: 샌드박스 uid = 소유 앱 uid + 10000
ISOLATED_RANGES: tuple[tuple[int, int], ...] = ((90000, 98999), (99000, 99999))   # Process.isIsolatedUid: 앱 zygote 격리·격리 프로세스 appId
SDK_SANDBOX_REASON = "SDK 샌드박스 프로세스 (소유 앱 uid {owner})"
ISOLATED_REASON = "격리 프로세스 uid (소유 앱 정보 없음, 판별 불가)"
_UA_LIBRARY_RX = re.compile(r"(?i)^(okhttp|dalvik|cfnetwork|alamofire|apache-httpclient|java/|go-http|python|curl|mozilla)")
_URL_IN_ARG_RX = re.compile(r"^\s*([a-z][a-z0-9+.-]*)://([^/?#\s]+)", re.IGNORECASE)
_SCHEME_RX = re.compile(r"^[a-z][a-z0-9+.-]*$", re.IGNORECASE)
_PORT_ARG_RX = re.compile(r"^port=(\d{1,5})$")
_HOST_IP_PORT_RX = re.compile(r"^(\S+)\s+(\[[0-9A-Fa-f:.%]+\]|[0-9A-Fa-f:.]+):(\d{1,5})$")   # iOS connect: "<호스트|-> <ip>:<port>"
_HOSTPORT_RX = re.compile(r"^(\[[0-9A-Fa-f:.%]+\]|[A-Za-z0-9._-]+):(\d{1,5})$")
_HOSTNAME_RX = re.compile(r"^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?)*\.?$")
_DEFAULT_PORTS = {"http": 80, "ws": 80, "https": 443, "wss": 443, "ftp": 21}


def score(level: str) -> float:
    """귀속 수준 → 점수 (exact 1.0, strong 0.8, probable 0.6, weak 0.4, excluded 0.1)."""
    return ATTRIBUTION_SCORES.get(str(level), 0.4)


def level_for(score_value: float) -> str:
    for level, value in sorted(ATTRIBUTION_SCORES.items(), key=lambda kv: -kv[1]):
        if score_value >= value:
            return level
    return "excluded"


def norm_ip(value: Any) -> str | None:
    """IP 문자열 정규화: 대괄호·영역 표기 제거, IPv4 사상 IPv6 → IPv4. IP 가 아니면 None."""
    text = str(value or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    text = text.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def is_loopback_ip(value: Any) -> bool:
    ip = norm_ip(value)
    return ip is not None and ipaddress.ip_address(ip).is_loopback


def _split_hostport(text: Any) -> tuple[str | None, int | None]:
    """'host:port'·'[v6]:port'·'v6:port' → (호스트, 포트). 형식이 다르면 (None, None)."""
    raw = str(text or "").strip()
    if not raw or ":" not in raw:
        return None, None
    head, _sep, port = raw.rpartition(":")
    if not port.isdigit() or not head:
        return None, None
    if head.startswith("[") and head.endswith("]"):
        head = head[1:-1]
    return head, int(port)


def format_listener(host: Any, port: Any) -> str | None:
    """source.listener 표기 (클라이언트 연결의 sockname = 프록시 리스너 주소): 'host:port', IPv6 는 '[주소]:포트' (traffic.proxy_listen 과 같은
    표기). IP 는 norm_ip 로 정규화 (대괄호·영역 표기 제거, IPv4 사상 IPv6 → IPv4, 축약형), 이름은 그대로. 호스트·포트가 없거나 포트가 범위 밖이면 None."""
    text = str(host or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    p = _valid_port(port)
    if not text or p is None:
        return None
    return _hostport(norm_ip(text) or text, p)


def listener_key(value: Any) -> tuple[str, int] | None:
    """리스너 문자열 비교 키 (호스트, 포트): '[::1]:8080'·'::1:8080'(P14 이전 저장 표기)·'[0:0:0:0:0:0:0:1]:8080' 이 같은 키.
    IP 는 norm_ip 로 정규화, 이름은 소문자·끝 점 제거. 형식 오류는 None. 모든 인터페이스 표기(0.0.0.0, ::, *)는 일반 값으로 비교."""
    raw = str(value or "").strip()
    head, sep, port = raw.rpartition(":")
    p = _valid_port(port) if port.isdigit() else None
    if not sep or not head or p is None:
        return None
    if head.startswith("[") and head.endswith("]"):
        head = head[1:-1].strip()
    if not head:
        return None
    return (norm_ip(head) or head.lower().rstrip("."), p)


def same_listener(a: Any, b: Any) -> bool:
    """두 리스너 문자열이 같은 리스너인지 (listener_key 비교, 한쪽이라도 형식 오류면 False)."""
    key = listener_key(a)
    return key is not None and key == listener_key(b)


def _clean_host(host: Any) -> str | None:
    """후킹 인자의 호스트 → 비교용 소문자 (마스킹·자리표시 값·형식 외 문자열은 None)."""
    text = str(host or "").strip().lower().rstrip(".")
    if not text or text in ("-", "?", "null") or "<" in text or ">" in text:
        return None
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if norm_ip(text) is not None:
        return norm_ip(text)
    return text if _HOSTNAME_RX.match(text) else None


def is_app_uid(uid: Any) -> bool:
    """설치 앱 대역 uid (appId 10000–19999, 사용자 무관). 시스템·루트·SDK 샌드박스·격리 프로세스 uid 는 False (pm 패키지 표에 없다)."""
    try:
        value = int(uid)
    except (TypeError, ValueError):
        return False
    return value >= 0 and APP_ID_FIRST <= value % PER_USER_RANGE <= APP_ID_LAST


def is_isolated_uid(uid: Any) -> bool:
    """격리 프로세스 uid (appId 99000–99999, 앱 zygote 격리 90000–98999; android.os.Process.isIsolatedUid). 기동마다 임의 배정이라 소유 앱을
    소켓 표만으로 알 수 없다."""
    try:
        value = int(uid)
    except (TypeError, ValueError):
        return False
    app_id = value % PER_USER_RANGE
    return value >= 0 and any(first <= app_id <= last for first, last in ISOLATED_RANGES)


def owning_app_uid(uid: Any) -> int | None:
    """소켓 uid → 패키지 표로 찾을 앱 uid. 설치 앱 대역(appId 10000–19999)은 그대로, SDK 샌드박스(appId 20000–29999: 앱이 불러온 SDK 를 별도
    프로세스로 실행하는 Android 13 이상 SDK 런타임)는 소유 앱 uid(uid − 10000). 그 밖(시스템·루트·격리 프로세스)은 None."""
    try:
        value = int(uid)
    except (TypeError, ValueError):
        return None
    if value < 0:
        return None
    if is_app_uid(value):
        return value
    if SDK_SANDBOX_FIRST <= value % PER_USER_RANGE <= SDK_SANDBOX_LAST:
        return value - SDK_SANDBOX_OFFSET
    return None


def _hostport(ip: str, port: Any) -> str:
    """주소·포트 표기 (IPv6 는 [주소]:포트)."""
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def _valid_port(value: Any) -> int | None:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 < port < 65536 else None


def hook_targets(event: Any) -> list[dict[str, Any]]:
    """후킹 관측 1건 → 접속 대상 [{host, port, ip, kind: url|connect}] (url·connect 태그가 있는 evidence 만).

    인자 모양 (내장 스크립트):
    - Android url: [scheme, "host[:port]"]; connect: ["host|ip", "port=N", 클래스|스택] (java.net.Socket.connect, libc.connect)
    - iOS url: [method, "scheme://host[:port]/path?키=*", …]; connect: ["host:port"] (CFStream·NSStream·nw_connection),
      ["<호스트|-> <ip>:<port>"] (connect + getaddrinfo 매핑)
    어느 모양에도 맞지 않는 인자는 무시한다 (사용자 스크립트의 같은 태그도 같은 규칙)."""
    tags = {str(t) for t in (_get(event, "tags") or [])}
    kind = "connect" if "connect" in tags else ("url" if "url" in tags else None)
    if kind is None or str(_get(event, "kind") or "evidence") != "evidence":
        return []
    args = [str(a) for a in (_get(event, "args") or []) if a is not None]
    out: list[dict[str, Any]] = []

    def add(host: Any, port: Any, ip: Any = None) -> None:
        h = _clean_host(host)
        i = norm_ip(ip) if ip is not None else None
        if h is None and i is None:
            return
        item = {"host": h or i, "port": _valid_port(port), "ip": i or (h if norm_ip(h) is not None else None), "kind": kind}
        if item not in out:
            out.append(item)

    for arg in args:                                         # URL 형태 인자 (iOS url, 사용자 스크립트)
        m = _URL_IN_ARG_RX.match(arg)
        if m:
            scheme = m.group(1).lower()
            host, port = _split_hostport(m.group(2))
            if host is None:
                host, port = m.group(2), None
            add(host, port or _DEFAULT_PORTS.get(scheme))
    if out:
        return out
    if kind == "url" and len(args) >= 2 and _SCHEME_RX.match(args[0]):          # Android url: [scheme, host[:port]]
        host, port = _split_hostport(args[1])
        add(host if host is not None else args[1], port or _DEFAULT_PORTS.get(args[0].lower()))
        return out
    if kind == "connect" and args:
        if len(args) >= 2 and _PORT_ARG_RX.match(args[1]):                       # Android connect: [host|ip, port=N, …]
            add(args[0], _PORT_ARG_RX.match(args[1]).group(1))
            return out
        m = _HOST_IP_PORT_RX.match(args[0])                                      # iOS connect: "<호스트|-> <ip>:<port>"
        if m:
            add(m.group(1) if m.group(1) != "-" else None, m.group(3), m.group(2).strip("[]"))
            if not out:
                add(m.group(2).strip("[]"), m.group(3))
            return out
        host, port = _split_hostport(args[0])                                    # iOS CFStream·nw_connection: "host:port"
        if host is not None:
            add(host, port)
    return out


class Attributor:
    """귀속 사다리 계산기.

    - app: 대상 앱 식별자 (전면 앱 샘플·UA·소켓 소유자·WireGuard 포함 앱 비교), listener: 프록시 리스너 host:port,
      skew_ms: 기기 − 호스트 시각 차(ms, 후킹 서비스/adb).
    - add_sample(host_ts, app): 전면 앱 샘플 (호스트 시각). sampler_active 는 샘플이 하나라도 있을 때 True.
    - add_hook_connect(device_ts_ms, host, port, …): 후킹 url·connect 기록 (기기 시각 ms) → host_ts 를 돌려준다.
    - add_socket_rows(host_ts, rows) / set_packages(uid_map, replace=) / mark_unmapped(uids): 소켓 소유자 표
      (deviceproxy.android_socket_table / android_package_uids). reset_device(): 기기가 바뀌면 소켓 관측·uid 표를 비운다.
    - set_wireguard(peer, apps): WireGuard 앱별 터널 선언 (transport: wireguard 이고 Android 대상일 때 FlowService 가 설정).
    - attribute(flow, *, in_session, host_class, listener_match=None, hold=False) → {"level", "score", "methods", "foreground_app", 근거 키…}.
    - upgrade(flow, *, hold=False) → 늦게 도착한 근거로 바뀐 attribution (바뀌지 않으면 None, 수준은 낮아지지 않는다).
    - reapply(flow) → 새 근거 없이 기록된 근거만으로 다시 계산한 attribution (보류 상향 복구용, 바뀌지 않으면 None).
    """

    def __init__(self, *, app: str = "", listener: str | None = None, skew_ms: int | None = 0,
                 ignore_hosts: Iterable[str] = (), wireguard_peer: str | None = None, wireguard_apps: Iterable[str] = ()) -> None:
        self.app = str(app or "")
        self.listener = listener
        self.skew_ms = int(skew_ms or 0)
        self._samples_ts: list[float] = []
        self._samples_app: list[str | None] = []
        self._hook_ts: list[float] = []
        self._hooks: list[dict[str, Any]] = []
        self._sockets: dict[int, list[tuple[float, dict[str, Any]]]] = {}
        self._uid_packages: dict[int, list[str]] = {}
        self._unmapped: set[int] = set()       # 패키지 표를 다시 읽은 뒤에도 없는 앱 대역 uid ('unknown' 확정)
        self._wg_peer: str | None = None
        self._wg_apps: list[str] = []
        self._lock = threading.Lock()
        self.ignore_hosts = list(ignore_hosts)
        self.set_wireguard(wireguard_peer, wireguard_apps)

    # ------------------------------------------------------------------ 신호 입력
    @property
    def sampler_active(self) -> bool:
        return bool(self._samples_ts)

    @property
    def wireguard(self) -> dict[str, Any] | None:
        """WireGuard 앱별 터널 선언 {peer, apps} (설정되지 않았으면 None)."""
        return {"peer": self._wg_peer, "apps": list(self._wg_apps)} if self._wg_peer and self._wg_apps else None

    def set_skew(self, skew_ms: int | None) -> None:
        self.skew_ms = int(skew_ms or 0)

    def set_wireguard(self, peer: str | None, apps: Iterable[str] = ()) -> None:
        """WireGuard 기기 피어 주소와 점검자가 선언한 포함 앱. 피어나 앱 목록이 비면, 또는 피어가 유니캐스트 주소가 아니면(루프백·미지정·
        멀티캐스트: 기기 터널 주소가 될 수 없음) 이 근거를 쓰지 않는다."""
        ip = norm_ip(peer) if peer else None
        if ip is not None:
            addr = ipaddress.ip_address(ip)
            if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
                ip = None
        self._wg_peer = ip
        self._wg_apps = [str(a).strip() for a in apps if str(a).strip()]

    def add_sample(self, host_ts: float, app: str | None) -> None:
        with self._lock:
            self._samples_ts.append(float(host_ts))
            self._samples_app.append(app)
            if len(self._samples_ts) > SAMPLE_LIMIT:
                del self._samples_ts[:len(self._samples_ts) - SAMPLE_LIMIT]
                del self._samples_app[:len(self._samples_app) - SAMPLE_LIMIT]

    def add_hook_connect(self, device_ts_ms: float, host: str | None, port: int | None = None, *, ip: str | None = None,
                         kind: str = "connect", script: str | None = None, ref: str | None = None, api: str | None = None) -> float:
        """후킹 접속 기록 1건 (기기 시각 ms → host_ts 보정 후 시각순 보관) → host_ts. host·ip 중 하나는 있어야 조인에 쓰인다."""
        host_ts = (float(device_ts_ms) - self.skew_ms) / 1000.0
        record = {"ts": host_ts, "host": _clean_host(host), "port": _valid_port(port), "ip": norm_ip(ip) if ip else None,
                  "kind": kind, "script": script, "ref": ref, "api": api}
        if record["ip"] is None and record["host"] is not None and norm_ip(record["host"]) is not None:
            record["ip"] = record["host"]
        with self._lock:
            index = bisect.bisect_right(self._hook_ts, host_ts)
            self._hook_ts.insert(index, host_ts)
            self._hooks.insert(index, record)
            if len(self._hooks) > HOOK_CONNECT_LIMIT:                # 가장 이른 기록부터 버린다
                drop = len(self._hooks) - HOOK_CONNECT_LIMIT
                del self._hook_ts[:drop]
                del self._hooks[:drop]
        return host_ts

    def add_socket_rows(self, host_ts: float, rows: Iterable[dict[str, Any]]) -> int:
        """소켓 표 관측 (host_ts 에 읽은 /proc/net/tcp·tcp6 행) → 보관한 행 수. 소유자 정보가 없는 행(inode 0: TIME_WAIT 등)·LISTEN 은 버린다."""
        kept = 0
        with self._lock:
            for row in rows:
                if not isinstance(row, dict) or not row.get("inode") or str(row.get("state")) == "LISTEN":
                    continue
                port = _valid_port(row.get("local_port"))
                if port is None or row.get("uid") is None:
                    continue
                entries = self._sockets.setdefault(port, [])
                entries.append((float(host_ts), dict(row)))
                del entries[:-SOCKET_PER_PORT]
                kept += 1
            horizon = float(host_ts) - SOCKET_KEEP_S
            for port in [p for p, entries in self._sockets.items() if entries[-1][0] < horizon]:
                del self._sockets[port]
        return kept

    def set_packages(self, uid_map: dict[int, list[str]], *, replace: bool = False) -> None:
        """uid → 패키지 표 갱신. replace 면 새 표에 나온 사용자(uid // 100000)의 기존 항목을 버리고 새 값으로 바꾼다 (재설치·삭제로 사라진
        uid 가 다른 앱의 재사용 uid 로 남지 않게). 아니면 기존 표에 합친다. 새로 표에 오른 uid 는 미확인 목록에서 뺀다."""
        with self._lock:
            if replace:
                users = {int(uid) // PER_USER_RANGE for uid in uid_map}
                for uid in [u for u in self._uid_packages if u // PER_USER_RANGE in users]:
                    del self._uid_packages[uid]
            for uid, names in uid_map.items():
                bucket = self._uid_packages.setdefault(int(uid), [])
                bucket.extend(str(n) for n in names if str(n) not in bucket)
                self._unmapped.discard(int(uid))

    def mark_unmapped(self, uids: Iterable[int]) -> None:
        """패키지 표를 다시 읽은 뒤에도 표에 없는(appId 대응도 없는) uid → 이후 socket_owner 는 'unknown' 근거로 판단한다."""
        values = [int(uid) for uid in uids]                # 잠금 밖에서 먼저 소비 (생성기가 이 객체의 잠금을 다시 잡지 않게)
        with self._lock:
            for value in values:
                if value not in self._uid_packages:
                    self._unmapped.add(value)

    def unmapped_uids(self) -> set[int]:
        with self._lock:
            return set(self._unmapped)

    def known_uids(self) -> set[int]:
        with self._lock:
            return set(self._uid_packages)

    def reset_device(self) -> None:
        """기기 단위 상태(소켓 관측·uid 표·미확인 uid)를 비운다: 다른 기기 연결·재부팅 뒤 이전 기기의 uid 대응으로 귀속하지 않게."""
        with self._lock:
            self._sockets.clear()
            self._uid_packages.clear()
            self._unmapped.clear()

    def packages_for(self, uid: int) -> list[str]:
        """uid → 패키지 (정확한 uid, 없으면 같은 appId = uid % 100000). SDK 샌드박스 uid(appId 20000–29999)는 소유 앱 uid(uid − 10000)의
        패키지, 격리 프로세스 uid(appId 90000–99999)는 소유 앱을 알 수 없어 빈 목록. 모르면 빈 목록."""
        if is_isolated_uid(uid):
            return []
        owner = owning_app_uid(uid)
        if owner is not None:
            uid = owner
        with self._lock:
            if uid in self._uid_packages:
                return list(self._uid_packages[uid])
            app_id = uid % PER_USER_RANGE
            found: list[str] = []
            for known, names in self._uid_packages.items():
                if known % PER_USER_RANGE == app_id:
                    found.extend(n for n in names if n not in found)
            return found

    def clear(self) -> None:
        with self._lock:
            self._samples_ts.clear()
            self._samples_app.clear()
            self._hook_ts.clear()
            self._hooks.clear()
            self._sockets.clear()

    # ------------------------------------------------------------------ 조회
    def foreground_apps(self, ts: float, window: float = FOREGROUND_WINDOW_S) -> list[str | None]:
        """ts ± window 안의 전면 앱 샘플 목록 (없으면 빈 목록)."""
        with self._lock:
            lo = bisect.bisect_left(self._samples_ts, ts - window)
            hi = bisect.bisect_right(self._samples_ts, ts + window)
            return list(self._samples_app[lo:hi])

    def hook_match(self, ts: float, host: str | None, port: int | None = None, server_ip: str | None = None,
                   window: float = HOOK_JOIN_WINDOW_S) -> dict[str, Any] | None:
        """ts ± window 안에서 호스트·포트가 맞는 후킹 기록 중 시각이 가장 가까운 것의 근거 사전 (없으면 None).

        호스트 이름이 후킹 기록과 플로우 양쪽에 있으면 이름이 같아야 한다. 서버 IP 비교는 어느 한쪽에 이름이 없을 때(connect 의 IP 인자,
        IP 리터럴 플로우)만 쓴다: 같은 CDN·공유 호스팅 주소의 다른 호스트를 대상 앱 접속으로 잇지 않게."""
        want_host = _clean_host(host)
        want_ip = norm_ip(server_ip) if server_ip else (want_host if want_host and norm_ip(want_host) else None)
        if want_host is None and want_ip is None:
            return None
        flow_named = want_host is not None and norm_ip(want_host) is None
        best: dict[str, Any] | None = None
        with self._lock:
            lo = bisect.bisect_left(self._hook_ts, ts - window)
            hi = bisect.bisect_right(self._hook_ts, ts + window)
            for rec in self._hooks[lo:hi]:
                rec_named = rec["host"] is not None and norm_ip(rec["host"]) is None
                if flow_named and rec_named:
                    same = rec["host"] == want_host
                else:
                    same = ((want_host is not None and rec["host"] == want_host)
                            or (want_ip is not None and want_ip in (rec["ip"], rec["host"])))
                if not same or (port is not None and rec["port"] is not None and rec["port"] != port):
                    continue
                if best is None or abs(rec["ts"] - ts) < abs(best["ts"] - ts):
                    best = rec
        if best is None:
            return None
        target = best["host"] or best["ip"] or ""
        if best["port"]:
            target = _hostport(target, best["port"])
        return {"script": best["script"], "event": best["ref"], "api": best["api"], "kind": best["kind"], "target": target,
                "delta_ms": round((best["ts"] - ts) * 1000)}

    def hook_connect_match(self, ts: float, host: str, port: int | None = None, window: float = HOOK_JOIN_WINDOW_S) -> bool:
        return self.hook_match(ts, host, port, None, window=window) is not None

    def socket_owner(self, flow: Any) -> dict[str, Any] | None:
        """플로우의 클라이언트 소스 포트(client.port)·주소와 소켓 표 행을 맞춘 소유자 근거 (없거나 판단 보류면 None).

        조건: 행의 로컬 포트 = client.port, 로컬 IP = client.ip (IPv4 사상 정규화; NAT 로 주소가 바뀌면 불일치), 리스너(source.listener =
        sockname: 정규 모드는 프록시 주소, WireGuard 모드는 원 목적지)가 있으면 행의 원격 포트·주소(지정 주소일 때)와 일치, 관측 시각이
        플로우 시작 −5초부터 끝 +60초 안. 창 안 관측이 서로 다른 소켓(inode·uid)을 가리키면(포트 재사용) 플로우 수명 구간 안의 관측만 쓰고,
        그것이 없거나 그 안에서도 엇갈리면 판단하지 않는다. 고른 관측은 플로우 구간에 가장 가까운 것. 루프백 클라이언트(adb reverse·로컬)는
        기기 소켓과 이어지지 않으므로 제외.
        판단 보류(None): uid → 패키지 표를 아직 얻지 못함(첫 조회 전, pm·dumpsys 무응답), 또는 표에 없는 앱 대역 uid 를 아직 재조회로
        확인하지 않음 (재설치로 uid 가 바뀐 대상 앱일 수 있음). 'unknown' 으로 굳히면 근거 키는 첫 값이 유지되어 표가 생긴 뒤에도 바뀌지 않고
        후킹 조인·WireGuard 상향까지 막는다."""
        client = _get(flow, "client") or {}
        port = _valid_port(client.get("port"))
        ip = norm_ip(client.get("ip"))
        if port is None or ip is None or ipaddress.ip_address(ip).is_loopback:
            return None
        with self._lock:
            have_map = bool(self._uid_packages)
        if not have_map:
            return None
        l_host, l_port = _split_hostport((_get(flow, "source") or {}).get("listener"))
        l_ip = norm_ip(l_host) if l_host else None
        if l_ip is not None and ipaddress.ip_address(l_ip).is_unspecified:
            l_ip = None
        ts = float(_get(flow, "ts") or 0.0)
        end = max(ts, float(_get(flow, "ts_end") or ts))
        with self._lock:
            entries = list(self._sockets.get(port, []))
        candidates: list[tuple[float, dict[str, Any]]] = []
        for seen, row in entries:
            if not (ts - SOCKET_MATCH_BEFORE_S <= seen <= end + SOCKET_MATCH_AFTER_S):
                continue
            if norm_ip(row.get("local_ip")) != ip:
                continue
            if l_port is not None and _valid_port(row.get("remote_port")) != l_port:
                continue
            if l_ip is not None and norm_ip(row.get("remote_ip")) != l_ip:
                continue
            candidates.append((seen, row))
        if not candidates:
            return None
        inside = [c for c in candidates if ts <= c[0] <= end]
        pool = inside or candidates
        if len({(int(r.get("inode") or 0), int(r.get("uid") or 0)) for _s, r in pool}) > 1:
            return None                                  # 같은 포트의 다른 소켓이 창 안에 함께 관측됨 → 어느 연결인지 단정 불가
        seen, row = min(pool, key=lambda c: (0.0 if ts <= c[0] <= end else min(abs(c[0] - ts), abs(c[0] - end)), -c[0]))
        uid = int(row.get("uid") or 0)
        app_uid = owning_app_uid(uid)                    # SDK 샌드박스 uid 는 소유 앱 uid
        packages = self.packages_for(uid)
        if self.app and packages == [self.app]:
            match = "app"
        elif self.app and self.app in packages:
            match = "shared"
        elif packages:
            match = "other"
        else:
            with self._lock:
                settled = app_uid in self._unmapped
            if app_uid is not None and not settled:
                return None                              # 표에 없는 앱 uid(샌드박스면 소유 앱 uid): 재조회로 확인하기 전까지 판단 보류
            match = "unknown"
        remote_ip = str(row.get("remote_ip") or "")
        out = {"uid": uid, "packages": packages, "local": _hostport(ip, port), "remote": _hostport(remote_ip, row.get("remote_port")),
               "state": row.get("state"), "match": match, "ts": seen}
        if app_uid is not None and app_uid != uid:
            out["owner_uid"] = app_uid
            out["reason"] = SDK_SANDBOX_REASON.format(owner=app_uid)
        elif is_isolated_uid(uid):
            out["reason"] = ISOLATED_REASON
        return out

    def wireguard_match(self, flow: Any) -> dict[str, Any] | None:
        """WireGuard 피어에서 온 플로우의 근거 {peer, apps, match, mode} (선언이 없거나 피어·모드가 다르면 None)."""
        if not self._wg_peer or not self._wg_apps:
            return None
        client = _get(flow, "client") or {}
        if norm_ip(client.get("ip")) != self._wg_peer:
            return None
        mode = str(client.get("mode") or "").lower() or None
        if mode is not None and mode != "wireguard":
            return None
        apps = list(self._wg_apps)
        if not self.app:
            match = "unknown"
        elif set(apps) == {self.app}:
            match = "app"
        elif self.app in apps:
            match = "shared"
        else:
            match = "other"
        return {"peer": self._wg_peer, "apps": apps, "match": match, "mode": mode}

    # ------------------------------------------------------------------ 사다리
    def attribute(self, flow: Any, *, in_session: bool, host_class: str, listener_match: bool | None = None,
                  hold: bool = False) -> dict[str, Any]:
        """§6.5 점수 사다리 + 상향 근거. flow 는 Flow 또는 같은 키의 사전. hold: 소켓 소유자 조회를 기다리는 플로우 (소유자 근거가 생기거나
        조회가 끝날 때까지 WireGuard 선언·후킹 조인 상향 보류)."""
        base = self._ladder(flow, in_session=in_session, host_class=host_class, listener_match=listener_match)
        return self._apply_sources(base, flow, in_session=in_session, hold=hold)

    def upgrade(self, flow: Any, *, hold: bool = False) -> dict[str, Any] | None:
        """이미 귀속된 플로우에 늦게 도착한 근거(소켓 표·후킹 기록)를 적용 → 바뀐 attribution (바뀌지 않으면 None). 수준은 낮아지지 않는다."""
        current = dict(_get(flow, "attribution") or {})
        if not current:
            return None
        updated = self._apply_sources(current, flow, in_session=_get(flow, "session") is not None, hold=hold)
        return updated if updated != current else None

    def reapply(self, flow: Any) -> dict[str, Any] | None:
        """새 근거를 모으지 않고 기록된 근거만으로 상향 수준을 다시 계산 → 바뀐 attribution (바뀌지 않으면 None). 조회 대기 중 서비스가
        멈춰 보류된 상향(근거·methods 는 있으나 수준 미반영)을 재시작 때 복구한다. 현재 설정(WireGuard 선언 등)으로 과거 플로우에 새 근거를
        붙이지 않는다."""
        current = dict(_get(flow, "attribution") or {})
        if not current or not any(current.get(k) for k in ATTRIBUTION_EVIDENCE_KEYS):
            return None
        updated = self._apply_sources(current, flow, in_session=_get(flow, "session") is not None, gather=False)
        return updated if updated != current else None

    def _ladder(self, flow: Any, *, in_session: bool, host_class: str, listener_match: bool | None) -> dict[str, Any]:
        methods: list[str] = []
        ts = float(_get(flow, "ts") or 0.0)
        request = _get(flow, "request") or {}
        client = _get(flow, "client") or {}
        server = _get(flow, "server") or {}
        host = str(request.get("host") or server.get("host") or client.get("sni") or "").lower()
        if in_session:
            methods.append("session")
        if listener_match or (self.listener and same_listener((_get(flow, "source") or {}).get("listener"), self.listener)):
            methods.append("listener")
        client_ip = str(client.get("ip") or "")
        if client_ip in ("127.0.0.1", "::1"):
            methods.append("client_ip")
        if host_class in ("first_party", "app_static"):
            methods.append(f"host_class:{host_class}")
        foreground_app: str | None = None
        samples = self.foreground_apps(ts) if self.sampler_active else []
        foreground_match: bool | None = None
        if samples:
            apps = {a for a in samples if a}
            foreground_app = next(iter(apps)) if len(apps) == 1 else (self.app if self.app in apps else (sorted(apps)[0] if apps else None))
            if self.app and self.app in apps:
                foreground_match = True
                methods.append("foreground")
            elif apps:
                foreground_match = False
        ua = next((v for k, v in (request.get("headers") or []) if str(k).lower() == "user-agent"), "")
        token = _app_token(self.app)
        ua_app = bool(ua) and len(token) >= 3 and not _UA_LIBRARY_RX.match(str(ua)) and token in str(ua).lower()
        if ua_app:
            methods.append("ua:app")
        if client.get("sni") and not request:
            methods.append("sni")

        def result(level: str) -> dict[str, Any]:
            return {"level": level, "score": score(level), "methods": methods, "foreground_app": foreground_app}

        if host_class == "os_noise" or (self.ignore_hosts and host and _match_any(host, self.ignore_hosts)):
            return result("excluded")
        if foreground_match is False and samples and all(a and a != self.app for a in samples):
            return result("excluded")
        if not in_session:
            return result("weak")
        foreground_ok = foreground_match is None or foreground_match is True
        if host_class in ("first_party", "app_static") and foreground_ok:
            return result("strong")
        if host_class != "os_noise" and foreground_ok:
            return result("probable")
        return result("weak")

    def _apply_sources(self, attribution: dict[str, Any], flow: Any, *, in_session: bool, hold: bool = False,
                       gather: bool = True) -> dict[str, Any]:
        """상향 근거 3종을 적용한 새 attribution. gather 면 비어 있는 근거 키만 채우고(첫 근거 유지), 기록된 근거 전체로 상향 수준을 계산해
        기존 수준과 높은 쪽을 쓴다 (세션 밖이면 weak 상한).

        연결 단위 근거 우선: 소켓 소유자가 다른 앱·모르는 uid 면 WireGuard 선언(운영자 설정)과 후킹 조인(호스트·시각 일치)은 근거만 남기고,
        WireGuard 포함 앱에 대상 앱이 없으면 후킹 조인도 근거만 남긴다. hold(소켓 조회 대기)이고 소유자 근거가 아직 없으면 두 상향을 미룬다."""
        out = dict(attribution)
        out["methods"] = list(attribution.get("methods") or [])
        if gather:
            if out.get("wireguard") is None:
                wg = self.wireguard_match(flow)
                if wg is not None:
                    out["wireguard"] = wg
                    kind = {"app": "wireguard", "shared": "wireguard_shared"}.get(wg["match"], "wireguard_other")
                    _add_method(out, f"{kind}:{wg['peer']}")
            if out.get("socket_owner") is None:
                owner = self.socket_owner(flow)
                if owner is not None:
                    out["socket_owner"] = owner
                    if owner["match"] == "app":
                        _add_method(out, f"uid:{self.app}")
                    elif owner["match"] == "shared":
                        _add_method(out, f"uid_shared:{owner['uid']}")
                    else:
                        _add_method(out, f"uid_other:{owner['packages'][0] if owner['packages'] else owner['uid']}")
            if out.get("hook_match") is None:
                request = _get(flow, "request") or {}
                server = _get(flow, "server") or {}
                client = _get(flow, "client") or {}
                host = request.get("host") or server.get("host") or client.get("sni")
                port = request.get("port") or server.get("port")
                hit = self.hook_match(float(_get(flow, "ts") or 0.0), host, _valid_port(port), server.get("ip"))
                if hit is not None:
                    out["hook_match"] = hit
                    _add_method(out, "hook_connect")
        wg = out.get("wireguard") if isinstance(out.get("wireguard"), dict) else {}
        owner = out.get("socket_owner") if isinstance(out.get("socket_owner"), dict) else {}
        raises: list[str] = []
        if owner.get("match") == "app":
            raises.append(ATTRIBUTION_SOURCE_LEVELS["uid"])
        elif owner.get("match") == "shared":
            raises.append(ATTRIBUTION_SOURCE_LEVELS["uid_shared"])
        owner_other = owner.get("match") in ("other", "unknown")       # 측정한 연결 소유자가 대상 앱 아님
        waiting = hold and not owner                                    # 연결 단위 근거가 아직 올 수 있음
        if wg.get("match") == "app" and not owner_other and not waiting:
            raises.append(ATTRIBUTION_SOURCE_LEVELS["wireguard"])
        if out.get("hook_match") is not None and not waiting and not owner_other and wg.get("match") != "other":
            raises.append(ATTRIBUTION_SOURCE_LEVELS["hook"])
        for level in raises:
            if not in_session and score(level) > score(UNSESSIONED_CAP):
                level = UNSESSIONED_CAP
            if score(level) > float(out.get("score") or 0.0):
                out["level"], out["score"] = level, score(level)
        for key in ATTRIBUTION_EVIDENCE_KEYS:
            if out.get(key) is None:
                out.pop(key, None)
        return out


class HookActivityFeed:
    """후킹 관측(network_apis_*)의 url·connect 이벤트 → Attributor.add_hook_connect.

    입력은 후킹 서비스 버퍼의 이벤트(HookEvent 또는 to_dict 사전, 메모리 경로)나 증적 jsonl 줄(evidence 줄과 병합 count 줄
    {"kind": "evidence_count", "ref", "count", "last_ts"})이다. 처음 본 이벤트는 first_ts(와 다르면 last_ts) 발생으로, 이후 last_ts 가
    늘어날 때마다(같은 API·인자의 병합 관측) 그 시각의 발생 1건으로 기록한다. ingest 는 새로 넣은 기록의 host_ts 목록을 돌려준다
    (FlowService 가 그 시각 창의 플로우를 다시 귀속한다)."""

    def __init__(self, attributor: Attributor, scripts: Iterable[str] = HOOK_JOIN_SCRIPTS, limit: int = 65536) -> None:
        self.attributor = attributor
        self.scripts = {str(s) for s in scripts}
        self.limit = int(limit)              # 버퍼의 서로 다른 관측 수 상한(hooks.max_events)보다 크게 (넘치면 오래된 키부터 잊음)
        self._seen: OrderedDict[tuple[str, int], dict[str, Any]] = OrderedDict()
        self.records = 0

    def reset(self) -> None:
        self._seen.clear()

    def ingest(self, event: Any, *, session: str | None = None) -> list[float]:
        kind = str(_get(event, "kind") or "")
        if kind == "evidence_count":
            ref = _get(event, "ref")
            entry = self._seen.get((str(session or ""), int(ref))) if isinstance(ref, int) and not isinstance(ref, bool) else None
            last = _get(event, "last_ts")
            if entry is None or not entry["targets"] or not isinstance(last, (int, float)) or float(last) <= entry["last"]:
                return []
            entry["last"] = float(last)
            return self._record(entry, [float(last)])
        if kind != "evidence" or str(_get(event, "script") or "") not in self.scripts:
            return []
        seq = _get(event, "seq")
        if not isinstance(seq, int) or isinstance(seq, bool):
            return []
        sess = str(session or _get(event, "session") or "")
        key = (sess, seq)
        ts = _get(event, "ts")
        first = _get(event, "first_ts")
        last = _get(event, "last_ts")
        first = float(first if isinstance(first, (int, float)) else ts if isinstance(ts, (int, float)) else 0.0)
        last = float(last if isinstance(last, (int, float)) else first)
        entry = self._seen.get(key)
        if entry is None:
            entry = {"targets": hook_targets(event), "script": str(_get(event, "script") or ""), "api": _get(event, "api"),
                     "ref": f"{sess}:{seq}" if sess else str(seq), "last": last}
            self._seen[key] = entry
            if len(self._seen) > self.limit:
                self._seen.popitem(last=False)
            if not entry["targets"] or first <= 0:
                return []
            return self._record(entry, [first] if last <= first else [first, last])
        if not entry["targets"] or last <= entry["last"]:
            return []
        entry["last"] = last
        return self._record(entry, [last])

    def _record(self, entry: dict[str, Any], device_times: list[float]) -> list[float]:
        out: list[float] = []
        for t in device_times:
            for target in entry["targets"]:
                out.append(self.attributor.add_hook_connect(t, target["host"], target["port"], ip=target["ip"], kind=target["kind"],
                                                            script=entry["script"], ref=entry["ref"], api=entry["api"]))
                self.records += 1
        return out


def _add_method(attribution: dict[str, Any], method: str) -> None:
    methods = attribution.setdefault("methods", [])
    if method not in methods:
        methods.append(method)


def _app_token(app: str) -> str:
    """UA 비교용 앱 토큰: 패키지의 마지막 구간(예: com.example.demoapp → demoapp)."""
    text = str(app or "").lower()
    return text.rsplit(".", 1)[-1] if "." in text else text


def _match_any(host: str, patterns: Iterable[str]) -> bool:
    h = host.lower()
    return any(h == p.lower() or fnmatch.fnmatchcase(h, p.lower()) or (p.startswith("*.") and h == p[2:].lower()) for p in patterns)


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


__all__ = ["FOREGROUND_WINDOW_S", "HOOK_JOIN_WINDOW_S", "HOOK_JOIN_SCRIPTS", "SOCKET_MATCH_BEFORE_S", "SOCKET_MATCH_AFTER_S",
           "PER_USER_RANGE", "APP_ID_FIRST", "APP_ID_LAST", "Attributor", "HookActivityFeed", "hook_targets", "norm_ip", "is_loopback_ip",
           "is_app_uid", "is_isolated_uid", "owning_app_uid", "format_listener", "listener_key", "same_listener", "score", "level_for"]
