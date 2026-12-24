"""Textual 기반 TUI: 점검 엔진 상태의 실시간 표시, 수동 판정, 자동 점검 요청.

`XraygunApp(client, *, engine=None, server=None, dashboard_url=None)`

- client: `xraygun.client.WsClient`(서버 접속) 또는 `InProcessClient`(엔진 직접). `events()` 의 첫 원소는 snapshot.
- engine: 단일 프로세스 모드에서 TUI 가 수명을 관리하는 Engine (`on_mount` 에서 start, 종료 시 stop).
- server: uvicorn.Server (`serve()` 를 asyncio task 로 실행, 종료 시 `should_exit=True`). 시작 실패(포트 사용 중 등)는
  로그·헤더에 표시하고 TUI 는 대시보드 없이 계속 동작한다.
- dashboard_url: 헤더에 표시할 웹 대시보드 주소.

키 (Footer 와 동일)
  g 양호 / v 취약 / c 확인필요 / n 해당없음 / u 미점검(초기화, 잠금 해제) / r 재점검 (수동 판정 고정 항목은 거부 안내) /
  R(Shift+r) 잠금 해제 재점검 (고정 항목의 수동 판정을 자동 결과로 교체) / a 전체 자동점검 (잠금 항목 제외) /
  f 상태 필터 순환 / p 범위(그룹·플랫폼) 필터 순환 / "/" 검색 / e 비고 / s 상세 패널 / l 로그 패널 / q 종료 / Esc 표로 복귀 /
  h 하단 패널 순환 (로그 → 후킹 → 트래픽; Footer 에는 표시하지 않는 숨은 키, 120열 Footer 폭 유지).
  Footer 는 120열에서도 모든 키가 보이도록 r 과 R 을 "r/R 재점검" 한 항목으로 표시한다 (R 의 설명은 툴팁과 r 거부 안내).

후킹·트래픽 (서버가 hooks / traffic 서비스를 켠 경우; 스냅샷의 hooks / traffic 키가 null 이면 해당 표시만 생략)
  - 점검 환경 줄: "후킹 {상태} · pid … · 스크립트 n · 이벤트 m", "트래픽 n건 · 세션 … · 평문 c · TLS 실패 t · CA …",
    캡처 세션이 없는 채 플로우가 들어오면 "캡처 세션 없음 → xraygun flows session start" 경고 줄.
  - 하단 패널(h): 로그 / 후킹 이벤트 스트림([시각] 스크립트 종류 API(인자) [태그] → 항목) / 트래픽 플로우([시각] 종류 METHOD 호스트경로
    → 상태 TLS 귀속=…). 각 패널은 최근 PANE_LINES 줄을 보관하며 패널을 바꾸면 그 버퍼를 다시 그린다.
  - 상세 패널: 증적 파일 다음에 "후킹 관찰 (N)" (항목에 연결된 스크립트·항목을 지목한 후킹 이벤트 최근 10건, 없으면 hook.* 결과의 증적 줄),
    "트래픽 (N)" (flow.* 결과의 증적 줄 10건), "수동 지정 증적 (N)" (ItemState.pinned; 지정 자체는 CLI·대시보드의 동작).
  - hook 이벤트로 세션 상태가 바뀌면 "후킹 세션 {상태}: {상세}" 알림, hook_events / flows 이벤트는 패널 버퍼에만 쌓인다.

표 갱신은 증분 방식(update_cell)이며 필터·검색 조건이 바뀌거나 표 폭이 달라져 열 구성이 바뀔 때만 표를 다시 구성한다.
로그 패널은 스냅샷을 받을 때마다 서버 로그 버퍼로 다시 채우되, 대시보드 자체 기록(연결 끊김·재접속 등 최근 LOCAL_NOTICE_LIMIT 건)을
시각순으로 합쳐 함께 다시 쓴다 (재동기화가 자체 기록을 지우지 않도록).
레이아웃은 화면 폭에 맞춰 조정한다 (`_apply_layout`, `column_plan`): 좁은 폭에서는 요약 패널을 접고 그 건수를 표 위 한 줄로
보여 주며, 열은 ID·항목·심각도·방식·상태를 항상 표시하고 최근 점검·요약은 폭이 허용될 때만 표시한다. 헤더 부제는 폭이 부족하면
프로젝트명·백엔드부터 생략해 연결 상태·기기 상태와 대시보드 주소를 남긴다.
기기 상태(`device` 이벤트·snapshot.device)는 헤더에 "기기 연결됨 / 기기 미연결 (사유) / 시뮬레이션" 으로, 점검 환경·아티팩트는 요약
패널의 "점검 환경" 줄에 표시한다. 표의 상태 열은 실행 슬롯 대기(`queued`) 를 "대기", 기기 미연결 보류(`device_wait`) 를 "기기 대기" 로
구분한다. 상세 패널은 입력 경로(target 의 source_dir/manifest/apk/ipa/app_dir), 플러그인별 증적 줄 수·data 압축 표기, 증적 파일
경로(`files`), 점검자 비고가 있을 때의 자동 요약, 이력 종류(kind)를 함께 보여 준다. 스냅샷에 해당 필드가 없으면 그 표시만 생략한다.
"""
from __future__ import annotations

import asyncio
import json
import signal
import time
from collections import deque
from datetime import datetime
from typing import Any

from rich.cells import cell_len
from rich.text import Text
from textual import events, on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.reactive import reactive
from textual.css.query import NoMatches
from textual.message import Message
from textual.widgets import DataTable, Footer, Header, Input, ProgressBar, RichLog, Static

try:  # Footer 내부 위젯 (두 줄 Footer 구성용). 없는 버전이면 기본 한 줄 Footer 로 동작한다
    from textual.widgets._footer import FooterKey
except ImportError:  # pragma: no cover
    FooterKey = None  # type: ignore[assignment,misc]
from textual.widgets.data_table import CellDoesNotExist, RowDoesNotExist

from .models import METHOD_KO, SEVERITY_KO, STATUS_KO, now_iso
# 후킹·트래픽 라벨 사전은 리포트 모듈이 패키지에서 가져오거나(불가 시 사본) 고정 값으로 노출한다
from .report import (ATTRIBUTION_KO, CA_TRUST_KO, CONTROL_CHARS_RX, HOOK_STATE_KO, KIND_KO, PIN_KIND_KO, escape_controls, hook_empty_text,
                     parse_iso, session_markers_text)

# 상태 색: pass green, fail red, review yellow, pending dim, running cyan, na dim italic, error magenta
STATUS_STYLE: dict[str, str] = {
    "pass": "green",
    "fail": "red",
    "review": "yellow",
    "pending": "dim",
    "running": "cyan",
    "na": "dim italic",
    "error": "magenta",
    "queued": "cyan",        # 실행 슬롯 대기 (상태 아님, 실행 단계 표시)
    "device_wait": "yellow",  # 기기 미연결로 기기 플러그인 보류
}
# 상태 외 실행 단계 라벨. 점검중 > 대기 > 기기 대기 > 판정 상태 순으로 표시하며 직전 판정은 상세 패널에 병기한다.
DISPLAY_KO: dict[str, str] = {"queued": "대기", "device_wait": "기기 대기"}
HISTORY_KIND_KO: dict[str, str] = {"auto": "자동 판정", "manual": "수동 판정", "confirm": "판정 확정", "note": "비고"}
DEVICE_KO: dict[str, str] = {"connected": "기기 연결됨", "disconnected": "기기 미연결", "demo": "시뮬레이션"}
INPUT_KEYS: tuple[str, ...] = ("source_dir", "manifest", "apk", "ipa", "app_dir")   # 상세의 '입력 경로' 에 표시하는 target 키
DATA_LIST_LIMIT = 6           # 플러그인 data 목록 값의 표시 개수 상한 (초과분은 '외 N건')
DATA_LINE_LIMIT = 160         # 플러그인 data 압축 표기의 길이 상한 (셀 폭 기준)
DATA_LONG_PART = 48           # 이보다 넓은 data 항목(긴 경로 등)은 줄 끝으로 (짧은 값이 상한에서 잘리지 않게)
FILES_LIMIT = 10              # 상세의 증적 파일 경로 표시 상한
DEVICE_DETAIL_LIMIT = 60      # 헤더의 기기 미연결 사유 길이 상한
RESULT_KO: dict[str, str] = {"pass": "양호", "fail": "취약", "review": "확인필요", "error": "오류", "skip": "미수행"}
LEVEL_KO: dict[str, str] = {"info": "정보", "ok": "양호", "warn": "주의", "fail": "취약", "error": "오류"}
LEVEL_STYLE: dict[str, str] = {"info": "", "ok": "green", "warn": "yellow", "fail": "red", "error": "bold magenta"}
NOTIFY_SEVERITY: dict[str, str] = {"info": "information", "ok": "information", "warn": "warning",
                                   "fail": "warning", "error": "error"}

# 상태 필터 순환 순서 ("all" 다음부터는 해당 상태의 항목이 있을 때만 정지)
STATUS_FILTER_CYCLE: list[str] = ["all", "fail", "review", "pending", "running", "pass", "error", "na"]
PLATFORMS: tuple[str, ...] = ("android", "ios")

# ------------------------------------------------------------------ 레이아웃 (셀 단위)
# 120x40 터미널에서도 ID·항목·심각도·방식·상태 열, 헤더의 연결 상태·대시보드 주소, Footer 의 모든 키가 보이도록
# 패널 폭과 열 폭을 화면 크기에 맞춰 조정한다.
LEFT_PANE_WIDTH = 30          # 요약 패널 폭 (분류별 현황 3줄이 접히지 않는 최소 폭)
RIGHT_PANE_SHARE = 0.26       # 상세 패널: 화면 폭 대비 비율 (RIGHT_PANE_MIN–RIGHT_PANE_MAX 로 제한)
RIGHT_PANE_MIN = 36
RIGHT_PANE_MAX = 56
SCROLLBAR_WIDTH = 2           # DataTable 세로 스크롤바
CELL_PADDING = 2              # DataTable cell_padding(1) 양쪽 합
HEADER_RESERVED = 18          # Header 의 아이콘(8) + 시계 자리(10)
FOOTER_COMPACT_WIDTH = 160    # 이 폭 미만이면 Footer 를 compact 스타일로 표시 (15개 키가 한 줄에 들어가도록)
FOOTER_TWO_ROW_WIDTH = 140    # 이 폭 미만이면 Footer 키를 두 줄로 나눈다 (compact 한 줄은 약 123셀: 120열에서 s/l/h/q 가 잘린다)
SUMMARY_LINE_PADDING = 2      # #summary-line 의 좌우 padding 합
DEFAULT_ID_WIDTH = 13         # 항목 ID 폭 추정값 (예: RESILIENCE-01), 스냅샷 수신 후 실제 값으로 대체
SIGTERM_EXIT_CODE = 128 + int(signal.SIGTERM)   # start 의 SIGTERM 종료 코드 143 (cli._sigterm_as_exit 가 SystemExit 로 전달)

# (라벨, 키, 고정 내부 폭) - 폭이 None 이면 가변: ID 는 내용 맞춤, 항목·요약은 column_plan 이 배분
COLUMNS: tuple[tuple[str, str, int | None], ...] = (
    ("ID", "id", None),
    ("항목", "title", None),
    ("심각도", "severity", 6),
    ("방식", "method", 9),
    ("상태", "status", 8),
    ("최근 점검", "updated", 9),
    ("요약", "summary", None),
)
TITLE_MIN, TITLE_MAX = 14, 34         # 항목 열 내부 폭 범위
SUMMARY_MIN, SUMMARY_MAX = 18, 60     # 요약 열 내부 폭 범위 (SUMMARY_MIN 미만이면 열 생략)
EVIDENCE_LIMIT = 40
HISTORY_LIMIT = 10
LOCAL_NOTICE_LIMIT = 20       # 스냅샷 재동기화 후 다시 쓰는 대시보드 자체 기록(연결 끊김·재접속 등) 보관 건수
UNLOCK_KEY_HINT = "잠금 해제 재점검은 R(Shift+r)"
# 하단 패널 (h 로 순환): 로그 → 후킹 → 트래픽. 각 패널의 줄 버퍼는 PANE_LINES 건까지 보관한다 (RichLog max_lines 와 동일).
PANES: tuple[str, ...] = ("log", "hooks", "flows")
PANE_KO: dict[str, str] = {"log": "로그", "hooks": "후킹", "flows": "트래픽"}
PANE_LINES = 500
HOOK_EVENTS_KEEP = 2000       # 상세 패널의 후킹 관찰용 이벤트 보관 건수
HOOK_KIND_KO: dict[str, str] = {"hello": "시작", "evidence": "증적", "finding": "판정", "verdict": "판정(항목)", "log": "로그", "file": "파일",
                                "progress": "진행"}
HOOK_EVENT_KINDS: tuple[str, ...] = ("hello", "evidence", "finding", "verdict", "log", "file", "progress")
OBSERVATION_LIMIT = 10        # 상세의 후킹 관찰·트래픽 줄 상한
ARGS_LIMIT = 4                # 후킹 이벤트 줄의 인자 표시 개수
PANE_LINE_LIMIT = 2000        # 후킹·트래픽 패널 한 줄 상한 (문자)


def column_plan(table_width: int, id_width: int = DEFAULT_ID_WIDTH) -> dict[str, int | None]:
    """표 폭(셀)에 맞는 열 구성: {열 키: 내부 폭} (COLUMNS 순서, None 은 내용 맞춤).

    ID·항목·심각도·방식·상태는 항상 표시하고, 남는 폭에 따라 최근 점검, 요약 순으로 추가한다.
    두 가변 열에는 남는 폭을 절반씩 배분한다 (항목 TITLE_MAX, 요약 SUMMARY_MAX 까지).
    """
    fixed = {key: width for _, key, width in COLUMNS if width is not None}
    widths: dict[str, int | None] = {"id": None, "title": TITLE_MIN, "severity": fixed["severity"],
                                     "method": fixed["method"], "status": fixed["status"]}
    used = (id_width + CELL_PADDING) + (TITLE_MIN + CELL_PADDING)
    used += sum(fixed[key] + CELL_PADDING for key in ("severity", "method", "status"))
    rest = max(0, table_width - SCROLLBAR_WIDTH) - used
    if rest >= fixed["updated"] + CELL_PADDING:
        widths["updated"] = fixed["updated"]
        rest -= fixed["updated"] + CELL_PADDING
        if rest >= SUMMARY_MIN + CELL_PADDING:
            rest -= SUMMARY_MIN + CELL_PADDING
            extra_title = min(TITLE_MAX - TITLE_MIN, rest // 2)
            widths["title"] = TITLE_MIN + extra_title
            widths["summary"] = min(SUMMARY_MAX, SUMMARY_MIN + rest - extra_title)
            return {key: widths[key] for _, key, _ in COLUMNS}
    widths["title"] = min(TITLE_MAX, TITLE_MIN + max(0, rest))
    return {key: widths[key] for _, key, _ in COLUMNS if key in widths}


def full_table_width(id_width: int = DEFAULT_ID_WIDTH) -> int:
    """7개 열이 모두 보이는 최소 표 폭 (스크롤바 포함)."""
    fixed = sum(width + CELL_PADDING for _, _, width in COLUMNS if width is not None)
    return SCROLLBAR_WIDTH + (id_width + CELL_PADDING) + (TITLE_MIN + CELL_PADDING) + fixed + (SUMMARY_MIN + CELL_PADDING)


def safe_text(text: Text) -> Text:
    """화면에 쓸 Text 의 제어 문자 검사: 서버·앱 유래 값에 단말 제어 문자(ESC 등)가 섞이면 escape_controls 표기로 바꾼 새 Text
    (이 경우 부분 스타일은 버리고 기본 스타일만 유지). 정상 텍스트는 그대로 돌려준다."""
    if not CONTROL_CHARS_RX.search(text.plain.replace("\n", "").replace("\t", "")):
        return text
    return Text(escape_controls(text.plain), style=text.style)


def _clip(text: Any, limit: int) -> str:
    """공백을 정리하고 제어 문자를 표기로 바꾼 뒤 limit 글자를 넘으면 말줄임."""
    s = escape_controls(" ".join(str(text or "").split()))
    if len(s) <= limit:
        return s
    return s[: max(1, limit - 1)] + "…"


def _pad(text: str, width: int) -> str:
    """표시 폭(한글 2칸) 기준으로 오른쪽 공백 채움."""
    return text + " " * max(0, width - cell_len(text))


def _clip_cells(text: Any, max_cells: int) -> str:
    """표시 폭(한글 2칸) 기준으로 max_cells 를 넘으면 말줄임 (제어 문자는 표기로)."""
    s = escape_controls(" ".join(str(text or "").split()))
    if cell_len(s) <= max_cells:
        return s
    out = ""
    for ch in s:
        if cell_len(out + ch) > max_cells - 1:
            break
        out += ch
    return out + "…"


def _ts_sort_key(ts: Any) -> float:
    """ISO 8601 시각 문자열을 정렬 키(epoch 초)로. 해석 불가 값은 0 (목록 앞쪽). 해석 규칙은 flows.model.parse_iso (PK-03, report 경유)."""
    if ts is None or ts == "":
        return 0.0
    return parse_iso(str(ts)) or 0.0


def latest_check(state: Any) -> str | None:
    """표의 '최근 점검' 시각: 판정 근거 갱신 시각(updated_at)과 자동 점검 마지막 실행 시각(evaluated_at, 결과가 같아도 실행마다 갱신) 중
    나중 것. D14 뒤로 updated_at 은 판정이 바뀔 때만 움직이므로 주기 점검(hook.*/flow.*)이 계속 도는지는 evaluated_at 으로만 보인다."""
    if not isinstance(state, dict):
        return None
    stamps = [str(v) for v in (state.get("updated_at"), state.get("evaluated_at")) if v]
    if not stamps:
        return None
    return max(stamps, key=lambda s: (_ts_sort_key(s), s))


def _hms(ts: str | None) -> str:
    """ISO 8601 시각 문자열에서 HH:MM:SS 만 추출."""
    if not ts:
        return "-"
    if len(ts) >= 19 and ts[10] == "T":
        return ts[11:19]
    return ts


def status_text(status: str, *, running: bool = False, queued: bool = False, device_wait: bool = False) -> Text:
    """상태 코드를 색상이 적용된 한국어 라벨로 변환. 실행 단계(점검중 > 대기 > 기기 대기)가 판정 상태보다 우선한다."""
    if running or status == "running":
        key = "running"
    elif queued:
        key = "queued"
    elif device_wait:
        key = "device_wait"
    else:
        key = status or "pending"
    return Text(DISPLAY_KO.get(key) or STATUS_KO.get(key, key), style=STATUS_STYLE.get(key, ""))


def compact_value(value: Any) -> str:
    """플러그인 data 값의 압축 표기: 목록은 앞 DATA_LIST_LIMIT 개와 '외 N건', 매핑은 한 줄 JSON, 그 외는 문자열."""
    if isinstance(value, (list, tuple)):
        head = ", ".join(compact_value(x) for x in value[:DATA_LIST_LIMIT])
        more = f" 외 {len(value) - DATA_LIST_LIMIT}건" if len(value) > DATA_LIST_LIMIT else ""
        return f"[{head}{more}]"
    if isinstance(value, dict):
        try:
            return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
        except (TypeError, ValueError):
            return str(value)
    if value is None:
        return "-"
    return str(value)


def compact_data(data: Any) -> str:
    """플러그인 결과 data 사전을 'key=value, ...' 한 줄로 (files 는 건수만; 경로는 증적 파일 절에 표시).

    표시 폭이 DATA_LONG_PART 를 넘는 항목(긴 경로 등)은 뒤로 보낸다: 상세 패널은 이 줄을 DATA_LINE_LIMIT 에서 자르므로 건수·짧은 값이
    긴 경로에 밀려 잘리지 않게 한다 (E2E-11: 긴 증적 경로에서 kept=·files= 가 사라짐). 같은 묶음 안의 순서는 유지."""
    if not isinstance(data, dict) or not data:
        return ""
    short: list[str] = []
    long_parts: list[str] = []
    for k, v in data.items():
        if k == "files" and isinstance(v, (list, tuple)):
            part = f"files={len(v)}개"
        else:
            part = f"{k}={compact_value(v)}"
        (long_parts if cell_len(part) > DATA_LONG_PART else short).append(part)
    return ", ".join(short + long_parts)


def pack_cells(parts: list[str], width: int, sep: str) -> list[str]:
    """구성 요소를 표시 폭(한글 2칸) width 안에서 sep 로 이어 붙여 줄 목록으로. 폭을 넘는 단일 요소는 말줄임."""
    lines: list[str] = []
    current = ""
    for part in parts:
        part = _clip_cells(part, width)
        if not current:
            current = part
        elif cell_len(current + sep + part) <= width:
            current = f"{current}{sep}{part}"
        else:
            lines.append(current)
            current = part
    if current:
        lines.append(current)
    return lines


def environment_line(env: Any) -> str:
    """점검 환경 한 줄: Android 는 모델·버전·SDK·빌드 유형, iOS 는 기기 유형·버전, 그 외는 플러그인 요약. 미수신이면 ''."""
    if not isinstance(env, dict):
        return ""
    props = env.get("props") if isinstance(env.get("props"), dict) else None
    if props:
        release, sdk = props.get("ro.build.version.release"), props.get("ro.build.version.sdk")
        parts = [props.get("ro.product.model"), f"Android {release}" if release else None, f"SDK {sdk}" if sdk else None,
                 props.get("ro.build.type")]
        text = [str(x) for x in parts if x]
        if text:
            return " · ".join(text)
    device = env.get("device") if isinstance(env.get("device"), dict) else None
    if device:
        version = device.get("ProductVersion")
        text = [str(x) for x in (device.get("ProductType"), f"iOS {version}" if version else None) if x]
        if text:
            return " · ".join(text)
    return str(env.get("summary") or "")


def artifact_parts(art: Any) -> list[str]:
    """아티팩트 구성 요소: 파일명, 버전, 'sha256 <앞 12자>' (줄 채움 시 각 요소를 나누지 않는다). 정보가 없으면 []."""
    if not isinstance(art, dict):
        return []
    name = str(art.get("name") or art.get("path") or "")
    version = f"v{art['version']}" if art.get("version") else ""
    sha = str(art.get("sha256") or "")[:12]
    return [x for x in (name, version, f"sha256 {sha}" if sha else "") if x]


def artifact_line(art: Any) -> str:
    """아티팩트 한 줄: 파일명 버전 sha256 앞 12자. 정보가 없으면 ''."""
    return " ".join(artifact_parts(art))


def item_files(item: dict[str, Any]) -> list[dict[str, Any]]:
    """항목의 증적 파일 목록 [{check, path, ...}]. 페이로드 files 가 없으면 플러그인 결과 data.files 에서 만든다."""
    files = item.get("files")
    if isinstance(files, list):
        return [f for f in files if isinstance(f, dict) and isinstance(f.get("path"), str)]
    out: list[dict[str, Any]] = []
    for check, res in ((item.get("state") or {}).get("results") or {}).items():
        data = res.get("data") if isinstance(res, dict) else None
        for path in (data.get("files") if isinstance(data, dict) else None) or []:
            if isinstance(path, str) and path.strip():
                out.append({"check": str(check), "path": path})
    return out


def _hms_ms(ts: Any) -> str:
    """epoch 밀리초(후킹 이벤트) 또는 epoch 초(플로우)를 HH:MM:SS 로. 해석 불가 값은 '--:--:--'."""
    try:
        value = float(ts)
    except (TypeError, ValueError):
        return "--:--:--"
    if value > 1e11:   # 밀리초
        value /= 1000.0
    try:
        return datetime.fromtimestamp(value).strftime("%H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return "--:--:--"


def hook_event_total(counts: Any) -> int:
    """status()['counts'] 의 메시지 종류 합 (invalid·legacy·dropped·restored 제외)."""
    if not isinstance(counts, dict):
        return 0
    total = 0
    for key in HOOK_EVENT_KINDS:
        try:
            total += int(counts.get(key) or 0)
        except (TypeError, ValueError):
            continue
    return total


def hooks_line(hooks: Any) -> str:
    """점검 환경 줄: `후킹 {state_ko} · pid {pid} · 스크립트 {n} · 이벤트 {m}` (n 은 적용된 스크립트 수). hooks 가 None 이면 ''."""
    if not isinstance(hooks, dict) or not hooks:
        return ""
    state = str(hooks.get("state") or "idle")
    state_ko = str(hooks.get("state_ko") or HOOK_STATE_KO.get(state, state))
    scripts = hooks.get("scripts") if isinstance(hooks.get("scripts"), list) else []
    loaded = sum(1 for s in scripts if isinstance(s, dict) and s.get("state") == "loaded")
    pid = hooks.get("pid")
    return f"후킹 {state_ko} · pid {pid if pid else '-'} · 스크립트 {loaded} · 이벤트 {hook_event_total(hooks.get('counts'))}"


def traffic_line(traffic: Any) -> str:
    """점검 환경 줄: `트래픽 {flows}건 · 세션 {id|없음} · 평문 {c} · TLS 실패 {t} · CA {ca_trust_ko}` (+ ` · 마커 consent 20:19:54, phase 로그인 …`:
    활성 세션의 flows mark 마커, stats.active_session 은 CaptureSession.to_dict 전체). traffic 이 None 이면 ''. 활성 캡처 세션이 없으면
    `세션 없음` (대시보드 트래픽 칩과 같은 표기, U2).

    CA 표기는 활성 세션의 ca_trust 가 우선이다: WS flows 이벤트의 stats 는 active_session 만 새로 싣고 ca_trust_ko 는 싣지 않으므로
    스냅샷 시점의 ca_trust_ko 를 먼저 보면 세션 갱신(flows session start/update --ca-trust) 뒤에도 이전 CA 상태가 남는다."""
    if not isinstance(traffic, dict) or not traffic:
        return ""
    active = traffic.get("active_session") if isinstance(traffic.get("active_session"), dict) else {}
    session_id = active.get("id") or "없음"
    if active.get("ca_trust"):
        trust = CA_TRUST_KO.get(str(active["ca_trust"]), str(active["ca_trust"]))
    else:
        trust = traffic.get("ca_trust_ko") or CA_TRUST_KO.get("unknown", "미확인")
    markers = session_markers_text(active.get("markers"), sep=", ")
    return (f"트래픽 {int(traffic.get('flows') or 0)}건 · 세션 {session_id} · 평문 {int(traffic.get('cleartext') or 0)} · "
            f"TLS 실패 {int(traffic.get('tls_failed') or 0)} · CA {trust}" + (f" · 마커 {markers}" if markers else ""))


def traffic_warning(traffic: Any) -> str:
    """stats().warning (캡처 세션 없음 → xraygun flows session start) 또는 ''."""
    if not isinstance(traffic, dict):
        return ""
    return str(traffic.get("warning") or "")


def hook_event_line(event: Any) -> str:
    """후킹 패널 줄: `[hh:mm:ss] {script} {kind_ko} {api}({args}) [{tags}] → {items}` (판정·로그·파일·진행은 요약·메시지·파일명·단계)."""
    if not isinstance(event, dict):
        return ""
    kind = str(event.get("kind") or "evidence")
    if kind == "summary":   # WS 배치 초과 요약 {"kind": "summary", "dropped": n}
        return f"[--:--:--] 후킹 이벤트 {int(event.get('dropped') or 0)}건 생략 (배치 상한)"
    head = f"[{_hms_ms(event.get('ts'))}] {event.get('script') or '-'} {HOOK_KIND_KO.get(kind, kind)}"
    if kind in ("finding", "verdict"):
        body = f"{event.get('status') or 'review'} {_clip(event.get('summary'), 160)}"
    elif kind == "log":
        body = f"{event.get('level') or 'info'}: {_clip(event.get('msg'), 160)}"
    elif kind == "file":
        body = f"{event.get('name') or '-'} ({event.get('mime') or '-'})"
    elif kind == "progress":
        extra = event.get("extra") if isinstance(event.get("extra"), dict) else {}
        body = str(extra.get("phase") or "-")
    elif kind == "hello":
        extra = event.get("extra") if isinstance(event.get("extra"), dict) else {}
        body = f"frida {extra.get('fridaVersion') or '-'} pid {extra.get('pid') or '-'}"
    else:
        args = [_clip(a, 60) for a in (event.get("args") or [])[:ARGS_LIMIT]]
        if len(event.get("args") or []) > ARGS_LIMIT:
            args.append("…")
        body = f"{event.get('api') or 'send'}({', '.join(args)})"
        if event.get("ret") not in (None, ""):
            body += f" → {_clip(event.get('ret'), 60)}"
    tags = [str(t) for t in (event.get("tags") or [])]
    if tags:
        body += f" [{', '.join(tags[:6])}]"
    count = event.get("count")
    if isinstance(count, int) and count > 1:
        body += f" ×{count}"
    items = [str(i) for i in (event.get("items") or [])]
    if event.get("item") and str(event["item"]) not in items:
        items.append(str(event["item"]))
    if items:
        body += f" → {', '.join(items)}"
    return _clip(f"{head} {body}", PANE_LINE_LIMIT)


def flow_line(row: Any) -> str:
    """트래픽 패널 줄: `[hh:mm:ss] {kind_ko} {METHOD} {host}{path} → {status} {tls} 귀속={level}` (flow_summary 행)."""
    if not isinstance(row, dict):
        return ""
    kind = str(row.get("kind") or "http")
    head = f"[{_hms_ms(row.get('ts'))}] {KIND_KO.get(kind, kind)}"
    target = f"{row.get('host') or '-'}{_clip(row.get('path') or '', 80)}"
    method = row.get("method")
    if method:
        target = f"{method} {target}"
    status = row.get("status")
    outcome = str(status) if status is not None else ("핸드셰이크 실패" if kind == "tls_failed" or row.get("tls_failed") else "-")
    tls = row.get("tls_version") or ("TLS" if kind in ("tls_ok", "tls_failed") or str(row.get("scheme") or "") == "https" else "평문")
    level = str(row.get("attr") or "weak")
    tags = [str(t) for t in (row.get("tags") or [])]
    line = f"{head} {target} → {outcome} {tls} 귀속={ATTRIBUTION_KO.get(level, level)}"
    if tags:
        line += f" [{', '.join(tags[:5])}]"
    return _clip(line, PANE_LINE_LIMIT)


def bound_hook_scripts(item: dict[str, Any], hooks: Any = None) -> set[str]:
    """항목에 연결된 후킹 스크립트 이름: hook.* 스펙의 scripts 인자, 결과 data.scripts, 서비스 카탈로그의 items 바인딩."""
    names: set[str] = set()
    item_id = str(item.get("id") or "")
    for spec in item.get("checks") or []:
        if not isinstance(spec, dict) or not str(spec.get("name") or "").startswith("hook."):
            continue
        params = spec.get("params") if isinstance(spec.get("params"), dict) else {}
        refs = params.get("scripts")
        if isinstance(refs, str):
            refs = [refs]
        for ref in refs or []:
            names.add(str(ref).split(":", 1)[-1])
    for name, res in ((item.get("state") or {}).get("results") or {}).items():
        if str(name).startswith("hook.") and isinstance(res, dict) and isinstance(res.get("data"), dict):
            names.update(str(s) for s in (res["data"].get("scripts") or []))
    if isinstance(hooks, dict):
        for script in hooks.get("scripts") or []:
            if isinstance(script, dict) and item_id and item_id in (script.get("items") or []):
                names.add(str(script.get("name")))
    return names


def hook_observation_lines(item: dict[str, Any], events: Any, hooks: Any = None) -> list[str]:
    """후킹 관찰: 항목을 지목하거나 연결된 스크립트가 보낸 최근 이벤트 OBSERVATION_LIMIT 건 (최신순), 없으면 hook.* 결과의 증적 줄."""
    item_id = str(item.get("id") or "")
    scripts = bound_hook_scripts(item, hooks)
    picked: list[str] = []
    for ev in reversed(list(events or [])):
        if not isinstance(ev, dict) or ev.get("kind") == "summary":
            continue
        names = {str(i) for i in (ev.get("items") or [])} | ({str(ev["item"])} if ev.get("item") else set())
        if (item_id and item_id in names) or (scripts and str(ev.get("script")) in scripts):
            picked.append(hook_event_line(ev))
            if len(picked) >= OBSERVATION_LIMIT:
                break
    if picked:
        return picked
    out: list[str] = []
    for name, res in ((item.get("state") or {}).get("results") or {}).items():
        if not str(name).startswith("hook.") or not isinstance(res, dict):
            continue
        data = res.get("data") if isinstance(res.get("data"), dict) else {}
        label = ", ".join(str(s) for s in (data.get("scripts") or [])) or str(name)
        for line in (res.get("evidence") if isinstance(res.get("evidence"), list) else []):
            text = str(line)
            if text.startswith("    "):   # 백트레이스 들여쓰기 줄
                continue
            out.append(f"[{label}] {text}")
            if len(out) >= OBSERVATION_LIMIT:
                return out
    return out


def flow_observation_lines(item: dict[str, Any]) -> list[str]:
    """트래픽: flow.* 결과의 증적 줄 (증적 파일 안내 줄 제외) OBSERVATION_LIMIT 건, `[플러그인] 줄` 형식."""
    out: list[str] = []
    for name, res in ((item.get("state") or {}).get("results") or {}).items():
        if not str(name).startswith("flow.") or not isinstance(res, dict):
            continue
        for line in (res.get("evidence") if isinstance(res.get("evidence"), list) else []):
            text = str(line)
            if text.startswith("증적 파일:"):
                continue
            out.append(f"[{name}] {text}")
            if len(out) >= OBSERVATION_LIMIT:
                return out
    return out


def pinned_evidence_lines(state: Any) -> list[str]:
    """수동 지정 증적: `{kind_ko} {ref} {label} ({note})` (ItemState.pinned; 지정은 CLI·대시보드의 동작)."""
    pins = (state or {}).get("pinned") if isinstance(state, dict) else None
    out: list[str] = []
    for p in pins or []:
        if not isinstance(p, dict):
            continue
        kind = PIN_KIND_KO.get(str(p.get("kind")), str(p.get("kind") or "-"))
        label = _clip(p.get("label"), 120)
        note = _clip(p.get("note"), 80) or "-"
        out.append(f"{kind} {p.get('ref') or '-'} {label} ({note})".replace("  ", " "))
    return out


class ItemTable(DataTable):
    """표 폭 변화를 앱에 알리는 DataTable (열 구성을 표 폭에 맞추기 위함)."""

    class Resized(Message):
        def __init__(self, width: int) -> None:
            super().__init__()
            self.width = width

    def on_resize(self, event: events.Resize) -> None:
        self.post_message(self.Resized(event.size.width))


class SummaryLine(Static):
    """접힌 요약 한 줄 (#summary-line): 실제 폭이 정해지거나 바뀌면 그 폭에 맞춰 다시 채운다 (_apply_layout 의 추정치 보정)."""

    def on_resize(self, event: events.Resize) -> None:
        app = self.app
        if isinstance(app, XraygunApp):
            app._summary_width = max(10, event.size.width - SUMMARY_LINE_PADDING)
            self.update(app._summary_line_text())


class XraygunFooter(Footer):
    """Footer: 좁은 화면(FOOTER_TWO_ROW_WIDTH 미만)에서는 키를 두 줄로 나눠 s/l/h/q 가 잘리지 않게 한다 (기본 Footer 는 가로 한 줄 배치라
    폭을 넘는 키는 보이지 않는다). 두 줄 구성은 Footer 내부(FooterKey, screen.active_bindings)에 기대므로 실패하면 기본 한 줄로 돌아간다."""

    DEFAULT_CSS = """
    XraygunFooter.-two-rows {
        height: 2;
        layout: vertical;
    }
    XraygunFooter.-two-rows Horizontal.footer-row {
        height: 1;
        width: 1fr;
    }
    """

    two_rows = reactive(False)

    def compose(self) -> ComposeResult:
        if self.two_rows:
            keys = self._footer_keys()
            if keys:
                half = (len(keys) + 1) // 2
                for chunk in (keys[:half], keys[half:]):
                    with Horizontal(classes="footer-row"):
                        for key in chunk:
                            yield key
                return
        yield from super().compose()

    def _footer_keys(self) -> list[Any]:
        """표시 대상 바인딩 → FooterKey 목록 (Footer.compose 와 같은 입력, 묶음 없이 평면 배치)."""
        if FooterKey is None:
            return []
        try:
            entries = [(b, enabled, tooltip) for (_, b, enabled, tooltip) in self.screen.active_bindings.values() if b.show]
            out: list[Any] = []
            for binding, enabled, tooltip in entries:
                try:
                    display = self.app.get_key_display(binding)
                except Exception:  # noqa: BLE001 - 구버전 시그니처
                    display = binding.key_display or binding.key
                key = FooterKey(binding.key, display, binding.description, binding.action, disabled=not enabled, tooltip=tooltip)
                out.append(key.data_bind(compact=Footer.compact))
            return out
        except Exception:  # noqa: BLE001 - 내부 구조가 다른 Textual 버전 → 기본 Footer
            return []

    def watch_two_rows(self, value: bool) -> None:
        self.set_class(value, "-two-rows")
        if self.is_mounted:
            self.call_after_refresh(self.recompose)


class XraygunApp(App[None]):
    """체크리스트 상태 표, 요약, 상세, 실시간 로그를 갖춘 점검 모니터링 TUI."""

    TITLE = "x-raygun"
    ENABLE_COMMAND_PALETTE = False
    reconnect_delay: float = 2.0  # 이벤트 스트림 끊김 후 재접속 대기(초)

    CSS = """
    Screen {
        layout: vertical;
    }
    #body {
        height: 1fr;
    }
    #left {
        width: 30;
        padding: 0 1;
        border-right: solid $panel;
    }
    #center {
        width: 1fr;
    }
    #right {
        width: 36;
        padding: 0 1;
        border-left: solid $panel;
    }
    #table {
        height: 1fr;
    }
    #log {
        height: 9;
        border-top: solid $panel;
    }
    #note {
        border: tall $warning;
    }
    #filters {
        color: $text-muted;
        height: 1;
        padding: 0 1;
    }
    #summary-line {
        height: auto;
        padding: 0 1;
    }
    .pane-title {
        text-style: bold;
        color: $accent;
        margin-top: 1;
    }
    #progress {
        width: 100%;
        margin-bottom: 1;
    }
    #progress Bar {
        width: 1fr;
    }
    """

    BINDINGS = [
        Binding("g", "verdict('pass')", "양호"),
        Binding("v", "verdict('fail')", "취약"),
        Binding("c", "verdict('review')", "확인필요"),
        Binding("n", "verdict('na')", "해당없음"),
        Binding("u", "verdict('pending')", "미점검"),
        # r 과 R 은 Footer 한 항목("r/R 재점검")으로 표시한다: 120열 터미널에서 15번째 키는 Footer 폭을 넘는다.
        Binding("r", "run_item", "재점검", key_display="r/R",
                tooltip="r: 선택 항목 재점검 (수동 판정 고정 항목은 거부) / R(Shift+r): 잠금 해제 후 재점검"),
        Binding("R", "run_item_unlock", "잠금 해제 재점검", show=False),
        Binding("a", "run_all", "전체점검"),
        Binding("f", "cycle_status_filter", "필터"),
        Binding("p", "cycle_scope_filter", "범위"),
        Binding("slash", "focus_search", "검색", key_display="/"),
        Binding("e", "edit_note", "비고"),
        Binding("s", "toggle_detail", "상세"),
        Binding("l", "toggle_log", "로그"),
        Binding("h", "cycle_pane", "패널", tooltip="하단 패널 순환: 로그 → 후킹 → 트래픽 (현재 패널은 로그 영역 제목)"),
        Binding("q", "quit", "종료"),
        Binding("escape", "focus_table", "표로 복귀", show=False),
    ]

    def __init__(self, client: Any, *, engine: Any = None, server: Any = None,
                 dashboard_url: str | None = None) -> None:
        super().__init__()
        self.client = client
        self.engine = engine
        self.server = server
        self.dashboard_url = dashboard_url
        self.dashboard_label: str = f"대시보드 {dashboard_url}" if dashboard_url else ""
        self.server_failed = False
        self.snapshot: dict[str, Any] = {}
        self.device: dict[str, Any] | None = None        # 기기 연결 상태 {connected, detail, since} (snapshot.device, device 이벤트)
        self.environment: dict[str, Any] | None = None   # 점검 환경 (device_info 플러그인 결과)
        self.artifact: dict[str, Any] | None = None      # 점검 대상 산출물 {path, sha256, version, ...}
        self.items: dict[str, dict[str, Any]] = {}
        self.item_order: list[str] = []
        self.standards: dict[str, dict[str, Any]] = {}
        self.summary: dict[str, Any] = {}
        self.received_at: dict[str, float] = {}  # 항목 페이로드 수신 시각 (next_run 카운트다운 기준)
        self.status_filter: str = "all"
        self.scope_filter: str | None = None  # None | "group:<ID>" | "platform:<android|ios>"
        self.search_text: str = ""
        self.connection: str = "연결 대기"
        self.filter_label: str = ""
        self.detail_text: Text = Text()
        self.compact_layout = False  # 좁은 화면: 요약 패널 접힘, 건수는 표 위 한 줄로 표시
        self._summary_width: int | None = None  # 접힌 요약 한 줄의 가용 폭 (셀), _apply_layout 이 갱신
        self._plan: dict[str, int | None] = column_plan(10_000)  # 열 구성 (표 폭에 맞춰 _fit_columns 가 갱신)
        self._selected_id: str | None = None
        self._row_keys: set[str] = set()
        self._note_target: str | None = None
        self._server_task: asyncio.Task | None = None
        self._lifecycle_closed = False
        # 대시보드 자체 기록(연결 끊김·재접속·요청 실패 등). 스냅샷 재동기화로 로그를 다시 채울 때 함께 다시 쓴다.
        self._local_notices: deque[dict[str, Any]] = deque(maxlen=LOCAL_NOTICE_LIMIT)
        # 후킹·트래픽 (스냅샷 hooks / traffic, WS hook / hook_events / flows). None 이면 서비스 없음 → 표시 생략.
        self.hooks: dict[str, Any] | None = None
        self.traffic: dict[str, Any] | None = None
        self.pane: str = "log"
        self._pane_lines: dict[str, deque[Text]] = {name: deque(maxlen=PANE_LINES) for name in PANES}
        self._hook_events: deque[dict[str, Any]] = deque(maxlen=HOOK_EVENTS_KEEP)   # 상세 패널의 후킹 관찰용

    # ------------------------------------------------------------------ 구성
    def compose(self) -> ComposeResult:
        yield Header(icon=" ")
        with Horizontal(id="body"):
            with Vertical(id="left"):
                yield Static("진행률", classes="pane-title")
                yield ProgressBar(total=100, show_eta=False, id="progress")
                yield Static(id="counts", markup=False)
                yield Static("점검 환경", classes="pane-title")
                yield Static(id="environment", markup=False)
                yield Static("분류별 현황", classes="pane-title")
                with VerticalScroll(id="groups-scroll"):
                    yield Static(id="groups", markup=False)
            with Vertical(id="center"):
                yield Input(placeholder="검색: ID, 항목명, 그룹, 표준 ID, 태그 (Enter/Esc 로 표 복귀)", id="search")
                yield Static(id="filters", markup=False)
                yield SummaryLine(id="summary-line", markup=False)
                yield ItemTable(id="table", cursor_type="row", zebra_stripes=True, fixed_columns=1)
                yield Input(placeholder="비고 입력 후 Enter (Esc 취소)", id="note")
            with VerticalScroll(id="right"):
                yield Static(id="detail", markup=False)
        yield RichLog(id="log", markup=False, highlight=False, wrap=True, max_lines=500)
        yield XraygunFooter()

    async def on_mount(self) -> None:
        self._rebuild_table(reset_columns=True)
        self.query_one("#note", Input).display = False
        self._set_pane_title()
        self._apply_layout()
        self._update_filter_label()
        self._update_detail()
        if self.engine is not None:
            await self.engine.start()
        if self.server is not None:
            self._server_task = asyncio.create_task(self._serve_guard())
        self._event_worker()
        self.set_interval(1.0, self._tick)
        self.query_one("#table", DataTable).focus()

    async def on_unmount(self) -> None:
        await self._shutdown_embedded()

    async def action_quit(self) -> None:
        await self._shutdown_embedded()
        self.exit()

    async def _serve_guard(self) -> None:
        """내장 uvicorn 서버 실행. 시작 실패(포트 사용 중 등)가 TUI 를 중단시키지 않도록 예외를 흡수한다.

        uvicorn 은 바인드 실패 시 sys.exit(3) 을 호출하므로 SystemExit 도 여기서 처리한다. 실패하면 로그와 헤더에 표시하고
        TUI 는 웹 대시보드 없이 계속 동작한다.
        """
        config = getattr(self.server, "config", None)
        where = f"{getattr(config, 'host', '-')}:{getattr(config, 'port', '-')}"
        try:
            await self.server.serve()
        except asyncio.CancelledError:
            raise
        except (SystemExit, Exception) as e:  # noqa: BLE001
            if self._lifecycle_closed:
                return
            if isinstance(e, SystemExit) and e.code == SIGTERM_EXIT_CODE:
                # start 실행 중 SIGTERM: uvicorn 이 정상 종료를 마친 뒤 다시 보낸 신호를 cli 가 SystemExit(143)으로 바꿔 여기로 전달
                # → 시작 실패가 아니라 종료 요청이므로 TUI 를 닫는다 (엔진 정리·서버 표식 삭제는 기존 종료 경로)
                self.exit(return_code=SIGTERM_EXIT_CODE)
                return
            self.server_failed = True
            detail = "" if isinstance(e, SystemExit) else f" ({e.__class__.__name__}: {_clip(e, 120)})"
            self.dashboard_label = "대시보드 시작 실패"
            self._update_header()
            self._notice(f"대시보드 서버 시작 실패 ({where}){detail} → 포트 사용 중 여부 확인, 웹 대시보드 없이 TUI 만 계속 동작",
                         "error")

    async def _shutdown_embedded(self) -> None:
        """내장 서버·엔진 종료 (한 번만 수행)."""
        if self._lifecycle_closed:
            return
        self._lifecycle_closed = True
        self.workers.cancel_group(self, "events")
        if self.server is not None:
            self.server.should_exit = True
            if self._server_task is not None:
                try:
                    await asyncio.wait_for(self._server_task, timeout=5)
                except BaseException:  # noqa: BLE001 - 시작 실패(SystemExit) 를 포함해 어떤 예외도 종료 절차를 막지 않도록
                    self._server_task.cancel()
        if self.engine is not None:
            try:
                await self.engine.stop()
            except Exception:  # noqa: BLE001
                pass
        try:
            await self.client.close()
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------ 레이아웃
    def _id_width(self) -> int:
        return max([cell_len(iid) for iid in self.items] or [DEFAULT_ID_WIDTH])

    def _apply_layout(self, width: int | None = None) -> None:
        """화면 폭에 맞춰 패널 표시·폭과 Footer 스타일을 조정한다 (마운트, 크기 변경, 스냅샷 수신 시).

        요약 패널은 세 패널을 모두 펼쳐도 표에 7개 열이 들어갈 때만 표시하고, 아니면 접어서 건수를 표 위 한 줄로 보여 준다.
        """
        width = width or self.size.width
        right_width = max(RIGHT_PANE_MIN, min(RIGHT_PANE_MAX, int(width * RIGHT_PANE_SHARE)))
        compact = width - LEFT_PANE_WIDTH - right_width < full_table_width(self._id_width())
        self.compact_layout = compact
        try:
            left = self.query_one("#left")
            left.styles.width = LEFT_PANE_WIDTH
            left.display = not compact
            self.query_one("#right").styles.width = right_width
            self.query_one("#summary-line", Static).display = compact
            footer = self.query_one(Footer)
            footer.compact = width < FOOTER_COMPACT_WIDTH
            if isinstance(footer, XraygunFooter):
                footer.two_rows = width < FOOTER_TWO_ROW_WIDTH
        except NoMatches:  # 위젯 구성 전(초기 Resize) 또는 종료 중
            return
        # 추정치 (중앙 패널 = 화면 - 상세 패널, 좌우 padding): 실제 폭은 SummaryLine.on_resize 가 보정한다
        self._summary_width = max(10, width - right_width - 2 * SUMMARY_LINE_PADDING)
        if compact:
            try:
                self.query_one("#summary-line", Static).update(self._summary_line_text())
            except NoMatches:
                pass
        self._update_header(width)

    def on_resize(self, event: events.Resize) -> None:
        self._apply_layout(event.size.width)

    @on(ItemTable.Resized)
    def _on_table_resized(self, message: ItemTable.Resized) -> None:
        self._fit_columns(message.width)

    def _fit_columns(self, table_width: int) -> None:
        """표 폭에 맞는 열 구성으로 바꾼다 (구성이 달라질 때만 표 재구성)."""
        plan = column_plan(table_width, self._id_width())
        if plan != self._plan:
            self._plan = plan
            self._rebuild_table(reset_columns=True)

    # ------------------------------------------------------------------ 이벤트 스트림
    @work(exclusive=True, group="events", exit_on_error=False)
    async def _event_worker(self) -> None:
        """이벤트 스트림 구독. 끊기면 reconnect_delay 초 후 재접속."""
        while not self._lifecycle_closed:
            try:
                async for event in self.client.events():
                    self._handle_event(event)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                if self._lifecycle_closed:
                    return
                self._set_connection(f"연결 끊김 ({self.reconnect_delay:g}초 후 재접속)")
                self._local_log(f"이벤트 스트림 연결 끊김: {e} → {self.reconnect_delay:g}초 후 재접속", "warn")
            else:
                if self._lifecycle_closed:
                    return
                self._set_connection(f"연결 종료 ({self.reconnect_delay:g}초 후 재접속)")
                self._local_log(f"이벤트 스트림 종료 → {self.reconnect_delay:g}초 후 재접속", "warn")
            await asyncio.sleep(self.reconnect_delay)

    def _handle_event(self, event: dict[str, Any]) -> None:
        kind = event.get("type")
        if kind == "snapshot":
            self._apply_snapshot(event)
        elif kind == "item":
            self._apply_item(event.get("item") or {}, event.get("summary"))
        elif kind == "log":
            self._write_log(event.get("log") or {})
        elif kind == "device":
            self._apply_device(event.get("device"), event.get("environment"))
        elif kind == "hook":
            self._apply_hook_status(event.get("hook"))
        elif kind == "hook_events":
            self._apply_hook_events(event.get("events"))
        elif kind == "flows":
            self._apply_flows(event.get("added"), event.get("stats"))

    # ------------------------------------------------------------------ 후킹·트래픽
    def _apply_hook_status(self, hook: Any) -> None:
        """hook 이벤트: 상태 사전 교체 → 점검 환경 갱신, 세션 상태가 바뀌면 알림 (후킹 세션 {state_ko}: {detail})."""
        if not isinstance(hook, dict):
            return
        previous = (self.hooks or {}).get("state")
        self.hooks = hook
        self._update_environment()
        if hook.get("state") != previous:
            state_ko = hook.get("state_ko") or HOOK_STATE_KO.get(str(hook.get("state")), str(hook.get("state")))
            level = "error" if hook.get("state") == "error" else ("warn" if hook.get("state") == "detached" else "info")
            self._notice(f"후킹 세션 {state_ko}: {hook.get('detail') or hook.get('message') or '-'}", level)
        if self._selected_id:
            self._update_detail()

    def _apply_hook_events(self, events: Any) -> None:
        """hook_events 이벤트: 후킹 패널 버퍼와 관찰 보관함에만 쌓는다 (알림 없음)."""
        if not isinstance(events, list):
            return
        for ev in events:
            if not isinstance(ev, dict):
                continue
            self._hook_events.append(ev)
            self._pane_write("hooks", Text(hook_event_line(ev), style="dim" if ev.get("kind") in ("log", "progress", "hello") else ""))
        if events and self._selected_id:
            self._update_detail()

    def _apply_flows(self, added: Any, stats: Any) -> None:
        """flows 이벤트: 추가 행을 트래픽 패널 버퍼에 쌓고, 통계(flows/tls_failed/cleartext/warning …)를 점검 환경에 반영한다."""
        if isinstance(stats, dict):
            merged = dict(self.traffic or {})
            if "active_session" in stats:
                for key in ("ca_trust", "ca_trust_ko"):          # 스냅샷 시점 값 → 새 활성 세션 기준으로 다시 계산
                    if key not in stats:
                        merged.pop(key, None)
            merged.update(stats)
            self.traffic = merged
            self._update_environment()
        for row in added if isinstance(added, list) else []:
            if isinstance(row, dict):
                tags = row.get("tags") or []
                style = "red" if ("cleartext" in tags or "ws_cleartext" in tags or row.get("kind") == "tls_failed") else ""
                self._pane_write("flows", Text(flow_line(row), style=style))

    def _pane_write(self, pane: str, line: Text) -> None:
        """패널 버퍼에 줄을 넣고, 그 패널이 보이는 중이면 RichLog 에도 쓴다 (제어 문자는 safe_text 로 표기)."""
        line = safe_text(line)
        self._pane_lines[pane].append(line)
        if self.pane != pane:
            return
        try:
            self.query_one("#log", RichLog).write(line)
        except NoMatches:  # 종료 중 위젯이 제거된 경우
            return

    def _redraw_pane(self) -> None:
        """현재 패널의 버퍼로 RichLog 를 다시 채운다 (패널 전환·스냅샷 재동기화)."""
        try:
            log = self.query_one("#log", RichLog)
        except NoMatches:
            return
        log.clear()
        self._set_pane_title()
        lines = list(self._pane_lines[self.pane])
        if not lines and self.pane != "log":
            empty = (hook_empty_text(self.hooks) if self.pane == "hooks"
                     else "트래픽 분석 비활성 (traffic.enabled: false)" if self.traffic is None
                     else "플로우 없음 → 프록시 애드온 연결(xraygun proxy addon-path) 또는 내보내기 파일 가져오기(xraygun flows import)")
            log.write(Text(empty, style="dim"))
            return
        for line in lines:
            log.write(line)

    def _set_pane_title(self) -> None:
        """로그 위젯 위 테두리에 현재 하단 패널 이름을 고정 표시한다 (h 로 순환)."""
        try:
            self.query_one("#log", RichLog).border_title = f"{PANE_KO[self.pane]} (h: 패널 전환)"
        except NoMatches:
            pass

    def action_cycle_pane(self) -> None:
        """h: 하단 패널 순환 (로그 → 후킹 → 트래픽)."""
        self.pane = PANES[(PANES.index(self.pane) + 1) % len(PANES)]
        self._redraw_pane()
        self._notice(f"하단 패널: {PANE_KO[self.pane]}", "info")

    @property
    def hook_events(self) -> list[dict[str, Any]]:
        """보관 중인 후킹 이벤트 (오래된 순)."""
        return list(self._hook_events)

    def pane_lines(self, pane: str) -> list[str]:
        """패널 버퍼의 줄 텍스트 (테스트·진단용)."""
        return [line.plain for line in self._pane_lines[pane]]

    @work(exclusive=True, group="seed", exit_on_error=False)
    async def _seed_panes(self) -> None:
        """스냅샷 수신 후 서버의 최근 후킹 이벤트·플로우 목록으로 패널 버퍼를 채운다 (클라이언트가 메서드를 제공할 때만).
        hook_events(since=0) 는 가장 최근 limit 건을 seq 오름차순으로, flows() 는 최근 순으로 돌려준다 (패널에는 시간 순으로 쌓음)."""
        fetch_events = getattr(self.client, "hook_events", None)
        if self.hooks is not None and callable(fetch_events) and not self._hook_events:
            try:
                payload = await fetch_events(limit=200)
            except Exception as e:  # noqa: BLE001
                self._local_log(f"후킹 이벤트 조회 실패: {e}", "warn")
            else:
                events = payload.get("events") if isinstance(payload, dict) else None
                if isinstance(events, list):
                    self._apply_hook_events(events)
        fetch_flows = getattr(self.client, "flows", None)
        if self.traffic is not None and callable(fetch_flows) and not self._pane_lines["flows"]:
            try:
                payload = await fetch_flows(limit=200)                # 기본 desc: 가장 최근 200건 (asc 는 저장소의 가장 오래된 200건)
            except Exception as e:  # noqa: BLE001
                self._local_log(f"플로우 목록 조회 실패: {e}", "warn")
            else:
                rows = payload.get("flows") if isinstance(payload, dict) else None
                if isinstance(rows, list):
                    self._apply_flows(list(reversed(rows)), None)     # 패널은 오래된 줄부터 쌓는다

    def _apply_device(self, device: Any, environment: Any = None) -> None:
        """기기 연결 상태 변화(첫 확인 포함)·점검 환경 수집 완료 반영 → 헤더와 점검 환경 줄 갱신."""
        if isinstance(device, dict):
            self.device = device
        if isinstance(environment, dict):
            self.environment = environment
        self._update_header()
        self._update_environment()

    def _apply_snapshot(self, snap: dict[str, Any]) -> None:
        self.snapshot = snap
        self.standards = snap.get("standards") or {}
        self.summary = snap.get("summary") or {}
        self.device = snap.get("device") if isinstance(snap.get("device"), dict) else None
        self.environment = snap.get("environment") if isinstance(snap.get("environment"), dict) else None
        self.artifact = snap.get("artifact") if isinstance(snap.get("artifact"), dict) else None
        self.hooks = snap.get("hooks") if isinstance(snap.get("hooks"), dict) else None
        self.traffic = snap.get("traffic") if isinstance(snap.get("traffic"), dict) else None
        self.items = {}
        self.item_order = []
        now = time.monotonic()
        for payload in snap.get("items") or []:
            iid = payload.get("id")
            if not iid:
                continue
            self.items[iid] = payload
            self.item_order.append(iid)
            self.received_at[iid] = now
        self._set_connection(f"연결됨 ({getattr(self.client, 'description', '-')})")
        self._apply_layout()
        self._update_summary()
        self._update_environment()
        # 서버 로그 버퍼와 자체 기록(연결 끊김·재접속 등)을 시각순으로 합쳐 다시 쓴다. 비우기만 하면 재접속 직전의 끊김 기록이 사라진다.
        self._pane_lines["log"].clear()
        for entry in self._merged_log_entries(snap.get("logs") or []):
            self._write_log(entry)
        self._redraw_pane()
        self._rebuild_table()
        self._seed_panes()

    def _merged_log_entries(self, server_logs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        entries = [e for e in server_logs if isinstance(e, dict)] + list(self._local_notices)
        entries.sort(key=lambda e: _ts_sort_key(e.get("ts")))  # 안정 정렬: 같은 시각이면 서버 기록이 먼저
        return entries

    def _apply_item(self, payload: dict[str, Any], summary: dict[str, Any] | None) -> None:
        iid = payload.get("id")
        if not iid:
            return
        if iid not in self.items:
            self.item_order.append(iid)
        self.items[iid] = payload
        self.received_at[iid] = time.monotonic()
        if summary:
            self.summary = summary
            self._update_summary()
            device = summary.get("device")
            if isinstance(device, dict) and device != self.device:   # 항목 이벤트의 summary.device 로도 기기 상태를 따라간다
                self._apply_device(device)
        table = self.query_one("#table", DataTable)
        visible = self._matches(payload)
        if iid in self._row_keys:
            if visible:
                values = self._cell_values(payload)
                for key in ("status", "updated", "summary"):
                    if key in self._plan:
                        table.update_cell(iid, key, values[key])
            else:
                try:
                    table.remove_row(iid)
                except RowDoesNotExist:
                    pass
                self._row_keys.discard(iid)
                if self._selected_id == iid:
                    self._selected_id = self._current_item_id()
                self._update_filter_label()
        elif visible:
            table.add_row(*self._row_cells(payload), key=iid)
            self._row_keys.add(iid)
            if self._selected_id is None:
                self._selected_id = self._current_item_id()
            self._update_filter_label()
        if self._selected_id == iid or self._selected_id is None:
            self._update_detail()

    # ------------------------------------------------------------------ 표
    def _matches(self, item: dict[str, Any]) -> bool:
        state = item.get("state") or {}
        if self.status_filter != "all" and state.get("status") != self.status_filter:
            return False
        if self.scope_filter:
            kind, _, value = self.scope_filter.partition(":")
            if kind == "group" and item.get("group") != value:
                return False
            if kind == "platform" and value not in (item.get("platform") or []):
                return False
        if self.search_text:
            needle = self.search_text.lower()
            hay = " ".join([
                str(item.get("id", "")), str(item.get("title", "")), str(item.get("group", "")),
                str(item.get("group_title", "")), str(item.get("masvs", "")),
                " ".join(item.get("maswe") or []), " ".join(item.get("mastg") or []),
                " ".join(item.get("mtop10") or []), " ".join(item.get("tags") or []),
                str(state.get("note", "")),
            ]).lower()
            if needle not in hay:
                return False
        return True

    def _visible_ids(self) -> list[str]:
        return [iid for iid in self.item_order if self._matches(self.items[iid])]

    def _cell_values(self, item: dict[str, Any]) -> dict[str, Text]:
        """항목 페이로드를 열 키별 셀 값으로 변환 (가변 열은 현재 열 폭에 맞춰 말줄임)."""
        state = item.get("state") or {}
        status = str(state.get("status") or "pending")
        severity = str(item.get("severity") or "")
        locked = bool(state.get("locked"))
        return {
            "id": Text(str(item.get("id", ""))),
            "title": Text(_clip_cells(item.get("title"), self._plan.get("title") or TITLE_MAX)),
            "severity": Text(SEVERITY_KO.get(severity, severity), style="bold" if severity == "high" else ""),
            "method": Text(METHOD_KO.get(str(item.get("method") or ""), str(item.get("method") or ""))),
            "status": status_text(status, running=bool(item.get("running")), queued=bool(item.get("queued")),
                                  device_wait=bool(item.get("device_wait"))),
            "updated": Text(_hms(latest_check(state)) + ("*" if locked else ""), style="dim" if not locked else ""),
            "summary": Text(_clip_cells(state.get("note"), self._plan.get("summary") or SUMMARY_MAX),
                            style=STATUS_STYLE.get(status, "") if status == "fail" else ""),
        }

    def _row_cells(self, item: dict[str, Any]) -> tuple[Text, ...]:
        values = self._cell_values(item)
        return tuple(values[key] for key in self._plan)

    def _rebuild_table(self, reset_columns: bool = False) -> None:
        """필터·검색 변경, 스냅샷 수신, 열 구성 변경 시 표 전체 재구성 (선택 항목 유지)."""
        table = self.query_one("#table", DataTable)
        prev = self._selected_id
        ids = self._visible_ids()
        table.clear(columns=reset_columns)
        if reset_columns:
            for label, key, _ in COLUMNS:
                if key in self._plan:
                    table.add_column(label, key=key, width=self._plan[key])
        self._row_keys = set()
        for iid in ids:
            table.add_row(*self._row_cells(self.items[iid]), key=iid)
            self._row_keys.add(iid)
        if ids:
            row = ids.index(prev) if prev in ids else 0
            self._selected_id = ids[row]
            table.move_cursor(row=row, scroll=True)
        else:
            self._selected_id = None
        self._update_filter_label()
        self._update_detail()

    def _current_item_id(self) -> str | None:
        table = self.query_one("#table", DataTable)
        if table.row_count == 0:
            return None
        try:
            row_key, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
        except CellDoesNotExist:
            return None
        return row_key.value

    @property
    def selected_item_id(self) -> str | None:
        return self._selected_id

    @on(DataTable.RowHighlighted)
    def _on_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        self._selected_id = event.row_key.value
        self._update_detail()

    # ------------------------------------------------------------------ 요약·헤더·필터 표시
    def _set_connection(self, text: str) -> None:
        self.connection = text
        self._update_header()

    def _is_simulation(self) -> bool:
        target = self.snapshot.get("target") or {}
        return str(target.get("device") or "") == "demo" or "시뮬레이션" in str(self.snapshot.get("backend") or "")

    def _device_label(self, short: bool = False) -> str:
        """헤더의 기기 상태: 기기 연결됨 / 기기 미연결 (사유) / 시뮬레이션. 스냅샷에 device 가 없으면 ''."""
        d = self.device
        if not isinstance(d, dict):
            return ""
        if d.get("connected", True):   # 미연결이 시뮬레이션 표시보다 우선 (연결 해제 사실을 숨기지 않도록)
            return DEVICE_KO["demo"] if self._is_simulation() else DEVICE_KO["connected"]
        detail = _clip(d.get("detail") or "", DEVICE_DETAIL_LIMIT)
        return DEVICE_KO["disconnected"] if short or not detail else f"{DEVICE_KO['disconnected']} ({detail})"

    @property
    def device_label(self) -> str:
        return self._device_label()

    def _update_header(self, width: int | None = None) -> None:
        """헤더 부제. 폭이 부족하면 프로젝트명 → 백엔드 → 대상 순으로 생략하고, 그래도 넘치면 기기 미연결 사유를 줄여
        연결 상태·기기 상태와 대시보드 주소를 남긴다."""
        target = self.snapshot.get("target") or {}
        project = str(self.snapshot.get("project") or "프로젝트 미수신")
        target_text = f"{target.get('platform') or '-'} {target.get('package') or '-'}"
        backend = f"백엔드 {self.snapshot.get('backend') or '-'}"
        device_full, device_short = self._device_label(), self._device_label(short=True)
        parts = [project, target_text, backend, self.connection]
        if device_full:
            parts.append(device_full)
        if self.dashboard_label:
            parts.append(self.dashboard_label)
        budget = (width or self.size.width) - HEADER_RESERVED - cell_len(f"{self.title} — ")
        for drop in (project, backend, target_text):
            if cell_len(" | ".join(parts)) <= budget:
                break
            parts.remove(drop)
        if device_full and device_full != device_short and cell_len(" | ".join(parts)) > budget:
            parts[parts.index(device_full)] = device_short
        self.sub_title = " | ".join(parts)

    def _summary_line_text(self) -> Text:
        """요약 패널이 접힌(좁은 화면) 상태에서 표 위에 표시하는 진행률·상태별 건수 한 줄.

        가용 폭(_summary_width)을 넘으면 줄바꿈으로 표를 밀어내지 않도록 단계적으로 줄인다: '(상 N)' 생략 → 구분자 축소 →
        0건 상태 생략 → 진행률 라벨 생략."""
        s = self.summary or {}
        counts = s.get("counts") or {}
        pct = int(round(float(s.get("progress") or 0.0) * 100))
        width = self._summary_width

        def build(level: int) -> Text:
            sep = " | " if level < 2 else " "
            t = Text(f"진행률 {pct}% ({int(s.get('done') or 0)}/{int(s.get('applicable') or 0)})" if level < 4
                     else f"{pct}% ({int(s.get('done') or 0)}/{int(s.get('applicable') or 0)})")
            for key in ("fail", "review", "pass", "pending", "na", "running", "error"):
                n = int(counts.get(key, 0))
                if n == 0 and (key in ("running", "error") or level >= 3):
                    continue
                t.append(sep)
                t.append(STATUS_KO[key], style=STATUS_STYLE[key])
                t.append(f" {n}")
                if key == "fail" and level < 1:
                    t.append(f" (상 {int(s.get('fail_high') or 0)})", style="red")
            return t

        for level in range(5):
            t = build(level)
            if width is None or cell_len(t.plain) <= width:
                return t
        return t

    def _update_summary(self) -> None:
        s = self.summary or {}
        counts = s.get("counts") or {}
        applicable = int(s.get("applicable") or 0)
        done = int(s.get("done") or 0)
        total_steps = max(applicable, 1)
        self.query_one("#progress", ProgressBar).update(total=total_steps, progress=min(done, total_steps))
        t = Text()
        t.append(f"전체 {s.get('total', 0)} / 적용 {applicable} / 완료 {done}\n")
        for key in ("fail", "review", "pass", "pending", "running", "na", "error"):
            n = int(counts.get(key, 0))
            t.append(_pad(STATUS_KO[key], 9), style=STATUS_STYLE[key])
            t.append(f"{n:>4}")
            if key == "fail":
                t.append(f" (상 {int(s.get('fail_high') or 0)})", style="red")
            t.append("\n")
        self.query_one("#counts", Static).update(t)
        g = Text()
        content_width = LEFT_PANE_WIDTH - 2  # padding 0 1
        for grp in s.get("groups") or []:
            c = grp.get("counts") or {}
            g.append(_clip_cells(grp.get("title") or grp.get("id"), content_width) + "\n", style="bold")
            g.append("  취약 ", style="red")
            g.append(f"{int(grp.get('fail') or 0)} ")
            g.append("확인필요 ", style="yellow")
            g.append(f"{int(grp.get('review') or 0)}\n")
            g.append("  양호 ", style="green")
            g.append(f"{int(c.get('pass') or 0)} ")
            g.append("미점검 ", style="dim")
            g.append(f"{int(c.get('pending') or 0) + int(c.get('running') or 0)} ")
            g.append(f"적용 {int(grp.get('applicable') or 0)}\n", style="dim")
        self.query_one("#groups", Static).update(g)
        self.query_one("#summary-line", Static).update(self._summary_line_text())

    def _environment_text(self) -> Text:
        """요약 패널의 점검 환경: device_info 요약(모델·버전·SDK·빌드 유형) 과 아티팩트(파일명·버전·sha256 앞자리).

        패널 폭(28셀)에 맞춰 구성 요소를 줄 단위로 채운다 (한 줄로 자르면 SDK·빌드 유형이 사라지므로)."""
        width = LEFT_PANE_WIDTH - 2
        t = Text()
        env = environment_line(self.environment)
        if not env:
            t.append("(미수신)", style="dim")
        else:
            t.append("\n".join(pack_cells(env.split(" · "), width, " · ")))
        art = artifact_parts(self.artifact)
        if art:
            t.append("\n")
            t.append("\n".join(pack_cells(art, width, " ")), style="dim")
        hooks = hooks_line(self.hooks)
        if hooks:
            state = str((self.hooks or {}).get("state") or "")
            t.append("\n")
            t.append("\n".join(pack_cells(hooks.split(" · "), width, " · ")),
                     style="red" if state == "error" else ("yellow" if state in ("detached", "waiting", "connecting") else ""))
        traffic = traffic_line(self.traffic)
        if traffic:
            t.append("\n")
            t.append("\n".join(pack_cells(traffic.split(" · "), width, " · ")))
            warning = traffic_warning(self.traffic)
            if warning:
                # '캡처 세션 없음 → xraygun flows session start': 명령 부분은 한 덩어리로 두고 화살표는 앞 줄 끝에 남긴다
                head, arrow, tail = warning.partition(" → ")
                parts = [f"{head} →", tail] if arrow else warning.split(" ")
                t.append("\n")
                t.append("\n".join(pack_cells(parts, width, " ")), style="yellow")
        return t

    def _update_environment(self) -> None:
        try:
            self.query_one("#environment", Static).update(self._environment_text())
        except NoMatches:  # 위젯 구성 전 또는 종료 중
            return

    def _scope_label(self) -> str:
        if not self.scope_filter:
            return "전체"
        kind, _, value = self.scope_filter.partition(":")
        if kind == "group":
            for grp in (self.snapshot.get("checklist") or {}).get("groups") or []:
                if grp.get("id") == value:
                    return f"그룹 {grp.get('title') or value}"
            return f"그룹 {value}"
        return f"플랫폼 {value}"

    def _update_filter_label(self) -> None:
        status_label = "전체" if self.status_filter == "all" else STATUS_KO.get(self.status_filter, self.status_filter)
        text = (f"상태: {status_label} | 범위: {self._scope_label()} | 검색: {self.search_text or '-'} | "
                f"표시 {len(self._row_keys)}/{len(self.items)}")
        self.filter_label = text
        self.query_one("#filters", Static).update(Text(text))

    # ------------------------------------------------------------------ 상세
    def _next_run_remaining(self, item: dict[str, Any]) -> int | None:
        nr = item.get("next_run")
        if nr is None:
            return None
        elapsed = time.monotonic() - self.received_at.get(str(item.get("id")), time.monotonic())
        return max(0, int(round(float(nr) - elapsed)))

    def _append_standard(self, t: Text, sid: str, label: str | None = None) -> None:
        info = self.standards.get(sid) or {}
        title = str(info.get("title") or "")
        t.append("  ")
        if label:
            t.append(f"{label} ", style="dim")
        t.append(sid, style="bold")
        if title and title != sid:
            t.append(f": {title}")
        elif info.get("url"):
            t.append(f"  {info['url']}", style="dim")
        else:
            t.append("  (표준 인덱스에 없는 ID)", style="dim")
        t.append("\n")

    def _render_detail(self, item: dict[str, Any]) -> Text:
        state = item.get("state") or {}
        status = str(state.get("status") or "pending")
        running = bool(item.get("running"))
        queued = bool(item.get("queued")) and not running
        device_wait = bool(item.get("device_wait")) and not running and not queued
        t = Text()
        t.append(f"[{item.get('id', '')}] ", style="bold")
        t.append(str(item.get("title") or ""), style="bold")
        t.append("\n")
        sev = str(item.get("severity") or "")
        method = str(item.get("method") or "")
        t.append(f"분류 {item.get('group_title') or item.get('group') or '-'} | 심각도 {SEVERITY_KO.get(sev, sev)} | "
                 f"방식 {METHOD_KO.get(method, method)} | 플랫폼 {', '.join(item.get('platform') or []) or '-'}\n")
        t.append("상태 ")
        t.append_text(status_text(status, running=running, queued=queued, device_wait=device_wait))
        if queued:
            t.append(f" (실행 슬롯 대기, 직전 판정 {STATUS_KO.get(status, status)})", style="dim")
        elif device_wait:
            t.append(f" (기기 미연결 대기 → 재연결 시 기기 플러그인 자동 실행, 직전 판정 {STATUS_KO.get(status, status)})",
                     style="dim")
        if state.get("locked"):
            t.append(" | 잠금: 수동 판정 고정 (자동 점검 결과 미반영)", style="yellow")
            if item.get("checks"):
                t.append(f" · r 재점검 거부, {UNLOCK_KEY_HINT}", style="dim")
        else:
            t.append(" | 잠금 없음 (자동 점검 결과 반영)", style="dim")
        t.append("\n")
        t.append(f"갱신 {state.get('updated_at') or '-'} ({state.get('updated_by') or '-'})", style="dim")
        if state.get("evaluated_at"):
            t.append(f" | 최근 실행 {state.get('evaluated_at')}", style="dim")      # 자동 점검 마지막 실행 (결과가 같아도 갱신, D14)
        t.append("\n")

        t.append("\n표준 매핑\n", style="bold underline")
        if item.get("masvs"):
            self._append_standard(t, str(item["masvs"]), "MASVS")
        for sid in item.get("maswe") or []:
            self._append_standard(t, str(sid), "MASWE")
        for sid in item.get("mastg") or []:
            self._append_standard(t, str(sid), "MASTG")
        for sid in item.get("mtop10") or []:
            self._append_standard(t, str(sid), "Top10")
        covers = [tag[len("covers:"):] for tag in item.get("tags") or [] if str(tag).startswith("covers:")]
        if covers:
            t.append(f"  상세 점검 코드 {', '.join(covers)}\n", style="dim")

        # 입력 경로: 증적의 상대 경로 기준이 되는 정적 분석 입력 (xraygun.yaml target)
        target = self.snapshot.get("target") or {}
        inputs = [(k, str(target.get(k))) for k in INPUT_KEYS if isinstance(target.get(k), str) and target.get(k).strip()]
        t.append("\n입력 경로\n", style="bold underline")
        if not inputs:
            t.append("  (없음: 정적 점검 미수행 → target 의 source_dir/manifest/apk/ipa/app_dir 확인)\n", style="dim")
        for key, value in inputs:
            t.append(f"  {key}: ", style="dim")
            t.append(f"{value}\n")

        t.append("\n설명\n", style="bold underline")
        t.append((str(item.get("description") or "").strip() or "(설명 없음)") + "\n")

        t.append("\n점검 절차\n", style="bold underline")
        t.append((str(item.get("howto") or "").strip() or "(수동 절차 미기재)") + "\n")

        specs = item.get("checks") or []
        results = state.get("results") or {}
        t.append(f"\n자동 점검 ({len(specs)})\n", style="bold underline")
        if not specs:
            t.append("  자동 점검 없음 (수동 판정 항목)\n", style="dim")
        for spec in specs:
            name = str(spec.get("name") or "")
            interval = spec.get("interval")
            t.append(f"  {name}", style="bold")
            t.append(f" ({interval}초 주기)" if interval else " (1회)", style="dim")
            res = results.get(name) or {}
            if res:
                rs = str(res.get("status") or "")
                t.append(f" [{RESULT_KO.get(rs, rs)}]", style=STATUS_STYLE.get(rs, ""))
                t.append(f" {_clip(res.get('summary'), 240)} ({_hms(res.get('ts'))})")
            else:
                t.append(" 결과 없음", style="dim")
            t.append("\n")
            if res:
                # 플러그인별 증적 줄 수와 구조화 data 의 압축 표기 (목록은 앞 DATA_LIST_LIMIT 개, files 는 건수)
                evidence_lines = res.get("evidence") if isinstance(res.get("evidence"), list) else []
                data_text = compact_data(res.get("data"))
                t.append(f"    증적 {len(evidence_lines)}줄", style="dim")
                if data_text:
                    t.append(f" | data: {_clip_cells(data_text, DATA_LINE_LIMIT)}", style="dim")
                t.append("\n")
        if specs:
            if running:
                t.append("  실행 상태: 점검중\n", style="cyan")
            elif queued:
                t.append("  실행 상태: 대기 (실행 슬롯 대기)\n", style="cyan")
            elif device_wait:
                t.append("  실행 상태: 기기 미연결 대기 (재연결 시 실행)\n", style="yellow")
            elif state.get("locked"):
                # 스케줄러는 수동 판정 고정 항목을 건너뛰므로 예약 시각(next_run)이 남아 있어도 카운트다운을 표시하지 않는다
                # (대시보드의 '수동 판정 고정 (주기 점검 보류)' 와 동일 해석)
                t.append("  주기 점검 보류 (수동 판정 고정)\n", style="yellow")
            else:
                remaining = self._next_run_remaining(item)
                t.append(f"  다음 자동 실행: {remaining}초 후\n" if remaining is not None else "  다음 자동 실행: 예약 없음\n",
                         style="dim")

        evidence = state.get("evidence") or []
        t.append(f"\n증적 ({len(evidence)})\n", style="bold underline")
        if not evidence:
            t.append("  (없음)\n", style="dim")
        for line in evidence[:EVIDENCE_LIMIT]:
            t.append(f"  {line}\n")
        if len(evidence) > EVIDENCE_LIMIT:
            t.append(f"  … 외 {len(evidence) - EVIDENCE_LIMIT}건\n", style="dim")

        # 증적 파일: 플러그인이 evidence_dir 에 남긴 파일 (대시보드 /evidence/<경로> 또는 evidence_dir 에서 열람)
        files = item_files(item)
        if files or specs:
            t.append(f"\n증적 파일 ({len(files)})\n", style="bold underline")
            if not files:
                t.append("  (없음)\n", style="dim")
            for f in files[:FILES_LIMIT]:
                t.append(f"  {f.get('path')}")
                t.append(f" ({f.get('check') or '-'})\n", style="dim")
            if len(files) > FILES_LIMIT:
                t.append(f"  … 외 {len(files) - FILES_LIMIT}건\n", style="dim")

        # 후킹 관찰·트래픽·수동 지정 증적: 서비스가 켜져 있거나 항목에 hook.*/flow.* 스펙·지정 증적이 있을 때만 표시
        spec_names = [str(spec.get("name") or "") for spec in specs if isinstance(spec, dict)]
        pins = pinned_evidence_lines(state)
        if self.hooks is not None or any(n.startswith("hook.") for n in spec_names):
            observed = hook_observation_lines(item, self._hook_events, self.hooks)
            t.append(f"\n후킹 관찰 ({len(observed)})\n", style="bold underline")
            if not observed:
                t.append(f"  (없음: {hook_empty_text(self.hooks)})\n", style="dim")
            for line in observed:
                t.append(f"  {line}\n")
        if self.traffic is not None or any(n.startswith("flow.") for n in spec_names):
            flows = flow_observation_lines(item)
            t.append(f"\n트래픽 ({len(flows)})\n", style="bold underline")
            if not flows:
                t.append("  (없음: flow.* 결과 없음 → 캡처 세션에서 앱 기능 수행 후 확인)\n" if self.traffic is not None
                         else "  (없음: 트래픽 분석 비활성 (traffic.enabled: false))\n", style="dim")
            for line in flows:
                t.append(f"  {line}\n")
        if pins or self.hooks is not None or self.traffic is not None:
            t.append(f"\n수동 지정 증적 ({len(pins)})\n", style="bold underline")
            if not pins:
                t.append("  (없음: xraygun flows pin / hooks pin 또는 대시보드의 증적 지정)\n", style="dim")
            for line in pins:
                t.append(f"  {line}\n")

        t.append("\n비고\n", style="bold underline")
        t.append((str(state.get("note") or "") or "(없음)") + "\n")
        auto_summary = str(state.get("auto_summary") or "")
        if state.get("note_manual") and auto_summary and auto_summary != str(state.get("note") or ""):
            t.append(f"  자동 요약: {auto_summary}\n", style="dim")   # 점검자 비고가 자동 집계 요약을 가리므로 병기

        history = state.get("history") or []
        t.append(f"\n이력 ({len(history)})\n", style="bold underline")
        if not history:
            t.append("  (없음)\n", style="dim")
        for h in list(reversed(history))[:HISTORY_LIMIT]:
            hs = str(h.get("status") or "")
            t.append(f"  {h.get('ts') or '-'} ", style="dim")
            kind = h.get("kind")
            if kind:   # 구 형식 이력(kind 없음)은 표기 생략
                t.append(f"[{HISTORY_KIND_KO.get(str(kind), str(kind))}] ", style="dim")
            t.append(STATUS_KO.get(hs, hs), style=STATUS_STYLE.get(hs, ""))
            t.append(f" ({h.get('by') or '-'})")
            if h.get("note"):
                t.append(f" {_clip(h.get('note'), 80)}", style="dim")
            t.append("\n")
        return t

    def _update_detail(self) -> None:
        item = self.items.get(self._selected_id or "")
        if item is None:
            text = Text("항목을 선택하면 상세 정보가 표시됨", style="dim")
        else:
            text = safe_text(self._render_detail(item))
        self.detail_text = text
        self.query_one("#detail", Static).update(text)

    def _tick(self) -> None:
        """1초 주기: 선택 항목의 다음 실행 카운트다운 갱신 (수동 판정 고정 항목은 카운트다운을 표시하지 않음)."""
        item = self.items.get(self._selected_id or "")
        if not item:
            return
        locked = bool((item.get("state") or {}).get("locked"))
        if item.get("running") or (item.get("next_run") is not None and not locked):
            try:
                self._update_detail()
            except NoMatches:  # 종료 중 위젯이 제거된 경우
                return

    @property
    def detail_plain(self) -> str:
        return self.detail_text.plain

    # ------------------------------------------------------------------ 로그
    def _write_log(self, entry: dict[str, Any]) -> None:
        level = str(entry.get("level") or "info")
        style = LEVEL_STYLE.get(level, "")
        line = Text()
        line.append(_hms(entry.get("ts")), style="dim")
        line.append(" ")
        line.append(_pad(LEVEL_KO.get(level, level), 5), style=style or "dim")
        msg = str(entry.get("msg") or "")
        item_id = str(entry.get("item") or "")
        if item_id and not msg.startswith(item_id):
            line.append(f"{item_id} ", style="bold")
        line.append(msg, style=style if level in ("fail", "error") else "")
        self._pane_write("log", line)

    def _local_log(self, msg: str, level: str = "info") -> None:
        entry = {"ts": now_iso(), "level": level, "msg": msg, "item": None}
        self._local_notices.append(entry)
        self._write_log(entry)

    @property
    def local_notices(self) -> list[dict[str, Any]]:
        """대시보드 자체 기록 (최근 LOCAL_NOTICE_LIMIT 건, 오래된 순)."""
        return list(self._local_notices)

    def _notice(self, msg: str, level: str = "info") -> None:
        self._local_log(msg, level)
        try:
            self.notify(msg, severity=NOTIFY_SEVERITY.get(level, "information"))
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------ 동작
    async def action_verdict(self, status: str) -> None:
        iid = self._current_item_id()
        if not iid:
            self._notice("판정할 항목이 선택되지 않음", "warn")
            return
        try:
            payload = await self.client.set_status(iid, status, None, by="tui")
        except Exception as e:  # noqa: BLE001
            self._notice(f"{iid} 판정 실패: {e}", "error")
            return
        if isinstance(payload, dict) and payload.get("id"):
            self._apply_item(payload, None)

    def _rerun_target(self) -> str | None:
        """재점검 대상 항목 ID. 선택 항목이 없거나 자동 점검이 없는 수동 항목이면 안내 후 None."""
        iid = self._current_item_id()
        if not iid:
            self._notice("재점검할 항목이 선택되지 않음", "warn")
            return None
        if not (self.items.get(iid) or {}).get("checks"):
            self._notice(f"{iid}: 자동 점검이 없는 수동 항목 → 재점검 대상 아님", "warn")
            return None
        return iid

    def _is_locked(self, iid: str) -> bool:
        return bool(((self.items.get(iid) or {}).get("state") or {}).get("locked"))

    async def action_run_item(self) -> None:
        """r: 재점검. 수동 판정 고정 항목은 요청하지 않고 R 안내만 한다 (서버도 unlock 없는 요청은 409 로 거부)."""
        iid = self._rerun_target()
        if not iid:
            return
        if self._is_locked(iid):
            self._notice(f"{iid}: 수동 판정 고정 항목 → {UNLOCK_KEY_HINT}", "warn")
            return
        try:
            await self.client.run_item(iid)
        except Exception as e:  # noqa: BLE001
            self._notice(f"{iid} 재점검 요청 실패: {e}", "error")
            return
        self._notice(f"{iid} 재점검 요청", "info")

    async def action_run_item_unlock(self) -> None:
        """R(Shift+r): 잠금 해제 재점검. 고정 항목의 수동 판정을 자동 점검 결과로 교체한다 (잠금 없는 항목은 일반 재점검)."""
        iid = self._rerun_target()
        if not iid:
            return
        locked = self._is_locked(iid)
        try:
            await self.client.run_item(iid, unlock=True)
        except Exception as e:  # noqa: BLE001
            self._notice(f"{iid} 잠금 해제 재점검 요청 실패: {e}", "error")
            return
        self._notice(f"{iid} 잠금 해제 후 재점검 요청 (수동 판정 → 자동 결과로 교체, 자동 결과 없으면 수동 판정 유지)" if locked
                     else f"{iid} 재점검 요청 (잠금 없음)", "info")

    async def action_run_all(self) -> None:
        try:
            await self.client.run_all()
        except Exception as e:  # noqa: BLE001
            self._notice(f"전체 자동 점검 요청 실패: {e}", "error")
            return
        self._notice("전체 자동 점검 요청 (잠금 항목 제외)", "info")

    def _status_count(self, status: str) -> int:
        counts = (self.summary or {}).get("counts")
        if counts and status in counts:
            return int(counts.get(status) or 0)
        return sum(1 for it in self.items.values() if (it.get("state") or {}).get("status") == status)

    def action_cycle_status_filter(self) -> None:
        cycle = STATUS_FILTER_CYCLE
        idx = cycle.index(self.status_filter) if self.status_filter in cycle else 0
        for step in range(1, len(cycle) + 1):
            candidate = cycle[(idx + step) % len(cycle)]
            if candidate == "all" or self._status_count(candidate) > 0:
                self.status_filter = candidate
                break
        self._rebuild_table()
        self._notice(f"상태 필터: {'전체' if self.status_filter == 'all' else STATUS_KO[self.status_filter]}", "info")

    def _scope_options(self) -> list[str | None]:
        groups = (self.snapshot.get("checklist") or {}).get("groups") or []
        options: list[str | None] = [None]
        options += [f"group:{g['id']}" for g in groups if g.get("id")]
        options += [f"platform:{p}" for p in PLATFORMS]
        return options

    def action_cycle_scope_filter(self) -> None:
        options = self._scope_options()
        idx = options.index(self.scope_filter) if self.scope_filter in options else 0
        self.scope_filter = options[(idx + 1) % len(options)]
        self._rebuild_table()
        self._notice(f"범위 필터: {self._scope_label()}", "info")

    def action_focus_search(self) -> None:
        self.query_one("#search", Input).focus()

    def action_focus_table(self) -> None:
        note = self.query_one("#note", Input)
        if note.display:
            note.display = False
            self._note_target = None
        self.query_one("#table", DataTable).focus()

    async def action_edit_note(self) -> None:
        iid = self._current_item_id()
        if not iid:
            self._notice("비고를 입력할 항목이 선택되지 않음", "warn")
            return
        note = self.query_one("#note", Input)
        self._note_target = iid
        note.value = str(((self.items.get(iid) or {}).get("state") or {}).get("note") or "")
        note.placeholder = f"{iid} 비고 입력 후 Enter (Esc 취소)"
        note.display = True
        note.focus()

    def action_toggle_detail(self) -> None:
        panel = self.query_one("#right", VerticalScroll)
        panel.display = not panel.display

    def action_toggle_log(self) -> None:
        log = self.query_one("#log", RichLog)
        log.display = not log.display

    @on(Input.Changed, "#search")
    def _on_search_changed(self, event: Input.Changed) -> None:
        value = event.value.strip()
        if value == self.search_text:
            return
        self.search_text = value
        self._rebuild_table()

    @on(Input.Submitted, "#search")
    def _on_search_submitted(self, event: Input.Submitted) -> None:
        self.query_one("#table", DataTable).focus()

    @on(Input.Submitted, "#note")
    async def _on_note_submitted(self, event: Input.Submitted) -> None:
        iid = self._note_target
        value = event.value.strip()
        note = self.query_one("#note", Input)
        note.display = False
        self._note_target = None
        self.query_one("#table", DataTable).focus()
        if not iid:
            return
        try:
            payload = await self.client.set_status(iid, None, value, by="tui")
        except Exception as e:  # noqa: BLE001
            self._notice(f"{iid} 비고 저장 실패: {e}", "error")
            return
        if isinstance(payload, dict) and payload.get("id"):
            self._apply_item(payload, None)
        self._notice(f"{iid} 비고 저장", "info")


def run_tui(client: Any, **kwargs: Any) -> Any:
    """TUI 앱을 생성해 실행 (CLI 진입점용). kwargs: engine, server, dashboard_url."""
    app = XraygunApp(client, **kwargs)
    return app.run()
