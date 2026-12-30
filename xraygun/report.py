"""진단 결과 보고서 생성 (Markdown / JSON).

- `render_markdown(snapshot, sections=None)`: 보고서를 받는 사람이 앞에서부터 읽는 문서. 요약과 먼저 고칠 취약점, 취약점마다 설명·근거 표·고치는 방법,
  사람이 확인할 항목이 먼저 나오고, 전체 결과표·점검 환경·후킹·트래픽·덤프·판정 기록·증적 원문은 뒤에 붙는다. sections 로 넣을 절을 고른다 (SECTIONS)
- `render_json(snapshot)`: 기계 처리용 JSON 보고서. 항목별 상태, 근거 표 전체(findings), 설명(explain), 증적 전체, 이력, 수동 지정 증적(pinned),
  표준 매핑(제목·URL 포함), 직접 확인한 저장소(manual), 점검 환경·아티팩트·기기 상태, 후킹 서비스 상태(hooks), 트래픽 요약(traffic)을 담는다

근거 표의 행은 findings, 취약점 설명은 knowledge 에서 가져온다 (웹·터미널과 같은 내용). 여기서는 판정하지 않는다.
앱이 만든 값은 원문 그대로 싣고, 값에 든 Markdown 기호가 문서 구조를 바꾸지 않게 _text(글)·_code(값)·_md_cell(표) 로만 적는다.

후킹·트래픽 절의 입력은 엔진 스냅샷의 `hooks`(HookService.status()) 와 `traffic`(FlowService.status() = stats + enabled/description …)
이다. status() 에는 세션 목록·호스트 인벤토리가 없으므로(건수만 있음) 보고서는 `traffic["session_list"]`(CaptureSession 사전 목록),
`traffic["host_rows"]`(GET /api/flows/hosts 행), `traffic["import_list"]`(가져오기 기록) 가 함께 실려 오면 그 표를 그리고,
없으면 활성 세션 한 행과 stats 의 호스트 목록(복호화 1차 도메인·핸드셰이크 실패 호스트)으로 축약 표시한다.
직접 확인한 저장소(`manual`)와 덤프 목록(`dump_list`)도 스냅샷에 없어 enrich_snapshot 이 붙이며, 없으면 그 절을 뺀다.
항목은 결과와 수동 점검표로 나뉜다(findings.lane). 요약과 취약·확인필요·양호 절은 결과만, `수동 점검표` 절은 점검표만 싣고 두 수의 합이 전체 항목 수이다.
찾아보았으나 나온 것이 없는 점검의 결과(quiet)는 근거로 싣지 않고 건수만 적는다 (JSON 의 results 에는 그대로 있다).
REPORT_FORMAT_VERSION 4 (항목별 findings·finding_count·explain·headline·suspect·lane·order, results 행의 quiet, summary 의 results·manual_list, 최상위 manual·dumps 추가;
이전 버전 판독기는 없는 키를 무시한다).
"""
from __future__ import annotations

import json
import re
import sys
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from typing import Any, NamedTuple

from . import findings, knowledge
from .dump.store import DUMP_DIR
from .models import CONTROL_CHARS_RX, METHOD_KO, RAW_VALUES_WARNING, RESULT_SKIP, SEVERITY_KO, STATUS_KO, escape_controls, single_line
from .standards import lookup

try:  # 후킹·트래픽 라벨 사전 (고정 값). 패키지를 불러올 수 없는 환경에서도 리포트는 동작해야 하므로 사본으로 대체한다.
    from .flows.model import (ATTRIBUTION_KO, CA_TRUST_KO, ENDED_REASON_KO, HOST_CLASS_KO, IMPORT_KIND_KO, KIND_KO, TRANSPORT_KO,
                              parse_iso)
except ImportError:  # pragma: no cover - 패키지 손상 시
    def parse_iso(text: str | None) -> float | None:
        try:
            dt = datetime.fromisoformat(str(text).strip().replace("Z", "+00:00"))
            return (dt if dt.tzinfo else dt.astimezone()).timestamp()
        except (TypeError, ValueError, OverflowError, OSError):
            return None
    KIND_KO = {"http": "HTTP", "websocket": "WebSocket", "tls_failed": "TLS 실패", "tls_ok": "TLS 협상", "tcp": "TCP"}
    HOST_CLASS_KO = {"first_party": "1차", "app_static": "1차(정적)", "third_party_sdk": "제3자 SDK", "os_noise": "OS", "tracker": "추적",
                     "ip_literal": "IP 리터럴", "unknown": "미분류"}
    ATTRIBUTION_KO = {"exact": "확정", "strong": "높음", "probable": "중간", "weak": "낮음", "excluded": "제외"}
    CA_TRUST_KO = {"system": "시스템 저장소", "user": "사용자 저장소", "none": "미설치", "unknown": "미확인"}
    IMPORT_KIND_KO = {"har": "HAR 1.2", "burp_xml": "Burp 저장 항목 XML", "burp_log": "Burp 로그(실험)", "caido_json": "Caido JSON",
                      "caido_csv": "Caido CSV", "mitm": "mitmproxy 플로우 파일", "live": "실시간"}
    ENDED_REASON_KO = {"operator": "점검자 종료", "server-stop": "서버 종료", "replaced": "교체"}
    TRANSPORT_KO = {"usb": "USB(adb reverse)", "wifi": "Wi-Fi 프록시", "wireguard": "WireGuard 터널", "manual": "수동"}
try:
    from .hooks.scripts import ORIGIN_KO, SCRIPT_MODE_KO
    from .hooks.service import DETACH_REASON_KO, SCRIPT_STATE_KO, STATE_KO as HOOK_STATE_KO
except ImportError:  # pragma: no cover - 패키지 손상 시
    SCRIPT_MODE_KO = {"observe": "관측", "probe": "프로브", "technique": "우회", "custom": "사용자"}
    ORIGIN_KO = {"builtin": "내장", "project": "프로젝트"}
    SCRIPT_STATE_KO = {"pending": "대기", "loading": "로드 중", "loaded": "로드됨", "unloaded": "해제", "error": "오류", "destroyed": "소멸",
                       "disabled": "비활성"}
    HOOK_STATE_KO = {"idle": "미부착", "connecting": "연결 중", "waiting": "앱 대기", "spawned": "기동 후 부착 중", "attached": "부착됨",
                     "detached": "분리됨", "error": "오류"}
    DETACH_REASON_KO = {"application-requested": "요청에 의한 종료", "process-replaced": "프로세스 교체", "process-terminated": "프로세스 종료",
                        "connection-terminated": "연결 종료", "device-lost": "기기 연결 끊김"}

REPORT_FORMAT = "xraygun-report"


def transport_label(transport: Any, platform: Any = None) -> str:
    """전송 경로 라벨 (TRANSPORT_KO). iOS 의 USB 전송은 adb reverse 가 아니라 iproxy·ssh -R 경유이므로 플랫폼별로 표기한다."""
    key = str(transport or "-")
    if key == "usb" and str(platform or "").lower() == "ios":
        return "USB(iproxy/ssh -R)"
    return TRANSPORT_KO.get(key, key)


# 후킹 탭과 보고서 '후킹 관찰' 의 빈 목록 문구: 상태별 다음 단계 (대시보드 web/js/tabs/hooks.js 의 HOOK_EMPTY_KO 와 같은 사전, tests 가 대조)
HOOK_EMPTY_KO: dict[str, str] = {
    "disabled": "후킹 서비스 비활성 (hooks.enabled: false)",
    "idle": "후킹 이벤트 없음 → 부착 전 (연결 버튼 또는 xraygun hooks attach)",
    "waiting": "후킹 이벤트 없음 → 앱 실행 대기 (기기에서 대상 앱 실행)",
    "connecting": "후킹 이벤트 없음 → 스크립트 적용 중 (잠시 후 확인)",
    "spawned": "후킹 이벤트 없음 → 기동 후 부착 중 (잠시 후 확인)",
    "attached": "후킹 이벤트 없음 → 앱 기능 수행 후 확인",
    "detached": "후킹 이벤트 없음 → 분리됨 ({reason}), 부착 재시도",
    "error": "후킹 이벤트 없음 → 오류 ({reason}), 조치 후 부착 재시도",
}
HOOK_EMPTY_REASON_LIMIT = 100


def hook_empty_text(hooks: Any) -> str:
    """후킹 이벤트가 없을 때 보여 줄 문구. 부착 전·앱 대기·분리·오류 상태에서는 '앱 기능 수행' 이 아니라 그 상태를 푸는 다음 단계를 적는다."""
    if not isinstance(hooks, dict) or not hooks:
        return HOOK_EMPTY_KO["disabled"]
    state = str(hooks.get("state") or "idle")
    template = HOOK_EMPTY_KO.get(state) or HOOK_EMPTY_KO["attached"]
    if state not in ("detached", "error"):
        return template
    if state == "detached":
        detached = hooks.get("detached") if isinstance(hooks.get("detached"), dict) else {}
        reason = (detached.get("reason_ko") or DETACH_REASON_KO.get(str(detached.get("reason")), detached.get("reason"))
                  or hooks.get("detail") or "사유 미상")
    else:
        reason = hooks.get("diagnostic") or hooks.get("detail") or "원인 미상"
    reason = single_line(escape_controls(str(reason)))
    if len(reason) > HOOK_EMPTY_REASON_LIMIT:
        reason = reason[:HOOK_EMPTY_REASON_LIMIT - 1] + "…"
    return template.format(reason=reason)
REPORT_FORMAT_VERSION = 4
MASK_MODE_KO: dict[str, str] = {"off": "원문", "partial": "일부 마스킹(partial)", "full": "마스킹(full)"}       # traffic.mask_mode
PIN_KIND_KO = {"flow": "플로우", "hook": "후킹"}       # ItemState.pinned 의 kind 표기
PINNING_TRUST_COLUMNS = ("none", "user", "system")   # 피닝 평가 줄의 열 순서 (NETWORK-04 / 05 / 06)
PINNING_ITEM_FOR_TRUST = {"none": "NETWORK-04", "user": "NETWORK-05", "system": "NETWORK-06"}
RESULT_KO: dict[str, str] = {"pass": "양호", "fail": "취약", "review": "확인필요", "error": "오류", "skip": "미수행"}   # 점검 행의 상태 (TUI 공용)
STALE_ID_LIMIT = 20                # 요약의 이전 결과 안내에 적는 항목 ID 상한
HOST_ROW_LIMIT = 30                 # 트래픽 요약의 호스트 표 상한 (1차 도메인 우선)
TRAFFIC_LIST_KEYS = ("session_list", "host_rows", "import_list")   # status() 에 덧붙일 수 있는 목록 키 (서버·CLI 가 채움)
EVIDENCE_LINE_LIMIT = 120          # Markdown 증적 상한(줄). 초과분은 "(외 N줄, JSON 보고서 참조)" 로 표시
FAIL_ROW_LIMIT = 30                # 취약점 하나의 근거 표에 싣는 행 (나머지는 건수와 볼 곳을 적는다)
REVIEW_ROW_LIMIT = 10              # 더 확인할 값과 동작 표에 싣는 행
VALUE_LIMIT = 300                  # 근거 표의 값 하나의 글자 수
VALUE_LEAD = 40                    # 긴 값을 노출된 부분부터 실을 때 앞에 남기는 글자 수
TOP_VALUE_LIMIT = 40               # 먼저 고칠 취약점 표에 보이는 값의 글자 수
PROSE_LIMIT = 4000                 # 설명·의견을 적는 표 칸의 글자 수
# 제어 문자·양방향 서식 문자 규칙(CONTROL_CHARS_RX, escape_controls)은 models 에 있고 여기서 다시 내보낸다 (cli·tui 가 report 에서 가져온다)
BACKTICK_RUN_RX = re.compile("`+")
HISTORY_LINE_LIMIT = 10            # Markdown 항목 절에 싣는 판정 확정·비고 이력 건수
HISTORY_KIND_KO = {"auto": "자동 판정", "manual": "수동 판정", "confirm": "판정 확정", "note": "비고"}
REPORT_HISTORY_KINDS = ("confirm", "note")   # 항목 절에 싣는 이력 종류 (판정 변경은 '판정:' 행으로 표시)
PLATFORM_KO = {"android": "Android", "ios": "iOS"}
CWE_URL = "https://cwe.mitre.org/data/definitions/{}.html"

# 보고서의 절: id → 이름. render_markdown(snap, sections) 와 GET /api/report.md, xraygun report 가 같은 id 를 쓴다. 실리는 순서도 이 순서이다
SECTIONS: dict[str, str] = {
    "summary": "취약점 요약",
    "fail": "취약점 설명과 근거",
    "review": "사람이 확인할 항목",
    "checklist": "수동 점검표",
    "pass": "양호·해당없음 항목",
    "manual": "직접 확인한 저장소",
    "items": "전체 항목 결과표",
    "environment": "점검 환경과 앱 파일",
    "hooks": "후킹 관찰",
    "traffic": "통신 기록 요약",
    "dumps": "덤프 목록",
    "history": "판정 기록",
    "evidence": "증적 원문",
}

# (CheckItem 필드, 표 머리글)
STANDARD_COLUMNS: tuple[tuple[str, str], ...] = (
    ("masvs", "MASVS"), ("maswe", "MASWE"), ("mastg", "MASTG"), ("mtop10", "Top10"),
)


def standard_ids(item: dict[str, Any], key: str) -> list[str]:
    """항목 페이로드에서 표준 ID 목록을 꺼낸다 (masvs 는 단일 문자열, 나머지는 목록)."""
    v = item.get(key) or []
    if isinstance(v, str):
        v = [v] if v else []
    return [str(x) for x in v if str(x).strip()]


def standards_cells(item: dict[str, Any]) -> dict[str, str]:
    """표 셀용 표준 매핑 문자열 {머리글: 'ID, ID' | '-'}."""
    return {header: (", ".join(standard_ids(item, key)) or "-") for key, header in STANDARD_COLUMNS}


def _standard_info(ref: str, table: dict[str, Any] | None) -> dict[str, Any]:
    """스냅샷의 standards 맵(없으면 내장 인덱스)에서 제목·URL 을 찾는다."""
    info = (table or {}).get(ref)
    if not info:
        found = lookup(ref)
        info = {"title": found["title"], "url": found["url"]} if found else {"title": ref, "url": ""}
    return {"id": ref, "title": info.get("title") or ref, "url": info.get("url") or ""}


def item_standards(item: dict[str, Any], table: dict[str, Any] | None = None) -> dict[str, Any]:
    """항목의 표준 매핑을 제목·URL 과 함께 구조화한다."""
    masvs = standard_ids(item, "masvs")
    return {
        "masvs": _standard_info(masvs[0], table) if masvs else None,
        "maswe": [_standard_info(r, table) for r in standard_ids(item, "maswe")],
        "mastg": [_standard_info(r, table) for r in standard_ids(item, "mastg")],
        "mtop10": [_standard_info(r, table) for r in standard_ids(item, "mtop10")],
    }


# Markdown 기호 가운데 글을 서식으로 바꾸는 것만 골라 앞에 역슬래시를 붙인다. 낱말 안의 _ 와 뜻 없는 < 는 그대로 두어 원문도 읽기 쉽게 한다
MD_ESCAPE_RX = re.compile(r"\\(?=[!-/:-@\[-`{-\x7e]|$)|[`*\x7e]|(?<![^\W_])_|_(?![^\W_])|\](?=[(\[:])|<(?=\S)|&(?=#?\w{1,32};)")
MD_LINE_START_RX = re.compile(r"^(\d{1,9}(?=[.)])|(?=[#>+=:|-]))")
HANGUL_RX = re.compile("[가-힣]")


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else f"{text[:limit - 1]}…"


def _lines(text: Any) -> list[str]:
    """글의 줄 목록. 제어 문자를 먼저 표기로 바꿔, 눈에 보이지 않는 문자가 줄을 나누거나 사라지지 않게 한다."""
    return escape_controls("" if text is None else str(text).replace("\r\n", "\n")).strip().split("\n")


def _text(text: Any) -> str:
    """앱이나 점검자가 만든 글 → 한 줄의 Markdown. 화면에 보이는 글자는 원문과 같고, 제목·링크·HTML 로 바뀌지 않는다."""
    return MD_ESCAPE_RX.sub(lambda m: "\\" + m[0], " ".join(_lines(text)))


def _line(text: Any) -> str:
    """줄의 첫머리에 오는 글. 첫 기호도 막아 제목·목록·표로 바뀌지 않게 한다."""
    return MD_LINE_START_RX.sub(r"\g<1>\\", _text(text))


def _code(text: Any, cell: bool = False) -> str:
    """값 → 코드 표기. 값에 든 백틱 묶음과 길이가 다른 울타리를 써서 값이 표기를 닫지 못하게 하고, 표 안에서는 세로줄을 \\| 로 적는다."""
    value = single_line(text)
    if not value:
        return ""
    runs = {len(m[0]) for m in BACKTICK_RUN_RX.finditer(value)}
    fence = "`" * next(n for n in range(1, len(runs) + 2) if n not in runs)
    pad = " " if "`" in (value[0], value[-1]) or (value[0] == value[-1] == " " and value.strip()) else ""
    out = f"{fence}{pad}{value}{pad}{fence}"
    return out.replace("|", "\\|") if cell else out


def _md_cell(text: Any, limit: int = 200) -> str:
    return _text(_cut(str(text or ""), limit)).replace("|", "\\|")


def _quote(text: Any, indent: str = "") -> list[str]:
    """여러 줄 글 → 인용 블록. 줄바꿈은 원문대로 보이게 한다."""
    lines = [_line(line.strip()) for line in _lines(text)]
    return [f"{indent}> {line}{'  ' if i < len(lines) else ''}" if line else f"{indent}>" for i, line in enumerate(lines, 1)]


def _md_field(label: str, text: Any) -> list[str]:
    """목록 항목용 필드. 여러 줄 텍스트는 인용 블록으로 감싸 목록 구조를 깨뜨리지 않는다."""
    if len(_lines(text)) > 1:
        return [f"- {label}:"] + _quote(text, "  ")
    return [f"- {label}: {_text(text) or '-'}"]


def _severity(it: dict[str, Any]) -> str:
    return SEVERITY_KO.get(it.get("severity"), str(it.get("severity") or "-"))


def _item_heading(it: dict[str, Any], st: dict[str, Any]) -> str:
    return f"### [{STATUS_KO.get(st['status'], st['status'])}] {it['id']} {_text(it['title'])} (심각도 {_severity(it)})"


def evidence_line(text: Any) -> str:
    """증적 1건 → 코드 블록의 한 줄 (models.single_line: 줄바꿈은 \\n·\\r 표기, 제어 문자는 escape_controls). 앱이 만든 값이 블록을 닫고
    Markdown(가짜 제목·판정 문구)을 끼워 넣지 못하게 한다."""
    return single_line(text)


def code_block(lines: list[str], lang: str = "") -> list[str]:
    """코드 블록: 울타리는 내용의 가장 긴 백틱 연속보다 길게 (CommonMark 규칙: 짧은 백틱 줄은 블록을 닫지 못한다)."""
    longest = max((len(m.group(0)) for line in lines for m in BACKTICK_RUN_RX.finditer(line)), default=0)
    fence = "`" * max(3, longest + 1)
    return [fence + lang] + lines + [fence]


def _evidence_block(evidence: list[Any], limit: int = EVIDENCE_LINE_LIMIT) -> list[str]:
    """증적 코드 블록 (앞 limit 줄, 각 증적은 한 줄). 초과분은 건수와 함께 JSON 보고서 참조 표시를 남긴다."""
    shown = [evidence_line(e) for e in evidence[:limit]]
    lines = ["증적:", ""] + code_block(shown)
    rest = len(evidence) - len(shown)
    if rest > 0:
        lines.append(f"(외 {rest}줄, JSON 보고서 참조)")
    lines.append("")
    return lines


def _standard_md(x: dict[str, Any]) -> str:
    """표준 매핑 한 건: URL 이 있으면 Markdown 링크, 제목이 ID 와 다르면 괄호로 병기."""
    label = f"[{x['id']}]({x['url']})" if x.get("url") else str(x["id"])
    return f"{label} ({_text(x['title'])})" if x.get("title") and x["title"] != x["id"] else label


def _history_lines(st: dict[str, Any]) -> list[str]:
    """판정 확정(confirm)·비고(note) 이력 (최근 HISTORY_LINE_LIMIT 건). 판정 변경은 '판정:' 행이 담당한다."""
    entries = [h for h in (st.get("history") or []) if isinstance(h, dict) and h.get("kind") in REPORT_HISTORY_KINDS]
    if not entries:
        return []
    lines = ["- 이력:"]
    for h in entries[-HISTORY_LINE_LIMIT:]:
        kind = HISTORY_KIND_KO.get(str(h.get("kind")), str(h.get("kind")))
        lines.append(f"  - {h.get('ts', '')} {_text(h.get('by'))} {kind} "
                     f"[{STATUS_KO.get(str(h.get('status')), str(h.get('status')))}]: {_text(h.get('note')) or '-'}")
    return lines


def _device_line(device: dict[str, Any] | None) -> list[str]:
    if not isinstance(device, dict) or "connected" not in device:
        return []
    state = "연결됨" if device.get("connected") else "연결 해제"
    since = f", {device.get('since')} 부터" if device.get("since") else ""
    return [f"- 기기: {state} ({_text(device.get('detail')) or '-'}{since})"]


def environment_lines(env: dict[str, Any] | None) -> list[str]:
    """점검 환경 절 (엔진이 시작 시 device_info 플러그인으로 수집). 없으면 빈 목록."""
    if not isinstance(env, dict) or not env:
        return []
    lines = ["## 점검 환경", "",
             _text(f"- 수집: [{env.get('check') or '-'}] {env.get('summary') or '-'} ({env.get('ts') or '-'})"),
             f"- 백엔드: {_text(env.get('backend')) or '-'}"]
    ev = [evidence_line(e) for e in (env.get("evidence") or [])]
    if ev:
        lines += [""] + code_block(ev[:40])
    lines.append("")
    return lines


def artifact_lines(art: dict[str, Any] | None) -> list[str]:
    """아티팩트 절 (apk/ipa 경로·sha256·크기·버전·수정 시각·서명자). 없으면 빈 목록."""
    if not isinstance(art, dict) or not art:
        return []
    size = art.get("size")
    code = art.get("version_code")
    lines = ["## 아티팩트", "",
             f"- 파일: {_text(art.get('path')) or '-'} ({'존재' if art.get('exists') else '없음'}, 종류 {art.get('kind') or '-'})",
             f"- sha256: {art.get('sha256') or '-'}",
             f"- 크기: {f'{size:,} bytes' if isinstance(size, int) else '-'}",
             f"- 버전: {_text(art.get('version')) or '-'}" + (f" (versionCode {_text(code)})" if code not in (None, "") else "")
             + f" / 출처 {art.get('version_source') or '-'}",
             f"- 수정 시각: {art.get('mtime') or '-'} / 수집 시각: {art.get('collected_at') or '-'}"]
    if art.get("package") or art.get("bundle_id"):
        lines.append(f"- 패키지: {_text(art.get('package') or art.get('bundle_id'))}")
    signer = art.get("signer")
    if isinstance(signer, dict) and signer:
        parts = [f"{k}={signer[k]}" for k in ("sha256", "dn", "schemes") if signer.get(k)]
        lines.append(f"- 서명자: {_text(', '.join(str(x) for x in parts) or signer.get('error')) or '-'}")
    for key, label in (("min_sdk", "minSdk"), ("target_sdk", "targetSdk"), ("debuggable", "debuggable")):
        if art.get(key) is not None:
            lines.append(f"- {label}: {art.get(key)}")
    for n in art.get("notes") or []:
        lines.append(f"- 참고: {_text(n)}")
    lines.append("")
    return lines


# ---------------------------------------------------------------------------- 후킹 관찰 / 트래픽 요약 / 수동 지정 증적

def _n(value: Any, default: int = 0) -> int:
    """정수 변환 (bool·None·문자열 숫자 허용, 그 외는 default)."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple)) else []


def _parse_iso(text: Any) -> datetime | None:
    """ISO 8601 → 지역 시간대 datetime (해석 불가 None). 해석 규칙은 flows.model.parse_iso 하나로 통일한다 (PK-03: Python 3.10 의
    fromisoformat 이 못 읽는 7·9자리 소수 초, ±HHMM 시간대, 기본형 포함; 시간대 없는 값은 지역 시각)."""
    if text is None or isinstance(text, bool) or text == "":
        return None
    ts = parse_iso(str(text))
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(ts, timezone.utc).astimezone()
    except (OverflowError, OSError, ValueError):
        return None


def _session_started(session_id: str) -> datetime | None:
    """후킹 세션 id(hk-YYYYmmdd-HHMMSS-pid)에 적힌 시작 시각 (지역 시간). 형식이 다르면 None."""
    parts = str(session_id or "").split("-")
    if len(parts) < 3 or parts[0] != "hk":
        return None
    try:
        return datetime.strptime(f"{parts[1]}-{parts[2]}", "%Y%m%d-%H%M%S").astimezone()
    except ValueError:
        return None


def _age_hours(session_id: str, now_iso: Any) -> str:
    started = _session_started(session_id)
    now = _parse_iso(now_iso) or datetime.now().astimezone()
    if started is None:
        return "-"
    if now.tzinfo is None:
        now = now.astimezone()
    return f"{max(0.0, (now - started).total_seconds()) / 3600:.1f}"


def _bypass_interval_lines(hooks: dict[str, Any]) -> str:
    """우회(technique) 스크립트 적용 구간: 서비스가 bypass_intervals 를 주면 그대로, 아니면 bypass_active 와 적용 시각으로 구성."""
    intervals = [_dict(x) for x in _list(hooks.get("bypass_intervals")) if isinstance(x, dict)]
    parts: list[str] = []
    for iv in intervals:
        start = iv.get("from") or iv.get("start") or "-"
        end = iv.get("to") or iv.get("end") or "진행 중"
        parts.append(f"{iv.get('name') or '-'} {start} 부터 {end} 까지")
    if not parts:
        loaded_at = {str(s.get("name")): s.get("loaded_at") for s in _list(hooks.get("scripts")) if isinstance(s, dict)}
        for name in _list(hooks.get("bypass_active")):
            parts.append(f"{name} {loaded_at.get(str(name)) or '-'} 부터 진행 중 까지")
    return "; ".join(parts) if parts else "없음"


def _detach_history(hooks: dict[str, Any]) -> str:
    detached = _dict(hooks.get("detached"))
    if detached:
        crash = _dict(detached.get("crash"))
        reason = detached.get("reason_ko") or DETACH_REASON_KO.get(str(detached.get("reason")), detached.get("reason")) or "원인 미상"
        text = " ".join(str(x) for x in (detached.get("ts"), reason, crash.get("summary")) if x)
        if crash.get("report_file"):
            text += f" (크래시 보고 {crash['report_file']})"
        return text
    last = _dict(_dict(hooks.get("signals")).get("last_detach"))
    if last:
        reason = DETACH_REASON_KO.get(str(last.get("reason")), str(last.get("reason") or "원인 미상"))
        return " ".join(str(x) for x in (last.get("ts"), reason, last.get("crash_summary")) if x)
    return "없음"


def hooks_lines(hooks: dict[str, Any] | None, now_iso: Any = None) -> list[str]:
    """`## 후킹 관찰` 절 (스냅샷 hooks = HookService.status()). hooks 가 null 이면 빈 목록."""
    if not isinstance(hooks, dict) or not hooks:
        return []
    device = _dict(hooks.get("device"))
    frida = _dict(hooks.get("frida"))
    scripts = [s for s in _list(hooks.get("scripts")) if isinstance(s, dict)]
    counts = _dict(hooks.get("counts"))
    session = hooks.get("session_id") or "없음"
    detached = _dict(hooks.get("detached"))
    ended = detached.get("ts") if detached else None
    match = frida.get("version_match")
    match_ko = "일치" if match is True else ("불일치" if match is False else "미확인")
    by_mode = {mode: sum(1 for s in scripts if s.get("mode") == mode) for mode in ("observe", "probe", "technique", "custom")}
    state = str(hooks.get("state") or "")
    state_ko = hooks.get("state_ko") or HOOK_STATE_KO.get(state, state or "-")
    attached_at = hooks.get("attached_at")
    device_text = " ".join(str(x) for x in (device.get("id"), device.get("os")) if x)
    # 빈 자리 표시('기기 - -', '부착 -', '종료 -')는 생략하고, 살아 있는 세션은 '종료' 대신 '진행 중' 으로 적는다
    parts = [f"기기 {device_text}" if device_text else None, f"모드 {hooks.get('mode')}" if hooks.get("mode") else None,
             f"부착 {attached_at}" if attached_at else None,
             f"종료 {ended}" if ended else ("진행 중" if attached_at and state in ("attached", "spawned", "connecting") else None),
             f"재부착 {_n(hooks.get('reconnects'))}회"]
    lines = ["## 후킹 관찰", "",
             _text(f"- 세션: {session} ({', '.join(p for p in parts if p)})"),
             _text(f"- 상태: {hooks.get('message') or state_ko}" + (f" · {hooks.get('detail')}" if hooks.get("detail") else "")),
             _text(f"- Frida: 호스트 {frida.get('host') or '-'} / 기기 {frida.get('server') or '-'} ({match_ko}), 런타임 {frida.get('runtime') or '-'}"),
             f"- 스크립트 {len(scripts)}개 (관측 {by_mode['observe']}, 프로브 {by_mode['probe']}, 우회 {by_mode['technique']}, "
             f"사용자 {by_mode['custom']})"]
    if scripts:
        lines += ["", "| 스크립트 | 출처 | 모드 | 상태 | 이벤트 | 오류 | 연결 항목 |", "|---|---|---|---|---|---|---|"]
        for s in scripts:
            items = ", ".join(str(i) for i in _list(s.get("items"))) or "-"
            lines.append(f"| {_md_cell(s.get('name'))} | {_md_cell(ORIGIN_KO.get(str(s.get('origin')), s.get('origin') or '-'))} | "
                         f"{_md_cell(SCRIPT_MODE_KO.get(str(s.get('mode')), s.get('mode') or '-'))} | "
                         f"{_md_cell(SCRIPT_STATE_KO.get(str(s.get('state')), s.get('state') or '-'))} | {_n(s.get('events'))} | "
                         f"{_n(s.get('errors'))} | {_md_cell(items)} |")
        lines.append("")
    lines.append(f"- 우회 스크립트 적용 구간: {_text(_bypass_interval_lines(hooks))}")
    lines.append(f"- 세션 종료 이력: {_text(_detach_history(hooks))}")
    restored = hooks.get("restored_from")
    if restored:
        lines.append(f"- 복원 세션: {_text(restored)} ({_n(hooks.get('restored_events'))}건, {_age_hours(str(restored), now_iso)}시간 전)")
    else:
        lines.append("- 복원 세션: 없음")
    skew = hooks.get("skew_ms")
    lines.append(f"- 기기·호스트 시각 차이: {_n(skew)}ms" if skew is not None else "- 기기·호스트 시각 차이: 미측정")
    jsonl = sum(1 for s in scripts if _n(s.get("events")) > 0)
    evidence_dir = hooks.get("evidence_dir") or (f"hooks/{session}" if hooks.get("session_id") else "hooks/")
    lines.append(f"- 증적: {_text(evidence_dir)}/ (jsonl {jsonl}개, 파일 {_n(counts.get('file'))}개)".replace("//", "/"))
    lines.append("")
    return lines


def _session_rows(traffic: dict[str, Any]) -> list[dict[str, Any]]:
    """세션 표 입력: session_list 가 있으면 그것, 없으면 활성 세션 한 행."""
    rows = [s for s in _list(traffic.get("session_list")) if isinstance(s, dict)]
    if rows:
        return rows
    active = _dict(traffic.get("active_session"))
    return [active] if active else []


def _host_rows(traffic: dict[str, Any]) -> list[dict[str, Any]]:
    """호스트 표 입력: host_rows 가 있으면 그것(1차 도메인 우선, 상위 HOST_ROW_LIMIT), 없으면 stats 의 호스트 목록으로 축약."""
    rows = [r for r in _list(traffic.get("host_rows")) if isinstance(r, dict)]
    if rows:
        order = {"first_party": 0, "app_static": 1}
        rows.sort(key=lambda r: (order.get(str(r.get("class")), 2), -_n(r.get("count")), str(r.get("host") or "")))
        return rows[:HOST_ROW_LIMIT]
    out: list[dict[str, Any]] = []
    failed = {str(h) for h in _list(traffic.get("handshake_failed_hosts"))}
    for host in _list(traffic.get("decrypted_first_party_hosts")):
        out.append({"host": str(host), "class": "first_party", "count": None, "decrypted": "예", "tls_failed": "예" if host in failed else "-",
                    "cleartext": None, "sensitive": None, "first_ts": None, "last_ts": None})
    for host in sorted(failed - {str(h) for h in _list(traffic.get("decrypted_first_party_hosts"))}):
        out.append({"host": host, "class": None, "count": None, "decrypted": "-", "tls_failed": "예", "cleartext": None, "sensitive": None,
                    "first_ts": None, "last_ts": None})
    return out[:HOST_ROW_LIMIT]


def _cell(value: Any) -> str:
    if value is None or value == "":
        return "-"
    if isinstance(value, bool):
        return "예" if value else "-"
    if isinstance(value, (int, float)):
        return str(_n(value)) if not isinstance(value, float) or value.is_integer() else f"{value:.1f}"
    return _md_cell(value)


def _ts_cell(value: Any) -> str:
    """epoch 초 또는 ISO 문자열을 표 셀용 시각으로."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(float(value)).astimezone().isoformat(timespec="seconds")
        except (OverflowError, OSError, ValueError):
            return "-"
    return _cell(value)


PINNING_HEADING = "- 피닝 평가 (1차 도메인별, 항목별 평가 세션 기준):"


def pinning_rows(items: list[dict[str, Any]]) -> list[str]:
    """피닝 평가 행: NETWORK-04/05/06 의 flow.pinning 결과(data.pinning_by_session / pinning_trust / session)를 1차 도메인별로 합친다.
    각 행은 `{host}: ca_trust=none … / ca_trust=user … / ca_trust=system … → 결론` (JSON 리포트의 traffic.pinning)."""
    column_data: dict[str, tuple[dict[str, Any], str | None]] = {}
    for it in items:
        results = _dict(_dict(it.get("state")).get("results"))
        res = _dict(results.get("flow.pinning"))
        data = _dict(res.get("data"))
        if not data:
            continue
        for trust, item_id in PINNING_ITEM_FOR_TRUST.items():
            if it.get("id") == item_id:
                column_data[trust] = (data, str(data.get("session")) if data.get("session") else None)
    if not column_data:
        return []
    hosts: list[str] = []
    for data, _sid in column_data.values():
        for cells in _dict(data.get("pinning_by_session")).values():
            for host in _dict(cells):
                if host not in hosts:
                    hosts.append(host)
    if not hosts:
        return []
    out: list[str] = []
    for host in sorted(hosts):
        cols: list[str] = []
        verdicts: dict[str, str] = {}
        for trust in PINNING_TRUST_COLUMNS:
            entry = column_data.get(trust)
            if entry is None:
                cols.append(f"ca_trust={trust} 미평가")
                continue
            data, sid = entry
            by_session = _dict(data.get("pinning_by_session"))
            trust_map = _dict(data.get("pinning_trust"))
            session_id = sid if sid in by_session else next((s for s, t in trust_map.items() if t == trust and s in by_session), None)
            outcome = _dict(by_session.get(session_id)).get(host) if session_id else None
            if outcome is None:
                cols.append(f"ca_trust={trust} 미관측" + (f" (세션 {session_id})" if session_id else ""))
                continue
            verdicts[trust] = str(outcome)
            cols.append(f"ca_trust={trust} {RESULT_KO.get(str(outcome), str(outcome))} (세션 {session_id})")
        # 피닝 적용 결론은 ca_trust=system(전체 신뢰) 열의 핸드셰이크 실패로만 낸다 (§6.7): none 열의 실패는 인증서 검증 정상,
        # user 열의 실패는 사용자 CA 미신뢰까지만 보여 준다
        if "fail" in verdicts.values():
            conclusion = "피닝 미적용 또는 우회 가능 (복호화 관측)"
        elif verdicts.get("system") == "pass":
            conclusion = "피닝 적용 (핸드셰이크 실패만 관측)"
        elif verdicts.get("user") == "pass":
            conclusion = "사용자 CA 미신뢰, 피닝 미확정 → ca_trust=system 세션에서 재점검"
        elif verdicts.get("none") == "pass":
            conclusion = "인증서 검증 정상, 피닝 미확정 → ca_trust=system 세션에서 재점검"
        else:
            conclusion = "확인 필요"
        out.append(f"{host}: {' / '.join(cols)} → {conclusion}")
    return out


def pinning_lines(items: list[dict[str, Any]]) -> list[str]:
    """Markdown: 피닝 평가 제목 한 줄 아래 1차 도메인별 하위 항목 (호스트마다 긴 접두를 반복하지 않는다)."""
    rows = pinning_rows(items)
    return [PINNING_HEADING] + [f"  - {_text(row)}" for row in rows] if rows else []


def _epoch_iso(value: Any) -> str | None:
    """epoch 초 → 지역 시각 ISO 문자열 (초 단위). 숫자가 아니면 None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        return datetime.fromtimestamp(float(value)).astimezone().isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return None


def _service_rows(obj: Any) -> list[dict[str, Any]]:
    """서비스 목록 결과 → 사전 목록 (to_dict() 가 있으면 그것, 사전은 복사, 그 밖은 제외)."""
    rows: list[dict[str, Any]] = []
    for entry in obj or []:
        to_dict = getattr(entry, "to_dict", None)
        if callable(to_dict):
            entry = to_dict()
        if isinstance(entry, dict):
            rows.append(dict(entry))
    return rows


def marker_clock(ts: Any) -> str:
    """마커 시각(ISO) → 로컬 HH:MM:SS (해석 불가 값은 원문)."""
    dt = _parse_iso(ts)
    if dt is None:
        return str(ts or "-")
    try:
        return (dt.astimezone() if dt.tzinfo is not None else dt).strftime("%H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return str(ts)


def session_markers_text(markers: Any, sep: str = "; ") -> str:
    """캡처 세션 마커(`flows mark consent|phase`) 목록 → `consent 20:19:54; phase 로그인 20:19:54` (라벨 없으면 생략). 없으면 ''.
    CLI 세션 줄·세션 표, 리포트 세션 표, TUI 점검 환경, 대시보드 세션 라벨이 같은 표기를 쓴다 (flow.hosts 의 consent_before 경계 확인용)."""
    parts: list[str] = []
    for m in _list(markers):
        if not isinstance(m, dict):
            continue
        kind = single_line(str(m.get("kind") or "-")).strip()
        label = single_line(str(m.get("label") or "")).strip()
        parts.append(" ".join(x for x in (kind, label, marker_clock(m.get("ts"))) if x))
    return sep.join(parts)


def annotate_pins(items: Any, *, traffic: Any = None, hooks: Any = None) -> list[Any]:
    """항목 페이로드의 수동 지정 증적(state.pinned)에 `present`(현재 저장소에 있는지)를 붙인 새 목록 (원본 불변).

    플로우는 traffic.get(ref), 후킹 이벤트는 hooks.event(ref) 로 확인한다 (지정 시점의 라벨과 같은 조회). 조회 수단이 없는 종류나
    조회 오류는 표시를 붙이지 않는다. 퇴출·재시작·세션 정리로 사라진 증적은 리포트·대시보드가 '현재 저장소에 없음' 으로 표기한다."""
    flow_get = getattr(traffic, "get", None) if traffic is not None else None
    hook_get = getattr(hooks, "event", None) if hooks is not None else None
    out: list[Any] = []
    for it in _list(items):
        st = it.get("state") if isinstance(it, dict) else None
        pins = st.get("pinned") if isinstance(st, dict) else None
        if not isinstance(pins, list) or not pins:
            out.append(it)
            continue
        new_pins: list[Any] = []
        for p in pins:
            getter = None
            if isinstance(p, dict):
                getter = flow_get if p.get("kind") == "flow" else (hook_get if p.get("kind") == "hook" else None)
            if not callable(getter):
                new_pins.append(p)
                continue
            try:
                present = getter(str(p.get("ref") or "")) is not None
            except Exception:  # noqa: BLE001 - 서비스 조회 오류는 표시 생략
                new_pins.append(p)
                continue
            new_pins.append(dict(p, present=present))
        out.append(dict(it, state=dict(st, pinned=new_pins)))
    return out


def _saved_rows(source: Any, method: str) -> list[dict[str, Any]] | None:
    """서비스 객체나 이미 받아 둔 목록 → 사전 목록. 서비스가 없거나 읽지 못하면 None 이고 보고서에서 그 절만 빠진다."""
    if source is None:
        return None
    try:
        return _service_rows(source if isinstance(source, (list, tuple)) else getattr(source, method)())
    except Exception:  # noqa: BLE001 - 서비스 오류는 리포트를 막지 않는다
        return None


def enrich_snapshot(snapshot: dict[str, Any], *, traffic: Any = None, hooks: Any = None, dumps: Any = None, stores: Any = None) -> dict[str, Any]:
    """리포트용 스냅샷 보강: 트래픽 서비스 객체가 있으면 status() 에 없는 목록을 덧붙인다 (§8.6 세션 표·호스트 인벤토리·가져오기·우회 구간).

    traffic.session_list = sessions() 사전 목록, traffic.host_rows = hosts(), traffic.import_list = import_records(),
    hooks.bypass_intervals = bypass_intervals() 의 [(시작, 끝|None, 이름)] → [{name, from, to}] (서버 시각 ISO, 진행 중이면 to=None).
    items[].state.pinned[].present = 수동 지정 증적이 현재 저장소에 있는지 (annotate_pins: 플로우 traffic.get, 후킹 hooks.event).
    dump_list = 덤프 목록(dumps.dumps()), manual = 점검자가 직접 확인한 저장소(stores.manual_results()). 둘 다 이미 받은 목록을 넘겨도 된다.
    서비스 호출 오류는 해당 키만 생략하고, 원본 스냅샷은 바꾸지 않는다 (얕은 복사). 서버 GET /api/report.md 와 InProcessClient.report() 가
    호출하며, CLI report --json 은 REST(/api/flows/sessions, /api/flows/hosts)로 같은 목록을 받아 채운다. 목록이 없으면 리포트는
    활성 세션 한 행과 stats 의 호스트 목록으로 축약 표를 그린다.
    """
    snap = dict(snapshot or {})
    for key, rows in (("dump_list", _saved_rows(dumps, "dumps")), ("manual", _saved_rows(stores, "manual_results"))):
        if rows is not None:
            snap[key] = rows
    if traffic is None and hooks is None:
        return snap
    traffic_status = snap.get("traffic")
    if traffic is not None and isinstance(traffic_status, dict):
        enriched = dict(traffic_status)
        for key, method in zip(TRAFFIC_LIST_KEYS, ("sessions", "hosts", "import_records")):
            fn = getattr(traffic, method, None)
            if not callable(fn):
                continue
            try:
                enriched[key] = _service_rows(fn())
            except Exception:  # noqa: BLE001 - 서비스 오류는 리포트를 막지 않는다 (키 생략 → 축약 표)
                continue
        snap["traffic"] = enriched
    hooks_status = snap.get("hooks")
    intervals_fn = getattr(traffic, "bypass_intervals", None) if traffic is not None else None
    if isinstance(hooks_status, dict) and callable(intervals_fn):
        try:
            intervals = list(intervals_fn() or [])
        except Exception:  # noqa: BLE001
            intervals = []
        spans = []
        for iv in intervals:
            if isinstance(iv, dict):
                spans.append({"name": str(iv.get("name") or "-"), "from": iv.get("from") or _epoch_iso(iv.get("start")),
                             "to": iv.get("to") or _epoch_iso(iv.get("end"))})
            elif isinstance(iv, (list, tuple)) and len(iv) >= 3:
                spans.append({"name": str(iv[2]), "from": _epoch_iso(iv[0]), "to": _epoch_iso(iv[1]) if iv[1] is not None else None})
        snap["hooks"] = dict(hooks_status, bypass_intervals=spans)
    if isinstance(snap.get("items"), list):
        snap["items"] = annotate_pins(snap["items"], traffic=traffic, hooks=hooks)
    return snap


def traffic_report(traffic: dict[str, Any] | None, items: list[dict[str, Any]] | None = None) -> dict[str, Any] | None:
    """JSON 리포트의 traffic: {stats, sessions, hosts, pinning}. traffic 이 null 이면 None."""
    if not isinstance(traffic, dict) or not traffic:
        return None
    stats = {k: v for k, v in traffic.items() if k not in TRAFFIC_LIST_KEYS}
    return {"stats": stats, "sessions": _session_rows(traffic), "hosts": _host_rows(traffic),
            "pinning": pinning_rows(list(items or []))}


def traffic_lines(traffic: dict[str, Any] | None, items: list[dict[str, Any]] | None = None, platform: str | None = None) -> list[str]:
    """`## 트래픽 요약` 절 (스냅샷 traffic = FlowService.status(), 선택적으로 session_list/host_rows/import_list). null 이면 빈 목록.
    세션 표의 플로우 열은 세션 누적 수신 건수(퇴출된 플로우 포함)이고 아래 '플로우 N건' 은 현재 보관 중인 건수이므로 열 이름으로 구분한다."""
    if not isinstance(traffic, dict) or not traffic:
        return []
    by_kind = _dict(traffic.get("by_kind"))
    by_attr = _dict(traffic.get("by_attribution"))
    sessions = _session_rows(traffic)
    session_count = _n(traffic.get("sessions"), len(sessions)) if not isinstance(traffic.get("sessions"), list) else len(sessions)
    lines = ["## 트래픽 요약", "", f"- 캡처 세션 {max(session_count, len(sessions))}개"]
    if sessions:
        lines += ["", "| 세션 | 앱 | 기기 | 프록시 | 전송 | CA 신뢰 | TLS 하한 하향 | 기기 신뢰 변경 | 우회 스크립트 | 후킹 세션 | 누적 플로우 | TLS 실패 | 마커 | 시작 | 종료 (사유) |",
                  "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for s in sessions:
            proxy = _dict(s.get("proxy"))
            tweaks = ", ".join(str(t) for t in _list(s.get("tweaks"))) or "없음"
            bypass = ", ".join(str(b) for b in _list(s.get("bypass_active"))) or "없음"
            ended = s.get("ended")
            reason = ENDED_REASON_KO.get(str(s.get("ended_reason")), str(s.get("ended_reason") or ""))
            ended_text = f"{ended} ({reason})" if ended and reason else (str(ended) if ended else "진행 중")
            proxy_text = f"{proxy.get('tool') or '-'} {proxy.get('listen') or ''}".strip()
            lines.append(f"| {_md_cell(s.get('id'))} | {_md_cell(s.get('app'))} | {_cell(s.get('device'))} | {_md_cell(proxy_text) or '-'} | "
                         f"{_md_cell(transport_label(proxy.get('transport'), platform)) if proxy.get('transport') else '-'} | "
                         f"{_md_cell(CA_TRUST_KO.get(str(s.get('ca_trust')), s.get('ca_trust') or '미확인'))} | "
                         f"{'예' if s.get('tls_floor_lowered') else '-'} | {_md_cell(tweaks)} | {_md_cell(bypass)} | {_cell(s.get('hook_session_id'))} | "
                         f"{_n(s.get('flows'))} | {_n(s.get('tls_failures'))} | {_md_cell(session_markers_text(s.get('markers')) or '-')} | "
                         f"{_cell(s.get('started'))} | {_md_cell(ended_text)} |")
        lines.append("")
    lines.append(f"- 플로우 {_n(traffic.get('flows'))}건 (HTTP {_n(by_kind.get('http'))}, WebSocket {_n(by_kind.get('websocket'))}, "
                 f"TLS 실패 {_n(by_kind.get('tls_failed'))}, TLS 협상 {_n(by_kind.get('tls_ok'))}, TCP {_n(by_kind.get('tcp'))}) / "
                 f"귀속 확정 {_n(by_attr.get('exact'))} · 높음 {_n(by_attr.get('strong'))} · 중간 {_n(by_attr.get('probable'))} · "
                 f"낮음 {_n(by_attr.get('weak'))} · 제외 {_n(by_attr.get('excluded'))}")
    hosts = _host_rows(traffic)
    if hosts:
        lines += ["", "| 호스트 | 분류 | 건수 | 복호화 | 핸드셰이크 실패 | 평문 | 민감 | 최초 | 최근 |", "|---|---|---|---|---|---|---|---|---|"]
        for r in hosts:
            cls = r.get("class")
            lines.append(f"| {_md_cell(r.get('host'))} | {_md_cell(HOST_CLASS_KO.get(str(cls), cls)) if cls else '-'} | {_cell(r.get('count'))} | "
                         f"{_cell(r.get('decrypted'))} | {_cell(r.get('tls_failed'))} | {_cell(r.get('cleartext'))} | {_cell(r.get('sensitive'))} | "
                         f"{_ts_cell(r.get('first_ts'))} | {_ts_cell(r.get('last_ts'))} |")
        lines.append(f"(상위 {HOST_ROW_LIMIT}, 1차 도메인 우선)")
        lines.append("")
    lines += pinning_lines(list(items or []))
    first_party = sum(_n(r.get("sensitive")) for r in hosts if str(r.get("class")) in ("first_party", "app_static"))
    third = sum(_n(r.get("sensitive")) for r in hosts if str(r.get("class")) not in ("first_party", "app_static", "None"))
    split = f"(1차 {first_party}/제3자 {third})" if traffic.get("host_rows") else "(1차/제3자 구분은 호스트 표 참조)"
    lines.append(f"- 집계: 평문 {_n(traffic.get('cleartext'))}건, 민감 패턴 전송 {_n(traffic.get('sensitive'))}건{split}, "
                 f"URL 토큰 {_n(traffic.get('token_in_url'))}건, 레거시 TLS {_n(traffic.get('tls_legacy'))}건, "
                 f"귀속 불확실 제외 {_n(by_attr.get('weak')) + _n(by_attr.get('excluded'))}건")
    imports = [i for i in _list(traffic.get("import_list")) if isinstance(i, dict)]
    if imports:
        parts = [f"{IMPORT_KIND_KO.get(str(i.get('kind')), str(i.get('kind') or '-'))} {i.get('file') or '-'} {_n(i.get('imported'))}건 "
                 f"({i.get('ts') or '-'})" for i in imports]
        lines.append(f"- 가져오기: {_text('; '.join(parts))}")
    else:
        lines.append(f"- 가져오기: {_n(traffic.get('imports'))}건 (flows/imports.json)")
    lines.append(f"- 값 표시: {MASK_MODE_KO.get(str(traffic.get('mask_mode') or 'off'), traffic.get('mask_mode'))}")
    lines.append(f"- 증적: {_text(traffic.get('evidence_dir')) or 'flows'}/flows.jsonl".replace("//", "/"))
    lines.append("")
    return lines


PIN_MISSING_SUFFIX = " → 현재 저장소에 없음 (증적 파일 참조)"      # 퇴출·재시작·세션 정리로 사라진 수동 지정 증적 (annotate_pins present=False)


def pinned_lines(state: dict[str, Any] | None, prefix: str = "- 수동 지정 증적: ") -> list[str]:
    """항목의 수동 지정 증적(ItemState.pinned) 줄: `- 수동 지정 증적: {kind_ko} {ref} {label} ({note}, {ts})`.
    annotate_pins 가 present=False 를 붙인 증적(현재 저장소에 없음)은 ` → 현재 저장소에 없음 (증적 파일 참조)` 를 덧붙인다."""
    pins = [p for p in _list(_dict(state).get("pinned")) if isinstance(p, dict)]
    out: list[str] = []
    for p in pins:
        kind = PIN_KIND_KO.get(str(p.get("kind")), str(p.get("kind") or "-"))
        line = f"{prefix}{_line(kind)} {_text(p.get('ref')) or '-'} {_text(p.get('label'))} ({_text(p.get('note')) or '-'}, {_text(p.get('ts')) or '-'})"
        out.append(line.replace("  ", " ") + (PIN_MISSING_SUFFIX if p.get("present") is False else ""))
    return out


def result_label(row: dict[str, Any]) -> str:
    """점검 행 하나의 표시 상태. 보조 근거 pass 는 '양호 (보조)', 현재 앱·판정 기준의 것이 아닌 행은 '취약 (이전 빌드 결과)' 처럼 사유(행의 stale)를
    붙인다. TUI 상세와 같은 함수를 쓰고 대시보드(item.js resultMarks)도 같은 조건으로 `보조 근거` 와 사유를 붙인다."""
    status = str(row.get("status") or "-")
    marks = ["보조"] if status == "pass" and _dict(row.get("data")).get("support_only") else []
    if row.get("stale"):
        marks.append(str(row["stale"]))
    return RESULT_KO.get(status, status) + (f" ({', '.join(marks)})" if marks else "")


def _result_rows(st: dict[str, Any]) -> str:
    """점검마다의 결과: `[플러그인] 상태 / …`. 나온 것이 없는 검색은 건수와 점검 이름만 뒤에 붙인다."""
    quiet = findings.quiet_rows(st)
    rows = [f"[{name}] {result_label(row)}" for name, row in _dict(st.get("results")).items() if isinstance(row, dict) and name not in quiet]
    return _text(" / ".join(rows + ([f"찾았으나 나오지 않은 것 {len(quiet)}개 ({', '.join(quiet)})"] if quiet else [])))


def _result_line(st: dict[str, Any]) -> list[str]:
    """`- 점검 행: [플러그인] 상태 / …`: 항목 상태가 어느 행에서 나왔는지 보여 준다 (요약·증적은 비고와 증적 블록 참조)."""
    rows = _result_rows(st)
    return [f"- 점검 행: {rows}"] if rows else []


def _stale_lines(items: list[dict[str, Any]]) -> list[str]:
    """요약 절의 이전 결과 안내. 상세 절이 없는 양호·수동 판정 항목도 이전 결과가 남아 있음을 알 수 있게 ID 를 적는다.
    이번 실행이 기기·통신을 기다리는 동안 남겨 둔 행(kept)은 같은 앱의 결과이므로 세지 않는다."""
    ids = [str(it["id"]) for it in items if it["state"].get("status") != "na"
           and any(isinstance(r, dict) and r.get("stale") and not r.get("kept") for r in _dict(it["state"].get("results")).values())]
    if not ids:
        return []
    shown = ", ".join(ids[:STALE_ID_LIMIT]) + (f" 외 {len(ids) - STALE_ID_LIMIT}건" if len(ids) > STALE_ID_LIMIT else "")
    return [f"> 현재 앱·판정 기준의 것이 아닌 결과가 남은 항목 {len(ids)}건 → 재점검 후 확정: {shown}", ""]


def _verdict_line(st: dict[str, Any]) -> str:
    """`- 판정: {주체} @ {갱신 시각}` + 자동 점검 마지막 실행 시각이 갱신 시각과 다르면 ` (최근 실행 {evaluated_at})` (D14: 판정 근거가
    바뀔 때만 updated_at 이 움직이므로 주기 점검이 계속 도는지는 evaluated_at 으로 본다)."""
    line = f"- 판정: {_text(st.get('updated_by'))} @ {st.get('updated_at', '')}"
    evaluated = st.get("evaluated_at")
    if evaluated and evaluated != st.get("updated_at"):
        line += f" (최근 실행 {evaluated})"
    return line


# ---------------------------------------------------------------------------- 보고서 본문

class _Report(NamedTuple):
    """절을 그리는 함수가 함께 쓰는 값."""

    snap: dict[str, Any]
    platform: str
    sections: tuple[str, ...]

    def items(self, *statuses: str) -> list[dict[str, Any]]:
        """그 상태의 결과 항목 (수동 점검표의 항목 제외). 먼저 고칠 순서로 놓는다."""
        found = [it for it in self.snap["items"] if it["state"].get("status") in statuses and not _is_listed(it)]
        return sorted(found, key=lambda it: findings.order_key(it, it["state"], self.platform))

    @property
    def checklist(self) -> list[dict[str, Any]]:
        """수동 점검표의 항목. 확인이 남은 것, 그 안에서는 자동으로 찾은 단서가 있는 것을 먼저 놓고 나머지는 체크리스트의 순서로 둔다."""
        return sorted(filter(_is_listed, self.snap["items"]), key=lambda it: (_is_done(it), not _leads(it)))

    def explain(self, it: dict[str, Any]) -> dict[str, Any]:
        """항목의 설명. 직접 만든 체크리스트의 항목에는 설명이 없어 점검 항목의 설명만 쓴다."""
        return knowledge.explain(str(it["id"]), self.platform) or {}

    def headline(self, it: dict[str, Any]) -> str:
        return findings.headline(it, it["state"], self.platform)

    @property
    def raw_place(self) -> str:
        """표에 다 싣지 못한 근거를 볼 곳."""
        return f"'{RECORD_HEADINGS[self.records]}' 절 참조" if "evidence" in self.sections else "JSON 보고서 참조"

    @property
    def records(self) -> tuple[str, ...]:
        """항목별 기록에 넣을 부분 (판정 기록, 증적 원문)."""
        return tuple(name for name in ("history", "evidence") if name in self.sections)


def _is_listed(it: dict[str, Any]) -> bool:
    return findings.lane(it, it["state"]) == findings.MANUAL


def _leads(it: dict[str, Any]) -> int:
    return findings.leads(it, it["state"])


def _results(items: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """결과 항목의 수 (수동 점검표의 항목 제외). 실은 항목에서 세므로 절의 건수와 언제나 같다."""
    return findings.split((findings.lane(it, it["state"]), it["state"].get("status", "pending")) for it in items)["results"]


def _is_done(it: dict[str, Any]) -> bool:
    return it["state"].get("status") in ("pass", "na")


RECORD_HEADINGS = {("history", "evidence"): "항목별 판정 기록과 증적 원문", ("history",): "항목별 판정 기록", ("evidence",): "증적 원문"}


def _platform(snap: dict[str, Any]) -> str:
    return str(_dict(snap.get("target")).get("platform") or "android")


def section_ids(value: str | Iterable[str] | None = None) -> tuple[str, ...]:
    """보고서에 넣을 절의 id. None 이면 전체, 'summary,fail' 같은 글과 목록을 모두 받는다. 모르는 id 나 빈 선택은 ValueError
    (일부가 빠진 보고서를 전체로 알고 전달하지 않게 한다)."""
    if value is None:
        return tuple(SECTIONS)
    names = [str(name).strip() for name in (value.split(",") if isinstance(value, str) else value)]
    unknown = [_cut(single_line(name), 40) for name in names if name and name not in SECTIONS]
    if unknown:
        raise ValueError(f"알 수 없는 보고서 절: {', '.join(unknown)} → 사용 가능: {', '.join(SECTIONS)}")
    if not any(names):
        raise ValueError(f"보고서에 넣을 절 없음 → 하나 이상 선택: {', '.join(SECTIONS)}")
    return tuple(name for name in SECTIONS if name in names)


def _header_lines(report: _Report) -> list[str]:
    snap, target = report.snap, _dict(report.snap.get("target"))
    version = _text(_dict(snap.get("artifact")).get("version"))
    checklist = _dict(snap.get("checklist"))
    lines = ["# 모바일 앱 취약점 점검 보고서", "",
             f"- 프로젝트: {_text(snap.get('project')) or '-'}",
             f"- 대상: {PLATFORM_KO.get(str(target.get('platform')), str(target.get('platform') or '-'))} / {_text(target.get('package')) or '-'}"
             + (f" (버전 {version})" if version else "")]
    lines += _device_line(snap.get("device"))
    lines += [f"- 백엔드: {_text(snap.get('backend')) or '-'}",
              f"- 체크리스트: {_text(checklist.get('name')) or '-'} (v{_text(checklist.get('version'))})",
              "- 표준: OWASP MASVS v2.1.0 / MASWE v1.0.0 / MASTG v2.0.0 / Mobile Top 10 2024",
              f"- 생성 시각: {snap.get('ts', '')}"]
    if len(report.sections) < len(SECTIONS):
        lines.append(f"- 실은 내용: {', '.join(SECTIONS[name] for name in report.sections)}")
    return lines + ["", f"> {RAW_VALUES_WARNING}", ""]


def _by_severity(items: list[dict[str, Any]]) -> str:
    counts = [(label, sum(it.get("severity") == key for it in items)) for key, label in SEVERITY_KO.items()]
    return ", ".join(f"{label} {n}" for label, n in counts if n)


def _summary_lines(report: _Report) -> list[str]:
    snap = report.snap
    s, listed = snap["summary"], report.checklist
    results = _results(snap["items"])
    c = results["counts"]
    fails, reviews = report.items("fail"), report.items("review")
    suspects = sum(findings.suspect(it, it["state"]) for it in reviews)
    waiting = c["pending"] + c["running"]
    verdicts = [f"취약 {c['fail']}건" + (f"(심각도 {_by_severity(fails)})" if fails else ""), f"확인필요 {c['review']}건", f"양호 {c['pass']}건"]
    verdicts += [f"{label} {n}건" for label, n in (("미점검", waiting), ("오류", c["error"])) if n]
    scope = f"점검 항목 {s['total']}개에서 수동 점검표 {len(listed)}개를 뺀 {results['total']}개" if listed else f"점검 항목 {s['total']}개"
    lines = ["## 요약", "", f"{scope} 중 이 앱에 해당하는 {results['applicable']}개의 결과: {', '.join(verdicts)}."]
    if reviews:
        lines += ["", f"확인필요 {len(reviews)}건 중 {suspects}건은 의심 근거가 있고, {len(reviews) - suspects}건은 의심 근거 없이 사람의 직접 확인만 남음."]
    if listed:
        left = [it for it in listed if not _is_done(it)]
        lines += ["", f"수동 점검표 {len(listed)}개 중 {len(left)}개는 점검자의 확인이 남음. 도구가 판단할 수 없는 항목이며 확인하기 전에는 양호로 보면 안 됨."
                  + (f" 남은 항목 중 {found}개에는 자동으로 찾은 단서가 있음." if (found := sum(_leads(it) > 0 for it in left)) else "")]
    lines += ["", "| 양호 | 취약 | 확인필요 | 미점검 | 해당없음 | 오류 | 진행률 |", "|---|---|---|---|---|---|---|",
              f"| {c['pass']} | {c['fail']} | {c['review']} | {waiting} | {c['na']} | {c['error']} | "
              f"{results['done'] / max(results['applicable'], 1) * 100:.0f}% ({results['done']}/{results['applicable']}) |", ""]
    if s.get("fail_high"):
        lines += [f"> 심각도 '상' 취약 항목 {s['fail_high']}건", ""]
    lines += _stale_lines(snap["items"])
    if fails:
        lines += ["### 먼저 고칠 취약점", "", "순서의 기준: 심각도, 노출된 값의 수, 악용하기 쉬운 정도, 근거의 수.", "",
                  "| 순서 | 항목 | 취약점 | 심각도 | 노출된 값 |", "|---|---|---|---|---|"]
        for number, it in enumerate(fails, 1):
            exposed = [row for row in findings.rows(it, it["state"], limit=sys.maxsize) if row["exposed"]]
            first = _code(_cut(exposed[0]["value"][slice(*exposed[0]["spans"][0])], TOP_VALUE_LIMIT), cell=True) if exposed else ""
            lines.append(f"| {number} | {it['id']} | {_md_cell(report.headline(it))} | {_severity(it)} | {f'{len(exposed)}건: {first}' if exposed else '-'} |")
        lines.append("")
    lines += ["### 분류별 현황", "", f"| 분류 | 해당 항목 | 판정완료 | 취약 | 확인필요 | 양호 | 해당없음 |{' 수동 점검표 |' if listed else ''}", f"|{'---|' * (8 if listed else 7)}"]
    for g in s["groups"]:
        here = [it for it in snap["items"] if it.get("group") == g["id"]]
        shown = _results(here)
        cells = [shown["applicable"], shown["done"], *(shown["counts"][k] for k in ("fail", "review", "pass", "na")), *([sum(map(_is_listed, here))] if listed else [])]
        lines.append(f"| {_md_cell(g['title'])} | {' | '.join(map(str, cells))} |")
    return lines + [""]


def _name(text: str) -> str:
    """위치와 이름의 표 칸. 파일 경로나 키 이름은 코드로, 한글이 든 이름은 글로 적는다."""
    return (_md_cell(text) if HANGUL_RX.search(text) else _code(_cut(text, 200), cell=True)) or "-"


def _value(row: dict[str, Any]) -> str:
    """값의 표 칸. 노출된 부분은 굵게 적고, 긴 값은 노출된 부분이 보이는 자리에서 잘라 전체 글자 수를 붙인다."""
    text, spans = row["value"], row["spans"]
    if not spans and row["kind"] != "code" and HANGUL_RX.match(text):          # 점검이 문장으로 적은 값 (없음, 실행 중)
        return _md_cell(text, VALUE_LIMIT)
    start = max(0, spans[0][0] - VALUE_LEAD) if spans and spans[0][1] > VALUE_LIMIT else 0
    stop = min(len(text), start + VALUE_LIMIT)
    parts, at = ["… " if start else ""], start
    for left, right in ((max(left, at), min(right, stop)) for left, right in spans):
        if left < right:
            parts += [_code(text[at:left], cell=True), f"**{_code(text[left:right], cell=True)}**"]
            at = right
    parts.append(_code(text[at:stop], cell=True))
    if stop - start < len(text):
        parts.append(f" … (전체 {len(text):,}자)")
    return "".join(parts) or "-"


def _finding_table(rows: list[dict[str, Any]], limit: int, place: str) -> list[str]:
    """근거 표. 다 싣지 못하면 전체 건수와 나머지를 볼 곳을 적는다."""
    lines = ["| 위치 | 이름 | 값 |", "|---|---|---|"]
    lines += [f"| {_name(row['where'])} | {_name(row['name'])} | {_value(row)} |" for row in rows[:limit]]
    if len(rows) > limit:
        lines += ["", f"(근거 {len(rows)}건 중 {limit}건 표시, 나머지는 {place})"]
    elif any(len(row["value"]) > VALUE_LIMIT for row in rows):
        lines += ["", f"(줄인 값의 전체는 {place})"]
    return lines + [""]


def _evidence_lines(report: _Report, it: dict[str, Any]) -> list[str]:
    """이 앱에서 찾은 근거: 취약의 근거와 노출된 값을 먼저, 더 확인할 것은 따로 적는다. 양호 쪽 근거는 건수만 적는다."""
    rows = findings.rows(it, it["state"], limit=sys.maxsize)
    main = [row for row in rows if row["exposed"] or row["status"] == "fail"]
    more = [row for row in rows if not row["exposed"] and row["status"] == "review"]
    good = len(rows) - len(main) - len(more)
    if not main:
        main, more = more, []
    exposed = sum(row["exposed"] for row in rows)
    counted = f" ({len(main)}건" + (f", 노출된 값 {exposed}건" if exposed else "") + ")"
    lines = [f"**이 앱에서 찾은 근거**{counted if main else ''}", ""]
    if main:
        lines += _finding_table(main, FAIL_ROW_LIMIT, report.raw_place)
    else:
        lines += ["표에 실을 근거 없음." + (f" 증적 {len(it['state']['evidence'])}줄은 {report.raw_place}." if it["state"].get("evidence") else ""), ""]
    if more:
        lines += [f"**더 확인할 값과 동작** ({len(more)}건)", ""] + _finding_table(more, REVIEW_ROW_LIMIT, report.raw_place)
    if good:
        lines += [f"(양호 쪽 근거 {good}건은 표에서 제외, {report.raw_place})", ""]
    return lines


def _tester_lines(it: dict[str, Any]) -> list[str]:
    """점검자가 남긴 판정·의견·증적. 자동 점검이 채운 비고는 근거 표와 겹치므로 판정 기록에만 싣는다."""
    st = it["state"]
    lines: list[str] = []
    if st.get("locked"):
        lines += [f"**점검자가 정한 판정**: {STATUS_KO.get(st['status'], st['status'])} ({_text(st.get('updated_by')) or '-'}, {st.get('updated_at') or '-'})", ""]
        lines += [f"**자동 점검의 결과**: {rows}", ""] if (rows := _result_rows(st)) else []
    if st.get("note_manual") and str(st.get("note") or "").strip():
        lines += ["**점검자 의견**", ""] + _quote(st["note"]) + [""]
    if pins := pinned_lines(st, "- "):
        lines += ["**점검자가 고른 증적**", ""] + pins + [""]
    return lines


def _standard_lines(report: _Report, it: dict[str, Any], cwe: Iterable[str] = ()) -> list[str]:
    """표준 번호와 참고 자료를 링크로 한 줄에 적는다 (제목은 판정 기록의 표준 매핑에 있음)."""
    std = item_standards(it, report.snap.get("standards"))
    entries = ([std["masvs"]] if std["masvs"] else []) + std["maswe"] + std["mastg"] + std["mtop10"]
    links = [f"[{x['id']}]({x['url']})" if x["url"] else _text(x["id"]) for x in entries]
    links += [f"[{c}]({CWE_URL.format(c.removeprefix('CWE-'))})" for c in cwe]
    links += [str(ref) for ref in _list(it.get("refs")) if ref not in {x["url"] for x in entries}]
    return [f"**표준**: {', '.join(links)}", ""] if links else []


def _explained_lines(known: dict[str, Any], *fields: tuple[str, str]) -> list[str]:
    """설명의 글(문장은 제목 옆에, 목록은 제목 아래에). 없는 설명은 건너뛴다."""
    lines: list[str] = []
    for key, label in fields:
        body = known.get(key)
        if isinstance(body, list) and body:
            lines += [f"**{label}**", ""] + [f"{f'{i}.' if key == 'attack' else '-'} {_text(x)}" for i, x in enumerate(body, 1)] + [""]
        elif body:
            lines += [f"**{label}**: {_text(body)}", ""]
    return lines


def _fail_lines(report: _Report) -> list[str]:
    """취약점마다 받는 사람이 이해하고 고치는 데 필요한 내용을 먼저 고칠 순서로 적는다."""
    lines = ["## 취약점", ""]
    fails = report.items("fail")
    if not fails:
        return lines + ["취약으로 판정한 항목 없음.", ""]
    lines += ["먼저 고칠 순서로 적음. 근거 표의 굵은 값은 취약의 까닭이 된 원문.", ""]
    for number, it in enumerate(fails, 1):
        known = report.explain(it)
        code = _dict(known.get("code"))
        lines += [f"### {number}. {it['id']} {_text(report.headline(it))} (심각도 {_severity(it)})", "", f"점검 항목: {_text(it['title'])}", ""]
        lines += _explained_lines(known or {"what": it.get("description")}, ("what", "무슨 취약점"), ("why", "왜 취약한가"))
        lines += _evidence_lines(report, it) + _tester_lines(it)
        lines += _explained_lines(known, ("attack", "악용 과정"), ("impact", "예상 피해"), ("fix", "고치는 방법"))
        for key, label in (("bad", "고치기 전"), ("good", "고친 뒤")):
            if code.get(key):
                lines += [f"{label}:", ""] + code_block(code[key].splitlines(), code["lang"]) + [""]
        lines += _explained_lines(known, ("retest", "재점검 방법"))
        lines += [f"**심각도와 이유**: {_severity(it)}" + (f". {_text(known['basis'])}" if known.get("basis") else ""), ""]
        lines += _standard_lines(report, it, known.get("cwe", ()))
    return lines


def _remark_lines(items: list[dict[str, Any]]) -> list[str]:
    """표로만 싣는 항목에 점검자가 남긴 판정·의견·증적."""
    lines: list[str] = []
    for it in items:
        if remarks := _tester_lines(it):
            lines += [f"#### {it['id']} {_text(it['title'])}", ""] + remarks
    return lines


def _review_lines(report: _Report) -> list[str]:
    """사람이 확인할 항목: 도구가 의심 근거를 찾은 것과, 근거 없이 확인할 일만 남은 것을 나눈다. 점검하지 못한 항목도 여기에 알린다."""
    reviews, missed = report.items("review"), report.items("error", "pending", "running")
    lines = ["## 사람이 확인할 항목", ""]
    if not reviews and not missed:
        return lines + ["확인이 남은 항목 없음.", ""]
    suspects = [it for it in reviews if findings.suspect(it, it["state"])]
    if suspects:
        lines += [f"### 의심 근거 있음 ({len(suspects)}건)", "",
                  "도구가 의심되는 값이나 설정을 찾았으나 취약인지 사람이 정해야 하는 항목. 근거 표의 굵은 값은 확인할 원문.", ""]
    for it in suspects:
        known = report.explain(it)
        lines += [f"#### {it['id']} {_text(report.headline(it))} (심각도 {_severity(it)})", "", f"점검 항목: {_text(it['title'])}", ""]
        lines += _explained_lines(known or {"what": it.get("description")}, ("what", "무슨 취약점"), ("risk", "취약일 때의 위험"))
        lines += _evidence_lines(report, it) + _tester_lines(it)
        lines += _explained_lines(known, ("retest", "확인 방법")) + _standard_lines(report, it, known.get("cwe", ()))
    manual = [it for it in reviews if it not in suspects]
    if manual:
        lines += [f"### 직접 확인 필요 ({len(manual)}건)", "", "의심할 근거는 찾지 못했으나 도구만으로 양호를 확정할 수 없는 항목.", "",
                  "| 항목 | 심각도 | 확인할 내용 | 확인 방법 |", "|---|---|---|---|"]
        for it in manual:
            how = report.explain(it).get("retest") or it.get("description")
            lines.append(f"| {it['id']} | {_severity(it)} | {_md_cell(report.headline(it))} | {_md_cell(how, PROSE_LIMIT) or '-'} |")
        lines += [""] + _remark_lines(manual)
    if missed:
        lines += [f"### 점검하지 못한 항목 ({len(missed)}건)", "",
                  "점검이 끝나지 않아 결과를 알 수 없는 항목. 양호로 보면 안 됨. 도구·기기 연결을 확인한 뒤 재점검하거나 직접 확인해 판정.", "",
                  "| 항목 | 심각도 | 상태 | 이유 | 확인할 내용 | 확인 방법 |", "|---|---|---|---|---|---|"]
        for it in missed:
            st, how = it["state"], report.explain(it).get("retest") or it.get("description")
            lines.append(f"| {it['id']} | {_severity(it)} | {STATUS_KO.get(st['status'], st['status'])} | {_md_cell(st.get('note')) or '점검 결과 없음'} | "
                         f"{_md_cell(report.headline(it))} | {_md_cell(how, PROSE_LIMIT) or '-'} |")
        lines += [""] + _remark_lines(missed)
    return lines


def _checklist_lines(report: _Report) -> list[str]:
    """수동 점검표: 도구가 판단할 수 없어 점검자가 직접 보는 항목과 그 결과, 도구가 찾은 단서. 결과로 옮긴 항목도 이름을 적어 빠진 항목이 없음을 알린다."""
    listed = report.checklist
    moved = [str(it["id"]) for it in report.snap["items"] if it.get("manual_list") is True and it not in listed]
    if not listed and not moved:
        return []
    done = [it for it in listed if _is_done(it)]
    lines = [f"## 수동 점검표 ({len(listed)}개)", "",
             f"도구가 판단할 수 없어 점검자가 직접 확인하는 항목. {len(done)}개 확인, {len(listed) - len(done)}개 남음. 남은 항목은 양호로 보면 안 됨.", ""]
    if listed:
        lines += ["| 항목 | 심각도 | 확인할 내용 | 확인 방법 | 단서 | 결과 |", "|---|---|---|---|---|---|"]
        for it in listed:
            how = report.explain(it).get("retest") or it.get("description")
            lines.append(f"| {it['id']} | {_severity(it)} | {_md_cell(report.headline(it))} | {_md_cell(how, PROSE_LIMIT) or '-'} | {f'{n}건' if (n := _leads(it)) else '-'} | {_checked_result(it['state'])} |")
        lines += [""] + _remark_lines([it for it in listed if not _leads(it)])
    if moved:
        lines += [f"점검표에서 결과로 옮긴 항목 {len(moved)}개: {', '.join(moved)} (취약으로 판정했거나 점검 중 오류가 남)", ""]
    if hinted := [it for it in listed if _leads(it)]:
        lines += [f"### 자동으로 찾은 단서 ({len(hinted)}개 항목)", "", "도구가 찾은 의심 근거. 취약인지는 점검자가 정하며, 근거 표에는 함께 볼 참고 값도 실음.", ""]
    for it in hinted:
        lines += [f"#### {it['id']} {_text(report.headline(it))} (단서 {_leads(it)}건, 결과: {_checked_result(it['state'])})", ""] + _evidence_lines(report, it) + _tester_lines(it)
    return lines


def _checked_result(st: dict[str, Any]) -> str:
    """점검표의 결과 칸: 점검자가 정한 판정, 도구가 확인한 판정, 아직 정하지 않은 항목은 '남음'."""
    if not st.get("locked") and not _is_done({"state": st}):
        return "남음"
    return f"{STATUS_KO.get(st['status'], st['status'])} ({'점검자' if st.get('locked') else '도구'})"


def _pass_lines(report: _Report) -> list[str]:
    passed, na = report.items("pass"), report.items("na")
    lines = ["## 양호·해당없음 항목", ""]
    for label, column, items in (("양호", "판정 이유", passed), ("해당없음", "이유", na)):
        lines += [f"### {label} ({len(items)}건)", ""]
        if items:
            lines += [f"| 항목 | 점검 항목 | 심각도 | {column} |", "|---|---|---|---|"]
            lines += [f"| {it['id']} | {_md_cell(it['title'])} | {_severity(it)} | {_md_cell(it['state'].get('note'), PROSE_LIMIT) or '-'} |" for it in items]
        else:
            lines.append(f"{label} 항목 없음.")
        lines += [""] + _remark_lines(items)
    if done := sum(map(_is_done, report.checklist)):
        lines += [f"수동 점검표에서 확인을 마친 {done}개는 여기에 넣지 않음.", ""]
    return lines


def _manual_lines(report: _Report) -> list[str]:
    """도구가 읽지 못해 점검자가 직접 확인한 저장소의 결과. 확인하지 않은 곳도 적어 점검 범위의 한계를 알린다."""
    saved = report.snap.get("manual")
    if not isinstance(saved, list):
        return []
    rows = [m for m in saved if isinstance(m, dict) and (m.get("result") or m.get("note"))]
    lines = [f"## 직접 확인한 저장소 ({len(rows)}곳)", "", "도구가 값을 읽지 못해 점검자가 직접 확인하고 적은 결과. 항목의 판정에는 반영하지 않음.", ""]
    if rows:
        lines += ["| 저장소 | 결과 | 의견 | 확인 시각 | 관련 항목 |", "|---|---|---|---|---|"]
        lines += [f"| {_md_cell(m.get('name') or m.get('id'))} | {RESULT_KO.get(str(m.get('result')), '미정')} | {_md_cell(m.get('note'), PROSE_LIMIT) or '-'} | "
                  f"{_md_cell(m.get('at')) or '-'} | {', '.join(map(str, _list(m.get('items')))) or '-'} |" for m in rows]
        lines.append("")
    done = {m.get("id") for m in rows}
    left = [m for m in knowledge.manual_stores(report.platform, str(_dict(report.snap.get("target")).get("package") or "")) if m["id"] not in done]
    if left:
        lines += [f"직접 확인한 결과가 없는 곳 {len(left)}곳:", ""]
        lines += [f"- {_text(m['name'])}" + (f" ({_text(m['when'])}만 해당)" if m["when"] else "") for m in left] + [""]
    return lines


def _item_table_lines(report: _Report) -> list[str]:
    """체크리스트 순서의 전체 결과표 (표준 번호와 비고 포함)."""
    snap = report.snap
    headers = [h for _, h in STANDARD_COLUMNS]
    lines = ["## 항목별 결과", ""]
    for g in snap["checklist"]["groups"]:
        items = [it for it in snap["items"] if it["group"] == g["id"]]
        if not items:
            continue
        lines += [f"### {_text(g['title'])} ({g['id']})", "", f"| ID | 항목 | 심각도 | 방식 | 상태 | {' | '.join(headers)} | 비고 |", "|" + "---|" * (6 + len(headers))]
        for it in items:
            st, cells = it["state"], standards_cells(it)
            lines.append(f"| {it['id']} | {_md_cell(it['title'])} | {_severity(it)} | {METHOD_KO.get(it['method'], it['method'])} | "
                         f"**{STATUS_KO.get(st['status'], st['status'])}**{' (수동 점검표)' if _is_listed(it) else ''} | {' | '.join(cells[h] for h in headers)} | {_md_cell(st.get('note'))} |")
        lines.append("")
    return lines


def dump_lines(rows: Any) -> list[str]:
    """`## 덤프 목록` 절 (DumpService.dumps()). 목록을 받지 못했으면 빈 목록."""
    if not isinstance(rows, list):
        return []
    lines = ["## 덤프 목록", ""]
    if not rows:
        return lines + ["저장한 덤프 없음.", ""]
    lines += ["| 덤프 | 종류 | 상태 | 앱 | 파일 | 건너뜀 | 크기 | 시작 | 종료 |", "|---|---|---|---|---|---|---|---|---|"]
    for d in (d for d in rows if isinstance(d, dict)):
        state = f"오류: {d['error']}" if d.get("error") else ("완료" if d.get("complete") else "끝나지 않음")
        size = f"{d['total_bytes']:,} bytes" if isinstance(d.get("total_bytes"), int) else "-"
        lines.append(f"| {_md_cell(d.get('id'))} | {_md_cell(d.get('label') or d.get('kind'))} | {_md_cell(state)} | {_cell(d.get('package'))} | "
                     f"{_cell(d.get('files_total'))} | {_cell(d.get('skipped_total'))} | {size} | {_cell(d.get('started'))} | {_cell(d.get('finished'))} |")
    return lines + ["", f"덤프한 파일의 위치: 증적 폴더의 {DUMP_DIR} 폴더 아래, 표의 덤프 이름과 같은 폴더.", ""]


def _record_lines(report: _Report) -> list[str]:
    """취약·확인필요·오류 항목의 판정 기록(누가 언제 무엇으로 판정했는지)과 증적 원문. 앞 절의 표가 줄인 내용을 여기서 확인한다."""
    parts = report.records
    lines: list[str] = []
    for it in report.snap["items"]:
        st = it["state"]
        if _is_listed(it) and not _has_record(st):
            continue
        if st.get("status") not in ("fail", "review", "error") or ("history" not in parts and not st.get("evidence")):
            continue
        lines += [_item_heading(it, st), ""]
        if "history" in parts:
            lines += [_line(it.get("description")), "", _verdict_line(st)] + _result_line(st) + _md_field("비고", st.get("note"))
            auto = str(st.get("auto_summary") or "")
            if auto and auto != str(st.get("note") or ""):
                lines += _md_field("자동 점검 요약", auto)
            if st.get("locked"):
                lines.append("- 수동 판정 고정: 자동 점검 결과가 판정을 덮어쓰지 않음")
            std = item_standards(it, report.snap.get("standards"))
            mapping = [_standard_md(x) for x in [std["masvs"], *std["maswe"], *std["mastg"], *std["mtop10"]] if x]
            if mapping:
                lines.append(f"- 표준 매핑: {'; '.join(mapping)}")
            if it.get("refs"):
                lines.append(f"- 참고: {', '.join(it['refs'])}")
            lines += _history_lines(st) + pinned_lines(st) + [""]
        if "evidence" in parts and st.get("evidence"):
            lines += _evidence_block(st["evidence"])
    return [f"## {RECORD_HEADINGS[parts]}", "", "취약, 확인필요, 오류 항목을 체크리스트 순서로 적음.", ""] + lines if lines else []


def _has_record(st: dict[str, Any]) -> bool:
    """수동 점검표의 항목에 옮겨 적을 기록이 있는지: 점검자가 남긴 것이나 나온 것이 있는 점검의 결과. 없으면 점검표의 한 줄이 전부이다."""
    quiet = findings.quiet_rows(st)
    seen = any(isinstance(row, dict) and name not in quiet and row.get("status") != RESULT_SKIP for name, row in _dict(st.get("results")).items())
    return seen or bool(st.get("locked") or st.get("note_manual") or st.get("pinned"))


SECTION_LINES: dict[str, Callable[[_Report], list[str]]] = {
    "summary": _summary_lines,
    "fail": _fail_lines,
    "review": _review_lines,
    "checklist": _checklist_lines,
    "pass": _pass_lines,
    "manual": _manual_lines,
    "items": _item_table_lines,
    "environment": lambda report: environment_lines(report.snap.get("environment")) + artifact_lines(report.snap.get("artifact")),
    "hooks": lambda report: hooks_lines(report.snap.get("hooks"), report.snap.get("ts")),
    "traffic": lambda report: traffic_lines(report.snap.get("traffic"), report.snap["items"], platform=report.platform),
    "dumps": lambda report: dump_lines(report.snap.get("dump_list")),
}


def render_markdown(snap: dict[str, Any], sections: str | Iterable[str] | None = None) -> str:
    """Markdown 보고서. sections 는 넣을 절의 id (SECTIONS 의 열쇠, 쉼표로 이은 글이나 목록, None 이면 전체). 모르는 id 는 ValueError.
    원문 값 안내는 어떤 절을 골라도 맨 위에 남는다. 스냅샷에 자료가 없는 절(후킹·트래픽·덤프 등)은 빠진다."""
    report = _Report(snap, _platform(snap), section_ids(sections))
    lines = _header_lines(report)
    for name, render in SECTION_LINES.items():
        if name in report.sections:
            lines += render(report)
    if report.records:                                 # 같은 항목의 판정 기록과 증적은 한곳에 모은다
        lines += _record_lines(report)
    return escape_controls("\n".join(lines))           # 비고·요약·라벨에 섞인 제어 문자까지 문서 전체에서 표기로 바꾼다


def report_dict(snap: dict[str, Any]) -> dict[str, Any]:
    """JSON 리포트 구조 (dict). render_json 은 이를 직렬화한다. 근거와 증적은 Markdown 과 달리 줄이지 않고 전부 담는다."""
    standards_table = snap.get("standards") or {}
    platform = _platform(snap)
    items_out = []
    for it in snap.get("items", []):
        st = it.get("state") or {}
        status = st.get("status", "pending")
        brief = findings.payload(it, st, platform)
        items_out.append({
            "id": it["id"],
            "group": it.get("group"),
            "group_title": it.get("group_title") or it.get("group"),
            "title": it.get("title"),
            "headline": brief["headline"],
            "suspect": brief["suspect"],                     # 확인필요 가운데 의심할 근거가 있는 항목
            "lane": brief["lane"],                           # 보이는 곳: result(결과) 또는 manual(수동 점검표)
            "finding_count": brief["finding_count"],         # 의심 근거의 수. 수동 점검표의 항목에서는 자동으로 찾은 단서
            "order": brief["order"],                         # 먼저 고칠 순서 (작은 값이 먼저)
            "severity": it.get("severity"),
            "severity_ko": SEVERITY_KO.get(it.get("severity"), it.get("severity")),
            "method": it.get("method"),
            "method_ko": METHOD_KO.get(it.get("method"), it.get("method")),
            "platform": list(it.get("platform") or []),
            "status": status,
            "status_ko": STATUS_KO.get(status, status),
            "locked": bool(st.get("locked")),
            "note": st.get("note") or "",
            "note_manual": bool(st.get("note_manual")),
            "auto_summary": st.get("auto_summary") or "",
            "findings": findings.rows(it, st, limit=sys.maxsize),
            "explain": knowledge.explain(str(it["id"]), platform),
            "evidence": list(st.get("evidence") or []),
            "results": st.get("results") or {},
            "updated_at": st.get("updated_at"),
            "updated_by": st.get("updated_by") or "",
            "evaluated_at": st.get("evaluated_at"),          # 자동 점검 마지막 실행 시각 (결과가 같아도 실행마다 갱신, D14)
            "history": list(st.get("history") or []),
            "pinned": [p for p in (st.get("pinned") or []) if isinstance(p, dict)],
            "checks": [c.get("name") if isinstance(c, dict) else str(c) for c in (it.get("checks") or [])],
            "standards": item_standards(it, standards_table),
            "tags": list(it.get("tags") or []),
            "refs": list(it.get("refs") or []),
        })
    return {
        "format": REPORT_FORMAT,
        "format_version": REPORT_FORMAT_VERSION,
        "generated_at": snap.get("ts"),
        "warning": RAW_VALUES_WARNING,
        "project": snap.get("project"),
        "target": snap.get("target") or {},
        "backend": snap.get("backend"),
        "device": snap.get("device"),
        "environment": snap.get("environment"),
        "artifact": snap.get("artifact"),
        "engine": snap.get("engine"),
        "hooks": snap.get("hooks") if isinstance(snap.get("hooks"), dict) else None,
        "traffic": traffic_report(snap.get("traffic"), snap.get("items") or []),
        "dumps": snap.get("dump_list"),
        "manual": snap.get("manual"),
        "checklist": snap.get("checklist") or {},
        "standards_versions": {"masvs": "v2.1.0", "maswe": "v1.0.0", "mastg": "v2.0.0", "mobile_top10": "2024"},
        "summary": snap.get("summary") or {},
        "standards": standards_table,
        "items": items_out,
    }


def render_json(snap: dict[str, Any]) -> str:
    """스냅샷을 JSON 리포트 문자열로 직렬화한다 (UTF-8, 들여쓰기 2)."""
    return json.dumps(report_dict(snap), ensure_ascii=False, indent=2)
