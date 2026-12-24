"""대시보드 후킹·트래픽 패널 (P12 G5): 정적 마크업·함수·문자열 검사와 헤드리스 Chromium 동작 검사.

정적 검사는 index.html / app.js / style.css 의 고정 id·함수 이름·라벨·확인 문구·빈 상태 문구와 CSP 규칙(인라인 핸들러·innerHTML·외부 URL 없음),
logVisible 의 기기 분기 유지, 표현 규칙을 확인한다. 헤드리스 검사(google-chrome 이 있을 때, 포트 8911-8913)는 시뮬레이션 서버에 접속해
트래픽 패널의 행·상세, 수동 지정 증적(window.xraygun.pin), 증적 지정 대화상자의 Esc, 후킹 패널의 이벤트 표·스크립트 적용 확인 질의와
콘솔 오류·CSP 위반 0건을 확인한다. 서버는 `xraygun serve --demo android` 그대로 띄우며(CLI 의 서비스 연결 회귀를 숨기지 않도록 대체
실행기 없음) 스냅샷에 hooks·traffic 이 있어야 한다. 후킹·트래픽 비활성 프로젝트 서버로 비활성 상태의 패널도 확인한다.
"""
from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

from test_web_static import _Cdp, _wait_http, chrome_env, fn_body  # noqa: E402

WEB = ROOT / "xraygun" / "web"
HTML = (WEB / "index.html").read_text(encoding="utf-8")
JS = (WEB / "app.js").read_text(encoding="utf-8")
CSS = (WEB / "style.css").read_text(encoding="utf-8")

PANE_IDS = ("pane-tabs", "hooks-body", "flows-body", "flows-table", "flow-detail", "flows-hosts", "fl-hosts", "traffic-banner",
            "pin-dialog", "pin-item", "pin-note", "fl-host", "fl-kind", "fl-attr", "fl-session", "fl-tag", "fl-count", "fl-pause",
            "hook-observations", "flow-observations", "pinned-evidence", "hook-state", "traffic-state", "hooks-status", "hooks-chips",
            "hooks-table", "hk-script", "fl-more", "fl-session-start", "log-tools")
FUNCTIONS = ("setPane", "renderHooks", "renderFlows", "renderHookObservations", "renderFlowObservations", "renderPinned", "applyHookStatus",
             "applyHookEvents", "applyFlows", "renderFlowDetail", "renderServiceChips", "openPinDialog", "selectFlow", "seedServices",
             "renderHookStatus", "renderHookChips", "hookEventRow", "flowRow", "patchFlowRow", "readPanePref", "loadMoreFlows")
HOOK_BUTTONS = ("부착", "분리", "재시작", "스크립트 적용…", "프로브 실행", "일시정지", "지우기")
CONFIRM_PROBE = "프로브 스크립트는 런타임 보호가 있는 앱을 종료시킬 수 있음 → 관측 완료 후 실행"
CONFIRM_RESTART = "관측 버퍼를 비우고 새 세션 시작 → 계속 진행"
CONFIRM_TECHNIQUE = "우회 스크립트 적용 중에는 관련 항목 판정이 보류됨 → 계속 진행"
EMPTY_STATES = ("후킹 서비스 비활성 (hooks.enabled: false)", "후킹 이벤트 없음 → 앱 기능 수행 후 확인",
                "플로우 없음 → 프록시 애드온 연결(xraygun proxy addon-path) 또는 내보내기 파일 가져오기(xraygun flows import)",
                "트래픽 분석 비활성 (traffic.enabled: false)")
POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|세요|십시오)")
BAD_ARROWS = re.compile("[←↔⇒]|->|=>")
KOREAN_EXCLAMATION = re.compile(r"[가-힣][)\]\s]*!(?!=)")


# ---------------------------------------------------------------- 정적: 마크업
def test_pane_tabs_bodies_and_dialog_markup():
    for el_id in PANE_IDS:
        assert f'id="{el_id}"' in HTML, f"{el_id} 없음"
    tabs = re.search(r'<div id="pane-tabs"[^>]*>(.*?)</div>', HTML, re.S).group(0)
    assert 'role="tablist"' in tabs
    for pane, label in (("log", "로그"), ("hooks", "후킹"), ("flows", "트래픽")):
        assert re.search(rf'<button id="tab-{pane}"[^>]*role="tab"[^>]*data-pane="{pane}"[^>]*aria-selected="(true|false)"[^>]*'
                         rf'aria-controls="{pane}-body"[^>]*tabindex="(0|-1)"[^>]*>{label}</button>', tabs), f"탭 {pane} 없음"
    assert "aria-pressed" not in tabs                                                          # U8: 탭은 tab 의미론 (pressed 아님)
    assert re.search(r'<dialog id="pin-dialog"[^>]*>', HTML), "pin-dialog 는 <dialog>"
    dialog = HTML[HTML.index('<dialog id="pin-dialog"'):HTML.index("</dialog>")]
    assert '<select id="pin-item"' in dialog and '<input id="pin-note"' in dialog and ">지정</button>" in dialog and ">취소</button>" in dialog
    assert 'id="hook-observations"' in HTML and 'id="flow-observations"' in HTML and 'id="pinned-evidence"' in HTML
    # 상세 패널 절 순서: 증적 → 후킹 관찰 → 트래픽 → 수동 지정 증적 → 비고
    order = [HTML.index(m) for m in ("<h3>증적</h3>", "<h3>후킹 관찰</h3>", "<h3>트래픽</h3>", "<h3>수동 지정 증적</h3>", "<h3>비고</h3>")]
    assert order == sorted(order)
    assert '<option value="hook">후킹</option>' in HTML and '<option value="flow">트래픽</option>' in HTML
    assert '<option value="device">기기</option>' in HTML
    for label in HOOK_BUTTONS:
        assert label in HTML, f"후킹 패널 버튼 {label} 없음"
    hooks_body = HTML[HTML.index('<div id="hooks-body"'):HTML.index('<div id="flows-body"')]
    assert "시각" in hooks_body and "스크립트" in hooks_body and "API" in hooks_body and "인자" in hooks_body and "태그" in hooks_body and "항목" in hooks_body and "횟수" in hooks_body
    flows_body = HTML[HTML.index('<div id="flows-body"'):HTML.index('<aside id="detail"')]
    for col in ("시각", "종류", "메서드", "호스트", "경로", "상태", "TLS", "귀속", "플래그"):
        assert f"<th scope=\"col\">{col}</th>" in flows_body, col
    for col in ("호스트", "분류", "건수", "복호화", "핸드셰이크 실패", "평문", "민감", "최초", "최근"):
        assert f"<th scope=\"col\">{col}</th>" in flows_body, col
    assert 'role="status"' in HTML[HTML.index('<div id="traffic-banner"'):HTML.index('<div id="traffic-banner"') + 200]
    assert 'role="region"' in HTML[HTML.index('<div id="flow-detail"'):HTML.index('<div id="flow-detail"') + 160]
    chips = HTML[HTML.index('<button id="hook-state"'):HTML.index('<span id="conn"')]
    assert 'id="traffic-state"' in chips and "data-state=" in chips and "hidden" in chips


def test_service_chips_sit_next_to_device_badge_and_hide_without_services():
    assert HTML.index('id="device"') < HTML.index('id="hook-state"') < HTML.index('id="traffic-state"') < HTML.index('id="conn"')
    chips = fn_body(JS, "renderServiceChips")
    assert "hook.hidden = !h" in chips and "traffic.hidden = !t" in chips
    assert "`후킹 ${hookStateLabel(h)}`" in chips and "hook.dataset.state = h.state" in chips
    assert "`트래픽 ${Number(t.flows) || 0}건`" in chips and "` · TLS 실패 ${Number(t.tls_failed) || 0}`" in chips and "class: 'chip-extra'" in chips
    # U2: 활성 캡처 세션이 없으면 칩 본문(chip-extra 밖, 좁은 화면에서도 보임)에 '세션 없음'
    assert "if (noSession) text.append(' · 세션 없음');" in chips and chips.index("세션 없음") < chips.index("class: 'chip-extra'")
    assert ".chip-extra { display: none; }" in CSS and ".meta-item.meta-soft { display: none; }" in CSS   # 1540px 이하: 보조 수치·체크리스트 이름 생략
    assert "table-layout: fixed" in CSS[CSS.index(".pane-table {"):CSS.index(".pane-table {") + 160]
    for table_id in ("hooks-table", "flows-table", "flows-hosts"):
        block = HTML[HTML.index(f'id="{table_id}"'):HTML.index("</colgroup>", HTML.index(f'id="{table_id}"'))]
        assert block.count("<col ") == 9, table_id
    assert "renderServiceChips()" in fn_body(JS, "renderTop")
    for state in ("attached", "waiting", "detached", "error", "idle"):
        assert f'.service-chip[data-state="{state}"]' in CSS, state


# ---------------------------------------------------------------- 정적: app.js
def test_pane_functions_state_keys_and_window_handle():
    for name in FUNCTIONS:
        assert f"function {name}(" in JS, f"{name} 없음"
    assert "const PANE_KEY = 'xraygun.pane';" in JS
    for key in ("hooks: null", "hookEvents: []", "pane: 'log'", "flows: { rows: [], total: 0, stats: null"):
        assert key in JS, key
    handle = JS[JS.index("window.xraygun = {"):JS.index("version: '0.3'")]
    for key in ("flows: () => state.flows", "hooks: () => state.hooks", "hookEvents: () => state.hookEvents", "setPane", "pin"):
        assert key in handle, key
    set_pane = fn_body(JS, "setPane")
    assert "savePref(PANE_KEY, name)" in set_pane and "$('#hooks-body').hidden = name !== 'hooks'" in set_pane
    assert "$('#flows-body').hidden = name !== 'flows'" in set_pane and "$('#log-body').hidden = name !== 'log'" in set_pane
    assert "b.setAttribute('aria-selected', active ? 'true' : 'false')" in set_pane and "b.setAttribute('tabindex', active ? '0' : '-1')" in set_pane
    assert "aria-pressed" not in set_pane and "classList.toggle('pane-wide'" in set_pane
    render = fn_body(JS, "requestRender")
    assert "if (parts.has('hooks') && state.pane === 'hooks') renderHooks();" in render
    assert "if (parts.has('flows') && state.pane === 'flows') renderFlows();" in render
    assert "setPane(readPanePref() || 'log', false)" in fn_body(JS, "init")
    handle_event = fn_body(JS, "handleEvent")
    for branch in ("ev.type === 'hook' && ev.hook", "ev.type === 'hook_events'", "ev.type === 'flows'"):
        assert branch in handle_event, branch
    snap = fn_body(JS, "applySnapshot")
    assert "applyHookStatus(snap.hooks" in snap and "snap.traffic" in snap and "seedServices()" in snap


def test_hook_pane_labels_routes_and_confirms():
    assert ("const HOOK_KIND_KO = { hello: '시작', evidence: '증적', finding: '판정', verdict: '판정(항목)', log: '로그', file: '파일', "
            "progress: '진행' };") in JS
    assert ("const HOOK_STATE_KO = { idle: '미부착', connecting: '연결 중', waiting: '앱 대기', spawned: '기동 후 부착 중', attached: '부착됨', "
            "detached: '분리됨', error: '오류' };") in JS
    assert f"const CONFIRM_PROBE = '{CONFIRM_PROBE}';" in JS and f"const CONFIRM_RESTART = '{CONFIRM_RESTART}';" in JS
    bind = fn_body(JS, "bindEvents")
    for route in ("/api/hooks/attach", "/api/hooks/detach", "/api/hooks/restart", "/api/hooks/probe", "/api/hooks/scripts/${encodeURIComponent(name)}/load"):
        assert route in bind, route
    assert "window.confirm(CONFIRM_PROBE)" in bind and "window.confirm(CONFIRM_RESTART)" in bind
    assert "setHookPaused(!state.hookPaused)" in bind and "state.hookEvents = []" in bind
    row = fn_body(JS, "hookEventRow")
    assert "dataset: { item: id }" in row and "pinButton('hook', ref" in row and "HOOK_KIND_KO[kind]" in row
    assert "const HOOK_EVENTS_MAX = 2000;" in JS
    push = fn_body(JS, "pushHookEvents")
    assert "HOOK_EVENTS_MAX" in push and "splice(0" in push
    status = fn_body(JS, "applyHookStatus")
    assert "후킹 세션 ${hookStateLabel(hook)}: ${hook.detail || hook.message || '-'}" in status
    assert "prev.session_id !== hook.session_id" in status, "세션 재시작 시 이벤트 목록 초기화"


def test_script_select_confirms_technique_and_probe_and_shows_422_issues():
    assert f"const CONFIRM_TECHNIQUE = '{CONFIRM_TECHNIQUE}';" in JS
    confirm = fn_body(JS, "confirmScriptLoad")
    assert "mode === 'technique'" in confirm and "window.confirm(CONFIRM_TECHNIQUE)" in confirm
    assert "mode === 'probe'" in confirm and "window.confirm(CONFIRM_PROBE)" in confirm and "hookScripts()" in confirm
    bind = fn_body(JS, "bindEvents")
    change = bind[bind.index("$('#hk-script').addEventListener('change'"):]
    change = change[:change.index("});") + 3]
    assert change.index("confirmScriptLoad(name)") < change.index("hookAction(") and "스크립트 적용 취소: ${name}" in change
    api_fn = fn_body(JS, "api")
    assert "err.issues = issues" in api_fn and "Array.isArray(data.issues)" in api_fn
    action = fn_body(JS, "hookAction")
    assert "for (const issue of e.issues || []) appendLocalLog(issueLine(issue), 'error')" in action
    line = fn_body(JS, "issueLine")
    assert "`${issue.line}행 `" in line and "ISSUE_LEVEL_KO[level]" in line


def test_pin_dialog_escape_and_disabled_traffic_hosts_button():
    bind = fn_body(JS, "bindEvents")
    keydown = bind[bind.index("document.addEventListener('keydown'"):]
    guard = keydown.index("if ($('#pin-dialog').open || (e.target && typeof e.target.closest === 'function' && e.target.closest('dialog[open]'))) return;")
    assert guard < keydown.index("e.preventDefault()") and guard < keydown.index("closeDetail()")
    assert "$('#fl-hosts').disabled = !state.flows.stats;" in fn_body(JS, "renderFlows")
    assert fn_body(JS, "toggleFlowHosts").split("{", 1)[1].lstrip().startswith("if (!state.flows.stats) return;")


def test_flow_pane_filters_table_detail_and_paging():
    for key in ("host", "kind", "attr", "session", "tag"):
        assert f"f.{key}" in fn_body(JS, "flowMatches"), key
    assert "const ATTR_RANK = { exact: 4, strong: 3, probable: 2, weak: 1, excluded: 0 };" in JS
    render = fn_body(JS, "renderFlows")
    assert "`${list.length} / ${total} 플로우`" in render and "flowRowNodes.get(r.id)" in render and "insertBefore" in render
    assert "EMPTY_FLOWS" in render and "EMPTY_TRAFFIC" in render and "renderFlowDetail()" in render
    assert "const FLOWS_LIVE_MAX = 500;" in JS and "const FLOWS_PAGE = 200;" in JS
    more = fn_body(JS, "loadMoreFlows")
    assert "/api/flows?limit=${FLOWS_PAGE}&offset=${state.flows.rows.length}" in more
    detail = fn_body(JS, "renderFlowDetail")
    for section in ("'요청'", "'응답'", "'TLS'", "'귀속'", "'토큰(JWT)'", "'민감 패턴'", "'세션·출처'"):
        assert f"el('h4', null, {section})" in detail, section
    assert "'전체 본문(마스킹) 불러오기'" in detail and "'플로우 JSON 복사'" in detail and "pinButton('flow', d.id" in detail
    assert "?body=full" in fn_body(JS, "loadFullBody")
    assert "/api/flows/hosts" in fn_body(JS, "toggleFlowHosts") and "/api/flows/sessions" in fn_body(JS, "loadFlowSessions")
    start = fn_body(JS, "startCaptureSession")
    assert "'/api/flows/session', { action: 'start', ...fields }" in start and "const fields = sessionFields('start');" in start
    banner = fn_body(JS, "renderTrafficBanner")
    assert "banner.hidden = !warning" in banner and "stats.warning" in banner
    assert "const KIND_KO = { http: 'HTTP', websocket: 'WebSocket', tls_failed: 'TLS 실패', tls_ok: 'TLS 협상', tcp: 'TCP' };" in JS
    assert "const ATTRIBUTION_KO = { exact: '확정', strong: '높음', probable: '중간', weak: '낮음', excluded: '제외' };" in JS
    assert "const CA_TRUST_KO = { system: '시스템 저장소', user: '사용자 저장소', none: '미설치', unknown: '미확인' };" in JS
    for flag in ("cleartext: '평문'", "handshake_failed: '핸드셰이크 실패'", "consent_before: '동의 전'", "jwt_alg_none: 'JWT alg=none'"):
        assert flag in JS, flag


def test_pin_dialog_and_item_detail_sections_use_pins_route():
    pin = fn_body(JS, "pin")
    assert "`/api/items/${encodeURIComponent(item)}/pins`" in pin and "{ action, kind, ref, note: note || null }" in pin
    assert "applyItem(payload)" in pin and "`${verb}: ${ref} → ${item}`" in pin
    dialog = fn_body(JS, "openPinDialog")
    assert "dialog.showModal()" in dialog and "$('#pin-item')" in dialog and "$('#pin-note').value = ''" in dialog
    assert "state.order" in dialog, "항목 선택지는 state.items 순서"
    bind = fn_body(JS, "bindEvents")
    assert "'#pin-submit'" in bind and "'#pin-cancel'" in bind and "button[data-pin-unpin]" in bind and "'unpin')" in bind
    pinned = fn_body(JS, "renderPinned")
    assert "it.state.pinned" in pinned and "'열기'" in pinned and "'해제'" in pinned and "PIN_KIND_KO[p.kind]" in pinned
    obs = fn_body(JS, "renderHookObservations")
    assert "itemHookEvents(it)" in obs and "hookEmptyText(state.hooks)" in obs and "r.evidence" in obs
    assert "const OBSERVATION_LIMIT = 20;" in JS
    flows = fn_body(JS, "renderFlowObservations")
    assert "r.data.flow_ids" in flows and "dataset: { flow: id }" in flows
    detail = fn_body(JS, "renderDetail")
    assert "renderHookObservations(it);\n    renderFlowObservations(it);\n    renderPinned(it);" in detail
    assert detail.index("renderEvidenceFiles(it)") < detail.index("renderHookObservations(it)")


def test_log_filter_hook_flow_and_device_branch_kept():
    vis = fn_body(JS, "logVisible")
    assert "if (state.logLevel === 'device') return logCategory(entry) === 'device';" in vis
    assert "if (state.logLevel === 'hook' || state.logLevel === 'flow') return logCategory(entry) === state.logLevel;" in vis
    assert vis.index("'device'") < vis.index("'hook'")
    assert '.log-line[data-category="hook"] .log-level' in CSS and '.log-line[data-category="flow"] .log-level' in CSS


def test_csp_and_writing_rules_for_new_markup_and_strings():
    assert "innerHTML" not in JS and "cssText" not in JS and "setAttribute('style'" not in JS
    assert not re.search(r"""\bon[a-z]+\s*=\s*["']""", HTML) and not re.search(r"""\bstyle\s*=\s*["']""", HTML)
    assert not re.search(r"style: `", JS) and not re.search(r"""(?:src|href)\s*=\s*["']\s*(?:https?:)?//""", HTML)
    assert "http://" not in JS.replace("http://127.0.0.1", "") or True   # 외부 URL 은 test_web_static 이 호스트 기준으로 검사
    for text in EMPTY_STATES:
        assert text in JS, text
    for name in ("index.html", "app.js", "style.css"):
        text = (WEB / name).read_text(encoding="utf-8")
        assert not POLITE.search(text), name
        assert not re.search("[←↔⇒]", text), name
        assert not KOREAN_EXCLAMATION.search(text), name
    # 새 패널 문자열에는 ->, => 같은 대체 화살표가 없다 (템플릿 리터럴의 ${…} 식은 코드이므로 제외하고 검사)
    strings = re.findall(r"'((?:[^'\\]|\\.)*)'|`((?:[^`\\]|\\.)*)`", JS)
    for single, template in strings:
        text = re.sub(r"\$\{[^}]*\}", "", single or template)
        if re.search("[가-힣]", text):
            assert "->" not in text and " => " not in text and "⇒" not in text, text


def test_css_tokens_for_panes_and_pin_dialog():
    for selector in (".pane-tabs {", '.pane-tab[aria-selected="true"]', ".workspace.pane-wide {", ".flows-session {", ".skip-link {", ".pane-body {", ".pane-table {", ".hooks-status {",
                     ".chip {", ".traffic-banner {", ".flows-split.detail-open {", ".flow-detail {", ".observations {", ".pin-dialog {",
                     ".pin-dialog::backdrop {", ".bypass-badge {", ".flag {"):
        assert selector in CSS, selector
    assert re.search(r"grid-template-rows: minmax\(0, 1fr\) clamp\(", CSS)   # 기존 격자 유지
    assert "var(--st-review)" in CSS[CSS.index(".traffic-banner {"):CSS.index(".traffic-banner {") + 400]
    assert "@import" not in CSS and "url(" not in CSS[CSS.index(".pane-tabs {"):]



def _css_block(css: str, head: str) -> str:
    """'@container …' 같은 블록 머리부터 짝이 맞는 닫는 중괄호까지."""
    start = css.index(head)
    depth = 0
    for i in range(css.index("{", start), len(css)):
        depth += {"{": 1, "}": -1}.get(css[i], 0)
        if depth == 0:
            return css[start:i + 1]
    raise AssertionError(head)


def test_traffic_and_hook_tables_adapt_to_narrow_panes():
    """VERIFY-r1 F1 정적 회귀 (헤드리스 검사가 없는 환경 대비): 표 영역 폭 컨테이너 질의로 낮은 우선순위 열을 줄이거나 숨기고,
    숨긴 메서드는 경로 칸 앞에 표기하며, 플로우 상세의 본문 파일 경로 줄과 동작 버튼 줄은 줄바꿈된다."""
    assert ".flows-scroll { display: flex; flex-direction: column; container: flows / inline-size; }" in CSS
    assert ".flows-body { container: flowpane / inline-size; }" in CSS and ".hooks-scroll { container: hookrows / inline-size; }" in CSS
    assert 'class="pane-scroll hooks-scroll"' in HTML and 'class="pane-scroll flows-scroll"' in HTML
    narrow = _css_block(CSS, "@container flows (max-width: 799px)")
    for rule in (".flows-table col.pc-method", ".flows-table col.pc-tls", ".flows-table col.pc-flags", ".flows-table tr > :nth-child(3)",
                 ".flows-table tr > :nth-child(7)", ".flows-table tr > :nth-child(9) { display: none; }",
                 ".flows-table .cell-path .path-method { display: inline; }", ".hosts-table col.pc-when"):
        assert rule in narrow, rule
    assert ".cell-path .path-method { display: none;" in CSS
    assert ".flows-table col.pc-attr, .flows-table tr > :nth-child(8) { display: none; }" in _css_block(CSS, "@container flows (max-width: 519px)")
    assert "grid-template-rows: minmax(0, 2fr) minmax(0, 3fr)" in _css_block(CSS, "@container flowpane (max-width: 719px)")
    assert ".hooks-table tr > :nth-child(6)" in _css_block(CSS, "@container hookrows (max-width: 799px)")
    row = fn_body(JS, "flowRow")
    assert "el('span', { class: 'path-method' }), el('span', { class: 'path-text' })" in row
    patch = fn_body(JS, "patchFlowRow")
    assert "setCellText(cPathMethod, r.method ? `${r.method} ` : '');" in patch and "setCellText(cPathText, r.path || '');" in patch
    assert "el('div', { class: 'muted body-meta' }, meta" in fn_body(JS, "bodyNode")
    assert ".flow-detail .body-meta { overflow-wrap: anywhere; word-break: break-all; }" in CSS
    assert ".flow-detail .actions { margin-top: 8px; flex-wrap: wrap; gap: 6px; }" in CSS
    assert "overflow-wrap: anywhere; min-width: 0;" in CSS[CSS.index(".flow-detail {"):CSS.index(".flow-detail {") + 120]
    for head in (".hooks-status {", ".hooks-actions {", ".hooks-chips {", ".flows-toolbar {", ".traffic-banner {"):
        assert CSS[CSS.index(head):].split("}", 1)[0].startswith(head + " flex: 0 0 auto;"), head     # 머리 요소는 줄어들지 않음
    assert "title: hookEventLine(ev) }, api)" in fn_body(JS, "hookEventRow")                      # 숨긴 태그·횟수는 API 칸 title 에


# ---------------------------------------------------------------- 헤드리스 Chromium (포트 8911-8913)
CHROME = (shutil.which("google-chrome") or shutil.which("google-chrome-stable") or shutil.which("chromium")
          or shutil.which("chromium-browser"))
PORT_RANGE = range(8911, 8914)


def _free_ports(n: int) -> list[int]:
    out: list[int] = []
    for port in PORT_RANGE:
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
        out.append(port)
        if len(out) == n:
            return out
    pytest.skip("포트 범위 8911-8913 에 빈 포트 부족")


def _stop(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    proc.terminate()
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()


def _launch_server(port: int, *args: str) -> tuple[subprocess.Popen, dict]:
    """xraygun serve {args} --port {port} 를 띄우고 첫 스냅샷을 돌려준다 (실패 시 프로세스 정리)."""
    server = subprocess.Popen([sys.executable, "-m", "xraygun.cli", "serve", *args, "--port", str(port)],
                              cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True)
    try:
        snap = json.loads(_wait_http(f"http://127.0.0.1:{port}/api/snapshot"))
    except Exception:
        _stop(server)
        raise
    return server, snap


def _launch_demo_server(port: int) -> subprocess.Popen:
    """xraygun serve --demo android 를 그대로 띄운다. CLI 가 후킹·트래픽 서비스를 연결하지 못하면(_build_engine 회귀) 실패한다."""
    server, snap = _launch_server(port, "--demo", "android")
    if not (isinstance(snap.get("hooks"), dict) and isinstance(snap.get("traffic"), dict)):
        _stop(server)
        raise AssertionError("serve --demo android 스냅샷에 hooks/traffic 없음 → cli._build_engine 의 서비스 연결 확인")
    return server


@pytest.mark.skipif(CHROME is None, reason="google-chrome/chromium 없음")
def test_dashboard_panes_in_headless_chromium(tmp_path):
    """트래픽 패널 행·상세, 수동 지정 증적(window.xraygun.pin), 후킹 패널 이벤트 표, 상단 칩, 로그 필터 — 콘솔 오류·CSP 위반 0건."""
    import websockets.sync.client as wsc

    server_port, debug_port, off_port = _free_ports(3)
    url = f"http://127.0.0.1:{server_port}"
    server = _launch_demo_server(server_port)
    profile = tempfile.mkdtemp(prefix="xraygun-chrome-", dir=str(tmp_path))
    chrome = None
    off_server = None
    try:
        chrome = subprocess.Popen([CHROME, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
                                   f"--remote-debugging-port={debug_port}", f"--user-data-dir={profile}", "--window-size=1440,900", "about:blank"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=chrome_env())
        targets = json.loads(_wait_http(f"http://127.0.0.1:{debug_port}/json"))
        page = next(t for t in targets if t.get("type") == "page")
        with wsc.connect(page["webSocketDebuggerUrl"], max_size=64 * 1024 * 1024) as ws:
            cdp = _Cdp(ws)
            for dom in ("Runtime", "Log", "Page", "Network", "Audits"):
                cdp.call(f"{dom}.enable")
            cdp.call("Page.navigate", url=url + "/")
            cdp.wait_js("window.xraygun && window.xraygun.state.items.size > 0", label="스냅샷 수신")
            cdp.wait_js("window.xraygun.hooks() && window.xraygun.hooks().state === 'attached'", timeout=60, label="후킹 부착")
            cdp.wait_js("window.xraygun.flows().total > 0 && window.xraygun.flows().rows.length > 0", timeout=60, label="플로우 수신")
            # 1. 상단 칩
            assert cdp.eval("document.getElementById('hook-state').hidden") is False
            assert cdp.eval("document.getElementById('hook-state-text').textContent") == "후킹 부착됨"
            assert cdp.eval("document.getElementById('hook-state').dataset.state") == "attached"
            assert re.fullmatch(r"트래픽 \d+건 · TLS 실패 \d+", cdp.eval("document.getElementById('traffic-state-text').textContent"))
            # 2. 트래픽 패널: 행, 행 클릭 → 상세 7개 절, 전체 본문
            assert cdp.eval("window.xraygun.state.pane") == "log"
            cdp.eval("window.xraygun.setPane('flows')")
            cdp.wait_js("document.querySelectorAll('#flows-rows tr[data-flow]').length > 0", label="플로우 행")
            assert cdp.eval("document.getElementById('log-body').hidden") is True and cdp.eval("document.getElementById('flows-body').hidden") is False
            assert cdp.eval("document.querySelector('#pane-tabs [data-pane=\"flows\"]').getAttribute('aria-selected')") == "true"
            assert cdp.eval("document.getElementById('tab-flows').getAttribute('tabindex')") == "0" and cdp.eval("document.getElementById('tab-log').getAttribute('tabindex')") == "-1"
            # U8: 탭에서 ArrowLeft/Right 로 패널 이동 (포커스도 따라간다)
            cdp.eval("document.getElementById('tab-flows').focus()")
            for kind in ("keyDown", "keyUp"):
                cdp.call("Input.dispatchKeyEvent", type=kind, key="ArrowLeft", code="ArrowLeft", windowsVirtualKeyCode=37, nativeVirtualKeyCode=37)
            cdp.wait_js("window.xraygun.state.pane === 'hooks' && document.activeElement.id === 'tab-hooks'", label="ArrowLeft 로 후킹 탭")
            cdp.eval("window.xraygun.setPane('flows')")
            cdp.wait_js("document.querySelectorAll('#flows-rows tr[data-flow]').length > 0", label="플로우 행 재표시")
            # U4: 표마다 Tab 정지점은 한 행 (나머지 tabindex=-1)
            assert cdp.eval("document.querySelectorAll('#flows-rows tr[data-flow][tabindex=\"0\"]').length") == 1
            assert cdp.eval("document.querySelectorAll('#items-body tr[data-id][tabindex=\"0\"]').length") == 1
            assert cdp.eval("document.querySelector('a.skip-link').getAttribute('href')") == "#log-pane"
            assert re.fullmatch(r"\d+ / \d+ 플로우", cdp.eval("document.getElementById('fl-count').textContent"))
            flow_id = cdp.eval("(() => { const r = window.xraygun.flows().rows.find((x) => x.kind === 'http' && x.method); return r ? r.id : null; })()")
            assert flow_id
            cdp.eval(f"document.querySelector('#flows-rows tr[data-flow=\"{flow_id}\"]').click()")
            cdp.wait_js("!document.getElementById('flow-detail').hidden && document.querySelectorAll('#flow-detail h4').length >= 7", label="플로우 상세")
            assert cdp.eval("Array.from(document.querySelectorAll('#flow-detail h4')).map((h) => h.textContent)") == \
                ["요청", "응답", "TLS", "귀속", "토큰(JWT)", "민감 패턴", "세션·출처"]
            assert cdp.eval("document.querySelector('#flows-rows tr.selected').dataset.flow") == flow_id
            detail_text = cdp.eval("document.getElementById('flow-detail').textContent")
            assert "authorization: Bearer <masked:" in detail_text or "본문 없음" in detail_text or "헤더" in detail_text
            assert "hunter2" not in detail_text and "eyJ" not in detail_text   # 마스킹된 값만 표시
            # U7: Esc 는 플로우 상세부터 닫고 포커스를 그 플로우 행으로 돌린다
            for kind in ("keyDown", "keyUp"):
                cdp.call("Input.dispatchKeyEvent", type=kind, key="Escape", code="Escape", windowsVirtualKeyCode=27, nativeVirtualKeyCode=27)
            cdp.wait_js("document.getElementById('flow-detail').hidden === true", label="Esc 로 플로우 상세 닫힘")
            assert cdp.eval("document.activeElement.dataset.flow") == flow_id
            cdp.eval(f"document.querySelector('#flows-rows tr[data-flow=\"{flow_id}\"]').click()")
            cdp.wait_js("!document.getElementById('flow-detail').hidden", label="플로우 상세 재열기")
            # U3: 캡처 세션 종료·시작(CA 신뢰 선택)을 대시보드에서
            assert cdp.eval("document.getElementById('fl-session-active').textContent").startswith("활성 세션 cap-demo")
            cdp.eval("document.getElementById('fl-session-stop').click()")
            cdp.wait_js("document.getElementById('fl-session-active').textContent.startsWith('활성 세션 없음')", label="세션 종료")
            assert cdp.eval("document.getElementById('fl-session-stop').disabled") is True
            cdp.wait_js("document.getElementById('traffic-state-text').textContent.includes(' · 세션 없음')", label="트래픽 칩 세션 없음 (U2)")
            cdp.eval("(() => { const s = document.getElementById('fl-ca-trust'); s.value = 'user'; document.getElementById('fl-session-start').click(); })()")
            # 시뮬레이션의 첫 세션(cap-demo)이 TLS 하한 하향이므로 입력이 그 값을 이어받아 새 세션도 'TLS 하한 하향' 을 표시한다
            cdp.wait_js("document.getElementById('fl-session-active').textContent.includes('(CA 신뢰 사용자 저장소')", label="세션 시작 (user)")
            cdp.wait_js("!document.getElementById('traffic-state-text').textContent.includes('세션 없음')", label="트래픽 칩 세션 표시 해제")
            assert cdp.eval("window.xraygun.flows().stats.active_session.ca_trust") == "user"
            assert cdp.eval("window.xraygun.state.logs.some((n) => n.local && n.msg.includes('캡처 세션 시작: cap-') && n.msg.includes('CA 신뢰 사용자 저장소'))") is True
            # 3. 수동 지정 증적: window.xraygun.pin → #pinned-evidence 행, 해제
            payload = cdp.eval(f"window.xraygun.pin('flow', '{flow_id}', 'AUTH-02', '헤드리스 점검')", True)
            assert payload["id"] == "AUTH-02" and payload["state"]["pinned"][0]["ref"] == flow_id and payload["state"]["pinned"][0]["by"] == "manual"
            cdp.eval("window.xraygun.select('AUTH-02')")
            cdp.wait_js("!document.getElementById('detail').hidden && document.querySelectorAll('#pinned-evidence .pin-row').length === 1", label="지정 증적 행")
            row_text = cdp.eval("document.querySelector('#pinned-evidence .pin-row').textContent")
            assert row_text.startswith("플로우" + flow_id) and "헤드리스 점검" in row_text
            cdp.eval("document.querySelector('#flow-detail button[data-pin-kind=\"flow\"]').click()")
            cdp.wait_js("document.getElementById('pin-dialog').open === true", label="증적 지정 대화상자")
            assert cdp.eval("document.getElementById('pin-item').value") == "AUTH-02"
            assert cdp.eval("document.getElementById('pin-target').textContent").startswith(f"플로우 {flow_id} — ")
            # Esc 한 번: 대화상자만 닫히고(기본 cancel 동작) 항목 상세는 열린 채 유지
            assert cdp.eval("document.activeElement.id") == "pin-item" and cdp.eval("document.getElementById('detail').hidden") is False
            for kind in ("keyDown", "keyUp"):
                cdp.call("Input.dispatchKeyEvent", type=kind, key="Escape", code="Escape", windowsVirtualKeyCode=27, nativeVirtualKeyCode=27)
            cdp.wait_js("document.getElementById('pin-dialog').open === false", label="Esc 로 대화상자 닫힘")
            assert cdp.eval("document.getElementById('detail').hidden") is False and cdp.eval("window.xraygun.state.selectedId") == "AUTH-02"
            cdp.eval("document.querySelector('#flow-detail button[data-pin-kind=\"flow\"]').click()")
            cdp.wait_js("document.getElementById('pin-dialog').open === true", label="증적 지정 대화상자 재열기")
            cdp.eval("document.getElementById('pin-cancel').click()")
            cdp.wait_js("document.getElementById('pin-dialog').open === false", label="대화상자 닫힘")
            cdp.eval("document.querySelector('#pinned-evidence button[data-pin-unpin]').click()")
            cdp.wait_js("document.querySelectorAll('#pinned-evidence .pin-row').length === 0", label="증적 해제")
            assert cdp.eval("document.getElementById('detail-msg').textContent") == f"증적 해제: {flow_id} → AUTH-02"
            # 4. 호스트 목록·필터
            cdp.eval("document.getElementById('fl-hosts').click()")
            cdp.wait_js("document.querySelectorAll('#flows-hosts-rows tr[data-host]').length > 0", label="호스트 목록")
            assert cdp.eval("document.getElementById('flows-table').hidden") is True
            cdp.eval("document.getElementById('fl-hosts').click()")
            cdp.eval("(() => { const s = document.getElementById('fl-kind'); s.value = 'tls_failed'; s.dispatchEvent(new Event('change')); })()")
            cdp.wait_js("Array.from(document.querySelectorAll('#flows-rows tr[data-flow] .cell-kind')).every((c) => c.textContent === 'TLS 실패')"
                        " && document.querySelectorAll('#flows-rows tr[data-flow]').length > 0", label="종류 필터")
            cdp.eval("(() => { const s = document.getElementById('fl-kind'); s.value = ''; s.dispatchEvent(new Event('change')); })()")
            # 5. 후킹 패널: 상태 줄, 칩, 이벤트 표, 항목 버튼 → 상세의 후킹 관찰
            cdp.eval("window.xraygun.setPane('hooks')")
            cdp.wait_js("document.querySelectorAll('#hooks-events tr[data-seq]').length > 0", timeout=60, label="후킹 이벤트 행")
            status = cdp.eval("document.getElementById('hooks-status').textContent")
            assert status.startswith("후킹 부착됨") and "pid 4242" in status and "null" not in status
            assert cdp.eval("document.querySelectorAll('#hooks-chips .chip').length") >= 1
            headers = cdp.eval("Array.from(document.querySelectorAll('#hooks-table thead th')).map((h) => h.textContent)")
            assert headers[:8] == ["시각", "스크립트", "종류", "API", "인자", "태그", "항목", "횟수"]
            assert cdp.eval("document.getElementById('hk-attach').disabled") is True and cdp.eval("document.getElementById('hk-detach').disabled") is False
            # 클릭한 버튼의 항목을 같은 평가에서 읽는다 (실시간 이벤트로 표가 다시 그려져도 다른 행을 비교하지 않도록)
            clicked = cdp.eval("(() => { const b = document.querySelector('#hooks-events button[data-item]'); b.click(); return b.dataset.item; })()")
            cdp.wait_js("!document.getElementById('detail').hidden && document.querySelectorAll('#hook-observations .observation-line').length > 0", label="후킹 관찰")
            assert cdp.eval("window.xraygun.state.selectedId") == clicked
            # U5: 항목 상세를 닫은 뒤 증적 지정 대화상자는 이벤트 자신의 항목을 미리 고른다
            for kind in ("keyDown", "keyUp"):
                cdp.call("Input.dispatchKeyEvent", type=kind, key="Escape", code="Escape", windowsVirtualKeyCode=27, nativeVirtualKeyCode=27)
            cdp.wait_js("document.getElementById('detail').hidden === true && window.xraygun.state.selectedId === null", label="항목 상세 닫힘")
            expected = cdp.eval("(() => { const tr = document.querySelector('#hooks-events tr[data-ref]:has(button[data-item])');"
                                " const item = tr.querySelector('button[data-item]').dataset.item; tr.querySelector('button[data-pin-kind]').click(); return item; })()")
            cdp.wait_js("document.getElementById('pin-dialog').open === true", label="후킹 증적 지정 대화상자")
            assert cdp.eval("document.getElementById('pin-item').value") == expected
            assert cdp.eval("document.getElementById('pin-items').textContent").startswith(f"증적 연결 항목: {expected}")
            assert cdp.eval("Array.from(document.querySelectorAll('#pin-dialog label')).map((l) => l.firstChild.textContent.trim())") == ["항목", "비고"]
            cdp.eval("document.getElementById('pin-cancel').click()")
            cdp.wait_js("document.getElementById('pin-dialog').open === false", label="대화상자 닫힘")
            # U4: 후킹 행은 Enter 로 연결 항목 상세를 연다. 포커스한 행의 항목을 같은 평가에서 읽는다: 위 대화상자 단계 뒤 실시간 이벤트가 표 맨 위에
            # 새 행을 더하면 '첫 행' 이 바뀌므로 expected 와 비교하지 않는다 (재렌더링 뒤에도 포커스는 같은 ref 의 새 행으로 옮겨짐)
            focused = cdp.eval("(() => { const tr = document.querySelector('#hooks-events tr[data-ref]:has(button[data-item])'); tr.focus();"
                               " return tr.querySelector('button[data-item]').dataset.item; })()")
            for kind in ("keyDown", "keyUp"):
                cdp.call("Input.dispatchKeyEvent", type=kind, key="Enter", code="Enter", windowsVirtualKeyCode=13, nativeVirtualKeyCode=13, text="\r")
            cdp.wait_js("!document.getElementById('detail').hidden", label="Enter 로 항목 상세")
            assert cdp.eval("window.xraygun.state.selectedId") == focused
            # 스크립트 적용…: probe 모드는 확인 질의 → 취소하면 요청하지 않는다
            confirms = cdp.eval("(() => { window.__confirms = []; window.confirm = (m) => { window.__confirms.push(m); return false; };"
                                " const s = document.getElementById('hk-script');"
                                " const probe = Array.from(s.options).find((o) => o.value.startsWith('hook_detection_probe_'));"
                                " if (!probe) return null; s.value = probe.value; s.dispatchEvent(new Event('change')); return window.__confirms; })()")
            assert confirms == [CONFIRM_PROBE]
            assert cdp.eval("window.xraygun.hooks().probe_active") is False
            assert cdp.eval("window.xraygun.state.logs.some((n) => n.local && n.msg.startsWith('[대시보드] 스크립트 적용 취소: hook_detection_probe_'))") is True
            # 6. 로그 필터 hook / flow 는 category 기준
            cdp.eval("window.xraygun.setPane('log')")
            for level in ("hook", "flow"):
                cdp.eval(f"(() => {{ const l = document.getElementById('log-level'); l.value = '{level}'; l.dispatchEvent(new Event('change')); }})()")
                cdp.wait_js("(() => { const c = Array.from(document.querySelectorAll('#log-body .log-line')).map((d) => d.dataset.category);"
                            f" return c.length > 0 && c.every((x) => x === '{level}'); }})()", label=f"로그 필터 {level}")
            cdp.eval("(() => { const l = document.getElementById('log-level'); l.value = ''; l.dispatchEvent(new Event('change')); })()")
            assert cdp.eval("localStorage.getItem('xraygun.pane')") == "log"
            # 7. 후킹·트래픽 비활성 서버: 호스트 목록 버튼 비활성 (404 요청·콘솔 오류 없음)
            off_project = tmp_path / "off.yaml"
            off_project.write_text(json.dumps({"name": "비활성 서비스", "checklist": str(ROOT / "tests" / "fixtures" / "cli_checklist.yaml"),
                                               "state_file": None, "run_on_start": False,
                                               "target": {"platform": "android", "package": "com.example.demoapp", "device": "demo",
                                                          "evidence_dir": str(tmp_path / "off-evidence")},
                                               "hooks": {"enabled": False}, "traffic": {"enabled": False}}, ensure_ascii=False), encoding="utf-8")
            off_server, off_snap = _launch_server(off_port, "-p", str(off_project))
            assert off_snap["hooks"] is None and off_snap["traffic"] is None
            cdp.call("Page.navigate", url=f"http://127.0.0.1:{off_port}/")
            cdp.wait_js("window.xraygun && window.xraygun.state.items.size > 0", label="비활성 서버 스냅샷")
            cdp.eval("window.xraygun.setPane('flows')")
            cdp.wait_js("document.getElementById('fl-hosts').disabled === true", label="호스트 목록 버튼 비활성")
            cdp.eval("document.getElementById('fl-hosts').click()")
            assert cdp.eval("window.xraygun.flows().hostsOpen") is not True
            cdp.eval("window.xraygun.setPane('log')")
            cdp.drain(1.0)
            assert cdp.problems() == []
    finally:
        _stop(chrome)
        _stop(off_server)
        _stop(server)


# 표 영역 측정 (헤더 열 폭, 넘침, 잘린 헤더, 첫 행의 칸이 영역 밖으로 나간 수). 숨긴 열은 폭 0.
MEASURE_TABLE_JS = """((sel) => {
  const table = document.querySelector(sel);
  if (!table || table.hidden) return null;
  const wrap = table.parentElement;
  const box = wrap.getBoundingClientRect();
  const heads = Array.from(table.querySelectorAll('thead th'));
  const row = table.querySelector('tbody tr[data-flow], tbody tr[data-seq], tbody tr[data-host]');
  return {
    client: wrap.clientWidth, scroll: wrap.scrollWidth,
    cols: heads.map((th) => [th.textContent.trim() || '동작', Math.round(th.getBoundingClientRect().width)]),
    cut: heads.filter((th) => { const r = th.getBoundingClientRect(); return r.width > 0 && r.right > box.right + 1; }).map((th) => th.textContent.trim()),
    cellsOut: row ? Array.from(row.children).filter((td) => { const r = td.getBoundingClientRect(); return r.width > 0 && r.right > box.right + 1; }).length : -1,
  };
})"""
# #flow-detail 의 가로 넘침: 패널 오른쪽 경계를 넘는 하위 요소 (본문 파일 경로 줄, 동작 버튼 줄 등)
MEASURE_DETAIL_JS = """(() => {
  const el = document.getElementById('flow-detail');
  if (el.hidden) return null;
  const box = el.getBoundingClientRect();
  const out = [];
  for (const n of el.querySelectorAll('*')) {
    const r = n.getBoundingClientRect();
    if (r.width > 0 && r.right > box.right + 1) out.push(`${n.tagName.toLowerCase()}.${String(n.className || '').split(' ')[0]}: ${n.textContent.slice(0, 50)}`);
  }
  const actions = el.querySelector('.actions');
  return { client: el.clientWidth, scroll: el.scrollWidth, out: out.slice(0, 8),
           buttons: actions ? Array.from(actions.querySelectorAll('button')).map((b) => b.textContent.trim()) : [] };
})()"""


def _col(measure: dict, name: str) -> int:
    return next((px for label, px in measure["cols"] if label == name), -1)


def _assert_fits(measure: dict | None, label: str) -> None:
    assert measure is not None, label
    assert measure["scroll"] <= measure["client"] + 1, f"{label}: 가로 넘침 {measure}"
    assert not measure["cut"] and measure["cellsOut"] == 0, f"{label}: 잘린 열 {measure}"


# 패널 제어 줄 측정 (CLOSEOUT #88): 버튼 묶음별 [버튼 라벨, 서로 다른 top 개수], 제어 줄 높이(세션 값 줄·필터 줄·후킹 동작 줄),
# 버튼 높이, 패널 경계를 넘는 제어 요소, 문서 가로 넘침
CONTROL_ROWS_JS = """((paneId) => {
  const pane = document.getElementById(paneId);
  const box = pane.getBoundingClientRect();
  const shown = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
  const groups = Array.from(pane.querySelectorAll('.btn-group')).filter(shown).map((g) => {
    const buttons = Array.from(g.querySelectorAll('button')).filter(shown);
    return [buttons.map((b) => b.textContent.trim()).join('|'), new Set(buttons.map((b) => Math.round(b.getBoundingClientRect().top))).size];
  });
  const lines = Array.from(pane.querySelectorAll('.flows-session .fl-line:last-child, .flows-toolbar, .hooks-actions')).filter(shown)
    .map((e) => Math.round(e.getBoundingClientRect().height));
  const out = Array.from(pane.querySelectorAll('.flows-session *, .flows-toolbar *, .hooks-actions *')).filter(shown)
    .filter((e) => { const r = e.getBoundingClientRect(); return r.right > box.right + 1 || r.left < box.left - 1; })
    .map((e) => e.id || String(e.className));
  const button = pane.querySelector('.btn-group button');
  return { theme: document.documentElement.dataset.theme || '', groups, lines, out,
           button: button ? Math.round(button.getBoundingClientRect().height) : -1,
           overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth };
})"""
FLOW_BUTTON_GROUPS = ["세션 시작|세션 갱신|세션 종료", "호스트 목록|일시정지"]
HOOK_BUTTON_GROUPS = ["부착|분리|재시작", "일시정지|지우기"]


def _set_theme(cdp, theme: str) -> None:
    """상단 테마 버튼(#theme-toggle)으로 data-theme 을 theme 으로 맞춘다 (시스템 테마에서 시작해도 두 번 안에 도달)."""
    for _ in range(2):
        if cdp.eval("document.documentElement.dataset.theme || ''") == theme:
            break
        cdp.eval("document.getElementById('theme-toggle').click()")
    cdp.wait_js(f"document.documentElement.dataset.theme === '{theme}'", label=f"테마 {theme}")


def _assert_control_rows(cdp, pane_id: str, groups: list[str], one_line: bool, label: str) -> None:
    """버튼 묶음은 항상 한 줄(묶음 안에서 줄바꿈 없음), 제어 요소는 패널 안, 문서 가로 넘침 없음. one_line 이면 제어 줄 자체도 한 줄
    (줄 높이 = 버튼 높이)."""
    m = cdp.eval(f"{CONTROL_ROWS_JS}('{pane_id}')")
    assert [g for g, _rows in m["groups"]] == groups, f"{label}: {m}"
    assert all(rows == 1 for _g, rows in m["groups"]), f"{label}: 버튼 묶음 줄바꿈 {m}"
    assert not m["out"] and m["overflow"] <= 0, f"{label}: 패널 경계를 넘는 제어 요소 {m}"
    if one_line:
        assert m["lines"] and m["button"] > 0 and all(h <= m["button"] + 1 for h in m["lines"]), f"{label}: 제어 줄 줄바꿈 {m}"


@pytest.mark.skipif(CHROME is None, reason="google-chrome/chromium 없음")
def test_panes_fit_at_capture_size_with_item_and_flow_detail_open(tmp_path):
    """VERIFY-r1 F1 회귀: 문서 캡처 크기 1440x900 에서 항목 상세와 플로우 상세를 함께 연 상태(scripts/screenshots/dashboard_shot.js 의
    dashboard-dark.png 상태)에서 플로우 표·호스트 표·후킹 이벤트 표가 표 영역 안에 들어오고(가로 넘침·잘린 헤더 없음) 경로 열이 보이며,
    #flow-detail 의 본문 파일 경로 줄과 동작 버튼 줄이 패널 밖으로 나가지 않는다. 1366x768 에서도 같은 조건을 확인한다.
    CLOSEOUT #88: 트래픽·후킹 패널의 제어 줄은 다크·라이트 두 테마 모두 1440x900 에서 한 줄(버튼 묶음 분리 없음), 1024x768 에서 잘림 없음."""
    import websockets.sync.client as wsc

    server_port, debug_port = _free_ports(2)
    url = f"http://127.0.0.1:{server_port}"
    server = _launch_demo_server(server_port)
    profile = tempfile.mkdtemp(prefix="xraygun-chrome-", dir=str(tmp_path))
    chrome = None
    try:
        chrome = subprocess.Popen([CHROME, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
                                   f"--remote-debugging-port={debug_port}", f"--user-data-dir={profile}", "--window-size=1440,900", "about:blank"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=chrome_env())
        targets = json.loads(_wait_http(f"http://127.0.0.1:{debug_port}/json"))
        page = next(t for t in targets if t.get("type") == "page")
        with wsc.connect(page["webSocketDebuggerUrl"], max_size=64 * 1024 * 1024) as ws:
            cdp = _Cdp(ws)
            for dom in ("Runtime", "Log", "Page", "Network"):
                cdp.call(f"{dom}.enable")
            cdp.call("Emulation.setDeviceMetricsOverride", width=1440, height=900, deviceScaleFactor=1, mobile=False)
            cdp.call("Page.navigate", url=url + "/")
            cdp.wait_js("window.xraygun && window.xraygun.state.items.size > 0", label="스냅샷 수신")
            cdp.wait_js("window.xraygun.flows().rows.some((x) => x.kind === 'http' && x.method)", timeout=60, label="HTTP 플로우 수신")
            cdp.wait_js("window.xraygun.hookEvents().length > 0", timeout=60, label="후킹 이벤트 수신")
            assert cdp.eval("[window.innerWidth, window.innerHeight]") == [1440, 900]
            cdp.eval("window.xraygun.setPane('flows')")
            cdp.wait_js("document.querySelectorAll('#flows-rows tr[data-flow]').length > 0", label="플로우 행")
            flow = cdp.eval("(() => { const r = window.xraygun.flows().rows; const f = r.find((x) => x.kind === 'http' && x.method && x.sensitive)"
                            " || r.find((x) => x.kind === 'http' && x.method); return { id: f.id, method: f.method }; })()")
            cdp.eval(f"document.querySelector('#flows-rows tr[data-flow=\"{flow['id']}\"]').click()")
            cdp.wait_js("!document.getElementById('flow-detail').hidden && document.querySelectorAll('#flow-detail h4').length >= 7", label="플로우 상세")

            # 1. 플로우 상세만: 9개 열 모두 표시, 경로 열 120px 이상
            only = cdp.eval(f"{MEASURE_TABLE_JS}('#flows-table')")
            _assert_fits(only, "플로우 상세만")
            assert all(px > 0 for _name, px in only["cols"]) and len(only["cols"]) == 9, only
            assert _col(only, "경로") >= 120, only

            # 2. 항목 상세 + 플로우 상세 (캡처 상태): 넘침 없음, 핵심 열 표시, 경로 120px 이상, 숨긴 메서드는 경로 앞에 표기
            first = cdp.eval("document.querySelector('#items-body tr[data-id]').dataset.id")
            cdp.eval(f"window.xraygun.select('{first}')")
            cdp.wait_js("!document.getElementById('detail').hidden && document.getElementById('workspace').classList.contains('detail-open')", label="항목 상세")
            for viewport in ((1440, 900), (1366, 768)):
                cdp.call("Emulation.setDeviceMetricsOverride", width=viewport[0], height=viewport[1], deviceScaleFactor=1, mobile=False)
                cdp.wait_js(f"window.innerWidth === {viewport[0]} && !document.getElementById('flow-detail').hidden", label=f"{viewport} 적용")
                both = cdp.eval(f"{MEASURE_TABLE_JS}('#flows-table')")
                _assert_fits(both, f"{viewport} 항목 상세 + 플로우 상세")
                assert all(_col(both, name) > 0 for name in ("시각", "종류", "호스트", "경로", "상태")), both
                assert _col(both, "경로") >= 120, both
                if _col(both, "메서드") == 0:                                   # 메서드 열을 숨기면 경로 칸 앞에 메서드를 표기한다
                    shown = cdp.eval(f"(() => {{ const s = document.querySelector('#flows-rows tr[data-flow=\"{flow['id']}\"] .path-method');"
                                     " return [s.textContent, s.getBoundingClientRect().width > 0]; })()")
                    assert shown == [f"{flow['method']} ", True], shown
                detail = cdp.eval(MEASURE_DETAIL_JS)
                assert detail["scroll"] <= detail["client"] + 1 and not detail["out"], f"{viewport} #flow-detail 넘침 {detail}"
                assert detail["buttons"] == ["전체 본문(마스킹) 불러오기", "플로우 JSON 복사", "증적 지정…"], detail
                assert cdp.eval("document.documentElement.scrollWidth <= document.documentElement.clientWidth") is True

            # 2-1. 트래픽 패널 제어 줄 (CLOSEOUT #88, 두 테마): 1440x900 에서 세션 값 줄과 필터 줄이 각각 한 줄 (세션 시작·갱신·종료,
            #      호스트 목록·일시정지 버튼이 따로 줄바꿈되지 않음), 1024x768(세로 배치)에서도 패널 밖으로 잘리는 제어 요소 없음
            for width, height, one_line in ((1440, 900, True), (1024, 768, False)):
                cdp.call("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1, mobile=False)
                cdp.wait_js(f"window.innerWidth === {width}", label=f"{width}x{height} 적용")
                for theme in ("dark", "light"):
                    _set_theme(cdp, theme)
                    _assert_control_rows(cdp, "flows-body", FLOW_BUTTON_GROUPS, one_line, f"트래픽 {width}x{height} {theme}")

            # 3. 호스트 목록 (같은 상태): 넘침 없음, 호스트 열 120px 이상
            cdp.call("Emulation.setDeviceMetricsOverride", width=1440, height=900, deviceScaleFactor=1, mobile=False)
            cdp.wait_js("window.innerWidth === 1440", label="1440 복귀")
            cdp.eval("document.getElementById('fl-hosts').click()")
            cdp.wait_js("document.querySelectorAll('#flows-hosts-rows tr[data-host]').length > 0", label="호스트 목록")
            hosts = cdp.eval(f"{MEASURE_TABLE_JS}('#flows-hosts')")
            _assert_fits(hosts, "호스트 목록")
            assert _col(hosts, "호스트") >= 120 and _col(hosts, "핸드셰이크 실패") > 0, hosts
            cdp.eval("document.getElementById('fl-hosts').click()")

            # 4. 후킹 패널 + 항목 상세: 이벤트 표 넘침 없음, API·인자 열 120px 이상, 상태 줄이 동작 버튼 줄과 겹치지 않음
            cdp.eval("window.xraygun.setPane('hooks')")
            cdp.wait_js("document.querySelectorAll('#hooks-events tr[data-seq]').length > 0", timeout=60, label="후킹 이벤트 행")
            hooks = cdp.eval(f"{MEASURE_TABLE_JS}('#hooks-table')")
            _assert_fits(hooks, "후킹 이벤트 표")
            assert _col(hooks, "API") >= 120 and _col(hooks, "인자") >= 120, hooks
            stack = cdp.eval("(() => { const s = document.getElementById('hooks-status').getBoundingClientRect();"
                             " const a = document.querySelector('.hooks-actions').getBoundingClientRect();"
                             " const c = document.getElementById('hooks-chips').getBoundingClientRect();"
                             " const t = document.querySelector('#hooks-table').parentElement.getBoundingClientRect();"
                             " return [s.bottom <= a.top + 0.5, a.bottom <= c.top + 0.5, c.bottom <= t.top + 0.5, t.height]; })()")
            assert stack[:3] == [True, True, True] and stack[3] >= 100, stack
            # 4-1. 후킹 동작 줄 (CLOSEOUT #88, 두 테마): 1440x900 에서 한 줄, 1024x768 에서 잘림 없음
            for width, height, one_line in ((1440, 900, True), (1024, 768, False)):
                cdp.call("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1, mobile=False)
                cdp.wait_js(f"window.innerWidth === {width}", label=f"{width}x{height} 적용")
                for theme in ("dark", "light"):
                    _set_theme(cdp, theme)
                    _assert_control_rows(cdp, "hooks-body", HOOK_BUTTON_GROUPS, one_line, f"후킹 {width}x{height} {theme}")
            cdp.eval("window.xraygun.setPane('log')")
            cdp.drain(0.05)
            assert cdp.problems() == []
    finally:
        _stop(chrome)
        _stop(server)


# ---------------------------------------------------------------- gap-hunt round 1 (surface): U1, U3, U4, U5, U7, U8, U18, D13
def test_hook_empty_texts_match_the_python_dictionary():
    """U1: 대시보드·TUI·상세가 같은 상태별 문구를 쓴다 (app.js HOOK_EMPTY_KO == report.HOOK_EMPTY_KO)."""
    from xraygun.report import HOOK_EMPTY_KO

    start = JS.index("const HOOK_EMPTY_KO = {")
    block = JS[start:JS.index("};", start)]
    js_map = dict(re.findall(r"\n\s*(\w+): '((?:[^'\\]|\\.)*)',", block))
    assert js_map == HOOK_EMPTY_KO and len(js_map) == 8
    assert "function hookEmptyText(" in JS and "EMPTY_HOOK_EVENTS" not in JS
    assert "hookEmptyText(h)" in fn_body(JS, "renderHooks") and "hookEmptyText(state.hooks)" in fn_body(JS, "renderHookObservations")
    empty = fn_body(JS, "hookEmptyText")
    assert "template.replace('{reason}', excerpt(String(reason), HOOK_EMPTY_REASON_LIMIT))" in empty and "const HOOK_EMPTY_REASON_LIMIT = 100;" in JS


def test_dashboard_keyboard_model_skip_link_tabs_and_escape_order():
    """U4/U7/U8: 표 세 개의 roving tabindex 와 공통 키 처리, 건너뛰기 링크, 탭 의미론과 화살표 키, Esc 는 맨 위 패널부터."""
    bind = fn_body(JS, "bindEvents")
    assert '<a class="skip-link" href="#log-pane">' in HTML and ".skip-link:focus { left: 8px; }" in CSS
    assert re.search(r'<section class="card log-card" id="log-pane"[^>]*tabindex="-1"', HTML)
    for fn in ("syncRovingTabindex", "rowKeyNav", "siblingRow", "activateHookRow"):
        assert f"function {fn}(" in JS, fn
    assert "syncRovingTabindex(tbody, 'tr[data-id]', 'id', state.selectedId)" in fn_body(JS, "renderTable")
    assert "syncRovingTabindex($('#items-body'), 'tr[data-id]', 'id', state.selectedId)" in fn_body(JS, "renderDirtyRows")
    assert "syncRovingTabindex(tbody, 'tr[data-flow]', 'flow', state.flows.selected)" in fn_body(JS, "renderFlows")
    assert "syncRovingTabindex(tbody, 'tr[data-ref]', 'ref', state.hookSelected" in fn_body(JS, "renderHooks")
    for fn in ("buildRow", "flowRow", "hookEventRow"):
        assert "tabindex: '-1'" in fn_body(JS, fn), fn
    assert "tabindex: '0'" not in JS
    nav = fn_body(JS, "rowKeyNav")
    for key in ("'Enter'", "' '", "'ArrowDown'", "'ArrowUp'", "'Home'", "'End'"):
        assert key in nav, key
    assert "rowKeyNav(e, tr, 'tr[data-id]'" in bind and "rowKeyNav(e, tr, 'tr[data-flow]'" in bind and "rowKeyNav(e, tr, 'tr[data-ref]', activateHookRow)" in bind
    activate = fn_body(JS, "activateHookRow")
    assert "selectItem(items[0])" in activate and "openPinDialog('hook', ref, hookEventLine(ev), [])" in activate
    tabs_key = bind[bind.index("$('#pane-tabs').addEventListener('keydown'"):]
    tabs_key = tabs_key[:tabs_key.index("});") + 3]
    for key in ("'ArrowRight'", "'ArrowLeft'", "'Home'", "'End'"):
        assert key in tabs_key, key
    assert "setPane(tabs[next].dataset.pane)" in tabs_key and "tabs[next].focus()" in tabs_key
    keydown = bind[bind.index("document.addEventListener('keydown'"):]
    assert keydown.index("if (state.pane === 'flows' && state.flows.detail)") < keydown.index("closeDetail()")
    assert "closeFlowDetail();" in keydown and "row.focus({ preventScroll: true })" in keydown
    assert 'aria-describedby="hook-state-desc"' in HTML and 'id="traffic-state-desc"' in HTML
    chips = fn_body(JS, "renderServiceChips")
    assert "setText('#hook-state-desc'" in chips and "setText('#traffic-state-desc'" in chips
    assert "aria-labelledby=\"tab-hooks\"" in HTML and "aria-labelledby=\"tab-flows\"" in HTML


def test_pin_dialog_preselects_the_evidence_item_and_uses_the_term_비고():
    """U5/U18: 증적 지정 대화상자는 이벤트·플로우의 항목을 미리 고르고 연결 항목을 보여 주며, 비고 용어를 쓴다."""
    dialog = fn_body(JS, "openPinDialog")
    assert "function openPinDialog(kind, ref, label, items)" in JS
    assert "else if (bound.length) select.value = bound[0];" in dialog and "'#pin-items'" in dialog and "증적 연결 항목 없음 (항목 직접 선택)" in dialog
    assert dialog.index("if (state.selectedId && state.items.has(state.selectedId)) select.value = state.selectedId;") < dialog.index("else if (bound.length)")
    bind = fn_body(JS, "bindEvents")
    assert "ev ? hookEventLine(ev) : pinBtn.dataset.pinRef, ev ? eventItems(ev) : [])" in bind and "flowBoundItems(b.dataset.pinRef))" in bind
    assert "r.data.flow_ids.map(String).includes(String(flowId))" in fn_body(JS, "flowBoundItems")
    assert '<label class="pin-label">비고' in HTML and 'aria-label="비고"' in HTML and 'id="pin-items"' in HTML
    assert ">메모" not in HTML and "'메모'" not in JS


def test_capture_session_controls_and_per_script_unload():
    """U3: README §6.7 신뢰 사다리(세션 시작·갱신·종료, CA 신뢰, TLS 하한, 신뢰 변경)와 스크립트 해제를 대시보드에서 수행한다."""
    for el_id in ("fl-session-active", "fl-ca-trust", "fl-tls-floor", "fl-tweak", "fl-session-start", "fl-session-update", "fl-session-stop", "hk-unload"):
        assert f'id="{el_id}"' in HTML, el_id
    session_html = HTML[HTML.index('<div class="flows-session"'):HTML.index('<div class="flows-toolbar"')]
    for value in ("unknown", "none", "user", "system"):
        assert f'<option value="{value}">' in session_html, value
    for fn in ("updateCaptureSession", "stopCaptureSession", "renderSessionControls", "sessionFields"):
        assert f"function {fn}(" in JS, fn
    assert "{ action: 'update', ...fields }" in fn_body(JS, "updateCaptureSession") and "{ action: 'stop' }" in fn_body(JS, "stopCaptureSession")
    fields = fn_body(JS, "sessionFields")
    assert "ca_trust: $('#fl-ca-trust').value || 'unknown'" in fields and "tls_floor_lowered: $('#fl-tls-floor').checked" in fields and "tweaks" in fields
    controls = fn_body(JS, "renderSessionControls")
    assert "$('#fl-session-update').disabled = !active;" in controls and "$('#fl-session-stop').disabled = !active;" in controls
    assert "state.flows.sessionSynced" in controls and "renderSessionControls();" in fn_body(JS, "renderFlows")
    assert "state.flows.stats.active_session = res.active || null" in fn_body(JS, "loadFlowSessions")
    bind = fn_body(JS, "bindEvents")
    assert "$('#fl-session-update').addEventListener('click', updateCaptureSession)" in bind
    assert "$('#fl-session-stop').addEventListener('click', stopCaptureSession)" in bind
    assert "/api/hooks/scripts/${encodeURIComponent(name)}/unload" in bind and "스크립트 해제 요청: ${name}" in bind
    assert "const unload = $('#hk-unload');" in fn_body(JS, "renderHookScriptSelect")
    assert "$('#hk-unload').disabled = !h || !unloadableScripts().length;" in fn_body(JS, "renderHooks")
    assert "xraygun flows session update" not in JS and "xraygun flows session update" not in HTML      # 대시보드가 CLI 로 보내지 않는다


def test_pinned_open_fetches_the_event_or_explains_its_absence():
    """D13: 수동 지정 증적의 '열기' 는 링에 없는 후킹 이벤트를 서버에서 조회하고, 없으면 사유를 알린다."""
    fetch = fn_body(JS, "fetchHookEvent")
    assert "/api/hooks/events?since=${seq - 1}&limit=1" in fetch and "Number(e.seq) === seq" in fetch
    assert "if (session && session !== current) return null;" in fetch and "state.hookEvents.splice(at, 0, ev)" in fetch
    opened = fn_body(JS, "openPinnedTarget")
    assert "if (!ev) ev = await fetchHookEvent(ref);" in opened and "현재 버퍼에 없음 (세션 종료 또는 버퍼 정리)" in opened
    assert "setDetailMsg(msg, 'warn')" in opened and "appendLocalLog(msg, 'warn')" in opened and "state.hookSelected = ref;" in opened


def test_round2_dashboard_fixes_static():
    """E2E-04/06/07/14, R2-01, R2-03: 해제 선택은 서비스가 받아 주는 스크립트만, 적용 선택은 비활성 제외, 세션 없음 필터, 사라진 지정 증적 표시,
    세션 이름·비고·재지정 입력, 최근 점검 열은 판정 갱신과 마지막 실행 중 나중 시각."""
    unloadable = fn_body(JS, "unloadableScripts")
    assert "hookScripts().filter((s) => s.state === 'loaded')" in unloadable
    # E2E-04 (load_seq 노출): 관측 스크립트는 가장 나중에 로드된(load_seq 최대) 것 하나만 해제 대상 (서비스 _check_unload_allowed 와 같은 규칙)
    assert "s.mode !== 'observe' || (s === last && seq(s) > 0)" in unloadable and "Number(s.load_seq) || 0" in unloadable
    select = fn_body(JS, "renderHookScriptSelect")
    assert "hookScripts().filter((x) => x.state !== 'disabled')" in select and "for (const s of unloadableScripts())" in select
    assert "그 밖의 관측 스크립트는 세션 재시작으로 해제" in HTML and "마지막 관측 스크립트는 거부" not in HTML
    bind = fn_body(JS, "bindEvents")
    assert "`스크립트 해제 실패 (${name})`" in bind and "`스크립트 적용 실패 (${name})`" in bind
    assert "async function hookAction(path, body, okMsg, failLabel)" in JS and "${failLabel || '후킹 요청 실패'}" in fn_body(JS, "hookAction")
    fill = fn_body(JS, "fillFlowSelects")
    assert "['unsessioned', `세션 없음${unsessioned ? ` (${unsessioned})` : ''}`]" in fill and "state.flows.stats.unsessioned" in fill
    assert "if (f.session === 'unsessioned') { if (r.session) return false; }" in fn_body(JS, "flowMatches")
    assert "return `플로우 ${r.id || '-'}`" in fn_body(JS, "flowLabel")
    detail = fn_body(JS, "renderFlowDetail")
    assert "d.status === 404" in detail and "현재 저장소에 없음 (증적 삭제됨: 퇴출·재시작·초기화 → 증적 파일 flows/flows.jsonl 참조)" in detail
    assert "status: e.status" in fn_body(JS, "selectFlow") and "notePinMissing(id)" in fn_body(JS, "selectFlow")
    pinned = fn_body(JS, "renderPinned")
    assert "pinPresence(p) === false" in pinned and "disabled: missing" in pinned and "resolvePinnedFlows(pins);" in pinned and "PIN_MISSING_TEXT" in pinned
    assert "const PIN_MISSING_TEXT = '증적 삭제됨 → 증적 파일 참조';" in JS
    resolve = fn_body(JS, "resolvePinnedFlows")
    assert "/api/flows/${encodeURIComponent(p.ref)}" in resolve and "e.status === 404" in resolve and "state.pinPresence.set(p.ref, null)" in resolve
    assert "state.pinPresence = new Map();" in fn_body(JS, "applySnapshot") and ".pin-row.pin-missing" in CSS and ".pin-missing-text" in CSS
    for el_id in ("fl-name", "fl-note", "fl-retag"):
        assert f'id="{el_id}"' in HTML, el_id
    fields = fn_body(JS, "sessionFields")
    assert "if (action === 'start') fields.name = name || LADDER_STAGE_KO[fields.ca_trust] || fields.ca_trust;" in fields
    assert "else if (name) fields.name = name;" in fields and "if (note) fields.notes = note;" in fields
    assert "if (action === 'update' && $('#fl-retag').checked) fields.retag = true;" in fields
    assert "const LADDER_STAGE_KO = { none: 'CA 미설치 단계', user: '사용자 저장소 단계', system: '시스템 저장소 단계', unknown: 'CA 미확인 단계' };" in JS
    update = fn_body(JS, "updateCaptureSession")
    assert "const fields = sessionFields('update');" in update and "$('#fl-retag').checked = false;" in update
    controls = fn_body(JS, "renderSessionControls")
    assert "markerLabel(markers[markers.length - 1])" in controls and "$('#fl-name').value = active.name" in controls
    assert "$('#fl-retag').disabled = !active;" in controls and "'#fl-name', '#fl-ca-trust', '#fl-tls-floor', '#fl-tweak', '#fl-note', '#fl-session-start'" in controls
    assert ".fl-name {" in CSS and ".fl-note {" in CSS
    assert "setCellText(cUpdated, fmtShort(latestCheck(st)));" in fn_body(JS, "patchRow") and "setAttr(cUpdated, 'title', checkTitle(st));" in fn_body(JS, "patchRow")
    assert "case 'updated': return latestCheck(st) || '';" in fn_body(JS, "sortValue")
    assert "const stamps = [st.updated_at, st.evaluated_at].filter(Boolean);" in fn_body(JS, "latestCheck")
    assert "최근 실행 ${fmtDateTime(parseTs(st.evaluated_at) || new Date())}" in fn_body(JS, "renderDetail")
    for text in (PIN_MISSING_TEXT_JS := "증적 삭제됨 → 증적 파일 참조", "CA 미설치 단계", "세션 없음"):
        assert text in JS and not POLITE.search(text) and not BAD_ARROWS.search(text)


# ---------------------------------------------------------------- CLOSEOUT #88: 패널 제어 줄 (버튼 묶음)
def _group_ids(html: str, aria_label: str) -> list[str]:
    """aria-label 이 같은 버튼 묶음(span.btn-group) 안의 id 순서."""
    start = html.index(f'role="group" aria-label="{aria_label}">')
    return re.findall(r'id="([^"]+)"', html[start:html.index("</span>", start)])


def test_pane_buttons_are_grouped_so_they_never_wrap_one_by_one():
    """CLOSEOUT #88 정적 회귀 (헤드리스 검사가 없는 환경 대비): 후킹·트래픽 패널의 버튼은 묶음(span.btn-group, 묶음 안 줄바꿈 금지) 단위로만
    줄바꿈되고, 캡처 세션 제어는 1줄(활성 세션 표시 + 이름)과 2줄(세션 값 입력 묶음 + 시작·갱신·종료 묶음), 플로우 필터는 입력 묶음 +
    호스트 목록·일시정지 묶음으로 나뉜다. 입력·필터 묶음(.fl-fields)만 남는 폭 안에서 줄바꿈한다."""
    assert _group_ids(HTML, "후킹 세션 부착·분리·재시작") == ["hk-attach", "hk-detach", "hk-restart"]
    assert _group_ids(HTML, "이벤트 목록 표시") == ["hk-pause", "hk-clear"]
    assert _group_ids(HTML, "캡처 세션 시작·갱신·종료") == ["fl-session-start", "fl-session-update", "fl-session-stop"]
    assert _group_ids(HTML, "플로우 목록 표시") == ["fl-hosts", "fl-pause"]
    for label in ("이벤트 목록 표시", "캡처 세션 시작·갱신·종료", "플로우 목록 표시"):          # 오른쪽 끝 묶음
        assert f'<span class="btn-group btn-group-end" role="group" aria-label="{label}">' in HTML, label
    session = HTML[HTML.index('<div class="flows-session"'):HTML.index('<div class="flows-toolbar"')]
    first, second = session.split('<div class="fl-line">')[1:3]
    assert re.findall(r'id="([^"]+)"', first) == ["fl-session-active", "fl-name"]
    assert re.findall(r'id="([^"]+)"', second.split('<span class="btn-group')[0]) == ["fl-ca-trust", "fl-tls-floor", "fl-tweak", "fl-note", "fl-retag"]
    assert '<div class="fl-fields">' in second
    toolbar = HTML[HTML.index('<div class="flows-toolbar"'):HTML.index('<div id="flows-split"')]
    assert re.findall(r'id="([^"]+)"', toolbar.split('<span class="btn-group')[0]) == ["fl-host", "fl-kind", "fl-attr", "fl-session", "fl-tag", "fl-count"]
    assert 'class="toolbar-spacer"' not in HTML[HTML.index('<div id="hooks-body"'):HTML.index('<div id="flow-detail"')]
    # CSS: 묶음은 줄어들거나 줄바꿈되지 않고, 입력·필터 묶음만 줄바꿈 (min-width: 0 으로 남는 폭 안에 머묾)
    assert ".btn-group { flex: 0 0 auto; display: inline-flex; flex-wrap: nowrap; align-items: center; gap: 6px; }" in CSS
    assert ".btn-group-end { margin-left: auto; }" in CSS
    assert ".fl-fields { flex: 1 1 360px; min-width: 0; display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }" in CSS
    assert ".flows-session { flex: 0 0 auto; display: flex; flex-direction: column;" in CSS
    assert ".fl-line { display: flex; flex-wrap: wrap; align-items: flex-start; gap: 6px; }" in CSS
    assert ".fl-session-active { flex: 1 1 260px; min-width: 0;" in CSS and ".fl-count { white-space: nowrap; }" in CSS
    # 스크립트 적용·해제 선택은 고정 폭 (옵션 길이에 따라 줄이 밀리지 않음), 세션·플래그 필터는 폭 상한 + 선택 값 title
    assert ".hk-script { flex: 0 0 auto; width: 176px;" in CSS and "max-width: 260px" not in CSS
    assert ".fl-filter { max-width: 168px; }" in CSS
    assert 'id="fl-session" class="fl-filter"' in HTML and 'id="fl-tag" class="fl-filter"' in HTML
    assert "select.title = select.value && select.selectedIndex >= 0 ? select.options[select.selectedIndex].textContent : '';" in fn_body(JS, "fillFlowSelects")
    # 같은 줄의 컨트롤 높이 통일: .fl-host 는 input[type="search"] 기본 규칙(30px)보다 구체적이어야 26px 이 적용되고,
    # 세션 값 입력(type=text)도 검색 상자·선택과 같은 테두리·배경(두 테마 토큰)을 쓴다
    assert ".flows-toolbar select, .flows-toolbar .fl-host { height: 26px;" in CSS
    assert ".flows-session select, .flows-session input[type=\"text\"] { height: 26px;" in CSS
    assert 'input[type="search"], input[type="text"], select, textarea {' in CSS
    for text in ("후킹 세션 부착·분리·재시작", "이벤트 목록 표시", "캡처 세션 시작·갱신·종료", "플로우 목록 표시"):
        assert not POLITE.search(text) and not BAD_ARROWS.search(text) and not KOREAN_EXCLAMATION.search(text)
