"""웹 대시보드 정적 파일 검증.

파일 존재, index.html 의 /static 참조, 외부 URL·이모지 부재, 표현 규칙, 서버 서빙(/ 와 /static), 테마 토큰,
대시보드 테스트용 픽스처(web_checklist.yaml)의 구성, 그리고 UI 검토 지적 사항(UI-03/08/09/11/12/15)의 회귀를 확인한다.
네트워크·기기·브라우저가 필요 없다.

브라우저 동작은 정적 검사로 확정할 수 없으므로 수동 확인 절차를 함께 둔다 (xraygun serve --demo android 후 Chrome):
  - UI-03: 행을 클릭·Tab 으로 포커스하고 다른 항목의 비고를 저장(또는 자동 점검 결과 수신)해도 포커스 행과 표 안의 텍스트 선택이 유지.
  - UI-08: 1280~1600px 폭에서 체크리스트 이름이 말줄임 처리되고 연결 상태·테마 버튼 아래로 밀리지 않음(전체 이름은 title).
  - UI-09: 1366x768 에서 요약 영역이 접힌 채 시작해 항목 표에 10행 이상 표시, 요약 펼치기·로그 접기 버튼 동작과 상태 저장.
  - UI-11: 검색 입력에서 Esc 는 검색어를 지우지 않고 입력만 벗어나며(선택 행으로 포커스), 다음 Esc 가 상세 패널을 닫음.
  - UI-12: 서버 재시작 후 '[대시보드] 서버 연결 끊김', '서버에 재접속' 로그가 남고, 연결 끊김 중 '지금 재접속' 버튼으로 즉시 재접속.
  - UI-15: refs 에 javascript: 등 http(s) 외 스킴이 있으면 링크가 아닌 일반 텍스트로 표시.
  - 잠금 재점검: 수동 판정(양호 등) 후 재점검 버튼 → 확인 대화상자(취소 시 잠금 유지) → 확인 시 ?unlock=true 로 요청되어 고정 표시가
    사라지고 자동 결과로 교체. 재점검 버튼 툴팁은 잠금 여부에 따라 바뀜.
  - UI-10: 재접속 후 'snapshot' 재요청 없이 서버의 첫 스냅샷 1건만 수신 (window.xraygun.state.snapshots 가 연결 횟수와 같음).
  - 강화 3차: 상단 바의 기기 상태 배지(기기 연결됨 / 기기 미연결 · 시각 부터 / 시뮬레이션, 툴팁에 사유·시각·점검 환경)가 WebSocket 배지와
    별도로 표시되고 대상 옆에 아티팩트 버전·sha256 앞 12자가 붙음. 상세 패널의 입력 경로, 플러그인 행 '상세' 펼침(증적 줄·data·파일),
    증적 파일 썸네일(/evidence/), 비고 아래 자동 요약, 이력 종류 표기, 대기/기기 대기 상태, 로그 '기기' 필터, 검색 '증적 포함'.
  헤드리스 Chromium 점검(test_dashboard_in_headless_chromium_has_no_console_errors)은 google-chrome/chromium 이 있을 때
  `xraygun serve --demo android --port <8841-8849>` 를 띄워 CDP 로 콘솔 오류·CSP 위반·실패 요청이 없는지와 위 렌더링 경로를 확인한다.
"""
from __future__ import annotations

import json
import os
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
if str(ROOT) not in sys.path:  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    sys.path.insert(0, str(ROOT))

from xraygun.checklist import load_checklist  # noqa: E402

WEB = ROOT / "xraygun" / "web"
SOURCES = ("index.html", "app.js", "style.css")
FIXTURE = ROOT / "tests" / "fixtures" / "web_checklist.yaml"
TEST_HOSTS = ("testserver",)             # TestClient 기본 Host (create_app(allowed_hosts) 로 허용)
VALIDATOR = ROOT / "scripts" / "validate_checklist.py"

ALLOWED_RUNTIME_HOSTS = ("mas.owasp.org", "owasp.org")
ALLOWED_PLUGINS = {"manifest.debuggable", "manifest.allow_backup", "source.grep", "adb.root_detection",
                   "adb.flag_secure", "adb.logcat_sensitive"}
ALL_GROUPS = {"STORAGE", "CRYPTO", "AUTH", "NETWORK", "PLATFORM", "CODE", "RESILIENCE", "PRIVACY"}

# 이모지·픽토그래프 범위: 보조 기호 평면 전체, 기타 기호·딩뱃(U+2600-27BF), 화살표(판정 문구의 → U+2192 는 제외)·
# 기술 기호·도형 일부, 변형 선택자. scripts/validate_checklist.py 의 EMOJI 범위와 같은 기준.
EMOJI = re.compile("[\U0001F000-\U0001FAFF☀-➿⬀-⯿↔-⇿⌀-⏿■-◿️‍]")
URL = re.compile(r"https?://([A-Za-z0-9.-]+)")
SRC_HREF_URL = re.compile(r"""(?:src|href)\s*=\s*["']\s*(?:https?:)?//""", re.I)
KOREAN_EXCLAMATION = re.compile(r"[가-힣][)\]\s]*!(?!=)")
BANNED_WORDS = ("인공지능", "스마트")
UI_LABELS = ("전체 자동점검", "리포트(.md)", "스냅샷(JSON)", "양호", "취약", "확인필요", "해당없음", "초기화", "재점검", "고정")


def read(name: str) -> str:
    return (WEB / name).read_text(encoding="utf-8")


# ---------------------------------------------------------------- 파일·참조
def test_static_files_exist_and_not_empty():
    for name in SOURCES:
        path = WEB / name
        assert path.is_file(), f"{name} 없음"
        assert path.stat().st_size > 200, f"{name} 내용 부족"


def test_index_references_static_assets_only_by_static_path():
    html = read("index.html")
    assert re.search(r"""<script[^>]+src=["']/static/app\.js["']""", html), "/static/app.js 참조 없음"
    assert re.search(r"""<link[^>]+href=["']/static/style\.css["']""", html), "/static/style.css 참조 없음"
    assert re.search(r"<html[^>]*lang=\"ko\"", html), "lang=\"ko\" 선언 없음"
    assert re.search(r"""<meta[^>]+charset=["']?utf-8""", html, re.I), "UTF-8 charset 선언 없음"
    assert re.search(r"""<meta[^>]+name=["']viewport["']""", html), "viewport 메타 없음"
    assert "<title>x-raygun" in html


def test_no_external_urls_in_sources():
    for name in SOURCES:
        text = read(name)
        assert not SRC_HREF_URL.search(text), f"{name}: 외부 src/href 참조 금지"
        for host in URL.findall(text):
            assert host.endswith(ALLOWED_RUNTIME_HOSTS), f"{name}: 허용되지 않은 외부 URL 호스트 {host}"
    css = read("style.css")
    assert "@import" not in css and "@font-face" not in css, "외부 폰트·스타일 로드 금지"
    assert not re.search(r"url\(\s*[\"']?\s*(?:https?:)?//", css), "style.css 외부 url() 금지"


def test_no_emoji_or_pictographs_in_sources():
    for name in SOURCES:
        text = read(name)
        m = EMOJI.search(text)
        assert m is None, f"{name}: 이모지·픽토그래프 문자 {m.group(0)!r} (U+{ord(m.group(0)):04X}) 사용 금지"


def test_writing_rules_in_ui_strings():
    for name in ("index.html", "app.js"):
        text = read(name)
        for word in BANNED_WORDS:
            assert word not in text, f"{name}: 금지 표현 {word!r}"
        assert not re.search(r"\bAI\b", text), f"{name}: 금지 표현 'AI'"
        m = KOREAN_EXCLAMATION.search(text)
        assert m is None, f"{name}: 감탄문 금지 {m.group(0)!r}"


def test_korean_ui_labels_present():
    text = read("index.html") + read("app.js")
    for label in UI_LABELS:
        assert label in text, f"UI 라벨 {label!r} 없음"
    assert "x-raygun" in read("index.html")


def test_system_font_stack_and_theme_tokens():
    css = read("style.css")
    assert "system-ui" in css, "시스템 폰트 스택 필요"
    assert re.search(r":root\s*\{", css), ":root 토큰 정의 없음"
    for token in ("--st-pass", "--st-fail", "--st-review", "--st-pending", "--st-running", "--st-na", "--st-error"):
        assert token in css, f"상태 색 토큰 {token} 없음"
    assert "prefers-color-scheme: dark" in css, "다크 모드 미디어 쿼리 없음"
    assert ':root[data-theme="dark"]' in css, "data-theme 다크 스코프 없음"
    assert ':root:not([data-theme="light"])' in css, "라이트 강제 가드 없음"


def test_app_js_uses_dashboard_actor_and_endpoints():
    js = read("app.js")
    html = read("index.html")
    assert '"dashboard"' in js or "'dashboard'" in js, "판정 요청의 by 값은 dashboard"
    for endpoint in ("/api/items/", "/status", "/run", "/api/run-all", "/ws"):
        assert endpoint in js, f"엔드포인트 {endpoint} 참조 없음"
    # 리포트·스냅샷은 같은 출처의 다운로드 링크(download 속성)로 제공
    for endpoint in ("/api/report.md", "/api/snapshot"):
        assert re.search(rf"""href=["']{re.escape(endpoint)}["'][^>]*download=""", html), f"다운로드 링크 {endpoint} 없음"
    assert "localStorage" in js and "try" in js, "테마 저장은 try/catch 로 감싼 localStorage 사용"
    assert "innerHTML" not in js, "비신뢰 데이터 삽입 방지를 위해 innerHTML 사용 금지"


@pytest.mark.skipif(shutil.which("node") is None, reason="node 없음")
def test_app_js_syntax_with_node():
    proc = subprocess.run(["node", "--check", str(WEB / "app.js")], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr


# ---------------------------------------------------------------- 서버 서빙
def test_server_serves_index_and_static_files():
    from fastapi.testclient import TestClient

    from xraygun.engine import Engine
    from xraygun.models import Target
    from xraygun.server import create_app

    engine = Engine(load_checklist(str(FIXTURE)),
                    Target(platform="android", package="com.example.demoapp", device="demo"),
                    run_on_start=False)
    client = TestClient(create_app(engine, manage_lifecycle=False, allowed_hosts=TEST_HOSTS))
    index = client.get("/")
    assert index.status_code == 200
    assert "text/html" in index.headers["content-type"]
    assert "/static/app.js" in index.text and "/static/style.css" in index.text
    js = client.get("/static/app.js")
    assert js.status_code == 200 and "javascript" in js.headers["content-type"]
    css = client.get("/static/style.css")
    assert css.status_code == 200 and "text/css" in css.headers["content-type"]
    snap = client.get("/api/snapshot").json()
    assert snap["type"] == "snapshot" and len(snap["items"]) == 12
    assert set(snap["standards"]) >= {"MASVS-STORAGE-1", "MASWE-0001", "MASTG-TEST-0207", "M9"}


# ---------------------------------------------------------------- 픽스처
def test_fixture_composition():
    cl = load_checklist(str(FIXTURE))
    assert 10 <= len(cl.items) <= 12
    assert {g["id"] for g in cl.groups} == ALL_GROUPS
    assert {it.group for it in cl.items} == ALL_GROUPS, "8개 분류 모두 항목이 있어야 함"
    used = {spec.name for it in cl.items for spec in it.checks}
    assert used <= ALLOWED_PLUGINS, f"허용되지 않은 플러그인 {used - ALLOWED_PLUGINS}"
    intervals = {spec.name: spec.interval for it in cl.items for spec in it.checks if spec.interval}
    assert intervals["adb.flag_secure"] == 10
    assert intervals["adb.logcat_sensitive"] == 5
    assert any(it.method == "manual" for it in cl.items), "수동 항목 필요"
    assert any(it.method == "auto" for it in cl.items) and any(it.method == "hybrid" for it in cl.items)
    assert any(it.platform == ["ios"] for it in cl.items), "대상 플랫폼 불일치(해당없음) 표시용 iOS 전용 항목 필요"
    for it in cl.items:
        assert it.masvs.startswith("MASVS-"), f"{it.id}: masvs 없음"
        assert it.maswe and it.mastg and it.mtop10, f"{it.id}: 표준 매핑(maswe/mastg/mtop10) 누락"
        assert it.severity in ("high", "medium", "low", "info")
        assert set(it.platform) <= {"android", "ios"}
        if it.method in ("manual", "hybrid"):
            assert len(it.howto) >= 40, f"{it.id}: howto 필요"
        assert EMOJI.search(it.title + it.description + it.howto) is None


# ---------------------------------------------------------------- UI 검토 지적 사항 회귀 (UI-03/08/09/11/12/15)
def fn_body(js: str, name: str) -> str:
    """app.js 에서 최상위 함수 본문을 잘라낸다 (다음 최상위 함수(async 포함)·상수·구역 주석 전까지)."""
    start = js.index(f"function {name}(")
    m = re.compile(r"\n  (?:async function |function |const |let |// -{10,})").search(js, start + 1)
    return js[start:m.start()] if m else js[start:]


def test_table_rows_are_reused_not_rebuilt_per_item_event():
    """UI-03: 항목 이벤트마다 tbody 를 비우고 98행을 다시 만들면 키보드 포커스·텍스트 선택이 사라진다."""
    js = read("app.js")
    for name in ("buildRow", "patchRow", "renderDirtyRows", "matchesFilters", "sortValue"):
        assert f"function {name}(" in js, f"{name} 없음"
    table = fn_body(js, "renderTable")
    assert "clear(tbody)" not in table and "clear($('#items-body'))" not in table, "renderTable 이 tbody 를 비우고 전체 재구성"
    assert "insertBefore" in table and "rowNodes.get(" in table, "행 노드 재사용·이동 없음"
    assert "focus(" in table, "재구성 후 포커스 복원 없음"
    apply = fn_body(js, "applyItem")
    assert "matchesFilters(it)" in apply and "sortValue(prev, key) === sortValue(it, key)" in apply, \
        "표시 여부·정렬 위치가 그대로인 항목도 전체 렌더"
    assert "requestRender('rows'" in apply, "변경 행만 갱신하는 경로 없음"
    patch = fn_body(js, "patchRow")
    assert "setCellText(" in patch and "classList.toggle('is-running'" in patch


def test_topbar_meta_values_truncate_instead_of_overflowing():
    """UI-08: 긴 체크리스트 이름이 연결 상태·테마 버튼 아래로 밀리지 않는다."""
    css = read("style.css")
    dd = re.search(r"\.meta dd \{([^}]*)\}", css)
    assert dd and "text-overflow: ellipsis" in dd.group(1) and "min-width: 0" in dd.group(1), ".meta dd 말줄임 없음"
    meta = re.search(r"\.meta \{([^}]*)\}", css)
    assert meta and "min-width: 0" in meta.group(1) and "overflow: hidden" in meta.group(1)
    right = re.search(r"\.topbar-right \{([^}]*)\}", css)
    assert right and "flex: 0 0 auto" in right.group(1), "오른쪽 영역이 줄어들거나 겹칠 수 있음"
    assert 'class="meta-item meta-fixed"' in read("index.html"), "서버 시각 항목은 줄이지 않음"
    js = read("app.js")
    m = re.search(r"const shortChecklistName = \(name\) => \(name \|\| ''\)\.replace\(/(.+?)/, ''\);", js)
    assert m, "체크리스트 이름 단축 함수 없음"
    full = load_checklist(str(ROOT / "xraygun" / "checklists" / "mobile_masvs_ko.yaml")).name
    short = re.sub(m.group(1), "", full)
    assert short == "모바일 앱 취약점 진단 체크리스트" and len(short) < len(full), f"단축 결과 {short!r}"
    top = fn_body(js, "renderTop")
    assert "shortChecklistName(state.checklist.name)" in top and "info.title = " in top, "전체 이름을 title 로 제공하지 않음"


def test_overview_and_log_panes_are_collapsible():
    """UI-09: 노트북 해상도(1366x768)에서 항목 표가 3~4행만 보이던 문제. 요약·로그 영역 접기와 창 높이에 따른 자동 접기."""
    html, css, js = read("index.html"), read("style.css"), read("app.js")
    for el_id in ("overview", "overview-toggle", "overview-expand", "overview-strip", "log-toggle",
                  "strip-progress", "strip-fail", "strip-review", "strip-pass", "strip-pending", "strip-na"):
        assert f'id="{el_id}"' in html, f"{el_id} 없음"
    assert html.count('aria-expanded="') >= 3 and 'aria-controls="overview"' in html
    assert ".main.overview-collapsed .overview { display: none; }" in css
    assert ".workspace.log-collapsed" in css and ".log-card.collapsed .log-body" in css
    assert re.search(r"grid-template-rows: minmax\(0, 1fr\) clamp\(", css), "로그 영역 높이가 창 높이에 비례하지 않음"
    assert re.search(r"\.kpi \{[^}]*min-height: (\d+)px", css) and int(re.search(r"\.kpi \{[^}]*min-height: (\d+)px", css).group(1)) <= 76
    assert "'xraygun.overview'" in js and "'xraygun.log'" in js, "접힘 상태 저장 키 없음"
    m = re.search(r"const COMPACT_HEIGHT = (\d+);", js)
    assert m and 768 < int(m.group(1)) <= 900, "자동 접기 기준 높이는 768 초과 900 이하"
    assert "window.innerHeight >= COMPACT_HEIGHT" in js
    for name in ("setPanel", "applyPanelDefaults", "readPref", "savePref"):
        assert f"function {name}(" in js
    assert "'resize'" in js, "창 크기 변경 시 재평가 없음"


def test_escape_in_input_only_leaves_the_field():
    """UI-11: 검색 입력의 Esc 가 검색어(type=search 기본 동작)와 상세 패널을 함께 지우지 않는다."""
    js = read("app.js")
    m = re.search(r"if \(e\.key === 'Escape'\) \{\s*if \(typing\) \{(.*?)\n\s*\}\s*closeDetail\(\);", js, re.S)
    assert m, "Esc 처리 분기 없음"
    body = m.group(1)
    assert "e.preventDefault()" in body and "e.target.blur()" in body and "return;" in body
    assert "closeDetail()" not in body, "입력 중 Esc 가 상세 패널까지 닫음"
    assert "function focusTableRow(" in js and "focusTableRow()" in body
    assert "Esc: 입력 해제 / 상세 닫기" in read("index.html"), "표 하단 안내 문구 미갱신"


def test_reconnect_notices_survive_snapshot_and_manual_reconnect_exists():
    """UI-12: 스냅샷 재동기화가 대시보드 자체 기록을 지우지 않고, 재접속 대기 상한 10초와 즉시 재접속 버튼."""
    js, html = read("app.js"), read("index.html")
    m = re.search(r"const BACKOFF_MAX = (\d+);", js)
    assert m and 1000 <= int(m.group(1)) <= 10000, "재접속 대기 상한은 10초 이하"
    assert "local: true" in fn_body(js, "appendLocalLog")
    snap = fn_body(js, "applySnapshot")
    assert "mergeLogs(" in snap and "l.local" in snap, "스냅샷이 로컬 로그를 덮어씀"
    assert "function mergeLogs(" in js
    assert 'id="btn-reconnect"' in html and "function reconnectNow(" in js and "'#btn-reconnect'" in js
    assert "서버 연결 끊김" in js, "연결 끊김 로그 없음"


def test_reference_links_require_http_scheme():
    """UI-15: 체크리스트 refs·표준 URL 은 http(s) 만 링크로 만든다 (javascript: 등은 일반 텍스트)."""
    js = read("app.js")
    assert re.search(r"const safeHref = .*\^https\?:", js), "스킴 검증 함수 없음"
    for name in ("stdRef", "renderStandards"):
        assert "safeHref(" in fn_body(js, name), f"{name} 이 URL 을 검증 없이 사용"
    assert "href: u," not in js and "href: info.url" not in js, "URL 을 검증 없이 href 로 사용"


def test_rerun_on_locked_item_confirms_then_unlocks_and_shows_server_detail():
    """잠금 항목 재점검: window.confirm 확인 후 ?unlock=true, 취소 시 요청 없음, 서버 거부(409) 사유 표시, 잠금 여부별 툴팁."""
    js, html = read("app.js"), read("index.html")
    rerun = fn_body(js, "rerun")
    assert "window.confirm(CONFIRM_UNLOCK)" in rerun
    # E2E-02 후속: 실행한 스펙이 전부 skip 이면 엔진이 수동 판정·잠금을 유지하므로 확인 문구도 그 경우를 밝힌다
    assert "const CONFIRM_UNLOCK = '수동 판정 고정 항목 → 잠금 해제 후 자동 점검 결과로 교체, 자동 결과 없으면 수동 판정 유지 (확인 시 진행)';" in js
    assert "수동 판정 고정 항목입니다" not in js  # 정중체 종결 금지
    assert "it.state.locked" in rerun and "?unlock=true" in rerun
    assert re.search(r"if \(unlock && !window\.confirm\(CONFIRM_UNLOCK\)\) \{\s*setDetailMsg\('재점검 취소 \(수동 판정 고정 유지\)'", rerun), \
        "취소 시 요청 없이 종료해야 함"
    assert "e.status === 409" in rerun and "${e.message}" in rerun, "서버 거부 사유(detail) 표시 없음"
    api = fn_body(js, "api")
    assert "err.status = res.status" in api and "data.detail" in api
    detail = fn_body(js, "renderDetail")
    assert "(수동 판정 고정은 해제됨)" not in js, "재점검 버튼 툴팁이 '잠금 해제됨' 으로 잘못 안내"
    assert "else if (st.locked) rerun.title = '자동 점검 즉시 재실행 (수동 판정 고정 항목 → 확인 후 잠금 해제, 자동 결과로 교체)';" in detail
    assert "else rerun.title = '자동 점검 즉시 재실행';" in detail
    assert 'id="btn-rerun"' in html and "재점검</button>" in html


def test_unlock_dialog_text_has_one_source_readme_and_screenshot_script_follow_app_js():
    """CLOSEOUT-FIX-1 (closeout-verify-r1 F2): 잠금 재점검 확인 문구의 원본은 app.js CONFIRM_UNLOCK 하나. README §5.1 은 그 문구를 그대로 인용하고
    scripts/screenshots/dashboard_shot.js 는 사본 없이 서버가 내려준 /static/app.js 의 상수를 기대값으로 쓴다. 수정 전: CLOSEOUT #78 이 문구를
    바꾼 뒤 README 와 스크립트에 옛 문구가 남아 화면 캡처 재생성이 '[rerun] confirm dialog mismatch' 로 종료 코드 2."""
    js = read("app.js")
    found = re.search(r"const CONFIRM_UNLOCK = '([^']+)';", js)
    assert found, "app.js 에 CONFIRM_UNLOCK 상수 없음"
    confirm = found.group(1)
    rerun = fn_body(js, "rerun")
    # README §5.1 재점검 버튼 항목: 확인·취소·거부 문구와 잠금 항목 표시 문구가 app.js 의 실제 문구
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"- 재점검 버튼: 수동 판정 고정 항목에서는 `{confirm}`" in readme
    assert "`재점검 취소 (수동 판정 고정 유지)`" in readme and "setDetailMsg('재점검 취소 (수동 판정 고정 유지)'" in rerun
    assert "`재점검 거부: <서버 사유> → 재점검 버튼 재클릭 시 잠금 해제 확인`" in readme
    assert "`재점검 거부: ${e.message} → 재점검 버튼 재클릭 시 잠금 해제 확인`" in rerun
    assert "`수동 판정 고정 (주기 점검 보류)`" in readme and "return '수동 판정 고정 (주기 점검 보류)';" in js
    # 화면 캡처 스크립트: 문구 사본 없음, /static/app.js 에서 상수를 읽는 정규식이 app.js 의 문구를 그대로 추출
    shot = (ROOT / "scripts" / "screenshots" / "dashboard_shot.js").read_text(encoding="utf-8")
    assert confirm not in shot and "잠금 해제 후 자동 점검 결과로 교체" not in shot, "dashboard_shot.js 에 확인 문구 사본"
    rx = re.search(r"^const CONFIRM_UNLOCK_RX = /(.+)/;$", shot, re.MULTILINE)
    assert rx and re.search(rx.group(1), js).group(1) == confirm
    assert "new globalThis.URL('/static/app.js', URL)" in shot and "dialogs[0] !== confirmUnlock" in shot
    assert "/잠금 해제 후 재점검 요청 전송/" in shot and "'잠금 해제 후 재점검 요청 전송 (결과는 자동 점검 완료 후 반영)'" in rerun


def test_no_redundant_snapshot_request_after_reconnect():
    """UI-10: 서버는 연결마다 첫 메시지로 스냅샷을 보내므로 재접속 후 'snapshot' 재요청(두 번째 전체 렌더)을 하지 않는다."""
    js = read("app.js")
    assert "send('snapshot')" not in js and 'send("snapshot")' not in js
    connect = fn_body(js, "connect")
    assert "ws.send(" not in connect
    assert "서버에 재접속" in connect, "재접속 기록은 유지"
    assert "if (ev.ts) noteServerTs(ev.ts)" in fn_body(js, "handleEvent"), "항목 이벤트의 ts 로 서버 시계 갱신"


def test_csp_ready_no_inline_script_or_style():
    """엄격한 Content-Security-Policy(script-src 'self'; style-src 'self') 대비: 인라인 스크립트·style 속성·setAttribute('style') 금지."""
    html, js = read("index.html"), read("app.js")
    for m in re.finditer(r"<script\b[^>]*>", html):
        assert re.search(r"""\bsrc=["']/static/""", m.group(0)), f"인라인 스크립트 금지: {m.group(0)}"
    assert not re.search(r"""\bstyle\s*=\s*["']""", html), "index.html 의 인라인 style 속성 금지"
    assert not re.search(r"""\bon[a-z]+\s*=\s*["']""", html), "인라인 이벤트 핸들러 속성 금지"
    assert "setAttribute('style'" not in js and 'setAttribute("style"' not in js and "cssText" not in js
    el_fn = fn_body(js, "el")
    assert "Object.assign(node.style, v)" in el_fn, "style 은 CSSOM(Object.assign) 으로만 적용"
    assert "style: { flexGrow: String(n) }" in fn_body(js, "renderChart")
    assert not re.search(r"style: `", js), "style 속성 문자열 사용 금지"


def test_ui_strings_use_noun_endings():
    """표현 규칙: 사용자에게 보이는 한국어 문자열에 정중체 종결(-합니다/-입니다/-하세요/-됩니다) 과 감탄문이 없다."""
    for name in ("index.html", "app.js"):
        text = read(name)
        m = re.search(r"(합니다|입니다|하세요|됩니다|십시오)", text)
        assert m is None, f"{name}: 정중체 종결 {m.group(0)!r}"


@pytest.mark.skipif(not VALIDATOR.is_file(), reason="validate_checklist.py 없음")
def test_fixture_passes_checklist_validator_format_rules():
    proc = subprocess.run([sys.executable, str(VALIDATOR), "--part", str(FIXTURE)],
                          capture_output=True, text=True, timeout=120, cwd=str(ROOT))
    assert proc.returncode == 0, proc.stdout + proc.stderr


# ---------------------------------------------------------------- 강화 3차: 기기 배지·아티팩트·상세 증적·대기 표시·로그 분류·증적 검색
def test_topbar_device_badge_is_separate_from_connection_badge_and_degrades():
    """기기 상태 배지: WebSocket 배지와 별도의 요소, 스냅샷에 device 가 없으면 숨김, 미연결이 시뮬레이션 표시보다 우선, device 이벤트 반영."""
    html, js, css = read("index.html"), read("app.js"), read("style.css")
    assert 'id="device"' in html and 'id="device-text"' in html and 'id="conn"' in html
    device_tag = re.search(r'<span id="device"[^>]*>', html).group(0)
    assert "hidden" in device_tag and 'role="status"' in device_tag, "기기 배지는 스냅샷 수신 전·구 서버에서 숨김"
    assert ("const DEVICE_KO = { connected: '기기 연결됨', disconnected: '기기 미연결', demo: '시뮬레이션', "
            "unknown: '기기 상태 확인 전' };") in js
    for name in ("renderDevice", "deviceState", "isSimulation", "environmentLine", "applyDevice", "artifactTag"):
        assert f"function {name}(" in js, f"{name} 없음"
    device = fn_body(js, "renderDevice")
    assert "node.hidden = !d || typeof d !== 'object'" in device and "node.title" in device and "d.since" in device
    assert "fmtShort(d.since)" in device, "미연결 배지에 해제 시각(since) 표시"
    state = fn_body(js, "deviceState")
    assert state.index("d.connected === false") < state.index("isSimulation()"), "미연결이 시뮬레이션 표시보다 우선"
    handle = fn_body(js, "handleEvent")
    assert "ev.type === 'device'" in handle and "applyDevice(ev.device" in handle and "ev.environment" in handle
    assert "ev.summary.device" in handle, "항목 이벤트의 summary.device 로도 배지 갱신"
    snap = fn_body(js, "applySnapshot")
    for key in ("snap.device", "snap.environment", "snap.artifact", "snap.engine"):
        assert key in snap, f"스냅샷 {key} 미반영"
    for state_name in ("connected", "disconnected", "demo", "unknown"):
        assert f'.device[data-state="{state_name}"]' in css
    env = fn_body(js, "environmentLine")
    assert "ro.product.model" in env and "ProductVersion" in env and "env.summary" in env
    art = fn_body(js, "artifactTag")
    assert "SHORT_HASH" in art and "a.version" in art and "a.sha256" in art and "const SHORT_HASH = 12;" in js
    assert "artifactTag()" in fn_body(js, "renderTop") and ".artifact-tag" in css


def test_detail_panel_inputs_check_rows_files_auto_summary_and_history_kinds():
    """상세 패널: 입력 경로 블록, 플러그인 행 펼침(증적·data 키/값·파일 링크), /evidence/ 썸네일, 자동 요약 병기, 이력 kind."""
    html, js, css = read("index.html"), read("app.js"), read("style.css")
    for el_id in ("inputs", "evidence-files", "auto-summary"):
        assert f'id="{el_id}"' in html, f"{el_id} 없음"
    assert "<h3>입력 경로</h3>" in html
    assert "const INPUT_KEYS = ['source_dir', 'manifest', 'apk', 'ipa', 'app_dir'];" in js
    for name in ("renderInputs", "checkDetail", "toggleCheck", "dataValue", "compactJson", "evidenceUrl", "itemFiles",
                 "fileNode", "renderEvidenceFiles", "baseName"):
        assert f"function {name}(" in js, f"{name} 없음"
    inputs = fn_body(js, "renderInputs")
    assert "INPUT_KEYS.filter(" in inputs and "state.target" in inputs and "입력 경로 없음" in inputs
    checks = fn_body(js, "renderChecks")
    assert "state.openChecks.has(" in checks and "check-toggle" in checks and "'aria-expanded'" in checks
    assert "checkDetail(it, spec.name, r)" in checks and "colspan: '6'" in checks
    detail_fn = fn_body(js, "checkDetail")
    assert "r.evidence" in detail_fn and "r.data" in detail_fn and "class: 'kv'" in detail_fn
    value = fn_body(js, "dataValue")
    assert "DATA_LIST_LIMIT" in value and "key === 'files'" in value and "fileNode(" in value and "외 ${" in value
    url = fn_body(js, "evidenceUrl")
    assert "seg === '..'" in url and "encodeURIComponent" in url
    assert "/^\\/evidence\\/[^\\s]+$/.test(given)" in url, "서버 제공 url 도 /evidence/ 접두사일 때만 사용"
    node = fn_body(js, "fileNode")
    assert "IMAGE_RX.test(f.path)" in node and "el('img', { src: url" in node and "'noopener noreferrer'" in node
    assert "loading: 'lazy'" not in node, "스크롤 영역 안의 썸네일이 보일 때까지 로드되지 않음"
    assert "addEventListener('error'" in node, "삭제된 파일(보관 수 초과)의 안내 대체 없음"
    files = fn_body(js, "itemFiles")
    assert "Array.isArray(it.files)" in files and "r.data.files" in files, "files 가 없는 구 서버에서 data.files 로 대체"
    render = fn_body(js, "renderDetail")
    for call in ("renderInputs()", "renderEvidenceFiles(it)", "st.note_manual && st.auto_summary"):
        assert call in render, f"{call} 없음"
    assert "const HISTORY_KIND_KO = { auto: '자동 판정', manual: '수동 판정', confirm: '판정 확정', note: '비고' };" in js
    hist = fn_body(js, "renderHistory")
    assert "HISTORY_KIND_KO[h.kind]" in hist and "class: 'history-kind'" in hist
    assert "state.openChecks.clear()" in fn_body(js, "selectItem")
    assert "button[data-check]" in fn_body(js, "bindEvents")
    for cls in (".kv {", ".evidence-thumb img {", ".check-box {", ".history-kind {", ".auto-summary {", ".inputs dd {"):
        assert cls in css, f"{cls} 스타일 없음"


def test_queued_and_device_wait_labels_and_locked_countdown_order():
    """표·상세의 상태 표시: 점검중 > 대기(실행 슬롯) > 기기 대기 > 판정, 잠금 항목은 next_run 과 무관하게 카운트다운 비표시."""
    js, css = read("app.js"), read("style.css")
    assert "const DISPLAY_KO = { queued: '대기', device_wait: '기기 대기' };" in js
    for name in ("displayStatus", "statusBadge"):
        assert f"function {name}(" in js
    disp = fn_body(js, "displayStatus")
    assert disp.index("it.running") < disp.index("it.queued") < disp.index("it.device_wait"), "점검중 > 대기 > 기기 대기 순"
    patch = fn_body(js, "patchRow")
    assert "displayStatus(it)" in patch and "statusBadge(it)" in patch and "직전 판정" in patch
    cd = fn_body(js, "countdownText")
    assert "'대기 (실행 슬롯 대기)'" in cd
    assert cd.index("it.queued") < cd.index("st.locked") < cd.index("it.next_run === null"), \
        "잠금 항목은 next_run(null)과 무관하게 카운트다운 비표시"
    assert ".st-queued {" in css and ".st-device_wait {" in css
    kpi = fn_body(js, "renderKpi")
    assert "s.running" in kpi and "s.queued" in kpi, "KPI 점검중은 summary.running(실제 실행 중), 대기 건수 병기"
    assert "displayStatus(it)" in fn_body(js, "renderDetail")


def test_log_panel_item_button_and_device_category_filter():
    """로그 패널: 항목 ID 가 있는 줄(플러그인 ctx.log 포함)은 항목 열기 버튼, '기기' 분류 필터는 기기 감시·점검 환경 로그만 표시."""
    html, js = read("index.html"), read("app.js")
    assert '<option value="device">기기</option>' in html
    for name in ("logCategory", "logVisible"):
        assert f"function {name}(" in js
    assert re.search(r"const DEVICE_LOG_RX = /\^\(기기 연결됨\|기기 연결 해제\|점검 환경 기록", js)
    vis = fn_body(js, "logVisible")
    assert "state.logLevel === 'device'" in vis and "logCategory(entry) === 'device'" in vis
    line = fn_body(js, "logLine")
    assert "entry.item" in line and "'button'" in line and "dataset: { item: entry.item }" in line
    assert "category: logCategory(entry)" in line
    assert "state.logs.filter(logVisible)" in fn_body(js, "renderLogs")
    assert "if (!logVisible(entry))" in fn_body(js, "appendLog")


def test_search_can_include_evidence_text():
    """검색 '증적 포함': 항목 증적 줄과 플러그인별 요약·증적을 검색 대상에 추가, 필터 해제 시 함께 초기화."""
    html, js = read("index.html"), read("app.js")
    assert 'id="search-evidence"' in html and "증적 포함" in html
    match = fn_body(js, "matchesFilters")
    assert "f.evidence" in match and "evidenceText(it)" in match
    ev = fn_body(js, "evidenceText")
    assert "st.evidence" in ev and "r.summary" in ev and "r.evidence" in ev
    bind = fn_body(js, "bindEvents")
    assert "'#search-evidence'" in bind and "state.filters.evidence = e.target.checked" in bind
    assert "evidence: false" in bind and "$('#search-evidence').checked = false" in bind, "필터 해제가 증적 포함을 되돌리지 않음"


def test_index_links_only_the_stylesheet():
    """index.html 의 <link> 는 /static/style.css 하나 (tests/test_core_server.py 의 엄격한 CSP 검사와 동일 기준).

    브라우저의 /favicon.ico 자동 요청은 서버 라우트가 없어 404 콘솔 오류 1건을 남긴다 (아이콘 <link> 는 위 기준에 막힘).
    헤드리스 점검은 이 1건만 예외로 둔다 (서버의 GET /favicon.ico 204 응답 추가 시 예외 제거).
    """
    assert re.findall(r'<link[^>]+href=["\']([^"\']+)["\']', read("index.html")) == ["/static/style.css"]


# ---------------------------------------------------------------- 헤드리스 Chromium (CDP): 콘솔 오류·CSP 위반 0건, 새 렌더링 경로
CHROME = (shutil.which("google-chrome") or shutil.which("google-chrome-stable") or shutil.which("chromium")
          or shutil.which("chromium-browser"))
PORT_RANGE = range(8841, 8850)   # 프런트엔드 테스트 전용 포트 범위 (8765 는 쓰지 않음)
CHROME_TMPDIR_LIMIT = 60          # Chromium 은 TMPDIR 아래에 유닉스 소켓(경로 상한 108바이트)을 만들므로 이보다 긴 TMPDIR 이면 짧은 /tmp 사용


def chrome_env() -> dict[str, str]:
    """헤드리스 Chromium 의 실행 환경. TMPDIR 이 길면(유닉스 소켓 경로 상한) Chromium 이 시작 직후 중단해 DevTools 포트가 열리지 않으므로
    (E2E-11: 144자 TMPDIR 에서 중단, /tmp 에서는 정상 — 프로필 경로 길이는 무관) 짧은 /tmp 를 쓴다. /tmp 도 쓸 수 없으면 건너뛴다."""
    env = dict(os.environ)
    if len(tempfile.gettempdir()) <= CHROME_TMPDIR_LIMIT:
        return env
    if os.path.isdir("/tmp") and os.access("/tmp", os.W_OK):
        env["TMPDIR"] = "/tmp"
        return env
    pytest.skip("TMPDIR 경로 길이 초과 (유닉스 소켓 상한) → 짧은 TMPDIR 로 실행")
SCREENSHOT_ITEM = "PLATFORM-13"  # 내장 체크리스트에서 adb.screenshot 을 실행하는 항목 (시뮬레이션 백엔드가 PNG 를 돌려줌)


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
    pytest.skip("포트 범위 8841-8849 에 빈 포트 부족")


def _wait_http(url: str, timeout: float = 40.0) -> bytes:
    deadline = time.time() + timeout
    last: Exception | None = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                return r.read()
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(0.3)
    raise AssertionError(f"{url} 응답 없음: {last}")


class _Cdp:
    """최소 CDP 클라이언트 (websockets 동기 API): 명령 호출, JS 평가, 조건 대기, 이벤트 수집."""

    def __init__(self, ws):
        self.ws = ws
        self.seq = 0
        self.events: list[dict] = []

    def _recv(self, timeout: float):
        return json.loads(self.ws.recv(timeout=timeout))

    def call(self, method: str, **params):
        self.seq += 1
        self.ws.send(json.dumps({"id": self.seq, "method": method, "params": params}))
        deadline = time.time() + 30
        while time.time() < deadline:
            msg = self._recv(30)
            if msg.get("id") == self.seq:
                if "error" in msg:
                    raise AssertionError(f"{method}: {msg['error']}")
                return msg.get("result", {})
            self.events.append(msg)
        raise AssertionError(f"{method} 응답 없음")

    def drain(self, seconds: float = 0.5) -> None:
        deadline = time.time() + seconds
        while time.time() < deadline:
            try:
                self.events.append(self._recv(max(0.05, deadline - time.time())))
            except TimeoutError:
                return

    def eval(self, expr: str, await_promise: bool = False):
        r = self.call("Runtime.evaluate", expression=expr, returnByValue=True, awaitPromise=await_promise)
        assert "exceptionDetails" not in r, f"evaluate 예외: {r.get('exceptionDetails', {}).get('text')} ({expr[:80]})"
        return r.get("result", {}).get("value")

    def wait_js(self, expr: str, timeout: float = 30.0, label: str = "") -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.eval(expr):
                return
            time.sleep(0.25)
        raise AssertionError(f"조건 미충족: {label or expr[:60]}")

    def problems(self) -> list[str]:
        """예외, console.error/warning, Log error/warning(CSP 위반 포함), Audits 이슈, 4xx/5xx 응답, 로드 실패.

        유일한 예외: 브라우저가 자동으로 요청하는 /favicon.ico 의 404 와 그 네트워크 오류 줄 (서버 라우트 부재, 대시보드 코드와 무관)."""
        out: list[str] = []
        favicon_requests: set[str] = set()
        for ev in self.events:
            m, p = ev.get("method"), ev.get("params", {})
            if m == "Network.requestWillBeSent" and str(p.get("request", {}).get("url", "")).endswith("/favicon.ico"):
                favicon_requests.add(str(p.get("requestId")))
            if m == "Network.responseReceived" and str(p.get("requestId")) in favicon_requests:
                continue
            if m == "Log.entryAdded" and str(p.get("entry", {}).get("url", "")).endswith("/favicon.ico"):
                continue
            if m == "Runtime.exceptionThrown":
                out.append("exception: " + json.dumps(p.get("exceptionDetails", {}), ensure_ascii=False)[:300])
            elif m == "Runtime.consoleAPICalled" and p.get("type") in ("error", "warning", "assert"):
                out.append(f"console.{p['type']}: " + " ".join(str(a.get("value", a.get("description"))) for a in p.get("args", []))[:300])
            elif m == "Log.entryAdded" and p.get("entry", {}).get("level") in ("error", "warning"):
                out.append(f"log.{p['entry']['level']} [{p['entry'].get('source')}]: {p['entry'].get('text')}"[:300])
            elif m == "Audits.issueAdded":
                out.append(f"audit issue: {p.get('issue', {}).get('code')}")
            elif m == "Network.responseReceived" and p.get("response", {}).get("status", 0) >= 400:
                out.append(f"http {p['response']['status']}: {p['response'].get('url')}")
            elif m == "Network.loadingFailed":
                out.append(f"loading failed: {p.get('errorText')}")
        return out


@pytest.mark.skipif(CHROME is None, reason="google-chrome/chromium 없음")
def test_dashboard_in_headless_chromium_has_no_console_errors(tmp_path):
    """xraygun serve --demo android 를 헤드리스 Chromium 으로 열어 콘솔 오류·CSP 위반·실패 요청이 없고(브라우저 자동 /favicon.ico
    요청의 404 만 예외) 새 렌더링 경로가 동작한다."""
    import websockets.sync.client as wsc

    server_port, debug_port = _free_ports(2)
    url = f"http://127.0.0.1:{server_port}"
    server = subprocess.Popen([sys.executable, "-m", "xraygun.cli", "serve", "--demo", "android", "--port", str(server_port)],
                              cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    profile = tempfile.mkdtemp(prefix="xraygun-chrome-", dir=str(tmp_path))
    chrome = None
    try:
        _wait_http(f"{url}/api/summary")
        chrome = subprocess.Popen([CHROME, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
                                   f"--remote-debugging-port={debug_port}", f"--user-data-dir={profile}",
                                   "--window-size=1440,900", "about:blank"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=chrome_env())
        targets = json.loads(_wait_http(f"http://127.0.0.1:{debug_port}/json"))
        page = next(t for t in targets if t.get("type") == "page")
        with wsc.connect(page["webSocketDebuggerUrl"], max_size=64 * 1024 * 1024) as ws:
            cdp = _Cdp(ws)
            for dom in ("Runtime", "Log", "Page", "Network", "Audits"):
                cdp.call(f"{dom}.enable")
            cdp.call("Page.navigate", url=url + "/")
            cdp.wait_js("window.xraygun && window.xraygun.state.items.size > 0", label="스냅샷 수신")
            # 1. 기기 배지: 시뮬레이션 (WebSocket 배지와 별도), 툴팁에 백엔드 설명·연결 시각·점검 환경
            cdp.wait_js("!document.getElementById('device').hidden", label="기기 배지 표시")
            assert cdp.eval("document.getElementById('device-text').textContent") == "시뮬레이션"
            assert cdp.eval("document.getElementById('device').dataset.state") == "demo"
            assert cdp.eval("document.getElementById('conn-text').textContent") == "연결됨"
            cdp.wait_js("document.getElementById('device').title.includes('점검 환경')", timeout=60, label="점검 환경 툴팁")
            title = cdp.eval("document.getElementById('device').title")
            assert "demo(시뮬레이션)" in title and "연결 시각" in title and "Android 13" in title
            # 2. 상세 패널: 입력 경로(manifest, source_dir), 스크린샷 썸네일(/evidence/), 플러그인 행 펼침(data 키/값·파일 링크)
            cdp.eval(f"window.xraygun.select('{SCREENSHOT_ITEM}')")
            cdp.wait_js("!document.getElementById('detail').hidden", label="상세 패널")
            inputs = cdp.eval("document.getElementById('inputs').textContent")
            assert "manifest" in inputs and "source_dir" in inputs and "AndroidManifest.xml" in inputs
            cdp.wait_js("document.querySelectorAll('#evidence-files img').length > 0", timeout=90, label="스크린샷 썸네일")
            cdp.wait_js("Array.from(document.querySelectorAll('#evidence-files img')).every((i) => i.complete && i.naturalWidth > 0)",
                        label="썸네일 로드 (/evidence/ 200)")
            assert all(src.startswith("/evidence/screenshots/") for src in
                       cdp.eval("Array.from(document.querySelectorAll('#evidence-files img')).map((i) => i.getAttribute('src'))"))
            cdp.eval("document.querySelector('.check-toggle[data-check=\"adb.screenshot\"]').click()")
            cdp.wait_js("document.querySelector('.check-detail .kv') !== null", label="플러그인 상세 펼침")
            keys = cdp.eval("Array.from(document.querySelectorAll('.check-detail .kv dt')).map((d) => d.textContent)")
            assert "files" in keys and cdp.eval("document.querySelectorAll('.check-detail .kv a').length") >= 1
            assert cdp.eval("document.querySelector('.check-detail .check-evidence').textContent").startswith("저장 경로:")
            assert "다음 자동 실행" in cdp.eval("document.querySelector('[data-countdown]').textContent")
            # 3. 비고 저장 → 이력 kind '비고', 비고 아래 자동 요약 병기
            status = cdp.eval("fetch('/api/items/" + SCREENSHOT_ITEM + "/status', {method: 'POST', headers: {'content-type': "
                              "'application/json'}, body: JSON.stringify({status: null, note: '점검자 메모', by: 'dashboard'})})"
                              ".then((r) => r.status)", True)
            assert status == 200
            cdp.wait_js("Array.from(document.querySelectorAll('#history .history-kind')).some((d) => d.textContent === '비고')",
                        label="이력 kind 비고")
            cdp.wait_js("!document.getElementById('auto-summary').hidden", label="자동 요약")
            assert cdp.eval("document.getElementById('auto-summary').textContent").startswith("자동 요약: ")
            # 4. 검색 '증적 포함': 증적에만 있는 문자열(스크린샷 경로)은 체크 시에만 일치
            cdp.eval("(() => { const s = document.getElementById('search'); s.value = 'screenshots/com.example.demoapp_'; "
                     "s.dispatchEvent(new Event('input')); })()")
            time.sleep(0.3)
            assert cdp.eval("document.querySelectorAll('#items-body tr[data-id]').length") == 0
            cdp.eval("document.getElementById('search-evidence').click()")
            time.sleep(0.3)
            assert cdp.eval("document.querySelectorAll('#items-body tr[data-id]').length") >= 1
            cdp.eval("document.getElementById('btn-reset-filters').click()")
            assert cdp.eval("document.getElementById('search-evidence').checked") is False
            # 5. 로그 '기기' 분류 필터: 점검 환경 기록 줄만
            cdp.eval("(() => { const l = document.getElementById('log-level'); l.value = 'device'; l.dispatchEvent(new Event('change')); })()")
            time.sleep(0.3)
            lines = cdp.eval("Array.from(document.querySelectorAll('#log-body .log-line')).map((d) => "
                             "[d.dataset.category, d.querySelector('.log-msg').textContent])")
            assert lines and all(cat == "device" for cat, _ in lines) and any("점검 환경 기록" in msg for _, msg in lines)
            cdp.eval("(() => { const l = document.getElementById('log-level'); l.value = ''; l.dispatchEvent(new Event('change')); })()")
            cdp.eval("document.getElementById('theme-toggle').click()")
            cdp.drain(1.0)
            assert cdp.problems() == []
    finally:
        if chrome is not None:
            chrome.terminate()
            try:
                chrome.wait(5)
            except subprocess.TimeoutExpired:
                chrome.kill()
        server.terminate()
        try:
            server.wait(10)
        except subprocess.TimeoutExpired:
            server.kill()


# ---------------------------------------------------------------- P12: 하단 패널(로그 / 후킹 / 트래픽)·로그 필터·상단 칩 (상세는 tests/test_p12_ui.py)
def test_log_card_hosts_pane_tabs_and_log_filter_gains_hook_flow_options():
    """로그 카드의 탭(#pane-tabs)으로 로그 / 후킹 / 트래픽 패널을 바꾸고, 로그 레벨 필터는 hook / flow 분류 옵션을 갖되 기기 분기는 유지한다."""
    html, js = read("index.html"), read("app.js")
    for el_id in ("pane-tabs", "hooks-body", "flows-body", "flow-detail", "traffic-banner", "pin-dialog", "hook-state", "traffic-state",
                  "hook-observations", "flow-observations", "pinned-evidence"):
        assert f'id="{el_id}"' in html, f"{el_id} 없음"
    assert '<option value="device">기기</option>' in html
    assert '<option value="hook">후킹</option>' in html and '<option value="flow">트래픽</option>' in html
    vis = fn_body(js, "logVisible")
    assert "if (state.logLevel === 'device') return logCategory(entry) === 'device';" in vis
    assert "if (state.logLevel === 'hook' || state.logLevel === 'flow') return logCategory(entry) === state.logLevel;" in vis
    for name in ("setPane", "renderHooks", "renderFlows", "renderHookObservations", "renderFlowObservations", "renderPinned",
                 "applyHookStatus", "applyHookEvents", "applyFlows"):
        assert f"function {name}(" in js, f"{name} 없음"
    assert "'xraygun.pane'" in js
    handle = fn_body(js, "handleEvent")
    assert "ev.type === 'hook'" in handle and "ev.type === 'hook_events'" in handle and "ev.type === 'flows'" in handle
    # 기존 로그 카드 동작(접기·건수·일시정지·지우기)은 유지
    assert 'id="log-toggle"' in html and 'id="log-count"' in html and 'id="log-pause"' in html and 'id="log-clear"' in html
    assert "innerHTML" not in js
    assert re.findall(r'<link[^>]+href=["\']([^"\']+)["\']', html) == ["/static/style.css"]
