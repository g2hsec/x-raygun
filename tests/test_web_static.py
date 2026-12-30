"""대시보드의 문서 틀과 이전 화면에서 이어받은 동작: 말투, 판정 표기, 기기 상태, 재연결, 서버가 주는 자료, 시험용 체크리스트 구성.

파일 구성, 보안 규칙, 색, 브라우저 동작은 test_web_shell.py 와 탭별 시험(test_web_{vulns,stores,live,dump}.py)이 확인한다.
화면 없이 확인할 수 있는 동작은 web/js 의 모듈을 node 로 그대로 실행한다 (node 가 없으면 건너뜀).
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from test_web_shell import SCRIPTS, WEB, needs_node, rel, run_node  # noqa: E402

from xraygun.checklist import load_checklist  # noqa: E402
from xraygun.report import result_label  # noqa: E402

FIXTURE = ROOT / "tests" / "fixtures" / "web_checklist.yaml"
VALIDATOR = ROOT / "scripts" / "validate_checklist.py"
SHOT = ROOT / "scripts" / "screenshots" / "dashboard_shot.js"

ALLOWED_PLUGINS = {"manifest.debuggable", "manifest.allow_backup", "source.grep", "adb.root_detection",
                   "adb.flag_secure", "adb.logcat_sensitive"}
ALL_GROUPS = {"STORAGE", "CRYPTO", "AUTH", "NETWORK", "PLATFORM", "CODE", "RESILIENCE", "PRIVACY"}
EMOJI = re.compile("[\U0001F000-\U0001FAFF☀-➿⬀-⯿↔-⇿⌀-⏿■-◿️‍]")
EXCLAMATION = re.compile(r"[가-힣][)\]\s]*!(?!=)")
ASCII_ARROW = re.compile(r"->|=>")


def module(name: str) -> str:
    return f"const {name} = await import({json.dumps((WEB / 'js' / f'{name}.js').as_uri())});\n"


# ---------------------------------------------------------------- 문서 틀과 말투
def test_page_declares_language_encoding_viewport_and_a_skip_link():
    page = (WEB / "index.html").read_text(encoding="utf-8")
    assert '<html lang="ko">' in page and '<meta charset="utf-8">' in page and 'name="viewport"' in page and "<title>x-raygun" in page
    skip = re.search(r'<body>\s*<a class="skip" href="#(\w+)">', page)
    assert skip and re.search(rf'id="{skip.group(1)}"[^>]*tabindex="-1"', page), "본문 바로가기는 첫 요소이고 가리키는 곳이 초점을 받을 수 있어야 함"


@pytest.mark.parametrize("path", [WEB / "index.html", *SCRIPTS], ids=lambda path: path.relative_to(WEB).as_posix())
def test_korean_text_has_no_exclamation_or_ascii_arrow(path):
    """감탄문과 -> => 는 화면 문구에 쓰지 않는다. 코드의 화살표 함수는 문자열 밖이므로 따옴표 안의 글만 본다."""
    source = path.read_text(encoding="utf-8")
    assert not EXCLAMATION.search(source), EXCLAMATION.search(source)
    quoted = re.findall(r"'((?:[^'\\\n]|\\.)*)'", source) if path.suffix == ".js" else re.findall(r">([^<]+)<", source)
    assert not [text for text in quoted if re.search(r"[가-힣]", text) and ASCII_ARROW.search(text)]


# ---------------------------------------------------------------- 판정과 상태의 표기
RESULT_ROWS = [
    ({"status": "pass"}, "양호", ""),
    ({"status": "pass", "data": {"support_only": True}}, "양호 (보조)", "보조 근거"),
    ({"status": "pass", "stale": "이전 빌드 결과"}, "양호 (이전 빌드 결과)", "이전 빌드 결과"),
    ({"status": "pass", "data": {"support_only": True}, "stale": "이전 판정 기준 결과"}, "양호 (보조, 이전 판정 기준 결과)", "보조 근거, 이전 판정 기준 결과"),
    ({"status": "fail", "data": {"support_only": True}, "stale": "이전 빌드 결과"}, "취약 (이전 빌드 결과)", "이전 빌드 결과"),
    ({"status": "review", "stale": "다른 앱 결과"}, "확인필요 (다른 앱 결과)", "다른 앱 결과"),
    ({"status": "skip"}, "미수행", ""),
]


@needs_node
def test_weak_and_old_results_are_marked_like_in_the_report():
    """이것만으로 양호로 보지 않는 결과, 이전 빌드나 다른 앱의 결과는 보고서와 같은 조건으로 표시한다."""
    got = run_node(module("item") + f"result = {json.dumps([row for row, *_ in RESULT_ROWS])}.map(item.resultMarks);")
    assert got == [marks for *_, marks in RESULT_ROWS]
    assert [result_label(row) for row, *_ in RESULT_ROWS] == [label for _, label, _ in RESULT_ROWS]


def test_check_results_and_traffic_results_use_the_same_badge():
    """점검별 결과와 통신 기록의 결과가 같은 함수로 판정을 표시해, 보조 근거와 이전 결과 표시가 한쪽에서만 빠지지 않는다."""
    source = (WEB / "js/item.js").read_text(encoding="utf-8")
    bodies = {name: re.search(rf"\nfunction {name}\(.*?\n}}\r?\n", source, re.S).group(0) for name in ("checkResult", "flowResult")}
    assert all("resultBadge(r)" in body and "statusBadge(" not in body for body in bodies.values()), bodies


@needs_node
def test_a_lost_device_is_shown_before_the_simulation_and_keeps_its_reason():
    got = run_node("""const demo = { target: { device: 'demo' } }, real = { target: { device: 'R3CX' } };
const env = { props: { 'ro.product.model': 'Pixel 8', 'ro.build.version.release': '15' } }, ios = { device: { ProductType: 'iPhone16,2', ProductVersion: '18.1' } };
const lost = { connected: false, detail: 'adb: device offline', since: '2026-12-29T09:00:00+09:00' };
const show = (snapshot, device, environment = null) => { const { state, name, os, detail, since } = format.deviceInfo({ snapshot, device, environment, hooks: null }); return [state, name, os, detail, since]; };
result = [show(demo, null), show(demo, lost, env), show(real, lost), show(demo, { connected: true }, env), show(real, { connected: true, detail: 'USB' }, ios)];""")
    lost = ["adb: device offline", "2026-12-29T09:00:00+09:00"]
    assert got == [["unknown", "", "", "", None], ["disconnected", "Pixel 8", "Android 15", *lost], ["disconnected", "", "", *lost],
                   ["demo", "Pixel 8", "Android 15", "", None], ["connected", "iPhone16,2", "iOS 18.1", "USB", None]]


@needs_node
def test_running_state_comes_before_the_verdict_and_times_come_from_the_last_check():
    got = run_node("""const item = (more, state = {}) => ({ id: 'A-01', state: { status: 'fail', ...state }, ...more }), iso = (at) => at && at.toISOString();
result = [[item({ running: true, queued: true, device_wait: true }), item({ queued: true, device_wait: true }), item({ device_wait: true }), item({})].map(format.shownStatus),
  [item({}, { evaluated_at: '2026-12-29T00:00:00Z', updated_at: '2026-12-29T05:00:00Z' }), item({}, { updated_at: '2026-12-29T05:00:00Z' }), item({}, { status: 'na', updated_at: '2026-12-29T05:00:00Z' })].map((one) => iso(format.lastCheck(one)))];""")
    assert got == [["running", "queued", "device_wait", "fail"], ["2026-12-29T00:00:00.000Z", "2026-12-29T05:00:00.000Z", None]]


# ---------------------------------------------------------------- 재연결과 새 세션
@needs_node
def test_reconnect_waits_at_most_ten_seconds_and_never_asks_for_the_state_again():
    """서버는 연결될 때마다 전체 상태를 먼저 보낸다. 다시 요청하면 같은 화면을 두 번 그린다."""
    got = run_node(f"""const waits = [], sent = [], sockets = [], timers = [], real = setTimeout;
globalThis.window = {{ location: {{ protocol: 'http:', host: '127.0.0.1:1' }} }};
globalThis.setTimeout = (run, ms) => {{ if (ms < 1000) return real(run, ms); waits.push(ms); return timers.push(run); }};
globalThis.WebSocket = class {{ static OPEN = 1; constructor(url) {{ this.url = url; this.readyState = 0; this.on = {{}}; sockets.push(this); }} addEventListener(name, run) {{ this.on[name] = run; }} send(text) {{ sent.push(text); }} }};
const ws = await import({json.dumps((WEB / 'js/ws.js').as_uri())}), open = (one) => {{ one.readyState = 1; one.on.open(); }}, close = (one) => {{ one.readyState = 3; one.on.close(); }};
ws.connect();
open(sockets.at(-1));
const first = [state.store.conn, state.store.logs.length];
for (let i = 0; i < 6; i += 1) {{ close(sockets.at(-1)); timers.at(-1)(); }}
const waiting = state.store.conn;
ws.reconnectNow();
open(sockets.at(-1));
sockets.at(-1).on.message({{ data: '깨진 자료' }});
close(sockets.at(-1));
result = {{ first, waiting, waits, sent, url: sockets[0].url, notes: state.store.logs.map((entry) => entry.msg) }};""")
    assert got["first"] == ["connected", 0] and got["waiting"] == "reconnecting"
    assert got["waits"] == [1000, 2000, 4000, 8000, 10000, 10000, 1000] and got["sent"] == [] and got["url"] == "ws://127.0.0.1:1/ws"
    assert got["notes"] == ["서버 연결 끊김, 1초 뒤 다시 연결", "서버에 다시 연결됨, 전체 상태를 새로 받음", "서버 연결 끊김, 1초 뒤 다시 연결"]


@needs_node
def test_a_new_hook_session_starts_with_an_empty_list():
    got = run_node("""const hook = (session_id, state_ = 'attached') => state.applyEvent({ type: 'hook', hook: { enabled: true, state: state_, session_id } }), size = () => state.store.hookEvents.length;
state.applyEvent({ type: 'snapshot', items: [], logs: [], summary: {}, hooks: { enabled: true, state: 'attached', session_id: 'hk-1' } });
state.applyEvent({ type: 'hook_events', events: [{ session: 'hk-1', seq: 1, ts: 1 }, { session: 'hk-1', seq: 2, ts: 2 }] });
const sizes = [size()];
hook('hk-1', 'detached');
sizes.push(size());
hook('hk-2');
sizes.push(size());
result = [sizes, state.store.logs.map((entry) => [entry.msg.split(':')[0], entry.level])];""")
    assert got == [[2, 2, 0], [["후킹 상태 detached", "warn"], ["후킹 상태 attached", "info"]]]


# ---------------------------------------------------------------- 서버가 주는 자료와 화면 캡처 스크립트
def test_snapshot_carries_the_items_and_the_standards_the_page_links_to():
    from fastapi.testclient import TestClient

    from xraygun.engine import Engine
    from xraygun.models import Target
    from xraygun.server import create_app

    engine = Engine(load_checklist(str(FIXTURE)), Target(platform="android", package="com.example.demoapp", device="demo"), run_on_start=False)
    snap = TestClient(create_app(engine, manage_lifecycle=False, allowed_hosts=("testserver",))).get("/api/snapshot").json()
    assert snap["type"] == "snapshot" and len(snap["items"]) == 12
    assert set(snap["standards"]) >= {"MASVS-STORAGE-1", "MASWE-0001", "MASTG-TEST-0207", "M9"}


def test_guide_names_the_confirm_window_of_a_locked_item_as_the_page_does():
    source = (WEB / "js" / "item.js").read_text(encoding="utf-8")
    title = re.search(r"title: `\$\{item\.id\} ([^`]+)`, body: \[`직접 정한 판정", source)
    assert title and f"`<ID> {title.group(1)}` 확인 창" in (ROOT / "docs" / "guide" / "ko" / "usage.md").read_text(encoding="utf-8")


@needs_node
def test_screenshot_script_opens_only_tabs_of_the_page(tmp_path):
    copy = tmp_path / "shot.mjs"
    copy.write_bytes(SHOT.read_bytes())
    done = subprocess.run(["node", "--check", str(copy)], capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert done.returncode == 0, done.stderr
    tabs = {path.stem for path in SCRIPTS if rel(path).startswith("js/tabs/")}
    opened = set(re.findall(r"'#/(\w+)", SHOT.read_text(encoding="utf-8")))
    assert opened == tabs, "찍지 않는 탭이나 없는 탭"


# ---------------------------------------------------------------- 시험용 체크리스트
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


@pytest.mark.skipif(not VALIDATOR.is_file(), reason="validate_checklist.py 없음")
def test_fixture_passes_checklist_validator_format_rules():
    proc = subprocess.run([sys.executable, str(VALIDATOR), "--part", str(FIXTURE)],
                          capture_output=True, text=True, timeout=120, cwd=str(ROOT))
    assert proc.returncode == 0, proc.stdout + proc.stderr
