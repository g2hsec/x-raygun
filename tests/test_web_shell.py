"""새 대시보드의 틀 (xraygun/web/index.html, css/, js/): 파일 구성, 보안 규칙, 문구 규칙, 순수 함수, 실제 브라우저 동작.

- 정적 검사: 인라인 스크립트·스타일 없음, 문자열을 HTML 로 해석하는 경로 없음, 외부 주소 없음, 탭별 CSS 가 다른 탭에 번지지 않음
- node 검사: 값 조각내기, 주소 변환, 이벤트 반영은 화면 없이 확인 (node 가 없으면 건너뜀)
- 브라우저 검사: 시뮬레이션 서버를 헤드리스 Chrome 이나 Edge 로 열어 확인 (브라우저가 없으면 건너뜀)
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
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from xraygun.models import RAW_VALUES_WARNING  # noqa: E402

WEB = ROOT / "xraygun" / "web"
TABS = ("stores", "overview", "vulns", "checklist", "hooks", "traffic", "dump", "report", "device")          # 화면의 차례이자 숫자 키 1~9
FIRST = "window.xraygun && window.xraygun.store.ready && document.querySelector('.t-stores .all tr[data-i] td')"          # 첫 화면: 저장소의 모든 값
PAGE = WEB / "index.html"
SCRIPTS = sorted((WEB / "js").rglob("*.js"))
STYLES = sorted((WEB / "css").glob("*.css"))
SOURCES = [PAGE, *STYLES, *SCRIPTS]

EMOJI = re.compile("[\U0001F000-\U0001FAFF☀-➿⬀-⯿↔-⇿⌀-⏿■-◿️‍]")
ARROWS = re.compile("[←↔⇒]")
POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|세요|십시오)")
BANNED = re.compile(r"(?<![A-Za-z])AI(?![A-Za-z])|인공지능|스마트")
PROSE_TILDE = re.compile(r"[가-힣0-9]\s*~(?![/\\])|~\s*[가-힣]")
HTML_SINKS = re.compile(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|createContextualFragment|DOMParser|\beval\(|new Function|cssText|setAttribute\('style'")
IMPORT = re.compile(r"import\s+(?:\{([^}]*)\}|\*\s+as\s+\w+)\s+from\s+'([^']+)'")


def text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def rel(path: Path) -> str:
    return path.relative_to(WEB).as_posix()


# ---------------------------------------------------------------- 파일 구성
def test_page_loads_the_shared_styles_every_tab_style_and_two_scripts():
    page = text(PAGE)
    assert re.findall(r'<link rel="stylesheet" href="([^"]+)">', page) == [f"/static/css/{name}.css" for name in ("base", "shell", "item", *TABS)]
    # 고른 화면 색은 본문을 그리기 전에 정함. 나머지는 모듈 하나에서 시작
    assert re.findall(r"<script[^>]*>", page) == ['<script src="/static/js/theme.js">', '<script type="module" src="/static/js/main.js">']
    assert sorted(path.name for path in WEB.iterdir()) == ["css", "index.html", "js"]          # 읽지 않는 파일을 함께 배포하지 않음


@pytest.mark.parametrize("name", TABS)
def test_every_tab_module_exports_the_same_shape(name):
    source = text(WEB / "js" / "tabs" / f"{name}.js")
    exported = set(re.findall(r"export\s+(?:async\s+)?(?:function|const|let)\s+(\w+)", source))
    for line in re.findall(r"^export const ([^;]+);", source, re.M):
        exported |= set(re.findall(r"(?:^|,\s)(\w+)\s=", line))
    assert exported >= {"id", "title", "mount", "update", "unmount", "keys"}
    assert re.search(rf"\bid = '{name}'", source)


def test_imports_point_to_existing_modules_and_exported_names():
    for path in SCRIPTS:
        for names, target in IMPORT.findall(text(path)):
            module = (path.parent / target).resolve()
            assert module.is_file(), f"{rel(path)}: {target} 없음"
            source = text(module)
            for name in filter(None, (part.split(" as ")[0].strip() for part in names.split(","))):
                assert re.search(rf"export\s+(?:async\s+)?(?:function|const|let)\s+(?:\w+\s=[^;]*,\s)?{re.escape(name)}(?![\w$])", source), f"{rel(path)}: {target} 에 {name} 없음"


@pytest.mark.parametrize("name", TABS)
def test_tab_styles_stay_inside_their_tab(name):
    """탭 CSS 는 모두 함께 읽히므로 .t-<탭> 밖의 요소에 닿으면 다른 탭의 표가 깨진다."""
    css = re.sub(r"/\*.*?\*/", "", text(WEB / "css" / f"{name}.css"), flags=re.S)
    css = re.sub(r"@keyframes\s+\w+\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}", "", css)
    for selectors in re.findall(r"([^{}]+)\{", css):
        if selectors.strip().startswith("@"):
            continue
        for selector in re.split(r",(?![^(]*\))", selectors):
            assert selector.strip().startswith(f".t-{name}"), f"{name}.css: {selector.strip()}"


# ---------------------------------------------------------------- 보안 규칙
def test_page_has_no_inline_script_style_or_handler():
    page = text(PAGE)
    assert "<style" not in page and not re.search(r"\sstyle\s*=", page) and not re.search(r"\son\w+\s*=", page)
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", page)


@pytest.mark.parametrize("path", SCRIPTS, ids=rel)
def test_scripts_never_parse_strings_as_html(path):
    code = re.sub(r"/\*.*?\*/", "", text(path), flags=re.S)
    assert not HTML_SINKS.search(code), "앱이 정한 문자열을 HTML 로 해석하는 경로 금지"


@pytest.mark.parametrize("path", SOURCES, ids=rel)
def test_no_external_resources(path):
    allowed = ("http://www.w3.org/2000/svg", "http://localhost/")
    source = text(path)
    for url in re.findall(r"https?://[A-Za-z0-9.-]+[^'\"\s)]*", source):
        assert url in allowed, url
    assert "@import" not in source and not re.search(r"url\(\s*['\"]?(?:https?:)?//", source)


# ---------------------------------------------------------------- 문구와 색
@pytest.mark.parametrize("path", SOURCES, ids=rel)
def test_writing_rules(path):
    source = text(path)
    for rule in (EMOJI, ARROWS, POLITE, BANNED):
        assert not rule.search(source), f"{rule.pattern}: {rule.search(source)}"
    for number, line in enumerate(source.splitlines(), 1):
        assert not PROSE_TILDE.search(line), f"{number}: {line[:120]}"


def test_raw_value_notice_is_part_of_the_page():
    page = text(PAGE)
    notice = re.search(r'<p id="raw-values".*?</p>', page, re.S)
    assert notice and RAW_VALUES_WARNING in notice.group(0) and 'role="note"' in notice.group(0)
    assert "hidden" not in notice.group(0)
    assert not any("'#raw-values').hidden" in text(path) for path in SCRIPTS)


def _light(color: str) -> float:
    raw = color.lstrip("#")
    raw = "".join(c * 2 for c in raw) if len(raw) == 3 else raw
    parts = [int(raw[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    r, g, b = (v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4 for v in parts)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_text_colors_meet_wcag_aa_on_every_surface_in_both_themes(theme):
    base = text(WEB / "css" / "base.css")
    blocks = {"dark": re.search(r":root\{(.*?)\}", base, re.S)[1], "light": re.search(r":root\[data-theme=light\]\{(.*?)\}", base, re.S)[1]}
    token = dict(re.findall(r"--([a-z0-9-]+):(#[0-9A-Fa-f]{3,6})\b", blocks[theme]))
    for name in ("ink", "ink2", "ink3", "accent", "fail-t", "rev-t", "pass-t", "man", "na"):
        for surface in ("page", "panel", "sub", "hover", "sel", "sel2", "side"):
            if (name, surface) == ("accent", "sel"):
                continue            # 고른 줄에는 강조색 글자를 쓰지 않음
            a, b = _light(token[name]), _light(token[surface])
            assert (max(a, b) + 0.05) / (min(a, b) + 0.05) >= 4.5, f"{theme} --{name} / --{surface}"
    a, b = _light(token["mark-t"]), _light(token["mark"])
    assert (max(a, b) + 0.05) / (min(a, b) + 0.05) >= 4.5
    assert f"color-scheme:{theme}" in blocks[theme] and not any("prefers-color-scheme" in text(path) for path in SOURCES)
    assert "prefers-reduced-motion:reduce" in base


# ---------------------------------------------------------------- 화면 없이 확인하는 함수
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node 없음")


def run_node(code: str) -> Any:
    """web/js 를 모듈로 불러 code 를 실행하고, 마지막에 담은 result 를 돌려준다."""
    names = {name: (WEB / "js" / f"{name}.js").as_uri() for name in ("format", "router", "links", "state")}
    loads = "\n".join(f"const {name} = await import({json.dumps(uri)});" for name, uri in names.items())
    done = subprocess.run(["node", "--input-type=module", "-"], input=f"{loads}\nlet result;\n{code}\nconsole.log(JSON.stringify(result));",
                          capture_output=True, text=True, encoding="utf-8", timeout=30, cwd=str(ROOT))
    assert done.returncode == 0, done.stderr[-1500:]
    return json.loads(done.stdout.strip().splitlines()[-1])


@needs_node
def test_scripts_have_valid_syntax(tmp_path):
    for path in SCRIPTS:
        copy = tmp_path / f"{rel(path).replace('/', '-')[:-3]}.mjs"
        copy.write_bytes(path.read_bytes())
        done = subprocess.run(["node", "--check", str(copy)], capture_output=True, text=True, encoding="utf-8", timeout=30)
        assert done.returncode == 0, f"{rel(path)}: {done.stderr[:600]}"


@needs_node
def test_exposed_spans_are_code_points_and_never_change_the_text():
    value = "가\U0001F600비밀 010-1234-5678"
    start = value.index("010")
    got = run_node(f"""const v = {json.dumps(value)};
result = [format.pieces(v, [[{start}, {start + 13}]]), format.pieces('abcdef', [[1, 3], [2, 4]]), format.pieces('abc', [[-5, 1], [2, 99], [3, 2], null, ['x', 1]].filter(Boolean)), format.pieces('', [[0, 3]]), format.pieces('abc', null)];""")
    assert got[0] == [{"text": value[:start], "hit": False}, {"text": "010-1234-5678", "hit": True}]
    assert got[1] == [{"text": "a", "hit": False}, {"text": "bcd", "hit": True}, {"text": "ef", "hit": False}]
    assert "".join(part["text"] for part in got[2]) == "abc" and got[3] == [] and got[4] == [{"text": "abc", "hit": False}]


@needs_node
def test_links_allow_only_web_addresses_and_files_inside_the_evidence_folder():
    got = run_node("""result = {
  bad: ['javascript:alert(1)', 'data:text/html,x', 'file:///c:/x', 'vbscript:x', ''].map((v) => format.safeHref(v)),
  good: ['https://mas.owasp.org/x', '/evidence/a.png'].map((v) => format.safeHref(v)),
  evidence: ['STORAGE-01/a b#1.png', 'STORAGE-01\\\\x.txt', '../secret', 'a/../../b', 'C:/x', 'javascript:x', '', 'a//b'].map((path) => links.evidenceUrl({ path })),
  refs: [{ tab: 'stores', path: 'shared_prefs/auth.xml', table: 'auth', key: 'user pw', row: 0, col: 'value' }, { tab: 'hooks', ref: 's1:42' }, { tab: 'flows', id: 'f/1' },
         { tab: 'dumps', id: 'd1', file: 'a.dex', address: null }, { tab: 'code', path: 'A.java' }, null].map((ref) => links.refHash(ref)) };""")
    assert got["bad"] == [None] * 5 and all(got["good"])
    assert got["evidence"] == ["/evidence/STORAGE-01/a%20b%231.png", "/evidence/STORAGE-01/x.txt", None, None, None, None, None, None]
    assert got["refs"] == ["#/stores?path=shared_prefs%2Fauth.xml&table=auth&key=user+pw&row=0&col=value", "#/hooks/s1%3A42", "#/traffic/f%2F1", "#/dump/d1?file=a.dex", None, None]


@needs_node
def test_vulnerable_results_can_be_picked_out_of_the_log():
    got = run_node(f"const logs = await import({json.dumps((WEB / 'js/logs.js').as_uri())});" + """
      const all = [{ level: 'fail', msg: 'STORAGE-01: 취약' }, { level: 'warn', msg: 'x' }, { level: 'ok', msg: '기기 연결됨: Pixel' }, { level: 'info', category: 'hook', msg: 'y' }];
      result = ['', 'fail', 'warn', 'device', 'hook'].map((kind) => all.filter((entry) => logs.logMatches(entry, kind)).length);""")
    assert got == [4, 1, 1, 1, 1]


@needs_node
def test_address_round_trip():
    got = run_node("""const back = (tab, path, query) => router.parseHash(router.formatHash(tab, path, query));
result = [back('stores', ['app/db'], { path: 'databases/a&b.db', key: '값 1' }), router.parseHash(''), router.parseHash('#/vulns/%E0%A4%A'), back('vulns', [], { status: 'fail' })];""")
    assert got[0] == {"tab": "stores", "path": ["app/db"], "query": {"path": "databases/a&b.db", "key": "값 1"}}
    assert got[1] == {"tab": "stores", "path": [], "query": {}} and got[2]["path"] == ["%E0%A4%A"]
    assert got[3] == {"tab": "vulns", "path": [], "query": {"status": "fail"}}


@needs_node
def test_status_lines_say_what_the_server_reported():
    got = run_node("""const line = (v) => v && [v.dot, v.text];
result = { hooks: [null, { state: 'attached', scripts: [{ state: 'loaded' }, { state: 'error' }] }, { state: 'detached' }, { state: 'error' }, { enabled: false }].map((v) => line(format.hookLine(v))),
  traffic: [null, { active_session: null }, { active_session: {}, received_any: false }, { active_session: {}, received_any: true }, { active_session: { proxy_reachable: false }, received_any: true }].map((v) => line(format.trafficLine(v))),
  stores: [null, { state: 'idle' }, { state: 'ready', read_at: null }, { state: 'ready', read_at: '2026-12-29T09:00:00+09:00' }, { state: 'reading' }, { state: 'ready', watch: true }, { state: 'error', error: 'x' }].map((v) => line(format.storesLine(v))) };""")
    assert got["hooks"] == [["off", "후킹 사용 안 함"], ["", "후킹 연결됨, 스크립트 1개"], ["red", "후킹 연결 끊김"], ["red", "후킹 오류"], ["off", "후킹 사용 안 함"]]
    assert got["traffic"] == [["off", "트래픽 수집 사용 안 함"], ["warn", "트래픽 캡처 세션 없음"], ["warn", "프록시 수신 대기"], ["", "프록시 수신 중"], ["red", "기기에서 프록시 연결 안 됨"]]
    assert got["stores"] == [None, ["warn", "저장소 읽기 전"], ["warn", "저장소 읽기 전"], ["warn", "저장소 실시간 확인 꺼짐"], ["", "저장소 읽는 중"], ["", "저장소 확인 중"], ["red", "저장소 읽기 실패"]]


STATE_FIXTURE = """
const item = (id, status, more = {}) => ({ id, group: id.split('-')[0], checks: [{}], headline: `제목 ${id}`, state: { status, history: [], ...more.state }, ...more.item });
const snapshot = (items, more = {}) => ({ type: 'snapshot', ts: '2026-12-29T09:00:00+09:00', items, logs: [], summary: { running: 0, queued: 0, counts: {} }, ...more });
"""


@needs_node
def test_events_are_batched_per_part():
    got = run_node(STATE_FIXTURE + """const seen = [];
state.subscribe(['items'], (changes) => seen.push([...changes.keys()].sort().concat(changes.get('items') ? [...changes.get('items')] : ['전체'])));
state.applyEvent(snapshot([item('A-01', 'fail'), item('A-02', 'pending')]));
state.flush();
state.applyEvent({ type: 'item', item: item('A-02', 'pass') });
state.applyEvent({ type: 'item', item: item('A-02', 'review') });
state.applyEvent({ type: 'log', log: { ts: '2026-12-29T09:00:01+09:00', msg: 'x' } });
state.flush();
state.applyEvent({ type: 'log', log: { ts: '2026-12-29T09:00:02+09:00', msg: 'y' } });
state.flush();
result = { seen, tally: state.tally() };""")
    assert len(got["seen"]) == 2 and got["seen"][0][-1] == "전체" and got["seen"][1][-1] == "A-02"
    assert got["tally"]["fail"] == 1 and got["tally"]["review"] == 1 and got["tally"]["pass"] == 0


@needs_node
def test_verdict_stays_while_an_item_is_checked_again():
    """엔진은 점검하는 동안 판정 자리에 '점검 중'을 넣는다. 전체 점검을 누를 때마다 취약 건수가 0 으로 떨어지면 결과가 사라진 것처럼 보인다."""
    got = run_node(STATE_FIXTURE + """state.applyEvent(snapshot([item('A-01', 'fail'), item('A-02', 'pending')]));
const show = (id) => { const now = state.store.items.get(id); return [now.state.status, now.running, now.headline]; };
state.applyEvent({ type: 'item', item: { ...item('A-01', 'running'), headline: '확인 필요', running: true } });
state.applyEvent({ type: 'item', item: { ...item('A-02', 'running'), queued: true, running: false } });
const during = [show('A-01'), show('A-02'), state.tally().fail];
state.applyEvent({ type: 'item', item: item('A-01', 'pass') });
const after = show('A-01');
state.applyEvent(snapshot([item('A-03', 'running', { state: { history: [{ status: 'review' }] } })]));
result = { during, after, loaded: show('A-03') };""")
    assert got["during"] == [["fail", True, "제목 A-01"], ["pending", False, "제목 A-02"], 1]
    assert got["after"][0] == "pass" and got["loaded"][:2] == ["review", True]


@needs_node
def test_notices_of_the_page_survive_a_new_snapshot():
    got = run_node(STATE_FIXTURE + """state.applyEvent(snapshot([], { logs: [{ ts: '2026-12-29T08:59:00+09:00', msg: '서버 1' }] }));
state.notice('서버 연결 끊김', 'warn');
state.applyEvent(snapshot([], { ts: '2026-12-29T09:05:00+09:00', logs: [{ ts: '2026-12-29T08:59:00+09:00', msg: '서버 1' }, { ts: '2026-12-29T09:04:00+09:00', msg: '서버 2' }] }));
for (let i = 0; i < 1200; i += 1) state.applyEvent({ type: 'log', log: { ts: '2026-12-29T09:06:00+09:00', msg: String(i) } });
const kept = state.mergeLogs([{ ts: '2026-12-29T08:59:00+09:00', msg: '서버 1' }, { ts: '2026-12-29T09:04:00+09:00', msg: '서버 2' }], [{ ts: '2026-12-29T09:00:00+09:00', msg: '화면', local: true }]);
result = { kept: kept.map((entry) => entry.msg), size: state.store.logs.length };""")
    assert got["kept"] == ["서버 1", "화면", "서버 2"] and got["size"] == 1000


@needs_node
def test_run_progress_counts_only_a_full_run():
    got = run_node(STATE_FIXTURE + """const items = Array.from({ length: 10 }, (_, i) => item(`A-${i}`, 'pending'));
state.applyEvent(snapshot(items));
const step = (running, queued) => { state.applyEvent({ type: 'item', item: items[0], summary: { running, queued } }); return [state.runningAll(), state.store.run.left, state.store.run.total]; };
result = [step(1, 1), step(0, 0), step(4, 6), step(4, 1), step(0, 0)];""")
    assert got == [[False, 2, 2], [False, 0, 0], [True, 10, 10], [True, 5, 10], [False, 0, 0]]


@needs_node
def test_broken_events_do_not_stop_the_page():
    got = run_node(STATE_FIXTURE + """state.applyEvent(snapshot([item('A-01', 'fail'), null, { id: 'A-02' }]));
for (const event of [null, 'x', { type: '새 종류' }, { type: 'item', item: null }, { type: 'item', item: { id: 'A-01' } }, { type: 'flows', added: null, stats: null }, { type: 'hook_events', events: [null, 1] }, { type: 'log' }, { type: 'dump' }, { type: 'device' }]) state.applyEvent(event);
state.applyEvent({ type: 'flows', added: [{ id: 'f1', ts: 1 }], stats: { flows: 1 } });
state.flush();
result = [state.store.items.size, state.store.items.get('A-01').state.status, state.store.flowTotal, state.store.traffic.received_any];""")
    assert got == [1, "fail", 1, True]


# ---------------------------------------------------------------- 서버
def test_server_serves_every_file_with_the_strict_content_policy():
    from fastapi.testclient import TestClient

    from xraygun.checklist import load_checklist
    from xraygun.engine import Engine
    from xraygun.models import Target
    from xraygun.server import create_app

    engine = Engine(load_checklist(str(ROOT / "tests" / "fixtures" / "web_checklist.yaml")), Target(platform="android", package="com.example.demoapp", device="demo"), run_on_start=False)
    client = TestClient(create_app(engine, manage_lifecycle=False, allowed_hosts=("testserver",)))
    page = client.get("/")
    policy = page.headers["content-security-policy"]
    assert page.status_code == 200 and "script-src 'self'" in policy and "style-src 'self'" in policy and "unsafe" not in policy
    for path in [*STYLES, *SCRIPTS]:
        got = client.get(f"/static/{rel(path)}")
        assert got.status_code == 200 and ("text/css" if path.suffix == ".css" else "javascript") in got.headers["content-type"], rel(path)


# ---------------------------------------------------------------- 실제 브라우저
def find_browser() -> str | None:
    found = next(filter(None, map(shutil.which, ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "msedge"))), None)
    if found or os.name != "nt":
        return found
    folders = [os.environ.get(name) for name in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA")]
    places = [Path(folder) / tail for folder in folders if folder for tail in ("Google/Chrome/Application/chrome.exe", "Microsoft/Edge/Application/msedge.exe")]
    return next((str(path) for path in places if path.is_file()), None)


BROWSER = find_browser()


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_http(url: str, seconds: float = 40.0) -> bytes:
    until, last = time.time() + seconds, None
    while time.time() < until:
        try:
            with urllib.request.urlopen(url, timeout=2) as reply:
                return reply.read()
        except Exception as error:  # noqa: BLE001
            last = error
            time.sleep(0.2)
    raise AssertionError(f"{url} 응답 없음: {last}")


class Page:
    """Chrome DevTools 연결: 명령, 식 평가, 조건 대기, 콘솔과 네트워크 문제 수집."""

    def __init__(self, socket_: Any) -> None:
        self.socket, self.number, self.problems = socket_, 0, []

    def _note(self, message: dict[str, Any]) -> None:
        method, p = message.get("method"), message.get("params", {})
        if method == "Runtime.exceptionThrown":
            self.problems.append(json.dumps(p.get("exceptionDetails"), ensure_ascii=False)[:400])
        elif method == "Runtime.consoleAPICalled" and p.get("type") in ("error", "warning", "assert"):
            self.problems.append(" ".join(str(a.get("value", a.get("description"))) for a in p["args"])[:400])
        elif method == "Log.entryAdded" and p["entry"].get("level") in ("error", "warning"):
            self.problems.append(f"{p['entry'].get('text')} {p['entry'].get('url', '')}"[:400])
        elif method == "Network.responseReceived" and p["response"].get("status", 0) >= 400:
            self.problems.append(f"HTTP {p['response']['status']} {p['response']['url']}")

    def call(self, method: str, **params: Any) -> dict[str, Any]:
        self.number += 1
        self.socket.send(json.dumps({"id": self.number, "method": method, "params": params}))
        until = time.time() + 30
        while time.time() < until:
            message = json.loads(self.socket.recv(timeout=30))
            if message.get("id") == self.number:
                assert "error" not in message, f"{method}: {message.get('error')}"
                return message["result"]
            self._note(message)
        raise AssertionError(f"{method} 응답 없음")

    def js(self, code: str) -> Any:
        got = self.call("Runtime.evaluate", expression=code, awaitPromise=True, returnByValue=True)
        assert "exceptionDetails" not in got, got["exceptionDetails"].get("exception", {}).get("description")
        return got["result"].get("value")

    def until(self, code: str, label: str, seconds: float = 30.0) -> None:
        end = time.time() + seconds
        while time.time() < end:
            if self.js(f"(async () => Boolean(await ({code})))()"):
                return
            time.sleep(0.1)
        raise AssertionError(f"조건 미충족: {label}")

    def key(self, key: str, code: str = "", modifiers: int = 0) -> None:
        for kind in ("rawKeyDown", "keyUp"):
            self.call("Input.dispatchKeyEvent", type=kind, key=key, code=code or key, modifiers=modifiers)


def stop(process: subprocess.Popen | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(10)


def start_server(port: int, folder: Path) -> subprocess.Popen:
    """시뮬레이션 서버. 임시 폴더를 따로 써서 함께 도는 다른 시뮬레이션의 증적과 섞이지 않는다."""
    env = {**os.environ, "TEMP": str(folder), "TMP": str(folder), "TMPDIR": str(folder), "XRAYGUN_HOME": str(folder / "home")}
    server = subprocess.Popen([sys.executable, "-m", "xraygun.cli", "serve", "--demo", "android", "--port", str(port)], cwd=str(ROOT), env=env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_http(f"http://127.0.0.1:{port}/api/summary")
    except AssertionError:
        stop(server)
        raise
    return server


@pytest.fixture
def page(tmp_path):
    if BROWSER is None:
        pytest.skip("Chrome, Edge 없음")
    from websockets.sync.client import connect

    port, debug = free_port(), free_port()
    server, browser = start_server(port, tmp_path), None
    # Chromium 은 임시 폴더 아래에 유닉스 소켓(경로 108바이트 이하)을 만들므로 짧은 폴더 사용
    profile = tempfile.mkdtemp(prefix="xr-", dir="/tmp" if os.name != "nt" else None)
    try:
        browser = subprocess.Popen([BROWSER, "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run", "--disable-extensions", "--disable-background-networking", "--disable-sync",
                                    "--disable-component-update", f"--remote-debugging-port={debug}", f"--user-data-dir={profile}", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        target = next(one for one in json.loads(wait_http(f"http://127.0.0.1:{debug}/json")) if one["type"] == "page")
        with connect(target["webSocketDebuggerUrl"], max_size=2 ** 26) as link:
            tab = Page(link)
            tab.port, tab.server, tab.folder = port, server, tmp_path
            for part in ("Runtime", "Log", "Page", "Network"):
                tab.call(f"{part}.enable")
            tab.call("Emulation.setDeviceMetricsOverride", width=1600, height=1000, deviceScaleFactor=1, mobile=False)
            tab.call("Page.navigate", url=f"http://127.0.0.1:{port}/")
            tab.until(FIRST, "첫 화면")
            yield tab
            stop(tab.server)
            try:
                tab.call("Browser.close")
            except Exception:  # noqa: BLE001
                pass            # 브라우저가 답하기 전에 연결을 닫음
    finally:
        stop(server)
        if browser is not None:
            try:
                browser.wait(8)
            except subprocess.TimeoutExpired:
                stop(browser)
        shutil.rmtree(profile, ignore_errors=True)


GRID = """(async () => {
  const { dataGrid } = await import('/static/js/grid.js'), host = document.createElement('div');
  host.style.setProperty('height', '600px'); host.style.setProperty('width', '900px'); host.style.setProperty('position', 'fixed');
  document.body.append(host);
  const rows = Array.from({ length: 5000 }, (_, i) => ({ id: i, value: i % 9 ? `값 ${i}` : '긴 글 '.repeat(150) }));
  window.grid = dataGrid({ label: '시험', numbers: true, rowKey: (row) => row.id, columns: [{ key: 'id', label: 'id' }, { key: 'value', label: 'value' }] });
  host.append(window.grid.node);
  window.grid.setRows(rows, { reset: true });
  window.grid.focus();
  return true;
})()"""
ACTIVE = "(() => { const id = window.grid.node.getAttribute('aria-activedescendant'), cell = id && document.getElementById(id); if (!cell) return null; const a = cell.getBoundingClientRect(), b = window.grid.node.getBoundingClientRect(); return [window.grid.selection().index, a.top >= b.top - 1 && a.bottom <= b.bottom + 1]; })()"


def test_dashboard_works_in_a_real_browser(page):
    js = page.js
    # 1. 첫 화면은 저장소. 개요의 수는 서버와 같고, 사람이 확인하는 항목은 표에 넣지 않고 따로 셈
    assert js("[location.hash, document.querySelector('#path').innerText.trim()]") == ["#/stores/all", "저장소"]
    assert js("[...document.querySelectorAll('#tabs [role=tab]')].map((tab) => tab.id.slice(4)).join()") == ",".join(TABS)
    page.key("2", "Digit2")
    page.until("window.xraygun.store.run.left === 0 && document.querySelector('#ov-first a.cover')", "시작 점검 완료", 60)
    page.until("fetch('/api/summary').then((r) => r.json()).then((s) => document.querySelector('h1 em').textContent === `${s.results.counts.fail}건` && document.querySelector('#tab-vulns .n').textContent === String(s.results.counts.fail) && document.querySelector('#tab-checklist .n').textContent === String(s.manual_list.left) && document.querySelector('#ov-hand').innerText.includes(`${s.manual_list.total}개`))", "서버와 같은 취약 건수와 남은 수동 점검")
    rows = js("[...document.querySelectorAll('#ov-map tbody tr, #ov-map tfoot tr')].map((row) => [...row.querySelectorAll('.num')].map((cell) => Number(cell.innerText)))")
    shown = js("[...window.xraygun.store.items.values()].filter((one) => one.lane === 'result').length")
    assert [rows[-1][-1], js("window.xraygun.store.items.size")] == [shown, 98] and 20 < shown < 98 and all(sum(row[:-1]) == row[-1] for row in rows)
    assert rows[-1] == [sum(column) for column in zip(*rows[:-1])]
    assert js("document.querySelector('#device').innerText").startswith("시뮬레이션") and js("document.querySelector('#raw-values').offsetHeight") > 0
    # 2. 앱이 정한 글자는 글자로만 표시. 서버가 같은 항목의 결과를 다시 보내면 바뀌므로 반영한 그 자리에서 읽음
    text, parsed = js("""import('/static/js/state.js').then(({ applyEvent, flush, store }) => { const item = [...store.items.values()].find((one) => one.state.status === 'fail');
      applyEvent({ type: 'item', item: { ...item, order: [-1], headline: '<img src=x onerror=alert(1)>', top: { value: '<script>alert(1)</script>', exposed: true } } });
      flush(); return [document.querySelector('#main').innerText, document.querySelectorAll('#main img, #main script').length]; })""")
    assert "<img src=x onerror=alert(1)>" in text and "<script>alert(1)</script>" in text and parsed == 0
    # 3. 저장소 탭 숫자와 개요의 저장소 표는 표시된 값이 아니라 저장된 행 수
    page.until("document.querySelector('#ov-stores a[href^=\"#/stores/\"]')", "저장소 목록")
    page.until("""(() => { const number = (node) => Number(node.textContent.replace(/[^0-9]/g, '')), total = window.xraygun.store.stores.stores.reduce((sum, one) => sum + (one.rows || 0), 0);
      return total > 0 && number(document.querySelector('#tab-stores .n')) === total && [...document.querySelectorAll('#ov-stores tbody tr')].reduce((sum, row) => sum + number(row.children[1]), 0) === total; })()""", "저장된 행 수")
    # 4. 키보드: 표의 수 사이 이동, 숫자 키. 수를 열면 그 분류와 판정으로 좁힌 목록
    js("document.querySelector('#ov-map a[tabindex=\"0\"]').focus()")
    before = js("document.activeElement.dataset.key")
    page.key("ArrowDown")
    assert before.endswith(" fail") and js("document.activeElement.dataset.key") not in (before, None)
    amount = js("(() => { const link = document.querySelector('#ov-map [data-group=CRYPTO] a'), n = Number(link.innerText); link.click(); return n; })()")
    page.until("document.querySelector('#vl .li')", "좁힌 목록")
    assert js("[...document.querySelectorAll('#vl .li')].map((row) => row.dataset.id.split('-')[0])") == ["CRYPTO"] * amount
    for number, name in enumerate(TABS, 1):                    # 숫자 키는 보이는 차례와 같음
        page.key(str(number), f"Digit{number}")
        page.until(f"location.hash.startsWith('#/{name}') && document.querySelector('#tab-{name}').getAttribute('aria-selected') === 'true'", f"{number} 키로 {name}")
        # 위치 줄은 탭 이름부터. 다른 탭에도 '저장소 / 개요' 처럼 적어 저장소의 아래에 있는 화면으로 보이던 것
        assert js("document.querySelector('#path li').innerText === document.querySelector('#tabs [aria-selected=true]').firstChild.textContent"), name
    page.key("2", "Digit2")
    page.until("document.querySelector('#ov-map')", "개요로 돌아옴")
    # 5. 좁은 창과 200% 확대: 가로로 넘치지 않음
    for width, height in ((1366, 768), (1180, 800), (800, 500)):
        page.call("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1, mobile=False)
        time.sleep(0.2)
        assert js("document.documentElement.scrollWidth <= innerWidth"), width
        assert js("['#run-all', '#raw-values', '#device'].every((id) => document.querySelector(id).getBoundingClientRect().right <= innerWidth + 1)"), width
        # 긴 앱 이름은 줄여 표시하고, 전체 점검 단추와 탭을 밀어내지 않음
        assert js("""(() => { const name = document.querySelector('#project b'), before = name.textContent; name.textContent = 'com.example.'.repeat(30); const run = document.querySelector('#run-all').getBoundingClientRect(), box = name.getBoundingClientRect(), next = ['#tab-overview', '#device'].map((id) => document.querySelector(id).getBoundingClientRect()).find((one) => one.top < box.bottom && one.bottom > box.top);
          const fits = run.right <= innerWidth + 1 && box.right <= next.left + 1 && document.documentElement.scrollWidth <= innerWidth && document.querySelector('#project b').title !== ''; name.textContent = before; return fits; })()"""), width
    page.call("Emulation.setDeviceMetricsOverride", width=1600, height=1000, deviceScaleFactor=1, mobile=False)
    # 6. 5,000줄 표: 보이는 줄만 만들고, 처음 그리는 먼 줄로 뛰어도 고른 칸이 화면 안에 있음
    js(GRID)
    page.key("ArrowDown")
    assert js("document.querySelectorAll('.grid tbody tr').length") < 80
    page.key("End", modifiers=2)
    assert js(ACTIVE) == [4999, True]
    page.key("PageUp")
    assert js(ACTIVE)[1] is True
    page.key("Home", modifiers=2)
    assert js(ACTIVE) == [0, True]
    # 7. 첫 줄에서 위로 가면 열 이름. 마우스 없이 정렬하고 돌아옴
    page.key("ArrowUp")
    page.key(" ", "Space")
    assert js("[document.activeElement.dataset.key, document.activeElement.closest('th').getAttribute('aria-sort')]") == ["sort0", "ascending"]
    page.key(" ", "Space")
    page.key("ArrowRight")
    assert js("[document.activeElement.dataset.key, document.querySelector('.grid th [data-key=sort0]').closest('th').getAttribute('aria-sort')]") == ["sort1", "descending"]
    page.key("ArrowDown")
    assert js("document.activeElement === window.grid.node") and js(ACTIVE) == [4999, True]              # 고른 줄은 정렬한 자리로 따라감
    js("window.grid.node.parentElement.remove(); window.grid.destroy(); true")
    assert page.problems == []


def test_theme_choice_is_kept_and_the_path_line_leads_back(page):
    js = page.js
    theme = "[document.documentElement.dataset.theme, getComputedStyle(document.documentElement).colorScheme, document.querySelector('#theme').innerText]"
    assert js(theme) == ["dark", "dark", "밝은 화면"]
    js("document.querySelector('#theme').click()")
    assert js(theme) == ["light", "light", "어두운 화면"]
    page.call("Page.reload")
    page.until(FIRST, "다시 연 화면")
    assert js(theme) == ["light", "light", "어두운 화면"]
    js("location.hash = '#/device/values'; true")
    page.until("document.querySelector('#dv-values')", "시험 값")
    assert js("[...document.querySelectorAll('#path li')].map((one) => one.innerText)") == ["기기", "시험 값"]
    js("document.querySelector('#path li a').click()")
    page.until("document.querySelector('#dv-found')", "기기 탭의 첫 구역")
    assert page.problems == []


def test_lost_connection_is_shown_and_recovers(page):
    js = page.js
    stop(page.server)
    page.until("!document.querySelector('#band').hidden", "연결 끊김 안내")
    assert "서버 연결 끊김" in js("document.querySelector('#band').innerText") and js("document.querySelector('#run-all').disabled") is True
    assert js("document.querySelectorAll('.t-stores .all tr[data-i]').length") > 0          # 마지막으로 받은 값은 그대로 표시
    page.server = start_server(page.port, page.folder)
    try:
        js("(document.querySelector('#band .btn') || { click() {} }).click()")
        page.until("window.xraygun.store.conn === 'connected' && document.querySelector('#band').hidden", "다시 연결")
        assert js("window.xraygun.store.logs.some((entry) => entry.local && entry.msg.startsWith('서버 연결 끊김'))") is True
    finally:
        stop(page.server)
