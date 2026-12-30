"""새 대시보드의 덤프 탭과 기기 탭 (xraygun/web/js/tabs/dump.js, device.js).

- node 검사: 요청 본문과 화면에 보이는 명령이 같은 덤프인지, 서버가 만든 글을 바르게 읽는지 서버 코드와 맞대어 확인
- 브라우저 검사: 가짜 앱을 덤프하는 서버를 띄워 시작, 중단, 거부, 결과, 근거에서 연 위치를 확인. 시뮬레이션은 덤프를 거부하므로 실제 화면은 이 서버로만 시험
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterator

import pytest

from test_web_shell import BROWSER, ROOT, WEB, Page, free_port, needs_node, page, run_node, stop, wait_http  # noqa: F401  (page 는 fixture)
from tests.fakes.dump_fakes import PAGE, PKG, FakeApp, TarAdb, make_dex
from xraygun import cli
from xraygun.checklist import load_checklist
from xraygun.checks import list_checks
from xraygun.config import HooksConfig
from xraygun.dump import DumpError, memory
from xraygun.dump.runner import KINDS, DumpOptions, build_searches, run_dump
from xraygun.dump.service import DumpService
from xraygun.dump.store import CANCELLED
from xraygun.engine import Engine
from xraygun.models import Target
from xraygun.server import create_app, make_uvicorn_server
from xraygun.stores import parse

DUMP, DEVICE = (json.dumps((WEB / "js" / "tabs" / f"{name}.js").as_uri()) for name in ("dump", "device"))
MARKER = "tester@example.com"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
HOSTILE = '<img src=x onerror="window.hacked=1">'
FULL = "디스크 공간 부족 (저장할 크기 64.0 MiB 이상, 남은 공간 3.1 MiB): C:/evidence/dump → 공간 확보 또는 target.evidence_dir 를 다른 디스크로 지정한 뒤 재시도"


# ---------------------------------------------------------------- 서버 코드와 맞대기
def options_of(body: dict[str, Any]) -> DumpOptions:
    """POST /api/dumps 의 본문이 뜻하는 덤프."""
    return DumpOptions(**body)


def typed(line: str) -> DumpOptions:
    """명령줄이 뜻하는 덤프 (cmd_dump 와 같은 규칙)."""
    args = cli.build_parser().parse_args(line if isinstance(line, list) else shlex.split(line))
    take = lambda name: getattr(args, name, None)  # noqa: E731
    return DumpOptions(kind=args.dump_cmd, process=take("process"), max_mb=args.max_mb, everything=bool(take("all")), external=bool(take("external")), search=take("search") or [],
                       patterns=take("hex") or [], markers=bool(take("markers")), save=bool(take("save")), deep=bool(take("deep")), names=take("names") or [])


CASES = [("files", {"external": True, "max_mb": " 512 "}), ("memory", {"save": True}), ("dex", {"deep": True, "everything": True}), ("module", {"names": "libapp*.so\n\nlib two.so", "everything": True}), ("keychain", {}),
         ("memory", {"search": "hunter2!x\n  two words \n-dash\n비밀 값\nit's \"quoted\"\nend\\\n", "patterns": "30 82 ?? ?? 30", "markers": True, "save": True, "everything": True, "process": f"{PKG}:push"}),
         ("memory", {"search": "x", "save": False, "everything": True})]


@needs_node
def test_request_and_shown_command_start_the_same_dump():
    got = run_node(f"""const dump = await import({DUMP});
const kinds = {json.dumps([dict(kind=kind, method='adb' if kind == 'files' else 'Frida', available=True) for kind in KINDS])}, status = {{ platform: 'android', markers: 2, kinds }};
result = {json.dumps(CASES)}.map(([kind, given]) => {{ const body = dump.requestOf(kind, given, status); return [body, dump.commandOf(body, false), dump.commandOf(body, true)]; }});""")
    for (kind, _given), (body, posix, windows) in zip(CASES, got):
        want = options_of(body)
        assert want.kind == kind and typed(posix.removeprefix("xraygun ")) == want, posix
        if os.name == "nt":                                   # 실제 Windows 규칙으로 나눈 인자
            args = subprocess.run(f'"{sys.executable}" -c "import json,sys;print(json.dumps(sys.argv[1:]))" {windows.removeprefix("xraygun ")}', capture_output=True, text=True, timeout=30)
            assert typed(json.loads(args.stdout)) == want, windows
    assert got[0][0]["max_mb"] == 512 and got[3][0]["names"] == ["libapp*.so", "lib two.so"]
    assert got[5][0]["search"] == ["hunter2!x", "two words", "-dash", "비밀 값", "it's \"quoted\"", "end\\"] and got[5][0]["process"] == f"{PKG}:push"
    assert got[6][0] == {"kind": "memory", "search": ["x"]}   # 파일로 저장하지 않으면 '메모리에 올라온 파일도 저장'은 보내지 않음


@needs_node
def test_only_options_of_the_platform_and_way_are_offered():
    got = run_node(f"""const dump = await import({DUMP});
const status = (platform, method) => ({{ platform, markers: 0, kinds: {json.dumps(list(KINDS))}.map((kind) => ({{ kind, method: kind === 'files' ? method : 'Frida', available: true }})) }});
const names = (platform, method) => Object.fromEntries({json.dumps(list(KINDS))}.map((kind) => [kind, dump.fieldsOf(kind, status(platform, method))]));
result = {{ android: names('android', 'adb'), ios: names('ios', 'Frida'), closed: [dump.shutReason('memory', 'markers', {{}}, status('android')), dump.shutReason('memory', 'everything', {{ save: true }}, status('android')), dump.shutReason('dex', 'everything', {{}}, status('android'))] }};""")
    assert got["android"]["files"] == ["external", "max_mb"] and got["android"]["dex"] == ["deep", "everything", "process", "max_mb"]
    assert got["ios"] == {"files": ["max_mb"], "memory": ["search", "patterns", "save", "markers", "everything", "max_mb"], "dex": ["deep", "everything", "max_mb"], "module": ["names", "everything", "max_mb"], "keychain": ["max_mb"]}
    assert "기기 탭의 시험 값" in got["closed"][0] and got["closed"][1:] == ["", ""]


@needs_node
def test_texts_made_by_the_server_are_read_back():
    long = "가" * 90
    options = DumpOptions(kind="memory", search=["hunter2, (x)", long], patterns=["30 82 ?? ?? 30"], markers=True)
    labels = [one.label for one in build_searches(options, [MARKER])]
    found = [text for line in (b"\npassword=hunter2!x\n", b"\nAuthorization: Bearer " + JWT.encode() + b"\n", b"\nrrn: 900101-1234567\n") for text in memory.sensitive_strings(line)]
    got = run_node(f"""const dump = await import({DUMP});
result = {{ labels: {json.dumps(labels)}.map(dump.searched), found: {json.dumps(found)}.map((text) => {{ const one = dump.exposedOf(text); return [one.kind, one.value, one.spans.map(([a, b]) => [...one.value].slice(a, b).join(''))]; }}),
  joined: (({{ value, spans }}) => spans.map(([a, b]) => value.slice(a, b)))(dump.exposedOf('[토큰/키] token=aaa … url=https://b/?c')), odd: dump.exposedOf('값만 있음').spans }};""")
    assert [one["value"] for one in got["labels"]] == ["hunter2, (x)", "가" * 80, MARKER, "찾을 바이트 1"]
    assert [one["raw"] for one in got["labels"]] == [True, True, True, False]
    assert [one["note"] for one in got["labels"]] == ["", "90자 가운데 앞부분", "등록한 개인정보", "5바이트"]
    parts = {value: spans for _kind, value, spans in got["found"]}
    assert parts["password=hunter2!x"] == ["hunter2!x"] and all(kind for kind, *_ in got["found"])
    assert any(JWT in "".join(spans) and "Authorization" not in "".join(spans) for spans in parts.values())
    assert any("900101-1234567" in "".join(spans) for spans in parts.values())
    assert got["joined"] == ["aaa", "https://b/?c"] and got["odd"] == [[0, 5]]


@needs_node
def test_address_is_found_in_the_saved_file_even_above_53_bits():
    got = run_node(f"""const dump = await import({DUMP});
const ranges = dump.rangesOf([{{ file: 'a', address: '0xb400007a00000000', size: 4096 }}, {{ file: 'b', address: '0x12c00000', size: 16 }}, {{ file: 'no address', size: 3 }}]);
result = [['0xb400007a00000fff'], ['0xb400007a00001000'], ['0x12c0000a'], ['0x12bfffff'], ['값']].map(([at]) => dump.placeOf(at, ranges)).concat([dump.spent('2026-12-29T09:00:00+09:00', '2026-12-29T09:02:05+09:00'), dump.spent('2026-12-29T09:00:00.1+09:00', '2026-12-29T09:00:00.2+09:00'), dump.spent(null, null)]);""")
    assert got[:5] == [{"file": "a", "offset": "0xfff"}, None, {"file": "b", "offset": "0xa"}, None, None]
    assert got[5:] == ["2분 5초", "1초 미만", ""]


def test_names_match_the_server():
    source = (WEB / "js" / "tabs" / "dump.js").read_text(encoding="utf-8")
    assert re.findall(r"^  (\w+): \{ name: ", source.split("const KINDS = {", 1)[1].split("\n};", 1)[0], re.M) == list(KINDS)
    names = {name: dict(re.findall(r"(\w+): '([^']+)'", source.split(f"const {name} = {{", 1)[1].split("};", 1)[0])) for name in ("REGION", "ACCESSIBLE")}
    assert names["REGION"] == memory.REGION_KO and names["ACCESSIBLE"] == parse._ACCESSIBLE
    assert f"const CANCELLED = '{CANCELLED}';" in source


@needs_node
def test_missing_inputs_name_the_checks_they_stop():
    checks = {"STORAGE-01": ["source.grep", "adb.prefs_plaintext"], "CRYPTO-01": ["source.grep"], "PLATFORM-01": ["manifest.exported"], "CODE-06": ["apk.native_libs"], "NETWORK-01": ["net.tls_scan", "flow.tls"], "AUTH-01": []}
    got = run_node(f"""const device = await import({DEVICE});
const items = new Map(Object.entries({json.dumps(checks)}).map(([id, names]) => [id, {{ id, checks: names.map((name) => ({{ name }})) }}]));
const rows = (target) => Object.fromEntries(device.inputsOf(target, items.values()).map((row) => [row.name, [row.value, row.items, row.only, row.instead]]));
result = [rows({{ platform: 'android', apk: 'C:/a.apk', api_hosts: ['a.test', 'b.test'] }}), rows({{ platform: 'android', source_dir: '/src' }}), rows({{ platform: 'ios', app_dir: '/a.app' }}), rows({{ platform: 'web' }})];""")
    assert got[0]["소스 코드"] == ["", 2, 1, ""] and got[0]["매니페스트"] == ["", 1, 1, "APK 안의 매니페스트로 대신함"] and got[0]["서버 주소"][0] == "a.test, b.test"
    assert got[1]["APK"][0] == "" and got[1]["APK"][3].startswith("소스 폴더로 대신함") and got[1]["매니페스트"] == ["", 1, 1, ""]
    assert list(got[2]) == ["IPA, 앱 폴더", "소스 코드", "서버 주소"] and got[2]["IPA, 앱 폴더"][0] == "/a.app" and got[3] == {}


def test_every_check_that_reads_files_belongs_to_an_input():
    """점검 이름이 바뀌면 기기 탭이 세는 항목 수가 조용히 0 이 되므로 등록된 점검과 맞대어 확인."""
    names = {one.name for one in list_checks()}
    for prefix in ("source.", "manifest.", "apk.", "net.", "ios.binary_", "ios.bundle_", "ios.entitlements", "ios.plist_", "ios.privacy_"):
        assert any(name.startswith(prefix) for name in names), prefix


# ---------------------------------------------------------------- 가짜 앱을 덤프하는 서버
def region(base: int, name: str, pages: int, *values: tuple[int, bytes]) -> tuple[int, bytes, str, str]:
    data = bytearray(b"\x01" * PAGE * pages)
    for at, value in values:
        data[at:at + len(value)] = value
    return base, bytes(data), "rw-", name


REGIONS = [region(0x12C00000, "[anon:dalvik-main space]", 4, (0x120, b"\npassword=hunter2!x\n"), (0x2400, "hunter2!x".encode("utf-16-le"))),
           region(0x7B40000000, "[anon:scudo:primary]", 2, (0x210, b"\nhunter2!x\n"), (0x1100, f"\nemail={MARKER}\n".encode()))]
TREE = {"data/data": [("shared_prefs/auth.xml", b"<map><string name=\"user_pw\">hunter2!x</string></map>"), ("files/link", (b"2", "/data/app/lib")), *((f"cache/{i:03}.bin", bytes(i + 1)) for i in range(230))]}
IOS = {"steps": [("params", {"os": {"id": "ios"}, "access": "full"})]}


def raw(text: str) -> dict[str, str]:
    return {"base64": base64.b64encode(text.encode()).decode()}


def keychain() -> list[dict[str, Any]]:
    rows = [{"svce": "login", "acct": HOSTILE, "pdmn": "dk", "agrp": "T.x", "v_PersistentRef": raw("1")}, {"svce": "app", "acct": "refresh", "pdmn": "cku", "sync": "1", "v_PersistentRef": raw("2")}, {"svce": "app", "acct": "pin", "pdmn": "akpu", "v_PersistentRef": raw("3")}]
    values = [{**rows[0], "v_Data": raw("hunter2!x")}, {**rows[1], "v_Data": raw("long-" + "z" * 5000)}]
    return [{"secClass": "kSecClassGenericPassword", "attributes": {"status": 0, "items": rows}, "values": {"status": 0, "items": values}}]


class Runner:
    """실제 run_dump 를 가짜 앱에 연결. slow 를 켜면 release 까지 진행 문구를 계속 보내고, full 을 적으면 일부를 저장한 뒤 그 이유로 실패."""

    def __init__(self) -> None:
        self.slow, self.broken, self.full, self.unsaved, self.release = False, "", "", "", threading.Event()

    def __call__(self, cfg, options, evidence_dir, say, *, adb, cancel, opened):
        if self.broken:
            say("앱에 연결 중")
            raise DumpError(self.broken)

        async def info():
            step = 0
            while self.slow and not self.release.is_set():             # 중단은 run_dump 가 기기 호출을 끊어서 끝냄
                step += 1
                say(f"메모리 저장 중: 구역 {step}")
                await asyncio.sleep(0.05)
            return FakeApp()._info()
        ios = cfg.target.platform == "ios"
        more = {**IOS, "answers": {"keychain": keychain()}} if ios else {"answers": {"info": info}}
        app, folder = FakeApp(REGIONS, **more), None
        if options.kind == "dex":
            code = make_dex(b"hello", 12)
            app = FakeApp([(0x7C00000000, code, "r--", "[anon:dalvik-classes.dex]")], dex=[{"address": hex(0x7C00000000), "size": len(code), "path": None}])
        if options.kind == "files" and not ios:
            folder = Path(tempfile.mkdtemp(dir=evidence_dir))
            adb = TarAdb(folder, TREE, lost={"data/data": ["files/locked.db"]})
        try:
            store, manifest = run_dump(cfg, options, evidence_dir, say, adb=adb, driver=app, cancel=cancel, opened=opened)
            if self.unsaved:
                raise DumpError(self.unsaved)                         # 파일은 저장했지만 목록을 쓰지 못함
            return store, store.finish(error=self.full) if self.full else manifest
        finally:
            if folder:
                shutil.rmtree(folder, ignore_errors=True)


class NoDevice:
    """기기 자리를 채우는 대역. Engine 은 adb, ios 를 넘기지 않으면 PC 에 꽂힌 실제 기기를 찾아 시작할 때 기기 정보를 읽는다."""

    description = "시험용 대역"

    def available(self) -> tuple[bool, str]:
        return False, "시험에서는 기기를 쓰지 않음"


class Board:
    """시험용 대시보드 서버. 같은 포트에서 다른 프로젝트로 다시 시작할 수 있음."""

    def __init__(self, port: int, folder: Path, runner: Runner, *, markers: bool = True, dumps: bool = True, platform: str = "android", **target: Any) -> None:
        folder.mkdir(exist_ok=True)
        self.cfg = SimpleNamespace(target=Target(platform=platform, package=PKG, evidence_dir=str(folder), **target), hooks=HooksConfig(enabled=False), traffic=SimpleNamespace(pii_markers=[MARKER] if markers else []))
        service = DumpService(self.cfg, runner=runner) if dumps else None
        engine = Engine(load_checklist(str(ROOT / "tests" / "fixtures" / "web_checklist.yaml")), self.cfg.target, run_on_start=False, device_poll=0, watch_inputs=False, dumps=service, adb=NoDevice(), ios=NoDevice())
        self.server = make_uvicorn_server(create_app(engine), "127.0.0.1", port)
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        wait_http(f"http://127.0.0.1:{port}/api/summary")

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(20)


@contextmanager
def chrome(port: int) -> Iterator[Page]:
    if BROWSER is None:
        pytest.skip("Chrome, Edge 없음")
    from websockets.sync.client import connect

    debug, profile = free_port(), tempfile.mkdtemp(prefix="xr-", dir="/tmp" if os.name != "nt" else None)
    process = subprocess.Popen([BROWSER, "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run", "--disable-extensions", "--disable-background-networking", "--disable-sync", "--disable-component-update",
                                f"--remote-debugging-port={debug}", f"--user-data-dir={profile}", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        target = next(one for one in json.loads(wait_http(f"http://127.0.0.1:{debug}/json")) if one["type"] == "page")
        with connect(target["webSocketDebuggerUrl"], max_size=2 ** 26) as link:
            tab = Page(link)
            for part in ("Runtime", "Log", "Page", "Network"):
                tab.call(f"{part}.enable")
            resize(tab, 1600, 1000)
            tab.call("Page.navigate", url=f"http://127.0.0.1:{port}/#/dump")
            tab.until("window.xraygun && window.xraygun.store.ready && document.querySelector('.t-dump .dp')", "덤프 탭")
            yield tab
            try:
                tab.call("Browser.close")
            except Exception:  # noqa: BLE001
                pass            # 브라우저가 답하기 전에 연결을 닫음
    finally:
        try:
            process.wait(8)
        except subprocess.TimeoutExpired:
            stop(process)
        shutil.rmtree(profile, ignore_errors=True)


def resize(tab: Page, width: int, height: int) -> None:
    tab.call("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1, mobile=False)


def text(tab: Page, selector: str) -> str:
    return tab.js(f"(document.querySelector({json.dumps(selector)}) || {{ innerText: '' }}).innerText")


def shows(tab: Page, selector: str, words: str) -> None:
    tab.until(f"(document.querySelector({json.dumps(selector)}) || {{ innerText: '' }}).innerText.includes({json.dumps(words)})", f"{selector}: {words}")


LATE_ANSWER = """(() => {
  const store = window.xraygun.store, real = window.fetch;
  let now = store.dumps, ended;
  const wait = new Promise((done) => { ended = done; });
  Object.defineProperty(store, 'dumps', { configurable: true, get: () => now, set: (next) => { now = next; if (next.run && next.run.state === 'cancelled') ended(); } });
  window.fetch = async (path, options) => {
    const answer = await real(path, options);
    if (path !== '/api/dumps/cancel') return answer;
    const words = await answer.text();
    await wait;
    window.fetch = real;
    return { ok: true, status: 200, text: async () => words };
  };
})()"""


def unfold(tab: Page, *names: str) -> None:
    """접은 구역을 제목을 눌러 펼침."""
    for name in names:
        tab.js(f"(() => {{ const box = document.querySelector('{name}'); if (!box.open) box.querySelector('summary').click(); }})()")


SEEN = "(name) => { const box = document.querySelector(name).getBoundingClientRect(), main = document.querySelector('#dp-main').getBoundingClientRect(); return box.height > 0 && box.top >= main.top - 1 && box.bottom <= main.bottom + 1; }"      # 스크롤하지 않아도 다 보이는지


def start(tab: Page, **given: Any) -> None:
    """옵션을 화면에서 고른 뒤 시작 단추를 누름."""
    unfold(tab, "#dp-set")
    for key, value in given.items():
        kind, prop = ("change", "checked") if isinstance(value, bool) else ("input", "value")
        tab.js(f"(() => {{ const box = document.querySelector('#dp-form [data-field={key}]'); box.{prop} = {json.dumps(value)}; box.dispatchEvent(new Event('{kind}', {{ bubbles: true }})); }})()")
    tab.js("document.querySelector('[data-key=start]').click()")


def fits(tab: Page, name: str) -> None:
    """세 화면 크기에서 옆으로 넘치지 않는지 확인."""
    for width, height in ((1600, 1000), (1366, 768), (1180, 800), (800, 500)):
        resize(tab, width, height)
        time.sleep(0.2)
        assert tab.js("document.documentElement.scrollWidth <= window.innerWidth && [...document.querySelectorAll('#main .scroll, #main .split')].every((box) => box.classList.contains('log-b') || box.scrollWidth <= box.clientWidth + 1)"), f"{name} {width}x{height}"
    resize(tab, 1600, 1000)


def test_report_contents_start_folded(tmp_path):
    """보고서 탭: 넣을 내용은 고른 수만 보이고 펼치면 고름. 미리보기는 종이 하나이고 글 폭은 860px 까지."""
    port = free_port()
    board = Board(port, tmp_path / "a", Runner())
    try:
        with chrome(port) as tab:
            tab.js("location.hash = '#/report'")
            seen = "[document.querySelector('#rp-pick').open, document.querySelector('#rp-pick summary').innerText.trim(), document.querySelectorAll('#rp-pick .chk input:checked').length, document.querySelector('#rp-pick .chk').innerText.trim()]"
            tab.until("document.querySelector('.t-report .paper h2')", "미리보기")
            assert tab.js(seen) == [False, "넣을 내용 13개 모두", 13, ""]
            assert tab.js("(() => { const paper = document.querySelector('.t-report .paper'), host = document.querySelector('#rp-w'), clear = 'rgba(0, 0, 0, 0)'; return paper.getBoundingClientRect().width <= 860 && [paper, host].every((node) => getComputedStyle(node).backgroundColor === clear && getComputedStyle(node).borderTopWidth === '0px'); })()")
            unfold(tab, "#rp-pick")
            tab.until("document.querySelector('#rp-pick .chk').innerText.trim() === '취약점 요약'", "펼친 내용")
            tab.js("document.querySelector('#rp-pick [data-key=history]').click()")
            assert tab.js(seen)[:3] == [True, "넣을 내용 13개 중 12개", 12] and "--sections " in text(tab, "#rp-cmd")
            # 펼친 상태는 파일 형식을 바꾸고 와도 유지. 모두 선택하면 처음 글로 돌아감
            tab.js("document.querySelector('.rp-s .seg button:last-child').click(); document.querySelector('.rp-s .seg button').click()")
            assert tab.js(seen)[:3] == [True, "넣을 내용 13개 중 12개", 12]
            tab.js("document.querySelector('#rp-all').click()")
            assert tab.js(seen)[:3] == [True, "넣을 내용 13개 모두", 13] and tab.js("document.querySelector('#rp-all').hidden && document.activeElement.closest('summary') !== null") and "--sections" not in text(tab, "#rp-cmd")
            assert tab.problems == []
    finally:
        board.stop()


def test_report_made_again_keeps_the_place_being_read(tmp_path):
    """보고서 탭: 같은 내용을 다시 만들면 읽던 제목과 자리 유지. 넣을 내용을 바꾸면 처음부터 표시."""
    port = free_port()
    board = Board(port, tmp_path / "a", Runner())
    place = """(() => { const host = document.querySelector('#rp-w'), edge = host.getBoundingClientRect().top, part = [...host.querySelectorAll('section')].findLast((one) => one.getBoundingClientRect().top <= edge);
      return [part.firstChild.textContent, Math.round(edge - part.getBoundingClientRect().top)]; })()"""
    done = "document.querySelector('#rp-w').getAttribute('aria-busy') === 'false' && document.querySelector('.t-report .paper') !== window.old"
    try:
        with chrome(port) as tab:
            tab.js("location.hash = '#/report'")
            tab.until(f"document.querySelectorAll('.t-report .paper section').length > 12 && {done}", "미리보기")
            tab.js("document.querySelectorAll('.t-report .paper section')[10].scrollIntoView(); document.querySelector('#rp-w').scrollTop += 40")
            tab.until(f"{place}[1] === 40", "읽는 자리")
            before = tab.js(place)
            tab.js("window.old = document.querySelector('.t-report .paper'); document.querySelector('#main').focus()")
            tab.key("r", "KeyR")
            tab.until(done, "다시 만든 미리보기")
            assert tab.js(place) == before
            tab.js("window.old = document.querySelector('.t-report .paper'); document.querySelector('#rp-pick [data-key=history]').click()")
            tab.until(done, "내용을 바꾼 미리보기")
            assert tab.js("document.querySelector('#rp-w').scrollTop") == 0
            # 상태처럼 짧은 한 낱말은 표에서 줄을 나누지 않음
            assert tab.js("(() => { const cells = [...document.querySelectorAll('.t-report .pt:not(.c3) td')].filter((cell) => ['미점검', '확인필요', '해당없음'].includes(cell.textContent)); return cells.length > 10 && cells.every((cell) => getComputedStyle(cell).whiteSpace === 'nowrap'); })()")
            assert tab.problems == []
    finally:
        board.stop()


def test_chosen_dump_stays_chosen(tmp_path):
    """고른 덤프: 줄인 목록에서도 표시하고, 뒤로 가기와 탭 이동 뒤에도 유지. 좁은 창에서는 누른 결과로 화면을 옮김."""
    port = free_port()
    board = Board(port, tmp_path / "a", Runner())
    try:
        made = [run_dump(board.cfg, DumpOptions(kind="memory", save=True), str(tmp_path / "a"), lambda _line: None, adb=NoDevice(), driver=FakeApp(REGIONS))[0].path.name for _ in range(9)]
        with chrome(port) as tab:
            chosen = "[location.hash, document.querySelector('.dk[aria-current]').dataset.key, document.querySelector('.pr.on')?.dataset.key ?? null]"
            tab.js("location.hash = '#/dump'")
            tab.until("location.hash === '#/dump/files'", "처음 여는 종류의 주소")
            tab.until("document.querySelector('.dk[data-key=memory]').innerText.includes('최근')", "덤프 목록")
            tab.js("document.querySelector('.dk[data-key=memory]').click()")
            tab.until("document.querySelectorAll('.pr').length === 6", "최근 결과 6개")
            rows = tab.js("[...document.querySelectorAll('.pr')].map((row) => row.dataset.key)")
            tab.js("history.back()")
            tab.until("document.querySelector('.dk[aria-current]').dataset.key === 'files'", "뒤로 가면 보던 종류")
            # 줄인 목록에 없는 결과를 링크로 열면 그 줄만 더함
            hidden = next(name for name in made if name not in rows)
            tab.js(f"location.hash = '#/dump/{hidden}'")
            tab.until("document.querySelector('.pr.on')", "고른 결과")
            assert tab.js(chosen) == [f"#/dump/{hidden}", "memory", hidden] and tab.js("document.querySelectorAll('.pr').length") == 7
            tab.js("document.querySelector('#tab-overview').click()")
            tab.until("document.querySelector('.t-overview')", "개요")
            tab.js("document.querySelector('#tab-dump').click()")
            tab.until("document.querySelector('.pr.on')", "돌아온 덤프 탭")
            assert tab.js(chosen) == [f"#/dump/{hidden}", "memory", hidden]
            # 좁은 창: 결과는 목록 아래에 있으므로 누르면 그 자리로 옮기고, 방향키로 고를 때는 목록에 머묾
            resize(tab, 400, 900)
            page = "document.querySelector('[data-scroll=dump-page]')"
            top = f"Math.round(document.querySelector('#dp-bar').getBoundingClientRect().top - {page}.getBoundingClientRect().top)"
            tab.js(f"{page}.scrollTop = 0; document.querySelector('.pr[data-key=\"{rows[1]}\"]').click()")
            tab.until(f"document.querySelector('.pr.on')?.dataset.key === '{rows[1]}' && Math.abs({top}) <= 1", "누른 결과의 자리")
            tab.js(f"{page}.scrollTop = 0; document.querySelector('.pr.on').focus()")
            tab.key("ArrowDown")
            tab.until(f"document.querySelector('.pr.on')?.dataset.key === '{rows[2]}' && document.querySelector('#dp-result .facts')", "방향키로 고른 결과")
            assert tab.js(f"{page}.scrollTop < 200 && document.activeElement.dataset.key") == rows[2]
            assert tab.problems == []
    finally:
        board.stop()


def test_dumps_in_a_real_browser(tmp_path):
    port, runner = free_port(), Runner()
    board = Board(port, tmp_path / "a", runner)
    try:
        with chrome(port) as tab:
            # 1. 덤프한 적 없는 화면: 두 방식과 종류마다 설명, 이 플랫폼에서 안 되는 종류
            shows(tab, "#dp-result", "덤프한 적 없음")
            left = text(tab, "#dp-kinds")
            assert all(word in left for word in ("전체 덤프", "Frida 필요 없음", "프리다 덤프", "iOS 전용", "메모리에 올라온 실행 코드")) and "루팅한 기기" in text(tab, "#dp-head")
            assert tab.js("document.querySelectorAll('.t-dump .pane').length === 2 && document.querySelector('#dp-set').open && !document.querySelector('#dp-cmd').open")      # 두 칸. 옵션은 펼치고 명령은 접은 채 시작
            tab.js("location.hash = '#/dump/keychain'")
            shows(tab, "#dp-why", "iOS에서만 가능")
            tab.js("document.querySelector('[data-key=start]').click()")
            assert tab.js("window.xraygun.store.dumps.run") is None
            # 2. 메모리: 찾은 값의 주소와 저장한 파일 안의 위치, 노출된 값, 노란 표시는 찾은 값에만
            tab.js("location.hash = '#/dump/memory'")
            tab.until("document.querySelector('#dp-form [data-field=search]')", "메모리 옵션")
            tab.js("document.querySelector('#dp-form [data-field=save]').click()")
            assert "찾을 값을 적거나" in text(tab, "#dp-why") and tab.js("document.querySelector('#dp-cmd').hidden && document.querySelector('#dp-form [data-field=everything]').disabled")
            start(tab, save=True, markers=True, search="hunter2!x\nno-such-value")
            shows(tab, "#dp-result", "메모리에 남은 노출된 값")
            first = tab.js("document.querySelector('.pr.on').dataset.key")
            assert f"앱 {board.cfg.target.package}, 덤프한 프로세스 {PKG}, pid" in text(tab, "#dp-result")
            hits = tab.js("[...document.querySelectorAll('#dp-result tr[data-at]')].map((row) => [...row.cells].map((cell) => cell.innerText.split('\\n')[0]))")
            assert sorted((row[1], row[2], row[4]) for row in hits if row[3] == "hunter2!x") == [("0x12c0012a", "UTF-8", "0x12a"), ("0x12c02400", "UTF-16", "0x2400"), ("0x7b40000211", "UTF-8", "0x211")]
            marks = tab.js("[...document.querySelectorAll('#dp-result mark')].map((mark) => mark.textContent)")
            assert {"hunter2!x", MARKER} <= set(marks) and "no-such-value" not in marks and "no-such-value" in text(tab, "#dp-result")
            assert tab.js("!document.querySelector('#dp-set').open")                           # 덤프를 시작하면 옵션을 접어 진행 상태와 결과가 먼저 보임
            unfold(tab, "#dp-set", "#dp-cmd")
            assert "--search no-such-value --save --markers" in text(tab, "#dp-cmd-b")
            # 3. 근거가 가리킨 주소: 그 파일을 펼치고 위치를 표시
            tab.js(f"location.hash = '#/dump/{first}?address=0x12c02400'")
            tab.until("document.querySelector('#dp-want') && !document.querySelector('#dp-want').hidden", "가리킨 위치")
            assert "파일 처음에서 0x2400" in text(tab, "#dp-result .fm") and tab.js("document.querySelectorAll('#dp-result tr.want').length") == 2
            tab.js(f"location.hash = '#/dump/{first}?address=0x999'")
            shows(tab, "#dp-want", "이 목록에 없음")
            tab.js("[...document.querySelectorAll('#dp-result [data-key^=file-]')].at(-1).click()")
            digest = tab.js("[...document.querySelectorAll('#dp-result .fm')].at(-1).innerText")
            assert "SHA-256" in digest and str(tmp_path / "a") in digest.replace("\n", "")
            # 4. 진행 중: 입력하던 글, 포커스, 직접 고른 결과 유지. 다른 종류는 시작할 수 없음
            tab.js(f"location.hash = '#/dump/{first}'")
            tab.until("!document.querySelector('#dp-set').open", "지난 결과를 고르면 접히는 옵션")
            unfold(tab, "#dp-set")
            runner.slow = True
            tab.js("fetch('/api/dumps', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ kind: 'memory', search: ['other'] }) }).then((r) => r.status)")
            shows(tab, "#dp-run", "구역 5")
            tab.js("document.querySelector('#dp-process').focus(); document.querySelector('#dp-process').setSelectionRange(0, 0)")
            tab.call("Input.insertText", text=":push")
            shows(tab, "#dp-run", "구역 15")
            assert tab.js("[document.activeElement.id, document.activeElement.value, document.querySelector('.pr.on').dataset.key]") == ["dp-process", ":push", first]
            tab.js("location.hash = '#/dump/dex'")
            shows(tab, "#dp-why", "메모리 덤프 진행 중")
            # 5. 중단: 단추가 사라져도 키보드 위치가 문서 처음으로 돌아가지 않음. 중단 요청의 응답이 끝났다는 이벤트보다 늦게 와도 "중단하는 중"에 머물지 않음
            resize(tab, 1366, 768)
            tab.js("location.hash = '#/dump/memory'")
            shows(tab, "#dp-run", "진행 중")
            tab.until(f"!document.querySelector('#dp-set').open && ({SEEN})('#dp-run')", "낮은 창에서도 보이는 진행 상태")
            resize(tab, 1600, 1000)
            tab.js(LATE_ANSWER)
            tab.js("document.querySelector('[data-key=cancel]').focus()")
            tab.key(" ", "Space")
            shows(tab, "#dp-run", "덤프 중단, 저장한 파일 없음")
            tab.until("document.activeElement.id === 'dp-main'", "중단 뒤의 키보드 위치")
            assert first in text(tab, "#dp-result")                                          # 저장한 것이 없는 중단은 앞의 결과를 가리지 않음
            runner.slow = False
            # 6. 거부와 실패의 이유
            resize(tab, 1366, 700)
            start(tab, patterns="zz", process="")
            shows(tab, "#dp-go", "바이트 패턴 형식 오류")
            assert tab.js(f"({SEEN})('#dp-go .warnbox')")                                       # 낮은 창에서도 이유가 보임
            resize(tab, 1600, 1000)
            tab.js("location.hash = '#/dump/dex'")
            runner.broken = f"대상 앱 미실행 ({PKG}) → 앱 실행 후 재시도"
            shows(tab, "#dp-result", "덤프한 적 없음")
            start(tab)
            shows(tab, "#dp-run", "덤프 실패, 저장한 파일 없음")
            assert "대상 앱 미실행" in text(tab, "#dp-run") and "앱에 연결 중" in text(tab, "#dp-run")
            runner.broken = ""
            start(tab, deep=True)
            shows(tab, "#dp-result", "jadx -d dex-src")
            assert tab.js("document.querySelector('#dp-run').hidden && !document.querySelector('#dp-fault')")
            # 일부를 저장한 뒤 실패: 이유와 고치는 방법이 결과보다 앞에 보이고, 그때까지 저장한 것도 함께 표시
            runner.full = FULL
            start(tab)
            shows(tab, "#dp-fault", "덤프 실패")
            assert all(part in text(tab, "#dp-fault") for part in FULL.split(" → ")) and tab.js(f"window.xraygun.store.dumps.run.state === 'failed' && ({SEEN})('#dp-fault')")
            assert "실패" in text(tab, "#dp-kinds .pr.on") and tab.js("document.querySelector('#dp-result').firstElementChild.id === 'dp-fault' && document.querySelectorAll('#dp-result tr[data-file]').length") == 1
            runner.full = ""
            # 목록 파일을 쓰지 못한 실패: 저장된 덤프에는 이유가 없어도 결과보다 앞에 보임
            runner.unsaved = "덤프 목록 저장 실패: manifest.json → 파일을 연 프로그램을 닫고 재시도"
            start(tab)
            shows(tab, "#dp-fault", "덤프 목록 저장 실패: manifest.json")
            assert "파일을 연 프로그램을 닫고 재시도" in text(tab, "#dp-fault") and tab.js("document.querySelector('#dp-result').firstElementChild.id === 'dp-fault' && document.querySelectorAll('#dp-result tr[data-file]').length") == 1
            runner.unsaved = ""
            # 7. 앱 데이터 폴더: 앞의 200개만 받은 목록, 나눠 보기, 찾기, 가져오지 못한 파일
            tab.js("location.hash = '#/dump/files'")
            tab.until("document.querySelector('#dp-head h1').innerText.includes('앱 데이터 폴더')", "파일 덤프")
            start(tab)
            shows(tab, "#dp-result", "231개, 앞의 200개 표시")
            assert tab.js("document.querySelectorAll('#dp-result tr[data-file]').length") == 50 and "files/locked.db" in text(tab, "#dp-result")
            tab.js("document.querySelector('[data-key=more-files]').focus()")
            tab.key(" ", "Space")
            tab.until("document.querySelectorAll('#dp-result tr[data-file]').length === 200", "더 보기")
            tab.js("document.querySelector('#main').focus()")
            tab.key("/", "Slash")
            tab.call("Input.insertText", text="auth.xml")
            tab.until("document.querySelectorAll('#dp-result tr[data-file]').length === 1", "찾기")
            assert tab.js("document.activeElement.matches('#dp-bar input')")
            tab.key("Escape")
            tab.until("document.querySelectorAll('#dp-result tr[data-file]').length === 50", "찾기 지움")
            # 8. 왼쪽 목록은 방향키로 이동. 줄을 옮겨도 포커스 유지
            tab.js("document.querySelector('#dp-kinds [aria-current]').focus()")
            for _ in range(2):
                tab.key("ArrowDown")
            tab.until("location.hash === '#/dump/memory' && document.activeElement.dataset.key === 'memory'", "방향키")
            # 9. 명령줄에서 만든 덤프와 목록 없는 덤프는 탭을 다시 열면 보임
            made, _manifest = run_dump(board.cfg, DumpOptions(kind="memory", save=True), str(tmp_path / "a"), lambda _line: None, adb=NoDevice(), driver=FakeApp(REGIONS))
            manifest = made.path / "manifest.json"
            manifest.write_text(json.dumps({**json.loads(manifest.read_text(encoding="utf-8")), "error": CANCELLED}), encoding="utf-8")        # 저장하다가 Ctrl+C 로 멈춘 덤프
            (tmp_path / "a" / "dump" / "20261201-090000_memory").mkdir()
            tab.js("location.hash = '#/overview'")
            tab.until("document.querySelector('.t-overview')", "개요")
            tab.js("location.hash = '#/dump/20261201-090000_memory'")
            shows(tab, "#dp-result", "목록이 없는 덤프")
            tab.js(f"location.hash = '#/dump/{made.path.name}'")
            shows(tab, "#dp-result", "직접 중단한 덤프")
            assert "중단" in text(tab, "#dp-kinds .pr.on") and "노출된 값" in text(tab, "#dp-result")
            # 강제로 끝나 목록을 마치지 못한 덤프도 그때까지 얻은 결과를 표시. 메모리를 다 저장하지 못했으면 나머지는 확인하지 못했음을 알림
            half, manifest = run_dump(board.cfg, DumpOptions(kind="memory", save=True), str(tmp_path / "a"), lambda _line: None, adb=NoDevice(), driver=FakeApp(REGIONS))
            (half.path / "manifest.json").unlink()
            (half.path / "manifest.partial.json").write_text(json.dumps({**manifest, "finished": None, "memory": {**manifest["memory"], "complete": False}}), encoding="utf-8")
            tab.js("location.hash = '#/overview'")
            tab.until("document.querySelector('.t-overview')", "개요")
            tab.js(f"location.hash = '#/dump/{half.path.name}'")
            shows(tab, "#dp-result", "끝나지 않은 덤프")
            assert "password=hunter2!x" in text(tab, "#dp-result") and "나머지 구역은 확인하지 못함" in text(tab, "#dp-result") and "미완료" in text(tab, "#dp-kinds .pr.on")
            tab.js("location.hash = '#/dump/20260101-000000_dex'")
            shows(tab, "#dp-result", "찾을 수 없는 덤프")
            for kind in ("memory", "files"):
                tab.js(f"location.hash = '#/dump/{kind}'")
                tab.until("document.querySelector('#dp-result .facts')", kind)
                fits(tab, kind)
            assert [one for one in tab.problems if "400" not in one] == []                 # 거부된 요청의 400 외에 오류 없음
            # 10. 다른 프로젝트로 다시 시작한 서버: 종류, 옵션, 보던 결과를 새 프로젝트에 맞춤
            tab.js("location.hash = '#/dump/dex'")
            board.stop()
            shows(tab, "#dp-why", "서버 연결이 끊겨 있음")
            board = Board(port, tmp_path / "b", runner, markers=False, platform="ios")
            tab.until("window.xraygun.store.conn === 'connected' && window.xraygun.store.dumps.platform === 'ios'", "다시 연결", 60)
            shows(tab, "#dp-kinds", "Android 전용")
            assert text(tab, "#dp-head h1").startswith("앱 데이터 폴더") and "덤프한 적 없음" in text(tab, "#dp-result") and "Frida 필요\n" in text(tab, "#dp-kinds").split("프리다 덤프")[0]
            # 11. 키체인: 잠겨 있어도 읽히는 값만 표시, 긴 값은 창으로, 앱이 정한 글은 글로만
            tab.js("location.hash = '#/dump/keychain'")
            tab.until("document.querySelector('#dp-head h1').innerText.includes('Keychain')", "키체인")
            start(tab)
            shows(tab, "#dp-result", "키체인 항목")
            assert tab.js("[...document.querySelectorAll('#dp-result mark')].map((mark) => mark.textContent)") == ["hunter2!x"]
            assert HOSTILE in text(tab, "#dp-result") and "인증이 필요하거나 값 없음" in text(tab, "#dp-result") and tab.js("window.hacked === undefined && !document.querySelector('#dp-result img')")
            tab.js("document.querySelector('[data-key^=value-]').click()")
            assert tab.js("document.querySelector('dialog[open]').innerText.includes('z'.repeat(5000))")
            tab.key("Escape")
            fits(tab, "keychain")
            assert not [one for one in tab.problems if "404" in one]                       # 지운 덤프나 이전 프로젝트의 덤프를 요청하지 않음
    finally:
        runner.release.set()
        board.stop()


def test_server_without_dumps_and_the_app_file(tmp_path):
    port, apk = free_port(), tmp_path / "app-release.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("assets/a.txt", "x" * 3000)
    board = Board(port, tmp_path / "a", Runner(), dumps=False, apk=str(apk))
    try:
        with chrome(port) as tab:
            shows(tab, "#dp-off", "덤프 기능을 쓸 수 없음")
            tab.js("location.hash = '#/device'")
            shows(tab, "#dv-device", "시험에서는 기기를 쓰지 않음")                     # 기기 정보를 읽지 못한 이유
            shows(tab, "#dv-app", hashlib.sha256(apk.read_bytes()).hexdigest())
            assert str(apk) in text(tab, "#dv-app") and f"{apk.stat().st_size:,}바이트" in text(tab, "#dv-app")
            tab.js("location.hash = '#/device/setup'")
            shows(tab, "#dv-services", "이 서버에 덤프 기능 없음")
            assert "후킹 사용 안 함" in text(tab, "#dv-services")
            inputs = text(tab, "#dv-inputs")
            assert "xraygun pull --decompile --update" in inputs and "항목에서 이 점검을 하지 못함" in inputs and "APK 안의 매니페스트로 대신함" in inputs
            assert "저장소를 읽는 기능이 없는 서버" in text(tab, "#dv-tools")
            fits(tab, "app file")
            assert tab.problems == []
    finally:
        board.stop()


def test_simulation_refuses_dumps_and_device_tab_shows_the_state(page):  # noqa: F811
    page.js("location.hash = '#/dump/memory'")
    shows(page, "#dp-why", "시뮬레이션 프로젝트는 덤프 미지원")
    assert page.js("document.querySelector('[data-key=start]').getAttribute('aria-disabled') === 'true' && document.querySelector('#dp-cmd').hidden")
    page.js("location.hash = '#/device'")
    shows(page, "#dv-device", "Android 13")
    shows(page, "#dv-found", "점검할 기기")
    found = text(page, "#dv-found")
    assert all(word in found for word in ("Pixel 6 (demo)", "루트 권한", "Frida", "대상 앱", "버전 1.4.2")) and page.js("document.querySelectorAll('#dv-found .dc').length") == 1
    assert page.js("window.xraygun.store.snapshot.target.package") in text(page, "#dv-app")
    page.js("[...document.querySelectorAll('.t-device .seg.line button')].find((node) => node.innerText === '점검 환경').click()")
    assert page.js("location.hash") == "#/device/setup" and page.js("document.querySelector('#dv-found')") is None          # 한 번에 한 구역만
    shows(page, "#dv-tools", "objection")
    snap = page.js("({ target: window.xraygun.store.snapshot.target, items: [...window.xraygun.store.items.values()].filter((one) => (one.checks || []).some((check) => check.name.startsWith('source.'))).length, sheet: window.xraygun.store.snapshot.checklist })")
    assert snap["target"]["source_dir"] in text(page, "#dv-inputs") and f"{snap['items']}개 항목에서 사용" in text(page, "#dv-inputs")
    assert snap["sheet"]["name"] in text(page, "#dv-settings")
    services = text(page, "#dv-services")
    assert all(word in services for word in ("17.32.3", "스크립트", "mitmproxy, 127.0.0.1:8080, USB", "저장소", "시뮬레이션 프로젝트는 덤프 미지원"))
    calls, exposed = page.js("[window.xraygun.store.hooks.counts.evidence, window.xraygun.store.traffic.sensitive]")
    assert not calls or ", 호출 " in services
    assert not exposed or "노출된 값이 있는 요청" in text(page, "#dv-services")
    # 저장소 실시간 확인: 켜진 채 시작하고, 키보드로 끄고 켜며 서버 상태와 화면이 같음
    assert page.js("document.querySelector('[data-key=watch]').checked") is True
    page.js("document.querySelector('[data-key=watch]').focus()")
    for on in ("false", "true"):
        page.key(" ", "Space")
        page.until(f"window.xraygun.store.storesStatus.watch === {on} && document.querySelector('[data-key=watch]').checked === {on}", f"변경 확인 {on}")
        assert page.js("document.activeElement.dataset.key") == "watch"
    # 이름이 같은 복사 단추도 무엇을 복사하는지 읽어 줌. 설치 주소에 붙은 설명은 복사하지 않음
    names = page.js("[...document.querySelectorAll('#dv-tools .g button')].map((one) => one.getAttribute('aria-label'))")
    assert len(set(names)) == len(names) and all(name.startswith("복사: ") and "(" not in name for name in names)
    # 계속 들어오는 요청이 다른 줄에서 고른 글을 풀지 않음
    page.js("getSelection().selectAllChildren(document.querySelector('#dv-services tbody tr td:nth-child(3)')); window.row = document.querySelector('#dv-services tbody tr'); window.flowsBefore = window.xraygun.store.traffic.flows")
    page.js("import('/static/js/state.js').then((state) => state.applyEvent({ type: 'flows', added: [], stats: { ...state.store.traffic, flows: 4321 } }))")
    shows(page, "#dv-services", "4,321건")
    assert page.js("window.row.isConnected && getSelection().toString().includes('17.32.3')")
    # 연결 끊김과 버전 차이. 서버는 항목이 바뀔 때마다 실제 상태(연결됨)를 다시 보내므로 반영한 그 자리에서 화면을 읽음
    lost = "{ type: 'device', device: { connected: false, detail: 'adb: device offline', since: '2026-12-29T09:00:00+09:00' } }"
    after = lambda event, *places: page.js(f"import('/static/js/state.js').then((state) => {{ state.applyEvent({event}); state.flush(); return {json.dumps(places)}.map((place) => document.querySelector(place).innerText); }})")  # noqa: E731
    services, = after("{ type: 'hook', hook: { ...state.store.hooks, state: 'error', diagnostic: '버전 불일치', frida: { host: '17.1.0', server: '16.0.0', version_match: false } } }", "#dv-services")
    assert all(word in services for word in ("버전이 서로 다름", "17.1.0", "16.0.0", "후킹 오류"))
    fits(page, "device")
    page.js("location.hash = '#/device'")
    page.until("document.querySelector('#dv-device .kvt')", "기기 구역")
    device, = after(lost, "#dv-device")
    assert "연결 안 됨" in device and "adb: device offline" in device
    fits(page, "devices")
    # 실행 기록
    page.js("location.hash = '#/device/log'")
    page.until("document.querySelectorAll('.t-device .log-l').length > 5", "실행 기록")
    page.js("import('/static/js/state.js').then((state) => state.applyEvent({ type: 'log', log: { ts: '2026-12-29T09:00:00+09:00', level: 'fail', item: 'STORAGE-01', category: 'check', msg: 'STORAGE-01: 시험용 줄' } }))")
    page.until("[...document.querySelectorAll('.t-device .log-l.fail')].some((line) => line.innerText.includes('시험용 줄') && line.querySelector('.log-v').innerText === '취약')", "취약 결과의 표시")
    # 기록의 항목 번호는 취약점으로 이동. 멈추면 목록은 그대로 두고 더 받은 수를 표시, 이어 보면 모두 표시
    assert page.js("[...document.querySelectorAll('.t-device .log-l.fail a')].some((link) => link.getAttribute('href') === '#/vulns/STORAGE-01' && link.innerText === 'STORAGE-01')")
    push = "import('/static/js/state.js').then((state) => { state.applyEvent({ type: 'log', log: { ts: '2026-12-29T09:00:01+09:00', level: 'info', msg: '멈춘 뒤에 받은 줄' } }); state.flush(); return document.querySelector('.t-device .log').innerText; })"
    hold = "[...document.querySelectorAll('.t-device .log .btn')].find((node) => node.getAttribute('aria-pressed') !== null)"
    page.js(f"{hold}.click()")
    paused = page.js(push)
    assert "멈춘 뒤에 받은 줄" not in paused and "건 더 받음" in paused and page.js(f"{hold}.getAttribute('aria-pressed')") == "true"
    page.js(f"{hold}.click()")
    assert "멈춘 뒤에 받은 줄" in page.js("document.querySelector('.t-device .log').innerText") and page.js(f"{hold}.getAttribute('aria-pressed')") == "false"
    page.js("location.hash = '#/dump/memory'")
    page.until("document.querySelector('#dp-go .kv')", "덤프 시작 자리")
    go, = after(lost, "#dp-go")
    assert "연결 안 됨" in go and "adb: device offline" in go
    assert page.problems == []
