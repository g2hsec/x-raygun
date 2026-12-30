"""대시보드의 저장소 탭 시험.

- node: 변경 비교, 근거 위치 찾기, 값 풀어 보기, 보호 상태 문구 (화면 없이 확인)
- 헤드리스 Chrome: 처음 읽기와 취소, 고른 칸의 내용 열고 닫기, 실시간 중 스크롤 유지, 좁은 창의 이동, 같은 곳 다시 열기, 접어 둔 저장소, 실시간 변경 표시, 길어진 값, 지워진 표, 연결 끊김, 스스로 멈춘 실시간, 근거에서 온 이동, 찾기, CSV, 큰 표, 앞부분만 읽은 값, 악의적인 이름, 수동 확인 저장

파일을 바꾸거나 연결을 끊을 수 있는 시뮬레이션 서버는 이 파일을 `serve 포트 플랫폼` 으로 실행해 띄운다.
"""

from __future__ import annotations

import csv
import io
import json
import os
import sqlite3
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_web_shell as shell  # noqa: E402
from test_web_shell import ROOT, WEB, needs_node, page, run_node  # noqa: E402, F401  (page 는 fixture)
from xraygun import cli_views  # noqa: E402
from xraygun.stores.classify import STORES as STORE_LIST  # noqa: E402
from xraygun.stores.service import SAME_HITS  # noqa: E402
from xraygun.tui.datagrid import marks  # noqa: E402

STORES = f"const stores = await import({json.dumps((WEB / 'js/tabs/stores.js').as_uri())});"
MAKE = """const cols = (...names) => names.map((name) => ({ name, type: 'TEXT' }));
const rows = (...all) => all.map((cells, i) => ({ n: i + 1, cells: cells.map((v) => (typeof v === 'string' ? { v, x: false, t: '' } : { x: true, t: '비밀번호', ...v })) }));
const start = (columns, made) => ({ id: 't', store: { id: 'db', name: 'SQLite' }, file: { path: 'databases/app.db', name: 'app.db' }, title: 'app.db › users', cols: columns, rows: made, marks: new Map(), gone: [], lost: false, log: false, order: 0 });
const kinds = (entry) => entry.rows.map((row) => { const mark = entry.marks.get(stores.signOf(row.cells)); return mark ? mark.kind : ''; });
"""


# ---------------------------------------------------------------------------- 변경 비교
@needs_node
def test_changed_added_and_removed_rows_are_told_apart():
    got = run_node(STORES + MAKE + """
      const users = cols('id', 'name', 'pw'), was = start(users, rows(['1', 'a', 'old'], ['2', 'b', 'same'], ['3', 'c', 'gone']));
      const next = stores.mergeChanges(was, rows(['2', 'b', 'same'], ['1', 'a', { v: 'new' }], ['4', 'd', 'x']), 5), [, changed] = next.rows;
      result = [stores.keyColumn(users, was.rows), kinds(next), next.marks.get(stores.signOf(changed.cells)).was[2].v, next.gone.map(({ row, at, order }) => [row.cells[0].v, at, order])];""")
    assert got == [0, ["", "mod", "new"], "old", [["3", 2, 5]]]


@needs_node
def test_changes_pile_up_and_disappear_when_the_value_comes_back():
    got = run_node(STORES + MAKE + """
      const users = cols('id', 'pw'), first = rows(['1', 'a'], ['2', 'b']), step = (entry, ...next) => stores.mergeChanges(entry, rows(...next));
      const one = step(start(users, first), ['1', 'x'], ['2', 'b']), two = step(one, ['1', 'y'], ['2', 'b']), three = step(two, ['1', 'a'], ['2', 'b']);
      const added = step(start(users, first), ['1', 'a'], ['2', 'b'], ['3', 'c']), again = step(added, ['1', 'a'], ['2', 'b'], ['3', 'd']);
      const removed = step(start(users, first), ['1', 'a']), back = step(removed, ['1', 'a'], ['2', 'b']);
      result = [two.marks.get(stores.signOf(two.rows[0].cells)).was[1].v, kinds(three), kinds(again), removed.gone.length, back.gone.length, kinds(back)];""")
    assert got == ["a", ["", ""], ["", "", "new"], 1, 0, ["", ""]]


@needs_node
def test_repeated_rows_and_line_numbers_do_not_look_like_changes():
    got = run_node(STORES + MAKE + """
      const same = stores.compareRows(cols('a', 'b'), rows(['x', '1'], ['x', '1']), rows(['x', '1'], ['x', '1'], ['x', '1']));
      const lines = stores.compareRows(cols('줄', '내용'), rows(['1', 'aa'], ['2', 'bb']), rows(['1', 'new'], ['2', 'aa'], ['3', 'bb']));
      result = [same.added.length, same.changed.length, same.gone.length, lines.added.map((row) => row.cells[1].v), lines.changed.length, lines.gone.length, stores.keyColumn(cols('줄', '내용'), rows(['1', 'a']))];""")
    assert got == [1, 0, 0, ["new"], 0, 0, -1]


@needs_node
def test_change_list_shows_each_changed_cell_newest_first():
    got = run_node(STORES + MAKE + """
      const users = cols('id', 'name', 'pw'), db = stores.mergeChanges(start(users, rows(['1', 'a', 'old'], ['2', 'b', 'x'])), rows(['1', 'z', { v: 'new' }], ['3', 'c', { v: 'p1' }]), 1);
      const prefs = { ...stores.mergeChanges(start(cols('이름', '형식', '값'), rows(['token', 'string', 'a'])), rows(['token', 'string', { v: 'b' }]), 2), title: 'auth.xml' };
      const lost = { ...start(users, rows(['1', 'a', 'b'])), lost: true, order: 3 }, big = { ...start(users, null), bulk: 5000, order: 4 };
      result = stores.changeRows([db, prefs, lost, big]).map((one) => [one.kind, one.name, one.cell.v, one.was && one.was.v, one.cell.spans || null, one.n]);""")
    assert [line[:2] for line in got[:2]] == [["fresh", "행이 많은 표"], ["del", "파일 삭제됨"]] and "5,000" in got[0][2]
    assert got[2] == ["mod", "token", "b", "a", None, 1]
    assert ["mod", "id 1, name", "z", "a", None, 1] in got and ["mod", "id 1, pw", "new", "old", None, 1] in got
    assert ["new", "id 3", "name c, pw p1", None, [[11, 13]], 2] in got and ["del", "id 2", "name b, pw x", None, [], None] in got


# ---------------------------------------------------------------------------- 근거의 위치
VIEW = """const file = (path, name = path.split('/').pop(), kind = 'text') => ({ path, name, kind, tables: [] });
const from = { platform: 'android', package: 'com.a', stores: [{ id: 'prefs', path: '/data/data/com.a/shared_prefs/', files: [file('shared_prefs/auth.xml'), file('files/x/same.txt'), file('files/y/same.txt')] },
  { id: 'ext', path: '/sdcard/', files: [file('external/data/files/a.csv'), file('external/root/b.txt'), file('public/Download/r.pdf'), file('user_de/shared_prefs/c.xml')] }, { id: 'log', path: 'logcat', files: [file('log/앱 로그', '앱 로그', 'log')] }] };
"""


@needs_node
def test_finding_paths_lead_to_the_file():
    got = run_node(STORES + VIEW + """
      const find = (path) => { const at = stores.findFile(from, path); return at && at.file.path; };
      result = ['shared_prefs/auth.xml', '/data/data/com.a/shared_prefs/auth.xml', '/data/user/0/com.a/shared_prefs/auth.xml', 'auth.xml', '/sdcard/Android/data/com.a/files/a.csv', '/storage/emulated/0/com.a/b.txt', '/sdcard/Download/r.pdf',
        '/data/user_de/0/com.a/shared_prefs/c.xml', 'same.txt', 'files/x/same.txt', '없는 파일', '', null].map(find);""")
    assert got == [*["shared_prefs/auth.xml"] * 4, "external/data/files/a.csv", "external/root/b.txt", "public/Download/r.pdf", "user_de/shared_prefs/c.xml", None, "files/x/same.txt", None, None, None]


@needs_node
def test_names_with_escaped_characters_are_found_and_only_real_paths_are_copied():
    got = run_node(STORES + r"""
      const file = { path: 'files/evil\\u202etxt.json', name: 'evil\\u202etxt.json', kind: 'text', tables: [] }, from = { platform: 'android', package: 'com.a', stores: [{ id: 'files', path: '/data/data/com.a/', files: [file] }] };
      result = [(stores.findFile(from, 'files/evil\\u202etxt.json') || { file: {} }).file.path,
        ...['/data/misc/keystore/user_0/ (Android 11 이하)', '/data/data/com.a/databases/<DB 이름>-wal', '앱 프로세스 메모리 (/proc/<pid>/mem)'].map(stores.splitPath)];""")
    assert got[0] == "files/evil\\u202etxt.json"
    assert [part or "" for part in got[1]] == ["/data/misc/keystore/user_0/", "(Android 11 이하)"] and got[2][0] == "/data/data/com.a/databases/<DB 이름>-wal"
    assert [part or "" for part in got[3]] == ["", "앱 프로세스 메모리 (/proc/<pid>/mem)"]          # 경로가 아니면 복사할 것 없음


@needs_node
def test_unseen_characters_and_partly_read_values_are_told():
    got = run_node(STORES + r"""
      const note = '64 KB보다 긴 값 1,204개는 앞부분만 표시';
      result = [stores.decoded('tok\u202een\u200b'), stores.decoded('평범한 값\n둘째 줄'), ...[['x'.repeat(65536), note], ['x'.repeat(65536), ''], ['x'.repeat(65535), note]].map(([value, reason]) => stores.partial(value, reason))];""")
    assert got[0][0][1] == "tok[U+202E]en[U+200B]" and got[1] == [] and got[2:] == [True, False, False]


@needs_node
def test_device_path_is_the_full_path_and_leads_back_to_the_same_file():
    got = run_node(STORES + VIEW + """
      const all = from.stores.flatMap((store) => store.files.map((one) => ({ store, file: one })));
      const ios = { platform: 'ios', package: 'com.a', stores: [] };
      result = [all.map((at) => stores.devicePath(from, at)), all.filter(({ file: one }) => one.kind !== 'log').every((at) => stores.findFile(from, stores.devicePath(from, at)).file === at.file), stores.devicePath(ios, { store: {}, file: file('group/group.com.a/x.plist') })];""")
    assert got[0] == ["/data/data/com.a/shared_prefs/auth.xml", "/data/data/com.a/files/x/same.txt", "/data/data/com.a/files/y/same.txt", "/sdcard/Android/data/com.a/files/a.csv", "/sdcard/com.a/b.txt",
                      "/sdcard/Download/r.pdf", "/data/user_de/0/com.a/shared_prefs/c.xml", "logcat"]
    assert got[1:] == [True, "group.com.a/x.plist"]


@needs_node
def test_finding_name_leads_to_the_exposed_cell():
    got = run_node(STORES + MAKE + """
      const users = { table: 'users', cols: cols('id', 'pw'), rows: rows(['1', ''], ['2', 'plain'], ['3', { v: 'secret' }]) };
      const prefs = { cols: cols('이름', '형식', '값'), rows: rows(['id', 'string', 'token'], ['token', 'string', { v: 'abc' }]) };
      result = [stores.locate(users, 'users.pw'), stores.locate(users, 'pw'), stores.locate(prefs, 'token'), stores.locate(prefs, '없음'), stores.locate(users, ''), stores.locate(users, 'sessions.pw')];""")
    assert got == [{"n": 3, "col": 1}, {"n": 3, "col": 1}, {"n": 2, "col": 2}, None, None, None]


# ---------------------------------------------------------------------------- 값 풀어 보기, 상태
@needs_node
def test_values_are_decoded_only_when_the_result_is_readable():
    got = run_node(STORES + """
      const token = 'eyJhbGciOiJIUzI1NiJ9.' + btoa(JSON.stringify({ sub: '1', iat: 1700000000, exp: 1700003600 })).replace(/=+$/, '') + '.sig', at = new Date(1800000000000);
      const names = (value) => stores.decoded(value, at).map(([name]) => name), out = (value) => (stores.decoded(value, at)[0] || [])[1];
      result = [names(`Bearer ${token}`), stores.decoded(token, at)[2][1].includes('이미 지남'), out('{"a":1}'), out('aGVsbG8gd29ybGQsIGhpIQ=='), out('%7B%22a%22%3A1%7D'), names('1700000000000'),
        names('P@ssw0rd!'), names('AAECAwQFBgcICQoLDA0ODw=='), names('100%'), names('x'.repeat(70000)), names(''), names(null)];""")
    assert got[:2] == [["JWT 머리글", "JWT 내용", "JWT 시각"], True]
    assert got[2] == got[4] == '{\n  "a": 1\n}' and got[3] == "hello world, hi!" and got[5] == ["시각으로 읽은 값"]
    assert got[6:] == [[], [], [], [], [], []]


@needs_node
def test_protection_state_follows_the_store():
    got = run_node(STORES + """
      const base = { value: 'v', exposed: true, state: 'ok', store: 'prefs', backup: '백업에 포함', cells: [], kind: '' }, say = (more) => stores.stateOf({ ...base, ...more }).slice(0, 2);
      result = [say({}), say({ store: 'log' }), say({ store: 'sdk', log: true }), say({ exposed: false }), say({ exposed: false, value: '암호화된 값 32바이트' }), say({ exposed: false, state: 'locked' }), say({ kind: 'del' }),
        say({ store: 'kc', cells: [{ name: '접근 가능 시점', v: '항상' }] }), say({ store: 'kc', cells: [{ name: '접근 가능 시점', v: '잠금 해제 때' }] }), stores.stateOf(base)[2].includes('백업'), stores.stateOf({ ...base, backup: '백업에서 제외' })[2].includes('백업')];""")
    assert got == [["red", "암호화 없이 저장됨"], ["red", "로그에 그대로 남음"], ["red", "외부 SDK에 그대로 전달됨"], ["off", "자동 표시 없음, 직접 확인"], ["", "암호화된 값"], ["manl", "암호화된 파일"], ["off", "지금은 없는 값"],
                   ["red", "잠금과 관계없이 읽을 수 있음"], ["warn", "키체인에 저장됨"], True, False]
    ios = [store.id for store in STORE_LIST["ios"]]                              # 기기를 여는 방법의 이름은 플랫폼을 따름
    said = run_node(STORES + f"""result = {json.dumps(ios + ["prefs", "db"])}.map((store) => stores.stateOf({{ value: 'v', exposed: true, state: 'ok', store, backup: '', cells: [], kind: '' }})[2]);""")
    assert all("루팅" not in one for one in said[:-2]) and "탈옥" in said[ios.index("cd")] and all("루팅" in one for one in said[-2:])


@needs_node
def test_store_groups_have_the_names_of_the_terminal_and_the_commands():
    """iOS 의 App Group 이 대시보드에서만 '외부 저장소' 아래에 있던 것."""
    assert run_node(STORES + "result = Object.fromEntries(['android', 'ios'].map((platform) => [platform, stores.groupNames(platform)]));") == cli_views.STORE_GROUPS


@needs_node
def test_only_the_exposed_part_of_a_value_is_marked_as_in_the_terminal():
    """로그 한 줄 전체를 노랗게 칠해 터미널 화면과 다르고 어느 부분이 드러난 값인지 알 수 없던 것. 부분을 정할 수 없는 값(점검자가 표시한 값)은 전체."""
    cells = [("내용", "login request user=demo_user password=P@ssw0rd!", True), ("내용", "계좌이체 요청 card=1234-5678-9012-3456", True), ("user_pw", "hunter2!x", True), ("c1", "x9 점검자가 표시한 값", True), ("user_pw", "hunter2!x", False), ("내용", "", False)]
    got = run_node(f"const {{ cellSpans }} = await import({json.dumps((WEB / 'js/exposed.js').as_uri())}); result = {json.dumps(cells)}.map(([name, text, exposed]) => cellSpans(text, name, exposed));")
    assert got == [[list(span) for span in marks(name, {"v": value, "x": exposed})] for name, value, exposed in cells]
    assert [cells[0][1][a:b] for a, b in got[0]] == ["P@ssw0rd!"] and got[3] == [[0, len(cells[3][1])]]


@needs_node
def test_short_values_match_evidence_only_when_equal():
    got = run_node(STORES + "result = [['1234', '1234'], ['1234', 'pin=1234'], ['hunter2!x', 'password=hunter2!x'], ['login password=hunter2!x', 'hunter2!x'], ['abc', 'abcdef']].map(([cell, value]) => stores.sameValue(cell, value));")
    assert got == [True, False, True, True, False]


@needs_node
def test_a_list_of_same_values_filled_to_the_limit_does_not_claim_a_total():
    got = run_node(STORES + """const places = (n, tab) => Array.from({ length: n }, () => ({ tab }));
      result = [stores.SAME_HITS, stores.sameCut([...places(19, 'stores'), ...places(19, 'hooks')]), stores.sameCut([...places(2, 'hooks'), ...places(20, 'stores')]), stores.sameCut([])];""")
    assert got == [SAME_HITS, False, True, False]


# ---------------------------------------------------------------------------- 실제 브라우저
def live_server(port: int, platform: str) -> None:
    """시뮬레이션 서버에 /_t 를 더함: 파일 바꾸기, 연결 끊기, 읽기 늦추기. 바꾸는 때를 시험이 정하도록 실시간 확인은 끄고 시작."""
    from xraygun import cli
    from xraygun.checks.adb import AdbError
    from xraygun.server import create_app, make_uvicorn_server

    config = cli.load_project(None, demo=platform, host="127.0.0.1", port=port)
    config.stores.watch = False
    engine = cli._build_engine(config, run_on_start=False)
    app, adb, service = create_app(engine), engine.adb, engine.stores
    home, state = f"/data/data/{config.target.package}/", {"online": True, "slow": float(os.environ.get("XR_SLOW") or 0)}
    plain = {name: getattr(adb, name) for name in ("available", "shell", "exec_out")}

    def guard(name: str):
        def run(*args: Any, **options: Any):
            if not state["online"]:
                raise AdbError("adb: no devices/emulators found")
            if name == "exec_out" and state["slow"]:
                time.sleep(state["slow"])
            return plain[name](*args, **options)
        return run

    adb.available = lambda: plain["available"]() if state["online"] else (False, "연결된 기기 없음")
    adb.shell, adb.exec_out = guard("shell"), guard("exec_out")

    def put(path: str, data: bytes) -> None:
        adb.storage.files[home + path] = data
        adb.storage.epochs[home + path] = max(int(time.time()), adb.storage.epochs.get(home + path, 0) + 1)      # 시뮬레이션의 수정 시각은 초 단위라 같은 초의 두 번째 변경이 구분되지 않음
        for tail in ("-wal", "-shm", "-journal"):
            adb.storage.files.pop(home + path + tail, None)

    @app.post("/_t")
    async def control(body: dict[str, Any]) -> dict[str, Any]:
        for path, script in (body.get("db") or {}).items():
            made = sqlite3.connect(":memory:")
            made.executescript(f"BEGIN;{script}COMMIT;")
            put(path, made.serialize())
        for path, text in (body.get("put") or {}).items():
            put(path, text.encode("utf-8"))
        for path in body.get("drop") or []:
            adb.storage.files.pop(home + path, None)
        state.update({key: body[key] for key in ("online", "slow") if key in body})
        return service.status()

    make_uvicorn_server(app, "127.0.0.1", port).run()


@pytest.fixture
def live(monkeypatch):
    """page 가 띄우는 서버를 바꿀 수 있는 시뮬레이션으로 교체. page 보다 먼저 써야 함."""
    def start(port: int, folder: Path) -> subprocess.Popen:
        env = {**os.environ, "TEMP": str(folder), "TMP": str(folder), "TMPDIR": str(folder)}
        server = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "serve", str(port), "android"], cwd=str(ROOT), env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shell.wait_http(f"http://127.0.0.1:{port}/api/summary")
        return server
    monkeypatch.setattr(shell, "start_server", start)


def tell(page, **body: Any) -> dict[str, Any]:
    ask = urllib.request.Request(f"http://127.0.0.1:{page.port}/_t", json.dumps(body).encode(), {"content-type": "application/json"})
    with urllib.request.urlopen(ask, timeout=30) as reply:
        return json.load(reply)


def text(page, selector: str) -> str:
    return page.js(f"(() => {{ const node = document.querySelector({json.dumps(selector)}); return node && node.offsetParent ? node.innerText.replace(/\\s+/g, ' ').trim() : ''; }})()")


def shows(selector: str, words: str) -> str:
    return f"(() => {{ const node = document.querySelector({json.dumps(selector)}); return Boolean(node) && node.offsetParent !== null && node.innerText.replace(/\\s+/g, ' ').includes({json.dumps(words)}); }})()"


def visit(page, address: str) -> None:
    page.js(f"location.hash = {json.dumps(address)}; true")


def opened(page) -> None:
    """시험이 바꿔 둔 파일을 읽어 화면을 새로 열고 DB 의 사용자 표로 감."""
    read(page)
    page.js("location.reload(); true")
    page.until(shell.FIRST, "모든 값")
    page.until(shows(".t-stores .live", "읽음"), "읽은 시각")
    visit(page, address(page, "databases/app.db", "users"))
    page.until(f"location.hash.startsWith('#/stores/db/') && document.querySelector('.t-stores .ot .on').innerText.includes('users') && {CELL} && ({ROWS}).length", "DB 의 표")


def read(page) -> None:
    """첫 읽기가 끝난 뒤 한 번 더 읽음."""
    page.until("window.xraygun.store.stores?.read_at && window.xraygun.store.stores.state === 'ready'", "첫 읽기", 30)
    page.js("window.was = window.xraygun.store.stores.read_at; fetch('/api/stores/refresh', { method: 'POST' }).then((reply) => reply.ok)")
    page.until("window.xraygun.store.stores.state === 'ready' && window.xraygun.store.stores.read_at !== window.was", "다시 읽기", 30)


def inspect(page, words: str, label: str = "고른 칸의 내용") -> None:
    """고른 칸의 내용을 Enter 로 엶. 처음에는 닫혀 있음."""
    page.js(f"document.querySelector('{GRID}').focus(); true")
    page.key("Enter")
    page.until(shows(".t-stores .insp", words), label)


USERS = "CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, card_number TEXT);"
BASE = "INSERT INTO users VALUES(1,'demo_user','P@ssw0rd!','1234-5678-9012-3456');INSERT INTO users VALUES(3,'old_user','OldPass#1','');"
NEXT = "INSERT INTO users VALUES(1,'demo_user','N3wPass!9','1234-5678-9012-3456');INSERT INTO users VALUES(4,'new_user','qwer1234!','');"
SHEET = ".t-stores .dbm:not(.all):not(.two)"                                          # 고른 표. .all 은 모든 값, .two 는 바뀐 값과 찾은 값
FOOT, GRID = f"{SHEET} .ft", ".t-stores .cells-h .grid"
ROWS = f"[...document.querySelectorAll('{GRID} tbody tr[data-i]')].map((tr) => [tr.className.replace(/\\bon\\b/, '').trim(), tr.innerText.replace(/\\s+/g, ' ').trim()])"
CELL = f"(() => {{ const id = document.querySelector('{GRID}').getAttribute('aria-activedescendant'), cell = id && document.getElementById(id); return cell ? cell.innerText : null; }})()"
SAFE = "window.scrollX === 0 && document.documentElement.scrollWidth <= innerWidth && document.documentElement.scrollHeight <= innerHeight"


@pytest.fixture
def slow(live, monkeypatch):
    """처음부터 느리게 읽는 기기. 화면은 읽는 중에 열림."""
    monkeypatch.setenv("XR_SLOW", "1.0")
    monkeypatch.setattr(shell, "FIRST", "window.xraygun && window.xraygun.store.ready")


def test_first_visit_reads_once_with_progress_and_cancel(slow, page):
    page.until(shows(".t-stores .page", "저장소 읽는 중") + " && document.querySelector('.t-stores [role=progressbar]')", "처음 읽기")
    assert "파일 없음" not in text(page, ".t-stores .tree")                          # 아직 읽지 않은 저장소를 비었다고 적지 않음
    page.js("document.querySelector('.t-stores .page [data-key=stop]').click(); true")
    page.until(shows(".t-stores .live", "읽기 중단"), "취소", 20)
    page.until(shows(".t-stores .tree", "읽지 않음"), "읽지 않은 저장소")
    tell(page, slow=0)
    page.js("document.querySelector('.t-stores [data-key=read]').click(); true")
    page.until("window.xraygun.store.stores.read_at && window.xraygun.store.stores.state === 'ready'", "다시 읽기")
    page.until("!document.querySelector('.t-stores .tree').innerText.includes('읽지 않음')", "목록")
    rev = page.js("window.xraygun.store.stores.read_at")
    visit(page, "#/overview")
    page.until("document.querySelector('#ov-map')", "개요")
    visit(page, "#/stores")
    page.until("document.querySelector('.t-stores .tree .tr')", "다시 연 탭")
    time.sleep(1.2)
    assert page.js("window.xraygun.store.stores.read_at") == rev                     # 다시 열어도 스스로 읽지 않음
    assert page.problems == []


ALL = ".t-stores .dbm.all"
LIST = f"[...document.querySelectorAll('{ALL} tbody tr[data-i]')].map((tr) => [...tr.cells].map((td) => td.innerText.replace(/\\s+/g, ' ').trim()))"
PICKED = f"(document.querySelector('{ALL} tr[aria-selected=true]') || {{ cells: [] }}).cells[2]?.innerText"


def values(page, **query: Any) -> dict[str, Any]:
    with urllib.request.urlopen(f"http://127.0.0.1:{page.port}/api/stores/values?{urllib.parse.urlencode(query)}", timeout=20) as reply:
        return json.load(reply)


def test_first_screen_lists_every_stored_value(page):
    """저장소가 첫 화면이고 실시간이 켜진 채 시작하며, 모든 저장소의 값이 한 표에 나옴 (설정을 바꾸지 않은 서버)."""
    js = page.js
    assert js("location.hash") == "#/stores/all" and js("document.querySelector('.t-stores .tree .tr').dataset.key") == "a:all"
    page.until("document.querySelector('.t-stores .sw').getAttribute('aria-checked') === 'true'", "실시간은 켜진 채 시작")
    rows = js(LIST)
    assert ["SharedPreferences", "auth.xml", "user_pw", "P@ssw0rd!"] in rows
    assert any(row[:2] == ["SQLite, Room", "app.db › users"] and row[3].startswith("id 1, username demo_user, password P@ssw0rd!, card_number") for row in rows)          # DB 의 기록은 열과 값을 이은 한 줄
    assert js(f"[...document.querySelectorAll('{ALL} mark')].some((node) => node.innerText === 'P@ssw0rd!')")
    # 목록의 수는 모든 저장소에 저장된 행의 합이고, 나무는 저장된 행을 먼저, 표시된 값을 그 뒤에 적음
    page.until(f"(() => {{ const all = window.xraygun.store.stores.stores.reduce((sum, one) => sum + one.rows, 0).toLocaleString('ko-KR'), tree = document.querySelector('.t-stores .tree .tr').innerText.replace(/\\s+/g, ' '); return document.querySelector('{ALL} .ft').innerText.includes(`저장된 값 ${{all}}행`) && tree.includes(`${{all}}행 표시 `); }})()", "저장된 행의 합")
    assert "나머지는 직접 확인" in text(page, f"{ALL} .ft") and "노출" not in text(page, ".t-stores .tree")
    # 고른 줄을 열면 그 표의 그 자리, 돌아오면 보던 줄
    js(f"document.querySelector('{ALL} .grid').focus(); true")
    while js(PICKED) != "user_id":
        page.key("ArrowDown")
    page.key("Enter")
    page.until(f"location.hash.includes('auth.xml') && {CELL} === 'demo_user' && " + shows(".t-stores .insp h2", "user_id"), "그 표의 그 자리")
    js("document.querySelector('.t-stores .ot [data-key=all]').click(); true")
    page.until(f"document.querySelector('{ALL}').offsetParent && {PICKED} === 'user_id'", "보던 줄로 돌아옴")
    # 창이 좁으면 저장소와 위치를 이름 아래에 적어 값이 화면 안에 남음
    for width, columns in ((400, ["이름과 위치", "값"]), (760, ["저장소", "위치", "이름", "값"]), (1920, ["저장소", "위치", "이름", "값"])):
        page.call("Emulation.setDeviceMetricsOverride", width=width, height=900, deviceScaleFactor=1, mobile=False)
        page.until(f"[...document.querySelectorAll('{ALL} thead th')].map((one) => one.innerText).join() === {json.dumps(','.join(columns))}", f"{width}px 의 열")
        assert js(f"(() => {{ const box = [...document.querySelectorAll('{ALL} tbody tr[data-i]')][0].lastElementChild.getBoundingClientRect(); return box.width >= 180 && box.right <= innerWidth; }})()"), width
        # 표가 스크롤하는 자리보다 길어 마지막 줄이 늘 잘리던 것 (760px 와 400px)
        page.until(f"(() => {{ const box = document.querySelector('.t-stores > .split'); box.scrollTop = 1e6; return document.querySelector('{ALL} .ft').getBoundingClientRect().bottom <= box.getBoundingClientRect().bottom && document.querySelector('.t-stores .ot').getBoundingClientRect().top >= box.getBoundingClientRect().top - 1; }})()", f"{width}px 에서 표의 첫 줄과 마지막 줄이 함께 보임")
    assert page.problems == []


def test_colour_is_kept_for_the_chosen_place_and_exposed_values(page):
    """늘 켜져 있는 실시간 스위치가 고른 것처럼 파랗고, 목록마다 꾸밈 그림이 있고, 찾은 값과 바뀐 값의 표에 가로 스크롤이 생기던 것."""
    js, style = page.js, lambda selector, name: page.js(f"getComputedStyle(document.querySelector('.t-stores {selector}')).{name}")
    page.until("document.querySelector('.t-stores .sw').getAttribute('aria-checked') === 'true'", "실시간은 켜진 채 시작")
    chosen, quiet = style(".tree .on", "backgroundColor"), style(".sw", "borderTopColor")
    assert style(".sw", "backgroundColor") == style(".side .find", "backgroundColor") != chosen
    assert js("[...document.querySelectorAll('.t-stores .tree svg, .t-stores .ot svg')].every((one) => one.matches('.car') || one.closest('.cl'))")
    page.until("document.querySelector('.t-stores .tree .delta')", "바뀐 값의 수", 30)
    assert style(".tree .delta", "color") == style(".tree .nm", "color")
    # 로그 한 줄에서는 드러난 부분만
    js(f"document.querySelector('{ALL} .find input').focus(); true")
    page.call("Input.insertText", text="login request")
    page.until(f"document.querySelector('{ALL} tbody mark') && ({LIST}).every((row) => row[3].includes('login request'))", "로그 찾기")
    assert set(js(f"[...document.querySelectorAll('{ALL} tbody mark')].map((one) => one.innerText)")) == {"P@ssw0rd!"}
    # 찾은 값과 바뀐 값: 노트북 창에서 가로 스크롤 없음
    page.call("Emulation.setDeviceMetricsOverride", width=1366, height=768, deviceScaleFactor=1, mobile=False)
    js("document.querySelector('.t-stores .side .find input').focus(); true")
    page.call("Input.insertText", text="demo_user")
    lines = "document.querySelector('.t-stores .dbm.two .grid')"
    for label, go in (("찾은 값", "true"), ("바뀐 값", "location.hash = '#/stores/changes'; true")):
        js(go)
        page.until(f"document.querySelector('.t-stores .ot .on').innerText.includes({json.dumps(label)}) && {lines}.querySelector('tbody tr[data-i]')", label)
        assert js(f"{lines}.scrollWidth <= {lines}.clientWidth"), label
        # AuthInterceptor 의 마지막 글자만 다음 줄로 넘어가던 것
        assert js(f"[...{lines}.querySelectorAll('tbody a')].filter((one) => one.innerText.length <= 15).every((one) => one.getClientRects().length === 1)"), label
    # 꺼지면 눈에 띔
    js("document.querySelector('.t-stores .sw').click(); true")
    page.until(shows(".t-stores .sw", "꺼짐, 바뀐 값 확인 안 함"), "실시간 꺼짐")
    assert style(".sw", "borderTopColor") != quiet and page.problems == []


def test_every_value_can_be_searched_narrowed_and_paged(live, page):
    many = "".join(f"INSERT INTO events VALUES({i},'visitor-{i}');" for i in range(1, 1301))
    tell(page, db={"databases/many.db": f"CREATE TABLE events(id INTEGER PRIMARY KEY, who TEXT);{many}"})
    opened(page)
    visit(page, "#/stores/all")
    total, shown = values(page)["total"], f"document.querySelector('{ALL} .pager .num')?.innerText"
    page.until(f"{shown} === '1–500'", "첫 쪽")
    first = page.js(LIST)[0]
    page.js(f"document.querySelector('{ALL} [data-key=next]').click(); true")
    page.until(f"{shown} === '501–1,000' && ({LIST})[0][3] !== {json.dumps(first[3])}", "다음 쪽")
    assert page.js(f"document.querySelector('{ALL} [data-key=prev]').disabled") is False
    visit(page, "#/overview")                                                        # 다른 탭을 보고 와도 보던 쪽
    page.until("document.querySelector('#ov-map')", "개요")
    visit(page, "#/stores")
    page.until(f"{shown} === '501–1,000'", "보던 쪽")
    page.key("/", "Slash")
    page.js(f"document.querySelector('{ALL} .find input').focus(); true")
    page.call("Input.insertText", text="visitor-129")
    page.until(shows(f"{ALL} .ft", f"저장된 값 {total:,}행 중 11행"), "모든 값에서 찾기")
    assert len(page.js(LIST)) == 11 and page.js(f"document.querySelector('{ALL} .pager')") is None
    page.js(f"document.querySelector('{ALL} .chk input').click(); true")
    page.until(shows(f"{ALL} .grid-none", "맞는 값 없음"), "조건에 맞는 값 없음")
    page.js(f"document.querySelector('{ALL} .grid-none button').click(); true")
    page.until(f"{shown} === '1–500' && document.querySelector('{ALL} .find input').value === '' && !document.querySelector('{ALL} .chk input').checked", "조건 지우기")
    page.js(f"document.querySelector('{ALL} .chk input').click(); true")
    page.until(shows(f"{ALL} .ft", f"행 중 {values(page, marked='true')['total']}행"), "표시된 값만")
    assert page.js(f"[...document.querySelectorAll('{ALL} tbody tr[data-i]')].every((row) => row.querySelector('mark'))") and page.problems == []


def test_live_changes_keep_the_row_and_place_in_the_list_of_every_value(live, page):
    rows = [(f"name-{i:03d}", f"value-{i:03d}") for i in range(200)]
    tell(page, db={"databases/live.db": table("people", *rows)})
    opened(page)
    visit(page, "#/stores/all")
    page.until(f"({LIST}).length > 5", "모든 값")
    grid = f"document.querySelector('{ALL} .grid')"
    page.js(f"{grid}.scrollTop = 3000; true")
    page.until(f"({LIST}).some((row) => row[3].includes('value-0'))", "아래쪽 줄")
    page.js(f"[...document.querySelectorAll('{ALL} tbody tr[data-i]')][12].cells[3].click(); true")
    picked, place = page.js(PICKED), page.js(f"{grid}.scrollTop")
    page.js("document.querySelector('.t-stores [data-key=watch]').click(); true")
    page.until("window.xraygun.store.storesStatus.watch === true", "실시간")
    amount = f"Number(document.querySelector('{ALL} .ft').innerText.match(/저장된 값 ([0-9,]+)행/)[1].replaceAll(',', ''))"
    before = page.js(amount)
    tell(page, put={"shared_prefs/aaa.xml": "<map><string name=\"added_first\">fresh-value-1</string></map>"}, db={"databases/live.db": table("people", *rows, ("name-new", "value-new"))})
    for _ in range(60):          # 앞에 끼는 줄과 뒤에 붙는 줄
        if values(page, q="fresh-value-1")["total"] and values(page, q="value-new")["total"]:
            break
        time.sleep(0.25)
    page.until(f"{amount} >= {before} + 2", "늘어난 값", 20)
    assert page.js(PICKED) == picked and abs(page.js(f"{grid}.scrollTop") - place) < 80 and page.problems == []


DIALOG = "document.querySelector('dialog[open]')"


def choose(page, scope: str, kind: str = "") -> None:
    """민감 표시 대화 상자를 채워 보냄."""
    page.until(DIALOG, "민감 표시 대화 상자")
    page.js(f"(() => {{ {DIALOG}.querySelector('input[value={scope}]').click(); const kind = {DIALOG}.querySelector('[name=label]'); kind.value = {json.dumps(kind)}; {DIALOG}.querySelector('form').requestSubmit(); return true; }})()")


def test_a_value_is_marked_shown_everywhere_and_released(live, page):
    tell(page, db={"databases/other.db": table("notes", ("memo", "see QX-7781-AB"), ("same", "QX-7781-AB"))}, put={"shared_prefs/plain.xml": "<map><string name=\"member\">QX-7781-AB</string></map>"})
    opened(page)
    visit(page, "#/stores?path=shared_prefs/plain.xml&key=member")
    page.until(f"{CELL} === 'QX-7781-AB' && " + shows(".t-stores .insp", "자동 표시 없음, 직접 확인"), "표시되지 않은 값")
    page.js("document.querySelector('.t-stores .insp [data-key=mark]').click(); true")
    page.until(DIALOG, "단추로 열기")
    words = page.js(f"{DIALOG}.innerText")
    assert all(one in words for one in ("QX-7781-AB", "이 값", "이 이름, member", "종류", "로그, 통신")) and "비밀번호" in page.js(f"[...{DIALOG}.querySelectorAll('datalist option')].map((one) => one.value)")
    choose(page, "value", "회원번호")
    page.until(shows(".t-stores .st-told", "‘member’의 값 표시함, 종류 회원번호 저장소에 같은 값이 있는 곳 2") + " && " + shows(".t-stores .insp", "값으로 직접 표시함, 종류 회원번호"), "같은 값이 있는 곳")
    assert page.js(f"document.querySelector('{GRID} td[aria-selected=true] mark')?.innerText") == "QX-7781-AB"
    page.js("[...document.querySelectorAll('.t-stores .st-told a')].find((one) => one.innerText.includes('notes')).click(); true")
    page.until("document.querySelector('.t-stores .ot .on').innerText.includes('notes') && " + f"[...document.querySelectorAll('{GRID} mark')].some((one) => one.innerText === 'QX-7781-AB')", "같은 값이 있는 표에도 표시")
    page.js("document.querySelector('.t-stores .st-told [data-key=told-x]').click(); true")
    assert text(page, ".t-stores .st-told") == ""
    with urllib.request.urlopen(f"http://127.0.0.1:{page.port}/api/values", timeout=10) as reply:
        assert [(one["value"], one["label"]) for one in json.load(reply)["values"] if one.get("marked")] == [("QX-7781-AB", "회원번호")]
    visit(page, "#/stores?path=shared_prefs/plain.xml&key=member")
    page.until(shows(".t-stores .insp", "표시 해제"), "표시된 칸")
    page.js("document.querySelector('.t-stores .insp [data-key=unmark]').click(); true")
    page.until(shows(".t-stores .insp", "자동 표시 없음, 직접 확인") + f" && !document.querySelector('{GRID} mark')", "표시 해제")
    assert page.problems == []


def test_a_name_keeps_its_mark_when_the_value_changes_and_short_values_need_a_name(live, page):
    put = lambda pin: {"shared_prefs/pin.xml": f"<map><string name=\"p1\">{pin}</string></map>"}  # noqa: E731
    tell(page, put=put("77"))
    opened(page)
    visit(page, "#/stores/all")
    page.js(f"document.querySelector('{ALL} .find input').focus(); true")
    page.call("Input.insertText", text="p1")
    page.until(f"({LIST}).length > 0 && {PICKED} === 'p1'", "목록에서 찾기")
    page.key("Enter")
    page.key("m", "KeyM")
    choose(page, "value")
    page.until(shows("dialog[open] .dialog-e", "이름으로 표시하면 이 자리의 값은 내용과 관계없이 민감으로 판정"), "짧은 값은 이름으로 표시하게 안내")
    choose(page, "name", "간편 비밀번호")
    page.until(shows(".t-stores .st-told", "이름 ‘p1’ 표시함, 종류 간편 비밀번호"), "이름으로 표시")
    page.until(f"document.querySelector('{ALL} mark')?.innerText === '77'", "목록의 표시")
    tell(page, put=put("9042"))
    read(page)
    page.until(f"document.querySelector('{ALL} mark')?.innerText === '9042'", "바뀐 값에도 표시", 20)
    assert page.problems == [] or all("400" in one for one in page.problems), page.problems


OPEN = "document.querySelector('.t-stores .insp').offsetParent !== null"
ON_GRID = f"document.activeElement === document.querySelector('{GRID}')"


def test_cell_details_open_on_demand_and_never_narrow_the_table(live, page):
    page.call("Emulation.setDeviceMetricsOverride", width=1366, height=768, deviceScaleFactor=1, mobile=False)
    opened(page)
    widths = f"[...document.querySelectorAll('{GRID} thead th')].map((th) => th.offsetWidth).slice(0, 5)"      # 줄 번호와 네 열
    before = page.js(widths)
    assert not page.js(OPEN)                                                         # 닫힌 채 시작
    page.js(f"document.querySelector('{GRID}').focus(); true")
    page.key("ArrowRight")
    assert not page.js(OPEN) and page.js(CELL) == "1234-5678-9012-3456"              # 칸 이동만으로는 열리지 않음
    page.key("Enter")
    page.until(shows(".t-stores .insp", "저장한 코드") + " && " + shows(".t-stores .insp", "점검 항목"), "Enter 로 열기")
    assert page.js(widths) == before and page.js(ON_GRID)                            # 좁은 창에서는 표를 좁히지 않고 겹침
    assert page.js(f"document.querySelector('{GRID} td[aria-selected=true]').getBoundingClientRect().right <= document.querySelector('.t-stores .insp').parentNode.getBoundingClientRect().left + 1")      # 고른 칸은 가려지지 않음
    page.key("ArrowLeft")
    page.until(shows(".t-stores .insp h2", "password") + " && " + shows(".t-stores .insp", "같은 값이 있는 곳"), "연 채로 왼쪽 칸")
    panel = page.js("document.querySelector('.t-stores .insp').innerText")
    order = [panel.index(words) for words in ("password", "P@ssw0rd!", "암호화 없이 저장됨", "저장한 코드", "같은 값이 있는 곳", "점검 항목", "길이, 형식, 위치", "1행 전체")]
    assert order == sorted(order) and "9자" not in panel                            # 길이와 형식은 접어 둠
    page.js("document.querySelector('.t-stores .insp [data-key=\"tucked facts\"]').click(); true")
    page.until(shows(".t-stores .insp", "9자"), "길이와 형식 펼치기")
    page.key("ArrowDown")
    page.until(shows(".t-stores .insp", "WalPass#2024") + " && " + shows(".t-stores .insp", "12자"), "연 채로 아래 칸, 펼친 구역 유지")
    page.key("Escape")
    assert not page.js(OPEN) and page.js(ON_GRID) and page.js(CELL) == "WalPass#2024"      # 닫아도 고른 칸은 그대로
    page.js(f"document.querySelector('{GRID} tr[data-i=\"0\"] td[data-c=\"1\"]').click(); true")
    page.until(shows(".t-stores .insp h2", "username"), "눌러서 열기")
    page.js("document.querySelector('.t-stores .dbm .pane-r .shut').click(); true")
    page.until(f"!({OPEN}) && {ON_GRID}", "단추로 닫기")
    inspect(page, "demo_user")
    page.js("[...document.querySelectorAll('.t-stores .tr')].find((one) => one.innerText.includes('sessions')).click(); true")
    page.until(f"!({OPEN}) && document.querySelector('.t-stores .ot .on').innerText.includes('sessions')", "다른 표로 가면 닫힘")
    assert page.problems == []


def test_live_updates_keep_the_place_scrolled_to_under_the_details(live, page):
    def wide(first: str) -> str:
        cells = lambda r: ",".join("'" + (first if r == c == 0 else f"value-{r}-{c}") + "'" for c in range(12))
        return f"CREATE TABLE wide({','.join(f'column_{c} TEXT' for c in range(12))});" + "".join(f"INSERT INTO wide VALUES({cells(r)});" for r in range(30))
    page.call("Emulation.setDeviceMetricsOverride", width=1366, height=768, deviceScaleFactor=1, mobile=False)
    tell(page, db={"databases/wide.db": wide("before")})
    opened(page)
    visit(page, address(page, "databases/wide.db", "wide"))
    page.until(f"({ROWS}).length > 5 && {CELL} === 'before'", "넓은 표")
    page.js(f"document.querySelector('{GRID}').focus(); true")
    page.key("End")
    page.key("Enter")
    page.until(shows(".t-stores .insp h2", "column_11"), "마지막 열의 내용")
    assert page.js(f"document.querySelector('{GRID}').scrollLeft") > 0                # 고른 칸이 가려지지 않게 옮겨짐
    page.js(f"document.querySelector('{GRID}').scrollLeft = 0; true")
    page.js("document.querySelector('.t-stores [data-key=watch]').click(); true")
    page.until("window.xraygun.store.storesStatus.watch === true", "실시간")
    tell(page, db={"databases/wide.db": wide("after")})
    page.until(f"({ROWS}).some(([, words]) => words.includes('after'))", "바뀐 값", 15)
    page.js("new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => done(true))))")
    assert page.js(f"document.querySelector('{GRID}').scrollLeft") == 0 and page.js(OPEN) and page.js(CELL) == "value-0-11"
    assert page.problems == []


def test_narrow_windows_go_down_to_the_chosen_content(live, page):
    opened(page)
    page.call("Emulation.setDeviceMetricsOverride", width=760, height=900, deviceScaleFactor=1, mobile=False)
    outer, strip = "document.querySelector('.t-stores > .split')", "document.querySelector('.t-stores .ot').getBoundingClientRect()"
    down = f"({outer}.scrollTop >= {outer}.scrollHeight - {outer}.clientHeight - 1 || Math.abs({strip}.top - {outer}.getBoundingClientRect().top) < 2)"
    assert page.js(f"{outer}.scrollHeight > {outer}.clientHeight + 4") and not page.js(down)      # 목록과 내용이 위아래로 놓임
    for go, words in (("[...document.querySelectorAll('.t-stores .tr')].find((one) => one.innerText.includes('sessions')).click()", "sessions"),
                      ("location.hash = '#/stores/manual/and-keystore-key'", "수동 확인"),
                      ("location.hash = '#/stores?path=shared_prefs/auth.xml&key=user_pw'", "auth.xml")):
        page.js(f"{outer}.scrollTop = 0; {go}; true")
        page.until(f"document.querySelector('.t-stores .ot .on')?.innerText.includes({json.dumps(words)}) && {down}", f"{words} 내용으로 내려감")
    page.until(f"{OPEN} && {down}", "가리킨 칸의 내용은 표를 읽은 뒤에 열림")
    assert page.problems == []


def test_the_same_place_opens_again_from_the_list(live, page):
    opened(page)
    page.js("(() => { const box = document.querySelector('.t-stores .side .find input'); box.value = 'WalPass'; box.dispatchEvent(new Event('input', { bubbles: true })); return true; })()")
    hit, panel = "document.querySelector('.t-stores .dbm.two tbody a.link')", f"{OPEN} && {CELL} === 'WalPass#2024'"
    page.until(hit, "찾은 값")
    page.js(f"{hit}.click(); true")
    page.until(panel, "찾은 칸으로 이동")
    where = page.js("location.hash")
    page.js("document.querySelector('.t-stores .ot [data-key=find]').click(); true")
    page.until(f"{hit}?.offsetParent && !({OPEN})", "찾은 값으로 돌아감")
    page.js(f"{hit}.click(); true")
    page.until(panel, "같은 주소라도 다시 열림")
    assert page.js("location.hash") == where and page.problems == []


def test_unseen_characters_are_told_without_unfolding_and_empty_values_are_named(live, page):
    tell(page, db={"databases/odd.db": "CREATE TABLE odd(name TEXT, blank TEXT);INSERT INTO odd VALUES('adm' || char(8203) || 'in','');"})
    opened(page)
    visit(page, address(page, "databases/odd.db", "odd"))
    page.until("document.querySelector('.t-stores .ot .on').innerText.includes('odd.db') && " + f"({ROWS}).length === 1", "표")
    page.js(f"document.querySelector('{GRID} tr[data-i=\"0\"] td[data-c=\"0\"]').click(); true")
    page.until(shows(".t-stores .insp", "adm[U+200B]in"), "보이지 않는 글자를 바로 알림")
    page.js(f"document.querySelector('{GRID}').focus(); true")
    page.key("ArrowRight")
    page.until(shows(".t-stores .insp h2", "blank"), "빈 칸")
    assert "빈 값" in page.js("getComputedStyle(document.querySelector('.t-stores .insp .big'), '::before').content") and page.problems == []


def test_stores_without_files_are_folded_into_one_line(live, page):
    opened(page)
    fold = ".t-stores .tr[data-key='e:none']"
    empty = page.js("window.xraygun.store.stores.stores.filter((one) => !one.files.length && !one.manual && !one.reason).map((one) => one.id)")
    rows = "[...document.querySelectorAll('.t-stores .tr')].map((one) => one.dataset.key)"
    assert empty and text(page, fold) == f"파일 없는 저장소 {len(empty)}곳" and page.js(f"document.querySelector(\"{fold}\").getAttribute('aria-expanded')") == "false"
    assert not {f"s:{one}" for one in empty} & set(page.js(rows))
    page.js(f"document.querySelector(\"{fold}\").click(); true")
    page.until(f"{json.dumps([f's:{one}' for one in empty])}.every((key) => ({rows}).includes(key))", "펼친 목록")
    page.js(f"document.querySelector(\".t-stores .tr[data-key='s:{empty[0]}']\").click(); true")
    page.until(shows(".t-stores .page", "저장된 파일 없음"), "파일 없는 저장소의 설명")
    page.js(f"document.querySelector(\"{fold}\").click(); true")
    visit(page, f"#/stores/{empty[-1]}")
    page.until(f"document.querySelector(\".t-stores .tr[data-key='s:{empty[-1]}']\")?.classList.contains('on')", "주소로 열면 펼쳐서 보임")
    assert page.problems == []


def test_live_changes_are_marked_and_do_not_disturb_the_reader(live, page):
    tell(page, db={"databases/app.db": USERS + BASE})
    opened(page)
    visit(page, "#/stores?path=databases/app.db&key=users.password")
    page.until(f"{CELL} === 'P@ssw0rd!'", "근거의 칸")
    page.key("l", "KeyL")
    page.until("document.querySelector('.t-stores .sw').getAttribute('aria-checked') === 'true'", "실시간 켜짐")
    page.js("(() => { const box = document.querySelector('.t-stores .side .find input'); box.focus(); return true; })()")
    tell(page, db={"databases/app.db": USERS + NEXT}, drop=["files/debug_report.txt"])
    page.until(f"({ROWS}).length === 3", "바뀐 표", 15)
    rows = page.js(ROWS)
    assert [row[0] for row in rows] == ["mod", "del", "new"] and "N3wPass!9" in rows[0][1] and rows[1][1].startswith("삭제 3 old_user") and "new_user" in rows[2][1]
    page.until(shows(".t-stores .insp", "바뀌기 전 값") + " && " + shows(".t-stores .insp", "N3wPass!9"), "고른 칸의 새 값")
    assert page.js(CELL) == "N3wPass!9" and page.js("document.activeElement === document.querySelector('.t-stores .side .find input')")
    assert "추가 1, 변경 1, 삭제 1" in text(page, FOOT)
    visit(page, "#/stores/changes")
    page.until(shows(".t-stores .dbm.two .g.lines", "파일 삭제됨"), "지워진 파일")
    lines = page.js("[...document.querySelectorAll('.t-stores .dbm.two .g.lines tbody tr[data-i]')].map((tr) => [...tr.cells].map((td) => td.innerText.trim()))")
    assert ["변경", "SQLite, Room", "app.db › users", "id 1, password", "N3wPass!9", "P@ssw0rd!"] in lines
    assert any(line[:4] == ["삭제", "내부 파일", "debug_report.txt", "파일 삭제됨"] for line in lines)
    page.js("[...document.querySelectorAll('.t-stores .tb button')].find((one) => one.innerText === '표시 지우기').click(); true")
    page.until(f"!({shows('.t-stores .dbm.two .g.lines', 'id 1, password')})", "표시 지우기")
    page.js("document.querySelector('.t-stores .sw').click(); true")
    page.until("document.querySelector('.t-stores .sw').getAttribute('aria-checked') === 'false'", "실시간 꺼짐")
    assert not page.js("Boolean(document.querySelector('.t-stores .stop'))")         # 직접 끈 것은 알리지 않음
    page.js("location.reload(); true")
    page.until(shows(".t-stores .hint", "추가나 변경 2"), "새로 연 화면의 변경")          # 그 전의 표를 보지 못해 추가인지 변경인지 모름
    assert page.problems == []


def test_lost_device_is_said_and_live_stays_on(live, page):
    opened(page)
    page.key("l", "KeyL")
    page.until("document.querySelector('.t-stores .sw').getAttribute('aria-checked') === 'true'", "실시간 켜짐")
    tell(page, online=False)
    page.until(shows(".t-stores .live", "기기 연결이 끊겨 확인 멈춤"), "연결 끊김", 20)
    assert page.js(f"({ROWS}).length") == 2                                          # 읽어 둔 내용은 그대로
    tell(page, online=True)
    page.until(f"!({shows('.t-stores .live', '기기 연결이 끊겨')})", "다시 연결", 20)
    assert page.js("document.querySelector('.t-stores .sw').getAttribute('aria-checked')") == "true" and page.problems == []


def test_links_from_findings_land_on_the_cell_or_say_why_not(live, page):
    tell(page, db={"databases/app.db": USERS + BASE})
    opened(page)
    table = page.js("window.xraygun.store.stores.stores.find((s) => s.id === 'db').files[0].tables[0].id")
    page.js("document.querySelector('.t-stores .tr[data-key=\"s:prefs\"]').click(); true")
    page.until("location.hash.startsWith('#/stores/prefs/')", "다른 표")
    visit(page, f"#/stores?path=databases/app.db&table={table}&row=2&col=2&key=password")
    page.until(f"{CELL} === 'OldPass#1' && " + shows(".t-stores .insp h2", "password"), "행과 열")      # 칸을 가리킨 주소로 오면 내용도 열림
    visit(page, "#/stores?path=/data/data/com.example.demoapp/shared_prefs/auth.xml&key=user_pw")
    page.until(f"{CELL} === 'P@ssw0rd!' && " + shows(".t-stores .insp h2", "user_pw"), "이름으로 찾은 칸")
    visit(page, "#/stores?path=databases/app.db&key=users.gone")
    page.until(shows(f"{SHEET} .st-note", "‘users.gone’ 값이 지금 이 파일에 없음"), "없는 값")
    visit(page, "#/stores?path=databases/other.db&key=pin")
    page.until(shows(".t-stores .page", "가리킨 곳이 지금 저장소에 없음") + " && " + shows(".t-stores .page", "databases/other.db"), "없는 파일")
    tell(page, db={"databases/other.db": "CREATE TABLE t(pin TEXT); INSERT INTO t VALUES('482913');"})
    page.js("document.querySelector('.t-stores .page [data-key=retry]').click(); true")
    page.until(f"{CELL} === '482913'", "다시 읽고 찾기", 20)
    visit(page, "#/stores/nope")
    page.until(shows(".t-stores .page", "가리킨 곳이 지금 저장소에 없음"), "없는 저장소")
    assert page.problems == []


def test_large_and_hostile_tables(live, page):
    name = "<img src=x onerror=window.pwned=1>"
    many = "".join(f"INSERT INTO events VALUES({i},'u{i}@example.com');" for i in range(1, 5001))
    tell(page, db={"databases/big.db": f'CREATE TABLE events(id INTEGER PRIMARY KEY, who TEXT);{many}CREATE TABLE "{name}"("{name}" TEXT);INSERT INTO "{name}" VALUES(\'{name}<script>window.pwned=2</script>\');'},
         put={"files/long.txt": "가" * 330_000, f"files/{name}.json": json.dumps({name: name})})
    opened(page)
    visit(page, address(page, "databases/big.db", "events"))
    page.until(shows(FOOT, "5,000행"), "행이 많은 표")
    assert page.js(f"document.querySelectorAll('{GRID} tbody tr').length") < 80      # 보이는 줄만 만듦
    page.js(f"document.querySelector('{SHEET} .pager [data-key=next]').click(); true")
    page.until(f"({ROWS})[0][1].startsWith('1001 ')", "다음 쪽")
    page.js(f"(async () => {{ const press = () => document.querySelector('{GRID} [data-key=sort0]').click(); press(); await new Promise((go) => setTimeout(go, 300)); press(); return true; }})()")
    page.until(shows(f"{SHEET} .pager", "1,001") + f" && ({ROWS})[0][1].startsWith('4000 ')", "표 전체를 정렬한 두 번째 쪽")
    page.js(f"(() => {{ const box = document.querySelector('{SHEET} .tb .find input'); box.focus(); box.value = 'u499'; box.dispatchEvent(new Event('input', {{ bubbles: true }})); return true; }})()")
    page.until(shows(FOOT, "5,000행 중 11행"), "표에서 찾기")
    page.key("Enter")
    assert page.js(f"document.activeElement === document.querySelector('{GRID}')")
    for file_name in ("files/long.txt", f"files/{name}.json"):
        visit(page, f"#/stores?path={urllib.request.quote(file_name)}")
        page.until(f"({ROWS}).length && document.querySelector('{FOOT} .path').title.endsWith({json.dumps(file_name)})", file_name)
        assert not page.js(OPEN)                                                     # 파일만 가리킨 주소는 표만 엶
        inspect(page, "1행 전체")
    assert page.js("Math.max(...[...document.querySelectorAll('.t-stores td, .t-stores .big')].map((one) => one.innerText.length))") < 3000
    assert page.js("window.pwned === undefined") and page.problems == []


def test_search_keyboard_export_and_window_sizes(live, page):
    opened(page)
    page.key("f", "KeyF")
    assert page.js("document.activeElement === document.querySelector('.t-stores .side .find input')")
    page.call("Input.insertText", text="card_number")
    page.until(shows(".t-stores .dbm.two .g.lines", "열 이름이 맞음"), "열 이름 찾기")
    page.js("(() => { const box = document.activeElement; box.value = 'WalPass'; box.dispatchEvent(new Event('input', { bubbles: true })); return true; })()")
    page.until(shows(".t-stores .dbm.two .tb", "찾은 값 1개"), "값 찾기")
    page.key("ArrowDown")
    page.key("Enter")
    page.until(f"{CELL} === 'WalPass#2024'", "찾은 칸으로 이동")
    page.key("ArrowRight")
    page.until(shows(".t-stores .insp h2", "card_number"), "칸 이동")
    page.js("(() => { const box = document.querySelector('.t-stores .side .find input'); box.value = ''; box.dispatchEvent(new Event('input', { bubbles: true })); return true; })()")
    page.js("""(() => { window.saved = []; const make = URL.createObjectURL; URL.createObjectURL = (blob) => { blob.text().then((text) => window.saved.push(text)); return make.call(URL, blob); };
      HTMLAnchorElement.prototype.click = function () { window.saved.push(this.download); }; [...document.querySelectorAll('.t-stores .tb button')].find((one) => one.innerText === 'CSV로 저장').click(); return true; })()""")
    page.until("window.saved.length === 2", "CSV")
    saved = sorted(page.js("window.saved"), key=len)
    assert saved[0].endswith(".csv") and "app" in saved[0]
    table = list(csv.reader(io.StringIO(saved[1].lstrip("\ufeff"))))
    assert table[0] == ["id", "username", "password", "card_number"] and ["1", "demo_user", "P@ssw0rd!", "1234-5678-9012-3456"] in table
    page.js("document.querySelector('.t-stores .tr[data-key=\"s:prefs\"]').focus(); true")
    page.key("ArrowRight")
    page.until("document.querySelector('.t-stores .tr[data-key=\"s:prefs\"]').getAttribute('aria-expanded') === 'true'", "화살표로 펼치기")
    page.key("Enter")
    for width, height in ((1366, 768), (1180, 800), (1000, 700), (800, 500)):
        page.call("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1, mobile=False)
        for address in ("#/stores/db", "#/stores/manual/and-sqlcipher", "#/stores/changes"):
            visit(page, address)
            page.until(f"{SAFE} && document.querySelector('.t-stores .stage').offsetHeight > 300", f"{width}x{height} {address}")
    assert page.problems == []


CUT = f"[...document.querySelectorAll('{GRID} td[data-c]')].some((cell) => cell.scrollWidth > cell.clientWidth + 1)"


def table(name: str, *rows: tuple[str, str]) -> str:
    return f"CREATE TABLE {name}(name TEXT, password TEXT);" + "".join(f"INSERT INTO {name} VALUES('{a}','{b}');" for a, b in rows)


def address(page, path: str, name: str = "") -> str:
    with urllib.request.urlopen(f"http://127.0.0.1:{page.port}/api/stores", timeout=10) as reply:
        return next(f"#/stores/{store['id']}/{one['id']}" for store in json.load(reply)["stores"] for file in store["files"] if file["path"] == path for one in file["tables"] if one["name"] == name)


def test_longer_live_values_and_deleted_tables(live, page):
    people = [("kim", "pw-one-111"), ("a\nb", "pw-two-222"), *((f"u{i}", f"pw-{i:04d}") for i in range(60))]
    big = "CREATE TABLE big(id INTEGER PRIMARY KEY, t TEXT);WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<1500) INSERT INTO big SELECT x,'v'||x FROM c;"
    tell(page, db={"databases/live.db": table("users", *people) + table("empty") + big})
    opened(page)
    users, empty, many = (address(page, "databases/live.db", name) for name in ("users", "empty", "big"))
    visit(page, empty)
    page.until(shows(".t-stores .stage", "저장된 행 없음"), "빈 표")
    page.js("document.querySelector('.t-stores [data-key=watch]').click(); true")
    page.until("window.xraygun.store.storesStatus.watch === true", "실시간")
    long = "a-much-longer-password-value-than-every-value-before-1234567890"
    people[0], people[1] = ("kim", long), ("a\nb", "pw-two-NEW")
    tell(page, db={"databases/live.db": table("users", *people) + table("empty", ("first", long)) + big})
    page.until(f"({ROWS}).length === 1 && !({CUT})", "비어 있던 표의 열 폭", 15)
    visit(page, users)
    page.until(f"({ROWS}).length > 10 && !({CUT}) && document.querySelector('{GRID}').innerText.includes({json.dumps(long)})", "길어진 값이 잘리지 않음")
    # 줄바꿈이 든 이름의 행이 바뀌어도 오른쪽 칸의 스크롤 유지
    page.js(f"[...document.querySelectorAll('{GRID} tr[data-i]')][1].querySelector('[data-c=\"1\"]').click(); true")
    page.until(shows(".t-stores .insp", "2행 전체"), "고른 칸")
    page.call("Emulation.setDeviceMetricsOverride", width=1366, height=500, deviceScaleFactor=1, mobile=False)
    page.js("document.querySelector('.t-stores .insp').scrollTop = 40; true")
    people[1] = ("a\nb", "pw-two-AGAIN")
    tell(page, db={"databases/live.db": table("users", *people) + table("empty", ("first", long)) + big})
    page.until(f"{CELL} === 'pw-two-AGAIN' && document.querySelector('.t-stores .insp .big').innerText === 'pw-two-AGAIN'", "바뀐 값", 15)
    assert page.js("document.querySelector('.t-stores .insp').scrollTop") == 40
    page.call("Emulation.setDeviceMetricsOverride", width=1600, height=1000, deviceScaleFactor=1, mobile=False)
    # 고른 행이 지워져도 그 자리에 남고, 보던 곳이 처음으로 돌아가지 않음
    page.js(f"document.querySelector('{GRID}').scrollTop = 600; true")
    page.until(f"[...document.querySelectorAll('{GRID} tr[data-i]')].some((row) => row.innerText.includes('u30'))", "아래쪽 행")
    page.js(f"[...document.querySelectorAll('{GRID} tr[data-i]')].find((row) => row.innerText.includes('u30')).querySelector('[data-c=\"1\"]').click(); true")
    del people[32], people[5]
    tell(page, db={"databases/live.db": table("users", *people) + table("empty", ("first", long)) + big})
    page.until(shows(FOOT, "삭제 2"), "지워진 행", 15)
    assert page.js(f"[{CELL}, document.querySelector('{GRID}').scrollTop > 300, document.querySelector('{GRID} td[aria-selected=true]').parentNode.className]") == ["pw-0030", True, "del on"]
    # 지워진 행을 함께 보이지 않는 1,000행 넘는 표: 고른 행이 없어지면 같은 자리의 행을 고름
    visit(page, many)
    page.until(f"{shows(FOOT, '1,500행')} && ({ROWS}).some(([, row]) => row.endsWith('v1'))", "행이 많은 표")
    page.js(f"document.querySelector('{GRID}').scrollTop = 218 * document.querySelector('{GRID} tr[data-i]').offsetHeight; true")
    page.until(f"[...document.querySelectorAll('{GRID} tr[data-i=\"220\"]')].length", "가운데 행")
    page.js(f"document.querySelector('{GRID} tr[data-i=\"220\"] [data-c=\"1\"]').click(); true")
    assert page.js(CELL) == "v221"
    big += "DELETE FROM big WHERE id=221;"
    tell(page, db={"databases/live.db": table("users", *people) + table("empty", ("first", long)) + big})
    page.until(shows(FOOT, "1,499행"), "지운 뒤", 15)
    page.until(f"{CELL} === 'v222'", "같은 자리의 행")     # 아래 줄의 행 수는 표 내용보다 먼저 바뀜
    assert page.js(f"document.querySelector('{GRID}').scrollTop > 3000")
    # 파일이 지워지면 이런 표도 지워진 것으로 보임
    tell(page, drop=["databases/live.db"])
    page.until(shows(".t-stores .stage", "마지막으로 읽은 1,499행 중 1,000행 표시"), "지워진 큰 표", 15)
    assert "삭제 1,499" in text(page, FOOT) and page.js(f"({ROWS}).every(([kind]) => kind === 'del')")
    page.js("document.querySelector('.t-stores .ot [aria-selected=true] ~ button, .t-stores .ot .x').click(); true")
    assert page.problems == []


def test_a_picked_row_that_is_deleted_stays_picked_when_the_table_arrives_before_the_comparison(live, page):
    """지운 뒤의 표를 먼저 받고 비교가 늦게 끝나도, 고른 행은 지워진 행으로 그 자리에 남는다."""
    rows = [(f"name{i}", f"value-{i}") for i in range(8)]
    tell(page, db={"databases/late.db": table("late", *rows)})
    opened(page)
    page.js("document.querySelector('.t-stores [data-key=watch]').click(); true")
    page.until("window.xraygun.store.storesStatus.watch === true", "실시간")
    where = address(page, "databases/late.db", "late")
    visit(page, where)
    page.until(f"({ROWS}).length === 8", "표")
    page.js(f"[...document.querySelectorAll('{GRID} tr[data-i]')][4].querySelector('[data-c=\"1\"]').click(); true")
    assert page.js(CELL) == "value-4"
    # 감시를 켤 때 시작한 비교(행 8개)가 끝난 뒤에 지우고, 지운 뒤의 응답(행 7개)만 붙잡음
    page.until("""(() => { const n = performance.getEntriesByType('resource').filter((one) => one.name.includes('/api/stores/table')).length;
      if (n !== window.seen) { window.seen = n; window.still = performance.now(); } return performance.now() - window.still > 1000; })()""", "먼저 시작한 비교가 끝남", 15)
    page.js(f"""(() => {{ const real = window.fetch; window.asked = 0; window.go = null; window.fetch = async (url, how) => {{
      const reply = await real(url, how);
      if (String(url).includes('/api/stores/table') && String(url).includes('{where.rsplit("/", 1)[1]}') && (await reply.clone().json()).rows.length === 7 && (window.asked += 1) === 1) await new Promise((done) => {{ window.go = done; }});
      return reply; }}; return true; }})()""")
    del rows[4]
    tell(page, db={"databases/late.db": table("late", *rows)})
    page.until("Boolean(window.go)", "늦은 비교", 15)
    ask = urllib.request.Request(f"http://127.0.0.1:{page.port}/api/values", json.dumps({"value": "zz-other-value-1"}).encode(), {"content-type": "application/json"})
    urllib.request.urlopen(ask, timeout=30).close()                  # 값 목록이 바뀌면 보던 표를 다시 받음
    page.until(f"window.asked > 1 && ({ROWS}).length === 7 && {CELL} === 'value-5'", "비교보다 먼저 온 표", 15)
    page.js("window.go(); true")
    page.until(f"({ROWS}).length === 8 && {CELL} === 'value-4'", "지워진 행으로 돌아옴", 15)
    assert page.js(f"document.querySelector('{GRID} td[aria-selected=true]').parentNode.className") == "del on" and page.problems == []


def test_a_live_change_before_the_first_rows_does_not_lose_the_linked_cell(live, page):
    rows = [(f"name{i}", f"value-{i}") for i in range(6)]
    tell(page, db={"databases/link.db": table("link", *rows)})
    opened(page)
    page.js("document.querySelector('.t-stores [data-key=watch]').click(); true")
    page.until("window.xraygun.store.storesStatus.watch === true", "실시간")
    key = address(page, "databases/link.db", "link").rsplit("/", 1)[1]
    # 이 표의 첫 요청에는 답하지 않고, 그 사이 실시간 변경이 오게 함
    page.js(f"""(() => {{ const real = window.fetch; window.asked = 0; window.fetch = (url, how = {{}}) => (String(url).includes('/api/stores/table') && String(url).includes('{key}') && (window.asked += 1) === 1
      ? new Promise((done, fail) => how.signal.addEventListener('abort', () => fail(new DOMException('', 'AbortError')))) : real(url, how)); return true; }})()""")
    visit(page, f"#/stores?path=databases/link.db&table={key}&row=4&col=1")
    page.until("window.asked === 1", "첫 요청")
    tell(page, db={"databases/link.db": table("link", *rows, ("new", "value-new"))})
    page.until(f"window.asked > 1 && ({ROWS}).some(([, words]) => words.includes('value-new'))", "실시간 변경", 15)
    page.until(f"{OPEN} && {CELL} === 'value-3'", "주소가 가리킨 칸", 5)
    assert page.problems == []


def test_rows_of_another_table_never_stay_under_the_new_name(live, page):
    tell(page, db={"databases/a.db": table("first", ("kim", "pw-of-the-first")) + "CREATE TABLE second(name TEXT, mode TEXT);INSERT INTO second VALUES('theme','dark');"})
    opened(page)
    one, two = address(page, "databases/a.db", "first"), address(page, "databases/a.db", "second")
    stage = ".t-stores .cells-h"
    page.js("""(() => { const real = window.fetch; window.go = null; window.mode = '';
      window.fetch = async (path, options) => { if (window.mode && String(path).includes('/api/stores/table')) { if (window.mode === 'slow') await new Promise((done) => { window.go = done; }); else return { ok: false, status: 500, text: async () => JSON.stringify({ detail: window.mode }) }; } return real(path, options); };
      return true; })()""")
    visit(page, one)
    page.until(shows(stage, "pw-of-the-first"), "첫 표")
    inspect(page, "pw-of-the-first", "첫 표의 칸")
    # 답이 늦을 때: 앞 표의 행과 값을 지우고 읽는 중 표시
    page.js("window.mode = 'slow'; true")
    visit(page, two)
    page.until(shows(stage, "읽는 중"), "늦은 답")
    assert "pw-of-the-first" not in text(page, ".t-stores .stage") and page.js(ROWS) == []
    page.js("window.mode = ''; window.go(); true")
    page.until(shows(stage, "dark"), "도착한 표")
    inspect(page, "theme", "도착한 표의 칸")
    # 읽지 못했을 때: 이유와 다시 읽기
    visit(page, one)
    page.until(shows(stage, "pw-of-the-first"), "첫 표로 돌아옴")
    inspect(page, "pw-of-the-first", "첫 표의 칸")
    page.js("window.mode = '시험용 오류'; true")
    visit(page, two)
    page.until(shows(stage, "표를 읽지 못함 시험용 오류"), "오류")
    page.js(f"document.querySelector('{GRID}').focus(); true")
    page.key("ArrowUp")
    page.key("ArrowDown")
    page.key("Enter")
    assert page.js(f"document.querySelectorAll('{GRID} th').length") == 0 and "pw-of-the-first" not in text(page, ".t-stores .insp")
    assert "pw-of-the-first" not in text(page, ".t-stores .stage") and page.js(ROWS) == []
    page.js(f"window.mode = ''; document.querySelector('{stage} .err button').click(); true")
    page.until(shows(stage, "dark"), "다시 읽음")
    inspect(page, "theme", "다시 읽은 표의 칸")
    assert page.problems == []


def test_search_reaches_past_a_crowded_table_and_partly_read_values_are_told(live, page):
    tell(page, db={"databases/a.db": table("crowd", *((f"zebra-{i}", "x") for i in range(300))), "databases/z.db": table("last", ("only", "zebra-here"))}, put={"shared_prefs/huge.xml": f"<map><string name=\"token\">{'Q7' * 40_000}</string></map>"})
    opened(page)
    with urllib.request.urlopen(f"http://127.0.0.1:{page.port}/api/stores/search?q=zebra", timeout=30) as reply:
        found = json.load(reply)
    assert found["cut"] and {hit["file"] for hit in found["hits"]} == {"a.db"}                  # 서버는 앞의 200곳만 보냄
    page.js("(() => { const box = document.querySelector('.t-stores .side .find input'); box.focus(); box.value = 'zebra'; box.dispatchEvent(new Event('input', { bubbles: true })); return true; })()")
    page.until(shows(".t-stores .dbm.two .g.lines", "zebra-here"), "뒤쪽 파일의 값")
    assert "찾은 값 301개" in text(page, ".t-stores .dbm.two .tb") and "일치 200 이상" in text(page, ".t-stores .side")
    page.js("(() => { const box = document.querySelector('.t-stores .side .find input'); box.value = ''; box.dispatchEvent(new Event('input', { bubbles: true })); return true; })()")
    visit(page, "#/stores?path=shared_prefs/huge.xml&key=token")
    page.until(shows(".t-stores .insp", "앞 65,536자만 읽은 값"), "앞부분만 읽은 값")
    page.js("document.querySelector('.t-stores .insp [data-key=\"tucked facts\"]').click(); true")
    page.until(shows(".t-stores .insp", "65,536자 이상"), "길이")
    panel = text(page, ".t-stores .insp")
    assert "65,536자 이상" in panel and "앞부분 복사" in panel and "전체 보기" not in panel
    assert page.problems == []


def test_manual_page_saves_the_result_and_note(live, page):
    opened(page)
    visit(page, "#/stores/manual/and-sqlcipher")
    page.until(shows(".t-stores .page .way h1", "SQLCipher"), "수동 확인 방법")
    body = text(page, ".t-stores .page .way")
    assert all(words in body for words in ("[수동]", "경로", "/data/data/com.example.demoapp/databases/", "탐색 방법", "판정 기준", "복사", "필요한 도구", "설치"))
    page.js("document.querySelector('.t-stores .judge button').click(); true")
    page.until("document.querySelector('.t-stores .judge button').getAttribute('aria-pressed') === 'true'", "취약으로 저장")
    assert page.js("document.querySelector('.t-stores .note').hidden")                # 메모 칸은 적을 때만 엶
    page.js("document.querySelector('.t-stores .done [data-key=note]').click(); true")
    assert page.js("document.activeElement === document.querySelector('.t-stores .note')")
    page.call("Input.insertText", text="키가 코드에 고정됨")
    page.until(shows(".t-stores .told", "저장함"), "메모 저장", 10)
    assert "취약" in text(page, ".t-stores .tr[data-key='n:and-sqlcipher']")
    visit(page, "#/stores/manual")
    page.until(shows(".t-stores .page", "키가 코드에 고정됨"), "목록의 메모")
    with urllib.request.urlopen(f"http://127.0.0.1:{page.port}/api/manual", timeout=10) as reply:
        saved = next(one for one in json.load(reply)["entries"] if one["id"] == "and-sqlcipher")
    assert (saved["result"], saved["note"]) == ("fail", "키가 코드에 고정됨")
    visit(page, "#/stores/manual/and-sqlcipher")
    page.until("document.querySelector('.t-stores .note')?.value === '키가 코드에 고정됨' && !document.querySelector('.t-stores .note').hidden", "적어 둔 메모는 펼쳐서 보임")
    visit(page, "#/stores/manual/nope")
    page.until(shows(".t-stores .page", "없는 확인 방법"), "없는 주소")
    assert page.problems == []


if __name__ == "__main__" and sys.argv[1:2] == ["serve"]:
    sys.path.insert(0, str(ROOT))
    live_server(int(sys.argv[2]), sys.argv[3])
