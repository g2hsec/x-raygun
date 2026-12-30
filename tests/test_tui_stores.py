"""터미널 화면의 저장소 탭과 덤프 탭 (xraygun/tui/views/stores.py, dump.py, xraygun/tui/datagrid.py).

실제 저장소 실행기와 덤프 실행기를 가짜 기기(시뮬레이션 adb, 메모리 구간 목록)에 붙이고 키를 눌러 화면의 글자로 확인한다. 값은 모두 지어낸 것이다.
"""
from __future__ import annotations

import base64
import csv
import io
import json
import re
import shlex
import sqlite3
import sys
import threading
from contextlib import asynccontextmanager, closing
from pathlib import Path
from types import SimpleNamespace
from typing import Any, AsyncIterator

import pytest
from rich.cells import cell_len

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tests")):  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    if _p not in sys.path:
        sys.path.insert(0, _p)

from test_dump_service import Blocking, real_runner  # noqa: E402
from test_stores_service import HOME, PKG, Phone, prefs  # noqa: E402
from tests.fakes.dump_fakes import PAGE, FakeApp, TarAdb, make_dex  # noqa: E402
from tui_tools import DUMP, HOOKS, SIZE, SIZES, STORES, VULNS, ScriptedClient, box, crafted_snapshot, flat, footer, make_engine, open_app, screen, sheet_text, wait_until  # noqa: E402

from xraygun import cli  # noqa: E402
from xraygun.client import InProcessClient, ServerError  # noqa: E402
from xraygun.dump import DumpError  # noqa: E402
from xraygun.dump.runner import DumpOptions  # noqa: E402
from xraygun.dump.service import DEMO_REASON, DumpService  # noqa: E402
from xraygun.models import Target  # noqa: E402
from xraygun.stores.service import StoreService  # noqa: E402
from xraygun.tui.datagrid import PAGE as ROWS  # noqa: E402
from xraygun.tui.datagrid import DataGrid  # noqa: E402
from xraygun.tui.overlays import Confirm, Picker, Viewer  # noqa: E402
from xraygun.tui.views import dump as dump_view  # noqa: E402
from xraygun.tui.views import stores as stores_view  # noqa: E402

AUTH = "shared_prefs/auth.xml"
TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRlbW8ifQ.sig"
HEAP = 0x7A0000000000
MARKER = "010-1234-5678"


def database(tmp_path: Path, rows: int) -> bytes:
    """행이 많은 표. 100번째마다 비밀번호가 있다."""
    path = tmp_path / "big.db"
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, title TEXT, password TEXT)")
        conn.executemany("INSERT INTO items VALUES (?, ?, ?)", [(n, f"title {n}", f"Secret#{n}x" if n % 100 == 0 else None) for n in range(1, rows + 1)])
        conn.commit()
    return path.read_bytes()


@asynccontextmanager
async def stores_app(tmp_path: Path, files: dict[str, bytes] | None = None, size: tuple[int, int] = SIZE, platform: str = "android", store: str = "prefs",
                     ) -> AsyncIterator[tuple[Any, Any, Any, Phone]]:
    """저장소 탭을 연 화면 (앱, 탭, 키, 기기). 저장소는 이미 읽은 상태이고 나무에서 store 를 고름. 빈 글이면 첫 화면인 모든 값 그대로."""
    engine, phone = make_engine(platform=platform, evidence_dir=str(tmp_path / "evidence")), Phone()
    for path, body in (files or {}).items():
        phone.put(path, body)
    if platform == "android":
        engine.stores = StoreService(SimpleNamespace(target=Target(platform=platform, package=PKG, evidence_dir=str(tmp_path / "evidence"))), interval=0.1)
        engine.stores.bind(engine._bridge, phone)
    await engine.start()
    try:
        engine.stores.refresh()
        await engine.stores.wait()
        async with open_app(InProcessClient(engine), size) as (app, pilot):
            page = app.shell.page
            await settled(app)
            if store:
                app.shell.go(STORES)
                page.show(store)
                page.sync()
                await settled(app)
            yield app, page, pilot, phone
    finally:
        await engine.stop()


def quiet(app: Any) -> bool:
    """저장소 탭이 물어본 것을 모두 받음."""
    page = app.shell.pages[STORES]
    screen(app)
    if page.man:
        return bool(page.guides)
    if app.state.overview is None or not page.key:
        return False
    spot = page.spot()
    return not page.view.need() and not page.view.asked and (page.view.total >= 0 or not page.view.id) and (page.q == "" or page.hits is not None) and (spot is None or bool(page.info) and page.info[0] == spot)


async def settled(app: Any) -> str:
    await wait_until(lambda: quiet(app), 10)
    return screen(app)


async def press(app: Any, pilot: Any, *keys: str) -> str:
    await pilot.press(*keys)
    return await settled(app)


def tree(app: Any) -> list[str]:
    """나무에 보이는 이름."""
    return [n.name for n in app.shell.pages[STORES].nodes()]


def badge(app: Any, name: str) -> str:
    n = next(n for n in app.shell.pages[STORES].nodes() if n.name == name)
    return "".join(part[0] for part in n.badge)


def here(app: Any) -> tuple[str, str]:
    """고른 표와 칸의 값."""
    page = app.shell.pages[STORES]
    r, x = page.view.cell()
    return page.place_name(), x["v"]


def inspector(app: Any, w: int = 110) -> str:
    page = app.shell.pages[STORES]
    r, x = page.view.cell()
    return sheet_text(page.cell_sheet(w, page.view.name(r, page.view.col), x))


# ================================================================ 표: 쪽, 따라가기 (화면 없이)
class Server:
    """행 n 개인 표를 쪽으로 나눠 주는 서버."""

    def __init__(self, rows: int) -> None:
        self.rows = [{"n": n, "fresh": False, "cells": [{"v": str(n), "x": False, "t": "", "cut": False}, {"v": f"title {n}", "x": n % 100 == 0, "t": "", "cut": False}]} for n in range(1, rows + 1)]
        self.asked: list[int] = []

    def feed(self, g: DataGrid) -> None:
        for page in g.need():
            q = g.query(page)
            self.asked.append(page)
            g.asked.add(page)
            rows = [r for r in self.rows if not q["exposed"] or r["cells"][1]["x"]]
            g.put(g.turn, page, {"cols": [{"name": "id", "type": "INTEGER"}, {"name": "title", "type": "TEXT"}], "total": len(rows), "note": "", "rows": rows[q["offset"]:q["offset"] + q["limit"]]})


def grid(size: int = 5000, body: int = 20, **at: Any) -> tuple[DataGrid, Server]:
    g, server = DataGrid(), Server(size)
    g.open("t", **at)
    g.body = body
    server.feed(g)
    return g, server


def test_only_the_rows_near_the_window_are_asked_for():
    g, server = grid()
    assert g.total == 5000 and server.asked == [0] and g.row == 99                     # 처음에는 노출된 첫 값
    g.move("home")
    assert g.need() == []
    g.move("end")
    assert g.row == 4999 and g.at(4999) is None and g.need() == [24]
    server.feed(g)
    assert g.at(4999)["cells"][0]["v"] == "5000" and server.asked == [0, 24]
    for _ in range(12):
        g.move("pageup")
    server.feed(g)
    assert g.row == 4999 - 12 * 19 and g.at(g.row) is not None and server.asked == [0, 24, 23]


def test_the_selected_row_is_kept_when_rows_are_added_or_reordered():
    g, server = grid(300, at=(150, 1), rows=300)
    assert g.cell()[1]["v"] == "title 150"
    server.rows = [{**r, "n": n} for n, r in enumerate([{"n": 0, "fresh": True, "cells": [{"v": "new", "x": False, "t": "", "cut": False}] * 2}, *server.rows], 1)]
    g.renew()
    assert g.at(g.row) is not None                                                     # 새로 받는 동안에도 이전 행을 보임
    server.feed(g)
    assert g.cell()[1]["v"] == "title 150" and g.row == 150
    server.rows = [r for r in server.rows if r["cells"][1]["v"] != "title 150"]
    g.renew()
    server.feed(g)
    assert g.cell() is not None                                                        # 없어진 행 대신 가까운 행


def test_answers_for_another_turn_and_failures_do_not_replace_the_rows():
    g, server = grid(300)
    old = g.turn
    g.reset()
    g.put(old, 0, {"cols": [], "total": 0, "rows": []})
    assert g.total == 300 and g.need() == [0]
    g.asked.add(0)
    g.fail(g.turn, 0, "서버 응답 없음")
    assert g.error == "서버 응답 없음" and g.need() == []                                # 다시 묻지 않고 사유를 보임
    g.renew()
    assert g.need() == [0]


def test_a_late_answer_for_a_table_that_was_left_is_dropped():
    """Esc 로 돌아오면 떠날 때의 표가 되살아난다. 그사이 연 다른 표의 답이 늦게 와도 차례 번호가 겹치지 않아 섞이지 않는다."""
    g, other = DataGrid(), DataGrid()
    g.open("t")
    other.open("other")
    g.put(other.turn, 0, {"cols": [{"name": "다른 표", "type": ""}], "total": 1, "note": "", "rows": []})
    assert not g.cols and g.need() == [0]


def test_newest_first_tables_place_a_row_number_from_the_end():
    g = DataGrid()
    g.open("log", newest=True, rows=1000, at=(990, 0))
    assert g.row == 10 and g.need() == [0]


# ================================================================ 저장소: 나무와 표
async def test_the_tree_shows_stores_counts_and_places_to_check_by_hand(tmp_path):
    async with stores_app(tmp_path) as (app, page, pilot, phone):
        names, text = tree(app), screen(app)
        assert names[:4] == ["모든 값", "앱 내부", "SharedPreferences", "auth.xml"] and {"외부 저장소", "시스템, 외부 SDK", "구조상 볼 수 없는 곳", "아직 자동으로 못 보는 곳"} <= set(names)
        stores = app.state.overview["stores"]                                           # 저장된 행 수가 먼저, 표시된 값의 수가 다음
        assert badge(app, "SharedPreferences").split() == ["4", "2"] and badge(app, "auth.xml").split() == ["3", "2"] and badge(app, "캐시") == "파일 없음" and badge(app, "내부 파일").split() == ["1"]
        assert badge(app, "모든 값").split() == [str(sum(s["rows"] for s in stores)), str(sum(s["exposed"] for s in stores))] and re.search("행 +표시", box(app, STORES))
        assert badge(app, "구조상 볼 수 없는 곳").startswith("[수동] ") and "루팅 안 된 기기" in names
        assert "기기에서 읽음, run-as" in text and "표시된 값 0개" not in text
        assert app.state.overview["exposed"] == sum(s["exposed"] for s in app.state.overview["stores"])
        assert here(app) == ("auth.xml", TOKEN)                                         # 노출된 첫 값에서 시작
        assert "[0]─auth.xml - settings.xml" in text and "[1]─저장소" in text and "3행   표시된 값 2개" in text and "shared_prefs/auth.xml" in text


# ================================================================ 저장소: 모든 값
async def test_the_first_screen_lists_every_stored_value_in_one_table(tmp_path):
    """저장소, 위치, 이름, 값의 한 표. DB 는 행 하나가 한 줄이고, 표시되지 않은 값도 모두 나온다."""
    async with stores_app(tmp_path, {"files/plain.json": b'{"nick": "blue", "memo": "hello"}'}, store="") as (app, page, pilot, phone):
        text = await settled(app)
        assert app.shell.at == STORES and page.all and page.focus == 1 and "[0]─모든 값" in text and re.search("저장소 +위치 +이름 +값", text)
        rows = [r for _, r in page.list.loaded()]
        assert len(rows) == page.list.total == sum(s["rows"] for s in app.state.overview["stores"]) and here(app) == ("auth.xml", TOKEN)
        order = [r["store"] for r in rows]
        assert order == sorted(order, key=[s["id"] for s in app.state.overview["stores"]].index) and order[-1] == "log"           # 나무의 차례, 로그는 맨 뒤
        line = next(row for row in text.splitlines() if "users 1행" in row)
        assert "SQLite, Room" in line and "app.db › users" in line and "password P@ssw0rd!" in line                                 # DB 의 행은 한 줄, 노출된 값이 보이게
        assert any("plain.json" in row and "nick" in row and "blue" in row for row in text.splitlines())
        page.list.choose(next(k for k, r in enumerate(rows) if r["name"] == "nick"), 0)
        await settled(app)
        assert here(app) == ("plain.json", "blue") and "자동 표시 없음, 직접 확인" in inspector(app)
        await press(app, pilot, "home", *["down"] * next(k for k, r in enumerate(rows) if r["name"] == "users 1행"))
        assert here(app)[1] == "P@ssw0rd!" and page.path == "databases/app.db"
        await press(app, pilot, "right")                                                # 같은 행의 다른 열
        assert here(app)[1] == "1234-5678-9012-3456" and "카드번호" in inspector(app)
        await press(app, pilot, "enter")                                                # 그 표의 그 칸으로
        assert not page.all and here(app) == ("app.db › users", "1234-5678-9012-3456") and "[0]─app.db  users" in screen(app)
        await press(app, pilot, "escape")
        assert page.all and here(app) == ("app.db › users", "1234-5678-9012-3456")
        await press(app, pilot, "1")
        assert page.focus == 0 and page.node().name == "모든 값"
        await press(app, pilot, "down", "enter", "enter")                               # 펼친 뒤 표로 들어감
        assert not page.all and page.focus == 1 and here(app)[0] == "auth.xml"
        page.focus = 0
        await press(app, pilot, "home")                                                 # 나무의 첫 줄로 돌아옴
        assert page.all


async def test_the_value_list_is_narrowed_by_typing_and_by_marks(tmp_path):
    async with stores_app(tmp_path, store="") as (app, page, pilot, phone):
        every = page.list.total
        text = await press(app, pilot, "x")
        lit = [r for _, r in page.list.loaded()]
        assert 0 < len(lit) < every and all(any(c["x"] for c in r["cells"]) for r in lit) and "표시된 값만" in text and f"{every}행 중 {len(lit)}행" in text
        assert "모두 보기: x" in footer(app)
        await press(app, pilot, "x")
        assert page.list.total == every
        await pilot.press("slash", *"P@ssw0rd")
        await wait_until(lambda: page.list.words == "P@ssw0rd" and quiet(app) and page.list.total < every)
        found = [r for _, r in page.list.loaded()]
        assert len(found) >= 2 and all(any("P@ssw0rd" in c["v"] for c in r["cells"]) for r in found) and page.all and "맞는 행만" in screen(app)
        await pilot.press("enter")
        text = await press(app, pilot, "escape")
        assert page.q == "" and page.all and page.list.total == every and "맞는 행만" not in text
        await pilot.press("slash", *"없는글자열zz")
        await wait_until(lambda: page.list.words == "없는글자열zz" and page.list.total == 0)
        assert "맞는 값 없음" in screen(app) and page.picked() is None


@pytest.mark.parametrize("size", SIZES)
async def test_every_line_of_the_value_list_fits_its_pane(tmp_path, size):
    """어느 폭에서도 줄이 칸을 넘지 않고, 노출된 값은 앞의 열에 밀려 화면 밖으로 나가지 않는다."""
    async with stores_app(tmp_path, {"databases/wide.db": database(tmp_path, 300)}, size=size, store="") as (app, page, pilot, phone):
        for key in ("home", "down", "end", "pageup", "home"):
            page.focus = 1
            await press(app, pilot, key)
            rows = [app.shell.render_line(y).text for y in range(size[1])]
            assert {cell_len(r) for r in rows} == {size[0]}, (size, key)
        assert any("P@ssw" in row for row in screen(app).splitlines() if "users 1행" in row), size


# ================================================================ 저장소: 민감 표시
async def marked(app: Any, pilot: Any, *words: str) -> str:
    """M 을 누르고 목록에서 words 의 줄을 차례로 고름. 처음 목록의 글을 돌려준다."""
    await pilot.press("M")
    await wait_until(lambda: isinstance(app.shell.over, Picker), 10)
    first = screen(app)
    for word in words:
        app.shell.line.value = word
        await pilot.pause()
        await pilot.press("enter")
    return first


async def test_a_value_is_marked_everywhere_and_the_mark_is_removed_with_the_same_key(tmp_path):
    """표시하지 않은 값을 M 으로 표시하면 같은 값이 있는 다른 저장소에도 표시되고, 다시 M 을 누르면 해제한다."""
    files = {"files/plain.json": b'{"nick": "blue-otter-71", "memo": "hello"}', "files/copy.json": b'{"alias": "blue-otter-71"}'}
    async with stores_app(tmp_path, files, store="") as (app, page, pilot, phone):
        app.shell.jump({"tab": "stores", "path": "files/plain.json", "key": "nick"})
        await wait_until(lambda: quiet(app) and here(app)[1] == "blue-otter-71")
        assert "자동 표시 없음" in inspector(app) and "민감 표시: M" in footer(app)
        before = app.state.overview["exposed"]
        text = await marked(app, pilot, "이 값")
        assert "이 이름" in text and "같은 값이 있는 모든 자리를 취약으로 판정, 지금 다른 1곳" in text and "내용과 관계없이 취약으로 판정, plain.json의 nick" in text
        assert app.shell.over.title == "값의 종류" and "종류 없이 표시" in screen(app) and "직접 입력" in screen(app)
        app.shell.line.value = "직접"
        await pilot.pause()
        await pilot.press("enter", *"member", "enter")
        await wait_until(lambda: "민감 표시함: blue-otter-71, 같은 값이 있는 다른 1곳에도 적용" in screen(app))
        assert "표시 해제: M" in footer(app)
        await wait_until(lambda: quiet(app) and page.table.cell()[1]["m"] and app.state.overview["exposed"] == before + 2, 10)
        await wait_until(lambda: "점검자가 표시한 값" in inspector(app))
        text = inspector(app)
        assert "민감 표시  점검자가 표시한 값, 같은 값이 저장된 모든 자리에 적용" in text and "member" in text and "암호화 없이 저장됨" in text
        app.shell.jump({"tab": "stores", "path": "files/copy.json", "key": "alias"})      # 다른 자리에서도 표시와 해제
        await wait_until(lambda: quiet(app) and here(app)[1] == "blue-otter-71" and page.table.cell()[1]["m"])
        await pilot.press("M")
        await wait_until(lambda: isinstance(app.shell.over, Confirm), 10)
        assert "민감 표시를 해제할까" in screen(app) and "다른 1곳의 표시도 함께 해제" in flat_box(app)
        await pilot.press("enter")
        await wait_until(lambda: "표시 해제함: blue-otter-71" in screen(app))
        await wait_until(lambda: quiet(app) and not page.table.cell()[1]["m"] and app.state.overview["exposed"] == before, 10)


def flat_box(app: Any) -> str:
    """떠 있는 창의 글. 폭에 맞춰 접힌 줄을 잇는다."""
    return re.sub(r"[ │]+", " ", screen(app).replace("\n", " "))


async def test_a_name_is_marked_when_the_value_is_too_short_and_only_in_that_file(tmp_path):
    """짧거나 흔한 값은 다른 곳에 우연히 같을 수 있어 이름으로만 표시한다. 이름의 표시는 값이 바뀌어도 남는다."""
    files = {"files/plain.json": b'{"level": "12", "memo": "hello"}', "files/other.json": b'{"level": "12"}'}
    async with stores_app(tmp_path, files, store="") as (app, page, pilot, phone):
        await wait_until(lambda: quiet(app))
        k = next(k for k, r in page.list.loaded() if r["file"] == "plain.json" and r["name"] == "level")
        page.list.choose(k, 0)
        await settled(app)
        text = await marked(app, pilot)
        lines = text.splitlines()
        name, value = (next(n for n, row in enumerate(lines) if re.match(f"│ {word} ", row)) for word in ("이 이름", "이 값"))
        assert name < value and "값으로는 표시할 수 없음" in lines[value]
        app.shell.line.value = "이 값"
        await pilot.pause()
        await pilot.press("enter")
        assert "값으로는 표시할 수 없음" in footer(app) and app.shell.over is None
        app.shell.hush()
        await marked(app, pilot, "이 이름", "종류 없이")
        await wait_until(lambda: "민감 표시함: level, 이 이름의 값은 하나" in screen(app))
        await wait_until(lambda: quiet(app) and page.list.at(k)["cells"][0]["m"] and page.list.at(k)["name"] == "level", 10)
        assert [r["file"] for _, r in page.list.loaded() if r["name"] == "level" and r["cells"][0]["m"]] == ["plain.json"]
        await wait_until(lambda: quiet(app) and "점검자가 표시한 이름" in inspector(app))
        phone.put("files/plain.json", b'{"level": "99", "memo": "hello"}', 1_799_000_500)
        await pilot.press("r")
        await wait_until(lambda: quiet(app) and any(r["name"] == "level" and r["cells"][0]["v"] == "99" and r["cells"][0]["m"] for _, r in page.list.loaded()), 15)


async def test_a_table_that_changed_is_not_marked_at_the_old_row(tmp_path):
    """표를 본 뒤 행이 바뀌었으면 다른 값을 표시하지 않고 까닭을 적는다."""
    async with stores_app(tmp_path, {"files/plain.json": b'{"nick": "blue-otter-71"}'}, store="") as (app, page, pilot, phone):
        app.shell.jump({"tab": "stores", "path": "files/plain.json", "key": "nick"})
        await wait_until(lambda: quiet(app) and here(app)[1] == "blue-otter-71")
        sent: list[tuple] = []
        client = app.shell.client

        async def mark(*a: Any) -> Any:
            sent.append(a)
            raise ServerError("그 사이 표가 바뀜 → 표를 다시 연 뒤 표시")
        client.mark = mark
        await marked(app, pilot, "이 값", "종류 없이")
        await wait_until(lambda: "민감 표시 실패: 그 사이 표가 바뀜" in screen(app))
        assert sent[0][3:5] == ("value", "") and sent[0][5] == page.table.revs[0] is not None
        assert app.shell.at == STORES and (page.table.renew() is None and page.table.need() == [0])


async def test_marking_is_offered_only_for_a_value(tmp_path):
    async with stores_app(tmp_path) as (app, page, pilot, phone):
        names = [c.name for c in page.commands()]
        assert "민감 표시, 해제" in names and "모든 값" in names
        app.shell.jump({"tab": "manual"})
        await settled(app)
        await pilot.press("M")
        assert app.shell.over is None and "민감 표시, 해제" not in [c.name for c in page.commands()]


async def test_moving_in_the_tree_opens_the_table_on_the_right(tmp_path):
    async with stores_app(tmp_path) as (app, page, pilot, phone):
        text = await press(app, pilot, "down")
        assert here(app)[0] == "settings.xml" and "자동 표시 없음" in text and "표시된 값 0개" not in text
        page.key = "db"
        page.choose(page.node())
        text = await press(app, pilot, "right", "right", "right", "right")               # 저장소, 파일, 표 순서로 펼치고 들어감
        assert "users" in tree(app) and here(app)[0] == "app.db › users" and page.focus == 0
        assert "[0]─app.db  users - sessions - settings" in text and "integer" in text and "card_number" in text
        await press(app, pilot, "enter")
        assert page.focus == 1 and here(app) == ("app.db › users", "P@ssw0rd!")
        await press(app, pilot, "right", "down")
        assert here(app)[1] == "4111-1111-1111-1111"
        await press(app, pilot, "right_square_bracket")
        assert here(app)[0] == "app.db › sessions" and page.node().name == "sessions"
        await press(app, pilot, "left_square_bracket", "escape", "left")
        assert page.focus == 0 and page.node().name == "app.db"
        await press(app, pilot, "left", "left", "left")
        assert page.node().name == "SQLite, Room" and "app.db" not in tree(app)


async def test_five_thousand_rows_are_paged_sorted_and_filtered(tmp_path):
    async with stores_app(tmp_path, {"databases/big.db": database(tmp_path, 5000)}) as (app, page, pilot, phone):
        app.shell.jump({"tab": "stores", "path": "databases/big.db"})
        text = await settled(app)
        assert here(app) == ("big.db › items", "Secret#100x") and "5,000행   표시된 값 50개" in text
        text = await press(app, pilot, "end")
        assert page.table.cell()[0]["n"] == 5000 and "title 5000" in text and len(page.table.pages) <= 4        # 필요한 쪽만 받음
        text = await press(app, pilot, "x")
        assert here(app)[1] == "Secret#100x" and "표시된 값만" in text and "5,000행 중 50행" in text and "title 101 " not in text
        text = await press(app, pilot, "s")
        assert "▲" in text and here(app)[1] == "Secret#1000x"                            # 글자 순서
        text = await press(app, pilot, "s")
        assert "▼" in text and here(app)[1] == "Secret#900x"
        await press(app, pilot, "s")
        text = await press(app, pilot, "x")
        assert "▼" not in text and "▲" not in text and "5,000행 " in text and not re.search(r"\d행 중", text)


async def test_the_cell_pane_tells_what_the_value_is_and_where_else_it_is(tmp_path):
    async with stores_app(tmp_path) as (app, page, pilot, phone):
        app.shell.jump({"tab": "stores", "path": "databases/app.db", "key": "users.password"})
        await settled(app)
        await wait_until(lambda: here(app)[1] == "P@ssw0rd!" and quiet(app))
        text = inspector(app)
        assert "값  P@ssw0rd!" in text and "암호화 없이 저장됨  비밀번호" in text and "읽을 수 있는 값" in text
        assert "같은 값이 있는 곳" in text and "auth.xml, user_pw" in text and "길이  9자" in text and "형식  TEXT" in text and "databases/app.db" in text
        assert "점검 항목  STORAGE-01" in text and "행 전체  id" in text and "1234-5678-9012-3456" in text
        page.focus = 2
        screen(app)
        page.doc.at = next(n for n, (link, *_) in enumerate(page.doc.links) if link.label == "저장된 값 열기")
        await press(app, pilot, "enter")
        assert here(app)[1] == "P@ssw0rd!" and here(app)[0] == "auth.xml"
        await press(app, pilot, "escape")                                                # 떠난 자리로
        assert here(app) == ("app.db › users", "P@ssw0rd!") and page.focus == 2
        await press(app, pilot, "up")
        page.focus = 1
        text = await press(app, pilot, "up", "left", "left")
        assert "자동 표시 없음, 직접 확인" in inspector(app)


async def test_jwt_and_long_values_are_shown_in_full(tmp_path):
    memo = "가나다 " * 1500 + "끝"
    async with stores_app(tmp_path, {"files/long.json": json.dumps({"memo": memo}, ensure_ascii=False).encode()}) as (app, page, pilot, phone):
        text = inspector(app)
        assert 'JWT 머리글  {"alg": "HS256", "typ": "JWT"}' in text and '"name": "Demo"' in text
        app.shell.jump({"tab": "stores", "path": "files/long.json", "key": "memo"})
        await wait_until(lambda: quiet(app) and page.table.cell() and page.table.cell()[1]["cut"])
        assert f"길이  {len(memo):,}자" in inspector(app) and flat(memo) in flat(inspector(app))
        assert page.picked() == (memo, "값")                                             # 표에서는 잘린 값도 전체를 복사


async def test_whole_row_structure_and_csv(tmp_path):
    async with stores_app(tmp_path) as (app, page, pilot, phone):
        app.shell.jump({"tab": "stores", "path": "databases/app.db", "key": "users.password"})
        await wait_until(lambda: quiet(app) and here(app)[1] == "P@ssw0rd!")
        page.focus = 1
        await pilot.press("o")
        await wait_until(lambda: isinstance(app.shell.over, Viewer))
        assert "app.db › users 1행" in screen(app) and app.shell.over.copy.splitlines()[-1] == "card_number: 1234-5678-9012-3456"
        await pilot.press("escape", "t")
        await wait_until(lambda: isinstance(app.shell.over, Viewer))
        text = sheet_text(app.shell.over.content(120))
        assert "databases/app.db" in text and re.search(r"password +text +비밀번호 2개", text) and re.search(r"card_number +text +카드번호 2개", text) and "sessions, 2행, 표시된 값 2개" in text
        await pilot.press("escape", "c")
        assert app.shell.asking and app.shell.line.value == "db_app.db_users.csv"
        target = tmp_path / "out" / "users.csv"
        app.shell.line.value = str(target)
        await pilot.press("enter")
        await wait_until(target.exists)
        rows = list(csv.reader(io.StringIO(target.read_bytes().decode("utf-8-sig"))))
        assert rows[0] == ["id", "username", "password", "card_number"] and rows[1][2] == "P@ssw0rd!" and len(rows) == 3
        await wait_until(lambda: "CSV 저장" in footer(app))
        target.write_text("이전 내용", encoding="utf-8")
        await pilot.press("c")
        app.shell.line.value = str(target)
        await pilot.press("enter")
        assert isinstance(app.shell.over, Confirm) and "덮어쓸까" in screen(app)            # 있는 파일은 물어본 뒤에
        await pilot.press("escape")
        assert target.read_text(encoding="utf-8") == "이전 내용"


async def test_find_walks_through_every_store_and_escape_restores_the_tree(tmp_path):
    async with stores_app(tmp_path) as (app, page, pilot, phone):
        await pilot.press("slash", *"P@ssw0rd")
        text = await settled(app)
        await wait_until(lambda: page.hits is not None and page.hits["q"] == "P@ssw0rd" and quiet(app))
        spots = [h for h in page.hits["hits"] if h["ref"].get("row")]
        assert len(spots) >= 2 and "auth.xml" in tree(app) and "users" in tree(app) and "settings.xml" not in tree(app) and badge(app, "users") == "일치 1"
        await press(app, pilot, "enter")
        assert here(app)[1] == "P@ssw0rd!"
        seen = {here(app)[0]}
        for _ in range(len(spots) - 1):
            await press(app, pilot, "n")
            assert "P@ssw0rd" in here(app)[1]
            seen.add(here(app)[0])
        assert {"auth.xml", "app.db › users"} <= seen and f"맞는 칸 {len(spots)}개 중" in footer(app)
        text = await press(app, pilot, "f")
        assert "맞는 행만" in text and all("P@ssw0rd" in "".join(c["v"] for c in r["cells"]) for _, r in page.table.loaded())
        place = here(app)
        await press(app, pilot, "escape")
        assert page.q == "" and "settings.xml" in tree(app) and here(app)[0] == place[0] and not page.table.words
        await pilot.press("slash", *"없는글자열zz")
        await wait_until(lambda: page.hits is not None and page.hits["q"] == page.q)
        assert "맞는 칸 없음" in screen(app) and page.picked() is None


async def test_find_also_counts_the_other_tabs_and_opens_them(tmp_path):
    async with stores_app(tmp_path) as (app, page, pilot, phone):
        app.state.add_hook_events([{"seq": 1, "ts": 1_700_000_000_000.0, "script": "crypto", "kind": "evidence", "api": "Cipher.init", "args": ["only-in-hooks"], "items": []}])
        await pilot.press("slash", *"only-in-hooks", "enter")
        await wait_until(lambda: page.hits is not None and page.hits["q"] == page.q)
        there = next(p for p in app.shell.pages if p.title == "후킹")
        if there.find:
            assert "다른 탭에서도 찾음" in screen(app) and badge(app, "후킹") == "일치 1"
            page.key = "o:hooks"
            await pilot.press("enter")
            assert app.shell.at == HOOKS and app.shell.page.q == "only-in-hooks"
            await pilot.press("escape", "escape")
            assert app.shell.at == STORES
        else:
            assert "다른 탭에서도 찾음" not in screen(app)                                # 이동해서 찾을 수 없으면 적지 않음


# ================================================================ 저장소: 읽기와 변경 확인
async def test_the_first_visit_reads_and_reading_can_be_stopped(tmp_path):
    engine, phone = make_engine(evidence_dir=str(tmp_path)), Phone()
    engine.stores = StoreService(SimpleNamespace(target=Target(platform="android", package=PKG, evidence_dir=str(tmp_path))))
    engine.stores.bind(engine._bridge, phone)
    phone.gate = threading.Event()
    await engine.start()
    try:
        async with open_app(InProcessClient(engine)) as (app, pilot):
            await wait_until(lambda: "읽는 중" in screen(app) and "읽기 중단: r" in footer(app))
            assert "파일 없음" not in screen(app) and "자동 표시 없음" not in screen(app)     # 아직 읽지 않은 저장소를 비었다고 적지 않음
            await pilot.press("1", "r")
            await wait_until(lambda: "중단 요청" in footer(app))
            phone.gate.set()
            await wait_until(lambda: engine.stores.status()["state"] != "reading" and "다시 읽기: r" in footer(app))
            await pilot.press("r")
            await wait_until(lambda: engine.stores.status()["state"] == "ready")
            await settled(app)
            assert here(app) == ("auth.xml", TOKEN) and app.shell.page.list.row == 0      # 읽는 동안 먼저 온 저장소가 아니라 목록의 맨 위
    finally:
        phone.gate.set()
        await engine.stop()


async def test_watching_marks_new_and_changed_rows_and_keeps_the_selected_row(tmp_path):
    async with stores_app(tmp_path) as (app, page, pilot, phone):
        page.focus = 1
        text = await press(app, pilot, "down")
        assert here(app)[1] == "P@ssw0rd!" and "변경 확인 끔" in text and "새로 생기거나" not in text
        await pilot.press("w")
        await wait_until(lambda: "변경 확인 켬" in box(app, STORES))
        phone.put(AUTH, prefs(a_new="first", auth_token=TOKEN, user_pw="P@ssw0rd!", user_id="demo_user2"), 1_799_000_500)
        await wait_until(lambda: quiet(app) and "새로 생기거나 바뀐 2행" in screen(app), 10)
        assert here(app)[1] == "P@ssw0rd!" and page.table.cell()[0]["n"] == 3             # 앞에 행이 생겨도 같은 행
        assert re.search(r"\+ +1 │ a_new", screen(app)) and next(n for n in page.nodes() if n.name == "auth.xml").fresh == 2
        await pilot.press("w")
        await wait_until(lambda: "변경 확인 끔" in box(app, STORES))


async def test_a_lost_device_keeps_the_values_and_says_why(tmp_path):
    async with stores_app(tmp_path) as (app, page, pilot, phone):
        phone.online = False
        await pilot.press("r")
        await wait_until(lambda: "연결된기기없음" in flat(screen(app)))
        await settled(app)
        assert here(app) == ("auth.xml", TOKEN) and "연결된기기없음" in flat(box(app, STORES)) and ("r", "다시 읽기") in page.keys()


async def test_a_table_that_disappears_does_not_leave_a_dead_page(tmp_path):
    async with stores_app(tmp_path, {"files/gone.json": b'{"password": "Gone#1234"}'}) as (app, page, pilot, phone):
        app.shell.jump({"tab": "stores", "path": "files/gone.json"})
        await settled(app)
        assert here(app)[0] == "gone.json"
        phone.drop("files/gone.json")
        await pilot.press("r")
        await wait_until(lambda: "gone.json" not in tree(app) and quiet(app))
        assert "gone.json" not in screen(app) and page.file()


async def test_locked_files_lead_to_the_manual_guide(tmp_path):
    sealed = bytes((n * 73 + 11) % 256 for n in range(8192))
    async with stores_app(tmp_path, {"databases/secure.db": sealed}) as (app, page, pilot, phone):
        app.shell.jump({"tab": "stores", "path": "databases/secure.db"})
        text = await settled(app)
        guide = page.file()["manual"] or page.store()["manual"]
        assert guide and "[수동]" in text and "여는 방법 보기" in text
        assert badge(app, page.file()["name"]) == "[수동]" or page.table.id
        page.focus = 1
        await pilot.press("u")
        assert page.man == guide and "[0]─[수동] " in screen(app).splitlines()[0]
        await pilot.press("escape")
        assert page.man == "" and page.path == "databases/secure.db"


async def test_a_server_without_stores_and_a_failed_list_are_explained(monkeypatch):
    async with open_app(ScriptedClient(crafted_snapshot())) as (app, pilot):
        app.shell.go(STORES)
        assert "저장소를 읽을 수 없는 서버" in screen(app) and app.shell.page.keys() == [] and app.shell.page.commands() == []
        for key in ("r", "w", "x", "enter", "down", "c", "tab"):
            await pilot.press(key)
        app.shell.go(DUMP)
        assert "덤프할 수 없는 서버" in screen(app) and app.shell.page.keys() == []
        for key in ("d", "o", "enter", "y"):
            await pilot.press(key)
    snap = {**crafted_snapshot(), "stores": {"state": "ready", "rev": 1, "watch": False, "exposed": 0, "read_at": None, "error": None, "progress": None}}
    client = ScriptedClient(snap)
    async with open_app(client) as (app, pilot):
        monkeypatch.setattr(app.shell.client, "stores", refuse)
        app.shell.load_stores()
        app.shell.go(STORES)
        await wait_until(lambda: "저장소 목록을 가져오지 못함" in screen(app) and "서버 응답 없음" in screen(app))


async def refuse(*_: Any, **__: Any) -> Any:
    raise ServerError("서버 응답 없음")


# ================================================================ 저장소: 다른 탭에서 넘어옴
@pytest.mark.parametrize(("ref", "place", "value"), [
    ({"path": AUTH, "key": "user_pw"}, "auth.xml", "P@ssw0rd!"), ({"path": f"{HOME}/{AUTH}", "key": "auth_token"}, "auth.xml", TOKEN), ({"path": "databases/app.db", "key": "users.card_number"}, "app.db › users", "1234-5678-9012-3456"),
    ({"path": "databases/app.db", "key": "sessions.auth_token"}, "app.db › sessions", TOKEN), ({"store": "db"}, "app.db › users", "P@ssw0rd!")])
async def test_evidence_opens_the_cell_it_was_found_in(tmp_path, ref, place, value):
    async with stores_app(tmp_path) as (app, page, pilot, phone):
        app.shell.go(VULNS)
        app.shell.jump({"tab": "stores", **ref})
        await wait_until(lambda: quiet(app) and here(app) == (place, value))
        assert page.focus == 1 and page.node().name in (place.split(" › ")[-1], "auth.xml")
        await pilot.press("escape")
        assert app.shell.at == VULNS


async def test_a_column_of_a_file_with_one_table_opens_at_that_column(tmp_path):
    """표가 하나인 파일의 근거는 열 이름만 적는다. 그 이름을 행에서만 찾아 다른 열을 고르던 것."""
    people = "name,phone,잔액\n김데모,010-1234-5678,1250000\n이데모,010-9876-5432,8000\n".encode()
    async with stores_app(tmp_path, {"files/people.csv": people}) as (app, page, pilot, phone):
        app.shell.jump({"tab": "stores", "path": "files/people.csv", "key": "잔액"})
        await wait_until(lambda: quiet(app) and here(app) == ("people.csv", "1250000"))
        app.shell.jump({"tab": "stores", "path": "files/people.csv", "key": "phone"})
        await wait_until(lambda: quiet(app) and here(app) == ("people.csv", "010-1234-5678"))


async def test_unknown_places_are_said_and_change_nothing(tmp_path):
    async with stores_app(tmp_path) as (app, page, pilot, phone):
        app.shell.jump({"tab": "stores", "path": "files/none.xml"})
        assert "files/none.xml: 저장소 목록에 없는 파일" in footer(app) and here(app) == ("auth.xml", TOKEN)
        app.shell.jump({"tab": "manual", "id": "no-such"})
        assert "없는 안내" in footer(app)


# ================================================================ [수동] 안내
async def test_a_manual_page_has_the_path_the_reason_and_commands_to_copy(tmp_path):
    async with stores_app(tmp_path) as (app, page, pilot, phone):
        await wait_until(lambda: page.guides)
        await pilot.press("m")
        await settled(app)
        first = app.state.overview["manual"][0]
        assert page.man == first["id"] and page.focus == 0
        for entry in app.state.overview["manual"]:
            app.shell.jump({"tab": "manual", "id": entry["id"]})
            m = page.guides[entry["id"]]
            text = flat(sheet_text(page.guide_sheet(110, m, 60)))
            assert all(flat(p) in text for p in m["paths"]) and flat(m["why"]) in text and flat(m["bad"]) in text and flat(m["good"]) in text
            assert [t for s in m["steps"] for t in (s["text"], *s["cmd"].splitlines()) if flat(t) not in text] == [] and all(t in text for t in m["tools"])
            assert ("볼수없는이유" if m["group"] == "blocked" else "자동으로못보는이유") in text and "탐색방법" in text and "판정기준" in text
            assert f"[0]─[수동] {m['name'][:20]}" in screen(app).splitlines()[0] and flat(m["name"]) in flat(screen(app))
            for name in m["tools"]:
                assert ("설치됨" if page.tools[name]["found"] else "설치필요") in text
        app.shell.jump({"tab": "manual", "id": "and-keystore-key"})
        copied: list[str] = []
        app.copy_to_clipboard = copied.append
        screen(app)
        page.steps.at = next(n for n, (link, *_) in enumerate(page.steps.links) if link.label == "명령 복사")
        await pilot.press("enter", "y")
        steps = [s["cmd"] for s in page.guides["and-keystore-key"]["steps"] if s["cmd"]]
        assert copied == [steps[0], "\n".join(steps)]
        app.shell.jump({"tab": "manual", "id": "and-memory"})
        screen(app)
        page.steps.at = next(n for n, (link, *_) in enumerate(page.steps.links) if link.label == "덤프 열기")
        await pilot.press("enter")
        assert app.shell.at == DUMP and app.shell.page.kind == "memory"


async def test_manual_results_and_notes_are_kept_by_the_server(tmp_path):
    async with stores_app(tmp_path) as (app, page, pilot, phone):
        await wait_until(lambda: page.guides)
        app.shell.jump({"tab": "manual", "id": "and-media"})
        entry = lambda: next(m for m in app.state.overview["manual"] if m["id"] == "and-media")
        await pilot.press("v")
        await wait_until(lambda: entry()["result"] == "fail" and page.guides["and-media"]["result"] == "fail")
        text = screen(app)
        assert "확인 결과" in text and badge(app, page.node().name) == "취약" and "3번 확인 결과 취약 저장함" in footer(app)
        await pilot.press("e")
        app.shell.line.value = "첫 줄 ⏎ 둘째 줄"
        await pilot.press("enter")
        await wait_until(lambda: entry()["note"] == "첫 줄\n둘째 줄" and entry()["result"] == "fail")      # 줄바꿈과 이전 결과를 지키고 저장
        await pilot.press("e")
        assert app.shell.line.value == "첫 줄 ⏎ 둘째 줄"
        await pilot.press("escape", "v")                                                 # 같은 결과를 다시 누르면 지움
        await wait_until(lambda: entry()["result"] is None and entry()["note"] == "첫 줄\n둘째 줄")
        await wait_until(lambda: badge(app, page.node().name) == "비고")
        await pilot.press("shift+tab")
        assert page.focus == 0
        await pilot.press("g")                                                           # 나무에서는 판정하지 않음
        assert entry()["result"] is None


# ================================================================ 저장소: 화면 규칙
async def test_values_from_the_app_cannot_draw_on_the_terminal(tmp_path):
    bad = "a\x1b[31mred\x07[bold]x[/bold]\r\nb\u202eevil"
    async with stores_app(tmp_path, {"files/bad.json": json.dumps({"password": bad, "\x1b]0;title\x07": "k"}).encode(), "files/n\x1b[2J.txt": b"password=Ab#12345\n"}) as (app, page, pilot, phone):
        app.shell.jump({"tab": "stores", "path": "files/bad.json"})
        await settled(app)
        for focus in (0, 1, 2):
            page.focus = focus
            text = screen(app)
            assert not re.search(r"[\x00-\x09\x0b-\x1f\x7f\x9b\u202e]", text) and {cell_len(row) for row in (app.shell.render_line(y).text for y in range(SIZE[1]))} == {SIZE[0]}
        assert "[bold]x[/bold]" in screen(app)
        await pilot.press("o")
        await wait_until(lambda: isinstance(app.shell.over, Viewer))
        assert "\x1b" not in screen(app) and bad in app.shell.over.copy                  # 복사는 원문 그대로


@pytest.mark.parametrize("size", SIZES)
@pytest.mark.parametrize("platform", ["android", "ios"])
async def test_every_view_of_the_store_tab_fits_every_window(tmp_path, size, platform):
    async with stores_app(tmp_path, size=size, platform=platform) as (app, page, pilot, phone):
        def fits(where: str) -> None:
            screen(app)
            rows = [app.shell.render_line(y).text for y in range(size[1])]
            assert {cell_len(r) for r in rows} == {size[0]}, (size, where)
            assert "노란 표시" in rows[-1] and "공유 전 확인" in rows[-1], (size, where)
        for s in app.state.overview["stores"]:
            app.shell.jump({"tab": "stores", "store": s["id"]})
            await settled(app)
            for focus in range(3):
                page.focus = focus
                fits(f"{s['id']} {focus}")
                for key in ("right", "down"):
                    page.on(key)
                fits(f"{s['id']} {focus} 옮긴 뒤")
        for m in app.state.overview["manual"]:
            app.shell.jump({"tab": "manual", "id": m["id"]})
            for focus in range(2):
                page.focus = focus
                fits(m["id"])
        app.shell.go(STORES)
        page.q = "a"
        page.typed()
        await settled(app)
        fits("찾기")


async def test_footer_and_help_name_only_keys_that_work(tmp_path):
    async with stores_app(tmp_path) as (app, page, pilot, phone):
        app.shell.jump({"tab": "stores", "path": "files/debug_report.txt"})
        await settled(app)
        assert len(page.places()) == 1 and "[ ]" not in dict(page.keys())               # 표가 하나면 바꿀 표 없음
        listed = {k.strip(",") for name, _ in page.help() for k in name.split()} | {"/", "m", "y", "↑↓", "Enter", "방향키", "좌우"}
        for ref in ({"tab": "stores", "path": AUTH}, {"tab": "manual", "id": "and-media"}):
            app.shell.jump(ref)
            await settled(app)
            for focus in range(page.panes):
                page.focus = focus
                screen(app)
                shown = {k for part, _ in page.keys() for k in part.split()}
                assert shown <= listed, (ref, focus, shown - listed)
                for key in shown & {"r", "w", "x", "s", "i", "o", "t", "c", "e", "[", "]"}:
                    assert page.on(key), key
                    app.shell.close()
        assert {c.name for c in page.commands()} >= {"저장소 다시 읽기", "변경 확인 켜기", "저장소 읽기 상태"}


# ================================================================ 덤프
REGIONS = [(HEAP, b"\0".join((b"password=P@ssw0rd!", f"Authorization: Bearer {TOKEN}".encode(), f"phone={MARKER}".encode())).ljust(PAGE, b"\0"), "rw-", "[anon:dalvik-main space]"),
           (HEAP + 0x200000, b"P@ssw0rd!\0P@ssw0rd!\0".ljust(PAGE, b"\0"), "rw-", "[anon:scudo:primary]")]
TREE = {"data/data": [(AUTH, prefs(user_pw="P@ssw0rd!")), ("files/empty", b"")], "user_de": [("cache/x", b"1")]}
DEX = make_dex(b"one", classes=3)


def fake_run(tmp_path: Path) -> Any:
    """종류에 맞는 가짜 앱으로 실제 run_dump 를 돌린다."""
    apps = {"memory": FakeApp(REGIONS), "dex": FakeApp([(HEAP, DEX.ljust(0x800, b"\0"), "r--", "")], dex=[{"address": hex(HEAP), "size": len(DEX), "path": None, "protection": "r--"}]),
            "module": FakeApp([(HEAP, b"\x7fELF" + bytes(PAGE - 4), "r-x", "")], modules=[{"name": "libapp.so", "base": hex(HEAP), "size": PAGE, "path": f"/data/app/x/{PKG}/lib/arm64/libapp.so"}])}

    def run(cfg, options, evidence_dir, say, *, adb, cancel, opened):
        runner = real_runner(apps.get(options.kind))
        return runner(cfg, options, evidence_dir, say, adb=TarAdb(tmp_path, TREE) if options.kind == "files" else None, cancel=cancel, opened=opened)
    return run


@asynccontextmanager
async def dump_app(tmp_path: Path, runner: Any = None, size: tuple[int, int] = SIZE, platform: str = "android", markers: tuple[str, ...] = (MARKER,)) -> AsyncIterator[tuple[Any, Any, Any, DumpService]]:
    """덤프 탭을 연 화면. 덤프 실행기는 실제 기기 대신 가짜 앱에 붙는다."""
    engine = make_engine(platform=platform, evidence_dir=str(tmp_path / "evidence"))
    cfg = SimpleNamespace(target=Target(platform=platform, package=PKG, evidence_dir=str(tmp_path / "evidence")), hooks=None, traffic=SimpleNamespace(pii_markers=list(markers)))
    engine.dumps = DumpService(cfg, runner=runner or fake_run(tmp_path))
    engine.dumps.bind(engine._bridge, None)
    await engine.start()
    try:
        async with open_app(InProcessClient(engine), size) as (app, pilot):
            app.shell.go(DUMP)
            await wait_until(lambda: app.shell.page.loaded)
            yield app, app.shell.page, pilot, engine.dumps
    finally:
        await engine.stop()


def results(app: Any, w: int = 110) -> str:
    return sheet_text(app.shell.pages[DUMP].sheet(w, 40, True))


async def finished(app: Any, page: Any, count: int) -> str:
    await wait_until(lambda: not page.busy and len(page.past) == count and screen(app) and page.detail(), 15)
    return results(app)


async def test_the_simulation_says_why_a_dump_cannot_start(tmp_path):
    engine = make_engine(evidence_dir=str(tmp_path))
    await engine.start()
    try:
        async with open_app(InProcessClient(engine)) as (app, pilot):
            app.shell.go(DUMP)
            text = screen(app)
            assert "덤프 시작 불가" in text and "d  덤프 시작" not in text and flat(DEMO_REASON) in flat(results(app)) and "덤프할 수 없음" in text
            assert not {"d", "o", "[ ]"} & {k for k, _ in app.shell.page.keys()}
            await pilot.press("d")
            assert DEMO_REASON[:20] in footer(app) and app.state.dumps["run"] is None
            await pilot.resize_terminal(80, 24)
            await pilot.pause()
            await pilot.press("enter")                                                   # 좁은 창의 옵션 칸에도 이유가 있음
            assert flat(DEMO_REASON)[:24] in flat(re.sub("│", "", screen(app)))
    finally:
        await engine.stop()


async def test_options_make_the_request_and_the_same_command(tmp_path, monkeypatch):
    """화면의 명령을 명령줄 도구가 읽으면 화면이 보내는 요청과 같은 옵션이 된다."""
    parser, sent = cli.build_parser(), []
    monkeypatch.setattr(dump_view, "os", SimpleNamespace(name="posix", sep="/", path=dump_view.os.path))       # shlex 로 읽을 수 있는 인용
    async with dump_app(tmp_path) as (app, page, pilot, service):
        for k in page.kinds():
            for full in (False, True):
                page.choose(k["kind"])
                for o in page.options():
                    if not full:
                        page.given.pop((page.kind, o.key), None)
                    elif not o.eg:
                        page.given[page.kind, o.key] = True
                    else:
                        page.given[page.kind, o.key] = 12 if o is dump_view.LIMIT else ["a b'c", 'x"y*'] if o.many else f"{PKG}:push"
                body = page.body()
                words = shlex.split(page.command())
                assert words[0] == "xraygun"
                args = parser.parse_args(words[1:])
                got = DumpOptions(kind=page.kind, process=getattr(args, "process", None), max_mb=args.max_mb, everything=getattr(args, "all", False), external=getattr(args, "external", False),
                                  search=list(getattr(args, "search", None) or []), patterns=list(getattr(args, "hex", None) or []), markers=getattr(args, "markers", False), save=getattr(args, "save", False),
                                  deep=getattr(args, "deep", False), names=list(getattr(args, "names", None) or []))
                assert got == DumpOptions(**body), page.kind
                sent.append(body)
        assert {key for body in sent for key in body} == {"kind", "process", "max_mb", "everything", "external", "search", "patterns", "markers", "save", "deep", "names"}


async def test_options_are_set_with_keys(tmp_path):
    async with dump_app(tmp_path) as (app, page, pilot, service):
        await pilot.press("down", "enter")
        assert page.kind == "memory" and page.focus == 1 and "$ xraygun dump memory --save" in screen(app)
        await pilot.press("enter", *"P@ssw0rd!", "enter", "down", "enter", *"token", "enter")          # 찾을 값 두 개
        assert page.body() == {"kind": "memory", "search": ["P@ssw0rd!", "token"], "save": True}
        page.opts.at = 0
        await pilot.press("enter")
        app.shell.line.value = ""
        await pilot.press("enter")
        assert page.body()["search"] == ["token"]
        rows = [o.key if o else "start" for o, _ in page.rows()]
        assert rows == ["search", "search", "patterns", "save", "markers", "everything", "process", "max_mb", "start"]
        page.opts.at = rows.index("save")
        await pilot.press("space", "down", "down", "space")
        assert "메모리를 파일로 저장할 때만" in footer(app) and page.body() == {"kind": "memory", "search": ["token"]}
        page.opts.at = rows.index("max_mb")
        await pilot.press("enter", *"0", "enter")
        assert "1 이상의 숫자" in footer(app) and "max_mb" not in page.body()
        page.given["memory", "search"] = []
        text = screen(app)
        assert "찾을 값이나 저장 선택 필요" in text and "d  덤프 시작" not in text
        await pilot.press("d")
        assert service.status()["run"] is None
    async with dump_app(tmp_path, markers=()) as (app, page, pilot, service):
        page.choose("memory")
        page.focus = 1
        page.opts.at = [o.key if o else "" for o, _ in page.rows()].index("markers")
        await pilot.press("space")
        assert "xraygun values add" in footer(app) and "markers" not in page.body()


async def test_each_kind_shows_what_it_found_and_what_to_do_next(tmp_path):
    async with dump_app(tmp_path) as (app, page, pilot, service):
        await pilot.press("d")
        text = await finished(app, page, 1)
        assert "파일 3개" in text and f"data/{AUTH}" in text and "완료" in text and "최근 결과" not in text and "덤프한 적 없음" in screen(app)
        page.choose("memory")
        page.given.update({("memory", "search"): ["P@ssw0rd!"], ("memory", "markers"): True})
        await pilot.press("d")
        text = await finished(app, page, 2)
        assert re.search(r"검색어 1 \(P@ssw0rd!, 9자\)  UTF-8 3곳", text) and re.search(r"Java 힙 +0x7a0000000009 +UTF-8 +\[anon:dalvik-main space\]", text) and f"입력 마커 1 ({MARKER})" in text
        assert re.search(r"비밀번호 +1 +password=P@ssw0rd!", text) and flat(TOKEN) in flat(text) and "메모리에 남은 노출된 값 3종" in text
        assert re.search(r"memory/java_7a0000000000-7a0000001000\.bin +4\.0 KB +3", text)
        page.choose("dex")
        await pilot.press("d")
        text = await finished(app, page, 3)
        assert re.search(r"dex/classes_7a0000000000\.dex +\d+ bytes +0x7a0000000000 +3 ", text) and "$ jadx -d dex-src" in text
        page.choose("module")
        await pilot.press("d")
        text = await finished(app, page, 4)
        assert "modules/libapp.so" in text and "메모리 이미지" in text and "$ rabin2 -I" in text
        await pilot.press("o")
        assert isinstance(app.shell.over, Picker) and len(app.shell.over.choices()) == 4
        await pilot.press("escape")
        page.choose("memory")
        page.focus = 2
        await finished(app, page, 4)
        await pilot.press("slash", *"password", "enter")
        text = results(app)
        assert "password=P@ssw0rd!" in text and "입력 마커" not in text and "[anon" not in text


async def test_copied_files_open_in_the_store_tab(tmp_path):
    async with dump_app(tmp_path) as (app, page, pilot, service):
        await wait_until(lambda: app.state.overview is not None)
        await app.shell.client.read_stores()
        await wait_until(lambda: (app.state.overview or {}).get("exposed"), 10)
        await pilot.press("d")
        text = await finished(app, page, 1)
        assert re.search(rf"data/{re.escape(AUTH)} +\d+ bytes +2", text) and "찾은 값은 저장소 점검의 결과" in text
        page.focus = 2
        await wait_until(lambda: "저장소 점검에서 찾은 값 2개" in screen(app) and "P@ssw0rd!" in screen(app))
        await pilot.press("enter")
        assert app.shell.at == STORES
        await wait_until(lambda: quiet(app) and here(app) == ("auth.xml", TOKEN))
        await pilot.press("escape")
        assert app.shell.at == DUMP and page.focus == 2


async def test_progress_cancel_and_failures_are_shown(tmp_path):
    blocking = Blocking()
    async with dump_app(tmp_path, blocking) as (app, page, pilot, service):
        await pilot.press("d")
        await wait_until(lambda: "진행 중" in results(app) and re.search("덤프 중단 +d ", screen(app)))
        assert blocking.started.wait(5)
        page.choose("memory")
        assert "덤프 진행 중" in screen(app)
        await pilot.press("d")
        assert service.running and "끝난 뒤 시작 가능" in footer(app)                       # 다른 종류에서는 중단하지 않음
        page.choose("files")
        await pilot.press("d")
        await wait_until(lambda: not page.busy)
        text = results(app)
        assert ("덤프 중단" in text or "덤프 실패" in text) and "저장한 파일 없음" in text and "덤프한 적 없음" in text and re.search("덤프 시작 +d ", screen(app))

    def broken(*_: Any, **__: Any) -> Any:
        raise DumpError("앱 데이터 접근 불가 → 루팅한 기기 필요")
    async with dump_app(tmp_path, broken) as (app, page, pilot, service):
        await pilot.press("d")
        await wait_until(lambda: "덤프 실패" in results(app))
        assert "앱 데이터 접근 불가" in results(app)
        page.choose("memory")
        page.given["memory", "patterns"] = ["zz"]
        await pilot.press("d")
        await wait_until(lambda: "시작하지 못함" in results(app))
        assert "바이트 패턴 형식 오류" in results(app)
        page.choose("module")
        assert "시작하지 못함" not in results(app)


async def test_history_keeps_the_chosen_result_and_a_new_run_shows_its_own(tmp_path):
    async with dump_app(tmp_path) as (app, page, pilot, service):
        for n in (1, 2):
            await pilot.press("d")
            await finished(app, page, n)
        newest, oldest = (d["id"] for d in page.history())
        assert page.current()["id"] == newest and "2개 중 1번째" in screen(app)
        await pilot.press("left_square_bracket")
        assert page.current()["id"] == oldest and "2개 중 2번째" in screen(app)
        await pilot.press("d")
        await finished(app, page, 3)
        assert page.current()["id"] == page.history()[0]["id"] not in (newest, oldest)     # 새로 시작한 덤프의 결과
        await pilot.press("o", *"zzz", "escape")
        app.shell.jump({"tab": "dumps", "id": oldest})
        assert page.current()["id"] == oldest and page.focus == 2


async def test_another_tab_points_at_an_address(tmp_path):
    async with dump_app(tmp_path) as (app, page, pilot, service):
        page.choose("memory")
        page.given["memory", "search"] = ["P@ssw0rd!"]
        await pilot.press("d")
        await finished(app, page, 1)
        name, address = page.past[0]["id"], hex(HEAP + 0x20000A)
        app.shell.go(VULNS)
        app.shell.jump({"tab": "dumps", "id": name, "address": address})
        await wait_until(lambda: page.doc.link() and page.doc.link().data.name == address and screen(app))
        assert page.picked() == (address, "주소")
        await pilot.press("escape")
        assert app.shell.at == VULNS
        app.shell.jump({"tab": "dumps", "id": "20200101-000000_memory"})
        assert "목록에 없는 덤프" in footer(app)
        app.shell.jump({"tab": "dumps", "kind": "dex"})
        assert page.kind == "dex" and page.focus == 1


async def test_a_folder_without_a_list_is_told_apart(tmp_path):
    (tmp_path / "evidence" / "dump" / "20261228-010203_memory").mkdir(parents=True)
    async with dump_app(tmp_path) as (app, page, pilot, service):
        page.choose("memory")
        await wait_until(lambda: screen(app) and page.detail())
        text = results(app)
        assert "목록 없음, 다른 곳에서 진행 중이거나 강제로 끝난 덤프" in text and "폴더에서 확인" in text and "목록 없음" in screen(app)


async def test_keychain_items_keep_their_values_and_marks(tmp_path):
    ref = lambda raw: {"base64": base64.b64encode(raw).decode()}
    items = [{"svce": "login", "acct": "session_token", "pdmn": "dk", "agrp": "T.x", "v_PersistentRef": ref(b"1")}, {"svce": "bio", "acct": "b", "pdmn": "akpu", "v_PersistentRef": ref(b"2")}]
    answer = [{"secClass": "kSecClassGenericPassword", "attributes": {"status": 0, "items": items}, "values": {"status": 0, "items": [{**items[0], "v_Data": ref(b"Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u")}]}}]
    ios = FakeApp(answers={"keychain": answer}, steps=[("params", {"os": {"id": "ios"}, "access": "full"})])
    async with dump_app(tmp_path, real_runner(ios), platform="ios") as (app, page, pilot, service):
        assert [k["kind"] for k in page.kinds()] == ["files", "memory", "module", "keychain"] and "Frida 필요 없음" not in screen(app)
        page.choose("keychain")
        await pilot.press("d")
        text = await finished(app, page, 1)
        assert re.search(r"session_token +login +Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u +Always", text) and "인증 필요 또는 값 없음" in text and "미수집 1건" in text
        marked = [part[0] for row in page.sheet(110, 40, True).rows for part in row[1] if part[2] == "#FFE24A" or part[2] and part[0].startswith("Zx9")]
        assert any("Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u" in t for t in marked)
        page.focus = 2
        screen(app)
        assert page.picked() == ("Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u", "값")
        await pilot.press("enter")
        assert isinstance(app.shell.over, Viewer) and "접근 그룹" in screen(app)


@pytest.mark.parametrize("size", SIZES)
async def test_every_view_of_the_dump_tab_fits_every_window(tmp_path, size):
    async with dump_app(tmp_path, size=size) as (app, page, pilot, service):
        page.given.update({("memory", "search"): ["P@ssw0rd!", "a very long value " * 6], ("memory", "markers"): True})
        for n, k in enumerate(page.kinds(), 1):
            page.choose(k["kind"])
            await pilot.press("d")
            await finished(app, page, n)
            for focus in range(3):
                page.focus = focus
                for _ in range(3):
                    screen(app)
                    rows = [app.shell.render_line(y).text for y in range(size[1])]
                    assert {cell_len(r) for r in rows} == {size[0]}, (size, k["kind"], focus)
                    assert "노란 표시" in rows[-1] and "공유 전 확인" in rows[-1]
                    page.on("pagedown")


async def test_names_from_the_app_cannot_draw_on_the_terminal(tmp_path):
    bad = "[anon:\x1b[31mred\x07\u202e[bold]x]"
    async with dump_app(tmp_path, real_runner(FakeApp([(HEAP, b"password=P@ss\x1b[0m1!\0".ljust(PAGE, b"\0"), "rw-", bad)]))) as (app, page, pilot, service):
        page.choose("memory")
        page.given["memory", "search"] = ["password"]
        await pilot.press("d")
        await finished(app, page, 1)
        page.focus = 2
        assert not re.search(r"[\x00-\x09\x0b-\x1f\x7f\x9b\u202e]", screen(app))


def test_pages_use_the_shared_names():
    assert set(stores_view.JUDGE.values()) == {"fail", "review", "pass"} and set(dump_view.NAMES) == set(dump_view.ABOUT) == set(dump_view.OF)
