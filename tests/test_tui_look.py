"""터미널 화면의 배치와 색 (xraygun/tui/app.py 의 Shell, theme.py).

칸이 겹치거나 빈 곳 없이 화면을 채우는지, 접힌 칸의 요약, 밝은 화면, 글자와 바탕의 대비, 원문 경고를 여러 크기에서 확인한다. 값은 모두 지어낸 것이다.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

import pytest
from rich.cells import cell_len

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tests")):  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    if _p not in sys.path:
        sys.path.insert(0, _p)

from fakes import flow_summary, make_flow, make_hook_event  # noqa: E402
from tui_tools import (DEVICE, DUMP, HOOKS, OVERVIEW, REPORT, SIZES, STORES, TRAFFIC, VULNS, ScriptedClient, box, footer, item_of, live_app, open_app, p12_hooks,  # noqa: E402
                       p12_snapshot, press_at, screen, wait_until)

from xraygun.tui import theme  # noqa: E402
from xraygun.tui.app import LOG_FROM, LOG_H, Shell  # noqa: E402
from xraygun.tui.views.base import SMALL  # noqa: E402
from xraygun.tui.widgets import Canvas, Doc, wrap  # noqa: E402

NAMES = ("저장소", "개요", "취약점", "후킹", "트래픽", "덤프", "보고서", "기기")
COLOURS = {n: v for n, v in vars(theme).items() if isinstance(v, str) and re.fullmatch("#[0-9A-F]{6}", v)}
TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRlbW8ifQ.sig"
LINES = "─│┌┐└┘├┤┬┴┼┃"


def contrast(a: str, b: str) -> float:
    """WCAG 의 대비."""
    def light(c: str) -> float:
        parts = [int(c[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, b = (p / 12.92 if p <= 0.03928 else ((p + 0.055) / 1.055) ** 2.4 for p in parts)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    lo, hi = sorted((light(a), light(b)))
    return (hi + 0.05) / (lo + 0.05)


@pytest.fixture
def boxes(monkeypatch: Any) -> list[tuple[int, int, int, int, bool]]:
    """마지막으로 그린 화면의 칸 (x, y, 폭, 높이, 지금 칸인지)."""
    drawn: list[tuple[int, int, int, int, bool]] = []
    real_box, real_draw = Canvas.box, Shell.draw

    def note(self: Canvas, x: int, y: int, w: int, h: int, on: bool) -> None:
        drawn.append((x, y, w, h, on))
        real_box(self, x, y, w, h, on)

    def draw(self: Shell) -> None:
        drawn.clear()
        real_draw(self)
    monkeypatch.setattr(Canvas, "box", note)
    monkeypatch.setattr(Shell, "draw", draw)
    return drawn


def painted(app: Any) -> list[tuple[str, str, str, str]]:
    """터미널로 나가는 글자와 색 (글자, 글자색, 바탕색, 칸의 원래 바탕)."""
    screen(app)
    sh = app.shell
    out = []
    for row in sh.canvas.c:
        for ch, fg, bg, deco in row:
            style = sh.look(fg, bg, deco, sh.light)
            out.append((ch, style.color.triplet.hex.upper(), style.bgcolor.triplet.hex.upper(), bg))
    return out


# ================================================================ 칸 배치
@pytest.mark.parametrize("size", [*SIZES, (99, 29), (180, 50)])
async def test_the_boxes_fill_the_screen_and_do_not_overlap(size, boxes):
    """맨 아래 줄을 뺀 모든 칸이 테두리 상자 하나에만 속한다. 지금 칸은 언제나 하나."""
    w, h = size
    async with open_app(ScriptedClient(p12_snapshot()), size) as (app, pilot):
        for n in range(8):
            app.shell.go(n)
            await pilot.pause(0.05)
            page = app.shell.page
            screen(app)
            for focus in range(page.panes):
                page.focus = focus
                screen(app)
                where = (size, NAMES[n], focus)
                used = [[0] * w for _ in range(h - 1)]
                for x, y, bw, bh, on in boxes:
                    assert x >= 0 and y >= 0 and x + bw <= w and y + bh <= h - 1, where
                    for row in used[y:y + bh]:
                        row[x:x + bw] = [v + 1 for v in row[x:x + bw]]
                assert {v for row in used for v in row} == {1}, where
                assert sum(on for *_, on in boxes) == 1, where
                assert page.small == (w < SMALL), where
                log = "─실행 기록" in screen(app)                               # 기기 탭에서는 셋째 칸이 전체 기록
                assert log == (not page.small or focus == 2 if n == DEVICE else h >= LOG_FROM and (not page.small or focus > 0)), where


async def test_only_the_current_tab_is_open_and_the_others_keep_their_place(boxes):
    async with open_app(ScriptedClient(p12_snapshot()), (180, 50)) as (app, pilot):
        for n in range(8):
            app.shell.go(n)
            await pilot.pause()
            screen(app)
            left = [b for b in boxes if b[0] == 0]
            assert len(left) == 8 and {b[2] for b in left} == {56} and [b[3] for k, b in enumerate(left) if k != n] == [3] * 7
            assert left[n][3] == 49 - 21 and [k for k, b in enumerate(left) if b[4]] == [n]
            assert boxes[-1][2:] == (124, LOG_H, False) or n == DEVICE
        await pilot.resize_terminal(120, 30)                                   # 낮은 창에서는 접힌 칸을 한 줄로
        screen(app)
        left = [b for b in boxes if b[0] == 0]
        assert [b[3] for b in left] == [1] * 7 + [22]


async def test_a_folded_box_tells_its_state_and_opens_when_clicked():
    client = ScriptedClient(p12_snapshot())
    async with open_app(client, (180, 50)) as (app, pilot):
        app.shell.go(DEVICE)
        assert "Pixel 7 → com.example.demoapp" in box(app, OVERVIEW)
        assert re.search("취약 1  확인필요 0  양호 0", box(app, VULNS))
        assert "읽을 수 없는 서버" in box(app, STORES) and "부착됨, 스크립트 3개" in box(app, HOOKS)
        assert "캡처 중, 요청 3건" in box(app, TRAFFIC) and "Markdown, 전체" in box(app, REPORT)
        client.push({"type": "hook", "hook": p12_hooks(state="detached", detail="분리됨").status()})
        await wait_until(lambda: "분리됨" in box(app, HOOKS))
        for size in ((180, 50), (120, 30)):                                    # 세 줄로 접힌 칸과 한 줄로 접힌 칸
            await pilot.resize_terminal(*size)
            for n in (HOOKS, STORES, OVERVIEW, DUMP):
                await press_at(app, pilot, f"[{n + 1}]")
                assert app.shell.at == n, (size, NAMES[n])
    async with live_app((180, 50)) as (engine, app, pilot):
        app.shell.go(STORES)
        await wait_until(lambda: app.state.overview and app.state.overview["stores"], 10)
        app.shell.go(VULNS)
        await wait_until(lambda: app.state.stores["state"] == "ready" and app.state.overview["exposed"], 30)
        assert f"저장된 값 {sum(s['rows'] for s in app.state.overview['stores'])}행, 표시된 값 {app.state.overview['exposed']}개" in box(app, STORES)


async def test_long_texts_are_wrapped_not_cut_at_the_edge(monkeypatch):
    """긴 내용(항목, 요청, 이벤트, 도구, [수동] 안내)의 줄은 칸의 폭 안에 있고, 이름표가 내용과 붙지 않는다. 잘리면 줄임표도 없이 글이 사라진다."""
    wide: set[tuple] = set()
    real = Doc.draw

    def draw(self: Doc, c: Canvas, x: int, y: int, w: int, h: int, sheet: Any, focus: bool) -> None:
        for label, line, _, whole, _ in sheet.rows:
            text = "".join(part[0] for part in line).rstrip()
            if cell_len(text) > w - 2 - (0 if whole else sheet.lab) or label and label[0] != "─" and not whole and cell_len(label[0]) >= sheet.lab:
                wide.add((w, label and label[0], text))
        real(self, c, x, y, w, h, sheet, focus)
    monkeypatch.setattr(Doc, "draw", draw)
    monkeypatch.setattr("xraygun.cli.doctor_rows", lambda cfg: [])
    places = [{"tab": "stores", "path": "/sdcard/Android/data/com.example.demoapp/files/export_accounts_2026_11.csv"}, {"tab": "stores", "path": "shared_prefs/auth.xml"}]
    async with live_app((180, 50)) as (engine, app, pilot):
        app.shell.go(STORES)
        await wait_until(lambda: app.state.overview and app.state.overview["manual"] and app.shell.page.guides, 10)
        manual = [m["id"] for m in app.state.overview["manual"]]
        for size in ((80, 24), (100, 30), (120, 36), (180, 50)):
            await pilot.resize_terminal(*size)
            for name in manual:
                app.shell.jump({"tab": "manual", "id": name})
                app.shell.page.focus = 1
                screen(app)
    async with open_app(ScriptedClient(p12_snapshot()), (180, 50)) as (app, pilot):
        rows = app.state.rows
        monkeypatch.setattr(app.state, "rows", lambda i: [*rows(i), *({**r, "ref": ref} for ref in places for r in rows(i)[:1])])
        for size in ((80, 24), (100, 30), (120, 36), (180, 50)):
            await pilot.resize_terminal(*size)
            for i in app.state.items:
                app.shell.jump({"tab": "items", "id": i})
                app.shell.page.focus = 1
                screen(app)
            for n in range(8):
                app.shell.go(n)
                await pilot.pause(0.05)
                for focus in range(app.shell.page.panes):
                    app.shell.page.focus = focus
                    screen(app)
                    await pilot.press("down")
    assert not wide


async def test_names_left_out_of_a_title_are_marked_and_open_when_clicked():
    """목록의 이름을 다 적지 못하면 그 자리에 … 를 남긴다. 표시 없이 빠지면 해당없음, 미점검 목록이 없는 것처럼 보인다."""
    async with open_app(ScriptedClient(p12_snapshot()), (180, 50)) as (app, pilot):
        page = app.shell.pages[VULNS]
        for size, whole in (((180, 50), False), ((120, 36), False), ((100, 30), False), ((80, 24), True)):
            await pilot.resize_terminal(*size)
            app.shell.go(VULNS)
            page.show("fail")
            title = box(app, VULNS).split("\n")[0]
            assert title.startswith("┌─[3]─취약점 1 - 확인필요") and cell_len(title) <= size[0], (size, title)
            assert ("전체" in title) == whole and (" …─" in title) == (not whole), (size, title)
            if not whole:
                hidden = page.views[title.count(" - ") + 1]
                await press_at(app, pilot, title.split(" - ")[-1].split("─")[0])       # 이름을 누르면 그 목록
                assert page.kind == page.views[title.count(" - ")], (size, title)
                page.show("fail")
                x = cell_len(title.split("…")[0])
                await pilot.click(offset=(x, next(y for y, row in enumerate(screen(app).split("\n")) if row.startswith("┌─[3]"))))
                assert page.kind == hidden, (size, title)
        await pilot.resize_terminal(100, 30)
        page.show("all")                                                       # 지금 목록의 이름은 언제나 보이고, 앞에서 뺀 이름도 표시함
        assert re.match("┌─\\[3\\]─… .*전체 10─", box(app, VULNS).split("\n")[0])


async def test_the_bottom_line_of_a_small_window_names_the_keys_that_matter_here():
    """80칸에는 키가 두세 개만 들어간다. Enter 로 다음 칸에 가는 탭에서는 Tab 대신 판정이나 찾기를 적고, 길어서 빠지는 키가 있어도 뒤의 짧은 키는 나온다."""
    client = ScriptedClient(p12_snapshot())
    client.flows_data = [flow_summary(make_flow(id="f-1", ts=1_700_000_000.0))]
    want = {(OVERVIEW, 0): ("열기: Enter", "다음 칸: Tab"), (VULNS, 0): ("열기: Enter", "판정: v c g n"), (VULNS, 1): ("판정: v c g n",), (TRAFFIC, 0): ("열기: Enter", "찾기: /"),
            (REPORT, 0): ("고르기: Space", "다음 칸: Tab"), (DEVICE, 0): ("자세히: Enter", "다시 확인: r")}
    async with open_app(client, (80, 24)) as (app, pilot):
        sh = app.shell
        sh.server_failed = True                                                # 끝까지 이어지는 상태라 키의 자리를 차지하면 안 됨. 개요 칸에 나옴
        for (n, focus), keys in want.items():
            sh.go(n)
            await pilot.pause(0.05)
            sh.page.focus, sh.msg = focus, None
            line = footer(app)
            assert all(k in line for k in (*keys, "명령: :", "키: ?", "공유 전 확인")), (NAMES[n], focus, line)
        sh.jump({"tab": "items", "id": "STORAGE-01"})
        assert "기기로: Esc" in footer(app)
        sh.go(VULNS)
        await pilot.press("slash", "t", "enter")
        assert "열기: Enter | 취소: Esc" in footer(app) and "찾기: t" in box(app, VULNS)      # 찾는 중에는 지우는 키도
        await pilot.press("escape")
        await press_at(app, pilot, "v c g n", 0)                               # 두 글자 사이의 빈칸은 아무 일도 하지 않음
        assert not [c for c in client.calls if c[0] == "status"]
        await press_at(app, pilot, " c g n", 0)
        assert [c[:3] for c in client.calls if c[0] == "status"] == [("status", "STORAGE-01", "review")]


async def test_a_lost_server_or_device_is_told_without_hiding_the_target_or_the_keys():
    """끊김은 접힌 개요 칸에 앱과 함께 나오고, 왼쪽 열이 없는 좁은 화면에서는 아래 줄에 짧게 나온다."""
    client = ScriptedClient(p12_snapshot())
    async with open_app(client, (180, 50)) as (app, pilot):
        sh = app.shell
        for size in ((180, 50), (120, 36), (100, 30), (80, 24)):
            await pilot.resize_terminal(*size)
            sh.go(VULNS)
            sh.connected, sh.connection = False, "연결 끊김 (2초 후 재접속)"
            assert ("연결 끊김  Pixel 7" if size[0] == 100 else "연결 끊김 (2초 후 재접속)  Pixel") in box(app, OVERVIEW), size
            sh.connected, sh.connection, sh.server_failed = True, "", True
            assert ("대시보드 실패  Pixel" if size[0] == 100 else "대시보드 시작 실패  Pixel 7") in box(app, OVERVIEW), size
            sh.server_failed = False
        sh.page.focus = 1
        assert "연결" not in footer(app)
        sh.connected, sh.connection = False, "연결 끊김 (2초 후 재접속)"
        line = footer(app)
        assert "연결 끊김  이동: ↑↓ | 명령: :" in line and "재접속" not in line
        assert [bg for ch, fg, bg, own in painted(app)[-80:] if fg == theme.FAIL], line
        sh.connected = True
        client.push({"type": "device", "device": {"connected": False, "detail": "adb: device 'emulator-5554' not found"}})
        await wait_until(lambda: not app.state.device_text()[1])
        sh.msg = None
        assert "기기 미연결  이동: ↑↓ | 명령: :" in footer(app)
        sh.page.focus = 0
        assert "기기 미연결" in box(app, OVERVIEW) and "기기 미연결" not in footer(app)


async def test_narrow_lists_keep_the_part_that_tells_the_rows_apart():
    """좁은 칸에서도 후킹 목록의 넘긴 값과 트래픽 목록의 경로 끝이 읽히는 만큼 보인다. 취약점 요약은 0건인 판정부터 뺀다."""
    client = ScriptedClient(p12_snapshot())
    client.snapshot_data["traffic"]["flows"] = 40
    client.flows_data = [flow_summary(make_flow(id=f"f-{n}", ts=1_700_000_000.0 + n, host="api.demo.test", path=f"/v1/feed?page={300 + n}")) for n in range(12)]
    client.hook_events_data = [make_hook_event(seq=n, ts=1_700_000_000_000.0 + n, script="custom_demo", api="java.io.File.exists", args=[f"/system/xbin/su{n}"], tags=["root-check"]).to_dict() for n in range(1, 4)]
    client.hook_events_data.append(make_hook_event(seq=9, ts=1_700_000_000_009.0, script="custom_demo", kind="finding", status="review", summary="사용자 스크립트 관측").to_dict())
    for i in client.snapshot_data["items"]:
        i["state"] = {"status": "pending"}
    async with open_app(client, (100, 30)) as (app, pilot):
        for size in ((100, 30), (120, 36)):
            await pilot.resize_terminal(*size)
            app.shell.go(HOOKS)
            await wait_until(lambda: "/system/xbin/su3" in screen(app))
            assert "스크립트 판정: 확인필요" in screen(app), size
            app.shell.go(TRAFFIC)
            await wait_until(lambda: "page=311" in box(app, TRAFFIC))
            rows = [row for row in box(app, TRAFFIC).split("\n") if " GET " in row]
            assert len(rows) >= 8 and all(re.search(r"api\S*…/v1/feed\?page=3\d\d ", row) for row in rows), (size, rows)
            assert "└─12건 받음─" in screen(app) and "트래픽 40" in box(app, TRAFFIC)          # 제목의 수는 서버가 받은 수
            app.shell.page.show(2)
            assert "└─받은 12건 중에서─" in screen(app)
            app.shell.page.show(0)
            assert "미점검 10" in box(app, VULNS), size


async def test_the_report_is_not_drawn_at_the_width_of_another_window_size(monkeypatch):
    """창 크기를 바꾼 직후에도 이전 폭에 맞춘 미리보기를 잘라서 보이지 않는다."""
    wide: list[tuple[int, int]] = []
    real = Doc.draw

    def draw(self: Doc, c: Canvas, x: int, y: int, w: int, h: int, sheet: Any, focus: bool) -> None:
        wide.append((sheet.w + 1, w))
        real(self, c, x, y, w, h, sheet, focus)
    async with live_app((180, 50)) as (engine, app, pilot):
        app.shell.go(REPORT)
        monkeypatch.setattr(Doc, "draw", draw)
        for size in ((180, 50), (100, 30), (120, 36), (80, 24)):
            await pilot.resize_terminal(*size)
            app.shell.page.focus = 1
            await wait_until(lambda: "미리보기, " in screen(app) and "보고서 만드는 중" not in screen(app))
        assert wide and all(a == b for a, b in wide)


async def test_the_folded_device_box_says_whether_root_is_available():
    async with open_app(ScriptedClient(p12_snapshot()), (120, 36)) as (app, pilot):
        page = app.shell.pages[DEVICE]
        for root, text, want in (("yes", "su -c(root)", "루트 사용 가능, Frida 17.26.2"), ("no", "su 응답 없음", "루트 사용 불가, Frida 17.26.2"), ("unknown", "확인 안 됨", "루트 확인 안 됨, Frida 17.26.2"),
                                 ("unknown", "SSH 응답 있음 (포트 22)", "탈옥: SSH 응답 있음 (포트 22), Fr")):
            page.linked = {"devices": [{"selected": True, "platform": "ios" if "SSH" in text else "android", "root": root, "root_text": text}]}
            assert want in box(app, DEVICE)


def test_long_windows_paths_are_split_after_a_backslash_and_escapes_stay_whole():
    path = r"C:\Users\tester\AppData\Local\Android\Sdk\platform-tools\adb.exe"
    lines = wrap(path, 24)
    assert "".join(lines) == path and all(line.endswith("\\") for line in lines[:-1]) and max(map(len, lines)) <= 24
    assert wrap("a" * 18 + "\x1b[31m" + "b" * 10, 21)[0] == "a" * 18 + "\\x1"             # 표기의 역슬래시 뒤를 나눌 자리로 고르지 않음


# ================================================================ 색
def test_every_role_has_its_own_colour_in_both_looks():
    """밝은 화면은 어두운 화면의 색을 하나씩 바꿔 만들므로 두 역할의 색이 같으면 하나는 틀린 색이 된다."""
    assert len(set(COLOURS.values())) == len(COLOURS) and set(theme.LIGHT) == set(COLOURS.values())
    for change in (dict, lambda c: theme.LIGHT):
        table = {n: change({}).get(v, v) for n, v in COLOURS.items()}
        for ground in ("PANEL", "SUB", "BAD_CODE", "GOOD_CODE"):
            for text in ("INK", "INK2", "INK3", "HEAD", "ACCENT", "FAIL", "REVIEW", "PASS", "MANUAL"):
                assert contrast(table[text], table[ground]) >= 4.5, (text, ground, contrast(table[text], table[ground]))
        assert min(contrast(table["WHITE"], table["SEL"]), contrast(table["WHITE"], table["CELL"]), contrast(table["ON_MARK"], table["MARK"]), contrast(table["FAIL"], table["IDLE"])) >= 4.5
        assert contrast(table["EDGE"], table["PANEL"]) >= 3 and contrast(table["FOCUS"], table["PANEL"]) >= 2.5 * contrast(table["EDGE"], table["PANEL"])


async def test_the_light_look_is_chosen_from_the_command_list_and_keeps_contrast_and_marks():
    async with open_app(ScriptedClient(p12_snapshot()), (180, 50)) as (app, pilot):
        sh = app.shell
        seen: dict[bool, set[str]] = {}
        for light, name in ((False, "밝은 화면"), (True, "어두운 화면")):
            assert sh.light is light
            for n in range(8):
                sh.go(n)
                await pilot.pause(0.05)
                for focus in range(sh.page.panes):
                    sh.page.focus = focus
                    for ch, fg, bg, own in painted(app):
                        if ch.strip() and ch not in LINES:
                            assert contrast(fg, bg) >= 4.5, (NAMES[n], ch, fg, bg)
                        assert own in COLOURS.values(), (NAMES[n], ch, own)      # 바탕색을 칠하지 않은 칸이 없음
                        seen.setdefault(light, set()).add(bg)
            sh.go(VULNS)
            assert theme.MARK in {bg for *_, bg, _ in painted(app)}
            await pilot.press("colon", *("light" if not light else "dark"))
            assert name in screen(app) and ({"밝은 화면": "어두운 화면"}.get(name, "밝은 화면") not in screen(app))
            for *_, fg, bg, own in painted(app):
                assert own in COLOURS.values()
            await pilot.press("enter")
        assert not sh.light and "#FFFFFF" in seen[True] and "#FFFFFF" not in seen[False] and theme.PANEL not in seen[True]


async def test_the_first_list_shows_the_exposed_value_beside_a_long_title():
    """먼저 고칠 취약점의 제목이 길어 자리가 모자라면 제목을 줄이고, 드러난 값의 앞부분은 노란 표시로 남긴다."""
    client = ScriptedClient(p12_snapshot())
    item = item_of(client.snapshot_data)
    item["headline"] = "저장한 값이 원문이거나 다른 앱에 열려 있어 누구나 읽을 수 있는 상태로 남음"
    item["state"]["results"]["source.grep"]["evidence"] = [f'[SharedPreferences 민감 키 저장] a/Login.java:12: putString("auth_token", "{TOKEN}")']
    async with open_app(client, (120, 36)) as (app, pilot):
        for size in SIZES:
            await pilot.resize_terminal(*size)
            app.shell.go(OVERVIEW)
            app.shell.page.focus = 2
            line = [t for t in screen(app).split("\n") if "STORAGE-01" in t and "저장한 값이" in t][-1]      # 넓은 창에서는 분류표에도 같은 제목
            shown = "".join(ch for ch, _, bg, _ in painted(app)[:-size[0]] if bg == theme.MARK)
            assert TOKEN[:6] in line and TOKEN[:6] in shown, (size, line)


@pytest.mark.parametrize("size", [(80, 24), (120, 36)])
async def test_windows_and_broken_states_keep_contrast_in_both_looks(size):
    """떠 있는 창, 찾는 중, 끊긴 서버와 기기, 제어 문자와 긴 값이 든 앱에서도 글자는 바탕과 4.5 이상 차이 나고, 바탕을 칠하지 않은 칸이 없다."""
    bad = "a\x1b[31m빨강\x07[bold]x\u202e끝" + "긴값Long" * 60
    client = ScriptedClient(p12_snapshot())
    client.snapshot_data["logs"] = [{"ts": f"2099-01-01T10:00:0{n}+09:00", "level": level, "msg": text, "item": None, "category": "flow"}
                                    for n, (level, text) in enumerate((("info", bad), ("warn", f"token={TOKEN}"), ("error", bad)))]
    client.snapshot_data["items"][1]["title"] = client.snapshot_data["items"][1]["headline"] = bad
    client.hook_events_data = [make_hook_event(seq=1, ts=1_700_000_000_000.0, script="custom_demo", api=bad, args=[bad, f"password={TOKEN}"], tags=[bad]).to_dict()]
    windows = {"없음": (), "찾기": ("slash", "a"), "명령": ("colon", "a"), "맞는 명령 없음": ("colon", "q", "z", "q"), "키 안내": ("question_mark",), "기록": ("L",)}
    async with open_app(client, size) as (app, pilot):
        sh = app.shell

        def check(*where: Any) -> None:
            for ch, fg, bg, own in painted(app):
                assert own in COLOURS.values(), (*where, ch, own)
                assert not ch.strip() or ch in LINES or contrast(fg, bg) >= 4.5, (*where, ch, fg, bg)
        for light in (False, True):
            for lost in (False, True):
                app.state.device = {"connected": not lost, "detail": bad}
                sh.connected, sh.connection = not lost, "연결 끊김 (2초 후 재접속)" if lost else ""
                for n in (OVERVIEW, VULNS, HOOKS, DEVICE):
                    sh.go(n)
                    for focus in range(sh.page.panes):
                        sh.page.focus = focus
                        check(NAMES[n], focus, light, lost)
                    sh.page.focus = 0
                    for name, keys in windows.items() if n == VULNS else ():
                        await pilot.press(*keys)
                        check(name, light, lost)
                        await pilot.press("escape", "escape")
                sh.confirm("지울까", bad, "지우기", lambda: None)
                check("확인", light, lost)
                await pilot.press("escape")
            sh.switch()


@pytest.mark.parametrize("size", SIZES)
async def test_the_raw_value_warning_and_marks_stay_in_every_state(size):
    """창이 떠 있거나, 글을 적거나, 알림이 나오거나, 밝은 화면이어도 경고와 값의 노란 표시는 그대로다."""
    client = ScriptedClient(p12_snapshot())
    client.snapshot_data["logs"] = [{"ts": "2099-01-01T10:00:01+09:00", "level": "info", "msg": f"응답 헤더 Authorization: Bearer {TOKEN}", "item": None, "category": "flow"}]
    async with open_app(client, size) as (app, pilot):
        sh = app.shell
        for light in (False, True):
            for n in range(8):
                sh.go(n)
                states = {"탭": (), "명령": ("colon", "a"), "키 안내": ("question_mark",), "기록": ("L",), "찾기": ("slash", "a")}
                for name, keys in states.items() if n in (VULNS, HOOKS) else [("탭", ())]:
                    await pilot.press(*keys)
                    row = [cell for cell in painted(app)[-size[0]:]]
                    label = "".join(ch for ch, *_, bg in row if bg == theme.MARK)
                    assert label == " 노란 표시 " and "공유 전 확인" in footer(app), (size, NAMES[n], name, footer(app))
                    if keys:
                        await pilot.press("escape", "escape")
                sh.say("저장 실패: " + "긴 이유 " * 30, "error")
                assert "노란 표시" in footer(app) and "공유 전 확인" in footer(app) and "저장 실패" in footer(app), (size, NAMES[n])
                sh.msg = None
            for n, focus in ((VULNS, 1), (DEVICE, 2)):                          # 아래의 실행 기록 칸, 전체 기록
                sh.go(n)
                sh.page.focus = focus
                shown = "".join(ch for ch, fg, bg, own in painted(app)[:-size[0]] if bg == theme.MARK)
                assert shown.startswith(TOKEN[:8]) or n == VULNS and size[1] < LOG_FROM, (size, NAMES[n], shown)
            assert sh.light is light
            sh.switch()
