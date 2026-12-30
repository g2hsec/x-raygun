"""터미널 화면 시험: 셸(탭, 키, 알림, 입력, 창), 개요, 취약점, 접속과 재접속, 내장 엔진과 서버의 수명, 제어 문자, 창 크기.

공통 도구는 tui_tools.py. 탭마다의 시험은 그 탭을 채울 때 따로 만든다.
"""
from __future__ import annotations

import asyncio
import re
import socket
import sys
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tests")):  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    if _p not in sys.path:
        sys.path.insert(0, _p)

from fakes import FakeHooksService, flow_summary, make_flow, make_hook_event, make_script  # noqa: E402
from rich.cells import cell_len  # noqa: E402
from test_manual_list import filled  # noqa: E402
from tui_tools import (  # noqa: E402
    HOOKS, OVERVIEW, SIZE, SIZES, STORES, VULNS, ScriptedClient, box, crafted_snapshot, detail, environment, flat, footer, item_of, listed, live_app, make_engine,
    open_app, p12_hooks, point, p12_snapshot, press_at, screen, select, wait_until,
)

from xraygun.checklist import Checklist  # noqa: E402
from xraygun.checks.base import register, review  # noqa: E402
from xraygun.client import InProcessClient, ServerError, WsClient  # noqa: E402
from xraygun.engine import Engine  # noqa: E402
from xraygun.models import RAW_VALUES_WARNING_SHORT, CheckItem, CheckSpec, Status, Target  # noqa: E402
from xraygun.server import create_app, make_uvicorn_server  # noqa: E402
from xraygun.tui import SIGTERM_EXIT_CODE, XraygunApp, run_tui  # noqa: E402
from xraygun.tui import app as tui_app  # noqa: E402
from xraygun.tui import client as tui_client  # noqa: E402
from xraygun.tui import lines, state, theme, widgets  # noqa: E402
from xraygun.tui.overlays import Confirm, HelpBox, Picker, Records, Viewer  # noqa: E402

DETACHED = "기기 미연결 또는 상태 비정상 (adb get-state: error)"


# ================================================================ 셸: 탭, 크기, 원문 경고
async def test_the_first_screen_shows_the_target_and_every_item():
    async with live_app() as (engine, app, pilot):
        assert listed(app) == list(engine.items) and len(engine.items) == 10
        head = box(app)
        assert "com.example.demoapp" in head and "시뮬레이션" in head and "전체 점검: R" in head
        for tab, title in enumerate(("저장소", "개요", "취약점", "후킹", "트래픽", "덤프", "보고서", "기기")):
            assert f"[{tab + 1}]─{title}" in box(app, tab) or tab == VULNS       # 지금 칸의 제목은 목록 이름에 따라 달라짐
        assert "전체 10" in box(app, VULNS).splitlines()[0]
        st = app.state
        # Android 대상: iOS 전용 항목은 해당없음, 나머지는 미점검
        assert [st.status(st.items[i]) for i in ("NETWORK-01", "RESILIENCE-03", "STORAGE-01")] == ["na", "na", "pending"]
        assert "접속  " in environment(app).replace("접속", "접속  ") and "연결됨 (in-process)" in environment(app)


async def test_the_program_starts_on_the_stored_values():
    """첫 화면은 저장소의 모든 값이고 글쇠는 값 목록에 있다. 도움말과 명령 목록의 번호도 왼쪽 칸의 차례와 같다."""
    async with open_app(InProcessClient(make_engine())) as (app, pilot):
        sh = app.shell
        await wait_until(lambda: sh.page.view.total > 0, 30)
        assert sh.at == STORES == 0 and sh.page.focus == 1 and "모든 값" in screen(app)
        assert [c.name for c in sh.commands() if re.fullmatch(r"\d번 탭", c.about)] == ["저장소", "개요", "취약점", "후킹", "트래픽", "덤프", "보고서", "기기"]
        for n, name in enumerate(("저장소", "개요", "취약점", "후킹", "트래픽", "덤프", "보고서", "기기"), 1):
            await pilot.press(str(n))
            assert sh.page.title == name and f"[{n}]─" in screen(app) and sh.page.focus == 0


async def test_the_raw_value_warning_stays_at_every_size_and_in_every_state():
    """값이 원문이므로 어떤 창 크기, 탭, 알림, 입력, 떠 있는 창에서도 아래 줄에 경고가 남는다."""
    for size in SIZES:
        async with open_app(ScriptedClient(p12_snapshot()), size) as (app, pilot):
            sh = app.shell

            def warned(where: str) -> None:
                line = footer(app)
                assert "노란 표시" in line and "공유 전 확인" in line, (size, where, line)
            for tab in range(8):
                sh.go(tab)
                warned(f"탭 {tab}")
            sh.go(VULNS)
            for key in ("slash", "colon", "question_mark", "L"):
                await pilot.press(key)
                warned(key)
                await pilot.press("escape", "escape")
            sh.say("아주 긴 알림 " * 30, "error")
            warned("알림")
            sh.confirm("지울까", "설명", "지우기", lambda: None)
            warned("확인 창")
    async with open_app(ScriptedClient(p12_snapshot()), (60, 15)) as (app, pilot):
        text = screen(app)
        assert "창이 작음" in text and "80x24 이상 필요, 지금 60x15" in text
        assert flat(RAW_VALUES_WARNING_SHORT.split(" → ")[0])[:20] in flat(text)


@pytest.mark.parametrize("size", SIZES)
async def test_every_tab_fills_the_window_exactly(size):
    """모든 줄의 폭이 창과 같고(넘치거나 모자라지 않음) 아래 줄 키 안내, 왼쪽 위 칸의 기기와 앱이 잘리지 않는다."""
    async with open_app(ScriptedClient(p12_snapshot(warning="캡처 세션 없음 → xraygun flows session start")), size, dashboard_url="http://127.0.0.1:8841") as (app, pilot):
        def drawn() -> list[str]:
            screen(app)
            return [app.shell.render_line(y).text for y in range(size[1])]
        for tab in range(8):
            app.shell.go(tab)
            rows = drawn()
            assert len(rows) == size[1] and {cell_len(r) for r in rows} == {size[0]}, (size, tab)
            assert "[1]─저장소" in rows[0] and "com.exampl" in box(app) and "Pixel 7" in box(app), (size, tab)
            assert "명령: :" in rows[-1] and "키 안내: ?" in rows[-1].replace("키: ?", "키 안내: ?"), (size, tab)
        app.shell.go(VULNS)
        await pilot.press("down", "enter")
        assert {cell_len(r) for r in drawn()} == {size[0]}


async def test_panes_collapse_to_one_when_the_window_is_narrow():
    async with open_app(ScriptedClient(p12_snapshot()), (100, 30)) as (app, pilot):
        await select(app, pilot, "STORAGE-01")
        text = screen(app)
        assert "[3]─취약점 1" in text and "무슨 취약점인가" in text                 # 목록과 내용이 나란히
        await pilot.resize_terminal(80, 24)
        await pilot.pause()
        text = screen(app)
        assert "[3]─취약점 1" in text and "무슨 취약점인가" not in text and "열기: Enter" in footer(app)
        await pilot.press("enter")                                           # 내용으로 가는 키가 아래 줄에 있음
        assert "[3]─" not in screen(app) and "무슨 취약점인가" in screen(app)
        await pilot.press("shift+tab")
        assert "[3]─취약점 1" in screen(app)
        await pilot.press("tab")
        text = screen(app)
        assert "[3]─" not in text and "무슨 취약점인가" in text
        await pilot.press("shift+tab")
        assert "[3]─취약점 1" in screen(app)
        await pilot.resize_terminal(70, 20)
        await pilot.pause()
        assert "창이 작음" in screen(app)
        await pilot.press("v")                                               # 보이지 않는 화면에서는 판정하지 않음
        assert not [c for c in app.client.calls if c[0] == "status"]
        await pilot.resize_terminal(160, 50)
        await pilot.pause()
        assert "무슨 취약점인가" in screen(app)


async def test_number_keys_mouse_and_hangul_input_move_between_tabs():
    async with open_app(ScriptedClient(p12_snapshot())) as (app, pilot):
        sh = app.shell
        for n in range(1, 9):
            await pilot.press(str(n))
            assert sh.at == n - 1
        await press_at(app, pilot, "[3]─취약점")                               # 접힌 칸을 누르면 그 탭이 열림
        assert sh.at == VULNS and sh.page.focus == 0
        await pilot.press("0")
        assert sh.page.focus == 1                                            # 0 은 오른쪽 첫 칸
        await select(app, pilot, "STORAGE-01")
        await pilot.press("ㅁ")                                              # 한글 입력 상태의 a: 범위 고르기
        assert isinstance(sh.over, Picker) and sh.over.title == "범위"
        await pilot.press("escape")
        await pilot.press("ㅓ", "ㅏ")                                        # j k
        assert sh.page.sel == "STORAGE-01"


async def test_every_tab_has_its_own_page_and_opens_for_a_place_that_is_gone():
    """빈 자리로 남은 탭이 없고, 목록에 없는 기록으로 넘어와도 그 탭이 열린다."""
    async with open_app(ScriptedClient(p12_snapshot())) as (app, pilot):
        sh, seen = app.shell, set()
        for tab, page in enumerate(sh.pages):
            name = next(k for k, v in tui_app.TABS.items() if v == tab)
            sh.jump({"tab": name, "id": "없음", "ref": "없음", "path": "없음", "script": "없음", "kind": "없음"})
            await pilot.pause()
            text = screen(app)
            assert sh.at == tab and sh.page is page and "준비 중" not in text and page.title in text
            assert page.help() and len(flat(text)) > 300, page.title
            seen.add(flat("".join(text.splitlines()[3:-1])))
        assert len(seen) == len(sh.pages) == 8


async def test_help_lists_the_keys_of_the_tab_and_every_footer_key_works():
    async with open_app(ScriptedClient(p12_snapshot())) as (app, pilot):
        sh = app.shell
        await select(app, pilot, "STORAGE-01")
        await pilot.press("question_mark")
        assert isinstance(sh.over, HelpBox)
        text = screen(app)
        assert "키 안내" in text and "취약점 탭" in text and "비고 쓰기" in text and "모든 탭" in text
        await pilot.press("x")                                               # 아무 키나 닫고, 그 키의 일은 하지 않음
        assert sh.over is None
        shown = {k for part, _ in sh.page.keys() for k in part.split()}
        listed_keys = {k.strip(",") for name, _ in sh.page.help() + tui_app.COMMON for k in name.split()}
        assert {"v", "c", "g", "n", "f", "e", "u", "r", "a", "p", "/"} <= shown and shown - {"↑↓", "Enter"} <= listed_keys


async def test_the_command_list_finds_tabs_items_and_the_same_cli_command():
    async with open_app(ScriptedClient(p12_snapshot()), dashboard_url="http://127.0.0.1:8841") as (app, pilot):
        sh = app.shell
        await pilot.press("colon")
        assert isinstance(sh.over, Picker) and "같은 일을 하는 명령" in screen(app)
        await pilot.press(*"network-01")
        assert [c.name for c in sh.over.matches()] == ["NETWORK-01"] and "xraygun vuln NETWORK-01" in screen(app)
        await pilot.press("enter")
        assert sh.over is None and sh.at == VULNS and sh.page.sel == "NETWORK-01"
        await pilot.press("colon", *"xraygun dump", "enter")                 # 명령을 그대로 적어도 찾음
        assert sh.page.title == "덤프"
        await pilot.press("colon", *"zzz")
        assert "맞는 명령 없음" in screen(app)
        await pilot.press("enter")                                           # 맞는 줄이 없으면 적은 글을 남김
        assert sh.over is not None and sh.line.value == "zzz"
        await pilot.press("escape")
        assert sh.over is None and not sh.asking
        await pilot.press("colon")
        sh.line.value = "대시보드"
        await pilot.pause()
        await pilot.press("enter")
        assert app.clipboard == "http://127.0.0.1:8841" and "대시보드 주소 복사함" in footer(app)


# ================================================================ 취약점: 판정과 고정
async def test_verdict_keys_save_and_lock():
    async with live_app() as (engine, app, pilot):
        await select(app, pilot, "STORAGE-01")
        st = engine.states["STORAGE-01"]
        assert st.status == Status.PENDING
        for key, status, name in (("v", Status.FAIL, "취약"), ("c", Status.REVIEW, "확인필요"), ("g", Status.PASS, "양호"), ("n", Status.NA, "해당없음")):
            await pilot.press(key)
            await pilot.pause()
            assert st.status == status and st.locked is True and st.updated_by == "tui"
            assert app.state.status(app.state.items["STORAGE-01"]) == status.value
            text = detail(app, "STORAGE-01")
            assert f"내 판정 {name}" in text and "고정한 판정이라 자동 점검이 바꾸지 않음" in text
            assert f"{name}" in footer(app) and "되돌리기: z" in footer(app)
        assert st.history and st.history[-1]["status"] == "na"
        n = len(st.history)
        await pilot.press("n")                                               # 같은 판정을 다시 누르면 기록을 늘리지 않음
        await pilot.pause()
        assert len(st.history) == n and "이미 해당없음으로 고정" in footer(app)


async def test_undo_restores_the_verdict_before():
    async with live_app() as (engine, app, pilot):
        await select(app, pilot, "STORAGE-02")
        await engine.set_status("STORAGE-02", "review", "점검자 비고", by="test")
        await wait_until(lambda: app.state.status(app.state.items["STORAGE-02"]) == "review")
        await pilot.press("v")
        await pilot.pause()
        assert engine.states["STORAGE-02"].status == Status.FAIL
        await pilot.press("z")
        await pilot.pause()
        st = engine.states["STORAGE-02"]
        assert st.status == Status.REVIEW and st.locked and st.note == "점검자 비고"
        assert "판정을 확인필요로 되돌림" in footer(app)
        await pilot.press("z")
        assert "되돌릴 판정 없음" in footer(app)


async def test_undo_of_a_first_verdict_reopens_the_item():
    """결과가 없던 항목의 첫 판정을 되돌리면 미점검으로, 결과가 있던 항목은 고정을 풀고 다시 점검해 도구 판정으로 돌아간다."""
    async with live_app() as (engine, app, pilot):
        await select(app, pilot, "PLATFORM-01")                              # 자동 점검이 없는 항목
        await pilot.press("g")
        await pilot.pause()
        await pilot.press("z")
        await pilot.pause()
        st = engine.states["PLATFORM-01"]
        assert st.status == Status.PENDING and not st.locked
    client = ScriptedClient(p12_snapshot())
    item_of(client.snapshot_data)["state"]["locked"] = False
    async with open_app(client) as (app, pilot):
        await select(app, pilot, "STORAGE-01")
        await pilot.press("g")
        await pilot.pause()
        await pilot.press("z")
        await pilot.pause()
        assert client.calls[-1] == ("run", "STORAGE-01", True)


async def test_wiping_an_item_asks_first():
    async with live_app() as (engine, app, pilot):
        await select(app, pilot, "STORAGE-01")
        await pilot.press("v")
        await pilot.pause()
        for answer, status in (("escape", Status.FAIL), ("enter", Status.PENDING)):
            await pilot.press("colon")
            app.shell.line.value = "지우기"
            await pilot.pause()
            await pilot.press("enter")
            assert isinstance(app.shell.over, Confirm) and "되돌릴 수 없음" in screen(app)
            await pilot.press(answer)
            await pilot.pause()
            assert engine.states["STORAGE-01"].status == status
        assert engine.states["STORAGE-01"].locked is False and "미점검으로 되돌리고" in footer(app)


async def test_a_refused_request_is_shown_and_recorded():
    client = ScriptedClient(p12_snapshot())
    client.answers = {"status": ServerError("알 수 없는 항목: X", status_code=404), "run_all": ConnectionError("거부")}
    async with open_app(client) as (app, pilot):
        await select(app, pilot, "STORAGE-02")
        await pilot.press("v")
        await pilot.pause()
        assert "STORAGE-02 판정 실패: 알 수 없는 항목: X" in footer(app) and not app.shell.undo
        await pilot.press("R")
        await pilot.pause()
        assert "전체 점검 요청 실패: 거부" in footer(app)
        assert [n["level"] for n in app.state.local_notices[-2:]] == ["error", "error"]


# ================================================================ 취약점: 재점검과 고정 풀기
async def test_rerun_key_requests_a_check():
    async with live_app() as (engine, app, pilot):
        await select(app, pilot, "STORAGE-02")                               # manifest.allow_backup (매니페스트 없음 → 미수행)
        await pilot.press("r")
        st = engine.states["STORAGE-02"]
        await wait_until(lambda: "manifest.allow_backup" in st.results)
        assert st.results["manifest.allow_backup"]["status"] == "skip" and st.status == Status.PENDING
        await wait_until(lambda: "미수행" in detail(app, "STORAGE-02"))


async def test_a_locked_item_is_not_rerun_until_it_is_unlocked():
    """r 은 고정한 항목에 요청을 보내지 않고 푸는 키를 알린다. u 는 고정을 풀며 다시 점검한다. 수동 항목은 어느 쪽도 점검을 요청하지 않는다."""
    engine = make_engine()
    await engine.set_status("STORAGE-02", "pass", None, by="test")
    client = ScriptedClient(engine.snapshot())
    async with open_app(client) as (app, pilot):
        await select(app, pilot, "STORAGE-02")
        assert "주기 점검 보류 (판정 고정)" in detail(app, "STORAGE-02") and "다음 자동 점검" not in detail(app, "STORAGE-02")
        await pilot.press("r")
        await pilot.pause()
        assert client.calls == [] and app.state.local_notices[-1]["level"] == "warn"
        assert app.state.local_notices[-1]["msg"] == "STORAGE-02: 수동 판정 고정 항목 → u로 고정을 풀고 다시 점검"
        await pilot.press("u")
        await pilot.pause()
        assert client.calls == [("run", "STORAGE-02", True)]
        await select(app, pilot, "STORAGE-01")                               # 고정하지 않은 항목
        await pilot.press("r")
        await pilot.pause()
        assert client.calls[-1] == ("run", "STORAGE-01", False) and "STORAGE-01 재점검 요청" in footer(app)
        await select(app, pilot, "PLATFORM-01")
        n = len(client.calls)
        await pilot.press("r")
        await pilot.pause()
        assert len(client.calls) == n and "재점검 대상 아님" in app.state.local_notices[-1]["msg"]
        await pilot.press("u")                                               # 미점검은 고정할 판정이 없음
        await pilot.pause()
        assert len(client.calls) == n and "고정할 수 없음" in footer(app)


async def test_unlock_replaces_the_verdict_only_when_a_check_gives_one():
    """실행한 점검이 모두 미수행이면 바꿀 자동 결과가 없으므로 수동 판정과 고정이 남고, 결과가 있으면 자동 판정으로 바뀐다 (GAP E2E-02)."""
    async with live_app() as (engine, app, pilot):
        for iid in ("STORAGE-02", "RESILIENCE-02"):
            await select(app, pilot, iid)
            await pilot.press("g")
            await pilot.pause()
            assert engine.states[iid].locked and engine.states[iid].status == Status.PASS
            await pilot.press("r")
            await pilot.pause(0.2)
            assert engine.states[iid].locked and not engine.states[iid].results
        await select(app, pilot, "STORAGE-02")
        await pilot.press("u")
        st = engine.states["STORAGE-02"]
        await wait_until(lambda: any("자동 점검 조건 미충족 → 수동 판정 유지" in log["msg"] for log in engine.logs))
        assert st.auto_summary.startswith("자동 점검 조건 미충족") and st.locked and st.status == Status.PASS and st.updated_by == "tui"
        await select(app, pilot, "RESILIENCE-02")
        await pilot.press("u")
        st = engine.states["RESILIENCE-02"]
        await wait_until(lambda: not st.locked and st.status in (Status.FAIL, Status.REVIEW), timeout=15)
        assert st.updated_by.startswith("auto(")
        await wait_until(lambda: not app.state.locked(app.state.items["RESILIENCE-02"]))
        assert "내 판정" not in detail(app, "RESILIENCE-02")


async def test_lock_key_keeps_the_present_verdict():
    snap = p12_snapshot()
    item_of(snap)["state"]["locked"] = False
    client = ScriptedClient(snap)
    async with open_app(client) as (app, pilot):
        await select(app, pilot, "STORAGE-01")
        await pilot.press("u")
        await pilot.pause()
        assert client.calls[-1] == ("status", "STORAGE-01", "fail", None) and "STORAGE-01 취약 판정 고정" in footer(app)


async def test_unlocking_a_manual_item_keeps_the_note():
    async with live_app() as (engine, app, pilot):
        await engine.set_status("PLATFORM-01", "fail", "화면 확인함", by="test")
        await wait_until(lambda: app.state.locked(app.state.items["PLATFORM-01"]))
        await select(app, pilot, "PLATFORM-01")
        await pilot.press("u")
        await pilot.pause()
        st = engine.states["PLATFORM-01"]
        assert st.status == Status.PENDING and not st.locked and st.note == "화면 확인함"


async def test_run_all_key():
    async with live_app() as (engine, app, pilot):
        await pilot.press("R")
        auto = [iid for iid, it in engine.items.items() if it.checks and engine.states[iid].status != Status.NA]
        await wait_until(lambda: all(engine.states[i].results for i in auto), timeout=15)
        assert engine.states["RESILIENCE-02"].results["adb.root_detection"]["status"] in ("fail", "review")
        await wait_until(lambda: app.state.status(app.state.items["RESILIENCE-02"]) in ("fail", "review"))
        assert any("전체 점검 요청" in n["msg"] for n in app.state.local_notices)


# ================================================================ 취약점: 목록, 범위, 찾기
async def test_verdict_views_show_only_their_items():
    async with live_app() as (engine, app, pilot):
        page = app.shell.page
        seen = []
        for _ in range(12):
            seen.append(page.kind)
            want = [iid for iid, s in engine.states.items() if page.kind in ("all", s.status.value)]
            assert sorted(listed(app)) == sorted(want), page.kind
            await pilot.press("f")
            if page.kind == "all":
                break
        assert seen == ["all", "fail", "review", "pass", "na", "pending"]
        page.show("fail")
        text = screen(app)
        assert "항목 없음" in text and "R 로 전체 점검" in text                     # 빈 목록에는 다음에 할 일


async def test_a_changed_item_leaves_the_view_but_the_selected_one_stays():
    async with live_app() as (engine, app, pilot):
        page = app.shell.page
        page.show("pending")
        page.choose("STORAGE-01")
        assert "STORAGE-03" in listed(app)
        await engine.set_status("STORAGE-03", "fail", None, by="test")
        await wait_until(lambda: "STORAGE-03" not in listed(app))
        await engine.set_status("STORAGE-03", "pending", None, by="test")
        await wait_until(lambda: "STORAGE-03" in listed(app))
        await pilot.press("v")                                               # 고른 항목은 판정이 바뀌어도 다른 항목을 고를 때까지 남음
        await pilot.pause()
        assert "STORAGE-01" in listed(app) and page.item()["id"] == "STORAGE-01"
        n = len(app.shell.page.match("pending"))
        assert f"미점검 {n}" in box(app, VULNS)                                # 남겨 둔 항목은 건수에 넣지 않음
        await pilot.press("down")
        assert "STORAGE-01" not in listed(app)


# ================================================================ 수동 점검표
@asynccontextmanager
async def checklist_app(size: tuple[int, int] = SIZE):
    """PLATFORM-01, STORAGE-02, STORAGE-03 이 수동 점검표에 있는 엔진과 화면."""
    engine = make_engine()
    for iid in ("PLATFORM-01", "STORAGE-02", "STORAGE-03"):
        engine.items[iid].manual_list = True
    await engine.start()
    try:
        async with open_app(InProcessClient(engine), size) as (app, pilot):
            yield engine, app, pilot
    finally:
        await engine.stop()


async def test_the_checklist_is_its_own_tab_and_its_items_are_not_in_the_verdict_lists():
    async with checklist_app() as (engine, app, pilot):
        sh, page, st = app.shell, app.shell.pages[VULNS], app.state
        sh.go(VULNS)
        assert [page.kind_name(k) for k in page.views][:5] == ["취약", "확인필요", "수동 점검표", "양호", "해당없음"]
        page.show("pending")
        assert not {"PLATFORM-01", "STORAGE-02", "STORAGE-03"} & set(listed(app))
        page.show("all")
        assert listed(app) == list(engine.items)                             # 전체에는 모두 있음
        page.show("fail")
        await pilot.press("f", "f")                                          # 확인필요 다음
        assert page.kind == "manual" and listed(app) == ["STORAGE-02", "STORAGE-03", "PLATFORM-01"] and "수동 점검표 3" in box(app, VULNS).splitlines()[0]
        head = [line.strip("│ ") for line in box(app, VULNS).splitlines()]
        assert re.fullmatch(r"저장소 +2", head[1]) and "확인함" not in box(app, VULNS)      # 분류별로 묶고 묶음마다 남은 수를 적음
        # 판정의 수와 점검표의 수를 더하면 전체
        assert sum(st.count(k) for k in ("fail", "review", "manual", "pass", "na", "pending", "running", "error")) == len(engine.items) == st.count("all")
        assert st.left() == st.summary["manual_list"]["left"] == 3 and st.count("pending") == st.summary["results"]["counts"]["pending"]
        sh.go(OVERVIEW)
        assert re.search(r"수동 점검표 +3 +3개 남음", screen(app)) and re.search(r"분류 .* 점검표 ", screen(app))
        results = st.summary["results"]["total"]                             # 대시보드와 status 가 적는 수. 점검표의 항목까지 세어 더 큰 수를 적던 것
        assert results == len(engine.items) - 3 and re.search(rf"항목 +{results}개 중 \d+개 적용", screen(app)) and f"결과 {results}개, 점검표 3개" in screen(app)
        assert "수동 점검표 3" in box(app, VULNS)                              # 접힌 칸
        sh.page.focus = 0
        await pilot.press("end", "enter")                                    # 개요의 줄은 점검표를 엶
        assert sh.at == VULNS and page.kind == "manual"
        assert next(c for c in sh.commands() if c.name == "수동 점검표").about.startswith("3개 중 3개 남음")


async def test_verdicts_on_checklist_items_stay_there_unless_they_are_findings():
    """양호와 해당없음은 점검표에 확인한 것으로 남고, 취약은 결과로 옮겨진다."""
    async with checklist_app((180, 50)) as (engine, app, pilot):
        sh, page, st = app.shell, app.shell.pages[VULNS], app.state
        sh.jump({"tab": "items", "status": "manual"})
        await pilot.press("g")
        await wait_until(lambda: "점검표 2개 남음" in footer(app))
        assert st.status(st.items["STORAGE-02"]) == "pass" and st.locked(st.items["STORAGE-02"]) and st.left() == 2
        assert listed(app) == ["STORAGE-02", "STORAGE-03", "PLATFORM-01"] and page.sel == "STORAGE-02"      # 다른 항목을 고를 때까지는 제자리
        assert "수동 점검표 2" in box(app, VULNS).splitlines()[0]
        assert st.count("pass") == 0 and "확인을 마쳐 점검표에 결과로 남음" in flat_text(detail(app, "STORAGE-02"))
        await pilot.press("down")                                            # 이어서 다음 항목을 확인. 확인한 것은 아래로
        assert page.sel == "STORAGE-03" and listed(app) == ["STORAGE-03", "PLATFORM-01", "STORAGE-02"]
        page.choose("PLATFORM-01")
        assert any(re.search(r"확인함 +1 *$", row) for row in box(app, VULNS).splitlines())
        await pilot.press("n")
        await wait_until(lambda: "점검표 1개 남음" in footer(app))
        page.choose("STORAGE-03")
        await pilot.press("v")
        await wait_until(lambda: "점검표에서 결과로 옮김" in footer(app))
        assert "STORAGE-03" in listed(app)                                   # 다른 항목을 고를 때까지는 보임
        assert st.count("fail") == 1 and st.count("manual") == 2 and st.left() == 0
        assert "점검표" not in detail(app, "STORAGE-03")
        await pilot.press("z")                                               # 되돌리면 다시 점검표로
        await wait_until(lambda: st.listed(st.items["STORAGE-03"]) and st.left() == 1, 10)
        page.show("manual")
        assert "STORAGE-03" in listed(app)
        sh.jump({"tab": "items", "id": "PLATFORM-01"})                       # 근거나 명령에서 넘어오면 점검표를 엶
        assert page.kind == "manual" and page.sel == "PLATFORM-01"


@pytest.fixture
def long_list() -> dict[str, Any]:
    """항목 64개를 점검표에 둔 스냅샷."""
    return filled()


@pytest.mark.parametrize("size", [(180, 50), (80, 24)])
async def test_64_checklist_items_start_with_those_that_have_leads(size, long_list):
    """점검표가 길어도 단서가 있는 항목이 맨 앞, 다음이 분류별, 확인한 것이 끝. 단서의 개수와 근거 행이 보이고 개요의 수를 더하면 전체이다."""
    snap = long_list
    async with open_app(ScriptedClient(snap), size) as (app, pilot):
        sh, page, st = app.shell, app.shell.pages[VULNS], app.state
        sh.jump({"tab": "items", "status": "manual"})
        manual = [i for i in snap["items"] if i["lane"] == "manual"]
        done = [i["id"] for i in manual if i["state"]["status"] in ("pass", "na")]
        leads = [i["id"] for i in manual if i["finding_count"] and i["id"] not in done]
        rest = [i["id"] for i in manual if i["id"] not in done + leads]
        assert listed(app)[:len(leads + rest)] == leads + rest and sorted(listed(app)[len(leads + rest):]) == sorted(done)
        assert sum(st.count(k) for k in ("fail", "review", "manual", "pass", "na", "pending", "running", "error")) == len(snap["items"]) == st.count("all")
        assert (st.left(), st.hinted()) == (len(leads + rest), len(leads)) and st.left() == snap["summary"]["manual_list"]["left"]
        rows = [line.strip("│ ") for line in box(app, VULNS).splitlines()]
        assert re.fullmatch(rf"자동으로 찾은 단서 있음 +{len(leads)}", rows[1]) and re.search(rf"^{leads[0]} .* 단서 2$", rows[2])
        assert f"수동 점검표 {st.left()}" in rows[0]
        first = snap["items"][[i["id"] for i in snap["items"]].index(leads[0])]
        text = flat_text(detail(app, leads[0]))
        assert f"자동으로 찾은 단서 {first['finding_count']}건" in text and "도구가 판단할 수 없어 직접 확인하는 항목" in text
        await pilot.press("end")
        assert page.sel == listed(app)[-1] in done                           # 끝까지 옮겨 갈 수 있음
        if size[0] > 100:
            sh.go(OVERVIEW)
            text = screen(app)
            assert re.search(rf"수동 점검표 +{len(manual)} +{st.left()}개 남음", text) and re.search(rf"단서 있음 +{len(leads)}\b", text)
            assert f"결과 {len(snap['items']) - len(manual)}개, 점검표 {len(manual)}개" in text


def flat_text(text: str) -> str:
    return re.sub(r"\s+", " ", text)


async def test_an_old_server_without_lanes_shows_every_item_as_a_result():
    async with open_app(ScriptedClient(crafted_snapshot())) as (app, pilot):
        page = app.shell.pages[VULNS]
        for i in app.state.items.values():
            i.pop("lane", None)
        assert "manual" not in page.views and app.state.left() == 0 and sum(app.state.count(k) for k in ("fail", "review", "pass", "na", "pending")) == len(app.state.items)


async def test_searches_without_a_result_are_one_dim_line():
    """나온 것이 없는 검색은 근거도 점검 결과도 아니다. 무엇을 찾아보았는지만 흐린 한 줄로 적는다."""
    snap = p12_snapshot()
    results = item_of(snap)["state"]["results"]
    results["source.grep"].update(status="review", summary="패턴 일치 없음 → 직접 확인", evidence=[], quiet=True)
    other = item_of(snap, "STORAGE-02")
    other["state"].update(status="review", results={"adb.sqlite_scan": {"status": "review", "summary": "일치 없음 → 직접 확인", "ts": "2026-11-12T10:01:00+09:00", "evidence": [], "data": {}, "quiet": True}})
    async with open_app(ScriptedClient(snap)) as (app, pilot):
        for iid, name in (("STORAGE-01", "소스 코드 검색"), ("STORAGE-02", "기기 DB 읽기")):
            text = detail(app, iid)
            assert text.count("찾았으나 나오지 않은 것 1개") == 1 and f"찾았으나 나오지 않은 것 1개 ({name})" in text, iid
            assert "일치 없음" not in text and f"발견 없음: {name}" not in text and text.count(name) == 1, iid
        page = app.shell.pages[VULNS]
        item = app.state.items["STORAGE-02"]
        row = next(line for _, line, *_ in page.sheet(item, "", 120).rows if "찾았으나" in "".join(p[0] for p in line))
        assert {part[1] for part in row if part[0]} == {theme.INK3}


async def test_an_item_left_on_the_checklist_is_worded_as_on_the_dashboard():
    """직접 확인만 남은 항목에서 터미널 화면만 '확인필요', '무슨 취약점인가' 로 적고 왜 위험한지 알려 주지 않던 것."""
    snap = p12_snapshot()
    item = item_of(snap, "STORAGE-02")
    item.update(lane="manual", suspect=False)
    item["state"].update(status="review", results={})
    async with open_app(ScriptedClient(snap)) as (app, pilot):
        page = app.shell.pages[VULNS]
        text = detail(app, "STORAGE-02")
        assert text.index("어떤 문제일 수 있나") < text.index("왜 위험한가") < text.index("확인할 것") and "무슨 취약점인가" not in text
        app.shell.jump({"tab": "items", "id": "STORAGE-02"})
        await pilot.pause()
        assert page.kind == "manual" and "STORAGE-02  남음" in screen(app) and "STORAGE-02  확인필요" not in screen(app)


async def test_scope_picker_narrows_to_a_group_or_platform():
    async with live_app() as (engine, app, pilot):
        page = app.shell.page

        async def scope(word: str) -> list[str]:
            await pilot.press("a")
            app.shell.line.value = word
            await pilot.pause()
            await pilot.press("enter")
            return listed(app)
        assert await scope("저장소") == [i for i, it in engine.items.items() if it.group == "STORAGE"]
        assert page.scope == ("group", "STORAGE") and "범위: 저장소" in box(app, VULNS) and "전체 4" in box(app, VULNS)
        assert await scope("iOS") == [i for i, it in engine.items.items() if "ios" in it.platform]
        assert await scope("모든 항목") == list(engine.items) and page.scope is None


async def test_search_filters_items_and_typing_never_judges():
    async with live_app() as (engine, app, pilot):
        sh = app.shell
        await pilot.press("slash")
        assert app.focused is sh.line and "찾기" in footer(app)
        await pilot.press(*"resilience")                                     # r e s n c 는 여기서 글자
        assert sh.page.q == "resilience" and listed(app) == ["RESILIENCE-01", "RESILIENCE-02", "RESILIENCE-03"]
        assert all(s.status in (Status.PENDING, Status.NA) for s in engine.states.values())
        await pilot.press("down", "enter")                                   # 찾는 동안에도 고를 수 있고 Enter 는 찾는 말을 남김
        assert app.focused is sh and len(listed(app)) == 3 and sh.page.sel == "RESILIENCE-02"
        await pilot.press("escape")
        assert sh.page.q == "" and len(listed(app)) == len(engine.items)
        await pilot.press("slash")
        sh.line.value = "MASWE-0006"                                         # 기준 번호
        await pilot.pause()
        assert listed(app) == ["STORAGE-02"]
        sh.line.value = "zzzz"
        await pilot.pause()
        assert listed(app) == [] and "맞는 항목 없음" in screen(app)
        await pilot.press("escape")                                          # 입력 중의 Esc 는 찾기를 그만둠
        assert sh.page.q == "" and not sh.asking


async def test_search_reads_the_evidence_and_offers_the_other_views():
    async with open_app(ScriptedClient(p12_snapshot())) as (app, pilot):
        page = app.shell.pages[VULNS]
        app.shell.jump({"tab": "items", "status": "review"})
        page.q = "login.java"
        assert listed(app) == [] and "취약에 1건" in screen(app) and "전체에서 보기" in screen(app)
        await pilot.press("enter")
        assert page.kind == "all" and listed(app) == ["STORAGE-01"]


# ================================================================ 취약점: 비고
async def test_note_is_stored_without_changing_the_verdict():
    async with live_app() as (engine, app, pilot):
        await select(app, pilot, "STORAGE-02")
        await pilot.press("e")
        assert app.focused is app.shell.line and "STORAGE-02 비고" in footer(app)
        await pilot.press(*"note123", "enter")
        await pilot.pause()
        st = engine.states["STORAGE-02"]
        assert st.note == "note123" and st.status == Status.PENDING and st.locked is False
        assert app.focused is app.shell and "비고" in detail(app, "STORAGE-02") and "note123" in detail(app, "STORAGE-02")
        await engine.set_status("STORAGE-02", None, "첫 줄\n둘째 줄", by="test")
        await wait_until(lambda: "둘째 줄" in detail(app, "STORAGE-02"))
        await pilot.press("e")
        assert app.shell.line.value == "첫 줄 ⏎ 둘째 줄"                          # 줄바꿈은 표시로 보이고 저장하면 되살아남
        await pilot.press("end", "x", "enter")
        await pilot.pause()
        assert st.note == "첫 줄\n둘째 줄x"
        await pilot.press("e")
        app.shell.line.value = ""
        await pilot.press("enter")
        await pilot.pause()
        assert st.note == "" and "비고 지움" in footer(app)


async def test_escape_cancels_the_note():
    async with live_app() as (engine, app, pilot):
        await select(app, pilot, "STORAGE-02")
        for stop in ("escape", "ctrl+c"):
            await pilot.press("e", *"abc", stop)
            await pilot.pause()
            assert not app.shell.asking and app.focused is app.shell and engine.states["STORAGE-02"].note == ""


async def test_an_automatic_summary_is_not_offered_as_the_note():
    snap = p12_snapshot()
    item_of(snap)["state"].update(note="[source.grep] 요약", auto_summary="[source.grep] 요약", note_manual=False)
    async with open_app(ScriptedClient(snap)) as (app, pilot):
        await select(app, pilot, "STORAGE-01")
        await pilot.press("e")
        assert app.shell.line.value == ""


# ================================================================ 취약점: 내용
async def test_detail_shows_standards_checks_and_procedure():
    async with live_app() as (engine, app, pilot):
        snap, item = engine.snapshot(), engine.items["STORAGE-01"]
        text = detail(app, "STORAGE-01")
        assert item.title in text and "STORAGE-01" in screen(app)
        for sid in (item.maswe[0], *item.mastg, "M9"):
            assert flat(sid + snap["standards"][sid]["title"]) in flat(text), sid
        assert item.masvs in text and "COMMON-02" in text and "점검 절차" in text
        assert "source.grep, 한 번" in text and "결과 없음" in text
        assert "내 판정" not in text and "점검한 파일" in text and "없음, 정적 점검을 하지 않음" in text
        text = detail(app, "STORAGE-04")
        assert "adb.logcat_sensitive, 5초마다" in text and "다음 자동 점검" in text and "MASTG-TEST-0203" in text


async def test_a_fixed_item_shows_hold_instead_of_a_countdown():
    """고정한 항목은 예약 시각이 남아 있어도 주기 점검이 돌지 않으므로 남은 시간 대신 보류를 적는다 (대시보드와 같은 해석)."""
    async with live_app() as (engine, app, pilot):
        await select(app, pilot, "STORAGE-04")
        assert "다음 자동 점검" in detail(app, "STORAGE-04") and "보류" not in detail(app, "STORAGE-04")
        await pilot.press("g")
        await pilot.pause()
        assert "주기 점검 보류 (판정 고정)" in detail(app, "STORAGE-04") and "다음 자동 점검" not in detail(app, "STORAGE-04")


async def test_the_countdown_goes_down_without_events():
    snap = p12_snapshot()
    item_of(snap, "STORAGE-04")["next_run"] = 30
    async with open_app(ScriptedClient(snap)) as (app, pilot):
        item = app.state.items["STORAGE-04"]
        assert app.state.remaining(item) == 30
        app.state._received["STORAGE-04"] -= 12
        assert app.state.remaining(item) == 18 and "18초 뒤" in detail(app, "STORAGE-04")


async def test_detail_reads_from_what_and_why_to_the_fix():
    """점검자가 읽는 순서: 무엇이, 왜, 근거, 악용, 피해, 고치는 방법, 재확인. 점검 도구의 기록은 그 아래."""
    async with open_app(ScriptedClient(p12_snapshot())) as (app, pilot):
        text = detail(app, "STORAGE-01")
        order = ["무슨 취약점인가", "왜 취약한가", "이 앱에서 찾은 근거", "어떻게 악용되나", "예상 피해", "고치는 방법", "다시 확인하는 방법", "지정한 증적", "기준", "자동 점검",
                 "후킹 관찰", "트래픽 관찰", "증적 파일", "점검한 파일", "자동 요약", "점검 시각", "이력"]
        at = [text.index(f"\n{name}  ") if name != "이 앱에서 찾은 근거" else text.index(name) for name in order]
        assert at == sorted(at), order
        assert "putString(\"token\", t)" in text and "Login.java 12줄" in text


async def test_detail_shows_inputs_files_data_summary_and_history():
    async with open_app(ScriptedClient(p12_snapshot())) as (app, pilot):
        text = detail(app, "STORAGE-01")
        for name, path in (("source_dir", "/work/decompiled"), ("manifest", "/work/decompiled/AndroidManifest.xml"), ("apk", "/work/apk/base.apk")):
            assert re.search(rf"{name}\s+{re.escape(path)}\n", text)
        assert not re.search(r"^\s*(ipa|app_dir) ", text, re.M)                    # 없는 입력은 줄을 만들지 않음
        assert "증적 1줄, data: counts={\"SharedPreferences 민감 키 저장\":2}, scanned=120, truncated=False, names=[n0, n1, n2, n3, n4, n5 외 2건]" in text
        assert flat("증적 1줄, data: path=/ev/screenshots/shot.png, kept=1, files=1개") in flat(text)
        assert "screenshots/shot.png (adb.screenshot)" in text
        assert "점검자 메모: 토큰 평문 확인" in text and "[source.grep] 민감 키 저장 2건 → 평문 저장 노출" in text
        for row in ("취약  자동 판정, auto(startup)", "취약  판정 확정, tui", "취약  비고, tui  점검자 메모", "확인필요  수동 판정, cli", "취약  legacy  구 형식"):
            assert row in text, row


async def test_detail_marks_support_only_and_stale_rows():
    """보조 근거의 양호와 이전 빌드, 이전 판정 기준의 결과는 이름 옆에 그 사실을 적는다."""
    snap = p12_snapshot()
    results = item_of(snap)["state"]["results"]
    results["source.grep"].update(status="pass", data={"support_only": True})
    results["adb.screenshot"]["data"]["support_only"] = True                      # 양호가 아닌 결과의 표시는 무시
    async with open_app(ScriptedClient(snap)) as (app, pilot):
        text = detail(app, "STORAGE-01")
        assert "source.grep, 한 번  양호 (보조)" in text and text.count("(보조)") == 1
        results["source.grep"].update(stale="이전 판정 기준 결과")
        results["adb.screenshot"].update(status="fail", stale="이전 빌드 결과")
        text = detail(app, "STORAGE-01")
        assert "양호 (보조, 이전 판정 기준 결과)" in text and text.count("취약 (이전 빌드 결과)") == 1


async def test_detail_tells_the_last_run_apart_from_the_last_verdict():
    """R2-03: 결과가 같으면 판정 시각이 그대로이므로 마지막 점검 시각을 함께 적는다."""
    snap = p12_snapshot()
    item_of(snap)["state"].update(updated_at="2026-11-12T10:06:00+09:00", evaluated_at="2026-11-12T10:31:07+09:00")
    item_of(snap, "STORAGE-02")["state"].update(updated_at="2026-11-12T10:06:00+09:00", evaluated_at=None)
    async with open_app(ScriptedClient(snap)) as (app, pilot):
        assert "판정 2026-11-12 10:06:00 (" in detail(app, "STORAGE-01") and "마지막 점검 2026-11-12 10:31:07" in detail(app, "STORAGE-01")
        assert "마지막 점검" not in detail(app, "STORAGE-02")
        app.shell.go(OVERVIEW)
        assert re.search("점검 +2026-11-12 10:31", box(app))                               # 개요는 모든 항목 가운데 가장 늦은 시각


async def test_not_applicable_and_clean_items_explain_themselves():
    snap = p12_snapshot()
    item_of(snap, "STORAGE-03")["state"].update(status="pass", results={"source.grep": {"status": "pass", "summary": "시크릿 패턴 없음", "evidence": [], "data": {}}})
    item_of(snap, "NETWORK-01")["state"]["status"] = "na"
    async with open_app(ScriptedClient(snap)) as (app, pilot):
        assert "적용하지 않은 이유" in detail(app, "NETWORK-01") and "iOS 전용 항목이라 이번 Android 점검 대상이 아님" in detail(app, "NETWORK-01")
        text = detail(app, "STORAGE-03")
        assert "검사한 것" in text and "소스 코드 검색: 시크릿 패턴 없음" in text and "어떻게 악용되나" not in text


async def test_my_verdict_is_shown_next_to_the_verdict_of_the_tool():
    snap = p12_snapshot()
    item_of(snap)["state"].update(status="pass", note="", note_manual=False)
    async with open_app(ScriptedClient(snap)) as (app, pilot):
        text = detail(app, "STORAGE-01")
        assert "도구 판정 취약, 내 판정 양호" in text and "바꾼 이유를 e 비고에" in text and "왜 취약한가" in text     # 도구가 찾은 근거의 설명은 남김


async def test_exposed_values_are_marked_and_copied_whole():
    snap = p12_snapshot()
    results = item_of(snap)["state"]["results"]
    results["hook.observe"].update(status="fail", evidence=["[10:05:59] 신규 android.app.SharedPreferencesImpl$EditorImpl.putString(user_pw, hunter2!x) [prefs-write]"])
    del results["source.grep"], results["flow.cleartext"]
    async with open_app(ScriptedClient(snap)) as (app, pilot):
        await select(app, pilot, "STORAGE-01")
        text = screen(app)
        y = next(n for n, line in enumerate(text.split("\n")) if "hunter2!x" in line)
        marked = "".join(ch for ch, fg, bg, deco in app.shell.canvas.c[y] if bg == theme.MARK)
        assert marked == "hunter2!x"
        await pilot.press("enter", "y")
        assert app.clipboard == "hunter2!x" and "값 복사함" in footer(app)
        await pilot.press("o")
        assert isinstance(app.shell.over, Viewer) and "점검이 남긴 줄" in screen(app) and "(user_pw, hunter2!x)" in screen(app)
        await pilot.press("escape")
        assert app.shell.over is None


async def test_long_lists_and_values_open_in_full():
    snap = p12_snapshot()
    res = item_of(snap)["state"]["results"]["source.grep"]
    res["evidence"] = [f"[SharedPreferences 민감 키 저장] a/F{n}.java:{n}: putString(\"token{n}\", t)" for n in range(1, 81)]
    res["evidence"][0] = "[SharedPreferences 민감 키 저장] a/F0.java:1: " + "x" * 3000
    async with open_app(ScriptedClient(snap)) as (app, pilot):
        text = detail(app, "STORAGE-01")
        rows = len(app.state.rows(app.state.items["STORAGE-01"]))
        assert rows > 60 and f"이 앱에서 찾은 근거 {rows}건" in text and f"나머지 {rows - 60}건 포함 모두 보기" in text
        assert "전체 3,000자는 o" in text and "x" * 3000 not in flat(text)
        await select(app, pilot, "STORAGE-01")
        await point(app, pilot, "모두 보기")
        await pilot.press("enter")
        assert isinstance(app.shell.over, Viewer) and f"근거 {rows}건" in screen(app)


async def test_evidence_opens_its_place_and_escape_returns():
    snap = p12_snapshot()
    async with open_app(ScriptedClient(snap)) as (app, pilot):
        sh = app.shell
        await select(app, pilot, "STORAGE-01")
        await point(app, pilot, "요청 열기")
        at = sh.page.doc.at
        await pilot.press("enter")
        assert sh.page.title == "트래픽" and "취약점으로: Esc" in footer(app)
        await pilot.press("escape")
        assert sh.at == VULNS and sh.page.sel == "STORAGE-01" and sh.page.doc.at == at and sh.page.focus == 1
        await pilot.press("escape")
        assert sh.page.focus == 0


async def test_source_lines_open_in_the_embedded_mode_only(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "Login.java").write_text("\n".join(f"int line{n};" for n in range(1, 40)), encoding="utf-8")
    async with live_app(source_dir=str(tmp_path)) as (engine, app, pilot):
        client = app.shell.client
        assert (await client.source("a/Login.java")).startswith("int line1;")
        assert await client.source("../" + tmp_path.name + "/none") is None and await client.source(str(ROOT / "README.md")) is None   # 폴더 밖은 열지 않음
        page = app.shell.page
        row = {"check": "source.grep", "status": "fail", "where": "Login.java 12줄", "name": "x", "value": "int line12;", "spans": [], "exposed": False,
               "ref": {"tab": "code", "file": "a/Login.java", "line": 12}, "raw": "raw", "ts": None}
        page.open_code(app.state.items["STORAGE-01"], row)
        await pilot.pause()
        assert isinstance(app.shell.over, Viewer) and "a/Login.java 12줄" in screen(app) and "int line12;" in screen(app)
        app.shell.close()
        page.open_code(app.state.items["STORAGE-01"], {**row, "ref": {"tab": "code", "file": "a/None.java", "line": 1}})
        await pilot.pause()
        assert "점검이 남긴 줄" in screen(app)                                       # 읽을 수 없으면 근거 전체
    assert await tui_client.TuiClient(ScriptedClient({})).source("a/Login.java") is None


async def test_pinning_and_removing_evidence():
    client = ScriptedClient(p12_snapshot())
    client.flows_data = [flow_summary(make_flow(scheme="http", host="cdn.demo.test", path="/config.json", ts=1_700_000_002.0))]
    fid = client.flows_data[0]["id"]
    async with open_app(client) as (app, pilot):
        await wait_until(lambda: app.state.flow_rows)
        await select(app, pilot, "STORAGE-01")
        text = detail(app, "STORAGE-01")
        assert "플로우 f-0123456789ab PUT https://api.demo.test/v1/profile → 200 (프로필 갱신)" in text
        assert "후킹 hk-20260101-000000-4242:3 [custom_demo] putString(auth_token)\n" in text
        await pilot.press("p", *"cdn.demo", "enter", *"why", "enter")
        await pilot.pause()
        assert client.calls[-1] == ("pin_evidence", "STORAGE-01", "flow", fid, "why", "pin")
        page = app.shell.page
        page.focus = 1
        screen(app)
        page.doc.at = next(n for n, (link, *_) in enumerate(page.doc.links) if link.data and link.data.get("ref") == "f-0123456789ab")
        await pilot.press("x")
        assert isinstance(app.shell.over, Confirm) and "프로필 갱신" in screen(app)
        await pilot.press("enter")
        await pilot.pause()
        assert client.calls[-1] == ("pin_evidence", "STORAGE-01", "flow", "f-0123456789ab", None, "unpin")


async def test_live_screenshot_files_from_the_simulation_backend(tmp_path):
    """adb.screenshot 이 증적 폴더에 남긴 파일이 항목의 증적 파일로 보인다."""
    items = [CheckItem(id="S-01", group="S", title="화면 캡처", method="auto", checks=[CheckSpec("adb.screenshot", {"keep": 2})])]
    engine = Engine(Checklist(name="shot-test", version="1", groups=[{"id": "S", "title": "S"}], items=items),
                    Target(platform="android", package="com.example.demoapp", device="demo", evidence_dir=str(tmp_path / "evidence")),
                    run_on_start=False, device_poll=0, watch_inputs=False)
    await engine.start()
    try:
        async with open_app(InProcessClient(engine)) as (app, pilot):
            await select(app, pilot, "S-01")
            await pilot.press("r")
            await wait_until(lambda: "증적 파일" in detail(app, "S-01"))
            text = detail(app, "S-01")
            rel = re.search(r"(screenshots/com\.example\.demoapp_\S+) \(adb\.screenshot\)", text)[1]
            assert (tmp_path / "evidence" / rel).is_file() and "files=1개" in flat(text) and "kept=1" in flat(text)
            assert engine.item_payload("S-01")["files"][0]["url"] == f"/evidence/{rel}"
    finally:
        await engine.stop()


# ================================================================ 실행 상태
_GATE = threading.Event()   # tuitest.block 점검이 끝나기 전에 기다리는 문 (실행 차례를 기다리는 상태를 만들기 위함)


@register("tuitest.block", "테스트 전용: 문이 열릴 때까지 기다린 뒤 review (목록·매핑 data 포함)")
def _tuitest_block(ctx, params):
    _GATE.wait(10)
    return review("게이트 통과 → 수동 확인", ["gate"], names=[f"n{i}" for i in range(9)], nested={"k": [1, 2]}, flag=True)


def test_the_running_stage_is_shown_before_the_verdict():
    st = state.State()

    def phase(status: str, **kw: Any) -> str:
        return theme.look(st.phase({"id": "X", "state": {"status": status}, **kw})).name
    assert phase("fail") == "취약" and phase("fail", running=True) == "점검중"
    assert phase("fail", queued=True) == "대기" and phase("fail", device_wait=True) == "기기 대기"
    assert phase("pass", running=True, queued=True, device_wait=True) == "점검중" and phase("pass", queued=True, device_wait=True) == "대기"
    assert phase("running") == "점검중" and phase("") == "미점검"


async def test_queued_items_show_that_they_wait():
    """max_parallel=1 엔진에서 차례를 기다리는 항목의 실제 자료(queued)로 확인한다. 끝나면 결과 data 와 증적 줄 수가 보인다."""
    _GATE.clear()
    items = [CheckItem(id="Q-01", group="Q", title="첫 항목", method="auto", checks=[CheckSpec("tuitest.block")]),
             CheckItem(id="Q-02", group="Q", title="둘째 항목", method="auto", checks=[CheckSpec("tuitest.block")])]
    engine = Engine(Checklist(name="queued-test", version="1", groups=[{"id": "Q", "title": "Q"}], items=items),
                    Target(platform="android", package="com.example.demoapp", device="demo"), run_on_start=False, max_parallel=1, device_poll=0, watch_inputs=False)
    await engine.start()
    tasks = [asyncio.create_task(engine.run_item(iid, by="test")) for iid in ("Q-01", "Q-02")]
    try:
        await asyncio.sleep(0.2)
        snap = engine.snapshot()
        assert item_of(snap, "Q-01")["running"] and item_of(snap, "Q-02")["queued"] and snap["summary"]["queued"] == 1
        client = ScriptedClient(snap)
        async with open_app(client) as (app, pilot):
            st = app.state
            assert [st.phase(i) for i in st.items.values()] == ["running", "queued"]
            assert "점검중 1, 대기 1" in box(app)
            text = detail(app, "Q-02")
            assert "실행 차례를 기다리는 중, 직전 판정 미점검" in text and "다음 자동 점검" not in text
            _GATE.set()
            await asyncio.gather(*tasks)
            for iid in ("Q-01", "Q-02"):
                client.push({"type": "item", "ts": snap["ts"], "item": engine.item_payload(iid), "summary": engine.summary()})
            await wait_until(lambda: [st.phase(i) for i in st.items.values()] == ["review", "review"])
            text = detail(app, "Q-02")
            assert "tuitest.block" in text and "기다리는 중" not in text
            assert '증적 1줄, data: names=[n0, n1, n2, n3, n4, n5 외 3건], nested={"k":[1,2]}, flag=True' in text
    finally:
        _GATE.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        await engine.stop()


# ================================================================ 기기 상태, 점검 환경
def flat_words(told: list[tuple[str, str, str]]) -> str:
    """점검 환경 칸의 줄을 이어 붙인 글."""
    return " ".join(text for _, text, _ in told)


async def test_header_follows_the_device_events_of_the_engine():
    """실제 엔진의 기기 감시 경로: 끊기면 사유와 함께 '기기 미연결', 기기 점검 항목은 '기기 대기', 이어지면 되돌아온다."""
    async with live_app((200, 50)) as (engine, app, pilot):
        assert app.state.device_text() == ("시뮬레이션", True)
        await wait_until(lambda: "Pixel 6 (demo), Android 13, SDK 33, userdebug" in environment(app))
        await engine._set_device(False, DETACHED)
        await wait_until(lambda: "기기 미연결" in box(app))
        assert app.state.device_text() == (f"기기 미연결 ({DETACHED})", False)
        assert "시뮬레이션" not in box(app) and "adb get-state" in environment(app)
        app.shell.go(OVERVIEW)
        assert flat(DETACHED) in flat(box(app).replace("│", ""))               # 펼친 칸에는 사유 전체
        app.shell.go(VULNS)
        phase = lambda iid: app.state.phase(app.state.items[iid])              # noqa: E731
        await wait_until(lambda: phase("STORAGE-04") == "device_wait")
        assert phase("RESILIENCE-02") == "device_wait" and phase("STORAGE-01") == "pending"
        text = detail(app, "STORAGE-04")
        assert "기기 연결을 기다리는 중, 연결되면 자동 점검, 직전 판정 미점검" in text
        assert any("기기 연결 해제" in log["msg"] for log in app.state.logs())
        await engine._set_device(True, "ok")
        await wait_until(lambda: "시뮬레이션" in box(app))
        await wait_until(lambda: phase("STORAGE-04") == "pending")
        assert any("기기 연결됨" in log["msg"] for log in app.state.logs())


async def test_device_state_follows_events_and_item_summaries():
    client = ScriptedClient(p12_snapshot())
    async with open_app(client, (200, 50)) as (app, pilot):
        app.shell.go(OVERVIEW)
        assert app.state.device_text() == ("기기 연결됨, Pixel 7", True) and "시뮬레이션" not in screen(app)
        env = environment(app)
        for part in ("Pixel 7, Android 14, SDK 34, user", "base.apk", "2.0.1", "abcdef0123456789" * 4):
            assert part in env, part
        client.push({"type": "device", "device": {"connected": False, "detail": DETACHED, "since": "2026-11-12T10:10:00+09:00"}})
        await wait_until(lambda: flat(f"기기 미연결 ({DETACHED})") in flat(box(app).replace("│", "")))
        client.push({"type": "device", "device": {"connected": True, "detail": "adb -s emulator-5554"},
                     "environment": {"props": {"ro.product.model": "Pixel 8", "ro.build.version.release": "15", "ro.build.version.sdk": "35", "ro.build.type": "user"}}})
        await wait_until(lambda: "Pixel 8, Android 15, SDK 35" in environment(app))
        payload = dict(crafted_snapshot()["items"][0], device_wait=True)       # 항목 이벤트의 합계에 실린 기기 상태
        client.push({"type": "item", "item": payload, "summary": {"device": {"connected": False, "detail": "adb get-state 실패"}}})
        await wait_until(lambda: "기기 미연결 (adb get-state 실패)" in box(app))
        assert app.state.phase(app.state.items["STORAGE-01"]) == "device_wait"


async def test_narrow_header_keeps_the_fact_that_the_device_is_gone():
    snap = p12_snapshot()
    snap["device"] = {"connected": False, "detail": "기기 미연결 또는 상태 비정상 (adb get-state: error: no devices/emulators found)"}
    async with open_app(ScriptedClient(snap), (100, 30)) as (app, pilot):
        app.shell.go(OVERVIEW)
        assert "전체 점검: R" in box(app)
        app.shell.go(VULNS)                                                       # 접힌 칸 한 줄에는 짧은 상태와 앱
        assert "기기 미연결 → com" in box(app) and "no devices" not in box(app)
        assert "no devices/emulators found" in environment(app)                   # 전체 사유는 점검 환경에


async def test_environment_shows_hooks_traffic_and_the_session_warning():
    async with open_app(ScriptedClient(p12_snapshot(warning="캡처 세션 없음 → xraygun flows session start")), dashboard_url="http://127.0.0.1:8841") as (app, pilot):
        env = environment(app)
        for part in ("부착됨, pid 4242, 스크립트 3개, 이벤트 1건", "요청 3건, 세션 cap-demo, 평문 1건, TLS 실패 1건, CA 시스템 저장소",
                     "캡처 세션 없음 → xraygun flows session start", "http://127.0.0.1:8841"):
            assert flat(part) in flat(env), part
        app.shell.go(OVERVIEW)
        assert "점검 환경" in screen(app) and "부착됨" in screen(app)
        app.shell.page.focus = 4
        await pilot.press("enter")
        assert isinstance(app.shell.over, Viewer) and "sha256" in screen(app)


@pytest.mark.parametrize("size", SIZES)
async def test_the_environment_pane_does_not_cut_its_lines(size):
    """개요의 점검 환경은 짧은 글로 적고, 폭을 넘으면 다음 줄로 넘긴다."""
    async with open_app(ScriptedClient(p12_snapshot()), size, dashboard_url="http://127.0.0.1:8841") as (app, pilot):
        app.shell.go(OVERVIEW)
        page = app.shell.page
        page.focus = 4
        text = screen(app)
        if "점검 환경" in text:
            assert "…" not in "".join(row for _, row, _ in page.told) and "요청 3건, 평문 1건, TLS 실패 1건" in flat_words(page.told) and "Pixel 7, Android 14, SDK 34, user" in flat_words(page.told)
            assert all(row in text for _, row, _ in page.told)


async def test_a_dropped_connection_gives_one_korean_reason():
    """서버가 없을 때 라이브러리의 영어 문구가 아니라 어느 요청이든 같은 문구로 알린다."""
    remote = tui_client.TuiClient(WsClient("http://127.0.0.1:1"))
    try:
        for ask in (remote.run_item("STORAGE-01"), remote.flow("f-1"), remote.set_status("STORAGE-01", "fail"), remote.hook_events()):
            with pytest.raises(ServerError, match="^서버 응답 없음"):
                await ask
    finally:
        await remote.close()


async def test_a_new_capture_session_updates_the_ca_label():
    client = ScriptedClient(p12_snapshot())
    async with open_app(client) as (app, pilot):
        assert "CA 시스템 저장소" in environment(app)
        client.push({"type": "flows", "added": [], "stats": {"flows": 12, "tls_failed": 2, "cleartext": 1, "active_session": {"id": "cap-b", "ca_trust": "none"}}})
        await wait_until(lambda: "CA 미설치" in environment(app))
        assert "세션 cap-b" in environment(app) and "CA 시스템 저장소" not in environment(app) and "ca_trust_ko" not in app.state.traffic


async def test_an_old_server_without_the_new_services_still_works():
    """hooks, traffic, stores, dumps 와 새 항목 필드를 싣지 않는 서버."""
    snap = crafted_snapshot()
    for it in snap["items"]:
        for key in ("headline", "risk", "finding_count", "suspect", "order"):
            it.pop(key, None)
    async with open_app(ScriptedClient(snap)) as (app, pilot):
        assert app.state.hooks is None and app.state.traffic is None and app.state.stores is None
        assert "저장소를 읽을 수 없는 서버" in screen(app)                       # 첫 화면
        app.shell.go(OVERVIEW)
        env = environment(app)
        assert "후킹" not in env and "트래픽" not in env and "이 서버는 저장소 읽기를 제공하지 않음" in screen(app)
        text = detail(app, "STORAGE-01")
        assert "후킹 관찰" not in text and "트래픽 관찰" not in text and "지정한 증적" not in text and "내부 저장소 민감 데이터" in text
        for tab in range(8):
            app.shell.go(tab)
            screen(app)


# ================================================================ 개요
async def test_overview_map_moves_and_opens_items():
    async with open_app(ScriptedClient(p12_snapshot())) as (app, pilot):
        sh = app.shell
        sh.go(OVERVIEW)
        assert "분류별 결과" in screen(app) and "먼저 고칠 취약점 1건" in screen(app)
        assert re.search(r"합계 +1 +0 +0 +0 +9", screen(app))                     # 취약, 확인필요, 양호, 해당없음, 미점검
        await pilot.press("tab", "down")                                     # 분류별 결과: 위아래로 분류, 좌우로 판정
        assert sh.page.focus == 1 and sh.page.sel == "PLATFORM"
        await pilot.press("up", "right", "enter")
        assert sh.at == VULNS and sh.page.kind == "fail" and sh.page.scope == ("group", "STORAGE") and listed(app) == ["STORAGE-01"] and "개요로: Esc" in footer(app)
        await pilot.press("escape")
        assert sh.at == OVERVIEW and sh.page.sel == "STORAGE" and sh.page.focus == 1
        await pilot.press("down", "down", "down", "left", "enter")            # 분류 이름에서는 그 분류의 모든 항목
        assert sh.at == VULNS and sh.page.kind == "all" and listed(app) == ["NETWORK-01"]
        await pilot.press("escape", "tab", "enter")                          # 먼저 고칠 취약점
        assert sh.at == VULNS and sh.page.sel == "STORAGE-01"
        await pilot.press("2")
        await press_at(app, pilot, "미점검        ")                                 # 왼쪽 칸의 합계를 두 번 누르면 그 판정의 목록
        assert sh.at == OVERVIEW
        await press_at(app, pilot, "미점검        ")
        assert sh.at == VULNS and sh.page.kind == "pending"


async def test_overview_lists_the_stores_and_says_when_nothing_was_read():
    async with live_app() as (engine, app, pilot):
        st = app.state
        app.shell.go(OVERVIEW)
        ready = lambda: (st.stores or {}).get("state") == "ready" and (st.overview or {}).get("stores")      # noqa: E731
        await wait_until(ready, timeout=30)                                  # 첫 화면인 저장소가 읽기를 시작했음
        st.stores, st.overview = {**st.stores, "state": "idle"}, {**st.overview, "stores": []}
        text = screen(app)
        assert "저장소 읽기" in text and "아직 읽지 않음" in text and "[수동]" in text
        app.shell.page.focus = 3
        await pilot.press("home", "enter")                                   # 읽기 시작. 시뮬레이션 자료를 읽는다
        await wait_until(ready, timeout=30)
        text = screen(app)
        assert "아직 읽지 않음" not in text and re.search(r"SQLite, Room .* \d+행 +\d+개", text)       # 저장된 행 수가 먼저, 표시된 값의 수가 다음
        rows = sum(s["rows"] for s in app.state.overview["stores"])
        assert f"{rows}행, 표시된 값 {app.state.stores['exposed']}개" in text
        await pilot.press("home", "enter")
        assert app.shell.at == STORES and app.shell.back


async def test_a_store_without_marks_is_not_called_free_of_exposure():
    """이름과 형식으로 알아보지 못한 저장소는 노출 없음이 아니라 직접 확인할 곳으로 적고, 누르면 그 저장소를 연다."""
    async with live_app() as (engine, app, pilot):
        sh = app.shell
        sh.go(OVERVIEW)
        engine.stores.refresh()
        await wait_until(lambda: (app.state.stores or {}).get("state") == "ready" and (app.state.overview or {}).get("stores"), timeout=30)
        for size in SIZES:
            await pilot.resize_terminal(*size)
            for _ in range(5):                                               # 늦게 온 저장소 목록이 그리는 사이에 바꿔 놓으면 다시 넣음
                stores = app.state.overview["stores"]
                if stores[-1]["id"] != "quiet":
                    stores.append({**stores[0], "id": "quiet", "name": "QuietStore", "exposed": 0, "rows": 3, "files": [], "labels": [], "manual": ""})
                sh.page.focus = 3
                await pilot.press("end")
                text = screen(app)
                if "QuietStore" in text:
                    break
            line = next(row for row in text.splitlines() if "QuietStore" in row)
            assert "3행" in line and ("자동 표시 없음, 직접 확인" in line) == (size[0] <= 120) and "노출 없음" not in text, size       # 좁은 칸에서는 이름과 행 수만
        await pilot.press("enter")
        assert sh.at == STORES and sh.back


async def test_a_store_read_failure_is_told_on_the_overview():
    snap = p12_snapshot()
    snap["stores"] = {"state": "error", "error": "기기 연결 끊김", "exposed": 0, "rev": 1}
    async with open_app(ScriptedClient(snap)) as (app, pilot):
        app.shell.go(OVERVIEW)
        await wait_until(lambda: app.state.overview_error)
        assert "읽지 못함: 이 접속에서는 쓸 수 없는 기능" in screen(app)             # 저장소 요청을 모르는 접속


# ================================================================ 이벤트, 실행 기록
async def test_hook_events_notices_and_the_records_window():
    client = ScriptedClient(p12_snapshot())
    async with open_app(client, (200, 50)) as (app, pilot):
        sh, st = app.shell, app.state
        # 후킹 상태가 바뀔 때만 알린다
        detached = p12_hooks(state="detached", detail="com.example.demoapp pid 4242 (attach) 분리").status()
        client.push({"type": "hook", "hook": detached})
        await wait_until(lambda: "분리됨" in box(app, HOOKS))
        assert st.local_notices[-1]["msg"] == "후킹 세션 분리됨: com.example.demoapp pid 4242 (attach) 분리" and st.local_notices[-1]["level"] == "warn"
        n = len(st.local_notices)
        client.push({"type": "hook", "hook": detached})
        ev = make_hook_event(seq=11, ts=1_700_000_000_000.0, script="crypto_params_android", items=["CRYPTO-01"]).to_dict()
        client.push({"type": "hook_events", "events": [ev, {"kind": "summary", "dropped": 1}]})
        row = flow_summary(make_flow(scheme="http", host="cdn.demo.test", path="/config.json", ts=1_700_000_002.0))
        client.push({"type": "flows", "added": [row], "stats": {"flows": 4, "tls_failed": 1, "cleartext": 2, "active_session": None,
                                                                "warning": "캡처 세션 없음 → xraygun flows session start"}})
        await wait_until(lambda: len(st.flow_rows) == 1 and len(st.hook_events) == 2)
        assert len(st.local_notices) == n                                     # 같은 상태, 이벤트, 플로우는 알림이 아님
        assert "요청 4건" in environment(app) and "세션 없음" in environment(app) and "xraygun flows session start" in environment(app)
        await pilot.press("L")
        assert isinstance(sh.over, Records)
        text = screen(app)
        assert "후킹 세션 분리됨" in text and "crypto_params_android" not in text
        await pilot.press("right")
        text = screen(app)
        assert "crypto_params_android 증적 javax.crypto.Cipher.getInstance(AES) → Cipher(AES/ECB/PKCS5Padding) [cipher," in text and "ecb-default] → CRYPTO-01" in text
        assert "[--:--:--] 후킹 이벤트 1건 생략 (배치 상한)" in text and "cdn.demo.test" not in text
        client.push({"type": "hook_events", "events": [make_hook_event(seq=12, ts=1_700_000_000_000.0, script="crypto_params_android", api="late.call").to_dict()]})
        await wait_until(lambda: "late.call" in screen(app))                  # 열어 둔 동안에도 이어짐
        await pilot.press("right")
        assert "HTTP GET cdn.demo.test/config.json → 200 평문 귀속=높음 [cleartext]" in screen(app)
        await pilot.press("escape")
        assert sh.over is None


async def test_empty_records_say_what_to_do_next():
    async def seen(snap: dict[str, Any]) -> tuple[str, str]:
        async with open_app(ScriptedClient(snap), (200, 50)) as (app, pilot):
            await pilot.press("L", "right")
            hooks = screen(app)
            await pilot.press("right")
            return hooks, screen(app)
    hooks, flows = await seen(p12_snapshot())
    assert "후킹 이벤트 없음 → 앱 기능 수행 후 확인" in hooks and "플로우 없음 → 프록시 애드온 연결(xraygun proxy addon-path)" in flows
    hooks, flows = await seen(crafted_snapshot())
    assert "후킹 서비스 비활성 (hooks.enabled: false)" in hooks and "트래픽 분석 비활성 (traffic.enabled: false)" in flows


async def test_empty_hook_text_follows_the_state_of_the_service():
    """U1: 부착 전이나 분리 상태에서는 '앱 기능 수행' 이 아니라 그 상태를 푸는 다음 일을 적는다."""
    snap = p12_snapshot()
    snap["hooks"] = FakeHooksService(scripts=[make_script(name="custom_demo", mode="custom", origin="project", items=["STORAGE-01"])], events=[], state="idle").status()
    client = ScriptedClient(snap)
    async with open_app(client, (200, 50)) as (app, pilot):
        await pilot.press("L", "right")
        assert "후킹 이벤트 없음 → 부착 전 (후킹 탭의 a 키 또는 xraygun hooks attach)" in screen(app)
        detached = FakeHooksService(scripts=[], events=[], state="detached").status()
        detached["detached"] = {"reason": "device-lost", "reason_ko": "기기 미검출 (ZZZNOSUCH) → adb devices 로 확인", "crash": None, "ts": "2026-11-17T16:38:49+00:00"}
        client.push({"type": "hook", "hook": detached})
        await wait_until(lambda: app.state.hooks["state"] == "detached")
        text = "후킹 이벤트 없음 → 분리됨 (기기 미검출 (ZZZNOSUCH) → adb devices 로 확인), 부착 재시도"
        assert flat(text) in flat(detail(app, "STORAGE-02"))
        assert "앱 기능 수행" not in detail(app, "STORAGE-02").split("후킹 관찰")[1].split("트래픽 관찰")[0]


async def test_observed_hook_events_replace_the_stored_lines():
    client = ScriptedClient(p12_snapshot())
    async with open_app(client) as (app, pilot):
        text = detail(app, "STORAGE-01")
        assert flat("[custom_demo] [10:05:59] 신규 android.app.SharedPreferencesImpl$EditorImpl.putString(auth_token) [prefs-write]") in flat(text)
        assert flat("[flow.cleartext] [10:05:58] 신규 HTTP GET http://cdn.demo.test:80/config.json → 200 | cleartext") in flat(text)
        assert "hook.observe, 20초마다" in text and "flow.cleartext, 30초마다" in text
        ev = make_hook_event(seq=21, ts=1_700_000_000_000.0, script="custom_demo", items=["STORAGE-01"], api="prefs.putString", args=["pin_code"], ret=None).to_dict()
        other = make_hook_event(seq=22, ts=1_700_000_000_000.0, script="crypto_params_android", items=["CRYPTO-01"]).to_dict()
        client.push({"type": "hook_events", "events": [ev, other]})
        await wait_until(lambda: "putString(pin_code)" in detail(app, "STORAGE-01"))
        part = detail(app, "STORAGE-01").split("후킹 관찰")[1].split("트래픽 관찰")[0]
        assert "[10:05:59] 신규" not in part and "CRYPTO-01" not in part


async def test_recent_events_are_fetched_after_connecting():
    client = ScriptedClient(p12_snapshot())
    client.hook_events_data = [make_hook_event(seq=21, ts=1_700_000_000_000.0, script="crypto_params_android", items=["CRYPTO-01"]).to_dict()]
    client.flows_data = [flow_summary(make_flow(scheme="http", host="cdn.demo.test", path="/config.json", ts=1_700_000_002.0)),
                         flow_summary(make_flow(host="old.demo.test", path="/first", ts=1_700_000_001.0))]                     # 서버는 최근 것부터 준다
    async with open_app(client) as (app, pilot):
        await wait_until(lambda: len(app.state.hook_events) == 1 and len(app.state.flow_rows) == 2)
        assert ("hook_events", None, None, 0, 200) in client.calls and ("flows", {"limit": 200}) in client.calls
        assert [r["host"] for r in app.state.flow_rows] == ["old.demo.test", "cdn.demo.test"]                                 # 오래된 것부터 쌓음


# ================================================================ 접속: 재접속, 기록
class FlakyClient(ScriptedClient):
    """첫 연결은 snapshot 직후 끊기고, 두 번째 연결부터 엔진의 이벤트를 그대로 보낸다."""

    description = "flaky"

    def __init__(self, engine: Engine) -> None:
        super().__init__({})
        self.engine, self.connections = engine, 0

    async def events(self):
        self.connections += 1
        yield self.engine.snapshot()
        if self.connections == 1:
            raise ConnectionError("stream closed")
        q = self.engine.subscribe()
        try:
            while True:
                yield await q.get()
        finally:
            self.engine.unsubscribe(q)


async def test_reconnects_and_keeps_its_own_notices():
    """UI-12: 다시 받은 스냅샷이 로그를 새로 채워도 '연결 끊김' 같은 자체 기록은 시각순으로 남는다 (최근 LOCAL_NOTICE_LIMIT 건)."""
    assert XraygunApp.reconnect_delay == 2.0
    engine = make_engine()
    await engine.start()
    client = FlakyClient(engine)
    app = XraygunApp(client)
    app.reconnect_delay = 1.1                                              # 기록의 시각은 초 단위라 순서를 보려면 1초를 넘긴다
    try:
        async with app.run_test(size=SIZE):
            await wait_until(lambda: "연결 끊김 (1.1초 후 재접속)" in box(app))
            assert "전체 점검: R" not in box(app)
            await wait_until(lambda: client.connections >= 2 and app.shell.connected)
            assert app.shell.connection == "연결됨 (flaky)" and "전체 점검: R" in box(app)
            await engine.set_status("STORAGE-02", "fail", None, by="test")
            await wait_until(lambda: app.state.status(app.state.items["STORAGE-02"]) == "fail")
            notices = [n for n in app.state.local_notices if "끊김" in n["msg"]]
            assert len(notices) == 1 and notices[0]["level"] == "warn"
            assert notices[0]["msg"].startswith("이벤트 스트림 연결 끊김: stream closed → 1.1초 후 재접속")
            msgs = [log["msg"] for log in app.state.logs()]
            idx = next(i for i, m in enumerate(msgs) if "이벤트 스트림 연결 끊김" in m)
            later = next(i for i, m in enumerate(msgs) if "STORAGE-02" in m and "취약" in m)
            assert 0 < idx < later and sum("이벤트 스트림 연결 끊김" in m for m in msgs) == 1        # 서버 기록이 먼저, 재접속 뒤의 기록이 그다음
            for i in range(state.LOCAL_NOTICE_LIMIT + 5):
                app.state.note(f"기록 {i}")
            assert [n["msg"] for n in app.state.local_notices][:: state.LOCAL_NOTICE_LIMIT - 1] == ["기록 5", f"기록 {state.LOCAL_NOTICE_LIMIT + 4}"]
    finally:
        await engine.stop()


async def test_a_stream_that_simply_ends_is_reopened():
    class Ends(ScriptedClient):
        async def events(self):
            self.calls.append(("events",))
            yield self.snapshot_data
    client = Ends(crafted_snapshot())
    app = XraygunApp(client)
    app.reconnect_delay = 0.1
    async with app.run_test(size=SIZE):
        await wait_until(lambda: client.calls.count(("events",)) >= 2)
        assert any("이벤트 스트림 종료" in n["msg"] for n in app.state.local_notices)


def test_run_tui_is_callable():
    assert callable(run_tui)


# ================================================================ 요청 창구 (client.TuiClient)
async def test_both_modes_answer_the_same_store_and_dump_requests():
    """단독 실행(프로세스 안의 엔진)과 원격 접속이 같은 라우트를 부르므로 답과 거부 문구가 같다."""
    engine = make_engine()
    await engine.start()
    remote = WsClient("http://127.0.0.1:1")
    await remote._http.aclose()
    remote._http = httpx.AsyncClient(transport=httpx.ASGITransport(create_app(engine, manage_lifecycle=False)), base_url="http://127.0.0.1")
    embedded = tui_client.TuiClient(InProcessClient(engine))
    try:
        await embedded.read_stores()
        for _ in range(200):
            if (await embedded.stores())["state"] == "ready":
                break
            await asyncio.sleep(0.05)
        for c in (embedded, tui_client.TuiClient(remote)):
            data = await c.stores()
            table = next(t for s in data["stores"] for f in s["files"] for t in f["tables"] if t["exposed"])
            page = await c.table(table["id"], exposed=True, limit=5)
            assert page["rows"] and (await c.cell(table["id"], page["rows"][0]["n"], 0)) and (await c.export_table(table["id"])).startswith(b"\xef\xbb\xbf")
            assert (await c.search_stores("P@ss")) and (await c.manual()) and "dumps" in await c.dumps()
            for bad in (c.table("none:0"), c.dump("none"), c.start_dump(kind="none")):
                with pytest.raises(ServerError) as e:
                    await bad
                assert re.search("[가-힣]", str(e.value))
    finally:
        await embedded.close()
        await remote.close()
        await engine.stop()


async def test_requests_fail_with_a_reason_when_the_server_is_gone():
    remote = tui_client.TuiClient(WsClient("http://127.0.0.1:1"))
    try:
        with pytest.raises(ServerError, match="서버 응답 없음"):
            await remote.stores()
        with pytest.raises(ServerError, match="서버 응답 없음"):
            await remote.export_table("a:0")
    finally:
        await remote.close()
    with pytest.raises(ServerError, match="이 접속에서는 쓸 수 없는 기능"):
        await tui_client.TuiClient(ScriptedClient({})).stores()


# ================================================================ 내장 엔진과 서버의 수명
async def test_embedded_engine_lifecycle():
    engine = make_engine()
    async with open_app(InProcessClient(engine), engine=engine) as (app, pilot):
        assert engine._started is True and engine._stopping is False
        await pilot.press("ctrl+c")                                          # 습관으로 누르기 쉬운 키라 끝내지 않고 알린다
        assert "끝내기는 q" in footer(app) and engine._stopping is False
        await pilot.press("q")
        await wait_until(lambda: app.return_code is not None)                # 엔진을 멈춘 뒤에 종료 코드가 정해진다
        assert engine._stopping is True
    assert app.return_code == 0


async def test_embedded_quit_action_from_outside_message_loop():
    """action_quit 을 직접 호출해도 (외부 task) 교착 없이 종료."""
    engine = make_engine()
    async with open_app(InProcessClient(engine), engine=engine) as (app, pilot):
        await asyncio.wait_for(app.action_quit(), timeout=10)
        assert engine._stopping is True


async def test_embedded_engine_stops_on_unmount():
    engine = make_engine()
    async with open_app(InProcessClient(engine), engine=engine):
        assert engine._started is True
    assert engine._stopping is True


async def test_quit_works_in_a_window_that_is_too_small():
    engine = make_engine()
    async with open_app(InProcessClient(engine), (50, 10), engine=engine) as (app, pilot):
        await pilot.press("q")
        await wait_until(lambda: app.return_code is not None)
        assert engine._stopping is True
    assert app.return_code == 0


async def test_embedded_server_bind_failure_keeps_tui_running():
    """대시보드 포트가 사용 중이면 uvicorn 은 sys.exit(3) 으로 끝난다. 화면은 실패를 알리고 계속 동작하며 q 로 정상 종료된다."""
    blocker = socket.socket()
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    port = blocker.getsockname()[1]
    engine = make_engine()
    server = make_uvicorn_server(create_app(engine, manage_lifecycle=False), "127.0.0.1", port)
    try:
        async with open_app(InProcessClient(engine), engine=engine, server=server, dashboard_url=f"http://127.0.0.1:{port}") as (app, pilot):
            await wait_until(lambda: app.shell.server_failed, timeout=15)
            await pilot.pause()
            assert engine._started is True and engine._stopping is False
            assert "대시보드 시작 실패" in box(app) and f"127.0.0.1:{port}" in app.state.local_notices[-1]["msg"]
            assert "시작 실패, 이 화면만 동작" in environment(app)
            await pilot.press("q")
            await wait_until(lambda: app.return_code is not None)
            assert engine._stopping is True
    finally:
        blocker.close()
    assert app.return_code == 0


async def test_embedded_server_sigterm_exit_closes_tui_with_143():
    """start 의 SIGTERM (FINAL-FIX-1 잔여 1 의 start 쪽): uvicorn 이 정상 종료 후 다시 보낸 SIGTERM 을 cli._sigterm_as_exit 가 SystemExit(143)으로
    바꿔 내장 서버 작업으로 올려 보낸다. 이를 시작 실패(대시보드 없이 계속)로 처리하던 경로 대신 화면을 종료 코드 143 으로 닫고 엔진을 정리한다."""
    class SigtermServer:
        config = type("Cfg", (), {"host": "127.0.0.1", "port": 0})()
        should_exit = False

        async def serve(self):
            await asyncio.sleep(0.2)
            raise SystemExit(SIGTERM_EXIT_CODE)

    engine = make_engine()
    app = XraygunApp(InProcessClient(engine), engine=engine, server=SigtermServer(), dashboard_url="http://127.0.0.1:0")
    async with app.run_test(size=SIZE):
        await wait_until(lambda: app.return_code is not None, timeout=15)
    assert SIGTERM_EXIT_CODE == 143 and app.return_code == 143
    assert app.shell.server_failed is False and not any("시작 실패" in n["msg"] for n in app.state.local_notices)
    assert engine._stopping is True


# ================================================================ 앱이 만든 글: 제어 문자, 마크업
HOSTILE = "k\x1b]0;PWNED\x07\x1b[2J\x9b31m\u202e"


def test_lines_escape_terminal_control_characters():
    line = lines.hook_event_line({"kind": "evidence", "ts": 1, "script": "s\x1b[2J", "api": "a\x1b]8;;x", "args": [HOSTILE], "tags": ["t\x1b"]})
    assert not re.search("[\x1b\x9b\u202e]", line) and "\\x1b]0;PWNED" in line
    row = lines.flow_line({"kind": "http", "ts": 1, "method": "GET", "host": "h\x1b[2J", "path": "/p\x1b", "tags": ["x\x9b"]})
    assert not re.search("[\x1b\x9b]", row) and "\\x1b[2J" in row
    assert widgets.clean("정상 줄") == "정상 줄" and widgets.clean("a\x1b[2Jb\nc") == "a\\x1b[2Jb\nc"
    assert widgets.clean("a\u2028b\u2029c\xad\u061c\U000e0041") == "a\\u2028b\\u2029c\\u00ad\\u061c\\ue0041"      # 줄 구분 문자와 보이지 않는 글자
    canvas = widgets.Canvas(20, 1)
    canvas.put(0, 0, "a\nb\tc\x1b\u200bd")
    assert canvas.text() == "ab  c\\x1b\\u200bd" and not re.search("[\n\t\x1b\u200b]", canvas.text())


async def test_app_data_never_reaches_the_terminal_raw():
    """앱이 정하는 모든 글(이름, 값, 비고, 로그, 이벤트, 플로우, 패키지, 기기 이름)에 제어 문자와 마크업을 넣고 모든 탭과 창을 그린다."""
    markup = "[red]빨강[/red] [link=x]y[/link] [@click=app.quit]끝[/]"
    snap = p12_snapshot()
    item = item_of(snap)
    item["state"]["results"]["source.grep"]["evidence"] = [f'[SharedPreferences 민감 키 저장] a/Login{HOSTILE}.java:12: putString("token", "{HOSTILE}") {markup}']
    item["state"].update(note=f"비고{HOSTILE} {markup}", auto_summary=f"요약{HOSTILE}")
    item["state"]["pinned"][0].update(label=f"PUT {HOSTILE}", note=HOSTILE)
    item["files"][0]["path"] = f"screenshots/{HOSTILE}.png"
    snap["target"]["package"] = f"com.x{HOSTILE}"
    snap["environment"]["props"]["ro.product.model"] = f"Pixel{HOSTILE}"
    snap["artifact"]["version"] = HOSTILE
    snap["hooks"]["detail"] = snap["traffic"]["warning"] = HOSTILE
    snap["logs"] = [{"ts": "2026-11-12T10:31:00+09:00", "level": "warn", "msg": f"로그{HOSTILE} {markup}", "item": HOSTILE}]
    client = ScriptedClient(snap)
    client.hook_events_data = [make_hook_event(seq=5, script="custom_demo", items=["STORAGE-01"], api=f"api{HOSTILE}", args=[HOSTILE, markup]).to_dict()]
    client.flows_data = [dict(flow_summary(make_flow(host="h.test")), host=f"h{HOSTILE}", path=f"/{HOSTILE}")]
    async with open_app(client, (200, 60), dashboard_url="http://127.0.0.1:8841") as (app, pilot):
        await wait_until(lambda: app.state.flow_rows and app.state.hook_events)
        sh = app.shell

        def check(where: str) -> str:
            text = screen(app)
            raw = "".join(sh.render_line(y).text for y in range(sh.size.height))
            assert not re.search("[\x00-\x09\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e]", text + raw), where
            return text
        for tab in range(8):
            sh.go(tab)
            check(f"탭 {tab}")
        await select(app, pilot, "STORAGE-01")
        await pilot.press("enter")
        text = check("내용")
        assert "\\x1b]0;PWNED" in text and "[red]빨강[/red]" in text                 # 마크업은 해석하지 않고 글자로
        for key in ("o", "p", "L", "colon"):
            await pilot.press(key)
            check(key)
            if key == "L":
                await pilot.press("right")
                check("후킹 기록")
                await pilot.press("right")
                check("플로우 기록")
            await pilot.press("escape")
        sh.pages[OVERVIEW].open_env()
        check("점검 환경")
        sh.close()
        sh.say(HOSTILE + markup, "error")
        assert "[red]" in check("알림")
        assert not re.search("[\x1b\x9b\u202e]", detail(app, "STORAGE-01"))


# ================================================================ 한 줄 글 (lines)
def test_data_environment_artifact_and_file_lines():
    text = lines.compact_data({"counts": {"a": 1}, "names": [f"n{i}" for i in range(9)], "flag": True, "files": ["screenshots/a.png"], "none": None})
    assert 'counts={"a":1}' in text and "names=[n0, n1, n2, n3, n4, n5 외 3건]" in text and "flag=True" in text and "files=1개" in text and "none=-" in text
    assert lines.compact_data({}) == lines.compact_data(None) == lines.compact_data("x") == ""
    # E2E-11: 긴 경로 값은 뒤로 → 줄을 자르더라도 건수와 짧은 값이 남는다
    path = "/" + "/".join(["very-long-evidence-directory"] * 8) + "/screenshots"
    shot = lines.compact_data({"path": path, "kept": 1, "files": ["screenshots/a.png"], "mode": "screencap"})
    assert shot.startswith("kept=1, files=1개, mode=screencap, path=/very-long") and "files=1개" in lines.clip_cells(shot, lines.DATA_LINE_LIMIT)
    env = {"props": {"ro.product.model": "Pixel 6 (demo)", "ro.build.version.release": "13", "ro.build.version.sdk": "33", "ro.build.type": "userdebug"}}
    assert lines.environment_line(env) == "Pixel 6 (demo), Android 13, SDK 33, userdebug"
    assert lines.environment_line({"device": {"ProductType": "iPhone14,2", "ProductVersion": "17.1"}}) == "iPhone14,2, iOS 17.1"
    assert lines.environment_line({"summary": "요약 → 판정 없음"}) == "요약 → 판정 없음" and lines.environment_line(None) == ""
    assert lines.artifact_line({"name": "base.apk", "version": "1.2.3", "sha256": "0123456789abcdef" * 4}) == "base.apk, v1.2.3, sha256 0123456789ab"
    assert lines.artifact_line(None) == "" and lines.artifact_line({"path": "/x/app.ipa"}) == "/x/app.ipa"
    assert [f["path"] for f in lines.item_files({"files": [{"check": "adb.screenshot", "path": "screenshots/a.png", "url": "/e/a.png"}, "bad"]})] == ["screenshots/a.png"]
    assert lines.item_files({"state": {"results": {"adb.screenshot": {"data": {"files": ["screenshots/b.png"]}}}}}) == [{"check": "adb.screenshot", "path": "screenshots/b.png"}]
    assert [lines.toward(w) for w in ("취약", "확인필요", "양호", "해당없음")] == ["취약으로", "확인필요로", "양호로", "해당없음으로"]


def test_hook_and_traffic_state_lines():
    from xraygun.report import session_markers_text

    status = p12_hooks().status()
    assert lines.hooks_line(status) == "부착됨, pid 4242, 스크립트 3개, 이벤트 1건"
    assert lines.hook_event_total(status["counts"]) == 1 and lines.hook_event_total(None) == 0 and lines.hooks_line(None) == lines.hooks_line({}) == ""
    assert lines.hooks_line(p12_hooks(state="waiting").status()).startswith("앱 대기, pid ")
    assert lines.hooks_line(p12_hooks(state="idle").status()).startswith("미부착, pid -, ")
    traffic = p12_snapshot()["traffic"]
    assert lines.traffic_line(traffic) == "요청 3건, 세션 cap-demo, 평문 1건, TLS 실패 1건, CA 시스템 저장소"
    assert lines.traffic_line(None) == "" and lines.traffic_warning(None) == "" and lines.traffic_warning(traffic) == ""
    assert lines.traffic_line(dict(traffic, active_session=None, ca_trust_ko=None)).startswith("요청 3건, 세션 없음, ")
    stale = {"flows": 12, "cleartext": 1, "tls_failed": 2, "ca_trust": "system", "ca_trust_ko": "시스템 저장소", "active_session": {"id": "cap-b", "ca_trust": "none"}}
    assert lines.traffic_line(stale) == "요청 12건, 세션 cap-b, 평문 1건, TLS 실패 2건, CA 미설치"                  # 활성 세션의 값이 처음 받은 표기보다 먼저
    assert lines.traffic_line(dict(stale, active_session=None)).endswith("CA 시스템 저장소") and lines.traffic_line(dict(stale, active_session={"id": "c"})).endswith("CA 시스템 저장소")
    # E2E-03: 활성 세션에 남긴 표식
    markers = [{"kind": "consent", "label": None, "ts": "2026-11-17T20:19:54+09:00"}, {"kind": "phase", "label": "로그인", "ts": "2026-11-17T20:21:00+09:00"}]
    line = lines.traffic_line({"flows": 3, "active_session": {"id": "cap-a", "ca_trust": "user", "markers": markers}})
    assert line.endswith(f"CA 사용자 저장소, 표식 {session_markers_text(markers, sep=', ')}") and "consent " in line and ", phase 로그인 " in line


def test_hook_event_and_flow_lines():
    ev = make_hook_event(seq=9, ts=1_700_000_000_000.0, script="custom_demo", items=["STORAGE-01"], count=3,
                         api="android.app.SharedPreferencesImpl$EditorImpl.putString", args=["auth_token", "v"], ret="void", tags=["prefs-write"]).to_dict()
    line = lines.hook_event_line(ev)
    assert line.startswith("[") and line.endswith("] custom_demo 증적 android.app.SharedPreferencesImpl$EditorImpl.putString(auth_token, v) → void [prefs-write] ×3 → STORAGE-01")
    for event, end in (({"kind": "verdict", "status": "fail", "summary": "요약", "item": "AUTH-01"}, "s 판정(항목) fail 요약 → AUTH-01"), ({"kind": "log", "level": "warn", "msg": "메시지"}, "s 로그 warn: 메시지"),
                       ({"kind": "file", "name": "dump.txt", "mime": "text/plain"}, "s 파일 dump.txt (text/plain)"), ({"kind": "progress", "extra": {"phase": "hooked"}}, "s 진행 hooked"),
                       ({"kind": "hello", "extra": {"fridaVersion": "17.26.2", "pid": 4242}}, "s 시작 frida 17.26.2 pid 4242")):
        assert lines.hook_event_line({"ts": 1, "script": "s", **event}).endswith(end)
    assert lines.hook_event_line({"kind": "summary", "dropped": 7}) == "[--:--:--] 후킹 이벤트 7건 생략 (배치 상한)" and lines.hook_event_line("bad") == ""
    rows = [flow_summary(f) for f in (make_flow(ts=1_700_000_000.0), make_flow(kind="tls_failed", host="pinned.demo.test", ts=1_700_000_000.0),
                                      make_flow(scheme="http", host="cdn.demo.test", path="/config.json", ts=1_700_000_000.0))]
    for row, end in zip(rows, ("] HTTP GET api.demo.test/v1/profile → 200 TLSv1.3 귀속=높음 [decrypted]", "] TLS 실패 pinned.demo.test → 핸드셰이크 실패 TLSv1.3 귀속=높음 [handshake_failed]",
                               "] HTTP GET cdn.demo.test/config.json → 200 평문 귀속=높음 [cleartext]")):
        assert lines.flow_line(row).endswith(end)
    assert lines.flow_line(None) == "" and [lines.plain_flow(r) for r in rows] == [False, True, True]


def test_observation_and_pin_lines():
    snap = p12_snapshot()
    item = item_of(snap)
    events = [make_hook_event(seq=i, ts=1_700_000_000_000.0 + i, script="custom_demo", items=["STORAGE-01"], args=[f"k{i}"]).to_dict() for i in range(1, 15)]
    events += [make_hook_event(seq=99, script="crypto_params_android", items=["CRYPTO-01"]).to_dict(), {"kind": "summary", "dropped": 2}]      # 다른 항목의 이벤트는 뺌
    seen = lines.hook_observation_lines(item, events, snap["hooks"])
    assert len(seen) == lines.OBSERVATION_LIMIT == 10 and all("custom_demo" in ln for ln in seen) and "(k14)" in seen[0] and "(k5)" in seen[-1]       # 최근 것부터
    assert lines.hook_observation_lines(item, [], snap["hooks"]) == ["[custom_demo] [10:05:59] 신규 android.app.SharedPreferencesImpl$EditorImpl.putString(auth_token) [prefs-write]"]
    assert lines.hook_observation_lines({"id": "X", "state": {}}, events, None) == []
    assert lines.flow_observation_lines(item) == ["[flow.cleartext] [10:05:58] 신규 HTTP GET http://cdn.demo.test:80/config.json → 200 | cleartext (귀속=높음, 출처=mitmproxy, 세션=cap-demo)"]
    assert lines.flow_observation_lines({"state": {"results": {"source.grep": {"evidence": ["x"]}}}}) == []
    assert [lines.pin_line(p) for p in item["state"]["pinned"]] == ["플로우 f-0123456789ab PUT https://api.demo.test/v1/profile → 200 (프로필 갱신)",
                                                                    "후킹 hk-20260101-000000-4242:3 [custom_demo] putString(auth_token)"]
    assert lines.bound_hook_scripts(item, snap["hooks"]) == {"custom_demo"}
    assert lines.bound_hook_scripts({"id": "CRYPTO-01", "checks": [{"name": "hook.observe", "params": {"scripts": "builtin:crypto_params"}}]}) == {"crypto_params"}


def test_latest_check_prefers_the_later_of_verdict_update_and_last_run():
    a, b = "2026-11-12T10:00:00+09:00", "2026-11-12T10:30:00+09:00"
    assert lines.latest_check({"updated_at": a, "evaluated_at": b}) == b and lines.latest_check({"updated_at": b, "evaluated_at": a}) == b
    assert lines.latest_check({"updated_at": a}) == a and lines.latest_check({"evaluated_at": a, "updated_at": None}) == a
    assert lines.latest_check({}) is None and lines.latest_check(None) is None


def test_long_values_wrap_without_losing_characters():
    token = "eyJhbGciOiJIUzI1NiJ9." + "a1B2" * 60
    for w in (10, 37, 80):
        parts = widgets.flow(widgets.value(f"token={token} 한글값", [(6, 6 + len(token))]), w)
        assert all(widgets.width(p) <= w for p in parts)
        text = "".join(x[0] for p in parts for x in p)
        assert flat(text) == flat(f"token={token} 한글값") and "".join(x[0] for p in parts for x in p if x[2] == theme.MARK) == token
