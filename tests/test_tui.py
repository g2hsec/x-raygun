"""Textual TUI 테스트: 행 로드, 키 판정, 상태·범위 필터, 검색, 비고 입력, 상세 패널, 반응형 레이아웃, 내장 엔진·서버 수명, 재접속,
수동 판정 고정 항목의 재점검(r 거부 안내 / R 잠금 해제), 스냅샷 재동기화 후 자체 기록 유지,
강화 3차: 헤더 기기 상태(device 이벤트), 대기/기기 대기 표시, 입력 경로·플러그인 data·증적 파일·자동 요약·이력 종류, 점검 환경 줄."""
from __future__ import annotations

import asyncio
import re
import socket
import sys
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    sys.path.insert(0, str(ROOT))

from rich.cells import cell_len  # noqa: E402
from textual.widgets import DataTable, Footer, Input, RichLog, Static  # noqa: E402
from textual.widgets._footer import FooterKey  # noqa: E402
from textual.widgets._header import HeaderTitle  # noqa: E402

from xraygun.checklist import Checklist, load_checklist  # noqa: E402
from xraygun.checks.base import register, review  # noqa: E402
from xraygun.client import InProcessClient  # noqa: E402
from xraygun.engine import Engine  # noqa: E402
from xraygun.models import STATUS_KO, CheckItem, CheckSpec, Status, Target  # noqa: E402
from xraygun.server import create_app, make_uvicorn_server  # noqa: E402
from xraygun.tui import (  # noqa: E402
    CELL_PADDING, COLUMNS, DATA_LINE_LIMIT, DEFAULT_ID_WIDTH, DISPLAY_KO, HISTORY_KIND_KO, LOCAL_NOTICE_LIMIT, SCROLLBAR_WIDTH, STATUS_FILTER_CYCLE,
    SUMMARY_MAX, SUMMARY_MIN, TITLE_MAX, TITLE_MIN, UNLOCK_KEY_HINT, XraygunApp, artifact_line, column_plan, compact_data,
    _clip_cells, environment_line, full_table_width, item_files, pack_cells, run_tui, status_text,
)

FIXTURE = ROOT / "tests" / "fixtures" / "mini_checklist.yaml"
SIZE = (140, 45)


def make_engine() -> Engine:
    return Engine(load_checklist(str(FIXTURE)),
                  Target(platform="android", package="com.example.demoapp", device="demo"),
                  run_on_start=False)


async def wait_until(pred: Callable[[], bool], timeout: float = 5.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not pred():
        if loop.time() > deadline:
            raise AssertionError("조건이 제한 시간 내에 충족되지 않음")
        await asyncio.sleep(0.05)


def table_of(app: XraygunApp) -> DataTable:
    return app.query_one("#table", DataTable)


def visible_ids(app: XraygunApp) -> list[str]:
    table = table_of(app)
    return [table.get_row_at(i)[0].plain for i in range(table.row_count)]


def cell(app: XraygunApp, item_id: str, column: str) -> str:
    return table_of(app).get_cell(item_id, column).plain


def log_lines(app: XraygunApp) -> list[str]:
    """RichLog 에 그려진 줄 텍스트 (wrap=True 이므로 긴 줄은 여러 줄로 나뉠 수 있음)."""
    return [strip.text for strip in app.query_one("#log", RichLog).lines]


@asynccontextmanager
async def live_app() -> AsyncIterator[tuple[Engine, XraygunApp, Any]]:
    """시작된 엔진 + InProcessClient + 실행 중인 TUI."""
    engine = make_engine()
    await engine.start()
    app = XraygunApp(InProcessClient(engine))
    try:
        async with app.run_test(size=SIZE) as pilot:
            await wait_until(lambda: table_of(app).row_count > 0)
            await pilot.pause()
            yield engine, app, pilot
    finally:
        await engine.stop()


# ---------------------------------------------------------------- 로드
async def test_rows_load_and_header():
    async with live_app() as (engine, app, pilot):
        table = table_of(app)
        assert table.row_count == len(engine.items) == 10
        assert visible_ids(app) == list(engine.items)
        assert "연결됨" in app.sub_title and "in-process" in app.sub_title
        assert "com.example.demoapp" in app.sub_title and "demo" in app.sub_title
        # android 대상: iOS 전용 항목은 해당없음, 나머지는 미점검
        assert cell(app, "NETWORK-01", "status") == "해당없음"
        assert cell(app, "RESILIENCE-03", "status") == "해당없음"
        assert cell(app, "STORAGE-01", "status") == "미점검"
        assert cell(app, "STORAGE-01", "severity") == "상"
        assert cell(app, "STORAGE-01", "method") == "자동+수동"
        assert cell(app, "PLATFORM-01", "method") == "수동"
        assert cell(app, "STORAGE-02", "method") == "자동"
        assert "표시 10/10" in app.filter_label and "상태: 전체" in app.filter_label


# ---------------------------------------------------------------- 판정 키
async def test_verdict_key_marks_fail_and_reset():
    async with live_app() as (engine, app, pilot):
        table = table_of(app)
        table.focus()
        table.move_cursor(row=0)
        await pilot.pause()
        iid = app.selected_item_id
        assert iid == "STORAGE-01"
        assert engine.states[iid].status == Status.PENDING

        await pilot.press("v")
        await pilot.pause()
        assert engine.states[iid].status == Status.FAIL
        assert engine.states[iid].locked is True
        assert cell(app, iid, "status") == "취약"
        assert "수동 판정 고정" in app.detail_plain
        assert engine.states[iid].history and engine.states[iid].history[-1]["status"] == "fail"

        await pilot.press("c")
        await pilot.pause()
        assert engine.states[iid].status == Status.REVIEW
        assert cell(app, iid, "status") == "확인필요"

        await pilot.press("u")
        await pilot.pause()
        assert engine.states[iid].status == Status.PENDING
        assert engine.states[iid].locked is False
        assert cell(app, iid, "status") == "미점검"
        assert "잠금 없음" in app.detail_plain


async def test_verdict_other_keys():
    async with live_app() as (engine, app, pilot):
        table = table_of(app)
        table.move_cursor(row=1)  # STORAGE-02
        await pilot.pause()
        iid = app.selected_item_id
        await pilot.press("g")
        await pilot.pause()
        assert engine.states[iid].status == Status.PASS and cell(app, iid, "status") == "양호"
        await pilot.press("n")
        await pilot.pause()
        assert engine.states[iid].status == Status.NA and cell(app, iid, "status") == "해당없음"


# ---------------------------------------------------------------- 필터
async def test_status_filter_cycle_changes_rows():
    async with live_app() as (engine, app, pilot):
        table = table_of(app)
        total = table.row_count
        assert app.status_filter == "all"
        await pilot.press("f")
        await pilot.pause()
        assert app.status_filter != "all"
        expected = sum(1 for st in engine.states.values() if st.status.value == app.status_filter)
        assert table.row_count == expected != total
        for i in range(table.row_count):
            assert table.get_row_at(i)[4].plain == STATUS_KO[app.status_filter]
        # 순환을 끝까지 돌면 전체로 복귀
        for _ in range(len(STATUS_FILTER_CYCLE)):
            await pilot.press("f")
            await pilot.pause()
            if app.status_filter == "all":
                break
        assert app.status_filter == "all"
        assert table.row_count == total


async def test_status_filter_tracks_live_updates():
    async with live_app() as (engine, app, pilot):
        table = table_of(app)
        await pilot.press("f")  # 미점검 (비어 있지 않은 첫 필터)
        await pilot.pause()
        assert app.status_filter == "pending"
        before = table.row_count
        # 다른 경로(엔진)에서 판정이 바뀌면 필터에서 빠지고, 되돌리면 다시 나타남
        await engine.set_status("STORAGE-03", "fail", None, by="test")
        await wait_until(lambda: table_of(app).row_count == before - 1)
        assert "STORAGE-03" not in visible_ids(app)
        await engine.set_status("STORAGE-03", "pending", None, by="test")
        await wait_until(lambda: table_of(app).row_count == before)
        assert "STORAGE-03" in visible_ids(app)


async def test_scope_filter_cycle_groups_and_platforms():
    async with live_app() as (engine, app, pilot):
        table = table_of(app)
        await pilot.press("p")
        await pilot.pause()
        assert app.scope_filter == "group:STORAGE"
        assert table.row_count == sum(1 for it in engine.items.values() if it.group == "STORAGE") == 4
        assert all(i.startswith("STORAGE-") for i in visible_ids(app))
        for _ in range(12):
            await pilot.press("p")
            await pilot.pause()
            if app.scope_filter == "platform:ios":
                break
        assert app.scope_filter == "platform:ios"
        ios_items = [iid for iid, it in engine.items.items() if "ios" in it.platform]
        assert visible_ids(app) == ios_items
        await pilot.press("p")
        await pilot.pause()
        assert app.scope_filter is None and table.row_count == len(engine.items)


# ---------------------------------------------------------------- 검색
async def test_search_focus_and_filter():
    async with live_app() as (engine, app, pilot):
        table = table_of(app)
        await pilot.press("slash")
        await pilot.pause()
        search = app.query_one("#search", Input)
        assert app.focused is search
        # 입력 중인 글자(r, e, s, l, n, c)는 단축키로 처리되지 않아야 함
        await pilot.press(*"resilience")
        await pilot.pause()
        assert search.value == "resilience"
        assert visible_ids(app) == ["RESILIENCE-01", "RESILIENCE-02", "RESILIENCE-03"]
        assert all(st.status in (Status.PENDING, Status.NA) for st in engine.states.values())
        await pilot.press("escape")
        await pilot.pause()
        assert app.focused is table
        assert table.row_count == 3  # 검색어는 유지
        # 표준 ID 로도 검색 가능
        search.value = "MASWE-0006"
        await pilot.pause()
        assert visible_ids(app) == ["STORAGE-02"]
        search.value = ""
        await pilot.pause()
        assert table.row_count == len(engine.items)


# ---------------------------------------------------------------- 비고
async def test_note_input_stores_note_without_changing_status():
    async with live_app() as (engine, app, pilot):
        table = table_of(app)
        table.move_cursor(row=1)
        await pilot.pause()
        iid = app.selected_item_id
        assert iid == "STORAGE-02"
        await pilot.press("e")
        await pilot.pause()
        note = app.query_one("#note", Input)
        assert note.display is True and app.focused is note
        await pilot.press(*"note123", "enter")
        await pilot.pause()
        assert engine.states[iid].note == "note123"
        assert engine.states[iid].status == Status.PENDING
        assert engine.states[iid].locked is False
        assert note.display is False and app.focused is table
        assert cell(app, iid, "summary") == "note123"
        assert "note123" in app.detail_plain


async def test_note_input_escape_cancels():
    async with live_app() as (engine, app, pilot):
        await pilot.press("e")
        await pilot.pause()
        note = app.query_one("#note", Input)
        assert note.display is True
        await pilot.press(*"abc", "escape")
        await pilot.pause()
        assert note.display is False and app.focused is table_of(app)
        assert all(st.note == "" or st.status == Status.NA for st in engine.states.values())


# ---------------------------------------------------------------- 상세 패널
async def test_detail_panel_shows_standard_titles():
    async with live_app() as (engine, app, pilot):
        table = table_of(app)
        table.move_cursor(row=0)
        await pilot.pause()
        snap = engine.snapshot()
        item = engine.items["STORAGE-01"]
        text = app.detail_plain
        assert "[STORAGE-01]" in text and item.title in text
        maswe_id = item.maswe[0]
        assert maswe_id in text
        assert snap["standards"][maswe_id]["title"] in text  # MASWE 제목
        assert item.masvs in text
        for tid in item.mastg:
            assert tid in text and snap["standards"][tid]["title"] in text
        assert "M9" in text and snap["standards"]["M9"]["title"] in text
        assert "COMMON-02" in text
        assert "표준 매핑" in text and "설명" in text and "점검 절차" in text
        assert "source.grep" in text and "(1회)" in text
        assert "잠금 없음" in text and "이력" in text and "증적" in text


async def test_detail_panel_follows_cursor_and_shows_checks():
    async with live_app() as (engine, app, pilot):
        table = table_of(app)
        idx = list(engine.items).index("STORAGE-04")
        table.move_cursor(row=idx)
        await pilot.pause()
        assert app.selected_item_id == "STORAGE-04"
        text = app.detail_plain
        assert "adb.logcat_sensitive" in text and "(5초 주기)" in text
        assert "다음 자동 실행" in text
        assert "MASTG-TEST-0203" in text


async def test_detail_locked_item_shows_hold_instead_of_countdown():
    """수동 판정 고정 항목은 스케줄러가 건너뛰므로 next_run 이 남아 있어도 카운트다운 대신 보류를 표시한다 (대시보드와 동일 해석)."""
    async with live_app() as (engine, app, pilot):
        table = table_of(app)
        table.move_cursor(row=list(engine.items).index("STORAGE-04"))
        await pilot.pause()
        assert "다음 자동 실행" in app.detail_plain and "주기 점검 보류" not in app.detail_plain
        await pilot.press("g")  # 양호 → 잠금
        await pilot.pause()
        assert engine.states["STORAGE-04"].locked is True
        text = app.detail_plain
        assert "주기 점검 보류 (수동 판정 고정)" in text and "다음 자동 실행" not in text
        await pilot.press("u")  # 초기화 → 잠금 해제 → 예약·카운트다운 표시 복귀
        await pilot.pause()
        assert engine.states["STORAGE-04"].locked is False
        assert "주기 점검 보류" not in app.detail_plain


# ---------------------------------------------------------------- 자동 점검 요청
async def test_run_item_key_requests_check():
    async with live_app() as (engine, app, pilot):
        table = table_of(app)
        table.move_cursor(row=1)  # STORAGE-02: manifest.allow_backup (매니페스트 없음 → skip)
        await pilot.pause()
        iid = app.selected_item_id
        await pilot.press("r")
        await wait_until(lambda: "manifest.allow_backup" in engine.states[iid].results)
        assert engine.states[iid].results["manifest.allow_backup"]["status"] == "skip"
        assert engine.states[iid].status == Status.PENDING
        await wait_until(lambda: "자동 점검 조건 미충족" in cell(app, iid, "summary"))
        assert "미수행" in app.detail_plain


class RecordingClient:
    """스냅샷만 제공하고 재점검 요청을 기록하는 가짜 클라이언트 (실행하지 않음)."""

    description = "recording"

    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self.run_calls: list[tuple[str, bool]] = []

    async def events(self):
        yield self.engine.snapshot()
        await asyncio.Event().wait()  # 이후 이벤트 없음 (연결 유지)

    async def set_status(self, item_id, status, note=None, by="tui"):
        await self.engine.set_status(item_id, status, note, by=by)
        return self.engine.item_payload(item_id)

    async def run_item(self, item_id, unlock=False):
        self.run_calls.append((item_id, unlock))

    async def run_all(self, include_locked=False):
        return None

    async def close(self):
        return None


async def test_run_key_on_locked_item_only_notifies_and_shift_r_requests_unlock():
    """r: 수동 판정 고정 항목은 요청 없이 R 안내만. R(Shift+r): client.run_item(iid, unlock=True)."""
    engine = make_engine()
    await engine.set_status("STORAGE-02", "pass", None, by="test")  # 잠금
    assert engine.states["STORAGE-02"].locked is True
    client = RecordingClient(engine)
    app = XraygunApp(client)
    async with app.run_test(size=SIZE) as pilot:
        await wait_until(lambda: table_of(app).row_count > 0)
        await pilot.pause()  # 스냅샷 반영(표 재구성·첫 행 강조) 완료 후 커서 이동
        table_of(app).focus()
        table_of(app).move_cursor(row=1)  # STORAGE-02
        await pilot.pause()
        assert app.selected_item_id == "STORAGE-02"
        text = app.detail_plain  # 상세 패널의 잠금 줄에 r 거부·R 안내, 자동 점검 절에는 주기 점검 보류
        assert f"잠금: 수동 판정 고정 (자동 점검 결과 미반영) · r 재점검 거부, {UNLOCK_KEY_HINT}" in text
        assert "주기 점검 보류 (수동 판정 고정)" in text and "다음 자동 실행" not in text

        await pilot.press("r")
        await pilot.pause()
        assert client.run_calls == []
        assert app.local_notices and app.local_notices[-1]["level"] == "warn"
        assert app.local_notices[-1]["msg"] == f"STORAGE-02: 수동 판정 고정 항목 → {UNLOCK_KEY_HINT}"
        assert any("잠금 해제 재점검은 R(Shift+r)" in line for line in log_lines(app))

        await pilot.press("R")
        await pilot.pause()
        assert client.run_calls == [("STORAGE-02", True)]
        assert "잠금 해제 후 재점검 요청" in app.local_notices[-1]["msg"]

        # 잠금 없는 항목: r 은 unlock 없이, R 은 unlock=True 로 요청
        table_of(app).move_cursor(row=0)  # STORAGE-01 (source.grep)
        await pilot.pause()
        await pilot.press("r")
        await pilot.pause()
        assert client.run_calls[-1] == ("STORAGE-01", False)
        await pilot.press("R")
        await pilot.pause()
        assert client.run_calls[-1] == ("STORAGE-01", True) and "잠금 없음" in app.local_notices[-1]["msg"]
        # 수동 항목: 두 키 모두 요청하지 않음
        table_of(app).move_cursor(row=list(engine.items).index("PLATFORM-01"))
        await pilot.pause()
        n = len(client.run_calls)
        await pilot.press("r", "R")
        await pilot.pause()
        assert len(client.run_calls) == n and "재점검 대상 아님" in app.local_notices[-1]["msg"]


async def test_shift_r_unlocks_and_reruns_locked_item_live():
    """실제 엔진: 고정 항목에 r 은 아무 변화가 없고, R 은 잠금을 풀고 자동 결과로 교체한다. 실행한 스펙이 전부 skip 이라 교체할 자동
    결과가 없으면(STORAGE-02: 매니페스트 없음) 수동 판정·잠금을 유지하고 미수행 사유만 auto_summary 에 남긴다 (GAP E2E-02)."""
    async with live_app() as (engine, app, pilot):
        table_of(app).move_cursor(row=1)  # STORAGE-02: manifest.allow_backup (매니페스트 없음 → skip → 미점검)
        await pilot.pause()
        iid = app.selected_item_id
        await pilot.press("g")  # 양호 → 잠금
        await pilot.pause()
        assert engine.states[iid].locked is True and engine.states[iid].status == Status.PASS
        await pilot.press("r")
        await pilot.pause()
        await asyncio.sleep(0.3)
        assert engine.states[iid].locked is True and not engine.states[iid].results
        assert cell(app, iid, "status") == "양호"
        await pilot.press("R")
        await wait_until(lambda: any("자동 점검 조건 미충족 → 수동 판정 유지" in l["msg"] for l in engine.logs if iid in l["msg"]))
        st = engine.states[iid]
        assert st.results["manifest.allow_backup"]["status"] == "skip" and st.auto_summary.startswith("자동 점검 조건 미충족")
        assert st.locked is True and st.status == Status.PASS and st.updated_by == "tui"      # skip 만 → 수동 판정·잠금 유지
        await pilot.pause()
        assert cell(app, iid, "status") == "양호" and "잠금: 수동 판정 고정" in app.detail_plain
        # 자동 결과가 있는 항목(RESILIENCE-02: demo 기기의 adb.root_detection)은 R 로 잠금이 풀리고 자동 결과로 교체된다
        rid = "RESILIENCE-02"
        table_of(app).move_cursor(row=list(engine.items).index(rid))
        await pilot.pause()
        assert app.selected_item_id == rid
        await pilot.press("g")
        await pilot.pause()
        assert engine.states[rid].locked is True and engine.states[rid].status == Status.PASS
        await pilot.press("R")
        await wait_until(lambda: engine.states[rid].locked is False and engine.states[rid].status in (Status.FAIL, Status.REVIEW),
                         timeout=15)
        assert engine.states[rid].updated_by.startswith("auto(")
        await wait_until(lambda: cell(app, rid, "status") in ("취약", "확인필요"))
        await wait_until(lambda: "잠금 없음" in app.detail_plain)


async def test_run_all_key():
    async with live_app() as (engine, app, pilot):
        await pilot.press("a")
        auto_ids = [iid for iid, it in engine.items.items() if it.checks and engine.states[iid].status != Status.NA]
        await wait_until(lambda: all(engine.states[i].results for i in auto_ids), timeout=15)
        assert engine.states["RESILIENCE-02"].results["adb.root_detection"]["status"] in ("fail", "review")
        await wait_until(lambda: cell(app, "RESILIENCE-02", "status") in ("취약", "확인필요"))


# ---------------------------------------------------------------- 패널 토글
async def test_toggle_panels():
    async with live_app() as (engine, app, pilot):
        right = app.query_one("#right")
        log = app.query_one("#log")
        assert right.display and log.display
        await pilot.press("s", "l")
        await pilot.pause()
        assert not right.display and not log.display
        await pilot.press("s", "l")
        await pilot.pause()
        assert right.display and log.display


# ---------------------------------------------------------------- 반응형 레이아웃
def test_column_plan_degrades_gracefully():
    keys = [key for _, key, _ in COLUMNS]
    assert list(column_plan(82)) == ["id", "title", "severity", "method", "status", "updated"]  # 120열 화면: 요약 생략
    assert list(column_plan(60)) == ["id", "title", "severity", "method", "status"]
    full = column_plan(full_table_width())
    assert list(full) == keys and full["title"] == TITLE_MIN and full["summary"] == SUMMARY_MIN
    wide = column_plan(400)
    assert wide["title"] == TITLE_MAX and wide["summary"] == SUMMARY_MAX
    minimum = sum(w + CELL_PADDING for w in (DEFAULT_ID_WIDTH, TITLE_MIN, 6, 9, 8))
    for width in range(40, 320):
        plan = column_plan(width)
        total = sum((DEFAULT_ID_WIDTH if key == "id" else plan[key]) + CELL_PADDING for key in plan)
        assert total <= max(width - SCROLLBAR_WIDTH, minimum), width
        assert list(plan) == keys[: len(plan)]  # 뒤쪽 열(최근 점검, 요약)부터 생략


def _assert_table_fits(app: XraygunApp) -> None:
    table = table_of(app)
    assert sum(c.get_render_width(table) for c in table.ordered_columns) <= table.size.width
    assert table.virtual_size.width <= table.size.width  # 가로 스크롤 없음


async def test_layout_fits_120x40():
    """120x40: 상태 열까지 보이고, 헤더의 연결 상태·대시보드 주소와 Footer 의 모든 키가 잘리지 않는다."""
    engine = make_engine()
    await engine.start()
    app = XraygunApp(InProcessClient(engine), dashboard_url="http://127.0.0.1:8765")
    try:
        async with app.run_test(size=(120, 40)) as pilot:
            await wait_until(lambda: table_of(app).row_count > 0)
            await pilot.pause()
            table = table_of(app)
            keys = [c.key.value for c in table.ordered_columns]
            assert keys[:5] == ["id", "title", "severity", "method", "status"]
            assert sum(c.get_render_width(table) for c in table.ordered_columns[:5]) <= table.size.width
            _assert_table_fits(app)
            assert cell(app, "STORAGE-01", "status") == "미점검"
            # 좁은 화면: 요약 패널은 접히고 건수는 표 위 한 줄로
            assert app.compact_layout and not app.query_one("#left").display
            summary_line = app.query_one("#summary-line", Static)
            assert summary_line.display and "진행률" in summary_line.render().plain and "미점검" in summary_line.render().plain
            assert app.query_one("#right").display
            # 헤더: 연결 상태와 대시보드 주소가 남고 잘리지 않음
            assert "연결됨" in app.sub_title and "http://127.0.0.1:8765" in app.sub_title
            assert cell_len(f"{app.title} — {app.sub_title}") <= app.query_one(HeaderTitle).size.width
            # Footer: s/l/q 를 포함한 모든 키가 화면 안에. r 과 R 은 "r/R 재점검" 한 항목으로 표시 (R 은 숨은 바인딩)
            footer_keys = list(app.query(FooterKey))
            assert {k.key for k in footer_keys} >= {"g", "v", "c", "n", "u", "r", "a", "f", "p", "slash", "e", "s", "l", "q"}
            rerun_key = next(k for k in footer_keys if k.key == "r")
            assert rerun_key.key_display == "r/R" and rerun_key.description == "재점검"
            assert app.active_bindings["R"].binding.action == "run_item_unlock"
            assert app.active_bindings["R"].binding.description == "잠금 해제 재점검"
            assert app.query_one(Footer).compact and max(k.region.right for k in footer_keys) <= app.size.width
    finally:
        await engine.stop()


async def test_layout_wide_shows_all_panes_and_columns():
    engine = make_engine()
    await engine.start()
    app = XraygunApp(InProcessClient(engine), dashboard_url="http://127.0.0.1:8765")
    try:
        async with app.run_test(size=(200, 50)) as pilot:
            await wait_until(lambda: table_of(app).row_count > 0)
            await pilot.pause()
            table = table_of(app)
            assert [c.key.value for c in table.ordered_columns] == [key for _, key, _ in COLUMNS]
            _assert_table_fits(app)
            assert table.columns["summary"].width >= SUMMARY_MIN
            assert not app.compact_layout and app.query_one("#left").display and not app.query_one("#summary-line").display
            # 넓은 화면: 프로젝트명(첫 부분)부터 대시보드 주소까지 모두 표시
            assert app.sub_title.startswith(f"{app.snapshot['project']} | ") and "http://127.0.0.1:8765" in app.sub_title
            assert cell_len(f"{app.title} — {app.sub_title}") <= app.query_one(HeaderTitle).size.width
            assert not app.query_one(Footer).compact
            assert max(k.region.right for k in app.query(FooterKey)) <= app.size.width
            # 상세 패널을 접으면 표가 넓어지며 열 폭이 다시 맞춰진다
            await pilot.press("s")
            await pilot.pause()
            await pilot.pause()
            _assert_table_fits(app)
            assert cell(app, "STORAGE-01", "status") == "미점검"
    finally:
        await engine.stop()


# ---------------------------------------------------------------- 내장 엔진 수명
async def test_embedded_engine_lifecycle():
    engine = make_engine()
    assert engine._started is False
    app = XraygunApp(InProcessClient(engine), engine=engine)
    async with app.run_test(size=SIZE) as pilot:
        await wait_until(lambda: table_of(app).row_count > 0)
        assert engine._started is True and engine._stopping is False
        await pilot.pause()
        await pilot.press("q")  # action_quit: 서버 종료 플래그 → engine.stop() → exit()
        await wait_until(lambda: engine._stopping is True)
    assert engine._stopping is True
    assert app.return_code == 0


async def test_embedded_quit_action_from_outside_message_loop():
    """action_quit 을 직접 호출해도 (외부 task) 교착 없이 종료."""
    engine = make_engine()
    app = XraygunApp(InProcessClient(engine), engine=engine)
    async with app.run_test(size=SIZE) as pilot:
        await wait_until(lambda: table_of(app).row_count > 0)
        await pilot.pause()
        await asyncio.wait_for(app.action_quit(), timeout=10)
        assert engine._stopping is True
    assert engine._stopping is True


async def test_embedded_engine_stops_on_unmount():
    engine = make_engine()
    app = XraygunApp(InProcessClient(engine), engine=engine)
    async with app.run_test(size=SIZE):
        await wait_until(lambda: table_of(app).row_count > 0)
        assert engine._started is True
    assert engine._stopping is True


async def test_embedded_server_bind_failure_keeps_tui_running():
    """대시보드 포트가 사용 중이면 uvicorn 은 sys.exit(3) 으로 끝난다. TUI 는 실패를 알리고 계속 동작하며 q 로 정상 종료된다."""
    blocker = socket.socket()
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    port = blocker.getsockname()[1]
    engine = make_engine()
    server = make_uvicorn_server(create_app(engine, manage_lifecycle=False), "127.0.0.1", port)
    app = XraygunApp(InProcessClient(engine), engine=engine, server=server, dashboard_url=f"http://127.0.0.1:{port}")
    try:
        async with app.run_test(size=SIZE) as pilot:
            await wait_until(lambda: table_of(app).row_count > 0)
            await wait_until(lambda: app.server_failed, timeout=15)
            await pilot.pause()
            assert engine._started is True and engine._stopping is False
            assert "대시보드 시작 실패" in app.sub_title and f"127.0.0.1:{port}" not in app.sub_title
            await pilot.press("q")
            await wait_until(lambda: engine._stopping is True)
    finally:
        blocker.close()
    assert engine._stopping is True
    assert app.return_code == 0



async def test_embedded_server_sigterm_exit_closes_tui_with_143():
    """start 의 SIGTERM (FINAL-FIX-1 잔여 1 의 start 쪽): uvicorn 이 정상 종료 후 다시 보낸 SIGTERM 을 cli._sigterm_as_exit 가 SystemExit(143)으로
    바꿔 내장 서버 작업으로 올려 보낸다. 이를 시작 실패(대시보드 없이 계속)로 처리하던 경로 대신 TUI 를 종료 코드 143 으로 닫고 엔진을 정리한다."""
    from xraygun.tui import SIGTERM_EXIT_CODE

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
    assert SIGTERM_EXIT_CODE == 143
    assert app.return_code == SIGTERM_EXIT_CODE
    assert app.server_failed is False and "대시보드 시작 실패" not in (app.sub_title or "")
    assert engine._stopping is True

# ---------------------------------------------------------------- 재접속
class FlakyClient:
    """첫 연결은 snapshot 직후 끊기고, 두 번째 연결부터 정상 동작하는 가짜 클라이언트."""

    description = "flaky"

    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self.connections = 0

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

    async def set_status(self, item_id, status, note=None, by="tui"):
        await self.engine.set_status(item_id, status, note, by=by)
        return self.engine.item_payload(item_id)

    async def run_item(self, item_id, unlock=False):
        return None

    async def run_all(self, include_locked=False):
        return None

    async def close(self):
        return None

    # P12 클라이언트 표면 (tests/test_core_server.py::CLIENT_METHODS 와 같은 시그니처): 재접속 시나리오에서는 빈 결과만 돌려준다
    async def hooks(self):
        return self.engine.snapshot().get("hooks")

    async def hook_action(self, action, name=None, body=None):
        return {"ok": True}

    async def hook_events(self, script=None, item=None, since=0, limit=200):
        return {"events": [], "last_seq": since, "dropped": 0}

    async def flows(self, **filters):
        return {"total": 0, "flows": []}

    async def flow(self, flow_id, body="preview"):
        return None

    async def flow_stats(self, session=None):
        return {}

    async def flows_import(self, path, kind=None, session=None, responses=None):
        return {"kind": kind, "file": path, "imported": 0}

    async def flow_session(self, action, **fields):
        return {"action": action, **fields}

    async def pin_evidence(self, item_id, kind, ref, note=None, action="pin"):
        return self.engine.item_payload(item_id)


async def test_event_stream_reconnects_after_disconnect():
    assert XraygunApp.reconnect_delay == 2.0
    engine = make_engine()
    await engine.start()
    client = FlakyClient(engine)
    app = XraygunApp(client)
    app.reconnect_delay = 0.2
    try:
        async with app.run_test(size=SIZE) as pilot:
            await wait_until(lambda: client.connections >= 2)
            await wait_until(lambda: "연결됨" in app.connection)
            assert "연결됨 (flaky)" in app.sub_title
            await engine.set_status("STORAGE-02", "fail", None, by="test")
            await wait_until(lambda: cell(app, "STORAGE-02", "status") == "취약")
            await pilot.pause()
    finally:
        await engine.stop()


async def test_local_notices_survive_snapshot_resync():
    """UI-12: 재접속 시 받는 스냅샷이 로그를 다시 채워도 '연결 끊김' 등 자체 기록은 시각순으로 남는다 (최근 LOCAL_NOTICE_LIMIT 건)."""
    engine = make_engine()
    await engine.start()
    client = FlakyClient(engine)
    app = XraygunApp(client)
    app.reconnect_delay = 0.2
    try:
        async with app.run_test(size=SIZE) as pilot:
            await wait_until(lambda: client.connections >= 2)
            await wait_until(lambda: "연결됨" in app.connection)
            await pilot.pause()
            notices = app.local_notices
            assert len(notices) == 1 and notices[0]["level"] == "warn"
            assert notices[0]["msg"].startswith("이벤트 스트림 연결 끊김: stream closed → 0.2초 후 재접속")
            lines = log_lines(app)
            # 두 번째 스냅샷(log.clear 이후)에도 끊김 기록이 남아 있고, 그 앞에 엔진 시작 로그가 있다
            idx = next(i for i, line in enumerate(lines) if "이벤트 스트림 연결 끊김" in line)
            assert idx > 0 and any("주의" in line for line in lines[idx:idx + 1])
            assert any(line for line in lines[:idx] if line.strip()), "서버 로그 버퍼가 먼저 쓰여야 함"
            assert sum("이벤트 스트림 연결 끊김" in line for line in lines) == 1  # 중복 기록 없음
            # 재접속 이후 서버 이벤트 로그는 그 뒤에 이어진다
            await engine.set_status("STORAGE-02", "fail", None, by="test")
            await wait_until(lambda: any("STORAGE-02" in line and "취약" in line for line in log_lines(app)))
            lines = log_lines(app)
            assert next(i for i, l in enumerate(lines) if "이벤트 스트림 연결 끊김" in l) < \
                next(i for i, l in enumerate(lines) if "STORAGE-02" in l and "취약" in l)
            # 보관 상한: 오래된 기록부터 밀려난다
            for i in range(LOCAL_NOTICE_LIMIT + 5):
                app._local_log(f"기록 {i}")
            assert len(app.local_notices) == LOCAL_NOTICE_LIMIT
            assert app.local_notices[0]["msg"] == "기록 5" and app.local_notices[-1]["msg"] == f"기록 {LOCAL_NOTICE_LIMIT + 4}"
    finally:
        await engine.stop()


def test_run_tui_is_callable():
    assert callable(run_tui)


# ---------------------------------------------------------------- 강화 3차: 기기 상태·대기·입력 경로·플러그인 data·증적 파일·이력 종류
_GATE = threading.Event()   # tuitest.block 플러그인이 반환하기 전에 기다리는 게이트 (실행 슬롯 대기 상태를 만들기 위함)


@register("tuitest.block", "테스트 전용: 게이트가 열릴 때까지 대기한 뒤 review (목록·매핑 data 포함)")
def _tuitest_block(ctx, params):
    _GATE.wait(10)
    return review("게이트 통과 → 수동 확인", ["gate"], names=[f"n{i}" for i in range(9)], nested={"k": [1, 2]}, flag=True)


def blocking_checklist() -> Checklist:
    items = [CheckItem(id="Q-01", group="Q", title="첫 항목", method="auto", checks=[CheckSpec("tuitest.block")]),
             CheckItem(id="Q-02", group="Q", title="둘째 항목", method="auto", checks=[CheckSpec("tuitest.block")])]
    return Checklist(name="queued-test", version="1", groups=[{"id": "Q", "title": "Q"}], items=items)


class ScriptedClient:
    """주어진 스냅샷을 보낸 뒤 push() 로 넣은 이벤트를 흘려보내는 가짜 클라이언트 (엔진 페이로드 형식의 렌더링 검증용)."""

    description = "scripted"

    def __init__(self, snapshot: dict[str, Any]) -> None:
        self.snapshot_data = snapshot
        self.queue: asyncio.Queue = asyncio.Queue()
        self.calls: list[tuple] = []
        self.hook_events_data: list[dict[str, Any]] = []     # hook_events() 가 돌려줄 이벤트 (패널 시드 검증용)
        self.flows_data: list[dict[str, Any]] = []           # flows() 가 돌려줄 flow_summary 행

    async def events(self):
        yield self.snapshot_data
        while True:
            yield await self.queue.get()

    def push(self, event: dict[str, Any]) -> None:
        self.queue.put_nowait(event)

    async def set_status(self, item_id, status, note=None, by="tui"):
        self.calls.append(("status", item_id, status, note))
        return None

    async def run_item(self, item_id, unlock=False):
        self.calls.append(("run", item_id, unlock))

    async def run_all(self, include_locked=False):
        return None

    async def close(self):
        return None

    # P12 클라이언트 표면 (tests/test_core_server.py::CLIENT_METHODS 와 같은 시그니처)
    async def hooks(self):
        self.calls.append(("hooks",))
        return self.snapshot_data.get("hooks")

    async def hook_action(self, action, name=None, body=None):
        self.calls.append(("hook_action", action, name, body))
        return {"ok": True}

    async def hook_events(self, script=None, item=None, since=0, limit=200):
        self.calls.append(("hook_events", script, item, since, limit))
        events = [e for e in self.hook_events_data if (script is None or e.get("script") == script) and (item is None or item in (e.get("items") or []))]
        return {"events": events[:limit], "last_seq": max([e.get("seq", 0) for e in events] + [since]), "dropped": 0}

    async def flows(self, **filters):
        self.calls.append(("flows", filters))
        rows = list(self.flows_data)
        return {"total": len(rows), "flows": rows[: int(filters.get("limit", 200))]}

    async def flow(self, flow_id, body="preview"):
        self.calls.append(("flow", flow_id, body))
        return next((r for r in self.flows_data if r.get("id") == flow_id), None)

    async def flow_stats(self, session=None):
        self.calls.append(("flow_stats", session))
        return dict(self.snapshot_data.get("traffic") or {})

    async def flows_import(self, path, kind=None, session=None, responses=None):
        self.calls.append(("flows_import", path, kind, session, responses))
        return {"kind": kind, "file": path, "imported": 0}

    async def flow_session(self, action, **fields):
        self.calls.append(("flow_session", action, fields))
        return {"action": action, **fields}

    async def pin_evidence(self, item_id, kind, ref, note=None, action="pin"):
        self.calls.append(("pin_evidence", item_id, kind, ref, note, action))
        return None


def environment_text(app: XraygunApp) -> str:
    return app.query_one("#environment", Static).render().plain


def test_status_text_prefers_execution_stage_over_verdict():
    assert status_text("fail").plain == "취약"
    assert status_text("fail", running=True).plain == "점검중"
    assert status_text("fail", queued=True).plain == DISPLAY_KO["queued"] == "대기"
    assert status_text("fail", device_wait=True).plain == DISPLAY_KO["device_wait"] == "기기 대기"
    assert status_text("pass", running=True, queued=True, device_wait=True).plain == "점검중"
    assert status_text("pass", queued=True, device_wait=True).plain == "대기"
    assert status_text("running").plain == "점검중" and status_text("").plain == "미점검"


def test_compact_data_environment_artifact_and_files_helpers():
    data = {"counts": {"a": 1}, "names": [f"n{i}" for i in range(9)], "flag": True, "files": ["screenshots/a.png"], "none": None}
    text = compact_data(data)
    assert 'counts={"a":1}' in text and "names=[n0, n1, n2, n3, n4, n5 외 3건]" in text and "flag=True" in text
    assert "files=1개" in text and "none=-" in text
    assert compact_data({}) == "" and compact_data(None) == "" and compact_data("x") == ""
    # E2E-11: 긴 경로 값은 뒤로 → 상세 패널의 DATA_LINE_LIMIT 잘림에서도 건수·짧은 값이 남는다 (같은 묶음 안의 순서 유지)
    long_path = "/" + "/".join(["very-long-evidence-directory"] * 8) + "/screenshots"
    shot = compact_data({"path": long_path, "kept": 1, "files": ["screenshots/a.png"], "mode": "screencap"})
    assert shot.startswith("kept=1, files=1개, mode=screencap, path=/very-long")
    clipped = _clip_cells(shot, DATA_LINE_LIMIT)
    assert "kept=1" in clipped and "files=1개" in clipped
    env = {"props": {"ro.product.model": "Pixel 6 (demo)", "ro.build.version.release": "13", "ro.build.version.sdk": "33",
                     "ro.build.type": "userdebug"}}
    assert environment_line(env) == "Pixel 6 (demo) · Android 13 · SDK 33 · userdebug"
    assert environment_line({"device": {"ProductType": "iPhone14,2", "ProductVersion": "17.1"}}) == "iPhone14,2 · iOS 17.1"
    assert environment_line({"summary": "요약 → 판정 없음"}) == "요약 → 판정 없음" and environment_line(None) == ""
    assert artifact_line({"name": "base.apk", "version": "1.2.3", "sha256": "0123456789abcdef" * 4}) == "base.apk v1.2.3 sha256 0123456789ab"
    assert artifact_line(None) == "" and artifact_line({"path": "/x/app.ipa"}) == "/x/app.ipa"
    payload = {"files": [{"check": "adb.screenshot", "path": "screenshots/a.png", "url": "/evidence/screenshots/a.png"}, "bad"]}
    assert item_files(payload) == [{"check": "adb.screenshot", "path": "screenshots/a.png", "url": "/evidence/screenshots/a.png"}]
    derived = item_files({"state": {"results": {"adb.screenshot": {"data": {"files": ["screenshots/b.png"]}}}}})
    assert derived == [{"check": "adb.screenshot", "path": "screenshots/b.png"}]
    assert HISTORY_KIND_KO == {"auto": "자동 판정", "manual": "수동 판정", "confirm": "판정 확정", "note": "비고"}
    packed = pack_cells("Pixel 6 (demo) · Android 13 · SDK 33 · userdebug".split(" · "), 28, " · ")
    assert packed == ["Pixel 6 (demo) · Android 13", "SDK 33 · userdebug"]
    assert pack_cells(["x" * 40, "y"], 28, " ") == ["x" * 27 + "…", "y"]


async def test_header_device_badge_follows_engine_device_events():
    """실제 엔진의 기기 감시 경로: 시뮬레이션 배지 → 연결 해제 시 사유와 함께 '기기 미연결', 기기 플러그인 항목은 '기기 대기' →
    재연결 시 복귀, 점검 환경(device_info) 재수집이 요약 패널에 반영."""
    async with live_app() as (engine, app, pilot):
        assert app.device and app.device["connected"] is True
        assert "시뮬레이션" in app.sub_title and app.device_label == "시뮬레이션"
        await wait_until(lambda: "Pixel 6 (demo)" in environment_text(app))   # 시작 시 1회 수집한 점검 환경
        env = environment_text(app)
        assert all(part in env for part in ("Android 13", "SDK 33", "userdebug")) and "…" not in env   # 폭에 맞춰 줄로 나눔
        assert all(cell_len(line) <= 28 for line in env.splitlines())

        await engine._set_device(False, "기기 미연결 또는 상태 비정상 (adb get-state: error)")
        await wait_until(lambda: "기기 미연결" in app.sub_title)
        assert app.device_label == "기기 미연결 (기기 미연결 또는 상태 비정상 (adb get-state: error))"
        assert "adb get-state" in app.sub_title and "시뮬레이션" not in app.sub_title
        assert cell_len(f"{app.title} — {app.sub_title}") <= app.query_one(HeaderTitle).size.width
        # 기기 플러그인(adb.*)을 가진 항목은 '기기 대기', 정적 항목은 그대로
        await wait_until(lambda: cell(app, "STORAGE-04", "status") == "기기 대기")
        assert cell(app, "RESILIENCE-02", "status") == "기기 대기" and cell(app, "STORAGE-01", "status") == "미점검"
        table_of(app).move_cursor(row=list(engine.items).index("STORAGE-04"))
        await pilot.pause()
        text = app.detail_plain
        assert "상태 기기 대기 (기기 미연결 대기 → 재연결 시 기기 플러그인 자동 실행, 직전 판정 미점검)" in text
        assert "실행 상태: 기기 미연결 대기 (재연결 시 실행)" in text and "다음 자동 실행" not in text
        assert any("기기 연결 해제" in line for line in log_lines(app))

        await engine._set_device(True, "ok")
        await wait_until(lambda: "시뮬레이션" in app.sub_title)
        assert "기기 미연결" not in app.sub_title
        await wait_until(lambda: cell(app, "STORAGE-04", "status") == "미점검")
        assert any("기기 연결됨" in line for line in log_lines(app))
        await wait_until(lambda: "다음 자동 실행" in app.detail_plain)


async def test_queued_payload_from_engine_snapshot_renders_waiting_state():
    """max_parallel=1 엔진에서 슬롯을 기다리는 항목의 실제 페이로드(queued=True)를 스냅샷으로 받으면 표는 '대기', 상세는 슬롯 대기와
    직전 판정을 표시하고 카운트다운을 숨긴다. 완료 이벤트 후에는 플러그인 data 압축 표기와 증적 줄 수가 보인다."""
    _GATE.clear()
    engine = Engine(blocking_checklist(), Target(platform="android", package="com.example.demoapp", device="demo"),
                    run_on_start=False, max_parallel=1, device_poll=0, watch_inputs=False)
    await engine.start()
    tasks = [asyncio.create_task(engine.run_item(iid, by="test")) for iid in ("Q-01", "Q-02")]
    try:
        await asyncio.sleep(0.2)
        snap = engine.snapshot()
        by_id = {it["id"]: it for it in snap["items"]}
        assert by_id["Q-01"]["running"] is True and by_id["Q-02"]["queued"] is True and snap["summary"]["queued"] == 1
        client = ScriptedClient(snap)
        app = XraygunApp(client)
        async with app.run_test(size=SIZE) as pilot:
            await wait_until(lambda: table_of(app).row_count == 2)
            await pilot.pause()
            assert cell(app, "Q-01", "status") == "점검중" and cell(app, "Q-02", "status") == "대기"
            table_of(app).move_cursor(row=1)
            await pilot.pause()
            text = app.detail_plain
            assert "상태 대기 (실행 슬롯 대기, 직전 판정 미점검)" in text
            assert "실행 상태: 대기 (실행 슬롯 대기)" in text and "다음 자동 실행" not in text
            _GATE.set()
            await asyncio.gather(*tasks)
            for iid in ("Q-01", "Q-02"):
                client.push({"type": "item", "ts": snap["ts"], "item": engine.item_payload(iid), "summary": engine.summary()})
            await wait_until(lambda: cell(app, "Q-02", "status") == "확인필요" and cell(app, "Q-01", "status") == "확인필요")
            await pilot.pause()
            text = app.detail_plain
            assert "tuitest.block" in text and "[확인필요]" in text and "실행 슬롯 대기" not in text
            assert '증적 1줄 | data: names=[n0, n1, n2, n3, n4, n5 외 3건], nested={"k":[1,2]}, flag=True' in text
            assert "증적 파일 (0)" in text
    finally:
        _GATE.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        await engine.stop()


def _crafted_snapshot() -> dict[str, Any]:
    """실기기 대상 형식의 스냅샷: 입력 경로, 아티팩트, 점검 환경, 플러그인 data·files, 점검자 비고·자동 요약, kind 가 있는 이력."""
    snap = make_engine().snapshot()
    snap["target"].update({"device": "emulator-5554", "source_dir": "/work/decompiled", "manifest": "/work/decompiled/AndroidManifest.xml",
                           "apk": "/work/apk/base.apk", "ipa": None, "app_dir": None})
    snap["backend"] = "adb -s emulator-5554"
    snap["device"] = {"connected": True, "detail": "adb -s emulator-5554", "since": "2026-11-12T10:00:00+09:00"}
    snap["environment"] = {"props": {"ro.product.model": "Pixel 7", "ro.build.version.release": "14", "ro.build.version.sdk": "34",
                                     "ro.build.type": "user"}, "check": "adb.device_info", "status": "review"}
    snap["artifact"] = {"path": "/work/apk/base.apk", "name": "base.apk", "sha256": "abcdef0123456789" * 4, "version": "2.0.1"}
    item = next(it for it in snap["items"] if it["id"] == "STORAGE-01")
    item["checks"].append({"name": "adb.screenshot", "params": {"keep": 2}, "interval": 30, "timeout": 120})   # 결과가 있는 스펙만 표시
    item["state"].update({
        "status": "fail", "locked": True, "note": "점검자 메모: 토큰 평문 확인", "note_manual": True,
        "auto_summary": "[source.grep] 민감 키 저장 2건 → 평문 저장 노출",
        "evidence": ["[source.grep] 민감 키 저장 2건 (ts)", "  [SharedPreferences 민감 키 저장] a/Login.java:12: putString(\"token\", t)"],
        "results": {"source.grep": {"status": "fail", "summary": "민감 키 저장 2건 → 평문 저장 노출", "ts": "2026-11-12T10:01:00+09:00",
                                    "evidence": ["[SharedPreferences 민감 키 저장] a/Login.java:12: putString(\"token\", t)"],
                                    "data": {"counts": {"SharedPreferences 민감 키 저장": 2}, "scanned": 120, "truncated": False,
                                             "names": [f"n{i}" for i in range(8)]}},
                    "adb.screenshot": {"status": "review", "summary": "화면 캡처 저장 → 수동 확인", "ts": "2026-11-12T10:01:05+09:00",
                                       "evidence": ["저장 경로: /ev/screenshots/shot.png"],
                                       "data": {"path": "/ev/screenshots/shot.png", "kept": 1, "files": ["screenshots/shot.png"]}}},
        "history": [{"ts": "2026-11-12T10:01:00+09:00", "status": "fail", "by": "auto(startup)", "note": "", "kind": "auto"},
                    {"ts": "2026-11-12T10:02:00+09:00", "status": "fail", "by": "tui", "note": "", "kind": "confirm"},
                    {"ts": "2026-11-12T10:03:00+09:00", "status": "fail", "by": "tui", "note": "점검자 메모: 토큰 평문 확인", "kind": "note"},
                    {"ts": "2026-11-12T10:04:00+09:00", "status": "review", "by": "cli", "note": "", "kind": "manual"},
                    {"ts": "2026-11-12T10:05:00+09:00", "status": "fail", "by": "legacy", "note": "구 형식"}],
    })
    item["files"] = [{"check": "adb.screenshot", "path": "screenshots/shot.png", "url": "/evidence/screenshots/shot.png"}]
    return snap


async def test_detail_shows_inputs_files_data_auto_summary_history_kinds_and_environment():
    client = ScriptedClient(_crafted_snapshot())
    app = XraygunApp(client)
    async with app.run_test(size=(200, 50)) as pilot:
        await wait_until(lambda: table_of(app).row_count > 0)
        await pilot.pause()
        assert "기기 연결됨" in app.sub_title and "시뮬레이션" not in app.sub_title
        env = environment_text(app)
        assert all(part in env for part in ("Pixel 7", "Android 14", "SDK 34", "user", "base.apk", "v2.0.1", "sha256 abcdef012345"))
        assert "…" not in env and all(cell_len(line) <= 28 for line in env.splitlines())
        table_of(app).move_cursor(row=0)
        await pilot.pause()
        text = app.detail_plain
        idx = text.index("입력 경로")
        assert idx < text.index("설명") and "  source_dir: /work/decompiled\n" in text
        assert "  manifest: /work/decompiled/AndroidManifest.xml\n" in text and "  apk: /work/apk/base.apk\n" in text
        assert "ipa:" not in text and "app_dir:" not in text   # 없는 입력은 표시하지 않음
        assert ("증적 1줄 | data: counts={\"SharedPreferences 민감 키 저장\":2}, scanned=120, truncated=False, "
                "names=[n0, n1, n2, n3, n4, n5 외 2건]") in text
        assert "증적 1줄 | data: path=/ev/screenshots/shot.png, kept=1, files=1개" in text
        assert "증적 파일 (1)" in text and "  screenshots/shot.png (adb.screenshot)" in text
        assert "점검자 메모: 토큰 평문 확인" in text and "  자동 요약: [source.grep] 민감 키 저장 2건 → 평문 저장 노출" in text
        assert "이력 (5)" in text
        for marker in ("[자동 판정] 취약 (auto(startup))", "[판정 확정] 취약 (tui)", "[비고] 취약 (tui) 점검자 메모",
                       "[수동 판정] 확인필요 (cli)"):
            assert marker in text, marker
        assert "취약 (legacy) 구 형식" in text and "[] 취약" not in text   # kind 없는 구 형식 이력은 표기 생략
        # device 이벤트: 연결 해제 사유 표시 → 재연결 + 점검 환경 갱신
        client.push({"type": "device", "ts": "2026-11-12T10:10:00+09:00",
                     "device": {"connected": False, "detail": "기기 미연결 또는 상태 비정상 (adb get-state: error)", "since": "2026-11-12T10:10:00+09:00"}})
        await wait_until(lambda: "기기 미연결 (기기 미연결 또는 상태 비정상 (adb get-state: error))" in app.sub_title)
        client.push({"type": "device", "ts": "2026-11-12T10:11:00+09:00",
                     "device": {"connected": True, "detail": "adb -s emulator-5554", "since": "2026-11-12T10:11:00+09:00"},
                     "environment": {"props": {"ro.product.model": "Pixel 8", "ro.build.version.release": "15",
                                               "ro.build.version.sdk": "35", "ro.build.type": "user"}}})
        await wait_until(lambda: "기기 연결됨" in app.sub_title and "Pixel 8" in environment_text(app))
        assert "Android 15" in environment_text(app) and "SDK 35" in environment_text(app)
        # 항목 이벤트의 summary.device 로도 기기 상태를 따라간다
        payload = _crafted_snapshot()["items"][0]
        payload["device_wait"] = True
        summary = dict(_crafted_snapshot()["summary"])
        summary["device"] = {"connected": False, "detail": "adb get-state 실패", "since": "2026-11-12T10:12:00+09:00"}
        client.push({"type": "item", "ts": "2026-11-12T10:12:00+09:00", "item": payload, "summary": summary})
        await wait_until(lambda: "기기 미연결 (adb get-state 실패)" in app.sub_title)
        await wait_until(lambda: cell(app, "STORAGE-01", "status") == "기기 대기")


async def test_header_keeps_short_device_label_on_narrow_terminal():
    """120열: 긴 미연결 사유는 줄이고(짧은 표기) 연결 상태·기기 상태가 헤더에 남는다."""
    snap = _crafted_snapshot()
    snap["device"] = {"connected": False, "detail": "기기 미연결 또는 상태 비정상 (adb get-state: error: no devices/emulators found)",
                      "since": "2026-11-12T10:00:00+09:00"}
    app = XraygunApp(ScriptedClient(snap), dashboard_url="http://127.0.0.1:8841")
    async with app.run_test(size=(120, 40)) as pilot:
        await wait_until(lambda: table_of(app).row_count > 0)
        await pilot.pause()
        assert "기기 미연결" in app.sub_title and "연결됨 (scripted)" in app.sub_title and "http://127.0.0.1:8841" in app.sub_title
        assert "adb get-state" not in app.sub_title   # 폭 부족 → 사유 생략
        assert "adb get-state" in app.device_label     # 전체 표기는 속성으로 유지
        assert cell_len(f"{app.title} — {app.sub_title}") <= app.query_one(HeaderTitle).size.width


async def test_live_screenshot_files_from_simulation_backend_appear_in_detail(tmp_path):
    """adb.screenshot 이 시뮬레이션 백엔드(screencap PNG)로 evidence_dir 에 남긴 파일이 페이로드 files 로 상세 패널에 나타난다."""
    items = [CheckItem(id="S-01", group="S", title="화면 캡처", method="auto", checks=[CheckSpec("adb.screenshot", {"keep": 2})])]
    checklist = Checklist(name="shot-test", version="1", groups=[{"id": "S", "title": "S"}], items=items)
    engine = Engine(checklist, Target(platform="android", package="com.example.demoapp", device="demo",
                                     evidence_dir=str(tmp_path / "evidence")),
                    run_on_start=False, device_poll=0, watch_inputs=False)
    await engine.start()
    app = XraygunApp(InProcessClient(engine))
    try:
        async with app.run_test(size=(200, 50)) as pilot:
            await wait_until(lambda: table_of(app).row_count == 1)
            await pilot.pause()
            await pilot.press("r")
            await wait_until(lambda: "adb.screenshot" in engine.states["S-01"].results)
            await wait_until(lambda: "증적 파일 (1)" in app.detail_plain)
            text = app.detail_plain
            line = next(ln for ln in text.splitlines() if ln.strip().startswith("screenshots/com.example.demoapp_"))
            assert line.endswith("(adb.screenshot)")
            flat = re.sub(r"\s+", "", text)          # E2E-11: 긴 증적 경로가 있는 줄은 200열에서도 접히므로 공백 무시 비교
            assert "files=1개" in flat and "kept=1" in flat
            rel = line.strip().split(" ")[0]
            assert (tmp_path / "evidence" / rel).is_file()
            assert engine.item_payload("S-01")["files"][0]["url"] == f"/evidence/{rel}"
    finally:
        await engine.stop()


# ---------------------------------------------------------------- P12: 후킹·트래픽 (스냅샷 hooks / traffic, h 하단 패널 순환, 상세 절)
sys.path.insert(0, str(ROOT / "tests"))
from fakes import FakeFlowService, FakeHooksService, flow_summary, make_flow, make_hook_event, make_script, make_session  # noqa: E402
from xraygun.tui import (  # noqa: E402
    HOOK_KIND_KO, OBSERVATION_LIMIT, PANE_KO, PANES, bound_hook_scripts, flow_line, flow_observation_lines, hook_event_line,
    hook_event_total, hook_observation_lines, hooks_line, pinned_evidence_lines, traffic_line, traffic_warning,
)


def _p12_hooks(**kw) -> FakeHooksService:
    return FakeHooksService(
        scripts=[make_script(name="crypto_params_android", items=["CRYPTO-01"]),
                 make_script(name="custom_demo", mode="custom", origin="project", items=["STORAGE-01"]),
                 make_script(name="hook_detection_probe_android", mode="probe")],
        events=[make_hook_event(seq=3, ts=1_700_000_000_000.0, script="custom_demo", items=["STORAGE-01"],
                                api="android.app.SharedPreferencesImpl$EditorImpl.putString", args=["auth_token"], ret=None,
                                tags=["prefs-write"], test="MASTG-TEST-0287")], **kw)


def _p12_snapshot(*, warning: str | None = None) -> dict[str, Any]:
    snap = _crafted_snapshot()
    snap["hooks"] = _p12_hooks().status()
    traffic = FakeFlowService(flows=[make_flow(ts=1_700_000_000.0),
                                     make_flow(kind="tls_failed", host="pinned.demo.test", ts=1_700_000_001.0),
                                     make_flow(scheme="http", host="cdn.demo.test", path="/config.json", ts=1_700_000_002.0)],
                              sessions=[make_session(ca_trust="system")], warning=warning)
    snap["traffic"] = traffic.status()
    item = next(it for it in snap["items"] if it["id"] == "STORAGE-01")
    item["checks"] += [{"name": "hook.observe", "params": {"scripts": ["custom_demo"]}, "interval": 20, "timeout": 30},
                       {"name": "flow.cleartext", "params": {}, "interval": 30, "timeout": 30}]
    item["state"]["results"].update({
        "hook.observe": {"status": "review", "summary": "사용자 스크립트 관측 1건 → 수동 확인", "ts": "2026-11-12T10:06:00+09:00",
                         "evidence": ["[10:05:59] 신규 android.app.SharedPreferencesImpl$EditorImpl.putString(auth_token) [prefs-write]",
                                      "    at com.example.Login.save(Login.java:12)"],
                         "data": {"session_id": "hk-20260101-000000-4242", "scripts": ["custom_demo"], "events": 1, "unique": 1,
                                  "files": ["hooks/hk-20260101-000000-4242/custom_demo.jsonl"]}},
        "flow.cleartext": {"status": "fail", "summary": "평문 HTTP 1건 → 도청·변조 노출", "ts": "2026-11-12T10:06:01+09:00",
                           "evidence": ["[10:05:58] 신규 HTTP GET http://cdn.demo.test:80/config.json → 200 | cleartext (귀속=높음, 출처=mitmproxy, 세션=cap-demo)",
                                        "증적 파일: flows/flows.jsonl"],
                           "data": {"session": "cap-demo", "flows": 3, "counts": {"cleartext": 1}, "flow_ids": ["f-1"], "hosts": ["cdn.demo.test"],
                                    "files": ["flows/flows.jsonl"]}}})
    item["state"]["pinned"] = [
        {"kind": "flow", "ref": "f-0123456789ab", "label": "PUT https://api.demo.test/v1/profile → 200", "note": "프로필 갱신",
         "ts": "2026-11-12T10:07:00+09:00", "by": "manual"},
        {"kind": "hook", "ref": "hk-20260101-000000-4242:3", "label": "[custom_demo] putString(auth_token)", "note": "",
         "ts": "2026-11-12T10:08:00+09:00", "by": "manual"}]
    return snap


def test_p12_line_helpers():
    status = _p12_hooks().status()
    assert hooks_line(status) == "후킹 부착됨 · pid 4242 · 스크립트 3 · 이벤트 1"
    assert hook_event_total(status["counts"]) == 1 and hook_event_total(None) == 0
    assert hooks_line(None) == "" and hooks_line({}) == ""
    assert hooks_line(_p12_hooks(state="waiting").status()).startswith("후킹 앱 대기 · pid ")
    assert hooks_line(_p12_hooks(state="idle").status()) == "후킹 미부착 · pid - · 스크립트 3 · 이벤트 1"
    traffic = _p12_snapshot()["traffic"]
    assert traffic_line(traffic) == "트래픽 3건 · 세션 cap-demo · 평문 1 · TLS 실패 1 · CA 시스템 저장소"
    assert traffic_line(None) == "" and traffic_warning(None) == "" and traffic_warning(traffic) == ""
    assert traffic_warning(_p12_snapshot(warning="캡처 세션 없음 → xraygun flows session start")["traffic"]) == "캡처 세션 없음 → xraygun flows session start"
    no_session = dict(traffic, active_session=None, ca_trust_ko=None)
    assert traffic_line(no_session).endswith("· 세션 없음 · 평문 1 · TLS 실패 1 · CA 미확인")       # U2: 대시보드 칩과 같은 '세션 없음'
    ev = make_hook_event(seq=9, ts=1_700_000_000_000.0, script="custom_demo", items=["STORAGE-01"], count=3,
                         api="android.app.SharedPreferencesImpl$EditorImpl.putString", args=["auth_token", "v"], ret="void", tags=["prefs-write"]).to_dict()
    line = hook_event_line(ev)
    assert line.startswith("[") and line.endswith("] custom_demo 증적 android.app.SharedPreferencesImpl$EditorImpl.putString(auth_token, v) → void [prefs-write] ×3 → STORAGE-01")
    assert hook_event_line({"kind": "verdict", "ts": 1, "script": "s", "status": "fail", "summary": "요약", "item": "AUTH-01"}).endswith("s 판정(항목) fail 요약 → AUTH-01")
    assert hook_event_line({"kind": "log", "ts": 1, "script": "s", "level": "warn", "msg": "메시지"}).endswith("s 로그 warn: 메시지")
    assert hook_event_line({"kind": "file", "ts": 1, "script": "s", "name": "dump.txt", "mime": "text/plain"}).endswith("s 파일 dump.txt (text/plain)")
    assert hook_event_line({"kind": "progress", "ts": 1, "script": "s", "extra": {"phase": "hooked"}}).endswith("s 진행 hooked")
    assert hook_event_line({"kind": "hello", "ts": 1, "script": "s", "extra": {"fridaVersion": "17.26.2", "pid": 4242}}).endswith("s 시작 frida 17.26.2 pid 4242")
    assert hook_event_line({"kind": "summary", "dropped": 7}) == "[--:--:--] 후킹 이벤트 7건 생략 (배치 상한)"
    assert hook_event_line("bad") == "" and HOOK_KIND_KO["verdict"] == "판정(항목)"
    rows = [flow_summary(f) for f in (make_flow(ts=1_700_000_000.0), make_flow(kind="tls_failed", host="pinned.demo.test", ts=1_700_000_000.0),
                                      make_flow(scheme="http", host="cdn.demo.test", path="/config.json", ts=1_700_000_000.0))]
    assert flow_line(rows[0]).endswith("] HTTP GET api.demo.test/v1/profile → 200 TLSv1.3 귀속=높음 [decrypted]")
    assert flow_line(rows[1]).endswith("] TLS 실패 pinned.demo.test → 핸드셰이크 실패 TLSv1.3 귀속=높음 [handshake_failed]")
    assert flow_line(rows[2]).endswith("] HTTP GET cdn.demo.test/config.json → 200 평문 귀속=높음 [cleartext]")
    assert flow_line(None) == ""


def test_p12_observation_helpers():
    snap = _p12_snapshot()
    item = next(it for it in snap["items"] if it["id"] == "STORAGE-01")
    assert bound_hook_scripts(item, snap["hooks"]) == {"custom_demo"}
    assert bound_hook_scripts({"id": "CRYPTO-01", "checks": [{"name": "hook.observe", "params": {"scripts": "builtin:crypto_params"}}]}) == {"crypto_params"}
    events = [make_hook_event(seq=i, ts=1_700_000_000_000.0 + i, script="custom_demo", items=["STORAGE-01"], args=[f"k{i}"]).to_dict()
              for i in range(1, 15)]
    events.append(make_hook_event(seq=99, script="crypto_params_android", items=["CRYPTO-01"]).to_dict())   # 다른 항목 → 제외
    events.append({"kind": "summary", "dropped": 2})
    lines = hook_observation_lines(item, events, snap["hooks"])
    assert len(lines) == OBSERVATION_LIMIT == 10 and all("custom_demo" in ln for ln in lines)
    assert lines[0].endswith("→ STORAGE-01") and "seq" not in lines[0]
    assert "(k14)" in lines[0] and "(k5)" in lines[-1] and not any("CRYPTO-01" in ln for ln in lines)   # 최신이 먼저, 10건
    # 라이브 이벤트가 없으면 hook.* 결과의 증적 줄 (백트레이스 들여쓰기 줄 제외)
    fallback = hook_observation_lines(item, [], snap["hooks"])
    assert fallback == ["[custom_demo] [10:05:59] 신규 android.app.SharedPreferencesImpl$EditorImpl.putString(auth_token) [prefs-write]"]
    assert hook_observation_lines({"id": "X", "state": {}}, events, None) == []
    assert flow_observation_lines(item) == [
        "[flow.cleartext] [10:05:58] 신규 HTTP GET http://cdn.demo.test:80/config.json → 200 | cleartext (귀속=높음, 출처=mitmproxy, 세션=cap-demo)"]
    assert flow_observation_lines({"state": {"results": {"source.grep": {"evidence": ["x"]}}}}) == []
    assert pinned_evidence_lines(item["state"]) == ["플로우 f-0123456789ab PUT https://api.demo.test/v1/profile → 200 (프로필 갱신)",
                                                    "후킹 hk-20260101-000000-4242:3 [custom_demo] putString(auth_token) (-)"]
    assert pinned_evidence_lines({"pinned": ["bad"]}) == [] and pinned_evidence_lines(None) == []


async def test_environment_shows_hooks_and_traffic_lines_and_warning():
    app = XraygunApp(ScriptedClient(_p12_snapshot(warning="캡처 세션 없음 → xraygun flows session start")))
    async with app.run_test(size=(200, 50)) as pilot:
        await wait_until(lambda: table_of(app).row_count > 0)
        await pilot.pause()
        env = environment_text(app)
        for part in ("후킹 부착됨", "pid 4242", "스크립트 3", "이벤트 1", "트래픽 3건", "세션 cap-demo", "평문 1", "TLS 실패 1", "CA 시스템 저장소",
                     "캡처 세션 없음 →", "xraygun flows session start"):
            assert part in env, part
        assert "…" not in env and all(cell_len(line) <= 28 for line in env.splitlines())
        assert "캡처 세션 없음 →\nxraygun flows session start" in env   # 명령은 한 줄로 유지
        assert app.hooks and app.hooks["state"] == "attached" and app.traffic and app.traffic["flows"] == 3


def test_traffic_line_prefers_the_active_session_ca_trust_over_a_stale_label():
    stale = {"flows": 12, "cleartext": 1, "tls_failed": 2, "ca_trust": "system", "ca_trust_ko": "시스템 저장소",
             "active_session": {"id": "cap-b", "ca_trust": "none"}}
    assert traffic_line(stale) == "트래픽 12건 · 세션 cap-b · 평문 1 · TLS 실패 2 · CA 미설치"
    assert traffic_line(dict(stale, active_session=None)).endswith("CA 시스템 저장소")       # 활성 세션 없으면 스냅샷 값
    assert traffic_line(dict(stale, active_session={"id": "cap-c"})).endswith("CA 시스템 저장소")


async def test_flows_event_with_a_new_session_updates_the_ca_label():
    client = ScriptedClient(_p12_snapshot())
    app = XraygunApp(client)
    async with app.run_test(size=(200, 50)) as pilot:
        await wait_until(lambda: "CA 시스템 저장소" in environment_text(app))
        stats = {"flows": 12, "hosts": 3, "tls_failed": 2, "cleartext": 1, "sensitive": 0, "last_ts": None, "unsessioned": 0, "warning": None,
                 "active_session": {"id": "cap-b", "ca_trust": "none"}}
        client.push({"type": "flows", "ts": "2026-11-12T10:30:00+09:00", "added": [], "stats": stats})
        await wait_until(lambda: "CA 미설치" in environment_text(app))
        env = environment_text(app)
        assert "세션 cap-b" in env and "CA 시스템 저장소" not in env and "ca_trust_ko" not in (app.traffic or {})
        await pilot.pause()


def test_tui_lines_escape_terminal_control_characters():
    from rich.text import Text

    from xraygun.tui import safe_text

    hostile = "k\x1b]0;PWNED\x07\x1b[2J\x9b31m\u202e"
    line = hook_event_line({"kind": "evidence", "ts": 1, "script": "s\x1b[2J", "api": "a\x1b]8;;x", "args": [hostile], "tags": ["t\x1b"]})
    assert "\x1b" not in line and "\x9b" not in line and "\u202e" not in line and "\\x1b]0;PWNED" in line
    row = flow_line({"kind": "http", "ts": 1, "method": "GET", "host": "h\x1b[2J", "path": "/p\x1b", "tags": ["x\x9b"]})
    assert "\x1b" not in row and "\x9b" not in row and "\\x1b[2J" in row
    plain = Text("정상 줄", style="bold")
    assert safe_text(plain) is plain                                                        # 정상 텍스트는 그대로
    cleaned = safe_text(Text("a\x1b[2Jb\nc", style="red"))
    assert cleaned.plain == "a\\x1b[2Jb\nc" and str(cleaned.style) == "red"


async def test_detail_and_log_panes_never_carry_raw_escape_sequences():
    snap = _p12_snapshot()
    item = next(it for it in snap["items"] if it["id"] == "STORAGE-01")
    item["state"]["evidence"] = ["[10:00:00] putString(k\x1b]0;PWNED\x07)"]
    item["state"]["note"] = "비고\x1b[2J"
    client = ScriptedClient(snap)
    app = XraygunApp(client)
    async with app.run_test(size=(200, 50)) as pilot:
        await wait_until(lambda: table_of(app).row_count > 0)
        await pilot.pause()
        row = next(i for i, iid in enumerate(app.item_order) if iid == "STORAGE-01")
        table_of(app).move_cursor(row=row)
        await pilot.pause()
        await wait_until(lambda: "putString" in app.detail_plain)
        assert "\x1b" not in app.detail_plain and "\\x1b]0;PWNED" in app.detail_plain
        client.push({"type": "log", "log": {"ts": "2026-11-12T10:31:00+09:00", "level": "warn", "msg": "로그\x1b[2J", "item": None}})
        await wait_until(lambda: any("로그" in line for line in app.pane_lines("log")))
        assert not any("\x1b" in line for line in app.pane_lines("log"))


async def test_legacy_snapshot_without_services_has_no_hook_or_traffic_lines():
    app = XraygunApp(ScriptedClient(_crafted_snapshot()))
    async with app.run_test(size=(200, 50)) as pilot:
        await wait_until(lambda: table_of(app).row_count > 0)
        await pilot.pause()
        assert app.hooks is None and app.traffic is None
        env = environment_text(app)
        assert "후킹" not in env and "트래픽" not in env
        table_of(app).move_cursor(row=0)
        await pilot.pause()
        text = app.detail_plain
        assert "후킹 관찰" not in text and "트래픽 (" not in text and "수동 지정 증적" not in text


async def test_hook_event_notice_pane_cycle_and_search_typing():
    client = ScriptedClient(_p12_snapshot())
    app = XraygunApp(client)
    async with app.run_test(size=(200, 50)) as pilot:
        await wait_until(lambda: table_of(app).row_count > 0)
        await pilot.pause()
        assert app.pane == "log" and PANES == ("log", "hooks", "flows") and PANE_KO["flows"] == "트래픽"
        # hook 이벤트: 상태 변화 알림 + 점검 환경 갱신
        detached = _p12_hooks(state="detached", detail="com.example.demoapp pid 4242 (attach) 분리").status()
        client.push({"type": "hook", "ts": "2026-11-12T10:20:00+09:00", "hook": detached})
        await wait_until(lambda: "후킹 분리됨" in environment_text(app))
        assert app.local_notices[-1]["msg"] == "후킹 세션 분리됨: com.example.demoapp pid 4242 (attach) 분리"
        assert app.local_notices[-1]["level"] == "warn"
        n = len(app.local_notices)
        client.push({"type": "hook", "ts": "2026-11-12T10:20:01+09:00", "hook": detached})   # 같은 상태 → 알림 없음
        await pilot.pause()
        await pilot.pause()
        assert len(app.local_notices) == n
        # hook_events / flows 이벤트는 패널 버퍼에만 쌓인다
        ev = make_hook_event(seq=11, ts=1_700_000_000_000.0, script="crypto_params_android", items=["CRYPTO-01"]).to_dict()
        client.push({"type": "hook_events", "ts": "2026-11-12T10:21:00+09:00", "events": [ev, {"kind": "summary", "dropped": 1}]})
        row = flow_summary(make_flow(scheme="http", host="cdn.demo.test", path="/config.json", ts=1_700_000_002.0))
        client.push({"type": "flows", "ts": "2026-11-12T10:21:01+09:00", "added": [row],
                     "stats": {"flows": 4, "hosts": 3, "tls_failed": 1, "cleartext": 2, "sensitive": 0, "active_session": None,
                               "last_ts": 1_700_000_002.0, "unsessioned": 1, "warning": "캡처 세션 없음 → xraygun flows session start"}})
        await wait_until(lambda: len(app.pane_lines("flows")) == 1 and len(app.pane_lines("hooks")) == 2)
        assert len(app.local_notices) == n
        assert "crypto_params_android 증적 javax.crypto.Cipher.getInstance(AES) → Cipher(AES/ECB/PKCS5Padding) [cipher, ecb-default] → CRYPTO-01" in app.pane_lines("hooks")[0]
        assert app.pane_lines("hooks")[1] == "[--:--:--] 후킹 이벤트 1건 생략 (배치 상한)"
        assert app.pane_lines("flows")[0].endswith("] HTTP GET cdn.demo.test/config.json → 200 평문 귀속=높음 [cleartext]")
        await wait_until(lambda: "트래픽 4건" in environment_text(app) and "xraygun flows session start" in environment_text(app)
                         and "세션 없음" in environment_text(app))
        assert not any("crypto_params_android" in line for line in log_lines(app))   # 로그 패널에는 섞이지 않음
        # h: 로그 → 후킹 → 트래픽 → 로그
        await pilot.press("h")
        await pilot.pause()
        assert app.pane == "hooks" and app.local_notices[-1]["msg"] == "하단 패널: 후킹"
        assert any("crypto_params_android 증적" in line for line in log_lines(app))
        await pilot.press("h")
        await pilot.pause()
        assert app.pane == "flows" and app.local_notices[-1]["msg"] == "하단 패널: 트래픽"
        lines = log_lines(app)
        assert any("cdn.demo.test/config.json" in line for line in lines) and not any("crypto_params_android" in line for line in lines)
        ev2 = make_hook_event(seq=12, ts=1_700_000_000_000.0, script="crypto_params_android", items=["CRYPTO-01"]).to_dict()
        client.push({"type": "hook_events", "ts": "2026-11-12T10:22:00+09:00", "events": [ev2]})
        await wait_until(lambda: len(app.pane_lines("hooks")) == 3)
        assert not any("crypto_params_android" in line for line in log_lines(app))   # 보이지 않는 패널의 이벤트는 버퍼에만
        await pilot.press("h")
        await pilot.pause()
        assert app.pane == "log" and app.local_notices[-1]["msg"] == "하단 패널: 로그"
        assert any("하단 패널: 트래픽" in line for line in log_lines(app)) and not any("cdn.demo.test" in line for line in log_lines(app))
        # 검색 입력 중의 h 는 단축키가 아니다
        await pilot.press("slash")
        await pilot.pause()
        await pilot.press(*"hook")
        await pilot.pause()
        assert app.query_one("#search", Input).value == "hook" and app.pane == "log"
        await pilot.press("escape")
        await pilot.pause()
        await pilot.press("h")
        await pilot.pause()
        assert app.pane == "hooks"


async def test_empty_panes_show_placeholders_and_legacy_server_notice():
    app = XraygunApp(ScriptedClient(_p12_snapshot()))
    async with app.run_test(size=(200, 50)) as pilot:
        await wait_until(lambda: table_of(app).row_count > 0)
        await pilot.pause()
        await pilot.press("h")
        await pilot.pause()
        assert any("후킹 이벤트 없음 → 앱 기능 수행 후 확인" in line for line in log_lines(app))
        await pilot.press("h")
        await pilot.pause()
        assert any("플로우 없음 → 프록시 애드온 연결(xraygun proxy addon-path)" in line for line in log_lines(app))
    legacy = XraygunApp(ScriptedClient(_crafted_snapshot()))
    async with legacy.run_test(size=(200, 50)) as pilot:
        await wait_until(lambda: table_of(legacy).row_count > 0)
        await pilot.pause()
        await pilot.press("h")
        await pilot.pause()
        assert any("후킹 서비스 비활성 (hooks.enabled: false)" in line for line in log_lines(legacy))
        await pilot.press("h")
        await pilot.pause()
        assert any("트래픽 분석 비활성 (traffic.enabled: false)" in line for line in log_lines(legacy))


async def test_detail_shows_hook_flow_and_pinned_sections():
    client = ScriptedClient(_p12_snapshot())
    app = XraygunApp(client)
    async with app.run_test(size=(200, 50)) as pilot:
        await wait_until(lambda: table_of(app).row_count > 0)
        await pilot.pause()
        table_of(app).move_cursor(row=0)   # STORAGE-01
        await pilot.pause()
        text = app.detail_plain
        assert "증적 파일 (1)" in text
        files_idx, hook_idx, flow_idx, pin_idx, note_idx = (text.index(m) for m in ("증적 파일 (1)", "후킹 관찰 (1)", "트래픽 (1)", "수동 지정 증적 (2)", "\n비고\n"))
        assert files_idx < hook_idx < flow_idx < pin_idx < note_idx
        assert "  [custom_demo] [10:05:59] 신규 android.app.SharedPreferencesImpl$EditorImpl.putString(auth_token) [prefs-write]\n" in text
        assert "  [flow.cleartext] [10:05:58] 신규 HTTP GET http://cdn.demo.test:80/config.json → 200 | cleartext" in text
        assert "  플로우 f-0123456789ab PUT https://api.demo.test/v1/profile → 200 (프로필 갱신)\n" in text
        assert "  후킹 hk-20260101-000000-4242:3 [custom_demo] putString(auth_token) (-)\n" in text
        assert "hook.observe" in text and "(20초 주기)" in text and "flow.cleartext" in text
        # 라이브 후킹 이벤트가 들어오면 관찰 절이 이벤트 줄로 바뀐다 (항목을 지목한 이벤트만)
        ev = make_hook_event(seq=21, ts=1_700_000_000_000.0, script="custom_demo", items=["STORAGE-01"],
                             api="android.app.SharedPreferencesImpl$EditorImpl.putString", args=["pin_code"], ret=None, tags=["prefs-write"]).to_dict()
        other = make_hook_event(seq=22, ts=1_700_000_000_000.0, script="crypto_params_android", items=["CRYPTO-01"]).to_dict()
        client.push({"type": "hook_events", "ts": "2026-11-12T10:30:00+09:00", "events": [ev, other]})
        await wait_until(lambda: "후킹 관찰 (1)" in app.detail_plain and "putString(pin_code)" in app.detail_plain)
        assert "[10:05:59] 신규" not in app.detail_plain and "CRYPTO-01" not in app.detail_plain.split("후킹 관찰 (1)")[1].split("트래픽 (1)")[0]
        # 스펙·지정 증적이 없는 항목도 서비스가 켜져 있으면 절은 있고 안내만 표시
        table_of(app).move_cursor(row=1)   # STORAGE-02
        await pilot.pause()
        text = app.detail_plain
        assert "후킹 관찰 (0)" in text and "(없음: 후킹 이벤트 없음 → 앱 기능 수행 후 확인)" in text
        assert "트래픽 (0)" in text and "(없음: flow.* 결과 없음 → 캡처 세션에서 앱 기능 수행 후 확인)" in text
        assert "수동 지정 증적 (0)" in text and "(없음: xraygun flows pin / hooks pin 또는 대시보드의 증적 지정)" in text


async def test_p12_layout_still_fits_120x40_and_h_is_shown_in_two_footer_rows():
    app = XraygunApp(ScriptedClient(_p12_snapshot(warning="캡처 세션 없음 → xraygun flows session start")), dashboard_url="http://127.0.0.1:8841")
    async with app.run_test(size=(120, 40)) as pilot:
        await wait_until(lambda: table_of(app).row_count > 0)
        await pilot.pause()
        _assert_table_fits(app)
        footer_keys = list(app.query(FooterKey))
        # U12: 140열 미만에서는 Footer 를 두 줄로 나누므로 h 패널 키까지 모두 보인다
        assert {k.key for k in footer_keys} >= {"g", "v", "c", "n", "u", "r", "a", "f", "p", "slash", "e", "s", "l", "h", "q"}
        assert app.active_bindings["h"].binding.action == "cycle_pane" and app.active_bindings["h"].binding.show is True
        footer = app.query_one(Footer)
        assert footer.compact and footer.two_rows and footer.size.height == 2 and max(k.region.right for k in footer_keys) <= app.size.width
        assert cell_len(f"{app.title} — {app.sub_title}") <= app.query_one(HeaderTitle).size.width
        await pilot.press("h")
        await pilot.pause()
        assert app.pane == "hooks"


async def test_scripted_client_seeds_hook_and_flow_panes_from_the_rest_lists():
    """스냅샷 수신 뒤 _seed_panes 워커가 client.hook_events()/flows() 로 패널 버퍼를 채운다 (서버 재접속 후 최근 관측 복원)."""
    client = ScriptedClient(_p12_snapshot())
    client.hook_events_data = [make_hook_event(seq=21, ts=1_700_000_000_000.0, script="crypto_params_android", items=["CRYPTO-01"]).to_dict()]
    # 서버 GET /api/flows 기본(desc): 최근 행이 먼저 → 패널에는 시간 순(오래된 줄 위)으로 쌓는다
    client.flows_data = [flow_summary(make_flow(scheme="http", host="cdn.demo.test", path="/config.json", ts=1_700_000_002.0)),
                         flow_summary(make_flow(host="old.demo.test", path="/first", ts=1_700_000_001.0))]
    app = XraygunApp(client)
    async with app.run_test(size=(200, 50)) as pilot:
        await wait_until(lambda: len(app.pane_lines("hooks")) == 1 and len(app.pane_lines("flows")) == 2)
        await pilot.pause()
        assert ("hook_events", None, None, 0, 200) in client.calls and ("flows", {"limit": 200}) in client.calls   # 최신 200건 (asc 아님)
        assert "crypto_params_android 증적" in app.pane_lines("hooks")[0]
        assert "old.demo.test/first" in app.pane_lines("flows")[0] and "cdn.demo.test/config.json" in app.pane_lines("flows")[1]
        assert await client.flow("missing") is None and (await client.hooks())["state"] == "attached"
        assert (await client.flow_session("start", name="x"))["name"] == "x" and (await client.hook_action("attach"))["ok"] is True
        assert (await client.flows_import("/tmp/a.har", kind="har"))["kind"] == "har" and await client.pin_evidence("STORAGE-01", "flow", "f-1") is None
        assert (await client.flow_stats())["flows"] == 3 and len(client.hook_events_data) == 1


# ---------------------------------------------------------------- gap-hunt round 1 (surface): U1, U12

async def test_footer_rows_summary_fit_and_pane_title_at_three_sizes():
    """U12: 100x30·120x40 은 두 줄 Footer(15개 키 전부), 200x50 은 한 줄; 접힌 요약 한 줄은 가용 폭 안; 로그 테두리에 현재 패널 이름."""
    for size, two_rows in (((100, 30), True), ((120, 40), True), ((200, 50), False)):
        app = XraygunApp(ScriptedClient(_p12_snapshot()), dashboard_url="http://127.0.0.1:8841")
        async with app.run_test(size=size) as pilot:
            await wait_until(lambda: table_of(app).row_count > 0)
            await pilot.pause()
            footer = app.query_one(Footer)
            keys = list(app.query(FooterKey))
            assert footer.two_rows is two_rows and footer.size.height == (2 if two_rows else 1), size
            assert {k.key for k in keys} >= {"g", "v", "c", "n", "u", "r", "a", "f", "p", "slash", "e", "s", "l", "h", "q"}, size
            assert max(k.region.right for k in keys) <= app.size.width, size
            assert len({k.region.y for k in keys}) == (2 if two_rows else 1), size
            if app.compact_layout:
                summary = app.query_one("#summary-line", Static)
                text = summary.render().plain
                assert "%" in text and "미점검" in text and cell_len(text) <= summary.size.width, (size, text)   # size 는 padding 제외 내용 폭
                assert summary.size.height == 1, size
            log = app.query_one("#log", RichLog)
            assert log.border_title == "로그 (h: 패널 전환)"
            await pilot.press("h")
            await pilot.pause()
            assert app.pane == "hooks" and log.border_title == "후킹 (h: 패널 전환)", size
            await pilot.press("h")
            await pilot.pause()
            assert app.pane == "flows" and log.border_title == "트래픽 (h: 패널 전환)", size


async def test_hook_pane_and_detail_empty_text_follow_the_service_state():
    """U1: 부착 전·분리 상태의 빈 후킹 패널은 '앱 기능 수행' 이 아니라 그 상태를 푸는 다음 단계를 적는다 (상세 패널의 후킹 관찰 절도 동일)."""
    snap = _p12_snapshot()
    snap["hooks"] = FakeHooksService(scripts=[make_script(name="custom_demo", mode="custom", origin="project", items=["STORAGE-01"])],
                                     events=[], state="idle").status()
    client = ScriptedClient(snap)
    app = XraygunApp(client)
    async with app.run_test(size=(200, 50)) as pilot:
        await wait_until(lambda: table_of(app).row_count > 0)
        await pilot.pause()
        await pilot.press("h")
        await pilot.pause()
        assert app.pane == "hooks"
        log_text = re.sub(r"\s+", " ", " ".join(strip.text for strip in app.query_one("#log", RichLog).lines))   # RichLog 는 긴 줄을 접는다
        assert "후킹 이벤트 없음 → 부착 전 (부착 버튼 또는 xraygun hooks attach)" in log_text and "앱 기능 수행" not in log_text
        detached = FakeHooksService(scripts=[], events=[], state="detached").status()
        detached["detached"] = {"reason": "device-lost", "reason_ko": "기기 미검출 (ZZZNOSUCH) → adb devices 로 확인", "crash": None,
                                "ts": "2026-11-17T16:38:49+00:00"}
        client.push({"type": "hook", "ts": "2026-11-17T16:38:49+00:00", "hook": detached})
        await wait_until(lambda: "후킹 분리됨" in environment_text(app))
        for _ in range(3):                                   # 후킹 → 트래픽 → 로그 → 후킹 (다시 그리며 새 상태 반영)
            await pilot.press("h")
            await pilot.pause()
        assert app.pane == "hooks"
        log_text = re.sub(r"\s+", " ", " ".join(strip.text for strip in app.query_one("#log", RichLog).lines))
        assert "후킹 이벤트 없음 → 분리됨 (기기 미검출 (ZZZNOSUCH) → adb devices 로 확인), 부착 재시도" in log_text
        table_of(app).move_cursor(row=1)                     # STORAGE-02: 스펙·지정 증적 없음
        await pilot.pause()
        await wait_until(lambda: "후킹 관찰 (0)" in app.detail_plain)
        assert "(없음: 후킹 이벤트 없음 → 분리됨 (기기 미검출 (ZZZNOSUCH) → adb devices 로 확인), 부착 재시도)" in app.detail_plain
        assert "앱 기능 수행" not in app.detail_plain.split("후킹 관찰 (0)")[1].split("트래픽 (")[0]


# --------------------------------------------------------------------------- gap-hunt round 2 (surface): R2-03, E2E-03

def test_latest_check_prefers_the_later_of_verdict_update_and_last_run():
    from xraygun.tui import latest_check

    assert latest_check({"updated_at": "2026-11-12T10:00:00+09:00", "evaluated_at": "2026-11-12T10:30:00+09:00"}) == "2026-11-12T10:30:00+09:00"
    assert latest_check({"updated_at": "2026-11-12T10:00:00+09:00", "evaluated_at": "2026-11-12T09:30:00+09:00"}) == "2026-11-12T10:00:00+09:00"
    assert latest_check({"updated_at": "2026-11-12T10:00:00+09:00"}) == "2026-11-12T10:00:00+09:00"
    assert latest_check({"evaluated_at": "2026-11-12T10:00:00+09:00", "updated_at": None}) == "2026-11-12T10:00:00+09:00"
    assert latest_check({}) is None and latest_check(None) is None


async def test_table_shows_the_last_automatic_run_and_detail_lists_both_stamps():
    """R2-03: D14 뒤로 updated_at 은 판정이 바뀔 때만 움직이므로 표의 '최근 점검' 은 마지막 실행(evaluated_at)까지 보고, 상세는 둘 다 적는다."""
    snap = _p12_snapshot()
    item = next(it for it in snap["items"] if it["id"] == "STORAGE-01")
    item["state"]["updated_at"] = "2026-11-12T10:06:00+09:00"
    item["state"]["evaluated_at"] = "2026-11-12T10:31:07+09:00"
    other = next(it for it in snap["items"] if it["id"] == "STORAGE-02")
    other["state"]["updated_at"] = "2026-11-12T10:06:00+09:00"
    other["state"].pop("evaluated_at", None)
    app = XraygunApp(ScriptedClient(snap))
    async with app.run_test(size=(200, 50)) as pilot:
        await wait_until(lambda: table_of(app).row_count > 0)
        await pilot.pause()
        assert cell(app, "STORAGE-01", "updated").startswith("10:31:07") and cell(app, "STORAGE-02", "updated").startswith("10:06:00")
        table_of(app).move_cursor(row=0)   # STORAGE-01
        await pilot.pause()
        text = app.detail_plain
        assert "갱신 2026-11-12T10:06:00+09:00 (" in text and "| 최근 실행 2026-11-12T10:31:07+09:00" in text
        table_of(app).move_cursor(row=1)   # STORAGE-02: 실행 기록 없음
        await pilot.pause()
        assert "최근 실행" not in app.detail_plain


def test_traffic_line_appends_the_active_session_markers():
    """E2E-03: 활성 세션의 flows mark 마커(stats.active_session 은 CaptureSession.to_dict 전체)를 점검 환경 줄에 덧붙인다."""
    from xraygun.report import session_markers_text

    markers = [{"kind": "consent", "label": None, "ts": "2026-11-17T20:19:54+09:00"}, {"kind": "phase", "label": "로그인", "ts": "2026-11-17T20:21:00+09:00"}]
    traffic = {"flows": 3, "cleartext": 0, "tls_failed": 0, "active_session": {"id": "cap-a", "ca_trust": "user", "markers": markers}}
    line = traffic_line(traffic)
    assert line == f"트래픽 3건 · 세션 cap-a · 평문 0 · TLS 실패 0 · CA 사용자 저장소 · 마커 {session_markers_text(markers, sep=', ')}"
    assert " · 마커 consent " in line and ", phase 로그인 " in line
    assert traffic_line(dict(traffic, active_session={"id": "cap-a", "ca_trust": "user", "markers": []})).endswith("CA 사용자 저장소")
