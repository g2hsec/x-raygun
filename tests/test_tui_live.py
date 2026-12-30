"""터미널 화면의 후킹, 트래픽, 보고서, 기기 탭 (xraygun/tui/views/hooks.py, traffic.py, report.py, device.py).

서버가 보낼 자료를 직접 정한 접속과 시뮬레이션 엔진에 키를 눌러, 화면의 글자와 서버로 나간 요청으로 확인한다. 값은 모두 지어낸 것이다.
"""
from __future__ import annotations

import asyncio
import json
import re
import sys
import tempfile
import unicodedata
from pathlib import Path
from typing import Any

import pytest
from rich.cells import cell_len

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tests")):  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    if _p not in sys.path:
        sys.path.insert(0, _p)

from fakes import FakeHooksService, flow_summary, make_flow, make_hook_event, make_script, make_session  # noqa: E402
from tui_tools import (DEVICE, HOOKS, REPORT, SIZES, TRAFFIC, VULNS, ScriptedClient, box, crafted_snapshot, flat, footer, live_app, open_app, p12_hooks, p12_snapshot, screen,  # noqa: E402
                       sheet_text, wait_until)

from xraygun import cli  # noqa: E402
from xraygun.client import InProcessClient, ServerError  # noqa: E402
from xraygun.config import load_project  # noqa: E402
from xraygun.report import SECTIONS  # noqa: E402
from xraygun.tui import names  # noqa: E402
from xraygun.tui.overlays import Confirm, Picker, Viewer  # noqa: E402
from xraygun.tui.state import State  # noqa: E402
from xraygun.tui.theme import MARK  # noqa: E402
from xraygun.tui.widgets import Canvas, Doc, Sheet  # noqa: E402
from xraygun.tui.views import device as device_view  # noqa: E402
from xraygun.tui.views import hooks as hooks_view  # noqa: E402
from xraygun.tui.views import report as report_view  # noqa: E402

SID = "hk-20260101-000000-4242"
T0 = 1_700_000_000_000.0
TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRlbW8ifQ.sig"
HOSTILE = "x\x1b[31m\x07\x1b]0;t\x07[red]b[/red]\u202e\x9b2J"
LIVE = (HOOKS, TRAFFIC, REPORT, DEVICE)


def event(seq: int, **kw: Any) -> dict[str, Any]:
    return make_hook_event(**{"seq": seq, "ts": T0 + seq * 1000, **kw}).to_dict()


def scripted(**answers: Any) -> ScriptedClient:
    """후킹 이벤트와 요청이 있는 서버."""
    client = ScriptedClient(p12_snapshot())
    client.hook_events_data = [
        event(1, script="crypto_params_android", items=["PLATFORM-01"], backtrace=["at com.example.demoapp.Crypto.run(Crypto.java:7)", "at com.example.demoapp.Login.go(Login.java:21)"]),
        event(2, script="custom_demo", items=["STORAGE-01"], api="android.app.SharedPreferencesImpl$EditorImpl.putString", args=["auth_token", TOKEN], ret=None, tags=["prefs-write"]),
        event(3, script="custom_demo", kind="log", msg="준비 끝")]
    flows = [make_flow(id="f-plain", scheme="http", host="cdn.demo.test", path="/config.json", ts=T0 / 1000 + 3),
             make_flow(id="f-login", method="POST", path=f"/v1/me?access_token={TOKEN}", ts=T0 / 1000 + 2, tags=["decrypted", "token_in_url"]),
             make_flow(id="f-sdk", host="graph.facebook.com", path="/activities", host_class="third_party_sdk", ts=T0 / 1000 + 1),
             make_flow(id="f-pin", kind="tls_failed", host="pinned.demo.test", ts=T0 / 1000)]
    client.flows_data = [flow_summary(f) for f in flows]
    client.full = {f.id: f.to_dict() for f in flows}
    client.answers.update(answers)

    async def flow(flow_id: str, body: str = "preview") -> Any:
        client.calls.append(("flow", flow_id, body))
        if flow_id not in client.full:
            raise ServerError("플로우 없음", status_code=404)
        return client.full[flow_id]
    client.flow = flow
    return client


def routed(app: Any, **routes: Any) -> list[tuple]:
    """REST 경로만 있는 요청에 답을 정해 준다. 열쇠는 경로의 마지막 이름."""
    asked: list[tuple] = []

    async def request(method: str, path: str, body: Any = None, **params: Any) -> Any:
        asked.append((method, path, body, params))
        got = routes.get(path.rsplit("/", 1)[-1])
        if got is None:
            raise ServerError("경로 없음", status_code=404)
        return got
    app.shell.client.request = request
    return asked


async def tab(app: Any, pilot: Any, n: int) -> Any:
    app.shell.go(n)
    await pilot.pause()
    return app.shell.page


async def choose(app: Any, pilot: Any, text: str) -> None:
    """a 메뉴에서 글자를 적어 고른다."""
    await pilot.press("a")
    assert isinstance(app.shell.over, Picker)
    app.shell.line.value = text
    await pilot.pause()
    await pilot.press("enter")
    await pilot.pause()


async def answer(app: Any, pilot: Any, text: str) -> None:
    """아래 줄의 입력칸에 적고 Enter."""
    assert app.shell.asking
    app.shell.line.value = text
    await pilot.press("enter")
    await pilot.pause()


def toast(app: Any) -> str:
    return app.state.local_notices[-1]["msg"] if app.state.local_notices else ""


def marked(app: Any) -> str:
    """노란 표시가 붙은 글자."""
    out = []
    for y in range(app.shell.size.height - 1):
        out.append("".join(s.text for s in app.shell.render_line(y) if s.style and s.style.bgcolor and s.style.bgcolor.triplet and s.style.bgcolor.triplet.hex.upper() == MARK.upper()))
    return "".join(out)


# ================================================================ 네 탭 공통
async def test_leaving_a_tab_while_an_answer_is_pending_does_not_freeze_it():
    """답을 기다리는 동안 다른 탭의 자리로 갔다가 Esc 로 돌아오면, 떠날 때의 '받는 중' 이 아니라 그사이 받은 것이 보인다."""
    client = scripted()
    gate = asyncio.Event()
    real = client.flow

    async def slow(flow_id: str, body: str = "preview") -> Any:
        await gate.wait()
        return await real(flow_id, body)
    client.flow = slow
    async with open_app(client) as (app, pilot):
        page = await tab(app, pilot, TRAFFIC)
        await wait_until(lambda: page.asked)
        app.shell.jump({"tab": "items", "id": "STORAGE-01"})
        gate.set()
        await wait_until(lambda: page.details and not page.asked)
        await pilot.press("escape")
        assert app.shell.at == TRAFFIC and page.details and not page.asked and "받는 중" not in screen(app)
        for n in range(8):                                                    # 돌아올 때 되살리는 것은 보던 자리뿐
            own = app.shell.pages[n]
            assert not {"asked", "details", "busy", "checked", "auto", "hand", "sheet", "older", "past"} & set(own.stay), own.title
            assert all(hasattr(own, k) for k in own.stay), own.title


async def test_the_move_hint_is_shown_only_when_something_moves():
    doc, sheet = Doc(), Sheet(40, 10)
    for n in range(5):
        sheet.text(f"줄 {n}")
    doc.draw(Canvas(40, 8), 0, 0, 40, 8, sheet, True)
    assert doc.hint() == []
    doc.draw(Canvas(40, 8), 0, 0, 40, 3, sheet, True)
    assert doc.hint() == [("↑↓", "이동")] and doc.hint("넘기기") == [("↑↓", "넘기기")]


@pytest.mark.parametrize("size", SIZES)
async def test_the_raw_value_notice_and_the_exact_width_hold_with_hostile_app_data(size):
    """앱이 보낸 글(함수 이름, 인자, 주소, 헤더, 서버 이름, 로그)의 제어 문자와 마크업이 어느 크기에서도 터미널로 나가지 않고 폭도 어긋나지 않는다."""
    client = scripted()
    client.hook_events_data = [event(9, api=HOSTILE, args=[HOSTILE, {"k": HOSTILE}], ret=HOSTILE, tags=[HOSTILE], backtrace=[HOSTILE], items=["PLATFORM-01"], extra={"note": HOSTILE, HOSTILE: HOSTILE})]
    bad = make_flow(id="f-bad", path=f"/{HOSTILE}", host=f"h{HOSTILE}", tags=[HOSTILE])
    bad.request["headers"] = [[HOSTILE, HOSTILE]]
    bad.request["body"] = {**bad.request["body"], "present": True, "size": 9, "preview": HOSTILE, "content_type": HOSTILE}
    client.flows_data, client.full = [flow_summary(bad)], {"f-bad": bad.to_dict()}
    client.snapshot_data["hooks"]["scripts"][0].update(description=HOSTILE, error=HOSTILE, state="error")
    client.snapshot_data["environment"]["evidence"] = [HOSTILE]
    client.snapshot_data["logs"] = [{"ts": "2026-11-12T10:00:00+09:00", "level": "warn", "msg": HOSTILE, "item": None, "category": "hook"}]
    async with open_app(client, size) as (app, pilot):
        routed(app, hosts=[{"host": HOSTILE, "class": HOSTILE, "count": 1}], sessions={"sessions": [{"id": HOSTILE, "name": HOSTILE, "notes": HOSTILE, "markers": [{"kind": HOSTILE, "label": HOSTILE}]}]},
               knowledge={"tools": [{"name": HOSTILE, "install": HOSTILE, "use": HOSTILE, "found": False, "path": None}]})

        async def text(sections: Any = None) -> str:
            return f"# {HOSTILE}\n| {HOSTILE} | {TOKEN} |"
        app.shell.client.report_text = text

        def check(what: Any) -> None:
            screen(app)
            rows = [app.shell.render_line(y).text for y in range(size[1])]
            assert {cell_len(r) for r in rows} == {size[0]}, (size, what)
            assert not {c for c in "".join(rows) if unicodedata.category(c) in ("Cc", "Cf")}, (size, what)
            assert "노란 표시" in rows[-1] and "확인" in rows[-1], (size, what)
        for n in LIVE:
            page = await tab(app, pilot, n)
            for _ in range(6):
                await pilot.pause(0.05)
            for focus in range(page.panes):
                page.focus = focus
                check((n, focus))
            page.focus = 0
            if n == TRAFFIC:
                for kind in (5, 6):
                    page.show(kind)
                    for focus in range(3):
                        page.focus = focus
                        check((n, kind, focus))
        for n, key, over in ((HOOKS, "v", Viewer), (HOOKS, "a", Picker), (HOOKS, "p", Picker), (DEVICE, "enter", Viewer)):      # 겹쳐 뜨는 창
            await tab(app, pilot, n)
            app.shell.page.focus = 2 if n == DEVICE else int(key == "p")          # 기기 탭의 창은 실행 기록에서
            if key == "v":
                app.shell.page.choose(app.state.hooks["scripts"][0]["name"])
            await pilot.press(key)
            await pilot.pause(0.05)
            assert isinstance(app.shell.over, over), (n, key)
            check((n, key))
            app.shell.close()


async def test_every_key_in_the_bottom_line_does_something():
    """아래 줄에 적힌 키는 모두 동작한다. 할 수 없는 일의 키는 적지 않는다."""
    press = {"↑↓": "down", "Enter": "enter", "Space": "space", "PgUp": "pagedown", "PgDn": "pagedown"}
    async with open_app(scripted()) as (app, pilot):
        routed(app, hosts=[{"host": "api.demo.test", "class": "first_party", "count": 2}], sessions={"sessions": [make_session().to_dict()]}, knowledge={"tools": []})
        for n in LIVE:
            page = await tab(app, pilot, n)
            await pilot.pause(0.1)
            for focus in range(page.panes):
                page.focus = focus
                screen(app)
                here = dict(vars(page))
                for label, does in page.keys():
                    for key in label.split():
                        if key in ("Tab", "y", "/"):                     # 셸이 처리하는 키
                            assert key != "y" or page.picked(), (page.title, focus, label)
                            continue
                        assert page.on(press.get(key, key)), (page.title, focus, label, does)
                        app.shell.close()
                        app.shell.go(n)
                        vars(page).update(here)                          # 앞의 키가 바꾼 자리를 되돌림
                        screen(app)


async def test_a_server_without_the_services_says_what_is_off():
    """후킹과 트래픽을 켜지 않은 서버, 그 기능이 없던 옛 서버."""
    async with open_app(ScriptedClient(crafted_snapshot())) as (app, pilot):
        page = await tab(app, pilot, HOOKS)
        text = screen(app)
        assert "후킹 사용 안 함" in text and "hooks.enabled" in text and not page.keys() and not page.commands()
        await pilot.press("a", "p", "space", "v")
        assert app.shell.over is None and not [c for c in app.client.calls if c[0] == "hook_action"]
        page = await tab(app, pilot, TRAFFIC)
        text = screen(app)
        assert "트래픽 분석 사용 안 함" in text and "traffic.enabled" in text and not page.keys()
        await tab(app, pilot, REPORT)
        await wait_until(lambda: "보고서를 만들지 못함" in screen(app))
        assert "이 접속에서는 쓸 수 없는 기능" in screen(app)
        await tab(app, pilot, DEVICE)
        text = screen(app)
        assert "사용 안 함" in text and "Pixel 7, Android 14" in text


async def test_evidence_rows_and_pins_lead_to_the_call_and_the_request():
    """근거와 지정한 증적에서 넘어오면 그 기록이 골라져 있고, 목록에 없으면 서버에 묻거나 없다고 알린다."""
    client = scripted()
    async with open_app(client) as (app, pilot):
        sh = app.shell
        sh.jump({"tab": "hooks", "ref": f"{SID}:2", "script": "custom_demo"})
        await pilot.pause()
        assert sh.at == HOOKS and sh.page.event()["seq"] == 2 and "auth_token" in screen(app)
        sh.jump({"tab": "hooks", "ref": f"{SID}:3"})
        await pilot.pause()
        assert sh.page.event()["msg"] == "준비 끝"                             # 호출이 아닌 기록이면 전체 종류로 바꿈
        sh.jump({"tab": "hooks", "ref": "hk-20200101-000000-1:7"})
        await pilot.pause()
        assert "지금 목록에 없음" in screen(app)
        sh.jump({"tab": "flows", "id": "f-sdk"})
        await pilot.pause()
        assert sh.at == TRAFFIC and sh.page.flow()["id"] == "f-sdk"
        client.full["f-old"] = make_flow(id="f-old", host="old.demo.test", path="/first", ts=T0 / 1000 - 9).to_dict()
        sh.jump({"tab": "flows", "id": "f-old"})
        await wait_until(lambda: "old.demo.test" in screen(app))
        assert sh.page.flow()["path"] == "/first"
        sh.jump({"tab": "flows", "id": "f-gone"})
        await wait_until(lambda: "f-gone" in toast(app))
        assert "서버의 목록에 없음" in toast(app)


# ================================================================ 후킹
async def test_calls_show_function_values_place_and_item():
    client = scripted()
    async with open_app(client) as (app, pilot):
        page = await tab(app, pilot, HOOKS)
        await wait_until(lambda: len(page.calls()) == 2)
        rows = screen(app).splitlines()
        first = next(n for n, r in enumerate(rows) if "putString" in r)
        second = next(n for n, r in enumerate(rows) if "javax.crypto.Cipher.getInstance" in r)
        assert first < second and "STORAGE-01" in rows[first] and "PLATFORM-01" in rows[second] and "ECB 방식" in rows[second]
        assert marked(app).startswith("eyJhbG")                               # 드러난 값에는 표시. 목록에서는 앞부분, 고르면 전체
        await pilot.press("0")
        assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" in marked(app)
        await pilot.press("down", "enter")
        assert page.focus == 2
        text = sheet_text(page.event_sheet(page.event(), 120))
        for part in ("불린 기능  javax.crypto.Cipher.getInstance", "넘긴 값  AES", "Cipher(AES/ECB/PKCS5Padding)", "1   Crypto.run(Crypto.java:7)", "2   Login.go(Login.java:21)", "1번이 직접 부른 코드",
                     "crypto_params_android", f"{SID}:1", "MASTG-TEST-0232"):
            assert part in text, part
        await pilot.press("i")
        assert app.shell.at == VULNS and app.shell.page.sel == "PLATFORM-01"        # 점검 항목으로
        await pilot.press("escape")
        assert app.shell.at == HOOKS and page.event()["seq"] == 1             # 보던 호출로 돌아옴


async def test_calls_crowded_out_by_logs_are_asked_for_separately():
    """로그가 많은 서버에서 최근 이벤트만 물으면 호출이 밀려 '호출 없음' 으로 보인다. 받아 두는 수에도 끝이 있다."""
    client = scripted()
    calls = [event(n, script="custom_demo", api=f"a.b{n}", args=["1"]) for n in (1, 2)]
    client.hook_events_data = [event(10 + n, script="crypto_params_android", kind="log", msg=f"기록 {n}") for n in range(hooks_view.FETCH)]
    async with open_app(client) as (app, pilot):
        asked: list[dict[str, Any]] = []

        async def request(method: str, path: str, body: Any = None, **params: Any) -> Any:
            asked.append({"path": path, **params})
            return {"events": calls if params.get("kind") == "evidence" else []}
        app.shell.client.request = request
        page = await tab(app, pilot, HOOKS)
        await wait_until(lambda: len(page.calls()) == 2)
        assert [a["kind"] for a in asked if a["path"] == "/api/hooks/events"] == ["evidence", "finding", "verdict"]
        assert page.seen()["custom_demo"] == 2 and "[0]─호출 2 - " in screen(app)
        page.take([event(20_000 + n, kind="log", msg="x") for n in range(hooks_view.KEEP + 500)])
        assert len(page.older) == hooks_view.KEEP + 2 and len(page.calls()) == 2       # 오래된 로그부터 버리고 호출은 남김


async def test_the_table_shows_the_passed_value_not_the_object():
    """웹 화면 설정 호출의 객체 번호와 되풀이되는 함수 이름은 목록에서 빼고, 내용에는 받은 그대로 적는다."""
    client = scripted()
    client.hook_events_data = [event(1, script="webview_settings_android", api="android.webkit.WebSettings.setAllowFileAccess", args=["settings=1a2b3c4d", "setAllowFileAccess=true"], tags=["file-access-combo"])]
    async with open_app(client) as (app, pilot):
        page = await tab(app, pilot, HOOKS)
        await wait_until(lambda: len(page.calls()) == 1)
        row = next(r for r in screen(app).splitlines() if "WebSettings.setAllowFileAccess " in r and "│  불린" not in r and "PLATFORM" not in r.split("│")[1])
        assert re.search(r"setAllowFileAccess +true +파일 출처 해제", row), row
        text = sheet_text(page.event_sheet(page.event(), 120))
        assert "settings=1a2b3c4d" in text and "setAllowFileAccess=true" in text and "파일 출처 제한 해제와 스크립트 함께 허용" in text


def test_long_tag_names_have_a_short_form_for_narrow_tables():
    known = {name for table, _ in names.TONES for name in table.values()}
    assert {n for n in known if cell_len(n) > 16} == set(names.BRIEF)                    # 빠진 이름도, 쓰이지 않는 이름도 없음
    assert all(cell_len(short) <= 16 for short in names.BRIEF.values())
    assert names.brief("평문 통신", 4) == "평문 통신" and names.brief("모든 출처 접근 허용", 16) == "모든 출처 허용" and names.brief("모든 출처 접근 허용", 21) == "모든 출처 접근 허용"


async def test_calls_are_narrowed_by_script_kind_and_words():
    async with open_app(scripted()) as (app, pilot):
        page = await tab(app, pilot, HOOKS)
        await wait_until(lambda: len(page.fresh()) == 3)
        page.focus = 0
        await pilot.press("down")
        assert page.script and {e["script"] for e in page.calls()} == {page.script}
        page.focus = 1
        page.choose("")
        assert len(page.calls()) == 2
        await pilot.press("f", "f")
        assert [e["msg"] for e in page.calls()] == ["준비 끝"] and "호출 - 판정 - 로그 1 - 파일" in screen(app) and page.script == ""
        page.show(0)
        await pilot.press("slash")
        app.shell.line.value = "auth_token"
        await pilot.press("enter")
        assert [e["seq"] for e in page.calls()] == [2] and "찾기: auth_token" in screen(app)
        page.q = "없는말"
        page.typed()
        assert "맞는 호출 없음" in screen(app)
        await pilot.press("escape")
        assert len(page.calls()) == 2


async def test_a_paused_list_stays_and_counts_what_came():
    client = scripted()
    async with open_app(client) as (app, pilot):
        page = await tab(app, pilot, HOOKS)
        await wait_until(lambda: len(page.calls()) == 2)
        await pilot.press("0", "space")
        client.push({"type": "hook_events", "events": [event(8, api="late.call")]})
        await wait_until(lambda: "새 이벤트 1건" in screen(app))
        assert "late.call" not in screen(app) and "이어 보기: Space" in footer(app)
        await pilot.press("space")
        assert "late.call" in screen(app) and page.event()["api"] == "late.call"   # 가장 최근 호출을 따라감


async def test_the_same_call_seen_again_updates_its_row():
    client = scripted()
    async with open_app(client) as (app, pilot):
        page = await tab(app, pilot, HOOKS)
        await wait_until(lambda: len(page.calls()) == 2)
        await pilot.press("0")
        client.push({"type": "hook_events", "events": [event(1, items=["PLATFORM-01"], count=7, last_ts=T0 + 60_000)]})
        await wait_until(lambda: page.calls()[0]["seq"] == 1)
        assert len(page.calls()) == 2 and "같은 호출 7회" in screen(app)


@pytest.mark.parametrize("state, offered, hidden", [
    ("idle", {"부착", "실행 중인 앱에 부착", "앱을 새로 켜서 부착"}, {"분리", "다시 시작", "후킹 탐지 시험"}),
    ("waiting", {"부착", "분리", "다시 시작"}, {"후킹 탐지 시험"}),
    ("attached", {"분리", "다시 시작", "앱을 새로 켜서 다시 시작", "후킹 탐지 시험"}, {"부착"}),
    ("detached", {"부착", "다시 시작"}, {"분리", "후킹 탐지 시험"}),
    ("error", {"부착", "다시 시작"}, {"분리", "후킹 탐지 시험"})])
async def test_only_the_commands_of_the_present_state_are_offered(state, offered, hidden):
    client = scripted()
    client.snapshot_data["hooks"] = p12_hooks(state=state, detail="확인용 사유", diagnostic="다음에 할 일").status()
    async with open_app(client) as (app, pilot):
        page = await tab(app, pilot, HOOKS)
        found = {c.name for c in page.actions()}
        assert offered <= found and not hidden & found
        text = sheet_text(page.session_sheet(120))
        assert "확인용 사유" in text and "다음에 할 일" in text and "17.26.2" in text and SID in text


async def test_attach_detach_and_restart_ask_and_reach_the_server():
    client = scripted()
    client.snapshot_data["hooks"] = p12_hooks(state="idle").status()
    async with open_app(client) as (app, pilot):
        await tab(app, pilot, HOOKS)

        def sent() -> list[tuple]:
            return [c[1:] for c in client.calls if c[0] == "hook_action"]
        await choose(app, pilot, "새로 켜서")
        assert sent() == [("attach", None, {"mode": "spawn"})]
        client.push({"type": "hook", "hook": p12_hooks().status()})
        await wait_until(lambda: app.state.hooks["state"] == "attached")
        await choose(app, pilot, "분리")
        assert isinstance(app.shell.over, Confirm) and len(sent()) == 1       # 물어본 뒤에만
        await pilot.press("escape")
        assert len(sent()) == 1
        await choose(app, pilot, "분리")
        await pilot.press("enter")
        await pilot.pause()
        assert sent()[-1][:2] == ("detach", None)
        await choose(app, pilot, "호출 목록을 비우고")
        assert "후킹을 다시 시작할까" in screen(app)
        await pilot.press("enter")
        await pilot.pause()
        assert sent()[-1] == ("restart", None, {"mode": None})
        client.answers["hook_action"] = ServerError("기기 연결 없음", status_code=409)
        await choose(app, pilot, "앱을 새로 켜서 다시")
        await pilot.press("enter")
        await wait_until(lambda: "기기 연결 없음" in toast(app))
        assert toast(app) == "후킹 다시 시작 실패: 기기 연결 없음"


async def test_a_new_session_empties_the_list_of_the_past_one():
    """다시 시작하면 서버도 호출을 비운다. 연결하는 동안은 세션 번호가 비어 온다."""
    client = scripted()
    async with open_app(client) as (app, pilot):
        page = await tab(app, pilot, HOOKS)
        await wait_until(lambda: len(page.calls()) == 2)
        await pilot.press("down", "space")
        client.hook_events_data = []
        client.push({"type": "hook", "hook": {**p12_hooks(state="connecting").status(), "session_id": None}})
        client.push({"type": "hook", "hook": p12_hooks(session_id="hk-20260101-000500-4300").status()})
        client.push({"type": "hook_events", "events": [event(9, api="late.call"), event(1, session="hk-20260101-000500-4300", api="new.call"),       # 묶어 보내던 지난 호출이 뒤늦게 옴
                                                       event(4, api="kept.call", restored=True)]})                                                   # 사용자가 불러온 것
        await wait_until(lambda: "new.call" in screen(app))
        assert {e["api"] for e in page.fresh()} == {"new.call", "kept.call"} and page.held is None and len(app.state.hook_events) == 2


async def test_scripts_are_turned_on_and_off():
    client = scripted()
    scripts = [make_script(name="crypto_params_android", items=["PLATFORM-01"]), make_script(name="custom_demo", mode="custom", origin="project"),
               make_script(name="custom_off", mode="custom", origin="project", state="unloaded"), make_script(name="hook_detection_probe_android", mode="probe", state="unloaded"),
               make_script(name="root_bypass_android", mode="technique", state="unloaded")]
    client.snapshot_data["hooks"] = FakeHooksService(scripts=scripts).status()
    async with open_app(client) as (app, pilot):
        page = await tab(app, pilot, HOOKS)
        page.focus, page.open = 0, True

        def sent() -> list[tuple]:
            return [c[1:3] for c in client.calls if c[0] == "hook_action"]
        page.choose("custom_demo")
        assert ("Space", "끄기") in page.keys() and "끄기: Space" in footer(app)
        await pilot.press("space")
        await wait_until(lambda: sent())
        page.choose("custom_off")
        assert ("Space", "켜기") in page.keys()
        await pilot.press("space")
        await wait_until(lambda: len(sent()) == 2)
        assert sent() == [("unload", "custom_demo"), ("load", "custom_off")]
        for name, word in (("hook_detection_probe_android", "종료될 수 있음"), ("root_bypass_android", "판정")):    # 앱이 종료되거나 판정이 미뤄지는 스크립트는 묻는다
            page.choose(name)
            await pilot.press("space")
            assert isinstance(app.shell.over, Confirm) and word in flat(screen(app)).replace("종료될수있음", "종료될 수 있음"), name
            await pilot.press("escape")
        assert len(sent()) == 2
        page.choose("crypto_params_android")                                 # 관측 스크립트는 서버가 따로 내리지 않음
        assert "Space" not in dict(page.keys())
        await pilot.press("space")
        assert len(sent()) == 2 and "따로 끌 수 없음" in screen(app)


async def test_a_refused_script_shows_the_line_of_each_problem():
    client = scripted(hook_action=ServerError("검증 오류 2건", status_code=422, issues=[
        {"level": "error", "line": 12, "message": "Frida 17 에서 없어진 함수 Module.findExportByName"}, {"level": "warning", "line": None, "message": "머리말의 @items 없음"}]))
    client.snapshot_data["hooks"] = FakeHooksService(scripts=[make_script(name="custom_demo", mode="custom", origin="project", state="unloaded", lint={"errors": 1, "warnings": 1})]).status()
    async with open_app(client) as (app, pilot):
        page = await tab(app, pilot, HOOKS)
        assert "오류" in next(r for r in screen(app).splitlines() if names.script_name("custom_demo") in r)   # 목록에서도 보임
        page.focus = 0
        page.choose("custom_demo")
        await pilot.press("space")
        await wait_until(lambda: isinstance(app.shell.over, Viewer))
        text = screen(app)
        assert "12번째 줄: Frida 17 에서 없어진 함수 Module.findExportByName" in text and "머리말의 @items 없음" in text and "서버의 검증 결과 오류 1건, 주의 1건" in text
        assert "켜기 실패: 검증 오류 2건" in toast(app)
        await pilot.press("escape")
        assert "12번째 줄" in screen(app)                                      # 스크립트 정보에도 남음


async def test_probe_import_and_pin_reach_the_server():
    client = scripted()
    async with open_app(client) as (app, pilot):
        page = await tab(app, pilot, HOOKS)
        await wait_until(lambda: len(page.calls()) == 2)
        await choose(app, pilot, "탐지 시험")
        assert "종료될 수 있음" in screen(app)
        await pilot.press("enter")
        await choose(app, pilot, "지난 세션")
        await answer(app, pilot, "hk-20251231-000000-1")
        assert [c[1:] for c in client.calls if c[0] == "hook_action"] == [("probe", None, None), ("import", None, {"session": "hk-20251231-000000-1"})]
        await pilot.press("p")
        assert isinstance(app.shell.over, Picker) and "STORAGE-01" in screen(app)   # 호출이 가리키는 항목이 먼저
        await pilot.press("enter")
        await answer(app, pilot, "토큰 평문 저장")
        # 가져온 뒤 호출 목록을 다시 읽는 요청이 늦게 올 수 있으므로 마지막 호출이 아니라 고정 호출만 비교
        assert [c for c in client.calls if c[0] == "pin_evidence"] == [("pin_evidence", "STORAGE-01", "hook", f"{SID}:2", "토큰 평문 저장", "pin")]


async def test_empty_hook_lists_say_why():
    for state, words in (("idle", ("부착 전", "부착, 분리: a")), ("waiting", ("앱",)), ("attached", ("앱 기능 수행",))):
        client = ScriptedClient(p12_snapshot())
        client.snapshot_data["hooks"] = FakeHooksService(scripts=[], events=[], state=state).status()
        async with open_app(client) as (app, pilot):
            await tab(app, pilot, HOOKS)
            assert all(flat(w) in flat(screen(app)) for w in ("후킹 이벤트 없음", *words)), state


# ================================================================ 트래픽
async def test_requests_show_what_was_sent_and_what_to_look_at():
    client = scripted()
    client.full["f-login"]["request"]["headers"] = [["authorization", f"Bearer {TOKEN}"], ["user-agent", "DemoApp/1.4.2"]]
    client.full["f-login"]["request"]["body"] = {"present": True, "size": 40, "content_type": "application/json", "charset": "utf-8", "preview": '{"id":"demo","password":"P@ssw0rd!","n":1.50}', "truncated": False}
    async with open_app(client, (160, 60)) as (app, pilot):
        page = await tab(app, pilot, TRAFFIC)
        await wait_until(lambda: len(page.rows()) == 4)
        text = screen(app)
        order = [text.index(h) for h in ("cdn.demo.test", "/v1/me?access_token=", "graph.facebook.com", "pinned.demo.test")]
        assert order == sorted(order) and "평문 통신" in text and "실패" in text       # 최근 순
        await pilot.press("down")
        await wait_until(lambda: "P@ssw0rd!" in screen(app))
        text = screen(app)
        assert "authorization: Bearer" in text and '"password": "P@ssw0rd!"' in text and '"n": 1.50' in text       # 읽기 쉽게 줄만 나누고 값은 그대로
        assert "P@ssw0rd!" in marked(app) and TOKEN[:30] in marked(app)
        assert "보낸 앱" in text and "대상 앱" in text and "캡처 세션 중에 기록됨" in text and "앱 회사 서버로 접속" in text
        await pilot.press("enter")
        assert page.focus == 1 and "P@ssw0rd!" in page.picked()[0]            # 칸 안에서는 내용을 복사


async def test_request_kinds_words_and_the_item_of_a_request():
    client = scripted()
    item = next(i for i in client.snapshot_data["items"] if i["id"] == "STORAGE-01")
    item["state"]["results"]["flow.cleartext"]["data"]["flow_ids"] = ["f-plain"]
    async with open_app(client) as (app, pilot):
        page = await tab(app, pilot, TRAFFIC)
        await wait_until(lambda: len(page.rows()) == 4)
        got = {}
        for k in range(5):
            page.show(k)
            got[k] = [r["id"] for r in page.listed()]
        assert got == {0: ["f-plain", "f-login", "f-sdk", "f-pin"], 1: ["f-plain"], 2: ["f-login"], 3: ["f-sdk"], 4: ["f-pin"]}
        page.show(0)
        assert [(t.name, t.n) for t in page.tabs()][:5] == [("트래픽", 4), ("평문 통신", 1), ("개인정보", 1), ("외부 SDK", 1), ("연결 실패", 1)]
        assert "[5]─트래픽 4 - 평문 - 개인정보 - SDK - 실패" in box(app, TRAFFIC)
        await pilot.press("i")
        assert app.shell.page.sel == "STORAGE-01"                             # 이 요청을 근거로 쓴 항목
        await pilot.press("escape", "slash")
        app.shell.line.value = "facebook"
        await pilot.press("enter")
        assert [r["id"] for r in page.listed()] == ["f-sdk"]


async def test_a_failed_connection_says_so_instead_of_an_empty_body():
    async with open_app(scripted()) as (app, pilot):
        page = await tab(app, pilot, TRAFFIC)
        await wait_until(lambda: len(page.rows()) == 4)
        await pilot.press("end")
        await wait_until(lambda: "does not trust the proxy's certificate" in screen(app))
        text = screen(app)
        assert "연결 실패" in text and "암호화 연결이 맺어지지 않음" in text


async def test_a_request_that_failed_while_disconnected_is_asked_again():
    client = scripted()
    async with open_app(client) as (app, pilot):
        whole, client.full = client.full, {}
        page = await tab(app, pilot, TRAFFIC)
        await wait_until(lambda: "플로우 없음" in screen(app))
        client.full = whole
        client.push(client.snapshot_data)                                     # 다시 접속하면 스냅샷부터 옴
        await wait_until(lambda: "플로우 없음" not in screen(app) and "내용을 받지 못함" not in screen(app) and page.details)


async def test_hosts_and_sessions_lead_to_their_requests():
    client = scripted()
    async with open_app(client) as (app, pilot):
        routed(app, hosts=[{"host": "graph.facebook.com", "class": "third_party_sdk", "count": 1, "decrypted": 1, "sensitive": 1, "last_ts": T0 / 1000}, {"host": "api.demo.test", "class": "first_party", "count": 1}],
               sessions={"sessions": [make_session(ca_trust="system", flows=4, notes="메모 하나", markers=[{"ts": T0 / 1000, "kind": "consent", "label": None}]).to_dict(),
                                      make_session(id="cap-old", name="지난 단계", ended="2026-01-01T00:00:00+09:00", started="2025-12-31T00:00:00+09:00").to_dict()]})
        page = await tab(app, pilot, TRAFFIC)
        await wait_until(lambda: page.hosts and page.sessions)
        await pilot.press("left", "left")
        text = screen(app)
        assert "서버 2" in box(app, TRAFFIC) and "외부 SDK 서버" in text and "/activities" in text
        await pilot.press("enter")
        assert page.kind == 0 and [r["host"] for r in page.listed()] == ["graph.facebook.com"]
        await pilot.press("escape")
        page.show(6)
        text = screen(app)
        assert "세션 2" in box(app, TRAFFIC) and "시스템 저장소" in text and "메모 하나" in text and "진행 중" in text and "동의" in text
        await pilot.press("down")
        assert "고른 세션 이어 쓰기" in [c.name for c in page.actions()]
        await pilot.press("enter")
        assert page.session == "cap-old" and "세션 cap-old" in box(app, TRAFFIC)
        assert not [r for r in page.listed() if r["id"]]
        await pilot.press("escape")
        assert not page.session and len([r for r in page.listed() if r["id"]]) == 4


async def test_a_server_that_cannot_list_hosts_says_so_only_there():
    async with open_app(scripted()) as (app, pilot):
        n = len(app.state.local_notices)
        page = await tab(app, pilot, TRAFFIC)
        await wait_until(lambda: page.trouble)
        assert len(app.state.local_notices) == n                              # 요청 목록을 볼 때는 알리지 않음
        page.show(5)
        assert "목록을 받지 못함" in screen(app) and "이 접속에서는 쓸 수 없는 기능" in screen(app)


async def test_capture_sessions_are_started_marked_changed_and_stopped():
    client = scripted()
    async with open_app(client) as (app, pilot):
        page = await tab(app, pilot, TRAFFIC)

        def sent() -> tuple:
            return [c for c in client.calls if c[0] == "flow_session"][-1][1:]
        await choose(app, pilot, "동의한 때")
        assert sent() == ("mark", {"marker": {"kind": "consent"}})
        await choose(app, pilot, "점검 단계 표시")
        await answer(app, pilot, "로그인")
        assert sent() == ("mark", {"marker": {"kind": "phase", "label": "로그인"}})
        await choose(app, pilot, "CA 상태")
        await pilot.press("down", "enter")                                    # 사용자 저장소
        await pilot.pause()
        await pilot.press("down", "enter")                                    # 받은 요청도 함께
        await pilot.pause()
        assert sent() == ("update", {"ca_trust": "user", "retag": True})
        await choose(app, pilot, "세션 정보")
        await pilot.press("enter")
        await answer(app, pilot, "둘째 단계")
        assert sent() == ("update", {"name": "둘째 단계"})
        await choose(app, pilot, "세션 종료")
        assert isinstance(app.shell.over, Confirm)
        await pilot.press("enter")
        await pilot.pause()
        assert sent()[0] == "stop"
        client.push({"type": "flows", "added": [], "stats": {"active_session": None, "warning": "캡처 세션 없음 → xraygun flows session start"}})
        await wait_until(lambda: "캡처 세션 없음, 단계 구분 안 됨. a 로 시작" in box(app, TRAFFIC))
        await choose(app, pilot, "세션 시작")
        await answer(app, pilot, "")
        await pilot.press("enter")
        await pilot.pause()
        assert sent() == ("start", {"name": None, "ca_trust": "none"})
        client.answers["flows_import"] = {"kind": "har", "imported": 3, "merged": 1, "invalid": 2, "notes": []}
        await choose(app, pilot, "가져오기")
        await answer(app, pilot, '"C:/tmp/a.har"')
        await wait_until(lambda: "가져옴" in toast(app))
        assert ("flows_import", "C:/tmp/a.har", None, None, None) in client.calls and "3건" in toast(app) and "읽지 못함 2건" in toast(app)
        client.answers["flows_import"] = {"kind": "har", "imported": 0, "assigned": 4, "merged": 0, "invalid": 1, "notes": []}
        await choose(app, pilot, "가져오기")
        await answer(app, pilot, "C:/tmp/b.har")
        await wait_until(lambda: "세션에 넣음 4건" in toast(app))              # 세션 없이 있던 기록을 세션에 넣기만 한 것도 된 일이라 주의가 아님
        assert app.shell.msg[1] == "info"
        client.answers["flows_import"] = {"kind": "har", "imported": 0, "assigned": 0, "merged": 0, "invalid": 1, "notes": []}
        await choose(app, pilot, "가져오기")
        await answer(app, pilot, "C:/tmp/c.har")
        await wait_until(lambda: app.shell.msg and app.shell.msg[1] == "warn")
        assert "세션에 넣음" not in toast(app)
        client.answers["flows_import"] = ServerError("허용된 폴더 밖의 파일", status_code=403)
        await choose(app, pilot, "가져오기")
        await answer(app, pilot, "/etc/passwd")
        await wait_until(lambda: "허용된 폴더 밖의 파일" in toast(app))
        assert page.on("p") and isinstance(app.shell.over, Picker)            # 증적 지정도 같은 자리에서


async def test_older_requests_are_fetched_when_asked():
    client = scripted()
    client.snapshot_data["traffic"]["flows"] = client.snapshot_data["traffic"]["in_memory"] = 6
    async with open_app(client) as (app, pilot):
        page = await tab(app, pilot, TRAFFIC)
        await wait_until(lambda: len(page.rows()) == 4)
        assert "이전 요청 2건 더 보기" in screen(app)
        client.flows_data = [flow_summary(make_flow(id=f"f-old{n}", host="old.demo.test", ts=T0 / 1000 - n)) for n in (1, 2)]
        await pilot.press("end", "enter")
        await wait_until(lambda: len(page.rows()) == 6)
        assert ("flows", {"limit": 500, "offset": 4}) in client.calls and "더 보기" not in screen(app) and [r["id"] for r in page.listed()][-2:] == ["f-old1", "f-old2"]
        client.push({"type": "flows", "added": [], "stats": {"flows": 9}})      # 접속한 뒤의 수도 따라감
        await wait_until(lambda: "이전 요청 3건 더 보기" in screen(app))


async def test_requests_restored_after_the_connection_are_shown():
    """서버는 지난 요청을 읽는 동안에도 접속을 받는다. 다 읽었다는 알림에는 수만 있으므로, 목록이 비어 있으면 다시 물어본다."""
    client = scripted()
    kept, client.flows_data = client.flows_data, []
    client.snapshot_data["traffic"].update(flows=0, in_memory=0)
    async with open_app(client) as (app, pilot):
        page = await tab(app, pilot, TRAFFIC)
        await wait_until(lambda: any(c[0] == "flows" for c in client.calls) and "[5]─트래픽 0 - " in box(app, TRAFFIC))
        client.push({"type": "flows", "added": [], "stats": {"flows": 0}})
        await wait_until(lambda: app.state.traffic["flows"] == 0 and client.queue.empty())
        await pilot.pause(.1)
        assert len([c for c in client.calls if c[0] == "flows"]) == 1
        client.flows_data = kept
        client.push({"type": "flows", "added": [], "stats": {"flows": len(kept)}})
        await wait_until(lambda: len(page.rows()) == len(kept))
        assert "더 보기" not in screen(app) and [r["id"] for r in app.state.flow_rows] == [r["id"] for r in reversed(kept)]


def test_requests_that_came_before_the_answer_are_not_listed_twice():
    state = State()
    state.add_flows([{"id": "c"}])
    assert state.seed_flows([{"id": "c"}, {"id": "b"}, {"id": "a"}]) == {"flows"} and [r["id"] for r in state.flow_rows] == ["a", "b", "c"]
    assert state.seed_flows([{"id": "b"}]) == set() == state.seed_flows(None)


async def test_a_long_record_ends_with_an_ellipsis():
    """세 줄까지 접은 기록은 뒤가 더 있음을 보인다."""
    async with open_app(ScriptedClient(crafted_snapshot())) as (app, pilot):
        page = await tab(app, pilot, DEVICE)
        for n in range(20, 90):
            text = "[crypto_params_android] IV 추적 활성 (track_iv_reuse=true), 키 원문 " + "가나 다라마바 사아 자차카타 " * 9
            shown = ["".join(s[0] for s in left[2:]).rstrip() for left, _ in page.told({"level": "info", "msg": text[:n], "ts": 0}, 46)]
            assert len(shown) <= 3 and (shown[-1].endswith("…") or "".join(shown).replace(" ", "") == text[:n].replace(" ", "")), (n, shown)


# ================================================================ 보고서
async def test_the_preview_is_the_report_that_will_be_saved(tmp_path):
    async with live_app() as (engine, app, pilot):
        page = await tab(app, pilot, REPORT)
        await wait_until(lambda: page.sheet, 15)
        text = screen(app)
        assert "      1  # 모바일 앱 취약점 점검 보고서" in text and f"{len(SECTIONS)}/{len(SECTIONS)}" in text and all(name in text for name in SECTIONS.values())
        assert "받는 사람 확인" in text and "xraygun report" not in text         # 서버 없이 도는 화면에서는 쓸 수 없는 명령
        await pilot.press("a")
        assert not page.chosen and "하나 이상 고르기" in screen(app)
        await pilot.press("w")
        assert not app.shell.asking                                           # 빈 보고서는 저장하지 않음
        await pilot.press("space", "w")
        assert page.chosen == {"summary"}
        path = tmp_path / "new" / "결과.md"
        await answer(app, pilot, str(path))
        await wait_until(lambda: "보고서 저장" in toast(app), 15)
        saved = path.read_text(encoding="utf-8")
        assert saved.startswith("# 모바일 앱 취약점 점검 보고서") and "- 실은 내용: 취약점 요약" in saved and str(path) in toast(app)
        await pilot.press("f", "w")
        await answer(app, pilot, str(path))
        assert isinstance(app.shell.over, Confirm) and "덮어쓸까" in screen(app)   # 있는 파일은 묻고 나서
        assert path.read_text(encoding="utf-8") == saved
        await pilot.press("enter")
        await wait_until(lambda: path.read_text(encoding="utf-8") != saved, 15)
        data = json.loads(path.read_text(encoding="utf-8"))
        assert data["format"] == "xraygun-report" and len(data["items"]) == len(app.state.items)
        await wait_until(lambda: page.shown[:1] == (1,) and page.sheet, 15)
        assert '"format": "xraygun-report"' in screen(app)
        await pilot.press("space")
        assert "JSON 보고서는 늘 전체를 담음" in screen(app) and page.chosen == {"summary"}


async def test_sections_choose_the_text_and_the_same_command():
    asked: list[Any] = []

    async def text(sections: Any = None) -> str:
        asked.append(sections)
        return "# 보고서" + (f"\n- 실은 내용: {sections}" if sections else "")
    async with open_app(scripted(), dashboard_url="http://127.0.0.1:8841") as (app, pilot):
        app.shell.client.report_text = text
        page = await tab(app, pilot, REPORT)
        await wait_until(lambda: page.sheet)
        assert asked == [None] and page.command() == "xraygun report --server http://127.0.0.1:8841 -o report.md"
        page.chosen = frozenset({"traffic", "summary", "fail"})
        page.settle()
        await wait_until(lambda: len(asked) == 2 and not page.busy)
        assert asked[1] == "summary,fail,traffic"                             # 고른 차례가 아니라 문서의 차례
        assert page.command() == "xraygun report --sections summary,fail,traffic --server http://127.0.0.1:8841 -o report.md"
        args = cli.build_parser().parse_args(page.command().split()[1:])      # 화면에 보인 명령은 실제 명령줄이 받는다
        assert args.sections == "summary,fail,traffic"
        await pilot.press("f")
        assert page.command() == "xraygun report --format json --server http://127.0.0.1:8841 -o report.json"
        cli.build_parser().parse_args(page.command().split()[1:])


async def test_an_old_server_cannot_pretend_to_choose_sections():
    async def text(sections: Any = None) -> str:
        return "# 보고서\n전체 내용"
    async with open_app(scripted()) as (app, pilot):
        app.shell.client.report_text = text
        page = await tab(app, pilot, REPORT)
        await wait_until(lambda: page.sheet)
        await pilot.press("space")
        await wait_until(lambda: "보고서를 만들지 못함" in screen(app))
        assert flat("서버가 넣을 내용을 고르지 못하는 이전 버전") in flat(screen(app)) and "전체 내용" not in screen(app)


async def test_the_preview_follows_new_verdicts_but_not_on_every_event(monkeypatch):
    asked = []

    async def text(sections: Any = None) -> str:
        asked.append(sections)
        return f"# {len(asked)}번째 보고서"
    client = scripted()
    async with open_app(client) as (app, pilot):
        app.shell.client.report_text = text
        page = await tab(app, pilot, REPORT)
        await wait_until(lambda: page.sheet)
        item = app.state.items["STORAGE-01"]
        for _ in range(5):
            client.push({"type": "item", "item": item})
        await pilot.pause(0.3)
        assert len(asked) == 1
        monkeypatch.setattr(report_view, "AGAIN", 0.0)
        client.push({"type": "item", "item": item})
        await wait_until(lambda: len(asked) > 1 and not page.busy and page.shown == page.wanted())
        assert f"# {len(asked)}번째 보고서" in screen(app)
        n = len(asked)
        app.shell.go(DEVICE)                                                   # 열어 두지 않은 동안에는 만들지 않음
        client.push({"type": "item", "item": item})
        await pilot.pause(0.3)
        assert len(asked) == n


def test_preview_lines_keep_the_number_the_text_and_the_exposed_values():
    long = "가나다 " * 60
    sheet = report_view.preview(f"# 제목\n| `auth` | **`{TOKEN}`** |\n{long}\n요약 `{TOKEN[:39]}…`", 90, "md", (TOKEN,))
    rows = ["".join(p[0] for p in row[1]) for row in sheet.rows]
    assert [r[:8].strip() for r in rows if r[:8].strip()] == ["1", "2", "3", "4"]                # 접은 줄에는 번호가 없음
    assert flat("".join(r[8:] for r in rows)) == flat(f"# 제목| `auth` | **`{TOKEN}`** |{long}요약 `{TOKEN[:39]}…`")
    shown = "".join(p[0] for row in sheet.rows for p in row[1] if p[2] == MARK)
    assert shown == TOKEN + TOKEN[:39] + "…"
    sheet = report_view.preview('{\n  "password": "P@ssw0rd!"\n}', 90, "json", ())
    assert "P@ssw0rd!" in "".join(p[0] for row in sheet.rows for p in row[1] if p[2] == MARK)


# ================================================================ 기기
def doctor(cfg: Any) -> list[dict[str, Any]]:
    assert cfg is None                                                         # 프로젝트를 넘기면 기기에 물어본다
    return [{"component": "adb", "purpose": "Android 기기 연결", "platform": "Android", "installed": True, "status": "설치됨", "detail": "C:/tools/adb.exe", "hint": ""},
            {"component": "jadx", "purpose": "소스 복원", "platform": "Android", "installed": False, "status": "미설치", "detail": "", "hint": "github.com/skylot/jadx (선택)"},
            {"component": "frida", "purpose": "런타임 계측", "platform": "공통", "installed": False, "status": "미설치", "detail": "", "hint": "pip install frida"},
            {"component": "idevice_id", "purpose": "iOS 기기 식별", "platform": "iOS", "installed": False, "status": "미설치", "detail": "", "hint": ""},
            {"component": "iOS 프록시·CA 안내", "purpose": "안내", "platform": "iOS", "installed": False, "status": "수동", "detail": "", "hint": ""}]


TOOLS = {"tools": [{"name": "sqlite3", "install": "sqlite.org", "use": "DB 파일 조회", "found": True, "path": "C:/tools/sqlite3.exe"},
                   {"name": "protoc", "install": "protobuf.dev", "use": "protobuf로 저장된 값 풀기", "found": False, "path": None}]}


async def test_device_app_and_tools_with_what_was_found(monkeypatch):
    monkeypatch.setattr(cli, "doctor_rows", doctor)
    client = scripted()
    client.base_url = "http://127.0.0.1:8841"
    async with open_app(client) as (app, pilot):
        asked = routed(app, knowledge=TOOLS)
        page = await tab(app, pilot, DEVICE)
        await wait_until(lambda: page.checked)
        state = {r["name"]: (r["state"][0], r["found"]) for r in page.rows()}
        assert state["Android"] == ("정상", "Pixel 7, Android 14, SDK 34, user") and state["앱"][1] == "com.example.demoapp 2.0.1"
        assert state["후킹"] == ("정상", "PC 17.26.2, 기기 17.26.2") and state["프록시"][1] == "127.0.0.1:8080"
        assert state["adb"] == ("정상", "C:/tools/adb.exe") and state["jadx"][0] == "없어도 됨" and state["Frida"][0] == "설치 필요"
        assert state["sqlite3"] == ("정상", "C:/tools/sqlite3.exe") and state["protoc"] == ("설치 필요", "protobuf.dev")
        assert "idevice_id" not in state and not any("안내" in name for name in state)       # 다른 플랫폼의 도구와 안내 줄은 뺌
        text = screen(app)
        assert "자동 점검에 쓰는 도구" in text and "수동 확인에 쓰는 도구" in text and "설치 필요 2, 정상 " in box(app, DEVICE)
        await pilot.press("end")
        assert page.picked() == ("protobuf.dev", "설치 방법")
        assert "protobuf로 저장된 값 풀기" in screen(app)                         # 고른 것의 자세한 정보가 오른쪽에
        await pilot.press("enter")
        assert page.focus == 1
        await pilot.press("escape", "home", "down", "enter")
        text = flat(screen(app))
        assert "abcdef0123456789" * 4 in text and "/work/apk/base.apk" in text and "/work/decompiled/AndroidManifest.xml" in text
        await pilot.press("escape", "r")
        await wait_until(lambda: "다시 확인함" in screen(app))
        assert len([a for a in asked if a[1] == "/api/knowledge"]) == 2


@pytest.mark.parametrize("platform, shown", [("android", {"scrcpy", "frida", "새 도구"}), ("ios", {"pymobiledevice3", "frida", "새 도구"})])
async def test_only_the_manual_tools_of_the_platform_are_listed(platform, shown):
    """직접 확인 안내가 다른 플랫폼에서만 쓰는 도구를 '설치 필요'로 보이지 않는다. 안내에 없는 이름은 숨기지 않는다."""
    client = scripted()
    client.base_url = "http://192.0.2.7:8765"
    client.snapshot_data["target"]["platform"] = platform
    async with open_app(client) as (app, pilot):
        routed(app, knowledge={"tools": [{"name": n, "install": "-", "use": "-", "found": False, "path": None} for n in ("scrcpy", "pymobiledevice3", "frida", "새 도구")]})
        page = await tab(app, pilot, DEVICE)
        await wait_until(lambda: page.checked)
        assert {t["name"] for t in page.hand} == shown
        await pilot.press("end", "up", "enter")
        assert "쓰는 안내" in screen(app)


async def test_long_tool_texts_wrap_and_a_shared_tool_is_listed_once(monkeypatch):
    """자동 점검과 직접 확인에 모두 쓰는 도구가 두 묶음에 다른 상태로 나오지 않고, 긴 설명이 잘리지 않는다."""
    about = "APK 리소스와 AndroidManifest.xml 디코딩, 다시 묶기에 필요한 틀 파일 준비"
    monkeypatch.setattr(cli, "doctor_rows", lambda cfg: [{"component": "apktool", "status": "미설치", "installed": False, "detail": "", "purpose": about, "hint": "선택"}])
    client = scripted()
    client.base_url = "http://127.0.0.1:8841"
    async with open_app(client) as (app, pilot):
        routed(app, knowledge={"tools": [{"name": n, "install": "-", "use": "-", "found": False, "path": None} for n in ("apktool", "scrcpy")]})
        page = await tab(app, pilot, DEVICE)
        await wait_until(lambda: page.checked)
        assert [r["name"] for r in page.rows()].count("apktool") == 1 and "scrcpy" in [r["name"] for r in page.rows()]
        await pilot.press("home", *["down"] * [r["name"] for r in page.rows()].index("apktool"))
        assert "[0]─apktool" in screen(app) and about in screen(app)
        for size in SIZES:                                                     # 좁은 창에서도 여러 줄로 나누어 모두
            await pilot.resize_terminal(*size)
            await pilot.pause()
            page.focus = 1
            screen(app)
            assert flat(about) in flat(sheet_text(page.sheet(page.row(), page.shell.canvas.frame[2] - 2)).replace("용도", "")), size


def phone(platform: str, i: str, **kw: Any) -> dict[str, Any]:
    from xraygun import devices
    row = devices._row(platform, i, "USB")
    row.update(kw)
    return row


async def test_every_connected_device_is_listed_and_read_again_on_demand():
    from xraygun import devices
    app_row = devices._app("com.example.demoapp", True, "2.0.1", 5, True, 1)
    found = {"devices": [phone("android", "0A1B2C3D4E5F", name="Pixel 7", os="Android 14 (API 34)", root_text="su -c(root)", selected=True, why="하나뿐인 Android 기기", app=app_row, frida=devices._frida(True, "17.1.0", "running", "17.32.3")),
                         phone("ios", "00008110-000000000000001E", name="iPhone", state="untrusted", message=devices.UNTRUSTED, why="프로젝트 플랫폼(Android)과 다름")],
             "problems": [{"platform": "ios", "tool": "usbmuxd", "message": "usbmuxd 응답 없음 → 패키지 설치"}], "hints": []}
    async with open_app(scripted()) as (app, pilot):
        asked = routed(app, knowledge=TOOLS, devices=found)
        page = await tab(app, pilot, DEVICE)
        await wait_until(lambda: page.linked)
        assert [name for name, _ in page.groups()][:2] == ["기기와 앱", "연결된 기기"]
        rows = page.phones(page.linked)
        assert [(r["name"], r["state"][0]) for r in rows] == [("Pixel 7", "정상"), ("iPhone", "신뢰 필요"), ("usbmuxd", "확인 필요")]
        assert page.phones({"problems": [{**found["problems"][0], "needed": False}]})[0]["state"][0] == "없어도 됨"      # 다른 플랫폼의 도구
        assert "0A1B2C3D4E5F" in rows[0]["found"] and rows[0]["about"].startswith("점검 대상") and "이 컴퓨터를 신뢰" in rows[1]["found"]
        await pilot.pause()
        assert "연결된 기기" in screen(app) and "신뢰 필요" in screen(app)
        names = [r["name"] for r in page.rows()]
        await pilot.press("home", *["down"] * names.index("Pixel 7"), "enter")
        text = flat(screen(app))
        assert page.focus == 1 and "[0]─Pixel7" in text and "com.example.demoapp설치됨2.0.1,실행중" in text and "su-c(root)" in text and "PC와불일치" in text
        found["devices"].pop()
        await pilot.press("escape", "r")
        await wait_until(lambda: len(page.linked["devices"]) == 1 and [a[3] for a in asked if a[1] == "/api/devices"][1:] == [{"refresh": 1}])
        await wait_until(lambda: "신뢰 필요" not in screen(app))
        assert [a[3] for a in asked if a[1] == "/api/devices"][0] == {"refresh": None}


async def test_a_server_without_the_device_list_hides_the_group_and_tells_why_only_when_asked():
    async with open_app(scripted()) as (app, pilot):
        routed(app, knowledge=TOOLS)
        page = await tab(app, pilot, DEVICE)
        await wait_until(lambda: page.checked)
        assert page.linked is None and "연결된 기기" not in [name for name, _ in page.groups()] and "연결된 기기 확인 실패" not in screen(app)
        await pilot.press("r")
        await wait_until(lambda: "연결된 기기 확인 실패" in screen(app))


async def test_tools_of_another_pc_are_not_guessed(monkeypatch):
    monkeypatch.setattr(cli, "doctor_rows", lambda cfg: pytest.fail("다른 PC 의 서버인데 이 PC 를 확인함"))
    client = scripted()
    client.base_url = "http://192.0.2.7:8765"
    async with open_app(client) as (app, pilot):
        routed(app, knowledge=TOOLS)
        page = await tab(app, pilot, DEVICE)
        await wait_until(lambda: page.checked)
        assert page.auto is None and "서버PC에서xraygundoctor" in flat(box(app, DEVICE).replace("│", "")) and "protoc" in screen(app)


async def test_a_lost_device_and_a_missing_session_are_told_apart():
    client = scripted()
    async with open_app(client) as (app, pilot):
        page = await tab(app, pilot, DEVICE)
        client.push({"type": "device", "device": {"connected": False, "detail": "기기 미검출 (R3CN30ABCD)", "since": "2026-11-12T10:00:00+09:00"}})
        client.push({"type": "hook", "hook": p12_hooks(state="detached", detail="분리됨").status()})
        client.push({"type": "flows", "added": [], "stats": {"active_session": None, "warning": "캡처 세션 없음 → xraygun flows session start"}})
        await wait_until(lambda: "연결 안 됨" in screen(app) and "캡처 세션 없음" in screen(app))
        state = {r["name"]: (r["state"][0], r["found"]) for r in page.target()}
        assert state["Android"] == ("연결 안 됨", "기기 미검출 (R3CN30ABCD)") and state["후킹"][0] == "확인 필요" and state["프록시"] == ("확인 필요", "캡처 세션 없음")


async def test_records_filter_pause_search_and_lead_to_their_place():
    client = scripted()
    long = "아주 긴 기록 " * 30 + "끝까지"
    client.snapshot_data["logs"] = [
        {"ts": "2026-11-12T10:00:01+09:00", "level": "info", "msg": "전체 점검 시작", "item": None, "category": None},
        {"ts": "2026-11-12T10:00:02+09:00", "level": "fail", "msg": "STORAGE-01 취약", "item": "STORAGE-01", "category": None},
        {"ts": "2026-11-12T10:00:03+09:00", "level": "warn", "msg": "형식 오류", "item": None, "category": "hook"},
        {"ts": "2026-11-12T10:00:04+09:00", "level": "info", "msg": "덤프 완료: 20261112-100004_app, 파일 3개", "item": None, "category": "dump"},
        {"ts": "2026-11-12T10:00:05+09:00", "level": "info", "msg": long, "item": None, "category": "flow"}]
    async with open_app(client) as (app, pilot):
        page = await tab(app, pilot, DEVICE)
        await pilot.press("tab", "tab")
        assert page.focus == 2

        def shown() -> list[str]:
            return [e["msg"] for e in page.entries() if e in client.snapshot_data["logs"]]
        assert shown() == [e["msg"] for e in reversed(client.snapshot_data["logs"])]
        text = screen(app)
        assert "주의" in text and "취약" in text and "끝까지" not in text
        page.show(0)
        page.at = next(n for n, e in enumerate(page.entries()) if e["msg"] == long)
        assert ("Enter", "전체 보기") in page.keys()
        await pilot.press("enter")
        assert isinstance(app.shell.over, Viewer) and "끝까지" in screen(app)
        await pilot.press("escape")
        got = {}
        for k in range(7):
            page.show(k)
            got[device_view.KINDS[k][0]] = shown()
        assert got["주의와 오류"] == ["형식 오류", "STORAGE-01 취약"] and got["점검"] == ["STORAGE-01 취약"] and got["후킹"] == ["형식 오류"]
        assert got["트래픽"] == [long] and len(got["저장소와 덤프"]) == 1 and got["엔진"] == ["전체 점검 시작"]
        page.show(0)
        await pilot.press("space")
        client.push({"type": "log", "log": {"ts": "2026-11-12T10:00:09+09:00", "level": "info", "msg": "새로 온 기록", "item": None, "category": None}})
        await wait_until(lambda: "멈춤, 새 기록 1건" in screen(app))
        assert "새로 온 기록" not in screen(app)
        await pilot.press("space")
        assert "새로 온 기록" in screen(app)
        await pilot.press("slash")
        app.shell.line.value = "덤프"
        await pilot.press("enter")
        assert shown() == ["덤프 완료: 20261112-100004_app, 파일 3개"] and ("Enter", "덤프 열기") in page.keys()
        page.q = "storage-01"
        page.typed()
        await pilot.press("enter")
        assert app.shell.page.sel == "STORAGE-01"                             # 항목의 기록은 항목으로


# ================================================================ 시뮬레이션 엔진 전체
@pytest.mark.parametrize("platform", ["android", "ios"])
async def test_the_simulation_engine_answers_every_command_of_the_tabs(platform, tmp_path, monkeypatch):
    """실제 후킹 서비스와 통신 기록 서비스에 붙여, 화면에서 시킨 일이 엔진에서 일어나는지 본다."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    engine = cli._build_engine(load_project(demo=platform), run_on_start=False)
    await engine.start()
    try:
        async with open_app(InProcessClient(engine), (120, 40)) as (app, pilot):
            page = await tab(app, pilot, HOOKS)
            await wait_until(lambda: app.state.hooks["state"] == "attached" and len(page.calls()) > 20, 20)
            first = app.state.hooks["session_id"]
            page.focus = 0
            page.choose("custom_demo")
            assert page.turn(page.one("custom_demo")) == "끄기"
            await pilot.press("space")
            await wait_until(lambda: page.one("custom_demo")["state"] != "loaded", 10)
            await pilot.press("space")
            await wait_until(lambda: page.one("custom_demo")["state"] == "loaded", 10)
            page.focus = 1
            page.choose("")
            page.select(page.event(), 1)                                       # 새 호출이 와도 고른 호출은 그대로
            ref = page.at
            await pilot.press("p", "enter")
            await answer(app, pilot, "")
            await wait_until(lambda: any(p.get("ref") == ref for i in app.state.items.values() for p in app.state.of(i).get("pinned") or []))
            await choose(app, pilot, "호출 목록을 비우고")
            await pilot.press("enter")
            await wait_until(lambda: app.state.hooks["state"] == "attached" and app.state.hooks["session_id"] != first and len(page.calls()) > 20, 20)
            assert {e.get("session") for e in page.rows()} == {app.state.hooks["session_id"]}
            await choose(app, pilot, "분리")
            await pilot.press("enter")
            await wait_until(lambda: app.state.hooks["state"] == "idle", 10)
            page = await tab(app, pilot, TRAFFIC)
            await wait_until(lambda: page.hosts and page.sessions and len(page.rows()) > 5, 10)
            fid = page.flow()["id"]
            await wait_until(lambda: page.details.get(fid))
            assert page.details[fid][1]["id"] == fid
            await choose(app, pilot, "세션 종료")
            await pilot.press("enter")
            await wait_until(lambda: not app.state.traffic.get("active_session"), 10)
            page = await tab(app, pilot, REPORT)
            await wait_until(lambda: page.sheet, 20)
            assert page.count > 500 and not page.trouble
            page = await tab(app, pilot, DEVICE)
            await wait_until(lambda: page.checked, 20)
            assert page.auto and page.hand and page.entries() and page.rows()[0]["name"] == {"android": "Android", "ios": "iOS"}[platform]
            assert re.search(r"(정상|필요) \d+", box(app, DEVICE))
    finally:
        await engine.stop()


def test_names_are_given_for_every_builtin_script_and_unknown_ones_stay_as_they_are():
    found = [p.stem for p in (ROOT / "xraygun" / "hooks" / "builtin").rglob("*.js") if not p.name.startswith("_")]
    assert found and all(re.search("[가-힣]", names.script_name(n)) for n in found)
    assert names.script_name("my_script") == "my_script" and names.hook_tag("no-such-tag")[0] == "no-such-tag"
