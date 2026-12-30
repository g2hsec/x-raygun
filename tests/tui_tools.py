"""터미널 화면 시험의 공통 도구: 소형 체크리스트 엔진, 각본대로 답하는 클라이언트, 화면 글자 읽기. 탭마다의 시험 파일이 함께 쓴다.

    async with live_app() as (engine, app, pilot):            # 실제 엔진 (시뮬레이션 기기, 소형 체크리스트)
    async with open_app(ScriptedClient(p12_snapshot())) as (app, pilot):   # 서버가 보낼 자료를 직접 정함. client.push(이벤트) 로 이어 보냄

screen(app) 은 지금 화면의 글자, detail(app, 항목) 은 스크롤과 관계없는 항목 내용 전체, flat() 은 줄바꿈을 무시하고 비교할 때 쓴다.
"""
from __future__ import annotations

import asyncio
import re
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any, AsyncIterator, Callable

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tests")):  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    if _p not in sys.path:
        sys.path.insert(0, _p)

from rich.cells import cell_len  # noqa: E402

from fakes import FakeFlowService, FakeHooksService, make_flow, make_hook_event, make_script, make_session  # noqa: E402

from xraygun.checklist import load_checklist  # noqa: E402
from xraygun.client import InProcessClient  # noqa: E402
from xraygun.engine import Engine  # noqa: E402
from xraygun.dump.service import DumpService  # noqa: E402
from xraygun.models import Target  # noqa: E402
from xraygun.stores.service import StoreService  # noqa: E402
from xraygun.tui import XraygunApp  # noqa: E402
from xraygun.tui.app import LEFT_MAX, LEFT_MIN  # noqa: E402

FIXTURE = ROOT / "tests" / "fixtures" / "mini_checklist.yaml"
SIZE = (160, 50)
SIZES = ((80, 24), (100, 30), (120, 40), (160, 50), (200, 60))
STORES, OVERVIEW, VULNS, HOOKS, TRAFFIC, DUMP, REPORT, DEVICE = range(8)


def make_engine(**target: Any) -> Engine:
    """시뮬레이션 기기의 엔진. 덤프와 저장소 읽기도 켜져 있어 시뮬레이션 자료를 읽을 수 있다."""
    who = Target(**{"platform": "android", "package": "com.example.demoapp", "device": "demo", **target})
    return Engine(load_checklist(str(FIXTURE)), who, run_on_start=False, dumps=DumpService(SimpleNamespace(target=who)), stores=StoreService(SimpleNamespace(target=who)))


async def wait_until(pred: Callable[[], Any], timeout: float = 5.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not pred():
        if loop.time() > deadline:
            raise AssertionError("조건이 제한 시간 내에 충족되지 않음")
        await asyncio.sleep(0.05)


@asynccontextmanager
async def open_app(client: Any, size: tuple[int, int] = SIZE, **kw: Any) -> AsyncIterator[tuple[XraygunApp, Any]]:
    """첫 스냅샷을 받은 화면."""
    app = XraygunApp(client, **kw)
    async with app.run_test(size=size) as pilot:
        await wait_until(lambda: app.state.items)
        await pilot.pause()
        yield app, pilot


@asynccontextmanager
async def live_app(size: tuple[int, int] = SIZE, **target: Any) -> AsyncIterator[tuple[Engine, XraygunApp, Any]]:
    """시작한 엔진에 붙은 화면. 취약점 탭의 전체 목록에서 시작한다."""
    engine = make_engine(**target)
    await engine.start()
    try:
        async with open_app(InProcessClient(engine), size) as (app, pilot):
            app.shell.jump({"tab": "items", "status": "all"})
            await pilot.pause()
            yield engine, app, pilot
    finally:
        await engine.stop()


# ---------------------------------------------------------------- 화면 읽기
def screen(app: XraygunApp) -> str:
    return app.shell.text()


def flat(text: str) -> str:
    """줄바꿈과 빈칸을 뺀 글. 긴 줄은 폭에 맞춰 접힌다."""
    return re.sub(r"\s+", "", text)


def sheet_text(sheet: Any) -> str:
    """화면 내용(widgets.Sheet) 전체의 글자. 이름표와 내용은 두 칸 띄운다."""
    return "\n".join((f"{row[0][0]}  " if row[0] and row[0][0] != "─" else "") + "".join(part[0] for part in row[1]) for row in sheet.rows)


def detail(app: XraygunApp, item_id: str, w: int = 160) -> str:
    """항목 내용 전체 (취약점 탭의 오른쪽 칸)."""
    item = app.state.items[item_id]
    return sheet_text(app.shell.pages[VULNS].sheet(item, str(item.get("headline") or item.get("title")), w))


def environment(app: XraygunApp) -> str:
    """점검 환경 전체 (개요에서 Enter)."""
    return sheet_text(app.shell.pages[OVERVIEW].env_sheet(140))


def listed(app: XraygunApp) -> list[str]:
    """취약점 탭의 목록에 있는 항목."""
    return [i["id"] for i in app.shell.pages[VULNS].items()]


async def select(app: XraygunApp, pilot: Any, item_id: str) -> None:
    """항목을 열고 목록 쪽을 고른 상태로 만든다."""
    app.shell.jump({"tab": "items", "id": item_id, "focus": 0})
    app.shell.back.clear()
    await pilot.pause()


async def point(app: XraygunApp, pilot: Any, label: str) -> None:
    """내용에서 Enter 의 이름이 label 인 첫 줄을 고른다."""
    page = app.shell.page
    page.focus = 1
    screen(app)
    page.doc.at = next(n for n, (link, *_) in enumerate(page.doc.links) if link.label == label)
    await pilot.pause()


def box(app: XraygunApp, tab: int = OVERVIEW) -> str:
    """왼쪽 열에서 그 탭의 칸에 적힌 글. 접힌 칸은 접힌 채로."""
    screen(app)
    c = app.shell.canvas
    rows = ["".join(cell[0] for cell in row) for row in c.c]
    top = next(y for y, row in enumerate(rows) if re.match(rf"[┌─]─\[{tab + 1}\]─", row))
    end = next((y for y, row in enumerate(rows) if y > top and re.match(r"[┌─]─\[\d\]─", row)), len(rows) - 1)
    edge = c.w - 1 if app.shell.page.small else max(LEFT_MIN, min(LEFT_MAX, c.w // 3)) - 1
    return "\n".join("".join(cell[0] for cell in row[:edge]) for row in c.c[top:end])


async def press_at(app: XraygunApp, pilot: Any, text: str, n: int = 0) -> None:
    """화면에서 그 글자를 찾아 마우스로 누른다. 같은 글자가 여럿이면 n 번째."""
    spots = [(cell_len(row[:m.start()]), y) for y, row in enumerate(screen(app).split("\n")) for m in re.finditer(re.escape(text), row)]
    x, y = spots[n]
    await pilot.click(offset=(x + 1, y))
    await pilot.pause()


def footer(app: XraygunApp) -> str:
    return screen(app).splitlines()[-1]


# ---------------------------------------------------------------- 각본대로 답하는 서버
class ScriptedClient:
    """주어진 스냅샷을 보낸 뒤 push() 로 넣은 이벤트를 보내는 가짜 클라이언트. 요청은 calls 에 남기고, answers 에 있는 요청은 그 답(예외면 던짐)을 준다."""

    description = "scripted"

    def __init__(self, snapshot: dict[str, Any]) -> None:
        self.snapshot_data = snapshot
        self.queue: asyncio.Queue = asyncio.Queue()
        self.calls: list[tuple] = []
        self.answers: dict[str, Any] = {}
        self.hook_events_data: list[dict[str, Any]] = []
        self.flows_data: list[dict[str, Any]] = []

    async def events(self):
        yield self.snapshot_data
        while True:
            yield await self.queue.get()

    def push(self, event: dict[str, Any]) -> None:
        self.queue.put_nowait(event)

    def answer(self, name: str, default: Any = None) -> Any:
        got = self.answers.get(name, default)
        if isinstance(got, Exception):
            raise got
        return got

    async def set_status(self, item_id, status, note=None, by="tui"):
        self.calls.append(("status", item_id, status, note))
        return self.answer("status")

    async def run_item(self, item_id, unlock=False):
        self.calls.append(("run", item_id, unlock))
        return self.answer("run")

    async def run_all(self, include_locked=False):
        self.calls.append(("run_all", include_locked))
        return self.answer("run_all")

    async def close(self):
        return None

    async def hooks(self):
        self.calls.append(("hooks",))
        return self.snapshot_data.get("hooks")

    async def hook_action(self, action, name=None, body=None):
        self.calls.append(("hook_action", action, name, body))
        return self.answer("hook_action", {"ok": True})

    async def hook_events(self, script=None, item=None, since=0, limit=200):
        self.calls.append(("hook_events", script, item, since, limit))
        events = [e for e in self.hook_events_data if (script is None or e.get("script") == script) and (item is None or item in (e.get("items") or []))]
        return self.answer("hook_events", {"events": events[:limit], "last_seq": max([e.get("seq", 0) for e in events] + [since]), "dropped": 0})

    async def flows(self, **filters):
        self.calls.append(("flows", filters))
        rows = list(self.flows_data)
        return self.answer("flows", {"total": len(rows), "flows": rows[: int(filters.get("limit", 200))]})

    async def flow(self, flow_id, body="preview"):
        self.calls.append(("flow", flow_id, body))
        return next((r for r in self.flows_data if r.get("id") == flow_id), None)

    async def flow_stats(self, session=None):
        self.calls.append(("flow_stats", session))
        return dict(self.snapshot_data.get("traffic") or {})

    async def flows_import(self, path, kind=None, session=None, responses=None):
        self.calls.append(("flows_import", path, kind, session, responses))
        return self.answer("flows_import", {"kind": kind, "file": path, "imported": 0})

    async def flow_session(self, action, **fields):
        self.calls.append(("flow_session", action, fields))
        return self.answer("flow_session", {"action": action, **fields})

    async def pin_evidence(self, item_id, kind, ref, note=None, action="pin"):
        self.calls.append(("pin_evidence", item_id, kind, ref, note, action))
        return self.answer("pin_evidence")


# ---------------------------------------------------------------- 서버가 보내는 자료
def crafted_snapshot() -> dict[str, Any]:
    """실기기 대상 형식의 스냅샷: 입력 경로, 앱 파일, 점검 환경, 점검 결과 data 와 files, 점검자 비고와 자동 요약, 종류가 있는 이력."""
    snap = make_engine().snapshot()
    snap["target"].update({"device": "emulator-5554", "source_dir": "/work/decompiled", "manifest": "/work/decompiled/AndroidManifest.xml",
                           "apk": "/work/apk/base.apk", "ipa": None, "app_dir": None})
    snap["backend"] = "adb -s emulator-5554"
    snap["device"] = {"connected": True, "detail": "adb -s emulator-5554", "since": "2026-11-12T10:00:00+09:00"}
    snap["environment"] = {"props": {"ro.product.model": "Pixel 7", "ro.build.version.release": "14", "ro.build.version.sdk": "34",
                                     "ro.build.type": "user"}, "check": "adb.device_info", "status": "review"}
    snap["artifact"] = {"path": "/work/apk/base.apk", "name": "base.apk", "sha256": "abcdef0123456789" * 4, "version": "2.0.1"}
    for name in ("hooks", "traffic", "stores", "dumps"):                 # 그 서비스가 없던 옛 서버의 모양
        snap.pop(name, None)
    item = next(it for it in snap["items"] if it["id"] == "STORAGE-01")
    item["checks"].append({"name": "adb.screenshot", "params": {"keep": 2}, "interval": 30, "timeout": 120})
    line = "[SharedPreferences 민감 키 저장] a/Login.java:12: putString(\"token\", t)"
    item["state"].update({
        "status": "fail", "locked": True, "note": "점검자 메모: 토큰 평문 확인", "note_manual": True,
        "auto_summary": "[source.grep] 민감 키 저장 2건 → 평문 저장 노출",
        "evidence": ["[source.grep] 민감 키 저장 2건 (ts)", f"  {line}"],
        "results": {"source.grep": {"status": "fail", "summary": "민감 키 저장 2건 → 평문 저장 노출", "ts": "2026-11-12T10:01:00+09:00", "evidence": [line],
                                    "data": {"counts": {"SharedPreferences 민감 키 저장": 2}, "scanned": 120, "truncated": False, "names": [f"n{i}" for i in range(8)]}},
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


def item_of(snap: dict[str, Any], item_id: str = "STORAGE-01") -> dict[str, Any]:
    return next(it for it in snap["items"] if it["id"] == item_id)


def p12_hooks(**kw: Any) -> FakeHooksService:
    return FakeHooksService(
        scripts=[make_script(name="crypto_params_android", items=["CRYPTO-01"]),
                 make_script(name="custom_demo", mode="custom", origin="project", items=["STORAGE-01"]),
                 make_script(name="hook_detection_probe_android", mode="probe")],
        events=[make_hook_event(seq=3, ts=1_700_000_000_000.0, script="custom_demo", items=["STORAGE-01"],
                                api="android.app.SharedPreferencesImpl$EditorImpl.putString", args=["auth_token"], ret=None,
                                tags=["prefs-write"], test="MASTG-TEST-0287")], **kw)


def p12_snapshot(*, warning: str | None = None) -> dict[str, Any]:
    """후킹과 트래픽이 켜진 서버의 스냅샷: 관찰 결과, 지정한 증적까지 있는 STORAGE-01."""
    snap = crafted_snapshot()
    snap["hooks"] = p12_hooks().status()
    snap["traffic"] = FakeFlowService(flows=[make_flow(ts=1_700_000_000.0), make_flow(kind="tls_failed", host="pinned.demo.test", ts=1_700_000_001.0),
                                             make_flow(scheme="http", host="cdn.demo.test", path="/config.json", ts=1_700_000_002.0)],
                                      sessions=[make_session(ca_trust="system")], warning=warning).status()
    item = item_of(snap)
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
