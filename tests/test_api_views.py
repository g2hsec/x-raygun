"""화면이 쓰는 조회 API 테스트: 저장소 표, 수동 확인, 항목 설명, 항목 상세와 요약의 근거 필드.

시뮬레이션 프로젝트로 만든 실제 엔진·서비스에 HTTP 와 WebSocket 으로 요청한다. 증적은 시험마다 다른 폴더에 둔다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import asyncio
import csv
import io
import json
import time
from contextlib import contextmanager
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from xraygun import client as client_module
from xraygun import findings, knowledge
from xraygun.checklist import load_checklist
from xraygun.checks.base import CheckContext, get_check
from xraygun.checks.demo import DemoAdb
from xraygun.cli import _build_engine
from xraygun.client import InProcessClient, ServerError, WsClient, sync_client
from xraygun.config import DEFAULT_STORE_INTERVAL, demo_project, load_project, render_project_template
from xraygun.engine import Engine
from xraygun.models import CheckItem, CheckSpec, Status, Target
from xraygun.report import SECTIONS
from xraygun.server import STORES_DISABLED_DETAIL, create_app
from xraygun.stores.service import NOTE_LIMIT, NOTE_TOO_LONG, StoreService
from tests.fakes import FakeFlowService, make_flow, make_session

PKG = "com.example.demoapp"
EVIL = {"Origin": "http://evil.example"}
HOSTS = ("testserver",)
FIXTURE = ROOT / "tests" / "fixtures" / "cli_checklist.yaml"
MANUAL = {"android": "and-public", "ios": "ios-keychain-auth"}
# 개편 전부터 있던 필드: 다른 화면과 스크립트가 쓰므로 이름이 그대로 있어야 한다
OLD_ITEM = {"id", "group", "title", "platform", "severity", "method", "checks", "group_title", "state", "running", "queued", "device_wait", "next_run", "files"}
OLD_SUMMARY = {"counts", "total", "applicable", "fail_high", "groups"}
OLD_SNAPSHOT = {"type", "seq", "target", "items", "summary", "device", "logs", "hooks", "traffic", "dumps"}
FINDING_FIELDS = {"headline", "risk", "suspect", "finding_count", "exposed_count", "top", "order", "lane"}


@contextmanager
def serve(folder: Path, platform: str = "android", **options):
    """시뮬레이션 프로젝트의 서버. 같은 folder 로 다시 부르면 서버를 다시 시작한 것과 같다."""
    cfg = demo_project(platform)
    cfg.target.evidence_dir, cfg.state_file = str(folder / "evidence"), str(folder / "state.json")
    for name, value in {"watch": False, **options}.items():                      # 시험이 시키지 않은 읽기가 끼어들지 않게 변경 확인을 끈다
        setattr(cfg.stores, name, value)
    engine = _build_engine(cfg, run_on_start=False)
    with TestClient(create_app(engine, allowed_hosts=HOSTS)) as client:
        client.engine = engine  # type: ignore[attr-defined]
        yield client


@contextmanager
def bare(tmp_path: Path, adb=None, *, stores: bool = True):
    """점검 서비스 없이 저장소 서비스만 가진 작은 서버."""
    target = Target(platform="android", package=PKG, device="demo", evidence_dir=str(tmp_path / "evidence"))
    service = StoreService(SimpleNamespace(target=target)) if stores else None
    engine = Engine(load_checklist(str(FIXTURE)), target, run_on_start=False, adb=adb or DemoAdb(seed=1), stores=service)
    with TestClient(create_app(engine, allowed_hosts=HOSTS)) as client:
        client.engine = engine  # type: ignore[attr-defined]
        yield client


def until(ask, done, seconds: float = 30.0):
    end = time.monotonic() + seconds
    while not done(value := ask()):
        assert time.monotonic() < end, value
        time.sleep(0.05)
    return value


def read(client) -> dict:
    """읽기가 끝난 목록. 요청의 응답은 읽기를 시작하기 전의 상태이고, rev 는 읽기를 시작할 때와 끝낼 때 오른다."""
    rev = client.post("/api/stores/refresh").json()["rev"]
    return until(lambda: client.get("/api/stores").json(), lambda v: v["rev"] > rev + 1 and v["state"] != "reading")


@pytest.mark.parametrize("platform", ["android", "ios"])
def test_a_full_run_fills_the_exposed_values_of_the_stores(tmp_path, platform):
    """전체 점검을 마치면 따로 요청하지 않아도 저장소별로 드러난 값의 수가 채워진다."""
    with serve(tmp_path, platform) as client:
        assert get(client, "/api/stores")["read_at"] is None
        assert client.post("/api/run-all").status_code == 200
        view = until(lambda: get(client, "/api/stores"), lambda v: v["read_at"] and v["state"] == "ready", 120)
        assert not client.engine._full_runs and view["error"] is None
        assert sum(s["exposed"] for s in view["stores"]) == client.engine.stores.exposed > 0


def test_the_server_keeps_watching_the_stores_without_being_told(tmp_path):
    """서버를 켜면 화면에서 아무것도 누르지 않아도 저장소를 읽고, 끌 때까지 변경 확인이 이어진다. 후킹과 트래픽의 기본값은 그대로다."""
    cfg = load_project(project(tmp_path))
    assert cfg.stores.watch and not cfg.hooks.enabled and not cfg.traffic.enabled
    with serve(tmp_path, watch=demo_project("android").stores.watch) as client:
        view = until(lambda: get(client, "/api/stores"), lambda v: v["read_at"] and v["state"] == "ready", 60)
        assert view["watch"] and get(client, "/api/snapshot")["stores"]["watch"]
        assert client.post("/api/stores/watch", json={"on": False}).json()["watch"] is False


def run(client, *items: str) -> None:
    for item in items:
        assert client.post(f"/api/items/{item}/run").status_code == 200
    until(lambda: client.engine._running, lambda running: not running, 60)


def table(view: dict, path: str, name: str = "") -> dict:
    return next(t for s in view["stores"] for f in s["files"] if f["path"] == path for t in f["tables"] if t["name"] == name)


def get(client, url: str, **params) -> dict:
    r = client.get(url, params=params)
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture(scope="module")
def android(tmp_path_factory):
    """조회 시험이 함께 쓰는 서버: 저장소를 읽었고 몇 항목을 점검한 상태."""
    with serve(tmp_path_factory.mktemp("android")) as client:
        client.view = read(client)  # type: ignore[attr-defined]
        until(lambda: any("ecb-default" in e["tags"] for e in get(client, "/api/hooks/events", limit=1000)["events"]), bool)      # 후킹 기록이 들어온 뒤 점검
        run(client, "STORAGE-01", "STORAGE-07", "CRYPTO-01", "AUTH-02", "PLATFORM-01")
        yield client


# --- 저장소 -------------------------------------------------------------------------------------------

def test_store_list_and_table_show_what_the_app_saved(android):
    view = android.view
    assert (view["platform"], view["state"], view["error"]) == ("android", "ready", None) and view["source"]["kind"] == "device"
    rows = {s["id"]: s["rows"] for s in view["stores"]}
    assert all(rows[s] for s in ("prefs", "ds", "db", "files", "ext", "pub", "key", "log"))      # 시뮬레이션에서도 공용 폴더와 키 목록까지 표가 있다
    assert "P@ssw0rd!" not in json.dumps(view, ensure_ascii=False)                               # 목록에는 값을 싣지 않는다

    users = get(android, "/api/stores/table", id=table(view, "databases/app.db", "users")["id"])
    assert [c["name"] for c in users["cols"]] == ["id", "username", "password", "card_number"]
    assert users["rows"][0]["cells"][2] == {"v": "P@ssw0rd!", "x": True, "t": "비밀번호", "m": False, "cut": False}         # 원문 그대로
    keys = get(android, "/api/stores/table", id=next(t["id"] for s in view["stores"] if s["id"] == "key" for f in s["files"] for t in f["tables"]))
    assert [r["cells"][0]["v"] for r in keys["rows"]] == ["_androidx_security_master_key_", "demoapp_session_key"]       # 다른 앱의 키는 없다


def test_table_paging_filter_and_sort(android):
    users = table(android.view, "databases/app.db", "users")["id"]

    def names(**params):
        return [r["cells"][1]["v"] for r in get(android, "/api/stores/table", id=users, **params)["rows"]]
    assert names() == ["demo_user", "wal_user"]
    assert names(offset=1, limit=1) == ["wal_user"] and names(offset=10**30) == [] and names(offset=-5, limit=-1) == ["demo_user"]
    assert names(q="WAL_") == ["wal_user"] and names(q="없는 값") == []
    assert names(sort="username", desc=1) == ["wal_user", "demo_user"] == names(sort="1", desc=1)
    settings = table(android.view, "databases/app.db", "settings")["id"]
    assert get(android, "/api/stores/table", id=settings, exposed=1)["total"] == 0 and get(android, "/api/stores/table", id=settings)["total"] == 1


def test_cell_shows_the_whole_value_and_where_else_it_is(android):
    users = table(android.view, "databases/app.db", "users")["id"]
    cell = get(android, "/api/stores/cell", id=users, row=1, col=2)
    assert (cell["value"], cell["exposed"], cell["label"], cell["column"], cell["items"]) == ("P@ssw0rd!", True, "비밀번호", "password", cell["items"])
    assert cell["path"] == "databases/app.db" and "STORAGE-01" in cell["items"] and [c["v"] for c in cell["cells"]][:2] == ["1", "demo_user"]
    assert {s["tab"] for s in cell["same"]} >= {"stores"}


def test_search_covers_every_store(android):
    found = get(android, "/api/stores/search", q="P@ssw0rd!")
    assert found["total"] == len(found["hits"]) >= 2 and len({h["path"] for h in found["hits"]}) >= 2
    hit = next(h for h in found["hits"] if h["path"] == "databases/app.db")
    assert get(android, "/api/stores/cell", id=hit["ref"]["table"], row=hit["ref"]["row"], col=hit["ref"]["col"])["value"] == "P@ssw0rd!"


@pytest.mark.parametrize("url, params, status", [
    ("table", {"id": "0123456789abcdef"}, 404), ("cell", {"id": "0123456789abcdef", "row": 1, "col": 0}, 404), ("export", {"id": "0123456789abcdef"}, 404),
    ("table", {"id": "../../shared_prefs/auth.xml"}, 404), ("export", {"id": "databases/app.db"}, 404),        # 경로로는 열 수 없다
    ("table", {}, 422), ("cell", {"id": "x"}, 422), ("cell", {"id": "x", "row": "a", "col": 0}, 422), ("search", {}, 422), ("search", {"q": "  "}, 400),
    ("table", {"id": "users", "limit": "all"}, 422), ("table", {"id": "users", "sort": "없는 열"}, 400), ("table", {"id": "users", "sort": "9"}, 400),
    ("cell", {"id": "users", "row": 0, "col": 0}, 404), ("cell", {"id": "users", "row": 3, "col": 0}, 404), ("cell", {"id": "users", "row": 1, "col": -1}, 404),
    ("cell", {"id": "users", "row": 10**30, "col": 10**30}, 404),
])
def test_wrong_store_requests_are_refused_with_a_reason(android, url, params, status):
    if params.get("id") == "users":
        params = {**params, "id": table(android.view, "databases/app.db", "users")["id"]}
    r = android.get(f"/api/stores/{url}", params=params)
    assert r.status_code == status and r.json()["detail"], r.text


def test_csv_is_an_attachment_with_the_raw_values(android):
    r = android.get("/api/stores/export", params={"id": table(android.view, "databases/app.db", "users")["id"]})
    assert r.status_code == 200 and r.headers["content-type"] == "text/csv; charset=utf-8"
    assert r.headers["content-disposition"].startswith("attachment;") and ".csv" in r.headers["content-disposition"]
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["cache-control"] == "no-store"
    assert r.content.startswith(b"\xef\xbb\xbf")
    rows = list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))
    assert rows[0] == ["id", "username", "password", "card_number"] and rows[1] == ["1", "demo_user", "P@ssw0rd!", "1234-5678-9012-3456"]


def test_the_public_folder_csv_name_is_quoted_for_the_browser(android):
    """한글이나 따옴표가 든 표 이름도 응답 머리글을 깨지 않아야 한다."""
    log = next(t["id"] for s in android.view["stores"] if s["id"] == "log" for f in s["files"] for t in f["tables"])
    header = android.get("/api/stores/export", params={"id": log}).headers["content-disposition"]
    assert "\n" not in header and "filename*=UTF-8''" in header and "%" in header


# --- 접근 보호 ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("url, body", [("/api/stores/refresh", None), ("/api/stores/cancel", None), ("/api/stores/watch", {"on": True}),
                                       ("/api/manual/and-public", {"result": "pass", "note": ""})])
def test_other_sites_cannot_change_anything(android, url, body):
    before = android.engine.stores.status()
    r = android.post(url, json=body, headers=EVIL)
    assert r.status_code == 403 and "교차 출처" in r.json()["detail"]
    assert android.engine.stores.status() == before and not android.engine.stores.manual_results()


@pytest.mark.parametrize("url", ["/api/items/STORAGE-01", "/api/stores", "/api/stores/table?id=x", "/api/stores/cell?id=x&row=1&col=0", "/api/stores/search?q=pw",
                                 "/api/stores/export?id=x", "/api/manual", "/api/knowledge"])
def test_reads_have_the_same_host_check_as_the_items(android, url):
    """주소를 바꿔치기한 사이트(DNS rebinding)가 앱의 값을 읽지 못하게 Host 를 확인한다. 다른 사이트에 읽기를 허용하는 머리글도 없다."""
    refused = android.get(url, headers={"Host": "evil.example"})
    assert refused.status_code == android.get("/api/items/STORAGE-01", headers={"Host": "evil.example"}).status_code == 400
    assert "access-control-allow-origin" not in android.get(url, headers=EVIL).headers


# --- 읽을 수 없는 상태 --------------------------------------------------------------------------------

class Unplugged(DemoAdb):
    def available(self):
        return False, "연결된 기기 없음"


def test_without_a_device_the_screen_gets_the_reason(tmp_path):
    with bare(tmp_path, Unplugged(seed=1)) as client:
        assert get(client, "/api/stores")["state"] == "idle"
        view = read(client)
        assert view["state"] == "error" and "연결된 기기 없음" in view["error"] and "→" in view["error"]
        r = client.get("/api/stores/table", params={"id": "x"})
        assert r.status_code == 404 and "다시 읽기" in r.json()["detail"]
        assert get(client, "/api/stores/search", q="pw")["hits"] == []
        assert get(client, "/api/snapshot")["stores"]["error"] == view["error"]


def test_without_the_store_service_only_its_routes_are_refused(tmp_path):
    with bare(tmp_path, stores=False) as client:
        for ask in (lambda: client.get("/api/stores"), lambda: client.get("/api/stores/table?id=x"), lambda: client.get("/api/stores/search?q=x"),
                    lambda: client.get("/api/stores/export?id=x"), lambda: client.get("/api/manual"), lambda: client.post("/api/stores/refresh"),
                    lambda: client.post("/api/stores/watch", json={"on": True}), lambda: client.post("/api/manual/and-public", json={"result": None})):
            r = ask()
            assert r.status_code == 404 and r.json()["detail"] == STORES_DISABLED_DETAIL
        assert get(client, "/api/snapshot")["stores"] is None and get(client, "/api/knowledge")["items"]


# --- 수동 확인 ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("platform", ["android", "ios"])
def test_manual_results_survive_a_restart_and_leave_the_verdicts_alone(tmp_path, platform):
    entry = MANUAL[platform]
    with serve(tmp_path, platform) as client:
        manual = get(client, "/api/manual")
        assert manual["platform"] == platform and [m["id"] for m in manual["entries"]] == [m["id"] for m in knowledge.manual_stores(platform, PKG)]
        assert {t["name"]: t["found"] for t in manual["tools"]} == {t["name"]: t["found"] for t in knowledge.manual_tools()}
        before = {i["id"]: i["state"]["status"] for i in get(client, "/api/snapshot")["items"]}
        saved = client.post(f"/api/manual/{entry}", json={"result": "fail", "note": " 다른 앱에서 열림 "}).json()
        assert (saved["id"], saved["result"], saved["note"]) == (entry, "fail", "다른 앱에서 열림") and saved["at"]
        assert {i["id"]: i["state"]["status"] for i in get(client, "/api/snapshot")["items"]} == before
        assert client.post(f"/api/manual/{entry}", json={"result": "maybe"}).status_code == 400
        assert client.post(f"/api/manual/{entry}", json={"note": "결과 없이"}).status_code == 422       # 빠뜨린 결과로 저장한 결과를 지우지 않는다
        assert client.post("/api/manual/없는-항목", json={"result": "pass"}).status_code == 404
    with serve(tmp_path, platform) as client:
        def result():
            return next(m for m in get(client, "/api/manual")["entries"] if m["id"] == entry)
        assert (result()["result"], result()["note"]) == ("fail", "다른 앱에서 열림")
        assert client.post(f"/api/manual/{entry}", json={"result": None, "note": ""}).json()["result"] is None
        assert result()["result"] is None and result()["note"] == ""


def test_a_note_is_kept_whole_or_refused(tmp_path):
    """점검자가 적은 글의 뒷부분이 말없이 사라지면 안 된다."""
    with bare(tmp_path) as client:
        note = "가" * NOTE_LIMIT
        assert client.post("/api/manual/and-public", json={"result": "fail", "note": note}).json()["note"] == note
        r = client.post("/api/manual/and-public", json={"result": "pass", "note": note + "나"})
        assert r.status_code == 400 and r.json()["detail"] == NOTE_TOO_LONG
        assert client.engine.stores.manual_results()[0]["result"] == "fail"


# --- 보고서 -------------------------------------------------------------------------------------------

def test_the_report_has_the_chosen_sections_and_the_saved_results(tmp_path):
    with serve(tmp_path) as client:
        client.post("/api/manual/and-public", json={"result": "fail", "note": "다운로드 폴더에 송금 내역"})
        folder = tmp_path / "evidence" / "dump" / "20261229-101112_files"
        folder.mkdir(parents=True)
        (folder / "manifest.json").write_text(json.dumps({"kind": "files", "package": PKG, "started": "2026-12-29T10:11:12+09:00", "finished": "2026-12-29T10:11:20+09:00",
                                                          "files": [], "skipped": [], "total_bytes": 0, "error": None}), encoding="utf-8")
        whole = client.get("/api/report.md")
        assert whole.status_code == 200 and whole.headers["content-type"] == "text/markdown; charset=utf-8"
        assert "다운로드 폴더에 송금 내역" in whole.text and "| 20261229-101112_files |" in whole.text and "실은 내용" not in whole.text
        part = client.get("/api/report.md", params={"sections": "manual,summary"}).text
        assert f"- 실은 내용: {SECTIONS['summary']}, {SECTIONS['manual']}\n" in part and "다운로드 폴더에 송금 내역" in part and "## 덤프 목록" not in part
        # 후킹·트래픽 절은 서비스가 시작된 뒤에 생기므로 두 보고서를 받는 사이에 절 수가 달라질 수 있음
        until(lambda: [client.get("/api/report.md", params=p).text.count("\n## ") for p in ({}, {"sections": ",".join(SECTIONS)})], lambda n: n[0] == n[1])
        for wrong in ("", " , ", "nope", "summary,nope"):
            r = client.get("/api/report.md", params={"sections": wrong})
            assert r.status_code == 400 and "summary" in r.json()["detail"], wrong


async def test_both_clients_give_the_same_report(tmp_path):
    """명령과 터미널 화면이 쓰는 두 클라이언트의 보고서는 대시보드에서 받는 보고서와 같다."""
    cfg = demo_project("android")
    cfg.target.evidence_dir, cfg.state_file = str(tmp_path / "evidence"), str(tmp_path / "state.json")
    engine = _build_engine(cfg, run_on_start=False)
    await engine.start()
    web, local = WsClient("http://testserver"), InProcessClient(engine)
    await web._http.aclose()
    web._http = httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app(engine, manage_lifecycle=False, allowed_hosts=HOSTS)), base_url="http://testserver")
    try:
        await engine.stores.save_manual("and-public", "fail", "다운로드 폴더에 송금 내역")
        engine.stores.refresh()
        await engine.stores.wait()

        def steady(text: str) -> list[str]:
            return [line for line in text.splitlines() if not line.startswith("- 생성 시각: ")]
        for sections in ("summary,manual", "manual"):
            texts = [await c.report(sections) for c in (web, local)]
            assert steady(texts[0]) == steady(texts[1]) and "다운로드 폴더에 송금 내역" in texts[1] and "실은 내용" in texts[1]
        assert "다운로드 폴더에 송금 내역" in await local.report() and "실은 내용" not in await local.report()
        refused = []
        for c in (web, local):
            with pytest.raises(ServerError) as e:
                await c.report("summary,nope")
            refused.append((e.value.status_code, str(e.value)))
        assert refused[0] == refused[1] and refused[0][0] == 400 and "summary" in refused[0][1]
    finally:
        await web.close()
        await engine.stop()


def test_clients_share_one_tls_setup(monkeypatch):
    """인증서 목록을 읽는 데 요청마다 0.2초씩 걸리지 않게 한 번만 만든다."""
    made, real = [], httpx.create_ssl_context

    def create(*args, **kwargs):
        made.append(real(*args, **kwargs))
        return made[-1]
    client_module._tls.cache_clear()
    monkeypatch.setattr(client_module.httpx, "create_ssl_context", create)
    try:
        for _ in range(3):
            with sync_client("https://127.0.0.1:1/") as c:
                assert str(c.base_url) == "https://127.0.0.1:1" and c._transport._pool._ssl_context is made[0]
        assert WsClient("https://127.0.0.1:1")._http._transport._pool._ssl_context is made[0] and len(made) == 1
        assert made[0].check_hostname and made[0].verify_mode == made[0].verify_mode.CERT_REQUIRED          # 인증서 확인은 그대로
    finally:
        client_module._tls.cache_clear()


def test_the_report_needs_neither_the_store_nor_the_dump_service(tmp_path):
    with bare(tmp_path, stores=False) as client:
        text = client.get("/api/report.md").text
        assert "## 요약" in text and "직접 확인한 저장소" not in text and "## 덤프 목록" not in text


# --- 설명 ---------------------------------------------------------------------------------------------

def test_knowledge_covers_every_item_of_the_checklist(android):
    data = get(android, "/api/knowledge")
    assert set(data["items"]) == set(android.engine.items) and data["items"]["STORAGE-01"] == knowledge.explain("STORAGE-01", "android")
    assert data["tools"] == knowledge.manual_tools()


# --- 이벤트 -------------------------------------------------------------------------------------------

def test_store_changes_reach_the_open_screens(tmp_path):
    with bare(tmp_path) as client, client.websocket_connect("/ws") as ws:
        first = ws.receive_json()
        assert first["type"] == "snapshot" and first["stores"] == client.engine.stores.status()

        def events(done):
            out = []
            while not (out and done(out[-1])):
                if (e := ws.receive_json())["type"] == "stores":
                    out.append(e)
            return out
        client.post("/api/stores/refresh")
        seen = events(lambda e: e["state"] == "ready")
        assert seen[0]["state"] == "reading" and seen[-1]["exposed"] == get(client, "/api/stores")["exposed"] > 0
        assert "P@ssw0rd!" not in json.dumps(seen, ensure_ascii=False)
        client.post("/api/stores/watch", json={"on": True})
        assert events(lambda e: e["watch"])
        client.post("/api/stores/watch", json={"on": False})
        assert events(lambda e: not e["watch"])[-1]["rev"] > seen[-1]["rev"]


@pytest.mark.parametrize("watch", [False, True])
def test_watching_starts_with_the_server_only_when_configured(tmp_path, watch):
    with serve(tmp_path, watch=watch, interval=0.5) as client:
        status = until(lambda: get(client, "/api/snapshot")["stores"], lambda s: s["watch"] is watch and (s["read_at"] or not watch))
        assert client.engine.stores.interval == 0.5 and (status["state"] == "idle") is not watch


# --- 항목의 근거 --------------------------------------------------------------------------------------

def test_item_detail_adds_the_rows_the_notes_and_the_explanation(android):
    item, state = android.engine.items["STORAGE-01"], android.engine.states["STORAGE-01"]
    listed = next(i for i in get(android, "/api/snapshot")["items"] if i["id"] == "STORAGE-01")
    detail = get(android, "/api/items/STORAGE-01")
    assert detail["findings"] == findings.rows(item, state) and detail["findings_total"] == len(detail["findings"])
    assert 5 < detail["finding_count"] <= detail["findings_total"]                                        # 참고 줄은 보이지만 finding_count 에 세지 않는다
    assert detail["notes"] == findings.notes(item, state) and detail["explain"] == knowledge.explain("STORAGE-01", "android")
    assert detail["exposed_count"] == sum(r["exposed"] for r in detail["findings"]) > 0 and detail["top"]["exposed"]
    assert any(r["value"] == "P@ssw0rd!" for r in detail["findings"])
    assert {k: v for k, v in detail.items() if k in listed and k != "next_run"} == {k: v for k, v in listed.items() if k != "next_run"}
    assert set(detail) - set(listed) == {"findings", "findings_total", "notes", "explain"}               # 근거 표는 목록에 싣지 않는다
    assert android.get("/api/items/STORAGE-99").status_code == 404


def test_long_rows_are_cut_but_counted(tmp_path):
    with bare(tmp_path) as client:
        engine = client.engine
        lines = [f"[평문 저장] sources/com/example/A{n}.java:{n + 1}: String password{n} = \"Qz7Kx{n:04d}\";" for n in range(findings.ROW_LIMIT + 50)]
        engine.states["STORAGE-01"].results = {"source.grep": {"status": "fail", "summary": "", "evidence": lines, "data": {}}}
        detail = get(client, "/api/items/STORAGE-01")
        assert len(detail["findings"]) == findings.ROW_LIMIT and detail["findings_total"] == findings.ROW_LIMIT + 50


def test_existing_fields_stay_in_every_payload(android):
    snapshot = get(android, "/api/snapshot")
    assert OLD_SNAPSHOT <= set(snapshot) and OLD_SUMMARY <= set(snapshot["summary"]) and snapshot["stores"]["exposed"] == android.view["exposed"]
    assert all(OLD_ITEM | FINDING_FIELDS <= set(i) for i in snapshot["items"])
    assert not any({"findings", "notes", "explain"} & set(i) for i in snapshot["items"])


def test_summary_numbers_equal_the_items(android):
    snapshot = get(android, "/api/snapshot")
    summary, items = snapshot["summary"], snapshot["items"]
    review = [i for i in items if i["state"]["status"] == "review"]
    shown = [i for i in review if i["lane"] == "result"]                       # 수동 점검표의 항목은 따로 센다
    assert summary == get(android, "/api/summary") and review
    assert summary["review_suspect"] == sum(i["suspect"] for i in shown) and summary["review_manual"] == sum(not i["suspect"] for i in shown)
    assert summary["review_suspect"] + summary["review_manual"] == summary["results"]["counts"]["review"] == len(shown)
    assert summary["counts"]["review"] == len(review) and summary["results"]["total"] + summary["manual_list"]["total"] == summary["total"] == len(items)
    assert summary["exposed"] == sum(i["exposed_count"] for i in items) > 0


def test_the_evidence_summary_is_made_again_only_for_changed_results(tmp_path, monkeypatch):
    """항목 이벤트마다 전체 요약을 보내므로 바뀌지 않은 항목의 근거를 다시 해석하지 않고, 바뀐 항목은 반드시 다시 해석해야 한다."""
    made = []
    real = findings.payload
    monkeypatch.setattr(findings, "payload", lambda item, state, platform: made.append(item.id) or real(item, state, platform))
    with bare(tmp_path) as client:
        engine = client.engine
        engine.snapshot()
        made.clear()
        engine.snapshot(), engine.summary(), engine.item_payload("STORAGE-01")
        assert made == []
        state = engine.states["STORAGE-01"]
        state.results = {"adb.prefs_plaintext": {"status": "fail", "summary": "", "data": {},
                                                 "evidence": ['민감 키: shared_prefs/auth.xml: <string name="user_pw">P@ssw0rd!</string>']}}
        assert engine.item_payload("STORAGE-01")["finding_count"] == 1 and made == ["STORAGE-01"]
        state.status = Status.FAIL
        fail = engine.item_payload("STORAGE-01")["headline"]
        state.status = Status.REVIEW
        assert engine.item_payload("STORAGE-01")["headline"] != fail and made == ["STORAGE-01"] * 3
        state.results = {}
        assert engine.item_payload("STORAGE-01")["finding_count"] == 0


def test_every_shown_hook_and_request_row_opens_its_record(android):
    """표의 한 줄에서 그 후킹 기록이나 요청으로 이동할 수 있어야 한다."""
    rows = [r for item in ("STORAGE-07", "CRYPTO-01", "AUTH-02") for r in get(android, f"/api/items/{item}")["findings"]]
    hooks, flows = [r for r in rows if r["kind"] == "hook"], [r for r in rows if r["kind"] == "flow"]
    assert hooks and flows and all(r["ref"] for r in hooks + flows)
    events = {f"{e['session']}:{e['seq']}": e["api"] for e in get(android, "/api/hooks/events", limit=1000)["events"]}
    assert all(r["ref"]["ref"] in events for r in hooks)
    assert all(android.get(f"/api/flows/{r['ref']['id']}").status_code == 200 for r in flows)


@pytest.mark.parametrize("params, shown", [({}, 30), ({"keep": 5}, 5), ({"keep": 45}, 45)])
def test_each_request_row_points_at_its_own_request(params, shown):
    """증적에 보이는 요청이 기본 건수보다 많아도 줄마다 그 요청의 id 를 가진다."""
    flows = [make_flow(scheme="http", host="cdn.demo.test", path=f"/file-{n}.json", ts=time.time() - n) for n in range(60)]
    item = CheckItem(id="NETWORK-03", group="NETWORK", title="평문 통신", checks=[CheckSpec(name="flow.cleartext", params=params)])
    ctx = CheckContext(target=Target(platform="android", package=PKG), item=item, state={}, traffic=FakeFlowService(flows=flows, sessions=[make_session(id="cap-demo")]))
    result = get_check("flow.cleartext").fn(ctx, params)
    state = {"status": result.status, "results": {"flow.cleartext": {"status": result.status, "summary": result.summary, "evidence": result.evidence, "data": result.data}}}
    paths = {f.id: f.request["path"] for f in flows}
    rows = [r for r in findings.rows(item, state) if r["kind"] == "flow"]
    assert len(rows) == shown and all(r["ref"] and paths[r["ref"]["id"]] in r["raw"] for r in rows)


# --- 설정 ---------------------------------------------------------------------------------------------

def project(tmp_path: Path, stores: str = "") -> Path:
    path = tmp_path / "xraygun.yaml"
    path.write_text(f"target:\n  platform: android\n  package: {PKG}\n{stores}", encoding="utf-8")
    return path


def test_store_settings_have_defaults_and_are_in_the_template(tmp_path):
    cfg = load_project(project(tmp_path))
    assert (cfg.stores.watch, cfg.stores.interval) == (True, DEFAULT_STORE_INTERVAL) and cfg.to_dict()["stores"] == {"watch": True, "interval": 3.0}
    cfg = load_project(project(tmp_path, "stores:\n  watch: false\n  interval: 10\n"))
    assert (cfg.stores.watch, cfg.stores.interval) == (False, 10.0)
    text = render_project_template()
    assert text.index("traffic:") < text.index("\nstores:") < text.index("\ntarget:")
    path = tmp_path / "template.yaml"
    path.write_text(text, encoding="utf-8")
    assert load_project(path).stores == load_project(project(tmp_path)).stores


@pytest.mark.parametrize("stores, words", [("stores: [1]\n", "매핑"), ("stores:\n  every: 3\n", "every"), ("stores:\n  watch: maybe\n", "stores.watch"),
                                           ("stores:\n  interval: 0.1\n", "stores.interval"), ("stores:\n  interval: .nan\n", "stores.interval"),
                                           ("stores:\n  interval: true\n", "stores.interval")])
def test_wrong_store_settings_name_the_key(tmp_path, stores, words):
    with pytest.raises(ValueError) as error:
        load_project(project(tmp_path, stores))
    assert words in str(error.value)
