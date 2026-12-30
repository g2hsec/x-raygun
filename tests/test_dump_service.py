"""대시보드의 덤프 실행기 (xraygun/dump/service.py)와 엔진·서버 연결. 덤프 탭의 화면은 test_web_dump.py 가 확인한다."""
from __future__ import annotations

import asyncio
import json
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.fakes.dump_fakes import PAGE, PKG, FakeApp
from tests.test_dump import BIG, Disk, full_disk_case
from xraygun import cli
from xraygun.checklist import load_checklist
from xraygun.config import HooksConfig
from xraygun.dump import DumpError
from xraygun.dump import service as service_module
from xraygun.dump.runner import KINDS, DumpOptions, run_dump
from xraygun.dump.service import DumpCommandError, DumpService
from xraygun.dump.store import PARTIAL
from xraygun.engine import Engine
from xraygun.models import Target
from xraygun.report import dump_lines
from xraygun.server import DUMPS_DISABLED_DETAIL, create_app

FIXTURE = ROOT / "tests" / "fixtures" / "cli_checklist.yaml"
SECRET = "hunter2-secret-value"
MARKER = "tester@example.com"
REGIONS = [(0x7A0000000000, f"{SECRET} {MARKER}".encode().ljust(PAGE, b"\0"), "rw-", "[anon:scudo:primary]")]


def project(tmp_path: Path, **target) -> SimpleNamespace:
    fields = {"platform": "android", "package": PKG, "evidence_dir": str(tmp_path / "ev"), **target}
    return SimpleNamespace(target=Target(**fields), hooks=HooksConfig(enabled=False), traffic=SimpleNamespace(pii_markers=[MARKER]))


def real_runner(app=None):
    """실제 run_dump 를 가짜 앱에 연결한다."""
    def run(cfg, options, evidence_dir, say, *, adb, cancel, opened):
        return run_dump(cfg, options, evidence_dir, say, adb=adb, driver=app or FakeApp(REGIONS), cancel=cancel, opened=opened)
    return run


class Blocking:
    """중단 요청이 올 때까지 끝나지 않는 실행."""

    def __init__(self) -> None:
        self.started = threading.Event()

    def __call__(self, cfg, options, evidence_dir, say, *, adb, cancel, opened):
        say("진행 중")
        self.started.set()
        assert cancel.wait(20)
        raise DumpError("사용자 중단")


class Bridge:
    def __init__(self) -> None:
        self.logs, self.events = [], []

    async def log(self, msg, level="info", item=None, *, category=None):
        self.logs.append((level, category, msg))

    async def publish(self, event):
        self.events.append(event)


def service(tmp_path: Path, runner=None, **target) -> tuple[DumpService, Bridge]:
    svc, bridge = DumpService(project(tmp_path, **target), runner=runner or real_runner()), Bridge()
    svc.bind(bridge, None)
    return svc, bridge


async def finished(svc: DumpService) -> dict:
    for _ in range(400):
        if not svc.running:
            return svc.status()["run"]
        await asyncio.sleep(0.02)
    raise AssertionError("덤프가 끝나지 않음")


# ---------------------------------------------------------------------------- 실행기

def test_run_reports_progress_and_result(tmp_path):
    svc, bridge = service(tmp_path)

    async def scenario():
        started = await svc.start(DumpOptions(kind="memory", search=[SECRET], markers=True, save=True))
        assert started["running"] and started["run"]["state"] == "running"
        return await finished(svc)
    run = asyncio.run(scenario())
    assert run["state"] == "done" and run["error"] is None and run["finished"] and len(run["progress"]) >= 2
    listed = svc.dumps()
    assert [d["id"] for d in listed] == [run["dump"]] and listed[0]["files_total"] == 1 and listed[0]["label"] == "메모리"
    detail = svc.dump(run["dump"])
    assert detail["search"]["results"][0]["total"] == 1 and Path(detail["path"]) == tmp_path / "ev" / "dump" / run["dump"]
    assert [e["type"] for e in bridge.events][-1] == "dump" and bridge.events[-1]["dump"]["running"] is False
    assert {c for _l, c, _m in bridge.logs} == {"dump"} and "덤프 완료: 메모리" in bridge.logs[-1][2]
    text = json.dumps([bridge.events, bridge.logs, listed, detail], ensure_ascii=False)
    assert SECRET in text


def test_only_one_dump_runs_and_cancel_ends_it(tmp_path):
    blocking = Blocking()
    svc, bridge = service(tmp_path, blocking)

    async def scenario():
        with pytest.raises(DumpCommandError, match="진행 중인 덤프 없음"):
            await svc.cancel()
        await svc.start(DumpOptions(kind="dex"))
        with pytest.raises(DumpCommandError, match="덤프 진행 중") as busy:
            await svc.start(DumpOptions(kind="module"))
        assert busy.value.status_code == 409
        assert (await svc.cancel())["run"]["state"] == "stopping"
        return await finished(svc)
    run = asyncio.run(scenario())
    assert run["state"] == "cancelled" and run["dump"] is None and bridge.logs[-1][0] == "warn" and "저장한 파일 없음" in bridge.logs[-1][2]


def test_server_shutdown_cancels_the_running_dump(tmp_path):
    svc, _bridge = service(tmp_path, Blocking())

    async def scenario():
        await svc.start(DumpOptions(kind="dex"))
        began = time.monotonic()
        await svc.stop()
        return time.monotonic() - began
    assert asyncio.run(scenario()) < 5 and not svc.running


def test_the_running_dump_is_told_apart_from_other_unfinished_directories(tmp_path):
    release = threading.Event()

    async def wait(*_args):
        while not release.is_set():
            await asyncio.sleep(0.02)
        return FakeApp()._info()
    svc, bridge = service(tmp_path, real_runner(FakeApp(REGIONS, answers={"info": wait})))
    other = tmp_path / "ev" / "dump" / "20261201-090000_files"
    other.mkdir(parents=True)

    async def scenario():
        await svc.start(DumpOptions(kind="memory", patterns=["61"]))
        for _ in range(200):
            if bridge.events and bridge.events[-1]["dump"]["run"]["dump"]:                 # 진행 문구가 없어도 화면에 알린다
                break
            await asyncio.sleep(0.02)
        named, listed = bridge.events[-1]["dump"]["run"]["dump"], {d["id"]: d["complete"] for d in svc.dumps()}
        release.set()
        return named, listed, await finished(svc)
    named, listed, run = asyncio.run(scenario())
    assert listed == {named: False, other.name: False} and named != other.name and run["dump"] == named and run["state"] == "done"


def test_a_run_that_saved_nothing_names_no_dump(tmp_path):
    svc, _bridge = service(tmp_path, real_runner(FakeApp(REGIONS, answers={"info": RuntimeError("Error: gone")})))

    async def scenario():
        await svc.start(DumpOptions(kind="dex"))
        return await finished(svc)
    run = asyncio.run(scenario())
    assert run["state"] == "failed" and run["dump"] is None and svc.dumps() == []


def test_shutdown_that_has_to_wait_for_the_device_says_so(tmp_path):
    release = threading.Event()

    def stuck(*_args, **_kwargs):
        release.wait(20)
        raise DumpError("사용자 중단")
    svc, bridge = service(tmp_path, stuck)
    svc.stop_timeout = 0.2

    async def scenario():
        await svc.start(DumpOptions(kind="dex"))
        await svc.stop()
        warned = [m for level, _c, m in bridge.logs if level == "warn"]
        release.set()
        await finished(svc)
        return warned
    assert ["덤프 중단 응답 없음 (0.2초)" in m for m in asyncio.run(scenario())] == [True]


def test_failures_are_shown_with_their_reason(tmp_path):
    def broken(*_args, **_kwargs):
        raise ValueError("bad")
    svc, bridge = service(tmp_path, broken)

    async def scenario():
        await svc.start(DumpOptions(kind="dex"))
        return await finished(svc)
    run = asyncio.run(scenario())
    assert run["state"] == "failed" and "덤프 내부 오류: ValueError: bad" == run["error"] and bridge.logs[-1][0] == "error"


@pytest.mark.parametrize("options, target, status, fragment", [
    ({"kind": "memory"}, {}, 400, "검색어 또는 저장 지정 필요"),
    ({"kind": "keychain"}, {}, 400, "iOS 전용"),
    ({"kind": "nope"}, {}, 400, "알 수 없는 덤프 종류"),
    ({"kind": "dex", "process": "com.other.app"}, {}, 400, "대상 앱의 프로세스만"),
    ({"kind": "dex", "process": PKG + "2"}, {}, 400, "대상 앱의 프로세스만"),
    ({"kind": "module", "process": "SpringBoard"}, {"platform": "ios"}, 400, "대상 앱의 프로세스만"),
    ({"kind": "dex"}, {"device": "demo"}, 409, "시뮬레이션 프로젝트"),
])
def test_requests_are_refused_before_touching_the_device(tmp_path, options, target, status, fragment):
    called = []
    svc, _bridge = service(tmp_path, lambda *a, **k: called.append(a), **target)
    with pytest.raises(DumpCommandError, match=fragment) as refused:
        asyncio.run(svc.start(DumpOptions(**options)))
    assert refused.value.status_code == status and not called and not svc.running


def test_a_pid_of_another_app_is_refused_after_attach(tmp_path):
    """pid 의 주인은 부착한 뒤에야 알 수 있다: 다른 앱이면 메모리를 읽기 전에 끝낸다."""
    other = FakeApp(REGIONS, answers={"info": {**FakeApp()._info(), "name": "com.bank.app"}})
    svc, _bridge = service(tmp_path, real_runner(other))

    async def scenario():
        await svc.start(DumpOptions(kind="memory", process="222", save=True))
        return await finished(svc)
    run = asyncio.run(scenario())
    assert run["state"] == "failed" and "대상 앱의 프로세스가 아님" in run["error"] and svc.dumps() == [] and other.reads == 0


def test_full_disk_is_shown_as_a_failed_dump(tmp_path, monkeypatch):
    heaps = full_disk_case(tmp_path, "memory")["driver"]
    svc, bridge = service(tmp_path, real_runner(heaps))
    Disk(monkeypatch, tmp_path / "ev", BIG + BIG // 2)

    async def scenario():
        await svc.start(DumpOptions(kind="memory", save=True))
        return await finished(svc)
    run = asyncio.run(scenario())
    listed = svc.dumps()
    assert run["state"] == "failed" and run["error"].startswith("디스크 공간 부족 (") and [d["id"] for d in listed] == [run["dump"]]
    assert listed[0]["complete"] and listed[0]["error"] == run["error"] and svc.dump(run["dump"])["memory"]["sensitive_total"] == 1
    assert bridge.logs[-1][0] == "error" and "덤프 실패: 메모리: 디스크 공간 부족" in bridge.logs[-1][2] and "실패 전까지 저장: 파일 1개" in bridge.logs[-1][2]
    row = next(line for line in dump_lines(listed) if run["dump"] in line)
    assert "오류: 디스크 공간 부족" in row and "완료" not in row


def test_unfinished_dump_shows_what_it_saved_so_far(tmp_path):
    """강제로 종료된 덤프: manifest.json 이 없고 그때까지의 목록만 있다."""
    svc, _bridge = service(tmp_path)
    folder = tmp_path / "ev" / "dump" / "20261229-101010_memory"
    folder.mkdir(parents=True)
    assert "files_total" not in svc.dump(folder.name) and svc.dumps()[0]["complete"] is False
    partial = {"package": PKG, "started": "s", "finished": None, "error": None, "total_bytes": 3, "files": [{"source": "memory/a", "file": "memory/a", "size": 3}], "skipped": [],
               "memory": {"complete": False, "sensitive_total": 1, "sensitive": [{"text": SECRET, "count": 1, "files": ["memory/a"]}]}}
    (folder / PARTIAL).write_text(json.dumps(partial), encoding="utf-8")
    listed, detail = svc.dumps()[0], svc.dump(folder.name)
    assert (listed["complete"], listed["files_total"], listed["error"]) == (False, 1, None)
    assert detail["complete"] is False and detail["memory"]["sensitive"][0]["text"] == SECRET and detail["path"] == str(folder)
    assert "끝나지 않음" in "\n".join(dump_lines([listed]))
    (folder / "manifest.json").write_text(json.dumps({**partial, "finished": "f", "files": []}), encoding="utf-8")
    assert (svc.dumps()[0]["complete"], svc.dumps()[0]["files_total"]) == (True, 0)


@pytest.mark.parametrize("ask", ["dumps", "dump"])
def test_a_dump_that_ends_while_its_list_is_read_is_shown_as_finished(tmp_path, monkeypatch, ask):
    """manifest.json 이 없는 것을 본 직후에 덤프가 끝나 진행 중 목록이 사라지는 경우. 목록이 없는 덤프로 답하면 화면에서 파일이 없어진다."""
    svc, _bridge = service(tmp_path)
    folder = tmp_path / "ev" / "dump" / "20261229-101010_memory"
    folder.mkdir(parents=True)
    listed = {"files": [{"source": "memory/a", "file": "memory/a", "size": 3}], "skipped": [], "total_bytes": 3}
    (folder / PARTIAL).write_text(json.dumps(listed), encoding="utf-8")

    class Ends(tuple):
        def __iter__(self):
            for n, file in enumerate(super().__iter__()):
                if n == 1:
                    (folder / PARTIAL).rename(folder / "manifest.json")
                yield file
    monkeypatch.setattr(service_module, "LISTS", Ends(service_module.LISTS))
    found = svc.dumps()[0] if ask == "dumps" else svc.dump(folder.name)
    assert found["complete"] is True and found["files_total"] == 1 and (ask == "dumps" or len(found["files"]) == 1)


def test_several_screens_can_ask_for_the_dump_list_at_once(tmp_path):
    svc, _bridge = service(tmp_path)
    base, failed = tmp_path / "ev" / "dump", []

    def ask(who: int) -> None:
        for n in range(30):
            folder = base / f"20261229-{who:02d}10{n:02d}_memory"
            folder.mkdir(parents=True)
            (folder / "manifest.json").write_text('{"files": [], "skipped": [], "total_bytes": 0}', encoding="utf-8")
            try:
                svc.dumps()
            except Exception as e:  # noqa: BLE001
                failed.append(e)
    interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        threads = [threading.Thread(target=ask, args=(who,)) for who in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        sys.setswitchinterval(interval)
    assert failed == [] and len(svc.dumps()) == service_module.LIST_LIMIT


def test_dump_list_survives_broken_directories_and_rejects_other_names(tmp_path):
    svc, _bridge = service(tmp_path)
    assert svc.dumps() == []
    base = tmp_path / "ev" / "dump"
    good = {"files": [{"source": f"data/{n}", "size": 1} for n in range(300)], "skipped": [], "total_bytes": 300, "started": "s", "finished": "f", "error": None}
    for name, manifest in (("20261226-101010_files", good), ("20261226-101010_files-2", good), ("20261226-101010_files-10", good),
                           ("20261226-111111_dex", None), ("20261226-121212_memory", "[]"), ("notes", good)):
        (base / name).mkdir(parents=True)
        if manifest is not None:
            (base / name / "manifest.json").write_text(manifest if isinstance(manifest, str) else json.dumps(manifest), encoding="utf-8")
    listed = svc.dumps()
    assert [d["id"] for d in listed] == ["20261226-121212_memory", "20261226-111111_dex", "20261226-101010_files-10", "20261226-101010_files-2", "20261226-101010_files"]
    assert [d["complete"] for d in listed] == [False, False, True, True, True]
    detail = svc.dump("20261226-101010_files")
    assert len(detail["files"]) == 200 and detail["files_total"] == 300
    assert svc.dump("20261226-111111_dex")["complete"] is False
    for name in ("notes", "..", "../ev", "20261226-101010_files/..", "20270101-000000_files"):
        with pytest.raises(DumpCommandError) as missing:
            svc.dump(name)
        assert missing.value.status_code == 404


# ---------------------------------------------------------------------------- 엔진·API

class NoDevice:
    """기기 자리를 채우는 대역. Engine 은 adb, ios 를 넘기지 않으면 PC 에 꽂힌 실제 기기를 찾아 시작할 때 기기 정보를 읽는다."""

    description = "시험용 대역"

    def available(self) -> tuple[bool, str]:
        return False, "시험에서는 기기를 쓰지 않음"


def make_client(tmp_path: Path, runner=None, dumps: bool = True, **target) -> TestClient:
    cfg = project(tmp_path, **target)
    engine = Engine(load_checklist(str(FIXTURE)), cfg.target, run_on_start=False, device_poll=0, watch_inputs=False,
                    dumps=DumpService(cfg, runner=runner or real_runner()) if dumps else None, adb=NoDevice(), ios=NoDevice())
    client = TestClient(create_app(engine, allowed_hosts=("testserver",)), client=("127.0.0.1", 50000))
    client.engine = engine              # type: ignore[attr-defined]
    return client


def test_api_runs_a_dump_and_never_serves_its_files(tmp_path):
    with make_client(tmp_path) as api:
        first = api.get("/api/dumps").json()
        assert first["dumps"] == [] and first["available"] and first["run"] is None and api.get("/api/snapshot").json()["dumps"]["available"]
        assert [k["kind"] for k in first["kinds"]] == list(KINDS) and next(k for k in first["kinds"] if k["kind"] == "files")["method"] == "adb"
        started = api.post("/api/dumps", json={"kind": "memory", "search": [SECRET], "save": True})
        assert started.status_code == 200 and SECRET not in started.text
        deadline = time.monotonic() + 10
        while (body := api.get("/api/dumps").json())["running"]:
            assert time.monotonic() < deadline
            time.sleep(0.02)
        name = body["dumps"][0]["id"]
        detail = api.get(f"/api/dumps/{name}")
        assert detail.status_code == 200 and SECRET in detail.text and detail.json()["files_total"] == 1
        stored = detail.json()["files"][0]["file"]
        assert SECRET.encode() in (tmp_path / "ev" / "dump" / name / stored).read_bytes()
        assert api.get(f"/evidence/dump/{name}/{stored}").status_code in (403, 404) and api.get(f"/api/dumps/{name}/{stored}").status_code == 404
        assert api.get("/api/dumps/unknown").status_code == 404 and api.post("/api/dumps/cancel").status_code == 409


def test_api_refuses_other_origins_and_bad_requests(tmp_path):
    called = []
    with make_client(tmp_path, lambda *a, **k: called.append(a)) as api:
        for path in ("/api/dumps", "/api/dumps/cancel"):
            assert api.post(path, json={"kind": "dex"}, headers={"Origin": "http://evil.example"}).status_code == 403
        assert api.post("/api/dumps", json={"kind": "memory"}).status_code == 400
        bad = api.post("/api/dumps", json={"kind": "dex", "max_mb": "many"})
        assert bad.status_code == 422 and "max_mb" in bad.json()["detail"]
        assert not called


def test_api_without_the_service(tmp_path):
    with make_client(tmp_path, dumps=False) as api:
        assert api.get("/api/snapshot").json()["dumps"] is None
        for response in (api.get("/api/dumps"), api.post("/api/dumps", json={"kind": "dex"})):
            assert response.status_code == 404 and response.json()["detail"] == DUMPS_DISABLED_DETAIL


def test_shutdown_of_the_server_ends_a_running_dump(tmp_path):
    blocking = Blocking()
    began = time.monotonic()
    with make_client(tmp_path, blocking) as api:
        assert api.post("/api/dumps", json={"kind": "dex"}).status_code == 200 and blocking.started.wait(5)
        service_ = api.engine.dumps         # type: ignore[attr-defined]
    assert not service_.running and time.monotonic() - began < 15


def test_cli_engine_has_the_dump_service(tmp_path):
    path = tmp_path / "xraygun.yaml"
    path.write_text(f"name: t\ntarget:\n  platform: android\n  package: {PKG}\n", encoding="utf-8")
    cfg = cli._load_cfg(SimpleNamespace(project=str(path), demo=None))
    assert isinstance(cli._build_engine(cfg, run_on_start=False).dumps, DumpService)
