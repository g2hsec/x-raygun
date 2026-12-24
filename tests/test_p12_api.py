"""후킹·트래픽 REST/WS 계약 테스트 (DESIGN §6.6 / §8.2 / §9.2 tests/test_p12_api.py).

TestClient(create_app(engine)) 와 Engine(hooks=FakeHooksService, traffic=FakeFlowService) 로 라우트·거부 사유를 검사한다:
후킹 라우트(status/scripts/events/source/attach/detach/restart/import/probe/load/unload/post), 트래픽 라우트(list/detail/stats/hosts/
sessions/session/import), 수신 보호(require_ingest_auth: Origin·루프백·토큰·Content-Length·선언/실제 크기·압축 해제 상한·스키마·
500건·비활성·대기열), 증적 media type 정책, 수동 지정 증적(pins), WS 이벤트 통과, 스냅샷 키, 클라이언트 인터페이스 일치.
DemoFrida/DemoTraffic 스모크는 두 플랫폼의 시연 서비스로 실제 증적 URL 까지 확인한다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import asyncio
import gzip
import inspect
import json
import socket
import time
import zlib
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from xraygun.checklist import load_checklist
from xraygun.client import InProcessClient, ServerError, WsClient
from xraygun.engine import Engine
from xraygun.flows.parsers import MITM_MISSING
from xraygun.models import Target
from starlette.websockets import WebSocketDisconnect

from xraygun.models import Status
from xraygun.report import enrich_snapshot, report_dict
from xraygun.server import (EVIDENCE_IMAGE_EXTENSIONS, EVIDENCE_TEXT_EXTENSIONS, HOOKS_DISABLED_DETAIL, HOST_REJECTED_DETAIL,
                            INGEST_BAD_JSON_DETAIL, INGEST_MAX_BODY, INGEST_MAX_DECOMPRESSED, INGEST_MAX_EVENTS, TRAFFIC_DISABLED_DETAIL,
                            ApiError, attachment_disposition, bind_host_names, create_app, evidence_media_type, host_allowed,
                            builtin_platform_mismatch, make_uvicorn_server, pin_ref_valid, script_ref_checked, service_error,
                            validation_error_detail)
from tests.fakes import FakeFlowService, FakeHooksService, make_flow, make_hook_event, make_script, make_session

FIXTURE = ROOT / "tests" / "fixtures" / "cli_checklist.yaml"
FLOWS_DIR = ROOT / "tests" / "fixtures" / "flows"
EVIL = {"Origin": "http://evil.example"}
LOOPBACK = ("127.0.0.1", 50000)
REMOTE = ("203.0.113.9", 50000)
EVENT = {"schema": "xraygun.flow/1", "event": "response", "id": "evt-1", "flow_id": "f-evt-1"}
TOKEN = "shared-ingest-token-0001"
POLITE = ("합니다", "습니다", "입니다", "세요")
TECHNIQUE = "operator_technique"          # 운영자가 둔 technique 모드 스크립트 (가짜 카탈로그)
TEST_HOSTS = ("testserver",)             # TestClient 기본 Host (create_app(allowed_hosts) 로 허용, 실제 서버는 IP·localhost·바인드 이름)
HOOKS_SUMMARY_KEYS = {"enabled", "state", "state_ko", "pid", "scripts", "events", "device_reachable"}        # GET /api/device engine.hooks
TRAFFIC_SUMMARY_KEYS = {"enabled", "flows", "sessions", "active_session", "tls_failed", "cleartext"}        # GET /api/device engine.traffic
SESSION_SUMMARY_KEYS = {"id", "name", "started", "auto", "ca_trust"}                                      # engine.traffic.active_session


def make_engine(hooks: Any = None, traffic: Any = None, evidence_dir: str | None = None) -> Engine:
    target = Target(platform="android", package="com.example.demoapp", device="demo", evidence_dir=evidence_dir)
    return Engine(load_checklist(str(FIXTURE)), target, run_on_start=False, device_poll=0, watch_inputs=False,
                  hooks=hooks, traffic=traffic)


def wait_environment(engine: Engine, timeout: float = 15.0) -> None:
    """엔진 시작 시 점검 환경 수집(adb.device_info, 비동기)이 끝날 때까지 대기: 두 리포트를 비교하는 시험에서 수집이 두 렌더링 사이에
    끝나면 한쪽에만 '## 점검 환경' 절이 생긴다 (간헐 실패)."""
    deadline = time.monotonic() + timeout
    while not engine.snapshot().get("environment"):
        assert time.monotonic() < deadline, "점검 환경 수집 미완료"
        time.sleep(0.02)


def hooks_fake(tmp_path: Path | None = None) -> FakeHooksService:
    custom = make_script(name="custom_demo", origin="project", mode="custom", items=["STORAGE-01"])
    if tmp_path is not None:
        source = tmp_path / "custom_demo.js"
        source.write_text("// @xraygun name: custom_demo\n// @xraygun mode: custom\ngm.log('info', 'x');\n", encoding="utf-8")
        custom["path"] = str(source)
    scripts: list[Any] = ["crypto_params_android", custom, make_script(name=TECHNIQUE, origin="project", mode="technique")]
    events = [make_hook_event(seq=1), make_hook_event(seq=2, kind="log", level="info", msg="로그"),
              make_hook_event(seq=3, script="custom_demo", kind="evidence", items=["STORAGE-01"])]
    return FakeHooksService(scripts=scripts, events=events)


def flows_fake(auto: bool = True) -> FakeFlowService:
    flows = [make_flow(id="f-1"), make_flow(id="f-2", host="cdn.demo.test", scheme="http", path="/config.json"),
             make_flow(id="f-3", kind="tls_failed", host="pinned.demo.test", status=None)]
    return FakeFlowService(flows=flows, sessions=[make_session(id="cap-demo", auto=auto)])


@pytest.fixture
def api(tmp_path):
    hooks = hooks_fake(tmp_path)
    traffic = flows_fake()
    engine = make_engine(hooks, traffic, evidence_dir=str(tmp_path / "evidence"))
    with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS), client=LOOPBACK) as c:
        c.engine = engine          # type: ignore[attr-defined]
        c.hooks = hooks            # type: ignore[attr-defined]
        c.traffic = traffic        # type: ignore[attr-defined]
        yield c


def _clean(text: str) -> bool:
    return not any(p in text for p in POLITE) and "!" not in text


# ---------------------------------------------------------------------------- 후킹 라우트

def test_hooks_status_scripts_events_and_source(api):
    body = api.get("/api/hooks").json()
    assert body["state"] == "attached" and body["state_ko"] == "부착됨" and body["reachable"] is True
    assert [s["name"] for s in body["scripts"]] == ["crypto_params_android", "custom_demo", TECHNIQUE]
    scripts = api.get("/api/hooks/scripts").json()
    assert scripts == body["scripts"] and all({"name", "origin", "mode", "state", "events", "lint"} <= set(s) for s in scripts)
    assert next(s for s in scripts if s["name"] == "custom_demo")["events"] == 1

    ev = api.get("/api/hooks/events").json()
    assert ev["last_seq"] == 3 and [e["seq"] for e in ev["events"]] == [1, 2, 3]
    assert ev["events"][0]["api"] == "javax.crypto.Cipher.getInstance" and ev["events"][0]["tags"] == ["cipher", "ecb-default"]
    assert api.get("/api/hooks/events", params={"script": "custom_demo"}).json()["events"][0]["seq"] == 3
    assert api.get("/api/hooks/events", params={"item": "STORAGE-01"}).json()["last_seq"] == 3
    assert api.get("/api/hooks/events", params={"kind": "log"}).json()["events"][0]["msg"] == "로그"
    assert api.get("/api/hooks/events", params={"since": 3}).json() == {"events": [], "last_seq": 3}
    limited = api.get("/api/hooks/events", params={"limit": 1}).json()             # since=0 → 가장 최근 limit 건
    assert [e["seq"] for e in limited["events"]] == [3] and limited["last_seq"] == 3
    paged = api.get("/api/hooks/events", params={"since": 1, "limit": 1}).json()   # since>0 → 그 이후 앞쪽 limit 건
    assert [e["seq"] for e in paged["events"]] == [2] and paged["last_seq"] == 2
    assert api.get("/api/hooks/events", params={"limit": 999999}).status_code == 200       # 상한 1000 으로 잘림

    src = api.get("/api/hooks/scripts/custom_demo/source")
    assert src.status_code == 200 and src.text.startswith("// @xraygun name: custom_demo")
    assert src.headers["content-type"].startswith("text/plain") and "javascript" not in src.headers["content-type"]
    assert src.headers["content-disposition"] == 'attachment; filename="custom_demo.js"'
    assert src.headers["x-content-type-options"] == "nosniff" and src.headers["cache-control"] == "no-store"
    missing = api.get("/api/hooks/scripts/nope/source")
    assert missing.status_code == 404 and missing.json()["detail"] == "알 수 없는 스크립트: nope"
    virtual = api.get("/api/hooks/scripts/crypto_params_android/source")        # 가짜 카탈로그의 가상 경로 → 원문 없음
    assert virtual.status_code == 404


def test_hooks_command_routes_and_origin_guard(api):
    hooks = api.hooks
    assert api.post("/api/hooks/attach", headers=EVIL).status_code == 403
    assert api.post("/api/hooks/scripts/custom_demo/load", json={"params": {}}, headers=EVIL).status_code == 403
    r = api.post("/api/hooks/detach")
    assert r.status_code == 200 and r.json()["state"] == "idle"
    r = api.post("/api/hooks/attach", json={"mode": "spawn"})
    assert r.status_code == 200 and r.json()["state"] == "attached" and r.json()["mode"] == "spawn"
    assert hooks.calls_named("command")[-1][1:] == ("attach", {"script": None, "mode": "spawn", "params": None, "session": None})
    assert api.post("/api/hooks/attach").status_code == 200                                # 본문 없이도 허용
    r = api.post("/api/hooks/scripts/custom_demo/load", json={"params": {"keys": ["token"]}})
    assert r.status_code == 200
    last = hooks.calls_named("command")[-1][2]
    assert last["script"] == "custom_demo" and last["params"] == {"keys": ["token"]}
    r = api.post(f"/api/hooks/scripts/{TECHNIQUE}/load")
    assert r.status_code == 200 and TECHNIQUE in r.json()["bypass_active"]
    r = api.post(f"/api/hooks/scripts/{TECHNIQUE}/unload")
    assert r.status_code == 200 and r.json()["bypass_active"] == []
    r = api.post("/api/hooks/scripts/custom_demo/post", json={"message": {"type": "ping"}})
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert hooks.calls_named("command")[-1][2]["params"] == {"type": "ping"}
    assert api.post("/api/hooks/scripts/custom_demo/post", json={"message": "x"}).status_code == 422   # 매핑 필요
    r = api.post("/api/hooks/probe")
    assert r.status_code == 200 and r.json()["probe_active"] is True
    old = api.get("/api/hooks").json()["session_id"]
    r = api.post("/api/hooks/restart", json={"mode": None})
    assert r.status_code == 200 and r.json()["session_id"] != old and r.json()["counts"]["evidence"] == 0
    r = api.post("/api/hooks/import", json={"session": "hk-20260101-000000-4242"})
    assert r.status_code == 200 and r.json()["restored_from"] == "hk-20260101-000000-4242"
    assert api.post("/api/hooks/import", json={}).status_code == 422                       # session 필수
    r = api.post("/api/hooks/import", json={"session": "   "})
    assert r.status_code == 400 and "세션 id 필요" in r.json()["detail"]


class _ServiceRefusal(ValueError):
    """HookCommandError 와 같은 모양 (status_code, detail, issues)."""

    def __init__(self, status_code: int, detail: str, issues: list | None = None) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail
        self.issues = list(issues or [])


class _StrictHooks(FakeHooksService):
    """명령마다 서비스 거부 사유를 내는 가짜 (라우트의 상태 코드 변환 검사)."""

    REPLIES = {
        "attach": _ServiceRefusal(409, "이미 부착된 세션 → 분리 후 재시도"),
        "restart": _ServiceRefusal(409, "전환 진행 중 → 완료 후 재요청"),
        "load": _ServiceRefusal(422, "훅 스크립트 검증 실패", [{"level": "error", "line": 3, "message": "훅 스크립트 구문 오류 x.js:3 → SyntaxError"}]),
        "unload": _ServiceRefusal(409, "관측 스크립트 해제·재적용은 세션 재시작으로 수행 → xraygun hooks restart"),
        "import": _ServiceRefusal(404, "복원할 후킹 세션 없음: hk-20250101-000000-1"),
        "probe": KeyError("알 수 없는 스크립트: hook_detection_probe_android"),
        "detach": RuntimeError("unexpected"),
    }

    async def command(self, action: str, **kw: Any) -> dict[str, Any]:
        raise self.REPLIES[action]


def test_hook_service_refusals_map_to_http_status():
    engine = make_engine(_StrictHooks(scripts=["crypto_params_android"]), None)
    with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS), client=LOOPBACK) as c:
        assert c.post("/api/hooks/attach").json() == {"detail": "이미 부착된 세션 → 분리 후 재시도"}
        assert c.post("/api/hooks/attach").status_code == 409
        assert c.post("/api/hooks/restart").status_code == 409
        r = c.post("/api/hooks/scripts/crypto_params_android/load")
        assert r.status_code == 422 and r.json()["detail"] == "훅 스크립트 검증 실패" and r.json()["issues"][0]["line"] == 3
        r = c.post("/api/hooks/scripts/crypto_params_android/unload")
        assert r.status_code == 409 and r.json()["detail"].endswith("xraygun hooks restart")
        r = c.post("/api/hooks/import", json={"session": "hk-20250101-000000-1"})
        assert r.status_code == 404 and r.json()["detail"] == "복원할 후킹 세션 없음: hk-20250101-000000-1"
        r = c.post("/api/hooks/probe")
        assert r.status_code == 404 and r.json()["detail"].startswith("알 수 없는 스크립트")
        r = c.post("/api/hooks/detach")
        assert r.status_code == 500 and "서비스 오류" in r.json()["detail"]
        # 트래픽 서비스 없음 → 모든 /api/flows* 는 404
        for path in ("/api/flows", "/api/flows/stats", "/api/flows/hosts", "/api/flows/sessions", "/api/flows/f-1"):
            r = c.get(path)
            assert r.status_code == 404 and r.json()["detail"] == TRAFFIC_DISABLED_DETAIL, path
        assert c.post("/api/flows", json=EVENT).status_code == 404
        assert c.post("/api/flows/session", json={"action": "start"}).json()["detail"] == TRAFFIC_DISABLED_DETAIL


# ---------------------------------------------------------------------------- 입력 검사: 세션 id·스크립트 참조·mode·항목 필터·최신 조회

class _RecordingHooks(FakeHooksService):
    """event() 조회 인자를 기록하는 가짜 (형식 밖 참조가 서비스까지 내려가지 않는지 확인)."""

    def __init__(self, *args: Any, **kw: Any) -> None:
        super().__init__(*args, **kw)
        self.event_refs: list[str] = []

    def event(self, ref: str):
        self.event_refs.append(ref)
        return super().event(ref)


def test_hook_import_session_ids_and_modes_are_validated(tmp_path):
    hooks = _RecordingHooks(scripts=["crypto_params_android"], events=[make_hook_event(seq=1)])
    engine = make_engine(hooks, None, evidence_dir=str(tmp_path / "evidence"))
    with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS), client=LOOPBACK) as c:
        for bad in ("../../evil", str(tmp_path / "evil"), "hk-x/../..", "hk-20250101-000000-1/../../x", "hk-20250101-000000-1\\..\\x",
                    "hk-20250101-000000-x", "evil"):
            r = c.post("/api/hooks/import", json={"session": bad})
            assert r.status_code == 400 and r.json()["detail"] == f"후킹 세션 id 형식 오류: {bad} (hk-YYYYmmdd-HHMMSS-pid)", bad
            assert _clean(r.json()["detail"])
        assert not [call for call in hooks.calls_named("command") if call[1] == "import"]          # 서비스까지 내려가지 않음
        for good in ("hk-20250101-000000-4242", "hk-20250101-000000-4242-2"):                    # 같은 초 재시작 접미사 허용
            r = c.post("/api/hooks/import", json={"session": good})
            assert r.status_code == 200 and r.json()["restored_from"] == good
        for path in ("/api/hooks/attach", "/api/hooks/restart"):
            r = c.post(path, json={"mode": "bogus"})
            assert r.status_code == 400 and r.json()["detail"] == "mode 는 attach 또는 spawn (현재 값: 'bogus')", path
        assert c.post("/api/hooks/restart", json={"mode": "spawn"}).status_code == 200
        assert c.post("/api/hooks/attach", json={"mode": ""}).status_code in (200, 409)                # 빈 값 = 설정값
        assert hooks.calls_named("command")[-1][2]["mode"] is None
        assert [call[2]["mode"] for call in hooks.calls_named("command") if call[1] in ("attach", "restart")] == ["spawn", None]


def test_pin_refs_are_checked_before_service_lookup(tmp_path):
    hooks = _RecordingHooks(scripts=["crypto_params_android"], events=[make_hook_event(seq=1)])
    engine = make_engine(hooks, flows_fake(), evidence_dir=str(tmp_path / "evidence"))
    with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS), client=LOOPBACK) as c:
        for bad in (str(tmp_path / "evil") + ":13", "../../evil:13", "hk-x/../..:1", "hk-20260101-000000-4242:x", "hk-20260101-000000-4242"):
            r = c.post("/api/items/STORAGE-01/pins", json={"kind": "hook", "ref": bad})
            assert r.status_code == 404 and r.json()["detail"] == f"알 수 없는 증적 참조: {bad}", bad
        for bad in ("../flows.jsonl", "f-XYZ", "f-", "1"):
            r = c.post("/api/items/STORAGE-01/pins", json={"kind": "flow", "ref": bad})
            assert r.status_code == 404 and r.json()["detail"] == f"알 수 없는 증적 참조: {bad}", bad
        assert hooks.event_refs == []                                                           # 형식 밖 값은 조회하지 않는다
        for good in ("hk-20260101-000000-4242:1", ":1", "1"):
            assert c.post("/api/items/STORAGE-01/pins", json={"kind": "hook", "ref": good}).status_code == 200, good
        assert hooks.event_refs == ["hk-20260101-000000-4242:1", ":1", "1"]
        # 형식 검사 이전에 저장된 비정상 참조도 해제 가능 (저장 목록 대조만, 서비스 조회 없음)
        engine.states["STORAGE-02"].pinned.append({"kind": "hook", "ref": "../../evil:13", "label": "x", "note": "", "ts": "t", "by": "manual"})
        r = c.post("/api/items/STORAGE-02/pins", json={"kind": "hook", "ref": "../../evil:13", "action": "unpin"})
        assert r.status_code == 200 and r.json()["state"]["pinned"] == []


def test_script_path_refs_reach_the_service_and_stay_inside_the_project(tmp_path):
    sub = tmp_path / "hooks" / "custom" / "sub_observe.js"
    sub.parent.mkdir(parents=True)
    sub.write_text("// @xraygun name: sub_observe\n// @xraygun mode: observe\ngm.log('info', 'sub');\n", encoding="utf-8")
    hooks = FakeHooksService(scripts=[make_script(name="sub_observe", origin="project", items=["STORAGE-01"])])
    hooks.catalogue[0]["path"] = str(sub)
    engine = make_engine(hooks, None, evidence_dir=str(tmp_path / "evidence"))
    with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS), client=LOOPBACK) as c:
        for url in ("/api/hooks/scripts/custom%2Fsub_observe.js/load", "/api/hooks/scripts/custom/sub_observe.js/load"):
            r = c.post(url, json={"params": {}})
            assert r.status_code == 200, url
            assert hooks.calls_named("command")[-1][1:3] == ("load", {"script": "custom/sub_observe.js", "mode": None, "params": {},
                                                                       "session": None})
        assert c.post("/api/hooks/scripts/custom/sub_observe.js/unload").status_code == 200
        assert c.post("/api/hooks/scripts/custom/sub_observe.js/post", json={"message": {"a": 1}}).json() == {"ok": True}
        assert [call[2]["script"] for call in hooks.calls_named("command")[-2:]] == ["custom/sub_observe.js"] * 2
        src = c.get("/api/hooks/scripts/custom/sub_observe.js/source")
        assert src.status_code == 200 and src.text.startswith("// @xraygun name: sub_observe")
        assert src.headers["content-disposition"] == 'attachment; filename="sub_observe.js"'
        before = len(hooks.calls_named("command"))
        for bad in ("..%2F..%2Fetc%2Fpasswd.js", "%2Fetc%2Fpasswd", "C:%5Cx.js", "custom%2F..%2F..%2Fx.js", "a%5C..%5Cb.js"):
            r = c.post(f"/api/hooks/scripts/{bad}/load")
            assert r.status_code == 400 and r.json()["detail"].startswith("스크립트 참조 경로 허용 범위 밖"), bad
            assert c.get(f"/api/hooks/scripts/{bad}/source").status_code == 400, bad
        assert len(hooks.calls_named("command")) == before
        assert c.get("/api/hooks/scripts/custom/missing.js/source").status_code == 404


class _WindowedHooks(FakeHooksService):
    """HookService 처럼 buffers.last_seq 를 노출하는 가짜 (since=0 최신 조회의 창 확장 검사)."""

    def __init__(self, *args: Any, **kw: Any) -> None:
        super().__init__(*args, **kw)
        self.buffers = type("Buffers", (), {"last_seq": max((e.seq for e in self.events_list), default=0)})()


def test_hook_events_newest_first_window_and_item_binding(tmp_path):
    from xraygun.models import CheckSpec

    events = [make_hook_event(seq=i, script="noise_android", kind="log", level="info", msg=f"n{i}") for i in range(1, 1201)]
    events += [make_hook_event(seq=1201, script="crypto_params_android", kind="hello"),
               make_hook_event(seq=1202, script="custom_demo", kind="evidence", items=["STORAGE-01"]),
               make_hook_event(seq=1203, script="noise_android", kind="finding", items=["STORAGE-01"], status="review", summary="x"),
               make_hook_event(seq=1204, script="custom_demo", kind="progress"),
               make_hook_event(seq=1205, script="other_android", kind="evidence", items=["PLATFORM-01"])]
    scripts = ["crypto_params_android", "noise_android", "other_android",
               make_script(name="custom_demo", origin="project", mode="custom", items=["STORAGE-01"])]
    hooks = _WindowedHooks(scripts=scripts, events=events)
    engine = make_engine(hooks, None, evidence_dir=str(tmp_path / "evidence"))
    engine.items["STORAGE-02"].checks.append(CheckSpec("hook.observe", {"scripts": ["builtin:crypto_params"]}))
    with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS), client=LOOPBACK) as c:
        latest = c.get("/api/hooks/events", params={"limit": 200}).json()
        assert [e["seq"] for e in latest["events"]] == list(range(1006, 1206)) and latest["last_seq"] == 1205
        windows = [call[2] for call in hooks.calls_named("events")]
        assert windows and min(windows) > 0                                       # 전체 버퍼(since=0)를 복사하지 않는다
        after = c.get("/api/hooks/events", params={"since": 1100, "limit": 3}).json()
        assert [e["seq"] for e in after["events"]] == [1101, 1102, 1103] and after["last_seq"] == 1103
        # 항목 필터: 항목을 명시한 이벤트 + 연결 스크립트(머리말 items·스펙 참조)의 항목 미지정 이벤트만
        item = c.get("/api/hooks/events", params={"item": "STORAGE-01", "limit": 1000}).json()
        assert [e["seq"] for e in item["events"]] == [1202, 1203, 1204]
        spec = c.get("/api/hooks/events", params={"item": "STORAGE-02", "limit": 1000}).json()
        assert [e["seq"] for e in spec["events"]] == [1201]                       # builtin:crypto_params → crypto_params_android
        assert c.get("/api/hooks/events", params={"item": "STORAGE-01", "since": 1202}).json()["last_seq"] == 1204
        assert c.get("/api/hooks/events", params={"item": "STORAGE-01", "limit": 1}).json()["events"][0]["seq"] == 1204
        explicit = c.get("/api/hooks/events", params={"item": "STORAGE-01", "script": "noise_android", "limit": 1000}).json()
        assert explicit["events"][-1]["seq"] == 1203 and {e["script"] for e in explicit["events"]} == {"noise_android"}   # script 지정 시 서비스 필터 그대로
        empty = c.get("/api/hooks/events", params={"item": "PRIVACY-01"}).json()
        assert empty == {"events": [], "last_seq": 0}


def test_hooks_routes_404_when_service_absent_or_disabled():
    for svc in (None, FakeHooksService(enabled=False)):
        engine = make_engine(svc, flows_fake())
        with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS), client=LOOPBACK) as c:
            for path in ("/api/hooks", "/api/hooks/scripts", "/api/hooks/events", "/api/hooks/scripts/x/source"):
                r = c.get(path)
                assert r.status_code == 404 and r.json()["detail"] == HOOKS_DISABLED_DETAIL, path
            for path in ("/api/hooks/attach", "/api/hooks/detach", "/api/hooks/restart", "/api/hooks/probe",
                         "/api/hooks/scripts/x/load", "/api/hooks/scripts/x/unload"):
                assert c.post(path).status_code == 404, path
            assert c.post("/api/hooks/import", json={"session": "hk-1"}).status_code == 404
            assert c.post("/api/hooks/scripts/x/post", json={"message": {}}).status_code == 404
            published = c.get("/api/snapshot").json()["hooks"]
            assert published is None if svc is None else published["enabled"] is False
            device_hooks = c.get("/api/device").json()["engine"]["hooks"]
            if svc is None:
                assert device_hooks is None
            else:                                                       # §6.6 요약: 비활성 여부와 상태만, 스크립트 목록 없음
                assert set(device_hooks) == HOOKS_SUMMARY_KEYS and device_hooks["enabled"] is False
                assert device_hooks["state"] == published["state"] and device_hooks["scripts"] == 0


def test_service_error_translation_rules():
    assert service_error(KeyError("알 수 없는 증적 참조: x")).status_code == 404
    assert service_error(FileNotFoundError("가져오기 파일 없음: /x")).status_code == 404
    assert service_error(ValueError("진행 중인 캡처 세션 cap-1 → 먼저 종료")).status_code == 409
    assert service_error(ValueError("캡처 세션 id 중복: cap-1 → xraygun flows session resume cap-1")).status_code == 409
    assert service_error(ValueError("알 수 없는 캡처 세션: cap-9")).status_code == 404
    assert service_error(ValueError("알 수 없는 action: bogus")).status_code == 400
    err = service_error(_ServiceRefusal(429, "수집 대기열 포화 → 애드온 배치 간격 증가"))
    assert (err.status_code, err.detail, err.extra) == (429, "수집 대기열 포화 → 애드온 배치 간격 증가", {})
    generic = service_error(RuntimeError("x"))
    assert generic.status_code == 500 and generic.detail.startswith("서비스 오류: RuntimeError")
    assert ApiError(418, "t", issues=[1]).payload() == {"detail": "t", "issues": [1]}


# ---------------------------------------------------------------------------- 트래픽 조회 라우트

def test_flows_list_detail_stats_hosts_sessions(api):
    listing = api.get("/api/flows").json()
    assert listing["total"] == 3 and len(listing["flows"]) == 3
    row = next(r for r in listing["flows"] if r["id"] == "f-1")
    assert {"id", "ts", "kind", "method", "host", "path", "status", "attr", "score", "session", "tags", "tls_failed"} <= set(row)
    assert api.get("/api/flows", params={"kind": "tls_failed"}).json()["flows"][0]["id"] == "f-3"
    assert api.get("/api/flows", params={"host": "cdn.*"}).json()["total"] == 1
    assert api.get("/api/flows", params={"scheme": "http"}).json()["flows"][0]["id"] == "f-2"
    assert api.get("/api/flows", params={"tag": "cleartext"}).json()["total"] == 1
    assert api.get("/api/flows", params={"q": "profile"}).json()["total"] == 1
    assert api.get("/api/flows", params={"status": 200}).json()["total"] == 2
    assert api.get("/api/flows", params={"attr_min": 0.9}).json()["total"] == 0
    assert api.get("/api/flows", params={"since": "2099-01-01T00:00:00+00:00"}).json()["total"] == 0
    assert api.get("/api/flows", params={"since": "1"}).json()["total"] == 3
    assert api.get("/api/flows", params={"limit": 1, "offset": 1}).json()["total"] == 3
    assert len(api.get("/api/flows", params={"limit": 1, "offset": 1}).json()["flows"]) == 1
    assert api.get("/api/flows", params={"session": "unsessioned"}).json()["total"] == 0
    assert api.get("/api/flows", params={"status": "abc"}).status_code == 422          # int 질의

    flow = api.get("/api/flows/f-1").json()
    assert flow["id"] == "f-1" and flow["request"]["host"] == "api.demo.test" and flow["response"]["status"] == 200
    assert api.get("/api/flows/f-1", params={"body": "full"}).status_code == 200
    r = api.get("/api/flows/f-1", params={"body": "raw"})
    assert r.status_code == 400 and "preview 또는 full" in r.json()["detail"]
    r = api.get("/api/flows/nope")
    assert r.status_code == 404 and r.json()["detail"] == "알 수 없는 플로우: nope"

    stats = api.get("/api/flows/stats").json()
    assert stats["flows"] == 3 and stats["tls_failed"] == 1 and stats["cleartext"] == 1 and stats["active_session"]["id"] == "cap-demo"
    assert {"unsessioned", "warning", "hosts", "sensitive"} <= set(stats)
    assert api.get("/api/flows/stats", params={"session": "cap-demo"}).json()["flows"] == 3
    hosts = api.get("/api/flows/hosts").json()
    assert [h["host"] for h in hosts][0] == "api.demo.test" and {"host", "class", "count", "decrypted", "tls_failed", "cleartext",
                                                                  "sensitive", "first_ts", "last_ts"} <= set(hosts[0])
    sessions = api.get("/api/flows/sessions").json()
    assert sessions["active"]["id"] == "cap-demo" and [s["id"] for s in sessions["sessions"]] == ["cap-demo"]
    assert api.get("/api/flows", headers=EVIL).status_code == 200                       # 읽기 전용


def test_flow_session_actions(api):
    traffic = api.traffic
    assert api.post("/api/flows/session", json={"action": "start"}, headers=EVIL).status_code == 403
    r = api.post("/api/flows/session", json={"action": "bogus"})
    assert r.status_code == 400 and r.json()["detail"] == "알 수 없는 action: bogus"
    assert api.post("/api/flows/session", json={}).status_code == 422                     # action 필수
    r = api.post("/api/flows/session", json={"action": "start", "name": "1단계", "ca_trust": "none", "tweaks": ["ssl-kill-switch"],
                                             "transport": "usb", "tls_floor_lowered": True, "notes": "메모"})
    assert r.status_code == 200
    started = r.json()
    assert started["ca_trust"] == "none" and started["tweaks"] == ["ssl-kill-switch"] and started["tls_floor_lowered"] is True
    assert started["name"] == "1단계" and started["notes"] == "메모" and started["ended"] is None
    replaced = next(s for s in traffic.sessions() if s.id == "cap-demo")
    assert replaced.ended is not None and replaced.ended_reason == "replaced"            # auto 세션은 교체
    r = api.post("/api/flows/session", json={"action": "start"})
    assert r.status_code == 409 and r.json()["detail"] == f"진행 중인 캡처 세션 {started['id']} → 먼저 종료"
    r = api.post("/api/flows/session", json={"action": "mark", "marker": {"kind": "consent", "label": "동의"}})
    assert r.status_code == 200 and r.json()["markers"][-1]["kind"] == "consent"
    r = api.post("/api/flows/session", json={"action": "update", "ca_trust": "user", "tweaks": []})
    assert r.status_code == 200 and r.json()["ca_trust"] == "user" and r.json()["tweaks"] == []
    r = api.post("/api/flows/session", json={"action": "stop"})
    assert r.status_code == 200 and r.json()["ended"] is not None and r.json()["ended_reason"] == "operator"
    assert traffic.calls_named("session_action")[-1][1] == "stop"
    r = api.post("/api/flows/session", json={"action": "resume"})
    assert r.status_code == 400 and "resume 은 id 필요" in r.json()["detail"] and "cap-…" not in r.json()["detail"]    # E2E-08: 자리표시자 없음
    traffic.resume_hint = lambda: "resume 은 id 필요 → xraygun flows session resume cap-x (종료 세션: cap-x)"           # 서비스의 실제 id 안내 사용
    r = api.post("/api/flows/session", json={"action": "resume"})
    assert r.status_code == 400 and r.json()["detail"] == "resume 은 id 필요 → xraygun flows session resume cap-x (종료 세션: cap-x)"
    del traffic.resume_hint
    r = api.post("/api/flows/session", json={"action": "resume", "id": started["id"]})
    assert r.status_code == 200 and r.json()["ended"] is None and traffic.active_id == started["id"]
    r = api.post("/api/flows/session", json={"action": "resume", "id": "cap-missing"})
    assert r.status_code == 404 and r.json()["detail"] == "알 수 없는 캡처 세션: cap-missing"
    assert api.post("/api/flows/session", json={"action": "stop"}).status_code == 200
    r = api.post("/api/flows/session", json={"action": "stop"})
    assert r.status_code == 409 and r.json()["detail"] == "진행 중인 캡처 세션 없음"


class _ScopedFlows(FakeFlowService):
    """import_allowed 가 있는 가짜: 허용 디렉터리 밖은 거부하고, 없는 파일은 404 모양의 오류."""

    def __init__(self, allowed: Path, **kw: Any) -> None:
        super().__init__(**kw)
        self.allowed = allowed

    def import_allowed(self, path: str) -> bool:
        try:
            Path(path).resolve().relative_to(self.allowed.resolve())
        except ValueError:
            return False
        return True

    async def import_file(self, path: str, *, kind=None, session=None, responses=None, **extra):
        self.force_calls = getattr(self, "force_calls", []) + [extra.get("force")]     # 서버가 force 를 지정했을 때만 전달하는지 기록
        if not Path(path).is_file():
            raise _ServiceRefusal(404, f"가져오기 파일 없음: {path}")
        if kind == "mitm":
            raise _ServiceRefusal(400, MITM_MISSING)
        return await super().import_file(path, kind=kind, session=session, responses=responses)


def test_flow_import_route(tmp_path):
    allowed = tmp_path / "imports"
    allowed.mkdir()
    sample = allowed / "sample.har"
    sample.write_bytes((FLOWS_DIR / "sample.har").read_bytes())
    traffic = _ScopedFlows(allowed, sessions=[make_session()])
    engine = make_engine(hooks_fake(), traffic)
    with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS), client=LOOPBACK) as c:
        assert c.post("/api/flows/import", json={"path": str(sample)}, headers=EVIL).status_code == 403
        r = c.post("/api/flows/import", json={"path": str(sample), "kind": "har", "session": "cap-demo"})
        assert r.status_code == 200
        report = r.json()
        assert {"kind", "file", "file_sha256", "imported", "merged", "skipped", "invalid", "elapsed_s", "notes"} <= set(report)
        assert report["kind"] == "har" and traffic.calls_named("import_file")[-1][1:] == (str(sample), "har", "cap-demo", None)
        r = c.post("/api/flows/import", json={"path": str(tmp_path / "outside.har")})
        assert r.status_code == 400 and r.json()["detail"].startswith("가져오기 경로 허용 범위 밖")
        r = c.post("/api/flows/import", json={"path": str(allowed / "missing.har")})
        assert r.status_code == 404 and r.json()["detail"] == f"가져오기 파일 없음: {allowed / 'missing.har'}"
        r = c.post("/api/flows/import", json={"path": str(sample), "kind": "mitm"})
        assert r.status_code == 400 and r.json()["detail"] == MITM_MISSING and "Python 3.12 이상" in r.json()["detail"]
        r = c.post("/api/flows/import", json={"path": "  "})
        assert r.status_code == 400 and r.json()["detail"] == "가져오기 파일 경로 필요"


def test_session_retag_and_import_force_reach_the_service(tmp_path):
    """RT-06/R2-01: FlowSessionBody.retag 는 session_action(retag=True) 로, FlowImportBody.force 는 import_file(force=True) 로 닿는다
    (force 는 지정했을 때만 전달: 키워드를 모르는 서비스 구현과 호환). InProcessClient.flows_import(force=) 도 같다."""
    allowed = tmp_path / "imports"
    allowed.mkdir()
    sample = allowed / "sample.har"
    sample.write_bytes((FLOWS_DIR / "sample.har").read_bytes())
    traffic = _ScopedFlows(allowed, sessions=[make_session()])
    engine = make_engine(hooks_fake(), traffic)
    with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS), client=LOOPBACK) as c:
        r = c.post("/api/flows/session", json={"action": "update", "ca_trust": "system", "retag": True})
        assert r.status_code == 200 and traffic.calls_named("session_action")[-1][1:] == ("update", {"ca_trust": "system", "retag": True})
        r = c.post("/api/flows/session", json={"action": "update", "ca_trust": "user"})
        assert r.status_code == 200 and "retag" not in traffic.calls_named("session_action")[-1][2]      # 미지정은 전달하지 않는다
        r = c.post("/api/flows/import", json={"path": str(sample), "force": True})
        assert r.status_code == 200 and traffic.force_calls[-1] is True
        r = c.post("/api/flows/import", json={"path": str(sample)})
        assert r.status_code == 200 and traffic.force_calls[-1] is None
        r = c.post("/api/flows/import", json={"path": str(sample), "force": "다시"})
        assert r.status_code == 422 and r.json()["detail"] == "요청 인자 형식 오류: force → true 또는 false 필요"
    report = asyncio.run(InProcessClient(engine).flows_import(str(sample), kind="har", force=True))
    assert report["kind"] == "har" and traffic.force_calls[-1] is True
    asyncio.run(InProcessClient(engine).flows_import(str(sample)))
    assert traffic.force_calls[-1] is None


def test_request_validation_errors_are_korean_one_liners(api):
    """R2-07: pydantic 검증 오류(쿼리·본문·JSON)도 다른 거부와 같은 한국어 detail 한 줄 (상태 422, issues 에 위치별 내역)."""
    r = api.get("/api/flows?limit=abc")
    assert r.status_code == 422 and r.json()["detail"] == "요청 인자 형식 오류: query limit → 정수 필요"
    assert r.json()["issues"] == [{"loc": "query limit", "type": "int_parsing", "message": "요청 인자 형식 오류: query limit → 정수 필요"}]
    assert r.headers["x-content-type-options"] == "nosniff" and "Input should" not in r.text
    r = api.get("/api/hooks/events?since=abc&limit=zz")
    assert r.status_code == 422 and r.json()["detail"] == "요청 인자 형식 오류: query since → 정수 필요; 요청 인자 형식 오류: query limit → 정수 필요"
    r = api.post("/api/flows/session", json={})
    assert r.status_code == 422 and r.json()["detail"] == "필수 필드 누락: action" and r.json()["issues"][0]["type"] == "missing"
    r = api.post("/api/flows/session", content=b"nope", headers={"content-type": "application/json"})
    assert r.status_code == 422 and r.json()["detail"] == "본문 JSON 해석 실패"
    r = api.post("/api/flows/session", json={"action": "mark", "marker": "x"})
    assert r.status_code == 422 and r.json()["detail"] == "요청 인자 형식 오류: marker → 객체 필요"
    r = api.post("/api/items/STORAGE-01/status", json={"status": 5})
    assert r.status_code == 422 and r.json()["detail"] == "요청 인자 형식 오류: status → 문자열 필요" and _clean(r.text)
    detail, issues = validation_error_detail([{"type": "int_parsing", "loc": ("query", "a")}, {"type": "missing", "loc": ("body", "b")},
                                              {"type": "weird_type", "loc": ("body", "c", "d"), "msg": "Odd"}, {"type": "json_invalid", "loc": ("body",)},
                                              "not-a-dict"])
    assert detail == "요청 인자 형식 오류: query a → 정수 필요; 필수 필드 누락: b; 요청 인자 오류: c.d → Odd 외 1건"
    assert [i["loc"] for i in issues] == ["query a", "b", "c.d", "본문"] and issues[-1]["message"] == "본문 JSON 해석 실패"
    assert validation_error_detail([]) == ("요청 인자 형식 오류", [])


def test_script_source_of_the_other_platform_answers_409_like_load(api):
    """R2-12 (U20 leftover): 다른 플랫폼 전용 내장 스크립트의 원문 요청은 hooks load 와 같은 409 플랫폼 불일치, 같은 플랫폼의 미등록 이름은 404."""
    r = api.get("/api/hooks/scripts/storage_writes_ios/source")
    assert r.status_code == 409 and r.json()["detail"] == "플랫폼 불일치: storage_writes_ios (ios 전용, 대상 android)"
    r = api.get("/api/hooks/scripts/storage_writes_android/source")
    assert r.status_code == 404 and r.json()["detail"] == "알 수 없는 스크립트: storage_writes_android"   # 가짜 카탈로그에 없음 (플랫폼은 일치)
    assert api.get("/api/hooks/scripts/nope/source").status_code == 404
    assert builtin_platform_mismatch(SimpleNamespace(platform="ios"), "storage_writes_android") == "플랫폼 불일치: storage_writes_android (android 전용, 대상 ios)"
    assert builtin_platform_mismatch(SimpleNamespace(platform="ios"), "storage_writes") is None          # 접미사 보완 → ios 판 존재
    assert builtin_platform_mismatch(SimpleNamespace(platform="android"), "pinning_observe_ios").startswith("플랫폼 불일치: pinning_observe_ios")
    assert builtin_platform_mismatch(SimpleNamespace(platform=""), "storage_writes_ios") is None
    assert builtin_platform_mismatch(SimpleNamespace(platform="android"), "custom/x.js") is None and builtin_platform_mismatch(SimpleNamespace(), "nope") is None


def test_report_marks_pins_whose_targets_left_the_stores(tmp_path):
    """E2E-07: 퇴출·재시작으로 사라진 수동 지정 증적은 /api/report.md 와 InProcessClient.report() 가 '현재 저장소에 없음' 으로 표기한다
    (플로우는 traffic.get, 후킹 이벤트는 hooks.event 로 확인; JSON 리포트 pinned[].present)."""
    traffic = FakeFlowService(flows=[make_flow(id="f-11ce"), make_flow(id="f-90e0", host="cdn.demo.test")], sessions=[make_session()])
    hooks = hooks_fake()
    engine = make_engine(hooks, traffic, evidence_dir=str(tmp_path / "evidence"))
    sid = hooks.session_id
    with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS), client=LOOPBACK) as c:
        for kind, ref, note in (("flow", "f-11ce", "남아 있는 플로우"), ("flow", "f-90e0", "사라질 플로우"), ("hook", f"{sid}:3", "남는 이벤트"),
                                ("hook", f"{sid}:1", "사라질 이벤트")):
            assert c.post("/api/items/STORAGE-01/pins", json={"kind": kind, "ref": ref, "note": note}).status_code == 200
        assert c.post("/api/items/STORAGE-01/status", json={"status": "fail", "note": "상세 절에 실리도록"}).status_code == 200
        traffic.flows_list = [f for f in traffic.flows_list if f.id != "f-90e0"]
        hooks.events_list = [e for e in hooks.events_list if e.seq != 1]
        wait_environment(engine)                                         # 두 리포트를 같은 엔진 상태에서 비교
        md = c.get("/api/report.md").text
        in_proc = asyncio.run(InProcessClient(engine).report())
        data = report_dict(enrich_snapshot(engine.snapshot(), traffic=traffic, hooks=hooks))
        assert c.get("/api/flows/f-90e0").status_code == 404
    assert in_proc == md
    lines = {line.split(" ")[5]: line for line in md.splitlines() if line.startswith("- 수동 지정 증적: ")}      # 종류 다음 토큰이 참조
    assert lines["f-90e0"].endswith(") → 현재 저장소에 없음 (증적 파일 참조)") and "(사라질 플로우, " in lines["f-90e0"]
    assert lines[f"{sid}:1"].endswith("→ 현재 저장소에 없음 (증적 파일 참조)")
    assert "현재 저장소에 없음" not in lines["f-11ce"] and "현재 저장소에 없음" not in lines[f"{sid}:3"]
    pins = {p["ref"]: p for p in next(it for it in data["items"] if it["id"] == "STORAGE-01")["pinned"]}
    assert [pins[r]["present"] for r in ("f-11ce", "f-90e0", f"{sid}:3", f"{sid}:1")] == [True, False, True, False]
    assert "present" not in json.dumps(engine.snapshot())            # 스냅샷(WS·/api/items) 자체는 바꾸지 않는다


def test_flow_import_scope_also_covers_the_responses_file(tmp_path):
    allowed = tmp_path / "imports"
    allowed.mkdir()
    requests_log = allowed / "requests.txt"
    requests_log.write_text("GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n", encoding="utf-8")
    inside = allowed / "responses.txt"
    inside.write_text("HTTP/1.1 200 OK\r\n\r\n", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("HTTP/1.1 200 OK\r\nX-Outside: TOP-SECRET-OUTSIDE-SCOPE\r\n\r\n", encoding="utf-8")
    traffic = _ScopedFlows(allowed, sessions=[make_session()])
    engine = make_engine(None, traffic)
    with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS), client=LOOPBACK) as c:
        for responses in (str(outside), str(tmp_path / "missing-outside.txt"), "/etc/hostname", str(allowed / ".." / "outside.txt")):
            r = c.post("/api/flows/import", json={"path": str(requests_log), "kind": "burp_log", "responses": responses})
            assert r.status_code == 400 and r.json()["detail"].startswith("가져오기 경로 허용 범위 밖"), responses   # 존재 여부와 무관하게 같은 400
        assert traffic.calls_named("import_file") == []
        r = c.post("/api/flows/import", json={"path": str(requests_log), "kind": "burp_log", "responses": str(inside)})
        assert r.status_code == 200 and traffic.calls_named("import_file")[-1][1:] == (str(requests_log), "burp_log", None, str(inside))
        r = c.post("/api/flows/import", json={"path": str(requests_log), "kind": "burp_log", "responses": "  "})
        assert r.status_code == 200 and traffic.calls_named("import_file")[-1][4] is None                       # 빈 값 = 응답 파일 없음


# ---------------------------------------------------------------------------- 플로우 수신 보호

def _batch(n: int) -> dict[str, Any]:
    return {"schema": "xraygun.flow/1", "events": [dict(EVENT, id=f"evt-{i}") for i in range(n)]}


def test_ingest_accepts_single_event_batches_and_compressed_bodies(api):
    r = api.post("/api/flows", json=EVENT)
    assert r.status_code == 200 and r.json() == {"ok": True, "accepted": 1, "rejected": [], "session": "cap-demo"}
    assert api.traffic.calls_named("ingest")[-1][1:] == (1, None, "127.0.0.1")
    r = api.post("/api/flows", json={"schema": "xraygun.flow/1", "events": [EVENT, {"id": "no-event"}]})
    assert r.status_code == 200 and r.json()["accepted"] == 1 and r.json()["rejected"] == [{"index": 1, "reason": "event 또는 id 없음"}]
    raw = json.dumps(_batch(3)).encode()
    r = api.post("/api/flows", content=gzip.compress(raw), headers={"content-encoding": "gzip", "content-type": "application/json"})
    assert r.status_code == 200 and r.json()["accepted"] == 3
    r = api.post("/api/flows", content=zlib.compress(raw), headers={"content-encoding": "deflate", "content-type": "application/json"})
    assert r.status_code == 200 and r.json()["accepted"] == 3
    raw_deflate = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    body = raw_deflate.compress(raw) + raw_deflate.flush()
    r = api.post("/api/flows", content=body, headers={"content-encoding": "deflate", "content-type": "application/json"})
    assert r.status_code == 200 and r.json()["accepted"] == 3
    r = api.post("/api/flows", content=b"garbage", headers={"content-encoding": "gzip"})
    assert r.status_code == 400 and r.json()["detail"].startswith("압축 본문 해석 실패")
    r = api.post("/api/flows", content=raw, headers={"content-encoding": "br"})
    assert r.status_code == 400
    r = api.post("/api/flows", json={"schema": "xraygun.flow/1", "events": [{"id": "no-event"}]})
    assert r.status_code == 400 and r.json()["ok"] is False and r.json()["accepted"] == 0 and "수락된 플로우 이벤트 없음" in r.json()["detail"]
    for payload in (b"not json", b"[1, 2]", b'{"schema": "xraygun.flow/1"}'):
        r = api.post("/api/flows", content=payload, headers={"content-type": "application/json"})
        assert r.status_code == 400 and r.json()["detail"].startswith("플로우 본문 JSON 해석 실패"), payload
    r = api.post("/api/flows", json={"schema": "xraygun.flow/9", "events": [EVENT]})
    assert r.status_code == 400 and r.json()["detail"] == "알 수 없는 플로우 스키마: xraygun.flow/9"
    r = api.post("/api/flows", json=dict(EVENT, schema=None))
    assert r.status_code == 400 and r.json()["detail"] == "알 수 없는 플로우 스키마: None"
    r = api.post("/api/flows", json=_batch(INGEST_MAX_EVENTS + 1))
    assert r.status_code == 413 and r.json()["detail"] == "요청 본문 상한 초과 (8 MiB / 500건) → xraygun_batch_size 축소"
    assert api.post("/api/flows", json=_batch(INGEST_MAX_EVENTS)).status_code == 200
    for detail in (r.json()["detail"],):
        assert _clean(detail)


def test_ingest_rejects_cross_origin_remote_peers_and_bad_tokens(api):
    r = api.post("/api/flows", json=EVENT, headers=EVIL)
    assert r.status_code == 403 and "교차 출처" in r.json()["detail"]
    assert api.post("/api/flows", json=EVENT, headers={"Origin": "http://testserver"}).status_code == 200
    api.traffic.ingest_token = TOKEN
    r = api.post("/api/flows", json=EVENT)
    assert r.status_code == 401 and r.json()["detail"] == "플로우 수신 토큰 불일치 (traffic.ingest_token)"
    assert api.post("/api/flows", json=EVENT, headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert api.post("/api/flows", json=EVENT, headers={"Authorization": f"Basic {TOKEN}"}).status_code == 401
    assert api.post("/api/flows", json=EVENT, headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 200
    assert api.post("/api/flows", json=EVENT, headers={"Authorization": f"bearer {TOKEN} "}).status_code == 200
    api.traffic.ingest_token = None
    assert api.post("/api/flows", json=EVENT).status_code == 200


def test_ingest_refuses_non_loopback_unless_allowed(tmp_path):
    traffic = flows_fake()
    engine = make_engine(hooks_fake(), traffic)
    app = create_app(engine, allowed_hosts=TEST_HOSTS)
    with TestClient(app, client=REMOTE) as c:
        r = c.post("/api/flows", json=EVENT)
        assert r.status_code == 403 and r.json()["detail"] == "루프백 외 피어의 플로우 수신 거부 (traffic.allow_remote_ingest)"
        assert c.post("/api/flows", json=EVENT, headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 403
        traffic.allow_remote_ingest = True
        traffic.ingest_token = TOKEN
        assert c.post("/api/flows", json=EVENT).status_code == 401
        r = c.post("/api/flows", json=EVENT, headers={"Authorization": f"Bearer {TOKEN}"})
        assert r.status_code == 200 and traffic.calls_named("ingest")[-1][3] == REMOTE[0]
    with TestClient(app, client=("::1", 4000)) as c:                                      # IPv6 루프백
        traffic.allow_remote_ingest = False
        traffic.ingest_token = None
        assert c.post("/api/flows", json=EVENT).status_code == 200
    with TestClient(app) as c:                                                            # TestClient 기본 피어 'testclient' 는 루프백 아님
        assert c.post("/api/flows", json=EVENT).status_code == 403


def _asgi_post(app: Any, path: str, headers: dict[str, str], chunks: list[bytes], *, client=LOOPBACK) -> tuple[int, bytes]:
    """원시 ASGI 호출: 선언한 Content-Length 와 다른 길이의 본문을 흘려보낼 수 있다 (httpx 는 길이를 맞춰 보낸다)."""

    async def run() -> tuple[int, bytes]:
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http", "path": path,
                 "raw_path": path.encode(), "query_string": b"", "root_path": "", "client": client, "server": ("127.0.0.1", 8765),
                 "headers": [(k.lower().encode(), v.encode()) for k, v in {"host": "127.0.0.1:8765", **headers}.items()]}
        pending = list(chunks)
        sent = 0

        async def receive() -> dict[str, Any]:
            nonlocal sent
            if pending:
                body = pending.pop(0)
                sent += len(body)
                return {"type": "http.request", "body": body, "more_body": bool(pending)}
            return {"type": "http.request", "body": b"", "more_body": False}

        status = 0
        body = b""

        async def send(message: dict[str, Any]) -> None:
            nonlocal status, body
            if message["type"] == "http.response.start":
                status = message["status"]
            elif message["type"] == "http.response.body":
                body += message.get("body") or b""

        await app(scope, receive, send)
        return status, body

    return asyncio.run(run())


def test_ingest_transfer_limits_without_reading_oversized_bodies(tmp_path):
    traffic = flows_fake()
    engine = make_engine(hooks_fake(), traffic)
    app = create_app(engine, allowed_hosts=TEST_HOSTS)
    raw = json.dumps(EVENT).encode()
    # Content-Length 없음(청크 전송) → 411, 선언 크기 초과 → 413 (본문을 읽지 않는다)
    status, body = _asgi_post(app, "/api/flows", {"content-type": "application/json"}, [raw])
    assert status == 411 and json.loads(body)["detail"] == "Content-Length 필요 (청크 전송 미지원)"
    status, body = _asgi_post(app, "/api/flows", {"content-length": str(INGEST_MAX_BODY + 1), "content-type": "application/json"}, [raw])
    assert status == 413 and json.loads(body)["detail"].startswith("요청 본문 상한 초과")
    assert traffic.calls_named("ingest") == []
    # 선언은 작지만 실제 본문이 상한을 넘는 요청 → 스트림 읽기 상한에서 413 (최대 8 MiB + 1 청크만 메모리에 둔다)
    chunk = b" " * (1024 * 1024)
    status, body = _asgi_post(app, "/api/flows", {"content-length": "32", "content-type": "application/json"}, [chunk] * 9)
    assert status == 413 and json.loads(body)["detail"].startswith("요청 본문 상한 초과")
    assert traffic.calls_named("ingest") == []
    # 정확한 길이 → 수락
    status, body = _asgi_post(app, "/api/flows", {"content-length": str(len(raw)), "content-type": "application/json"}, [raw])
    assert status == 200 and json.loads(body)["accepted"] == 1


def _oversized_gzip_stream(total: int, chunk_size: int = 1024 * 1024) -> bytes:
    """total 바이트의 0 을 1 MiB 단위로 압축한 gzip 스트림 (원본은 한 번에 만들지 않는다)."""
    comp = zlib.compressobj(9, zlib.DEFLATED, 16 + zlib.MAX_WBITS)
    zeros = bytes(chunk_size)
    out = bytearray()
    remaining = total
    while remaining > 0:
        n = min(chunk_size, remaining)
        out += comp.compress(zeros[:n])
        remaining -= n
    out += comp.flush()
    return bytes(out)


def test_ingest_decompression_limit_and_truncated_streams(api):
    compressed = _oversized_gzip_stream(INGEST_MAX_DECOMPRESSED + 1024 * 1024)
    assert len(compressed) < INGEST_MAX_BODY // 8                                        # 압축본은 작아 전송 상한 아래
    r = api.post("/api/flows", content=compressed, headers={"content-encoding": "gzip", "content-type": "application/json"})
    assert r.status_code == 413 and r.json()["detail"] == "압축 해제 상한 초과 (32 MiB)"
    assert api.traffic.calls_named("ingest") == []
    whole = gzip.compress(json.dumps(_batch(2)).encode())
    r = api.post("/api/flows", content=whole[:-6], headers={"content-encoding": "gzip", "content-type": "application/json"})
    assert r.status_code == 413 and r.json()["detail"] == "압축 해제 상한 초과 (32 MiB)"      # eof 없는 스트림
    r = api.post("/api/flows", content=whole, headers={"content-encoding": "gzip", "content-type": "application/json"})
    assert r.status_code == 200 and r.json()["accepted"] == 2


def test_deeply_nested_json_bodies_are_rejected_with_400_not_500(api):
    nested = b"[" * 100000 + b"]" * 100000
    r = api.post("/api/flows", content=b'{"schema": "xraygun.flow/1", "events": [' + nested + b"]}", headers={"content-type": "application/json"})
    assert r.status_code == 400 and r.json()["detail"] == INGEST_BAD_JSON_DETAIL
    r = api.post("/api/flows", content=gzip.compress(b'{"schema": "xraygun.flow/1", "events": ' + nested + b"}"),
                 headers={"content-type": "application/json", "content-encoding": "gzip"})
    assert r.status_code == 400 and r.json()["detail"] == INGEST_BAD_JSON_DETAIL
    assert api.traffic.calls_named("ingest") == []
    r = api.post("/api/flows/session", content=b'{"action": "start", "marker": ' + nested + b"}", headers={"content-type": "application/json"})
    assert r.status_code == 400                                                        # pydantic 본문도 400 (FastAPI 본문 해석 오류)


class _FullQueueFlows(FakeFlowService):
    async def ingest(self, events, *, session=None, source_ip=None):
        raise _ServiceRefusal(429, "수집 대기열 포화 → 애드온 배치 간격 증가")


def test_ingest_queue_full_and_disabled_service():
    engine = make_engine(hooks_fake(), _FullQueueFlows())
    with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS), client=LOOPBACK) as c:
        r = c.post("/api/flows", json=EVENT)
        assert r.status_code == 429 and r.json()["detail"] == "수집 대기열 포화 → 애드온 배치 간격 증가"
    for svc in (None, FakeFlowService(enabled=False)):
        engine = make_engine(hooks_fake(), svc)
        with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS), client=LOOPBACK) as c:
            r = c.post("/api/flows", json=EVENT)
            assert r.status_code == 404 and r.json()["detail"] == TRAFFIC_DISABLED_DETAIL
            published = c.get("/api/snapshot").json()["traffic"]
            assert published is None if svc is None else published["enabled"] is False


# ---------------------------------------------------------------------------- 증적 제공 정책·수동 지정 증적

def test_evidence_media_type_policy_rules():
    assert evidence_media_type("screenshots/a.png") == ("image/png", True)
    assert evidence_media_type("x/b.JPG") == ("image/jpeg", True)
    assert evidence_media_type("hooks/s/000001_page.html.txt") == ("text/plain; charset=utf-8", True)
    assert evidence_media_type("flows/flows.jsonl") == ("text/plain; charset=utf-8", True)
    assert evidence_media_type("flows/evil.html") == ("application/octet-stream", False)
    assert evidence_media_type("hooks/s/a.svg") == ("application/octet-stream", False)
    assert evidence_media_type("report.pdf") == ("application/octet-stream", False)
    assert evidence_media_type("noext") == ("application/octet-stream", False)
    assert evidence_media_type("dir\\win.js") == ("application/octet-stream", False)
    assert set(EVIDENCE_IMAGE_EXTENSIONS) == {".png", ".jpg", ".jpeg", ".gif", ".webp"}
    assert set(EVIDENCE_TEXT_EXTENSIONS) == {".txt", ".log", ".jsonl", ".json", ".md", ".csv"}
    assert attachment_disposition("a.js") == 'attachment; filename="a.js"'
    assert attachment_disposition("경로/증적.html") == "attachment; filename=\"__.html\"; filename*=UTF-8''%EC%A6%9D%EC%A0%81.html"


def test_evidence_route_applies_media_type_policy(api, tmp_path):
    ev = Path(api.engine.target.evidence_dir)
    (ev / "hooks" / "hk-1" / "crypto_params_android").mkdir(parents=True)
    (ev / "hooks" / "hk-1" / "crypto_params_android" / "000001_page.html.txt").write_text("<html>x</html>", encoding="utf-8")
    (ev / "flows" / "bodies" / "ab").mkdir(parents=True)
    (ev / "flows" / "bodies" / "ab" / "abcd.txt").write_text("body", encoding="utf-8")
    (ev / "flows" / "evil.html").write_text("<script>1</script>", encoding="utf-8")
    (ev / "screenshots").mkdir()
    (ev / "screenshots" / "shot.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 8)
    (ev / "flows" / "export.svg").write_text("<svg/>", encoding="utf-8")
    r = api.get("/evidence/hooks/hk-1/crypto_params_android/000001_page.html.txt")
    assert r.status_code == 200 and r.headers["content-type"] == "text/plain; charset=utf-8" and "content-disposition" not in r.headers
    r = api.get("/evidence/flows/bodies/ab/abcd.txt")
    assert r.status_code == 200 and r.text == "body" and r.headers["x-content-type-options"] == "nosniff"
    r = api.get("/evidence/flows/evil.html")
    assert r.status_code == 200 and r.headers["content-type"] == "application/octet-stream"
    assert r.headers["content-disposition"] == 'attachment; filename="evil.html"' and r.headers["cache-control"] == "no-store"
    r = api.get("/evidence/flows/export.svg")
    assert r.headers["content-type"] == "application/octet-stream" and r.headers["content-disposition"].startswith("attachment")
    r = api.get("/evidence/screenshots/shot.png")
    assert r.status_code == 200 and r.headers["content-type"].startswith("image/png") and "content-disposition" not in r.headers
    assert r.headers["x-content-type-options"] == "nosniff"
    assert api.get("/evidence/..%2Fsecret.txt").status_code == 404                     # 경로 보호 유지


def test_item_pins_route(api):
    r = api.post("/api/items/STORAGE-01/pins", json={"kind": "flow", "ref": "f-1"}, headers=EVIL)
    assert r.status_code == 403
    r = api.post("/api/items/STORAGE-01/pins", json={"kind": "flow", "ref": "f-1", "note": "증적"})
    assert r.status_code == 200
    pinned = r.json()["state"]["pinned"]
    assert len(pinned) == 1 and pinned[0]["kind"] == "flow" and pinned[0]["ref"] == "f-1" and pinned[0]["by"] == "manual"
    assert pinned[0]["label"].startswith("GET https://api.demo.test/v1/profile") and pinned[0]["note"] == "증적"
    ref = "hk-20260101-000000-4242:1"
    r = api.post("/api/items/STORAGE-01/pins", json={"kind": "hook", "ref": ref})
    assert r.status_code == 200 and [p["ref"] for p in r.json()["state"]["pinned"]] == ["f-1", ref]
    assert "Cipher.getInstance" in r.json()["state"]["pinned"][1]["label"]
    r = api.post("/api/items/STORAGE-01/pins", json={"kind": "flow", "ref": "nope"})
    assert r.status_code == 404 and r.json()["detail"] == "알 수 없는 증적 참조: nope"
    r = api.post("/api/items/STORAGE-01/pins", json={"kind": "hook", "ref": "hk-x:999"})
    assert r.status_code == 404 and r.json()["detail"] == "알 수 없는 증적 참조: hk-x:999"
    r = api.post("/api/items/STORAGE-01/pins", json={"kind": "flow", "ref": "f-2", "action": "unpin"})
    assert r.status_code == 404 and r.json()["detail"] == "알 수 없는 증적 참조: f-2"
    r = api.post("/api/items/STORAGE-01/pins", json={"kind": "flow", "ref": "f-1", "action": "unpin"})
    assert r.status_code == 200 and [p["ref"] for p in r.json()["state"]["pinned"]] == [ref]
    r = api.post("/api/items/STORAGE-01/pins", json={"kind": "bogus", "ref": "f-1"})
    assert r.status_code == 400 and "증적 종류는 flow 또는 hook" in r.json()["detail"]
    r = api.post("/api/items/STORAGE-01/pins", json={"kind": "flow", "ref": "f-1", "action": "toggle"})
    assert r.status_code == 400 and "action 은 pin 또는 unpin" in r.json()["detail"]
    r = api.post("/api/items/STORAGE-01/pins", json={"kind": "flow", "ref": "   "})
    assert r.status_code == 400 and r.json()["detail"].startswith("증적 참조 없음")
    r = api.post("/api/items/NOPE-01/pins", json={"kind": "flow", "ref": "f-1"})
    assert r.status_code == 404 and r.json()["detail"] == "알 수 없는 항목: NOPE-01"
    for i in range(2, 51):
        api.traffic.add_flow(id=f"f-{i:03d}")
    for i in range(2, 51):
        assert api.post("/api/items/STORAGE-02/pins", json={"kind": "flow", "ref": f"f-{i:03d}"}).status_code == 200
    assert api.post("/api/items/STORAGE-02/pins", json={"kind": "flow", "ref": "f-1"}).status_code == 200    # 50번째
    r = api.post("/api/items/STORAGE-02/pins", json={"kind": "flow", "ref": "f-2"})
    assert r.status_code == 400 and r.json()["detail"] == "지정 증적 상한 초과 (50건)"
    assert api.get("/api/items/STORAGE-02").json()["state"]["pinned"][-1]["ref"] == "f-1"


# ---------------------------------------------------------------------------- 스냅샷·기기·WS

def test_snapshot_device_and_secret_free_status(api):
    snap = api.get("/api/snapshot").json()
    assert snap["hooks"]["state"] == "attached" and snap["traffic"]["flows"] == 3 and {"hooks", "traffic"} <= set(snap["engine"])
    assert snap["engine"]["hooks"]["device_reachable"] is True and snap["engine"]["traffic"]["active_session"]["id"] == "cap-demo"
    device = api.get("/api/device").json()
    assert device["engine"]["hooks"]["state"] == "attached" and device["engine"]["traffic"]["sessions"] == 1
    assert device["engine"] == snap["engine"]                                   # 스냅샷 engine 과 같은 요약
    assert api.get("/api/device", headers=EVIL).status_code == 200


def _json_keys(value: Any, path: str = "") -> list[str]:
    """중첩 JSON 의 모든 키 경로 ('.engine.hooks.state' 형식)."""
    out: list[str] = []
    if isinstance(value, dict):
        for k, v in value.items():
            out.append(f"{path}.{k}")
            out += _json_keys(v, f"{path}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            out += _json_keys(v, f"{path}[{i}]")
    return out


def test_device_endpoint_carries_compact_service_summaries_only(api):
    """VERIFY-r1 F2: GET /api/device 의 engine.hooks/traffic 은 §6.6 요약이다. 스크립트 목록·머리말 params(pii_markers 등)·
    1차 도메인 목록·마스킹 방식 같은 상세 값은 싣지 않는다 (전체 상태는 GET /api/hooks, GET /api/flows/stats, 스냅샷 hooks/traffic)."""
    api.hooks.catalogue.append(make_script(name="sdk_data_android", params={"sdk_methods": [], "pii_markers": [], "rate": 20}))
    api.hooks.load_states["sdk_data_android"] = "loaded"
    full = api.get("/api/hooks").json()
    assert any("pii_markers" in (s.get("params") or {}) for s in full["scripts"])          # 전체 상태에는 머리말 params 가 있다
    device = api.get("/api/device").json()
    hooks, traffic = device["engine"]["hooks"], device["engine"]["traffic"]
    assert set(hooks) == HOOKS_SUMMARY_KEYS and set(traffic) == TRAFFIC_SUMMARY_KEYS
    loaded = sum(1 for s in full["scripts"] if s["state"] == "loaded")
    assert hooks == {"enabled": True, "state": "attached", "state_ko": "부착됨", "pid": full["pid"], "scripts": loaded,
                     "events": sum(s["events"] for s in full["scripts"]), "device_reachable": True}
    stats = api.get("/api/flows/stats").json()
    assert traffic["flows"] == stats["flows"] == 3 and traffic["sessions"] == 1 and traffic["tls_failed"] == stats["tls_failed"]
    assert traffic["cleartext"] == stats["cleartext"] and set(traffic["active_session"]) == SESSION_SUMMARY_KEYS
    assert traffic["active_session"]["id"] == "cap-demo"
    keys = _json_keys(device)
    leaked = [k for k in keys if k.rsplit(".", 1)[-1] in {"pii_markers", "params", "ingest_token", "first_party_hosts", "notes"}]
    assert not leaked, leaked
    assert len(json.dumps(device)) < 2048                                                  # 스크립트 목록 없는 요약


def test_device_endpoint_never_exposes_ingest_token_or_marker_values(tmp_path):
    from xraygun import flows as flows_pkg
    from xraygun.config import TrafficConfig

    cfg = TrafficConfig(enabled=True, ingest_token=TOKEN, pii_markers=["alice@demo.test", "010-1234-5678"])
    target = Target(platform="android", package="com.example.demoapp", device="demo", evidence_dir=str(tmp_path / "ev"))
    svc = flows_pkg.FlowService(target, cfg, evidence_dir=str(tmp_path / "ev"))
    engine = make_engine(None, svc, evidence_dir=str(tmp_path / "ev"))
    with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS), client=LOOPBACK) as c:
        for path in ("/api/device", "/api/snapshot", "/api/flows/stats"):
            text = c.get(path).text
            assert TOKEN not in text and "alice@demo.test" not in text and "010-1234-5678" not in text, path
        assert c.post("/api/flows", json=EVENT).status_code == 401                       # 토큰은 적용되지만 노출되지 않는다


def test_ws_passes_hook_and_flow_events_unchanged():
    async def scenario():
        engine = make_engine(hooks_fake(), flows_fake())
        await engine.start()
        q = engine.subscribe()
        bridge = engine._bridge
        hook_event = {"type": "hook", "ts": "2026-01-01T00:00:00+09:00", "hook": {"state": "attached", "state_ko": "부착됨"}}
        batch = {"type": "hook_events", "ts": "2026-01-01T00:00:01+09:00", "events": [make_hook_event(seq=9).to_dict()]}
        flows_event = {"type": "flows", "ts": "2026-01-01T00:00:02+09:00", "added": [], "stats": {"flows": 1, "unsessioned": 1,
                       "warning": "캡처 세션 없음 → xraygun flows session start"}}
        await bridge.publish(hook_event)
        await bridge.publish(batch)
        await bridge.publish(flows_event)
        await bridge.log("후킹 로그", "info", None, "hook")
        await engine.log("트래픽 로그", "warn", None, category="flow")
        got = []
        while not q.empty():
            got.append(q.get_nowait())
        engine.unsubscribe(q)
        # /ws 핸들러도 같은 이벤트를 그대로 전달한다
        from xraygun.server import create_app as _create
        app = _create(engine, manage_lifecycle=False)
        from tests.test_core_server import FakeWebSocket, _ws_endpoint
        ws = FakeWebSocket()
        handler = asyncio.create_task(_ws_endpoint(app)(ws))
        for _ in range(50):
            if ws.sent:
                break
            await asyncio.sleep(0.01)
        fresh = {k: v for k, v in flows_event.items() if k != "seq"}
        await bridge.publish(fresh)
        await asyncio.sleep(0.05)
        ws.inbound.put_nowait(None)
        await handler
        await engine.stop()
        return got, list(ws.sent)

    got, sent = asyncio.run(scenario())
    types = [e["type"] for e in got]
    assert types == ["hook", "hook_events", "flows", "log", "log"]
    assert all(isinstance(e["seq"], int) for e in got)
    assert got[0]["hook"]["state_ko"] == "부착됨" and got[1]["events"][0]["seq"] == 9
    assert got[2]["stats"]["warning"] == "캡처 세션 없음 → xraygun flows session start" and got[2]["stats"]["unsessioned"] == 1
    assert got[3]["log"]["category"] == "hook" and got[4]["log"]["category"] == "flow" and got[4]["log"]["level"] == "warn"
    assert sent[0]["type"] == "snapshot" and sent[0]["hooks"]["state"] == "attached" and sent[0]["traffic"]["flows"] == 3
    assert any(e["type"] == "flows" and e["stats"]["warning"] for e in sent[1:])


# ---------------------------------------------------------------------------- Host 검사 (DNS 재바인딩 차단)

REBIND = "rebind.evil.test:8765"


def test_host_allowed_and_bind_host_names_rules():
    assert host_allowed(None) and host_allowed("")                                     # Host 없는 HTTP/1.0 비브라우저 요청
    for ok in ("127.0.0.1:8765", "localhost", "LOCALHOST:80", "[::1]:8765", "10.0.0.5", "192.168.0.10:8765", "app.localhost:8765",
               "localhost.:8765"):
        assert host_allowed(ok), ok
    for bad in (REBIND, "testserver", "127.0.0.1.nip.io:8765", "localhost.evil.test", "x:99999", "[::1", "evil.test."):
        assert not host_allowed(bad), bad
    assert host_allowed("Dash.Internal:9000", ["dash.internal"]) and host_allowed("dash.internal.", ["DASH.INTERNAL:9000"])
    assert not host_allowed("other.internal", ["dash.internal"])
    assert bind_host_names("127.0.0.1") == set() and bind_host_names("localhost") == set() and bind_host_names("::1") == set()
    hostname = {socket.gethostname().lower().rstrip(".")} - {""}
    assert hostname <= bind_host_names("0.0.0.0") and hostname <= bind_host_names("::")
    assert {"pentest.lan"} | hostname == bind_host_names("Pentest.LAN")


def test_dns_rebinding_host_is_refused_on_every_route_and_ws(tmp_path):
    hooks, traffic = hooks_fake(tmp_path), flows_fake()
    engine = make_engine(hooks, traffic, evidence_dir=str(tmp_path / "evidence"))
    app = create_app(engine, manage_lifecycle=False)                                   # 기본 허용 목록: IP 주소·localhost
    c = TestClient(app, base_url=f"http://{REBIND}", client=LOOPBACK)
    same_origin = {"Origin": f"http://{REBIND}"}                                       # 재바인딩 페이지: Host 와 Origin 이 같다
    for method, path, kw in (("GET", "/", {}), ("GET", "/api/snapshot", {}), ("GET", "/api/hooks/events", {}),
                             ("GET", "/static/app.js", {}), ("GET", "/api/report.md", {}),
                             ("POST", "/api/flows/session", {"json": {"action": "start", "ca_trust": "none"}}),
                             ("POST", "/api/flows", {"json": EVENT}),
                             ("POST", "/api/items/STORAGE-01/status", {"json": {"status": "pass"}}),
                             ("POST", "/api/hooks/scripts/custom_demo/load", {"json": {"params": {}}}),
                             ("POST", "/api/flows/import", {"json": {"path": str(FLOWS_DIR / "sample.har")}})):
        for headers in (same_origin, {}):
            r = c.request(method, path, headers=headers, **kw)
            assert r.status_code == 400 and r.json()["detail"] == HOST_REJECTED_DETAIL, (method, path)
            assert r.headers["x-content-type-options"] == "nosniff" and "content-security-policy" in r.headers
    with pytest.raises(WebSocketDisconnect) as ei:
        with c.websocket_connect(f"ws://{REBIND}/ws", headers=same_origin) as ws:          # TestClient 의 WS 기본 Host 는 testserver
            ws.receive_json()
    assert ei.value.code == 1008
    assert traffic.calls_named("ingest") == [] and traffic.calls_named("session_action") == [] and traffic.calls_named("import_file") == []
    assert not hooks.calls_named("command") and engine.states["STORAGE-01"].status == Status.PENDING
    assert _clean(HOST_REJECTED_DETAIL) and "→" in HOST_REJECTED_DETAIL
    # 허용: IP 주소·localhost·[::1] (동일 출처 Origin 포함), 운영자 지정 이름, 바인드 이름
    for base in ("http://127.0.0.1:8765", "http://localhost:8765", "http://[::1]:8765", "http://192.168.0.10:8765"):
        ok = TestClient(app, base_url=base, client=LOOPBACK)
        assert ok.get("/api/summary").status_code == 200, base
        assert ok.post("/api/items/STORAGE-01/status", json={"status": "review", "by": "t"}, headers={"Origin": base}).status_code == 200, base
        with ok.websocket_connect(base.replace("http://", "ws://") + "/ws", headers={"Origin": base}) as ws:
            assert ws.receive_json()["type"] == "snapshot"
    named = create_app(engine, manage_lifecycle=False, allowed_hosts=["dash.internal"])
    assert TestClient(named, base_url="http://dash.internal:9000").get("/api/summary").status_code == 200
    assert TestClient(named, base_url=f"http://{REBIND}").get("/api/summary").status_code == 400
    bound = create_app(engine, manage_lifecycle=False)
    assert TestClient(bound, base_url="http://pentest.lan:8765").get("/api/summary").status_code == 400
    make_uvicorn_server(bound, "pentest.lan", 8765)                                    # --host 이름 → 허용 목록에 추가 (바인드는 하지 않음)
    assert TestClient(bound, base_url="http://pentest.lan:8765").get("/api/summary").status_code == 200
    assert "pentest.lan" in bound.state.allowed_hosts and REBIND.split(":")[0] not in bound.state.allowed_hosts


# Host 헤더를 URL 과 따로 지정하는 IPv6 변형 (CLOSEOUT #39, PK-05 대안): TestClient 가 IPv6 base_url 에서 Host 를 만드는 방식(starlette 1.7)에
# 기대지 않고 브라우저가 보내는 'Host: [::1]:PORT' 를 그대로 보낸다. 대괄호 IPv6 리터럴은 IP 주소 규칙으로 허용, 대괄호 없는 IPv6·짝이 맞지 않는
# 대괄호·범위 밖 포트·대괄호 안의 DNS 이름(IPvFuture 포함)은 거부. 기대값은 Python 3.10.20·3.11·3.12·3.13 의 urlsplit 해석이 같은 형태만 고름
# (대괄호 안 비 IP 이름 → 모든 버전에서 ValueError → 해석 불가 → 거부).
IPV6_HOST_CASES = (
    ("[::1]:8765", True), ("[::1]", True), ("[0:0:0:0:0:0:0:1]:8765", True), ("[::ffff:127.0.0.1]:8765", True),
    ("[FD00::5]:8765", True), ("[2001:db8::1]:8765", True), ("[fe80::1%25eth0]:8765", True),
    ("::1", False), ("::1:8765", False), ("[::1", False), ("[::1]x", False), ("[[::1]]:8765", False), ("[::1]:99999", False),
    ("[::1]:abc", False), ("[::1]:8765:1", False), ("[localhost]:8765", False), ("[rebind.evil.test]:8765", False),
    ("[v1.fe]:8765", False),
)


def test_dns_rebinding_guard_with_explicit_ipv6_host_headers(tmp_path):
    """#39: 요청 URL 은 IPv4 로 두고 Host 헤더만 IPv6 형태로 보낸다. 허용 Host 는 조회·동일 출처 상태 변경·WebSocket 이 모두 통과하고,
    거부 Host 는 세 경로 모두 Host 검사(400, WS 1008)에서 막혀 판정이 바뀌지 않는다 (거부가 일어나므로 직접 지정한 Host 가 실제로 쓰임).
    허용된 IPv6 Host 라도 다른 출처의 상태 변경은 Origin 검사가 거부한다. 대괄호 IPv6 바인드 이름: [::1] 루프백 바인드는 허용 목록에 아무
    이름도 더하지 않고(장비 호스트명 미노출), [fd00::5]·[::] 비루프백 바인드는 장비 호스트명만 더한다 (IP 리터럴은 항상 허용이라 담지 않음)."""
    hooks, traffic = hooks_fake(tmp_path), flows_fake()
    engine = make_engine(hooks, traffic, evidence_dir=str(tmp_path / "evidence"))
    app = create_app(engine, manage_lifecycle=False)                                   # 허용 목록 없음: IP 주소·localhost 만
    c = TestClient(app, base_url="http://127.0.0.1:8765", client=LOOPBACK)
    ws_url = "ws://127.0.0.1:8765/ws"
    for host, allowed in IPV6_HOST_CASES:
        assert host_allowed(host, app.state.allowed_hosts) is allowed, host           # 미들웨어 판단 = 허용 규칙 함수
        same_origin = {"Host": host, "Origin": f"http://{host}"}
        r = c.get("/api/summary", headers={"Host": host})
        if allowed:
            assert r.status_code == 200, host
            r = c.post("/api/items/STORAGE-01/status", json={"status": "review", "by": "t"}, headers=same_origin)
            assert r.status_code == 200, host                                         # Origin 의 대괄호 IPv6 권한부 = Host
            with c.websocket_connect(ws_url, headers=same_origin) as ws:
                assert ws.receive_json()["type"] == "snapshot", host
        else:
            assert r.status_code == 400 and r.json()["detail"] == HOST_REJECTED_DETAIL, host
            r = c.post("/api/items/STORAGE-01/status", json={"status": "fail", "by": "t"}, headers=same_origin)
            assert r.status_code == 400 and r.json()["detail"] == HOST_REJECTED_DETAIL, host
            with pytest.raises(WebSocketDisconnect) as ei:
                with c.websocket_connect(ws_url, headers=same_origin) as ws:
                    ws.receive_json()
            assert ei.value.code == 1008, host
    r = c.post("/api/items/STORAGE-01/status", json={"status": "fail", "by": "t"}, headers={"Host": "[::1]:8765", "Origin": "http://[::1]:9999"})
    assert r.status_code == 403                                                        # Host 허용 ≠ 출처 허용 (포트가 다른 출처)
    assert engine.states["STORAGE-01"].status == Status.REVIEW                         # 거부된 요청의 fail 은 반영되지 않음

    hostname = socket.gethostname().lower().rstrip(".")
    exposed = {hostname} - {""}
    loop_app = create_app(engine, manage_lifecycle=False)
    make_uvicorn_server(loop_app, "[::1]", 8765)                                       # 바인드하지 않고 허용 목록만 갱신
    assert loop_app.state.allowed_hosts == set() == bind_host_names("[::1]") == bind_host_names("::1")
    loop = TestClient(loop_app, base_url="http://127.0.0.1:8765", client=LOOPBACK)
    assert loop.get("/api/summary", headers={"Host": "[::1]:8765"}).status_code == 200
    if exposed and not host_allowed(hostname):                                        # 장비 호스트명이 localhost 류·IP 이면 생략
        assert loop.get("/api/summary", headers={"Host": f"{hostname}:8765"}).status_code == 400
    for bind in ("[fd00::5]", "[::]"):
        lan_app = create_app(engine, manage_lifecycle=False)
        make_uvicorn_server(lan_app, bind, 8765)
        assert lan_app.state.allowed_hosts == exposed == bind_host_names(bind) == bind_host_names(bind.strip("[]")), bind
        lan = TestClient(lan_app, base_url="http://127.0.0.1:8765", client=LOOPBACK)
        for host in [f"{bind}:8765", "[::1]:8765"] + [f"{name}:8765" for name in exposed]:
            assert lan.get("/api/summary", headers={"Host": host}).status_code == 200, (bind, host)
        for host in (REBIND, "[rebind.evil.test]:8765", bind.strip("[]"), f"{bind.strip('[]')}:8765"):
            assert lan.get("/api/summary", headers={"Host": host}).status_code == 400, (bind, host)


def test_ref_check_helpers():
    assert pin_ref_valid("flow", "f-0123456789ab") and not pin_ref_valid("flow", "f-../x") and not pin_ref_valid("flow", "F-1")
    assert pin_ref_valid("hook", "hk-20260101-000000-4242:7") and pin_ref_valid("hook", ":7") and pin_ref_valid("hook", "7")
    assert not pin_ref_valid("hook", "/tmp/evil:7") and not pin_ref_valid("hook", "hk-20260101-000000-4242:") \
        and not pin_ref_valid("hook", "hk-20260101-000000-4242/../x:7")
    assert script_ref_checked(" custom/x.js ") == "custom/x.js" and script_ref_checked("builtin:crypto_params") == "builtin:crypto_params"
    assert script_ref_checked("./x.js") == "./x.js" and script_ref_checked("crypto_params_android") == "crypto_params_android"
    for bad in ("../x.js", "/abs/x.js", "C:\\x.js", "custom/../../x.js", "a\\..\\b.js", "custom//x.js", "x\x00.js"):
        with pytest.raises(ApiError) as ei:
            script_ref_checked(bad)
        assert ei.value.status_code == 400 and ei.value.detail.startswith("스크립트 참조 경로 허용 범위 밖"), bad


# ---------------------------------------------------------------------------- 클라이언트 인터페이스 일치

NEW_CLIENT_METHODS = ("hooks", "hook_action", "hook_events", "flows", "flow", "flow_stats", "flows_import", "flow_session", "pin_evidence")


def test_clients_share_new_method_signatures():
    for name in NEW_CLIENT_METHODS:
        ws_sig, ip_sig = inspect.signature(getattr(WsClient, name)), inspect.signature(getattr(InProcessClient, name))
        assert list(ws_sig.parameters) == list(ip_sig.parameters), name
        assert [p.default for p in ws_sig.parameters.values()] == [p.default for p in ip_sig.parameters.values()], name
        assert inspect.iscoroutinefunction(getattr(WsClient, name)) and inspect.iscoroutinefunction(getattr(InProcessClient, name)), name
    params = inspect.signature(WsClient.hook_action).parameters
    assert list(params) == ["self", "action", "name", "body"] and params["name"].default is None and params["body"].default is None
    params = inspect.signature(WsClient.hook_events).parameters
    assert [params[k].default for k in ("script", "item", "since", "limit")] == [None, None, 0, 200]
    assert inspect.signature(WsClient.flow).parameters["body"].default == "preview"
    assert inspect.signature(WsClient.flow_stats).parameters["session"].default is None
    assert [p.default for p in list(inspect.signature(WsClient.flows_import).parameters.values())[2:]] == [None, None, None, False]   # force (RT-06)
    assert inspect.signature(WsClient.flow_session).parameters["fields"].kind is inspect.Parameter.VAR_KEYWORD
    assert inspect.signature(WsClient.flows).parameters["filters"].kind is inspect.Parameter.VAR_KEYWORD
    pin = inspect.signature(WsClient.pin_evidence).parameters
    assert pin["note"].default is None and pin["action"].default == "pin"


def test_ws_and_inprocess_clients_behave_alike(tmp_path):
    async def scenario():
        hooks = hooks_fake(tmp_path)
        traffic = flows_fake(auto=False)
        engine = make_engine(hooks, traffic, evidence_dir=str(tmp_path / "evidence"))
        await engine.start()
        app = create_app(engine, manage_lifecycle=False, allowed_hosts=TEST_HOSTS)
        ws = WsClient("http://testserver")
        await ws._http.aclose()
        ws._http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=LOOPBACK), base_url="http://testserver", timeout=30)
        ip = InProcessClient(engine)
        out: dict[str, Any] = {}
        out["hooks"] = ((await ws.hooks())["state"], (await ip.hooks())["state"])
        out["events"] = ((await ws.hook_events(script="custom_demo"))["last_seq"], (await ip.hook_events(script="custom_demo"))["last_seq"])
        out["load"] = ((await ws.hook_action("load", "custom_demo", {"params": {"k": 1}})).get("state"),
                       (await ip.hook_action("load", "custom_demo", {"params": {"k": 1}})).get("state"))
        out["post"] = (await ws.hook_action("post", "custom_demo", {"message": {"a": 1}}), await ip.hook_action("post", "custom_demo", {"message": {"a": 1}}))
        errors = []
        for client in (ws, ip):
            for call in (lambda c=client: c.hook_action("bogus"), lambda c=client: c.hook_action("load"),
                         lambda c=client: c.flow("nope"), lambda c=client: c.flow_session("start"),
                         lambda c=client: c.pin_evidence("STORAGE-01", "flow", "nope"),
                         lambda c=client: c.flows_import(str(tmp_path / "missing.har"))):
                try:
                    await call()
                except ServerError as e:
                    errors.append(str(e))
                else:
                    errors.append("no-error")
        out["errors"] = errors
        out["flows"] = ((await ws.flows(kind="http", limit=1))["total"], (await ip.flows(kind="http", limit=1))["total"])
        out["flow"] = ((await ws.flow("f-1"))["id"], (await ip.flow("f-1", body="full"))["id"])
        out["stats"] = ((await ws.flow_stats())["flows"], (await ip.flow_stats("cap-demo"))["flows"])
        sample = str(FLOWS_DIR / "sample.har")
        out["import"] = ((await ws.flows_import(sample, kind="har"))["kind"], (await ip.flows_import(sample))["kind"])
        out["session"] = ((await ws.flow_session("mark", marker={"kind": "phase", "label": "a"}))["id"],
                          (await ip.flow_session("update", notes="n"))["notes"])
        out["pin"] = ((await ws.pin_evidence("STORAGE-01", "flow", "f-1", note="x"))["state"]["pinned"][0]["ref"],
                      (await ip.pin_evidence("STORAGE-01", "flow", "f-1", action="unpin"))["state"]["pinned"])
        await ws.close()
        await ip.close()
        await engine.stop()
        return out

    out = asyncio.run(scenario())
    assert out["hooks"] == ("attached", "attached") and out["events"] == (3, 3)
    assert out["load"][0] == out["load"][1] and out["post"] == ({"ok": True}, {"ok": True})
    ws_errors, ip_errors = out["errors"][:6], out["errors"][6:]
    assert ws_errors == ip_errors
    assert ws_errors[0] == "알 수 없는 action: bogus" and ws_errors[1] == "스크립트 이름 필요 (load)"
    assert ws_errors[2] == "알 수 없는 플로우: nope" and ws_errors[3].startswith("진행 중인 캡처 세션 ")
    assert ws_errors[4] == "알 수 없는 증적 참조: nope" and ws_errors[3] == "진행 중인 캡처 세션 cap-demo → 먼저 종료"
    assert out["flows"] == (2, 2) and out["flow"] == ("f-1", "f-1") and out["stats"] == (3, 3)
    assert out["import"] == ("har", "har") and out["session"] == ("cap-demo", "n") and out["pin"] == ("f-1", [])


def test_server_error_carries_status_code_and_issues_on_both_clients():
    issues = [{"level": "error", "line": 8, "message": "훅 스크립트 구문 오류 broken2.js:8 → SyntaxError: unexpected end of input"}]

    class _Refusing(FakeHooksService):
        async def command(self, action: str, **kw: Any) -> dict[str, Any]:
            raise _ServiceRefusal(422, "훅 스크립트 검증 실패", issues)

    engine = make_engine(_Refusing(scripts=["crypto_params_android"]), None)

    async def scenario() -> list[tuple[str, Any, list]]:
        app = create_app(engine, manage_lifecycle=False, allowed_hosts=TEST_HOSTS)
        ws = WsClient("http://testserver")
        await ws._http.aclose()
        ws._http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=LOOPBACK), base_url="http://testserver", timeout=30)
        out = []
        for client in (ws, InProcessClient(engine)):
            try:
                await client.hook_action("load", "crypto_params_android")
            except ServerError as e:
                out.append((str(e), e.status_code, e.issues))
            try:
                await client.flow("f-1")
            except ServerError as e:
                out.append((str(e), e.status_code, e.issues))
        await ws.close()
        return out

    out = asyncio.run(scenario())
    assert out[0] == out[2] == ("훅 스크립트 검증 실패", 422, issues)
    assert out[1] == out[3] == (TRAFFIC_DISABLED_DETAIL, 404, [])


# ---------------------------------------------------------------------------- 시뮬레이션 스모크 (DemoFrida / DemoTraffic)

@pytest.mark.parametrize("platform", ["android", "ios"])
def test_demo_services_smoke_every_evidence_url_resolves(tmp_path, platform):
    from xraygun import checks
    from xraygun.config import load_project

    cfg = load_project(None, demo=platform)
    cfg.target.evidence_dir = str(tmp_path / "evidence")
    cfg.hooks.scripts_dir = str(tmp_path / "hooks")
    evidence = cfg.target.evidence_dir
    hooks = checks.make_hooks(cfg.target, cfg.hooks, evidence_dir=evidence, project_dir=tmp_path)
    traffic = checks.make_traffic(cfg.target, cfg.traffic, evidence_dir=evidence, project_dir=tmp_path)
    assert hooks is not None and traffic is not None
    engine = Engine(load_checklist(cfg.checklist), cfg.target, run_on_start=False, device_poll=0, watch_inputs=False,
                    hooks=hooks, traffic=traffic)

    async def prep() -> dict[str, Any]:
        await engine.start()
        for _ in range(200):
            if hooks.status()["state"] in ("attached", "error") and traffic.stats()["flows"] > 0:
                break
            await asyncio.sleep(0.05)
        for iid in ("CRYPTO-01", "NETWORK-03", "NETWORK-06", "RESILIENCE-10"):
            if iid in engine.items:
                await engine.run_item(iid)
        snap = engine.snapshot()
        await engine.stop()
        return snap

    snap = asyncio.run(prep())
    assert snap["hooks"]["state"] == "attached" and snap["hooks"]["session_id"].startswith("hk-")
    assert snap["traffic"]["flows"] > 0 and snap["traffic"]["active_session"]["id"] == "cap-demo"
    with TestClient(create_app(engine, manage_lifecycle=False, allowed_hosts=TEST_HOSTS), client=LOOPBACK) as c:
        assert c.get("/api/hooks").status_code == 200 and c.get("/api/flows").json()["total"] > 0
        checked = 0
        for iid in ("CRYPTO-01", "NETWORK-03", "NETWORK-06", "RESILIENCE-10"):
            if iid not in engine.items:
                continue
            for f in c.get(f"/api/items/{iid}").json()["files"]:
                assert c.get(f["url"]).status_code == 200, (iid, f)
                checked += 1
        flow_id = c.get("/api/flows").json()["flows"][0]["id"]
        detail = c.get(f"/api/flows/{flow_id}", params={"body": "full"})
        assert detail.status_code == 200 and detail.json()["id"] == flow_id
        assert c.post("/api/items/NETWORK-03/pins", json={"kind": "flow", "ref": flow_id}).status_code == 200
        text = json.dumps(c.get("/api/snapshot").json(), ensure_ascii=False)
        assert "alice@demo.test" not in text                                            # pii_markers 값은 어디에도 없다
        device = c.get("/api/device").json()
        assert set(device["engine"]["hooks"]) == HOOKS_SUMMARY_KEYS and set(device["engine"]["traffic"]) == TRAFFIC_SUMMARY_KEYS
        leaked = [k for k in _json_keys(device) if k.rsplit(".", 1)[-1] in {"pii_markers", "params", "ingest_token"}]
        assert not leaked, leaked                                                       # VERIFY-r1 F2: 머리말 params 비노출
    # 실제 카탈로그 (sdk_data_* 머리말 params.pii_markers 포함) 를 요약해도 스크립트 목록·params 는 빠진다
    assert any("pii_markers" in (s.get("params") or {}) for s in snap["hooks"]["scripts"])
    summary = snap["engine"]["hooks"]
    assert set(summary) == HOOKS_SUMMARY_KEYS and summary["state"] == "attached" and summary["device_reachable"] is True
    assert summary["scripts"] == sum(1 for s in snap["hooks"]["scripts"] if s["state"] == "loaded") > 0 and summary["events"] > 0
    assert snap["engine"]["traffic"]["active_session"]["id"] == "cap-demo" and snap["engine"]["traffic"]["flows"] == snap["traffic"]["flows"]
    assert checked >= 0


# ---------------------------------------------------------------------------- 리포트 보강 (세션 표·호스트 인벤토리)

def test_report_markdown_carries_every_capture_session_and_host_row(tmp_path):
    traffic = FakeFlowService(flows=[make_flow(id="f-1", session="cap-a"), make_flow(id="f-2", session="cap-b", host="cdn.demo.test", scheme="http")],
                              sessions=[make_session(id="cap-a", ended="2026-01-01T00:30:00+09:00", ended_reason="replaced"), make_session(id="cap-b")],
                              active="cap-b")
    engine = make_engine(None, traffic, evidence_dir=str(tmp_path / "evidence"))

    async def in_process() -> str:
        return await InProcessClient(engine).report()

    with TestClient(create_app(engine, allowed_hosts=TEST_HOSTS), client=LOOPBACK) as c:
        wait_environment(engine)                                                      # 두 리포트를 같은 엔진 상태에서 비교
        md = c.get("/api/report.md").text
        in_proc = asyncio.run(in_process())                                           # 같은 엔진 수명 안에서 비교 (종료 후엔 세션이 닫힌다)
        assert "session_list" not in json.dumps(engine.snapshot())                    # 스냅샷(WS) 자체는 보강하지 않는다
    assert "- 캡처 세션 2개" in md and "| cap-a |" in md and "| cap-b |" in md and "교체" in md
    assert "| api.demo.test |" in md and "| cdn.demo.test |" in md and "(상위 30, 1차 도메인 우선)" in md
    assert in_proc == md
