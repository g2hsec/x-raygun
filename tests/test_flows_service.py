"""FlowService·DemoTraffic·Attributor 테스트 (DESIGN §9.2 tests/test_flows_service.py).

수집 파이프라인(derive-then-mask, 마커 인코딩, partial claims, 바이너리 추출), 워커 스레드 마스킹(큰 배치 중 루프 응답), 귀속 사다리
(세션·리스너·호스트 분류·UA·SNI·샘플러·시각 차이 보정), min_attribution, auto_session·세션 교체·미세션 경고, end_active_session,
감시 디렉터리(신규·증가 Burp 로그·미변경), WS flows 묶음, §6.6 트리거 표·flow-end, DemoTraffic 결정적 재생. 실시간 대기는 짧은 폴링뿐이다.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import asyncio
import base64
import gzip
import ipaddress
import json
import re
import shutil

import pytest
from fastapi import FastAPI, Request

from xraygun.config import TrafficConfig, demo_project
from xraygun.deviceproxy import PROBE_REQUEST
from xraygun.flows import DemoTraffic, FlowService, make_traffic
from xraygun.flows import service as SVC
from xraygun.flows.attribution import Attributor, level_for, score
from xraygun.flows.model import (
    UNSESSIONED_WARNING,
    IngestQueueFull,
    SessionConflict,
    SessionNotFound,
    SessionRequestError,
)
from xraygun.models import Target
from tests.fakes import FakeClock
from tests.fakes.flows_fakes import FakeAddonClient, body
from tests.fakes.hooks_fakes import FakeEngineBridge

FIX = ROOT / "tests" / "fixtures" / "flows"
JWT_HS = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTAwMSIsImVtYWlsIjoiYWxpY2VAZGVtby50ZXN0IiwiaWF0IjoxNzk0NTAwMDAwLCJleHAiOjE3OTQ1"
          "ODY0MDB9.c2lnbmF0dXJlLWZpeHR1cmU")
ALL_SPECS = {
    "NETWORK-01": ["flow.cleartext"], "NETWORK-03": ["flow.cleartext", "flow.tls"], "NETWORK-04": ["flow.pinning"], "NETWORK-05": ["flow.pinning"],
    "NETWORK-06": ["flow.pinning"], "AUTH-02": ["flow.session"], "AUTH-08": ["flow.session"], "PRIVACY-09": ["flow.sensitive"],
    "PRIVACY-04": ["flow.sensitive"], "RESILIENCE-14": ["flow.sensitive"], "CODE-04": ["flow.update"], "PRIVACY-07": ["flow.hosts"],
    "PRIVACY-14": ["flow.hosts"], "CODE-09": ["flow.hosts"],
}


def bridge_with(specs: dict[str, list[str]] | None = None, platform: str = "android") -> FakeEngineBridge:
    items = {iid: {"checks": [{"name": n} for n in names]} for iid, names in (specs if specs is not None else ALL_SPECS).items()}
    return FakeEngineBridge(items, platform=platform)


def make_service(tmp_path: Path, *, clock: FakeClock | None = None, **cfg) -> FlowService:
    cfg.setdefault("first_party_hosts", ["*.example.test"])
    config = TrafficConfig(enabled=True, **cfg)
    target = Target(platform="android", package="com.example.app", device="emulator-5554", evidence_dir=str(tmp_path / "evidence"))
    return FlowService(target, config, evidence_dir=str(tmp_path / "evidence"), project_dir=str(tmp_path), clock=clock or FakeClock(),
                       tick_interval=0.01)


async def start(svc: FlowService, bridge: FakeEngineBridge | None = None) -> tuple[asyncio.Task, FakeEngineBridge]:
    bridge = bridge or bridge_with()
    task = asyncio.create_task(svc.run(bridge))
    for _ in range(200):
        await asyncio.sleep(0.005)
        if svc._started and svc._queue is not None and (not svc.config.auto_session or svc.store.active_session() is not None):
            break
    return task, bridge


async def drain(svc: FlowService) -> None:
    for _ in range(400):
        if svc._queue is None or (svc._queue.empty() and svc._queue._unfinished_tasks == 0):  # noqa: SLF001
            return
        await asyncio.sleep(0.005)


async def shutdown(svc: FlowService, task: asyncio.Task) -> None:
    svc.end_active_session("server-stop")
    await svc.stop()
    await asyncio.wait_for(task, 2.0)


addon = FakeAddonClient()


# --- 수집 파이프라인 ----------------------------------------------------------------------

async def test_ingest_derive_then_mask_markers_claims_and_binary(tmp_path):
    svc = make_service(tmp_path, pii_markers=["alice@demo.test", "홍길동테스트"], mask_mode="partial")
    task, bridge = await start(svc)
    b64_marker = base64.b64encode(b'{"user": "alice@demo.test", "plan": "gold"}').decode()
    events = [
        addon.response("https://api.example.test/v1/me?q=alice%40demo.test", req_headers=[["authorization", f"Bearer {JWT_HS}"]],
                       flow_id="p1", req_body=body("contact=alice%40demo.test&x=1", content_type="application/x-www-form-urlencoded")),
        addon.response("https://api.example.test/v1/profile", method="POST", flow_id="p2",
                       req_body=body(json.dumps({"name": "홍길동테스트", "blob": b64_marker}, ensure_ascii=True))),
        addon.response("https://api.example.test/v1/upload", method="POST", flow_id="p3",
                       req_body=body(b"\x00\x01\x02 contact=alice@demo.test \x00 rrn 900101-1234567 \x00", content_type="application/octet-stream",
                                     binary=True)),
    ]
    report = await svc.ingest({"schema": "xraygun.flow/1", "events": events + ["bad"]}, source_ip="127.0.0.1")
    assert report.accepted == 3 and report.rejected == [{"index": 3, "reason": "이벤트 형식 오류 (JSON 객체 아님)"}]
    assert report.session == svc.store.active_session().id
    await drain(svc)
    flows = {f.request["path"].split("?")[0]: f for f in svc.snapshot_for(None, 0.0, True)}
    me = flows["/v1/me"]
    assert me.jwt[0]["alg"] == "HS256" and me.jwt[0]["exp"] == 1794586400 and me.jwt[0]["age_hours"] == 24.0
    assert me.request["headers"][0] == ["authorization", "Bearer <masked:%d>" % len(JWT_HS)]
    assert "alice" not in me.jwt[0]["claims_text"] and "<marker:1>" in me.jwt[0]["claims_text"]            # partial: claims 도 마스킹
    assert {"marker:1", "marker:1 (urlencoded)"} <= set(me.markers) and "<marker:1>" in me.request["url"]      # 쿼리는 애드온이 디코딩해 전달
    profile = flows["/v1/profile"]
    assert set(profile.markers) >= {"marker:2 (json-escaped)", "marker:1 (base64)"}
    upload = flows["/v1/upload"]
    assert upload.request["body"]["preview"].startswith("<binary ") and any(h.endswith("(binary 추출)") for h in upload.sensitive_hits)
    blob = json.dumps([f.to_dict() for f in flows.values()], ensure_ascii=False)
    assert "alice@demo.test" not in blob and "홍길동테스트" not in blob and "900101-1234567" not in blob and JWT_HS not in blob
    await shutdown(svc, task)


async def test_default_ingest_stores_raw_values_and_keeps_derived_facts(tmp_path):
    """기본 mask_mode(off): 전송 측 원문을 그대로 저장하고, 마커·태그·JWT 는 계속 뽑는다. 전송 측이 가린 값은 받은 형태로 둔다."""
    svc = make_service(tmp_path, pii_markers=["alice@demo.test"])
    task, _bridge = await start(svc)
    login = json.dumps({"email": "alice@demo.test", "password": "hunter2"})
    masked = addon.response("https://api.example.test/v1/masked?access_token=<masked:16>", req_headers=[["authorization", "Bearer <masked:40>"]], flow_id="r2")
    masked["derived"] = {"mask_mode": "full", "jwt": [{"where": "authorization", "alg": "none", "exp": None, "signed": False}], "token_params": ["access_token"]}
    await svc.ingest([addon.response("https://api.example.test/v1/login?access_token=tok-0123456789", method="POST", flow_id="r1",
                                     req_headers=[["authorization", f"Bearer {JWT_HS}"]], req_body=body(login)), masked])
    await drain(svc)
    raw, sent_masked = (next(f for f in svc.snapshot_for(None, 0.0, True) if f.request["path"].startswith(p)) for p in ("/v1/login", "/v1/masked"))
    assert raw.mask_mode == "off" and raw.request["headers"] == [["authorization", f"Bearer {JWT_HS}"]] and raw.request["body"]["preview"] == login
    assert raw.request["path"] == "/v1/login?access_token=tok-0123456789" and svc.store.body(raw.id, "request") == login
    assert {"token_in_url", "marker", "jwt", "pii"} <= set(raw.tags) and raw.markers[0].startswith("marker:1") and raw.extra["url_secret_params"] == ["access_token"]
    assert any(h.startswith("[비밀번호] 요청 본문: ") and "hunter2" in h for h in raw.sensitive_hits)
    assert sent_masked.request["headers"] == [["authorization", "Bearer <masked:40>"]] and {"token_in_url", "jwt_alg_none"} <= set(sent_masked.tags)
    await shutdown(svc, task)


@pytest.mark.parametrize("mode", ["off", "full"])
@pytest.mark.parametrize("host", ["[bad", "a]b", "ex\u2100mple.test", "[api.example.test:99999]"])
async def test_a_flow_with_an_unparsable_host_is_stored_and_judged(tmp_path, host, mode):
    """Host 헤더가 잘못된 요청의 URL 은 urlsplit 이 거부한다. 원문으로 받아도 플로우를 버리지 않고 쿼리의 토큰·사용자 정보까지 판정한다."""
    svc = make_service(tmp_path, pii_markers=["alice@demo.test"], mask_mode=mode)
    task, _bridge = await start(svc)
    event = addon.response("https://api.example.test/v1/me?access_token=tok-0123456789&who=alice%40demo.test", flow_id="h1")
    raw = f"https://user:pw-secret@{host}/v1/me?access_token=tok-0123456789&who=alice%40demo.test"
    event["request"].update(pretty_host=host, host_header=host, url=raw, pretty_url=raw)
    await svc.ingest([event])
    await drain(svc)
    assert svc.store.invalid == 0
    [flow] = svc.snapshot_for(None, 0.0, True)
    assert "token_in_url" in flow.tags and "marker" in flow.tags and flow.request["path"].startswith("/v1/me?")
    if mode == "off":
        assert flow.request["url"] == raw
    else:
        assert not [s for s in ("pw-secret", "tok-0123", "alice") if s in json.dumps(flow.to_dict(), ensure_ascii=False)], flow.request
    await shutdown(svc, task)


async def test_masking_runs_in_worker_thread_and_loop_stays_responsive(tmp_path):
    """500개 256 KiB 본문의 마스킹이 수집 워커 스레드에서 돌아 이벤트 루프 지연이 50 ms 미만. 측정 구간 앞에서 순환 GC 를 끝내고 기존 객체를
    고정(gc.freeze)한다: 앞선 시험들이 쌓은 객체의 전체(2세대) GC 가 구간 안 워커 스레드에서 시작되면 GIL 을 약 90 ms 점유해(Python 3.10.20 전체
    실행에서 측정) 서비스와 무관하게 실패했다 (P13 R11)."""
    import gc

    svc = make_service(tmp_path, body_limit=8192, max_flows=1000, persist=False)
    task, _bridge = await start(svc)
    text = (json.dumps({"rows": [{"id": i, "name": f"user {i}", "token": "abc" * 5} for i in range(4000)]}) * 3)[: 256 * 1024]
    events = [addon.response(f"https://api.example.test/v1/big/{i}", flow_id=f"big{i}", resp_body=body(text)) for i in range(500)]
    lags: list[float] = []
    done = asyncio.Event()

    async def ping() -> None:
        loop = asyncio.get_running_loop()
        while not done.is_set():
            t0 = loop.time()
            await asyncio.sleep(0.005)
            lags.append(loop.time() - t0 - 0.005)

    gc.collect()
    gc.freeze()
    try:
        pinger = asyncio.create_task(ping())
        await svc.ingest(events)
        await drain(svc)
        done.set()
        await pinger
    finally:
        gc.unfreeze()
    assert svc.store.stats()["flows"] == 500 and len(lags) > 5
    assert max(lags) < 0.05, max(lags)
    await shutdown(svc, task)


async def test_ingest_queue_full_and_inline_processing_before_run(tmp_path):
    svc = make_service(tmp_path)
    report = await svc.ingest([addon.response("https://api.example.test/inline", flow_id="i1")])    # run() 전: 즉시 처리
    assert report.accepted == 1 and svc.store.stats()["flows"] == 1 and svc.received_any
    svc._queue = asyncio.Queue(maxsize=1)
    svc._started = True
    await svc.ingest([addon.response("https://api.example.test/q1", flow_id="q1")])
    with pytest.raises(IngestQueueFull) as full:
        await svc.ingest([addon.response("https://api.example.test/q2", flow_id="q2")])
    assert full.value.status_code == 429 and str(full.value) == "수집 대기열 포화 → 애드온 배치 간격 증가"
    empty = await svc.ingest([{"event": "nope"}])
    assert empty.accepted == 0 and empty.rejected[0]["reason"] == "알 수 없는 이벤트: nope"


async def test_ignore_hosts_tls_ok_per_session_and_invalid_counts(tmp_path, monkeypatch):
    svc = make_service(tmp_path, ignore_hosts=["*.ignored.test"])
    task, _bridge = await start(svc)
    first = svc.store.active_session().id
    real = SVC.normalize_event

    def flaky(evt):
        if evt.get("flow_id") == "boom":
            raise ValueError("형식 오류")
        return real(evt)

    monkeypatch.setattr(SVC, "normalize_event", flaky)
    await svc.ingest([addon.response("https://x.ignored.test/a", flow_id="ig1"), addon.tls_established("api.example.test"),
                      addon.response("https://api.example.test/boom", flow_id="boom")])
    await drain(svc)
    assert svc.store.stats()["flows"] == 1 and svc.store.invalid == 1
    await svc.session_action("start", name="2단계", ca_trust="none")
    await svc.ingest([addon.tls_established("api.example.test")])
    await drain(svc)
    tls_ok = [f for f in svc.snapshot_for(None, 0.0, True) if f.kind == "tls_ok"]
    assert {f.session for f in tls_ok} == {first, svc.store.active_session().id}           # 세션마다 별도 카운터
    await shutdown(svc, task)


# --- 귀속 사다리 ---------------------------------------------------------------------------

def test_attribution_ladder_signals_and_skew_correction():
    att = Attributor(app="com.example.demoapp", listener="127.0.0.1:8080", skew_ms=1500, ignore_hosts=["*.ignored.test"])
    req = {"host": "api.example.test", "port": 443, "headers": [["user-agent", "DemoApp/3.2.0 (Android 14)"]]}
    flow = {"ts": 1000.0, "request": req, "client": {"ip": "127.0.0.1", "sni": "api.example.test"}, "server": {"host": "api.example.test"},
            "source": {"listener": "127.0.0.1:8080"}}
    strong = att.attribute(flow, in_session=True, host_class="first_party")
    assert strong["level"] == "strong" and strong["score"] == 0.8
    assert {"session", "listener", "client_ip", "host_class:first_party", "ua:app"} <= set(strong["methods"])
    assert att.attribute(flow, in_session=True, host_class="unknown")["level"] == "probable"
    assert att.attribute(flow, in_session=False, host_class="first_party")["level"] == "weak"
    assert att.attribute(flow, in_session=True, host_class="os_noise")["level"] == "excluded"
    ignored = dict(flow, request=dict(req, host="x.ignored.test"))
    assert att.attribute(ignored, in_session=True, host_class="unknown")["level"] == "excluded"
    tls = {"ts": 1000.0, "request": None, "client": {"sni": "pinned.example.test"}, "server": {"host": "pinned.example.test"}}
    assert "sni" in att.attribute(tls, in_session=True, host_class="first_party")["methods"]
    att.add_sample(999.0, "com.other.app")
    att.add_sample(1001.0, "com.other.app")
    assert att.sampler_active and att.attribute(flow, in_session=True, host_class="first_party")["level"] == "excluded"
    att.add_sample(1000.5, "com.example.demoapp")
    fg = att.attribute(flow, in_session=True, host_class="first_party")
    assert fg["level"] == "strong" and "foreground" in fg["methods"] and fg["foreground_app"] == "com.example.demoapp"
    # 후킹 접속 이벤트(기기 시각 ms) → host_ts = (device_ms - skew_ms) / 1000 으로 보정 후 ±2초 조인 → strong (호스트·시각 일치, 연결 단위 아님)
    att.add_hook_connect(1000.0 * 1000 + 1500, "api.example.test", 443)
    joined = att.attribute(flow, in_session=True, host_class="unknown")
    assert joined["level"] == "strong" and joined["score"] == 0.8 and "hook_connect" in joined["methods"]
    assert joined["hook_match"]["target"] == "api.example.test:443" and joined["hook_match"]["delta_ms"] == 0
    att.set_skew(0)
    att.clear()
    att.add_hook_connect(1000.0 * 1000 + 9000, "api.example.test", 443)            # 보정 없으면 9초 차 → 조인 실패
    assert att.attribute(flow, in_session=True, host_class="first_party")["level"] == "strong"
    assert att.foreground_apps(1000.0) == [] and not att.hook_connect_match(1000.0, "api.example.test")
    assert score("probable") == 0.6 and level_for(0.85) == "strong" and level_for(0.05) == "excluded"
    nobody = Attributor(app="")
    assert "ua:app" not in nobody.attribute(flow, in_session=True, host_class="first_party")["methods"]


async def test_min_attribution_filters_snapshots_and_classification(tmp_path):
    svc = make_service(tmp_path, auto_session=False)
    task, _bridge = await start(svc)
    await svc.ingest([addon.response("https://api.example.test/a", flow_id="u1"),
                      addon.response("https://connectivitycheck.gstatic.com/generate_204", flow_id="u2", status=204)])
    await drain(svc)
    flows = svc.snapshot_for(None, 0.0, True)
    assert {f.attribution["level"] for f in flows} == {"weak", "excluded"} and all(f.session is None for f in flows)
    assert svc.snapshot_for(None, svc.config.min_attribution) == []
    assert svc.host_class("api.example.test") == "first_party" and svc.host_class("app-measurement.com") == "third_party_sdk"
    assert svc.host_class("203.0.113.9") == "ip_literal" and svc.host_class("connectivitycheck.gstatic.com") == "os_noise"
    assert svc.first_party_hosts() == (["*.example.test"], "config")
    await shutdown(svc, task)


# --- 세션 ---------------------------------------------------------------------------------

async def test_auto_session_replacement_and_session_actions(tmp_path):
    svc = make_service(tmp_path)
    task, bridge = await start(svc)
    auto = svc.store.active_session()
    assert auto.auto and auto.name == "자동 시작" and auto.ca_trust == "unknown" and auto.platform == "android"
    assert not svc.operator_session_started
    started = await svc.session_action("start", name="1단계 CA 미설치", ca_trust="none", tweaks=["ssl-kill-switch"], transport="wifi")
    assert started["ca_trust"] == "none" and started["proxy"]["transport"] == "wifi" and svc.operator_session_started
    assert svc.store.get_session(auto.id).ended_reason == "replaced"
    with pytest.raises(SessionConflict):
        await svc.session_action("start", name="중복")
    with pytest.raises(SessionRequestError) as auto_trust:
        await svc.session_action("update", ca_trust="auto")
    assert str(auto_trust.value) == "ca_trust auto 는 CLI 가 xraygun ca check 결과로 해석 → system|user|none|unknown 지정"
    with pytest.raises(SessionRequestError, match="ca_trust 는"):
        await svc.session_action("update", ca_trust="partial")
    updated = await svc.session_action("update", ca_trust="user", tls_floor_lowered=True)
    assert updated["ca_trust"] == "user" and updated["tls_floor_lowered"] is True
    marked = await svc.session_action("mark", marker={"kind": "phase", "label": "로그인 이후"})
    assert marked["markers"][-1]["label"] == "로그인 이후"
    with pytest.raises(SessionRequestError, match="알 수 없는 action: jump"):
        await svc.session_action("jump")
    with pytest.raises(SessionRequestError, match="resume 은 id 필요"):
        await svc.session_action("resume")
    stopped = await svc.session_action("stop")
    assert stopped["ended_reason"] == "operator"
    assert {(t[0], t[2]) for t in bridge.triggers} >= {("NETWORK-03", "flow-end"), ("AUTH-02", "flow-end"), ("CODE-09", "flow-end")}
    assert all(t[2] == "flow-end" for t in bridge.triggers)
    with pytest.raises(SessionConflict, match="진행 중인 캡처 세션 없음"):
        await svc.session_action("stop")
    with pytest.raises(SessionNotFound):
        await svc.session_action("resume", id="cap-20200101-000000")
    resumed = await svc.session_action("resume", id=stopped["id"])
    assert resumed["ended"] is None
    await shutdown(svc, task)
    assert svc.store.get_session(stopped["id"]).ended_reason == "server-stop"
    assert any("flow-end" == t[2] for t in bridge.triggers)


async def test_unsessioned_warning_logged_once_per_five_minutes(tmp_path):
    clock = FakeClock()
    svc = make_service(tmp_path, clock=clock, auto_session=False)
    task, bridge = await start(svc)
    # U2: 활성 세션이 없으면 플로우 수신 전에도 배너 문구 (대시보드·TUI 가 '세션 없음' 상태를 보인다); 주기 경고 로그는 미세션 플로우 수신 후에만
    assert svc.store.active_session() is None and svc.stats()["warning"] == UNSESSIONED_WARNING and svc.status()["warning"] == UNSESSIONED_WARNING
    svc._tick()
    await asyncio.sleep(0.01)
    assert not [m for lv, m, _i, cat in bridge.logs if m == UNSESSIONED_WARNING]
    await svc.ingest([addon.response("https://api.example.test/unsessioned", flow_id="w1")])
    await drain(svc)
    assert svc.stats()["warning"] == UNSESSIONED_WARNING == "캡처 세션 없음 → xraygun flows session start"
    assert svc.stats()["unsessioned"] == 1
    svc._tick()
    clock.advance(100)
    svc._tick()
    clock.advance(201)
    svc._tick()
    await asyncio.sleep(0.01)
    warnings = [m for lv, m, _i, cat in bridge.logs if m == UNSESSIONED_WARNING]
    assert len(warnings) == 2 and all(cat == "flow" for _lv, m, _i, cat in bridge.logs)
    await svc.session_action("start", name="세션")
    assert svc.stats()["warning"] is None
    await shutdown(svc, task)


async def test_end_active_session_server_stop(tmp_path):
    svc = make_service(tmp_path)
    task, bridge = await start(svc)
    sess = svc.store.active_session()
    ended = svc.end_active_session("server-stop")
    assert ended.id == sess.id and ended.ended_reason == "server-stop" and svc.end_active_session("server-stop") is None
    assert {t[0] for t in bridge.triggers} == set(ALL_SPECS) and {t[2] for t in bridge.triggers} == {"flow-end"}
    await svc.stop()
    await asyncio.wait_for(task, 2.0)
    await svc.stop()                                                     # 멱등


# --- 트리거 표 ------------------------------------------------------------------------------

async def test_trigger_table_coalesces_declared_specs_for_five_seconds(tmp_path):
    clock = FakeClock()
    declared = dict(ALL_SPECS)
    declared.pop("PRIVACY-14")
    svc = make_service(tmp_path, clock=clock, pii_markers=["alice@demo.test"], tracker_list=None)
    task, bridge = await start(svc, bridge_with(declared))
    ts = clock.now()
    await svc.ingest([
        addon.response("http://cdn.example.test/config.json", flow_id="t1", ts=ts, client_tls=None),
        addon.response("https://api.example.test/v1/me?access_token=abcdefghijklmnop", flow_id="t2", ts=ts),
        addon.response("https://api.example.test/v1/me", flow_id="t3", ts=ts, req_body=body("email=alice%40demo.test", content_type="application/x-www-form-urlencoded")),
        addon.tls_established("legacy.example.test", version="TLSv1", ts=ts),
        addon.response("https://api.example.test/v1/app/config?version=3.2.0", flow_id="t4", ts=ts,
                       resp_body=body(json.dumps({"min_version": "3.0.0", "force_update": False}))),
        addon.tls_failed("pinned.example.test", ts=ts),
    ])
    await drain(svc)
    assert bridge.triggers == []
    clock.advance(4.9)
    svc._tick()
    assert bridge.triggers == []
    clock.advance(0.2)
    svc._tick()
    fired = {item: (names, by) for item, names, by in bridge.triggers}
    assert fired["NETWORK-03"] == ({"flow.cleartext", "flow.tls"}, "flow") and fired["NETWORK-01"] == ({"flow.cleartext"}, "flow")
    assert fired["AUTH-02"][0] == {"flow.session"} and fired["AUTH-08"][0] == {"flow.session"}
    assert fired["PRIVACY-09"][0] == {"flow.sensitive"} and fired["PRIVACY-04"][0] == {"flow.sensitive"}
    assert fired["RESILIENCE-14"][0] == {"flow.sensitive"} and fired["CODE-04"][0] == {"flow.update"}
    assert {fired[i][0] == {"flow.pinning"} for i in ("NETWORK-04", "NETWORK-05", "NETWORK-06")} == {True}
    assert fired["PRIVACY-07"][0] == {"flow.hosts"} and fired["CODE-09"][0] == {"flow.hosts"}
    assert "PRIVACY-14" not in fired and "NETWORK-02" not in fired              # 선언되지 않은 (항목, 스펙)은 제외
    assert len(bridge.triggers) == len(fired)                                    # 항목당 1회로 모음
    bridge.triggers.clear()
    await svc.ingest([addon.response("https://api.example.test/v1/me", flow_id="t5", ts=ts + 1)])   # 같은 세션의 기존 호스트
    await drain(svc)
    clock.advance(6)
    svc._tick()
    assert {t[0] for t in bridge.triggers} <= {"NETWORK-04", "NETWORK-05", "NETWORK-06"}
    svc.reset_item("NETWORK-04")
    await shutdown(svc, task)


async def test_ws_flows_events_are_batched(tmp_path):
    clock = FakeClock()
    svc = make_service(tmp_path, clock=clock)
    task, bridge = await start(svc)
    for _ in range(400):          # 첫 이벤트는 서비스가 준비된 뒤에 보낸다
        if bridge.events_of("flows"):
            break
        await asyncio.sleep(0.005)
    initial = bridge.events_of("flows")
    assert initial and initial[0]["added"] == [] and set(initial[0]["stats"]) == {"flows", "hosts", "tls_failed", "cleartext", "sensitive",
                                                                                "active_session", "last_ts", "unsessioned", "warning"}
    await svc.ingest([addon.response(f"https://api.example.test/w/{i}", flow_id=f"w{i}") for i in range(120)])
    await drain(svc)
    before = len(bridge.events_of("flows"))
    svc._tick()
    assert len(bridge.events_of("flows")) == before                            # 500 ms 전
    clock.advance(0.6)
    svc._tick()
    await asyncio.sleep(0.01)
    events = bridge.events_of("flows")
    assert len(events) == before + 1
    latest = events[-1]
    assert len(latest["added"]) == 50 and latest["stats"]["flows"] == 120 and latest["added"][-1]["path"] == "/w/119"
    assert set(latest["added"][0]) >= {"id", "ts", "kind", "method", "scheme", "host", "port", "path", "status", "attr", "score", "tags", "source_tool"}
    clock.advance(1)
    svc._tick()
    assert len(bridge.events_of("flows")) == before + 1                        # 새 행 없으면 발행 없음
    await shutdown(svc, task)


# --- 감시 디렉터리 ----------------------------------------------------------------------------

async def test_watch_dir_imports_new_files_once_and_tails_burp_logs(tmp_path):
    clock = FakeClock()
    watch = tmp_path / "exports"
    watch.mkdir()
    svc = make_service(tmp_path, clock=clock, watch_dir=str(watch))
    shutil.copy(FIX / "sample.har", watch / "capture.har")
    assert await svc._scan_watch_dir() == []                                     # 처음 본 파일: 정지 시간 측정 시작
    clock.advance(1.0)
    assert await svc._scan_watch_dir() == []                                     # 3초 정지 전
    clock.advance(2.5)
    reports = await svc._scan_watch_dir()
    assert [r.imported for r in reports] == [4]
    clock.advance(5)
    assert await svc._scan_watch_dir() == []                                     # 변경 없음 → 재가져오기 없음
    import re
    requests_text = (FIX / "burp_log_requests.txt").read_text(encoding="utf-8")
    blocks = [b for b in re.split(r"(?m)(?=^={54}\n\d)", requests_text) if b.strip()]       # 머리글 블록 경계
    assert len(blocks) == 3
    req = watch / "proxy_requests.txt"
    req.write_text("".join(blocks[:2]), encoding="utf-8")
    shutil.copy(FIX / "burp_log_responses.txt", watch / "proxy_responses.txt")
    await svc._scan_watch_dir()
    clock.advance(3.5)
    reports = await svc._scan_watch_dir()
    assert [(r.kind, r.imported) for r in reports] == [("burp_log", 2)]
    record = svc.store.import_record(str(req.resolve()))
    assert record["offset"] > 0 and record["request_index"] == 2
    with open(req, "a", encoding="utf-8") as fo:
        fo.write("".join(blocks[2:]))
    with open(watch / "proxy_responses.txt", "a", encoding="utf-8") as fo:
        fo.write("=" * 54 + "\n00:00:05  https://api.example.test:443  [203.0.113.10]\n" + "=" * 54
                 + "\nHTTP/1.1 204 No Content\n\n" + "=" * 54 + "\n\n\n")
    await svc._scan_watch_dir()
    clock.advance(3.5)
    reports = await svc._scan_watch_dir()
    assert [(r.kind, r.imported) for r in reports] == [("burp_log", 1)]
    feed = [f for f in svc.snapshot_for(None, 0.0, True) if (f.request or {}).get("path") == "/v1/feed"]
    assert feed and feed[0].response["status"] == 204
    (watch / "notes.txt").write_text("nothing to import", encoding="utf-8")
    await svc._scan_watch_dir()
    clock.advance(3.5)
    await svc._scan_watch_dir()
    assert any("형식 판별 불가" in m for _lv, m in svc.logs)
    imports = json.loads((tmp_path / "evidence" / "flows" / "imports.json").read_text(encoding="utf-8"))
    assert imports["schema"] == "xraygun.imports/1" and str((watch / "capture.har").resolve()) in imports["files"]


# --- 조회·보조 ---------------------------------------------------------------------------------

@pytest.mark.parametrize("cfg,tail", [({}, '"password": "hunter2"}'), ({"mask_mode": "full"}, '"password": "<masked:7>"}')], ids=["default", "full"])
async def test_get_full_body_query_status_and_import_scope(tmp_path, cfg, tail):
    svc = make_service(tmp_path, body_preview=16, import_dirs=[str(tmp_path / "imports")], **cfg)
    task, _bridge = await start(svc)
    payload = json.dumps({"items": list(range(50)), "password": "hunter2"})
    await svc.ingest([addon.response("https://api.example.test/v1/list", flow_id="g1", resp_body=body(payload))])
    await drain(svc)
    total, rows = svc.query(host="api.example.test", limit=1000)
    assert total == 1 and rows[0]["path"] == "/v1/list"
    preview = svc.get(rows[0]["id"])
    assert len(preview.response["body"]["preview"]) == 16 and "text" not in preview.response["body"]
    full = svc.get(rows[0]["id"], body="full")
    assert full.response["body"]["text"].startswith('{"items": [0, 1') and full.response["body"]["text"].endswith(tail)
    assert svc.get("f-missing") is None
    status = svc.status()
    for key in ("enabled", "description", "flows", "warning", "unsessioned", "first_party_hosts", "first_party_source", "received_any",
                "operator_session_started", "ca_trust", "queue", "active_session"):
        assert key in status, key
    assert status["description"] == "mitmproxy 127.0.0.1:8080 · USB(adb reverse)" and status["received_any"] is True
    assert svc.hosts()[0]["host"] == "api.example.test" and svc.sessions()[0].auto
    assert svc.import_allowed(tmp_path / "evidence" / "x.har") and svc.import_allowed(tmp_path / "imports" / "a.har")
    assert svc.import_allowed(tmp_path / "project.har") and not svc.import_allowed("/etc/passwd")
    await shutdown(svc, task)


async def test_foreground_sampler_with_fake_adb(tmp_path):
    dumpsys = "  mResumedActivity: ActivityRecord{1a2b u0 com.example.app/.MainActivity t12}\n  topResumedActivity=ActivityRecord{x}"

    class Adb:
        calls = 0

        def shell(self, cmd, timeout=20):
            Adb.calls += 1
            assert cmd == "dumpsys activity activities"
            return dumpsys

    assert SVC.parse_foreground(dumpsys) == "com.example.app" and SVC.parse_foreground("nothing") is None
    clock = FakeClock()
    svc = make_service(tmp_path, clock=clock, foreground_sampler=True)
    svc.adb = Adb()
    task, _bridge = await start(svc)
    svc._maybe_sample(clock.monotonic() + 10)
    for _ in range(100):
        if svc.attributor.sampler_active:
            break
        await asyncio.sleep(0.005)
    assert svc.attributor.foreground_apps(clock.now()) == ["com.example.app"] and Adb.calls == 1
    await svc.on_device(False)
    svc._maybe_sample(clock.monotonic() + 20)
    assert Adb.calls == 1
    await shutdown(svc, task)
    ios = FlowService(Target(platform="ios", package="com.example.app", device="00008030"), TrafficConfig(enabled=True, foreground_sampler=True),
                      evidence_dir=str(tmp_path / "ios"), clock=clock)
    ios.store.start_session(name="ios")
    ios._maybe_sample(100.0)
    assert any("iOS 전면 앱 샘플링은 후킹 서비스 연동 필요" in m for _lv, m in ios.logs)


async def test_bypass_intervals_and_skew_warning(tmp_path):
    clock = FakeClock()
    svc = make_service(tmp_path, clock=clock)
    bridge = bridge_with()
    task, bridge = await start(svc, bridge)
    bridge.bypass = ["bypass_pinning_android"]
    svc._poll_bypass()
    clock.advance(10)
    await svc.ingest([addon.response("https://api.example.test/during", flow_id="b1", ts=clock.now())])
    await drain(svc)
    bridge.bypass = []
    svc._poll_bypass()
    intervals = svc.bypass_intervals()
    assert intervals and intervals[0][2] == "bypass_pinning_android" and intervals[0][1] is not None
    during = svc.snapshot_for(None, 0.0, True)[0]
    assert during.bypass_active == ["bypass_pinning_android"]
    assert SVC.pin_bypass_name("BYPASS_PINNING_ios") and SVC.pin_bypass_name("frida-multiple-unpinning") and not SVC.pin_bypass_name("root_bypass")
    bridge.hook_skew_ms = lambda: 4200
    svc._poll_skew()
    svc._poll_skew()
    await asyncio.sleep(0.01)
    assert [m for _lv, m, _i, _c in bridge.logs].count("기기·호스트 시각 차이 4.2초 → 귀속 창 보정 적용") == 1
    assert svc.attributor.skew_ms == 4200
    await shutdown(svc, task)


async def test_static_hosts_and_declared_domains_from_engine_states(tmp_path):
    from types import SimpleNamespace
    svc = make_service(tmp_path, first_party_hosts=[])
    states = {
        "NETWORK-01": SimpleNamespace(results={"source.grep": {"evidence": ["src/Api.java:12: \"https://api.static.test/v1\"",
                                                                            "res/xml/a.xml: http://schemas.android.com/apk/res"]}}),
        "NETWORK-02": SimpleNamespace(results={"ios.plist_ats": {"data": {"exception_domains": ["legacy.static.test"]}}}),
        "NETWORK-05": SimpleNamespace(results={"manifest.nsc": {"evidence": ["domain-config: domain=cdn.static.test (includeSubdomains)"]}}),
        "PRIVACY-10": SimpleNamespace(results={"ios.privacy_manifest": {"data": {"tracking_domains": ["tracker.example.test"]}}}),
    }
    bridge = bridge_with()
    bridge._states = states
    svc.bridge = bridge
    svc._refresh_static(force=True)
    assert svc.first_party_hosts() == (["api.static.test", "cdn.static.test", "legacy.static.test"], "static")
    assert svc.classify("cdn.static.test") == ("app_static", "static") and svc.declared_tracking_domains() == ["tracker.example.test"]
    svc.target.api_hosts = ["api.example.test"]
    assert svc.first_party_hosts() == (["api.example.test"], "api_hosts") and svc.classify("api.example.test") == ("first_party", "api_hosts")


# --- 팩토리·시뮬레이션 ------------------------------------------------------------------------------

def test_make_traffic_branches(tmp_path):
    target = Target(platform="android", package="com.example.app", device="emulator-5554", evidence_dir=str(tmp_path))
    assert make_traffic(target, TrafficConfig(enabled=False), evidence_dir=str(tmp_path)) is None
    assert make_traffic(target, None) is None
    real = make_traffic(target, TrafficConfig(enabled=True), evidence_dir=str(tmp_path), project_dir=str(tmp_path))
    assert type(real) is FlowService and real.evidence_dir == str(tmp_path) and real.project_dir == str(tmp_path)
    demo_target = Target(platform="ios", package="com.example.demoapp", device="demo", evidence_dir=str(tmp_path / "d"))
    demo = make_traffic(demo_target, TrafficConfig(enabled=True))
    assert isinstance(demo, DemoTraffic) and demo.evidence_dir == str(tmp_path / "d") and demo.har_path().name == "ios.har"


async def run_demo(tmp_path: Path, platform: str, clock: FakeClock, mask_mode: str | None = None) -> tuple[DemoTraffic, asyncio.Task, FakeEngineBridge]:
    cfg = demo_project(platform)
    if mask_mode is not None:
        cfg.traffic.mask_mode = mask_mode
    cfg.target.evidence_dir = str(tmp_path / platform)
    svc = make_traffic(cfg.target, cfg.traffic, evidence_dir=str(tmp_path / platform), clock=clock, tick_interval=0.01)
    bridge = bridge_with(platform=platform)
    task = asyncio.create_task(svc.run(bridge))
    for _ in range(400):
        await asyncio.sleep(0.005)
        if svc._last_demo_tick is not None:
            break
    return svc, task, bridge


@pytest.mark.parametrize("platform,har_entries", [("android", 24), ("ios", 25)])
async def test_demo_traffic_deterministic_replay(tmp_path, platform, har_entries):
    clock_a, clock_b = FakeClock(), FakeClock()
    svc_a, task_a, bridge = await run_demo(tmp_path / "a", platform, clock_a)
    svc_b, task_b, _ = await run_demo(tmp_path / "b", platform, clock_b)
    assert svc_a.demo_import_report.imported == har_entries and svc_a.demo_import_report.invalid == 0
    sess = svc_a.store.active_session()
    assert (sess.id, sess.ca_trust, sess.tls_floor_lowered, sess.auto) == ("cap-demo", "system", True, False)
    ids_a = sorted(f.id for f in svc_a.snapshot_for(None, 0.0, True))
    ids_b = sorted(f.id for f in svc_b.snapshot_for(None, 0.0, True))
    assert ids_a == ids_b and len(ids_a) == har_entries + 6 - 0
    kinds = {f.kind for f in svc_a.snapshot_for(None, 0.0, True)}
    assert kinds == {"http", "websocket", "tls_failed", "tls_ok", "tcp"}
    tcp = [f for f in svc_a.snapshot_for(None, 0.0, True) if f.kind == "tcp"][0]
    assert tcp.host == "telemetry.demo.test" and "cleartext" in tcp.tags and tcp.extra["messages"] == 4
    legacy = [f for f in svc_a.snapshot_for(None, 0.0, True) if f.host == "legacy.demo.test"][0]
    assert "tls_legacy" in legacy.tags
    assert all(f.source["tool"] == "xraygun-demo" for f in svc_a.snapshot_for(None, 0.0, True))
    before = svc_a.store.stats()["flows"]
    clock_a.advance(20.0)
    svc_a._tick()
    for _ in range(200):
        await asyncio.sleep(0.005)
        if not svc_a._demo_busy:
            break
    assert svc_a.demo_ticks == 1 and svc_a.store.stats()["flows"] >= before + 1
    feed = [f for f in svc_a.snapshot_for("cap-demo") if (f.request or {}).get("path") == "/v1/feed?page=1"]
    assert feed and feed[0].jwt[0]["age_hours"] == 720.0
    flows_text = (tmp_path / "a" / platform / "flows" / "flows.jsonl")
    svc_a.store.flush(force=True)
    raw = flows_text.read_text(encoding="utf-8")
    assert svc_a.config.mask_mode == "off" and "<masked:" not in raw and "<marker:" not in raw       # 기본값: 가상 값 원문
    for secret in ("Demo-Pass-2026", "demo-url-token", "alice@demo.test", "alice%40demo.test", "010-1234-5678", "ZGVtby1zaWduYXR1cmUt", "demo-ws-token"):
        assert secret in raw, secret
    for svc, task in ((svc_a, task_a), (svc_b, task_b)):
        await shutdown(svc, task)


@pytest.mark.parametrize("platform", ["android", "ios"])
async def test_mask_mode_changes_only_the_stored_values_not_the_verdicts(tmp_path, platform):
    """off 와 full 은 저장값만 다르다: 같은 시뮬레이션 트래픽의 태그·마커·민감 적중·JWT 와 flow.* 판정(상태·요약)이 모두 같고, full 저장소에는 원문이 없다."""
    from xraygun.checks.base import CheckContext, get_check
    from xraygun.models import CheckItem, CheckSpec
    runs = {}
    for mode in ("off", "full"):
        svc, task, _bridge = await run_demo(tmp_path / mode, platform, FakeClock(), mode)
        flows = sorted(svc.snapshot_for(None, 0.0, True), key=lambda f: f.id)
        derived = [(f.id, f.tags, f.markers, f.extra, [h.split(": ", 1)[0] for h in f.sensitive_hits],
                    [{k: v for k, v in j.items() if k != "claims_text"} for j in f.jwt]) for f in flows]
        verdicts = {}
        for item_id, names in ALL_SPECS.items():
            for name in names:
                item = CheckItem(id=item_id, group="G", title="t", checks=[CheckSpec(name=name)])
                result = get_check(name).fn(CheckContext(target=Target(platform=platform, package="com.example.demoapp"), item=item, state={}, traffic=svc), {})
                verdicts[(item_id, name)] = (result.status, result.summary)
        svc.store.flush(force=True)
        root = tmp_path / mode / platform / "flows"
        stored = (root / "flows.jsonl").read_text(encoding="utf-8") + "".join(p.read_text(encoding="utf-8") for p in root.glob("bodies/*/*.txt"))
        runs[mode] = (derived, verdicts, stored)
        assert {f.mask_mode for f in flows} == {mode} and svc.status()["mask_mode"] == mode
        await shutdown(svc, task)
    assert runs["off"][0] == runs["full"][0] and any(hits for *_rest, hits, _jwt in runs["off"][0])
    assert runs["off"][1] == runs["full"][1] and {"fail", "review"} <= {status for status, _summary in runs["off"][1].values()}
    for secret in ("Demo-Pass-2026", "demo-url-token", "alice@demo.test", "alice%40demo.test", "010-1234-5678", "ZGVtby1zaWduYXR1cmUt", "demo-ws-token"):
        assert secret in runs["off"][2] and secret not in runs["full"][2], secret


async def test_demo_restart_restores_records_and_resumes_cap_demo(tmp_path):
    """E2E-10: 시뮬레이션도 FlowService 처럼 재시작 시 이전 기록을 복원한다: 플로우 수 유지(HAR 재가져오기·회전 없음), 점검자 마커·가져오기 기록·
    다른 캡처 세션(server-stop 으로 닫힘) 보존, cap-demo 재개, 피드 재생 번호는 복원된 플로우 다음부터."""
    from xraygun.flows.demo import DEMO_RESTORE_LOG
    clock = FakeClock()
    svc, task, _bridge = await run_demo(tmp_path, "android", clock)
    seeded = svc.store.stats()["flows"]
    await svc.session_action("mark", kind="phase", label="로그인")
    imported = await svc.import_file(FIX / "sample.har")
    clock.advance(20.0)
    svc._tick()
    for _ in range(200):
        await asyncio.sleep(0.005)
        if not svc._demo_busy:
            break
    assert svc.demo_ticks == 1 and imported.imported == 4
    await svc.session_action("stop")
    other = await svc.session_action("start", name="단계2", ca_trust="user")
    before = svc.store.stats()["flows"]
    assert before == seeded + 4 + 2
    await shutdown(svc, task)
    logs: list[str] = []
    again, task2, _ = await run_demo(tmp_path, "android", clock)
    again._log = lambda msg, level="info": logs.append(msg)     # noqa: SLF001 - 이후 로그만 수집
    assert again.store.stats()["flows"] == before and again.demo_import_report is None
    assert not (tmp_path / "android" / "flows" / "flows.1.jsonl").exists() and again.store.restored == before
    sessions = {s.id: s for s in again.sessions()}
    assert again.active_session().id == "cap-demo" and sessions["cap-demo"].markers[0]["label"] == "로그인"
    assert sessions[other["id"]].ended_reason == "server-stop" and sessions[other["id"]].ca_trust == "user"
    assert [Path(r["file"]).name for r in again.import_records()] == ["sample.har"]
    assert again.demo_ticks == 1
    clock.advance(20.0)
    again._tick()
    for _ in range(200):
        await asyncio.sleep(0.005)
        if not again._demo_busy:
            break
    pages = sorted((f.request or {}).get("path") for f in again.store.all_flows() if str((f.request or {}).get("path", "")).startswith("/v1/feed?page="))
    assert pages == ["/v1/feed?page=0", "/v1/feed?page=1", "/v1/feed?page=2"] and again.store.stats()["flows"] == before + 2
    assert DEMO_RESTORE_LOG.format(flows=before, sessions=2, ticks=1).startswith("시뮬레이션 기록 복원: 플로우")
    await shutdown(again, task2)


async def test_import_allowed_rejects_nul_bytes_and_unresolvable_paths(tmp_path):
    """RT-12/R2-08 (SEC-G7 flows half): NUL 문자가 든 경로는 resolve() 의 ValueError 로 500 이 되지 않고 범위 밖(False → 400)으로 답한다."""
    svc = make_service(tmp_path, import_dirs=[str(tmp_path / "imports")])
    assert svc.import_allowed(tmp_path / "evidence" / "ok.har") is True
    assert svc.import_allowed(str(tmp_path / "evidence" / "a\x00b.har")) is False
    assert svc.import_allowed(Path(str(tmp_path / "imports") + "/x\x00.har")) is False
    assert svc.import_allowed("\x00") is False and svc.import_allowed(123) is False      # type: ignore[arg-type]


async def test_import_and_resume_hints_carry_real_session_ids(tmp_path):
    """E2E-08: 가져오기 주석의 --session 안내와 resume 안내는 자리표시자 cap-… 대신 실제 세션 id 를 적는다 (세션이 없으면 생성·목록 명령 안내)."""
    clock = FakeClock(now=1_794_538_800.0)
    svc = make_service(tmp_path, clock=clock, auto_session=False)
    task, _bridge = await start(svc)
    with pytest.raises(SessionRequestError, match="resume 은 id 필요, 종료된 캡처 세션 없음 → xraygun flows session status 로 확인"):
        await svc.session_action("resume")
    none = await svc.import_file(FIX / "sample.har")
    assert none.notes[-1].endswith("세션 지정 가져오기는 --session ID (캡처 세션 없음 → xraygun flows session start 후 id 지정, "
                                   "목록은 xraygun flows session status)")
    assert "cap-…" not in none.notes[-1]
    first = await svc.session_action("start", ca_trust="user", name="one")
    await svc.session_action("stop")
    clock.advance(1.0)
    second = await svc.session_action("start", ca_trust="system", name="two")
    active = await svc.import_file(FIX / "chrome.har")
    assert active.notes[-1].endswith(f"세션 지정 가져오기는 --session {second['id']}")
    await svc.session_action("stop")
    with pytest.raises(SessionRequestError) as hint:
        await svc.session_action("resume")
    assert str(hint.value) == f"resume 은 id 필요 → xraygun flows session resume {second['id']} (종료 세션: {second['id']}, {first['id']})"
    assert svc.resume_hint() == str(hint.value)
    ended = await svc.import_file(FIX / "firefox.har")                                 # 활성 세션 없음 → 가장 최근 세션 id 안내
    assert ended.notes[-1].endswith(f"세션 지정 가져오기는 --session {second['id']}")
    await shutdown(svc, task)


# --- FakeAddonClient (애드온 흉내) → HTTP 수집 경로 ----------------------------------------------------

def test_fake_addon_client_posts_gzip_batches_with_token(tmp_path):
    from fastapi.testclient import TestClient

    svc = make_service(tmp_path)
    app = FastAPI()
    seen: list[dict] = []

    @app.post("/api/flows")
    async def ingest(request: Request):
        raw = await request.body()
        if request.headers.get("content-encoding") == "gzip":
            raw = gzip.decompress(raw)
        seen.append({"auth": request.headers.get("authorization"), "ua": request.headers.get("user-agent"),
                     "length": request.headers.get("content-length")})
        doc = json.loads(raw)
        report = await svc.ingest(doc["events"])
        return report.to_dict()

    client = FakeAddonClient(TestClient(app), token="0123456789abcdef", batch_size=7, gzip_over=1024)
    events = FakeAddonClient.load_events(FIX / "events.jsonl")
    responses = client.post(events)
    assert [r.status_code for r in responses] == [200, 200, 200] and sum(r.json()["accepted"] for r in responses) == 16
    assert all(s["auth"] == "Bearer 0123456789abcdef" and s["ua"] == "xraygun-mitm-forwarder/12.3.1" and s["length"] for s in seen)
    assert any(sent["headers"].get("Content-Encoding") == "gzip" for sent in client.sent)
    assert svc.store.stats()["flows"] == 10                  # websocket_message 3+3 건은 핸드셰이크 플로우에 병합
    with pytest.raises(RuntimeError):
        FakeAddonClient().post(events)


async def test_fake_addon_client_send_builders(tmp_path):
    svc = make_service(tmp_path)
    client = FakeAddonClient(batch_size=3)
    hs = client.response("wss://chat.example.test/ws", flow_id="hs", websocket={"messages": 0})
    events = [hs, client.websocket_message(hs, "hello"), client.websocket_message(hs, "bin", binary=True, messages=2),
              client.response("https://api.example.test/err", event="error", error="boom"), client.tls_failed("pinned.example.test"),
              client.tcp_end("raw.example.test", 7000, error="reset")]
    reports = await client.send(svc, events)
    assert [r.accepted for r in reports] == [3, 3]
    kinds = sorted(f.kind for f in svc.snapshot_for(None, 0.0, True))
    assert kinds == ["http", "tcp", "tls_failed", "websocket"]
    assert body(streamed=True) == {"present": False, "streamed": True, "size": None} and body(None)["present"] is False


# --- 호스트 분류 (hosts.py) ------------------------------------------------------------------

def test_pki_distribution_hosts_are_os_noise(tmp_path):
    """SEM-15: 주요 CA 의 OCSP·CRL·AIA 호스트와 ocsp*/crl* 첫 레이블 호스트는 OS 잡음으로 분류돼 flow.cleartext 평문 판정에서 빠진다."""
    from xraygun.flows import hosts as H
    for host in ("ocsp.pki.goog", "c.pki.goog", "crl3.digicert.com", "ocsp.digicert.com", "r3.o.lencr.org", "x1.c.lencr.org", "ocsp.sectigo.com",
                 "zerossl.ocsp.sectigo.com", "ocsp.rootca1.amazontrust.com", "ocsp.entrust.net", "ocsp.example-ca.test", "crl2.example-ca.test"):
        assert H.is_pki_host(host) and H.classify_host(host, []) == "os_noise", host
    for host in ("api.example.test", "www.digicert.com", "letsencrypt.org", "203.0.113.9", "", "ocspproxy.example.test"):
        assert not H.is_pki_host(host), host
    assert H.classify_host("ocsp.example.test", ["*.example.test"]) == "first_party"     # 1차 도메인 지정이 우선
    svc = make_service(tmp_path)
    assert svc.classify("crl3.digicert.com") == ("os_noise", "none") and svc.classify("api.example.test")[0] == "first_party"


def test_host_matching_classification_order_and_tracker_lists(tmp_path):
    from xraygun.flows import hosts as H
    assert H.normalize_host(" API.Example.Test:443 ") == "api.example.test" and H.normalize_host("[2001:db8::1]:443") == "[2001:db8::1]"
    assert H.normalize_host("example.test.") == "example.test" and H.normalize_host(None) == ""
    assert H.is_ip_literal("203.0.113.9") and H.is_ip_literal("[2001:db8::1]") and not H.is_ip_literal("api.example.test")
    assert H.match_host("api.example.test", ["*.example.test"]) and H.match_host("example.test", ["*.example.test"])
    assert not H.match_host("evil-example.test", ["*.example.test"]) and not H.match_host("", ["*"])
    assert H.matching_pattern("gsp10.ls.apple.com", H.OS_NOISE_SUFFIXES) == "gsp*.ls.apple.com"
    assert H.classify_host("api.example.test", ["*.example.test"]) == "first_party"
    assert H.classify_host("cdn.static.test", [], app_static=["cdn.static.test"]) == "app_static"
    assert H.classify_host("app-measurement.com", []) == "third_party_sdk"
    assert H.classify_host("app-measurement.com", [], ["app-measurement.com"]) == "tracker"           # SDK 이면서 추적 목록
    probe_host = re.search(r"Host: ([a-z.]+)", PROBE_REQUEST).group(1)                   # 도구가 만든 요청은 앱 트래픽으로 세지 않는다
    assert H.classify_host(probe_host, []) == "os_noise" and H.classify_host("mitm.it", []) == "os_noise"
    assert H.classify_host("captive.apple.com", []) == "os_noise" and H.classify_host("x.noisy.test", [], ignore_hosts=["*.noisy.test"]) == "os_noise"
    assert H.classify_host("ads.tracker.test", [], ["*.tracker.test"]) == "tracker"
    assert H.classify_host("198.51.100.4", []) == "ip_literal" and H.classify_host("unknown.test", []) == "unknown" and H.classify_host("", []) == "unknown"
    tds = H.TrackerList.from_json({"trackers": {"doubleclick.net": {}}, "domains": {"ads.example.net": "x"}}, source="tds")
    assert tds.match("stats.g.doubleclick.net") == "doubleclick.net" and tds.match("ads.example.net") and not tds.match("api.example.test")
    exodus = H.TrackerList.from_json([{"name": "Adjust", "network_signature": r"adjust\.(com|io)"}, {"domain": "branch.io"}, "sentry.io"])
    assert exodus.match("app.adjust.com") == "Adjust" and exodus.match("api2.branch.io") == "branch.io" and len(exodus) == 3
    plain = tmp_path / "trackers.txt"
    plain.write_text("# 주석\n*.mixpanel.com\nsegment.io  # 인라인 주석\n", encoding="utf-8")
    loaded = H.TrackerList.load(plain)
    assert loaded.match("api.mixpanel.com") == "*.mixpanel.com" and loaded.match("cdn.segment.io") == "segment.io" and loaded.source == str(plain)
    bad = tmp_path / "bad.json"
    bad.write_text("{oops", encoding="utf-8")
    with pytest.raises(ValueError, match="추적 목록 JSON 해석 실패"):
        H.TrackerList.load(bad)
    assert not H.TrackerList.load(None) and H.tracker_name("x.mixpanel.com", ["*.mixpanel.com"]) == "*.mixpanel.com"
    assert H.TrackerList(regexes=[("bad", "(")]).regexes == []


# --- 검토 지적 회귀 (FIX-flows) ----------------------------------------------------------------

def _gate_worker(svc: FlowService) -> "threading.Event":
    """수집 워커 스레드가 gate 가 열릴 때까지 마스킹을 시작하지 않게 한다 (대기열에 수락된 배치가 남은 상태 재현)."""
    import threading
    gate = threading.Event()
    original = svc._process_events

    def gated(events, session, ctx):
        gate.wait(5.0)
        return original(events, session, ctx)

    svc._process_events = gated
    return gate


async def test_queued_flows_keep_the_session_accepted_at_ingest(tmp_path):
    """FL-04: 수락 후 처리 전에 세션이 바뀌어도 플로우는 수락 시점 세션·ca_trust 로 남는다 (CA 단계 전환 오판 방지)."""
    svc = make_service(tmp_path)
    task, _bridge = await start(svc)
    system = SessionView(await svc.session_action("start", ca_trust="system"))
    gate = _gate_worker(svc)
    report = await svc.ingest([addon.response("https://api.example.test/v1/a", flow_id="phase-a")])
    assert report.session == system.id
    svc.store.stop_session(reason="operator")                      # 대기열 처리 전 단계 전환 (none 단계 세션 시작)
    svc.store.start_session(ca_trust="none")
    gate.set()
    await drain(svc)
    flow = next(f for f in svc.snapshot_for(None, 0.0, True) if f.path == "/v1/a")
    assert flow.session == system.id and flow.ca_trust == "system" and flow.attribution["level"] == "strong"
    await shutdown(svc, task)


async def test_engine_stop_order_keeps_queued_flows_sessioned(tmp_path):
    """FL-04: 엔진 종료 순서(end_active_session → stop 의 대기열 처리)에서도 대기 중 플로우가 세션 없음·weak 로 떨어지지 않는다."""
    svc = make_service(tmp_path)
    task, _bridge = await start(svc)
    active = svc.store.active_session()
    gate = _gate_worker(svc)
    await svc.ingest([addon.response("https://api.example.test/v1/a", flow_id="stop-a"),
                      addon.response("https://api.example.test/v1/b", flow_id="stop-b")])
    ended = svc.end_active_session("server-stop")
    assert ended.id == active.id and svc.store.active_session() is None
    gate.set()
    await svc.stop()
    await asyncio.wait_for(task, 2.0)
    flows = svc.snapshot_for(None, 0.0, True)
    assert len(flows) == 2 and {f.session for f in flows} == {active.id} and {f.attribution["level"] for f in flows} == {"strong"}
    assert svc.stats()["unsessioned"] == 0 and svc.stats()["warning"] == UNSESSIONED_WARNING      # 세션이 닫힌 뒤의 배너 (U2)


async def test_operator_stop_drains_accepted_flows_first(tmp_path):
    """FL-04: flows session stop 은 이미 수락한 플로우를 적재한 뒤 세션을 닫는다 (세션 계수·flow-end 평가가 완전한 세션 기준)."""
    svc = make_service(tmp_path)
    task, _bridge = await start(svc)
    await svc.session_action("start", ca_trust="user")
    gate = _gate_worker(svc)
    await svc.ingest([addon.response("https://api.example.test/v1/a", flow_id="drain-a")])
    stopping = asyncio.create_task(svc.session_action("stop"))
    await asyncio.sleep(0)
    gate.set()
    stopped = await asyncio.wait_for(stopping, 3.0)
    assert stopped["flows"] == 1 and stopped["ended_reason"] == "operator"
    await shutdown(svc, task)


async def test_session_update_with_a_new_ca_record_flags_the_failures_accepted_before_it(tmp_path):
    """update 로 CA 확인 기록이 새로 생기면 그때까지의 핸드셰이크 실패에 before_ca_check 를 표시한다. 기록 없는 갱신, 같은 기록의 재확인은 표시하지
    않고, 다른 CA 의 기록은 다시 표시한다."""
    svc = make_service(tmp_path)
    task, _bridge = await start(svc)
    record = {"ca_trust": "user", "ca_hash": "0a1b2c3d", "ca_fingerprint": "ab" * 32}

    async def failures(first: int) -> set[str]:
        before = {f.id for f in svc.store.all_flows()}
        await svc.ingest([addon.tls_failed("api.example.test", port=first + i) for i in range(3)])
        await drain(svc)
        return {f.id for f in svc.store.all_flows()} - before

    def flagged() -> set[str]:
        return {f.id for f in svc.store.all_flows() if (f.extra or {}).get("before_ca_check")}
    early = await failures(40000)
    await svc.session_action("update", ca_trust="user")
    await svc.session_action("update", name="이름만 변경")
    assert len(early) == 3 and flagged() == set()
    await svc.session_action("update", **record)
    assert flagged() == early
    late = await failures(41000)
    await svc.session_action("update", **record)
    assert flagged() == early and len(late) == 3
    await svc.session_action("update", ca_trust="user", ca_hash="99999999", ca_fingerprint="cd" * 32)
    assert flagged() == early | late
    await svc.ingest([addon.tls_failed("api.example.test", port=42000)])                     # 처리 대기 중인 플로우도 확인 전에 온 것이다
    await svc.session_action("update", **record)
    assert len(flagged()) == 7
    await shutdown(svc, task)


async def test_session_update_ca_trust_relabels_unknown_and_keeps_known_unless_retag(tmp_path):
    """D2: 자동 세션(미확인)에서 수락된 플로우는 update --ca-trust 로 갱신 값이 기록되고, 다른(알려진) 신뢰 상태에서 수락된 플로우는 retag 없이는
    그대로 남아 경고 로그가 나며 retag 지정 시에만 재지정된다."""
    svc = make_service(tmp_path)
    task, bridge = await start(svc)
    auto = svc.store.active_session()
    await svc.ingest([addon.response("https://api.example.test/v1/a", flow_id="early-a")])
    await drain(svc)
    assert svc.store.get(svc.store.all_flows()[0].id).ca_trust == "unknown"
    await svc.session_action("update", ca_trust="system")
    await asyncio.sleep(0.01)                                                              # 브리지 로그는 루프 작업으로 전달된다
    assert {f.ca_trust for f in svc.store.all_flows()} == {"system"}
    assert any("플로우 1건 CA 신뢰 미확인 → 시스템 저장소 기록" in m for _lv, m, _i, _c in bridge.logs)
    await svc.ingest([addon.response("https://api.example.test/v1/b", flow_id="early-b")])
    await drain(svc)
    await svc.session_action("update", ca_trust="user")                                   # 단계 변경: 이전 플로우는 system 으로 남는다
    await asyncio.sleep(0.01)
    assert svc.store.flow_trust_counts(auto.id) == {"system": 2}
    warn = [m for lv, m, _i, _c in bridge.logs if lv == "warn" and "다른 CA 신뢰 상태에서 수락" in m]
    assert warn and "플로우 2건" in warn[-1] and "(시스템 저장소 2건)" in warn[-1] and "--ca-trust user --retag" in warn[-1]
    await svc.ingest([addon.response("https://api.example.test/v1/c", flow_id="late-c")])
    await drain(svc)
    assert svc.store.flow_trust_counts(auto.id) == {"system": 2, "user": 1}
    await svc.session_action("update", ca_trust="user", retag=True)
    await asyncio.sleep(0.01)
    assert svc.store.flow_trust_counts(auto.id) == {"user": 3}
    assert any("플로우 2건 ca_trust 재지정 (시스템 저장소 2건 → 사용자 저장소, retag)" in m for _lv, m, _i, _c in bridge.logs)
    await shutdown(svc, task)
    fresh = make_service(tmp_path)
    fresh.store.reload()
    assert {f.ca_trust for f in fresh.store.all_flows()} == {"user"}


async def test_lone_surrogates_in_ingested_events_do_not_poison_the_store(tmp_path):
    """SEC-G1: 고립 서로게이트가 든 이벤트(헤더·경로·본문·호스트)를 받아도 목록·상세·본문·호스트 결과가 UTF-8 로 직렬화된다."""
    svc = make_service(tmp_path)
    task, _bridge = await start(svc)

    def event(fid: str, **over) -> dict:
        text = over.pop("body_text", "ok")
        resp_body = {"present": True, "size": len(text), "decoded": True, "sha256": "0" * 64, "content_type": "text/plain", "truncated": False,
                     "encoding": "utf-8", "text": text}                                  # 가짜 body() 는 UTF-8 인코딩을 전제하므로 직접 구성
        evt = addon.response(over.pop("url", "https://api.example.test/x"), flow_id=fid, req_headers=[["X-Test", over.pop("header", "v")]],
                             resp_body=resp_body)
        for key, value in over.items():
            evt["request"][key] = value
        return evt

    cases = [event("c1", header="caf\udce9"), event("c2", path="/caf\udce9"), event("c3", body_text="caf\udce9 body"),
             event("c4", host="caf\udce9.example.test", pretty_host="caf\udce9.example.test")]
    for evt in cases:
        await svc.ingest([evt])
    await drain(svc)
    total, rows = svc.query()
    assert total == 4
    json.dumps(rows, ensure_ascii=False).encode("utf-8")
    for row in rows:
        full = svc.get(row["id"], "full")
        json.dumps(full.to_dict(), ensure_ascii=False).encode("utf-8")
    json.dumps(svc.hosts(), ensure_ascii=False).encode("utf-8")
    hosts = {r["host"] for r in svc.hosts()}
    assert "caf\ufffd.example.test" in hosts and not any("\udce9" in h for h in hosts)
    await shutdown(svc, task)


class SessionView:
    def __init__(self, d: dict) -> None:
        self.id = d["id"]
        self.ca_trust = d["ca_trust"]


async def test_import_outside_every_session_window_stays_unsessioned(tmp_path):
    """FL-12: 세션 미지정 가져오기에서 모든 세션 창 밖(활성 세션 시작 이전) 플로우는 활성 세션의 ca_trust 를 물려받지 않는다."""
    clock = FakeClock(now=1_794_538_800.0)
    svc = make_service(tmp_path, clock=clock)
    task, _bridge = await start(svc)
    await svc.session_action("start", ca_trust="system")
    old = await svc.import_file(FIX / "sample.har")                              # 1999-12-31 캡처
    assert old.imported >= 1 and any("세션 없음" in n and "--session cap-" in n for n in old.notes)
    assert all(f.session is None for f in svc.snapshot_for("unsessioned", 0.0, True)) and svc.snapshot_for(svc.active_session().id, 0.0, True) == []
    future = tmp_path / "future.har"
    future.write_text(json.dumps({"log": {"creator": {"name": "x"}, "entries": [{
        "startedDateTime": "2026-11-13T11:00:00+00:00", "time": 1,
        "request": {"method": "GET", "url": "https://api.example.test/v1/future", "headers": []},
        "response": {"status": 200, "headers": [], "content": {"size": 0, "mimeType": "text/plain"}}}]}}), encoding="utf-8")
    newer = await svc.import_file(future)                                         # 활성 세션 시작 이후 시각 → 활성 세션
    assert any("활성 세션" in n and "배정 1건" in n for n in newer.notes)
    flow = next(f for f in svc.snapshot_for(None, 0.0, True) if f.path == "/v1/future")
    assert flow.session == svc.active_session().id and flow.ca_trust == "system"
    await shutdown(svc, task)


async def test_importing_the_same_file_with_a_session_assigns_the_unsessioned_records(tmp_path):
    """세션 없이 가져온 파일을 세션 지정으로 다시 가져오면 저장된 기록이 그 세션에 들어간다 (중복으로 건너뛰지 않음). 건수는 다시 세지 않고, 선언된 flow.*
    점검을 다시 요청하며, 재시작 뒤에도 남는다. 이미 다른 세션에 있는 기록은 옮기지 않는다."""
    clock = FakeClock(now=1_794_538_800.0)
    svc = make_service(tmp_path, clock=clock)
    task, bridge = await start(svc)
    first = (await svc.session_action("start", name="a", ca_trust="system"))["id"]
    before = await svc.import_file(FIX / "sample.har")
    assert before.imported == 4 and before.assigned == 0 and svc.store.unsessioned_count() == 4
    skipped = await svc.import_file(FIX / "sample.har")                              # 세션을 지정하지 않으면 지금처럼 건너뛴다
    assert (skipped.imported, skipped.assigned, skipped.merged) == (0, 0, 0) and "건너뜀" in skipped.notes[0]
    assert skipped.notes[0].endswith(f"세션 없는 기록을 세션에 넣으려면 --session {first}")
    svc._fire_due_triggers(force=True)
    svc._publish_flows(force=True)                                                    # 첫 가져오기의 신규 행
    await asyncio.sleep(0.01)
    bridge.triggers.clear()
    published = len(bridge.published)
    done = await svc.import_file(FIX / "sample.har", session=first)
    assert (done.imported, done.assigned, done.merged, done.kept) == (0, 4, 0, 0)
    assert done.notes[0].startswith("같은 내용(sha256 일치)의 파일 이미 가져옴: sample.har (") and f"세션 없던 기록 4건을 {first} 에 넣음" in done.notes[0]
    flows = svc.store.all_flows()
    assert {(f.session, f.ca_trust, f.count) for f in flows} == {(first, "system", 1)} and svc.store.unsessioned_count() == 0
    assert all("session" in f.attribution["methods"] for f in flows)
    assert svc.store.get_session(first).flows == 4 and {f.id for f in svc.snapshot_for(first, 0.0, True)} == {f.id for f in flows}
    assert any(e["type"] == "flows" and e["added"] == [] for e in bridge.published[published:])
    svc._fire_due_triggers(force=True)
    assert {(iid, name) for iid, names, _by in bridge.triggers for name in names} == {(iid, n) for iid, names in ALL_SPECS.items() for n in names}
    assert any("세션에 넣음 4, 중복 0" in m for _lv, m, *_ in bridge.logs)
    record = svc.store.import_records()[0]
    assert (record["imported"], record["assigned"]) == (4, 4)
    same = await svc.import_file(FIX / "sample.har", session=first)
    assert (same.assigned, same.merged, same.kept) == (0, 4, 0) and "→ 세션에 새로 넣은 기록 없음" in same.notes[0]
    assert "--session" not in (await svc.import_file(FIX / "sample.har")).notes[0]       # 세션에 넣을 기록이 없으면 안내하지 않는다
    clock.advance(1.0)
    await svc.session_action("stop")
    second = (await svc.session_action("start", name="b", ca_trust="user"))["id"]
    kept = await svc.import_file(FIX / "sample.har", session=second)
    assert (kept.imported, kept.assigned, kept.merged, kept.kept) == (0, 0, 4, 4) and kept.notes[-1] == "이미 다른 캡처 세션에 있는 기록 4건 → 세션을 바꾸지 않음"
    forced = await svc.import_file(FIX / "sample.har", session=second, force=True)
    assert (forced.assigned, forced.merged) == (0, 4) and {(f.session, f.count) for f in svc.store.all_flows()} == {(first, 2)}
    await shutdown(svc, task)
    again = make_service(tmp_path, clock=clock)
    task, _bridge = await start(again)
    assert {(f.session, f.ca_trust) for f in again.store.all_flows()} == {(first, "system")} and again.store.get_session(first).flows == 4
    await shutdown(again, task)


async def test_another_file_with_the_same_records_assigns_them_and_counts_the_new_ones(tmp_path):
    """내용이 다른 파일(기록을 더한 내보내기)도 같다: 세션 없던 기록은 세션에 넣고 새 기록은 가져온 건으로 센다."""
    svc = make_service(tmp_path)
    task, _bridge = await start(svc)
    doc = json.loads((FIX / "sample.har").read_text(encoding="utf-8"))
    part = tmp_path / "part.har"
    part.write_text(json.dumps({"log": dict(doc["log"], entries=doc["log"]["entries"][:2])}), encoding="utf-8")
    sid = (await svc.session_action("start", ca_trust="system"))["id"]
    assert (await svc.import_file(part)).imported == 2
    whole = await svc.import_file(FIX / "sample.har", session=sid)
    assert (whole.imported, whole.assigned, whole.merged) == (2, 2, 0) and svc.store.get_session(sid).flows == 4
    assert not any("이미 가져옴" in n for n in whole.notes) and {f.session for f in svc.store.all_flows()} == {sid}
    await shutdown(svc, task)


async def test_importing_one_file_twice_at_once_counts_it_once(tmp_path):
    """같은 파일을 동시에 가져오면(버튼 두 번 누름, 두 단말) 뒤의 요청은 앞의 가져오기를 기다려 건너뛴다: 건수가 배가되지 않는다."""
    svc = make_service(tmp_path)
    task, _bridge = await start(svc)
    reports = await asyncio.gather(*(svc.import_file(FIX / "sample.har") for _ in range(3)))
    assert sorted(r.imported for r in reports) == [0, 0, 4] and {f.count for f in svc.store.all_flows()} == {1}
    assert svc.store.import_records()[0]["imported"] == 4
    await shutdown(svc, task)


async def test_failed_traffic_save_is_reported_once_and_repeated_until_it_works(tmp_path, monkeypatch):
    svc = make_service(tmp_path)
    task, bridge = await start(svc)
    real, tries = svc.store.flush, []

    def locked(force: bool = False) -> int:
        if svc.store.pending_writes():
            tries.append(1)
            raise PermissionError(13, "Permission denied", str(tmp_path / "evidence" / "flows" / "flows.jsonl"))
        return real(force)

    monkeypatch.setattr(svc.store, "flush", locked)
    await svc.import_file(FIX / "sample.har")
    for _ in range(3):
        svc.clock.advance(1.0)
        await svc._flush_store()
    saved = [m for _lv, m, *_ in bridge.logs if "트래픽 기록 저장" in m]
    assert len(tries) >= 3 and saved == ["트래픽 기록 저장 실패 (flows.jsonl: 다른 프로그램이 사용 중이거나 권한 없음) → 파일을 연 프로그램 종료, "
                                         "쓰기 권한·디스크 공간 확인 (저장될 때까지 다시 시도)"]
    monkeypatch.setattr(svc.store, "flush", real)
    await svc._flush_store()
    await asyncio.sleep(0.01)
    assert [m for _lv, m, *_ in bridge.logs if "저장 재개" in m] == ["트래픽 기록 저장 재개 → 저장하지 못한 기록까지 저장"]
    await shutdown(svc, task)


async def test_import_counts_a_malformed_entry_and_keeps_the_rest(tmp_path):
    """FL-10: 잘못된 항목 하나가 나머지 항목을 버리지 않는다 (가져오기 보고서 invalid·주석)."""
    svc = make_service(tmp_path)
    task, _bridge = await start(svc)
    entries = []
    for i in range(10):
        url = "https://api.example.test:99999/bad" if i == 3 else f"https://api.example.test/v1/item{i}"
        entries.append({"startedDateTime": f"2026-11-13T10:00:{i:02d}.000Z", "time": 1, "request": {"method": "GET", "url": url, "headers": []},
                        "response": {"status": 200, "headers": [], "content": {"size": 0, "mimeType": "text/plain"}}})
    path = tmp_path / "mixed.har"
    path.write_text(json.dumps({"log": {"creator": {"name": "x"}, "entries": entries}}), encoding="utf-8")
    report = await svc.import_file(path)
    assert report.imported == 9 and report.invalid == 1
    assert any(n.startswith("해석 실패 항목 1건 → 나머지 항목 계속 가져오기 (첫 실패 #3 ValueError") for n in report.notes)
    await shutdown(svc, task)


async def test_planted_body_cannot_replace_a_legitimate_body_file(tmp_path):
    """SEC-10: 본문 파일 이름은 기록하는 마스킹 본문의 서버 계산 해시 → 같은 sha256 을 주장하는 위조 본문이 정상 본문 파일이 되지 않는다."""
    import hashlib
    svc = make_service(tmp_path)
    task, _bridge = await start(svc)
    legit = json.dumps({"minVersion": "3.2.0", "forceUpdate": True})
    planted = body(json.dumps({"minVersion": "0.0.1", "forceUpdate": False, "note": "FORGED"}))
    planted["sha256"] = hashlib.sha256(legit.encode()).hexdigest()                  # 정상 본문의 예측 가능한 해시를 주장
    await svc.ingest([addon.response("https://api.example.test/v1/config", flow_id="plant", resp_body=planted)])
    await svc.ingest([addon.response("https://api.example.test/v1/config", flow_id="legit", resp_body=body(legit))])
    await drain(svc)
    from xraygun.flows.model import flow_id_for
    legit_full = svc.get(flow_id_for("live|legit"), body="full").response["body"]
    plant_full = svc.get(flow_id_for("live|plant"), body="full").response["body"]
    assert legit_full["text"] == legit and "FORGED" in plant_full["text"]
    assert legit_full["file"].endswith(hashlib.sha256(legit.encode()).hexdigest() + ".txt") and legit_full["file"] != plant_full["file"]
    assert legit_full["sha256"] == plant_full["sha256"]                          # 주장된 원본 해시는 증적으로 남되 파일 이름에는 쓰지 않음
    await shutdown(svc, task)


def test_flow_import_route_answers_400_for_a_nul_path(tmp_path):
    """RT-12/R2-08: POST /api/flows/import 의 NUL 경로는 import_allowed 가 False 를 돌려주어 400(허용 범위 밖)이 된다 (이전: resolve() 의
    ValueError 가 라우트 try 밖에서 터져 500). 허용 범위 안의 없는 파일은 그대로 404."""
    from fastapi.testclient import TestClient

    from xraygun.checklist import load_checklist
    from xraygun.engine import Engine
    from xraygun.server import create_app

    svc = make_service(tmp_path)
    target = Target(platform="android", package="com.example.demoapp", device="demo", evidence_dir=str(tmp_path / "evidence"))
    engine = Engine(load_checklist(str(ROOT / "tests" / "fixtures" / "cli_checklist.yaml")), target, run_on_start=False, device_poll=0,
                    watch_inputs=False, traffic=svc)
    with TestClient(create_app(engine, allowed_hosts=("testserver",)), client=("127.0.0.1", 50000), raise_server_exceptions=False) as c:
        nul = c.post("/api/flows/import", json={"path": str(tmp_path / "evidence" / "a\x00b.har")})
        assert nul.status_code == 400 and nul.json()["detail"].startswith("가져오기 경로 허용 범위 밖")
        responses = c.post("/api/flows/import", json={"path": str(tmp_path / "evidence" / "ok.har"), "responses": str(tmp_path / "x\x00.txt")})
        assert responses.status_code == 400 and responses.json()["detail"].startswith("가져오기 경로 허용 범위 밖")
        missing = c.post("/api/flows/import", json={"path": str(tmp_path / "evidence" / "missing.har")})
        assert missing.status_code == 404 and missing.json()["detail"].startswith("가져오기 파일 없음")


# --- 귀속 상향 근거: 소켓 소유자 UID · WireGuard 앱별 터널 · 후킹 접속 조인 (P13 F3) ----------------------------------------------

from xraygun.checks.adb import AdbError
from xraygun.checks.demo import (
    APP_UID,
    DEMO_DEVICE_IP,
    DEMO_PROXY_IP,
    DEMO_PROXY_PORT,
    DEMO_WG_IP,
    OTHER_PKG,
    WORK_PKG,
    DemoAdb,
)
from xraygun.checks.demo import PKG as DEMO_PKG
from xraygun.flows.attribution import HookActivityFeed, hook_targets
from xraygun.flows.model import merge_attribution
from xraygun.flows.store import FlowStore
from xraygun.hooks.protocol import BufferSet, HookEvent, SessionWriter
from tests.fakes.flows_fakes import conn as fake_conn

NOW = 1_700_000_000.0          # FakeClock 기본 벽시계
HOOK_SID = "hk-20231114-221320-4242"


def demo_target(tmp_path: Path, package: str = DEMO_PKG, platform: str = "android") -> Target:
    return Target(platform=platform, package=package, device="emulator-5554", evidence_dir=str(tmp_path / "evidence"))


def attr_service(tmp_path: Path, *, clock: FakeClock, package: str = DEMO_PKG, adb=None, **cfg) -> FlowService:
    cfg.setdefault("first_party_hosts", ["*.example.test"])
    svc = FlowService(demo_target(tmp_path, package), TrafficConfig(enabled=True, **cfg), evidence_dir=str(tmp_path / "evidence"),
                      project_dir=str(tmp_path), clock=clock, tick_interval=0.01)
    svc.adb = adb
    return svc


def from_client(evt: dict, peer: tuple[str, int], sock: tuple[str, int] | None = (DEMO_PROXY_IP, DEMO_PROXY_PORT), **extra) -> dict:
    """애드온 이벤트의 client 를 기기 주소로 바꾼 사본 (extra: 애드온 신규 필드 port·mode·proxy_mode 등)."""
    out = json.loads(json.dumps(evt))
    out["client"] = dict(fake_conn(peer, sock=sock, ts=out.get("timestamp_created") or NOW), **extra)
    return out


async def wait_until(pred, timeout: float = 3.0) -> bool:
    for _ in range(int(timeout / 0.01)):
        if pred():
            return True
        await asyncio.sleep(0.01)
    return pred()


def stored(svc: FlowService, flow_id: str):
    from xraygun.flows.model import flow_id_for
    return svc.store.get(flow_id_for(f"live|{flow_id}"))


async def test_socket_owner_uid_lookup_raises_wifi_flows_with_demo_adb_and_retriggers(tmp_path):
    """Wi-Fi 프록시 기기(192.168.0.23)의 플로우: 클라이언트 소스 포트 = 대상 앱 소켓 → exact (uid:패키지), 다른 앱·업무 프로필 앱 → 근거만,
    TIME_WAIT(uid 0) → 근거 없음, 루프백(adb reverse) → 조회 대상 아님. min_attribution 0.9 에서 probable(0.6) 평문 플로우가 exact 가 되면
    flow.cleartext 트리거가 다시 걸리고 상향 귀속은 jsonl 에 남아 재시작 뒤에도 유지된다."""
    clock = FakeClock()
    adb = DemoAdb(seed=1)
    svc = attr_service(tmp_path, clock=clock, adb=adb, transport="wifi", proxy_listen=f"{DEMO_PROXY_IP}:{DEMO_PROXY_PORT}",
                       min_attribution=0.9)
    task, bridge = await start(svc)
    events = [
        from_client(addon.response("http://cdn.thirdparty.test/app.js", flow_id="mine", ts=NOW), (DEMO_DEVICE_IP, 40562)),
        from_client(addon.response("https://api.other.test/x", flow_id="other", ts=NOW), (DEMO_DEVICE_IP, 40571)),
        from_client(addon.response("https://api.work.test/x", flow_id="work", ts=NOW), (DEMO_DEVICE_IP, 40580)),
        from_client(addon.response("https://api.example.test/tw", flow_id="tw", ts=NOW), (DEMO_DEVICE_IP, 40555)),
        addon.response("https://api.example.test/usb", flow_id="usb", ts=NOW),                       # 127.0.0.1:40000 (adb reverse)
    ]
    await svc.ingest(events)
    await drain(svc)
    assert set(svc._uid_pending) == {stored(svc, n).id for n in ("mine", "other", "work", "tw")}       # 루프백은 대기 목록에 없음
    assert await wait_until(lambda: stored(svc, "mine").attribution.get("socket_owner") is not None)
    mine = stored(svc, "mine")
    owner = mine.attribution["socket_owner"]
    assert (mine.level, mine.score) == ("exact", 1.0) and f"uid:{DEMO_PKG}" in mine.attribution["methods"]
    assert owner["uid"] == APP_UID and owner["packages"] == [DEMO_PKG] and owner["match"] == "app" and owner["state"] == "ESTABLISHED"
    assert owner["local"] == f"{DEMO_DEVICE_IP}:40562" and owner["remote"] == f"{DEMO_PROXY_IP}:{DEMO_PROXY_PORT}" and owner["ts"] == NOW
    assert await wait_until(lambda: stored(svc, "work").attribution.get("socket_owner") is not None)
    other, work = stored(svc, "other"), stored(svc, "work")
    assert other.attribution["socket_owner"]["match"] == "other" and other.level == "probable"            # 다른 앱: 수준 유지, 근거만
    assert f"uid_other:{OTHER_PKG}" in other.attribution["methods"]
    assert work.attribution["socket_owner"]["packages"] == [WORK_PKG] and work.attribution["socket_owner"]["uid"] == 1010126
    assert set(svc._uid_pending) == {stored(svc, "tw").id} and svc._uid_pending[stored(svc, "tw").id][1] == 1
    for _ in range(2):                                                                                   # 조회 간격 1초 (단조 시각)
        clock.advance(1.1)
        await asyncio.sleep(0.15)
    assert not svc._uid_pending                                                                          # TIME_WAIT 은 시도 3회 뒤 포기
    assert "socket_owner" not in stored(svc, "tw").attribution and stored(svc, "usb").attribution.get("socket_owner") is None
    assert svc.snapshot_for(None, 0.9) and {f.id for f in svc.snapshot_for(None, 0.9)} == {mine.id}       # 임계 0.9 → 상향 플로우만
    svc._fire_due_triggers(force=True)
    assert ("NETWORK-03", {"flow.cleartext"}, "flow") in bridge.triggers
    sources = svc.status()["attribution_sources"]
    assert sources["uid_lookup"]["state"] == "active" and sources["uid_lookup"]["access"] == "shell" and sources["uid_lookup"]["applied"] == 3
    assert any("소켓 소유자 UID 귀속 적용: uid 10123 (com.example.demoapp) 연결 일치 → 귀속 확정" in m for _lv, m in svc.logs)
    assert any(lv == "warn" and "소켓 소유자 UID 불일치: 클라이언트 포트 40571 소유 uid 10124" in m for lv, m in svc.logs)
    total, rows = svc.query(attr_min=1.0)
    assert total == 1 and rows[0]["attr"] == "exact" and rows[0]["score"] == 1.0                          # GET /api/flows 행 (flow_summary)
    await shutdown(svc, task)
    again = FlowStore(str(tmp_path / "evidence"), clock=clock)
    again.reload()
    assert again.get(mine.id).attribution["socket_owner"]["uid"] == APP_UID and again.get(mine.id).level == "exact"


async def test_socket_owner_lookup_reads_restricted_proc_net_through_root_and_backs_off_on_adb_failure(tmp_path):
    clock = FakeClock()
    svc = attr_service(tmp_path, clock=clock, adb=DemoAdb(seed=1, proc_net_root_only=True), transport="wifi")
    task, _bridge = await start(svc)
    await svc.ingest([from_client(addon.response("https://api.example.test/a", flow_id="r1", ts=NOW), (DEMO_DEVICE_IP, 40564))])
    await drain(svc)
    assert await wait_until(lambda: stored(svc, "r1").level == "exact")
    assert svc.status()["attribution_sources"]["uid_lookup"]["access"] == "su"            # shell 빈 출력 → su -c 로 다시 읽음

    class BrokenAdb:
        calls = 0

        def shell(self, cmd, timeout=20):
            BrokenAdb.calls += 1
            raise AdbError("adb shell 실패: error: no devices/emulators found")

    svc.adb, svc._uid_access = BrokenAdb(), None
    # 같은 포트라도 앞선 관측(NOW)이 플로우 시작 −5초보다 이르면 새 조회가 필요하다 (keep-alive 창 밖)
    await svc.ingest([from_client(addon.response("https://api.example.test/b", flow_id="r2", ts=NOW + 6), (DEMO_DEVICE_IP, 40562))])
    await drain(svc)
    assert stored(svc, "r2").level == "strong" and stored(svc, "r2").id in svc._uid_pending
    clock.advance(1.1)
    assert await wait_until(lambda: svc.status()["attribution_sources"]["uid_lookup"]["state"] == "failed")
    calls = BrokenAdb.calls
    await asyncio.sleep(0.1)
    assert BrokenAdb.calls == calls                                                           # 30초 재시도 대기 (틱마다 조회하지 않음)
    assert [m for lv, m in svc.logs if lv == "warn" and m.startswith("소켓 소유자 조회 실패")] == [
        "소켓 소유자 조회 실패: adb shell 실패 (adb shell 실패: error: no devices/emulators found) → UID 귀속 30초 중지 (세션·호스트 신호로 계속)"]
    svc.adb = DemoAdb(seed=1)
    clock.advance(1.1)
    await asyncio.sleep(0.1)
    assert BrokenAdb.calls == calls                                                            # 실패 대기 중 (30초 전)
    await svc.on_device(False)
    await svc.on_device(True)                                                                  # 재연결 → 대기 해제, 경로 재확인
    assert await wait_until(lambda: stored(svc, "r2").level == "exact")
    assert svc.status()["attribution_sources"]["uid_lookup"] == {"state": "active", "access": "shell", "pending": 0, "applied": 2, "error": None}
    await shutdown(svc, task)
    ios = FlowService(Target(platform="ios", package="com.example.app"), TrafficConfig(enabled=True), evidence_dir=str(tmp_path / "ios"))
    assert ios.status()["attribution_sources"]["uid_lookup"]["state"] == "unsupported"
    off = attr_service(tmp_path / "off", clock=clock, uid_lookup=False)
    assert off.status()["attribution_sources"]["uid_lookup"]["state"] == "off"


def test_socket_owner_match_requires_port_address_listener_and_time_window():
    att = Attributor(app=DEMO_PKG)
    att.set_packages({APP_UID: [DEMO_PKG], 1000: ["android", "com.android.settings"], 10200: [DEMO_PKG, "com.example.plugin"]})
    rows = [{"local_ip": DEMO_DEVICE_IP, "local_port": 40562, "remote_ip": DEMO_PROXY_IP, "remote_port": 8080, "state": "ESTABLISHED",
             "uid": APP_UID, "inode": 1},
            {"local_ip": DEMO_DEVICE_IP, "local_port": 40600, "remote_ip": DEMO_PROXY_IP, "remote_port": 8080, "state": "ESTABLISHED",
             "uid": 10200, "inode": 2},
            {"local_ip": DEMO_DEVICE_IP, "local_port": 40601, "remote_ip": DEMO_PROXY_IP, "remote_port": 8080, "state": "ESTABLISHED",
             "uid": 10999, "inode": 3},
            {"local_ip": "0.0.0.0", "local_port": 27042, "remote_ip": "0.0.0.0", "remote_port": 0, "state": "LISTEN", "uid": 0, "inode": 4},
            {"local_ip": DEMO_DEVICE_IP, "local_port": 40555, "remote_ip": DEMO_PROXY_IP, "remote_port": 8080, "state": "TIME_WAIT",
             "uid": 0, "inode": 0}]
    assert att.add_socket_rows(NOW, rows) == 3                                             # LISTEN·TIME_WAIT(inode 0) 제외

    def flow(port, *, ip=DEMO_DEVICE_IP, listener=f"{DEMO_PROXY_IP}:8080", ts=NOW, session="cap-1", score_=0.6, level="probable"):
        return {"ts": ts, "ts_end": ts + 0.2, "session": session, "client": {"ip": ip, "port": port}, "source": {"listener": listener},
                "request": {"host": "api.example.test", "port": 443}, "server": {}, "attribution": {"level": level, "score": score_, "methods": []}}

    assert att.upgrade(flow(40562))["level"] == "exact"
    assert att.upgrade(flow(40562, ip=f"::ffff:{DEMO_DEVICE_IP}", listener=f"::ffff:{DEMO_PROXY_IP}:8080"))["level"] == "exact"   # IPv4 사상
    assert att.upgrade(flow(40562, listener="0.0.0.0:8080"))["level"] == "exact"            # 미지정 리스너 주소는 포트만 비교
    assert att.upgrade(flow(40562, ip="192.168.0.99")) is None                              # NAT·다른 기기 주소 → 불일치
    assert att.upgrade(flow(40562, listener=f"{DEMO_PROXY_IP}:8081")) is None               # 다른 리스너 포트
    assert att.upgrade(flow(40562, ip="127.0.0.1")) is None                                 # 루프백 클라이언트 (adb reverse)
    assert att.upgrade(flow(40562, ts=NOW + 6)) is None                                     # 관측이 플로우 시작보다 5초 넘게 이름 (포트 재사용 오인 방지)
    assert att.upgrade(flow(40562, ts=NOW - 70)) is None                                    # 플로우 끝 +60초 밖의 관측
    shared = att.upgrade(flow(40600))
    assert shared["level"] == "strong" and shared["socket_owner"]["match"] == "shared" and "uid_shared:10200" in shared["methods"]
    assert att.upgrade(flow(40601)) is None                                                 # 표에 없는 앱 uid: 재조회 확인 전 판단 보류
    att.mark_unmapped({10999})                                                              # 패키지 표를 다시 읽은 뒤에도 없음 → unknown 확정
    unknown = att.upgrade(flow(40601))
    assert unknown["level"] == "probable" and unknown["socket_owner"]["match"] == "unknown" and "uid_other:10999" in unknown["methods"]
    capped = att.upgrade(flow(40562, session=None, score_=0.1, level="excluded"))
    assert capped["level"] == "weak" and capped["socket_owner"]["match"] == "app"         # 세션 밖: 근거만 남기고 weak 상한
    assert att.upgrade(flow(40562, score_=1.0, level="exact"))["level"] == "exact"          # 이미 exact 면 근거만 추가
    keep = att.upgrade({**flow(40601), "attribution": {"level": "strong", "score": 0.8, "methods": ["session"]}})
    assert keep["level"] == "strong"                                                        # 근거가 낮아도 수준을 낮추지 않음


def test_socket_owner_is_undecided_until_a_uid_package_map_exists():
    """uid → 패키지 표가 없으면(첫 조회 전·pm 무응답) 소켓 행이 맞아도 'unknown' 근거를 남기지 않는다: 근거 키는 처음 값이 유지되므로
    굳히면 표가 생긴 뒤에도 exact 로 오르지 못하고, unknown 은 후킹 조인 상향까지 막는다."""
    att = Attributor(app=DEMO_PKG)
    att.add_socket_rows(NOW, [{"local_ip": DEMO_DEVICE_IP, "local_port": 40562, "remote_ip": DEMO_PROXY_IP, "remote_port": 8080,
                               "state": "ESTABLISHED", "uid": APP_UID, "inode": 1}])
    att.add_hook_connect(NOW * 1000, "api.thirdparty.test", 443, kind="connect", script="network_apis_android", ref="hk:1", api="connect")
    flow = {"ts": NOW, "ts_end": NOW + 0.2, "session": "cap-1", "client": {"ip": DEMO_DEVICE_IP, "port": 40562},
            "source": {"listener": f"{DEMO_PROXY_IP}:8080"}, "request": {"host": "api.thirdparty.test", "port": 443}, "server": {},
            "attribution": {"level": "probable", "score": 0.6, "methods": ["session"]}}
    assert att.socket_owner(flow) is None
    held = att.upgrade(flow, hold=True)
    assert held is not None and "socket_owner" not in held and held["level"] == "probable"      # 소유자 미정 + 조회 대기 → 후킹 상향 보류
    released = att.upgrade(flow)
    assert released["level"] == "strong" and "hook_connect" in released["methods"]            # 대기 종료 → 후킹 조인 상향 (unknown 이 막지 않음)
    att.set_packages({APP_UID: [DEMO_PKG]})
    late = att.upgrade({**flow, "attribution": released})
    assert late["level"] == "exact" and late["socket_owner"]["match"] == "app" and f"uid:{DEMO_PKG}" in late["methods"]


async def test_socket_owner_lookup_without_any_root_shell_warns_once_with_a_single_judgement(tmp_path):
    """셸로 /proc/net/tcp 를 못 읽고(SELinux 거부가 2>/dev/null 로 가려진 빈 출력) adb root·su 도 없는 기기: 경고 1회(판단 화살표 하나),
    상태 failed·사유 기록, 플로우는 근거 없이 사다리 수준 유지."""
    from xraygun.deviceproxy import SOCKET_TABLE_DENIED
    clock = FakeClock()

    class NoRootAdb:
        def shell(self, cmd, timeout=20):
            if cmd.startswith("cat /proc/net/tcp"):
                return ""
            if cmd == "id -u":
                return "2000"
            return "/system/bin/sh: su: inaccessible or not found"

    svc = attr_service(tmp_path, clock=clock, adb=NoRootAdb(), transport="wifi")
    task, _bridge = await start(svc)
    await svc.ingest([from_client(addon.response("https://api.thirdparty.test/d", flow_id="d1", ts=NOW), (DEMO_DEVICE_IP, 40562))])
    await drain(svc)
    assert await wait_until(lambda: svc.status()["attribution_sources"]["uid_lookup"]["state"] == "failed")
    assert svc.status()["attribution_sources"]["uid_lookup"]["error"] == SOCKET_TABLE_DENIED
    warns = [m for lv, m in svc.logs if lv == "warn" and m.startswith("소켓 소유자 조회 실패")]
    assert warns == [f"소켓 소유자 조회 실패: {SOCKET_TABLE_DENIED} (30초 뒤 재확인, 세션·호스트 신호로 계속)"] and warns[0].count("→") == 1
    assert stored(svc, "d1").level == "probable" and "socket_owner" not in stored(svc, "d1").attribution
    await shutdown(svc, task)


async def test_socket_owner_lookup_retries_a_silent_package_map_before_deciding(tmp_path):
    """pm list packages -U·dumpsys 무응답: 경고 1회, 소유자 판단 보류(근거 없음), 5초 뒤 표 재조회 → 같은 대기 플로우가 exact."""
    clock = FakeClock()

    class SilentPm(DemoAdb):
        answer = False

        def shell(self, cmd, timeout=20):
            if not SilentPm.answer and ("pm list packages" in cmd or "dumpsys package" in cmd):
                return ""
            return super().shell(cmd, timeout=timeout)

    svc = attr_service(tmp_path, clock=clock, adb=SilentPm(seed=1), transport="wifi")
    task, _bridge = await start(svc)
    await svc.ingest([from_client(addon.response("https://api.thirdparty.test/a", flow_id="p1", ts=NOW), (DEMO_DEVICE_IP, 40562))])
    await drain(svc)
    fid = stored(svc, "p1").id
    assert await wait_until(lambda: svc._uid_pending.get(fid, [0, 0])[1] >= 1)
    assert stored(svc, "p1").attribution.get("socket_owner") is None and stored(svc, "p1").level == "probable"
    assert [m for lv, m in svc.logs if lv == "warn" and m.startswith("UID 패키지 표")] == [
        "UID 패키지 표 조회 실패 (pm list packages -U·dumpsys package 응답 없음) → 소켓 소유자 판단 보류, 5초 뒤 재조회"]
    SilentPm.answer = True
    clock.advance(1.1)                                                                        # 다음 소켓 조회 (표 재조회는 5초 뒤)
    assert await wait_until(lambda: svc._uid_pending.get(fid, [0, 0])[1] >= 2)
    assert stored(svc, "p1").attribution.get("socket_owner") is None
    clock.advance(4.0)
    assert await wait_until(lambda: stored(svc, "p1").level == "exact")
    assert stored(svc, "p1").attribution["socket_owner"]["match"] == "app" and fid not in svc._uid_pending
    await shutdown(svc, task)


async def test_wireguard_peer_flows_are_exact_only_for_a_single_declared_app(tmp_path):
    clock = FakeClock()
    svc = attr_service(tmp_path, clock=clock, transport="wireguard", proxy_listen="192.168.0.10:51820", wireguard_apps=[DEMO_PKG],
                       uid_lookup=False)
    task, _bridge = await start(svc)
    tunnel = (DEMO_WG_IP, 41522)
    dest = ("203.0.113.10", 443)
    await svc.ingest([
        from_client(addon.response("https://sdk.thirdparty.test/a", flow_id="wg-new", ts=NOW), tunnel, sock=dest, mode="wireguard", port=41522),
        from_client(addon.response("https://sdk.thirdparty.test/b", flow_id="wg-spec", ts=NOW), tunnel, sock=dest,
                    proxy_mode="wireguard:/home/op/.mitmproxy/wg.conf@51820"),
        from_client(addon.response("https://sdk.thirdparty.test/c", flow_id="wg-old", ts=NOW), tunnel, sock=dest),     # 이전 애드온 (모드 없음)
        from_client(addon.response("https://sdk.thirdparty.test/d", flow_id="regular", ts=NOW), tunnel, mode="regular"),  # 정규 리스너
        from_client(addon.response("https://sdk.thirdparty.test/e", flow_id="lan", ts=NOW), (DEMO_DEVICE_IP, 40562), mode="wireguard"),
    ])
    await drain(svc)
    for name in ("wg-new", "wg-spec", "wg-old"):
        f = stored(svc, name)
        assert (f.level, f.score) == ("exact", 1.0) and f"wireguard:{DEMO_WG_IP}" in f.attribution["methods"], name
        assert f.attribution["wireguard"]["apps"] == [DEMO_PKG] and f.attribution["wireguard"]["match"] == "app"
    assert stored(svc, "wg-new").client["mode"] == "wireguard" and stored(svc, "wg-spec").client["mode"] == "wireguard"
    assert stored(svc, "wg-old").attribution["wireguard"]["mode"] is None and "mode" not in stored(svc, "wg-old").client
    assert "wireguard" not in stored(svc, "regular").attribution and "wireguard" not in stored(svc, "lan").attribution
    assert stored(svc, "regular").level == "probable"
    assert ("info", f"WireGuard 앱별 터널 귀속: 피어 {DEMO_WG_IP}, 포함 앱 {DEMO_PKG} → 대상 앱 단독, 터널 플로우 귀속 확정") in svc.logs
    assert svc.status()["attribution_sources"]["wireguard"] == {"state": "active", "peer": DEMO_WG_IP, "apps": [DEMO_PKG], "applied": 3}
    await shutdown(svc, task)

    shared = attr_service(tmp_path / "shared", clock=clock, transport="wireguard", proxy_listen="192.168.0.10:51820",
                          wireguard_apps=[DEMO_PKG, OTHER_PKG], uid_lookup=False)
    task, _bridge = await start(shared)
    await shared.ingest([from_client(addon.response("https://sdk.thirdparty.test/s", flow_id="wg-shared", ts=NOW), tunnel, sock=dest,
                                     mode="wireguard")])
    await drain(shared)
    f = stored(shared, "wg-shared")
    assert f.level == "probable" and f.attribution["wireguard"]["match"] == "shared" and f"wireguard_shared:{DEMO_WG_IP}" in f.attribution["methods"]
    assert any(lv == "warn" and "대상 앱 외 앱 포함, 귀속 상향 없음 (근거만 기록)" in m for lv, m in shared.logs)
    await shutdown(shared, task)
    usb = attr_service(tmp_path / "usb", clock=clock, wireguard_apps=[DEMO_PKG])               # transport: usb → 선언 미적용
    assert usb.attributor.wireguard is None and usb.status()["attribution_sources"]["wireguard"]["state"] == "off"


class HookBridge(FakeEngineBridge):
    """후킹 서비스가 붙은 엔진 브리지 흉내: hook_session_id·hook_skew_ms 와 (memory=True 면) 메모리 버퍼 hook_events."""

    def __init__(self, *args, memory: bool = True, skew_ms: int = 1500, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.buffers = BufferSet(1000)
        self.skew = skew_ms
        self.calls: list[tuple] = []
        if memory:
            self.hook_events = self._hook_events

    def _hook_events(self, scripts=None, since_seq=0, *, kinds=None, limit=1000):
        self.calls.append((tuple(scripts or ()), since_seq, kinds, limit))
        return [e for name in (scripts or []) for e in self.buffers.buffer(name).snapshot(since_seq, kinds=kinds)]

    def hook_session_id(self) -> str | None:
        return HOOK_SID

    def hook_skew_ms(self) -> int | None:
        return self.skew

    def observe(self, script: str, api: str, args: list[str], tags: list[str], device_ms: float) -> HookEvent:
        stored_event, _merged = self.buffers.add(HookEvent(seq=0, ts=device_ms, script=script, kind="evidence", api=api, args=args, tags=tags),
                                                 session=HOOK_SID)
        return stored_event


def hook_bridge(**kwargs) -> HookBridge:
    items = {iid: {"checks": [{"name": n} for n in names]} for iid, names in ALL_SPECS.items()}
    return HookBridge(items, **kwargs)


async def test_hook_join_from_the_memory_buffer_raises_late_flows_and_tracks_merged_occurrences(tmp_path):
    """url·connect 후킹 관측(기기 시각, skew 1.5초)을 호스트·포트·±2초로 조인 → strong. 플로우가 먼저 오고 관측이 늦게 와도 그 시각 창의
    저장 플로우를 다시 귀속하고, 병합된 관측(count·last_ts 갱신)은 last_ts 마다 발생으로 기록해 이후 플로우도 조인한다. 임계를 넘은 플로우는
    트리거를 다시 탄다 (min_attribution 0.7: probable 0.6 → strong 0.8)."""
    clock = FakeClock()
    svc = attr_service(tmp_path, clock=clock, min_attribution=0.7, uid_lookup=False)
    bridge = hook_bridge(memory=True)
    task, bridge = await start(svc, bridge)
    await svc.ingest([addon.response("http://sdk.thirdparty.test/collect?id=1", flow_id="h1", ts=NOW),
                      addon.response("https://other.thirdparty.test/x", flow_id="h-miss", ts=NOW)])
    await drain(svc)
    assert stored(svc, "h1").level == "probable"
    device_ms = (NOW + 0.3) * 1000 + 1500                                                      # 호스트 시각 NOW+0.3 의 기기 시각
    first = bridge.observe("network_apis_android", "okhttp3.Request$Builder.url", ["http", "sdk.thirdparty.test"], ["url", "cleartext"],
                           device_ms)
    clock.advance(0.6)                                                                         # 다음 메모리 폴링 (0.5초, 단조 시각)
    assert await wait_until(lambda: stored(svc, "h1").level == "strong")
    h1 = stored(svc, "h1")
    assert "hook_connect" in h1.attribution["methods"] and stored(svc, "h-miss").level == "probable"
    assert h1.attribution["hook_match"] == {"script": "network_apis_android", "event": f"{HOOK_SID}:{first.seq}",
                                            "api": "okhttp3.Request$Builder.url", "kind": "url", "target": "sdk.thirdparty.test:80",
                                            "delta_ms": 300}
    svc._fire_due_triggers(force=True)
    assert ("NETWORK-01", {"flow.cleartext"}, "flow") in bridge.triggers
    assert bridge.calls and bridge.calls[0][0] == ("network_apis_android", "network_apis_ios") and bridge.calls[0][2] == ("evidence",)
    # 같은 API·인자의 반복 관측은 버퍼에서 병합된다 (count 2, last_ts 갱신) → 새 발생 시각으로 다음 플로우 조인
    merged = bridge.observe("network_apis_android", "okhttp3.Request$Builder.url", ["http", "sdk.thirdparty.test"], ["url", "cleartext"],
                            device_ms + 30_000)
    assert merged.seq == first.seq and merged.count == 2
    await svc.ingest([addon.response("http://sdk.thirdparty.test/collect?id=2", flow_id="h2", ts=NOW + 30.5)])
    await drain(svc)
    clock.advance(0.6)                                                                         # 메모리 폴링 0.5초 (단조 시각)
    assert await wait_until(lambda: stored(svc, "h2").level == "strong")
    assert stored(svc, "h2").attribution["hook_match"]["delta_ms"] == -200
    # connect 이벤트(호스트 대신 IP:포트): 서버 IP 로 조인
    bridge.observe("network_apis_android", "libc.connect", ["203.0.113.10", "port=443", "libflutter.so"], ["connect"], device_ms + 60_000)
    await svc.ingest([addon.response("https://edge.thirdparty.test/p", flow_id="h3", ts=NOW + 60.1)])
    await drain(svc)
    clock.advance(0.6)
    assert await wait_until(lambda: stored(svc, "h3").level == "strong")
    assert stored(svc, "h3").attribution["hook_match"]["kind"] == "connect" and stored(svc, "h3").attribution["hook_match"]["target"] == "203.0.113.10:443"
    sources = svc.status()["attribution_sources"]["hook_join"]
    assert sources["source"] == "memory" and sources["applied"] == 3 and sources["records"] == 3
    assert any(m == "후킹 접속 조인 귀속 적용: network_apis_android sdk.thirdparty.test:80 (±2초) → 귀속 높음" for _lv, m in svc.logs)
    await shutdown(svc, task)
    reloaded = FlowStore(str(tmp_path / "evidence"), clock=clock)
    reloaded.reload()
    assert reloaded.get(h1.id).attribution["hook_match"]["event"] == f"{HOOK_SID}:{first.seq}"


async def test_hook_join_tails_the_hook_evidence_jsonl_including_merged_count_lines(tmp_path):
    """브리지에 hook_events 가 없으면 현재 후킹 세션의 증적 jsonl(실제 SessionWriter 형식)을 이어 읽는다: 새 evidence 줄과 병합 evidence_count
    줄(last_ts)을 모두 발생으로 기록하고, 끝의 미완성 줄은 다음 폴링까지 둔다."""
    clock = FakeClock()
    svc = attr_service(tmp_path, clock=clock, uid_lookup=False)
    bridge = hook_bridge(memory=False, skew_ms=0)
    writer = SessionWriter(str(tmp_path / "evidence"), HOOK_SID)
    buffers = BufferSet(1000)

    def observe(device_ms, args=("https", "api.thirdparty.test")):
        ev, merged = buffers.add(HookEvent(seq=0, ts=device_ms, script="network_apis_android", kind="evidence", api="java.net.URL.$init",
                                           args=list(args), tags=["url"]), session=HOOK_SID)
        writer.count_update(ev) if merged else writer.append(ev)
        writer.flush_counts()
        writer.flush(force=True)
        return ev

    first = observe(NOW * 1000)
    task, bridge = await start(svc, bridge)
    await svc.ingest([addon.response("https://api.thirdparty.test/1", flow_id="j1", ts=NOW + 0.5),
                      addon.response("https://api.thirdparty.test/2", flow_id="j2", ts=NOW + 20.0)])
    await drain(svc)
    assert await wait_until(lambda: stored(svc, "j1").level == "strong")
    assert stored(svc, "j1").attribution["hook_match"]["event"] == f"{HOOK_SID}:{first.seq}" and stored(svc, "j2").level == "probable"
    observe(NOW * 1000 + 19_500)                                                           # 병합 → evidence_count 줄 (last_ts)
    path = tmp_path / "evidence" / "hooks" / HOOK_SID / "network_apis_android.jsonl"
    assert '"kind": "evidence_count"' in path.read_text(encoding="utf-8").splitlines()[-1]
    clock.advance(1.1)                                                                     # jsonl 폴링 1초 (단조 시각)
    assert await wait_until(lambda: stored(svc, "j2").level == "strong")
    assert stored(svc, "j2").attribution["hook_match"]["delta_ms"] == -500
    def append_partial_line() -> None:                                                      # 미완성 줄 (줄바꿈 전)
        with open(path, "a", encoding="utf-8") as fo:
            fo.write('{"seq": 99, "ts": 1')

    await asyncio.to_thread(append_partial_line)
    clock.advance(1.1)
    assert await wait_until(lambda: not svc._hook_tail_busy and svc._last_hook_poll == clock.monotonic())
    await asyncio.sleep(0.05)
    assert svc._hook_tail[str(path)] == path.stat().st_size - len('{"seq": 99, "ts": 1')
    assert svc.status()["attribution_sources"]["hook_join"]["source"] == "evidence"
    await shutdown(svc, task)


def test_hook_targets_parse_the_builtin_network_script_argument_shapes():
    def ev(args, tags, kind="evidence"):
        return {"kind": kind, "args": args, "tags": tags}

    assert hook_targets(ev(["https", "api.demo.test:8443"], ["url"])) == [{"host": "api.demo.test", "port": 8443, "ip": None, "kind": "url"}]
    assert hook_targets(ev(["http", "cdn.demo.test"], ["url", "cleartext"]))[0]["port"] == 80
    assert hook_targets(ev(["api.demo.test", "port=443", "java.net.Socket"], ["connect"])) == [
        {"host": "api.demo.test", "port": 443, "ip": None, "kind": "connect"}]
    assert hook_targets(ev(["10.0.2.2", "port=8081", "native"], ["connect", "plain-socket"])) == [
        {"host": "10.0.2.2", "port": 8081, "ip": "10.0.2.2", "kind": "connect"}]
    assert hook_targets(ev(["GET", "https://api.demo.test/v1/profile?fields=*", "authHeaders=Authorization"], ["url", "auth-header"])) == [
        {"host": "api.demo.test", "port": 443, "ip": None, "kind": "url"}]
    assert hook_targets(ev(["legacy.example.com:80"], ["connect", "plain-tcp-80"]))[0] == {"host": "legacy.example.com", "port": 80, "ip": None,
                                                                                           "kind": "connect"}
    assert hook_targets(ev(["api.demo.test 203.0.113.10:443"], ["connect"])) == [{"host": "api.demo.test", "port": 443, "ip": "203.0.113.10",
                                                                                  "kind": "connect"}]
    assert hook_targets(ev(["- 203.0.113.10:443"], ["connect"])) == [{"host": "203.0.113.10", "port": 443, "ip": "203.0.113.10", "kind": "connect"}]
    assert hook_targets(ev(["[2001:db8::1]:443"], ["connect"]))[0]["ip"] == "2001:db8::1"
    assert hook_targets(ev(["<masked:12>:443"], ["connect"])) == [] and hook_targets(ev(["TLSv1"], ["weak-tls"])) == []
    assert hook_targets(ev(["https", "api.demo.test"], ["url"], kind="log")) == [] and hook_targets(ev(["?", "port=0", "x"], ["connect"])) == []


def test_hook_feed_and_merge_rules_keep_first_evidence_and_never_lower():
    att = Attributor(app=DEMO_PKG, skew_ms=0)
    feed = HookActivityFeed(att)
    base = {"kind": "evidence", "script": "network_apis_ios", "seq": 5, "ts": NOW * 1000, "first_ts": NOW * 1000, "last_ts": NOW * 1000,
            "api": "connect", "args": ["api.demo.test 203.0.113.10:443"], "tags": ["connect"]}
    assert feed.ingest(base, session="s") == [NOW] and feed.ingest(base, session="s") == []          # 같은 발생은 한 번만
    assert feed.ingest(dict(base, last_ts=NOW * 1000 + 4000), session="s") == [NOW + 4]
    assert feed.ingest({"kind": "evidence_count", "ref": 5, "count": 3, "last_ts": NOW * 1000 + 9000}, session="s") == [NOW + 9]
    assert feed.ingest({"kind": "evidence_count", "ref": 5, "count": 3, "last_ts": NOW * 1000 + 9000}, session="s") == []
    assert feed.ingest(dict(base, script="logging_android", seq=6), session="s") == [] and feed.records == 3
    old = {"level": "exact", "score": 1.0, "methods": ["session", "uid:a"], "foreground_app": None,
           "socket_owner": {"uid": 10123, "match": "app"}}
    new = {"level": "strong", "score": 0.8, "methods": ["session", "hook_connect"], "foreground_app": "x", "hook_match": {"target": "h:443"}}
    merged = merge_attribution(old, new)
    assert merged["level"] == "exact" and merged["methods"] == ["session", "uid:a", "hook_connect"] and merged["foreground_app"] is None
    assert merged["socket_owner"] == {"uid": 10123, "match": "app"} and merged["hook_match"] == {"target": "h:443"}
    assert merge_attribution(new, old)["level"] == "exact" and merge_attribution(None, new)["level"] == "strong"
    store = FlowStore(None, persist=False)
    flow = SVC.Flow(id="f-1", kind="http", session="cap-1", source={}, ts=NOW, ts_end=None, client={}, server={}, request=None, response=None,
                    error=None, websocket=None, attribution=dict(new))
    store.append(flow)
    assert store.upgrade_attribution("f-1", {"level": "weak", "score": 0.4, "methods": []}) is None       # 낮은 근거·같은 근거 → 변경 없음
    assert store.upgrade_attribution("f-missing", old) is None
    up = store.upgrade_attribution("f-1", old)
    assert up.level == "exact" and up.attribution["hook_match"] == {"target": "h:443"} and store.get("f-1").attribution["socket_owner"]


def test_client_extras_carry_the_addon_port_and_mode_and_leave_old_events_alone():
    fd = {"client": {"ip": "10.0.0.1", "port": None}}
    SVC.FlowService._client_extras({"client": {"port": 41522, "mode": "WireGuard"}}, fd)
    assert fd["client"] == {"ip": "10.0.0.1", "port": 41522, "mode": "wireguard"}
    fd = {"client": {"ip": "10.0.0.1", "port": 1234}}
    SVC.FlowService._client_extras({"client": {"port": 9, "proxy_mode": "upstream:http://up.test:3128@8081"}}, fd)
    assert fd["client"] == {"ip": "10.0.0.1", "port": 1234, "mode": "upstream"}                       # peername 포트 우선
    for raw in ({"client": {"port": True, "mode": "bogus"}}, {"client": None}, {}, {"client": {"proxy_mode": 7, "port": 70000}}):
        fd = {"client": {"ip": "127.0.0.1", "port": None}}
        SVC.FlowService._client_extras(raw, fd)
        assert fd["client"] == {"ip": "127.0.0.1", "port": None}


def test_connection_level_evidence_overrides_a_coincidental_hook_join():
    """후킹 조인(호스트·시각 일치)은 연결 단위 근거와 어긋나면 올리지 않는다: 소켓 소유자 다른 앱·모르는 uid, WireGuard 포함 앱에 대상 앱 없음.
    조회 대기(hold) 중에는 근거만 남기고, 대기가 끝나면 근거 전체로 다시 계산한다."""
    att = Attributor(app=DEMO_PKG, skew_ms=0)
    att.set_packages({APP_UID: [DEMO_PKG], 10124: [OTHER_PKG]})
    att.add_hook_connect(NOW * 1000, "sdk.shared.test", 443, kind="url", script="network_apis_android", ref="s:1", api="URL")
    att.add_socket_rows(NOW, [{"local_ip": DEMO_DEVICE_IP, "local_port": port, "remote_ip": DEMO_PROXY_IP, "remote_port": 8080,
                               "state": "ESTABLISHED", "uid": uid, "inode": port} for port, uid in ((40562, APP_UID), (40571, 10124), (40590, 10777))])

    def flow(port):
        return {"ts": NOW, "session": "cap-1", "client": {"ip": DEMO_DEVICE_IP, "port": port}, "source": {"listener": f"{DEMO_PROXY_IP}:8080"},
                "request": {"host": "sdk.shared.test", "port": 443}, "server": {}, "attribution": {"level": "probable", "score": 0.6, "methods": []}}

    other = att.upgrade(flow(40571))
    assert other["level"] == "probable" and {"hook_connect", f"uid_other:{OTHER_PKG}"} <= set(other["methods"]) and other["hook_match"]
    att.mark_unmapped({10777})                                                               # 패키지 표 재조회 뒤에도 없는 uid
    assert att.upgrade(flow(40590))["level"] == "probable"                                   # 모르는 uid 도 대상 앱 아님
    assert att.upgrade(flow(40562))["level"] == "exact"                                      # 대상 앱 소켓: UID 가 결정
    held = att.upgrade(flow(40999), hold=True)                                              # 소켓 행 없음 + 조회 대기 → 근거만
    assert held["level"] == "probable" and "hook_connect" in held["methods"]
    released = att.upgrade({**flow(40999), "attribution": held})
    assert released["level"] == "strong"                                                    # 대기 종료 → 후킹 조인 상향
    wg = Attributor(app=DEMO_PKG, skew_ms=0, wireguard_peer=DEMO_WG_IP, wireguard_apps=[OTHER_PKG])
    wg.add_hook_connect(NOW * 1000, "sdk.shared.test", 443)
    tunnel = {**flow(41522), "client": {"ip": DEMO_WG_IP, "port": 41522, "mode": "wireguard"}}
    blocked = wg.upgrade(tunnel)
    assert blocked["level"] == "probable" and blocked["wireguard"]["match"] == "other" and f"wireguard_other:{DEMO_WG_IP}" in blocked["methods"]


async def test_service_holds_hook_raise_until_the_socket_lookup_decides(tmp_path):
    """Wi-Fi 기기에서 대상 앱과 다른 앱이 같은 호스트를 같은 순간 쓰는 경우: 다른 앱 소켓의 플로우는 후킹 조인 근거가 있어도 올라가지 않고,
    소켓 행이 없는(연결이 닫힌) 플로우는 조회 3회가 끝나면 후킹 조인으로 strong 이 된다."""
    clock = FakeClock()
    svc = attr_service(tmp_path, clock=clock, adb=DemoAdb(seed=1), transport="wifi", proxy_listen=f"{DEMO_PROXY_IP}:{DEMO_PROXY_PORT}")
    bridge = hook_bridge(memory=True, skew_ms=0)
    bridge.observe("network_apis_android", "java.net.URL.$init", ["https", "sdk.shared.test"], ["url"], NOW * 1000)
    task, bridge = await start(svc, bridge)
    clock.advance(0.6)
    await asyncio.sleep(0.05)
    await svc.ingest([from_client(addon.response("https://sdk.shared.test/a", flow_id="sh-other", ts=NOW + 0.6), (DEMO_DEVICE_IP, 40571)),
                      from_client(addon.response("https://sdk.shared.test/b", flow_id="sh-mine", ts=NOW + 0.6), (DEMO_DEVICE_IP, 40562)),
                      from_client(addon.response("https://sdk.shared.test/c", flow_id="sh-closed", ts=NOW + 0.6), (DEMO_DEVICE_IP, 40999))])
    await drain(svc)
    assert all(stored(svc, n).level == "probable" and stored(svc, n).attribution.get("hook_match") for n in ("sh-other", "sh-mine", "sh-closed"))
    assert await wait_until(lambda: stored(svc, "sh-mine").level == "exact")
    for _ in range(3):
        clock.advance(1.1)
        await asyncio.sleep(0.15)
    assert not svc._uid_pending
    assert stored(svc, "sh-other").level == "probable" and stored(svc, "sh-other").attribution["socket_owner"]["match"] == "other"
    assert stored(svc, "sh-closed").level == "strong" and "socket_owner" not in stored(svc, "sh-closed").attribution
    await shutdown(svc, task)


# --- P13 리뷰 수정 회귀 (RV:flows-ios A1–A3·A5–A7·A9–A11·A15) ----------------------------------------------------------------

from xraygun.checks import demo as DEMO
from xraygun.deviceproxy import parse_proc_net_tcp


def _sockets_with(owner_by_port: dict[int, int]) -> tuple:
    """DEMO_SOCKETS 사본에서 지정 포트의 uid 만 바꾼 행."""
    return tuple((f, lip, lp, rip, rp, st, owner_by_port.get(lp, uid), ino) for f, lip, lp, rip, rp, st, uid, ino in DEMO.DEMO_SOCKETS)


def test_spec_lists_every_wireguard_attribution_state_the_service_reports(tmp_path):
    """P13 verify-r1 check 11: SPEC 13.12 의 attribution_sources.wireguard.state 열거가 서비스가 실제로 내는 상태 집합과 같다 (unsupported 누락 재발 방지)."""
    import re

    spec = (ROOT / "docs" / "SPEC.md").read_text(encoding="utf-8")
    documented = set(re.search(r"`wireguard\{state\(([a-z|]+)\)", spec).group(1).split("|"))
    seen = set()
    for name, platform, transport, apps in (("and-wg", "android", "wireguard", ["com.example.app"]),
                                            ("ios-wg", "ios", "wireguard", ["com.example.app"]),
                                            ("and-wifi", "android", "wifi", [])):
        cfg = TrafficConfig(enabled=True, transport=transport, proxy_listen="192.168.0.10:8080", wireguard_apps=apps)
        target = Target(platform=platform, package="com.example.app", device="demo", evidence_dir=str(tmp_path / name))
        svc = FlowService(target, cfg, evidence_dir=str(tmp_path / name), project_dir=str(tmp_path))
        seen.add(svc.status()["attribution_sources"]["wireguard"]["state"])
    assert seen == documented == {"active", "unsupported", "off"}


async def test_ios_target_does_not_use_the_wireguard_declaration(tmp_path):
    """A1: iOS WireGuard 앱은 앱별 터널이 없어 모든 앱이 같은 피어로 온다 → iOS 대상에서는 traffic.wireguard_apps 선언을 쓰지 않는다
    (근거·상향 없음, 상태 unsupported, 시작 로그 warn 1줄). Android 대상의 같은 설정은 그대로 적용된다."""
    clock = FakeClock()
    cfg = TrafficConfig(enabled=True, transport="wireguard", proxy_listen="192.168.0.10:51820", wireguard_apps=["com.example.app"],
                        min_attribution=0.9)
    ios = FlowService(Target(platform="ios", package="com.example.app", device="00008110-0000000000000000", evidence_dir=str(tmp_path / "ios")),
                      cfg, evidence_dir=str(tmp_path / "ios"), project_dir=str(tmp_path), clock=clock, tick_interval=0.01)
    assert ios.attributor.wireguard is None
    assert ios.status()["attribution_sources"]["wireguard"] == {"state": "unsupported", "peer": None, "apps": [], "applied": 0}
    task, _bridge = await start(ios, bridge_with(platform="ios"))
    other_app = from_client(addon.response("http://ads.other-vendor.test/pixel?id=1", flow_id="ios-tunnel", ts=NOW), (DEMO_WG_IP, 50111),
                            sock=("93.184.216.34", 80), mode="wireguard", port=50111)
    await ios.ingest([other_app])
    await drain(ios)
    f = stored(ios, "ios-tunnel")
    assert f.level == "probable" and "wireguard" not in f.attribution and not any(m.startswith("wireguard") for m in f.attribution["methods"])
    assert ios.snapshot_for(None, 0.9) == []                                                    # 다른 앱 터널 플로우가 임계 0.9 를 넘지 않음
    assert ("warn", SVC.WG_IOS_LOG) in ios.logs
    await shutdown(ios, task)
    android = FlowService(demo_target(tmp_path / "and", package="com.example.app"), cfg, evidence_dir=str(tmp_path / "and" / "evidence"),
                          clock=clock)
    assert android.attributor.wireguard == {"peer": DEMO_WG_IP, "apps": ["com.example.app"]}
    assert android.status()["attribution_sources"]["wireguard"]["state"] == "active"


async def test_wireguard_declaration_waits_for_and_yields_to_the_measured_socket_owner(tmp_path):
    """A2: 소켓 조회가 가능한 Android 기기에서는 WireGuard 선언(운영자 설정) 상향을 소켓 소유자 판단까지 미루고, 측정한 소유자가 다른 앱이면
    올리지 않는다 (WireGuard 앱이 모든 앱 터널로 남은 경우). 대상 앱 소켓은 UID 로 exact, 소켓 행이 없는(닫힌) 터널 플로우는 조회가 끝나면
    WireGuard 선언으로 exact. exact 인 터널 플로우도 조회 대기에 오른다 (교차 확인)."""
    clock = FakeClock()

    class OtherOwnsTunnel(DemoAdb):
        def shell(self, cmd, timeout=20):
            if cmd.startswith("cat /proc/net/tcp"):
                return DEMO.proc_net_tcp_text(False, _sockets_with({41522: DEMO.APP_IDS[OTHER_PKG]}) + (
                    ("tcp", DEMO_WG_IP, 41530, "203.0.113.10", 443, "01", APP_UID, 81530),))
            return super().shell(cmd, timeout)

    svc = attr_service(tmp_path, clock=clock, adb=OtherOwnsTunnel(seed=1), transport="wireguard", proxy_listen="192.168.0.10:51820",
                       wireguard_apps=[DEMO_PKG])
    task, _bridge = await start(svc)
    dest = ("203.0.113.10", 443)
    await svc.ingest([
        from_client(addon.response("https://ads.other-vendor.test/p", flow_id="wg-other", ts=NOW), (DEMO_WG_IP, 41522), sock=dest,
                    mode="wireguard", port=41522),
        from_client(addon.response("https://api.example.test/mine", flow_id="wg-mine", ts=NOW), (DEMO_WG_IP, 41530), sock=dest,
                    mode="wireguard", port=41530),
        from_client(addon.response("https://sdk.thirdparty.test/closed", flow_id="wg-closed", ts=NOW), (DEMO_WG_IP, 41999), sock=dest,
                    mode="wireguard", port=41999),
    ])
    await drain(svc)
    for name in ("wg-other", "wg-mine", "wg-closed"):                                          # 선언 근거는 남고 상향은 조회 결과까지 보류
        f = stored(svc, name)
        assert f.level != "exact" and f.attribution["wireguard"]["match"] == "app" and f.id in svc._uid_pending, name
    assert await wait_until(lambda: stored(svc, "wg-other").attribution.get("socket_owner") is not None)
    other = stored(svc, "wg-other")
    assert other.level == "probable" and other.attribution["socket_owner"]["match"] == "other"
    assert {f"wireguard:{DEMO_WG_IP}", f"uid_other:{OTHER_PKG}"} <= set(other.attribution["methods"])
    assert stored(svc, "wg-mine").level == "exact" and stored(svc, "wg-mine").attribution["socket_owner"]["match"] == "app"
    for _ in range(3):
        clock.advance(1.1)
        await asyncio.sleep(0.15)
    assert not svc._uid_pending
    closed = stored(svc, "wg-closed")
    assert closed.level == "exact" and "socket_owner" not in closed.attribution                # 소켓 근거 없음 → 대기 종료 뒤 선언 상향
    assert any(lv == "warn" and m.startswith("WireGuard 선언과 소켓 소유자 불일치: 터널 클라이언트 포트 41522 소유 uid 10124")
               and m.endswith("→ WireGuard 선언 귀속 상향 미적용 (WireGuard 앱 Included Applications 설정 확인)") for lv, m in svc.logs)
    await shutdown(svc, task)
    att = Attributor(app=DEMO_PKG, wireguard_peer=DEMO_WG_IP, wireguard_apps=[DEMO_PKG])           # 순수 계산: 보류·모순·해제
    tunnel = {"ts": NOW, "ts_end": NOW + 0.2, "session": "cap-1", "client": {"ip": DEMO_WG_IP, "port": 41600, "mode": "wireguard"},
              "source": {"listener": "203.0.113.10:443"}, "request": {"host": "ads.other-vendor.test", "port": 443}, "server": {}}
    assert att.attribute(tunnel, in_session=True, host_class="third_party_sdk", hold=True)["level"] == "probable"
    assert att.attribute(tunnel, in_session=True, host_class="third_party_sdk")["level"] == "exact"
    att.set_packages({APP_UID: [DEMO_PKG], 10124: [OTHER_PKG]})
    att.add_socket_rows(NOW + 0.5, [{"local_ip": DEMO_WG_IP, "local_port": 41600, "remote_ip": "203.0.113.10", "remote_port": 443,
                                     "state": "ESTABLISHED", "uid": 10124, "inode": 9}])
    contradicted = att.attribute(tunnel, in_session=True, host_class="third_party_sdk")
    assert contradicted["level"] == "probable" and contradicted["socket_owner"]["match"] == "other"


async def test_uid_map_and_socket_rows_follow_the_device_identity(tmp_path):
    """A3: uid → 패키지 표·소켓 관측은 기기 단위다. 재연결 뒤 boot_id 를 확인할 수 없거나(다른 기기) boot_id 가 바뀌면(재연결 이벤트 없이 기기
    교체·재부팅) 이전 기기 연결의 대기 플로우를 먼저 해제하고 표를 비운 뒤 새 기기 표(전체 재조회, 사용자별 교체)로 판단한다. 같은 boot_id 로
    재연결하면 표를 유지한다."""
    clock = FakeClock()

    class PhoneB(DemoAdb):
        """두 번째 기기: uid 10123 = com.b.notes, 대상 앱은 uid 10200 (boot_id 를 읽을 수 없는 빌드)."""

        def shell(self, cmd, timeout=20):
            if cmd.startswith("pm list packages"):
                return "package:com.b.notes uid:10123\npackage:com.example.demoapp uid:10200\n" if "--user" not in cmd else ""
            if cmd.startswith("cat /proc/net/tcp"):
                return DEMO.proc_net_tcp_text(False, (("tcp6", "192.168.0.24", 40700, DEMO_PROXY_IP, DEMO_PROXY_PORT, "01", 10123, 99001),))
            return super().shell(cmd, timeout)

    svc = attr_service(tmp_path, clock=clock, adb=DemoAdb(seed=1), transport="wifi", proxy_listen=f"{DEMO_PROXY_IP}:{DEMO_PROXY_PORT}")
    task, _bridge = await start(svc)
    await svc.ingest([from_client(addon.response("https://api.example.test/a", flow_id="phoneA", ts=NOW), (DEMO_DEVICE_IP, 40562))])
    await drain(svc)
    assert await wait_until(lambda: stored(svc, "phoneA").level == "exact")
    assert svc._uid_boot == DEMO.DEMO_BOOT_ID
    await svc.on_device(False)                                                                 # 같은 기기 재연결: 표 유지 (초기화 로그 없음)
    await svc.on_device(True)
    clock.advance(10)
    await svc.ingest([from_client(addon.response("https://api.example.test/b", flow_id="sameA", ts=NOW + 10), (DEMO_DEVICE_IP, 40564))])
    await drain(svc)
    assert await wait_until(lambda: stored(svc, "sameA").level == "exact")
    assert not [m for lv, m in svc.logs if m.startswith("기기 식별 값(boot_id)")] and svc._uid_verify is False
    await svc.on_device(False)                                                                 # 기기 교체 (target.device 비움 = 첫 기기)
    svc.adb = PhoneB(seed=1)
    await svc.on_device(True)
    clock.advance(40)
    await svc.ingest([from_client(addon.response("https://notes-sync.b-vendor.test/s", flow_id="phoneB", ts=NOW + 50), ("192.168.0.24", 40700))])
    await drain(svc)
    assert await wait_until(lambda: stored(svc, "phoneB").attribution.get("socket_owner") is not None)
    b = stored(svc, "phoneB")
    assert b.level == "probable" and b.attribution["socket_owner"]["packages"] == ["com.b.notes"] and "uid_other:com.b.notes" in b.attribution["methods"]
    assert svc.attributor.packages_for(10123) == ["com.b.notes"] and svc.attributor.packages_for(10200) == [DEMO_PKG]
    assert ("warn", "기기 식별 값(boot_id) 재연결 후 확인 불가 → 소켓 소유자 UID 표·소켓 관측 초기화, 조회 대기 플로우 0건 해제") in svc.logs
    # 재연결 이벤트 없는 교체(엔진 기기 감시 5초 사이)·재부팅: boot_id 변경 → 초기화, 그 전 조회 시점에 대기 중이던 플로우는 이전 기기 판단으로 해제
    svc.adb = DemoAdb(seed=1, boot_id="00000000-1111-2222-3333-444444444444")
    clock.advance(40)
    await svc.ingest([from_client(addon.response("https://api.example.test/c", flow_id="phoneC", ts=NOW + 90), (DEMO_DEVICE_IP, 40562))])
    await drain(svc)
    assert await wait_until(lambda: stored(svc, "phoneC").level == "exact")
    assert ("warn", "기기 식별 값(boot_id) 변경 감지 (다른 기기 연결 또는 재부팅) → 소켓 소유자 UID 표·소켓 관측 초기화, 조회 대기 플로우 0건 해제") in svc.logs
    assert svc._uid_boot == "00000000-1111-2222-3333-444444444444" and svc.attributor.packages_for(10123) == [DEMO_PKG]
    await shutdown(svc, task)
    att = Attributor(app=DEMO_PKG)                                                              # 사용자별 교체: 사라진 uid 는 표에서 빠짐
    att.set_packages({10123: [DEMO_PKG], 1010126: ["com.example.workapp"]})
    att.set_packages({10130: [DEMO_PKG], 10123: ["com.example.reused"]}, replace=True)
    assert att.known_uids() == {10123, 10130, 1010126} and att.packages_for(10123) == ["com.example.reused"]
    att.reset_device()
    assert att.known_uids() == set() and att.unmapped_uids() == set()


def test_hook_join_requires_matching_hostnames_when_both_sides_carry_one():
    """A5: 후킹 기록과 플로우 양쪽에 호스트 이름이 있으면 이름이 같아야 한다 (같은 CDN 주소의 다른 호스트 오인 방지). 서버 IP 비교는 한쪽에
    이름이 없을 때만: IP 인자 connect 기록 ↔ 이름 있는 플로우, 이름 있는 기록 ↔ IP 리터럴 플로우."""
    att = Attributor(app=DEMO_PKG, skew_ms=0)
    feed = HookActivityFeed(att)
    named = {"kind": "evidence", "script": "network_apis_ios", "seq": 7, "ts": NOW * 1000, "first_ts": NOW * 1000, "last_ts": NOW * 1000,
             "api": "connect", "args": ["api.target-app.test 104.16.1.1:443"], "tags": ["connect"]}
    assert feed.ingest(named, session="hk-1") == [NOW]

    def flow(host, server_ip):
        return {"ts": NOW + 0.5, "ts_end": NOW + 0.7, "session": "cap-1", "client": {"ip": "192.168.0.31", "port": 51234},
                "source": {"listener": "192.168.0.10:8080"}, "request": {"host": host, "port": 443},
                "server": {"host": host, "ip": server_ip, "port": 443}, "attribution": {"level": "probable", "score": 0.6, "methods": ["session"]}}

    assert att.hook_match(NOW + 0.5, "tracker.other-vendor.test", 443, "104.16.1.1") is None
    assert att.upgrade(flow("tracker.other-vendor.test", "104.16.1.1")) is None                 # 같은 엣지 IP, 다른 호스트 → 조인 없음
    same = att.upgrade(flow("api.target-app.test", "104.16.1.1"))
    assert same["level"] == "strong" and same["hook_match"]["target"] == "api.target-app.test:443"
    literal = att.upgrade(flow("104.16.1.1", None))                                             # IP 리터럴 플로우 ↔ 이름 있는 기록의 IP
    assert literal["level"] == "strong" and literal["hook_match"]["target"] == "api.target-app.test:443"
    ip_only = Attributor(app=DEMO_PKG, skew_ms=0)                                               # IP 인자 connect 기록 ↔ 이름 있는 플로우의 서버 IP
    ip_only.add_hook_connect(NOW * 1000, "203.0.113.10", 443, kind="connect", script="network_apis_android", ref="s:2", api="libc.connect")
    hit = ip_only.upgrade(flow("edge.thirdparty.test", "203.0.113.10"))
    assert hit["level"] == "strong" and hit["hook_match"]["target"] == "203.0.113.10:443"


async def test_unmapped_app_uid_waits_for_an_immediate_package_refresh_instead_of_freezing_unknown(tmp_path):
    """A7: 대상 앱 재설치(새 appId)처럼 표에 없는 앱 대역 uid 는 'unknown' 으로 굳히지 않고 그 uid 로 패키지 표를 즉시 다시 읽는다 (30초 간격
    제한 무시, uid 별 1회). 재조회 뒤에도 없는 uid 만 'unknown' (미확인 로그, '대상 앱 외 연결' 아님). 시스템 uid 는 바로 판단한다."""
    clock = FakeClock()
    new_uid = 10130

    class Reinstall(DemoAdb):
        reinstalled = False
        pm_calls = 0

        def shell(self, cmd, timeout=20):
            if cmd.startswith("cat /proc/net/tcp"):
                extra = (("tcp6", DEMO_DEVICE_IP, 40590, DEMO_PROXY_IP, DEMO_PROXY_PORT, "01", 10777, 81590),
                         ("tcp6", DEMO_DEVICE_IP, 40591, DEMO_PROXY_IP, DEMO_PROXY_PORT, "01", 0, 81591))
                socks = _sockets_with({40564: new_uid}) if Reinstall.reinstalled else DEMO.DEMO_SOCKETS
                return DEMO.proc_net_tcp_text(False, socks + extra)
            if cmd.startswith("pm list packages"):
                Reinstall.pm_calls += 1
                out = super().shell(cmd, timeout)
                return out.replace(f"uid:{APP_UID}", f"uid:{new_uid}") if Reinstall.reinstalled else out
            return super().shell(cmd, timeout)

    svc = attr_service(tmp_path, clock=clock, adb=Reinstall(seed=1), transport="wifi", proxy_listen=f"{DEMO_PROXY_IP}:{DEMO_PROXY_PORT}")
    task, _bridge = await start(svc)
    await svc.ingest([from_client(addon.response("https://api.example.test/before", flow_id="before", ts=NOW), (DEMO_DEVICE_IP, 40562))])
    await drain(svc)
    assert await wait_until(lambda: stored(svc, "before").level == "exact")
    calls = Reinstall.pm_calls
    Reinstall.reinstalled = True                                                               # adb uninstall + install: 새 appId
    clock.advance(10)                                                                          # 마지막 표 조회 10초 뒤 (30초 간격 제한 안)
    await svc.ingest([from_client(addon.response("https://api.example.test/after", flow_id="after", ts=NOW + 10), (DEMO_DEVICE_IP, 40564)),
                      from_client(addon.response("https://api.example.test/ghost", flow_id="ghost", ts=NOW + 10), (DEMO_DEVICE_IP, 40590)),
                      from_client(addon.response("https://api.example.test/root", flow_id="root", ts=NOW + 10), (DEMO_DEVICE_IP, 40591))])
    await drain(svc)
    assert await wait_until(lambda: stored(svc, "after").attribution.get("socket_owner") is not None)
    after = stored(svc, "after")
    assert after.level == "exact" and after.attribution["socket_owner"] == {
        "uid": new_uid, "packages": [DEMO_PKG], "local": f"{DEMO_DEVICE_IP}:40564", "remote": f"{DEMO_PROXY_IP}:{DEMO_PROXY_PORT}",
        "state": "ESTABLISHED", "match": "app", "ts": NOW + 10}
    assert Reinstall.pm_calls > calls and svc.attributor.packages_for(APP_UID) == []            # 즉시 재조회 + 사용자별 교체 (옛 uid 제거)
    assert await wait_until(lambda: stored(svc, "ghost").attribution.get("socket_owner") is not None)
    ghost, root = stored(svc, "ghost"), stored(svc, "root")
    assert ghost.attribution["socket_owner"]["match"] == "unknown" and 10777 in svc.attributor.unmapped_uids()
    assert root.attribution["socket_owner"]["match"] == "unknown" and root.attribution["socket_owner"]["uid"] == 0
    warns = [m for lv, m in svc.logs if lv == "warn"]
    assert not any("40564" in m for m in warns)                                                 # 재설치된 대상 앱 연결을 다른 앱으로 기록하지 않음
    assert ("소켓 소유자 UID 미확인: 클라이언트 포트 40590 소유 uid 10777 (설치 패키지 표에 없음) → 대상 앱 근거 아님, "
            "귀속 수준 유지 (근거만 기록)") in warns
    await shutdown(svc, task)


async def test_held_raises_are_applied_on_stop_eviction_and_restart(tmp_path, monkeypatch):
    """A9: 소켓 조회를 기다리며 보류한 상향(후킹 조인)은 대기 만료뿐 아니라 stop()·대기 상한 밀려남 때도 적용·기록하고, 강제 종료로 근거만 남은
    플로우는 재시작 때 기록된 근거로 다시 계산한다 (새 근거를 붙이지 않음)."""
    clock = FakeClock()
    svc = attr_service(tmp_path, clock=clock, adb=DemoAdb(seed=1), transport="wifi", proxy_listen=f"{DEMO_PROXY_IP}:{DEMO_PROXY_PORT}")
    bridge = hook_bridge(memory=True, skew_ms=0)
    bridge.observe("network_apis_android", "java.net.URL.$init", ["https", "sdk.shared.test"], ["url"], NOW * 1000)
    task, bridge = await start(svc, bridge)
    clock.advance(0.6)
    await asyncio.sleep(0.05)
    await svc.ingest([from_client(addon.response("https://sdk.shared.test/c", flow_id="held", ts=NOW + 0.6), (DEMO_DEVICE_IP, 40999))])
    await drain(svc)
    held = stored(svc, "held")
    assert held.level == "probable" and "hook_connect" in held.attribution["methods"] and held.id in svc._uid_pending
    await shutdown(svc, task)                                                                  # 조회 대기 15초 안에 서버 종료
    again = FlowStore(str(tmp_path / "evidence"), clock=clock)
    again.reload()
    assert again.get(held.id).level == "strong"                                                # 종료 전에 보류 상향 적용·기록
    # 강제 종료 흉내: 근거·methods 는 있으나 수준이 낮은 기록 → 재시작 시 reapply
    crashed = again.get(held.id)
    crashed.attribution = {"level": "probable", "score": 0.6, "methods": ["session", "listener", "hook_connect"],
                           "hook_match": held.attribution["hook_match"], "foreground_app": None}
    other = again.get(held.id)
    other.id, other.attribution = "f-other", {"level": "probable", "score": 0.6, "methods": ["session"], "foreground_app": None,
                                              "socket_owner": {"uid": 10124, "packages": [OTHER_PKG], "match": "other"},
                                              "hook_match": held.attribution["hook_match"]}
    crash_dir = tmp_path / "crash"
    crash_store = FlowStore(str(crash_dir / "evidence"), clock=clock)
    crash_store.append(crashed)
    crash_store.append(other)
    crash_store.close()
    svc2 = attr_service(crash_dir, clock=clock, adb=DemoAdb(seed=1), transport="wireguard", proxy_listen="192.168.0.10:51820",
                        wireguard_apps=[DEMO_PKG])
    task2, _b2 = await start(svc2)
    restored = svc2.store.get(held.id)
    assert restored.level == "strong" and "wireguard" not in restored.attribution                # 현재 WireGuard 선언을 과거 플로우에 붙이지 않음
    assert svc2.store.get("f-other").level == "probable"                                       # 소켓 근거가 다른 앱이면 재계산해도 근거만
    await shutdown(svc2, task2)
    # 대기 상한에서 밀려난 플로우도 보류 상향 적용
    monkeypatch.setattr(SVC, "UID_PENDING_MAX", 1)
    svc3 = attr_service(tmp_path / "evict", clock=clock, adb=DemoAdb(seed=1), transport="wifi",
                        proxy_listen=f"{DEMO_PROXY_IP}:{DEMO_PROXY_PORT}")
    bridge3 = hook_bridge(memory=True, skew_ms=0)
    bridge3.observe("network_apis_android", "java.net.URL.$init", ["https", "sdk.shared.test"], ["url"], NOW * 1000)
    task3, bridge3 = await start(svc3, bridge3)
    clock.advance(0.6)
    await asyncio.sleep(0.05)
    svc3.device_connected = False                                                              # 조회가 진행되지 않게 (밀려남만 확인)
    await svc3.ingest([from_client(addon.response("https://sdk.shared.test/1", flow_id="e1", ts=NOW + 0.6), (DEMO_DEVICE_IP, 40991)),
                       from_client(addon.response("https://sdk.shared.test/2", flow_id="e2", ts=NOW + 0.7), (DEMO_DEVICE_IP, 40992))])
    await drain(svc3)
    assert stored(svc3, "e1").level == "strong" and stored(svc3, "e1").id not in svc3._uid_pending
    assert stored(svc3, "e2").level == "probable" and stored(svc3, "e2").id in svc3._uid_pending
    await shutdown(svc3, task3)


def test_socket_owner_does_not_guess_between_different_sockets_on_a_reused_port():
    """A10: 창 안 관측이 같은 포트의 서로 다른 소켓(inode·uid)을 가리키면 플로우 수명 구간 안 관측만 쓰고, 없으면 판단하지 않는다. 같은 소켓의
    반복 관측(keep-alive)은 가장 가까운 관측으로 판단한다."""
    att = Attributor(app=DEMO_PKG, skew_ms=0)
    att.set_packages({APP_UID: [DEMO_PKG], 10124: [OTHER_PKG]})
    row = {"local_ip": DEMO_DEVICE_IP, "local_port": 40562, "remote_ip": DEMO_PROXY_IP, "remote_port": 8080, "state": "ESTABLISHED"}
    att.add_socket_rows(NOW + 1.0, [dict(row, uid=10124, inode=111)])                          # 다른 앱 연결이 열려 있던 때
    att.add_socket_rows(NOW + 40.0, [dict(row, uid=APP_UID, inode=222)])                       # 그 뒤 같은 포트를 대상 앱 새 소켓이 재사용

    def flow(ts, end):
        return {"ts": ts, "ts_end": end, "session": "cap-1", "client": {"ip": DEMO_DEVICE_IP, "port": 40562},
                "source": {"listener": f"{DEMO_PROXY_IP}:8080"}, "request": {"host": "ads.other-vendor.test", "port": 443}, "server": {},
                "attribution": {"level": "probable", "score": 0.6, "methods": ["session"]}}

    assert att.socket_owner(flow(NOW, NOW + 0.5)) is None and att.upgrade(flow(NOW, NOW + 0.5)) is None
    inside = att.socket_owner(flow(NOW, NOW + 2.0))                                            # 플로우가 열려 있던 동안의 관측 → 그 소켓
    assert inside["uid"] == 10124 and inside["match"] == "other" and inside["ts"] == NOW + 1.0
    keep = Attributor(app=DEMO_PKG, skew_ms=0)
    keep.set_packages({APP_UID: [DEMO_PKG]})
    for t in (NOW - 3.0, NOW + 30.0):
        keep.add_socket_rows(t, [dict(row, uid=APP_UID, inode=333)])                           # 같은 소켓의 반복 관측
    owner = keep.socket_owner(flow(NOW, NOW + 0.5))
    assert owner["match"] == "app" and owner["ts"] == NOW - 3.0                                # 플로우 구간에 가장 가까운 관측


def test_socket_observation_is_stamped_when_the_table_is_read_not_after_the_package_query(tmp_path):
    """A11: 관측 시각은 /proc/net/tcp 를 읽은 직후 (pm 30초·dumpsys 60초 제한의 느린 조회가 관측 시각을 밀어 +60초 창 밖으로 빼지 않게)."""
    clock = FakeClock()

    class SlowPm(DemoAdb):
        read_at = None

        def shell(self, cmd, timeout=20):
            if cmd.startswith("cat /proc/net/tcp"):
                SlowPm.read_at = clock.now()
            if cmd.startswith("pm list packages"):
                clock.advance(29.0)
            return super().shell(cmd, timeout=timeout)

    svc = FlowService(demo_target(tmp_path), TrafficConfig(enabled=True, transport="wifi"), evidence_dir=str(tmp_path / "evidence"),
                      project_dir=str(tmp_path), clock=clock)
    svc.adb = SlowPm(seed=1)
    res = svc._read_socket_owners()
    assert res["ts"] == SlowPm.read_at and clock.now() - SlowPm.read_at >= 29.0 and res["boot_id"] == DEMO.DEMO_BOOT_ID
    svc.attributor.set_packages(res["packages"])
    svc.attributor.add_socket_rows(res["ts"], res["rows"])
    flow = {"ts": SlowPm.read_at - 40.0, "ts_end": SlowPm.read_at - 39.0, "session": "cap-1", "client": {"ip": DEMO_DEVICE_IP, "port": 40562},
            "source": {"listener": f"{DEMO_PROXY_IP}:8080"}, "request": {"host": "api.example.test", "port": 443}, "server": {}}
    assert svc.attributor.socket_owner(flow)["match"] == "app"                                # 플로우 끝 39초 뒤 관측 → 60초 창 안


def test_ipv6_socket_owner_addresses_are_bracketed_on_both_sides():
    """A15: IPv6 소켓 소유자 근거의 local·remote 모두 [주소]:포트 표기 (대시보드·flows show 에서 포트 구분)."""
    def word_le(addr: str) -> str:
        raw = ipaddress.IPv6Address(addr).packed
        return "".join(raw[i:i + 4][::-1].hex().upper() for i in range(0, 16, 4))

    header = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    line = (f"   0: {word_le('2001:db8::23')}:9E72 {word_le('2001:db8::10')}:1F90 01 00000000:00000000 00:00000000 00000000 10123        0 777 1 "
            "0000000000000000 20 4 30 10 -1\n")
    att = Attributor(app=DEMO_PKG)
    att.set_packages({APP_UID: [DEMO_PKG]})
    att.add_socket_rows(NOW + 0.5, parse_proc_net_tcp(header + line))
    flow = {"ts": NOW, "ts_end": NOW + 0.2, "session": "cap-1", "client": {"ip": "2001:db8::23", "port": 0x9E72},
            "source": {"listener": "[2001:db8::10]:8080"}, "request": {"host": "api.example.test", "port": 443}, "server": {}}
    owner = att.socket_owner(flow)
    assert owner["local"] == "[2001:db8::23]:40562" and owner["remote"] == "[2001:db8::10]:8080" and owner["match"] == "app"


def test_wireguard_peer_that_cannot_be_a_device_tunnel_address_is_ignored():
    """A13 (계산 쪽 방어): 설정 검증을 거치지 않은 루프백·미지정·멀티캐스트 피어는 WireGuard 근거로 쓰지 않는다 (루프백 플로우 오인 방지)."""
    for peer in ("127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "::ffff:127.0.0.1"):
        att = Attributor(app=DEMO_PKG, wireguard_peer=peer, wireguard_apps=[DEMO_PKG])
        assert att.wireguard is None, peer
        loop = {"ts": NOW, "session": "cap-1", "client": {"ip": "127.0.0.1", "port": 40000, "mode": "wireguard"}, "source": {},
                "request": {"host": "api.example.test", "port": 443}, "server": {}}
        assert att.attribute(loop, in_session=True, host_class="unknown")["level"] == "probable"


async def test_hook_join_reads_every_merged_occurrence_from_the_connected_hook_buffer(tmp_path):
    """A6: CLI 엔진 구성이 후킹 서비스 버퍼 조회 함수(HookService.events)를 연결하면(set_hook_events) 같은 호스트 반복 요청의 병합 관측도 매
    발생 시각으로 조인한다 (증적 jsonl 이어 읽기는 count 줄 기록 시점의 마지막 시각만 보여 일부만 조인). 브리지 hook_events 가 없어도 동작."""
    clock = FakeClock()
    buffers = BufferSet(1000)

    def events(scripts=None, since_seq=0, *, kinds=None, limit=1000):
        return buffers.events(scripts, since_seq, kinds=kinds, limit=limit)

    svc = attr_service(tmp_path, clock=clock, uid_lookup=False)
    svc.set_hook_events(events)
    bridge = hook_bridge(memory=False, skew_ms=0)                                              # 브리지에는 hook_events 없음 (엔진 브리지와 같음)
    task, bridge = await start(svc, bridge)
    names = []
    for i in range(30):                                                                        # 30초 동안 1초에 1번 같은 호스트
        buffers.add(HookEvent(seq=0, ts=(NOW + i) * 1000, script="network_apis_android", kind="evidence", api="okhttp3.Request$Builder.url",
                              args=["https", "api.thirdparty.test"], tags=["url"]), session=HOOK_SID)
        await svc.ingest([addon.response(f"https://api.thirdparty.test/r{i}", flow_id=f"r{i}", ts=NOW + i + 0.1)])
        names.append(f"r{i}")
        clock.advance(1.1)
        await drain(svc)
        await asyncio.sleep(0.03)
    assert await wait_until(lambda: all(stored(svc, n).attribution.get("hook_match") for n in names))
    assert all(stored(svc, n).level == "strong" for n in names)
    sources = svc.status()["attribution_sources"]["hook_join"]
    assert sources["source"] == "memory" and sources["applied"] == 30 and sources["records"] == 30
    await shutdown(svc, task)
    svc.set_hook_events(None)
    assert svc._hook_events_fn is None


# --- P14-1(c): IPv6 리스너 근거 ------------------------------------------------------------------------------------------

def test_listener_evidence_tolerates_both_ipv6_spellings_and_ipv4_mapped_listeners():
    """Attributor 의 리스너 비교는 문자열 동일이 아니라 (호스트, 포트) 정규화 키: '[::1]:8080'(현재 표기)·'::1:8080'(P14 이전 저장 표기)·
    전개형 IPv6 가 traffic.proxy_listen '[::1]:8080' 과 같은 리스너, 포트·주소가 다르면 근거 없음. IPv4 사상 리스너는 IPv4 와 같은 리스너."""
    def flow(listener):
        return {"ts": 1000.0, "request": {"host": "api.example.test", "port": 443}, "client": {"ip": "::1"}, "server": {},
                "source": {"listener": listener}}

    v6 = Attributor(app="com.example.app", listener="[::1]:8080")
    for spelling in ("[::1]:8080", "::1:8080", "[0:0:0:0:0:0:0:1]:8080", " [::1]:8080 "):
        assert "listener" in v6.attribute(flow(spelling), in_session=True, host_class="first_party")["methods"], spelling
    for other in ("[::1]:8081", "[::2]:8080", "127.0.0.1:8080", "::1", None, "", "garbage"):
        assert "listener" not in v6.attribute(flow(other), in_session=True, host_class="first_party")["methods"], other
    v4 = Attributor(app="com.example.app", listener="127.0.0.1:8080")
    for spelling in ("127.0.0.1:8080", "::ffff:127.0.0.1:8080", "[::ffff:127.0.0.1]:8080"):
        assert "listener" in v4.attribute(flow(spelling), in_session=True, host_class="first_party")["methods"], spelling
    assert "listener" not in v4.attribute(flow("[::1]:8080"), in_session=True, host_class="first_party")["methods"]
    named = Attributor(app="com.example.app", listener="proxy.lan:8080")
    assert "listener" in named.attribute(flow("PROXY.LAN.:8080"), in_session=True, host_class="first_party")["methods"]


async def test_ipv6_proxy_listener_earns_the_listener_method_end_to_end(tmp_path):
    """수집 → 정규화 → 귀속: IPv6 리스너(sockname ['::1', 8080])로 들어온 플로우가 traffic.proxy_listen '[::1]:8080' 과 맞아 methods 에
    'listener' (P14 이전: source.listener '::1:8080' 이 '[::1]:8080' 과 달라 근거 없음). 다른 포트 리스너의 플로우는 근거 없음."""
    svc = make_service(tmp_path, proxy_listen="[::1]:8080")
    task, _bridge = await start(svc)
    same = addon.response("https://api.example.test/v1/me", flow_id="v6-same")
    same["client"] = dict(same["client"], peername=["::1", 40100], sockname=["::1", 8080, 0, 0])
    other = addon.response("https://api.example.test/v1/other", flow_id="v6-other")
    other["client"] = dict(other["client"], peername=["::1", 40101], sockname=["::1", 8081, 0, 0])
    report = await svc.ingest({"schema": "xraygun.flow/1", "events": [same, other]}, source_ip="::1")
    assert report.accepted == 2
    await drain(svc)
    flows = {f.request["path"].split("?")[0]: f for f in svc.snapshot_for(None, 0.0, True)}
    assert flows["/v1/me"].source["listener"] == "[::1]:8080" and "listener" in flows["/v1/me"].attribution["methods"]
    assert flows["/v1/other"].source["listener"] == "[::1]:8081" and "listener" not in flows["/v1/other"].attribution["methods"]
    await shutdown(svc, task)


# --- P14-2: run() 보다 먼저 불린 stop() 유지, 읽기 전 저장소의 세션 보존 ------------------------------------------------------

def _session_ids(evidence: Path) -> list[str]:
    doc = json.loads((evidence / "flows" / "sessions.json").read_text(encoding="utf-8"))
    return [s["id"] for s in doc["sessions"]]


async def test_stop_before_run_is_sticky_and_keeps_the_recorded_capture_sessions(tmp_path):
    """stop() 이 run() 보다 먼저 불리면 run() 은 저장소 준비·자동 세션·루프 없이 곧바로 반환하고, 그 stop() 이 sessions.json 을 비우지 않는다.
    이전: stop() 이 읽지 않은 저장소를 닫으며 빈 세션 목록으로 덮어쓰고(캡처 세션·ca_trust 단계 소실), run() 은 종료 요청을 잃어 끝나지 않음."""
    first = make_service(tmp_path)
    task, _bridge = await start(first)
    recorded = first.store.active_session().id
    await shutdown(first, task)
    evidence = tmp_path / "evidence"
    assert _session_ids(evidence) == [recorded]
    second = make_service(tmp_path)
    await second.stop()
    assert _session_ids(evidence) == [recorded]                                       # 디스크 세션 보존
    await asyncio.wait_for(second.run(bridge_with()), 2.0)
    assert not second._loops and not second._started and second.store.active_session() is None
    assert _session_ids(evidence) == [recorded]                                       # 자동 세션을 열지 않음
    await second.stop()                                                               # 멱등
    third = make_service(tmp_path)
    task, _bridge = await start(third)
    assert recorded in [s.id for s in third.store.sessions()]
    await shutdown(third, task)


async def test_stop_during_store_preparation_returns_without_loops_or_auto_session(tmp_path):
    """run() 의 저장소 복원(작업 스레드) 중에 stop() 이 불리면 복원 뒤 자동 세션·수집 워커·주기 루프를 만들지 않고 반환한다
    (이전: stop() 이 루프를 취소한 뒤 run() 이 새 자동 세션을 열고 루프를 띄워 종료한 서비스에 작업이 남음)."""
    import threading

    first = make_service(tmp_path)
    task, _bridge = await start(first)
    recorded = first.store.active_session().id
    await shutdown(first, task)
    svc = make_service(tmp_path)
    entered, release = threading.Event(), threading.Event()
    prepare = svc._prepare_store

    def slow_prepare() -> None:
        entered.set()
        release.wait(5.0)
        prepare()

    svc._prepare_store = slow_prepare
    task = asyncio.create_task(svc.run(bridge_with()))
    for _ in range(500):
        if entered.is_set():
            break
        await asyncio.sleep(0.005)
    assert entered.is_set()
    stopping = asyncio.create_task(svc.stop())
    await asyncio.sleep(0.05)
    release.set()
    await asyncio.wait_for(stopping, 5.0)
    await asyncio.wait_for(task, 5.0)
    assert not [t for t in svc._loops if not t.done()] and svc.store.active_session() is None
    assert _session_ids(tmp_path / "evidence") == [recorded]


async def test_engine_start_then_immediate_stop_keeps_the_traffic_store_sessions(tmp_path):
    """엔진 시작 직후 종료(서비스 작업이 한 번도 돌지 않은 경로: 엔진은 작업을 취소하고 stop() 만 부른다)가 실제 FlowService 의
    sessions.json 을 지우지 않는다 (이전: 세션 1개 → 0개)."""
    from xraygun.checklist import load_checklist
    from xraygun.engine import Engine

    checklist = load_checklist(str(ROOT / "tests" / "fixtures" / "cli_checklist.yaml"))
    target = Target(platform="android", package="com.example.app", device="demo", evidence_dir=str(tmp_path / "evidence"))
    first = make_service(tmp_path)
    task, _bridge = await start(first)
    recorded = first.store.active_session().id
    await shutdown(first, task)
    engine = Engine(checklist, target, run_on_start=False, traffic=make_service(tmp_path), device_poll=0, watch_inputs=False)
    await engine.start()
    await engine.stop()
    assert _session_ids(tmp_path / "evidence") == [recorded]


def test_store_saved_before_reload_merges_the_sessions_on_disk(tmp_path):
    """FlowStore 가 sessions.json 을 읽기 전에 저장하면(run() 전 수집·종료) 메모리에 없는 디스크 세션과 디스크 활성 표식을 보존해 합친다.
    읽은 뒤에는 메모리 목록이 그대로 기록된다."""
    from xraygun.flows.store import FlowStore

    evidence = tmp_path / "evidence"
    clock = FakeClock()
    a = FlowStore(evidence, clock=clock)
    a.reload()
    s1 = a.start_session(name="phase-1", ca_trust="none")
    a.close()
    clock.advance(60)
    b = FlowStore(evidence, clock=clock)                                               # reload 전
    b.save_sessions()
    assert _session_ids(evidence) == [s1.id]
    doc = json.loads((evidence / "flows" / "sessions.json").read_text(encoding="utf-8"))
    assert doc["active"] == s1.id                                                      # 디스크 활성 표식 유지
    s2 = b.start_session(name="phase-2", ca_trust="user")
    b.save_sessions()
    assert _session_ids(evidence) == [s1.id, s2.id]
    c = FlowStore(evidence, clock=clock)
    c.reload()
    assert [s.id for s in c.sessions()] == [s1.id, s2.id]


# --- P14-5(a): SDK 샌드박스·격리 프로세스 uid -------------------------------------------------------------------------------

def test_sdk_sandbox_and_isolated_uid_ranges_follow_android_process_constants():
    """Process.getSdkSandboxUid(앱 uid) = 앱 uid + 10000 (appId 20000–29999), Process.isIsolatedUid: appId 99000–99999·90000–98999, 사용자 무관."""
    from xraygun.flows.attribution import is_app_uid, is_isolated_uid, owning_app_uid

    assert owning_app_uid(10123) == 10123 and owning_app_uid(20123) == 10123 and owning_app_uid(29999) == 19999
    assert owning_app_uid(1020123) == 1010123 and owning_app_uid(1010123) == 1010123              # 업무 프로필(사용자 10)
    assert [owning_app_uid(u) for u in (0, 1000, 2000, 9999, 30000, 50123, 99012, 90001, -1, "x", None)] == [None] * 11
    assert is_isolated_uid(99000) and is_isolated_uid(99999) and is_isolated_uid(1099012) and is_isolated_uid(90000)
    assert not is_isolated_uid(98999 + 1001) and not is_isolated_uid(20123) and not is_isolated_uid(10123) and not is_isolated_uid("x")
    assert not is_app_uid(20123) and not is_app_uid(99012)


def test_sdk_sandbox_socket_belongs_to_the_owning_app_and_isolated_socket_is_unknown_with_a_reason():
    """SDK 런타임(Android 13 이상) 샌드박스 프로세스의 소켓은 소유 앱 uid(uid − 10000)의 패키지로 판정 (대상 앱이면 exact, 근거에 owner_uid·사유),
    격리 프로세스 uid 는 소유 앱을 알 수 없어 재조회를 기다리지 않고 바로 'unknown' + 사유. 소유 앱 uid 가 표에 없으면 재조회 확인 전 보류."""
    from xraygun.flows.attribution import ISOLATED_REASON

    att = Attributor(app=DEMO_PKG)
    att.set_packages({APP_UID: [DEMO_PKG], 10200: ["com.example.other"]})
    sandbox, other_sandbox, isolated, unmapped_sandbox = APP_UID + 10000, 20200, 99012, 20999

    def row(port, uid):
        return {"local_ip": DEMO_DEVICE_IP, "local_port": port, "remote_ip": DEMO_PROXY_IP, "remote_port": 8080, "state": "ESTABLISHED",
                "uid": uid, "inode": port}

    att.add_socket_rows(NOW, [row(40700, sandbox), row(40701, other_sandbox), row(40702, isolated), row(40703, unmapped_sandbox)])

    def flow(port):
        return {"ts": NOW, "ts_end": NOW + 0.2, "session": "cap-1", "client": {"ip": DEMO_DEVICE_IP, "port": port},
                "source": {"listener": f"{DEMO_PROXY_IP}:8080"}, "request": {"host": "ads.sdk.test", "port": 443}, "server": {},
                "attribution": {"level": "probable", "score": 0.6, "methods": ["session"]}}

    assert att.packages_for(sandbox) == [DEMO_PKG] and att.packages_for(isolated) == [] and att.packages_for(other_sandbox) == ["com.example.other"]
    mine = att.upgrade(flow(40700))
    assert mine["level"] == "exact" and f"uid:{DEMO_PKG}" in mine["methods"]
    assert mine["socket_owner"]["match"] == "app" and mine["socket_owner"]["uid"] == sandbox and mine["socket_owner"]["owner_uid"] == APP_UID
    assert mine["socket_owner"]["reason"] == f"SDK 샌드박스 프로세스 (소유 앱 uid {APP_UID})"
    theirs = att.upgrade(flow(40701))
    assert theirs["level"] == "probable" and theirs["socket_owner"]["match"] == "other" and "uid_other:com.example.other" in theirs["methods"]
    iso = att.upgrade(flow(40702))
    assert iso["level"] == "probable" and iso["socket_owner"]["match"] == "unknown" and iso["socket_owner"]["reason"] == ISOLATED_REASON
    assert "owner_uid" not in iso["socket_owner"] and "uid_other:99012" in iso["methods"]
    assert att.upgrade(flow(40703)) is None                                                    # 소유 앱 uid 10999 미확인: 재조회 전 보류
    att.mark_unmapped({unmapped_sandbox - 10000})
    late = att.upgrade(flow(40703))
    assert late["socket_owner"]["match"] == "unknown" and late["socket_owner"]["owner_uid"] == 10999


async def test_sdk_sandbox_owner_missing_from_the_package_map_triggers_an_immediate_refresh(tmp_path):
    """서비스: 표에 없는 소유 앱의 SDK 샌드박스 소켓은 앱 uid 와 같이 소유 앱 uid 로 패키지 표를 즉시 다시 읽는다 (30초 간격 제한 무시)."""
    clock = FakeClock()
    sandbox = 20140

    class Sandbox(DemoAdb):
        pm_calls = 0
        installed = False                                    # 새 앱 설치 + SDK 런타임 기동 (소켓·패키지가 함께 나타남)

        def shell(self, cmd, timeout=20):
            if cmd.startswith("cat /proc/net/tcp"):
                extra = (("tcp6", DEMO_DEVICE_IP, 40710, DEMO_PROXY_IP, DEMO_PROXY_PORT, "01", sandbox, 81710),) if Sandbox.installed else ()
                return DEMO.proc_net_tcp_text(False, DEMO.DEMO_SOCKETS + extra)
            if cmd.startswith("pm list packages"):
                Sandbox.pm_calls += 1
                out = super().shell(cmd, timeout)
                return out + ("\npackage:com.example.sdkhost uid:10140" if Sandbox.installed else "")
            return super().shell(cmd, timeout)

    svc = attr_service(tmp_path, clock=clock, adb=Sandbox(seed=1), transport="wifi", proxy_listen=f"{DEMO_PROXY_IP}:{DEMO_PROXY_PORT}")
    task, _bridge = await start(svc)
    await svc.ingest([from_client(addon.response("https://api.example.test/before", flow_id="before", ts=NOW), (DEMO_DEVICE_IP, 40562))])
    await drain(svc)
    assert await wait_until(lambda: stored(svc, "before").level == "exact")
    calls = Sandbox.pm_calls
    Sandbox.installed = True
    clock.advance(10)                                                                          # 마지막 표 조회 10초 뒤 (30초 간격 제한 안)
    await svc.ingest([from_client(addon.response("https://ads.sdk.test/b", flow_id="sdk", ts=NOW + 10), (DEMO_DEVICE_IP, 40710))])
    await drain(svc)
    assert await wait_until(lambda: stored(svc, "sdk").attribution.get("socket_owner") is not None)
    owner = stored(svc, "sdk").attribution["socket_owner"]
    assert Sandbox.pm_calls > calls and owner["match"] == "other" and owner["packages"] == ["com.example.sdkhost"]
    assert owner["owner_uid"] == 10140 and owner["uid"] == sandbox
    await shutdown(svc, task)
