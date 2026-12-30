"""서버 재시작 뒤의 판정 유지 (ERR-01) 테스트.

저장된 플로우로 계속 판정하는지, 자동 세션이 이전 세션의 발견을 지우지 않는지, 다른 앱·기기·빌드의 기록을 쓰지 않는지, 대기 결과(data.waiting)가 이전
결과를 지우지 않는지 확인한다. 실제 FlowService·Engine 을 쓰고 기기는 시뮬레이션 백엔드다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import asyncio
import json
import os
import time

import pytest

from xraygun import engine as E
from xraygun.checklist import Checklist
from xraygun.checks.base import CheckContext, errored, failed, get_check, is_proof, passed, register, review, skipped
from xraygun.config import TrafficConfig
from xraygun.engine import Engine
from xraygun.flows import FlowService, FlowStore
from xraygun.flows.demo import demo_traffic_dir
from xraygun.flows.model import Flow
from xraygun.models import CheckItem, CheckSpec, Target
from xraygun.report import render_json, render_markdown
from tests.fakes import FakeClock, FakeHooksService, make_flow
from tests.fakes.hooks_fakes import FakeEngineBridge

PACKAGE = "com.example.demoapp"
WAITING = "트래픽 수집 대기 중 → 플로우 수신 후 재평가"


# --- 트래픽 서비스: 저장된 플로우와 세션 선택 ------------------------------------------------------

async def serve(tmp_path: Path, clock: FakeClock, *, auto: bool = True, other_build=(), **target) -> FlowService:
    """서버를 한 번 켠 상태의 트래픽 서비스: 저장소 복원 → 자동 세션."""
    fields = {"platform": "android", "package": PACKAGE, "device": "demo", "evidence_dir": str(tmp_path / "ev"), **target}
    svc = FlowService(Target(**fields), TrafficConfig(enabled=True, auto_session=auto, first_party_hosts=["*.demo.test"]),
                      evidence_dir=fields["evidence_dir"], clock=clock)
    svc.bridge = FakeEngineBridge({})
    svc.bridge.other_build_session = lambda sid: sid in other_build
    clock.advance(60)
    svc._prepare_store()
    await svc._on_started()
    return svc


def shut(svc: FlowService, clock: FakeClock) -> None:
    clock.advance(60)
    if svc.active_session() is not None:
        svc.store.stop_session(reason="server-stop")
    svc.store.close()


def feed(svc: FlowService, clock: FakeClock, *flows: dict) -> str:
    """활성 세션에 플로우 적재 → 세션 id."""
    sess = svc.active_session()
    for i, over in enumerate(flows):
        clock.advance(1)
        flow = make_flow(**{"ts": clock.now(), "path": f"/p{i}", **over})
        svc._append_flows([Flow.from_dict({**flow.to_dict(), "session": sess.id, "ca_trust": sess.ca_trust})])
    return sess.id


def check(svc: FlowService, name: str, item: str, params: dict | None = None):
    ctx = CheckContext(target=svc.target, item=CheckItem(id=item, group="G", title="t", checks=[CheckSpec(name, params or {})]), state={}, traffic=svc)
    return get_check(name).fn(ctx, dict(params or {}))


CLEAR = {"scheme": "http"}
PIN_ERROR = {"msg": "The client does not trust the proxy's certificate for api.demo.test:443 (OpenSSL Error([('SSL routines', '', 'ssl/tls alert unknown ca')]))",
             "ts": 0}


async def operator_round(tmp_path: Path, clock: FakeClock, *flows: dict, **fields) -> str:
    """점검자가 세션 하나로 플로우를 수집하고 서버를 끔 → 세션 id."""
    svc = await serve(tmp_path, clock)
    await svc.session_action("start", name="1차", **{"ca_trust": "system", **fields})
    sid = feed(svc, clock, *flows)
    shut(svc, clock)
    return sid


async def test_verdict_uses_the_stored_flows_right_after_a_restart(tmp_path):
    clock = FakeClock()
    first = await operator_round(tmp_path, clock, CLEAR, {})
    svc = await serve(tmp_path, clock)
    auto = svc.active_session()
    got = check(svc, "flow.cleartext", "NETWORK-03")
    assert svc.received_any is False and got.status == "fail"
    assert got.data["session"] == first and got.data["carried"] == [first] and got.data["flows"] == 2
    assert got.summary.endswith(f"(이전 세션 {first} 플로우 기준)")
    assert any(line.startswith(f"이전 세션 근거: {first} (1차, 플로우 2건, 종료 ") for line in got.evidence)
    # 이전 세션을 다시 열거나 CA 신뢰 상태를 물려주지 않는다
    assert auto.auto and auto.ca_trust == "unknown" and svc.store.get_session(first).ended_reason == "server-stop"


async def test_flows_of_the_automatic_session_are_added_to_the_previous_session(tmp_path):
    clock = FakeClock()
    first = await operator_round(tmp_path, clock, CLEAR)
    svc = await serve(tmp_path, clock)
    auto = feed(svc, clock, {}, {})
    got = check(svc, "flow.cleartext", "NETWORK-03")
    assert got.status == "fail" and got.data["session"] == auto and got.data["carried"] == [first] and got.data["flows"] == 3
    assert f"세션 {auto} (CA 미확인), {first} (CA 시스템 저장소)" in got.evidence[0] and got.summary.endswith(f"(이전 세션 {first} 플로우 포함)")
    shut(svc, clock)
    again = await serve(tmp_path, clock)                              # 자동 세션이 이어져도 직전 점검자 세션까지 본다
    got = check(again, "flow.cleartext", "NETWORK-03")
    assert got.status == "fail" and got.data["carried"] == [auto, first]


async def test_session_started_by_the_operator_is_a_new_round(tmp_path):
    clock = FakeClock()
    await operator_round(tmp_path, clock, CLEAR)
    svc = await serve(tmp_path, clock)
    feed(svc, clock, CLEAR)
    await svc.session_action("start", name="2차")
    second = feed(svc, clock, {})
    got = check(svc, "flow.cleartext", "NETWORK-03")
    assert got.status == "pass" and got.data["session"] == second and got.data["flows"] == 1 and "carried" not in got.data
    shut(svc, clock)
    svc = await serve(tmp_path, clock)                                # 재시작해도 2차 회차까지만 거슬러 올라간다
    got = check(svc, "flow.cleartext", "NETWORK-03")
    assert got.status == "pass" and got.data["support_only"] is True and got.data["carried"] == [second]


async def test_empty_store_still_waits(tmp_path):
    clock = FakeClock()
    shut(await serve(tmp_path, clock), clock)                         # 트래픽만 켜고 아무것도 받지 않은 실행
    svc = await serve(tmp_path, clock)
    for name, item in (("flow.cleartext", "NETWORK-03"), ("flow.tls", "NETWORK-03"), ("flow.pinning", "NETWORK-06"), ("flow.session", "AUTH-02")):
        got = check(svc, name, item)
        assert (got.status, got.summary, got.data) == ("skip", WAITING, {"waiting": True})


@pytest.mark.parametrize("other", [{"package": "com.example.other"}, {"device": "R3CN30ABCD"}, {"platform": "ios"}])
async def test_sessions_of_another_target_are_not_used(tmp_path, other):
    clock = FakeClock()
    first = await operator_round(tmp_path, clock, CLEAR, {"path": "/x"})
    svc = await serve(tmp_path, clock, **other)
    assert check(svc, "flow.cleartext", "NETWORK-03").status == "skip" and check(svc, "flow.pinning", "NETWORK-06").status == "skip"
    auto = feed(svc, clock, {})
    clear, every = (check(svc, "flow.cleartext", "NETWORK-03", {"session": policy}) for policy in ("current", "all"))
    pin = check(svc, "flow.pinning", "NETWORK-06")
    assert clear.status == "pass" and clear.data["session"] == auto and "carried" not in clear.data
    assert pin.status == "review" and pin.data["pinning_by_session"] == {} and every.data["flows"] == 1
    shut(svc, clock)
    back = await serve(tmp_path, clock)                               # 원래 대상으로 돌아오면 다른 대상의 자동 세션은 건너뛴다
    got = check(back, "flow.cleartext", "NETWORK-03")
    assert got.status == "fail" and got.data["carried"] == [first]


async def test_sessions_of_another_target_are_not_the_latest_session(tmp_path):
    """자동 세션을 쓰지 않는 설정: 활성 세션이 없을 때 고르는 최근 세션도 점검 대상의 것이어야 한다."""
    clock = FakeClock()
    first = await operator_round(tmp_path, clock, CLEAR)
    svc = await serve(tmp_path, clock, auto=False)
    got = check(svc, "flow.cleartext", "NETWORK-03")
    assert got.status == "fail" and got.data["session"] == first and got.data["carried"] == [first]
    svc = await serve(tmp_path, clock, auto=False, package="com.example.other")
    svc._received_any = True
    assert check(svc, "flow.cleartext", "NETWORK-03").status == "review" and svc.select_session("current") is None
    assert svc.select_session(first).id == first                      # id 로 지정한 세션은 그대로 쓴다


async def test_sessions_of_another_build_are_not_carried(tmp_path):
    clock = FakeClock()
    first = await operator_round(tmp_path, clock, CLEAR)
    svc = await serve(tmp_path, clock)
    assert check(svc, "flow.cleartext", "NETWORK-03").status == "fail"
    shut(svc, clock)
    svc = await serve(tmp_path, clock, other_build=[first])
    assert check(svc, "flow.cleartext", "NETWORK-03").status == "skip"
    auto = feed(svc, clock, {})
    got = check(svc, "flow.cleartext", "NETWORK-03")
    assert got.status == "pass" and got.data["session"] == auto and "carried" not in got.data
    assert first not in [s.id for s in svc.carried_sessions(auto)]


async def test_resumed_session_is_not_an_earlier_session(tmp_path):
    clock = FakeClock()
    first = await operator_round(tmp_path, clock, CLEAR)
    svc = await serve(tmp_path, clock)
    assert check(svc, "flow.cleartext", "NETWORK-03").data.get("carried") == [first]
    await svc.session_action("resume", id=first)
    got = check(svc, "flow.cleartext", "NETWORK-03")
    assert got.status == "fail" and got.data["session"] == first and "carried" not in got.data


async def test_pinning_does_not_apply_the_earlier_ca_state_to_new_flows(tmp_path):
    """재시작 뒤 기기에서 CA 가 없어졌으면 모든 HTTPS 가 실패한다: 새 실패를 이전 세션의 CA 신뢰 상태로 해석해 양호로 만들면 안 된다."""
    clock = FakeClock()
    first = await operator_round(tmp_path, clock, *[{} for _ in range(3)], ca_hash="c8750f0d")
    svc = await serve(tmp_path, clock)
    assert check(svc, "flow.pinning", "NETWORK-06").status == "fail"
    failure = {"kind": "tls_failed", "error": PIN_ERROR}
    auto = feed(svc, clock, *[failure for _ in range(30)])
    got = check(svc, "flow.pinning", "NETWORK-06")
    assert got.status == "fail" and got.data["session"] == first and got.data["pinning_by_session"] == {first: {"api.demo.test": "fail"}}
    assert svc.store.get_session(auto).ca_trust == "unknown"
    await svc.session_action("update", ca_trust="none")               # CA 가 없음을 기록해도 시스템 단계의 발견은 남는다
    assert check(svc, "flow.pinning", "NETWORK-06").data["session"] == first


async def test_ca_state_recorded_on_an_automatic_session_keeps_the_earlier_finding(tmp_path):
    clock = FakeClock()
    first = await operator_round(tmp_path, clock, {})
    svc = await serve(tmp_path, clock)
    await svc.session_action("update", ca_trust="system")
    empty = check(svc, "flow.pinning", "NETWORK-06")
    assert empty.status == "fail" and empty.data["session"] == first and empty.data["carried"] == [first]
    auto = feed(svc, clock, {"kind": "tls_failed", "error": PIN_ERROR})
    assert check(svc, "flow.pinning", "NETWORK-06").data["session"] == first       # 같은 빌드에서 이미 복호화가 확인됨
    feed(svc, clock, {"host": "www.demo.test"})
    both = check(svc, "flow.pinning", "NETWORK-06")
    assert both.status == "fail" and both.data["session"] == auto and "carried" not in both.data
    await svc.session_action("start", name="2차", ca_trust="system")               # 점검자 세션은 그 세션만 본다
    assert check(svc, "flow.pinning", "NETWORK-06").status == "review"


async def test_tls_floor_recorded_on_an_automatic_session_keeps_the_earlier_finding(tmp_path):
    clock = FakeClock()
    old = {"client": {"ip": "127.0.0.1", "port": 1, "tls": True, "tls_version": "TLSv1.1", "cipher": "ECDHE-RSA-AES128-SHA", "sni": "api.demo.test"}}
    first = await operator_round(tmp_path, clock, old, tls_floor_lowered=True)
    svc = await serve(tmp_path, clock)
    assert check(svc, "flow.tls", "NETWORK-03").status == "fail"
    await svc.session_action("update", tls_floor_lowered=True)
    feed(svc, clock, {})
    got = check(svc, "flow.tls", "NETWORK-03")
    assert got.status == "fail" and got.data["carried"] == [first] and got.data["counts"]["lowered"] is True


async def test_evicted_flows_of_the_earlier_session_still_lower_a_pass(tmp_path):
    """이전 세션의 플로우가 메모리 상한 밖이면 이어 본 양호도 확정 근거가 아니다 (재시작 전과 같음)."""
    clock = FakeClock()
    first = await operator_round(tmp_path, clock, *[{"method": "POST"} for _ in range(25)])
    svc = await serve(tmp_path, clock)
    assert "support_only" not in check(svc, "flow.cleartext", "NETWORK-03").data
    shut(svc, clock)
    path = tmp_path / "ev" / "flows" / "sessions.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    next(s for s in doc["sessions"] if s["id"] == first)["flows"] = 40
    path.write_text(json.dumps(doc), encoding="utf-8")
    svc = await serve(tmp_path, clock)
    got = check(svc, "flow.cleartext", "NETWORK-03")
    assert got.status == "pass" and got.data["support_only"] is True and "메모리·복원 범위 밖 플로우 15건" in got.summary


async def test_consent_marker_applies_to_its_own_session(tmp_path):
    clock = FakeClock()
    svc = await serve(tmp_path, clock)
    await svc.session_action("start", name="1차")
    tracker = {"host": "ads.tracker.test", "host_class": "tracker"}
    clock.advance(5)
    await svc.session_action("mark", kind="consent")
    clock.advance(5)
    feed(svc, clock, tracker)                                         # 1차: 동의 뒤의 접속
    shut(svc, clock)
    svc = await serve(tmp_path, clock)
    assert check(svc, "flow.hosts", "PRIVACY-07").status == "review"  # 1차의 접속 기록으로 판정
    feed(svc, clock, tracker)
    assert check(svc, "flow.hosts", "PRIVACY-07").data["counts"]["consent_before"] == 0
    clock.advance(5)
    await svc.session_action("mark", kind="consent")
    assert check(svc, "flow.hosts", "PRIVACY-07").data["counts"]["consent_before"] == 1    # 이번 세션의 동의 전 접속만


async def test_idle_automatic_session_is_not_observation_time(tmp_path):
    clock = FakeClock()
    svc = await serve(tmp_path, clock)
    await svc.session_action("start", name="1차")
    feed(svc, clock, {})
    clock.advance(200)
    shut(svc, clock)
    before = svc.store.sessions()[-1]
    svc = await serve(tmp_path, clock)
    clock.advance(10_000)
    got = check(svc, "flow.update", "CODE-04")
    assert got.data["counts"]["session_seconds"] == before.duration_seconds(0) == 261


def saved_sessions(tmp_path: Path) -> dict:
    return json.loads((tmp_path / "ev" / "flows" / "sessions.json").read_text(encoding="utf-8"))


async def test_downtime_after_a_crash_is_not_observation_time(tmp_path):
    """강제 종료한 서버의 세션은 서버가 마지막으로 남긴 시각에 끝난 것으로 본다: 꺼져 있던 시간이 관측 시간이 되면 부재 판정이 나온다."""
    clock = FakeClock()
    svc = await serve(tmp_path, clock)
    await svc.session_action("start", name="1차")
    first, svc.loop = feed(svc, clock, {}), asyncio.get_running_loop()
    for _ in range(4):                                                # 새 플로우가 없어도 확인 시각을 남긴다
        clock.advance(11)
        svc._tick()
        while svc._flushing:
            await asyncio.sleep(0.01)
    clock.advance(8 * 3600)                                           # 세션을 닫지 못한 채 꺼짐
    svc = await serve(tmp_path, clock)
    sess = svc.store.get_session(first)
    assert sess.ended_reason == "server-stop" and sess.duration_seconds(0) == 45
    for absent, status in (("pass", "review"), ("fail", "review")):
        got = check(svc, "flow.update", "CODE-04", {"absent_status": absent})
        assert got.status == status and got.data["counts"]["session_seconds"] == 45


async def test_crashed_session_of_the_previous_format_ends_when_the_file_was_written(tmp_path):
    clock = FakeClock()
    svc = await serve(tmp_path, clock)
    await svc.session_action("start", name="1차")
    first = feed(svc, clock, {})
    svc.store.flush(force=True)
    path = tmp_path / "ev" / "flows" / "sessions.json"
    doc = saved_sessions(tmp_path)
    for seen, written, seconds in ((None, clock.now() + 30, 31), ("bogus", clock.now() + 30, 31), (7, clock.now() + 30, 31), (None, clock.now() - 9000, 0)):
        path.write_text(json.dumps({**doc, "seen": seen}), encoding="utf-8")
        os.utime(path, (written, written))
        later = FakeClock(clock.now() + 8 * 3600)
        assert (await serve(tmp_path, later)).store.get_session(first).duration_seconds(0) == seconds


async def test_offline_import_does_not_extend_a_crashed_session(tmp_path):
    clock = FakeClock()
    svc = await serve(tmp_path, clock)
    await svc.session_action("start", name="1차")
    first = feed(svc, clock, {})
    svc.store.save_sessions()
    for load in (True, False):                                        # False: 저장소를 읽지 않고 저장하는 경로
        clock.advance(3600)
        offline = FlowStore(tmp_path / "ev", clock=clock)
        if load:
            offline.reload(close_open=False)
        clock.advance(60)
        offline.close()
        assert saved_sessions(tmp_path)["active"] == first
    svc = await serve(tmp_path, clock)
    assert svc.store.get_session(first).duration_seconds(0) == 1


@pytest.mark.parametrize("back", [130, 3600])
async def test_finding_survives_a_clock_set_back(tmp_path, back):
    clock = FakeClock()
    first = await operator_round(tmp_path, clock, CLEAR)
    clock.advance(-back)
    svc = await serve(tmp_path, clock)
    assert check(svc, "flow.cleartext", "NETWORK-03").status == "fail"
    auto = feed(svc, clock, {})
    got = check(svc, "flow.cleartext", "NETWORK-03")
    assert got.status == "fail" and got.data["session"] == auto and got.data["carried"] == [first]


async def test_resumed_session_is_the_latest_round(tmp_path):
    """이전 회차를 다시 열어 끝낸 뒤 재시작하면 그 회차가 직전 점검자 세션이다."""
    clock = FakeClock()
    first = await operator_round(tmp_path, clock, CLEAR)
    svc = await serve(tmp_path, clock)
    await svc.session_action("start", name="2차")
    feed(svc, clock, {})
    await svc.session_action("stop")
    await svc.session_action("resume", id=first)
    shut(svc, clock)
    svc = await serve(tmp_path, clock)
    got = check(svc, "flow.cleartext", "NETWORK-03")
    assert got.status == "fail" and got.data["carried"] == [first]


# --- 엔진: 저장된 플로우로 이어지는 판정 -----------------------------------------------------------

def items(*specs: tuple[str, list[str]]) -> Checklist:
    return Checklist(name="restart-test", version="1", groups=[{"id": "C", "title": "C"}],
                     items=[CheckItem(id=iid, group="C", title=iid, checks=[CheckSpec(name) for name in names]) for iid, names in specs])


TRAFFIC = items(("AUTH-02", ["flow.session"]), ("NETWORK-03", ["flow.cleartext", "flow.tls"]), ("NETWORK-06", ["flow.pinning"]))


async def boot(tmp_path: Path, checklist: Checklist, *, act=None, build: bytes = b"build-1", traffic: bool = True,
               package: str = PACKAGE) -> dict:
    """서버를 한 번 켜고 전체 점검을 실행한 뒤 act 를 수행하고 정상 종료 → 항목 상태·로그·리포트."""
    apk = tmp_path / "app.apk"
    apk.write_bytes(build)
    target = Target(platform="android", package=package, device="demo", apk=str(apk), evidence_dir=str(tmp_path / "ev"))
    config = TrafficConfig(enabled=True, first_party_hosts=["*.demo.test"])
    svc = FlowService(target, config, evidence_dir=target.evidence_dir, tick_interval=0.01) if traffic else None
    eng = Engine(checklist, target, state_path=tmp_path / "state.json", run_on_start=False, device_poll=0, watch_inputs=False, traffic=svc)
    await eng.start()
    for _ in range(400):
        if eng._build_known and not eng._artifact_lock.locked() and (svc is None or svc.active_session() is not None):
            break
        await asyncio.sleep(0.01)
    await eng.run_all(by="startup")
    extra = await act(eng) if act is not None else None
    snap = eng.snapshot()
    out = {"states": {it["id"]: it["state"] for it in snap["items"]}, "logs": [l["msg"] for l in eng.logs], "markdown": render_markdown(snap),
           "json": json.loads(render_json(snap)), "extra": extra, "sessions": [s.id for s in svc.sessions()] if svc else []}
    await eng.stop()
    out["saved"] = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    return out


async def capture(eng) -> str:
    """점검자 세션에 예제 HAR 24건을 가져와 다시 점검 → 세션 id."""
    sess = await eng.traffic.session_action("start", name="1차", ca_trust="system", id="cap-20260101-000000")
    await eng.traffic.import_file(demo_traffic_dir() / "android.har", session=sess["id"])
    await eng.run_all(by="api")
    return sess["id"]


def verdicts(run: dict) -> dict[str, str]:
    return {iid: st["status"] for iid, st in run["states"].items()}


FAILS = {"AUTH-02": "fail", "NETWORK-03": "fail", "NETWORK-06": "fail"}


async def test_findings_survive_restarts_and_appear_in_the_report(tmp_path):
    first = await boot(tmp_path, TRAFFIC, act=capture)
    sid = first["extra"]
    assert verdicts(first) == FAILS

    async def one_flow(eng):
        before = eng.traffic.stats()["flows"]
        sess = eng.traffic.active_session()
        eng.traffic._append_flows([Flow.from_dict({**make_flow(path="/new").to_dict(), "session": sess.id})])
        assert eng.traffic.stats()["flows"] == before + 1
        await eng.run_all(by="flow")
        return sess.id

    second = await boot(tmp_path, TRAFFIC)
    third = await boot(tmp_path, TRAFFIC, act=one_flow)
    fourth = await boot(tmp_path, TRAFFIC)
    for run in (second, third, fourth):
        assert verdicts(run) == FAILS
        for iid, name in (("AUTH-02", "flow.session"), ("NETWORK-03", "flow.cleartext"), ("NETWORK-06", "flow.pinning")):
            row = run["states"][iid]["results"][name]
            assert row["status"] == "fail" and "stale" not in row and sid in row["data"]["carried"] and any(sid in line for line in row["evidence"])
        assert run["markdown"].count("- 점검 행: [flow.session] 취약") == 1 and f"이전 세션 근거: {sid} (1차" in run["markdown"]
        assert {i["id"]: i["status"] for i in run["json"]["items"]} == FAILS
    assert second["states"]["AUTH-02"]["results"]["flow.session"]["data"]["session"] == sid
    assert third["states"]["AUTH-02"]["results"]["flow.session"]["data"]["session"] == third["extra"]


async def test_reset_items_are_judged_again_from_the_stored_flows(tmp_path):
    async def reset(eng):
        await eng.set_status("AUTH-02", "pending", "", by="assessor")
        cleared = dict(eng.states["AUTH-02"].results), eng.states["AUTH-02"].status.value
        await eng.run_item("AUTH-02", by="request")
        return cleared
    await boot(tmp_path, TRAFFIC, act=capture)
    run = await boot(tmp_path, TRAFFIC, act=reset)
    assert run["extra"] == ({}, "pending") and verdicts(run) == FAILS


async def test_findings_of_an_earlier_build_are_not_revived(tmp_path):
    sid = (await boot(tmp_path, TRAFFIC, act=capture))["extra"]
    for _ in range(2):                                                # 행이 건너뜀으로 바뀐 다음 실행에서도 세션의 빌드 기록은 남는다
        run = await boot(tmp_path, TRAFFIC, build=b"build-2")
        assert set(verdicts(run).values()) == {"pending"} and sid in run["saved"]["sessions"]
        assert {r["status"] for st in run["states"].values() for r in st["results"].values()} == {"skip"}
    assert verdicts(await boot(tmp_path, TRAFFIC)) == FAILS           # 원래 빌드로 되돌리면 그 빌드의 세션을 다시 쓴다


async def test_startup_run_knows_the_build_before_it_uses_stored_sessions(tmp_path, monkeypatch):
    """빌드 해시 계산이 늦어도 이전 빌드에서 수집한 세션으로 판정하지 않는다."""
    await boot(tmp_path, TRAFFIC, act=capture)
    read = Engine._read_artifact
    monkeypatch.setattr(Engine, "_read_artifact", lambda self: (time.sleep(0.5), read(self))[1])
    apk = tmp_path / "app.apk"
    for content, expected in ((b"build-1", FAILS), (b"build-2", dict.fromkeys(FAILS, "pending"))):
        apk.write_bytes(content)
        target = Target(platform="android", package=PACKAGE, device="demo", apk=str(apk), evidence_dir=str(tmp_path / "ev"))
        svc = FlowService(target, TrafficConfig(enabled=True, first_party_hosts=["*.demo.test"]), evidence_dir=target.evidence_dir, tick_interval=0.01)
        eng = Engine(TRAFFIC, target, state_path=tmp_path / "state.json", run_on_start=True, device_poll=0, watch_inputs=False, traffic=svc)
        await eng.start()
        for _ in range(400):
            if eng._build_known and any("자동 점검 실행" in line["msg"] for line in eng.logs) and not eng._running:
                break
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.3)
        got = {iid: st.status.value for iid, st in eng.states.items()}
        await eng.stop()
        assert got == expected


async def test_stored_session_without_a_build_record_is_marked(tmp_path):
    """상태 파일이 없어진 경우 등: 어느 빌드의 트래픽인지 모르므로 취약은 표시와 함께 남기고 양호의 근거로는 쓰지 않는다."""
    sid = (await boot(tmp_path, TRAFFIC, act=capture))["extra"]
    (tmp_path / "state.json").unlink()
    run = await boot(tmp_path, TRAFFIC)
    row = run["states"]["AUTH-02"]["results"]["flow.session"]
    assert run["states"]["AUTH-02"]["status"] == "fail" and row["stale"] == "빌드 미확인 관측" and row["basis"]["session"] == sid
    auto = run["sessions"][-1]
    assert run["saved"]["sessions"][sid]["build"] == {} and run["saved"]["sessions"].get(auto, {"build": 1})["build"] != {}


async def test_new_flows_do_not_inherit_the_unknown_build_of_the_earlier_session(tmp_path):
    async def one_flow(eng):
        sess = eng.traffic.active_session()
        eng.traffic._append_flows([Flow.from_dict({**make_flow(path="/new").to_dict(), "session": sess.id})])
        await eng.run_all(by="flow")
        return sess.id
    sid = (await boot(tmp_path, TRAFFIC, act=capture))["extra"]
    (tmp_path / "state.json").unlink()
    run = await boot(tmp_path, TRAFFIC, act=one_flow)
    assert run["states"]["NETWORK-03"]["results"]["flow.cleartext"]["stale"] == "빌드 미확인 관측"
    assert run["saved"]["sessions"][run["extra"]]["build"]["sha256"] and run["saved"]["sessions"][sid]["build"] == {}


@pytest.mark.parametrize("build", [{"sha256": 5}, {"version": 7}])
async def test_malformed_build_in_the_state_file_does_not_break_the_checks(tmp_path, build):
    sid = (await boot(tmp_path, TRAFFIC, act=capture))["extra"]
    path = tmp_path / "state.json"
    saved = json.loads(path.read_text(encoding="utf-8"))
    saved["sessions"][sid]["build"] = build
    saved["inputs"] = {"device": {"mark": "m", "firm": True, "build": build}}
    for item in saved["items"].values():
        for row in item["results"].values():
            row["basis"]["build"] = build
    path.write_text(json.dumps(saved), encoding="utf-8")
    for _ in range(2):                                                # 이전에는 켤 때마다 플러그인 오류가 났다
        run = await boot(tmp_path, TRAFFIC)
        assert verdicts(run) == FAILS and "error" not in {r["status"] for st in run["states"].values() for r in st["results"].values()}


# --- 엔진: 대기 결과는 이전 결과를 지우지 않는다 ----------------------------------------------------

SCRIPTED: dict = {}


@register("flow.restarttest", "테스트 전용: SCRIPTED 에 적은 결과", ("android", "ios"))
def _scripted(ctx, params):
    return SCRIPTED["result"]


KEEP = items(("K-01", ["flow.restarttest"]))
WAIT = "관측 대기 중 → 수집 후 재평가"


async def stage(tmp_path: Path, result, **kw) -> dict:
    SCRIPTED["result"] = result
    return await boot(tmp_path, KEEP, traffic=False, **kw)


def row_of(run: dict) -> dict:
    return run["states"]["K-01"]["results"]["flow.restarttest"]


@pytest.mark.parametrize("make,status", [(failed, "fail"), (review, "review")])
async def test_waiting_result_keeps_the_earlier_verdict(tmp_path, make, status):
    first = await stage(tmp_path, make("발견 1건 → 노출", ["증적 줄"]))
    for _ in range(2):                                                # 재시작을 거듭해도 같다
        run = await stage(tmp_path, skipped(WAIT, waiting=True))
        state, row = run["states"]["K-01"], row_of(run)
        assert state["status"] == status and row["status"] == status and row["stale"] == "이전 실행 결과" and row["kept"] == WAIT
        assert row["ts"] == row_of(first)["ts"] and "  증적 줄" in state["evidence"]
        assert state["note"] == f"[flow.restarttest] (이전 실행 결과) 발견 1건 → 노출 | 미수행: [flow.restarttest] {WAIT}"
        assert state["updated_at"] == first["states"]["K-01"]["updated_at"]
        assert "(이전 실행 결과)" in run["markdown"] and not any("판정 기준의 것이 아닌 결과" in m for m in run["logs"])
    real = await stage(tmp_path, passed("전수 확인 → 문제 없음"))      # 실제로 실행한 결과가 나오면 바뀐다
    assert real["states"]["K-01"]["status"] == "pass" and "kept" not in row_of(real) and "stale" not in row_of(real)


async def test_kept_pass_is_no_proof(tmp_path):
    assert (await stage(tmp_path, passed("전수 확인 → 문제 없음")))["states"]["K-01"]["status"] == "pass"
    run = await stage(tmp_path, skipped(WAIT, waiting=True))
    assert run["states"]["K-01"]["status"] == "review" and not is_proof(row_of(run)) and run["states"]["K-01"]["note"].startswith(E.KEPT_NOTE)


async def test_only_a_waiting_result_keeps_the_earlier_row(tmp_path):
    waiting = skipped(WAIT, waiting=True)
    await stage(tmp_path, failed("발견 → 노출"))
    assert (await stage(tmp_path, waiting))["states"]["K-01"]["status"] == "fail"
    off = await stage(tmp_path, skipped("트래픽 수집 비활성 → 점검 미수행"))          # 대기가 아닌 건너뜀은 이전처럼 결과를 바꾼다
    assert off["states"]["K-01"]["status"] == "pending" and row_of(off)["status"] == "skip" and "kept" not in row_of(off)
    await stage(tmp_path, errored("플러그인 오류 → 재실행"))
    assert row_of(await stage(tmp_path, waiting))["status"] == "skip"               # 오류는 남길 판정이 아니다


@pytest.mark.parametrize("make", [review, passed])
async def test_result_without_observation_keeps_the_earlier_finding(tmp_path, make):
    """실행은 했으나 관련 관측이 없는 확인필요·양호도 대기 결과다. 관측한 결과가 나오면 바뀐다."""
    first = await stage(tmp_path, failed("발견 1건 → 노출"))
    run = await stage(tmp_path, make(WAIT, waiting=True))
    state = run["states"]["K-01"]
    assert state["status"] == "fail" and row_of(run)["stale"] == "이전 실행 결과" and row_of(run)["kept"] == WAIT
    assert (state["updated_at"], state["updated_by"]) == tuple(first["states"]["K-01"][k] for k in ("updated_at", "updated_by"))
    assert not any(m.startswith("K-01 ") for m in run["logs"])        # 판정이 새로 나온 것이 아니다
    seen = await stage(tmp_path, review("관측 3건 → 수동 확인"))
    assert seen["states"]["K-01"]["status"] == "review" and "kept" not in row_of(seen)


@pytest.mark.parametrize("data", [{"waiting": True}, {"events": 0}])
async def test_earlier_result_without_observation_is_not_kept(tmp_path, data):
    """이전 행도 관측 없이 나온 것이면 남길 판정이 아니다. events 는 대기 표시가 없던 형식의 행."""
    await stage(tmp_path, review("이전 대기 사유 → 재평가", **data))
    run = await stage(tmp_path, review(WAIT, waiting=True))
    assert row_of(run)["summary"] == WAIT and "stale" not in row_of(run)


async def test_result_of_this_run_is_not_an_earlier_result(tmp_path):
    async def wait(eng):
        SCRIPTED["result"] = review(WAIT, waiting=True)
        return (await eng.run_item("K-01", by="interval")).status.value
    await stage(tmp_path, failed("발견 → 노출"))
    run = await stage(tmp_path, review("관측 3건 → 수동 확인"), act=wait)
    assert run["extra"] == "review" and row_of(run)["summary"] == WAIT and "stale" not in row_of(run)


async def test_result_of_another_build_app_or_rules_is_not_kept(tmp_path, monkeypatch):
    waiting = skipped(WAIT, waiting=True)
    await stage(tmp_path, failed("발견 → 노출"))
    assert row_of(await stage(tmp_path, waiting))["status"] == "fail"
    assert row_of(await stage(tmp_path, waiting, build=b"build-2"))["status"] == "skip"
    await stage(tmp_path, failed("발견 → 노출"))
    assert row_of(await stage(tmp_path, waiting, package="com.example.other"))["status"] == "skip"
    await stage(tmp_path, failed("발견 → 노출"))
    monkeypatch.setattr(E, "RULES_VERSION", E.RULES_VERSION + 1)
    assert row_of(await stage(tmp_path, waiting))["status"] == "skip"


async def test_kept_row_becomes_waiting_when_the_build_turns_out_different(tmp_path):
    """시작 직후에는 빌드 해시를 모른 채 이전 결과를 남길 수 있다: 다른 빌드로 드러나면 대기 결과로 바꾼다."""
    await stage(tmp_path, failed("발견 → 노출"))
    SCRIPTED["result"] = skipped(WAIT, waiting=True)
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"build-2")
    eng = Engine(KEEP, Target(platform="android", package=PACKAGE, device="demo", apk=str(apk), evidence_dir=str(tmp_path / "ev")),
                 state_path=tmp_path / "state.json", run_on_start=False, device_poll=0, watch_inputs=False)
    eng.load_state()
    eng._sem = asyncio.Semaphore(1)
    state = await eng.run_item("K-01", by="startup")
    assert state.status.value == "fail" and state.results["flow.restarttest"]["stale"] == "이전 실행 결과"
    await eng._artifact_task()
    row = eng.states["K-01"].results["flow.restarttest"]
    assert eng.states["K-01"].status.value == "pending" and (row["status"], row["summary"]) == ("skip", WAIT) and E._valid_basis(row["basis"])


async def test_operator_reset_clears_a_kept_row(tmp_path):
    async def reset(eng):
        kept = eng.states["K-01"].status.value
        await eng.set_status("K-01", "pending", "", by="assessor")
        await eng.run_item("K-01", by="request")
        return kept
    await stage(tmp_path, failed("발견 → 노출"))
    run = await stage(tmp_path, skipped(WAIT, waiting=True), act=reset)
    assert run["extra"] == "fail" and run["states"]["K-01"]["status"] == "pending" and row_of(run)["status"] == "skip"


# --- 후킹: 복원 기간(hooks.restore_hours)이 지난 재시작 -------------------------------------------

HOOKS = Checklist(name="restart-test", version="1", groups=[{"id": "C", "title": "C"}], items=[
    CheckItem(id="CRYPTO-01", group="C", title="암호", checks=[CheckSpec("hook.observe", {"scripts": ["crypto_obs"], "fail_tags": ["ecb"]})])])


def hook_service(tmp_path: Path, steps, offset: float):
    from tests.test_hooks_service import Harness, write_script
    write_script(tmp_path, "crypto_obs", mode="observe", platforms="android")
    h = Harness(tmp_path, steps, target={"package": PACKAGE})
    h.vt.clock.advance(offset)
    return h


def observed(*tags: str) -> list:
    """스크립트를 적용한 뒤 tags 마다 암호 API 호출을 하나씩 관측하는 세션."""
    from tests.test_hooks_service import evidence, hello
    return [("message", "crypto_obs", hello("crypto_obs"), None, 0.1),
            *(("message", "crypto_obs", evidence("crypto_obs", api="Cipher.getInstance", args=("AES",), tags=[tag]), None, 0.5) for tag in tags)]


async def hooked(tmp_path: Path, steps, offset: float, restart: bool = False):
    """후킹 서비스를 띄워 관측한 뒤 그 서비스를 붙인 엔진으로 점검. restart 면 hooks restart 뒤에 한 번 더 점검."""
    h = await hook_service(tmp_path, steps, offset).start(1.0)
    await h.vt.advance(20.0)
    eng = Engine(HOOKS, Target(platform="android", package=PACKAGE, device="demo", evidence_dir=str(tmp_path / "ev")), state_path=tmp_path / "state.json",
                 run_on_start=False, device_poll=0, watch_inputs=False, hooks=h.svc)
    eng.load_state()
    eng._sem = asyncio.Semaphore(1)
    await eng._artifact_task()
    state = await eng.run_item("CRYPTO-01", by="startup")
    got = state.status.value, dict(state.results["hook.observe"]), h.svc.restored_from
    if restart:
        task = asyncio.get_running_loop().create_task(h.svc.command("restart"))      # 앱이 없어 끝나지 않는 부착 대기는 취소
        await h.vt.advance(2.0)
        again = await eng.run_item("CRYPTO-01", by="request")
        got += (again.status.value, again.results["hook.observe"]["status"])
        task.cancel()
    await h.stop()
    return got


async def test_hook_finding_survives_a_restart_outside_the_restore_window(tmp_path):
    status, row, _ = await hooked(tmp_path, observed("ecb"), 0)
    assert status == "fail" and row["status"] == "fail"
    status, row, restored = await hooked(tmp_path, [("apps", [])], 3600)       # 앱을 실행하지 않은 재시작: 기간 안이면 관측을 복원해 다시 판정
    assert status == "fail" and restored and "kept" not in row
    status, row, restored, after, after_row = await hooked(tmp_path, [("apps", [])], 30 * 3600, restart=True)
    assert status == "fail" and row["status"] == "fail" and not restored
    assert row["stale"] == "이전 실행 결과" and row["kept"].startswith("후킹 세션 미부착(앱 대기: ")
    assert (after, after_row) == ("pending", "skip")                  # hooks restart 는 새 회차: 이전 관측을 비운다


@pytest.mark.parametrize("steps,reason", [
    (observed(), "관찰 "),
    ([*observed(), ("apps", [4242]), ("detach", "process-terminated", None, 2.0)], "계측 탐지 대응(RESILIENCE-10)으로 부착 직후 세션 종료"),
])
async def test_attached_session_without_a_related_call_keeps_the_earlier_finding(tmp_path, steps, reason):
    """부착만 하고 관련 호출을 아직 관측하지 못한 세션은 이전 실행의 취약을 지우지 않는다. 호출을 관측하거나 hooks restart 를 하면 바뀐다."""
    assert (await hooked(tmp_path, observed("ecb"), 0))[0] == "fail"
    status, row, restored, after, _ = await hooked(tmp_path, steps, 30 * 3600, restart=True)
    assert status == "fail" and row["status"] == "fail" and not restored
    assert row["stale"] == "이전 실행 결과" and row["kept"].startswith(reason)
    assert after in ("review", "pending")


async def test_related_call_after_a_restart_replaces_the_earlier_finding(tmp_path):
    assert (await hooked(tmp_path, observed("ecb"), 0))[0] == "fail"
    status, row, _ = await hooked(tmp_path, observed("gcm"), 30 * 3600)
    assert status == "review" and row["data"]["events"] == 1 and "kept" not in row


@pytest.mark.parametrize("reason", ["frida-server 미실행 → 기기에서 실행 후 재시도", "Frida 버전 불일치(호스트 17.9.1, 기기 16.5.9) → 버전 맞춤", "기기 연결 불가 → USB 연결 확인"])
async def test_hook_service_error_after_a_restart_keeps_the_earlier_finding(tmp_path, reason):
    """재시작한 뒤 후킹 서비스를 쓰지 못한다는 오류는 이전 실행의 판정을 지우지 않는다. 오류는 비고에 남고, hooks restart 뒤에는 그대로 결과가 된다."""
    assert (await hooked(tmp_path, observed("ecb"), 0))[0] == "fail"
    svc = FakeHooksService(state="error", session_id=None, scripts=["crypto_obs"], diagnostic=reason)
    eng = Engine(HOOKS, Target(platform="android", package=PACKAGE, device="demo", evidence_dir=str(tmp_path / "ev")), state_path=tmp_path / "state.json",
                 run_on_start=False, device_poll=0, watch_inputs=False, hooks=svc)
    eng.load_state()
    eng._sem = asyncio.Semaphore(1)
    await eng._artifact_task()
    state = await eng.run_item("CRYPTO-01", by="startup")
    row = state.results["hook.observe"]
    assert state.status.value == "fail" and row["status"] == "fail" and row["stale"] == "이전 실행 결과"
    assert row["kept"] == f"후킹 서비스 오류: {reason}" and row["kept"] in state.note
    svc.restarted = True
    state = await eng.run_item("CRYPTO-01", by="request")
    assert state.status.value == "error" and state.results["hook.observe"]["summary"] == f"후킹 서비스 오류: {reason}"


async def test_app_that_dies_right_after_reattaching_keeps_the_finding_of_this_run(tmp_path):
    """한 번의 서버 실행에서 취약을 관측한 뒤 다시 부착하자마자 앱이 꺼져도 그 관측으로 판정한다."""
    steps = [*observed("ecb"), ("detach", "process-terminated", None, 6.0), ("apps", [4343]), ("detach", "process-terminated", None, 2.0)]
    status, row, _ = await hooked(tmp_path, steps, 0)
    assert row["data"]["signals"]["startup_terminated"] is True, row
    assert status == "fail" and any("마지막 부착에는 관측 없음" in line for line in row["evidence"])


def test_hook_results_without_observation_are_waiting():
    """판정할 관측이 없는 결과만 대기로 표시한다. 부재를 취약으로 보는 규칙의 취약과 관측이 있는 결과는 그대로 이전 결과를 바꾼다."""
    from tests.test_hook_checks import CRYPTO01, crypto_service, observe, probe, probe_service
    svc = crypto_service(attached_seconds=600)
    assert observe(svc, CRYPTO01).data["waiting"] is True
    absent = {**CRYPTO01, "min_session_seconds": 0}
    svc.add_event(tags=["cipher"], items=["OTHER-01"])
    assert observe(svc, {**absent, "absent_status": "pass"}).data["waiting"] is True
    assert "waiting" not in observe(svc, {**absent, "absent_status": "fail"}).data
    assert observe(crypto_service(signals={"startup_terminated": True}), CRYPTO01).data["waiting"] is True
    svc.add_event(tags=["cipher", "ecb-default"])
    assert "waiting" not in observe(svc, CRYPTO01).data
    svc = probe_service()
    assert probe(svc, {}).data["waiting"] is True                     # 프로브 미적용
    asyncio.run(svc.command("probe"))
    assert probe(svc, {}).data["waiting"] is True                     # 콜백 대기
    svc.set_signal(probe_outcome="silent")
    assert probe(svc, {}).data["waiting"] is True


def test_hooks_restart_is_a_new_round():
    """hooks restart 뒤의 미부착은 대기가 아니다: 새 회차의 결과가 이전 결과를 바꾼다."""
    ctx = CheckContext(target=Target(platform="android", package=PACKAGE), item=HOOKS.items[0], state={})
    svc = ctx.hooks = FakeHooksService(state="waiting", session_id=None, scripts=["crypto_obs"])
    observe = get_check("hook.observe").fn
    assert observe(ctx, HOOKS.items[0].checks[0].params).data.get("waiting") is True
    svc.restarted = True
    assert observe(ctx, HOOKS.items[0].checks[0].params).data["waiting"] is False


# --- 같은 근거를 쓰는 다른 항목 --------------------------------------------------------------------

@pytest.mark.parametrize("where, status", [("library", "review"), ("app", "fail")])
def test_key_storage_judges_a_private_key_like_the_secret_scan(tmp_path, where, status):
    """STORAGE-04 도 STORAGE-06 과 같이 라이브러리 패키지의 개인키를 확인 대상으로 남기고, 앱 코드의 개인키는 취약으로 판정한다."""
    from tests.test_verdict_fixes_secrets import APP, ITEMS, android, app, library, run, write_tree
    code = library("io/netty/handler/ssl" if where == "library" else APP.removeprefix("sources/"))
    params = next(c["params"] for c in ITEMS["STORAGE-04"]["checks"] if c["name"] == "source.grep")
    row = run("source.grep", android(write_tree(tmp_path / "jadx", app(code))), params, item="STORAGE-04")
    assert row.status == status and any(e.startswith("[PEM 개인키 블록]") for e in row.evidence), (row.summary, row.evidence)
