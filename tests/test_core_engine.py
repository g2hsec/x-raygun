"""엔진 핵심 동작 회귀 테스트 (CORE-01/02/03/04/05, REQ-04/08/09/15, UI-13): 실행 중 수동 판정 유지, 점검자 비고 보존,
초기화 시 플러그인 상태 정리, 잠금 유지 기본값, 구독자 큐 포화 재동기화, 상태 파일 복원 내성, 잠금 항목의 카운트다운 제거,
항목 이벤트의 발행 시각."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import asyncio
import hashlib
import json
import re
import time
from datetime import datetime

import pytest

from xraygun.checklist import Checklist
from xraygun.checks.base import CheckResult, failed, passed, register
from xraygun.engine import ELLIPSIS, LOCKED_LOG_LIMIT, VERDICT_LOG_LIMIT, Engine, _clip
from xraygun.models import CheckItem, CheckSpec, ItemState, Status, Target

LONG_OBSERVATION = "민감 데이터 평문 저장 API 사용 흔적 " * 12       # 요약이 로그 상한(160자)을 넘도록 반복


@register("coretest.slow_fail", "테스트 전용: 지연 후 fail, 호출 횟수를 ctx.state 에 누적")
def _slow_fail(ctx, params):
    time.sleep(float(params.get("delay", 0.4)))
    ctx.state["n"] = ctx.state.get("n", 0) + 1
    return failed(f"plaintext found → exposure (n={ctx.state['n']})", [f"call {ctx.state['n']}"])


@register("coretest.ok", "테스트 전용: pass")
def _ok(ctx, params):
    return passed("ok → fine")


@register("coretest.boom", "테스트 전용: 예외")
def _boom(ctx, params):
    raise RuntimeError("boom")


@register("coretest.long_fail", "테스트 전용: 로그 상한을 넘는 긴 요약의 fail (delay 지정 시 지연)")
def _long_fail(ctx, params):
    time.sleep(float(params.get("delay", 0)))
    return failed(f"{LONG_OBSERVATION.strip()} → 기기 접근 시 자격증명 노출", ["evidence"])


def make_checklist() -> Checklist:
    items = [
        CheckItem(id="C-01", group="C", title="느린 점검", checks=[CheckSpec("coretest.slow_fail", {"delay": 0.4})]),
        CheckItem(id="C-02", group="C", title="주기 점검", checks=[CheckSpec("coretest.ok", {}, interval=1)]),
        CheckItem(id="C-03", group="C", title="수동 항목"),
        CheckItem(id="C-04", group="C", title="예외 점검", checks=[CheckSpec("coretest.boom")]),
        CheckItem(id="C-05", group="C", title="iOS 전용", platform=["ios"], checks=[CheckSpec("coretest.ok")]),
    ]
    return Checklist(name="core-test", version="1", groups=[{"id": "C", "title": "C"}], items=items)


def make_engine(state_path: Path | None = None) -> Engine:
    return Engine(make_checklist(), Target(platform="android", device="demo"), state_path=state_path, run_on_start=False)


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------- CORE-01

def test_manual_verdict_during_in_flight_run_is_kept(tmp_path):
    async def scenario():
        eng = make_engine(tmp_path / "state.json")
        await eng.start()
        task = asyncio.create_task(eng.run_item("C-01", by="request"))
        await asyncio.sleep(0.1)
        assert eng.states["C-01"].status == Status.RUNNING
        await eng.set_status("C-01", "pass", "검토 결과 암호화 확인", by="assessor")
        await task
        st = eng.states["C-01"]
        saved = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))["items"]["C-01"]
        logs = [l["msg"] for l in eng.logs]
        await eng.stop()
        return st, saved, logs

    st, saved, logs = run(scenario())
    assert st.status == Status.PASS and st.locked is True
    assert st.note == "검토 결과 암호화 확인" and st.note_manual is True
    assert st.updated_by == "assessor"
    assert "plaintext found" in st.auto_summary and "coretest.slow_fail" in st.results   # 자동 결과는 별도 보관
    assert st.history[-1]["by"] == "assessor" and st.history[-1]["status"] == "pass"
    assert saved["status"] == "pass" and saved["locked"] is True and saved["note"] == "검토 결과 암호화 확인"
    assert any("수동 판정 유지" in m for m in logs)


def test_run_error_does_not_override_manual_note():
    async def scenario():
        eng = make_engine()
        await eng.start()
        await eng.set_status("C-04", None, "점검자 메모", by="assessor")
        await eng.run_item("C-04", by="request")
        st = eng.states["C-04"]
        await eng.stop()
        return st

    st = run(scenario())
    assert st.status == Status.ERROR and st.note == "점검자 메모"
    assert st.auto_summary.startswith("[coretest.boom] 플러그인 예외: boom") or "boom" in st.auto_summary


# ---------------------------------------------------------------------------- CORE-02 / REQ-04

def test_assessor_note_survives_automated_runs_and_can_be_cleared():
    async def scenario():
        eng = make_engine()
        await eng.start()
        await eng.set_status("C-02", None, "점검자 메모: 서버 측 검증 확인 필요", by="dashboard")
        st = eng.states["C-02"]
        assert st.locked is False and st.note_manual is True
        await eng.run_item("C-02", by="scheduler")
        after_run = (st.status, st.note, st.auto_summary)
        await eng.set_status("C-02", None, "", by="dashboard")      # 비고 삭제 → 자동 요약 표시로 복귀
        cleared = (st.note, st.note_manual)
        await eng.run_item("C-02", by="scheduler")
        mirrored = st.note
        payload = eng.item_payload("C-02")["state"]
        await eng.stop()
        return after_run, cleared, mirrored, payload

    after_run, cleared, mirrored, payload = run(scenario())
    assert after_run == (Status.PASS, "점검자 메모: 서버 측 검증 확인 필요", "[coretest.ok] ok → fine")
    assert cleared == ("[coretest.ok] ok → fine", False)
    assert mirrored == "[coretest.ok] ok → fine"
    assert {"note", "auto_summary", "note_manual"} <= set(payload)


def test_platform_na_items_get_auto_summary():
    eng = make_engine()
    eng._apply_platform_na()
    st = eng.states["C-05"]
    assert st.status == Status.NA and st.note == st.auto_summary and "해당 없음" in st.note and st.note_manual is False


# ---------------------------------------------------------------------------- REQ-08

def test_pending_reset_clears_plugin_state_and_schedule():
    async def scenario():
        eng = make_engine()
        await eng.start()
        await eng.run_item("C-01", by="request")
        await eng.run_item("C-01", by="request")
        before = eng.states["C-01"].auto_summary
        assert ("C-01", "coretest.slow_fail") in eng._ctx_state
        eng._next_run[("C-01", "coretest.slow_fail")] = time.monotonic() + 999
        await eng.set_status("C-01", "pending", by="dashboard")
        st = eng.states["C-01"]
        cleared = (st.results, st.evidence, st.auto_summary, st.note, st.locked)
        keys = [k for k in eng._ctx_state if k[0] == "C-01"], [k for k in eng._next_run if k[0] == "C-01"]
        await eng.run_item("C-01", by="request")
        after = eng.states["C-01"].auto_summary
        await eng.stop()
        return before, cleared, keys, after

    before, cleared, keys, after = run(scenario())
    assert "n=2" in before
    assert cleared == ({}, [], "", "", False)
    assert keys == ([], [])
    assert "n=1" in after          # 누적 상태가 비워져 처음부터 다시 집계


# ---------------------------------------------------------------------------- CORE-03 / REQ-09

def test_locked_item_is_not_rerun_unless_unlock_requested():
    async def scenario():
        eng = make_engine()
        await eng.start()
        await eng.set_status("C-02", "fail", "실증 확인", by="assessor")
        await eng.run_item("C-02", by="request")                       # 기본값: 잠금 유지
        kept = (eng.states["C-02"].status, eng.states["C-02"].locked, eng.states["C-02"].note)
        await eng.run_all(by="request", include_locked=False)
        kept_all = (eng.states["C-02"].status, eng.states["C-02"].locked)
        await eng.run_item("C-02", by="request", unlock=True)
        replaced = (eng.states["C-02"].status, eng.states["C-02"].locked, eng.states["C-02"].note)
        logs = [l["msg"] for l in eng.logs]
        await eng.stop()
        return kept, kept_all, replaced, logs

    kept, kept_all, replaced, logs = run(scenario())
    assert kept == (Status.FAIL, True, "실증 확인")
    assert kept_all == (Status.FAIL, True)
    assert replaced == (Status.PASS, False, "실증 확인")                 # 잠금 해제 재점검도 점검자 비고는 유지
    assert any("수동 판정 고정 해제 후 재점검" in m for m in logs)


def test_manual_item_run_logs_noun_form_warning():
    async def scenario():
        eng = make_engine()
        await eng.start()
        await eng.run_item("C-03", by="request")
        msgs = [l for l in eng.logs if l["item"] == "C-03"]
        with pytest.raises(ValueError) as ei:
            await eng.set_status("C-03", "running")
        await eng.stop()
        return msgs, str(ei.value)

    msgs, err = run(scenario())
    assert msgs and msgs[-1]["level"] == "warn" and "수동 항목" in msgs[-1]["msg"]
    assert "수동 설정 불가" in err and "습니다" not in err


# ---------------------------------------------------------------------------- CORE-04

def test_subscriber_queue_overflow_resyncs_with_snapshot():
    async def scenario():
        eng = make_engine()
        await eng.start()
        q = eng.subscribe()
        for i in range(2100):
            await eng.log(f"m{i}")
        events = []
        while not q.empty():
            events.append(q.get_nowait())
        eng.unsubscribe(q)
        warn = [l for l in eng.logs if l["level"] == "warn" and "큐 포화" in l["msg"]]
        await eng.stop()
        return events, warn

    events, warn = run(scenario())
    snaps = [e for e in events if e["type"] == "snapshot"]
    assert len(snaps) == 1 and snaps[0].get("resync") is True
    assert events[0]["type"] == "snapshot"                              # 밀린 이벤트 폐기 후 스냅샷이 선두
    assert events[-1]["type"] == "log" and events[-1]["log"]["msg"] == "m2099"   # 이후 이벤트는 정상 전달
    assert all(events[i]["seq"] < events[i + 1]["seq"] for i in range(len(events) - 1))
    assert warn and "재동기화" in warn[0]["msg"]
    assert any(l["msg"] == warn[0]["msg"] for l in snaps[0]["logs"])    # 스냅샷 로그에도 경고가 포함


def test_events_and_snapshots_carry_monotonic_seq():
    async def scenario():
        eng = make_engine()
        await eng.start()
        q = eng.subscribe()
        s1 = eng.snapshot()["seq"]
        await eng.set_status("C-03", "pass", by="assessor")
        ev = [q.get_nowait() for _ in range(q.qsize())]
        s2 = eng.snapshot()["seq"]
        await eng.stop()
        return s1, ev, s2

    s1, ev, s2 = run(scenario())
    assert ev and all(s1 < e["seq"] < s2 for e in ev)


# ---------------------------------------------------------------------------- CORE-05

def test_load_state_tolerates_invalid_items(tmp_path):
    sp = tmp_path / "state.json"
    sp.write_text(json.dumps({"items": {
        "C-01": {"status": "passed"},                      # 잘못된 상태 값
        "C-02": "garbage",                                 # 매핑 아님
        "C-03": {"status": "fail", "note": "수동 확정", "updated_by": "cli", "locked": True},
        "C-04": {"status": "running", "note": "[coretest.boom] x", "updated_by": "auto(startup)"},
    }}), encoding="utf-8")

    async def scenario():
        eng = make_engine(sp)
        await eng.start()
        states = {k: (v.status, v.locked, v.note, v.note_manual) for k, v in eng.states.items()}
        warns = [l["msg"] for l in eng.logs if l["level"] == "warn"]
        await eng.stop()
        return states, warns

    states, warns = run(scenario())
    assert states["C-01"][0] == Status.PENDING and states["C-02"][0] == Status.PENDING
    assert states["C-03"] == (Status.FAIL, True, "수동 확정", True)
    assert states["C-04"][0] == Status.PENDING and states["C-04"][3] is False      # running → pending, 자동 비고
    assert any("상태 파일 항목 복원 실패 2건" in w and "C-01" in w and "C-02" in w for w in warns)


def test_load_state_keeps_backup_of_unparseable_file(tmp_path):
    sp = tmp_path / "state.json"
    sp.write_text("{not json", encoding="utf-8")

    async def scenario():
        eng = make_engine(sp)
        await eng.start()
        warns = [l["msg"] for l in eng.logs if l["level"] == "warn"]
        await eng.stop()
        return warns

    warns = run(scenario())
    assert any("상태 파일 해석 실패" in w for w in warns)
    assert (tmp_path / "state.json.bak").read_text(encoding="utf-8") == "{not json"
    assert json.loads(sp.read_text(encoding="utf-8"))["items"]["C-01"]["status"] == "pending"   # 저장은 정상 진행


def test_item_state_from_dict_legacy_note_inference():
    auto = ItemState.from_dict({"status": "fail", "note": "[x] a → b", "updated_by": "auto(startup)"})
    assert auto.note_manual is False and auto.auto_summary == "[x] a → b"
    manual = ItemState.from_dict({"status": "fail", "note": "점검자 메모", "updated_by": "cli", "locked": True})
    assert manual.note_manual is True and manual.auto_summary == ""
    explicit = ItemState.from_dict({"status": "pass", "note": "n", "note_manual": False, "auto_summary": "s"})
    assert explicit.note_manual is False and explicit.auto_summary == "s"
    with pytest.raises(ValueError):
        ItemState.from_dict({"status": "passed"})
    with pytest.raises(TypeError):
        ItemState.from_dict("garbage")  # type: ignore[arg-type]
    d = ItemState().to_dict()
    assert d["auto_summary"] == "" and d["note_manual"] is False


def test_add_startup_note_before_and_after_start():
    async def scenario():
        eng = make_engine()
        eng.add_startup_note("시작 전 안내")
        await eng.start()
        eng.add_startup_note("시작 후 안내", "info")
        msgs = [(l["msg"], l["level"]) for l in eng.logs]
        await eng.stop()
        return msgs

    msgs = run(scenario())
    assert ("시작 전 안내", "warn") in msgs and ("시작 후 안내", "info") in msgs
    assert msgs.index(("시작 전 안내", "warn")) == 1       # 엔진 시작 로그 직후


# ---------------------------------------------------------------------------- 로그 요약 절단 표시

def test_clip_marks_truncation_only_when_text_was_cut():
    assert _clip("짧은 요약 → 판단", 160) == "짧은 요약 → 판단"
    assert _clip("x" * 160, 160) == "x" * 160                      # 상한과 같은 길이는 그대로
    clipped = _clip("y" * 161, 160)
    assert clipped == "y" * 159 + ELLIPSIS and len(clipped) == 160   # 잘린 경우에만 … 를 붙이고 길이는 상한 이내
    assert _clip("", 10) == "" and ELLIPSIS not in _clip("abc", 3)
    assert _clip("가나다라", 2) == "가" + ELLIPSIS
    assert (VERDICT_LOG_LIMIT, LOCKED_LOG_LIMIT) == (160, 120)


def test_verdict_log_marks_truncated_summary_with_ellipsis():
    """항목 판정 로그는 요약을 160자에서 자르되 잘렸음을 … 로 표시하고, 상한 이내 요약에는 표시를 붙이지 않는다."""
    items = [
        CheckItem(id="L-01", group="L", title="긴 요약", checks=[CheckSpec("coretest.long_fail")]),
        CheckItem(id="L-02", group="L", title="짧은 요약", checks=[CheckSpec("coretest.ok")]),
        CheckItem(id="L-03", group="L", title="느린 긴 요약", checks=[CheckSpec("coretest.long_fail", {"delay": 0.4})]),
    ]
    checklist = Checklist(name="clip-test", version="1", groups=[{"id": "L", "title": "L"}], items=items)

    async def scenario():
        eng = Engine(checklist, Target(platform="android", device="demo"), run_on_start=False)
        await eng.start()
        await eng.run_item("L-01", by="request")
        await eng.run_item("L-02", by="request")
        task = asyncio.create_task(eng.run_item("L-03", by="request"))
        await asyncio.sleep(0.1)
        await eng.set_status("L-03", "pass", "검토 완료", by="assessor")     # 실행 도중 수동 판정 → 자동 결과는 안내 로그에만 병기
        await task
        logs = [l["msg"] for l in eng.logs]
        states = {iid: eng.states[iid] for iid in ("L-01", "L-02", "L-03")}
        await eng.stop()
        return logs, states

    logs, states = run(scenario())
    verdict = next(m for m in logs if m.startswith("L-01 긴 요약: 취약 - "))
    body = verdict.split(" - ", 1)[1]
    assert len(states["L-01"].auto_summary) > VERDICT_LOG_LIMIT
    assert body.endswith(ELLIPSIS) and len(body) == VERDICT_LOG_LIMIT and body[:-1] == states["L-01"].auto_summary[:VERDICT_LOG_LIMIT - 1]
    assert states["L-01"].note == states["L-01"].auto_summary                # 상태·비고의 요약 자체는 자르지 않음
    short = next(m for m in logs if m.startswith("L-02 짧은 요약: 양호 - "))
    assert short.endswith("[coretest.ok] ok → fine") and ELLIPSIS not in short
    kept = next(m for m in logs if m.startswith("L-03") and "수동 판정 유지" in m)
    auto = kept.split("(자동 결과 취약: ", 1)[1].rstrip(")")
    assert auto.endswith(ELLIPSIS) and len(auto) == LOCKED_LOG_LIMIT
    assert states["L-03"].status == Status.PASS and ELLIPSIS not in states["L-03"].auto_summary


# ---------------------------------------------------------------------------- REQ-15

def test_locked_item_payload_has_no_countdown_even_if_schedule_entry_remains():
    eng = make_engine()
    eng._next_run[("C-02", "coretest.ok")] = time.monotonic() + 50
    assert eng.item_payload("C-02")["next_run"] is not None
    eng.states["C-02"].locked = True
    assert eng.item_payload("C-02")["next_run"] is None
    assert next(it for it in eng.snapshot()["items"] if it["id"] == "C-02")["next_run"] is None


def test_manual_verdict_clears_schedule_and_unlock_rerun_restores_it():
    async def scenario():
        eng = make_engine()
        await eng.start()
        for _ in range(50):                                  # 스케줄러 루프가 주기 점검(C-02, interval=1)을 예약할 때까지
            if ("C-02", "coretest.ok") in eng._next_run:
                break
            await asyncio.sleep(0.01)
        before = eng.item_payload("C-02")["next_run"]
        q = eng.subscribe()
        await eng.set_status("C-02", "fail", "실증 확인", by="assessor")
        published = [e for e in [q.get_nowait() for _ in range(q.qsize())] if e["type"] == "item"]
        eng.unsubscribe(q)
        payload = eng.item_payload("C-02")
        keys = [k for k in eng._next_run if k[0] == "C-02"]
        await eng.set_status("C-02", None, "비고만 변경", by="assessor")        # 비고 변경은 잠금·예약 상태를 바꾸지 않음
        still = ([k for k in eng._next_run if k[0] == "C-02"], eng.item_payload("C-02")["next_run"])
        await eng.run_item("C-02", by="request", unlock=True)
        after = eng.item_payload("C-02")
        await eng.stop()
        return before, published, payload, keys, still, after

    before, published, payload, keys, still, after = run(scenario())
    assert isinstance(before, int) and 0 <= before <= 1
    assert payload["state"]["locked"] is True and payload["next_run"] is None
    assert keys == []                                                           # 고정 시 예약 자체가 제거됨
    assert published and all(e["item"]["next_run"] is None for e in published)  # 모든 구독자에게 같은 페이로드
    assert still == ([], None)
    assert after["state"]["locked"] is False and isinstance(after["next_run"], int) and 0 <= after["next_run"] <= 1


# ---------------------------------------------------------------------------- UI-13

def test_item_events_carry_publish_timestamp_like_log_events():
    async def scenario():
        eng = make_engine()
        await eng.start()
        q = eng.subscribe()
        await eng.set_status("C-03", "pass", by="assessor")
        await eng.run_item("C-02", by="request")
        events = [q.get_nowait() for _ in range(q.qsize())]
        eng.unsubscribe(q)
        await eng.stop()
        return events

    events = run(scenario())
    items = [e for e in events if e["type"] == "item"]
    assert len(items) >= 3                                                     # 수동 판정 1건 + running/완료 2건
    for e in items:
        assert isinstance(e["ts"], str) and datetime.fromisoformat(e["ts"]).tzinfo is not None
        assert set(e) >= {"type", "ts", "item", "summary", "seq"}
    assert [e["ts"] for e in items] == sorted(e["ts"] for e in items)         # 발행 순서와 시각 순서 일치
    assert all(isinstance(e["log"]["ts"], str) for e in events if e["type"] == "log")


# ============================================================================ 강화 3차: 실행 모델 (P2/P5, exec-model GAPS)
# 플러그인 타임아웃·협조 중단, 실행 슬롯 대기(queued)·running 시점, 타 플랫폼 주기 스펙 미예약, 전부 skip 실행의 갱신 시각 유지,
# 미점검 초기화 후 전체 재실행, 플러그인 상태 영속화, 기기 연결 감시·보류, 입력 변경 감시, 상태 저장 재시도, 이력 종류,
# 플러그인 로그의 항목 연결, 점검 환경·아티팩트 기록.

import threading

import xraygun.engine as engine_mod
from xraygun.checks.base import errored, is_device_check, skipped
from xraygun.models import DEFAULT_CHECK_TIMEOUT, MIN_CHECK_TIMEOUT, parse_check_timeout


@register("coretest.hang", "테스트 전용: cancelled() 가 설정될 때까지 대기 (협조 중단 확인)")
def _hang(ctx, params):
    t0 = time.monotonic()
    limit = float(params.get("limit", 5))
    while not ctx.cancelled() and time.monotonic() - t0 < limit:
        time.sleep(0.02)
    ctx.state["stopped_after"] = round(time.monotonic() - t0, 2)
    ctx.state["cancelled"] = ctx.cancelled()
    return passed("완료 → 정상")


@register("coretest.skip", "테스트 전용: skip 결과")
def _skip(ctx, params):
    return skipped("조건 미충족 (테스트)")


@register("coretest.ios_only", "테스트 전용: iOS 전용 플러그인 (주기 예약 플랫폼 게이트)", ("ios",))
def _ios_only(ctx, params):
    return passed("iOS 실행 → 정상")


@register("coretest.stateful", "테스트 전용: 직렬화 가능/불가 값을 ctx.state 에 저장")
def _stateful(ctx, params):
    ctx.state["n"] = ctx.state.get("n", 0) + 1
    ctx.state["obj"] = object()                                     # JSON 직렬화 불가 → 저장에서 제외
    ctx.state["cursor"] = {"ts": "2026-01-01T00:00:00+09:00", "pids": [1, 2]}
    return passed(f"n={ctx.state['n']} → 정상")


@register("coretest.logger", "테스트 전용: ctx.log 호출")
def _logger(ctx, params):
    ctx.log("플러그인 로그 줄", "info")
    return passed("로그 → 정상")


@register("adb.coretest_probe", "테스트 전용: 기기 백엔드 가용성에 의존하는 기기 플러그인", ("android",))
def _device_probe(ctx, params):
    ok, why = ctx.adb.available()
    if not ok:
        return errored(f"adb 사용 불가: {why}")
    ctx.state["runs"] = ctx.state.get("runs", 0) + 1
    return passed(f"기기 응답 → 정상 (runs={ctx.state['runs']})")


WATCH_RUNS: list[str] = []


@register("coretest.static_count", "테스트 전용: 정적 점검 실행 기록")
def _static_count(ctx, params):
    WATCH_RUNS.append(ctx.item.id)
    return passed("정적 점검 → 정상")


class FakeDeviceBackend:
    """available() 결과를 토글할 수 있는 가짜 adb 백엔드 (실기기 분리·재연결 재현)."""

    description = "adb -s FAKE"

    def __init__(self, connected: bool = True):
        self.connected = connected
        self.calls = 0
        self.disconnect_reason = "기기 미연결 또는 상태 비정상 (adb get-state: error: no devices/emulators found)"

    def available(self):
        self.calls += 1
        return (True, "ok") if self.connected else (False, self.disconnect_reason)

    def shell(self, cmd: str, timeout: int = 20) -> str:
        return ""


def checklist_of(*items: CheckItem) -> Checklist:
    return Checklist(name="core-test", version="1", groups=[{"id": "C", "title": "C"}], items=list(items))


async def wait_until(pred, timeout: float = 5.0, step: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        await asyncio.sleep(step)
    return pred()


# ---------------------------------------------------------------------------- 1. 플러그인 타임아웃

def test_check_spec_timeout_default_and_validation():
    assert CheckSpec("x").timeout == DEFAULT_CHECK_TIMEOUT == 120
    assert CheckSpec("x", timeout="30").timeout == 30 and CheckSpec("x", timeout=5).timeout == MIN_CHECK_TIMEOUT
    assert parse_check_timeout(None) == 120 and parse_check_timeout("") == 120 and parse_check_timeout(45) == 45
    for bad in (4, 0, -1, True, "abc", 3.9, [10]):
        with pytest.raises(ValueError) as ei:
            CheckSpec("x", timeout=bad)
        assert "timeout 은 5 이상의 정수" in str(ei.value) and not re.search(r"(합니다|습니다|세요)", str(ei.value))


def test_check_timeout_returns_error_result_releases_slot_and_requests_cooperative_stop():
    spec = CheckSpec("coretest.hang", {"limit": 5})
    spec.timeout = 1                                                 # 체크리스트 하한(5초) 대신 테스트용 단축
    items = checklist_of(CheckItem(id="T-01", group="C", title="멈춘 플러그인", checks=[spec]),
                         CheckItem(id="T-02", group="C", title="대기 항목", checks=[CheckSpec("coretest.ok")]))

    async def scenario():
        eng = Engine(items, Target(platform="android", device="demo"), run_on_start=False, max_parallel=1,
                     device_poll=0, watch_inputs=False)
        await eng.start()
        t0 = time.monotonic()
        first = asyncio.create_task(eng.run_item("T-01", by="request"))
        await asyncio.sleep(0.1)
        second = asyncio.create_task(eng.run_item("T-02", by="request"))
        await asyncio.gather(first, second)
        elapsed = time.monotonic() - t0
        await asyncio.sleep(0.3)                                     # 협조 중단 후 스레드가 state 를 마무리할 시간
        states = {k: eng.states[k] for k in ("T-01", "T-02")}
        logs = list(eng.logs)
        ctx_state = dict(eng._ctx_state[("T-01", "coretest.hang")])
        await eng.stop()
        return states, logs, ctx_state, elapsed

    states, logs, ctx_state, elapsed = run(scenario())
    assert states["T-01"].status == Status.ERROR
    assert states["T-01"].note == "[coretest.hang] 플러그인 시간 초과(1s) → 백엔드 응답·입력 크기 확인"
    assert states["T-01"].results["coretest.hang"]["status"] == "error"
    assert states["T-02"].status == Status.PASS and elapsed < 2.5          # 슬롯이 해제되어 다음 항목이 진행
    warn = [l for l in logs if l["level"] == "warn" and "시간 초과(1s)" in l["msg"]]
    assert warn and warn[0]["item"] == "T-01" and "슬롯 해제" in warn[0]["msg"]
    assert ctx_state["cancelled"] is True and ctx_state["stopped_after"] < 2.0    # cancel_event 로 협조 중단


def test_stop_requests_cancellation_of_running_plugins():
    spec = CheckSpec("coretest.hang", {"limit": 4})
    items = checklist_of(CheckItem(id="T-01", group="C", title="실행 중 종료", checks=[spec]))

    async def scenario():
        eng = Engine(items, Target(platform="android", device="demo"), run_on_start=False, device_poll=0, watch_inputs=False)
        await eng.start()
        task = asyncio.create_task(eng.run_item("T-01"))
        await asyncio.sleep(0.2)
        ctx = eng._active_ctx["T-01"]
        await eng.stop()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await asyncio.sleep(0.3)
        return ctx.cancelled(), dict(eng._ctx_state[("T-01", "coretest.hang")])

    cancelled, state = run(scenario())
    assert cancelled is True and state.get("cancelled") is True and state["stopped_after"] < 2.0


# ---------------------------------------------------------------------------- 2. 스케줄러·running/queued

def test_running_is_set_after_slot_acquired_and_waiting_items_are_queued():
    items = checklist_of(*[CheckItem(id=f"Q-{i}", group="C", title=f"대기 {i}",
                                     checks=[CheckSpec("coretest.slow_fail", {"delay": 0.4})]) for i in range(3)])

    async def scenario():
        eng = Engine(items, Target(platform="android", device="demo"), run_on_start=False, max_parallel=1,
                     device_poll=0, watch_inputs=False)
        await eng.start()
        q = eng.subscribe()
        tasks = [asyncio.create_task(eng.run_item(f"Q-{i}")) for i in range(3)]
        await asyncio.sleep(0.15)
        payloads = {i: eng.item_payload(f"Q-{i}") for i in range(3)}
        summary = eng.summary()
        await asyncio.gather(*tasks)
        events = [e for e in [q.get_nowait() for _ in range(q.qsize())] if e["type"] == "item"]
        eng.unsubscribe(q)
        await eng.stop()
        return payloads, summary, events

    payloads, summary, events = run(scenario())
    assert payloads[0]["running"] is True and payloads[0]["queued"] is False and payloads[0]["state"]["status"] == "running"
    for i in (1, 2):
        assert payloads[i]["running"] is False and payloads[i]["queued"] is True
        assert payloads[i]["state"]["status"] == "pending"                  # 슬롯을 받기 전에는 점검중이 아님
    assert summary["running"] == 1 and summary["queued"] == 2
    # Q-1 의 점검중 이벤트는 Q-0 의 완료 이벤트보다 뒤에 발행된다 (세마포어 획득 후 running)
    done_q0 = next(e["seq"] for e in events if e["item"]["id"] == "Q-0" and e["item"]["state"]["status"] == "fail")
    running_q1 = next(e["seq"] for e in events if e["item"]["id"] == "Q-1" and e["item"]["state"]["status"] == "running")
    assert running_q1 > done_q0


def test_periodic_specs_of_other_platform_plugins_are_never_scheduled():
    items = checklist_of(CheckItem(id="G-01", group="C", title="교차 플랫폼", platform=["android", "ios"],
                                   checks=[CheckSpec("coretest.ios_only", {}, interval=1),
                                           CheckSpec("coretest.ok", {}, interval=1)]))

    async def scenario():
        eng = Engine(items, Target(platform="android", device="demo"), run_on_start=False, device_poll=0, watch_inputs=False)
        await eng.start()
        await asyncio.sleep(2.3)
        st = eng.states["G-01"]
        keys = [k for k in eng._next_run if k[0] == "G-01"]
        payload = eng.item_payload("G-01")
        logs = [l["msg"] for l in eng.logs if "G-01" in l["msg"]]
        await eng.stop()
        return st, keys, payload, logs

    st, keys, payload, logs = run(scenario())
    assert "coretest.ok" in st.results and "coretest.ios_only" not in st.results     # iOS 전용 스펙은 실행되지 않음
    assert keys == [("G-01", "coretest.ok")] and isinstance(payload["next_run"], int)
    assert logs and all("ios_only" not in m for m in logs)


def test_all_skip_run_keeps_updated_at_and_logs_nothing():
    items = checklist_of(CheckItem(id="S-01", group="C", title="조건 미충족", checks=[CheckSpec("coretest.skip", {}, interval=1)]))

    async def scenario():
        eng = Engine(items, Target(platform="android", device="demo"), run_on_start=False, device_poll=0, watch_inputs=False)
        await eng.start()
        await eng.run_item("S-01", by="request")
        first = (eng.states["S-01"].status, eng.states["S-01"].updated_at, eng.states["S-01"].note)
        await asyncio.sleep(1.4)                                     # 스케줄러 주기 실행 1회 이상
        st = eng.states["S-01"]
        item_logs = [l for l in eng.logs if l["item"] == "S-01"]
        await eng.stop()
        return first, st, item_logs

    first, st, item_logs = run(scenario())
    assert first[0] == Status.PENDING and first[1] is None and first[2].startswith("자동 점검 조건 미충족")
    assert st.updated_at is None and st.updated_by == "" and st.results["coretest.skip"]["status"] == "skip"
    assert item_logs == []                                           # 판정 로그 공회전 없음


# ---------------------------------------------------------------------------- 3. 미점검 초기화 후 전체 재실행

def _reset_items() -> Checklist:
    return checklist_of(CheckItem(id="R-01", group="C", title="초기화 재실행",
                                  checks=[CheckSpec("coretest.ok", {}, interval=5),
                                          CheckSpec("coretest.slow_fail", {"delay": 0.05})]))


def test_pending_reset_reruns_all_specs_on_next_tick():
    async def scenario():
        eng = Engine(_reset_items(), Target(platform="android", device="demo"), run_on_start=False, device_poll=0,
                     watch_inputs=False)
        await eng.start()
        await eng.run_item("R-01", by="request")
        await eng.set_status("R-01", "pending", by="dashboard")
        flagged = "R-01" in eng._rerun and eng.states["R-01"].results == {}
        ok = await wait_until(lambda: {"coretest.ok", "coretest.slow_fail"} <= set(eng.states["R-01"].results), 3.0)
        st = eng.states["R-01"]
        await eng.stop()
        return flagged, ok, st

    flagged, ok, st = run(scenario())
    assert flagged and ok
    assert st.status == Status.FAIL and st.updated_by == "auto(reset)" and "n=1" in st.auto_summary


def test_pending_reset_of_never_run_item_without_run_on_start_does_not_rerun():
    async def scenario():
        eng = Engine(_reset_items(), Target(platform="android", device="demo"), run_on_start=False, device_poll=0,
                     watch_inputs=False)
        await eng.start()
        await eng.set_status("R-01", "pending", by="dashboard")
        flagged = "R-01" in eng._rerun
        await asyncio.sleep(1.4)
        st = eng.states["R-01"]
        next_run = eng.item_payload("R-01")["next_run"]
        await eng.stop()
        return flagged, st, next_run

    flagged, st, next_run = run(scenario())
    assert flagged is False and st.results == {} and st.status == Status.PENDING
    assert isinstance(next_run, int) and 2 <= next_run <= 5           # 주기 스펙은 정상 주기로 재예약 (즉시 실행 아님)


def test_pending_reset_with_run_on_start_reruns_even_if_never_run():
    async def scenario():
        eng = Engine(_reset_items(), Target(platform="android", device="demo"), run_on_start=True, device_poll=0,
                     watch_inputs=False)
        await eng.start()
        await wait_until(lambda: "coretest.slow_fail" in eng.states["R-01"].results, 3.0)
        await eng.set_status("R-01", "pending", by="dashboard")
        ok = await wait_until(lambda: "coretest.slow_fail" in eng.states["R-01"].results
                              and eng.states["R-01"].updated_by == "auto(reset)", 3.0)
        await eng.stop()
        return ok

    assert run(scenario()) is True


# ---------------------------------------------------------------------------- 4. 플러그인 상태 영속화

def test_plugin_state_is_saved_to_state_file_and_restored(tmp_path):
    sp = tmp_path / "state.json"
    items = checklist_of(CheckItem(id="P-01", group="C", title="누적 상태", checks=[CheckSpec("coretest.stateful")]))

    async def first_session():
        eng = Engine(items, Target(platform="android", device="demo"), run_on_start=False, state_path=sp, device_poll=0,
                     watch_inputs=False)
        await eng.start()
        await eng.run_item("P-01")
        await eng.run_item("P-01")
        await eng.stop()

    async def second_session():
        eng = Engine(items, Target(platform="android", device="demo"), run_on_start=False, state_path=sp, device_poll=0,
                     watch_inputs=False)
        await eng.start()
        restored = dict(eng._ctx_state.get(("P-01", "coretest.stateful"), {}))
        notes = [l["msg"] for l in eng.logs if "플러그인 누적 상태 복원" in l["msg"]]
        await eng.run_item("P-01")
        after = eng.states["P-01"].auto_summary
        await eng.set_status("P-01", "pending", by="dashboard")
        saved_after_reset = json.loads(sp.read_text(encoding="utf-8"))["plugin_state"]
        await eng.stop()
        return restored, notes, after, saved_after_reset

    run(first_session())
    saved = json.loads(sp.read_text(encoding="utf-8"))
    assert saved["plugin_state"] == {"P-01": {"coretest.stateful": {"n": 2, "cursor": {"ts": "2026-01-01T00:00:00+09:00", "pids": [1, 2]}}}}
    restored, notes, after, saved_after_reset = run(second_session())
    assert restored == {"n": 2, "cursor": {"ts": "2026-01-01T00:00:00+09:00", "pids": [1, 2]}}   # obj 는 제외
    assert notes and "1건" in notes[0]
    assert "n=3" in after                                            # 재시작 후 이어서 집계
    assert saved_after_reset == {}                                   # 초기화는 저장된 누적 상태도 비움


def test_load_state_ignores_malformed_plugin_state(tmp_path):
    sp = tmp_path / "state.json"
    sp.write_text(json.dumps({"items": {"C-01": {"status": "pass"}},
                              "plugin_state": {"C-01": {"coretest.slow_fail": "garbage", "coretest.ok": {"n": 1}},
                                               "ZZ-99": {"x": {"a": 1}}, "C-02": "garbage"}}), encoding="utf-8")
    eng = make_engine(sp)
    eng.load_state()
    assert eng._ctx_state == {("C-01", "coretest.ok"): {"n": 1}}


# ---------------------------------------------------------------------------- 5. 기기 연결 감시

def _device_items() -> Checklist:
    return checklist_of(
        CheckItem(id="D-01", group="C", title="기기 점검", platform=["android"],
                  checks=[CheckSpec("adb.coretest_probe", {}, interval=1), CheckSpec("coretest.ok")]),
        CheckItem(id="D-02", group="C", title="정적 점검", checks=[CheckSpec("coretest.ok")]),
    )


def test_is_device_check_distinguishes_device_and_static_plugins():
    assert is_device_check("adb.coretest_probe") and is_device_check("adb.logcat_sensitive") and is_device_check("adb.unknown")
    assert not is_device_check("coretest.ok") and not is_device_check("source.grep") and not is_device_check("manifest.debuggable")
    from xraygun.checks.base import REGISTRY
    if "ios.syslog_sensitive" in REGISTRY:
        assert is_device_check("ios.syslog_sensitive") and is_device_check("ios.screenshot")
    if "ios.plist_ats" in REGISTRY:
        assert not is_device_check("ios.plist_ats") and not is_device_check("ios.binary_strings")


def test_device_monitor_publishes_events_and_defers_device_plugins_while_disconnected(tmp_path):
    backend = FakeDeviceBackend()

    async def scenario():
        eng = Engine(_device_items(), Target(platform="android", package="com.example.app", device="FAKE"), adb=backend,
                     run_on_start=True, device_poll=0.2, watch_inputs=False, state_path=tmp_path / "state.json")
        q = eng.subscribe()
        await eng.start()
        assert await wait_until(lambda: "adb.coretest_probe" in eng.states["D-01"].results, 3.0)
        assert await wait_until(lambda: eng._environment is not None, 3.0)
        snap = eng.snapshot()
        connected = (snap["device"], snap["summary"]["device"], snap["environment"]["check"], snap["environment"]["status"])
        backend.connected = False
        assert await wait_until(lambda: not eng.device_connected, 2.0)
        await asyncio.sleep(0.1)
        waiting = (eng.states["D-01"].note, eng.item_payload("D-01")["device_wait"], eng.states["D-02"].note,
                   eng.item_payload("D-02")["device_wait"], eng.states["D-01"].status)
        runs_before = eng._ctx_state[("D-01", "adb.coretest_probe")]["runs"]
        results_before = json.dumps(eng.states["D-01"].results, sort_keys=True)
        await asyncio.sleep(1.5)                                     # 주기(1초) 동안 기기 스펙 미실행
        idle = (eng._ctx_state[("D-01", "adb.coretest_probe")]["runs"] == runs_before,
                json.dumps(eng.states["D-01"].results, sort_keys=True) == results_before)
        await eng.run_item("D-01", by="request")                     # 수동 재점검도 기기 스펙은 보류 (오류 결과 없음)
        manual = (eng._ctx_state[("D-01", "adb.coretest_probe")]["runs"] == runs_before,
                  [v["status"] for v in eng.states["D-01"].results.values()],
                  [l["msg"] for l in eng.logs if l["item"] == "D-01" and "기기 미연결 대기" in l["msg"]])
        backend.connected = True
        assert await wait_until(lambda: eng.device_connected, 2.0)
        assert await wait_until(lambda: eng._ctx_state[("D-01", "adb.coretest_probe")]["runs"] > runs_before, 3.0)
        await asyncio.sleep(0.2)
        restored = (eng.states["D-01"].note, eng.item_payload("D-01")["device_wait"], eng._deferred)
        events = [e for e in [q.get_nowait() for _ in range(q.qsize())] if e["type"] == "device"]
        logs = [(l["msg"], l["level"]) for l in eng.logs if l["msg"].startswith("기기 연결")]
        eng.unsubscribe(q)
        await eng.stop()
        return connected, waiting, idle, manual, restored, events, logs

    connected, waiting, idle, manual, restored, events, logs = run(scenario())
    device, summary_device, env_check, env_status = connected
    assert device["connected"] is True and device["detail"] == "adb -s FAKE" and device["since"]
    assert summary_device == device and env_check == "adb.device_info" and env_status in ("review", "error")
    note, wait_flag, static_note, static_flag, status = waiting
    assert note.endswith("| 기기 미연결 대기: adb.coretest_probe") and note.startswith("[adb.coretest_probe] 기기 응답 → 정상")
    assert wait_flag is True and static_flag is False and "기기 미연결" not in static_note and status == Status.PASS
    assert idle == (True, True)
    assert manual[0] is True and manual[1] == ["pass", "pass"] and manual[2]       # error 결과가 쌓이지 않음
    assert "기기 미연결 대기" not in restored[0] and restored[1] is False and restored[2] == {}
    assert [e["device"]["connected"] for e in events if "environment" not in e] == [True, False, True]
    assert all({"type", "device", "ts", "seq"} <= set(e) for e in events)
    assert logs[0] == ("기기 연결됨: adb -s FAKE", "ok")
    assert logs[1] == (f"기기 연결 해제: {backend.disconnect_reason}", "warn")
    assert logs[2] == ("기기 연결됨: adb -s FAKE", "ok")


def test_startup_run_waits_for_first_device_probe_and_defers_device_specs():
    backend = FakeDeviceBackend(connected=False)

    async def scenario():
        eng = Engine(_device_items(), Target(platform="android", package="com.example.app", device="FAKE"), adb=backend,
                     run_on_start=True, device_poll=0.2, watch_inputs=False)
        await eng.start()
        assert await wait_until(lambda: "coretest.ok" in eng.states["D-01"].results and "coretest.ok" in eng.states["D-02"].results, 3.0)
        await asyncio.sleep(0.3)
        st = eng.states["D-01"]
        snapshot = (dict(st.results), st.note, st.status, eng.item_payload("D-01")["device_wait"], eng.states["D-02"].status)
        await eng.stop()
        return snapshot

    results, note, status, wait_flag, static_status = run(scenario())
    assert set(results) == {"coretest.ok"} and status == Status.PASS            # 기기 스펙은 오류 없이 보류
    assert note.startswith("[coretest.ok] ok → fine") and note.endswith("기기 미연결 대기: adb.coretest_probe")
    assert wait_flag is True and static_status == Status.PASS


def test_device_monitor_disabled_when_poll_is_zero():
    backend = FakeDeviceBackend(connected=False)

    async def scenario():
        eng = Engine(_device_items(), Target(platform="android", package="com.example.app", device="FAKE"), adb=backend,
                     run_on_start=False, device_poll=0, watch_inputs=False)
        await eng.start()
        await asyncio.sleep(0.3)
        device = dict(eng._device)
        await eng.run_item("D-01")
        st = eng.states["D-01"]
        logs = [l["msg"] for l in eng.logs if l["msg"].startswith("기기 연결")]
        await eng.stop()
        return device, st, logs, eng.engine_info()

    device, st, logs, info = run(scenario())
    assert device["connected"] is True and "device_poll: 0" in device["detail"] and logs == []
    assert st.results["adb.coretest_probe"]["status"] == "error"        # 감시 없음 → 플러그인이 직접 오류를 보고
    assert info == {"max_parallel": 4, "device_poll": 0, "watch_inputs": False, "watch_mode": "off", "hooks": None, "traffic": None}


def test_demo_backend_is_always_connected():
    async def scenario():
        eng = make_engine()
        await eng.start()
        assert await wait_until(lambda: eng._device_known, 2.0)
        device = dict(eng._device)
        await eng.stop()
        return device

    device = run(scenario())
    assert device["connected"] is True and device["detail"] == "demo(시뮬레이션)"


# ---------------------------------------------------------------------------- 6. 입력 변경 감시

def _watch_items() -> Checklist:
    return checklist_of(
        CheckItem(id="W-01", group="C", title="정적 항목", checks=[CheckSpec("coretest.static_count")]),
        CheckItem(id="W-02", group="C", title="고정 항목", checks=[CheckSpec("coretest.static_count")]),
        CheckItem(id="W-03", group="C", title="주기 전용", checks=[CheckSpec("coretest.ok", {}, interval=30)]),
        CheckItem(id="W-04", group="C", title="수동 항목"),
    )


@pytest.mark.parametrize("mode", ["watchfiles", "poll"])
def test_input_change_reruns_static_specs_after_debounce(tmp_path, monkeypatch, mode):
    if mode == "poll":
        monkeypatch.setattr(engine_mod, "_load_watchfiles", lambda: None)
    src = tmp_path / "jadx"
    src.mkdir()
    (src / "A.java").write_text("class A {}", encoding="utf-8")
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text("<manifest/>", encoding="utf-8")
    target = Target(platform="android", device="demo", source_dir=str(src), manifest=str(manifest))

    async def scenario():
        eng = Engine(_watch_items(), target, run_on_start=False, device_poll=0)
        eng.input_debounce = 0.3
        eng.watch_poll_interval = 0.2
        await eng.start()
        await eng.set_status("W-02", "pass", "실증 확인", by="assessor")
        assert await wait_until(lambda: eng._watch_mode == mode, 3.0)
        await asyncio.sleep(0.4)
        WATCH_RUNS.clear()
        (src / "A.java").write_text("class A { String key = \"x\"; }", encoding="utf-8")
        manifest.write_text('<manifest package="com.x"/>', encoding="utf-8")
        ok = await wait_until(lambda: "W-01" in WATCH_RUNS, 8.0)
        await asyncio.sleep(1.0)                                     # 디바운스 안의 두 변경은 1회 재실행으로 합침
        runs = list(WATCH_RUNS)
        logs = [l["msg"] for l in eng.logs if "입력 변경 감지" in l["msg"]]
        states = {k: eng.states[k] for k in ("W-01", "W-02", "W-03")}
        await eng.stop()
        return ok, runs, logs, states

    ok, runs, logs, states = run(scenario())
    assert ok and runs == ["W-01"]                                   # 고정 항목·주기 전용·수동 항목은 제외
    assert len(logs) == 1 and logs[0].endswith("→ 정적 점검 재실행") and (str(src) in logs[0] or str(manifest) in logs[0])
    assert states["W-01"].updated_by == "auto(watch)" and states["W-02"].updated_by == "assessor"
    assert states["W-03"].results == {}


def test_input_watch_disabled_or_without_inputs(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "A.java").write_text("a", encoding="utf-8")

    async def scenario():
        off = Engine(_watch_items(), Target(platform="android", device="demo", source_dir=str(src)), run_on_start=False,
                     device_poll=0, watch_inputs=False)
        await off.start()
        off.input_debounce = 0.2
        WATCH_RUNS.clear()
        (src / "A.java").write_text("b", encoding="utf-8")
        await asyncio.sleep(0.8)
        off_runs = list(WATCH_RUNS)
        await off.stop()
        none = Engine(_watch_items(), Target(platform="android", device="demo"), run_on_start=False, device_poll=0)
        await none.start()
        await asyncio.sleep(0.2)
        mode = none._watch_mode
        await none.stop()
        return off_runs, off.engine_info()["watch_mode"], mode

    off_runs, off_mode, none_mode = run(scenario())
    assert off_runs == [] and off_mode == "off" and none_mode == "none"


# ---------------------------------------------------------------------------- 7. 상태 저장 재시도

def test_save_state_retries_on_oserror_and_warns_without_raising(tmp_path, monkeypatch):
    sp = tmp_path / "state.json"
    monkeypatch.setattr(engine_mod, "SAVE_RETRY_DELAY", 0.01)
    attempts: list[int] = []
    original = Path.replace

    def flaky(self, target):
        attempts.append(1)
        if len(attempts) <= 2:
            raise PermissionError(13, "The process cannot access the file because it is being used by another process")
        return original(self, target)

    monkeypatch.setattr(Path, "replace", flaky)

    async def scenario():
        eng = make_engine(sp)
        await eng.start()
        await eng.run_item("C-02", by="request")                     # finally 의 save_state: 2회 실패 후 성공
        first = (len(attempts), sp.exists(), [l for l in eng.logs if "상태 파일 저장 실패" in l["msg"]])

        def always_fail(self, target):
            attempts.append(1)
            raise PermissionError(13, "locked")

        monkeypatch.setattr(Path, "replace", always_fail)
        before = len(attempts)
        st = await eng.run_item("C-02", by="request")                # 예외 없이 완료
        await asyncio.sleep(0.05)
        warn = [l for l in eng.logs if l["level"] == "warn" and "상태 파일 저장 실패" in l["msg"]]
        q_events = None
        await eng.stop()                                             # stop 의 저장도 예외 없이 보류
        return first, st.status, len(attempts) - before, warn

    first, status, tries, warn = run(scenario())
    assert first == (3, True, [])                                    # 재시도 끝에 저장 성공, 경고 없음
    assert status == Status.PASS and tries >= 3
    assert warn and "3회 재시도" in warn[0]["msg"] and "locked" in warn[0]["msg"]
    assert not re.search(r"(합니다|습니다|세요)", warn[0]["msg"])


# ---------------------------------------------------------------------------- 8. 이력 종류

def test_history_records_confirm_note_manual_and_auto_kinds():
    async def scenario():
        eng = make_engine()
        await eng.start()
        await eng.run_item("C-02", by="request")                     # pending → pass (auto)
        await eng.set_status("C-02", "pass", by="assessor")           # 같은 상태 확정
        await eng.set_status("C-02", None, "서버 측 검증 확인", by="assessor")   # 비고만
        await eng.set_status("C-02", "fail", "실증", by="assessor")   # 상태 변경
        for i in range(60):
            await eng.set_status("C-02", None, f"메모 {i}", by="assessor")
        st = eng.states["C-02"]
        await eng.stop()
        return st

    st = run(scenario())
    kinds = [h["kind"] for h in st.history]
    assert len(st.history) == 50 and kinds[-1] == "note"
    assert st.history[-1]["note"] == "메모 59" and st.history[-1]["status"] == "fail" and st.history[-1]["by"] == "assessor"
    # 처음 4건은 상한에 밀려났으므로 짧은 시나리오로 종류 순서를 확인
    short = run(_history_short())
    assert [h["kind"] for h in short] == ["auto", "confirm", "note", "manual"]
    assert short[1]["status"] == "pass" and short[2]["note"] == "서버 측 검증 확인" and short[3]["status"] == "fail"
    assert all({"ts", "status", "by", "note", "kind"} <= set(h) for h in short)


async def _history_short():
    eng = make_engine()
    await eng.start()
    await eng.run_item("C-02", by="request")
    await eng.set_status("C-02", "pass", by="assessor")
    await eng.set_status("C-02", None, "서버 측 검증 확인", by="assessor")
    await eng.set_status("C-02", "fail", "실증", by="assessor")
    history = list(eng.states["C-02"].history)
    await eng.stop()
    return history


# ---------------------------------------------------------------------------- 11. 플러그인 로그의 항목 연결

def test_plugin_ctx_log_entries_carry_item_id():
    items = checklist_of(CheckItem(id="L-01", group="C", title="로그 플러그인", checks=[CheckSpec("coretest.logger")]))

    async def scenario():
        eng = Engine(items, Target(platform="android", device="demo"), run_on_start=False, device_poll=0, watch_inputs=False)
        await eng.start()
        q = eng.subscribe()
        await eng.run_item("L-01")
        await asyncio.sleep(0.1)                                     # call_soon_threadsafe 로 넘어온 로그 발행
        events = [e for e in [q.get_nowait() for _ in range(q.qsize())] if e["type"] == "log"]
        entries = [l for l in eng.logs if l["msg"] == "플러그인 로그 줄"]
        await eng.stop()
        return entries, events

    entries, events = run(scenario())
    assert entries and entries[0]["item"] == "L-01" and entries[0]["level"] == "info"
    assert any(e["log"]["msg"] == "플러그인 로그 줄" and e["log"]["item"] == "L-01" for e in events)


# ---------------------------------------------------------------------------- 10. 점검 환경·아티팩트

def test_environment_and_artifact_are_exposed_in_snapshot(tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04" + b"demo-apk" * 100)
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.demoapp" '
                        'android:versionCode="142" android:versionName="1.4.2"/>', encoding="utf-8")
    sp = tmp_path / "state.json"
    sp.write_text(json.dumps({"items": {}, "artifact": {"path": str(apk), "sha256": "0" * 64, "version": "1.0"}}), encoding="utf-8")
    target = Target(platform="android", package="com.example.demoapp", device="demo", apk=str(apk), manifest=str(manifest),
                    evidence_dir=str(tmp_path / "evidence"))

    async def scenario():
        eng = Engine(make_checklist(), target, run_on_start=False, state_path=sp, watch_inputs=False)
        await eng.start()
        assert await wait_until(lambda: eng._environment is not None and eng._artifact is not None, 5.0)
        snap = eng.snapshot()
        logs = [l["msg"] for l in eng.logs]
        await eng.stop()
        saved = json.loads(sp.read_text(encoding="utf-8"))
        return snap, logs, saved

    snap, logs, saved = run(scenario())
    art = snap["artifact"]
    assert art["name"] == "app.apk" and art["sha256"] == hashlib.sha256(apk.read_bytes()).hexdigest()
    assert art["size"] == apk.stat().st_size and art["version"] == "1.4.2" and art["version_code"] == 142
    assert art["version_source"] == "manifest" and art["exists"] is True and art["package"] == "com.example.demoapp"
    env = snap["environment"]
    assert env["check"] == "adb.device_info" and env["status"] == "review" and "props" in env and env["evidence"]
    assert env["backend"] == "demo(시뮬레이션)" and env["ts"]
    assert any(m.startswith("아티팩트 기록: app.apk sha256 ") and "버전 1.4.2 (manifest)" in m for m in logs)
    assert any(m.startswith("아티팩트 변경 감지: sha256 000000000000 →") for m in logs)      # 이전 세션과 해시 불일치 경고
    assert any(m.startswith("점검 환경 기록: [adb.device_info]") for m in logs)
    assert saved["artifact"] == {"path": str(apk), "sha256": art["sha256"], "version": "1.4.2"}
    assert snap["device"]["connected"] is True and snap["engine"]["watch_inputs"] is False


def test_compute_artifact_reads_ipa_plist_and_falls_back_to_pull_json(tmp_path):
    import plistlib
    import zipfile
    from xraygun.engine import compute_artifact

    ipa = tmp_path / "app.ipa"
    with zipfile.ZipFile(ipa, "w") as zf:
        zf.writestr("Payload/Demo.app/Info.plist", plistlib.dumps({"CFBundleShortVersionString": "3.2.1", "CFBundleVersion": "321",
                                                                   "CFBundleIdentifier": "com.example.demo"}))
        zf.writestr("Payload/Demo.app/Frameworks/X.framework/Info.plist", plistlib.dumps({"CFBundleShortVersionString": "9.9"}))
    art = compute_artifact(Target(platform="ios", package="com.example.demo", ipa=str(ipa), evidence_dir=str(tmp_path / "ev")))
    assert (art["version"], art["version_code"], art["bundle_id"], art["version_source"], art["kind"]) == ("3.2.1", "321", "com.example.demo", "Info.plist", "ipa")
    assert art["sha256"] == hashlib.sha256(ipa.read_bytes()).hexdigest()
    # Android: 매니페스트 없이 artifact.json(xraygun pull) 의 해시가 일치하면 버전·서명자를 가져온다
    apk = tmp_path / "base.apk"
    apk.write_bytes(b"apk-bytes")
    ev = tmp_path / "ev2"
    ev.mkdir()
    (ev / "artifact.json").write_text(json.dumps({"path": str(apk), "sha256": hashlib.sha256(b"apk-bytes").hexdigest(),
                                                  "version_name": "5.5", "version_code": 55, "min_sdk": 24, "target_sdk": 34,
                                                  "debuggable": False, "signer": {"sha256": "ab" * 32, "schemes": ["v2"]}}),
                                      encoding="utf-8")
    art = compute_artifact(Target(platform="android", package="com.x.y", apk=str(apk), evidence_dir=str(ev)))
    assert (art["version"], art["version_code"], art["version_source"], art["min_sdk"], art["target_sdk"]) == ("5.5", 55, "artifact.json", 24, 34)
    assert art["signer"]["schemes"] == ["v2"] and art["notes"] == []
    apk.write_bytes(b"rebuilt")                                      # pull 이후 APK 교체 → 불일치 안내
    art = compute_artifact(Target(platform="android", package="com.x.y", apk=str(apk), evidence_dir=str(ev)))
    assert art["version"] is None and any("불일치" in n for n in art["notes"])
    assert compute_artifact(Target(platform="android", package="com.x.y")) is None
    missing = compute_artifact(Target(platform="android", apk=str(tmp_path / "none.apk")))
    assert missing["exists"] is False and any("파일 없음" in n for n in missing["notes"])


# ---------------------------------------------------------------------------- 12. 엔진 인자

def test_engine_accepts_engine_config_options():
    eng = Engine(make_checklist(), Target(platform="android", device="demo"), run_on_start=False, max_parallel=2,
                 device_poll=9, watch_inputs=False)
    assert (eng.max_parallel, eng.device_poll, eng.watch_inputs) == (2, 9, False)
    default = make_engine()
    assert (default.max_parallel, default.device_poll, default.watch_inputs) == (4, 5, True)
    snap = default.snapshot()
    assert snap["engine"] == {"max_parallel": 4, "device_poll": 5, "watch_inputs": True, "watch_mode": "off", "hooks": None, "traffic": None}
    assert snap["hooks"] is None and snap["traffic"] is None                  # 서비스 없음 → null (S0)
    assert set(snap) >= {"device", "environment", "artifact", "engine"} and snap["environment"] is None
    assert set(snap["summary"]) >= {"running", "queued", "device"}
    payload = snap["items"][0]
    assert {"running", "queued", "device_wait", "next_run", "files"} <= set(payload) and payload["files"] == []


# ---------------------------------------------------------------------------- 13. P12 G0: 서비스(후킹·트래픽) 연동, 트리거, 게이트, 수동 지정 증적

from types import MappingProxyType

from xraygun.checks.base import DEVICE_PLUGIN_PREFIXES
from xraygun.engine import SERVICE_STOP_TIMEOUT, EngineBridge, describe_flow, describe_hook_event
from xraygun.models import PINNED_LIMIT
from tests.fakes import FakeFlowService, FakeHooksService, make_flow, make_hook_event, make_script, make_session

CTX_SEEN: dict = {}


@register("hook.coretest_observe", "테스트 전용: 후킹 서비스 컨텍스트 기록 (hook. 접두사 기기 플러그인)", ("android", "ios"))
def _hook_observe(ctx, params):
    CTX_SEEN["hooks"] = ctx.hooks
    CTX_SEEN["traffic"] = ctx.traffic
    time.sleep(float(params.get("delay", 0)))
    ctx.state["runs"] = ctx.state.get("runs", 0) + 1
    return passed(f"후킹 관측 → 정상 (runs={ctx.state['runs']})")


@register("flow.coretest_probe", "테스트 전용: 호스트 측 트래픽 플러그인 (기기 플러그인 아님)", ("android", "ios"))
def _flow_probe(ctx, params):
    CTX_SEEN["flow_traffic"] = ctx.traffic
    ctx.state["runs"] = ctx.state.get("runs", 0) + 1
    return passed("트래픽 관측 → 정상")


def _service_items() -> Checklist:
    return checklist_of(
        CheckItem(id="H-01", group="C", title="후킹 항목", checks=[CheckSpec("hook.coretest_observe", {"delay": 0.3}, interval=60),
                                                            CheckSpec("flow.coretest_probe", {}, interval=60)]),
        CheckItem(id="H-02", group="C", title="정적 항목", checks=[CheckSpec("coretest.ok")]),
    )


def _fakes():
    hooks = FakeHooksService(state="attached", scripts=["crypto_params_android"], events=[make_hook_event()])
    traffic = FakeFlowService(flows=[make_flow()], sessions=[make_session(id="cap-demo")])
    return hooks, traffic


def test_engine_without_services_keeps_previous_shape_and_bridge_defaults():
    eng = make_engine()
    snap = eng.snapshot()
    assert snap["hooks"] is None and snap["traffic"] is None and eng.engine_info()["hooks"] is None and eng.engine_info()["traffic"] is None
    assert eng.hooks is None and eng.traffic is None and eng.service_stop_timeout == SERVICE_STOP_TIMEOUT == 8.0
    bridge = eng._bridge
    assert isinstance(bridge, EngineBridge) and bridge.loop is None and bridge.target is eng.target and bridge.platform == "android"
    assert bridge.evidence_dir == eng.target.evidence_dir and bridge.items is eng.items and bridge.device_connected is True
    assert bridge.state_path is eng.state_path
    assert isinstance(bridge.states, MappingProxyType) and bridge.states["C-01"] is eng.states["C-01"]
    with pytest.raises(TypeError):
        bridge.states["C-01"] = ItemState()                                   # 읽기 전용 뷰
    assert bridge.is_locked("C-01") is False and bridge.item_status("C-01") == "pending" and bridge.item_status("nope") == ""
    assert bridge.hook_specs() == {} and bridge.flow_specs() == {} and bridge.active_bypass() == [] and bridge.ca_trust() == "unknown"
    assert bridge.hook_session_id() is None and bridge.hook_skew_ms() is None
    assert asyncio.run(bridge.run_in_thread(lambda a, b: a + b, 1, 2)) == 3
    assert DEVICE_PLUGIN_PREFIXES == ("adb.", "hook.")
    assert is_device_check("hook.observe") and is_device_check("hook.coretest_observe") and not is_device_check("flow.cleartext")
    assert not is_device_check("flow.coretest_probe")
    eng._deferred_now("hook.observe")                                          # 서비스 없음·기기 연결 상태 → False
    assert eng._deferred_now("hook.observe") is False and eng._deferred_now("adb.x") is False and eng._deferred_now("flow.x") is False


def test_services_run_with_bridge_and_stop_before_task_cancel(tmp_path):
    hooks, traffic = _fakes()

    async def scenario():
        eng = Engine(_service_items(), Target(platform="android", device="demo"), hooks=hooks, traffic=traffic, run_on_start=False,
                     device_poll=0, watch_inputs=False, state_path=tmp_path / "state.json")
        q = eng.subscribe()
        await eng.start()
        await asyncio.sleep(0.02)
        snap = eng.snapshot()
        bridge = eng._bridge
        specs = (bridge.hook_specs(), bridge.flow_specs(), bridge.active_bypass(), bridge.ca_trust(), bridge.hook_session_id(), bridge.hook_skew_ms())
        hooks.set_bypass(["bypass_root_detection_android"])
        hooks.skew_ms = 1500
        traffic.active_session().ca_trust = "user"
        after = (bridge.active_bypass(), bridge.ca_trust(), bridge.hook_skew_ms())
        await bridge.log("브리지 로그", "info", "H-01", category="hook")
        await bridge.publish({"type": "hook", "ts": "2026-01-01T00:00:00+09:00", "hook": {"state": "attached"}})
        await eng.stop()
        events = [q.get_nowait() for _ in range(q.qsize())]
        return eng, snap, specs, after, events

    eng, snap, specs, after, events = run(scenario())
    assert hooks.calls_named("run")[0][1] is eng._bridge and traffic.calls_named("run")[0][1] is eng._bridge
    for svc in (hooks, traffic):
        names = [c[0] for c in svc.calls]
        assert names.index("run") < names.index("stop") < names.index("run-done"), names        # stop() 이 작업 취소보다 먼저
    assert ("end_active_session", "server-stop") in traffic.calls
    assert traffic.sessions()[0].ended_reason == "server-stop" and traffic.active_session() is None
    assert snap["hooks"]["state"] == "attached" and snap["hooks"]["session_id"] == hooks.session_id and snap["hooks"]["device_reachable"] is True
    assert snap["traffic"]["flows"] == 1 and snap["traffic"]["enabled"] is True and snap["engine"]["hooks"]["state_ko"] == "부착됨"
    assert snap["engine"]["traffic"]["active_session"]["id"] == "cap-demo"
    hook_specs, flow_specs, bypass, ca_trust, session_id, skew = specs
    assert [s.name for s in hook_specs["H-01"]] == ["hook.coretest_observe"] and [s.name for s in flow_specs["H-01"]] == ["flow.coretest_probe"]
    assert "H-02" not in hook_specs and bypass == [] and ca_trust == "unknown" and session_id == hooks.session_id and skew == 0
    assert after == (["bypass_root_detection_android"], "user", 1500)
    logs = [(l["msg"], l["category"]) for l in eng.logs]
    assert (f"후킹 서비스 시작: {hooks.description}", "hook") in logs and (f"트래픽 서비스 시작: {traffic.description}", "flow") in logs
    assert ("브리지 로그", "hook") in logs
    assert any(e["type"] == "hook" and e["hook"] == {"state": "attached"} and "seq" in e for e in events)
    assert all("category" in e["log"] for e in events if e["type"] == "log")


def test_stop_right_after_start_cancels_service_tasks_the_loop_never_ran():
    """P13 최종 수정: start() 직후(루프가 서비스 작업을 한 번도 돌리기 전) stop() 이 오면 run() 에 들어가기 전에 작업을 취소한다.

    수정 전에는 stop() 뒤 늦게 시작한 run() 이 대기 이벤트를 새로 만들어 종료 요청을 잃고, 엔진이 서비스별 종료 상한(8초)을 모두 기다린
    뒤에야 작업을 취소했다 (예: ASGITransport 처럼 루프를 양보하지 않는 호출만 이어진 경우). stop() 자체는 그대로 호출된다."""
    hooks, traffic = FakeHooksService(state="idle"), FakeFlowService()

    async def scenario():
        eng = Engine(_service_items(), Target(platform="android", device="demo"), hooks=hooks, traffic=traffic, run_on_start=False,
                     device_poll=0, watch_inputs=False)
        await eng.start()
        tasks = dict(eng._service_tasks)
        t0 = time.monotonic()
        await eng.stop()
        return tasks, time.monotonic() - t0

    tasks, elapsed = run(scenario())
    assert elapsed < 2.0, elapsed
    assert set(tasks) == {"hooks", "traffic"} and all(t.cancelled() for t in tasks.values())
    for svc in (hooks, traffic):
        names = [c[0] for c in svc.calls]
        assert "stop" in names and "run" not in names, names                    # 종료 요청은 전달, run() 은 시작하지 않음
    assert ("end_active_session", "server-stop") in traffic.calls


def test_service_stop_timeout_is_logged_and_the_engine_still_stops():
    class HangingHooks(FakeHooksService):
        async def stop(self):
            self.calls.append(("stop",))
            await asyncio.sleep(30)

    class BrokenTraffic(FakeFlowService):
        def end_active_session(self, reason):
            self.calls.append(("end_active_session", reason))
            raise RuntimeError("세션 파일 잠김")

        async def stop(self):
            raise RuntimeError("stop 실패")

    hooks, traffic = HangingHooks(), BrokenTraffic()

    async def scenario():
        eng = Engine(_service_items(), Target(platform="android", device="demo"), hooks=hooks, traffic=traffic, run_on_start=False,
                     device_poll=0, watch_inputs=False)
        eng.service_stop_timeout = 0.05
        await eng.start()
        await asyncio.sleep(0.02)                  # 서비스 run() 진입 (시작 전 종료는 run 없이 취소: 위 시험)
        t0 = time.monotonic()
        await eng.stop()
        return eng, time.monotonic() - t0

    eng, elapsed = run(scenario())
    msgs = [l["msg"] for l in eng.logs]
    assert "후킹 서비스 종료 시간 초과 → 강제 진행" in msgs and elapsed < 2.0
    assert any(m.startswith("트래픽 캡처 세션 종료 오류: RuntimeError: 세션 파일 잠김") for m in msgs)
    assert any(m.startswith("트래픽 서비스 종료 오류: RuntimeError: stop 실패") for m in msgs)
    assert ("run-cancelled",) in hooks.calls                                   # 시간 초과 후 작업 취소로 정리


def test_begin_stop_ends_the_hook_service_without_starting_new_checks():
    """종료 신호를 받은 서버가 열린 요청을 기다리는 동안 후킹만 먼저 종료한다: 세션 종료가 부른 재점검이 미부착 판정을 저장하지 않고, 서비스가 없거나
    종료에 실패·지연돼도 뒤이은 stop() 은 그대로 끝난다."""
    class EndingHooks(FakeHooksService):
        eng = None

        async def stop(self):
            await super().stop()
            self.eng.trigger_checks("H-02", {"coretest.ok"}, by="hook-end")

    class FailingHooks(FakeHooksService):
        async def stop(self):
            raise RuntimeError("stop 실패")

    class HangingHooks(FakeHooksService):
        async def stop(self):
            await asyncio.sleep(30)

    async def scenario(hooks):
        eng = Engine(_service_items(), Target(platform="android", device="demo"), hooks=hooks, run_on_start=False, device_poll=0, watch_inputs=False)
        eng.service_stop_timeout = 0.05
        if hooks is not None:
            hooks.eng = eng
        await eng.start()
        await asyncio.sleep(0.02)
        await asyncio.wait_for(eng.begin_stop(), 2)
        await asyncio.sleep(0.05)
        state = eng.states["H-02"].updated_by, dict(eng._running)
        await asyncio.wait_for(eng.stop(), 5)
        return state

    ending = EndingHooks()
    for hooks in (ending, None, FailingHooks(), HangingHooks()):
        updated_by, running = run(scenario(hooks))
        assert not updated_by and not running
    assert ("stop",) in ending.calls


LIVE_RUNS: list[str] = []


@register("hook.coretest_live", "테스트 전용: 후킹 서비스가 부착된 동안만 pass (delay 지정 시 지연)")
def _hook_live(ctx, params):
    LIVE_RUNS.append(ctx.hooks.state)
    time.sleep(float(params.get("delay", 0)))
    return passed("관측 → 정상") if ctx.hooks.state == "attached" else CheckResult(status="review", summary="관찰 스크립트 미적용")


@pytest.mark.parametrize("case", ["due", "running", "unlock"])
def test_verdict_of_an_observation_survives_the_shutdown(tmp_path, case):
    """종료 신호 뒤에는 후킹 서비스가 먼저 분리된다: 그사이 주기가 돌아온 관찰 점검을 새로 실행하지 않고, 실행 중이던 점검의 '미적용' 결과로 저장된
    판정을 바꾸지 않는다. 잠금 해제 재점검 중이었으면 수동 판정과 잠금도 그대로 둔다."""
    class SlowRequests(FakeHooksService):
        async def stop(self):
            await super().stop()
            self.state = "idle"

    async def scenario():
        hooks = SlowRequests(state="attached", scripts=[], events=[])
        item = CheckItem(id="H-03", group="C", title="관찰 항목", checks=[CheckSpec("hook.coretest_live", {"delay": 0 if case == "due" else 0.3}, interval=60)])
        eng = Engine(checklist_of(item), Target(platform="android", device="demo"), state_path=tmp_path / "state.json", hooks=hooks,
                     run_on_start=False, device_poll=0, watch_inputs=False)
        await eng.start()
        if case == "unlock":
            await eng.set_status("H-03", "fail", "수동 확인", by="assessor")
        else:
            await eng.run_item("H-03", by="request")
        before = {k: v for k, v in eng.states["H-03"].to_dict().items() if k in ("status", "note", "locked", "updated_at", "updated_by", "evidence")}
        rerun = None
        if case != "due":
            rerun = asyncio.create_task(eng.run_item("H-03", by="request", unlock=case == "unlock"))
            await asyncio.sleep(0.05)
            assert eng.states["H-03"].status == Status.RUNNING
        eng._next_run[("H-03", "hook.coretest_live")] = 0.0                    # 다음 스케줄러 주기에 실행 대상
        await eng.begin_stop()
        started = len(LIVE_RUNS)
        await asyncio.sleep(1.2)                                               # 서버가 열린 요청을 기다리는 동안
        await eng.stop()
        assert len(LIVE_RUNS) == started
        if rerun is not None:
            await asyncio.wait({rerun}, timeout=2)
        return before

    before = run(scenario())
    assert before["status"] == ("fail" if case == "unlock" else "pass") and before["locked"] == (case == "unlock")
    saved = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))["items"]["H-03"]
    assert {k: saved.get(k) for k in before} == before


STOPPED = threading.Event()


@register("coretest.outlives_stop", "테스트 전용: 엔진이 종료된 뒤에 끝나는 점검")
def _outlives_stop(ctx, params):
    STOPPED.wait(10)
    return passed("늦은 결과")


@pytest.mark.parametrize("check", ["static", "hook"])
@pytest.mark.parametrize("case", ["verdict", "locked", "reset", "reset-locked", "input-changed", "manual"])
def test_check_interrupted_by_the_shutdown_keeps_what_was_valid_before(tmp_path, case, check):
    """실행 중인 점검이 종료로 중단되면(static) 또는 종료 중에 끝나 결과를 버리면(hook) 실행 전 판정과 잠금을 저장한다. 실행 중에 입력한 수동 판정과
    초기화는 유지한다. '점검중' 으로 저장하면 다음 시작에서 미점검이 되고, 초기화한 항목에 이전 판정을 되살리면 근거 없는 판정이 남는다."""
    async def scenario():
        hooks = FakeHooksService(state="attached", scripts=[], events=[])
        spec = CheckSpec("coretest.outlives_stop") if check == "static" else CheckSpec("hook.coretest_live", {"delay": 0.3})
        item = CheckItem(id="H-05", group="C", title="중단되는 항목", checks=[spec])
        eng = Engine(checklist_of(item), Target(platform="android", device="demo"), state_path=tmp_path / "state.json", hooks=hooks,
                     run_on_start=False, device_poll=0, watch_inputs=False)
        await eng.start()
        await eng.set_status("H-05", "fail", "수동 확인", by="assessor")
        if case not in ("locked", "reset-locked"):
            eng.states["H-05"].locked = False
        STOPPED.clear()
        task = asyncio.create_task(eng.run_item("H-05", by="request", unlock=True))
        while eng.states["H-05"].status != Status.RUNNING:
            await asyncio.sleep(0.01)
        if case in ("reset", "reset-locked"):
            await eng.set_status("H-05", "pending", by="assessor")
        elif case == "manual":
            await eng.set_status("H-05", "na", by="assessor")
        elif case == "input-changed":
            eng._rerun.add("H-05")                                            # 실행 중 입력 파일이 바뀐 항목 (초기화가 아니다)
        if check == "hook":
            await eng.begin_stop()
            await asyncio.wait({task}, timeout=3)
        else:
            eng._tasks.add(task)                                              # 스케줄러가 시작한 점검과 같이 종료 때 취소된다
        await eng.stop()
        STOPPED.set()
        assert task.done() and not eng._running and not eng._before

    run(scenario())
    saved = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))["items"]["H-05"]
    want = {"reset": ("pending", False, ""), "reset-locked": ("pending", False, ""), "locked": ("fail", True, "수동 확인"), "manual": ("na", True, "수동 확인")}
    assert (saved["status"], saved["locked"], saved["note"]) == want.get(case, ("fail", False, "수동 확인"))


def test_reset_during_an_unlocked_recheck_does_not_bring_the_manual_verdict_back(tmp_path):
    """잠금 해제 재점검의 스펙이 전부 skip 이면 수동 판정을 되돌리지만, 그사이 초기화했으면 되돌릴 판정이 없다."""
    async def scenario():
        item = CheckItem(id="H-06", group="C", title="건너뛰는 항목", checks=[CheckSpec("coretest.slow_skip")])
        eng = Engine(checklist_of(item), Target(platform="android", device="demo"), run_on_start=False, device_poll=0, watch_inputs=False)
        await eng.start()
        await eng.set_status("H-06", "fail", "수동 확인", by="assessor")
        task = asyncio.create_task(eng.run_item("H-06", by="request", unlock=True))
        while eng.states["H-06"].status != Status.RUNNING:
            await asyncio.sleep(0.01)
        await eng.set_status("H-06", "pending", by="assessor")
        await task
        st = eng.states["H-06"]
        await eng.stop()
        return st.status, st.locked

    assert run(scenario()) == (Status.PENDING, False)


@register("coretest.slow_skip", "테스트 전용: 잠시 뒤 skip")
def _slow_skip(ctx, params):
    time.sleep(0.2)
    return CheckResult(status="skip", summary="조건 미충족")


@register("coretest.once_fail", "테스트 전용: 잠시 뒤 fail")
def _once_fail(ctx, params):
    time.sleep(0.2)
    return CheckResult(status="fail", summary="취약")


async def _reset_while_running(item, *, before=None, checks=None, unlock=False):
    """before(엔진) 로 만든 상태에서 재점검하는 동안 미점검으로 초기화한다 → (상태, 초기화 이후의 이력)."""
    eng = Engine(checklist_of(item), Target(platform="android", device="demo"), run_on_start=False, device_poll=0, watch_inputs=False)
    await eng.start()
    await before(eng)
    task = asyncio.create_task(eng.run_item(item.id, by="request", checks=checks, unlock=unlock))
    while not eng._active:
        await asyncio.sleep(0.01)
    known = len(eng.states[item.id].history)
    await eng.set_status(item.id, "pending", by="assessor")
    await task
    st = eng.states[item.id]
    await eng.stop()
    return st, st.history[known:]


def test_result_of_a_check_that_was_running_at_the_reset_is_recorded_as_a_new_verdict():
    """이전 판정이 취약이고 초기화 뒤의 결과도 취약이면, 미점검에서 취약으로 바뀐 것으로 이력과 갱신 주체를 남긴다."""
    item = CheckItem(id="H-08", group="C", title="항목", checks=[CheckSpec("coretest.once_fail")])
    st, history = run(_reset_while_running(item, before=lambda eng: eng.run_item("H-08", by="first")))
    assert st.status == Status.FAIL and st.updated_by == "auto(request)"
    assert [(h["status"], h["by"]) for h in history] == [("pending", "assessor"), ("fail", "auto(request)")]


@pytest.mark.parametrize("subset", [True, False], ids=["one-spec", "every-spec"])
def test_reset_during_an_unlocked_recheck_drops_the_older_automatic_results(subset):
    """초기화로 지운 이전 자동 결과는 실행 중이던 재점검이 끝나도 되살아나지 않고, 전부 skip 이면 이력도 늘지 않는다."""
    async def before(eng):
        if subset:
            await eng.run_item("H-09", by="first")
        await eng.set_status("H-09", "pass", "수동 확인", by="assessor")
    specs = [CheckSpec("coretest.slow_skip")]
    item = CheckItem(id="H-09", group="C", title="항목", checks=[CheckSpec("coretest.once_fail"), *specs] if subset else specs)
    st, history = run(_reset_while_running(item, before=before, checks=specs, unlock=True))
    assert st.status == Status.PENDING and not st.locked and set(st.results) == {"coretest.slow_skip"}
    assert [(h["status"], h["by"]) for h in history] == [("pending", "assessor")] and st.updated_by == "assessor"


@register("coretest.until_cancelled", "테스트 전용: 중단 요청까지 실행")
def _until_cancelled(ctx, params):
    params_started.append(ctx.item.id)
    ctx.cancel_event.wait(5)
    return CheckResult(status="pass", summary="끝남")


params_started: list = []


@pytest.mark.parametrize("signal_first", [True, False], ids=["begin-stop", "stop"])
def test_checks_waiting_for_a_slot_do_not_start_after_the_stop_request(signal_first):
    """실행 슬롯보다 많은 항목이 대기하던 중에 종료하면, 실행 중이던 점검이 끝나 자리가 나도 대기하던 점검은 시작하지 않고 이전 판정을 유지한다."""
    params_started.clear()

    async def scenario():
        items = [CheckItem(id=f"H-{n}", group="C", title="항목", checks=[CheckSpec("coretest.until_cancelled")]) for n in range(20, 28)]
        eng = Engine(checklist_of(*items), Target(platform="android", device="demo"), run_on_start=False, device_poll=0, watch_inputs=False,
                     max_parallel=2, hooks=FakeHooksService(state="attached", scripts=[], events=[]))
        await eng.start()
        await eng.set_status("H-27", "fail", "수동 확인", by="assessor")
        runs = [asyncio.create_task(eng.run_item(i.id, by="request", unlock=True)) for i in items]
        while len(params_started) < 2:
            await asyncio.sleep(0.01)
        if signal_first:
            await eng.begin_stop()
            for ctx in list(eng._active_ctx.values()):
                ctx.cancel_event.set()
            await asyncio.wait(runs, timeout=5)
        await eng.stop()
        await asyncio.wait(runs, timeout=5)
        return eng

    eng = run(scenario())
    waiting = [i for i in eng.states if i not in params_started]
    assert len(params_started) == 2 and len(waiting) == 6 and not eng._running and not eng._before
    assert {eng.states[i].status for i in waiting if i != "H-27"} == {Status.PENDING}
    assert (eng.states["H-27"].status, eng.states["H-27"].locked, eng.states["H-27"].note) == (Status.FAIL, True, "수동 확인")


@pytest.mark.parametrize("fault", ["file", "content"])
def test_failed_save_at_the_end_is_reported_on_the_terminal(tmp_path, monkeypatch, fault):
    """종료할 때 상태 파일을 쓰지 못하면 마지막 판정이 사라진다: 대시보드가 닫힌 뒤이므로 stop_errors 로 알린다. 실행 중의 실패는 경고 로그뿐이다."""
    from xraygun import engine as engine_module

    async def scenario():
        eng = make_engine(tmp_path / "state.json")
        await eng.start()
        monkeypatch.setattr(engine_module, "SAVE_RETRY_DELAY", 0)
        if fault == "file":
            def locked(self, target):
                raise PermissionError(13, "locked")
            monkeypatch.setattr(Path, "replace", locked)
        else:
            def broken(*args, **kw):
                raise ValueError("직렬화 불가")
            monkeypatch.setattr(engine_module.json, "dumps", broken)
        await eng.run_item("C-02", by="request")
        assert eng.stop_errors == []
        await eng.stop()
        monkeypatch.undo()
        return eng

    eng = run(scenario())
    assert len(eng.stop_errors) == 1 and eng.stop_errors[0].startswith("종료 전 상태 저장 실패 (") and "판정 유실" in eng.stop_errors[0]


def test_errors_logged_while_stopping_are_kept_for_the_terminal(tmp_path):
    """종료 중의 오류는 대시보드가 닫힌 뒤에 나온다: 서비스 오류만 stop_errors 에 모은다 (이전 오류와 항목별 판정 로그 제외)."""
    class Failing(FakeHooksService):
        async def stop(self):
            await self.bridge.log("종료 전 앱 재개 미확인", "error", category="hook")
            await self.bridge.log("앱 재개 확인", "info", category="hook")
            await self.bridge.log("항목 오류", "error", "H-07", category="hook")
            await super().stop()

        async def run(self, bridge):
            self.bridge = bridge
            await super().run(bridge)

    async def scenario():
        item = CheckItem(id="H-07", group="C", title="항목", checks=[CheckSpec("coretest.slow_skip")])
        eng = Engine(checklist_of(item), Target(platform="android", device="demo"), hooks=Failing(state="attached", scripts=[], events=[]),
                     run_on_start=False, device_poll=0, watch_inputs=False)
        await eng.start()
        await asyncio.sleep(0.05)
        await eng.log("이전 오류", "error")
        await eng.stop()
        return eng.stop_errors

    assert run(scenario()) == ["종료 전 앱 재개 미확인"]


def test_a_cancelled_hook_shutdown_does_not_skip_the_rest_of_the_engine_stop(tmp_path):
    """Ctrl-C 재입력으로 서버가 모든 작업을 취소해도 엔진은 트래픽 세션을 끝내고 상태를 저장한다 (후킹 서비스의 종료 작업만 이어서 한다)."""
    from xraygun.config import HooksConfig
    from xraygun.hooks.service import HookService
    from tests.fakes.hooks_fakes import FakeFridaDriver

    async def scenario():
        drv = FakeFridaDriver([("spawn", 555)])
        entered, real_resume = asyncio.Event(), drv.resume

        async def resume(dev, pid):
            if not entered.is_set():
                entered.set()
                await asyncio.sleep(30)
            await real_resume(dev, pid)
        drv.resume = resume
        target = Target(platform="android", package="com.example.app", device="demo", evidence_dir=str(tmp_path / "evidence"))
        cfg = HooksConfig(enabled=True, scripts_dir=str(tmp_path / "hooks"), builtin="none", mode="spawn")
        svc = HookService(target, cfg, driver=drv, evidence_dir=str(tmp_path / "evidence"), project_dir=tmp_path)
        _hooks, traffic = _fakes()
        eng = Engine(make_checklist(), target, state_path=tmp_path / "state.json", hooks=svc, traffic=traffic, run_on_start=False, device_poll=0,
                     watch_inputs=False)
        await eng.start()
        await asyncio.wait_for(entered.wait(), 10)
        assert drv.suspended == {555}
        stopping = asyncio.create_task(eng.stop())
        await asyncio.sleep(0.05)
        svc._stop_task.cancel()
        for task in list(svc._app_tasks):
            task.cancel()
        await asyncio.wait_for(stopping, 9)
        return drv, traffic
    drv, traffic = run(scenario())
    assert drv.suspended == set() and not drv.calls_named("kill")
    assert ("stop",) in traffic.calls and (tmp_path / "state.json").exists()


def test_check_context_receives_services_and_by_values_are_formatted():
    hooks, traffic = _fakes()

    async def scenario():
        eng = Engine(_service_items(), Target(platform="android", device="demo"), hooks=hooks, traffic=traffic, run_on_start=False,
                     device_poll=0, watch_inputs=False)
        await eng.start()
        CTX_SEEN.clear()
        await eng.run_item("H-01", checks=[eng.items["H-01"].checks[1]], by="flow")
        first = eng.states["H-01"].updated_by
        await eng.run_item("H-01", checks=[eng.items["H-01"].checks[0]], by="hook-end")
        second = eng.states["H-01"].updated_by
        await eng.run_item("H-01", by="flow-end")
        third = eng.states["H-01"].updated_by
        await eng.stop()
        return first, second, third

    first, second, third = run(scenario())
    assert (first, second, third) == ("auto(flow)", "auto(hook-end)", "auto(flow-end)")
    assert CTX_SEEN["hooks"] is hooks and CTX_SEEN["traffic"] is traffic and CTX_SEEN["flow_traffic"] is traffic


def test_trigger_checks_runs_declared_specs_and_queues_while_running():
    hooks, traffic = _fakes()

    async def scenario():
        eng = Engine(_service_items(), Target(platform="android", device="demo"), hooks=hooks, traffic=traffic, run_on_start=False,
                     device_poll=0, watch_inputs=False)
        await eng.start()
        task = asyncio.create_task(eng.run_item("H-01", checks=[eng.items["H-01"].checks[0]], by="startup"))
        await asyncio.sleep(0.05)
        assert "H-01" in eng._running
        eng.trigger_checks("H-01", {"hook.coretest_observe", "unknown.spec"}, by="hook")
        eng._bridge.trigger_checks("H-01", ["flow.coretest_probe"], by="flow")
        pending = {k: set(v) for k, v in eng._pending_triggers.items()}, dict(eng._pending_trigger_by)
        await task
        assert await wait_until(lambda: eng._ctx_state.get(("H-01", "hook.coretest_observe"), {}).get("runs") == 2, 3.0)
        assert await wait_until(lambda: "H-01" not in eng._running, 3.0)
        queued_by = eng.states["H-01"].updated_by
        flow_runs = eng._ctx_state.get(("H-01", "flow.coretest_probe"), {}).get("runs")
        eng.trigger_checks("H-02", {"coretest.ok"}, by="flow-end")              # 대기 없는 항목은 즉시 실행
        assert await wait_until(lambda: eng.states["H-02"].updated_by == "auto(flow-end)", 3.0)
        eng.trigger_checks("H-02", {"nothing.declared"}, by="hook")              # 선언되지 않은 스펙 → 무시
        eng.trigger_checks("ZZ-99", {"coretest.ok"}, by="hook")                 # 알 수 없는 항목 → 무시
        await eng.set_status("H-02", "pass", "확정", by="assessor")
        eng.trigger_checks("H-02", {"coretest.ok"}, by="hook")                  # 잠금 항목 → 무시
        await asyncio.sleep(0.05)
        locked_by = eng.states["H-02"].updated_by
        done = threading.Event()
        threading.Thread(target=lambda: (eng._bridge.trigger_checks("H-01", {"flow.coretest_probe"}, by="flow"), done.set())).start()
        done.wait(2)
        assert await wait_until(lambda: eng._ctx_state.get(("H-01", "flow.coretest_probe"), {}).get("runs") == flow_runs + 1, 3.0)
        from_thread_by = eng.states["H-01"].updated_by
        await eng.stop()
        eng.trigger_checks("H-01", {"flow.coretest_probe"}, by="flow")         # 종료 후 무시 (예외 없음)
        return pending, queued_by, flow_runs, locked_by, from_thread_by, eng._pending_triggers

    pending, queued_by, flow_runs, locked_by, from_thread_by, leftover = run(scenario())
    assert pending == ({"H-01": {"hook.coretest_observe", "flow.coretest_probe"}}, {"H-01": "flow"})
    assert queued_by == "auto(flow)" and flow_runs == 1 and locked_by == "assessor" and from_thread_by == "auto(flow)" and leftover == {}


def test_set_device_notifies_services_and_log_category_round_trips():
    backend = FakeDeviceBackend()
    hooks, traffic = _fakes()

    async def scenario():
        eng = Engine(_device_items(), Target(platform="android", package="com.example.app", device="FAKE"), adb=backend,
                     hooks=hooks, traffic=traffic, run_on_start=False, device_poll=0.05, watch_inputs=False)
        q = eng.subscribe()
        await eng.start()
        assert await wait_until(lambda: ("on_device", True) in hooks.calls and ("on_device", True) in traffic.calls, 3.0)
        backend.connected = False
        assert await wait_until(lambda: ("on_device", False) in hooks.calls and ("on_device", False) in traffic.calls, 3.0)
        await eng.log("범주 로그", "warn", category="flow")
        eng._thread_log("스레드 로그", "info", "D-01", category="hook")
        eng._log_soon("예약 로그", "info", category="device")
        await asyncio.sleep(0.05)
        await eng.stop()
        events = [e for e in [q.get_nowait() for _ in range(q.qsize())] if e["type"] == "log"]
        return eng, events

    eng, events = run(scenario())
    by_msg = {l["msg"]: l for l in eng.logs}
    assert by_msg["범주 로그"]["category"] == "flow" and by_msg["스레드 로그"]["category"] == "hook" and by_msg["스레드 로그"]["item"] == "D-01"
    assert by_msg["예약 로그"]["category"] == "device" and by_msg["기기 연결됨: adb -s FAKE"]["category"] is None     # 없으면 null
    assert all("category" in l for l in eng.logs)
    assert any(e["log"]["msg"] == "범주 로그" and e["log"]["category"] == "flow" for e in events)
    assert [c for c in hooks.calls if c[0] == "on_device"] == [("on_device", True), ("on_device", False)]


def test_pending_reset_calls_service_reset_item_and_keeps_pins(tmp_path):
    hooks, traffic = _fakes()
    flow = traffic.flows_list[0]

    async def scenario():
        eng = Engine(_service_items(), Target(platform="android", device="demo"), hooks=hooks, traffic=traffic, run_on_start=False,
                     device_poll=0, watch_inputs=False, state_path=tmp_path / "state.json")
        await eng.start()
        await eng.run_item("H-01")
        eng.pin_evidence("H-01", "flow", flow.id, note="로그인 응답")
        await eng.set_status("H-01", "pending", by="dashboard")
        st = eng.states["H-01"]
        kept = (list(st.pinned), st.results, st.evidence)
        await eng.run_item("H-01")                                            # 집계가 results/evidence 를 다시 써도 pinned 유지
        after = (len(eng.states["H-01"].pinned), bool(eng.states["H-01"].results))
        await eng.stop()
        return kept, after

    kept, after = run(scenario())
    pins, results, evidence = kept
    assert ("reset_item", "H-01") in hooks.calls and ("reset_item", "H-01") in traffic.calls
    assert len(pins) == 1 and pins[0]["ref"] == flow.id and results == {} and evidence == []
    assert after == (1, True)


def test_autobind_hooks_binds_project_scripts_from_service_catalogue():
    scripts = [
        make_script(name="custom_a", origin="project", mode="custom", items=["A-01", "A-02", "A-03", "ZZ-99", "a-04"]),
        make_script(name="custom_b", origin="project", mode="observe", items=["A-02", "ZZ-99"]),
        make_script(name="bypass_x", origin="project", mode="technique", items=["A-02"]),      # 우회 스크립트는 연결 대상 아님
        make_script(name="probe_x", origin="project", mode="probe", items=["A-02"]),
        make_script(name="crypto_params_android", origin="builtin", items=["A-05"]),           # 내장은 YAML 이 연결
        make_script(name="ios_only", origin="project", mode="custom", items=["A-06"], platforms=["ios"]),
    ]
    hooks = FakeHooksService(scripts=scripts)
    items = checklist_of(
        CheckItem(id="A-01", group="C", title="기존 스펙", method="hybrid", checks=[CheckSpec("hook.observe", {"scripts": ["x"]}, interval=20)]),
        CheckItem(id="A-02", group="C", title="수동 항목"),
        CheckItem(id="A-03", group="C", title="단수 스펙", method="hybrid", checks=[CheckSpec("hook.observe", {"script": "y"}, interval=20)]),
        CheckItem(id="A-04", group="C", title="소문자 참조", method="hybrid", checks=[CheckSpec("coretest.ok")]),
        CheckItem(id="A-05", group="C", title="내장 참조"),
        CheckItem(id="A-06", group="C", title="iOS 전용", platform=["ios"]),
    )

    async def scenario():
        eng = Engine(items, Target(platform="android", device="demo"), hooks=hooks, run_on_start=False, device_poll=0, watch_inputs=False)
        await eng.start()
        await asyncio.sleep(0.02)
        eng._autobind_hooks()                                                   # 재호출은 중복을 만들지 않음
        await asyncio.sleep(0.02)
        await eng.stop()
        return eng

    eng = run(scenario())
    a1, a2, a3, a4, a5, a6 = (eng.items[i] for i in ("A-01", "A-02", "A-03", "A-04", "A-05", "A-06"))
    assert a1.checks[0].params["scripts"] == ["x", "custom_a"] and len(a1.checks) == 1
    assert [s.name for s in a2.checks] == ["hook.observe"] and a2.method == "hybrid"
    assert a2.checks[0].params == {"scripts": ["custom_a", "custom_b"], "absent_status": "review"}
    assert a2.checks[0].interval == 30 and a2.checks[0].timeout == 30 and ("A-02", "hook.observe") in eng._next_run
    assert a3.checks[0].params == {"scripts": ["y", "custom_a"]}                 # 단수 script 는 scripts 목록으로 변환
    assert [s.name for s in a4.checks] == ["coretest.ok", "hook.observe"] and a4.checks[1].params["scripts"] == ["custom_a"]
    assert a5.checks == [] and a6.checks == []                                   # 내장 스크립트·타 플랫폼(NA) 항목은 건드리지 않음
    msgs = [l["msg"] for l in eng.logs if l["category"] == "hook"]
    assert msgs.count("알 수 없는 항목 ID: ZZ-99 (custom_a) → 머리말 items 확인") == 1
    assert msgs.count("알 수 없는 항목 ID: ZZ-99 (custom_b) → 머리말 items 확인") == 1
    assert "사용자 스크립트 자동 연결: custom_a → A-02 (hook.observe)" in msgs
    assert "사용자 스크립트 자동 연결: custom_b → A-02 (hook.observe, 기존 스펙에 추가)" in msgs
    assert "사용자 스크립트 자동 연결: custom_a → A-01 (hook.observe, 기존 스펙에 추가)" in msgs
    assert all(not re.search(r"[가-힣](합니다|습니다|입니다|세요)", m) for m in msgs)
    off = FakeHooksService(scripts=scripts, autobind=False)
    eng_off = Engine(checklist_of(CheckItem(id="A-02", group="C", title="수동 항목")), Target(platform="android", device="demo"), hooks=off,
                     run_on_start=False)
    eng_off._autobind_hooks()
    assert eng_off.items["A-02"].checks == [] and eng_off.items["A-02"].method == "manual"
    plain = Engine(checklist_of(CheckItem(id="A-02", group="C", title="수동 항목")), Target(platform="android", device="demo"), run_on_start=False)
    plain._autobind_hooks()                                                     # 서비스 없음 → 아무 일도 하지 않음
    assert plain.items["A-02"].checks == []


def _gate_items() -> Checklist:
    return checklist_of(
        CheckItem(id="G-01", group="C", title="혼합 항목", platform=["android"],
                  checks=[CheckSpec("adb.coretest_probe", {}, interval=60), CheckSpec("hook.coretest_observe", {}, interval=60),
                          CheckSpec("coretest.ok")]),
        CheckItem(id="G-02", group="C", title="후킹 전용", checks=[CheckSpec("hook.coretest_observe", {})]),
    )


def test_deferred_now_runs_hook_specs_while_device_is_disconnected_but_hooks_are_reachable():
    backend = FakeDeviceBackend(connected=False)
    hooks = FakeHooksService(state="attached")

    async def scenario():
        eng = Engine(_gate_items(), Target(platform="android", package="com.example.app", device="FAKE"), adb=backend, hooks=hooks,
                     run_on_start=False, device_poll=0.05, watch_inputs=False)
        await eng.start()
        assert await wait_until(lambda: eng._device_known and not eng.device_connected, 3.0)
        await asyncio.sleep(0.02)
        gate = (eng._deferred_now("adb.coretest_probe"), eng._deferred_now("hook.coretest_observe"), eng._deferred_now("coretest.ok"))
        disconnect_note = (eng.states["G-01"].note, eng.item_payload("G-01")["device_wait"], eng.states["G-02"].note,
                           eng.item_payload("G-02")["device_wait"])
        await eng.run_item("G-01")
        await eng.run_item("G-02")
        first = (dict(eng.states["G-01"].results), eng.states["G-01"].note, eng.states["G-02"].status, dict(eng._deferred))
        hooks.set_state("idle")                                                  # 도달 불가 → bridge.hooks_reachable_changed(False)
        assert await wait_until(lambda: eng.item_payload("G-02")["device_wait"], 3.0)
        gate_idle = (eng._deferred_now("hook.coretest_observe"), eng.states["G-01"].note, eng.item_payload("G-02")["device_wait"])
        await eng.run_item("G-02")
        deferred_idle = {k: set(v) for k, v in eng._deferred.items()}
        runs_before = eng._ctx_state[("G-02", "hook.coretest_observe")]["runs"]
        hooks.set_state("attached")                                              # 도달 가능 → 보류 스펙 즉시 재실행
        assert await wait_until(lambda: eng._ctx_state[("G-02", "hook.coretest_observe")]["runs"] == runs_before + 1, 3.0)
        assert await wait_until(lambda: "G-02" not in eng._running, 3.0)
        resumed = (eng.states["G-02"].note, eng.item_payload("G-02")["device_wait"], eng.states["G-02"].updated_by,
                   {k: set(v) for k, v in eng._deferred.items()}, eng.states["G-01"].note, eng.item_payload("G-01")["device_wait"])
        await eng.stop()
        return gate, disconnect_note, first, gate_idle, deferred_idle, resumed

    gate, disconnect_note, first, gate_idle, deferred_idle, resumed = run(scenario())
    assert gate == (True, False, False)
    note, wait_flag, hook_only_note, hook_only_flag = disconnect_note
    assert note.endswith("기기 미연결 대기: adb.coretest_probe") and "hook." not in note and wait_flag is True
    assert "기기 미연결" not in hook_only_note and hook_only_flag is False     # 도달 가능한 후킹 행은 대기 표시 대상이 아님
    results, note1, status2, deferred = first
    assert set(results) == {"hook.coretest_observe", "coretest.ok"} and note1.endswith("| 기기 미연결 대기: adb.coretest_probe")
    assert status2 == Status.PASS and deferred == {"G-01": {"adb.coretest_probe"}}
    assert gate_idle[0] is True and gate_idle[1].endswith("기기 미연결 대기: adb.coretest_probe, hook.coretest_observe") and gate_idle[2] is True
    assert deferred_idle == {"G-01": {"adb.coretest_probe"}, "G-02": {"hook.coretest_observe"}}
    note2, flag2, by2, deferred_after, note1_after, flag1_after = resumed
    assert "기기 미연결" not in note2 and flag2 is False and by2 == "auto(hook)"
    assert deferred_after == {"G-01": {"adb.coretest_probe"}} and note1_after.endswith("기기 미연결 대기: adb.coretest_probe") and flag1_after is True


def test_hooks_reachable_changed_ignores_calls_before_start_or_after_stop():
    hooks = FakeHooksService(state="idle")
    eng = Engine(_gate_items(), Target(platform="android", device="demo"), hooks=hooks, run_on_start=False, device_poll=0, watch_inputs=False)
    eng.hooks_reachable_changed(True)                                             # 시작 전: 루프 없음 → 무시
    eng._bridge.hooks_reachable_changed(False)

    async def scenario():
        await eng.start()
        await eng.stop()
        eng.hooks_reachable_changed(True)                                         # 종료 후: 무시

    run(scenario())
    assert eng._deferred == {} and eng._device_waiting == set()


def test_input_debounce_routes_script_paths_to_the_hook_service(tmp_path):
    src = tmp_path / "jadx"
    src.mkdir()
    (src / "A.java").write_text("class A {}", encoding="utf-8")
    scripts_dir = tmp_path / "hooks"
    scripts_dir.mkdir()
    (scripts_dir / "custom.js").write_text("// @xraygun items: W-01", encoding="utf-8")
    hooks = FakeHooksService(scripts_dir=str(scripts_dir))
    target = Target(platform="android", device="demo", source_dir=str(src))

    async def scenario():
        eng = Engine(_watch_items(), target, hooks=hooks, run_on_start=False, device_poll=0, watch_inputs=False)
        eng.input_debounce = 0.05
        await eng.start()
        await eng.set_status("W-02", "pass", "실증 확인", by="assessor")
        files, dirs = eng._watch_targets()
        WATCH_RUNS.clear()
        eng._note_input_change(str(scripts_dir / "custom.js"))
        eng._note_input_change(str(scripts_dir))
        assert await wait_until(lambda: hooks.calls_named("on_scripts_changed"), 3.0)
        await asyncio.sleep(0.05)
        only_scripts = (list(WATCH_RUNS), [l["msg"] for l in eng.logs if "입력 변경 감지" in l["msg"]],
                        hooks.calls_named("on_scripts_changed")[-1][1])
        eng._note_input_change(str(scripts_dir / "other.js"))
        eng._note_input_change(str(src / "A.java"))
        assert await wait_until(lambda: "W-01" in WATCH_RUNS, 3.0)
        await asyncio.sleep(0.05)
        mixed = (list(WATCH_RUNS), [l["msg"] for l in eng.logs if "입력 변경 감지" in l["msg"]], hooks.calls_named("on_scripts_changed")[-1][1])
        await eng.stop()
        return files, dirs, only_scripts, mixed

    files, dirs, only_scripts, mixed = run(scenario())
    assert scripts_dir.resolve() in dirs and src.resolve() in dirs and files == []
    runs, logs, routed = only_scripts
    assert runs == [] and logs == [] and routed == [str(scripts_dir / "custom.js"), str(scripts_dir)]   # 정적 재실행 없음
    runs, logs, routed = mixed
    assert runs == ["W-01"] and len(logs) == 1 and str(src / "A.java") in logs[0] and "other.js" not in logs[0]
    assert routed == [str(scripts_dir / "other.js")]
    assert Engine(_watch_items(), target, run_on_start=False)._watch_targets()[1] == [src.resolve()]   # 서비스 없음 → 종전과 같음


def test_pin_evidence_add_update_remove_limit_and_persistence(tmp_path):
    hooks, traffic = _fakes()
    flow = traffic.flows_list[0]
    event = hooks.events_list[0]
    sp = tmp_path / "state.json"

    async def scenario():
        eng = Engine(_service_items(), Target(platform="android", device="demo"), hooks=hooks, traffic=traffic, run_on_start=False,
                     device_poll=0, watch_inputs=False, state_path=sp)
        await eng.start()
        q = eng.subscribe()
        st = eng.pin_evidence("H-01", "flow", flow.id, note="로그인 응답")
        await asyncio.sleep(0.02)
        item_events = [e for e in [q.get_nowait() for _ in range(q.qsize())] if e["type"] == "item"]
        first = ([dict(p) for p in st.pinned], dict(st.history[-1]), item_events)
        eng.pin_evidence("H-01", "flow", flow.id, note="갱신 비고")                 # 같은 참조 → 중복 없이 비고 갱신
        eng.pin_evidence("H-01", "hook", f"{hooks.session_id}:{event.seq}")
        eng.pin_evidence("H-01", "hook", str(event.seq), note="seq 만")              # 세션 생략 → 현재 세션의 같은 이벤트
        second = [dict(p) for p in eng.states["H-01"].pinned]
        payload = eng.item_payload("H-01")["state"]["pinned"]
        errors = {}
        for label, call in {
            "unknown_item": lambda: eng.pin_evidence("ZZ-99", "flow", flow.id),
            "bad_kind": lambda: eng.pin_evidence("H-01", "trace", flow.id),
            "bad_action": lambda: eng.pin_evidence("H-01", "flow", flow.id, action="toggle"),
            "empty_ref": lambda: eng.pin_evidence("H-01", "flow", "  "),
            "unknown_flow": lambda: eng.pin_evidence("H-01", "flow", "f-000000000000"),
            "unknown_hook": lambda: eng.pin_evidence("H-01", "hook", "hk-x:999"),
            "unpin_missing": lambda: eng.pin_evidence("H-01", "flow", "f-000000000000", action="unpin"),
        }.items():
            try:
                call()
            except (ValueError, KeyError) as e:
                errors[label] = (type(e).__name__, e.args[0])
        for i in range(PINNED_LIMIT):
            traffic.add_flow(make_flow(path=f"/v1/item/{i}", ts=1_700_000_000 + i))
        for f in traffic.flows_list[1:]:
            if len(eng.states["H-01"].pinned) < PINNED_LIMIT:
                eng.pin_evidence("H-01", "flow", f.id)
        try:
            eng.pin_evidence("H-01", "flow", traffic.flows_list[-1].id)
            overflow = None
        except ValueError as e:
            overflow = e.args[0]
        count_at_limit = len(eng.states["H-01"].pinned)
        eng.pin_evidence("H-01", "flow", flow.id, action="unpin")
        removed = (len(eng.states["H-01"].pinned), eng.states["H-01"].history[-1]["kind"], eng.states["H-01"].history[-1]["note"])
        await eng.stop()
        saved = json.loads(sp.read_text(encoding="utf-8"))["items"]["H-01"]["pinned"]
        again = Engine(_service_items(), Target(platform="android", device="demo"), run_on_start=False, state_path=sp)
        again.load_state()
        logs = [l for l in eng.logs if "증적" in l["msg"]]
        return first, second, payload, errors, overflow, count_at_limit, removed, saved, again.states["H-01"].pinned, logs

    first, second, payload, errors, overflow, count_at_limit, removed, saved, restored, logs = run(scenario())
    pins, history, item_events = first
    assert len(pins) == 1 and set(pins[0]) == {"kind", "ref", "label", "note", "ts", "by"}
    assert pins[0]["kind"] == "flow" and pins[0]["ref"] == flow.id and pins[0]["note"] == "로그인 응답" and pins[0]["by"] == "manual"
    assert pins[0]["label"] == "GET https://api.demo.test/v1/profile → 200" and pins[0]["ts"]
    assert history["kind"] == "pin" and history["by"] == "manual" and history["note"] == f"증적 지정: flow {flow.id}"
    assert item_events and item_events[-1]["item"]["state"]["pinned"][0]["ref"] == flow.id        # item 이벤트 발행
    assert [p["note"] for p in second] == ["갱신 비고", "seq 만"] and [p["kind"] for p in second] == ["flow", "hook"]
    assert second[1]["label"] == "[crypto_params_android] javax.crypto.Cipher.getInstance(AES) → Cipher(AES/ECB/PKCS5Padding)"
    assert second[1]["ref"] == f"{hooks.session_id}:{event.seq}" and payload == second
    assert errors == {
        "unknown_item": ("ValueError", "알 수 없는 항목: ZZ-99"),
        "bad_kind": ("ValueError", "증적 종류는 flow 또는 hook (현재 값: 'trace')"),
        "bad_action": ("ValueError", "action 은 pin 또는 unpin (현재 값: 'toggle')"),
        "empty_ref": ("ValueError", "증적 참조 없음 → 플로우 id 또는 후킹 이벤트 참조(<세션>:<seq>) 지정"),
        "unknown_flow": ("KeyError", "알 수 없는 증적 참조: f-000000000000"),
        "unknown_hook": ("KeyError", "알 수 없는 증적 참조: hk-x:999"),
        "unpin_missing": ("KeyError", "알 수 없는 증적 참조: f-000000000000"),
    }
    assert count_at_limit == PINNED_LIMIT == 50 and overflow == "지정 증적 상한 초과 (50건)"
    assert removed == (PINNED_LIMIT - 1, "pin", f"증적 해제: flow {flow.id}")
    assert len(saved) == PINNED_LIMIT - 1 and saved == [p for p in restored]              # save_state → load_state 왕복
    assert any(l["msg"].startswith("H-01 후킹 항목: 증적 지정 ") and l["category"] == "flow" and l["item"] == "H-01" for l in logs)
    assert any("증적 해제" in l["msg"] for l in logs) and all("!" not in l["msg"] for l in logs)


def test_hook_pins_are_stored_with_their_session():
    """세션을 생략한 후킹 참조는 세션을 붙여 저장하고, 세션 없이 저장된 이전 지정도 해제할 수 있다."""
    hooks, traffic = _fakes()
    eng = Engine(_service_items(), Target(platform="android", device="demo"), hooks=hooks, traffic=traffic, run_on_start=False)
    seq = hooks.events_list[0].seq
    full = f"{hooks.session_id}:{seq}"
    for ref in (f":{seq}", str(seq), full):
        assert [p["ref"] for p in eng.pin_evidence("H-01", "hook", ref).pinned] == [full]
    assert eng.pin_evidence("H-01", "hook", f":{seq}", action="unpin").pinned == []
    eng.states["H-01"].pinned = [{"kind": "hook", "ref": f":{seq}", "label": "x", "note": "", "ts": "t", "by": "manual"}]
    eng.pin_evidence("H-01", "hook", full)
    assert [p["ref"] for p in eng.states["H-01"].pinned] == [f":{seq}", full]
    assert [p["ref"] for p in eng.pin_evidence("H-01", "hook", f":{seq}", action="unpin").pinned] == [full]


def test_pin_evidence_without_services_rejects_unverifiable_refs():
    eng = make_engine()
    with pytest.raises(KeyError) as ei:
        eng.pin_evidence("C-01", "flow", "f-abc")
    assert ei.value.args[0] == "알 수 없는 증적 참조: f-abc" and eng.states["C-01"].pinned == []


def test_describe_helpers_cover_flow_kinds_and_hook_kinds():
    assert describe_flow(make_flow()) == "GET https://api.demo.test/v1/profile → 200"
    tls = make_flow(kind="tls_failed", host="pin.demo.test")
    assert describe_flow(tls) == "tls_failed pin.demo.test:443 → The client does not trust the proxy's certificate for pin.demo.test"
    assert describe_flow(make_flow(kind="tcp", host="raw.demo.test", scheme="http", port=9000)) == "tcp raw.demo.test:9000"
    assert describe_flow({"request": {"method": "POST", "host": "h", "path": "/p"}, "response": None, "error": {"msg": "timeout"}}) == "POST h/p → timeout"
    assert describe_flow(make_flow().to_dict()) == "GET https://api.demo.test/v1/profile → 200"
    ev = make_hook_event(count=3)
    assert describe_hook_event(ev) == "[crypto_params_android] javax.crypto.Cipher.getInstance(AES) → Cipher(AES/ECB/PKCS5Padding) ×3"
    assert describe_hook_event(make_hook_event(kind="verdict", script="custom_demo", item="STORAGE-01", status="review", summary="평문 → 확인")) == "[custom_demo] verdict STORAGE-01 review: 평문 → 확인"
    assert describe_hook_event(make_hook_event(kind="finding", script="probe", status="fail", summary="후킹 성공 → 무결성 부재")) == "[probe] finding fail: 후킹 성공 → 무결성 부재"
    assert describe_hook_event(make_hook_event(kind="log", script="s", level="warn", msg="m")) == "[s] warn: m"
    assert describe_hook_event(make_hook_event(kind="file", script="s", name="dump.bin", mime="application/octet-stream")) == "[s] 파일 dump.bin (application/octet-stream)"
    assert describe_hook_event({"script": "s", "kind": "progress", "phase": "hooked"}) == "[s] 진행 hooked"


def test_engine_logs_config_warnings_once_at_start():
    warnings = ["후킹 스크립트 디렉터리 없음: /p/hooks → xraygun hooks init 으로 생성", "  ", ""]

    async def scenario():
        eng = Engine(make_checklist(), Target(platform="android", device="demo"), run_on_start=False, device_poll=0, watch_inputs=False,
                     warnings=warnings)
        await eng.start()
        await eng.stop()
        return eng

    eng = run(scenario())
    hits = [l for l in eng.logs if l["msg"] == warnings[0]]
    assert len(hits) == 1 and hits[0]["level"] == "warn" and eng._config_warnings == [warnings[0]]
    assert Engine(make_checklist(), Target(platform="android", device="demo"), run_on_start=False)._config_warnings == []


def test_service_status_errors_are_logged_once_and_do_not_break_snapshot():
    class BrokenStatus(FakeHooksService):
        def status(self):
            raise RuntimeError("status 실패")

    eng = Engine(make_checklist(), Target(platform="android", device="demo"), hooks=BrokenStatus(), run_on_start=False)
    assert eng.snapshot()["hooks"] is None and eng.engine_info()["hooks"] is None and eng.snapshot()["hooks"] is None
    warn = [l for l in eng.logs if l["msg"].startswith("후킹 서비스 상태 조회 오류: RuntimeError: status 실패")]
    assert len(warn) == 1 and warn[0]["category"] == "hook"
    assert eng._bridge.active_bypass() == [] and eng._bridge.hook_session_id() is None


def test_engine_info_carries_compact_service_summaries_not_full_status():
    """VERIFY-r1 F2: engine_info()["hooks"/"traffic"] (GET /api/device 의 engine, snapshot 의 engine) 은 §6.6 요약이다.
    스크립트 목록·머리말 params·1차 도메인 목록은 snapshot()["hooks"/"traffic"] (전체 status()) 에만 있다."""
    scripts = [make_script(name="sdk_data_android", params={"pii_markers": [], "rate": 20}),
               make_script(name="crypto_params_android"), make_script(name="clipboard_android")]
    events = [make_hook_event(seq=1, script="crypto_params_android"), make_hook_event(seq=2, script="crypto_params_android"),
              make_hook_event(seq=3, script="sdk_data_android")]
    hooks = FakeHooksService(state="attached", scripts=scripts, events=events, load_states={"clipboard_android": "error"}, pid=777)
    traffic = FakeFlowService(flows=[make_flow(id="f-1"), make_flow(id="f-2", scheme="http", tags=["cleartext"]),
                                     make_flow(id="f-3", kind="tls_failed", status=None)],
                              sessions=[make_session(id="cap-old", ended="2026-01-01T00:30:00+09:00"), make_session(id="cap-demo")],
                              active="cap-demo")
    eng = Engine(_service_items(), Target(platform="android", device="demo"), hooks=hooks, traffic=traffic, run_on_start=False)
    info = eng.engine_info()
    assert info["hooks"] == {"enabled": True, "state": "attached", "state_ko": "부착됨", "pid": 777, "scripts": 2, "events": 3,
                             "device_reachable": True}
    stats = traffic.stats()
    assert info["traffic"] == {"enabled": True, "flows": 3, "sessions": 2, "tls_failed": stats["tls_failed"], "cleartext": stats["cleartext"],
                               "active_session": {k: traffic.active_session().to_dict()[k] for k in ("id", "name", "started", "auto", "ca_trust")}}
    assert info["traffic"]["active_session"]["id"] == "cap-demo" and info["traffic"]["cleartext"] >= 1 and info["traffic"]["tls_failed"] == 1
    snap = eng.snapshot()
    assert snap["engine"] == info and "params" in snap["hooks"]["scripts"][0]          # 전체 상태는 snapshot hooks 에 그대로
    assert "pii_markers" not in json.dumps(info) and "params" not in json.dumps(info) and "first_party" not in json.dumps(info)


def test_service_summaries_tolerate_partial_or_malformed_status():
    """요약 변환은 서비스 status() 가 일부 키만 주거나 값 형식이 어긋나도 예외 없이 0/None 으로 채운다 (스냅샷·/api/device 보호)."""
    assert engine_mod._hooks_summary(None) is None and engine_mod._traffic_summary("x") is None
    hooks = engine_mod._hooks_summary({"state": "error", "scripts": [{"state": "loaded", "events": "x"}, "bad", {"events": -4}]})
    assert hooks == {"enabled": True, "state": "error", "state_ko": None, "pid": None, "scripts": 1, "events": 0,
                     "device_reachable": False}
    assert engine_mod._hooks_summary({"enabled": False, "scripts": None})["scripts"] == 0
    traffic = engine_mod._traffic_summary({"flows": "7", "sessions": [{"id": "a"}, {"id": "b"}], "active_session": "cap-x",
                                           "tls_failed": None, "cleartext": 2.0})
    assert traffic == {"enabled": True, "flows": 7, "sessions": 2, "active_session": None, "tls_failed": 0, "cleartext": 2}
    assert engine_mod._traffic_summary({"enabled": False, "sessions": 3})["sessions"] == 3


# ---------------------------------------------------------------------------- GAP D14: 주기 반복 결과와 갱신 시각 / evaluated_at

from xraygun.checks.base import review as _review_result  # noqa: E402


@register("coretest.same_review", "테스트 전용: 항상 같은 review 결과 (실행 횟수는 증적 줄에만)")
def _same_review(ctx, params):
    ctx.state["n"] = ctx.state.get("n", 0) + 1
    return _review_result("관찰 지속 → 세션 지속 후 재평가", [f"run {ctx.state['n']}"])


def test_periodic_run_with_unchanged_verdict_keeps_updated_at_and_bumps_evaluated_at():
    """GAP D14: 같은 상태·요약을 반복하는 주기 스펙은 갱신 시각·주체·이력을 유지한다 (대시보드 "갱신" = 판정 근거 변경 시각).
    마지막 실행 시각은 evaluated_at 으로 따로 노출되고, 결과의 ts·증적 줄과 판정 로그는 실행마다 갱신·기록된다."""
    items = checklist_of(CheckItem(id="P-01", group="C", title="주기 반복",
                                   checks=[CheckSpec("coretest.same_review", {}, interval=1)]))

    async def scenario():
        eng = Engine(items, Target(platform="android", device="demo"), run_on_start=False, device_poll=0, watch_inputs=False)
        await eng.start()
        await eng.run_item("P-01", by="request")
        st = eng.states["P-01"]
        res = st.results["coretest.same_review"]
        first = (st.status, st.updated_at, st.updated_by, len(st.history), st.evaluated_at, res["ts"])
        ok = await wait_until(lambda: st.results["coretest.same_review"]["evidence"] == ["run 3"], 8.0)   # 스케줄러 실행 2회 이상
        res = st.results["coretest.same_review"]
        second = (st.status, st.updated_at, st.updated_by, len(st.history), st.evaluated_at, res["ts"])
        payload = eng.item_payload("P-01")["state"]
        logs = [l["msg"] for l in eng.logs if l["item"] == "P-01"]
        await eng.stop()
        return ok, first, second, payload, logs

    ok, first, second, payload, logs = run(scenario())
    assert ok and first[0] == Status.REVIEW and first[1] and first[2] == "auto(request)" and first[3] == 1 and first[4]
    assert second[:4] == first[:4]                                          # 상태·갱신 시각·주체·이력 그대로
    assert second[4] > first[4] and second[5] > first[5]                    # 마지막 실행 시각과 결과 ts 는 전진 (2초 이상)
    assert payload["updated_at"] == first[1] and payload["evaluated_at"] == second[4]
    assert len([m for m in logs if "확인필요 - [coretest.same_review]" in m]) >= 3   # 실행 사실의 로그는 유지


def test_changed_summary_bumps_updated_at_and_unlock_counts_as_a_change():
    """GAP D14: 상태가 같아도 실행한 스펙의 요약이 바뀌면 갱신 시각·주체를 바꾸고(이력은 상태 변화만), 잠금 해제 재점검은
    저장된 결과와 같은 결과라도 판정 주체가 수동에서 자동으로 바뀌므로 갱신한다."""
    items = checklist_of(CheckItem(id="P-02", group="C", title="요약 변화", checks=[CheckSpec("coretest.slow_fail", {"delay": 0.01})]),
                         CheckItem(id="P-03", group="C", title="잠금 해제", checks=[CheckSpec("coretest.ok")]))

    async def scenario():
        eng = Engine(items, Target(platform="android", device="demo"), run_on_start=False, device_poll=0, watch_inputs=False)
        await eng.start()
        await eng.run_item("P-02", by="request")
        p2 = eng.states["P-02"]
        first = (p2.status, p2.updated_by, len(p2.history), p2.auto_summary)
        await eng.run_item("P-02", by="scheduler")                     # 같은 fail, 요약의 n 이 바뀜 → 갱신
        second = (p2.status, p2.updated_by, len(p2.history), p2.auto_summary)
        await eng.run_item("P-03", by="request")
        p3 = eng.states["P-03"]
        await eng.set_status("P-03", "pass", "확정", by="assessor")
        manual = (p3.locked, p3.updated_by, p3.results["coretest.ok"]["summary"])
        await eng.run_item("P-03", by="request", unlock=True)          # 저장된 결과와 같은 pass 결과
        after = (p3.locked, p3.updated_by, p3.status, p3.note)
        await eng.stop()
        return first, second, manual, after

    first, second, manual, after = run(scenario())
    assert first == (Status.FAIL, "auto(request)", 1, "[coretest.slow_fail] plaintext found → exposure (n=1)")
    assert second[:3] == (Status.FAIL, "auto(scheduler)", 1) and second[3].endswith("(n=2)")
    assert manual == (True, "assessor", "ok → fine")
    assert after == (False, "auto(request)", Status.PASS, "확정")       # 점검자 비고는 유지, 잠금 해제·판정 주체는 자동


def test_item_state_round_trips_evaluated_at_and_accepts_legacy_dicts():
    st = ItemState(status=Status.PASS, updated_at="2026-01-01T10:00:00+09:00", updated_by="auto(startup)",
                   evaluated_at="2026-01-01T10:05:00+09:00")
    d = st.to_dict()
    assert d["evaluated_at"] == "2026-01-01T10:05:00+09:00" and ItemState.from_dict(d).evaluated_at == st.evaluated_at
    legacy = ItemState.from_dict({"status": "fail", "note": "[x] a → b", "updated_by": "auto(startup)"})
    assert legacy.evaluated_at is None and legacy.updated_at is None
    assert ItemState.from_dict({"status": "pass", "evaluated_at": ""}).evaluated_at is None


# ---------------------------------------------------------------------------- GAP SEC-G7: 증적 경로의 NUL 바이트

def test_resolve_evidence_path_rejects_nul_bytes_instead_of_raising(tmp_path):
    """GAP SEC-G7: NUL 이 든 상대 경로는 Path.resolve()/is_file() 의 ValueError(lstat: embedded null character) 를 흘리지 않고
    None 으로 거절한다 (서버 404)."""
    from xraygun.engine import resolve_evidence_path
    (tmp_path / "ok.txt").write_text("x", encoding="utf-8")
    assert resolve_evidence_path(str(tmp_path), "ok.txt") == (tmp_path / "ok.txt").resolve()
    for rel in ("a\x00b", "hooks/\x00/x.jsonl", "ok.txt\x00", "\x00", "\x00ok.txt"):
        assert resolve_evidence_path(str(tmp_path), rel) is None, repr(rel)
    assert resolve_evidence_path(str(tmp_path) + "\x00", "ok.txt") is None       # evidence_dir 자체의 NUL 도 None


def test_evidence_route_answers_404_for_nul_bytes(tmp_path):
    """GAP SEC-G7 (HTTP): GET /evidence/a%00b 등은 500 이 아니라 404 (알 수 없는 증적 경로) 로 답한다."""
    from fastapi.testclient import TestClient
    from xraygun.server import create_app
    (tmp_path / "ok.txt").write_text("x", encoding="utf-8")
    eng = Engine(make_checklist(), Target(platform="android", device="demo", evidence_dir=str(tmp_path)), run_on_start=False,
                 device_poll=0, watch_inputs=False)
    with TestClient(create_app(eng, manage_lifecycle=False, allowed_hosts=("testserver",))) as c:
        assert c.get("/evidence/ok.txt").status_code == 200
        for rel in ("a%00b", "hooks/%00/x.jsonl", "ok.txt%00", "%00"):
            r = c.get(f"/evidence/{rel}")
            assert r.status_code == 404, (rel, r.status_code, r.text[:120])


# ---------------------------------------------------------------------------- GAP E2E-02: 잠금 해제 재점검에 자동 결과가 없는 경우

def test_unlock_rerun_without_an_automatic_result_keeps_the_manual_verdict():
    """GAP E2E-02: 잠금 해제 재점검(run_item(unlock=True) / run_all(include_locked=True))에서 실행한 스펙이 전부 skip 이면 교체할
    자동 결과가 없다. 수동 판정·비고·증적·갱신 시각·주체·이력은 그대로, 잠금은 복원되고 주기 예약과 기기 보류 표시는 제거되며
    미수행 사유는 results/auto_summary 에만 남는다. 일부라도 결과가 있으면(skip + pass) 종전처럼 자동 결과로 교체한다."""
    items = checklist_of(CheckItem(id="U-01", group="C", title="전부 미수행", checks=[CheckSpec("coretest.skip", {}, interval=1)]),
                         CheckItem(id="U-02", group="C", title="일부 미수행", checks=[CheckSpec("coretest.skip"), CheckSpec("coretest.ok")]))

    async def scenario():
        eng = Engine(items, Target(platform="android", device="demo"), run_on_start=False, device_poll=0, watch_inputs=False)
        await eng.start()
        for iid in ("U-01", "U-02"):
            await eng.set_status(iid, "fail", "수동 확인: MAC 미적용", by="tester")
        u1, u2 = eng.states["U-01"], eng.states["U-02"]
        stamp = (u1.updated_at, u1.updated_by, list(u1.history))
        await eng.run_item("U-01", by="request", unlock=True)
        kept = (u1.status, u1.locked, u1.note, list(u1.evidence), u1.updated_at, u1.updated_by, list(u1.history), u1.auto_summary,
                u1.results["coretest.skip"]["status"], u1.evaluated_at)
        payload = eng.item_payload("U-01")
        schedule = [k for k in eng._next_run if k[0] == "U-01"]
        await eng.run_item("U-01", by="scheduler")                  # 복원된 잠금: unlock 없는 실행은 그대로 거부
        still_locked = (u1.status, u1.locked, len(u1.history))
        await eng.run_all(by="request", include_locked=True)         # 전체 실행의 잠금 해제도 같은 규칙
        after_all = (u1.status, u1.locked, len(u1.history), u2.status, u2.locked, u2.updated_by, u2.note)
        logs = [l["msg"] for l in eng.logs]
        await eng.stop()
        return stamp, kept, payload, schedule, still_locked, after_all, logs

    stamp, kept, payload, schedule, still_locked, after_all, logs = run(scenario())
    assert kept[:4] == (Status.FAIL, True, "수동 확인: MAC 미적용", [])
    assert kept[4:7] == stamp and [h["kind"] for h in kept[6]] == ["manual"]      # 갱신 시각·주체·이력 불변, auto 이력 없음
    assert kept[7] == "자동 점검 조건 미충족: [coretest.skip] 조건 미충족 (테스트)" and kept[8] == "skip" and kept[9]
    assert payload["state"]["locked"] is True and payload["next_run"] is None and payload["device_wait"] is False and schedule == []
    assert still_locked == (Status.FAIL, True, 1)
    assert after_all[:3] == (Status.FAIL, True, 1)
    assert after_all[3:] == (Status.PASS, False, "auto(request)", "수동 확인: MAC 미적용")   # skip + pass → 자동 결과로 교체, 비고 유지
    kept_lines = [m for m in logs if m == "U-01 전부 미수행: 자동 점검 조건 미충족 → 수동 판정 유지 ([coretest.skip] 조건 미충족 (테스트))"]
    assert len(kept_lines) == 2 and sum("U-01 전부 미수행: 수동 판정 고정 해제 후 재점검" in m for m in logs) == 2
    assert not any(m.startswith("U-01 전부 미수행: 미점검") for m in logs)


# ---------------------------------------------------------------------------- GAP F1: 시뮬레이션 기기 상태 공유 (E2E-10 후속)

def test_engine_demo_adb_follows_the_cli_proxy_state_in_the_evidence_dir(tmp_path, monkeypatch):
    """GAP F1: Engine 의 시뮬레이션 adb 는 증적 디렉터리의 flows/demo_device.json 에 연결 → CLI(proxy set, 호출마다 새 adb 인스턴스)가 바꾼
    프록시를 서버 점검(adb.proxy_settings)이 그대로 보고, proxy restore 뒤 재점검은 초기값을 본다. 기본 증적 디렉터리(state 파일 옆
    evidence/, 없으면 .xraygun/evidence)도 같은 규칙이며, 엔진 생성·조회만으로는 상태 파일을 만들지 않는다 (작업 디렉터리 무기록)."""
    from xraygun import deviceproxy as dp
    from xraygun.checks import make_adb
    from xraygun.checks.adb import Adb

    evidence = tmp_path / "ev"
    items = checklist_of(CheckItem(id="N-03", group="C", title="프록시 설정", checks=[CheckSpec("adb.proxy_settings")]))

    def proxy_line(state: ItemState) -> str:
        return next((line.strip() for line in state.evidence if "전역 프록시(settings global)" in line), "")

    async def scenario():
        eng = Engine(items, Target(platform="android", package="com.example.demoapp", device="demo", evidence_dir=str(evidence)),
                     run_on_start=False, device_poll=0, watch_inputs=False)
        bound, written_on_bind = eng.adb.state_file, eng.adb.state_file.exists()
        await eng.start()
        await eng.run_item("N-03", by="request")
        before = proxy_line(eng.states["N-03"])
        assert dp.android_proxy_set(make_adb("demo", evidence_dir=evidence), "127.0.0.1", 8080, usb=True, evidence_dir=evidence)["ok"]
        await eng.run_item("N-03", by="request")
        after_set = proxy_line(eng.states["N-03"])
        restored = dp.android_proxy_restore(make_adb("demo", evidence_dir=evidence), dp.load_device_state(evidence), evidence_dir=evidence)
        await eng.run_item("N-03", by="request")
        after_restore = proxy_line(eng.states["N-03"])
        await eng.stop()
        return bound, written_on_bind, before, after_set, restored, after_restore

    bound, written_on_bind, before, after_set, restored, after_restore = run(scenario())
    assert bound == evidence / "flows" / "demo_device.json" and written_on_bind is False
    assert "http_proxy=192.168.0.10:8080" in before
    assert "http_proxy=127.0.0.1:8080" in after_set, after_set                 # 수정 전: 엔진의 메모리 전용 DemoAdb 는 초기값만 봤다
    assert restored["ok"] and "http_proxy=192.168.0.10:8080" in after_restore
    state_path = tmp_path / "proj" / ".xraygun" / "state.json"
    by_state = Engine(items, Target(platform="android", device="demo"), state_path=state_path, run_on_start=False, device_poll=0,
                      watch_inputs=False)
    assert by_state.adb.state_file == state_path.parent / "evidence" / "flows" / "demo_device.json"
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    bare = Engine(items, Target(platform="android", device="demo"), run_on_start=False, device_poll=0, watch_inputs=False)
    assert bare.adb.state_file == Path(".xraygun") / "evidence" / "flows" / "demo_device.json"
    assert bare.adb.shell("settings get global http_proxy").strip() == "192.168.0.10:8080" and not (cwd / ".xraygun").exists()
    real = Engine(items, Target(platform="android", device="emulator-5554", evidence_dir=str(evidence)), run_on_start=False, device_poll=0,
                  watch_inputs=False)
    assert isinstance(real.adb, Adb) and real.adb.serial == "emulator-5554" and not hasattr(real.adb, "state_file")
