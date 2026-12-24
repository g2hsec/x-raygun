"""FlowStore 테스트 (DESIGN §9.2 tests/test_flows_store.py): 링 축출·색인, 중복 병합(websocket·tls_ok·tcp), jsonl 기록·회전·복원,
본문 파일·prune_bodies, persist=false, 세션(start/stop/update/mark/resume·409·auto 교체·sessions.json·server-stop 복원), select_session
정책, snapshot_for 선택자, stats/hosts 모양, 동시 읽기·쓰기, POSIX 증적 참조."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import hashlib
import json
import re
import threading

import pytest

from xraygun.flows import masking, parsers
from xraygun.flows.model import (SESSIONS_SCHEMA, CaptureSession, Flow, FlowQueryError, SessionConflict, SessionNotFound, SessionRequestError,
                                flow_summary, iso, normalize_iso, parse_iso)
from xraygun.flows.store import FlowStore, merge_flows
from tests.fakes import FakeClock
from tests.fakes.flows_fakes import FakeAddonClient, body

FIX = ROOT / "tests" / "fixtures" / "flows"
addon = FakeAddonClient()


def make_flow(*, url: str = "https://api.example.test/v1/me", ts: float = 1794538800.0, session: str | None = "cap-a", fid: str | None = None,
              host_class: str = "first_party", score: float = 0.8, **kw) -> Flow:
    evt = addon.response(url, ts=ts, flow_id=fid, **kw)
    flow = masking.derive_and_mask(parsers.normalize_event(evt))
    flow.session = session
    flow.host_class = host_class
    flow.attribution = {"level": "strong" if score >= 0.8 else ("probable" if score >= 0.6 else "weak"), "score": score,
                        "methods": ["session"], "foreground_app": None}
    return flow


def store_at(tmp_path: Path, **kw) -> tuple[FlowStore, FakeClock]:
    clock = kw.pop("clock", None) or FakeClock()
    logs: list[tuple[str, str]] = kw.pop("logs", [])
    store = FlowStore(tmp_path / "evidence", clock=clock, log=lambda m, lv="info": logs.append((lv, m)), **kw)
    return store, clock


# --- 링·색인·병합 ---------------------------------------------------------------------

def test_ring_eviction_keeps_indexes_consistent(tmp_path):
    store, _clock = store_at(tmp_path, max_flows=3, persist=False)
    flows = [make_flow(url=f"https://api.example.test/{i}", ts=1794538800.0 + i, fid=f"f{i}") for i in range(5)]
    assert [store.append(f) for f in flows] == [True] * 5
    assert len(store) == 3 and store.evicted == 2
    assert store.get(flows[0].id) is None and store.get(flows[4].id) is not None
    assert [f.id for f in store.all_flows()] == [f.id for f in flows[2:]]
    assert store.stats()["in_memory"] == 3 and store.stats()["evicted"] == 2


def test_websocket_messages_update_the_handshake_flow(tmp_path):
    store, _clock = store_at(tmp_path, persist=False)
    handshake = addon.response("wss://chat.example.test/ws", flow_id="ws1", websocket={"messages": 0, "closed_by_client": None, "close_code": None})
    assert store.append(masking.derive_and_mask(parsers.normalize_event(handshake)))
    for i in range(12):
        msg = addon.websocket_message(handshake, f"message {i}", messages=i + 1, from_client=i % 2 == 0)
        assert store.append(masking.derive_and_mask(parsers.normalize_event(msg))) is False
    flow = store.get(masking.derive_and_mask(parsers.normalize_event(handshake)).id)
    assert flow.kind == "websocket" and flow.count == 1 and flow.websocket["messages"] == 12
    assert [s["text"] for s in flow.websocket["samples"]][-1] == "message 11" and len(flow.websocket["samples"]) == 10
    assert store.deduped == 0


def test_tls_ok_counter_and_tcp_kind(tmp_path):
    store, _clock = store_at(tmp_path, persist=False)
    for i in range(3):
        fd = parsers.normalize_event(addon.tls_established("api.example.test", ts=1794538800.0 + i))
        flow = masking.derive_and_mask(fd)
        store.append(flow)
    flows = store.all_flows()
    assert len(flows) == 1 and flows[0].kind == "tls_ok" and flows[0].count == 3 and flows[0].ts_end == pytest.approx(1794538802.0)
    assert store.deduped == 2
    tcp = masking.derive_and_mask(parsers.normalize_event(addon.tcp_end("telemetry.example.test", 8081, flow_id="tcp-x")))
    store.append(tcp)
    again = masking.derive_and_mask(parsers.normalize_event(addon.tcp_end("telemetry.example.test", 8081, flow_id="tcp-x", messages=5)))
    store.append(again)
    merged = store.get(tcp.id)
    assert merged.kind == "tcp" and merged.count == 2 and merged.extra["messages"] == 5 and "cleartext" in merged.tags


def test_merge_flows_combines_attribution_tags_and_lists():
    a = make_flow(fid="m1", score=0.6)
    b = make_flow(fid="m1", score=0.8)
    a.tags, b.tags = ["decrypted"], ["decrypted", "pii"]
    a.markers, b.markers = ["marker:1"], ["marker:2 (base64)"]
    a.sensitive_hits, b.sensitive_hits = ["[x] a"], ["[x] a", "[y] b"]
    a.jwt, b.jwt = [{"fp": "1"}], [{"fp": "1"}, {"fp": "2"}]
    b.response = None
    merged = merge_flows(a, b)
    assert merged.count == 2 and merged.attribution["score"] == 0.8 and merged.tags == ["decrypted", "pii"]
    assert merged.markers == ["marker:1", "marker:2 (base64)"] and merged.sensitive_hits == ["[x] a", "[y] b"]
    assert [j["fp"] for j in merged.jwt] == ["1", "2"] and merged.response is not None
    assert a.tags == ["decrypted"]                                   # 기록 시 복사: 원본 불변


# --- jsonl·복원·회전 --------------------------------------------------------------------

def test_jsonl_flush_policy_header_and_reload_tail(tmp_path):
    store, clock = store_at(tmp_path, max_flows=4)
    for i in range(6):
        store.append(make_flow(url=f"https://api.example.test/{i}", ts=1794538800.0 + i, fid=f"r{i}"))
    assert store.flush() == 0 and store.flush_due() is False      # 0.5초 전, 100줄 미만
    clock.advance(0.6)
    assert store.flush_due() is True and store.flush() == 6
    path = tmp_path / "evidence" / "flows" / "flows.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    assert json.loads(lines[0])["schema"] == "xraygun.flows/1" and len(lines) == 7
    updated = make_flow(url="https://api.example.test/5", ts=1794538805.0, fid="r5")
    store.append(updated)
    store.flush(force=True)
    with open(path, "a", encoding="utf-8") as fo:
        fo.write("{broken json\n")
    logs: list = []
    fresh = FlowStore(tmp_path / "evidence", max_flows=4, clock=clock, log=lambda m, lv="info": logs.append(m))
    assert fresh.reload() == 4 and fresh.invalid == 1
    restored = fresh.all_flows()
    assert len(restored) == 4 and fresh.get(updated.id).count == 2
    assert "트래픽 복원: 4건 (flows.jsonl)" in logs


def test_reload_restores_distinct_flows_crowded_out_by_merged_rewrites(tmp_path):
    """D1: 폴링 호스트의 병합 재기록 줄(flush 마다 1줄)이 max_flows×4 를 넘어도 같은 세대의 오래된 서로 다른 플로우가 복원된다."""
    store, _clock = store_at(tmp_path, max_flows=50)
    sess = store.start_session(name="t", ca_trust="system")
    distinct = [make_flow(url=f"https://api.example.test/v1/item/{i}", ts=1794538800.0 + i, fid=f"d{i}", session=sess.id) for i in range(20)]
    store.extend(distinct)
    store.flush(force=True)
    hot = [make_flow(url=f"https://api.example.test/poll/{k}", ts=1794539000.0 + k, fid=f"hot{k}", session=sess.id) for k in range(3)]
    hot_ids = [f.id for f in hot]
    store.extend(hot)
    store.flush(force=True)
    for _ in range(100):                                              # 3 hot x 100 flush windows = 300 lines > 50 x 4
        for k in range(3):
            store.append(make_flow(url=f"https://api.example.test/poll/{k}", ts=1794539000.0 + k, fid=f"hot{k}", session=sess.id))
        store.flush(force=True)
    path = tmp_path / "evidence" / "flows" / "flows.jsonl"
    assert sum(1 for _ in open(path, encoding="utf-8")) > 50 * 4 and store.get(hot_ids[0]).count == 101
    before = {f.id for f in store.all_flows()}
    store.close()
    logs: list[str] = []
    fresh = FlowStore(tmp_path / "evidence", max_flows=50, clock=FakeClock(), log=lambda m, lv="info": logs.append(m))
    assert fresh.reload() == 23 and {f.id for f in fresh.all_flows()} == before and fresh.invalid == 0
    assert fresh.get(hot_ids[0]).count == 101 and fresh.get(distinct[0].id).count == 1 and "트래픽 복원: 23건 (flows.jsonl)" in logs
    assert [f.id for f in fresh.all_flows()][:3] == [f.id for f in distinct[:3]]      # 오래된 것부터 링 순서 유지
    capped = FlowStore(tmp_path / "evidence", max_flows=5, clock=FakeClock())
    assert capped.reload() == 5 and {f.id for f in capped.all_flows()} == set(hot_ids) | {distinct[19].id, distinct[18].id}   # 최신 5개 id 에서 멈춤


def test_reverse_line_reader_handles_chunk_boundaries_and_broken_tail(tmp_path):
    from xraygun.flows.store import _iter_lines_reversed, _quick_flow_id
    path = tmp_path / "lines.jsonl"
    lines = [json.dumps({"id": f"f-{i:05d}", "pad": "x" * (i % 7)}) for i in range(500)]
    path.write_text("\n".join(lines) + "\n\n{broken", encoding="utf-8")
    got = list(_iter_lines_reversed(path, chunk=97))
    assert got[0] == "{broken" and got[1:] == list(reversed(lines))
    assert _quick_flow_id(lines[7]) == "f-00007" and _quick_flow_id("{broken") is None and _quick_flow_id('{"schema": "x"}') is None
    assert list(_iter_lines_reversed(tmp_path / "empty", chunk=8)) == [] if (tmp_path / "empty").write_bytes(b"") == 0 else True


def test_query_rejects_malformed_since_until(tmp_path):
    """U6: since/until 해석 불가 값은 필터를 조용히 무시하지 않고 400(FlowQueryError, ValueError)으로 거부한다."""
    store, _clock = store_at(tmp_path)
    store.append(make_flow(fid="q1", ts=1794538800.0))
    assert store.query(since="1794538000", until=iso(1794539000.0))[0] == 1
    for key, value in (("since", "yesterday"), ("until", "last week"), ("since", "2026-13-45")):
        with pytest.raises(FlowQueryError, match=f"{key} 값 형식 오류: {value} → ISO 8601 또는 epoch 초") as e:
            store.query(**{key: value})
        assert e.value.status_code == 400 and isinstance(e.value, ValueError)
    assert store.query(since="", until=None)[0] == 1


def test_parse_iso_normalizes_fraction_digits_offsets_and_basic_format():
    """PK-03: Python 3.10 의 fromisoformat 이 거부하는 변형(7자리 .NET 'o', 1자리 Fiddler, 9자리 나노초, +HHMM, 기본형)을 정규화한다."""
    assert normalize_iso("2026-11-17T17:10:48.6490000+02:00") == "2026-11-17T17:10:48.649000+02:00"
    assert normalize_iso("2026-11-17T17:10:48.1Z") == "2026-11-17T17:10:48.100000+00:00"
    assert normalize_iso("2026-11-17T17:10:48.123456789Z") == "2026-11-17T17:10:48.123456+00:00"
    assert normalize_iso("2026-11-17T17:10:48+0900") == "2026-11-17T17:10:48+09:00"
    assert normalize_iso("20261117T171048Z") == "2026-11-17T17:10:48+00:00" and normalize_iso("2026-11-17 17:10:48,5+09") == "2026-11-17T17:10:48.500000+09:00"
    assert normalize_iso("2026-11-17") == "2026-11-17" and normalize_iso("Sun Dec 06 04:50:42 EST 2020") == "Sun Dec 06 04:50:42 EST 2020"
    assert parse_iso("2026-11-17T17:10:48.6490000+02:00") == 1794928248.649 and parse_iso("2026-11-17T17:10:48.1Z") == 1794935448.1
    assert parse_iso("2026-11-17T17:10:48.123456789Z") == 1794935448.123456 and parse_iso("2026-11-17T17:10:48+0900") == 1794903048.0
    assert parse_iso("20261117T171048Z") == 1794935448.0 and parse_iso("yesterday") is None and parse_iso("") is None and parse_iso(None) is None
    from datetime import datetime
    for text in ("2026-11-17T17:10:48.6490000+02:00", "2026-11-17T17:10:48.1Z", "2026-11-17T17:10:48+0900", "20261117T171048Z"):
        datetime.fromisoformat(normalize_iso(text))                   # 정규화 결과는 3.10 의 제한 형식(소수 6자리, ±HH:MM) 안에 있다


def test_retag_ca_trust_and_trust_counts(tmp_path):
    """D2 저장소 쪽: 세션 플로우의 ca_trust 별 건수와 재지정(미확인만 또는 전부), 재지정은 jsonl 에 다시 기록된다."""
    store, _clock = store_at(tmp_path)
    sess = store.start_session(name="t", ca_trust="unknown")
    flows = []
    for i, trust in enumerate(("unknown", "unknown", "system", "user")):
        flow = make_flow(url=f"https://api.example.test/{i}", fid=f"t{i}", session=sess.id)
        flow.ca_trust = trust
        store.append(flow)
        flows.append(flow)
    ids = [f.id for f in flows]
    other = make_flow(url="https://api.example.test/other", fid="other", session=None)
    store.append(other)
    assert store.flow_trust_counts(sess.id) == {"unknown": 2, "system": 1, "user": 1}
    assert sorted(store.retag_ca_trust(sess.id, "system", only_unknown=True)) == sorted(ids[:2])
    assert store.flow_trust_counts(sess.id) == {"system": 3, "user": 1} and store.get(ids[3]).ca_trust == "user"
    assert store.retag_ca_trust(sess.id, "system") == [ids[3]] and store.flow_trust_counts(sess.id) == {"system": 4}
    assert store.get(other.id).ca_trust == "unknown" and store.retag_ca_trust(sess.id, "system") == []
    with pytest.raises(SessionRequestError, match="ca_trust 는"):
        store.retag_ca_trust(sess.id, "partial")
    store.close()
    fresh = FlowStore(tmp_path / "evidence", clock=FakeClock())
    fresh.reload()
    assert {f.id: f.ca_trust for f in fresh.all_flows() if f.session == sess.id} == {fid: "system" for fid in ids}


def test_flush_writes_one_line_per_flow_after_many_updates(tmp_path):
    store, _clock = store_at(tmp_path)
    for i in range(150):
        store.append(make_flow(url=f"https://api.example.test/n{i}", fid=f"n{i}"))
    assert store.flush_due() and store.flush() == 150


def test_rotation_keeps_five_generations_and_prunes(tmp_path):
    store, clock = store_at(tmp_path, rotate_bytes=4000)
    for gen in range(8):
        for i in range(3):
            store.append(make_flow(url=f"https://api.example.test/g{gen}/{i}", fid=f"g{gen}-{i}"))
        store.flush(force=True)
    flows_dir = tmp_path / "evidence" / "flows"
    names = sorted(p.name for p in flows_dir.glob("flows*.jsonl"))
    assert "flows.jsonl" in names and "flows.5.jsonl" in names and "flows.6.jsonl" not in names
    assert store.rotate() is True and (flows_dir / "flows.1.jsonl").exists() and not (flows_dir / "flows.jsonl").exists()
    assert store.rotate() is False


def test_persist_false_writes_nothing(tmp_path):
    store, _clock = store_at(tmp_path, persist=False)
    flow = make_flow(resp_body=body('{"ok": true}'))
    store.append(flow)
    assert store.write_body("x") is None and store.flush(force=True) == 0
    assert not (tmp_path / "evidence" / "flows").exists()
    assert store.body(flow.id, "response") == '{"ok": true}' and store.body(flow.id, "request") is None


# --- 본문 파일 -----------------------------------------------------------------------------

def test_body_files_layout_dedupe_and_read(tmp_path):
    store, _clock = store_at(tmp_path)
    sha = hashlib.sha256(b"masked text").hexdigest()                 # 파일 이름 = 기록하는 마스킹 본문의 서버 계산 해시
    ref = store.write_body("masked text")
    assert ref == f"flows/bodies/{sha[:2]}/{sha}.txt" and "\\" not in ref
    assert store.write_body("masked text") == ref                     # 같은 내용 → 같은 파일 (중복 제거)
    other = store.write_body("different")
    assert other != ref and other.endswith(hashlib.sha256(b"different").hexdigest() + ".txt")
    assert (tmp_path / "evidence" / ref).read_text(encoding="utf-8") == "masked text"
    assert (tmp_path / "evidence" / other).read_text(encoding="utf-8") == "different"
    assert store.write_body(None) is None
    assert store.write_body("한글 본문") == f"flows/bodies/{hashlib.sha256('한글 본문'.encode()).hexdigest()[:2]}/" \
        f"{hashlib.sha256('한글 본문'.encode()).hexdigest()}.txt"
    flow = make_flow(resp_body=body('{"ok": true}'))
    flow.response["body"]["file"] = ref
    store.append(flow)
    assert store.body(flow.id, "response") == "masked text"
    flow2 = make_flow(fid="nofile", resp_body=body('{"preview": 1}'))
    flow2.response["body"]["file"] = "flows/bodies/zz/" + "f" * 64 + ".txt"
    store.append(flow2)
    assert store.body(flow2.id, "response") == '{"preview": 1}' and store.body("missing", "response") is None


def test_prune_bodies_removes_unreferenced_then_oldest(tmp_path):
    import os
    logs: list = []
    store, _clock = store_at(tmp_path, logs=logs)
    kept = store.write_body("k" * 100)
    orphan = store.write_body("o" * 100)
    flow = make_flow(resp_body=body("x"))
    flow.response["body"]["file"] = kept
    store.append(flow)
    store.flush(force=True)
    removed, freed = store.prune_bodies()
    assert (removed, freed) == (1, 100) and not (tmp_path / "evidence" / orphan).exists() and (tmp_path / "evidence" / kept).exists()
    assert any("트래픽 본문 저장소 정리: 1개 0.0MB 회수" in m for _lv, m in logs)
    big = store.write_body("b" * (2 * 1024 * 1024))
    flow3 = make_flow(fid="big", resp_body=body("y"))
    flow3.response["body"]["file"] = big
    store.append(flow3)
    store.flush(force=True)
    os.utime(tmp_path / "evidence" / kept, (1_000_000, 1_000_000))
    os.utime(tmp_path / "evidence" / big, (2_000_000, 2_000_000))
    assert store.prune_bodies(max_mb=1) == (2, 100 + 2 * 1024 * 1024)          # 상한 초과 → 오래된 파일부터 (참조 중이어도)
    assert store.prune_bodies(max_mb=1) == (0, 0)
    assert store.body(flow.id, "response") == "x"                                # 파일이 사라지면 미리보기로 대체
    assert not list((tmp_path / "evidence" / "flows" / "bodies").iterdir())     # 빈 하위 디렉터리 정리


# --- 세션 -----------------------------------------------------------------------------------

def test_session_lifecycle_conflicts_and_auto_replacement(tmp_path):
    store, clock = store_at(tmp_path)
    auto = store.start_session(name="자동 시작", auto=True, ca_trust="unknown")
    assert auto.id.startswith("cap-") and store.active_session().id == auto.id
    clock.advance(1)
    op = store.start_session(name="1단계", ca_trust="none", tweaks=["ssl-kill-switch", " ", "ssl-kill-switch"], proxy={"tool": "mitmproxy"},
                             transport="usb")
    assert op.tweaks == ["ssl-kill-switch"] and op.proxy == {"tool": "mitmproxy", "transport": "usb"}
    replaced = store.get_session(auto.id)
    assert replaced.ended_reason == "replaced" and replaced.ended
    with pytest.raises(SessionConflict) as conflict:
        store.start_session(name="다음")
    assert conflict.value.status_code == 409 and str(conflict.value) == f"진행 중인 캡처 세션 {op.id} → 먼저 종료"
    with pytest.raises(SessionRequestError, match="ca_trust 는"):
        store.update_session(ca_trust="maybe")
    updated = store.update_session(ca_trust="user", notes="사용자 저장소 설치 후", tls_floor_lowered=True, skew_ms=1500, proxy_reachable=False)
    assert (updated.ca_trust, updated.tls_floor_lowered, updated.skew_ms, updated.proxy_reachable) == ("user", True, 1500, False)
    with pytest.raises(SessionRequestError, match="skew_ms"):
        store.update_session(skew_ms="x")
    marked = store.mark("consent", "동의 팝업 수락", ts=1794538800.0)
    assert marked.markers[-1] == {"kind": "consent", "label": "동의 팝업 수락", "ts": iso(1794538800.0)}
    with pytest.raises(SessionRequestError, match="마커 종류"):
        store.mark("other")
    with pytest.raises(SessionRequestError, match="마커 시각"):
        store.mark("phase", ts="yesterday")
    stopped = store.stop_session()
    assert stopped.ended_reason == "operator" and store.active_session() is None
    with pytest.raises(SessionConflict, match="진행 중인 캡처 세션 없음"):
        store.stop_session()
    with pytest.raises(SessionConflict):
        store.mark("phase")
    with pytest.raises(SessionNotFound) as nf:
        store.resume_session("cap-missing")
    assert nf.value.status_code == 404 and str(nf.value) == "알 수 없는 캡처 세션: cap-missing"
    resumed = store.resume_session(op.id)
    assert resumed.ended is None and resumed.ended_reason is None and store.active_session().id == op.id
    with pytest.raises(SessionConflict, match="캡처 세션 id 중복"):
        store.stop_session()
        store.start_session(id=op.id)
    with pytest.raises(SessionRequestError, match="id 형식"):
        store.start_session(id="bad id")
    doc = json.loads((tmp_path / "evidence" / "flows" / "sessions.json").read_text(encoding="utf-8"))
    assert doc["schema"] == SESSIONS_SCHEMA and {s["id"] for s in doc["sessions"]} == {auto.id, op.id}


def test_resume_replaces_auto_and_conflicts_with_operator(tmp_path):
    store, clock = store_at(tmp_path)
    first = store.start_session(name="a", ca_trust="none")
    store.stop_session()
    clock.advance(1)
    store.start_session(name="자동 시작", auto=True)
    assert store.resume_session(first.id).id == first.id
    clock.advance(1)
    store.stop_session()
    second = store.start_session(name="b")
    with pytest.raises(SessionConflict, match=f"진행 중인 캡처 세션 {second.id}"):
        store.resume_session(first.id)


def test_open_session_is_closed_as_server_stop_on_reload(tmp_path):
    store, clock = store_at(tmp_path)
    sess = store.start_session(name="열린 세션", ca_trust="system")
    store.close()
    logs: list = []
    fresh = FlowStore(tmp_path / "evidence", clock=clock, log=lambda m, lv="info": logs.append(m))
    fresh.reload()
    closed = fresh.get_session(sess.id)
    assert closed.ended_reason == "server-stop" and closed.ended and fresh.active_session() is None
    assert any("server-stop" in m for m in logs)
    doc = json.loads((tmp_path / "evidence" / "flows" / "sessions.json").read_text(encoding="utf-8"))
    assert doc["sessions"][0]["ended_reason"] == "server-stop"


def test_offline_reload_keeps_open_sessions_and_does_not_rewrite_sessions_json(tmp_path):
    """D4 저장소 측: 오프라인 가져오기(reload(close_open=False))는 서버가 쓰는 저장소의 열린 세션을 server-stop 으로 닫지 않고 적재 단계에서
    sessions.json 을 다시 쓰지 않는다. 가져온 플로우의 세션 계수만 close() 때 반영되고 활성 표식은 유지된다. 서버 시작(reload())은 그대로
    열린 세션을 닫는다."""
    server, clock = store_at(tmp_path)
    sess = server.start_session(name="점검 단계", ca_trust="system")
    server.close()
    sessions_file = tmp_path / "evidence" / "flows" / "sessions.json"
    before = sessions_file.read_bytes()
    logs: list = []
    offline = FlowStore(tmp_path / "evidence", clock=clock, log=lambda m, lv="info": logs.append(m))
    offline.reload(close_open=False)
    assert sessions_file.read_bytes() == before                                    # 적재만으로는 다시 쓰지 않음
    assert offline.active_session().id == sess.id and offline.get_session(sess.id).ended is None
    assert not any("server-stop" in m for m in logs)
    assert offline.append(make_flow(session=sess.id, ts=clock.now())) is True
    offline.close()
    doc = json.loads(sessions_file.read_text(encoding="utf-8"))
    assert doc["active"] == sess.id and doc["sessions"][0]["ended"] is None and doc["sessions"][0]["flows"] == 1
    restarted = FlowStore(tmp_path / "evidence", clock=clock, log=lambda m, lv="info": None)
    restarted.reload()                                                             # 서버 시작 경로는 종전과 같음
    assert restarted.get_session(sess.id).ended_reason == "server-stop" and restarted.active_session() is None


def test_save_imports_merges_records_written_by_another_process(tmp_path):
    """D4 저장소 측: imports.json 저장은 디스크 기록과 합친다. 서버가 메모리 사본으로 저장해도 그사이 오프라인 가져오기가 남긴 기록이 지워지지
    않고(감시 디렉터리 재가져오기·중복 계수 방지) 메모리에도 들어온다. 같은 파일이면 더 늦은 ts 의 기록이 남는다."""
    server, clock = store_at(tmp_path)
    server.reload()
    server.set_import_record("/work/server.xml", {"kind": "burp_xml", "imported": 1, "ts": "2026-01-01T00:00:00+09:00"})
    offline = FlowStore(tmp_path / "evidence", clock=clock, log=lambda m, lv="info": None)
    offline.reload(close_open=False)
    offline.set_import_record("/work/cli.har", {"kind": "har", "imported": 4, "sha256": "ab" * 32, "ts": "2026-01-02T00:00:00+09:00"})
    offline.set_import_record("/work/server.xml", {"kind": "burp_xml", "imported": 9, "ts": "2026-01-03T00:00:00+09:00"})   # 더 늦은 재가져오기
    offline.close()
    server.set_import_record("/work/watch.har", {"kind": "har", "imported": 2, "ts": "2026-01-04T00:00:00+09:00"})
    server.close()
    files = json.loads((tmp_path / "evidence" / "flows" / "imports.json").read_text(encoding="utf-8"))["files"]
    assert set(files) == {"/work/server.xml", "/work/cli.har", "/work/watch.har"}
    assert files["/work/cli.har"]["imported"] == 4 and files["/work/server.xml"]["imported"] == 9
    assert server.import_record("/work/cli.har")["sha256"] == "ab" * 32            # 서버 메모리도 합쳐진 기록을 봄 (sha256 중복 판정)
    server.set_import_record("/work/watch.har", {"kind": "har", "imported": 3, "ts": "2026-01-04T00:00:00+09:00"})   # 같은 ts: 메모리 우선
    assert json.loads((tmp_path / "evidence" / "flows" / "imports.json").read_text(encoding="utf-8"))["files"]["/work/watch.har"]["imported"] == 3


def test_select_session_policies(tmp_path):
    store, clock = store_at(tmp_path)
    none = store.start_session(name="1", ca_trust="none")
    clock.advance(10)
    store.stop_session()
    user = store.start_session(name="2", ca_trust="user", tweaks=["trust-user-certs-module"])
    clock.advance(10)
    store.stop_session()
    lowered = store.start_session(name="3", ca_trust="system", tls_floor_lowered=True)
    clock.advance(10)
    store.stop_session()
    active = store.start_session(name="4", ca_trust="system")
    assert store.select_session("current").id == active.id
    assert store.select_session("latest").id == lowered.id
    assert store.select_session(ca_trust="system").id == active.id
    assert store.select_session(ca_trust="none").id == none.id
    assert store.select_session(ca_trust="user").id == user.id
    assert store.select_session(ca_trust="user", exclude_tweaks=("trust-user-certs-module",)) is None
    assert store.select_session(tls_floor_lowered=True).id == lowered.id
    assert store.select_session(none.id).id == none.id and store.select_session("cap-nope") is None
    assert store.select_session("all") is None and store.select_session("unsessioned") is None
    store.stop_session()
    assert store.select_session("current").id == active.id                # 활성 없음 → 가장 최근 종료
    copy = store.select_session("current")
    copy.markers.append({"kind": "phase"})
    assert store.get_session(active.id).markers == []                      # 사본


# --- 선택자·통계·호스트 ------------------------------------------------------------------------

def test_snapshot_for_selectors_and_filters(tmp_path):
    store, _clock = store_at(tmp_path, persist=False)
    a = make_flow(fid="s1", session="cap-a")
    b = make_flow(fid="s2", session="cap-b", url="https://cdn.example.test/x")
    u = make_flow(fid="s3", session=None, score=0.4)
    noise = make_flow(fid="s4", session="cap-a", url="https://connectivitycheck.gstatic.com/generate_204", host_class="os_noise", score=0.1)
    for f in (a, b, u, noise):
        store.append(f)
    ids = lambda flows: sorted(f.id for f in flows)  # noqa: E731
    assert ids(store.snapshot_for(None, 0.0, True)) == ids([a, b, u, noise])
    assert ids(store.snapshot_for(None)) == ids([a, b])
    assert ids(store.snapshot_for("unsessioned", 0.0)) == [u.id]
    assert ids(store.snapshot_for("cap-a", 0.0, True)) == ids([a, noise]) and ids(store.snapshot_for("cap-a", 0.0)) == [a.id]
    assert ids(store.snapshot_for(["cap-a", "cap-b"])) == ids([a, b])
    assert ids(store.snapshot_for(None, 0.0, True, hosts=["*.example.test"])) == ids([a, b, u])
    snap = store.snapshot_for("cap-a")[0]
    snap.tags.append("tampered")
    assert "tampered" not in store.get(a.id).tags


def test_stats_and_hosts_shapes(tmp_path):
    store, _clock = store_at(tmp_path, persist=False)
    store.start_session(name="s", ca_trust="none")
    sid = store.active_session().id
    clear = make_flow(fid="h1", url="http://cdn.example.test/a.json", session=sid)
    dec = make_flow(fid="h2", session=sid)
    failed = masking.derive_and_mask(parsers.normalize_event(addon.tls_failed("api.example.test")))
    failed.session, failed.host_class = sid, "first_party"
    failed.attribution = {"level": "strong", "score": 0.8, "methods": [], "foreground_app": None}
    unsessioned = make_flow(fid="h3", session=None, url="https://other.example.test/", host_class="unknown", score=0.4)
    for f in (clear, dec, failed, unsessioned):
        store.append(f)
    stats = store.stats()
    for key in ("enabled", "flows", "in_memory", "sessions", "active_session", "by_kind", "by_class", "by_attribution", "cleartext", "tls_legacy",
                "handshake_failed_hosts", "decrypted_first_party_hosts", "pii_flows", "token_in_url", "last_ts", "sources", "imports",
                "evicted", "deduped", "invalid", "watch_dir", "evidence_dir", "hosts", "tls_failed", "sensitive", "unsessioned"):
        assert key in stats, key
    assert stats["flows"] == 4 and stats["cleartext"] == 1 and stats["handshake_failed_hosts"] == ["api.example.test"]
    assert stats["decrypted_first_party_hosts"] == ["api.example.test"] and stats["unsessioned"] == 1 and stats["evidence_dir"] == "flows"
    assert stats["active_session"]["id"] == sid and store.stats(sid)["flows"] == 3 and store.stats("unsessioned")["flows"] == 1
    assert store.stats() == store.stats()                                   # 캐시 사본
    rows = store.hosts()
    assert set(rows[0]) == {"host", "class", "count", "decrypted", "tls_failed", "cleartext", "sensitive", "first_ts", "last_ts", "sessions"}
    by_host = {r["host"]: r for r in rows}
    assert by_host["api.example.test"]["decrypted"] == 1 and by_host["api.example.test"]["tls_failed"] == 1
    assert by_host["cdn.example.test"]["cleartext"] == 1 and by_host["api.example.test"]["sessions"] == [sid]
    assert [r["host"] for r in store.hosts("unsessioned")] == ["other.example.test"]
    assert {r["host"] for r in store.hosts(sid)} == {"api.example.test", "cdn.example.test"}
    assert store.get_session(sid).flows == 3 and store.get_session(sid).tls_failures == 1
    total, rows = store.query(kind="tls_failed")
    assert total == 1 and rows[0].kind == "tls_failed"
    total, rows = store.query(scheme="http", q="a.json", order="asc")
    assert total == 1 and flow_summary(rows[0])["path"] == "/a.json"
    assert store.query(attr_min=0.5)[0] == 3 and store.query(since="2026-11-13T00:00:00+00:00")[0] == 4
    assert store.query(host="*.example.test", status=200, limit=1)[0] == 3 and len(store.query(limit=1)[1]) == 1


def test_retag_consent_and_session_window(tmp_path):
    store, clock = store_at(tmp_path, persist=False)
    sess = store.start_session(name="c")
    start, end = store.session_window(sess.id)
    assert start is not None and end is None and store.session_window("x") == (None, None)
    assert store.session_for_ts(clock.now()) == sess.id and store.session_for_ts(clock.now() - 3600) is None
    early = make_flow(fid="c1", session=sess.id, url="https://app-measurement.com/a", host_class="third_party_sdk", ts=clock.now())
    late = make_flow(fid="c2", session=sess.id, url="https://app-measurement.com/b", host_class="third_party_sdk", ts=clock.now() + 100)
    first = make_flow(fid="c3", session=sess.id, ts=clock.now())
    for f in (early, late, first):
        store.append(f)
    assert store.retag_consent(sess.id, clock.now() + 50) == [early.id]
    assert "consent_before" in store.get(early.id).tags and store.retag_consent(sess.id, clock.now() + 50) == []


def test_concurrent_readers_and_writer(tmp_path):
    store, _clock = store_at(tmp_path, max_flows=100)
    store.start_session(name="동시")
    sid = store.active_session().id
    errors: list[BaseException] = []
    stop = threading.Event()

    def reader():
        try:
            while not stop.is_set():
                store.snapshot_for(sid, 0.0, True)
                store.stats()
                store.hosts()
                store.query(limit=10)
        except BaseException as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=reader) for _ in range(3)]
    for t in threads:
        t.start()
    for i in range(300):
        store.append(make_flow(url=f"https://api.example.test/c/{i}", fid=f"cc{i}", session=sid))
        if i % 50 == 0:
            store.flush(force=True)
    stop.set()
    for t in threads:
        t.join(5)
    assert not errors and len(store) == 100 and store.evicted == 200


def test_capture_session_model_roundtrip():
    sess = CaptureSession.from_dict({"id": "cap-20261113-101500", "ca_trust": "weird", "tweaks": ["ssl-kill-switch"], "markers": ["bad", {"kind": "consent", "ts": "2026-11-13T01:00:00+00:00"}],
                                     "started": "2026-11-13T01:00:00+00:00", "unknown_key": 1})
    assert sess.ca_trust == "unknown" and sess.markers == [{"kind": "consent", "ts": "2026-11-13T01:00:00+00:00"}]
    assert sess.consent_ts == pytest.approx(1794531600.0) and sess.active
    assert sess.duration_seconds(1794531660.0) == 60
    with pytest.raises(ValueError):
        CaptureSession.from_dict({"name": "id 없음"})
    flow = Flow.from_dict({"id": "f-1", "kind": "http", "unknown": 1})
    assert flow.request is None and flow.count == 1 and flow.to_dict()["extra"] == {}
    with pytest.raises(ValueError):
        Flow.from_dict({"kind": "http"})


def test_model_helpers_reports_and_errors():
    from xraygun.flows import model as M
    from xraygun.flows.demo import demo_traffic_dir
    assert M.parse_iso("2026-11-13T01:00:00Z") == pytest.approx(1794531600.0) and M.parse_iso("bad") is None and M.parse_iso(None) is None
    assert M.iso(None) is None and M.parse_iso(M.iso(1794531600.0)) == pytest.approx(1794531600.0)
    sid = M.new_session_id(1794531600.0)
    assert re.fullmatch(r"cap-\d{8}-\d{6}", sid) and M.new_session_id(1794531600.0, [sid]) != sid and M.valid_session_id(sid)
    assert M.valid_session_id("cap-demo") and not M.valid_session_id("bad id") and not M.valid_session_id(None)
    assert M.flow_id_for("x") == M.flow_id_for("x") and M.flow_id_for("x").startswith("f-") and len(M.flow_id_for("x")) == 14
    body = M.Body.from_dict({"present": True, "size": True, "sha256": "", "preview": None})
    assert body.size is None and body.sha256 is None and body.preview == "" and M.Body.from_dict("x") == M.Body()
    assert M.empty_body()["present"] is False
    report = M.IngestReport(accepted=1, rejected=[{"index": 2, "reason": "x"}], session="cap-a")
    assert report.to_dict() == {"accepted": 1, "rejected": [{"index": 2, "reason": "x"}], "session": "cap-a"}
    imp = M.ImportReport(kind="har", file="a.har")
    assert imp.to_dict()["notes"] == [] and imp.to_dict()["elapsed_s"] == 0.0
    err = M.SessionNotFound("알 수 없는 캡처 세션: cap-x")
    assert isinstance(err, KeyError) and isinstance(err, M.FlowServiceError) and str(err) == "알 수 없는 캡처 세션: cap-x" and err.status_code == 404
    assert isinstance(M.SessionConflict("x"), ValueError) and M.IngestQueueFull("q").status_code == 429 and M.ImportFileError("f").status_code == 400
    flow = Flow.from_dict({"id": "f-1", "kind": "http", "request": {"host": "a.test", "port": 443, "method": "GET", "scheme": "https", "path": "/"},
                           "response": {"status": 204}, "attribution": {"level": "probable", "score": 0.6}})
    assert (flow.host, flow.port, flow.method, flow.scheme, flow.path, flow.status, flow.score, flow.level) == \
        ("a.test", 443, "GET", "https", "/", 204, 0.6, "probable")
    assert not flow.is_cleartext and not flow.is_sensitive
    assert flow_summary(flow)["status"] == 204 and demo_traffic_dir().name == "traffic" and (demo_traffic_dir() / "android.har").is_file()


def test_parser_event_id_and_har_entry_helpers():
    assert parsers.event_flow_id({"flow_id": "a"}) == "a" and parsers.event_flow_id({"id": 7}) == "7" and parsers.event_flow_id({}) is None
    entry = {"startedDateTime": "2026-11-13T01:00:00Z", "time": 10, "request": {"method": "post", "url": "https://a.test/x?y=1",
             "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}], "postData": {"params": [{"name": "p", "value": "1"}]}},
             "response": {"status": 302, "headers": [], "content": {}}}
    fd = parsers.har_entry_to_flow(entry, 3, tool="har", version=None, creator="Charles", file="x.har")
    assert fd["request"]["method"] == "POST" and fd["request"]["body"]["text"] == "p=1" and fd["response"]["status"] == 302
    assert fd["source"]["index"] == 3 and fd["request"]["query"] == [["y", "1"]] and "browser" not in fd["source"]["extra"]
    assert parsers.har_entry_to_flow({"response": {}}, 0, tool="har", version=None, creator=None, file=None) is None


def test_import_records_are_listed_with_the_file_key_in_time_order(tmp_path):
    store, clock = store_at(tmp_path)
    assert store.import_records() == []
    store.set_import_record("/work/b.har", {"kind": "har", "imported": 2, "ts": "2026-01-02T00:00:00+09:00"})
    store.set_import_record("/work/a.xml", {"kind": "burp_xml", "imported": 1, "ts": "2026-01-01T00:00:00+09:00"})
    rows = store.import_records()
    assert [r["file"] for r in rows] == ["/work/a.xml", "/work/b.har"] and rows[1]["imported"] == 2 and rows[0]["kind"] == "burp_xml"
    assert store.import_record("/work/b.har")["imported"] == 2
    fresh = FlowStore(tmp_path / "evidence", clock=clock, log=lambda m, lv="info": None)
    fresh.reload()
    assert [r["file"] for r in fresh.import_records()] == ["/work/a.xml", "/work/b.har"]      # imports.json 재적재


# --- 검토 지적 회귀 (FIX-flows) ----------------------------------------------------------------

@pytest.mark.parametrize("fields,error", [({"id": "bad id"}, SessionRequestError), ({"id": "<existing>"}, SessionConflict),
                                          ({"skew_ms": "abc"}, SessionRequestError), ({"ca_trust": "maybe"}, SessionRequestError)])
def test_rejected_start_keeps_the_auto_session_active(tmp_path, fields, error):
    """FL-11: 형식·중복·필드 값 오류로 거부된 세션 시작은 자동 세션을 닫지 않는다 (이후 실시간 플로우가 미세션으로 쌓이지 않게)."""
    store, _clock = store_at(tmp_path)
    auto = store.start_session(name="자동 시작", auto=True, ca_trust="unknown")
    request = {k: (auto.id if v == "<existing>" else v) for k, v in fields.items()}
    with pytest.raises(error):
        store.start_session(**request)
    active = store.active_session()
    assert active is not None and active.id == auto.id and active.ended is None and active.ended_reason is None
    assert [s.id for s in store.sessions()] == [auto.id]
    replaced = store.start_session(ca_trust="system")                    # 정상 요청은 여전히 자동 세션을 replaced 로 교체
    assert store.active_session().id == replaced.id and store.get_session(auto.id).ended_reason == "replaced"
