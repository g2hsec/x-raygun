"""FlowStore 테스트 (DESIGN §9.2 tests/test_flows_store.py): 링 축출·색인, 중복 병합(websocket·tls_ok·tcp), jsonl 기록·회전·복원,
본문 파일·prune_bodies, persist=false, 세션(start/stop/update/mark/resume·409·auto 교체·sessions.json·server-stop 복원), select_session
정책, snapshot_for 선택자, stats/hosts 모양, 동시 읽기·쓰기, POSIX 증적 참조."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import builtins
import hashlib
import json
import os
import re
import threading

import pytest

from xraygun import savefile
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


def test_merge_flows_replaces_a_masked_record_with_the_raw_one_sent_again():
    """full 로 저장한 기록과 같은 플로우를 기본값(off)으로 다시 가져오면 저장값·발췌·JWT 가 원문으로 바뀌고 건수만 합쳐진다."""
    def flow(mode, **over):
        evt = addon.response("https://api.example.test/v1/login?token=tok-0123456789", ts=1794538800.0, flow_id="m2", method="POST",
                             req_headers=[["Authorization", "Bearer secret-0123456789"]], req_body=body(text="password=hunter2", content_type="application/x-www-form-urlencoded"))
        return masking.derive_and_mask(parsers.normalize_event({**evt, **over}), mode=mode)

    full, off = flow("full"), flow("off")
    assert full.id == off.id and full.sensitive_hits and "hunter2" not in json.dumps(full.to_dict(), ensure_ascii=False)     # 시험 전제
    merged = merge_flows(full, off)
    assert merged.count == 2 and merged.mask_mode == "off" and merged.tags == full.tags
    assert merged.request == off.request and merged.response == off.response and merged.sensitive_hits == off.sensitive_hits
    assert "<masked:" not in json.dumps(merged.to_dict(), ensure_ascii=False)
    assert full.mask_mode == "full" and "<masked:" in full.request["url"]                                       # 기록 시 복사: 원본 불변
    kept = merge_flows(off, full)
    assert kept.mask_mode == "off" and kept.request == off.request
    partial = flow("off", response=None)                                                                      # 응답이 빠진 이벤트로는 응답 기록을 지우지 않음
    assert merge_flows(full, partial).response == full.response and merge_flows(full, partial).mask_mode == "full"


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


def test_ca_record_belongs_to_the_trust_state_it_was_made_for(tmp_path):
    """CA 확인 기록(ca_hash·ca_fingerprint)은 확인한 신뢰 상태에만 유효하다: 상태가 바뀌면 같은 요청에 온 기록만 남고, unknown 에는 두지 않는다."""
    store, _clock = store_at(tmp_path)
    sess = store.start_session(name="t", ca_trust="system", ca_hash="0a1b2c3d", ca_fingerprint="ab" * 32)

    def record(**fields):
        updated = store.update_session(sess.id, **fields)
        return updated.ca_trust, updated.ca_hash, updated.ca_fingerprint
    assert record(name="이름만 변경") == ("system", "0a1b2c3d", "ab" * 32)
    assert record(ca_trust="system") == ("system", "0a1b2c3d", "ab" * 32)                      # 같은 상태를 다시 적어도 기록은 그대로다
    assert record(ca_trust="user") == ("user", None, None)
    assert record(ca_trust="user", ca_hash="0a1b2c3d", ca_fingerprint="ab" * 32) == ("user", "0a1b2c3d", "ab" * 32)
    assert record(ca_trust="system", ca_hash="99999999") == ("system", "99999999", None)       # 이전 지문은 새 기록에 섞이지 않는다
    assert record(ca_trust="unknown", ca_hash="0a1b2c3d", ca_fingerprint="ab" * 32) == ("unknown", None, None)
    store.stop_session(sess.id, reason="operator")
    assert store.start_session(name="u", ca_trust="unknown", ca_hash="0a1b2c3d").ca_hash is None
    store.close()


def test_flag_before_ca_check_marks_the_failures_of_the_session(tmp_path):
    """CA 확인 기록보다 먼저 온 핸드셰이크 실패에만 표시하고, 표시는 기록 파일에 남아 다시 읽어도 유지된다."""
    store, _clock = store_at(tmp_path)
    sess = store.start_session(name="t", ca_trust="unknown")

    def failure(port: int, session: str | None) -> Flow:
        flow = masking.derive_and_mask(parsers.normalize_event(addon.tls_failed("api.example.test", port=port)))
        flow.session = session
        store.append(flow)
        return flow
    early, foreign = failure(40001, sess.id), failure(40002, None)
    ok = make_flow(fid="ok", session=sess.id)
    store.append(ok)
    assert store.flag_before_ca_check(sess.id) == [early.id] and store.flag_before_ca_check(sess.id) == []
    late = failure(40003, sess.id)

    def flagged(source: FlowStore) -> set[str]:
        return {f.id for f in source.all_flows() if (f.extra or {}).get("before_ca_check")}
    assert flagged(store) == {early.id} and not {foreign.id, ok.id, late.id} & flagged(store)
    store.close()
    fresh = FlowStore(tmp_path / "evidence", clock=FakeClock())
    fresh.reload()
    assert flagged(fresh) == {early.id} and len(fresh) == 4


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
    store.set_import_record("/work/a.har", {"kind": "har", "imported": 1})
    assert not store.save_due()                                       # 저장하지 않는 설정이면 매 주기 저장을 시도하지 않는다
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


def test_an_unsessioned_record_takes_the_session_sent_again_and_keeps_it_after_a_restart(tmp_path):
    """세션 없이 저장한 기록이 세션과 함께 다시 들어오면 그 세션에 들어간다: 귀속·CA 신뢰·호스트 집계·세션 건수가 따라오고, 이미 세션에 있으면 그대로 둔다."""
    store, clock = store_at(tmp_path)
    first = store.start_session(name="a", ca_trust="system").id
    store.stop_session()
    second = store.start_session(name="b", ca_trust="user").id

    def failed(session: str | None) -> Flow:
        flow = masking.derive_and_mask(parsers.normalize_event(addon.tls_failed("api.example.test")))
        flow.session, flow.host_class = session, "first_party"
        flow.attribution = {"level": "strong", "score": 0.8, "methods": [], "foreground_app": None}
        return flow

    def sent(session: str | None, score: float = 0.8) -> Flow:
        flow = make_flow(fid="u1", session=session, score=score)
        flow.ca_trust = "system" if session else "unknown"
        return flow

    rest = make_flow(fid="u2", session=None, score=0.4)                              # 다시 오지 않는 같은 호스트의 미세션 기록
    assert [store.add(f)[1] for f in (sent(None, 0.4), rest, failed(None))] == ["new"] * 3
    assert store.hosts("unsessioned")[0]["count"] == 3 and store.get_session(first).flows == 0
    stored, how = store.add(sent(first), recount=False)
    assert how == "assigned" and (stored.session, stored.ca_trust, stored.count) == (first, "system", 1)
    assert stored.attribution["score"] == 0.8 and store.deduped == 0
    assert store.add(failed(first), recount=False)[1] == "assigned"
    assert (store.get_session(first).flows, store.get_session(first).tls_failures) == (2, 1)
    assert store.unsessioned_count() == 1 and store.stats(first)["flows"] == 2
    row, left = store.hosts(first)[0], store.hosts("unsessioned")[0]
    assert (row["count"], row["decrypted"], row["tls_failed"]) == (2, 1, 1) and (left["count"], left["decrypted"], left["tls_failed"]) == (1, 1, 0)
    assert store.hosts()[0]["count"] == 3 and store.hosts()[0]["sessions"] == [first]
    # 이미 세션에 있는 기록: 다시 읽은 파일이면 그대로, 새로 들어온 기록이면 건수만 합친다
    assert store.add(sent(second), recount=False)[1] == "merged" and store.get(stored.id).count == 1
    again, how = store.add(sent(second))
    assert how == "merged" and (again.session, again.ca_trust, again.count) == (first, "system", 2) and store.deduped == 1
    assert store.get_session(second).flows == 0
    store.close()
    reloaded, _clock = store_at(tmp_path, clock=clock)
    reloaded.reload()
    assert (reloaded.get(stored.id).session, reloaded.get(stored.id).ca_trust, reloaded.get(stored.id).count) == (first, "system", 2)
    assert (reloaded.get_session(first).flows, reloaded.get_session(first).tls_failures) == (2, 1)
    assert reloaded.unsessioned_count() == 1 and reloaded.hosts(first)[0]["count"] == 3


def test_reading_a_file_again_does_not_double_websocket_samples(tmp_path):
    store, _clock = store_at(tmp_path, persist=False)

    def chat(session: str | None) -> Flow:
        evt = addon.response("wss://chat.example.test/ws", flow_id="ws-again", websocket={"messages": 2, "closed_by_client": None, "close_code": None})
        flow = masking.derive_and_mask(parsers.normalize_event(evt))
        flow.session, flow.websocket = session, {"messages": 2, "from_client": 1, "close_code": None, "samples": [{"text": "a"}, {"text": "b"}], "unread": 1}
        return flow

    store.add(chat(None))
    stored, how = store.add(chat("cap-x"), recount=False)
    assert how == "assigned" and stored.session == "cap-x"
    assert [s["text"] for s in stored.websocket["samples"]] == ["a", "b"] and stored.websocket["unread"] == 1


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


# --- 잠기거나 손상된 저장 파일 ------------------------------------------------------------------

def lock_file(patcher, name: str) -> None:
    """다른 프로그램이 그 파일을 연 상태 (Windows 공유 위반): 읽기, 이어 쓰기, 교체가 모두 거부된다."""
    real_open, real_read, real_replace = builtins.open, Path.read_bytes, os.replace

    def deny(path, action, *args, **kw):
        if Path(path).name == name:
            raise PermissionError(13, "Permission denied", str(path))
        return action(*args, **kw)

    patcher.setattr(builtins, "open", lambda path, *a, **kw: deny(path if isinstance(path, (str, Path)) else "", real_open, path, *a, **kw))
    patcher.setattr(Path, "read_bytes", lambda self: deny(self, real_read, self))
    patcher.setattr(os, "replace", lambda src, dst: deny(dst, real_replace, src, dst))


@pytest.mark.parametrize("name", ["sessions.json", "imports.json", "flows.jsonl"])
def test_locked_record_file_stops_the_reload_and_is_never_overwritten(tmp_path, monkeypatch, name):
    """시작할 때 읽지 못한 파일을 빈 목록으로 보고 이어 쓰면 캡처 세션(이름, CA 신뢰 상태, 마커)과 가져오기 기록이 사라진다. 잠금이 풀리면 그대로 읽는다."""
    store, clock = store_at(tmp_path)
    sess = store.start_session(name="로그인 단계", ca_trust="system")
    store.append(make_flow(session=sess.id))
    store.set_import_record("/work/a.har", {"kind": "har", "imported": 1, "ts": "2026-01-01T00:00:00+09:00"})
    store.close()
    path = tmp_path / "evidence" / "flows" / name
    before = path.read_bytes()
    monkeypatch.setattr(savefile, "RETRY_DELAYS", (0, 0))
    fresh, _clock = store_at(tmp_path, clock=clock)
    with monkeypatch.context() as m:
        lock_file(m, name)
        with pytest.raises(savefile.StateFileError) as refused:
            fresh.reload()
        if name != "flows.jsonl":
            with pytest.raises(PermissionError):                      # 시작하지 못한 저장소를 닫아도 덮어쓰지 않는다
                fresh.close()
    assert str(refused.value).startswith(f"트래픽 기록 파일을 읽지 못함: {path} (다른 프로그램이 사용 중이거나 권한 없음) → ") and path.read_bytes() == before
    again, _clock = store_at(tmp_path, clock=clock)
    assert again.reload() == 1 and [s.name for s in again.sessions()] == ["로그인 단계"] and again.import_record("/work/a.har")["imported"] == 1


def test_damaged_session_list_is_kept_as_a_copy(tmp_path):
    logs: list[tuple[str, str]] = []
    store, _clock = store_at(tmp_path, logs=logs)
    flows_dir = tmp_path / "evidence" / "flows"
    flows_dir.mkdir(parents=True)
    (flows_dir / "sessions.json").write_bytes(b'{"sessions": [{"id": "cap-')
    store.reload()
    store.start_session(name="새 세션")
    copies = list(flows_dir.glob("sessions.json.*.bak"))
    assert [p.read_bytes() for p in copies] == [b'{"sessions": [{"id": "cap-']
    assert any(level == "warn" and f"트래픽 기록 파일 해석 실패: {flows_dir / 'sessions.json'}" in msg and str(copies[0]) in msg for level, msg in logs)


def test_records_that_could_not_be_written_are_written_later(tmp_path, monkeypatch):
    """flows.jsonl 이 잠긴 동안의 기록은 버리지 않고 다음 저장에서 쓴다. 그사이 바뀐 기록은 바뀐 내용으로 한 번만 쓴다."""
    store, clock = store_at(tmp_path)
    store.append(make_flow(fid="a", session=None))
    store.flush(force=True)
    sess = store.start_session(name="s", ca_trust="system")
    with monkeypatch.context() as m:
        lock_file(m, "flows.jsonl")
        assert store.add(make_flow(fid="a", session=sess.id), recount=False)[1] == "assigned"
        with pytest.raises(PermissionError):
            store.flush(force=True)
        store.append(make_flow(fid="b", session=sess.id))
        store.append(make_flow(fid="b", session=sess.id))
        with pytest.raises(PermissionError):
            store.flush(force=True)
    assert store.flush(force=True) == 2
    fresh, _clock = store_at(tmp_path, clock=clock)
    fresh.reload()
    assert sorted((f.session, f.count) for f in fresh.all_flows()) == [(sess.id, 1), (sess.id, 2)]


def test_line_cut_by_a_crash_does_not_spoil_the_next_record(tmp_path):
    store, clock = store_at(tmp_path)
    store.append(make_flow(fid="a"))
    store.flush(force=True)
    path = tmp_path / "evidence" / "flows" / "flows.jsonl"
    path.write_bytes(path.read_bytes() + b'{"id":"cut","ts":17945')
    store.append(make_flow(fid="b"))
    store.flush(force=True)
    fresh, _clock = store_at(tmp_path, clock=clock)
    assert fresh.reload() == 2 and fresh.invalid == 1


def test_session_command_succeeds_while_the_list_is_locked_and_is_saved_later(tmp_path, monkeypatch):
    """세션 명령은 메모리에 적용된 뒤 저장한다: 저장하지 못했다고 실패로 돌려주면 점검자는 시작되지 않은 것으로 안다. 저장은 다음 주기에 다시 한다."""
    store, _clock = store_at(tmp_path)
    store.reload()
    first = store.start_session(name="a")
    with monkeypatch.context() as m:
        lock_file(m, "sessions.json")
        assert store.stop_session().id == first.id and store.seen_due()
        with pytest.raises(PermissionError):
            store.save_sessions()
    assert store.seen_due()
    store.save_sessions()
    doc = json.loads((tmp_path / "evidence" / "flows" / "sessions.json").read_text(encoding="utf-8"))
    assert not store.seen_due() and doc["active"] is None and doc["sessions"][0]["ended_reason"] == "operator"


def test_file_is_not_marked_as_imported_until_its_records_are_saved(tmp_path, monkeypatch):
    """플로우를 쓰지 못했는데 가져온 파일로 남으면 재시작 뒤 같은 파일을 '이미 가져옴' 으로 건너뛰어 그 기록을 되찾을 수 없다."""
    store, clock = store_at(tmp_path)
    store.append(make_flow(fid="a"))
    store.flush(force=True)
    imports = tmp_path / "evidence" / "flows" / "imports.json"
    with monkeypatch.context() as m:
        lock_file(m, "flows.jsonl")
        store.append(make_flow(fid="b"))
        store.set_import_record("/work/a.har", {"kind": "har", "imported": 1})
        with pytest.raises(PermissionError):
            store.close()
        assert not imports.exists() and store.import_record("/work/a.har")
    store.close()
    fresh, _clock = store_at(tmp_path, clock=clock)
    assert fresh.reload() == 2 and fresh.import_record("/work/a.har")["imported"] == 1


@pytest.mark.parametrize("name", ["imports.json", "sessions.json"])
def test_import_record_is_saved_after_a_short_lock(tmp_path, monkeypatch, name):
    """가져오는 순간에만 잠긴 파일: 종료할 때까지 미루면 강제 종료 뒤 같은 파일을 다시 가져와 건수가 배가된다. 세션 목록이 잠겨도 가져오기 기록은 저장한다."""
    store, _clock = store_at(tmp_path)
    store.reload()
    sess = store.start_session(name="s")
    imports = tmp_path / "evidence" / "flows" / "imports.json"
    with monkeypatch.context() as m:
        lock_file(m, name)
        store.append(make_flow(session=sess.id))
        store.set_import_record("/work/a.har", {"kind": "har", "imported": 1})
        assert store.save_due() and imports.exists() is (name == "sessions.json")
    store.save()
    assert "/work/a.har" in json.loads(imports.read_text(encoding="utf-8"))["files"] and not store.save_due()
    assert json.loads((imports.parent / "sessions.json").read_text(encoding="utf-8"))["sessions"][0]["flows"] == 1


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
