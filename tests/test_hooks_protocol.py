"""xraygun.hook/1 메시지 규약·마스킹·버퍼·증적 기록·복원·라우팅 테스트 (DESIGN §9.2 tests/test_hooks_protocol.py)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import asyncio
import base64
import json
import re
import threading

import pytest

from xraygun.hooks import protocol as P
from xraygun.hooks.bridges import LOAD_BRIDGE_TYPE
from xraygun.models import CONTROL_CHARS_RX
from tests.fakes import FakeClock
from tests.fakes.hooks_fakes import VirtualTime

EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿⭐⭕‼⁉™ℹ↔-↪⌚-⏿▪-◾]")
POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|세요|십시오)")


def payload(kind: str, **fields):
    base = {"schema": P.SCHEMA, "kind": kind, "script": "crypto_params_android", "seq": 7, "ts": 1_700_000_000_000, "tid": 3}
    base.update(fields)
    return {"type": "send", "payload": base}


def parse(kind: str, data: bytes | None = None, **fields) -> P.ParsedMessage:
    return P.parse_message("crypto_params_android", payload(kind, **fields), data, now_ms=1_700_000_000_500)


# ---------------------------------------------------------------------------- parse_message

def test_parse_every_kind_valid():
    ev = parse("evidence", api="javax.crypto.Cipher.getInstance", args=["AES", 7, None], ret="Cipher", tags=["cipher", "ecb-default"],
               test="MASTG-TEST-0232", items=["CRYPTO-01"], backtrace=["a", "b"], extra={"depth": {"x": 1}}, module="libc.so")
    assert ev.kind == "evidence" and ev.event is not None and ev.event.args == ["AES", "7", "null"] and ev.event.ts == 1_700_000_000_000
    assert (ev.event.tags, ev.event.test, ev.event.items, ev.event.module) == (["cipher", "ecb-default"], "MASTG-TEST-0232", ["CRYPTO-01"], "libc.so")
    finding = parse("finding", status="fail", summary="후킹 콜백 수신 → 무결성 검증 부재", api="x", args=["1"])
    assert finding.kind == "finding" and finding.event.status == "fail" and finding.event.api == "x"
    verdict = parse("verdict", item="STORAGE-01", status="review", summary="판정", evidence=["e1", "e2"])
    assert verdict.kind == "verdict" and verdict.event.item == "STORAGE-01" and verdict.event.extra["evidence"] == ["e1", "e2"]
    log = parse("log", level="warning", msg="hello")
    assert log.kind == "log" and log.event.level == "warn" and log.event.msg == "hello"
    binary = parse("file", b"\x89PNG", name="shot.png", mime="image/png", size=4, note="화면")
    assert binary.kind == "file" and binary.data == b"\x89PNG" and binary.event.name == "shot.png" and binary.event.extra["note"] == "화면"
    text = parse("file", None, name="page.html", mime="text/html", extra={"text": "<b>hi</b>"})
    assert text.kind == "file" and text.data == b"<b>hi</b>" and "text" not in text.event.extra and text.event.extra["size"] == 9
    progress = parse("progress", phase="hooked", hooked=3, failed=1, detail="ok")
    assert progress.kind == "progress" and progress.event.extra["hooked"] == 3 and progress.event.msg == "ok"
    hello = parse("hello", fridaVersion="17.26.2", runtime="QJS", pid=42, arch="arm64", platform="linux", deviceNow=1_700_000_003_000,
                  bridges={"Java": "served", "ObjC": "absent", "Swift": "absent"})
    assert hello.kind == "hello" and hello.event.extra["bridges"]["Java"] == "served" and hello.event.extra["deviceNow"] == 1_700_000_003_000
    assert hello.event.msg == "Frida 17.26.2 (QJS)"


@pytest.mark.parametrize("kind, fields, fragment", [
    ("evidence", {"args": ["x"]}, "api 누락"),
    ("evidence", {"api": "x"}, "args 누락"),
    ("evidence", {"api": "x", "args": "notalist"}, "args 형식 오류"),
    ("evidence", {"api": "x", "args": ["a"] * 33}, "args 개수 초과"),
    ("evidence", {"api": "x", "args": ["a"], "tags": ["Bad Tag"]}, "tags 원소 형식 오류"),
    ("evidence", {"api": "x", "args": ["a"], "tags": ["t"] * 17}, "tags 개수 초과"),
    ("evidence", {"api": "x", "args": ["a"], "test": "MASTG-1"}, "test 형식 오류"),
    ("evidence", {"api": "x", "args": ["a"], "items": ["FOO-01"]}, "items 원소 형식 오류"),
    ("evidence", {"api": "x", "args": ["a"], "extra": {"a": {"b": {"c": {"d": 1}}}}}, "extra 형식 오류"),
    ("evidence", {"api": "x", "args": ["a" * 3000]}, "args 원소 길이 초과"),
    ("finding", {"status": "maybe", "summary": "s"}, "status 형식 오류"),
    ("finding", {"status": "fail"}, "summary 누락"),
    ("verdict", {"status": "fail", "summary": "s"}, "item 누락"),
    ("verdict", {"status": "fail", "summary": "s", "item": "nope"}, "item 형식 오류"),
    ("log", {"level": "loud", "msg": "m"}, "level 형식 오류"),
    ("log", {"level": "info"}, "msg 누락"),
    ("file", {"mime": "text/plain"}, "name 누락"),
    ("file", {"name": "../x", "mime": "text/plain"}, "name 형식 오류"),
    ("file", {"name": "x.txt", "mime": "text/plain"}, "file 내용 누락"),
    ("progress", {"phase": "flying"}, "phase 형식 오류"),
    ("progress", {"phase": "hooked", "hooked": "3"}, "hooked 형식 오류"),
    ("hello", {"fridaVersion": "17"}, "runtime 누락"),
    ("bogus", {}, "알 수 없는 kind"),
])
def test_parse_invalid_messages(kind, fields, fragment):
    result = parse(kind, **fields)
    assert result.kind == "invalid" and result.event is None and fragment in result.error and f"(kind={kind})" in result.error
    assert not POLITE.search(result.error) and not EMOJI.search(result.error)


def test_parse_schema_mismatch_legacy_bridge_rpc_error_and_log():
    other = P.parse_message("s", {"type": "send", "payload": {"schema": "other/9", "kind": "evidence"}})
    assert other.kind == "invalid" and "알 수 없는 스키마: other/9" in other.error
    legacy = P.parse_message("s", {"type": "send", "payload": {"type": "crypto", "transformation": "AES"}}, now_ms=5)
    assert legacy.kind == "legacy" and legacy.event.api == "send" and legacy.event.tags == ["raw"] and legacy.event.ts == 5
    assert json.loads(legacy.event.args[0]) == {"type": "crypto", "transformation": "AES"}
    text_payload = P.parse_message("s", {"type": "send", "payload": "plain string"})
    assert text_payload.kind == "legacy" and text_payload.event.args == ["plain string"]
    long_payload = P.parse_message("s", {"type": "send", "payload": {"blob": "x" * 5000}})
    assert len(long_payload.event.args[0]) == P.LEGACY_LEN
    bridge = P.parse_message("s", {"type": "send", "payload": {"type": LOAD_BRIDGE_TYPE, "name": "Java"}})
    assert bridge.kind == "bridge" and bridge.bridge == "Java" and bridge.event is None
    assert P.parse_message("s", {"type": "send", "payload": {"type": "xraygun:hooks-started"}}).kind == "hooking"
    released = P.parse_message("s", {"type": "send", "payload": {"type": "xraygun:hooks-released", "count": 2}})
    assert released.kind == "released" and released.payload["count"] == 2 and released.event is None
    rpc = P.parse_message("s", {"type": "send", "payload": ["frida:rpc", 1, "ok", None]})
    assert rpc.kind == "ignored"
    error = P.parse_message("s", {"type": "error", "description": "ReferenceError: 'Java' is not defined", "stack": "st", "fileName": "/xraygun/s.js",
                                  "lineNumber": 230, "columnNumber": 4}, line_offset=227)
    assert error.kind == "error" and error.event.kind == "log" and error.event.level == "error"
    assert error.event.msg == "ReferenceError: 'Java' is not defined" and error.event.extra["line"] == 3 and error.event.extra["column"] == 4
    negative = P.parse_message("s", {"type": "error", "description": "x", "lineNumber": 3}, line_offset=10)
    assert negative.event.extra["line"] is None
    log = P.parse_message("s", {"type": "log", "level": "warning", "payload": "console text"})
    assert log.kind == "log" and log.event.level == "warn" and log.event.msg == "console text"
    assert P.parse_message("s", {"type": "weird"}).kind == "ignored"


# ---------------------------------------------------------------------------- 마스킹

def test_mask_text_patterns_and_markers():
    bearer = P.mask_text("Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123")
    assert bearer == "Authorization: Bearer <masked:30>"
    assert P.mask_text("Bearer abcdefghijklmnopqrstuvwxyz0123") == "Bearer <masked:30>"
    jwt = P.mask_text("token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc")
    assert "eyJ" not in jwt and "<masked:" in jwt
    assert P.mask_text("rrn 900101-1234567") == "rrn <masked:14>"
    assert P.mask_text("card 1234-5678-9012-3456") == "card <masked:19>" and P.mask_text("card 1234567890123456") == "card <masked:16>"
    assert P.mask_text("tel 010-1234-5678") == "tel <masked:13>"
    assert P.mask_text("mail alice@example.com x") == "mail <masked:17> x"
    assert P.mask_text("idfa 6F9619FF-8B86-D011-B42D-00C04FC964FF") == "idfa <masked:36>"
    assert P.mask_text("android_id 9774d56d682e549c") == "android_id <masked:16>"
    assert P.mask_text("password=hunter2!!") == "password=<masked:9>"
    assert P.mask_text("sha256 " + "a" * 64) == "sha256 " + "a" * 64          # 긴 16진 문자열은 ANDROID_ID 로 보지 않음
    assert P.mask_text("plain text stays") == "plain text stays" and P.mask_text(None) == "" and P.mask_text(42) == "42"
    # 마커는 패턴보다 먼저 치환되어 <marker:k> 로 남는다 (이메일 모양이어도)
    masked = P.mask_text("user alice@demo.test token Bearer abcdefghijklmnopqrstuvwxyz0123", ["alice@demo.test"])
    assert masked == "user <marker:1> token Bearer <masked:30>"
    assert P.mask_text("x alice@demo.test y", {"2": "alice@demo.test"}) == "x <marker:2> y"
    assert P.normalize_markers(["abc", "longvalue", "mid5"]) == [(2, "longvalue"), (3, "mid5")]


def test_mask_event_truncates_and_masks_every_string_field():
    ev = P.HookEvent(seq=0, ts=1, script="s", kind="evidence", api="A" * 400, args=["x" * 600] + ["Bearer abcdefghijklmnopqrstuvwxyz"] * 39,
                     ret="r" * 700, backtrace=["f" * 300] * 30, summary="s 900101-1234567", msg="m 010-1234-5678",
                     extra={"note": "n" * 400, "nested": {"deep": {"deeper": "mail alice@example.com"}}, "evidence": ["e alice@example.com"] * 45})
    P.mask_event(ev, ["alice@example.com"])
    assert len(ev.args) == P.ARGS_MAX and len(ev.args[0]) == P.ARG_LEN and ev.args[0].endswith("…") and ev.args[1] == "Bearer <masked:26>"
    assert len(ev.ret) == P.RET_LEN and len(ev.api) == P.API_LEN
    assert len(ev.backtrace) == P.BACKTRACE_MAX and all(len(b) == P.BACKTRACE_LEN for b in ev.backtrace)
    assert ev.summary == "s <masked:14>" and ev.msg == "m <masked:13>"
    assert len(ev.extra["note"]) == P.NOTE_LEN and ev.extra["nested"]["deep"]["deeper"] == "mail <marker:1>"
    assert len(ev.extra["evidence"]) == P.EVIDENCE_LIST_MAX and ev.extra["evidence"][0] == "e <marker:1>"


def test_mode_off_keeps_the_original_text_but_not_the_size_limits(tmp_path):
    """mode="off": 원문 유지(자리표시자·마커 치환 없음), 제어 문자 표기·길이 절단·개수 상한은 full 과 같다. partial 은 full 과 같은 결과."""
    text = "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123 user alice@demo.test rrn 900101-1234567 password=hunter2!!"
    assert P.mask_text(text, ["alice@demo.test"], "off") == text and P.mask_text(text, ["alice@demo.test"], mode="partial") == P.mask_text(text, ["alice@demo.test"])
    assert P.mask_text("a\x1b[31mb\u202ec\udce9 \x01", None, "off") == "a\\x1b[31mb\\u202ec\\udce9 \\x01" and P.mask_text(None, None, "off") == ""
    assert P.mask_text("token=<masked:9>", None, "off") == "token=<masked:9>"          # 마스킹 모드로 저장한 이전 기록은 그대로

    def sample() -> P.HookEvent:
        return P.HookEvent(seq=0, ts=1, script="s", kind="evidence", api="A" * 400, args=["auth_token", "Zx9TfQ2pL7mN4vB8kQ"] + ["x" * 600] * 38, ret="r" * 700,
                           backtrace=["f" * 300] * 30, summary="s 900101-1234567", msg="m 010-1234-5678", tags=["prefs-write", "plaintext-sensitive"], items=["STORAGE-01"],
                           extra={"note": "n" * 400, "nested": {"mail": "alice@demo.test"}, "card": 1234567890123456, "evidence": ["e alice@demo.test"] * 45})

    off, full = P.mask_event(sample(), ["alice@demo.test"], "off"), P.mask_event(sample(), ["alice@demo.test"])
    assert off.args[:2] == ["auth_token", "Zx9TfQ2pL7mN4vB8kQ"] and full.args[:2] == ["auth_token", "<masked:18>"]
    assert (off.summary, off.msg, off.extra["nested"]["mail"], off.extra["card"]) == ("s 900101-1234567", "m 010-1234-5678", "alice@demo.test", 1234567890123456)
    assert (off.tags, off.items, off.kind) == (full.tags, full.items, full.kind)
    for ev in (off, full):
        assert len(ev.args) == P.ARGS_MAX and len(ev.args[2]) == P.ARG_LEN and len(ev.ret) == P.RET_LEN and len(ev.api) == P.API_LEN
        assert len(ev.backtrace) == P.BACKTRACE_MAX and len(ev.extra["note"]) == P.NOTE_LEN and len(ev.extra["evidence"]) == P.EVIDENCE_LIST_MAX

    writer = P.SessionWriter(tmp_path, "hk-1-1")
    page = P.HookEvent(seq=5, ts=1, script="web", kind="file", name="page.html", mime="text/html")
    rel = writer.save_file(page, text.encode("utf-8"), max_bytes=1024, markers=["alice@demo.test"], mode="off")
    assert rel.endswith("000005_page.html.txt") and (tmp_path / rel).read_text(encoding="utf-8") == text
    assert writer.save_file(page, b"x" * 2000, max_bytes=1024, mode="off") is None
    crash = writer.save_crash("near token=Zx9TfQ2pL7mN4vB8kQ", text, ts=1_700_000_000, markers=["alice@demo.test"], mode="off")
    saved = (tmp_path / crash).read_text(encoding="utf-8")
    assert "summary: near token=Zx9TfQ2pL7mN4vB8kQ" in saved and text in saved and "<masked:" not in saved


@pytest.mark.parametrize("mode,expected", [("off", "Zx9TfQ2pL7mN4vB8kQ"), ("partial", "<masked:18>"), ("full", "<masked:18>")])
def test_replay_applies_the_current_mode_to_stored_raw_events(tmp_path, mode, expected):
    """off 로 저장한 세션을 복원하면 현재 모드로 처리한다: off 는 원문 유지, 그 밖은 마스킹. 태그·건수는 모드와 무관."""
    directory = tmp_path / "hooks" / "hk-20260101-000000-1"
    directory.mkdir(parents=True)
    ev = P.HookEvent(seq=1, ts=1, script="s", kind="evidence", api="putString", args=["auth_token", "Zx9TfQ2pL7mN4vB8kQ"], tags=["prefs-write", "plaintext-sensitive"], count=3)
    (directory / "s.jsonl").write_text(json.dumps(ev.to_dict()) + "\n", encoding="utf-8")
    buffers = P.BufferSet(100)
    P.replay_session(directory, buffers, mode=mode)
    (stored,) = buffers.events(["s"])
    assert stored.args == ["auth_token", expected] and stored.tags == ev.tags and stored.count == 3 and stored.restored


# ---------------------------------------------------------------------------- 버퍼

def make_event(seq_hint: int, api: str = "api", args: list[str] | None = None, kind: str = "evidence", **over) -> P.HookEvent:
    ev = P.HookEvent(seq=0, ts=1000 + seq_hint, script="s", kind=kind, api=api if kind == "evidence" else None,
                     args=list(args or [str(seq_hint)]), **over)
    return ev


def test_script_buffer_eviction_dedupe_and_counts():
    counter = P.SeqCounter()
    buf = P.ScriptBuffer("s", 3, counter)
    for i in range(5):
        stored, merged = buf.add(make_event(i, args=[f"v{i}"]))
        assert not merged and stored.seq == i + 1
    assert len(buf) == 3 and buf.evicted == 2 and buf.counts["evicted"] == 2 and buf.dropped == 0 and buf.counts["dropped"] == 0
    assert buf.counts["evidence"] == 5 and buf.last_seq == 5                     # 링 밖으로 밀린 2건은 폐기가 아니다 (jsonl 보존, D6)
    assert [e.args[0] for e in buf.snapshot()] == ["v2", "v3", "v4"]
    first, _ = buf.add(make_event(10, api="dup", args=["same"]))
    second, merged = buf.add(make_event(11, api="dup", args=["same"], tags=["t"]))
    assert merged and second is first and first.count == 2 and first.last_ts == 1011 and first.tags == ["t"] and len(buf) == 3
    assert buf.counts["evidence"] == 7 and counter.value == 6
    assert P.dedupe_key(first) == ("dup", P.dedupe_key(make_event(1, api="dup", args=["same"]))[1])
    assert buf.get(6) is not None and buf.get(6) is not first      # 사본
    err, _ = buf.add(make_event(12, kind="log", level="error", msg="boom"))
    assert buf.errors == 1 and buf.counts["log"] == 1
    buf.clear()
    assert len(buf) == 0 and buf.counts["evidence"] == 0 and buf.dropped == 0 and buf.evicted == 0


def test_buffer_snapshot_is_thread_safe_under_concurrent_writer():
    buf = P.ScriptBuffer("s", 500, P.SeqCounter())
    stop = threading.Event()
    errors: list[BaseException] = []

    def writer() -> None:
        i = 0
        try:
            while not stop.is_set() and i < 3000:
                buf.add(make_event(i, args=[f"w{i}"], tags=["x"]))
                i += 1
        except BaseException as e:  # noqa: BLE001
            errors.append(e)
    t = threading.Thread(target=writer)
    t.start()
    seen = 0
    for _ in range(200):
        snap = buf.snapshot()
        seen = max(seen, len(snap))
        assert all(isinstance(e, P.HookEvent) for e in snap)
    stop.set()
    t.join(timeout=5)
    assert not errors and seen <= 500 and len(buf) <= 500


def test_bufferset_events_filters_verdicts_and_clear():
    bs = P.BufferSet(100)
    bs.add(make_event(1, api="a", args=["1"], items=["STORAGE-01"]), session="hk-1")
    bs.add(make_event(2, api="b", args=["2"]), session="hk-1")
    bs.add(P.HookEvent(seq=0, ts=3, script="other", kind="finding", status="fail", summary="s", items=["CRYPTO-01"]), session="hk-1")
    verdict, _ = bs.add(P.HookEvent(seq=0, ts=4, script="other", kind="verdict", status="review", summary="v", item="CRYPTO-01"), session="hk-1")
    assert bs.verdicts[("other", "CRYPTO-01")] is verdict and verdict.session == "hk-1" and verdict.ref == "hk-1:4"
    assert [e.seq for e in bs.events()] == [1, 2, 3, 4] and [e.seq for e in bs.events(["s"])] == [1, 2]
    assert [e.seq for e in bs.events(since_seq=2)] == [3, 4] and [e.seq for e in bs.events(kinds=("finding",))] == [3]
    assert [e.seq for e in bs.events(items=("STORAGE-01",))] == [1, 2]       # items 비어 있는 이벤트는 모든 항목에 해당
    assert len(bs.events(limit=1)) == 1 and bs.get(3).kind == "finding" and bs.get(99) is None
    counts = bs.counts()
    assert counts["evidence"] == 2 and counts["finding"] == 1 and counts["verdict"] == 1 and bs.total_events() == 4 and bs.has_events()
    bs.clear()
    assert bs.total_events() == 0 and not bs.verdicts and bs.last_seq == 0 and not bs.has_events()
    bs.add(make_event(5, api="c", args=["5"]))
    assert bs.last_seq == 1


# ---------------------------------------------------------------------------- 증적 기록

def test_session_writer_flush_rules_count_lines_and_session_json(tmp_path):
    clock = FakeClock()
    writer = P.SessionWriter(tmp_path, "hk-20260101-000000-1", monotonic=clock.monotonic)
    assert writer.enabled and writer.root == tmp_path / "hooks" / "hk-20260101-000000-1" and writer.rel_dir == "hooks/hk-20260101-000000-1"
    jsonl = writer.root / "s.jsonl"
    for i in range(3):
        writer.append(make_event(i, args=[f"a{i}"], session="hk-20260101-000000-1"))
    assert not jsonl.exists()                       # 1초 미경과·200줄 미만 → 버퍼
    clock.advance(1.1)
    writer.flush()
    assert len(jsonl.read_text(encoding="utf-8").splitlines()) == 3
    for i in range(P.FLUSH_LINES):
        writer.append(make_event(100 + i, args=[f"b{i}"]))
    assert len(jsonl.read_text(encoding="utf-8").splitlines()) == 3 + P.FLUSH_LINES      # 200줄 → 즉시 flush
    ev = make_event(999, api="dup", args=["x"])
    ev.seq = 42
    for n in (99, 100, 150, 200):
        ev.count = n
        writer.count_update(ev)
    writer.flush(force=True)
    counts = [json.loads(l) for l in jsonl.read_text(encoding="utf-8").splitlines() if '"evidence_count"' in l]
    assert [c["count"] for c in counts] == [100, 200] and counts[0]["ref"] == 42
    writer.log_line("s", "warn", "something", ts=1_700_000_000_000)
    assert "warn: something" in (writer.root / "s.log").read_text(encoding="utf-8")
    writer.write_session_json({"package": "com.example.app", "device": {"id": "d"}, "started": "2026-01-01T00:00:00+09:00"})
    info = json.loads((writer.root / "session.json").read_text(encoding="utf-8"))
    assert info["schema"] == P.SESSION_SCHEMA and info["package"] == "com.example.app" and writer.read_session_json()["_id"] == "hk-20260101-000000-1"
    disabled = P.SessionWriter(None, "hk-x")
    assert not disabled.enabled and disabled.save_file(ev, b"x", max_bytes=10) is None and disabled.save_crash("a", "b") is None
    disabled.append(ev)
    disabled.flush(force=True)


def test_session_writer_save_file_and_crash(tmp_path):
    writer = P.SessionWriter(tmp_path, "hk-1-1")
    html = P.HookEvent(seq=5, ts=1, script="web", kind="file", name="page.html", mime="text/html")
    rel = writer.save_file(html, b"<p>Bearer abcdefghijklmnopqrstuvwxyz0123</p>", max_bytes=1024)
    assert rel == "hooks/hk-1-1/web/000005_page.html.txt" and "/" in rel and "\\" not in rel
    saved = (tmp_path / rel).read_text(encoding="utf-8")
    assert "Bearer <masked:30>" in saved and "abcdefgh" not in saved
    png = P.HookEvent(seq=6, ts=1, script="web", kind="file", name="shot.png", mime="image/png")
    rel_png = writer.save_file(png, b"\x89PNG\x00\x01", max_bytes=1024)
    assert (tmp_path / rel_png).read_bytes() == b"\x89PNG\x00\x01"
    assert writer.save_file(png, b"x" * 2000, max_bytes=1024) is None
    weird = P.HookEvent(seq=7, ts=1, script="web", kind="file", name="a b/c.svg", mime="image/svg+xml")
    rel_weird = writer.save_file(weird, b"<svg/>", max_bytes=1024)
    assert rel_weird.endswith("000007_a_b_c.svg.txt")
    assert P.safe_file_name("..hidden.js") == "hidden.js.txt" and P.safe_file_name("ok.txt") == "ok.txt" and P.safe_file_name("") == "file"
    crash = writer.save_crash("RASP", "r" * (2 * 1024 * 1024), ts=1_700_000_000)
    assert crash.startswith("hooks/hk-1-1/crash_") and (tmp_path / crash).stat().st_size <= P.CRASH_FILE_MAX
    assert writer.files == [rel, rel_png, rel_weird]
    assert P.to_posix_rel(tmp_path, tmp_path / "hooks" / "x" / "y.jsonl") == "hooks/x/y.jsonl"
    assert P.to_posix_rel(None, Path("/elsewhere/dir/file.txt")) == "dir/file.txt"


def test_evidence_files_keep_line_feeds_on_every_platform(tmp_path):
    """실기기 회귀(Windows): 텍스트 모드 기록이 \\n 을 \\r\\n 으로 바꿔 상한 계산과 파일 크기가 어긋나고 앱이 만든 본문의 \\r\\n 은 \\r\\r\\n 이 됐다."""
    writer = P.SessionWriter(tmp_path, "hk-1-1")
    writer.append(make_event(1, args=["a"]))
    writer.flush(force=True)
    writer.log_line("s", "warn", "something", ts=1_700_000_000_000)
    assert (writer.root / "s.jsonl").read_bytes().endswith(b"}\n") and b"\r" not in (writer.root / "s.jsonl").read_bytes()
    assert (writer.root / "s.log").read_bytes().endswith(b"something\n") and b"\r" not in (writer.root / "s.log").read_bytes()
    page = P.HookEvent(seq=5, ts=1, script="web", kind="file", name="page.html", mime="text/html")
    rel = writer.save_file(page, b"<p>a</p>\r\n<p>b</p>\n", max_bytes=1024)
    assert (tmp_path / rel).read_bytes() == b"<p>a</p>\r\n<p>b</p>\n"


def _write_session(root: Path, sid: str, *, package: str = "com.example.app", started: str = "2026-01-01T00:00:00+00:00", events: int = 3) -> Path:
    d = root / "hooks" / sid
    d.mkdir(parents=True)
    (d / "session.json").write_text(json.dumps({"schema": P.SESSION_SCHEMA, "package": package, "device": {"id": "dev"}, "started": started,
                                                "attached_seconds": 300}), encoding="utf-8")
    lines = []
    for i in range(1, events + 1):
        ev = P.HookEvent(seq=i, ts=1000 + i, script="crypto", kind="evidence", api="Cipher.getInstance", args=[f"AES{i}"], session=sid,
                         tags=["cipher"], first_ts=1000 + i, last_ts=1000 + i)
        lines.append(json.dumps(ev.to_dict()))
    lines.append(json.dumps({"kind": "evidence_count", "ref": 1, "count": 120}))
    lines.append(json.dumps(P.HookEvent(seq=99, ts=2000, script="crypto", kind="evidence", api="Cipher.getInstance", args=["AES1"], session=sid).to_dict()))
    lines.append("not json")
    (d / "crypto.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return d


def test_replay_session_restores_with_seq_continuation(tmp_path):
    d = _write_session(tmp_path, "hk-20260101-000000-7")
    bs = P.BufferSet(1000)
    result = P.replay_session(d, bs, new_session="hk-new")
    assert result["events"] == 3 and result["scripts"] == ["crypto"] and result["max_seq"] == 3
    events = bs.events(["crypto"])
    assert [e.seq for e in events] == [1, 2, 3] and all(e.restored and e.session == "hk-new" for e in events)
    assert events[0].count == 121                              # evidence_count 120 + 중복 줄(seq 99) 병합
    assert bs.counts()["restored"] == 3
    fresh, _ = bs.add(P.HookEvent(seq=0, ts=1, script="crypto", kind="evidence", api="new", args=["x"]))
    assert fresh.seq == 4 and not fresh.restored
    sessions = P.list_sessions(tmp_path)
    assert [s["_id"] for s in sessions] == ["hk-20260101-000000-7"] and sessions[0]["package"] == "com.example.app"
    assert P.session_age_hours(sessions[0], now=1_767_225_600 + 7200) == pytest.approx(2.0)
    assert P.session_age_hours({"started": "garbage"}) is None and P.session_age_hours({}) is None
    assert P.read_session_info(tmp_path / "nowhere") is None and P.list_sessions(None) == [] and P.list_sessions(tmp_path / "none") == []


def test_prune_sessions_keeps_newest(tmp_path):
    for i in range(25):
        _write_session(tmp_path, f"hk-2026010{i // 10}-{i % 10:02d}0000-{i}", started=f"2026-01-01T00:{i:02d}:00+00:00", events=1)
    removed = P.prune_sessions(tmp_path, keep=P.HOOK_SESSIONS_KEEP, exclude=["hk-20260100-000000-0"])
    remaining = sorted(p.name for p in (tmp_path / "hooks").iterdir())
    assert len(removed) == 4 and len(remaining) == 21 and "hk-20260100-000000-0" in remaining
    assert all(int(r.rsplit("-", 1)[1]) in (1, 2, 3, 4) for r in removed)


def test_prune_sessions_counts_protected_sessions_among_the_newest(tmp_path):
    """exclude 의 세션이 최신 keep 개 안에 있으면 추가로 남기지 않는다: 남는 수 = keep + (그 밖의 보호 세션 수)."""
    for i in range(10):
        _write_session(tmp_path, f"hk-20260101-0000{i:02d}-{i}", started=f"2026-01-01T00:{i:02d}:00+00:00", events=1)
    removed = P.prune_sessions(tmp_path, keep=3, exclude=["hk-20260101-000009-9", "hk-20260101-000008-8", "hk-20260101-000001-1", "없는 세션"])
    assert {int(p.name.rsplit("-", 1)[1]) for p in (tmp_path / "hooks").iterdir()} == {9, 8, 7, 1} and len(removed) == 6


@pytest.mark.parametrize("path,expected", [
    ("hooks/hk-20260101-000000-1/s.jsonl", "hk-20260101-000000-1"), ("/hooks/hk-20260101-000000-1-2/s/000001_a.bin", "hk-20260101-000000-1-2"),
    ("hooks\\hk-20260101-000000-1\\s.jsonl", "hk-20260101-000000-1"), ("hooks/hk-20260101-000000-1", None), ("hooks/lint-cache.json", None),
    ("hooks/../hk-20260101-000000-1/x", None), ("flows/hk-20260101-000000-1/x", None), ("", None), (None, None), (7, None)])
def test_evidence_session_id(path, expected):
    assert P.evidence_session_id(path) == expected


def _file_event(seq: int, path: str | None, *, script: str = "s", name: str = "dump.bin") -> P.HookEvent:
    return P.HookEvent(seq=seq, ts=1.0, script=script, kind="file", name=name, path=path)


@pytest.mark.parametrize("links", [True, False])
def test_adopt_files_links_or_copies_file_evidence(tmp_path, monkeypatch, links):
    """다른 세션의 file 증적을 새 세션 디렉터리로 이월한다: 하드 링크, 링크를 지원하지 않는 파일 시스템이면 합계 상한까지 복사."""
    old = tmp_path / "hooks" / "hk-20260101-000000-1" / "s"
    old.mkdir(parents=True)
    for i in range(1, 4):
        (old / f"00000{i}_dump.bin").write_bytes(bytes([i]) * 400)
    if not links:
        monkeypatch.setattr(P.os, "link", lambda *a, **kw: (_ for _ in ()).throw(PermissionError("링크 미지원")))
    writer = P.SessionWriter(tmp_path, "hk-20260102-000000-2", files_max_bytes=1000)
    base = "hooks/hk-20260101-000000-1/s"
    events = [_file_event(10 + i, f"{base}/00000{i}_dump.bin") for i in range(1, 4)]
    events += [_file_event(20, f"{base}/000009_gone.bin"), _file_event(21, None), _file_event(22, "hooks/hk-20260102-000000-2/s/000022_x.bin"),
               P.HookEvent(seq=23, ts=1.0, script="s", kind="evidence", path=f"{base}/000001_dump.bin")]
    moved = writer.adopt_files(events)
    assert moved == {n: f"hooks/hk-20260102-000000-2/s/{n:06d}_dump.bin" for n in ((11, 12, 13) if links else (11, 12))}
    assert all((tmp_path / rel).read_bytes() == bytes([n - 10]) * 400 for n, rel in moved.items())
    assert [e.path for e in events[:3]] == [f"{base}/00000{i}_dump.bin" for i in range(1, 4)]          # 이벤트는 호출자가 바꾼다
    assert (old / "000001_dump.bin").stat().st_nlink == (2 if links else 1)
    import shutil
    shutil.rmtree(old.parent)
    assert all((tmp_path / rel).read_bytes() == bytes([n - 10]) * 400 for n, rel in moved.items())


def test_adopt_files_removes_a_partial_copy_and_refuses_paths_outside_the_session(tmp_path, monkeypatch):
    old = tmp_path / "hooks" / "hk-20260101-000000-1" / "s"
    old.mkdir(parents=True)
    (old / "000001_a.bin").write_bytes(b"a")
    (tmp_path / "secret.txt").write_text("x", encoding="utf-8")
    (old / "000002_link.bin").symlink_to(tmp_path / "secret.txt")
    writer = P.SessionWriter(tmp_path, "hk-20260102-000000-2")
    base = "hooks/hk-20260101-000000-1"
    outside = [_file_event(1, f"{base}/../../secret.txt"), _file_event(2, f"{base}/s/000002_link.bin"), _file_event(3, f"{base}/s"),
               _file_event(4, f"{base}/s/000001_a.bin", script="../../out"), _file_event(5, f"{base}/s/\x00")]
    assert writer.adopt_files(outside) == {} and not (tmp_path / "out").exists()

    def broken_copy(source, target):
        Path(target).write_bytes(b"par")
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(P.os, "link", lambda *a, **kw: (_ for _ in ()).throw(OSError(18, "EXDEV")))
    monkeypatch.setattr(P.shutil, "copyfile", broken_copy)
    assert writer.adopt_files([_file_event(6, f"{base}/s/000001_a.bin")]) == {}
    assert [p.name for p in (writer.root / "s").iterdir()] == []
    assert P.SessionWriter(None, "hk-20260102-000000-2").adopt_files([_file_event(6, f"{base}/s/000001_a.bin")]) == {}


def test_adopt_files_copy_limit_is_per_session(tmp_path, monkeypatch):
    """복사 상한은 호출마다가 아니라 세션 전체에 적용되고 1회 통지된다. 새 파일 증적의 저장 한도(files)는 줄지 않는다."""
    old = tmp_path / "hooks" / "hk-20260101-000000-1" / "s"
    old.mkdir(parents=True)
    for i in range(3):
        (old / f"00000{i}_a.bin").write_bytes(b"x" * 600)
    monkeypatch.setattr(P.os, "link", lambda *a, **kw: (_ for _ in ()).throw(PermissionError("링크 미지원")))
    writer, caps = P.SessionWriter(tmp_path, "hk-20260102-000000-2", files_max_bytes=1000), []
    writer.on_cap = caps.append
    moved = [writer.adopt_files([_file_event(10 + i, f"hooks/hk-20260101-000000-1/s/00000{i}_a.bin")]) for i in range(3)]
    assert [len(m) for m in moved] == [1, 0, 0] and caps == ["copied"]
    assert writer.save_file(_file_event(20, None), b"y" * 900, max_bytes=1000) is not None


def test_replay_takes_the_script_name_from_the_file_name(tmp_path):
    """jsonl 줄 안의 script 값은 이월 때 파일 이름으로 쓰이므로 믿지 않는다 (경로 조각·NUL 로 증적 디렉터리 밖에 쓰는 것을 막음)."""
    directory = tmp_path / "hooks" / "hk-20260101-000000-1"
    directory.mkdir(parents=True)
    rows = [{**P.HookEvent(seq=i, ts=i, script="s", kind="evidence", api=f"A{i}").to_dict(), "script": name} for i, name in enumerate(["../../x", "a\x00b", "s"], 1)]
    (directory / "s.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    buffers = P.BufferSet(100)
    assert P.replay_session(directory, buffers)["per_script"] == {"s": 3} and {e.script for e in buffers.stored()} == {"s"}


def test_referenced_sessions_reads_the_saved_state(tmp_path):
    """상태 파일 본문의 세션 id 전부 (항목의 지정·해제 기록인 history 제외). 없는 파일은 빈 집합, 해석하지 못하면 예외."""
    path = tmp_path / "state.json"
    assert P.referenced_sessions(path) == set()
    item = {"pinned": [{"kind": "hook", "ref": "hk-20260101-000000-1:7"}], "note": "세션 hk-20260101-000002-4 | 참고", "history": [{"note": "증적 해제: hook hk-20260101-000009-9:1"}],
            "results": {"hook.observe": {"data": {"files": ["hooks/hk-20260101-000001-2-3/s.jsonl"]}}}}
    path.write_text(json.dumps({"items": {"A": item, "B": None}, "plugin_state": {"x": "hk-2026-1 xhk-"}}, ensure_ascii=False), encoding="utf-8")
    assert P.referenced_sessions(path) == {"hk-20260101-000000-1", "hk-20260101-000001-2-3", "hk-20260101-000002-4"}
    for damaged in ("", "\0\0\0", '{"items": {"A": {"ref": "hk-20260101-000000-1:7"', "[]", '{"items": []}'):
        path.write_text(damaged, encoding="utf-8")
        with pytest.raises(ValueError):
            P.referenced_sessions(path)


def test_evidence_path_lines_replace_the_recorded_path(tmp_path):
    """이월한 file 이벤트의 새 경로(evidence_path 줄)는 복원·참조 조회·원본 세션 확인에 모두 반영된다."""
    writer = P.SessionWriter(tmp_path, "hk-20260102-000000-2")
    events = [_file_event(n, f"hooks/hk-20260101-000000-{n}/s/00000{n}_a.bin") for n in (1, 2)]
    for event in events:
        writer.append(event)
    events[0].path = "hooks/hk-20260102-000000-2/s/000001_a.bin"
    writer.path_line(events[0])
    writer.append(P.HookEvent(seq=3, ts=1.0, script="s", kind="evidence", api="A", args=['{"kind": "evidence_path", "ref": 2, "path": "x"}']))
    writer.close()
    with open(writer.root / "s.jsonl", "a", encoding="utf-8") as f:
        f.write('{"kind": "evidence_path", "ref": [2], "path": "x"}\n{"kind": "evidence_path", "ref": 2, "path": 7}\n"evidence_path"\n')
    buffers = P.BufferSet(100)
    assert P.replay_session(writer.root, buffers)["events"] == 3
    paths = [events[0].path, "hooks/hk-20260101-000000-2/s/000002_a.bin"]
    assert [e.path for e in buffers.stored() if e.kind == "file"] == paths
    assert P.file_evidence_sessions(writer.root) == {"hk-20260101-000000-2"} and P.iter_jsonl_events(writer.root / "s.jsonl", 2).path == paths[1]
    assert P.iter_jsonl_events(writer.root / "s.jsonl", 1).path == paths[0] and P.iter_jsonl_events(writer.root / "s.jsonl", 3).api == "A"
    assert P.SessionWriter(None, "hk-20260102-000000-2").path_line(events[0]) is None


def test_file_evidence_sessions_lists_other_sessions_only(tmp_path, monkeypatch):
    directory = tmp_path / "hooks" / "hk-20260102-000000-2"
    directory.mkdir(parents=True)
    rows = [_file_event(1, "hooks/hk-20260101-000000-1/s/000001_a.bin").to_dict(), _file_event(2, "hooks/hk-20260102-000000-2/s/000002_b.bin").to_dict(),
            _file_event(3, None).to_dict(),
            P.HookEvent(seq=4, ts=1.0, script="s", kind="evidence", args=['"kind": "file"', "hooks/hk-20260101-000000-9/s/x"]).to_dict()]
    (directory / "s.jsonl").write_bytes("\n".join(json.dumps(r, ensure_ascii=False) for r in rows).encode() + b'\n{"kind": "file", \xff broken\n')
    assert P.file_evidence_sessions(directory) == {"hk-20260101-000000-1"} and P.file_evidence_sessions(tmp_path / "none") == set()
    assert not P.has_file_evidence(directory) and not P.has_file_evidence(tmp_path / "none")
    (directory / "s").mkdir()
    assert not P.has_file_evidence(directory)
    (directory / "s" / "000002_b.bin").write_bytes(b"b")
    assert P.has_file_evidence(directory)
    # 읽지 못하는 디렉터리는 파일 증적이 있는 것으로 보고, 읽지 못하는 jsonl 은 참조가 없는 것으로 보지 않는다
    (directory / "s" / "000002_b.bin").unlink()
    (directory / "t.jsonl").mkdir()
    with pytest.raises(OSError):
        P.file_evidence_sessions(directory)

    def denied(self):
        raise PermissionError(13, "denied")
    monkeypatch.setattr(P.Path, "iterdir", denied)
    assert P.has_file_evidence(directory)


def test_compute_skew_and_session_id():
    assert P.compute_skew_ms(1_700_000_003_000, 1_700_000_000_500) == 2500 and P.compute_skew_ms(5, 10) == -5
    sid = P.session_id_for(4242, 1_700_000_000)
    assert re.match(r"^hk-\d{8}-\d{6}-4242$", sid)
    assert P.SKEW_WARN_MS == 2000 and P.HOOK_SESSIONS_KEEP == 20 and P.UNSAFE_FILE_EXTENSIONS == (".html", ".htm", ".js", ".mjs", ".svg", ".xml", ".xhtml", ".shtml")
    ev = P.HookEvent.from_dict({"seq": 3, "ts": 1.0, "script": "s", "kind": "evidence", "args": "bad", "extra": [], "unknown": 1})
    assert ev.args == [] and ev.extra == {} and ev.first_ts == 1.0 and ev.to_dict()["seq"] == 3


# ---------------------------------------------------------------------------- 라우팅

def test_router_debounce_bindings_locked_na_and_session_end():
    async def main() -> None:
        vt = VirtualTime()
        triggers: list[tuple[str, set[str], str]] = []
        logs: list[tuple[str, str]] = []
        locked = {"AUTH-02"}
        router = P.Router(trigger=lambda i, n, b: triggers.append((i, set(n), b)), log=lambda m, lv="warn": logs.append((lv, m)),
                          is_locked=lambda i: i in locked, item_status=lambda i: "na" if i == "PLATFORM-01" else "pending",
                          schedule=vt.schedule, debounce=2.0)
        router.set_bindings({"probe": {("RESILIENCE-10", "hook.probe")}})
        router.bind("custom", "STORAGE-01", "hook.observe")
        router.bind("custom", "STORAGE-01", "hook.extra")
        router.bind("custom", "AUTH-02", "hook.observe")
        router.bind("custom", "PLATFORM-01", "hook.observe")
        assert router.items_for("custom") == {"STORAGE-01", "AUTH-02", "PLATFORM-01"}
        finding = P.HookEvent(seq=1, ts=1, script="custom", kind="finding", status="fail", summary="s")
        assert router.on_event(finding, header_items=["STORAGE-01", "AUTH-02", "PLATFORM-01", "CODE-01"]) == ["STORAGE-01"]
        assert ("warn", "잠금 항목 AUTH-02 → 후킹 관측은 버퍼에만 축적, 판정 미변경") in logs
        assert any(m.startswith("미연결 항목 CODE-01 (custom)") for _lv, m in logs)
        verdict = P.HookEvent(seq=2, ts=1, script="custom", kind="verdict", status="review", summary="v", item="STORAGE-01")
        router.on_event(verdict)
        assert router.on_event(P.HookEvent(seq=3, ts=1, script="custom", kind="evidence", api="a", args=[])) == []
        await vt.advance(1.0)
        assert triggers == []                                  # 디바운스 2초
        await vt.advance(1.5)
        assert triggers == [("STORAGE-01", {"hook.observe", "hook.extra"}, "hook")]
        router.on_event(finding, header_items=["STORAGE-01"])
        router.on_event(finding, header_items=["AUTH-02", "CODE-01"])
        assert len(logs) == 2                                  # 잠금·미연결 로그는 1회
        router.reset_item("STORAGE-01")
        await vt.advance(3.0)
        assert len(triggers) == 1                              # reset 으로 대기 트리거 취소
        router.on_event(finding, header_items=["STORAGE-01"])
        fired = router.session_end()
        assert fired == ["RESILIENCE-10", "STORAGE-01"] and triggers[-2:] == [("RESILIENCE-10", {"hook.probe"}, "hook-end"),
                                                                              ("STORAGE-01", {"hook.observe", "hook.extra"}, "hook-end")]
        await vt.advance(3.0)
        assert len(triggers) == 3                              # 종료 시 디바운스 대기분은 비워진다
        no_loop_router = P.Router(trigger=lambda i, n, b: triggers.append((i, set(n), b)), log=lambda m, lv="warn": None, debounce=0)
        no_loop_router.bind("s", "CRYPTO-01", "hook.observe")
        assert no_loop_router.bound_items() == {"CRYPTO-01": {"hook.observe"}}
    asyncio.run(main())


# ---------------------------------------------------------------------------- 수정 회귀 (FIX-hooks: M4·M5·M6·L6·SEC-01·SEC-05·SEC-11·SEC-15·H2·H3)

IDEMPOTENCE_SAMPLES = [
    "password=<masked:9>", "Authorization: Bearer <masked:40>", "access_token=<masked:120>", "k:3f9a1c77e2b04d10",
    "token=Bearer abcdefghijklmnopqrstuvwxyz", "login request user=demo_user password=hunter2", "mail alice@example.com x",
    "card 1234-5678-9012-3456 and 4111111111111111", "tel 010-1234-5678", "idfa 6F9619FF-8B86-D011-B42D-00C04FC964FF",
    "session=8f14e45fceea167a5a36dedd4bea2543; path=/", "cookie: JSESSIONID=A1B2C3D4E5F6", "otp=482913 pin: 1234",
    "pwd=a;b&pin=<masked:4>x", "user <marker:1> token Bearer abcdefghijklmnopqrstuvwxyz0123", "{\"auth_token\":\"Zx9TfQ2pL7mN4vB8kQ\"}",
    "<string name=\"auth_token\">Zx9TfQ2pL7mN4vB8kQ</string>", "<int name=\"pin\" value=\"1234\" />", "rrn 900101-1234567",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc", "abc<masked:5>def password=x<masked:3>y",
]


@pytest.mark.parametrize("text", IDEMPOTENCE_SAMPLES)
def test_mask_text_is_idempotent_and_keeps_existing_placeholders(text):
    once = P.mask_text(text, ["demo_user"])
    assert P.mask_text(once, ["demo_user"]) == once
    for token in re.findall(r"<(?:masked|marker):\d+>", text):          # 이미 있던 자리표시자는 N 그대로 남는다
        assert token in once or token.startswith("<marker"), (text, once)


def test_mask_text_review_examples_no_longer_drift():
    assert P.mask_text("x password=<masked:9>") == "x password=<masked:9>"
    assert P.mask_text("Authorization: Bearer <masked:40>") == "Authorization: Bearer <masked:40>"
    assert P.mask_text("access_token=<masked:120>") == "access_token=<masked:120>"
    # 해시 식별자: sha256: 접두는 16진 16자여도 ANDROID_ID 로 보지 않는다 (crypto_params 키 식별자·프로브 해시), 맨 16진 16자는 그대로 가린다
    assert P.mask_text("k:sha256:3f9a1c77e2b0") == "k:sha256:3f9a1c77e2b0" and P.mask_text("sha256:9c1185a5c5e9abcd") == "sha256:9c1185a5c5e9abcd"
    assert P.mask_text("android_id 9774d56d682e549c") == "android_id <masked:16>"
    # 순수 ObjC 메서드 식별자는 코드 위치 (password:persistence: 셀렉터 훼손 없음)
    assert P.mask_text("-[NSURLCredential initWithUser:password:persistence:]") == "-[NSURLCredential initWithUser:password:persistence:]"
    assert P.mask_text("-[NSHTTPCookieStorage setCookie:]") == "-[NSHTTPCookieStorage setCookie:]"
    # 마커 값이 자리표시자 문자열과 겹쳐도 자리표시자를 훼손하지 않는다
    assert P.mask_text("<masked:9> mark", ["mark", "masked"]) == "<masked:9> <marker:1>"


def test_secret_key_value_forms_are_masked_but_observation_labels_are_kept():
    masked = P.mask_text("session=8f14e45fceea167a5a36dedd4bea2543 otp=482913 pin: 1234 cookie: JSESSIONID=A1B2C3D4E5F6 auth=Zx9TfQ2pL7mN4vB8")
    assert masked == "session=<masked:32> otp=<masked:6> pin: <masked:4> cookie: <masked:23> auth=<masked:16>"
    assert P.mask_text("x-session-id: abc userToken=abc auth_token=xyz JSESSIONID=abc123 user_pw=hunter2") == \
        "x-session-id: <masked:3> userToken=<masked:3> auth_token=<masked:3> JSESSIONID=<masked:6> user_pw=<masked:7>"
    assert P.mask_text("url?a=1&pin=1234&b=2") == "url?a=1&pin=<masked:4>&b=2"
    for label in ("authenticators=BIOMETRIC_STRONG", "pins=3", "tokenID=com.apple.setoken", "authHeaders=Authorization,Cookie",
                  "author=John", "options=x", "mapping=1", "spinner=2", "inside=3"):
        assert P.mask_text(label) == label, label
    xml = '<map><string name="auth_token">Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u</string><string name="user_id">demo_user</string><int name="pin" value="1234" /></map>'
    assert P.mask_text(xml) == ('<map><string name="auth_token"><masked:28></string><string name="user_id">demo_user</string>'
                                '<int name="pin" value="<masked:4>" /></map>')


def test_mask_event_masks_plaintext_sensitive_key_value_pairs():
    ev = P.HookEvent(seq=0, ts=1, script="storage_writes_android", kind="evidence", api="putString", args=["auth_token", "Zx9TfQ2pL7mN4vB8kQ"],
                     tags=["prefs-write", "plaintext", "plaintext-sensitive"])
    assert P.mask_event(ev).args == ["auth_token", "<masked:18>"]
    plain = P.HookEvent(seq=0, ts=1, script="s", kind="evidence", api="putString", args=["auth_token", "Zx9TfQ2pL7mN4vB8kQ"], tags=["prefs-write"])
    assert P.mask_event(plain).args == ["auth_token", "Zx9TfQ2pL7mN4vB8kQ"]          # 쌍 규칙은 plaintext-sensitive 관측에만
    other = P.HookEvent(seq=0, ts=1, script="s", kind="evidence", api="putString", args=["user_id", "demo_user"], tags=["plaintext-sensitive"])
    assert P.mask_event(other).args == ["user_id", "demo_user"]
    again = P.mask_event(P.HookEvent(**{**ev.to_dict()}))
    assert again.args == ["auth_token", "<masked:18>"]


def test_mask_event_covers_module_mime_name_extra_keys_and_numbers():
    parsed = P.parse_message("x", {"type": "send", "payload": {
        "schema": P.SCHEMA, "kind": "evidence", "script": "x", "seq": 1, "ts": 1, "tid": 1, "api": "open", "args": ["k"],
        "module": "/data/user/0/com.app/files/kim.minsu@example.com.db",
        "extra": {"kim.minsu@example.com": "owner", "card": 4111111111111111, "nested": {"phone": 1012345678, "n": 5, "flag": True},
                  "ratio": 0.5}}}).event
    ev = P.mask_event(parsed)
    assert "kim.minsu" not in json.dumps(ev.to_dict(), ensure_ascii=False)
    assert ev.module.startswith("/data/user/0/com.app/files/<masked:")
    assert ev.extra["card"] == "<masked:16>" and ev.extra["nested"] == {"phone": "<masked:10>", "n": 5, "flag": True} and ev.extra["ratio"] == 0.5
    assert all(not k.startswith("kim") for k in ev.extra)
    f = P.parse_message("x", {"type": "send", "payload": {"schema": P.SCHEMA, "kind": "file", "script": "x", "seq": 2, "ts": 1, "tid": 1,
                                                          "name": "01012345678.txt", "mime": "text/plain; owner=kim.minsu@example.com",
                                                          "extra": {"text": "x"}}}, None).event
    P.mask_event(f)
    assert f.mime == "text/plain; owner=<masked:21>" and f.name == "<masked:11>.txt"


def test_legacy_payload_keeps_one_kib_after_masking():
    parsed = P.parse_message("x", {"type": "send", "payload": {"k": "v" * 900}}, None)
    assert parsed.kind == "legacy" and len(parsed.event.args[0]) == 909
    assert len(P.mask_event(parsed.event).args[0]) == 909                 # LEGACY_LEN (1 KiB), ARG_LEN(512) 로 자르지 않는다
    long = P.parse_message("x", {"type": "send", "payload": {"k": "v" * 5000}}, None).event
    assert len(P.mask_event(long).args[0]) == P.LEGACY_LEN
    normal = P.HookEvent(seq=0, ts=1, script="x", kind="evidence", api="a", args=["v" * 900])
    assert len(P.mask_event(normal).args[0]) == P.ARG_LEN


def test_bufferset_readers_survive_concurrent_inserts_of_new_scripts_and_verdicts():
    bs = P.BufferSet(50)
    errors: list[str] = []
    stop = threading.Event()

    def reader() -> None:
        while not stop.is_set():
            try:
                bs.total_events(); bs.has_events(); bs.app_events(); bs.counts(); bs.dropped(); bs.get(1)
                bs.verdicts_for([f"s{i}" for i in range(0, 400, 7)]); bs.events(None, limit=10)
            except RuntimeError as e:
                errors.append(str(e))
                return

    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    threads = [threading.Thread(target=reader) for _ in range(2)]
    try:
        for t in threads:
            t.start()
        for i in range(3000):
            bs.add(P.HookEvent(seq=0, ts=1.0, script=f"s{i % 400}", kind="verdict", item="STORAGE-01", status="fail", summary="x → y"))
            bs.add(P.HookEvent(seq=0, ts=1.0, script=f"n{i}", kind="evidence", api="a", args=[str(i)]))
    finally:
        stop.set()
        for t in threads:
            t.join()
        sys.setswitchinterval(old)
    assert errors == [] and len(bs.verdicts_for([f"s{i}" for i in range(400)])) == 400


def test_app_events_count_only_app_originated_kinds_and_note_dropped():
    bs = P.BufferSet(10)
    bs.add(P.HookEvent(seq=0, ts=1, script="a", kind="hello", msg="Frida 17"))
    bs.add(P.HookEvent(seq=0, ts=1, script="a", kind="progress", extra={"phase": "hooked"}))
    bs.add(P.HookEvent(seq=0, ts=1, script="a", kind="log", level="info", msg="m"))
    assert bs.total_events() == 3 and bs.app_events() == 0
    bs.add(P.HookEvent(seq=0, ts=1, script="b", kind="evidence", api="x", args=["1"]))
    bs.add(P.HookEvent(seq=0, ts=2, script="b", kind="evidence", api="x", args=["1"]))
    bs.add(P.HookEvent(seq=0, ts=1, script="c", kind="finding", status="fail", summary="s → t"))
    bs.add(P.HookEvent(seq=0, ts=1, script="c", kind="verdict", item="STORAGE-01", status="pass", summary="s → t"))
    assert bs.app_events() == 4 and [e.seq for e in bs.stored()] == sorted(e.seq for e in bs.stored())
    bs.note_dropped("b", 3)
    assert bs.dropped(["b"]) == 3 and bs.counts(["b"])["dropped"] == 3


def test_unique_session_ids_validation_and_session_dir(tmp_path):
    ts = 1_700_000_000.0
    base = P.session_id_for(4242, ts)
    (tmp_path / "hooks" / base).mkdir(parents=True)
    second = P.unique_session_id(tmp_path, 4242, ts)
    assert second == base + "-2" and P.unique_session_id(tmp_path, 4242, ts, taken=[second]) == base + "-3"
    assert P.unique_session_id(None, 7, ts) == P.session_id_for(7, ts)
    assert P.is_session_id(base) and P.is_session_id(second) and not P.is_session_id("hk-nope")
    for bad in ("../outside/planted", "/abs/hk-20231114-200000-1", "hk-20231114-200000-1/../x", "", None, 5):
        assert not P.is_session_id(bad) and P.session_dir(tmp_path, bad) is None
    assert P.session_dir(tmp_path, base) == (tmp_path / "hooks" / base).resolve() and P.session_dir(None, base) is None


def test_rate_gate_token_bucket():
    gate = P.RateGate(10)
    assert sum(gate.allow("a", 0.0) for _ in range(40)) == 20             # 순간 허용량 = 2 × rate
    assert sum(gate.allow("b", 0.0) for _ in range(5)) == 5                 # 스크립트별 버킷
    assert sum(gate.allow("a", 1.0) for _ in range(40)) == 10               # 1초 뒤 rate 만큼 회복
    gate.reset()
    assert gate.allow("a", 1.0)


def test_session_writer_caps_jsonl_log_and_files_once(tmp_path):
    clock = FakeClock()
    w = P.SessionWriter(tmp_path, "hk-20231114-200000-1", monotonic=clock.monotonic, max_bytes=600, files_max_bytes=10)
    capped: list[str] = []
    w.on_cap = capped.append
    for i in range(30):
        w.append(P.HookEvent(seq=i + 1, ts=1, script="s", kind="evidence", api="a", args=[f"v{i}"]))
    w.flush(force=True)
    for i in range(30):
        w.log_line("s", "info", "x" * 40, 1.0)
    jsonl = tmp_path / "hooks" / "hk-20231114-200000-1" / "s.jsonl"
    log = tmp_path / "hooks" / "hk-20231114-200000-1" / "s.log"
    assert jsonl.stat().st_size <= 600 and log.stat().st_size <= 600 and capped.count("s.jsonl") == 1 and capped.count("s.log") == 1
    assert all(json.loads(line)["kind"] == "evidence" for line in jsonl.read_text(encoding="utf-8").splitlines())
    ev = P.HookEvent(seq=99, ts=1, script="s", kind="file", name="a.bin", mime="application/octet-stream")
    assert w.save_file(ev, b"12345678", max_bytes=100) is not None and w.save_file(ev, b"12345", max_bytes=100) is None
    assert capped.count("files") == 1
    assert w.has_jsonl("s") and not w.has_jsonl("other")


def test_replay_resets_session_counts_duplicates_and_reports_per_script(tmp_path):
    d = tmp_path / "hooks" / "hk-20231114-200000-1"
    d.mkdir(parents=True)
    rows = [P.HookEvent(seq=4, ts=10, script="s", kind="evidence", api="a", args=["1"], count=3, session="hk-20231114-200000-1"),
            P.HookEvent(seq=5, ts=11, script="s", kind="evidence", api="a", args=["1"], count=2, session="hk-20231114-200000-1"),
            P.HookEvent(seq=6, ts=12, script="s", kind="evidence", api="b", args=["k:3f9a1c77e2b04d10"], session="hk-20231114-200000-1")]
    (d / "s.jsonl").write_text("\n".join(json.dumps(r.to_dict()) for r in rows) + "\n", encoding="utf-8")
    bs = P.BufferSet(10)
    live = bs.add(P.HookEvent(seq=0, ts=1, script="s", kind="evidence", api="b", args=["k:<masked:16>"]), session="hk-live")[0]
    result = P.replay_session(d, bs, new_session=None)
    stored = {e.api: e for e in bs.stored()}
    assert result["events"] == 1 and result["per_script"] == {"s": 1} and sorted(result["merged_seqs"]) == sorted([stored["a"].seq, live.seq])
    assert stored["a"].count == 5 and stored["a"].session is None and stored["a"].restored        # 같은 키 2줄 → count 합
    assert stored["b"] is live and live.count == 2                                                 # 마스킹이 멱등이라 라이브 이벤트와 병합


def test_session_writer_count_line_records_merged_counts_for_replay(tmp_path):
    clock = FakeClock()
    w = P.SessionWriter(tmp_path, "hk-20231114-200000-1", monotonic=clock.monotonic)
    ev = P.HookEvent(seq=3, ts=1, script="s", kind="evidence", api="a", args=["1"], count=7, last_ts=9)
    w.append(ev)
    w.count_line(ev)                                  # 병합 가져오기처럼 count 가 한 번에 늘어난 경우 즉시 기록
    w.close()
    rows = [json.loads(line) for line in (tmp_path / "hooks" / "hk-20231114-200000-1" / "s.jsonl").read_text(encoding="utf-8").splitlines()]
    assert rows[-1] == {"kind": "evidence_count", "ref": 3, "count": 7, "last_ts": 9}
    bs = P.BufferSet(10)
    P.replay_session(tmp_path / "hooks" / "hk-20231114-200000-1", bs)
    assert bs.stored()[0].count == 7


def test_script_resource_name_gives_the_designed_virtual_path():
    from xraygun.hooks.bridges import VIRTUAL_PATH_PREFIX, script_resource_name
    assert script_resource_name("crypto_params_android") == "xraygun/crypto_params_android"
    assert "/" + script_resource_name("x") + ".js" == VIRTUAL_PATH_PREFIX + "x.js" == "/xraygun/x.js"


# ---------------------------------------------------------------------------- SEC-09 (JWT 전체 마스킹) · SEC-12/13 (제어 문자 표기)

JWT_H = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
JWT_C = "eyJzdWIiOiJ1c2VyMTIzIiwiZXhwIjoxOTk5OTk5OTk5fQ"
JWT_S = "Xk3p9QmZr2VbTn8LwYc4HdJfA1sGuKeP0oIqRtUvWxE"
JWT = f"{JWT_H}.{JWT_C}.{JWT_S}"


@pytest.mark.parametrize("text", [JWT, f"token={JWT}", f"Bearer {JWT}", json.dumps({"jwt": JWT}), f"prefix {JWT} suffix", f"id_token={JWT}&x=1",
                                  f"Authorization: Bearer {JWT}", f"[{JWT}, {JWT}]"])
def test_jwt_is_masked_whole_in_every_position(text):
    """SEC-09: 맨 JWT, key=value, Bearer, JSON 본문, 문장 가운데 어디서든 헤더·클레임·서명이 한 구간으로 가려진다 (서명 조각이 남지 않음, 멱등)."""
    out = P.mask_text(text)
    assert JWT_S not in out and JWT_C not in out and JWT_H not in out and "eyJ" not in out, out
    assert f"<masked:{len(JWT)}>" in out, out
    assert P.mask_text(out) == out
    ev = parse("evidence", api="okhttp3.Request$Builder.header", args=["X-Id-Token", text], ret=text).event
    masked = P.mask_event(ev)
    assert JWT_S not in json.dumps(masked.to_dict()) and masked.ret == out


def test_jwe_and_partially_masked_jws_are_masked_whole_and_non_json_eyj_falls_back_to_the_pattern():
    header = base64.urlsafe_b64encode(json.dumps({"alg": "RSA-OAEP", "enc": "A256GCM"}).encode()).rstrip(b"=").decode()
    jwe = f"{header}.{'k' * 24}.{'i' * 16}.{'c' * 40}.{'t' * 22}"
    assert P.mask_text(f"ct={jwe}") == f"ct=<masked:{len(jwe)}>"
    partial = f"{JWT_H}.{JWT_C}.<masked:{len(JWT_S)}>"                      # 애드온 partial 형태 → 전체 길이 하나로 합친다
    assert P.mask_text(partial) == f"<masked:{len(JWT)}>"
    odd = "eyJnotjsonAAAA.payloadpayloadpayload.sig"                        # 헤더가 JSON 이 아님 → 공용 JWT 패턴(헤더.클레임[.서명])이 통째로 가린다
    assert P.mask_text(odd) == f"<masked:{len(odd)}>"
    assert any(desc == "JWT" for _rx, desc in P.MASK_PATTERNS)
    rx = next(rx for rx, desc in P.MASK_PATTERNS if desc == "JWT")
    assert rx.fullmatch(JWT) is not None and rx.fullmatch(f"{JWT_H}.{JWT_C}") is not None  # 서명 유무와 무관하게 전체 일치


def test_control_characters_are_escaped_at_ingestion_but_newlines_and_tabs_stay():
    """SEC-12/13: 앱이 보낸 문자열의 제어 문자(C0·DEL·C1)·양방향 서식 문자는 저장 전에 표기로 바뀌고 줄바꿈·탭은 남는다 (jsonl·UI·단말 보호, 멱등)."""
    assert P.mask_text("a\x1b[31mb\u202ec\x9bd\x7fe") == "a\\x1b[31mb\\u202ec\\x9bd\\x7fe"
    assert P.mask_text("line1\nline2\tx\r\n") == "line1\nline2\tx\r\n"        # 줄 구조(LF·CR·탭)는 저장 단계에서 보존
    assert P.mask_text(P.mask_text("x\x00y")) == "x\\x00y"
    ev = parse("evidence", api="x\x1by", args=["v\x00w", "pw=hunter2\x1b[0m"], ret="r\u2066s", backtrace=["f\x1b[2Jrame"],
               extra={"note": "n\x9bo", "evidence": ["e\x7fv"]}).event
    masked = P.mask_event(ev)
    assert masked.api == "x\\x1by" and masked.args[0] == "v\\x00w" and masked.ret == "r\\u2066s" and masked.backtrace == ["f\\x1b[2Jrame"]
    assert masked.args[1].startswith("pw=<masked:") and "\x1b" not in masked.args[1]
    assert masked.extra["note"] == "n\\x9bo" and masked.extra["evidence"] == ["e\\x7fv"]
    assert not CONTROL_CHARS_RX.search(json.dumps(masked.to_dict(), ensure_ascii=False))


# ---------------------------------------------------------------------------- gap-hunt r1: SEC-G2/G3/G5/G6/G8/G9 · D5/D6/D7/D8/D11

def _msg(kind: str, **fields):
    return {"type": "send", "payload": dict({"schema": P.SCHEMA, "kind": kind, "ts": 1.7e12}, **fields)}


def test_lone_surrogates_are_escaped_at_ingestion_and_never_kill_the_writer(tmp_path):
    """SEC-G2: Java/ObjC 문자열의 짝 없는 서로게이트(frida 가 그대로 전달)는 \\uNNNN 표기로 저장된다 → 중복 키 해시·jsonl 기록·WS 직렬화가
    실패하지 않고 관측(민감 putString)이 사라지지 않는다. log 종류도 같은 flush 를 깨뜨리지 않는다."""
    w = P.SessionWriter(tmp_path, "hk-20261117-000000-1")
    bufs = P.BufferSet(100)
    benign = P.parse_message("obs_a", _msg("evidence", api="android.util.Log.d", args=["t", "benign"], tags=["log"])).event
    hostile = P.parse_message("obs_b", _msg("evidence", api="android.app.SharedPreferencesImpl$EditorImpl.putString",
                                            args=["auth_token", "\udce9SECRET-VALUE-1234"], tags=["prefs-write", "plaintext-sensitive"])).event
    log = P.parse_message("obs_b", _msg("log", level="warn", msg="app log \udce9 with surrogate")).event
    assert P.dedupe_key(hostile)                                           # 마스킹 전 이벤트도 해시 가능 (surrogatepass)
    for ev in (benign, hostile, log):
        P.mask_event(ev)
        stored, _ = bufs.add(ev, session=w.session_id)
        w.append(stored)
        json.dumps(stored.to_dict(), ensure_ascii=False).encode("utf-8")       # WS/REST 직렬화 경로
    assert hostile.args == ["auth_token", "<masked:23>"] and log.msg == "app log \\udce9 with surrogate"   # 표기(6자) 뒤 마스킹
    w.log_line("obs_b", "warn", log.msg, log.ts)
    w.close()
    root = tmp_path / "hooks" / "hk-20261117-000000-1"
    assert (root / "obs_a.jsonl").is_file() and (root / "obs_b.jsonl").is_file()
    rows = [json.loads(line) for line in (root / "obs_b.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [r["kind"] for r in rows] == ["evidence", "log"] and "SECRET-VALUE" not in (root / "obs_b.jsonl").read_text(encoding="utf-8")
    assert "\\udce9" in (root / "obs_b.log").read_text(encoding="utf-8")
    assert P.mask_text("caf\udce9 \x01") == "caf\\udce9 \\x01"
    assert P.mask_event(P.HookEvent(seq=0, ts=1, script="s", kind="evidence", api="a", args=[], backtrace=["at x\udc00y"])).backtrace == ["at x\\udc00y"]


@pytest.mark.parametrize("label,text", [
    ("letters", "A" * 200000), ("hex", "0123456789abcdef" * 12500), ("base64url", "Ab-_" * 50000), ("eyJ-repeated", "eyJ" * 70000),
    ("eyJ-dots", "eyJ." * 50000), ("at-runs", "@a" * 100000), ("secret-keys", "password=" * 20000), ("xml", '<string name="' + "a" * 100000 + '">x</string>'),
])
def test_mask_text_is_linear_on_long_runs_and_hostile_tokens(label, text):
    """SEC-G3: 이메일·JWT 패턴이 긴 영숫자·16진·base64url 문자열을 시작 위치마다 다시 훑지 않는다 (200k 문자가 34초 → 0.1초 미만)."""
    import time as _time
    started = _time.perf_counter()
    out = P.mask_text(text)
    elapsed = _time.perf_counter() - started
    assert elapsed < 1.0, (label, elapsed)
    assert isinstance(out, str) and len(out) >= 1


def test_jwts_are_still_masked_whole_after_the_fast_patterns():
    token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"
    for text in (token, f"tok={token} end", f"Bearer {token}", f"<masked:3>{token}", f'{{"jwt": "{token}"}}'):
        masked = P.mask_text(text)
        assert "eyJ" not in masked and f"<masked:{len(token)}>" in masked, text
    assert P.mask_text("AAAAeyJub3RhanNvbg.AAAAAAAAAAAA") == "AAAAeyJub3RhanNvbg.AAAAAAAAAAAA"   # 영숫자 run 한가운데의 eyJ 는 토큰 시작이 아니다


@pytest.mark.parametrize("text,expected", [
    ("alice@demo.test", "<marker:1>"), ("alice%40demo.test", "<marker:1>"), ("email=alice%40demo.test&x=1", "email=<marker:1>&x=1"),
    ("alice\\u0040demo.test", "<marker:1>"), ('{"e":"alice\\u0040demo.test"}', '{"e":"<marker:1>"}'), ("YWxpY2VAZGVtby50ZXN0", "<marker:1>"),
    ("eyJlbWFpbCI6ImFsaWNlQGRlbW8udGVzdCJ9", "<marker:1>"), ("ALICE@DEMO.TEST", "<marker:1>"),
    ("010-1234-5678", "<marker:2>"), ("010 1234 5678", "<marker:2>"), ("01012345678", "<marker:2>"), ("+82-10-1234-5678", "<marker:2>"),
    ("+82 10 1234 5678", "<marker:2>"), ("tel:0101234-5678", "tel:<marker:2>"),
])
def test_marker_values_are_replaced_in_encoded_and_phone_variants(text, expected):
    """SEC-G5: flows 와 같은 규칙으로 퍼센트 인코딩·JSON 이스케이프·base64·전화번호 구분자/+82 변형도 <marker:k> 로 바꾼다."""
    markers = ["alice@demo.test", "010-1234-5678"]
    assert P.mask_text(text, markers) == expected
    assert P.mask_text(P.mask_text(text, markers), markers) == expected          # 멱등


def test_marker_variants_do_not_match_other_values_or_placeholders():
    markers = ["alice@demo.test", "010-1234-5678"]
    assert P.mask_text("bob@demo.test", markers) == "<masked:13>" and "<marker" not in P.mask_text("bob@demo.test", markers)
    assert P.mask_text("010-1234-5679", markers) == "<masked:13>" and P.mask_text("x010-1234-56789", markers) == "x<marker:2>9"
    assert P.mask_text("<marker:1> and <masked:4>", markers) == "<marker:1> and <masked:4>"
    assert P.mask_text("YWxpY2VAZGVtby50ZXN0", ["bob@demo.test"]) == "YWxpY2VAZGVtby50ZXN0"      # 다른 마커의 base64 는 그대로


def test_log_line_writes_exactly_one_line_per_message(tmp_path):
    """SEC-G6: 앱 로그 메시지의 줄바꿈은 \\n·\\r 표기로 바뀌어 <script>.log 에 위조 시각·수준 줄을 끼워 넣지 못한다."""
    w = P.SessionWriter(tmp_path, "hk-20261117-000000-2")
    ev = P.parse_message("logging_android", _msg("log", level="info", msg="benign line\n[2026-11-17T00:00:00+00:00] error: forged line by app\r\nx")).event
    P.mask_event(ev)
    w.log_line("logging_android", ev.level, ev.msg, ev.ts)
    w.log_line("logging_android", "warn", "second", ev.ts)
    lines = (tmp_path / "hooks" / "hk-20261117-000000-2" / "logging_android.log").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2 and lines[0].endswith("info: benign line\\n[2026-11-17T00:00:00+00:00] error: forged line by app\\nx")
    assert lines[1].endswith("warn: second")


def test_parse_message_clamps_timestamps_and_iso_never_overflows(tmp_path):
    """SEC-G8: ts 는 0 .. 수신 시각+1일 창 밖이면 호스트 시각으로 대체되고, _iso/log_line 은 어떤 값에도 예외를 내지 않는다."""
    now_ms = 1.7e12
    for bad in (1e300, -5.0, float("nan"), float("inf"), now_ms + P.TS_FUTURE_SLACK_MS + 1):
        ev = P.parse_message("s", _msg("log", level="info", msg="hi", ts=bad), now_ms=now_ms).event
        assert ev.ts == now_ms, bad
    ok = P.parse_message("s", _msg("evidence", api="a", args=[], ts=now_ms + 1000), now_ms=now_ms).event
    assert ok.ts == now_ms + 1000
    w = P.SessionWriter(tmp_path, "hk-20261117-000000-3")
    w.log_line("s", "info", "hi", 1e300)                                    # 예외 없음 (호스트 시각으로 기록)
    assert P._iso(1e300)[:2] == "20" and (tmp_path / "hooks" / "hk-20261117-000000-3" / "s.log").read_text(encoding="utf-8").count("\n") == 1


def test_save_crash_masks_summary_and_report(tmp_path):
    """SEC-G9: 크래시 보고(레지스터·메모리 덤프)도 다른 증적과 같은 마스킹 규칙으로 저장된다."""
    w = P.SessionWriter(tmp_path, "hk-20261117-000000-4")
    rel = w.save_crash("signal 11 near token=Zx9TfQ2pL7mN4vB8kQ", "x0 0x1234 Authorization: Bearer abcdefabcdef1234567890 user alice@demo.test\n" + "A" * 50000,
                       1.7e9, markers=["alice@demo.test"])
    text = (tmp_path / rel).read_text(encoding="utf-8")
    assert "Zx9TfQ2pL7mN4vB8kQ" not in text and "abcdefabcdef1234567890" not in text and "alice@demo.test" not in text
    assert "summary: signal 11 near token=<masked:18>" in text and "Bearer <masked:22>" in text and "<marker:1>" in text


def test_merged_counts_are_flushed_on_close_and_periodically(tmp_path):
    """D5: 100 단위 사이의 병합 count 도 flush_counts()/close() 가 evidence_count 줄로 남겨 복원 뒤 count 가 깎이지 않는다."""
    clock = FakeClock()
    w = P.SessionWriter(tmp_path, "hk-20261117-000000-5", monotonic=clock.monotonic)
    bs = P.BufferSet(100)
    first = None
    for i in range(99):
        ev = P.HookEvent(seq=0, ts=1 + i, script="s", kind="evidence", api="putString", args=["k", "v"])
        stored, merged = bs.add(ev, session=w.session_id)
        if merged:
            w.count_update(stored)
        else:
            first = stored
            w.append(stored)
        if i == 9:
            w.flush_counts()                                            # 주기 flush: 그 시점 count(10) 기록
    jsonl = tmp_path / "hooks" / "hk-20261117-000000-5" / "s.jsonl"
    w.flush(force=True)
    mid = [json.loads(l) for l in jsonl.read_text(encoding="utf-8").splitlines() if '"evidence_count"' in l]
    assert mid == [{"kind": "evidence_count", "ref": first.seq, "count": 10, "last_ts": 10}]
    w.flush_counts()
    w.flush_counts()                                                    # 변화 없음 → 추가 줄 없음
    w.close()
    rows = [json.loads(l) for l in jsonl.read_text(encoding="utf-8").splitlines() if '"evidence_count"' in l]
    assert [r["count"] for r in rows] == [10, 99] and rows[-1]["last_ts"] == 99
    bs2 = P.BufferSet(100)
    P.replay_session(jsonl.parent, bs2)
    assert bs2.stored()[0].count == 99 and bs2.stored()[0].last_ts == 99


def test_eviction_is_counted_apart_from_real_drops():
    """D6: 링 버퍼 밖으로 밀린 이벤트(jsonl 보존)는 evicted, 수집 상한·스크립트 측 폐기만 dropped."""
    bs = P.BufferSet(5)
    for i in range(12):
        bs.add(P.HookEvent(seq=0, ts=i, script="s", kind="evidence", api="a", args=[str(i)]))
    counts = bs.counts()
    assert counts["evicted"] == 7 and counts["dropped"] == 0 and bs.evicted() == 7 and bs.dropped() == 0 and len(bs.events()) == 5
    bs.note_dropped("s", 3)
    bs.add(P.HookEvent(seq=0, ts=99, script="s", kind="evidence", api="a", args=["x"], extra={"dropped": 2}))
    counts = bs.counts()
    assert counts["dropped"] == 5 and bs.dropped(["s"]) == 5 and counts["evicted"] == 8
    assert "evicted" in P.COUNT_KEYS


def test_replay_streams_only_the_buffer_tail_and_applies_recorded_counts(tmp_path):
    """D7: 긴 jsonl 은 줄 단위로 읽고 스크립트별 마지막 max_events 줄만 해석한다 (앞 줄은 어차피 링에서 밀린다); evidence_count 는 파일
    전체에서 모아 적용한다."""
    d = tmp_path / "hooks" / "hk-20261117-000000-6"
    d.mkdir(parents=True)
    lines = []
    for i in range(1, 1201):
        lines.append(json.dumps(P.HookEvent(seq=i, ts=i, script="s", kind="evidence", api="a", args=[f"v{i}"], session="hk-20261117-000000-6").to_dict()))
        if i == 1150:
            lines.append(json.dumps({"kind": "evidence_count", "ref": 1150, "count": 7, "last_ts": 5000}))
    lines.append(json.dumps({"kind": "evidence_count", "ref": 1150, "count": 42, "last_ts": 6000}))     # 마지막 기록이 이긴다
    lines.append(json.dumps({"kind": "evidence_count", "ref": 3, "count": 9, "last_ts": 6000}))         # 꼬리 밖의 이벤트 → 무시
    (d / "s.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    bs = P.BufferSet(100)
    result = P.replay_session(d, bs)
    stored = bs.stored()
    assert result["events"] == 100 and [e.args[0] for e in stored] == [f"v{i}" for i in range(1101, 1201)]
    merged = next(e for e in stored if e.args == ["v1150"])
    assert merged.count == 42 and merged.last_ts == 6000 and all(e.restored for e in stored) and bs.counts()["restored"] == 100
    assert bs.evicted() == 0                                                            # 꼬리만 추가 → 복원 자체가 밀어내지 않는다


def test_snapshot_reuses_copies_until_the_buffer_changes_and_copies_are_detached():
    """D8: 바뀌지 않은 버퍼의 스냅샷은 같은 사본을 돌려주고(수십 개 주기 플러그인이 매번 복사하지 않음), 사본은 라이브 병합의 영향을 받지 않는다."""
    bs = P.BufferSet(50)
    for i in range(20):
        bs.add(P.HookEvent(seq=0, ts=i, script="s", kind="evidence", api="a", args=[str(i)], extra={"note": "n", "evidence": ["e"]}))
    first = bs.events(["s"], limit=10**9)
    again = bs.events(["s"], limit=10**9)
    assert [id(e) for e in first] == [id(e) for e in again] and all(a is not b for a, b in zip(first, bs.stored()))
    live, merged = bs.add(P.HookEvent(seq=0, ts=99, script="s", kind="evidence", api="a", args=["3"], tags=["new-tag"]))
    assert merged and live.tags == ["new-tag"] and first[3].tags == [] and first[3].count == 1 and first[3].extra["evidence"] == ["e"]
    third = bs.events(["s"], limit=10**9)
    assert third[3] is not first[3] and third[3].count == 2 and third[3].tags == ["new-tag"]
    third[3].extra["evidence"].append("mutation")                            # 사본 변경은 저장 이벤트에 닿지 않는다
    assert bs.stored()[3].extra["evidence"] == ["e"] and bs.get(4).extra["evidence"] == ["e"]
    assert [e.seq for e in bs.events(["s"], since_seq=18)] == [19, 20] and [e.seq for e in bs.events(kinds=("log",))] == []


def test_snapshot_of_a_full_ring_is_fast_enough_for_periodic_plugins():
    bs = P.BufferSet(5000)
    for i in range(5000):
        bs.add(P.HookEvent(seq=0, ts=i, script="s", kind="evidence", api=f"api{i % 7}", args=[f"v{i}"], tags=["t"], backtrace=["f1", "f2"],
                           extra={"note": "n"}))
    import time as _time
    started = _time.perf_counter()
    bs.events(["s"], limit=10**9)
    fresh = _time.perf_counter() - started
    started = _time.perf_counter()
    for _ in range(20):
        bs.events(["s"], limit=10**9)
    cached = (_time.perf_counter() - started) / 20
    assert fresh < 0.5 and cached < fresh / 2, (fresh, cached)


def test_live_merge_into_a_restored_event_clears_the_restored_flag():
    """D11: 복원 이벤트에 이 세션의 관측이 병합되면 '복원' 표시가 걷히고 복원분 count 는 extra.restored_count 에 남는다."""
    bs = P.BufferSet(10)
    restored = P.HookEvent(seq=0, ts=1, script="s", kind="evidence", api="putString", args=["k", "v"], count=3, restored=True)
    bs.add(restored)
    assert bs.counts()["restored"] == 1
    stored, merged = bs.add(P.HookEvent(seq=0, ts=2, script="s", kind="evidence", api="putString", args=["k", "v"]))
    assert merged and stored is restored and stored.restored is False and stored.count == 4 and stored.extra["restored_count"] == 3
    assert bs.counts()["restored"] == 0
    bs.add(P.HookEvent(seq=0, ts=3, script="s", kind="evidence", api="putString", args=["k", "v"]))
    assert stored.count == 5 and stored.extra["restored_count"] == 3
    other = P.HookEvent(seq=0, ts=1, script="s", kind="evidence", api="x", args=[], restored=True)
    bs.add(other)
    bs.add(P.HookEvent(seq=0, ts=5, script="s", kind="evidence", api="x", args=[], count=2, restored=True))   # 복원끼리의 병합은 표시 유지
    assert other.restored and "restored_count" not in other.extra


def test_live_merge_takes_the_item_hints_of_the_current_script_routing():
    """리뷰 수정 F-2 후속: 이전 스크립트 버전이 기록한 복원 이벤트(items NETWORK-03 만)에 같은 API·인자의 라이브 관측(items NETWORK-03, AUTH-02)이
    병합되면 저장 이벤트의 힌트는 라이브 값으로 바뀐다 (종전: 복원 힌트가 남아 새 E1 행이 복원 세션에서 계속 미관측). 복원끼리의 병합과 라이브 이벤트에
    복원 이벤트가 병합될 때는 기존 힌트를 유지한다."""
    bs = P.BufferSet(10)
    old = P.HookEvent(seq=0, ts=1, script="network_apis_ios", kind="evidence", api="-[NSURLSessionTask resume]", args=["GET", "u", "authHeaders=Authorization"],
                      tags=["url", "auth-header"], items=["NETWORK-03"], count=2, restored=True)
    bs.add(old)
    bs.add(P.HookEvent(seq=0, ts=2, script="network_apis_ios", kind="evidence", api=old.api, args=list(old.args), tags=["url", "auth-header"],
                       items=["NETWORK-03"], restored=True))
    assert old.items == ["NETWORK-03"] and old.restored                     # 복원끼리: 기존 힌트 유지
    stored, merged = bs.add(P.HookEvent(seq=0, ts=3, script="network_apis_ios", kind="evidence", api=old.api, args=list(old.args),
                                        tags=["url", "auth-header"], items=["NETWORK-03", "AUTH-02"]))
    assert merged and stored is old and stored.items == ["NETWORK-03", "AUTH-02"] and stored.count == 4 and not stored.restored
    snap = [e for e in bs.events(["network_apis_ios"], limit=10) if e.kind == "evidence"]
    assert [e.items for e in snap] == [["NETWORK-03", "AUTH-02"]]          # 스냅샷 사본도 새 힌트 (버전 증가로 캐시 무효)
    bs.add(P.HookEvent(seq=0, ts=4, script="network_apis_ios", kind="evidence", api=old.api, args=list(old.args), tags=["url"], items=["NETWORK-03"],
                       restored=True))
    assert stored.items == ["NETWORK-03", "AUTH-02"]                          # 라이브 뒤의 복원 재생은 힌트를 되돌리지 않음
