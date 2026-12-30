"""앱 저장소 점검의 안전성·판정 회귀 시험: 앱이 만든 파일이 점검 PC·점검 결과를 바꾸지 못하는지와, 놓치거나 잘못 판정하던 저장 형식.

기기와 DB 파일은 test_android_storage 의 것을 쓴다. 모든 자료는 시험용으로 지어낸 값이다.
"""
from __future__ import annotations

import base64
import bz2
import gzip
import io
import json
import os
import random
import re
import sqlite3
import struct
import subprocess
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_android_storage import (
    BENIGN, EXTERNAL, HOME, JWT, NOTES_DB, NOW, PERMS, PREFS, RANDOM_BYTES, SQLITE, TOKEN_DB, Device, _item, _varint, judged, leveldb_log,
    make_db, prefs_xml, run, text_of,
)
from xraygun.checks import android_storage as storage

HEX_KEY = "a8f5f167f44f4964e6c998dee827110c"


def zip_of(members: dict[str, bytes | str], method: int = zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", method) as z:
        for name, body in members.items():
            z.writestr(name, body)
    return buffer.getvalue()


def prefs(body: bytes | str, name: str = "files/a.json"):
    return run(PREFS, Device({"shared_prefs/app.xml": BENIGN, name: body}))


# ---------------------------------------------------------------------------
# 점검 PC 와 점검 실행의 보호
# ---------------------------------------------------------------------------

def journal_naming(target: str, pages: int) -> bytes:
    """끝에 상위 저널 이름을 적은 롤백 저널. SQLite 는 복구를 마치면 그 이름의 파일을 지운다."""
    magic = bytes.fromhex("d9d505f920a163d7")
    name = target.encode("utf-8")
    tail = struct.pack(">I", 0x40000000 // 4096 + 1) + name + struct.pack(">II", len(name), sum(name) & 0xFFFFFFFF) + magic
    return (magic + struct.pack(">IIIII", 0, 0, pages, 512, 4096)).ljust(512, b"\x00") + tail


def test_a_crafted_journal_cannot_delete_a_file_on_the_pc(tmp_path):
    victim = tmp_path / "state.json"
    journal = journal_naming(str(victim), len(NOTES_DB) // 4096)
    victim.write_text("{}", encoding="utf-8")
    (tmp_path / "x.db").write_bytes(NOTES_DB)                                    # 대조: 저널을 그대로 두면 SQLite 가 파일을 지운다
    (tmp_path / "x.db-journal").write_bytes(journal)
    conn = sqlite3.connect(tmp_path / "x.db")
    conn.execute("SELECT count(*) FROM notes").fetchone()
    conn.close()
    assert not victim.exists()
    victim.write_text("{}", encoding="utf-8")
    res = run(SQLITE, Device({"databases/n.db": NOTES_DB, "databases/n.db-journal": journal}))
    assert victim.exists() and res.status in ("pass", "review"), res.summary
    run(PERMS, Device({"files/a.txt": "x", f"{EXTERNAL}/files/n.db": NOTES_DB, f"{EXTERNAL}/files/n.db-journal": journal}))
    assert victim.exists()


def test_leftover_copies_of_a_killed_run_are_removed(monkeypatch, tmp_path):
    done = subprocess.Popen([sys.executable, "-c", "pass"])
    done.wait()
    monkeypatch.setattr(storage.tempfile, "tempdir", str(tmp_path))
    old, mine, other = (tmp_path / f"xraygun-db-{pid}-abc" for pid in (done.pid, os.getpid(), "note"))
    running = subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE)
    alive = tmp_path / f"xraygun-db-{running.pid}-abc"
    try:
        for folder in (old, mine, other, alive):
            folder.mkdir()
            (folder / "copy.db").write_bytes(b"x")
        run(SQLITE, Device({"databases/a.db": NOTES_DB}))
        assert sorted(p.name for p in tmp_path.iterdir()) == sorted(p.name for p in (mine, other, alive))
        with storage.private_dir() as folder:
            assert folder.name.startswith(f"xraygun-db-{os.getpid()}-")
    finally:
        running.communicate(b"\n")


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_compression_methods_without_an_output_limit_are_not_opened(method, monkeypatch):
    def opened(*a, **k):
        raise AssertionError("압축 해제 시도")

    body = zip_of({"a.txt": "x" * 5000}, method)
    monkeypatch.setattr(zipfile.ZipFile, "open", opened)
    res = prefs(body, "files/x.zip")
    assert res.status == "review" and any("지원하지 않는 압축 방식" in e for e in res.evidence), res.evidence


def test_one_budget_covers_nested_archives_and_overflow_is_reported(monkeypatch):
    monkeypatch.setattr(storage, "INFLATE_LIMIT", 300_000)
    text = "ordinary line\n" * 15_000                                            # 210 KB
    spread = zip_of({f"m{i}.gz": gzip.compress(text.encode()) for i in range(6)})
    calls = []
    original = storage.Judge.scan
    monkeypatch.setattr(storage.Judge, "scan", lambda self, t, *a, **k: calls.append(len(t)) or original(self, t, *a, **k))
    record = judged("files/x.zip", spread)
    assert "압축 해제 상한 초과" in record["why"] and sum(calls) < 400_000          # 안쪽 압축 파일마다 상한이 새로 시작되지 않음
    for name, data in (("files/one.zip", zip_of({"log.txt": text * 2 + f"token {JWT}\n"})), ("files/one.gz", gzip.compress((text * 2).encode()))):
        res = prefs(data, name)
        assert res.status == "review" and any("압축 해제 상한 초과" in e for e in res.evidence), (name, res.summary, res.evidence)
    assert judged("files/ok.gz", gzip.compress(text.encode()))["why"] == ""      # 파일마다 새로 시작


def test_every_gzip_member_and_trailing_text_is_read():
    first, second = gzip.compress(b"start\n"), gzip.compress(f"token {JWT}\n".encode())
    assert prefs(first + second, "files/log.gz").status == "fail"
    assert prefs(first + b"\x00" * 512, "files/log.gz").status == "pass"           # 끝 채움
    res = prefs(first + f"token {JWT}\n".encode(), "files/log.gz")
    assert res.status == "fail" and any("gzip 뒤에 다른 자료" in e for e in res.evidence)
    assert prefs(first + second[:-20], "files/log.gz").status in ("review", "fail")
    small = b"".join(gzip.compress(f"line {i}\n".encode()) for i in range(20_000))
    began = time.monotonic()
    body, rest, why = storage.gunzip(small, storage.INFLATE_LIMIT)
    assert (body.count(b"\n"), rest, why) == (20_000, b"", "") and time.monotonic() - began < 10


@pytest.mark.parametrize("damage", ["version", "lzma", "offset"])
def test_a_damaged_archive_does_not_hide_other_findings(damage):
    body = bytearray(zip_of({"a.txt": "hello " * 50}, zipfile.ZIP_LZMA if damage == "lzma" else zipfile.ZIP_STORED))
    central = body.rfind(b"PK\x01\x02")
    if damage == "version":
        body[central + 6] = 99
    elif damage == "lzma":
        body[39] = 0xFF
    else:
        body[central + 42:central + 46] = b"\xff\xff\xff\x7f"
    files = {"files/x.zip": bytes(body), "shared_prefs/z.xml": prefs_xml(f'<string name="auth_token">{JWT}</string>')}
    res = run(PREFS, Device(files))
    assert res.status == "fail" and res.data["unread"] == 1, (res.summary, res.evidence)


def test_an_unexpected_parser_error_leaves_only_that_file_unjudged(monkeypatch):
    original = storage.Analyser.content

    def broken(self, name, *a, **k):
        if name == "files/odd.bin":
            raise ZeroDivisionError("시험용 예외")
        return original(self, name, *a, **k)

    monkeypatch.setattr(storage.Analyser, "content", broken)
    res = run(PREFS, Device({"files/odd.bin": b"\x01\x02", "files/t.txt": f"token {JWT}"}))
    assert res.status == "fail" and any("해석 중 오류(ZeroDivisionError)" in e and "files/odd.bin" in e for e in res.evidence)


def test_judging_time_grows_linearly_with_matches():
    rows = [(i, f"user{i * 7919 % 1_000_003:07d}@example.com") for i in range(30_000)]
    db = make_db("CREATE TABLE c (id INTEGER, email TEXT)", "CREATE TABLE auth (access_token TEXT)", ("INSERT INTO auth VALUES (?)", (JWT,)), rows={"c": rows})
    began = time.monotonic()
    res = run(SQLITE, Device({"databases/c.db": db}))
    assert time.monotonic() - began < 25 and res.data["hits"] == 1, res.evidence   # 앞의 값이 많아도 같은 값을 두 번 세지 않음
    text = "".join(f"access_token=ab{i:08x}{i * 7919:08x}\n" for i in range(40_000))
    began = time.monotonic()
    record = judged("files/t.log", text.encode())
    assert time.monotonic() - began < 25 and record["found"][0]["n"] == 40_000


def test_a_long_judgement_stops_when_cancelled():
    text = ("x" * 90 + "\n") * 60_000
    analyser = storage.Analyser(storage.compile_rules(None), lambda: True)
    began = time.monotonic()
    record = analyser.content("files/a.txt", text.encode(), len(text))
    assert record["state"] == storage.UNREAD and "시간 상한 초과" in record["why"] and time.monotonic() - began < 5
    nested = zip_of({f"m{i}.gz": gzip.compress(text.encode()) for i in range(4)})
    record = analyser.content("files/a.zip", nested, len(nested))
    assert record["state"] == storage.UNREAD


class Slow(Device):
    """파일 하나를 읽을 때마다 가상 시계가 흐르는 기기."""

    clock = 0.0
    cost = 0.0

    def exec_out(self, args, timeout=60):
        before = len(self.storage.reads)
        out = super().exec_out(args, timeout)
        Slow.clock += (len(self.storage.reads) - before) * Slow.cost
        return out


def test_a_slow_device_with_many_files_still_makes_progress(monkeypatch):
    """파일을 읽는 데 걸리는 시간이 상한보다 길어도, 앱 설정 파일을 먼저 판정하고 주기마다 이어서 판정한다."""
    monkeypatch.setattr(storage.time, "monotonic", lambda: Slow.clock)
    monkeypatch.setattr(Slow, "cost", 0.1)
    files = {f"cache/http/{i:04d}.json": json.dumps({"n": i, "body": "a" * 4500}) for i in range(1500)}
    files["shared_prefs/session.xml"] = prefs_xml(*[f'<string name="k{i}">{"v" * 100}</string>' for i in range(50)], f'<string name="auth_token">{JWT}</string>')
    adb, state = Slow(files), {}
    first = run(PREFS, adb, state=state)
    assert first.status == "fail" and first.data["unread"] and any("시간 상한 초과(다음 주기에 이어서 판정)" in e for e in first.evidence)
    unread = [first.data["unread"], *(run(PREFS, adb, state=state).data["unread"] for _ in range(3))]
    assert unread == sorted(unread, reverse=True) and unread[-1] == 0, unread


def test_large_files_take_turns_when_they_do_not_fit_together():
    """수정 시각이 방금이라 매번 다시 읽는 큰 파일이 상한을 혼자 쓰지 않는다."""
    body = ("a" * 9000 + "\n") * 150                                               # 1.35 MB
    files = {"files/a.log": body, "files/b.log": body, "files/c.log": body + f"token {JWT}\n"}
    adb = Device(files, epochs={name: NOW - 1 for name in files})
    state: dict = {}
    seen = [run(PREFS, adb, {"max_total_bytes": 1_500_000}, state).status for _ in range(4)]
    assert "fail" in seen[1:], seen


# ---------------------------------------------------------------------------
# 증적과 상태 파일의 값
# ---------------------------------------------------------------------------

def result_and_state(name: str, files: dict, **params):
    state: dict = {}
    res = run(name, Device(files), params or None, state)
    return res, text_of(res) + json.dumps(state, ensure_ascii=False)


@pytest.mark.parametrize("name, body", [
    ("files/default.realm", b"\x01" * 16 + b"T-DB\x00password\x00\x00Password123\x00\x00userPin\x00"),
    ("files/user.pb", b"\x0a\x08password\x12\x0bPassword123\x1a\x07userPin"),
    ("files/o.ser", b"\xac\xed\x00\x05sr\x00\x08password\x01\x02Password123\x00userPin\x00")])
def test_names_in_binary_files_are_listed_for_review(name, body):
    res, everything = result_and_state(PREFS, {"shared_prefs/app.xml": BENIGN, name: body})
    assert "Password123" in everything and res.status in ("review", "fail")
    line = next(e for e in res.evidence if "값 확인 필요" in e)
    assert "이름 password, Password123, userPin" in line, line


@pytest.mark.parametrize("key, secret", [
    ("https://api.example.com/me?access_token=Zx81-opaqueSessionValue-Qq", "Zx81-opaqueSessionValue-Qq"), (JWT, JWT),
    ("Bearer testtokenvaluABCdefGHI", "testtokenvaluABCdefGHI"), (f"user_{HEX_KEY}", HEX_KEY)])
def test_secrets_in_key_names_are_reported(key, secret):
    db = make_db("CREATE TABLE cache (key TEXT, value TEXT)", ("INSERT INTO cache VALUES (?, ?)", (key, json.dumps({"password": "Test-Pass-01"}))))
    res, everything = result_and_state(SQLITE, {"databases/RKStorage": db})
    assert res.status == "fail" and secret in everything, res.evidence
    body = json.dumps({"sessions": {key: {"password": "Test-Pass-01"}}})
    res, everything = result_and_state(PREFS, {"files/a.json": body, "shared_prefs/a.xml": prefs_xml(f'<string name="{key}">hong.test@example.com</string>')})
    assert res.status == "fail" and secret in everything, res.evidence


def test_personal_data_in_member_table_and_listing_names_is_shown():
    mail = "hong.test@example.com"
    table = make_db(f'CREATE TABLE "chat_{mail}" (id INTEGER, password TEXT, memo TEXT)', (f'INSERT INTO "chat_{mail}" VALUES (1, ?, ?)', ("Test-Pass-01", mail)))
    empty = make_db(f'CREATE TABLE "chat_{mail}" (id INTEGER, password TEXT)')
    for name, files in [(PREFS, {"files/b.zip": zip_of({f"export/{mail}.json": json.dumps({"password": "Test-Pass-01"})})}),
                        (SQLITE, {"databases/t.db": table}), (SQLITE, {"databases/e.db": empty}),
                        (PREFS, {f"files/note\n{mail}": "x", "files/a.txt": "y"})]:
        res, everything = result_and_state(name, files)
        assert res.status in ("fail", "review") and mail in everything, res.evidence


def test_a_match_of_a_custom_pattern_is_shown_whole():
    value = "c2VjcmV0dmFsdWVoZXJlMQ=="
    res, everything = result_and_state(PREFS, {"files/a.txt": f"blob {value} end"}, patterns=[{"regex": "[A-Za-z0-9+/]{20,}={0,2}", "desc": "base64"}])
    assert res.status == "fail" and value in everything


def test_lone_surrogates_do_not_reach_the_state_file():
    cut = '{"full_name": "Hong Gildong \\ud83d", "session_key": "\\ud83dabcdefghijk\\ud83d"}'
    table = make_db("CREATE TABLE kv (key TEXT, value TEXT)", ("INSERT INTO kv VALUES ('profile', ?)", (cut,)))
    for name, files in [(PREFS, {"files/u.json": cut}), (SQLITE, {"databases/kv.db": table})]:
        res, everything = result_and_state(name, files)
        assert res.status == "fail" and everything.encode("utf-8")


def test_findings_kept_per_file_are_limited_but_counted():
    accounts = {f"u{chr(97 + i % 26)}{chr(97 + i // 26 % 26)}{chr(97 + i // 676)}": {"password": f"Test-Pass-{i:05d}"} for i in range(5000)}
    state: dict = {}
    res = run(PREFS, Device({"files/u.json": json.dumps(accounts), "files/u.zip": zip_of({"u.json": json.dumps(accounts)})}), None, state)
    assert res.data["keys"] == 10_000 and len(json.dumps(state)) < 200_000, (res.data["keys"], len(json.dumps(state)))
    shown = sum(e.startswith("민감 키: ") for e in res.evidence)                    # 같은 값을 규칙으로 다시 찾은 줄은 건수에 넣지 않음
    assert shown and f"발견 {10_000 - shown}건 추가 (증적 줄 상한으로 생략)" in res.evidence, (shown, res.evidence[-3:])


def test_results_of_another_app_or_device_are_not_reused():
    from xraygun.checks import CheckContext, get_check
    from xraygun.models import CheckItem, Target

    state: dict = {}
    assert run(PREFS, Device({"files/config.txt": "a" * 200}), state=state).status == "pass"
    other = Device({"files/config.txt": f"token {JWT}".ljust(200)})
    other.serial = "emulator-5556"
    assert run(PREFS, other, state=state).status == "fail"
    assert "emulator-5556" not in json.dumps(state)
    ctx = CheckContext(target=Target(platform="android", package="com.example.other"), state=state, adb=Device({}),
                       item=CheckItem(id="T-01", group="T", title="x", platform=["android"]))
    first = storage.StorageScan(ctx, storage.Reader(ctx.adb, "run-as", "com.example.other"), {}, mode="content", seconds=60)
    assert first.old == {}
    assert get_check(PREFS) is not None


# ---------------------------------------------------------------------------
# 놓치던 저장 값
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("key, value, status", [
    ("auth_token", {"value": HEX_KEY, "exp": 1}, "fail"), ("credentials", {"u": "hong", "p": "Test-Pass-01"}, "fail"),
    ("auth_token", {"exp": 1, "ok": True}, "pass"), ("theme", {"value": "dark-mode-long-name"}, "pass"), ("auth_token", {"scope": "a b"}, "review")])
def test_an_object_stored_under_a_sensitive_name(key, value, status):
    nested = json.dumps(value).replace('"', "&quot;")
    kv = make_db("CREATE TABLE kv (key TEXT, value TEXT)", ("INSERT INTO kv VALUES (?, ?)", (key, json.dumps(value))))
    level = leveldb_log([(b"_https://shop.example\x00\x01" + key.encode(), b"\x01" + json.dumps(value).encode())])
    folder = "app_webview/Default/Local Storage/leveldb"
    for name, files in [(PREFS, {"shared_prefs/b.xml": prefs_xml(f'<string name="{key}">{nested}</string>')}), (SQLITE, {"databases/kv.db": kv}),
                        (PREFS, {f"{folder}/000003.log": level, f"{folder}/CURRENT": "MANIFEST-000001\n"})]:
        res = run(name, Device(files))
        assert res.status == status, (list(files), res.summary, res.evidence)
        assert status != "fail" or HEX_KEY in text_of(res) or "Test-Pass-01" in text_of(res)


def test_shared_prefs_that_do_not_parse_are_still_judged():
    body = f'<string name="session_key">{HEX_KEY}</string><string name="user_password">Test-Pass-01</string>'
    res = prefs(f"<map><string name=\"junk\">a&#1;b</string>{body}</map>", "shared_prefs/b.xml")      # Android 가 기록하는 제어 문자 참조
    assert res.status == "fail" and res.data["keys"] == 2 and res.data["unread"] == 0, res.evidence
    for cut in (f"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>{body}<string name=\"x\">abc", f"<map>{body}</ma"):
        res = prefs(cut, "shared_prefs/b.xml")
        assert res.status == "fail" and res.data["keys"] == 2 and any("XML 해석 실패" in e for e in res.evidence), res.evidence
    res = prefs('<map><string name="theme">dark</string><string na', "shared_prefs/b.xml")
    assert res.status == "review"


def test_secrets_used_as_json_member_names():
    for body, status in [({JWT: {"exp": 1}}, "fail"), ({JWT: True}, "fail"), ({"hong.test@example.com": True}, "review"), ({"theme": True}, "pass")]:
        nested = json.dumps(body).replace('"', "&quot;")
        res = prefs(prefs_xml(f'<string name="cache">{nested}</string>'), "shared_prefs/b.xml")
        assert res.status == status and (status == "pass" or next(iter(body)) in text_of(res)), (body, res.evidence)


@pytest.mark.parametrize("body", [
    '{"password":null,"lang":"ko"}', '{"password":"","lang":"ko"}', '{"showPassword":true,"lang":"ko"}', '{"user":{"password":"","name":"kim"}}',
    '{"api_key":null,"n":1}\n{"api_key":null,"n":2}', 'resp {"access_token":null,"lang":"ko"}', '{"password": {"min": 8, "max": 20}}'])
def test_blank_values_in_minified_json_are_not_secrets(body):
    assert prefs(body).status == "pass"
    assert run(SQLITE, Device({"databases/a.db": make_db("CREATE TABLE r (id INTEGER, body TEXT)", ("INSERT INTO r VALUES (1, ?)", (body,)))})).status == "pass"
    res = run(PERMS, Device({"files/a.txt": "x", f"{EXTERNAL}/files/a.json": body}))
    assert res.status == "review" and not res.data.get("external_hits"), (res.summary, res.evidence)


def test_a_secret_after_a_blank_value_is_still_found():
    for body in ('{"password":null,"access_token":"%s"}' % JWT, 'resp {"password":"","password":"Test-Pass-01"}', 'resp {"password":null,"api_key":"abcdef123456"}'):
        assert prefs(body, "files/a.log").status == "fail", body


def test_uninterpreted_local_storage_values_are_listed():
    folder = "app_webview/Default/Local Storage/leveldb"
    for value in (b"\x01" + bytes(range(1, 20)) + b"password", b"\x07\x01\x02\x03password\x01"):
        body = leveldb_log([(b"_https://shop.example\x00\x01state", value)])
        res = run(PREFS, Device({"shared_prefs/app.xml": BENIGN, f"{folder}/000003.log": body, f"{folder}/CURRENT": "MANIFEST-000001\n"}))
        assert res.status == "review", (res.summary, res.evidence)


WAL_MAIN, WAL_SIDE = make_db("CREATE TABLE z (id INTEGER)", "CREATE TABLE u (id INTEGER, session_key TEXT)", ("INSERT INTO u VALUES (1, ?)", (HEX_KEY,)), wal=True)


@pytest.mark.parametrize("change, reason", [
    (lambda w: w[:25] + bytes([w[25] ^ 1]) + w[26:], "WAL 머리말 손상"), (lambda w: bytes(4) + w[4:], "WAL 머리말 아님"),
    (lambda w: w[:200] + bytes([w[200] ^ 1]) + w[201:], "WAL 첫 프레임 손상"), (lambda w: w[:2000], "WAL 첫 프레임 불완전")])
def test_a_wal_that_sqlite_ignores_is_not_reported_as_included(change, reason):
    assert storage.wal_problem(WAL_SIDE) == "" and run(SQLITE, Device({"databases/a.db": WAL_MAIN, "databases/a.db-wal": WAL_SIDE})).status == "fail"
    res = run(SQLITE, Device({"databases/a.db": WAL_MAIN, "databases/a.db-wal": change(WAL_SIDE)}))
    assert res.status != "pass" and any(f"WAL 적용 불가({reason}" in e for e in res.evidence), (res.summary, res.evidence)
    assert "WAL 포함" not in res.summary and not any("wal 포함" in e for e in res.evidence)


def test_an_emptied_wal_is_not_a_problem():
    for body in (bytes(4096), WAL_SIDE[:32]):
        assert run(SQLITE, Device({"databases/a.db": NOTES_DB, "databases/a.db-wal": body})).status == "pass"


def test_old_mmkv_entries_outside_the_recorded_size():
    kept = b"\xff\xff\xff\x07" + _item(b"theme") + _item(_item(b"dark"))
    old = _item(b"auth_token") + _item(_item(JWT.encode()))
    for size in (len(kept), 0):
        body = struct.pack("<I", size) + kept + old + bytes(300)
        res = run(PREFS, Device({"shared_prefs/app.xml": BENIGN, "files/mmkv/a": body, "files/mmkv/a.crc": b"\x01" * 32}))
        assert res.status == "fail" and JWT in text_of(res), (size, res.evidence)
    clean = struct.pack("<I", len(kept)) + kept + bytes(300)
    assert run(PREFS, Device({"files/mmkv/a": clean, "files/mmkv/a.crc": b"\x01" * 32})).status == "pass"


def test_a_plain_entry_in_an_encrypted_prefs_file():
    def sealed(seed: int, size: int) -> str:
        return base64.b64encode(b"\x01" + random.Random(seed).randbytes(size)).decode()

    keyset = "12a901" * 30
    rows = [f'<string name="__androidx_security_crypto_encrypted_prefs_{kind}_keyset__">{keyset}</string>' for kind in ("key", "value")]
    rows += [f'<string name="{sealed(i, 24)}">{sealed(i + 9, 48)}</string>' for i in range(3)]
    res = prefs(prefs_xml(*rows), "shared_prefs/e.xml")
    assert res.status == "pass" and any(e.startswith("EncryptedSharedPreferences 1개") for e in res.evidence), res.evidence
    res = prefs(prefs_xml(*rows, f'<string name="user_access_token_value">{HEX_KEY}</string>'), "shared_prefs/e.xml")
    assert res.status == "fail" and HEX_KEY in text_of(res)


def test_json_that_does_not_parse():
    for body in ('{"session_key":"%s","user":{"na' % HEX_KEY, '{\n  "pin": "482913",\n  "session_key": "%s",\n}' % HEX_KEY,
                 '{"n":1}\n' * 50 + '{"n":2,"pin":"482913","session_key":"%s"\n{"n":3}\n' % HEX_KEY):
        res = prefs(body)
        assert res.status == "fail" and any("JSON 해석 실패" in e for e in res.evidence) and HEX_KEY in text_of(res), (body[:40], res.evidence)
    assert prefs('{"theme":"dark","n":[1,2').status == "review"
    assert prefs('{"n":1}{"n":2}\n{"n":3}').status == "pass"                        # 이어 붙인 JSON
    assert prefs("[2026-01-02 10:00:00] started\n[2026-01-02 10:00:01] done\n", "files/a.log").status == "pass"


class Renaming(Device):
    """첫 목록 뒤, 파일을 읽기 직전에 이름이 바뀌는 기기."""

    renames: dict[str, str] = {}

    def exec_out(self, args, timeout=60):
        for old, new in self.renames.items():
            if f"{HOME}/{old}" in self.storage.files:
                self.storage.files[f"{HOME}/{new}"] = self.storage.files.pop(f"{HOME}/{old}")
        return super().exec_out(args, timeout)


@pytest.mark.parametrize("name, old, new, body", [
    (PREFS, "shared_prefs/auth.xml", "shared_prefs/auth.xml.bak", prefs_xml(f'<string name="auth_token">{JWT}</string>')),
    (PREFS, "files/log.txt", "files/log.1.txt", f"token {JWT}\n"), (SQLITE, "databases/a.db", "databases/b.db", TOKEN_DB)])
def test_a_file_renamed_during_the_check_is_judged(name, old, new, body):
    adb = Renaming({"files/a.txt": "x", "databases/n.db": NOTES_DB, old: body})
    adb.renames = {old: new}
    res = run(name, adb)
    assert res.status == "fail" and JWT in text_of(res), (res.summary, res.evidence)


def test_a_deletion_is_not_confirmed_by_an_incomplete_listing():
    class Partial(Device):
        listed = 0

        def shell(self, cmd, timeout=20):
            out = super().shell(cmd, timeout)
            if "XG-CALLS" in cmd and "/sdcard/" not in cmd:
                self.listed += 1
                if self.listed > 1:
                    out = re.sub(r"(XG\w+-END\n)", r"find: './files': Permission denied\n\1", out)
            return out

        def exec_out(self, args, timeout=60):
            self.storage.files.pop(f"{HOME}/files/b.txt", None)
            return super().exec_out(args, timeout)

    res = run(PREFS, Partial({"files/a.txt": "x", "files/b.txt": "y"}))
    assert res.status == "review" and any("삭제 여부 확인 불가" in e for e in res.evidence), (res.summary, res.evidence)


def test_numbers_that_look_like_a_time():
    res = prefs(prefs_xml('<string name="account_number">1612345678901</string>'), "shared_prefs/b.xml")
    assert res.status == "review" and "1612345678901" in text_of(res)
    db = make_db("CREATE TABLE t (id INTEGER, account_number INTEGER)", "INSERT INTO t VALUES (1, 1612345678901)")
    res = run(SQLITE, Device({"databases/a.db": db}))
    assert res.status in ("review", "fail") and not any("저장 값 없음" in e for e in res.evidence), res.evidence
    for name in ("token_expires_at", "last_login_time", "pin_changed_at", "session_ts"):
        assert prefs(prefs_xml(f'<long name="{name}" value="1712345678901" />'), "shared_prefs/b.xml").status == "pass", name


@pytest.mark.parametrize("name, body, status", [
    ("files/u.xml", "<user><id>hong</id><password>Test-Pass-01</password></user>", "fail"),
    ("files/u.xml", "<?xml version='1.0'?>\n<!-- x --><cfg><entry key='db_password'>Test-Pass-01</entry></cfg>", "fail"),
    ("files/u.xml", '<cfg><db host="h" password="Test-Pass-01"/></cfg>', "fail"),
    ("files/u.xml", "<?xml version='1.0'?><cfg><password>Test-Pass-01</password><ot", "fail"),
    ("files/u.xml", "<cfg><theme>dark</theme></cfg>", "pass"),
    ("files/u.csv", "username,password\nhong,Test-Pass-01\n", "fail"), ("files/u.csv", 'id;session_key\n1;"%s"\n' % HEX_KEY, "fail"),
    ("files/u.csv", "id,score\n1,2\n", "pass"),
    ("files/app.conf", f"// app config\nsession_key={HEX_KEY}\n", "review"), ("files/app.conf", f"/* c */\nsession_key={HEX_KEY}\n", "review"),
    ("files/s.css", "/* c */ .password{color:red}", "pass"), ("cache/x1", "/* theme */\n.password-box{color:red;}\n", "pass")])
def test_xml_csv_and_commented_settings(name, body, status):
    res = prefs(body, name)
    assert res.status == status and (status == "pass" or HEX_KEY in text_of(res) or "Test-Pass-01" in text_of(res)), (res.summary, res.evidence)


def test_text_and_protobuf_told_apart_by_more_than_the_first_bytes():
    assert prefs("art\nmusic\npassword=Test-Pass-01\n", "files/tags.txt").status == "fail"
    for head in (b"dex\n039\x00", b"cdex001\x00", b"vdex027\x00", b"oat\n225\x00", b"art\n106\x00"):
        assert judged("code_cache/x", head + bytes(50))["state"] == storage.EXCLUDED
    assert prefs(b"\xff\xfe" + RANDOM_BYTES[:500] + b"\npassword=Test-Pass-01\n", "files/blob.bin").status == "fail"
    assert prefs("password=Test-Pass-01\n".encode("utf-16"), "files/u16.txt").status == "fail"
    assert prefs(b"\x0a\x20" + HEX_KEY.encode(), "files/datastore/session.pb").status == "review"
    assert prefs("\n\nhello world\n", "files/blank.txt").status == "pass"


def test_generated_columns_and_every_value_column():
    stored = make_db("CREATE TABLE u (id INTEGER, blob1 TEXT, session_key TEXT GENERATED ALWAYS AS (substr(blob1, 3)) STORED)",
                     ("INSERT INTO u (id, blob1) VALUES (1, ?)", ("x-" + HEX_KEY,)))
    virtual = make_db("CREATE TABLE u (id INTEGER, body TEXT, session_key TEXT GENERATED ALWAYS AS (upper(body)) VIRTUAL)",
                      ("INSERT INTO u (id, body) VALUES (1, ?)", (HEX_KEY,)))
    second = make_db("CREATE TABLE settings (key TEXT, data BLOB, value TEXT)", ("INSERT INTO settings VALUES ('session_key', NULL, ?)", (HEX_KEY,)))
    for db in (stored, virtual, second):
        res = run(SQLITE, Device({"databases/a.db": db}))
        assert res.status == "fail" and HEX_KEY in text_of(res).lower(), (res.summary, res.evidence)


def test_a_generated_column_cannot_exhaust_memory():
    db = make_db("CREATE TABLE u (id INTEGER, big TEXT GENERATED ALWAYS AS (hex(zeroblob(400000000))) VIRTUAL)", "INSERT INTO u (id) VALUES (1)",
                 "CREATE TABLE auth (access_token TEXT)", ("INSERT INTO auth VALUES (?)", (JWT,)))
    res = run(SQLITE, Device({"databases/a.db": db}))
    assert res.status == "fail", (res.summary, res.evidence)
    if hasattr(sqlite3.Connection, "setlimit"):
        assert any("테이블 u 조회 실패" in e for e in res.evidence), res.evidence


def test_other_cookies_are_named_in_the_evidence():
    table = "CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT, is_httponly INTEGER)"
    db = make_db(table, ("INSERT INTO cookies VALUES ('.shop.example', 'LtpaX2', ?, 0)", (HEX_KEY,)))
    res = run(SQLITE, Device({"app_webview/Default/Cookies": db}))
    assert any("그 밖의 쿠키 1개(LtpaX2)" in e for e in res.evidence), res.evidence


def test_parsers_survive_random_damage():
    """해석기는 임의의 자료에도 예외 없이 결과를 돌려준다."""
    rng = random.Random(11)
    seeds = [gzip.compress(b'{"password":"Test-Pass-01"}'), zip_of({"a.json": '{"a":1}'}), leveldb_log([(b"k", b"\x01v")]), BENIGN, b'{"a":[1,{"b":2}]}',
             b"a,b\n1,2\n", b"<a b='1'>x</a>", bz2.compress(b"x" * 99), struct.pack("<I", 20) + _varint(3) + b"abc" * 9]
    names = ["files/a", "files/a.zip", "app_webview/Default/Local Storage/leveldb/000003.log", "shared_prefs/a.xml", "files/mmkv/a"]
    began = time.monotonic()
    count = 0
    while time.monotonic() - began < 4:
        body = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 6)):
            body[rng.randrange(len(body))] = rng.randrange(256)
        record = judged(rng.choice(names), bytes(body[:rng.randint(1, len(body))]), siblings=lambda n: True)
        assert record["state"] in (storage.JUDGED, storage.EMPTY, storage.EXCLUDED, storage.UNREAD)
        json.dumps(record, ensure_ascii=False).encode("utf-8")
        count += 1
    assert count > 200
