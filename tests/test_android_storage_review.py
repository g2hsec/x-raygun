"""앱 저장소 점검의 회귀 시험: 쓰는 도중인 파일, 앱이 만든 이상한 파일, 해석 상한, 놓치거나 잘못 판정하던 표기.

기기와 DB 파일은 test_android_storage 의 것을 쓴다. 모든 자료는 시험용으로 지어낸 값이다.
"""
from __future__ import annotations

import gzip
import json
import random
import sqlite3
import struct
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_android_storage import (
    BENIGN, EXTERNAL, HOME, JWT, NOTES_DB, NOW, PERMS, PREFS, RANDOM_BYTES, SQLITE, TOKEN_DB, Device, _varint, judged, make_db, prefs_xml, run, text_of,
)
from tests.test_android_storage_limits import HEX_KEY, prefs, zip_of
from xraygun.checks import android_storage as storage
from xraygun.checks.adb import AdbError
from xraygun.checks.android_extra import sensitive_tables


class Acting(Device):
    """n 번째 읽기 직전에 앱이 파일을 바꾸는 기기."""

    def __init__(self, files, at: int, act, **options) -> None:
        super().__init__(files, **options)
        self.at, self.act, self.count = at, act, 0

    def exec_out(self, args, timeout=60):
        self.count += 1
        if self.count == self.at:
            self.act(self.storage.files)
        return super().exec_out(args, timeout)


def kept_by(limit: float, work):
    """work 의 결과와 걸린 시간이 limit 초 안인지."""
    began = time.monotonic()
    result = work()
    spent = time.monotonic() - began
    assert spent < limit, f"{spent:.1f}초"
    return result


def found(name: str, body: str | bytes, stop=None) -> dict:
    data = body.encode() if isinstance(body, str) else body
    return storage.Analyser(storage.compile_rules(None), stop).content(name, data, len(data))


# ---------------------------------------------------------------------------
# 앱이 쓰는 동안의 읽기
# ---------------------------------------------------------------------------

def wal_states() -> tuple[bytes, bytes, bytes]:
    """행이 WAL 에만 있는 DB 의 (본문, WAL, 체크포인트 뒤의 본문)."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "x.db"
        conn = sqlite3.connect(path, isolation_level=None)
        conn.execute("CREATE TABLE u (id INTEGER, memo TEXT)")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_autocheckpoint=0")
        conn.execute("INSERT INTO u VALUES (1, 'password=Test-Pass-01')")
        main, wal = path.read_bytes(), (Path(tmp) / "x.db-wal").read_bytes()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        after = path.read_bytes()
        conn.close()
    return main, wal, after


@pytest.mark.parametrize("at", [1, 2, 3])
@pytest.mark.parametrize("removed", [False, True])
def test_a_checkpoint_between_two_reads_does_not_hide_a_row(at, removed):
    main, wal, after = wal_states()

    def checkpoint(files):
        files[f"{HOME}/databases/a.db"], files[f"{HOME}/databases/a.db-wal"] = after, b""
        if removed:
            del files[f"{HOME}/databases/a.db-wal"]

    state: dict = {}
    res = run(SQLITE, Acting({"databases/a.db": main, "databases/a.db-wal": wal}, at, checkpoint), state=state)
    assert res.status == "fail", (res.summary, res.evidence)


def test_a_database_and_its_side_files_are_read_in_one_command():
    main, wal, _ = wal_states()
    adb = Device({"databases/a.db": main, "databases/a.db-wal": wal})
    assert run(SQLITE, adb).status == "fail"
    script = adb.exec_args[-1][-1]
    assert script.index("a.db-wal") < script.index("a.db'") if "a.db'" in script else script.count("a.db") == 2, script[-200:]


def test_a_file_renamed_over_a_name_that_was_already_read_is_judged():
    big = json.dumps({"items": ["x" * 100] * 1100, "password": "Test-Pass-01"})

    def replace(files):
        files[f"{HOME}/files/datastore/s.json"] = files.pop(f"{HOME}/files/datastore/s.json.tmp")

    files = {"shared_prefs/app.xml": BENIGN, "files/datastore/s.json": '{"items":[]}', "files/datastore/s.json.tmp": big}
    res = run(PREFS, Acting(files, 2, replace))
    assert res.status == "fail" and res.data["device_file_count"] == 3, (res.summary, res.evidence)


def test_a_line_break_in_a_name_cannot_hide_a_file_in_the_ls_listing():
    fake = "files/0\n-rw------- 1 u0_a1 u0_a1 0 2024-05-01 10:00 token.txt"
    res = run(PREFS, Device({"shared_prefs/app.xml": BENIGN, fake: b"", "files/token.txt": f"token {JWT}"}, has_stat=False))
    assert res.status != "pass" and any("같은 이름이 두 번 나옴" in e for e in res.evidence), (res.summary, res.evidence)


def test_the_new_external_listing_uses_the_same_access_path():
    class Flaky(Acting):
        shells = 0

        def shell(self, cmd, timeout=20):
            if "-CALLS" in cmd and EXTERNAL in cmd:
                self.shells += 1
                if self.shells == 1:
                    raise AdbError("adb shell 실패: timed out")
            return super().shell(cmd, timeout)

    media = EXTERNAL.replace("/sdcard", "/data/media/0") + "/files"             # 같은 파일이 두 경로로 보인다
    files = {f"{root}/{name}": body for root in (f"{EXTERNAL}/files", media)
             for name, body in (("users.json", json.dumps({"password": "Test-Pass-01"})), ("tmp.txt", "x"))}
    adb = Flaky({"files/a.txt": "x", **files}, 1, lambda every: [every.pop(f"{root}/tmp.txt") for root in (f"{EXTERNAL}/files", media)], access="su -c")
    res = run(PERMS, adb)
    assert res.data["external_hits"] == 1 and adb.shells == 1, (res.summary, res.evidence)


# ---------------------------------------------------------------------------
# 상한과 순서
# ---------------------------------------------------------------------------

class Wire(Device):
    """전송량과 파일 수에 따라 가상 시계가 흐르는 기기."""

    clock = 0.0
    speed = 250_000.0
    each = 0.0

    def exec_out(self, args, timeout=60):
        before = len(self.storage.reads)
        data = super().exec_out(args, timeout)
        Wire.clock += len(data) / self.speed + (len(self.storage.reads) - before) * self.each
        return data


@pytest.mark.parametrize("speed, each, size", [(250_000.0, 0.0, 60_000), (1e12, 0.21, 2_000)])
def test_a_slow_connection_makes_progress_in_every_run(speed, each, size, monkeypatch):
    monkeypatch.setattr(storage.time, "monotonic", lambda: Wire.clock)
    monkeypatch.setattr(Wire, "speed", speed)
    monkeypatch.setattr(Wire, "each", each)
    files = {f"files/f{i:03d}.txt": ("a" * 99 + "\n") * (size // 100) for i in range(300)}
    adb, state = Wire({**files, "files/z.txt": f"token {JWT}\n"}), {}
    results = [run(PREFS, adb, state=state) for _ in range(4)]
    unread = [r.data["unread"] for r in results]
    assert unread[0] < 301 and unread[-1] == 0 and unread == sorted(unread, reverse=True), unread
    assert results[-1].status == "fail"


def test_large_files_keep_taking_turns():
    body = ("a" * 9000 + "\n") * 150                                               # 1.35 MB
    files = {f"files/{n}.log": body for n in "abc"}
    adb, state = Device(files, epochs={name: NOW - 1 for name in files}), {}
    read = []
    for _ in range(9):
        adb.storage.reads.clear()
        run(PREFS, adb, {"max_total_bytes": 1_500_000}, state)
        read.append([r for r in adb.storage.reads if adb.storage.reads.count(r) > 1][0][-5])
    assert "".join(read) == "abcabcabc", read


def test_a_database_larger_than_the_run_limit_is_read_with_its_wal():
    rows = [(i, "x" * 200) for i in range(3700)]
    main, wal = make_db("CREATE TABLE t (id INTEGER, memo TEXT)", *[("INSERT INTO t VALUES (?, ?)", ("password=Test-Pass-01" if not i else i, "y" * 3900)) for i in range(70)],
                        rows={"t": rows}, wal=True)
    assert len(main) + len(wal) > 1_000_000
    res = run(SQLITE, Device({"databases/a.db": main, "databases/a.db-wal": wal}), {"max_total_bytes": 1_000_000})
    assert res.status == "fail" and res.data["unread"] == 0, (res.summary, res.evidence)


def test_findings_kept_per_run_are_limited_but_counted():
    users = {f"files/c{i:03d}.json": json.dumps({f"u{j}": {"email": f"user{i}x{j}@example.com"} for j in range(60)}) for i in range(300)}
    state: dict = {}
    res = run(PREFS, Device(users), state=state)
    assert res.data["personal"] == 18_000 and len(json.dumps(state)) < 2_000_000, (res.data["personal"], len(json.dumps(state)))
    again: dict = json.loads(json.dumps(state))
    assert run(PREFS, Device(users), state=again).data["personal"] == 18_000


def test_reasons_of_one_file_are_shortened():
    tables = [f"CREATE TABLE t{i}_{'n' * 60} (id INTEGER, b BLOB)" for i in range(60)]
    blobs = [(f"INSERT INTO t{i}_{'n' * 60} VALUES (1, ?)", (b"\x01\x02\xff" * 5,)) for i in range(60)]
    res = run(SQLITE, Device({"databases/a.db": make_db(*tables, *blobs)}))
    assert res.status == "review" and max(map(len, res.evidence)) < 2500 and any("외 55건" in e for e in res.evidence), [len(e) for e in res.evidence]


@pytest.mark.parametrize("pid", ["4294967296", "99999999999999999999", "²", "٣"])
def test_an_odd_directory_name_does_not_stop_the_clean_up(pid, monkeypatch, tmp_path):
    monkeypatch.setattr(storage.tempfile, "tempdir", str(tmp_path))
    (tmp_path / f"xraygun-db-{pid}-x").mkdir()
    assert run(SQLITE, Device({"databases/a.db": NOTES_DB})).status == "pass"


# ---------------------------------------------------------------------------
# WAL·저널과 이름이 비슷한 파일
# ---------------------------------------------------------------------------

def long_wal() -> tuple[bytes, bytes]:
    return make_db("CREATE TABLE a (id INTEGER)", "INSERT INTO a VALUES (1)", "CREATE TABLE s (id INTEGER, session_key TEXT)",
                   ("INSERT INTO s VALUES (1, ?)", (HEX_KEY,)), wal=True)


def test_a_wal_damaged_after_its_first_frame_is_reported():
    main, wal = long_wal()
    assert run(SQLITE, Device({"databases/a.db": main, "databases/a.db-wal": wal})).status == "fail"
    at = 32 + 4120 + 24 + 100
    broken = wal[:at] + bytes([wal[at] ^ 1]) + wal[at + 1:]
    res = run(SQLITE, Device({"databases/a.db": main, "databases/a.db-wal": broken}))
    assert res.status != "pass" and any("WAL 일부 적용 불가(WAL 2번째 프레임 손상" in e for e in res.evidence), (res.summary, res.evidence)
    cut = run(SQLITE, Device({"databases/a.db": main, "databases/a.db-wal": wal[:-1000]}))
    assert cut.status != "pass" and any("프레임 불완전" in e for e in cut.evidence), cut.evidence


def test_a_wal_shortened_by_the_journal_size_limit_is_complete(tmp_path):
    path = tmp_path / "x.db"
    conn = sqlite3.connect(path, isolation_level=None)
    for sql in ("PRAGMA page_size=4096", "PRAGMA journal_mode=WAL", "PRAGMA journal_size_limit=524288", "PRAGMA wal_autocheckpoint=0",
                "CREATE TABLE t (id INTEGER, memo TEXT)"):
        conn.execute(sql)
    for i in range(400):
        conn.execute("INSERT INTO t VALUES (?, ?)", (i, "x" * 2000))
    conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
    conn.execute("INSERT INTO t VALUES (400, 'y')")
    main, wal = path.read_bytes(), (tmp_path / "x.db-wal").read_bytes()
    conn.close()
    assert len(wal) == 524288 and (len(wal) - 32) % 4120
    res = run(SQLITE, Device({"databases/a.db": main, "databases/a.db-wal": wal}))
    assert res.status == "pass" and any("401행 조회, wal 포함(524288 bytes)" in e for e in res.evidence), res.evidence


@pytest.mark.parametrize("pages, size, reason", [(80_000, 65536, "DB 크기 값 오류"), (2, 4096, "페이지 크기 불일치")])
def test_a_journal_cannot_enlarge_the_copy_on_the_pc(pages, size, reason, monkeypatch):
    main = make_db("PRAGMA page_size=65536", "CREATE TABLE a (id INTEGER)", "INSERT INTO a VALUES (1)")
    journal = (storage.JOURNAL_MAGIC + struct.pack(">IIIII", 0, 0, pages, 512, size)).ljust(512, b"\x00")
    sizes = []
    original = storage.shutil.rmtree
    monkeypatch.setattr(storage.shutil, "rmtree", lambda p, **k: sizes.extend(f.stat().st_size for f in Path(p).glob("copy.db")) or original(p, **k))
    res = run(SQLITE, Device({"databases/a.db": main, "databases/a.db-journal": journal}))
    assert max(sizes) == len(main) and res.status == "review" and any(f"롤백 저널 적용 제외({reason}" in e for e in res.evidence), (sizes, res.evidence)


def test_a_wal_cannot_enlarge_the_copy_on_the_pc(monkeypatch):
    main, wal = long_wal()
    order = ">" if wal[3] & 1 else "<"
    total = storage._wal_sum(wal[:24], order)
    frame = wal[32:36] + struct.pack(">I", 1_000_000) + wal[40:32 + 4120]
    total = storage._wal_sum(frame[:8] + frame[24:], order, *total)
    crafted = wal[:32] + frame[:16] + struct.pack(">2I", *total) + frame[24:]
    sizes = []
    original = storage.shutil.rmtree
    monkeypatch.setattr(storage.shutil, "rmtree", lambda p, **k: sizes.extend(f.stat().st_size for f in Path(p).glob("copy.db")) or original(p, **k))
    res = run(SQLITE, Device({"databases/a.db": main, "databases/a.db-wal": crafted}))
    assert max(sizes) == len(main) and res.status == "review", (sizes, res.summary, res.evidence)


@pytest.mark.parametrize("suffix", ["-journal", "-shm", "-wal"])
@pytest.mark.parametrize("kind", ["db", "text"])
def test_a_file_that_only_looks_like_a_side_file_is_judged(suffix, kind):
    body = make_db("CREATE TABLE auth (id INTEGER, session_key TEXT)", ("INSERT INTO auth VALUES (1, ?)", (HEX_KEY,))) if kind == "db" else f"token {JWT}\n"
    files = {"databases/notes": NOTES_DB, f"databases/notes{suffix}": body, "shared_prefs/app.xml": BENIGN}
    state: dict = {}
    adb = Device(files)
    for _ in range(2):                                                          # 두 번째는 이전 판정 재사용
        assert run(SQLITE if kind == "db" else PREFS, adb, state=state).status == "fail"


def test_a_real_shared_memory_file_is_counted_with_its_database():
    shm = b"\x18\xe2\x2d\x00" + bytes(range(1, 40)) + bytes(32725)
    adb, state = Device({"databases/a.db": NOTES_DB, "databases/a.db-shm": shm, "shared_prefs/app.xml": BENIGN}), {}
    for _ in range(2):
        res = run(PREFS, adb, state=state)
        assert res.status == "pass" and any("WAL·저널 1개 별도" in e for e in res.evidence), res.evidence
        assert run(SQLITE, adb).status == "pass"


def test_side_files_are_counted_once():
    main, wal, _ = wal_states()
    files = {"databases/a.db": main, "databases/a.db-wal": wal, "shared_prefs/app.xml": BENIGN}
    res = run(SQLITE, Device(files, denied=("databases/a.db", "databases/a.db-wal")))
    assert res.data["unread"] == 2, res.evidence
    assert run(SQLITE, Device(files), cancel=True).data["unread"] == 3
    line = run(PREFS, Device(files, denied=("databases/a.db", "databases/a.db-wal"))).evidence[1]
    assert "미판정 2" in line and "별도" not in line, line


# ---------------------------------------------------------------------------
# 메모리와 시간을 지나치게 쓰는 파일
# ---------------------------------------------------------------------------

def leveldb_file(blocks: list[tuple[bytes, int]], handles: list[tuple[int, int]] | None = None) -> bytes:
    """블록 [(내용, 압축 방식)] 으로 만든 LevelDB 테이블. handles: 색인에 적을 (위치, 크기) (없으면 블록마다 하나)."""
    out, places = bytearray(), []
    for body, kind in blocks:
        places.append((len(out), len(body)))
        out += body + bytes([kind]) + bytes(4)
    index = b""
    for offset, size in handles or places:
        value = _varint(offset) + _varint(size)
        index += _varint(0) + _varint(1) + _varint(len(value)) + b"k" + value
    index += struct.pack("<II", 0, 1)
    at = len(out)
    out += index + bytes(5)
    return bytes(out) + (_varint(0) + _varint(0) + _varint(at) + _varint(len(index))).ljust(40, b"\x00") + storage._LEVELDB_FOOT


def test_repeated_long_leveldb_keys_stay_within_the_limit(monkeypatch):
    monkeypatch.setattr(storage, "INFLATE_LIMIT", 20_000_000)
    body = _varint(0) + _varint(1_000_000) + _varint(0) + b"k" * 1_000_000 + (_varint(1_000_000) + _varint(0) + _varint(0)) * 2000 + struct.pack("<II", 0, 1)
    pairs, complete = storage.leveldb_table(leveldb_file([(body, 0)]), 20_000_000)
    assert not complete and sum(len(k) for k, _ in pairs) < 25_000_000
    record = kept_by(20, lambda: found("files/x/000005.ldb", leveldb_file([(body, 0)])))
    assert record["state"] == storage.UNREAD and "LevelDB 일부 해석 불가" in record["why"]


def test_a_damaged_leveldb_block_is_unpacked_once():
    packed = _varint(1_000_000) + b"\x0cabcd" + b"\x0e\x04\x00" * 300_000                # 머리말의 길이보다 길게 풀리는 블록
    table = leveldb_file([(packed, 1)], [(0, len(packed))] * 200)
    pairs, complete = kept_by(10, lambda: storage.leveldb_table(table))
    assert (pairs, complete) == ([], False)


def test_a_leveldb_log_of_small_fragments_is_linear():
    log = bytearray(b"\x00" * 4 + struct.pack("<HB", 0, 2))
    while len(log) < 4_000_000:
        room = 32768 - len(log) % 32768
        log += bytes(room) if room < 7 else b"\x00" * 4 + struct.pack("<HB", 0, 3) if room == 7 else b"\x00" * 4 + struct.pack("<HB", 1, 3) + b"x"
    kept_by(20, lambda: storage.leveldb_log(bytes(log)))


GENERATED = "CREATE TABLE u (id INTEGER PRIMARY KEY, big TEXT GENERATED ALWAYS AS (printf('%.*c', 500000, 'x')) VIRTUAL)"


def test_generated_values_of_many_rows_are_limited():
    db = make_db(GENERATED, "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3000) INSERT INTO u (id) SELECT i FROM n",
                 "CREATE TABLE auth (access_token TEXT)", ("INSERT INTO auth VALUES (?)", (JWT,)))
    res = kept_by(60, lambda: run(SQLITE, Device({"databases/a.db": db})))
    assert res.status == "fail" and any("값 크기 상한 초과" in e for e in res.evidence), res.evidence


def test_default_values_of_many_rows_are_limited():
    db = make_db("CREATE TABLE u (id INTEGER PRIMARY KEY)", "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20000) INSERT INTO u SELECT i FROM n",
                 f"ALTER TABLE u ADD COLUMN t TEXT DEFAULT '{'x' * 300_000}'")
    res = kept_by(60, lambda: run(SQLITE, Device({"databases/a.db": db})))
    assert res.status == "review" and any("값 크기 상한 초과" in e for e in res.evidence), res.evidence


def test_a_slow_generated_column_stops_soon_after_the_time_limit():
    db = make_db("CREATE TABLE u (id INTEGER PRIMARY KEY)", "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 400) INSERT INTO u SELECT i FROM n",
                 "ALTER TABLE u ADD COLUMN b INT GENERATED ALWAYS AS (instr(printf('%.*c', 300000, 'a'), printf('%.*c', 20000 + id, 'a') || 'b')) VIRTUAL")
    until = time.monotonic() + 1
    record = kept_by(15, lambda: storage.DatabaseJudge(storage.compile_rules(None), "a.db", lambda: time.monotonic() > until).run(storage.DatabaseParts(db)))
    assert record["state"] == storage.UNREAD


def test_unclosed_table_statements_are_searched_in_linear_time():
    text = "CREATE TABLE a(\n" * 100_000 + "CREATE TABLE users (id INTEGER, amount DECIMAL(10, 2), password TEXT)"
    assert kept_by(20, lambda: sensitive_tables(text)) == [("users", ["password"])]
    assert sensitive_tables(text, lambda: True) == []


@pytest.mark.parametrize("name, body", [
    ("shared_prefs/a.xml", "<map " + "<!DOCTYPE" * 80_000),
    ("files/www/app.js", "window.x={" + '"password":"",' * 40_000 + "}"), ("files/a.txt", "x={" + '"password":"",' * 40_000 + "}"),
    ("files/a.log", 'resp {"users":[' + '{"id":1,"password":null},' * 20_000), ("files/a.log", '{"id":1,"password":null},' * 20_000),
    ("files/a.json", '["x",\n' + "[\n" * 250_000), ("files/a.json", '{"a":\n' * 80_000), ("files/a.json", "[\n" * 100_000),
    ("files/app.log", '{"event":"start"}\n' + "[2026-01-02 10:00:00] screen opened: home, 12ms\n" * 40_000)])
def test_text_that_used_to_take_quadratic_time(name, body):
    record = kept_by(20, lambda: found(name, body))
    assert record["state"] in (storage.JUDGED, storage.UNREAD) and not any(x["level"] == "fail" for x in record["found"])
    until = time.monotonic() + 0.2
    kept_by(5, lambda: found(name, body, lambda: time.monotonic() > until))


def test_long_nested_names_do_not_use_memory_per_finding():
    import tracemalloc

    inner: object = {f"k{i:06d}": f"u{i}@ex.co" for i in range(10_000)}
    for i in range(300):
        inner = {f"{i:03d}{'n' * 77}": inner}
    body = json.dumps(inner)
    tracemalloc.start()
    record = found("files/a.json", body)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 100_000_000 and sum(record["more"].values()) + len(record["found"]) == 10_000, peak
    assert len(json.dumps(record)) < 60_000


@pytest.mark.parametrize("body", ["[" + "[]," * 1_500_000 + "0]", "<a>" + "<b/>" * 1_500_000 + "</a>"])
def test_compressed_structures_with_too_many_items_are_searched_as_text(body):
    record = found("files/a.gz", gzip.compress((body + f" {JWT}").encode()))
    assert "항목 수 상한 초과" in record["why"] and any("[JWT]" in x["text"] for x in record["found"]), record["why"]


def test_a_table_of_many_different_tokens_is_judged_quickly():
    rng = random.Random(5)
    rows = [(i, "eyJhbGciOiJIUzI1NiJ9." + rng.randbytes(rng.randint(100, 400)).hex() + ".c2ln" + str(i), f"android{i}") for i in range(2000)]
    db = make_db("CREATE TABLE history (id INTEGER, note TEXT, device TEXT)", rows={"history": rows})
    res = kept_by(25, lambda: run(SQLITE, Device({"databases/a.db": db})))
    assert res.data["hits"] >= 1


# ---------------------------------------------------------------------------
# 놓치던 표기
# ---------------------------------------------------------------------------

SESSION = f"session_key={HEX_KEY}\n"


@pytest.mark.parametrize("name, body, status", [
    ("files/app.log", "[INFO] boot {v=3}\n" + SESSION, "review"), ("files/.env", f"#ENV {{production}}\nAPI_SECRET={HEX_KEY}\n", "review"),
    ("files/app.properties", "# settings for {release}\n" + SESSION, "review"), ("files/a.ini", "[database] ; {prod}\n" + SESSION, "review"),
    ("files/app.log", '[2026-01-02 10:00:00] login request {"id":"hong","password":"Test-Pass-01"}\nx\n', "fail"),
    ("files/app.log", '[2026-01-02 10:00:00] response {"access_token":"%s"}\n' % JWT, "fail"),
    ("files/a.log", '[{"event":"boot"}]\nuser=hong\n' + SESSION, "review"), ("files/a.log", '["boot"]\n' + SESSION, "review"),
    ("files/a.log", '{"event":"boot"}\n' + SESSION, "review"),
    ("files/a.json", json.dumps({"log": "login password=)Tk9-test-pass done"}), "fail"),
    ("files/a.json", json.dumps({"log": "login password=;Tk9-test-pass"}), "fail"),
    ("shared_prefs/b.xml", '<map><string name="note">db password=&amp;Tk9-test-pass</string></map>', "fail"),
    ("files/a.txt", "x\npassword=)Kx9-test-pass\n", "fail"),
    ("files/a.json", json.dumps({"html": '<div data-user="{&quot;id&quot;:1,&quot;password&quot;:&quot;Test-Pass-01&quot;}"></div>'}), "fail"),
    ("files/a.json", '{"page":"<script>var c={&quot;api_key&quot;:&quot;%s&quot;}</script>"}' % HEX_KEY, "fail"),
    ("files/a.json", '{"password":"Test-Pass-01","lang":"ko","password":""}', "fail"),
    ("files/a.json", '[1,{"session_key":"%s","user":{"na' % HEX_KEY, "fail"), ("files/a.json", '[null,{"session_key":"%s","user":{"na' % HEX_KEY, "fail"),
    ("files/a.json", '{"items":[{"name":"password","value":"Test-Pass-01"}]}', "fail"),
    ("files/a.xml", f"<cfg><name>A & B</name><password>Test-Pass-01</password><session_key>{HEX_KEY}</session_key></cfg>", "fail"),
    ("files/a.xml", "<config><url>https://a.example/x?a=1&b=2</url><password>Test-Pass-01</password></config>", "fail"),
    ("files/a.xml", "<rec><password>Test-Pass-01</password></rec>\n<rec><password>Test-Pass-02</password></rec>", "fail"),
    ("files/a.xml", "<user><id>hong</id><password>Test-Pass-01</password><la", "fail"),
    ("files/a.xml", f"<config><t>a&nbsp;b</t><session_key>{HEX_KEY}</session_key></config>", "fail"),
    ("files/a.plist", '<?xml version="1.0"?><!DOCTYPE plist PUBLIC "-//A//DTD" "http://a.example/p.dtd"><plist version="1.0"><dict><key>password</key>'
                      "<string>Test-Pass-01</string></dict></plist>", "fail"),
    ("files/a.xml", "<config><entry><key>password</key><value>Test-Pass-01</value></entry></config>", "fail"),
    ("files/export.csv", "password,MyPass-2024\nlang,korean-kr\n", "fail"), ("files/export.csv", "hong,My_pass_2024\nkim,Other-secret-77\n", "fail"),
    ("files/u.csv", "id,wifi_password\n1,Test-Pass-01\n", "fail")])
def test_secrets_in_unusual_text(name, body, status):
    res = prefs(body, name)
    assert res.status == status, (res.summary, res.evidence)
    if status == "review":
        assert any("민감 키" in e for e in res.evidence), res.evidence


def test_a_password_starting_with_a_separator_in_a_database():
    db = make_db("CREATE TABLE m (id INTEGER, body TEXT)", ("INSERT INTO m VALUES (1, ?)", ("login password=&Tk9-test-pass",)))
    res = run(SQLITE, Device({"databases/a.db": db}))
    assert res.status == "fail" and any("password=&Tk9-test-pass" in e for e in res.evidence), res.evidence


@pytest.mark.parametrize("place", ["files/user_01012345678.txt", "files/rrn_900101-1234567.txt", "cache/me%3Fuser%3Dhong.test%40example.com"])
def test_personal_data_inside_file_names_is_found(place):
    res = run(PREFS, Device({"shared_prefs/app.xml": BENIGN, place: "x"}))
    assert res.status == "review" and any("파일 이름에 포함" in e and place in e for e in res.evidence), res.evidence


# ---------------------------------------------------------------------------
# 잘못 취약으로 보던 표기
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name, body", [
    ("files/lang/strings.xml", '<resources><string name="password">Password</string><string name="error_password">Check your password</string></resources>'),
    ("files/a.xml", '<cfg><string name="forgot_password">Forgot password?</string></cfg>'),
    ("files/a.html", '<div id="login"><label id="password-label">Password</label></div>'), ("files/a", '<div id="login"><label id="password">Password</label></div>'),
    ("files/help", '<html xmlns="http://www.w3.org/1999/xhtml"><body><h2 id="password">How to change your password</h2></body></html>'),
    ("files/a.svg", '<?xml version="1.0"?><svg><title id="pin">Map marker</title><text id="Enter_PIN">Enter PIN</text></svg>'),
    ("files/a.xml", '<cfg><property name="password">${env:DB_PASSWORD}</property></cfg>'), ("files/a.xml", "<root><pin>1712345678901</pin></root>"),
    ("files/a.json", '{"flags":{"otp":{"variant":"treatment","id":12},"access_token_v2":{"variant":"control-group","trackEvents":false}}}'),
    ("files/a.json", '{"password_reset":{"value":"on-variant","payload":null},"pin_code_setup":{"value":"treatment"}}'),
    ("files/a.json", '{"pin":{"image":"https://cdn.example.com/pin.png","w":10}}'), ("files/a.json", '{"cards":{"card_number":{"__typename":"CardNumber"}}}'),
    ("app_webview/Default/Preferences", '{"password_manager":{"profile_store_date_last_used_for_filling":"13350000000000000"}}'),
    ("files/a.json", '{"password":{"type":"string","format":"password","minLength":8}}'),
    ("shared_prefs/b.xml", '<map><long name="otp_sent" value="1712345678901" /><long name="pin_lockout_end" value="1712345678901" /></map>'),
    ("files/lang.csv", "password,Password\nusername,Username\ncancel,Cancel\n"), ("files/lang.csv", "password,비밀번호\nusername,아이디\ncancel,취소하기\n"),
    ("files/a.tsv", "pin\tlabel\tcolor\nicon_home\tHome\tred\nicon_shop\tShop\tblue\n"), ("files/e.csv", "event,token,otp\nscreen_open,homepage,disabled\n"),
    ("cache/http/3a2d.1", "/*! app v1 */\nwindow.app={send:function(e){return post({user:e.user,password:e.password})}};"),
    ("cache/http/3a2d.2", '/* eslint-disable */\ndefine(["x"],function(x){return {login:function(e){x.post({password:e.password})}}});'),
    ("cache/http/3a2d.3", "/** license */\nclass A{constructor(e){this.form={password:e.password}}}"),
    ("cache/http/3a2d.4", "/*! normalize.css v8 */\nhtml{line-height:1.15}\n.input-password:focus{border:1px solid red}\n"),
    ("cache/http/3a2d.5", "/* theme */\nbody{margin:0}\n#password:hover{color:red}\n")])
def test_screen_text_settings_and_scripts_are_not_a_stored_secret(name, body):
    res = prefs(body, name)
    assert res.status in ("pass", "review"), (res.summary, res.evidence)


def test_times_in_columns_named_after_a_code_are_not_secrets():
    db = make_db("CREATE TABLE u (id INTEGER, otp_sent INTEGER, pin_verified INTEGER)", "INSERT INTO u VALUES (1, 1712345678901, 1712345678)")
    res = run(SQLITE, Device({"databases/a.db": db}))
    assert res.status in ("pass", "review") and not res.data["hits"], (res.summary, res.evidence)
    assert "저장 값 없음" not in "\n".join(res.evidence)          # 시각도 저장한 값이다


def test_a_compressed_script_in_the_web_cache_is_not_a_stored_secret():
    def entry(url: bytes, content: bytes, headers: bytes) -> bytes:
        parts = (storage.CHROME_ENTRY + struct.pack("<III", 5, len(url), 0) + b"\x00" * 4 + url + content, bytes(12) + headers, bytes(12))
        return storage._CHROME_EOF.join(parts)

    script = b"window.app={login:function(e){return post({user:e.user,password:e.password})}};"
    head = b"HTTP/1.1 200\x00content-type:application/javascript\x00"
    path = "cache/WebView/Default/HTTP Cache/Cache_Data/0a1b2c3d4e5f6071_0"
    for body, extra in ((script, b""), (gzip.compress(script), b"content-encoding:gzip\x00")):
        res = run(PREFS, Device({"shared_prefs/app.xml": BENIGN, path: entry(b"1/0/https://shop.example/a.js", body, head + extra)}))
        assert res.status in ("pass", "review"), (res.summary, res.evidence)


def test_a_list_of_rules_in_a_database_row_is_not_a_secret():
    db = make_db("CREATE TABLE r (id INTEGER, body TEXT)", ("INSERT INTO r VALUES (1, ?)", ('{"password":[{"type":"min"}]}',)))
    assert run(SQLITE, Device({"databases/a.db": db})).status in ("pass", "review")
