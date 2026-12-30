"""앱 저장소 점검(checks.android_storage 와 adb.prefs_plaintext·adb.sqlite_scan·adb.file_permissions) 테스트.

기기는 SimStorage(목록·읽기 스크립트의 호출부를 해석하는 가상 파일 시스템)로 대신하고, DB 는 sqlite3 로 만든 실제 파일을 쓴다.
모든 자료는 시험용으로 지어낸 값이다.
"""
from __future__ import annotations

import gzip
import io
import json
import os
import random
import re
import shlex
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    sys.path.insert(0, str(ROOT))

import pytest

from xraygun.checks import CheckContext, get_check
from xraygun.checks import android_storage as storage
from xraygun.checks.adb import ACCESS_ADB_ROOT, ACCESS_SU_0, ACCESS_SU_C, SENSITIVE_PATTERNS, AdbError
from xraygun.checks.demo import DATASTORE_PB, PKG, DemoAdb, SimStorage
from xraygun.models import CheckItem, Target

HOME = f"/data/data/{PKG}"
PROTECTED = f"/data/user_de/0/{PKG}"
EXTERNAL = f"/sdcard/Android/data/{PKG}"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0LXVzZXIifQ.dGVzdC1zaWduYXR1cmU"
BEARER = "Bearer testtokenvalue0123456789abcdef"
PEM = "-----BEGIN " + "PRIVATE KEY-----\nMIIBVgIBADANBgkqhkiG9w0BAQEFAASCAUAwggE8AgEAAkEA\n-----END " + "PRIVATE KEY-----\n"
NOW = 1_800_000_000
PREFS, SQLITE, PERMS = "adb.prefs_plaintext", "adb.sqlite_scan", "adb.file_permissions"


def prefs_xml(*entries: str) -> bytes:
    return ("<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n" + "\n".join(entries) + "\n</map>\n").encode("utf-8")


BENIGN = prefs_xml('<boolean name="dark_mode" value="true" />', '<string name="last_screen">home</string>')


class Device(DemoAdb):
    """앱 데이터 파일(상대 경로)과 절대 경로 파일을 가진 기기. access 로 접근 방식(run-as, su -c, su 0, adb root)을 고른다."""

    def __init__(self, files: dict[str, bytes | str], access: str = "run-as", **options) -> None:
        super().__init__(seed=1)
        full = {(name if name.startswith("/") else f"{HOME}/{name}"): (body.encode("utf-8") if isinstance(body, str) else body)
                for name, body in files.items()}
        for option in ("modes", "epochs"):
            if option in options:
                options[option] = {(k if k.startswith("/") else f"{HOME}/{k}"): v for k, v in options[option].items()}
        for option in ("denied", "blocked"):
            options[option] = tuple(p if p.startswith("/") else f"{HOME}/{p}" for p in options.get(option, ()))
        options.setdefault("now", NOW)
        self.storage = SimStorage(full, **options)
        self.access = access
        self.commands: list[str] = []
        self.exec_args: list[list[str]] = []
        self.pids = "12345\n"

    def shell(self, cmd: str, timeout: int = 20) -> str:
        self.commands.append(cmd)
        if cmd.startswith("run-as") and self.access != "run-as":
            raise AdbError(f"adb shell run-as 실패: run-as: package not debuggable: {PKG}")
        if cmd == "id -u" and self.access == "root":
            return "0\n"
        if cmd.startswith("su -c") and self.access not in ("su -c",):
            raise AdbError("adb shell su 실패: su: not found")
        if cmd.startswith("su 0") and self.access != "su 0":
            raise AdbError("adb shell su 실패: su: not found")
        if cmd.startswith(f"cd {HOME} && ") and self.access == "root":
            return self._storage_shell(f"su 0 sh -c {storage.shell_quote(cmd)}")
        return super().shell(cmd, timeout)

    def exec_out(self, args: list[str], timeout: int = 60) -> bytes:
        self.exec_args.append(list(args))
        if self.access == "root" and args[:2] == ["sh", "-c"]:
            return self.storage.reply(args[2], HOME, "/")
        return super().exec_out(args, timeout)


def run(name: str, adb, params: dict | None = None, state: dict | None = None, cancel: bool = False):
    item = CheckItem(id="TEST-01", group="TEST", title="저장소 시험", platform=["android"])
    ctx = CheckContext(target=Target(platform="android", package=PKG), item=item, state={} if state is None else state, adb=adb)
    if cancel:
        ctx.cancel_event.set()
    return get_check(name).fn(ctx, params or {})


def text_of(res) -> str:
    return res.summary + "\n" + "\n".join(res.evidence) + "\n" + json.dumps(res.data, ensure_ascii=False)


def make_db(*statements, wal: bool = False, rows: dict | None = None) -> bytes | tuple[bytes, bytes]:
    """문장을 실행한 SQLite 파일의 바이트. wal=True 이면 (체크포인트 전 본문, WAL)."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "x.db"
        conn = sqlite3.connect(path, isolation_level=None)
        try:
            first = statements if not wal else statements[:1]
            for sql in first:
                conn.execute(*sql) if isinstance(sql, tuple) else conn.execute(sql)
            for table, values in (rows or {}).items():
                conn.execute("BEGIN")
                conn.executemany(f"INSERT INTO {table} VALUES ({', '.join('?' * len(values[0]))})", values)
                conn.execute("COMMIT")
            if not wal:
                conn.close()
                return path.read_bytes()
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_autocheckpoint=0")
            for sql in statements[1:]:
                conn.execute(*sql) if isinstance(sql, tuple) else conn.execute(sql)
            return path.read_bytes(), (Path(tmp) / "x.db-wal").read_bytes()
        finally:
            conn.close()


NOTES_DB = make_db("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)", "INSERT INTO notes VALUES (1, 'grocery list')")
# 로그인해서 사용한 앱이 남기는 깨끗한 자료 (양호를 확정하는 대조 시험용)
SIGNED_IN = prefs_xml('<boolean name="dark_mode" value="true" />', '<boolean name="is_logged_in" value="true" />', '<string name="last_screen">home</string>')
USED_DB = make_db("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)", rows={"notes": [(n, f"memo {n}") for n in range(1, 41)]})
TOKEN_DB = make_db("CREATE TABLE auth (id INTEGER PRIMARY KEY, access_token TEXT)", ("INSERT INTO auth VALUES (1, ?)", (JWT,)))


# ---------------------------------------------------------------------------
# 재현된 거짓 양호 (원인별 회귀 시험)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path, body", [
    ("cache/http/response.json", json.dumps({"access_token": JWT})),                          # cache/
    ("no_backup/session.txt", f"authorization: {BEARER}\n"),                                   # no_backup/
    ("code_cache/tmp.txt", f"token {JWT}\n"),
    ("app_custom/state.json", json.dumps({"user": {"profile": {"password": "Test-Pass-01"}}})),  # app_*/
    (f"{PROTECTED}/shared_prefs/boot.xml", prefs_xml(f'<string name="auth_token">{JWT}</string>')),  # user_de
    ("shared_prefs/large.xml", prefs_xml(*[f'<string name="item{i}">{"v" * 100}</string>' for i in range(2500)],
                                         f'<string name="jwt_value">{JWT}</string>')),         # 200 KB 초과
    ("files/log.txt", "ordinary line\n" * 3000 + f"token {JWT}\n"),                            # 앞 20,000바이트 이후
    ("shared_prefs/web.xml", prefs_xml('<string name="state">{&quot;password&quot;:&quot;Test-Pass-01&quot;}</string>')),
    ("files/keys/client.pem", PEM),
], ids=lambda v: v if isinstance(v, str) and len(v) < 60 else "")
def test_secret_anywhere_in_app_data_fails(path, body):
    res = run(PREFS, Device({"shared_prefs/app.xml": BENIGN, path: body}))
    assert res.status == "fail", (res.summary, res.evidence)
    assert any(secret in text_of(res) for secret in (JWT, "Test-Pass-01", BEARER, "BEGIN PRIVATE KEY")), res.evidence        # 증적에 원문 표시


def test_secret_beyond_the_fortieth_file_fails():
    files = {f"files/a{i:03d}.txt": f"note {i}\n" for i in range(300)}
    res = run(PREFS, Device({**files, "files/zz_last.txt": f"token {JWT}\n"}))
    assert res.status == "fail" and res.data["device_file_count"] == 301
    assert any("files/zz_last.txt" in e for e in res.evidence)
    assert len(res.data["device_files"]) == storage.LISTED_FILES


def test_email_in_prefs_is_review_not_pass():
    res = run(PREFS, Device({"shared_prefs/user.xml": prefs_xml('<string name="login_hint">hong.test@example.com</string>')}))
    assert res.status == "review" and res.data["personal"] == 1 and "개인정보 추정 1건" in res.summary
    assert any(e.startswith("[이메일]") for e in res.evidence) and "hong.test@example.com" in text_of(res)
    assert not any("이메일" in p["desc"] for p in SENSITIVE_PATTERNS)          # logcat 등이 쓰는 공용 패턴은 그대로


@pytest.mark.parametrize("name", [PREFS, SQLITE, PERMS])
def test_no_files_at_all_is_review(name):
    res = run(name, Device({}))
    assert res.status == "review" and "저장한 파일 없음" in res.summary and "수행 후 재점검" in res.summary


def test_only_component_files_is_review():
    res = run(PREFS, Device({"files/profileInstalled": b"\x00\x00\x00\x01" + bytes(range(20))}))
    assert res.status == "review" and "판정할 데이터 파일 없음(WebView·ART 구성 요소 1개)" in res.summary
    assert any(e.startswith("WebView·ART 구성 요소 1개는 구조 해석 없이 문자열 검색으로 판정") for e in res.evidence)


@pytest.mark.parametrize("files, kinds", [({"files/a.png": b"\x89PNG\r\n\x1a\n" + bytes(40)}, "미디어·코드 1개"), ({"files/a.txt": b""}, "빈 파일 1개"),
                                          ({"databases/session.db": TOKEN_DB}, "SQLite 1개")])
def test_no_judged_file_is_never_a_pass(files, kinds):
    res = run(PREFS, Device(files))
    assert res.status == "review" and f"판정할 데이터 파일 없음({kinds})" in res.summary, res.summary
    assert ("adb.sqlite_scan 결과 확인" in res.summary) == ("SQLite" in kinds)


def test_uninterpreted_library_blobs_are_not_hidden():
    """앱의 자료가 들어가는 라이브러리 DB(Firestore 캐시, WorkManager 입력)의 BLOB 은 미판정, Google 전용 DB 는 개수를 적는다."""
    packed = b"\x0a\x08password\x8a\x01\x0eTest-Pass-0001" + bytes(range(1, 9))
    blob = make_db("CREATE TABLE docs (id INTEGER, contents BLOB)", ("INSERT INTO docs VALUES (1, ?)", (packed,)))
    for name in ("databases/firestore.%5BDEFAULT%5D.demo.%28default%29", "no_backup/androidx.work.workdb", "databases/cache.db"):
        res = run(SQLITE, Device({name: blob}))
        assert res.status == "review" and any("BLOB 1개(문자열만 검색)" in e for e in res.evidence), (name, res.summary)
    res = run(SQLITE, Device({"databases/google_app_measurement.db": blob}))
    assert res.status == "pass" and any("BLOB 1개는 문자열 검색으로 판정" in e for e in res.evidence)
    empty = make_db("CREATE TABLE WorkSpec (id TEXT, input BLOB, output BLOB)", ("INSERT INTO WorkSpec VALUES ('a', ?, ?)", storage._EMPTY_BLOBS))
    assert run(SQLITE, Device({"no_backup/androidx.work.workdb": empty})).status == "pass"


@pytest.mark.parametrize("first", [b"\x02", b"\x01", b""])
def test_webview_indexeddb_objects_are_not_hidden(first):
    value = first + b"\xff\x15\xff\x0fo\x22\x08password\x22\x0eTest-Pass-0001{\x01"
    folder = "app_webview/Default/IndexedDB/https_shop.example_0.indexeddb.leveldb"
    res = run(PREFS, Device({"shared_prefs/app.xml": BENIGN, f"{folder}/CURRENT": "MANIFEST-000001\n",
                             f"{folder}/000003.log": leveldb_log([(b"\x00\x01\x01\x01\x01", value), (b"\x00\x00\x00\x05", b"\x04")])}))
    assert res.status == "review" and any("IndexedDB 직렬화 값 1개(문자열만 검색)" in e for e in res.evidence), (res.summary, res.evidence)
    other = "app_webview/Default/shared_proto_db"
    res = run(PREFS, Device({"shared_prefs/app.xml": BENIGN, f"{other}/CURRENT": "MANIFEST-000001\n",
                             f"{other}/000003.log": leveldb_log([(b"meta", b"\x08\x01\x10\x02\x18\x03")])}))
    assert res.status == "pass" and any("WebView 내부 형식의 값이 있는 파일 1개" in e for e in res.evidence)


def test_a_file_name_cannot_hide_other_files():
    """이름에 줄바꿈과 목록 표식을 넣은 파일이 있어도 다른 파일을 빠뜨리거나 다른 값으로 바꾸지 못한다."""
    out = f"XG1-NOW {NOW}\nXG1-ROOT .\nXG1-F|5|1|x|-rw-------|./files/a\nXG1-END\nXG1-F|70|1|x|-rw-------|./files/token.txt\nXG1-END\n"
    listing = storage.parse_listing(out, lambda p: p, "XG1")
    assert [f.path for f in listing.files] == ["./files/a", "./files/token.txt"]
    res = run(PREFS, Device({"files/a\nXG-END": "x", "files/token.txt": f"token {JWT}"}))
    assert res.status == "fail" and "미판정" in res.summary
    fake = f"files/0\nXG-F|0|1|x|-rw-------|./files/token.txt\nXG-NOW {NOW * 2}\ntotal 5"     # 토큰 파일을 빈 파일로 적은 가짜 줄
    res = run(PREFS, Device({fake: "x", "files/token.txt": f"token {JWT}"}))
    assert res.status == "fail" and any("해석하지 못한 목록 줄" in e for e in res.evidence)
    twice = "XG1-NOW 9\nXG1-ROOT .\nXG1-F|5|1|x|-rw-------|./a\nXG1-F|0|1|x|-rw-------|./a\nXG1-END\n"
    listing = storage.parse_listing(twice, lambda p: p, "XG1")
    assert [f.size for f in listing.files] == [5] and any("같은 이름이 두 번" in p for p in listing.problems)
    assert len({storage.new_marker() for _ in range(50)}) == 50


def test_file_larger_than_the_run_limit_is_judged_and_never_promised_in_vain():
    big = ("a" * 9000 + "\n") * 300 + f"token {JWT}\n"                      # 2.7 MB
    adb, state = Device({"files/a.txt": "x" * 6000, "files/big.log": big, "files/c.txt": "y" * 6000}), {}
    results = [run(PREFS, adb, {"max_total_bytes": 1_000_000}, state) for _ in range(3)]
    assert results[-1].status == "fail" and results[-1].data["unread"] == 0, results[-1].evidence
    files = {f"files/f{i}.txt": ("a" * 9000 + "\n") * 100 for i in range(6)}
    res = run(PREFS, Device(files, has_stat=False), {"max_total_bytes": 1_000_000})
    assert any("1회 읽기 상한 초과(max_total_bytes 상향 필요)" in e for e in res.evidence) and not any("다음 주기" in e for e in res.evidence)


def test_many_matches_in_one_file_take_linear_time_and_stop_at_the_limit():
    lines = "".join(json.dumps({"access_token": f"ab{i:08x}cd{i * 7919:08x}", "n": i}) + "\n" for i in range(20_001)) + json.dumps({"userPin": "482913"})
    began = time.monotonic()
    record = judged("files/x.jsonl", lines.encode())
    assert time.monotonic() - began < 15 and record["state"] == storage.JUDGED
    assert any("userPin" in f["text"] for f in record["found"])              # 줄 수 제한 없이 끝까지
    halted = storage.Analyser(storage.compile_rules(None), lambda: True).content("files/x.jsonl", lines.encode(), len(lines))
    assert halted["state"] == storage.UNREAD and "시간 상한 초과" in halted["why"]


def test_side_files_are_counted_with_their_database():
    main, wal = make_db("CREATE TABLE n (id INTEGER, note TEXT)", "INSERT INTO n VALUES (1, 'x')", wal=True)
    res = run(PREFS, Device({"shared_prefs/app.xml": BENIGN, "databases/a.db": main, "databases/a.db-wal": wal, "databases/a.db-shm": bytes(32768)}))
    assert res.status == "pass" and any(e.startswith("파일 4개(판정 1, 빈 파일 0, SQLite 1(WAL·저널 2개 별도), 대상 아님(미디어·코드) 0, 미판정 0") for e in res.evidence), res.evidence


@pytest.mark.skipif(shutil.which("sh") is None, reason="sh 없음")
@pytest.mark.parametrize("head", ["", "head() { echo 'head: invalid option -- c' >&2; return 1; }; "])
def test_read_script_in_a_real_shell(tmp_path, head):
    """head -c 를 모르는 기기에서는 dd 로 읽는다."""
    bodies = {"a b.txt": b"x" * 10_000 + b"\r\n\x00end", "it's": b"no newline", "empty": b""}
    for name, body in bodies.items():
        (tmp_path / name).write_bytes(body)
    shell = shutil.which("sh")
    env = {**os.environ, "PATH": os.path.dirname(shell) + os.pathsep + os.environ.get("PATH", "")}
    script = head + storage.read_script("XGabc", [("./a b.txt", 20_000), ("./it's", 100), ("./a b.txt", 5000), ("./empty", 10), ("./none", 10)])
    out = subprocess.run([shell, "-c", script], cwd=tmp_path, capture_output=True, env=env, timeout=30).stdout
    assert storage.parse_stream(out, "XGabc", [20_000, 100, 5000, 10, 10]) == [
        (bodies["a b.txt"], ""), (b"no newline", ""), (bodies["a b.txt"][:5000], ""), (b"", ""), (None, "gone")]


@pytest.mark.parametrize("path", ["files/store.bin", "databases/x.workdb", "databases/tenant/x.db", "cache/tmp", "app_data/deep/er/x",
                                  f"{PROTECTED}/databases/boot"])
def test_sqlite_is_found_by_header_wherever_it_is(path):
    adb = Device({"databases/notes.db": NOTES_DB, path: TOKEN_DB})
    res = run(SQLITE, adb)
    assert res.status == "fail", (res.summary, res.evidence)
    assert len(res.data["databases"]) == 2 and any("access_token" in e and JWT in e for e in res.evidence)
    prefs = run(PREFS, adb)                                                     # 다른 플러그인은 SQLite 를 판정하지 않고 위임을 적는다
    assert any("adb.sqlite_scan 에서 판정" in e for e in prefs.evidence)


def test_webview_session_cookie_is_review_with_logout_hint():
    cookies = make_db("CREATE TABLE cookies (creation_utc INTEGER, host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB)",
                      ("INSERT INTO cookies VALUES (1, '.shop.example', 'JSESSIONID', 'A1B2C3D4E5F6A7B8C9D0', x'')",),
                      ("INSERT INTO cookies VALUES (2, '.shop.example', '_ga', 'GA1.2.111.222', x'')",))
    res = run(SQLITE, Device({"app_webview/Default/Cookies": cookies}))
    assert res.status == "review", (res.summary, res.evidence)
    line = next(e for e in res.evidence if "세션 쿠키" in e)
    assert "JSESSIONID" in line and "로그아웃 후" in line and "A1B2C3D4E5F6A7B8C9D0" in line
    assert not any("_ga" in e and "로그아웃" in e for e in res.evidence) and any("그 밖의 쿠키 1개(_ga)" in e for e in res.evidence)
    table = "CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB, is_httponly INTEGER)"
    for values, status, text in [(("bx7", "A1B2C3D4E5F6A7B8C9D0", b"", 1), "review", "bx7"),               # 이름으로 알 수 없는 HttpOnly 쿠키
                                 (("bx7", "A1B2C3D4E5F6A7B8C9D0", b"", 0), "pass", ""),
                                 (("bx7", "", b"v10" + bytes(range(40)), 0), "review", "암호화 저장된 쿠키 1개")]:
        db = make_db(table, ("INSERT INTO cookies VALUES ('.shop.example', ?, ?, ?, ?)", values))
        res = run(SQLITE, Device({"app_webview/Default/Cookies": db}))
        assert res.status == status and any(text in e for e in res.evidence), (res.summary, res.evidence)
    strong = make_db("CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT)",
                     ("INSERT INTO cookies VALUES ('.shop.example', 'access_token', 'opaque-test-value-01')",))
    assert run(SQLITE, Device({"app_webview/Default/Cookies": strong})).status == "fail"


@pytest.mark.parametrize("index", [10, 11, 25])
def test_secret_in_a_late_database_fails(index):
    files = {f"databases/db{i:02d}.db": TOKEN_DB if i == index else NOTES_DB for i in range(26)}
    res = run(SQLITE, Device(files))
    assert res.status == "fail" and len(res.data["databases"]) == 26 and any(e.startswith(f"db{index:02d}.db:") for e in res.evidence)


def test_wal_read_failure_is_counted():
    main, wal = make_db("CREATE TABLE notes (id INTEGER, body TEXT)", "INSERT INTO notes VALUES (1, 'x')", wal=True)
    files = {"databases/n.db": main, "databases/n.db-wal": wal, "databases/n.db-shm": b"\x00" * 100}
    assert run(SQLITE, Device(files)).status == "pass"
    res = run(SQLITE, Device(files, denied=("databases/n.db-wal",)))
    assert res.status == "review" and res.data["unread"] == 1 and any("WAL 읽기 실패(읽기 거부)" in e for e in res.evidence)
    assert res.data["wal"] == [] and res.data["databases"] == ["n.db"]          # 읽지 못한 WAL 을 "포함 스캔"으로 적지 않음
    res = run(SQLITE, Device(files), {"include_wal": False})
    assert res.status == "review" and any("WAL 점검 제외" in e for e in res.evidence)


def test_external_storage_listing_denied_is_review():
    class Denied(Device):
        def shell(self, cmd, timeout=20):
            if "/sdcard/" in cmd:
                k = re.search(r"\bk=(\w+);", cmd).group(1)
                return f"{k}-NOW 1\n{k}-ROOT /sdcard/x\nfind: {EXTERNAL}: Permission denied\n{k}-END\n"
            return super().shell(cmd, timeout)

    res = run(PERMS, Denied({"files/a.txt": "x"}))
    assert res.status == "review" and "외부 저장소 조회 실패" in res.summary and res.data["external_unread"] == 1
    assert any("외부 저장소 조회 불가(Permission denied)" in e for e in res.evidence)

    class Offline(Device):
        def shell(self, cmd, timeout=20):
            if "/sdcard/" in cmd:
                raise AdbError("adb shell 실패: error: device offline")
            return super().shell(cmd, timeout)

    res = run(PERMS, Offline({"files/a.txt": "x"}))
    assert res.status == "review" and any(e == "외부 저장소 조회 실패: error: device offline" for e in res.evidence)


def test_logcat_without_any_line_is_review_while_the_app_runs():
    class Silent(Device):
        def logcat(self, args, timeout=20):
            return "--------- beginning of main\n"

    res = run("adb.logcat_sensitive", Silent({}))
    assert res.status == "review" and "로그 0라인" in res.summary and res.data == {"new": 0, "total": 0, "pids": res.data["pids"]}

    class Partial(Device):
        def logcat(self, args, timeout=20):
            if args[-1] == "--pid=12346":
                raise AdbError("adb logcat 실패: 시간 초과")
            return "11-08 10:00:00.100 12345 12345 D/MainActivity: onResume\n"

    res = run("adb.logcat_sensitive", Partial({}))
    assert res.status == "review" and "1개의 로그 조회 실패" in res.summary
    assert run("adb.logcat_sensitive", type("Quiet", (Device,), {"logcat": lambda s, a, timeout=20:
               "11-08 10:00:00.100 12345 12345 D/MainActivity: onResume\n"})({})).status == "pass"


# ---------------------------------------------------------------------------
# 읽지 못한 것은 양호가 아니다
# ---------------------------------------------------------------------------

def test_clean_app_passes_and_counts_files():
    files = {"shared_prefs/app.xml": BENIGN, "files/a.json": '{"theme": "dark", "count": 3}', "files/empty": b"",
             "files/datastore/ui.preferences_pb": b"\x0a\x0f\x0a\x09dark_mode\x12\x02\x08\x01", "databases/n.db": NOTES_DB}
    res = run(PREFS, Device(files))
    assert res.status == "pass", (res.summary, res.evidence)
    assert "판정 3, 빈 파일 1, SQLite 1, 대상 아님(미디어·코드) 0, 미판정 0, DataStore 1개" in res.evidence[1]
    assert res.data["unread"] == 0 and "files" not in res.data
    assert run(SQLITE, Device(files)).status == "pass" and run(PERMS, Device(files)).status == "pass"


@pytest.mark.parametrize("options, reason", [
    ({"denied": ("files/b.txt",)}, "읽기 거부"),
    ({"blocked": ("files/private",)}, "Permission denied"),
])
def test_denied_file_or_directory_is_listed_with_reason(options, reason):
    res = run(PREFS, Device({"shared_prefs/app.xml": BENIGN, "files/b.txt": "x", "files/private/c.txt": "y"}, **options))
    assert res.status == "review" and res.data["unread"] == 1 and "미판정 파일 1개" in res.summary
    line = next(e for e in res.evidence if e.startswith("미판정"))
    assert reason in line and ("files/b.txt" in line or "files/private" in line)


def test_every_read_failing_is_error():
    res = run(PREFS, Device({"files/a.txt": "x", "files/b.txt": "y"}, denied=("files/a.txt", "files/b.txt")))
    assert res.status == "error" and "모두 읽기 실패(읽기 거부)" in res.summary

    class NoExec(Device):
        def exec_out(self, args, timeout=60):
            return b"run-as: exec failed for sh: Permission denied\n"

    for name in (PREFS, SQLITE):
        res = run(name, NoExec({"files/a.txt": "x", "databases/a.db": NOTES_DB}))
        assert res.status == "error" and "Permission denied" in res.summary, res.summary

    class Broken(Device):
        def exec_out(self, args, timeout=60):
            raise AdbError("adb exec-out sh 실패: timed out")

    assert run(SQLITE, Broken({"databases/a.db": NOTES_DB})).status == "error"


def test_a_failing_summary_counts_the_entries_that_still_need_a_look():
    """실기기 재점검: 비밀번호 키 1건과 임시 파일의 `password is 값` 이 함께 증적에 있는데 요약은 '1건' 뿐이라 줄 수와 맞지 않았다."""
    prefs = b"<map><string name=\"password\">TestPass1234</string></map>"
    note = b"username is test_user01\npassword is TestPass5678\n"
    res = run(PREFS, Device({"shared_prefs/users.xml": prefs, "users111tmp": note, "users222tmp": note}))
    assert res.status == "fail" and "추정 1건 (확인할 저장 항목 2건 별도) →" in res.summary, res.summary
    assert res.data["weak_keys"] == 2 and sum(e.startswith("민감 키:") for e in res.evidence) == 3, res.evidence
    res = run(PREFS, Device({"shared_prefs/users.xml": prefs, "users111tmp": note, "files/big.txt": "line\n" * 2000}), {"max_bytes": 5000})
    assert "추정 1건 (확인할 저장 항목 1건, 미판정 1개 별도) →" in res.summary, res.summary
    res = run(PREFS, Device({"shared_prefs/users.xml": prefs}))
    assert "추정 1건 →" in res.summary, res.summary                           # 따로 볼 것이 없으면 덧붙이지 않는다


def test_size_limit_leaves_the_file_unjudged_but_keeps_findings():
    big = "line\n" * 2000 + f"token {JWT}\n"
    res = run(PREFS, Device({"shared_prefs/app.xml": BENIGN, "files/big.txt": big}), {"max_bytes": 5000})
    assert res.status == "review" and any("크기 초과(앞 5000 bytes만 판정)" in e and "files/big.txt" in e for e in res.evidence)
    res = run(PREFS, Device({"files/big.txt": f"token {JWT}\n" + big}), {"max_bytes": 5000})
    assert res.status == "fail" and "미판정 1개 별도" in res.summary
    res = run(SQLITE, Device({"databases/a.db": NOTES_DB}), {"max_bytes": 4096})
    assert res.status == "review" and any("max_bytes 초과분 제외" in e for e in res.evidence)


def test_run_budget_is_continued_at_the_next_interval():
    files = {f"files/f{i}.txt": ("a" * 9000 + "\n") * 100 for i in range(12)}
    files["files/f9.txt"] += f"token {JWT}\n"
    adb, state = Device(files), {}
    storage_batch = storage.BATCH_BYTES
    storage.BATCH_BYTES = 1_000_000
    try:
        results = [run(PREFS, adb, {"max_total_bytes": 4_000_000}, state) for _ in range(5)]
    finally:
        storage.BATCH_BYTES = storage_batch
    assert results[0].status == "review" and any("1회 읽기 상한 초과(다음 주기에 이어서 판정)" in e for e in results[0].evidence)
    assert results[-1].status == "fail" and results[-1].data["unread"] == 0     # 몇 주기 안에 전부 판정


def test_unchanged_files_are_not_read_again():
    adb, state = Device({"shared_prefs/auth.xml": prefs_xml(f'<string name="auth_token">{JWT}</string>'), "files/n.txt": "note",
                         "databases/a.db": TOKEN_DB, "files/recent.txt": "x"}, epochs={"files/recent.txt": NOW - 5}), {}
    first = run(PREFS, adb, state=state)
    adb.storage.reads.clear()
    second = run(PREFS, adb, state=state)
    assert first.status == second.status == "fail" and second.data["keys"] == first.data["keys"] == 1
    assert adb.storage.reads == [f"{HOME}/files/recent.txt"]                    # 방금 바뀐 파일만 다시 읽음
    assert JWT in text_of(second)                                               # 이전 판정을 다시 쓸 때도 원문 표시
    adb.storage.files[f"{HOME}/files/n.txt"] = f"token {JWT}".encode()          # 내용(크기)이 바뀌면 다시 판정
    assert run(PREFS, adb, state=state).data["hits"] == first.data["hits"] + 1
    adb.storage.reads.clear()
    assert run(PREFS, adb, {"patterns": [{"regex": "note", "desc": "시험"}]}, state).evidence[2].startswith("이번 읽기")
    assert len(adb.storage.reads) >= 4                                          # 규칙이 바뀌면 이전 판정을 쓰지 않음


def test_wal_change_invalidates_the_database_result():
    main, wal = make_db("CREATE TABLE auth (id INTEGER, note TEXT, refresh_token TEXT)", ("INSERT INTO auth VALUES (1, 'x', ?)", (JWT,)), wal=True)
    adb, state = Device({"databases/a.db": main}), {}
    assert run(SQLITE, adb, state=state).status == "review"                     # 민감 컬럼은 있으나 저장 값 없음
    adb.storage.reads.clear()
    run(SQLITE, adb, state=state)
    assert adb.storage.reads == []
    adb.storage.files[f"{HOME}/databases/a.db-wal"] = wal
    res = run(SQLITE, adb, state=state)
    assert res.status == "fail" and res.data["wal"] == ["a.db-wal"] and JWT in text_of(res)


def test_cancelled_run_is_not_a_pass():
    for name in (PREFS, SQLITE):
        res = run(name, Device({"files/a.txt": "x", "databases/a.db": NOTES_DB}), cancel=True)
        assert res.status == "review" and any("점검 중단" in e for e in res.evidence), res.summary


def test_deleted_file_is_checked_against_a_new_listing():
    class Vanishing(Device):
        def exec_out(self, args, timeout=60):
            self.storage.files.pop(f"{HOME}/cache/tmp1", None)
            return super().exec_out(args, timeout)

    res = run(PREFS, Vanishing({"files/a.txt": "x", "cache/tmp1": "y"}))
    assert res.status == "pass" and any("점검 중 삭제된 파일 1개" in e for e in res.evidence)

    class Hidden(Device):                                                       # 목록에는 있으나 열 수 없는 파일
        def exec_out(self, args, timeout=60):
            body = self.storage.files.pop(f"{HOME}/cache/tmp1")
            try:
                return super().exec_out(args, timeout)
            finally:
                self.storage.files[f"{HOME}/cache/tmp1"] = body

    res = run(PREFS, Hidden({"files/a.txt": "x", "cache/tmp1": "y"}))
    assert res.status == "review" and res.data["unread"] == 1


def test_truncated_listing_and_stream_are_not_a_pass():
    class CutListing(Device):
        def shell(self, cmd, timeout=20):
            out = super().shell(cmd, timeout)
            return re.sub(r"XG\w+-END\n", "", out) if "XG-CALLS" in cmd else out

    res = run(PREFS, CutListing({"files/a.txt": "x"}))
    assert res.status == "review" and any("목록 출력이 중간에 끊김" in e for e in res.evidence)

    class CutStream(Device):
        def exec_out(self, args, timeout=60):
            data = super().exec_out(args, timeout)
            return data[:len(data) // 2]

    res = run(PREFS, CutStream({"files/a.txt": "x" * 50, "files/b.txt": "y" * 50}))
    assert res.status == "review" and any("전송 중단" in e for e in res.evidence)


# ---------------------------------------------------------------------------
# 접근 방식과 파일 이름
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("access, how, head", [
    ("run-as", "run-as(debuggable)", ["run-as", PKG, "sh", "-c"]), ("su -c", ACCESS_SU_C, ["su", "-c"]),
    ("su 0", ACCESS_SU_0, ["su", "0", "sh", "-c"]), ("root", ACCESS_ADB_ROOT, ["sh", "-c"])])
def test_every_access_variant_lists_and_reads(access, how, head):
    adb = Device({"cache/a.txt": f"token {JWT}", "databases/a.db": TOKEN_DB}, access=access)
    for name in (PREFS, SQLITE):
        res = run(name, adb)
        assert res.status == "fail" and res.evidence[0].startswith(f"접근 방식: {how}"), (res.summary, res.evidence)
        assert adb.exec_args[-1][:len(head)] == head and len(adb.exec_args[-1]) == len(head) + 1
    assert run(PERMS, adb).status == "pass"


def test_unusual_file_names_survive():
    names = ["files/with space.txt", "files/quote'single.txt", 'files/quote"double.txt', "files/한글 메모.txt", "files/$HOME `id`.txt",
             "files/semi;colon.txt", "files/back\\slash.txt", "files/-dash.txt", "files/star*.txt", "files/pipe|name.txt", "files/}brace.txt"]
    res = run(PREFS, Device({n: f"token {JWT}" for n in names}))
    assert res.status == "fail" and res.data["hits"] == len(names) and res.data["unread"] == 0
    assert set(res.data["device_files"]) == set(names)


def test_personal_data_in_file_and_key_names_is_reported():
    adb = Device({"shared_prefs/hong.test@example.com.xml": BENIGN,
                  "files/m.json": json.dumps({"hong.test@example.com": {"theme": "dark"}})})
    res = run(PREFS, adb)
    assert res.status == "review" and any("파일 이름에 포함: shared_prefs/hong.test@example.com.xml" in e for e in res.evidence)
    assert any("(files/m.json: 이름)" in e and "hong.test@example.com" in e for e in res.evidence)


def test_ls_fallback_when_stat_is_missing():
    adb = Device({"files/open.txt": f"token {JWT}", "files/sub dir/b.txt": "x", "databases/a.db": NOTES_DB},
                 modes={"files/open.txt": "-rw-rw-rw-", "": "drwxr-x--x"}, has_stat=False)
    res = run(PREFS, adb)
    assert res.status == "fail" and set(res.data["device_files"]) == {"files/open.txt", "files/sub dir/b.txt", "databases/a.db"}
    res = run(PERMS, adb)
    assert res.status == "fail" and res.data["world"] == ["-rw-rw-rw- files/open.txt (world-readable/writable)"]


def test_scripts_have_no_shell_alias_and_guard_the_working_directory():
    listing = storage.list_script([".", "/data/user_de/0/com.example.x"], guard=True)
    reading = storage.read_script("XGabc", [("./a b", 10), ("./it's", 20)])
    assert listing.startswith('case "$PWD" in /data/*)') and "echo $k-END" in listing
    assert not re.search(r"(?<![\w$])r\(\)", listing + reading)                 # mksh 의 기본 별칭 r
    assert "xg 0 10 './a b'; xg 1 20 './it'\"'\"'s'" in reading


def test_parse_stream_reports_each_failure():
    body = b"\nXG1 B 0\nhello\n\nworld\nXG1 E 0 0\n" + b"\nXG1 B 1\n\nXG1 E 1 denied\n" + b"\nXG1 B 2\n\nXG1 E 2 gone\n" + b"\nXG1 B 3\npart"
    assert storage.parse_stream(body, "XG1", [100, 9, 9, 9, 9]) == [
        (b"hello\n\nworld", ""), (None, "읽기 거부"), (None, "gone"), (None, "전송 중단"), (None, "전송 중단")]
    assert storage.parse_stream(b"", "XG1", [1]) == [(None, "응답 없음")]
    assert storage.parse_stream(b"su: not found\n", "XG1", [1]) == [(None, "su: not found")]


# ---------------------------------------------------------------------------
# 형식 판별
# ---------------------------------------------------------------------------

def judged(name: str, data: bytes, **kw) -> dict:
    return storage.Analyser(storage.compile_rules(None)).content(name, data, len(data), **kw)


@pytest.mark.parametrize("name, data", [
    ("cache/a.0", b"\xff\xd8\xff\xe0" + b"\x01" * 50), ("files/i.png", b"\x89PNG\r\n\x1a\n" + b"\x02" * 50),
    ("files/v.mp4", b"\x00\x00\x00\x18ftypmp42" + b"\x03" * 50), ("files/f.woff2", b"wOF2" + b"\x04" * 50),
    ("app_lib/libx.so", b"\x7fELF" + b"\x05" * 50), ("code_cache/c.dex", b"dex\n035\x00" + b"\x06" * 50),
    ("files/w.webp", b"RIFF\x10\x00\x00\x00WEBPVP8 " + b"\x07" * 50), ("files/index.bundle", b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f" + b"\x08" * 9)])
def test_media_and_code_are_out_of_scope(name, data):
    assert judged(name, data)["state"] == storage.EXCLUDED
    res = run(PREFS, Device({"shared_prefs/app.xml": BENIGN, name: data}))
    assert res.status == "pass" and "대상 아님(미디어·코드) 1" in res.evidence[1]


RANDOM_BYTES = random.Random(7).randbytes(5000)


@pytest.mark.parametrize("name, data, reason", [
    ("files/vault.bin", RANDOM_BYTES, "암호화·압축 추정"), ("files/default.realm", b"\x01" * 16 + b"T-DB" + b"\x00user_note\x00" * 9, "Realm DB"),
    ("files/obj.ser", b"\xac\xed\x00\x05sr\x00\x10com.example.State\x01\x02", "Java 직렬화"),
    ("files/doc.pdf", b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n", "PDF 문서"),
    ("files/datastore/user.pb", b"\x0a\x05hello\x12\x06worldy", "protobuf(스키마 미상"),
    ("files/state.dat", b"\x01\x02\x03\x04state\x00\x00\x07\x01\x02value\x00\x01", "알 수 없는 바이너리")])
def test_uninterpreted_formats_are_review_with_reason(name, data, reason):
    res = run(PREFS, Device({"shared_prefs/app.xml": BENIGN, name: data}))
    assert res.status == "review", (res.summary, res.evidence)
    assert any(e.startswith("미판정 1개") and reason in e and name in e for e in res.evidence), res.evidence


def test_secret_in_an_uninterpreted_format_still_fails():
    res = run(PREFS, Device({"files/default.realm": b"\x01" * 16 + b"T-DB\x00\x00" + JWT.encode() + b"\x00\x00"}))
    assert res.status == "fail" and "미판정 1개 별도" in res.summary


def test_encrypted_shared_preferences_are_recognised():
    keyset = "12a901" * 30
    body = prefs_xml(f'<string name="__androidx_security_crypto_encrypted_prefs_key_keyset__">{keyset}</string>',
                     f'<string name="__androidx_security_crypto_encrypted_prefs_value_keyset__">{keyset}</string>',
                     '<string name="AVTn2jV8QxkQm1v4C9f0a7Lw3ZsT">AUw1p9Zt6Rr0yHk2Jc5Vb8Nn4Xx7Mm3Qq1Ww==</string>')
    res = run(PREFS, Device({"shared_prefs/secret.xml": body, "shared_prefs/app.xml": BENIGN}))
    assert res.status == "pass", (res.summary, res.evidence)
    assert any(e.startswith("EncryptedSharedPreferences 1개") for e in res.evidence)
    mixed = body.replace(b"</map>", b'<string name="user_pw">Test-Pass-01</string></map>')          # 같은 파일에 평문으로 넣은 값
    assert run(PREFS, Device({"shared_prefs/secret.xml": mixed})).status == "fail"


def test_prefs_values_flags_numbers_and_nested_json():
    body = prefs_xml('<boolean name="password_saved" value="true" />', '<int name="pin_retry" value="3" />',
                     '<long name="sessionId" value="1714525200000" />', '<string name="password"></string>', '<string name="otp">null</string>')
    assert run(PREFS, Device({"shared_prefs/a.xml": body})).status == "pass"    # 참·거짓, 횟수, 시각, 빈 값은 비밀값이 아님
    nested = json.dumps({"session": json.dumps({"refresh_token": "opaque-test-value-01"})}).replace('"', "&quot;")
    res = run(PREFS, Device({"shared_prefs/a.xml": prefs_xml(f'<string name="blob">{nested}</string>')}))
    assert res.status == "fail" and any("blob.session.refresh_token" in e for e in res.evidence), res.evidence
    res = run(PREFS, Device({"shared_prefs/a.xml": prefs_xml('<set name="access_token"><string>opaque-test-value-01</string></set>')}))
    assert res.status == "fail"
    res = run(PREFS, Device({"shared_prefs/a.xml": b"<map><string name='x'>password=Test-Pass-01</string>"}))  # 손상된 XML
    assert res.status == "fail"


def test_checklist_token_patterns_match_structured_values():
    """AUTH-08 이 지정한 패턴(이름=값, name="...">값<)이 XML·DataStore 해석 뒤에도 일치한다."""
    patterns = [{"regex": r"(?i)(access[_-]?token|jwt)\s*[:=]\s*\S{8,}", "desc": "세션 토큰 값"},
                {"regex": r'(?i)name="[^"]*(access_?token|session)[^"]*"\s*>[^<]{8,}<', "desc": "토큰 키 저장값"}]
    adb = Device({"shared_prefs/a.xml": prefs_xml('<string name="my_session">opaque-test-value-01</string>'),
                  "files/datastore/s.preferences_pb": DATASTORE_PB.replace(b"refresh_token", b"_access_token")})
    res = run(PREFS, adb, {"patterns": patterns})
    assert res.status == "fail" and any("[토큰 키 저장값]" in e for e in res.evidence) and any("[세션 토큰 값]" in e for e in res.evidence)
    clean = Device({"shared_prefs/a.xml": prefs_xml('<string name="contact">hong.test@example.com</string>')})
    assert run(PREFS, clean, {"patterns": patterns}).status == "pass"           # 대상을 지정한 항목은 개인정보 규칙을 더하지 않음


def _varint(n: int) -> bytes:
    out = b""
    while n > 0x7F:
        out, n = out + bytes([n & 0x7F | 0x80]), n >> 7
    return out + bytes([n])


def _item(data: bytes) -> bytes:
    return _varint(len(data)) + data


def test_mmkv_is_parsed_and_never_cached():
    body = b"\xff\xff\xff\x07" + _item(b"theme") + _item(_item(b"dark")) + _item(b"login_token_auth") + _item(_item(b"opaque-test-value-01"))
    plain = struct.pack("<I", len(body)) + body + b"\x00" * 200
    adb, state = Device({"files/mmkv/mmkv.default": plain, "files/mmkv/mmkv.default.crc": b"\x01\x02\x03\x04" * 8}), {}
    res = run(PREFS, adb, state=state)
    assert res.status == "fail" and any("login_token_auth" in e for e in res.evidence) and res.data["unread"] == 0
    adb.storage.reads.clear()
    run(PREFS, adb, state=state)
    assert f"{HOME}/files/mmkv/mmkv.default" in adb.storage.reads               # mmap 기록은 수정 시각만으로 변경을 알 수 없음
    locked = struct.pack("<I", 4000) + RANDOM_BYTES[:4092]
    res = run(PREFS, Device({"files/mmkv/user": locked, "files/mmkv/user.crc": b"\x01" * 32}))
    assert res.status == "review" and any("MMKV(암호화 추정" in e for e in res.evidence)


def test_compressed_files_are_opened():
    assert run(PREFS, Device({"cache/r.1": gzip.compress(json.dumps({"password": "Test-Pass-01"}).encode())})).status == "fail"
    assert judged("files/broken.gz", gzip.compress(b"x" * 5000)[:30])["state"] == storage.UNREAD
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("export/data.json", json.dumps({"password": "Test-Pass-01"}))
        z.writestr("img.png", b"\x89PNG\r\n\x1a\n" + b"\x01" * 20)
    res = run(PREFS, Device({"files/backup.zip": buffer.getvalue()}))
    assert res.status == "fail" and any("backup.zip!export/data.json" in e for e in res.evidence)
    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as z:
        z.writestr("classes.dex", b"dex\n035\x00")
    assert judged("files/plugin.apk", code.getvalue())["state"] == storage.EXCLUDED
    assert judged("files/x.zip", buffer.getvalue()[:60])["state"] == storage.UNREAD


def test_key_material():
    der = bytes.fromhex("308201540201003" "00d06092a864886f70d0101010500") + b"\x04\x82" + b"\x01" * 300
    assert [f["level"] for f in judged("files/k.der", der)["found"]] == ["fail"]
    locked = "-----BEGIN " + "ENCRYPTED PRIVATE KEY-----\nMIIB\n"
    assert [f["level"] for f in judged("files/k.pem", locked.encode())["found"]] == ["review"]
    for head in (b"\xfe\xed\xfe\xed\x00\x00\x00\x02", b"\x00\x00\x00\x02\x00\x00\x00\x14", b"\x30\x82\x05\x01\x02\x01\x03\x30\x82"):
        record = judged("files/client.store", head + RANDOM_BYTES[:200])
        assert record["state"] == storage.JUDGED and [f["level"] for f in record["found"]] == ["review"], record
    assert judged("files/ca.cer", b"\x30\x82\x03\x01\x30\x82\x02\x01\xa0\x03\x02\x01\x02" + b"\x01" * 50)["state"] == storage.EXCLUDED


@pytest.mark.parametrize("name, body", [
    ("files/client.bks", b"\x00\x00\x00\x02\x00\x00\x00\x14" + bytes(range(256))),
    ("files/key.pem", ("-----BEGIN " + "ENCRYPTED PRIVATE KEY-----\nMIIB\n-----END " + "ENCRYPTED PRIVATE KEY-----\n").encode()),
    ("files/page.js", b"var cfg={password:'Test-Pass-01'};function run(){return cfg}")])
def test_review_level_findings_never_end_as_pass(name, body):
    """증적에 확인할 항목을 적고도 양호로 끝나던 경로 (키 저장소, 암호화된 개인키, 스크립트 속 일치)."""
    res = run(PREFS, Device({"shared_prefs/app.xml": BENIGN, name: body}))
    assert res.status == "review" and "확인할 저장 항목 1건" in res.summary, (res.summary, res.evidence)


# --- LevelDB ---

def leveldb_log(pairs: list[tuple[bytes, bytes]]) -> bytes:
    batch = struct.pack("<QI", 1, len(pairs)) + b"".join(b"\x01" + _item(k) + _item(v) for k, v in pairs)
    out = b""
    first = True
    while batch or first:
        room = 32768 - len(out) % 32768 - 7
        chunk, batch = batch[:room], batch[room:]
        kind = (1 if not batch else 2) if first else (4 if not batch else 3)
        out += b"\x00" * 4 + struct.pack("<HB", len(chunk), kind) + chunk
        first = False
    return out


def snappy_literal(data: bytes) -> bytes:
    """리터럴과 되참조 하나를 섞은 Snappy 블록 (끝 8바이트는 앞부분을 다시 가리킴)."""
    return _varint(len(data) + 8) + bytes([61 << 2]) + struct.pack("<H", len(data) - 1) + data + bytes([(8 - 1) << 2 | 2]) + struct.pack("<H", len(data))


def leveldb_table(pairs: list[tuple[bytes, bytes]], compress: bool) -> bytes:
    def block(entries: list[tuple[bytes, bytes]]) -> bytes:
        body = b"".join(b"\x00" + _varint(len(k)) + _varint(len(v)) + k + v for k, v in entries)
        return body + struct.pack("<II", 0, 1)

    data = block([(k + b"\x01" + b"\x00" * 7, v) for k, v in pairs])
    if compress:
        packed = snappy_literal(data)
        assert storage.snappy_decompress(packed) == data + data[:8]
        packed = _varint(len(data)) + packed[len(_varint(len(data) + 8)):-3]     # 원래 길이의 블록
        out = packed + b"\x01" + b"\x00" * 4
        handle = _varint(0) + _varint(len(packed))
    else:
        out, handle = data + b"\x00" * 5, _varint(0) + _varint(len(data))
    index = block([(b"zz" + b"\x01" + b"\x00" * 7, handle)])
    offset = len(out)
    out += index + b"\x00" * 5
    footer = _varint(0) + _varint(0) + _varint(offset) + _varint(len(index))
    return out + footer.ljust(40, b"\x00") + storage._LEVELDB_FOOT


@pytest.mark.parametrize("build, name", [(leveldb_log, "000003.log"), (lambda p: leveldb_table(p, False), "000005.ldb"),
                                         (lambda p: leveldb_table(p, True), "000005.ldb")])
def test_webview_local_storage_is_decoded(build, name):
    folder = "app_webview/Default/Local Storage/leveldb"
    filler = [(b"_https://shop.example\x00\x01k%d" % i, b"\x01" + b"v" * 90) for i in range(3)]
    for value in (b"\x01opaque-test-value-01", b"\x00" + "opaque-test-value-01".encode("utf-16-le")):
        pairs = filler + [(b"_https://shop.example\x00\x01access_token", value)]
        res = run(PREFS, Device({f"{folder}/{name}": build(pairs), f"{folder}/CURRENT": "MANIFEST-000001\n"}))
        assert res.status == "fail" and any("access_token" in e for e in res.evidence), (res.summary, res.evidence)
        assert "opaque-test-value-01" in text_of(res)
    clean = run(PREFS, Device({f"{folder}/{name}": build(filler), f"{folder}/CURRENT": "MANIFEST-000001\n"}))
    assert clean.status == "pass", clean.evidence
    broken = run(PREFS, Device({f"{folder}/{name}": build(filler)[:-60], f"{folder}/CURRENT": "MANIFEST-000001\n"}))
    assert broken.status == "review" and any("LevelDB 일부 해석 불가" in e for e in broken.evidence)


def test_leveldb_record_spanning_blocks_and_snappy_errors():
    pairs, whole = storage.leveldb_log(leveldb_log([(b"k", b"v" * 70000), (b"password", b"Test-Pass-01")]))
    assert whole and [len(v) for _, v in pairs] == [70000, 12]
    for bad in (b"\x05\x00", b"\x08\x05\x09", b"\xff\xff\xff\xff\x7f\x00"):
        with pytest.raises(ValueError):
            storage.snappy_decompress(bad)


def test_http_cache_entry():
    def entry(url: bytes, body: bytes, headers: bytes) -> bytes:
        head = storage.CHROME_ENTRY + struct.pack("<III", 5, len(url), 0) + b"\x00" * 4
        return head + url + body + storage._CHROME_EOF + b"\x00" * 12 + headers + storage._CHROME_EOF + b"\x00" * 12

    path = "cache/WebView/Default/HTTP Cache/Cache_Data/0123456789abcdef_0"
    ok = b"HTTP/1.1 200\x00content-type:text/plain\x00"
    base = {"shared_prefs/app.xml": BENIGN}
    assert run(PREFS, Device({**base, path: entry(b"1/0/https://shop.example/a", b"hello", ok)})).status == "pass"
    assert run(PREFS, Device({**base, path: entry(b"1/0/https://shop.example/a", f"token {JWT}".encode(), ok)})).status == "fail"
    res = run(PREFS, Device({**base, path: entry(b"1/0/https://shop.example/a", b"hi", ok + b"set-cookie:SESSIONID=abcdef0123456789\x00")}))
    assert res.status == "review" and "abcdef0123456789" in text_of(res)
    res = run(PREFS, Device({**base, path: entry(b"1/0/https://shop.example/a", b"\x0b\x02\x80", ok + b"content-encoding:br\x00")}))
    assert res.status == "review" and any("br 압축" in e for e in res.evidence)
    script = b"var form={password:e.password};function send(){}"                # 스크립트의 변수 이름은 저장된 비밀번호가 아님
    res = run(PREFS, Device({**base, path: entry(b"1/0/https://shop.example/a.js", script, ok)}))
    assert res.status == "review" and res.data["hits"] == 0


def test_text_decoding():
    assert storage.decode_text("비밀번호 안내".encode("cp949")) == "비밀번호 안내"
    assert storage.decode_text("\ufeffhello".encode("utf-16")) is not None and storage.decode_text(b"\x00\x01\x02abc") is None
    assert storage.decode_text("가나다".encode("utf-8")[:-1], cut=True) == "가나" and storage.decode_text(RANDOM_BYTES) is None
    assert "access_token" in storage.binary_strings(b"\x01\x02" + "access_token".encode("utf-16-le") + b"\xff")


# ---------------------------------------------------------------------------
# SQLite 판정
# ---------------------------------------------------------------------------

def test_sensitive_column_in_an_empty_table_is_review():
    db = make_db("CREATE TABLE members (id INTEGER PRIMARY KEY, pin_code TEXT, nickname TEXT)")
    res = run(SQLITE, Device({"databases/m.db": db}))
    assert res.status == "review" and any("CREATE TABLE members: 민감 컬럼 pin_code (저장 값 없음)" in e for e in res.evidence)
    filled = make_db("CREATE TABLE members (id INTEGER, pin_code TEXT)", "INSERT INTO members VALUES (1, '4821')")
    res = run(SQLITE, Device({"databases/m.db": filled}))
    assert res.status == "fail" and "4821" in text_of(res)


def test_key_value_tables_and_nested_values():
    storage_table = "CREATE TABLE catalystLocalStorage (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
    res = run(SQLITE, Device({"databases/RKStorage": make_db(storage_table, "INSERT INTO catalystLocalStorage VALUES ('authToken', 'opaque-test-value-01')")}))
    assert res.status == "fail" and any("catalystLocalStorage.authToken" in e and "opaque-test-value-01" in e for e in res.evidence)
    nested = json.dumps({"user": {"password": "Test-Pass-01"}})
    res = run(SQLITE, Device({"databases/RKStorage": make_db(storage_table, ("INSERT INTO catalystLocalStorage VALUES ('persist:root', ?)", (nested,)))}))
    assert res.status == "fail" and any("persist:root.user.password" in e for e in res.evidence)
    res = run(SQLITE, Device({"databases/RKStorage": make_db(storage_table, "INSERT INTO catalystLocalStorage VALUES ('theme', 'dark')")}))
    assert res.status == "pass", res.evidence


def test_values_are_counted_once_and_deleted_records_are_found():
    res = run(SQLITE, Device({"databases/a.db": TOKEN_DB}))
    assert res.data["hits"] == 1, res.evidence                                  # 컬럼 이름, 값 패턴, 바이트 검색이 같은 값을 가리킴
    db = bytearray(NOTES_DB)
    at = len(db) - 200                                                          # 여유 영역에 남은 삭제 레코드
    page = db.rfind(b"grocery list") - 400
    db[page:page + len(JWT)] = JWT.encode()
    res = run(SQLITE, Device({"databases/n.db": bytes(db)}))
    assert at > 0 and res.status == "fail" and any("삭제 레코드·여유 페이지" in e for e in res.evidence), res.evidence


def test_damaged_and_encrypted_databases():
    broken = TOKEN_DB[:4096] + RANDOM_BYTES[:4096]
    res = run(SQLITE, Device({"databases/b.db": NOTES_DB[:100] + b"\xff" * 5000}))
    assert res.status == "review" and any("DB 구조 해석 실패" in e for e in res.evidence)
    res = run(SQLITE, Device({"databases/b.db": broken}))
    assert res.status == "review" and any("access_token" in e for e in res.evidence)
    adb = Device({"databases/s.db": RANDOM_BYTES, "databases/s.db-wal": RANDOM_BYTES[:900], "shared_prefs/a.xml": BENIGN})
    res = run(SQLITE, adb)
    assert res.status == "review" and "1개가 비 SQLite 형식" in res.summary and res.data["non_sqlite"] == 1
    assert any("SQLCipher 등 암호화 추정" in e for e in res.evidence)
    prefs = run(PREFS, adb)                                                     # 같은 파일은 adb.sqlite_scan 이 판정
    assert prefs.status == "pass" and any("adb.sqlite_scan 에서 판정: databases/s.db" in e for e in prefs.evidence)


def test_room_blob_and_row_limit(monkeypatch):
    room = make_db("CREATE TABLE room_master_table (id INTEGER PRIMARY KEY, identity_hash TEXT)", "PRAGMA user_version=7",
                   "INSERT INTO room_master_table VALUES (42, '0123456789abcdef')", "CREATE TABLE note (id INTEGER, body TEXT)",
                   "INSERT INTO note VALUES (1, 'x')")
    res = run(SQLITE, Device({"databases/r.db": room}))
    assert res.status == "pass" and any("Room DB(user_version 7, identity_hash 01234567)" in e for e in res.evidence)
    blob = make_db("CREATE TABLE state (id INTEGER, payload BLOB)", ("INSERT INTO state VALUES (1, ?)", (RANDOM_BYTES[:300],)))
    res = run(SQLITE, Device({"databases/b.db": blob}))
    assert res.status == "review" and any("BLOB 1개" in e for e in res.evidence)
    monkeypatch.setattr(storage, "ROW_LIMIT", 10)
    many = make_db("CREATE TABLE note (id INTEGER, body TEXT)", rows={"note": [(i, "x") for i in range(30)]})
    res = run(SQLITE, Device({"databases/m.db": many}))
    assert res.status == "review" and any("행 상한" in e for e in res.evidence)


def test_virtual_tables_and_odd_names_do_not_break_the_scan():
    db = make_db('CREATE TABLE "order" ("select" TEXT, "a""b" TEXT)', "INSERT INTO \"order\" VALUES ('x', 'y')",
                 "CREATE VIRTUAL TABLE memo USING fts4(body)", ("INSERT INTO memo VALUES (?)", (f"token {JWT}",)))
    res = run(SQLITE, Device({"databases/f.db": db}))
    assert res.status == "fail" and JWT in text_of(res)


def test_database_copies_are_always_removed(monkeypatch, tmp_path):
    monkeypatch.setattr(storage.tempfile, "tempdir", str(tmp_path))
    main, wal = make_db("CREATE TABLE auth (id INTEGER, access_token TEXT)", ("INSERT INTO auth VALUES (1, ?)", (JWT,)), wal=True)
    assert run(SQLITE, Device({"databases/a.db": main, "databases/a.db-wal": wal})).status == "fail"
    assert os.listdir(tmp_path) == []
    run(SQLITE, Device({"databases/b.db": NOTES_DB[:100] + b"\xff" * 5000}))
    assert os.listdir(tmp_path) == []

    def fail(self, conn):
        raise RuntimeError("시험용 예외")

    monkeypatch.setattr(storage.DatabaseJudge, "_judge_tables", fail)
    res = run(SQLITE, Device({"databases/a.db": main, "databases/b.db": main}))  # 예외는 그 DB 만 미판정으로 남긴다
    assert res.status == "review" and res.data["unread"] == 2 and any("DB 해석 중 오류(RuntimeError)" in e for e in res.evidence)
    assert os.listdir(tmp_path) == []


# ---------------------------------------------------------------------------
# 외부 저장소와 권한
# ---------------------------------------------------------------------------

def test_external_files_are_read():
    base = {"files/a.txt": "x"}
    res = run(PERMS, Device({**base, f"{EXTERNAL}/files/export/deep/users.json": json.dumps({"password": "Test-Pass-01"})}))
    assert res.status == "fail" and res.data["external_hits"] == 1 and "외부 저장소 파일에 평문 민감정보 추정 1건" in res.summary
    assert "Test-Pass-01" in text_of(res)
    for extra in ("/sdcard/Android/media/" + PKG + "/a.db", "/sdcard/Android/obb/" + PKG + "/a.db", f"/sdcard/{PKG}/a.db"):
        assert run(PERMS, Device({**base, extra: TOKEN_DB})).status == "fail", extra
    res = run(PERMS, Device({**base, f"{EXTERNAL}/files/photo.jpg": b"\xff\xd8\xff\xe0" + b"\x01" * 30}))
    assert res.status == "review" and res.data["external"] == [f"{EXTERNAL}/files/photo.jpg"]
    assert any("공용 폴더(Download·Documents·Pictures)" in e for e in res.evidence)
    res = run(PERMS, Device({**base, f"{EXTERNAL}/files/v.bin": RANDOM_BYTES}))
    assert res.status == "review" and "미판정 1개" in res.summary


def test_the_external_storage_summary_says_what_was_found_there():
    """실기기 재점검: 외부 저장소의 모든 파일에서 `Password -값` 을 찾아 증적에 적고도 요약은 찾은 것이 없을 때와 같은 문장이었다."""
    note = b"This data is stored in SdCard:   Username - test_user01 Password -TestPass5678 \n"
    base = {"files/a.txt": "x", f"{EXTERNAL}/files/users1_tmp": note, f"{EXTERNAL}/files/users2_tmp": note}
    res = run(PERMS, Device(base))
    assert res.status == "review" and "외부 저장소 앱 파일 2개에서 확인할 저장 항목 2건 → 저장 값의 민감성" in res.summary, res.summary
    assert res.data["external_hits"] == 0 and res.data["external_unsure"] == 2 and text_of(res).count("Password -TestPass5678") == 2
    res = run(PERMS, Device({**base, f"{EXTERNAL}/files/v.bin": RANDOM_BYTES}))
    assert res.status == "review" and "앱 파일 3개(미판정 1개)에서 확인할 저장 항목 2건" in res.summary, res.summary
    res = run(PERMS, Device({**base, f"{EXTERNAL}/files/users.json": json.dumps({"password": "Test-Pass-01"})}))
    assert res.status == "fail" and "추정 1건 (확인할 저장 항목 2건 별도) →" in res.summary, res.summary
    res = run(PERMS, Device(base, modes={"files/a.txt": "-rw-rw-rw-", "": "drwxr-x--x"}))       # 다른 사유로 취약인 행에도 남는다
    assert res.status == "fail" and "파일 1개, 외부 저장소 파일에 확인할 저장 항목 2건 → 다른 앱이 내부 데이터 읽기·변조 가능" in res.summary, res.summary
    res = run(PERMS, Device({"files/a.txt": "x", f"{EXTERNAL}/files/report.csv": "city,count\nSeoul,3\n"}))
    assert res.status == "review" and "앱 파일 1개 → 외부 저장소 파일의 민감 데이터 포함 여부 확인" in res.summary, res.summary       # 찾은 것이 없으면 그대로


def test_the_database_summary_counts_the_entries_that_still_need_a_look():
    """취약 근거가 있는 DB 와 사람이 확인할 DB 가 함께 있으면 요약에 둘 다 남는다."""
    weak = make_db("CREATE TABLE contacts (id INTEGER PRIMARY KEY, mail TEXT)", "INSERT INTO contacts VALUES (1, 'demo.user@example.com')")
    alone = run(SQLITE, Device({"databases/c.db": weak}))
    assert alone.status == "review" and "확인할 저장 항목 1건" in alone.summary, alone.summary
    both = run(SQLITE, Device({"databases/c.db": weak, "databases/t.db": TOKEN_DB}))
    only = run(SQLITE, Device({"databases/t.db": TOKEN_DB}))
    assert both.status == only.status == "fail" and both.data["hits"] == only.data["hits"]
    assert "(확인할 저장 항목 1건 별도) →" in both.summary and "별도" not in only.summary, (both.summary, only.summary)


@pytest.mark.parametrize("column, value, name_line", [("user_phone", "010-1234-5678", "[전화번호] user_phone="), ("card_no", "4111-1111-1111-1111", "민감 컬럼 card_no=")])
def test_a_column_already_found_by_its_value_is_shown_but_not_counted_again(column, value, name_line):
    """번호 하나가 값 패턴(취약)과 컬럼 이름(확인필요)으로 두 번 세어져 `추정 1건 (확인할 저장 항목 1건 별도)` 이 되면 안 된다."""
    def table(*rows: tuple) -> bytes:
        return make_db(f"CREATE TABLE people (id INTEGER PRIMARY KEY, {column} TEXT, mail TEXT)", *[("INSERT INTO people VALUES (?, ?, ?)", row) for row in rows])

    res = run(SQLITE, Device({"databases/p.db": table((1, value, None))}))
    assert res.status == "fail" and "추정 1건 →" in res.summary and name_line + value in text_of(res), (res.summary, res.evidence)
    res = run(SQLITE, Device({"databases/p.db": table((1, value, "demo.user@example.com"))}))
    assert "추정 1건 (확인할 저장 항목 1건 별도) →" in res.summary, res.summary        # 다른 컬럼의 메일 주소는 따로 센다


def test_a_personal_column_without_a_value_pattern_is_still_counted():
    db = make_db("CREATE TABLE people (id INTEGER PRIMARY KEY, phone TEXT)", "INSERT INTO people VALUES (1, '02-555-0100')")
    res = run(SQLITE, Device({"databases/p.db": db}))
    assert res.status == "review" and "확인할 저장 항목 1건" in res.summary, (res.summary, res.evidence)


def test_external_storage_of_another_user_uses_su_when_shell_is_denied():
    class Work(Device):
        def shell(self, cmd, timeout=20):
            self.commands.append(cmd)
            if cmd.startswith("run-as"):
                return "__XRAYGUN_OK__\n" + self.storage.reply(shlex.split(cmd)[-1], f"/data/user/10/{PKG}").decode()
            if cmd.startswith("su -c"):
                return self.storage.reply(shlex.split(cmd)[-1], "/", "/data/media/10/").decode()
            return self.storage.reply(cmd, "/", "/sdcard/").decode()

        def exec_out(self, args, timeout=60):
            self.exec_args.append(list(args))
            return self.storage.reply(args[-1], f"/data/user/10/{PKG}")

    adb = Work({f"/data/user/10/{PKG}/files/a.txt": "x", f"/data/media/10/Android/data/{PKG}/files/t.txt": f"token {JWT}"})
    item = CheckItem(id="T", group="T", title="t", platform=["android"])
    ctx = CheckContext(target=Target(platform="android", package=PKG, extra={"user": 10}), item=item, state={}, adb=adb)
    res = get_check(PERMS).fn(ctx, {})
    assert res.status == "fail", (res.summary, res.evidence)
    assert res.data["external"] == [f"/storage/emulated/10/Android/data/{PKG}/files/t.txt"] and adb.exec_args[-1][:2] == ["su", "-c"]


def test_world_accessible_files_cover_every_directory_and_user_de():
    files = {"app_webview/x": "1", "cache/y": "2", f"{PROTECTED}/files/z": "3", "files/ok": "4"}
    modes = {"app_webview/x": "-rw-r--r--", "cache/y": "-rw-rw--w-", f"{PROTECTED}/files/z": "-rw-rw-rw-", "": "drwxr-x--x", f"{PROTECTED}/": "drwxr-x--x"}
    res = run(PERMS, Device(files, modes=modes))
    assert res.status == "fail" and len(res.data["world"]) == 3
    assert any("user_de/files/z (world-readable/writable)" in w for w in res.data["world"])
    res = run(PERMS, Device({"files/ok": "4", "files/private/x": "5"}, blocked=("files/private",)))
    assert res.status == "review" and "권한 미확인" in res.summary


def test_many_files_stay_within_script_and_batch_limits():
    adb = Device({f"files/cache_entry_with_a_rather_long_name_{i:05d}.txt": "x" * 20 for i in range(1500)})
    res = run(PREFS, adb)
    assert res.status == "pass" and res.data["device_file_count"] == 1500
    assert max(len(a[-1]) for a in adb.exec_args) < 20_000 and len(adb.exec_args) >= 10
    assert len(res.evidence[1]) < 1500
