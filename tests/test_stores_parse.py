"""저장소 표시: 파일 하나를 표로 바꾸는 해석기(stores/parse.py)와 저장소 분류(stores/classify.py)."""
from __future__ import annotations

import base64
import gzip
import io
import json
import os
import plistlib
import random
import sqlite3
import struct
import tempfile
import time
import zipfile
from pathlib import Path

import pytest

from test_android_storage import JWT, PEM, _item, _varint, leveldb_log, leveldb_table, make_db, prefs_xml
from xraygun import knowledge
from xraygun.checks import android_storage as storage
from xraygun.checks.demo import DATASTORE_PB, EXTERNAL_CSV, demo_db_bytes, demo_wal_bytes
from xraygun.stores import KINDS, STORES, Parsed, backup_of, cell, expose_free_text, manual_for, parse, parse_file, store_of
from xraygun.stores.classify import _MANUAL

PASSWORD, CARD, PHONE = "Test-Pass-01", "4111-1111-1111-1111", "010-1234-5678"
TOKEN = "q7Vb2KxTn9RwLs4YhEc8ZpJm3UdGa6Fo"
RANDOM = random.Random(7).randbytes(8192)
WEB = "app_webview/Default"
OUTSIDE = "표 밖에서 찾은 값"


def read(path: str, data: bytes, platform: str = "android", **kw) -> Parsed:
    parsed = parse_file(path, data, platform=platform, **kw)
    assert parsed.kind in KINDS and parsed.state in ("ok", "locked", "unread", "binary", "empty")
    for table in parsed.tables:
        assert all(len(row) == len(table.cols) for row in table.rows), table.name
        assert len(table.rows) <= parse.ROWS + parse.MORE_ROWS and table.total >= len(table.rows) and (table.cut or table.total == len(table.rows))
        assert all(at < len(table.cols) for at in table.key)
    return parsed


def texts(parsed: Parsed, name: str | None = None) -> list[list[str]]:
    table = parsed.tables[0] if name is None else next(t for t in parsed.tables if t.name == name)
    return [[c.v for c in row] for row in table.rows]


def outside(parsed: Parsed) -> list[list[str]]:
    """표 밖에서 찾은 값의 (자리, 내용)."""
    return texts(parsed, OUTSIDE) if any(t.name == OUTSIDE for t in parsed.tables) else []


def names(parsed: Parsed, at: int = 0) -> list[tuple[str, str]]:
    return parsed.tables[at].cols


def exposed(parsed: Parsed) -> dict[str, str]:
    """{드러난 값: 종류}."""
    return {c.v: c.t for table in parsed.tables for row in table.rows for c in row if c.x}


# --- 이름과 값 ---------------------------------------------------------------------

def test_shared_preferences_keep_names_types_and_raw_values():
    parsed = read("shared_prefs/auth.xml", prefs_xml(
        f'<string name="user_pw">{PASSWORD}</string>', '<int name="login_count" value="14" />', '<boolean name="auto_login" value="true" />',
        f'<set name="cards"><string>{CARD}</string><string>x</string></set>', '<string name="memo">가 &amp; 나</string>', '<string name="empty"></string>'))
    assert (parsed.kind, parsed.state, parsed.reason) == ("prefs", "ok", "") and names(parsed) == [("이름", ""), ("형식", ""), ("값", "")]
    assert texts(parsed) == [["user_pw", "string", PASSWORD], ["login_count", "int", "14"], ["auto_login", "boolean", "true"],
                             ["cards", "set", f'["{CARD}", "x"]'], ["memo", "string", "가 & 나"], ["empty", "string", ""]]
    assert exposed(parsed) == {PASSWORD: "비밀번호", f'["{CARD}", "x"]': "카드번호"} and parsed.tables[0].key == [0]


def test_damaged_preferences_show_what_is_left():
    body = prefs_xml(f'<string name="user_pw">{PASSWORD}</string>', '<int name="login_count" value="14" />')
    parsed = read("shared_prefs/auth.xml", body[:-20], cut=True)
    assert parsed.state == "ok" and ["user_pw", "", PASSWORD] in texts(parsed) and "손상" in parsed.reason and "만 읽음" in parsed.reason
    bomb = b'<?xml version="1.0"?><!DOCTYPE m [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;">]><map><string name="x">&b;</string></map>'
    assert "aaaaaaaaaa" not in json.dumps(texts(read("shared_prefs/x.xml", bomb)))


def test_encrypted_shared_preferences_are_locked_with_their_names():
    def tink(seed: int) -> str:
        return base64.b64encode(b"\x01" + random.Random(seed).randbytes(40)).decode()

    keyset = "__androidx_security_crypto_encrypted_prefs_value_keyset__"
    entries = [f'<string name="{tink(n)}">{tink(n + 9)}</string>' for n in range(2)]
    sealed = "12a901" + random.Random(3).randbytes(40).hex()
    parsed = read("shared_prefs/secret.xml", prefs_xml(f'<string name="{keyset}">{sealed}</string>', *entries, '<string name="theme">dark</string>'))
    assert (parsed.kind, parsed.state) == ("esp", "locked") and "2개" in parsed.reason and not exposed(parsed)
    assert [row[0] for row in texts(parsed)] == [keyset, tink(0), tink(1), "theme"]
    assert manual_for("android", "prefs", parsed) == "and-esp"
    key = _pb(1, 7) + _pb(2, _pb(1, _pb(1, storage._TINK_TYPE + b"AesGcmKey") + _pb(2, RANDOM[:32]) + _pb(3, 1)))
    parsed = read("shared_prefs/secret.xml", prefs_xml(f'<string name="{keyset}">{key.hex()}</string>', *entries))
    assert exposed(parsed) == {key.hex(): "암호화 키"} and "평문" in parsed.reason


def _pb(number: int, value: bytes | int | float) -> bytes:
    if isinstance(value, float):
        return _varint(number << 3 | 1) + struct.pack("<d", value)
    return _varint(number << 3) + _varint(value) if isinstance(value, int) else _varint(number << 3 | 2) + _item(value)


def test_preferences_datastore_names_and_types():
    def entry(name: str, value: bytes) -> bytes:
        return _pb(1, _pb(1, name.encode()) + _pb(2, value))

    body = DATASTORE_PB + entry("dark", _pb(1, 1)) + entry("count", _pb(3, 42)) + entry("tags", _pb(6, _pb(1, "가".encode()) + _pb(1, b"b")))
    parsed = read("files/datastore/settings.preferences_pb", body)
    assert parsed.kind == "datastore" and parsed.state == "ok"
    assert texts(parsed)[1:] == [["last_screen", "string", "home"], ["dark", "boolean", "true"], ["count", "int", "42"], ["tags", "set", '["가", "b"]']]
    assert list(exposed(parsed).values()) == ["토큰"]
    mixed = read("files/datastore/settings.preferences_pb", body + _pb(5, _pb(1, b"password") + _pb(2, PASSWORD.encode())))
    assert len(texts(mixed)) == 5 and texts(mixed, "그 밖의 항목") == [["5.password", "string", PASSWORD]] and "맞지 않는 항목 1개" in mixed.reason


def test_proto_datastore_uses_field_paths_and_map_names():
    body = (_pb(1, _pb(1, 7) + _pb(2, _pb(1, b"password") + _pb(2, PASSWORD.encode())) + _pb(2, _pb(1, b"theme") + _pb(2, b"dark")))
            + _pb(3, PHONE.encode()) + _pb(4, 37.5) + _pb(5, RANDOM[:32]) + _pb(6, b"a") + _pb(6, b"b"))
    parsed = read("files/datastore/session.pb", body)
    rows = {row[0]: row[1:] for row in texts(parsed)}
    assert parsed.kind == "protobuf" and "번호" in parsed.reason
    assert rows["1.1"] == ["int", "7"] and rows["1.2.password"] == ["string", PASSWORD] and rows["4"] == ["double", "37.5"]
    assert rows["6[0]"] == ["string", "a"] and rows["6[1]"] == ["string", "b"] and rows["5"][1].startswith("이진 값 32바이트")
    assert exposed(parsed) == {PASSWORD: "비밀번호", PHONE: "휴대폰번호"}


def test_mmkv_separates_current_removed_and_old_values():
    def entry(name: str, value: bytes) -> bytes:
        return _item(name.encode()) + _item(value)

    body = b"\xff\xff\xff\x07" + (entry("token", _item(b"old-token-000111222333")) + entry("token", _item(TOKEN.encode())) + entry("count", _varint(5))
                                  + entry("pw", _item(PASSWORD.encode())) + entry("pw", b""))
    data = struct.pack("<I", len(body)) + body + b"\x00left-over-text\x00" + bytes(50)
    parsed = read("files/mmkv/mmkv.default", data, sides={".crc": b"\x01" * 32})
    assert parsed.kind == "mmkv" and texts(parsed) == [["count", "5"], ["token", TOKEN]]
    assert sorted(texts(parsed, "이전 값")) == [["pw", PASSWORD], ["token", "old-token-000111222333"]] and texts(parsed, "지난 기록") == [["left-over-text"]]
    locked = read("files/mmkv/user", struct.pack("<I", 900) + RANDOM[:4000])
    assert locked.state == "locked" and manual_for("android", "files", locked) == "and-realm-mmkv-enc"


# --- SQLite -----------------------------------------------------------------------

def test_sqlite_shows_every_table_with_the_wal_applied():
    parsed = read("databases/app.db", demo_db_bytes(), sides={"-wal": demo_wal_bytes()})
    assert parsed.kind == "sqlite" and parsed.state == "ok" and not parsed.reason
    assert [t.name for t in parsed.tables] == ["users", "sessions", "settings"]
    assert names(parsed) == [("id", "INTEGER"), ("username", "TEXT"), ("password", "TEXT"), ("card_number", "TEXT")] and parsed.tables[0].key == [0]
    assert ["2", "wal_user", "WalPass#2024", "4111-1111-1111-1111"] in texts(parsed)
    assert exposed(parsed)["WalPass#2024"] == "비밀번호" and exposed(parsed)["4111-1111-1111-1111"] == "카드번호"
    alone = read("databases/app.db", demo_db_bytes())
    assert len(texts(alone)) == 1


def test_sqlite_tables_views_and_internal_tables():
    db = make_db("CREATE TABLE room_master_table (id INTEGER PRIMARY KEY, identity_hash TEXT)", "INSERT INTO room_master_table VALUES (42, '9f2c')",
                 "CREATE TABLE a (x TEXT, y INTEGER, z BLOB, w REAL, PRIMARY KEY (y, x))", ("INSERT INTO a VALUES ('k', 1, ?, NULL)", (RANDOM[:40],)),
                 "CREATE TABLE auto (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT)", "CREATE VIEW v AS SELECT * FROM a",
                 "CREATE TABLE g (a TEXT, b TEXT GENERATED ALWAYS AS (a || '!') VIRTUAL)", "INSERT INTO g (a) VALUES ('x')",
                 "CREATE VIRTUAL TABLE f USING fts4(body)", "INSERT INTO f VALUES ('지운 메모')",
                 "CREATE TABLE prefs (key TEXT PRIMARY KEY, value TEXT) WITHOUT ROWID", f"INSERT INTO prefs VALUES ('password', '{PASSWORD}'), ('theme', 'dark')")
    parsed = read("databases/a.db", db)
    shown = [t.name for t in parsed.tables]
    assert {"room_master_table", "a", "auto", "g", "prefs", "f_content"} <= set(shown) and not {"v", "f", "sqlite_sequence"} & set(shown)
    assert parsed.tables[shown.index("a")].key == [1, 0] and texts(parsed, "g") == [["x", "x!"]] and texts(parsed, "f_content") == [["1", "지운 메모"]]
    row = texts(parsed, "a")[0]
    assert row[:2] == ["k", "1"] and row[2].startswith("이진 값 40바이트: ") and row[3] == ""
    assert exposed(parsed) == {PASSWORD: "비밀번호"}             # 이름과 값을 나누어 담은 표: 이름 칸의 글로 판단


def test_sqlite_blobs_are_readable():
    archive = plistlib.dumps({"$archiver": "NSKeyedArchiver", "$version": 100000, "$top": {"root": plistlib.UID(1)}, "$objects": [
        "$null", {"$class": plistlib.UID(4), "NS.keys": [plistlib.UID(2)], "NS.objects": [plistlib.UID(3)]}, "userPassword", PASSWORD,
        {"$classname": "NSDictionary"}]}, fmt=plistlib.FMT_BINARY)
    values = [b"plain text", gzip.compress(b'{"access_token":"' + TOKEN.encode() + b'"}'), archive, b"\xff\xd8\xff\xe0" + bytes(500),
              _pb(1, b"demo") + _pb(2, _pb(1, b"password") + _pb(2, PASSWORD.encode())), b"", b"\x01"]
    db = make_db("CREATE TABLE b (id INTEGER PRIMARY KEY, body BLOB)", rows={"b": list(enumerate(values, 1))})
    shown = [row[1] for row in texts(read("databases/b.db", db))]
    assert shown == ["plain text", '{"access_token":"' + TOKEN + '"}', '{"userPassword": "' + PASSWORD + '"}', "이미지 504바이트",
                     f"1=demo, 2.password={PASSWORD}", "", "이진 값 1바이트: 01"]
    assert set(exposed(read("databases/b.db", db)).values()) == {"토큰", "비밀번호"}


def test_private_keys_in_a_column_are_exposed():
    der = bytes.fromhex("30820156020100300d06092a864886f70d0101010500048201403082013c020100024100") + RANDOM[:306]
    db = make_db("CREATE TABLE k (id INTEGER PRIMARY KEY, body BLOB, private_key BLOB, body_hash BLOB)", ("INSERT INTO k VALUES (1, ?, ?, ?)", (der, RANDOM[:32], RANDOM[:32])))
    assert exposed(read("databases/k.db", db)) == {base64.b64encode(der).decode(): "개인키", "0x" + RANDOM[:32].hex(): "비밀 키"}


def test_large_tables_keep_the_last_rows_and_the_exact_total():
    db = make_db("CREATE TABLE logs (id INTEGER PRIMARY KEY, body TEXT)", "CREATE TABLE w (k TEXT PRIMARY KEY) WITHOUT ROWID",
                 rows={"logs": [(n, f"memo {n}") for n in range(1, 12_001)], "w": [(f"k{n:05}",) for n in range(6000)]})
    parsed = read("databases/a.db", db)
    logs, w = parsed.tables
    assert (logs.total, len(logs.rows), logs.cut) == (12_000, parse.ROWS, True) and [logs.rows[0][0].v, logs.rows[-1][1].v] == ["7001", "memo 12000"]
    assert (w.total, len(w.rows), w.cut) == (6000, parse.ROWS, True) and w.rows[0][0].v == "k00000"
    assert "마지막 5,000행만 표시한 표: logs" in parsed.reason and "앞 5,000행만 표시한 표: w" in parsed.reason


def test_truncated_and_damaged_databases_keep_readable_tables():
    db = make_db("CREATE TABLE first (id INTEGER PRIMARY KEY, pw TEXT)", f"INSERT INTO first VALUES (1, '{PASSWORD}')", "CREATE TABLE logs (id INTEGER PRIMARY KEY, body TEXT)",
                 rows={"logs": [(n, f"memo {n} " + "x" * 100) for n in range(1, 3000)]})
    parsed = read("databases/a.db", db[:len(db) // 2], cut=True)
    assert parsed.state == "ok" and texts(parsed, "first") == [["1", PASSWORD]] and "logs" in parsed.reason and all(t.cut for t in parsed.tables)
    assert any("memo 5 " in row[0] for row in texts(parsed, "파일에서 찾은 글"))
    header = read("databases/a.db", db[:100] + bytes(5000))
    assert header.state == "unread" and "DB를 끝까지 읽지 못함" in header.reason
    orphan = read("databases/gone.db-wal", demo_wal_bytes())
    assert orphan.state == "unread" and "본 파일 없이" in orphan.reason and any("WalPass#2024" in row[0] for row in texts(orphan))


def test_a_table_name_stored_as_bytes_does_not_stop_the_others():
    db = make_db("CREATE TABLE a (x TEXT)", f"INSERT INTO a VALUES ('{PASSWORD}')", "CREATE TABLE b (y TEXT)", "PRAGMA writable_schema=ON",
                 "UPDATE sqlite_master SET name = CAST(name AS BLOB) WHERE name = 'b'")
    parsed = read("databases/a.db", db)
    assert "오류" not in parsed.reason and [PASSWORD] in texts(parsed)


def test_a_damaged_wal_is_reported_and_the_main_file_is_still_read():
    wal = bytearray(demo_wal_bytes())
    wal[60:80] = b"\xff" * 20
    parsed = read("databases/app.db", demo_db_bytes(), sides={"-wal": bytes(wal)})
    assert parsed.state == "ok" and "WAL" in parsed.reason and texts(parsed)[0][1] == "demo_user"


def test_a_database_cannot_use_up_memory_or_time(monkeypatch):
    db = make_db("CREATE TABLE g (a INTEGER, b TEXT GENERATED ALWAYS AS (printf('%.*c', 900000, 'x')) VIRTUAL)", rows={"g": [(n,) for n in range(300)]})
    parsed = read("databases/a.db", db)
    table = parsed.tables[0]
    assert "값의 크기 상한" in parsed.reason and 0 < len(table.rows) < 10 and table.total == 300 and table.cut
    assert all(len(c.v) <= parse.CELL_CHARS for row in table.rows for c in row)
    monkeypatch.setattr(parse, "CELLS", 1000)
    wide = make_db("CREATE TABLE w (" + ", ".join(f"c{n}" for n in range(100)) + ")", rows={"w": [tuple(range(100))] * 50})
    table = read("databases/w.db", wide).tables[0]
    assert (len(table.rows), table.total, table.cut) == (10, 50, True)


def test_the_temporary_copy_is_removed():
    read("databases/app.db", demo_db_bytes(), sides={"-wal": demo_wal_bytes()})
    read("databases/app.db", demo_db_bytes()[:3000])
    assert not list(Path(tempfile.gettempdir()).glob(f"xraygun-db-{os.getpid()}-*"))


@pytest.mark.parametrize("path, kind, platform, manual", [("databases/vault.db", "sqlcipher", "android", "and-sqlcipher"), ("files/x.realm", "realm", "android", "and-realm-mmkv-enc"),
                                                         ("Library/Application Support/vault.sqlite", "sqlcipher", "ios", "ios-sqlcipher")])
def test_encrypted_databases_are_locked(path, kind, platform, manual):
    parsed = read(path, RANDOM, platform)
    store = store_of(platform, path, RANDOM[:4096])
    assert (parsed.kind, parsed.state) == (kind, "locked") and "키가 없어" in parsed.reason and manual_for(platform, store, parsed) == manual
    assert store == ("edb" if platform == "android" else "cd") and dict(texts(parsed))["크기"] == "8,192바이트"


# --- WebView, 캐시 ------------------------------------------------------------------

@pytest.mark.parametrize("build, name", [(leveldb_log, "000003.log"), (lambda p: leveldb_table(p[::-1], True), "000005.ldb")])
def test_local_storage_shows_origin_name_and_value(build, name):
    pairs = [(b"META:https://a.example", b"\x08\x01"), (b"VERSION", b"1"), (b"_https://a.example\x00\x01token", b"\x01old-token-000111222333"),
             (b"_https://a.example\x00\x01token", b"\x01" + TOKEN.encode()), (b"_https://a.example\x00\x01name", b"\x00" + "김데모".encode("utf-16-le"))]
    parsed = read(f"{WEB}/Local Storage/leveldb/{name}", build(pairs))
    assert parsed.kind == "leveldb" and names(parsed) == [("출처", ""), ("이름", ""), ("값", "")] and parsed.tables[0].key == [0, 1]
    assert texts(parsed) == [["https://a.example", "name", "김데모"], ["https://a.example", "token", TOKEN]]
    assert texts(parsed, "이전 값") == [["https://a.example", "token", "old-token-000111222333"]] and exposed(parsed)[TOKEN] == "토큰"


def test_session_storage_and_damaged_leveldb():
    log = leveldb_log([(b"namespace-abc_def-https://a.example/", b"0"), (b"map-0-token", TOKEN.encode("utf-16-le")), (b"next-map-id", b"1")])
    assert texts(read(f"{WEB}/Session Storage/000003.log", log)) == [["https://a.example/", "token", TOKEN]]
    torn = read(f"{WEB}/Session Storage/000003.log", log[:-20])
    assert torn.state == "unread" and "해석하지 못함" in torn.reason


def _v8(value: object) -> bytes:
    if isinstance(value, str):
        return b'"' + _item(value.encode()) if value.isascii() else b"c" + _item(value.encode("utf-16-le"))
    if value is True or value is None:
        return b"T" if value else b"_"
    if isinstance(value, int):
        return b"I" + _varint(value * 2 if value >= 0 else -value * 2 - 1)
    if isinstance(value, float):
        return b"N" + struct.pack("<d", value)
    if isinstance(value, list):
        return b"A" + _varint(len(value)) + b"".join(map(_v8, value)) + b"$" + _varint(0) + _varint(len(value))
    return b"o" + b"".join(_v8(k) + _v8(v) for k, v in value.items()) + b"{" + _varint(len(value))


def test_indexeddb_rows_have_store_key_and_javascript_value():
    row = {"id": "demo", "password": PASSWORD, "n": -3, "ok": True, "메모": "가나", "r": 1.5, "list": [1, None]}

    def key(name: str) -> bytes:
        return b"\x00\x01\x01\x01\x01" + _varint(len(name)) + name.encode("utf-16-be")

    pairs = [(b"\x00\x01\x00\x00\x32\x01\x00", "accounts".encode("utf-16-be")), (key("user"), b"\x02\xff\x15\xfe" + bytes(12) + b"\xff\x0f" + _v8(row)),
             (b"\x00\x01\x01\x01\x03" + struct.pack("<d", 5), b"\x02\xff\x14\xff\x0f" + _v8("hello")),
             (b"\x00\x01\x02\x01\x03" + struct.pack("<d", 6), b"\x02\xff\x14\xff\x0f?" + b"unknown type of value")]
    parsed = read(f"{WEB}/IndexedDB/https_a.example_0.indexeddb.leveldb/000003.log", leveldb_log(pairs))
    rows = texts(parsed)
    assert parsed.kind == "indexeddb" and rows[1] == ["accounts", "5", "hello"] and rows[2][:2] == ["accounts", "user"] and json.loads(rows[2][2]) == row
    assert rows[0][0] == "DB 1, 저장소 2" and "unknown type of value" in rows[0][2] and exposed(parsed)[rows[2][2]] == "비밀번호"


def test_webview_cookies():
    db = make_db("CREATE TABLE cookies (creation_utc INTEGER, host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB, path TEXT, expires_utc INTEGER, "
                 "is_secure INTEGER, is_httponly INTEGER)", "INSERT INTO cookies VALUES (1, '.a.example', 'JSESSIONID', '8F3A21C07D5E4B96', x'', '/', 13450000000000000, 1, 0)",
                 "INSERT INTO cookies VALUES (1, '.a.example', 'x', '', x'763130aabb', '/', 0, 0, 1)")
    parsed = read(f"{WEB}/Cookies", db)
    assert [c for c, _ in names(parsed)] == ["host", "name", "value", "HttpOnly", "Secure", "path", "만료"]
    assert texts(parsed) == [[".a.example", "JSESSIONID", "8F3A21C07D5E4B96", "아니요", "예", "/", "2027-03-20 07:06:40 UTC"],
                             [".a.example", "x", "암호화된 값 5바이트", "예", "아니요", "/", "앱을 닫을 때"]]
    assert exposed(parsed) == {"8F3A21C07D5E4B96": "세션 값"}


def _chrome(body: bytes, headers: bytes, url: bytes = b"1/0/https://api.a.example/me") -> bytes:
    return storage._CHROME_EOF.join((storage.CHROME_ENTRY + struct.pack("<III", 5, len(url), 0) + bytes(4) + url + body, bytes(12) + headers, bytes(12)))


def test_http_cache_entries_show_address_headers_and_body():
    body = json.dumps({"access_token": TOKEN}).encode()
    path = "cache/WebView/Default/HTTP Cache/Cache_Data/0a_0"
    for data, extra in ((body, b""), (gzip.compress(body), b"content-encoding: gzip\x00")):
        parsed = read(path, _chrome(data, b"HTTP/1.1 200\x00Content-Type: application/json\x00" + extra))
        assert parsed.kind == "http" and texts(parsed)[0] == ["주소", "https://api.a.example/me"] and texts(parsed, "본문") == [["access_token", "string", TOKEN]]
    packed = read(path, _chrome(RANDOM[:300], b"HTTP/1.1 200\x00content-encoding: br\x00"))
    assert packed.state == "unread" and "br로 압축" in packed.reason and manual_for("android", "cache", packed) == "and-http-cache"
    head = (f"https://api.a.example/me?token={TOKEN}\nGET\n1\nAccept-Encoding: gzip\nHTTP/1.1 200 OK\n3\nContent-Type: text/plain\n"
            "Set-Cookie: SESSIONID=8F3A21C07D5E4B96; HttpOnly\nOkHttp-Sent-Millis: 1\n\n").encode()
    parsed = read("cache/okhttp/0a.0", head)
    assert dict(texts(parsed))["상태"] == "HTTP/1.1 200 OK" and set(exposed(parsed).values()) == {"토큰", "세션 값"}
    plain = read(path, _chrome(b"ok", b"HTTP/1.1 200\x00", b"1/0/_dk_https://a.example https://a.example https://a.example/login?next=https://b.example/"))
    assert texts(plain)[0] == ["주소", "https://a.example/login?next=https://b.example/"] and not exposed(plain)


# --- 글과 구조가 있는 파일 -------------------------------------------------------------

def test_json_objects_lists_and_lines():
    node = {"user": {"id": "demo", "password": PASSWORD, "tags": ["a", "b"]}, "cards": [{"no": CARD, "owner": "김데모"}, {"no": "9999", "x": {"y": 1}}], "on": True}
    parsed = read("files/config.json", json.dumps(node, ensure_ascii=False).encode())
    assert texts(parsed) == [["user.id", "string", "demo"], ["user.password", "string", PASSWORD], ["user.tags[0]", "string", "a"], ["user.tags[1]", "string", "b"],
                             ["on", "boolean", "true"]]
    assert names(parsed, 1) == [("no", "string"), ("owner", "string"), ("x", "object")] and texts(parsed, "cards") == [[CARD, "김데모", ""], ["9999", "", '{"y": 1}']]
    lines = read("files/e.jsonl", f'{{"id":1,"phone":"{PHONE}"}}\n{{"id":2,"phone":""}}\n'.encode())
    assert texts(lines) == [["1", PHONE], ["2", ""]] and lines.tables[0].key == [0] and exposed(lines) == {PHONE: "휴대폰번호"}
    pairs = read("files/kv.json", json.dumps([{"key": "password", "value": PASSWORD}, {"key": "theme", "value": "dark"}]).encode())
    assert exposed(pairs) == {PASSWORD: "비밀번호"}
    torn = read("files/t.json", b'{"user":{"password":"Test-Pass-01","a":[1,2')
    assert texts(torn) == [["password", PASSWORD]] and "손상" in torn.reason
    assert read("files/deep.json", b"[" * 50_000).state == "unread"
    many = read("files/ids.json", json.dumps([{f"k{n}": n} for n in range(parse.COLUMNS + 1)]).encode())
    assert names(many) == parse.KV and texts(many)[-1] == ["[200].k200", "int", "200"]


def test_csv_log_and_plain_text():
    parsed = read("external/data/files/export.csv", EXTERNAL_CSV)
    assert [c for c, _ in names(parsed)] == ["고객명", "주민등록번호", "잔액"] and texts(parsed)[0] == ["홍길동", "900101-1234567", "1250000"]
    assert [c for c, _ in names(read("files/a.csv", f"1,{PHONE},a\n2,x,b\n".encode()))] == ["1열", "2열", "3열"]
    log = read("files/app.log", f"2026-12-27 00:41:12.123 login ok\n2026-12-27 00:41:13.000 token={TOKEN}\n  at com.example\n".encode())
    assert log.kind == "log" and texts(log)[1] == ["2026-12-27 00:41:13.000", f"token={TOKEN}"] and texts(log)[2] == ["", "  at com.example"]
    cat = read("files/logcat.txt", f"12-27 00:41:12.123  1234  1240 D Auth    : password={PASSWORD}\n12-27 00:41:12.124  1234  1240 I Main: ok\n".encode())
    assert texts(cat)[0] == ["12-27 00:41:12.123", "Auth", f"password={PASSWORD}"] and exposed(cat) == {f"password={PASSWORD}": "비밀번호"}
    assert read("files/a.txt", b"cookies are off\nyes\n").kind == "text"             # binarycookies 의 머리말과 같은 글자로 시작하는 글
    note = read("files/note.txt", f"첫 줄\n\n전화 {PHONE}\n".encode())
    assert texts(note) == [["1", "첫 줄"], ["3", f"전화 {PHONE}"]] and exposed(note) == {f"전화 {PHONE}": "휴대폰번호"}
    assert texts(read("files/app.properties", f"# c\ntheme=dark\ndb.password={PASSWORD}\n".encode())) == [["theme", "dark"], ["db.password", PASSWORD]]
    xml = read("files/a.xml", f'<config><item name="pin">1234</item><password>{PASSWORD}</password></config>'.encode())
    assert texts(xml) == [["pin", "1234"], ["password", PASSWORD]] and set(exposed(xml)) == {"1234", PASSWORD}


@pytest.mark.parametrize("head", ["12-27 00:41:12.123  1234  1240 D ", "Dec 27 00:41:12 ", "D/", "2026-12-27 00:41:12 "])
def test_long_blank_runs_in_a_log_do_not_slow_it_down(head):
    began = time.monotonic()
    read("files/app.log", "\n".join([head + " " * 200_000 + "x"] * 20).encode())
    assert time.monotonic() - began < 8


def test_many_log_lines_keep_the_last_ones():
    table = read("files/app.log", "".join(f"2026-12-27 00:41:12 line {n}\n" for n in range(6000)).encode()).tables[0]
    assert table.total == 6000 and table.cut and table.rows[-1][1].v == "line 5999" and table.rows[0][1].v == "line 1000"


def test_keys_archives_and_media():
    key = read("files/master.key", base64.b64encode(RANDOM[:32]))
    assert key.kind == "key" and exposed(key) == {base64.b64encode(RANDOM[:32]).decode(): "암호화 키"} and ["형식", "Base64, 32바이트"] in texts(key)
    pem = read("files/k.pem", PEM.encode())
    assert pem.kind == "key" and texts(pem)[0][:2] == ["PRIVATE KEY", "없음"] and list(exposed(pem).values()) == ["개인키"]
    store = read("files/app.jks", b"\xfe\xed\xfe\xed" + RANDOM[:200])
    assert (store.kind, store.state) == ("keystore", "locked")
    photo, pdf = read("files/id.jpg", b"\xff\xd8\xff\xe0" + bytes(1000)), read("files/a.pdf", b"%PDF-1.4 ...")
    assert (photo.state, pdf.state) == ("binary", "binary") and texts(photo) == [["종류", "JPEG 이미지"], ["크기", "1,004바이트"]]
    assert manual_for("android", "files", photo) == "and-media" and manual_for("android", "files", pdf) == "and-doc-meta" and manual_for("ios", "doc", photo) == "ios-media"
    assert read("files/e", b"").state == read("files/z", bytes(64)).state == "empty"
    sealed = read("files/enc.bin", b"\x28" + RANDOM)
    assert (sealed.kind, sealed.state, manual_for("android", "files", sealed)) == ("encfile", "locked", "and-esp")
    realm = read("files/a.realm", bytes(16) + b"T-DB" + bytes(100) + b"password " + PASSWORD.encode() + bytes(50))
    assert realm.state == "unread" and manual_for("android", "files", realm) == "and-realm-objectbox" and [f"password {PASSWORD}"] in texts(realm)


# --- 압축 파일 ---------------------------------------------------------------------

def pack(members: dict[str, bytes], method: int = zipfile.ZIP_DEFLATED) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", method) as z:
        for name, body in members.items():
            z.writestr(name, body)
    return out.getvalue()


def test_files_inside_an_archive_are_shown_as_tables():
    parsed = read("files/x.zip", pack({"a/pw.txt": PASSWORD.encode(), "shared_prefs/b.xml": prefs_xml(f'<string name="auth_token">{TOKEN}</string>'),
                                       "../../x\x01.log": f"card={CARD}\n".encode(), "photo.jpg": b"\xff\xd8\xff\xe0" + bytes(1000), "in.zip": pack({"memo.txt": b"token=" + TOKEN[::-1].encode()})}))
    assert (parsed.kind, parsed.state, parsed.reason) == ("zip", "ok", "")
    assert [row[0] for row in texts(parsed)] == ["a/pw.txt", "shared_prefs/b.xml", "../../x\\x01.log", "photo.jpg", "in.zip"] and texts(parsed)[0][1] == str(len(PASSWORD))
    assert [t.name for t in parsed.tables[1:]] == ["a/pw.txt", "shared_prefs/b.xml", "../../x\\x01.log", "in.zip", "in.zip memo.txt"]
    assert exposed(parsed) == {PASSWORD: "비밀번호", TOKEN: "토큰", CARD: "카드번호", TOKEN[::-1]: "토큰"}


def test_archives_that_cannot_be_opened_say_so(monkeypatch):
    other = read("files/x.zip", pack({"a.txt": b"password=" + PASSWORD.encode()}, zipfile.ZIP_BZIP2))
    assert "풀지 못한 파일 1개: a.txt" in other.reason and len(texts(other)) == 1
    locked = bytearray(pack({"a.txt": b"hello hello"}))
    locked[6] |= 1
    locked[locked.index(b"PK\x01\x02") + 8] |= 1                                    # 암호가 걸린 파일이라는 표시
    sealed = read("files/x.zip", bytes(locked))
    assert sealed.state == "locked" and texts(sealed)[0][3] == "있음" and "암호가 걸려 내용을 읽지 못한 파일 1개" in sealed.reason
    assert read("files/x.zip", pack({"a.txt": b"x"})[:-30]).state == "unread"
    monkeypatch.setattr(storage, "INFLATE_LIMIT", 1_000_000)
    bomb = read("files/x.zip", pack({"a.txt": b"line of text\n" * 5_000_000, "b.txt": b"later"}))
    assert "앞부분만 읽음" in bomb.reason and "일부만 풂" in bomb.reason and bomb.tables[1].total < 100_000


def test_gzip_with_a_missing_or_extra_end():
    body = gzip.compress(f"password={PASSWORD}\nmemo=hello world and more\n".encode())
    extra = read("files/a.gz", body + f"\nauth_token={TOKEN}\n".encode())
    assert exposed(extra) == {PASSWORD: "비밀번호", f"auth_token={TOKEN}": "토큰"} and texts(extra, "gzip 뒤의 자료") == [[f"auth_token={TOKEN}"]]
    short = read("files/a.gz", body[:-10])
    assert "끝부분 없음" in short.reason and list(exposed(short).values()) == ["비밀번호"]


# --- 표에 담지 못한 값 ----------------------------------------------------------------

@pytest.mark.parametrize("path, line, last", [("files/a.jsonl", '{{"n": {n}, "msg": "{text}"}}', False), ("files/app.log", "2026-12-27 00:41:12 {text}", True), ("files/a.txt", "{text}", False)])
def test_exposed_rows_past_the_limit_are_added(path, line, last):
    """판정은 모든 행을 보므로, 표에 담지 않는 행이라도 드러난 값이 있으면 보여야 한다."""
    at = 100 if last else parse.ROWS + 700
    body = "\n".join(line.format(n=n, text=f"password={PASSWORD}" if n == at else f"item {n} loaded") for n in range(parse.ROWS + 1000))
    parsed = read(path, body.encode())
    table = parsed.tables[0]
    assert table.total == parse.ROWS + 1000 and len(table.rows) == parse.ROWS + 1 and table.cut and "드러난 값이 있는 1행" in parsed.reason
    assert [c.t for c in table.rows[0 if last else -1] if c.x] == ["비밀번호"] and len(exposed(parsed)) == 1


def test_exposed_database_rows_past_the_limit_are_added():
    many = parse.ROWS + 1000
    old = read("databases/a.db", make_db("CREATE TABLE memo (id INTEGER PRIMARY KEY, body TEXT)", rows={"memo": [(n, f"password={PASSWORD}" if n == 7 else f"note {n}") for n in range(1, many + 1)]}))
    assert (old.tables[0].total, len(old.tables[0].rows)) == (many, parse.ROWS + 1) and texts(old)[0] == ["7", f"password={PASSWORD}"] and texts(old)[1][0] == "1001"
    keyed = read("databases/a.db", make_db("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID", rows={"kv": [(f"a{n:05}", f"note {n}") for n in range(many)] + [("password", PASSWORD)]}))
    assert texts(keyed)[-1] == ["password", PASSWORD] and exposed(keyed) == {PASSWORD: "비밀번호"}


def test_repeated_kinds_do_not_fill_the_added_rows():
    rows = [{"n": n, "phone": f"010-{n % 9000 + 1000}-5678"} for n in range(parse.ROWS + 3000)] + [{"n": 1, "phone": "", "memo": f"password={PASSWORD}"}]
    parsed = read("files/a.json", json.dumps(rows).encode())
    assert len(parsed.tables[0].rows) == parse.ROWS + 1 and exposed(parsed)[f"password={PASSWORD}"] == "비밀번호"


def test_the_end_of_a_long_value_is_checked():
    parsed = read("files/a.json", json.dumps({"memo": "word " * 30_000 + f"password={PASSWORD}"}).encode())
    assert not parsed.tables[0].rows[0][2].x and outside(parsed)[0][0] == "긴 값의 뒷부분" and outside(parsed)[0][1].endswith(f"password={PASSWORD}")


def test_removed_database_rows_are_found():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "a.db"
        conn = sqlite3.connect(path)
        conn.execute("PRAGMA secure_delete=OFF")
        conn.execute("CREATE TABLE kv (id INTEGER PRIMARY KEY, name TEXT, value TEXT)")
        conn.executemany("INSERT INTO kv VALUES (?, ?, ?)", [(1, "theme", "dark"), (2, "user_password", "Gone#Pass2"), (3, "memo", "password=Gone#Pass3"), (4, "lang", "ko")])
        conn.commit()
        conn.execute("DELETE FROM kv WHERE id IN (2, 3)")
        conn.commit()
        conn.close()
        parsed = read("databases/a.db", path.read_bytes())
    assert [row[1] for row in texts(parsed, "kv")] == ["theme", "lang"]
    assert {row[0] for row in outside(parsed)} == {"지운 기록"} and set(exposed(parsed).values()) == {"비밀번호"}
    assert all(any(value in text for text in exposed(parsed)) for value in ("Gone#Pass2", "Gone#Pass3"))


def test_values_only_in_a_change_log_are_found():
    main, wal = make_db("CREATE TABLE memo (id INTEGER PRIMARY KEY, body TEXT)", ("INSERT INTO memo VALUES (1, ?)", (f"password={PASSWORD}",)),
                        "UPDATE memo SET body = 'x'", wal=True)
    parsed = read("databases/a.db", main, sides={"-wal": wal})
    assert texts(parsed) == [["1", "x"]] and [row[0] for row in outside(parsed)] == ["변경 기록(-wal)"] and f"password={PASSWORD}" in outside(parsed)[0][1]


def test_names_and_titles_that_are_values():
    parsed = read("shared_prefs/a.xml", prefs_xml('<boolean name="seen_kim@example.com" value="true" />', f'<int name="access_token={TOKEN}" value="1" />', '<int name="launch_count" value="1" />'))
    assert [row[0].x for row in parsed.tables[0].rows] == [True, True, False]
    table = read("databases/a.db", make_db('CREATE TABLE "chat_kim@example.com" (id INTEGER PRIMARY KEY, body TEXT)'))
    assert outside(table) == [["표나 열의 이름", "chat_kim@example.com"]]


def test_damaged_files_show_the_values_that_were_left():
    prefs = read("shared_prefs/a.xml", f'<map><string name="memo">x</string><string name="note">password={PASSWORD}'.encode())
    assert any(PASSWORD in value for value in exposed(prefs))
    text = read("files/a.json", ('{"memo": "ok", "list": [1, 2, {"note": "password=' + PASSWORD + '"').encode())
    assert "손상" in text.reason and any(PASSWORD in value for value in exposed(text))


def test_encoded_values_are_also_shown_decoded():
    inner = base64.b64encode(json.dumps({"user": "kim", "password": PASSWORD}).encode()).decode()
    parsed = read("shared_prefs/a.xml", prefs_xml(f'<string name="state">{inner}</string>'))
    assert exposed(parsed)[inner] and outside(parsed) == [["state: 풀어 쓴 내용", f'{{"user": "kim", "password": "{PASSWORD}"}}']]
    line = read("files/app.log", f"2026-12-27 00:41:12 payload={inner}\n2026-12-27 00:41:13 ok\n".encode())
    assert line.tables[0].rows[0][1].x and outside(line)[0][0] == "풀어 쓴 내용"


def test_key_material_in_structured_files():
    key = _pb(1, b"type.googleapis.com/google.crypto.tink.AesGcmKey") + _pb(2, _pb(3, RANDOM[:32])) + _pb(3, 1)
    parsed = read("files/keyset.bin", _pb(1, 7) + _pb(2, _pb(1, key) + _pb(2, 1) + _pb(3, 7) + _pb(4, 1)))
    assert parsed.kind == "key" and ["상태", "평문"] in texts(parsed) and list(exposed(parsed).values()) == ["암호화 키"]
    wrapped = read("databases/a.db", make_db("CREATE TABLE settings (id INTEGER, pref_key TEXT, pref_value TEXT)", ("INSERT INTO settings VALUES (1, 'user_pin', '482193')",)))
    assert list(exposed(wrapped)) == ["482193"]
    owned = read("files/datastore/s.pb", _pb(1, _pb(1, b"password") + _pb(2, _pb(1, b"Zk7Lq2vNw9Tb4XcR") + _pb(2, 1_700_000_000))) + _pb(2, 7))
    assert exposed(owned) == {"Zk7Lq2vNw9Tb4XcR": "비밀번호"}


def test_values_convicted_by_name_are_flagged():
    """저장소 점검은 이름이 비밀번호이면 낱말도 취약으로 본다. 화면 문구일 수 있는 XML 과 CSV 는 비밀값의 모양일 때만 그렇고, 해시는 확인필요이므로 드러난 값이 아니다."""
    digest, word = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", "Password"
    for value in (digest, word):
        shown = {} if value == digest else {value: "비밀번호"}
        assert exposed(read("shared_prefs/a.xml", prefs_xml(f'<string name="user_pw">{value}</string>'))) == shown
        assert exposed(read("databases/a.db", make_db("CREATE TABLE t (id INTEGER, password TEXT)", ("INSERT INTO t VALUES (1, ?)", (value,))))) == shown
        soft = read("files/a.csv", f"id,password\n1,{value}\n".encode()), read("files/strings.xml", f"<a><password>{value}</password></a>".encode())
        assert [bool(exposed(p)) for p in soft] == [False] * 2
    strong = "qwer1234!"
    soft = read("files/a.csv", f"id,password\n1,{strong}\n".encode()), read("files/strings.xml", f"<a><password>{strong}</password></a>".encode())
    assert [exposed(p) for p in soft] == [{strong: "비밀번호"}] * 2
    assert exposed(read("files/a.json", b'{"pin_code": "482193", "auth_token": {"exp": 1, "ok": true}}')) == {"482193": "PIN·인증번호"}
    assert not exposed(read("shared_prefs/a.xml", prefs_xml('<string name="auth_token">{"exp": 1, "ok": true}</string>')))


def test_text_files_named_after_a_secret():
    words = "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic"
    assert exposed(read("files/mnemonic.txt", (words.replace(" ", "\n") + "\n").encode())) == {words: "복구 문구"}
    body = base64.b64encode(RANDOM[:96]).decode()
    folded = read("files/master_key", "\n".join(body[i:i + 64] for i in range(0, len(body), 64)).encode())
    assert exposed(folded) == {body: "암호화 키"} and ["형식", "Base64, 96바이트"] in texts(folded)
    rows = read("files/a.csv", f"1,kim,{PHONE}\n2,lee,010-2222-3333\n".encode())
    assert len(texts(rows)) == 2 and set(exposed(rows).values()) == {"휴대폰번호"}


def test_random_bytes_do_not_look_like_values():
    noise = random.Random(11).randbytes(2_000_000)
    for path in ("files/a.bin", "files/a.realm", "databases/a.db", "files/mmkv/a"):
        parsed = read(path, noise)
        assert parsed.state == "locked" and not exposed(parsed), path
    mixed = read("databases/a.db", noise[:4000] + f"\0password={PASSWORD}\0".encode() + noise[4000:9000])
    assert mixed.state == "locked" and outside(mixed) == [["암호화하지 않은 부분", f"password={PASSWORD}"]]


def test_unpaired_surrogates_can_be_sent_to_the_screen():
    parsed = read("files/a.json", b'[{"\\ud83d name": "\\udc00 v", "b": 1}, {"b": 2}]')
    parsed.tables += read("databases/a.db", make_db("CREATE TABLE t (a TEXT)", "INSERT INTO t VALUES (CAST(x'eda0bd41' AS TEXT))")).tables
    for table in parsed.tables:
        json.dumps([table.name, table.cols, [c.v for row in table.rows for c in row]], ensure_ascii=False).encode("utf-8")


def test_deeply_nested_messages_end():
    body = _pb(1, PASSWORD.encode())
    for _ in range(3000):
        body = _pb(1, body)
    began = time.monotonic()
    parsed = read("files/datastore/a.pb", body)
    assert parsed.kind == "protobuf" and "오류" not in parsed.reason and time.monotonic() - began < 5


# --- iOS --------------------------------------------------------------------------

@pytest.mark.parametrize("form", [plistlib.FMT_BINARY, plistlib.FMT_XML])
def test_user_defaults(form):
    body = plistlib.dumps({"auth_token": TOKEN, "launch": 12, "dark": False, "blob": b"\x01\x02", "nest": {"pin": "1234"}, "rate": 1.5}, fmt=form, sort_keys=False)
    parsed = read("Library/Preferences/com.a.plist", body, "ios")
    assert parsed.kind == "plist" and texts(parsed) == [["auth_token", "String", TOKEN], ["launch", "Int", "12"], ["dark", "Bool", "false"],
                                                        ["blob", "Data", "이진 값 2바이트: 01 02"], ["nest.pin", "String", "1234"], ["rate", "Double", "1.5"]]
    assert exposed(parsed) == {TOKEN: "토큰", "1234": "PIN·인증번호"}


def test_plist_entities_and_repeated_references_are_not_expanded():
    evil = b'<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY a "aaaaaaaaaa">]><plist version="1.0"><dict><key>x</key><string>&a;</string></dict></plist>'
    assert "aaaaaaaaaa" not in json.dumps(texts(read("Library/Preferences/x.plist", evil, "ios")))

    def binary(objects: list[bytes]) -> bytes:
        out, places = b"bplist00", []
        for item in objects:
            places.append(len(out))
            out += item
        return out + b"".join(struct.pack(">H", p) for p in places) + bytes(6) + b"\x02\x01" + struct.pack(">QQQ", len(objects), 0, len(out))
    began = time.monotonic()
    for objects in ([b"\xaa" + bytes([n + 1]) * 10 for n in range(29)] + [b"\x51a"], [b"\xa2\x00\x00"]):      # 10의 29제곱 개, 자신을 가리키는 목록
        assert read("Library/Preferences/x.plist", binary(objects), "ios").state == "unread"
    assert time.monotonic() - began < 10


def test_core_data_cookies_and_url_cache():
    core = make_db("CREATE TABLE ZACCOUNT (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZPHONE VARCHAR)", f"INSERT INTO ZACCOUNT VALUES (1, 1, '{PHONE}')")
    parsed = read("Library/Application Support/M.sqlite", core, "ios")
    assert names(parsed)[2] == ("ZPHONE", "VARCHAR") and exposed(parsed) == {PHONE: "휴대폰번호"}

    texts_ = [b".a.example", b"SESSIONID", b"/", b"8F3A21C07D5E4B96"]
    places = [56 + sum(len(t) + 1 for t in texts_[:n]) for n in range(4)]
    body = b"".join(t + b"\x00" for t in texts_)
    cookie = struct.pack("<8I", 56 + len(body), 0, 5, 0, *places) + bytes(8) + struct.pack("<dd", 8.2e8, 7e8) + body
    page = b"\x00\x00\x01\x00" + struct.pack("<II", 1, 16) + bytes(4) + cookie
    jar = b"cook" + struct.pack(">II", 1, len(page)) + page
    assert texts(read("Library/Cookies/Cookies.binarycookies", jar + bytes(8), "ios")) == [
        [".a.example", "SESSIONID", "8F3A21C07D5E4B96", "예", "예", "/", "2026-12-26 17:46:40 UTC"]]
    assert "손상" in read("Library/Cookies/Cookies.binarycookies", jar[:-10], "ios").reason

    cache = make_db("CREATE TABLE cfurl_cache_response (entry_ID INTEGER PRIMARY KEY, request_key TEXT, time_stamp TEXT)",
                    "CREATE TABLE cfurl_cache_blob_data (entry_ID INTEGER PRIMARY KEY, response_object BLOB, request_object BLOB)",
                    "CREATE TABLE cfurl_cache_receiver_data (entry_ID INTEGER PRIMARY KEY, isDataOnFS INTEGER, receiver_data BLOB)",
                    "INSERT INTO cfurl_cache_response VALUES (1, 'https://a.example/me', '2026-12-01'), (2, 'https://a.example/big', '2026-12-02')",
                    ("INSERT INTO cfurl_cache_receiver_data VALUES (1, 0, ?), (2, 1, 'AAAA-BBBB')", (json.dumps({"access_token": TOKEN}).encode(),)),
                    ("INSERT INTO cfurl_cache_blob_data VALUES (1, NULL, ?)", (plistlib.dumps({"Array": [{"Authorization": f"Bearer {TOKEN}"}]}, fmt=plistlib.FMT_BINARY),)))
    parsed = read("Library/Caches/com.a/Cache.db", cache, "ios")
    first, second = texts(parsed, "응답 캐시")
    assert first[0] == "https://a.example/me" and TOKEN in first[1] and "Authorization" in first[2] and second[1] == "fsCachedData/AAAA-BBBB 파일에 저장"
    assert len(parsed.tables) == 1 and len(exposed(parsed)) == 2


def test_keychain_dump():
    items = [{"class": "일반 비밀번호", "service": "com.a", "account": "password", "accessible": "Always", "value": PASSWORD},
             {"class": "일반 비밀번호", "service": "com.a", "account": "pw", "accessible": "WhenUnlockedThisDeviceOnly", "value": PASSWORD + "2"},
             {"class": "인터넷 비밀번호", "service": "a.example", "account": "bio", "accessible": "WhenPasscodeSetThisDeviceOnly", "value": None}]
    parsed = read("keychain.json", json.dumps(items).encode(), "ios")
    assert parsed.kind == "keychain" and exposed(parsed) == {PASSWORD: "비밀번호"}             # 잠긴 상태에서 읽히지 않는 항목은 드러난 값이 아님
    assert texts(parsed)[1][:4] == ["pw", "com.a", PASSWORD + "2", "잠금 해제 때, 이 기기만"] and "1개" in parsed.reason
    assert store_of("ios", "keychain.json") == "kc" and manual_for("ios", "kc", parsed) == "ios-keychain-auth"
    assert manual_for("ios", "kc", read("keychain.json", json.dumps(items[:2]).encode(), "ios")) is None


# --- 손상된 입력, 드러난 값 ------------------------------------------------------------

SEEDS = [("shared_prefs/a.xml", prefs_xml(f'<string name="pw">{PASSWORD}</string>'), "android"), ("files/datastore/a.preferences_pb", DATASTORE_PB, "android"),
         ("databases/app.db", demo_db_bytes(), "android"), (f"{WEB}/Local Storage/leveldb/000003.log", leveldb_log([(b"_https://a\x00\x01k", b"\x01v")] * 3), "android"),
         (f"{WEB}/IndexedDB/a.leveldb/000005.ldb", leveldb_table([(b"\x00\x01\x01\x01\x01\x01\x00a", b"\x02\xff\x0f" + _v8({"a": ["b", 1.5]}))], True), "android"),
         ("files/mmkv/a", struct.pack("<I", 10) + b"\xff\xff\xff\x07\x01a\x03\x02bc", "android"), ("files/a.json", b'{"a":[1,{"b":2}],"c":[{"d":"e"}]}', "android"),
         ("cache/WebView/a_0", _chrome(b'{"a":1}', b"HTTP/1.1 200\x00a: b\x00"), "android"), ("files/o.ser", b"\xac\xed\x00\x05t\x00\x05hello", "android"),
         ("Library/a.plist", plistlib.dumps({"a": [1, {"b": b"c"}], "d": plistlib.UID(1)}, fmt=plistlib.FMT_BINARY), "ios"),
         ("files/a.gz", gzip.compress(b"a=1\nb=2\n"), "android"), ("Library/Cookies/a.binarycookies", b"cook\x00\x00\x00\x01\x00\x00\x00\x40" + bytes(range(64)), "ios")]


def test_damaged_files_never_raise(monkeypatch):
    broken: list[str] = []
    note = parse._Work.note
    monkeypatch.setattr(parse._Work, "note", lambda self, text: (broken.append(f"{self.path}: {text}") if "해석 중 오류" in text else None, note(self, text))[1])
    rnd = random.Random(11)
    for path, data, platform in SEEDS:
        for size in {0, 1, 5, 17, len(data) // 3, len(data) // 2, len(data) - 1}:
            read(path, data[:size], platform)
        for _ in range(60):
            body = bytearray(data)
            for _ in range(rnd.randrange(1, 6)):
                body[rnd.randrange(len(body))] = rnd.randrange(256)
            read(path, bytes(body), platform)
    assert not broken


def test_an_unexpected_parser_error_is_a_reason_not_a_crash(monkeypatch):
    def fail(*_args):
        raise KeyError("x")
    monkeypatch.setattr(parse, "_text", fail)
    parsed = read("files/a.txt", b"hello world")
    assert parsed.state == "unread" and "KeyError" in parsed.reason


def test_long_values_are_cut_and_large_files_are_quick():
    parsed = read("files/a.json", json.dumps({"memo": "가 " * 200_000}).encode())
    assert len(parsed.tables[0].rows[0][2].v) == parse.CELL_CHARS and "64 KB" in parsed.reason
    began = time.monotonic()
    table = read("files/big.json", json.dumps([{"id": n, "token": f"{TOKEN}{n}"} for n in range(60_000)]).encode()).tables[0]
    assert table.total == 60_000 and len(table.rows) == parse.ROWS and time.monotonic() - began < 10


def test_values_past_the_time_limit_are_shown_and_counted(monkeypatch):
    monkeypatch.setattr(parse, "EXPOSE_SECONDS", 0.0)
    parsed = read("shared_prefs/a.xml", prefs_xml(f'<string name="pw">{PASSWORD}</string>'))
    assert texts(parsed) == [["pw", "string", PASSWORD]] and not exposed(parsed) and "확인하지 못한 값 1개" in parsed.reason


def test_exposure_of_one_value():
    assert (cell("user_pw", PASSWORD).x, cell("user_pw", PASSWORD).t) == (True, "비밀번호") and cell("user_pw", PASSWORD).v == PASSWORD
    assert cell("value", PASSWORD, table="password").x and not cell("value", PASSWORD, table="notes").x
    assert not cell("auto_login", "true", type="boolean").x and not cell("password", "").x and not cell("theme", "dark").x
    assert cell("pin", "482913").x and cell("x", JWT).t == "토큰"
    text = f"user=demo token={TOKEN}"
    assert [(text[a:b], label) for a, b, label in expose_free_text(text)] == [(TOKEN, "토큰")]


# --- 저장소 분류 ---------------------------------------------------------------------

def test_store_list_matches_the_agreed_ids():
    assert [s.id for s in STORES["android"]] == ["prefs", "ds", "db", "edb", "files", "cache", "code", "web", "nb", "ext", "pub", "key", "log", "sdk"]
    assert [s.id for s in STORES["ios"]] == ["ud", "kc", "cd", "doc", "as", "cc", "tmp", "wk", "ag", "ic", "sl", "sk"]
    for stores in STORES.values():
        assert {s.group for s in stores} == {"app", "external", "system"} and {s.kind for s in stores} <= {"kv", "db", "file", "key", "log", "sdk", "web", "lock", "card"}
    assert STORES["android"][0].path.format(pkg="com.a") == "/data/data/com.a/shared_prefs/"


@pytest.mark.parametrize("path, store", [
    ("shared_prefs/auth.xml", "prefs"), ("data/shared_prefs/auth.xml", "prefs"), ("/data/user/0/com.a/shared_prefs/auth.xml", "prefs"), ("user_de/shared_prefs/a.xml", "prefs"),
    ("files/datastore/a.preferences_pb", "ds"), ("databases/app.db", "db"), ("databases/app.db-wal", "db"), ("files/data.sqlite", "db"), ("files/a.json", "files"),
    ("app_flutter/a.hive", "files"), ("note.txt", "files"), ("cache/a.tmp", "cache"), ("code_cache/a.txt", "code"), ("no_backup/a", "nb"), (f"{WEB}/Cookies", "web"),
    ("cache/WebView/Default/HTTP Cache/a_0", "web"), ("shared_prefs/WebViewChromiumPrefs.xml", "web"), ("external/data/files/x.csv", "ext"),
    ("/sdcard/Android/data/com.a/files/x.csv", "ext"), ("external/obb/main.obb", "ext"), ("public/Download/a.pdf", "pub"), ("shared_prefs/com.google.firebase.messaging.xml", "sdk"),
    ("databases/google_app_measurement.db", "sdk"), ("no_backup/androidx.work.workdb", "sdk"), ("lib/arm64/libapp.so", ""), ("files/plugin.dex", ""),
    ("code_cache/x.so", ""), (f"{WEB}/GPUCache/data_1", ""), ("files/profileInstalled", "")])
def test_android_paths(path, store):
    assert store_of("android", path) == store


@pytest.mark.parametrize("path, store", [
    ("Library/Preferences/com.a.plist", "ud"), ("container/Library/Preferences/com.a.plist", "ud"), ("Library/Application Support/M.sqlite", "cd"),
    ("Library/Application Support/M.sqlite-wal", "cd"), ("Documents/a.db", "cd"), ("Documents/a.txt", "doc"), ("Library/Application Support/a.json", "as"),
    ("Library/Caches/com.a/Cache.db", "cc"), ("tmp/a", "tmp"), ("Library/WebKit/WebsiteData/a", "wk"), ("Library/Cookies/Cookies.binarycookies", "wk"),
    ("Library/HTTPStorages/com.a/httpstorages.sqlite", "wk"), ("group/group.com.a/Library/Preferences/g.plist", "ag"), ("keychain.json", "kc"),
    ("Library/Preferences/com.google.gmp.measurement.plist", "sk"), ("Library/Caches/com.crashlytics.data/a", "sk"), ("Library/x.dylib", "")])
def test_ios_paths(path, store):
    assert store_of("ios", path) == store


def test_content_decides_between_plain_and_encrypted_databases():
    assert store_of("android", "files/store.bin", demo_db_bytes()[:4096]) == "db" and store_of("android", "databases/a.db", RANDOM[:4096]) == "edb"
    assert store_of("android", "files/a.bin", b"\x7fELF" + bytes(60)) == "" and store_of("ios", "Documents/tool", b"\xcf\xfa\xed\xfe" + bytes(60)) == ""


def test_manual_ids_exist():
    for (platform, _), found in _MANUAL.items():
        known = {entry["id"] for entry in knowledge.manual_stores(platform)}
        assert set(found.values()) <= known
        assert ("ios-keychain-auth" if platform == "ios" else "and-http-cache") in known


def test_backup_text_follows_the_rules_or_stays_empty():
    everything = {"channels": {"cloud-backup": "all", "device-transfer": "all", "adb": "none"}}
    assert backup_of("android", "prefs", "shared_prefs/a.xml") == "" and backup_of("android", "prefs", "shared_prefs/a.xml", {}) == ""
    assert backup_of("android", "prefs", "shared_prefs/a.xml", everything) == backup_of("android", "prefs", "", everything) == "백업에 포함"
    assert backup_of("android", "cache", "cache/a", everything) == backup_of("android", "web", "cache/WebView/a", everything) == "백업에서 제외"
    assert backup_of("android", "ext", "external/obb/a", everything) == "백업에서 제외" and backup_of("android", "sdk", "", everything) == ""
    nothing = {"channels": {"cloud-backup": "none", "device-transfer": "none", "adb": "none"}}
    assert backup_of("android", "db", "databases/a.db", nothing) == "백업에서 제외"
    split = {"channels": {"cloud-backup": "none", "device-transfer": "all", "adb": "none"}}
    assert backup_of("android", "db", "databases/a.db", split) == "클라우드 백업: 제외, 기기 간 전송: 포함"
    assert backup_of("android", "db", "", {"channels": {"cloud-backup": "none", "device-transfer": "none", "adb": "all"}}) == "adb 백업에만 포함"
    rules = {"channels": {"cloud-backup": "partial", "device-transfer": "all"}, "includes": [],
             "excludes": ["[cloud-backup] domain=sharedpref path=auth.xml", "[cloud-backup] domain=database path=."]}
    assert backup_of("android", "prefs", "shared_prefs/auth.xml", rules) == "클라우드 백업: 제외, 기기 간 전송: 포함"
    assert backup_of("android", "prefs", "shared_prefs/b.xml", rules) == "백업에 포함"
    assert backup_of("android", "prefs", "", rules) == "클라우드 백업: 일부 포함, 기기 간 전송: 포함"
    legacy = {"channels": {"cloud-backup": "partial", "device-transfer": "partial"}, "excludes": [],
              "includes": ["[full-backup-content] domain=file path=keep/", "[full-backup-content] domain=root path=x requireFlags=clientSideEncryption"]}
    assert backup_of("android", "files", "files/keep/a.txt", legacy) == "백업에 포함" and backup_of("android", "files", "files/b.txt", legacy) == "백업에서 제외"
    assert backup_of("android", "files", "x", legacy) == "" and backup_of("android", "prefs", "shared_prefs/a.xml", {"channels": {"cloud-backup": "partial"}}) == ""
    assert backup_of("ios", "ud") == "백업에 포함" and backup_of("ios", "doc", "Documents/a") == "" and backup_of("ios", "sk", "Library/Caches/x") == "백업에서 제외"
