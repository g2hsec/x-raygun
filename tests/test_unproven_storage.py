"""저장소 점검의 거짓 양호 회귀 시험: 비밀값이 기기에 남아 있는데 근거 없이 양호로 판정하던 경우와, 깨끗한 자료가 계속 양호인지.

시험 이름이나 설명의 AS-·B2·EDB·A8 은 거짓 양호 분석의 번호, 재검토(re)는 수정 뒤의 독립 검토에서 재현한 문제의 번호이다. 기기와 DB 파일은 test_android_storage 의 것을 쓴다. 모든 자료는 시험용으로 지어낸 값이다.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import random
import struct
import sys
import uuid
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_android_checks import CursorAdb, FakeAdb, _api27_dump, _dumpsys, android_target
from tests.test_android_checks import make_ctx as android_ctx
from tests.test_android_checks import run as run_android
from tests.test_android_storage import (
    BENIGN, EXTERNAL, JWT, NOTES_DB, PERMS, PREFS, SIGNED_IN, SQLITE, USED_DB, Device, leveldb_log, make_db, prefs_xml, run, text_of)
from tests.test_ios_checks import StubIos, make_clean_app, target_for
from tests.test_ios_checks import run as run_ios
from xraygun.checks import android_storage as storage
from xraygun.checks.adb import PHONE_NOTE, datastore_items, parse_datastore_preferences
from xraygun.checks.base import is_support_only
from xraygun.checks.demo import PKG, DemoAdb

OPAQUE = "Zk7Lq2vNw9Tb4XcR"            # 어떤 값 패턴에도 맞지 않는 임의의 값
HEX32 = hashlib.sha256(b"unit-test key").hexdigest()
OKHTTP = "cache/http-cache/0a1b2c3d4e5f60718293a4b5c6d7e8f9.0"
INDEXED_DB = "app_webview/Default/IndexedDB/https_m.example.com_0.sqlite"
FLUTTER_LIST = "VGhpcyBpcyB0aGUgcHJlZml4IGZvciBhIGxpc3Qu"
RND = random.Random(20260102)


def b64(body: str | bytes) -> str:
    return base64.b64encode(body.encode("utf-8") if isinstance(body, str) else body).decode("ascii")


def b64url(body: str) -> str:
    return base64.urlsafe_b64encode(body.encode("utf-8")).decode("ascii").rstrip("=")


def prefs(**pairs: str) -> bytes:
    def escape(value: str) -> str:
        return value.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;")
    return prefs_xml(*[f'<string name="{key}">{escape(value)}</string>' for key, value in pairs.items()])


def varint(number: int) -> bytes:
    number += (1 << 64) if number < 0 else 0
    out = b""
    while number > 0x7F:
        out, number = out + bytes([number & 0x7F | 0x80]), number >> 7
    return out + bytes([number])


def field(number: int, body: bytes | int) -> bytes:
    """protobuf 필드 하나 (정수는 varint, 바이트는 길이 지정)."""
    return varint(number << 3) + varint(body) if isinstance(body, int) else varint(number << 3 | 2) + varint(len(body)) + body


def datastore(**pairs) -> bytes:
    """DataStore Preferences 파일 (str=5, int=4, bytes=8, list=6)."""
    def value(v) -> bytes:
        if isinstance(v, int):
            return field(4, v)
        if isinstance(v, list):
            return field(6, b"".join(field(1, x.encode("utf-8")) for x in v))
        return field(8, v) if isinstance(v, bytes) else field(5, v.encode("utf-8"))
    return b"".join(field(1, field(1, key.encode("utf-8")) + field(2, value(v))) for key, v in pairs.items())


def java_utf(text: str) -> bytes:
    return struct.pack(">H", len(text.encode("utf-8"))) + text.encode("utf-8")


def java_map(*pairs: tuple[str, str]) -> bytes:
    """java.util.HashMap<String, String> 의 직렬화 자료."""
    head = b"\xac\xed\x00\x05sr" + java_utf("java.util.HashMap") + bytes.fromhex("0507dac1c31660d1") + b"\x03\x00\x02F" + java_utf("loadFactor") \
        + b"I" + java_utf("threshold") + b"xp" + struct.pack(">fI", 0.75, 12) + b"w\x08" + struct.pack(">II", 16, len(pairs))
    return head + b"".join(b"t" + java_utf(k) + b"t" + java_utf(v) for k, v in pairs) + b"x"


def tink_keyset(material: int = 1) -> bytes:
    """평문 Tink 키셋 (AesGcmKey 하나). material 3 은 공개키."""
    data = field(1, b"type.googleapis.com/google.crypto.tink.AesGcmKey") + field(2, field(3, RND.randbytes(32))) + field(3, material)
    return field(1, 123456789) + field(2, field(1, data) + field(2, 1) + field(3, 123456789) + field(4, 1))


def sealed_keyset() -> bytes:
    """마스터 키로 암호화한 Tink 키셋 (EncryptedKeyset)."""
    info = field(1, 123456789) + field(2, field(1, b"type.googleapis.com/google.crypto.tink.AesGcmKey") + field(2, 1) + field(3, 123456789) + field(4, 1))
    return field(2, RND.randbytes(140)) + field(3, info)


def encrypted_prefs(keyset: str) -> bytes:
    """EncryptedSharedPreferences 파일. 항목은 Tink 암호문 모양의 임의 값이다."""
    seal = lambda size: b64(b"\x01" + RND.randbytes(size))         # noqa: E731
    name = "__androidx_security_crypto_encrypted_prefs_{}_keyset__".format
    return prefs(**{name("key"): keyset, name("value"): keyset, seal(40): seal(60), seal(44): seal(80)})


def scan_prefs(files: dict, **options):
    return run(PREFS, Device({"shared_prefs/app.xml": BENIGN, **files}, **options))


def scan_db(*statements, name: str = "databases/app.db"):
    return run(SQLITE, Device({name: make_db(*statements)}))


# ---------------------------------------------------------------------------
# AS-00: 판정했고 정규식에도 이름에도 걸리지 않는다는 것이 비밀값이 없다는 근거로 쓰이던 문제
# ---------------------------------------------------------------------------

def test_as00_combined_device_is_not_a_pass():
    """AS-00: 한 기기에 섞인 저장 형식마다 발견이 있고 결과는 취약이다."""
    files = {"files/datastore/user.preferences_pb": datastore(blob=JWT.encode(), u=b64(json.dumps({"password": OPAQUE}))),
             "shared_prefs/k.xml": prefs(sqlcipher_key=HEX32), "files/auth_token": "tk" + OPAQUE, "files/logs/app.log": f"10:00 D/Login: session_id=sess{OPAQUE}\n",
             "databases/kv.db": make_db("CREATE TABLE kv (config_key TEXT, config_value TEXT)", ("INSERT INTO kv VALUES ('password', ?)", ("db" + OPAQUE,)))}
    res = scan_prefs(files)
    assert res.status == "fail", res.summary
    for name, secret in (("user.preferences_pb: blob", JWT), ("u.password", OPAQUE), ("sqlcipher_key", HEX32), ("auth_token", "tk" + OPAQUE),
                         ("session_id", "sess" + OPAQUE)):
        assert any(name in e and secret in e for e in res.evidence), (name, res.evidence)
    res = run(SQLITE, Device({"shared_prefs/app.xml": BENIGN, **files}))
    assert res.status == "fail" and any("password" in e and "db" + OPAQUE in e for e in res.evidence), res.evidence


@pytest.mark.parametrize("files, wanted", [
    ({"files/datastore/user.preferences_pb": datastore(blob=JWT.encode())}, "fail"),
    ({"files/datastore/user.preferences_pb": datastore(u=b64(json.dumps({"password": OPAQUE})))}, "fail"),
    ({"shared_prefs/k.xml": prefs(sqlcipher_key=HEX32)}, "fail"),
    ({"files/auth_token": OPAQUE}, "fail"),
    ({"files/logs/app.log": f"10:00 D/Login: session_id={OPAQUE}\n"}, "review"),
], ids=["bytes JWT", "base64 JSON", "sqlcipher_key", "file name", "log line"])
def test_as00_each_secret_alone_is_found(files, wanted):
    """AS-00: 다른 취약 근거에 가려지지 않고 비밀값 하나만 있어도 판정이 바뀐다."""
    res = scan_prefs(files)
    assert res.status == wanted, (res.summary, res.evidence)


# ---------------------------------------------------------------------------
# AS-01, AS-02: 값 안의 URL 질의와 부호화한 값
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value", [f"https://m.example.com/cb?lang=ko&auth_token={OPAQUE}", f"myapp://open#session_token={OPAQUE}",
                                   f"grant=code&session_key={OPAQUE}&v=1", f"lang=ko; auth_token={OPAQUE}; Path=/"])
def test_as01_query_pairs_inside_values(value):
    """AS-01: 중립 이름의 값에 든 URL 질의·폼 자료·쿠키 문자열의 이름과 값."""
    res = scan_prefs({"shared_prefs/s.xml": prefs(last_url=value)})
    assert res.status == "fail" and OPAQUE in text_of(res), (res.summary, res.evidence)
    res = scan_db("CREATE TABLE visits (id INTEGER, address_line TEXT)", ("INSERT INTO visits VALUES (1, ?)", (value,)))
    assert res.status == "fail" and OPAQUE in text_of(res), (res.summary, res.evidence)


SECRET_JSON = json.dumps({"user": "a", "password": OPAQUE})


@pytest.mark.parametrize("value, how", [
    (b64(SECRET_JSON), "base64"),
    (b64url(JWT), "base64"),
    (SECRET_JSON.encode().hex(), "16진수"),
    (quote(SECRET_JSON), "퍼센트 인코딩"),
    (b64(gzip.compress(SECRET_JSON.encode())), "base64·gzip"),
    (b64(b64(SECRET_JSON)), "base64·base64"),
    (b64(java_map(("lang", "ko"), ("password", OPAQUE))), "base64·Java 직렬화"),
    (FLUTTER_LIST + b64(java_map(("access_token", OPAQUE))), "base64·Java 직렬화"),
    (quote(b64(SECRET_JSON)), "base64"),
], ids=["base64", "base64url JWT", "hex", "percent", "gzip", "double", "java map", "flutter list", "percent base64"])
def test_as02_encoded_values_are_judged_like_plain_text(value, how):
    """AS-02: 부호화는 암호화가 아니므로 평문과 같은 수준으로 판정하고, 푼 방식을 증적에 적는다."""
    res = scan_prefs({"shared_prefs/s.xml": prefs(data=value)})
    assert res.status == "fail" and any(how in e and "해제]" in e for e in res.evidence), (res.summary, res.evidence)
    assert any(secret in text_of(res) for secret in (OPAQUE, JWT))
    res = scan_db("CREATE TABLE state (id INTEGER, payload TEXT)", ("INSERT INTO state VALUES (1, ?)", (value,)))
    assert res.status == "fail", (res.summary, res.evidence)


def test_as02_flutter_json_list_and_hex_cookie_jar():
    """AS-02: Flutter 의 글 목록(표식 뒤의 JSON)과 PersistentCookieJar 의 16진수 쿠키 객체."""
    res = scan_prefs({"shared_prefs/FlutterSharedPreferences.xml": prefs(**{"flutter.items": FLUTTER_LIST + "!" + json.dumps(["ko", f"Bearer {OPAQUE}{OPAQUE}"])})})
    assert res.status == "fail" and OPAQUE in text_of(res), res.evidence
    jar = b"\xac\xed\x00\x05sr" + java_utf("com.example.cache.SerializableCookie") + bytes(8) + b"\x02\x00\x00xpt" + java_utf("JSESSIONID") + b"t" + java_utf(OPAQUE)
    res = scan_prefs({"shared_prefs/CookiePersistence.xml": prefs(**{"https://m.example.com/|JSESSIONID": jar.hex()})})
    assert res.status == "review" and any("JSESSIONID" in e and OPAQUE in e for e in res.evidence), (res.summary, res.evidence)


def test_as02_control_sealed_values_stay_pass_with_a_count():
    """AS-02 대조: 풀어도 글이 아닌 중립 이름의 값(암호문·해시)은 발견이 아니며 개수만 적는다."""
    res = scan_prefs({"shared_prefs/app.xml": SIGNED_IN, "shared_prefs/v.xml": prefs(payload=b64(RND.randbytes(90)), etag2=b64(RND.randbytes(20)), theme="dark")})
    assert res.status == "pass" and res.data["sealed"] == 2 and "해독 불가 인코딩 값 2개 별도" in res.summary, (res.summary, res.evidence)
    clean = scan_prefs({"shared_prefs/v.xml": prefs(data=b64(json.dumps({"theme": "dark", "lang": "ko"})), next=quote("목록 화면"))})
    assert clean.status == "pass" and "해독 불가" not in clean.summary, clean.evidence


def test_as02_nested_encoding_is_bounded():
    """AS-02: 겹쳐 부호화한 값과 압축 폭탄이 있어도 정한 단계와 분량까지만 푼다."""
    value = SECRET_JSON
    for _ in range(12):
        value = b64(value)
    assert scan_prefs({"shared_prefs/v.xml": prefs(data=value)}).status == "pass"            # PEEL_STEPS 를 넘는 값은 해독 불가로 센다
    bomb = scan_prefs({"shared_prefs/v.xml": prefs(data=b64(gzip.compress(b"\0" * (40 << 20))))})
    assert bomb.status == "review" and any("gzip" in e or "인코딩" in e for e in bomb.evidence), (bomb.summary, bomb.evidence)


# ---------------------------------------------------------------------------
# AS-03: 이름 어휘
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("key, value, wanted", [
    *[(name, HEX32, "fail") for name in ("db_key", "dbKey", "database_key", "sqlcipher_key", "realm_key", "cipher_key", "mmkv_key", "dek")],
    ("db_key", b64(RND.randbytes(32)), "fail"), ("db_key", f"x'{HEX32}'", "fail"), ("data_key", HEX32, "review"), ("db_key", OPAQUE, "review"),
    ("mnemonic", "able bird cold dawn echo fire gold home iron jazz kite lamp", "fail"), ("seed_phrase", OPAQUE, "fail"), ("recovery_code", OPAQUE, "fail"),
    ("jwt", OPAQUE, "fail"), ("bearer", OPAQUE, "fail"),
    *[(name, OPAQUE, "review") for name in ("session", "sid", "cookie", "auth", "user_session", "PHPSESSID")],
    ("ci", b64(hashlib.sha512(b"unit-test ci").digest()), "review"), ("user_di", b64(hashlib.sha512(b"unit-test di").digest())[:64], "review"),
], ids=lambda v: v[:14] if isinstance(v, str) else "")
def test_as03_storage_key_names(key, value, wanted):
    """AS-03: 키 저장소·세션·복구 문구를 뜻하는 이름. 흔한 낱말(session, auth)은 비밀값의 모양일 때 확인필요로 둔다."""
    res = scan_prefs({"shared_prefs/s.xml": prefs(**{key: value})})
    assert res.status == wanted and any(key in e and value[:20] in e for e in res.evidence), (res.summary, res.evidence)
    res = scan_db("CREATE TABLE kv (key TEXT, value TEXT)", ("INSERT INTO kv VALUES (?, ?)", (key, value)))
    assert res.status in ("fail", "review"), (key, res.summary, res.evidence)


def test_as03_names_as_columns_and_json_keys():
    """AS-03: 같은 이름이 컬럼이나 JSON 의 이름이어도 값의 모양까지 보고 판정한다."""
    res = scan_db("CREATE TABLE vault (id INTEGER, db_key TEXT, sid TEXT)", ("INSERT INTO vault VALUES (1, ?, ?)", (HEX32, OPAQUE)))
    assert res.status == "fail" and any("db_key" in e for e in res.evidence) and any("sid" in e for e in res.evidence), res.evidence
    assert scan_prefs({"files/cfg.json": json.dumps({"storage": {"realmKey": HEX32}})}).status == "fail"
    assert scan_prefs({"files/cfg.json": json.dumps({"session": {"id": OPAQUE, "createdAt": 1}})}).status == "review"
    assert scan_prefs({"files/keys.csv": f"id,db_key,session\n1,{HEX32},{OPAQUE}\n"}).status == "fail"
    res = scan_db("CREATE TABLE vault (id INTEGER, db_key TEXT, session TEXT)", "INSERT INTO vault VALUES (1, 'main', 'closed')")
    assert res.status == "pass", (res.summary, res.evidence)


def test_as03_control_common_words_stay_pass():
    """AS-03 대조: 같은 낱말을 쓰지만 비밀값이 아닌 설정."""
    values = dict(session_count="12", session_start="2026-01-02 10:00:00", session_state="active", session_timeout="1800000", auth_type="biometric", auth_provider="kakao",
                  cookie_consent="accepted", cookie="enabled", session="closed", auth="none", db_name="shop.db", sort_key="createdAt", db_key_alias="main_db_key_alias_v2",
                  cipher_name="AES/GCM/NoPadding", database_version="10203", seed="42", ci="true", di="koin", last_session_date="2026-01-02")
    res = scan_prefs({"shared_prefs/s.xml": prefs(**values)})
    assert res.status == "pass", (res.summary, res.evidence)
    rows = [("INSERT INTO kv VALUES (?, ?)", pair) for pair in values.items()]
    res = scan_db("CREATE TABLE kv (key TEXT, value TEXT)", *rows)
    assert res.status == "pass", (res.summary, res.evidence)


# ---------------------------------------------------------------------------
# AS-04, AS-09: DataStore 의 값 형식과 글자로만 된 protobuf
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("body, wanted, shown", [
    (datastore(blob=JWT.encode()), "fail", JWT),
    (datastore(blob=json.dumps({"access_token": OPAQUE}).encode()), "fail", OPAQUE),
    (datastore(blob=gzip.compress(SECRET_JSON.encode())), "fail", OPAQUE),
    (datastore(blob=RND.randbytes(48)), "review", "DataStore bytes 값 1개 해석 불가"),
    (datastore(contact=1012345678), "review", "1012345678"),
    (datastore(contact=821012345678), "review", "821012345678"),
    (datastore(contact="+82 10-1234-5678"), "review", "+82 10-1234-5678"),
    (datastore(user_phone="+82 10-1234-5678"), "fail", "+82 10-1234-5678"),
    (datastore(tags=["ko", b64(SECRET_JSON)]), "fail", OPAQUE),
], ids=["bytes JWT", "bytes JSON", "bytes gzip", "opaque bytes", "int phone", "int phone 82", "+82 phone", "+82 phone of the user", "string set"])
def test_as04_datastore_value_types(body, wanted, shown):
    """AS-04: bytes 값의 내용, 정수로 저장한 전화번호, 국가번호가 붙은 전화번호."""
    res = scan_prefs({"files/datastore/user.preferences_pb": body})
    assert res.status == wanted and shown in text_of(res), (res.summary, res.evidence)


def test_as04_signed_integers_and_clean_values():
    """AS-04: 음수는 부호 있는 정수로 읽는다. 대조: 시각·크기·설정은 양호이다."""
    assert parse_datastore_preferences(datastore(offset=-3)) == [("offset", "-3")]
    assert datastore_items(datastore(icon=b"\x01\x02", names=["a", "b"], n=-1)) == [("icon", b"\x01\x02"), ("names", "a"), ("names", "b"), ("n", "-1")]
    clean = datastore(offset=-32400000, opened=1767225600123, quota=1073741824, cache_size=1012345678, lang="ko", icon=b"home", tabs=["home", "feed"])
    res = scan_prefs({"files/datastore/settings.preferences_pb": clean})
    assert res.status == "pass", (res.summary, res.evidence)


def test_as09_printable_protobuf_is_not_plain_text():
    """AS-09: 필드 번호와 길이가 모두 글자인 protobuf 를 글 파일로 보고 양호로 판정하던 경우."""
    body = field(4, (OPAQUE * 3)[:40].encode())
    assert all(0x20 <= b < 0x7F for b in body)
    res = scan_prefs({"files/session.pb": body})
    assert res.status == "review" and any("protobuf(스키마 미상" in e for e in res.evidence), (res.summary, res.evidence)
    res = scan_prefs({"files/datastore/session.pb": field(5, b64(SECRET_JSON).encode())})
    assert res.status == "fail" and OPAQUE in text_of(res), (res.summary, res.evidence)


# ---------------------------------------------------------------------------
# AS-05, AS-11, AS-14: SQLite 의 이름·값 표, 삭제된 행, 웹 앱의 DB
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("columns, wanted", [
    (("config_key", "config_value"), "fail"), (("pref_key", "pref_value"), "fail"), (("setting_name", "setting_value"), "fail"), (("attr", "str"), "fail"),
    (("id", "json"), "fail"), (("label", "note"), "review"),
], ids=lambda v: "-".join(v) if isinstance(v, tuple) else v)
def test_as05_key_value_tables_with_other_column_names(columns, wanted):
    """AS-05: 컬럼 이름이 key·value 가 아니어도 행 안의 이름과 값을 짝지어 판정한다. 자리의 뜻을 모르는 표는 확인필요로 둔다."""
    res = scan_db(f"CREATE TABLE kv ({columns[0]} TEXT, {columns[1]} TEXT)", "INSERT INTO kv VALUES ('theme', 'dark')",
                  ("INSERT INTO kv VALUES ('password', ?)", (OPAQUE,)))
    assert res.status == wanted and any("password" in e and OPAQUE in e for e in res.evidence), (res.summary, res.evidence)


def test_as05_control_menu_and_catalog_tables_stay_pass():
    """AS-05 대조: 화면 항목·상품처럼 이름만 민감한 낱말인 행."""
    res = scan_db("CREATE TABLE menu (id INTEGER PRIMARY KEY, title TEXT, path TEXT)", "INSERT INTO menu VALUES (1, '비밀번호 변경', '/account/password')",
                  "INSERT INTO menu VALUES (2, 'password', '/account/password')", "CREATE TABLE setting (id INTEGER PRIMARY KEY, name TEXT, value TEXT)",
                  "INSERT INTO setting VALUES (1, 'theme', 'dark')", "INSERT INTO setting VALUES (2, 'session_timeout', '1800')",
                  "CREATE TABLE product (id INTEGER, name TEXT, code TEXT, updated_at TEXT, barcode TEXT)",
                  "INSERT INTO product VALUES (1, 'password', 'P-2026-0001', '2026-01-02T10:00:00Z', '8801234567893')")
    assert res.status == "pass", (res.summary, res.evidence)


def test_as11_deleted_rows_are_review():
    """AS-11: 지운 행의 이름과 값이 파일에 남아 있으면 확인필요로 두고 원문을 적는다."""
    res = scan_db("CREATE TABLE kv (key TEXT, value TEXT)", "INSERT INTO kv VALUES ('theme', 'dark')", ("INSERT INTO kv VALUES ('password', ?)", (OPAQUE,)),
                  "DELETE FROM kv WHERE key = 'password'")
    assert res.status == "review", (res.summary, res.evidence)
    assert any(f"삭제 레코드에 민감 키 잔존: databases/app.db: password 바로 뒤의 값 {OPAQUE}" in e for e in res.evidence), res.evidence


def test_as11_control_live_text_is_not_a_deleted_row():
    """AS-11 대조: 지금 표에 있는 글과 스키마 안의 낱말을 삭제된 레코드로 보지 않는다."""
    res = scan_db("CREATE TABLE menu (title TEXT, path TEXT)", "CREATE TABLE hints (resetpasswordV2count9 INTEGER, opened INTEGER)",
                  "INSERT INTO menu VALUES ('password', 'v2/reset9a')", "INSERT INTO menu VALUES ('help', 'https://m.example.com/password2026a/guide')", "INSERT INTO hints VALUES (3, 1767225600123)")
    assert res.status == "pass" and "삭제 레코드에" not in text_of(res), (res.summary, res.evidence)


def test_as14_indexeddb_in_sqlite_is_not_only_a_note():
    """AS-14: app_webview 아래의 SQLite 에 웹 앱이 저장한 직렬화 값은 해석하지 못했으므로 양호가 아니다."""
    value = b"\xff\x15\xff\x0fo\x22\x08password\x22\x10" + OPAQUE.encode() + b"{\x01"
    schema = "CREATE TABLE records (row_id INTEGER PRIMARY KEY, object_store_id INTEGER, key BLOB, value BLOB)"
    res = scan_db(schema, ("INSERT INTO records VALUES (1, 1, ?, ?)", (b"\x01\x05", value)), name=INDEXED_DB)
    assert res.status == "review" and any("IndexedDB 직렬화 값" in e and "문자열만 검색" in e for e in res.evidence), (res.summary, res.evidence)
    assert any("password" in e for e in res.evidence)
    dom = scan_db("CREATE TABLE map_entries (key BLOB, value BLOB)", ("INSERT INTO map_entries VALUES (?, ?)", (b"\x01password", b"\x01" + OPAQUE.encode())),
                  name="app_webview/Default/Local Storage/storage.db")
    assert dom.status == "fail" and OPAQUE in text_of(dom), (dom.summary, dom.evidence)


def test_as14_control_browser_databases_stay_pass():
    """AS-14 대조: WebView 가 스스로 만드는 DB 의 BLOB 은 앱의 자료가 아니므로 개수만 적는다."""
    quota = scan_db("CREATE TABLE meta (key TEXT, value TEXT)", "INSERT INTO meta VALUES ('version', '10')", "CREATE TABLE buckets (id INTEGER, storage_key TEXT, extra BLOB)",
                    ("INSERT INTO buckets VALUES (1, 'https://m.example.com/', ?)", (bytes(range(1, 30)),)), name="app_webview/Default/WebStorage/QuotaManager")
    assert quota.status == "pass" and any("BLOB 1개는 문자열 검색으로 판정" in e for e in quota.evidence), (quota.summary, quota.evidence)


# ---------------------------------------------------------------------------
# AS-06, AS-15: 텍스트 파일의 이름, 로그 줄, 쿠키 머리글
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path, body, wanted", [
    ("files/auth_token", OPAQUE, "fail"), ("files/password.txt", OPAQUE + "\n", "fail"), ("files/db.key", HEX32, "fail"), ("files/session.dat", OPAQUE, "review"),
    ("files/u.dat", b64(SECRET_JSON), "fail"), ("files/u.b64", base64.encodebytes(json.dumps({"password": OPAQUE, "note": "x" * 90}).encode()).decode(), "fail"),
    ("files/logs/a.log", f"10:00 D/Login: auth_token={OPAQUE} ok\n", "review"), ("files/logs/a.log", f"10:00 I/Api: X-Auth-Token: {OPAQUE}\n", "review"),
    ("files/logs/a.log", f'10:00 D/Api: {{"id":1,"auth_token":"{OPAQUE}"}}\n', "review"), ("files/logs/a.log", "10:00 D/Otp: otp=482913 sent\n", "review"),
    ("files/logs/a.log", f"10:00 D/Net: Cookie: lang=ko; JSESSIONID={OPAQUE}\n", "review"),
    ("files/dump.sql", f"INSERT INTO users (id, name, password) VALUES (1, 'a', '{OPAQUE}');\n", "fail"),
    ("files/.netrc", f"machine api.example.com login tester password {OPAQUE}\n", "review"),
], ids=["auth_token", "password.txt", "db.key", "session.dat", "base64 file", "wrapped base64", "log pair", "log header", "log JSON", "log otp", "log cookie", "sql dump", "netrc"])
def test_as06_text_files(path, body, wanted):
    """AS-06: 값 하나만 든 파일의 이름, 줄 가운데의 이름과 값, SQL 문·netrc."""
    res = scan_prefs({path: body})
    assert res.status == wanted, (res.summary, res.evidence)
    assert any(path in e and "민감 키" in e or "세션 쿠키" in e for e in res.evidence), res.evidence


def test_as06_control_ordinary_logs_and_settings_stay_pass():
    """AS-06 대조: 비밀값이 없는 로그·설정·표 파일."""
    log = "".join(f"2026-01-02 10:00:{n:02d}.123 D/Net: GET https://api.example.com/v1/items?page={n}&size=20 200 ({n * 3} ms) cookie policy=accept\n"
                  for n in range(50))
    res = scan_prefs({"files/logs/app.log": log + "I/Auth: session started, auth: enabled, key=value token: none\n",
                      "files/config.properties": "api.url=https://api.example.com/v1\nauth.enabled=true\nsession.timeout=1800\nkey.alias=main_key_alias_v2\n",
                      "files/session_count": "12", "files/token_type": "Bearer", "files/export.csv": "id,name,price\n1,텀블러,12900\n",
                      "files/schema.sql": "INSERT INTO menu (id, title, path) VALUES (1, 'password', '/account/password');\n"})
    assert res.status == "pass", (res.summary, res.evidence)


def okhttp_entry(*headers: str) -> str:
    return "https://api.example.com/me\nGET\n0\nHTTP/1.1 200 OK\n%d\n" % len(headers) + "\n".join(headers) + "\n"


@pytest.mark.parametrize("header, wanted", [(f"Set-Cookie: JSESSIONID={OPAQUE}; Path=/; HttpOnly", "review"), (f"Set-Cookie: auth_token={OPAQUE}", "fail"),
                                            (f"set-cookie: sid={OPAQUE}; Secure", "review")])
def test_as15_cookies_in_http_cache_headers(header, wanted):
    """AS-15: OkHttp 캐시의 응답 머리글에 남은 세션 쿠키와 인증 토큰."""
    res = scan_prefs({OKHTTP: okhttp_entry("Content-Type: application/json", header)})
    assert res.status == wanted and OPAQUE in text_of(res), (res.summary, res.evidence)


def test_as15_control_cache_without_session_cookies_stays_pass():
    """AS-15 대조: 쿠키가 없거나 언어 설정뿐인 캐시 머리글."""
    headers = ("Content-Type: application/json; charset=utf-8", f'ETag: W/"{HEX32[:32]}"', "Cache-Control: max-age=600", "Set-Cookie: lang=ko; Path=/",
               f"X-Request-Id: {uuid.UUID(HEX32[:32])}", "Strict-Transport-Security: max-age=31536000", "OkHttp-Sent-Millis: 1767225600123")
    res = scan_prefs({OKHTTP: okhttp_entry(*headers)})
    assert res.status == "pass", (res.summary, res.evidence)


# ---------------------------------------------------------------------------
# AS-07, EDB-01: 암호 키가 자료와 함께 있는 경우
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("keyset", [tink_keyset().hex(), b64(tink_keyset()), json.dumps({"primaryKeyId": 1, "key": [{"keyData": {
    "typeUrl": "type.googleapis.com/google.crypto.tink.AesGcmKey", "value": b64(RND.randbytes(34)), "keyMaterialType": "SYMMETRIC"}, "status": "ENABLED", "keyId": 1}]})],
    ids=["hex", "base64", "JSON"])
def test_as07_cleartext_keyset_beside_encrypted_prefs_fails(keyset):
    """AS-07: 키셋이 평문이면 EncryptedSharedPreferences 의 암호문도 보호되지 않는다."""
    res = scan_prefs({"shared_prefs/secret.xml": encrypted_prefs(keyset)})
    assert res.status == "fail" and any("Tink 키셋 평문 저장" in e for e in res.evidence), (res.summary, res.evidence)
    assert not any("키·값 암호화 저장" in e for e in res.evidence)


def test_as07_other_cleartext_keysets_fail_and_unreadable_is_review():
    """AS-07: 다른 파일·이름의 평문 키셋은 취약, 해석할 수 없는 키셋은 확인필요이다."""
    for files in ({"shared_prefs/t.xml": prefs(my_keyset=tink_keyset().hex())}, {"files/tink_keyset.bin": tink_keyset()}):
        res = scan_prefs(files)
        assert res.status == "fail" and any("Tink 키셋 평문 저장" in e for e in res.evidence), (res.summary, res.evidence)
    res = scan_prefs({"shared_prefs/secret.xml": encrypted_prefs("zz")})
    assert res.status == "review" and any("Tink 키셋 해석 불가" in e for e in res.evidence), (res.summary, res.evidence)


def test_as07_control_sealed_and_public_keysets_stay_pass():
    """AS-07 대조: 마스터 키로 암호화한 키셋과 공개키만 든 키셋."""
    res = scan_prefs({"shared_prefs/secret.xml": encrypted_prefs(sealed_keyset().hex())})
    assert res.status == "pass" and any(e.startswith("EncryptedSharedPreferences 1개(키·값 암호화 저장)") for e in res.evidence), (res.summary, res.evidence)
    assert scan_prefs({"shared_prefs/t.xml": prefs(verify_keyset=tink_keyset(material=3).hex())}).status == "pass"


@pytest.mark.parametrize("key, wanted", [("db_key", "fail"), ("k1", "review")])
def test_edb01_key_stored_next_to_an_encrypted_database(key, wanted):
    """EDB-01: 암호화 추정 DB 옆에 키 크기의 값이 있으면 두 점검의 증적이 서로를 가리킨다. 용도를 알 수 없는 이름은 확인필요이다."""
    files = {"shared_prefs/app.xml": BENIGN, "shared_prefs/k.xml": prefs(**{key: HEX32}), "databases/enc.db": RND.randbytes(8192)}
    res = run(PREFS, Device(files))
    assert res.status == wanted and any(storage.DB_KEY_NOTE in e and HEX32 in e for e in res.evidence), (res.summary, res.evidence)
    assert any("암호화 추정 DB 1개: databases/enc.db" in e for e in res.evidence)
    linked = run(SQLITE, Device(files))
    assert linked.status == "review" and any("adb.prefs_plaintext" in e and storage.DB_KEY_NOTE in e for e in linked.evidence), linked.evidence


def test_edb01_control_key_sized_value_without_encrypted_database_is_only_unnamed():
    """EDB-01 대조: 암호화된 DB 가 없으면 중립 이름의 해시 값은 DB 키가 아니다. 용도를 알 수 없는 임의 값으로만 남는다. 뜻이 있는 이름의 해시는 발견이 아니다."""
    res = scan_prefs({"shared_prefs/k.xml": prefs(k1=HEX32), "databases/notes.db": NOTES_DB})
    assert res.status == "review" and "암호화 추정 DB" not in text_of(res) and storage.BLIND_NOTE in text_of(res), (res.summary, res.evidence)
    named = scan_prefs({"shared_prefs/k.xml": prefs(cache_checksum=HEX32), "databases/notes.db": NOTES_DB})
    assert named.status == "pass", (named.summary, named.evidence)


# ---------------------------------------------------------------------------
# AS-21, B2: 서비스 키와 SDK 가 남긴 개인정보
# ---------------------------------------------------------------------------

PROVIDER_KEYS = ["AKIA" + "QWERTYUIOP234567", "sk_" + "live_4eC39HqLyjWDarjtT1zdp7dc", "xoxb-" + "123456789012-AbCdEf1234567890",
                 "gh" + "p_Zk7Lq2vNw9Tb4XcRZk7Lq2vNw9Tb4XcRa1b2", f"https://svcuser:{OPAQUE}@api.internal.test/x"]


@pytest.mark.parametrize("value", PROVIDER_KEYS, ids=["aws", "stripe", "slack", "github", "basic auth url"])
def test_as21_provider_keys_in_stored_values_fail(value):
    """AS-21: 소스 점검이 아는 서비스 키를 저장된 값에서도 찾는다."""
    for files in ({"shared_prefs/s.xml": prefs(remote=value)}, {"files/cfg.json": json.dumps({"remote": value})}):
        res = scan_prefs(files)
        assert res.status == "fail" and value.split("@")[0][-16:] in text_of(res), (res.summary, res.evidence)
    assert scan_db("CREATE TABLE conf (id INTEGER, remote TEXT)", ("INSERT INTO conf VALUES (1, ?)", (value,))).status == "fail"


def test_as21_google_key_is_review_and_not_reported_from_web_cache():
    """AS-21: 배포용 공개 식별자일 수 있는 Google 키는 확인필요, 웹 캐시의 스크립트에 든 키는 발견이 아니다."""
    key = "AI" + "zaSyD4x7Kq9Lm2Np5Rt8Vw1Yz3Bc6Df0Gh2Jk"
    res = scan_prefs({"shared_prefs/s.xml": prefs(remote=key)})
    assert res.status == "review" and key in text_of(res), (res.summary, res.evidence)
    res = scan_prefs({"cache/WebView/Default/HTTP Cache/Cache_Data/f_000001": f"var map='https://maps.example.com/js?key={key}&v=3';\n"})
    assert res.status == "pass", (res.summary, res.evidence)


@pytest.mark.parametrize("key, value, kind", [
    ("AF_CUSTOMER_USER_ID", "member-778899", "고객 식별자"), ("advertiserId", "38400000-8cf0-11bd-b23e-10b96e40000d", "광고 식별자"), ("first_name", "Minsu", "신원 정보"),
    ("user_name", "김시험", "신원 정보"), ("gender", "female", "성별"), ("last_lat", "37.5665", "위치 좌표"), ("addr", "서울시 중구 시험로 1", "주소"),
    ("hp", "0212345678", "전화번호"), ("v2", "4111111111111111", "카드번호 추정"), ("v1", "9001011234567", "주민등록번호 추정"),
], ids=lambda v: v if isinstance(v, str) and v.isascii() and len(v) < 20 else "")
def test_b2_sdk_personal_fields_are_review(key, value, kind):
    """B2: 분석·광고 SDK 파일의 이름·성별·위치·광고 식별자와, 구분 기호 없이 저장한 번호."""
    res = scan_prefs({"shared_prefs/braze.xml": prefs(**{key: value})})
    assert res.status == "review" and res.data["personal"] == 1, (res.summary, res.evidence)
    assert any(kind in e and value in e for e in res.evidence), res.evidence


def test_b2_a_card_number_under_a_card_name_is_vulnerable():
    """SDK 의 파일이라도 카드번호라고 적은 자리의 카드번호는 다른 번호일 수 없다."""
    res = scan_prefs({"shared_prefs/braze.xml": prefs(card="4111111111111111")})
    assert res.status == "fail" and any("[카드번호] 4111111111111111" in e for e in res.evidence), (res.summary, res.evidence)


def test_b2_control_values_that_only_look_personal_stay_pass():
    """B2 대조: 화면 안내 문구, 0 으로 채운 광고 식별자, 바코드, 시각, 검증 숫자가 틀린 번호."""
    values = dict(user_name_hint="이름을 입력하세요", gender_filter="all", address_hint="주소 입력", advertisingId="00000000-0000-0000-0000-000000000000", lat="0.0", map_type="normal",
                  barcode="8801234567893", order_no="4111111111111112", opened="1767225600123", first_name="", distinct_id="$device:" + HEX32[:20], used_bytes="1073741824")
    res = scan_prefs({"shared_prefs/s.xml": prefs(**values)})
    assert res.status == "pass", (res.summary, res.evidence)


# ---------------------------------------------------------------------------
# A8: 백업 플래그
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("flags, target, device, wanted, support", [
    ("HAS_CODE", 34, "34", "pass", True), ("HAS_CODE", 30, "34", "pass", False), ("HAS_CODE", None, "34", "pass", True),
    ("DEBUGGABLE HAS_CODE", 34, "34", "fail", False), ("DEBUGGABLE HAS_CODE", 34, "30", "pass", True), ("DEBUGGABLE HAS_CODE", None, "34", "review", False),
], ids=["31+", "30", "unknown", "debuggable 31+", "debuggable on Android 11", "debuggable unknown"])
def test_a8_missing_backup_flag_does_not_rule_out_every_extraction(flags, target, device, wanted, support):
    """A8: ALLOW_BACKUP 플래그가 없어도 targetSdk 31 이상이면 기기 간 전송이 남고, debuggable 앱은 adb backup 이 가능하다."""
    dump = _dumpsys(flags, target) if target else f"  flags=[ {flags} ]\n"
    res = run_android("adb.allow_backup", android_ctx(android_target(), adb=FakeAdb(shell={"dumpsys package": dump, "getprop": device + "\n"})))
    assert res.status == wanted and is_support_only(res) is support, (res.summary, res.data)
    if support:
        assert "D2D" in res.summary and "manifest.allow_backup" in res.summary and "추출 불가" not in res.summary
    if wanted == "fail":
        assert "adb backup 으로 앱 데이터 추출 가능" in res.summary


# ---------------------------------------------------------------------------
# 관측 점검: 본 범위에서 없었다는 결과만으로 항목을 양호로 확정하지 않는다
# ---------------------------------------------------------------------------

def _webview_adb() -> DemoAdb:
    adb = DemoAdb(seed=1, webview_debug=False)
    adb._tick = lambda: 0
    return adb


@pytest.mark.parametrize("name, adb, params", [
    ("adb.logcat_sensitive", lambda: CursorAdb(["11-08 10:00:00.100 100 100 D/MainActivity: onResume"], {100: PKG}), {}),
    ("adb.clipboard", lambda: FakeAdb(shell={"dumpsys clipboard": "Current Clipboard:\n  mPrimaryClip=null\n"}), {}),
    ("adb.clipboard", lambda: FakeAdb(shell={"dumpsys clipboard": 'ClipData { text/plain "label" {T:grocery list} }\n', "getprop": "30\n"}), {}),
    ("adb.webview_debug", _webview_adb, {}),
    ("adb.flag_secure", lambda: FakeAdb(shell={"dumpsys window": _api27_dump("#81812100")}), {}),
    ("adb.flag_secure", lambda: FakeAdb(shell={"dumpsys window": _api27_dump("#81812100")}), {"strict_windows": True}),
], ids=["logcat", "clipboard empty", "clipboard text", "webview_debug", "flag_secure", "flag_secure strict"])
def test_observations_only_support_a_pass(name, adb, params):
    """관측 점검의 pass 는 보조 근거이며, 무엇을 더 봐야 하는지 적는다."""
    res = run_android(name, android_ctx(android_target(), adb=adb()), params)
    assert res.status == "pass" and is_support_only(res), (res.summary, res.data)
    assert "확인" in res.summary or "확정" in res.summary


def test_ios_syslog_observation_only_supports_a_pass(tmp_path):
    """시스템 로그 표본에 민감 패턴이 없다는 결과는 보조 근거이다."""
    stub = StubIos(syslog="Nov 08 10:00:01 iphone CleanApp[412] <Notice>: viewDidAppear\n")
    res = run_ios("ios.syslog_sensitive", target_for(make_clean_app(tmp_path), tmp_path), {"seconds": 1}, ios=stub)
    assert res.status == "pass" and is_support_only(res), (res.summary, res.data)


def test_storage_rows_without_a_judged_target_only_support_a_pass():
    """DB 가 없다는 결과와 권한만 본 결과는 보조 근거이다 (공용 폴더에 저장한 파일은 목록으로 구분할 수 없음, AS-17·AS-20)."""
    files = {"shared_prefs/app.xml": BENIGN, "/sdcard/Download/report.json": SECRET_JSON}
    for name in (SQLITE, PERMS):
        res = run(name, Device(files))
        assert res.status == "pass" and is_support_only(res), (name, res.summary, res.data)
    leaked = run(PERMS, Device({"shared_prefs/app.xml": BENIGN, f"{EXTERNAL}/files/auth_token": OPAQUE}))
    assert leaked.status == "fail", (leaked.summary, leaked.evidence)


def test_control_fully_judged_storage_still_decides():
    """대조: 로그인해서 사용한 앱의 모든 파일을 읽고 해석했으면 확정 근거 pass 이다."""
    device = {"shared_prefs/app.xml": SIGNED_IN, "databases/notes.db": USED_DB}
    for name in (PREFS, SQLITE):
        res = run(name, Device(device))
        assert res.status == "pass" and not is_support_only(res), (name, res.summary, res.data)


# ---------------------------------------------------------------------------
# 대조: 흔한 라이브러리가 만드는 깨끗한 자료
# ---------------------------------------------------------------------------

def _hash(text: str, size: int = 32) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:size]


CLEAN_APPS = {
    "analytics": {"shared_prefs/com.google.android.gms.measurement.prefs.xml": prefs(app_instance_id=_hash("a"), gmp_app_id="1:123456789012:android:0a1b2c3d4e5f6071",
                                                                                      session_timeout="1800000", session_id="1767225600", consent_settings="G1--", previous_os_version="14")},
    "crashlytics": {"shared_prefs/com.google.firebase.crashlytics.xml": prefs(**{"crashlytics.installation.id": _hash("b"), "firebase.installation.id": "cR3f9kLmQ2aZ7xYpVb1TnE"}),
                    "files/.crashlytics.v3/com.example/open-sessions/695F0C1E00010001A1B2C3D4E5F60718/report":
                        json.dumps({"generator": "18.6.0", "identifier": "695F0C1E00010001A1B2C3D4E5F60718", "startedAt": 1767225600, "app": {"installationUuid": _hash("d")}})},
    "firebase": {"files/datastore/FirebaseHeartBeat.preferences_pb": datastore(**{"fire-global": 1767225600123, "last-used-date": "2026-01-01", "fire-count": 3}),
                 "files/frc_1_activate.json": json.dumps({"configs_key": {"welcome": "hello", "session_timeout_minutes": "30", "auth_provider": "kakao", "max_upload": "1073741824"},
                                                          "fetch_time_key": 1767225600123, "abt_experiments_key": []})},
    "marketing": {"shared_prefs/com.facebook.sdk.appEventPreferences.xml": prefs(anonymousAppDeviceGUID="XZ" + str(uuid.UUID(_hash("f")))),
                  "shared_prefs/appsflyer-data.xml": prefs(AF_INSTALLATION="1767225600123-4839201938475610293", appsFlyerFirstInstall="2026-01-01_000000+0000", attributionId=""),
                  "shared_prefs/admob.xml": prefs(app_settings_json=json.dumps({"app_id": "ca-app-pub-1234567890123456~1234567890", "ad_unit_id_settings": [{"format": "banner"}]}))},
    "workmanager": {"no_backup/androidx.work.workdb": make_db(
        "CREATE TABLE WorkSpec (id TEXT, state INTEGER, worker_class_name TEXT, input BLOB, last_enqueue_time INTEGER)", "CREATE TABLE Preference (key TEXT, long_value INTEGER)",
        "CREATE TABLE room_master_table (id INTEGER PRIMARY KEY, identity_hash TEXT)", ("INSERT INTO room_master_table VALUES (42, ?)", (_hash("h"),)),
        ("INSERT INTO WorkSpec VALUES (?, 2, 'com.example.sync.UploadWorker', ?, 1767225600123)", (str(uuid.UUID(_hash("g"))), storage._EMPTY_BLOBS[0])),
        "INSERT INTO Preference VALUES ('last_cancel_all_time_ms', 1767225600123)")},
    "room": {"databases/order.db": make_db("CREATE TABLE orders (id TEXT PRIMARY KEY, status TEXT, amount INTEGER, created_at INTEGER, image_url TEXT)", *[
        ("INSERT INTO orders VALUES (?, 'DELIVERED', 12000, 1767225600123, ?)", (_hash(str(n), 24), f"https://img.example.com/{n}.jpg?w=300&v=20260101")) for n in range(40)])},
    "webview": {"app_webview/Default/Preferences": json.dumps({"profile": {"creation_time": "13411699200123456", "exit_type": "Normal"}}),
                "app_webview/Default/Cookies": make_db("CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB, is_httponly INTEGER)",
                                                       "INSERT INTO cookies VALUES ('.example.com', '_ga', 'GA1.1.1234567890.1767225600', x'', 0)"),
                "app_webview/Default/Local Storage/leveldb/CURRENT": "MANIFEST-000001\n",
                "app_webview/Default/Local Storage/leveldb/000003.log": leveldb_log([(b"VERSION", b"1"), (b"_https://m.example.com\x00\x01theme", b"\x01dark")])},
    "react native": {"databases/RKStorage": make_db("CREATE TABLE catalystLocalStorage (key TEXT PRIMARY KEY, value TEXT NOT NULL)", (
        "INSERT INTO catalystLocalStorage VALUES ('persist:root', ?)", (json.dumps({"settings": json.dumps({"theme": "dark"}), "session": json.dumps({"active": False, "count": 3})}),)))},
}


@pytest.mark.parametrize("files", CLEAN_APPS.values(), ids=CLEAN_APPS)
def test_control_library_files_stay_pass(files):
    """대조: 새 규칙이 라이브러리의 정상 파일을 확인필요로 바꾸지 않는다."""
    for name in (PREFS, SQLITE):
        res = run(name, Device({"shared_prefs/app.xml": BENIGN, **files}))
        assert res.status == "pass", (name, res.summary, res.evidence)


# ---------------------------------------------------------------------------
# 재검토 1–16: 위 규칙을 넣은 뒤에 남은 거짓 양호와, 규칙이 새로 만든 거짓 발견
# ---------------------------------------------------------------------------

BASIC_HEADER = "Basic " + b64("kim:" + OPAQUE)
PHRASE = "legal winner thank year wave sausage worth useful legal winner thank yellow"
ROOM_ID = _hash("room", 32)


def both(files: dict) -> dict:
    """두 저장소 점검의 결과 (로그인해서 사용한 앱의 정상 설정 파일과 DB 를 하나씩 더한 기기)."""
    device = {"shared_prefs/app.xml": SIGNED_IN, "databases/notes.db": USED_DB, **files}
    return {name: run(name, Device(device)) for name in (PREFS, SQLITE)}


def assert_clean(files: dict) -> None:
    for name, res in both(files).items():
        assert res.status == "pass" and not is_support_only(res), (name, res.summary, res.evidence)


def test_re01_control_chat_room_keys_are_not_database_keys():
    """재검토 1 대조: 대화방 식별자(room_key, chatRoomKey)는 32자리 16진수·UUID 라도 DB 암호 키가 아니다."""
    assert_clean({"databases/chat.db": make_db("CREATE TABLE rooms (id INTEGER PRIMARY KEY, room_key TEXT, title TEXT)", ("INSERT INTO rooms VALUES (1, ?, 'team')", (ROOM_ID,)),
                                               ("INSERT INTO rooms VALUES (2, ?, 'club')", (str(uuid.UUID(ROOM_ID)),)), "INSERT INTO rooms VALUES (3, 'room_20260102_0001', 'x')"),
                  "shared_prefs/push.xml": prefs(chatRoomKey=ROOM_ID, last_push=json.dumps({"roomKey": ROOM_ID, "type": "chat"}))})


def test_re01_room_key_still_matters_beside_an_encrypted_database():
    """재검토 1: 암호화 추정 DB 가 있으면 키 크기의 room_key 는 확인필요 후보로 남고, DB 의 키로 적은 이름은 취약이다."""
    enc = {"databases/enc.db": RND.randbytes(8192)}
    res = scan_prefs({"shared_prefs/k.xml": prefs(room_key=HEX32), **enc})
    assert res.status == "review" and any(HEX32 in e and storage.DB_KEY_NOTE in e for e in res.evidence), (res.summary, res.evidence)
    assert scan_prefs({"shared_prefs/k.xml": prefs(room_db_key=HEX32)}).status == "fail"


@pytest.mark.parametrize("columns", [("config_key", "config_value"), ("pref_name", "pref_value")], ids="-".join)
@pytest.mark.parametrize("key", ["com.example.app.auth.password", "user_10234567_password", "user/1234/password", "user:1023:access_token", "https://a.example.com|password",
                                 "앱 비밀번호"])
def test_re02_as05_qualified_names_in_key_columns(columns, key):
    """재검토 2(AS-05): 이름 컬럼에 패키지·사용자 번호·주소를 앞에 붙인 이름도 key·value 표와 같이 판정한다."""
    res = scan_db(f"CREATE TABLE kv ({columns[0]} TEXT, {columns[1]} TEXT)", "INSERT INTO kv VALUES ('theme', 'dark')", ("INSERT INTO kv VALUES (?, ?)", (key, OPAQUE)))
    assert res.status == "fail" and any(key in e and OPAQUE in e for e in res.evidence), (res.summary, res.evidence)


def test_re02_control_qualified_names_with_ordinary_values_stay_pass():
    """재검토 2 대조: 같은 모양의 이름이라도 켬·끔, 개수, 화면 문구는 비밀값이 아니다."""
    assert_clean({"databases/app.db": make_db("CREATE TABLE kv (config_key TEXT, config_value TEXT)", "INSERT INTO kv VALUES ('com.example.app.auth.password.enabled', 'true')",
                                              "INSERT INTO kv VALUES ('user/1234/last_screen', 'home')", "INSERT INTO kv VALUES ('login.password.title', '비밀번호를 입력하세요')")})


def _ids(count: int, digits: int, seed: int) -> list[int]:
    rnd = random.Random(seed)
    return [rnd.randrange(10 ** (digits - 1), 10 ** digits) for _ in range(count)]


def test_re03_control_random_numeric_ids_are_not_personal_numbers():
    """재검토 3 대조: 임의의 10·13·16자리 식별자 300행. 앞자리·검증 숫자·날짜가 우연히 맞는 값이 섞여 있다."""
    rows = [(a, b, c, d) for a, b, c, d in zip(_ids(300, 10, 1), _ids(300, 10, 2), _ids(300, 13, 3), _ids(300, 16, 4))]
    lucky = [str(n) for row in rows for n in row if any(rx.fullmatch(str(n)) and check(str(n)) for rx, _, check in storage.NUMBER_RULES)]
    assert len(lucky) > 10                                      # 규칙 하나하나는 맞는 값이 충분히 있어야 대조가 된다
    schema = "CREATE TABLE goods (pk INTEGER PRIMARY KEY, a INTEGER, b TEXT, c TEXT)"
    assert_clean({"databases/shop.db": make_db(schema, rows={"goods": sorted({r[0]: r for r in rows}.values())}), "shared_prefs/n.xml": prefs(item_id="1012345678", cache_size="1012345678"),
                  "files/goods.csv": "a,b\n" + "".join(f"{b},{d}\n" for _, b, _, d in rows)})


@pytest.mark.parametrize("name, value, kind", [("contact", "1012345678", "휴대폰번호 추정"), ("contact", "821012345678", PHONE_NOTE), ("v1", "9001011234567", "주민등록번호 추정"),
                                               ("v2", "4111111111111111", "카드번호 추정")])
def test_re03_personal_numbers_without_separators_stay_review(name, value, kind):
    """재검토 3: 이름이 번호를 뜻하거나 같은 자리의 값이 대부분 맞으면 확인필요이다."""
    res = scan_prefs({"files/datastore/u.preferences_pb": datastore(**{name: int(value)})})
    assert res.status == "review" and any(kind in e and value in e for e in res.evidence), (res.summary, res.evidence)
    rows = [(n, str(int(value) + (n if len(value) in (10, 12) else 0)), f"g{n}") for n in range(1, 6)]
    res = run(SQLITE, Device({"databases/a.db": make_db(f"CREATE TABLE t (id INTEGER PRIMARY KEY, {name} TEXT, memo TEXT)", rows={"t": rows})}))
    assert res.status == "review" and any(kind in e and rows[0][1] in e for e in res.evidence), (res.summary, res.evidence)


def test_re04_control_live_and_harmless_deleted_rows():
    """재검토 4 대조: 지금 있는 켬·끔 설정, 지운 URL 기록, 지운 켬·끔 설정은 삭제된 비밀값이 아니다."""
    live = make_db("CREATE TABLE s (k TEXT, v TEXT, updated_at TEXT)", "INSERT INTO s VALUES ('save_password', '1', '2026-01-02 10:00:00')",
                   "INSERT INTO s VALUES ('use_password_login', '0', '2026-01-02 10:00:00')", "INSERT INTO s VALUES ('theme', 'dark', '2026-01-02')")
    urls = make_db("CREATE TABLE ev (id INTEGER PRIMARY KEY, url TEXT, ts INTEGER)", *[
        ("INSERT INTO ev VALUES (?, ?, ?)", (n, f"https://m.example.com/account/password/find?step={n}&from=home2", 1767225600 + n)) for n in range(40)], "DELETE FROM ev WHERE id % 2")
    flags = make_db("CREATE TABLE s (k TEXT, v INTEGER, ts INTEGER, d TEXT)", "INSERT INTO s VALUES ('theme', 1, 1767225600, '2026-01-02')",
                    "INSERT INTO s VALUES ('save_password', 1, 1767225600, '2026-01-02')", "DELETE FROM s WHERE k = 'save_password'")
    for name, body in (("live", live), ("urls", urls), ("flags", flags)):
        res = run(SQLITE, Device({f"databases/{name}.db": body}))
        assert res.status == "pass" and "삭제 레코드" not in text_of(res), (name, res.summary, res.evidence)


def test_re04_control_live_rows_of_every_layout_are_not_deleted_rows():
    """재검토 4 대조: 색인, WITHOUT ROWID, 넘침 페이지, WAL 에 있는 지금의 값을 삭제 레코드로 다시 보고하지 않는다."""
    secret = OPAQUE + "aB3dE5fG7h"
    rows = [("INSERT INTO kv VALUES (?, ?, ?)", ("session" if n == 7 else f"note{n}", secret if n == 7 else "w " * (n * 40), n)) for n in range(40)]
    for schema in ("CREATE TABLE kv (k TEXT, v TEXT, n INTEGER)", "CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT, n INTEGER) WITHOUT ROWID"):
        for wal in (False, True):
            made = make_db(schema, "CREATE INDEX ix ON kv(k, v)", *rows, "DELETE FROM kv WHERE n % 5 = 1", "UPDATE kv SET n = n + 100", wal=wal)
            files = {"databases/a.db": made[0], "databases/a.db-wal": made[1]} if wal else {"databases/a.db": made}
            res = run(SQLITE, Device(files))
            assert "삭제 레코드" not in text_of(res), (schema, wal, res.evidence)


@pytest.mark.parametrize("key, value, shown", [
    ("token", OPAQUE, OPAQUE), ("session", OPAQUE, OPAQUE), ("PHPSESSID", OPAQUE, OPAQUE), ("pin", "482913", "482913"), ("persist:auth", json.dumps({"token": OPAQUE}), OPAQUE),
    ("persist:auth", json.dumps({"sessionId": OPAQUE, "n": 1}), OPAQUE), ("persist:auth", json.dumps({"db_key": HEX32}), HEX32),
])
def test_re05_as11_deleted_common_names_and_json(key, value, shown):
    """재검토 5(AS-11): 지운 행의 흔한 이름(token, session, pin)과 지운 JSON 값도 확인필요로 두고 원문을 적는다."""
    res = scan_db("CREATE TABLE kv (key TEXT, value TEXT)", "INSERT INTO kv VALUES ('theme', 'dark')", ("INSERT INTO kv VALUES (?, ?)", (key, value)),
                  ("DELETE FROM kv WHERE key = ?", (key,)))
    assert res.status in ("review", "fail") and any(shown in e for e in res.evidence), (res.summary, res.evidence)


def test_re05_control_deleted_ordinary_rows_stay_pass():
    """재검토 5 대조: 지운 행의 흔한 이름 뒤에 비밀값이 아닌 값이 있는 경우."""
    assert_clean({"databases/a.db": make_db("CREATE TABLE kv (key TEXT, value TEXT)", "INSERT INTO kv VALUES ('theme', 'dark')", "INSERT INTO kv VALUES ('session', 'started')",
                                            "INSERT INTO kv VALUES ('token', 'expired')", "INSERT INTO kv VALUES ('shipping', '20260102')",
                                            ("INSERT INTO kv VALUES ('persist:auth', ?)", (json.dumps({"session": {"active": False, "count": 3}, "token": None}),)),
                                            "DELETE FROM kv WHERE key <> 'theme'")})


XML_LOGIN = f'<?xml version="1.0" encoding="UTF-8"?><res><user>kim</user><accessToken>{OPAQUE}</accessToken></res>'


@pytest.mark.parametrize("body", [XML_LOGIN, f'<soap:Envelope xmlns:soap="s"><soap:Body><password>{OPAQUE}</password></soap:Body></soap:Envelope>', b64(XML_LOGIN)],
                         ids=["XML", "SOAP", "base64 XML"])
def test_re06_xml_inside_values(body):
    """재검토 6: DB 컬럼·설정 값·DataStore 에 넣은 XML 응답의 요소를 XML 파일과 같이 판정한다."""
    for res in (scan_db("CREATE TABLE cache (id INTEGER, body TEXT)", ("INSERT INTO cache VALUES (1, ?)", (body,))), scan_prefs({"shared_prefs/c.xml": prefs(last_response=body)}),
                scan_prefs({"files/datastore/c.preferences_pb": datastore(last_response=body)})):
        assert res.status == "fail" and OPAQUE in text_of(res), (res.summary, res.evidence)


def test_re06_control_markup_without_secrets_stays_pass():
    """재검토 6 대조: 비밀값 없는 XML 응답, 약관 HTML, SVG."""
    values = {"last": "<res><user>u1</user><token></token><session>none</session></res>", "terms": "<p>비밀번호는 <b>8자 이상</b></p>",
              "icon": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M12 2L2 7l10 5"/></svg>', "form": '<html><body><input name="password" value=""></body></html>'}
    assert_clean({"shared_prefs/c.xml": prefs(**values), "databases/c.db": make_db("CREATE TABLE cache (id INTEGER, body TEXT)", rows={"cache": list(enumerate(values.values()))})})


@pytest.mark.parametrize("files", [
    {"files/r.json": json.dumps({"headers": [{"name": "Authorization", "value": BASIC_HEADER}]})}, {"shared_prefs/r.xml": prefs(last_header=BASIC_HEADER)},
    {"shared_prefs/r.xml": prefs(Authorization="Token " + OPAQUE)},
    {"databases/r.db": make_db("CREATE TABLE h (id INTEGER, header_name TEXT, header_value TEXT)", ("INSERT INTO h VALUES (1, 'Authorization', ?)", (BASIC_HEADER,)))},
], ids=["JSON list", "neutral pref", "pref", "table"])
def test_re07_authorization_headers(files):
    """재검토 7: 저장한 Authorization 머리글. Basic 은 이름이 없어도 값에서 알아보고 푼 내용을 적는다."""
    res = both(files)[SQLITE if "databases/r.db" in files else PREFS]
    assert res.status == "fail" and (OPAQUE in text_of(res) or BASIC_HEADER in text_of(res)), (res.summary, res.evidence)
    if "last_header" in str(files):
        assert any(f"kim:{OPAQUE} [base64 해제]" in e for e in res.evidence), res.evidence


def test_re07_control_basic_as_a_word_stays_pass():
    """재검토 7 대조: 요금제 이름·인증 방식의 Basic 과 값 없는 Authorization."""
    assert_clean({"shared_prefs/p.xml": prefs(plan="Basic subscription", tier="Basic plan2026", auth_type="Basic", authorization="none", authorization_status="authorized"),
                  "files/r.json": json.dumps({"headers": [{"name": "Authorization", "value": ""}, {"name": "Accept", "value": "text/html"}]})})


@pytest.mark.parametrize("files, status", [
    ({"shared_prefs/w.xml": prefs(seed=PHRASE)}, "fail"), ({"shared_prefs/w.xml": prefs(seed=HEX32)}, "review"),
    ({"files/w.json": json.dumps({"mnemonic": PHRASE.split()})}, "fail"), ({"files/mnemonic.txt": PHRASE + "\n"}, "fail"), ({"shared_prefs/w.xml": prefs(privKey=HEX32)}, "fail"),
    ({"shared_prefs/w.xml": prefs(masterSeed=HEX32)}, "review"), ({"shared_prefs/w.xml": prefs(암호화키=HEX32)}, "fail"), ({"shared_prefs/w.xml": prefs(인증키=HEX32)}, "fail"),
], ids=["seed phrase", "seed hex", "mnemonic list", "mnemonic file", "privKey", "masterSeed", "암호화키", "인증키"])
def test_re08_recovery_phrases_and_key_names(files, status):
    """재검토 8: 복구 문구(낱말 목록 포함)와 키를 뜻하는 다른 이름."""
    res = scan_prefs(files)
    assert res.status == status and (HEX32 in text_of(res) or PHRASE in text_of(res)), (res.summary, res.evidence)


def test_re08_control_seed_and_key_words_with_ordinary_values_stay_pass():
    """재검토 8 대조: 난수 시드 숫자, 지갑 상태, 낱말 목록, 키의 이름."""
    assert_clean({"shared_prefs/w.xml": prefs(seed="1234567", shuffle_seed="42", wallet="connected", recovery="done", 인증키="없음", 보안키="사용 안 함"),
                  "files/w.json": json.dumps({"tags": PHRASE.split(), "seeds": ["apple", "pear"], "privKeyAlias": "main"})})


def test_re09_empty_or_sdk_only_app_data_does_not_decide_a_pass():
    """재검토 9: 행이 없는 앱 DB, SDK·WebView 가 만든 파일뿐인 앱 데이터는 양호의 근거가 아니다."""
    schema = ("CREATE TABLE room_master_table (id INTEGER PRIMARY KEY, identity_hash TEXT)", ("INSERT INTO room_master_table VALUES (42, ?)", (_hash("i"),)),
              "CREATE TABLE users (id INTEGER, name TEXT)")
    empty = scan_db(*schema)
    assert empty.status == "review" and "저장된 행 없음" in empty.summary and "재점검" in empty.summary, (empty.summary, empty.evidence)
    sdk = {"shared_prefs/com.google.firebase.crashlytics.xml": prefs(**{"crashlytics.installation.id": _hash("b")}),
           "databases/com.google.android.datatransport.events": make_db("CREATE TABLE events (id INTEGER PRIMARY KEY, name TEXT)", "INSERT INTO events VALUES (1, 'open')")}
    res = run(PREFS, Device(sdk))
    assert res.status == "review" and "SDK 설정·기록 1개" in res.summary, (res.summary, res.evidence)
    res = run(SQLITE, Device(sdk))
    assert res.status == "pass" and is_support_only(res), (res.summary, res.data)
    res = run(PREFS, Device({**sdk, "databases/notes.db": NOTES_DB}))
    assert res.status == "pass" and is_support_only(res) and "adb.sqlite_scan" in res.summary, (res.summary, res.data)


def test_re09_control_used_app_still_decides_a_pass():
    """재검토 9 대조: 앱이 저장한 파일과 행이 있으면 SDK 파일이나 빈 DB 가 섞여 있어도 양호이다."""
    assert_clean({**CLEAN_APPS["crashlytics"], **CLEAN_APPS["workmanager"], "databases/new.db": make_db("CREATE TABLE later (id INTEGER)")})


def test_re10_rows_past_the_limit_are_not_counted_as_deleted_secrets(monkeypatch):
    """재검토 10: 행 상한을 넘은 표의 `password` 가 든 URL 을 삭제 레코드의 비밀값으로 세지 않는다. 조회하지 못한 행은 미판정으로 남는다."""
    monkeypatch.setattr(storage, "ROW_LIMIT", 500)
    rows = [(n, f"https://m.example.com/account/password/find?step={n}&t=17672256{n:05d}") for n in range(2000)]
    res = run(SQLITE, Device({"databases/ev.db": make_db("CREATE TABLE ev (id INTEGER PRIMARY KEY, url TEXT)", rows={"ev": rows})}))
    assert res.status == "review" and "행 상한(500행) 초과" in text_of(res) and "민감 키 잔존" not in text_of(res), (res.summary, res.evidence)


def test_re10_live_rows_are_compared_once_each(monkeypatch):
    """재검토 10: 삭제 레코드 후보가 많아도 지금 있는 행은 그 행의 글만 한 번 다시 본다 (이전에는 후보마다 모든 행을 찾아 제곱으로 늘었다)."""
    sizes = []
    original = getattr(storage, "leftover_pairs", None)
    monkeypatch.setattr(storage, "leftover_pairs", lambda data: sizes.append(len(data)) or original(data), raising=False)
    rnd = random.Random(10)
    rows = [("INSERT INTO kv VALUES (?, 'session', ?)", (n, b64(rnd.randbytes(18)))) for n in range(1500)]
    main, wal = make_db("CREATE TABLE kv (id INTEGER PRIMARY KEY, k TEXT, v TEXT)", *rows, wal=True)
    res = run(SQLITE, Device({"databases/a.db": main, "databases/a.db-wal": wal}))
    assert res.status == "review" and "삭제 레코드" not in text_of(res), (res.summary, res.evidence[:8])
    assert len(sizes) < len(rows) + 20 and max(sizes[-len(rows):]) < 200, (len(sizes), max(sizes))


BUNDLE_JS = "".join(f"__d(function(g,r,i,a,m,e,d){{var t=r(d[{n}]);if(typeof t==='undefined')return;const s=e.session=t.createSession{n}(m);e.token=rules[{n}];return s}},{n},[1,2]);"
                    for n in range(120))


@pytest.mark.parametrize("files", [
    {"files/CodePush/ab/CodePush/index.android.bundle": BUNDLE_JS}, {"cache/WebView/Default/HTTP Cache/Cache_Data/f_000001": BUNDLE_JS},
    {"files/logs/app.log": "10:00 I/Auth: session: closed by user, auth: com.example.auth.KakaoLoginProvider2\n10:01 I/Net: token=getToken(user) cookie: accepted\n"},
    {"cache/sentry/0a1b2c/session.json": json.dumps({"sid": str(uuid.UUID(_hash("s"))), "init": True, "started": "2026-01-02T10:00:00.000Z", "status": "ok"})},
], ids=["CodePush", "web cache", "log words", "Sentry"])
def test_re11_control_code_logs_and_sdk_sessions_stay_pass(files):
    """재검토 11 대조: 확장자 없는 스크립트의 식, 로그의 낱말과 클래스 이름, 오류 수집 SDK 의 구간 식별자."""
    assert_clean(files)


def test_re11_secrets_in_logs_and_session_files_are_still_found():
    """재검토 11: 같은 자리에 비밀값이 있으면 확인필요 이상이다."""
    for files in ({"files/logs/app.log": f"10:00 I/Auth: session: {OPAQUE}, auth: none\n"}, {"cache/net/session.json": json.dumps({"sid": OPAQUE})},
                  {"files/CodePush/ab/CodePush/index.android.bundle": BUNDLE_JS + f'var c={{url:"https://kim:{OPAQUE}@api.example.com/"}};'}):
        res = scan_prefs(files)
        assert res.status in ("review", "fail") and OPAQUE in text_of(res), (files.keys(), res.summary, res.evidence)


def test_re12_control_labels_fonts_and_placeholders_stay_pass():
    """재검토 12 대조: 화면 문구 표, 글꼴 이름, 빈 값 대신 넣은 낱말, 입력 조건, 기본 좌표."""
    labels = [("login_password", "비밀번호"), ("login_password_hint", "비밀번호를 입력하세요"), ("err_password", "Password must be at least 8 characters"), ("btn_token", "Refresh token"),
              ("password", "Password")]
    assert_clean({"databases/i18n.db": make_db("CREATE TABLE strings (string_key TEXT, string_value TEXT)", rows={"strings": labels}),
                  "shared_prefs/ui.xml": prefs(font_family_name="Noto Sans KR", family_name="sans-serif", last_name="null", firstName="undefined", first_name_required="true",
                                               zip_size="10240", default_lat="37.5665", address_format="%s, %s 12345")})


def test_re12_personal_names_and_stored_passwords_are_still_found():
    """재검토 12: 사람 이름과, 문구 표와 같은 모양의 표에 든 비밀번호."""
    res = scan_prefs({"shared_prefs/ui.xml": prefs(last_name="홍", firstName="길동")})
    assert res.status == "review" and "신원 정보" in text_of(res), (res.summary, res.evidence)
    res = scan_db("CREATE TABLE strings (string_key TEXT, string_value TEXT)", ("INSERT INTO strings VALUES ('login_password', ?)", (OPAQUE,)))
    assert res.status == "fail" and OPAQUE in text_of(res), (res.summary, res.evidence)


@pytest.mark.parametrize("files", [
    {"files/export.csv": f"id,payload\n1,{b64(SECRET_JSON)}\n2,{b64(json.dumps({'user': 'b', 'n': 1}))}\n"}, {"files/logs/a.log": f"10:00 D/Net: payload={b64(SECRET_JSON)}\n"},
    {"shared_prefs/u.xml": prefs(avatar="data:application/json;base64," + b64(SECRET_JSON))}, {"files/kv.csv": f"theme,dark\nprofile,{b64(SECRET_JSON)}\n"},
], ids=["CSV cell", "log pair", "data URL", "two column CSV"])
def test_re13_as02_encoded_values_in_other_places(files):
    """재검토 13(AS-02): CSV 의 칸, 로그 줄의 값, data: URL 에 든 값도 부호화를 풀어 판정한다."""
    res = scan_prefs(files)
    assert res.status == "fail" and any("password" in e and OPAQUE in e for e in res.evidence), (res.summary, res.evidence)


def test_re13_control_encoded_values_without_secrets_stay_pass():
    """재검토 13 대조: 같은 자리의 일반 JSON·이미지·해시."""
    clean = b64(json.dumps({"user": "b", "theme": "dark", "count": 3}))
    assert_clean({"files/export.csv": f"id,payload\n1,{clean}\n2,{clean}\n", "files/logs/a.log": f"10:00 D/Net: payload={clean} etag={_hash('e')}\n",
                  "shared_prefs/u.xml": prefs(avatar="data:image/png;base64," + b64(b"\x89PNG\r\n\x1a\n" + RND.randbytes(80)))})


def test_re14_sqlite_pass_counts_values_that_could_not_be_decoded():
    """재검토 14: 내용을 알 수 없는 인코딩 값이 있으면 SQLite 점검의 양호에도 개수를 적는다."""
    rows = [(n, b64(b"\x01" + RND.randbytes(60))) for n in range(3)]
    res = run(SQLITE, Device({"databases/a.db": make_db("CREATE TABLE cache (id INTEGER PRIMARY KEY, body TEXT)", rows={"cache": rows})}))
    assert res.status == "pass" and "해독 불가 인코딩 값 3개 별도" in res.summary and res.data["sealed"] == 3, (res.summary, res.data)
    assert any("인코딩을 풀어도 내용을 알 수 없는 값 3개" in e for e in res.evidence), res.evidence
    clean = run(SQLITE, Device({"databases/notes.db": NOTES_DB}))
    assert clean.status == "pass" and clean.data["sealed"] == 0 and "해독 불가" not in clean.summary, (clean.summary, clean.data)


def test_re15_personal_column_evidence_shows_the_matching_value():
    """재검토 15: 개인정보 컬럼의 증적에는 첫 행이 아니라 형태가 맞은 값을 적는다."""
    res = scan_db("CREATE TABLE store (id INTEGER, address TEXT)", "INSERT INTO store VALUES (1, 'lobby')", "INSERT INTO store VALUES (2, '서울시 강남구 시험로 12')")
    assert res.status == "review" and any("address=서울시 강남구 시험로 12 1행" in e for e in res.evidence), (res.summary, res.evidence)


def test_re16_closed_database_evidence_refers_only_to_existing_findings():
    """재검토 16: 암호화 추정 DB 의 안내는 키 후보가 있을 때만 그 증적을 가리킨다."""
    enc = {"shared_prefs/app.xml": BENIGN, "databases/enc.db": RND.randbytes(8192)}
    line = next(e for e in run(PREFS, Device(enc)).evidence if e.startswith("암호화 추정 DB 1개"))
    assert "키 크기의 값 없음" in line and "증적과 함께 판단" not in line, line
    line = next(e for e in run(PREFS, Device({**enc, "shared_prefs/k.xml": prefs(db_key=HEX32)})).evidence if e.startswith("암호화 추정 DB 1개"))
    assert f"'{storage.DB_KEY_NOTE}' 증적과 함께 판단" in line, line


# ---------------------------------------------------------------------------
# 저장한 자료의 양: 아직 사용하지 않은 앱에서 찾지 못했다는 결과는 양호의 근거가 아니다
# ---------------------------------------------------------------------------

USER_APP = "shared_prefs/user.xml"


def app_files(files: dict):
    """앱의 파일이 files 뿐인 기기의 점검 결과."""
    return run(PREFS, Device(files))


def assert_unused(res, entries: int) -> None:
    """항목 수와, 사용한 뒤 다시 점검하라는 안내를 적은 보조 근거인지."""
    assert res.status == "pass" and is_support_only(res), (res.summary, res.data)
    assert f"저장된 항목 {entries}개뿐" in res.summary and "로그인·주요 기능 수행 후 재점검" in res.summary and res.data["entries"] == entries, res.summary


@pytest.mark.parametrize("files", [
    {"shared_prefs/app.xml": prefs_xml()}, {"files/state.json": "{}"}, {"shared_prefs/app.xml": prefs(last_query="")}, {"files/terms.html": "<html><body><p>약관</p></body></html>"},
    {"shared_prefs/app.xml": prefs_xml(), "shared_prefs/com.google.firebase.crashlytics.xml": prefs(**{"crashlytics.installation.id": _hash("b"), "user_id": "778899"})},
], ids=["empty map", "empty JSON", "blank value", "web document", "SDK entries only"])
def test_app_files_without_an_entry_are_review(files):
    """앱이 쓴 파일에 저장된 항목이 하나도 없으면 확인필요이다 (행이 없는 DB 와 같은 규칙)."""
    res = app_files(files)
    assert res.status == "review" and "저장된 항목 없음 → 로그인·주요 기능 수행 후 재점검" in res.summary, (res.summary, res.evidence)
    assert res.data["entries"] == 0
    with_db = app_files({**files, "databases/notes.db": USED_DB})                    # 앱의 자료가 DB 에 있으면 DB 점검이 정한다
    assert with_db.status == "pass" and is_support_only(with_db) and "adb.sqlite_scan" in with_db.summary, (with_db.summary, with_db.data)


@pytest.mark.parametrize("files, entries", [
    ({"shared_prefs/app.xml": BENIGN}, 2),
    ({"shared_prefs/app.xml": prefs_xml('<boolean name="is_logged_in" value="false" />', '<boolean name="isFirstLogin" value="true" />', '<int name="user_no" value="0" />')}, 3),
    ({"shared_prefs/app.xml": prefs(user_id="043a7187-74c5-72bd-8a25-adbeb1bfcd5c", member_id=HEX32[:32], nickname="Guest", guest_user_id="5512", last_login="")}, 4),
    ({"files/feed.json": json.dumps([{"title": f"글 {n}", "likes": n} for n in range(200)])}, 2),
    ({"files/config.json": json.dumps({"theme": {f"color_{n}": n + 1 for n in range(60)}, "flags": {"login": True}})}, 2),
    ({"files/datastore/ui.preferences_pb": datastore(theme="dark", launches=3)}, 2),
    ({"files/logs/app.log": "10:00:01 screen opened\n" * 500}, 1),
], ids=["two settings", "logged out", "anonymous ids", "list of records", "nested JSON", "DataStore", "log"])
def test_few_entries_without_a_login_are_supporting_evidence(files, entries):
    """로그인 전에도 생기는 만큼의 항목뿐이면 미발견은 보조 근거이다. 배열의 원소와 JSON 안쪽 이름은 항목을 늘리지 않는다."""
    assert_unused(app_files(files), entries)


def test_entry_limit_is_the_documented_constant():
    """경계: USED_ENTRIES 보다 하나 적으면 보조 근거, 같으면 확정 근거. 여러 파일의 항목을 합하고 SDK 파일의 항목은 뺀다."""
    half = storage.USED_ENTRIES // 2
    names = [f"setting_{chr(97 + n)}" for n in range(storage.USED_ENTRIES)]
    first, rest = prefs(**{n: "on" for n in names[:half]}), names[half:]
    sdk = {"shared_prefs/com.google.firebase.crashlytics.xml": prefs(**{f"crash_{n}": "on" for n in names})}
    assert_unused(app_files({"shared_prefs/a.xml": first, "shared_prefs/b.xml": prefs(**{n: "on" for n in rest[1:]}), **sdk}), storage.USED_ENTRIES - 1)
    res = app_files({"shared_prefs/a.xml": first, "shared_prefs/b.xml": prefs(**{n: "on" for n in rest}), **sdk})
    assert res.status == "pass" and not is_support_only(res) and res.data["entries"] == storage.USED_ENTRIES, (res.summary, res.data)


def test_encrypted_preferences_count_as_entries():
    """이름까지 암호화한 저장소는 로그인 여부를 알 수 없으므로 항목 수로만 정한다."""
    seal = lambda size: b64(b"\x01" + RND.randbytes(size))         # noqa: E731
    keyset = prefs_xml(*[f'<string name="__androidx_security_crypto_encrypted_prefs_{kind}_keyset__">{sealed_keyset().hex()}</string>' for kind in ("key", "value")])

    def store(count: int) -> bytes:
        return keyset.replace(b"</map>", b"".join(f'<string name="{seal(40)}">{seal(60)}</string>\n'.encode() for _ in range(count)) + b"</map>")

    assert_unused(app_files({"shared_prefs/secure.xml": store(3)}), 3)
    res = app_files({"shared_prefs/secure.xml": store(storage.USED_ENTRIES)})
    assert res.status == "pass" and not is_support_only(res), (res.summary, res.data)


@pytest.mark.parametrize("files, sign", [
    ({"shared_prefs/app.xml": SIGNED_IN}, "is_logged_in = true"), ({USER_APP: prefs(member_no="778899")}, "member_no = 778899"),
    ({USER_APP: prefs(**{"flutter.userId": "u-778899"})}, "flutter.userId = u-778899"), ({USER_APP: prefs(profile=json.dumps({"user": {"id": 778899}}))}, "user.id = 778899"),
    ({"files/me.json": json.dumps({"user": {"id": 778899, "level": 3}})}, "user.id = 778899"), ({"files/state.json": json.dumps({"session": {"isLoggedIn": True}})}, "isLoggedIn = true"),
    ({"files/datastore/me.preferences_pb": datastore(last_login="2026-01-02", theme="dark")}, "last_login = 2026-01-02"),
], ids=["flag", "member number", "Flutter", "JSON in prefs", "JSON file", "JSON flag", "DataStore"])
def test_control_signed_in_app_still_decides_a_pass(files, sign):
    """대조: 로그인 흔적이 있으면 항목이 적어도 확정 근거이고, 증적에 그 흔적의 원문을 적는다."""
    res = app_files(files)
    assert res.status == "pass" and not is_support_only(res), (res.summary, res.evidence)
    assert any("로그인 흔적" in e and sign in e for e in res.evidence), res.evidence


def test_reused_records_keep_the_entry_count_and_the_login_sign():
    """다시 읽지 않고 이전 판정을 쓰는 주기에도 같은 결론이 나온다."""
    for files, support in (({"shared_prefs/app.xml": BENIGN}, True), ({"shared_prefs/app.xml": SIGNED_IN}, False),
                           ({"shared_prefs/app.xml": SIGNED_IN, "shared_prefs/x.xml": prefs(sex="M")}, None)):
        state: dict = {}
        adb = Device(files, epochs={name: 1_600_000_000 for name in files})
        first, second = (run(PREFS, adb, state=state) for _ in range(2))
        assert any(e.startswith("이번 읽기 0") for e in second.evidence) or "재사용" in text_of(second), second.evidence
        assert (first.status, first.summary, is_support_only(first)) == (second.status, second.summary, is_support_only(second)), (first.summary, second.summary)
        assert first.status == "review" if support is None else is_support_only(first) is support, first.summary


# ---------------------------------------------------------------------------
# 이름만 개인정보와 비슷한 값
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name, value", [
    ("server_address", "api.example.com 443"), ("proxy_address", "proxy.example.com port 8080"), ("printer_address", "TM-T88VI 192.168.0.20"), ("printerAddress", "3F East Printer 2"),
    ("address_bar_position", "bottom 1"), ("ip_address", "192.0.2.10 port 443"), ("bt_address", "AA:BB:CC:DD:EE:FF Buds 2"), ("base_address", "https://api.example.com/v1 stage 2"),
    ("host_address", "db.example.com 5432"), ("서버주소", "api.example.com:443"),
])
def test_network_and_screen_addresses_are_not_personal(name, value):
    """서버·프록시·프린터의 주소와 주소 표시줄의 설정은 사람의 주소가 아니다."""
    for files in ({"shared_prefs/x.xml": prefs(**{name: value})}, {"files/x.json": json.dumps({"settings": {name: value}})}):
        assert_clean(files)
    assert_clean({"databases/s.db": make_db(f'CREATE TABLE conf (id INTEGER, "{name}" TEXT)', ("INSERT INTO conf VALUES (1, ?)", (value,)))})


@pytest.mark.parametrize("name, value", [
    ("address", "12 Main Street Springfield"), ("shipping_address", "221B Baker Street, London"), ("baseAddress", "경기도 성남시 분당구 시험로 12"), ("detail_address", "Building 101 Unit 1203"),
    ("host_address", "35 Hill Road Apt 4"), ("home_addr", "서울시 강남구 시험로 12"), ("server_address", "서울시 강남구 시험로 12"), ("address", "12 Main Street, www.example.com"),
    ("배송주소", "시험아파트 101동"),
])
def test_control_postal_addresses_are_still_found(name, value):
    """대조: 사람의 주소는 앱이 붙인 이름과 관계없이 확인필요이다. 국내 주소의 모양이면 이름이 서버의 주소라도 남긴다."""
    for files in ({"shared_prefs/x.xml": prefs(**{name: value})}, {"files/x.json": json.dumps({"order": {name: value}})}):
        res = scan_prefs(files)
        assert res.status == "review" and any("[주소]" in e and value in e for e in res.evidence), (res.summary, res.evidence)
    res = scan_db(f'CREATE TABLE orders (id INTEGER, "{name}" TEXT)', ("INSERT INTO orders VALUES (1, ?)", (value,)))
    assert res.status == "review" and any("[주소]" in e and value in e for e in res.evidence), (res.summary, res.evidence)


@pytest.mark.parametrize("name", ["visitCounter", "visit_counts", "hits", "page_views", "downloads", "elapsed", "total_distance"])
def test_counters_are_not_phone_numbers(name):
    """횟수·시간·거리의 수가 휴대폰번호의 자릿수와 앞자리에 우연히 맞아도 개인정보로 세지 않는다."""
    assert_clean({"shared_prefs/x.xml": prefs_xml(f'<long name="{name}" value="1012345678" />'), "databases/s.db": make_db(f"CREATE TABLE stat ({name} INTEGER)",
                                                                                                                            "INSERT INTO stat VALUES (1012345678)")})


@pytest.mark.parametrize("name", ["phone", "contact", "member", "receiver", "phone_count"])
def test_control_numbers_that_may_be_phones_are_still_found(name):
    """대조: 전화번호를 뜻하는 이름과 뜻을 알 수 없는 이름의 같은 수는 확인필요로 남는다."""
    res = scan_prefs({"shared_prefs/x.xml": prefs_xml(f'<long name="{name}" value="1012345678" />')})
    assert res.status == "review" and any("1012345678" in e for e in res.evidence), (res.summary, res.evidence)


@pytest.mark.parametrize("name, value", [("sex", "M"), ("gender", "1"), ("gender", "f"), ("last_gender", "여")])
def test_lone_gender_mark_is_shown_but_not_counted(name, value):
    """사람을 뜻하는 이름도 다른 개인정보도 없는 한 글자 성별 표기는 개인정보로 세지 않고, 원문을 증적에 남긴다."""
    res = scan_prefs({"shared_prefs/x.xml": prefs(**{name: value})})
    assert res.status == "pass" and res.data["personal"] == 0, (res.summary, res.evidence)
    assert any(storage.LONE_NOTE in e and f"{name} = {value}" in e for e in res.evidence), res.evidence
    if value.isdigit():                             # 표의 숫자 하나는 값으로 세지 않는다
        return
    res = scan_db(f"CREATE TABLE goods (id INTEGER, {name} TEXT)", ("INSERT INTO goods VALUES (1, ?)", (value,)))
    assert res.status == "pass" and any(storage.LONE_NOTE in e and f"{name}={value}" in e for e in res.evidence), (res.summary, res.evidence)


@pytest.mark.parametrize("files", [
    {"shared_prefs/x.xml": prefs(user_gender="M")}, {"shared_prefs/x.xml": prefs(gender="female")}, {"files/x.json": json.dumps({"profile": {"sex": "M"}})},
    {"shared_prefs/x.xml": prefs(sex="M", birthday="1990-01-01")}, {"shared_prefs/x.xml": prefs(sex="M", member_no="778899")},
    {"shared_prefs/x.xml": prefs(sex="M"), "shared_prefs/y.xml": prefs(email="kim@example.com")}, {"shared_prefs/x.xml": prefs(sex="M"), "shared_prefs/y.xml": SIGNED_IN},
], ids=["person in the name", "full word", "profile object", "other personal data", "member number", "personal data in another file", "login in another file"])
def test_control_gender_of_a_person_is_still_found(files):
    """대조: 사람을 뜻하는 이름, 낱말로 적은 성별, 같은 앱의 다른 개인정보·로그인 흔적과 함께 있는 성별은 확인필요이다."""
    res = scan_prefs(files)
    assert res.status == "review" and any("[성별]" in e and "단독 표기" not in e for e in res.evidence), (res.summary, res.evidence)


@pytest.mark.parametrize("schema, row", [("users (id INTEGER, sex TEXT)", (1, "M")), ("person (seq INTEGER, birthday TEXT, sex TEXT)", (1, "1990-01-01", "M")),
                                         ("goods (seq INTEGER, birthday TEXT, sex TEXT)", (1, "1990-01-01", "M"))], ids=["user table", "person table", "other personal column"])
def test_control_gender_column_of_a_person_is_still_found(schema, row):
    """대조: 사용자 표의 성별 컬럼과, 다른 개인정보 컬럼이 있는 표의 성별 컬럼은 확인필요이다."""
    table = schema.split()[0]
    res = scan_db(f"CREATE TABLE {schema}", (f"INSERT INTO {table} VALUES ({', '.join('?' * len(row))})", row))
    assert res.status == "review" and any("[성별] sex=M 1행" in e and "단독 표기" not in e for e in res.evidence), (res.summary, res.evidence)


# --- 로그인 흔적 없는 DB -----------------------------------------------------------------------

CITIES = make_db("CREATE TABLE city (id INTEGER PRIMARY KEY, name TEXT)", rows={"city": [(n, f"city {n}") for n in range(1, 400)]})


@pytest.mark.parametrize("files", [
    {"databases/city.db": CITIES},
    {"databases/remote_config.db": make_db("CREATE TABLE config (k TEXT, v TEXT)", "INSERT INTO config VALUES ('schema', '1')")},
    {"databases/vendor_events.db": make_db("CREATE TABLE events (k TEXT, v TEXT)", "INSERT INTO events VALUES ('open', '1')")},
    {"databases/notes.db": USED_DB, "shared_prefs/app.xml": prefs(is_logged_in="false", user_id="")},
    {"databases/notes.db": USED_DB, "shared_prefs/com.facebook.internal.preferences.xml": prefs(user_id="778899")},
], ids=["assets city list", "remote config", "unlisted SDK", "logged out", "SDK settings only"])
def test_database_without_a_login_sign_is_only_supporting_evidence(files):
    """행이 많아도 로그인 흔적이 없으면 사용자 자료가 저장되기 전의 DB 일 수 있다. DB 의 미발견은 보조 근거로만 쓴다."""
    res = run(SQLITE, Device(files))
    assert res.status == "pass" and is_support_only(res) and "로그인 흔적 없음" in res.summary, (res.summary, res.data)
    assert "DB·설정 파일의 로그인 흔적: 없음" in res.evidence


@pytest.mark.parametrize("files, sign", [
    ({"databases/notes.db": USED_DB, "shared_prefs/app.xml": SIGNED_IN}, "is_logged_in = true"),
    ({"databases/app.db": make_db("CREATE TABLE user (id INTEGER PRIMARY KEY, member_no TEXT)", "INSERT INTO user VALUES (1, '778899')")}, "member_no = 778899"),
], ids=["settings", "database"])
def test_control_database_of_a_signed_in_app_still_decides(files, sign):
    """대조군: DB 나 앱 설정 파일에 로그인 흔적이 있으면 깨끗한 DB 는 양호의 근거이다."""
    res = run(SQLITE, Device(files))
    assert res.status == "pass" and not is_support_only(res), (res.summary, res.evidence)
    assert any("로그인 흔적" in e and sign in e for e in res.evidence), res.evidence
