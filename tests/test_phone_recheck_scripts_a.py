"""실기기 재점검 회귀: 저장·로그 관측 스크립트 (storage_writes_android, logging_android, logging_ios).

집합 값과 ContentValues 의 열을 기기와 같은 모양(toString 이 없는 인터페이스 래퍼)으로 흉내 내고, SQL 문의 열·리터럴 짝짓기, 로그 폭주 중의
민감한 줄, 상세 로그의 호출자 구분을 확인한다. 값은 모두 지어낸 시험 값이다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import json
import time

import pytest
import yaml

from tests import test_builtin_scripts_android as android
from tests import test_builtin_scripts_ios as ios
from tests.test_builtin_scripts_android import EDITOR, JWT_DEMO, evidence_of, node_only, run_with_stubs, source_of
from tests.test_unproven_hooks import replay
from xraygun.checks.android_storage import stored_level

CORPUS = yaml.safe_load((ROOT / "tests" / "fixtures" / "sql_secrets.yaml").read_text(encoding="utf-8"))      # 로그 스크립트의 판단은 test_sql_secret_parity.py 가 전부 확인
DB = "android.database.sqlite.SQLiteDatabase"
ENC_EDITOR = "androidx.security.crypto.EncryptedSharedPreferences$Editor"
PASSWORD = "TestPass1234"
INSERT = f"INSERT INTO users (username, password) VALUES('test_user01','{PASSWORD}')"

# 기기의 java.util.Set 래퍼: iterator·size 는 있고 toString 은 Object.prototype 의 것뿐이다. text 는 java.lang.Object 로 바꿨을 때의 글
DEVICE_STUBS = r"""
Date.now = function () { return 1700000000000; };
function setObj(items, broken, text) {
  const out = { $className: "java.util.Set", $h: 1, size: function () { return items.length; }, iterator: function () {
    if (broken) throw new Error("java.util.ConcurrentModificationException");
    let i = 0;
    return { hasNext: function () { return i < items.length; }, next: function () { const v = items[i++]; return { toString: function () { return v; } }; } };
  } };
  if (text !== undefined) Object.defineProperty(out, "__text__", { value: text });
  return out;
}
function valuesObj(entries) {
  return { $className: "android.content.ContentValues", keySet: function () { return setObj(Object.keys(entries)); }, get: function (k) { return entries[k]; },
    toString: function () { return Object.keys(entries).map(function (k) { return k + "=" + entries[k]; }).join(" "); } };
}
Java.cast = function (o) { return o.__text__ !== undefined ? { toString: function () { return o.__text__; } } : o; };
function value(spec) {
  if (spec !== null && typeof spec === "object" && spec.__set__ !== undefined) return setObj(spec.__set__, spec.broken, spec.text);
  if (spec !== null && typeof spec === "object" && spec.__long__ !== undefined) return spec.__long__[0].repeat(spec.__long__[1]) + (spec.__long__[2] || "");
  if (spec !== null && typeof spec === "object" && spec.__values__ !== undefined) return valuesObj(spec.__values__);
  return plainValue(spec);
}
"""


@pytest.fixture
def device(monkeypatch):
    """시각을 멈추고(초당 상한이 실행 속도와 무관) 기기 모양의 집합 값을 쓰는 실행 환경."""
    head = "function value(spec) {\n"
    assert android.NODE_HARNESS.count(head) == 1
    harness = android.NODE_HARNESS.replace(head, DEVICE_STUBS + "function plainValue(spec) {\n")
    monkeypatch.setattr(android, "NODE_HARNESS", harness)


def events(sent: list[dict]) -> list[dict]:
    assert not [m for m in sent if m.get("kind") == "log" and m.get("level") == "warn"], sent
    return [m for m in sent if m.get("kind") == "evidence"]


def both_modes(tmp_path: Path, name: str, calls: list[dict], **kw) -> tuple[list[dict], list[dict]]:
    """(off, full) 증적. 태그·항목은 표시 방식과 무관하게 같아야 한다."""
    off, full = (events(run_with_stubs(tmp_path, name, calls, mask=mode, **kw)) for mode in ("off", "full"))
    assert [(m["api"], m["tags"], m["items"]) for m in off] == [(m["api"], m["tags"], m["items"]) for m in full]
    return off, full


def text_of(rows: list[dict]) -> str:
    return json.dumps([m["args"] for m in rows], ensure_ascii=False)


# ---------------------------------------------------------------------------- SharedPreferences 집합 값

def put_set(key: str, items: list[str], editor: str = EDITOR, **kw) -> dict:
    return {"hook": f"{editor}.putStringSet", "args": [key, {"__set__": items, **kw}]}


@node_only
def test_string_set_values_are_shown_and_judged_element_by_element(tmp_path, device):
    """집합 값이 '[object Object]' 로 보여 안의 비밀을 놓치고, 비밀 이름의 빈 집합을 취약 근거로 세던 결함."""
    calls = [put_set("CachedFlagsEnabled", ["Beta", "Alpha"]), put_set("CachedFlagsEnabled", ["Alpha", "Beta"]), put_set("recent", ["note", JWT_DEMO]),
             put_set("session_tokens", []), put_set("access_token_set", ["true", "false", "none"]), put_set("auth_tokens", ["ok", "Zx9TfQ2pL7mN4vB8kQ"]),
             {"hook": f"{EDITOR}.putStringSet", "args": ["auth_tokens", None]}, {"hook": f"{EDITOR}.putString", "args": ["theme", "dark"]}]
    off, full = both_modes(tmp_path, "storage_writes_android", calls)
    plain, secret = ["prefs-write", "plaintext"], ["prefs-write", "plaintext", "plaintext-sensitive"]
    assert [m["args"] for m in off] == [["CachedFlagsEnabled", "[Alpha, Beta]"], ["CachedFlagsEnabled", "[Alpha, Beta]"], ["recent", f"[{JWT_DEMO}, note]"],
                                        ["session_tokens", "[]"], ["access_token_set", "[false, none, true]"], ["auth_tokens", "[Zx9TfQ2pL7mN4vB8kQ, ok]"],
                                        ["auth_tokens", "null"], ["theme", "dark"]]
    assert [m["tags"] for m in off] == [plain, plain, secret, plain, plain, secret, plain, plain]
    assert JWT_DEMO not in text_of(full) and "Zx9TfQ2pL7mN4vB8kQ" not in text_of(full) and full[2]["args"] == ["recent", f"<masked:{len(JWT_DEMO) + 8}>"]


@node_only
def test_long_and_unreadable_string_sets_stay_readable_and_are_not_a_secret(tmp_path, device):
    """긴 집합은 원소 경계에서 나누고 근거가 된 원소를 앞에 둔다. 읽지 못한 집합은 값을 모르므로 취약 근거가 되지 않는다."""
    many = [f"flag-{i:03d}-" + "x" * 30 for i in range(80)]
    calls = [put_set("flags", many), put_set("notes", many[:30] + [JWT_DEMO]), put_set("auth_tokens", ["a"], broken=True),
             put_set("auth_tokens", ["a"], broken=True, text="[Zx9TfQ2pL7mN4vB8kQ, true]"), put_set("auth_tokens", ["a"], broken=True, text="[]")]
    off, _full = both_modes(tmp_path, "storage_writes_android", calls)
    assert all(name in " ".join(off[0]["args"]) for name in many[:64]) and off[0]["args"][-1].endswith("외 16개") and max(map(len, off[0]["args"])) <= 256
    assert off[1]["args"][1].startswith(JWT_DEMO) and "plaintext-sensitive" in off[1]["tags"]
    assert off[2]["args"] == ["auth_tokens", "<원소 확인 불가>"] and off[2]["tags"] == ["prefs-write", "plaintext"]
    assert off[3]["args"] == ["auth_tokens", "[Zx9TfQ2pL7mN4vB8kQ, true]"] and "plaintext-sensitive" in off[3]["tags"]
    assert off[4]["args"] == ["auth_tokens", "[]"] and off[4]["tags"] == ["prefs-write", "plaintext"]


@node_only
def test_a_secret_far_into_a_set_is_judged_and_omitted_elements_are_counted(tmp_path, device):
    """64개까지만 읽어 68번째의 토큰을 놓치고, 긴 원소는 표시에서 빠진 수를 적지 않던 결함."""
    long = [f"{i:03d}" + "y" * 196 for i in range(70)]
    late = [*(f"n{i:03d}" for i in range(68)), JWT_DEMO, "z"]
    calls = [put_set("notes", late), put_set("notes", long[:30]), put_set("notes", long), put_set("notes", [f"n{i:04d}" for i in range(300)]), put_set("notes", ["a", "b"])]
    off, full = both_modes(tmp_path, "storage_writes_android", calls)
    assert "plaintext-sensitive" in off[0]["tags"] and off[0]["args"][1].startswith(JWT_DEMO) and off[0]["args"][-1].endswith("외 6개") and JWT_DEMO not in text_of(full)
    for row, count in ((off[1], 30), (off[2], 70)):
        shown = sum(name in " ".join(row["args"]) for name in long[:count])
        assert 0 < shown < count and row["args"][-1] == f"외 {count - shown}개" and row["tags"] == ["prefs-write", "plaintext"]
    assert off[3]["args"][-2].endswith("외 236개") and off[3]["args"][-1] == full[3]["args"][-1] == "판단하지 않은 원소 44개"      # 읽는 양에는 상한이 있다
    assert off[4]["args"] == ["notes", "[a, b]"]


@node_only
def test_encrypted_preferences_show_the_elements_of_a_string_set(tmp_path, device):
    off, full = both_modes(tmp_path, "storage_writes_android", [put_set("roles", ["user", "admin"], ENC_EDITOR), put_set("roles", [], ENC_EDITOR)])
    assert [m["args"] for m in off] == [["roles", "value=[admin, user]"], ["roles", "value=[]"]]
    assert [m["args"] for m in full] == [["roles", "len=13"], ["roles", "len=2"]]


@node_only
@pytest.mark.parametrize("method, at", [("insert", 2), ("insertWithOnConflict", 2), ("update", 1)])
def test_content_values_with_a_secret_column_are_marked_on_a_device_like_key_set(tmp_path, device, method, at):
    """기기의 keySet() 은 toString 이 없어 비밀 열 표시가 한 번도 붙지 않던 결함. 비밀 열이 없으면 표시하지 않는다."""
    def call(values: dict) -> dict:
        args: list = ["users", None, None, None]
        args[at] = {"__values__": values}
        return {"hook": f"{DB}.{method}", "args": args, "bt": ["at com.example.demoapp.Store.save(Store.java:7)"]}

    off, full = both_modes(tmp_path, "storage_writes_android", [call({"username": "test_user01", "password": PASSWORD}), call({"title": "memo", "body": "hello"})])
    assert off[0]["tags"] == ["sqlite-write", "plaintext"] and off[0]["args"] == ["users", f"password={PASSWORD} username=test_user01"] and off[0]["backtrace"]
    assert off[1]["tags"] == ["sqlite-write"] and off[1]["args"] == ["users", "body=hello title=memo"] and not off[1]["backtrace"]
    assert full[0]["args"] == ["users", "[password, username]"]
    wide = {**{f"c{i:03d}": f"v{i}" for i in range(80)}, "user_token": PASSWORD}
    row = both_modes(tmp_path, "storage_writes_android", [call(wide)])[0][0]
    assert row["tags"] == ["sqlite-write", "plaintext"] and row["args"][1].startswith(f"user_token={PASSWORD} c000=v0") and row["args"][-1].endswith("외 17개")


# ---------------------------------------------------------------------------- SQL 문의 열과 리터럴

SQL_STORED = [(sql, next(raw for raw in (PASSWORD, "it''s-Pass-9", "8f14e45fceea167a5a36dedd4bea2543") if raw in sql)) for sql, _secret in CORPUS["statements"]["stored"]]      # (문장, 저장한 원문)
SQL_FORMS = [sql for sql, _secret in CORPUS["statements"]["spellings"]]
SQL_UPDATED = [
    (f"UPDATE users SET username = 'kim', password='{PASSWORD}' WHERE id = 3", PASSWORD),
    (f"UPDATE users SET \"password\" = '{PASSWORD}'", PASSWORD),
    ("UPDATE users SET pin = 482913 WHERE id=1", "482913"),
]


@node_only
def test_sql_literals_written_to_a_secret_column_are_marked_plaintext(tmp_path, device):
    """INSERT 문의 비밀번호 리터럴은 ContentValues 저장과 같은 표시(plaintext, 확인필요)와 백트레이스를 갖는다. 취약 표시는 붙이지 않는다."""
    frames = ["at com.example.demoapp.Store.save(Store.java:7)"]
    statements = SQL_STORED + SQL_UPDATED
    calls = [{"hook": f"{DB}.{method}", "args": [sql], "bt": frames} for sql, _raw in statements[:9] for method in ("execSQL", "compileStatement")]
    calls.append({"hook": f"{DB}.execSQL", "args": [statements[9][0]], "bt": frames})
    off, full = both_modes(tmp_path, "storage_writes_android", calls)
    assert len(off) == 19 and all(m["tags"] == ["sqlite-write", "plaintext"] and m["backtrace"] == frames for m in off), [(m["args"], m["tags"]) for m in off]
    for i, (_sql, raw) in enumerate(statements):
        assert raw in text_of([off[2 * i]]) and raw not in text_of([full[2 * i]]), (raw, full[2 * i]["args"])


@node_only
@pytest.mark.parametrize("script", ["storage_writes_android", "logging_android", "logging_ios"])
def test_other_spellings_of_an_insert_are_paired_as_well(tmp_path, device, script):
    """값 앞의 주석과 따옴표로 묶은 표 이름 때문에 열과 값을 짝짓지 못하던 문장."""
    if script == "storage_writes_android":
        off, full = both_modes(tmp_path, script, [{"hook": f"{DB}.execSQL", "args": [sql]} for sql in SQL_FORMS])
    else:
        off, full = (log_rows(tmp_path, script, SQL_FORMS, mode) for mode in ("off", "full"))
    marked = "plaintext" if script == "storage_writes_android" else "sensitive"
    assert [m["args"] for m in off if marked not in m["tags"]] == [] and len(off) == len(full) == len(SQL_FORMS)
    assert text_of(off).count(PASSWORD) == len(SQL_FORMS) and PASSWORD not in text_of(full)


# 마스킹 방식에서 남던 리터럴: 비밀다운 값이 아니거나 열과 짝짓지 못한 문장도 원문이 보이면 안 된다
SQL_LEAKS = [("INSERT INTO users VALUES(1,'hunter')", "hunter"), ("INSERT INTO users (id, password) VALUES (1, 'correcthorse')", "correcthorse"),
             ("INSERT INTO users (id, password) VALUES (1, /* pw */ 'Zx9-pass')", "Zx9-pass"), ("INSERT INTO \"my users\" (id, password) VALUES (1, 'Zx9-pass')", "Zx9-pass"),
             ("INSERT INTO users (id, pin) VALUES (1, '4829')", "4829"), ("INSERT INTO users (id, pin) VALUES (1, 4829)", "4829"),
             ("INSERT INTO users (id, password) VALUES (1, 'my pass 1234')", "pass 1234"), ("INSERT INTO users -- it's\n (id, password) VALUES (1, 'Zx9-pass')", "Zx9-pass"),
             ("INSERT INTO users VALUES(1,\"abcxyz\")", "abcxyz"), ("UPDATE users SET password = 'my pass 1234'", "pass 1234"), ("UPDATE users SET name = \"abcxyz\"", "abcxyz"),
             ("INSERT INTO users (id, password) VALUES (1, 'it''s-mine')", "s-mine"), ("INSERT INTO users (id, password) VALUES (1, 'cut-off", "cut-off")]


@node_only
@pytest.mark.parametrize("script", ["storage_writes_android", "logging_android", "logging_ios"])
def test_masked_modes_hide_every_literal_of_a_statement(tmp_path, device, script):
    if script == "storage_writes_android":
        off, full = both_modes(tmp_path, script, [{"hook": f"{DB}.execSQL", "args": [sql]} for sql, _raw in SQL_LEAKS])
    else:
        off, full = (log_rows(tmp_path, script, [f"db: {sql}" for sql, _raw in SQL_LEAKS], mode) for mode in ("off", "full"))
    assert [m["tags"] for m in off] == [m["tags"] for m in full]
    for (sql, raw), shown, hidden in zip(SQL_LEAKS, off, full):
        assert sql in shown["args"][-1] and raw not in text_of([hidden]) and "users" in text_of([hidden]), hidden["args"]


@node_only
def test_masked_statements_keep_their_names_and_plain_log_lines(tmp_path, device):
    kept = ['UPDATE "users" SET "nick" = ? WHERE "id" = 7', 'INSERT INTO "users" ("id", "nick") VALUES (?, ?)', "CREATE TABLE t (id INTEGER)"]
    _off, full = both_modes(tmp_path, "storage_writes_android", [{"hook": f"{DB}.execSQL", "args": [sql]} for sql in kept])
    assert [m["args"] for m in full] == [[sql] for sql in kept]
    lines = ["replaced 1234 rows in 'users'", "insert coin 1234 into 'slot'", "it's \"done\" 5678"]
    assert [m["args"][-1] for m in log_rows(tmp_path, "logging_android", lines, "full")] == lines


@node_only
def test_a_huge_statement_is_masked_only_up_to_the_shown_length(tmp_path, device, monkeypatch):
    """다중 행 INSERT 를 전부 치환한 뒤 잘라, 앱 스레드를 멈추는 시간이 문장 길이에 비례하던 결함 (6 MB 5건에 node 에서 700 ms 이상, 고친 뒤 10 ms 안팎)."""
    call = "  for (let i = 0; i < (c.repeat || 1); i++) fn(args, ret, self);\n"
    assert android.NODE_HARNESS.count(call) == 1
    monkeypatch.setattr(android, "NODE_HARNESS", android.NODE_HARNESS.replace(call, "  const began = Date.monotonic();\n" + call + "  sent.push({ took: Date.monotonic() - began });\n").replace(
        "Date.now = function", "Date.monotonic = Date.now;\nDate.now = function"))
    row = "INSERT INTO users (username, password) VALUES ('test_user01', 'Zx9-pass-1');"
    calls = [{"hook": f"{DB}.execSQL", "args": [{"__long__": [row, 80_000]}], "repeat": 5}, {"hook": f"{DB}.execSQL", "args": [row * 4]}]
    sent = run_with_stubs(tmp_path, "storage_writes_android", calls, mask="full")
    assert next(m["took"] for m in sent if "took" in m) < 250, [m for m in sent if "took" in m]
    shown = [m["args"][0] for m in sent if m.get("kind") == "evidence"]
    assert len(shown) == 6 and set(shown) == {shown[-1]} and "Zx9-pass" not in str(sent)      # 짧은 문장과 같은 표시


@node_only
def test_sql_that_stores_no_secret_literal_is_not_marked(tmp_path, device):
    """조회 조건·바인드 값·NULL·해시·식·수가 다른 행은 저장한 원문이 아니다. 비교용 INSERT 1건만 표시된다."""
    harmless = [sql for sql, _secret in CORPUS["statements"]["nothing_stored"]] + [f"DELETE FROM sessions WHERE token = '{PASSWORD}'", f"UPDATE users SET visits = visits + 1 WHERE password = '{PASSWORD}'"]
    rows = sql_rows(tmp_path, "storage_writes_android", [*harmless, INSERT])
    assert [m["tags"] for m in rows] == [["sqlite-write"]] * len(harmless) + [["sqlite-write", "plaintext"]], [m["args"] for m in rows if "plaintext" in m["tags"]]


@node_only
def test_a_secret_literal_beyond_the_shown_part_of_a_statement_is_listed_with_its_column(tmp_path, device):
    sql = f"INSERT INTO users (profile, password) VALUES ('{'p' * 200}', '{PASSWORD}')"
    off, full = both_modes(tmp_path, "storage_writes_android", [{"hook": f"{DB}.execSQL", "args": [sql]}])
    assert off[0]["args"][1:] == [f"password={PASSWORD}"] and full[0]["args"][1:] == ["password=<masked:12>"] and PASSWORD not in text_of(full)


@node_only
@pytest.mark.parametrize("script", ["logging_android", "logging_ios"])
def test_logged_insert_with_a_secret_literal_is_sensitive_and_hidden_when_masked(tmp_path, device, script):
    """열 이름과 값이 떨어져 있어 '이름=값' 규칙이 놓치던 로그. 마스킹 방식에서는 새로 민감으로 본 값도 보이지 않는다."""
    rows = {mode: log_rows(tmp_path, script, [f"run: {sql}" for sql, _raw in SQL_STORED], mode) for mode in ("off", "full")}
    assert [m["tags"] for m in rows["off"]] == [m["tags"] for m in rows["full"]] == [["log", "sensitive"]] * len(SQL_STORED), rows["off"]
    for (_sql, raw), shown, hidden in zip(SQL_STORED, rows["off"], rows["full"]):
        assert raw in text_of([shown]) and raw not in text_of([hidden]) and "<masked:" in text_of([hidden]), (raw, hidden["args"])


def test_the_three_scripts_share_the_same_sql_reader():
    """문장을 읽는 부분은 세 스크립트가 같다. 이름과 값의 판단은 로그의 두 스크립트가 같고(취약 근거), 저장 스크립트는 따로 둔다(확인필요)."""
    def block(name: str, start: str, end: str) -> str:
        source = source_of(name)
        assert source.count(start) == 1, name
        return source[source.index(start):source.index(end)]
    reader, rule = "  const SQL_MAX = ", "  // 열 이름과 값의 판단은 Python 의"
    readers = [block("storage_writes_android", reader, "  // 비밀번호·PIN 열의 해시·암호문과"), block("logging_android", reader, rule), block("logging_ios", reader, rule)]
    assert readers[0] == readers[1] == readers[2] and "function sqlInserted(" in readers[0]
    judge = [block("logging_android", rule, "  function callerAt("), block("logging_ios", rule, "  function report(")]
    assert judge[0].replace(VERBOSE_ANDROID, "") == judge[1].replace(VERBOSE_ANDROID, "")


VERBOSE_ANDROID = "    if (VERBOSE_RX.test(raw)) tags.push(\"verbose\");\n"


# ---------------------------------------------------------------------------- 저장·로그의 값 판단

SQL_SCRIPTS = ["storage_writes_android", "logging_android", "logging_ios"]
LOG_SCRIPTS = SQL_SCRIPTS[1:]
MARKED = {"storage_writes_android": "plaintext", "logging_android": "sensitive", "logging_ios": "sensitive"}


def account(column: str, value: str) -> str:
    return f"INSERT INTO accounts (id, {column}) VALUES (1, '{value}')"


def sql_rows(tmp_path: Path, script: str, statements: list[str], mask: str = "off") -> list[dict]:
    """문장마다 증적 1건 (저장은 execSQL 의 초당 상한 20건씩 나눠 실행)."""
    if script != "storage_writes_android":
        return log_rows(tmp_path, script, statements, mask, rate=200)
    chunks = [statements[i:i + 20] for i in range(0, len(statements), 20)]
    return [m for part in chunks for m in events(run_with_stubs(tmp_path, script, [{"hook": f"{DB}.execSQL", "args": [sql]} for sql in part], mask=mask))]


def marked(tmp_path: Path, script: str, statements: list[str]) -> list[str]:
    rows = sql_rows(tmp_path, script, statements)
    assert len(rows) == len(statements)
    return [sql for sql, m in zip(statements, rows) if MARKED[script] in m["tags"]]


def judged(tmp_path: Path, *groups: str) -> tuple[list[str], list[str]]:
    """저장 스크립트가 표시한 문장과, 자료의 묶음에서 비밀값인 문장."""
    pairs = [(account(column, value), secret) for group in groups for column, value, secret in CORPUS["values"][group]]
    return marked(tmp_path, "storage_writes_android", [sql for sql, _secret in pairs]), [sql for sql, secret in pairs if secret]


@node_only
def test_a_password_that_starts_like_a_hash_name_is_still_a_password(tmp_path, device):
    """sha·md5·hmac 뒤에 아무 글자나 허용해 Shadow$2026 같은 비밀번호를 해시로 보던 결함. 알고리즘 이름 뒤에 해시가 이어지는 값은 그대로 원문이 아니다."""
    short = account("password", "pbkdf2_sha256$1000$abc$def1")      # 시험용으로 짧게 적은 해시는 저장 스크립트가 평문으로 본다 (확인필요)
    found, secrets = judged(tmp_path, "hash_like_passwords", "named_hashes")
    assert [sql for sql in found if sql != short] == secrets and len(secrets) > 20


@node_only
def test_encrypted_and_salted_values_are_not_plain_text(tmp_path, device):
    """암호문(base64)과 '반복 횟수:솔트:해시'·'솔트:해시' 를 평문 비밀번호로 보던 결함. 사람이 정한 긴 비밀번호와 토큰 열의 값은 그대로 찾는다."""
    found, secrets = judged(tmp_path, "ciphertexts", "salted_hashes")
    assert found == secrets == []
    # 암호화했다고 적힌 열이라도 읽을 수 있는 값은 로그와 같이 찾는다. 봇 토큰 모양의 비밀번호와 알고리즘의 이름은 저장 스크립트만 확인필요로 남긴다
    found, secrets = judged(tmp_path, "protected_names")
    assert set(found) - set(secrets) == {account(*pair) for pair in (("password", "110201543:AAHdqTcvCH1vGWJxfSeofSAs0K5"), ("enc_password", "base64"), ("password_hash", "PBKDF2"))}
    # 암호문처럼 한 덩어리인 값과 이 스크립트가 모르는 이름은 놓친다. 저장한 파일을 읽는 점검(android_storage)은 이 값도 취약으로 본다
    missed = [("enc_rrn", "900101-1234568"), ("password_hash", "Zx9TfQ2pL7mN4vB8"), ("비밀번호해시", "TestPass1234"), ("암호화_비밀번호", "x7Kq2mPz9vRt4wLs")]
    assert set(secrets) - set(found) == {account(*pair) for pair in missed} and [stored_level(*pair) for pair in missed] == ["strong"] * 4


@node_only
def test_a_token_of_a_hash_length_is_kept_in_every_credential_column(tmp_path, device):
    """bearer·credential 열의 토큰만 길이가 해시와 같다는 이유로 빠지던 결함. 비밀번호 열의 같은 값은 해시다."""
    found, secrets = judged(tmp_path, "token_shapes")
    assert found == secrets and len(secrets) >= 40


MEMBER = ("INSERT INTO members (id, user_id, password, name, grade, address, joined_at, updated_at, marketing_agreed, last_login_at) VALUES (12, 'kim_demo', 'Pass1234!', '김데모', 'A', "
          "'서울특별시 중구 세종대로 110 데모빌딩 12층 1201호 (태평로1가)', '2026-12-28 10:00:00', '2026-12-28 10:00:00', 'Y', '2026-12-28 10:00:00')")


@node_only
@pytest.mark.parametrize("script", SQL_SCRIPTS)
def test_a_row_that_ends_outside_the_read_part_keeps_the_values_before_it(tmp_path, device, script):
    """행이 읽은 부분 안에서 닫히지 않으면 이미 다 읽은 비밀번호까지 버리던 결함. 잘린 마지막 값과 열보다 값이 많은 행은 여전히 쓰지 않는다."""
    photo = f"INSERT INTO members (id, password, photo) VALUES (12, 'Pass1234!', '{'a' * 9000}')"
    late = f"INSERT INTO members (id, memo, password) VALUES (12, '{'가' * 200}', 'Pass1234!')"
    cut = CORPUS["statements"]["cut_rows"]
    harmless = [*(sql for sql, secret in cut if not secret), f"INSERT INTO members (id, password) VALUES (12, '{'a' * 9000}')"]
    stored = [*(sql for sql, secret in cut if secret), MEMBER, photo, late]
    assert marked(tmp_path, script, [*harmless, *stored]) == stored and len(harmless) > 4
    notes = [[a for a in m["args"] if "확인하지 않은" in a] for m in sql_rows(tmp_path, script, [photo, MEMBER], "full")]
    assert notes == [[] if script == "logging_ios" else [f"SQL 리터럴을 확인하지 않은 뒷부분 {len(photo) - 8192}자"], []]


@node_only
def test_an_update_is_read_in_the_same_spellings_as_an_insert(tmp_path, device):
    stored = [f"UPDATE \"my users\" SET password = '{PASSWORD}'", f"UPDATE users AS u SET password = '{PASSWORD}'", f"UPDATE users u SET password='{PASSWORD}'", f"UPDATE users SET /* pw */ password = '{PASSWORD}'",
              f"UPDATE OR REPLACE [my users] SET visits = 1, -- it's\n \"password\" /* = */ = '{PASSWORD}'", f"UPDATE/**/main.\"users\" SET name='a', password='{PASSWORD}'", f"UPDATE 'users' SET password='{PASSWORD}'",
              f"INSERT /* a */ INTO users (id, password) VALUES (1, '{PASSWORD}')"]
    other = [f"UPDATE \"my users\" SET name = 'password', memo = '{PASSWORD}'", f"UPDATE users AS u SET visits = 1 WHERE password = '{PASSWORD}'", f"UPDATE users SET password = hex('{PASSWORD}')",
             f"UPDATE users SET (id, password) = (1, '{PASSWORD}')", "UPDATE users SET password = ?"]
    assert marked(tmp_path, "storage_writes_android", [*other, *stored]) == stored


@node_only
def test_listed_secrets_beyond_eight_are_counted(tmp_path, device):
    def insert(n: int) -> str:
        return "INSERT INTO users (id, password) VALUES " + ", ".join(f"({i}, 'Pass1234!{i:02d}')" for i in range(n))
    off, full = (sql_rows(tmp_path, "storage_writes_android", [insert(30), insert(14)], mask) for mask in ("off", "full"))
    assert off[0]["args"][1:] == [*(f"password=Pass1234!{i:02d}" for i in range(6, 14)), "외 16개"] and full[0]["args"][-1] == "외 16개"
    assert off[1]["args"][1:] == [f"password=Pass1234!{i:02d}" for i in range(6, 14)] and "Pass1234" not in text_of(full)


# 큰따옴표로 적은 값은 VALUES 나 비교 뒤가 아니어도 원문이 보이면 안 되고, 이름은 읽을 수 있어야 한다
QUOTED_VALUES = ['DELETE FROM sessions WHERE token IN ("Zx9-pass", "Zx8-pass")', 'INSERT INTO t (id, pw) SELECT 1, "Zx9-pass"', 'UPDATE t SET pw = ("Zx9-pass")', 'UPDATE t SET pw = coalesce("Zx9-pass", x)',
                 'UPDATE t SET pw = "Zx9-pass" || "Zx8-pass"', 'UPDATE t SET pw = CASE WHEN id = 1 THEN "Zx9-pass" ELSE "Zx8-pass" END', "UPDATE \"my users\" SET pw='my Zx9-pass'",
                 "INSERT /* a */ INTO users (id, password) VALUES (1, 'Zx9-pass')", "UPDATE users /* a */ SET pw='my Zx9-pass'", 'DELETE FROM t WHERE pw BETWEEN "Zx8-pass" AND "Zx9-pass"']
QUOTED_NAMES = ['UPDATE "users" SET "nick" = ?, "age" = 7 WHERE ("id" = 7 AND "kind" IS NULL)', 'DELETE FROM "main"."users" WHERE "id" IN (1, 2)', 'UPDATE OR IGNORE "users" AS "u" SET "nick" = ?']


@node_only
@pytest.mark.parametrize("script", SQL_SCRIPTS)
def test_masked_modes_hide_a_quoted_value_wherever_it_stands(tmp_path, device, script):
    rows = sql_rows(tmp_path, script, [*QUOTED_VALUES, *QUOTED_NAMES], "full")
    assert len(rows) == len(QUOTED_VALUES) + len(QUOTED_NAMES) and not [m["args"] for m in rows if "pass" in m["args"][-1].replace("password", "")]
    assert [m["args"][-1] for m in rows[len(QUOTED_VALUES):]] == QUOTED_NAMES


STORED_SETS = {"access_tokens": ["Zx9TfQ2pL7mN4vB8kQ"],
               "refreshTokens": ["Zx9TfQ2pL7mN4vB8kQ"], "secrets": ["Zx9TfQ2pL7mN4vB8kQ"], "passwords": ["Pass1234!"], "saved_passwords": ["Pass1234!"],
               "card_info": ["1234567890123"], "card_password": ["Pass-word!"]}
# 이름만으로는 무엇에 쓰는지 알 수 없는 쿠키와 토큰
UNSURE_SETS = {"cookies": ["JSESSIONID=8f14e45fceea167a5a36dedd4bea2543; Path=/; HttpOnly"], "PREF_COOKIES": ["SESSION=ZGVtby1zZXNzaW9u; Path=/"], "tokens": ["Zx9TfQ2pL7mN4vB8kQ"]}
HARMLESS_SETS = {"card_types": ["VISA", "MASTER"], "auth_methods": ["PASSWORD", "FINGER"], "auth_providers": ["google", "kakao"], "token_types": ["Bearer", "MAC"], "card_benefits": ["discount", "mileage"],
                 "tokens": ["USDC", "WETH-ERC20"], "cookies": ["accepted=1; Path=/", "_ga=GA1.2.1234567890.1609459200"], "fcm_tokens_seen": ["fGx9aQ:APA91bH1234567890abcdef"],
                 "push_tokens": ["Zx9TfQ2pL7mN4vB8kQ"], "passwords": ["********", "true"], "cookie_names": ["JSESSIONID"], "카드": ["신한카드", "국민카드"]}


def stored_set(tmp_path: Path, platform: str, key: str, items: list[str]):
    """(plaintext-sensitive 여부, STORAGE-01 판정)"""
    if platform == "android":
        sent = run_with_stubs(tmp_path, "storage_writes_android", [put_set(key, items)], mask="off")
    else:
        call = '__objc("NSUserDefaults", "- setObject:forKey:", {cls: "NSUserDefaults"}, [{cls: "__NSArrayI", items: %s}, %s]);' % (json.dumps(items, ensure_ascii=False), json.dumps(key, ensure_ascii=False))
        sent = ios.run_in_node(tmp_path, "storage_writes_ios", {"run": "__run(function () { %s });" % call, "params": {}}, "off")
    rows = [m for m in events(sent) if "plaintext" in m["tags"]]
    assert len(rows) == 1, sent
    return "plaintext-sensitive" in rows[0]["tags"], replay(sent, f"storage_writes_{platform}", "STORAGE-01", platform).status


@node_only
@pytest.mark.parametrize("platform", ["android", "ios"])
def test_the_key_of_a_string_set_may_be_plural(tmp_path, device, platform):
    """집합의 키는 복수형인데 단수형 이름만 알아 cookies·access_tokens 를 놓치고, card_types·auth_methods 의 유형 이름을 비밀로 보던 결함."""
    assert {k: stored_set(tmp_path, platform, k, v) for k, v in STORED_SETS.items()} == {k: (True, "fail") for k in STORED_SETS}
    assert {k: stored_set(tmp_path, platform, k, v) for k, v in HARMLESS_SETS.items()} == {k: (False, "review") for k in HARMLESS_SETS}
    assert {k: stored_set(tmp_path, platform, k, v) for k, v in UNSURE_SETS.items()} == {k: (False, "review") for k in UNSURE_SETS}


@node_only
def test_a_card_name_without_digits_is_not_a_card_secret(tmp_path, device):
    calls = [{"hook": f"{EDITOR}.putString", "args": list(pair)} for pair in (("my_card", "신한카드"), ("card_benefit", "discount"), ("card_code", "4829"), ("card_token", "demo-token"))]
    rows, _full = both_modes(tmp_path, "storage_writes_android", calls)
    assert ["plaintext-sensitive" in m["tags"] for m in rows] == [False, False, True, False]      # card_token 은 자격증명이 아닌 토큰의 이름이다 (adb._OTHER_TOKENS)


# ---------------------------------------------------------------------------- 로그 폭주

def log_rows(tmp_path: Path, script: str, lines: list[str], mask: str = "off", rate: int = 50) -> list[dict]:
    """같은 시각에 이어진 로그 줄의 증적 (Android 는 Log.d, iOS 는 표준 출력 puts)."""
    if script == "logging_android":
        calls = [{"hook": "android.util.Log.d", "args": ["Demo", line]} for line in lines]
        return events(run_with_stubs(tmp_path, script, calls, mask=mask, params={"rate": rate}))
    run = "__run(function () { %s.forEach(function (t) { __c(\"puts\", [__cstr(t)], 0); }); });" % json.dumps(lines, ensure_ascii=False)
    spec = {"cfg": "return { nullExports: { __stdoutp: true, __stderrp: true } };", "run": run, "params": {"rate": rate}}
    return events(ios.run_in_node(tmp_path, script, spec, mask))


@node_only
@pytest.mark.parametrize("mask", ["off", "full"])
@pytest.mark.parametrize("script", ["logging_android", "logging_ios"])
def test_a_sensitive_line_survives_a_log_flood_and_only_real_drops_are_counted(tmp_path, device, script, mask):
    """모든 줄이 한 버킷을 쓰고 검사 전에 버려, 프레임워크 로그가 몰리는 동안의 비밀번호 줄이 사라지던 결함."""
    flood = [f"frame {i} drawn" for i in range(60)]
    rows = log_rows(tmp_path, script, [*flood, f"login password={PASSWORD}", "frame done", INSERT], mask)
    assert len(rows) == 52 and [m["tags"] for m in rows[:50]] == [["log"]] * 50
    assert [m["tags"] for m in rows[50:]] == [["log", "sensitive"]] * 2 and [m.get("dropped") for m in rows[50:]] == [10, 1]
    assert (PASSWORD in text_of(rows)) == (mask == "off")


@node_only
def test_the_flood_limits_still_hold_for_sensitive_and_unchecked_lines(tmp_path, device):
    """민감한 줄의 버킷과 검사 횟수에도 상한이 있다: 앱 스레드에서 도는 비용이 로그 양에 비례하지 않는다."""
    secret = f"login password={PASSWORD}"
    rows = log_rows(tmp_path, "logging_android", [secret] * 80, rate=20)
    assert len(rows) == 40 and all("sensitive" in m["tags"] for m in rows)
    assert len(log_rows(tmp_path, "logging_android", ["frame"] * 230 + [secret], rate=20)) == 20       # 보통 20건 + 검사 200건 뒤에는 검사 없이 폐기
    assert len(log_rows(tmp_path, "logging_android", ["frame"] * 210 + [secret], rate=20)) == 21


@node_only
def test_the_native_log_call_uses_the_same_limits_and_masking(tmp_path, device):
    def native(text: str) -> dict:
        return {"hook": "libc:__android_log_print", "args": [4, "Demo", text]}
    calls = [native("frame") for _ in range(60)] + [native(f"login password={PASSWORD}"), native(INSERT)]
    off, full = both_modes(tmp_path, "logging_android", calls)
    assert len(off) == 52 and [m["tags"] for m in off[50:]] == [["log", "sensitive"]] * 2 and [m.get("dropped") for m in off[50:]] == [10, None]
    assert text_of(off).count(PASSWORD) == 2 and PASSWORD not in text_of(full)


@node_only
def test_judging_a_long_unbroken_line_does_not_stall_the_caller(tmp_path, device):
    """구분자 없는 긴 줄(base64 본문)에서 이메일 규칙의 시간이 길이의 제곱으로 늘어 앱 스레드를 멈추던 결함. 뒤쪽의 비밀번호는 그대로 찾는다."""
    started = time.monotonic()
    lines = [{"__long__": ["A", 400_000]}, {"__long__": ["B", 200_000, f" password={PASSWORD}"]}]
    rows = events(run_with_stubs(tmp_path, "logging_android", [{"hook": "android.util.Log.d", "args": ["Demo", line]} for line in lines]))
    stored = events(run_with_stubs(tmp_path, "storage_writes_android", [{"hook": f"{EDITOR}.putString", "args": ["cache", {"__long__": ["C", 400_000]}]}]))
    assert [m["tags"] for m in rows] == [["log"], ["log", "sensitive"]] and stored[0]["tags"] == ["prefs-write", "plaintext"]
    assert time.monotonic() - started < 15


CRAFTED = {      # 8 KB 안에서 문장의 앞부분을 되풀이해 같은 글을 여러 번 읽게 만드는 줄
    "주석의 시작": "insert --", "닫히지 않은 주석": "insert into /*", "닫히지 않은 따옴표": "insert into '", "열린 괄호": "insert into t(password", "값 묶음": "insert into t(password)values(", "공백": "insert   ",
}


@node_only
def test_crafted_statements_do_not_stall_the_caller(tmp_path, device):
    """'insert --' 를 되풀이한 8 KB 한 줄이 QuickJS 에서 87 ms 걸려 앱 스레드를 멈추던 결함 (주석의 길이에 상한이 없었다). 이전 코드는 그 줄에서 9초를 넘긴다."""
    calls = [{"hook": "android.util.Log.d", "args": ["Demo", {"__long__": [unit, 8192 // len(unit)]}], "repeat": 1500 if unit == "insert --" else 100} for unit in CRAFTED.values()]
    started = time.monotonic()
    rows = events(run_with_stubs(tmp_path, "logging_android", calls, params={"rate": 5000}))
    assert len(rows) == 1500 + 100 * (len(calls) - 1) and not any("sensitive" in m["tags"] for m in rows)
    assert time.monotonic() - started < 6


PAIR_LINES = {      # 되풀이하는 글, 횟수
    "JWT 의 시작": ("eyJ", 15_000), "이름": ("password=", 2_000), "쿠키 뒤의 괄호": ("cookie=" + ")" * 4_090 + "\n", 4), "닫히지 않은 따옴표": ('password="\\', 1_600), "배열": ("password=[", 1_600), "구분자": (":", 16_000),
}


@node_only
@pytest.mark.parametrize("script", LOG_SCRIPTS)
def test_repeated_names_and_token_starts_do_not_stall_the_caller(tmp_path, device, script):
    """eyJ 를 되풀이한 32 KB 한 줄이 QuickJS 에서 1.2초 걸리던 결함 (시작마다 줄 끝까지 훑었다). 이름=값 을 읽는 부분도 길이에 비례해야 한다."""
    for name, (unit, count) in PAIR_LINES.items():
        started = time.monotonic()
        if script == "logging_android":
            rows = events(run_with_stubs(tmp_path, script, [{"hook": "android.util.Log.d", "args": ["Demo", {"__long__": [unit, count]}], "repeat": 40}], params={"rate": 5000}))
        else:
            rows = log_rows(tmp_path, script, [unit * count] * 40, rate=5000)
        assert len(rows) == 40 and time.monotonic() - started < 6, name


@node_only
@pytest.mark.parametrize("script", LOG_SCRIPTS)
def test_a_value_judged_by_its_name_is_hidden_when_masked(tmp_path, device, script):
    """표시 규칙(SECRET_PAIR_RX)이 모르는 이름 userPw·ACNT_NO·비번 의 값을 민감으로 표시하고도 원문을 보여 주면 마스킹 설정이 지켜지지 않는다."""
    lines = [("LoginRequest(id=hong, userPw=Hong!234)", "Hong!234"), ('{"ACNT_NO":"110-123-456789"}', "110-123-456789"), ("비번: Hong!234", "Hong!234"), ("password\u3000: 'Hong!234'", "Hong!234"),
             ("Cookie: lang=ko; JSESSIONID=8f14e45fceea167a5a36dedd4bea2543", "8f14e45fceea167a5a36dedd4bea2543"), ('{"userPw":["old1234!","new5678!"],"page":"3"}', "new5678!")]
    off, full = (log_rows(tmp_path, script, [line for line, _raw in lines], mask) for mask in ("off", "full"))
    assert [m["tags"] for m in off] == [m["tags"] for m in full] == [["log", "sensitive"]] * len(lines)
    for (_line, raw), shown, hidden in zip(lines, off, full):
        assert raw in text_of([shown]) and raw not in text_of([hidden]) and "<masked:" in text_of([hidden]), (raw, hidden["args"])
    assert "page" in text_of(full[-1:]) and "old1234!" not in text_of(full)


MASK_SAMPLES = ["Bearer abcdef0123456789ghij", JWT_DEMO, "4111-1111-1111-1111", "주민등록번호 900101-1234567", "user_phone=010-1234-5678", "someone@demo.test"]


@node_only
def test_every_display_masking_rule_is_still_judged_without_the_slow_e_mail_rule(tmp_path, device):
    """로그·저장 판정은 표시 마스킹 규칙을 직접 부르지 않는다. 규칙이 추가되면 이 시험이 알린다 (이메일은 로그에서 검토 후보)."""
    prelude = source_of("_prelude")
    rules = prelude[prelude.index("  _maskRules: ["):]
    assert rules[:rules.index("\n  ],")].count("{ rx: ") == len(MASK_SAMPLES)
    lines = [f"value {sample} end" for sample in MASK_SAMPLES]
    for script in ("logging_android", "logging_ios"):
        assert [m["tags"] for m in log_rows(tmp_path, script, lines)] == [["log", "sensitive"]] * 5 + [["log", "pii-candidate"]], script
    stored = events(run_with_stubs(tmp_path, "storage_writes_android", [{"hook": f"{EDITOR}.putString", "args": ["note", line]} for line in lines]))
    assert all("plaintext-sensitive" in m["tags"] for m in stored) and len(stored) == 6


# ---------------------------------------------------------------------------- 상세 로그의 호출자

LOG_D = "at android.util.Log.d(Native Method)"
PRINT = ["at android.util.Log.println(Native Method)", "at com.android.internal.os.AndroidPrintStream.log(AndroidPrintStream.java:48)",
         "at com.android.internal.os.LoggingPrintStream.println(LoggingPrintStream.java:180)"]
APP = "at com.example.demoapp.Store.save(Store.java:7)"
VERBOSE_CALLERS = [      # (태그, 스택)
    ("verbose-platform", [LOG_D, "at com.android.internal.jank.InteractionJankMonitor.begin(InteractionJankMonitor.java:300)", APP]),
    ("verbose-platform", [LOG_D, "at android.webkit.WebViewFactory.getProvider(WebViewFactory.java:260)", APP]),
    ("verbose-platform", [LOG_D, "at org.chromium.base.Log.i(chromium-SystemWebViewGoogle6432.aab-stable-815410703:7)", APP]),
    ("verbose-platform", [LOG_D, "at WV.rh2.b(chromium-SystemWebViewGoogle6432.aab-stable-815410703:14)", APP]),
    ("verbose-platform", [LOG_D, "at androidx.core.os.A.b(chromium-SystemWebViewGoogle6432.aab-stable-815410703:14)", APP]),
    ("verbose", [LOG_D, APP, "at android.app.Activity.performCreate(Activity.java:9000)"]),
    ("verbose", [*PRINT, APP]),
    ("verbose", [*PRINT, "at android.database.DatabaseUtils.dumpCurrentRow(DatabaseUtils.java:600)", "at android.database.DatabaseUtils.dumpCursor(DatabaseUtils.java:530)", APP]),      # 앱이 시킨 출력
    ("verbose", ["at android.util.Log.println(Native Method)", "at android.util.LogPrinter.println(LogPrinter.java:77)", APP]),
    ("verbose-platform", ["at android.util.Log.println(Native Method)", "at android.util.LogPrinter.println(LogPrinter.java:77)", "at android.os.Looper.loopOnce(Looper.java:180)", APP]),
    ("verbose", [*PRINT, "at kotlin.io.ConsoleKt.println(Console.kt:53)", APP]),
    ("verbose", [LOG_D, "at timber.log.Timber$DebugTree.log(Timber.kt:300)", "at timber.log.Timber$Forest.d(Timber.kt:100)", APP]),
    ("verbose", ["at java.io.PrintStream.println(PrintStream.java:900)", "at java.util.Properties.list(Properties.java:1000)", APP]),
    ("verbose", [LOG_D, "at java.lang.reflect.Method.invoke(Native Method)", APP]),
    ("verbose", [LOG_D, "at okhttp3.internal.platform.AndroidLog.log(AndroidLog.kt:60)", "at android.os.Handler.dispatchMessage(Handler.java:100)"]),
    ("verbose", [LOG_D, "at androidx.work.Logger.debug(Logger.java:100)", "at android.os.Handler.dispatchMessage(Handler.java:100)"]),
    ("verbose", [LOG_D, "at com.android.volley.VolleyLog.d(VolleyLog.java:60)", "at android.os.Handler.dispatchMessage(Handler.java:100)"]),
    ("verbose", [LOG_D, "at org.chromium.base.Log.i(Log.java:100)", "at org.chromium.net.impl.CronetLibraryLoader.ensureInitialized(CronetLibraryLoader.java:90)"]),
    ("verbose", []),
    ("verbose", [LOG_D, "at java.lang.Thread.run(Thread.java:1012)"]),
    ("verbose", ["0x7f1234 libart.so!art_quick_generic_jni_trampoline+0x94"]),
]


@node_only
def test_verbose_logs_of_the_platform_and_the_system_webview_have_their_own_tag(tmp_path, device):
    """앱의 운영 빌드에서 없앨 수 없는 플랫폼 로그를 상세 로그로 세던 결함. 호출자를 모르거나 앱·앱에 포함된 라이브러리이면 그대로 센다."""
    calls = [{"hook": "android.util.Log.d", "args": ["T", "Loading version 143.0.7499 from /data/user/0/x"], "bt": frames} for _tag, frames in VERBOSE_CALLERS]
    rows = events(run_with_stubs(tmp_path, "logging_android", calls, mask="off"))
    assert [m["tags"] for m in rows] == [["log", tag] for tag, _frames in VERBOSE_CALLERS], [(m["tags"], f) for m, (_t, f) in zip(rows, VERBOSE_CALLERS)]
    assert all(m["items"] == (["STORAGE-07"] if "verbose-platform" in m["tags"] else []) for m in rows)
    assert rows[0]["backtrace"][0].startswith("at com.android.internal.jank.") and all(rows[i]["backtrace"][0] == APP for i in (6, 7, 8))     # 중계 프레임 뒤의 호출자부터 적는다


@node_only
def test_platform_callers_never_lower_a_sensitive_a_print_stack_trace_or_a_native_line(tmp_path, device):
    webview = VERBOSE_CALLERS[2][1]
    own = [LOG_D, "at com.android.keepdemo.App.onCreate(App.java:5)"]
    calls = [{"hook": "libc:__android_log_print", "args": [4, "chromium", "[INFO:CONSOLE(1)] version 1.2.3"], "bt": webview},
             {"hook": "android.util.Log.d", "args": ["T", f"debug password={PASSWORD}"], "bt": webview},
             {"hook": "java.lang.Throwable.printStackTrace", "self": {"toString": "java.lang.Exception: x"}, "bt": ["at java.lang.Throwable.printStackTrace(Native Method)", *webview[1:]]},
             {"hook": "android.util.Log.d", "args": ["T", "version 1.2.3"], "bt": webview}, {"hook": "android.util.Log.d", "args": ["T", "version 1.2.3"], "bt": own}]
    rows = events(run_with_stubs(tmp_path, "logging_android", calls, mask="off", package="com.android.keepdemo"))
    assert [m["tags"] for m in rows] == [["log", "verbose"], ["log", "sensitive", "verbose"], ["log", "verbose"], ["log", "verbose-platform"], ["log", "verbose"]]


@node_only
def test_the_caller_of_a_verbose_line_is_looked_up_only_after_the_rate_limit(tmp_path, device, monkeypatch):
    monkeypatch.setattr(android, "NODE_HARNESS", android.NODE_HARNESS.replace(
        "xr.bt = function () { return btFrames.slice(); };", "let looked = 0; xr.bt = function () { looked++; return btFrames.slice(); };").replace(
        "process.stdout.write(JSON.stringify(sent));\n", "process.stdout.write(JSON.stringify([{ looked: looked }].concat(sent)));\n"))
    calls = [{"hook": "android.util.Log.d", "args": ["T", "version 1.2.3"], "bt": VERBOSE_CALLERS[0][1], "repeat": 500}]
    sent = run_with_stubs(tmp_path, "logging_android", calls, params={"rate": 20})
    assert sent[0] == {"looked": 20} and [tags for _a, _g, tags in evidence_of(sent)] == [["log", "verbose-platform"]] * 20
