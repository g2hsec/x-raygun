"""로그에 적힌 비밀값(INSERT·REPLACE 문의 컬럼과 값, 이름=값)의 판단이 Python 과 후킹 스크립트에서 같은지 확인한다.

logcat·시스템 로그 점검(checks/adb.py)과 로그 후킹(logging_android.js, logging_ios.js)은 같은 항목(STORAGE-07)의 취약 근거이다. 같은 문장을 한쪽만 비밀값으로 보면
행마다 판정이 갈리므로, tests/fixtures/sql_secrets.yaml 의 모든 항목을 양쪽에 넣어 비교한다. 규칙을 고치면 그 파일에 항목을 더한다.
"""
from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest
import yaml

from tests.test_builtin_scripts_android import node_only, run_with_stubs, source_of
from tests.test_phone_recheck_scripts_a import LOG_SCRIPTS, account, device, events, log_rows  # noqa: F401 (device 는 픽스처)
from xraygun.checks import adb
from xraygun.checks import android_storage as storage
from xraygun.checks.ios_dynamic import scan_syslog_sensitive

CORPUS = yaml.safe_load((ROOT / "tests" / "fixtures" / "sql_secrets.yaml").read_text(encoding="utf-8"))
ENTRIES = [(group, account(column, value), secret) for group, rows in CORPUS["values"].items() for column, value, secret in rows]
ENTRIES += [(group, sql, secret) for group, rows in CORPUS["statements"].items() for sql, secret in rows]
# 읽는 길이의 끝에 걸린 행: 쉼표로 끝난 앞의 값은 쓰고 잘린 값은 쓰지 않는다
ENTRIES += [("long_rows", f"INSERT INTO members (id, password, photo) VALUES (12, 'Pass1234!', '{'a' * 9000}')", True),
            ("long_rows", f"INSERT INTO members (id, memo, password) VALUES (12, '{'가' * 200}', 'Pass1234!')", True),
            ("long_rows", f"INSERT INTO members (id, password) VALUES (12, '{'a' * 9000}')", False)]
# 문장마다 그 시작부터 8192자를 읽고, 이름=값 은 줄의 어디에 있어도 읽는다. logging_ios 는 앞 1024자만 읽어 아래의 비밀값을 놓쳤다
ENTRIES += [("long_lines", f"{'text ' * 300}password=Pass1234!", True), ("long_lines", f"INSERT INTO photos (id, image, password) VALUES (1, '{'Ab3/' * 400}', 'Pass1234!')", True),
            ("long_lines", "INSERT INTO members (id, password) VALUES " + ", ".join(f"({i}, 'x')" for i in range(120)) + ", (121, 'Pass1234!')", True),
            ("long_lines", f"{'text ' * 1800}INSERT INTO members (id, password) VALUES (12, 'Pass1234!')", True),
            ("long_lines", f"INSERT INTO photos (id, image) VALUES (1, '{'n' * 7000}'); INSERT INTO members (id, memo, password) VALUES (12, '{'n' * 3000}', 'Pass1234!')", True),
            ("long_lines", f"INSERT INTO members (id, memo, password) VALUES (12, '{'n' * 8200}', 'Pass1234!')", False),
            ("long_lines", f"{'text ' * 1640}INSERT INTO members (id, password)\nVALUES (12, 'Pass1234!')", True)]          # 여러 줄이어도 줄의 첫머리가 아니라 문장이 시작한 곳부터 센다


RANDOM = "h7Jk2Lm9Np4Qr6St8Uv0Wx2Yz4Ab6Cd8Ef0Gh2Ij"
# 취약은 아니지만 사람이 확인할 문장과 그 까닭
UNSURE = [*((account(column, RANDOM), storage.KIND_NOTE) for column in ("token", "user_token", "usertoken", "TKN", "ZTOKEN", "SESSION_ID", "sessionId", "SESS_ID", "토큰")), (account("SESSION_ID", "b1946ac9-2492-4d23-8a3f-9c1b2d3e4f50"), storage.SESSION_NOTE),
          *((text, storage.KIND_NOTE) for text in (f"token={RANDOM}", f"Got token: {RANDOM}", f"usertoken={RANDOM}", f"UPDATE auth SET token='{RANDOM}' WHERE id=1")), ("charged 4111111111111111 ok", adb.CARD_ALONE)]


def parts(texts: list[str]) -> list[list[str]]:
    """명령줄 길이의 상한(Windows 32767자)과 초당 상한을 넘지 않게 나눈 묶음."""
    out, size = [[]], 0
    for text in texts:
        length = len(json.dumps(text)) + 80
        if out[-1] and (size + length > 20_000 or len(out[-1]) >= 120):
            out, size = [*out, []], 0
        out[-1].append(text)
        size += length
    return out


@node_only
def test_python_and_both_logging_scripts_judge_every_statement_alike(tmp_path, device):  # noqa: F811
    texts = [sql for _group, sql, _secret in ENTRIES]
    assert len(set(texts)) == len(texts) > 500 and {type(secret) for _group, _sql, secret in ENTRIES} == {bool}
    answers = {"scan_sensitive": [bool(adb.scan_sensitive(t)) for t in texts], "scan_syslog_sensitive": [bool(scan_syslog_sensitive(t.split("\n"))[0]) for t in texts]}
    for script in LOG_SCRIPTS:
        rows = [m for part in parts(texts) for m in log_rows(tmp_path, script, part, rate=200)]
        assert len(rows) == len(texts), script
        answers[script] = ["sensitive" in m["tags"] for m in rows]
    wrong = [f"{'비밀값' if secret else '무해'}인데 {' '.join(name for name, found in answers.items() if found[i] != secret)} 의 답이 다름 [{group}] {sql[:200]}"
             for i, (group, sql, secret) in enumerate(ENTRIES) if any(found[i] != secret for found in answers.values())]
    assert wrong == [], f"{len(wrong)}건\n" + "\n".join(wrong)


@node_only
def test_a_value_that_does_not_say_its_use_is_left_to_check_with_the_same_reason(tmp_path, device):  # noqa: F811
    texts = [text for text, _note in UNSURE]
    assert [(text, adb.scan_sensitive(text), adb.alike_lines([text], [])) for text in texts] == [(text, [], [f"[{note}] {text}"]) for text, note in UNSURE]
    for script in LOG_SCRIPTS:
        rows = log_rows(tmp_path, script, texts, rate=200)
        assert [("sensitive" in m["tags"], m["args"][-1]) for m in rows] == [(False, note) for _text, note in UNSURE], script


def test_the_word_lists_of_the_rule_are_the_same_in_both_languages():
    """자료에 없는 낱말이 한쪽에만 더해져도 알 수 있게 낱말 목록과 번호를 담는 이름을 직접 비교한다."""
    python = {name: set(getattr(module, name)) for module in (storage, adb) for name in dir(module) if isinstance(getattr(module, name), (set, frozenset))}
    python |= {f"_{base.upper()}_PAIRS": set(words) | {"session"} for base, words in adb._STRONG_PAIRS.items()}
    source = source_of("logging_android")
    lists: dict[str, set[str]] = {}
    for name, texts, more in re.findall(r'\b([A-Z0-9_]+) = wordSet\(("[^"]*"(?: \+\s*"[^"]*")*)(?:, ([A-Z_]+))?\)', source):
        lists[name] = set("".join(re.findall(r'"([^"]*)"', texts)).split()) | lists.get(more, set())
    assert len(lists) == source.count(" = wordSet(") >= 17
    assert {name: words ^ python[f"_{name}"] for name, words in lists.items() if words != python[f"_{name}"] - {""}} == {}
    spelled = source[source.index("const SPELLED = new Map(Object.entries("):]
    assert json.loads(spelled[spelled.index("{"):spelled.index("}") + 1]) == adb._SPELLED
    numbers = source[source.index("const SQL_NUMBERS = {"):]
    assert set(re.findall(r'"([^"]+)": ', numbers[:numbers.index("};")])) == set(adb._SQL_NUMBERS)


# (태그, 메시지, 비밀값인지): Log.d("password", 값) 은 이름이 태그에 있다. Password 같은 태그는 클래스 이름일 수 있다
TAGGED = [("password", "Sunny!2041", True), ("userPassword", "Sunny!2041", True), ("Password", "Sunny!2041", True), ("비밀번호", "Sunny!2041", True), ("accessToken", "k3J9xQ2mV7bT5nR8", True),
          ("Authorization", "Basic ZGVtbzpTdW5ueSEyMDQx", True), ("API_KEY", "Ab3dE6gH9jK2mN5p", True), ("password", "id=3\nSunny!2041", True),
          ("Password", "onCreate", False), ("Password", "attempt2", False), ("password", "null", False), ("password", "changed", False), ("password", "login ok 3", False), ("Password", "java.lang.NullPointerException", False),
          ("PasswordActivity", "opened 3 items", False), ("password", "getToken()", False), ("password", "count=3!", False), ("Demo", "Sunny!2041", False)]


@node_only
def test_a_value_logged_under_a_secret_tag_is_found_in_logcat_and_in_the_hook(tmp_path, device):  # noqa: F811
    lines = ["\n".join(f"12-28 10:00:00.123  1234  1234 D {tag}: {part}" for part in text.split("\n")) for tag, text, _secret in TAGGED]
    assert [bool(adb.scan_sensitive(line)) for line in lines] == [secret for _tag, _text, secret in TAGGED]
    for hook, first in (("android.util.Log.d", []), ("libc:__android_log_print", [4])):
        calls = [{"hook": hook, "args": [*first, tag, text]} for tag, text, _secret in TAGGED]
        off, full = (events(run_with_stubs(tmp_path, "logging_android", calls, mask=mask)) for mask in ("off", "full"))
        assert ["sensitive" in m["tags"] for m in off] == ["sensitive" in m["tags"] for m in full] == [secret for _tag, _text, secret in TAGGED], hook
        for (_tag, text, secret), shown, hidden in zip(TAGGED, off, full):
            assert not secret or text in shown["args"] and text not in json.dumps(hidden["args"], ensure_ascii=False), (hook, text)


@node_only
@pytest.mark.parametrize("script", LOG_SCRIPTS)
def test_masked_modes_hide_the_value_and_leave_the_rest_of_the_line(tmp_path, device, script):  # noqa: F811
    """바깥 값과 안쪽 값을 모두 찾은 쿠키, 배열 안의 객체, 문장의 따옴표 뒤에 이어진 이름=값 에서 값이 남거나 엉뚱한 곳을 가리던 결함."""
    secrets = {"Cookie: access_token=Zx9kQ2mPz7vRt4wLs8nYb; remember_web=q7r2m9x4k1z8w3v6; Path=/": ("Zx9kQ2mPz7vRt4wLs8nYb", "q7r2m9x4k1z8w3v6"), '{"credentials":[{"login":"kim77@x","password":"Pass1234!","code":"7"}]}': ("Pass1234!",),
               "INSERT INTO logs (id) VALUES (7); can't save password='Zx9-pass77'": ("Zx9-pass77",), 'password: Optional("Pass1234!")': ("Pass1234!",), '{"body":"{\\"password\\":\\"Pass1234!\\"}"}': ("Pass1234!",),
               "password=[S, u, n, n, y, !, 2]": ("S, u, n",)}
    rows = log_rows(tmp_path, script, list(secrets), "full")
    assert len(rows) == len(secrets)
    for (line, values), row in zip(secrets.items(), rows):
        shown = json.dumps(row["args"], ensure_ascii=False)
        assert "sensitive" in row["tags"] and "<masked:" in shown and not any(value in shown for value in values), (line, shown)
    assert "kim77@x" in json.dumps(rows[1]["args"])


@node_only
def test_the_ios_hook_says_how_much_of_a_long_line_it_did_not_read(tmp_path):
    """앞 16384자만 읽는다. 뒤에 적힌 비밀값은 찾지 못하므로 읽지 않은 길이를 증적에 남긴다."""
    long, short = log_rows(tmp_path, "logging_ios", ["n" * 20_000 + " password=Pass1234!", "frame done"])
    assert "sensitive" not in long["tags"] and any("확인하지 않은 뒷부분" in str(arg) for arg in long["args"])
    assert not any("확인하지 않은" in str(arg) for arg in short["args"])


@pytest.mark.parametrize("unit", ["{0}pwd:[", '{{"password":[{{"a":"***"}}]}},', "{0}pwd:[***{0}{0}{0},", "password: Optional(", "password=a.b#c$", "password=K&"])
def test_a_line_that_repeats_unfinished_values_is_read_in_bounded_time(unit):
    """배열을 열기만 하고 닫지 않은 이름을 되풀이한 64KB 한 줄에 몇 초가 걸리던 결함. 앱이 적은 글로 점검이 멈추지 않아야 한다."""
    names = ("".join(chr(97 + number // 26 ** place % 26) for place in range(4)) for number in range(65536))
    line, size = [], 0
    while size < 65536:
        line.append(unit.format(next(names)))
        size += len(line[-1])
    started = time.perf_counter()
    adb.scan_sensitive("".join(line))
    assert time.perf_counter() - started < 3
