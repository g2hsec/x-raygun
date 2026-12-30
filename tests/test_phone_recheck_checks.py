"""실기기 재점검에서 나온 지적의 회귀 시험: 저장소·로그·화면 창 점검과 체크리스트 행의 문구.

지적마다 고친 동작과, 문제없는 입력의 판정이 그대로인 것을 함께 고정한다. 모든 자료는 시험용으로 지어낸 값이다.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest
import yaml

from tests.fakes import FakeHooksService
from tests.test_android_checks import CursorAdb, FakeAdb, PKG, android_target
from tests.test_android_checks import make_ctx as android_ctx
from tests.test_android_checks import run as run_android
from tests.test_android_storage import BENIGN, Device, make_db, prefs_xml, run, text_of
from tests.test_checklist_patterns import errors_for
from tests.test_ios_checks import StubIos, make_clean_app, target_for
from tests.test_ios_checks import run as run_ios
from scripts import validate_checklist as vc
from xraygun.checks import CheckContext, get_check
from xraygun.checks import android_storage as storage
from xraygun.checks.adb import AdbError, alike_lines, scan_sensitive
from xraygun.checks.base import is_support_only
from xraygun.checks.ios_dynamic import scan_syslog_sensitive
from xraygun.models import CheckItem, Target

CHECKLIST = yaml.safe_load((ROOT / "xraygun" / "checklists" / "mobile_masvs_ko.yaml").read_text(encoding="utf-8"))
ITEMS = {i["id"]: i for i in CHECKLIST["items"]}
SQL_CORPUS = yaml.safe_load((ROOT / "tests" / "fixtures" / "sql_secrets.yaml").read_text(encoding="utf-8"))      # 로그 후킹 스크립트와 함께 쓰는 자료 (test_sql_secret_parity.py)


def spec(item: str, check: str) -> dict:
    return next(c.get("params") or {} for c in ITEMS[item]["checks"] if c["name"] == check)


# ---------------------------------------------------------------------------- 문장으로 적은 자격증명

def named(text: str, name: str = "files/note.txt") -> list[tuple[str, str]]:
    judge = storage.Judge(storage.compile_rules(None), name)
    judge.lines(text)
    return [(f["level"], f["text"]) for f in judge.findings.values()]


@pytest.mark.parametrize("text, shown", [
    ("Username is test_user01\nPassword is TestPass1234\n", "Password is TestPass1234"),
    ("Username - test_user01 Password -TestPass1234", "Password -TestPass1234"),
    ("password - 'TestPass1234'.", "password - 'TestPass1234'."),
    ("passcode is: abcd1234", "passcode is: abcd1234"),
    ("PWD – P@ssw0rd.1", "PWD – P@ssw0rd.1"),
    ("비밀번호는 TestPass1234 로 저장", "비밀번호는 TestPass1234"),
    ("password is password123", "password is password123"),
    ("password is code1234", "password is code1234"),
    ("Updated password - NewPass123", "password - NewPass123"),
    ("Login failed: password - TestPass1234", "password - TestPass1234"),
    ("pw is TestPass1234", "pw is TestPass1234"),
    ("암호는 TestPass1234 로 저장", "암호는 TestPass1234"),
    # 임시로 발급한 비밀번호와 잘못 입력한 비밀번호
    ("Reset password - Temp1234!", "password - Temp1234!"), ("Wrong password - Kim2024!pw", "password - Kim2024!pw"), ("Wrong password - P@ssw0rd1", "password - P@ssw0rd1"),
    ("잘못된 비밀번호 - Kim2024!pw", "비밀번호 - Kim2024!pw"), ("Change password - NewPass1", "password - NewPass1"), ("Forgot password - Temp9876", "password - Temp9876"),
    ("Expired password - qwer1234!", "password - qwer1234!"),
    # 규칙의 설명이 아니라 저장했다는 기록
    ("비밀번호는 test1234 형태로 저장", "비밀번호는 test1234"), ("비밀번호는 abc12345 처럼 저장됨", "비밀번호는 abc12345"), ("비밀번호는 abc12345 와 같은 값으로 저장되었음", "비밀번호는 abc12345"),
])
def test_sentence_credentials_are_reported_for_review(text, shown):
    """이름과 값을 문장으로 적은 파일도 비밀번호의 평문 저장이다. 안내 문구와 구별할 확실한 근거가 없으므로 확인필요까지만 올린다."""
    assert named(text) == [("review", f"민감 키: files/note.txt: {shown}")]


HARMLESS = [
    "password is required", "password is incorrect", "Password - Forgot?", "password-reset", "password-reset-v2", "Password is 8-20 characters",
    "password is 8to20 chars", "pin - 2 attempts", "password is ********", "password is null", "password -h host1", "Password - minimum8",
    "the password is SHA256 hashed on the server", "| password | varchar(255) | NOT NULL |", "java.lang.String password -> passwordV2",
    "Password - OAuth2 only", "password is ${pwd1}", "password is %1$s", "Forgot password - JIRA-1234", "password is PBKDF2WithHmacSHA256",
    "password - 128bit", "비밀번호는 8자리 이상", "password -> TestPass1234", "password is getPassword1()", "password is AES-256 encrypted",
    "reset password - Step1of3", "password - 2024-01-01T10:00", "password is base64 encoded", "pwd - v2.3.1",
    "password is <masked:12>",
    # 오류·접수 번호·상태 줄
    "10:00:01 login failed: Wrong password - HTTP/1.1 401", "Reset password - ticket#12345", "wrong password - user1234", "잘못된 비밀번호 - user1234",
    "password - ERR_1234", "password - status401", "password - CVE-2024-12345", "Invalid login password - user1234",
    "Reset password - Ticket12345", "Wrong password - Error1234", "Invalid password - UserId1234", "Reset password - INC0012345", "Reset password - requestId:8f3a2b1c",
    "Reset password - 1a2b3c4d-1111-2222-3333-444455556666", "Wrong password - K****24a", "Change password - reset_password_v2",
    # 해시·암호문
    "stored password is $2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", "password is 5f4dcc3b5aa765d61d8327deb882cf99",
    "password is $argon2id$v=19$m=65536$abcdefgh$1234567890", "password is ENC(abcd1234)",
    # 규칙·예시 문구
    "비밀번호는 [a-zA-Z0-9]{8,20} 형식", "비밀번호는 abc123 같은 쉬운 값 금지", "password is [A-Z]3x", "비밀번호는 abc1234 형식으로 설정하세요", "비밀번호는 abc1234 형식으로 설정",
    "비밀번호는 abc1234 형태로 저장 금지", "비밀번호는 abc12345 처럼 저장하면 안 됨", "비밀번호는 abc12345 같은 값으로 변경하지 마세요",
    # 이름의 일부만 같은 낱말
    "cpw is TestPass1234", "공용암호는 TestPass1234", "pw - AES128", "암호는 SEED128 사용",
]


@pytest.mark.parametrize("text", HARMLESS)
def test_sentences_about_passwords_are_not_credentials(text):
    assert named(text) == []


def test_sentence_credentials_reach_the_row_and_harmless_text_keeps_the_verdict():
    settings = prefs_xml(*[f'<string name="k{i}">value {i}</string>' for i in range(12)])
    clean = run("adb.prefs_plaintext", Device({"shared_prefs/ui.xml": settings, "files/help.txt": "\n".join(HARMLESS)}))
    assert clean.status == "pass", (clean.summary, clean.evidence)
    res = run("adb.prefs_plaintext", Device({"shared_prefs/ui.xml": settings, "files/users.txt": "Username is test_user01\nPassword is TestPass1234\n"}))
    assert res.status == "review" and "Password is TestPass1234" in text_of(res) and "민감 추정 키 1건" in res.summary, (res.summary, res.evidence)


def test_sentence_scan_cost_stays_linear():
    started = time.perf_counter()
    named("password " * 100_000)
    named(("password is " + "min1" * 50 + "~\n") * 1_000)
    assert time.perf_counter() - started < 5


# ---------------------------------------------------------------------------- AUTH-08: 로그아웃 뒤의 잔존을 묻는 항목

USERS_DB = make_db("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)",
                   "INSERT INTO users VALUES (1, 'test_user01', 'TestPass1234')")
SAVED_PREFS = prefs_xml('<string name="username">test_user01</string>', '<string name="password">TestPass1234</string>')
TOKEN_PREFS = prefs_xml('<string name="access_token">rt_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1</string>')


@pytest.mark.parametrize("check, files", [
    ("adb.prefs_plaintext", {"shared_prefs/users.xml": SAVED_PREFS}), ("adb.prefs_plaintext", {"shared_prefs/auth.xml": TOKEN_PREFS}),
    ("adb.sqlite_scan", {"databases/app.db": USERS_DB}),
], ids=["prefs password", "prefs token", "sqlite password"])
def test_auth08_does_not_fail_without_a_logout(check, files):
    """저장된 값이 있다는 사실만으로는 세션 종료 뒤의 잔존이 아니다: 도구는 로그아웃을 했는지 모른다. 평문 저장은 STORAGE-01 이 판정한다."""
    res = run(check, Device(files), spec("AUTH-08", check))
    fact, _, step = res.summary.partition(" → ")
    assert res.status == "review" and "로그아웃" in step and "평문 민감" in fact and "직접 노출" not in res.summary, res.summary
    assert "TestPass1234" in text_of(res) or "rt_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1" in text_of(res)       # 증적은 그대로 보인다
    storage01 = run(check, Device(files), spec("STORAGE-01", check))
    assert storage01.status == "fail" and storage01.summary.startswith(fact) and "로그아웃" not in storage01.summary
    assert [e for e in storage01.evidence if e.startswith("민감 키: ")] == [e for e in res.evidence if e.startswith("민감 키: ")]


def test_auth08_other_results_are_unchanged():
    params = spec("AUTH-08", "adb.prefs_plaintext")
    plain = {k: v for k, v in params.items() if k != "fail_as_review"}
    assert set(params) - set(plain) == {"fail_as_review"}
    many = prefs_xml(*[f'<string name="k{i}">value {i}</string>' for i in range(12)])
    for files in ({}, {"shared_prefs/ui.xml": BENIGN}, {"shared_prefs/ui.xml": many}):
        one, other = (run("adb.prefs_plaintext", Device(files), p) for p in (params, plain))
        assert (one.status, one.summary) == (other.status, other.summary) and one.status != "fail"


@pytest.mark.parametrize("value", ["", "  ", 5, True, "저장 → 확인"])
def test_validator_checks_the_review_step_text(value):
    def spec_of(text):
        return {"checks": [{"name": "adb.sqlite_scan", "params": {"fail_as_review": text, "support_only": True}}]}
    assert errors_for(**spec_of("로그아웃 뒤 잔존 여부 수동 확인")) == []
    assert any("fail_as_review" in e for e in errors_for(**spec_of(value)))
    assert any("fail_as_review" in e for e in errors_for(checks=[{"name": "adb.file_permissions", "params": {"fail_as_review": "수동 확인"}}]))


# ---------------------------------------------------------------------------- DB 컬럼 증적의 표본

def test_column_evidence_says_when_the_shown_value_is_one_of_several():
    def rows(*pairs):
        return run("adb.sqlite_scan", Device({"databases/app.db": make_db("CREATE TABLE accounts (label TEXT, pin TEXT, phone TEXT)", rows={"accounts": list(pairs)})}))
    several = text_of(rows(("a", "4821", "010-0000-1234"), ("b", "7702", "010-0000-5678"), ("c", "9135", "010-0000-1234")))
    assert "pin=4821 등 3행" in several and "phone=010-0000-1234 등 3행" in several
    same = text_of(rows(("a", "4821", "010-0000-1234"), ("b", "4821", "010-0000-1234")))
    assert "pin=4821 2행" in same and "phone=010-0000-1234 2행" in same
    assert "pin=4821 1행" in text_of(rows(("a", "4821", "010-0000-1234")))


# ---------------------------------------------------------------------------- adb.flag_secure: 화면에 보이는 창

def window(n: int, name: str, *, secure: bool, visible: bool | None, kind: str = "BASE_APPLICATION") -> str:
    """Android 15 형식의 창 블록 (dumpsys window windows 는 위에 있는 창부터 적고 포커스 줄이 없다)."""
    shown = "" if visible is None else f"    isOnScreen={str(visible).lower()}\n    isVisible={str(visible).lower()}\n"
    return (f"  Window #{n} Window{{{n}a{n}b u0 {name}}}:\n    mDisplayId=0 rootTaskId=1 mSession=Session{{abc 1234:u0a123}}\n    mOwnerUid=10123 package={PKG}\n"
            f"    mAttrs={{(0,0)(fillxfill) sim={{adjust=pan}} ty={kind} fmt=TRANSPARENT\n      fl=LAYOUT_IN_SCREEN {'SECURE ' if secure else ''}SPLIT_TOUCH\n"
            f"      pfl=NO_MOVE_ANIMATION}}\n    mHasSurface={str(bool(visible)).lower()} isReadyForDisplay()={str(bool(visible)).lower()}\n{shown}")


def secure_row(*windows: str, displays: str | Exception = "", params: dict | None = None):
    adb = FakeAdb(shell={"dumpsys window displays": displays, "dumpsys window windows": "WINDOW MANAGER WINDOWS (dumpsys window windows)\n" + "".join(windows)})
    return run_android("adb.flag_secure", android_ctx(android_target(), adb=adb), params)


OPEN, LOCKED = f"{PKG}/{PKG}.OpenActivity", f"{PKG}/{PKG}.LockedActivity"


def test_flag_secure_ignores_windows_behind_the_shown_one():
    """뒤에 쌓인 보호 화면은 지금 보이는 보호되지 않은 화면을 가려 주지 않는다."""
    res = secure_row(window(5, OPEN, secure=False, visible=True), window(4, LOCKED, secure=True, visible=False))
    assert res.status == "review" and (res.data["judged"], res.data["secure"], res.data["insecure"], res.data["hidden"]) == (1, 0, 1, 1), res.summary
    assert any(e.startswith("정보(판정 제외, 화면에 보이지 않음): ") and "LockedActivity" in e and "FLAG_SECURE 설정" in e for e in res.evidence)
    # 보이는 화면이 보호되어 있으면 뒤의 보호되지 않은 화면은 약점이 아니다
    res = secure_row(window(5, LOCKED, secure=True, visible=True), window(4, OPEN, secure=False, visible=False))
    assert res.status == "pass" and is_support_only(res.to_dict()) and res.data["insecure"] == 0 and "현재 화면" in res.summary
    # 나란히 보이는 두 화면(분할 화면)에서는 하나라도 보호되면 캡처가 막힌다
    res = secure_row(window(5, OPEN, secure=False, visible=True), window(4, LOCKED, secure=True, visible=True))
    assert res.status == "pass" and res.data["judged"] == 2 and res.data["hidden"] == 0


def test_flag_secure_judges_the_top_window_when_the_app_is_in_the_background():
    res = secure_row(window(5, OPEN, secure=False, visible=False), window(4, LOCKED, secure=True, visible=False))
    assert res.status == "review" and res.data["judged"] == 1 and res.data["hidden"] == 1 and "맨 위 창으로 판정" in "\n".join(res.evidence)
    res = secure_row(window(5, LOCKED, secure=True, visible=False), window(4, OPEN, secure=False, visible=False))
    assert res.status == "pass" and "전면에 없음" in res.summary and "현재 화면" not in res.summary


def test_flag_secure_keeps_the_verdict_of_dumps_without_visibility_and_of_strict_windows():
    pair = window(5, OPEN, secure=False, visible=None), window(4, LOCKED, secure=True, visible=None)
    res = secure_row(*pair)
    assert res.status == "pass" and res.data["judged"] == 2 and res.data["hidden"] == 0
    hidden = window(5, LOCKED, secure=True, visible=True), window(4, OPEN, secure=False, visible=False)
    res = secure_row(*hidden, params={"strict_windows": True})
    assert res.status == "fail" and res.data["judged"] == 2 and "모든 창 개별 판정" in res.summary


def test_flag_secure_shows_the_focus_from_displays_only_as_evidence():
    """포커스가 보호된 대화 상자에 있어도 판정은 그 뒤에 보이는 화면으로 한다."""
    dialog = window(6, f"{PKG}/{PKG}.LoginDialog", secure=True, visible=True, kind="APPLICATION")
    shown = f"  mCurrentFocus=Window{{77aa u0 com.android.systemui/Shade}}\n  mCurrentFocus=Window{{6a6b u0 {PKG}/{PKG}.LoginDialog}}\n"
    res = secure_row(dialog, window(5, OPEN, secure=False, visible=True), displays=shown)
    assert res.status == "review" and res.evidence[0] == f"현재 포커스: {PKG}/{PKG}.LoginDialog" and res.data["judged"] == 1
    for broken in ("", AdbError("device offline")):
        res = secure_row(window(5, OPEN, secure=False, visible=True), displays=broken)
        assert res.status == "review" and res.evidence[0] == "현재 포커스: ?"


def test_flag_secure_never_shows_a_cut_name_without_a_mark():
    name = f"{PKG}/{PKG}.settings.profile.InputValidationsWebViewURLActivity"
    res = secure_row(window(12, name, secure=False, visible=True), window(11, "x" * 400 + PKG, secure=False, visible=False), window(10, f"{PKG}/" + "A" * 400, secure=False, visible=False))
    assert any(e.endswith(f"{name}}}: → FLAG_SECURE 없음") for e in res.evidence), res.evidence
    cut = next(e for e in res.evidence if "AAAA" in e)
    assert "A… → " in cut and len(cut) < 400


# ---------------------------------------------------------------------------- 로그의 INSERT·REPLACE 문

@pytest.mark.parametrize("line, value", [
    ("D/SQL: INSERT INTO users (username, password) VALUES('test_user01','TestPass1234')", "TestPass1234"),
    ("insert or replace into `users`(`id`,`user_pw`) values (1, \"TestPass1234\");", "TestPass1234"),
    ("REPLACE INTO main.users(username,password) VALUES (?, 'it''s1Secret')", "it''s1Secret"),
    ("INSERT INTO t (a, password) VALUES ('x, (y)', NULL), ('y','TestPass1234')", "TestPass1234"),
    ("INSERT INTO pins (id, pin) VALUES (1, '4821')", "4821"),
    ("INSERT INTO [s] ([ts], [access_token]) VALUES (datetime('now'), '5f4dcc3b5aa765d61d8327deb882cf99')", "5f4dcc3b5aa765d61d8327deb882cf99"),
])
def test_insert_statement_values_are_paired_with_their_columns(line, value):
    hits = scan_sensitive(line)
    label = hits[0].partition("]")[0] + "]"
    assert label in {f"[SQL 민감 컬럼 값: {name}]" for name in ("password", "user_pw", "pin", "access_token")} and label[14:-1] in line      # 컬럼 이름이 근거
    assert hits == [f"{label} {line}"] and scan_sensitive(line, context=0) == [f"{label} {value}"]
    assert scan_syslog_sensitive([line]) == ([f"{label} {line}"], 0)
    assert scan_sensitive(line, patterns=[{"regex": "StrictMode", "desc": "StrictMode 로그"}]) == []       # 지정한 패턴만 찾는 항목


def test_the_matched_column_is_named_even_when_the_line_is_cut():
    line = "INSERT INTO users (password, " + ", ".join(f"c{i}" for i in range(60)) + ") VALUES ('TestPass1234', " + ", ".join(["'x'"] * 60) + ")"
    hits, private = scan_syslog_sensitive([line])
    assert hits == scan_sensitive(line) and private == 0 and len(hits) == 1
    assert hits[0].startswith("[SQL 민감 컬럼 값: password] ") and "TestPass1234" in hits[0] and "(password," not in hits[0]


SQL_PAIRS = [tuple(entry) for rows in SQL_CORPUS["values"].values() for entry in rows]
SQL_LINES = [tuple(entry) for rows in SQL_CORPUS["statements"].values() for entry in rows]


def test_every_pair_of_the_corpus_is_reported_with_its_column_and_value():
    """회원·직원·서비스의 약어는 셀 수 없이 많다. 모르는 낱말이 앞에 붙었다고 평문 비밀번호를 놓치면 로그 행이 '민감 패턴 없음' 으로 끝나고, 비밀이 아닌 값의 일치는 곧 취약이다."""
    wrong = []
    for column, value, secret in SQL_PAIRS:
        line = f"INSERT INTO TB_MEMBER (ID, {column}) VALUES ('kim01', '{value}')"
        hits, shown, syslog = scan_sensitive(line), scan_sensitive(line, context=0), scan_syslog_sensitive([line])
        labels = [f"[{label}] " for label in (f"SQL 민감 컬럼 값: {column}", "카드번호", "주민등록번호")]
        if not secret:
            wrong += [(column, value, hits)] if hits or shown or syslog != ([], 0) else []
        elif shown not in [[label + value] for label in labels] or hits not in [[label + line] for label in labels] or syslog != (hits, 0):
            wrong.append((column, value, shown, syslog))
    assert wrong == [] and len(SQL_PAIRS) > 400


def test_every_statement_of_the_corpus_is_judged_by_its_whole_row():
    """주소처럼 보이는 낱말(email_address, mac_address) 하나로 PIN 을 버리면 다른 규칙은 네 자리 값을 찾지 못한다. 지도의 핀, 우편번호, 푸시 토큰, 바인드 값은 일치가 아니다."""
    wrong = [(sql, secret) for sql, secret in SQL_LINES if len(scan_sensitive(sql)) != secret or len(scan_syslog_sensitive(sql.split("\n"))[0]) != secret]
    assert wrong == [] and len(SQL_LINES) > 80


LOG_HEAD = "11-08 10:00:00.500   100   100 D Db      : "


def test_an_insert_logged_over_several_lines_is_read_as_one_statement():
    """logcat 은 여러 줄 메시지의 줄마다 머리글을 되풀이하고, 시스템 로그의 이어진 줄에는 머리글이 없다. 증적은 값이 적힌 줄이다."""
    parts = ["INSERT INTO users (id, password)", "VALUES (NULL, ?),", "(2, 'TestPass1234');"]
    found = f"[SQL 민감 컬럼 값: password] {LOG_HEAD}{parts[2]}"
    lines = [LOG_HEAD + part for part in parts]
    assert scan_sensitive("\n".join(lines)) == [found] and scan_sensitive("\n".join(lines), context=0) == ["[SQL 민감 컬럼 값: password] TestPass1234"]
    other = LOG_HEAD.replace("100 D", "101 D") + "(3, 'OtherPass99')"
    assert scan_sensitive("\n".join([*lines[:2], other])) == []                                                  # 다른 스레드의 줄은 이어진 글이 아니다
    syslog = ["Nov  8 10:00:00 iPhone Demo(Db)[100] <Notice>: " + parts[0], *parts[1:]]
    assert scan_syslog_sensitive(syslog) == ([f"[SQL 민감 컬럼 값: password] {parts[2]}"], 0)
    assert scan_syslog_sensitive([syslog[0], "Nov  8 10:00:01 iPhone Demo(Db)[100] <Notice>: " + parts[2]]) == ([], 0)
    res = run_android("adb.logcat_sensitive", android_ctx(android_target(), adb=CursorAdb(lines, {100: PKG})))
    assert res.status == "fail" and "TestPass1234" in "\n".join(res.evidence)


def test_harmless_insert_lines_leave_the_log_row_without_a_failure():
    lines = [f"11-08 10:00:00.500 100 100 D/Db: INSERT INTO member (id, {column}) VALUES ('kim', '{value}')" for column, value, secret in SQL_PAIRS if not secret]
    lines += [f"11-08 10:00:00.500 100 100 D/Db: {sql}" for sql, secret in SQL_LINES if not secret and "\n" not in sql]
    quiet = [line for line in lines if not alike_lines([line])]          # 비밀번호 열의 해시와 암호문은 확인필요로 남긴다
    for shown, expected in ((lines, "review"), (quiet, "pass")):
        res = run_android("adb.logcat_sensitive", android_ctx(android_target(), adb=CursorAdb(shown, {100: PKG})))
        assert res.status == expected and (expected == "review" or is_support_only(res.to_dict())), (res.summary, res.evidence)
    assert len(quiet) > 300


def test_insert_values_masked_by_unified_logging_are_not_exposed():
    masked = "INSERT INTO users (username, password) VALUES ('<private>','<private>')"
    assert scan_syslog_sensitive([masked]) == ([], 1)
    assert scan_syslog_sensitive(["INSERT INTO users (username, password) VALUES (<private>, <mask.hash: 'AbC123=='>)"]) == ([], 1)
    shown = "INSERT INTO users (username, password) VALUES ('<private>','TestPass1234')"
    assert scan_syslog_sensitive([shown]) == ([f"[SQL 민감 컬럼 값: password] {shown}"], 0)


def test_insert_statement_in_logcat_fails_the_row():
    adb = CursorAdb(["11-08 10:00:00.500 100 100 D/Db: INSERT INTO users (username, password) VALUES('test_user01','TestPass1234')"], {100: PKG})
    res = run_android("adb.logcat_sensitive", android_ctx(android_target(), adb=adb))
    assert res.status == "fail" and res.data["new"] == 1 and "TestPass1234" in "\n".join(res.evidence)


@pytest.mark.parametrize("line", [
    "INSERT INTO t (password) VALUES (" + "'a''" * 20_000, "insert into " * 20_000, "INSERT INTO t (password) VALUES " + "('active')," * 20_000,
    "INSERT INTO t (" + "password," * 200 + "x) VALUES (" + "'TestPass1234'," * 20_000, ("INSERT INTO t (password) VALUES ('" + "a" * 3_900) * 200,
    "insert --" * 20_000, "insert into /*" * 20_000, "\n".join(LOG_HEAD + ("insert into " if i % 2 else "x" * 3_900) for i in range(2_000)),
], ids=["quotes", "keywords", "rows", "columns", "unclosed", "comments", "open-comments", "open-lines"])
def test_insert_scan_cost_is_bounded(line):
    started = time.perf_counter()
    scan_sensitive(line)
    assert time.perf_counter() - started < 3


# ---------------------------------------------------------------------------- 패턴을 지정한 로그 행의 문구

NAMED = [{"regex": "StrictMode", "desc": "StrictMode 정책 로그"}, {"regex": r"--> (GET|POST)", "desc": "HTTP 로깅 출력"},
         {"regex": "LeakCanary", "desc": "LeakCanary"}, {"regex": "Stetho", "desc": "Stetho"}]


def test_log_rows_with_their_own_patterns_name_them():
    """지정한 패턴만 찾은 행이 '민감 패턴 없음' 이라고 적으면 민감정보가 없다는 뜻이 된다."""
    quiet = "11-08 10:00:00.500 100 100 D/Main: onResume"
    noisy = "11-08 10:00:01.500 100 100 D/OkHttp: --> GET /v1/items"
    def logcat(line, patterns, state=None):
        return run_android("adb.logcat_sensitive", android_ctx(android_target(), adb=CursorAdb([line], {100: PKG}), state=state), {"patterns": patterns} if patterns else {})
    res = logcat(quiet, NAMED)
    assert res.status == "pass" and is_support_only(res.to_dict()) and "지정 패턴(StrictMode 정책 로그, HTTP 로깅 출력, LeakCanary 외 1종) 없음" in res.summary
    assert "민감 패턴 없음" not in res.summary
    res = logcat(noisy, NAMED)
    assert res.status == "fail" and "지정 패턴(HTTP 로깅 출력) 일치 1건" in res.summary and "민감정보" not in res.summary
    stopped = run_android("adb.logcat_sensitive", android_ctx(android_target(), adb=CursorAdb([], {}), state={"total_hits": 1, "recent": ["x"]}), {"patterns": NAMED[:1]})
    assert stopped.status == "fail" and "지정 패턴(StrictMode 정책 로그) 일치 1건" in stopped.summary
    assert "민감 패턴 없음" in logcat(quiet, None).summary and "민감정보 추정 문자열 1건" in logcat(quiet + " password=hunter2x", None).summary


def test_ios_log_rows_with_their_own_patterns_name_them(tmp_path):
    target = target_for(make_clean_app(tmp_path), tmp_path)
    def syslog(line, patterns):
        return run_ios("ios.syslog_sensitive", target, {"seconds": 1, **({"patterns": patterns} if patterns else {})}, ios=StubIos(syslog=line))
    assert "지정 패턴(StrictMode 정책 로그) 없음" in syslog("CleanApp[1] <Notice>: hello\n", NAMED[:1]).summary
    res = syslog("CleanApp[1] <Notice>: --> GET /v1/items\n", NAMED)
    assert res.status == "fail" and "지정 패턴(HTTP 로깅 출력) 일치 1건" in res.summary and "민감정보" not in res.summary
    hidden = syslog("CleanApp[1] <Notice>: otp=<private>\n", [{"regex": r"otp=\S+", "desc": "OTP"}])
    assert hidden.status == "review" and hidden.summary.startswith("지정 패턴(OTP) 1건의 값")
    assert "민감정보 패턴 없음" in syslog("CleanApp[1] <Notice>: hello\n", None).summary


# ---------------------------------------------------------------------------- hook.observe 행의 규칙과 문구

def observe(item: str, script: str, *events: tuple[str, list[str]], platform: str = "android"):
    svc = FakeHooksService(scripts=[{"name": script, "state": "loaded", "progress": {"phase": "hooked", "hooked": 5, "failed": 0}}], platform=platform, attached_seconds=300)
    svc.add_event(script="other_script", api="demo.other", args=[], tags=[])
    for n, (api, tags) in enumerate(events):
        svc.add_event(script=script, api=api, args=[f"n={n}"], tags=tags, items=[item])
    ctx = CheckContext(target=Target(platform=platform, package=PKG, device="demo"), item=CheckItem(id=item, group=item.split("-")[0], title=item), state={}, hooks=svc)
    return get_check("hook.observe").fn(ctx, {**spec(item, "hook.observe"), "scripts": [script]})


BIND = "android.app.ContextImpl.bindService"


def test_platform07_explicit_intents_are_not_reported_as_interceptable():
    res = observe("PLATFORM-07", "implicit_intents_android", (BIND, ["explicit"]), (BIND + "AsUser", ["explicit"]))
    assert res.status == "pass" and is_support_only(res.to_dict()) and "미관측" in res.summary, res.summary
    for tags in (["implicit"], ["implicit", "sensitive-extra"], ["explicit", "sensitive-extra"], ["explicit", "mutable-pi"], ["implicit", "no-permission"]):
        res = observe("PLATFORM-07", "implicit_intents_android", (BIND, ["explicit"]), ("android.app.Activity.startActivity", tags))
        assert res.status == "review" and "관측 1건(" in res.summary and tags[-1] in res.summary, res.summary


def test_platform07_pending_intent_without_a_known_target_is_not_dropped():
    """targetSdk 31 미만에서 플래그 없는 PendingIntent 는 변경 가능하다. 스크립트가 targetSdk 를 읽지 못했으면 '미관측' 이 아니라 확인필요다."""
    def row(flags):
        svc = FakeHooksService(scripts=[{"name": "implicit_intents_android", "state": "loaded", "progress": {"phase": "hooked", "hooked": 5, "failed": 0}}],
                               platform="android", attached_seconds=300)
        svc.add_event(script="implicit_intents_android", api="android.app.PendingIntent.getBroadcast", tags=["explicit"], items=["PLATFORM-07"],
                      args=["action=android.intent.action.VIEW", "package=com.example.demoapp", flags, "requestCode=0"])
        ctx = CheckContext(target=Target(platform="android", package=PKG, device="demo"), item=CheckItem(id="PLATFORM-07", group="PLATFORM", title="t"), state={}, hooks=svc)
        return get_check("hook.observe").fn(ctx, dict(spec("PLATFORM-07", "hook.observe")))

    for unknown in ("0", "NaN", "?"):
        res = row(f"flags=0x8000000 no-mutability-flag(targetSdk={unknown})")
        assert res.status == "review" and "PendingIntent 관측 1건(PendingIntent.getBroadcast; " in res.summary, res.summary
        assert "변경 가능 여부 미확인 PendingIntent" in "\n".join(res.evidence)
    for known in ("flags=0x8000000 no-mutability-flag(targetSdk=34)", "flags=0xc000000 FLAG_IMMUTABLE"):
        res = row(known)
        assert res.status == "pass" and is_support_only(res.to_dict()) and "미관측" in res.summary, (known, res.summary)


# 이 행의 문구는 그 행으로 오는 이벤트의 종류를 빠짐없이 '또는' 으로 적거나, 한 종류만 온다
ENUMERATED = {"CRYPTO-03", "CRYPTO-08", "AUTH-06", "PLATFORM-12", "PRIVACY-09"}


def hook_rows():
    return [(i["id"], c["params"]) for i in CHECKLIST["items"] for c in i.get("checks") or [] if isinstance(c, dict) and c["name"] == "hook.observe"]


def test_review_texts_name_what_was_seen_for_every_tag_a_script_can_send():
    """review_tags 에 없는 이벤트도 기본값(other_status)으로 확인필요에 세어진다: 문구가 특정 API 를 말하면 보지 않은 것을 보았다고 적게 된다."""
    checked = 0
    for item, params in hook_rows():
        if item in ENUMERATED or params.get("other_status", "review") != "review":
            continue
        assert not ("{n}" in params["summary_review"] and "{k}" in params["summary_review"]), item       # 모든 이벤트가 {k} 다: 일부의 수처럼 적을 수 없다
        for script in params["scripts"]:
            for tag in (None, *sorted(vc.SCRIPT_TAGS[script])):
                tags = [tag] if tag else []
                res = observe(item, script, ("demo.app.Api.seen", tags), platform="ios" if script.endswith("_ios") else "android")
                if res.status != "review":
                    continue
                checked += 1
                fact = res.summary.split(" → ")[0]
                assert "1건" in fact and ("Api.seen" in fact or (tag or "태그 없음") in fact), (item, script, tag, res.summary)
    assert checked > 150


@pytest.mark.parametrize("item, script, api, tags, unseen", [
    ("CRYPTO-04", "crypto_params_android", "java.security.MessageDigest.getInstance", [], "MD5/SHA-1 호출"),
    ("STORAGE-04", "crypto_params_android", "android.security.keystore.KeyGenParameterSpec$Builder.setKeySize", ["keystore-param"], "SecretKeySpec"),
    ("STORAGE-09", "backup_eligible_ios", "-[NSData writeToFile:atomically:]", ["backup-eligible"], "제외 속성 설정"),
    ("CRYPTO-12", "crypto_params_android", "android.security.keystore.KeyGenParameterSpec$Builder.setBlockModes", ["keystore-param"], "인증 요구"),
    ("NETWORK-01", "network_apis_android", "javax.net.ssl.SSLContext.getInstance", ["weak-tls"], "Socket 연결"),
    ("NETWORK-01", "network_apis_android", "java.net.URL.$init", ["url"], "소켓 연결"),
    ("NETWORK-04", "trust_eval_android", "javax.net.ssl.SSLContext.init", ["trust-eval"], "수락 추정"),
    ("PLATFORM-02", "deeplink_ios", "-[AppDelegate application:openURL:options:]", ["custom-scheme"], "외부로 열린 URL"),
    ("PLATFORM-03", "clipboard_android", "android.content.ClipboardManager.getPrimaryClipDescription", ["clipboard"], "기록"),
    ("PLATFORM-13", "screenshot_flags_android", "android.view.Window.setFlags", ["secure-set"], "해제 관측"),
    ("PLATFORM-14", "background_snapshot_ios", "NSNotificationCenter.addObserver", ["screenshot-observer"], "전환 1회"),
])
def test_review_texts_do_not_claim_what_was_not_seen(item, script, api, tags, unseen):
    res = observe(item, script, (api, tags), platform="ios" if script.endswith("_ios") else "android")
    fact = res.summary.split(" → ")[0]
    assert res.status == "review" and unseen not in fact and f"{unseen} 1건" not in res.summary and "1건" in fact and api.split(".")[-1] in fact, res.summary


def test_existence_rows_list_techniques_only_as_scope():
    """호출 하나로 '구현' 을 말하는 행은 실제 호출을 증적에 맡기고, API 목록은 점검 대상으로만 적는다."""
    rows = [(item, p["summary_pass"]) for item, p in hook_rows() if p.get("other_status") == "pass"]
    assert len(rows) >= 6 and all("관측(실제 호출" in text and "점검 대상:" in text for _, text in rows), rows


CHECK_PERMISSION = "android.content.Context.checkSelfPermission"
REQUEST = "android.app.Activity.requestPermissions"


def test_privacy01_permission_checks_are_not_requests():
    res = observe("PRIVACY-01", "permissions_android", (CHECK_PERMISSION, ["sdk-caller"]), (CHECK_PERMISSION + "2", []))
    assert res.status == "review" and "권한 요청 미관측" in res.summary, res.summary
    for tags in (["permission-request"], ["permission-request", "sdk-caller"], ["rationale"]):
        res = observe("PRIVACY-01", "permissions_android", (CHECK_PERMISSION, ["sdk-caller"]), (REQUEST, tags))
        assert res.status == "review" and "조회 1건(" in res.summary and tags[0] in res.summary, res.summary


def test_platform09_names_only_what_was_seen():
    res = observe("PLATFORM-09", "webview_settings_android", ("android.webkit.WebSettings.snapshot", ["webview-setting"]))
    assert res.status == "review" and "관측 1건(WebSettings.snapshot; webview-setting)" in res.summary
    assert not any(word in res.summary for word in ("DOM Storage", "정리 미호출", "loadFileURL", "readAccessURL"))
    assert observe("PLATFORM-09", "webview_settings_android", ("android.webkit.WebView.loadUrl", ["file-load", "file-access-combo"])).status == "fail"


@pytest.mark.parametrize("item, script, api, platform, watched", [
    ("RESILIENCE-01", "root_detection_android", "java.io.File.exists", "android", ("Runtime.exec", "test-keys", "루팅 관리 앱")),
    ("RESILIENCE-02", "jailbreak_detection_ios", "access", "ios", ("URL 스킴", "fork", "dyld")),
    ("RESILIENCE-04", "emulator_detection_android", "android.os.SystemProperties.get", "android", ("텔레포니", "QEMU", "GPU")),
    ("RESILIENCE-18", "debugger_detection_android", "android.os.Debug.isDebuggerConnected", "android", ("TracerPid", "ptrace", "sysctl")),
])
def test_detection_rows_present_the_watch_list_as_scope(item, script, api, platform, watched):
    """찾는 기법의 목록은 점검 대상이지 관측 결과가 아니다: '관측' 의 괄호 안에 기법을 나열하면 보지 않은 기법까지 보았다는 말이 된다."""
    res = observe(item, script, (api, ["detection"]), platform=platform)
    fact = res.summary.split(" → ")[0]
    assert res.status == "pass" and "호출 1건 관측(" in fact, res.summary
    seen, _, scope = fact.partition("점검 대상:")
    assert all(word in scope and word not in seen for word in watched), fact


def test_network01_says_that_a_url_object_alone_is_no_request():
    """http:// 주소 객체를 만들기만 한 호출도 이 행에 확인필요로 온다: 남은 질문은 포트나 TLS 판이 아니라 요청을 보냈는지이다."""
    res = observe("NETWORK-01", "network_apis_android", ("java.net.URL.$init", ["url"]))
    fact, _, step = res.summary.partition(" → ")
    assert res.status == "review" and "http:// 주소 객체 생성 1건(URL.$init; url)" in fact and "실제 요청 여부" in step, res.summary
    assert observe("NETWORK-01", "network_apis_android", ("java.net.URL.openConnection", ["url", "cleartext"])).status == "fail"


def test_wording_matches_what_the_scripts_record():
    random_row = spec("CRYPTO-08", "hook.observe")["summary_review"]
    assert "앱 모듈 백트레이스" not in random_row + ITEMS["CRYPTO-08"]["howto"] and "앱 코드의 호출인지" in random_row
    assert "random_ios 뿐" in ITEMS["CRYPTO-08"]["howto"]              # Android 스크립트는 호출자를 거르지 않는다
    # 취약은 가리지 않은 비밀번호 유형만이다. id·hint 로 고른 필드는 확인필요로 남는다
    assert "가리지 않은 비밀번호" in spec("PLATFORM-16", "hook.observe")["summary_fail"] and "민감 id·hint" in ITEMS["PLATFORM-16"]["howto"]
