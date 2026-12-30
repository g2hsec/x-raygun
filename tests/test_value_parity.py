"""같은 이름과 값은 어디에 남아도 같은 판정인지 확인한다: 설정 파일, JSON, CSV, 데이터베이스, logcat, iOS 로그, 저장 후킹, 로그 후킹.

한 곳에서만 취약이면 점검자는 어느 쪽을 믿을지 알 수 없다. 표의 모든 값을 모든 자리에 넣어 비교하고, 답이 달라도 되는 값은 DIFFERENT 에 자리별 답과 까닭을 적는다.
규칙을 고치면 이 표에 값을 더한다. 값은 모두 지어낸 시험 값이다.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_builtin_scripts_android import node_only, run_with_stubs, source_of
from tests.test_builtin_scripts_ios import run_in_node
from tests.test_findings import item, result, state
from tests.test_fp_hooks import BCRYPT, BLOB, GOOGLE_KEY, IOS_CALLS, JWT, OPAQUE, SEALED, SHA256, STRIPE_KEY, VISIT, VISIT_HEX, android_calls
from tests.test_fp_storage import content, everywhere, make_db, prefs_xml
from xraygun import findings, known
from xraygun.checks import adb, hook
from xraygun.checks import android_storage as storage
from xraygun.checks.ios_dynamic import scan_syslog_sensitive
from xraygun.hooks import parse_header


def segment(claims: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).decode().rstrip("=")


def app_key(role: str) -> str:
    return ".".join((segment({"alg": "HS256", "typ": "JWT"}), segment({"iss": "supabase", "role": role, "exp": 2082000000}), "dBjftJeZ4CVPmB92K27uhbUJU1p1rwW1gFWFOEjXk0Q"))


MAP_BODY = segment({"u": "demouser", "a": "ckabcdefghijklmnopqrst012"}) + ".AbCdEfGhIjKlMnOpQrStUv"          # 가운데가 실제 토큰처럼 eyJ 로 시작한다
MAP_PUBLIC, MAP_SECRET, ANON, SERVICE = "p" + "k." + MAP_BODY, "s" + "k." + MAP_BODY, app_key("anon"), app_key("service_role")
PASSWORD, PIN, EMAIL, PERSON, PHONE, CARD, COOKIE = "hunter2!x", "482913", "kim@demo.test", "홍길동전", "010-1234-5678", "4539-1488-0343-6467", "9b2e7c41d08f4a6e9f35c2a8e4617d90"
REGISTERED = [(PASSWORD, "비밀번호"), (PIN, "PIN"), (EMAIL, "이메일"), (PERSON, "이름"), (PHONE, "전화번호"), (CARD, "카드번호"), (COOKIE, "세션 쿠키")]
PHONES = [PHONE, "01012345678", "010 1234 5678", "010.1234.5678", "+821012345678", "+82-10-1234-5678", "+82 10-1234-5678", "+82 10 1234 5678", "+82.10.1234.5678", "82-10-1234-5678", "821012345678", "82 10 1234 5678",
          "+82 (0)10-1234-5678", "0082-10-1234-5678", "+82010-1234-5678"]
CARD_RUN, NOT_CARD, CARD_SHAPE = "4539148803436467", "4539148803436468", "1234-5678-1234-5678"
AMEX, MICROS = "378282246310005", "1735540000000008"          # 열다섯 자리 카드와, 카드의 자릿수와 같은 마이크로초 시각
EMPTY_WORDS = ["null", "(null)", "nil", "none", "undefined", "true", "false"]
KO_KINDS = ["액세스 토큰", "액세스_토큰", "액세스토큰", "엑세스 토큰", "리프레시 토큰", "갱신 토큰", "로그인 토큰", "인증 토큰", "세션 토큰", "access 토큰"]
KO_WHY = "저장 후킹은 우리말 토큰 이름을 읽지 않고, 저장된 파일의 점검이 같은 값을 다시 봄"
RANDOM = [OPAQUE, VISIT, VISIT_HEX]
METHODS = ["REGISTERED", "SHA-256", "AES", "AES/CBC/PKCS5Padding", "PBKDF2WithHmacSHA256", "aes-256-gcm", "bcrypt", "AES256"]

# (판정, 이름, 값들). 모든 자리에서 같은 판정
SAME: list[tuple[str, str, list[str]]] = [
    # 휴대폰번호: 적는 방법이 달라도 같은 번호. 누구의 번호인지 이름이 말하면 취약
    ("fail", "user_phone", PHONES), ("review", "memo", PHONES), ("review", "store_tel", [PHONE, "+82 10-1234-5678", "821012345678"]),
    # 세션: 로그인 세션의 이름과 session_token 은 취약, 종류를 적지 않은 세션은 확인필요
    ("fail", "auth_session_id", RANDOM), ("fail", "login_session_id", RANDOM), ("fail", "session_token", RANDOM), ("review", "session_id", RANDOM), ("review", "sessionId", RANDOM), ("review", "user_session", RANDOM),
    ("none", "auth_session_id", ["1735540000000"]), ("none", "login_session", ["2026-12-30T10:00:00Z", "com.example.LoginSession@1a2b3c4d"]),
    ("none", "session", ["A-12", "google"]), ("none", "auth", ["google"]), ("none", "auth_session", ["A-12"]),
    # 카드번호: 카드를 뜻하는 이름이면 구분 기호가 없어도 취약, 이름이 없으면 네 자리씩 나눠 적은 것만 취약
    ("fail", "card_no", [CARD_RUN, CARD, CARD_SHAPE]), ("fail", "cardNumber", [CARD_RUN]), ("fail", "memo", [CARD]), ("review", "memo", [CARD_RUN, CARD_SHAPE]), ("none", "memo", [NOT_CARD, "2026122900012347"]), ("none", "order_no", [CARD_RUN]),
    *(("fail", name, ["1234567812345678"]) for name in ("credit_card", "creditCard", "cardnumber", "카드번호", "신용카드번호", "debit_card_no")),          # 신용카드나 카드번호라고 적은 이름은 첫 숫자를 보지 않음
    ("fail", "card", [CARD_RUN, AMEX, "3782-822463-10005"]), ("fail", "card_no", [AMEX, "3782-822463-10005"]), ("fail", "cardNumber", [AMEX]), ("none", "card", ["6467", "453914", MICROS]), ("none", "cardno_last4", ["6467"]), ("none", "card_last4", ["6467"]),
    ("fail", "계좌번호", ["110-123-456789", "110123456789"]),
    # 띄어 적은 이름
    *(("fail", name, [OPAQUE, VISIT]) for name in ("access token", "login token", "Access Token")), ("none", "push token", [OPAQUE, VISIT]),
    # 서버로 보내는 머리글: 방식의 이름 뒤에 적은 토큰을 본다
    ("fail", "Authorization", [f"Bearer {OPAQUE}", f"Bearer {JWT}"]), ("review", "Authorization", [f"Bearer {ANON}", f"Bearer {MAP_PUBLIC}"]),
    # 토큰을 가리키는 번호와 id_token
    ("fail", "id_token", RANDOM), ("none", "token_id", ["A-12"]), ("none", "accessTokenId", ["A-12"]),
    # 토큰: 쓰임을 적은 이름은 취약, token 만 적은 이름은 확인필요, 기기와 화면의 토큰은 해당 없음
    *(("fail", f"{kind}_token", RANDOM) for kind in ("access", "refresh", "auth", "login", "api")), ("review", "token", RANDOM), ("review", "user_token", RANDOM), ("none", "fcm_token", RANDOM), ("none", "csrf_token", RANDOM),
    ("review", "usertoken", RANDOM), ("review", "mytoken", [OPAQUE]), ("fail", "logintoken", RANDOM), ("fail", "accesstoken", RANDOM), ("fail", "usertoken", [JWT]), ("fail", "token", [JWT]), ("fail", "access_token", [JWT, SHA256]), ("fail", "memo", [JWT]), ("review", "access_token", [BLOB, SEALED]),
    # 앱에 넣어 배포하는 공개 키와 서버에만 두는 키
    *(("review", name, [MAP_PUBLIC, ANON, GOOGLE_KEY]) for name in ("mapbox_token", "supabase_anon_key", "maps_api_key", "memo", "access_token", "api_key")),
    ("fail", "mapbox_token", [MAP_SECRET]), ("fail", "supabase_key", [SERVICE]), ("fail", "memo", [MAP_SECRET, SERVICE]), ("fail", "api_key", [OPAQUE, VISIT_HEX]), ("fail", "client_secret", [OPAQUE]),
    # 비밀번호: 알고리즘 이름으로 시작해도 이름만이 아니면 비밀번호
    ("fail", "password", ["Summer2026!", "qwer1234", "Des1024!", "des128!", "Salt256!", "seed1024", "Kim:7", "cost12", "820417"]), ("fail", "enc_password", ["Summer2026!", "qwer1234", "Des1024!", "des128!", "Salt256!", "820417"]),
    ("fail", "비암호화 비밀번호", ["Summer2026!"]), ("fail", "암호화 비밀번호", ["Summer2026!"]), ("fail", "password_ciphertext", ["Des1024!"]), ("fail", "password_hash", ["Summer2026!"]),
    # 해시와 암호문: 원문은 아니지만 같은 값을 다시 쓸 수 있는지, 키가 어디에 있는지는 사람이 확인
    ("review", "password", [SHA256, VISIT_HEX, BCRYPT, BLOB]), ("review", "password_hash", [SHA256, VISIT_HEX, BCRYPT]), ("review", "pin_hash", [SHA256]), ("review", "password_ciphertext", [BLOB]), ("none", "password_ciphertext", ["AES"]),
    # 주민등록번호: 법인등록번호와 모양이 같은 수는 이름이 있어야 확정
    ("fail", "rrn", ["900101-1234568", "9001011234568"]), ("fail", "주민등록번호", ["900101-1234568"]), ("fail", "rrn", ["110111-1234567"]), ("review", "memo", ["900101-1234568"]), ("none", "memo", ["110111-1234567"]),
]
# 등록한 값을 함께 볼 때
SAME_REGISTERED: list[tuple[str, str, list[str]]] = [
    ("fail", "dial", PHONES), ("review", "dial", ["010-9999-5678"]), ("fail", "a", [PASSWORD, f"x {PASSWORD} y", CARD, CARD_RUN]), ("fail", "session_id", [COOKIE]), ("review", "session_id", [VISIT_HEX]),
]

FILES, LOGS, STORES, LOG_HOOKS = ("xml", "json", "nested", "csv", "db"), ("logcat", "ios_log"), ("prefs", "defaults", "external", "icloud"), ("log_android", "log_ios")
PLACES = (*FILES, *LOGS, *STORES, *LOG_HOOKS)


def split(files: str, logs: str, stores: str, log_hooks: str, **other: str) -> dict[str, str]:
    return {**dict.fromkeys(FILES, files), **dict.fromkeys(LOGS, logs), **dict.fromkeys(STORES, stores), **dict.fromkeys(LOG_HOOKS, log_hooks), **other}


STORED_ONLY = split("review", "none", "review", "none")
# (이름, 값들, 자리별 판정, 까닭). 여기에 없는 차이는 결함이다
DIFFERENT: list[tuple[str, list[str], dict[str, str], str]] = [
    ("JSESSIONID", RANDOM, split("review", "fail", "review", "fail"), "앱은 쿠키를 저장해 두고 쓰므로 저장 자체는 확인할 일이지만, 서버의 세션 쿠키를 로그에 적으면 그 자체가 노출"),
    ("session_id", ["A-12"], STORED_ONLY, "로그의 세션 번호는 방문이나 화면을 세는 짧은 번호일 때가 많아 임의로 만든 긴 값만 봄"),
    ("token", ["abc123"], STORED_ONLY, "로그에는 토큰의 종류와 상태도 같은 이름으로 적으므로 짧은 낱말은 값으로 보지 않음"),
    ("user_token", ["abc123"], STORED_ONLY, "로그에는 토큰의 종류와 상태도 같은 이름으로 적으므로 짧은 낱말은 값으로 보지 않음"),
    ("session_csrf_token", [OPAQUE], STORED_ONLY | dict.fromkeys(STORES, "none"), "화면의 위조 방지 토큰은 로그인 수단이 아니지만, 저장된 파일에서는 세션과 함께 적은 이름을 목록에서 빼지 않음"),
    *((name, [OPAQUE, VISIT], split("fail", "fail", "none", "fail"), KO_WHY) for name in KO_KINDS),
    *((name, [OPAQUE, VISIT], split("review", "review", "none", "review"), KO_WHY) for name in ("토큰", "비로그인 토큰", "디바이스 토큰")),
    *((name, EMPTY_WORDS, split("none", "none", "none", "none", db="review"), "비밀값의 이름으로 만든 DB 열은 값이 없어도 무엇을 담는 열인지 확인할 일로 남김") for name in ("access_token", "password", "auth_session_id", "pin")),
    *((name, RANDOM, STORED_ONLY | {"external": "none"}, "토큰의 번호는 저장된 자리에서만 토큰 자체인지 확인하고, 외부 저장소에 쓰는 글에서는 이름의 끝 낱말로 찾음") for name in ("token_id", "accessTokenId")),
    *((name, ["6467", "453914", MICROS, "1234567812345678"], STORED_ONLY | {"external": "none"}, "카드번호 자리의 짧은 숫자와 시각은 저장된 자리에서만 원래 번호가 남아 있는지 확인") for name in ("card_no", "cardNumber")),
    *((name, ["110-123-456789", "110123456789"], split("review", "fail", "none", "fail"), "저장한 번호는 은행 계좌인지 고객번호인지 먼저 확인할 일이지만, 로그에 적은 번호는 그 자체가 노출. 저장 후킹은 뜻이 분명한 이름만 봄") for name in ("account_no", "accountNumber")),
    ("TKN", [OPAQUE], split("review", "review", "none", "review"), "저장 후킹은 줄여 적은 이름을 풀어 읽지 않고, 저장된 파일의 점검이 같은 값을 다시 봄"),
    ("ACS_TKN", [OPAQUE], split("fail", "fail", "none", "fail"), "저장 후킹은 줄여 적은 이름을 풀어 읽지 않고, 저장된 파일의 점검이 같은 값을 다시 봄"),
    ("enc_password", ["seed1024", "Kim:7", "cost12"], split("fail", "review", "fail", "review"), "로그에는 암호화 이름으로 방식과 상태 코드도 적으므로 낱말과 숫자만으로는 비밀번호로 확정하지 않음"),
    *((name, METHODS, STORED_ONLY, "저장된 비밀번호 자리에 방식의 이름만 있으면 실제 값의 위치를 확인해야 하지만, 로그의 같은 글은 진행 상태") for name in ("password", "enc_password")),
    *((name, ["AES"], STORED_ONLY, "저장된 비밀번호 자리에 방식의 이름만 있으면 실제 값의 위치를 확인해야 하지만, 로그의 같은 글은 진행 상태") for name in ("비암호화 비밀번호", "암호화 비밀번호")),
    ("password_hash", ["SHA-256"], STORED_ONLY, "저장된 비밀번호 자리에 방식의 이름만 있으면 실제 값의 위치를 확인해야 하지만, 로그의 같은 글은 진행 상태"),
    ("password_iv", [OPAQUE], STORED_ONLY, "초기화 벡터와 솔트는 비밀이 아니며, 저장된 곳에서만 짝이 되는 암호문과 키를 함께 확인"),
    ("password_salt", ["a81f3c9e7b24d605"], STORED_ONLY, "초기화 벡터와 솔트는 비밀이 아니며, 저장된 곳에서만 짝이 되는 암호문과 키를 함께 확인"),
    ("memo", ["9001011234568"], split("review", "none", "none", "none"), "구분 기호가 없는 열세 자리는 시각과 일련번호가 더 많아, 앱의 자료로 남은 파일에서만 확인"),
    ("a", [EMAIL], split("review", "none", "fail", "review"), "저장 후킹은 앱이 이메일을 저장하는 순간을 개인정보 저장으로 보고, logcat 에는 다른 앱과 고객 지원의 주소가 섞여 있음"),
]
DIFFERENT_REGISTERED: list[tuple[str, list[str], dict[str, str], str]] = [
    ("a", [EMAIL, PERSON], split("review", "review", "fail", "fail"), "스크립트에는 등록한 값의 종류를 넘기지 않아 비밀번호와 이메일을 구분하지 않음"),
    ("a", [PIN], split("fail", "fail", "fail", "fail", csv="review"), "CSV 의 여섯 자리 수는 우연히 같은 수일 수 있음"),
    ("a", [hashlib.sha256(PASSWORD.encode()).hexdigest()], split("review", "review", "none", "none"), "스크립트는 등록한 값의 원문만 비교"),
    ("a", [base64.b64encode(PASSWORD.encode()).decode()], split("fail", "fail", "none", "none"), "스크립트는 등록한 값의 원문만 비교"),
]
CASES = [(name, value, dict.fromkeys(PLACES, level), False) for level, name, values in SAME for value in values]
CASES += [(name, value, dict.fromkeys(PLACES, level), True) for level, name, values in SAME_REGISTERED for value in values]
CASES += [(name, value, levels, False) for name, values, levels, _why in DIFFERENT for value in values]
CASES += [(name, value, levels, True) for name, values, levels, _why in DIFFERENT_REGISTERED for value in values]
CHUNK = 40                    # Windows 명령줄 길이의 상한
FAIL_TAGS = {"prefs": "plaintext-sensitive", "defaults": "plaintext-sensitive", "external": "external-sensitive", "icloud": "backup-sensitive", "log_android": "sensitive", "log_ios": "sensitive"}
REVIEW_TAGS = ["prefs-write", "pii-candidate", "external", "log", "file-write", "icloud"]
NOTES = {text for name, text in {**vars(storage), **vars(adb)}.items() if isinstance(text, str) and (name.endswith("_NOTE") or name in ("CARD_FORM", "CARD_ALONE"))}


def test_the_table_has_no_repeated_value_and_every_difference_has_a_reason():
    keys = [(name, value, registered) for name, value, _levels, registered in CASES]
    assert len(set(keys)) == len(keys) > 200
    for name, _values, levels, why in [*DIFFERENT, *DIFFERENT_REGISTERED]:
        assert set(levels) == set(PLACES) and why.strip(), name


def stored(name: str, value: str) -> dict[str, list[tuple[str, str]]]:
    """파일 형식마다 (판정, 근거 줄)."""
    made = {"xml": content("shared_prefs/a.xml", prefs_xml(f'<string name="{name}">{value}</string>')), "json": content("files/a.json", json.dumps({"data": {name: value}}, ensure_ascii=False).encode()),
            "csv": content("files/a.csv", f"id,{name}\n1,{value}\n".encode())}
    base = storage.DatabaseParts(main=make_db(f'CREATE TABLE t (id INTEGER PRIMARY KEY, "{name}" TEXT)', ("INSERT INTO t VALUES (1, ?)", (value,))))
    made["db"] = storage.DatabaseJudge(storage.compile_rules(None), "databases/a.db", lambda: False).run(base)
    return {place: [(one["level"], one["text"]) for one in record["found"]] for place, record in made.items()}


def logged(name: str, value: str) -> dict[str, list[tuple[str, str]]]:
    android, ios = f"12-30 10:00:00.000  1234  1234 D Demo: {name}={value}", f"Dec 30 10:00:00 iPhone Demo[123] <Notice>: {name}={value}"
    sure = {"logcat": adb.scan_sensitive(android, phones=False), "ios_log": scan_syslog_sensitive([ios])[0]}
    return {place: [("fail", text) for text in sure[place]] + [("review", text) for text in adb.alike_lines([line], sure[place])] for place, line in (("logcat", android), ("ios_log", ios))}


def hooked(folder: Path, samples: list[tuple[str, str]], markers: list[str]) -> dict[str, list[dict]]:
    """스크립트마다 표본 하나에 증적 하나."""
    params = {"rate": 1000, "prefs_rate": 1000, "poll_seconds": 0, "pii_markers": markers}

    def quoted(text: object) -> str:
        return json.dumps(text, ensure_ascii=False)

    def android(script: str, calls: list[dict]) -> list[dict]:
        return run_with_stubs(folder, script, calls, mask="off", params=params)

    def ios(script: str, body: str, **more: str) -> list[dict]:
        return run_in_node(folder, script, {"run": "__run(function () { %s });" % body, "params": params, **more}, "off")

    lines = [f"{name}={value}" for name, value in samples]
    sent = {"prefs": android("storage_writes_android", [call for i, (name, value) in enumerate(samples) for call in android_calls("storage_writes_android", i, name, value)]),
            "external": android("external_storage_android", [call for i, line in enumerate(lines) for call in android_calls("external_storage_android", i, "a.txt", line)]),
            "log_android": android("logging_android", [{"hook": "android.util.Log.d", "args": ["Demo", line]} for line in lines]),
            "log_ios": ios("logging_ios", '%s.forEach(function (t) { __c("puts", [__cstr(t)], 0); });' % quoted(lines), cfg="return { nullExports: { __stdoutp: true, __stderrp: true } };")}
    for place, script in (("defaults", "storage_writes_ios"), ("icloud", "backup_eligible_ios")):
        sent[place] = ios(script, " ".join(IOS_CALLS[script](quoted(name), quoted(value)) for name, value in samples), stage="late")
    out = {place: [m for m in messages if m.get("kind") == "evidence" and not m["api"].endswith("FileOutputStream.$init")] for place, messages in sent.items()}
    assert {place: len(messages) for place, messages in out.items()} == dict.fromkeys(sent, len(samples))
    return out


def event_level(place: str, event: dict) -> str:
    return "fail" if FAIL_TAGS[place] in event["tags"] else "review" if "pii-candidate" in event["tags"] or NOTES.intersection(event["args"]) else "none"


@pytest.fixture(scope="module")
def seen(tmp_path_factory) -> list[dict]:
    """표의 값마다 {자리: 판정} 과 {자리: 근거 표의 줄}. 스크립트를 실행하는 데 시간이 걸려 한 번만 만든다."""
    folder, out = tmp_path_factory.mktemp("parity"), [{"levels": {}, "rows": {}} for _ in CASES]
    for registered in (False, True):
        chosen = [i for i, case in enumerate(CASES) if case[3] is registered]
        with known.using(REGISTERED if registered else []):
            for part in (chosen[at:at + CHUNK] for at in range(0, len(chosen), CHUNK)):
                events = hooked(folder, [CASES[i][:2] for i in part], [value for value, _label in REGISTERED] if registered else [])
                for at, i in enumerate(part):
                    name, value = CASES[i][:2]
                    lines = {**stored(name, value), **logged(name, value)}
                    levels = {**everywhere(name, value), **{place: found[0][0] if found else "none" for place, found in logged(name, value).items()}}
                    for place, messages in events.items():
                        levels[place] = event_level(place, messages[at])
                        lines[place] = [(levels[place], hook._event_lines(messages[at], False, [])[0])] if levels[place] != "none" else []
                    out[i] = {"levels": levels, "rows": {place: shown(place, found) for place, found in lines.items() if found}}
    return out


def shown(place: str, found: list[tuple[str, str]]) -> list[dict]:
    """근거 줄로 만든 표에서 취약과 확인필요 줄."""
    check = "adb.sqlite_scan" if place == "db" else "adb.prefs_plaintext" if place in FILES else "adb.logcat_sensitive" if place == "logcat" else "ios.syslog_sensitive" if place == "ios_log" else "hook.observe"
    level = "fail" if any(one == "fail" for one, _text in found) else "review"
    params = {"fail_tags": [*set(FAIL_TAGS.values())], "review_tags": REVIEW_TAGS} if check == "hook.observe" else {}
    rows = findings.rows(item((check, params)), state(level, **{check.replace(".", "__"): result(level, *(text for _one, text in found))}))
    return [row for row in rows if row["status"] in ("fail", "review")]


@node_only
def test_the_same_name_and_value_get_the_same_answer_everywhere(seen):
    wrong = [(name, value, {place: (got["levels"][place], level) for place, level in expected.items() if got["levels"][place] != level}) for (name, value, expected, _registered), got in zip(CASES, seen)]
    assert [one for one in wrong if one[2]] == []


@node_only
def test_every_row_that_is_judged_by_a_value_marks_that_value(seen):
    """취약과 확인필요 줄은 판정한 값을 표시하고, 옆에 적은 까닭과 이름은 표시하지 않는다."""
    wrong = []
    for (name, value, _levels, _registered), got in zip(CASES, seen):
        for place, rows in got["rows"].items():
            for row in rows:
                if "저장 값 없음" in row["value"]:          # 빈 열은 표시할 값이 없다
                    continue
                marks = [row["value"][start:end].split("…")[0] for start, end in row["spans"]]
                if not marks or not all(one and one in value for one in marks) or (place not in FAIL_TAGS and not any(value.endswith(one) or one == PASSWORD for one in marks)):
                    wrong.append((name, value, place, row["status"], row["value"][:120], marks))
    assert wrong == [] and sum(len(rows) for got in seen for rows in got["rows"].values()) > 1500


@pytest.mark.parametrize("script", ["storage_writes_android", "storage_writes_ios", "external_storage_android", "backup_eligible_ios", "logging_android", "logging_ios"])
def test_scripts_that_judge_values_ask_for_the_registered_ones(script):
    """머리말에 pii_markers 를 선언한 스크립트에만 등록한 값을 넘긴다."""
    meta, issues = parse_header(source_of(script), stem=script, origin="builtin")
    assert meta.params["pii_markers"] == [] and not [one for one in issues if one.level == "error"]
