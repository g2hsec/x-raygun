"""저장 값과 로그의 오탐 회귀 시험: 암호문·해시, 상태·날짜·가린 값, 주민등록번호와 자릿수가 같은 번호, 자격증명이 아닌 토큰을 취약으로 판정하던 경우.

오탐마다 모양이 비슷하지만 실제로 드러난 값의 짝을 두어 놓치는 값이 늘지 않는지 함께 확인한다. 모든 값은 시험용으로 지어낸 값이다.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_android_checks import PKG, FakeAdb, android_target, make_ctx, run
from tests.test_android_storage import make_db, prefs_xml
from xraygun import exposure, known
from xraygun.checks import adb
from xraygun.checks import android_storage as storage
from xraygun.checks.ios_dynamic import scan_syslog_sensitive
from xraygun.dump import memory
from xraygun.stores import parse


def rnd(size: int, seed: str = "raygun") -> bytes:
    """시험마다 같은 임의의 바이트."""
    return b"".join(hashlib.sha256(f"{seed}{i}".encode()).digest() for i in range(size // 32 + 1))[:size]


def b64(size: int, seed: str = "raygun") -> str:
    return base64.b64encode(rnd(size, seed)).decode()


def url64(size: int) -> str:
    return base64.urlsafe_b64encode(rnd(size)).decode().rstrip("=")


SEALED = b64(76)
IV = b64(12, "iv")
JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6ImtpbSJ9." + url64(32)
BCRYPT = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
SHA256 = hashlib.sha256(b"raygun").hexdigest()


def content(name: str, data: bytes) -> dict:
    return storage.Analyser(storage.compile_rules(None)).content(name, data, len(data))


def verdict(found: list[dict]) -> str:
    levels = {f["level"] for f in found}
    return "fail" if "fail" in levels else "review" if "review" in levels else "none"


def everywhere(name: str, value: str) -> dict[str, str]:
    """이름과 값 하나를 앱이 쓰는 여러 형식으로 저장했을 때의 판정."""
    kept = {"xml": content("shared_prefs/a.xml", prefs_xml(f'<string name="{name}">{value}</string>')),
            "json": content("files/a.json", json.dumps({"data": {name: value}}, ensure_ascii=False).encode()),
            "nested": content("shared_prefs/b.xml", prefs_xml(f"<string name=\"state\">{json.dumps({name: value}, ensure_ascii=False).replace(chr(34), '&quot;')}</string>")),
            "csv": content("files/a.csv", f"id,{name}\n1,{value}\n".encode())}
    out = {place: verdict(rec["found"]) for place, rec in kept.items()}
    base = storage.DatabaseParts(main=make_db(f'CREATE TABLE t (id INTEGER PRIMARY KEY, "{name}" TEXT)', ("INSERT INTO t VALUES (1, ?)", (value,))))
    out["db"] = verdict(storage.DatabaseJudge(storage.compile_rules(None), "databases/a.db", lambda: False).run(base)["found"])
    return out


def notes(name: str, value: str) -> str:
    return "\n".join(f["text"] for f in content("shared_prefs/a.xml", prefs_xml(f'<string name="{name}">{value}</string>'))["found"])


# ---------------------------------------------------------------------------
# 암호문: 토큰 이름에 암호문을 저장한 앱(카카오 SDK, 직접 암호화)을 평문 저장으로 판정하던 경우
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name, value", [
    ("access_token", f"{IV}:{b64(60)}"), ("access_token", f"v1.{IV}.{SEALED}"), ("access_token", f"enc:v1:{SEALED}"), ("access_token", SEALED),
    ("refresh_token", rnd(80).hex()), ("com.kakao.sdk.oauth_token", b64(908)), ("enc_access_token", b64(48)), ("encryptedAccessToken", b64(32)), ("encrypted_pin", b64(16)),
    ("password", b64(32)), ("password", f"ENC({b64(16)})"), ("rrn", b64(16)), ("jumin", b64(32)), ("aes_key", b64(256)), ("encryptedAesKey", b64(48)),
], ids=lambda v: v[:24])
def test_ciphertext_is_left_to_check(name, value):
    """암호문으로 보이는 값은 키 보관 위치에 따라 안전할 수 있으므로 취약이 아니라 확인필요이고, 증적에 까닭을 적는다."""
    assert set(everywhere(name, value).values()) == {"review"}, everywhere(name, value)
    assert any(why in notes(name, value) for why in storage.CLOSED_NOTES)


@pytest.mark.parametrize("name, value", [
    ("access_token", JWT), ("access_token", url64(48)), ("access_token", b64(32)), ("access_token", b64(48)), ("access_token", b64(64)), ("access_token", SHA256),
    ("access_token", "ya29.a0AfH6SMBx" + url64(60)), ("access_token", "AAAA" + b64(47)), ("access_token", "123456789012-abcdefghijklmnop"), ("access_token", "Atza|" + url64(120)),
    ("auth_token", base64.b64encode(b"demo_user:Summer2026!").decode()), ("client_secret", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"), ("aes_key", b64(32)), ("enc_key", b64(32)),
    ("db_password", b64(32)), ("encrypted_pin", "123456"), ("enc_password", "Summer2026!"), ("encryptedPassword", "qwer1234"), ("password", "Zk7Lq2vNw9Tb4XcR"), ("password", "a1b2c3d4e5f60718"),
    ("rrn", "900101-1234568"), ("otp_secret", "JBSWY3DPEHPK3PXP"),
], ids=lambda v: v[:24])
def test_values_that_can_be_used_as_they_are_stay_vulnerable(name, value):
    """임의로 만든 토큰과 키, 암호화했다는 이름 아래 적은 평문은 그대로 취약이다."""
    assert set(everywhere(name, value).values()) == {"fail"}, everywhere(name, value)
    assert storage.SEALED_NOTE not in notes(name, value) and storage.HASH_NOTE not in notes(name, value)


def test_iv_stored_beside_the_value_tells_it_is_ciphertext():
    """토큰과 크기가 같은 값도 같은 묶음에 IV 가 있으면 암호문으로 본다. 다른 값의 IV 는 근거가 되지 않는다."""
    token = b64(48)
    for own, expected in ((f'<string name="access_token_iv">{IV}</string>', "review"), (f'<string name="card_iv">{IV}</string>', "fail"), ("", "fail")):
        assert verdict(content("shared_prefs/a.xml", prefs_xml(f'<string name="access_token">{token}</string>', own))["found"]) == expected, own
    assert verdict(content("files/a.json", json.dumps({"access_token": token, "iv": IV}).encode())["found"]) == "review"
    for columns, expected in ((("access_token", "iv"), "review"), (("access_token", "memo"), "fail")):
        base = make_db(f"CREATE TABLE t (id INTEGER PRIMARY KEY, {columns[0]} TEXT, {columns[1]} TEXT)", ("INSERT INTO t VALUES (1, ?, ?)", (token, IV)))
        found = storage.DatabaseJudge(storage.compile_rules(None), "databases/a.db", lambda: False).run(storage.DatabaseParts(main=base))["found"]
        assert verdict(found) == expected, (columns, found)
        assert (storage.SEALED_NOTE in str(found)) == (expected == "review")


def test_one_plain_row_keeps_the_column_vulnerable():
    """암호문이 든 컬럼에 평문이 한 행이라도 있으면 취약이다."""
    rows = [("INSERT INTO t VALUES (?, ?)", (i, b64(76, str(i)))) for i in range(3)]
    judge = lambda *more: verdict(storage.DatabaseJudge(storage.compile_rules(None), "databases/a.db", lambda: False).run(  # noqa: E731
        storage.DatabaseParts(main=make_db("CREATE TABLE t (id INTEGER PRIMARY KEY, access_token TEXT)", *rows, *more)))["found"])
    assert judge() == "review" and judge(("INSERT INTO t VALUES (9, ?)", (JWT,))) == "fail"


def test_summary_counts_values_that_look_encrypted():
    """요약은 암호문·해시로 보이는 항목의 수와 확인할 내용을 따로 적는다."""
    adb_ = FakeAdb(files={"shared_prefs/a.xml": prefs_xml(f'<string name="access_token">{SEALED}</string>', f'<string name="pin_hash">{SHA256}</string>')})
    res = run("adb.prefs_plaintext", make_ctx(android_target(), adb=adb_))
    assert res.status == "review" and "암호문·해시로 보이는 민감 키 2건" in res.summary and "키 보관 위치" in res.summary, (res.summary, res.evidence)
    assert any(SEALED in line for line in res.evidence)


# ---------------------------------------------------------------------------
# 상태, 날짜, 가린 값, 해시
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name, value", [
    ("password_yn", "Y"), ("pin_reg_yn", "N"), ("password_enabled", "Y"), ("pin_status", "REGISTERED"), ("password_type", "PIN6"), ("passcode_type", "NUMERIC_6"),
    ("password_changed_at", "2026-01-02"), ("password_change_date", "20260102"), ("password_change_dt", "20260102103055"), ("pwd_expire_date", "2026-12-31"),
    ("token_refresh_margin_sec", "300"), ("password_policy_text", "영문, 숫자, 특수문자를 섞어 8자 이상"),
    ("password_changed", "Wed Dec 30 10:20:30 GMT+09:00 2026"), ("password_modified", "Dec 30, 2026 10:20:30 AM"), ("token_refreshed", "2026년 12월 30일 오후 3:20"),
    ("token_expires_in", "3600"), ("pin_retry_cnt", "10000"), ("password_timeout", "30000"), ("token_rule", "8-20"), ("password_label", "Password screen A"), ("password_reset_url", "https://example.com/reset"),
    ("rrn", "900101-1XXXXXX"), ("jumin", "XXXXXX-1234567"), ("token", "로그인이 필요합니다"), ("auth_token", "expired"),
    ("rrn", "900101-1******"), ("jumin", "900101-*******"), ("card_no", "1234-56**-****-3456"), ("card_number", "1234-XXXX-XXXX-3456"), ("phone", "010-****-5678"),
    ("user_name", "홍*동"), ("email", "ki***@demo.test"),
], ids=lambda v: v[:24])
def test_state_date_and_masked_values_are_not_findings(name, value):
    assert set(everywhere(name, value).values()) == {"none"}, everywhere(name, value)
    assert not exposure.of(name, value)[0]


@pytest.mark.parametrize("name, value", [("pin_hash", SHA256), ("password", BCRYPT), ("password", hashlib.md5(b"raygun").hexdigest()), ("pin_salt", "a81f3c9e7b24d605"),
                                         ("password", "pbkdf2_sha256$310000$" + b64(16) + "$" + b64(32)), ("password", "P***w0rd!"), ("password", "{SHA-256}" + b64(32)),
                                         ("api_key_hash", SHA256), ("비밀번호_해시", SHA256), ("password", "[REDACTED]"), ("token", "eyJhbGci…x9Qk")], ids=lambda v: v[:24])
def test_hash_and_partly_masked_password_are_left_to_check(name, value):
    assert set(everywhere(name, value).values()) == {"review"}, everywhere(name, value)
    assert any(note in notes(name, value) for note in (storage.HASH_NOTE, storage.SEAL_PART_NOTE, storage.MASKED_NOTE))
    assert not exposure.of(name, value)[0]


@pytest.mark.parametrize("name, value, why", [
    ("password", "Enter your password", storage.WORDS_NOTE), ("password", "비밀번호를 입력하세요", storage.WORDS_NOTE), ("wifi_pw", "Not set", storage.WORDS_NOTE), ("password", "correct", storage.WORDS_NOTE),
    ("password_dt", "20260102", storage.COUNT_NOTE), ("password_day_off", "2026-01-02", storage.DATE_NOTE), ("password_retry", "100000", storage.COUNT_NOTE), ("pin_status", "482913", storage.COUNT_NOTE),
    ("auth_token", "123456", storage.COUNT_NOTE), ("rrn", "900101", storage.FRONT_NOTE), ("password_theme", "Dragonfly", ""),
], ids=lambda v: v[:24])
def test_values_that_may_be_a_secret_are_left_to_check(name, value, why):
    """상태나 안내 문구, 날짜, 짧은 숫자는 비밀번호로도 쓴다. 이름이 비밀값 자체를 뜻하면 빼지 않고 까닭과 함께 남긴다."""
    assert everywhere(name, value)["xml"] == "review" and "none" not in everywhere(name, value).values(), everywhere(name, value)
    assert why in notes(name, value)


@pytest.mark.parametrize("name, value", [
    ("password", "Summer2026!"), ("password", "qwer1234"), ("pin", "123456"), ("pin", "4829"), ("wifi_password", "19900101"), ("password", "20260102"), ("pin2", "20260102"), ("cvc", "123"),
    ("password", "correct horse battery staple"), ("password", "REGISTERED2026"), ("password_type", "Summer2026!"), ("password", "****Summer2026"[4:]),
    ("password_primary", "Dragon123"), ("wifi_pw", "a8XXXX1kd92k"), ("access_token", "서*늘|" + url64(32)), ("password", "비밀번호는 Dragon12!"),
], ids=lambda v: v[:24])
def test_short_and_dated_secrets_stay_vulnerable(name, value):
    """날짜로 만든 비밀번호, 상태를 뜻하는 이름 아래 적은 비밀번호를 상태로 보고 빼지 않는다."""
    assert "fail" in everywhere(name, value).values() and everywhere(name, value)["xml"] == "fail", everywhere(name, value)


def test_names_chosen_by_the_tester_keep_every_value(monkeypatch):
    """점검자가 민감하다고 지정한 이름의 값은 모양으로 빼지 않는다."""
    monkeypatch.setattr(storage.known, "named", lambda name: "비밀번호" if name == "login_state" else "")
    assert not storage.state_value("login_state", "Y") and not storage.unread("login_state", SHA256) and storage.state_value("password_yn", "Y")


# ---------------------------------------------------------------------------
# 주민등록번호, 카드번호와 자릿수가 같은 번호
# ---------------------------------------------------------------------------

RRN, CORP = "900101-1234568", "110111-1234567"
UNSURE = "640112-1234567"          # 생년월일로 읽히지만 무엇의 번호인지 적지 않은 값


@pytest.mark.parametrize("line, sure, unsure", [
    (f"주민등록번호 {RRN}", True, False), (f"rrn={RRN}", True, False), (f'{{"residentNo":"{RRN}"}}', True, False), (f"{RRN} (주민번호)", True, False),
    (f"법인등록번호 {CORP} 주식회사", False, False), (f"corp_no={CORP}", False, False), ("order 991332-1234567", False, False),
    (f"order {UNSURE}", False, True), (f"주민등록번호 {RRN}, 상품 번호 {UNSURE}", True, True),
    ("카드번호 1234-5678-9012-3456", True, False), ("결제 4111-1111-1111-1111", True, False), ("쿠폰 2026-1229-0001-2347", False, True),
])
def test_number_needs_its_name_to_be_certain(line, sure, unsure):
    """법인등록번호와 상품 번호도 여섯 자리와 일곱 자리이다: 이름이나 주변 글이 주민등록번호를 뜻할 때만 취약, 생년월일로 읽을 수 있으면 확인필요."""
    assert bool([*adb.shaped_spans(line)]) == sure and bool([*adb.shaped_spans(line, sure=False)]) == unsure
    assert bool(adb.scan_sensitive(line)) == sure and len(adb.scan_sensitive(line, doubtful=True)) == (sure or unsure)
    assert verdict(content("files/a.txt", line.encode())["found"]) == ("fail" if sure else "review" if unsure else "none")
    assert verdict(content("cache/a.html", f"<html><body>{line}</body></html>".encode())["found"]) == ("fail" if sure else "review" if unsure else "none")


def test_stored_number_is_judged_with_its_name():
    assert set(everywhere("rrn", RRN).values()) == {"fail"}
    assert set(everywhere("corp_no", CORP).values()) == {"none"} and set(everywhere("법인등록번호", CORP).values()) == {"none"}
    assert set(everywhere("sku", UNSURE).values()) == {"review"} == set(everywhere("memo", RRN).values())
    assert "주민등록번호 형식" in notes("memo", RRN)


def test_future_and_impossible_birth_dates_are_not_resident_numbers():
    year = time.localtime().tm_year % 100
    assert adb.born("9001011") and adb.born("0502283") and not adb.born("1101111")          # 1911년생
    assert not adb.born(f"{(year + 1) % 100:02d}01013") and not adb.born("9902301") and not adb.born("9013011")


def test_log_and_clipboard_ask_about_a_number_without_a_name():
    """로그와 클립보드의 이름 없는 번호는 확인필요로 두고 원문을 보여 준다. 앱이 복사하면서 적은 이름(label)도 근거로 본다."""
    def log(line: str):
        device = FakeAdb(shell={"pidof": "4242\n"})
        device.logcat = lambda *a, **k: f"12-29 10:00:00.000  4242  4242 I App: {line}\n"
        return run("adb.logcat_sensitive", make_ctx(android_target(), adb=device))

    assert log(f"주민등록번호 {RRN}").status == "fail"
    res = log(f"order {UNSURE}")
    assert res.status == "review" and any(UNSURE in line for line in res.evidence), (res.summary, res.evidence)
    assert log(f"법인등록번호 {CORP} 주식회사 가게").status not in ("fail", "review")

    def clip(label: str, text: str):
        return run("adb.clipboard", make_ctx(android_target(), adb=FakeAdb(shell={"dumpsys clipboard": f'Clipboard for user 0:\n  mPrimaryClip=ClipData {{ text/plain "{label}" {{T:{text}}} }}\n  mPrimaryClipPackage={PKG}\n'})))

    assert clip("계좌번호", "1234-5678-9012-3456").status == "fail" and clip("password", "Summer2026!").status == "fail"
    res = clip("label", UNSURE)
    assert res.status == "review" and any(UNSURE in line for line in res.evidence), (res.summary, res.evidence)
    assert clip("송장번호", "6409-1234-5678").status not in ("fail", "review")
    value = f"{IV}:{SEALED}"
    sealed = clip("access_token", value)          # 이름표는 비밀값인데 값은 암호문: 저장소와 같이 확인필요
    assert sealed.status == "review" and any(value in line and storage.SEALED_NOTE in line for line in sealed.evidence), (sealed.summary, sealed.evidence)
    assert clip("memo", value).status not in ("fail", "review")


def test_dump_lists_numbers_of_either_kind():
    """덤프 목록은 판정이 아니라 찾은 값의 목록이므로 이름을 알 수 없는 번호도 보여 준다."""
    found = memory.sensitive_strings(f"\0\0order {UNSURE}\0\0rrn={RRN}\0\0corp {CORP}\0\0".encode())
    assert any(UNSURE in line for line in found) and any(RRN in line for line in found) and not any(CORP in line for line in found)


# ---------------------------------------------------------------------------
# 자격증명이 아닌 토큰, 실행 시간
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["fcm_token", "fcmToken", "push_token", "csrf_token", "nextPageToken", "pageToken", "cancellationToken", "device_token"])
def test_tokens_that_are_not_credentials(name):
    assert adb.other_token(name) and "fail" not in everywhere(name, url64(48)).values(), everywhere(name, url64(48))


@pytest.mark.parametrize("name", ["access_token", "accessToken", "refresh_token", "authToken", "device_access_token", "token", "userToken", "session_token"])
def test_credential_tokens_are_not_excused(name):
    assert not adb.other_token(name)


def test_value_rules_do_not_slow_down_on_long_text():
    """긴 한 덩어리의 글을 낱말로 나누느라 화면과 점검이 멈추지 않아야 한다."""
    begin = time.perf_counter()
    for text in ("AKIA" * 15_000, "900101-1234568 " * 4_000, "*" * 60_000, "a:" * 30_000, "Aa1" * 20_000):
        for name in ("카드번호", "password", "access_token"):
            storage.stored_level(name, text), storage.unread(name, text), storage.state_value(name, text)
        [*adb.shaped_spans(text)], [*adb.shaped_spans(text, sure=False)]
    assert time.perf_counter() - begin < 5


# ---------------------------------------------------------------------------
# 암호문과 모양이 비슷한 원문. 위의 규칙이 이런 값을 암호문이나 상태로 보고 놓치면 안 된다
# ---------------------------------------------------------------------------

AWS = base64.b64encode(b"\x01\x0a\x03aws" + rnd(300)).decode()          # AWS 의 세션 토큰: 길이를 적고 발급처를 적는다


@pytest.mark.parametrize("name, value", [
    ("카드번호", "4539148803436467"), ("계좌번호", "301-0123-4567-81"), ("otp_secret", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"),
    ("enc_password", "DragonflySummer2026"), ("encryptedPin", "1234567890123456"), ("db_passphrase", b64(32) + "\n"), ("client_secret", b64(32) + "\n"),
    ("access_token", b64(128)), ("access_token", AWS), ("access_token", "FwoGZXIvYXdz" + b64(300)), ("access_token", url64(16) + "." + url64(32)), ("api_token", rnd(32).hex() + ":" + rnd(16).hex()),
    ("signing_key", rnd(40).hex()), ("secret_key", hashlib.sha512(b"raygun").hexdigest()[:80]),
], ids=lambda v: v[:24])
def test_plain_values_shaped_like_ciphertext_stay_vulnerable(name, value):
    where = everywhere(name, value)
    assert where["xml"] == where["json"] == where["db"] == "fail", where
    assert not any(why in notes(name, value) for why in storage.CLOSED_NOTES)


@pytest.mark.parametrize("name, value", [
    ("password", "U2FsdGVkX1" + b64(38)), ("password", f"ENC[{b64(16)}]"), ("access_token", f"{IV}::{b64(60)}"), ("access_token", f"{IV}#{b64(60)}"), ("access_token", f"[{IV}]{b64(60)}"),
    ("access_token", f"{b64(16)}_{b64(64)}"), ("access_token", b64(16) + b64(60)), ("access_token", b64(80).replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")),
    ("access_token", base64.urlsafe_b64encode(b"\x80" + (1767000000).to_bytes(8, "big") + rnd(16 + 64 + 32)).decode()), ("pin", f"{IV}:{b64(16)}:Ab3dEfg="), ("aes_key", "\n".join((b64(256)[:76], b64(256)[76:]))),
    ("db_key_enc", b64(48)), ("암호화된 비밀번호", b64(32)), ("password", str([n - 128 for n in rnd(32)]).replace(" ", "")),
], ids=lambda v: v[:24])
def test_other_ways_to_write_ciphertext_are_left_to_check(name, value):
    where = everywhere(name, value)
    assert where["xml"] == where["json"] == where["db"] == "review", where
    assert any(why in notes(name, value) for why in storage.CLOSED_NOTES)
    assert not exposure.of(name, value)[0]


def test_byte_array_with_readable_text_or_a_key_stays_vulnerable():
    """바이트 배열로 적었을 뿐 읽을 수 있는 비밀번호와 키는 원문이다."""
    for name, raw in (("password", b"Summer2026!Dragon"), ("aes_key", rnd(32))):
        for data in (list(raw), [n - 256 if n > 127 else n for n in raw]):
            assert verdict(content("files/a.json", json.dumps({name: data}).encode())["found"]) == "fail", (name, data)
            assert verdict(content("shared_prefs/a.xml", prefs_xml(f'<string name="{name}">{json.dumps(data)}</string>'))["found"]) == "fail", (name, data)


@pytest.mark.parametrize("text", ["enc_password=ENC({v})", "db_password = ENC({v})", 'enc_access_token: "{w}"', "password=[-75, -38, 12, 44, -120, 3, 99, -4, 55, 66, -77, 88, -99, 100, -111, 122]"])
def test_text_file_uses_the_whole_name_and_value(text):
    """일반 텍스트에서는 이름의 가운데부터 찾는다. 앞에 붙은 말(enc_)과 닫는 괄호까지 읽어야 암호문인지 안다."""
    found = content("files/a.conf", text.format(v=b64(16), w=b64(48)).encode())["found"]
    assert verdict(found) == "review", found
    assert verdict(content("files/a.conf", b"enc_password=Summer2026!")["found"]) == "fail"
    assert verdict(content("files/a.conf", f"db_password={b64(32)}".encode())["found"]) == "fail"


def test_nonce_empty_iv_and_other_rows_do_not_make_a_token_ciphertext():
    """로그인 요청의 nonce, 비어 있거나 읽을 수 있는 iv, 다른 행의 iv 는 이 값이 암호문이라는 근거가 아니다."""
    token = b64(48)
    for more, expected in (({"nonce": url64(16)}, "fail"), ({"iv": None}, "fail"), ({"iv": ""}, "fail"), ({"iv": 3}, "fail"), ({"iv": "sample-text-only"}, "fail"), ({"iv": rnd(16).hex()}, "review"),
                           ({"iv": list(rnd(12))}, "review")):
        assert verdict(content("files/a.json", json.dumps({"access_token": token, **more}).encode())["found"]) == expected, more

    def rows(*values: tuple) -> str:
        base = make_db("CREATE TABLE t (id INTEGER PRIMARY KEY, access_token TEXT, iv TEXT)", *[("INSERT INTO t VALUES (?, ?, ?)", (i, *v)) for i, v in enumerate(values)])
        return verdict(storage.DatabaseJudge(storage.compile_rules(None), "databases/a.db", lambda: False).run(storage.DatabaseParts(main=base))["found"])
    assert rows((token, IV)) == "review" and rows((token, IV), (b64(48, "2"), None)) == "fail"


def test_iv_in_another_row_of_a_name_and_value_table():
    """이름과 값을 행마다 적은 표에서는 access_token_iv 라는 이름의 행이 IV 이다."""
    for first in (True, False):
        rows = [("access_token", b64(48)), ("access_token_iv", IV)]
        base = make_db("CREATE TABLE kv (key TEXT, value TEXT)", *[("INSERT INTO kv VALUES (?, ?)", r) for r in (rows if first else rows[::-1])])
        found = storage.DatabaseJudge(storage.compile_rules(None), "databases/a.db", lambda: False).run(storage.DatabaseParts(main=base))["found"]
        assert verdict(found) == "review", found


def test_object_in_a_secret_column_is_judged_by_its_own_names():
    """객체를 넣은 컬럼은 컬럼의 이름이 아니라 안쪽의 이름과 값으로 판정한다."""
    for body, expected in (({"type": "guest", "step": 3}, "review"), ({"step": 3}, "none"), ({"access_token": JWT}, "fail"), ({"value": "Summer2026!"}, "fail")):
        base = make_db("CREATE TABLE t (id INTEGER PRIMARY KEY, password TEXT)", ("INSERT INTO t VALUES (1, ?)", (json.dumps(body),)))
        found = storage.DatabaseJudge(storage.compile_rules(None), "databases/a.db", lambda: False).run(storage.DatabaseParts(main=base))["found"]
        assert verdict(found) == expected, (body, found)
        assert "저장 값 없음" not in str(found)


def test_columns_with_only_ciphertext_are_counted_apart():
    """암호문만 든 컬럼은 SQLite 점검의 요약에서도 따로 센다. 시각만 든 컬럼을 비어 있다고 적지 않는다."""
    base = make_db("CREATE TABLE t (id INTEGER PRIMARY KEY, password TEXT, ga_session_id TEXT)", ("INSERT INTO t VALUES (1, ?, ?)", (BCRYPT, "1767000000")))
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=FakeAdb(files={"databases/a.db": base})))
    assert res.status == "review" and "암호문·해시로 보이는 민감 키 1건" in res.summary, (res.summary, res.evidence)
    assert "저장 값 없음" not in "\n".join(res.evidence)


def test_large_csv_cell_keeps_the_rows_read_before_it():
    """한 칸이 해석 상한을 넘는 CSV 도 그 앞의 행은 판정한다."""
    rows = f"id,password\n1,Summer2026!\n2,{'가' * 140_000}\n"
    rec = content("files/a.csv", rows.encode())
    assert any(f["level"] == "fail" and "Summer2026!" in f["text"] for f in rec["found"]), rec["found"]


def test_masked_name_does_not_hide_the_address():
    assert storage.personal_name("address", "서울특별시 강남구 테헤란로 123 101동 홍*동") == storage.ADDRESS
    assert storage.personal_name("address", "서울*** ***") is None and storage.personal_name("phone", "010-****-5678") is None


@pytest.mark.parametrize("line, sure, unsure", [
    (f'{{"type":"join","주민등록번호":"","userName":"kim","residentRegistrationNumber":"{RRN}"}}', True, False), (f"주민등록번호\n{RRN}", True, False),
    (f"주민등록번호 확인을 마친 회원의 접수번호 {UNSURE}", False, True), (f"주민번호 조회, 법인등록번호 {CORP}", False, False), ("카드뉴스 신청 2026-1229-0001-2347", False, True),
    ("쿠폰 2026-1229-0001-2347 카드 할인과 중복 불가", False, True), ("2026-1229-0001-2347 (카드번호)", True, False), (f"주민등록번호 {CORP}", True, False),
])
def test_nearest_name_decides_what_the_number_is(line, sure, unsure):
    """번호 바로 앞에 적은 `…번호` 가 그 번호의 이름이다. 한 줄에 적은 긴 요청에서는 이름이 멀리 있고, 화면을 옮겨 적은 글에서는 윗줄에 있다."""
    assert bool([*adb.shaped_spans(line)]) == sure and bool([*adb.shaped_spans(line, sure=False)]) == unsure


def test_one_line_file_with_many_numbers_is_fast():
    """줄바꿈 없이 적은 큰 파일에서 번호마다 줄 전체를 다시 읽지 않는다."""
    line = " ".join(f"order {UNSURE}" for _ in range(40_000))
    began = time.perf_counter()
    assert sum(1 for _ in adb.shaped_spans(line, sure=False)) == 40_000
    assert time.perf_counter() - began < 20


@pytest.mark.parametrize("name, other", [("login_csrf_token", True), ("login_push_token", True), ("instance_id_token", True), ("xsrfToken", True), ("google_id_token", False), ("device_access_token", False),
                                         ("push_auth_token", False), ("access_token", False)])
def test_word_before_token_tells_what_it_is(name, other):
    assert adb.other_token(name) == other


def test_pass_that_is_not_a_password():
    """합격률과 탑승권의 pass 는 비밀번호가 아니다."""
    assert storage.stored_kind("pass_rate") != "strong" and storage.stored_kind("boarding_pass_id") != "strong"
    assert all(storage.stored_kind(n) == "strong" for n in ("user_pass", "db_pass", "pass", "pass_enc", "passwd"))


def test_log_leaves_ciphertext_and_hashes_to_check():
    """로그에 적은 암호문과 해시도 기기 파일과 같이 확인필요로 두고 까닭과 원문을 보여 준다. 숫자만 있는 카드번호는 암호문이 아니다."""
    assert adb.scan_sensitive("cardNo: 5409260012345678") and not storage.unread("card_no", "5409260012345678")
    def log(line: str):
        device = FakeAdb(shell={"pidof": "4242\n"})
        device.logcat = lambda *a, **k: f"12-29 10:00:00.000  4242  4242 I App: {line}\n"
        return run("adb.logcat_sensitive", make_ctx(android_target(), adb=device))

    for line in (f"access_token={b64(80)}", f"encryptedPassword={b64(32)}", "access_token=yMnKy8zNzs/Q0dLT:" + b64(48)):
        res = log(line)
        assert res.status != "fail" and (res.status != "review" or any(line in e for e in res.evidence)), (line, res.summary, res.evidence)
    assert log(f"access_token={JWT}").status == "fail" and log("password=Summer2026!").status == "fail"


def test_storage_tab_does_not_mark_what_the_check_calls_ciphertext():
    """저장소 표의 강조와 점검의 판정이 다른 말을 하지 않는다."""
    assert not parse.cell("access_token", b64(80)).x and not parse.cell("pin_hash", SHA256).x and parse.cell("access_token", JWT).x and parse.cell("password", "Summer2026!").x


def test_storage_tab_uses_the_iv_stored_beside_the_value():
    """같은 묶음에 IV 를 함께 적은 값은 설정 파일, JSON, 표 어디서나 드러난 값으로 표시하지 않는다."""
    token = b64(48)

    def lit(path: str, data: bytes) -> bool:
        return any(c.x for t in parse.parse_file(path, data, platform="android").tables for cells in t.rows for c in cells)
    for iv, expected in ((IV, False), ("", True)):
        assert lit("shared_prefs/a.xml", prefs_xml(f'<string name="access_token">{token}</string>', f'<string name="access_token_iv">{iv}</string>')) == expected
        assert lit("files/a.json", json.dumps({"auth": {"access_token": token, "iv": iv}}).encode()) == expected
        assert lit("databases/a.db", make_db("CREATE TABLE t (id INTEGER PRIMARY KEY, access_token TEXT, iv TEXT)", ("INSERT INTO t VALUES (1, ?, ?)", (token, iv)))) == expected


# ---------------------------------------------------------------------------
# 비밀값의 성질을 적은 이름, 거의 가리지 않은 값, 암호화한 객체
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name, value", [
    ("password_mode", "Dragon99"), ("login_password_type", "Dragon123"), ("비밀번호 힌트", "dragon123"), ("password_backup", "Summer2026!"), ("jwt_secret_key", "AESshzd2ymzSVIPdQp/TCg=="),
], ids=lambda v: v[:24])
def test_password_under_a_descriptive_name_stays_vulnerable(name, value):
    """종류나 방식을 뜻하는 이름 아래에 비밀번호를 적은 앱도 있다. AES 로 시작하는 base64 키는 암호문의 표기가 아니다."""
    assert everywhere(name, value)["xml"] == "fail" == everywhere(name, value)["db"], everywhere(name, value)


@pytest.mark.parametrize("name, value", [
    ("private_key_alias", "demo_key_alias_v1"), ("master_key_alias", "_androidx_security_master_key_"), ("id_token_claims", "sub,email,name"), ("auth_token_source", "KAKAO"), ("otp_issuer", "DemoBank"),
    ("password_autofill", "newPassword"), ("api_key_name", "prod-key"), ("password_rule", "8~20자"), ("passwordPolicy", "영문/숫자/특수문자 8~20자"), ("비밀번호_종류", "숫자6자리"), ("pin_type", "1234"),
    ("secret_answer", "우리 집 강아지 이름"), ("credential", "id: kim pw: dragonfly"), ("card_number", "4539148803436***"), ("password_hash", "-1861353340"), ("encAuthKey", b64(48)),
    ("access_token", "U2FsdGVkX18%2F" + b64(40).replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")), ("session_csrf_token", url64(32)),
], ids=lambda v: v[:24])
def test_settings_and_doubtful_values_are_left_to_check_in_every_store(name, value):
    """XML·JSON·SQLite 의 판정이 같다. 값을 알 수 없게 되지 않도록 목록에서 빼지는 않는다."""
    where = everywhere(name, value)
    assert where["xml"] == where["json"] == where["db"] == "review", where


@pytest.mark.parametrize("name, value", [("password_field_id", "2131230987"), ("tokenId", "8412"), ("password_error_msg", "비밀번호가 맞지 않습니다"), ("password_check", "-1"), ("instance_id_token", url64(32))],
                         ids=lambda v: v[:24])
def test_identifiers_and_messages_are_not_findings(name, value):
    assert "fail" not in everywhere(name, value).values() and everywhere(name, value)["xml"] == everywhere(name, value)["db"] == "none", everywhere(name, value)


def test_object_with_ciphertext_and_iv_is_left_to_check():
    """CryptoJS·SJCL 이 만드는 {"ct": 암호문, "iv": …, "s": salt} 는 바깥 이름이 토큰이어도 암호문이다. 값을 그대로 담은 객체는 취약이다."""
    sealed, plain = {"ct": b64(71), "iv": rnd(16).hex(), "s": rnd(8).hex()}, {"value": JWT, "type": "bearer"}
    for body, expected in ((sealed, "review"), (plain, "fail")):
        found = content("files/a.json", json.dumps({"access_token": body}).encode())["found"]
        assert verdict(found) == expected, found
        assert verdict(content("shared_prefs/a.xml", prefs_xml(f'<string name="access_token">{json.dumps(body).replace(chr(34), "&quot;")}</string>'))["found"]) == expected


def test_parts_of_a_resident_number():
    """주민등록번호를 둘로 나누어 저장하면 앞자리는 생년월일이므로 확인필요, 뒷자리는 취약이다. 어느 쪽이든 저장소 표에 표시한다."""
    assert everywhere("rrnFront", "880417")["xml"] == "review" and everywhere("rrnBack", "1980427")["xml"] == "fail"
    assert parse.cell("rrnFront", "880417").x and parse.cell("rrnBack", "1980427").x


def test_card_word_must_name_the_number():
    """화면 구성의 cardList 와 card_template_code 는 카드번호의 이름이 아니다. 카드사 앞자리와 검증 숫자가 맞으면 이름과 관계없이 카드번호이다."""
    odd, real = "2026-0102-1234-5678", "4111-1111-1111-1111"
    for name in ("card_template_code", "greeting_card_serial"):
        assert verdict(content("files/a.json", json.dumps({name: odd}).encode())["found"]) == "review" and verdict(content("files/a.json", json.dumps({name: real}).encode())["found"]) == "fail"
    assert verdict(content("files/a.json", json.dumps({"cardList": [{"id": odd, "type": "banner"}]}).encode())["found"]) == "review"
    for name in ("card_no", "cardNumber", "credit_card", "카드번호"):
        assert verdict(content("files/a.json", json.dumps({name: odd}).encode())["found"]) == "fail", name


@pytest.mark.parametrize("name, method", [("password_hash", "SHA-256"), ("passwordHash", "pbkdf2_sha256"), ("encryptedPassword", "AES/CBC/PKCS5Padding"), ("비밀번호_해시", "SHA-256")])
def test_the_name_of_an_algorithm_is_not_a_password(name, method):
    """해시라는 이름에 방법만 적은 설정을 평문 비밀번호로 판정하던 경우. 같은 이름의 읽을 수 있는 값은 그대로 취약이다."""
    assert "fail" not in everywhere(name, method).values()
    assert everywhere(name, "Summer2026!") == dict.fromkeys(("xml", "json", "nested", "csv", "db"), "fail")


# ---------------------------------------------------------------------------
# 세션 번호: session 이라는 말뿐인 이름의 UUID 와 16진수를 로그인 자격증명으로 판정하던 경우. 분석 도구가 방문을 세는 번호도 이름과 모양이 같다

VISIT, VISIT_HEX = "3f1c9a52-7b0e-4d86-9f35-c2a8e4617d90", "3f1c9a527b0e4d869f35c2a8e4617d90"
EVERY = ("xml", "json", "nested", "csv", "db")


@pytest.mark.parametrize("name, value", [("session_id", VISIT), ("session_id", VISIT_HEX), ("sessionId", VISIT_HEX), ("last_session_id", VISIT)])
def test_a_session_number_without_a_word_of_login_is_left_to_check(name, value):
    assert everywhere(name, value) == dict.fromkeys(EVERY, "review") and storage.SESSION_NOTE in notes(name, value)


@pytest.mark.parametrize("name, value", [("session_token", VISIT_HEX), ("session_key", VISIT_HEX), ("auth_session_id", VISIT_HEX), ("login_session_id", url64(24)), ("access_token", VISIT_HEX)])
def test_a_session_value_that_belongs_to_a_login_stays_vulnerable(name, value):
    assert everywhere(name, value) == dict.fromkeys(EVERY, "fail")


@pytest.mark.parametrize("name", ["session_id", "token", "user_token", "TKN"])
def test_a_random_value_whose_name_does_not_say_its_use_is_left_to_check(name):
    """글자가 많아 우연한 번호는 아니지만 무엇에 쓰는 값인지는 이름이 말하지 않는다."""
    value = url64(24)
    assert everywhere(name, value) == dict.fromkeys(EVERY, "review") and storage.KIND_NOTE in notes(name, value)
    assert everywhere(f"access_{name}" if "session" not in name else f"login_{name}", value) == dict.fromkeys(EVERY, "fail")


def test_a_session_number_seen_in_the_traffic_of_the_app_is_a_credential():
    """앱이 서버에 보내는 것을 보았거나 점검자가 등록한 값은 로그인에 쓰는 값이다."""
    for seen in ({"learned": [known.learned("session_token", VISIT_HEX, "로그인 응답")]}, {"learned": [known.learned("SID", VISIT_HEX, "Set-Cookie", cookie=True)]}, {"values": [(VISIT_HEX, "토큰")]}):
        with known.using(**seen):
            assert everywhere("session_id", VISIT_HEX) == dict.fromkeys(EVERY, "fail"), seen
    assert everywhere("session_id", VISIT_HEX) == dict.fromkeys(EVERY, "review")


def test_the_session_number_of_a_known_sdk_file_is_not_a_finding():
    body = json.dumps({"session_id": VISIT, "sessionId": VISIT_HEX}).encode()
    assert content("files/firebaseSessions/sessionDataStore.data", body)["found"] == []
    assert content("files/datastore/firebase_session_Y29t_data.preferences_pb", body)["found"] == []
    assert verdict(content("files/session.json", body)["found"]) == "review"
    # 같은 파일이라도 로그인에 쓰는 값은 그대로 취약이다
    assert verdict(content("files/firebaseSessions/sessionDataStore.data", json.dumps({"access_token": url64(24)}).encode())["found"]) == "fail"


# ---------------------------------------------------------------------------
# 휴대폰번호: 고객센터나 매장의 번호를 사용자의 개인정보로 판정하던 경우

PHONE = "010-1234-5678"


def table(name: str, column: str, value: str) -> str:
    base = storage.DatabaseParts(main=make_db(f'CREATE TABLE {name} (id INTEGER PRIMARY KEY, "{column}" TEXT)', (f"INSERT INTO {name} VALUES (1, ?)", (value,))))
    return verdict(storage.DatabaseJudge(storage.compile_rules(None), "databases/a.db", lambda: False).run(base)["found"])


@pytest.mark.parametrize("name", ["phone", "customer_center_tel", "store_phone", "memo", "notice"])
def test_a_phone_number_alone_does_not_tell_whose_it_is(name):
    assert everywhere(name, PHONE) == dict.fromkeys(EVERY, "review") and adb.PHONE_NOTE in notes(name, PHONE)
    assert everywhere(name, "900101-1234568 주민등록번호") == dict.fromkeys(EVERY, "fail")


@pytest.mark.parametrize("name", ["user_phone", "userPhone", "customerPhone", "my_mobile", "member_phone_no"])
def test_a_phone_number_under_the_name_of_the_user_stays_vulnerable(name):
    assert everywhere(name, PHONE) == dict.fromkeys(EVERY, "fail")


def test_the_object_or_table_around_a_phone_number_names_its_owner():
    for owner, expected in (("user", "fail"), ("profile", "fail"), ("stores", "review"), ("cs_center", "review")):
        assert verdict(content("files/a.json", json.dumps({owner: {"id": 7, "phone": PHONE}}).encode())["found"]) == expected, owner
        assert table(owner, "phone", PHONE) == expected, owner


def test_a_phone_number_the_assessor_registered_is_vulnerable_wherever_it_is():
    for registered in (PHONE, "01012345678", "+82 10-1234-5678"):
        with known.using([(registered, "")]):
            assert everywhere("memo", PHONE)["xml"] == everywhere("memo", PHONE)["db"] == "fail", registered
            assert verdict(content("files/notes.txt", f"문의 {PHONE}".encode())["found"]) == "fail", registered
    with known.using([("010-9999-0000", "")]):
        assert everywhere("memo", PHONE)["xml"] == "review"


# ---------------------------------------------------------------------------
# 공개 키: 앱에 넣어 배포하는 Google API 키를 저장한 비밀값으로 판정하던 경우

GOOGLE_KEY = "AI" + "za" + "SyD0123456789abcdefghijklmnopqrstuv"


@pytest.mark.parametrize("name", ["api_key", "google_api_key", "maps_api_token"])
def test_a_public_google_key_is_left_to_check(name):
    assert everywhere(name, GOOGLE_KEY)["xml"] == everywhere(name, GOOGLE_KEY)["db"] == "review" and "fail" not in everywhere(name, GOOGLE_KEY).values()
    assert everywhere(name, url64(29)) == dict.fromkeys(EVERY, "fail")


# ---------------------------------------------------------------------------
# 같은 세 가지를 로그에서

UNSURE_LINES = {PHONE: adb.PHONE_NOTE, f"고객센터 {PHONE}": adb.PHONE_NOTE, "tel:01012345678 dial": adb.PHONE_NOTE, f'store={{"name":"강남점","tel":"{PHONE}"}}': adb.PHONE_NOTE, f"Store(id=7, phone={PHONE})": adb.PHONE_NOTE,
                f"session_id={VISIT_HEX}a81f3c9e": storage.SESSION_NOTE, f"firebase_api_key={GOOGLE_KEY}": storage.PUBLIC_NOTE}
LEAKS = [f"user_phone={PHONE}", f'{{"user":{{"name":"kim","phone":"{PHONE}"}}}}', f"User(id=7, phone={PHONE})", "주민등록번호 900101-1234568", "card 4111-1111-1111-1111", "password=Summer2026!",
         f"session_token={VISIT_HEX}a81f3c9e", f"Cookie: JSESSIONID={VISIT_HEX}", f"firebase_api_key={url64(29)}"]


def test_the_same_values_in_the_logs_of_both_systems():
    for line, note in UNSURE_LINES.items():
        hits, unsure = adb._judge_lines([f"12-30 10:00:05.000 100 100 D/user: {line}"])
        assert hits == [] and any(note in found for found in unsure), (line, hits, unsure)
        assert scan_syslog_sensitive([f"Dec 30 10:00:00 iPhone App(user)[12] <Notice>: {line}"])[0] == [], line
    for line in LEAKS:
        assert adb._judge_lines([f"12-30 10:00:05.000 100 100 D/app: {line}"])[0] and scan_syslog_sensitive([f"Dec 30 10:00:00 iPhone App[12] <Notice>: {line}"])[0], line
    with known.using([(PHONE, "")]):
        assert adb._judge_lines(["12-30 10:00:05.000 100 100 D/app: 고객센터 01012345678"])[0]


def test_the_screen_still_marks_every_readable_phone_number():
    """노란 표시는 판정이 아니라 읽을 수 있는 값의 자리이다."""
    for line in (f"고객센터 {PHONE}", f"user_phone={PHONE}"):
        assert [line[start:end] for start, end, _label in exposure.spans(line)] == [PHONE], line
    assert exposure.of("store_phone", PHONE)[0] and exposure.of("user_phone", PHONE)[0]
