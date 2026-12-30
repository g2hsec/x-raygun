"""저장소 판정의 회귀 시험: Proto DataStore 의 중첩 값을 양호로 판정하던 경우와, Firebase SDK 가 만든 설치 식별 토큰을 취약으로 판정하던 경우.

기기와 자료를 만드는 함수는 test_unproven_storage 의 것을 쓴다. 모든 값은 시험용으로 지어낸 값이다.
"""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_unproven_storage import (
    BENIGN, HEX32, JWT, NOTES_DB, OPAQUE, PREFS, RND, SIGNED_IN, Device, b64url, datastore, field, prefs, run, scan_prefs, sealed_keyset, text_of, tink_keyset)
from xraygun.checks import android_storage as storage
from xraygun.checks.base import is_support_only

PASSWORD = "P@ssw0rd!2024"
PROTO = "files/datastore/user.pb"


def entry(key: str, value: bytes | str | int) -> bytes:
    """protobuf map 의 항목 (1번 이름, 2번 값)."""
    return field(1, key.encode()) + field(2, value.encode() if isinstance(value, str) else value)


def judged(name: str, data: bytes) -> dict:
    return storage.Analyser(storage.compile_rules(None)).content(name, data, len(data))


# ---------------------------------------------------------------------------
# Proto DataStore: 스키마가 다른 protobuf 를 Preferences DataStore 로 읽어 값을 버리던 문제
# ---------------------------------------------------------------------------

def deep(levels: int, body: bytes) -> bytes:
    for _ in range(levels):
        body = field(3, body)
    return body


@pytest.mark.parametrize("name, body, shown", [
    (PROTO, field(1, entry("password", PASSWORD)), f"password = {PASSWORD}"),
    (PROTO, field(1, entry("theme", "dark")) + field(1, entry("password", PASSWORD)), f"password = {PASSWORD}"),
    (PROTO, field(1, 3) + field(7, entry("password", PASSWORD)), f"필드 7.password = {PASSWORD}"),
    (PROTO, field(1, entry("access_token", "9f8e7d6c5")), "access_token = 9f8e7d6c5"),
    (PROTO, field(1, entry("access_token", "B0" + "Zk7Lq2vN" * 6)), "access_token = B0" + "Zk7Lq2vN" * 6),
    (PROTO, field(1, entry("access_token", field(1, OPAQUE.encode()) + field(2, 1767225600))), f"access_token(객체) = {OPAQUE}"),
    (PROTO, field(4, field(1, b"password") + field(2, PASSWORD.encode()) + field(3, 1767225600)), f"password = {PASSWORD}"),
    (PROTO, field(1, entry("pin", 482913)), "pin = 482913"),
    (PROTO, field(1, field(1, JWT.encode())), JWT),
    (PROTO, deep(90, entry("password", PASSWORD)), f"password = {PASSWORD}"),
    ("files/datastore/user.preferences_pb", field(1, entry("password", field(5, PASSWORD.encode()) + field(9, 1))), f"password(객체) = {PASSWORD}"),
    ("files/user.pb", field(1, entry("password", PASSWORD)), f"password = {PASSWORD}"),
    ("files/session.bin", field(2, field(1, entry("password", PASSWORD))), f"필드 2.1.password = {PASSWORD}"),
], ids=["map", "two entries", "map beside a number", "nine letters read as a double", "text read as bytes", "message value", "key-value message", "integer value", "nested JWT",
        "90 levels", "preferences name, other schema", "outside datastore", "no extension"])
def test_nested_proto_values_are_judged_like_stored_pairs(name, body, shown):
    """map·중첩 메시지·반복 필드의 값도 이름과 값으로 판정하고, 증적에는 저장된 값을 그대로 적는다."""
    res = scan_prefs({name: body})
    assert res.status == "fail" and shown in text_of(res), (res.summary, res.evidence)
    assert "e-51" not in text_of(res) and any("protobuf(스키마 미상" in e for e in res.evidence), res.evidence


def test_nested_message_without_names_shows_every_text():
    """이름이 없는 중첩 메시지(전자우편과 비밀번호)는 뜻을 알 수 없으므로 값을 보여 주고 확인필요로 둔다."""
    res = scan_prefs({PROTO: field(1, field(1, b"kim.test@example.com") + field(2, PASSWORD.encode()))})
    assert res.status == "review" and "[이메일] kim.test@example.com" in text_of(res) and f"필드 1.2 = {PASSWORD}" in text_of(res), (res.summary, res.evidence)


TOKEN40 = "Zk7Lq2vNw9Tb4XcRmP3sYh8KdF6gJ1aE5uQ0oWiB"
PHRASE = "abandon ability able about above absent absorb abstract absurd abuse access accident"


@pytest.mark.parametrize("value", ["S3cretPw!", "S3cretPw!7", PASSWORD, TOKEN40[:32], "6f1c2d3e-4b5a-4c7d-8e9f-0a1b2c3d4e5f", TOKEN40, HEX32, TOKEN40 * 4],
                         ids=lambda v: f"{len(v)} letters")
def test_nested_text_is_the_stored_value_for_every_field_number(value):
    """4번 이상의 필드는 번호와 길이가 글자와 같은 바이트일 수 있다. 안쪽 메시지의 글은 필드 번호와 관계없이 저장된 값 그대로 적고 같은 수준으로 판정한다."""
    for key in ("password", "db_key"):
        records = [judged(PROTO, field(1, entry(key, field(number, value.encode()))) + field(9, 1)) for number in range(1, 20)]
        levels = {x["level"] for x in records[0]["found"]}
        for number, record in enumerate(records, 1):
            shown = [x["text"] for x in record["found"]]
            assert len(shown) == 1 and f"필드 1.{key}(객체) = {value}" in shown[0] and {x["level"] for x in record["found"]} == levels, (number, record)
            assert "두 가지로" not in record["why"], (number, record)


def test_nested_texts_are_not_merged_into_one():
    """필드가 둘 이상인 안쪽 메시지는 필드마다 나누어 적는다. 단계가 깊어도 같다."""
    device = "6f1c2d3e-4b5a-4c7d-8e9f-0a1b2c3d4e5f"
    session = field(4, TOKEN40.encode()) + field(5, device.encode())
    res = scan_prefs({PROTO: field(1, 3) + field(2, session)})
    assert res.status == "review" and f"필드 2.4 = {TOKEN40}, 필드 2.5 = {device}" in text_of(res) + str(res.evidence), (res.summary, res.evidence)
    assert f"필드 2.7.4 = {TOKEN40}, 필드 2.7.5 = {device}" in judged(PROTO, field(2, field(7, session)))["why"]


def test_value_readable_as_text_and_message_is_shown_both_ways():
    """번호와 길이가 모두 영문자·숫자이면 토큰의 첫 두 글자와 구분할 수 없다: 두 가지로 모두 판정하고 그 자리를 사유에 적는다."""
    value = TOKEN40 + "aB3dE5gH"
    assert field(8, value.encode()) == b"B0" + value.encode()
    record = judged(PROTO, field(1, entry("access_token", "B0" + value)))
    found = [x["text"] for x in record["found"] if x["level"] == "fail"]
    assert any(f"access_token = B0{value}" in x for x in found) and any(f"access_token(객체) = {value}" in x for x in found), record
    assert "글인지 메시지인지 알 수 없는 값 1개는 두 가지로 판정(필드 1.access_token)" in record["why"]


def test_control_tokens_are_not_read_as_messages():
    """대조: 임의로 만든 토큰·키의 흔한 길이에서는 값이 메시지로 읽히지 않고 저장된 그대로 판정된다."""
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    for size in (16, 24, 32, 40, 44, 64):
        for _ in range(150):
            for value in ("".join(RND.choices(letters, k=size)), RND.randbytes(size // 2).hex()):
                record = judged(PROTO, field(1, entry("access_token", value)))
                assert any(x["level"] == "fail" and f"access_token = {value}" in x["text"] for x in record["found"]) and "두 가지로" not in record["why"], (value, record)


@pytest.mark.parametrize("body, shown", [
    (field(4, TOKEN40.encode()), f"필드 4 = {TOKEN40}"),
    (field(4, TOKEN40.encode()) + field(5, HEX32.encode()), f"필드 4 = {TOKEN40}, 필드 5 = {HEX32}"),
    (field(8, (TOKEN40 + "aB3dE5gH").encode()), "protobuf 일 수 있음(글로 판정)"),
], ids=["one field", "two fields", "letters only"])
def test_proto_outside_datastore_that_reads_as_text_is_never_a_pass(body, shown):
    """확장자와 자리로 알 수 없는 protobuf 도 글로 읽어 양호로 판정하지 않는다."""
    res = run(PREFS, Device({"shared_prefs/app.xml": SIGNED_IN, "files/state.bin": body}))
    assert res.status == "review" and any(shown in e for e in res.evidence), (res.summary, res.evidence)


def test_unnamed_texts_put_likely_secrets_first_and_count_the_rest():
    """이름 없는 글은 비밀값의 모양인 것부터 적고, 적지 않은 글은 개수로 알린다."""
    plain = [b"ko", b"dark", b"home"]
    body = b"".join(field(n, v) for n, v in enumerate([*plain, PASSWORD.encode(), TOKEN40.encode()], 1))
    res = scan_prefs({PROTO: body})
    assert res.status == "review" and any(f"글 필드 4 = {PASSWORD}, 필드 5 = {TOKEN40}, 필드 1 = ko, 필드 2 = dark, 필드 3 = home)" in e for e in res.evidence), res.evidence
    why = judged(PROTO, b"".join(field(n, v) for n, v in enumerate(plain * 4 + [PASSWORD.encode()], 1)))["why"]
    assert f"글 필드 13 = {PASSWORD}, 필드 1 = ko" in why and "외 7개" in why, why
    why = judged(PROTO, b"".join(field(n, f"S3cretPw!{n}".encode()) for n in range(1, 31)))["why"]
    assert "필드 20 = S3cretPw!20 외 10개" in why, why


def test_phrase_inside_an_object_is_judged_like_a_direct_value():
    """복구 문구를 값으로 담은 객체는 JSON 과 protobuf 모두 이름에 바로 저장한 문구처럼 취약이다. 문구가 아닌 문장은 취약이 아니다."""
    for name, make in (("files/wallet.json", lambda text: json.dumps({"mnemonic": {"value": text}}).encode()), (PROTO, lambda text: field(1, entry("mnemonic", field(1, text.encode()))))):
        res = scan_prefs({name: make(PHRASE)})
        assert res.status == "fail" and f"mnemonic(객체) = {PHRASE}" in text_of(res), (res.summary, res.evidence)
        assert not [x for x in judged(name, make("Write these words down and keep them in a safe place."))["found"] if x["level"] == "fail"], name


@pytest.mark.parametrize("body", [
    field(1, entry("theme", "dark")) + field(1, entry("lang", "ko")),
    field(1, entry("password", "비밀번호 입력")),
    field(1, entry("offset", b"\x01\x02\xff")),
    field(1, entry("retry", field(1, 3) + field(2, 5))),
], ids=["clean map", "screen text", "bytes", "numbers"])
def test_unknown_proto_schema_is_never_a_pass(body):
    """스키마를 모르는 protobuf 는 발견이 없어도 양호의 근거가 아니고, 화면 문구는 취약이 아니다."""
    res = scan_prefs({PROTO: body})
    assert res.status == "review" and res.data["unread"] == 1, (res.summary, res.evidence)


@pytest.mark.parametrize("name", [PROTO, "files/user.pb", "files/datastore/user.preferences_pb"])
def test_cut_proto_files_are_never_judged_clean(name):
    for body in (field(1, entry("password", PASSWORD)), field(1, entry("api_token", OPAQUE * 3)), field(1, (OPAQUE * 2).encode()),
                 field(1, field(1, b"kim.test@example.com") + field(2, PASSWORD.encode()))):
        for size in range(4, len(body)):
            assert judged(name, body[:size])["state"] == storage.UNREAD, (name, body[:size])
    kept = judged(name, field(1, entry("password", PASSWORD)) + field(1, entry("theme", "dark"))[:-2])       # 잘리기 전의 항목은 판정한다
    assert kept["state"] == storage.UNREAD and any(x["level"] == "fail" and PASSWORD in x["text"] for x in kept["found"]), kept


def test_encrypted_values_in_a_proto_are_not_plaintext_findings():
    """대조: 암호문과 암호화한 키셋은 취약이 아니며, 해석하지 못한 값의 자리를 사유에 적는다. 평문 키셋은 안쪽에 있어도 취약이다."""
    for _ in range(200):
        body = field(1, entry("access_token", b"\x01" + RND.randbytes(60))) + field(1, entry("password", RND.randbytes(32)))
        assert not [x for x in judged(PROTO, body)["found"] if x["level"] == "fail"], body
    body = field(1, entry("access_token", b"\x01\xff" + b"\x80\x81" * 20))
    assert "값 1개 해석 불가(필드 1.access_token)" in judged(PROTO, body)["why"]
    assert not judged(PROTO, field(4, sealed_keyset()))["found"]
    assert [x["level"] for x in judged(PROTO, field(4, tink_keyset()))["found"]] == ["fail"]


def test_proto_limits_leave_the_file_unread(monkeypatch):
    """단계와 필드 수의 상한을 넘은 파일은 양호의 근거가 아니다."""
    record = judged(PROTO, field(1, field(1, b"profile") + field(2, deep(140, entry("theme", b"\x01\x02\xff")))))
    assert record["state"] == storage.UNREAD and "값 1개 해석 불가" in record["why"], record
    monkeypatch.setattr(storage, "PB_FIELDS", 60)
    record = judged(PROTO, b"".join(field(1, entry(f"item{n}", "x")) for n in range(40)))
    assert record["state"] == storage.UNREAD and "protobuf 필드 수 상한 초과" in record["why"]


def test_control_preferences_datastore_reads_every_value_type():
    """대조: 스키마가 맞는 Preferences DataStore 는 지금까지와 같이 항목별로 읽고, 깨끗하면 양호이다."""
    value = lambda key, body: field(1, field(1, key.encode()) + field(2, body))        # noqa: E731
    body = datastore(theme="dark", launches=3, tabs=["home", "feed"], icon=b"home", memo="", note="첫 줄\n둘째 줄") + value("dark", field(1, 1)) \
        + value("scale", b"\x15" + struct.pack("<f", 1.5)) + value("ratio", b"\x39" + struct.pack("<d", 0.25)) + value("count", field(3, -7)) + value("empty", field(6, b""))
    record = judged("files/datastore/user.preferences_pb", body)
    assert (record["state"], record["kind"], record["found"], record["why"]) == (storage.JUDGED, "DataStore", [], ""), record
    res = run(PREFS, Device({"shared_prefs/app.xml": SIGNED_IN, "files/datastore/user.preferences_pb": body}))
    assert res.status == "pass" and not is_support_only(res), (res.summary, res.evidence)
    for odd in (value("a", b""), value("a", field(1, 5)), value("a", field(5, b"\xff")), value("a", field(5, b"x") + field(4, 1)), field(2, field(1, b"a") + field(2, field(5, b"x")))):
        assert judged("files/datastore/user.preferences_pb", datastore(theme="dark") + odd)["state"] == storage.UNREAD, odd


@pytest.mark.parametrize("pairs, shown", [
    ({"db_key": HEX32}, f"db_key = {HEX32} (DB 암호 키 추정, 32바이트)"),
    ({"password": PASSWORD}, f"password = {PASSWORD}"),
    ({"password": "Aa1!b2"}, "password = Aa1!b2"),
    ({"pin": 482913}, "pin = 482913"),
    ({"access_token": [TOKEN40]}, f"access_token = {TOKEN40}"),
    ({"mnemonic": PHRASE}, f"mnemonic = {PHRASE}"),
], ids=["db key", "password", "short password", "integer", "string set", "phrase"])
def test_odd_entry_does_not_weaken_the_other_preferences(pairs, shown):
    """형식과 다른 항목이 섞인 Preferences DataStore: 맞는 항목은 그대로 판정하고, 다른 항목의 글은 사유에 적으며, 파일은 미판정으로 남긴다."""
    for odd, text in ((field(2, b"S3cretPw!77"), "필드 2 = S3cretPw!77"), (field(1, field(1, b"memo") + field(2, field(5, b"S3cretPw!77") + field(9, 1))), "필드 1.memo.5 = S3cretPw!77"),
                      (field(1, field(1, b"x") + field(2, b"")), "")):
        res = scan_prefs({"files/datastore/user.preferences_pb": datastore(**pairs) + odd})
        assert res.status == "fail" and f": {shown}" in text_of(res), (res.summary, res.evidence)
        assert res.data["unread"] == 1 and any("DataStore 형식과 다른 항목 1개" in e and text in e for e in res.evidence), res.evidence


def test_text_file_with_a_protobuf_extension_is_judged_as_text():
    """줄바꿈으로 시작하는 .pb 는 글일 수도, 첫 필드 안에서 잘린 protobuf 일 수도 있다: 글의 발견은 그대로 두고, 발견이 없어도 양호의 근거로 쓰지 않는다."""
    res = scan_prefs({"files/access_token.pb": f"\n{TOKEN40}\n".encode()})
    assert res.status == "fail" and f"파일 이름 access_token.pb, 값 {TOKEN40}" in text_of(res) and res.data["unread"] == 1, (res.summary, res.evidence)
    found = judged(PROTO, f"\nsession_id=sess{OPAQUE}\nuser_id=kim77\n".encode())["found"]
    assert any(f"session_id = sess{OPAQUE}" in x["text"] for x in found), found
    record = judged("files/notes.pb", b"\nmode=dark\nlang=ko\n")
    assert (record["state"], record["found"], record["why"]) == (storage.UNREAD, [], "protobuf 일 수 있음(글로 판정)"), record


# ---------------------------------------------------------------------------
# Firebase Installations SDK 의 파일: 앱 설치를 구분하는 토큰을 사용자 자격증명으로 보던 문제
# ---------------------------------------------------------------------------

FID = "cR3f9kLmQ2aZ7xYpVb1TnE"
INSTALL_FILE = "files/PersistedInstallation.W0RFRkFVTFRd+MToxMjM0NTY3ODkwMTI6YW5kcm9pZDowYTFiMmMzZA.json"
FIREBASE_REFRESH = "3_AS3qfwKd82mQpL4vTz7RbN3wXy1Zc5Hj9Ue0Ig2Fs8Ao6Pl"


def jwt(**claims) -> str:
    return f"{b64url(json.dumps({'alg': 'ES256', 'typ': 'JWT'}))}.{b64url(json.dumps(claims))}.AB2LPV8wRQIhAK7gP1Qx9mZ4nW3cVb5rT6yU8iO0pA2sD4fG6hJ8kL0x"


FIREBASE_AUTH = jwt(appId="1:123456789012:android:0a1b2c3d", exp=1767830400, fid=FID, projectNumber=123456789012)


def installation(**changes) -> str:
    return json.dumps({"Fid": FID, "Status": 3, "AuthToken": FIREBASE_AUTH, "RefreshToken": FIREBASE_REFRESH, "TokenCreationEpochInSecs": 1767225600,
                       "ExpiresInSecs": 604800, **changes})


@pytest.mark.parametrize("name", [INSTALL_FILE, INSTALL_FILE.replace("files/", "no_backup/", 1)])
def test_firebase_installation_tokens_are_shown_but_not_counted(name):
    """SDK 가 만든 설치 식별 토큰은 원문을 증적에 적고 판정은 바꾸지 않는다: 다른 발견이 없는 앱의 결론은 이 파일이 없을 때와 같다."""
    state: dict = {}
    for _ in range(2):                                  # 두 번째는 이전 판정 재사용
        res = run(PREFS, Device({"shared_prefs/app.xml": SIGNED_IN, name: installation()}), state=state)
        assert res.status == "pass" and not is_support_only(res) and "해독 불가" not in res.summary, (res.summary, res.evidence)
        lines = [e for e in res.evidence if e.startswith("Firebase 설치 식별 토큰(SDK 생성), 판정에서 제외")]
        assert len(lines) == 2 and FIREBASE_REFRESH in lines[1] and FIREBASE_AUTH[:200] in lines[0], res.evidence
    assert run(PREFS, Device({"shared_prefs/app.xml": BENIGN, name: installation()})).summary == run(PREFS, Device({"shared_prefs/app.xml": BENIGN})).summary
    only = run(PREFS, Device({name: installation()}))
    assert only.status == "review" and "판정할 데이터 파일 없음(SDK 설정·기록 1개)" in only.summary, only.summary


@pytest.mark.parametrize("key, token", [
    ("AuthToken", OPAQUE * 3),
    ("AuthToken", jwt(appId="1:1:android:1", fid="dDifferentInstallation1")),
    ("AuthToken", jwt(appId="1:1:android:1", fid=FID, email="kim.test@example.com")),
    ("RefreshToken", PASSWORD),
], ids=["not a JWT", "another installation", "user claim beside the identifier", "readable value"])
def test_unproven_installation_token_is_review(key, token):
    """이름과 항목은 SDK 의 파일과 같지만 토큰의 내용이 SDK 의 것인지 확인되지 않으면 증적으로만 두지 않고 확인필요로 둔다."""
    res = scan_prefs({INSTALL_FILE: installation(**{key: token})})
    assert res.status == "review" and "Firebase 설치 식별 토큰(SDK 생성) 추정" in text_of(res) and token[:200] in text_of(res), (res.summary, res.evidence)


@pytest.mark.parametrize("name, body, shown", [
    (INSTALL_FILE, installation(password=PASSWORD), PASSWORD),
    (INSTALL_FILE, installation(access_token=OPAQUE), OPAQUE),
    (INSTALL_FILE, installation(AuthToken=jwt(sub="kim", email="kim.test@example.com", exp=1767830400)), "AuthToken"),
    (INSTALL_FILE, installation(RefreshToken=JWT), JWT),
    (INSTALL_FILE, installation(Status="3"), "RefreshToken"),
    (INSTALL_FILE, installation(Fid="kim.test@example.com"), "AuthToken"),
    (INSTALL_FILE, json.dumps({"AuthToken": FIREBASE_AUTH}), "AuthToken"),
    (INSTALL_FILE, json.dumps([json.loads(installation())]), "AuthToken"),
    ("files/PersistedInstallationBackup.json", installation(), "AuthToken"),
    ("files/backup/PersistedInstallation.abc.json", installation(), "AuthToken"),
    ("files/session.json", installation(), "AuthToken"),
], ids=["password added", "access token added", "user token", "user token as refresh token", "other type", "other identifier", "missing keys", "list", "similar name", "other directory", "other name"])
def test_app_files_resembling_the_sdk_file_still_fail(name, body, shown):
    """대조: 이름이나 항목이 하나라도 다르거나 사용자의 토큰이 든 파일은 다른 파일과 똑같이 취약이다."""
    res = scan_prefs({name: body})
    assert res.status == "fail" and shown in text_of(res) and "Firebase 설치 식별 토큰" not in text_of(res), (res.summary, res.evidence)


def test_other_findings_stay_beside_the_installation_tokens():
    """대조: 앱이 저장한 비밀값과 다른 SDK 파일의 사용자 토큰은 그대로 취약이고 건수에 설치 식별 토큰이 섞이지 않는다."""
    res = scan_prefs({INSTALL_FILE: installation(), "shared_prefs/login.xml": prefs(password=PASSWORD)})
    assert res.status == "fail" and "추정 1건" in res.summary and any("SDK 생성" in e for e in res.evidence), (res.summary, res.evidence)
    user = json.dumps({"access_token": jwt(sub="kim", user_id="kim"), "refresh_token": OPAQUE * 4})
    for name in ("shared_prefs/com.google.firebase.auth.api.Store.W0RFRkFVTFRd.xml", "shared_prefs/com.google.android.gms.signin.xml"):
        res = scan_prefs({INSTALL_FILE: installation(), name: prefs(state=user)})
        assert res.status == "fail" and OPAQUE in text_of(res), (name, res.summary, res.evidence)
    res = run(PREFS, Device({"shared_prefs/app.xml": BENIGN, INSTALL_FILE: installation(FisError="user kim.test@example.com"), "databases/n.db": NOTES_DB}))
    assert res.status == "review" and "kim.test@example.com" in text_of(res), (res.summary, res.evidence)


# ---------------------------------------------------------------------------
# 비밀번호의 만료일과 "(null)" 을 비밀번호로 세던 문제
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name, body", [
    ("files/a.json", '{"passwordExpiresOn": "2027-01-01"}'),
    ("files/a.json", '{"password_expires_at": "2027-01-01T10:00:00+09:00", "pinChangedDate": "20270101"}'),
    ("files/a.json", '{"비밀번호변경일": "2027-01-01"}'),
    ("files/a.json", '{"password": "(null)", "access_token": "<null>", "refresh_token": "<nil>"}'),
    ("files/a.txt", "passwordExpiresOn = 2027-01-01\ntheme = dark\n"),
    ("files/a.txt", "user_password = (null)\naccessToken: (null)\n"),
    ("files/a.csv", "id,password,password_expires_on\n1,(null),2027-01-01\n2,(null),2027-02-01\n"),
    ("shared_prefs/a.xml", prefs(passwordExpiresOn="2027-01-01", password="(null)")),
], ids=["json date", "json times", "korean name", "json null", "text date", "text null", "csv", "prefs"])
def test_dates_and_null_texts_are_not_credentials(name, body):
    assert judged(name, body if isinstance(body, bytes) else body.encode())["found"] == []


@pytest.mark.parametrize("body, shown", [
    ('{"password": "2027-01-01"}', "password = 2027-01-01"),
    ('{"last_password": "20200101"}', "last_password = 20200101"),
    ('{"updated_password": "2020-01-01"}', "updated_password = 2020-01-01"),
    ('{"passwordExpiresOn": "P@ssw0rd!"}', "passwordExpiresOn = P@ssw0rd!"),
    ('{"password_date": "2027-01-01x9!"}', "password_date = 2027-01-01x9!"),
    ('{"password": "(null)x9"}', "password = (null)x9"),
])
def test_passwords_that_look_like_dates_still_fail(body, shown):
    """대조: 날짜 모양이어도 비밀번호를 뜻하는 이름의 값이거나, 날짜가 아닌 값이면 그대로 취약이다."""
    found = judged("files/a.json", body.encode())["found"]
    assert any(f["level"] == "fail" and shown in f["text"] for f in found), found
