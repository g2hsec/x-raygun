"""아는 값(known): 등록한 시험 값과 통신·후킹에서 본 값을 이름이 아니라 값으로 찾는다. 표기(URL·base64·16진수·해시), 짧은 숫자의 경계,
배우는 조건, 값 파일, 판정(저장소·로그·통신)과 화면 표시, 시험 사이에 목록이 남지 않는 것을 확인한다. 값은 모두 지어낸 것이다."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.fakes import FakeFlowService, make_body, make_flow
from tests.test_android_checks import CursorAdb, android_target
from tests.test_android_checks import make_ctx as android_ctx
from tests.test_android_checks import run as run_android
from tests.test_android_storage import Device, text_of
from tests.test_android_storage import run as run_storage
from tests.test_flow_checks import run as run_flow
from tests.test_flow_checks import sess
from tests.test_unproven_storage import NOTES_DB, prefs, scan_db, scan_prefs
from xraygun import exposure, known
from xraygun.checks import adb
from xraygun.checks import android_storage as storage
from xraygun.checks.demo import PKG
from xraygun.flows import masking

PW, PIN, MAIL, KOREAN = "hunter2!x", "482913", "tester01@corp.test", "봄날의고양이7"
TOKEN = "Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u"
WHY = "등록한 시험 값(비밀번호)과 같음"


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def sha(text: str, name: str = "sha256") -> str:
    return hashlib.new(name, text.encode("utf-8")).hexdigest()


def found(text: str) -> list[tuple[str, str]]:
    return [(m.form, m.level) for m in known.find(text)]


# --- 값을 적는 여러 방법 -----------------------------------------------------------------------

@pytest.mark.parametrize("value, text, form", [
    (PW, PW, ""),
    (PW, f"line one\n{PW}\nend", ""),
    (PW, quote(PW, safe=""), "URL 인코딩"),
    (KOREAN, quote(KOREAN, safe=""), "URL 인코딩"),
    (KOREAN, quote(KOREAN, safe="").lower(), "URL 인코딩"),
    (KOREAN, json.dumps(KOREAN)[1:-1], "JSON 이스케이프"),
    ('a"b/c\\d1', json.dumps({"k": 'a"b/c\\d1'}), "JSON 이스케이프"),
    ("a&b<c>12", "<string>a&amp;b&lt;c&gt;12</string>", "XML 이스케이프"),
    (PW, b64(PW), "base64"),
    (PW, b64(PW).rstrip("="), "base64"),
    ("~~~???>>>1", base64.urlsafe_b64encode(b"~~~???>>>1").decode(), "base64"),
    (PW, PW.encode().hex(), "16진수"),
    (PW, PW.encode().hex().upper(), "16진수"),
])
def test_plain_and_encoded_forms_are_the_value_itself(value, text, form):
    with known.using([(value, "비밀번호")]):
        (hit,) = known.find(text)
        assert (hit.form, hit.level, hit.hashed) == (form, "fail", False)
        assert hit.desc == WHY + (f", {form}" if form else "") and hit.label == "비밀번호"


@pytest.mark.parametrize("prefix", ["", "u", "id", "tester01:", '{"user":"a","pass":"'])
def test_value_inside_a_longer_base64_text_is_found_at_any_offset(prefix):
    """Basic 인증이나 JWT 의 클레임처럼 다른 글과 함께 부호화한 값. 구간은 이어진 base64 글 전체이다."""
    text = "Authorization: Basic " + b64(prefix + PW + '"}')
    with known.using([(PW, "비밀번호")]):
        (hit,) = known.find(text)
        assert text[hit.start:hit.end] == text.rpartition(" ")[2] and hit.level == "fail"


@pytest.mark.parametrize("name, shown", [("md5", "MD5 해시"), ("sha1", "SHA-1 해시"), ("sha256", "SHA-256 해시")])
def test_hash_of_a_registered_password_is_only_a_doubt(name, shown):
    digest = hashlib.new(name, PW.encode()).digest()
    with known.using([(PW, "비밀번호"), (MAIL, "이메일")]):
        for text in (digest.hex(), digest.hex().upper(), base64.b64encode(digest).decode()):
            (hit,) = known.find(f"v={text}")
            assert hit.hashed and hit.level == "review" and hit.desc == f"등록한 시험 값(비밀번호)의 {shown}와 같음" and hit.label == "비밀번호 해시"
        assert known.find(sha(MAIL)) == []          # 이메일의 해시는 만들지 않는다 (비밀번호·PIN 만)


@pytest.mark.parametrize("value", ["010-5550-1234", "+82 10-5550-1234", "010.5550.1234"])
def test_the_same_phone_number_in_another_spelling_is_the_registered_number(value):
    with known.using([(value, "전화번호")]):
        for text in ("01055501234", "010 5550 1234", "010.5550.1234", "+821055501234", "+82-10-5550-1234", "+82 10-5550-1234", "821055501234"):
            assert [text for m in known.find(f"tel={text}, ok") if m.level == "fail" or m.label == "전화번호"], (value, text)
        assert known.find("tel=010-5550-1235, +82 10-5550-12345, 9010555012340") == []


# --- 짧은 값의 경계 -----------------------------------------------------------------------------

@pytest.mark.parametrize("text", [PIN, f"pin {PIN} ok", f'{{"a":{PIN}}}', f'["{PIN}"]', f"a={PIN}&b=1", f"<s>{PIN}</s>"])
def test_short_number_is_found_as_a_whole_token(text):
    with known.using([(PIN, "PIN")]):
        assert [text[m.start:m.end] for m in known.find(text)] == [PIN]


@pytest.mark.parametrize("text", ["1482913", "4829130", "a482913", "482913ms", "37.482913", "-482913", "#482913", "482913-22", "item_482913", "482913px", "12:482913", "0x482913",
                                  "size=482913 count", "1799482913", "v482913"])
def test_short_number_inside_other_numbers_is_not_the_value(text):
    with known.using([(PIN, "PIN")]):
        assert [m for m in known.find(text) if m.level == "fail"] == [], text


def test_number_under_a_counting_name_is_a_coincidence():
    with known.using([(PIN, "PIN"), ("5521", "PIN")]):
        assert [m.level for m in known.find_in("a", PIN)] == ["fail"]
        assert [m.level for m in known.find_in("download_size", PIN)] == ["review"]
        assert known.find_in("download_size", "5521") == [] and [m.level for m in known.find_in("k1", "5521")] == ["fail"]


@pytest.mark.parametrize("text", ["user,482913,2", '{"pin":"482913"}', "pin=482913", "482913", "k7:482913", "v=482913&x=1"])
def test_short_number_with_a_name_or_alone_is_certain(text):
    with known.using([(PIN, "PIN")]):
        assert found(text) and (found(text)[0][1] == "fail") == (not text.startswith("user,"))


@pytest.mark.parametrize("text", ["GC freed 482913 bytes", "GET /items/482913", "pos=482913 dur=9", "requestId=482913", "row 482913 loaded", b64('{"ts":1482913000}') + " ", b64("GC freed 482913 bytes")])
def test_short_number_in_a_sentence_or_a_count_is_never_certain(text):
    """여섯 자리 숫자는 크기·번호·위치와 우연히 같을 수 있다."""
    with known.using([(PIN, "PIN")]):
        assert "fail" not in [level for _, level in found(text)]


def test_coincidence_is_judged_for_every_line_of_a_column():
    with known.using([("7391", "PIN"), (PIN, "PIN")]):
        assert known.find_in("t.size", "10\n7391\n12") == [] and [m.level for m in known.find_in("t.size", f"10\n{PIN}")] == ["review"] and [m.level for m in known.find_in("t.a", "10\n7391")] == ["fail"]
        chance = set()
        known.find_in("size", "7391", chance)
        assert chance == {"7391"}


@pytest.mark.parametrize("text, hit", [("android1", True), ("os=android1&x=1", True), ("id_android1_x", True), ("a%3Dandroid1%26b", True), ("t\\nandroid1", True), ("Android1!", False),
                                       ("os=android12", False), ("myandroid1", False), (b64("id:android1"), True), (b64("os=android12;"), False), ("x=android1".encode().hex(), True), ("android12x".encode().hex(), False)])
def test_word_with_a_digit_is_not_found_inside_a_longer_word(text, hit):
    with known.using([("android1", "비밀번호")]):
        assert bool(found(text)) == hit
        if "=" in text and "%" not in text and text.isascii() and "os" in text:
            assert any(rx.search(text) for rx in masking._marker_regexes("android1")) == hit


def test_korean_name_of_three_letters_can_be_registered():
    import unicodedata

    assert known.checked("김하늘", "이름") == ("김하늘", "이름")
    for value in ("김하", "abc", "김a늘"):
        with pytest.raises(known.KnownError, match="3자부터"):
            known.checked(value)
    with known.using([("김하늘", "이름")]):
        for text in ("김하늘", "고객 김하늘님", quote("김하늘"), b64("n:김하늘;"), unicodedata.normalize("NFD", "김하늘"), '{"n":"\\uae40\\ud558\\ub298"}'):
            assert [level for _, level in found(text)] == ["review"], text
    with known.using([(unicodedata.normalize("NFD", KOREAN), "비밀번호")]):          # macOS 의 파일 이름처럼 풀어 쓴 한글
        assert found(KOREAN)


def test_personal_and_common_values_are_never_a_fail():
    with known.using([(MAIL, "이메일"), ("1234", "PIN"), ("password", "비밀번호"), ("김시험", "이름"), ("goyangi", "비밀번호")]):
        assert found(MAIL) == [("", "review")] and found("1234") == [("", "review")] and found("password") == [("", "review")]
        assert found("goyangi") == [("", "fail")] and found("the goyangi cafe") == [("", "review")]          # 낱말은 그 값만 있을 때만 확정한다


# --- 목록 -------------------------------------------------------------------------------------

def test_list_is_restored_after_a_block_and_caches_follow_it():
    assert known.values() == () and known.digest() == "" and known.find(PW) == []
    before = exposure.of("a", PW), exposure.spans(f"x {TOKEN}")
    with known.using([(PW, "비밀번호"), (TOKEN, "토큰")]):
        assert exposure.of("a", PW) == (True, "비밀번호") and exposure.spans(f"x {TOKEN}") == [(2, 2 + len(TOKEN), "토큰")]
        with known.using([(MAIL, "회원 이메일")]):
            assert known.find(PW) == [] and exposure.of("a", PW)[0] is False
        assert exposure.of("a", PW)[0] is True
    assert (exposure.of("a", PW), exposure.spans(f"x {TOKEN}")) == before and known.digest() == ""


def test_the_first_source_names_a_value_known_from_several_places():
    learned = known.learned("password", PW, "로그인 요청의")
    with known.using([(PW, "비밀번호")], learned=[learned]):
        assert [v.source for v in known.values()] == [known.REGISTERED]
    with known.using(learned=[learned]):
        assert known.find(PW)[0].desc == "로그인 요청의 password 와 같은 값"


@pytest.mark.parametrize("value, label", [(MAIL, "이메일"), ("010-5550-1234", "전화번호"), ("+82 10-5550-1234", "전화번호"), ("010.5550.1234", "전화번호"), ("4539148803436467", "카드번호"), ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", "토큰"), ("whatever9", "시험 값")])
def test_kind_is_guessed_only_from_a_clear_form(value, label):
    assert known.checked(value) == (value, label)


@pytest.mark.parametrize("value, label", [("abc", ""), ("  ab  ", ""), ("true", ""), ("NULL", ""), ("x" * 5000, ""), ("two\nlines", ""), ("a\x00bcd", ""), (None, ""), ("good1!", "[x]"), ("good1!", "가" * 60)])
def test_values_that_match_by_chance_or_break_the_evidence_are_refused(value, label):
    with pytest.raises(known.KnownError) as e:
        known.checked(value, label)
    assert e.value.status_code == 400 and "x" * 50 not in str(e.value)


# --- 배우기 -----------------------------------------------------------------------------------

@pytest.mark.parametrize("name, value, kind", [
    ("password", PW, "비밀번호"), ("userPw", "k0rea!23", "비밀번호"), ("access_token", TOKEN, "토큰"), ("Authorization", f"Bearer {TOKEN}", "토큰"), ("api_secret", "q7Rk2Vx9Lm4Tz8Wp3Ns6", "토큰"),
    ("otp_secret", "JBSWY3DPEHPK3PXPJBSW", "토큰")])
def test_value_under_a_clear_name_is_learned(name, value, kind):
    v = known.learned(name, value, "로그인 요청의")
    assert v is not None and v.label == kind and v.value == value.rpartition(" ")[2] and v.why == f"로그인 요청의 {name} 와 같은 값" and v.source == known.LEARNED


def test_basic_header_teaches_the_password_only():
    v = known.learned("Authorization", "Basic " + b64(f"tester01:{PW}"), "요청 머리글의")
    assert (v.value, v.label) == (PW, "비밀번호")


@pytest.mark.parametrize("name, value", [
    ("password", "true"), ("password", "1234"), ("pin", "4829"), ("password", "password"), ("password", "ko_KR"), ("password", "changePassword"), ("password", ""),
    ("password", "com.example.app.LoginActivity"), ("password", sha(PW)), ("token", "abcd"), ("token", "guest"), ("token", "none"), ("access_token", "com.example.app"), ("access_token", "<masked:40>"),
    ("token", "1799000000000"), ("api_key", "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"), ("otp", "552013"), ("cvc", "123"), ("title", TOKEN), ("user_id", TOKEN), ("locale", "ko-KR"), ("token", "two words here 12345678")])
def test_values_that_are_not_specific_enough_are_not_learned(name, value):
    assert known.learned(name, value, "로그인 요청의") is None


def test_flow_teaches_headers_cookies_and_both_bodies():
    flow = make_flow(method="POST", path="/v1/login?token=" + TOKEN)
    flow.request["headers"] = [["Cookie", "lang=ko; SESSIONID=8f14e45fceea167a5a36dedd4bea2543"], ["User-Agent", "Demo/1.0"]]
    flow.request["body"] = make_body(preview=json.dumps({"id": "tester01", "auth": {"password": PW}, "agree": True}), content_type="application/json")
    flow.response["headers"] = [["Set-Cookie", "sid=Hn3vK9pQ2xW7zR5tY8uI1oA4; Path=/; HttpOnly"]]
    flow.response["body"] = make_body(preview=json.dumps({"refresh_token": "r1.Qm4ZsX8cVb2NkLp0Yt6WqE3", "profile": {"name": "홍길동"}, "level": 3}), content_type="application/json")
    got = {v.origin: v.value for v in known.from_flow(flow)}
    assert got == {"쿠키 SESSIONID": "8f14e45fceea167a5a36dedd4bea2543", "로그인 요청의 password": PW, "쿠키 sid": "Hn3vK9pQ2xW7zR5tY8uI1oA4", "로그인 응답의 refresh_token": "r1.Qm4ZsX8cVb2NkLp0Yt6WqE3",
                   "요청 주소의 token": TOKEN}
    form = make_flow(method="POST", path="/join")
    form.request["body"] = make_body(preview=f"userId=a&passwd={quote(PW, safe='')}", content_type="application/x-www-form-urlencoded")
    assert [(v.origin, v.value) for v in known.from_flow(form)] == [("요청의 passwd", PW)]
    whole = make_flow(method="POST", path="/join")
    assert [v.value for v in known.from_flow(whole, lambda side: json.dumps({"password": PW}) if side == "request" else None)] == [PW]          # 미리보기가 아닌 저장된 전체 본문


@pytest.mark.parametrize("host_class", ["third_party_sdk", "tracker", "os_noise"])
def test_flow_of_another_party_teaches_nothing(host_class):
    flow = make_flow(method="POST", path="/login", host_class=host_class)
    flow.request["body"] = make_body(preview=json.dumps({"password": PW}), content_type="application/json")
    assert list(known.from_flow(flow)) == []


def test_hook_event_teaches_the_inner_name_and_not_a_log_tag():
    def taught(api, *args):
        return [(v.origin, v.value) for v in known.from_event(SimpleNamespace(api=api, args=list(args)))]
    assert taught("SharedPreferences.Editor.putString", "refresh_token", TOKEN) == [("후킹 기록의 refresh_token", TOKEN)]
    assert taught("android.util.Log.d", "Auth", f"token={TOKEN}") == [("후킹 기록의 token", TOKEN)]
    assert taught("android.util.Log.d", "token", "Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u started") == [] and taught("android.util.Log.d", "Token", TOKEN) == []
    assert taught("SharedPreferences.Editor.putString", "theme", "dark") == [] and taught("Cipher.init", "AES/GCM/NoPadding") == []


def test_ignored_value_leaves_no_name_behind():
    keeper = known.Keeper(None, [])
    row = known.learned("access_token", TOKEN, "로그인 응답의")
    keeper.learn([row])
    keeper.remove(keeper.rows()[0].id)
    assert not keeper.learn([row]) and not keeper.learner.kept and keeper.learn([known.learned("access_token", TOKEN[::-1], "로그인 응답의")])          # 처음 보는 이름이면 저장소를 다시 판정한다


def test_learner_keeps_the_latest_values_of_each_name():
    learner = known.Learner()
    tokens = [known.learned("access_token", f"Zx9TfQ2pL7mN4vB8kQaW{i}", "응답의") for i in range(6)]
    assert learner.add(tokens) and not learner.add(tokens[-1:])
    assert [v.value[-1] for v in learner.values()] == ["3", "4", "5"] and len(learner.values()) == known.LEARN_PER_NAME
    assert not learner.add(tokens[:1], ignored=[tokens[0].value]) and learner.drop(tokens[-1].value) and len(learner.values()) == 2


# --- 값 파일과 프로젝트의 목록 ----------------------------------------------------------------

def test_book_keeps_values_in_a_private_file(tmp_path):
    path = tmp_path / "state" / known.VALUES_FILE
    book = known.Book(path)
    first = book.add(PW, "비밀번호", "2026-12-29T10:00:00+09:00")
    book.add(MAIL)
    again = known.Book(path)
    again.load()
    assert [(v.value, v.label, v.id) for v in again.values] == [(PW, "비밀번호", first.id), (MAIL, "이메일", again.values[1].id)] and again.values[0].added.startswith("2026-12-29")
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert again.add(PW, "로그인 비밀번호").id == first.id and len(again.values) == 2          # 같은 값은 종류만 바뀐다
    assert again.remove(first.id) and not again.remove(first.id)
    assert json.loads(path.read_bytes())["values"][0]["value"] == MAIL and [p.name for p in path.parent.iterdir()] == [known.VALUES_FILE]          # 임시 파일이 남지 않는다


def test_book_keeps_what_others_registered_meanwhile(tmp_path):
    """명령 여러 개나 서버와 명령이 함께 고쳐도 값을 잃지 않는다."""
    from concurrent.futures import ThreadPoolExecutor

    path = tmp_path / known.VALUES_FILE
    server = known.Book(path)
    server.load()
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda k: known.Book(path).add(f"value-{k:02}"), range(16)))
    server.ignore(TOKEN)
    server.add("value-of-server")
    again = known.Book(path)
    again.load()
    assert sorted(v.value for v in again.values) == sorted([*(f"value-{k:02}" for k in range(16)), "value-of-server"]) and again.ignored == [TOKEN]
    assert [p.name for p in tmp_path.iterdir()] == [known.VALUES_FILE]


def test_file_left_by_a_killed_command_does_not_block_the_next(tmp_path):
    path = tmp_path / known.VALUES_FILE
    left = tmp_path / f".{known.VALUES_FILE}.new"
    left.write_bytes(b"{")
    os.utime(left, (1, 1))
    known.Book(path).add(PW)
    assert json.loads(path.read_bytes())["values"][0]["value"] == PW and not left.exists()


def test_failed_write_leaves_the_list_and_the_file(tmp_path, monkeypatch):
    path = tmp_path / known.VALUES_FILE
    keeper = known.Keeper(path, [])
    keeper.fill()
    keeper.add(PW)
    before = path.read_bytes()
    monkeypatch.setattr(known.os, "replace", lambda *a: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    with pytest.raises(known.KnownError) as e:
        keeper.add("value-two")
    assert e.value.status_code == 500 and str(path) in str(e.value) and "value-two" not in str(e.value)
    assert [v.value for v in keeper.rows()] == [PW] and path.read_bytes() == before and len(list(tmp_path.iterdir())) == 1


@pytest.mark.parametrize("body", [b"not json " + PW.encode(), b"[]", b'{"values": [{"label": "x"}]}', b'{"values": 3}', b"\xff\xfe"])
def test_broken_book_is_told_without_its_contents(tmp_path, body):
    path = tmp_path / known.VALUES_FILE
    path.write_bytes(body)
    with pytest.raises(known.KnownError) as e:
        known.Book(path).load()
    assert e.value.status_code == 500 and str(path) in str(e.value) and PW not in str(e.value)
    keeper = known.Keeper(path, [MAIL])
    assert str(path) in keeper.fill() and [v.value for v in known.values()] == [MAIL]          # 프로젝트 파일의 값은 그대로 쓴다
    with pytest.raises(known.KnownError):
        keeper.add(PW)
    assert path.read_bytes() == body and keeper.problem and known.refused() is None          # 읽지 못한 값은 덮어쓰지도, 뺀 값으로 여기지도 않는다


def test_book_has_a_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(known, "VALUES_MAX", 2)
    book = known.Book(None)
    book.add("value-one"), book.add("value-two")
    with pytest.raises(known.KnownError, match="상한"):
        book.add("value-three")
    book.add("value-two", "PIN")          # 있는 값의 종류는 바꿀 수 있다


def test_keeper_extends_the_marker_list_in_place_and_gives_it_back(tmp_path):
    markers, mirror = [MAIL], [MAIL]
    keeper = known.Keeper(tmp_path / known.VALUES_FILE, markers, ["a7"])
    keeper.mirrors.append(mirror)
    assert keeper.fill() == "" and markers == [MAIL] and known.named("a7") and known.named("flutter.a7") and not known.named("a77")
    row = keeper.add(PW, "비밀번호")
    assert markers == mirror == [MAIL, PW] and [v.source for v in known.values()] == [known.REGISTERED, known.CONFIG]          # 마커 번호: 프로젝트 파일의 값이 먼저
    assert keeper.learn([known.learned("access_token", TOKEN, "응답의")]) and markers == [MAIL, PW]          # 배운 값은 통신의 마커가 아니다
    assert not keeper.learn([known.learned("access_token", "Hn3vK9pQ2xW7zR5tY8uI1oA4", "응답의")]) and len(known.values()) == 4          # 같은 이름의 새 토큰
    learned = next(v for v in keeper.rows() if v.value == TOKEN)
    keeper.remove(learned.id)
    assert not keeper.learn([learned]) and TOKEN not in [v.value for v in known.values()]          # 뺀 값은 다시 배우지 않는다
    with pytest.raises(known.KnownError) as e:
        keeper.remove(next(v for v in keeper.rows() if v.source == known.CONFIG).id)
    assert e.value.status_code == 409 and "pii_markers" in str(e.value)
    with pytest.raises(known.KnownError) as e:
        keeper.remove("zzz")
    assert e.value.status_code == 404
    keeper.remove(row.id)
    assert markers == mirror == [MAIL]
    keeper.add(PW)
    keeper.release()
    assert markers == mirror == [MAIL] and known.values() == () and not known.named("a7")


def test_number_of_a_project_value_tells_nothing_about_it(tmp_path):
    keeper = known.Keeper(None, ["1357"])
    (row,) = keeper.rows()
    assert row.id == keeper.rows()[0].id and "1357" not in row.id and row.id not in {hashlib.new(n, b"1357").hexdigest()[:10] for n in ("md5", "sha1", "sha256")}


# --- 이름 규칙 --------------------------------------------------------------------------------

@pytest.mark.parametrize("name, value", [
    ("bimil", "goyangi7!"), ("bimilbunho", "s3cretPw"), ("userBimilNo", "k0rea!23"), ("bimil_beonho", "Haru2024!"), ("gyejoa", "110-234-567890"), ("gyejwaBeonho", "3020123456781"), ("simpleAuthNo", "739104"),
    ("secretNo", "5521"), ("acctNo", "110234567890"), ("acntPw", "7788"), ("scrtNo", "8841"), ("smplPwd", "739104"), ("injeung_no", "552013")])
def test_romanised_and_shortened_names_are_recognised(name, value):
    res = scan_prefs({"shared_prefs/k.xml": prefs(**{name: value})})
    assert res.status in ("fail", "review") and value in text_of(res) and storage.BLIND_NOTE not in text_of(res), (res.summary, res.evidence)
    assert exposure.of(name, value)[0]


@pytest.mark.parametrize("name, value", [
    ("power", "482913"), ("powerSavingNo", "3"), ("no", "482913"), ("seqNo", "482913"), ("bimil_cnt", "3"), ("bimilbunho_enabled", "true"), ("noticeNo", "20261229"), ("authNoticeSeen", "1"), ("jumintalk_theme", "dark"),
    ("spwn_delay", "4500"), ("pwa_version", "482913"), ("accountNotice", "110234567"), ("secretNote_count", "12"), ("page_no", "110234567890")])
def test_look_alike_names_stay_clean(name, value):
    res = scan_prefs({"shared_prefs/k.xml": prefs(**{name: value}), "databases/notes.db": NOTES_DB})
    assert res.status == "pass" and not exposure.of(name, value)[0], (res.summary, res.evidence)


def test_names_given_by_the_project_are_sensitive():
    files = {"shared_prefs/k.xml": prefs(zq_hero="482913", hero="482913"), "databases/notes.db": NOTES_DB}
    assert scan_prefs(files).status == "pass"
    with known.using(names=["zq_*", "a7"]):
        res = scan_prefs(files)
        assert res.status != "pass" and "zq_hero" in text_of(res) and exposure.of("zq_hero", "482913")[0] and not exposure.of("hero", "482913")[0]
        assert adb.scan_sensitive("D/x: a7=Haru2024!") and not adb.scan_sensitive("D/x: b7=Haru2024!")
    assert scan_prefs(files).status == "pass"


# --- 저장소 -----------------------------------------------------------------------------------

@pytest.mark.parametrize("name, value, status", [("a", PW, "fail"), ("k1", PIN, "fail"), ("b", b64(PW), "fail"), ("c", PW.encode().hex(), "fail"), ("d", quote(KOREAN, safe=""), "fail"), ("e", sha(PW), "review"), ("f", MAIL, "review")])
def test_storage_judges_a_known_value_under_a_name_without_meaning(name, value, status):
    files = {"shared_prefs/k.xml": prefs(theme="dark", **{name: value}), "databases/notes.db": NOTES_DB}
    with known.using([(PW, "비밀번호"), (PIN, "PIN"), (KOREAN, "비밀번호"), (MAIL, "이메일")]):
        res = scan_prefs(files)
        assert res.status == status and "등록한 시험 값(" in text_of(res) and any(name in line and value in line for line in res.evidence), (res.summary, res.evidence)


def test_storage_finds_known_values_in_databases_and_plain_files():
    with known.using([(PW, "비밀번호"), (PIN, "PIN")], learned=[known.learned("access_token", TOKEN, "로그인 응답의")]):
        res = scan_db("CREATE TABLE t (id INTEGER PRIMARY KEY, c1 TEXT, c2 TEXT)", f"INSERT INTO t VALUES (1, '{PW}', '{TOKEN}')")
        assert res.status == "fail" and WHY in text_of(res) and "로그인 응답의 access_token 와 같은 값" in text_of(res), (res.summary, res.evidence)
        ids = scan_db("CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT)", f"INSERT INTO t VALUES ({PIN}, 'hello')")
        assert ids.status == "pass", (ids.summary, ids.evidence)          # 행 번호가 우연히 PIN 과 같다
        res = scan_prefs({"files/a.dat": f"x\n{PW}\ny".encode(), "files/b.json": json.dumps({"k": [1, {"v": PIN}]}).encode()})
        assert res.status == "fail" and WHY in text_of(res) and "등록한 시험 값(PIN)과 같음" in text_of(res), (res.summary, res.evidence)


def test_number_under_a_counting_column_is_not_reported_from_the_bytes():
    """이름을 보고 우연으로 여긴 숫자가 이름을 잃은 파일 바이트에서 취약으로 다시 나오면 안 된다."""
    with known.using([("7391", "PIN")]):
        res = scan_db("CREATE TABLE t (length TEXT, title TEXT)", "INSERT INTO t VALUES ('7391', 'hello')")
        assert "7391" not in text_of(res) and res.status != "fail", (res.summary, res.evidence)
        res = scan_db("CREATE TABLE t (c1 TEXT, title TEXT)", "INSERT INTO t VALUES ('7391', 'hello')")
        assert res.status == "fail" and "t.c1" in text_of(res), (res.summary, res.evidence)
        assert exposure.of("width", "7391") == (False, "") and exposure.of("c1", "7391") == (True, "PIN")


def test_short_number_in_deleted_bytes_is_only_a_doubt():
    with known.using([("7391", "PIN")]):
        res = scan_db("PRAGMA secure_delete=OFF", "CREATE TABLE t (c1 TEXT)", "INSERT INTO t VALUES ('7391')", "INSERT INTO t VALUES ('left')", "DELETE FROM t WHERE c1 = '7391'")
        assert res.status == "review" and "7391" in text_of(res), (res.summary, res.evidence)


def test_storage_is_judged_again_when_the_list_changes():
    state: dict = {}
    device = Device({"shared_prefs/k.xml": prefs(a=PW), "databases/notes.db": NOTES_DB})

    def status() -> str:
        return run_storage("adb.prefs_plaintext", device, state=state).status
    assert status() == "pass"
    with known.using([(PW, "비밀번호")]):
        assert status() == "fail"          # 파일이 바뀌지 않아도 다시 읽는다
    assert status() == "pass"


def test_random_value_under_a_name_without_meaning_is_counted_but_never_a_fail():
    res = scan_prefs({"shared_prefs/k.xml": prefs(a=TOKEN, b1="q7Rk2Vx9Lm4Tz8Wp3Ns6", theme="dark"), "databases/notes.db": NOTES_DB})
    assert res.status == "review" and f"{storage.BLIND_NOTE} 2개" in res.summary and "임의 값의 용도 수동 확인" in res.summary
    assert sum(TOKEN in line or "q7Rk2Vx9Lm4Tz8Wp3Ns6" in line for line in res.evidence) == 2


@pytest.mark.parametrize("name, value", [
    ("analytics_id", "c7f2a9d4e1b84c03a6d5f0e91b7c2a38"), ("config_hash", "5d41402abc4b2a76b9719d911017c592"), ("cache_key", "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"), ("etag", "3f786850e387550fdab836ed7e6dc881de23001b"),
    ("firebase_install", "fGh7KdL2mNpQ9rStUvWxYz"), ("a", "dark"), ("b", "#FF482913"), ("c", "2026-12-29T10:00:00Z"), ("d", "com.example.app.MainActivity"), ("e", "1799000000000"), ("f", "4.12.0-rc1"),
    ("g", "ic_launcher_foreground_24"), ("h", "550e8400-e29b-41d4-a716-446655440000"), ("i", "https://cdn.shop.test/a/b.png")])
def test_identifiers_hashes_and_settings_are_not_random_values(name, value):
    res = scan_prefs({"shared_prefs/k.xml": prefs(**{name: value}), "databases/notes.db": NOTES_DB})
    assert res.status == "pass" and storage.BLIND_NOTE not in text_of(res), (res.summary, res.evidence)


# --- 로그 -------------------------------------------------------------------------------------

def log(*lines: str) -> CursorAdb:
    return CursorAdb([f"12-29 10:00:0{i}.100 100 100 {line}" for i, line in enumerate(lines)], {100: PKG})


def judged(device: CursorAdb, state: dict | None = None):
    return run_android("adb.logcat_sensitive", android_ctx(android_target(), adb=device, state={} if state is None else state))


def test_log_line_with_a_known_value_fails_and_says_why():
    device = log("D/Main: onResume", f"D/Net: >> {PW} <<", f"D/a.b: {b64('id:' + PW)}")
    assert judged(device).status == "pass"
    with known.using([(PW, "비밀번호")]):
        res = judged(device)
        assert res.status == "fail" and res.data["total"] == 2 and f"[{WHY}]" in "\n".join(res.evidence) and f"[{WHY}, base64]" in "\n".join(res.evidence)


def test_log_doubts_are_listed_for_review():
    device = log("D/Main: onResume", f"I/z: h={sha(PW)}", f"D/m: user {MAIL.replace('@', ' ')} {PIN}")
    with known.using([(PW, "비밀번호"), ("tester01", "아이디")]):
        res = judged(device)
        assert res.status == "review" and res.data["alike"] == 2 and "SHA-256 해시와 같음" in "\n".join(res.evidence), (res.summary, res.evidence)


def test_log_head_is_not_a_value():
    with known.using([("4829", "PIN")]):
        device = CursorAdb(["12-29 10:00:00.100  4829  4829 D/Main: onResume"], {4829: PKG})
        assert judged(device).status == "pass"


def test_past_log_is_read_again_after_a_value_is_added():
    """이미 검색한 줄은 커서 뒤로 밀리므로, 목록이 바뀌면 버퍼에 남은 줄을 한 번 더 본다."""
    device, state = log(f"D/Net: >> {PW} <<", "D/Main: onResume"), {}
    assert judged(device, state).status == "pass"
    with known.using([(PW, "비밀번호")]):
        res = judged(device, state)
        assert res.status == "fail" and res.data["new"] == 1, (res.summary, res.evidence)
        calls = len(device.logcat_args)
        again = judged(device, state)
        assert again.data["new"] == 0 and again.data["total"] == 1 and len(device.logcat_args) == calls + 1          # 목록이 그대로이면 다시 읽지 않는다
    assert PW not in json.dumps(state.get("tail"))


def test_removed_value_leaves_the_log_result():
    """잘못 등록한 값을 빼면 그 값 때문에 센 줄과 건수도 누적에서 빠진다. 다른 까닭으로 찾은 줄은 남는다."""
    state = {}
    device = log(f"D/a: >> {PW} <<", "D/b: password=hunter3!y", f"D/c: {PW} again", f"D/d: h={sha(PW)}")
    keeper = known.Keeper(None, [])
    keeper.fill()
    row = keeper.add(PW, "비밀번호")
    res = judged(device, state)
    assert res.status == "fail" and res.data["total"] == 3 and "해시와 같음" in text_of(res), (res.summary, res.evidence)
    keeper.remove(row.id)
    res = judged(device, state)
    assert res.data["total"] == 1 and WHY not in text_of(res) and "해시와 같음" not in text_of(res) and "hunter3!y" in text_of(res), (res.summary, res.evidence)
    keeper.add(PW, "비밀번호")
    assert judged(device, state).data["total"] == 3          # 다시 등록하면 버퍼에 남은 줄을 다시 센다
    keeper.add("hunter3!y", "비밀번호")
    assert judged(device, state).data["total"] == 3          # 이름으로 이미 찾은 줄은 두 번 세지 않는다


def test_marking_a_value_judges_the_lines_already_read_again():
    """확인할 것으로 적어 둔 줄도 그 값을 민감하다고 표시하면 취약이 되고, 표시를 지우면 돌아온다. 로그 버퍼가 비워졌어도 남겨 둔 줄로 판정한다."""
    device, state = log(f"D/a: open {MAIL}", "D/b: password=hunter3!y", "D/c: onResume"), {}
    keeper = known.Keeper(None, [])
    keeper.fill()
    row = keeper.add(MAIL, "이메일")
    res = judged(device, state)
    assert res.data["total"] == 1 and MAIL in text_of(res) and known.BY_TESTER not in text_of(res), (res.summary, res.evidence)
    for gone in (False, True):
        if gone:
            device.lines = device.lines[2:]
        row = keeper.add(MAIL, marked=True)
        for _ in range(2):                                          # 다시 점검해도 두 번 세지 않는다
            res = judged(device, state)
            assert res.data["total"] == 2 and text_of(res).count(f"open {MAIL}") == 1 and known.BY_TESTER in text_of(res), (gone, res.summary, res.evidence)
        keeper.remove(row.id)
        for _ in range(2):
            res = judged(device, state)
            assert res.data["total"] == 1 and text_of(res).count(f"open {MAIL}") == 1 and known.BY_TESTER not in text_of(res), (gone, res.summary, res.evidence)
    keeper.remove(row.id)
    res = judged(device, state)
    assert res.data["total"] == 1 and MAIL not in text_of(res) and "hunter3!y" in text_of(res), (res.summary, res.evidence)


def test_restart_keeps_the_lines_of_a_learned_value():
    state, row = {}, known.learned("access_token", TOKEN, "로그인 응답의")
    device = log(f"D/a: {TOKEN}")
    keeper = known.Keeper(None, [])
    keeper.fill()
    keeper.learn([row])
    assert judged(device, state).data["total"] == 1
    keeper.release()
    again = known.Keeper(None, [])
    again.fill()
    assert judged(device, state).data["total"] == 1          # 서버를 다시 켜면 통신에서 다시 배울 때까지 모르는 값이 된다
    again.learn([row])
    assert judged(device, state).data["total"] == 1
    again.remove(again.rows()[0].id)
    assert judged(device, state).data["total"] == 0


# --- 통신 -------------------------------------------------------------------------------------

def test_traffic_markers_registered_while_running_are_whole_tokens():
    def hit(text: str) -> bool:
        return any(rx.search(text) for rx in masking._marker_regexes(PIN))
    with known.using([(PIN, "PIN")]):
        assert not hit(f"x=1{PIN}7") and not hit(f"t=17{PIN}") and hit(f"y={PIN}") and hit(f"a%3D{PIN}%26b") and hit(f'{{"p":"{PIN}"}}')
    known.put(known.CONFIG, [known.registered(PIN, source=known.CONFIG)])          # 프로젝트 파일에 적은 값은 전과 같이 적은 그대로 찾는다
    assert hit(f"x=1{PIN}7")


def marked(markers: list[str], text: str, **body) -> object:
    """markers 목록일 때 수집한 플로우. text 는 원문 그대로 저장한 본문이다."""
    flow = make_flow(method="POST", path="/v2/pin")
    flow.request["body"] = make_body(preview=text, content_type="application/json") | body
    hits = masking.match_markers(text, markers, content_type="application/json")
    flow.markers = [masking.marker_label(k, form) for k, form in hits]
    flow.sensitive_hits = [f"[마커 {m}] 요청 본문: 수집 때 일치" for m in flow.markers]
    flow.extra = {"marker_set": masking.marker_set_id(markers)}
    return flow


def judged_flow(flow, markers: list[str]):
    svc = FakeFlowService(flows=[flow], sessions=[sess("cap-demo")])
    svc.config = {"pii_markers": markers}
    return run_flow("flow.sensitive", "PRIVACY-09", svc, {})


def test_marker_numbers_follow_the_list_after_a_value_is_removed():
    """마커 번호는 목록의 순서이므로, 값을 빼면 저장된 번호가 다른 값을 가리킨다."""
    text = json.dumps({"p": PIN, "q": PW})
    before = [MAIL, "first-one", PIN, PW]
    with known.using([(PIN, "PIN"), (PW, "비밀번호")]):
        for body in ({}, {"file": "bodies/x"}):          # 짧은 본문도 파일이 있을 수 있다
            shown = text_of(judged_flow(marked(before, text, **body), [MAIL, PIN, PW]))
            assert "marker:2" in shown and "marker:3" in shown and "marker:4" not in shown and "2 PIN" in shown and "3 비밀번호" in shown, shown
        shown = text_of(judged_flow(marked([PIN, PW], text), [PW, PIN]))          # 지웠다 다시 등록하면 순서만 바뀐다
        assert "1 비밀번호" in shown and "2 PIN" in shown and f"marker:2 {PIN}" in shown          # 번호가 무슨 값인지 줄에서 바로 알 수 있다
        res = judged_flow(marked(before, text), [MAIL])
        assert "marker:" not in text_of(res), (res.summary, res.evidence)


def test_marker_of_a_body_that_cannot_be_read_again():
    text = json.dumps({"p": PIN})
    with known.using([(PIN, "PIN"), (PW, "비밀번호")]):
        kept = judged_flow(marked([MAIL, PIN], text, size=9000, truncated=True), [MAIL, PIN, PW])
        assert "marker:2" in text_of(kept) and "2 PIN" in text_of(kept)          # 끝에 더하기만 했으면 번호의 뜻이 같다
        flow = marked([MAIL, "first-one", PIN], text, size=9000, truncated=True)
        flow.markers, flow.sensitive_hits = ["marker:2"], ["[마커 marker:2] 요청 본문: 수집 때 일치"]          # 저장하지 않은 뒷부분에서 찾은 값
        lost = judged_flow(flow, [MAIL, PW])
        assert lost.status == "review" and "marker:2" not in text_of(lost) and "마커 미대조 플로우 1건" in lost.summary + text_of(lost), (lost.summary, lost.evidence)


def test_flow_with_the_hash_of_a_registered_password_is_a_doubt():
    flow = make_flow(method="POST", path="/v1/login")
    flow.request["body"] = make_body(preview=json.dumps({"p": sha(PW)}), content_type="application/json")
    svc = FakeFlowService(flows=[flow], sessions=[sess("cap-demo")])
    params = {"pii_markers": ["alice@demo.test"]}
    assert "해시와 같음" not in text_of(run_flow("flow.sensitive", "PRIVACY-09", svc, params))
    with known.using([(PW, "비밀번호")]):
        res = run_flow("flow.sensitive", "PRIVACY-09", svc, params)
        assert res.status == "review" and "등록한 시험 값(비밀번호)의 SHA-256 해시와 같음" in "\n".join(res.evidence), (res.summary, res.evidence)


# --- 화면 표시 --------------------------------------------------------------------------------

def test_exposure_marks_known_values_with_their_kind():
    with known.using([(PW, "비밀번호"), (PIN, "PIN"), ("M-7730-1187", "회원번호")]):
        assert exposure.of("a", PW) == (True, "비밀번호") and exposure.of("k1", PIN) == (True, "PIN") and exposure.of("x", "M-7730-1187") == (True, "회원번호")
        assert exposure.of("h", sha(PW)) == (True, "비밀번호 해시") and exposure.of("theme", "dark") == (False, "")
        text = f"[2026] a.xml: k = {PW}, n = 1"
        assert [(text[s:e], label) for s, e, label in exposure.spans(text)] == [(PW, "비밀번호")]
        assert exposure.spans("size 1482913 bytes") == []
