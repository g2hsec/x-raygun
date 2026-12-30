"""iOS 저장소 점검 시험 (xraygun/checks/ios_storage.py): 저장한 덤프, 시뮬레이션, SSH 로 읽은 가짜 iPhone."""
from __future__ import annotations

import json
import plistlib
import sqlite3
import struct
from datetime import datetime
from pathlib import Path

import pytest

from tests.fakes.iphone_fakes import CARD, PASSWORD, PKG, TOKEN, IPhone
from xraygun import findings
from xraygun import ssh_accounts as sa
from xraygun import ssh_session as ss
from xraygun.checklist import load_checklist
from xraygun.checks import get_check, list_checks
from xraygun.checks.base import CheckContext, CheckResult, is_device_check, is_proof
from xraygun.models import Target
from xraygun.stores import ios_source as ios

try:
    from tests.fakes.ssh_server import SshServer, find_sh, find_ssh
    READY = bool(find_ssh()) and find_sh() is not None
except ImportError:                                             # cryptography 없음
    READY = False
over_ssh = pytest.mark.skipif(not READY, reason="cryptography, ssh, sh 가운데 없는 것이 있음")

PREFS = f"Library/Preferences/{PKG}.plist"
FIRST, COMPLETE, NONE = "NSFileProtectionCompleteUntilFirstUserAuthentication", "NSFileProtectionComplete", "NSFileProtectionNone"
# iOS 가 앱의 설정 파일에 스스로 적는 항목 (이름만 비밀값처럼 보이는 것이 있다)
SYSTEM = {"WebKitLocalStorageDatabasePathPreferenceKey": "/var/mobile/Containers/Data/Application/A1/Library/Caches", "AppleLanguages": ["ko-KR"], "AppleLocale": "ko_KR",
          "PKKeychainVersionKey": 8, "ApplePasscodeKeyboards": ["ko_KR", "emoji"], "INNextHearbeatDate": 762000000.5, "WebDatabaseDirectory": "/var/mobile/x", "AddingEmojiKeybordHandled": True,
          "kCTFontUserInfoProvider": datetime(2026, 1, 1)}


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv(sa.HOME_ENV, str(tmp_path / "home"))
    monkeypatch.setattr(sa, "_memory", {})
    monkeypatch.setattr(ss, "WAITS", (0.0,))
    yield
    ss.close_all()


def binary(node) -> bytes:
    return plistlib.dumps(node, fmt=plistlib.FMT_BINARY)


def archived(values: dict) -> bytes:
    """NSKeyedArchiver 로 저장한 NSDictionary."""
    names = list(values)
    refs = lambda at: [plistlib.UID(at + i) for i in range(len(names))]
    objects = ["$null", {"NS.keys": refs(2), "NS.objects": refs(2 + len(names)), "$class": plistlib.UID(2 + 2 * len(names))}, *names, *values.values(), {"$classname": "NSDictionary", "$classes": ["NSDictionary"]}]
    return binary({"$version": 100000, "$archiver": "NSKeyedArchiver", "$top": {"root": plistlib.UID(1)}, "$objects": objects})


def database(tmp_path: Path, *statements: tuple) -> bytes:
    path = tmp_path / "made.db"
    path.unlink(missing_ok=True)
    conn = sqlite3.connect(path)
    for sql, *values in statements:
        conn.execute(sql, values)
    conn.commit()
    conn.close()
    return path.read_bytes()


def cookies(*rows: tuple[str, str, str]) -> bytes:
    records = []
    for host, name, value in rows:
        texts = [t.encode() + b"\0" for t in (host, name, "/", value)]
        at = [56 + sum(map(len, texts[:i])) for i in range(4)]
        records.append(struct.pack("<8I", 56 + sum(map(len, texts)), 0, 0, 0, *at) + bytes(8) + struct.pack("<dd", 8e8, 7e8) + b"".join(texts))
    first = 8 + 4 * len(records) + 4
    starts = [first + sum(map(len, records[:i])) for i in range(len(records))]
    page = struct.pack(">I", 0x100) + struct.pack(f"<I{len(records)}I", len(records), *starts) + bytes(4) + b"".join(records)
    return b"cook" + struct.pack(">II", 1, len(page)) + page + bytes(8)


def save(tmp_path: Path, files: dict[str, bytes], kind: str = "files", name: str = "20261228-100000", protection: dict[str, str] | None = None) -> None:
    folder = tmp_path / "dump" / f"{name}_{kind}"
    folder.mkdir(parents=True)
    for path, data in files.items():
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / path).write_bytes(data)
    entries = [{"source": p, "file": p, "size": len(d), "modified": 1_700_000_000, "protection": (protection or {}).get(p, FIRST)} for p, d in files.items()]
    (folder / "manifest.json").write_text(json.dumps({"schema": "xraygun.dump/1", "kind": kind, "package": PKG, "platform": "ios", "error": None, "files": entries}), encoding="utf-8")


def keychain(tmp_path: Path, *items: dict) -> None:
    save(tmp_path, {"keychain.json": json.dumps([{"class": "일반 비밀번호", "value_base64": False, "synchronizable": False, **i} for i in items], ensure_ascii=False).encode()}, "keychain")


def run(tmp_path: Path, params: dict | None = None, state: dict | None = None, *, device: str | None = None, **extra) -> CheckResult:
    target = Target(platform="ios", package="com.example.demoapp" if device == "demo" else PKG, device=device, evidence_dir=str(tmp_path), extra=extra)
    result = get_check("ios.storage_scan").fn(CheckContext(target=target, item=None, state={} if state is None else state, evidence_dir=str(tmp_path)), params or {})
    assert "adb." not in result.summary and "루팅" not in result.summary                # Android 와 함께 쓰는 문구가 새지 않는다
    return result


def lines(result: CheckResult) -> str:
    return "\n".join(result.evidence)


# ---------------------------------------------------------------------------- 읽을 곳

def test_registered_for_ios_and_bound_to_the_storage_items():
    assert next(c for c in list_checks() if c.name == "ios.storage_scan").platforms == ("ios",)
    assert not is_device_check("ios.storage_scan")              # USB 연결(libimobiledevice)이 없어도 실행한다
    bound = {i.id: s.params for i in load_checklist("mobile_masvs_ko").items for s in i.checks if s.name == "ios.storage_scan"}
    assert bound["STORAGE-01"] == {"support_only": True}         # 찾지 못한 것은 어느 항목에서도 보조 근거
    assert bound["STORAGE-02"] == {"check": "protection", "support_only": True} and bound["STORAGE-05"] == {"check": "keychain", "support_only": True}
    assert bound["AUTH-08"]["support_only"] is True and bound["AUTH-08"]["keychain"] == "all" and "수동 확인" in bound["AUTH-08"]["fail_as_review"]


@pytest.mark.parametrize("check,todo", [("files", "xraygun ssh add"), ("keychain", "xraygun dump keychain"), ("protection", "xraygun dump files")])
def test_without_a_source_the_check_is_skipped_with_the_next_step(tmp_path, check, todo):
    result = run(tmp_path, {"check": check})
    assert result.status == "skip" and todo in result.summary


def test_other_platforms_and_unknown_checks(tmp_path):
    assert run(tmp_path, {"check": "nope"}).status == "error"
    target = Target(platform="android", package=PKG, evidence_dir=str(tmp_path))
    assert get_check("ios.storage_scan").fn(CheckContext(target=target, item=None, state={}, evidence_dir=str(tmp_path)), {}).status == "skip"


def test_simulation_finds_the_planted_values(tmp_path):
    result = run(tmp_path, device="demo")
    assert result.status == "fail" and "탈옥" in result.summary and "시뮬레이션" in result.evidence[0]
    for text in ("user_pw = hunter2!x", "auth_token", "4111-1111-1111-1111", "010-1234-5678", "group/group.com.example.demoapp"):
        assert text in lines(result)
    assert run(tmp_path, {"check": "keychain"}, device="demo").status == "fail" and run(tmp_path, {"check": "protection"}, device="demo").status in ("review", "fail")


# ---------------------------------------------------------------------------- 형식

def test_every_ios_format_is_opened(tmp_path):
    cache = database(tmp_path, ("CREATE TABLE cfurl_cache_blob_data(entry_ID INTEGER PRIMARY KEY, response_object BLOB, request_object BLOB)",),
                     ("INSERT INTO cfurl_cache_blob_data VALUES(1, NULL, ?)", binary({"Array": ["https://api.example.com/me", {"Authorization": f"Bearer {TOKEN}"}]})))
    local = database(tmp_path, ("CREATE TABLE ItemTable (key TEXT UNIQUE, value BLOB NOT NULL)",), ("INSERT INTO ItemTable VALUES('refreshToken', ?)", f"Lc{TOKEN}".encode("utf-16-le")))
    core = database(tmp_path, ("CREATE TABLE ZUSER (Z_PK INTEGER PRIMARY KEY, ZPROFILE BLOB)",), ("INSERT INTO ZUSER VALUES(1, ?)", archived({"password": PASSWORD, "city": "서울"})))
    save(tmp_path, {f"Library/Caches/{PKG}/Cache.db": cache, "Library/WebKit/WebsiteData/Default/LocalStorage/localstorage.sqlite3": local, "Library/Application Support/App.sqlite": core,
                    "Library/Cookies/Cookies.binarycookies": cookies((".example.com", "access_token", f"Ck{TOKEN}"), (".example.com", "lang", "ko")),
                    "Library/Preferences/profile.plist": binary({"profile": archived({"api_token": f"Ar{TOKEN}"}), "dbKey": bytes(range(7, 39))}),
                    f"group/group.{PKG}/state.json": json.dumps({"card": CARD}).encode(), "Library/SplashBoard/Snapshots/a.ktx": b"AAPL\r\n\x1a\n" + bytes(40),
                    ".com.apple.mobile_container_manager.metadata.plist": binary({"a": 1})})
    result = run(tmp_path)
    text = lines(result)
    assert result.status == "fail"
    for found in (f"request_object.Array.Authorization = Bearer {TOKEN}", f"ItemTable.refreshToken = Lc{TOKEN}", f"ZUSER.ZPROFILE.password = {PASSWORD}", f"쿠키 access_token = Ck{TOKEN}",
                  f"profile.api_token = Ar{TOKEN}", "dbKey = ", f"[카드번호] {CARD}"):
        assert found in text, found
    assert "metadata.plist" not in text and result.data["device_file_count"] == 7 and "미확인 범위: Keychain" in text


def test_system_entries_are_not_secrets_and_do_not_prove_use(tmp_path):
    save(tmp_path, {PREFS: binary({**SYSTEM, "launchCount": 12, "theme": "dark"})})
    result = run(tmp_path)
    assert result.status == "pass" and not is_proof({"status": result.status, "data": result.data, "summary": result.summary}) and result.data["entries"] == 2
    assert "민감 키" not in lines(result) and "재점검" in result.summary


def test_dates_and_nil_text_are_not_secrets(tmp_path):
    """NSDate 로 저장한 비밀번호 변경일·토큰 만료일과, Objective-C 가 nil 을 글로 적은 "(null)" 은 비밀값이 아니다."""
    when = datetime(2026, 1, 2, 3, 4, 5)
    moment = binary({"$version": 100000, "$archiver": "NSKeyedArchiver", "$top": {"root": plistlib.UID(1)}, "$objects": ["$null", {"NS.time": 7.8e8, "$class": plistlib.UID(2)}, {"$classname": "NSDate", "$classes": ["NSDate"]}]})
    session = {"tokenRefreshedAt": when, "passwordUpdated": when}
    save(tmp_path, {PREFS: binary({"passwordChangedAt": when, "lastTokenRefresh": moment, "session": archived(session), "refreshToken": "(null)", "birthDate": when}), "Library/Application Support/App.sqlite": database(
        tmp_path, ("CREATE TABLE ZUSER (Z_PK INTEGER PRIMARY KEY, ZACCESSTOKEN VARCHAR NOT NULL, ZPROFILE BLOB)",), ("INSERT INTO ZUSER VALUES(1, '(null)', ?)", archived(session)))})
    result = run(tmp_path)
    assert result.status == "review" and "민감 키" not in lines(result) and "[생년월일]" in lines(result), lines(result)


def test_enough_harmless_entries_are_a_pass(tmp_path):
    names = ("theme", "launchCount", "tab", "sortOrder", "fontSize", "lastSync", "onboardingDone", "volume", "gridColumns", "language", "badge", "autoPlay", "zoom", "hintShown", "pageIndex", "units", "alarmHour", "speed", "filter",
             "layout", "sound", "vibrate", "accent", "margin")
    save(tmp_path, {PREFS: binary({**SYSTEM, **{n: i for i, n in enumerate(names)}})})
    result = run(tmp_path)
    assert result.status == "pass" and is_proof({"status": result.status, "data": result.data, "summary": result.summary})


@pytest.mark.parametrize("files", [{}, {PREFS: b""}, {"Library/SplashBoard/Snapshots/a.ktx": b"AAPL\r\n\x1a\n" + bytes(40)}, {f"Library/Preferences/com.apple.{n}.plist": binary({"a": 1}) for n in ("x", "y")},
                                   {"Documents/sealed.bin": bytes((i * 197 + 31) % 256 for i in range(4096))}, {PREFS: b"bplist00" + b"\xff" * 60}],
                         ids=["nothing", "empty", "snapshot", "system", "opaque", "broken"])
def test_too_little_evidence_is_never_a_pass(tmp_path, files):
    save(tmp_path, files)
    result = run(tmp_path)
    assert result.status == "review", (result.status, result.summary)


def test_findings_become_rows_that_point_at_the_store(tmp_path):
    save(tmp_path, {PREFS: binary({"user_pw": PASSWORD}), "Library/Application Support/App.sqlite": database(
        tmp_path, ("CREATE TABLE ZACCOUNT (Z_PK INTEGER PRIMARY KEY, ZCARDNUMBER VARCHAR)",), ("INSERT INTO ZACCOUNT VALUES (1, ?)", CARD))})
    result = run(tmp_path)
    item = {"id": "STORAGE-01", "checks": [{"name": "ios.storage_scan", "params": {}}]}
    rows = findings.rows(item, {"status": result.status, "results": {"ios.storage_scan": {"status": result.status, "summary": result.summary, "evidence": result.evidence, "data": result.data}}})
    found = {(r["where"], r["name"], r["value"]) for r in rows}
    assert {(PREFS, "user_pw", PASSWORD), ("Library/Application Support/App.sqlite", "ZACCOUNT.ZCARDNUMBER", CARD)} <= found and all(r["ref"]["tab"] == "stores" for r in rows)


# ---------------------------------------------------------------------------- Keychain 과 보호 클래스

def test_keychain_accessibility(tmp_path):
    keychain(tmp_path, {"service": "auth", "account": "refresh_token", "accessible": "Always", "value": TOKEN}, {"service": "push", "account": "id", "accessible": "AfterFirstUnlockThisDeviceOnly", "value": "1"},
             {"class": "키", "tag": "k", "accessible": "WhenUnlockedThisDeviceOnly", "value": None})
    result = run(tmp_path, {"check": "keychain"})
    assert result.status == "fail" and TOKEN in lines(result) and result.data["always"] == 1 and result.data["after_first_unlock"] == 1
    assert "덤프" in result.evidence[0]


@pytest.mark.parametrize("items,status,proof", [
    ([{"service": "a", "account": "b", "accessible": "AfterFirstUnlock", "value": TOKEN}], "review", False), ([{"service": "a", "account": "b", "accessible": "WhenUnlockedThisDeviceOnly", "value": TOKEN, "synchronizable": True}], "review", False),
    ([{"service": "a", "account": "b", "accessible": "", "value": TOKEN}], "review", False), ([{"service": "seen", "account": "flag", "accessible": "Always", "value": "true"}], "review", False),
    ([{"service": "a", "account": "b", "accessible": "WhenUnlockedThisDeviceOnly", "value": TOKEN}], "pass", False), ([], "review", False)])
def test_keychain_never_proves_the_item(tmp_path, items, status, proof):
    keychain(tmp_path, *items)
    result = run(tmp_path, {"check": "keychain"})
    assert result.status == status and is_proof({"status": result.status, "data": result.data}) is proof


def test_keychain_values_join_the_file_result(tmp_path):
    save(tmp_path, {PREFS: binary({"theme": "dark"})})
    keychain(tmp_path, {"service": "auth", "account": "me", "accessible": "WhenUnlockedThisDeviceOnly", "value": TOKEN})
    assert TOKEN not in lines(run(tmp_path))                    # 잠금 해제 때만 읽히는 항목은 평문 저장이 아니다
    result = run(tmp_path, {"keychain": "all", "fail_as_review": "로그아웃 뒤에도 남는 값이면 취약, 잔존 여부 수동 확인"})
    assert result.status == "review" and TOKEN in lines(result) and "로그아웃" in result.summary


def test_a_broken_keychain_dump_is_reported(tmp_path):
    save(tmp_path, {"keychain.json": b"{broken"}, "keychain")
    result = run(tmp_path, {"check": "keychain"})
    assert result.status == "skip" and "다시 저장" in result.summary


@pytest.mark.parametrize("classes,content,status", [
    ({PREFS: NONE}, {"user_pw": PASSWORD}, "fail"), ({PREFS: NONE}, {"theme": "dark"}, "review"), ({PREFS: FIRST}, {"user_pw": PASSWORD}, "review"), ({PREFS: COMPLETE}, {"user_pw": PASSWORD}, "pass")])
def test_protection_classes(tmp_path, classes, content, status):
    save(tmp_path, {PREFS: binary(content)}, protection=classes)
    result = run(tmp_path, {"check": "protection"})
    assert result.status == status and not is_proof({"status": result.status, "data": result.data})


# ---------------------------------------------------------------------------- SSH

@over_ssh
def test_a_phone_over_ssh_is_judged_like_a_dump(tmp_path, monkeypatch):
    phone = IPhone(tmp_path / "fake phone")
    monkeypatch.setattr(ios, "ROOT", phone.root.as_posix())
    save(tmp_path, {PREFS: binary({"user_pw": "from the dump"})})
    state: dict = {}
    with SshServer("pw", path=(str(phone.bin),)) as server:
        a = sa.build("phone", way="network", host="127.0.0.1", port=server.port, auth="password")
        sa.save(sa.trust(a, ss.fetch_host_key(a)), "pw")
        result = run(tmp_path, state=state)
        assert result.status == "fail" and result.evidence[0] == "접근 방식: 기기에서 읽음, SSH phone(root)" and "from the dump" not in lines(result)
        for text in (PASSWORD, TOKEN, CARD, f"group/group.{PKG}/"):
            assert text in lines(result), text
        assert "CrashReporter" not in lines(result)
        json.dumps(state)                                       # 상태 파일에 저장된다
        again = run(tmp_path, state=state)
        assert again.status == "fail" and again.summary == result.summary
        server.refuse_exec = True
        server.drop()
        lost = run(tmp_path, state=state)                       # 끊긴 동안은 덤프로 바꾸지 않고 마지막 결과를 그 시각과 함께 유지한다
        assert lost.status == "fail" and lost.evidence[0].startswith("점검 범위:") and "from the dump" not in lines(lost)
        assert "from the dump" in lines(run(tmp_path))          # SSH 로 읽은 적이 없으면 덤프
        assert "from the dump" in lines(run(tmp_path, state=state, ssh=False))
