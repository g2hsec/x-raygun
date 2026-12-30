"""SSH 로 읽는 iOS 저장소 시험 (xraygun/stores/ios_source.py, stores/sources.py, stores/service.py).

시험용 SSH 서버(tests/fakes/ssh_server.py)와 가짜 iPhone 폴더(tests/fakes/iphone_fakes.py)를 쓴다. 실제 기기·네트워크는 쓰지 않는다."""
from __future__ import annotations

import asyncio
import json
import plistlib
import shutil
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from tests.fakes import iphone_fakes as fakes
from tests.fakes.iphone_fakes import CARD, GROUP, MOBILE, PASSWORD, PKG, TOKEN, IPhone
from xraygun import ssh_accounts as sa
from xraygun import ssh_session as ss
from xraygun.models import Target
from xraygun.stores import ios_source as ios
from xraygun.stores.classify import store_of
from xraygun.stores.service import StoreService
from xraygun.stores.sources import DumpSource, SourceError, open_source

try:
    from tests.fakes.ssh_server import SshServer, find_sh, find_ssh
    READY = bool(find_ssh()) and find_sh() is not None
except ImportError:                                             # cryptography 없음
    READY = False
over_ssh = pytest.mark.skipif(not READY, reason="cryptography, ssh, sh 가운데 없는 것이 있음")


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv(sa.HOME_ENV, str(tmp_path / "home"))
    monkeypatch.setattr(sa, "_memory", {})
    monkeypatch.setattr(ss, "WAITS", (0.0,))
    yield tmp_path / "home"
    ss.close_all()


@pytest.fixture
def phone(tmp_path, monkeypatch) -> IPhone:
    phone = IPhone(tmp_path / "fake phone")
    monkeypatch.setattr(ios, "ROOT", phone.root.as_posix())
    return phone


@pytest.fixture
def server(phone):
    with SshServer("pw", path=(str(phone.bin),)) as s:
        yield s


def register(server, name: str = "phone") -> sa.Account:
    a = sa.build(name, way="network", host="127.0.0.1", port=server.port, auth="password")
    return sa.save(sa.trust(a, ss.fetch_host_key(a)), "pw")


def target(tmp_path, package: str = PKG, **extra) -> Target:
    return Target(platform="ios", package=package, evidence_dir=str(tmp_path / "evidence"), extra=extra)


def service(tmp_path, **extra) -> StoreService:
    return StoreService(SimpleNamespace(target=target(tmp_path, **extra)))


def save_dump(tmp_path, name: str, kind: str, files: dict[str, bytes]) -> None:
    folder = tmp_path / "evidence" / "dump" / name
    for path, data in files.items():
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / path).write_bytes(data)
    entries = [{"source": p, "file": p, "size": len(d), "modified": 1_700_000_000, "protection": "NSFileProtectionComplete"} for p, d in files.items()]
    (folder / "manifest.json").write_text(json.dumps({"schema": "xraygun.dump/1", "kind": kind, "package": PKG, "platform": "ios", "error": None, "files": entries}), encoding="utf-8")


async def read(s: StoreService) -> dict:
    s.refresh()
    await s.wait()
    return s.overview()


def store(view: dict, store_id: str) -> dict:
    return next(s for s in view["stores"] if s["id"] == store_id)


async def cells(s: StoreService, view: dict, store_id: str) -> str:
    out = []
    for f in store(view, store_id)["files"]:
        for t in f["tables"]:
            out += [c["v"] for row in (await s.table(t["id"]))["rows"] for c in row["cells"]]
    return "\n".join(out)


# ---------------------------------------------------------------------------- 찾기와 읽기

@over_ssh
@pytest.mark.parametrize("tools", ["gnu", "bsd", "ls"])
async def test_every_place_of_the_app_is_read_with_any_listing_tool(tmp_path, phone, server, tools):
    {"gnu": lambda: None, "bsd": phone.bsd_stat, "ls": phone.only_ls}[tools]()
    a = register(server)
    s = service(tmp_path)
    before = server.attempts
    view = await read(s)
    assert view["error"] is None and view["source"] == {"kind": "device", "label": "기기에서 읽음, SSH phone(root)", "dump": None} and server.attempts - before == 1
    assert PASSWORD in await cells(s, view, "ud") and TOKEN in await cells(s, view, "ag")
    assert CARD in await cells(s, view, "cd")                    # -wal 에만 있는 행
    paths = {f["path"] for x in view["stores"] for f in x["files"]}
    assert f"group/{GROUP}/Library/Preferences/{GROUP}.plist" in paths and any(p.startswith("plugin/") for p in paths) and any(p.startswith("CrashReporter/") for p in paths)
    assert [f["path"] for f in store(view, "ic")["files"]] == ["mobile/Library/Mobile Documents/iCloud~com~example~bank/Documents/sync.txt"]
    assert [f["name"] for f in store(view, "sl")["files"]] == ["CrashReporter/Bank-2026-12-29-101010.ips"] and "token" in await cells(s, view, "sl")
    assert not store(view, "as")["files"] and not any("mobile_container_manager" in p or "com.example.other" in p for p in paths)
    assert "덤프 탭에서 Keychain 저장" in store(view, "kc")["reason"] and store(view, "sl")["reason"] == ""
    prefs = next(f for f in store(view, "ud")["files"] if f["path"] == f"Library/Preferences/{PKG}.plist")
    assert abs(datetime.fromisoformat(prefs["mtime"]).timestamp() - time.time()) < 24 * 3600 and a.name == "phone"


@over_ssh
async def test_stopping_and_changing_the_account_do_not_wait_for_a_slow_phone(tmp_path, phone, server):
    register(server)
    s = service(tmp_path)
    await read(s)
    phone.tool("find", "sleep 30")
    s.refresh()
    await asyncio.sleep(1)
    phone.tool("find", 'exec /usr/bin/find "$@"')
    started = time.monotonic()
    register(server, "second")                                  # 계정이 둘이면 target.ssh 로 고른다
    s.target.extra["ssh"] = "second"
    ss.close_session("phone")
    s.source_changed()
    await s.wait()
    await asyncio.sleep(0)
    await s.wait()
    view = s.overview()
    assert time.monotonic() - started < 25 and view["error"] is None and "second" in view["source"]["label"] and PASSWORD in await cells(s, view, "ud")
    phone.tool("find", "sleep 30")
    s.refresh()
    await asyncio.sleep(1)
    started = time.monotonic()
    await s.stop()
    assert time.monotonic() - started < 10 and not any(shell.connected for shell in ss._sessions.values())
    s.source_changed()
    assert s._task is None                                      # 끝낸 뒤에는 다시 읽지 않는다


@over_ssh
async def test_watching_reads_only_the_changed_file(tmp_path, phone, server, monkeypatch):
    register(server)
    s = service(tmp_path)
    await read(s)
    asked = []
    real = ios.SshSource.raw
    monkeypatch.setattr(ios.SshSource, "raw", lambda self, items, *rest: asked.append([f.path for f, _ in items]) or real(self, items, *rest))
    await s._read(s._cancel, manual=False, slow=False)
    assert asked == []
    before = server.attempts, server.connections
    phone.write(f"{phone.container}/Library/Preferences/new.plist", plistlib.dumps({"refresh_token": "Nw" + TOKEN}))
    await s._read(s._cancel, manual=False, slow=False)
    assert asked == [["Library/Preferences/new.plist"]] and (server.attempts, server.connections) == before         # 접속은 하나를 계속 쓴다
    assert "Nw" + TOKEN in await cells(s, s.overview(), "ud")


@over_ssh
async def test_a_reinstalled_app_is_found_again(tmp_path, phone, server):
    register(server)
    s = service(tmp_path)
    await read(s)
    shutil.rmtree(phone.path(phone.container))
    folder = phone.folder(f"{MOBILE}/Containers/Data/Application/DDDDDDDD-0000-0000-0000-000000000009", PKG)
    phone.write(f"{folder}/Library/Preferences/{PKG}.plist", plistlib.dumps({"after": "reinstall"}))
    await s._read(s._cancel, manual=False, slow=False)
    view = s.overview()
    assert view["error"] is None and "reinstall" in await cells(s, view, "ud") and PASSWORD not in await cells(s, view, "ud")


@over_ssh
async def test_a_lost_phone_keeps_what_was_read_and_comes_back(tmp_path, phone, server):
    register(server)
    s = service(tmp_path)
    await read(s)
    server.refuse_exec = True
    server.drop()
    await s._read(s._cancel, manual=False, slow=False)
    view = s.overview()
    assert view["error"] and view["source"]["kind"] == "device" and PASSWORD in await cells(s, view, "ud")
    server.refuse_exec = False
    await s._read(s._cancel, manual=False, slow=False)
    assert s.overview()["error"] is None


@over_ssh
def test_unsigned_programs_use_group_names_and_say_so(tmp_path, monkeypatch):
    phone = IPhone(tmp_path / "가짜 폰", signed=False)
    monkeypatch.setattr(ios, "ROOT", phone.root.as_posix())
    with SshServer("pw", path=(str(phone.bin),)) as server:
        source = ios.SshSource(register(server), tmp_path, PKG)
        found = source.contents()
    assert source.app.entitlements == {} and source.app.groups == [GROUP] and found.notes["ag"] == ios.BY_NAME


@over_ssh
def test_missing_apps_are_told_apart(tmp_path, phone, server):
    a = register(server)
    with pytest.raises(SourceError, match="앱을 찾지 못함"):
        ios.SshSource(a, tmp_path, "com.example.none").contents()
    shutil.rmtree(phone.path(phone.container))
    with pytest.raises(SourceError, match="한 번 실행"):
        ios.SshSource(a, tmp_path, PKG).contents()
    shutil.rmtree(phone.path(f"{MOBILE}/Containers"))
    with pytest.raises(SourceError, match="폴더 목록을 읽지 못함"):
        ios.SshSource(a, tmp_path, "com.example.none").contents()


@over_ssh
def test_nothing_is_written_to_the_phone(tmp_path, phone, server):
    def state():
        return {p: (p.stat().st_size, p.stat().st_mtime_ns) for p in sorted(phone.root.rglob("*")) if p.is_file()}
    before = state()
    source = ios.SshSource(register(server), tmp_path, PKG)
    source.read(source.contents().files)
    ios.check_account(source.account, PKG)
    assert state() == before


@over_ssh
def test_check_account_describes_the_phone(tmp_path, phone, server):
    a = register(server)
    found = ios.check_account(a, PKG)
    assert found["jailbreak"] == "rootless" and found["ios"] == "16.5" and found["app"]["found"] and found["app"]["groups"] == [GROUP] and found["app"]["container"].startswith("/private/var/mobile/")
    assert {"find", "stat", "ls"} <= set(found["tools"]) and "password" not in json.dumps(found)
    assert ios.check_account(a, "com.example.none")["app"] | {"reason": ""} == {"package": "com.example.none", "found": False, "container": "", "groups": [], "reason": ""}
    assert ios.check_account(a)["app"] is None


# ---------------------------------------------------------------------------- 기기와 덤프 고르기

async def test_without_an_account_the_dumps_are_read_with_a_hint(tmp_path):
    with pytest.raises(SourceError, match="xraygun ssh add"):
        open_source(target(tmp_path), None).contents()
    save_dump(tmp_path, "20261228-100000_files", "files", {f"Library/Preferences/{PKG}.plist": plistlib.dumps({"user_pw": PASSWORD})})
    source = open_source(target(tmp_path), None)
    assert isinstance(source, DumpSource) and source.hint == ios.HINT and [f.protection for f in source.contents().files] == ["NSFileProtectionComplete"]
    view = await read(service(tmp_path))
    assert view["source"]["kind"] == "dump" and view["source"]["hint"] == ios.HINT
    assert "hint" not in (await read(service(tmp_path, ssh=False)))["source"]


@over_ssh
async def test_an_unreachable_phone_falls_back_to_the_dumps_and_returns(tmp_path, phone, server):
    register(server)
    save_dump(tmp_path, "20261228-100000_files", "files", {f"Library/Preferences/{PKG}.plist": plistlib.dumps({"user_pw": "from dump 1"})})
    server.refuse_exec = True
    s = service(tmp_path)
    view = await read(s)
    assert view["source"]["kind"] == "dump" and "phone" in view["source"]["hint"] and "from dump 1" in await cells(s, view, "ud")
    server.refuse_exec = False
    await s._read(s._cancel, manual=False, slow=False)          # 실시간 확인 중에 기기가 다시 연결됨
    view = s.overview()
    assert view["source"]["kind"] == "device" and "hint" not in view["source"] and PASSWORD in await cells(s, view, "ud")


@over_ssh
async def test_a_removed_account_is_not_used_again(tmp_path, phone, server):
    register(server)
    save_dump(tmp_path, "20261228-100000_files", "files", {f"Library/Preferences/{PKG}.plist": plistlib.dumps({"user_pw": "from dump 1"})})
    s = service(tmp_path)
    await read(s)
    sa.remove("phone")
    ss.close_session("phone")
    before = server.connections
    await s._read(s._cancel, manual=False, slow=False)
    assert s.overview()["source"]["kind"] == "dump" and server.connections == before


@over_ssh
async def test_saved_keychain_dump_is_shown_next_to_the_live_files(tmp_path, phone, server):
    register(server)
    items = [{"class": "일반 비밀번호", "service": "auth", "account": "me", "accessible": "Always", "value": TOKEN, "value_base64": False}]
    save_dump(tmp_path, "20261228-120000_keychain", "keychain", {"keychain.json": json.dumps(items).encode()})
    s = service(tmp_path)
    view = await read(s)
    assert view["source"]["kind"] == "device" and TOKEN in await cells(s, view, "kc") and "저장해 둔 덤프" in store(view, "kc")["reason"]


def test_the_account_is_chosen_by_name_or_when_it_is_the_only_one(tmp_path):
    def named(value=None):
        return ios.chosen_account(target(tmp_path, **({} if value is None else {"ssh": value})))
    assert named() is None
    a = sa.save(sa.build("One", way="network", host="192.0.2.7", auth="agent"))
    assert named() == a and named("one") == a and named("") == a and named(False) is None
    sa.save(sa.build("two", way="network", host="192.0.2.8", auth="agent"))
    assert named() is None and named("two").host == "192.0.2.8" and "2개" in ios.hint(target(tmp_path)) and ios.hint(target(tmp_path, ssh=False)) == ""
    with pytest.raises(SourceError, match="gone"):
        named("gone")


def test_a_missing_named_account_reads_the_dump_and_says_why(tmp_path):
    save_dump(tmp_path, "20261228-100000_files", "files", {"Documents/a.txt": b"x"})
    source = open_source(target(tmp_path, ssh="gone"), None)
    assert isinstance(source, DumpSource) and "gone" in source.hint


# ---------------------------------------------------------------------------- 목록과 서명 해석

NOW = int(datetime(2026, 12, 29, 10, 0, tzinfo=timezone(timedelta(hours=9))).timestamp())


@pytest.mark.parametrize("line,expected", [
    ("-rw-r--r--   1 mobile mobile    12 Dec 28 09:30 a b.txt", datetime(2026, 12, 28, 9, 30)), ("-rw-r--r--@  1 mobile  mobile    12 Dec 29  2025 a b.txt", datetime(2025, 12, 29)),
    ("-rw-r--r--   1 501 501    12 Dec 31 09:30 a b.txt", datetime(2025, 12, 31, 9, 30)), ("-rw-r--r--   1 501 501    12 Dec 28 09:30:15 2026 a b.txt", datetime(2026, 12, 28, 9, 30, 15)),
    ("-rw-r--r--   1 501 501    12 Feb 29 09:30 a b.txt", None)])
def test_dates_of_ls_become_times(line, expected):
    text = f"K-NOW {NOW}\nK-ZONE +0900\nK-ROOT /r\n/r:\ntotal 8\ndrwxr-xr-x  2 mobile mobile 64 Dec 28 09:30 sub\n{line}\n\n/r/sub:\ntotal 0\nK-END\n"
    rows = [r.split("|") for r in ios.listing_lines(text, "K").splitlines() if "-F|" in r]
    assert [(r[1], r[5]) for r in rows] == [("12", "/r/a b.txt")]
    assert int(rows[0][2]) == (int(expected.replace(tzinfo=timezone(timedelta(hours=9))).timestamp()) if expected else 0)


def test_minutes_only_lists_read_fresh_files_every_time():
    def stamp(now: int) -> str:
        return ios.listing_lines(f"K-NOW {now}\nK-ZONE +0900\nK-ROOT /r\n/r:\n-rw-r--r-- 1 m m 12 Dec 29 10:00 a\nK-END\n", "K")
    assert stamp(NOW + 20).split("\n")[2] != stamp(NOW + 23).split("\n")[2] and stamp(NOW + 600).split("\n")[2] == stamp(NOW + 603).split("\n")[2]


@pytest.mark.parametrize("data", [fakes.signed_macho(fakes.ENTITLEMENTS, 8_000_000), fakes.fat_macho(fakes.ENTITLEMENTS, 8_000_000)], ids=["thin", "fat"])
def test_entitlements_are_read_from_small_parts(data):
    asked = []

    def part(offset: int, size: int) -> bytes:
        asked.append(size)
        return data[offset:offset + size]

    assert ios.entitlements_of(part) == fakes.ENTITLEMENTS and sum(asked) < 1_500_000


@pytest.mark.parametrize("data", [b"", b"\xcf\xfa\xed\xfe", b"MZ" + bytes(100), fakes.signed_macho(fakes.ENTITLEMENTS)[:600_000], b"\xca\xfe\xba\xbe" + b"\xff" * 60])
def test_broken_programs_have_no_entitlements(data):
    assert not ios.entitlements_of(lambda offset, size: data[offset:offset + size])


def test_extension_folders_use_the_same_stores_as_the_app():
    for path, expected in (("Library/Preferences/a.plist", "ud"), ("Library/Caches/x/Cache.db", "cc"), ("Library/Cookies/Cookies.binarycookies", "wk"), ("Documents/a.sqlite", "cd"), ("Documents/a.txt", "doc")):
        assert store_of("ios", path) == expected == store_of("ios", f"plugin/{PKG}.widget/{path}")
