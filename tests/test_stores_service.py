"""저장소 화면의 실행기와 읽어 오는 곳 (xraygun/stores/service.py, sources.py).

기기는 시뮬레이션 adb 와 가상 파일 시스템(SimStorage)으로, 덤프는 작은 폴더로, Keystore 는 같은 구조의 SQLite 로 대신한다. 값은 모두 지어낸 것이다.
"""
from __future__ import annotations

import asyncio
import base64
import csv
import gzip
import io
import json
import plistlib
import sqlite3
import sys
import threading
import time
import zipfile
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    sys.path.insert(0, str(ROOT))

from tests.fakes import FakeHooksService, make_flow, make_hook_event  # noqa: E402
from tests.fakes.hooks_fakes import FakeEngineBridge  # noqa: E402
from xraygun.checks import CheckContext, get_check  # noqa: E402
from xraygun.checks.adb import AdbError  # noqa: E402
from xraygun.checks.demo import APP_UID, MAIN_PID, PKG, DemoAdb  # noqa: E402
from xraygun.models import CheckItem, Target  # noqa: E402
from xraygun.stores import service as service_module  # noqa: E402
from xraygun.stores import sources  # noqa: E402
from xraygun.stores.service import StoreError, StoreService  # noqa: E402
from xraygun.stores.sources import KEYSTORE_DB, DumpSource, SourceError, StoreFile, attach_sides, batches, keystore_table, newest_dump, public_files  # noqa: E402

HOME = f"/data/data/{PKG}"
AUTH = "shared_prefs/auth.xml"
OWNER = f"owner_package_name='{PKG}'"
STORE_KEYS = {"id", "name", "path", "group", "kind", "items", "backup", "exposed", "rows", "labels", "manual", "note", "files"}
FILE_KEYS = {"name", "path", "size", "mtime", "state", "reason", "exposed", "manual", "tables"}


def prefs(**values: str) -> bytes:
    lines = "".join(f'<string name="{k}">{v}</string>\n' for k, v in values.items())
    return f"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n{lines}</map>\n".encode("utf-8")


class Phone(DemoAdb):
    """시뮬레이션 기기: 연결을 끊고, 명령 응답을 바꾸고, 접근 방식(run-as, su, none)을 고를 수 있다."""

    def __init__(self, access: str = "run-as") -> None:
        super().__init__(seed=1)
        self.access, self.online = access, True
        self.answers: dict[str, str] = {}
        self.commands: list[str] = []
        self.gate: threading.Event | None = None        # 있으면 파일 읽기가 이 신호를 기다린다
        self.reading = threading.Event()
        self.cut_after: int | None = None               # 이 횟수만큼 읽은 뒤 연결이 끊긴다

    def available(self):
        return (True, "ok") if self.online else (False, "연결된 기기 없음")

    def shell(self, cmd: str, timeout: int = 20) -> str:
        if not self.online:
            raise AdbError("adb: no devices/emulators found")
        self.commands.append(cmd)
        for part, answer in self.answers.items():
            if part in cmd:
                return answer
        if cmd.startswith("run-as") and self.access != "run-as":
            raise AdbError("run-as: package not debuggable")
        if cmd.startswith("su ") and self.access != "su":
            raise AdbError("su: not found")
        return super().shell(cmd, timeout)

    def exec_out(self, args: list[str], timeout: int = 60) -> bytes:
        self.reading.set()
        if self.gate is not None:
            assert self.gate.wait(20)
        if self.cut_after is not None:
            self.cut_after -= 1
            self.online = self.cut_after >= 0
        if not self.online:
            raise AdbError("adb: device offline")
        return super().exec_out(args, timeout)

    def put(self, path: str, body: bytes, when: int = 1_799_000_000) -> None:
        full = path if path.startswith("/") else f"{HOME}/{path}"
        self.storage.files[full] = body
        self.storage.epochs[full] = when

    def drop(self, path: str) -> None:
        self.storage.files.pop(path if path.startswith("/") else f"{HOME}/{path}")

    def read(self) -> list[str]:
        """지난 호출 뒤에 내용을 읽은 파일."""
        out = [p.removeprefix(HOME + "/") for p in self.storage.reads if p != KEYSTORE_DB and not p.startswith(KEYSTORE_DB)]
        self.storage.reads.clear()
        return out


def make(tmp_path: Path, adb=None, *, platform: str = "android", device: str | None = None, hooks=None, traffic=None, **options) -> StoreService:
    cfg = SimpleNamespace(target=Target(platform=platform, package=PKG, device=device, evidence_dir=str(tmp_path / "evidence")))
    service = StoreService(cfg, hooks=hooks, traffic=traffic, **options)
    service.bind(FakeEngineBridge(platform=platform), adb)
    return service


async def read(service: StoreService) -> dict:
    service.refresh()
    await service.wait()
    return service.overview()


def store(view: dict, store_id: str) -> dict:
    return next(s for s in view["stores"] if s["id"] == store_id)


def one(view: dict, path: str, name: str = "") -> dict:
    """그 파일의 표 하나."""
    file = next(f for s in view["stores"] for f in s["files"] if f["path"] == path)
    return next(t for t in file["tables"] if t["name"] == name)


def values(page: dict) -> list[list[str]]:
    return [[c["v"] for c in r["cells"]] for r in page["rows"]]


async def until(check, seconds: float = 10.0) -> None:
    end = time.monotonic() + seconds
    while not check():
        assert time.monotonic() < end, "시간 안에 조건이 맞지 않음"
        await asyncio.sleep(0.01)


# ---------------------------------------------------------------------------
# 시뮬레이션 앱 전체 목록
# ---------------------------------------------------------------------------

async def test_simulated_android_app_fills_every_readable_store(tmp_path):
    service = make(tmp_path, DemoAdb(seed=1), device="demo")
    assert service.overview()["state"] == "idle" and service.overview()["source"]["kind"] == "none"
    view = await read(service)

    assert (view["platform"], view["state"], view["error"]) == ("android", "ready", None)
    assert view["source"] == {"kind": "device", "label": "시뮬레이션 기기에서 읽음, run-as", "dump": None}
    assert [s["id"] for s in view["stores"]] == ["prefs", "ds", "db", "edb", "files", "cache", "code", "web", "nb", "ext", "pub", "key", "log", "sdk"]
    assert all(STORE_KEYS <= s.keys() for s in view["stores"]) and all(FILE_KEYS <= f.keys() for s in view["stores"] for f in s["files"])
    assert store(view, "prefs")["path"] == f"/data/data/{PKG}/shared_prefs/"
    assert set(store(view, "prefs")["labels"]) == {"토큰", "비밀번호"}
    assert [f["name"] for f in store(view, "ext")["files"]] == ["export_accounts.csv"]
    assert store(view, "log")["rows"] > 0
    assert view["exposed"] == sum(s["exposed"] for s in view["stores"]) == service.status()["exposed"] > 8
    # 키 목록과 공용 폴더도 읽는다. 읽은 저장소에는 직접 확인하라는 표시가 없다
    assert [(s["rows"], s["exposed"], s["manual"], s["reason"]) for s in (store(view, "key"), store(view, "pub"))] == [(2, 0, None, ""), (1, 1, None, "")]
    # 목록에는 값이 없다
    assert "P@ssw0rd!" not in json.dumps(view, ensure_ascii=False)

    users = await service.table(one(view, "databases/app.db", "users")["id"])
    assert [c["name"] for c in users["cols"]] == ["id", "username", "password", "card_number"]
    assert [r[1] for r in values(users)] == ["demo_user", "wal_user"]           # -wal 에만 있는 행까지
    assert users["rows"][0]["cells"][2] == {"v": "P@ssw0rd!", "x": True, "t": "비밀번호", "m": False, "cut": False}

    events = service._bridge.events_of("stores")
    assert events[0]["state"] == "reading" and events[-1]["state"] == "ready"
    assert [e["rev"] for e in events] == sorted({e["rev"] for e in events}) and {"rev", "state", "exposed", "read_at", "ts"} <= events[-1].keys()


async def test_values_that_failed_the_storage_checks_are_exposed_in_the_tables(tmp_path):
    """STORAGE-01 을 취약으로 만든 값은 저장소 표에서도 보이고 드러난 값으로 표시되어야 한다. 파일마다 다른 값을 심어 양쪽 결과를 비교한다."""
    phone = Phone()
    secret = [f"Pw{n:02d}#Qz7Kx" for n in range(15)]
    packed = base64.b64encode(json.dumps({"password": secret[0]}).encode()).decode()
    folder = io.BytesIO()
    with zipfile.ZipFile(folder, "w") as archive:
        archive.writestr("in/a.json", json.dumps({"password": secret[1]}))
    many = "".join(f"2026-12-27 00:41:12 item {n}\n" for n in range(6000))
    phone.storage.files = {f"{HOME}/{name}": body for name, body in {
        "shared_prefs/state.xml": prefs(state=packed), "shared_prefs/user.xml": prefs(user_pw=secret[2]), "shared_prefs/cut.xml": prefs(user_pw=secret[3])[:-8],
        "files/in.zip": folder.getvalue(), "files/a.log": f"2026-12-27 00:41:12 password={secret[4]}\n{many}".encode(), "cache/r.json.gz": gzip.compress(json.dumps({"password": secret[5]}).encode()),
        "files/form.txt": f"user=kim&password={secret[6]}".encode(), "files/cut.json": f'{{"a": 1, "password": "{secret[7]}", "b": '.encode(),
        "files/t.csv": f"id,password\n1,{secret[8]}\n".encode(), "files/long.json": json.dumps({"memo": "word " * 20_000 + f"password={secret[9]}"}).encode(),
        "files/old.bin": bytes(range(1, 32)) * 4 + f"\0password={secret[10]}\0".encode()}.items()}
    path = tmp_path / "app.db"
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("PRAGMA secure_delete=OFF")
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, password TEXT)")
        conn.execute("CREATE TABLE kv (key TEXT, value TEXT)")
        conn.execute("CREATE TABLE memo (id INTEGER PRIMARY KEY, body TEXT)")
        conn.execute("INSERT INTO users VALUES (1, ?)", (secret[11],))
        conn.execute("INSERT INTO kv VALUES ('user_password', ?)", (secret[12],))
        conn.executemany("INSERT INTO memo VALUES (?, ?)", [(n, f"password={secret[13]}" if n == 3 else f"memo {n}") for n in range(1, 6002)])
        conn.execute("INSERT INTO memo VALUES (7000, ?)", (f"password={secret[14]}",))
        conn.commit()
        conn.execute("DELETE FROM memo WHERE id = 7000")
        conn.commit()
    phone.put("databases/app.db", path.read_bytes())

    said = ""
    for name in ("adb.prefs_plaintext", "adb.sqlite_scan"):
        item = CheckItem(id="STORAGE-01", group="STORAGE", title="저장", platform=["android"])
        result = get_check(name).fn(CheckContext(target=Target(platform="android", package=PKG), item=item, state={}, adb=phone), {})
        assert result.status == "fail"
        said += "\n".join([result.summary, *result.evidence, json.dumps(result.data, ensure_ascii=False)])
    judged = [value for value in secret if value in said]
    service = make(tmp_path, phone)
    view = await read(service)
    shown = ""
    for t in (t for s in view["stores"] for f in s["files"] for t in f["tables"] if t["exposed"]):
        page = await service.table(t["id"], exposed=True, limit=1000)
        shown += "\n".join([(await service.cell(t["id"], r["n"], i))["value"] for r in page["rows"] for i, c in enumerate(r["cells"]) if c["x"]]) + "\n"
    assert len(judged) >= 12 and [value for value in judged if value not in shown] == []


async def test_simulated_ios_app(tmp_path):
    service = make(tmp_path, platform="ios", device="demo")
    view = await read(service)
    assert [s["id"] for s in view["stores"]] == ["ud", "kc", "cd", "doc", "as", "cc", "tmp", "wk", "ag", "ic", "sl", "sk"]
    assert {s["id"] for s in view["stores"] if s["files"]} >= {"ud", "kc", "cd", "doc", "cc", "tmp", "wk", "ag"}
    assert store(view, "kc")["manual"] == "ios-keychain-auth" and store(view, "sl")["manual"] == "ios-logs"
    assert values(await service.table(one(view, "Library/Application Support/DemoApp.sqlite", "ZACCOUNT")["id"])) == [["1", "alice.kim@demo.test", "4111-1111-1111-1111"]]


# ---------------------------------------------------------------------------
# 표: 쪽, 정렬, 거르기, 내보내기
# ---------------------------------------------------------------------------

async def test_paging_sorting_and_filtering(tmp_path):
    phone = Phone()
    phone.put("files/people.csv", ("name,score,password\n" + "".join(f"user{n:03d},{n * 7 % 100},{'Secret#%d' % n if n % 50 == 0 else ''}\n" for n in range(1, 301))).encode())
    phone.put("files/long.json", json.dumps({"memo": "가" * 5000}, ensure_ascii=False).encode("utf-8"))
    service = make(tmp_path, phone)
    view = await read(service)
    table_id = one(view, "files/people.csv")["id"]

    page = await service.table(table_id, offset=250, limit=100)
    assert (page["total"], page["offset"], len(page["rows"]), page["rows"][0]["n"]) == (300, 250, 50, 251)
    assert [r["n"] for r in (await service.table(table_id, limit=0))["rows"]] == [1]                 # 상한과 하한은 조용히 맞춘다
    top = await service.table(table_id, sort="score", desc=True, limit=3)
    assert [r[1] for r in values(top)] == ["99", "99", "99"]                                         # 글자가 아니라 숫자로 정렬
    assert values(await service.table(table_id, sort="1", limit=1))[0][1] == "0"
    exposed = await service.table(table_id, exposed=True)
    assert exposed["total"] == 6 and exposed["rows"][0]["n"] == 50                                   # n 은 거르기 전의 행 번호
    assert (await service.table(table_id, q="USER12"))["total"] == 10
    with pytest.raises(StoreError, match="알 수 없는 열") as e:
        await service.table(table_id, sort="없는 열")
    assert e.value.status_code == 400
    with pytest.raises(StoreError) as e:
        await service.table("0" * 16)
    assert e.value.status_code == 404

    long_id = one(view, "files/long.json")["id"]
    short = (await service.table(long_id))["rows"][0]["cells"][-1]
    assert len(short["v"]) == 2000 and short["cut"]
    whole = await service.cell(long_id, 1, 2)
    assert whole["length"] == len(whole["value"]) == 5000


async def test_csv_export_keeps_values_and_blocks_formulas(tmp_path):
    phone = Phone()
    rows = ["=1+1", "+82-10-1234-5678", "-12.5", "@SUM(A1)", 'a "b", c', "-1 -cmd|x", "김데모", " =1+1", "\n=1+1", "＝1+1", "-inf", "-1_000", "+1e5", "a\r\nb"]
    phone.put("files/memo.json", json.dumps({f"k{n}": v for n, v in enumerate(rows)}, ensure_ascii=False).encode("utf-8"))
    service = make(tmp_path, phone)
    view = await read(service)
    name, data = await service.export_csv(one(view, "files/memo.json")["id"])
    assert name == "files_memo.json.csv" and data.startswith(b"\xef\xbb\xbf")
    lines = list(csv.reader(io.StringIO(data.decode("utf-8-sig"), newline="")))
    assert lines[0] == ["이름", "형식", "값"]
    assert [line[2] for line in lines[1:]] == ["'=1+1", "'+82-10-1234-5678", "-12.5", "'@SUM(A1)", 'a "b", c', "'-1 -cmd|x", "김데모",
                                               "' =1+1", "'\n=1+1", "'＝1+1", "'-inf", "'-1_000", "+1e5", "a\r\nb"]


# ---------------------------------------------------------------------------
# 바뀐 파일만 다시 읽기, 새로 저장된 행
# ---------------------------------------------------------------------------

async def test_refresh_reads_only_changed_files_and_marks_new_rows(tmp_path):
    phone = Phone()
    service = make(tmp_path, phone)
    view = await read(service)
    assert AUTH in phone.read() and all(s["fresh"] == 0 for s in view["stores"])
    table_id = one(view, AUTH)["id"]

    await read(service)
    assert phone.read() == []

    phone.put(AUTH, prefs(auth_token="tok_0123456789abcdef", user_pw="P@ssw0rd!", user_id="demo_user", pin="482913"))
    phone.put("files/new.json", b'{"memo": "first"}')
    phone.drop("files/debug_report.txt")
    view = await read(service)
    assert sorted(phone.read()) == ["files/new.json", AUTH]
    page = await service.table(table_id)                                          # 표의 id 는 다시 읽어도 같다
    assert {r["cells"][0]["v"] for r in page["rows"] if r["fresh"]} == {"auth_token", "pin"}      # 바뀐 값과 새 이름
    assert one(view, AUTH)["fresh"] == 2 and store(view, "prefs")["fresh"] == 2
    assert one(view, "files/new.json")["fresh"] == 1
    assert [f["path"] for f in store(view, "files")["files"]] == ["files/new.json"]


async def test_new_row_marks_expire(tmp_path, monkeypatch):
    phone = Phone()
    service = make(tmp_path, phone)
    await read(service)
    phone.put(AUTH, prefs(pin="482913"))
    view = await read(service)
    assert one(view, AUTH)["fresh"] == 1
    monkeypatch.setattr(service_module, "FRESH_SECONDS", 0.0)
    assert one(service.overview(), AUTH)["fresh"] == 0
    assert not (await service.table(one(view, AUTH)["id"]))["rows"][0]["fresh"]


async def test_database_change_only_in_wal_is_read_again(tmp_path):
    phone = Phone()
    service = make(tmp_path, phone)
    view = await read(service)
    phone.read()
    wal = phone.storage.files[f"{HOME}/databases/app.db-wal"]
    phone.put("databases/app.db-shm", b"\1" * 32768)
    await read(service)
    assert phone.read() == []                                                     # -shm 은 읽기만 해도 바뀐다
    phone.put("databases/app.db-wal", wal[:0])
    view = await read(service)
    assert phone.read() == ["databases/app.db", "databases/app.db-wal"]           # 본문과 함께 한 번에 읽는다
    assert one(view, "databases/app.db", "users")["rows"] == 1


async def test_mapped_store_is_read_again_while_its_time_may_be_stale(tmp_path):
    phone = Phone()
    now = phone.storage.now
    phone.put("files/mmkv/default", b"\0" * 4096, now - 5)
    phone.put("files/mmkv/default.crc", b"\0" * 64, now - 5)
    service = make(tmp_path, phone)
    await read(service)
    phone.read()
    await read(service)
    assert "files/mmkv/default" in phone.read()
    phone.storage.now = now + 60
    await read(service)
    phone.read()
    await read(service)
    assert phone.read() == []


# ---------------------------------------------------------------------------
# 변경 확인 (watch)
# ---------------------------------------------------------------------------

async def test_watch_reports_changes_survives_a_disconnect_and_stops(tmp_path):
    phone = Phone()
    service = make(tmp_path, phone, interval=0.02)
    status = await service.watch(True)
    assert status["watch"] and (await service.watch(True))["watch"]
    await until(lambda: service.status()["state"] == "ready")
    phone.read()
    rev = service.status()["rev"]
    phone.put(AUTH, prefs(user_pw="N3w#Pass"))
    await until(lambda: one(service.overview(), AUTH)["fresh"] == 1)
    assert set(phone.read()) == {AUTH} and service.status()["rev"] > rev

    phone.online = False
    await until(lambda: service.status()["error"])
    view = service.overview()
    assert view["state"] == "ready" and "연결 끊김" in view["error"] and store(view, "prefs")["rows"] == 2     # 읽은 내용은 남는다
    phone.put(AUTH, prefs(user_pw="An0ther#1", last="x"))
    phone.online = True
    await until(lambda: service.status()["error"] is None and store(service.overview(), "prefs")["rows"] == 3)
    assert any("재개" in m for m in service._bridge.log_messages())

    assert not (await service.watch(False))["watch"]
    phone.put(AUTH, prefs(user_pw="ignored"))
    await asyncio.sleep(0.1)
    assert store(service.overview(), "prefs")["rows"] == 3


async def test_watch_lasts_until_it_is_turned_off(tmp_path, monkeypatch):
    """저장소를 보는 화면이나 명령이 하루 동안 없어도 끄기 전에는 끝나지 않는다."""
    phone = Phone()
    service = make(tmp_path, phone, interval=0.01)
    await service.watch(True)
    await until(lambda: service.status()["read_at"])
    monkeypatch.setattr(service_module, "time", SimpleNamespace(monotonic=lambda: time.monotonic() + 24 * 3600))
    before = store(service.overview(), "prefs")["rows"]
    phone.put(AUTH, prefs(user_pw="An0ther#1", **{f"k{n}": "x" for n in range(20)}))
    await until(lambda: store(service.overview(), "prefs")["rows"] > before)
    assert service.watching
    assert not (await service.watch(False))["watch"]
    await service.stop()


async def test_one_broken_check_does_not_end_the_watch(tmp_path, monkeypatch):
    """확인 한 번이 예상하지 못한 오류로 끝나도 다음 차례에 이어서 확인하고, 같은 오류는 기록에 한 번만 남긴다."""
    phone = Phone()
    service = make(tmp_path, phone, interval=0.01)
    turns, read_once = [], service._read

    async def broken(*args, **kwargs):
        turns.append(1)
        if len(turns) <= 3:
            raise RuntimeError("broken check")
        await read_once(*args, **kwargs)

    monkeypatch.setattr(service, "_read", broken)
    await service.watch(True)
    await until(lambda: service.status()["read_at"])
    assert service.watching and store(service.overview(), "prefs")["rows"]
    assert sum("broken check" in m for m in service._bridge.log_messages()) == 1
    await service.stop()


async def test_watch_waits_for_a_device_without_repeating_events(tmp_path):
    phone = Phone()
    phone.online = False
    service = make(tmp_path, phone, interval=0.01)
    await service.watch(True)
    await until(lambda: service.status()["state"] == "error")
    count = len(service._bridge.published)
    await asyncio.sleep(0.1)
    assert len(service._bridge.published) == count
    phone.online = True
    await until(lambda: service.status()["state"] == "ready")
    await service.stop()


async def test_unchanged_checks_do_not_redraw_the_screen(tmp_path):
    phone = Phone()
    phone.logcat = lambda args, timeout=20: ""
    now = phone.storage.now
    phone.put("files/mmkv/default", b"\0" * 4096, now - 5)
    phone.put("files/mmkv/default.crc", b"\0" * 64, now - 5)
    phone.put("files/private.txt", b"x")
    phone.storage.denied = (f"{HOME}/files/private.txt",)
    service = make(tmp_path, phone, interval=0.01)
    await service.watch(True)
    await until(lambda: service.status()["read_at"])
    await until(lambda: phone.storage.reads.count(f"{HOME}/files/mmkv/default") > 3)
    count = len(service._bridge.published)
    await until(lambda: phone.storage.reads.count(f"{HOME}/files/mmkv/default") > 8)
    assert len(service._bridge.published) == count
    assert phone.storage.reads.count(f"{HOME}/files/private.txt") == 1            # 거부된 파일은 다시 읽기를 누를 때만 다시 시도한다
    file = next(f for f in store(service.overview(), "files")["files"] if f["name"] == "private.txt")
    assert (file["state"], file["reason"]) == ("unread", "읽기 거부")
    await service.watch(False)
    phone.storage.denied = ()
    assert one(await read(service), "files/private.txt")["rows"] == 1


async def test_refused_root_is_not_asked_again_on_every_check(tmp_path, monkeypatch):
    phone = Phone(access="none")
    monkeypatch.setattr(service_module, "SLOW_EVERY", 1000)
    service = make(tmp_path, phone, interval=0.01)
    await service.watch(True)
    await until(lambda: service.status()["read_at"])
    asked = sum(c.startswith("su ") for c in phone.commands)
    listed = len(phone.commands)
    await until(lambda: len(phone.commands) > listed + 20)
    assert asked > 0 and sum(c.startswith("su ") for c in phone.commands) == asked
    await service.stop()


# ---------------------------------------------------------------------------
# 읽을 수 없는 상황과 안내
# ---------------------------------------------------------------------------

async def test_errors_name_the_next_step(tmp_path):
    phone = Phone()
    phone.online = False
    view = await read(make(tmp_path, phone))
    assert view["state"] == "error" and "연결된 기기 없음" in view["error"] and "→" in view["error"]

    phone = Phone()
    phone.answers["pm list packages"] = ""
    view = await read(make(tmp_path, phone))
    assert view["state"] == "error" and "설치되어 있지 않음" in view["error"] and PKG in view["error"]

    view = await read(make(tmp_path, platform="ios"))
    assert view["state"] == "error" and "덤프 탭에서 앱 파일과 Keychain 을 저장" in view["error"]


async def test_without_root_the_open_stores_are_still_shown(tmp_path):
    service = make(tmp_path, Phone(access="none"))
    view = await read(service)
    assert view["state"] == "ready" and view["error"].startswith("앱 데이터 접근 권한 없음")
    assert view["source"]["label"] == "기기에서 읽음, 앱 데이터 제외"
    assert store(view, "db")["manual"] == "and-no-root" and store(view, "db")["files"] == []
    assert store(view, "ext")["rows"] == 2 and store(view, "log")["rows"] > 0
    assert {m["id"]: m["applies"] for m in view["manual"]}["and-no-root"] is True


async def test_disconnect_during_the_read_keeps_what_was_read(tmp_path, monkeypatch):
    monkeypatch.setattr(sources, "BATCH_FILES", 1)
    phone = Phone()
    service = make(tmp_path, phone)
    phone.cut_after = 3                                     # 키 목록 조회 뒤 파일 하나를 읽고 끊긴다
    view = await read(service)
    assert view["state"] == "error" and "연결 끊김" in view["error"]
    first = [f["path"] for s in view["stores"] for f in s["files"] if f["tables"]]
    assert 0 < len(first) < 8
    phone.online, phone.cut_after = True, None
    phone.read()
    view = await read(service)
    assert view["state"] == "ready" and view["error"] is None and not set(first) & set(phone.read())
    assert sum(s["fresh"] for s in view["stores"] if s["id"] != "log") == 0     # 처음 다 읽을 때까지는 새로 저장된 값이 아니다


async def test_one_read_at_a_time_and_cancel(tmp_path, monkeypatch):
    monkeypatch.setattr(sources, "BATCH_FILES", 1)
    phone = Phone()
    service = make(tmp_path, phone)
    phone.gate = threading.Event()
    assert service.refresh()["state"] in ("idle", "reading")
    task = service._task
    await asyncio.to_thread(phone.reading.wait, 10)
    service.refresh()
    assert service._task is task
    service.cancel()
    phone.gate.set()
    await service.wait()
    view = service.overview()
    assert view["state"] == "ready" and "읽기 중단" in view["error"]
    phone.gate = None
    assert (await read(service))["error"] is None


async def test_stop_waits_for_the_current_batch(tmp_path):
    phone = Phone()
    phone.gate = threading.Event()
    service = make(tmp_path, phone)
    service.refresh()
    await asyncio.to_thread(phone.reading.wait, 10)
    asyncio.get_running_loop().call_later(0.05, phone.gate.set)
    await service.stop()
    assert service._task is None


async def test_failed_file_keeps_its_last_content(tmp_path):
    phone = Phone()
    service = make(tmp_path, phone)
    await read(service)
    phone.put(AUTH, prefs(user_pw="changed#1"))
    phone.storage.denied = (f"{HOME}/{AUTH}",)
    file = next(f for f in store(await read(service), "prefs")["files"] if f["path"] == AUTH)
    assert file["tables"][0]["rows"] == 3 and "다시 읽기 실패" in file["reason"]
    phone.storage.denied = ()
    assert one(await read(service), AUTH)["rows"] == 1


async def test_odd_file_and_table_names_stay_apart(tmp_path):
    phone = Phone()
    names = ["a b.json", "quo'te.json", 'dq".json', "$(id).json", "`id`.json", "tab\t.json", "%2e%2e%2fx.json", "\u202egnp.json", "길" * 60 + ".json"]
    for n, name in enumerate(names):
        phone.put(f"files/{name}", json.dumps({"n": f"value{n}"}).encode())
    with closing(sqlite3.connect(tmp_path / "n.db")) as conn:
        for name in ("select", 'a"b', "it's", "x;DROP TABLE y", "표 이름"):
            quoted = '"' + name.replace('"', '""') + '"'
            conn.execute(f'CREATE TABLE {quoted} ("order" TEXT, "a""b" TEXT)')
            conn.execute(f"INSERT INTO {quoted} VALUES (?, 'v')", (name,))
        conn.commit()
    phone.put("databases/n.db", (tmp_path / "n.db").read_bytes())
    service = make(tmp_path, phone)
    view = await read(service)
    files = [f for f in store(view, "files")["files"] if f["name"].endswith(".json")]
    assert len(files) == len(names) and not view["problems"]
    assert {values(await service.table(f["tables"][0]["id"]))[0][2] for f in files} == {f"value{n}" for n in range(len(names))}
    tables = next(f for f in store(view, "db")["files"] if f["name"] == "n.db")["tables"]
    assert len({t["id"] for t in tables}) == 5
    for t in tables:
        assert values(await service.table(t["id"], sort="order")) == [[t["name"], "v"]]


async def test_app_code_is_only_counted(tmp_path):
    phone = Phone()
    phone.put("files/plugin.bin", b"\x7fELF" + b"password=Test-Pass-01\0" * 20)
    service = make(tmp_path, phone)
    view = await read(service)
    assert view["hidden"] == 1 and (await service.search("plugin"))["hits"] == [] and (await service.search("Test-Pass-01"))["total"] == 0
    assert not service._files["files/plugin.bin"].tables


async def test_calls_during_reads_and_changes(tmp_path):
    """다시 읽기, 변경 확인, 표와 칸 열기, 찾기가 겹쳐도 요청 거부 말고는 오류가 없고, 없어진 파일의 표 id 가 남지 않는다."""
    phone = Phone()
    service = make(tmp_path, phone, interval=0.01)
    await read(service)
    end = time.monotonic() + 2

    async def user(n: int) -> None:
        step = n
        while time.monotonic() < end:
            step += 1
            tables = [t for s in service.overview()["stores"] for f in s["files"] for t in f["tables"]]
            table_id = tables[step % len(tables)]["id"]
            calls = [lambda: service.table(table_id, limit=5), lambda: service.cell(table_id, 1, 0), lambda: service.search("pw"), lambda: service.export_csv(table_id),
                     lambda: service.watch(step % 3 > 0)]
            try:
                await calls[step % 5]()
            except StoreError as e:
                assert e.status_code in (404, 409)
            if step % 7 == 0:
                service.refresh()

    async def device() -> None:
        step = 0
        while time.monotonic() < end:
            step += 1
            phone.put(f"files/n{step % 5}.json", json.dumps([{"pw": f"Pw#{step}x{i}"} for i in range(step % 9 + 1)]).encode(), 1_799_000_000 + step)
            phone.storage.files.pop(f"{HOME}/files/n{(step + 2) % 5}.json", None)
            phone.online = step % 10 != 0
            await asyncio.sleep(0.01)
        phone.online = True
    await asyncio.gather(device(), *(user(n) for n in range(5)))
    await service.watch(False)
    view = await read(service)
    assert view["state"] == "ready" and view["error"] is None
    assert {t["id"] for s in view["stores"] for f in s["files"] for t in f["tables"]} == set(service._tables)
    await service.stop()


# ---------------------------------------------------------------------------
# 상한
# ---------------------------------------------------------------------------

async def test_limits_are_visible(tmp_path, monkeypatch):
    phone = Phone()
    for n in range(12):
        phone.put(f"cache/item{n:02d}.json", json.dumps({"n": n}).encode(), 1_700_000_000 + n)
    monkeypatch.setattr(service_module, "STORE_FILES", 5)
    monkeypatch.setattr(service_module, "RUN_LIMIT", 24 * 1024)
    service = make(tmp_path, phone)
    view = await read(service)
    cache = store(view, "cache")
    assert [f["name"] for f in cache["files"]] == [f"item{n:02d}.json" for n in range(7, 12)]
    assert "나머지 7개 파일은 표시하지 않음" in cache["reason"]
    waiting = [f for s in view["stores"] for f in s["files"] if f["state"] == "unread"]
    assert waiting and all("다음 읽기에서 이어서 읽음" in f["reason"] for f in waiting)
    monkeypatch.setattr(service_module, "RUN_LIMIT", 256 * 1024 * 1024)
    view = await read(service)
    assert not [f for s in view["stores"] for f in s["files"] if f["state"] == "unread"]


async def test_large_files_are_cut_and_media_is_only_probed(tmp_path, monkeypatch):
    phone = Phone()
    monkeypatch.setattr(sources, "FILE_LIMIT", 1000)
    phone.put("files/big.txt", b"line\n" * 1000)
    phone.put("files/video.mp4", b"\0\0\0\x18ftypmp42" + b"\1" * (2 * 1024 * 1024))
    view = await read(make(tmp_path, phone))
    files = {f["name"]: f for f in store(view, "files")["files"]}
    assert "만 읽음" in files["big.txt"]["reason"] and 0 < files["big.txt"]["tables"][0]["rows"] <= 200
    assert files["video.mp4"]["state"] == "binary" and files["video.mp4"]["manual"] == "and-media"


async def test_old_tables_leave_memory_and_come_back(tmp_path, monkeypatch):
    phone = Phone()
    service = make(tmp_path, phone)
    monkeypatch.setattr(service_module, "MEMORY_LIMIT", 1)
    view = await read(service)
    assert sum(f.parsed is not None and f.source is not None for f in service._files.values()) <= 2
    phone.read()
    table_id = one(view, AUTH)["id"]
    if service._files[AUTH].parsed is not None:
        service._files[AUTH].parsed = None
    assert values(await service.table(table_id))[1][2] == "P@ssw0rd!"
    assert phone.read() == [AUTH]
    assert (await service.search("wal_user"))["total"] == 1                       # 버린 표도 찾을 때 다시 읽는다
    service._files[AUTH].parsed = None
    phone.online = False
    with pytest.raises(StoreError) as e:
        await service.table(table_id)
    assert e.value.status_code == 409
    found = await service.search("P@ssw0rd")                                       # 읽을 수 없는 파일은 알리고 나머지에서 찾는다
    assert "다시 읽지 못해 찾지 않은 파일" in found["note"] and found["total"] == len(found["hits"])


def test_batches_keep_companion_files_together(monkeypatch):
    files = attach_sides([StoreFile("databases/a.db", 10), StoreFile("databases/a.db-wal", 10), StoreFile("databases/a.db-shm", 10), StoreFile("b.db-wal", 5), StoreFile("c", 1)])
    assert [f.path for f in files] == ["databases/a.db", "b.db-wal", "c"] and set(files[0].sides) == {"-wal", "-shm"}
    monkeypatch.setattr(sources, "BATCH_FILES", 3)
    assert [[f.path for f in g] for g in batches(files)] == [["databases/a.db"], ["b.db-wal", "c"]]


# ---------------------------------------------------------------------------
# 덤프 폴더
# ---------------------------------------------------------------------------

def make_dump(tmp_path: Path, name: str, files: dict[str, bytes], *, platform: str = "android", package: str = PKG, manifest: bool = True, **extra) -> Path:
    folder = tmp_path / "evidence" / "dump" / name
    entries = []
    for source, body in files.items():
        path = folder / source
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
        entries.append({"source": source, "file": source, "size": len(body), "sha256": "", "modified": 1_700_000_000})
    folder.mkdir(parents=True, exist_ok=True)
    if manifest:
        doc = {"schema": "xraygun.dump/1", "kind": name.split("_")[1].split("-")[0], "package": package, "platform": platform, "error": None, "files": entries, **extra}
        (folder / "manifest.json").write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return folder


async def test_android_dump_is_used_without_a_device(tmp_path):
    make_dump(tmp_path, "20261228-100000_files", {"data/shared_prefs/auth.xml": prefs(user_pw="Old#Pass1")})
    make_dump(tmp_path, "20261228-110000_files", {"data/shared_prefs/auth.xml": prefs(user_pw="New#Pass1"), "external/data/files/a.csv": b"name,phone\nkim,010-1234-5678\n",
                                                  "user_de/shared_prefs/boot.xml": prefs(boot="1"), "data/lib/libx.so": b"\x7fELF"},
              skipped=[{"source": "data/files/locked.bin", "reason": "읽기 거부"}])
    make_dump(tmp_path, "20261228-120000_files", {"data/shared_prefs/auth.xml": prefs(a="b")}, manifest=False)       # 끝나지 않은 덤프
    make_dump(tmp_path, "20261228-130000_files", {"data/shared_prefs/auth.xml": prefs(a="b")}, package="com.example.other")
    make_dump(tmp_path, "20261228-140000_files", {"data/shared_prefs/auth.xml": prefs(a="b")}, error="사용자 중단")
    phone = Phone()
    phone.online = False
    service = make(tmp_path, phone)
    view = await read(service)
    assert view["source"] == {"kind": "dump", "label": "덤프 20261228-110000_files", "dump": "20261228-110000_files"} and view["state"] == "ready"
    assert values(await service.table(one(view, AUTH)["id"])) == [["user_pw", "string", "New#Pass1"]]
    assert {f["path"] for f in store(view, "prefs")["files"]} == {AUTH, "user_de/shared_prefs/boot.xml"}
    assert store(view, "ext")["exposed"] == 1 and view["hidden"] == 1 and view["problems"] == ["data/files/locked.bin: 읽기 거부"]
    assert store(view, "key")["reason"] == "덤프에 들어 있지 않음, 기기를 연결하면 읽음"

    make_dump(tmp_path, "20261228-150000_files", {"data/shared_prefs/auth.xml": prefs(user_pw="New#Pass1", pin="482913")})
    page = await service.table(one(await read(service), AUTH)["id"])
    assert [r["fresh"] for r in page["rows"]] == [False, True]                    # 앞 덤프와 비교

    phone.online = True                                                           # 기기를 연결하면 기기를 읽고, 덤프와는 비교하지 않는다
    view = await read(service)
    assert view["source"]["kind"] == "device" and sum(s["fresh"] for s in view["stores"]) == 0


async def test_dump_cut_short_is_used_only_when_nothing_else_exists(tmp_path):
    make_dump(tmp_path, "20261228-140000_files", {"data/shared_prefs/auth.xml": prefs(a="b")}, error="사용자 중단")
    service = make(tmp_path)
    view = await read(service)
    assert "중간에 끝난 덤프" in view["error"] and store(view, "prefs")["rows"] == 1


async def test_dump_manifest_cannot_point_outside_its_folder(tmp_path):
    secret = tmp_path / "evidence" / "outside.json"
    secret.parent.mkdir(parents=True)
    secret.write_text('{"password": "Out#Side1"}', encoding="utf-8")
    folder = make_dump(tmp_path, "20261228-100000_files", {"data/files/a.json": b'{"a": 1}'})
    doc = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    doc["files"].append({"source": "data/files/b.json", "file": "../../outside.json", "size": 10})
    (folder / "manifest.json").write_text(json.dumps(doc), encoding="utf-8")
    found = DumpSource(tmp_path / "evidence", PKG, "android").contents()
    assert [f.path for f in found.files] == ["files/a.json"]


async def test_a_damaged_dump_manifest_loses_only_its_bad_entries(tmp_path):
    folder = make_dump(tmp_path, "20261228-100000_files", {"data/files/a.json": b'{"a": 1}'})
    doc = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    good = doc["files"][0]
    doc["files"] = [None, "x", {"source": "data/files/n.json", "file": "a\0b", "size": 1}, {"source": "data/files/c.json"}, {**good, "size": "big", "modified": "soon"}]
    doc["skipped"] = 3
    (folder / "manifest.json").write_text(json.dumps(doc), encoding="utf-8")
    view = await read(make(tmp_path))
    assert view["state"] == "ready" and [f["path"] for f in store(view, "files")["files"]] == ["files/a.json"]
    (folder / "manifest.json").write_text("[" * 200_000, encoding="utf-8")
    assert (await read(make(tmp_path)))["state"] == "error"


def test_dump_order_and_missing_folder(tmp_path):
    for name in ("20261228-100000_files", "20261228-100000_files-10", "20261228-100000_files-2"):
        make_dump(tmp_path, name, {})
    assert newest_dump(tmp_path / "evidence" / "dump", "files", PKG, "android")[0].name == "20261228-100000_files-10"
    assert newest_dump(tmp_path / "none", "files", PKG, "android") is None
    with pytest.raises(SourceError):
        DumpSource(tmp_path / "none", PKG, "ios").contents()


KEYCHAIN = [{"class": "일반 비밀번호", "service": "auth", "account": "refresh_token", "accessible": "Always", "value": "rt_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c", "value_base64": False},
            {"class": "일반 비밀번호", "service": "secure", "account": "pin", "accessible": "WhenPasscodeSetThisDeviceOnly", "value": None, "value_base64": False}]


async def test_ios_dumps_of_files_and_keychain(tmp_path):
    make_dump(tmp_path, "20261228-100000_files", {
        f"container/Library/Preferences/{PKG}.plist": plistlib.dumps({"user_pw": "P@ssw0rd!", "launches": 3}, fmt=plistlib.FMT_BINARY),
        "container/Documents/memo.txt": b"hello\n",
        "group/group.demo/Library/Preferences/group.demo.plist": plistlib.dumps({"widget": "on"})}, platform="ios")
    service = make(tmp_path, platform="ios")
    view = await read(service)
    assert view["state"] == "ready" and store(view, "ud")["labels"] == ["비밀번호"] and store(view, "ag")["rows"] == 1 and store(view, "doc")["rows"] == 1
    assert store(view, "kc")["manual"] == "ios-keychain-auth" and "Keychain 덤프 없음" in store(view, "kc")["reason"]

    make_dump(tmp_path, "20261228-100100_keychain", {"keychain.json": json.dumps(KEYCHAIN, ensure_ascii=False).encode("utf-8")}, platform="ios")
    view = await read(service)
    page = await service.table(store(view, "kc")["files"][0]["tables"][0]["id"])
    assert [r[0] for r in values(page)] == ["refresh_token", "pin"] and page["rows"][0]["cells"][2]["x"]
    assert "값을 읽지 못한 항목 1개" in store(view, "kc")["files"][0]["reason"]


async def test_ios_keychain_dump_alone_still_asks_for_the_files(tmp_path):
    make_dump(tmp_path, "20261228-100100_keychain", {"keychain.json": json.dumps(KEYCHAIN).encode("utf-8")}, platform="ios")
    view = await read(make(tmp_path, platform="ios"))
    assert store(view, "kc")["rows"] == 2 and "앱 파일 덤프 없음" in view["error"]


# ---------------------------------------------------------------------------
# Keystore 키 목록, 공용 폴더
# ---------------------------------------------------------------------------

def keystore_db(tmp_path: Path, wal: bool = False) -> tuple[bytes, bytes]:
    """keystore2 의 persistent.sqlite 와 같은 구조 (AOSP system/security/keystore2/src/database.rs)."""
    path = tmp_path / "persistent.sqlite"

    def signed(tag: int) -> int:                            # 태그는 부호 있는 32비트로 저장된다
        return tag - (1 << 32) if tag >= 1 << 31 else tag

    def add(conn, key_id: int, alias: str, uid: int, params: list[tuple[int, object]], level: int = 1, state: int = 1) -> None:
        conn.execute("INSERT INTO keyentry VALUES (?, 0, 0, ?, ?, ?, NULL)", (key_id, uid, alias.encode(), state))
        conn.executemany("INSERT INTO keyparameter VALUES (?, ?, ?, ?)", [(key_id, signed(tag), data, level) for tag, data in params])

    with closing(sqlite3.connect(path, isolation_level=None)) as conn:
        conn.execute("CREATE TABLE keyentry (id INTEGER UNIQUE, key_type INTEGER, domain INTEGER, namespace INTEGER, alias BLOB, state INTEGER, km_uuid BLOB)")
        conn.execute("CREATE TABLE keyparameter (keyentryid INTEGER, tag INTEGER, data ANY, security_level INTEGER)")
        aes = [(0x10000002, 32), (0x30000003, 256), (0x20000001, 0), (0x20000001, 1), (0x20000004, 32)]
        add(conn, 1, "session_key", APP_UID, [*aes, (0x700001F7, None)])
        add(conn, 2, "biometric_key", APP_UID, [*aes, (0xA00001F6, 77), (0x100001F8, 2)], 2)
        add(conn, 3, "sign_key", APP_UID, [(0x10000002, 3), (0x30000003, 256), (0x1000000A, 1), (0x20000001, 2), (0x700001F7, None), (0x700001FD, None)], 0)
        add(conn, 4, "other_app", APP_UID + 1, aes)
        add(conn, 5, "deleted", APP_UID, aes, state=2)
        if not wal:
            conn.close()
            return path.read_bytes(), b""
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_autocheckpoint=0")
        add(conn, 6, "timed_key", APP_UID, [(0x10000002, 128), (0x30000003, 256), (0x20000001, 2), (0x20000001, 3), (0xA00001F6, 1), (0x100001F8, 3), (0x300001F9, 30)])
        return path.read_bytes(), Path(f"{path}-wal").read_bytes()


def test_keystore_table_reads_attributes_of_the_app_keys(tmp_path):
    parsed = keystore_table(*keystore_db(tmp_path, wal=True), APP_UID)
    assert [[c.v for c in row] for row in parsed.tables[0].rows] == [
        ["session_key", "AES-256/GCM", "암호화, 복호화", "없음", "TEE"],
        ["biometric_key", "AES-256/GCM", "암호화, 복호화", "생체 인증 필요, 쓸 때마다", "StrongBox"],
        ["sign_key", "EC P-256", "서명", "없음, 잠금 해제 상태에서만", "소프트웨어"],
        ["timed_key", "HMAC-256", "서명, 검증", "생체 인증이나 화면 잠금 필요, 30초 유지", "TEE"]]
    assert not any(c.x for row in parsed.tables[0].rows for c in row)
    assert keystore_table(*keystore_db(tmp_path / "..", wal=False), 10999).state == "empty"


async def test_keystore_list_on_a_rooted_device(tmp_path):
    phone = Phone(access="su")
    phone.put(KEYSTORE_DB, keystore_db(tmp_path)[0])
    service = make(tmp_path, phone)
    view = await read(service)
    keys = store(view, "key")
    assert keys["rows"] == 3 and keys["manual"] is None and view["source"]["label"] == "기기에서 읽음, su"
    assert {m["id"]: m["applies"] for m in view["manual"]}["and-keystore-list"] is False
    cell = await service.cell(keys["files"][0]["tables"][0]["id"], 2, 3)
    assert cell["name"] == "biometric_key" and cell["column"] == "본인 인증" and cell["value"] == "생체 인증 필요, 쓸 때마다"

    phone.put(KEYSTORE_DB, b"SQLite format 3\0broken")
    keys = store(await read(service), "key")
    assert "해석 실패" in keys["reason"] and keys["manual"] == "and-keystore-list"       # 읽지 못한 저장소는 이유와 직접 확인하는 방법을 가진다
    phone.answers["getprop ro.build.version.sdk"] = "30\n"
    view = await read(make(tmp_path, phone))
    assert store(view, "key") | {"files": []} == store(view, "key") and "Android 11 이하" in store(view, "key")["reason"]


CONTENT_ROWS = """Row: 0 _id=31, relative_path=Download/, _display_name=거래내역, 12월.csv, _size=31, date_modified=1797756243, volume_name=external_primary
Row: 1 _id=32, relative_path=Documents/bank/, _display_name=report.pdf, _size=2048, date_modified=NULL, volume_name=1a2b-3c4d
Row: 2 _id=33, relative_path=Download/, _display_name=bank, _size=NULL, date_modified=1797756000, volume_name=external_primary
"""


def test_media_store_rows():
    files = public_files(CONTENT_ROWS, 0)
    assert [(f.path, f.size, f.epoch, f.place[1]) for f in files] == [
        ("public/Download/거래내역, 12월.csv", 31, 1797756243, "/sdcard/Download/거래내역, 12월.csv"),
        ("public/Documents/bank/report.pdf", 2048, 0, "/storage/1A2B-3C4D/Documents/bank/report.pdf")]
    assert public_files("No result found.\n", 0) == []


async def test_public_files_of_the_app(tmp_path):
    phone = Phone()
    phone.answers["content query"] = CONTENT_ROWS
    phone.put("/sdcard/Download/거래내역, 12월.csv", "이름,계좌번호\n김데모,110-222-333333\n".encode("utf-8"))
    service = make(tmp_path, phone)
    view = await read(service)
    files = {f["name"]: f for f in store(view, "pub")["files"]}
    assert set(files) == {"Download/거래내역, 12월.csv"}                            # 목록에는 있지만 이미 지워진 파일은 표시하지 않는다
    assert files["Download/거래내역, 12월.csv"]["tables"][0]["rows"] == 1
    query = next(c for c in phone.commands if c.startswith("content query"))
    assert "content://media/external/file" in query and OWNER.replace("'", "'\"'\"'") in query
    phone.answers["getprop ro.build.version.sdk"] = "28\n"
    view = await read(make(tmp_path, phone))
    assert store(view, "pub")["manual"] == "and-public" and "Android 9 이하" in store(view, "pub")["reason"]


# ---------------------------------------------------------------------------
# 후킹 기록, 저장한 코드, 같은 값
# ---------------------------------------------------------------------------

FRAMES = ["at android.app.SharedPreferencesImpl$EditorImpl.putString(SharedPreferencesImpl.java:1)", f"at {PKG}.data.SessionManager.save(SessionManager.java:18)",
          f"at {PKG}.LoginActivity.onClick(LoginActivity.java:40)"]


def hook_events() -> list:
    return [
        make_hook_event(script="logging_android", api="android.util.Log.d", args=["Auth", "login pw=P@ssw0rd!"], tags=["log", "sensitive"], backtrace=FRAMES[1:]),
        make_hook_event(script="storage_writes_android", api="android.app.SharedPreferencesImpl$EditorImpl.putString", args=["user_pw", "P@ssw0rd!"],
                        tags=["prefs-write", "plaintext"], backtrace=FRAMES),
        make_hook_event(script="storage_writes_android", api="android.database.sqlite.SQLiteDatabase.insert", args=["users", "[username, password, card_number]"],
                        tags=["sqlite-write"], backtrace=[f"{PKG}.UserDatabaseHelper.saveUser(UserDatabaseHelper.java:31)"]),
        make_hook_event(script="sdk_data_android", api="com.google.firebase.analytics.FirebaseAnalytics.setUserId", args=["alice@demo.test"], tags=["sdk-call"]),
        make_hook_event(script="sdk_data_android", api="com.x.Y.z", args=["invalid-demo-message"], tags=["raw"])]


async def test_cell_shows_writer_and_every_place_with_the_same_value(tmp_path):
    flow = make_flow(method="POST", path="/v1/login")
    flow.request["body"] = {"present": True, "preview": '{"id":"demo_user","password":"P@ssw0rd!"}'}
    memory = b"\0" * 64 + "P@ssw0rd!".encode("utf-16-le") + b"\0" * 64
    make_dump(tmp_path, "20261228-100000_memory", {"memory/java_12c00000-12c00100.bin": memory})
    path = tmp_path / "evidence" / "dump" / "20261228-100000_memory" / "manifest.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["files"][0] |= {"address": "0x12c00000", "region": "java"}
    path.write_text(json.dumps(doc), encoding="utf-8")
    traffic = SimpleNamespace(store=SimpleNamespace(all_flows=lambda: [make_flow(), flow]))
    hooks = FakeHooksService(events=hook_events())
    service = make(tmp_path, Phone(), hooks=hooks, traffic=traffic)
    view = await read(service)

    cell = await service.cell(one(view, AUTH)["id"], 2, 2)
    assert (cell["name"], cell["value"], cell["length"], cell["type"], cell["label"], cell["exposed"]) == ("user_pw", "P@ssw0rd!", 9, "string", "비밀번호", True)
    assert cell["items"] == ["STORAGE-01"] and [c["v"] for c in cell["cells"]] == ["user_pw", "string", "P@ssw0rd!"]
    assert cell["ref"] == {"tab": "stores", "path": AUTH, "key": "user_pw", "table": one(view, AUTH)["id"], "row": 2, "col": 2}
    # 로그 호출이 먼저 기록되었어도 이 저장소에 쓴 호출을 고른다
    assert cell["writer"]["code"] == "SessionManager.save(SessionManager.java:18)" and cell["writer"]["by"] == "value"
    assert cell["writer"]["ref"] == {"tab": "hooks", "ref": hooks.events()[1].ref}
    places = {(s["tab"], s["label"]) for s in cell["same"]}
    assert places == {("stores", "app.db, password"), ("hooks", "Log.d"), ("hooks", "EditorImpl.putString"), ("flows", "POST api.demo.test/v1/login 요청"),
                      ("dumps", "Java 힙 0x12c00040")}
    assert next(s for s in cell["same"] if s["tab"] == "flows")["ref"] == {"tab": "flows", "id": flow.id}

    # 값이 안 보이는 SQL 호출은 표와 열의 이름으로 찾는다
    card = await service.cell(one(view, "databases/app.db", "users")["id"], 1, 3)
    assert card["writer"]["code"] == "UserDatabaseHelper.saveUser(UserDatabaseHelper.java:31)" and card["writer"]["by"] == "name"
    # 같은 값을 다른 저장소에 쓴 기록은 이 값을 저장한 코드가 아니다: 표의 이름이 같은 기록을 고르고, 그것도 없으면 비운다
    copied = await service.cell(one(view, "databases/app.db", "users")["id"], 1, 2)
    assert copied["value"] == "P@ssw0rd!" and copied["writer"]["code"] == "UserDatabaseHelper.saveUser(UserDatabaseHelper.java:31)" and copied["writer"]["by"] == "name"
    other = make(tmp_path, Phone(), hooks=FakeHooksService(events=[e for e in hook_events() if "sqlite-write" not in e.tags]))
    nobody = await other.cell(one(await read(other), "databases/app.db", "users")["id"], 1, 2)
    assert nobody["value"] == "P@ssw0rd!" and nobody["writer"] is None
    # 드러나지 않은 값은 저장소에서만 찾는다
    plain = await service.cell(one(view, AUTH)["id"], 3, 2)
    assert plain["value"] == "demo_user" and not plain["exposed"] and {s["tab"] for s in plain["same"]} == {"stores"}
    for row, col in ((0, 0), (4, 0), (1, 9)):
        with pytest.raises(StoreError) as e:
            await service.cell(one(view, AUTH)["id"], row, col)
        assert e.value.status_code == 404


async def test_hook_events_fill_sdk_and_log_stores(tmp_path):
    hooks = FakeHooksService(events=hook_events())
    phone = Phone()
    service = make(tmp_path, phone, hooks=hooks)
    view = await read(service)
    sdk = store(view, "sdk")
    assert sdk["rows"] == 1 and sdk["labels"] == ["이메일"]
    assert values(await service.table(sdk["files"][0]["tables"][0]["id"]))[0][1:] == ["FirebaseAnalytics.setUserId", "alice@demo.test"]
    assert [f["name"] for f in store(view, "log")["files"]] == ["앱 로그"]        # 기기 로그가 있으면 그쪽을 쓴다

    phone.online = False                                                          # 읽을 기기가 없어도 후킹 기록은 보인다
    service = make(tmp_path, phone, hooks=hooks)
    view = await read(service)
    log = store(view, "log")
    assert view["state"] == "error" and log["files"][0]["name"] == "후킹으로 확인한 로그" and log["labels"] == ["비밀번호"]


async def test_log_lines_are_not_repeated_and_newest_comes_first(tmp_path):
    phone = Phone()
    lines = [f"12-29 10:00:0{n}.000 12345 12345 D Auth  : step {n}" for n in range(3)]

    def logcat(args, timeout=20):
        since = args[args.index("-T") + 1] if "-T" in args else ""                # 지정한 시각의 줄까지 다시 나온다
        return "\n".join(["--------- beginning of main", *(x for x in lines if x[:18] >= since)]) + "\n" if f"--pid={MAIN_PID}" in args else ""

    phone.logcat = logcat
    service = make(tmp_path, phone)
    view = await read(service)
    table_id = one(view, "log/앱 로그")["id"]
    lines.append("12-29 10:00:02.000 12345 12345 E Auth: token=Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u")
    view = await read(service)
    page = await service.table(table_id)
    assert [r[2] for r in values(page)] == ["token=Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u", "step 2", "step 1", "step 0"]
    assert [r["fresh"] for r in page["rows"]] == [True, False, False, False] and page["rows"][0]["n"] == 4


async def test_search_across_stores(tmp_path):
    service = make(tmp_path, Phone())
    await read(service)
    found = await service.search("p@SSw0rd")
    assert found["total"] == 2 and not found["cut"]
    assert {(h["store"], h["name"], h["v"], h["x"]) for h in found["hits"]} == {("prefs", "user_pw", "P@ssw0rd!", True), ("db", "password", "P@ssw0rd!", True)}
    page = await service.table(found["hits"][0]["ref"]["table"])
    assert page["rows"][found["hits"][0]["ref"]["row"] - 1]["cells"][found["hits"][0]["ref"]["col"]]["v"] == "P@ssw0rd!"
    assert [h["path"] for h in (await service.search("AUTH.xml"))["hits"]] == [AUTH]
    assert (await service.search("e", limit=3))["cut"]
    with pytest.raises(StoreError):
        await service.search("  ")


async def test_search_results_follow_the_order_of_the_store_list(tmp_path):
    """파일을 다시 읽은 순서가 아니라 저장소 목록의 순서로 찾고, 로그는 맨 뒤에 둔다."""
    service = make(tmp_path, Phone())
    await read(service)
    before = [(h["store"], h["path"], h["name"]) for h in (await service.search("a", limit=500))["hits"]]
    service._files = dict(reversed(list(service._files.items())))                       # 다시 읽어 파일의 순서가 바뀐 경우
    after = [(h["store"], h["path"], h["name"]) for h in (await service.search("a", limit=500))["hits"]]
    kinds = list(dict.fromkeys(name for name, _, _ in after))
    assert after == before and len(kinds) > 2 and "log" not in kinds[:-1]


async def test_backup_text_follows_the_manifest_result(tmp_path):
    service = make(tmp_path, Phone())
    rules = {"channels": {"cloud-backup": "none", "device-transfer": "none", "adb": "none"}, "includes": [], "excludes": []}
    service._bridge._states["STORAGE-06"] = SimpleNamespace(results={"manifest.allow_backup": {"data": rules}})
    assert store(await read(service), "prefs")["backup"] == "백업에서 제외"


# ---------------------------------------------------------------------------
# 수동 확인 결과
# ---------------------------------------------------------------------------

async def test_manual_results_are_kept_per_app(tmp_path):
    service = make(tmp_path, Phone())
    manual = await service.manual()
    assert {"id", "name", "short", "group", "why", "steps", "result", "note", "applies"} <= manual["entries"][0].keys()
    assert all({"name", "found"} <= t.keys() for t in manual["tools"])
    saved = await service.save_manual("and-public", "fail", " 거래내역.pdf 평문 ")
    assert (saved["result"], saved["note"]) == ("fail", "거래내역.pdf 평문") and saved["at"]
    path = tmp_path / "evidence" / "stores" / "manual.json"
    assert path.is_file() and not path.with_name("manual.json.tmp").exists()

    again = make(tmp_path, Phone())
    assert {m["id"]: m["result"] for m in again.overview()["manual"]}["and-public"] == "fail"
    assert [m["id"] for m in again.manual_results()] == ["and-public"]
    again.target.package = "com.example.other"
    assert again.manual_results() == []
    await again.save_manual("and-public", "pass")
    again.target.package = PKG
    assert [m["result"] for m in again.manual_results()] == ["fail"]              # 다른 앱의 결과와 섞이지 않는다
    await again.save_manual("and-public", None)
    assert make(tmp_path, Phone()).manual_results() == []

    for args, code in ((("없는 항목", "fail"), 404), (("and-public", "ok"), 400)):
        with pytest.raises(StoreError) as e:
            await service.save_manual(*args)
        assert e.value.status_code == code


async def test_a_note_is_never_cut(tmp_path):
    service, note = make(tmp_path, Phone()), "가" * service_module.NOTE_LIMIT
    assert (await service.save_manual("and-public", "fail", f"  {note}\n"))["note"] == note               # 앞뒤 공백은 세지 않는다
    with pytest.raises(StoreError) as e:
        await service.save_manual("and-public", "pass", note + "나")
    assert (e.value.status_code, str(e.value)) == (400, service_module.NOTE_TOO_LONG) and "4,000자" in service_module.NOTE_TOO_LONG
    assert [(m["result"], m["note"]) for m in make(tmp_path, Phone()).manual_results()] == [("fail", note)]        # 거부한 요청은 저장한 결과를 바꾸지 않는다


async def test_looking_for_tools_does_not_stop_the_screen(tmp_path, monkeypatch):
    service, gate, threads = make(tmp_path, Phone()), threading.Event(), []

    def slow():
        threads.append(threading.current_thread())
        assert gate.wait(10)
        return [{"name": "adb", "found": True}]
    monkeypatch.setattr(service_module, "manual_tools", slow)
    asked = asyncio.create_task(service.manual())
    await until(lambda: threads)
    assert not asked.done() and service.overview()["state"] == "idle"               # 찾는 동안에도 다른 요청에 답한다
    gate.set()
    assert (await asked)["tools"] == [{"name": "adb", "found": True}] and threads[0] is not threading.main_thread()


async def test_manual_results_saved_at_the_same_time_are_all_kept(tmp_path, monkeypatch):
    service = make(tmp_path, Phone())
    ids = [m["id"] for m in (await service.manual())["entries"]]
    await asyncio.gather(*(service.save_manual(i, "pass", f"확인 {i} \ud83d") for i in ids))
    assert len(ids) > 10 and {m["id"] for m in make(tmp_path, Phone()).manual_results()} == set(ids)

    def fail(path, doc):
        raise PermissionError(13, "거부")
    monkeypatch.setattr(service_module, "_write_json", fail)
    with pytest.raises(StoreError) as e:
        await service.save_manual(ids[0], "fail")
    assert e.value.status_code == 500 and {m["result"] for m in service.manual_results()} == {"pass"}      # 저장하지 못한 결과는 보이지 않는다


async def test_broken_manual_file_is_set_aside(tmp_path):
    path = tmp_path / "evidence" / "stores" / "manual.json"
    path.parent.mkdir(parents=True)
    path.write_text("{broken", encoding="utf-8")
    service = make(tmp_path, Phone())
    assert service.manual_results() == []
    await service.save_manual("and-public", "review", "확인 중")
    assert (path.parent / "manual.json.broken").read_text(encoding="utf-8") == "{broken"
    assert [m["result"] for m in make(tmp_path, Phone()).manual_results()] == ["review"]


# ---------------------------------------------------------------------------
# 아는 값의 목록이 바뀌었을 때
# ---------------------------------------------------------------------------

async def test_tables_are_built_again_when_the_known_values_change(tmp_path):
    """기기의 파일이 그대로여도 새로 등록한 값을 표에서 칠한다. 읽지 않은 저장소는 읽기를 시작하지 않는다."""
    from xraygun import known

    phone = Phone()
    phone.put("shared_prefs/k.xml", prefs(a="hunter2!x", theme="dark"))
    service = make(tmp_path, phone)
    await service.rebuild()
    assert service.overview()["state"] == "idle" and phone.read() == []
    await read(service)

    def exposed() -> int:
        return next(f["exposed"] for f in store(service.overview(), "prefs")["files"] if f["path"] == "shared_prefs/k.xml")

    async def cell() -> dict:
        page = await service.table(one(service.overview(), "shared_prefs/k.xml")["id"])
        return next(r["cells"][-1] for r in page["rows"] if r["cells"][-1]["v"] == "hunter2!x")
    assert not (await cell())["x"] and exposed() == 0
    with known.using([("hunter2!x", "비밀번호")]):
        await service.rebuild()
        await service.wait()
        marked = await cell()
        assert marked["x"] and marked["t"] == "비밀번호" and exposed() == 1
    await service.rebuild()
    await service.wait()
    assert not (await cell())["x"] and exposed() == 0
