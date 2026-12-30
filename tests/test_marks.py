"""점검자의 민감 표시 (known.Mark, Value.marked): 해석기, 저장소 점검, 저장소 화면, REST, 명령. 값은 모두 지어낸 것이다."""
from __future__ import annotations

import json
import plistlib
import shlex
import sqlite3
import sys
import threading
import time
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest
import yaml
from fastapi.testclient import TestClient

from tests.test_android_storage import Device
from tests.test_android_storage import run as run_check
from tests.test_cli import _free_port
from tests.test_cli_values import typed
from tests.test_stores_service import HOME, Phone, make_dump, prefs
from xraygun import cli, findings, known
from xraygun.checklist import Checklist
from xraygun.checks import demo
from xraygun.checks.base import CheckContext, get_check
from xraygun.checks.demo import PKG, DemoAdb
from xraygun.cli import main
from xraygun.engine import Engine
from xraygun.models import CheckItem, CheckSpec, Target
from xraygun.server import create_app
from xraygun.stores import parse
from xraygun.stores.parse import marked, parse_file
from xraygun.stores.service import StoreService
from xraygun.stores.sources import DeviceSource

NOTE = "수술 뒤 다리가 저려 다시 방문"          # 어떤 규칙도 찾지 않는 글
PRESSURE = "138"                              # 값으로는 표시할 수 없는 짧은 숫자


@pytest.fixture(autouse=True)
def nothing_known():
    known.reset()
    yield
    known.reset()


def know(values=(), marks=()) -> None:
    known.put(known.REGISTERED, values)
    known.set_marks(marks)


def database(*statements: str, rows: dict[str, list[tuple]] | None = None) -> bytes:
    with closing(sqlite3.connect(":memory:")) as con:
        for text in statements:
            con.execute(text)
        for table, values in (rows or {}).items():
            con.executemany(f"INSERT INTO {table} VALUES ({', '.join('?' * len(values[0]))})", values)
        con.commit()
        return con.serialize()


HEALTH = database("CREATE TABLE visits (id INTEGER PRIMARY KEY, bp INTEGER, note TEXT, zone TEXT)",
                  rows={"visits": [(1, 138, NOTE, "Asia/Seoul"), (2, 121, "이상 없음", "Asia/Seoul")]})
FILES = {
    "shared_prefs/k.xml": (prefs(memo=NOTE, theme="dark", bp=PRESSURE), ["memo", "bp"]),
    "databases/h.db": (HEALTH, ["visits.note", "visits.bp"]),
    "files/s.json": (json.dumps({"profile": {"memo": NOTE, "bp": 138}, "theme": "dark"}, ensure_ascii=False).encode(), ["profile.memo", "profile.bp"]),
    "files/list.json": (json.dumps([{"memo": NOTE, "bp": 138}, {"memo": "이상 없음", "bp": 121}], ensure_ascii=False).encode(), ["memo", "bp"]),
    "files/t.csv": (f"bp,memo\n138,{NOTE}\n121,이상 없음\n".encode(), ["memo", "bp"]),
    "files/p.plist": (plistlib.dumps({"memo": NOTE, "bp": 138, "theme": "dark"}), ["memo", "bp"]),
    "files/plain.txt": (NOTE.encode(), []),
}


def cells(parsed) -> list:
    return [c for t in parsed.tables for row in t.rows for c in row]


# --- 해석기와 저장소 점검 -----------------------------------------------------------------------

def lit(path: str, data: bytes, platform: str = "android") -> list[str]:
    return [c.v for c in cells(parse_file(path, data, platform=platform)) if c.m and c.x]


@pytest.mark.parametrize("path", FILES)
def test_a_marked_name_is_found_whatever_it_holds(path):
    data, names = FILES[path]
    assert not lit(path, data) and marked(path, data, platform="android") == []
    for name in names:
        know([], marks=[known.Mark(path, name, "건강 정보")])
        wanted = PRESSURE if name.endswith("bp") else NOTE
        assert wanted in lit(path, data)
        (one,) = marked(path, data, platform="android")
        assert (one.name, one.level, one.count) == (name, "fail", len(lit(path, data))) and one.value == lit(path, data)[0]
        assert all(c.t == "건강 정보" for c in cells(parse_file(path, data, platform="android")) if c.m)
        assert not lit("x/" + path, data) and not marked("x/" + path, data, platform="android")          # 같은 이름이라도 다른 파일은 그대로


@pytest.mark.parametrize("path", FILES)
def test_a_marked_value_is_found_in_every_format(path):
    know([known.registered(NOTE, marked=True)])
    data, _ = FILES[path]
    assert lit(path, data) == [NOTE]
    (one,) = marked(path, data, platform="android")
    assert one.level == "fail" and one.value == NOTE and one.why == "점검자가 민감으로 표시한 값과 같음"


def judged(files: dict[str, bytes], check: str = "adb.prefs_plaintext"):
    return run_check(check, Device(files))


@pytest.mark.parametrize("path", FILES)
@pytest.mark.parametrize("scope", ["name", "value"])
def test_marks_become_findings_with_evidence(path, scope):
    data, names = FILES[path]
    if scope == "name" and not names:
        pytest.skip("이름이 없는 파일")
    check = "adb.sqlite_scan" if path.endswith(".db") else "adb.prefs_plaintext"
    assert judged({path: data}, check).status != "fail"
    know([known.registered(NOTE, marked=True)] if scope == "value" else [], marks=[known.Mark(path, names[-1])] if scope == "name" else [])
    result = judged({path: data}, check)
    lines = [line for line in result.evidence if line.strip().startswith(f"[{known.BY_TESTER}")]
    assert result.status == "fail" and len(lines) == 1 and path in lines[0], result
    assert (PRESSURE if scope == "name" else NOTE) in lines[0]


SHARED = json.dumps({"memo": NOTE}, ensure_ascii=False).encode()


@pytest.mark.parametrize("access", ["run-as", "su -c"])
@pytest.mark.parametrize("file, place", [
    (f"/sdcard/Android/data/{PKG}/files/ext.json", "external/data/files/ext.json"), (f"/sdcard/{PKG}/root.json", "external/root/root.json"),
    ("data/files/x.json", "data/files/x.json"), ("data/x.json", "data/x.json"), ("files/two  spaces.json", "files/two  spaces.json")])
def test_a_marked_name_reaches_the_check_wherever_the_page_shows_the_file(access, file, place):
    """저장소 화면이 붙인 경로와 점검이 찾는 경로가 다르면 표시한 자리가 판정에서 빠진다."""
    device = Device({file: SHARED, "files/a.txt": "x"}, access)
    assert place in {f.path for f in DeviceSource(device, PKG, 0).contents().files}
    know(marks=[known.Mark(place, "memo")])
    check = "adb.file_permissions" if place.startswith("external/") else "adb.prefs_plaintext"
    result = run_check(check, device)
    assert result.status == "fail" and any(known.BY_TESTER in line and NOTE in line for line in result.evidence), (result.summary, result.evidence)


def test_a_marked_name_in_the_external_storage_of_another_user_reaches_the_check():
    """업무 프로필의 외부 저장소는 su 로 /data/media 에서 읽는다. 화면의 경로는 그때도 같다."""
    class Work(Device):
        def shell(self, cmd, timeout=20):
            if cmd.startswith("run-as"):
                return "__XRAYGUN_OK__\n" + self.storage.reply(shlex.split(cmd)[-1], f"/data/user/10/{PKG}").decode()
            return self.storage.reply(shlex.split(cmd)[-1] if cmd.startswith("su -c") else cmd, "/", "/data/media/10/" if cmd.startswith("su -c") else "/sdcard/").decode()

        def exec_out(self, args, timeout=60):
            return self.storage.reply(args[-1], f"/data/user/10/{PKG}")

    device = Work({f"/data/user/10/{PKG}/files/a.txt": "x", f"/data/media/10/Android/data/{PKG}/files/ext.json": SHARED, f"/data/media/10/{PKG}/root.json": SHARED})
    places = {f.path for f in DeviceSource(device, PKG, 10).contents().files if f.path.startswith("external/")}
    assert places == {"external/data/files/ext.json", "external/root/root.json"}
    ctx = CheckContext(target=Target(platform="android", package=PKG, extra={"user": 10}), item=CheckItem(id="S-01", group="S", title="저장소", platform=["android"]), state={}, adb=device)
    for place in places:
        know(marks=[known.Mark(place, "memo")])
        result = get_check("adb.file_permissions").fn(ctx, {})
        lines = [line for line in result.evidence if known.BY_TESTER in line]
        assert result.status == "fail" and len(lines) == 1 and place.rpartition("/")[2] in lines[0], (result.summary, result.evidence)


@pytest.mark.parametrize("scope", ["name", "value"])
def test_marks_on_public_folder_files_reach_the_check(scope):
    """공용 폴더는 자동으로 판정하지 않지만, 저장소 화면에서 표시한 자리는 판정에 들어간다."""
    device, place = Device({"files/a.txt": "x", f"/sdcard/{demo.PUBLIC_FILE}": demo.PUBLIC_CSV}), f"public/{demo.PUBLIC_FILE}"
    before = run_check("adb.file_permissions", device)
    assert before.status != "fail" and not any("content query" in c for c in device.commands)          # 표시가 없으면 기기에 더 묻지 않는다
    (name,) = {parse.value_name(t, row, c) for t in parse_file(place, demo.PUBLIC_CSV, platform="android").tables for row in t.rows for c, x in enumerate(row) if x.v == "김데모"}
    know([known.registered("김데모", marked=True)] if scope == "value" else [], marks=[known.Mark(place, name)] if scope == "name" else [])
    result = run_check("adb.file_permissions", device)
    assert result.status == "fail" and any(known.BY_TESTER in line and "김데모" in line and demo.PUBLIC_FILE in line for line in result.evidence), (result.summary, result.evidence)
    know(marks=[known.Mark("files/a.txt", "memo")])
    assert run_check("adb.file_permissions", device).status == before.status


def test_a_public_file_that_cannot_be_read_is_told():
    know([known.registered("김데모", marked=True)])
    device = Device({"files/a.txt": "x", f"/sdcard/{demo.PUBLIC_FILE}": demo.PUBLIC_CSV})
    result = run_check("adb.file_permissions", device, {"max_total_bytes": 10})
    assert result.status == "review" and any("공용 폴더 파일 1개를 읽지 못해 민감 표시 미확인" in line for line in result.evidence), (result.summary, result.evidence)


def test_marks_are_told_before_the_findings_of_other_files():
    """증적 줄에는 상한이 있다. 앞선 파일의 자동 발견이 많아도 점검자가 표시한 자리의 근거는 빠지지 않는다."""
    many = {f"files/a{i}.xml": prefs(**{f"password{n}": f"Hidden-{i}-{n}!x" for n in range(25)}) for i in range(5)}
    know(marks=[known.Mark("files/z.json", "memo")])
    result = judged({**many, "files/z.json": SHARED})
    found = [line for line in result.evidence if "Hidden-" in line or NOTE in line]
    assert len(found) == 60 and known.BY_TESTER in found[0] and NOTE in found[0], found[:2]
    assert any("증적 줄 상한으로 생략" in line for line in result.evidence)


@pytest.mark.parametrize("other, own", [("010-1234-5678", "01012345678"), ("Kim@Example.test", "kim@example.test"), ("hello world 1", "aGVsbG8gd29ybGQgMQ==")])
def test_a_mark_wins_over_another_value_that_can_be_written_the_same(other, own):
    """등록한 값의 다른 표기와 글이 같아도 점검자가 표시한 값으로 판정한다."""
    for values in ([known.registered(other), known.registered(own, marked=True)], [known.registered(own, marked=True), known.registered(other)]):
        know(values)
        assert (m := known.marked_in(own)) is not None and m.value.value == own
        assert lit("files/s.json", json.dumps({"x": own}).encode()) == [own]


def test_every_marked_value_of_one_file_has_its_own_evidence():
    """설정 값 하나에 든 JSON 은 안의 값마다 판정하므로 전체를 표시한 값은 표의 해석으로만 찾는다. 다른 표시의 근거가 있어도 빠지지 않아야 한다."""
    packed = json.dumps({"empNm": "백시온", "deptNm": "플랫폼운영팀"}, ensure_ascii=False)
    data = prefs(memo=NOTE, user=packed.replace('"', "&quot;"))
    know([known.registered(v, marked=True) for v in (NOTE, packed)])
    lines = [line for line in judged({"shared_prefs/k.xml": data}).evidence if known.BY_TESTER in line]
    assert len(lines) == 2 and any(NOTE in line for line in lines) and any(packed in line and line.endswith("(shared_prefs/k.xml: user)") for line in lines), lines


def test_marks_reach_the_findings_table_as_exposed_values():
    """값의 모양이 아니라 점검자의 표시가 근거이므로, 짧은 숫자도 드러난 값의 행이 된다."""
    know(marks=[known.Mark("databases/h.db", "visits.bp")])
    result = judged({"databases/h.db": HEALTH}, "adb.sqlite_scan")
    state = {"status": "fail", "results": {"adb.sqlite_scan": {"status": "fail", "summary": result.summary, "evidence": result.evidence, "data": result.data}}}
    row = next(r for r in findings.rows({"id": "STORAGE-01"}, state) if r["name"].startswith("visits.bp"))
    assert row["value"] == PRESSURE and row["status"] == "fail" and [list(s) for s in row["spans"]] == [[0, len(PRESSURE)]], row


# --- 저장소 화면과 REST -----------------------------------------------------------------------

class Desk:
    """엔진, 저장소 서비스, REST 를 함께 띄운 작업 자리."""

    def __init__(self, tmp_path: Path, files: dict[str, bytes], keeper: known.Keeper | None = None, platform: str = "android", device: str | bool = "R1", state: Path | None = None) -> None:
        """device: "demo" 는 시뮬레이션, False 는 연결한 기기가 없는 상태(저장한 덤프를 읽는다)."""
        self.phone = Phone()
        self.phone.storage.files = {f"{HOME}/{name}": body for name, body in files.items()}
        adb = DemoAdb(seed=1) if device == "demo" and platform == "android" else self.phone if device == "R1" else None
        target = Target(platform=platform, package=PKG, device=device or None, evidence_dir=str(tmp_path / "evidence"))
        self.stores = StoreService(SimpleNamespace(target=target), interval=0.05)
        items = [CheckItem(id="S-01", group="S", title="저장소", platform=[platform], checks=[CheckSpec("adb.prefs_plaintext" if platform == "android" else "ios.storage_scan")]),
                 CheckItem(id="S-02", group="S", title="DB", platform=["android"], checks=[CheckSpec("adb.sqlite_scan")])]
        self.keeper = keeper or known.Keeper(None, [])
        self.engine = Engine(Checklist(name="marks", version="1", groups=[{"id": "S", "title": "S"}], items=items), target, adb=adb, run_on_start=False, stores=self.stores, values=self.keeper,
                             state_path=state, device_poll=0.05)
        self.client = TestClient(create_app(self.engine, allowed_hosts=("testserver",)))

    def __enter__(self) -> "Desk":
        self.client.__enter__()
        return self

    def __exit__(self, *failure) -> None:
        self.client.__exit__(*failure)

    def get(self, path: str, **params) -> dict:
        r = self.client.get(path, params=params)
        assert r.status_code == 200, r.text
        return r.json()

    def read(self) -> dict:
        self.client.post("/api/stores/refresh")
        return self.settled()

    def settled(self) -> dict:
        self.until(lambda: self.get("/api/stores")["state"] in ("ready", "error"))
        return self.get("/api/stores")

    def until(self, check, seconds: float = 15.0) -> None:
        end = time.monotonic() + seconds
        while not check():
            assert time.monotonic() < end, "시간 안에 조건이 맞지 않음"
            time.sleep(0.02)

    def table(self, path: str, name: str = "") -> str:
        view = self.get("/api/stores")
        return next(t["id"] for s in view["stores"] for f in s["files"] if f["path"] == path for t in f["tables"] if name in ("", t["name"]))

    def spot(self, path: str, value: str, name: str = "") -> dict:
        """그 값이 있는 칸 (표, 행, 열, 이 내용의 rev)."""
        page = self.get("/api/stores/table", id=self.table(path, name), limit=1000)
        return next({"table": page["id"], "row": r["n"], "col": i, "rev": page["rev"]} for r in page["rows"] for i, c in enumerate(r["cells"]) if c["v"] == value)

    def mark(self, where: dict, scope: str, label: str = "", status: int = 200) -> dict:
        r = self.client.post("/api/stores/mark", json={**where, "scope": scope, "label": label})
        assert r.status_code == status, r.text
        return r.json()

    def at(self, where: dict) -> dict:
        return self.get("/api/stores/cell", id=where["table"], row=where["row"], col=where["col"])

    def shown(self) -> list[tuple[str, str]]:
        """표시 때문에 강조한 값 전부 (파일, 값)."""
        return [(r["path"], c["v"]) for r in self.get("/api/stores/values", limit=1000, marked=1)["rows"] for c in r["cells"] if c["m"]]

    def verdict(self, item: str = "S-01") -> str:
        results = self.engine.states[item].results
        return next(iter(results.values()))["status"] if results else ""


@pytest.fixture
def desk(tmp_path):
    with Desk(tmp_path, {"shared_prefs/k.xml": prefs(memo=NOTE, bp=PRESSURE, theme="dark"), "databases/h.db": HEALTH, "files/copy.txt": NOTE.encode()}) as d:
        d.read()
        yield d


def test_marking_a_value_and_taking_it_back(desk):
    where = desk.spot("databases/h.db", NOTE, "visits")
    before = desk.get("/api/stores")
    assert desk.at(where)["mark"] is None and desk.shown() == []
    made = desk.mark(where, "value")
    assert {k: made[k] for k in ("scope", "value", "path", "name", "label")} == {"scope": "value", "value": NOTE, "path": "databases/h.db", "name": "visits.note", "label": ""}
    assert made["same"]["count"] == 2 and {p["path"] for p in made["same"]["places"]} == {"shared_prefs/k.xml", "files/copy.txt"} and made["rev"] > before["rev"]
    assert sorted(desk.shown()) == sorted([("databases/h.db", NOTE), ("shared_prefs/k.xml", NOTE), ("files/copy.txt", NOTE)])          # 응답 뒤 바로
    cell = desk.at(where)
    assert cell["mark"] == {"id": made["id"], "scope": "value"} and cell["m"] and cell["exposed"] and cell["label"] == known.MARKED
    assert next(c for c in cell["cells"] if c["name"] == "note")["m"] and not next(c for c in cell["cells"] if c["name"] == "zone")["m"]
    hits = desk.get("/api/stores/search", q=NOTE)["hits"]
    assert len(hits) == 3 and all(h["m"] and h["x"] for h in hits)
    listed = desk.get("/api/values")
    assert [(v["value"], v["marked"], v["removable"]) for v in listed["values"]] == [(NOTE, True, True)] and listed["marks"] == []
    assert desk.get("/api/stores")["exposed"] == before["exposed"] + 3
    desk.client.delete(f"/api/values/{made['id']}")
    assert desk.shown() == [] and desk.get("/api/stores")["exposed"] == before["exposed"] and desk.at(where)["mark"] is None and not desk.at(where)["exposed"]


def test_marking_a_name(desk):
    where = desk.spot("databases/h.db", PRESSURE, "visits")
    refused = desk.mark(where, "value", status=400)          # 짧은 숫자는 값으로는 표시할 수 없다
    assert "이름" in refused["detail"]
    made = desk.mark(where, "name", "혈압")
    assert (made["scope"], made["value"], made["path"], made["name"], made["label"]) == ("name", None, "databases/h.db", "visits.bp", "혈압")
    assert made["same"]["count"] == 1 and desk.shown() == [("databases/h.db", PRESSURE), ("databases/h.db", "121")]          # 같은 열만. 설정 파일의 bp 는 다른 자리
    (row,) = desk.get("/api/values")["marks"]
    assert {k: row[k] for k in ("id", "path", "name", "label", "count")} == {"id": made["id"], "path": "databases/h.db", "name": "visits.bp", "label": "혈압", "count": 2} and row["added"]
    assert desk.at(where)["label"] == "혈압" and desk.at(where)["mark"] == {"id": made["id"], "scope": "name"}
    assert desk.client.delete(f"/api/values/{made['id']}").json()["marks"] == [] and desk.shown() == []


def test_two_marks_on_one_place(desk):
    where = desk.spot("shared_prefs/k.xml", NOTE)
    value, name = desk.mark(where, "value", "건강 정보"), desk.mark(where, "name", "진료 메모")
    assert value["id"] != name["id"] and name["same"]["count"] == 0
    assert desk.at(where)["mark"] == {"id": name["id"], "scope": "name"} and desk.at(where)["label"] == "진료 메모"
    again = desk.mark(where, "name", "메모")
    assert again["id"] == name["id"] and desk.at(where)["label"] == "메모" and len(desk.get("/api/values")["marks"]) == 1
    assert desk.mark(where, "value")["same"]["count"] == 2          # 이 자리는 이름으로 한 표시가 맡고 있어도 다른 자리의 수는 그대로
    desk.client.delete(f"/api/values/{name['id']}")
    assert desk.at(where)["mark"] == {"id": value["id"], "scope": "value"} and desk.at(where)["label"] == "건강 정보" and len(desk.shown()) == 3
    desk.client.delete(f"/api/values/{value['id']}")
    assert desk.shown() == []


def test_marks_change_the_verdict_and_removal_takes_it_back(desk):
    for item in ("S-01", "S-02"):
        desk.client.post(f"/api/items/{item}/run")
    desk.until(lambda: desk.verdict("S-01") and desk.verdict("S-02"))
    assert desk.verdict("S-01") != "fail" and desk.verdict("S-02") != "fail"
    made = desk.mark(desk.spot("databases/h.db", PRESSURE, "visits"), "name")
    desk.until(lambda: desk.verdict("S-02") == "fail")
    evidence = desk.engine.states["S-02"].results["adb.sqlite_scan"]["evidence"]
    assert any("점검자가 민감으로 표시한 자리" in line and "visits.bp" in line for line in evidence)
    desk.client.delete(f"/api/values/{made['id']}")
    desk.until(lambda: desk.verdict("S-02") != "fail")
    assert desk.verdict("S-01") != "fail"


def test_an_earlier_pass_does_not_outlive_a_mark_while_the_phone_is_away(tmp_path):
    """기기를 뺀 뒤 화면에 남은 값을 표시하면 다시 점검할 수 없다. 그동안 이전 양호가 남으면 점검자의 판단과 어긋난다."""
    data = {"shared_prefs/k.xml": prefs(memo=NOTE, theme="dark", is_logged_in="true", **{f"tab{i}": "home" for i in range(12)})}          # 로그인한 흔적이 있어야 양호로 확정한다
    state, keeper = tmp_path / "state.json", tmp_path / known.VALUES_FILE
    with Desk(tmp_path, data, known.Keeper(keeper, []), state=state) as desk:
        status = lambda: desk.engine.states["S-01"].status.value
        desk.read()
        desk.client.post("/api/items/S-01/run")
        desk.until(lambda: status() == "pass")
        spot = desk.spot("shared_prefs/k.xml", NOTE)
        desk.phone.online = False
        desk.until(lambda: not desk.engine.device_connected)
        made = desk.mark(spot, "name")
        desk.until(lambda: status() == "review")
        assert "새로 한 민감 표시 미반영" in desk.engine.states["S-01"].note and "기기 미연결" in desk.engine.states["S-01"].note
        desk.client.delete(f"/api/values/{made['id']}")
        desk.until(lambda: status() == "pass")          # 표시를 지우면 이전 결과가 그대로 맞다
        desk.mark(spot, "name")
        desk.phone.online = True
        desk.until(lambda: status() == "fail")
        desk.client.delete(f"/api/values/{desk.get('/api/values')['marks'][0]['id']}")
        desk.until(lambda: status() == "pass")
    offline = known.Keeper(keeper, [])
    offline.mark("shared_prefs/k.xml", "memo", "", "2026-12-29T10:00:00+09:00")          # 서버가 꺼진 동안 명령으로 표시
    known.reset()
    with Desk(tmp_path, data, known.Keeper(keeper, []), state=state) as desk:
        st = desk.engine.states["S-01"]
        assert st.status.value == "review" and "새로 한 민감 표시 미반영" in st.note
        desk.client.post("/api/items/S-01/run")
        desk.until(lambda: st.status.value == "fail")


def test_a_fixed_verdict_says_whether_its_result_is_from_before_the_mark(desk):
    """점검자가 판정을 고정한 항목은 다시 점검하지 않는다. 행의 표시는 지금 있는 민감 표시와 맞아야 한다."""
    row = lambda: desk.engine.states["S-01"].results.get("adb.prefs_plaintext") or {}
    desk.client.post("/api/items/S-01/run")
    desk.until(row)
    assert desk.client.post("/api/items/S-01/status", json={"status": "pass", "note": "확인함"}).status_code == 200
    made = desk.mark(desk.spot("shared_prefs/k.xml", NOTE), "name")
    desk.until(lambda: row().get("stale") == "민감 표시 전 결과")
    desk.client.delete(f"/api/values/{made['id']}")
    desk.until(lambda: not row().get("stale"))
    assert desk.engine.states["S-01"].status.value == "pass" and desk.engine.states["S-01"].note == "확인함"


def test_unmarking_a_registered_value_while_the_phone_is_away_brings_the_result_back(tmp_path):
    """등록해 둔 값은 표시를 지워도 목록에 남는다. 그때도 표시 때문에 물린 양호는 돌아온다."""
    data = {"shared_prefs/k.xml": prefs(memo=NOTE, theme="dark", is_logged_in="true", **{f"tab{i}": "home" for i in range(12)}), "files/later.txt": b"plain"}
    with Desk(tmp_path, data) as desk:
        status = lambda: desk.engine.states["S-01"].status.value
        word = "blue-river-7"
        assert desk.client.post("/api/values", json={"value": word, "label": "비밀번호"}).status_code == 200
        desk.client.post("/api/items/S-01/run")
        desk.until(lambda: status() == "pass")
        desk.phone.online = False
        desk.until(lambda: not desk.engine.device_connected)
        made = desk.client.post("/api/values", json={"value": word, "marked": True}).json()
        desk.until(lambda: status() == "review")
        desk.client.delete(f"/api/values/{made['id']}")
        desk.until(lambda: status() == "pass")
        assert [(v.value, v.marked) for v in known.values() if v.value == word] == [(word, False)]


def test_a_mark_made_during_the_first_check_is_judged_when_it_ends(desk):
    """첫 점검은 아직 결과가 없다. 그동안 한 표시도 끝난 뒤 다시 점검해 반영한다."""
    spot = desk.spot("shared_prefs/k.xml", NOTE)
    desk.phone.gate = threading.Event()
    desk.phone.reading.clear()
    desk.client.post("/api/items/S-01/run")
    assert desk.phone.reading.wait(10) and not desk.engine.states["S-01"].results
    marking = threading.Thread(target=desk.mark, args=(spot, "name"))
    marking.start()
    desk.until(lambda: known.mark_ids())
    desk.phone.gate.set()
    marking.join(15)
    desk.until(lambda: desk.verdict() == "fail" and not desk.engine.states["S-01"].results["adb.prefs_plaintext"].get("stale"))


def test_a_removed_mark_is_told_while_the_phone_is_away(desk):
    """기기가 없으면 표시를 지워도 다시 점검할 수 없다. 남은 취약이 지운 표시의 결과임을 행에 적고, 연결하면 다시 판정한다."""
    desk.client.post("/api/items/S-01/run")
    made = desk.mark(desk.spot("shared_prefs/k.xml", NOTE), "name")
    row = lambda: desk.engine.states["S-01"].results.get("adb.prefs_plaintext") or {}
    desk.until(lambda: desk.verdict() == "fail" and not row().get("stale"))
    desk.phone.online = False
    desk.until(lambda: not desk.engine.device_connected)
    desk.client.delete(f"/api/values/{made['id']}")
    desk.until(lambda: row().get("stale") == "민감 표시 해제 전 결과")
    assert "(민감 표시 해제 전 결과)" in desk.engine.states["S-01"].note
    desk.phone.online = True
    desk.until(lambda: desk.verdict() != "fail" and not row().get("stale"))


@pytest.mark.parametrize("before, status", [([], "review"), (["m1"], "pass")])
def test_the_last_ssh_result_is_no_pass_for_a_later_mark(tmp_path, monkeypatch, before, status):
    """iOS 는 접속이 끊긴 동안 마지막 결과를 다시 쓴다. 그 뒤에 한 표시를 본 결과가 아니면 양호로 두지 않는다."""
    from xraygun.checks.base import RULES_VERSION, CheckContext, get_check
    from xraygun.stores import ios_source, sources

    def closed(*args, **kw):
        raise sources.SourceError("접속할 수 없음")

    monkeypatch.setattr(sources, "open_source", closed)
    monkeypatch.setattr(ios_source, "chosen_account", lambda target: SimpleNamespace(name="phone"))
    know(marks=[known.Mark("Documents/a.json", "memo", id="m1")])
    last = {"rules": RULES_VERSION, "package": PKG, "at": "2026-12-29 10:00", "name": "phone", "status": "pass", "summary": "평문 민감정보 미발견", "evidence": ["파일 1개"], "data": {}, "marks": before}
    ctx = CheckContext(target=Target(platform="ios", package=PKG), item=None, state={"last": last}, evidence_dir=str(tmp_path))
    result = get_check("ios.storage_scan").fn(ctx, {})
    assert result.status == status and ("민감 표시" in result.summary) == (status == "review") and ("미반영" in result.evidence[0]) == (status == "review")


def test_refusals(desk):
    where = desk.spot("shared_prefs/k.xml", NOTE)
    assert desk.mark({**where, "table": "zzzz"}, "value", status=404) and desk.mark({**where, "row": 99}, "value", status=404) and desk.mark({**where, "col": 9}, "value", status=404)
    assert "scope" in desk.mark(where, "all", status=400)["detail"]
    evil = desk.client.post("/api/stores/mark", json={**where, "scope": "value"}, headers={"Origin": "http://evil.example"})
    assert evil.status_code == 403 and desk.get("/api/values")["values"] == []
    assert desk.client.delete("/api/values/nothing").status_code == 404


def test_a_changed_table_is_never_marked_at_the_wrong_row(desk):
    """화면이 보던 행이 밀려도 같은 행을 표시하고, 그 행이 없어졌으면 다른 값을 표시하지 않는다."""
    where = desk.spot("databases/h.db", NOTE, "visits")
    rows = [(9, 90, "새 기록", "Asia/Seoul"), (1, 138, NOTE, "Asia/Seoul"), (2, 121, "이상 없음", "Asia/Seoul")]
    create = "CREATE TABLE visits (id INTEGER, bp INTEGER, note TEXT, zone TEXT)"
    desk.phone.put("databases/h.db", database(create, rows={"visits": rows}), 1_799_000_100)
    desk.read()
    made = desk.mark(where, "value")
    assert made["value"] == NOTE and ("databases/h.db", NOTE) in desk.shown()
    desk.client.delete(f"/api/values/{made['id']}")
    desk.phone.put("databases/h.db", database(create, rows={"visits": rows[:1]}), 1_799_000_200)
    desk.read()
    assert "다시" in desk.mark(where, "value", status=409)["detail"] and desk.get("/api/values")["values"] == []
    desk.phone.drop("databases/h.db")
    desk.read()
    desk.mark(where, "value", status=404)


@pytest.mark.parametrize("value, hint", [("가나", "자 값"), ("138", "자 값"), ("true", "흔한"), ("첫 줄\n둘째 줄", "줄바꿈"), ("앞\x00뒤에 더", "제어 문자"), ("긴글" * 3000, "보다 긴 값"), ("   ", "빈 값")])
def test_a_value_that_cannot_be_marked_points_to_the_name(value, hint):
    with pytest.raises(known.KnownError) as refused:
        known.Keeper(None, []).add(value, marked=True)
    assert refused.value.status_code == 400 and hint in str(refused.value) and "이름으로 표시" in str(refused.value) and "\n" not in str(refused.value)


@pytest.mark.parametrize("value", ["첫 줄\n둘째 줄\r\n셋째", "앞\x00뒤에 더", "긴 글 " * 30_000, "[대괄호] (괄호) = 값", "😀 이모지와 " + "한글"])
def test_a_name_holds_any_content_and_its_evidence_stays_one_line(value):
    data = json.dumps({"memo": value}, ensure_ascii=False).encode()
    know(marks=[known.Mark("files/a.json", "memo", "건강 정보")])
    result = judged({"files/a.json": data})
    lines = [line for line in result.evidence if line.startswith(f"[{known.BY_TESTER}자리(건강 정보)]")]
    assert result.status == "fail" and len(lines) == 1 and "\n" not in lines[0] and "\x00" not in lines[0] and len(lines[0]) < 1000 and lines[0].endswith("(files/a.json: memo)")
    assert lit("files/a.json", data)


def test_a_mark_finds_its_table_among_thousands(monkeypatch):
    """대화방마다 표를 만드는 앱: 표의 상한을 넘은 자리에 한 표시도 근거와 강조로 남는다."""
    from xraygun.stores import parse

    monkeypatch.setattr(parse, "TABLES", 20)
    data = database(*[f"CREATE TABLE room{i:03d} (id INTEGER PRIMARY KEY, body TEXT)" for i in range(60)], rows={"room055": [(1, NOTE)]})
    assert not any(t.name == "room055" for t in parse_file("databases/h.db", data, platform="android").tables)
    know(marks=[known.Mark("databases/h.db", "room055.body")])
    parsed = parse_file("databases/h.db", data, platform="android")
    assert len(parsed.tables) == 21 and [c.v for c in cells(parsed) if c.m] == [NOTE]
    result = judged({"databases/h.db": data}, "adb.sqlite_scan")
    assert result.status == "fail" and any("room055.body" in line and NOTE in line for line in result.evidence)


@pytest.mark.parametrize("scope", ["name", "value"])
def test_a_marked_row_beyond_the_shown_rows_is_kept(scope):
    rows = [(f"k{i}", f"v{i}") for i in range(12_000)]
    rows[9000] = ("memo", NOTE)
    csv = ("key,value\n" + "".join(f"{k},{v}\n" for k, v in rows)).encode()
    table = database("CREATE TABLE kv (body TEXT)", rows={"kv": [(v,) for _, v in rows]})
    for path, data, name in (("files/kv.json", json.dumps(dict(rows), ensure_ascii=False).encode(), "memo"), ("databases/kv.db", table, ""), ("files/kv.csv", csv, "")):
        if scope == "name" and not name:
            continue
        know([known.registered(NOTE, marked=True)] if scope == "value" else [], [known.Mark(path, name)] if scope == "name" else [])
        assert lit(path, data) == [NOTE], path


def test_registered_digits_are_found_by_their_hash_whatever_their_kind():
    """숫자만으로 된 값은 해시를 되돌릴 수 있다. 같은 해시는 우연이 아니다."""
    import hashlib

    for label in ("회원번호", "", "이름"):
        know([known.registered("4820193", label)])
        for make in (hashlib.md5, hashlib.sha1, hashlib.sha256, hashlib.sha512):
            digest = make(b"4820193").hexdigest()
            for text in (digest, digest.upper()):
                (m,) = known.find(text)
                assert m.hashed and m.level == "review", (label, make)
                assert judged({"files/a.json": json.dumps({"q": text}).encode()}).status == "review"
    know([known.registered("kim-minsu-7", "이름")])
    assert known.find(hashlib.sha256(b"kim-minsu-7").hexdigest()) == []


@pytest.mark.parametrize("registered", [False, True])
def test_marked_personal_values_are_certain_and_registered_ones_stay_doubts(registered):
    files = {"files/a.json": json.dumps({"q": "김민수의 집", "w": "서울 가상구 나무길 12"}, ensure_ascii=False).encode()}
    know([known.registered("서울 가상구 나무길 12", "주소", marked=not registered)])
    assert judged(files).status == ("review" if registered else "fail")


# --- 목록 파일 -------------------------------------------------------------------------------

def test_marks_survive_a_restart(tmp_path):
    path = tmp_path / known.VALUES_FILE
    first = known.Keeper(path, [])
    first.add("서울 가상구 나무길 12", "주소", "2026-12-29T10:00:00+09:00")
    value, name = first.add("서울 가상구 나무길 12", "", "", True), first.mark("databases/h.db", "visits.bp", "혈압", "2026-12-29T10:01:00+09:00")
    again = known.Keeper(path, [])
    assert again.fill() == "" and known.marking() and known.marks_of("databases/h.db")["visits.bp"].label == "혈압"
    (row,) = again.book.values
    assert (row.id, row.label, row.marked, row.added) == (value.id, "주소", True, "2026-12-29T10:00:00+09:00") and again.book.names == [name]
    assert isinstance(again.remove(value.id), known.Value) and [(v.value, v.marked, v.label) for v in again.book.values] == [("서울 가상구 나무길 12", False, "주소")]          # 등록은 남는다
    assert isinstance(again.remove(name.id), known.Mark) and again.book.names == [] and known.marks_of("databases/h.db") == {}
    again.remove(value.id)
    assert json.loads(path.read_bytes()) == {"version": 1, "values": [], "ignored": [], "names": []}
    with pytest.raises(known.KnownError):
        again.remove(name.id)


@pytest.mark.parametrize("body", [b"{broken", b'{"version": 1, "values": [], "names": [{"path": "a"}]}', b'{"version": 1, "values": [], "names": 7}'])
def test_a_damaged_file_is_never_overwritten_by_a_mark(tmp_path, body):
    path = tmp_path / known.VALUES_FILE
    path.write_bytes(body)
    keeper = known.Keeper(path, [])
    assert "형식 오류" in keeper.fill()
    for change in (lambda: keeper.mark("databases/h.db", "visits.bp"), lambda: keeper.add(NOTE, marked=True)):
        with pytest.raises(known.KnownError):
            change()
    assert path.read_bytes() == body and not known.marking() and known.marks_of("databases/h.db") == {}


def test_a_file_from_the_version_before_marks_is_read(tmp_path):
    path = tmp_path / known.VALUES_FILE
    path.write_text(json.dumps({"version": 1, "values": [{"id": "1", "value": "hunter2!x", "label": "비밀번호", "added": ""}], "ignored": []}), encoding="utf-8")
    keeper = known.Keeper(path, [])
    assert keeper.fill() == "" and [(v.value, v.marked) for v in keeper.book.values] == [("hunter2!x", False)]
    keeper.mark("shared_prefs/k.xml", "memo")
    assert len(json.loads(path.read_bytes())["names"]) == 1 and [v.value for v in keeper.book.values] == ["hunter2!x"]


# --- 읽는 동안과 읽은 뒤 -----------------------------------------------------------------------

def test_marks_change_while_a_read_is_running(desk):
    where = desk.spot("shared_prefs/k.xml", NOTE)
    made = desk.mark(where, "value")
    desk.settled()
    desk.phone.put("files/new.txt", NOTE.encode(), 1_799_000_300)
    desk.phone.gate = threading.Event()
    desk.phone.reading.clear()
    desk.client.post("/api/stores/refresh")
    assert desk.phone.reading.wait(10)
    assert desk.client.delete(f"/api/values/{made['id']}").status_code == 200 and desk.shown() == []          # 읽기가 끝나기를 기다리지 않는다
    name = desk.mark(where, "name")
    assert desk.shown() == [("shared_prefs/k.xml", NOTE)]
    desk.phone.gate.set()
    desk.until(lambda: any(r["path"] == "files/new.txt" for r in desk.get("/api/stores/values", limit=1000)["rows"]))
    desk.settled()
    time.sleep(0.2)
    desk.settled()
    assert desk.shown() == [("shared_prefs/k.xml", NOTE)] and desk.get("/api/values")["marks"][0]["id"] == name["id"]


def test_live_changes_are_marked_at_once(desk):
    desk.mark(desk.spot("shared_prefs/k.xml", NOTE), "value")
    desk.mark(desk.spot("databases/h.db", PRESSURE, "visits"), "name")
    desk.client.post("/api/stores/watch", json={"on": True})
    desk.phone.put("files/live.json", json.dumps({"a": NOTE}, ensure_ascii=False).encode(), 1_799_000_400)
    desk.phone.put("databases/h.db", database("CREATE TABLE visits (id INTEGER PRIMARY KEY, bp INTEGER, note TEXT, zone TEXT)", rows={"visits": [(3, 155, "새 기록", "Asia/Seoul")]}), 1_799_000_400)
    desk.until(lambda: {("files/live.json", NOTE), ("databases/h.db", "155")} <= set(desk.shown()))
    desk.client.post("/api/stores/watch", json={"on": False})


def test_a_mark_outlives_its_file(desk):
    made = desk.mark(desk.spot("databases/h.db", PRESSURE, "visits"), "name")
    body = desk.phone.storage.files[f"{HOME}/databases/h.db"]
    desk.phone.drop("databases/h.db")
    desk.read()
    (row,) = desk.get("/api/values")["marks"]
    assert (row["id"], row["count"]) == (made["id"], 0) and desk.shown() == []
    desk.phone.put("databases/h.db", body, 1_799_000_500)
    desk.read()
    assert desk.get("/api/values")["marks"][0]["count"] == 2 and ("databases/h.db", PRESSURE) in desk.shown()
    assert desk.client.delete(f"/api/values/{made['id']}").status_code == 200


def test_logs_are_marked_by_value_only(tmp_path):
    with Desk(tmp_path, {"files/a.txt": b"plain text"}) as desk:
        desk.read()
        view = desk.get("/api/stores")
        log = next(t for s in view["stores"] if s["id"] == "log" for f in s["files"] for t in f["tables"])
        page = desk.get("/api/stores/table", id=log["id"], limit=1000)
        row = next(r for r in page["rows"] if len(r["cells"][-1]["v"]) > 12 and not r["cells"][-1]["x"])
        where = {"table": log["id"], "row": row["n"], "col": len(row["cells"]) - 1, "rev": page["rev"]}
        assert "값으로 표시" in desk.mark(where, "name", status=400)["detail"]
        made = desk.mark(where, "value")
        assert made["value"] and any(v == row["cells"][-1]["v"] for _, v in desk.shown())
        desk.client.delete(f"/api/values/{made['id']}")
        assert desk.shown() == []


def test_a_mark_does_not_change_the_exported_values(desk):
    where = desk.spot("databases/h.db", NOTE, "visits")
    before = desk.client.get("/api/stores/export", params={"id": where["table"]}).content
    desk.mark(where, "name")
    assert desk.client.get("/api/stores/export", params={"id": where["table"]}).content == before and NOTE in before.decode("utf-8-sig")


def test_a_registered_value_can_be_marked_and_returns_to_registered(desk):
    number = desk.client.post("/api/values", json={"value": NOTE, "label": "메모"}).json()["id"]
    made = desk.mark(desk.spot("shared_prefs/k.xml", NOTE), "value")
    assert made["id"] == number and made["label"] == "메모" and len(desk.shown()) == 3
    left = desk.client.delete(f"/api/values/{number}").json()["values"]
    assert [(v["value"], v["label"], v["marked"]) for v in left] == [(NOTE, "메모", False)] and desk.shown() == []


def test_marks_from_the_command_line_routes(desk):
    r = desk.client.post("/api/values", json={"value": NOTE, "marked": True}).json()
    assert next(v for v in r["values"] if v["id"] == r["id"])["marked"] and len(desk.shown()) == 3
    r = desk.client.post("/api/values/marks", json={"path": "databases/h.db", "name": "visits.bp", "label": "혈압"}).json()
    assert r["marks"][0]["count"] == 2
    for bad in ({"path": "", "name": "a"}, {"path": "a", "name": " "}, {"path": "a", "name": "b", "label": "[x]"}, {"path": "a" * 3000, "name": "b"}):
        assert desk.client.post("/api/values/marks", json=bad).status_code == 400
    assert desk.client.post("/api/values/marks", json={"path": "a", "name": "b"}, headers={"Origin": "http://evil.example"}).status_code == 403


# --- 명령줄 -----------------------------------------------------------------------------------

def said(capsys) -> str:
    done = capsys.readouterr()
    return " ".join((done.out + done.err).split())


def test_marks_from_the_command_line(tmp_path, monkeypatch, capsys):
    project = tmp_path / cli.DEFAULT_PROJECT_FILE
    project.write_text(yaml.safe_dump({"target": {"name": "시험", "platform": "android", "package": PKG}, "server": {"port": _free_port()}}, allow_unicode=True), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "_probe_project_server", lambda url, local: False)          # 이 PC 에서 돌고 있는 서버에 요청하지 않는다
    assert main(["values", "mark", "--path", "databases/h.db", "--name", "visits.[bp]", "--label", "혈압"]) == 0
    text = said(capsys)
    assert "databases/h.db 의 visits.[bp]" in text and "다음에 서버를 켜고 점검하면 적용" in text
    typed(monkeypatch, NOTE + "\n")
    assert main(["values", "add", "-", "--mark"]) == 0
    text = said(capsys)
    assert "민감 표시" in text and NOTE not in text          # 입력한 값은 다시 표시하지 않는다
    typed(monkeypatch, "138\n")
    assert main(["values", "add", "-", "--mark"]) == 1 and "이름으로 표시" in said(capsys)
    assert main(["values"]) == 0          # 하위 명령이 없으면 목록
    text = said(capsys)
    assert NOTE in text and "visits.[bp]" in text and "혈압" in text and "이름으로 한 민감 표시 1개" in text
    assert main(["values", "list", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [(v["value"], v["marked"]) for v in data["values"]] == [(NOTE, True)] and [(m["path"], m["name"], m["label"]) for m in data["marks"]] == [("databases/h.db", "visits.[bp]", "혈압")]
    assert main(["values", "remove", data["marks"][0]["id"], data["values"][0]["id"]]) == 0 and "등록은 유지" not in said(capsys)
    typed(monkeypatch, NOTE + "\n")
    assert main(["values", "add", "-", "--label", "메모", "--json"]) == 0
    number = json.loads(capsys.readouterr().out)["id"]
    typed(monkeypatch, NOTE + "\n")
    assert main(["values", "add", "-", "--mark", "--json"]) == 0 and json.loads(capsys.readouterr().out)["label"] == "메모"
    assert main(["values", "remove", number]) == 0 and "등록은 유지" in said(capsys)
    assert main(["values", "remove", number]) == 0 and "등록은 유지" not in said(capsys) and main(["values", "remove", number]) == 1
    assert main(["values", "mark", "--path", "a", "--name", "b", "--demo", "android"]) == 1 and "시뮬레이션" in said(capsys)


def test_marks_from_the_command_line_reach_the_running_server(tmp_path, monkeypatch, capsys):
    with Desk(tmp_path, {"shared_prefs/k.xml": prefs(memo=NOTE, bp=PRESSURE)}) as desk:
        desk.read()
        monkeypatch.setattr(cli, "_request", lambda server, method, path, **kw: desk.client.request(method, path, **kw))
        monkeypatch.setattr(cli, "_get_json", lambda server, path, **kw: desk.get(path))
        assert main(["values", "mark", "--path", "shared_prefs/k.xml", "--name", "bp", "--server", "http://desk"]) == 0
        assert "지금 저장된 값 1개" in said(capsys) and desk.shown() == [("shared_prefs/k.xml", PRESSURE)]
        assert main(["values", "mark", "--path", "shared_prefs/k.xml", "--name", "bpm", "--server", "http://desk"]) == 0 and "이 경로와 이름의 값 없음" in said(capsys)
        typed(monkeypatch, NOTE + "\n")
        assert main(["values", "add", "-", "--mark", "--server", "http://desk"]) == 0 and len(desk.shown()) == 2
        said(capsys)
        assert main(["values", "list", "--server", "http://desk"]) == 0
        text = said(capsys)
        assert "1개" in text and "bpm" in text and NOTE in text


# --- 덤프, iOS, 시뮬레이션 ----------------------------------------------------------------------

def test_marks_on_an_android_dump(tmp_path):
    make_dump(tmp_path, "20261228-120000_files", {"data/databases/h.db": HEALTH, "data/shared_prefs/k.xml": prefs(memo=NOTE)})
    with Desk(tmp_path, {}, device=False) as desk:
        desk.read()
        desk.mark(desk.spot("databases/h.db", PRESSURE, "visits"), "name")
        desk.mark(desk.spot("shared_prefs/k.xml", NOTE), "value")
        assert set(desk.shown()) == {("databases/h.db", PRESSURE), ("databases/h.db", "121"), ("databases/h.db", NOTE), ("shared_prefs/k.xml", NOTE)}


def test_marks_on_ios_files_and_keychain(tmp_path):
    """iOS 점검은 저장한 덤프를 읽는다. Keychain 은 접근 가능 시점과 관계없이 표시한 값을 센다."""
    items = [{"class": "일반 비밀번호", "service": "health", "account": "memo", "accessible": "WhenUnlockedThisDeviceOnly", "value": NOTE, "value_base64": False, "synchronizable": False}]
    make_dump(tmp_path, "20261228-120000_files", {"container/Documents/h.sqlite": HEALTH, "container/Library/Preferences/p.plist": plistlib.dumps({"bp": 138, "theme": "dark"})}, platform="ios")
    make_dump(tmp_path, "20261228-120100_keychain", {"keychain.json": json.dumps(items, ensure_ascii=False).encode()}, platform="ios")
    with Desk(tmp_path, {}, platform="ios", device=False) as desk:
        desk.read()
        desk.client.post("/api/items/S-01/run")
        desk.until(lambda: desk.verdict())
        assert desk.verdict() != "fail"
        evidence = lambda: desk.engine.states["S-01"].results["ios.storage_scan"]["evidence"]
        for path, value, table, scope, place in (("Library/Preferences/p.plist", "138", "", "name", "p.plist: bp"), ("Documents/h.sqlite", PRESSURE, "visits", "name", "h.sqlite: visits.bp"), ("keychain.json", NOTE, "", "name", "keychain.json: "), ("keychain.json", NOTE, "", "value", "keychain.json: ")):
            made = desk.mark(desk.spot(path, value, table), scope)
            desk.until(lambda: desk.verdict() == "fail")
            assert any(known.BY_TESTER in line and place in line and value in line for line in evidence()), (path, scope, evidence())
            desk.client.delete(f"/api/values/{made['id']}")
            desk.until(lambda: desk.verdict() != "fail")


@pytest.mark.parametrize("platform, path, value", [("android", "databases/app.db", "demo_user"), ("ios", "Library/Application Support/DemoApp.sqlite", "alice.kim@demo.test")])
def test_marks_in_the_simulation_stay_in_memory(tmp_path, platform, path, value):
    with Desk(tmp_path, {}, platform=platform, device="demo") as desk:
        desk.read()
        made = desk.mark(desk.spot(path, value), "value")
        assert (path, value) in desk.shown() and desk.at(desk.spot(path, value))["mark"]["id"] == made["id"]
        named = desk.mark(desk.spot(path, value), "name")
        assert desk.get("/api/values")["marks"][0]["count"] >= 1
        desk.client.delete(f"/api/values/{made['id']}")
        desk.client.delete(f"/api/values/{named['id']}")
        assert desk.shown() == []
    assert desk.keeper.book.path is None and not list(tmp_path.rglob(known.VALUES_FILE))
