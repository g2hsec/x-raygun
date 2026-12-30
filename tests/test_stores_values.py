"""저장소의 모든 값을 이은 목록 (GET /api/stores/values, StoreService.values).

기기는 시뮬레이션 adb 와 가상 파일 시스템으로 대신한다. 값은 모두 지어낸 것이다.
"""
from __future__ import annotations

import json
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    sys.path.insert(0, str(ROOT))

from tests.test_stores_service import Phone, make, one, prefs, read, store  # noqa: E402
from xraygun.stores import service as service_module  # noqa: E402
from xraygun.stores.service import StoreError  # noqa: E402


def database(tmp_path: Path, script: str, name: str = "made.db") -> bytes:
    path = tmp_path / name
    path.unlink(missing_ok=True)
    with closing(sqlite3.connect(path)) as conn:
        conn.executescript(script)
        conn.commit()
    return path.read_bytes()


def shown(page: dict) -> list[str]:
    return [f"{r['store']} {r['name']}" for r in page["rows"]]


async def test_every_store_in_one_list(tmp_path):
    """키·값 저장소는 이름마다 한 줄, DB 는 행마다 한 줄이고, 저장소 목록의 순서이며 로그가 맨 뒤다."""
    service = make(tmp_path, Phone())
    view = await read(service)
    page = await service.values()
    assert set(page) == {"total", "offset", "limit", "rev", "note", "rows"} and page["limit"] == 200 and page["note"] == ""
    assert page["total"] == len(page["rows"]) == sum(s["rows"] for s in view["stores"])
    order = [s["id"] for s in view["stores"] if s["kind"] != "log"] + [s["id"] for s in view["stores"] if s["kind"] == "log"]
    places = [order.index(r["store"]) for r in page["rows"]]
    assert places == sorted(places) and page["rows"][-1]["store"] == "log"

    token = page["rows"][0]
    assert {k: token[k] for k in ("store", "store_name", "file", "path", "table", "name")} == {
        "store": "prefs", "store_name": "SharedPreferences", "file": "auth.xml", "path": "shared_prefs/auth.xml", "table": "", "name": "auth_token"}
    (cell,) = token["cells"]
    assert cell["n"] == "값" and cell["v"].startswith("eyJ") and cell["x"] is True and cell["t"] == "토큰" and cell["cut"] is False
    user = next(r for r in page["rows"] if r["name"] == "users 1행")
    assert [c["n"] for c in user["cells"]] == ["id", "username", "password", "card_number"] and user["cells"][2]["v"] == "P@ssw0rd!"
    for row in page["rows"]:                                # 주소로 그 값을 열 수 있다
        cell = await service.cell(row["ref"]["table"], row["ref"]["row"], row["ref"]["col"])
        assert cell["path"] == row["path"] and cell["value"] in [c["v"] for c in row["cells"]]


async def test_pages_join_without_gaps(tmp_path):
    service = make(tmp_path, Phone())
    await read(service)
    whole = await service.values(limit=1000)
    pieces = [r for at in range(0, whole["total"], 4) for r in (await service.values(offset=at, limit=4))["rows"]]
    assert pieces == whole["rows"]
    beyond = await service.values(offset=5000)
    assert beyond["total"] == whole["total"] and beyond["rows"] == []
    small = await service.values(offset=-3, limit=0)
    assert (small["offset"], small["limit"], len(small["rows"])) == (0, 1, 1)
    assert (await service.values(limit=10**9))["limit"] == service_module.PAGE


async def test_filters(tmp_path):
    """q 는 이름(키, 표, 열)과 값에서 찾고, marked 는 강조한 값이 있는 줄만 남긴다."""
    adb = Phone()
    adb.put("shared_prefs/memo.xml", prefs(note="강남역 3번 출구", string="빈칸"))
    service = make(tmp_path, adb)
    await read(service)
    assert shown(await service.values(q="  AUTH_token ")) == ["prefs auth_token", "db sessions 1행", "db sessions 2행"]
    assert shown(await service.values(q="강남역")) == ["prefs note"]
    assert shown(await service.values(q="users")) == ["db users 1행", "db users 2행"]
    assert shown(await service.values(q="p@ssw0rd!")) == ["prefs user_pw", "db users 1행"]
    assert shown(await service.values(q="string")) == ["prefs string"]           # 형식 열의 글(string)은 값이 아니다
    marked = await service.values(marked=True)
    assert marked["total"] == len(marked["rows"]) and all(any(c["x"] for c in r["cells"]) for r in marked["rows"])
    assert shown(await service.values(marked=True, q="demo_user")) == ["db users 1행"]
    assert {r["store"] for r in (await service.values(store="db"))["rows"]} == {"db"}
    with pytest.raises(StoreError) as refused:
        await service.values(store="없음")
    assert refused.value.status_code == 400


async def test_first_highlighted_cell_is_the_address_of_a_record(tmp_path):
    service = make(tmp_path, Phone())
    await read(service)
    user = next(r for r in (await service.values(store="db"))["rows"] if r["name"] == "users 1행")
    assert user["cells"][user["ref"]["col"]]["n"] == "password"


async def test_named_columns_of_the_app_are_not_taken_for_keys(tmp_path):
    """앱이 정한 열 이름이 `이름`이나 name 이어도 DB 와 JSON 목록은 행 하나가 한 줄이다."""
    adb = Phone()
    adb.put("databases/crm.db", database(tmp_path, "CREATE TABLE person(이름 TEXT, 메모 TEXT); INSERT INTO person VALUES('서하늘', '단골');"
                                                   "CREATE TABLE pet(name TEXT, kind TEXT); INSERT INTO pet VALUES('콩이', 'dog');"))
    adb.put("files/list.json", json.dumps([{"이름": "윤가람", "등급": "A"}, {"이름": "한누리", "등급": "B"}], ensure_ascii=False).encode())
    service = make(tmp_path, adb)
    await read(service)
    rows = {r["name"]: [(c["n"], c["v"]) for c in r["cells"]] for r in (await service.values())["rows"] if r["path"] in ("databases/crm.db", "files/list.json")}
    assert rows["person 1행"] == [("이름", "서하늘"), ("메모", "단골")] and rows["pet 1행"] == [("name", "콩이"), ("kind", "dog")]
    assert sorted(v[0][1] for v in rows.values()) == ["서하늘", "윤가람", "콩이", "한누리"]


async def test_a_key_that_is_itself_a_value_is_not_hidden(tmp_path):
    adb = Phone()
    adb.put("shared_prefs/seen.xml", b"<map><boolean name=\"seen_haneul.seo@example.org\" value=\"true\" /></map>")
    service = make(tmp_path, adb)
    await read(service)
    (row,) = (await service.values(q="haneul"))["rows"]
    assert [(c["n"], c["x"]) for c in row["cells"]] == [("이름", True), ("값", False)]


async def test_long_values_are_cut_and_files_without_values_are_only_counted(tmp_path):
    adb = Phone()
    adb.put("files/note.json", json.dumps({"body": "가" * 5000}, ensure_ascii=False).encode())
    adb.put("cache/photo.png", b"\x89PNG\r\n\x1a\n" + b"\0" * 3000)
    service = make(tmp_path, adb)
    await read(service)
    page = await service.values()
    (cell,) = next(r for r in page["rows"] if r["name"] == "body")["cells"]
    assert cell["cut"] is True and len(cell["v"]) == service_module.CELL_CHARS
    assert not [r for r in page["rows"] if r["path"] == "cache/photo.png"] and page["note"] == "값을 읽지 못한 파일 1개는 목록에 없음"


async def test_rows_left_out_of_a_large_table_are_told(tmp_path):
    adb = Phone()
    adb.put("databases/big.db", database(tmp_path, "CREATE TABLE seen(n INTEGER PRIMARY KEY, what TEXT);"
                                                   "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<5200) INSERT INTO seen SELECT x, 'item' FROM c;"))
    service = make(tmp_path, adb)
    await read(service)
    page = await service.values(store="db", q="item")
    assert page["total"] == 5000 and page["note"] == "큰 표에서 싣지 않은 행 200개"


async def test_before_the_first_read_and_without_a_device(tmp_path):
    adb = Phone()
    service = make(tmp_path, adb)
    assert await service.values() == {"total": 0, "offset": 0, "limit": 200, "rev": 0, "note": service_module.NOT_READ, "rows": []}
    adb.online = False
    await read(service)
    page = await service.values()
    assert page["total"] == 0 and page["note"] == service_module.NOT_READ


async def test_tables_dropped_from_memory_come_back_and_a_lost_file_is_named(tmp_path, monkeypatch):
    adb = Phone()
    for n in range(4):
        adb.put(f"files/many{n}.json", json.dumps({f"k{n}_{i}": "나" * 200 for i in range(60)}, ensure_ascii=False).encode())
    service = make(tmp_path, adb)
    view = await read(service)
    monkeypatch.setattr(service_module, "MEMORY_LIMIT", 30_000)
    service._trim()
    assert sum(f.parsed is None for f in service._files.values()) >= 3
    page = await service.values(limit=1000)
    assert page["total"] == len(page["rows"]) == sum(s["rows"] for s in view["stores"]) and page["note"] == ""
    adb.read()
    assert (await service.values(q="k0_1", limit=1000))["total"] == 11
    first = len(adb.read())
    await service.values(q="k0_1", limit=1000)              # 같은 글로 쪽을 넘길 때는 모두 다시 읽지 않는다
    assert len(adb.read()) < first

    adb.online = False
    lost = await service.values(limit=1000)
    assert lost["total"] == page["total"] and len(lost["rows"]) < page["total"] and lost["note"].startswith("다시 읽지 못한 파일")


async def test_list_follows_a_changed_file(tmp_path):
    """같은 글로 찾는 동안 파일이 바뀌면 그 표만 다시 찾는다."""
    adb = Phone()
    adb.put("shared_prefs/memo.xml", prefs(a="바다"))
    service = make(tmp_path, adb)
    await read(service)
    assert shown(await service.values(q="바다")) == ["prefs a"]
    adb.put("shared_prefs/memo.xml", prefs(a="산", b="바다", c="바다로"), when=1_799_000_100)
    await read(service)
    assert shown(await service.values(q="바다")) == ["prefs b", "prefs c"]
    adb.drop("shared_prefs/memo.xml")
    await read(service)
    assert (await service.values(q="바다"))["rows"] == []


async def test_five_thousand_tables_stay_quick(tmp_path):
    """표가 5,000개여도 쪽 하나는 그 쪽의 표만 연다."""
    service = make(tmp_path, Phone())
    await read(service)
    base = service._files["shared_prefs/auth.xml"]
    for n in range(5000):
        path = f"shared_prefs/made{n:04}.xml"
        service._put(service._build(path, "prefs", 1, 1, "v", base.parsed, "", base.source, None))
    began = time.perf_counter()
    page = await service.values(offset=9000, limit=200)
    assert page["total"] >= 15_000 and len(page["rows"]) == 200
    assert (await service.values(marked=True, limit=5))["total"] >= 10_000
    assert (await service.values(q="user_pw", offset=4000))["total"] == 5001
    assert time.perf_counter() - began < 5.0


async def test_ios_and_dump_sources(tmp_path):
    service = make(tmp_path, platform="ios", device="demo")
    view = await read(service)
    page = await service.values(limit=1000)
    assert page["total"] == len(page["rows"]) > 0
    assert {r["store"] for r in page["rows"]} == {s["id"] for s in view["stores"] if s["rows"]}
    item = next(r for r in page["rows"] if r["store"] == "kc")
    assert item["name"] and "값" in [c["n"] for c in item["cells"]]
    assert one(view, "keychain.json")["rows"] == sum(r["store"] == "kc" for r in page["rows"]) and store(view, "kc")["rows"]
