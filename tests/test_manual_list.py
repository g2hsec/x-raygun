"""수동 점검표와 '찾았으나 나오지 않은 것': 항목은 결과와 점검표 가운데 한 곳에만 있고 어느 쪽에서도 빠지지 않는다. 나온 것이 없는 검색은 근거로 보이지 않는다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import asyncio
import itertools
from collections import Counter
import json
import re

import pytest
import yaml

from scripts.export_checklist import render as render_checklist
from scripts.validate_checklist import validate
from tests.test_core_report import checked, report_item, report_snapshot, section, stored
from tests.test_ios_checks import clean_binary, make_clean_app, target_for
from tests.test_unproven_static import APP, PKG, app_classes, write_tree
from tests.test_unproven_static import run as run_check
from xraygun import findings
from xraygun.checklist import Checklist, ChecklistError, load_checklist, resolve_checklist_path
from xraygun.checks.base import REGISTRY, CheckInfo, failed, passed, review, searched
from xraygun.checks.source_grep import clear_file_cache
from xraygun.engine import Engine
from xraygun.models import CheckItem, CheckSpec, ItemState, Status, Target
from xraygun.report import render_markdown, report_dict

BUILTIN = resolve_checklist_path("mobile_masvs_ko")
# 확실한 근거로 판정할 수 있어 결과에 바로 나오는 항목. 나머지는 모두 수동 점검표에 둔다
JUDGED = """STORAGE-01 STORAGE-02 STORAGE-03 STORAGE-05 STORAGE-06 STORAGE-07 STORAGE-08 CRYPTO-01 AUTH-01
NETWORK-01 NETWORK-02 NETWORK-03 NETWORK-04 NETWORK-05 NETWORK-06 PLATFORM-03 PLATFORM-05 PLATFORM-06 PLATFORM-09 PLATFORM-11 PLATFORM-12 PLATFORM-13
CODE-02 CODE-03 CODE-05 CODE-06 CODE-11 RESILIENCE-11 RESILIENCE-13 RESILIENCE-15 RESILIENCE-16 RESILIENCE-17
PRIVACY-10""".split()
MANUAL_LIST = [i.id for i in load_checklist(BUILTIN).items if i.id not in JUDGED]
SEEN = '민감 키: shared_prefs/auth.xml: <string name="user_pw">P@ssw0rd!</string>'
CODE = '[키 상수] com/demo/A.java:15: private static final String DES_KEY = "12345678";'
OUTCOMES = {
    "nothing": lambda: review("흔적 없음 → 직접 확인", ["점검 파일 3개"]),
    "hint": lambda: review("키 상수 → 확인", [CODE], counts={"키 상수": 1}),
    "fail": lambda: failed("키 상수 → 노출", [CODE], counts={"키 상수": 1}),
    "good": lambda: passed("보호 설정 확인 → 기준 충족"),
    "empty": lambda: review("패턴 없음 → 직접 확인", ["점검 파일 3개"], counts={}),
}
NOW = {"outcome": "nothing"}


@searched
def _turn(ctx, params):
    """소스 검색 대신 NOW 의 결과를 돌려준다."""
    if NOW["outcome"] == "error":
        raise RuntimeError("시험용 예외")
    return OUTCOMES[NOW["outcome"]]()


@pytest.fixture(autouse=True)
def _reset():
    clear_file_cache()
    NOW["outcome"] = "nothing"
    yield
    clear_file_cache()


@pytest.fixture
def turn(monkeypatch):
    """source.grep 이 NOW 의 결과를 내게 한다."""
    monkeypatch.setitem(REGISTRY, "source.grep", CheckInfo("source.grep", _turn))


def checklist(*items: CheckItem) -> Checklist:
    return Checklist(name="시험", version="1", groups=[{"id": g, "title": g} for g in dict.fromkeys(i.group for i in items)], items=list(items))


def two_items(**kw) -> Checklist:
    """같은 점검을 하는 두 항목. 하나만 수동 점검표에 둔다."""
    return checklist(CheckItem(id="A-01", group="A", title="점검표 항목", checks=[CheckSpec("source.grep", {"mode": "match_is_fail"})], manual_list=True, **kw),
                     CheckItem(id="A-02", group="A", title="일반 항목", checks=[CheckSpec("source.grep", {"mode": "match_is_fail"})], **kw))


def many(count: int = 64) -> Checklist:
    """기본 체크리스트에서 count 개를 수동 점검표에 둔 것. 화면과 수가 파일에 표시된 개수와 상관없이 맞는지 볼 때 쓴다."""
    out = load_checklist(BUILTIN)
    for n, item in enumerate(sorted(out.items, key=lambda i: not i.manual_list)):
        item.manual_list = n < count
    assert sum(i.manual_list for i in out.items) == count < len(out.items)
    return out


def scenario(items: Checklist, steps, platform: str = "android"):
    async def main():
        engine = Engine(items, Target(platform=platform, device="demo"), run_on_start=False)
        await engine.start()
        try:
            return await steps(engine)
        finally:
            await engine.stop()
    return asyncio.run(main())


def filled(count: int = 64, platform: str = "android") -> dict:
    """항목 count 개를 점검표에 두고 판정을 고루 채운 스냅샷. 점검표의 항목은 단서 있음, 단서 없음, 미점검, 양호, 취약이 돌아가며 나온다."""
    async def steps(engine: Engine):
        def found(n: int) -> dict:
            return {"adb.prefs_plaintext": {"status": "review", "summary": "", "evidence": [f'민감 키: shared_prefs/a{k}.xml: <string name="user_pw">Pw-{k:03d}!</string>' for k in range(n)], "data": {}}}
        given = itertools.cycle([("review", 2), ("review", 0), ("pending", 0), ("review", 1), ("pass", 0), ("fail", 1), ("na", 0), ("pass", 1)])
        for item in engine.items.values():
            if not item.platform or platform in item.platform:
                state, (status, n) = engine.states[item.id], next(given)
                state.status, state.results = Status(status), found(n)
        return json.loads(json.dumps(engine.snapshot(), default=str))
    return scenario(many(count), steps, platform)


def lanes(engine: Engine) -> dict[str, str]:
    return {iid: engine.item_payload(iid)["lane"] for iid in engine.items}


def assert_nothing_is_lost(snapshot: dict) -> None:
    """결과의 수와 점검표의 수를 더하면 전체이다: 항목의 lane, 전체 요약, 분류별 요약이 서로 맞는다."""
    summary, items = snapshot["summary"], snapshot["items"]
    result, manual = ([i for i in items if i["lane"] == lane] for lane in ("result", "manual"))
    assert len(result) + len(manual) == len(items) == summary["total"] == sum(summary["counts"].values())
    shown, listed = summary["results"], summary["manual_list"]
    tally = lambda rows: {s.value: sum(i["state"]["status"] == s.value for i in rows) for s in Status}
    assert shown["counts"] == tally(result) and shown["total"] == len(result) and summary["counts"] == tally(items)
    assert shown["applicable"] == len(result) - shown["counts"]["na"] and shown["done"] == shown["counts"]["pass"] + shown["counts"]["fail"]
    done = tally(manual)
    assert listed == {"total": len(manual), "left": len(manual) - done["pass"] - done["na"], "pass": done["pass"], "na": done["na"]}
    assert done["fail"] == done["error"] == 0
    for group in summary["groups"]:
        here = [i for i in result if i["group"] == group["id"]]
        assert group["results"]["counts"] == tally(here) and group["results"]["total"] == len(here)
        assert group["counts"] == tally([i for i in items if i["group"] == group["id"]])
    assert summary["review_suspect"] == sum(i["suspect"] for i in result) and summary["review_manual"] == shown["counts"]["review"] - summary["review_suspect"] >= 0


# ---------------------------------------------------------------------------- 체크리스트의 표시
def test_builtin_checklist_marks_the_agreed_items():
    items = load_checklist(BUILTIN).items
    assert [i.id for i in items if not i.manual_list] == JUDGED and len(JUDGED) == 33 and len(items) == 98


def test_loader_and_validator_accept_only_a_boolean(tmp_path):
    def load(value: str) -> bool:
        path = tmp_path / "own.yaml"
        path.write_text(f"name: 시험\nitems:\n  - id: A-01\n    title: 항목\n{value}", encoding="utf-8")
        return load_checklist(path).items[0].manual_list

    assert load("    manual_list: true\n") is True and load("    manual_list: false\n") is False and load("") is False
    for wrong in ("'true'", "1", "예", "[]", "null"):
        with pytest.raises(ChecklistError, match="A-01: manual_list"):
            load(f"    manual_list: {wrong}\n")
    data = yaml.safe_load(BUILTIN.read_text(encoding="utf-8"))
    item = next(i for i in data["items"] if i["id"] == "CRYPTO-03")
    assert validate(data, part=False) == []
    item["manual_list"] = "true"
    assert validate(data, part=False) == ["CRYPTO-03: manual_list 값 오류: 'true' (true 또는 false)"]


def test_checklist_document_lists_the_items():
    data = yaml.safe_load(BUILTIN.read_text(encoding="utf-8"))
    row = next(line for line in render_checklist(data, "x").splitlines() if line.startswith("| 수동 점검표 |"))
    assert row.startswith("| 수동 점검표 | 65개: ") and set(re.findall(r"[A-Z]+-\d\d", row)) == set(MANUAL_LIST)
    for item in data["items"]:
        item.pop("manual_list", None)
    assert "| 수동 점검표 | 없음 |" in render_checklist(data, "x")


# ---------------------------------------------------------------------------- 보이는 곳
@pytest.mark.parametrize("status", [s.value for s in Status])
@pytest.mark.parametrize("evidence", [[], [SEEN]], ids=["none", "seen"])
def test_lane_of_every_status(status, evidence):
    """점검표의 항목은 취약이나 오류일 때만 결과에 나온다. 자동으로 찾은 단서가 있어도 확인하기 전에는 점검표에 남는다."""
    state = ItemState(status=Status(status), results={"adb.prefs_plaintext": {"status": "review", "summary": "", "evidence": evidence, "data": {}}})
    one = CheckItem(id="A-01", group="A", title="항목", checks=[CheckSpec("adb.prefs_plaintext")], manual_list=True)
    assert findings.lane(one, state) == ("result" if status in ("fail", "error") else "manual")
    assert findings.leads(one, state) == len(evidence) and findings.suspect(one, state) is (status == "review" and bool(evidence))
    one.manual_list = False
    assert findings.lane(one, state) == "result"


def test_split_keeps_every_item():
    pairs = [(lane, s.value) for lane, s in itertools.product(("result", "manual"), Status)] * 3
    out = findings.split(pairs)
    assert out["results"]["total"] + out["manual_list"]["total"] == len(pairs)
    assert out["manual_list"]["left"] + out["manual_list"]["pass"] + out["manual_list"]["na"] == out["manual_list"]["total"]
    assert out["results"]["total"] == out["results"]["applicable"] + out["results"]["counts"]["na"]


def test_item_moves_to_the_results_with_a_verdict_and_back(turn):
    async def steps(engine: Engine):
        seen = []
        queue = engine.subscribe()
        for outcome in ("nothing", "hint", "nothing", "fail", "empty", "error", "good", "nothing"):
            NOW["outcome"] = outcome
            while not queue.empty():
                queue.get_nowait()
            await engine.run_item("A-01", by="request")
            event = [e for e in iter(lambda: None if queue.empty() else queue.get_nowait(), None) if e["type"] == "item"][-1]
            seen.append((outcome, event["item"]["lane"], event["item"]["state"]["status"], event["item"]["finding_count"],
                         event["summary"]["manual_list"]["total"], event["summary"]["results"]["total"]))
            assert_nothing_is_lost(engine.snapshot())
        return seen

    assert scenario(two_items(), steps) == [
        ("nothing", "manual", "review", 0, 1, 1), ("hint", "manual", "review", 1, 1, 1), ("nothing", "manual", "review", 0, 1, 1), ("fail", "result", "fail", 1, 0, 2),
        ("empty", "manual", "review", 0, 1, 1), ("error", "result", "error", 0, 0, 2), ("good", "manual", "pass", 0, 1, 1), ("nothing", "manual", "review", 0, 1, 1)]


def test_leads_stay_in_the_checklist_and_can_be_opened(turn):
    """단서가 나온 항목: 점검표에 남고, 개수와 근거 행이 함께 나오며, 결과의 의심 근거 수에는 들어가지 않는다."""
    async def steps(engine: Engine):
        NOW["outcome"] = "hint"
        for iid in engine.items:
            await engine.run_item(iid, by="request")
        assert_nothing_is_lost(engine.snapshot())
        return engine.item_detail("A-01"), engine.item_detail("A-02"), engine.summary()

    listed, plain, summary = scenario(two_items(), steps)
    assert (listed["lane"], plain["lane"]) == ("manual", "result") and listed["suspect"] is plain["suspect"] is True
    assert listed["finding_count"] == plain["finding_count"] == len(listed["findings"]) == 1 and listed["findings"] == plain["findings"]
    assert "12345678" in str(listed["findings"][0])
    assert (summary["review_suspect"], summary["review_manual"], summary["results"]["counts"]["review"], summary["manual_list"]["left"]) == (1, 0, 1, 1)


def test_tester_verdicts_stay_visible(turn):
    async def steps(engine: Engine):
        await engine.run_item("A-01", by="request")
        out = {}
        for verdict in ("pass", "na", "review", "fail", "pending"):
            await engine.set_status("A-01", verdict, "직접 확인", by="assessor")
            engine.states["A-01"].pinned = [{"kind": "flow", "ref": "f-1", "label": "GET /", "note": "", "ts": ""}]
            snapshot = engine.snapshot()
            assert_nothing_is_lost(snapshot)
            out[verdict] = (snapshot["items"][0]["lane"], snapshot["summary"]["manual_list"]["left"])
        NOW["outcome"] = "fail"                                    # 도구가 취약으로 보아도 점검자의 양호는 점검표에서 끝난 항목이다
        await engine.run_item("A-01", by="request")
        await engine.set_status("A-01", "pass", by="assessor")
        assert_nothing_is_lost(engine.snapshot())
        return out, lanes(engine)

    out, last = scenario(two_items(), steps)
    assert out == {"pass": ("manual", 0), "na": ("manual", 0), "review": ("manual", 1), "fail": ("result", 0), "pending": ("manual", 1)}
    assert last == {"A-01": "manual", "A-02": "result"}


def test_items_of_the_other_platform_and_running_items_are_counted():
    async def steps(engine: Engine):
        assert engine.summary()["manual_list"] == {"total": 1, "left": 0, "pass": 0, "na": 1}
        assert_nothing_is_lost(engine.snapshot())
    scenario(two_items(platform=["ios"]), steps)

    async def running(engine: Engine):
        for state in engine.states.values():
            state.status = Status.RUNNING
        assert engine.summary()["manual_list"]["left"] == 1 and engine.summary()["results"]["counts"]["running"] == 1
        assert_nothing_is_lost(engine.snapshot())
    scenario(two_items(), running)


@pytest.mark.parametrize("platform", ["android", "ios"])
@pytest.mark.parametrize("source", [lambda: load_checklist(BUILTIN), many], ids=["builtin", "64"])
def test_checklist_of_any_length_loses_no_item(platform, source):
    items = source()
    marked = [i.id for i in items.items if i.manual_list]

    async def steps(engine: Engine):
        snapshot = engine.snapshot()
        assert_nothing_is_lost(snapshot)
        assert [i["id"] for i in snapshot["items"] if i["lane"] == "manual"] == marked
        given = dict(zip(marked, itertools.cycle(("pass", "na", "fail", "review"))))
        for iid, verdict in given.items():
            await engine.set_status(iid, verdict, by="assessor")
        assert_nothing_is_lost(engine.snapshot())
        n = Counter(given.values())
        assert engine.summary()["manual_list"] == {"total": len(marked) - n["fail"], "left": n["review"], "pass": n["pass"], "na": n["na"]}
    scenario(items, steps, platform)


@pytest.mark.parametrize("platform", ["android", "ios"])
def test_checks_of_the_other_platform_are_not_listed(platform):
    """이 플랫폼에서 실행하지 않는 점검은 항목의 점검 목록에 나오지 않는다 (CRYPTO-03 은 두 플랫폼의 점검을 모두 적은 항목)."""
    eng = Engine(load_checklist(BUILTIN), Target(platform=platform, package=PKG))
    listed = {spec["name"] for iid in eng.items for spec in eng.item_payload(iid)["checks"]}
    assert listed and all(platform in REGISTRY[name].platforms for name in listed)
    assert ("ios.binary_strings" in {spec["name"] for spec in eng.item_payload("CRYPTO-03")["checks"]}) is (platform == "ios")
    assert "source.grep" in {spec["name"] for spec in eng.item_payload("CRYPTO-03")["checks"]}


def test_checks_of_the_other_platform_leave_no_trace_in_the_result(turn):
    """Android 앱의 항목에 iOS 전용 점검이 미수행으로 끼지 않고, 이전 판이 저장한 미수행 행도 다시 점검하면 없어진다."""
    item = CheckItem(id="A-01", group="A", title="하나", checks=[CheckSpec("source.grep"), CheckSpec("ios.binary_strings")])

    async def steps(engine: Engine):
        state = engine.states["A-01"]
        state.results["ios.binary_strings"] = {"check": "ios.binary_strings", "status": "skip", "summary": "iOS 대상에서만 수행", "evidence": [], "ts": "2026-01-01T00:00:00+00:00"}
        await engine.run_item("A-01")
        return list(state.results), state.auto_summary

    rows, summary = scenario(checklist(item), steps)
    assert rows == ["source.grep"] and "iOS" not in summary and "미수행" not in summary


def test_own_checklist_without_the_mark_is_all_results(tmp_path):
    path = tmp_path / "own.yaml"
    path.write_text("name: 사내\nitems:\n  - {id: A-01, title: 하나}\n  - {id: B-01, title: 둘}\n", encoding="utf-8")

    async def steps(engine: Engine):
        snapshot = engine.snapshot()
        assert_nothing_is_lost(snapshot)
        assert set(lanes(engine).values()) == {"result"} and snapshot["summary"]["manual_list"] == {"total": 0, "left": 0, "pass": 0, "na": 0}
        assert snapshot["summary"]["results"]["counts"] == snapshot["summary"]["counts"]
        assert "수동 점검표" not in render_markdown(snapshot)
    scenario(load_checklist(path), steps)


# ---------------------------------------------------------------------------- 나온 것이 없는 검색
VAULT = f'package {PKG};\nclass Vault {{ static {{ System.loadLibrary("vault"); }} native void open(); }}\n'
GREP = {"patterns": [{"regex": "MODE_WORLD_READABLE", "desc": "전역 읽기 허용"}]}


def grep(root: Path, files: dict[str, str | bytes], params: dict | None = None):
    clear_file_cache()
    return run_check("source.grep", Target(platform="android", package=PKG, source_dir=str(write_tree(root, {**app_classes(), **files}))), {**GREP, **(params or {})})


@pytest.mark.parametrize("mode", ["match_is_fail", "match_is_review", "match_is_pass"])
def test_empty_code_search_is_quiet_and_keeps_its_verdict(tmp_path, mode):
    empty = grep(tmp_path / "a", {}, {"mode": mode})
    assert empty.quiet is True and empty.status in ("pass", "review") and empty.to_dict()["quiet"] is True
    hit = grep(tmp_path / "b", {f"{APP}/Hit.java": "class Hit { int m = MODE_WORLD_READABLE; }"}, {"mode": mode})
    assert hit.quiet is False and hit.data["counts"]


@pytest.mark.parametrize("files,params,key", [
    ({"sources/okhttp3/Lib.java": "package okhttp3; class Lib { int m = MODE_WORLD_READABLE; }"}, {"mode": "match_is_pass"}, "library_hits"),
    ({f"{APP}/Note.java": "class Note {\n  // MODE_WORLD_READABLE\n}\n"}, {}, "aside_hits"),
    ({f"{APP}/Note.java": "class Note {\n  // MODE_WORLD_READABLE\n}\n"}, {"mode": "match_is_pass"}, "excluded_hits"),
    ({f"{APP}/Use.java": "class Use { void f() { openFile(mode); } }"}, {"usage_patterns": [{"regex": r"openFile\(", "desc": "파일 열기"}]}, "usage_hits"),
    ({"resources/lib/arm64-v8a/libvault.so": b"\x7fELF\0EVP_des_ecb\0", f"{APP}/Vault.java": VAULT}, {"native_patterns": [{"regex": "EVP_des_ecb", "desc": "DES"}]}, "native_hits"),
    ({f"{APP}/Vault.java": VAULT, "cpp/vault.c": "void f(void) { EVP_des_ecb(); }"}, {"native_patterns": [{"regex": "EVP_des_ecb", "desc": "DES"}]}, "native_hits"),
], ids=["library", "comment", "comment-pass", "usage", "native", "c-source"])
def test_search_that_found_a_place_to_look_at_is_not_quiet(tmp_path, files, params, key):
    result = grep(tmp_path, files, params)
    assert result.data.get(key) and result.quiet is False, (result.status, result.summary, result.data)


def test_absence_that_is_the_weakness_and_errors_are_not_quiet(tmp_path):
    missing = grep(tmp_path / "a", {}, {"mode": "match_is_pass", "absent_status": "fail", "absent_summary": "구현 없음 → 취약"})
    assert missing.status == "fail" and missing.quiet is False
    wrong = grep(tmp_path / "b", {}, {"patterns": [{"regex": "(", "desc": "잘못된 식"}]})
    assert wrong.status == "error" and wrong.quiet is False
    nothing = run_check("source.grep", Target(platform="android", package=PKG), GREP)
    assert nothing.status == "skip" and nothing.quiet is False


def test_empty_name_search_of_an_ios_app_is_quiet(tmp_path):
    def names(root: Path, body: bytes | None = None, **params):
        return run_check("ios.binary_strings", target_for(make_clean_app(root, binary=body) if body else make_clean_app(root), root),
                         {"mode": "match_is_fail", "patterns": [{"regex": "WeakThing", "desc": "약한 기능"}], **params})

    assert names(tmp_path / "a").quiet is True
    assert names(tmp_path / "b", clean_binary(extra_strings=["WeakThing"])).quiet is False
    linked = names(tmp_path / "c", clean_binary(dylibs=("/usr/lib/libSystem.B.dylib", "/System/Library/Frameworks/WebKit.framework/WebKit")), linked_frameworks=["WebKit"])
    assert linked.data["linked"] == 1 and linked.status == "review" and linked.quiet is False


def test_empty_secret_scan_is_quiet_unless_something_is_left_to_open(tmp_path):
    def scan(root: Path, files: dict[str, str | bytes]):
        return run_check("secrets.scan", Target(platform="android", package=PKG, source_dir=str(write_tree(root, {**app_classes(), **files}))))

    assert scan(tmp_path / "a", {}).quiet is True
    store = scan(tmp_path / "b", {"assets/client.p12": b"\x30\x82\x01\x00" + bytes(range(200))})
    assert store.data["containers"] and store.quiet is False
    secret = scan(tmp_path / "c", {f"{APP}/Key.java": 'class Key { String password = "Zx9TfQ2pL7mN4vB8"; }'})
    assert (secret.data["counts"] or secret.data["candidates"]) and secret.quiet is False


def test_quiet_result_is_no_finding_no_note_and_no_evidence(turn):
    async def steps(engine: Engine):
        out = []
        for outcome in ("empty", "hint"):
            NOW["outcome"] = outcome
            await engine.run_item("A-02", by="request")
            out.append(engine.item_detail("A-02"))
        return out

    empty, hint = scenario(two_items(), steps)
    state = empty["state"]
    assert state["status"] == "review" and "패턴 없음 → 직접 확인" in state["note"] and state["evidence"] == []      # 판정과 이유는 그대로
    assert empty["findings"] == [] and empty["notes"] == [] and empty["suspect"] is False
    assert state["results"]["source.grep"]["quiet"] is True and state["results"]["source.grep"]["evidence"] == ["점검 파일 3개"]
    assert list(findings.quiet_rows(state)) == ["source.grep"]
    assert hint["findings"] and hint["state"]["evidence"] and hint["state"]["results"]["source.grep"]["quiet"] is False


def test_quiet_does_not_change_the_verdict_of_the_item():
    rows = lambda quiet: {"a": {"check": "a", "status": "review", "summary": "없음 → 확인", "evidence": ["점검 파일 1개"], "data": {"counts": {}}, "quiet": quiet},
                          "b": {"check": "b", "status": "pass", "summary": "설정 → 충족", "evidence": ["설정 켜짐"], "data": {}, "quiet": False}}
    marked, plain = (Engine._aggregate(rows(quiet)) for quiet in (True, False))
    assert marked[:2] == plain[:2] and marked[0] is Status.REVIEW
    assert [line for line in plain[2] if line not in marked[2]] == ["[a] 없음 → 확인 ()", "  점검 파일 1개"]


# ---------------------------------------------------------------------------- 보고서
def listed_item(id: str, status: str, results: dict | None = None, **kw) -> dict:
    return {**report_item(id, status, results, **kw), "manual_list": True}


def test_report_keeps_the_checklist_in_its_own_section():
    quiet = {"source.grep": {**checked("review", "점검 파일 9개", counts={}), "quiet": True}}
    snapshot = report_snapshot(
        listed_item("CRYPTO-06", "pass", locked=True, updated_by="assessor", note="서명 방식 SHA-256", note_manual=True), listed_item("CRYPTO-03", "review", quiet),
        listed_item("CRYPTO-09", "pending"), listed_item("AUTH-05", "na", locked=True), listed_item("AUTH-02", "fail", stored(("user_pw", "P@ssw0rd!"))),
        report_item("CODE-12", "review", quiet), report_item("CODE-10", "pass"))
    md = render_markdown(snapshot)
    first = section(md, "## 요약")
    assert "점검 항목 7개에서 수동 점검표 4개를 뺀 3개 중 이 앱에 해당하는 3개의 결과: 취약 1건(심각도 상 1), 확인필요 1건, 양호 1건." in first
    assert "수동 점검표 4개 중 2개는 점검자의 확인이 남음." in first and "| 1 | 1 | 1 | 0 | 0 | 0 | 67% (2/3) |" in first
    part = section(md, "## 수동 점검표 (4개)")
    assert "2개 확인, 2개 남음" in part
    rows = {line.split(" | ")[0].lstrip("| "): line.rsplit(" | ", 1)[1].rstrip(" |") for line in part.splitlines() if re.match(r"\| [A-Z]+-\d\d ", line)}
    assert rows == {"CRYPTO-03": "남음", "CRYPTO-09": "남음", "CRYPTO-06": "양호 (점검자)", "AUTH-05": "해당없음 (점검자)"} and list(rows)[:2] == ["CRYPTO-03", "CRYPTO-09"]
    assert "서명 방식 SHA-256" in part and "결과로 옮긴 항목 1개: AUTH-02" in part
    for title in ("## 사람이 확인할 항목", "## 양호·해당없음 항목", "## 취약점"):           # 다른 절에 되풀이하지 않는다
        assert not {"CRYPTO-03", "CRYPTO-06", "CRYPTO-09", "AUTH-05"} & set(re.findall(r"[A-Z]+-\d\d", section(md, title))), title
    assert all(f"| {i['id']} |" in section(md, "## 항목별 결과") for i in snapshot["items"])            # 전체 결과표에는 모두 있다
    assert render_markdown(snapshot, "checklist").count("\n## ") == 1


def test_report_shows_an_empty_search_only_as_a_count():
    results = {"source.grep": {**checked("review", "점검 파일 9개", counts={}), "quiet": True, "summary": "패턴 없음 → 직접 확인"}, "adb.prefs": checked("review", "설정 값")}
    snapshot = report_snapshot(report_item("CODE-12", "review", results), listed_item("CRYPTO-03", "review", {"source.grep": results["source.grep"]}))
    snapshot["items"][0]["state"]["evidence"] = ["[adb.prefs] ", "설정 값"]
    md = render_markdown(snapshot)
    assert "- 점검 행: [adb.prefs] 확인필요 / 찾았으나 나오지 않은 것 1개 (source.grep)\n" in md and "점검 파일 9개" not in md
    assert "CRYPTO-03" not in section(md, "## 항목별 판정 기록과 증적 원문")                     # 옮겨 적을 기록이 없으면 점검표의 한 줄이 전부이다
    one, two = report_dict(snapshot)["items"]
    assert (one["lane"], two["lane"]) == ("result", "manual") and one["results"]["source.grep"]["quiet"] is True


@pytest.mark.parametrize("source", [lambda: load_checklist(BUILTIN), many], ids=["builtin", "64"])
def test_report_of_an_engine_snapshot_counts_every_item(source):
    items = source()
    marked = [i.id for i in items.items if i.manual_list and (not i.platform or "android" in i.platform)]
    others = [i.id for i in items.items if i.manual_list and i.id not in marked]
    good, bad = marked[0], marked[1]

    async def steps(engine: Engine):
        await engine.set_status(good, "pass", "확인", by="assessor")
        await engine.set_status(bad, "fail", "확인", by="assessor")
        return json.loads(json.dumps(engine.snapshot(), default=str))
    snapshot = scenario(items, steps)
    md = render_markdown(snapshot)
    total, done = len(marked) + len(others) - 1, 1 + len(others)
    part = section(md, f"## 수동 점검표 ({total}개)")
    assert f"{done}개 확인, {total - done}개 남음" in part and f"결과로 옮긴 항목 1개: {bad}" in part and f"### 1. {bad} " in md
    assert set(re.findall(r"^\| ([A-Z]+-\d\d) \|", part, re.M)) == set(marked + others) - {bad}
    assert f"점검 항목 {len(items.items)}개에서 수동 점검표 {total}개를 뺀 {len(items.items) - total}개" in md


@pytest.mark.parametrize("platform", ["android", "ios"])
def test_64_items_add_up_on_every_screen_and_in_the_report(platform):
    """점검표가 전체의 3분의 2 가까이 되어도 결과와 점검표의 수를 더하면 전체이고, 단서가 있는 항목은 모두 근거와 함께 보고서에 있다."""
    snapshot = filled(platform=platform)
    assert_nothing_is_lost(snapshot)
    manual = [i for i in snapshot["items"] if i["lane"] == "manual"]
    hinted = [i["id"] for i in manual if i["finding_count"]]
    moved = sum(i["manual_list"] and i["lane"] == "result" for i in snapshot["items"])
    assert len(manual) + moved == 64 and moved > 3 and len(hinted) > 9
    part = section(render_markdown(snapshot), f"## 수동 점검표 ({len(manual)}개)")
    assert sorted(re.findall(r"^\| ([A-Z]+-\d\d) \|", part, re.M)) == sorted(i["id"] for i in manual)
    assert sorted(re.findall(r"^#### ([A-Z]+-\d\d) ", part, re.M)) == sorted(hinted) and f"### 자동으로 찾은 단서 ({len(hinted)}개 항목)" in part


def test_report_shows_the_leads_of_the_checklist():
    """단서가 있는 항목이 먼저 나오고, 개수와 근거 표가 함께 실린다. 사람이 확인할 항목과 섞이지 않는다."""
    leads = stored(("user_pw", "P@ssw0rd!"), ("auth_token", "demo-token-0001"))
    snapshot = report_snapshot(
        listed_item("CRYPTO-03", "review"), listed_item("CRYPTO-09", "review", leads), listed_item("AUTH-05", "pass", leads, locked=True, updated_by="assessor"),
        listed_item("AUTH-06", "pending"), listed_item("CODE-04", "review", stored(("pin", "1234"))), report_item("CODE-12", "review", leads))
    md = render_markdown(snapshot)
    part = section(md, "## 수동 점검표 (5개)")
    rows = [re.split(r" *\| *", line)[1:-1] for line in part.splitlines() if re.match(r"\| [A-Z]+-\d\d ", line)]
    assert [(r[0], r[-2], r[-1]) for r in rows] == [("CRYPTO-09", "2건", "남음"), ("CODE-04", "1건", "남음"), ("CRYPTO-03", "-", "남음"), ("AUTH-06", "-", "남음"),
                                                    ("AUTH-05", "2건", "양호 (점검자)")]
    assert "남은 항목 중 2개에는 자동으로 찾은 단서가 있음" in section(md, "## 요약")
    shown = part[part.index("### 자동으로 찾은 단서 (3개 항목)"):]
    assert re.findall(r"^#### ([A-Z]+-\d\d) .*\(단서 (\d+)건, 결과: (.*)\)$", shown, re.M) == [
        ("CRYPTO-09", "2", "남음"), ("CODE-04", "1", "남음"), ("AUTH-05", "2", "양호 (점검자)")]
    assert shown.count("P@ssw0rd!") == 2 and "demo-token-0001" in shown and "1234" in shown
    todo = section(md, "## 사람이 확인할 항목")
    assert "CODE-12" in todo and not re.search(r"CRYPTO-09|CODE-04", todo)
    assert {i["id"]: (i["lane"], i["finding_count"]) for i in report_dict(snapshot)["items"]} == {
        "CRYPTO-03": ("manual", 0), "CRYPTO-09": ("manual", 2), "AUTH-05": ("manual", 2), "AUTH-06": ("manual", 0), "CODE-04": ("manual", 1), "CODE-12": ("result", 2)}
