"""보조 근거(support_only) 집계 규칙 시험: 발견되지 않음·좋은 예 1건만으로 항목이 양호가 되지 않는지 확인한다.

규칙: 행 상태는 pass 로 남고, 확정 근거 pass 가 하나도 없는 항목은 확인필요로 집계한다 (checks.base.supported, Engine._aggregate).
"""
from __future__ import annotations

import asyncio
import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from xraygun.checklist import Checklist
from xraygun.checks.base import SUPPORT_KEY, errored, failed, is_proof, is_support_only, passed, register, review, skipped, supported
from xraygun.engine import STALE_NOTE, SUPPORT_MARK, SUPPORT_NOTE, Engine
from xraygun.models import CheckItem, CheckSpec, Status, Target

CHECKLIST = ROOT / "xraygun" / "checklists" / "mobile_masvs_ko.yaml"
SOURCE = Path("src") / "com" / "example" / "app"


@register("supporttest.strong", "테스트 전용: 확정 근거 pass")
def _strong(ctx: Any, params: dict) -> Any:
    return passed("전수 확인 → 문제 없음")


@register("supporttest.weak", "테스트 전용: 보조 근거 pass")
def _weak(ctx: Any, params: dict) -> Any:
    return supported("관측 범위에서 미발견 → 수동 확인", rows=3)


@register("supporttest.fail", "테스트 전용: fail")
def _fail(ctx: Any, params: dict) -> Any:
    return failed("평문 발견 → 노출")


def rows(*results: Any) -> dict[str, dict[str, Any]]:
    out = {}
    for n, r in enumerate(results):
        r.check, r.ts = f"t.{n}", "2026-01-01T00:00:00"
        out[r.check] = r.to_dict() if hasattr(r, "to_dict") else dict(vars(r))
    return out


def verdict(*results: Any) -> Status:
    return Engine._aggregate(rows(*results))[0]


def run_item(specs: list[CheckSpec], platform: str = "android", source: Path | None = None, **target: Any) -> dict[str, Any]:
    item = CheckItem(id="S-01", group="S", title="집계 시험", checks=specs)
    engine = Engine(Checklist(name="support", version="1", groups=[{"id": "S", "title": "S"}], items=[item]),
                    Target(platform=platform, device="demo", source_dir=str(source) if source else None, **target), run_on_start=False)

    async def go() -> dict[str, Any]:
        await engine.start()
        try:
            await engine.run_item("S-01", by="test")
            return engine.states["S-01"].to_dict()
        finally:
            await engine.stop()
    return asyncio.run(go())


# ---------------------------------------------------------------------------- 집계 규칙
def test_support_rows_alone_give_review() -> None:
    """보조 근거 행만 있으면 행 수와 관계없이 확인필요, 사유는 비고와 증적 첫 줄에 남는다."""
    status, note, evidence = Engine._aggregate(rows(supported("정적 미발견 → 후킹 확인"), supported("후킹 미관측 → 기능 재수행")))
    assert status is Status.REVIEW
    assert note.startswith(SUPPORT_NOTE) and evidence[0] == SUPPORT_NOTE
    assert note.count(SUPPORT_MARK) == 2


def test_one_strong_pass_keeps_item_ok() -> None:
    """대조 시험: 확정 근거가 하나라도 있으면 보조 근거 행이 양호를 막지 않고, 비고에서 두 종류가 구분된다."""
    status, note, evidence = Engine._aggregate(rows(passed("전수 확인 → 문제 없음"), supported("미관측 → 재수행")))
    assert status is Status.PASS
    assert SUPPORT_NOTE not in note and SUPPORT_NOTE not in evidence
    assert note.count(SUPPORT_MARK) == 1


@pytest.mark.parametrize("other,expected", [
    (failed("발견 → 노출"), Status.FAIL), (review("일부 미점검 → 확인"), Status.REVIEW), (errored("시간 초과"), Status.ERROR)])
def test_worse_rows_still_win_over_support(other: Any, expected: Status) -> None:
    """취약·확인필요·오류 행의 우선순위는 그대로 유지."""
    assert verdict(supported("미발견 → 확인"), other) is expected


def test_stale_rows_are_not_proof_and_every_stale_row_is_marked() -> None:
    """다른 앱·이전 판정 기준의 행(stale)은 보조 근거처럼 양호를 만들지 못하고, 상태와 관계없이 비고·증적에 사유가 남는다."""
    label = "이전 빌드 결과"
    table = rows(passed("전수 확인 → 문제 없음"), supported("미관측 → 재수행"))
    table["t.0"]["stale"] = label
    status, note, evidence = Engine._aggregate(table)
    assert status is Status.REVIEW and note.startswith(STALE_NOTE) and evidence[0] == STALE_NOTE
    assert f"[t.0] ({label}) 전수 확인" in note and f"[t.1]{SUPPORT_MARK} 미관측" in note
    assert any(line.startswith(f"[t.0] ({label}) ") for line in evidence)
    table["t.1"]["stale"] = label
    del table["t.0"]
    assert Engine._aggregate(table)[1].startswith(SUPPORT_NOTE)                    # 원래 보조 근거뿐이면 사유는 보조 근거
    for other, expected in ((failed("발견 → 노출"), Status.FAIL), (review("일부 미점검 → 확인"), Status.REVIEW)):
        old = rows(other, skipped("조건 미충족"))
        for row in old.values():
            row["stale"] = label
        status, note, _ = Engine._aggregate(old)
        assert status is expected and note.count(f"({label})") == 2
        del old["t.0"]
        assert Engine._aggregate(old)[0] is Status.PENDING and f"[t.1] ({label}) 조건 미충족" in Engine._aggregate(old)[1]


def test_current_proof_wins_over_a_stale_pass_row() -> None:
    """대조 시험: 현재 앱에서 실행한 확정 근거가 있으면 다른 행의 이전 결과는 표시만 하고 양호를 막지 않는다."""
    table = rows(passed("전수 확인 → 문제 없음"), passed("이전 확인 → 문제 없음"))
    table["t.1"]["stale"] = "이전 빌드 결과"
    status, note, _ = Engine._aggregate(table)
    assert status is Status.PASS and note.count("(이전 빌드 결과)") == 1 and STALE_NOTE not in note
    assert [is_proof(row) for row in table.values()] == [True, False]


def test_skipped_rows_are_not_a_strong_pass() -> None:
    """기기 미연결로 확정 행이 미수행이면 정적 미발견만으로 양호가 되지 않는다."""
    status, note, _ = Engine._aggregate(rows(supported("정적 미발견 → 기기 확인"), skipped("기기 미연결")))
    assert status is Status.REVIEW and "미수행" in note


def test_support_flag_only_counts_on_pass_rows() -> None:
    """표시는 pass 행에서만 의미가 있고 data 가 없거나 다른 형식이어도 예외가 없다."""
    assert is_support_only(supported("a → b")) and is_support_only({"status": "pass", "data": {SUPPORT_KEY: True}})
    assert not is_support_only(failed("a → b", **{SUPPORT_KEY: True}))
    for data in (None, [], "x", {}, {SUPPORT_KEY: False}):
        assert not is_support_only({"status": "pass", "data": data})


# ---------------------------------------------------------------------------- 엔진 실행 경로
def test_engine_marks_rows_from_spec_param() -> None:
    """체크리스트 params 의 support_only: true 는 플러그인 종류와 관계없이 엔진이 표시한다."""
    st = run_item([CheckSpec("supporttest.strong", {SUPPORT_KEY: True})])
    assert st["status"] == "review" and st["results"]["supporttest.strong"]["status"] == "pass"
    assert st["results"]["supporttest.strong"]["data"][SUPPORT_KEY] is True
    assert run_item([CheckSpec("supporttest.strong", {})])["status"] == "pass"
    assert run_item([CheckSpec("supporttest.strong", {SUPPORT_KEY: False})])["status"] == "pass"


def test_engine_param_does_not_soften_fail_and_keeps_data() -> None:
    """표시는 fail 행을 바꾸지 않고, 플러그인이 남긴 data 를 지우지 않는다."""
    assert run_item([CheckSpec("supporttest.fail", {SUPPORT_KEY: True})])["status"] == "fail"
    st = run_item([CheckSpec("supporttest.weak", {}), CheckSpec("supporttest.strong", {})])
    assert st["status"] == "pass" and st["results"]["supporttest.weak"]["data"]["rows"] == 3


# ---------------------------------------------------------------------------- 체크리스트 적용
def items() -> dict[str, dict[str, Any]]:
    return {i["id"]: i for i in yaml.safe_load(CHECKLIST.read_text(encoding="utf-8"))["items"]}


def spec_of(item_id: str, name: str) -> CheckSpec:
    c = next(c for c in items()[item_id]["checks"] if c["name"] == name)
    return CheckSpec(name, dict(c["params"]))


def write_app(root: Path, body: str) -> Path:
    d = root / SOURCE
    d.mkdir(parents=True)
    (d / "Main.java").write_text("package com.example.app;\npublic class Main {\n" + body + "\n}\n", encoding="utf-8")
    return root


CLEAN = "  int add(int a, int b) { return a + b; }"
# 정적 미발견이 다른 점검의 결과를 대신하지 못하는 항목: 해당 행만 실행하면 확인필요
DEFERRED = ["STORAGE-01", "STORAGE-03", "STORAGE-04", "STORAGE-08", "AUTH-01", "AUTH-04", "NETWORK-03", "PLATFORM-01", "PLATFORM-05",
            "PLATFORM-06", "CODE-05", "CODE-09", "RESILIENCE-11", "PRIVACY-01", "PRIVACY-03", "PRIVACY-14"]


@pytest.mark.parametrize("item_id", DEFERRED)
def test_static_absence_alone_is_not_ok(tmp_path: Path, item_id: str) -> None:
    root = write_app(tmp_path, CLEAN)
    (root / SOURCE / "build.gradle").write_text("android { defaultConfig { targetSdkVersion 36 } }\n", encoding="utf-8")
    st = run_item([spec_of(item_id, "source.grep")], source=root)
    assert st["results"]["source.grep"]["status"] == "pass", st["results"]
    assert st["status"] == "review"


@pytest.mark.parametrize("item_id", ["CRYPTO-05", "CRYPTO-07", "AUTH-02", "AUTH-03", "CODE-06"])
def test_static_absence_that_proves_nothing_is_review_row(tmp_path: Path, item_id: str) -> None:
    """MAC·서명 검증·서버 인가·자동 완성·네이티브 보호는 코드에 흔적이 없다는 사실이 미적용 가능성을 뜻한다 (CR-03, CR-09)."""
    st = run_item([spec_of(item_id, "source.grep")], source=write_app(tmp_path, CLEAN))
    assert st["results"]["source.grep"]["status"] == "review" and st["status"] == "review"


PRESENT = {
    "AUTH-08": "  void out() { android.webkit.CookieManager.getInstance().removeAllCookies(null); }",
    "RESILIENCE-05": "  Object t = com.google.android.play.core.integrity.IntegrityManagerFactory.create(null);",
    "RESILIENCE-07": "  Object t = com.google.android.play.core.integrity.IntegrityManagerFactory.create(null);",
    "PLATFORM-13": "  void a() { getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE); }",
}


@pytest.mark.parametrize("item_id", sorted(PRESENT))
def test_one_example_in_code_is_not_ok(tmp_path: Path, item_id: str) -> None:
    """서버 검증·로그아웃 폐기·화면별 적용 범위는 코드 1곳의 참조로 확정되지 않는다 (CR-06, CR-07)."""
    st = run_item([spec_of(item_id, "source.grep")], source=write_app(tmp_path, PRESENT[item_id]))
    assert st["results"]["source.grep"]["status"] == "pass", st["results"]
    assert st["status"] == "review"


@pytest.mark.parametrize("item_id", ["CRYPTO-01", "CODE-11", "PLATFORM-09", "STORAGE-07", "NETWORK-01", "CRYPTO-02", "CRYPTO-04", "CODE-12"])
def test_readable_clean_source_alone_is_not_ok(tmp_path: Path, item_id: str) -> None:
    """매니페스트의 컴포넌트가 모두 들어 있는 읽을 수 있는 정상 소스에서 행은 pass 이지만, 찾지 못했다는 결과만으로 항목이 양호가 되지는 않는다."""
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app"><application>'
                        '<activity android:name=".Main"/></application></manifest>', encoding="utf-8")
    st = run_item([spec_of(item_id, "source.grep")], source=write_app(tmp_path / "jadx", CLEAN), package="com.example.app", manifest=str(manifest))
    assert st["status"] == "review" and st["results"]["source.grep"]["status"] == "pass", st["note"]


def test_support_rows_are_declared_as_true_only() -> None:
    """support_only 는 생략하거나 true 만 쓴다 (false 는 기본값의 중복 선언)."""
    values = [(i, c["name"], c["params"][SUPPORT_KEY]) for i, it in items().items() for c in it.get("checks") or []
              if SUPPORT_KEY in (c.get("params") or {})]
    assert values and all(v is True for _, _, v in values)


def test_validator_accepts_and_type_checks_support_param() -> None:
    path = ROOT / "scripts" / "validate_checklist.py"
    mod_spec = importlib.util.spec_from_file_location("validate_checklist_support", path)
    assert mod_spec and mod_spec.loader
    vc = importlib.util.module_from_spec(mod_spec)
    mod_spec.loader.exec_module(vc)
    errors: list[str] = []
    vc.check_typed_params("X-01: ", "sca.osv", {SUPPORT_KEY: True}, errors)
    assert errors == []
    vc.check_typed_params("X-01: ", "sca.osv", {SUPPORT_KEY: "yes"}, errors)
    assert len(errors) == 1 and SUPPORT_KEY in errors[0]
