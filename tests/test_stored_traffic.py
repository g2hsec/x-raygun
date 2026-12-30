"""서버를 다시 켠 뒤 저장된 트래픽으로 판정하는 범위: 같은 앱과 같은 빌드의 세션만 쓰고, 이번 실행의 결과가 아닌 행은 그렇게 표시한다.
세션을 고르는 규칙 자체는 test_verdict_fixes_restart 가 본다. 여기서는 항목의 판정과 표시를 실제 FlowService·Engine 으로 확인한다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import json
import shutil

import pytest

from tests.fakes import make_flow
from test_verdict_fixes_restart import FAILS, PACKAGE, TRAFFIC, WAITING, boot, capture, items, verdicts
from xraygun.flows.model import Flow


def rows(run: dict) -> dict[str, dict]:
    return {name: row for state in run["states"].values() for name, row in state["results"].items()}


async def quiet(eng) -> str:
    """문제가 없는 HTTPS 요청만 담은 점검자 세션 → 세션 id."""
    sess = await eng.traffic.session_action("start", name="1차", ca_trust="system", id="cap-20260101-000000")
    eng.traffic._append_flows([Flow.from_dict({**make_flow(path=f"/p{i}").to_dict(), "session": sess["id"]}) for i in range(3)])
    await eng.run_all(by="api")
    return sess["id"]


CLEAR = items(("NETWORK-03", ["flow.cleartext"]))


async def test_stored_traffic_of_the_same_build_is_judged_again(tmp_path):
    sid = (await boot(tmp_path, TRAFFIC, act=capture))["extra"]
    run = await boot(tmp_path, TRAFFIC)
    assert verdicts(run) == FAILS
    for name, row in rows(run).items():
        assert row["data"]["carried"] == [sid] and "stale" not in row and "kept" not in row, name
        assert sid in row["summary"] and any(line.startswith(f"이전 세션 근거: {sid} (1차") for line in row["evidence"]), name


@pytest.mark.parametrize("change", [{"build": b"build-2"}, {"package": "com.example.other"}], ids=["build", "package"])
async def test_stored_traffic_of_another_app_or_build_is_not_judged(tmp_path, change):
    sid = (await boot(tmp_path, TRAFFIC, act=capture))["extra"]
    run = await boot(tmp_path, TRAFFIC, **change)
    assert set(verdicts(run).values()) == {"pending"} and {row["summary"] for row in rows(run).values()} == {WAITING}
    assert f"이전 세션 근거: {sid}" not in run["markdown"]


async def test_a_pass_from_traffic_of_an_unknown_build_is_no_proof(tmp_path):
    first = await boot(tmp_path, CLEAR, act=quiet)
    same = await boot(tmp_path, CLEAR)
    assert verdicts(first) == verdicts(same) and "stale" not in rows(same)["flow.cleartext"]
    (tmp_path / "state.json").unlink()                                # 어느 빌드의 세션인지 적은 기록이 없어짐
    unknown = await boot(tmp_path, CLEAR)
    assert rows(unknown)["flow.cleartext"]["stale"] == "빌드 미확인 관측" and verdicts(unknown) == {"NETWORK-03": "review"}


async def test_a_result_without_its_traffic_says_it_is_from_an_earlier_run(tmp_path):
    """저장된 플로우가 없어지면 다시 판정할 수 없다. 이전 판정은 남기되 이번 실행의 결과가 아니라고 적는다."""
    await boot(tmp_path, TRAFFIC, act=capture)
    for path in (tmp_path / "ev").rglob("flow*"):
        shutil.rmtree(path) if path.is_dir() else path.unlink(missing_ok=True)
    for _ in range(2):
        run = await boot(tmp_path, TRAFFIC)
        assert verdicts(run) == FAILS
        for name, row in rows(run).items():
            assert (row["stale"], row["kept"]) == ("이전 실행 결과", WAITING), name
        assert "(이전 실행 결과)" in run["markdown"]
    other = await boot(tmp_path, TRAFFIC, build=b"build-2")           # 남긴 행도 다른 빌드에서는 쓰지 않는다
    assert set(verdicts(other).values()) == {"pending"} and not any("kept" in row for row in rows(other).values())
