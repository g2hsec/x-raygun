"""등록한 시험 값의 바깥 면: 엔진(이벤트, 다시 판정, 배우기, 종료), REST /api/values, 명령 xraygun values. 값은 모두 지어낸 것이다."""
from __future__ import annotations

import io
import json
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from tests.fakes import FakeFlowService, make_body, make_flow
from tests.test_android_storage import Device
from tests.test_cli import _free_port
from tests.test_unproven_storage import NOTES_DB, prefs
from xraygun import cli, cli_ssh, cli_values, known
from xraygun import engine as engine_mod
from xraygun.checklist import Checklist
from xraygun.checks.demo import PKG
from xraygun.cli import main
from xraygun.engine import Engine
from xraygun.models import CheckItem, CheckSpec, Target
from xraygun.server import create_app, make_uvicorn_server

PW = "hunter2!x"
TOKEN = "Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u"
HOSTS = ("testserver",)


def make_engine(files: dict[str, bytes], keeper: known.Keeper | None = None, **options) -> Engine:
    items = [CheckItem(id="S-01", group="S", title="저장소", checks=[CheckSpec("adb.prefs_plaintext")]), CheckItem(id="S-02", group="S", title="권한", checks=[CheckSpec("adb.debuggable")]),
             CheckItem(id="S-03", group="S", title="DB", checks=[CheckSpec("adb.sqlite_scan")])]
    return Engine(Checklist(name="values-test", version="1", groups=[{"id": "S", "title": "S"}], items=items), Target(platform="android", package=PKG, device="demo"),
                  adb=Device({"databases/notes.db": NOTES_DB, **files}), run_on_start=False, values=keeper or known.Keeper(None, []), **options)


async def until(check, seconds: float = 15.0) -> None:
    import asyncio

    end = time.monotonic() + seconds
    while not check():
        assert time.monotonic() < end, "시간 안에 조건이 맞지 않음"
        await asyncio.sleep(0.02)


def events(queue, kind: str = "values") -> list[dict]:
    out = []
    while not queue.empty():
        if (event := queue.get_nowait()).get("type") == kind:
            out.append(event)
    return out


def verdict(engine: Engine) -> str:
    """저장소 행의 판정 (항목의 상태는 보조 근거만으로 양호가 되지 않는다)."""
    return engine.states["S-01"].results["adb.prefs_plaintext"]["status"]


# --- 엔진 -------------------------------------------------------------------------------------

async def test_adding_a_value_judges_the_storage_again(tmp_path):
    """이미 점검한 저장소 항목만 다시 판정한다. 점검하지 않은 항목은 시작하지 않고, 값을 읽지 않는 점검은 그대로 둔다."""
    path = tmp_path / known.VALUES_FILE
    engine = make_engine({"shared_prefs/k.xml": prefs(a=PW, theme="dark")}, known.Keeper(path, []))
    queue = engine.subscribe()
    await engine.start()
    try:
        await engine.run_item("S-01")
        await engine.run_item("S-02")
        await until(lambda: engine.states["S-01"].results and engine.states["S-02"].results)
        assert verdict(engine) == "pass"
        other = engine.states["S-02"].evaluated_at
        events(queue)
        made = await engine.add_value(PW, "비밀번호")
        await until(lambda: verdict(engine) == "fail")
        assert engine.states["S-01"].status.value == "fail" and engine.states["S-02"].evaluated_at == other and not engine.states["S-03"].results
        (event,) = events(queue)
        assert {k: event[k] for k in ("type", "change", "id", "counts")} == {"type": "values", "change": "added", "id": made["id"], "counts": {"registered": 1, "config": 0, "learned": 0}}
        assert PW not in json.dumps(event) and event["rev"] == made["rev"]
        row = (await engine.values_payload())["values"][0]
        assert row["value"] == PW and row["found"]["count"] >= 1 and row["found"]["places"][0]["item"] == "S-01" and PW in row["found"]["places"][0]["line"]
        await engine.remove_value(made["id"])
        await until(lambda: verdict(engine) == "pass")
        assert json.loads(path.read_bytes())["values"] == []
        await engine.add_value("other-value-1")
    finally:
        await engine.stop()
    assert known.values() == ()          # 끝난 엔진의 값은 남지 않는다
    again = known.Keeper(path, [])
    assert again.fill() == "" and [v.value for v in known.values()] == ["other-value-1"]


async def test_engine_learns_from_traffic_and_hooks(monkeypatch):
    monkeypatch.setattr(engine_mod, "LEARN_INTERVAL", 0.05)
    login = make_flow(method="POST", path="/v1/login")
    login.request["body"] = make_body(preview=json.dumps({"password": PW}), content_type="application/json")
    keeper = known.Keeper(None, ["alice@demo.test"])
    engine = make_engine({"shared_prefs/k.xml": prefs(a=PW)}, keeper, traffic=FakeFlowService(flows=[login]))
    queue = engine.subscribe()
    await engine.start()
    try:
        await engine.run_item("S-01")
        await until(lambda: any(v.source == known.LEARNED for v in known.values()) and engine.states["S-01"].results)
        await until(lambda: engine.states["S-01"].status.value == "fail")
        assert any("로그인 요청의 password 와 같은 값" in line for line in engine.states["S-01"].results["adb.prefs_plaintext"]["evidence"])
        assert [e["change"] for e in events(queue)] == ["learned"] and keeper.markers == ["alice@demo.test"]
        engine._values_due = True
        rev = keeper.rev
        import asyncio
        await asyncio.sleep(0.3)
        assert keeper.rev == rev          # 이미 본 플로우는 다시 배우지 않는다
        engine.hooks = SimpleNamespace(session_id="h1", events=lambda since_seq=0, kinds=(), limit=0: [e for e in [SimpleNamespace(seq=3, api="putString", args=["refresh_token", TOKEN])] if e.seq > since_seq])
        assert [v.value for v in engine._learnable()] == [TOKEN] and engine._learnable() == []
        engine.hooks.session_id = None          # 지난 실행에서 복원한 기록: 앱에 다시 부착할 때까지 세션이 없다
        assert [v.value for v in engine._learnable()] == [TOKEN]
        engine.hooks = None
    finally:
        await engine.stop()


async def test_engine_starts_with_a_broken_value_file(tmp_path):
    path = tmp_path / known.VALUES_FILE
    path.write_bytes(b"{broken")
    engine = make_engine({}, known.Keeper(path, ["alice@demo.test"]))
    queue = engine.subscribe()
    await engine.start()
    try:
        assert [v.value for v in known.values()] == ["alice@demo.test"]
        assert any(str(path) in e["log"]["msg"] for e in events(queue, "log"))
    finally:
        await engine.stop()
    assert path.read_bytes() == b"{broken"


# --- REST -------------------------------------------------------------------------------------

@pytest.fixture
def client():
    engine = make_engine({"shared_prefs/k.xml": prefs(a=PW)}, known.Keeper(None, ["alice@demo.test"], ["zq_*"]))
    with TestClient(create_app(engine, allowed_hosts=HOSTS)) as c:
        yield c


def test_api_round_trip(client):
    body = client.get("/api/values").json()
    assert set(body) == {"rev", "counts", "labels", "marks", "names", "problem", "values"} and body["problem"] == "" and body["names"] == ["zq_*"] and body["counts"] == {"registered": 0, "config": 1, "learned": 0}
    assert {k: body["values"][0][k] for k in ("value", "label", "source", "removable", "secret")} == {"value": "alice@demo.test", "label": "이메일", "source": "config", "removable": False, "secret": False}
    r = client.post("/api/values", json={"value": f"  {PW} ", "label": "비밀번호"})
    assert r.status_code == 200 and r.json()["counts"]["registered"] == 1
    row = next(v for v in r.json()["values"] if v["id"] == r.json()["id"])
    assert (row["value"], row["label"], row["source"], row["source_ko"], row["origin"], row["removable"], row["secret"]) == (
        PW, "비밀번호", "registered", known.SOURCE_KO["registered"], "등록한 시험 값(비밀번호)", True, True) and row["found"] == {"count": 0, "places": []}
    assert client.post("/api/values", json={"value": PW, "label": "로그인 비밀번호"}).json()["id"] == row["id"]          # 같은 값은 종류만 바뀐다
    assert client.delete(f"/api/values/{row['id']}").json()["counts"]["registered"] == 0


def test_api_refuses_what_it_cannot_use(client):
    for bad in ({"value": "abc"}, {"value": "true"}, {"value": "x" * 5000}, {"value": "good1!", "label": "[x]"}, {"value": "a\nbcdef"}):
        r = client.post("/api/values", json=bad)
        assert r.status_code == 400 and isinstance(r.json()["detail"], str), bad
    assert client.post("/api/values", json={}).status_code == 422
    assert client.delete("/api/values/zzz").status_code == 404
    config = client.get("/api/values").json()["values"][0]["id"]
    r = client.delete(f"/api/values/{config}")
    assert r.status_code == 409 and "pii_markers" in r.json()["detail"]
    evil = {"Origin": "http://evil.example"}
    assert client.post("/api/values", json={"value": PW}, headers=evil).status_code == 403 and client.delete(f"/api/values/{config}", headers=evil).status_code == 403
    assert client.get("/api/values").json()["counts"] == {"registered": 0, "config": 1, "learned": 0}


# --- 명령줄 -----------------------------------------------------------------------------------

@pytest.fixture
def project(tmp_path) -> Path:
    path = tmp_path / "xraygun.yaml"
    path.write_text(yaml.safe_dump({"target": {"name": "시험", "platform": "android", "package": PKG, "sensitive_names": ["a7"]}, "server": {"port": _free_port()}, "traffic": {"pii_markers": ["alice@demo.test"]}},
                                   allow_unicode=True), encoding="utf-8")
    return path


def typed(monkeypatch, text: str) -> None:
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(text.encode("utf-8")), encoding="utf-8"))


def out(capsys) -> str:
    done = capsys.readouterr()
    return " ".join((done.out + done.err).split())


def test_values_are_kept_beside_the_state_file(project, monkeypatch, capsys):
    typed(monkeypatch, f"{PW}\nsecond line\n")
    assert main(["values", "add", "-", "--label", "비밀번호", "-p", str(project)]) == 0
    text = out(capsys)
    assert "등록: 비밀번호" in text and "다음에 서버를 켜고 점검하면 적용" in text and PW not in text          # 등록한 값은 다시 표시하지 않는다
    path = cli._load_cfg(SimpleNamespace(project=str(project), demo=None)).state_path.with_name(known.VALUES_FILE)
    (row,) = json.loads(path.read_bytes())["values"]
    assert row["value"] == PW and path.name == known.VALUES_FILE
    assert main(["values", "list", "-p", str(project), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [(v["value"], v["source"], v["removable"]) for v in data["values"]] == [(PW, "registered", True), ("alice@demo.test", "config", False)] and data["names"] == ["a7"]
    assert main(["values", "list", "-p", str(project)]) == 0
    text = out(capsys)
    assert PW in text and "alice@demo.test" in text and "지정한 이름(target.sensitive_names): a7" in text
    config = data["values"][1]["id"]
    assert main(["values", "remove", row["id"], "-p", str(project)]) == 0 and json.loads(path.read_bytes())["values"] == []
    assert main(["values", "remove", row["id"], "-p", str(project)]) == 1 and main(["values", "remove", config, "-p", str(project)]) == 1


def test_value_is_asked_without_echo_and_never_taken_from_the_command_line(project, monkeypatch, capsys):
    asked = []
    monkeypatch.setattr(cli_ssh, "_has_console", lambda: True)
    monkeypatch.setattr(cli_values.getpass, "getpass", lambda prompt: asked.append(prompt) or "tester01@corp.test")
    assert main(["values", "add", "-p", str(project), "--json"]) == 0
    row = json.loads(capsys.readouterr().out)
    assert asked and "표시하지 않음" in asked[0] and (row["value"], row["label"]) == ("tester01@corp.test", "이메일")
    assert main(["values", "add", PW, "-p", str(project)]) == 1
    text = out(capsys)
    assert "명령줄에 쓸 수 없음" in text and PW not in text


def test_value_is_not_asked_without_a_console(project, monkeypatch, capsys):
    """Windows 의 getpass 는 콘솔에서 읽으므로, 표준 입력이 파이프이면 끝없이 기다린다."""
    typed(monkeypatch, PW + "\n")
    monkeypatch.setattr(cli_values.getpass, "getpass", lambda prompt: pytest.fail("입력을 기다림"))
    assert main(["values", "add", "-p", str(project)]) == 1 and "- 로 표준 입력에서 읽기" in out(capsys)


def test_piped_text_of_another_code_page_is_read_or_refused(project, monkeypatch, capsys):
    """잘못 읽은 글자를 등록하면 앱에서 찾을 수 없는데도 등록된 것으로 보인다."""
    def piped(raw: bytes, encoding: str) -> int:
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw), encoding=encoding))
        return main(["values", "add", "-", "--label", "비밀번호", "-p", str(project), "--json"])

    word = "봄날의고양이7"
    for raw, encoding in ((word.encode("utf-8-sig"), "cp949"), (word.encode("cp949"), "cp949")):
        assert piped(raw + b"\n", encoding) == 0 and json.loads(capsys.readouterr().out)["value"] == word
    monkeypatch.setattr(sys, "platform", "linux")
    assert piped(word.encode("cp949") + b"\n", "utf-8") == 1 and "읽을 수 없음" in out(capsys)
    assert piped(b"??????7\n", "utf-8") == 0 and "물음표" in capsys.readouterr().err


def test_value_without_a_kind_tells_that_it_is_only_a_doubt(project, monkeypatch, capsys):
    typed(monkeypatch, "whatever9\n")
    assert main(["values", "add", "-", "-p", str(project)]) == 0 and "확인필요로만" in out(capsys)
    typed(monkeypatch, "whatever9\n")
    assert main(["values", "add", "-", "--label", "PIN", "-p", str(project)]) == 0 and "확인필요로만" not in out(capsys)


def test_removal_that_stops_halfway_tells_what_is_gone(project, monkeypatch, capsys):
    typed(monkeypatch, PW + "\n")
    assert main(["values", "add", "-", "-p", str(project), "--json"]) == 0
    number = json.loads(capsys.readouterr().out)["id"]
    assert main(["values", "remove", number, "no/such?id", "-p", str(project)]) == 1
    text = out(capsys)
    assert "no/such?id: 등록한 값 없음" in text and f"삭제한 번호: {number}" in text


@pytest.mark.parametrize("text, message", [("", "표준 입력에 값 없음"), ("\n", "표준 입력에 값 없음"), ("abc\n", "4자 이상"), ("true\n", "흔한 낱말")])
def test_unusable_input_is_told_in_one_line(project, monkeypatch, capsys, text, message):
    typed(monkeypatch, text)
    assert main(["values", "add", "-", "-p", str(project)]) == 1
    assert message in out(capsys)


def test_values_command_without_a_subcommand_or_a_file(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_probe_project_server", lambda url, local: False)          # 이 PC 에서 돌고 있는 시뮬레이션 서버에 요청하지 않는다
    assert main(["values"]) == 1 and cli.DEFAULT_PROJECT_FILE in out(capsys)          # 하위 명령이 없으면 이 폴더의 프로젝트의 목록
    typed(monkeypatch, PW + "\n")
    assert main(["values", "add", "-", "--demo", "android"]) == 1 and "시뮬레이션" in out(capsys)


def test_the_list_takes_the_server_and_the_project_without_a_subcommand():
    """xraygun values --server URL 이 '허용되지 않는 값' 으로 끝나던 것. 명령 앞에 적은 주소를 명령의 기본값이 지우면 다른 곳의 값을 고치게 된다."""
    parse, url = cli.build_parser().parse_args, "http://127.0.0.1:9"
    bare, listed = parse(["values"]), parse(["values", "list"])
    assert (bare.values_cmd, bare.server, bare.project, bare.json) == (None, None, None, False) and (listed.server, listed.project, listed.json) == (None, None, False)
    args = parse(["values", "--server", url, "--json"])
    assert (args.values_cmd, args.server, args.json) == (None, url, True) and parse(["values", "-p", "a.yaml"]).project == "a.yaml"
    for argv in (["--server", url, "remove", "x1"], ["remove", "x1", "--server", url]):
        assert parse(["values", *argv]).server == url
    added = parse(["values", "-p", "a.yaml", "add"])
    assert (added.project, added.value, added.label, added.mark, added.json) == ("a.yaml", None, "", False, False)


def test_broken_value_file_is_told_and_never_overwritten(tmp_path):
    """읽지 못한 파일을 새 목록으로 덮으면 그 안의 값을 되찾을 수 없다."""
    path = tmp_path / known.VALUES_FILE
    engine = make_engine({"shared_prefs/k.xml": prefs(a=PW)}, known.Keeper(path, []))
    body = b'{"version": 1, "values": [{"id": "1", "value": "kept-by-hand", "label": "PIN"'
    path.write_bytes(body)
    with TestClient(create_app(engine, allowed_hosts=HOSTS)) as client:
        assert "형식 오류" in client.get("/api/values").json()["problem"]
        refused = client.post("/api/values", json={"value": PW})
        assert refused.status_code == 500 and str(path) in refused.json()["detail"] and path.read_bytes() == body and engine.values.rows() == []
        path.write_bytes(body + b"}]}")
        data = client.post("/api/values", json={"value": PW}).json()
        assert [v["value"] for v in data["values"]] == ["kept-by-hand", PW] and data["problem"] == ""


def test_text_that_cannot_be_kept_is_refused():
    with TestClient(create_app(make_engine({"shared_prefs/k.xml": prefs(a=PW)}), allowed_hosts=HOSTS)) as client:
        for body in ('{"value": "\\ud800abcd"}', '{"value": "ab\\u2028cd"}', '{"value": "abcd", "label": "x\\ud800"}'):
            res = client.post("/api/values", content=body, headers={"content-type": "application/json"})
            assert res.status_code == 400 and res.json()["detail"], res.text
        assert client.get("/api/values").json()["values"] == []


def test_server_of_an_older_version_is_told(monkeypatch, capsys):
    from xraygun import client

    monkeypatch.setattr(client, "sync_client", lambda url: httpx.Client(base_url=url, transport=httpx.MockTransport(lambda request: httpx.Response(404, json={"detail": "Not Found"}))))
    assert main(["values", "list", "--server", "http://127.0.0.1:1"]) == 1 and "지원하지 않는 버전" in out(capsys)


def test_places_are_listed_once_for_each_item():
    """같은 항목이 점검마다 되풀이되고 `flow.sensitive` 같은 안쪽 이름이 화면에 나오던 것. 점검의 이름은 --json 에 있다."""
    places = [{"item": item, "title": "", "check": check, "count": n} for item, check, n in (("PRIVACY-09", "hook.observe", 2), ("AUTH-02", "flow.session", 1), ("PRIVACY-09", "flow.sensitive", 3))]
    assert cli_values._places({"count": 6, "places": places}) == "PRIVACY-09 5건\nAUTH-02 1건" and cli_values._places({"count": 0, "places": []}) == "없음"


def test_values_command_uses_the_running_server(tmp_path, monkeypatch, capsys):
    engine = make_engine({"shared_prefs/k.xml": prefs(a=PW)})
    port = _free_port()
    server = make_uvicorn_server(create_app(engine), "127.0.0.1", port)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    url, end = f"http://127.0.0.1:{port}", time.time() + 20
    try:
        while not server.started and time.time() < end:
            time.sleep(0.05)
        typed(monkeypatch, PW + "\n")
        assert main(["values", "add", "-", "--label", "비밀번호", "--server", url]) == 0 and "다시 판정" in out(capsys)
        httpx.post(f"{url}/api/items/S-01/run", timeout=10)
        while time.time() < end and not httpx.get(f"{url}/api/values", timeout=10).json()["values"][0]["found"]["count"]:
            time.sleep(0.05)
        assert main(["values", "list", "--server", url]) == 0
        text = out(capsys)
        assert PW in text and "S-01" in text
        assert main(["values", "--server", url]) == 0 and out(capsys) == text          # 명령을 적지 않으면 목록
        number = httpx.get(f"{url}/api/values", timeout=10).json()["values"][0]["id"]
        assert main(["values", "remove", number, "--server", url]) == 0 and main(["values", "remove", number, "--server", url]) == 1
        out(capsys)
        assert main(["values", "list", "--server", url]) == 0 and "등록한 값 없음" in out(capsys)
    finally:
        server.should_exit = True
        thread.join(timeout=15)
    assert known.values() == ()
