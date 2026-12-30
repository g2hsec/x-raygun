"""SSH 계정 API 시험 (/api/ssh*, xraygun/ssh_api.py). 비밀번호는 어떤 응답에도 나오지 않아야 한다."""
from __future__ import annotations

import asyncio
import json
import logging
import socket
import threading
import time

import pytest
import yaml
from fastapi.testclient import TestClient

from tests.fakes.iphone_fakes import PASSWORD, PKG, IPhone
from xraygun import ssh_accounts as sa
from xraygun import ssh_session as ss
from xraygun.checklist import load_checklist
from xraygun.config import load_project
from xraygun.engine import Engine
from xraygun.models import Target
from xraygun.server import create_app
from xraygun.stores import ios_source as ios

try:
    from tests.fakes.ssh_server import SshServer, find_sh, find_ssh
    READY = bool(find_ssh()) and find_sh() is not None
except ImportError:                                             # cryptography 없음
    READY = False
over_ssh = pytest.mark.skipif(not READY, reason="cryptography, ssh, sh 가운데 없는 것이 있음")
SECRET = "pa ss'\"%d€비밀"
EVIL = {"Origin": "http://evil.example"}


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv(sa.HOME_ENV, str(tmp_path / "home"))
    monkeypatch.setattr(sa, "_memory", {})
    monkeypatch.setattr(ss, "WAITS", (0.0,))
    yield
    ss.close_all()


@pytest.fixture
def server(tmp_path, monkeypatch):
    phone = IPhone(tmp_path / "fake phone")
    monkeypatch.setattr(ios, "ROOT", phone.root.as_posix())
    with SshServer(SECRET, path=(str(phone.bin),)) as s:
        yield s


class Api:
    """요청마다 응답과 로그에 비밀번호가 없는지 본다."""

    def __init__(self, client, caplog):
        self.client, self.caplog = client, caplog

    def __call__(self, method: str, path: str, body=None, headers=None) -> tuple[int, dict]:
        r = self.client.request(method, path, json=body, headers=headers)
        for text in (r.text, self.caplog.text):
            assert SECRET not in text and json.dumps(SECRET)[1:-1] not in text and json.dumps(SECRET, ensure_ascii=False)[1:-1] not in text
        return r.status_code, r.json()


@pytest.fixture
def api(tmp_path, caplog):
    """iOS 프로젝트로 띄운 서버."""
    path = tmp_path / "xraygun.yaml"
    path.write_text(f"# 점검 대상\ntarget:\n  platform: ios\n  package: {PKG}\n  evidence_dir: {json.dumps(str(tmp_path / 'evidence'))}\nstate_file: null\nrun_on_start: false\n", encoding="utf-8")
    cfg = load_project(path)
    from xraygun.stores.service import StoreService
    engine = Engine(load_checklist("mobile_masvs_ko"), cfg.target, run_on_start=False)
    engine.stores = StoreService(cfg)
    caplog.set_level(logging.DEBUG)
    with TestClient(create_app(engine, allowed_hosts=("testserver",))) as client:
        client.engine, client.file = engine, path
        yield Api(client, caplog)


def body(server, name: str = "phone", **more) -> dict:
    return {"name": name, "way": "network", "host": "127.0.0.1", "port": server.port, "auth": "password", "password": SECRET, **more}


def add(api, server, name: str = "phone", **more) -> dict:
    code, answer = api("POST", "/api/ssh", body(server, name, confirm=True, fingerprint=server.fingerprint, **more))
    assert code == 200 and answer["needs_confirm"] is False, answer
    return answer["account"]


def closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@over_ssh
def test_an_account_is_added_in_two_steps(api, server):
    assert api("GET", "/api/ssh") == (200, {"platform": "ios", "used": "", "wanted": "", "off": False, "file": str(sa.home() / "ssh_accounts.json"), "accounts": []})
    code, first = api("POST", "/api/ssh", body(server))
    assert code == 200 and first["needs_confirm"] is True and first["fingerprint"] == server.fingerprint and not first["exists"] and not first["known"] and first["old_fingerprint"] == ""
    assert not sa.accounts() and not (sa.home() / "known_hosts").exists()
    code, answer = api("POST", "/api/ssh", body(server, confirm=True, fingerprint="SHA256:" + "A" * 43))
    assert code == 409 and answer["kind"] == "hostkey-changed" and answer["fingerprint"] == server.fingerprint and not sa.accounts()
    code, answer = api("POST", "/api/ssh", body(server, confirm=True))
    assert code == 409 and not sa.accounts()                    # 지문 없는 확인은 받지 않는다
    account = add(api, server)
    assert account["has_password"] is True and "password" not in account and account["used"] is True and account["state"] == "idle" and account["host_key"]["fingerprint"] == server.fingerprint
    assert sa.password_of(sa.get("phone")) == SECRET and server.attempts == 0
    code, listed = api("GET", "/api/ssh")
    assert listed["used"] == "phone" and listed["accounts"] == [account]
    assert api("POST", "/api/ssh", body(server))[1]["known"] is True


@over_ssh
def test_connection_test_reports_success_and_failure(api, server):
    add(api, server)
    code, answer = api("POST", "/api/ssh/phone/test")
    assert code == 200 and answer["ok"] is True and answer["result"]["jailbreak"] == "rootless" and answer["result"]["app"]["found"] is True
    assert api("GET", "/api/ssh")[1]["accounts"][0]["state"] == "connected"
    ss.close_all()
    server.password = "changed"
    code, answer = api("POST", "/api/ssh/phone/test")
    assert code == 200 and answer["ok"] is False and answer["kind"] == "password" and "비밀번호" in answer["message"]
    failed = api("GET", "/api/ssh")[1]["accounts"][0]
    assert failed["state"] == "failed" and failed["error"] == answer["message"] and failed["error_kind"] == "password"
    assert api("POST", "/api/ssh/nobody/test")[0] == 404


@over_ssh
def test_a_password_that_is_not_kept_is_sent_with_the_test(api, server):
    account = add(api, server, remember=False)
    assert account["has_password"] is True and account["kept"] == "memory" and SECRET not in "".join(p.read_text(encoding="utf-8", errors="replace") for p in sa.home().iterdir())
    sa._memory.clear()                                          # 서버를 다시 시작한 것과 같다
    waiting = api("GET", "/api/ssh")[1]["accounts"][0]
    assert waiting["needs_password"] is True and waiting["has_password"] is False
    assert api("POST", "/api/ssh/phone/test")[1]["ok"] is False
    assert api("POST", "/api/ssh/phone/test", {"password": "wrong"})[1]["kind"] == "password"
    assert api("GET", "/api/ssh")[1]["accounts"][0]["needs_password"] is True and not sa._memory       # 틀린 비밀번호로 되풀이해 접속하지 않는다
    assert api("POST", "/api/ssh/phone/test", {"password": SECRET})[1]["ok"] is True
    assert api("GET", "/api/ssh")[1]["accounts"][0]["needs_password"] is False and sa.accounts()[0].secret == {}


@over_ssh
def test_a_new_password_replaces_the_stored_one_only_when_it_works(api, server):
    account = sa.save(sa.build("phone", way="network", host="127.0.0.1", port=server.port, auth="password"), "old", ss.fetch_host_key(sa.build("phone", way="network", host="127.0.0.1", port=server.port, auth="password")))
    assert api("POST", "/api/ssh/phone/test")[1]["kind"] == "password" and api("GET", "/api/ssh")[1]["accounts"][0]["needs_password"] is True
    assert api("POST", "/api/ssh/phone/test", {"password": SECRET})[1]["ok"] is True
    assert sa.password_of(sa.get("phone")) == SECRET and not sa._memory and account.name == "phone"
    assert api("POST", "/api/ssh/phone/test")[1]["ok"] is True
    assert api("POST", "/api/ssh/phone/test", {"password": "wrong"})[1]["kind"] == "password"           # 이어진 접속이 있어도 새로 입력한 값을 확인한다
    listed = api("GET", "/api/ssh")[1]["accounts"][0]
    assert sa.password_of(sa.get("phone")) == SECRET and listed["needs_password"] is False and listed["error"] == ""        # 저장한 값은 그대로 쓸 수 있다
    assert api("POST", "/api/ssh/phone/test")[1]["ok"] is True


@over_ssh
@pytest.mark.parametrize("calls", [1, 3])
def test_a_phone_that_goes_away_during_the_test_is_an_answer(api, server, monkeypatch, calls):
    add(api, server)
    left, real = [calls], ss.Shell.run

    def run(self, *args, **options):
        left[0] -= 1
        if left[0] == -1:
            server.close()
        return real(self, *args, **options)

    monkeypatch.setattr(ss.Shell, "run", run)
    code, answer = api("POST", "/api/ssh/phone/test")
    assert code == 200 and answer["ok"] is False and answer["kind"] in ("refused", "timeout", "closed"), answer


@over_ssh
def test_a_changed_host_key_is_renewed_in_two_steps(api, server):
    add(api, server)
    old = server.fingerprint
    server.new_host_key()
    assert api("POST", "/api/ssh/phone/test")[1]["kind"] == "hostkey-changed" and server.attempts == 0
    code, first = api("POST", "/api/ssh/phone/trust", {})
    assert code == 200 and first["changed"] is True and first["old_fingerprint"] == old and first["fingerprint"] == server.fingerprint
    assert api("POST", "/api/ssh/phone/trust", {"confirm": True, "fingerprint": old})[0] == 409 and api("POST", "/api/ssh/phone/test")[1]["ok"] is False
    assert api("POST", "/api/ssh/phone/trust", {"confirm": True, "fingerprint": server.fingerprint})[0] == 200
    assert api("POST", "/api/ssh/phone/test")[1]["ok"] is True


@over_ssh
def test_stopping_the_server_ends_a_request_that_waits_for_the_phone(api, server, monkeypatch):
    """uvicorn 은 열린 요청이 끝난 뒤에 종료한다. 느린 기기를 기다리는 접속 확인이 종료를 막지 않아야 한다."""
    add(api, server)
    monkeypatch.setattr(ss.Shell, "run", lambda self, *args, _real=ss.Shell.run, **options: _real(self, "echo busy >&2; sleep 40", timeout=60))
    answers = []
    worker = threading.Thread(target=lambda: answers.append(api("POST", "/api/ssh/phone/test")))
    worker.start()
    while b"busy" not in getattr(ss.current("phone"), "_err", b""):
        time.sleep(0.05)
    started = time.monotonic()
    asyncio.run(api.client.engine.begin_stop())
    worker.join(20)
    assert time.monotonic() - started < 10 and answers[0][0] == 200 and answers[0][1]["ok"] is False and answers[0][1]["kind"] == "closed"


@over_ssh
def test_the_stores_and_the_account_list_share_one_connection(api, server):
    """호스트 키를 다시 확인한 뒤에도 저장소 화면의 접속 상태가 계정 목록에 나온다."""
    client = api.client

    def read(refresh: bool = True) -> str:
        if refresh:
            client.post("/api/stores/refresh")
        for _ in range(200):
            stores = client.get("/api/stores").json()
            if stores["state"] != "reading" and stores["progress"] is None:
                return api("GET", "/api/ssh")[1]["accounts"][0]["state"]
            time.sleep(0.05)
        return "reading"

    add(api, server)
    assert read() == "connected"
    before = server.connections
    assert api("POST", "/api/ssh/phone/trust", {"confirm": True, "fingerprint": server.fingerprint})[0] == 200
    assert read() == "connected" and api("POST", "/api/ssh/phone/test")[1]["ok"] is True and server.connections == before + 1
    server.new_host_key()
    server.drop()
    assert read() == "failed" and api("GET", "/api/ssh")[1]["accounts"][0]["error_kind"] == "hostkey-changed" and "호스트 키" in client.get("/api/stores").json()["error"]
    assert api("POST", "/api/ssh/phone/trust", {"confirm": True, "fingerprint": server.fingerprint})[0] == 200
    assert read(refresh=False) == "connected" and client.get("/api/stores").json()["error"] is None        # 확인한 뒤에는 화면에서 다시 누르지 않아도 읽는다
    server.password = "changed"
    server.drop()
    assert read() == "failed" and api("GET", "/api/ssh")[1]["accounts"][0]["needs_password"] is True
    assert api("POST", "/api/ssh/phone/test", {"password": "changed"})[1]["ok"] is True
    assert read(refresh=False) == "connected" and client.get("/api/stores").json()["error"] is None and sa.password_of(sa.get("phone")) == "changed"


@over_ssh
def test_use_and_delete_change_the_project_file_and_the_stores(api, server):
    client = api.client
    client.get("/api/stores")
    add(api, server)
    add(api, server, "second")
    assert api("GET", "/api/ssh")[1]["used"] == ""               # 둘이면 고를 때까지 정하지 않는다
    assert api("POST", "/api/ssh/second/use") == (200, {"used": "second", "saved": True, "message": ""})
    assert yaml.safe_load(client.file.read_text(encoding="utf-8"))["target"]["ssh"] == "second" and "# 점검 대상" in client.file.read_text(encoding="utf-8")
    listed = api("GET", "/api/ssh")[1]
    assert listed["used"] == listed["wanted"] == "second" and [a["used"] for a in listed["accounts"]] == [False, True]
    client.post("/api/stores/refresh")
    for _ in range(100):
        stores = client.get("/api/stores").json()
        if stores["exposed"]:
            break
        time.sleep(0.1)
    assert "second" in stores["source"]["label"] and stores["exposed"] and PASSWORD in client.get("/api/stores/search", params={"q": PASSWORD}).text
    assert api("DELETE", "/api/ssh/second") == (200, {"removed": "second", "message": ""})
    assert not yaml.safe_load(client.file.read_text(encoding="utf-8"))["target"].get("ssh") and api("GET", "/api/ssh")[1]["used"] == "phone"
    assert api("DELETE", "/api/ssh/second")[0] == 404


def test_input_errors_never_repeat_the_password(api):
    base = {"name": "phone", "way": "network", "host": "127.0.0.1", "auth": "password"}
    for wrong in ({**base, "password": {"value": SECRET}}, {**base, "password": [SECRET]}, {**base, "password": SECRET, "port": "x"}, {"password": SECRET}, [SECRET], SECRET):
        assert api("POST", "/api/ssh", wrong)[0] in (400, 422), wrong
    assert api("POST", "/api/ssh/phone/test", {"password": [SECRET]})[0] in (400, 404, 422)
    r = api.client.post("/api/ssh", content=('{"name": "phone", "password": ' + json.dumps(SECRET) + ", broken").encode(), headers={"Content-Type": "application/json"})
    assert r.status_code in (400, 422) and "pa ss" not in r.text
    for wrong in ({**base, "password": ""}, {**base, "password": SECRET + "\n"}, {**base, "host": "", "password": SECRET}, {**base, "name": "a b/c", "password": SECRET}, {**base, "host": "-oProxyCommand=x", "password": SECRET},
                  {**base, "way": "bluetooth", "password": SECRET}, {**base, "auth": "key", "key": "/no/such/key"}):
        code, answer = api("POST", "/api/ssh", wrong)
        assert code == 400 and answer["kind"] in ("invalid", "password") and answer["detail"], (wrong["name"], answer)
    code, answer = api("POST", "/api/ssh", {**base, "port": closed_port(), "password": SECRET})
    assert code == 502 and answer["kind"] in ("refused", "timeout") and not sa.accounts()


def test_changes_from_another_origin_are_refused(api):
    for method, path in (("POST", "/api/ssh"), ("POST", "/api/ssh/phone/test"), ("POST", "/api/ssh/phone/trust"), ("POST", "/api/ssh/phone/use"), ("DELETE", "/api/ssh/phone")):
        assert api(method, path, {"name": "phone"} if method == "POST" else None, EVIL)[0] == 403, path


@pytest.mark.parametrize("target", [Target(platform="android", package=PKG, device="demo"), Target(platform="ios", package="com.example.demoapp", device="demo")], ids=["android", "simulation"])
def test_projects_that_do_not_use_an_account(tmp_path, caplog, target):
    sa.save(sa.build("phone", way="network", host="127.0.0.1", auth="agent"))
    with TestClient(create_app(Engine(load_checklist("mobile_masvs_ko"), target, run_on_start=False), allowed_hosts=("testserver",))) as client:
        api = Api(client, caplog)
        assert api("POST", "/api/ssh/phone/use")[0] == 409
        code, listed = api("GET", "/api/ssh")
        assert code == 200 and listed["used"] == "" and [a["name"] for a in listed["accounts"]] == ["phone"]
