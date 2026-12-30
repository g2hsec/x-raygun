"""xraygun ssh 명령 시험 (xraygun/cli_ssh.py). 접속은 시험용 SSH 서버와 가짜 iPhone 폴더로 한다."""
from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tests.fakes.iphone_fakes import CARD, PASSWORD, PKG, TOKEN, IPhone
from xraygun import cli, cli_ssh, known
from xraygun import ssh_accounts as sa
from xraygun import ssh_session as ss
from xraygun.config import load_project
from xraygun.stores import ios_source as ios

try:
    from tests.fakes.ssh_server import SshServer, find_sh, find_ssh
    READY = bool(find_ssh()) and find_sh() is not None
except ImportError:                                             # cryptography 없음
    READY = False
over_ssh = pytest.mark.skipif(not READY, reason="cryptography, ssh, sh 가운데 없는 것이 있음")
SECRET = "pa ss'\"%d€비밀"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv(sa.HOME_ENV, str(tmp_path / "home"))
    monkeypatch.setenv("COLUMNS", "240")
    monkeypatch.setattr(sa, "_memory", {})
    monkeypatch.setattr(ss, "WAITS", (0.0,))
    monkeypatch.chdir(tmp_path)
    yield
    ss.close_all()


@pytest.fixture
def server(tmp_path, monkeypatch):
    phone = IPhone(tmp_path / "fake phone")
    monkeypatch.setattr(ios, "ROOT", phone.root.as_posix())
    with SshServer(SECRET, path=(str(phone.bin),)) as s:
        yield s


@pytest.fixture
def project(tmp_path) -> Path:
    path = tmp_path / "ios.yaml"
    path.write_text(f"# 점검 대상\ntarget:\n  platform: ios\n  package: {PKG}\n  evidence_dir: {json.dumps(str(tmp_path / 'evidence'))}\n", encoding="utf-8")
    return path


def typed(monkeypatch, *passwords: str, answer: str | None = None) -> None:
    """터미널에서 실행한 것처럼 비밀번호와 지문 확인을 입력한다."""
    left = list(passwords)
    monkeypatch.setattr(cli_ssh, "_has_console", lambda: True)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": left.pop(0))
    if answer is not None:
        monkeypatch.setattr(cli, "_stdin_interactive", lambda: True)
        monkeypatch.setattr("builtins.input", lambda prompt="": answer)


def run(capsys, *args: str) -> tuple[int, str, str]:
    code = cli.main(["ssh", *args])
    out, err = capsys.readouterr()
    assert SECRET not in out + err and json.dumps(SECRET)[1:-1] not in out + err
    return code, out, err


def add(capsys, monkeypatch, server, name: str = "phone", *more: str) -> tuple[int, str, str]:
    typed(monkeypatch, SECRET, SECRET)
    return run(capsys, "add", name, "--host", f"127.0.0.1:{server.port}", "--fingerprint", server.fingerprint, *more)


# ---------------------------------------------------------------------------- 인자

def test_usage_and_refused_arguments(capsys):
    assert run(capsys)[0] == 1
    code, _, err = run(capsys, "add", "p", "--host", "10.0.0.1", "--password", "typed-here")
    assert code == 1 and "명령줄" in err and "typed-here" not in err
    assert "형식 오류" in run(capsys, "add", "p", "--host", "10.0.0.1:ssh")[2] and "형식 오류" in run(capsys, "add", "p", "--host", "10.0.0.1:22", "--port", "23")[2]
    assert "--no-remember" in run(capsys, "add", "p", "--agent", "--no-remember")[2]
    assert run(capsys, "add", "p", "--usb", "--host", "10.0.0.1")[0] == 1 and run(capsys, "add", "a/b", "--agent")[0] == 1
    assert run(capsys, "test", "nobody")[0] == 1 and run(capsys, "remove", "nobody")[0] == 1 and run(capsys, "trust", "nobody")[0] == 1
    assert "xraygun ssh add" in run(capsys, "list")[1] and not sa.home().exists()


# ---------------------------------------------------------------------------- 등록

@over_ssh
def test_an_account_is_stored_only_after_the_fingerprint_is_agreed(capsys, monkeypatch, server):
    where = ("add", "phone", "--host", f"127.0.0.1:{server.port}")
    code, _, err = run(capsys, *where)                          # 터미널이 아니면 지문을 물을 수 없다
    assert code == 1 and "--fingerprint" in err and server.fingerprint in err
    typed(monkeypatch, SECRET, SECRET, answer="n")
    assert run(capsys, *where)[0] == 1 and not sa.accounts()
    assert "지문과 다름" in run(capsys, *where, "--fingerprint", "SHA256:" + "A" * 43)[2] and not sa.accounts()
    typed(monkeypatch, SECRET, "other", answer="y")
    assert "다름" in run(capsys, *where)[2] and not sa.accounts()
    typed(monkeypatch, SECRET, SECRET, answer="y")
    code, out, err = run(capsys, *where)
    assert code == 0 and "SSH 계정 등록: phone" in out and server.fingerprint in err and "xraygun ssh test phone" in out
    assert sa.password_of(sa.get("phone")) == SECRET and server.attempts == 0       # 등록만으로는 로그인하지 않는다
    code, out, _ = run(capsys, "list", "--json")
    listed = json.loads(out)["accounts"][0]
    assert code == 0 and listed["has_password"] is True and "password" not in listed and listed["host_key"]["fingerprint"] == server.fingerprint
    table = run(capsys, "list")[1]
    assert "phone" in table and server.fingerprint in table


@over_ssh
def test_the_password_can_come_from_standard_input(capsys, monkeypatch, server):
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(SECRET.encode("utf-8") + b"\r\nnext line\n"), encoding="utf-8"))
    code, out, _ = run(capsys, "add", "phone", "--host", f"127.0.0.1:{server.port}", "--password", "-", "--fingerprint", server.fingerprint, "--json")
    assert code == 0 and json.loads(out)["has_password"] is True and sa.password_of(sa.get("phone")) == SECRET


@over_ssh
def test_a_password_that_is_not_kept_is_asked_every_time(capsys, monkeypatch, server):
    code, out, _ = run(capsys, "add", "phone", "--host", f"127.0.0.1:{server.port}", "--no-remember", "--fingerprint", server.fingerprint)
    assert code == 0 and "접속할 때마다" in out and not sa.get("phone").kept
    typed(monkeypatch, SECRET)
    assert run(capsys, "test", "phone")[0] == 0
    assert SECRET not in "".join(p.read_text(encoding="utf-8", errors="replace") for p in sa.home().iterdir())


@over_ssh
def test_a_run_without_a_console_is_told_instead_of_waiting(capsys, monkeypatch, server):
    """Windows 의 getpass 는 표준 입력이 파일이나 NUL 이어도 콘솔에서 입력을 기다린다."""
    monkeypatch.setattr("getpass.getpass", lambda prompt="": pytest.fail("입력을 기다림"))
    where = ("add", "phone", "--host", f"127.0.0.1:{server.port}", "--fingerprint", server.fingerprint)
    code, _, err = run(capsys, *where)
    assert code == 1 and "--password -" in err and not sa.accounts()
    assert run(capsys, *where, "--no-remember")[0] == 0 and "--password -" in run(capsys, "test", "phone")[2]
    for stdin in (subprocess.DEVNULL, subprocess.PIPE):
        done = subprocess.run([sys.executable, "-c", "from xraygun import cli_ssh; print(cli_ssh._has_console())"], stdin=stdin, capture_output=True, text=True, timeout=60, cwd=Path(cli.__file__).parents[1])
        assert done.stdout.strip() == "False", done.stderr


@over_ssh
def test_adding_again_keeps_what_is_not_given(capsys, monkeypatch, server):
    """오류 문구가 안내하는 `xraygun ssh add phone` 만으로 비밀번호를 다시 입력할 수 있어야 한다."""
    assert add(capsys, monkeypatch, server, "phone", "--user", "mobile")[0] == 0
    typed(monkeypatch, "new", "new")
    code, out, _ = run(capsys, "add", "phone")
    a = sa.get("phone")
    assert code == 0 and "변경" in out and (a.way, a.host, a.port, a.user, a.auth) == ("network", "127.0.0.1", server.port, "mobile", "password") and sa.password_of(a) == "new"
    assert run(capsys, "add", "phone", "--no-remember")[0] == 0 and run(capsys, "add", "phone", "--user", "root")[0] == 0
    a = sa.get("phone")
    assert (a.user, a.remember, a.kept) == ("root", False, "")
    typed(monkeypatch, "kept", "kept")
    assert run(capsys, "add", "phone", "--password")[0] == 0 and sa.get("phone").remember is True
    assert "USB" in run(capsys, "add", "phone", "--usb")[2]     # 접속 방법을 바꾸면 주소는 남기지 않는다


@over_ssh
def test_a_changed_host_key_needs_trust(capsys, monkeypatch, server):
    assert add(capsys, monkeypatch, server)[0] == 0
    old = server.fingerprint
    server.new_host_key()
    code, _, err = run(capsys, "test", "phone")
    assert code == 1 and "xraygun ssh trust phone" in err and server.attempts == 0       # 바뀐 키의 서버에는 비밀번호를 보내지 않는다
    code, _, err = run(capsys, "trust", "phone")
    assert code == 1 and old in err and server.fingerprint in err
    assert run(capsys, "test", "phone")[0] == 1
    code, out, _ = run(capsys, "trust", "phone", "--fingerprint", server.fingerprint)
    assert code == 0 and server.fingerprint in out and run(capsys, "test", "phone")[0] == 0
    assert "등록한 키와 같음" in run(capsys, "trust", "phone")[1]


# ---------------------------------------------------------------------------- 접속 확인, 선택, 삭제

@over_ssh
def test_test_reports_the_phone_and_the_app(capsys, monkeypatch, server, project):
    assert add(capsys, monkeypatch, server)[0] == 0
    code, out, _ = run(capsys, "test", "phone")
    assert code == 0 and "접속 성공: phone" in out and "rootless" in out and "대상 앱: 확인 안 함" in out
    code, out, _ = run(capsys, "test", "phone", "-p", str(project))
    assert code == 0 and PKG in out and f"group.{PKG}" in out
    found = json.loads(run(capsys, "test", "phone", "-p", str(project), "--json")[1])
    assert found["jailbreak"] == "rootless" and found["app"]["found"] and found["tools"]
    project.write_text(project.read_text(encoding="utf-8").replace(PKG, "com.example.absent"), encoding="utf-8")
    assert run(capsys, "test", "phone", "-p", str(project))[0] == 1
    server.password = "changed"
    code, _, err = run(capsys, "test", "phone")
    assert code == 1 and "비밀번호" in err


@over_ssh
def test_use_and_remove_follow_the_project_file(capsys, monkeypatch, server, project):
    assert add(capsys, monkeypatch, server)[0] == 0 and add(capsys, monkeypatch, server, "second")[0] == 0
    assert "계정 미정" in run(capsys, "list", "-p", str(project))[1]
    assert run(capsys, "use", "second", "-p", str(project))[0] == 0
    assert yaml.safe_load(project.read_text(encoding="utf-8"))["target"]["ssh"] == "second" and "# 점검 대상" in project.read_text(encoding="utf-8")
    assert json.loads(run(capsys, "list", "-p", str(project), "--json")[1])["used"] == "second"
    code, out, _ = run(capsys, "remove", "second", "-p", str(project))
    assert code == 0 and "target.ssh 비움" in out and [a.name for a in sa.accounts()] == ["phone"]
    assert not yaml.safe_load(project.read_text(encoding="utf-8"))["target"].get("ssh")
    assert run(capsys, "use", "phone")[0] == 1                  # 설정 파일 없음
    project.write_text(project.read_text(encoding="utf-8").replace("platform: ios", "platform: android"), encoding="utf-8")
    assert "iOS 프로젝트" in run(capsys, "use", "phone", "-p", str(project))[2]


# ---------------------------------------------------------------------------- scan

@over_ssh
def test_scan_reads_the_stores_once(capsys, monkeypatch, server, project):
    assert add(capsys, monkeypatch, server)[0] == 0
    code, out, err = run(capsys, "scan", "-p", str(project))
    assert code == 0 and PASSWORD in out and CARD in out and "phone" in out and "ssh scan --store" in out
    code, out, _ = run(capsys, "scan", "phone", "-p", str(project), "--store", "ud", "--json")
    data = json.loads(out)
    assert code == 0 and data["package"] == PKG and TOKEN in out and all(t["rows"] for t in data["tables"])
    assert not ss.current("phone").connected                    # 읽은 뒤에는 접속을 닫는다


def test_scan_marks_a_registered_value_under_a_name_without_meaning(capsys, project, tmp_path):
    folder = tmp_path / "evidence" / "dump" / "20261228-100000_files"
    folder.mkdir(parents=True)
    (folder / "state.json").write_text(json.dumps({"k7": "blue river stone"}), encoding="utf-8")
    (folder / "manifest.json").write_text(json.dumps({"schema": "xraygun.dump/1", "kind": "files", "package": PKG, "platform": "ios", "error": None,
                                                      "files": [{"source": "Documents/state.json", "file": "state.json", "size": 24, "modified": 1_700_000_000}]}), encoding="utf-8")
    code, out, _ = run(capsys, "scan", "-p", str(project), "--json")
    assert code == 0 and json.loads(out)["exposed"] == 0
    keeper = known.Keeper.of(load_project(project))
    keeper.book.add("blue river stone", "비밀번호")
    code, out, _ = run(capsys, "scan", "-p", str(project), "--json")
    assert code == 0 and json.loads(out)["exposed"] == 1 and "blue river stone" in out
    assert not known.values()                                   # 읽은 뒤에는 목록을 비운다


def test_a_piped_password_that_cannot_be_read_is_refused(monkeypatch):
    """글자를 물음표로 바꿔 틀린 비밀번호를 저장하지 않는다."""
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO("비밀".encode("cp949") + b"\n"), encoding="utf-8"))
    with pytest.raises(cli.CliError, match="표준 입력의 글자를 읽을 수 없음"):
        cli_ssh._piped()


def test_scan_without_an_account_or_a_dump_says_what_to_do(capsys, project, tmp_path):
    code, _, err = run(capsys, "scan", "-p", str(project))
    assert code == 1 and "xraygun ssh add" in err
    folder = tmp_path / "evidence" / "dump" / "20261228-100000_files"
    folder.mkdir(parents=True)
    (folder / "state.json").write_text(json.dumps({"user_pw": PASSWORD}), encoding="utf-8")
    (folder / "manifest.json").write_text(json.dumps({"schema": "xraygun.dump/1", "kind": "files", "package": PKG, "platform": "ios", "error": None,
                                                      "files": [{"source": "Documents/state.json", "file": "state.json", "size": 24, "modified": 1_700_000_000}]}), encoding="utf-8")
    code, out, err = run(capsys, "scan", "-p", str(project))
    assert code == 0 and PASSWORD in out and "xraygun ssh add" in err
    assert run(capsys, "scan", "nobody", "-p", str(project))[0] == 1 and run(capsys, "scan", "-p", str(project), "--store", "없는저장소")[0] == 1
