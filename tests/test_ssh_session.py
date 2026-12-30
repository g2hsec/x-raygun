"""SSH 접속 시험 (xraygun/ssh_session.py): 시스템 ssh 로 시험용 SSH 서버(tests/fakes/ssh_server.py)에 실제로 접속한다.

이 PC 에 ssh 가 여럿이면(Windows OpenSSH, Git 의 OpenSSH) 모두 시험한다. cryptography·ssh·sh 가 없으면 생략한다."""
from __future__ import annotations

import socket
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("cryptography")

from tests.fakes.ssh_server import SshServer, find_sh, find_ssh, make_key
from xraygun import ssh_accounts as sa
from xraygun import ssh_session as ss

PROGRAMS = find_ssh()
pytestmark = pytest.mark.skipif(not PROGRAMS or find_sh() is None, reason="ssh 또는 sh 없음")
SECRET = "시험 p&w\"%1^' $x"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    """공백·한글·%·& 가 든 홈 폴더 (ssh 프로그램마다 해석이 다른 경로)."""
    folder = tmp_path / "홈 폴더 100%d"
    monkeypatch.setenv(sa.HOME_ENV, str(folder))
    monkeypatch.setattr(sa, "_memory", {})
    monkeypatch.setattr(ss, "WAITS", (0.0,))
    yield folder
    ss.close_all()


@pytest.fixture(params=PROGRAMS or [""], ids=lambda p: Path(p).parent.parent.name or "ssh")
def program(request, monkeypatch) -> str:
    monkeypatch.setenv(ss.SSH_ENV, request.param)
    return request.param


@pytest.fixture
def server():
    with SshServer(SECRET, user="mobile", banner="dropbear_2022.83") as s:
        yield s


def registered(server: SshServer, password: str | None = SECRET, **over) -> sa.Account:
    a = sa.build("Phone1", **{"way": "network", "host": "127.0.0.1", "port": server.port, "user": "mobile", "auth": "password", **over})
    return sa.save(a, password if a.auth == "password" else None, ss.fetch_host_key(a))


def failure(account: sa.Account, script: str = "echo x", **over) -> ss.SshError:
    shell = ss.session(account)
    shell.retry_now()
    with pytest.raises(ss.SshError) as e:
        shell.run(script, **over)
    assert SECRET not in str(e.value) and SECRET not in repr(e.value) and SECRET not in e.value.detail
    return e.value


# ---------------------------------------------------------------------------- 접속

def test_password_login_and_one_session_for_many_scripts(program, server):
    a = registered(server)
    assert ss.fetch_host_key(a).fingerprint == server.fingerprint and sa.get("phone1").server == "dropbear_2022.83"
    shell = ss.session(sa.get("phone1"))
    before = server.attempts
    assert shell.run("echo 한글; cd /; exit 3") == "한글\n".encode() and shell.run("cat; echo done") == b"done\n"      # 스크립트가 다음 명령을 입력으로 읽지 못한다
    assert [shell.run(f"echo {i}") for i in range(20)] == [f"{i}\n".encode() for i in range(20)]
    assert shell.run("printf 'a\\0b\\377'") == b"a\0b\xff" and len(shell.run("head -c 3000000 /dev/zero")) == 3_000_000
    assert shell.run("x='" + "a" * 100_000 + "'; echo ${#x}") == b"100000\n"
    assert (shell.logins, server.attempts - before) == (1, 1)
    assert "/var/jb/usr/bin" in shell.run("echo $PATH").decode()


def test_the_password_is_not_on_the_command_line_or_in_the_files(program, server, home, monkeypatch):
    seen = []
    real = ss.subprocess.Popen

    def popen(argv, **options):
        seen.append((argv, options.get("env") or {}))
        return real(argv, **options)

    monkeypatch.setattr(ss.subprocess, "Popen", popen)
    a = registered(server)
    ss.session(a).run("echo x")
    argv, env = next(call for call in seen if call[0][0] == program)
    hexed = SECRET.encode("utf-8").hex()
    assert not any(SECRET in part or hexed in part for part in argv) and "NumberOfPasswordPrompts=1" in argv and "StrictHostKeyChecking=yes" in argv
    assert [k for k, v in env.items() if SECRET in v or hexed in v] == ["XRAYGUN_ASKPASS_VALUE"]
    written = {p.name: p.read_bytes() for p in home.iterdir()}
    assert not any(SECRET.encode("utf-8") in data for data in written.values())
    assert not any(SECRET in command or hexed in command for command in server.commands)
    if sys.platform == "win32":
        assert not any(hexed.encode() in data for data in written.values())


def test_wrong_password_is_tried_once_and_then_waits(program, server):
    a = registered(server, "wrong pw")
    before = server.attempts
    e = failure(a)
    assert e.kind == "password" and "비밀번호 불일치" in str(e) and server.attempts - before == 1 and "wrong pw" not in str(e)
    for _ in range(3):                                          # 실시간 확인이 되풀이해도 기기에 다시 묻지 않는다
        with pytest.raises(ss.SshError):
            ss.session(a).run("echo x")
    assert server.attempts - before == 1 and ss.session(a).failure.kind == "password"


def test_server_without_password_login(program, server):
    a = registered(server)
    server.methods = ("publickey",)
    e = failure(a)
    assert e.kind == "password-off" and "PasswordAuthentication" in str(e)


def test_key_login_and_refused_key(program, tmp_path):
    line = make_key(tmp_path / "키 파일")
    with SshServer(user="root", methods=("publickey",), keys=(line,)) as server:
        a = registered(server, user="root", auth="key", key=str(tmp_path / "키 파일"))
        assert ss.session(a).run("echo key") == b"key\n"
        make_key(tmp_path / "other")
        e = failure(registered(server, user="root", auth="key", key=str(tmp_path / "other")))
        assert e.kind == "auth" and "authorized_keys" in str(e)


# ---------------------------------------------------------------------------- 호스트 키

def test_unknown_and_changed_host_keys_are_refused(program, server):
    a = sa.save(sa.build("Phone1", way="network", host="127.0.0.1", port=server.port, user="mobile", auth="password"), SECRET)
    before = server.attempts
    e = failure(a)
    assert e.kind == "hostkey" and server.connections == 0 and "xraygun ssh trust Phone1" in str(e)
    a = sa.trust(a, ss.fetch_host_key(a))
    assert ss.session(a).run("echo ok") == b"ok\n"
    server.new_host_key()
    server.drop()
    e = failure(a)
    assert e.kind == "hostkey-changed" and "xraygun ssh trust Phone1" in str(e) and server.attempts - before == 1          # 비밀번호를 보내지 않는다
    a = sa.trust(a, ss.fetch_host_key(a))
    assert ss.session(a).run("echo ok") == b"ok\n"


# ---------------------------------------------------------------------------- 끊김과 시간 초과

def test_a_dropped_session_reconnects_by_itself(program, server):
    shell = ss.session(registered(server))
    assert shell.run("echo 1") == b"1\n"
    server.drop()
    assert shell.run("echo 2") == b"2\n" and shell.logins == 2
    server.drop()
    time.sleep(0.3)
    assert shell.run("echo 3") == b"3\n" and shell.logins == 3


def test_slow_and_large_commands_are_stopped(program, server):
    a = registered(server)
    started = time.monotonic()
    e = failure(a, "sleep 20", timeout=1)
    assert e.kind == "command-timeout" and time.monotonic() - started < 10
    assert failure(a, "head -c 5000000 /dev/zero", limit=1_000_000).kind == "too-large"
    assert ss.session(a).run("echo back") == b"back\n"


def test_closing_stops_a_running_command_at_once(program, server):
    shell, seen = ss.session(registered(server)), []

    def work():
        try:
            shell.run("echo start >&2; sleep 30")
        except ss.SshError as e:
            seen.append(e.kind)

    worker = threading.Thread(target=work)
    worker.start()
    while b"start" not in shell._err:
        time.sleep(0.05)
    started = time.monotonic()
    ss.close_session("Phone1")
    worker.join(10)
    assert time.monotonic() - started < 8 and seen == ["closed"] and shell.logins == 1 and not shell.connected and shell.failure is None        # 다시 접속하지 않는다
    assert ss.current("phone1") is shell and shell.run("echo again") == b"again\n"      # 닫은 접속은 다음에 쓸 때 다시 열린다
    ss.session(sa.save(sa.get("phone1"), "changed"))
    with pytest.raises(ss.SshError):                            # 내용이 바뀐 계정의 예전 접속은 다시 열지 않는다
        shell.run("echo x")
    assert shell.logins == 2


def test_closed_ports_and_other_servers(program, server):
    a = registered(server)
    port = server.port
    server.close()
    e = failure(a)
    assert e.kind == "refused" and f"127.0.0.1:{port}" in str(e)
    with pytest.raises(ss.SshError) as e:
        ss.fetch_host_key(a)
    assert e.value.kind == "refused"


def test_waits_between_failures_grow_until_asked_again(program, server, monkeypatch):
    monkeypatch.setattr(ss, "WAITS", (30.0,))
    a = registered(server)
    server.close()
    first = failure(a)
    shell = ss.session(a)
    started = time.monotonic()
    with pytest.raises(ss.SshError) as e:
        shell.run("echo x")
    assert e.value is first and time.monotonic() - started < 0.5
    shell.retry_now()
    with pytest.raises(ss.SshError) as e:
        shell.run("echo x")
    assert e.value is not first


def test_threads_share_one_session(program, server):
    shell, out = ss.session(registered(server)), {}
    threads = [threading.Thread(target=lambda i=i: out.setdefault(i, shell.run(f"echo {i}"))) for i in range(6)]
    [t.start() for t in threads]
    [t.join(60) for t in threads]
    assert out == {i: f"{i}\n".encode() for i in range(6)} and shell.logins == 1


# ---------------------------------------------------------------------------- USB 중계

class FakeMuxError(RuntimeError):
    pass


def fake_usbmux(monkeypatch, server_port, devices=("00008101-000A1B2C3D4E5F67",), error=""):
    opened = []

    class Tunnel:
        host, last_error = "127.0.0.1", error

        def __init__(self, udid, port):
            opened.append([udid, port, True])
            self.port, self._entry = server_port, opened[-1]

        def close(self):
            self._entry[2] = False

    module = SimpleNamespace(Tunnel=Tunnel, UsbmuxError=FakeMuxError, list_devices=lambda: [SimpleNamespace(udid=u, connection="USB") for u in devices])
    monkeypatch.setitem(sys.modules, "xraygun.usbmux", module)
    monkeypatch.setattr("xraygun.usbmux", module, raising=False)
    return opened


def test_usb_accounts_go_through_the_tunnel_with_the_same_host_key(server, monkeypatch):
    opened = fake_usbmux(monkeypatch, server.port)
    a = registered(server, way="usb", host="", port=22)
    assert ss.session(a).run("echo usb") == b"usb\n" and opened[-1] == ["00008101-000A1B2C3D4E5F67", 22, True]
    ss.close_all()
    assert not any(alive for *_, alive in opened)               # 중계를 남기지 않는다


def test_usb_accounts_work_through_the_real_usbmux_client(server, monkeypatch):
    """xraygun/usbmux.py 의 중계를 그대로 쓰고 usbmuxd 만 시험용으로 바꾼다."""
    from tests.test_usbmux import FakeUsbmuxd

    def pump(source, sink):
        try:
            while data := source.recv(65536):
                sink.sendall(data)
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def to_server(conn):
        with socket.create_connection(("127.0.0.1", server.port)) as phone:
            back = threading.Thread(target=pump, args=(phone, conn), daemon=True)
            back.start()
            pump(conn, phone)
            back.join(10)

    muxd = FakeUsbmuxd({"ports": {22: to_server}})
    monkeypatch.setenv("USBMUXD_SOCKET_ADDRESS", muxd.address)
    try:
        a = registered(server, way="usb", host="", port=22)
        assert ss.session(a).run("# " + "y" * 200_000 + "\nhead -c 300000 /dev/zero | tr '\\000' x") == b"x" * 300_000
        server.drop()
        assert ss.session(a).run("echo again") == b"again\n"     # 끊기면 중계도 새로 연다
        closed = sa.build("usb2", port=23, auth="password")
        with pytest.raises(ss.SshError) as e:
            ss.fetch_host_key(closed)
        assert e.value.kind == "tunnel" and "거부" in str(e.value)
    finally:
        ss.close_all()
        muxd.listener.close()


@pytest.mark.parametrize("devices,text", [((), "연결된 iOS 기기 없음"), (("A" * 25, "B" * 25), "2대")])
def test_usb_without_exactly_one_phone(server, monkeypatch, devices, text):
    fake_usbmux(monkeypatch, server.port, devices)
    a = sa.build("usb1", auth="password")
    with pytest.raises(ss.SshError, match=text) as e:
        ss.fetch_host_key(a)
    assert e.value.kind == "tunnel"


def test_tunnel_errors_explain_a_closed_connection(monkeypatch):
    fake_usbmux(monkeypatch, 1, error="기기의 22번 포트 연결 거부")
    a = sa.build("usb1", auth="password")
    e = ss.diagnose(a, 255, "Connection closed by 127.0.0.1 port 50000", "기기의 22번 포트 연결 거부")
    assert e.kind == "tunnel" and "22번 포트" in str(e)


# ---------------------------------------------------------------------------- 오류 분류

@pytest.mark.parametrize("stderr,kind", [
    ("Unable to negotiate with 192.0.2.7 port 22: no matching key exchange method found. Their offer: diffie-hellman-group1-sha1", "algorithms"),
    ("mobile@192.0.2.7: Permission denied (publickey).", "password-off"), ("mobile@192.0.2.7: Permission denied (publickey,password).", "password"),
    ("ssh: connect to host 192.0.2.7 port 22: Connection refused", "refused"), ("ssh: connect to host 192.0.2.7 port 22: No route to host", "unreachable"),
    ("ssh: connect to host 192.0.2.7 port 22: Connection timed out", "timeout"), ("ssh: Could not resolve hostname iphone.local: Name or service not known", "resolve"),
    ("CreateProcessW failed error:193\nssh_askpass: posix_spawnp: Unknown error\nmobile@192.0.2.7: Permission denied (password).", "askpass"), ("sh: command not found", "no-shell"), ("", "closed")])
def test_failures_are_explained(stderr, kind):
    a = sa.build("p", way="network", host="192.0.2.7", user="mobile", auth="password")
    e = ss.diagnose(a, 255, stderr)
    assert e.kind == kind and "{" not in str(e)
