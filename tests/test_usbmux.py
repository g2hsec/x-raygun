"""usbmuxd 클라이언트 (xraygun/usbmux.py): 기기 목록, 포트 연결, lockdownd 조회, 신뢰 상태, 포트 중계.

FakeUsbmuxd 는 127.0.0.1 의 임의 포트에서 usbmuxd 와 같은 형식으로 답하는 서버다. 연결된 iPhone 과 Apple 서비스 없이 실제 소켓으로 확인한다.
"""
from __future__ import annotations

import hashlib
import plistlib
import socket
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from xraygun import usbmux  # noqa: E402
from xraygun.usbmux import LOCKDOWN_PORT, Tunnel, UsbmuxError  # noqa: E402

UDID = "00008110-000000000000001E"
OLD_UDID = "a" * 40
VALUES = {"DeviceName": "점검용 iPhone", "ProductType": "iPhone14,2", "ProductVersion": "16.7.10", "BuildVersion": "20H350", "DeviceClass": "iPhone", "WiFiAddress": "02:00:00:00:00:00"}


def read(conn: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size and (chunk := conn.recv(size - len(data))):
        data += chunk
    return data


def echo(conn: socket.socket) -> None:
    while data := conn.recv(65536):
        conn.sendall(data)


def digest(conn: socket.socket) -> None:
    """보내는 쪽이 끝낸 뒤에만 답하는 서비스 (반만 닫힌 연결 확인용)."""
    seen = hashlib.sha256()
    while data := conn.recv(65536):
        seen.update(data)
    conn.sendall(seen.hexdigest().encode())


def banner(conn: socket.socket) -> None:
    conn.sendall(b"SSH-2.0-OpenSSH_9.7\r\n")
    conn.recv(1)


def silent(conn: socket.socket) -> None:
    """받기만 하고 답하지 않는 서비스. 상대가 끊으면 끝난다."""
    while conn.recv(65536):
        pass


class FakeUsbmuxd:
    """기기: {udid, id, type, values, pair(paired | none | revoked | locked), ports{번호: 함수}}. asked 는 받은 요청 이름."""

    def __init__(self, *devices: dict[str, Any]) -> None:
        self.devices = [{"udid": UDID, "id": 7 + n, "type": "USB", "values": VALUES, "pair": "paired", "ports": {}, **d} for n, d in enumerate(devices)]
        self.asked: list[str] = []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.address = "127.0.0.1:%d" % self.listener.getsockname()[1]
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        try:
            with conn:
                while head := read(conn, 16):
                    size, version, kind, tag = struct.unpack("<IIII", head)
                    assert (version, kind) == (1, 8)
                    ask = plistlib.loads(read(conn, size - 16))
                    self.asked.append(ask["MessageType"])
                    answer, then = self._answer(ask)
                    body = plistlib.dumps(answer)
                    conn.sendall(struct.pack("<IIII", 16 + len(body), 1, 8, tag) + body)
                    if then:
                        return then(conn)
        except OSError:
            pass

    def _answer(self, ask: dict[str, Any]) -> tuple[dict[str, Any], Callable[[socket.socket], None] | None]:
        kind = ask["MessageType"]
        if kind == "ListDevices":
            return {"DeviceList": [{"DeviceID": d["id"], "MessageType": "Attached", "Properties": {
                "ConnectionType": d["type"], "DeviceID": d["id"], "ProductID": 4776, "SerialNumber": d["udid"]}} for d in self.devices]}, None
        if kind == "ReadPairRecord":
            d = next((d for d in self.devices if d["udid"] == ask["PairRecordID"]), None)
            if d is None or d["pair"] == "none":
                return {"MessageType": "Result", "Number": 2}, None
            return {"PairRecordData": plistlib.dumps({"HostID": "HOST-1", "SystemBUID": "BUID-1"})}, None
        d = next((d for d in self.devices if d["id"] == ask["DeviceID"]), None)
        port = socket.ntohs(ask["PortNumber"])
        if d is None:
            return {"MessageType": "Result", "Number": 2}, None
        if port == LOCKDOWN_PORT:
            return {"MessageType": "Result", "Number": 0}, d.get("lockdown") or (lambda conn: self._lockdown(conn, d))
        if port not in d["ports"]:
            return {"MessageType": "Result", "Number": 3}, None
        return {"MessageType": "Result", "Number": 0}, d["ports"][port]

    def _lockdown(self, conn: socket.socket, d: dict[str, Any]) -> None:
        while head := read(conn, 4):
            ask = plistlib.loads(read(conn, struct.unpack(">I", head)[0]))
            self.asked.append(ask["Request"] + (":" + ask["Key"] if "Key" in ask else ""))
            if ask["Request"] == "StartSession":
                assert (ask["HostID"], ask["SystemBUID"]) == ("HOST-1", "BUID-1")
                answer = {"paired": {"SessionID": "S", "EnableSessionSSL": True}, "revoked": {"Error": "InvalidHostID"}, "locked": {"Error": "PasswordProtected"}}[d["pair"]]
            elif "Key" in ask:
                answer = {"Key": ask["Key"], "Value": d["values"][ask["Key"]]} if ask["Key"] in d["values"] else {"Error": "MissingValue"}
            else:
                answer = {"Value": {k: v for k, v in d["values"].items() if k not in d.get("only_by_key", ())}}
            body = plistlib.dumps({"Request": ask["Request"], **answer})
            conn.sendall(struct.pack(">I", len(body)) + body)

    def close(self) -> None:
        self.listener.close()


@pytest.fixture
def usbmuxd(monkeypatch):
    """usbmuxd(기기, …) 로 가짜 서비스를 열고 클라이언트가 그 주소를 쓰게 한다."""
    opened: list[FakeUsbmuxd] = []

    def start(*devices: dict[str, Any]) -> FakeUsbmuxd:
        opened.append(FakeUsbmuxd(*devices))
        monkeypatch.setenv(usbmux.ADDRESS_ENV, opened[-1].address)
        return opened[-1]
    yield start
    for one in opened:
        one.close()


def dial(tunnel: Tunnel) -> socket.socket:
    return socket.create_connection((tunnel.host, tunnel.port), timeout=10)


def drain(sock: socket.socket) -> bytes:
    """상대가 끊을 때까지 받은 글. 끊는 방식(FIN, RST)은 운영체제마다 다르다."""
    data = b""
    try:
        while chunk := sock.recv(65536):
            data += chunk
    except ConnectionError:
        pass
    return data


# ---------------------------------------------------------------- 목록, 연결
def test_list_devices_reads_both_connections_and_writes_the_udid_like_other_tools(usbmuxd):
    usbmuxd({"udid": UDID.replace("-", "")}, {"udid": OLD_UDID, "type": "Network"})
    assert [(d.udid, d.device_id, d.connection, d.product_id) for d in usbmux.list_devices()] == [(UDID, 7, "USB", 4776), (OLD_UDID, 8, "Network", 4776)]


def test_a_device_on_cable_and_wifi_is_reached_over_the_cable(usbmuxd):
    usbmuxd({"type": "Network"}, {"type": "USB"})
    assert usbmux.find_device(UDID.lower().replace("-", "")).device_id == 8


def test_connect_reaches_the_port_and_tells_why_it_could_not(usbmuxd):
    usbmuxd({"ports": {2222: echo}})
    with usbmux.connect(7, 2222) as sock:
        assert sock.gettimeout() is None
        sock.sendall(b"ping")
        assert sock.recv(10) == b"ping"
    for device_id, port, kind, text in ((7, 22, "refused", "기기 포트 22 연결 실패"), (99, 22, "gone", "기기 연결이 끊김")):
        with pytest.raises(UsbmuxError) as e:
            usbmux.connect(device_id, port)
        assert e.value.kind == kind and text in str(e.value)


def test_missing_service_names_what_to_install(monkeypatch):
    with socket.create_server(("127.0.0.1", 0)) as free:
        monkeypatch.setattr(usbmux, "DEFAULT_TCP", free.getsockname())
    monkeypatch.setattr(usbmux, "DEFAULT_UNIX", "/nonexistent/usbmuxd")
    monkeypatch.delenv(usbmux.ADDRESS_ENV)
    started = time.monotonic()
    with pytest.raises(UsbmuxError) as e:
        usbmux.list_devices()
    assert e.value.kind == "absent" and time.monotonic() - started < 1.8                    # Windows 는 닫힌 포트를 2초 동안 다시 시도한다
    assert "iPhone 연결 서비스(usbmuxd) 응답 없음" in str(e.value) and any(word in str(e.value) for word in ("Apple Mobile Device Service", "usbmuxd 패키지", "macOS"))


@pytest.mark.parametrize("value, text", [("nohost", "값 형식 오류"), ("127.0.0.1:0", "값 형식 오류"), ("127.0.0.1:99999", "값 형식 오류")])
def test_a_wrong_address_is_refused_with_the_format(monkeypatch, value, text):
    monkeypatch.setenv(usbmux.ADDRESS_ENV, value)
    with pytest.raises(UsbmuxError, match=text):
        usbmux.list_devices()


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="유닉스 소켓이 없는 파이썬")
def test_a_unix_socket_address_is_used(monkeypatch, tmp_path):
    fake = FakeUsbmuxd({})
    path = str(tmp_path / "mux")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen()
    threading.Thread(target=lambda: fake._serve(server.accept()[0]), daemon=True).start()
    monkeypatch.setenv(usbmux.ADDRESS_ENV, f"UNIX:{path}")
    assert [d.udid for d in usbmux.list_devices()] == [UDID]
    server.close()
    fake.close()


def test_another_program_or_a_silent_one_on_the_port_does_not_hang(monkeypatch):
    def answer(data: bytes) -> None:
        with socket.create_server(("127.0.0.1", 0)) as server:
            monkeypatch.setenv(usbmux.ADDRESS_ENV, "127.0.0.1:%d" % server.getsockname()[1])
            done = threading.Event()

            def run() -> None:
                conn, _ = server.accept()
                with conn:
                    conn.recv(4096)
                    conn.sendall(data)
                    done.wait(5)
            threading.Thread(target=run, daemon=True).start()
            try:
                usbmux.list_devices(timeout=0.4)
            finally:
                done.set()
    with pytest.raises(UsbmuxError, match="응답 형식 오류"):
        answer(b"HTTP/1.1 400 Bad Request\r\n\r\n")
    with pytest.raises(UsbmuxError) as e:
        answer(b"")
    assert e.value.kind == "timeout"


# ---------------------------------------------------------------- lockdownd
def test_lockdown_values_without_pairing(usbmuxd):
    fake = usbmuxd({"pair": "none", "only_by_key": ("DeviceName",), "values": {k: v for k, v in VALUES.items() if k != "BuildVersion"}})
    assert usbmux.lockdown_values(7) == {"DeviceName": "점검용 iPhone", "ProductType": "iPhone14,2", "ProductVersion": "16.7.10", "DeviceClass": "iPhone"}
    assert usbmux.lockdown_values(7, None)["WiFiAddress"] == "02:00:00:00:00:00"
    assert "Pair" not in fake.asked and "GetValue:DeviceName" in fake.asked                 # 기기에 신뢰 창을 띄우지 않는다


@pytest.mark.parametrize("pair, state", [("paired", "paired"), ("none", "untrusted"), ("revoked", "untrusted"), ("locked", "locked")])
def test_pair_state(usbmuxd, monkeypatch, pair, state):
    fake = usbmuxd({"pair": pair})
    assert usbmux.pair_state(usbmux.list_devices()[0]) == state
    assert "Pair" not in fake.asked


def test_pair_state_reads_the_stored_record_when_the_service_does_not_answer_it(usbmuxd, monkeypatch, tmp_path):
    fake = usbmuxd({})
    plain = fake._answer
    monkeypatch.setattr(fake, "_answer", lambda ask: ({"MessageType": "Result", "Number": 1}, None) if ask["MessageType"] == "ReadPairRecord" else plain(ask))
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("ALLUSERSPROFILE", str(tmp_path))
    device = usbmux.list_devices()[0]
    assert usbmux.pair_state(device) == "untrusted"
    (tmp_path / "Apple" / "Lockdown").mkdir(parents=True)
    (tmp_path / "Apple" / "Lockdown" / f"{UDID}.plist").write_bytes(plistlib.dumps({"HostID": "HOST-1", "SystemBUID": "BUID-1"}))
    assert usbmux.pair_state(device) == "paired"


# ---------------------------------------------------------------- 포트 중계
def test_tunnel_carries_several_connections_at_once(usbmuxd):
    usbmuxd({"ports": {22: echo}})
    with Tunnel(UDID, 22) as tunnel:
        assert tunnel.host == "127.0.0.1" and 0 < tunnel.port < 65536
        socks = [dial(tunnel) for _ in range(6)]
        for n, sock in enumerate(socks):
            sock.sendall(b"%d" % n * 1000)
        for n, sock in reversed(list(enumerate(socks))):
            assert read(sock, 1000) == b"%d" % n * 1000
            sock.close()


def test_tunnel_passes_a_half_closed_connection_on(usbmuxd):
    usbmuxd({"ports": {22: digest}})
    data = bytes(range(256)) * 8192
    with Tunnel(UDID, 22) as tunnel, dial(tunnel) as sock:
        sock.sendall(data)
        sock.shutdown(socket.SHUT_WR)
        assert drain(sock).decode() == hashlib.sha256(data).hexdigest()


def test_tunnel_finds_the_device_again_after_it_was_plugged_in_again(usbmuxd):
    fake = usbmuxd({"ports": {22: echo}})
    with Tunnel(UDID, 22) as tunnel:
        fake.devices[0]["id"] = 40
        with dial(tunnel) as sock:
            sock.sendall(b"ok")
            assert sock.recv(10) == b"ok"


def test_tunnel_hangs_up_and_keeps_the_reason_when_the_port_is_closed(usbmuxd):
    fake = usbmuxd({})
    with Tunnel(UDID, 44) as tunnel:
        with dial(tunnel) as sock:
            assert drain(sock) == b""
        assert "기기 포트 44 연결 실패" in tunnel.last_error
        fake.devices[0]["ports"][44] = echo
        with dial(tunnel) as sock:
            sock.sendall(b"ok")
            assert sock.recv(10) == b"ok" and tunnel.last_error == ""
        fake.devices.clear()
        with dial(tunnel) as sock:
            assert drain(sock) == b""
        assert "연결 없음" in tunnel.last_error
    with pytest.raises(UsbmuxError) as e:
        Tunnel(UDID, 22)
    assert e.value.kind == "gone"


def test_a_tunnel_survives_a_connection_it_could_not_accept(usbmuxd):
    usbmuxd({"ports": {22: echo}})
    with Tunnel(UDID, 22) as tunnel:
        real, failed = tunnel._listener, threading.Event()

        class Broken:
            """열린 파일 수 제한에 걸린 accept 한 번."""
            def accept(self):
                tunnel._listener = real
                failed.set()
                raise OSError(24, "Too many open files")
        tunnel._listener = Broken()
        assert failed.wait(5)
        with dial(tunnel) as sock:
            sock.sendall(b"ok")
            assert sock.recv(10) == b"ok"


def test_closing_a_tunnel_ends_its_connections_threads_and_port(usbmuxd):
    usbmuxd({"ports": {22: silent}})
    tunnel = Tunnel(UDID, 22)
    socks = [dial(tunnel) for _ in range(3)]
    until = time.monotonic() + 5
    while len(tunnel._live) < 6 and time.monotonic() < until:
        time.sleep(0.01)
    tunnel.close()
    tunnel.close()
    for sock in socks:
        assert drain(sock) == b""
        sock.close()
    with pytest.raises(OSError):
        socket.create_connection((tunnel.host, tunnel.port), timeout=3)
    while (left := [t.name for t in threading.enumerate() if t.name.startswith("usbmux-")]) and time.monotonic() < until + 5:
        time.sleep(0.01)
    assert not left and not tunnel._live
