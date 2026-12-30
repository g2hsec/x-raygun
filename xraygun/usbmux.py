"""usbmuxd 클라이언트: 외부 도구(libimobiledevice) 없이 USB 로 연결된 iPhone·iPad 를 찾고 기기의 TCP 포트에 접속한다.

usbmuxd 는 Windows 에서 Apple Mobile Device Service(iTunes 또는 Apple Devices 앱), macOS 에서 시스템 기본 서비스, Linux 에서 usbmuxd 패키지가 제공한다.
- 접속 주소: Windows 127.0.0.1:27015, macOS·Linux /var/run/usbmuxd. 환경 변수 USBMUXD_SOCKET_ADDRESS(`UNIX:/경로` 또는 `주소:포트`)가 있으면 그 값
- 프로토콜: 16바이트 머리(길이·버전 1·종류 8·번호, 리틀 엔디언) + XML plist. Connect 가 성공한 소켓은 그대로 기기 포트와 이어진다
- lockdownd(62078): 4바이트 길이(빅 엔디언) + XML plist. 이 모듈은 페어링 요청(Pair)을 보내지 않는다: 기기에 신뢰 확인 창을 띄우지 않고 기기 상태를 바꾸지 않는다

공개 함수: list_devices, find_device, connect, lockdown_values, pair_state, Tunnel. 실패는 모두 UsbmuxError(한국어 문장).
"""
from __future__ import annotations

import os
import plistlib
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_TCP = ("127.0.0.1", 27015)
DEFAULT_UNIX = "/var/run/usbmuxd"
ADDRESS_ENV = "USBMUXD_SOCKET_ADDRESS"
WINDOWS_SERVICE = "Apple Mobile Device Service"
LOCKDOWN_PORT = 62078
LOCKDOWN_KEYS = ("DeviceName", "ProductType", "ProductVersion", "BuildVersion", "DeviceClass")
TIMEOUT = 5.0
MAX_MESSAGE = 16 * 1024 * 1024          # 이보다 긴 길이 값은 usbmuxd·lockdownd 가 아닌 다른 서비스의 응답
_HEADER = struct.Struct("<IIII")
_PLIST_VERSION, _PLIST_MESSAGE = 1, 8
_CLIENT = {"ClientVersionString": "xraygun", "ProgName": "xraygun", "kLibUSBMuxVersion": 3}
RESULT_NO_DEVICE, RESULT_REFUSED = 2, 3
_RESULT_TEXT = {1: "usbmuxd 가 지원하지 않는 요청", RESULT_NO_DEVICE: "기기 연결이 끊김 → USB 케이블 확인",
                RESULT_REFUSED: "기기가 연결을 거부 (해당 포트를 여는 서비스 없음)", 6: "usbmuxd 프로토콜 버전 불일치 → iTunes 또는 usbmuxd 갱신"}


class UsbmuxError(RuntimeError):
    """message 는 화면에 그대로 쓰는 한국어 문장. kind 는 원인 구분: absent(usbmuxd 미동작) | timeout | refused(포트 닫힘) | gone(기기 없음) | error."""

    def __init__(self, message: str, kind: str = "error"):
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True)
class MuxDevice:
    udid: str
    device_id: int                      # usbmuxd 가 연결마다 새로 붙이는 번호 (다시 꽂으면 바뀜)
    connection: str                     # "USB" | "Network"
    product_id: int = 0


# ---------------------------------------------------------------- usbmuxd 접속

def service_hint() -> str:
    """usbmuxd 가 응답하지 않을 때 이 PC 에서 할 일."""
    if sys.platform == "win32":
        import winreg
        try:
            winreg.CloseKey(winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{WINDOWS_SERVICE}"))
        except OSError:
            return f"iTunes 또는 Apple Devices 앱 설치 ({WINDOWS_SERVICE} 가 함께 설치됨), 설치했으면 앱을 한 번 실행"
        return f"중지된 '{WINDOWS_SERVICE}' 서비스 시작 (services.msc 또는 관리자 명령 net start \"{WINDOWS_SERVICE}\")"
    if sys.platform == "darwin":
        return "macOS 기본 서비스이므로 iPhone 을 다시 연결하거나 재부팅"
    return "usbmuxd 패키지 설치 (sudo apt install usbmuxd) 후 iPhone 다시 연결"


def _address() -> tuple[int, Any]:
    text = os.environ.get(ADDRESS_ENV, "").strip()
    path = text[5:] if text.upper().startswith("UNIX:") else text if text.startswith("/") else ""
    if not text and sys.platform != "win32":
        path = DEFAULT_UNIX
    if path:
        if not hasattr(socket, "AF_UNIX"):
            raise UsbmuxError(f"{ADDRESS_ENV}={text}: 이 PC 의 파이썬은 유닉스 소켓을 지원하지 않음 → 주소:포트 형식으로 지정")
        return socket.AF_UNIX, path
    if not text:
        return socket.AF_INET, DEFAULT_TCP
    host, _, port = text.rpartition(":")
    host = host.strip("[]")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise UsbmuxError(f"{ADDRESS_ENV} 값 형식 오류: {text} (UNIX:/경로 또는 주소:포트)")
    return socket.AF_INET6 if ":" in host else socket.AF_INET, (host, int(port))


def _open(timeout: float) -> socket.socket:
    family, address = _address()
    where = address if isinstance(address, str) else f"{address[0]}:{address[1]}"
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(min(timeout, 1.0))                          # 같은 PC 의 서비스는 바로 받는다. Windows 는 닫힌 포트를 2초 동안 다시 시도한다
    try:
        sock.connect(address)
    except OSError as e:
        sock.close()
        raise UsbmuxError(f"iPhone 연결 서비스(usbmuxd) 응답 없음 ({where}) → {f'환경 변수 {ADDRESS_ENV} 의 주소 확인' if os.environ.get(ADDRESS_ENV) else service_hint()}", "absent") from e
    sock.settimeout(timeout)
    return sock


def _receive(sock: socket.socket, size: int, who: str) -> bytes:
    data = bytearray()
    while len(data) < size:
        try:
            chunk = sock.recv(size - len(data))
        except socket.timeout as e:
            raise UsbmuxError(f"{who} 응답 시간 초과", "timeout") from e
        except OSError as e:
            raise UsbmuxError(f"{who} 연결 끊김: {e}") from e
        if not chunk:
            raise UsbmuxError(f"{who} 가 응답 없이 연결을 끊음")
        data.extend(chunk)
    return bytes(data)


def _send(sock: socket.socket, data: bytes, who: str) -> None:
    try:
        sock.sendall(data)
    except socket.timeout as e:
        raise UsbmuxError(f"{who} 응답 시간 초과", "timeout") from e
    except OSError as e:
        raise UsbmuxError(f"{who} 연결 끊김: {e}") from e


def _parse(body: bytes, who: str) -> dict[str, Any]:
    try:
        data = plistlib.loads(body)
    except Exception as e:  # noqa: BLE001 - plistlib 는 입력에 따라 여러 종류의 예외를 낸다
        raise UsbmuxError(f"{who} 응답 해석 실패: {type(e).__name__}") from e
    if not isinstance(data, dict):
        raise UsbmuxError(f"{who} 응답 형식 오류")
    return data


def _request(sock: socket.socket, message: str, **fields: Any) -> dict[str, Any]:
    body = plistlib.dumps({"MessageType": message, **_CLIENT, **fields})
    _send(sock, _HEADER.pack(_HEADER.size + len(body), _PLIST_VERSION, _PLIST_MESSAGE, 1) + body, "usbmuxd")
    length, _, kind, _ = _HEADER.unpack(_receive(sock, _HEADER.size, "usbmuxd"))
    if kind != _PLIST_MESSAGE or not _HEADER.size <= length <= MAX_MESSAGE:
        raise UsbmuxError("usbmuxd 응답 형식 오류 (다른 프로그램이 이 포트를 사용 중일 수 있음)")
    return _parse(_receive(sock, length - _HEADER.size, "usbmuxd"), "usbmuxd")


# ---------------------------------------------------------------- 기기 목록·연결

def format_udid(text: str) -> str:
    """usbmuxd 는 A12 이후 기기의 24자리 UDID 를 붙임표 없이 줄 때가 있다: idevice_id·Xcode·frida 표기(8자리-16자리)로 맞춘다."""
    text = text.strip("\0 ")
    return f"{text[:8]}-{text[8:]}" if len(text) == 24 and "-" not in text else text


def same_udid(a: str, b: str) -> bool:
    return a.replace("-", "").lower() == b.replace("-", "").lower()


def list_devices(timeout: float = TIMEOUT) -> list[MuxDevice]:
    """연결된 iOS 기기 목록. 한 기기가 USB 와 Wi-Fi 로 함께 보이면 두 항목이다."""
    with _open(timeout) as sock:
        reply = _request(sock, "ListDevices")
    if "DeviceList" not in reply:
        raise UsbmuxError(f"usbmuxd 기기 목록 조회 실패: {_result_text(reply)}")
    out = []
    for item in reply["DeviceList"]:
        props = item.get("Properties") or {}
        udid = format_udid(str(props.get("SerialNumber") or props.get("USBSerialNumber") or ""))
        if udid:
            out.append(MuxDevice(udid, int(props.get("DeviceID") or item.get("DeviceID") or 0), str(props.get("ConnectionType") or "USB"), int(props.get("ProductID") or 0)))
    return out


def find_device(udid: str, timeout: float = TIMEOUT) -> MuxDevice:
    """udid 의 현재 연결. USB 와 Wi-Fi 로 함께 연결돼 있으면 USB 를 고른다."""
    found = [d for d in list_devices(timeout) if same_udid(d.udid, udid)]
    if not found:
        raise UsbmuxError(f"iOS 기기 {udid} 연결 없음 → USB 케이블과 화면 잠금 해제 확인", "gone")
    return min(found, key=lambda d: d.connection != "USB")


def _result_text(reply: dict[str, Any]) -> str:
    number = reply.get("Number")
    return _RESULT_TEXT.get(number) or f"usbmuxd 결과 코드 {number}"  # type: ignore[arg-type]


def connect(device_id: int, port: int, timeout: float = TIMEOUT) -> socket.socket:
    """기기의 TCP 포트에 이어진 소켓 (시간 제한 없음). 닫는 일은 호출한 쪽이 한다."""
    sock = _open(timeout)
    try:
        reply = _request(sock, "Connect", DeviceID=device_id, PortNumber=socket.htons(port))
        if reply.get("Number") != 0:
            kind = {RESULT_NO_DEVICE: "gone", RESULT_REFUSED: "refused"}.get(reply.get("Number"), "error")  # type: ignore[arg-type]
            raise UsbmuxError(f"기기 포트 {port} 연결 실패: {_result_text(reply)}", kind)
        sock.settimeout(None)
    except BaseException:
        sock.close()
        raise
    return sock


# ---------------------------------------------------------------- lockdownd

def _lockdown(sock: socket.socket, request: str, **fields: Any) -> dict[str, Any]:
    body = plistlib.dumps({"Label": "xraygun", "Request": request, **fields})
    _send(sock, struct.pack(">I", len(body)) + body, "lockdownd")
    length = struct.unpack(">I", _receive(sock, 4, "lockdownd"))[0]
    if length > MAX_MESSAGE:
        raise UsbmuxError("lockdownd 응답 형식 오류")
    return _parse(_receive(sock, length, "lockdownd"), "lockdownd")


def lockdown_values(device_id: int, keys: tuple[str, ...] | None = LOCKDOWN_KEYS, timeout: float = TIMEOUT) -> dict[str, Any]:
    """페어링 없이 읽히는 기기 정보. 읽지 못한 키는 빠진다 (잠긴 기기·신뢰 전 기기는 일부만 준다). keys 가 None 이면 기기가 주는 값 전체."""
    with connect(device_id, LOCKDOWN_PORT, timeout) as sock:
        sock.settimeout(timeout)
        whole = _lockdown(sock, "GetValue").get("Value")
        values = dict(whole) if isinstance(whole, dict) else {}
        for key in keys or ():
            if key not in values:
                values[key] = _lockdown(sock, "GetValue", Key=key).get("Value")
    return {k: v for k, v in values.items() if (keys is None or k in keys) and v not in (None, "")}


def _pair_record(udid: str, timeout: float) -> dict[str, Any] | None:
    """이 PC 에 저장된 페어링 기록. 기록이 없으면 None. usbmuxd 가 조회를 지원하지 않으면 저장 폴더를 읽는다."""
    with _open(timeout) as sock:
        reply = _request(sock, "ReadPairRecord", PairRecordID=udid)
    data = reply.get("PairRecordData")
    if isinstance(data, bytes):
        return _parse(data, "페어링 기록")
    if reply.get("Number") == RESULT_NO_DEVICE:             # ENOENT: 기록 파일 없음
        return None
    folder = {"win32": Path(os.environ.get("ALLUSERSPROFILE", r"C:\ProgramData")) / "Apple" / "Lockdown", "darwin": Path("/var/db/lockdown")}.get(sys.platform, Path("/var/lib/lockdown"))
    try:
        return _parse((folder / f"{udid}.plist").read_bytes(), "페어링 기록")
    except FileNotFoundError:
        return None
    except OSError as e:
        raise UsbmuxError(f"페어링 기록 읽기 실패: {e}") from e


def pair_state(device: MuxDevice, timeout: float = TIMEOUT) -> str:
    """이 PC 를 신뢰하는지: paired | untrusted | locked | unknown. 저장된 기록으로 세션만 열어 보고 새 페어링은 요청하지 않는다."""
    try:
        record = _pair_record(device.udid, timeout)
    except UsbmuxError:
        return "unknown"
    if record is None:
        return "untrusted"
    with connect(device.device_id, LOCKDOWN_PORT, timeout) as sock:
        sock.settimeout(timeout)
        reply = _lockdown(sock, "StartSession", HostID=record.get("HostID", ""), SystemBUID=record.get("SystemBUID", ""))
    error = str(reply.get("Error") or "")
    if not error:
        return "paired"
    return "locked" if error == "PasswordProtected" else "untrusted" if error in ("InvalidHostID", "InvalidPairRecord", "PairingDialogResponsePending", "UserDeniedPairing") else "unknown"


# ---------------------------------------------------------------- 포트 중계

class Tunnel:
    """기기의 TCP 포트를 이 PC 의 127.0.0.1 임의 포트로 중계한다 (iproxy 대체).

        with Tunnel(udid, 22) as tunnel:
            접속(tunnel.host, tunnel.port)

    루프백에만 열므로 다른 PC 는 접속할 수 없다. 접속마다 기기에 새 연결을 열고, 기기를 다시 꽂아 번호가 바뀌어도 UDID 로 다시 찾는다.
    기기 쪽 연결에 실패하면 접속을 바로 끊고 이유를 last_error 에 남긴다 (다음 접속이 이어지면 지운다). 만들 때 기기가 없으면 UsbmuxError."""

    def __init__(self, udid: str, port: int, *, timeout: float = TIMEOUT):
        self.udid = udid
        self.device_port = port
        self.last_error = ""
        self._timeout = timeout
        find_device(udid, timeout)
        self._lock = threading.Lock()
        self._live: set[socket.socket] = set()
        self._closed = False
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):          # Windows: 다른 프로세스가 같은 포트를 겹쳐 여는 일을 막는다
                self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            self._listener.bind(("127.0.0.1", 0))
            self._listener.listen(16)
        except OSError as e:
            self._listener.close()
            raise UsbmuxError(f"중계 포트 열기 실패: {e}") from e
        self._listener.settimeout(0.3)                          # Linux 는 다른 스레드가 닫아도 accept 가 깨어나지 않는다
        self.host, self.port = self._listener.getsockname()
        self._acceptor = threading.Thread(target=self._accept, name=f"usbmux-tunnel-{port}", daemon=True)
        self._acceptor.start()

    def _accept(self) -> None:
        while not self._closed:
            try:
                client, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:                                     # 접속 하나를 받지 못한 것(EMFILE 등)으로 중계를 끝내지 않는다. close() 가 닫았으면 while 이 끝낸다
                time.sleep(0.05)
                continue
            client.settimeout(None)
            threading.Thread(target=self._serve, args=(client,), name=f"usbmux-relay-{self.device_port}", daemon=True).start()

    def _track(self, sock: socket.socket) -> bool:
        with self._lock:
            if not self._closed:
                self._live.add(sock)
                return True
        sock.close()
        return False

    def _serve(self, client: socket.socket) -> None:
        if not self._track(client):
            return
        device: socket.socket | None = None
        try:
            device = connect(find_device(self.udid, self._timeout).device_id, self.device_port, self._timeout)
            if self._track(device):
                self.last_error = ""
                back = threading.Thread(target=_pump, args=(device, client), name=f"usbmux-relay-{self.device_port}", daemon=True)
                back.start()
                _pump(client, device)
                back.join()
        except UsbmuxError as e:
            self.last_error = str(e)
        finally:
            with self._lock:
                self._live -= {client, device}  # type: ignore[arg-type]
            for sock in (client, device):
                if sock is not None:
                    sock.close()

    def close(self) -> None:
        """새 접속을 막고 이어진 연결을 모두 끊는다. 여러 번 불러도 된다."""
        with self._lock:
            self._closed = True
            live = list(self._live)
        self._listener.close()
        for sock in live:
            _shutdown(sock, socket.SHUT_RDWR)                   # 읽기 대기 중인 중계 스레드를 깨운다. 닫기는 그 스레드가 한다
        if self._acceptor is not threading.current_thread():
            self._acceptor.join(1.0)

    def __enter__(self) -> "Tunnel":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


def _shutdown(sock: socket.socket, how: int) -> None:
    try:
        sock.shutdown(how)
    except OSError:
        pass                                                    # 이미 끊긴 소켓


def _pump(source: socket.socket, target: socket.socket) -> None:
    """한 방향 중계. 보내는 쪽이 끝내면 받는 쪽에도 끝만 알리고 반대 방향은 계속 둔다. 오류로 끊기면 양쪽을 모두 끊는다."""
    try:
        while data := source.recv(65536):
            target.sendall(data)
    except OSError:
        _shutdown(source, socket.SHUT_RDWR)
        _shutdown(target, socket.SHUT_RDWR)
        return
    _shutdown(target, socket.SHUT_WR)
