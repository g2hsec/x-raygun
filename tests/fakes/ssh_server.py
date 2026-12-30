"""시험용 SSH 서버: 설치된 ssh 프로그램이 실제로 접속하는 최소 구현 (cryptography 필요).

- 키 교환 curve25519-sha256, 호스트 키 ssh-ed25519, 암호 aes128-ctr, 무결성 hmac-sha2-256, 압축 없음. 재협상은 하지 않는다
- 인증: 비밀번호, 공개 키(ed25519)
- 세션 채널의 exec: 명령을 이 PC 의 sh(Windows 는 Git 의 sh.exe)로 실행하고 표준 입출력·오류·종료 코드를 잇는다
- 127.0.0.1 에만 열며 시험이 끝나면 닫는다
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

DISCONNECT, IGNORE, UNIMPLEMENTED, DEBUG, SERVICE_REQUEST, SERVICE_ACCEPT, KEXINIT, NEWKEYS, ECDH_INIT, ECDH_REPLY = 1, 2, 3, 4, 5, 6, 20, 21, 30, 31
AUTH_REQUEST, AUTH_FAILURE, AUTH_SUCCESS, AUTH_PK_OK = 50, 51, 52, 60
GLOBAL_REQUEST, REQUEST_FAILURE = 80, 82
OPEN, OPEN_OK, OPEN_FAILURE, WINDOW, DATA, EXTENDED, EOF, CLOSE, REQUEST, SUCCESS, FAILURE = 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100
WINDOW_SIZE, PACKET = 2 << 20, 32768


def find_sh() -> str | None:
    """이 PC 의 sh. Windows 에서는 Git 폴더의 sh.exe 도 찾는다 (PowerShell 의 PATH 에는 git 만 있을 때가 많다)."""
    if found := shutil.which("sh"):
        return found
    git = shutil.which("git")
    for base in Path(git).resolve().parents[:3] if git else ():
        for name in ("usr/bin/sh.exe", "bin/sh.exe"):
            if (base / name).is_file():
                return str(base / name)
    return None


def find_ssh() -> list[str]:
    """이 PC 에 있는 서로 다른 ssh 프로그램 (Windows 는 OpenSSH 와 Git 의 ssh)."""
    found = [shutil.which("ssh")]
    if sys.platform == "win32":
        found.append(str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "OpenSSH" / "ssh.exe"))
        sh = find_sh()
        found += [str(p) for p in (Path(sh).parent / "ssh.exe", Path(sh).parent.parent / "usr" / "bin" / "ssh.exe")] if sh else []
    out: dict[str, str] = {}
    for path in found:
        if path and Path(path).is_file():
            out.setdefault(os.path.normcase(os.path.realpath(path)), path)
    return list(out.values())


def text(value: bytes | str) -> bytes:
    raw = value.encode() if isinstance(value, str) else value
    return struct.pack(">I", len(raw)) + raw


def mpint(raw: bytes) -> bytes:
    raw = raw.lstrip(b"\0")
    return text(b"\0" + raw if raw[:1] >= b"\x80" else raw)


class Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def take(self, size: int) -> bytes:
        self.at += size
        return self.data[self.at - size:self.at]

    def number(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def text(self) -> bytes:
        return self.take(self.number())

    def flag(self) -> bool:
        return self.take(1) != b"\0"


def make_key(path: Path) -> str:
    """새 ed25519 개인 키 파일을 만들고 authorized_keys 형식의 공개 키를 돌려준다."""
    key = Ed25519PrivateKey.generate()
    path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()))
    if sys.platform == "win32":         # Windows OpenSSH 는 다른 사용자가 읽을 수 있는 개인 키를 거부한다
        me = os.environ["USERNAME"]
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{me}:F"], check=True, capture_output=True)
    else:
        path.chmod(0o600)
    return key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()


class SshServer:
    """with SshServer(password="시험값") as server: → 127.0.0.1:server.port 에 접속.

    attempts: 비밀번호·공개 키 인증을 시도한 횟수, connections: 인증을 마친 접속 수, commands: 실행한 명령."""

    def __init__(self, password: str = "", *, user: str = "root", methods: tuple[str, ...] = ("publickey", "password"), banner: str = "OpenSSH_9.9", keys: tuple[str, ...] = (),
                 sh: str | None = None, env: dict[str, str] | None = None, path: tuple[str, ...] = (), port: int = 0) -> None:
        self.password, self.user, self.methods, self.banner = password, user, methods, banner
        self.keys = {base64.b64decode(k.split()[1]) for k in keys}
        self.sh = sh or find_sh() or "sh"
        folders = [*path, str(Path(self.sh).parent), os.environ.get("PATH", "")]
        self.env = {**os.environ, "PATH": os.pathsep.join(folders), **(env or {})}
        self.host_key = Ed25519PrivateKey.generate()
        self.attempts = self.connections = 0
        self.commands: list[str] = []
        self.refuse_exec = False
        self.live: set[socket.socket] = set()
        self.closed = False
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if sys.platform != "win32":
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", port))
        self.listener.listen(16)
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    @property
    def host_blob(self) -> bytes:
        return text("ssh-ed25519") + text(self.host_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))

    @property
    def fingerprint(self) -> str:
        return "SHA256:" + base64.b64encode(hashlib.sha256(self.host_blob).digest()).decode().rstrip("=")

    def new_host_key(self) -> None:
        self.host_key = Ed25519PrivateKey.generate()

    def drop(self) -> None:
        """이어진 접속을 모두 끊는다 (케이블 분리 흉내)."""
        for sock in list(self.live):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def close(self) -> None:
        self.closed = True
        self.listener.close()
        self.drop()
        self.thread.join(2)

    def __enter__(self) -> "SshServer":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _accept(self) -> None:
        while not self.closed:
            try:
                sock, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            sock.settimeout(None)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.live.add(sock)
            threading.Thread(target=self._serve, args=(sock,), daemon=True).start()

    def _serve(self, sock: socket.socket) -> None:
        try:
            Connection(self, sock).run()
        except (OSError, EOFError, InvalidSignature):
            pass
        finally:
            self.live.discard(sock)
            sock.close()


class Connection:
    def __init__(self, server: SshServer, sock: socket.socket) -> None:
        self.server, self.sock = server, sock
        self.seq_in = self.seq_out = 0
        self.decrypt: Any = None
        self.encrypt: Any = None
        self.mac_in = self.mac_out = b""
        self.session = b""
        self.lock = threading.Lock()
        self.channels: dict[int, Channel] = {}

    # --- 전송 계층
    def receive(self, size: int) -> bytes:
        out = bytearray()
        while len(out) < size:
            chunk = self.sock.recv(size - len(out))
            if not chunk:
                raise EOFError
            out += chunk
        return bytes(out)

    def packet(self) -> bytes:
        head = self.receive(16 if self.decrypt else 4)
        head = self.decrypt.update(head) if self.decrypt else head
        size = struct.unpack(">I", head[:4])[0]
        if size > 1 << 20:
            raise EOFError
        rest = self.receive(4 + size - len(head))
        plain = head + (self.decrypt.update(rest) if self.decrypt else rest)
        if self.decrypt:
            expected = hmac.new(self.mac_in, struct.pack(">I", self.seq_in) + plain, "sha256").digest()
            if not hmac.compare_digest(self.receive(32), expected):
                raise EOFError
        self.seq_in = (self.seq_in + 1) & 0xFFFFFFFF
        return plain[5:4 + size - plain[4]]

    def send(self, payload: bytes) -> None:
        with self.lock:
            block = 16 if self.encrypt else 8
            pad = block - (5 + len(payload)) % block
            pad += block if pad < 4 else 0
            plain = struct.pack(">IB", 1 + len(payload) + pad, pad) + payload + os.urandom(pad)
            wire = plain
            if self.encrypt:
                wire = self.encrypt.update(plain) + hmac.new(self.mac_out, struct.pack(">I", self.seq_out) + plain, "sha256").digest()
            self.seq_out = (self.seq_out + 1) & 0xFFFFFFFF
            self.sock.sendall(wire)

    def run(self) -> None:
        mine = f"SSH-2.0-{self.server.banner}".encode()
        self.sock.sendall(mine + b"\r\n")
        line = bytearray()
        while not line.endswith(b"\n"):
            line += self.receive(1)
        self.handshake(bytes(line).rstrip(b"\r\n"), mine)
        while True:
            self.dispatch(self.packet())

    def handshake(self, theirs: bytes, mine: bytes) -> None:
        names = ["curve25519-sha256,curve25519-sha256@libssh.org", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""]
        ours = bytes([KEXINIT]) + os.urandom(16) + b"".join(text(n) for n in names) + b"\0" + bytes(4)
        self.send(ours)
        client = self.packet()
        while (message := self.packet())[0] != ECDH_INIT:
            pass
        point = Reader(message[1:]).text()
        key = X25519PrivateKey.generate()
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        shared = mpint(key.exchange(X25519PublicKey.from_public_bytes(point)))
        digest = hashlib.sha256(text(theirs) + text(mine) + text(client) + text(ours) + text(self.server.host_blob) + text(point) + text(public) + shared).digest()
        self.session = digest
        signature = text("ssh-ed25519") + text(self.server.host_key.sign(digest))
        self.send(bytes([ECDH_REPLY]) + text(self.server.host_blob) + text(public) + text(signature))
        self.send(bytes([NEWKEYS]))

        def derive(letter: bytes) -> bytes:
            return hashlib.sha256(shared + digest + letter + self.session).digest()

        self.encrypt = Cipher(algorithms.AES(derive(b"D")[:16]), modes.CTR(derive(b"B")[:16])).encryptor()
        self.mac_out = derive(b"F")
        while self.packet()[0] != NEWKEYS:
            pass
        self.decrypt = Cipher(algorithms.AES(derive(b"C")[:16]), modes.CTR(derive(b"A")[:16])).decryptor()
        self.mac_in = derive(b"E")

    # --- 인증과 채널
    def dispatch(self, message: bytes) -> None:
        kind, body = message[0], Reader(message[1:])
        if kind == DISCONNECT:
            raise EOFError
        if kind == SERVICE_REQUEST:
            self.send(bytes([SERVICE_ACCEPT]) + text(body.text()))
        elif kind == AUTH_REQUEST:
            self.authenticate(body)
        elif kind == GLOBAL_REQUEST:
            body.text()
            if body.flag():
                self.send(bytes([REQUEST_FAILURE]))
        elif kind == OPEN:
            self.open(body)
        elif kind in (WINDOW, DATA, EOF, CLOSE, REQUEST) and (channel := self.channels.get(body.number())):
            channel.handle(kind, body)

    def authenticate(self, body: Reader) -> None:
        user, _, method = body.text().decode(), body.text(), body.text().decode()
        good = False
        if method in self.server.methods and method == "password":
            body.flag()
            self.server.attempts += 1
            good = user == self.server.user and body.text().decode() == self.server.password != ""
        elif method in self.server.methods and method == "publickey":
            signed, algorithm, blob = body.flag(), body.text(), body.text()
            known = user == self.server.user and blob in self.server.keys
            if known and not signed:
                self.send(bytes([AUTH_PK_OK]) + text(algorithm) + text(blob))
                return
            self.server.attempts += 1
            if known:
                ahead = body.data[:body.at]
                signature = Reader(body.text())
                signature.text()
                Ed25519PublicKey.from_public_bytes(blob[-32:]).verify(signature.text(), text(self.session) + bytes([AUTH_REQUEST]) + ahead)
                good = True
        if good:
            self.server.connections += 1
            self.send(bytes([AUTH_SUCCESS]))
        else:
            self.send(bytes([AUTH_FAILURE]) + text(",".join(self.server.methods)) + b"\0")

    def open(self, body: Reader) -> None:
        kind, theirs, window, _ = body.text(), body.number(), body.number(), body.number()
        if kind != b"session":
            self.send(bytes([OPEN_FAILURE]) + struct.pack(">II", theirs, 3) + text("unknown") + text(""))
            return
        number = len(self.channels)
        self.channels[number] = Channel(self, number, theirs, window)
        self.send(bytes([OPEN_OK]) + struct.pack(">IIII", theirs, number, WINDOW_SIZE, PACKET))


class Channel:
    def __init__(self, link: Connection, number: int, theirs: int, window: int) -> None:
        self.link, self.number, self.theirs, self.window = link, number, theirs, window
        self.room = threading.Condition()
        self.proc: subprocess.Popen[bytes] | None = None
        self.gone = False

    def send(self, kind: int, payload: bytes = b"") -> None:
        self.link.send(bytes([kind]) + struct.pack(">I", self.theirs) + payload)

    def handle(self, kind: int, body: Reader) -> None:
        if kind == WINDOW:
            with self.room:
                self.window += body.number()
                self.room.notify_all()
        elif kind == DATA:
            data = body.text()
            try:
                if self.proc and self.proc.stdin:
                    self.proc.stdin.write(data)
                    self.proc.stdin.flush()
            except OSError:
                pass
            self.send(WINDOW, struct.pack(">I", len(data)))
        elif kind == EOF and self.proc and self.proc.stdin:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
        elif kind == CLOSE:
            with self.room:
                self.gone = True
                self.room.notify_all()
            if self.proc and self.proc.poll() is None:
                self.proc.kill()
        elif kind == REQUEST:
            name, reply = body.text().decode(), body.flag()
            good = name == "exec" and not self.link.server.refuse_exec
            if good:
                self.start(body.text().decode())
            if reply:
                self.send(SUCCESS if good else FAILURE)

    def start(self, command: str) -> None:
        server = self.link.server
        server.commands.append(command)
        self.proc = subprocess.Popen([server.sh, "-c", command], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=server.env, bufsize=0,
                                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        threading.Thread(target=self._finish, args=(self.proc,), daemon=True).start()

    def _finish(self, proc: subprocess.Popen[bytes]) -> None:
        pumps = [threading.Thread(target=self._pump, args=(stream, code), daemon=True) for stream, code in ((proc.stdout, 0), (proc.stderr, 1))]
        for pump in pumps:
            pump.start()
        for pump in pumps:
            pump.join()
        code = proc.wait()
        try:
            self.send(EOF)
            self.send(REQUEST, text("exit-status") + b"\0" + struct.pack(">I", code & 0xFF))
            self.send(CLOSE)
        except OSError:
            pass

    def _pump(self, stream: Any, extended: int) -> None:
        while chunk := stream.read(PACKET - 1024):
            while chunk and not self.gone:
                with self.room:
                    self.room.wait_for(lambda: self.window > 0 or self.gone, 60)
                    size = min(len(chunk), self.window)
                    self.window -= size
                if not size:
                    return
                try:
                    self.send(EXTENDED if extended else DATA, (struct.pack(">I", 1) if extended else b"") + text(chunk[:size]))
                except OSError:
                    return
                chunk = chunk[size:]
