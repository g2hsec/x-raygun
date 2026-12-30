"""탈옥 iPhone SSH 접속 계정: 프로젝트와 따로 사용자 홈 폴더에 등록한다.

- 위치: ~/.xraygun/ssh_accounts.json 과 known_hosts (환경 변수 XRAYGUN_HOME 으로 폴더 변경). 저장소와 xraygun.yaml 에는 계정 이름만 적는다
- 접속 방법: usb(usbmux 중계, UDID 생략 가능), network(호스트와 포트)
- 인증: key(개인 키 파일), agent(ssh-agent), password
- 비밀번호: Windows 는 DPAPI 로 암호화해 같은 Windows 계정만 풀 수 있다. macOS 는 로그인 키체인, 키체인을 쓸 수 없을 때와 Linux 는 권한 0600 인 파일.
  remember 가 거짓이면 실행 중인 프로세스의 메모리에만 둔다. 화면·로그·오류 문구·명령줄·API 응답에는 넣지 않는다
- 호스트 키: known_hosts 에 `xraygun-<이름>` 별칭으로 적는다. USB 중계는 접속할 때마다 PC 쪽 포트가 바뀌므로 주소로는 찾을 수 없다
"""
from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from .deviceproxy import PROXY_HOST_RX
from .deviceproxy_ios import SSH_USER_RX

HOME_ENV = "XRAYGUN_HOME"
ACCOUNTS_FILE, KNOWN_HOSTS = "ssh_accounts.json", "known_hosts"
WAYS, AUTHS = ("usb", "network"), ("key", "agent", "password")
DEFAULT_USER, DEFAULT_PORT = "root", 22
KEYCHAIN_SERVICE = "xraygun-ssh"
PASSWORD_MAX = 1024
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}", re.A)
_UDID = re.compile(r"[0-9A-Fa-f-]{20,41}", re.A)
_KEY_TYPE = re.compile(r"(?:ssh|ecdsa|sk-ssh|sk-ecdsa)-[A-Za-z0-9@.\-]+", re.A)
AUTH_KO = {"key": "키 파일", "agent": "ssh-agent", "password": "비밀번호"}
KEPT_KO = {"dpapi": "Windows 계정으로 암호화해 저장", "keychain": "macOS 로그인 키체인에 저장", "file": "암호화 없이 권한 0600 인 파일에 저장", "memory": "저장하지 않음, 실행 중인 프로세스에만 보관"}


class AccountError(ValueError):
    """계정 등록·조회 실패. kind: invalid(입력 형식) | missing(없는 계정) | exists(같은 이름) | store(파일 읽기·쓰기) | password(비밀번호 없음·복호화 실패)."""

    def __init__(self, message: str, kind: str = "invalid") -> None:
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True)
class HostKey:
    """기기 SSH 서버의 호스트 키. server 는 서버가 밝힌 이름과 판 (OpenSSH_9.9, dropbear_2022.83)."""
    kind: str
    blob: bytes
    server: str = ""

    @property
    def fingerprint(self) -> str:
        """ssh-keygen -l 과 같은 표기 (SHA256:…)."""
        return "SHA256:" + base64.b64encode(hashlib.sha256(self.blob).digest()).decode("ascii").rstrip("=")


@dataclass(frozen=True)
class Account:
    name: str
    way: str = "usb"
    host: str = ""
    port: int = DEFAULT_PORT                            # 기기의 SSH 포트 (network 는 접속할 포트)
    udid: str = ""                                      # 비어 있으면 USB 로 연결된 기기 한 대
    user: str = DEFAULT_USER
    auth: str = "key"
    key: str = ""
    remember: bool = True
    server: str = ""                                    # 등록할 때 본 SSH 서버 이름
    secret: dict[str, str] = field(default_factory=dict, repr=False)        # {"how": 보관 방법, "value": 암호화한 값}

    @property
    def alias(self) -> str:
        """known_hosts 의 이름. ssh 는 이 이름을 소문자로만 비교한다."""
        return f"xraygun-{self.name.lower()}"

    @property
    def address(self) -> str:
        """화면에 적는 접속 대상."""
        where = f"USB{' ' + self.udid if self.udid else ''}, 기기 포트 {self.port}" if self.way == "usb" else f"{self.host}:{self.port}"
        return f"{self.user}, {where}"

    @property
    def kept(self) -> str:
        """비밀번호 보관 방법: dpapi | keychain | file | memory | ""(보관한 값 없음)."""
        return self.secret.get("how", "") or ("memory" if self.name.lower() in _memory else "")

    def public(self) -> dict[str, Any]:
        """화면·API 용 요약. 비밀번호는 있는지만 적는다."""
        key = host_key(self)
        return {"name": self.name, "way": self.way, "host": self.host, "port": self.port, "udid": self.udid, "user": self.user, "auth": self.auth, "key": self.key,
                "address": self.address, "auth_label": AUTH_KO[self.auth], "has_password": bool(self.kept), "remember": self.remember, "kept": self.kept,
                "kept_label": KEPT_KO.get(self.kept, ""), "server": self.server, "host_key": {"type": key.kind, "fingerprint": key.fingerprint} if key else None}


_memory: dict[str, str] = {}                            # remember 가 거짓인 계정의 비밀번호 (이름 소문자 → 값)
_lock = threading.RLock()


# ---------------------------------------------------------------------------- 파일

def home() -> Path:
    return Path(os.environ.get(HOME_ENV) or Path.home() / ".xraygun")


def ensure_home() -> Path:
    folder = home()
    try:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as e:
        raise AccountError(f"계정 폴더 만들기 실패: {folder} ({e.strerror or type(e).__name__})", "store") from None
    return folder


def write_private(name: str, data: bytes, mode: int = 0o600) -> Path:
    """홈 폴더의 파일을 사용자만 읽을 수 있게 바꿔 쓴다 (임시 파일에 쓴 뒤 교체). 내용이 같으면 그대로 둔다."""
    path = ensure_home() / name
    try:
        if path.read_bytes() == data and (os.name == "nt" or path.stat().st_mode & 0o777 == mode):
            return path
    except OSError:
        pass
    temporary = ""
    try:
        handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{name}.")       # 권한 0600 으로 만들어진다
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        if os.name != "nt":
            os.chmod(temporary, mode)
        for attempt in range(5):
            try:
                os.replace(temporary, path)
                break
            except PermissionError:                     # Windows: 다른 프로세스가 읽는 중
                if attempt == 4:
                    raise
                time.sleep(0.05 * (attempt + 1))
    except OSError as e:
        if temporary:
            Path(temporary).unlink(missing_ok=True)
        raise AccountError(f"계정 파일 쓰기 실패: {path} ({e.strerror or type(e).__name__})", "store") from None
    return path


def _load() -> list[Account]:
    path = home() / ACCOUNTS_FILE
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return []
    except OSError as e:
        raise AccountError(f"계정 파일 읽기 실패: {path} ({e.strerror or type(e).__name__})", "store") from None
    try:
        entries = json.loads(raw)["accounts"]
        return [_from_dict(entry) for entry in entries]
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        # 내용을 오류 문구에 싣지 않는다 (Linux 는 비밀번호가 들어 있는 파일)
        raise AccountError(f"계정 파일 형식 오류: {path} → 파일을 옮기고 xraygun ssh add 로 다시 등록", "store") from None


def _from_dict(entry: dict[str, Any]) -> Account:
    secret = entry.get("secret") if isinstance(entry.get("secret"), dict) else {}
    account = build(str(entry["name"]), way=str(entry.get("way") or "usb"), host=str(entry.get("host") or ""), port=entry.get("port") or DEFAULT_PORT, udid=str(entry.get("udid") or ""),
                    user=str(entry.get("user") or ""), auth=str(entry.get("auth") or "key"), key=str(entry.get("key") or ""), remember=entry.get("remember") is not False, check_key=False)
    return replace(account, server=str(entry.get("server") or ""), secret={k: str(v) for k, v in secret.items()})


def _store(accounts: list[Account]) -> None:
    entries = [{"name": a.name, "way": a.way, "host": a.host, "port": a.port, "udid": a.udid, "user": a.user, "auth": a.auth, "key": a.key, "remember": a.remember,
                "server": a.server, **({"secret": a.secret} if a.secret else {})} for a in accounts]
    write_private(ACCOUNTS_FILE, (json.dumps({"version": 1, "accounts": entries}, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


# ---------------------------------------------------------------------------- 계정

def build(name: str, *, way: str = "usb", host: str = "", port: Any = DEFAULT_PORT, udid: str = "", user: str = "", auth: str = "key", key: str = "", remember: bool = True,
          check_key: bool = True) -> Account:
    """입력을 확인해 계정을 만든다 (저장하지 않음). ssh 명령줄에 들어가는 값이므로 형식이 다르면 받지 않는다."""
    if not _NAME.fullmatch(name or ""):
        raise AccountError("계정 이름 형식 오류 → 영문자·숫자·'.'·'_'·'-' (첫 글자는 영문자나 숫자, 최대 32자)")
    if way not in WAYS:
        raise AccountError("접속 방법 오류 → usb 또는 network")
    if auth not in AUTHS:
        raise AccountError("인증 방법 오류 → key, agent, password 중 하나")
    try:
        number = int(port)
    except (TypeError, ValueError):
        number = 0
    if not 1 <= number <= 65535:
        raise AccountError("SSH 포트 범위 오류 → 1–65535 정수")
    host, udid, user = host.strip() if way == "network" else "", udid.strip() if way == "usb" else "", user.strip() or DEFAULT_USER
    if way == "network" and (len(host) > 253 or not PROXY_HOST_RX.match(host)):
        raise AccountError("호스트 형식 오류 → 기기의 IP 주소나 호스트 이름 (예: 192.168.0.20), IPv6 리터럴 불가")
    if udid and not _UDID.fullmatch(udid):
        raise AccountError("UDID 형식 오류 → xraygun devices 에 나오는 값, 기기가 한 대면 생략 가능")
    if not SSH_USER_RX.match(user):
        raise AccountError("SSH 사용자 형식 오류 → 영문자·숫자·'_'·'.'·'-' (첫 글자는 영문자나 '_', 최대 32자)")
    if auth != "key":
        key = ""
    elif check_key:
        key = _key_path(key)
    return Account(name=name, way=way, host=host, port=number, udid=udid, user=user, auth=auth, key=key, remember=remember)


def _key_path(text: str) -> str:
    if not text.strip():
        raise AccountError("키 파일 경로 없음 → --key 로 개인 키 파일 지정")
    path = Path(text.strip()).expanduser()
    if not path.is_file():
        raise AccountError(f"SSH 키 파일 없음: {path} → 개인 키 경로 확인")
    if "%" in str(path.resolve()):                      # ssh 는 키 경로의 % 를 치환 기호로 해석한다
        raise AccountError(f"키 파일 경로에 % 문자 사용 불가: {path}")
    return str(path.resolve())


def accounts() -> list[Account]:
    with _lock:
        return sorted(_load(), key=lambda a: a.name.lower())


def find(name: str) -> Account | None:
    return next((a for a in accounts() if a.name.lower() == name.strip().lower()), None)


def get(name: str) -> Account:
    account = find(name)
    if account is None:
        raise AccountError(f"등록된 SSH 계정 없음: {name[:40]} → xraygun ssh list 로 이름 확인, xraygun ssh add 로 등록", "missing")
    return account


def save(account: Account, password: str | None = None, key: HostKey | None = None) -> Account:
    """계정을 추가하거나 바꾼다. password 는 보관 방법에 따라 저장하고, key 는 사용자가 확인한 호스트 키이다. 전에 보관한 비밀번호는 남기지 않는다."""
    with _lock:
        before, others = find(account.name), [a for a in _load() if a.name.lower() != account.name.lower()]
        forget_for_now(account.name)
        secret = _keep(account, check_password(password)) if account.auth == "password" and password is not None else {}
        if key is not None:
            _write_hosts(account.alias, key)
        account = replace(account, secret=secret, server=key.server if key is not None else account.server)
        _store([*others, account])
        if before is not None and before.secret.get("how") == "keychain" != secret.get("how"):
            _keychain_delete(before.name)
    return account


def remove(name: str) -> Account:
    """계정, 보관한 비밀번호, 호스트 키를 지운다."""
    with _lock:
        account = get(name)
        _store([a for a in _load() if a.name.lower() != account.name.lower()])
        forget_for_now(account.name)
        if account.secret.get("how") == "keychain":
            _keychain_delete(account.name)
        _write_hosts(account.alias, None)
    return account


# ---------------------------------------------------------------------------- 비밀번호

def check_password(password: str) -> str:
    if not password:
        raise AccountError("비밀번호가 비어 있음 → 다시 입력", "password")
    if len(password) > PASSWORD_MAX or any(c in password for c in "\r\n\0"):
        raise AccountError(f"비밀번호 형식 오류 → 줄바꿈 없이 {PASSWORD_MAX:,}자까지", "password")
    return password


def password_of(account: Account) -> str:
    """접속에 쓸 비밀번호. 이번 실행에서 새로 입력한 값이 저장한 값보다 먼저이다."""
    if kept := _memory.get(account.name.lower()):
        return kept
    how, value = account.secret.get("how"), account.secret.get("value", "")
    if how == "dpapi":
        return _utf8(_dpapi(value, protect=False), account)
    if how == "keychain":
        return _utf8(_keychain_read(account.name) or "", account)
    if how == "file":
        return _utf8(value, account)
    raise AccountError(f"SSH 계정 {account.name} 의 비밀번호 없음 → 비밀번호를 입력하거나 xraygun ssh add 로 다시 등록", "password")


def remember_for_now(name: str, password: str) -> None:
    """이 프로세스에서만 쓸 비밀번호를 넘긴다 (저장하지 않는 계정, 저장한 값 대신 써 볼 값)."""
    _memory[name.lower()] = check_password(password)


def forget_for_now(name: str) -> None:
    _memory.pop(name.lower(), None)


def _keep(account: Account, password: str) -> dict[str, str]:
    if not account.remember:
        _memory[account.name.lower()] = password
        return {}
    hexed = password.encode("utf-8").hex()
    if sys.platform == "win32":
        return {"how": "dpapi", "value": _dpapi(hexed, protect=True)}
    if sys.platform == "darwin" and _keychain_write(account.name, hexed):
        return {"how": "keychain"}
    return {"how": "file", "value": hexed}


def _utf8(hexed: str, account: Account) -> str:
    try:
        password = bytes.fromhex(hexed).decode("utf-8")
    except ValueError:                                  # UnicodeDecodeError 포함
        password = ""
    if not password:
        raise AccountError(f"SSH 계정 {account.name} 의 저장된 비밀번호 읽기 실패 (다른 PC 나 다른 사용자 계정에서 만든 파일 추정) → xraygun ssh add 로 다시 등록", "password")
    return password


class _Blob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.c_void_p)]


def _dpapi(text: str, *, protect: bool) -> str:
    """Windows DPAPI. protect: 글 → base64 암호문, 아니면 반대 (풀지 못하면 빈 글). 같은 Windows 계정에서만 풀린다."""
    if sys.platform != "win32":
        return ""
    try:
        raw = text.encode("ascii") if protect else base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        return ""
    crypt, kernel = ctypes.WinDLL("crypt32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    keep = ctypes.create_string_buffer(raw, len(raw))
    given, out = _Blob(len(raw), ctypes.addressof(keep)), _Blob()
    call = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    if not call(ctypes.byref(given), None, None, None, None, 0x1, ctypes.byref(out)):       # CRYPTPROTECT_UI_FORBIDDEN
        if protect:
            raise AccountError(f"비밀번호 암호화 실패 (Windows DPAPI 오류 {ctypes.get_last_error()})", "store")
        return ""
    try:
        result = ctypes.string_at(out.data, out.size)
    finally:
        kernel.LocalFree(out.data)
    return base64.b64encode(result).decode("ascii") if protect else result.decode("ascii", "replace")


def _security(*args: str, lines: str | None = None, run: Callable[..., Any] = subprocess.run) -> str | None:
    """macOS 의 /usr/bin/security 실행 결과. 실패하면 None (사유에 값이 섞일 수 있어 버린다)."""
    try:
        done = run(["/usr/bin/security", *args], input=lines, capture_output=True, text=True, timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def _keychain_write(name: str, hexed: str) -> bool:
    """security -i 는 명령을 표준 입력으로 받으므로 값이 명령줄에 나타나지 않는다. 다시 읽어 같은 값일 때만 성공으로 본다."""
    _security("-i", lines=f'add-generic-password -U -a "{name}" -s "{KEYCHAIN_SERVICE}" -w "{hexed}"\n')
    return _keychain_read(name) == hexed


def _keychain_read(name: str) -> str | None:
    value = _security("find-generic-password", "-a", name, "-s", KEYCHAIN_SERVICE, "-w")
    return value.strip() if value else None


def _keychain_delete(name: str) -> None:
    _security("delete-generic-password", "-a", name, "-s", KEYCHAIN_SERVICE)


# ---------------------------------------------------------------------------- 호스트 키

def host_key(account: Account) -> HostKey | None:
    """등록한 호스트 키. 접속할 때 이 키와 다르면 ssh 가 거부한다."""
    for alias, kind, blob in _hosts():
        if alias == account.alias:
            return HostKey(kind, blob, account.server)
    return None


def trust(account: Account, key: HostKey) -> Account:
    """등록된 계정의 호스트 키를 사용자가 확인한 키로 바꾼다. 비밀번호는 그대로 둔다."""
    with _lock:
        _write_hosts(account.alias, key)
        account = replace(account, server=key.server or account.server)
        _store([account if a.name.lower() == account.name.lower() else a for a in _load()])
    return account


def _hosts() -> list[tuple[str, str, bytes]]:
    try:
        lines = (home() / KNOWN_HOSTS).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        parts = line.split()
        if len(parts) >= 3 and not line.startswith(("#", "@")):
            try:
                out.append((parts[0], parts[1], base64.b64decode(parts[2], validate=True)))
            except (ValueError, binascii.Error):
                continue
    return out


def _write_hosts(alias: str, key: HostKey | None) -> None:
    if key is not None and (not _KEY_TYPE.fullmatch(key.kind) or not key.blob):
        raise AccountError("호스트 키 형식 오류 → 기기의 SSH 서버 확인")
    kept = [entry for entry in _hosts() if entry[0] != alias]
    if key is None and len(kept) == len(_hosts()):
        return
    lines = [f"{name} {kind} {base64.b64encode(blob).decode('ascii')}\n" for name, kind, blob in kept + ([(alias, key.kind, key.blob)] if key else [])]
    write_private(KNOWN_HOSTS, "".join(lines).encode("utf-8"))
