"""등록한 SSH 계정으로 기기에서 읽기 명령을 실행한다. 시스템 ssh 실행 파일만 쓴다.

- 접속은 계정마다 하나이고 계속 열어 둔다: 원격 sh 의 표준 입력으로 스크립트를 보내고 표식 줄까지 읽는다. 3초마다 확인하는 실시간 화면이
  매번 새로 접속하지 않게 한다. 끊어진 접속은 다음 호출에서 한 번 다시 연다
- 호스트 키는 등록한 키(홈 폴더의 known_hosts, HostKeyAlias)와 같을 때만 접속한다. 새 키를 스스로 받아들이지 않는다
- 비밀번호는 SSH_ASKPASS 도우미(askpass.py)로 한 번만 넘긴다. 질문을 서버가 정하는 keyboard-interactive 는 쓰지 않는다: Windows 의 도우미는
  .cmd 이므로 서버가 보낸 글이 명령줄에 들어가면 안 된다
- 사용자 ssh 설정 파일은 읽지 않는다 (-F none): 접속 대상과 확인 규칙이 등록한 내용과 달라지지 않게 한다
- 도우미와 known_hosts 는 홈 폴더를 작업 폴더로 두고 상대 경로로 넘긴다: ssh 프로그램마다 공백·한글이 있는 경로를 다르게 해석한다 (Windows OpenSSH 9.5,
  Git 의 OpenSSH 10.0 에서 확인)

모든 함수는 블로킹이다. 실패는 SshError(kind, 한국어 문구).
"""
from __future__ import annotations

import atexit
import base64
import binascii
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import ssh_accounts
from .askpass import VALUE_ENV
from .deviceproxy_ios import LOCAL_TOOL_MISSING, SshError, SshTarget, classify_ssh_failure
from .ssh_accounts import Account, HostKey

SSH_ENV = "XRAYGUN_SSH"                     # 쓸 ssh 실행 파일. 없으면 PATH 에서 찾는다
CONNECT_SECONDS = 10
LOGIN_SECONDS = 30                          # 접속부터 첫 응답까지
COMMAND_SECONDS = 60
OUTPUT_LIMIT = 256 * 1024 * 1024
STDERR_KEEP = 16 * 1024
WAITS = (3, 6, 12, 30)                      # 접속 실패 뒤 다시 접속하기까지 기다리는 시간 (실시간 확인이 기기를 두드리지 않게)
STUBBORN_WAIT = 300                         # 사람이 고쳐야 하는 실패 (비밀번호 불일치, 호스트 키 변경): 되풀이하면 기기가 접속을 막을 수 있다
# 탈옥 환경의 명령 위치. rootless 는 /var/jb, 예전 부트스트랩은 /usr/local·/binpack 아래에 있다
TOOL_PATH = ("/var/jb/usr/bin", "/var/jb/bin", "/var/jb/usr/sbin", "/var/jb/sbin", "/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/binpack/usr/bin", "/binpack/bin")
CMD_LAUNCHER = b'@"%XRAYGUN_ASKPASS_PYTHON%" -I -S "%XRAYGUN_ASKPASS_SCRIPT%" %*\r\n'
SH_LAUNCHER = b'#!/bin/sh\nexec "$XRAYGUN_ASKPASS_PYTHON" -I -S "$XRAYGUN_ASKPASS_SCRIPT" "$@"\n'

FAILURE_KO = {
    "password": "SSH 비밀번호 불일치 ({dest}) → 비밀번호와 사용자 이름 확인 후 xraygun ssh add {name} 으로 다시 등록",
    "password-off": "기기 SSH 서버가 비밀번호 로그인을 받지 않음 ({dest}, 받는 방식 {methods}) → 기기 sshd_config 의 PasswordAuthentication 을 yes 로 바꾸거나 키 파일로 등록",
    "auth": "SSH 키 인증 실패 ({dest}) → 기기 authorized_keys 에 공개 키가 있는지 확인, 암호가 걸린 키는 ssh-add 로 에이전트에 넣고 --agent 로 등록",
    "askpass": "비밀번호 도우미 실행 실패 → 백신·실행 정책이 {folder} 의 askpass 파일을 막는지 확인",
    "hostkey": "SSH 호스트 키 미등록 ({dest}) → xraygun ssh trust {name} 으로 지문을 확인하고 등록",
    "hostkey-changed": "SSH 호스트 키 변경 감지 ({dest}) → 기기를 바꾸거나 SSH 서버를 다시 설치한 것이 맞으면 xraygun ssh trust {name} 으로 새 지문 확인 후 등록, 아니면 접속 중단",
    "algorithms": "SSH 암호 방식 불일치 ({dest}) → 기기의 SSH 서버(dropbear 등)가 예전 방식만 지원, 기기에 OpenSSH 를 설치하고 다시 등록",
    "resolve": "SSH 호스트 이름 해석 실패 ({host}) → 기기 IP 주소 확인",
    "refused": "SSH 연결 거부 ({dest}) → 탈옥 상태와 SSH 서버 실행 여부, 포트 확인 (dropbear 는 44 나 2222 를 쓰는 탈옥 도구가 있음)",
    "timeout": "SSH 연결 시간 초과 ({dest}) → 기기 화면을 켜고 같은 네트워크인지, 방화벽이 막는지 확인",
    "unreachable": "SSH 대상 도달 불가 ({dest}) → 기기 네트워크 연결과 IP 주소 확인",
    "not-ssh": "SSH 응답 없음 ({dest}) → 포트가 SSH 서버의 포트인지, 기기의 SSH 서버가 실행 중인지 확인",
    "closed": "SSH 연결 끊김 ({dest}) → 기기 SSH 서버 상태 확인, 다시 연결하면 이어서 읽음",
    "tunnel": "USB 중계 실패 ({dest}) → {detail}",
    "no-shell": "기기에서 sh 를 찾지 못함 ({dest}) → 탈옥 환경의 기본 패키지(bash 또는 dash) 설치 확인",
    "command-timeout": "SSH 명령 시간 초과 ({seconds:.0f}초, {dest}) → 기기 응답 상태 확인",
    "too-large": "SSH 응답 크기 상한 초과 ({dest})",
    "tool-missing": "{detail}",
    "other": "SSH 명령 실패 (종료 코드 {rc}, {dest}) → {detail}",
}
STUBBORN = {"password", "password-off", "auth", "askpass", "hostkey", "hostkey-changed", "algorithms", "tool-missing"}
_ALGORITHMS = re.compile(r"no matching (?:host key type|key exchange method|cipher|MAC) found|Unable to negotiate", re.I)
_METHODS = re.compile(r"Permission denied \(([a-z,\-]+)\)", re.I)
_ASKPASS = re.compile(r"ssh_askpass|askpass\.(?:cmd|sh)", re.I)
_NO_SHELL = re.compile(r"(?:\bsh: (?:command )?not found|not found: sh\b|exec: sh: not found|exec: sh: No such file)", re.I)
_SERVER = re.compile(r"^#.*\bSSH-[\d.]+-(\S+)")
_KEY_ORDER = ("ssh-ed25519", "ecdsa-", "ssh-rsa")


# ---------------------------------------------------------------------------- 실행 파일

def ssh_program() -> str:
    found = os.environ.get(SSH_ENV) or shutil.which("ssh")
    if not found:
        raise SshError("tool-missing", LOCAL_TOOL_MISSING.format(tool="ssh"))
    return found


def _keyscan_program(ssh: str) -> str:
    beside = Path(ssh).with_name("ssh-keyscan" + Path(ssh).suffix)
    found = str(beside) if beside.is_file() else shutil.which("ssh-keyscan")
    if not found:
        raise SshError("tool-missing", LOCAL_TOOL_MISSING.format(tool="ssh-keyscan"))
    return found


@lru_cache(maxsize=8)
def _runs_cmd(ssh: str) -> bool:
    """도우미로 .cmd 를 실행하는 ssh 인지. Windows 용 OpenSSH 는 sh 스크립트를, Git 의 ssh 는 공백·한글 경로의 .cmd 를 실행하지 못한다."""
    if sys.platform != "win32":
        return False
    try:
        done = subprocess.run([ssh, "-V"], capture_output=True, timeout=10, stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return True
    return b"for_Windows" in done.stderr + done.stdout


def _hidden() -> dict[str, Any]:
    """새 창을 띄우지 않고, 화면의 Ctrl-C 가 닿지 않는 프로세스로 실행하는 인자."""
    if sys.platform == "win32":
        return {"creationflags": subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}              # 터미널이 없어야 예전 ssh 도 SSH_ASKPASS 를 쓴다


def _askpass_env(ssh: str, password: str) -> dict[str, str]:
    cmd = _runs_cmd(ssh)
    name = "askpass.cmd" if cmd else "askpass.sh"
    ssh_accounts.write_private(name, CMD_LAUNCHER if cmd else SH_LAUNCHER, 0o700)
    return {"SSH_ASKPASS": f"./{name}", "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": os.environ.get("DISPLAY") or ":0", "XRAYGUN_ASKPASS_PYTHON": sys.executable,
            "XRAYGUN_ASKPASS_SCRIPT": str(Path(__file__).with_name("askpass.py")), VALUE_ENV: password.encode("utf-8").hex()}


# ---------------------------------------------------------------------------- 접속 대상

@dataclass
class Endpoint:
    """실제로 접속할 주소. USB 는 중계를 함께 들고 있다."""
    host: str
    port: int
    tunnel: Any = None

    def close(self) -> None:
        if self.tunnel is not None:
            self.tunnel.close()

    @property
    def problem(self) -> str:
        return str(getattr(self.tunnel, "last_error", "") or "")


def open_endpoint(account: Account) -> Endpoint:
    if account.way == "network":
        return Endpoint(account.host, account.port)
    from .usbmux import Tunnel, UsbmuxError, list_devices

    try:
        udid = account.udid
        if not udid:
            found = list(dict.fromkeys(d.udid for d in sorted(list_devices(), key=lambda d: d.connection != "USB")))
            if len(found) != 1:
                raise SshError("tunnel", failure_text(account, "tunnel", detail="연결된 iOS 기기 없음, USB 케이블 확인" if not found else
                                                      f"iOS 기기가 {len(found)}대 연결됨, 계정에 UDID 를 지정해 다시 등록 (--usb UDID)"))
            udid = found[0]
        tunnel = Tunnel(udid, account.port)
    except UsbmuxError as e:
        raise SshError("tunnel", failure_text(account, "tunnel", detail=str(e))) from e
    return Endpoint(tunnel.host, tunnel.port, tunnel)


def failure_text(account: Account, kind: str, **values: Any) -> str:
    return FAILURE_KO[kind].format(**{"dest": f"{account.name}: {account.address}", "name": account.name, "host": account.host, "folder": ssh_accounts.home(), **values})


def diagnose(account: Account, returncode: int | None, stderr: str, problem: str = "") -> SshError:
    """ssh 의 종료 코드와 오류 문구 → 원인별 문구. 공통 유형은 deviceproxy_ios 의 분류를 쓴다. problem: USB 중계의 마지막 오류."""
    base = classify_ssh_failure(returncode, stderr, SshTarget(account.host or "127.0.0.1", account.port, account.user), path="\0")
    kind, values = base.kind, {"rc": returncode, "detail": base.detail or "오류 문구 없음"}
    if methods := _METHODS.search(stderr):
        kind = "auth"
        if account.auth == "password":
            kind = "password" if "password" in methods[1].split(",") else "password-off"
            values["methods"] = methods[1]
        if account.auth == "password" and _ASKPASS.search(stderr):
            kind = "askpass"
    elif _ALGORITHMS.search(stderr):
        kind = "algorithms"
    elif problem and kind in ("closed", "other", "timeout", "refused"):
        kind, values["detail"] = "tunnel", problem
    elif returncode == 127 or _NO_SHELL.search(stderr):
        kind = "no-shell"
    elif kind == "auth" and account.auth == "password":
        kind = "password"
    elif kind not in FAILURE_KO or kind == "tool-missing":
        kind = "other"
    if kind == "other" and returncode in (0, 255, None) and not stderr.strip():
        kind = "closed"
    return SshError(kind, failure_text(account, kind, **values), detail=base.detail, returncode=returncode)


# ---------------------------------------------------------------------------- 호스트 키 조회

def fetch_host_key(account: Account) -> HostKey:
    """기기 SSH 서버의 호스트 키를 받아 온다 (등록하지 않음). 여러 종류면 ed25519, ecdsa, rsa 순서로 하나만 쓴다."""
    program = _keyscan_program(ssh_program())
    endpoint = open_endpoint(account)
    try:
        _reach(account, endpoint)
        done = subprocess.run([program, "-T", str(CONNECT_SECONDS), "-p", str(endpoint.port), "-t", "ed25519,ecdsa,rsa", endpoint.host], capture_output=True,
                              stdin=subprocess.DEVNULL, timeout=LOGIN_SECONDS, **_hidden())
        time.sleep(0.05 if endpoint.tunnel else 0)              # 중계 스레드가 오류를 적을 시간
        problem = endpoint.problem
    except subprocess.TimeoutExpired as e:
        raise SshError("timeout", failure_text(account, "timeout")) from e
    except OSError as e:
        raise SshError("tool-missing", f"ssh-keyscan 실행 실패 ({e.strerror or type(e).__name__}) → OpenSSH 클라이언트 설치 확인") from e
    finally:
        endpoint.close()
    lines = [line.strip() for line in (done.stdout + b"\n" + done.stderr).decode("utf-8", "replace").splitlines()]
    server = next((m[1] for m in map(_SERVER.match, lines) if m), "")[:80]
    found: dict[str, HostKey] = {}
    for line in lines:
        parts = line.split()
        if len(parts) >= 3 and not line.startswith("#"):
            try:
                blob = base64.b64decode(parts[2], validate=True)
            except (ValueError, binascii.Error):
                continue
            if blob[4:4 + len(parts[1])] == parts[1].encode("ascii", "replace"):        # 키 안에 적힌 종류와 같은지
                found.setdefault(parts[1], HostKey(parts[1], blob, server))
    for start in _KEY_ORDER:
        for kind, key in found.items():
            if kind.startswith(start):
                return key
    errors = "\n".join(line for line in lines if line and not line.startswith("#"))
    failed = diagnose(account, None, errors, problem)
    raise SshError("not-ssh", failure_text(account, "not-ssh"), detail=errors[-400:]) if failed.kind in ("other", "closed", "no-shell") else failed


def _reach(account: Account, endpoint: Endpoint) -> None:
    """포트가 열려 있는지 먼저 본다. ssh-keyscan 은 거부된 연결도 시간 제한까지 기다리고 이유를 적지 않는다."""
    try:
        socket.create_connection((endpoint.host, endpoint.port), timeout=CONNECT_SECONDS).close()
    except socket.gaierror as e:
        raise SshError("resolve", failure_text(account, "resolve")) from e
    except ConnectionRefusedError as e:
        raise SshError("refused", failure_text(account, "refused")) from e
    except TimeoutError as e:
        raise SshError("timeout", failure_text(account, "timeout")) from e
    except OSError as e:
        raise SshError("unreachable", failure_text(account, "unreachable"), detail=e.strerror or "") from e


# ---------------------------------------------------------------------------- 접속

class Shell:
    """계정 하나의 접속. run 은 한 번에 하나씩 실행된다."""

    def __init__(self, account: Account) -> None:
        self.account = account
        self.logins = 0                                 # 새로 접속한 횟수
        self._lock = threading.RLock()
        self._ready = threading.Condition()
        self._proc: subprocess.Popen[bytes] | None = None
        self._endpoint: Endpoint | None = None
        self._out, self._err = bytearray(), bytearray()
        self._closed = False
        self._halted = self.retired = False             # 실행 중인 명령을 멈추는 중인지, 계정 내용이 바뀌어 다시 쓰지 않는 접속인지
        self._failure: tuple[float, SshError] | None = None
        self._key: HostKey | None = None                # 마지막 접속에 쓴 호스트 키
        self._misses = 0

    @property
    def connected(self) -> bool:
        proc = self._proc                               # 다른 스레드가 읽는 중에 닫힐 수 있다
        return proc is not None and proc.poll() is None

    @property
    def failure(self) -> SshError | None:
        failure = self._failure
        return failure[1] if failure else None

    def retry_now(self) -> None:
        """사용자가 다시 읽기를 눌렀을 때: 기다리지 않고 바로 접속해 본다."""
        self._failure = None

    def run(self, script: str, *, timeout: float = COMMAND_SECONDS, limit: int = OUTPUT_LIMIT) -> bytes:
        """sh 스크립트의 표준 출력. 스크립트는 읽기만 하므로, 열어 둔 접속이 끊겨 있었으면 한 번 다시 접속해 처음부터 실행한다."""
        with self._lock:
            self._check_halted()
            last = self._failure                        # retry_now 가 그 사이 비울 수 있다
            if last and time.monotonic() < last[0] and (last[1].kind not in ("hostkey", "hostkey-changed") or ssh_accounts.host_key(self.account) == self._key):
                raise last[1]                           # 호스트 키를 새로 등록했으면 기다리지 않는다
            try:
                if self.connected:
                    try:
                        return self._exchange(script, timeout, limit)
                    except SshError as e:
                        if self._halted or e.kind not in ("closed", "tunnel", "timeout", "unreachable", "other"):
                            raise
                self._login()
                return self._exchange(script, timeout, limit)
            except SshError as e:
                self._stop()
                if e.kind == "too-large" or self._halted:
                    raise
                wait = STUBBORN_WAIT if e.kind in STUBBORN else WAITS[min(self._misses, len(WAITS) - 1)]
                self._misses += 1
                self._failure = (time.monotonic() + wait, e)
                raise

    def close(self) -> None:
        """접속을 닫는다. 실행 중인 명령은 기다리지 않고 멈춘다 (계정 변경, 서버 종료). 다음 run 은 새로 접속한다."""
        self._halted = True
        with self._lock:
            self._stop()
            self._halted, self._failure, self._misses = False, None, 0

    def _check_halted(self) -> None:
        if self._halted or self.retired:
            raise SshError("closed", failure_text(self.account, "closed"))

    # --- 접속 하나의 시작과 끝
    def _login(self) -> None:
        self._stop()
        account = self.account
        key = self._key = ssh_accounts.host_key(account)
        if key is None:
            raise SshError("hostkey", failure_text(account, "hostkey"))
        ssh = ssh_program()
        env = {k: v for k, v in os.environ.items() if k not in ("SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", VALUE_ENV)}
        if account.auth == "password":
            try:
                env |= _askpass_env(ssh, ssh_accounts.password_of(account))
            except ssh_accounts.AccountError as e:
                raise SshError("password", str(e)) from None
        self._endpoint = open_endpoint(account)
        argv = ssh_argv(account, key, self._endpoint, ssh)
        try:
            self._proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0, env=env, cwd=ssh_accounts.ensure_home(), **_hidden())
        except OSError as e:
            raise SshError("tool-missing", f"ssh 실행 실패 ({e.strerror or type(e).__name__}) → OpenSSH 클라이언트 설치 확인") from None
        self._out, self._err, self._closed = bytearray(), bytearray(), False
        for target, stream in ((self._pump_out, self._proc.stdout), (self._pump_err, self._proc.stderr)):
            threading.Thread(target=target, args=(stream,), name=f"ssh-{account.name}", daemon=True).start()
        self.logins += 1
        try:
            self._exchange(":", LOGIN_SECONDS, OUTPUT_LIMIT)
        except SshError as e:
            if e.kind == "command-timeout":
                raise SshError("timeout", failure_text(account, "timeout")) from None
            raise
        self._failure, self._misses = None, 0

    def _stop(self) -> None:
        proc, self._proc = self._proc, None
        if proc is not None:
            try:
                proc.stdin.close()                      # type: ignore[union-attr]
            except OSError:
                pass
            try:
                proc.wait(0.3)                          # 원격 sh 는 입력이 끝나면 스스로 끝난다
            except subprocess.TimeoutExpired:
                _kill(proc)
        endpoint, self._endpoint = self._endpoint, None
        if endpoint is not None:
            endpoint.close()

    def _pump_out(self, stream: Any) -> None:
        out = self._out
        while chunk := _read(stream):
            with self._ready:
                out += chunk
                self._ready.notify_all()
        with self._ready:
            if out is self._out:
                self._closed = True
            self._ready.notify_all()
        stream.close()

    def _pump_err(self, stream: Any) -> None:
        err = self._err
        while chunk := _read(stream):
            with self._ready:
                err += chunk
                del err[:-STDERR_KEEP]
        stream.close()

    # --- 스크립트 하나
    def _exchange(self, script: str, timeout: float, limit: int) -> bytes:
        proc = self._proc
        assert proc is not None and proc.stdin is not None
        mark = secrets.token_hex(16)
        tail = f"\n{mark} ".encode("ascii")
        with self._ready:
            self._out.clear()
        # 괄호 안에서 실행해 cd·exit 가 다음 스크립트에 남지 않게 하고, 명령이 뒤따르는 스크립트를 입력으로 읽지 못하게 막는다
        message = f"( {script}\n) </dev/null; echo; echo {mark} $?\n".encode("utf-8", "surrogateescape")
        writer = threading.Thread(target=_write, args=(proc.stdin, message), daemon=True)       # 응답이 밀려 쓰기가 막혀도 시간 제한이 듣게 한다
        writer.start()
        deadline, searched = time.monotonic() + timeout, 0
        while True:
            self._check_halted()
            with self._ready:
                at = self._out.find(tail, max(0, searched - len(tail)))
                if at >= 0 and self._out.find(b"\n", at + len(tail)) >= 0:
                    return bytes(self._out[:at])
                searched, size, ended = (at if at >= 0 else len(self._out)), len(self._out), self._closed
                if not ended and size <= limit:
                    self._ready.wait(min(0.2, max(0.01, deadline - time.monotonic())))
                    ended = self._closed
                    size = len(self._out)
                    if size > searched:
                        continue
            if size > limit:
                raise SshError("too-large", failure_text(self.account, "too-large"))
            if ended or proc.poll() is not None:
                raise self._ended(proc)
            if time.monotonic() >= deadline:
                raise SshError("command-timeout", failure_text(self.account, "command-timeout", seconds=timeout))

    def _ended(self, proc: subprocess.Popen[bytes]) -> SshError:
        """ssh 가 끝난 이유. 오류 문구는 종료 직전에 나오므로 읽을 시간을 준다."""
        try:
            code: int | None = proc.wait(3)
        except subprocess.TimeoutExpired:
            code = None
        time.sleep(0.1)
        with self._ready:
            text = bytes(self._err).decode("utf-8", "replace")
        return diagnose(self.account, code, text, self._endpoint.problem if self._endpoint else "")


def ssh_argv(account: Account, key: HostKey, endpoint: Endpoint, ssh: str) -> list[str]:
    """ssh 명령줄. 비밀번호는 넣지 않는다. 경로는 홈 폴더를 작업 폴더로 두고 상대 이름으로 적는다.

    LogLevel 은 기본값으로 둔다: Windows OpenSSH 9.5 는 ConnectTimeout 이 있으면 접속 실패 이유를 INFO 수준으로만 적는다."""
    options = ["StrictHostKeyChecking=yes", f"HostKeyAlias={account.alias}", f"UserKnownHostsFile={ssh_accounts.KNOWN_HOSTS}", f"GlobalKnownHostsFile={ssh_accounts.KNOWN_HOSTS}",
               "UpdateHostKeys=no", "CheckHostIP=no", f"ConnectTimeout={CONNECT_SECONDS}", "ServerAliveInterval=5", "ServerAliveCountMax=3"]
    if key.kind == "ssh-rsa":                           # 예전 dropbear 는 SHA-1 서명만 한다. 등록한 키와 같은지는 그대로 확인한다
        options.append("HostKeyAlgorithms=+ssh-rsa")
    if account.auth == "password":
        options += ["BatchMode=no", "PreferredAuthentications=password", "PasswordAuthentication=yes", "KbdInteractiveAuthentication=no", "PubkeyAuthentication=no", "NumberOfPasswordPrompts=1"]
    else:
        options += ["BatchMode=yes", "PreferredAuthentications=publickey", "PasswordAuthentication=no"] + (["IdentitiesOnly=yes"] if account.auth == "key" else [])
    remote = f'PATH="$PATH:{":".join(TOOL_PATH)}"; LC_ALL=C; export PATH LC_ALL; exec sh'
    return [ssh, "-F", "none", "-T", "-p", str(endpoint.port), *(part for option in options for part in ("-o", option)), *(["-i", account.key] if account.auth == "key" else []),
            "--", f"{account.user}@{endpoint.host}", remote]


def _read(stream: Any) -> bytes:
    try:
        return stream.read(65536) or b""
    except (OSError, ValueError):
        return b""


def _write(stream: Any, data: bytes) -> None:
    view = memoryview(data)
    try:
        while view:
            view = view[stream.write(view) or 0:]
    except (OSError, ValueError):
        pass                                            # 끊긴 접속. 이유는 읽는 쪽이 정한다


def _kill(proc: subprocess.Popen[bytes]) -> None:
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except OSError:
        pass
    try:
        proc.wait(3)
    except subprocess.TimeoutExpired:
        pass


# ---------------------------------------------------------------------------- 계정별 접속 보관

_sessions: dict[str, Shell] = {}
_sessions_lock = threading.Lock()


def session(account: Account) -> Shell:
    """계정의 접속. 실시간 화면, 점검, 접속 확인이 같은 접속을 쓴다. 계정 내용이 바뀌면 새로 만든다."""
    with _sessions_lock:
        shell = _sessions.get(account.name.lower())
        if shell is not None and shell.account == account:
            return shell
        fresh = _sessions[account.name.lower()] = Shell(account)
    if shell is not None:
        shell.retired = True
        shell.close()
    return fresh


def current(name: str) -> Shell | None:
    """이미 만든 접속 (없으면 None). 상태 표시에 쓴다."""
    return _sessions.get(name.lower())


def close_session(name: str) -> None:
    """접속을 닫고 지난 실패를 잊는다. 저장소 화면이 들고 있는 접속이므로 보관함에는 남긴다."""
    if (shell := current(name)) is not None:
        shell.close()


def close_all() -> None:
    for name in list(_sessions):
        close_session(name)


atexit.register(close_all)
