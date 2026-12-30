"""대시보드의 SSH 계정 요청 처리 (/api/ssh*). 라우트(server.py)는 이 모듈의 함수를 그대로 부른다.

- 비밀번호는 받기만 한다. 응답·오류 문구에는 넣지 않고, 있는지(has_password)만 알린다
- 등록과 호스트 키 갱신은 두 번에 나눠 받는다: 첫 응답의 지문을 사용자가 확인하고, 같은 지문과 confirm: true 를 다시 보내야 저장한다
"""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from . import ssh_accounts, ssh_session
from .config import save_target_ssh
from .deviceproxy_ios import SshError
from .ssh_accounts import Account, AccountError, HostKey

STATUS = {"missing": 404, "store": 500}
FIELDS = ("name", "way", "host", "port", "udid", "user", "auth", "key", "remember")
MOVED = "확인한 지문과 지금 받은 지문이 다름 → 새 지문을 기기에서 확인한 뒤 다시 등록"
NOT_IOS = "iOS 프로젝트에서만 SSH 계정 선택 가능 → target.platform 이 ios 인 설정 파일로 서버 실행"
SIMULATED = "시뮬레이션 프로젝트는 SSH 계정을 쓰지 않음 → xraygun serve -p FILE 로 실제 프로젝트 실행"


class SshRefused(Exception):
    """요청 거부. extra 는 응답에 함께 싣는 필드 (kind 등)."""

    def __init__(self, status_code: int, detail: str, **extra: Any) -> None:
        super().__init__(detail)
        self.status_code, self.detail, self.extra = status_code, detail, extra


async def _blocking(work: Any, *args: Any) -> Any:
    try:
        return await asyncio.to_thread(work, *args)
    except AccountError as e:
        raise SshRefused(STATUS.get(e.kind, 400), str(e), kind=e.kind) from None
    except SshError as e:
        raise SshRefused(502, str(e), kind=e.kind) from None


# ---------------------------------------------------------------------------- 조회

def used_account(target: Any) -> str:
    """이 프로젝트가 쓰는 계정 이름. 쓰지 않거나 고를 수 없으면 빈 글."""
    from .stores.ios_source import chosen_account
    from .stores.sources import SourceError

    if target.platform != "ios" or target.device == "demo":
        return ""
    try:
        account = chosen_account(target)
    except SourceError:
        return ""
    return account.name if account else ""


def described(account: Account, used: str) -> dict[str, Any]:
    """계정 하나: 비밀번호를 뺀 내용과 접속 상태."""
    public = account.public()
    shell = ssh_session.current(account.name)
    failure = shell.failure if shell is not None and not shell.connected else None
    return {**public, "used": account.name == used, "needs_password": account.auth == "password" and (not public["has_password"] or failure is not None and failure.kind == "password"),
            "state": "connected" if shell is not None and shell.connected else "failed" if failure else "idle", "error": str(failure) if failure else "", "error_kind": failure.kind if failure else ""}


async def overview(engine: Any) -> dict[str, Any]:
    def read() -> dict[str, Any]:
        used, wanted = used_account(engine.target), engine.target.extra.get("ssh")
        return {"platform": engine.target.platform, "used": used, "wanted": wanted if isinstance(wanted, str) else "", "off": wanted is False, "file": str(ssh_accounts.home() / ssh_accounts.ACCOUNTS_FILE),
                "accounts": [described(a, used) for a in ssh_accounts.accounts()]}
    return await _blocking(read)


# ---------------------------------------------------------------------------- 등록과 호스트 키

def _asked(account: Account, key: HostKey) -> dict[str, Any]:
    """첫 응답: 사용자가 확인할 지문. known 은 전에 등록한 키와 같은지, changed 는 전에 등록한 키와 다른지."""
    before = ssh_accounts.host_key(account)
    return {"needs_confirm": True, "name": account.name, "address": account.address, "key_type": key.kind, "fingerprint": key.fingerprint, "server": key.server,
            "known": before is not None and before.fingerprint == key.fingerprint, "changed": before is not None and before.fingerprint != key.fingerprint,
            "old_fingerprint": before.fingerprint if before else "", "exists": ssh_accounts.find(account.name) is not None}


def _confirmed(key: HostKey, fingerprint: str) -> None:
    if key.fingerprint != fingerprint.strip():
        raise SshRefused(409, MOVED, kind="hostkey-changed", fingerprint=key.fingerprint, key_type=key.kind)


async def add(engine: Any, body: dict[str, Any], password: str | None = None) -> dict[str, Any]:
    """POST /api/ssh. confirm 이 없으면 지문만 받아 오고 아무것도 저장하지 않는다."""
    def run() -> dict[str, Any]:
        account = ssh_accounts.build(**{k: body[k] for k in FIELDS if body.get(k) is not None})
        if account.auth == "password":
            ssh_accounts.check_password(password or "")
        key = ssh_session.fetch_host_key(account)
        if not body.get("confirm"):
            return _asked(account, key)
        _confirmed(key, str(body.get("fingerprint") or ""))
        saved = ssh_accounts.save(account, password, key)
        ssh_session.close_session(saved.name)               # 전에 등록한 내용으로 열어 둔 접속
        return {"needs_confirm": False, "account": described(saved, used_account(engine.target))}
    answer = await _blocking(run)
    if not answer["needs_confirm"]:
        _source_changed(engine)
    return answer


async def trust(engine: Any, name: str, confirm: bool = False, fingerprint: str = "") -> dict[str, Any]:
    """POST /api/ssh/{name}/trust: 바뀐 호스트 키를 확인하고 등록한다."""
    def run() -> dict[str, Any]:
        account = ssh_accounts.get(name)
        key = ssh_session.fetch_host_key(account)
        if not confirm:
            return _asked(account, key)
        _confirmed(key, fingerprint)
        saved = ssh_accounts.trust(account, key)
        ssh_session.close_session(saved.name)
        return {"needs_confirm": False, "account": described(saved, used_account(engine.target))}
    answer = await _blocking(run)
    if not answer["needs_confirm"]:
        _source_changed(engine)
    return answer


# ---------------------------------------------------------------------------- 접속 확인, 선택, 삭제

async def test(engine: Any, name: str, password: str | None = None) -> dict[str, Any]:
    """POST /api/ssh/{name}/test. 접속하지 못한 것도 확인 결과이므로 ok: false 와 이유로 답한다.

    password: 새로 입력한 비밀번호. 로그인되면 계정의 보관 방법대로 두고, 틀리면 버린다 (저장해 둔 값이 있으면 그 값으로 돌아간다)."""
    from .stores.ios_source import check_account

    def run() -> dict[str, Any]:
        account, target = ssh_accounts.get(name), engine.target
        given = password is not None and account.auth == "password"
        if given:
            ssh_accounts.remember_for_now(account.name, password)
            ssh_session.close_session(account.name)             # 이어진 접속으로는 새 비밀번호를 확인할 수 없다
        try:
            result = check_account(account, (target.package or "") if target.platform == "ios" else "", target.evidence_dir)
            if given and account.remember:
                ssh_accounts.save(account, password)
            return {"ok": True, "result": result}
        except SshError as e:
            if given and e.kind == "password":
                ssh_accounts.forget_for_now(account.name)
                ssh_session.close_session(account.name)
            return {"ok": False, "kind": e.kind, "message": str(e)}
    answer = await _blocking(run)
    if password is not None and answer["ok"]:
        _source_changed(engine)
    return answer


async def use(engine: Any, name: str) -> dict[str, Any]:
    """POST /api/ssh/{name}/use: 이 프로젝트가 쓸 계정을 정하고 xraygun.yaml 에 적는다. saved 가 false 이면 서버를 끌 때까지만 적용된다."""
    target = engine.target
    if target.platform != "ios":
        raise SshRefused(409, NOT_IOS)
    if target.device == "demo":
        raise SshRefused(409, SIMULATED)

    def run() -> tuple[str, str]:
        account = ssh_accounts.get(name)
        return account.name, _write(engine, account.name)
    chosen, problem = await _blocking(run)
    target.extra["ssh"] = chosen
    _source_changed(engine)
    return {"used": chosen, "saved": not problem, "message": problem}


async def remove(engine: Any, name: str) -> dict[str, Any]:
    """DELETE /api/ssh/{name}: 계정, 보관한 비밀번호, 호스트 키를 지운다. 프로젝트가 쓰던 계정이면 선택도 푼다."""
    def run() -> tuple[str, str]:
        account = ssh_accounts.remove(name)
        ssh_session.close_session(account.name)
        named = str(engine.target.extra.get("ssh") or "").lower() == account.name.lower()
        return account.name, _write(engine, "") if named else ""
    removed, problem = await _blocking(run)
    if str(engine.target.extra.get("ssh") or "").lower() == removed.lower():
        engine.target.extra.pop("ssh")
    _source_changed(engine)
    return {"removed": removed, "message": problem}


def _write(engine: Any, name: str) -> str:
    """설정 파일에 적지 못한 이유. 적었으면 빈 글."""
    path: Path | None = getattr(getattr(getattr(engine, "stores", None), "cfg", None), "path", None)
    if path is None:
        return "설정 파일 없이 실행한 서버라 서버를 끌 때까지만 적용"
    try:
        save_target_ssh(path, name)
    except (ValueError, OSError) as e:
        return f"설정 파일에 적지 못해 서버를 끌 때까지만 적용: {e if isinstance(e, ValueError) else e.strerror or type(e).__name__}"
    return ""


def _source_changed(engine: Any) -> None:
    stores = getattr(engine, "stores", None)
    if stores is not None and engine.target.platform == "ios":
        stores.source_changed()
