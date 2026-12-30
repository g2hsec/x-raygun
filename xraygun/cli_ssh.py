"""xraygun ssh: 탈옥 iPhone 의 SSH 계정 등록·확인과, 서버 없이 저장소를 한 번 읽는 scan.

계정은 사용자 홈 폴더에 저장한다 (ssh_accounts). 비밀번호는 명령줄로 받지 않고, 화면에 표시하지 않고 입력받거나 표준 입력의 첫 줄에서 읽는다.
호스트 키는 지문을 보여 주고 y 를 받거나 --fingerprint 의 값과 같을 때만 등록한다.
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import ssh_accounts
from .deviceproxy_ios import SshError
from .ssh_accounts import Account, AccountError, HostKey

DEFAULT_PROJECT_FILE = "xraygun.yaml"
SCAN_ROWS = 20                              # 표마다 보이는 행 수 (--full 은 전체)
NOT_ARGUMENT = "비밀번호는 명령줄에 쓸 수 없음(셸 기록과 프로세스 목록에 남음) → --password 만 쓰고 실행해 입력하거나 --password - 로 표준 입력에서 읽기"
NEED_YES = "지문을 확인할 수 없는 실행 → 터미널에서 실행하거나, 기기에서 확인한 지문을 --fingerprint 로 지정"
NO_CONSOLE = "비밀번호를 입력할 수 없는 실행 → 터미널에서 실행하거나, xraygun ssh add NAME --password - 로 표준 입력에서 읽어 저장"
IOS_ONLY = "iOS 프로젝트에서만 사용 → -p 로 target.platform 이 ios 인 설정 파일 지정"


def add_parser(sub: Any, add_project_options: Callable[..., None]) -> None:
    group = sub.add_parser("ssh", help="탈옥 iPhone 의 SSH 계정 등록과 접속 확인, 기기에서 앱 저장소 바로 읽기")
    commands = group.add_subparsers(dest="ssh_cmd", metavar="명령", parser_class=type(group))

    def command(name: str, text: str, *, project: bool = True) -> argparse.ArgumentParser:
        sp = commands.add_parser(name, help=text)
        if project:
            add_project_options(sp, demo=False)
        sp.add_argument("--json", action="store_true", help="JSON 출력 (비밀번호는 있는지만 표시)")
        return sp

    sp = command("add", "계정 등록, 호스트 키 지문을 확인한 뒤 저장 (같은 이름이 있으면 지정한 값과 비밀번호만 바꿈)", project=False)
    sp.add_argument("name", metavar="NAME", help="계정 이름 (예: iphone)")
    way = sp.add_mutually_exclusive_group()
    way.add_argument("--usb", nargs="?", const="", metavar="UDID", help="USB 로 접속 (기본). 기기가 한 대면 UDID 생략")
    way.add_argument("--host", metavar="H[:PORT]", help="네트워크로 접속할 기기 주소 (예: 192.168.0.20, 192.168.0.20:2222)")
    sp.add_argument("--port", type=int, default=None, metavar="N", help="기기의 SSH 포트 (기본 22, dropbear 는 44 나 2222 인 탈옥 도구가 있음)")
    sp.add_argument("--user", default="", metavar="U", help="사용자 (기본 root, rootless 탈옥은 mobile 인 경우가 많음)")
    auth = sp.add_mutually_exclusive_group()
    auth.add_argument("--key", metavar="PATH", help="개인 키 파일로 인증")
    auth.add_argument("--agent", action="store_true", help="ssh-agent 의 키로 인증")
    auth.add_argument("--password", nargs="?", const="", metavar="-", help="비밀번호로 인증 (기본). 화면에 표시하지 않고 입력받음, - 이면 표준 입력의 첫 줄")
    sp.add_argument("--no-remember", dest="remember", action="store_false", help="비밀번호를 저장하지 않고 접속할 때마다 입력")
    _add_fingerprint(sp)

    command("list", "등록한 계정과 호스트 키 지문")
    for name, text in (("test", "접속해서 사용자 권한, 탈옥 종류, 쓸 수 있는 명령, 대상 앱의 폴더 확인"), ("use", "이 프로젝트가 쓸 계정 지정 (설정 파일의 target.ssh 갱신)"), ("remove", "계정, 저장한 비밀번호, 호스트 키 삭제")):
        command(name, text).add_argument("name", metavar="NAME", help="계정 이름")
    sp = command("trust", "바뀐 호스트 키의 지문을 확인하고 다시 등록", project=False)
    sp.add_argument("name", metavar="NAME", help="계정 이름")
    _add_fingerprint(sp)

    sp = command("scan", "서버 없이 앱 저장소를 한 번 읽어 노출된 값 표시 (접속할 수 없으면 저장한 덤프)")
    sp.add_argument("name", nargs="?", metavar="NAME", help="계정 이름 (생략 시 프로젝트의 target.ssh, 없으면 하나뿐인 계정)")
    sp.add_argument("--store", metavar="STORE", help="이 저장소의 모든 행 표시 (예: ud, cd, wk)")
    sp.add_argument("--full", action="store_true", help=f"모든 행과 값을 끝까지 표시 (기본: 표마다 {SCAN_ROWS}행)")


def _add_fingerprint(sp: argparse.ArgumentParser) -> None:
    sp.add_argument("--fingerprint", default="", metavar="SHA256:…", help="기기에서 직접 확인한 지문. 받은 키와 같으면 묻지 않고 등록")


def cmd_ssh(args: argparse.Namespace, io: Any) -> int:
    from .cli import CliError

    run = {"add": _add, "list": _list, "test": _test, "use": _use, "remove": _remove, "trust": _trust, "scan": _scan}.get(args.ssh_cmd or "")
    if run is None:
        raise CliError("ssh 하위 명령 필요: add, list, test, use, remove, trust, scan (xraygun ssh --help)")
    try:
        return run(args, io)
    except (AccountError, SshError) as e:
        raise CliError(str(e)) from None


# ---------------------------------------------------------------------------- 계정

def _add(args: argparse.Namespace, io: Any) -> int:
    from . import ssh_session
    from .cli import CliError

    if args.password not in (None, "", "-"):
        raise CliError(NOT_ARGUMENT)
    before, host, port = ssh_accounts.find(args.name), args.host or "", args.port
    if ":" in host:
        host, _, text = host.rpartition(":")
        if port is not None or not text.isdigit():
            raise CliError("--host 형식 오류 → 192.168.0.20 또는 192.168.0.20:2222, 포트는 한 번만 지정")
        port = int(text)
    old = before or Account(args.name, auth="password")         # 지정하지 않은 값
    moved, chosen = args.host is not None or args.usb is not None, args.key or args.agent or args.password is not None
    auth = "key" if args.key else "agent" if args.agent else "password" if chosen else old.auth
    if auth != "password" and not args.remember or args.password == "-" and not args.remember:
        raise CliError("--no-remember 는 접속할 때마다 비밀번호를 입력하는 계정에만 지정 (키·에이전트 인증, --password - 와 함께 지정 불가)")
    account = ssh_accounts.build(args.name, way="network" if args.host is not None else "usb" if moved else old.way, host=host if moved else old.host, udid=args.usb or "" if moved else old.udid,
                                 port=port if port is not None else ssh_accounts.DEFAULT_PORT if moved else old.port, user=args.user or old.user, auth=auth, key=args.key or old.key,
                                 remember=args.remember and (old.remember or bool(chosen)))
    key = ssh_session.fetch_host_key(account)                   # 비밀번호를 입력하기 전에 접속할 수 있는지부터 본다
    _agree(account, key, args.fingerprint, io)
    password = None
    if auth == "password" and account.remember:
        password = _piped() if args.password == "-" else _typed(account, again=True)
    saved = ssh_accounts.save(account, password, key)
    public = saved.public()
    if args.json:
        io.json(public)
        return 0
    io.say(f"SSH 계정 {'변경' if before else '등록'}: {saved.name} ({saved.address}, {public['auth_label']})", soft_wrap=True)
    if auth == "password":
        io.say(f"비밀번호: {public['kept_label'] or '저장하지 않음, 접속할 때마다 입력'}")
    io.say(f"파일: {ssh_accounts.home() / ssh_accounts.ACCOUNTS_FILE}", soft_wrap=True)
    io.say(f"다음: xraygun ssh test {saved.name}", soft_wrap=True)
    return 0


def _trust(args: argparse.Namespace, io: Any) -> int:
    from . import ssh_session

    account = ssh_accounts.get(args.name)
    key = ssh_session.fetch_host_key(account)
    before = ssh_accounts.host_key(account)
    _agree(account, key, args.fingerprint, io)
    saved = ssh_accounts.trust(account, key)
    if args.json:
        io.json(saved.public())
    elif before is not None and before.fingerprint == key.fingerprint:
        io.say(f"호스트 키가 등록한 키와 같음: {saved.name} {key.fingerprint}", soft_wrap=True)
    else:
        io.say(f"호스트 키 등록: {saved.name} {key.fingerprint}", soft_wrap=True)
    return 0


def _agree(account: Account, key: HostKey, expected: str, io: Any) -> None:
    """받은 호스트 키를 등록해도 되는지. 전에 등록한 키와 같으면 묻지 않는다."""
    from .cli import CliError, _stdin_interactive

    before = ssh_accounts.host_key(account)
    if before is not None and before.fingerprint == key.fingerprint and not expected:
        return
    io.note(f"기기: {account.address}{f', {key.server}' if key.server else ''}")
    if before is not None and before.fingerprint != key.fingerprint:
        io.warn("등록할 때와 다른 호스트 키 → 기기를 바꾸거나 SSH 서버를 다시 설치한 경우가 아니면 등록 중단")
        io.note(f"등록한 지문: {before.fingerprint}")
    io.note(f"{'새 지문' if before is not None else '호스트 키 지문'}: {key.fingerprint} ({key.kind})")
    if expected:
        if expected.strip() != key.fingerprint:
            raise CliError(f"지정한 지문과 다름: {expected.strip()} → 접속 대상과 기기의 지문 확인, 등록하지 않음")
        return
    if not _stdin_interactive():
        raise CliError(NEED_YES)
    io.note("기기에서 확인: ssh-keygen -lf <호스트 키>.pub (예: /var/jb/etc/ssh/ssh_host_ed25519_key.pub, /etc/ssh/ssh_host_ed25519_key.pub)")
    try:
        answer = input("이 지문의 기기를 등록 [y/N]: ")
    except EOFError:
        answer = ""
    if answer.strip().lower() not in ("y", "yes"):
        raise CliError("등록하지 않음 (지문 확인 안 됨)")


def _list(args: argparse.Namespace, io: Any) -> int:
    from .cli import _table
    from .ssh_api import used_account

    found, cfg = ssh_accounts.accounts(), _project(args)
    used = used_account(cfg.target) if cfg is not None else ""
    if args.json:
        io.json({"used": used, "file": str(ssh_accounts.home() / ssh_accounts.ACCOUNTS_FILE), "accounts": [{**a.public(), "used": a.name == used} for a in found]})
        return 0
    if not found:
        io.say("등록한 SSH 계정 없음 → xraygun ssh add iphone --user mobile", soft_wrap=True)
        return 0
    table = _table(f"SSH 계정 {len(found)}개", "이름", "접속", "인증", "호스트 키")
    for a in found:
        public = a.public()
        kept = public["kept_label"] or ("저장하지 않음, 접속할 때마다 입력" if a.auth == "password" else a.key)
        table.add_row(a.name + ("\n이 프로젝트가 사용" if a.name == used else ""), a.address, public["auth_label"] + (f"\n{kept}" if kept else ""),
                      "\n".join(t for t in (public["host_key"]["fingerprint"] if public["host_key"] else "미등록", a.server) if t))
    io.table(table)
    if cfg is not None and cfg.target.platform == "ios" and not used and cfg.target.extra.get("ssh") is not False:
        io.say("이 프로젝트가 쓸 계정 미정 → xraygun ssh use NAME", soft_wrap=True)
    return 0


def _test(args: argparse.Namespace, io: Any) -> int:
    from . import ssh_session
    from .stores.ios_source import check_account

    account, cfg = _ready(ssh_accounts.get(args.name)), _project(args)
    ios = cfg is not None and cfg.target.platform == "ios"
    try:
        found = check_account(account, (cfg.target.package or "") if ios else "", cfg.target.evidence_dir if ios else ".")
    finally:
        ssh_session.close_session(account.name)
    if args.json:
        io.json(found)
        return 0
    app = found["app"]
    uid = "" if found["uid"] is None else f" (uid {found['uid']})"
    io.say(f"접속 성공: {found['name']} ({found['address']}{', ' + found['server'] if found['server'] else ''})", soft_wrap=True)
    io.say(f"사용자: {found['user']}{uid}{'' if found['uid'] in (0, 501) else ' → root 나 mobile 이 아니면 앱 폴더를 읽지 못할 수 있음'}")
    io.say(f"iOS: {found['ios'] or '확인 실패'}, 탈옥: {found['jailbreak_label']}")
    io.say(f"명령: {', '.join(found['tools']) or '없음'}{f' (없음: ' + ', '.join(found['missing']) + ')' if found['missing'] else ''}, stat: {found['stat'] or '없음, ls 로 대체'}")
    if app is None:
        io.say("대상 앱: 확인 안 함 → -p 로 iOS 프로젝트 설정 파일을 지정하면 앱 폴더까지 확인")
        return 0
    if not app["found"]:
        io.say(f"대상 앱: {app['reason']}", soft_wrap=True)
        return 1
    io.say(f"대상 앱: {app['package']}, 데이터 폴더 {app['container']}", soft_wrap=True)
    io.say(f"App Group: {', '.join(app['groups']) or '없음'}{f' ({app['reason']})' if app['reason'] else ''}", soft_wrap=True)
    return 0


def _use(args: argparse.Namespace, io: Any) -> int:
    from .cli import CliError
    from .config import save_target_ssh

    account, cfg = ssh_accounts.get(args.name), _project(args, needed=True)
    if cfg.target.platform != "ios":
        raise CliError(IOS_ONLY)
    try:
        save_target_ssh(cfg.path, account.name)
    except (ValueError, OSError) as e:
        raise CliError(str(e)) from None
    if args.json:
        io.json({"used": account.name, "file": str(cfg.path)})
        return 0
    io.say(f"설정 파일 갱신: {cfg.path} (target.ssh: {account.name})", soft_wrap=True)
    io.say("실행 중인 서버는 다시 시작해야 적용 (대시보드에서 고르면 바로 적용)")
    return 0


def _remove(args: argparse.Namespace, io: Any) -> int:
    from .config import save_target_ssh

    account, cfg = ssh_accounts.remove(args.name), _project(args)
    note = ""
    if cfg is not None and str(cfg.target.extra.get("ssh") or "").lower() == account.name.lower():
        try:
            save_target_ssh(cfg.path, "")
            note = f"설정 파일 갱신: {cfg.path} (target.ssh 비움)"
        except (ValueError, OSError):
            note = f"{cfg.path} 의 target.ssh 에 지운 계정 이름이 남음 → 직접 수정"
    if args.json:
        io.json({"removed": account.name, "message": note})
        return 0
    io.say(f"SSH 계정 삭제: {account.name} (비밀번호와 호스트 키 포함)")
    if note:
        io.say(note, soft_wrap=True)
    return 0


# ---------------------------------------------------------------------------- 저장소 한 번 읽기

def _scan(args: argparse.Namespace, io: Any) -> int:
    from . import cli_views, known, ssh_session
    from .cli import CliError, _pick_store
    from .stores.ios_source import chosen_account
    from .stores.service import StoreService
    from .stores.sources import SourceError

    cfg = _project(args, needed=True)
    if cfg.target.platform != "ios":
        raise CliError(IOS_ONLY)
    if args.name:
        cfg.target.extra["ssh"] = ssh_accounts.get(args.name).name
    try:
        account = chosen_account(cfg.target)
        if account is not None:
            _ready(account)
    except SourceError:                                         # 계정이 없으면 덤프를 읽고 이유를 함께 보인다
        account = None
    io.note("저장소 읽는 중")
    keeper = known.Keeper.of(cfg)
    if problem := keeper.fill():                                # 등록한 시험 값과 같은 값도 표시한다
        io.warn(problem)
    try:
        data, tables = asyncio.run(_read_stores(StoreService(cfg), args, _pick_store))
    finally:
        keeper.release()
        if account is not None:
            ssh_session.close_session(account.name)
    if data["error"] and not data["read_at"]:
        raise CliError(data["error"])
    if args.json:
        io.json({**data, "tables": [t for _, _, t in tables]})
    else:
        io.page(_scan_page(io.new_page(args), data, tables, args, cli_views))
    if data["source"].get("hint"):
        io.warn(data["source"]["hint"])
    if tables:
        io.raw_values()
    return 0


async def _read_stores(service: Any, args: argparse.Namespace, pick: Callable[..., Any]) -> tuple[dict[str, Any], list[tuple[Any, Any, Any]]]:
    """저장소를 읽고 표를 고른다: 저장소를 지정하면 그 저장소의 모든 표, 아니면 노출된 값이 있는 행만."""
    service.refresh()
    await service.wait()
    data = service.overview()
    chosen = [pick(data, args.store)] if args.store else data["stores"]
    tables = []
    for s in chosen:
        for f in s["files"]:
            for t in f["tables"]:
                if not (args.store or t["exposed"]):
                    continue
                shown, rows = {}, []
                while not shown or len(rows) < shown["total"] and (args.full or args.json):
                    shown = await service.table(t["id"], offset=len(rows), limit=1000 if args.full or args.json else SCAN_ROWS, exposed=not args.store)
                    rows += shown["rows"]
                    if not shown["rows"]:
                        break
                for row in rows:
                    for col, cell in enumerate(row["cells"]):
                        if cell["cut"] and (args.full or args.json):
                            cell |= {"v": (await service.cell(t["id"], row["n"], col))["value"], "cut": False}
                tables.append((s, f, {**shown, "rows": rows}))
    return data, tables


def _scan_page(page: Any, data: dict[str, Any], tables: list[tuple[Any, Any, Any]], args: argparse.Namespace, views: Any) -> Any:
    page.row([], (f"{data['package']}  ", "bold"), (data["source"]["label"], views.DIM))
    for text, tone in views.store_state(data):
        page.row([], (text, tone))
    page.gap()
    page.grid([("이름", ""), ("저장소", ""), ("노출된 값", ""), ("행", ""), ("상태", "")],
              [[[(s["id"], "bold")], [(s["name"], "")], [(str(s["exposed"]), "bold" if s["exposed"] else views.DIM)], [(str(s["rows"]), "")],
                [(s["reason"] or ("[수동] 직접 확인할 파일 있음" if views.unread(s) else f"파일 {len(s['files'])}개" if s["files"] else "저장된 것 없음"), views.DIM)]] for s in data["stores"]], right=(2, 3))
    for s, f, table in tables:
        views._sheet(page, f, table, "" if args.store else "노출된 값이 있는 행만")
    best = max(data["stores"], key=lambda s: s["exposed"])
    page.next(*([(f"ssh scan --store {best['id']}", "노출된 값이 가장 많은 저장소의 모든 행")] if best["exposed"] and not args.store else []), ("serve", "대시보드에서 실시간으로 확인"))
    return page


# ---------------------------------------------------------------------------- 프로젝트와 비밀번호

def _project(args: argparse.Namespace, *, needed: bool = False) -> Any:
    """설정 파일. 지정하지 않았고 기본 파일도 없으면 None (needed 이면 오류)."""
    from .cli import CliError, _load_cfg

    given = getattr(args, "project", None)
    if not needed and not given and not Path(DEFAULT_PROJECT_FILE).exists():
        return None
    try:
        return _load_cfg(args)
    except CliError:
        if needed or given:
            raise
        return None                         # 기본 파일의 오류로 계정 관리까지 막지는 않는다


def _ready(account: Account) -> Account:
    """저장하지 않은 비밀번호를 물어 이 실행에서만 쓴다."""
    if account.auth == "password" and not account.kept:
        ssh_accounts.remember_for_now(account.name, _typed(account))
    return account


def _typed(account: Account, *, again: bool = False) -> str:
    from .cli import CliError

    if not _has_console():
        raise CliError(NO_CONSOLE)
    try:
        password = ssh_accounts.check_password(getpass.getpass(f"{account.user} 의 SSH 비밀번호 (화면에 표시하지 않음): "))
        if again and getpass.getpass("한 번 더 입력: ") != password:
            raise CliError("두 번 입력한 비밀번호가 다름 → 다시 실행")
    except EOFError:
        raise CliError(NO_CONSOLE) from None
    return password


def _has_console() -> bool:
    """비밀번호를 물을 수 있는 실행인지. Windows 의 getpass 는 표준 입력이 아니라 콘솔에서 읽으므로, 표준 입력이 콘솔이 아니면 끝없이 기다린다. NUL 도 isatty() 는 참이라 콘솔인지 따로 본다."""
    from .cli import _stdin_interactive

    if not _stdin_interactive() or sys.platform != "win32":
        return _stdin_interactive()
    import ctypes
    import msvcrt
    return bool(ctypes.windll.kernel32.GetConsoleMode(ctypes.c_void_p(msvcrt.get_osfhandle(sys.stdin.fileno())), ctypes.byref(ctypes.c_uint32())))


def _piped() -> str:
    raw = getattr(sys.stdin, "buffer", None)
    line = raw.readline() if raw is not None else sys.stdin.readline()
    if isinstance(line, bytes):
        from .cli_values import _decoded

        line = _decoded(line)
    return ssh_accounts.check_password(line.rstrip("\r\n"))
