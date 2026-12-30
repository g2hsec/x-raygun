"""xraygun values: 점검자가 앱에 입력한 값의 목록, 등록, 삭제와 민감 표시. 이름에 뜻이 없는 앱에서도 같은 값을 찾는 데 쓴다 (known).

서버가 켜져 있으면 서버에 요청하고(판정을 바로 다시 한다), 꺼져 있으면 상태 디렉터리의 파일을 고친다.
"""
from __future__ import annotations

import argparse
import getpass
import sys
from datetime import datetime
from typing import Any
from urllib.parse import quote

from . import known

HELP = "앱에 입력한 시험 값(비밀번호·PIN·이메일 등) 등록 → 저장 이름과 관계없이 저장소·로그·통신에서 같은 값 검색"
NOT_ARGUMENT = "값은 명령줄에 쓸 수 없음(셸 기록과 프로세스 목록에 남음) → 값을 빼고 실행해 입력하거나 - 로 표준 입력에서 읽기"
NO_FILE = "상태 파일이 없는 프로젝트(시뮬레이션 등)는 등록한 값을 파일에 두지 않음 → 서버를 켠 뒤 --server 로 등록"
NOT_RUNNING = "실행 중인 서버 없음 → 다음에 서버를 켜고 점검하면 적용"
NO_INPUT = "입력 없음 → 터미널에서 실행하거나 - 로 표준 입력에서 읽기"
UNREADABLE = "표준 입력의 글자를 읽을 수 없음 → UTF-8 로 저장한 파일을 넘기거나, - 를 빼고 실행해 직접 입력"
LOST = "값에 물음표가 이어짐 → PowerShell 의 파이프가 한글을 물음표로 바꾼 값일 수 있음, values list 로 확인"
NOT_THERE = "지금 읽은 저장소에 이 경로와 이름의 값 없음 → xraygun store --all 에 표시되는 경로와 이름을 그대로 입력했는지 확인"
NO_KIND = "종류를 적지 않은 값은 찾아도 확인필요로만 표시 → 비밀번호나 PIN 이면 --label 비밀번호 로 다시 등록"


def common(sp: argparse.ArgumentParser, add_project_options: Any) -> None:
    add_project_options(sp)
    sp.add_argument("--server", metavar="URL", help="서버 주소 (생략 시 이 프로젝트를 실행 중인 서버, 없으면 파일)")
    sp.add_argument("--json", action="store_true", help="JSON 출력")


def add_parser(sub: Any, add_project_options: Any) -> None:
    group = sub.add_parser("values", help=HELP)
    common(group, add_project_options)                      # 명령을 적지 않으면 목록이므로 주소와 프로젝트를 여기에도 적을 수 있다
    commands = group.add_subparsers(dest="values_cmd", metavar="명령", parser_class=type(group))
    for name, text in (("list", "아는 값의 목록 (등록한 값, 민감 표시, 프로젝트 파일의 pii_markers, 통신·후킹에서 본 값)"),
                       ("add", "값 등록 (화면에 표시하지 않고 입력받음, - 이면 표준 입력의 첫 줄)"),
                       ("mark", "파일의 이름 하나를 민감 표시: 그 키나 열의 값은 내용과 관계없이 취약으로 판정"), ("remove", "값이나 민감 표시 삭제")):
        sp = commands.add_parser(name, help=text, argument_default=argparse.SUPPRESS)       # 명령 앞에 적은 주소를 명령의 기본값이 지우지 않게 함
        common(sp, add_project_options)
        if name == "add":
            sp.add_argument("value", nargs="?", default=None, metavar="-", help="표준 입력에서 읽기")
            sp.add_argument("--label", default="", metavar="종류", help=f"값의 종류: {', '.join(known.LABELS[:8])} 등 (생략 시 모양으로 추정)")
            sp.add_argument("--mark", action="store_true", default=False, help="민감 표시: 이 값이 저장된 자리는 종류와 관계없이 취약으로 판정")
        if name == "mark":
            sp.add_argument("--path", required=True, metavar="경로", help="xraygun store --all 에 표시되는 파일 경로 (예: databases/app.db)")
            sp.add_argument("--name", required=True, metavar="이름", help="키, 표.열, JSON 경로 (예: users.note)")
            sp.add_argument("--label", default="", metavar="종류", help="표에 적을 값의 종류 (생략 시 민감 표시)")
        if name == "remove":
            sp.add_argument("ids", nargs="+", metavar="ID", help="values list 에 표시된 번호")


def cmd_values(args: argparse.Namespace, io: Any) -> int:
    from .cli import CliError

    run = {"list": _list, "add": _add, "mark": _mark, "remove": _remove}[args.values_cmd or "list"]
    try:
        return run(args, io)
    except known.KnownError as e:
        raise CliError(str(e)) from None


def _source(args: argparse.Namespace) -> tuple[str | None, known.Keeper | None]:
    """값을 다룰 곳: (서버 주소, 없으면 파일의 목록)."""
    from .cli import _load_cfg, running_project_server

    if args.server:
        return args.server, None
    cfg = _load_cfg(args)
    if server := running_project_server(cfg):
        return server, None
    keeper = known.Keeper.of(cfg)
    keeper.book.load()
    return None, keeper


def _list(args: argparse.Namespace, io: Any) -> int:
    from .cli import _get_json, _table

    server, keeper = _source(args)
    data = _get_json(server, "/api/values") if server else {"values": [_row(v) for v in keeper.rows()], "names": list(keeper.names), "marks": [_mark_row(m) for m in keeper.book.names]}
    if args.json:
        io.json(data)
        return 0
    if data.get("problem"):
        io.warn(data["problem"])
    rows, marks = data["values"], data.get("marks") or []
    if rows:
        table = _table(f"아는 값 {len(rows)}개", "번호", "종류", "값", "출처", *(["찾은 자리"] if server else []))
        for v in rows:
            source = v["origin"] if v["source"] == known.LEARNED else "민감 표시" if v.get("marked") else v["source_ko"]
            table.add_row(v["id"], v["label"], _plain(v["value"]), source, *([_places(v["found"])] if server else []))
        io.table(table)
        io.raw_values()
    else:
        io.say("등록한 값 없음 → xraygun values add --label 비밀번호 로 앱에 입력한 값 등록")
    if marks:
        table = _table(f"이름으로 한 민감 표시 {len(marks)}개", "번호", "종류", "파일", "이름", *(["찾은 값"] if server else []))
        for m in marks:
            table.add_row(m["id"], m["label"] or known.MARKED, _plain(m["path"]), _plain(m["name"]), *([f"{m['count']:,}개"] if server else []))
        io.table(table)
    if data.get("names"):
        io.say(f"지정한 이름(target.sensitive_names): {_plain(', '.join(data['names']))}", soft_wrap=True)
    if not server:
        io.say("실행 중인 서버 없음 → 통신·후킹에서 본 값과 찾은 자리는 서버를 켰을 때만 표시")
    return 0


def _add(args: argparse.Namespace, io: Any) -> int:
    from .cli import CliError, _request

    if args.value not in (None, "-"):
        raise CliError(NOT_ARGUMENT)
    server, keeper = _source(args)
    if keeper is not None and keeper.book.path is None:
        raise CliError(NO_FILE)
    value = _read(args.value == "-")
    value, label = known.checked(known.markable(value) if args.mark else value, args.label)
    if server:
        data = _request(server, "POST", "/api/values", json={"value": value, "label": args.label if args.mark else label, "marked": args.mark}).json()
        row = next(v for v in data["values"] if v["id"] == data["id"])
    else:
        row = _row(keeper.add(value, args.label if args.mark else label, _now(), args.mark))
    if args.value and "??" in value:
        io.warn(LOST)
    if not args.label and not row["secret"] and row["label"] == known.DEFAULT_LABEL:
        io.warn(NO_KIND)
    if args.json:
        io.json(row)
        return 0
    kind = row["label"] if row["label"] != known.MARKED else "종류 없음"
    io.say(f"{'민감 표시' if args.mark else '등록'}: {kind} (번호 {row['id']}) → {'저장소·로그·통신 다시 판정' if server else NOT_RUNNING}")
    return 0


def _mark(args: argparse.Namespace, io: Any) -> int:
    from .cli import CliError, _request

    server, keeper = _source(args)
    if keeper is not None and keeper.book.path is None:
        raise CliError(NO_FILE)
    if server:
        data = _request(server, "POST", "/api/values/marks", json={"path": args.path, "name": args.name, "label": args.label}).json()
        row = next(m for m in data["marks"] if m["id"] == data["id"])
        if not row["count"]:
            io.warn(NOT_THERE)
    else:
        row = _mark_row(keeper.mark(args.path, args.name, args.label, _now()))
    if args.json:
        io.json(row)
        return 0
    found = f", 지금 저장된 값 {row['count']:,}개" if server else ""
    io.say(f"민감 표시: {_plain(row['path'])} 의 {_plain(row['name'])} (번호 {row['id']}{found}) → {'저장소 다시 판정' if server else NOT_RUNNING}")
    return 0


def _remove(args: argparse.Namespace, io: Any) -> int:
    from .cli import CliError, _request

    server, keeper = _source(args)
    removed: list[str] = []
    kept: list[str] = []                                    # 표시만 지우고 등록은 남은 값
    try:
        for number in dict.fromkeys(args.ids):
            if server:
                left = {v["id"] for v in _request(server, "DELETE", f"/api/values/{quote(number, safe='')}").json()["values"]}
            else:
                keeper.remove(number)
                left = {v.id for v in keeper.book.values}
            kept += [number] if number in left else []
            removed.append(number)
    except (known.KnownError, CliError) as e:
        raise CliError(f"{number}: {e}" + (f"\n삭제한 번호: {', '.join(removed)}" if removed else "")) from None
    if args.json:
        io.json({"removed": removed})
    else:
        io.say(f"삭제: {', '.join(removed)} → {'저장소·로그·통신 다시 판정' if server else NOT_RUNNING}")
        if kept:
            io.say(f"민감 표시만 삭제하고 등록은 유지: {', '.join(kept)} → 등록까지 지우려면 같은 번호로 다시 삭제")
    return 0


def _read(piped: bool) -> str:
    """등록할 값. 표준 입력이면 첫 줄만 읽는다."""
    from .cli import CliError
    from .cli_ssh import _has_console

    if not piped:
        if not _has_console():
            raise CliError(NO_INPUT)
        try:
            return getpass.getpass("등록할 값 (화면에 표시하지 않음): ")
        except EOFError:
            raise CliError(NO_INPUT) from None
    raw = getattr(sys.stdin, "buffer", None)
    line = raw.readline() if raw is not None else sys.stdin.readline()
    if isinstance(line, bytes):
        line = _decoded(line)
    if not line.strip():
        raise CliError("표준 입력에 값 없음 → 첫 줄에 등록할 값을 넣어 전달")
    return line.rstrip("\r\n")


def _decoded(raw: bytes) -> str:
    """표준 입력의 한 줄. 잘못 읽은 글자를 등록하면 앱에서 찾을 수 없으므로 읽을 수 없으면 알린다."""
    from .cli import CliError

    for encoding in ("utf-8-sig", sys.stdin.encoding or "utf-8", *(("mbcs",) if sys.platform == "win32" else ())):          # 뒤의 둘은 Windows 콘솔의 코드 페이지
        try:
            return raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    raise CliError(UNREADABLE)


def _row(v: known.Value) -> dict[str, Any]:
    return {"id": v.id, "value": v.value, "label": v.label, "source": v.source, "source_ko": known.SOURCE_KO[v.source], "origin": v.origin, "added": v.added, "secret": v.secret,
            "removable": v.source != known.CONFIG, "marked": v.marked}


def _mark_row(m: known.Mark) -> dict[str, Any]:
    return {"id": m.id, "path": m.path, "name": m.name, "label": m.label, "added": m.added}


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _places(found: dict[str, Any]) -> str:
    items: dict[str, int] = {}                              # 점검 항목마다 한 번. 점검 방법은 --json
    for p in found["places"]:
        items[p["item"]] = items.get(p["item"], 0) + p["count"]
    return "\n".join(f"{item} {n}건" for item, n in items.items()) or "없음"


def _plain(text: str) -> Any:
    """값에 든 대괄호를 화면 꾸미기 표시로 읽지 않게 한다."""
    from rich.text import Text

    from .models import escape_controls

    return Text(escape_controls(text)) if len(text) < 10_000 else Text(text[:10_000])


__all__ = ["add_parser", "cmd_values"]
