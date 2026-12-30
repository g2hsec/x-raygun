"""xraygun devices: 연결된 기기의 상태 표와 조치, 점검할 기기 선택(--use). 확인은 xraygun.devices 가 한다."""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import shutil
from pathlib import Path
from typing import Any

import yaml

from .config import DEFAULT_PROJECT_FILE

NO_FILE = "--use 는 프로젝트 설정 파일(-p FILE 또는 현재 폴더의 xraygun.yaml)이 있을 때만 사용 가능 → xraygun init 으로 생성"
_VALUE = re.compile(r"""(?P<head>(?P<indent>[ ]+)(?P<key>[\w-]+):)(?P<value>[ ]*(?:"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^#\s][^#]*?)?)(?P<space>[ ]*)(?P<note>#.*)?""")


def add_parser(sub: Any, add_project_options: Any) -> None:
    sp = sub.add_parser("devices", help="연결된 Android·iOS 기기와 점검 준비 상태 (루트·탈옥, 대상 앱, frida-server), --use 로 점검할 기기 선택")
    add_project_options(sp)
    sp.add_argument("--use", metavar="ID", help="이 기기를 점검 대상으로 설정 (설정 파일의 target.device 갱신, 주석 유지)")
    sp.add_argument("--json", action="store_true", help="JSON 출력")


def cmd_devices(args: argparse.Namespace, io: Any) -> int:
    from . import devices
    from .cli import CliError, _load_cfg

    explicit = bool(getattr(args, "project", None) or getattr(args, "demo", None))
    cfg = None
    if explicit or Path(DEFAULT_PROJECT_FILE).exists():
        try:
            cfg = _load_cfg(args)
        except CliError as e:                   # 기본 파일의 오류로 기기 확인까지 막지는 않는다
            if explicit or args.use is not None:
                raise
            io.warn(f"점검 대상 표시 생략: {e}")
    if args.use is not None:
        if cfg is None or cfg.path is None:     # 시뮬레이션(--demo)은 설정 파일이 없다
            raise CliError(NO_FILE)
        return _use(cfg.path, cfg.target, args.use, io, bool(args.json))
    found = devices.scan(cfg.target if cfg else None)
    if args.json:
        io.json(found)
    else:
        show(found, io, getattr(args, "project", None))
    return 0 if found["devices"] else 1


def _use(path: Path, target: Any, wanted: str, io: Any, as_json: bool) -> int:
    from . import devices
    from .cli import CliError
    from .usbmux import same_udid

    found = devices.scan(dataclasses.replace(target, device=wanted))
    row = next((r for r in found["devices"] if r["id"] == wanted or (r["platform"] == "ios" and same_udid(r["id"], wanted))), None)
    if row is None:
        listed = ", ".join(r["id"] for r in found["devices"]) or "없음"
        raise CliError(f"연결되지 않은 기기: {wanted or '빈 값'} (연결된 기기: {listed}) → xraygun devices 로 ID 확인")
    if row["platform"] != target.platform:
        raise CliError(f"{devices.PLATFORM_NAME[row['platform']]} 기기를 {devices.PLATFORM_NAME[target.platform]} 프로젝트의 점검 대상으로 쓸 수 없음 → target.platform 이 {row['platform']} 인 설정 파일 지정")
    kept = write_device(path, row["id"])
    if as_json:
        io.json({"device": row, "file": str(path), "comments_kept": kept})
        return 0
    io.say(f"설정 파일 갱신: {path} (target.device: {row['id']}){'' if kept else ' - YAML 재직렬화로 주석은 유지되지 않음'}", soft_wrap=True)
    io.say(f"점검 대상: {devices.summary(row)}", soft_wrap=True)
    for line in _actions(row):
        io.say(f"  {line}", soft_wrap=True)
    io.say("실행 중인 서버는 다시 시작해야 적용 (xraygun serve)")
    return 0


def show(found: dict[str, Any], io: Any, project: str | None = None) -> None:
    from rich.text import Text

    from . import devices
    from .cli import _table

    rows = found["devices"]
    if rows:
        ios_only = all(r["platform"] == "ios" for r in rows)
        table = _table(f"연결된 기기 {len(rows)}대{' (시뮬레이션)' if found['simulated'] else ''}", "기기", "연결", "상태", "운영체제", "탈옥" if ios_only else "루트·탈옥", "대상 앱", "frida-server")
        for r in rows:
            tone = "" if r["state"] == "ready" else "bold"
            table.add_row("\n".join(t for t in (r["name"] or r["model"] or "이름 확인 안 됨", r["id"], "점검 대상" if r["selected"] else "") if t), r["connection"],
                          Text(devices.STATE_KO[r["state"]], style=tone), "\n".join(t for t in (r["os"], r["abi"]) if t) or "-", *(t.replace(", ", "\n") for t in (devices.root_label(r), _app_text(r["app"]), r["frida"]["text"])))
        io.table(table)
    if found["project"]:
        chosen = next((r for r in rows if r["selected"]), None)
        io.say(f"점검 대상: {chosen['name'] or chosen['id']} ({chosen['id']}) - {chosen['why']}" if chosen else f"점검 대상 미정: {found['choice']}", soft_wrap=True)
    elif rows:
        io.say(found["choice"])
    lines = [p["message"] for p in found["problems"]] + found["hints"]
    lines += [f"{r['name'] or r['id']}: {line}" for r in rows for line in _actions(r)]
    if found["project"] and not found["selected"]:                              # 표에서는 긴 ID 가 접히므로 그대로 붙여 넣을 명령을 적는다
        file = f' -p "{project}"' if project and " " in project else f" -p {project}" if project else ""
        lines += [f"{r['name'] or r['id']} 선택: xraygun devices --use {r['id']}{file}" for r in rows if r["platform"] == found["project"]["platform"]]
    if lines:
        io.say("조치", style="bold")
        for line in lines:
            io.say(f"  {line}", soft_wrap=True)


def _actions(row: dict[str, Any]) -> list[str]:
    return ([row["message"]] if row["message"] else []) + row["actions"]


def _app_text(app: dict[str, Any] | None) -> str:
    if app is None:
        return "-"
    if app["installed"] is None:
        return "확인 안 됨"
    if not app["installed"]:
        return "미설치"
    return ", ".join(t for t in (app["version"] or "설치됨", {True: "실행 중", False: "실행 안 됨"}.get(app["running"], "")) if t)


# ---------------------------------------------------------------- 설정 파일

def quoted(value: str) -> str:
    """YAML 이 숫자나 참·거짓으로 읽을 수 있는 값(0 으로 시작하는 시리얼 등)은 따옴표로 감싼다."""
    plain = re.fullmatch(r"[A-Za-z][\w.\-]*", value) and yaml.safe_load(value) == value
    return value if plain else '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def write_device(path: Path, device: str) -> bool:
    return write_target(path, {"device": device})


def write_target(path: Path, values: dict[str, Any]) -> bool:
    """설정 파일의 target 아래에서 그 값의 줄만 바꾼다(extra 는 있던 값과 합침). 주석을 지켰으면 True, 그 줄을 찾지 못하는 표기({ } 한 줄 등)라 전체를
    다시 썼으면 False."""
    from .cli import CliError, update_project_target
    from .savefile import reason

    try:
        text = path.read_bytes().decode("utf-8")
        before = yaml.safe_load(text)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        raise CliError(f"설정 파일 읽기 실패: {path}: {e}") from e
    old = before.get("target") if isinstance(before, dict) else None
    wanted, changed = dict(values), text
    if isinstance(old, dict) and isinstance(values.get("extra"), dict):
        wanted["extra"] = {**(old["extra"] if isinstance(old.get("extra"), dict) else {}), **values["extra"]}
    for key, value in wanted.items():
        changed = changed and replace_value(changed, key, value)
    if isinstance(old, dict) and changed:
        try:
            after = yaml.safe_load(changed)
        except yaml.YAMLError:
            after = None
        if after == {**before, "target": {**old, **wanted}}:                                   # 다른 값이 하나라도 달라지면 쓰지 않는다
            try:
                _replace_file(path, changed.encode("utf-8"))
            except OSError as e:
                raise CliError(f"설정 파일 쓰기 실패: {path}: {reason(e, path)} → 파일을 연 프로그램을 닫고 쓰기 권한 확인") from e
            return True
    update_project_target(path, values)
    return False


def _replace_file(path: Path, data: bytes) -> None:
    """옆에 다 쓴 뒤에 바꾼다: 쓰다가 멈춰도 설정 파일이 잘리지 않는다."""
    with open(path, "ab"):                      # 읽기 전용이거나 다른 프로그램이 잠근 파일은 여기서 멈춘다 (os.replace 는 읽기 전용 파일도 바꾼다)
        pass
    temporary = path.with_name(f".{path.name}.tmp")
    try:
        temporary.write_bytes(data)
        shutil.copymode(path, temporary)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def replace_value(text: str, key: str, value: Any) -> str | None:
    """target: 아래의 그 키의 값을 바꾼 글. 키가 없으면 target: 다음 줄에 넣는다. 그 줄만 바꿀 수 없는 표기이면 None."""
    lines = text.splitlines(keepends=True)
    start = next((n for n, line in enumerate(lines) if re.match(r"\ufeff?target:\s*(#.*)?$", line.rstrip("\r\n"))), None)
    return "".join(lines) if start is not None and _set_value(lines, start, key, value) else None


def _set_value(lines: list[str], top: int, key: str, value: Any) -> bool:
    """lines[top] 의 키 아래 블록에서 키 하나의 값을 바꾼다. 여러 줄로 적은 매핑은 달라진 자식만 바꿔 나머지 줄과 주석을 지킨다."""
    end = _block_end(lines, top)
    keys = [n for n in range(top + 1, end) if re.match(r" +[^\s#]", lines[n])]
    if not keys:
        return False
    indent = re.match(r" +", lines[keys[0]])[0]                                                # type: ignore[index]
    for n in keys:
        body = lines[n].rstrip("\r\n")
        m = _VALUE.fullmatch(body)
        if not m or m["indent"] != indent or m["key"] != key:
            continue
        below = lines[n + 1:_block_end(lines, n)] if not m["value"].strip() else []
        if any(line.strip() and not line.lstrip().startswith("#") for line in below):          # 값을 다음 줄부터 적은 표기
            try:
                old = yaml.safe_load("".join(below))
            except yaml.YAMLError:
                return False
            if isinstance(old, dict) and isinstance(value, dict):
                return all(_set_value(lines, n, k, v) for k, v in value.items() if k not in old or old[k] != v)
            if any("#" in line for line in below):                                             # 지울 줄에 주석이 있음
                return False
            del lines[n + 1:n + 1 + len(below)]
        head = f"{m['head']} {_written(value)}"
        if m["note"]:
            head = head.ljust(max(m.start("note"), len(head) + 2)) + m["note"]                 # 주석은 있던 자리에 둔다
        lines[n] = head + lines[n][len(body):]
        return True
    newline = "\r\n" if lines[top].endswith("\r\n") else "\n"
    lines.insert(top + 1, f"{indent}{key}: {_written(value)}{newline}")
    return True


def _block_end(lines: list[str], top: int) -> int:
    """lines[top] 의 키에 딸린 줄의 끝. 더 들여쓴 줄과 같은 깊이의 목록(- )이 값이고, 끝에 남는 빈 줄과 주석은 다음 키의 것으로 본다."""
    depth = len(re.match(r"\ufeff? *", lines[top])[0].lstrip("\ufeff"))                        # type: ignore[index]
    end = top + 1
    for n in range(top + 1, len(lines)):
        body = lines[n].strip()
        if not body or body.startswith("#"):
            continue
        inner = len(lines[n]) - len(lines[n].lstrip(" "))
        if inner <= depth and not (inner == depth and body.startswith("- ")):
            break
        end = n + 1
    return end


def _written(value: Any) -> str:
    if isinstance(value, str):
        return quoted(value)
    if isinstance(value, (dict, list)):
        return yaml.safe_dump(value, default_flow_style=True, allow_unicode=True, sort_keys=False, width=float("inf")).strip()
    return json.dumps(value, ensure_ascii=False)
