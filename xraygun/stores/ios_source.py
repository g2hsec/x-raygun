"""탈옥 iPhone 의 저장소를 SSH 로 읽는다 (등록한 계정, ssh_accounts.py).

읽는 곳: 앱 데이터 폴더, 앱 권한에 적힌 App Group, 앱 확장의 전용 폴더, 기기에 있는 iCloud 사본, 이 앱의 오류 보고서.
- 폴더 이름은 UUID 이므로 폴더마다 있는 관리 정보(MCMMetadataIdentifier)로 찾는다. 앱을 다시 설치하면 바뀌므로 폴더가 없어지면 다시 찾는다
- 목록은 GNU stat, BSD stat, ls 가운데 기기에 있는 것으로 만든다. 크기와 수정 시각이 같은 파일은 다시 읽지 않는다 (service.py)
- 기기에는 쓰지 않는다. 파일을 읽으면 접근 시각이 바뀔 수 있다
- Keychain 값은 파일(keychain-2.db)에서 읽을 수 없다: Secure Enclave 의 키로 암호화되어 있다. 저장해 둔 Keychain 덤프를 함께 보여 준다
모든 메서드는 블로킹이므로 작업 스레드에서 부른다. 접속이 끊기면 SourceError.
"""
from __future__ import annotations

import plistlib
import posixpath
import re
import struct
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .. import ssh_accounts, ssh_session
from ..checks import android_storage as storage
from ..checks.adb import shell_quote as quoted
from ..deviceproxy_ios import SshError
from ..dump.store import DUMP_DIR
from .sources import KEYCHAIN, READ_TIMEOUT, Content, Contents, Issue, SourceError, StoreFile, _content, _size, attach_sides, newest_dump, read_saved

ROOT = ""                                   # 기기 경로 앞에 붙이는 폴더. 시험에서 가짜 기기 폴더로 바꾼다
DATA = "/private/var/mobile/Containers/Data/Application"
PLUGINS = "/private/var/mobile/Containers/Data/PluginKitPlugin"
GROUPS = "/private/var/mobile/Containers/Shared/AppGroup"
BUNDLES = "/private/var/containers/Bundle/Application"
CRASHES = "/private/var/mobile/Library/Logs/CrashReporter"
SYNCED = "/private/var/mobile/Library/SyncedPreferences"
ICLOUD = "/private/var/mobile/Library/Mobile Documents"
METADATA = ".com.apple.mobile_container_manager.metadata.plist"
GROUPS_KEY = "com.apple.security.application-groups"
ICLOUD_KEY = "com.apple.developer.icloud-container-identifiers"
PROTECTION_KEY = "com.apple.developer.default-data-protection"
METADATA_BYTES, INFO_BYTES, HEAD_BYTES, ENTITLEMENT_BYTES = 256 * 1024, 1024 * 1024, 256 * 1024, 512 * 1024
CRASH_FILES = 20                            # 최근 오류 보고서 수
TOOLS = ("find", "stat", "ls", "head", "dd", "cat", "grep")
JAILBREAK_KO = {"rootless": "rootless (/var/jb)", "roothide": "RootHide", "rootful": "rootful", "unknown": "종류 확인 실패"}

NOT_INSTALLED = "기기에서 앱을 찾지 못함 ({package}) → 번들 ID 확인, 앱을 설치하고 한 번 실행한 뒤 다시 읽기"
NEVER_RUN = "앱은 설치되어 있으나 데이터 폴더 없음 ({package}) → 앱을 한 번 실행한 뒤 다시 읽기"
NO_CONTAINERS = "앱 데이터 폴더 목록을 읽지 못함 ({user} 계정) → root 계정으로 등록하거나 탈옥 상태 확인"
NO_ACCOUNT = "프로젝트 설정 target.ssh 의 계정이 이 PC 에 없음: {name} → xraygun ssh add {name} 으로 등록하거나 xraygun ssh list 의 이름으로 변경"
HINT = "탈옥 기기의 SSH 계정을 등록하면 덤프를 저장하지 않아도 기기에서 바로 읽고 실시간으로 확인 → xraygun ssh add"
HINT_CHOOSE = "등록된 SSH 계정이 {count}개이고 사용할 계정이 정해지지 않음 → 프로젝트 설정 target.ssh 에 이름 입력"
KEYCHAIN_DUMP = "SSH 로는 Keychain 값을 읽을 수 없음, 덤프 탭에서 Keychain 저장 후 다시 읽기"
BY_NAME = "앱 권한을 읽지 못해 이름에 번들 ID 가 들어 있는 App Group 만 찾음"

# 이름이 아니라 관리 정보로 폴더를 찾는다. 앱이 수백 개일 수 있어 grep 으로 먼저 거르고, 맞는지는 PC 에서 plist 를 해석해 정한다
_FIND_PRELUDE = (
    'xgm(){ if command -v grep >/dev/null 2>&1; then grep -lF -e "$3" "$2"/*/' + METADATA + ' 2>/dev/null | while IFS= read -r f; do echo "$k $1 $f"; done; '
    'else for f in "$2"/*/' + METADATA + '; do case "$(cat "$f" 2>/dev/null)" in *"$3"*) echo "$k $1 $f";; esac; done; fi; }; '
    'xge(){ t=$1; shift; for f in "$@"; do if [ -e "$f" ]; then echo "$k $t $f"; fi; done; }; ')
_LIST_PRELUDE = (
    'xgl(){ echo "$k-ROOT $1"; case $xs in '
    'gnu) find "$1" -type f -exec stat -c "$k-F|%s|%Y|%y|%A|%n" {} + 2>&1;; '
    'bsd) find "$1" -type f -exec stat -f "$k-F|%z|%m|%Fm|%Sp|%N" {} + 2>&1;; '
    '*) ls -la${xt}R "$1" 2>&1;; esac; }; '
    'xs=ls; if command -v find >/dev/null 2>&1; then if stat -c %s / >/dev/null 2>&1; then xs=gnu; elif stat -f %z / >/dev/null 2>&1; then xs=bsd; fi; fi; '
    'xt=; if [ $xs = ls ] && ls -laT / >/dev/null 2>&1; then xt=T; fi; ')
# BSD·busybox 의 ls -la: 시각은 `Dec 29 10:11`, `Dec 29 2025`, -T 를 쓰면 `Dec 29 10:11:12 2026`
_LS_LINE = re.compile(r"([-dlcbpsw][rwxsStT-]{9})[@+.]?\s+\d+\s+\S+\s+\S+\s+(\d+)\s+(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
                      r"(?:(?P<clock>\d{1,2}:\d\d(?::\d\d)?)(?:\s+(?P<year>\d{4}))?|(?P<old>\d{4}))\s(?P<name>.+)")
_MONTHS = {name: n for n, name in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


def chosen_account(target: Any) -> ssh_accounts.Account | None:
    """이 프로젝트가 쓰는 계정: target.ssh 의 이름, 없으면 하나뿐인 등록 계정. target.ssh 가 false 이면 쓰지 않는다."""
    wanted = (getattr(target, "extra", None) or {}).get("ssh")
    if wanted is False:
        return None
    try:
        if wanted not in (None, ""):
            account = ssh_accounts.find(str(wanted))
            if account is None:
                raise SourceError(NO_ACCOUNT.format(name=storage.shown_name(str(wanted))[:40]))
            return account
        registered = ssh_accounts.accounts()
    except ssh_accounts.AccountError as e:
        raise SourceError(str(e)) from None
    return registered[0] if len(registered) == 1 else None


def hint(target: Any) -> str:
    """덤프를 읽을 때 함께 보이는 안내."""
    try:
        count = len(ssh_accounts.accounts())
    except ssh_accounts.AccountError as e:
        return str(e)
    return "" if (getattr(target, "extra", None) or {}).get("ssh") is False else HINT_CHOOSE.format(count=count) if count > 1 else HINT


@dataclass
class Place:
    """읽을 폴더나 파일 하나. prefix 는 화면 경로의 앞부분."""
    path: str
    prefix: str = ""


@dataclass
class App:
    """기기에서 찾은 앱의 위치."""
    container: str = ""
    bundle: str = ""                                            # .app 폴더
    places: list[Place] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)             # 찾은 App Group 의 이름
    entitlements: dict[str, Any] = field(default_factory=dict)
    notes: dict[str, str] = field(default_factory=dict)
    protection: str = ""                                        # 앱이 정한 기본 보호 등급


class SshSource:
    """SSH 로 접속한 iPhone 의 앱 하나."""

    kind = "device"
    dump: str | None = None
    hint = ""

    def __init__(self, account: ssh_accounts.Account, evidence_dir: str | Path, package: str, *, retry: bool = True) -> None:
        self.account, self.package = account, package
        self.base = Path(evidence_dir) / DUMP_DIR
        self.label = f"기기에서 읽음, SSH {account.name}({account.user})"
        self.shell = ssh_session.session(account)
        if retry:
            self.shell.retry_now()
        self.app: App | None = None

    # --- service 와 점검이 쓰는 함수
    def check(self) -> None:
        self._run(":")

    def contents(self, everything: bool = True) -> Contents:
        """everything 이 거짓이면(변경 확인) 지난번에 찾은 폴더를 그대로 쓴다."""
        if everything or self.app is None:
            self.app = self._locate()
        listing = self._list(self.app)
        if self.app.container in listing.absent:                # 앱을 다시 설치하면 폴더 이름이 바뀐다
            self.app = self._locate()
            listing = self._list(self.app)
        out = Contents(problems=list(listing.problems), now=listing.now, notes=dict(self.app.notes))
        out.files = attach_sides(StoreFile(f.name, f.size, f.epoch, f.stamp or None, ("ssh", f.path)) for f in listing.files)
        keychain = newest_dump(self.base, "keychain", self.package, "ios")
        if keychain is not None:
            saved = keychain[0] / KEYCHAIN
            out.files.append(StoreFile(KEYCHAIN, _size(saved), 0, keychain[0].name, ("dump", saved), "kc"))
            out.notes["kc"] = f"SSH 가 아니라 저장해 둔 덤프의 내용 ({keychain[0].name})"
        else:
            out.issues["kc"] = Issue(KEYCHAIN_DUMP, "ios-keychain-auth")
        return out

    def read(self, files: list[StoreFile]) -> list[Content]:
        """묶음 하나를 한 번의 명령으로 읽는다. DB 와 -wal 이 같은 시점의 내용이 되게 한다."""
        parts = [(i, suffix, f) for i, main in enumerate(files) for suffix, f in [("", main), *main.sides.items()] if suffix != "-shm"]
        got = {(i, suffix): answer for (i, suffix, _), answer in zip(parts, self.raw([(f, f.limit + 1) for _, _, f in parts]))}
        return [_content(f, lambda s, i=i: got[i, s]) for i, f in enumerate(files)]

    def raw(self, items: list[tuple[StoreFile, int]], timeout: float = READ_TIMEOUT) -> list[tuple[bytes | None, str]]:
        """[(파일, 상한)] → [(내용 또는 None, 실패 사유)]. Keychain 덤프는 PC 의 파일이다."""
        remote = iter(self.fetch([(f.place[1], limit) for f, limit in items if f.place[0] == "ssh"], timeout))
        return [next(remote) if f.place[0] == "ssh" else read_saved(f.place[1], limit) for f, limit in items]

    def fetch(self, items: list[tuple[str, int]], timeout: float = READ_TIMEOUT) -> list[tuple[bytes | None, str]]:
        """[(기기 경로, 상한)] → [(내용 또는 None, 실패 사유)]."""
        if not items:
            return []
        marker = storage.new_marker()
        return storage.parse_stream(self._run(storage.read_script(marker, items), timeout), marker, [limit for _, limit in items])

    def _run(self, script: str, timeout: float = ssh_session.COMMAND_SECONDS) -> bytes:
        try:
            return self.shell.run(script, timeout=timeout)
        except SshError as e:
            raise SourceError(str(e)) from e

    # --- 앱의 폴더 찾기
    def _candidates(self, *searches: tuple[str, str, str]) -> dict[str, list[str]]:
        """[(이름표, 폴더, 찾을 글)] → 이름표마다 관리 정보 파일의 경로."""
        marker = storage.new_marker()
        calls = "; ".join(f"xgm {tag} {quoted(ROOT + folder)} {quoted(text)}" for tag, folder, text in searches)
        return self._found(marker, _FIND_PRELUDE + calls, [tag for tag, _, _ in searches])

    def _found(self, marker: str, body: str, tags: Iterable[str]) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {tag: [] for tag in tags}
        for line in self._run(f"k={marker}; {body}").decode("utf-8", "surrogateescape").splitlines():
            if line.startswith(marker + " "):
                tag, _, path = line[len(marker) + 1:].partition(" ")
                out.setdefault(tag, []).append(path)
        return out

    def _identified(self, paths: list[str]) -> list[tuple[str, str, dict[str, Any]]]:
        """관리 정보 파일들 → (폴더, 식별자, 내용)."""
        out = []
        for path, (data, _) in zip(paths, self.fetch([(p, METADATA_BYTES) for p in paths])):
            info = _plist(data)
            if isinstance(identifier := info.get("MCMMetadataIdentifier"), str):
                out.append((posixpath.dirname(path), identifier, info))
        return out

    def _locate(self) -> App:
        found = self._candidates(("data", DATA, self.package), ("plugin", PLUGINS, self.package), ("bundle", BUNDLES, self.package))
        app, info = App(), {}
        for folder, identifier, metadata in self._identified(found["data"]):
            if identifier == self.package:
                app.container, info = folder, metadata
        app.container = app.container or self._by_preferences(app)
        bundle = next((folder for folder, identifier, _ in self._identified(found["bundle"]) if identifier == self.package), "")
        if not app.container:
            if not self._readable(DATA):
                raise SourceError(NO_CONTAINERS.format(user=self.account.user))
            raise SourceError((NEVER_RUN if bundle else NOT_INSTALLED).format(package=self.package))
        program = self._program(app, bundle) if bundle else ""
        app.entitlements = _entitlements_in(info) or (self._signed(f"{app.bundle}/{program}") if program else {})
        app.protection = str(app.entitlements.get(PROTECTION_KEY) or "")
        app.places = [Place(app.container)]
        app.places += [Place(folder, f"plugin/{identifier}/") for folder, identifier, _ in self._identified(found["plugin"]) if identifier.startswith(self.package + ".")]
        self._shared(app)
        self._outside(app, program)
        return app

    def _by_preferences(self, app: App) -> str:
        """관리 정보를 읽을 수 없는 계정이면 설정 파일의 이름으로 찾는다."""
        marker = storage.new_marker()
        name = f"/Library/Preferences/{self.package}.plist"
        found = self._found(marker, f"{_FIND_PRELUDE}xge data {quoted(ROOT + DATA)}/*{quoted(name)}", ["data"])["data"]
        if len(found) != 1:
            return ""
        app.notes["ud"] = "앱 폴더의 관리 정보를 읽지 못해 설정 파일 이름으로 폴더를 찾음"
        return found[0][:-len(name)]

    def _readable(self, folder: str) -> bool:
        return self._run(f"ls {quoted(ROOT + folder)} >/dev/null 2>&1 && echo yes").strip() == b"yes"

    def _program(self, app: App, folder: str) -> str:
        """앱 실행 파일의 이름. .app 폴더의 위치도 정한다."""
        marker = storage.new_marker()
        for path in self._found(marker, f"{_FIND_PRELUDE}xge app {quoted(folder)}/*.app/Info.plist", ["app"])["app"]:
            info = _plist(self.fetch([(path, INFO_BYTES)])[0][0])
            if info.get("CFBundleIdentifier") == self.package:
                app.bundle = posixpath.dirname(path)
                name = info.get("CFBundleExecutable")
                return name if isinstance(name, str) and name and "/" not in name else ""
        return ""

    def _signed(self, program: str) -> dict[str, Any]:
        """실행 파일의 코드 서명에 적힌 앱 권한. 수백 MB 일 수 있어 머리와 서명 부분만 읽는다."""
        def part(offset: int, size: int) -> bytes:
            first = offset // 4096
            count = (offset + size + 4095) // 4096 - first
            return self._run(f"dd if={quoted(program)} bs=4096 skip={first} count={count} 2>/dev/null")[offset - first * 4096:][:size]

        return entitlements_of(part) or {}

    def _shared(self, app: App) -> None:
        """앱이 쓰는 App Group 의 폴더."""
        wanted = [g for g in app.entitlements.get(GROUPS_KEY) or [] if isinstance(g, str)]
        searches = [(f"g{n}", GROUPS, group) for n, group in enumerate(wanted)] if app.entitlements else [("g0", GROUPS, self.package)]
        if not searches:
            return
        paths = list(dict.fromkeys(path for found in self._candidates(*searches).values() for path in found))
        for folder, identifier, _ in self._identified(paths):
            if identifier in wanted if app.entitlements else self.package in identifier:
                app.groups.append(identifier)
                app.places.append(Place(folder, f"group/{identifier}/"))
        if not app.entitlements:
            app.notes["ag"] = BY_NAME
        elif missing := [g for g in wanted if g not in app.groups]:
            app.notes["ag"] = f"기기에 폴더가 없는 App Group: {', '.join(missing)[:200]}"

    def _outside(self, app: App, program: str) -> None:
        """앱 폴더 밖에 있는 이 앱의 파일: 기기에 있는 iCloud 사본, 오류 보고서."""
        clouds = [c.replace(".", "~") for c in app.entitlements.get(ICLOUD_KEY) or [] if isinstance(c, str)]
        calls = [f"xge ic {quoted(ROOT + SYNCED)}/*{quoted(self.package)}*.plist"] + [f"xge ic {quoted(f'{ROOT}{ICLOUD}/{c}')}" for c in clouds]
        if program:
            calls.append(f"ls -t {quoted(ROOT + CRASHES)} 2>/dev/null | while IFS= read -r f; do case \"$f\" in {quoted(program)}[-_.]*) echo \"$k sl \"{quoted(ROOT + CRASHES)}/\"$f\";; esac; done")
        found = self._found(storage.new_marker(), _FIND_PRELUDE + "; ".join(calls), ["ic", "sl"])
        for path in found["ic"]:
            app.places.append(Place(path, path[len(ROOT + "/private/var/"):] + ("" if path.endswith(".plist") else "/")))
        for path in found["sl"][:CRASH_FILES]:
            app.places.append(Place(path, f"CrashReporter/{posixpath.basename(path)}"))

    # --- 목록
    def _list(self, app: App) -> storage.Listing:
        marker = storage.new_marker()
        roots = {place.path: place.prefix for place in app.places}

        def label(path: str) -> str:
            root = max((r for r in roots if path == r or path.startswith(r + "/")), key=len, default="")
            return storage.shown_name(roots.get(root, "") + path[len(root) + 1:] if root else path)

        calls = "".join(f"xgl {quoted(path)}; " for path in roots)
        text = self._run(f"k={marker}; {_LIST_PRELUDE}echo \"$k-NOW $(date +%s)\"; echo \"$k-ZONE $(date +%z)\"; {calls}echo $k-END", READ_TIMEOUT).decode("utf-8", "surrogateescape")
        return storage.parse_listing(listing_lines(text, marker), label, marker)


def listing_lines(text: str, marker: str) -> str:
    """ls -laR 의 줄을 stat 의 줄과 같은 형식으로 바꾼다. stat 을 쓴 목록은 ZONE 줄만 뺀다."""
    zone = re.search(rf"^{marker}-ZONE ([+-])(\d\d)(\d\d)$", text, re.M)
    text = re.sub(rf"^{marker}-ZONE .*\n", "", text, flags=re.M)
    if f"{marker}-F|" in text:
        return text
    offset = timedelta(hours=int(zone[2]), minutes=int(zone[3])) * (1 if zone[1] == "+" else -1) if zone else None
    now = re.search(rf"^{marker}-NOW (\d+)$", text, re.M)
    out, root, folder = [], "", ""
    for line in text.splitlines():
        if line.startswith(marker + "-ROOT "):
            root = folder = line[len(marker) + 6:]
        elif m := _LS_LINE.fullmatch(line):
            if m[1][0] == "-":
                name = root if m["name"] == root else f"{folder}/{m['name']}"      # 파일 하나를 지정하면 전체 경로가 나온다
                stamp = " ".join(filter(None, (m["month"], m["day"], m["clock"], m["year"], m["old"])))
                epoch, at = _epoch(m, offset, int(now[1]) if now else 0), int(now[1]) if now else 0
                if (m["clock"] or "").count(":") == 1 and at - epoch < 120:       # 분까지만 보이는 목록: 방금 바뀐 파일은 확인할 때마다 다시 읽는다
                    stamp += f" ({at})"
                out.append(f"{marker}-F|{m[2]}|{epoch}|{stamp}|{m[1]}|{name}")
            continue
        elif re.fullmatch(r"total \d+", line):
            continue
        elif line.endswith(":") and (line[:-1] == root or line.startswith(root + "/")):
            folder = line[:-1]
            continue
        out.append(line)
    return "\n".join(out) + "\n"


def _epoch(m: re.Match[str], offset: timedelta | None, now: int) -> int:
    """ls 가 적은 시각 (기기의 시간대). 연도가 없는 시각은 최근 여섯 달이므로 올해나 작년이다. 알 수 없으면 0."""
    if offset is None or not now or m["month"] not in _MONTHS:
        return 0
    zone, clock = timezone(offset), [int(x) for x in (m["clock"] or "0:0").split(":")]
    today = datetime.fromtimestamp(now, zone)
    try:
        year = int(m["year"] or m["old"] or today.year)
        at = datetime(year, _MONTHS[m["month"]], int(m["day"]), *clock, tzinfo=zone)
        if not (m["year"] or m["old"]) and at > today + timedelta(days=1):
            at = at.replace(year=year - 1)
    except ValueError:                                          # 2월 29일을 다른 해로 옮긴 경우
        return 0
    return int(at.timestamp())


def _plist(data: bytes | None) -> dict[str, Any]:
    try:
        value = plistlib.loads(data or b"")
    except Exception:  # noqa: BLE001 - plistlib 는 손상된 입력에 여러 종류의 예외를 낸다
        return {}
    return value if isinstance(value, dict) else {}


def _entitlements_in(node: Any, depth: int = 0) -> dict[str, Any]:
    """관리 정보에 함께 적힌 앱 권한 (iOS 판에 따라 없을 수 있음)."""
    if not isinstance(node, dict) or depth > 5:
        return {}
    if "application-identifier" in node or GROUPS_KEY in node:
        return node
    return next((found for value in node.values() if (found := _entitlements_in(value, depth + 1))), {})


def entitlements_of(part: Callable[[int, int], bytes]) -> dict[str, Any] | None:
    """Mach-O 의 코드 서명에서 앱 권한을 읽는다. part(위치, 크기)는 파일의 일부를 돌려주는 함수."""
    from ..checks.ios_static import (CSMAGIC_EMBEDDED_ENTITLEMENTS, CSMAGIC_EMBEDDED_SIGNATURE, CSSLOT_ENTITLEMENTS, FAT_MAGIC, FAT_MAGIC_64, MachoError, _plist_from_bytes,
                                     parse_macho)

    head, starts = part(0, HEAD_BYTES), [0]
    try:
        magic, count = struct.unpack_from(">II", head)
        if magic in (FAT_MAGIC, FAT_MAGIC_64):                  # 여러 CPU 용 묶음: 조각마다 서명이 있고 권한은 같다
            entry, step = (">iIIII", 20) if magic == FAT_MAGIC else (">iIQQII", 32)
            starts = [struct.unpack_from(entry, head, 8 + n * step)[2] for n in range(min(count, 8))]
        for start in reversed(starts):                          # arm64 조각은 뒤에 놓인다
            piece = part(start, HEAD_BYTES) if start else head
            try:
                arch = parse_macho(piece)[0]
            except MachoError:
                continue
            if not arch.cs_size:
                continue
            base = start + arch.cs_offset
            table = part(base, 4096)
            magic, _, slots = struct.unpack_from(">III", table)
            if magic != CSMAGIC_EMBEDDED_SIGNATURE:
                continue
            for n in range(min(slots, 64)):
                kind, at = struct.unpack_from(">II", table, 12 + n * 8)
                if kind == CSSLOT_ENTITLEMENTS:
                    blob = part(base + at, ENTITLEMENT_BYTES)
                    magic, size = struct.unpack_from(">II", blob)
                    if magic == CSMAGIC_EMBEDDED_ENTITLEMENTS and 8 <= size <= len(blob):
                        return _plist_from_bytes(blob[8:size])
    except struct.error:
        pass
    return None


# ---------------------------------------------------------------------------- 접속 확인

def check_account(account: ssh_accounts.Account, package: str = "", evidence_dir: str | Path = ".") -> dict[str, Any]:
    """접속해서 계정 권한, 탈옥 종류, 쓸 수 있는 명령, 앱 폴더를 확인한다 (xraygun ssh test, POST /api/ssh/{name}/test). 접속 실패는 SshError."""
    shell = ssh_session.session(account)
    shell.retry_now()
    marks = " ".join(quoted(ROOT + p) for p in ("/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app", "/Library/dpkg/status", "/var/lib/dpkg/status",
                                                "/.installed_palera1n", "/usr/lib/libjailbreak.dylib"))
    answer = shell.run(
        'echo "uid $(id -u 2>/dev/null)"; echo "user $(id -un 2>/dev/null)"; '
        f"if [ -d {quoted(ROOT + '/var/jb/usr')} ]; then echo jailbreak rootless; fi; "
        f"for f in {quoted(ROOT + '/var/containers/Bundle/Application')}/.jbroot-*; do if [ -d \"$f\" ]; then echo jailbreak roothide; fi; done; "
        f"for f in {marks}; do if [ -e \"$f\" ]; then echo jailbreak rootful; fi; done; "
        f"for t in {' '.join(TOOLS)}; do if command -v $t >/dev/null 2>&1; then echo tool $t; fi; done; "
        "if stat -c %s / >/dev/null 2>&1; then echo stat GNU; elif stat -f %z / >/dev/null 2>&1; then echo stat BSD; fi").decode("utf-8", "replace")
    seen: dict[str, list[str]] = {}
    for line in answer.splitlines():
        word, _, rest = line.partition(" ")
        if rest.strip():
            seen.setdefault(word, []).append(rest.strip())
    uid = next(iter(seen.get("uid", [])), "")
    kinds, tools = seen.get("jailbreak", []), seen.get("tool", [])
    jailbreak = next((k for k in ("roothide", "rootless", "rootful") if k in kinds), "unknown")
    version = _plist(shell.run(f"cat {quoted(ROOT + '/System/Library/CoreServices/SystemVersion.plist')} 2>/dev/null", limit=METADATA_BYTES))
    result: dict[str, Any] = {"name": account.name, "address": account.address, "uid": int(uid) if uid.isdigit() else None, "user": next(iter(seen.get("user", [])), account.user),
                              "ios": str(version.get("ProductVersion") or ""), "jailbreak": jailbreak, "jailbreak_label": JAILBREAK_KO[jailbreak], "tools": tools,
                              "missing": [t for t in TOOLS if t not in tools], "stat": next(iter(seen.get("stat", [])), ""), "server": account.server, "app": None}
    if package:
        app: dict[str, Any] = {"package": package, "found": False, "container": "", "groups": [], "reason": ""}
        try:
            place = SshSource(account, evidence_dir, package)._locate()
            app |= {"found": True, "container": place.container[len(ROOT):], "groups": place.groups, "reason": ", ".join(place.notes.values())}
        except SourceError as e:
            if isinstance(e.__cause__, SshError):               # 확인하는 도중에 끊김
                raise e.__cause__ from None
            app["reason"] = str(e)
        result["app"] = app
    return result
