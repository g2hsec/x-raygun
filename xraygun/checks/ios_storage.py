"""iOS 앱이 저장한 파일과 Keychain 덤프의 판정 (ios.storage_scan).

읽는 곳은 저장소 화면과 같다: SSH 계정을 등록한 탈옥 기기, 없거나 접속할 수 없으면 저장해 둔 덤프, 시뮬레이션 (stores/sources.py 의 open_source).
판정기와 기준은 Android 와 같은 checks.android_storage 를 쓰고, 여기서는 iOS 에만 있는 형식(plist, NSKeyedArchiver, Cookies.binarycookies, NSURLCache 의 BLOB)을 푼다.
- 읽지 못했거나 해석하지 못한 파일이 있거나, 로그인한 뒤의 자료인지 알 수 없으면 양호로 판정하지 않는다
- 파일 보호 클래스는 파일 도구로 읽을 수 없고 Frida 로 저장한 덤프에만 있다. Keychain 값도 덤프에만 있다
"""
from __future__ import annotations

import base64
import json
import plistlib
import re
import sqlite3
import time
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import replace
from datetime import datetime
from types import SimpleNamespace
from typing import Any

from .. import known
from . import android_storage as storage
from .adb import _safe
from .android_storage import excerpt
from .base import RULES_VERSION, CheckContext, CheckResult, errored, failed, register, review, skipped, supported

VERSION = 2                                 # 이 파일의 판정 규칙이나 증적 문구가 바뀌면 올린다 (이전 판정 재사용 방지)
SECONDS = 150                               # 1회 실행에서 읽고 판정하는 시간
CHECKS = ("files", "keychain", "protection")
NONE, FIRST_AUTH = "NSFileProtectionNone", "NSFileProtectionCompleteUntilFirstUserAuthentication"
CLOSED = {"NSFileProtectionComplete", "NSFileProtectionCompleteUnlessOpen"}
KEYCHAIN = "keychain.json"
SHOWN_ITEMS = 20

NO_KEYCHAIN = "저장한 Keychain 덤프 없음 → 앱을 실행한 상태로 덤프 탭에서 Keychain 저장(xraygun dump keychain) 후 재점검"
NO_PROTECTION = "파일 보호 클래스를 읽을 자료 없음(SSH 로는 읽을 수 없음) → 앱을 실행한 상태로 덤프 탭에서 앱 파일 저장(xraygun dump files) 후 재점검"
_ACCESS = {"Always": "항상", "AfterFirstUnlock": "켠 뒤 첫 잠금 해제부터", "WhenUnlocked": "잠금 해제 때", "WhenPasscodeSet": "암호를 설정한 기기의 잠금 해제 때"}

# 화면 사본은 그림이라 글로 판정할 수 없다 (해당 항목의 수동 확인으로 본다)
_SNAPSHOT = re.compile(r"(?:^|/)Library/SplashBoard/Snapshots/|\.ktx$", re.I)
# 앱이 아니라 iOS 와 WebKit 이 스스로 만드는 파일: 형식을 해석하지 않고 문자열 검색으로 판정하며, 앱이 저장한 자료로 세지 않는다
_SYSTEM = re.compile(r"(?:^|/)(?:Library/WebKit/(?:.*/)?(?:salt|origin|ResourceLoadStatistics/.+|DeviceIdHashSalts/.+)|Library/Caches/WebKit/NetworkCache/Version \d+/(?:salt|SpeculativeLoad/.+)"
                     r"|Library/Saved Application State/.+|Library/Caches/(?:.*/)?(?:com\.apple\.[\w.\-]+|GeoServices)/.+|Library/Preferences/com\.apple\.[\w.\-]+\.plist"
                     r"|SystemData/.+)$")
# iOS 가 앱의 설정 파일에 스스로 적는 항목. 앱이 저장한 자료의 수로 세지 않으며, 이름만 비밀값처럼 보이는 항목은 판정하지 않는다
_SYSTEM_KEY = re.compile(r"(?:Apple(?:\w*Keyboards\w*|Languages\w*|Locale|TemperatureUnit|Metric\w+)|NS(?:Languages|InterfaceStyle)|WebKit[A-Z]\w*|WebDatabaseDirectory|AKLast\w+|PK\w+Key|INNext\w+Date"
                         r"|UIStateRestoration\w*|AddingEmojiKeybordHandled|kCT\w+|com\.apple\..+)$")
_NOT_SECRET = ("ApplePasscodeKeyboards", "PKKeychainVersionKey")
_PLIST = b"bplist00"
# 이름이 비밀값을 뜻해도 비밀값이 아닌 값: 날짜(비밀번호를 바꾼 때, 토큰 만료), Objective-C 가 빈 값(nil)을 글로 적은 표기
_TIME = re.compile(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?(?: UTC)?$")
_NIL = ("(null)", "<null>")


# =============================================================================
# iOS 의 형식
# =============================================================================

class IosAnalyser(storage.Analyser):
    """plist 와 쿠키 파일을 풀어 판정한다. 그 밖의 형식은 Android 와 같다."""

    def content(self, name: str, data: bytes, size: int, cut: bool | str = False, siblings: Callable[[str], bool] | None = None,
                depth: int = 0, web: bool = False) -> dict[str, Any]:
        if data and _SNAPSHOT.search(name):
            return self.record(storage.EXCLUDED, "화면 스냅샷")
        if data and _SYSTEM.search(name) and not (data.startswith(_PLIST) and not cut):
            judge = self.judge(name, web=True)
            judge.scan(storage.binary_strings(data))
            return self.record(storage.JUDGED, "시스템 파일", judge=judge, framework=True)
        record = None
        if not cut and (data[:8] == _PLIST or b"<plist" in data[:1000]):
            record = self._property_list(name, data)
        elif not cut and data[:4] == b"cook":
            record = self._cookies(name, data)
        record = record or super().content(name, data, size, cut, siblings, depth, web)
        return {**record, "framework": True} if not depth and _foreign(name) else record

    def _property_list(self, name: str, data: bytes) -> dict[str, Any] | None:
        node = _load(data)
        if node is None:                                        # 손상된 plist: 문자열 검색으로 판정하고 미판정으로 남는다
            return None
        judge, blobs, closed = self.judge(name), [], 0
        plain = _without_data(node, blobs)
        judge.walk(judge.installation({k: v for k, v in plain.items() if k not in _NOT_SECRET} if isinstance(plain, dict) else plain))
        for place, key, value in blobs:
            if judge.body(key, value, place):
                continue
            if len(value) in storage.KEY_SIZES and storage.stored_kind(key):        # 키 크기의 값은 글로 저장한 키와 같은 기준으로 본다
                judge.pair(key, base64.b64encode(value).decode("ascii"), place)
            else:
                closed += 1
        if closed:
            judge.miss(f"plist 의 Data 값 {closed}개 해석 불가(문자열만 검색)")
        judge.entries -= {k for k in judge.entries if _SYSTEM_KEY.match(k)}
        return self.record(storage.JUDGED, "plist", judge=judge)

    def _cookies(self, name: str, data: bytes) -> dict[str, Any]:
        from ..stores.parse import parse_file

        judge, parsed = self.judge(name), parse_file(name, data, platform="ios")
        others: dict[str, None] = {}
        for row in parsed.tables[0].rows if parsed.tables else ():
            host, key, value, http_only = (cell.v for cell in row[:4])
            if not storage.cookie_finding(judge, key, value, "cookies", http_only == "예"):
                judge.pair(key, value, f"{host}.", soft=True)
                if storage.meaningful(value):
                    others[judge.shown(key)] = None
        if others:
            judge.notes.append(f"그 밖의 쿠키 {len(others)}개({storage.shorten(list(others))})")
        if parsed.reason:
            judge.miss(parsed.reason)
        return self.record(storage.JUDGED, "쿠키", judge=judge)


class IosDatabase(storage.DatabaseJudge):
    """BLOB 에 든 plist(Core Data 의 객체, NSURLCache 의 요청과 응답)와 두 바이트 글(WebKit localStorage)을 글로 바꾼 뒤 표를 판정한다. 고치는 파일은 임시 사본이다."""

    def _judge_tables(self, conn: sqlite3.Connection) -> None:
        conn.create_function("xg_text", 1, _blob_text, deterministic=True)
        for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND substr(name, 1, 7) <> 'sqlite_'").fetchall():
            quoted = storage._quote_name(table)
            try:
                for column in [r[1] for r in conn.execute(f"PRAGMA table_info({quoted})")]:
                    cell = storage._quote_name(column)
                    where = f"(typeof({cell}) = 'blob' OR {cell} IN {_NIL}) AND xg_text({cell}) IS NOT NULL"
                    found = conn.execute(f"SELECT DISTINCT {cell} FROM {quoted} WHERE {where} LIMIT 20000").fetchall()
                    for raw, in found if self.left else ():     # 바꾸기 전의 값도 지금 있는 값이다 (삭제된 레코드로 세지 않게)
                        self._live((raw,))
                    if found:
                        conn.execute(f"UPDATE {quoted} SET {cell} = xg_text({cell}) WHERE {where}")
            except sqlite3.Error:                               # 가상 테이블, 제약 조건: 바꾸지 못한 BLOB 은 문자열만 검색하고 미판정으로 남는다
                if self.stop():
                    raise
        super()._judge_tables(conn)


def _blob_text(value: Any) -> str | None:
    if not isinstance(value, bytes):
        return ""                                               # _NIL
    if value[:8] == _PLIST:
        from ..stores.parse import _value_text
        node = _without_times(_load(value))
        return _value_text(node) if node is not None else None
    if len(value) >= 4 and value[1::2].count(0) * 2 >= len(value) // 2 and storage.decode_text(value) is None:
        return storage._leveldb_text(value)
    return None


def _load(data: bytes) -> Any:
    from ..stores.parse import _load_plist

    return _load_plist(data)


def _without_times(node: Any, key: str = "") -> Any:
    """plist 의 내용에서 비밀값일 수 없는 값을 비운다."""
    if isinstance(node, dict):
        return {k: _without_times(v, str(k)) for k, v in node.items()}
    if isinstance(node, list):
        return [_without_times(v, key) for v in node]
    if isinstance(node, (datetime, plistlib.UID)):
        node = str(node)
    return None if isinstance(node, str) and (node in _NIL or _TIME.match(node) and storage.stored_kind(key)) else node


def _without_data(node: Any, blobs: list[tuple[str, str, bytes]], place: str = "", key: str = "", depth: int = 0) -> Any:
    """plist 의 내용에서 Data 값을 떼어 blobs 에 (자리, 이름, 값)으로 모은다. Data 안의 plist 는 풀어서 이어 붙인다."""
    if isinstance(node, dict):
        inside = f"{place}{key}." if key else place
        return {str(k): _without_data(v, blobs, inside, str(k), depth) for k, v in node.items()}
    if isinstance(node, list):
        return [_without_data(v, blobs, place, key, depth) for v in node]
    if not isinstance(node, bytes):
        return _without_times(node, key)
    if node[:8] == _PLIST and depth < 5 and (inner := _load(node)) is not None:
        return _without_data(inner, blobs, place, key, depth + 1)
    if node:
        blobs.append((place, key or "값", node))
    return None


def _foreign(name: str) -> bool:
    """앱이 아니라 시스템이나 SDK 가 만든 파일인지. 앱이 자료를 저장한 뒤의 상태인지 정할 때 세지 않는다."""
    from ..stores.classify import store_of

    return _SYSTEM.search(name) is not None or store_of("ios", name) == "sk"


# =============================================================================
# 읽기
# =============================================================================

class _Reader:
    """저장소 화면이 쓰는 소스를 StorageScan 의 읽기 방식으로 부른다. 파일은 화면에 쓰는 경로로 구분한다."""
    user = external = ""

    def __init__(self, source: Any, files: Iterable[Any]) -> None:
        self.source = source
        account = getattr(source, "account", None)
        self.adb = SimpleNamespace(serial=f"ios{VERSION} {account.alias if account else source.label}")         # 다른 기기나 덤프의 판정은 쓰지 않는다
        self.files = _by_path(files)

    def read(self, items: list[tuple[storage.DeviceFile, int]], timeout: int) -> list[tuple[bytes | None, str]]:
        from ..stores.sources import SourceError

        try:
            return self.source.raw([(self.files[f.path], limit) for f, limit in items], timeout)
        except SourceError as e:
            return [(None, str(e).partition(" → ")[0][:100])] * len(items)


class IosScan(storage.StorageScan):
    """파일과 DB 를 한 번에 판정한다."""

    def __init__(self, ctx: CheckContext, reader: _Reader, params: dict[str, Any], slot: str = "files") -> None:
        super().__init__(ctx, reader, params, mode="all", seconds=SECONDS, file_bytes=storage.DB_FILE_BYTES, run_bytes=storage.DB_RUN_BYTES, slot=slot)      # type: ignore[arg-type]
        self.analyser = IosAnalyser(self.rules, self.expired)

    def _database(self, f: storage.DeviceFile, sides: dict[str, storage.DeviceFile], head: bytes | None, whole: bool) -> None:
        names = {"-wal": "WAL", "": "본문", "-journal": "롤백 저널"}
        parts = {s: p for s, p in (("-wal", sides.get("-wal")), ("", f), ("-journal", sides.get("-journal"))) if p is not None and p.size}       # 읽는 순서 (WAL 의 내용은 본문으로 옮겨진다)
        stamp = self._stamp([f, *(p for s, p in parts.items() if s)])
        if self._recall(f, stamp) is not None:
            return
        checker = IosDatabase(self.rules, f.name, self.expired)
        bodies, settled, cut = {"-wal": b"", "": b"", "-journal": b""}, True, ""
        for (suffix, part), (_, body, reason, failed_) in zip(parts.items(), self._read([(p, self.file_bytes + 1) for p in parts.values()], together=True)):
            if body is None and not suffix:
                self._unread(f, "읽는 동안 삭제됨" if reason == "gone" else reason, failed_)
                return
            if body is None:
                settled = False
                if reason != "gone":
                    checker.judge.miss(f"{names[suffix]} 읽기 실패({reason})")
                continue
            settled = settled and len(body) == min(part.size, self.file_bytes + 1)
            if len(body) > self.file_bytes:
                cut = cut or ("" if suffix else f"크기 초과(앞 {storage.human(self.file_bytes)}만 문자열 검색)")
                if suffix:
                    checker.judge.miss(f"{names[suffix]} 크기 초과(앞부분만 검색)")
            bodies[suffix] = body[:self.file_bytes]
        try:
            record = checker.run(storage.DatabaseParts(bodies[""], bodies["-wal"], bodies["-journal"]), cut)
        except Exception as e:  # noqa: BLE001  손상된 DB 하나의 예외가 다른 파일의 판정까지 없애지 않게 한다
            checker.judge.miss(f"DB 해석 중 오류({type(e).__name__})")
            record = self.analyser.record(storage.UNREAD, "SQLite", judge=checker.judge)
        record = self._marked(f.name, f.path, bodies[""], record, bool(cut), {"-wal": bodies["-wal"], "-journal": bodies["-journal"]})
        # 행 수로는 로그인한 뒤의 자료인지 알 수 없으므로 항목 하나로만 센다
        record.update(sides={s: self._stamp([p]) for s, p in sides.items() if p.size}, entries=int(bool(record.get("own"))), **({"framework": True} if _foreign(f.name) else {}))
        self._store(f, stamp, record, keep=settled and not self.expired())


def _finding_lines(scan: IosScan) -> list[str]:
    """발견 증적. DB 의 표 이름만 적힌 줄 앞에는 그 DB 의 파일 이름을 적는다 (findings 가 이 줄로 자리를 찾는다)."""
    owners: dict[str, list[storage.DeviceFile]] = {}
    for e in scan.entries:
        for x in e.record["found"]:
            if x["text"].startswith("CREATE TABLE "):
                owners.setdefault(x["text"], []).append(e.file)
    lines = []
    for line in scan.finding_lines():
        files = next((files for text, files in owners.items() if files and line.startswith(text)), None)
        if files:
            file = files.pop(0)
            lines.append(f"{file.name}: {file.size} bytes, 민감 컬럼이 있는 표")
        lines.append(line)
    return lines


def _by_path(files: Iterable[Any]) -> dict[str, Any]:
    return {f.path: f for main in files for f in (main, *main.sides.values())}


def _listing(contents: Any, how: str, only: Callable[[Any], bool] = lambda f: True) -> tuple[storage.Listing, list[Any]]:
    """소스의 목록 → 판정할 파일. 실행 코드, 앱 관리 파일, 오류 보고서, Keychain 덤프는 뺀다."""
    from ..stores.classify import store_of

    files = [f for f in contents.files if store_of("ios", f.path) not in ("", "kc", "sl") and only(f)]
    listed = [storage.DeviceFile(f.path, f.path, f.size, stamp=f.stamp or "", epoch=f.epoch) for f in _by_path(files).values()]
    return storage.Listing(files=listed, problems=list(contents.problems), how=how, now=contents.now or int(time.time())), files


# =============================================================================
# Keychain 덤프
# =============================================================================

def keychain_items(source: Any, contents: Any) -> tuple[list[dict[str, Any]] | None, str]:
    """저장한 Keychain 덤프의 (항목들, 덤프 이름). 없거나 읽을 수 없으면 (None, 사유)."""
    saved = next((f for f in contents.files if f.store == "kc"), None)
    if saved is None:
        return None, NO_KEYCHAIN
    data, reason = source.raw([(saved, storage.FILE_BYTES)], 60)[0]
    try:
        items = json.loads(data or b"")
    except (ValueError, RecursionError):
        return None, f"Keychain 덤프를 읽지 못함({reason or '형식 오류'}) → 덤프 탭에서 Keychain 다시 저장"
    return ([i for i in items if isinstance(i, dict)] if isinstance(items, list) else []), "시뮬레이션" if saved.stamp == "demo" else str(saved.stamp or "")


def _item_names(item: dict[str, Any]) -> list[str]:
    return [str(item[k]) for k in ("account", "service", "label", "tag") if item.get(k)]


def _item_name(item: dict[str, Any]) -> str:
    """항목을 구분하는 이름: 서비스와 계정."""
    names = list(dict.fromkeys(str(item[k]) for k in ("service", "account") if item.get(k))) or _item_names(item)[:1] or ["이름 없음"]
    return ".".join(names)


def _judge_item(judge: storage.Judge, item: dict[str, Any]) -> None:
    """항목 하나의 값. 이름이 비밀값을 뜻하는 자리(계정, 서비스, 이름표)를 먼저 쓴다. 비밀번호 종류의 항목에 든 임의 값은 이름과 관계없이 비밀값으로 본다."""
    value = item.get("value")
    if value in (None, ""):
        return
    name = next((n for n in _item_names(item) if storage.stored_kind(n)), str(item.get("service") or _item_name(item)))
    place = f"{item['service']}." if item.get("service") and name != item["service"] else ""
    raw = storage.unbase64(str(value), short=True) if item.get("value_base64") else None
    if raw is None and str(item.get("class", "")).endswith("비밀번호") and storage.looks_secret(str(value)):
        judge.add("fail", "key", f"keychain|{_item_name(item)}", f"민감 키: {KEYCHAIN}: {_item_name(item)} = {excerpt(str(value))}", str(value))
    elif raw is None:
        judge.pair(name, str(value), place)
    elif raw[:8] == _PLIST and (node := _load(raw)) is not None:
        blobs: list[tuple[str, str, bytes]] = []
        judge.walk(_without_data(node, blobs), name, place)
        for inner, key, data in blobs:
            judge.body(key, data, place + inner)
    else:
        judge.body(name, raw, place)


def _access(item: dict[str, Any]) -> str:
    return str(item.get("accessible") or "").removesuffix("ThisDeviceOnly")


def _access_counts(items: list[dict[str, Any]]) -> str:
    counts = Counter(_ACCESS.get(_access(i), _access(i) or "미확인") for i in items)
    return ", ".join(f"{name} {n}개" for name, n in counts.most_common())


def _keychain_check(source: Any, contents: Any, params: dict[str, Any]) -> CheckResult:
    """Keychain 항목의 접근 가능 시점 (STORAGE-05): Always 에 둔 비밀값은 취약, AfterFirstUnlock 과 iCloud 동기화는 확인필요."""
    items, dump = keychain_items(source, contents)
    if items is None:
        return skipped(dump)
    rules = storage.compile_rules(params.get("patterns"))
    lines: dict[str, list[str]] = {"fail": [], "open": [], "first": [], "sync": [], "unknown": []}
    for item in items:
        access, value = _access(item), item.get("value")
        shown = excerpt(str(value)) if value not in (None, "") else "값 없음"
        what = f"{shown} ({KEYCHAIN}: {_item_name(item)})"
        if access == "Always":
            judge = storage.Judge(rules, KEYCHAIN)
            _judge_item(judge, item)
            judge.settle()
            lines["fail" if any(x["level"] == "fail" for x in judge.findings.values()) else "open"].append(f"[접근 가능 시점 {_ACCESS[access]}] {what}")
        elif access == "AfterFirstUnlock":
            lines["first"].append(f"[접근 가능 시점 {_ACCESS[access]}] {what}")
        elif not access:
            lines["unknown"].append(f"[접근 가능 시점 미확인] {what}")
        if item.get("synchronizable"):
            lines["sync"].append(f"[iCloud 동기화] {what}")
    moved = sum(not str(i.get("accessible") or "").endswith("ThisDeviceOnly") for i in items)
    ev = [f"접근 방식: 저장한 덤프 {dump}", f"점검 범위: Keychain 항목 {len(items)}개 ({_access_counts(items) or '없음'}), 암호화 백업으로 다른 기기에 옮겨지는 항목 {moved}개"]
    for group in lines.values():
        ev += group[:SHOWN_ITEMS] + ([f"미확인 범위: 같은 종류의 항목 {len(group) - SHOWN_ITEMS}개 추가 (증적 줄 상한으로 생략)"] if len(group) > SHOWN_ITEMS else [])
    data = {"items": len(items), "always": len(lines["fail"]) + len(lines["open"]), "after_first_unlock": len(lines["first"]), "synchronizable": len(lines["sync"]), "movable": moved, "dump": dump}
    if lines["fail"]:
        rest = storage.aside_note(sum(len(lines[k]) for k in ("open", "first", "sync", "unknown")))
        return failed(f"Keychain 의 비밀값 {len(lines['fail'])}개가 접근 가능 시점 '항상'(kSecAttrAccessibleAlways){rest} → 기기가 잠긴 상태에서도 자격증명 추출 가능", ev, **data)
    parts = [f"{text} {len(lines[k])}개" for k, text in (("open", "접근 가능 시점 '항상'"), ("first", "첫 잠금 해제 뒤 계속 접근 가능"), ("sync", "iCloud 동기화"), ("unknown", "접근성 미확인")) if lines[k]]
    if parts:
        return review(f"Keychain 항목 {len(items)}개 중 {', '.join(parts)} → 비밀값이면 WhenUnlockedThisDeviceOnly 이상 적용 필요, 값의 민감성 수동 확인", ev, **data)
    if not items:
        return review("덤프에 Keychain 항목 없음 → 로그인·주요 기능 수행 후 Keychain 을 다시 저장하여 재점검", ev, **data)
    return supported(f"Keychain 항목 {len(items)}개 모두 잠금 해제 때만 접근 가능 → 덤프를 저장한 시점의 항목에 한정, 로그인 후 저장한 덤프인지 확인", ev, **data)


# =============================================================================
# 파일 보호 클래스
# =============================================================================

def _protection_check(ctx: CheckContext, source: Any, contents: Any, params: dict[str, Any]) -> CheckResult:
    """덤프에 기록된 파일별 보호 클래스 (STORAGE-02): 보호하지 않는 파일에 민감정보가 있으면 취약."""
    def own(f: Any) -> bool:
        return bool(f.protection) and not _foreign(f.path) and _SNAPSHOT.search(f.path) is None

    listing, files = _listing(contents, source.label, own)
    if not files:
        return skipped(NO_PROTECTION)
    groups: dict[str, list[Any]] = {}
    for f in files:
        groups.setdefault(f.protection, []).append(f)
    ev = [f"접근 방식: {source.label}", "점검 범위: 파일 {}개 ({})".format(len(files), ", ".join(f"{name} {len(found)}개" for name, found in sorted(groups.items())))]
    data: dict[str, Any] = {"files_checked": len(files), "classes": {name: len(found) for name, found in groups.items()}}
    bare = groups.get(NONE, [])
    if bare:
        listing, bare = _listing(contents, source.label, lambda f: own(f) and f.protection == NONE)
        scan = IosScan(ctx, _Reader(source, bare), params, slot="protection")
        scan.run(listing)
        scan.link_keys()
        data["hits"] = scan.total("fail")
        ev += [f"[보호 클래스 없음] {storage.human(f.size)} ({f.path})" for f in bare[:SHOWN_ITEMS]] + _finding_lines(scan) + scan.unread_lines()
        if data["hits"]:
            return failed(f"NSFileProtectionNone 파일 {len(bare)}개에 평문 민감정보 추정 {data['hits']}건 → 기기가 잠긴 상태에서도 파일 내용 접근 가능", ev, **data)
        return review(f"NSFileProtectionNone 파일 {len(bare)}개 → 민감정보를 담는 파일인지 수동 확인, 민감 파일이면 NSFileProtectionComplete 적용 필요", ev, **data)
    weak = [f for name, found in groups.items() if name not in CLOSED for f in found]
    if weak:
        ev += [f"[첫 잠금 해제 뒤 계속 접근 가능] {storage.human(f.size)} ({f.path})" for f in weak[:SHOWN_ITEMS] if f.protection == FIRST_AUTH]
        return review(f"파일 {len(weak)}개가 기본 보호 클래스(첫 잠금 해제 뒤 계속 접근 가능) → 토큰·개인정보 파일이면 NSFileProtectionComplete 적용 여부 수동 확인", ev, **data)
    return supported(f"덤프의 파일 {len(files)}개 모두 잠금 시 보호(Complete, CompleteUnlessOpen) → 덤프를 저장한 시점의 파일에 한정, 로그인 후 저장한 덤프인지 확인", ev, **data)


# =============================================================================
# 파일 내용
# =============================================================================

def _files_check(ctx: CheckContext, source: Any, contents: Any, params: dict[str, Any]) -> CheckResult:
    from ..stores.sources import SourceError

    storage.clear_leftovers()
    listing, files = _listing(contents, source.label)
    reader = _Reader(source, files)

    def again() -> storage.Listing | None:
        try:
            fresh, found = _listing(source.contents(False), source.label)
        except SourceError:
            return None
        reader.files = _by_path(found)
        return fresh

    scan = IosScan(ctx, reader, params)
    scan.run(listing, relist=again)
    items, dump = keychain_items(source, contents)
    if items is not None:
        everything = params.get("keychain") == "all"
        judge = scan.analyser.judge(KEYCHAIN)
        for item in items:
            if everything or _access(item) == "Always":
                _judge_item(judge, item)
        # Keychain 덤프는 앱 파일이 아니므로 양호의 근거로 세지 않는다
        record = scan.analyser.record(storage.JUDGED, "Keychain", judge=judge, framework=True)
        # 점검자가 표시한 값은 접근 가능 시점과 관계없이 센다
        saved = next(f.path for f in contents.files if f.store == "kc")
        scan._enter(storage.DeviceFile(KEYCHAIN, KEYCHAIN, 0), scan._marked(KEYCHAIN, saved, json.dumps(items, ensure_ascii=False).encode("utf-8", "replace"), record))
        keychain = f"점검 범위: Keychain 항목 {len(items)}개 ({_access_counts(items) or '없음'}), 덤프 {dump}, " + (
            "모든 항목의 값 판정" if everything else "잠긴 상태에서도 읽히는 항목(항상)의 값만 판정")
    else:
        keychain = f"미확인 범위: Keychain, {dump}"
    closed = scan.link_keys()
    names = [f.name for f in sorted(listing.files, key=storage._priority)]
    judged, unread = scan.of(storage.JUDGED, storage.ENCRYPTED), scan.of(storage.UNREAD)
    databases = [e for e in scan.entries if e.record["kind"] == "SQLite"]
    counts = [f"판정 {len([e for e in judged if e.record['kind'] != 'Keychain'])}", f"빈 파일 {len(scan.of(storage.EMPTY))}", f"SQLite {len(databases)}" + (f"(WAL·저널 {scan.sides}개 별도)" if scan.sides else ""),
              f"대상 아님(미디어·코드·화면 사본) {len(scan.of(storage.EXCLUDED))}", f"미판정 {len(unread)}"]
    ev = [f"접근 방식: {source.label}", f"파일 {len(names)}개({', '.join(counts)}): {storage.shorten(names, 12)}" if names else "파일 0개 (저장된 앱 파일 없음)", scan.summary_line(), keychain]
    ev += [f"미확인 범위: {note}" for note in (contents.error, *contents.notes.values()) if note]
    ev += _finding_lines(scan) + scan.unread_lines(listing.problems)
    if closed:
        ev.append(f"암호화 추정 DB {len(closed)}개: {storage.shorten(closed)} → " + (
            f"같은 앱 데이터의 '{storage.DB_KEY_NOTE}' 증적과 함께 판단" if scan.key_found() else "판정한 파일에 키 크기의 값 없음, 키의 출처(Keychain·코드·서버) 확인 필요"))
    data = {"hits": scan.count("fail", "hit"), "keys": scan.count("fail", "key"), "weak_keys": scan.count("review", "weak"), "personal": scan.count("review", "personal"),
            "device_files": names[:storage.LISTED_FILES], "device_file_count": len(names), "unread": len(unread) + len(listing.problems), "databases": [e.file.name for e in databases][:storage.LISTED_FILES],
            "keychain": None if items is None else len(items), "access": source.label, "protection": getattr(getattr(source, "app", None), "protection", "")}
    return _verdict(scan, listing, ev, data)


def _verdict(scan: IosScan, listing: storage.Listing, ev: list[str], data: dict[str, Any]) -> CheckResult:
    """Android 와 같은 순서로 정한다 (storage.verdict). 문구가 iOS 와 맞지 않는 두 경우만 먼저 처리한다."""
    if not scan.total("fail"):
        unread = scan.of(storage.UNREAD)
        denied = [e for e in unread if e.record.get("failed")]
        if denied and len(denied) == len([e for e in scan.entries if e.file.size]):
            return errored(f"파일 {len(denied)}개 모두 읽기 실패({denied[0].record['why']}) → SSH 계정의 권한(root)과 기기의 잠금 해제 상태 확인", ev, **data)
        own = [e for e in scan.of(storage.JUDGED, storage.ENCRYPTED) if not e.record.get("framework")]
        if not own and not unread and not listing.problems and not scan.total("review"):
            return review(f"판정할 앱 파일 없음(파일 {len(listing.files)}개는 화면 사본·시스템·SDK 파일) → 로그인 등 주요 기능 수행 후 재점검" if listing.files
                          else "읽은 앱 파일 없음 → 로그인 등 주요 기능을 수행하고, 덤프를 쓰면 앱 파일을 다시 저장한 뒤 재점검", ev, **data)
    result = storage.verdict(scan, listing, ev, data, place="앱 저장소", clean="앱 저장 파일 {n}개에 평문 민감정보 패턴 없음 → 평문 저장 미확인")
    return replace(result, summary=result.summary.replace("루팅", "탈옥"))


# =============================================================================
# 플러그인
# =============================================================================

@register("ios.storage_scan", "앱 데이터 폴더·App Group 파일과 저장한 Keychain 덤프의 평문 민감정보, 접근성, 보호 클래스 (check: files | keychain | protection; SSH 계정이나 덤프 사용)", ("ios",))
@_safe
def ios_storage_scan(ctx: CheckContext, params: dict) -> Any:
    """params: check(files 기본, keychain, protection), patterns, max_bytes(파일당 읽기 상한, 64 MiB), max_total_bytes(1회 실행 읽기 상한, 128 MiB),
    keychain(files 에서 값을 판정할 Keychain 항목: open 기본(잠긴 상태에서도 읽히는 항목), all), fail_as_review.
    """
    from ..stores.sources import DumpSource, SourceError, open_source

    if ctx.target.platform != "ios":
        return skipped("iOS 대상에서만 수행")
    check = str(params.get("check") or "files")
    if check not in CHECKS:
        return errored(f"알 수 없는 check '{excerpt(check, 40)}' → {' | '.join(CHECKS)} 중 지정")
    simulated = str(ctx.target.device or "") == "demo"
    try:
        # Keychain 과 보호 클래스는 덤프에만 있으므로 기기에 접속하지 않는다
        source = open_source(ctx.target, None, retry=False) if check == "files" or simulated else DumpSource(ctx.target.evidence_dir or ".", ctx.target.package, "ios")
        contents = source.contents()
    except SourceError as e:
        last = _recall(ctx) if check == "files" else None
        return last or skipped({"files": str(e), "keychain": NO_KEYCHAIN, "protection": NO_PROTECTION}[check])
    if check == "keychain":
        return _keychain_check(source, contents, params)
    if check == "protection":
        return _protection_check(ctx, source, contents, params)
    live = getattr(source, "account", None) is not None
    if not live and (last := _recall(ctx)):
        return last
    marks = known.mark_ids()
    result = _files_check(ctx, source, contents, params)
    if live and not ctx.cancelled():
        ctx.state["last"] = {"rules": RULES_VERSION, "package": ctx.target.package, "at": time.strftime("%Y-%m-%d %H:%M"), "name": source.account.name,
                             "status": result.status, "summary": result.summary, "evidence": result.evidence, "data": result.data, "marks": marks}
    return result


def _recall(ctx: CheckContext) -> CheckResult | None:
    """접속이 끊긴 동안 유지하는 마지막 SSH 결과. 다른 계정이나 덤프를 쓰도록 바꿨으면 쓰지 않는다."""
    from ..stores.ios_source import chosen_account
    from ..stores.sources import SourceError

    last = ctx.state.get("last")
    try:
        account = chosen_account(ctx.target)
    except SourceError:
        account = None
    if not isinstance(last, dict) or account is None or last.get("rules") != RULES_VERSION or last.get("package") != ctx.target.package or last.get("name") != account.name:
        return None
    note = f"점검 범위: {last['at']} 에 SSH 로 읽은 결과, 지금은 접속할 수 없어 다시 읽지 못함"
    status, summary = last["status"], last["summary"]
    if set(known.mark_ids()) - set(last.get("marks") or ()):          # 읽은 뒤에 한 표시를 살피지 못했으므로 양호의 근거가 아니다
        note += ", 그 뒤에 한 민감 표시는 미반영 → 접속한 뒤 다시 점검"
        if status == "pass":
            status, summary = "review", f"마지막으로 읽은 뒤에 한 민감 표시를 확인하지 못함 → 접속한 뒤 다시 점검. 이전 결과: {summary}"
    return CheckResult(status=status, summary=summary, evidence=[note, *last["evidence"]], data=last["data"])
