"""저장소를 읽어 오는 곳: 연결한 Android 기기, SSH 계정을 등록한 iPhone(ios_source.py), 저장해 둔 덤프(Android, iOS), 시뮬레이션.

기기에는 쓰지 않는다. 목록과 파일 읽기는 저장소 점검(checks/android_storage.py)과 같은 접근 방식(run-as, adb root, su)을 쓰고, DB 는 -wal 등
함께 있는 파일을 한 번의 호출로 읽는다. 읽지 못한 저장소는 빠뜨리지 않고 이유와 직접 확인하는 방법의 id(knowledge/manual_stores.yaml)를 남긴다.
모든 메서드는 블로킹이므로 작업 스레드에서 부른다.
"""
from __future__ import annotations

import json
import plistlib
import re
import sqlite3
from collections import defaultdict, deque
from collections.abc import Iterable, Iterator
from contextlib import closing
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from .. import known
from ..checks import adb as adbs
from ..checks import android_storage as storage
from ..checks.adb import AdbError
from ..dump.store import DUMP_DIR, MANIFEST
from .parse import Cell, Parsed, Table, expose_free_text

MIB = 1024 * 1024
FILE_LIMIT, DB_LIMIT = storage.FILE_BYTES, storage.DB_FILE_BYTES        # 파일 하나에서 읽는 크기. 넘으면 앞부분만 읽고 그 사실을 표시
PROBE = storage.PROBE_BYTES                 # 사진·영상처럼 표로 만들 수 없는 큰 파일에서 읽는 크기
BATCH_BYTES, BATCH_FILES, SCRIPT_CHARS = storage.BATCH_BYTES, storage.BATCH_FILES, storage.SCRIPT_CHARS
READ_TIMEOUT = 120
LOG_LINES = 5000                            # 화면에 유지하는 최근 로그 줄 수
PUBLIC_FILES = 2000                         # 공용 폴더에서 받는 파일 수
KEYCHAIN = "keychain.json"                  # Keychain 덤프가 항목을 담는 파일 (dump/memory.py)
KEYSTORE_DB = "/data/misc/keystore/persistent.sqlite"
KEYSTORE_SDK, OWNER_SDK = 31, 29            # 키 목록을 SQLite 로 두는 판(Android 12), 파일을 만든 앱을 기록하는 판(Android 10)
SIDES = (*storage.SIDE_SUFFIXES, ".crc")    # DB 와 MMKV 파일 옆에 놓이는 기록
DATA_STORES = ("prefs", "ds", "db", "edb", "files", "cache", "code", "web", "nb")      # 앱 데이터 디렉터리에 있는 저장소
_MEDIA = re.compile(r"\.(?:jpe?g|png|gif|webp|heic|bmp|ico|mp[34]|m4[av]|mov|avi|mkv|webm|wav|ogg|aac|flac|ttf|otf|woff2?|so|dex|odex|vdex|art|apk|aab|jar)$", re.I)
_DB_NAME = re.compile(r"\.(?:db3?|sqlite3?|sqlitedb|realm|mdb)$", re.I)
_DUMP_ID = re.compile(r"(\d{8}-\d{6})_(files|keychain|memory)(?:-(\d{1,3}))?")
_LOG_LINE = re.compile(r"^(\d\d-\d\d \d\d:\d\d:\d\d\.\d{3})\s+\d+\s+\d+\s+[VDIWEFA][ /](.*?)\s*: ?(.*)$")
_CONTENT_ROW = re.compile(r"^Row: \d+ _id=\d+, relative_path=(?P<dir>.*?), _display_name=(?P<name>.*), _size=(?P<size>\d+|NULL), "
                          r"date_modified=(?P<time>\d+|NULL), volume_name=(?P<volume>\S+)$")
_HOW = {adbs.ACCESS_RUN_AS: "run-as", adbs.ACCESS_ADB_ROOT: "adb root", adbs.ACCESS_SU_C: "su", adbs.ACCESS_SU_0: "su"}

NO_DEVICE = "연결된 기기 없음 ({why}) → USB 디버깅으로 기기를 연결하거나, 덤프 탭에서 앱 파일을 저장한 뒤 다시 읽기"
DISCONNECTED = "기기 연결 끊김 → 다시 연결하면 이어서 읽음"
NOT_INSTALLED = "기기에 앱이 설치되어 있지 않음 ({package}) → 앱을 설치하고 한 번 실행한 뒤 다시 읽기"
NO_ACCESS = "앱 데이터 접근 권한 없음 → 루팅한 기기나 디버그 빌드를 쓰거나, 수동 확인 절차로 직접 열기"
NO_DUMP_IOS = "저장한 앱 파일 덤프 없음 → 덤프 탭에서 앱 파일과 Keychain 을 저장하거나, 탈옥 기기의 SSH 계정을 등록(xraygun ssh add)한 뒤 다시 읽기"


class SourceError(RuntimeError):
    """저장소를 읽을 곳이 없음 (문구에 다음에 할 일을 담는다)."""


@dataclass
class StoreFile:
    """저장소 파일 하나. path 는 분류와 화면에 쓰는 경로 (shared_prefs/auth.xml, external/data/files/a.csv)."""
    path: str
    size: int = 0
    epoch: int = 0
    stamp: str | None = None                            # 바뀌었는지 비교하는 값. None 이면 수정 시각을 알 수 없는 파일
    place: Any = None                                   # 그 소스가 파일을 읽을 때 쓰는 값
    store: str = ""                                     # 저장소 id. 비어 있으면 경로로 정한다
    sides: dict[str, StoreFile] = field(default_factory=dict)
    protection: str = ""                                # iOS 파일 보호 클래스 (Frida 로 저장한 덤프에만 있음)

    @property
    def version(self) -> tuple[Any, ...]:
        """이 값이 같으면 다시 읽지 않는다. -shm 은 읽기만 해도 바뀌고 내용도 -wal 에서 다시 만들므로 뺀다."""
        return (self.size, self.stamp, *((s, f.size, f.stamp) for s, f in sorted(self.sides.items()) if s != "-shm"))

    @property
    def limit(self) -> int:
        if self.size > MIB and _MEDIA.search(self.path):
            return PROBE
        return DB_LIMIT if self.sides or _DB_NAME.search(self.path) or storage.is_db_place(self.path) else FILE_LIMIT

    @property
    def cost(self) -> int:
        """읽을 바이트 수."""
        return min(self.size, self.limit) + sum(min(f.size, f.limit) for s, f in self.sides.items() if s != "-shm")


@dataclass
class ReadyTable:
    """파일이 아니라 명령 출력이나 후킹 기록으로 만든 표 (키 목록, 로그)."""
    store: str
    name: str
    parsed: Parsed
    epoch: int = 0


@dataclass(frozen=True)
class Issue:
    """저장소 하나를 읽지 못한 이유와, 직접 확인하는 방법의 id."""
    reason: str
    manual: str | None = None


@dataclass
class Contents:
    """한 번 확인한 결과: 파일 목록(내용 없음), 바로 쓸 수 있는 표, 읽지 못한 저장소."""
    files: list[StoreFile] = field(default_factory=list)
    ready: list[ReadyTable] = field(default_factory=list)
    issues: dict[str, Issue] = field(default_factory=dict)
    notes: dict[str, str] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)           # 목록을 만들지 못한 폴더 등
    now: int = 0                                                # 기기 시각 (epoch 초)
    error: str | None = None                                    # 일부만 읽은 이유


@dataclass
class Content:
    """파일 하나의 내용. data 가 None 이면 reason 에 이유 ("gone" 은 그 사이 삭제됨)."""
    data: bytes | None
    sides: dict[str, bytes] = field(default_factory=dict)
    reason: str = ""
    cut: bool = False


def attach_sides(files: Iterable[StoreFile]) -> list[StoreFile]:
    """`<이름>-wal` 같은 파일을 본 파일에 붙인다. 본 파일이 없으면 따로 둔다."""
    by_path = {f.path: f for f in files}
    alone = []
    for f in by_path.values():
        suffix = next((s for s in SIDES if f.path.endswith(s) and f.path[:-len(s)] in by_path), "")
        if suffix:
            by_path[f.path[:-len(suffix)]].sides[suffix] = f
        else:
            alone.append(f)
    return alone


def batches(files: Iterable[StoreFile]) -> Iterator[list[StoreFile]]:
    """한 번의 호출로 읽을 묶음. 본 파일과 함께 있는 파일은 나누지 않는다."""
    group: list[StoreFile] = []
    size = count = chars = 0
    for f in files:
        parts = 1 + len(f.sides)
        text = parts * (len(f.path.encode("utf-8", "replace")) + 80)
        if group and (size + f.cost > BATCH_BYTES or count + parts > BATCH_FILES or chars + text > SCRIPT_CHARS):
            yield group
            group, size, count, chars = [], 0, 0, 0
        group.append(f)
        size, count, chars = size + f.cost, count + parts, chars + text
    if group:
        yield group


def table(kind: str, name: str, cols: list[str], rows: list[list[Cell]], key: list[int] | None = None) -> Parsed:
    return Parsed(kind, "ok" if rows else "empty", "" if rows else "기록 없음", [Table(name, [(c, "") for c in cols], rows, len(rows), key=key or [])])


# ---------------------------------------------------------------------------- 로그

@lru_cache(maxsize=4 * LOG_LINES)
def log_cell(text: str) -> Cell:
    """로그 한 줄의 칸. 변경을 확인할 때마다 같은 줄을 다시 살피지 않게 결과를 다시 쓴다."""
    spans = expose_free_text(text)
    return Cell(text, bool(spans), spans[0][2] if spans else "")


known.on_change(log_cell.cache_clear)          # 아는 값이 바뀌면 같은 줄도 다시 살핀다


def log_table(rows: Iterable[tuple[str, str, str]]) -> Parsed:
    return table("log", "", ["시각", "태그", "내용"], [[Cell(at), Cell(tag), log_cell(text)] for at, tag, text in rows])


# ---------------------------------------------------------------------------- Keystore

_ALGORITHMS = {1: "RSA", 3: "EC", 32: "AES", 33: "3DES", 128: "HMAC"}
_PURPOSES = {0: "암호화", 1: "복호화", 2: "서명", 3: "검증", 5: "키 감싸기", 6: "키 합의", 7: "증명"}
_MODES = {1: "ECB", 2: "CBC", 3: "CTR", 32: "GCM"}
_CURVES = {0: "P-224", 1: "P-256", 2: "P-384", 3: "P-521", 4: "Curve25519"}
_LEVELS = {0: "소프트웨어", 1: "TEE", 2: "StrongBox"}
# KeyMint Tag 의 번호 (위 4비트는 값의 형식, 부호 있는 32비트로 저장된다)
_PURPOSE, _ALGORITHM, _SIZE, _MODE, _CURVE = 0x20000001, 0x10000002, 0x30000003, 0x20000004, 0x1000000A
_USER_ID, _NO_AUTH, _AUTH_TYPE, _AUTH_TIMEOUT, _UNLOCKED = 0xA00001F6, 0x700001F7, 0x100001F8, 0x300001F9, 0x700001FD


def keystore_table(main: bytes, wal: bytes, uid: int) -> Parsed:
    """keystore2 의 persistent.sqlite 에서 이 앱(uid)의 키 목록. 키 값은 기기 밖으로 나오지 않으므로 속성만 있다."""
    with storage.private_dir() as folder:
        path = folder / "persistent.sqlite"
        path.write_bytes(main)
        if wal:
            (folder / "persistent.sqlite-wal").write_bytes(wal)
        with closing(sqlite3.connect(path)) as conn:
            if hasattr(conn, "setconfig"):                      # Python 3.12 이상: 닫을 때 사본을 다시 쓰지 않는다
                conn.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE)
            conn.execute("PRAGMA trusted_schema=OFF")
            entries = conn.execute("SELECT id, alias FROM keyentry WHERE domain = 0 AND namespace = ? AND state = 1 ORDER BY id", (uid,)).fetchall()
            params: dict[int, dict[int, list[Any]]] = defaultdict(lambda: defaultdict(list))
            levels: dict[int, int] = {}
            for key_id, tag, data, level in conn.execute("SELECT p.keyentryid, p.tag, p.data, p.security_level FROM keyparameter p JOIN keyentry e ON e.id = p.keyentryid "
                                                         "WHERE e.domain = 0 AND e.namespace = ? AND e.state = 1", (uid,)):
                params[key_id][int(tag) & 0xFFFFFFFF].append(data)
                if int(tag) & 0xFFFFFFFF == _ALGORITHM:
                    levels[key_id] = level
    rows = []
    for key_id, alias in entries:
        found = params[key_id]
        shown = alias.decode("utf-8", "replace") if isinstance(alias, bytes) else str(alias)
        rows.append([Cell(shown), Cell(_algorithm(found)), Cell(", ".join(_PURPOSES.get(p, str(p)) for p in found[_PURPOSE])),
                     Cell(_auth(found)), Cell(_LEVELS.get(levels.get(key_id, -1), "알 수 없음"))])
    return table("keystore", "", ["별칭", "알고리즘", "용도", "본인 인증", "보관 위치"], rows, [0])


def _algorithm(found: dict[int, list[Any]]) -> str:
    name = next((_ALGORITHMS.get(v, str(v)) for v in found[_ALGORITHM]), "알 수 없음")
    if found[_CURVE]:
        return f"{name} {_CURVES.get(found[_CURVE][0], found[_CURVE][0])}"
    size = f"-{found[_SIZE][0]}" if found[_SIZE] else ""
    return name + size + "".join(f"/{_MODES.get(m, m)}" for m in found[_MODE])


def _auth(found: dict[int, list[Any]]) -> str:
    """키를 쓰기 전에 요구하는 본인 인증. 인증 종류가 없고 NO_AUTH_REQUIRED 가 있으면 앱이 언제나 쓸 수 있다."""
    unlocked = ", 잠금 해제 상태에서만" if found[_UNLOCKED] else ""
    if not found[_AUTH_TYPE] and not found[_USER_ID]:
        return ("없음" if found[_NO_AUTH] else "기록 없음") + unlocked
    kind = int(found[_AUTH_TYPE][0]) if found[_AUTH_TYPE] else 0
    who = "생체 인증 필요" if kind == 2 else "화면 잠금 필요" if kind == 1 else "생체 인증이나 화면 잠금 필요"
    return who + (f", {found[_AUTH_TIMEOUT][0]}초 유지" if found[_AUTH_TIMEOUT] else ", 쓸 때마다") + unlocked


# ---------------------------------------------------------------------------- 공용 폴더

def public_files(out: str, user: int) -> list[StoreFile]:
    """`content query` 출력(MediaStore)에서 앱이 만든 파일 목록. 크기가 없는 줄은 폴더이다."""
    files = []
    for line in out.splitlines():
        m = _CONTENT_ROW.match(line.strip())
        if m is None or m["size"] == "NULL":
            continue
        volume = adbs.external_dir(user) if m["volume"] in ("external_primary", "NULL") else f"/storage/{m['volume'].upper()}"
        folder = "" if m["dir"] == "NULL" else m["dir"].strip("/") + "/"
        epoch = 0 if m["time"] == "NULL" else int(m["time"])
        name = folder.lstrip("/") + m["name"]
        files.append(StoreFile(storage.shown_name(f"public/{name}"), int(m["size"]), epoch, m["time"], ("shell", f"{volume}/{name}"), "pub"))
    return files


# ---------------------------------------------------------------------------- 연결한 기기

class DeviceSource:
    """연결한 Android 기기. 읽는 방식은 앱이 디버그 빌드인지, 기기가 루팅되었는지에 따라 정해진다."""

    kind = "device"
    dump: str | None = None

    def __init__(self, adb: Any, package: str, user: int | None = None, *, simulated: bool = False) -> None:
        self.adb, self.package = adb, package
        self.label = "기기"
        self._configured, self._user = user, user
        self._simulated = simulated
        self._readers: dict[str, storage.Reader] = {}
        self._sdk = 0
        self._denied = ""                                       # 앱 데이터 접근이 거부된 이유
        self._slow: Contents | None = None                      # 자주 바뀌지 않는 목록(키, 공용 폴더)의 지난 결과
        self._logs: deque[tuple[str, str, str]] = deque(maxlen=LOG_LINES)
        self._log_at = ""
        self._log_seen: set[tuple[str, str, str]] = set()       # 마지막 시각의 줄: 다음 조회에서 한 번 더 나온다

    def contents(self, everything: bool = True) -> Contents:
        """everything 이 거짓이면(변경 확인) 키 목록과 공용 폴더는 지난 결과를 쓰고, 거부된 접근도 다시 시도하지 않는다 (su 허용 창이 되풀이되지 않게)."""
        self.check()
        if self._user is None:
            self._user = adbs.detect_user(self.adb, self.package)
            if self._user is None:
                self.check()
                raise SourceError(NOT_INSTALLED.format(package=self.package))
        out = Contents()
        self._app_data(out, everything)
        self._external(out)
        if everything or self._slow is None:
            self._slow = self.public()
            self._keys(self._slow)
        out.files += self._slow.files
        out.ready += self._slow.ready
        out.issues.update(self._slow.issues)
        out.notes.update(self._slow.notes)
        self._log(out)
        out.files = attach_sides(out.files)
        if out.issues:                                          # 확인하는 동안 끊긴 것을 저장소의 문제로 적지 않는다
            self.check()
        return out

    def public(self) -> Contents:
        """공용 폴더의 파일 목록. 점검(adb.file_permissions)이 점검자가 표시한 자리를 찾을 때도 쓴다."""
        out = Contents()
        self._sdk = self._sdk or self._sdk_level()
        self._public(out)
        return out

    def check(self) -> None:
        ok, why = self.adb.available()
        if not ok:
            raise SourceError(NO_DEVICE.format(why=storage.shown_name(why)[:80]))

    def read(self, files: list[StoreFile]) -> list[Content]:
        """묶음 하나. 접근 방식이 다른 파일(앱 데이터, 외부 저장소)은 나누어 읽는다."""
        parts = [(i, suffix, f) for i, main in enumerate(files) for suffix, f in [("", main), *main.sides.items()] if suffix != "-shm"]
        got: dict[tuple[int, str], tuple[bytes | None, str]] = {}
        for via in dict.fromkeys(f.place[0] for _, _, f in parts):
            chosen = [(i, suffix, f) for i, suffix, f in parts if f.place[0] == via]
            asked = [(storage.DeviceFile(f.place[1], f.path, f.size), f.limit + 1) for _, _, f in chosen]
            for (i, suffix, _), answer in zip(chosen, self._reader(via).read(asked, READ_TIMEOUT)):
                got[i, suffix] = answer
        return [_content(f, lambda s, i=i: got[i, s]) for i, f in enumerate(files)]

    def _reader(self, via: str) -> storage.Reader:
        return self._readers.get(via) or storage.Reader(self.adb, pkg=self.package, user=self._user or 0, external=via)

    # --- 저장소별 목록 ---
    def _app_data(self, out: Contents, everything: bool) -> None:
        listing, how = (None, self._denied) if self._denied and not everything else storage.list_app_data(self.adb, self.package, self._user or 0)
        self._denied = "" if listing is not None else how
        prefix = "시뮬레이션 기기에서 읽음" if self._simulated else "기기에서 읽음"
        if listing is None:
            self.check()
            if everything and self._configured is None and adbs.detect_user(self.adb, self.package) is None:
                self._user = None
                raise SourceError(NOT_INSTALLED.format(package=self.package))
            self.label = f"{prefix}, 앱 데이터 제외"
            out.error = NO_ACCESS
            out.problems.append(f"앱 데이터: {how}")
            out.issues.update(dict.fromkeys(DATA_STORES, Issue(NO_ACCESS.partition(" → ")[0], "and-no-root")))
            return
        self.label = f"{prefix}, {_HOW.get(how, how)}"
        self._readers["app"] = storage.Reader(self.adb, how, self.package, self._user or 0)
        out.now = listing.now
        out.problems += listing.problems
        out.files += [_device_file(f, f.name, "app") for f in listing.files]

    def _external(self, out: Contents) -> None:
        listing, via, error = storage.list_external(self.adb, self.package, self._user or 0)
        if listing is None:
            out.issues["ext"] = Issue(f"외부 저장소 목록 조회 실패: {storage.shown_name(error)[:100]}")
            return
        base = adbs.external_dir(self._user or 0) if via == "shell" else f"/data/media/{self._user or 0}"
        place = re.compile(rf"{re.escape(base)}/(?:Android/(data|media|obb)/)?{re.escape(self.package)}/(.+)", re.S)
        for f in listing.files:
            if m := place.fullmatch(f.path):
                out.files.append(_device_file(f, storage.shown_name(f"external/{m[1] or 'root'}/{m[2]}"), via))
        out.problems += listing.problems
        out.now = out.now or listing.now

    def _public(self, out: Contents) -> None:
        if self._sdk < OWNER_SDK:
            out.issues["pub"] = Issue("Android 9 이하는 파일을 만든 앱을 기록하지 않음", "and-public")
            return
        where = f"owner_package_name='{self.package}'"
        try:
            answer = self.adb.shell(f"content query --user {self._user or 0} --uri content://media/external/file "
                                    "--projection _id:relative_path:_display_name:_size:date_modified:volume_name "
                                    f"--where {storage.shell_quote(where)}", timeout=30)
        except AdbError as e:
            answer = str(e)
        files = public_files(answer, self._user or 0)
        if not files and "Row:" not in answer and "No result found" not in answer:
            out.issues["pub"] = Issue(f"공용 폴더 조회 실패: {_first_line(answer)}", "and-public")
            return
        out.files += files[:PUBLIC_FILES]
        if len(files) > PUBLIC_FILES:
            out.notes["pub"] = f"나머지 {len(files) - PUBLIC_FILES:,}개 파일은 받지 않음"

    def _keys(self, out: Contents) -> None:
        if self._sdk < KEYSTORE_SDK:
            out.issues["key"] = Issue("Android 11 이하는 키 목록을 읽는 방법이 다름", "and-keystore-list")
            return
        app = self._readers.get("app")
        ways = {adbs.ACCESS_ADB_ROOT: ("shell",), adbs.ACCESS_SU_C: ("su",), adbs.ACCESS_SU_0: ("su0",)}.get(app.how if app else "", ("su", "su0"))
        asked = [(storage.DeviceFile(KEYSTORE_DB + s, KEYSTORE_DB + s, 0), DB_LIMIT) for s in ("", "-wal")]
        reasons = []
        for via in ways:
            (main, reason), (wal, _) = storage.Reader(self.adb, external=via).read(asked, 30)
            if main is not None:
                break
            reasons.append("파일 없음" if reason == "gone" else reason)
        else:
            out.issues["key"] = Issue(f"키 목록 읽기 실패: {storage.shown_name(reasons[0])[:100]}", "and-keystore-list")
            return
        uid = self._uid()
        try:
            if uid is None:
                raise ValueError("앱의 uid 확인 실패")
            out.ready.append(ReadyTable("key", "키 목록", keystore_table(main, wal or b"", uid)))
        except (sqlite3.Error, ValueError) as e:
            out.issues["key"] = Issue(f"키 목록 해석 실패: {storage.shown_name(str(e))[:100]}", "and-keystore-list")

    def _log(self, out: Contents) -> None:
        pids = adbs.app_pids(self.adb, self.package, self._user or 0)
        failed = ""
        lines: list[tuple[str, str, str]] = []
        for pid in (pids or [])[:adbs.MAX_LOG_PIDS]:
            try:
                answer = self.adb.logcat(["-d", "-v", "threadtime", *(["-T", self._log_at] if self._log_at else ["-t", "500"]), f"--pid={pid}"])
            except AdbError as e:
                failed = failed or str(e)
                continue
            lines += [(m[1], m[2].strip(), m[3]) for m in map(_LOG_LINE.match, answer.splitlines()) if m]
        fresh = sorted((line for line in lines if line not in self._log_seen), key=lambda line: line[0])
        self._logs.extend(fresh)
        if fresh:
            if fresh[-1][0] != self._log_at:
                self._log_at, self._log_seen = fresh[-1][0], set()
            self._log_seen |= {line for line in fresh if line[0] == self._log_at}
        if self._logs:
            out.ready.append(ReadyTable("log", "앱 로그", log_table(self._logs)))
        if failed or not self._logs:
            why = f"로그 조회 실패: {storage.shown_name(failed)[:100]}" if failed else "프로세스 목록 조회 실패" if pids is None else \
                "앱이 남긴 로그 없음" if pids else "앱이 실행 중이 아님, 앱을 실행한 뒤 다시 읽기"
            out.issues["log"] = Issue(why)
        if len(self._logs) == LOG_LINES:
            out.notes["log"] = f"최근 {LOG_LINES:,}줄만 표시"

    # --- 기기 정보 ---
    def _sdk_level(self) -> int:
        try:
            value = self.adb.shell("getprop ro.build.version.sdk").strip()
        except AdbError:
            return 0
        return int(value) if value.isdigit() else 0

    def _uid(self) -> int | None:
        """앱의 uid. keystore2 는 키의 주인을 이 번호로 적는다."""
        user, name = self._user or 0, storage.shell_quote(self.package)
        for command, rx in ((f"pm list packages -U --user {user} {name}", rf"(?m)^package:{re.escape(self.package)} uid:([\d,]+)"),
                            (f"dumpsys package {name} | grep userId=", r"userId=(\d+)")):
            try:
                m = re.search(rx, self.adb.shell(command))
            except AdbError:
                continue
            for uid in map(int, m[1].split(",") if m else ()):
                if uid // 100000 in (user, 0):
                    return user * 100000 + uid % 100000
        return None


def _device_file(f: storage.DeviceFile, path: str, via: str) -> StoreFile:
    return StoreFile(path, f.size, f.epoch, f.stamp or None, (via, f.path))


def _content(f: StoreFile, answer: Any) -> Content:
    """본 파일과 함께 있는 파일의 읽기 결과를 하나로. 상한보다 1바이트 더 읽어 잘렸는지 확인한다."""
    data, reason = answer("")
    if data is None:
        return Content(None, reason=reason)
    sides, cut = {}, len(data) > f.limit
    for suffix, side in f.sides.items():
        if suffix == "-shm":
            continue
        body, why = answer(suffix)
        if body is not None:
            sides[suffix], cut = body[:side.limit], cut or len(body) > side.limit
        elif why != "gone":
            reason = f"{suffix} 읽기 실패({why})"            # 최근 기록이 빠진 내용임을 화면에 알린다
    return Content(data[:f.limit], sides, reason, cut)


def _first_line(text: str) -> str:
    return storage.shown_name(next((line.strip() for line in text.splitlines() if line.strip()), "응답 없음"))[:100]


# ---------------------------------------------------------------------------- 저장해 둔 덤프

def dump_order(name: str) -> tuple[str, int]:
    """덤프 디렉터리 이름의 순서: 시각, 같은 초에 만든 것은 번호 순."""
    m = _DUMP_ID.fullmatch(name)
    return (m[1], int(m[3] or 1)) if m else ("", 0)


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def newest_dump(base: Path, kind: str, package: str, platform: str) -> tuple[Path, dict[str, Any]] | None:
    """이 앱의 끝난 덤프 중 가장 새것. 오류 없이 끝난 덤프를 먼저 찾고, 없으면 중간에 끝난 덤프를 쓴다."""
    try:
        names = [p.name for p in base.iterdir() if (m := _DUMP_ID.fullmatch(p.name)) and m[2] == kind]
    except OSError:
        return None
    partial = None
    for name in sorted(names, key=dump_order, reverse=True):
        try:
            manifest = json.loads((base / name / MANIFEST).read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):       # 목록 파일이 없으면 진행 중이거나 끝나지 못한 덤프
            continue
        if not isinstance(manifest, dict) or manifest.get("package") != package or manifest.get("platform") != platform or not isinstance(manifest.get("files"), list):
            continue
        if not manifest.get("error"):
            return base / name, manifest
        partial = partial or (base / name, manifest)
    return partial


def dumped(folder: Path, entries: Iterable[Any]) -> Iterator[tuple[dict[str, Any], Path, int]]:
    """덤프 목록의 (항목, 저장한 파일, 크기). 목록은 고쳐졌을 수 있어 형식이 다르거나 덤프 폴더 밖을 가리키는 항목은 뺀다."""
    base = folder.resolve()
    for entry in entries:
        name = str(entry.get("file") or "") if isinstance(entry, dict) else ""
        if not name or "\0" in name:
            continue
        try:
            path = (base / name).resolve()
        except (OSError, ValueError):
            continue
        if path.is_relative_to(base):
            size = entry.get("size")
            yield entry, path, size if isinstance(size, int) and size > 0 else 0


class DumpSource:
    """evidence/dump 에 저장한 앱 파일. iOS 는 앱 파일과 Keychain 덤프를 함께 쓴다."""

    kind = "dump"

    def __init__(self, evidence_dir: str | Path, package: str, platform: str, hint: str = "") -> None:
        self.base = Path(evidence_dir) / DUMP_DIR
        self.package, self.platform = package, platform
        self.label = "덤프"
        self.hint = hint                                        # 기기에서 바로 읽지 않은 이유나, 바로 읽는 방법
        self.dump: str | None = None

    def contents(self, everything: bool = True) -> Contents:
        files = newest_dump(self.base, "files", self.package, self.platform)
        keychain = newest_dump(self.base, "keychain", self.package, self.platform) if self.platform == "ios" else None
        if files is None and keychain is None:
            raise SourceError(NO_DUMP_IOS if self.platform == "ios" else NO_DEVICE.format(why="저장한 덤프도 없음"))
        out = Contents()
        self.dump = (files or keychain)[0].name
        self.label = f"덤프 {self.dump}"
        if files is not None:
            self._files(out, *files)
        else:
            out.error = NO_DUMP_IOS
        if keychain is not None:
            saved = keychain[0] / KEYCHAIN
            out.files.append(StoreFile(KEYCHAIN, _size(saved), 0, keychain[0].name, saved, "kc"))
        elif self.platform == "ios":
            out.issues["kc"] = Issue("저장한 Keychain 덤프 없음, 덤프 탭에서 Keychain 저장 후 다시 읽기", "ios-keychain-auth")
        if self.platform == "android":
            for store, manual in (("pub", "and-public"), ("key", "and-keystore-list"), ("log", None)):
                out.issues[store] = Issue("덤프에 들어 있지 않음, 기기를 연결하면 읽음", manual)
        return out

    def _files(self, out: Contents, folder: Path, manifest: dict[str, Any]) -> None:
        for entry, saved, size in dumped(folder, manifest["files"]):
            source = str(entry.get("source") or "")
            if not source:
                continue
            path = source.removeprefix("data/" if self.platform == "android" else "container/")
            modified = entry.get("modified")
            out.files.append(StoreFile(storage.shown_name(path), size, modified if isinstance(modified, int) else 0, folder.name, saved, protection=str(entry.get("protection") or "")))
        out.files = attach_sides(out.files)
        skipped = [s for s in manifest["skipped"] if isinstance(s, dict)] if isinstance(manifest.get("skipped"), list) else []
        out.problems += [storage.shown_name(f"{s.get('source')}: {s.get('reason')}") for s in skipped[:50]]
        if len(skipped) > 50:
            out.problems.append(f"나머지 {len(skipped) - 50:,}개")
        if manifest.get("error"):
            out.error = f"중간에 끝난 덤프 ({storage.shown_name(str(manifest['error']))[:100]}) → 저장된 파일만 표시"

    def read(self, files: list[StoreFile]) -> list[Content]:
        return [_content(f, lambda s, f=f: read_saved((part := f.sides[s] if s else f).place, part.limit + 1)) for f in files]

    def raw(self, items: list[tuple[StoreFile, int]], timeout: float = 0) -> list[tuple[bytes | None, str]]:
        """[(파일, 상한)] → [(내용 또는 None, 실패 사유)]. 점검(ios.storage_scan)이 상한을 정해 읽을 때 쓴다."""
        return [read_saved(f.place, limit) for f, limit in items]


def read_saved(path: Path, limit: int) -> tuple[bytes | None, str]:
    try:
        with open(path, "rb") as stream:
            return stream.read(limit), ""
    except FileNotFoundError:
        return None, "덤프 파일 없음"
    except OSError as e:
        return None, f"덤프 파일 읽기 실패({e.strerror or type(e).__name__})"


# ---------------------------------------------------------------------------- 시뮬레이션 iOS 앱

class DemoIosSource:
    """시뮬레이션 iOS 앱의 저장소: 기기와 덤프 없이 화면과 시험에 쓰는 자료 (Android 는 시뮬레이션 adb 를 DeviceSource 로 읽는다)."""

    kind = "device"
    dump: str | None = None
    label = "시뮬레이션 기기에서 읽음"
    PASSWORD, TOKEN, CARD = "hunter2!x", "Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u", "4111-1111-1111-1111"

    def __init__(self, package: str) -> None:
        plist = plistlib.dumps
        secret = {"class": "일반 비밀번호", "account": "alice.kim@demo.test", "access_group": package}
        self.files: dict[str, bytes] = {
            f"Library/Preferences/{package}.plist": plist({"user_id": "alice.kim@demo.test", "user_pw": self.PASSWORD, "auth_token": self.TOKEN,
                                                           "launchCount": 12, "darkMode": False}, fmt=plistlib.FMT_BINARY),
            "Library/Application Support/DemoApp.sqlite": _demo_core_data(self.CARD),
            "Library/Caches/profile.json": json.dumps({"name": "김데모", "phone": "010-1234-5678", "grade": "BASIC"}, ensure_ascii=False).encode("utf-8"),
            "Documents/pin.txt": b"pin=482913\n",
            "Library/WebKit/WebsiteData/note.txt": b"lang=ko\n",
            "tmp/upload.csv": f"name,card\n김데모,{self.CARD}\n".encode("utf-8"),
            KEYCHAIN: json.dumps([{**secret, "service": package, "accessible": "Always", "synchronizable": True, "value": self.TOKEN},
                                  {**secret, "service": f"{package}.bio", "accessible": "WhenUnlockedThisDeviceOnly", "value": None}]).encode("utf-8"),
            f"group/group.{package}/Library/Preferences/group.{package}.plist": plist({"session_token": self.TOKEN, "widget": "balance"}, fmt=plistlib.FMT_BINARY),
        }

    def contents(self, everything: bool = True) -> Contents:
        return Contents(files=[StoreFile(path, len(data), 1_762_992_000, "demo", path, "kc" if path == KEYCHAIN else "", protection=self._protection(path)) for path, data in self.files.items()])

    @staticmethod
    def _protection(path: str) -> str:
        return "" if path == KEYCHAIN else "NSFileProtectionNone" if path == "Documents/pin.txt" else "NSFileProtectionCompleteUntilFirstUserAuthentication"

    def read(self, files: list[StoreFile]) -> list[Content]:
        return [Content(self.files[f.place]) if f.place in self.files else Content(None, reason="gone") for f in files]

    def raw(self, items: list[tuple[StoreFile, int]], timeout: float = 0) -> list[tuple[bytes | None, str]]:
        return [(self.files[f.place][:limit], "") for f, limit in items]


def _demo_core_data(card: str) -> bytes:
    with storage.private_dir() as folder:
        path = folder / "demo.sqlite"
        with closing(sqlite3.connect(path)) as conn, conn:
            conn.execute("CREATE TABLE ZACCOUNT (Z_PK INTEGER PRIMARY KEY, ZEMAIL VARCHAR, ZCARDNUMBER VARCHAR)")
            conn.execute("INSERT INTO ZACCOUNT VALUES (1, 'alice.kim@demo.test', ?)", (card,))
        return path.read_bytes()


# ---------------------------------------------------------------------------- 소스 고르기

Source = Any                                # DeviceSource | DumpSource | DemoIosSource | ios_source.SshSource


def open_source(target: Any, adb: Any, *, retry: bool = True) -> Source:
    """지금 읽을 수 있는 곳: Android 는 연결한 기기, iOS 는 SSH 계정을 등록한 기기. 없거나 접속할 수 없으면 가장 새 앱 파일 덤프.

    retry: 방금 실패한 SSH 접속도 바로 다시 해 본다 (사용자가 다시 읽기를 누름).
    """
    package, platform = str(target.package or ""), target.platform
    if not package:
        raise SourceError("점검할 앱이 정해지지 않음 → 프로젝트 설정의 target.package 에 패키지 이름이나 번들 ID 입력")
    simulated = str(target.device or "") == "demo"
    if platform == "ios":
        return DemoIosSource(package) if simulated else _open_ios(target, package, retry)
    if not adbs.valid_package(package):
        raise SourceError(f"패키지 이름 형식 오류: {storage.shown_name(package)[:80]} → target.package 확인")
    try:
        user = adbs.android_user(target)
    except ValueError as e:
        raise SourceError(f"{e} → target.extra.user 확인") from e
    ok, why = adb.available() if adb is not None else (False, "adb 없음")
    if ok:
        return DeviceSource(adb, package, user, simulated=simulated)
    if newest_dump(Path(target.evidence_dir) / DUMP_DIR, "files", package, platform) is None:
        raise SourceError(NO_DEVICE.format(why=storage.shown_name(str(why))[:80]))
    return DumpSource(target.evidence_dir, package, platform)


def _open_ios(target: Any, package: str, retry: bool) -> Source:
    from .ios_source import SshSource, chosen_account, hint

    try:
        account = chosen_account(target)
        if account is None:
            return DumpSource(target.evidence_dir, package, "ios", hint(target))
        source = SshSource(account, target.evidence_dir, package, retry=retry)
        source.check()
        return source
    except SourceError as e:                                    # 접속할 수 없으면 저장해 둔 덤프를 이유와 함께 보인다
        if not any(newest_dump(Path(target.evidence_dir) / DUMP_DIR, kind, package, "ios") for kind in ("files", "keychain")):
            raise
        return DumpSource(target.evidence_dir, package, "ios", str(e))
