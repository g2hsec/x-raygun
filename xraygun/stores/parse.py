"""앱이 남긴 파일 하나를 이름과 값의 표로 바꾼다: 저장소 화면, 명령줄, 덤프 보기가 함께 쓴다.

- 형식을 읽는 함수는 checks.android_storage 의 것을 그대로 쓰고, 여기서는 표의 모양(열, 행, 형식)과 읽지 못한 사유만 정한다
- 드러난 값인지는 exposure 가 정하고, 저장소 점검이 이름을 보고 취약으로 판정한 값(해시로 저장한 비밀번호 등)도 함께 표시한다. 값은 원문 그대로 두며 가리지 않는다
- 파일은 앱이 적은 자료이므로 믿지 않는다: DB 는 PC 의 임시 사본을 조회만 하고, XML 개체와 객체 역직렬화는 쓰지 않으며, 행·글자·시간을 제한한다
"""
from __future__ import annotations

import base64
import csv
import io
import json
import plistlib
import posixpath
import re
import sqlite3
import struct
import time
import zipfile
import zlib
from bisect import bisect_right
from collections import Counter, deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import lru_cache
from itertools import islice
from typing import Any, NamedTuple

from .. import exposure, known
from ..checks import adb
from ..checks import android_storage as storage

ROWS = 5000                     # 표 하나에 담는 행 수 (전체 행 수는 total 에 따로 적는다)
MORE_ROWS = 500                 # 그 밖의 행 가운데 드러난 값이 있어 더 담는 행 수
ALIKE_ROWS = 50                 # 더 담는 행 가운데 같은 열에 같은 종류의 값이 있는 행 수
CELL_CHARS = 64 * 1024          # 칸 하나에 담는 글자 수
CELLS = 2_000_000               # 파일 하나에서 만드는 칸 수
COLUMNS = 200                   # JSON·plist·CSV 표의 열 수
TABLES = 5000                   # 파일 하나의 표 수 (대화방마다 표를 만드는 앱도 모두 싣는다)
SECONDS = 20.0                  # 파일 하나를 읽는 시간
EXPOSE_SECONDS = 10.0           # 그 가운데 드러난 값인지 확인하는 시간
MORE_SECONDS = 4.0              # 표에 담지 않는 행에서 드러난 값을 찾는 시간
PIECE_CHARS = 128 * 1024        # 표 밖의 글에서 값을 찾을 때 한 번에 보는 글자 수
OVERLAP = 1024                  # 조각의 경계에 걸친 값을 놓치지 않게 겹쳐 보는 글자 수
FOUND = 500                     # 표 밖에서 찾은 값의 수 (한 자리에서는 ALIKE_ROWS 까지)
DECODED = "풀어 쓴 내용"
HEX_BYTES = 32                  # 이진 값에서 보여 주는 앞부분
PLIST_ITEMS = 1_000_000         # plist 하나에서 읽는 항목 수
PAD_BYTES = 2 * storage.DB_FILE_BYTES       # 끝이 잘린 DB 를 원래 크기로 늘리는 상한
MAC_EPOCH = datetime(2001, 1, 1)
CHROME_EPOCH = datetime(1601, 1, 1)

OK, LOCKED, UNREAD, BINARY, EMPTY = "ok", "locked", "unread", "binary", "empty"
# 형식의 코드와 화면에 적는 이름
KINDS = {
    "prefs": "SharedPreferences", "esp": "EncryptedSharedPreferences", "datastore": "DataStore", "protobuf": "protobuf", "sqlite": "SQLite",
    "sqlcipher": "암호화 DB", "mmkv": "MMKV", "leveldb": "LevelDB", "indexeddb": "IndexedDB", "cookies": "쿠키", "json": "JSON", "xml": "XML",
    "plist": "plist", "csv": "CSV", "log": "로그", "text": "글", "web": "웹 문서", "http": "HTTP 캐시", "zip": "압축 파일", "media": "사진, 소리, 영상",
    "code": "실행 파일", "cert": "인증서", "pdf": "PDF", "key": "키 파일", "keystore": "키 저장소 파일", "keychain": "Keychain", "realm": "Realm",
    "objectbox": "ObjectBox", "java": "Java 직렬화", "encfile": "EncryptedFile", "sealed": "암호화 또는 압축 자료", "framework": "WebView 구성",
    "binary": "이진 파일", "empty": "빈 파일"}

KV = [("이름", ""), ("형식", ""), ("값", "")]
FACTS = [("항목", ""), ("값", "")]
COOKIES = [("host", ""), ("name", ""), ("value", ""), ("HttpOnly", ""), ("Secure", ""), ("path", ""), ("만료", "")]
_NAME_HEADS = ("이름", "항목", "계정", "별칭")            # 이 모듈과 sources 가 만드는 표에서 값의 이름을 적은 열
_ZEROS = str.maketrans("123456789", "000000000")
_LONG_NUMBER = re.compile(r"\d[\d\-. ]{4,}\d")
_CLEAR_TEXT = re.compile(rb"(?:[\t\r\n\x20-\x7e]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}){16,}|(?:[\x20-\x7e]\0){8,}")
_JSON_TYPES = {bool: "boolean", int: "int", float: "float", str: "string", bytes: "bytes", dict: "object", list: "array", type(None): "null"}
_PLIST_TYPES = {bool: "Bool", int: "Int", float: "Double", str: "String", bytes: "Data", dict: "Dict", list: "Array", datetime: "Date", type(None): ""}


@dataclass(slots=True)
class Cell:
    v: str                      # 보여 주는 글 (원문)
    x: bool = False             # 원문 그대로 드러난 값인지
    t: str = ""                 # 드러난 값의 종류 (비밀번호, 토큰, 카드번호)
    m: bool = False             # 점검자가 민감하다고 표시한 값인지 (known.Mark)
    auto: str | None = None     # 표시한 값이 표시와 관계없이 이미 드러난 값이었으면 그 종류


@dataclass
class Table:
    name: str
    cols: list[tuple[str, str]]                         # (열 이름, 형식)
    rows: list[list[Cell]]                              # ROWS 까지와, 그 밖의 행 가운데 드러난 값이 있는 행
    total: int                                          # 실제 행 수
    cut: bool = False                                   # 담지 못한 행이 있는지
    key: list[int] = field(default_factory=list)        # 행을 구분하는 열. 비어 있으면 행 전체로 비교
    own: bool = False                                   # 열의 이름을 앱이 정한 표인지 (DB, JSON 목록, CSV)


@dataclass
class Parsed:
    kind: str                   # KINDS 의 코드
    state: str                  # ok | locked | unread | binary | empty
    reason: str = ""            # 읽지 못한 이유와 일부만 읽은 부분
    tables: list[Table] = field(default_factory=list)


class _Entry(NamedTuple):
    """이름과 값으로 된 표의 한 행. leaf, parent: 드러난 값인지 볼 때 쓰는 안쪽 이름과 바깥 이름, beside: 같은 묶음에 이 값의 IV 를 함께 적었는지."""
    name: str
    type: str
    value: str | Cell
    leaf: str = ""
    parent: str = ""
    beside: bool = False


class Marked(NamedTuple):
    """파일 하나에서 점검자의 표시가 맞은 곳: 이름으로 표시했으면 그 이름마다, 값으로 표시했으면 그 값마다 하나."""
    name: str                   # 처음 나온 자리의 이름
    value: str
    why: str                    # 증적에 적는 까닭
    level: str                  # fail | review(다른 숫자와 우연히 같을 수 있는 자리)
    count: int                  # 맞은 칸의 수


def parse_file(path: str, data: bytes, *, platform: str, cut: bool = False, sides: dict[str, bytes] | None = None, quick: bool = False) -> Parsed:
    """파일 하나의 표. 형식을 모르거나 손상된 파일도 예외 없이 상태와 사유로 돌려준다.

    path: 앱 데이터 디렉터리 기준 상대 경로. cut: 크기 상한 때문에 뒷부분이 없는 자료.
    sides: 이름이 이어지는 짝 파일의 내용 ("-wal", "-journal", "-shm", ".crc"). quick: 드러난 값인지 확인하지 않는다 (표시만 찾을 때).
    """
    work = _Work(path, platform, cut, sides or {})
    if quick:
        work.expose_left = work.more_left = 0.0
    try:
        kind, state = work.content(data)
    except Exception as e:  # noqa: BLE001  해석기의 예외가 다른 파일의 표시까지 막지 않게 그 파일만 읽지 못한 것으로 둔다
        kind, state = "binary", UNREAD
        work.note(f"해석 중 오류({type(e).__name__}), 읽을 수 있는 글자만 표시")
        work.strings(data, "파일에서 찾은 글" if work.tables else "")
    work.outside()
    mark_tables(path, work.tables)
    if state == OK and not any(t.total for t in work.tables) and kind != "sqlite" and not work.notes:
        state = EMPTY
    if cut and state != BINARY:
        work.note(f"파일이 커서 앞 {storage.human(len(data))}만 읽음")
    if work.unchecked:
        work.note(f"시간 상한으로 노출 여부를 확인하지 못한 값 {work.unchecked:,}개")
    if work.long:
        work.note(f"{CELL_CHARS // 1024} KB보다 긴 값 {work.long:,}개는 앞부분만 표시")
    return Parsed(kind, state, "; ".join(work.notes), work.tables)


def name_column(cols: list[tuple[str, str]], own: bool = False) -> int | None:
    """값의 이름을 적은 열. 없으면 열의 이름이 곧 값의 이름이다 (DB, JSON 목록, CSV)."""
    heads = [name for name, _ in cols]
    if cols == COOKIES:
        return 1
    return None if own else next((heads.index(name) for name in _NAME_HEADS if name in heads), None)


def value_name(table: Table, cells: list[Cell], col: int) -> str:
    """값 하나의 이름: 이름과 값으로 된 표의 값은 그 행의 이름, 나머지는 `표.열`. 점검자가 이름으로 표시한 자리(known.Mark)를 찾는 데 쓰므로 줄이지 않는다."""
    at = name_column(table.cols, table.own)
    name = cells[at].v if at is not None and table.cols[col][0] in ("값", "value") and at < len(cells) else ""
    name = name or table.cols[col][0]
    return f"{table.name}.{name}" if table.name else name


def marks(path: str, tables: Iterable[Table]) -> Iterator[tuple[list[Cell], int, str, known.Mark | known.Match]]:
    """점검자의 표시가 맞은 칸: (행, 열, 이름, 표시). 한 칸에 둘이 맞으면 이름으로 한 표시가 먼저다. 빈 칸에는 저장한 값이 없다."""
    names, marking = known.marks_of(path), known.marking()
    if not names and not marking:
        return
    for table in tables:
        fixed = None if name_column(table.cols, table.own) is not None else [value_name(table, [], col) for col in range(len(table.cols))]
        if fixed is not None and not marking and names.keys().isdisjoint(fixed):
            continue
        for cells in table.rows:
            for col, c in enumerate(cells):
                if not c.v or c.v.isspace():
                    continue
                name = "" if not names else fixed[col] if fixed is not None else value_name(table, cells, col)
                if (mark := names.get(name) or known.marked_in(c.v)) is not None:
                    yield cells, col, name or value_name(table, cells, col), mark


def mark_tables(path: str, tables: Iterable[Table]) -> None:
    """점검자가 표시한 이름과 값의 칸을 강조한다. 칸은 여러 표가 함께 쓸 수 있으므로(sources.log_cell) 고치지 않고 새로 만든다."""
    for cells, col, _, mark in marks(path, tables):
        c = cells[col]
        auto = c.auto if c.m else c.t if c.x else None
        label = mark.label if isinstance(mark, known.Mark) else mark.value.label if mark.value.label != known.MARKED else ""
        cells[col] = Cell(c.v, True, label or auto or known.MARKED, True, auto)


def unmark_tables(tables: Iterable[Table]) -> bool:
    """표시로 강조한 칸을 표시하기 전으로 되돌린다. 반환: 표시가 없어도 드러난 값인지 다시 읽어 확인할 칸이 있는지."""
    doubt = False
    for table in tables:
        for cells in table.rows:
            for col, c in enumerate(cells):
                if c.m:
                    cells[col] = Cell(c.v, c.auto is not None, c.auto or "")
                    doubt |= c.auto is not None
    return doubt


def marked(path: str, data: bytes, *, platform: str, cut: bool = False, sides: dict[str, bytes] | None = None) -> list[Marked]:
    """저장소 점검이 증적으로 쓰는, 파일 하나에서 표시가 맞은 곳. 화면과 같은 해석을 쓰므로 표에 강조한 칸은 모두 여기에 든다."""
    if not known.marks_of(path) and not known.marking():
        return []
    return marked_in(path, parse_file(path, data, platform=platform, cut=cut, sides=sides, quick=True).tables)


def marked_in(path: str, tables: Iterable[Table]) -> list[Marked]:
    out: dict[tuple[str, str], Marked] = {}
    for cells, col, name, mark in marks(path, tables):
        text = cells[col].v
        if isinstance(mark, known.Mark):
            key, made = ("name", name), Marked(name, text, mark.why, "fail", 1)
        else:
            key, made = ("value", mark.value.value), Marked(name, text[mark.start:mark.end], mark.desc, mark.level, 1)
        old = out.get(key)
        out[key] = made if old is None else (made if old.level != "fail" and made.level == "fail" else old)._replace(count=old.count + 1)
    return list(out.values())


def _sealed(owners: frozenset[tuple[str, ...]], name: str) -> bool:
    return bool(owners) and (() in owners or tuple(storage.name_tokens(name)) in owners)


def cell(name: str, value: str, *, table: str = "", type: str = "", soft: bool = False, beside: bool = False) -> Cell:        # noqa: A002  열 이름과 같은 말
    """이름과 함께 저장한 값 하나의 칸.

    beside: 같은 묶음에 이 값의 IV 를 함께 적었는지 (저장소 점검이 암호문으로 보는 값은 드러난 값으로 표시하지 않는다).
    table: 이름을 담은 표나 객체의 이름 (`password` 안의 `value`), type: 열의 형식.
    soft: 화면 문구나 설정 항목일 수도 있는 자리(XML, CSV). 값이 비밀값의 모양일 때만 이름으로 판단한다.
    """
    text = _shown(value)
    if type.lower() in ("boolean", "bool") or not _worth(name, text, table):
        return Cell(text)
    if beside and not known.find_in(name, text) and storage.unread(name, value, True) in storage.CLOSED_NOTES:
        return Cell(text)
    exposed, label = exposure.of(name, text)
    if not exposed and table and _carrier(name):
        exposed, label = exposure.of(table, text)
        if not exposed and _convicted(table, text, True):
            exposed, label = True, exposure.name_label(table)
    if not exposed and _convicted(name, text, soft):
        exposed, label = True, exposure.name_label(name)
    return Cell(text, exposed, label)


def _convicted(name: str, text: str, soft: bool) -> bool:
    """저장소 점검이 이름을 보고 취약으로 판정하는 값인지. exposure 는 해시나 화면 문구로 보이는 값을 빼지만, 판정의 근거가 된 값은 표에서도 찾을 수 있어야 한다."""
    if storage.stored_level(name, text) != "strong" or not storage.meaningful(text, name) or storage._EPOCH.match(text.strip()) or soft and not storage.looks_secret(text):
        return False
    return text.lstrip()[:1] not in ("{", "[") or storage._parse_json(text) is None         # 객체는 안쪽 이름으로 판정한다


def expose_free_text(text: str) -> list[tuple[int, int, str]]:
    """로그 줄이나 본문에서 드러난 값의 (시작, 끝, 종류). 부호화만 한 값(`payload=eyJ1c2Vy…`)은 풀어서 확인한다."""
    found = exposure.spans(text)
    for m in storage._PACKED_RUN.finditer(text):
        if m.end() - m.start() >= 24 and not any(start < m.end() and m.start() < end for start, end, _ in found) and (label := exposure.of("", m.group())[1]):
            found.append((*m.span(), label))
    return sorted(found)


def _worth(name: str, text: str, table: str) -> bool:
    """드러난 값일 수 있는지의 빠른 확인. 짧은 값은 이름이 민감할 때만 본다."""
    if len(text) >= 6 or known.find(text):
        return True
    names = (name, table) if table and _carrier(name) else (name,)
    return any(storage.stored_kind(n) or storage.personal_name(n, text) for n in names) and storage.meaningful(text, name)


def _carrier(name: str) -> bool:
    """값을 담는 자리라는 뜻뿐인 이름인지 (value, data). 무엇의 값인지는 바깥 이름이 말한다."""
    return not name or storage._tokens(name) <= storage._CARRIERS - {"token", "secret"}


@lru_cache(maxsize=8192)
def _neutral(name: str) -> bool:
    """값이 무엇이어도 민감하지 않은 이름인지. 표에 담지 않는 많은 행을 빨리 거르는 데 쓴다."""
    return not (storage.stored_kind(name) or storage._personal_kinds(name) or storage._PERSONAL_KO.search(name) or {"ci", "di"} & set(adb.name_tokens(name)))


known.on_change(_neutral.cache_clear)          # 지정한 이름이 바뀌면 다시 판단한다


def _clear_text(data: bytes) -> str:
    """암호화하거나 압축한 자료에서 글로 이어진 부분. 무작위 바이트에도 짧은 글자열은 생기므로 긴 것만 본다."""
    return "\n".join(m.group().decode("utf-16-le" if b"\0" in m.group() else "utf-8", "ignore") for m in _CLEAR_TEXT.finditer(data))


def _shown(text: str) -> str:
    return storage._clean(text[:CELL_CHARS])


def _size(size: int) -> str:
    return f"{size:,}바이트"


def _hex(data: bytes) -> str:
    return data[:HEX_BYTES].hex(" ") + (" …" if len(data) > HEX_BYTES else "")


# =============================================================================
# 파일 하나의 작업 상태
# =============================================================================

class _Work:
    """파일 하나를 읽는 동안의 표, 사유, 남은 시간."""

    def __init__(self, path: str, platform: str, cut: bool, sides: dict[str, bytes]) -> None:
        self.path, self.platform, self.cut, self.sides = path, platform, cut, sides
        self.base = posixpath.basename(path)
        self.tables: list[Table] = []
        self.notes: list[str] = []
        self.long = self.unchecked = 0
        self.cells = CELLS
        self.where = ""                                 # 압축 파일 안의 자료이면 그 파일 이름
        self.found: list[tuple[str, str, Cell]] = []    # 표 밖에서 찾은 (자리, 값, 앞뒤 글)
        self.places: Counter[str] = Counter()
        self.more_left = MORE_SECONDS
        self.sketch: tuple[set[str], list[str]] | None = None       # 드러난 값인지 확인하지 않고 (민감한 이름, 글) 만 모으는 중
        self.left = storage.INFLATE_LIMIT
        self.deadline = time.monotonic() + SECONDS
        self.expose_left = EXPOSE_SECONDS

    def late(self) -> bool:
        return time.monotonic() > self.deadline

    def note(self, text: str) -> None:
        text = storage.single_line(storage._clean(text))[:300]
        if text and text not in self.notes and len(self.notes) < 20:
            self.notes.append(text)

    # --- 칸 ---
    def _timed(self, make: Callable[[], Cell], text: str) -> Cell:
        """드러난 값인지 확인하는 시간을 파일 단위로 제한한다."""
        if len(text) > CELL_CHARS:
            self.long += 1
            self.search(text[CELL_CHARS - OVERLAP:], "긴 값의 뒷부분")
        if self.expose_left <= 0:
            self.unchecked += 1
            return Cell(_shown(text))
        began = time.monotonic()
        try:
            return make()
        finally:
            self.expose_left -= time.monotonic() - began

    def cell(self, name: str, value: str, table: str = "", type: str = "", soft: bool = False, beside: bool = False) -> Cell:     # noqa: A002
        if self.sketch is not None:
            names = (n for n in (name, table if _carrier(name) else "") if n and not _neutral(n.translate(_ZEROS)) and (storage.stored_kind(n) or storage.personal_name(n, value[:200])))
            self.sketch[0].update(names if value else ())
            self.sketch[1].append(value[:CELL_CHARS])
            return Cell("")
        made = self._timed(lambda: cell(name, value, table=table, type=type, soft=soft, beside=beside), value)
        if made.x:
            self.peel(name, made.v, made.t)
        return made

    def free(self, text: str) -> Cell:
        """이름 없이 적은 글(로그 줄, 본문)의 칸."""
        if self.sketch is not None:
            self.sketch[1].append(text[:CELL_CHARS])
            return Cell("")

        def make() -> Cell:
            shown = _shown(text)
            found = expose_free_text(shown) if len(shown) >= 6 else []
            for start, end, label in found:
                self.peel("", shown[start:end], label)
            return Cell(shown, bool(found), found[0][2] if found else "")
        return self._timed(make, text)

    def label(self, name: str) -> Cell:
        """이름의 칸. 주소, 이메일, 토큰을 이름으로 쓰는 저장소가 있어 낱말로 된 짧은 이름이 아니면 드러난 값인지 본다."""
        made = self.free(name) if len(name) >= 24 or re.search(r"[@=:]|\d{3}", name) else None
        return Cell(_shown(name)) if made is None or self.sketch is not None else made

    def entry(self, e: _Entry, soft: bool = False) -> list[Cell]:
        value = e.value if isinstance(e.value, Cell) else self.cell(e.leaf or e.name, e.value, e.parent, e.type, soft, e.beside)
        return [self.label(e.name), Cell(e.type), value]

    def row(self, columns: list[str], texts: list[str | Cell], pair: tuple[int | None, set[int]], table: str, soft: bool = False) -> list[Cell]:
        """열 이름이 있는 표의 한 행. pair: 이름과 값을 나누어 담는 열이 있으면 이름 열의 값을 값 열의 이름으로 본다."""
        key_at, value_ats = pair
        own = texts[key_at] if key_at is not None else ""
        name = "" if (own.v if isinstance(own, Cell) else own).isdigit() else own.v if isinstance(own, Cell) else own
        out = []
        owners = storage.seal_owners((c, t) for c, t in zip(columns, texts) if isinstance(t, str))
        for i, text in enumerate(texts):
            if isinstance(text, Cell):
                out.append(text)
                continue
            made = self.cell(name, text, table, soft=True) if name and i in value_ats else None
            out.append(made if made is not None and made.x else self.cell(columns[i], text, table, soft=soft, beside=_sealed(owners, columns[i])))
        return out

    # --- 표 ---
    def most(self, width: int) -> int:
        """열이 width 개인 표에 담을 수 있는 행 수. 열이 아주 많은 표가 메모리를 다 쓰지 않게 파일 전체의 칸 수도 제한한다."""
        return min(ROWS, max(0, self.cells) // max(1, width))

    def fill(self, name: str, cols: list[tuple[str, str]], rows: Iterable[Any], make: Callable[[Any], list[Cell]], key: Iterable[int] = (),
             last: bool = False) -> Table:
        """행의 원자료를 끝까지 세고 ROWS 까지만 칸으로 만든다. 나머지 행은 드러난 값이 있을 때만 담는다. last: 앞이 아니라 끝의 행을 남긴다 (뒤에 이어 적는 기록)."""
        most = self.most(len(cols))
        kept: Any = deque()
        names, blank = known.marks_of(self.path) if name_column(cols) is not None else {}, Table(name, cols, [], 0)
        more = _More(self, make, (lambda cells: any(value_name(blank, cells, col) in names for col in range(len(cells)))) if names else None)
        total, whole = 0, True
        for row in rows:
            total += 1
            if last or total <= most:
                kept.append(row)
            else:
                more.push(row)
            if len(kept) > most:
                more.push(kept.popleft())
            if total % 1024 == 0 and self.late():
                whole = False
                self.note("시간 상한으로 일부만 읽음")
                break
        self.cells -= len(kept) * len(cols)
        shown = [make(row) for row in kept]
        extra = more.done(shown)
        if total > most:
            self.note(f"행이 많아 {'마지막' if last else '앞'} {most:,}행{f'과 드러난 값이 있는 {len(extra):,}행' if extra else ''}만 표시" + (f"({name})" if name else ""))
        heads = [(_shown(title), kind) for title, kind in cols]
        return Table(_shown(name), heads, [*extra, *shown] if last else [*shown, *extra], total, self.cut or not whole or total > most, list(key))

    def add(self, table: Table, keep: bool = False) -> None:
        """keep: 점검자가 표시한 열이 있는 표는 상한을 넘어도 싣는다."""
        if keep or len(self.tables) < TABLES:
            self.tables.append(table)
            if self.expose_left > 0:
                self.search("\n".join([table.name, *(title for title, _ in table.cols)]), "표나 열의 이름")        # 이메일이나 전화번호로 표를 만드는 앱
        else:
            self.note(f"표가 {TABLES:,}개보다 많아 일부만 표시")

    def pairs(self, items: Iterable[tuple[str, str]], name: str = "", unique: bool = True, soft: bool = False) -> None:
        """형식을 모르는 이름과 값의 표. unique: 이름이 겹치지 않는 자료인지."""
        self.add(self.fill(name, [KV[0], KV[2]], items, lambda p: [self.label(p[0]), self.cell(p[0], p[1], soft=soft)], [0] if unique else []))

    def facts(self, items: Iterable[tuple[str, str | Cell]]) -> None:
        """읽을 수 없는 파일의 종류와 크기처럼 도구가 확인한 내용의 표."""
        rows = [[Cell(name), value if isinstance(value, Cell) else Cell(value)] for name, value in items]
        self.add(Table("", FACTS, rows, len(rows), key=[0]))

    def lines(self, text: str, name: str = "") -> None:
        rows = enumerate(text.splitlines(), 1)
        self.add(self.fill(name, [("줄", "INTEGER"), ("내용", "")], ((n, line) for n, line in rows if line.strip()),
                           lambda r: [Cell(str(r[0])), self.free(r[1])], [0]))

    def strings(self, data: bytes, name: str = "") -> None:
        """형식을 모르는 자료에서 읽을 수 있는 글자만."""
        found = (line.strip() for line in storage.binary_strings(data).split("\n"))
        table = self.fill(name, [("내용", "")], (line for line in found if len(line) >= 6), lambda line: [self.free(line)])
        if table.total:
            self.add(table)

    def search(self, text: str, place: str) -> bool:
        """표로 만들지 않은 글에서 드러난 값만 찾아 둔다. place: 값이 있던 자리 (손상된 부분, 지운 기록). 반환: 찾은 것이 있는지."""
        some = False
        for at in range(0, len(text), PIECE_CHARS):
            if len(self.found) >= FOUND:
                break
            if self.expose_left <= 0 or self.late():
                self.note(f"시간 상한으로 일부만 확인({place})")
                break
            piece = text[max(0, at - OVERLAP):at + PIECE_CHARS]
            began = time.monotonic()
            spans = expose_free_text(piece)
            self.expose_left -= time.monotonic() - began
            for start, end, label in spans:
                if end < len(piece) or at + PIECE_CHARS >= len(text) or start < len(piece) - OVERLAP:        # 경계에서 잘린 값은 다음 조각에서 온전히 나온다
                    line = max(piece.rfind("\n", 0, start) + 1, start - 80), min(end + 80, piece.find("\n", end) % (len(piece) + 1))
                    self.hit(place, piece[start:end], piece[slice(*line)].strip(), label)
                    some = True
        return some

    def hit(self, place: str, value: str, text: str, label: str) -> None:
        self.places[place] += 1
        if len(self.found) < FOUND and self.places[place] <= ALIKE_ROWS:
            self.found.append((" ".join(p for p in (self.where, place) if p), value, Cell(_shown(text), True, label)))
            self.peel(place, value, label)

    def peel(self, name: str, value: str, label: str) -> None:
        """부호화만 한 값(Base64, 16진수, 퍼센트 인코딩)을 풀어, 판정에 쓰인 안쪽 값도 보인다. JWT 의 조각은 풀지 않는다."""
        runs = (m for m in storage._PACKED_RUN.finditer(value) if m.end() - m.start() >= 24 and "." not in (value[m.start() - 1:m.start()], value[m.end():m.end() + 1]))
        place = name if name.endswith(DECODED) else f"{name}: {DECODED}" if name else DECODED
        for run in dict.fromkeys([value.strip(), *(m.group() for m in islice(runs, 20))]) if len(value) >= 24 else ():
            for _, raw in storage.unwrapped(run):
                text, plain = _readable(raw)
                if plain and len(text) < len(run) and not self.search(text, place) and run == value.strip() and len(run) >= 40 and re.search(r"[<\s]", text):
                    self.hit(place, text, text, label)          # 구조를 알아야 이름과 값이 나뉘는 글 (XML, 직렬화 객체)
                break

    def outside(self) -> None:
        """표 밖에서 찾은 값 가운데 표에 없는 것만 한 표로 붙인다."""
        if not self.found:
            return
        shown = {c.v for t in self.tables for row in t.rows for c in row if c.x}
        parts = {v[start:end] for v in shown if len(v) <= 300 and re.search(r"[=:\s]", v) for start, end, _ in expose_free_text(v)}
        known, short = "\n".join(shown)[:storage.HOLD_CHARS], [v for v in shown | parts if 8 <= len(v) <= 200]
        rows = []
        for place, value, text in self.found:           # 변경 기록에서는 이웃한 열이 값 뒤에 붙어 나온다
            if value not in known and not any(v in value for v in short):
                known += "\n" + value
                rows.append([Cell(_shown(place)), text])
        if rows:
            self.add(Table("표 밖에서 찾은 값", [("자리", ""), ("내용", "")], rows, len(rows)))

    def content(self, data: bytes, depth: int = 0) -> tuple[str, str]:
        """자료의 형식을 정해 표를 만든다. 반환: (형식, 상태)."""
        for read in (_plain_kinds, _sealed_kinds, _packed_kinds, _message_kinds):
            if (done := read(self, data, depth)) is not None:
                return done
        self.note("알 수 없는 형식, 읽을 수 있는 글자만 표시")
        self.strings(data)
        return "binary", UNREAD

    def inner(self, data: bytes, name: str, depth: int) -> tuple[str, str]:
        """안에 든 자료의 표를 name 아래에 붙인다."""
        before, where = len(self.tables), self.where
        self.where = " ".join(part for part in (where, name) if part)
        done = self.content(data, depth + 1)
        self.where = where
        for table in self.tables[before:]:
            table.name = " ".join(part for part in (name, table.name) if part)
        return done

    def member(self, data: bytes, name: str, depth: int) -> None:
        """압축 파일 안의 파일 하나. 형식은 그 파일의 이름으로 정한다. 사진이나 빈 파일은 목록에만 둔다."""
        saved = self.path, self.base, self.sides, self.cut
        self.path, self.base, self.sides = f"{self.path}!{name}", posixpath.basename(name), {}
        before = len(self.tables)
        try:
            state = self.inner(data, name, depth)[1]
        finally:
            self.path, self.base, self.sides, self.cut = saved
        if state in (BINARY, EMPTY):
            del self.tables[before:]


class _More:
    """표에 담지 않는 행에서 드러난 값이 있는 행을 고른다. 판정에 쓰인 값이 화면에 빠지지 않게 한다.

    이름이 민감한 행은 바로 확인하고, 나머지는 글을 모아 한 번에 훑는다. 같은 열에 같은 종류의 값이 이어지면 ALIKE_ROWS 까지만 담는다.
    번호만 다른 글이 여러 번 드러난 값이 아니었으면 다시 보지 않는다 (`request 1041`). 전화번호나 카드번호일 수 있는 긴 숫자가 있으면 매번 본다.
    """

    def __init__(self, work: _Work, make: Callable[[Any], list[Cell]], named: Callable[[list[Cell]], bool] | None = None) -> None:
        self.work, self.make = work, make
        self.named, self.marking = named, known.marking()       # 점검자가 이름이나 값으로 표시한 행은 다른 조건과 관계없이 담는다
        self.sure: dict[int, list[Cell]] = {}
        self.held: list[tuple[int, Any, int, str]] = []         # 모아 둔 글마다의 (행의 순서, 행, 그 행의 몇째 글인지, 숫자를 0으로 바꾼 글)
        self.quiet: Counter[str] = Counter()            # 드러난 값이 아니었던 글의 모양
        self.starts: list[int] = []
        self.text: list[str] = []
        self.size = self.count = self.skipped = 0
        self.tried: Counter[Any] = Counter()            # 확인한 횟수: 민감한 이름마다, 훑어서 찾은 (몇째 글, 종류) 마다
        self.kept: Counter[tuple[int, str]] = Counter()
        self.rows: dict[int, list[Cell]] = {}

    def push(self, row: Any) -> None:
        self.count += 1
        full = self.work.more_left <= 0 or len(self.rows) >= MORE_ROWS
        if full:
            self.skipped += self.work.more_left <= 0
            if self.named is None and not self.marking:
                return
        began = time.monotonic()
        self.work.sketch = names, texts = set(), []
        try:
            cells = self.make(row)
        finally:
            self.work.sketch = None
        if len(self.sure) < MORE_ROWS and (self.named is not None and self.named(cells) or self.marking and any(known.marked_in(text) for text in (*texts, *(c.v for c in cells if c.v)))):
            self.sure[self.count] = self.make(row)
        elif full:
            return
        elif any(self.tried[name] < 4 * ALIKE_ROWS for name in names):
            self.tried.update(names)
            self._look(self.count, row)
        else:
            for at, text in enumerate(texts):
                form = text.translate(_ZEROS) if len(text) <= 300 and not _LONG_NUMBER.search(text) else ""
                if len(text) < 6 or form and self.quiet[form] >= 20:
                    continue
                self.held.append((self.count, row, at, form))
                self.starts.append(self.size)
                self.text.append(text)
                self.size += len(text) + 1
            if self.size >= PIECE_CHARS:
                self._sweep()
        self.work.more_left -= time.monotonic() - began

    def _sweep(self) -> None:
        loud = set()
        for start, _, label in expose_free_text("\n".join(self.text)) if self.text else ():
            number, row, at, form = self.held[bisect_right(self.starts, start) - 1]
            loud.add(form)
            if number not in self.rows and self.tried[at, label] < 4 * ALIKE_ROWS:
                self.tried[at, label] += 1
                self._look(number, row)
        if len(self.quiet) < 50_000:
            self.quiet.update(form for *_, form in self.held if form not in loud)
        self.held, self.starts, self.text, self.size = [], [], [], 0

    def _look(self, number: int, row: Any) -> None:
        cells = self.make(row)
        marks = {(i, c.t) for i, c in enumerate(cells) if c.x}
        if any(self.kept[mark] < ALIKE_ROWS for mark in marks):
            self.kept.update(marks)
            self.rows[number] = cells

    def done(self, shown: list[list[Cell]]) -> list[list[Cell]]:
        """고른 행을 원래 순서로. 표에 담은 행(shown)에 이미 많은 종류의 값이면 뺀다."""
        self._sweep()
        many = {mark for mark, n in Counter((i, c.t) for row in shown for i, c in enumerate(row) if c.x).items() if n >= ALIKE_ROWS}
        rows = {number: cells for number, cells in self.rows.items() if any(c.x and (i, c.t) not in many for i, c in enumerate(cells))}
        if self.skipped:
            self.work.note(f"시간 상한으로 드러난 값이 있는지 확인하지 못한 행 {self.skipped:,}개")
        return [cells for _, cells in sorted((rows | self.sure).items())]


def _binary(work: _Work, kind: str, label: str, data: bytes) -> tuple[str, str]:
    work.facts([("종류", label), *([] if work.cut else [("크기", _size(len(data)))])])
    return kind, BINARY


# =============================================================================
# 머리말로 알 수 있는 형식
# =============================================================================

_PICTURES = ((b"\xff\xd8\xff", "JPEG"), (b"\x89PNG", "PNG"), (b"GIF8", "GIF"), (b"BM", "BMP"), (b"RIFF", "WebP"))
_LMDB_MAGIC = b"\xde\xc0\xef\xbe"


def _plain_kinds(work: _Work, data: bytes, depth: int) -> tuple[str, str] | None:
    if not data or not data.strip(b"\x00"):
        work.note("내용 없음" if not data else "0으로 채운 파일")
        return "empty", EMPTY
    if data.startswith(storage.SQLITE_MAGIC):
        return _sqlite(work, data)
    if data[:4] in storage.WAL_MAGIC or data[:8] == storage.JOURNAL_MAGIC:
        work.note("DB 본 파일 없이 변경 기록만 있음, 읽을 수 있는 글자만 표시")
        work.strings(data)
        return "sqlite", UNREAD
    if data[:5] == b"cook\x00":
        return _binary_cookies(work, data)
    if data[:8] == b"bplist00" or b"<plist" in data[:1000] and data.lstrip(b"\xef\xbb\xbf \t\r\n")[:1] == b"<":
        return _plist(work, data)
    if known := storage.known_binary(data[:64], len(data)):
        kind = "cert" if known[1] == "인증서" else known[0]
        form = next((f"{desc} " for magic, desc in _PICTURES if known[1] == "이미지" and data.startswith(magic)), "")
        return _binary(work, kind, form + known[1], data)
    if data[:5] == b"%PDF-":
        work.note("PDF 본문은 표시하지 않음")
        work.search(storage.binary_strings(data), "파일 안의 글")
        return _binary(work, "pdf", "PDF 문서", data)
    if data.startswith(storage.CHROME_ENTRY):
        return _chrome_entry(work, data, depth)
    if data[16:20] == b"T-DB" or data[16:20] == _LMDB_MAGIC:
        kind = "realm" if data[16:20] == b"T-DB" else "objectbox"
        work.note(f"{KINDS[kind]}의 표 구조는 풀지 못해 읽을 수 있는 글자만 표시")
        work.strings(data)
        return kind, UNREAD
    if storage._DER_PRIVATE.match(data):
        work.facts([("종류", "개인키(DER)"), ("크기", _size(len(data))), ("내용", work.cell("", base64.b64encode(data).decode("ascii")))])
        return "key", OK
    if framework := next((desc for rx, desc in storage._FRAMEWORK if rx.search(work.path)), None):
        work.search(storage.binary_strings(data), "파일 안의 글")
        return _binary(work, "framework", framework, data)
    return None


def locked_db(path: str, head: bytes) -> bool:
    """DB 자리에 있지만 SQLite 머리말이 없고 내용이 무작위인 파일인지 (SQLCipher, 암호화한 Realm). head: 파일의 앞부분."""
    head = head[:storage.PROBE_BYTES]
    if len(head) < 64 or head.startswith((storage.SQLITE_MAGIC, b"\x1f\x8b", b"PK")) or head[16:20] == b"T-DB":
        return False
    placed = path.endswith(".realm") or storage.is_db_place(path)
    return placed and storage.entropy(head) >= storage.ENTROPY_LIMIT and storage.decode_text(head, True) is None


def _sealed_kinds(work: _Work, data: bytes, _depth: int) -> tuple[str, str] | None:
    """열쇠나 암호가 있어야 열리는 파일. 이름이나 자리로 형식을 알 수 있는 것만 여기서 정한다."""
    keystore = next((desc for magic, desc in storage._KEYSTORES if data.startswith(magic)), "PKCS12" if storage._DER_PKCS12.match(data) else "")
    if keystore:
        work.note(f"{keystore} 키 저장소, 저장소 암호가 있어야 내용 확인 가능")
        work.facts([("종류", f"키 저장소({keystore})"), ("크기", _size(len(data)))])
        return "keystore", LOCKED
    if not locked_db(work.path, data):
        return None
    realm = work.base.endswith(".realm")
    work.search(_clear_text(data), "암호화하지 않은 부분")
    work.note(f"암호화된 {'Realm ' if realm else ''}DB로 추정, 키가 없어 내용 확인 불가")
    work.facts([("암호화 방식", "Realm 암호화로 추정" if realm else "SQLCipher 등 DB 전체 암호화로 추정"), ("파일 머리글", _hex(data[:16])),
                *([] if work.cut else [("크기", _size(len(data)))]), ("열기", "키가 없어 내용 확인 불가")])
    return "realm" if realm else "sqlcipher", LOCKED


def _packed_kinds(work: _Work, data: bytes, depth: int) -> tuple[str, str] | None:
    if data[:2] == b"\x1f\x8b":
        if depth >= 3 or work.left <= 0:
            work.note("압축 단계나 크기 상한을 넘어 풀지 않음")
            return _binary(work, "binary", "gzip", data)
        body, rest, why = storage.gunzip(data, work.left)
        work.left -= len(body)
        if why:
            work.note(why)
            work.cut = True
        done = work.content(body, depth + 1) if body else ("binary", UNREAD)
        if rest:
            work.note("gzip 뒤에 다른 자료가 있어 읽을 수 있는 글자만 표시")
            work.strings(rest, "gzip 뒤의 자료")
        return done
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return _zip(work, data, depth)
    if data[:4] == b"\xac\xed\x00\x05":
        texts, names = storage.java_strings(data)
        work.note("Java 직렬화 객체, 저장한 글만 표시" + (f" (필드: {', '.join(names[:20])})" if names else ""))
        if texts:
            work.add(work.fill("", [("내용", "")], texts, lambda text: [work.free(text)]))
        else:
            work.strings(data)
        return "java", OK if texts else UNREAD
    named = storage._LEVELDB_FILE.match(work.base)
    if named and (data[-8:] == storage._LEVELDB_FOOT or named.group(1) == "log" and storage.decode_text(data[:storage.PROBE_BYTES], True) is None):
        return _leveldb(work, data, named.group(1))
    if work.base.endswith(".crc") and len(data) >= 8 and storage.decode_text(data) is None:
        return _binary(work, "binary", "MMKV 검사값", data)
    if work.base.endswith(".realm.lock"):
        return _binary(work, "binary", "Realm 잠금 파일", data)
    if ".crc" in work.sides or "/mmkv/" in f"/{work.path}":
        return _mmkv(work, data)
    return None


def _zip(work: _Work, data: bytes, depth: int) -> tuple[str, str]:
    """압축 파일의 목록과, 안에 든 파일마다의 표. 푸는 크기는 파일 하나의 상한(work.left)을 함께 쓴다."""
    if depth >= 3 or work.left <= 0:
        work.note("압축 단계나 크기 상한을 넘어 풀지 않음")
        return _binary(work, "zip", "압축 파일", data)
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        members = [i for i in archive.infolist() if not i.is_dir()]
    except (zipfile.BadZipFile, NotImplementedError, ValueError, OSError, struct.error):
        work.note("압축 파일의 목록을 읽지 못함")
        work.strings(data)
        return "zip", UNREAD
    names = {i.filename for i in members}
    if "AndroidManifest.xml" in names or "META-INF/MANIFEST.MF" in names or any(n.endswith(".dex") for n in names):
        return _binary(work, "code", "앱 코드 묶음(APK, JAR)", data)
    work.add(work.fill("", [("파일", ""), ("크기", "INTEGER"), ("수정 시각", ""), ("암호", "")], members, lambda i: [
        work.label(storage.shown_name(i.filename)), Cell(str(i.file_size)), Cell("{:04}-{:02}-{:02} {:02}:{:02}:{:02}".format(*i.date_time)), Cell("있음" if i.flag_bits & 1 else "")], [0]))
    sealed, unread = sum(i.flag_bits & 1 for i in members), []
    for i in members:
        if work.late() or work.left <= 0:
            work.note("시간이나 크기 상한을 넘어 압축 파일의 일부만 풂")
            break
        if i.flag_bits & 1:
            continue
        body = _member(archive, i, work.left)
        if body is None:
            unread.append(i.filename)
            continue
        if len(body) > work.left:
            work.note(f"압축 해제 상한을 넘어 {storage.shown_name(i.filename)}의 앞부분만 읽음")
        work.member(body[:work.left], storage.shown_name(i.filename), depth)
        work.left -= len(body)
    if sealed:
        work.note(f"암호가 걸려 내용을 읽지 못한 파일 {sealed}개")
    if unread:
        work.note(f"풀지 못한 파일 {len(unread)}개: {storage.shorten([storage.shown_name(n) for n in unread], 3)}")
    return "zip", LOCKED if sealed else OK


def _member(archive: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes | None:
    """압축 파일 안의 파일 하나를 limit 보다 1바이트 더까지. 푸는 크기를 제한할 수 없는 방식(bzip2, LZMA)과 손상된 파일은 None."""
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        return None
    try:
        with archive.open(info) as stream:
            return stream.read(limit + 1)
    except (zipfile.BadZipFile, zlib.error, NotImplementedError, ValueError, OSError, RuntimeError, EOFError, struct.error):
        return None


# =============================================================================
# DataStore, protobuf, MMKV, 글
# =============================================================================

def _message_kinds(work: _Work, data: bytes, depth: int) -> tuple[str, str] | None:
    """글, protobuf, 알 수 없는 자료를 가른다 (판정기와 같은 기준)."""
    base = work.base
    named, stored = base.endswith(".preferences_pb"), "/datastore/" in f"/{work.path}"
    packed = named or stored or base.endswith(".pb")
    fields, whole = storage.pb_read(data) if len(data) >= 4 else ([], False)
    message = whole and any(wire == 2 for _, wire, _ in fields)
    text = None if packed and message else storage.decode_text(data, work.cut)
    if text is not None:
        marked = storage._FIELD_MARK.search(text) is not None
        torn = packed and bool(fields) and marked and not storage._JSON_START.match(text) and not storage._XML_START.match(text)      # 끝이 잘렸거나 손상된 protobuf
        if not (marked or storage.pb_form(data, text) == "message" if whole else torn):
            return _text(work, text, depth)
    keys, rest = storage.preference_keys(fields, named) if named or stored and whole else (set(), fields)
    if keys:
        odd = set(map(id, rest))
        if not whole:
            work.note("DataStore 뒷부분이 손상되어 앞의 항목만 표시")
        work.add(work.fill("", KV, _preferences(f for f in fields if id(f) not in odd), work.entry, [0]))
        if rest:
            work.note(f"DataStore 형식과 맞지 않는 항목 {len(rest)}개는 번호로 표시")
            work.add(work.fill("그 밖의 항목", KV, _proto(rest), lambda e: work.entry(e, soft=True), [0]))
        return "datastore", OK
    if message and (keyset := _keyset(data)) is not None:
        work.facts([("종류", "Tink 키셋"), ("상태", "평문" if keyset.x else "공개 키만 있거나 다른 키로 암호화됨"), ("내용", keyset)])
        return "key", OK
    if message or packed and any(wire == 2 for _, wire, _ in fields):
        work.note("필드 이름이 파일에 없어 번호로 표시" + ("" if whole else ", 뒷부분은 해석하지 못함"))
        work.add(work.fill("", KV, _proto(fields), lambda e: work.entry(e, soft=True), [0]))
        return "protobuf", OK
    if len(data) >= 64 and storage.entropy(data) >= storage.ENTROPY_LIMIT:
        work.search(_clear_text(data), "암호화하지 않은 부분")
        encfile = data[0] == 0x28 and work.platform == "android"        # EncryptedFile 의 머리말 길이(40): 유도값 32, nonce 앞부분 7
        work.note("EncryptedFile로 암호화한 파일로 추정" if encfile else "암호화하거나 압축한 자료로 추정, 내용 확인 불가")
        work.facts([("종류", "암호화한 파일로 추정" if encfile else "암호화 또는 압축 자료로 추정"), ("파일 머리글", _hex(data[:16])),
                    *([] if work.cut else [("크기", _size(len(data)))])])
        return "encfile" if encfile else "sealed", LOCKED
    return None


_PREFERENCE_TYPES = {1: "boolean", 2: "float", 3: "int", 4: "long", 5: "string", 6: "set", 7: "double", 8: "bytes"}


def _preferences(fields: Iterable[tuple[int, int, Any]]) -> Iterator[_Entry]:
    """Preferences DataStore 의 항목 (형식이 맞는 필드만 받는다)."""
    for _, _, item in fields:
        parts = {number: value for number, _, value in storage.pb_read(item)[0]}
        name, body = parts[1].decode("utf-8", "replace"), parts[2]
        kind, _, value = storage.pb_read(body)[0][0]
        if kind == 6:
            shown: str | Cell = _set_text([v.decode("utf-8", "replace") for _, _, v in storage.pb_read(value)[0]])
        elif kind == 8:
            shown = _blob(name, value)
        else:
            shown = adb._datastore_value(body)
        yield _Entry(name, _PREFERENCE_TYPES[kind], shown)


def _set_text(values: list[str]) -> str:
    return json.dumps(values, ensure_ascii=False)


def _proto(fields: list[tuple[int, int, Any]], place: str = "", depth: int = 0, member: bool = False, owner: str = "") -> Iterator[_Entry]:
    """스키마를 모르는 protobuf 의 모든 값. 이름은 필드 번호의 경로이고, map 의 항목은 번호 대신 그 이름을 쓴다 (1.2.password).

    owner: 바깥 항목의 이름. 이름 없는 안쪽 글은 그 이름의 값으로 본다 (password 의 값이 {1: 글, 2: 시각} 인 형식).
    """
    key, _ = storage.pb_entry(fields, member)
    counts, seen = Counter(number for number, _, _ in fields), Counter[int]()
    for i, (number, wire, value) in enumerate(fields):
        if key and not i:
            continue
        named = bool(key) and i == 1
        label = key if named else str(number)
        many = "" if named or counts[number] == 1 else f"[{seen[number]}]"
        seen[number] += 1
        text = storage.pb_text(value) if wire == 2 else None
        if wire == 2 and value and storage.pb_form(value, text) == "message" and storage.tink_state(value) in ("", "unknown") and depth < storage.PB_DEPTH:
            inner = storage.pb_read(value)[0]
            entry = not named and storage.pb_entry(inner, True)[0]
            yield from _proto(inner, f"{place}{label}{'' if entry else many}.", depth + 1, not named, key if named else owner)
            continue
        kind, shown = _proto_value(wire, value, text)
        name = storage._short_place(f"{place}{label}{many}")
        inside = owner and text is not None and not named
        yield _Entry(name, kind, _blob(label, value, depth) if shown is None else shown, "value" if inside else label, owner if inside else storage._parent(place))


def _proto_value(wire: int, value: Any, text: str | None) -> tuple[str, str | None]:
    """값의 (형식, 글). 8·4바이트 값은 정수인지 실수인지 파일에 적혀 있지 않아 실수로 읽어 알맞은 크기이면 실수로 본다."""
    if wire == 0:
        return "int", str(adb._signed(value))
    if wire == 2:
        return ("string", text) if text is not None else ("bytes", None)
    real, whole = struct.unpack("<d" if wire == 1 else "<f", value)[0], int.from_bytes(value, "little")
    if real == 0 or 1e-6 < abs(real) < 1e15:
        return ("double", repr(real)) if wire == 1 else ("float", f"{real:.7g}")
    return "fixed64" if wire == 1 else "fixed32", str(whole)


def _mmkv(work: _Work, data: bytes) -> tuple[str, str] | None:
    """MMKV 는 값을 바꿀 때마다 뒤에 이어 적는다. 마지막 값을 보여 주고, 아직 파일에 남은 이전 값은 따로 보여 준다."""
    pairs = storage.parse_mmkv(data)
    if pairs is None:
        if storage.decode_text(data, work.cut) is not None:
            return None
        if work.cut:
            work.note("뒷부분이 없어 항목을 나누지 못함, 읽을 수 있는 글자만 표시")
            work.strings(data)
            return "mmkv", UNREAD
        work.note("암호화한 MMKV로 추정, 키가 없어 내용 확인 불가")
        work.search(_clear_text(data), "암호화하지 않은 부분")
        work.facts([("종류", "MMKV, 암호화로 추정"), ("크기", _size(len(data)))])
        return "mmkv", LOCKED
    _latest(work, [((name,), value) for name, value in pairs], [KV[0], KV[2]], removed=_mmkv_removed(data))
    if rest := storage.mmkv_rest(data):
        lines = [line.strip() for line in storage.binary_strings(rest).split("\n") if len(line.strip()) >= 6]
        if lines:
            work.add(work.fill("지난 기록", [("내용", "")], lines, lambda line: [work.free(line)]))
    return "mmkv", OK


def _mmkv_removed(data: bytes) -> set[tuple[str, ...]]:
    """마지막 기록이 빈 값인 이름: 앱이 지운 항목 (parse_mmkv 로 해석되는 자료에만 쓴다)."""
    body = data[4:4 + int.from_bytes(data[:4], "little")]
    removed: set[tuple[str, ...]] = set()
    at = adb._varint(body, 0)[1] if body else 0
    while at < len(body):
        length, at = adb._varint(body, at)
        name = (body[at:at + length].decode("utf-8"),)
        size, at = adb._varint(body, at + length)
        at += size
        if size:
            removed.discard(name)
        else:
            removed.add(name)
    return removed


def _latest(work: _Work, items: list[tuple[tuple[str, ...], str | Cell]], cols: list[tuple[str, str]], newest_first: bool = False,
            removed: Iterable[tuple[str, ...]] = ()) -> None:
    """바꾼 값을 이어 적는 저장소의 지금 값과, 파일에 남은 이전 값의 표. items: (이름의 묶음, 값). removed: 지워서 이전 값만 남은 이름."""
    current: dict[tuple[str, ...], str | Cell] = {}
    old: list[tuple[tuple[str, ...], str | Cell]] = []
    for names, value in items if newest_first else reversed(items):
        if names in removed:
            old.append((names, value))
        elif names not in current:
            current[names] = value
        elif value != current[names]:
            old.append((names, value))

    def make(row: tuple[tuple[str, ...], str | Cell]) -> list[Cell]:
        names, value = row
        return [*map(work.label, names), value if isinstance(value, Cell) else work.cell(names[-1], value)]
    key = list(range(len(cols) - 1))
    work.add(work.fill("", cols, sorted(current.items(), key=lambda row: row[0]), make, key))
    if old:
        work.add(work.fill("이전 값", cols, old, make))


# =============================================================================
# 글로 된 파일
# =============================================================================

_PEM = re.compile(r"-----BEGIN (?P<kind>[A-Z0-9 ]{2,60})-----.*?(?:-----END (?P=kind)-----|\Z)", re.S)
_OKHTTP = re.compile(r"(?P<url>https?://\S+)\n(?P<method>[A-Z]+)\n(?P<vary>\d{1,3})\n")
_PROPERTY = re.compile(r"[ \t]*(?P<key>[\w.\-$/]{1,128})[ \t]*=[ \t]*(?P<value>.*)$")
_HEADER = re.compile(r"(?P<name>[A-Za-z][\w\-]{0,63}):[ \t]*(?P<value>.*)$")
_LOOSE_PLIST = re.compile(r"<key>(?P<name>[^<]{0,500})</key>\s*<(?:(?P<type>string|integer|real|date|data)>(?P<value>[^<]*)|(?P<flag>true|false)/>)")
_CLOCK = r"\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?"
# 줄 하나가 수 MB 의 공백이어도 오래 걸리지 않게 되풀이마다 상한을 둔다
_LOG_LINES = [re.compile(p) for p in (
    # logcat threadtime
    rf"(?P<time>(?:\d{{4}}-)?\d{{2}}-\d{{2}} {_CLOCK})(?: [+-]\d{{4}})?\s{{1,9}}(?:\S{{1,60}}\s{{1,9}})??\d{{1,9}}\s{{1,9}}\d{{1,9}}\s{{1,9}}[VDIWEFAS] "
    r"(?P<tag>(?:\S.{0,120}?)?) {0,40}: ?(?P<text>.*)$",
    # logcat time, brief
    rf"(?:(?P<time>\d{{2}}-\d{{2}} {_CLOCK}) {{1,9}})?[VDIWEFA]/(?P<tag>[^:(]{{1,120}}?) {{0,40}}(?:\( {{0,9}}\d{{1,9}}\))?: (?P<text>.*)$",
    # iOS syslog
    rf"(?P<time>[A-Z][a-z]{{2}} {{1,2}}\d{{1,2}} {_CLOCK}) \S{{1,120}} (?P<tag>[^\[\]]{{1,120}})\[\d{{1,9}}\] ?(?:<\w{{1,20}}>)?: ?(?P<text>.*)$",
    # 줄 앞에 시각만 있는 기록
    rf"\[?(?P<time>(?:(?:\d{{4}}[-/.])?\d{{2}}[-/.]\d{{2}}[T ])?{_CLOCK}(?:Z| ?[+-]\d{{2}}:?\d{{2}})?)\]?(?P<tag>)[ \t]*(?:[|:\-][ \t]+)?(?P<text>.*)$")]
_HTTP_NAMES = {"주소": "url", "상태": "status", "방식": "method"}          # 화면의 항목 이름. 노출 판단에서 우편 주소로 보지 않게 원래 이름을 쓴다


def _text(work: _Work, text: str, depth: int) -> tuple[str, str]:
    if storage.crowded(text):
        work.note("항목이 너무 많아 구조를 풀지 않고 줄 단위로 표시")
        work.lines(text)
        return "text", OK
    if (done := _prefs(work, text)) or (done := _json_text(work, text)):
        return done
    if m := _OKHTTP.match(text):
        return _okhttp(work, text, m)
    blocks = list(_PEM.finditer(text))
    if blocks:
        return _pem(work, blocks)
    if storage.web_kind(work.base, text):
        work.lines(text)
        return "web", OK
    if storage._XML_START.match(text) and (parsed := storage.xml_pairs(text)) is not None:
        items, complete, _ = parsed
        if not complete:
            work.note("XML이 손상되어 찾은 이름과 값만 표시")
            work.search(text, "손상된 부분")
        work.pairs(_named_once(items), unique=False, soft=True)
        return "xml", OK
    if _csv(work, text):
        return "csv", OK
    filled = [line for line in islice(text.splitlines(), 2000) if line.strip()]
    if (form := _log_form(filled)) is not None:
        return _log(work, text, form)
    settings = [line for line in filled if line.lstrip()[:1] not in "#;!["]
    if settings and all(_PROPERTY.match(line) for line in settings):
        found = (m for m in map(_PROPERTY.match, text.splitlines()) if m)
        work.pairs((m.group("key"), m.group("value").strip()) for m in found)
        return "text", OK
    value = text.strip()
    phrase = " ".join(value.split()) if storage.stored_kind(work.base) in ("seed", "phrase") else ""
    if storage._PHRASE.match(phrase):                   # 낱말마다 줄을 나눈 복구 문구
        return _single(work, phrase)
    if "\n" in value and storage._B64_BODY.fullmatch(joined := re.sub(r"\r?\n", "", value)):
        value = joined                                  # 줄을 나눈 base64
    if len(value) >= 8 and not re.search(r"\s", value):
        return _single(work, value)
    work.lines(text)
    return "text", OK


def _named_once(items: Iterable[tuple[str, str]]) -> Iterator[tuple[str, str]]:
    """이름을 속성으로 적은 XML(<item name="pin">)에서, 바로 앞 행의 이름을 되풀이하는 행을 뺀다."""
    last = ""
    for name, value in items:
        if name not in storage.KEY_COLUMNS or value != last:
            yield name, value
        last = name


def _prefs(work: _Work, text: str) -> tuple[str, str] | None:
    if not storage._PREFS_START.match(text):
        return None
    root = storage._xml_root(text)
    if root is None:
        work.note("XML이 손상되어 찾은 이름과 값만 표시")
        work.add(work.fill("", KV, (_Entry(name, "", value) for name, value in storage.loose_prefs(text)), work.entry))
        work.search(text, "손상된 부분")
        return "prefs", OK
    items = []
    for node in root:
        name = node.get("name") or ""
        values = [child.text or "" for child in node]
        value = _set_text(values) if node.tag == "set" else node.get("value") if node.get("value") is not None else node.text or ""
        items.append(_Entry(name, str(node.tag), value or ""))
    if owners := storage.seal_owners((e.name, e.value) for e in items) - {()}:
        items = [e._replace(beside=_sealed(owners, e.name)) for e in items]
    keysets = {e.name: storage.keyset_state(str(e.value)) for e in items if storage._KEYSET.match(e.name)}
    if not keysets:
        work.add(work.fill("", KV, items, work.entry, [0]))
        return "prefs", OK
    # 암호문과 암호화된 키셋은 드러난 값이 아니다. 키셋이 평문이면 옆의 암호문도 풀 수 있으므로 드러난 값으로 둔다
    sealed = [e for e in items if storage.is_tink(e.name) and storage.is_tink(str(e.value)) or keysets.get(e.name) in ("sealed", "public")]
    hidden = {e.name for e in sealed}

    def shown(e: _Entry) -> _Entry:
        clear = keysets.get(e.name) == "clear"
        return e._replace(value=Cell(_shown(str(e.value)), clear, exposure.CIPHER_KEY if clear else "")) if clear or e.name in hidden else e
    work.add(work.fill("", KV, map(shown, items), work.entry, [0]))
    work.note(f"EncryptedSharedPreferences로 암호화한 항목 {len(hidden - keysets.keys())}개, 이름과 값 모두 암호문")
    if "clear" in keysets.values():
        work.note("암호화에 쓰는 키셋이 평문으로 저장됨")
    return "esp", LOCKED


def _json_text(work: _Work, text: str) -> tuple[str, str] | None:
    node = storage._parse_json(text)
    if node is not None:
        if work.platform == "ios" and work.base == "keychain.json" and isinstance(node, list):
            return _keychain(work, node)
        _structure(work, node, _JSON_TYPES)
        return "json", OK
    if not storage._JSON_START.match(text):
        return None
    nodes, rest = storage.json_values(text, work.late)
    values = list(nodes)
    if values:                                          # 줄마다 하나씩 적은 기록
        _structure(work, values if len(values) > 1 else values[0], _JSON_TYPES)
    broken = [(storage._json_text(m.group("key")), storage._json_text(m.group("text")) if m.group("text") is not None else m.group("bare"))
              for m in storage._JSON_PAIR.finditer("\n".join(rest))]
    if rest:
        work.note(f"JSON이 손상되거나 끝이 잘려 {len(rest):,}줄은 찾은 이름과 값만 표시")
        work.search("\n".join(rest), "손상된 부분")
    if broken:
        work.pairs(broken, "해석하지 못한 부분" if values else "", unique=False)
    elif not values:
        work.lines(text)
    return "json", OK if values or broken else UNREAD


def _okhttp(work: _Work, text: str, m: re.Match[str]) -> tuple[str, str]:
    """OkHttp·HttpURLConnection 캐시의 머리글 파일(.0): 주소, 방식, 요청 머리글, 상태 줄, 응답 머리글."""
    lines = text[m.end():].splitlines()
    vary = int(m.group("vary"))
    status = lines[vary] if vary < len(lines) else ""
    headers = [h.group("name", "value") for h in map(_HEADER.match, lines[:vary] + lines[vary + 2:]) if h and not h.group("name").startswith("OkHttp-")]
    rows: list[tuple[str, str]] = [("주소", m.group("url")), ("방식", m.group("method")), ("상태", status), *headers]
    work.add(work.fill("", FACTS, rows, lambda r: [Cell(r[0]), work.cell(_HTTP_NAMES.get(r[0], r[0]), r[1])]))
    return "http", OK


def _pem(work: _Work, blocks: list[re.Match[str]]) -> tuple[str, str]:
    rows = [(m.group("kind"), "ENCRYPTED" in m.group()[:300], m.group()) for m in blocks]
    work.add(work.fill("", [("종류", ""), ("암호", ""), ("내용", "")], rows, lambda r: [
        Cell(r[0]), Cell("있음" if r[1] else "없음"), work.cell("", r[2]) if "PRIVATE KEY" in r[0] else Cell(_shown(r[2]))]))
    return "key", OK


def _single(work: _Work, value: str) -> tuple[str, str]:
    """값 하나만 든 파일. 파일 이름을 그 값의 이름으로 본다."""
    rows: list[tuple[str, str | Cell]] = [("내용", work.cell(work.base, value))]
    for form, raw in storage.unwrapped(value):
        text = storage.plain_text(raw)
        rows.append(("형식", f"{'Base64' if form == 'base64' else form}, {_size(len(raw))}"))
        if text is not None:
            rows.append((DECODED, work.cell(work.base, text)))
        break
    work.facts(rows)
    return "key" if storage.stored_kind(work.base) in ("dbkey", "vault", "key") or work.base.endswith(".key") else "text", OK


def _csv(work: _Work, text: str) -> bool:
    """구분자로 나눈 표이면 그대로 표로 만든다. 확장자가 없으면 판정기가 표로 보는 글만."""
    named = work.base.lower().endswith((".csv", ".tsv"))
    first = text.lstrip("\ufeff").partition("\n")[0]
    mark = next((s for s in ("\t", ",", ";", "|") if s in first), "") if named else next((s for s in ",;\t|" if s in first), "")
    if not mark or not named and storage.csv_pairs(text) is None:
        return False
    rows: list[list[str]] = []
    try:
        for row in csv.reader(io.StringIO(text.lstrip("\ufeff"), newline=""), delimiter=mark):
            if row:
                rows.append(row)
    except csv.Error as e:
        work.cut = True
        work.note(f"CSV 일부 해석 불가({e})")
    if not rows:
        return False
    head = [name.strip() for name in rows[0]]
    names_first = len(set(head)) == len(head) and all(name and len(name) <= 64 and not re.search(r"\d{4}|@", name) and not re.fullmatch(r"[\W\d]+", name) for name in head)
    keyed = len(head) == 2 and (not names_first or any(len(r) == 2 and storage.stored_kind(r[0]) for r in rows[1:21]))
    columns = ["이름", "값"] if keyed else head if names_first else [f"{n}열" for n in range(1, len(head) + 1)]
    body = rows if keyed or not names_first else rows[1:]
    width = min(COLUMNS, max(map(len, rows)))
    columns = (columns + [f"{n}열" for n in range(len(columns) + 1, width + 1)])[:width]
    pair = (0, {1}) if keyed else _pair_columns(columns)
    names = columns if names_first else (head + [""] * width)[:width]       # 첫 줄이 이름인지 알 수 없으면 확인할 때만 이름으로도 본다
    table = work.fill("", [(name, "") for name in columns], body, lambda r: work.row(names, (r + [""] * width)[:width], pair, "", soft=True))
    table.own = not keyed
    work.add(table)
    return True


def _log_form(lines: list[str]) -> re.Pattern[str] | None:
    """앞부분의 줄 가운데 60% 이상이 맞는 로그 형식."""
    sample = lines[:200]
    return next((rx for rx in _LOG_LINES if sample and sum(rx.match(line) is not None for line in sample) >= 0.6 * len(sample)), None)


def _log(work: _Work, text: str, form: re.Pattern[str]) -> tuple[str, str]:
    """시각이 있는 기록. 뒤에 이어 적는 파일이므로 행이 많으면 끝의 행을 남긴다."""
    rows = [(m.group("time") or "", m.group("tag"), m.group("text")) if m else ("", "", line)
            for line in text.splitlines() if line.strip() for m in (form.match(line),)]
    tagged = any(tag for _, tag, _ in rows)
    cols = [("시각", ""), *([("태그", "")] if tagged else []), ("내용", "")]
    work.add(work.fill("", cols, rows, lambda r: [Cell(r[0]), *([Cell(_shown(r[1]))] if tagged else []), work.free(r[2])], last=True))
    return "log", OK


# =============================================================================
# 구조가 있는 자료 (JSON, plist)
# =============================================================================

def _structure(work: _Work, node: Any, types: dict[type, str], name: str = "") -> None:
    """객체는 이름의 경로로 펼친 표, 객체의 목록은 열이 있는 표로 만든다."""
    if _is_records(node):
        work.add(_records(work, name, node, types))
        return
    lists: list[tuple[str, list[dict[str, Any]]]] = []
    main = work.fill(name, KV, _flatten(node, types, lists), work.entry, [0])
    if main.total or not lists:
        work.add(main)
    for path, items in lists:
        work.add(_records(work, " ".join(p for p in (name, path) if p), items, types))


def _is_records(node: Any) -> bool:
    """열이 있는 표로 만들 객체의 목록인지. 객체마다 이름이 달라 열이 너무 많아지면 이름의 경로로 펼친다."""
    if not isinstance(node, list) or not node:
        return False
    names: set[str] = set()
    for item in node:
        if not isinstance(item, dict) or not item:
            return False
        names.update(map(str, item))
        if len(names) > COLUMNS:
            return False
    return True


def _flatten(node: Any, types: dict[type, str], lists: list[tuple[str, list[dict[str, Any]]]]) -> Iterator[_Entry]:
    """안쪽까지 펼친 이름과 값 (user.tokens[0]). 객체의 목록은 lists 에 모은다. 목록의 값은 가장 가까운 이름을 물려받는다."""
    stack: list[tuple[str, str, str, Any, bool]] = [("", "", "", node, False)]
    while stack:
        path, leaf, parent, item, beside = stack.pop()
        if path and _is_records(item):
            lists.append((path, item))
            continue
        path = storage._short_place(path)
        if isinstance(item, dict) and item:
            owners = storage.seal_owners((str(k), v) for k, v in item.items())
            stack += [(f"{path}.{name}" if path else str(name), str(name), leaf, value, _sealed(owners, str(name))) for name, value in reversed(list(item.items()))]
        elif isinstance(item, list) and item:
            words = " ".join(item) if len(item) >= 12 and storage.stored_kind(leaf) in ("seed", "phrase") and all(isinstance(v, str) for v in item) else ""
            if words:                                   # 낱말마다 나누어 저장한 복구 문구
                yield _Entry(path, types[list], words, leaf, parent)
                continue
            stack += [(f"{path}[{i}]", leaf, parent, value, beside) for i, value in reversed(list(enumerate(item)))]
        else:
            shown = _blob(leaf, item) if isinstance(item, bytes) else _value_text(item)
            yield _Entry(path or "값", _type_name(item, types), shown, leaf, parent, beside)


def _type_name(value: Any, types: dict[type, str]) -> str:
    return next((name for kind, name in types.items() if type(value) is kind), type(value).__name__)


def _value_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, bool) or value is None or isinstance(value, (dict, list)):
        return _json(value)
    if isinstance(value, datetime):
        return value.isoformat(" ")
    return _readable(value)[0] if isinstance(value, bytes) else repr(value) if isinstance(value, float) else str(value)


def _json(node: Any) -> str:
    try:
        return json.dumps(node, ensure_ascii=False, default=_value_text)
    except (RecursionError, ValueError):
        return "(안쪽 단계가 너무 깊어 표시하지 않음)"


def _records(work: _Work, name: str, items: list[dict[str, Any]], types: dict[type, str]) -> Table:
    columns = list(dict.fromkeys(str(key) for item in items for key in item))
    kinds: dict[str, set[str]] = {column: set() for column in columns}
    for item in items[:ROWS]:
        for key, value in item.items():
            if value is not None:
                kinds[str(key)].add(_type_name(value, types))
    pair = _pair_columns(columns)
    leaf = re.sub(r"\[\d+\]", "", name).rpartition(".")[2]

    def make(item: dict[str, Any]) -> list[Cell]:
        texts = [_blob(c, item[c]) if isinstance(item.get(c), bytes) else "" if item.get(c) is None else _value_text(item[c]) for c in columns]
        return work.row(columns, texts, pair, leaf)
    table = work.fill(name, [(c, next(iter(kinds[c])) if len(kinds[c]) == 1 else "") for c in columns], items, make)
    table.own = True
    for at, column in enumerate(columns):               # 겹치지 않는 식별자 열이 있으면 그 열로 행을 구분한다
        if column.lower() in ("id", "_id", "uuid", "key", "seq", "no") and len({row[at].v for row in table.rows}) == len(table.rows):
            table.key = [at]
            break
    return table


def _pair_columns(columns: list[str]) -> tuple[int | None, set[int]]:
    """이름과 값을 나누어 담는 표의 (이름 열, 값 열들). 그런 표가 아니면 (None, 빈 집합)."""
    low = [c.lower() for c in columns]
    key_at = next((i for i, c in enumerate(low) if c in storage.KEY_COLUMNS), None)
    if key_at is not None and (exact := {i for i, c in enumerate(low) if c in storage.VALUE_COLUMNS and i != key_at}):
        return key_at, exact
    ends = [adb.name_tokens(c)[-1:] for c in columns]
    loose = [i for i, end in enumerate(ends) if end and end[0] in storage._KEY_ENDS]
    keys = [i for i in loose if ends[i][0] not in ("id", "code", "item")] or loose          # id 열에 이름을 적는 표도 있다
    values = {i for i, end in enumerate(ends) if end and end[0] in storage._VALUE_ENDS and not storage.stored_kind(columns[i])}
    return (keys[0], values) if len(keys) == 1 and values else (None, set())


def _plist(work: _Work, data: bytes) -> tuple[str, str]:
    """XML·이진 plist. 개체 선언이 있는 XML 은 plistlib 이 거부한다."""
    node = _load_plist(data)
    if node is None:
        text = storage.decode_text(data, True)
        found = [(m.group("name"), m.group("type") or "", m.group("value") or m.group("flag") or "") for m in _LOOSE_PLIST.finditer(text or "")]
        work.note("plist가 손상되어 찾은 이름과 값만 표시")
        work.search(text or "", "손상된 부분")
        if found:
            work.add(work.fill("", KV, (_Entry(*item) for item in found), work.entry))
        else:
            work.strings(data)
        return "plist", OK if found else UNREAD
    _structure(work, node, _PLIST_TYPES)
    return "plist", OK


def _load_plist(data: bytes) -> Any:
    """plist 의 내용. NSKeyedArchiver 로 보관한 객체는 이름과 값만 꺼낸다. 해석할 수 없으면 None."""
    try:
        return _unfold(plistlib.loads(data))
    except Exception:  # noqa: BLE001  plistlib 은 손상된 자료에 여러 종류의 예외를 낸다
        return None


def _unfold(doc: Any) -> Any:
    """plist 를 참조 없는 이름과 값으로. 이진 plist 는 한 객체를 여러 번 가리키거나 자신을 가리킬 수 있어 단계와 개수를 제한한다. 클래스는 만들지 않는다."""
    archived = isinstance(doc, dict) and isinstance(doc.get("$objects"), list) and isinstance(doc.get("$top"), dict)
    objects = doc["$objects"] if archived else []
    left = PLIST_ITEMS

    def value(node: Any, depth: int = 0, trail: tuple[int, ...] = ()) -> Any:
        nonlocal left
        left -= 1
        if left < 0 or depth > 200:
            raise ValueError("plist 의 개수나 단계 상한 초과")
        if isinstance(node, plistlib.UID):
            return None if node.data in trail or node.data >= len(objects) else value(objects[node.data], depth + 1, (*trail, node.data))
        if isinstance(node, list):
            return [value(v, depth + 1, trail) for v in node]
        if not isinstance(node, dict):
            return None if archived and node == "$null" else node
        if archived and "NS.keys" in node and "NS.objects" in node:
            return {_value_text(value(k, depth + 1, trail)): value(v, depth + 1, trail) for k, v in zip(node["NS.keys"], node["NS.objects"])}
        for name in ("NS.objects", "NS.string", "NS.bytes", "NS.data", "NS.uuidbytes", "NS.relative") if archived else ():
            if name in node:
                return value(node[name], depth + 1, trail)
        if archived and isinstance(node.get("NS.time"), (int, float)):
            return _date(MAC_EPOCH, node["NS.time"])
        return {str(k): value(v, depth + 1, trail) for k, v in node.items() if not archived or k != "$class"}
    if not archived:
        return value(doc)
    top = {str(k): value(v) for k, v in doc["$top"].items()}
    return top["root"] if top.keys() == {"root"} else top


def _date(start: datetime, seconds: float) -> str:
    try:
        return (start + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, ValueError):
        return ""


# =============================================================================
# 이진 값의 요약
# =============================================================================

def _blob(name: str, value: bytes, level: int = 0) -> str | Cell:
    """이진 값의 칸. 글로 풀리면 그 글(드러난 값인지는 부르는 쪽이 본다), 아니면 크기와 앞부분. level: 이 값을 담은 protobuf 의 단계."""
    if (keyset := _keyset(value)) is not None:
        return keyset
    text, plain = _readable(value, level=level)
    if plain:
        return text
    if storage._DER_PRIVATE.match(value):
        return cell(name, base64.b64encode(value).decode("ascii"))
    if len(value) in storage.KEY_SIZES and storage.stored_kind(name):
        return Cell(shown := "0x" + value.hex(), *exposure.of(name, shown))
    return Cell(_shown(text))


def _keyset(data: bytes) -> Cell | None:
    """Tink 키셋이면 그 칸. 다른 키로 암호화하지 않은 키셋만 드러난 값이다."""
    state = storage.tink_state(data)
    return None if state in ("", "unknown") else Cell(_shown(data.hex()), state == "clear", exposure.CIPHER_KEY if state == "clear" else "")


def _readable(data: bytes, depth: int = 0, level: int = 0) -> tuple[str, bool]:
    """이진 값의 (글, 내용이 읽히는 글인지)."""
    if not data:
        return "", False
    if known := storage.known_binary(data[:64], len(data)):
        return f"{known[1]} {_size(len(data))}", False
    if data[:8] == b"bplist00":
        node = _load_plist(data)
        return (_value_text(node), True) if node is not None else (f"plist {_size(len(data))}, 해석 불가", False)
    if data[:2] == b"\x1f\x8b" and depth < storage.PEEL_STEPS:
        body, _, _ = storage.gunzip(data, storage.MIB)
        if body:
            return _readable(body, depth + 1, level)
    if data[:4] == b"\xac\xed\x00\x05" and (texts := storage.java_strings(data)[0]):
        return ", ".join(texts), True
    if (text := storage.decode_text(data)) is not None and storage._BAD_CONTROLS.search(text) is None:
        return text, True
    if text := storage._leveldb_text(data) if data[1::2].count(0) * 2 >= len(data) - 1 > 2 else None:       # 두 바이트로 적은 영문
        return text, True
    fields, whole = storage.pb_read(data) if len(data) >= 4 and level < storage.PB_DEPTH else ([], False)
    entries = list(islice(_proto(fields, depth=level + 1), 200)) if whole else []
    if any(e.type == "string" for e in entries):
        return ", ".join(f"{e.name}={e.value.v if isinstance(e.value, Cell) else e.value}" for e in entries), True
    runs = [line.strip() for line in storage.binary_strings(data).split("\n") if len(line.strip()) >= 6]
    if sum(map(len, runs)) >= 0.3 * len(data):
        return " ".join(runs), True
    return f"이진 값 {_size(len(data))}: {_hex(data)}", False


# =============================================================================
# SQLite
# =============================================================================

_ROWID = ("rowid", "_rowid_", "oid")
_CFURL = {"cfurl_cache_response", "cfurl_cache_blob_data", "cfurl_cache_receiver_data"}
_CFURL_SQL = ("SELECT r.request_key, d.isDataOnFS, d.receiver_data, b.request_object, b.response_object, r.time_stamp FROM cfurl_cache_response r "
              "LEFT JOIN cfurl_cache_receiver_data d ON d.entry_ID = r.entry_ID LEFT JOIN cfurl_cache_blob_data b ON b.entry_ID = r.entry_ID ORDER BY r.entry_ID")


class _Database(storage.DatabaseJudge):
    """판정기의 임시 사본·WAL 적용·접속 보호를 그대로 쓰고 표만 만든다."""

    def __init__(self, work: _Work) -> None:
        super().__init__([], work.path, work.late)
        self.judge = _Removed(work)
        self.work = work
        self.whole = True                               # 모든 표를 끝까지 읽었는지
        self.torn: dict[str, list[str]] = {}            # {끝까지 읽지 못한 이유: 표 이름}
        self.short: dict[str, list[str]] = {}           # {일부만 담은 방법: 표 이름}

    def read(self, parts: storage.DatabaseParts) -> str:
        """모든 표를 읽는다. 반환: DB 를 열지 못한 이유 (성공이면 빈 문자열)."""
        self._find_left(parts)
        why = self._open(parts)
        for reason in self.judge.partial:               # WAL·저널을 적용하지 못한 이유
            self.work.note(reason.replace(", 문자열만 검색", ""))
        for reason, names in self.torn.items():
            self.work.note(f"일부만 읽은 표({reason}): {storage.shorten(names)}")
        for reason, names in self.short.items():
            self.work.note(f"{reason}만 표시한 표: {storage.shorten(names)}")
        self._leftovers(parts, "지운 기록" if self.whole and not why else "지운 기록이나 읽지 못한 행")
        return why

    def _leftovers(self, parts: storage.DatabaseParts, place: str) -> None:
        """지금 쓰지 않는 자리와 변경 기록에 남은 값. SQLite 는 지운 행의 내용을 바로 지우지 않는다."""
        for data, where in ((b"\0".join(storage.free_space(parts.main, self._stale(parts.wal))), place), (parts.wal[32:], "변경 기록(-wal)"), (parts.journal, "변경 기록(-journal)")):
            if data:
                self.work.search(storage.binary_strings(data), where)
        self._report_left(place)

    def _judge_tables(self, conn: sqlite3.Connection) -> None:
        conn.execute("PRAGMA query_only=ON")
        schema = conn.execute("SELECT CAST(name AS TEXT), CAST(sql AS TEXT) FROM sqlite_master WHERE type='table' AND substr(name, 1, 7) <> 'sqlite_' LIMIT ?",
                              (TABLES + 1,)).fetchall()             # 손상된 DB 는 이름을 글이 아닌 값으로 돌려줄 수 있다
        names = {name for name, _ in schema}
        told = {".".join(parts[:n]) for parts in (mark.split(".") for mark in known.marks_of(self.work.path)) for n in range(1, len(parts))}          # 이름으로 표시한 `표.열` 의 표
        for name in sorted(told - names) if len(schema) > TABLES else ():
            schema += conn.execute("SELECT CAST(name AS TEXT), CAST(sql AS TEXT) FROM sqlite_master WHERE type='table' AND name = ?", (name,)).fetchall()
        if _CFURL <= names:
            self.work.add(self._cache(conn))
        for name, sql in schema:
            if name in _CFURL and _CFURL <= names or sql and re.match(r"\s*CREATE\s+VIRTUAL", sql, re.I):      # 가상 표의 내용은 딸린 표에 있다
                continue
            if self.left and sql:
                self._live((name, name, sql))
            self.work.add(self._table(conn, name), keep=name in told)

    @staticmethod
    def _stale(wal: bytes) -> set[int]:
        """변경 기록에 새 내용이 있어 본문에는 이전 내용이 남은 페이지 번호."""
        page = int.from_bytes(wal[8:12], "big")
        return {int.from_bytes(wal[at:at + 4], "big") for at in range(32, len(wal), 24 + page)} if page >= 512 else set()

    def _each(self, conn: sqlite3.Connection, name: str, sql: str) -> Iterator[tuple[Any, ...]]:
        """질의 결과. 손상된 페이지나 상한을 만나면 이유를 적고 그때까지 읽은 행으로 끝낸다."""
        try:
            for row in conn.execute(sql):
                self.room -= sum(len(v) for v in row if isinstance(v, (str, bytes)))
                if self.room < 0:                       # 생성 컬럼·기본값은 파일보다 훨씬 큰 값을 만들 수 있다
                    self._stopped("값의 크기 상한", name)
                    return
                yield row
        except sqlite3.Error as e:
            self._stopped("시간 상한" if self.stop() else storage.excerpt(str(e), 60), name)

    def _stopped(self, reason: str, name: str) -> None:
        self.whole = False
        names = self.torn.setdefault(reason, [])
        if name not in names:
            names.append(name)

    def _rows(self, conn: sqlite3.Connection, name: str, sql: str) -> tuple[list[tuple[Any, ...]], bool]:
        """질의 결과와 끝까지 읽었는지."""
        rows = list(self._each(conn, name, sql))
        return rows, not any(name in names for names in self.torn.values())

    def _count(self, conn: sqlite3.Connection, name: str) -> int:
        try:
            return conn.execute(f"SELECT COUNT(*) FROM {storage._quote_name(name)}").fetchone()[0]
        except sqlite3.Error:
            return -1                                   # 손상된 표: 읽히는 행까지만 센다

    def _table(self, conn: sqlite3.Connection, name: str) -> Table:
        work, quoted = self.work, storage._quote_name(name)
        try:
            info = [r for r in conn.execute(f"PRAGMA table_xinfo({quoted})") if r[6] != 1]
        except sqlite3.Error:
            info = []
        columns = [str(r[1]) for r in info]
        if not columns:
            self._stopped("표의 구조 해석 불가", name)
            return Table(name, [], [], 0, True)
        total, most = self._count(conn, name), work.most(len(columns))
        rowid = self._rowid(conn, quoted, columns) if total > most else ""          # 큰 표는 나중에 넣은 행을 남긴다
        select = f"SELECT {', '.join(map(storage._quote_name, columns))} FROM {quoted}" + (f" ORDER BY {rowid} DESC" if rowid else "")
        rows, whole = self._rows(conn, name, f"{select} LIMIT {most}")
        if rowid:
            rows.reverse()
        total = max(total, len(rows))
        work.cells -= len(rows) * len(columns)
        cut = work.cut or not whole or total > len(rows)
        if {"host_key", "name", "value"} <= set(columns):
            return _cookie_table(work, name, [_chrome_cookie(dict(zip(columns, r))) for r in rows], total, cut)
        keys = sorted((r[5], i) for i, r in enumerate(info) if r[5])
        serial = keys[0][1] if len(keys) == 1 and str(info[keys[0][1]][2]).upper() == "INTEGER" else -1
        pair = _pair_columns(columns)
        wide = name == "ItemTable" and {"key", "value"} <= {c.lower() for c in columns}        # WebKit 의 Local Storage: 값이 UTF-16

        def make(row: tuple[Any, ...]) -> list[Cell]:
            return work.row(columns, [Cell(str(v)) if i == serial else _wide_text(v) if wide and isinstance(v, bytes) else _blob(columns[i], v) if isinstance(v, bytes)
                                      else "" if v is None else str(v) for i, v in enumerate(row)], pair, name)

        def live(row: tuple[Any, ...]) -> None:         # 행 번호와 저장하지 않는 생성 컬럼은 레코드에 없다
            if self.left:
                self._live(v for i, v in enumerate(row) if i != serial and info[i][6] != 2)
        for row in rows:
            live(row)
        shown, more = [make(row) for row in rows], _More(work, make)
        for row in self._each(conn, name, f"{select} LIMIT -1 OFFSET {most}") if whole and total > most else ():
            live(row)
            more.push(row)
        extra = more.done(shown)
        if total > most:
            self.short.setdefault(f"{'마지막' if rowid else '앞'} {most:,}행{'과 드러난 값이 있는 행' if extra else ''}", []).append(name)
        return Table(name, [(c, str(r[2])) for c, r in zip(columns, info)], [*reversed(extra), *shown] if rowid else [*shown, *extra], total, cut, [i for _, i in keys], True)

    @staticmethod
    def _rowid(conn: sqlite3.Connection, quoted: str, columns: list[str]) -> str:
        """행 번호를 부르는 이름. 행 번호가 없는 표(WITHOUT ROWID)면 빈 문자열."""
        name = next((r for r in _ROWID if r not in {c.lower() for c in columns}), "")
        try:
            conn.execute(f"SELECT {name} FROM {quoted} LIMIT 0")
        except sqlite3.Error:
            return ""
        return name

    def _cache(self, conn: sqlite3.Connection) -> Table:
        """iOS URLCache: 요청과 응답을 나누어 담은 세 표를 주소별로 잇는다."""
        columns = ["주소", "응답", "요청 정보", "응답 정보", "시각"]
        rows, whole = self._rows(conn, "cfurl_cache_response", f"{_CFURL_SQL} LIMIT {self.work.most(len(columns))}")
        total = max(self._count(conn, "cfurl_cache_response"), len(rows))

        def make(row: tuple[Any, ...]) -> list[Cell]:
            url, outside, body, request, response, when = row
            name = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body or "")
            shown: str | Cell = Cell(f"fsCachedData/{name} 파일에 저장") if outside else _blob("응답", body) if isinstance(body, bytes) else name
            texts: list[str | Cell] = [str(url or ""), shown, *(_blob("", v) if isinstance(v, bytes) else str(v or "") for v in (request, response)), Cell(str(when or ""))]
            return self.work.row(["url", *columns[1:]], texts, (None, set()), "")
        return Table("응답 캐시", [(c, "") for c in columns], [make(row) for row in rows], total, self.work.cut or not whole or total > len(rows))


class _Removed(storage.Judge):
    """지운 레코드에서 찾은 이름과 값만 받는다."""

    def __init__(self, work: _Work) -> None:
        super().__init__([], work.path, stop=work.late)
        self.work = work

    def add(self, level: str, kind: str, group: str, text: str, raw: str = "", same: bool = False) -> None:
        name = group.partition("|")[2]
        if group.startswith("deleted|") and (label := exposure.of(name, raw)[1]):
            self.work.hit(text.partition("에 민감 키 잔존")[0], raw, f"{name}: {raw}", label)


def _sqlite(work: _Work, data: bytes) -> tuple[str, str]:
    page = int.from_bytes(data[16:18], "big")
    size = (65536 if page == 1 else page) * int.from_bytes(data[28:32], "big") if data[24:28] == data[92:96] else 0       # 두 값이 다르면 적힌 크기는 옛 값이다
    if len(data) < size <= PAD_BYTES and not work.sides.get("-wal"):       # 끝이 잘린 DB: 빈 페이지를 채워야 SQLite 가 앞의 표라도 연다
        work.note("DB 파일의 뒷부분이 없어 읽을 수 있는 행만 표시")
        work.cut = True
        data = data.ljust(size, b"\x00")
    database = _Database(work)
    why = database.read(storage.DatabaseParts(data, work.sides.get("-wal", b""), work.sides.get("-journal", b"")))
    if why:
        work.note(f"DB를 끝까지 읽지 못함({why})")
    done = UNREAD if why and not work.tables else OK
    if why or database.torn:                            # 표로 읽지 못한 행도 글로는 남아 있다
        work.strings(data, "파일에서 찾은 글")
    return "sqlite", done


def _wide_text(value: bytes) -> str:
    text = value.decode("utf-16-le", "replace")
    return text if storage._few_controls(text) else _readable(value)[0]


# =============================================================================
# 쿠키, Keychain
# =============================================================================

def _cookie_table(work: _Work, name: str, rows: list[tuple[str | Cell, ...]], total: int, cut: bool) -> Table:
    def make(row: tuple[str | Cell, ...]) -> list[Cell]:
        host, title, value, *rest = row
        return [Cell(_shown(str(host))), work.label(str(title)), value if isinstance(value, Cell) else work.cell(str(title), value), *(Cell(_shown(str(v))) for v in rest)]
    return Table(name, COOKIES, [make(row) for row in rows], total, cut, [0, 1, 5])


def _yes(flag: Any) -> str:
    return "예" if flag else "아니요"


def _chrome_cookie(row: dict[str, Any]) -> tuple[str | Cell, ...]:
    value: str | Cell = str(row["value"] or "")
    sealed = row.get("encrypted_value")
    if not value and isinstance(sealed, bytes) and sealed:
        value = Cell(f"암호화된 값 {_size(len(sealed))}")
    expires = row.get("expires_utc")
    return (str(row["host_key"] or ""), str(row["name"] or ""), value, _yes(row.get("is_httponly", row.get("httponly"))), _yes(row.get("is_secure", row.get("secure"))),
            str(row.get("path") or ""), _date(CHROME_EPOCH, expires / 1e6) if isinstance(expires, int) and expires else "앱을 닫을 때")


def _binary_cookies(work: _Work, data: bytes) -> tuple[str, str]:
    """iOS 의 Cookies.binarycookies: [cook][페이지 수][페이지 크기 …][페이지 …], 페이지마다 쿠키의 위치 목록."""
    count = int.from_bytes(data[4:8], "big")
    at = 8 + 4 * count
    rows: list[tuple[str | Cell, ...]] = []
    broken = at > len(data)
    for number in range(0 if broken else count):
        size = int.from_bytes(data[8 + 4 * number:12 + 4 * number], "big")
        page = data[at:at + size]
        at += size
        broken = broken or len(page) != size
        many = int.from_bytes(page[4:8], "little")
        for i in range(min(many, len(page) // 4)):
            start = int.from_bytes(page[8 + 4 * i:12 + 4 * i], "little")
            cookie = _binary_cookie(page[start:start + int.from_bytes(page[start:start + 4], "little")]) if start else None
            if cookie is None:
                broken = True
            else:
                rows.append(cookie)
    if broken:
        work.note("쿠키 파일이 손상되어 일부만 표시")
    work.add(_cookie_table(work, "", rows[:ROWS], len(rows), work.cut or broken or len(rows) > ROWS))
    return "cookies", OK if rows or not broken else UNREAD


def _binary_cookie(raw: bytes) -> tuple[str | Cell, ...] | None:
    if len(raw) < 56:
        return None
    flags, _, *places = struct.unpack("<6I", raw[8:32])
    expires = struct.unpack("<d", raw[40:48])[0]
    if not all(56 <= p < len(raw) for p in places):
        return None
    host, name, path, value = (raw[p:raw.find(b"\0", p) if raw.find(b"\0", p) >= 0 else len(raw)].decode("utf-8", "replace") for p in places)
    return host, name, value, _yes(flags & 4), _yes(flags & 1), path, _date(MAC_EPOCH, expires)


_ACCESSIBLE = {"WhenUnlocked": "잠금 해제 때", "AfterFirstUnlock": "켠 뒤 첫 잠금 해제부터", "Always": "항상", "WhenPasscodeSet": "암호를 설정한 기기의 잠금 해제 때"}


def _accessible(name: str) -> str:
    base = name.removesuffix("ThisDeviceOnly")
    return _ACCESSIBLE.get(base, base) + (", 이 기기만" if base != name else "")


def _keychain(work: _Work, items: list[Any]) -> tuple[str, str]:
    """`xraygun dump keychain` 이 저장한 항목. Keychain 은 값을 암호화하므로, 잠긴 상태에서도 읽히는 항목(항상)의 비밀값만 드러난 값으로 본다."""
    items = [i for i in items if isinstance(i, dict)]
    closed = sum(i.get("value") is None and str(i.get("class", "")).endswith("비밀번호") for i in items)

    def make(item: dict[str, Any]) -> list[Cell]:
        text = {k: str(item.get(k) or "") for k in ("account", "service", "label", "tag", "accessible", "class", "access_group", "modified")}
        value = str(item.get("value") or "")
        shown: str | Cell = value
        if item.get("value_base64") and (raw := storage.unbase64(value, short=True)) is not None:
            shown = _blob(text["account"], raw)
        if not text["accessible"].startswith("Always"):
            shown = Cell(_shown(shown)) if isinstance(shown, str) else Cell(shown.v)
        elif isinstance(shown, str):
            tried = [work.cell(name, shown) for name in (text["account"], text["service"], text["label"], text["tag"]) if name] or [work.cell("", shown)]
            shown = next((c for c in tried if c.x), tried[0])
        return [Cell(text["account"] or text["tag"] or text["label"]), Cell(text["service"]), shown, Cell(_accessible(text["accessible"])), Cell(text["class"]),
                Cell(text["access_group"]), Cell(_yes(item.get("synchronizable"))), Cell(text["modified"])]
    cols = [(c, "") for c in ("계정", "서비스", "값", "접근 가능 시점", "종류", "접근 그룹", "iCloud 동기화", "수정 시각")]
    work.add(work.fill("", cols, items, make, [0, 1, 4, 5]))
    if closed:
        work.note(f"사용자 인증이 필요해 값을 읽지 못한 항목 {closed}개")
    return "keychain", OK


# =============================================================================
# HTTP 캐시, WebView 의 LevelDB
# =============================================================================

def _chrome_entry(work: _Work, data: bytes, depth: int) -> tuple[str, str]:
    """Chromium HTTP 캐시 항목: 머리말, 주소, 본문, 응답 머리글 순서."""
    length = int.from_bytes(data[12:16], "little")
    key = data[24:24 + length].decode("utf-8", "replace").split(" ")[-1]        # 주소 앞에 나누기용 값과 출처가 붙는다: 1/0/_dk_https://a https://a https://a/me
    address = re.search(r"https?://", key)
    body, _, tail = data[24 + length:].partition(storage._CHROME_EOF)
    lines = storage.binary_strings(tail).split("\n")
    headers = [m.group("name", "value") for m in map(_HEADER.match, lines) if m]
    status = next((line for line in lines if line.startswith("HTTP/")), "")
    rows = [("주소", key[address.start():] if address else key), *([("상태", status)] if status else []), *headers]
    work.add(work.fill("", FACTS, rows, lambda r: [Cell(r[0]), work.cell(_HTTP_NAMES.get(r[0], r[0]), r[1])]))
    coding = next((value.strip().lower() for name, value in headers if name.lower() == "content-encoding"), "")
    if body and coding in ("br", "zstd", "dcb", "dcz"):
        work.note(f"본문이 {coding}로 압축되어 내용 확인 불가")
        return "http", UNREAD
    if body:
        kind, state = work.inner(body, "본문", depth)
        return "http", state if state in (LOCKED, UNREAD) and kind != "media" else OK
    return "http", OK


def _leveldb(work: _Work, data: bytes, suffix: str) -> tuple[str, str]:
    """WebView 의 Local Storage, Session Storage, IndexedDB 와 그 밖의 LevelDB 파일 하나."""
    pairs, whole = storage.leveldb_log(data, work.late) if suffix == "log" else storage.leveldb_table(data, storage.INFLATE_LIMIT, work.late)
    if not whole:
        work.note("LevelDB 파일의 일부를 해석하지 못함")
    path = f"/{work.path}"
    if "/IndexedDB/" in path:
        kind, items, cols = "indexeddb", _indexed_items(pairs), [("저장소", ""), KV[0], KV[2]]
    elif "/Local Storage/" in path or "/Session Storage/" in path:
        kind, items, cols = "leveldb", _web_items(pairs), [("출처", ""), KV[0], KV[2]]
    else:
        kind, cols = "leveldb", [KV[0], KV[2]]
        items = [((_leveldb_name(key),), _leveldb_value(value)) for key, value in pairs if value]
    if items:
        work.note("앱이 지운 항목도 파일을 정리하기 전까지 함께 표시")
        _latest(work, items, cols, newest_first=suffix != "log")
    elif not whole:
        work.strings(data)
    return kind, OK if items or whole else UNREAD


def _leveldb_name(raw: bytes) -> str:
    text = storage._leveldb_text(raw)
    return text if text is not None else _readable(raw)[0]


def _leveldb_value(raw: bytes) -> str | Cell:
    text = storage._leveldb_text(raw)
    return text if text is not None else _blob("", raw)


def _web_items(pairs: list[tuple[bytes, bytes]]) -> list[tuple[tuple[str, ...], str | Cell]]:
    """Local Storage(`_출처\\0이름`)와 Session Storage(`map-번호-이름`)의 항목. 브라우저가 스스로 적는 기록(META, VERSION, namespace)은 뺀다."""
    origins = {value.decode("latin-1"): key.decode("utf-8", "replace").split("-", 2)[-1] for key, value in pairs if key.startswith(b"namespace-")}
    items: list[tuple[tuple[str, ...], str | Cell]] = []
    for key, value in pairs:
        if key[:1] == b"_" and b"\x00" in key and value:
            origin, _, name = key[1:].partition(b"\x00")
            items.append(((origin.decode("utf-8", "replace"), _leveldb_name(name)), _leveldb_value(value)))
        elif key.startswith(b"map-") and value:
            number, _, name = key[4:].decode("utf-8", "replace").partition("-")
            items.append(((origins.get(number, f"세션 {number}"), name), _wide_text(value) if len(value) % 2 == 0 else _leveldb_value(value)))
    return items


# --- IndexedDB (키와 값의 부호화는 Chromium 의 indexed_db_leveldb_coding, V8 의 value-serializer 형식) ---

def _indexed_items(pairs: list[tuple[bytes, bytes]]) -> list[tuple[tuple[str, ...], str | Cell]]:
    """IndexedDB 의 (저장소, 이름) → 값. 저장소의 이름은 같은 파일에 정보가 있을 때만 알 수 있고, 없으면 번호로 적는다."""
    names: dict[tuple[int, int], str] = {}
    records: list[tuple[tuple[int, int], bytes, bytes]] = []
    for key, value in pairs:
        try:
            place, rest = _indexed_place(key)
            if place[1:] == (0, 0) and place[0] and rest[:1] == b"\x32":            # 저장소 정보: 번호, 항목 0 이 이름
                number, at = adb._varint(rest, 1)
                if rest[at:at + 1] == b"\x00" and value:
                    names[place[0], number] = value.decode("utf-16-be", "replace")
            elif place[2] == 1 and value:                                           # 색인 1: 저장한 값
                records.append((place[:2], rest, value))
        except ValueError:
            continue
    items: list[tuple[tuple[str, ...], str | Cell]] = []
    for place, rest, value in records:
        try:
            name = _value_text(_indexed_key(rest, 0)[0])
        except (ValueError, struct.error):
            name = _readable(rest)[0]
        items.append(((names.get(place, f"DB {place[0]}, 저장소 {place[1]}"), name), _indexed_value(value)))
    return items


def _indexed_place(key: bytes) -> tuple[tuple[int, int, int], bytes]:
    """키 앞부분의 (DB, 저장소, 색인) 번호와 나머지."""
    if not key:
        raise ValueError("빈 키")
    sizes = ((key[0] >> 5) + 1, (key[0] >> 2 & 7) + 1, (key[0] & 3) + 1)
    if len(key) < 1 + sum(sizes):
        raise ValueError("키 길이 부족")
    at, numbers = 1, []
    for size in sizes:
        numbers.append(int.from_bytes(key[at:at + size], "little"))
        at += size
    return (numbers[0], numbers[1], numbers[2]), key[at:]


def _indexed_key(raw: bytes, at: int, depth: int = 0) -> tuple[Any, int]:
    kind, at = raw[at] if at < len(raw) else -1, at + 1
    if kind == 1:                                       # 글: 글자 수와 UTF-16BE
        length, at = adb._varint(raw, at)
        return raw[at:at + 2 * length].decode("utf-16-be", "replace"), at + 2 * length
    if kind in (2, 3):                                  # 날짜, 숫자
        number = struct.unpack("<d", raw[at:at + 8])[0]
        return (_date(datetime(1970, 1, 1), number / 1000) if kind == 2 else int(number) if number.is_integer() else number), at + 8
    if kind == 4 and depth < 10:
        count, at = adb._varint(raw, at)
        out = []
        for _ in range(min(count, 1000)):
            item, at = _indexed_key(raw, at, depth + 1)
            out.append(item)
        return out, at
    if kind == 6:
        length, at = adb._varint(raw, at)
        return raw[at:at + length].hex(), at + length
    raise ValueError("알 수 없는 키 형식")


def _indexed_value(raw: bytes) -> str | Cell:
    try:
        _, at = adb._varint(raw, 0)                     # 값의 판 번호
        body = raw[at:]
        if body[:3] == b"\xff\x11\x01":
            return Cell("큰 값이라 별도 파일(.blob)에 저장")
        if body[:3] == b"\xff\x11\x02":
            body = storage.snappy_decompress(body[3:])
        return _value_text(_V8(body).read())
    except (ValueError, struct.error, RecursionError):
        return _blob("", raw)


class _V8:
    """V8 이 직렬화한 자바스크립트 값에서 이름과 값만 꺼낸다. 객체나 함수를 만들지 않으며, 모르는 자료형을 만나면 ValueError."""

    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def read(self) -> Any:
        while self.data[self.at:self.at + 1] == b"\xff":        # Blink 와 V8 의 판 번호. Blink 21 부터 뒤에 꼬리 위치 13바이트가 붙는다
            self.at += 1
            self.number()
            self.at += 13 if self.data[self.at:self.at + 1] == b"\xfe" else 0
        return self.value(0)

    def take(self, size: int) -> bytes:
        body = self.data[self.at:self.at + size]
        if len(body) != size:
            raise ValueError("값이 중간에 끊김")
        self.at += size
        return body

    def number(self) -> int:
        value, self.at = adb._varint(self.data, self.at)
        return value

    def until(self, end: bytes, tail: int, depth: int) -> Iterator[Any]:
        """end 표식까지의 값. tail: 표식 뒤에 적힌 개수의 수."""
        while True:
            while self.data[self.at:self.at + 1] == b"\x00":
                self.at += 1
            if self.data[self.at:self.at + 1] == end:
                self.at += 1
                for _ in range(tail):
                    self.number()
                return
            yield self.value(depth + 1)

    def members(self, end: bytes, tail: int, depth: int) -> dict[str, Any]:
        found = list(self.until(end, tail, depth))
        return {_value_text(name): value for name, value in zip(found[::2], found[1::2])}

    def value(self, depth: int) -> Any:
        tag = self.take(1)
        while tag == b"\x00":                           # 두 바이트 글을 맞추는 채움
            tag = self.take(1)
        if depth > 100:
            raise ValueError("단계 상한 초과")
        if tag in (b'"', b"c", b"S"):
            return self.take(self.number()).decode({b'"': "latin-1", b"c": "utf-16-le", b"S": "utf-8"}[tag], "replace")
        if tag == b"I":
            value = self.number()
            return value >> 1 ^ -(value & 1)
        if tag == b"U":
            return self.number()
        if tag in (b"N", b"n", b"D"):
            real = struct.unpack("<d", self.take(8))[0]
            return _date(datetime(1970, 1, 1), real / 1000) if tag == b"D" else int(real) if real.is_integer() else real
        if tag in b"TyFx_0-":
            return True if tag in b"Ty" else False if tag in b"Fx" else None
        if tag == b"s":
            return self.value(depth + 1)
        if tag == b"o":
            return self.members(b"{", 1, depth)
        if tag == b";":
            return self.members(b":", 1, depth)
        if tag == b"'":
            return list(self.until(b",", 1, depth))
        if tag == b"a":
            self.number()
            return self.members(b"@", 2, depth)
        if tag == b"A":
            items = [self.value(depth + 1) for _ in range(min(self.number(), len(self.data)))]
            extra = self.members(b"$", 2, depth)
            return [*items, extra] if extra else items
        if tag == b"B":
            return _readable(self.take(self.number()))[0]
        if tag == b"^":
            return f"(앞의 객체 {self.number()})"
        raise ValueError("알 수 없는 자료형")


__all__ = ["CELL_CHARS", "KINDS", "ROWS", "Cell", "Parsed", "Table", "cell", "expose_free_text", "locked_db", "parse_file"]
