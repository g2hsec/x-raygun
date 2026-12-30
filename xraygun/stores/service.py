"""저장소 화면의 실행기: 저장소를 읽어 표로 보관하고, 켜 두면 바뀐 파일만 다시 읽어 새로 저장된 값을 표시한다.

- 읽기는 한 번에 하나만 실행한다. 파일의 크기와 수정 시각이 같으면 다시 읽지 않는다
- 값은 원문 그대로 메모리에만 두고 상태 파일에 쓰지 않는다. 메모리 상한을 넘으면 오래 쓰지 않은 파일의 표를 버리고, 다시 열 때 그 파일만 읽는다
- 목록과 표의 상태는 이벤트 루프에서만 바꾼다. 기기 호출과 해석은 작업 스레드에서 하고 결과를 루프로 가져온다
- 증적 폴더에 쓰는 것은 수동 확인 결과(stores/manual.json)뿐이며 판정에 영향을 주지 않는다
"""
from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import json
import mmap
import os
import re
import sys
import threading
import time
from array import array
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from .. import known, ssh_session
from ..checks.android_storage import _clean, human, is_side, single_line
from ..dump.memory import REGION_KO
from ..dump.store import DUMP_DIR
from ..hooks.protocol import event_caller
from ..knowledge import manual_stores, manual_tools
from ..models import now_iso
from .classify import STORES, backup_of, manual_for, store_of
from .ios_source import SshSource, chosen_account
from .parse import (BINARY, FACTS, LOCKED, UNREAD, Cell, Parsed, Table, mark_tables, marks, name_column, parse_file, unmark_tables,
                    value_name)
from .sources import (DATA_STORES, DISCONNECTED, MIB, Content, Contents, DeviceSource, DumpSource, Issue, ReadyTable, Source, SourceError, StoreFile, batches,
                      dumped, log_cell, log_table, newest_dump, open_source, table as ready_table)

STORES_DIR, MANUAL_FILE = "stores", "manual.json"
RESULTS = ("fail", "review", "pass")
NOTE_LIMIT = 4000                       # 직접 확인한 결과의 비고에 저장하는 글자 수
WATCH_INTERVAL = 3.0                    # 변경 확인 주기(초). 설정 stores.interval 이 있으면 그 값
SLOW_EVERY = 10                         # 키 목록과 공용 폴더를 다시 보는 간격 (변경 확인 횟수)
FRESH_SECONDS = 60.0                    # 새로 저장된 행으로 표시하는 시간
MEMORY_LIMIT = 64 * MIB                 # 보관하는 표의 크기 (어림값)
RUN_LIMIT = 256 * MIB                   # 읽기 한 번에 받는 크기. 넘은 파일은 다음 읽기에서 이어서 받는다
STORE_FILES = 500                       # 저장소 하나에 표시하는 파일 수
PUBLISH_INTERVAL = 0.5
STOP_TIMEOUT = 15.0
CELL_CHARS = 2000                       # 표에 싣는 칸의 글자 수 (전체 값은 cell)
PAGE = 1000                             # 표 한 번에 주는 행 수의 상한
SEARCH_HITS = 200
SAME_HITS = 20                          # 같은 값이 있는 곳: 화면마다 보이는 수
HEAD_BYTES = 4096                       # 저장소를 정할 때 보는 파일의 앞부분
MIN_SAME = 4                            # 이보다 짧은 값은 우연히 같을 수 있어 찾지 않는다
PAST = 4                                # 표마다 기억하는 지난 내용의 수 (화면이 보던 행을 지금 표에서 다시 찾을 때)
EVENTS = 5000                           # 살펴보는 최근 후킹 기록 수
MEMORY_SCAN = 512 * MIB                 # 메모리 덤프에서 값을 찾을 때 읽는 크기
MMAP_WINDOW = 35                        # MMKV 처럼 메모리에 매핑해 쓰는 파일은 이 시간(초) 안의 변경이 수정 시각에 안 보일 수 있다
# 저장소별로 값을 저장하는 후킹 기록의 태그
WRITE_TAGS = {"prefs": ("prefs-write", "encrypted-prefs"), "db": ("sqlite-write",), "edb": ("sqlite-write",), "ext": ("external",), "pub": ("external",),
              "files": ("file-create",), "ds": ("file-create",), "cache": ("file-create",), "log": ("log",), "sdk": ("sdk-call",),
              "ud": ("userdefaults",), "ag": ("userdefaults", "file-write"), "kc": ("keychain",), "cd": ("coredata", "sqlite", "realm"),
              "doc": ("file-write",), "as": ("file-write",), "cc": ("file-write",), "tmp": ("file-write",), "sl": ("log",), "sk": ("sdk-call",)}
LOG_STORE, SDK_STORE = {"android": "log", "ios": "sl"}, {"android": "sdk", "ios": "sk"}
_PLATFORM_FRAME = re.compile(r"(?:android|androidx|com\.android|java|javax|jdk|kotlin|kotlinx|dalvik|libcore|sun)\.")
_SYSTEM_MODULE = re.compile(r"(?:UIKit(?:Core)?|Foundation|Core(?:Foundation|Data|Graphics)|QuartzCore|Security|CFNetwork|SwiftUI|WebKit|JavaScriptCore|GraphicsServices|dyld|"
                            r"lib[\w.+-]+)!")
_FORMULA = re.compile(r"[\t\r\n]|\s*[=+\-@＝＋－＠]")         # 표 계산 프로그램은 앞의 공백을 건너뛰고, 전각 기호도 수식으로 읽는다
_PLAIN_NUMBER = re.compile(r"[+-]?\d[\d,]*(?:\.\d+)?(?:[eE][+-]?\d+)?", re.A)

DENIED = "읽기 거부"                       # 기기가 파일 읽기를 거부함 (checks/android_storage.parse_stream)
NOT_READ = "아직 읽지 않은 저장소 → 다시 읽기 실행"
NOTE_TOO_LONG = f"비고는 {NOTE_LIMIT:,}자까지 저장 → 줄여서 다시 저장"
CANCELLED = "읽기 중단 → 다시 읽기로 이어서 읽음"


class StoreError(RuntimeError):
    """요청 거부 (status_code 는 API 응답 코드)."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code, self.detail = status_code, detail


@dataclass
class _Table:
    """표의 요약. 표를 메모리에서 버린 뒤에도 남아 목록과 변경 비교에 쓴다."""
    id: str
    name: str
    total: int
    shown: int
    exposed: int
    labels: Counter[str]
    sums: array[int]                                    # 행마다의 값 묶음의 해시
    lit: array[int]                                     # 강조한 값이 있는 행 (0부터)
    facts: bool = False                                 # 앱의 값이 아니라 도구가 확인한 파일의 종류와 크기
    told: Counter[str] = field(default_factory=Counter)         # 점검자의 표시 id → 그 표시가 맞은 칸 수
    since: int = 0                                      # 이 내용이 된 때의 rev
    past: list[tuple[int, array[int]]] = field(default_factory=list)        # 지난 내용의 (rev, sums)
    marks: dict[int, float] = field(default_factory=dict)       # 새로 저장된 행의 해시 → 알아챈 시각

    def live(self, now: float) -> set[int]:
        """아직 새로 저장된 것으로 표시할 행의 해시."""
        return {s for s, at in self.marks.items() if now - at < FRESH_SECONDS}

    def fresh(self, now: float) -> int:
        live = self.live(now)
        return sum(s in live for s in self.sums) if live else 0


@dataclass
class _File:
    path: str
    store: str
    size: int
    epoch: int
    version: Any                                        # None 이면 다음 확인에서 다시 읽는다
    state: str
    reason: str
    kind: str
    manual: str | None
    tables: list[_Table]
    parsed: Parsed | None
    source: StoreFile | None                            # 다시 읽을 파일. None 이면 명령 출력으로 만든 표
    weight: int = 0
    used: float = 0.0
    known: str = ""                                     # 해석할 때 쓴 아는 값과 표시의 목록 (known.digest)


@dataclass(frozen=True)
class _Place:
    """표 하나의 위치와 내용 (작업 스레드에 넘기는 읽기 전용 값)."""
    file: _File
    meta: _Table
    table: Table


class StoreService:
    """저장소 화면 하나의 상태. 엔진이 만든 연결(bridge)로 화면에 알린다."""

    def __init__(self, cfg: Any, *, hooks: Any = None, traffic: Any = None, interval: float | None = None) -> None:
        self.cfg = cfg
        self.hooks, self.traffic = hooks, traffic
        self.interval = float(interval if interval is not None else getattr(getattr(cfg, "stores", None), "interval", None) or WATCH_INTERVAL)
        self.stop_timeout = STOP_TIMEOUT
        self._bridge: Any = None
        self._adb: Any = None
        self._source: Source | None = None
        self._files: dict[str, _File] = {}
        self._tables: dict[str, tuple[str, int]] = {}           # 표 id → (파일 경로, 순서)
        self._issues: dict[str, Issue] = {}
        self._notes: dict[str, str] = {}
        self._problems: list[str] = []
        self._hidden = 0
        self._rev = 0
        self._state, self._error, self._read_at = "idle", None, None
        self._progress: dict[str, int] | None = None
        self._complete = False                                  # 이 소스를 끝까지 읽은 적이 있는지 (새 파일을 새로 저장된 것으로 볼 기준)
        self._cancel = threading.Event()
        self._task: asyncio.Task[None] | None = None
        self._watcher: asyncio.Task[None] | None = None
        self._turn = asyncio.Lock()                             # 전체 확인은 한 번에 하나 (다시 읽기와 변경 확인이 겹치지 않게)
        self._io = asyncio.Lock()                               # 기기 호출은 한 번에 하나 (확인하는 동안 연 표의 다시 읽기 포함)
        self._manual: dict[str, dict[str, Any]] | None = None
        self._saving = asyncio.Lock()                           # 수동 확인 결과는 한 번에 하나씩 저장한다
        self._memory: tuple[tuple[str, str], list[dict[str, Any]]] | None = None
        self._matched: tuple[str, dict[str, tuple[array[int], list[int]]]] = ("", {})       # 값 목록에서 마지막으로 찾은 글과 표마다의 (내용, 맞은 행)
        self._stale = False                                     # 표시가 바뀌어 다시 읽어야 하는 파일이 있는지
        self._marked: tuple[known.Value, ...] = ()              # 보관한 표에 마지막으로 적용한, 값으로 한 표시
        self._marking = asyncio.Lock()                          # 표시는 한 번에 하나씩 적용한다
        self._stopping = False

    # ------------------------------------------------------------------ 연결과 상태
    def bind(self, bridge: Any, adb: Any) -> None:
        self._bridge, self._adb = bridge, adb

    @property
    def target(self) -> Any:
        return self.cfg.target

    @property
    def platform(self) -> str:
        return self.target.platform

    @property
    def watching(self) -> bool:
        return self._watcher is not None

    @property
    def exposed(self) -> int:
        return sum(t.exposed for f in self._files.values() if f.store for t in f.tables)

    def status(self) -> dict[str, Any]:
        """화면 위쪽 표시와 스냅샷에 싣는 요약 (값 없음)."""
        return {"state": self._state, "rev": self._rev, "watch": self.watching, "exposed": self.exposed, "read_at": self._read_at, "error": self._error,
                "progress": self._progress}

    def refresh(self) -> dict[str, Any]:
        """전체를 다시 확인한다. 이미 읽는 중이면 그 읽기를 그대로 둔다."""
        if self._task is None:
            self._cancel = threading.Event()
            self._task = asyncio.ensure_future(self._read(self._cancel, manual=True))
        return self.status()

    def source_changed(self) -> None:
        """읽을 곳(SSH 계정)이 바뀜: 진행 중인 읽기를 멈추고 새 자리에서 다시 읽는다. 아직 한 번도 읽지 않았으면 화면이 열릴 때 읽는다."""
        if self._state == "idle" or self._stopping:
            return
        if self._task is None:
            self.refresh()
        else:
            self._cancel.set()
            self._task.add_done_callback(lambda _: self._stopping or self.refresh())

    def cancel(self) -> dict[str, Any]:
        """진행 중인 읽기를 다음 파일 묶음 앞에서 멈춘다. 읽은 저장소는 남긴다."""
        self._cancel.set()
        return self.status()

    async def rebuild(self, marks: bool = False) -> None:
        """아는 값의 목록이 바뀌었을 때: 읽은 표를 새 기준으로 다시 만든다. 아직 읽지 않았으면 읽기를 시작하지 않는다.
        marks: 점검자의 표시만 바뀌었을 때. 보관한 표에 바로 적용하고, 그것만으로 알 수 없는 파일만 다시 읽는다."""
        async with self._turn:                                  # 읽는 중이면 그 읽기가 끝난 뒤에
            if marks:
                await self.apply_marks()
            else:
                for path, file in list(self._files.items()):
                    self._files[path] = replace(file, version=None)
            again, self._stale = self._stale or not marks, False
        if self._files and again and not self.watching:
            self.refresh()

    async def apply_marks(self) -> None:
        """점검자의 표시를 보관한 표에 바로 적용한다 (기기를 읽지 않는다)."""
        async with self._marking:
            now, moved = known.digest(), False
            values = tuple(v for v in known.values() if v.marked)
            wide, self._marked = values != self._marked, values
            for path in list(self._files):
                f = self._files.get(path)
                if f is None or f.known == now:
                    continue
                if wide or known.marks_of(path) or any(t.told for t in f.tables):
                    moved |= await self._renew(f)
                else:                                           # 다른 파일의 이름에 한 표시
                    f.known = now
        if moved:
            await self._changed()

    async def _renew(self, f: _File) -> bool:
        """파일 하나의 표에 지금의 표시를 적용한다. 반환: 강조가 바뀌었는지."""
        now, moved = known.digest(), False
        found = await asyncio.to_thread(_remark, f) if f.parsed is not None else None
        f.known = now
        if found is None or found[0]:                           # 메모리에서 버린 표, 담지 못한 행, 표시와 별개로 드러난 값인지 모르는 칸
            f.version, self._stale = None, self._stale or f.source is not None
        for meta, (exposed, labels, lit, told) in zip(f.tables, found[1] if found is not None else ()):
            moved |= (meta.labels, meta.lit, meta.told) != (labels, lit, told)
            meta.exposed, meta.labels, meta.lit, meta.told = exposed, labels, lit, told
        return moved

    async def wait(self) -> None:
        """진행 중인 읽기가 끝날 때까지 기다린다 (명령줄과 시험용)."""
        if self._task is not None:
            await asyncio.wait({self._task})

    async def watch(self, on: bool) -> dict[str, Any]:
        """변경 확인을 켜고 끈다."""
        if on and self._watcher is None:
            self._watcher = asyncio.ensure_future(self._watch())
            await self._log(f"저장소 변경 확인 시작 ({self.interval:g}초마다)")
            await self._changed()
        elif not on and self._watcher is not None:
            await self._end_watch()
            await self._log("저장소 변경 확인 종료")
            await self._changed()
        return self.status()

    async def stop(self) -> None:
        """서버 종료: 읽던 파일 묶음이 끝날 때까지만 기다린다. SSH 로 실행 중인 명령은 바로 멈춘다."""
        self._stopping = True
        self._cancel.set()
        await self._end_watch()
        if self.platform == "ios":
            await asyncio.to_thread(ssh_session.close_all)
        if self._task is not None:
            _, pending = await asyncio.wait({self._task}, timeout=self.stop_timeout)
            if pending:
                await self._log("저장소 읽기가 끝나지 않아 기다리지 않고 종료", "warn")
                for task in pending:
                    task.cancel()

    async def _end_watch(self) -> None:
        watcher, self._watcher = self._watcher, None
        if watcher is not None and watcher is not asyncio.current_task():
            watcher.cancel()
            await asyncio.wait({watcher})
            if self._state == "reading" and self._task is None:     # 첫 읽기 도중에 끔
                self._state, self._progress = "ready" if self._read_at else "idle", None

    async def _log(self, msg: str, level: str = "info") -> None:
        if self._bridge is not None:
            await self._bridge.log(msg, level, category="stores")

    async def _changed(self) -> None:
        self._rev += 1
        if self._bridge is not None:
            await self._bridge.publish({"type": "stores", "ts": now_iso(), "rev": self._rev, "state": self._state, "exposed": self.exposed, "read_at": self._read_at,
                                        "watch": self.watching, "error": self._error})

    # ------------------------------------------------------------------ 읽기
    async def _watch(self) -> None:
        """끌 때까지 바뀐 파일만 다시 읽는다. 기기가 끊기면 읽은 내용을 그대로 두고 다시 연결되기를 기다린다."""
        turn, broken = 0, ""
        while True:
            try:
                if self._task is not None:
                    await self.wait()
                else:
                    self._cancel = threading.Event()
                    before = self._error
                    await self._read(self._cancel, manual=False, slow=turn % SLOW_EVERY == 0)
                    if self._error != before:
                        await self._log(self._error or "저장소 변경 확인 재개", "warn" if self._error else "info")
                broken = ""
            except Exception as e:  # noqa: BLE001 - 한 번의 오류로 확인이 끝나면 화면에는 켜진 것으로 남는다
                self._progress = None
                if (now := f"{type(e).__name__}: {single_line(e)[:200]}") != broken:          # 같은 오류는 한 번만 알린다
                    broken = now
                    await self._log(f"저장소 변경 확인 오류, 다음 차례에 다시 확인: {now}", "error")
            turn += 1
            await asyncio.sleep(self.interval)

    async def _read(self, cancel: threading.Event, *, manual: bool, slow: bool = True) -> None:
        """확인 한 번: 목록을 받고, 바뀐 파일만 읽어 표를 바꾼다. 실패해도 읽은 저장소는 남긴다."""
        async with self._turn:
            shown = (self._error, self._state)
            if manual or self._read_at is None and self._error is None:
                self._state, self._error = "reading", None
                await self._changed()
            error = await self._attempt(cancel, manual, slow)
            self._progress, self._error = None, error
            self._state = "error" if error and error != CANCELLED and not self._read_at else "ready"
            if manual:
                self._task = None
            if self._expire() or manual or (self._error, self._state) != shown:
                await self._changed()

    async def _attempt(self, cancel: threading.Event, manual: bool, slow: bool) -> str | None:
        """반환: 화면에 적을 문구 (다 읽었으면 None)."""
        try:
            async with self._io:
                source, contents = await asyncio.to_thread(self._contents, manual, slow)
            if self._source is not source:                          # 기기와 덤프는 다른 시점의 자료이므로 서로 비교하지 않는다
                self._files.clear()
                self._tables.clear()
                self._complete, self._source = False, source
            await self._load(source, contents, cancel, manual)
            self._complete, self._read_at = True, now_iso()
            return contents.error
        except SourceError as e:
            await self._put_ready(await asyncio.to_thread(self._hook_tables, self._events(), True))       # 읽을 곳이 없어도 후킹 기록은 보여 준다
            return str(e)
        except _Cancelled:
            return CANCELLED
        except asyncio.CancelledError:
            cancel.set()
            raise
        except Exception as e:  # noqa: BLE001 - 예상하지 못한 오류도 화면에 이유를 남긴다
            error = f"저장소 읽기 내부 오류: {type(e).__name__}: {single_line(e)[:200]}"
            await self._log(error, "error")
            return error

    def _contents(self, manual: bool, slow: bool) -> tuple[Source, Contents]:
        """읽을 곳을 고르고 목록을 받는다 (작업 스레드). 변경 확인 중에는 기기가 끊겨도 덤프로 바꾸지 않는다."""
        source = self._source
        if source is None or manual:
            chosen = open_source(self.target, self._adb, retry=manual)
            if source is None or type(chosen) is not type(source) or getattr(chosen, "account", None) != getattr(source, "account", None):
                source = chosen
            elif isinstance(source, DumpSource):
                source.hint = chosen.hint
        elif isinstance(source, DeviceSource) and not self._adb.available()[0]:
            raise SourceError(DISCONNECTED)
        elif isinstance(source, SshSource) and chosen_account(self.target) != source.account:
            source = open_source(self.target, self._adb, retry=False)       # SSH 계정을 바꾸거나 지움
        elif isinstance(source, DumpSource) and (self.platform == "ios" or self._adb is not None and self._adb.available()[0]):
            chosen = open_source(self.target, self._adb, retry=False)       # 덤프를 보는 동안 기기가 연결되거나 SSH 계정이 등록됨
            if isinstance(chosen, DumpSource):
                source.hint = chosen.hint
            else:
                source = chosen
        return source, source.contents(slow)

    async def _load(self, source: Source, contents: Contents, cancel: threading.Event, manual: bool) -> None:
        wanted, hidden, notes = await asyncio.to_thread(self._sort_out, contents.files)
        logs = LOG_STORE[self.platform]
        from_device = any(r.store == logs for r in contents.ready)
        ready = contents.ready + await asyncio.to_thread(self._hook_tables, self._events(), not from_device)
        issues = dict(contents.issues)
        if not from_device and any(r.store == logs for r in ready):
            issues.pop(logs, None)
        elif self.platform == "ios" and not any(f.store == logs for f in wanted):
            issues[logs] = Issue("앱 로그 기록 없음, 로그 후킹 스크립트를 실행하거나 PC 에서 로그 수집", "ios-logs")
        notes = {k: ", ".join(n for n in (contents.notes.get(k), notes.get(k)) if n) for k in {**contents.notes, **notes}}
        state = (issues, notes, contents.problems, hidden)
        moved = state != (self._issues, self._notes, self._problems, self._hidden)
        self._issues, self._notes, self._problems, self._hidden = state

        # 이번에 확인하지 못한 저장소는 지난번에 읽은 내용을 남긴다 (이유는 issues 로 함께 보인다)
        keep = {f.path for f in wanted} | {s.path for f in wanted for s in f.sides.values()} | {_ready_path(r) for r in ready} \
            | {p for p, f in self._files.items() if f.store in issues}
        for path in [p for p in self._files if p not in keep]:
            self._drop(path)
            moved = True
        moved |= await self._put_ready(ready)

        todo, later, budget = [], [], RUN_LIMIT
        for f in wanted:
            old = self._files.get(f.path)
            if old is not None and old.version is not None and old.version == f.version and not (manual and (f.stamp is None or old.state == "unread")):
                continue
            budget -= f.cost
            (todo if budget >= 0 or not todo else later).append(f)
        for f in later:
            old, reason = self._files.get(f.path), f"한 번에 읽는 크기({human(RUN_LIMIT)})를 넘어 다음 읽기에서 이어서 읽음"
            made = replace(old, version=None, reason=reason) if old is not None and old.tables else self._unread(f, reason)
            moved |= not _alike(old, made)
            self._put(made)
        if moved:
            await self._changed()
        await self._read_files(source, todo, cancel, contents.now)

    async def _read_files(self, source: Source, todo: list[StoreFile], cancel: threading.Event, now: int) -> None:
        done, told, moved = 0, time.monotonic(), False
        for group in batches(todo):
            if cancel.is_set():
                raise _Cancelled
            if self._state == "reading":
                self._progress = {"done": done, "total": len(todo)}
            old = {f.path: self._files.get(f.path) for f in group}
            async with self._io:
                files, gone = await asyncio.to_thread(self._digest, source, group, old, now)
            for path in gone:
                moved |= path in self._files
                self._drop(path)
            for f in files:
                moved |= not _alike(self._files.get(f.path), f)
                self._put(f)
            self._trim()
            done += len(group)
            if moved and (time.monotonic() - told >= PUBLISH_INTERVAL or done == len(todo)):
                told, moved = time.monotonic(), False
                await self._changed()

    def _sort_out(self, files: Iterable[StoreFile]) -> tuple[list[StoreFile], int, dict[str, str]]:
        """파일마다 저장소를 정하고, 저장소마다 최근 파일부터 상한까지 고른다. 반환: (읽을 순서의 파일, 표시하지 않는 파일 수, 저장소 → 안내)."""
        order = {info.id: n for n, info in enumerate(STORES[self.platform])}
        groups: dict[str, list[StoreFile]] = defaultdict(list)
        chosen, notes, hidden = [], {}, 0
        for f in files:
            known = self._files.get(f.path)
            if known is not None and known.version == f.version:
                f.store = known.store
                if not f.store:                         # 내용을 보고 실행 코드로 확인한 파일
                    chosen.append(f)
                    continue
            f.store = f.store or store_of(self.platform, f.path)
            if f.store in order:
                groups[f.store].append(f)
            else:
                hidden += 1
        for store in sorted(groups, key=order.__getitem__):
            found = sorted(groups[store], key=lambda f: (-f.epoch, f.path))
            chosen += found[:STORE_FILES]
            if len(found) > STORE_FILES:
                notes[store] = f"나머지 {len(found) - STORE_FILES:,}개 파일은 표시하지 않음 (최근 {STORE_FILES:,}개만 표시)"
        return chosen, hidden, notes

    def _digest(self, source: Source, group: list[StoreFile], old: dict[str, _File | None], now: int) -> tuple[list[_File], list[str]]:
        """묶음 하나를 읽고 해석한다 (작업 스레드). 반환: (새 내용, 그 사이 삭제된 파일)."""
        files, gone = [], []
        answers = source.read(group)
        if isinstance(source, DeviceSource) and all(a.data is None and a.reason != "gone" for a in answers) and not self._adb.available()[0]:
            raise SourceError(DISCONNECTED)
        for f, content in zip(group, answers):
            if content.data is None:
                if content.reason == "gone":
                    gone.append(f.path)
                    continue
                before = old.get(f.path)
                if before is not None and before.tables:            # 지난번에 읽은 내용을 지우지 않고 이유만 덧붙인다
                    files.append(replace(before, version=None, reason=f"다시 읽기 실패({content.reason}), 지난번에 읽은 내용"))
                else:                                               # 권한이 없는 파일은 바뀌거나 다시 읽기를 누를 때만 다시 시도한다
                    files.append(replace(self._unread(f, content.reason), version=f.version if content.reason == DENIED else None))
                continue
            strays = {s: body for s, body in content.sides.items() if s != ".crc" and not is_side(s, body[:HEAD_BYTES])}
            sides = {s: body for s, body in content.sides.items() if s not in strays}
            files.append(self._parse(f, Content(content.data, sides, content.reason, content.cut), old.get(f.path), now))
            for suffix, body in strays.items():                     # 이름만 비슷한 다른 파일
                side = f.sides[suffix]
                files.append(self._parse(side, Content(body), self._files.get(side.path), now))
        return files, gone

    def _parse(self, f: StoreFile, content: Content, old: _File | None, now: int) -> _File:
        """파일 하나의 표. 머리말을 본 뒤에는 저장소가 바뀔 수 있다 (암호화한 DB)."""
        data, seen = content.data or b"", known.digest()
        parsed = parse_file(f.path, data, platform=self.platform, cut=content.cut, sides=content.sides or None)
        store = store_of(self.platform, f.path, data[:HEAD_BYTES])
        if not store:                                   # 목록에 보이지 않는 파일(실행 코드)의 표는 어디서도 열 수 없다
            parsed = Parsed(parsed.kind, parsed.state, parsed.reason, [])
        unsettled = ".crc" in f.sides and now and now - f.epoch < MMAP_WINDOW
        reason = "; ".join(r for r in (content.reason, parsed.reason) if r)
        return self._build(f.path, store, f.size, f.epoch, None if content.reason or unsettled else f.version, parsed, reason, f, old, seen)

    def _build(self, path: str, store: str, size: int, epoch: int, version: Any, parsed: Parsed, reason: str, source: StoreFile | None, old: _File | None, seen: str = "") -> _File:
        """해석한 표의 요약을 만들고 지난 내용과 비교해 새로 저장된 행을 표시한다."""
        moment = time.monotonic()
        before = {t.name: t for t in old.tables} if old is not None else {}
        compare = old.state in ("ok", "empty") if old is not None else self._complete
        tables, weight, names = [], 0, Counter()
        for made in parsed.tables:
            sums = array("q", (hash(tuple(c.v for c in row)) for row in made.rows))
            exposed, labels, lit, told = _tally(path, made)
            weight += sum(len(c.v) for row in made.rows for c in row) + 160 * len(made.rows) * max(1, len(made.cols))
            facts = parsed.state in (BINARY, LOCKED) and made.cols == FACTS
            meta = _Table(_table_id(path, made.name, names[made.name]), made.name, made.total, len(made.rows), exposed, labels, sums, lit, facts, told)
            names[made.name] += 1
            last = before.get(made.name)
            if last is not None:
                present = set(sums)
                meta.marks = {s: at for s, at in last.marks.items() if s in present and moment - at < FRESH_SECONDS}
            if compare:
                past = Counter(last.sums) if last is not None else Counter()
                meta.marks.update((s, moment) for s, n in Counter(sums).items() if n > past[s])
            tables.append(meta)
        return _File(path, store, size, epoch, version, parsed.state, reason, parsed.kind, manual_for(self.platform, store, parsed), tables, parsed, source, weight, moment, seen)

    def _unread(self, f: StoreFile, reason: str) -> _File:
        parsed = Parsed("binary", "unread", reason, [])
        return _File(f.path, f.store, f.size, f.epoch, None, "unread", reason, "binary", manual_for(self.platform, f.store, parsed), [], parsed, f)

    async def _put_ready(self, tables: list[ReadyTable]) -> bool:
        """명령 출력과 후킹 기록의 표를 넣는다. 반환: 바뀐 것이 있는지."""
        old = {path: self._files.get(path) for path in map(_ready_path, tables)}

        def build(t: ReadyTable) -> _File:
            path, seen = _ready_path(t), known.digest()
            parsed = replace(t.parsed, tables=[replace(x, rows=[list(row) for row in x.rows]) for x in t.parsed.tables])        # 원본에는 표시를 남기지 않는다
            mark_tables(path, parsed.tables)
            return self._build(path, t.store, 0, t.epoch, None, parsed, parsed.reason, None, old[path], seen)
        made = await asyncio.to_thread(lambda: [build(t) for t in tables])
        changed = [f for f in made if not _alike(old[f.path], f)]
        for f in changed:
            self._put(f)
        return bool(changed)

    def _put(self, f: _File) -> None:
        last = {t.id: t for t in old.tables} if (old := self._files.get(f.path)) is not None else {}
        self._drop(f.path)
        self._files[f.path] = f
        moved = False
        for n, t in enumerate(f.tables):
            self._tables[t.id] = (f.path, n)
            if (was := last.get(t.id)) is t:
                continue
            if was is not None and was.sums == t.sums:
                t.since, t.past = was.since, was.past
                continue
            moved = moved or was is not None
            t.since, t.past = self._rev + moved, [*was.past, (was.since, was.sums)][-PAST:] if was is not None else []
        self._rev += moved                                      # 화면이 보던 내용과 지금 내용을 rev 로 가를 수 있게 한다

    def _drop(self, path: str) -> None:
        old = self._files.pop(path, None)
        for t in old.tables if old is not None else ():
            self._tables.pop(t.id, None)

    def _trim(self) -> None:
        """보관하는 표가 상한을 넘으면 오래 쓰지 않은 파일부터 표를 버린다 (요약은 남는다)."""
        loaded = sorted((f for f in self._files.values() if f.parsed is not None and f.source is not None and f.weight), key=lambda f: f.used)
        total = sum(f.weight for f in loaded)
        for f in loaded[:-1]:
            if total <= MEMORY_LIMIT:
                break
            f.parsed = None
            total -= f.weight

    def _expire(self) -> bool:
        """시간이 지난 새 행 표시를 지운다. 지운 것이 있으면 화면도 다시 그려야 한다."""
        now, changed = time.monotonic(), False
        for t in (t for f in self._files.values() for t in f.tables if t.marks):
            live = {s: at for s, at in t.marks.items() if now - at < FRESH_SECONDS}
            changed |= len(live) != len(t.marks)
            t.marks = live
        return changed

    # ------------------------------------------------------------------ 후킹 기록
    def _events(self) -> list[Any]:
        reader = getattr(self.hooks, "events", None)
        return list(reader(kinds=("evidence",), limit=sys.maxsize))[-EVENTS:] if callable(reader) else []

    def _hook_tables(self, events: list[Any], with_logs: bool) -> list[ReadyTable]:
        """SDK 로 넘긴 값, 그리고 기기 로그를 읽을 수 없을 때의 로그 호출 (작업 스레드)."""
        events = [e for e in events if e.api and "raw" not in e.tags]
        out = []
        sdk = [[Cell(_clock(e.ts)), Cell(_short_api(e.api)), log_cell(", ".join(map(str, e.args)))] for e in events if "sdk-call" in e.tags]
        if sdk:
            out.append(ReadyTable(SDK_STORE[self.platform], "후킹으로 확인한 SDK 호출", ready_table("log", "", ["시각", "호출", "전달한 값"], sdk)))
        logs = [(_clock(e.ts), str(e.args[-2]) if len(e.args) > 1 else "", str(e.args[-1])) for e in events if "log" in e.tags and e.args] if with_logs else []
        if logs:
            out.append(ReadyTable(LOG_STORE[self.platform], "후킹으로 확인한 로그", log_table(logs)))
        return out

    # ------------------------------------------------------------------ 목록
    def overview(self) -> dict[str, Any]:
        """GET /api/stores: 저장소와 파일의 목록. 값은 싣지 않는다."""
        now = time.monotonic()
        groups: dict[str, list[_File]] = defaultdict(list)
        for f in self._files.values():
            groups[f.store].append(f)
        stores = [self._store(info, sorted(groups[info.id], key=lambda f: f.path.lower()), now) for info in STORES[self.platform]]
        source = self._source
        return {"platform": self.platform, "package": self.target.package, "rev": self._rev, "state": self._state, "error": self._error, "read_at": self._read_at,
                "watch": self.watching, "interval": self.interval, "progress": self._progress,
                "source": {"kind": source.kind if source else "none", "label": source.label if source else "", "dump": source.dump if source else None,
                           **({"hint": hint} if (hint := getattr(source, "hint", "")) else {})},
                "exposed": sum(s["exposed"] for s in stores), "problems": self._problems, "hidden": self._hidden + len(groups[""]), "stores": stores,
                "manual": [{k: m[k] for k in ("id", "short", "name", "group", "store", "items", "applies", "result", "note")} for m in self._manual_entries()]}

    def _store(self, info: Any, files: list[_File], now: float) -> dict[str, Any]:
        issue = self._issues.get(info.id)
        labels: Counter[str] = Counter()
        for f in files:
            for t in f.tables:
                labels += t.labels
        return {"id": info.id, "name": info.name, "path": info.path.replace("{pkg}", self.target.package or ""), "group": info.group, "kind": info.kind,
                "items": list(info.items), "backup": backup_of(self.platform, info.id, manifest_info=self._backup_rules()),
                "note": info.note, "reason": ", ".join(r for r in (issue.reason if issue else "", self._notes.get(info.id, "")) if r),
                "exposed": labels.total(), "rows": sum(t.total for f in files for t in f.tables), "fresh": sum(t.fresh(now) for f in files for t in f.tables),
                "labels": [label for label, _ in labels.most_common()], "manual": (issue.manual if issue else None) or next((f.manual for f in files if f.manual), None),
                "files": [{"name": _file_name(f), "path": f.path, "size": f.size, "mtime": _iso(f.epoch), "kind": f.kind, "state": f.state, "reason": f.reason,
                           "exposed": sum(t.exposed for t in f.tables), "manual": f.manual,
                           "tables": [{"id": t.id, "name": t.name, "rows": t.total, "shown": t.shown, "exposed": t.exposed, "fresh": t.fresh(now)} for t in f.tables]}
                          for f in files]}

    # ------------------------------------------------------------------ 표와 값
    async def _open(self, table_id: str) -> _Place:
        """표의 내용. 메모리에서 버린 파일이면 그 파일만 다시 읽는다."""
        at = self._tables.get(table_id)
        if at is None:
            raise StoreError(404, "알 수 없는 표 → 저장소 목록을 다시 불러온 뒤 선택" if self._files else NOT_READ)
        f = self._files[at[0]]
        if f.parsed is None:
            f = await self._reload(f)
            at = self._tables.get(table_id)
            if at is None:
                raise StoreError(404, "그 사이 표가 없어짐 → 저장소 목록을 다시 불러온 뒤 선택")
        f.used = time.monotonic()
        parsed = f.parsed
        assert parsed is not None
        return _Place(f, f.tables[at[1]], parsed.tables[at[1]])

    async def _reload(self, f: _File) -> _File:
        source = self._source
        assert source is not None and f.source is not None
        async with self._io:
            current = self._files.get(f.path)
            if current is not None and current.parsed is not None:          # 기다리는 동안 다시 읽힘
                return current
            try:
                files, _ = await asyncio.to_thread(self._digest, source, [f.source], {f.path: f}, 0)
            except SourceError as e:
                raise StoreError(409, str(e)) from e
        made = next((x for x in files if x.path == f.path), None)
        if made is None or made.parsed is None:
            raise StoreError(409, f"{f.path} 다시 읽기 실패 → 저장소를 다시 읽은 뒤 열기" + (f" ({made.reason})" if made else ""))
        while made.known != known.digest():                     # 읽는 동안 표시가 바뀜
            await self._renew(made)
        self._put(made)
        self._trim()
        return made

    async def table(self, table_id: str, *, offset: int = 0, limit: int = 200, q: str = "", exposed: bool = False, sort: str = "", desc: bool = False) -> dict[str, Any]:
        """GET /api/stores/table: 표 한 쪽. n 은 정렬과 거르기에 상관없는 행 번호(1부터)이며 cell 의 row 로 쓴다."""
        place = await self._open(table_id)
        rev = self._rev                                         # 이 내용의 rev. 거르는 동안 표가 바뀌면 화면이 다시 읽어야 한다
        order = await asyncio.to_thread(_select, place.table, q, exposed, _column(place.table, sort), desc, place.file.kind == "log" and not sort)
        offset, limit = max(0, offset), min(max(1, limit), PAGE)
        live = place.meta.live(time.monotonic())
        left = place.table.total - len(place.table.rows)
        return {"id": table_id, "store": place.file.store, "file": _file_name(place.file), "path": place.file.path, "table": place.table.name, "rev": rev,
                "cols": [{"name": name, "type": kind} for name, kind in place.table.cols], "total": len(order), "offset": offset,
                "note": f"전체 {place.table.total:,}행 가운데 {len(place.table.rows):,}행만 표시, 나머지 {left:,}개" if left > 0 else
                        "일부만 읽은 표" if place.table.cut else "",
                "rows": [{"n": i + 1, "fresh": place.meta.sums[i] in live, "cells": [_short(c) for c in place.table.rows[i]]} for i in order[offset:offset + limit]]}

    async def cell(self, table_id: str, row: int, col: int) -> dict[str, Any]:
        """GET /api/stores/cell: 값 하나의 전체 내용, 저장한 코드, 같은 값이 있는 곳, 그 행 전체. row 는 1부터, col 은 0부터."""
        place = await self._open(table_id)
        rows, cols = place.table.rows, place.table.cols
        if not 1 <= row <= len(rows) or not 0 <= col < len(rows[row - 1]):
            raise StoreError(404, "그 사이 바뀐 표의 행 → 표를 다시 불러온 뒤 선택")
        cells = rows[row - 1]
        found = cells[col]
        info = next(i for i in STORES[self.platform] if i.id == place.file.store)
        name = _value_name(place.table, cells, col)
        value = found.v
        writer = self._writer(place, name, value)
        same = await self._same(value, (table_id, row, col), found.x) if len(value.strip()) >= MIN_SAME else []
        mark = next((m for _, at, _, m in marks(place.file.path, [replace(place.table, rows=[cells])]) if at == col), None)
        return {"id": table_id, "store": info.id, "store_name": info.name, "file": _file_name(place.file), "path": place.file.path, "table": place.table.name,
                "row": row, "col": col, "column": cols[col][0], "name": name, "type": _value_type(place.table, cells, col), "value": value, "length": len(value),
                "exposed": found.x, "label": found.t, "m": found.m, "mark": {"id": _mark_id(mark), "scope": "name" if isinstance(mark, known.Mark) else "value"} if mark else None, "fresh": place.meta.sums[row - 1] in place.meta.live(time.monotonic()), "writer": writer, "same": same, "items": list(info.items),
                "backup": backup_of(self.platform, info.id, place.file.path, self._backup_rules()), "ref": self._ref(place, row, col),
                "cells": [{"name": cols[i][0], "type": cols[i][1], "v": c.v, "x": c.x, "t": c.t, "m": c.m} for i, c in enumerate(cells)]}

    async def mark_place(self, table_id: str, row: int, col: int, rev: int | None = None) -> dict[str, Any]:
        """민감하다고 표시할 자리: 경로, 이름, 값 원문. rev: 화면이 그 행을 볼 때의 rev. 그 뒤 표가 바뀌었으면 같은 행을 찾고, 없으면 거부한다(409)."""
        place = await self._open(table_id)
        table, meta = place.table, place.meta
        if rev is not None and not meta.since <= rev <= self._rev:
            seen = next((sums for since, sums in reversed(meta.past) if since <= rev), None)
            wanted = seen[row - 1] if seen is not None and 1 <= row <= len(seen) else None
            near = [i for i, s in enumerate(meta.sums) if s == wanted] if wanted is not None else []
            if not near:
                raise StoreError(409, "그 사이 표가 바뀌어 같은 행을 찾을 수 없음 → 표를 다시 불러온 뒤 표시")
            row = min(near, key=lambda i: abs(i + 1 - row)) + 1
        if not 1 <= row <= len(table.rows) or not 0 <= col < len(table.rows[row - 1]):
            raise StoreError(404, "그 사이 바뀐 표의 행 → 표를 다시 불러온 뒤 선택")
        heads = [name for name, _ in table.cols]
        if heads[col] == "형식" and "값" in heads and name_column(table.cols, table.own) is not None:         # 형식은 값이 아니라 그 행의 설명
            col = heads.index("값")
        cells = table.rows[row - 1]
        if meta.facts or place.file.kind == "keystore":
            raise StoreError(400, "앱이 저장한 값이 아니라 도구가 확인한 속성이라 표시할 수 없음")
        if not cells[col].v.strip():
            raise StoreError(400, "저장된 내용이 없는 칸 → 값이 있는 칸을 선택")
        named = place.file.source is not None                   # 로그와 후킹 기록에는 다시 찾을 수 있는 이름이 없다
        return {"path": place.file.path, "name": value_name(table, cells, col), "value": cells[col].v, "named": named, "at": (table_id, row, col)}

    async def mark_places(self, number: str, own: tuple[str, int, int]) -> dict[str, Any]:
        """표시 하나가 맞은 다른 자리: 전체 개수와 SAME_HITS 곳까지의 주소."""
        count = sum(t.told[number] for f in self._files.values() if f.store for t in f.tables)
        path, n = self._tables.get(own[0], ("", 0))
        file = self._files.get(path)
        if file is not None and file.parsed is not None and own[1] <= len(rows := file.parsed.tables[n].rows):         # 표시한 자리 자신은 다른 자리가 아니다
            count -= any(at == own[2] and _mark_id(mark) == number for _, at, _, mark in marks(path, [replace(file.parsed.tables[n], rows=[rows[own[1] - 1]])]))
        files = [f for f in self._files.values() if f.store and f.parsed is not None and any(t.told[number] for t in f.tables)]
        found = await asyncio.to_thread(_marked_cells, files, number, own)
        return {"count": count, "places": [self._ref(p, r + 1, c) for p, r, c in found]}

    def mark_counts(self) -> Counter[str]:
        """표시 id → 지금 저장소에서 맞은 칸 수."""
        total: Counter[str] = Counter()
        for f in self._files.values():
            for t in f.tables if f.store else ():
                total.update(t.told)
        return total

    async def values(self, *, offset: int = 0, limit: int = 200, q: str = "", store: str = "", marked: bool = False) -> dict[str, Any]:
        """GET /api/stores/values: 모든 저장소의 값을 저장소 목록의 순서로 이은 목록의 한 쪽. 로그는 맨 뒤에 둔다. marked: 강조한 값이 있는 행만."""
        stores = sorted(STORES[self.platform], key=lambda info: info.kind == "log")
        if store and store not in {info.id for info in stores}:
            raise StoreError(400, f"알 수 없는 저장소: {single_line(store)[:80]}")
        page: dict[str, Any] = {}
        for _ in range(3):                                      # 만드는 동안 표가 바뀌면 rev 와 내용이 어긋나므로 다시 만든다
            page, whole = await self._values_page(stores, max(0, offset), min(max(1, limit), PAGE), q.strip().lower(), store, marked)
            if whole:
                break
        return page

    async def _values_page(self, stores: list[Any], offset: int, limit: int, needle: str, store: str, marked: bool) -> tuple[dict[str, Any], bool]:
        """값 목록의 한 쪽과, 모든 행이 그 rev 의 내용인지."""
        rev, whole = self._rev, True
        files: dict[str, list[_File]] = defaultdict(list)
        for f in self._files.values():
            files[f.store].append(f)
        closed = 0
        tables: list[tuple[Any, _File, _Table]] = []
        for info in stores:
            for f in sorted(files[info.id], key=lambda f: f.path.lower()) if store in ("", info.id) else ():
                shown = [t for t in f.tables if not t.facts]
                closed += not shown and f.state in (UNREAD, LOCKED, BINARY)
                tables += [(info, f, t) for t in shown]
        found, missed = await self._matching(tables, needle) if needle else ({}, {})
        total, wanted = 0, []
        for info, f, t in tables:
            rows: Sequence[int] = found.get(t.id, ()) if needle else t.lit if marked else range(t.shown)
            if needle and marked:
                lit = set(t.lit)
                rows = [i for i in rows if i in lit]
            if f.kind == "log":                                     # 기록은 표와 같이 최근 것부터
                rows = rows[::-1]
            part = rows[max(0, offset - total):max(0, offset + limit - total)]
            if part:
                wanted.append((info, t, part))
            total += len(rows)
        out: list[dict[str, Any]] = []
        for info, t, part in wanted:
            try:
                place = await self._open(t.id)
            except StoreError:                                      # 메모리에서 버린 뒤 기기가 끊기거나 그 사이 없어진 표
                path = next(f.path for _, f, x in tables if x is t)
                missed[path] = None
                continue
            whole = whole and place.meta.since <= rev
            out += [self._value_row(info, place, i) for i in part if i < len(place.table.rows)]
        left = sum(t.total - t.shown for _, _, t in tables)
        notes = [f"다시 읽지 못한 파일 {len(missed)}개: {', '.join(list(missed)[:3])}" if missed else "",
                 f"큰 표에서 싣지 않은 행 {left:,}개" if left > 0 else "", f"값을 읽지 못한 파일 {closed:,}개는 목록에 없음" if closed else ""]
        return {"total": total, "offset": offset, "limit": limit, "rev": rev, "note": ", ".join(n for n in notes if n) if self._files else NOT_READ, "rows": out}, whole

    async def _matching(self, tables: list[tuple[Any, _File, _Table]], needle: str) -> tuple[dict[str, list[int]], dict[str, None]]:
        """표마다 찾는 글이 이름이나 값에 있는 행. 반환: ({표 id: 행}, 다시 읽지 못한 파일). 같은 글로 쪽을 넘길 때는 바뀐 표만 다시 찾는다."""
        last = self._matched[1] if self._matched[0] == needle else {}
        kept = {t.id: last[t.id] for _, _, t in tables if t.id in last and last[t.id][0] == t.sums}
        loaded = [(t, f.parsed.tables[n]) for _, f, t in tables if t.id not in kept and f.parsed is not None for n in (self._tables[t.id][1],)]
        kept.update(await asyncio.to_thread(lambda: {t.id: (t.sums, _match_rows(table, needle)) for t, table in loaded}))
        missed: dict[str, None] = {}
        for _, f, t in tables:
            if t.id in kept or f.path in missed:
                continue
            try:
                place = await self._open(t.id)
            except StoreError:
                missed[f.path] = None
                continue
            kept[t.id] = (place.meta.sums, await asyncio.to_thread(_match_rows, place.table, needle))
        self._matched = (needle, {**last, **kept})
        return {key: rows for key, (_, rows) in kept.items()}, missed

    def _value_row(self, info: Any, place: _Place, i: int) -> dict[str, Any]:
        """값 목록의 한 줄: 이름과 값으로 된 표는 이름 하나, 나머지는 행 하나."""
        table, cells = place.table, place.table.rows[i]
        at, cols = name_column(table.cols, table.own), _value_columns(table, cells)
        name = single_line(cells[at].v)[:200] if at is not None and at < len(cells) else ""
        first = next((c for c in cols if cells[c].x), next((c for c in cols if table.cols[c][0] in ("값", "value")), cols[0] if cols else 0))
        return {"store": info.id, "store_name": info.name, "file": _file_name(place.file), "path": place.file.path, "table": table.name,
                "name": name or f"{table.name} {i + 1}행".strip(), "cells": [{"n": table.cols[c][0], "col": c, **_short(cells[c])} for c in cols],
                "ref": self._ref(place, i + 1, first)}

    async def export_csv(self, table_id: str) -> tuple[str, bytes]:
        """GET /api/stores/export: (파일 이름, UTF-8 BOM 이 있는 CSV). 표 계산 프로그램이 값을 수식으로 실행하지 않게 앞에 ' 를 붙인다."""
        place = await self._open(table_id)

        def make() -> bytes:
            out = io.StringIO(newline="")
            writer = csv.writer(out)
            writer.writerow(_csv_text(name) for name, _ in place.table.cols)
            writer.writerows([_csv_text(c.v) for c in row] for row in place.table.rows)
            return out.getvalue().encode("utf-8-sig", "replace")
        stem = re.sub(r"[^\w.가-힣-]+", "_", f"{place.file.store}_{place.file.path.rpartition('/')[2]}_{place.table.name}").strip("_")[:120]
        return f"{stem}.csv", await asyncio.to_thread(make)

    async def search(self, q: str, *, limit: int = SEARCH_HITS) -> dict[str, Any]:
        """모든 저장소의 값, 이름, 파일 이름에서 찾는다. 다시 읽어도 순서가 바뀌지 않게 저장소 목록의 순서로 찾고 로그는 맨 뒤에 둔다."""
        needle = q.strip().lower()
        if not needle:
            raise StoreError(400, "빈 검색어")
        hits: list[dict[str, Any]] = []
        total, missed = 0, []
        place_of = {info.id: (info.kind == "log", n) for n, info in enumerate(STORES[self.platform])}
        for path in sorted(self._files, key=lambda p: (place_of.get(self._files[p].store, (True, len(place_of))), p.lower())):
            f = self._files.get(path)
            if f is None or not f.store:
                continue
            if needle in f.path.lower():
                total += 1
                hits.append({"store": f.store, "file": _file_name(f), "path": f.path, "table": "", "name": "", "v": "", "x": False, "t": "", "m": False,
                             "ref": {"tab": "stores", "path": f.path, **({"table": f.tables[0].id} if f.tables else {})}})
            for t in f.tables:
                try:
                    place = await self._open(t.id)
                except StoreError:                                  # 메모리에서 버린 뒤 기기가 끊긴 파일. 나머지에서는 계속 찾는다
                    missed.append(_file_name(f))
                    break
                rows = await asyncio.to_thread(_find, place.table, needle)
                total += len(rows)
                for row, col in rows[:max(0, limit - len(hits))]:
                    cells = place.table.rows[row]
                    hits.append({"store": f.store, "file": _file_name(f), "path": f.path, "table": t.name, "name": _value_name(place.table, cells, col),
                                 "v": _around(cells[col].v, needle), "x": cells[col].x, "t": cells[col].t, "m": cells[col].m, "ref": self._ref(place, row + 1, col)})
            self._trim()
        note = f"다시 읽지 못해 찾지 않은 파일 {len(missed)}개: {', '.join(missed[:3])}" if missed else ""
        return {"q": q, "total": total, "cut": total > limit, "note": note, "hits": hits[:limit]}

    def _backup_rules(self) -> dict[str, Any] | None:
        """매니페스트의 백업 규칙 (manifest.allow_backup 점검 결과)."""
        states = getattr(self._bridge, "states", None) or {}
        return next((r.get("data") for s in states.values() if (r := getattr(s, "results", {}).get("manifest.allow_backup"))), None)

    def _ref(self, place: _Place, row: int, col: int) -> dict[str, Any]:
        """그 값으로 가는 주소. key 는 행을 다시 찾을 때 쓰는 이름, table·row·col 은 지금 표에서의 자리."""
        cells = place.table.rows[row - 1]
        return {"tab": "stores", "path": place.file.path, "key": _row_name(place.table, cells) or place.table.cols[col][0], "table": place.meta.id, "row": row, "col": col}

    # ------------------------------------------------------------------ 저장한 코드와 같은 값
    def _writer(self, place: _Place, name: str, value: str) -> dict[str, Any] | None:
        """이 값을 저장한 앱 코드: 이 저장소에 쓴 기록 가운데 값이 같은 것이 먼저이고, 없으면 이름이 같은 기록이다 (SQL 의 ? 처럼 값이 안 보이는 호출).
        같은 값을 다른 저장소에 쓴 기록은 이 값을 저장한 코드가 아니므로 '같은 값이 있는 곳'(_same)에만 나온다."""
        tags, by_name = WRITE_TAGS.get(place.file.store, ()), None
        for e in self._events():
            if not any(t in e.tags for t in tags) or "raw" in e.tags or not (frame := _caller(e, self.target.package or "")):
                continue
            args = [str(a) for a in e.args]
            found = {"code": frame, "api": _short_api(e.api), "by": "value", "at": _clock(e.ts), "ref": {"tab": "hooks", "ref": e.ref}}
            if len(value.strip()) >= MIN_SAME and any(_holds(a, value) for a in args):
                return found
            if by_name is None and name and _names(args, place.table.name, name):
                by_name = found | {"by": "name"}
        return by_name

    async def _same(self, value: str, own: tuple[str, int, int], exposed: bool) -> list[dict[str, Any]]:
        """같은 값이 있는 다른 저장소, 후킹 기록, 트래픽, 메모리 덤프. 드러나지 않은 값은 흔한 말일 수 있어 저장소에서만 전체가 같은 것을 찾는다."""
        places = [_Place(f, meta, f.parsed.tables[n]) for f in self._files.values() if f.parsed is not None for n, meta in enumerate(f.tables)]
        out = [{"tab": "stores", "label": f"{_file_name(p.file)}, {_value_name(p.table, p.table.rows[r], c)}", "ref": self._ref(p, r + 1, c)}
               for p, r, c in await asyncio.to_thread(_equal_cells, places, value, own, exposed)]
        if not exposed:
            return out
        seen: set[str] = set()
        for e in self._events():
            api = _short_api(e.api or "")
            if api and api not in seen and any(_holds(str(a), value) for a in (*e.args, e.ret or "")):
                seen.add(api)
                out.append({"tab": "hooks", "label": api, "ref": {"tab": "hooks", "ref": e.ref}})
                if len(seen) == SAME_HITS:
                    break
        flows = getattr(getattr(self.traffic, "store", None), "all_flows", None)
        if callable(flows):
            out += await asyncio.to_thread(lambda: _in_flows(flows(), value))
        return out + await asyncio.to_thread(self._in_memory, value)

    def _in_memory(self, value: str) -> list[dict[str, Any]]:
        """가장 새 메모리 덤프에서 값이 있는 주소 (작업 스레드). 같은 덤프와 값의 결과는 다시 쓴다."""
        found = newest_dump(Path(self.target.evidence_dir) / DUMP_DIR, "memory", self.target.package or "", self.platform)
        if found is None or len(value.encode("utf-8", "replace")) < 6:
            return []
        folder, manifest = found
        if self._memory is None or self._memory[0] != (folder.name, value):
            self._memory = ((folder.name, value), _scan_memory(folder, manifest["files"], value))
        return self._memory[1]

    # ------------------------------------------------------------------ 수동 확인
    @property
    def _manual_path(self) -> Path:
        return Path(self.target.evidence_dir) / STORES_DIR / MANUAL_FILE

    @property
    def _owner(self) -> str:
        return f"{self.platform}:{self.target.package or ''}"

    def _results(self) -> dict[str, dict[str, Any]]:
        """저장한 결과 (앱마다 따로). 읽을 수 없는 파일은 이름을 바꿔 남기고 새로 시작한다."""
        if self._manual is None:
            self._manual = {}
            path = self._manual_path
            try:
                doc = json.loads(path.read_text(encoding="utf-8"))
                self._manual = {str(k): {str(i): dict(r) for i, r in v.items()} for k, v in doc["results"].items()}
            except FileNotFoundError:
                pass
            except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
                try:
                    os.replace(path, path.with_suffix(".json.broken"))
                except OSError:
                    pass
        return self._manual.setdefault(self._owner, {})

    def _applies(self, only: str) -> bool | None:
        """조건이 있는 안내가 이 기기에 필요한지. 알 수 없으면 None."""
        if not only:
            return True
        if not self._read_at:
            return None
        if only == "no_data_access":
            return any(s in self._issues for s in DATA_STORES)
        if only == "no_keystore_list":
            return "key" in self._issues
        if only == "no_jailbreak" and getattr(self._source, "account", None) is not None:
            return False                                # SSH 로 앱 폴더를 읽은 기기
        return None

    def _manual_entries(self) -> list[dict[str, Any]]:
        results = self._results()
        return [{**entry, "applies": self._applies(entry["only"]), "result": results.get(entry["id"], {}).get("result"), "note": results.get(entry["id"], {}).get("note", ""),
                 "at": results.get(entry["id"], {}).get("at")} for entry in manual_stores(self.platform, self.target.package or "")]

    def manual_results(self) -> list[dict[str, Any]]:
        """리포트에 싣는, 점검자가 직접 확인한 결과."""
        return [m for m in self._manual_entries() if m["result"] or m["note"]]

    async def manual(self) -> dict[str, Any]:
        """GET /api/manual: 도구가 읽지 못하는 저장소를 직접 확인하는 방법, 필요한 도구의 설치 여부, 저장한 결과."""
        tools = await asyncio.to_thread(manual_tools)           # 도구를 PATH 에서 찾는 데 0.1초쯤 걸려 화면 갱신을 막는다
        return {"platform": self.platform, "entries": self._manual_entries(), "tools": tools}

    async def save_manual(self, manual_id: str, result: str | None, note: str = "") -> dict[str, Any]:
        """POST /api/manual/{id}: 직접 확인한 결과를 증적 폴더에 남긴다. 항목의 판정은 바꾸지 않는다."""
        if manual_id not in {m["id"] for m in manual_stores(self.platform, self.target.package or "")}:
            raise StoreError(404, f"알 수 없는 수동 확인 항목: {single_line(manual_id)[:80]}")
        if result is not None and result not in RESULTS:
            raise StoreError(400, "result 는 fail, review, pass 또는 null")
        if len(note := _clean(note).strip()) > NOTE_LIMIT:      # 뒷부분이 말없이 사라지지 않게 자르지 않고 거부한다
            raise StoreError(400, NOTE_TOO_LONG)
        async with self._saving:
            results = {k: v for k, v in self._results().items() if k != manual_id}
            if result is not None or note:
                results[manual_id] = {"result": result, "note": note, "at": now_iso()}
            saved = {**(self._manual or {}), self._owner: results}
            try:
                await asyncio.to_thread(_write_json, self._manual_path, {"schema": "xraygun.stores.manual/1", "results": saved})
            except OSError as e:                                # 저장하지 못한 결과를 저장된 것처럼 보이지 않게 이전 상태로 둔다
                raise StoreError(500, f"수동 확인 결과 저장 실패: {e.strerror or type(e).__name__} → 증적 폴더 권한 확인") from e
            self._manual = saved
        await self._changed()
        return next(m for m in self._manual_entries() if m["id"] == manual_id)


class _Cancelled(Exception):
    """사용자가 읽기를 멈춤."""


# ---------------------------------------------------------------------------- 표 다루기

def _table_id(path: str, name: str, nth: int) -> str:
    """주소에 쓰는 표 id. 같은 파일의 같은 표는 다시 읽어도, 서버를 다시 켜도 같다."""
    return hashlib.blake2b(f"{path}\0{name}\0{nth}".encode("utf-8", "replace"), digest_size=8).hexdigest()


def _alike(old: _File | None, new: _File) -> bool:
    """화면에 보이는 내용이 같은지. 다시 읽었어도 같으면 화면에 알리지 않는다."""
    return old is not None and (old.store, old.state, old.reason, old.size, [(t.name, t.total, t.labels, t.lit, t.told, t.sums) for t in old.tables]) \
        == (new.store, new.state, new.reason, new.size, [(t.name, t.total, t.labels, t.lit, t.told, t.sums) for t in new.tables])


def _mark_id(mark: known.Mark | known.Match) -> str:
    return mark.id if isinstance(mark, known.Mark) else mark.value.id


def _tally(path: str, table: Table) -> tuple[int, Counter[str], array[int], Counter[str]]:
    """표 하나의 강조한 칸: (개수, 종류마다의 개수, 강조한 값이 있는 행, 표시 id 마다의 개수)."""
    labels = Counter(c.t or "노출" for row in table.rows for c in row if c.x)
    lit = array("q", (i for i, row in enumerate(table.rows) if any(c.x for c in row)))
    return labels.total(), labels, lit, Counter(_mark_id(mark) for *_, mark in marks(path, [table]))


def _remark(f: _File) -> tuple[bool, list[tuple[int, Counter[str], array[int], Counter[str]]]]:
    """보관한 표에 지금의 표시를 다시 적용한다 (작업 스레드). 반환: (파일을 다시 읽어야 하는지, 표마다의 집계)."""
    tables = f.parsed.tables if f.parsed is not None else []
    again = unmark_tables(tables)
    mark_tables(f.path, tables)
    if known.marking() or known.marks_of(f.path):               # 표에 담지 않은 행과, 표시한 값의 해시는 파일을 다시 읽어야 찾는다
        again |= any(t.total > len(t.rows) for t in tables)
    if known.marking():
        again |= any(not c.x and any(m.value.marked for m in known.find(c.v)) for t in tables for row in t.rows for c in row)
    return again, [_tally(f.path, t) for t in tables]


def _marked_cells(files: list[_File], number: str, own: tuple[str, int, int]) -> list[tuple[_Place, int, int]]:
    out = []
    for f in files:
        for meta, table in zip(f.tables, f.parsed.tables if f.parsed is not None else ()):
            for r, row in enumerate(table.rows) if meta.told[number] else ():
                for _, c, _, mark in marks(f.path, [replace(table, rows=[row])]) if any(x.m for x in row) else ():
                    if _mark_id(mark) == number and (meta.id, r + 1, c) != own:
                        out.append((_Place(f, meta, table), r, c))
                        if len(out) == SAME_HITS:
                            return out
    return out


def _ready_path(ready: ReadyTable) -> str:
    return f"{ready.store}/{ready.name}"


def _file_name(f: _File) -> str:
    """화면에 적는 파일 이름: 저장소의 위치가 이미 말해 주는 앞부분을 뺀다."""
    for head in ("shared_prefs/", "databases/", "files/datastore/", "files/", "cache/", "no_backup/", "external/data/files/", "external/", "public/", "app_webview/", "Documents/",
                 "Library/Preferences/", "Library/Application Support/", "Library/Caches/", "Library/WebKit/", "tmp/", "group/"):
        if f.path.startswith(head):
            return f.path[len(head):]
    return f.path.partition("/")[2] if f.source is None else f.path


def _column(table: Table, sort: str) -> int | None:
    """정렬할 열: 이름이나 0부터 세는 번호."""
    if not sort:
        return None
    names = [name for name, _ in table.cols]
    if sort in names:
        return names.index(sort)
    if sort.isascii() and sort.isdigit() and int(sort) < len(names):
        return int(sort)
    raise StoreError(400, f"알 수 없는 열: {single_line(sort)[:80]}")


def _select(table: Table, q: str, exposed: bool, column: int | None, desc: bool, newest_first: bool) -> list[int]:
    """거르고 정렬한 행 번호(0부터). 기록은 정렬을 고르지 않으면 최근 것부터 보인다."""
    needle = q.strip().lower()
    order = [i for i, row in enumerate(table.rows)
             if (not exposed or any(c.x for c in row)) and (not needle or any(needle in c.v.lower() for c in row))]
    if column is not None:
        order.sort(key=lambda i: _sort_key(table.rows[i][column].v if column < len(table.rows[i]) else ""), reverse=desc)
    elif newest_first or desc:
        order.reverse()
    return order


def _sort_key(text: str) -> tuple[int, float, str]:
    try:
        number = float(text)
        return (0, number, "") if number == number else (1, 0.0, text)
    except ValueError:
        return 1, 0.0, text.lower()


def _short(c: Cell) -> dict[str, Any]:
    return {"v": c.v[:CELL_CHARS], "x": c.x, "t": c.t, "m": c.m, "cut": len(c.v) > CELL_CHARS}


def _value_columns(table: Table, cells: list[Cell]) -> list[int]:
    """값 목록에 싣는 열. 이름과 값으로 된 표는 이름과 형식을 빼고, 이름이 드러난 값이면 이름도 싣는다."""
    at = name_column(table.cols, table.own)
    return [c for c in range(min(len(cells), len(table.cols))) if at is None or c != at and table.cols[c][0] != "형식" or c == at and cells[c].x]


def _match_rows(table: Table, needle: str) -> list[int]:
    """찾는 글이 이름(표, 열, 키)이나 값에 있는 행."""
    at = name_column(table.cols, table.own)
    looked = [c for c, (name, _) in enumerate(table.cols) if at is None or name != "형식"]
    if needle in table.name.lower() or at is None and any(needle in name.lower() for name, _ in table.cols):
        return list(range(len(table.rows)))
    return [i for i, row in enumerate(table.rows) if any(needle in row[c].v.lower() for c in looked if c < len(row))]


def _find(table: Table, needle: str) -> list[tuple[int, int]]:
    return [(r, c) for r, row in enumerate(table.rows) for c, x in enumerate(row) if needle in x.v.lower()]


def _around(text: str, needle: str, width: int = 200) -> str:
    """찾은 낱말의 앞뒤. 긴 값은 목록에 다 싣지 않는다."""
    at = max(0, text.lower().find(needle))
    start = max(0, at - width // 2) if len(text) > width else 0
    return text[start:start + width]


def _named(table: Table) -> bool:
    """열이 `이름, 형식, 값` 으로 된 표인지. 이때 값의 이름은 열이 아니라 행에 있다."""
    return bool(table.cols) and table.cols[0][0] in ("이름", "계정", "별칭", "항목", "name")


def _row_name(table: Table, cells: list[Cell]) -> str:
    at = 0 if _named(table) else table.key[0] if table.key else None
    return single_line(cells[at].v)[:200] if at is not None and at < len(cells) else ""


def _value_name(table: Table, cells: list[Cell], col: int) -> str:
    return _row_name(table, cells) if _named(table) and col > 0 and cells[0].v else table.cols[col][0]


def _value_type(table: Table, cells: list[Cell], col: int) -> str:
    kinds = [name for name, _ in table.cols]
    if col < len(cells) and "형식" in kinds and kinds[col] == "값":
        return cells[kinds.index("형식")].v
    return table.cols[col][1]


def _csv_text(text: str) -> str:
    """수식으로 읽히는 첫 글자 앞에 ' 를 붙인다. 음수 같은 숫자는 그대로 둔다."""
    return "'" + text if _FORMULA.match(text) and not _PLAIN_NUMBER.fullmatch(text) else text


# ---------------------------------------------------------------------------- 같은 값 찾기

def _holds(text: str, value: str) -> bool:
    """후킹 인자나 본문에 그 값이 있는지. 짧은 값은 다른 낱말의 일부일 수 있어 앞뒤가 글자가 아닐 때만 같은 값으로 본다."""
    head = value[:200]                                  # 후킹 인자는 길이 제한으로 잘려 있을 수 있다
    at = text.find(head)
    while at >= 0:
        end = at + len(head)
        if len(head) >= 12 or not (at and text[at - 1].isalnum()) and not (end < len(text) and text[end].isalnum()):
            return True
        at = text.find(head, at + 1)
    return False


def _names(args: list[str], table: str, name: str) -> bool:
    """값은 안 보이지만 이름이 같은 저장 호출인지: putString(이름, …), insert(표, [열, …]), key=이름."""
    words = {w for a in args for w in re.findall(r"[\w.가-힣-]+", a)}
    return name in words and (not table or table in words or args[0] == name or f"key={name}" in args)


def _equal_cells(places: list[_Place], value: str, own: tuple[str, int, int], exposed: bool) -> list[tuple[_Place, int, int]]:
    out = []
    for p in places:
        for r, row in enumerate(p.table.rows):
            for c, x in enumerate(row):
                if (x.v == value or exposed and len(x.v) > len(value) and _holds(x.v, value)) and (p.meta.id, r + 1, c) != own:
                    out.append((p, r, c))
                    if len(out) == SAME_HITS:
                        return out
                    break
    return out


def _in_flows(flows: list[Any], value: str) -> list[dict[str, Any]]:
    """값이 오간 통신. 같은 주소는 한 번만 적는다."""
    out: dict[str, dict[str, Any]] = {}
    for flow in reversed(flows):
        for message, side in ((flow.request, "요청"), (flow.response, "응답")):
            if not message:
                continue
            body = message.get("body") or {}
            texts = [str(message.get("path") or ""), json.dumps(message.get("headers") or "", ensure_ascii=False), str(body.get("preview") or "")]
            if any(_holds(t, value) for t in texts):
                request = flow.request or {}
                label = f"{request.get('method') or ''} {flow.host}{str(request.get('path') or '').partition('?')[0]} {side}".strip()
                out.setdefault(label, {"tab": "flows", "label": label, "ref": {"tab": "flows", "id": flow.id}})
        if len(out) >= SAME_HITS:
            break
    return list(out.values())[:SAME_HITS]


def _scan_memory(folder: Path, files: list[Any], value: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    left = MEMORY_SCAN
    for entry, path, size in dumped(folder, files):
        if not size or size > left or "address" not in entry:
            continue
        left -= size
        try:
            with open(path, "rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as view:
                for encoding in ("utf-8", "utf-16-le"):
                    at = view.find(value.encode(encoding, "replace"))
                    if at >= 0:
                        address = hex(int(str(entry["address"]), 16) + at)
                        region = REGION_KO.get(str(entry.get("region")), "메모리")
                        out.append({"tab": "dumps", "label": f"{region} {address}", "ref": {"tab": "dumps", "id": folder.name, "file": entry["file"], "address": address}})
        except (OSError, ValueError):
            continue
        if len(out) >= SAME_HITS:
            break
    return out[:SAME_HITS]


def _caller(event: Any, package: str) -> str:
    """저장을 부른 앱 코드의 첫 프레임을 `클래스.메서드(파일:줄)` 로. 플랫폼 코드만 있으면 빈 문자열."""
    frame = event_caller(event, package)
    if frame is None:
        frames = [str(f).strip() for f in event.backtrace]
        frame = next((f for f in frames if not f.startswith("at ") and ("(" in f or "!" in f) and not _SYSTEM_MODULE.match(f)
                      and (f.startswith(package + ".") or not _PLATFORM_FRAME.match(f))), "")
    frame = frame.removeprefix("at ").strip()
    return re.sub(r"^(?:[a-z_][\w]*\.)+(?=[A-Z])", "", frame)


def _short_api(api: str) -> str:
    """`android.app.SharedPreferencesImpl$EditorImpl.putString` → `EditorImpl.putString`."""
    if not re.fullmatch(r"[\w.$]+", api):
        return api
    return ".".join(api.split(".")[-2:]).rpartition("$")[2] if "." in api else api


# ---------------------------------------------------------------------------- 시각과 파일

def _clock(ms: Any) -> str:
    try:
        return datetime.fromtimestamp(float(ms) / 1000).strftime("%m-%d %H:%M:%S.%f")[:-3]
    except (TypeError, ValueError, OSError, OverflowError):
        return ""


def _iso(epoch: int) -> str | None:
    try:
        return datetime.fromtimestamp(epoch).astimezone().isoformat(timespec="seconds") if epoch else None
    except (ValueError, OSError, OverflowError):
        return None


def _write_json(path: Path, doc: dict[str, Any]) -> None:
    """저장 도중 멈춰도 이전 파일이 남도록 새 파일을 쓴 뒤 바꾼다."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)
