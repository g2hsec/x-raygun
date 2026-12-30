"""덤프 저장소: evidence_dir/dump/<시각>_<종류>/ 에 파일과 목록(manifest.json)을 남긴다.

덤프 파일과 목록은 앱이 가진 값을 그대로 담는다. 덤프하는 동안에는 그때까지의 목록을 manifest.partial.json 에 두어, 강제로 종료되어도 찾은 값과
저장한 파일을 알 수 있다. 끝나면 manifest.json 으로 바꾼다.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import shutil
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterable, Iterator, TypeVar

from .. import savefile
from ..models import now_iso

DUMP_DIR = "dump"
MANIFEST = "manifest.json"
PARTIAL = "manifest.partial.json"       # 끝나지 않은 덤프의 목록
MIB = 1024 * 1024
CHUNK = MIB
COMPONENT_MAX = 100                     # 경로 한 단계의 글자 수 상한
CANCELLED = "사용자 중단"
DISK_FULL = "디스크 공간 부족"
SAVE_SHARE = 10                         # 진행 중 목록은 저장에 든 시간의 이 배수가 지난 뒤에 다시 저장한다 (파일이 많아도 덤프 시간의 1할 이내)
PATH_MAX = 240                          # 전체 경로 글자 수 상한 (Windows 기본 260자 제한). 넘으면 해시 이름으로 저장
_UNSAFE_RX = re.compile(r'[<>:"|?*\\\x00-\x1f\x7f]')
_RESERVED_RX = re.compile(r"(?i)^(con|prn|aux|nul|com\d|lpt\d)(\.|$)")
# 디스크가 찬 오류. Windows 는 같은 뜻의 오류 번호가 여럿이고 일부는 errno 가 ENOSPC 가 아니다 (39 핸들의 디스크 꽉 참, 112 공간 부족, 1295 할당량 초과)
_FULL_ERRNO = {errno.ENOSPC, getattr(errno, "EDQUOT", errno.ENOSPC)}
_FULL_WINERROR = {39, 112, 1295}
_T = TypeVar("_T")


class DumpError(RuntimeError):
    """덤프를 시작하거나 계속할 수 없음 (사유는 화면에 그대로 표시)."""


class DumpCancelled(DumpError):
    """중단 요청으로 끝남."""

    def __init__(self) -> None:
        super().__init__(CANCELLED)


class DiskFullError(DumpError):
    """PC 의 디스크가 차서 더 저장할 수 없음. 파일마다 되풀이되므로 덤프 전체를 멈춘다."""


def disk_full(e: OSError) -> bool:
    return e.errno in _FULL_ERRNO or getattr(e, "winerror", None) in _FULL_WINERROR


def safe_component(name: str) -> str:
    """기기 파일 이름 한 단계를 PC 파일 이름으로 (Windows 금지 문자·예약 이름·끝의 점과 공백·긴 이름)."""
    name = _UNSAFE_RX.sub("_", name.encode("utf-8", "replace").decode("utf-8"))
    if name.endswith((".", " ")):
        name = name[:-1] + "_"
    if name in ("", "."):
        name = "_"
    if _RESERVED_RX.match(name):
        name = "_" + name
    if len(name) > COMPONENT_MAX:
        name = name[:COMPONENT_MAX - 9] + "~" + hashlib.sha256(name.encode("utf-8")).hexdigest()[:8]
    return name


class DumpStore:
    """덤프 한 번의 저장 디렉터리. 저장 합계 상한(max_bytes)을 넘는 파일은 저장하지 않고 skipped 에 남긴다."""

    def __init__(self, evidence_dir: str | Path, kind: str, *, package: str, max_bytes: int, cancel: threading.Event | None = None) -> None:
        self.kind = kind
        self.cancel = cancel or threading.Event()           # 다른 스레드의 중단 요청
        self.max_bytes = int(max_bytes)
        self.total = 0
        self.files: list[dict[str, Any]] = []
        self.skipped: list[dict[str, Any]] = []
        self.info: dict[str, Any] = {"schema": "xraygun.dump/1", "kind": kind, "package": package, "started": now_iso()}
        self._directories: dict[tuple[str, ...], Path] = {}
        self._has_result = False
        self._live: dict[str, Callable[[], Any]] = {}
        self._expected = 0                                  # 저장 합계의 예상 크기. 모르면 0
        self._next_save = 0.0
        base = Path(os.path.abspath(evidence_dir)) / DUMP_DIR
        stamp = f"{datetime.now():%Y%m%d-%H%M%S}_{kind}"
        for n in range(1, 1000):
            self.path = base / (stamp if n == 1 else f"{stamp}-{n}")
            try:
                self.path.mkdir(parents=True, mode=0o700)
                return
            except FileExistsError:
                continue
            except OSError as e:
                if disk_full(e):
                    raise self._full() from e
                raise DumpError(f"덤프 디렉터리 생성 실패: {self.path} ({e.strerror or type(e).__name__}) → target.evidence_dir 확인") from e
        raise DumpError(f"덤프 디렉터리 생성 실패: {base / stamp}")

    # ------------------------------------------------------------------ 저장
    def _open(self, name: str) -> tuple[Path, BinaryIO]:
        """기기 경로(`files/a/b`)에 대응하는 새 파일. 상위 이동(`..`)을 없애고, 기기에서 다른 파일은 항상 다른 파일로 만든다."""
        parts = [p for p in name.split("/") if p not in ("", ".", "..")] or ["_"]
        if len(str(self.path.joinpath(*map(safe_component, parts)))) > PATH_MAX:
            digest = hashlib.sha256(name.encode("utf-8", "surrogateescape")).hexdigest()[:24]
            parts = [parts[0], f"long-{digest}"]
        directory = self.path
        for depth in range(1, len(parts)):
            key = tuple(parts[:depth])
            if key not in self._directories:
                self._directories[key] = _create(directory / safe_component(parts[depth - 1]), lambda p: p.mkdir(mode=0o700))[0]
            directory = self._directories[key]
        wanted = directory / safe_component(parts[-1])
        if directory == self.path and wanted.name.lower() in (MANIFEST, PARTIAL):
            wanted = wanted.with_name("_" + wanted.name)
        return _create(wanted, lambda p: open(p, "xb"))

    def check(self) -> None:
        """중단 요청이 있으면 DumpCancelled. 저장 중이던 파일은 지우고 그때까지 저장한 파일은 남는다."""
        if self.cancel.is_set():
            raise DumpCancelled()

    def remaining(self) -> int:
        return max(0, self.max_bytes - self.total)

    def expect(self, size: int) -> None:
        """지금부터 저장할 크기를 알 때 적어 둔다. 디스크가 차면 필요한 크기를 알리는 데 쓴다."""
        self._expected = self.total + min(size, self.remaining())

    def _full(self, size: int = 0) -> DiskFullError:
        need = max(self._expected - self.total, size)
        try:
            free = shutil.disk_usage(next(p for p in (self.path, *self.path.parents) if p.exists())).free
        except (OSError, StopIteration):
            free = None
        facts = [f"저장할 크기 {_amount(need)} 이상"] if need else []
        if free is not None and (not need or free < need):              # 할당량을 넘긴 경우에는 디스크에 공간이 남아 있다
            facts.append(f"남은 공간 {_amount(free)}")
        known = f" ({', '.join(facts)})" if facts else ""
        return DiskFullError(f"{DISK_FULL}{known}: {self.path} → 공간 확보 또는 target.evidence_dir 를 다른 디스크로 지정한 뒤 재시도")

    def write(self, name: str, chunks: bytes | Iterable[bytes], *, size: int | None = None, **meta: Any) -> dict[str, Any] | None:
        """파일 하나 저장 후 목록에 추가. 상한을 넘으면 저장하지 않고 None (미수집 목록에 기록). 디스크가 차면 DiskFullError."""
        if isinstance(chunks, (bytes, bytearray)):
            data, size = memoryview(chunks), len(chunks)
            chunks = (data[at:at + CHUNK] for at in range(0, size, CHUNK))
        if size is not None and size > self.remaining():
            self.skip(name, f"용량 상한 {self.max_bytes // MIB} MiB 초과", size=size)
            return None
        path: Path | None = None                    # 이 호출이 만든 파일 (실패하면 삭제)
        digest, written = hashlib.sha256(), 0
        try:
            path, stream = self._open(name)
            with stream as f:
                for chunk in chunks:
                    self.check()
                    if written + len(chunk) > self.remaining():
                        raise _Full()
                    f.write(chunk)
                    digest.update(chunk)
                    written += len(chunk)
        except _Full:
            _discard(path)
            self.skip(name, f"용량 상한 {self.max_bytes // MIB} MiB 초과", size=size)
            return None
        except DeviceReadError:                     # 기기 쪽 전송 중단은 저장 실패와 구분한다
            _discard(path)
            raise
        except OSError as e:
            _discard(path)
            if disk_full(e):
                self.skip(name, DISK_FULL, size=size)
                raise self._full(size or 0) from e
            self.skip(name, f"저장 실패: {type(e).__name__}", size=size)
            return None
        except BaseException:                       # 전송 중단: 잘린 파일을 완전한 파일처럼 남기지 않는다
            _discard(path)
            raise
        self.total += written
        entry = {"source": name, "file": path.relative_to(self.path).as_posix(), "size": written, "sha256": digest.hexdigest(), **meta}
        self.files.append(entry)
        self.checkpoint()
        return entry

    def skip(self, name: str, reason: str, *, size: int | None = None) -> None:
        entry: dict[str, Any] = {"source": name, "reason": reason}
        if size is not None:
            entry["size"] = size
        self.skipped.append(entry)

    def result(self, key: str, value: Any) -> None:
        """끝난 단계의 결과를 목록에 남긴다. 이후 단계가 실패해도 목록을 저장하는 근거가 된다."""
        self._live.pop(key, None)
        self.info[key] = value
        self._has_result = True

    def follow(self, key: str, value: Callable[[], Any]) -> None:
        """진행 중인 단계의 결과. 목록을 저장할 때마다 불러, 중간에 끝나도 그때까지의 결과가 목록에 남는다. 단계가 끝나면 result 로 바꾼다."""
        self._live[key] = value

    @property
    def empty(self) -> bool:
        return not self.files and not self.skipped and not self._has_result

    def discard(self) -> None:
        """시작하지 못한 덤프의 빈 디렉터리 삭제 (파일이 있으면 지우지 않음)."""
        for directory in [*sorted(self._directories.values(), key=lambda p: -len(p.parts)), self.path]:
            try:
                directory.rmdir()
            except OSError:
                pass

    # ------------------------------------------------------------------ 목록
    def _manifest(self, error: str | None, finished: str | None) -> dict[str, Any]:
        return {**self.info, **{key: value() for key, value in self._live.items()}, "finished": finished, "error": error, "total_bytes": self.total,
                "files": self.files, "skipped": self.skipped}

    def _save(self, name: str, text: bytes, wait: bool = False) -> None:
        tmp = self.path / (name + ".tmp")
        try:
            tmp.write_bytes(text)
            (savefile.replace if wait else os.replace)(tmp, self.path / name)
        except BaseException:
            _discard(tmp)
            raise

    def checkpoint(self) -> None:
        """그때까지의 목록을 저장한다. 파일마다 불러도 되게, 저장에 든 시간에 비해 자주 부르면 건너뛴다. 저장하지 못해도 덤프는 계속한다."""
        began = time.monotonic()
        if began < self._next_save:
            return
        try:
            self._save(PARTIAL, _encoded(self._manifest(None, None)))
        except OSError:                                     # 화면이 읽는 중이거나 디스크가 참
            pass
        ended = time.monotonic()
        self._next_save = ended + (ended - began) * SAVE_SHARE

    def finish(self, *, error: str | None = None) -> dict[str, Any]:
        """목록(manifest.json) 기록. 저장한 파일이 없어도 검색 결과와 미수집 사유를 남긴다. 디스크가 차서 목록을 쓸 수 없으면 마지막에 저장한 파일을 지워 자리를 만든다."""
        finished = now_iso()
        while True:
            result = self._manifest(error, finished)
            text = _encoded(result)
            try:
                self._save(MANIFEST, text, wait=True)
                break
            except OSError as e:
                full, before = disk_full(e), len(self.files)
                if full and self._make_room(len(text)):
                    if len(self.files) < before:
                        error = error or str(self._full(len(text)))
                    continue
                self.discard()
                raise self._full(len(text)) if full else DumpError(f"덤프 목록 저장 실패: {self.path / MANIFEST}: {e}") from e
        for _ in range(20):                                 # Windows: 화면이 읽는 동안에는 지워지지 않으므로 다시 시도한다
            _discard(self.path / PARTIAL)
            if not (self.path / PARTIAL).exists():
                break
            time.sleep(0.05)
        return result

    def _make_room(self, size: int) -> bool:
        """목록을 쓸 자리를 만든다: 진행 중 목록, 그다음 마지막에 저장한 파일부터. 지운 파일은 미수집으로 적는다. 더 지울 것이 없으면 False."""
        partial, freed = self.path / PARTIAL, 0
        if partial.exists():
            _discard(partial)
            if not partial.exists():                        # Windows: 화면이 읽는 동안에는 지워지지 않는다
                return True
        while self.files and freed < size:
            entry = self.files.pop()
            _discard(self.path / entry["file"])
            self.total -= entry["size"]
            freed += entry["size"]
            self.skip(entry["source"], f"{DISK_FULL} → 목록을 저장하려고 삭제", size=entry["size"])
        return freed > 0


class _Full(Exception):
    """저장 합계 상한 도달."""


class DeviceReadError(Exception):
    """기기에서 받는 중 전송이 끊김."""


def _encoded(manifest: dict[str, Any]) -> bytes:
    return json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8", "replace")


def _amount(size: int) -> str:
    return f"{size / MIB:,.1f} MiB" if size >= MIB else f"{size:,} bytes"


def _create(wanted: Path, make: Callable[[Path], _T]) -> tuple[Path, _T]:
    """이미 있는 이름이면 번호를 붙여 새로 만든다. 같은 이름인지는 파일 시스템이 판단하게 한다: 대소문자, Windows 의 8.3 짧은 이름, macOS 의 유니코드 정규화처럼 문자열이 달라도 같은 파일을 가리키는 이름이 있다."""
    for n in range(1, 10000):
        candidate = wanted if n == 1 else wanted.with_name(f"{wanted.name}~{n}")
        try:
            return candidate, make(candidate)
        except FileExistsError:
            continue
        except PermissionError:                     # Windows: 같은 이름의 디렉터리가 있을 때
            if not candidate.exists():
                raise
    raise FileExistsError(str(wanted))


def _discard(path: Path | None) -> None:
    if path is None:
        return
    try:
        path.unlink()
    except OSError:
        pass


def read_chunks(stream: BinaryIO, size: int = CHUNK) -> Iterator[bytes]:
    """스트림을 나누어 읽는다. 읽기 예외는 DeviceReadError 로 바꿔 PC 쪽 저장 실패와 구분한다."""
    while True:
        try:
            chunk = stream.read(size)
        except Exception as e:  # noqa: BLE001 - tarfile 은 끊긴 전송에 ReadError·EOFError·OSError 를 섞어 낸다
            raise DeviceReadError(f"{type(e).__name__}: {e}") from e
        if not chunk:
            return
        yield chunk


__all__ = ["CANCELLED", "CHUNK", "DISK_FULL", "DUMP_DIR", "MANIFEST", "MIB", "PARTIAL", "DeviceReadError", "DiskFullError", "DumpCancelled", "DumpError", "DumpStore",
           "disk_full", "read_chunks", "safe_component"]
