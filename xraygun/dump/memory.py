"""앱 프로세스의 메모리 검색·저장, 메모리에 적재된 DEX·모듈 저장, iOS Keychain 조회."""
from __future__ import annotations

import asyncio
import base64
import bisect
import fnmatch
import hashlib
import itertools
import json
import posixpath
import re
import sys
import time
from collections import Counter
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Iterator

from ..checks.adb import SQL_MAX, raw_pairs, scan_sensitive, value_spans
from ..models import single_line
from .images import DEX_HEADER_SIZE, decrypted_macho, encrypted_range, load_commands_end, matching_slice, repair_dex
from .session import AppProcess
from .store import MIB, DiskFullError, DumpCancelled, DumpError, DumpStore

SEGMENT = 64 * MIB                      # 메모리 저장 파일 하나의 최대 크기
PAGE = 4096
ADDRESS_LIMIT = 50                      # 검색어·인코딩마다 목록에 남기는 주소 수
MATCH_LIMIT = 100_000                   # 검색어·인코딩마다 세는 일치 수. 넘으면 그 검색을 멈춘다 (짧거나 흔한 값)
DEX_PADDING_MAX = 64 * MIB              # DEX 의 읽을 수 없는 뒷부분을 0 으로 채우는 상한
PROGRESS_INTERVAL = 5.0                 # 저장 진행 문구의 간격(초)
BORDER_PAGES = 16                       # 값이 두 파일로 잘릴 때 앞으로 옮겨 볼 페이지 수
SENSITIVE_LIMIT = 200                   # 저장한 메모리에서 찾은 민감 문자열을 목록에 남기는 수
MACHO_HEADER = 64 * 1024                # Mach-O 헤더와 load command 를 읽는 크기
# 운영체제 이미지: 앱이 만든 DEX·모듈이 아니므로 --all 이 없으면 제외
SYSTEM_PREFIXES = ("/system/", "/system_ext/", "/apex/", "/product/", "/vendor/", "/odm/", "/data/misc/", "/data/dalvik-cache/", "/data/resource-cache/")
COMPILED_DEX = (".odex", ".oat")         # 기기가 DEX 를 미리 컴파일한 파일: 앱이 배포한 네이티브 코드가 아님 (DEX 는 dump dex 로 저장)
HEX_RX = re.compile(r"^[0-9a-f?]{2}( [0-9a-f?]{2})*$")
_ASCII_RX = re.compile(rb"[\x20-\x7e]{6,}")
_UTF16_RX = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
STRING_STEP, STRING_OVERLAP = 16384, 4096       # 긴 문자열(JSON 등)을 나누어 검사하는 크기와 경계에 걸친 값을 살피는 범위
SCAN_BATCH = 256 * 1024                 # 민감 문자열을 한 번에 검사하는 글자 수. 묶음 사이마다 중단 요청을 받는다
_SQL_START = re.compile(r"(?i)insert|replace")
_MAPS_RX = re.compile(r"^([0-9a-f]+)-([0-9a-f]+) \S+ \S+ \S+ \d+\s*(.*)$")
REGION_KO = {"java": "Java 힙", "native": "네이티브 힙", "stack": "스택", "anon": "익명 메모리", "file": "파일 매핑"}
REGION_ORDER = ("java", "native", "stack", "anon", "file")
KEYCHAIN_CLASS_KO = {"kSecClassGenericPassword": "일반 비밀번호", "kSecClassInternetPassword": "인터넷 비밀번호", "kSecClassCertificate": "인증서",
                     "kSecClassKey": "키", "kSecClassIdentity": "신원"}
# kSecAttrAccessible 값 (항목 속성 pdmn)
ACCESSIBLE = {"ak": "WhenUnlocked", "ck": "AfterFirstUnlock", "dk": "Always", "akpu": "WhenPasscodeSetThisDeviceOnly",
              "aku": "WhenUnlockedThisDeviceOnly", "cku": "AfterFirstUnlockThisDeviceOnly", "dku": "AlwaysThisDeviceOnly"}
ERR_SEC_SUCCESS, ERR_SEC_NOT_FOUND = 0, -25300

Progress = Callable[[str], None]


# ---------------------------------------------------------------------------- 메모리 구역 이름

@dataclass(frozen=True)
class Region:
    start: int
    end: int
    name: str

    @property
    def kind(self) -> str:
        low = self.name.lower()
        if "dalvik" in low:
            return "java"
        if low.startswith("[heap]") or any(k in low for k in ("scudo", "libc_malloc", "jemalloc", "gwp-asan")):
            return "native"
        if "stack" in low and low.startswith("["):
            return "stack"
        return "file" if low.startswith(("/", "memfd:")) else "anon"


class RegionMap:
    """주소 → 메모리 구역. Android 는 /proc/self/maps 의 이름(예: [anon:dalvik-main space]), iOS 는 Frida 가 알려 준 파일 경로를 쓴다."""

    def __init__(self, maps: str, ranges: Iterable[dict[str, Any]] = ()) -> None:
        regions = [Region(int(m[1], 16), int(m[2], 16), m[3]) for m in map(_MAPS_RX.match, maps.splitlines()) if m]
        if not regions:
            regions = [Region(int(r["base"], 16), int(r["base"], 16) + int(r["size"]), r.get("path") or "") for r in ranges]
        self.regions = sorted(regions, key=lambda r: r.start)
        self._starts = [r.start for r in self.regions]

    def at(self, address: int) -> Region:
        i = bisect.bisect_right(self._starts, address) - 1
        if i >= 0 and address < self.regions[i].end:
            return self.regions[i]
        return Region(address, address, "")


async def region_map(app: AppProcess) -> RegionMap:
    try:
        maps = await app.call("maps")
    except DumpError:
        if app.lost:
            raise
        maps = ""                                   # 구역 이름을 읽지 못해도 검색과 저장은 할 수 있다
    if isinstance(maps, (bytes, bytearray)):        # 매핑한 파일 이름은 앱이 정한다: UTF-8 이 아닐 수 있음
        maps = bytes(maps).decode("utf-8", "replace")
    return RegionMap(maps or "", [] if maps else await app.call("ranges", "r--"))


# ---------------------------------------------------------------------------- 검색

@dataclass(frozen=True)
class Search:
    """검색어 하나. label 은 목록·화면용 이름."""

    label: str
    patterns: tuple[tuple[str, str], ...]           # (인코딩, Frida 패턴)

    @classmethod
    def text(cls, value: str, number: int, label: str | None = None) -> "Search":
        if not value:
            raise DumpError("빈 검색어 → --search 값 확인")
        try:
            encodings = (("UTF-8", value.encode("utf-8")), ("UTF-16", value.encode("utf-16-le")))
        except UnicodeEncodeError as e:
            raise DumpError(f"검색어 {number} 인코딩 실패 (유효하지 않은 문자) → 바이트 값은 --hex 로 지정") from e
        return cls(label or f"검색어 {number} ({single_line(value)[:80]}, {len(value)}자)", tuple((name, raw.hex(" ")) for name, raw in encodings))

    @classmethod
    def hex(cls, value: str, number: int) -> "Search":
        compact = re.sub(r"\s+", "", value.lower())
        pattern = " ".join(compact[i:i + 2] for i in range(0, len(compact), 2))
        if not HEX_RX.match(pattern) or not re.search(r"[0-9a-f]{2}", pattern):
            raise DumpError("바이트 패턴 형식 오류 → 두 자리 16진수와 ?? 를 공백으로 구분 (예: 30 82 ?? ?? 30)")
        return cls(f"바이트 패턴 {number} ({len(pattern.split())}바이트)", (("바이트", pattern),))


async def search_memory(app: AppProcess, store: DumpStore, searches: list[Search], regions: RegionMap, say: Progress) -> list[dict[str, Any]]:
    """읽을 수 있는 메모리 전체에서 검색어를 찾아 주소와 구역을 목록에 남긴다 (값과 주변 내용은 남기지 않음)."""
    flat = [(s, encoding, pattern) for s in searches for encoding, pattern in s.patterns]
    answer = await app.call("search", [pattern for _s, _e, pattern in flat], ADDRESS_LIMIT, MATCH_LIMIT)
    results: list[dict[str, Any]] = []
    for (search, encoding, _pattern), hit in zip(flat, answer["hits"]):
        kinds = Counter()
        for base, count in hit["counts"]:
            kinds[regions.at(int(base, 16)).kind] += int(count)
        places = [(int(a, 16), regions.at(int(a, 16))) for a in hit["addresses"]]
        results.append({"search": search.label, "encoding": encoding, "total": kinds.total(), "truncated": bool(hit["truncated"]), "regions": dict(kinds),
                        "addresses": [{"address": hex(a), "region": r.kind, "mapping": r.name} for a, r in places]})
        where = ", ".join(f"{REGION_KO[k]} {kinds[k]}" for k in REGION_ORDER if kinds[k])
        say(f"{search.label} {encoding}: {kinds.total():,}건" + (f" ({where})" if where else ""))
        if hit["truncated"]:
            store.skip(f"search/{search.label} {encoding}", f"{MATCH_LIMIT:,}건에서 검색 중단 → 이후 메모리 미검색, 더 긴 검색어 지정")
            say(f"{search.label} {encoding}: {MATCH_LIMIT:,}건에서 검색 중단 → 더 긴 검색어 지정")
    failed = [{"address": base, "size": int(size), "mapping": regions.at(int(base, 16)).name} for base, size in answer["failed"]]
    store.result("search", {"ranges": answer["ranges"], "bytes": answer["bytes"], "results": results, "failed": failed})
    if failed:
        store.skip("memory", f"검색하지 못한 구간 {len(failed)}개 (search.failed)", size=sum(f["size"] for f in failed))
        say(f"읽지 못한 구간 {len(failed)}개, {sum(f['size'] for f in failed):,} bytes → 검색 결과에 미포함 (목록의 search.failed 확인)")
    return results


# ---------------------------------------------------------------------------- 저장

def nonzero_span(data: bytes) -> tuple[int, int]:
    """0 으로만 된 앞뒤 페이지를 뺀 [시작, 끝) (전부 0 이면 (0, 0)). 예약만 하고 쓰지 않은 힙이 저장 용량을 차지하지 않게 한다."""
    end = len(data.rstrip(b"\0"))
    if not end:
        return 0, 0
    start = len(data) - len(data.lstrip(b"\0"))
    return start // PAGE * PAGE, min(len(data), (end + PAGE - 1) // PAGE * PAGE)


def sensitive_strings(data: bytes) -> list[str]:
    """메모리 내용의 ASCII·UTF-16 문자열에서 민감 패턴과 일치한 구간 전부 (원문)."""
    return [line for lines in scan_strings(data) for line in lines]


def scan_strings(data: bytes) -> Iterator[list[str]]:
    """sensitive_strings 를 SCAN_BATCH 씩 나누어 한다. 찾은 것이 없는 묶음도 빈 목록으로 돌려주어, 큰 메모리를 검사하는 동안에도 부르는 쪽이 멈출 수 있다."""
    strings = itertools.chain((m[0].decode("ascii") for m in _ASCII_RX.finditer(data)), (m[0].decode("utf-16-le") for m in _UTF16_RX.finditer(data)))
    batch: list[str] = []
    size = 0
    for piece in (piece for s in strings for piece in _pieces(s)):
        batch.append(piece)
        size += len(piece)
        if size >= SCAN_BATCH:
            cut = _batch_end(batch)
            yield scan_sensitive("\n".join(batch[:cut]), max_hits=sys.maxsize, context=0, doubtful=True)
            batch = batch[cut:]
            size = sum(map(len, batch))
    yield scan_sensitive("\n".join(batch), max_hits=sys.maxsize, context=0, doubtful=True)


def _batch_end(batch: list[str]) -> int:
    """묶음을 끊을 자리. 여러 줄로 나눠 적은 SQL 문장은 이어서 읽어야 값을 찾으므로, 아직 끝나지 않았을 수 있는 문장은 다음 묶음으로 넘긴다."""
    cut, left = len(batch), SQL_MAX
    for n in range(len(batch) - 1, 0, -1):
        if left <= 0:
            break
        if _SQL_START.search(batch[n]):
            cut = n
        left -= len(batch[n]) + 1
    return cut


def _value_spans(text: str) -> list[tuple[int, int]]:
    """scan_sensitive 가 읽는 값의 (시작, 끝). 이름과 함께 읽는 값은 이름부터이다."""
    return [(start, end) for _, start, end in value_spans(text)] + [pair[4:] for pair in raw_pairs(text)]


def _pieces(text: str) -> Iterator[str]:
    """긴 문자열을 겹치지 않게 나눈다. 민감 값이나 낱말의 가운데에서 자르지 않는다 (잘린 값이 다른 값으로 한 번 더 세어지지 않게)."""
    at = 0
    while len(text) - at > STRING_STEP + STRING_OVERLAP:
        window = text[at:at + STRING_STEP + STRING_OVERLAP]
        cut = STRING_STEP
        while cut > STRING_STEP - 256 and window[cut - 1].isalnum() and window[cut].isalnum():
            cut -= 1
        spans = _value_spans(window)
        while crossing := [start for start, end in spans if start < cut < end]:
            cut = min(crossing)
        cut = cut or STRING_STEP                    # 창보다 긴 값
        yield window[:cut]
        at += cut
    yield text[at:]


def _cuts_value(data: bytes, at: int) -> bool:
    """at 에서 나누면 민감 값이 두 조각으로 잘리는지."""
    low = max(0, at - STRING_OVERLAP)
    around, cut = data[low:at + STRING_OVERLAP], at - low
    for rx, width, encoding in ((_ASCII_RX, 1, "ascii"), (_UTF16_RX, 2, "utf-16-le")):
        for run in rx.finditer(around):
            if run.start() < cut < run.end():
                text, here = run[0].decode(encoding), cut - run.start()
                if any(start * width < here < end * width for start, end in _value_spans(text)):
                    return True
    return False


def _border(data: bytes, ahead: bytes) -> int:
    """이 파일에 저장할 크기. 뒤따르는 내용(ahead)까지 이어진 민감 값이 잘리면 앞쪽 페이지 경계로 옮겨 다음 파일에 온전히 넣는다."""
    low = max(0, len(data) - (BORDER_PAGES + 1) * PAGE)
    around = data[low:] + ahead
    return next((at for at in range(len(data), max(0, len(data) - BORDER_PAGES * PAGE), -PAGE) if not _cuts_value(around, at - low)), len(data))


async def save_memory(app: AppProcess, store: DumpStore, regions: RegionMap, say: Progress, *, everything: bool = False) -> None:
    """쓰기 가능한 메모리(힙·스택·익명 구역, everything 이면 파일 매핑 포함)를 구역별 파일로 저장하고 민감 문자열을 찾는다. 중간에 끝나도 그때까지 찾은 것은 목록에 남는다."""
    chosen: list[tuple[int, int, Region, dict[str, Any]]] = []
    excluded = 0
    for r in await app.call("ranges", "rw-"):
        region = regions.at(int(r["base"], 16))
        if region.kind == "file" and not everything:
            excluded += 1
            continue
        chosen.append((REGION_ORDER.index(region.kind), int(r["base"], 16), region, r))
    empty = 0                                   # 앱이 예약만 하고 쓰지 않은 부분 (전부 0)
    parts = saved = unread = holed = 0
    found: dict[str, dict[str, Any]] = {}

    def summary(complete: bool = False) -> dict[str, Any]:
        hits = sorted(found.values(), key=lambda h: h["text"])
        return {"ranges": len(chosen), "parts": parts, "empty": empty, "unread_bytes": unread, "excluded_file_mappings": excluded, "complete": complete,
                "sensitive_total": len(hits), "sensitive": hits[:SENSITIVE_LIMIT]}
    store.follow("memory", summary)
    told = time.monotonic()
    for number, (_order, base, region, r) in enumerate(sorted(chosen, key=lambda c: c[:2]), 1):
        offset, total = 0, int(r["size"])
        while offset < total:
            start, size = base + offset, min(SEGMENT, total - offset)
            parts += 1
            if time.monotonic() - told >= PROGRESS_INTERVAL:
                told = time.monotonic()
                say(f"메모리 저장 중: 구역 {number}/{len(chosen)}, 저장 {store.total / MIB:.0f} MiB")
            if not store.remaining():
                store.skip(f"memory/{region.kind}_{start:x}-{start + size:x}.bin", f"용량 상한 {store.max_bytes // MIB} MiB 초과", size=size)
                offset += size
                continue
            data, missing = await app.read(start, size)
            if offset + size < total:
                ahead, _unread = await app.read(start + size, min(PAGE, total - offset - size))
                if (kept := _border(data, ahead)) < size:
                    size = kept
                    data, missing = await app.read(start, size) if missing else (data[:size], 0)
            offset += size
            name = f"memory/{region.kind}_{start:x}-{start + size:x}.bin"
            first, last = nonzero_span(data)
            if first == last:
                if missing:
                    unread += missing
                    store.skip(name, "읽기 실패 (접근할 수 없는 페이지)", size=size)
                else:
                    empty += 1
                continue
            entry = store.write(f"memory/{region.kind}_{start + first:x}-{start + last:x}.bin", data[first:last], address=hex(start + first),
                                region=region.kind, mapping=region.name, protection=r["protection"], missing_bytes=missing)
            if entry is None:
                continue
            saved += 1
            if missing:
                holed += 1
                unread += missing
                store.skip(entry["source"], "일부 페이지 읽기 실패 (0 으로 채움)", size=missing)
            for lines in scan_strings(data[first:last]):
                for line in lines:
                    hit = found.setdefault(line, {"text": line, "count": 0, "files": []})
                    hit["count"] += 1
                    if len(hit["files"]) < 5 and entry["file"] not in hit["files"]:
                        hit["files"].append(entry["file"])
                store.check()
                await asyncio.sleep(0)              # 검사는 이벤트 루프를 막는다: Ctrl-C 와 연결 끊김을 받을 틈을 준다
            store.checkpoint()
    store.result("memory", summary(complete=True))
    say(f"메모리 구역 {len(chosen)}개를 {parts}개로 나누어 저장: 저장 {saved}개, 내용 없음 {empty}개, 미수집 {parts - empty - saved}개"
        + (f", 일부만 읽은 파일 {holed}개" if holed else "") + (f", 읽지 못한 {unread:,} bytes" if unread else "")
        + (f", 파일 매핑 {excluded}개 제외 (--all 로 포함)" if excluded else ""))
    say(f"저장한 메모리의 민감 패턴 문자열 {len(found)}종"
        + (f" → 목록의 memory.sensitive 확인{f' (앞의 {SENSITIVE_LIMIT}종만 기재)' if len(found) > SENSITIVE_LIMIT else ''}" if found else ""))


def _note_unread(store: DumpStore, name: str, missing: int) -> None:
    if missing:
        store.skip(name, "일부 페이지 읽기 실패 (0 으로 채움)", size=missing)


# ---------------------------------------------------------------------------- DEX

async def save_dex(app: AppProcess, store: DumpStore, say: Progress, *, deep: bool = False, everything: bool = False) -> None:
    """메모리에 적재된 DEX 를 저장한다. deep 이면 매직이 지워진 DEX 도 헤더 구조와 map_list 로 찾는다."""
    answer = await app.call("dex", [] if everything else list(SYSTEM_PREFIXES), bool(deep))
    seen: dict[str, dict[str, Any]] = {}
    duplicates = 0
    failed = [{"address": base, "size": int(size)} for base, size in answer["failed"]]

    def summary() -> dict[str, Any]:
        return {"found": len(answer["dex"]), "compact": len(answer["compact"]), "duplicates": duplicates, "ranges": answer["ranges"], "failed": failed, "deep": deep}
    store.follow("dex", summary)
    for dex in sorted(answer["dex"], key=lambda d: int(d["address"], 16)):
        address, size, readable = int(dex["address"], 16), int(dex["size"]), int(dex["readable"])
        name = f"dex/classes_{address:x}.dex"
        if size - readable > DEX_PADDING_MAX:
            store.skip(name, f"헤더의 크기 {size:,} bytes 중 {readable:,} bytes 만 읽기 가능", size=size)
            continue
        if size > store.remaining():
            store.skip(name, f"용량 상한 {store.max_bytes // MIB} MiB 초과", size=size)
            continue
        data, missing = await app.read(address, readable)
        data, missing = data + bytes(size - readable), missing + size - readable     # 뒷부분이 없어도 오프셋은 맞게 둔다
        if len(data) < DEX_HEADER_SIZE:
            store.skip(name, "DEX 헤더보다 짧은 데이터", size=size)
            continue
        fixed, repaired = repair_dex(data)
        key = hashlib.sha256(fixed).hexdigest()
        if key in seen:
            duplicates += 1
            seen[key]["addresses"].append(hex(address))
            continue
        entry = store.write(name, fixed, addresses=[hex(address)], path=dex.get("path"), classes=int.from_bytes(fixed[0x60:0x64], "little"),
                            repaired=repaired, missing_bytes=missing, container=bool(dex.get("container")), size_estimated=bool(dex.get("estimated")),
                            unverified=bool(dex.get("unverified")))
        if entry is not None:
            seen[key] = entry
            _note_unread(store, name, missing)
            if dex.get("estimated"):
                store.skip(name, "크기를 알 수 없는 DEX (헤더 삭제, map_list 가 끝이 아님) → 메모리 구간의 끝까지 저장, 뒤에 다른 내용이 붙어 있을 수 있음")
            if dex.get("unverified"):
                store.skip(name, "헤더와 내용이 맞지 않는 DEX → 일부만 남은 조각이거나 변조된 파일, 디컴파일 결과 확인 필요")
            form = "컨테이너(v041)" if dex.get("container") else f"클래스 {entry['classes']}개"
            say(f"DEX {hex(address)}: {size:,} bytes, {form}" + (", 크기 추정" if dex.get("estimated") else "") + (", 헤더와 내용 불일치" if dex.get("unverified") else "")
                + (f", 헤더 복구 {', '.join(repaired)}" if repaired else "") + (f", 읽지 못한 {missing:,} bytes" if missing else ""))
    for address in answer["compact"]:
        store.skip(f"dex/{address}", "압축 DEX(cdex) → 디컴파일 도구 미지원 형식, APK 의 classes.dex 로 확인")
    store.result("dex", summary())
    if failed:
        store.skip("dex", f"검색하지 못한 메모리 구간 {len(failed)}개 (dex.failed)", size=sum(f["size"] for f in failed))
        say(f"읽지 못한 구간 {len(failed)}개, {sum(f['size'] for f in failed):,} bytes → DEX 검색에 미포함")
    if duplicates:
        say(f"내용이 같은 DEX {duplicates}개 → 한 번만 저장")
    if not answer["dex"]:
        say("표준 형식의 앱 DEX 미발견" + ("" if deep else " → 헤더를 지운 DEX 는 --deep 으로 검색"))


# ---------------------------------------------------------------------------- 모듈 (.so, Mach-O)

def _named(module: dict[str, Any], pattern: str) -> bool:
    return fnmatch.fnmatchcase(module["name"], pattern) or module["path"] == pattern


def app_modules(modules: list[dict[str, Any]], platform: str, main_path: str, names: list[str], everything: bool) -> list[dict[str, Any]]:
    """저장할 모듈: 이름 지정이 있으면 그 이름(글롭), 없으면 앱이 배포한 모듈, everything 이면 전체."""
    if names:
        return [m for m in modules if any(_named(m, n) for n in names)]
    if everything:
        return modules
    if platform == "ios":
        # 앱 확장(App.app/PlugIns/X.appex)에 부착해도 앱의 Frameworks 를 포함하도록 가장 바깥 .app 을 기준으로 한다
        outer, mark, _rest = main_path.partition(".app/")
        bundle = outer + mark if mark else posixpath.dirname(main_path) + "/"
        return [m for m in modules if m["path"].startswith(bundle)]
    return [m for m in modules if m["path"].startswith(("/data/", "/mnt/")) and not m["path"].startswith(SYSTEM_PREFIXES)
            and not m["path"].endswith(COMPILED_DEX)]


async def save_modules(app: AppProcess, store: DumpStore, say: Progress, *, names: list[str] | None = None, everything: bool = False) -> None:
    """적재된 모듈 저장. Android 는 메모리 이미지 그대로, iOS 는 디스크의 실행 파일에 메모리의 복호화된 구간을 끼운 파일."""
    platform = app.target.platform
    loaded = await app.call("modules")
    chosen = app_modules(loaded, platform, app.info["main"]["path"], list(names or []), everything)
    store.result("modules", {"loaded": len(loaded), "selected": len(chosen)})
    for pattern in names or []:
        if not any(_named(m, pattern) for m in chosen):
            store.skip(f"modules/{pattern}", "적재된 모듈 중 일치하는 이름 없음 → 이름 확인, 앱에서 해당 기능을 실행한 뒤 재시도")
            say(f"모듈 {pattern}: 적재된 모듈 중 일치하는 이름 없음")
    if not names and len(chosen) < len(loaded):
        say(f"적재 모듈 {len(loaded)}개 중 앱이 배포한 {len(chosen)}개 선택 (전체: --all)")
    if platform != "ios":                                   # iOS 는 디스크의 파일을 저장하므로 메모리의 크기와 다르다
        store.expect(sum(int(m["size"]) for m in chosen))
    for m in chosen:
        try:
            if platform == "ios":
                await _save_macho(app, store, say, m)
                continue
            name = f"modules/{m['name']}"
            if int(m["size"]) > store.remaining():
                store.skip(name, f"용량 상한 {store.max_bytes // MIB} MiB 초과", size=int(m["size"]))
                continue
            data, missing = await app.read(int(m["base"], 16), int(m["size"]))
            if store.write(name, data, path=m["path"], address=m["base"], form="메모리 이미지", missing_bytes=missing):
                _note_unread(store, name, missing)
                say(f"모듈 {m['name']}: {len(data):,} bytes (메모리 이미지)" + (f", 읽지 못한 {missing:,} bytes" if missing else ""))
        except (DumpCancelled, DiskFullError):
            raise
        except (ValueError, DumpError) as e:                # 모듈 하나의 실패로 나머지 모듈을 잃지 않는다
            if app.lost:
                raise
            store.skip(f"modules/{m['name']}", str(e), size=int(m["size"]))
            say(f"모듈 {m['name']}: 저장 실패 → {e}")
    if not chosen and not names:
        say("대상 모듈 없음 (앱이 배포한 네이티브 모듈 미적재)")


async def _save_macho(app: AppProcess, store: DumpStore, say: Progress, m: dict[str, Any]) -> None:
    base = int(m["base"], 16)
    header, _missing = await app.read(base, min(MACHO_HEADER, int(m["size"])))
    if load_commands_end(header) > len(header):
        header, _missing = await app.read(base, min(load_commands_end(header), int(m["size"])))
    data, short = await app.read_file(m["path"])
    if short:
        raise ValueError(f"디스크 실행 파일의 끝부분 {short:,} bytes 미수신")
    crypt = encrypted_range(header, matching_slice(data, header))
    missing = 0
    form = "디스크 원본 (암호화 없음)"
    if crypt is not None and crypt.cryptid:
        plain, missing = await app.read(base + crypt.offset, crypt.size)
        data = decrypted_macho(data, crypt, plain)
        form = "복호화본 (cryptid 0)"
    if store.write(f"modules/{m['name']}", data, path=m["path"], address=m["base"], form=form, missing_bytes=missing):
        _note_unread(store, f"modules/{m['name']}", missing)
        say(f"모듈 {m['name']}: {len(data):,} bytes, {form}" + (f", 읽지 못한 {missing:,} bytes" if missing else ""))


# ---------------------------------------------------------------------------- Keychain (iOS)

def _keychain_value(value: Any) -> Any:
    """항목 값. 데이터는 UTF-8 로 읽히면 문자열, 아니면 {"base64": …} 그대로."""
    if isinstance(value, dict) and "base64" in value:
        try:
            return base64.b64decode(value["base64"]).decode("utf-8")
        except UnicodeDecodeError:
            return value
    return value


def _keychain_text(value: Any) -> str:
    value = _keychain_value(value)
    if isinstance(value, dict):
        return str(value["base64"])
    return "" if value is None else str(value)


def keychain_items(groups: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """agent 의 클래스별 조회 결과 → (항목 목록, 조회 실패 문구). 속성만 읽힌 항목(인증이 필요한 값)은 value 가 None."""
    items, errors = [], []
    for group in groups:
        kind = KEYCHAIN_CLASS_KO.get(group["secClass"], group["secClass"])
        for part, what in (("attributes", "속성"), ("values", "값")):
            status = int(group[part]["status"])
            if status not in (ERR_SEC_SUCCESS, ERR_SEC_NOT_FOUND):
                errors.append(f"{kind} {what} 조회 실패 (OSStatus {status})")
        values = {json.dumps(i.get("v_PersistentRef"), sort_keys=True): i for i in group["values"]["items"]}
        for item in group["attributes"]["items"] or group["values"]["items"]:
            full = values.get(json.dumps(item.get("v_PersistentRef"), sort_keys=True), {})
            data = full.get("v_Data")
            domain = _keychain_text(item.get("pdmn"))
            items.append({"class": kind, "service": _keychain_text(item.get("svce") or item.get("srvr")), "account": _keychain_text(item.get("acct")),
                          "label": _keychain_text(item.get("labl")), "tag": _keychain_text(item.get("atag")), "access_group": _keychain_text(item.get("agrp")),
                          "accessible": ACCESSIBLE.get(domain, domain), "synchronizable": _keychain_text(item.get("sync")) in ("1", "true"),
                          "created": _keychain_text(item.get("cdat")), "modified": _keychain_text(item.get("mdat")),
                          "value": None if data is None else _keychain_text(data), "value_base64": isinstance(_keychain_value(data), dict),
                          "attributes": {k: _keychain_value(v) for k, v in {**item, **full}.items() if k not in ("v_Data", "v_PersistentRef")}})
    return items, errors


async def save_keychain(app: AppProcess, store: DumpStore, say: Progress) -> list[dict[str, Any]]:
    """앱이 접근할 수 있는 Keychain 항목을 모든 속성과 함께 keychain.json 에 저장한다. 목록과 화면에는 이름·계정·값만 싣는다."""
    items, errors = keychain_items(await app.call("keychain"))
    for error in errors:
        store.skip("keychain", error)
    locked = sum(1 for i in items if i["value"] is None and i["class"].endswith("비밀번호"))
    if locked:
        store.skip("keychain", f"사용자 인증이 필요한 항목 {locked}개의 값")
    shown = [{k: v for k, v in item.items() if k != "attributes"} for item in items]
    store.result("keychain", {"items": shown})
    store.write("keychain.json", json.dumps(items, ensure_ascii=False, indent=2).encode("utf-8"))
    say(f"Keychain 항목 {len(items)}개" + (f" (인증이 필요해 값을 읽지 않은 항목 {locked}개)" if locked else ""))
    return shown


__all__ = ["REGION_KO", "Region", "RegionMap", "Search", "app_modules", "keychain_items", "nonzero_span", "region_map", "save_dex", "save_keychain",
           "save_memory", "save_modules", "scan_strings", "search_memory", "sensitive_strings"]
