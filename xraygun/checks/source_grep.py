"""소스/디컴파일 결과 디렉터리에 대한 패턴 기반 정적 점검.

- iter_files / list_files: 파일 수 상한(MAX_FILES) 도달을 WalkStats.truncated 로 호출자에게 알린다 (조용한 절단 금지).
  list_files 는 디렉터리 mtime 서명으로 검증되는 짧은 캐시를 두어, 한 번의 전체 점검에서 수십 개 source.grep 스펙이
  같은 트리를 반복 순회하지 않게 한다. 제외는 디렉터리 이름(exclude_dirs, 트리 어디서나)과 루트 기준 경로 접두사
  (exclude_prefixes, 예: "sources/kotlin") 두 방식을 지원한다.
- 미발견의 근거: 읽은 파일이 없거나, 앱 코드가 보이지 않거나, 크기 상한으로 빠진 파일·읽지 못한 프레임워크 로직이 있으면
  '패턴 없음' 을 양호로 쓰지 않고 확인필요로 둔다 (code_scope.absence_gap). 트리가 앱 전체인지 대조할 수 없으면 보조 근거로만 쓴다
  (code_scope.support_limits).
- 해롭지 않은 값(harmless): 이름은 민감해도 디버그 빌드에서만 쓰거나, 인증값이 아니거나, 일부만 남기거나, 암호화한 값이면 취약으로 세지 않고
  확인필요로 둔다 (HARMLESS). 같은 호출에 민감한 값이 하나라도 남으면 그대로 취약이다.
- 발견의 근거(match_is_pass): 앱 패키지의 코드에 있는 일치만 구현의 근거로 쓴다. 주석·시험 소스·다른 플랫폼 파일의 일치는 구현이 아니다.
- grep_dir: 파일 내용을 한 번에 읽고 모든 패턴을 합친 정규식으로 후보 줄을 찾은 뒤 원 패턴으로 확정한다
  (줄 단위 파이썬 루프 대비 수 배 빠르며 판정 의미는 동일).
"""
from __future__ import annotations

import base64
import bisect
import functools
import itertools
import json
import os
import re
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, NamedTuple

from . import adb, code_scope, typed_values, value_origin
from .base import (
    CheckContext,
    ensure_judgement,
    errored,
    failed,
    passed,
    register,
    review,
    searched,
    skipped,
    supported,
)

DEFAULT_EXTS = (".java", ".kt", ".smali", ".xml", ".js", ".ts", ".swift", ".m", ".h", ".plist",
                ".json", ".properties", ".gradle", ".cfg", ".txt", ".html", ".c", ".cpp")
EXCLUDE_DIRS = {".git", "build", "node_modules", ".gradle", ".idea", "__pycache__"}
MAX_FILE_BYTES = 2 * 1024 * 1024
VALUES_XML_BYTES = 32 * 1024 * 1024   # res/values*/ 의 XML 상한: 번역이 많은 앱의 strings.xml 은 기본 상한을 넘는다
MAX_FILES = 500_000          # 필터를 통과한 파일 기준 상한 (초과 시 WalkStats.truncated=True)
LIST_TTL = 30.0              # 파일 목록 캐시 유지 시간(초); 디렉터리 mtime 이 바뀌면 즉시 무효
_LIST_CACHE: dict[tuple, tuple[float, dict[str, int], list[str], bool]] = {}
_LIST_LOCK = threading.Lock()
_LIST_CACHE_MAX = 32


@dataclass
class WalkStats:
    """iter_files/grep_dir 가 채우는 순회 통계."""

    count: int = 0            # 반환(점검)한 파일 수
    truncated: bool = False   # max_files 도달로 순회가 중단됨 (결과가 일부 파일만 반영)
    dir_mtimes: dict[str, int] | None = None   # list_files 캐시 검증용 (디렉터리 경로 → mtime_ns)
    files: list[str] = field(default_factory=list)       # grep_dir 가 실제로 읽은 파일 (루트 기준 POSIX 경로)
    oversize: list[tuple[str, int]] = field(default_factory=list)   # 크기 상한으로 건너뛴 파일 (경로, 바이트)
    unread: list[str] = field(default_factory=list)      # 열지 못했거나 텍스트가 아닌 파일 (루트 기준 POSIX 경로)
    hit_files: dict[str, int] = field(default_factory=dict)   # 일치한 파일 → 일치 줄 수 (max_hits 와 무관한 전체)
    file_counts: dict[str, dict[str, int]] = field(default_factory=dict)   # 일치한 파일 → 패턴 설명별 일치 줄 수
    hit_lines: set[tuple[str, int]] = field(default_factory=set)         # 일치한 (파일, 줄 번호). 여러 줄 일치는 시작 줄도 담는다
    excluded: list[tuple[str, int, str]] = field(default_factory=list)   # 구현 근거에서 뺀 일치 (사유, 줄 수, 첫 증적 줄)
    aside: list[tuple[str, int, str]] = field(default_factory=list)      # 취약 근거에서 뺀 일치: 주석, 시험 소스, 데이터 파일 (사유, 줄 수, 첫 증적 줄)
    aside_lines: set[tuple[str, int]] = field(default_factory=set)       # 그 일치의 (파일, 줄 번호)
    doubts: list[tuple[str, str, str]] = field(default_factory=list)     # 대상의 출처 때문에 취약 근거에서 뺀 일치 (파일, 사유, 증적 줄)
    spared: list[tuple[str, str]] = field(default_factory=list)          # 값이 해롭지 않아 취약 근거에서 뺀 일치 (HARMLESS 의 이름, 증적 줄)
    traced_lines: set[tuple[str, int]] = field(default_factory=set)      # 호출에 닿는 상수와 그 호출의 (파일, 줄 번호) (_Where)
    guarded_at: dict[str, str] = field(default_factory=dict)             # 보호된 대상의 이름 → 앱 코드에서 만드는 위치의 증적 줄


def normalize_prefixes(prefixes: Iterable[str] | str | None) -> tuple[str, ...]:
    """루트 기준 경로 접두사를 POSIX 형식으로 정규화한다 (구분자 통일, 앞의 ./ 와 양끝 / 제거, 빈 값 제거, 정렬·중복 제거)."""
    if not prefixes:
        return ()
    items = [prefixes] if isinstance(prefixes, str) else list(prefixes)
    out: set[str] = set()
    for raw in items:
        p = str(raw).strip().replace("\\", "/")
        while p.startswith("./"):
            p = p[2:]
        p = p.strip("/")
        if p and p != ".":
            out.add(p)
    return tuple(sorted(out))


def _under_prefix(rel: str, prefixes: tuple[str, ...]) -> bool:
    """rel(루트 기준 POSIX 경로)이 접두사 중 하나와 같거나 그 하위 경로인지 (경로 구간 단위 비교)."""
    return any(rel == p or rel.startswith(p + "/") for p in prefixes)


_VALUES_XML_RX = re.compile(r"(?:^|/)res/values[^/]*/(?!public\.xml$)[^/]+\.xml$")


def size_limit(path: str) -> int:
    """파일 하나의 읽기 상한(바이트). 문자열 리소스 XML 만 더 크게 둔다."""
    return VALUES_XML_BYTES if path.endswith(".xml") and _VALUES_XML_RX.search(path.replace(os.sep, "/")) else MAX_FILE_BYTES


def iter_files(root: str, exts: Iterable[str], exclude_dirs: set[str] | None = None, max_files: int = MAX_FILES,
               stats: WalkStats | None = None, accept: Callable[[str], bool] | None = None,
               exclude_prefixes: Iterable[str] | None = None, max_bytes: int | None = None) -> Iterator[str]:
    """root 아래 파일 경로를 순회한다. exts(확장자 접미사) 또는 accept(파일명 판정 함수) 로 필터링한다.

    exclude_dirs 는 트리 어디에 있든 이름이 같은 디렉터리를, exclude_prefixes 는 루트 기준 POSIX 경로 접두사
    (예: "sources/kotlin") 에 해당하는 디렉터리·파일을 순회에서 제외한다.
    max_files 를 초과하면 순회를 멈추고 stats.truncated 를 True 로 둔다. 호출자는 이를 판정에 반영해야 한다.
    max_bytes(기본 size_limit) 를 넘는 파일은 건너뛰고 stats.oversize 에 남긴다.
    """
    exts = tuple(exts)
    exclude = EXCLUDE_DIRS | set(exclude_dirs or ())
    prefixes = normalize_prefixes(exclude_prefixes)
    st = stats if stats is not None else WalkStats()
    record_dirs = st.dir_mtimes is not None
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in exclude]
        rel_dir = ""
        if prefixes:
            rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
            rel_dir = "" if rel_dir == "." else rel_dir
            dirnames[:] = [d for d in dirnames if not _under_prefix(f"{rel_dir}/{d}" if rel_dir else d, prefixes)]
        if record_dirs:
            try:
                st.dir_mtimes[dirpath] = os.stat(dirpath).st_mtime_ns  # type: ignore[index]
            except OSError:
                pass
        for fn in filenames:
            if accept is not None:
                if not accept(fn):
                    continue
            elif exts and not fn.endswith(exts):
                continue
            if prefixes and _under_prefix(f"{rel_dir}/{fn}" if rel_dir else fn, prefixes):
                continue
            p = os.path.join(dirpath, fn)
            try:
                if (size := os.path.getsize(p)) > (max_bytes or size_limit(p)):
                    st.oversize.append((p, size))
                    continue
            except OSError:
                continue
            if st.count >= max_files:
                st.truncated = True
                return
            st.count += 1
            yield p


def _dirs_unchanged(mtimes: dict[str, int]) -> bool:
    for d, m in mtimes.items():
        try:
            if os.stat(d).st_mtime_ns != m:
                return False
        except OSError:
            return False
    return True


def list_files(root: str, exts: Iterable[str], exclude_dirs: set[str] | None = None, max_files: int = MAX_FILES,
               accept: Callable[[str], bool] | None = None, ttl: float = LIST_TTL,
               exclude_prefixes: Iterable[str] | None = None) -> tuple[list[str], bool]:
    """iter_files 결과를 (파일 목록, truncated) 로 돌려준다. 같은 인자의 호출은 ttl 동안 캐시하되,
    순회한 모든 디렉터리의 mtime 이 그대로일 때만 재사용한다 (파일 추가·삭제·이름 변경 시 즉시 무효).
    exclude_prefixes 는 정규화된 형태로 캐시 키에 포함된다."""
    prefixes = normalize_prefixes(exclude_prefixes)
    key = (os.path.abspath(root), tuple(exts), frozenset(exclude_dirs or ()), int(max_files), accept, prefixes)
    now = time.monotonic()
    with _LIST_LOCK:
        hit = _LIST_CACHE.get(key)
    if hit and hit[0] > now and _dirs_unchanged(hit[1]):
        return list(hit[2]), hit[3]
    stats = WalkStats(dir_mtimes={})
    files = list(iter_files(root, exts, exclude_dirs, max_files, stats=stats, accept=accept, exclude_prefixes=prefixes))
    with _LIST_LOCK:
        if len(_LIST_CACHE) >= _LIST_CACHE_MAX:
            oldest = min(_LIST_CACHE, key=lambda k: _LIST_CACHE[k][0])
            del _LIST_CACHE[oldest]
        _LIST_CACHE[key] = (now + ttl, stats.dir_mtimes or {}, files, stats.truncated)
    return list(files), stats.truncated


_CONTENT_CACHE: dict[str, tuple[int, int, float, str]] = {}   # 경로 → (mtime_ns, size, 만료 시각, 내용)
_CONTENT_BYTES = 0
CONTENT_CACHE_BUDGET = 128 * 1024 * 1024    # 내용 캐시 총량 상한 (문자 수 기준)
_CONTENT_SINGLE_MAX = CONTENT_CACHE_BUDGET // 16
_next_purge = 0.0


def _purge_expired(now: float) -> None:
    """만료된 내용 캐시를 비운다 (호출자가 _LIST_LOCK 보유)."""
    global _CONTENT_BYTES, _next_purge
    if now < _next_purge:
        return
    _next_purge = now + 10.0
    for k in [k for k, v in _CONTENT_CACHE.items() if v[2] <= now]:
        _CONTENT_BYTES -= len(_CONTENT_CACHE.pop(k)[3])


def read_text_cached(path: str, ttl: float = LIST_TTL) -> str | None:
    """파일을 UTF-8(오류 무시)로 읽는다. mtime·크기가 같고 ttl 이내면 캐시된 내용을 돌려주어
    같은 트리를 여러 스펙이 연이어 읽을 때 디스크 I/O 를 줄인다. 읽기 실패 시 None."""
    global _CONTENT_BYTES
    try:
        st = os.stat(path)
    except OSError:
        return None
    now = time.monotonic()
    with _LIST_LOCK:
        _purge_expired(now)
        hit = _CONTENT_CACHE.get(path)
        if hit and hit[0] == st.st_mtime_ns and hit[1] == st.st_size and hit[2] > now:
            return hit[3]
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        return None
    # UTF-16 파일(.strings 등)은 BOM 으로 구분해 해석하고 줄바꿈은 텍스트 모드와 같이 \n 으로 통일한다
    encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8"
    content = raw.decode(encoding, errors="ignore").replace("\r\n", "\n").replace("\r", "\n")
    size = len(content)
    if size <= _CONTENT_SINGLE_MAX:
        with _LIST_LOCK:
            while _CONTENT_BYTES + size > CONTENT_CACHE_BUDGET and _CONTENT_CACHE:
                oldest = next(iter(_CONTENT_CACHE))
                _CONTENT_BYTES -= len(_CONTENT_CACHE.pop(oldest)[3])
            if path in _CONTENT_CACHE:
                _CONTENT_BYTES -= len(_CONTENT_CACHE[path][3])
            _CONTENT_CACHE[path] = (st.st_mtime_ns, st.st_size, now + ttl, content)
            _CONTENT_BYTES += size
    return content


def clear_file_cache() -> None:
    global _CONTENT_BYTES
    with _LIST_LOCK:
        _LIST_CACHE.clear()
        _CONTENT_CACHE.clear()
        _CONTENT_BYTES = 0
    code_scope.clear()


# --- 패턴 컴파일 -----------------------------------------------------------

_GLOBAL_FLAGS_RX = re.compile(r"^\(\?([aiLmsux]+)\)")
# 합성 정규식으로 안전하게 묶을 수 없는 구성: 문자열 경계(\A \Z \z), 역참조, 후방탐색
_UNCOMBINABLE_RX = re.compile(r"\\[AZz1-9]|\(\?P=|\(\?<[=!]")


def _compile(patterns: list[Any]) -> list[tuple[re.Pattern, str]]:
    out: list[tuple[re.Pattern, str]] = []
    for p in patterns:
        if isinstance(p, str):
            out.append((re.compile(p), p))
        else:
            flags = re.IGNORECASE if "i" in str(p.get("flags", "")) else 0
            out.append((re.compile(p["regex"], flags), p.get("desc") or p["regex"]))
    return out


def _suffixes(raw: Any) -> tuple[str, ...]:
    """패턴 원소의 exts (적용할 파일 확장자, 행의 exts 와 같이 딸린 확장자 포함: .js 는 .bundle 도). 없으면 빈 튜플이고 행의 exts 전체에 적용한다."""
    given = raw.get("exts") if isinstance(raw, dict) else None
    return code_scope.effective_exts([given] if isinstance(given, str) else given or ())


class _Rules:
    """patterns 의 원소를 파일별로 고른다: exts 가 있는 원소는 그 확장자의 파일에만, multiline 원소는 줄이 아니라 파일 전체에 적용한다.
    origins 는 origin 을 적은 원소의 정규식 → 호출 대상의 출처 조건, where 는 where 를 적은 원소의 정규식 → WHERE 의 이름이다."""

    def __init__(self, patterns: list[Any]) -> None:
        self._items = [(rx, desc, _suffixes(raw), isinstance(raw, dict) and raw.get("multiline") is True)
                       for raw, (rx, desc) in zip(patterns, _compile(patterns))]
        self.origins = {rx.pattern: value_origin.compile_origin(raw["origin"], rx.flags)
                        for raw, (rx, _) in zip(patterns, _compile(patterns)) if isinstance(raw, dict) and raw.get("origin")}
        self.where = {raw["regex"]: raw["where"] for raw in patterns if isinstance(raw, dict) and raw.get("where")}
        if unknown := set(self.where.values()) - WHERE.keys():
            raise KeyError(f"where 값 {', '.join(sorted(unknown))}")
        self._chosen: dict[tuple[int, ...], tuple[list[tuple[re.Pattern, str]], re.Pattern | None, list[tuple[re.Pattern, str]]]] = {}

    def select(self, rel: str, without: frozenset[str] = frozenset()) -> tuple[list[tuple[re.Pattern, str]], re.Pattern | None, list[tuple[re.Pattern, str]]]:
        """rel 에 적용할 (줄 단위 패턴, 합친 정규식, 파일 전체에서 찾을 패턴). without 의 정규식은 뺀다."""
        key = tuple(i for i, item in enumerate(self._items) if (not item[2] or rel.endswith(item[2])) and item[0].pattern not in without)
        if key not in self._chosen:
            lines = [self._items[i][:2] for i in key if not self._items[i][3]]
            whole = [(re.compile(self._items[i][0].pattern, self._items[i][0].flags | re.MULTILINE), self._items[i][1]) for i in key if self._items[i][3]]
            self._chosen[key] = (lines, _combine(lines) if lines else None, whole)
        return self._chosen[key]


@dataclass(frozen=True)
class Usage:
    """usage_patterns·review_patterns 원소 하나. 이름 붙은 그룹 use 가 있으면 그 그룹의 시작을, 없으면 일치의 시작을 호출 위치로 본다."""

    rx: re.Pattern
    desc: str
    safe: tuple[re.Pattern, ...] = ()      # 값이 안전하다고 코드에서 확인되는 형태들. 호출 위치가 그 일치(또는 그룹 use) 안이면 제외
    requires: re.Pattern | None = None     # 파일에 이 표현이 있을 때만 적용
    target_sdk_max: int | None = None      # 앱의 targetSdk 가 이 값 이하이거나 미확인일 때만 적용 (플랫폼 기본값이 바뀐 설정)
    exts: tuple[str, ...] = ()             # 이 확장자의 파일에만 적용 (빈 값이면 행의 exts 전체)
    library: bool = False                  # 알려진 라이브러리 코드에서도 찾는다 (SDK 가 켠 기능도 점검 대상인 설정)
    unseen_class: bool = False             # 이름 붙은 그룹 cls 의 클래스 본문이 점검한 파일에 없을 때만 센다 (Java·Kotlin)
    library_only: bool = False             # 라이브러리 코드에서만 찾는다 (앱 코드의 일치는 patterns 의 같은 원소가 센다)


def _compile_usages(patterns: list[Any]) -> list[Usage]:
    out: list[Usage] = []
    for raw, (rx, desc) in zip(patterns, _compile(patterns)):
        opts = raw if isinstance(raw, dict) else {}
        flags = rx.flags | re.MULTILINE
        safe = opts.get("safe") or ()
        if opts.get("unseen_class") is True and "cls" not in rx.groupindex:
            raise KeyError("unseen_class 에 필요한 그룹 cls")
        out.append(Usage(re.compile(rx.pattern, flags), desc, tuple(re.compile(s, flags) for s in ([safe] if isinstance(safe, str) else safe)),
                         re.compile(opts["requires"], flags) if opts.get("requires") else None, opts.get("target_sdk_max"), _suffixes(raw),
                         opts.get("library") is True, opts.get("unseen_class") is True))
    return out


def _spans(rx: re.Pattern, text: str) -> list[tuple[int, int]]:
    """겹치는 일치까지 모두 찾은 구간 목록 (그룹 use 가 있으면 그 구간)."""
    out: list[tuple[int, int]] = []
    group = "use" if "use" in rx.groupindex else 0
    pos = 0
    while (m := rx.search(text, pos)) is not None:
        out.append(m.span(group))
        pos = m.start() + 1
    return out


class _Cover:
    """구간 목록에 위치가 들어 있는지 이분 탐색으로 확인한다 (안전한 호출이 많은 파일에서 호출마다 모든 구간을 비교하면 크기의 제곱에 비례해 느려진다)."""

    def __init__(self, spans: Iterable[tuple[int, int]]) -> None:
        ordered = sorted(spans)
        self.starts = [a for a, _ in ordered]
        self.reach = list(itertools.accumulate((b for _, b in ordered), max))    # 앞선 구간들이 닿는 가장 먼 끝

    def __contains__(self, pos: int) -> bool:
        i = bisect.bisect_right(self.starts, pos)
        return i > 0 and pos < self.reach[i - 1]


def _combine(compiled: list[tuple[re.Pattern, str]]) -> re.Pattern | None:
    """모든 패턴을 하나의 MULTILINE 교대(alternation) 정규식으로 합친다. 불가능하면 None (줄 단위 검사로 대체)."""
    parts: list[str] = []
    for rx, _ in compiled:
        body = rx.pattern
        if _UNCOMBINABLE_RX.search(body):
            return None
        inline = ""
        m = _GLOBAL_FLAGS_RX.match(body)
        if m:
            inline, body = m.group(1), body[m.end():]
        if rx.flags & re.IGNORECASE and "i" not in inline:
            inline += "i"
        inline = inline.replace("m", "")
        parts.append(f"(?{inline}:{body})" if inline else f"(?:{body})")
    try:
        return re.compile("|".join(parts), re.MULTILINE)
    except (re.error, ValueError, OverflowError):
        return None


def _excerpt(line: str, at: int, end: int = 0) -> str:
    """증적 발췌: 앞 200자, 한 줄이 긴 파일(JS 번들 등)에서 일치 위치(at)가 그 뒤면 일치 위치 주변. 일치의 끝(end)이 그 밖이면 끝부분을 덧붙인다."""
    text = line.strip()
    indent = len(line) - len(line.lstrip())
    first = 0 if at - indent < 160 else at - indent - 60
    return text[first:first + 200] + _tail(text[:max(0, end - indent)], first + 200)


def _tail(matched: str, shown: int) -> str:
    """앞 shown 자만 보인 일치의 끝부분: 약한 인자·값은 일치의 끝에 있는 일이 많다 (CREATE TABLE … password TEXT).
    남은 부분이 80자 이하이면 생략한 글이 없으므로 줄임표 없이 잇는다 (키 이름이 줄임표로 갈라지지 않게 한다)."""
    return "" if len(matched) <= shown else matched[shown:] if len(matched) <= shown + 80 else f" … {matched[-80:]}"


LONG_LINE = 16 * 1024            # 이보다 긴 줄(JS 번들 등)은 겹치는 구간으로 나눠 검색: 'a[^\n]*b' 형태의 패턴이 줄 길이의 제곱에 비례해 느려진다
WINDOW, WINDOW_STEP = 4096, 2048
SCAN_CHUNK, SCAN_AHEAD = 8192, 1024


def _long_lines(content: str) -> list[tuple[int, int]]:
    """LONG_LINE 보다 긴 줄의 (시작, 끝) 위치."""
    out: list[tuple[int, int]] = []
    pos, size = 0, len(content)
    while pos + LONG_LINE < size:
        newline = content.rfind("\n", pos, pos + LONG_LINE + 1)
        if newline >= 0:
            pos = newline + 1
            continue
        end = content.find("\n", pos + LONG_LINE)
        end = size if end < 0 else end
        out.append((pos, end))
        pos = end + 1
    return out


def _search_long_line(line: str, compiled: list[tuple[re.Pattern, str]], combined: re.Pattern | None) -> tuple[str, re.Match[str]] | None:
    """긴 줄에서 먼저 정의된 패턴의 일치 하나. 각 구간은 앞 절반에서 시작하는 일치만 받으므로 구간 경계에 걸친 일치도 빠지지 않는다."""
    best: tuple[str, re.Match[str]] | None = None
    candidates = compiled
    for start in range(0, len(line), WINDOW_STEP):
        end = min(start + WINDOW, len(line))
        if combined is not None and not combined.search(line, start, end):
            continue
        for index, (rx, desc) in enumerate(candidates):
            found = rx.search(line, start, end)
            if found and (end == len(line) or found.start() < start + WINDOW_STEP):
                best, candidates = (desc, found), candidates[:index]
                break
        if not candidates or end == len(line):
            break
    return best


_LITERALS = r'"""(?s:.*?)"""|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\''
# 리터럴 밖의 역슬래시는 뒤의 역슬래시·따옴표와 한 짝으로 건너뛴다. 짝으로 읽지 않으면 닫히지 않은 따옴표 하나 뒤의 \" 마다 줄 끝까지 다시 읽어 느려지고,
# 보간식 안의 "\\" 다음 따옴표를 놓쳐 뒤 문자열의 /* 부터 파일 끝까지 주석으로 지운다
_ESCAPED = r"|\\[\\\"'`]"
_CODE_COMMENTS = r"|(//[^\n]*|/\*(?s:.*?)(?:\*/|\Z))"
_COMMENT_RULES: tuple[tuple[tuple[str, ...], re.Pattern[str]], ...] = (        # 그룹 1 이 주석, 나머지 대안은 건너뛸 문자열 리터럴
    ((".xml", ".html", ".htm", ".plist", ".storyboard", ".xib"), re.compile(r"(<!--(?s:.*?)(?:-->|\Z))")),
    ((".smali", ".properties", ".cfg", ".conf", ".ini", ".yml", ".yaml", ".toml", ".env"), re.compile(r"^([ \t]*#[^\n]*)", re.MULTILINE)),
    (code_scope.SCRIPT_EXTS, re.compile(_LITERALS + r"|`(?:\\.|[^`\\])*`" + _ESCAPED + _CODE_COMMENTS)),
    ((".java", ".kt", ".kts", ".gradle", ".swift", ".m", ".mm", ".h", ".c", ".cc", ".cpp", ".hpp", ".cs", ".dart"), re.compile(_LITERALS + _ESCAPED + _CODE_COMMENTS)),
)


@dataclass(frozen=True)
class _Template:
    """문자열 안에 식을 넣는 언어. 식 안의 따옴표는 바깥 문자열의 끝이 아니다: "${t ?: "*/*"}"."""

    opener: str                                    # 식을 여는 표기
    code: re.Pattern                               # 식 안에서 짝을 세는 데 필요한 토큰
    quotes: str = '"'                              # 식을 넣을 수 있는 문자열의 따옴표
    raw: str = r'\\(?s:.)|"""'                     # \"""  문자열 안의 이스케이프와 끝

    @functools.cached_property
    def text(self) -> dict[str, re.Pattern]:
        """따옴표 → 그 문자열 안에서 뜻이 있는 토큰 (여는 표기가 이스케이프보다 먼저다: Swift 의 \\( )."""
        opener = re.escape(self.opener)
        return {'"""': re.compile(f"{opener}|{self.raw}"), **{q: re.compile(rf"{opener}|\\.|{q}|\n") for q in self.quotes}}

    @functools.lru_cache(maxsize=None)
    def starts(self, rx: re.Pattern) -> re.Pattern:
        """rx 에, 그 줄에서 닫히지 않으나 여는 표기가 있는 따옴표를 더한 정규식 (식이 다음 줄로 이어지는 "${x.map {)."""
        return re.compile(f"{rx.pattern}|[{self.quotes}](?=[^\\n]*?{re.escape(self.opener)})", rx.flags)


_EXPRESSION_COMMENTS = r"|//[^\n]*|/\*(?s:.*?)(?:\*/|\Z)"
_KOTLIN = _Template("${", re.compile(r'"""|"|\'(?:\\.|[^\'\\\n])*\'|[{}]' + _EXPRESSION_COMMENTS), raw='"{3,}')      # 원시 문자열에는 이스케이프가 없다
_TEMPLATES = {
    "kt": _KOTLIN, "kts": _KOTLIN,
    "gradle": _Template("${", re.compile(r'"""|"|\'(?:\\.|[^\'\\\n])*\'|[{}]')),        # Groovy 는 /정규식/ 의 / 와 주석이 구분되지 않는다
    "dart": _Template("${", re.compile(r'"""|["\'{}]' + _EXPRESSION_COMMENTS), quotes="\"\'"),
    "swift": _Template("\\(", re.compile(r'"""|["()]' + _EXPRESSION_COMMENTS)),
}
EXPRESSION_MAX = 4096            # 문자열 안의 식 하나의 길이 상한: 닫히지 않은 식마다 파일 끝까지 읽지 않는다


def _template_end(content: str, start: int, lang: _Template) -> tuple[bool, int, list[tuple[int, int]]]:
    """start 에서 시작하는 문자열의 (따옴표와 식의 짝이 맞는지, 끝 또는 읽다가 그만둔 위치, 식 안의 주석)."""
    quote = '"""' if content.startswith('"""', start) else content[start]
    closer = ")" if lang.opener[-1] == "(" else "}"
    opened, comments, pos = [quote], [], start + len(quote)       # opened: 아직 닫히지 않은 따옴표와 식의 닫는 괄호
    stop = len(content)
    while opened:
        inside = lang.text.get(opened[-1])
        token = (inside or lang.code).search(content, pos, stop)
        if token is None or token.group() == "\n":                # 한 줄 문자열이 닫히지 않고 줄이 끝남
            return False, token.start() if token else stop, []
        word, pos = token.group(), token.end()
        if inside and word == lang.opener:
            opened.append(closer)
            stop = min(len(content), pos + EXPRESSION_MAX) if len(opened) == 2 else stop
        elif inside:
            if word[0] == opened[-1][0]:
                opened.pop()
        elif word[0] == "/":
            comments.append(token.span())
        elif word == closer:
            opened.pop()
            stop = len(content) if len(opened) == 1 else stop
        elif word == lang.opener[-1]:
            opened.append(closer)
        elif word in lang.text:
            opened.append(word)
    return True, pos, comments


def _literals(rx: re.Pattern, content: str, rel: str) -> Iterator[tuple[re.Match, int, list[tuple[int, int]]]]:
    """rx(문자열 리터럴·주석)의 일치를 (일치, 실제 끝, 식 안의 주석)으로 돌려준다. 식을 넣은 문자열은 짝을 세어 끝을 찾고, 짝이 맞지 않으면
    rx 가 읽은 대로 둔다. 짝이 맞지 않은 구간은 다시 세지 않으므로 시간은 크기에 비례한다."""
    lang = _TEMPLATES.get(rel.rpartition(".")[2])
    if lang is not None and lang.opener in content:
        rx = lang.starts(rx)
    pos = unread = 0
    while (m := rx.search(content, pos)) is not None:
        comments: list[tuple[int, int]] = []
        pos = m.end()
        open_only = m.end() == m.start() + 1                      # 이 줄에서 닫히지 않은 따옴표
        if lang is not None and m.start() >= unread and content[m.start()] in lang.quotes and (open_only or lang.opener in m.group(0)):
            closed, end, inner = _template_end(content, m.start(), lang)
            if closed:
                pos, comments, open_only = end, inner, False
            else:
                unread = end
        if not open_only:
            yield m, pos, comments


def blank_comments(content: str, rel: str) -> str:
    """주석을 같은 길이의 공백으로 바꾼다 (줄 번호와 열 위치 유지). 문자열 리터럴 안의 // 와 /* 는 주석이 아니다.
    Kotlin·Groovy·Dart 의 ${…} 와 Swift 의 \\(…) 안에 다시 쓴 문자열까지 한 리터럴로 읽고, 그 식 안의 주석은 비운다."""
    rx = next((rule for exts, rule in _COMMENT_RULES if rel.endswith(exts)), None)
    if rx is None:
        return content
    out: list[str] = []
    at = 0
    for m, _, inner in _literals(rx, content, rel):
        for start, end in [m.span(1)] if m.group(1) else inner:
            out += (content[at:start], _blank(content[start:end]))
            at = end
    return "".join(out) + content[at:]


def _blank(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


# JS·TS 의 주석(그룹 1). 연산자·여는 괄호 뒤의 / 는 나눗셈이 아니라 정규식 리터럴의 시작이고, 리터럴 밖의 \/ 는 주석의 시작이 아니다
_SCRIPT_COMMENTS_RX = re.compile(_LITERALS + r"|`(?:\\.|[^`\\])*`|(?:[(,=:\[!&|?{;]|\breturn\b)\s*/(?![/*])(?:\\.|[^/\\\n])*/|\\." + _CODE_COMMENTS)
# 주석이 앱에 들어가지 않는 언어. 설정(.properties, .yml 등)·HTML 은 원문 그대로 들어가 주석도 노출되므로 넣지 않는다
_COMPILED_EXTS = (".java", ".kt", ".kts", ".gradle", ".swift", ".m", ".mm", ".h", ".c", ".cc", ".cpp", ".hpp", ".smali", ".xml", ".dart")
_BUNDLED_EXTS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")
_VERBATIM_DIRS = frozenset({"assets", "raw", "www", "public"})   # 앱에 원문 그대로 들어가는 파일의 위치
_COMMENT_ROWS_RX = re.compile(r"^[ \t]*//[^\n]*", re.MULTILINE)
# 줄 전체가 // 주석인 줄, 또는 줄 처음에서 시작하는 /* 블록(그룹 1). 줄 처음의 /* 는 정규식 리터럴이 될 수 없다 (/ 뒤의 * 는 반복할 대상이 없다)
_COMMENT_BLOCKS_RX = re.compile(r"^[ \t]*(?://[^\n]*|(/\*[\s\S]*?(?:\*/|\Z)))", re.MULTILINE)


def blank_dead_code(content: str, rel: str, shipped: bool = False) -> str:
    """주석 처리된 코드를 같은 길이의 공백으로 바꾼다. 디컴파일러가 복원하지 못한 메서드의 명령을 주석으로 남긴 파일은 바꾸지 않는다.
    shipped 이면 원문 그대로 앱에 들어가는 파일(에셋 등)도 바꾸지 않는다: 주석도 배포되므로 값의 노출이 점검 대상인 행에서는 근거가 된다.
    JS·TS 는 정규식 리터럴 때문에 따옴표의 짝을 확신할 수 없으므로 줄 처음에서 시작하는 주석만 지운다 (_blank_script_rows)."""
    if (shipped and _VERBATIM_DIRS.intersection(rel.split("/")[:-1])) or code_scope.has_instruction_dump(content):
        return content
    if rel.endswith(_BUNDLED_EXTS):
        return _blank_script_rows(content)
    return blank_comments(content, rel) if rel.endswith(_COMPILED_EXTS) else content


def _blank_script_rows(content: str) -> str:
    """JS·TS 에서 줄 처음에 시작하는 // 줄과 /* 블록을 같은 길이의 공백으로 바꾼다. 블록의 끝까지만 지우므로 같은 줄에 이어지는 코드는 남는다.
    템플릿 문자열·줄을 이은 문자열·JSX 본문 안의 /* 는 주석이 아니어서 뒤의 코드까지 지울 수 있으므로, 닫히지 않은 블록, 앞에 백틱이 있고
    블록에도 백틱이나 ${ 가 있는 블록, 앞 줄이 \\ 나 > 로 끝나거나 닫는 태그가 뒤따르는 블록은 지우지 않는다."""
    first_tick = content.find("`")

    def blank(m: re.Match) -> str:
        block = m.group(1)
        if block:
            before = content[max(0, m.start() - 400):m.start()].rstrip()
            after = content[m.end():m.end() + 400].lstrip()
            if len(block) < 4 or not block.endswith("*/") or before.endswith(("\\", ">")) or after.startswith("</") or (
                    0 <= first_tick < m.start() and ("`" in block or "${" in block)):
                return _blank_comment_rows(m.group(0))
        return re.sub(r"[^\n]", " ", m.group(0))
    return _COMMENT_BLOCKS_RX.sub(blank, content)


def _blank_comment_rows(content: str) -> str:
    return _COMMENT_ROWS_RX.sub(lambda m: " " * len(m.group(0)), content)


def _usage_text(content: str, rel: str) -> str:
    """usage_patterns·review_patterns 를 찾을 본문. 주석을 비우되 디컴파일러가 명령을 주석으로 남긴 파일은 그대로 두고, JS·TS 는 정규식 리터럴의
    // 를 주석으로 잘못 읽으면 한 줄로 묶인 번들의 나머지 코드가 사라지므로 줄 전체가 // 주석인 줄만 비운다."""
    if code_scope.has_instruction_dump(content):
        return content
    return _blank_comment_rows(content) if rel.endswith(code_scope.SCRIPT_EXTS) else blank_comments(content, rel)


def _blank_script_comments(content: str) -> str:
    """JS·TS 의 주석을 정규식 리터럴까지 구분하여 같은 길이의 공백으로 바꾼다."""
    return _SCRIPT_COMMENTS_RX.sub(lambda m: re.sub(r"[^\n]", " ", m.group(1)) if m.group(1) else m.group(0), content)


def _safe_text(content: str, rel: str) -> str:
    """safe 를 확인할 본문. 주석에 적힌 안전한 형태가 실제 호출을 가리지 않도록 JS·TS 도 주석을 비운다."""
    if not rel.endswith(code_scope.SCRIPT_EXTS) or code_scope.has_instruction_dump(content):
        return _usage_text(content, rel)
    return _blank_script_comments(content)


# 문자열은 다음 @Metadata( 앞에서 멈춘다: 닫히지 않은 선언이 이어지면 파일 길이의 제곱에 비례해 느려진다
_DECLARATIONS_RX = re.compile(r'^[ \t]*import\s[^\n]*|@(?:kotlin\.)?Metadata\((?:"(?:\\.|[^"\\\nM]|M(?!(?:(?<=@M)|(?<=@kotlin\.M))etadata\())*"|[^()"])*\)', re.MULTILINE)


def blank_declarations(content: str, rel: str) -> str:
    """Java·Kotlin 의 import 문과 Kotlin 컴파일러가 남긴 @Metadata 를 같은 길이의 공백으로 바꾼다. 이름만 적힌 선언이며 구현이 아니다."""
    if not rel.endswith((".java", ".kt")):
        return content
    return _DECLARATIONS_RX.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), content)


def only_declarations(content: str, rel: str) -> str:
    """blank_declarations 가 지우는 부분만 남기고 나머지를 비운 본문 (줄 번호 유지). 그런 선언이 없으면 빈 문자열."""
    out, at = [], 0
    for m in _DECLARATIONS_RX.finditer(content) if rel.endswith((".java", ".kt")) else ():
        out += ["\n" * content.count("\n", at, m.start()), m.group(0)]
        at = m.end()
    return "".join(out)


def _matches(rx: re.Pattern, text: str) -> Iterator[tuple[re.Match, int, int]]:
    """(일치, 위치의 시작, 끝). 이름 붙은 그룹 use 가 있으면 위치는 그 그룹이고, 문맥을 함께 쓰는 호출이 빠지지 않도록 겹치는 일치까지 찾는다."""
    if "use" not in rx.groupindex:
        for m in rx.finditer(text):
            yield m, *m.span()
        return
    pos = 0
    while (m := rx.search(text, pos)) is not None:
        yield m, *m.span("use" if m.start("use") >= 0 else 0)
        pos = m.start() + 1


def _scan_whole(content: str, rel: str, patterns: list[tuple[re.Pattern, str]], seen: dict[int, str],
                hits: list[str], counts: dict[str, int], max_hits: int, doubt: Callable[[re.Match, int, str], bool] | None = None,
                heads: set[int] | None = None, where: _Where | None = None) -> None:
    """multiline 원소를 파일 전체에서 찾는다. 위치는 일치(그룹 use 가 있으면 그 그룹)가 시작한 줄이며, 이미 집계한 줄은 다시 세지 않는다.
    그 부분이 한 줄 안에 있으면 증적은 줄 단위 원소와 같이 그 줄이고(호출 대상과 값이 잘리지 않는다), 여러 줄이면 일치한 부분이다.
    doubt 가 참인 일치는 세지 않는다 (대상의 출처 때문에 약점으로 단정할 수 없는 호출). heads 에는 센 일치가 시작한 줄을 담는다.
    where 는 원소에 적은 조건에 맞는 자리만 남기고, 그 자리의 증적에 덧붙일 글을 준다."""
    breaks: list[int] | None = None                              # 줄바꿈의 위치 (일치가 있을 때 한 번 구한다)
    for rx, desc in patterns:
        found: list[int] = []
        matches: Iterable[tuple[re.Match, int, int]] = _matches(rx, content)
        places: dict[int, str] | None = None
        if where is not None and rx.pattern in where.rules:
            matches = list(matches)
            places = where.places(rx.pattern, content, rel, {start for _, start, _ in matches})
        for m, start, end in matches:
            if places is not None and start not in places:
                continue
            if breaks is None:
                breaks = [b.start() for b in re.finditer("\n", content)]
            lineno = bisect.bisect_left(breaks, start) + 1
            if lineno in seen:
                continue
            line = f"[{desc}] {rel}:{lineno}: {_shown(content, start, end)}{places[start] if places else ''}"
            if doubt is not None and doubt(m, lineno, line):
                continue
            seen[lineno] = line
            found.append(lineno)
            if heads is not None:
                heads.add(bisect.bisect_left(breaks, m.start()) + 1)
        if found:
            counts[desc] = counts.get(desc, 0) + len(found)
            hits += [seen[n] for n in sorted(found)[:max(0, max_hits - len(hits))]]      # 뒤 매개변수를 쓰는 호출이 앞줄에 있을 수 있다


def _shown(content: str, start: int, end: int) -> str:
    """증적에 적을 본문: 구간이 한 줄 안이면 그 줄, 여러 줄이면 그 구간. 200자를 넘으면 구간의 끝부분도 함께 적는다."""
    begin, stop = content.rfind("\n", 0, start) + 1, content.find("\n", start)
    stop = len(content) if stop < 0 else stop
    matched = content[start:end].rstrip()
    if start + len(matched) <= stop:
        return _excerpt(content[begin:stop], start - begin, start + len(matched) - begin)
    matched = " ".join(matched.split())
    return matched[:200] + _tail(matched, 200)


def _scan_content(content: str, rel: str, compiled: list[tuple[re.Pattern, str]], combined: re.Pattern | None,
                  hits: list[str], counts: dict[str, int], max_hits: int, seen: dict[int, str] | None = None) -> None:
    def record(line: str, lineno: int, desc: str, m: re.Match[str]) -> None:
        if seen is not None and lineno in seen:                  # 세지 않기로 한 줄 (_spared)
            return
        counts[desc] = counts.get(desc, 0) + 1
        if seen is None and len(hits) >= max_hits:
            return
        # 증적 형식은 ios.binary_strings 와 같은 "[설명] <위치>: <발췌>" (허용 화살표는 판정 문구의 → 뿐)
        hit = f"[{desc}] {rel}:{lineno}: {_excerpt(line, m.start())}"
        if seen is not None:
            seen[lineno] = hit
        if len(hits) < max_hits:
            hits.append(hit)

    if combined is None:
        for lineno, line in enumerate(content.split("\n"), 1):
            if len(line) > LONG_LINE:
                if long_hit := _search_long_line(line, compiled, None):
                    record(line, lineno, *long_hit)
                continue
            for rx, desc in compiled:
                if found := rx.search(line):
                    record(line, lineno, desc, found)
                    break
        return
    done = 0
    for start, end in _long_lines(content):
        _scan_lines(content, done, start - 1, compiled, combined, record)
        line = content[start:end]
        if long_hit := _search_long_line(line, compiled, combined):
            record(line, content.count("\n", 0, start) + 1, *long_hit)
        done = end + 1
    _scan_lines(content, done, len(content), compiled, combined, record)


def _scan_lines(content: str, begin: int, stop: int, compiled: list[tuple[re.Pattern, str]], combined: re.Pattern,
                record: Callable[[str, int, str, re.Match[str]], None]) -> None:
    """content[begin:stop] 의 일치 줄을 기록한다 (begin 은 줄의 시작, stop 은 줄 끝 또는 문서 끝 위치).
    합친 정규식은 SCAN_CHUNK 단위의 줄 묶음에 적용한다: 'a[^)]*b' 형태의 패턴은 줄을 넘어 찾으므로 파일 전체에 적용하면 크기의 제곱에 비례해 느려진다."""
    scanned_until = begin
    lineno, at = 1, 0                                            # 일치마다 처음부터 세지 않고 이어서 센다
    while begin <= stop:
        limit = content.find("\n", min(stop, begin + SCAN_CHUNK), stop)
        limit = stop if limit < 0 else limit
        for m in combined.finditer(content, begin, min(stop, limit + SCAN_AHEAD)):
            if m.start() > limit:
                break
            pos = max(m.start(), scanned_until)
            end = max(m.end(), m.start() + 1)
            while pos < end and pos <= stop:
                line_start = content.rfind("\n", 0, pos) + 1
                line_end = content.find("\n", pos)
                if line_end < 0:
                    line_end = len(content)
                line = content[line_start:line_end]
                for rx, desc in compiled:
                    if found := rx.search(line):
                        lineno, at = lineno + content.count("\n", at, line_start), line_start
                        record(line, lineno, desc, found)
                        break
                scanned_until = line_end + 1
                pos = scanned_until
        begin = limit + 1


_LITERALS_RX = re.compile(_LITERALS + _ESCAPED)


def _bare_code(content: str, rel: str) -> str:
    """주석과 문자열 리터럴의 내용을 같은 길이의 공백으로 바꾼 본문 (따옴표와 줄 번호는 유지)."""
    text = _usage_text(content, rel)
    out: list[str] = []
    at = 0
    for m, end, _ in _literals(_LITERALS_RX, text, rel):
        if text[m.start()] == "\\":                             # 리터럴 밖의 역슬래시 짝
            continue
        out += (text[at:m.start() + 1], _blank(text[m.start() + 1:end - 1]))
        at = end - 1
    return "".join(out) + text[at:]


# --- 조건에 맞는 자리만 세는 원소 (patterns 원소의 where) --------------------------------------------------

_CIPHER_RX = re.compile(r"\bCipher\s{0,60}\.\s{0,60}getInstance\s{0,20}\(")
_PACKAGE_RX = re.compile(r"^[ \t]*package\s+([\w.]+)", re.MULTILINE)


def _line_numbers(content: str) -> Callable[[int], int]:
    """위치를 줄 번호로 바꾸는 함수. 위치마다 처음부터 세지 않도록 줄바꿈의 위치를 한 번 구해 둔다."""
    breaks = [m.start() for m in re.finditer("\n", content)]
    return lambda at: bisect.bisect_left(breaks, at) + 1


MAX_PARENTS = 50                       # 클래스 하나에서 따라가는 상위 클래스의 수


class _Reached(NamedTuple):
    """다른 파일의 Cipher.getInstance 호출."""

    place: tuple[str, int]             # 파일과 줄 번호
    use: int                           # 그 객체에 넣는 입력의 모양 (Tracer.block_use)


class _Where:
    """where 를 적은 원소의 일치에서 조건에 맞는 자리만 남긴다. rules 는 정규식 → WHERE 의 이름, owned 는 라이브러리가 아닌 파일에서 참이다."""

    def __init__(self, root: str, rels: list[str], rules: dict[str, str], stats: WalkStats, unshipped: Callable[[str], bool],
                 owned: Callable[[str], bool]) -> None:
        self.rules = rules
        self._root, self._rels, self._stats, self._unshipped, self._owned = root, rels, stats, unshipped, owned
        self._supers: dict[str, list[str]] = {}                   # 클래스의 전체 이름 → 바로 위의 클래스들 (_declared_parents)
        self._owners: dict[tuple[str, str], set[str]] = {}        # (파일, 이름) → 그 이름의 필드를 선언한 클래스들
        self._readers: dict[str, value_origin.Tracer] = {}
        self._full: dict[tuple[str, str, str], list[str]] = {}    # (파일, 감싼 클래스, 적은 이름) → 가리킬 수 있는 전체 이름들 (_names_of)

    def places(self, pattern: str, content: str, rel: str, starts: set[int]) -> dict[int, str]:
        """starts 가운데 남기는 자리 → 증적 줄에 덧붙일 글."""
        return WHERE[self.rules[pattern]](self, content, rel, starts) if starts else {}

    def _in_code(self, content: str, rel: str, starts: set[int]) -> dict[int, str]:
        """문자열과 주석 밖의 자리."""
        code = _bare_code(content, rel)
        return {start: "" for start in starts if code[start] == content[start]}

    def _cipher_names(self, content: str, rel: str, starts: set[int]) -> dict[int, str]:
        """Cipher.getInstance 의 첫 인자에 닿는 문자열 상수. 다른 파일의 호출은 상수의 이름(Const.T, 물려받은 T)과, 받은 인자를 그 호출에 넘기는
        메서드(Aes.enc("DES", d))로 잇는다."""
        if not rel.endswith((".java", ".kt")):
            return {}
        out: dict[int, str] = {}
        tracer, line_at = _tracer(content, rel), _line_numbers(content)
        for start, calls in tracer.passed_texts(_CIPHER_RX, starts).items():
            out[start] = self._linked((rel, line_at(start)), [(rel, line_at(at)) for at in calls])
        found: dict[int, _Reached] = {}
        package = _PACKAGE_RX.search(content)
        wanted = starts - out.keys()
        for start in wanted:
            if content[max(0, start - 200):start].rstrip()[-1:] == "=" and (name := tracer.constant_name(start)):
                if call := self._called_elsewhere[0].get(f"{package.group(1)}.{name}" if package else name):
                    found[start] = call
        helpers = self._called_elsewhere[1]
        for written, opened in tracer.calls_of({full.rpartition(".")[2] for full in helpers}) if wanted - found.keys() else ():
            for full in self._names_of(written, opened, tracer, content, rel):
                for index, count, call in helpers.get(full, ()):
                    found.update(dict.fromkeys(tracer.given_texts(opened, index, count, wanted), call))
        for start, call in found.items():
            if call.use == value_origin.MORE or not _BLOCK_CIPHER_RX.match(content, start):          # 부르는 쪽이 한 블록씩 넣는 AES 는 _block_uses 와 같이 세지 않는다
                out[start] = self._linked((rel, line_at(start)), [call.place])
        return out

    def _linked(self, at: tuple[str, int], calls: list[tuple[str, int]]) -> str:
        """센 자리(파일, 줄 번호)와 그 값에 닿는 호출의 자리를 적어 두고, 증적에 덧붙일 호출 위치를 돌려준다."""
        self._stats.traced_lines.update((at, *calls))
        others = [f"{file}:{line}" for file, line in dict.fromkeys(calls) if (file, line) != at]
        return f" (호출 위치: {', '.join(others[:3])})" if others else ""

    @functools.cached_property
    def _called_elsewhere(self) -> tuple[dict[str, _Reached], dict[str, list[tuple[int, int, _Reached]]]]:
        """Cipher.getInstance 에 닿는 다른 파일의 (이름 → 그 호출, 인자를 그 호출에 넘기는 메서드 → (인자의 순서, 인자의 수, 그 호출)들).
        이름은 import, 패키지, 상위 클래스로 풀어 적는다."""
        names: dict[str, _Reached] = {}
        helpers: dict[str, list[tuple[int, int, _Reached]]] = {}
        for rel in self._rels:
            content = "" if not rel.endswith((".java", ".kt")) or self._unshipped(rel) else read_text_cached(os.path.join(self._root, rel)) or ""
            if not _CIPHER_RX.search(content):
                continue
            tracer, line_at = _tracer(content, rel), _line_numbers(content)

            def reached(calls: list[int]) -> _Reached:
                return _Reached((rel, line_at(calls[0])), max(map(tracer.block_use, calls)))

            for name, at, calls in tracer.foreign_names(_CIPHER_RX):
                for full in self._names_of(name, at, tracer, content, rel):
                    names.setdefault(full, reached(calls))
            package = _PACKAGE_RX.search(content)
            for name, index, count, calls in tracer.text_parameters(_CIPHER_RX):
                helpers.setdefault(f"{package.group(1)}.{name}" if package else name, []).append((index, count, reached(calls)))
        return names, helpers

    def _names_of(self, written: str, at: int, tracer: value_origin.Tracer, content: str, rel: str) -> list[str]:
        """파일의 at 에 적은 이름(T, Const.T)이 가리킬 수 있는 전체 이름들. 클래스를 적지 않은 이름은 감싼 클래스의 것일 수 있고, 클래스의 것은 상위 클래스의 것일 수 있다."""
        scopes = tracer.class_names(at) if "." not in written else []
        key = rel, scopes[0] if scopes else "", written
        if key not in self._full:
            found: list[str] = []
            for name in (*(f"{scope}.{written}" for scope in scopes), written):          # 안쪽 클래스가 물려받은 이름이 바깥 클래스의 이름보다 먼저이다
                known = len(found)
                owners = [self._heirs(*full.rpartition(".")[::2]) for full in _full_names(name, content)]
                found += [full for names, _declared in owners for full in names]
                if any(declared for _names, declared in owners) and len(found) > known:
                    break
            self._full[key] = found
        return self._full[key]

    def _heirs(self, owner: str, member: str) -> tuple[list[str], bool]:
        """owner 의 member 가 가리킬 수 있는 전체 이름들과, 그 이름의 필드를 선언한 클래스를 찾았는지. 가까운 클래스가 선언했으면 그 위의 같은 이름은 가려진다."""
        line, declared = [owner], False
        for each in line:
            if self._declares(each, member):
                declared = True
                continue
            if each not in self._supers:
                self._supers[each] = self._declared_parents(each)
            line += [parent for parent in self._supers[each] if parent not in line][:max(0, MAX_PARENTS - len(line))]
        return [f"{each}.{member}" if each else member for each in line], declared

    def _declares(self, name: str, member: str) -> bool:
        if not (outer := self._outermost(name)):
            return False
        content = read_text_cached(os.path.join(self._root, rel := self._classes[outer])) or ""
        if member not in content:
            return False
        if (rel, member) not in self._owners:
            tracer = self._readers.get(rel) or self._readers.setdefault(rel, _tracer(content, rel))
            self._owners[rel, member] = {re.sub(r"\.(?:Companion|INSTANCE)\b", "", owner) for owner in tracer.field_owners(member)}
        return outer.rpartition(".")[2] + name[len(outer):] in self._owners[rel, member]

    def _outermost(self, name: str) -> str:
        """클래스를 담은 파일의 클래스 이름. 앱의 파일에 없으면 빈 문자열."""
        while name and name not in self._classes:
            name = name.rpartition(".")[0]
        return name

    @functools.cached_property
    def _classes(self) -> dict[str, str]:
        """클래스의 전체 이름 → 그 이름의 파일."""
        return {code_scope.class_path(rel).replace("/", "."): rel for rel in self._rels if rel.endswith((".java", ".kt"))}

    def _declared_parents(self, name: str) -> list[str]:
        """클래스가 바로 물려받는 클래스와 인터페이스의 전체 이름들. 이름이 파일의 이름과 같은 클래스와 그 안의 클래스만 따라간다."""
        if not (outer := self._outermost(name)):
            return []
        content = read_text_cached(os.path.join(self._root, rel := self._classes[outer])) or ""
        header = re.search(rf"\b(?:class|interface|object|enum)\s+{re.escape(name.rpartition('.')[2])}\b([^{{;]*)", _bare_code(content, rel))
        text = header.group(1) if header else ""
        while (plain := re.sub(r"<[^<>]*>|\([^()]*\)", " ", text)) != text:         # 형식 인자와 생성자의 인자
            text = plain
        text = re.split(r"\b(?:fun|val|var|class|object|interface|where)\b", text)[0]
        return [full for parent in re.findall(r"(?:\bextends\b|\bimplements\b|[:,])\s*([\w.]+)", text) for full in _full_names(parent, content)]

    def _stored_keys(self, content: str, rel: str, starts: set[int]) -> dict[int, str]:
        """설정(SharedPreferences)에 암호 키의 바이트를 넣는 putString."""
        if not rel.endswith((".java", ".kt")) or "ncoded" not in content:
            return {}
        tracer = _tracer(content, rel, value_origin.EDITOR)
        line_at = _line_numbers(content)
        return {start: self._linked((rel, line_at(start)), []) for start in starts if tracer.stores_key(content.index("(", start))}

    def _joined_keys(self, content: str, rel: str, starts: set[int]) -> dict[int, str]:
        """본문을 상수로 따로 적어 이어 붙이는 PEM 개인키의 머리글. 라이브러리 코드의 키는 앱의 키인지 알 수 없으므로 남기지 않는다."""
        out: dict[int, str] = {}
        line_at = _line_numbers(content)
        for start, (at, body) in (joined_keys(content, rel) if self._owned(rel) else {}).items():
            if start in starts:
                self._linked((rel, line_at(start)), [(rel, line_at(at))])
                out[start] = f" (이어 붙인 본문 {rel}:{line_at(at)}: {body[:60]})"
        return out


WHERE = {"code": _Where._in_code, "cipher_name": _Where._cipher_names, "stored_key": _Where._stored_keys, "joined_key": _Where._joined_keys}

_KEY_HEAD_RX = re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----")
_KEY_BREAKS = r"(?:\\[nr]|\\u000[aAdD]|\s)*"
_KEY_BREAKS_RX = re.compile(_KEY_BREAKS)
_KEY_BODY_RX = re.compile(rf'"{{1,3}}{_KEY_BREAKS}(?P<body>[A-Za-z0-9+/=]{{16,}})(?=[\\"\s]|-----END)')
_ONE_TEXT_RX = re.compile(r'"{1,3}[^"]*"{0,3}')                  # 내용을 비운 본문의 문자열 하나
_BREAK_TEXT_RX = re.compile(rf"([\"']){_KEY_BREAKS}\1|System\.lineSeparator\(\)")
MAX_KEY_HEADS = 200                    # 파일 하나에서 본문을 찾아보는 머리글의 수


def joined_keys(content: str, rel: str) -> dict[int, tuple[int, str]]:
    """Java·Kotlin 의 PEM 개인키 머리글의 위치 → 바로 뒤에 이어 붙이는 문자열 상수에 적힌 본문의 (위치, 글).
    "머리글\\n" + KEY, append(머리글) 다음의 append(KEY), "머리글\\n$KEY", 머리글도 상수인 HEAD + KEY 를 같은 파일 안에서 따라간다.
    다른 파일의 상수, 메서드의 인자, 계산한 값을 이어 붙이는 코드는 본문을 알 수 없으므로 넣지 않는다."""
    heads = list(itertools.islice(_KEY_HEAD_RX.finditer(content), MAX_KEY_HEADS)) if rel.endswith((".java", ".kt")) else []
    if not heads:
        return {}
    tracer = _tracer(content, rel)
    ends = {head.start(): _KEY_BREAKS_RX.match(content, head.end()).end() for head in heads}                 # 머리글과 줄바꿈의 뒤
    inserted = {start: m.span() for start, end in ends.items() if tracer.kotlin and (m := _TEMPLATE_RX.match(content, end))}
    if inserted:
        tracer = typed_values.Reader(_with_templates(tracer.code, content, list(inserted.values())), True)

    def body(start: int, end: int) -> bool:
        return _ONE_TEXT_RX.fullmatch(tracer.code, start, end) is not None and _KEY_BODY_RX.match(content, start) is not None

    def line_break(start: int, end: int) -> bool:
        return _BREAK_TEXT_RX.fullmatch(content, start, end) is not None

    def after(head: int) -> Iterator[tuple[int, int] | None]:
        if head in inserted:
            yield _inside_template(content, *inserted[head])
        elif quotes := re.compile(r'"{1,3}').match(content, ends[head]):
            yield tracer.joined(quotes.end(), line_break)
            if content[head - 1] == '"':                          # 머리글도 상수인 HEAD + KEY
                yield from (tracer.joined(end, line_break) for end in tracer.constant_uses(head - 1))

    out: dict[int, tuple[int, str]] = {}
    for head in ends:
        found = next((min(places) for span in after(head) if span and (places := tracer.reached(*span, value_origin.Goal(body)))), None)
        if found is not None:
            out[head] = found, _KEY_BODY_RX.match(content, found)["body"]
    return out


@functools.lru_cache(maxsize=2)
def _imports(content: str) -> tuple[dict[str, list[str]], list[str]]:
    """파일의 (import 한 이름 → 패키지까지 적은 이름들, 자기 패키지와 .* 로 import 한 패키지들)."""
    imported: dict[str, list[str]] = {}
    for m in re.finditer(r"^[ \t]*import\s+(?:static\s+)?([\w.]+\.([\w$]+))\s*(?:;|$)", content, re.MULTILINE):
        imported.setdefault(m[2], []).append(m[1])
    return imported, _PACKAGE_RX.findall(content)[:1] + re.findall(r"^[ \t]*import\s+(?:static\s+)?([\w.]+)\.\*", content, re.MULTILINE)


def _full_names(name: str, content: str) -> list[str]:
    """파일에 적은 이름(Const.T)이 가리킬 수 있는, 패키지까지 적은 이름들."""
    first, dot, rest = name.partition(".")
    imported, packages = _imports(content)
    heads = imported.get(first) or [first, *(f"{package}.{first}" for package in packages)]
    return [re.sub(r"\.(?:Companion|INSTANCE)\b", "", head + dot + rest) for head in heads]


class _Doubts:
    """origin 을 적은 원소의 일치에서 약점으로 단정할 수 없는 것을 stats.doubts 로 옮긴다. 대상(call 이 없으면 파일)이
    - 이 파일에서 weak 로 만들어지면 일치를 그대로 센다.
    - guarded 로 만들어지면 세지 않는다.
    - 어디서 왔는지 이 파일에 없으면(의존성 주입, 제공 클래스) 앱 코드에 guarded 가 있을 때만 세지 않는다."""

    def __init__(self, root: str, rels: list[str], owned: Callable[[str], bool], stats: WalkStats, unshipped: Callable[[str], bool]) -> None:
        self._root, self._rels, self._owned, self._stats = root, rels, owned, stats
        self._unshipped = unshipped
        self._made: dict[value_origin.Origin, bool] = {}

    def judge(self, content: str, rel: str, origins: dict[str, value_origin.Origin]) -> Callable[[re.Match, int, str], bool] | None:
        traced = rel.endswith((".java", ".kt"))                   # 호출 대상은 Java·Kotlin 에서만 따라간다
        origins = {rx: o for rx, o in origins.items() if traced or o.call is None}
        if not origins:
            return None
        code = _bare_code(content, rel) if traced else ""
        tracers: dict[value_origin.Origin, value_origin.Tracer] = {}
        whole = {o: o.judge(code) for o in origins.values() if o.call is None}
        noted: set[int] = set()

        def made_at(origin: value_origin.Origin, start: int, end: int) -> str:
            """일치 [start, end) 의 대상이 만들어진 곳."""
            if origin.call is None:
                return whole[origin]
            calls = [c.start() for c in origin.call.finditer(code, start, end)]
            if origin not in tracers:
                tracers[origin] = value_origin.Tracer(code, rel.endswith(".kt"), origin)
            return tracers[origin].trace(calls[-1]) if calls else value_origin.UNSEEN

        def is_weak(origin: value_origin.Origin, made: str) -> bool:
            return made == value_origin.WEAK or made == value_origin.UNSEEN and not self._made_in_app(origin)

        def rest(m: re.Match, origin: value_origin.Origin) -> Iterator[str]:
            """줄 단위로 세므로 같은 줄의 뒤 호출은 따로 일치하지 않는다: 앞 호출을 비운 줄에서 다시 찾은 일치의 대상 (한 줄에 쓴 if/else)."""
            begin, end = content.rfind("\n", 0, m.start()) + 1, content.find("\n", m.start())
            end = len(content) if end < 0 else end
            at = m.end()
            while origin.call and at < end <= begin + LONG_LINE and origin.call.search(code, at, end):
                if (found := m.re.search(" " * (at - begin) + content[at:end])) is None or begin + found.end() <= at:
                    return
                at = begin + found.end()
                yield made_at(origin, begin + found.start(), at)

        def doubt(m: re.Match, lineno: int, line: str) -> bool:
            if (origin := origins.get(m.re.pattern)) is None:
                return False
            made = made_at(origin, *m.span())
            if is_weak(origin, made) or any(is_weak(origin, other) for other in itertools.islice(rest(m, origin), 20)):
                return False
            if lineno not in noted:
                noted.add(lineno)
                self._stats.doubts.append((rel, f"대상이 {origin.desc}" if made else f"대상의 출처 미확인, 앱에 {origin.desc} 사용", line))
            return True
        return doubt

    def _made_in_app(self, origin: value_origin.Origin) -> bool:
        """앱 코드에 보호된 대상을 만드는 곳이 있는지 (처음 물을 때 한 번 찾는다)."""
        if origin not in self._made:
            self._made[origin] = False
            for rel in self._rels:
                if not rel.endswith((".java", ".kt", ".smali")) or self._unshipped(rel) or not self._owned(rel):
                    continue
                content = read_text_cached(os.path.join(self._root, rel)) or ""
                if origin.guarded.search(content) and (m := origin.guarded.search(code := _bare_code(content, rel))):
                    line = code.count("\n", 0, m.start()) + 1
                    self._stats.guarded_at[origin.desc] = f"{origin.desc} 사용 위치: {rel}:{line}: {_shown(content, *m.span())}"
                    self._made[origin] = True
                    break
        return self._made[origin]


# --- 이름은 민감하지만 값이 해롭지 않은 일치 (params 의 harmless) ---------------------------------------

_DEBUG_FLAG_RX = re.compile(r"(?:\w{1,80}\s?\.\s?){0,8}\bBuildConfig\s?\.\s?DEBUG\b")
_OFF_FLAG_RX = re.compile(r"\b(?:(?:static\s{1,9}final|final\s{1,9}static)\s{1,9}boolean|const\s{1,9}val)\s{1,9}(\w{1,80})\s{0,9}(?::\s{0,9}Boolean\s{0,9})?=\s{0,9}false\b")
_BELOW_SDK_RX = re.compile(r"(?:\w{1,80}\s?\.\s?){0,4}\bSDK_INT\s{0,5}<=?\s{0,5}(?P<n>\d{1,3})|(?P<m>\d{1,3})\s{0,5}>=?\s{0,5}(?:\w{1,80}\s?\.\s?){0,4}\bSDK_INT")
_NAMED_RX = re.compile(r"(?P<key>[\"'][\w.\-]{1,120}[\"'])|\w+")
_CONSTANT_RX = re.compile(r"(?<![\w$])[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+(?![\w$(])")
_GIVEN_RX = re.compile(r"(?<![\w$])(?P<name>[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\s{0,10}(?::[^=\n]{1,60})?=(?!=)\s{0,10}@?(?:\"(?P<text>[^\"\n]{0,300})\")?")
_FIXED_RX = re.compile(r"\b(?:final|const|val|let)\b")
_VARIABLE_RX = re.compile(r"(?<![\w$])(?P<owner>(?:[\w$]{1,80}(?:\(\s{0,5}\))?[?!]{0,2}\.){0,6})(?P<name>[A-Za-z_$][\w$]*)(?![\w$]|\s{0,5}\()")
_MEMBER_RX = re.compile(r"\s{0,20}[?!]{0,2}\.\s{0,20}(?!toString\(\s{0,5}\))\w")
_SCREEN_TEXT_RX = re.compile(r"\.\s{0,5}(?:getText\(\s{0,5}\)|text\b(?!\s{0,5}\())")
_OWNER_RX = re.compile(r"(\w{1,60})(?:\(\s{0,5}\))?\s{0,5}[?!]{0,2}\.\s{0,5}\Z")      # 이름 앞의 대상: session., getSession().
_VALUE_OF_KEY_RX = re.compile(r"\s{0,200}(?:,|\)\s{0,20}\]\s{0,20}=(?!=))")          # putString("이름", 값), prefs[stringPreferencesKey("이름")] = 값
_VALUE_WORD_RX = re.compile(r"[();\n]|[A-Za-z_]\w*")
# 값의 일부를 자르는 호출. 자르는 자리를 숫자로 적은 것만 본다. "$token.take(4)" 는 값 전체를 적은 문자열이므로 $ 뒤의 이름은 아니다
_CUT_RX = re.compile(
    r"(?<![\w$.])(?P<of>[A-Za-z_]\w{0,80}(?:\(\))?(?:[?!]{0,2}\.[A-Za-z_]\w{0,80}(?:\(\))?){0,6}?)[?!]{0,2}\.\s?"
    r"(?:(?:substring|subSequence|slice)\(\s?(?P<a>\d{1,4})\s?,\s?(?P<b>\d{1,4})\s?\)|substr\(\s?\d{1,4}\s?,\s?(?P<size>\d{1,4})\s?\)"
    r"|(?:take|takeLast|prefix|suffix)\(\s?(?P<first>\d{1,4})\s?\)|substring\(\s?(?P=of)[?!]{0,2}\.length(?:\(\))?\s?-\s?(?P<last>\d{1,4})\s?\))")
CUT_LONG, CUT_PASSWORD, CUT_SHORT = 8, 4, 2          # 남겨도 값을 알 수 없는 글자 수: 임의로 만든 긴 값(토큰·키), 비밀번호, 자릿수가 적은 값(PIN·인증번호)


@dataclass(frozen=True)
class _App:
    """한 파일의 규칙이 쓰는 앱 전체의 사실."""

    elsewhere: Callable[[str], bool] = lambda name: True          # 다른 Java·Kotlin 파일에도 있는 이름인지
    min_sdk: int | None = None                                    # 매니페스트의 minSdk. 모르면 None


def _tracer(content: str, rel: str, origin: value_origin.Origin | None = None) -> typed_values.Reader:
    """디컴파일러가 명령을 주석으로 남긴 파일도 주석 안의 괄호와 대입은 세지 않는다."""
    text = blank_comments(content, rel) if code_scope.has_instruction_dump(content) else content
    return typed_values.Reader(_bare_code(text, rel), rel.endswith(".kt"), origin)


def _debug_only(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """디버그 빌드에서만 실행되는 문장과, 같은 파일에서 false 로 적은 상수(D = false)가 조건이라 실행되지 않는 문장의 구간. 이름이 같아도 다른 클래스의
    상수, 그 이름을 가리는 인자·지역 변수, 다른 객체의 필드(conf.D)는 그 상수가 아니다."""
    if rel.endswith((".java", ".kt")) and ("BuildConfig" in content or _OFF_FLAG_RX.search(content)):
        tracer = _tracer(content, rel)
        yield from tracer.only_if(_DEBUG_FLAG_RX)
        if off := {m.start(1): m[1] for m in _OFF_FLAG_RX.finditer(tracer.code)}:
            named = re.compile(rf"(?:\w{{1,80}}\s?\.\s?){{0,8}}\b(?:{'|'.join(sorted(set(off.values())))})\b")
            yield from tracer.only_if(named, lambda m: tracer.names_field(*m.span(), off.keys()))


def _old_versions(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """앱을 설치할 수 없는 Android 버전에서만 실행되는 문장의 구간: minSdk 24 인 앱의 if (SDK_INT < 22)."""
    if app.min_sdk is not None and rel.endswith((".java", ".kt")) and "SDK_INT" in content:
        yield from _tracer(content, rel).only_if(_BELOW_SDK_RX, lambda m: int(m["n"] or m["m"]) + ("=" in m.group()) <= app.min_sdk)


def _script_off(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """JavaScript 를 끈 WebView 의 file 출처 설정의 구간. 스크립트가 없으면 다른 파일을 읽을 주체가 없다."""
    if rel.endswith((".java", ".kt")) and "avaScriptEnabled" in content:
        yield from _tracer(content, rel).script_off()


def _sealed_keys(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """암호화·해시한 값만 넣는 키의 이름이 적힌 구간."""
    if rel.endswith((".java", ".kt")) and (value_origin.SEAL_RX.search(content) or "doFinal" in content):
        yield from _tracer(content, rel).sealed_keys(app.elsewhere)


def _other_tokens(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """푸시 등록, 목록의 커서, 요청 위조 방지, 작업 취소 토큰의 이름이 적힌 구간. 낱말은 adb.other_token 이 정한다."""
    for m in _NAMED_RX.finditer(content):
        if "token" in m.group().lower() and adb.other_token(m.group()) and not (m.group("key") and _keeps_secret(content, m.end())):
            yield m.span()


def _plain_tokens(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """무슨 토큰인지 이름에 없는 토큰(token, mToken, windowToken)의 구간. 인증을 뜻하는 낱말이 이름이나 바로 앞의 대상에 있거나
    (accessToken, session.token, getSession().getToken()) 값 앞의 문구가 로그인 토큰이라고 적었으면("access token: " + token) 아니다."""
    for m in _NAMED_RX.finditer(content):
        if {"token", "tokens"}.isdisjoint(adb.name_tokens(m.group())):
            continue
        owner = _OWNER_RX.search(content, max(0, m.start() - 80), m.start())
        if adb.sensitive_name(f"{owner.group(1)}_{m.group()}" if owner else m.group()) == "strong":
            continue
        if not typed_values.says_login(typed_values.label_before(content, m.start(), rel)):
            yield m.span()


def _session_names(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """세션의 번호로만 읽히는 이름(sessionId, gaSessionId)의 구간. 분석 도구의 방문 번호에도 쓰는 이름이다. sessionToken, sessionCookie, sessionKey 는
    인증값의 이름이고, 이름(loginSessionId, auth.sessionId)이나 값 앞의 문구("JSESSIONID=")에 로그인의 세션이라고 적었으면 아니다."""
    for m in _NAMED_RX.finditer(content):
        if "sess" not in m.group().lower() or adb.log_noun(m.group()) != "session":
            continue
        owner = _OWNER_RX.search(content, max(0, m.start() - 80), m.start())
        named = f"{owner.group(1)}_{m.group()}" if owner else m.group()
        if not typed_values.says_login(named) and not typed_values.says_login(typed_values.label_before(content, m.start(), rel)):
            yield m.span()


def _constant_names(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """비밀번호·토큰의 이름을 대문자로 적은 상수(Error.WRONG_PASSWORD)의 구간. 값은 상수를 적은 곳에 있다. 이 파일에서 비밀값의 모양을 넣었거나 상수가
    아니면 아니다. API 키·비밀키의 상수(API_KEY)와 빌드가 값을 적는 BuildConfig 의 상수는 그 값이다."""
    given: dict[str, list[re.Match]] = {}                     # 이 파일에서 이름에 값을 넣는 곳
    for m in _GIVEN_RX.finditer(content):
        given.setdefault(m["name"], []).append(m)
    harmless: dict[str, bool] = {}
    for m in _CONSTANT_RX.finditer(content):
        name = m.group()
        if name not in harmless:
            harmless[name] = adb.sensitive_name(name) is not None and not adb.log_noun(name).endswith(("key", "secret")) and _is_label(content, given.get(name, []))
        if harmless[name] and not content.endswith("BuildConfig.", 0, m.start()):
            yield m.span()


def _is_label(content: str, given: list[re.Match]) -> bool:
    """이 파일에 적은 상수의 값이 비밀값의 모양이 아닌지. 값을 적은 곳이 다른 파일에 있으면 알 수 없으므로 참이다."""
    if len(given) != 1:
        return not given
    head = re.split(r"[\n;{}]", content[max(0, given[0].start() - 120):given[0].start()])[-1]
    return _FIXED_RX.search(head) is not None and not adb.secret_literal(given[0]["name"], given[0]["text"])


def _object_values(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """글이나 숫자가 아닌 객체로 선언한 변수(MediaSession.Token sessionToken, MapPin pin)의 구간. pin 은 지도의 핀에도 쓰는 말이므로 선언이 보이지 않아도
    해당한다. 사용자·카드처럼 비밀번호 PIN 을 가진 대상의 pin(user.pin)은 아니다. 다른 멤버를 부른 값(password.getText())은 그 값의 규칙이 본다."""
    if not rel.endswith((".java", ".kt")):
        return
    tracer = _tracer(content, rel)
    named: dict[str, bool] = {}
    for m in _VARIABLE_RX.finditer(content):
        name = m["name"].lstrip("$") if tracer.kotlin else m["name"]          # Kotlin 의 $ 는 문자열 안에 값을 적는 표시이다
        if name not in named:
            named[name] = adb.sensitive_name(name.lstrip("$")) is not None
        if not named[name] or _MEMBER_RX.match(content, m.end()):
            continue
        known = tracer.holds_text(name, m.end() - len(name)) if m["owner"] in ("", "this.") else None
        if known is False or known is None and name.lstrip("$").lower() == "pin" and not _owns_pin(m["owner"]):
            yield m.span("name")


def _owns_pin(owner: str) -> bool:
    """pin 앞에 적은 대상이 비밀번호 PIN 을 가진 것의 이름인지: user.pin, getMember().pin. 지도의 표시(marker.pin)는 아니다."""
    words = adb.name_tokens((re.findall(r"\w+", owner) or [""])[-1])
    return not adb._PIN_OWNERS.isdisjoint(words) and adb.sensitive_name("_".join([*words, "pin"])) == "strong"


def _other_inputs(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """비밀번호·PIN 칸이라는 말이 없는 화면 글(button.getText(), searchField.text)의 구간. 대상의 이름, 대상을 만든 식, 값 앞의 문구 가운데
    하나라도 비밀값의 이름이면 아니다."""
    tracer: typed_values.Reader | None = None
    for m in _SCREEN_TEXT_RX.finditer(content):
        of = typed_values.operand(content, m.start())
        if typed_values.names_secret(of) or typed_values.label_secret(typed_values.label_before(content, m.start() - len(of), rel)):
            continue
        name = of.strip()
        if rel.endswith((".java", ".kt")) and name.replace("$", "_").isidentifier():
            tracer = tracer or _tracer(content, rel)
            if any(typed_values.names_secret(content[slice(*span)]) for span in tracer.given(name, m.start() - len(of.lstrip()))):
                continue
        yield m.span()


def _keeps_secret(content: str, at: int) -> bool:
    """at 앞에 적은 키에 이름이 인증값인 것을 넣는지: putString("fcm_token", accessToken)."""
    if (m := _VALUE_OF_KEY_RX.match(content, at)) is None:
        return False
    depth = 0
    for word in _VALUE_WORD_RX.finditer(content, m.end(), m.end() + 400):
        mark = word.group()
        if mark in ("(", ")"):
            depth += 1 if mark == "(" else -1
        if depth < 0 or mark == ";" or mark == "\n" and m.group().endswith("="):
            break
        if adb.sensitive_name(mark) == "strong":
            return True
    return False


def _cut_values(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """몇 글자만 남기고 자른 값의 구간: token.substring(0, 4), token.take(4). 한 줄에서 같은 값을 여러 번 자르면 남는 글자 수를 더한다."""
    cuts: dict[tuple[int, str], list[tuple[int, int, int]]] = {}
    breaks: list[int] | None = None
    for m in _CUT_RX.finditer(content):
        breaks = [b.start() for b in re.finditer("\n", content)] if breaks is None else breaks
        kept = abs(int(m["b"]) - int(m["a"])) if m["a"] else int(m["size"] or m["first"] or m["last"])
        cuts.setdefault((bisect.bisect_left(breaks, m.start()), m["of"]), []).append((*m.span(), kept))
    for (_, name), found in cuts.items():
        if sum(kept for _, _, kept in found) <= _cut_limit(name):
            yield from ((start, end) for start, end, _ in found)


def _cut_limit(name: str) -> int:
    """이름이 name 인 값에서 몇 글자까지 남겨도 되는지. a.b.getValue() 는 뒤에서부터 처음 만나는 민감한 이름으로 본다."""
    for word in reversed(re.findall(r"\w+", name)):
        if adb._PASSWORD_NAMES.search(word.lower()):
            return CUT_PASSWORD
        if adb._RANDOM_NAMES.search(word.lower()):
            return CUT_LONG
        if adb.sensitive_name(word):
            return CUT_SHORT
    return CUT_SHORT


_SCHEMA_RX = re.compile(r"\bsqlite_(?:temp_)?(?:master|schema)\b")
_JOINS_RX = re.compile(r"(?:\s{0,20}\+\s{0,20}(?:\"[^\"\n]{0,400}\"|[\w.$]{1,120}(?:\(\))?)){0,12}")
_INPUT_RX = re.compile(r"\b(?:getText|getEditableText|getStringExtra|getCharSequenceExtra|getQueryParameter|getLastPathSegment|getDataString|lastPathSegment|dataString)\b")


def _schema_queries(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """표 목록(sqlite_master)을 묻는 SQL 문자열과 거기에 이어 붙인 값의 구간. 같은 줄에서 화면 입력·인텐트 값을 결합하면 해당하지 않는다."""
    for m in _SCHEMA_RX.finditer(content):
        opened, closed = content.rfind('"', max(0, m.start() - 400), m.start()), content.find('"', m.end(), m.end() + 400)
        if opened < 0 or closed < 0 or "\n" in content[opened:closed]:
            continue
        if not _INPUT_RX.search(re.split(r"[;\n]", content[opened:closed + 300], maxsplit=1)[0]):
            yield opened, _JOINS_RX.match(content, closed + 1).end()


_NUMBER_TYPES = frozenset("byte short int long float double boolean Byte Short Integer Int Long Float Double Boolean".split())
_JOINED_RX = re.compile(r"\+\s{0,20}(?P<a>[A-Za-z_]\w{0,80})\s{0,20}(?=[+),;])|\$(?P<b>[A-Za-z_]\w{0,80})|\$\{(?P<c>[A-Za-z_]\w{0,80})\}")


def _number_values(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """문자열에 결합한 숫자·논리값 변수의 구간. 그 자리에서 보이는 선언에 형식이 적힌 이름만 해당한다."""
    if rel.endswith((".java", ".kt")):
        tracer = _tracer(content, rel)
        yield from (m.span() for m in _JOINED_RX.finditer(content) if tracer.type_at(m[m.lastgroup], m.start()) in _NUMBER_TYPES)


_QUOTED_JOIN_RX = re.compile(r"(?:'|\\\")[^'\"\\\n]{0,80}\"\s{0,20}\+\s{0,20}(?=[\w$(])")          # n = '" + 값
_QUOTED_BEFORE_RX = re.compile(r"(?:'|\\\")[^'\"\\\n]{0,80}\Z")
_TEMPLATE_RX = re.compile(r"\$(?:\{(?:[^{}\n]|\{[^{}\n]{0,200}\}){1,400}\}|[A-Za-z_]\w*)")
_FORMAT_CALL_RX = re.compile(r"\bString\s{0,5}\.\s{0,5}format\s{0,5}\(")
_CONVERSION_RX = re.compile(r"%(?:(\d{1,2})\$)?[-#+ 0,(]{0,5}\d{0,3}(?:\.\d{1,3})?([a-zA-Z%])")
_ARRAY_OF_RX = re.compile(r"new\s+[\w.]+\s*\[\s*\]\s*(?=\{)")
# 화면 입력, 인텐트, 주소의 조각을 돌려주는 호출과 속성으로 끝나는 식
_OUTSIDE_RX = re.compile(_INPUT_RX.pattern + r"\s*(?:\(\s*\))?\s*\Z|\btext[?!]{0,2}\s*\.\s*toString\s*\(\s*\)\s*\Z"
                         r"|\b(?:getPathSegments\s*\(\s*\)|pathSegments)[?!]{0,2}\s*(?:\.\s*\w+\s*\(\s*\)|\[\s*\])\s*\Z"
                         r"|\b(?:getExtras\s*\(\s*\)|extras)[?!]{0,2}\s*\.\s*get(?:String|CharSequence)\s*\(\s*\)\s*\Z")
_SHOWN_TEXT_RX = re.compile(r"[?!]{0,2}\s*\.\s*text\s*$")
_REQUOTED_RX = re.compile(r"\breplace\w*\s*\(\s*(?:\"'|'\\'')")          # 따옴표를 겹치거나 지운 값: replace("'", "''")


def _inner_values(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """따옴표로 감싼 자리에 넣는 값 가운데 밖에서 온 문자열임이 보이지 않는 것의 구간: '" + 값, '$값', String.format("… '%s'", 값) 의 %s.
    밖에서 온 문자열은 화면 입력·인텐트·주소의 값과 메서드가 받은 String 인자를 그대로 넣은 것이다. 상수, 다른 객체의 속성, 날짜, 식별자는 아니다."""
    if not rel.endswith((".java", ".kt")):
        return
    tracer = _tracer(content, rel)
    inserted = [m.span() for m in _TEMPLATE_RX.finditer(content) if _QUOTED_BEFORE_RX.search(content, max(0, m.start() - 82), m.start())] if tracer.kotlin else []
    if inserted:                                                  # 문자열 안의 식도 같은 자리에서 풀 수 있게 본문에 남긴다
        tracer = typed_values.Reader(_with_templates(tracer.code, content, inserted), True)

    def leaf(start: int, end: int) -> bool | None:
        if _REQUOTED_RX.search(content, start, end):
            return None
        if _OUTSIDE_RX.search(tracer._flat(start, end)) or tracer.is_text_argument(start, end):
            return True
        shown = _SHOWN_TEXT_RX.search(tracer.code, start, end) if tracer.kotlin else None
        return shown is not None and tracer._is_view(start, shown.start())

    goal = value_origin.Goal(leaf)
    for m in _QUOTED_JOIN_RX.finditer(content):
        span = tracer.operand(m.end())
        if span[0] < span[1] and not tracer.reached(*span, goal):
            yield span
    for start, end in inserted:
        if not tracer.reached(*_inside_template(content, start, end), goal):
            yield start, end
    for m in _FORMAT_CALL_RX.finditer(content):
        args = tracer._arguments(m.end() - 1)
        at = next((i for i, (start, _) in enumerate(args[:2]) if content[start:start + 1] == '"'), len(args))
        given = args[at + 1:]
        if len(given) == 1 and (listed := _ARRAY_OF_RX.match(content, *given[0])):
            given = tracer._arguments(listed.end())
        count = 0
        for found in _CONVERSION_RX.finditer(content, *args[at]) if at < len(args) else ():
            if found.group(2) in "%n":
                continue
            count += found.group(1) is None
            index = int(found.group(1) or count) - 1
            if found.group(2) in "sS" and index < len(given) and not tracer.reached(*given[index], goal):
                yield found.span()


def _inside_template(content: str, start: int, end: int) -> tuple[int, int]:
    """${식} 이나 $이름 에서 식의 구간."""
    return (start + 2, end - 1) if content[start + 1] == "{" else (start + 1, end)


def _with_templates(code: str, content: str, inserted: list[tuple[int, int]]) -> str:
    """문자열을 비운 본문에 문자열 안의 식을 되살린 것. 중괄호가 있거나 괄호의 짝이 맞지 않는 식은 비운 채로 둔다."""
    out, at = [], 0
    for start, end in inserted:
        start, end = _inside_template(content, start, end)
        text = re.sub(r'"[^"]*"', lambda m: f'"{" " * (len(m.group()) - 2)}"', content[start:end])
        if start >= at and not re.search(r"['{}]", text) and text.count('"') % 2 == 0 and text.count("(") == text.count(")"):
            out += (code[at:start], text)
            at = end
    return "".join(out) + code[at:]


_TOKEN_RX = re.compile(r"(?<![\w.\-])(?:pk\.)?eyJ[A-Za-z0-9_\-]{8,8192}(?:\.[A-Za-z0-9_\-]{1,8192}){1,2}")


def public_token(value: str) -> bool:
    """앱에 넣어 배포하도록 발급했음이 값에 적힌 토큰인지: Mapbox 의 공개 토큰(pk.), 로그인하지 않은 요청의 역할만 가진 JWT(role 이 anon)."""
    parts = value.split(".")
    if len(parts) != 3:
        return False
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, RecursionError):                          # 깊게 겹친 배열도 앱이 적을 수 있는 값이다
        return False
    return isinstance(claims, dict) and ("u" in claims if parts[0] == "pk" else claims.get("role") == "anon")


def _public_tokens(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """공개용으로 발급한 토큰의 구간."""
    yield from (m.span() for m in _TOKEN_RX.finditer(content) if public_token(m.group()))


_BLOCK_CIPHER_RX = re.compile(r'"AES/ECB/NoPadding"', re.IGNORECASE)


@functools.lru_cache(maxsize=1)
def _block_uses(content: str, rel: str) -> dict[tuple[int, int], int]:
    """AES/ECB/NoPadding 변환 문자열의 구간 → 그 AES 객체에 넣는 입력의 모양 (Tracer.block_use). 쓰는 호출이 여러 곳이면 가장 큰 것이다."""
    names = {m.start(): m.end() for m in _BLOCK_CIPHER_RX.finditer(content)} if rel.endswith((".java", ".kt")) else {}
    if not names:
        return {}
    tracer = _tracer(content, rel)
    return {(start, names[start]): max(map(tracer.block_use, calls)) for start, calls in tracer.passed_texts(_CIPHER_RX, set(names)).items()}


def _single_blocks(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """같은 메서드에서 한 블록만 넣는 AES/ECB/NoPadding 변환 문자열의 구간."""
    yield from (span for span, use in _block_uses(content, rel).items() if use == value_origin.ONE_BLOCK)


def _looped_blocks(content: str, rel: str, app: _App) -> Iterator[tuple[int, int]]:
    """반복문 안에서 한 블록씩 넣지만 자료를 그대로 잘라 넣는 것은 보이지 않는 AES/ECB/NoPadding 변환 문자열의 구간."""
    yield from (span for span, use in _block_uses(content, rel).items() if use == value_origin.LOOPED)


@dataclass(frozen=True)
class _Harmless:
    why: str                               # 증적에 적는 사유
    action: str                            # 확인할 내용
    find: Callable[[str, str, _App], Iterator[tuple[int, int]]]          # (본문, 경로, 앱 전체의 사실) → 해롭지 않은 글의 구간


HARMLESS = {
    "debug_build": _Harmless("디버그 빌드 전용", "릴리즈 빌드에서 제거되는지 확인", _debug_only),
    "sealed_value": _Harmless("암호화·해시한 값", "암호화 여부와 키 보관 위치 확인", _sealed_keys),
    "other_token": _Harmless("푸시·페이지 등 인증 외 토큰", "토큰의 용도 확인", _other_tokens),
    "cut_value": _Harmless("값의 일부만 기록", "남는 글자 수 확인", _cut_values),
    "plain_token": _Harmless("종류를 알 수 없는 토큰 이름", "로그인·세션 토큰인지 확인", _plain_tokens),
    "schema_query": _Harmless("표 목록 조회", "표 이름이 앱 밖의 값인지 확인", _schema_queries),
    "number_value": _Harmless("숫자 변수", "변수의 형식 확인", _number_values),
    "inner_value": _Harmless("밖에서 온 문자열인지 드러나지 않는 값", "값의 출처와 형식 확인", _inner_values),
    "public_token": _Harmless("공개용으로 발급한 토큰", "토큰의 사용 제한과 익명 역할의 데이터 접근 규칙 확인", _public_tokens),
    "single_block": _Harmless("한 블록만 넣는 AES", "CMAC 등 한 블록 연산인지 확인", _single_blocks),
    "looped_block": _Harmless("반복문에서 한 블록씩 넣는 AES", "블록마다 앞 블록이나 카운터를 섞는지(CMAC·CTR) 자료를 그대로 넣는지(ECB) 확인", _looped_blocks),
    "session_name": _Harmless("용도를 알 수 없는 세션 번호 이름", "로그인 세션의 번호인지 확인", _session_names),
    "constant_name": _Harmless("상수의 이름", "상수에 적은 값 확인", _constant_names),
    "object_value": _Harmless("글·숫자로 선언하지 않은 변수", "변수의 형식과 출력되는 값 확인", _object_values),
    "other_input": _Harmless("비밀번호 칸인지 알 수 없는 화면 글", "입력 칸의 용도 확인", _other_inputs),
    "script_off": _Harmless("JavaScript 를 끈 WebView", "다른 화면에서 JavaScript 를 켜는지 확인", _script_off),
    "old_version": _Harmless("minSdk 보다 낮은 Android 버전에서만 실행", "배포하는 앱의 minSdk 확인", _old_versions),
}


def _spared(content: str, rel: str, names: Iterable[str], seen: dict[int, str], rescan: Callable[[str], dict[int, str]], app: _App) -> dict[int, str]:
    """취약 근거에서 빼는 일치의 줄 번호 → HARMLESS 의 이름. 해롭지 않은 글을 같은 길이의 공백으로 바꾸고 다시 찾아 사라진 줄이다.
    같은 호출에 민감한 값이 남아 있으면 그대로 일치하므로 빠지지 않는다."""
    out: dict[int, str] = {}
    text = content
    for name in names:
        blanked, at = [], 0
        for start, end in sorted(HARMLESS[name].find(content, rel, app)):
            if end > at:
                blanked += (text[at:max(at, start)], _blank(text[max(at, start):end]))
                at = end
        if not at:
            continue
        left = rescan(changed := "".join(blanked) + text[at:])
        if left.keys() - seen.keys():                             # 지운 자리에서 새 일치가 생기면 무엇이 사라졌는지 알 수 없다
            continue
        text = changed
        out.update(dict.fromkeys(seen.keys() - left.keys() - out.keys(), name))
    return out


AXML_MAGIC = "\x03\x00\x08\x00"                    # 컴파일된 Android XML 의 머리 (텍스트로 읽었을 때)


def _is_raw_copy(root: str, rel: str) -> bool:
    """텍스트가 아니어도 점검 누락이 아닌 파일: apktool 이 original/ 에 남기는 원본 사본(디코딩본은 다른 경로에 존재), 에셋에 동봉된 컴파일된 XML."""
    parts = rel.split("/")
    for i, seg in enumerate(parts[:-1]):
        if seg == "original":
            base = Path(root, *parts[:i])
            if (base / "apktool.yml").is_file() or (base / "AndroidManifest.xml").is_file():
                return True
    return bool({"assets", "raw"}.intersection(parts[:-1])) and (read_text_cached(os.path.join(root, rel)) or "").startswith(AXML_MAGIC)


def grep_dir(root: str, patterns: list[Any], exts: Iterable[str] = DEFAULT_EXTS,
             max_hits: int = 50, exclude_dirs: set[str] | None = None, stats: WalkStats | None = None,
             max_files: int = MAX_FILES, exclude_prefixes: Iterable[str] | None = None, extra_files: Iterable[str] = (),
             last: Callable[[str], int] | None = None,
             excluded: Callable[[str], str] | None = None,
             unshipped: Callable[[str], bool] | None = None, shipped_comments: bool = False,
             owned: Callable[[str], bool] | None = None, only_owned: bool = False,
             reviewed: frozenset[str] = frozenset(), harmless: Iterable[str] = (), min_sdk: int | None = None) -> tuple[list[str], dict[str, int]]:
    """root 아래 파일에서 패턴을 찾는다. 반환: (증적 줄 목록(max_hits 까지), 패턴 설명별 매치 줄 수).
    증적 한 줄은 "[설명] 상대경로:줄번호: 내용" 이다. 한 줄은 먼저 매치된 패턴 하나로만 집계한다.
    stats 를 주면 점검 파일 수·절단 여부, 읽은 파일·읽지 못한 파일·파일별 일치 수를 채운다.
    exclude_dirs(디렉터리 이름)·exclude_prefixes(루트 기준 경로 접두사) 는 순회에서 제외한다.
    extra_files 는 제외 조건과 무관하게 더 읽을 파일(루트 기준), last 는 증적 순서를 정하는 값(작은 파일이 먼저)이다.
    Java·Kotlin 의 import 문과 @Metadata 의 일치는 같은 파일에 그 패턴의 다른 일치가 없을 때만 센다.
    excluded 를 주면 구현의 근거가 되는 일치만 센다: 주석·import 문·@Metadata 안의 일치와, excluded 가 사유를 돌려준 파일의 일치는
    stats.excluded 에 남긴다.
    unshipped 를 주면 배포되지 않는 일치를 세지 않는다: 주석 처리된 코드(blank_dead_code)와, unshipped 가 참인 파일의 일치는 stats.aside 에 남긴다.
    shipped_comments 이면 원문 그대로 배포되는 파일의 주석은 센다.
    owned 를 주면 patterns 원소의 origin 조건을 적용한다 (_Doubts). owned 는 라이브러리가 아닌 파일에서 참이다. only_owned 이면 라이브러리 파일의
    일치에는 적용하지 않는다 (라이브러리의 일치를 따로 알리는 행).
    reviewed 는 owned 가 거짓인 파일에서 찾지 않을 정규식이다 (라이브러리의 일치를 review_patterns 가 맡은 원소).
    harmless 는 취약으로 세지 않을 일치의 규칙(HARMLESS 의 이름)이고, 뺀 일치는 stats.spared 에 남긴다. unshipped 와 함께 쓴다. min_sdk 는 그 규칙이 쓰는 앱의 minSdk 이다."""
    rules = _Rules(patterns)

    def scan(text: str, rel: str, out: list[str], tally: dict[str, int], limit: int,
             doubt: Callable[[re.Match, int, str], bool] | None = None, heads: set[int] | None = None, spared: Iterable[int] = ()) -> dict[int, str]:
        """일치를 out·tally 에 더하고 일치한 줄 번호 → 증적 줄을 돌려준다. spared 의 줄은 세지 않는다."""
        lines, combined, whole = rules.select(rel, reviewed if reviewed and owned is not None and not owned(rel) else frozenset())
        seen: dict[int, str] = dict.fromkeys(spared, "")
        if lines:
            _scan_content(text, rel, lines, combined, out, tally, limit, seen)
        if whole:
            _scan_whole(text, rel, whole, seen, out, tally, limit, doubt, heads, where)
        return {n: line for n, line in seen.items() if line}

    def dropped(before: dict[int, str], after: dict[int, str]) -> tuple[int, str]:
        """before 에만 있는 일치의 (줄 수, 첫 증적 줄)."""
        left = [n for n in before if n not in after]
        return len(left), before[min(left)] if left else ""

    def named_elsewhere(name: str, rel: str) -> bool:
        """rel 이 아닌 Java·Kotlin 파일에 이 이름이 있는지."""
        return any(name in (read_text_cached(os.path.join(root, other)) or "") for other in rels if other != rel and other.endswith((".java", ".kt")))

    hits: list[str] = []
    counts: dict[str, int] = {}
    rootp = Path(root)
    files, truncated = list_files(root, exts, exclude_dirs, max_files, exclude_prefixes=exclude_prefixes)
    st = stats if stats is not None else WalkStats()
    rels = [os.path.relpath(p, rootp).replace(os.sep, "/") for p in files]
    rels += sorted(set(extra_files) - set(rels))
    if last is not None:
        rels.sort(key=last)
    st.count, st.truncated = len(rels), truncated
    doubts = _Doubts(root, rels, owned, st, unshipped or code_scope.is_test_source) if owned is not None and rules.origins else None
    where = _Where(root, rels, rules.where, st, unshipped or code_scope.is_test_source, owned or (lambda rel: True)) if rules.where else None
    for rel in rels:
        content = read_text_cached(os.path.join(root, rel))
        if content is None:
            st.unread.append(rel)
            continue
        if "\x00" in content[:1024]:            # 컴파일된 XML·plist 등 텍스트가 아닌 파일은 패턴 검색으로 확인되지 않는다
            if not _is_raw_copy(root, rel):
                st.unread.append(rel)
        else:
            st.files.append(rel)
        found: dict[str, int] = {}
        counted: set[int] = set()                   # 센 일치가 있는 줄
        shown: list[str] = []
        raw: dict[str, int] = {}
        spared: dict[int, str] = {}                 # 값이 해롭지 않아 세지 않는 줄
        seen = scan(content, rel, shown, raw, 1)
        if unshipped is not None and raw:
            if unshipped(rel):
                st.aside.append(("시험 소스", len(seen), shown[0]))
                st.aside_lines.update((rel, n) for n in seen)
                continue
            if (live := blank_dead_code(content, rel, shipped_comments)) != content:
                raw = {}
                left, first = dropped(seen, kept := scan(live, rel, [], raw, 0))
                if left:
                    st.aside.append(("주석", left, first))
                    st.aside_lines.update((rel, n) for n in seen if n not in kept)
                content, seen = live, kept
            if harmless and raw and (not only_owned or owned is not None and owned(rel)):
                spared = _spared(content, rel, harmless, seen, lambda text: scan(text, rel, [], {}, 0),
                                 _App(lambda name: named_elsewhere(name, rel), min_sdk))
                st.spared += [(spared[n], seen[n]) for n in sorted(spared)]
        if excluded is None:
            names = only_declarations(content, rel) if raw else ""
            doubt = doubts.judge(content, rel, rules.origins) if raw and doubts is not None and (not only_owned or owned(rel)) else None
            if raw:
                counted.update(scan(blank_declarations(content, rel) if names else content, rel, hits, found, max_hits, doubt, counted, spared))
            if names:                               # 선언에만 있는 이름은 그 패턴의 코드 일치가 파일에 없을 때만 남긴다 (건수 부풀림 방지)
                lines: list[str] = []
                declared: dict[str, int] = {}
                scan(names, rel, lines, declared, max_hits)
                extra = {desc: n for desc, n in declared.items() if desc not in found}
                found.update(extra)
                hits += [h for h in lines if h.startswith(tuple(f"[{desc}] " for desc in extra))][:max_hits - len(hits)] if extra else []
            if raw and not found:                   # import 문에서 코드까지 이어진 multiline 일치
                counted.update(scan(content, rel, hits, found, max_hits, doubt, counted, spared))
        else:
            if raw and (reason := excluded(rel)):
                st.excluded.append((reason, sum(raw.values()), shown[0]))
            elif raw:
                live = blank_comments(content, rel)
                if rel.endswith(code_scope.SCRIPT_EXTS):          # 정규식 리터럴의 따옴표 때문에 문자열로 읽힌 주석도 구현의 근거가 아니다
                    live = _blank_script_comments(live)
                left, first = dropped(seen, scan(blank_declarations(live, rel), rel, hits, found, max_hits))
                if left:
                    st.excluded.append(("주석·import 문", left, first))
        if found:
            st.file_counts[rel], st.hit_files[rel] = found, sum(found.values())
            st.hit_lines.update((rel, n) for n in counted)
            for desc, n in found.items():
                counts[desc] = counts.get(desc, 0) + n
    return hits, counts


_PLATFORM_CLASSES = ("java/", "javax/", "kotlin/", "kotlinx/", "android/", "androidx/", "dalvik/")
_DECLARED_RX = r"\b(?:class|object|interface|enum|record)\s+{}\b"


class _Bodies:
    """점검한 앱·소유 미상 파일에 본문이 있는 클래스. 라이브러리 코드의 본문은 usage_patterns 로 점검하지 않으므로 없는 것과 같다."""

    def __init__(self, root: str, files: Iterable[str], scope: code_scope.CodeScope) -> None:
        self._root, self._scope = root, scope
        self._packages: dict[str, dict[str, str]] = {}            # 패키지 → {파일의 클래스 이름: 파일}
        for rel in files:
            if rel.endswith((".java", ".kt")) and scope.origin(rel) != "library" and not scope.excluded_reason(rel):
                package, _, stem = scope.class_of(rel).rpartition("/")
                self._packages.setdefault(package, {})[stem] = rel
        self._known: dict[tuple[str, str], bool] = {}             # (파일, 쓴 이름) → unseen, (패키지, 이름) → _declares

    def unseen(self, name: str, content: str, rel: str) -> bool:
        """content(rel) 에서 쓴 이름이 본문을 보지 못한 클래스인지. 클래스인지 알 수 없는 소문자 이름과 플랫폼·Kotlin 표준 클래스는 아니다."""
        if (rel, name) not in self._known:
            self._known[rel, name] = self._resolve(name, content, rel)
        return self._known[rel, name]

    def _resolve(self, name: str, content: str, rel: str) -> bool:
        qualifier, _, simple = name.rpartition(".")
        imported = re.search(rf"^[ \t]*import\s+(?:static\s+)?([\w.]+)\.(?:{re.escape(simple)}\s*(?:;|$)|(\w+)\s+as\s+{re.escape(simple)}\s*$)", content, re.MULTILINE)
        if qualifier:
            packages = [qualifier]
        elif imported:
            packages, simple = [imported.group(1)], imported.group(2) or simple
        elif not simple[0].isupper() or re.search(_DECLARED_RX.format(re.escape(simple)), content):
            return False
        else:
            packages = [self._scope.class_of(rel).rpartition("/")[0], *re.findall(r"^[ \t]*import\s+([\w.]+)\.\*", content, re.MULTILINE)]
        paths = [p.replace(".", "/") for p in packages]
        if (qualifier or imported) and f"{paths[0]}/".startswith(_PLATFORM_CLASSES):
            return False
        return not any(self._declares(p, simple) for p in paths)

    def _declares(self, package: str, name: str) -> bool:
        """package(또는 그 이름의 바깥 클래스)의 점검한 파일이 name 을 선언하는지."""
        if (package, name) not in self._known:
            files = self._packages.get(package, {})
            outer, _, stem = package.rpartition("/")
            self._known[package, name] = name in files or stem in self._packages.get(outer, {}) or any(
                re.search(_DECLARED_RX.format(re.escape(name)), read_text_cached(os.path.join(self._root, rel)) or "") for rel in files.values())
        return self._known[package, name]


def _find_usages(root: str, usages: list[Usage], files: Iterable[str], scope: code_scope.CodeScope,
                 origin_of: Callable[[str], str] | None = None, stats: WalkStats | None = None) -> list[str]:
    """usage_patterns·review_patterns 에 맞는 호출의 증적 줄 (앱 코드 먼저). 시험 소스·다른 플랫폼 파일과 주석은 제외하고, 라이브러리 코드는 library 원소만 적용한다.
    인자가 다음 줄에 있는 호출도 구분되도록 줄이 아니라 파일 전체에서 찾는다. 디컴파일러가 복원하지 못한 메서드의 명령을 주석으로 남긴 파일은
    그 주석이 유일한 코드이므로 주석까지 찾고, JS·TS 의 줄 중간 주석도 코드와 구분되지 않아 함께 찾는다 (_usage_text).
    stats 를 주면 주석·시험 소스·데이터 파일의 일치를 stats.aside 에 남긴다 (patterns 의 일치로 이미 남긴 줄은 제외)."""
    out: dict[str, list[str]] = {o: [] for o in ORIGIN_ORDER}
    bodies = _Bodies(root, files, scope) if any(u.unseen_class for u in usages) else None
    for rel in files:
        origin = (origin_of or scope.origin)(rel)
        applied = [u for u in usages if (u.library if origin == "library" else not u.library_only) and (not u.exts or rel.endswith(u.exts))]
        excluded = scope.excluded_reason(rel)
        reason = scope.aside_reason(rel) if excluded and stats is not None else ""
        if not applied or excluded and not reason:
            continue
        content = read_text_cached(os.path.join(root, rel)) or ""
        if not any((u.requires is None or u.requires.search(content)) and u.rx.search(content) for u in applied):
            continue
        text = content if reason else _usage_text(content, rel)
        found = _usage_rows(applied, content, rel, text, content if reason else None, bodies)
        if not reason:
            out[origin] += [line for line, _ in found.values()]
            if stats is None or text == content:
                continue
            reason = "주석"                                      # 주석을 비우기 전의 본문에서 주석 안에 있던 호출만 남긴다
            found = {n: row for n, row in _usage_rows(applied, content, rel, content, content, bodies).items() if n not in found and text[row[1]] != content[row[1]]}
        if stats is not None and (left := sorted(n for n in found if (rel, n) not in stats.aside_lines)):
            stats.aside.append((reason, len(left), found[left[0]][0]))
    return [line for o in ORIGIN_ORDER for line in out[o]]


def _usage_rows(usages: list[Usage], content: str, rel: str, text: str, safe_text: str | None = None,
                bodies: _Bodies | None = None) -> dict[int, tuple[str, int]]:
    """text 에서 찾은 호출의 줄 번호 → (content 의 그 줄을 적은 증적, 호출 위치). 안전한 형태(safe)는 safe_text 에서 확인한다."""
    out: dict[int, tuple[str, int]] = {}
    rows = content.split("\n")
    for u in usages:
        if u.requires is not None and not u.requires.search(text):
            continue
        proven: _Cover | None = None
        lineno, at = 1, 0
        for m in u.rx.finditer(text):
            start = m.start("use" if "use" in u.rx.groupindex else 0)
            if start < at:                                       # 전방탐색 안의 use 는 앞선 일치의 use 보다 앞에 있을 수 있다
                lineno, at = 1, 0
            lineno, at = lineno + text.count("\n", at, start), start
            if u.unseen_class and bodies is not None and not bodies.unseen(m.group("cls"), content, rel):
                continue
            if u.safe:
                if proven is None:
                    safe_text = _safe_text(content, rel) if safe_text is None else safe_text
                    proven = _Cover(span for rx in u.safe for span in _spans(rx, safe_text))
                if start in proven:
                    continue
            if lineno not in out:
                column = start - (text.rfind("\n", 0, start) + 1)
                row = rows[lineno - 1]
                out[lineno] = f"[{u.desc}] {rel}:{lineno}: {row.strip()[:200] if column < 160 else row[column - 60:column + 140]}", start
    return out


def _manifest(ctx: CheckContext, root: str) -> Any:
    """앱의 매니페스트(ManifestInfo). 대상에 매니페스트·APK 가 없으면 소스 트리 안의 매니페스트에서 읽는다. 없으면 None."""
    from .android_manifest import load_manifest, load_manifest_from_xml
    info, _ = load_manifest(ctx)
    if info is None and (path := next((p for p in code_scope.tree_manifests(root) if p.is_file()), None)):
        try:
            info = load_manifest_from_xml(path, source_dir=root)
        except (ET.ParseError, OSError, ValueError):
            return None
    return info


def _applicable(ctx: CheckContext, root: str, scope: code_scope.CodeScope, usages: list[Usage]) -> list[Usage]:
    """target_sdk_max 조건에 맞는 원소."""
    if not any(u.target_sdk_max is not None for u in usages):
        return usages
    info = _manifest(ctx, root)
    sdk = info.target_sdk if info else None
    return [u for u in usages if u.target_sdk_max is None or scope.platform == "android" and (sdk is None or sdk <= u.target_sdk_max)]


def _native_names(label: str, strings: str, compiled: list[tuple[re.Pattern, str]]) -> list[str]:
    out: list[str] = []
    for rx, desc in compiled:
        names = dict.fromkeys(row.strip()[:120] for row in strings.split("\n") if rx.search(row))
        out += [f"[{desc}] {label}: {name}" for name in list(names)[:3]]
    return out


def _native_gaps(root: str, compiled: list[tuple[re.Pattern, str]], files: Iterable[str],
                 scope: code_scope.CodeScope, opaque: bool = False) -> list[tuple[str, str, list[str]]]:
    """native_patterns·native_opaque 로 본 네이티브 코드의 공백 (관찰 사실, 조치, 증적 줄): 관련 이름이 있는 앱 라이브러리·C 소스,
    읽지 못한 라이브러리, 이름으로 부재를 증명할 수 없는 기능(opaque)의 소스 없는 네이티브 구현."""
    gaps: list[tuple[str, str, list[str]]] = []
    sources: list[str] = []
    for rel in files:                                            # C 소스는 식별자 목록으로 바꾸어 라이브러리 문자열과 같은 패턴으로 찾는다
        if rel.endswith(code_scope.NATIVE_SOURCE_EXTS) and code_scope.is_native_source(scope, rel):
            text = blank_comments(read_text_cached(os.path.join(root, rel)) or "", rel)
            sources += _native_names(rel, "\n".join(dict.fromkeys(re.findall(r"\w+", text))), compiled)
    if sources:
        gaps.append(("앱의 C·C++ 소스에 관련 이름 존재", "네이티브 코드의 동작을 소스에서 확인", sources))
    code = code_scope.native_code(scope, root)
    if names := [line for label, strings in code.strings.items() for line in _native_names(label, strings, compiled)]:
        gaps.append(("앱 자체 네이티브 라이브러리에 관련 이름 존재", "네이티브 코드의 동작을 역공학 도구로 확인",
                     names + [f"네이티브 코드를 부르는 앱 클래스: {code_scope.shorten(code.declared)}"]))
    if code.unread:
        gaps.append((f"읽지 못한 앱 네이티브 라이브러리 {len(code.unread)}개", "라이브러리 문자열을 별도 추출하여 확인",
                     [f"읽지 못한 네이티브 라이브러리: {code_scope.shorten(code.unread)}"]))
    if code.missing:
        gaps.append((f"앱이 부르는 네이티브 라이브러리 미확보 ({code_scope.shorten(code.missing)})", "릴리스 APK 의 네이티브 라이브러리를 확보하여 재점검",
                     [f"네이티브 코드를 부르는 앱 클래스: {code_scope.shorten(code.declared)}"]))
    if opaque and not gaps and code.declared and (scope.libraries or not scope.native_sources):
        gaps.append(("앱이 부르는 네이티브 코드의 소스 없음(정적 링크된 구현은 라이브러리에 이름을 남기지 않음)", "네이티브 코드의 동작을 역공학 도구로 확인",
                     [f"네이티브 코드를 부르는 앱 클래스: {code_scope.shorten(code.declared)}"]))
    return gaps


# 체크리스트가 판단 절(→)을 생략한 요약에 덧붙이는 기본 판단 절
FAIL_JUDGEMENT = "소스 수정 전까지 노출 지속, 동적 점검으로 영향 확인"
REVIEW_JUDGEMENT = "사용 문맥·영향 수동 확인"
LIBRARY_JUDGEMENT = "앱에서 부르는 경로와 값의 출처 확인"
_STORES_RX = re.compile(r"\bputString\b|\bContentValues\b|\bFile(?:Writer|OutputStream)\b|\bopenFileOutput\b|\bRandomAccessFile\b|\b(?:write|append)Text\b|UserDefaults\b")


def _typed_stores(root: str, files: Iterable[str], scope: code_scope.CodeScope, origin: Callable[[str], str],
                  origins: Iterable[value_origin.Origin], shared: bool) -> list[str]:
    """입력 칸의 비밀값이나 코드에 적은 비밀번호를 평문 저장소에 넣는 호출(typed_values.plain_stores)의 증적 줄 (앱 코드 먼저).
    라이브러리·시험 소스·주석과 디버그 빌드에서만 실행되는 호출은 제외한다."""
    out: dict[str, list[str]] = {o: [] for o in ORIGIN_ORDER}
    for rel in files:
        if not rel.endswith((".java", ".kt", ".swift", ".m", ".mm")) or origin(rel) == "library" or scope.excluded_reason(rel):
            continue
        content = read_text_cached(os.path.join(root, rel)) or ""
        if not _STORES_RX.search(content):
            continue
        content = blank_comments(content, rel)
        if not (spans := list(typed_values.plain_stores(content, _bare_code(content, rel), rel, origins, shared))):
            continue
        unused = list(_debug_only(content, rel, _App()))
        rows = {content.count("\n", 0, start) + 1: _shown(content, start, end) for start, end in spans if not any(a <= start < b for a, b in unused)}
        out[origin(rel)] += [f"[입력값·비밀번호 평문 저장] {rel}:{n}: {rows[n]}" for n in sorted(rows)]
    return [line for o in ORIGIN_ORDER for line in out[o]]


UNKNOWN_JUDGEMENT = "실행되는 코드인지 소스만으로는 알 수 없음, 앱 코드인지와 앱의 데이터가 닿는지 확인"
ABSENT_JUDGEMENT = "정적 패턴 기준 미발견, 동적 점검으로 보완"
PRESENT_JUDGEMENT = "실제 동작은 동적 점검으로 확인"
MISSING_JUDGEMENT = "미구현 가능성, 동적 점검으로 확인"
ABSENT_STATUSES = ("pass", "review", "fail")
ORIGIN_ORDER = ("app", "unknown", "library")                     # 일치 위치의 출처 (증적 순서)
# AndroidX·Material 이 앱의 res/ 에 합쳐 넣는 리소스 파일의 이름. 앱의 화면이 아니므로 구현의 근거로 쓰지 않는다.
# design_·material_·notification_ 은 앱도 흔히 쓰는 접두사이므로 라이브러리가 배포하는 이름만 적는다
LIBRARY_RESOURCE_RX = re.compile(
    r"(?:^|/)res/[^/]+/(?:(?:abc|mtrl|m3|select_dialog|support_simple_spinner|browser_actions_context_menu)_[^/]*"
    r"|design_(?:appbar_state_list_animator|bottom_(?:navigation_item|sheet_(?:dialog|slide_in|slide_out))|box_stroke_color|error"
    r"|fab_(?:background|in|out|(?:hide|show)_motion_spec)|ic_visibility(?:_off)?|icon_tint|layout_(?:snackbar(?:_include)?|tab_(?:icon|text))"
    r"|menu_item_action_area|navigation_(?:item(?:_(?:header|separator|subheader))?|menu(?:_item)?)|password_eye|snackbar_(?:background|in|out)"
    r"|text_input_(?:end|start)_icon)"
    r"|material_(?:chip_input_combo|clock_(?:display(?:_divider)?|period_toggle(?:_land)?)|clockface_(?:text)?view|cursor_(?:color|drawable)|divider_color"
    r"|ic_\w+_24dp|on_(?:background|primary|surface)_(?:disabled|emphasis_\w+|stroke)|personalized_\w+|radial_view_group|slider_\w+_color"
    r"|textinput_timepicker|time_(?:chip|input)"
    r"|timepicker(?:_(?:button_(?:background|stroke)|clock_text_color|clockface|dialog|modebutton_tint|textinput_display))?)"
    r"|notification_(?:action(?:_background|_tombstone)?|bg(?:_low)?|icon_background|media_(?:cancel_)?action"
    r"|template_(?:big_media\w*|custom_big|icon_group|lines_media|media(?:_custom)?|part_(?:chronometer|time))|tile_bg)"
    r"|ime_(?:base|secondary)_split_test_activity)\.xml$")


@register("source.grep", "소스 디렉터리 정규식 패턴 점검 (mode: match_is_fail | match_is_review | match_is_pass)")
@searched
def source_grep(ctx: CheckContext, params: dict) -> Any:
    """소스/디컴파일 디렉터리에서 정규식 패턴을 찾아 모드별로 판정한다.

    params
    - root: 점검 디렉터리 (기본 target.source_dir). 없으면 skip.
    - patterns: 정규식 목록. 원소는 문자열 또는 {regex, desc, flags?("i"), exts?, multiline?, origin?, where?}. 비어 있으면 skip, 컴파일 오류는 error.
      - exts: 이 원소를 적용할 확장자 목록 (iOS 전용 함수 이름처럼 다른 언어에서는 뜻이 다른 표현의 구분). 행의 exts 안에서만 좁히고,
        행의 exts 와 같이 딸린 확장자도 포함한다 (.js 는 .jsx·.bundle·.jsbundle 등).
      - multiline: true 이면 줄이 아니라 파일 전체에서 찾는다 (여러 줄로 나뉜 XML 태그). 위치는 일치가 시작한 줄이고, 약한 호출·값이 앞쪽 문맥보다
        아래에 있으면 그 부분을 (?P<use>...) 로 묶는다. 그러면 위치와 증적이 그 줄이다 (같은 줄은 한 번만 센다).
      - origin: {weak, guarded, desc, call?}. 호출 대상에 따라 약점이 아닐 수 있는 일치를 가른다 (평문·암호화 저장소의 putString, match_is_fail 전용).
        call 은 일치 안에서 대상을 따라갈 호출(마지막 것)이고, 없으면 파일 전체를 대상으로 본다. 대상이 같은 파일에서 weak 식으로 만들어지면 그대로
        fail, guarded 식이면 확인필요, 만든 곳이 파일에 없으면 앱 코드에 guarded 식이 있을 때 확인필요이고 없으면 fail 이다. 뺀 일치는 증적에 남긴다.
      - where: 정규식에 맞는 자리 가운데 조건에 맞는 곳만 센다 (multiline 원소 전용, WHERE 의 이름). 나머지는 일치하지 않은 것과 같다.
        - code: 문자열과 주석 밖의 자리.
        - cipher_name: 값이 Cipher.getInstance 의 첫 인자에 닿는 문자열 상수 (Java·Kotlin). 선언의 순서·거리와 무관하게 변수, 필드, 조건식, 같은 파일의
          메서드와 그 인자를 따라간다(value_origin.Tracer.reached). 다른 파일의 호출은 다시 대입하지 않는 상수(Const.T, 상위 클래스에서 물려받은 T)와,
          받은 문자열 인자를 그 호출에 넘기는 메서드를 클래스 이름으로 부르는 곳(Aes.enc("DES", d))까지 본다. 객체로 부르는 메서드(aes.enc),
          생성자의 인자, 파일 둘을 거쳐 넘기는 인자는 따라가지 않으므로 review 로 남는다. 증적에 호출 위치를 덧붙인다.
        - joined_key: 바로 뒤에 이어 붙이는(+, append, Kotlin 의 $이름) 상수에 본문이 적힌 PEM 개인키의 머리글 (Java·Kotlin, 라이브러리 코드 제외). 상수는
          같은 파일의 것만 보므로 다른 파일의 상수, Swift·JavaScript·smali 에서 이어 붙인 본문은 머리글만 남는다 (review_patterns 와 secrets.scan 이 확인 대상으로 둔다).
        - stored_key: 비밀 키·개인키의 getEncoded() 를 설정 편집기에 그대로 또는 표기만 바꿔 넣는 putString (Java·Kotlin). 감싸거나 암호화한 값,
          공개키, 비밀번호에서 만든 값(generateSecret), 무슨 키인지 드러나지 않는 값은 아니다.
    - harmless: 이름은 민감해도 값이 해롭지 않은 일치를 취약으로 세지 않고 review 로 두는 규칙의 이름 목록 (match_is_fail 전용, HARMLESS). 해롭지 않은
      글을 지우고 다시 찾아 사라진 일치만 빼므로, 같은 호출에 민감한 값이 남아 있으면 그대로 fail 이다. 뺀 일치는 사유와 함께 증적에 남긴다.
      - debug_build: if (BuildConfig.DEBUG) 와 && 로 이은 조건 안의 호출 (Java·Kotlin). 같은 파일에서 false 로 적은 상수(static final boolean D = false)의
        조건도 같고, 이름만 같은 다른 클래스의 상수·인자·지역 변수는 아니다. 부정·|| 조건, else, 블록 뒤의 호출은 fail.
      - other_token: 푸시 등록·목록 커서·요청 위조 방지·작업 취소 토큰의 이름 (adb.other_token). 인증을 뜻하는 낱말이 함께 있으면(device_access_token) fail.
      - cut_value: 숫자로 적은 몇 글자만 남긴 값 (token.substring(0, 4), token.take(4)). 토큰·키 8자, 비밀번호 4자, PIN·인증번호 2자까지이다.
      - plain_token: 무슨 토큰인지 이름에 없는 값 (token, windowToken). 인증을 뜻하는 낱말이 이름(accessToken, session.token)이나 값 바로 앞의
        문구("access token: " + token, "Authorization: Bearer " + token)에 있으면 fail.
      - sealed_value: 암호화·해시한 값을 넣는 설정 저장 (Java·Kotlin). 저장하는 변수를 같은 메서드의 마지막 대입까지 따라가 encrypt·hash 등의 호출이
        만든 값일 때만이다 (value_origin.Tracer.sealed_keys). 평문이 들어갈 수 있는 갈래가 하나라도 있으면 fail.
      - schema_query: 표 목록(sqlite_master)을 묻는 SQL 문자열. 화면 입력·인텐트 값을 결합하면 fail.
      - inner_value: 따옴표로 감싼 자리에 넣는 값이 밖에서 온 문자열임이 보이지 않는 것 (Java·Kotlin). 화면 입력·인텐트·주소의 값과 메서드가 받은 String
        인자를 그대로 넣으면 fail.
      - public_token: 값에 공개용이라고 적힌 토큰 (role 이 anon 인 JWT, Mapbox 의 pk. 토큰).
      - single_block: 같은 메서드에서 한 블록만 넣는 AES/ECB/NoPadding (Java·Kotlin). 입력의 크기가 보이지 않으면 fail.
      - looped_block: 반복문 안에서 한 블록씩 넣는 AES/ECB/NoPadding. 자료를 옮겨 가며 잘라 그대로 넣는 반복(update(d, i, 16), copyOfRange(d, i, i + 16))은
        자료 전체를 넣는 ECB 이므로 fail 이고, 블록에 다른 값을 섞거나 고정된 버퍼를 되풀이해 넣는 반복(CMAC, CTR)이 이 규칙이다.
      - number_value: 따옴표 안에 결합한 변수가 숫자·논리값으로 선언된 것 (Java·Kotlin). 같은 문장에 문자열 변수도 있으면 fail.
      - session_name: 세션의 번호로만 읽히는 이름 (sessionId, gaSessionId). sessionToken, 로그인의 세션이라고 적은 이름(loginSessionId)과
        문구("JSESSIONID=" + sessionId, "Cookie: " + sessionId)는 fail.
      - constant_name: 비밀번호·토큰의 이름을 대문자로 적은 상수 (Error.WRONG_PASSWORD). 같은 파일에서 비밀값의 모양을 넣은 상수, API 키·비밀키의 상수,
        BuildConfig 의 상수는 fail.
      - object_value: 글·숫자가 아닌 객체로 선언한 변수 (MediaSession.Token sessionToken, MapPin pin). 선언이 보이지 않는 변수는 pin 만 해당한다 (Java·Kotlin).
      - other_input: 비밀값의 이름이 대상·대상을 만든 식·값 앞의 문구 어디에도 없는 화면 글 (button.getText()). etPassword.getText() 와
        "password: " + et.getText() 는 fail.
      - script_off: 같은 메서드에서 같은 WebSettings 의 JavaScript 를 끈 file 출처 설정 (Java·Kotlin). 어디서든 그 대상의 JavaScript 를 켜면 fail.
      - old_version: minSdk 보다 낮은 Android 버전에서만 실행되는 호출 (minSdk 24 의 if (SDK_INT < 22)). minSdk 를 모르면 fail.
    - exts: 점검 확장자 접미사 목록 (기본 DEFAULT_EXTS).
    - mode: match_is_fail(기본, 일치 → fail) | match_is_review(일치 → review) | match_is_pass(일치 → pass).
      match_is_fail 은 주석 처리된 코드(blank_dead_code)와 시험 소스의 일치를 세지 않으며, 그런 일치만 있으면 review 로 두고 그 줄을 증적에 남긴다.
    - fail_summary / pass_summary: 일치·불일치 시 요약의 관찰 사실 부분. 판단 절(→)이 없으면 기본 판단 절을 덧붙인다
      (fail: FAIL_JUDGEMENT, review: REVIEW_JUDGEMENT, 미발견 pass: ABSENT_JUDGEMENT); 기존 화살표는 중복하지 않는다.
    - absent_status / absent_summary: 일치가 없을 때의 상태와 요약.
      match_is_fail·match_is_review: pass(기본) | review | fail, absent_summary 가 없으면 pass_summary 를 사용.
      match_is_pass: review(기본) | fail.
    - max_hits: 증적으로 남길 일치 줄 수 (기본 50). counts 는 전체 일치 줄 수를 패턴 설명별로 집계한다.
    - max_files: 점검 파일 수 상한 (기본 MAX_FILES). 초과 시 일부 점검임을 요약·증적에 남기고, 일치가 없으면 review.
    - exclude_dirs: 트리 어디서나 제외할 디렉터리 이름 목록 (기본 EXCLUDE_DIRS 에 추가).
      라이브러리 이름(google, facebook 등)과 같은 디렉터리가 앱 패키지 안에 있으면 그 코드 파일은 제외하지 않는다.
    - exclude_prefixes: 제외할 루트 기준 경로 접두사 목록 (POSIX, 예: "sources/kotlin"; 해당 경로와 그 하위 전체).
    - framework_neutral: true 이면 Flutter·React Native 등 프레임워크 로직 미점검, smali·디컴파일 실패를 이유로 확인필요로 두지 않는다
      (매니페스트·NSC 등 플랫폼 선언만 보는 행 전용).
    - usage_patterns: patterns 와 같은 형식에 safe·requires·target_sdk_max 를 더 받는다. patterns 일치가 없을 때 앱·소유 미상 클래스에서
      찾으며, 약점과 관련된 API 의 사용을 표기와 무관하게 넓게 적고(클래스·메서드 이름 단위) 안전한 형태를 safe 로 뺀다. 하나라도 남으면
      미발견을 근거로 쓰지 않고 review (호출부를 증적에 남긴다). 줄이 아니라 파일 전체에서 찾으므로 공백·줄바꿈은 정규식이 다룬다.
      match_is_fail 이 취약으로 끝나면 판정·건수·요약은 그대로 두고 나머지 호출을 증적 뒤에 덧붙인다 (_other_calls).
      - safe: 값이 안전하다고 코드에서 확인되는 형태의 정규식 또는 그 목록. 호출 위치가 그 일치 안에 있으면 세지 않는다. 앞쪽 문맥까지 적을 때는
        호출 부분을 (?P<use>...) 로 묶는다 (예: nextBytes\\((\\w+)\\)(?s:.{0,800}?)(?P<use>GCMParameterSpec\\(\\d+, \\1\\))).
      - requires: 파일에 이 정규식이 있을 때만 적용한다 (query( 처럼 여러 클래스가 쓰는 이름의 구분).
      - target_sdk_max: 앱의 targetSdk 가 이 값 이하이거나 미확인일 때만 적용한다 (기본값이 바뀐 플랫폼 설정).
      - library: true 이면 알려진 라이브러리 코드에서도 찾는다. SDK 가 켠 기능도 앱의 노출면이 되는 설정(WebView 의 JavaScript 등)에만 쓴다.
      - unseen_class: true 이면 그룹 (?P<cls>...) 의 클래스 본문이 점검한 앱·소유 미상 파일에 없을 때만 센다 (본문이 있으면 본문의 호출로 판단한다).
    - review_patterns: usage_patterns 와 같은 형식. patterns 일치와 무관하게 앱·소유 미상 클래스에서 항상 찾는다. patterns 로 판정이 끝나는 행에서
      따로 확인할 코드(보호가 빠진 곳, 값의 출처가 다른 줄에 있는 호출)를 적는다. 하나라도 있으면 match_is_pass 와 미발견은 review 이고,
      fail·review 는 상태를 바꾸지 않고 증적과 요약에 덧붙인다. 라이브러리가 배포하는 리소스 파일은 제외한다. 주석·시험 소스·데이터 파일
      (.json·.txt·.csv, 라이선스와 빌드·Firebase 설정 파일은 제외)에만 있는 일치는 세지 않되 미발견과 구현 흔적을 review 로 두고 그 줄을 증적에 남긴다.
      match_is_fail 의 patterns 원소를 regex·desc 가 같은 library: true 원소로 다시 적으면, 알려진 라이브러리 코드의 일치는 취약이 아니라 review 의
      근거가 된다 (라이브러리가 자기 시험용으로 넣어 둔 개인키처럼 앱의 값인지 알 수 없는 것). 앱·소유 미상 코드의 일치는 그대로 취약으로 센다.
    - review_summary: review_patterns 일치의 요약 (<관찰 사실> → <영향/판단>). review_patterns 와 함께 필요하다.
    - shipped_comments: true 이면 원문 그대로 배포되는 파일(에셋·res/raw)의 주석도 취약 근거로 센다 (match_is_fail 전용, 값의 노출 자체가 점검 대상인 행).
    - app_code_only: true 이면 알려진 라이브러리 코드의 일치를 앱의 사용으로 세지 않는다 (match_is_fail·match_is_review 전용, match_is_pass 는 항상
      그렇다). 라이브러리에만 있으면 미발견과 같게 두되 pass 는 보조 근거이며, 그 건수를 증적에 남긴다. SDK 의 동작이 점검 대상인 행에는 쓰지 않는다.
      library_review 와 함께 쓰면 라이브러리에만 있는 일치는 미발견이 아니라 review 이고, 앱의 일치가 있으면 라이브러리의 일치를 빼고 센다.
    - library_review: true 이면 일치가 모두 알려진 라이브러리 코드일 때 fail 대신 review 로 둔다 (match_is_fail 전용, 앱의 입력이 닿아야 약점인 호출).
    - unknown_review: true 이면 앱 패키지의 코드가 있는 트리에서 일치가 모두 그 패키지 밖(소유 미상·라이브러리)일 때 fail 대신 review 로 둔다
      (match_is_fail 전용). 앱 패키지를 모르거나 그 코드가 없으면 그대로 fail 이다.
    - fail_as_review: 취약으로 끝날 결과를 review 로 낮추고 요약의 판단 절로 쓰는 문구 (match_is_fail 전용). 이름만 보고 실제로 쓰이는 값은 다른
      점검이 정하는 행에 쓴다. 해롭지 않은 값·대상의 출처·주석을 가르는 규칙과 증적의 순서는 그대로이다.
    - typed_summary: 입력 칸의 비밀값(etPassword.getText())이나 코드에 적은 비밀번호를 암호화하지 않은 저장소(SharedPreferences, SQLite, 파일, UserDefaults)에
      넣는 호출이 앱·소유 미상 코드에 있으면 이 요약으로 fail (match_is_fail·match_is_review, fail_as_review 보다 앞선다). 값과 저장소가 모두 코드에
      드러난 호출만이며 저장소는 patterns 의 origin 으로 가른다. 이름만 아는 값과 다른 함수(암호화일 수 있다)를 거친 값은 아니다. 외부 저장소의
      파일(getExternalFilesDir, /sdcard)에 쓰는 호출은 넣지 않는다.
    - typed_shared: true 이면 typed_summary 가 외부 저장소의 파일에 쓰는 호출만 센다 (외부 저장소를 점검하는 항목의 행).
    - script_patterns: true 이면 patterns 가 JS·TS·Dart 문법도 다룬다. 없으면 React Native·Cordova·Flutter 앱의 미발견은 JS·Dart 를 읽었어도 review.
    - smali_patterns: true 이면 patterns 가 smali 문법도 다룬다. 없으면 smali 로만 있는 앱 클래스가 하나라도 있을 때 미발견은 review.
    - native_patterns: patterns 와 같은 형식. 앱 클래스가 네이티브 메서드를 선언하거나 앱 라이브러리를 부르면 앱 자체 라이브러리(lib/<abi>/*.so, 트리 또는
      target.apk)의 문자열과 앱의 C·C++ 소스에서 찾고, 일치하면 미발견을 근거로 쓰지 않고 review. 부르는 라이브러리가 없어도 review.
    - native_opaque: true 이면 라이브러리에 정적으로 넣을 수 있어 이름이 없다는 사실로 부재를 증명할 수 없는 기능(암호·난수 등)의 행이다.
      앱이 네이티브 코드를 부르고 그 구현의 소스가 트리에 없으면 관련 이름이 없어도 review.

    일치가 없어도 다음이면 미발견을 근거로 쓰지 않고 review: 읽은 파일 0개, 크기 상한 초과로 빠진 코드·설정 파일, 앱 코드 미확보
    (패킹·디컴파일 실패 등), smali 로만 있거나 디컴파일에 실패한 앱 클래스, 프레임워크 로직 미점검, 읽지 못한 파일. 트리가 앱 전체인지
    대조할 매니페스트·APK(iOS 는 앱 번들·IPA)가 없으면 미발견 pass 는 보조 근거이다.
    match_is_pass 는 앱 코드의 일치만 근거로 쓴다. 소유 미상 패키지에만 있으면 보조 근거이고, 알려진 라이브러리(AndroidX·Material 의
    리소스 포함)·주석·import 문·시험 소스·다른 플랫폼 파일에만 있으면 일치 없음과 같은 상태로 둔다 (증적에 그 위치를 남긴다).
    증적은 모드와 무관하게 앱 코드, 소유 미상, 라이브러리 순서이고, 일치에 라이브러리 코드가 섞이면 그 건수를 요약에 적는다.
    """
    root = params.get("root") or ctx.target.source_dir
    if not root or not Path(root).is_dir():
        return skipped("target.source_dir (jadx/apktool 출력 또는 소스 디렉터리) 가 설정되지 않음")
    patterns = params.get("patterns") or []
    if not patterns:
        return skipped("patterns 파라미터가 비어 있음")
    exts = code_scope.effective_exts(params.get("exts") or DEFAULT_EXTS)
    mode = params.get("mode", "match_is_fail")
    pass_mode = mode == "match_is_pass"
    max_files = int(params.get("max_files", MAX_FILES))
    exclude_prefixes = normalize_prefixes(params.get("exclude_prefixes"))
    absent = str(params.get("absent_status") or ("review" if pass_mode else "pass"))
    if not pass_mode and absent not in ABSENT_STATUSES:
        return errored(f"absent_status 값 오류 ({absent!r}) → {' | '.join(ABSENT_STATUSES)} 중 하나로 수정 필요")
    harmless = params.get("harmless") or []
    if unknown := [str(name) for name in harmless if name not in HARMLESS]:
        return errored(f"harmless 값 오류 ({', '.join(unknown)}) → {' | '.join(HARMLESS)} 중에서 수정 필요")
    stats = WalkStats()
    exclude_dirs = set(params.get("exclude_dirs") or [])
    scope = code_scope.assess(ctx.target, root)

    def origin(rel: str) -> str:
        return "library" if LIBRARY_RESOURCE_RX.search(rel) else scope.origin(rel)

    compiled: dict[str, Any] = {}
    for key, build in (("patterns", _compile), ("usage_patterns", _compile_usages), ("review_patterns", _compile_usages), ("native_patterns", _compile)):
        try:
            compiled[key] = build(params.get(key) or [])
        except (re.error, KeyError, TypeError, AttributeError) as e:
            return errored(f"{key} 정규식 오류 ({e}) → 체크리스트 파라미터 수정 필요")
    usages, native = compiled["usage_patterns"], compiled["native_patterns"]
    counted = {(rx.pattern, desc) for rx, desc in compiled["patterns"]} if mode == "match_is_fail" else set()
    asked = [replace(u, library_only=u.library and (u.rx.pattern, u.desc) in counted) for u in compiled["review_patterns"]]
    try:
        hits, counts = grep_dir(root, patterns, exts, int(params.get("max_hits", 50)), exclude_dirs, stats=stats, max_files=max_files,
                                exclude_prefixes=exclude_prefixes,
                                extra_files=scope.hidden_app_files(exts, exclude_dirs, exclude_prefixes),
                                last=lambda rel: ORIGIN_ORDER.index(origin(rel)),
                                excluded=scope.unproven_reason if pass_mode else None,
                                unshipped=scope.is_test_source if mode == "match_is_fail" else None,
                                shipped_comments=params.get("shipped_comments") is True,
                                owned=(lambda rel: origin(rel) != "library") if mode == "match_is_fail" else None,
                                only_owned=params.get("app_code_only") is True and params.get("library_review") is not True,
                                reviewed=frozenset(u.rx.pattern for u in asked if u.library_only), harmless=harmless,
                                min_sdk=getattr(_manifest(ctx, root), "min_sdk", None) if "old_version" in harmless else None)
    except (re.error, KeyError, TypeError) as e:
        return errored(f"patterns 정규식 오류 ({e}) → 체크리스트 파라미터 수정 필요")
    total = sum(counts.values())
    found = {o: sum(n for rel, n in stats.hit_files.items() if origin(rel) == o) for o in ORIGIN_ORDER}
    library = found["library"]
    library_note: list[str] = []
    sdk_only = params.get("library_review") is True and library == total
    if library and not pass_mode and params.get("app_code_only") is True and not sdk_only:      # 증적은 앱, 소유 미상, 라이브러리 순서이므로 앞부분이 앱의 일치이다
        library_note = [f"알려진 라이브러리 코드의 일치 {library}건은 앱의 사용으로 세지 않음"
                        + (f" (예: {hits[total - library]})" if len(hits) > total - library else "")]
        total -= library
        hits, counts = hits[:total], {}
        for rel, tally in stats.file_counts.items():
            for desc, n in tally.items() if origin(rel) != "library" else ():
                counts[desc] = counts.get(desc, 0) + n
    summary_counts = _tally(counts)
    data: dict[str, Any] = {"counts": counts, "scanned": stats.count, "truncated": stats.truncated, "library_hits": library}
    asks = _find_usages(root, _applicable(ctx, root, scope, asked), stats.files, scope, origin, stats) if asked else []
    if stats.traced_lines:                                       # 호출에 닿아 이미 센 상수는 사용처가 드러나지 않는 코드로 다시 적지 않는다
        settled = stats.traced_lines & (stats.hit_lines | {_place(line) for _, line in stats.spared})
        asks = [line for line in asks if _place(line) not in settled]
    ask, ask_judgement = "", REVIEW_JUDGEMENT
    if asks:
        data["review_hits"] = len(asks)
        described: dict[str, int] = {}
        for line in asks:
            desc = line[1:line.index("] ")]
            described[desc] = described.get(desc, 0) + 1
        fact, _, judgement = str(params.get("review_summary") or "확인할 코드 발견").partition("→")
        ask, ask_judgement = f"{fact.strip()} ({len(asks)}건: {_tally(described)})", judgement.strip() or REVIEW_JUDGEMENT
        asks = asks[:int(params.get("max_hits", 50))]
    partial = f" (파일 수 상한 {max_files:,}개 초과, {stats.count:,}개 파일만 일부 점검)" if stats.truncated else ""
    scope_line = f"점검 파일 {stats.count:,}개" + ("; 파일 수 상한 초과로 일부만 점검" if stats.truncated else "")
    aside = _aside_rows(stats, 5)
    if stats.aside:
        data["aside_hits"] = sum(n for _, n, _ in stats.aside)
    if stats.doubts or stats.spared:
        data["doubt_hits"] = len(stats.doubts) + len(stats.spared)
    if stats.excluded:
        data["excluded_hits"] = sum(n for _, n, _ in stats.excluded)
    if params.get("typed_summary") and (stored := _typed_stores(root, stats.files, scope, origin, _Rules(patterns).origins.values(),
                                                                params.get("typed_shared") is True)):
        data["typed_hits"] = len(stored)
        fact, _, judgement = str(params["typed_summary"]).partition("→")
        facts = [f"{fact.strip()} ({len(stored)}건)"]
        if total:
            facts.append(f"{str(params.get('fail_summary', '취약 패턴 발견')).split('→', 1)[0].strip()} ({total}건: {summary_counts})")
        places = {m.groups() for line in stored if (m := _PLACE_RX.match(line))}
        rest = [line for line in hits + asks if not ((m := _PLACE_RX.match(line)) and m.groups() in places)]
        return failed(ensure_judgement(f"{'; '.join(facts + [ask] * bool(ask))} → {judgement.strip()}", FAIL_JUDGEMENT) + partial,
                      stored[:int(params.get("max_hits", 50))] + rest + library_note + aside + ([scope_line] if stats.truncated else []), **data)
    if stats.truncated and not hits and not asks:
        return review(f"파일 수 상한({max_files:,}개) 초과로 {stats.count:,}개 파일만 점검, 패턴 미발견 → 전체 점검 미완료, "
                      f"exclude_dirs/exclude_prefixes/root 로 범위 축소 후 재점검", [scope_line] + aside, **data)

    def unproven(msg: str, evidence: list[str]) -> Any:
        return _unproven(ctx, params, scope, stats, exts, exclude_dirs, exclude_prefixes, usages, native, msg, evidence, data)

    if pass_mode:
        excluded = [f"구현 근거에서 제외 ({reason} {n}건): {line}" for reason, n, line in stats.excluded[:5]]
        if found["app"] or found["unknown"]:
            hits = hits[:total - library]                        # 라이브러리 줄은 건수로만 알린다
            fact = (f"{params.get('pass_summary', '관련 구현 흔적 발견')} ({total - library}건"
                    + (f", 라이브러리 {library}건 제외" if library else "") + ")")
            if asks:
                return review(f"{fact.split('→', 1)[0].strip()}; {ask} → {ask_judgement}" + partial, asks + hits + aside, **data)
            if stats.aside:
                gap, action, rows = _aside_gap(stats, len(stats.aside))
                return review(f"{fact.split('→', 1)[0].strip()}; {gap} → {action}" + partial, rows + hits, **data)
            observed = ensure_judgement(fact, PRESENT_JUDGEMENT) + partial
            if found["app"]:
                return passed(observed, hits, **data)
            data["unknown_hits"] = found["unknown"]
            return supported(observed, hits + [f"일치 {found['unknown']}건의 클래스가 앱 패키지도 알려진 라이브러리도 아님 → 앱 코드의 구현인지 미확인, "
                                               f"클래스 소유 확인 필요"], **data)
        msg = ensure_judgement(str(params.get("absent_summary", "관련 구현 흔적을 찾지 못함")), MISSING_JUDGEMENT)
        if library:
            msg = f"관련 이름이 라이브러리 코드에만 존재 ({library}건), 앱 코드의 호출 미확인 → {MISSING_JUDGEMENT}"
            hits = hits + [f"{scope_line}, 일치 {library}건 모두 라이브러리 패키지"]
        hits = hits + excluded
        if asks:
            msg, hits = f"{msg.split('→', 1)[0].strip()}; {ask} → {ask_judgement}", asks + hits
        if (result := unproven(msg, hits or [scope_line])) is not None:
            return result
    elif hits:
        owner = ("" if not library else f", 라이브러리 코드 {library}건 제외" if library_note
                 else ", 모두 라이브러리 코드" if library == total else f", 라이브러리 코드 {library}건 포함")
        said = str(params.get("fail_summary", "취약 패턴 발견"))
        softer = LIBRARY_JUDGEMENT if sdk_only else str(params.get("fail_as_review") or "").strip()
        if params.get("unknown_review") is True and not sdk_only and scope.app_files and not found["app"]:
            owner, softer = f", 앱 패키지 밖의 코드 {total}건" + (f" 중 라이브러리 {library}건" if library else ""), UNKNOWN_JUDGEMENT
        observed = f"{said.split('→', 1)[0].strip() + ' → ' + softer if softer else said} ({total}건{owner}: {summary_counts})"
        if asks:
            fact, arrow, judgement = observed.partition(" → ")
            observed = f"{fact}; {ask}{arrow}{judgement}"
        others: list[str] = []
        if mode == "match_is_fail" and usages:
            others = _other_calls(root, _find_usages(root, _applicable(ctx, root, scope, usages), stats.files, scope), stats, hits + asks,
                                  int(params.get("max_hits", 50)), data)
        evidence = hits + asks + others + library_note + aside + ([scope_line] if stats.truncated else [])
        if mode == "match_is_review" or softer:
            return review(ensure_judgement(observed, REVIEW_JUDGEMENT) + partial, evidence, **data)
        return failed(ensure_judgement(observed, FAIL_JUDGEMENT) + partial, evidence, **data)
    else:
        msg = ensure_judgement(str(params.get("absent_summary") or params.get("pass_summary", "취약 패턴 없음")), ABSENT_JUDGEMENT)
        if asks:
            msg, hits = f"{ask} → {ask_judgement}", asks + library_note
        if (result := unproven(msg, hits or [scope_line] + library_note)) is not None:
            return result
    evidence = hits or [scope_line]
    if asks:
        return review(msg + partial, evidence, **data)
    limits = library_note + code_scope.support_limits(scope, exts)          # 라이브러리의 일치가 앱에 쓰이는지 모르므로 pass 는 보조 근거까지만
    if absent == "fail" and not limits:
        return failed(msg, evidence, **data)
    if absent != "pass" or pass_mode:                            # 트리가 앱 전체인지 모르면 미발견을 취약의 근거로도 쓰지 않는다
        return review(msg, evidence + limits, **data)
    return supported(msg, evidence + limits, **data) if limits else passed(msg, evidence, **data)


def _doubt_rows(stats: WalkStats, limit: int) -> list[str]:
    return [f"취약 근거에서 제외 ({why}): {line}" for _, why, line in stats.doubts[:limit]] + (list(stats.guarded_at.values()) if stats.doubts else [])


def _spared_gaps(stats: WalkStats, limit: int) -> list[tuple[str, str, list[str]]]:
    """값이 해롭지 않은 일치의 규칙별 (관찰 사실, 조치, 증적 줄)."""
    return [(f"취약 근거에서 제외한 일치 {len(lines)}건 ({rule.why})", rule.action, [f"취약 근거에서 제외 ({rule.why}): {line}" for line in lines[:limit]])
            for name, rule in HARMLESS.items() if (lines := [line for of, line in stats.spared if of == name])]


def _aside_rows(stats: WalkStats, limit: int) -> list[str]:
    """취약 근거에서 뺀 일치의 증적 줄: 대상의 출처나 해롭지 않은 값 때문에 뺀 일치, 주석·시험 소스·데이터 파일의 일치."""
    return _doubt_rows(stats, limit) + [line for gap in _spared_gaps(stats, limit) for line in gap[2]] + _aside_gap(stats, limit)[2]


def _aside_gap(stats: WalkStats, limit: int) -> tuple[str, str, list[str]]:
    """배포되는 코드에 없는 일치의 (관찰 사실, 조치, 증적 줄)."""
    where = "·".join(sorted({reason for reason, _, _ in stats.aside}, reverse=True))
    return (f"{where}에만 있는 일치 {sum(n for _, n, _ in stats.aside)}건", "배포되는 코드에서도 쓰이는지 확인",
            [f"취약 근거에서 제외 ({reason} {n}건): {line}" for reason, n, line in stats.aside[:limit]])


_PLACE_RX = re.compile(r"\[[^\]]*\] (.+?):(\d+): ")           # 증적 줄의 위치: [설명] 상대경로:줄번호: 내용


def _place(line: str) -> tuple[str, int]:
    m = _PLACE_RX.match(line)
    return (m.group(1), int(m.group(2))) if m else ("", 0)


_ASSIGNED_RX = re.compile(r"(?<![\w$.])(?:this\.)?([A-Za-z_$][\w$]{0,80})\s{0,20}(?::[^=\n]{1,80})?=(?!=)")
_BRACKET_RX = re.compile(r"[(){}]")
_SCOPED_RX = re.compile(r"\.\s{0,5}(?:apply|also|let|run)\s{0,5}\{[^{}]{0,80}$")        # 만든 객체를 바로 쓰는 Kotlin 블록의 시작
CALL_ROWS, OBJECT_ROWS = 20, 40            # 호출 하나가 이어지는 줄 수, 만든 객체의 첫 사용을 찾는 줄 수의 상한


def _is_counted(rows: list[str], start: int, weak: set[int]) -> bool:
    """start 줄에서 시작한 호출이 취약으로 센 줄(weak)과 같은 호출인지: 여러 줄로 쓴 호출의 뒷줄을 셌거나, 그 줄에서 만든 객체를
    처음 쓰는 줄을 셌으면(KeyGenerator g = …; g.init(64)) 같은 호출이다."""
    opened: list[str] = []
    more, end = True, start
    for n, row in enumerate(rows[start - 1:start - 1 + CALL_ROWS], start):
        if not more and not row.lstrip().startswith((".", "?.")):
            break
        code, end = _LITERALS_RX.sub("", row[:WINDOW]), n
        for mark in _BRACKET_RX.findall(code):
            if mark in "({":
                opened.append(mark)
            elif opened:
                opened.pop()
        more = opened[-1:] == ["("] or _SCOPED_RX.search(code) is not None       # 람다의 본문은 다른 호출이다
    if any(start < n <= end for n in weak):
        return True
    if (made := _ASSIGNED_RX.search(rows[start - 1][:WINDOW])) is None:
        return False
    used = re.compile(rf"(?<![\w$.])(?:this\.)?{re.escape(made.group(1))}(?:!!|\?)?\.")
    return next((n in weak for n, row in enumerate(rows[end:end + OBJECT_ROWS], end + 1) if used.search(row[:WINDOW])), False)


def _other_calls(root: str, calls: list[str], stats: WalkStats, shown: list[str], limit: int, data: dict[str, Any]) -> list[str]:
    """취약으로 판정한 행에서 usage_patterns 로 찾은 나머지 호출의 증적 줄. 약점의 건수·요약·판정에는 넣지 않는다.
    취약으로 센 호출과 증적에 이미 적은 줄은 빼고, 증적 전체가 limit 를 넘지 않는 만큼만 적는다."""
    known = stats.hit_lines | stats.traced_lines | {_place(line) for line in shown}
    left = [(line, *_place(line)) for line in calls if _place(line) not in known]
    weak: dict[str, set[int]] = {rel: set() for _, rel, _ in left}
    for rel, n in stats.hit_lines:
        if rel in weak:
            weak[rel].add(n)
    rows = {rel: (read_text_cached(os.path.join(root, rel)) or "").split("\n") for rel, lines in weak.items() if lines}
    calls = [line for line, rel, n in left if rel not in rows or not _is_counted(rows[rel], n, weak[rel])]
    if not calls:
        return []
    data["other_calls"] = len(calls)
    listed = calls[:max(0, limit - len(shown))]
    cut = "" if len(listed) == len(calls) else f", 앞 {len(listed)}건 표시" if listed else f", 증적 상한 {limit}줄로 목록 생략"
    return [f"그 밖의 확인 대상 호출 {len(calls)}건 (안전 여부가 코드에 드러나지 않음)" + cut, *listed]


def _tally(counts: dict[str, int]) -> str:
    """요약에 적는 패턴 설명별 건수 (많은 순으로 6종)."""
    return ", ".join(f"{k}: {v}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1])[:6])


def _unproven(ctx: CheckContext, params: dict, scope: code_scope.CodeScope, stats: WalkStats, exts: tuple[str, ...], exclude_dirs: set[str],
              prefixes: tuple[str, ...], usages: list[Usage], native: list[tuple[re.Pattern, str]],
              msg: str, evidence: list[str], data: dict[str, Any]) -> Any:
    """미발견(또는 라이브러리 일치만 있음)을 근거로 쓸 수 없는 범위가 있으면 review 결과, 충분하면 None."""
    root = params.get("root") or ctx.target.source_dir
    observed = msg.split("→", 1)[0].strip()
    gaps: list[tuple[str, str, list[str]]] = []
    if gap := code_scope.absence_gap(scope, exts, stats.files, framework_neutral=bool(params.get("framework_neutral")), exclude_dirs=exclude_dirs,
                                     prefixes=prefixes, script_patterns=params.get("script_patterns") is True,
                                     smali_patterns=params.get("smali_patterns") is True):
        gaps.append(gap)
    limit = int(params.get("max_hits", 50))
    if stats.doubts:
        gaps.append((f"대상이 보호되었거나 출처가 드러나지 않는 일치 {len(stats.doubts)}건", "대상을 만드는 코드 확인", _doubt_rows(stats, limit)))
    gaps += _spared_gaps(stats, limit)
    if stats.aside:
        gaps.append(_aside_gap(stats, limit))
    usages = _applicable(ctx, root, scope, usages)
    if usages and (calls := _find_usages(root, usages, stats.files, scope)):
        data["usage_hits"] = len(calls)
        gaps.append((f"안전 여부가 코드에 드러나지 않는 관련 호출 {len(calls)}건", "호출부의 실제 값 확인", calls[:int(params.get("max_hits", 50))]))
    opaque = params.get("native_opaque") is True
    if native or opaque:
        found = _native_gaps(root, native, stats.files, scope, opaque)
        gaps += found
        if names := sum(line.startswith("[") for _, _, lines in found for line in lines):          # `[설명] 라이브러리: 이름` 줄
            data["native_hits"] = names
    # 번들·에셋 데이터의 이진 파일은 프레임워크 판단에서 다루거나 코드·설정이 아니므로 제외
    unread = [r for r in stats.unread if not r.endswith(code_scope.EXT_COMPANIONS[".js"]) and not code_scope.is_data_asset(r)]
    if unread:
        gaps.append((f"텍스트로 읽지 못한 파일 {len(unread)}개", "디코딩 여부 확인 후 재점검",
                     [f"텍스트로 읽지 못한 파일 {len(unread)}개: {code_scope.shorten(unread)}"]))
    if not gaps:
        return None
    reason = data["unproven"] = ", ".join(g[0] for g in gaps)
    action = ", ".join(dict.fromkeys(g[1] for g in gaps[:2]))
    return review(f"{observed}; {reason} → {action}" if observed else f"{reason} → {action}", evidence + [line for g in gaps for line in g[2]], **data)


# --- 난독화 추정 -----------------------------------------------------------

MIN_OBF_SAMPLE = 10                                  # 비율 판정에 필요한 최소 클래스 수
FULL_OBF_RATIO = 0.8                                 # 앱 코드가 난독화됐다고 볼 짧은 이름의 비율. threshold 와의 사이는 일부 클래스만 바뀐 상태이다
GENERATED_STEMS = frozenset({"R", "BuildConfig", "Manifest"})   # 빌드 도구 생성 클래스 (항상 이름 유지)
LIB_PREFIXES = ("android/", "androidx/", "kotlin/", "kotlinx/", "com/google/", "okhttp3/", "okio/",
                "retrofit2/", "io/reactivex/", "org/", "javax/", "com/squareup/", "com/facebook/")
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
COMPONENT_TAGS = frozenset({"application", "activity", "activity-alias", "service", "receiver", "provider"})


def manifest_component_classes(manifest_path: str | Path, package: str = "") -> set[str]:
    """AndroidManifest.xml 에 선언된 컴포넌트 클래스(application/activity/service/receiver/provider) 경로 집합.
    매니페스트가 참조하는 클래스는 R8 이 이름을 유지해야 하므로 난독화 비율 표본에서 제외한다."""
    try:
        return component_classes(ET.parse(str(manifest_path)).getroot(), package)
    except (ET.ParseError, OSError):
        return set()


def component_classes(root: ET.Element, package: str = "") -> set[str]:
    """매니페스트 루트 요소에서 컴포넌트 클래스 경로 집합을 얻는다."""
    pkg = root.get("package") or package or ""
    out: set[str] = set()
    for el in root.iter():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag not in COMPONENT_TAGS:
            continue
        # activity-alias 의 name 은 클래스가 아니므로 targetActivity 만 사용
        for attr in (("targetActivity",) if tag == "activity-alias" else ("name",)):
            name = el.get(ANDROID_NS + attr) or el.get(f"android:{attr}")
            if not name:
                continue
            if name.startswith("."):
                name = pkg + name
            elif "." not in name and pkg:
                name = f"{pkg}.{name}"
            out.add(name.replace(".", "/"))
    return out


_COMPONENT_SUFFIXES = ("Activity", "Application", "Service", "Receiver", "Provider")
_ROOT_PACKAGE_RX = re.compile(r"defpackage|p\d{3}\w{0,2}")          # jadx 가 이름 없는(루트) 패키지에 붙이는 이름
# 두 글자보다 길어도 원래 이름이 아닌 모양: 클래스가 많은 앱의 세 글자 이름(aab), jadx --deobf 가 붙인 이름(C0001aa, InterfaceC0002b)
_RENAMED_RX = re.compile(r"[a-z][a-z0-9]{2}|(?:[A-Z]\w{2,40})?C\d{4,}\w{0,3}")


def _logic_classes(files: list[str], components: set[str]) -> list[str]:
    """앱 패키지 클래스 중 이름이 남는 이유가 매니페스트 선언인 것(컴포넌트와 그 내부 클래스)을 뺀 목록.
    컴포넌트 목록이 없으면 컴포넌트 관례 이름으로 구분한다."""
    out = []
    for rel in files:
        outer = rel.rsplit(".", 1)[0].split("$")[0]
        kept = any(outer.endswith(c) for c in components) if components else outer.endswith(_COMPONENT_SUFFIXES)
        if not kept:
            out.append(rel)
    return out


def _manifest_candidates(ctx: CheckContext, root: Path) -> list[Path]:
    cands = [Path(ctx.target.manifest)] if ctx.target.manifest else []
    cands += [root / "AndroidManifest.xml", root / "resources" / "AndroidManifest.xml"]
    return [c for c in cands if c.is_file()]


def _class_name(rel: str) -> str:
    return Path(rel).stem.split("$")[0]


def _short_name_stats(files: list[str]) -> tuple[int, int, float, list[str]]:
    short = 0
    sample: list[str] = []
    for rel in files:
        if len(_class_name(rel)) <= 2:
            short += 1
            if len(sample) < 5:
                sample.append(rel)
    total = len(files)
    return total, short, (short / total if total else 0.0), sample


@register("source.obfuscation", "클래스/파일명 길이 분포로 난독화 적용 여부 추정", ("android",))
def source_obfuscation(ctx: CheckContext, params: dict) -> Any:
    """취약은 앱 패키지에서 원래 이름을 유지한 클래스(컴포넌트 제외)를 min_sample 개 이상 직접 본 경우뿐이다. 앱 로직이 자바 밖에 있거나, 짧은 이름의
    클래스가 루트 패키지로 옮겨져 있거나, 남은 이름이 원래 이름의 모양이 아니면 비율이 낮아도 확인필요이다."""
    root = ctx.target.source_dir
    if not root or not Path(root).is_dir():
        return skipped("target.source_dir 가 설정되지 않음")
    threshold = float(params.get("threshold", 0.3))
    min_sample = int(params.get("min_sample", MIN_OBF_SAMPLE))
    pkg = ctx.target.package or ""
    pkg_path = pkg.replace(".", "/")
    rootp = Path(root)
    files, _ = list_files(root, (".smali", ".java", ".kt"))
    rels = [os.path.relpath(p, rootp).replace(os.sep, "/") for p in files]
    rels = [r for r in rels if _class_name(r) not in GENERATED_STEMS]
    scope = code_scope.assess(ctx.target, root)
    if not rels or not scope.visible:
        reasons = scope.reasons or ["분석할 클래스 파일(.smali/.java/.kt) 없음"]
        return review(f"앱 코드 미확보 ({reasons[0]}), 난독화 여부 판단 불가 → {scope.action}",
                      [f"앱 코드 미확보: {r}" for r in reasons] + [f"패커 이름 관측(참고): {p}" for p in scope.packers], scope="unseen")

    def elsewhere(evidence: list[str], **data: Any) -> Any:
        """앱 로직이 Dart·JS·C# 에 있으면 자바 클래스 이름은 로직 난독화의 근거도, 미적용의 근거도 아니다."""
        return review(f"자바 클래스 짧은 식별자 비율 {data['ratio']:.0%}, 앱 로직은 {', '.join(scope.frameworks)} 코드에 위치 → 해당 코드의 난독화 별도 확인",
                      evidence + [f"프레임워크 표식: {fw} ({code_scope.shorten(m, 2)})" for fw, m in scope.frameworks.items()], **data)

    def obfuscated(summary: str, evidence: list[str], classes: list[str], **data: Any) -> Any:
        if scope.frameworks:
            return elsewhere(evidence, **data)
        kept = [r for r in classes if len(_class_name(r)) > 2]
        if classes and 1 - len(kept) / len(classes) < FULL_OBF_RATIO:
            return review(f"앱 클래스 {len(classes)}개 중 {len(kept)}개의 원래 이름 유지 → 남은 클래스의 보안 로직 포함 여부와 keep 규칙 확인 후 난독화 범위 확정",
                          evidence + [f"원래 이름 유지: {r}" for r in kept[:20]], **data)
        return passed(summary, evidence, **data)

    components: set[str] = set()
    for mp in _manifest_candidates(ctx, rootp):
        components |= manifest_component_classes(mp, pkg)
        if components:
            break
    scoped_all = [r for r in rels if pkg_path and f"/{pkg_path}/" in f"/{r}"]
    excluded = [r for r in scoped_all if any(r.rsplit(".", 1)[0].endswith(c) for c in components)]
    scoped = [r for r in scoped_all if r not in set(excluded)]
    global_files = [r for r in rels if not any(seg in r for seg in LIB_PREFIXES)]
    # 재배치 클래스는 짧은 이름의 패키지나 루트에 놓인다. 제조사 이름이 남은 패키지의 짧은 이름은 SDK 자체 난독화일 수 있다
    moved = [r for r in global_files if len(_class_name(r)) <= 2
             and all(len(seg) <= 2 or _ROOT_PACKAGE_RX.fullmatch(seg) for seg in code_scope.class_path(r).split("/")[:-1])]
    own = _logic_classes(scoped, components)
    ev: list[str] = []

    if len(scoped) >= min_sample:
        total, short, ratio, sample = _short_name_stats(scoped)
        ev.append(f"앱 패키지({pkg}) 클래스 {total}개 중 짧은 이름(2자 이하) {short}개 → 비율 {ratio:.0%}"
                  + (f" (매니페스트 컴포넌트 {len(excluded)}개 제외)" if excluded else ""))
        if ratio >= threshold:
            return obfuscated(f"난독화 적용 추정 (앱 패키지 짧은 식별자 비율 {ratio:.0%}) → 식별자 난독화 확인, "
                              f"문자열·제어 흐름 보호는 수동 확인", ev + sample, own, ratio=ratio, scope="package")
        if scope.frameworks:
            return elsewhere(ev, ratio=ratio, scope="package")
        g_total, g_short, g_ratio, g_sample = _short_name_stats(global_files)
        outside_short = g_short - short
        if outside_short >= min_sample and g_ratio >= threshold or len(moved) >= min_sample:
            ev.append(f"앱 패키지 외 경로의 짧은 이름 클래스 {outside_short}개 (전체 비율 {g_ratio:.0%}) → "
                      f"패키지 재배치(-repackageclasses) 또는 앱 패키지 keep 규칙 추정")
            return review(f"앱 패키지 식별자 유지(짧은 식별자 비율 {ratio:.0%}), 앱 패키지 외 재배치된 짧은 식별자 {outside_short}개 → "
                          f"난독화 범위(keep 규칙) 수동 확인", ev + (moved[:5] or g_sample), ratio=ratio, global_ratio=g_ratio, scope="mixed")
        renamed = [r for r in own if _RENAMED_RX.fullmatch(_class_name(r))]
        if renamed and (short + len(renamed)) / total >= threshold:
            return review(f"앱 패키지 클래스 {total}개 중 {len(renamed)}개가 세 글자 이름이거나 jadx 가 다시 붙인 이름 → 식별자 난독화 적용 여부를 "
                          f"--deobf 없이 디컴파일한 결과로 확인", ev + renamed[:5], ratio=ratio, scope="package")
        named = [r for r in own if len(_class_name(r)) > 2]
        if len(named) < min_sample:
            return review(f"컴포넌트를 뺀 앱 클래스 중 원래 이름인 것이 {len(named)}개뿐 (기준 {min_sample}개) → 난독화 여부 수동 판단", ev + named, ratio=ratio, scope="package")
        return failed(f"난독화 미적용 추정 (앱 패키지 짧은 식별자 비율 {ratio:.0%} < {threshold:.0%}) → 역공학 난이도 낮음, "
                      f"R8/ProGuard 난독화 적용 필요", ev + named[:5], ratio=ratio, scope="package")

    if scoped_all:
        ev.append(f"앱 패키지 경로 클래스 {len(scoped_all)}개 중 매니페스트 컴포넌트 {len(excluded)}개 제외 → 표본 {len(scoped)}개 "
                  f"(기준 {min_sample}개 미만), 라이브러리 접두사 제외 전체 트리로 평가")
    if not global_files:
        return review("분석할 앱 클래스 파일 없음 (라이브러리 패키지만 존재) → 디컴파일 범위 확인 후 재점검", ev, scope="unseen")
    total, short, ratio, sample = _short_name_stats(global_files)
    ev.append(f"클래스 파일 {total}개 중 짧은 이름(2자 이하) {short}개 → 비율 {ratio:.0%} (라이브러리 접두사 제외 전체)")
    if ratio >= threshold:
        own_total, own_short, own_ratio, own_sample = _short_name_stats(own)
        if own_total and own_ratio < threshold:
            named = [r for r in own if r not in own_sample]
            return review(f"앱 패키지 식별자 유지 (컴포넌트 외 클래스 {own_total}개 중 짧은 이름 {own_short}개), 짧은 이름은 앱 패키지 밖에만 다수 → "
                          f"앱 코드와 SDK 중 어느 쪽의 난독화인지 수동 확인", ev + named[:5], ratio=ratio, scope="mixed")
        if not scoped_all or len(moved) < min_sample:
            why = "앱 패키지 클래스 미확인" if not scoped_all else "짧은 이름이 원래 이름의 패키지에 분포"
            return review(f"짧은 식별자 비율 {ratio:.0%}, {why} → 앱 코드와 SDK 중 어느 쪽의 난독화인지 수동 확인",
                          ev + sample, ratio=ratio, scope="tree")
        return obfuscated(f"난독화 적용 추정 (짧은 식별자 비율 {ratio:.0%}) (앱 패키지 외 루트 패키지로 재배치 추정) → 식별자 난독화 확인, "
                          f"문자열·제어 흐름 보호는 수동 확인", ev + sample,
                          moved + [r for r in own if r not in moved], ratio=ratio, scope="tree")
    if scope.frameworks:
        return elsewhere(ev, ratio=ratio, scope="tree")
    if total < min_sample:
        return review(f"클래스 표본 {total}개로 난독화 여부 판단 불가 → 디컴파일 범위 확인 후 수동 판단", ev, ratio=ratio, scope="tree")
    return review(f"앱 패키지에서 확인한 클래스 {len(scoped)}개 (기준 {min_sample}개), 앱 패키지 밖 짧은 식별자 비율 {ratio:.0%} → "
                  "앱 클래스가 놓인 패키지를 확인한 뒤 수동 판단", ev + sample, ratio=ratio, scope="tree")
