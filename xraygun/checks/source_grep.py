"""소스/디컴파일 결과 디렉터리에 대한 패턴 기반 정적 점검.

- iter_files / list_files: 파일 수 상한(MAX_FILES) 도달을 WalkStats.truncated 로 호출자에게 알린다 (조용한 절단 금지).
  list_files 는 디렉터리 mtime 서명으로 검증되는 짧은 캐시를 두어, 한 번의 전체 점검에서 수십 개 source.grep 스펙이
  같은 트리를 반복 순회하지 않게 한다. 제외는 디렉터리 이름(exclude_dirs, 트리 어디서나)과 루트 기준 경로 접두사
  (exclude_prefixes, 예: "sources/kotlin") 두 방식을 지원한다.
- grep_dir: 파일 내용을 한 번에 읽고 모든 패턴을 합친 정규식으로 후보 줄을 찾은 뒤 원 패턴으로 확정한다
  (줄 단위 파이썬 루프 대비 수 배 빠르며 판정 의미는 동일).
"""
from __future__ import annotations

import os
import re
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from .base import (
    CheckContext,
    ensure_judgement,
    errored,
    failed,
    mask,
    passed,
    register,
    review,
    skipped,
)

DEFAULT_EXTS = (".java", ".kt", ".smali", ".xml", ".js", ".ts", ".swift", ".m", ".h", ".plist",
                ".json", ".properties", ".gradle", ".cfg", ".txt", ".html", ".c", ".cpp")
EXCLUDE_DIRS = {".git", "build", "node_modules", ".gradle", ".idea", "__pycache__"}
MAX_FILE_BYTES = 2 * 1024 * 1024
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


def iter_files(root: str, exts: Iterable[str], exclude_dirs: set[str] | None = None, max_files: int = MAX_FILES,
               stats: WalkStats | None = None, accept: Callable[[str], bool] | None = None,
               exclude_prefixes: Iterable[str] | None = None) -> Iterator[str]:
    """root 아래 파일 경로를 순회한다. exts(확장자 접미사) 또는 accept(파일명 판정 함수) 로 필터링한다.

    exclude_dirs 는 트리 어디에 있든 이름이 같은 디렉터리를, exclude_prefixes 는 루트 기준 POSIX 경로 접두사
    (예: "sources/kotlin") 에 해당하는 디렉터리·파일을 순회에서 제외한다.
    max_files 를 초과하면 순회를 멈추고 stats.truncated 를 True 로 둔다. 호출자는 이를 판정에 반영해야 한다.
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
                if os.path.getsize(p) > MAX_FILE_BYTES:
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
        with open(path, encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except OSError:
        return None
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


# 시크릿 변수(…key/secret/password/pwd/token/salt/credential)에 따옴표 리터럴을 할당하는 구문: 엔트로피와 무관하게 값을 가린다
_SECRET_ASSIGN_RX = re.compile(
    r"(?i)\b[A-Za-z_][A-Za-z0-9_]*(?:key|secret|passw(?:or)?d|pwd|token|salt|credential)\s*=\s*@?([\"'])([^\"'\s]{6,})\1")


def redact_hit(line: str) -> str:
    """증적 발췌 한 줄(소스 코드)의 시크릿 형태 값을 마스킹한다.

    `secrets.secret_spans` 가 찾은 구간(API 키·토큰·JWT·`password=값`)을 ios.binary_strings 의 redact_secrets 와 같은 방식으로 가리되,
    소스 발췌문에 맞게 두 가지를 보정한다: 값 구간 끝의 닫는 따옴표·구문 구분자는 값이 아니므로 남기고(`"password=h******2";`), `password=" + pw`·
    `password=\\(pw)` 처럼 값 자리가 변수 참조·보간·빈 값인 키 포함 구간은 비밀값이 아니므로 그대로 둔다. 시크릿 변수에 할당된 따옴표
    리터럴(`DES_KEY = "12345678"`)은 엔트로피가 낮아도 `mask()` 로 가리고, 식별자 형태·자리표시자 값(`PREF_KEY_TOKEN = "auth_token"`)
    은 유지한다.
    """
    # 지연 import: secrets 가 source_grep(iter_files) 를 import 하므로 모듈 수준에서는 순환 참조가 된다
    from .adb import mask_match, mask_value
    from .secrets import _is_placeholder, secret_spans

    parts: list[str] = []
    pos = 0
    for start, end, keyed in secret_spans(line):
        while end > start and line[end - 1] in "\"'`;,)]}>":     # 닫는 따옴표·구문 구분자는 값이 아님
            end -= 1
        piece = line[start:end]
        if keyed:
            kv = re.match(r"^(.*?[=:]\s*)(.*)$", piece, re.DOTALL)
            if kv and _is_placeholder(kv.group(2)):
                continue
        if end <= start or start < pos:
            continue
        parts.append(line[pos:start])
        parts.append(mask_match(piece, keep_placeholders=True) if keyed else mask_value(piece))
        pos = end
    parts.append(line[pos:])
    out = "".join(parts)

    def _assign(m: re.Match) -> str:
        value = m.group(2)
        if _is_placeholder(value):
            return m.group(0)
        s, a, b = m.group(0), m.start(2) - m.start(), m.end(2) - m.start()
        return s[:a] + mask(value) + s[b:]

    return _SECRET_ASSIGN_RX.sub(_assign, out)


def _scan_content(content: str, rel: str, compiled: list[tuple[re.Pattern, str]], combined: re.Pattern | None,
                  hits: list[str], counts: dict[str, int], max_hits: int) -> None:
    def record(line: str, lineno: int, desc: str) -> None:
        counts[desc] = counts.get(desc, 0) + 1
        if len(hits) < max_hits:
            # 증적 형식은 ios.binary_strings 와 같은 "[설명] <위치>: <발췌>" (허용 화살표는 판정 문구의 → 뿐)
            hits.append(f"[{desc}] {rel}:{lineno}: {redact_hit(line.strip()[:160])}")

    if combined is None:
        for lineno, line in enumerate(content.splitlines(), 1):
            for rx, desc in compiled:
                if rx.search(line):
                    record(line, lineno, desc)
                    break
        return
    scanned_until = 0
    for m in combined.finditer(content):
        pos = max(m.start(), scanned_until)
        end = max(m.end(), m.start() + 1)
        while pos < end and pos <= len(content):
            line_start = content.rfind("\n", 0, pos) + 1
            line_end = content.find("\n", pos)
            if line_end < 0:
                line_end = len(content)
            line = content[line_start:line_end]
            for rx, desc in compiled:
                if rx.search(line):
                    record(line, content.count("\n", 0, line_start) + 1, desc)
                    break
            scanned_until = line_end + 1
            pos = scanned_until


def grep_dir(root: str, patterns: list[Any], exts: Iterable[str] = DEFAULT_EXTS,
             max_hits: int = 50, exclude_dirs: set[str] | None = None, stats: WalkStats | None = None,
             max_files: int = MAX_FILES, exclude_prefixes: Iterable[str] | None = None) -> tuple[list[str], dict[str, int]]:
    """root 아래 파일에서 패턴을 찾는다. 반환: (증적 줄 목록(max_hits 까지), 패턴 설명별 매치 줄 수).
    증적 한 줄은 "[설명] 상대경로:줄번호: 내용" 이다. 한 줄은 먼저 매치된 패턴 하나로만 집계한다.
    stats 를 주면 점검 파일 수와 절단 여부를 채운다.
    exclude_dirs(디렉터리 이름)·exclude_prefixes(루트 기준 경로 접두사) 는 순회에서 제외한다."""
    compiled = _compile(patterns)
    combined = _combine(compiled)
    hits: list[str] = []
    counts: dict[str, int] = {}
    rootp = Path(root)
    files, truncated = list_files(root, exts, exclude_dirs, max_files, exclude_prefixes=exclude_prefixes)
    if stats is not None:
        stats.count, stats.truncated = len(files), truncated
    for path in files:
        content = read_text_cached(path)
        if content is None:
            continue
        _scan_content(content, os.path.relpath(path, rootp), compiled, combined, hits, counts, max_hits)
    return hits, counts


# 체크리스트가 판단 절(→)을 생략한 요약에 덧붙이는 기본 판단 절
FAIL_JUDGEMENT = "소스 수정 전까지 노출 지속, 동적 점검으로 영향 확인"
REVIEW_JUDGEMENT = "사용 문맥·영향 수동 확인"
ABSENT_JUDGEMENT = "정적 패턴 기준 미발견, 동적 점검으로 보완"
PRESENT_JUDGEMENT = "실제 동작은 동적 점검으로 확인"
MISSING_JUDGEMENT = "미구현 가능성, 동적 점검으로 확인"
ABSENT_STATUSES = ("pass", "review", "fail")


@register("source.grep", "소스 디렉터리 정규식 패턴 점검 (mode: match_is_fail | match_is_review | match_is_pass)")
def source_grep(ctx: CheckContext, params: dict) -> Any:
    """소스/디컴파일 디렉터리에서 정규식 패턴을 찾아 모드별로 판정한다.

    params
    - root: 점검 디렉터리 (기본 target.source_dir). 없으면 skip.
    - patterns: 정규식 목록. 원소는 문자열 또는 {regex, desc, flags?("i")}. 비어 있으면 skip, 컴파일 오류는 error.
    - exts: 점검 확장자 접미사 목록 (기본 DEFAULT_EXTS).
    - mode: match_is_fail(기본, 일치 → fail) | match_is_review(일치 → review) | match_is_pass(일치 → pass).
    - fail_summary / pass_summary: 일치·불일치 시 요약의 관찰 사실 부분. 판단 절(→)이 없으면 기본 판단 절을 덧붙인다
      (fail: FAIL_JUDGEMENT, review: REVIEW_JUDGEMENT, 미발견 pass: ABSENT_JUDGEMENT); 기존 화살표는 중복하지 않는다.
    - absent_status / absent_summary: 일치가 없을 때의 상태와 요약.
      match_is_fail·match_is_review: pass(기본) | review | fail, absent_summary 가 없으면 pass_summary 를 사용.
      match_is_pass: review(기본) | fail.
    - max_hits: 증적으로 남길 일치 줄 수 (기본 50). counts 는 전체 일치 줄 수를 패턴 설명별로 집계한다.
    - max_files: 점검 파일 수 상한 (기본 MAX_FILES). 초과 시 일부 점검임을 요약·증적에 남기고, 일치가 없으면 review.
    - exclude_dirs: 트리 어디서나 제외할 디렉터리 이름 목록 (기본 EXCLUDE_DIRS 에 추가).
    - exclude_prefixes: 제외할 루트 기준 경로 접두사 목록 (POSIX, 예: "sources/kotlin"; 해당 경로와 그 하위 전체).
    """
    root = params.get("root") or ctx.target.source_dir
    if not root or not Path(root).is_dir():
        return skipped("target.source_dir (jadx/apktool 출력 또는 소스 디렉터리) 가 설정되지 않음")
    patterns = params.get("patterns") or []
    if not patterns:
        return skipped("patterns 파라미터가 비어 있음")
    exts = tuple(params.get("exts") or DEFAULT_EXTS)
    mode = params.get("mode", "match_is_fail")
    max_files = int(params.get("max_files", MAX_FILES))
    exclude_prefixes = normalize_prefixes(params.get("exclude_prefixes"))
    absent = str(params.get("absent_status") or ("review" if mode == "match_is_pass" else "pass"))
    if mode != "match_is_pass" and absent not in ABSENT_STATUSES:
        return errored(f"absent_status 값 오류 ({absent!r}) → {' | '.join(ABSENT_STATUSES)} 중 하나로 수정 필요")
    stats = WalkStats()
    try:
        hits, counts = grep_dir(root, patterns, exts, int(params.get("max_hits", 50)),
                                set(params.get("exclude_dirs") or []), stats=stats, max_files=max_files,
                                exclude_prefixes=exclude_prefixes)
    except (re.error, KeyError, TypeError) as e:
        return errored(f"patterns 정규식 오류 ({e}) → 체크리스트 파라미터 수정 필요")
    total = sum(counts.values())
    summary_counts = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1])[:6])
    data: dict[str, Any] = {"counts": counts, "scanned": stats.count, "truncated": stats.truncated}
    partial = f" (파일 수 상한 {max_files:,}개 초과, {stats.count:,}개 파일만 일부 점검)" if stats.truncated else ""
    scope_line = f"점검 파일 {stats.count:,}개" + ("; 파일 수 상한 초과로 일부만 점검" if stats.truncated else "")
    if stats.truncated and not hits:
        return review(f"파일 수 상한({max_files:,}개) 초과로 {stats.count:,}개 파일만 점검, 패턴 미발견 → 전체 점검 미완료, "
                      f"exclude_dirs/exclude_prefixes/root 로 범위 축소 후 재점검", [scope_line], **data)
    if mode == "match_is_pass":
        if hits:
            observed = f"{params.get('pass_summary', '관련 구현 흔적 발견')} ({total}건)"
            return passed(ensure_judgement(observed, PRESENT_JUDGEMENT) + partial, hits, **data)
        msg = ensure_judgement(str(params.get("absent_summary", "관련 구현 흔적을 찾지 못함")), MISSING_JUDGEMENT)
        return failed(msg, **data) if absent == "fail" else review(msg, **data)
    if hits:
        observed = f"{params.get('fail_summary', '취약 패턴 발견')} ({total}건: {summary_counts})"
        evidence = hits + ([scope_line] if stats.truncated else [])
        if mode == "match_is_review":
            return review(ensure_judgement(observed, REVIEW_JUDGEMENT) + partial, evidence, **data)
        return failed(ensure_judgement(observed, FAIL_JUDGEMENT) + partial, evidence, **data)
    msg = ensure_judgement(str(params.get("absent_summary") or params.get("pass_summary", "취약 패턴 없음")), ABSENT_JUDGEMENT)
    if absent == "fail":
        return failed(msg, [scope_line], **data)
    if absent == "review":
        return review(msg, [scope_line], **data)
    return passed(msg, **data)


# --- 난독화 추정 -----------------------------------------------------------

MIN_OBF_SAMPLE = 10                                  # 비율 판정에 필요한 최소 클래스 수
GENERATED_STEMS = frozenset({"R", "BuildConfig", "Manifest"})   # 빌드 도구 생성 클래스 (항상 이름 유지)
LIB_PREFIXES = ("android/", "androidx/", "kotlin/", "kotlinx/", "com/google/", "okhttp3/", "okio/",
                "retrofit2/", "io/reactivex/", "org/", "javax/", "com/squareup/", "com/facebook/")
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
COMPONENT_TAGS = frozenset({"application", "activity", "activity-alias", "service", "receiver", "provider"})


def manifest_component_classes(manifest_path: str | Path, package: str = "") -> set[str]:
    """AndroidManifest.xml 에 선언된 컴포넌트 클래스(application/activity/service/receiver/provider) 경로 집합.
    매니페스트가 참조하는 클래스는 R8 이 이름을 유지해야 하므로 난독화 비율 표본에서 제외한다."""
    try:
        root = ET.parse(str(manifest_path)).getroot()
    except (ET.ParseError, OSError):
        return set()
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


def _manifest_candidates(ctx: CheckContext, root: Path) -> list[Path]:
    cands = [Path(ctx.target.manifest)] if ctx.target.manifest else []
    cands += [root / "AndroidManifest.xml", root / "resources" / "AndroidManifest.xml"]
    return [c for c in cands if c.is_file()]


def _short_name_stats(files: list[str]) -> tuple[int, int, float, list[str]]:
    short = 0
    sample: list[str] = []
    for rel in files:
        if len(Path(rel).stem.split("$")[0]) <= 2:
            short += 1
            if len(sample) < 5:
                sample.append(rel)
    total = len(files)
    return total, short, (short / total if total else 0.0), sample


@register("source.obfuscation", "클래스/파일명 길이 분포로 난독화 적용 여부 추정", ("android",))
def source_obfuscation(ctx: CheckContext, params: dict) -> Any:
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
    rels = [r for r in rels if Path(r).stem.split("$")[0] not in GENERATED_STEMS]
    if not rels:
        return skipped("분석할 클래스 파일(.smali/.java/.kt)이 없음")

    components: set[str] = set()
    for mp in _manifest_candidates(ctx, rootp):
        components |= manifest_component_classes(mp, pkg)
        if components:
            break
    scoped_all = [r for r in rels if pkg_path and f"/{pkg_path}/" in f"/{r}"]
    excluded = [r for r in scoped_all if any(r.rsplit(".", 1)[0].endswith(c) for c in components)]
    scoped = [r for r in scoped_all if r not in set(excluded)]
    global_files = [r for r in rels if not any(seg in r for seg in LIB_PREFIXES)]
    ev: list[str] = []

    if len(scoped) >= min_sample:
        total, short, ratio, sample = _short_name_stats(scoped)
        ev.append(f"앱 패키지({pkg}) 클래스 {total}개 중 짧은 이름(2자 이하) {short}개 → 비율 {ratio:.0%}"
                  + (f" (매니페스트 컴포넌트 {len(excluded)}개 제외)" if excluded else ""))
        if ratio >= threshold:
            return passed(f"난독화 적용 추정 (앱 패키지 짧은 식별자 비율 {ratio:.0%}) → 식별자 난독화 확인, "
                          f"문자열·제어 흐름 보호는 수동 확인", ev + sample, ratio=ratio, scope="package")
        g_total, g_short, g_ratio, g_sample = _short_name_stats(global_files)
        outside_short = g_short - short
        if outside_short >= min_sample and g_ratio >= threshold:
            ev.append(f"앱 패키지 외 경로의 짧은 이름 클래스 {outside_short}개 (전체 비율 {g_ratio:.0%}) → "
                      f"패키지 재배치(-repackageclasses) 또는 앱 패키지 keep 규칙 추정")
            return review(f"앱 패키지 식별자 유지(짧은 식별자 비율 {ratio:.0%}), 앱 패키지 외 재배치된 짧은 식별자 {outside_short}개 → "
                          f"난독화 범위(keep 규칙) 수동 확인", ev + g_sample, ratio=ratio, global_ratio=g_ratio, scope="mixed")
        return failed(f"난독화 미적용 추정 (앱 패키지 짧은 식별자 비율 {ratio:.0%} < {threshold:.0%}) → 역공학 난이도 낮음, "
                      f"R8/ProGuard 난독화 적용 필요", ev + sample, ratio=ratio, scope="package")

    if scoped_all:
        ev.append(f"앱 패키지 경로 클래스 {len(scoped_all)}개 중 매니페스트 컴포넌트 {len(excluded)}개 제외 → 표본 {len(scoped)}개 "
                  f"(기준 {min_sample}개 미만), 라이브러리 접두사 제외 전체 트리로 평가")
    if not global_files:
        return skipped("분석할 앱 클래스 파일이 없음 (라이브러리 패키지만 존재)")
    total, short, ratio, sample = _short_name_stats(global_files)
    ev.append(f"클래스 파일 {total}개 중 짧은 이름(2자 이하) {short}개 → 비율 {ratio:.0%} (라이브러리 접두사 제외 전체)")
    if ratio >= threshold:
        note = " (앱 패키지 외 루트 패키지로 재배치 추정)" if scoped_all else ""
        return passed(f"난독화 적용 추정 (짧은 식별자 비율 {ratio:.0%}){note} → 식별자 난독화 확인, 문자열·제어 흐름 보호는 수동 확인",
                      ev + sample, ratio=ratio, scope="tree")
    if total < min_sample:
        return review(f"클래스 표본 {total}개로 난독화 여부 판단 불가 → 디컴파일 범위 확인 후 수동 판단", ev, ratio=ratio, scope="tree")
    return failed(f"난독화 미적용 추정 (짧은 식별자 비율 {ratio:.0%} < {threshold:.0%}) → 역공학 난이도 낮음, R8/ProGuard 난독화 적용 필요",
                  ev + sample, ratio=ratio, scope="tree")
