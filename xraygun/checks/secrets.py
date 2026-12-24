"""하드코딩 시크릿 스캔 플러그인 (secrets.scan).

소스 디렉터리의 텍스트 파일과 APK/IPA(또는 .app 번들) 엔트리에서 API 키·클라우드 자격증명·개인키·토큰 패턴과
고엔트로피 시크릿 할당을 탐지한다. 발견 값은 checks.base.mask 로 가린 뒤 (규칙, 마스킹 값) 기준으로 중복을 제거한다.
메모리 상한: 압축 엔트리 20 MB 초과 건너뜀, 파일은 줄 단위(바이너리는 인쇄 가능 문자열 단위) 스트리밍.

- APK 의 resources.arsc(컴파일된 <string> 리소스)는 전역 문자열 풀(UTF-8/UTF-16)과 리소스 항목을 디코딩해
  '<string name="key">value</string>' 형태로 재구성한 뒤 스캔한다.
- Firebase 클라이언트 설정(google-services.json / GoogleService-Info.plist 의 Google API 키, Realtime Database URL)은
  배포 전제의 공개 식별자이므로 단독 탐지 시 fail 대신 review 로 보고한다.
- 파일 수 상한 도달(iter_files truncated)은 '일부만 점검' 으로 보고하며 양호 판정을 내리지 않는다.
"""
from __future__ import annotations

import io
import math
import os
import plistlib
import re
import struct
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Iterable, Iterator

from .adb import SENSITIVE_PATTERNS, mask_match, mask_value
from .base import CheckContext, errored, failed, mask, passed, register, review, skipped
from .source_grep import WalkStats, iter_files

MAX_ENTRY_BYTES = 20 * 1024 * 1024   # 압축 엔트리·번들 파일 상한 (초과 시 건너뜀)
CHUNK_BYTES = 1024 * 1024            # 바이너리 문자열 추출 읽기 단위
MIN_STRING_LEN = 8                   # 바이너리에서 추출하는 인쇄 가능 문자열 최소 길이
DEFAULT_MIN_ENTROPY = 3.5
DEFAULT_MAX_HITS = 50
HARD_HIT_CAP = 1000                  # 고유 탐지 건 보관 상한 (건수 집계는 계속)
MAX_DISPLAY = 64                     # 마스킹 값 표시 길이 상한

# 줄 단위로 읽는 텍스트 확장자
TEXT_EXTS: frozenset[str] = frozenset({
    ".java", ".kt", ".kts", ".smali", ".xml", ".js", ".jsx", ".ts", ".tsx", ".swift", ".m", ".mm", ".h",
    ".plist", ".json", ".properties", ".gradle", ".cfg", ".conf", ".ini", ".txt", ".html", ".htm", ".css",
    ".c", ".cc", ".cpp", ".hpp", ".yaml", ".yml", ".env", ".toml", ".strings", ".pbxproj", ".xcconfig",
    ".entitlements", ".dart", ".cs", ".py", ".rb", ".sh", ".bat", ".ps1", ".md", ".csv", ".sql", ".pem",
    ".key", ".crt", ".cer", ".pro", ".lock", ".lockfile", ".resolved", ".mobileprovision", ".config", ".tf",
    ".go", ".rs", ".php", ".pl", ".lua", ".gql", ".graphql", ".svg", ".rc", ".modulemap", ".storyboard", ".xib",
})
# 인쇄 가능 문자열만 추출해 점검하는 바이너리 확장자 (소스 디렉터리 내)
BINARY_EXTS: frozenset[str] = frozenset({".so", ".dex", ".dylib", ".odex", ".bin", ".dat"})
ARCHIVE_TEXT_EXTS: frozenset[str] = TEXT_EXTS

PRINTABLE_RUN = re.compile(rb"[\x20-\x7e\t]+")
BASE64_LINE = re.compile(r"^\s*[\"']?([A-Za-z0-9+/=]{16,})")
APP_PREFIX_RX = re.compile(r"^Payload/[^/]+\.app/")
# Firebase 클라이언트 설정 파일 (소문자 비교). 이 파일 안의 Google API 키는 공개 설정 식별자로 취급
FIREBASE_CONFIG_FILES = frozenset({"google-services.json", "googleservice-info.plist"})
ARSC_NAME = "resources.arsc"

# 시크릿 변수명 키워드 (generic 규칙)
_KEYWORD = (r"(?:api[_\-]?key|apikey|secret|token|passw(?:or)?d|pwd|passphrase|credential|private[_\-]?key|"
            r"access[_\-]?key|auth[_\-]?key|signing[_\-]?key|encryption[_\-]?key|app[_\-]?key|license[_\-]?key|"
            r"consumer[_\-]?key|client[_\-]?secret)")

# 내장 규칙 사전 필터: 하나라도 포함되지 않은 줄은 내장 규칙을 건너뛴다 (extra_patterns 는 항상 평가)
ANCHOR_RX = re.compile(
    r"AKIA|ASIA|AIza|firebase|private_key|xox[abprs]-|xapp-|[sr]k_live_|\bSK[0-9a-fA-F]{32}|gh[pousr]_|github_pat_|"
    r"-----BEGIN|eyJ|://|key|secret|token|pass|pwd|credential|aws|"
    r"비밀번호|패스워드|인증\s?키|인증\s?토큰|비밀\s?키|암호\s?키|접근\s?키|시크릿", re.IGNORECASE)

PLACEHOLDER_EXACT = frozenset({
    "password", "passwd", "pass", "pwd", "secret", "token", "apikey", "api_key", "null", "none", "nil", "true",
    "false", "undefined", "string", "value", "default", "changeme", "example", "test", "testing", "unknown",
})
PLACEHOLDER_SUBSTR = ("${", "{{", "%s", "%d", "%@", "<", ">", "...", "xxxx", "your_", "your-", "yourkey",
                      "changeme", "change_me", "change-me", "example", "placeholder", "dummy", "sample",
                      "insert_", "replace_", "todo", "fixme", "redacted", "******", "@string/", "r.string.")
IDENTIFIER_LIKE = re.compile(r"[a-z_.\-]+|[A-Z_.\-]+")


@dataclass(frozen=True)
class SecretRule:
    """시크릿 탐지 규칙. name 은 증적에 표시되는 규칙명."""

    name: str
    pattern: re.Pattern[str]
    value_group: int = 0        # 마스킹 대상 값 그룹 (0 이면 전체 매치)
    entropy: bool = False       # 값의 Shannon 엔트로피가 min_entropy 이상일 때만 채택
    filtered: bool = False      # 플레이스홀더·식별자 형태·함수 호출 값 제외
    pem: bool = False           # PEM 블록 규칙 (그룹 1 헤더, 그룹 2 본문)
    url_cred: bool = False      # URL 자격증명 규칙 (그룹 1 사용자, 그룹 2 비밀번호)
    public_config: bool = False     # 항상 공개 설정 식별자 (자격증명 아님) → 단독 탐지 시 review
    public_in_config: bool = False  # Firebase 설정 파일 안에서만 공개 설정 식별자로 취급


RULES: tuple[SecretRule, ...] = (
    SecretRule("AWS Access Key ID",
               re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])")),
    SecretRule("AWS Secret Access Key",
               re.compile(r"(?i)aws.{0,60}?(?<![A-Za-z0-9/+=])([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"),
               value_group=1, entropy=True),
    SecretRule("Google API 키", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), public_in_config=True),
    SecretRule("Firebase Realtime Database URL",
               re.compile(r"https?://[A-Za-z0-9.\-]+\.(?:firebaseio\.com|firebasedatabase\.app)\b"), public_config=True),
    SecretRule("GCP 서비스 계정 private_key",
               re.compile(r"\"private_key\"\s*:\s*\"(-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----[^\"]{16,})"), value_group=1),
    SecretRule("Slack 토큰", re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}|\bxapp-[0-9]-[0-9A-Za-z\-]{10,}")),
    SecretRule("Stripe Live 시크릿 키", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    SecretRule("Twilio API 키", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    SecretRule("GitHub 토큰",
               re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    SecretRule("PEM 개인키 블록",
               re.compile(r"(-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----)(?:\\[nr]|\s|[\"'+,])*([A-Za-z0-9+/=]{16,})?"),
               pem=True),
    SecretRule("JWT 토큰", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*")),
    SecretRule("URL 내 Basic 인증 자격증명",
               re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]{1,15}://([^\s/:@\"'<>]{0,64}):([^\s/@\"'<>]{1,128})@[A-Za-z0-9.\-]+"),
               url_cred=True),
    # 시크릿 변수에 리터럴 할당: 따옴표 값 / strings.xml 리소스 / 설정 파일 한 줄 (엔트로피 임계 적용)
    SecretRule("시크릿 변수 고엔트로피 리터럴",
               re.compile(r"(?i)" + _KEYWORD + r"[A-Za-z0-9_.\-]{0,40}[\"']?\s*(?::\s*(?:String|NSString\s*\*?|str)\s*)?"
                          r"(?:[:=]\s*|\(\s*)@?[\"']([^\"'\s]{8,})[\"']"),
               value_group=1, entropy=True, filtered=True),
    SecretRule("시크릿 변수 고엔트로피 리터럴",
               re.compile(r"(?i)<string\s+name=[\"'][^\"']*" + _KEYWORD + r"[^\"']*[\"']\s*>([^<\s]{8,})<"),
               value_group=1, entropy=True, filtered=True),
    SecretRule("시크릿 변수 고엔트로피 리터럴",
               re.compile(r"(?i)^\s*(?:export\s+)?[A-Za-z0-9_.\-]*" + _KEYWORD + r"[A-Za-z0-9_.\-]*\s*[=:]\s*[\"']?"
                          r"([^\s\"'`;,]{8,})[\"']?\s*;?\s*$"),
               value_group=1, entropy=True, filtered=True),
    SecretRule("한국어 비밀번호·인증키 할당",
               re.compile(r"(?:비밀번호|패스워드|인증\s?키|인증\s?토큰|비밀\s?키|암호\s?키|접근\s?키|시크릿)\s*[:=]\s*[\"']?"
                          r"([A-Za-z0-9!@#$%^&*+/=_.\-]{6,})"),
               value_group=1, filtered=True),
)
RULE_NAMES: tuple[str, ...] = tuple(dict.fromkeys(r.name for r in RULES))


# --- 보조 함수 -----------------------------------------------------------

def shannon_entropy(value: str) -> float:
    """문자열의 Shannon 엔트로피 (bit/문자)."""
    if not value:
        return 0.0
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in Counter(value).values())


def _is_placeholder(value: str) -> bool:
    v = value.strip().strip("\"'")
    if len(v) < 6:
        return True
    low = v.lower()
    if low in PLACEHOLDER_EXACT or any(w in low for w in PLACEHOLDER_SUBSTR):
        return True
    if v[0] in "$@%#{[(<" or any(ch in v for ch in "()[]"):     # 변수 참조·인덱싱·호출 등 코드 표현식
        return True
    if IDENTIFIER_LIKE.fullmatch(v):      # 숫자 없는 식별자 형태 (상수명·변수 참조)
        return True
    return len(set(v)) <= 2


def _followed_by_call(line: str, end: int) -> bool:
    rest = line[end:].lstrip()
    return rest.startswith(("(", "."))


def _display(value: str) -> str:
    """mask() 적용 후 표시 길이 제한."""
    m = mask(value)
    if len(m) > MAX_DISPLAY:
        m = m[: MAX_DISPLAY // 2 - 2] + "..." + m[-(MAX_DISPLAY // 2 - 2):]
    return m


def _decode(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _is_public_config_location(location: str) -> bool:
    """증적 위치('path:line' 또는 'archive!entry')의 파일명이 Firebase 클라이언트 설정 파일인지."""
    path = location.rsplit(":", 1)[0] if re.search(r":\d+$", location) else location
    return os.path.basename(path.replace("!", "/")).lower() in FIREBASE_CONFIG_FILES


# --- resources.arsc 디코딩 ------------------------------------------------
RES_STRING_POOL_TYPE, RES_TABLE_TYPE, RES_TABLE_PACKAGE_TYPE, RES_TABLE_TYPE_TYPE = 0x0001, 0x0002, 0x0200, 0x0201
ARSC_UTF8_FLAG = 0x100
ARSC_TYPE_STRING = 0x03
ARSC_FLAG_COMPLEX, ARSC_FLAG_COMPACT = 0x0001, 0x0008
ARSC_TYPE_FLAG_SPARSE, ARSC_TYPE_FLAG_OFFSET16 = 0x01, 0x02
ARSC_MAX_ENTRIES = 1_000_000


def _arsc_len8(data: bytes, p: int) -> tuple[int, int]:
    v = data[p]
    p += 1
    if v & 0x80:
        v = ((v & 0x7F) << 8) | data[p]
        p += 1
    return v, p


def _arsc_len16(data: bytes, p: int) -> tuple[int, int]:
    (v,) = struct.unpack_from("<H", data, p)
    p += 2
    if v & 0x8000:
        (lo,) = struct.unpack_from("<H", data, p)
        v = ((v & 0x7FFF) << 16) | lo
        p += 2
    return v, p


def _arsc_string_pool(data: bytes, off: int) -> list[str]:
    typ, hsize, size, count, _style_count, flags, strings_start, _styles_start = struct.unpack_from("<HHIIIIII", data, off)
    if typ != RES_STRING_POOL_TYPE or count > ARSC_MAX_ENTRIES or off + size > len(data):
        raise ValueError("string pool 헤더 불일치")
    offsets = struct.unpack_from(f"<{count}I", data, off + hsize)
    base = off + strings_start
    utf8 = bool(flags & ARSC_UTF8_FLAG)
    out: list[str] = []
    for o in offsets:
        p = base + o
        if utf8:
            _, p = _arsc_len8(data, p)
            n, p = _arsc_len8(data, p)
            out.append(data[p:p + n].decode("utf-8", "replace"))
        else:
            n, p = _arsc_len16(data, p)
            out.append(data[p:p + 2 * n].decode("utf-16-le", "replace"))
    return out


def _arsc_type_chunk(data: bytes, pos: int, hsize: int, type_names: list[str], key_names: list[str],
                     pool: list[str], referenced: set[int]) -> list[tuple[str, str, str]]:
    type_id, flags, _res, entry_count, entries_start = struct.unpack_from("<BBHII", data, pos + 8)
    if entry_count > ARSC_MAX_ENTRIES:
        raise ValueError("entry 수 초과")
    type_name = type_names[type_id - 1] if 0 < type_id <= len(type_names) else f"type{type_id}"
    offsets_pos = pos + hsize
    offsets: list[int | None] = []
    if flags & ARSC_TYPE_FLAG_SPARSE:
        for i in range(entry_count):
            _idx, off4 = struct.unpack_from("<HH", data, offsets_pos + 4 * i)
            offsets.append(off4 * 4)
    elif flags & ARSC_TYPE_FLAG_OFFSET16:
        for i in range(entry_count):
            (o,) = struct.unpack_from("<H", data, offsets_pos + 2 * i)
            offsets.append(None if o == 0xFFFF else o * 4)
    else:
        for i in range(entry_count):
            (o,) = struct.unpack_from("<I", data, offsets_pos + 4 * i)
            offsets.append(None if o == 0xFFFFFFFF else o)
    out: list[tuple[str, str, str]] = []
    base = pos + entries_start

    def emit(key_idx: int, dtype: int, vdata: int) -> None:
        if dtype == ARSC_TYPE_STRING and vdata < len(pool):
            referenced.add(vdata)
            key = key_names[key_idx] if key_idx < len(key_names) else f"key{key_idx}"
            out.append((type_name, key, pool[vdata]))

    for off in offsets:
        if off is None:
            continue
        ep = base + off
        try:
            esize, eflags, key_idx = struct.unpack_from("<HHI", data, ep)
            if eflags & ARSC_FLAG_COMPACT:                 # Android 14+: {u16 key, u16 flags(상위 8비트=dataType), u32 data}
                emit(esize, eflags >> 8, key_idx)
            elif eflags & ARSC_FLAG_COMPLEX:               # ResTable_map_entry: parent u32, count u32, 이어서 map 항목들
                _parent, count = struct.unpack_from("<II", data, ep + 8)
                mp = ep + esize
                for _ in range(min(count, 4096)):
                    _name, vsize, _r, dtype, vdata = struct.unpack_from("<IHBBI", data, mp)
                    emit(key_idx, dtype, vdata)
                    mp += 4 + vsize
            else:
                _vsize, _r, dtype, vdata = struct.unpack_from("<HBBI", data, ep + esize)
                emit(key_idx, dtype, vdata)
        except struct.error:
            continue
    return out


def _arsc_package(data: bytes, pos: int, hsize: int, size: int, pool: list[str],
                  referenced: set[int]) -> list[tuple[str, str, str]]:
    type_strings_off, _lpt, key_strings_off, _lpk = struct.unpack_from("<IIII", data, pos + 8 + 4 + 256)
    type_names = _arsc_string_pool(data, pos + type_strings_off) if type_strings_off else []
    key_names = _arsc_string_pool(data, pos + key_strings_off) if key_strings_off else []
    out: list[tuple[str, str, str]] = []
    cpos, end = pos + hsize, min(pos + size, len(data))
    while cpos + 8 <= end:
        ctype, chsize, csize = struct.unpack_from("<HHI", data, cpos)
        if csize < 8:
            break
        if ctype == RES_TABLE_TYPE_TYPE:
            out += _arsc_type_chunk(data, cpos, chsize, type_names, key_names, pool, referenced)
        cpos += csize
    return out


def iter_arsc_strings(data: bytes) -> Iterator[str]:
    """resources.arsc 를 디코딩해 스캔 대상 문자열을 돌려준다.

    리소스 항목은 '<type name="key">value</type>' 형태(strings.xml 과 같은 꼴)로 재구성해 키워드 기반 규칙이 동작하게 하고,
    항목에서 참조되지 않은 풀 문자열은 그대로 돌려준다. 구조 해석에 실패하면 바이너리 문자열 추출로 대체한다.
    """
    try:
        typ, hsize, size, _pkg_count = struct.unpack_from("<HHII", data, 0)
        if typ != RES_TABLE_TYPE:
            raise ValueError("resource table 헤더 아님")
        pool: list[str] | None = None
        entries: list[tuple[str, str, str]] = []
        referenced: set[int] = set()
        pos, end = hsize, min(size, len(data))
        while pos + 8 <= end:
            ctype, chsize, csize = struct.unpack_from("<HHI", data, pos)
            if csize < 8:
                break
            if ctype == RES_STRING_POOL_TYPE and pool is None:
                pool = _arsc_string_pool(data, pos)
            elif ctype == RES_TABLE_PACKAGE_TYPE and pool is not None:
                entries += _arsc_package(data, pos, chsize, csize, pool, referenced)
            pos += csize
        if pool is None:
            raise ValueError("전역 string pool 없음")
    except (struct.error, ValueError, IndexError):
        yield from iter_binary_strings(io.BytesIO(data))
        return
    for type_name, key, value in entries:
        if value:
            yield f'<{type_name} name="{key}">{value}</{type_name}>'
    for i, s in enumerate(pool):
        if i not in referenced and len(s) >= 6:
            yield s


def iter_binary_strings(fobj: BinaryIO, chunk: int = CHUNK_BYTES, min_len: int = MIN_STRING_LEN) -> Iterator[str]:
    """바이너리 스트림에서 인쇄 가능 ASCII 문자열(min_len 이상)을 순서대로 추출 (strings 유사, 메모리 상한 chunk)."""
    tail = b""
    while True:
        data = fobj.read(chunk)
        if not data:
            break
        buf = tail + data
        tail = b""
        for m in PRINTABLE_RUN.finditer(buf):
            if m.end() == len(buf) and len(buf) - m.start() < 64 * 1024:
                tail = buf[m.start():]          # 청크 경계에 걸친 문자열은 다음 청크와 이어 붙임
                break
            if m.end() - m.start() >= min_len:
                yield m.group(0).decode("latin-1")
    if len(tail) >= min_len:
        yield tail.decode("latin-1")


def compile_extra_patterns(patterns: Iterable[Any]) -> list[SecretRule]:
    """params.extra_patterns ([{regex, desc, flags?}] 또는 정규식 문자열) 을 규칙으로 변환."""
    rules: list[SecretRule] = []
    for p in patterns or []:
        if isinstance(p, str):
            regex, desc, flags = p, p, 0
        else:
            regex = p["regex"]
            desc = p.get("desc") or regex
            flags = re.IGNORECASE if "i" in str(p.get("flags", "")) else 0
        rx = re.compile(regex, flags)
        rules.append(SecretRule(str(desc), rx, value_group=1 if rx.groups else 0))
    return rules


def _extract(rule: SecretRule, line: str, min_entropy: float) -> list[tuple[int, int, str, bool]]:
    """규칙 1개를 한 줄에 적용. 반환: (시작, 끝, 표시값, PEM 헤더 단독 여부)."""
    out: list[tuple[int, int, str, bool]] = []
    for m in rule.pattern.finditer(line):
        start, end = m.span()
        if rule.url_cred:
            user, pw = m.group(1), m.group(2)
            if _is_placeholder(pw):
                continue
            out.append((start, end, _display(f"{user}:{pw}"), False))
            continue
        if rule.pem:
            header, body = m.group(1), m.group(2)
            display = f"{header} {_display(body)}" if body else header
            out.append((start, end, display, body is None))
            continue
        value = m.group(rule.value_group) if rule.value_group else m.group(0)
        if not value:
            continue
        if rule.filtered and (_is_placeholder(value) or _followed_by_call(line, m.end(rule.value_group))):
            continue
        if rule.entropy and shannon_entropy(value) < min_entropy:
            continue
        out.append((start, end, _display(value), False))
    return out


# --- 스캐너 ---------------------------------------------------------------

class SecretScanner:
    """여러 입력(디렉터리·APK·IPA·.app)을 순회하며 탐지 결과를 누적한다."""

    def __init__(self, min_entropy: float = DEFAULT_MIN_ENTROPY, extra_rules: Iterable[SecretRule] = (),
                 hit_cap: int = HARD_HIT_CAP, log: Any = None):
        self.min_entropy = min_entropy
        self.extra_rules = list(extra_rules)
        self.hit_cap = hit_cap
        self.log = log or (lambda *a, **k: None)
        self.hits: dict[tuple[str, str], str] = {}   # (규칙, 마스킹 값) -> 증적 한 줄 (첫 발견 위치)
        self.public_keys: set[tuple[str, str]] = set()  # 공개 설정 식별자로만 발견된 hits 키
        self.counts: dict[str, int] = {}
        self.total = 0
        self.scanned = 0
        self.skipped_large = 0
        self.truncated = False                        # source_dir 파일 수 상한 도달 (일부만 점검)
        self.errors: list[str] = []

    # -- 줄 단위 핵심 --
    def scan_lines(self, lines: Iterable[str], location: str, numbered: bool = True) -> None:
        pending: tuple[str, str] | None = None
        for n, line in enumerate(lines, 1):
            loc = f"{location}:{n}" if numbered else location
            if pending is not None:
                m = BASE64_LINE.match(line)
                if m:
                    self._amend_pem(pending, m.group(1))
                pending = None
            if len(line) < 6:
                continue
            pending = self._scan_line(line, loc)

    def _scan_line(self, line: str, loc: str) -> tuple[str, str] | None:
        spans: list[tuple[int, int]] = []
        pem_key: tuple[str, str] | None = None
        rules: list[SecretRule] = list(RULES) if ANCHOR_RX.search(line) else []
        rules.extend(self.extra_rules)
        for rule in rules:
            for start, end, display, header_only in _extract(rule, line, self.min_entropy):
                if any(s < end and start < e for s, e in spans):
                    continue                      # 더 구체적인 앞선 규칙이 이미 차지한 구간
                spans.append((start, end))
                self.counts[rule.name] = self.counts.get(rule.name, 0) + 1
                self.total += 1
                key = (rule.name, display)
                public = rule.public_config or (rule.public_in_config and _is_public_config_location(loc))
                if not public:
                    self.public_keys.discard(key)   # 코드·리소스 등 설정 파일 밖에서도 발견 → 자격증명으로 취급
                if key in self.hits or len(self.hits) >= self.hit_cap:
                    continue
                self.hits[key] = f"{loc}: {rule.name} {display}"
                if public:
                    self.public_keys.add(key)
                if header_only:
                    pem_key = key
        return pem_key

    @property
    def credential_hits(self) -> int:
        """공개 설정 식별자를 제외한 고유 탐지 건수."""
        return len([k for k in self.hits if k not in self.public_keys])

    def _amend_pem(self, key: tuple[str, str], body: str) -> None:
        """헤더만 있던 PEM 탐지에 다음 줄의 본문(마스킹) 을 덧붙인다."""
        ev = self.hits.get(key)
        if ev is None:
            return
        rule, display = key
        new_display = f"{display} {_display(body)}"
        del self.hits[key]
        new_key = (rule, new_display)
        if new_key not in self.hits:
            self.hits[new_key] = ev[: len(ev) - len(display)] + new_display

    # -- 파일·스트림 --
    def scan_text_stream(self, fobj: BinaryIO, location: str) -> None:
        self.scan_lines((_decode(raw.rstrip(b"\r\n")) for raw in fobj), location, numbered=True)

    def scan_binary_stream(self, fobj: BinaryIO, location: str) -> None:
        self.scan_lines(iter_binary_strings(fobj), location, numbered=False)

    def scan_file(self, path: str | Path, location: str, binary: bool | None = None) -> None:
        p = str(path)
        if binary is None:
            binary = _is_binary_path(p)
        try:
            with open(p, "rb") as f:
                (self.scan_binary_stream if binary else self.scan_text_stream)(f, location)
            self.scanned += 1
        except OSError as e:
            self.errors.append(f"{location}: 읽기 실패 ({e.strerror or e})")

    def scan_dir(self, root: str | Path, max_files: int | None = None) -> None:
        """source_dir 의 텍스트 파일(확장자 목록 + 확장자 없는 파일) 과 일부 바이너리(.so/.dex) 점검.
        스캔 대상 파일만 파일 수 상한에 계산하며, 상한 도달 시 truncated 를 표시한다."""
        rootp = Path(root)
        stats = WalkStats()
        kwargs: dict[str, Any] = {"max_files": max_files} if max_files else {}
        for p in iter_files(str(rootp), (), stats=stats, accept=_dir_scan_candidate, **kwargs):
            ext = os.path.splitext(p)[1].lower()
            binary = ext in BINARY_EXTS or (ext == "" and _sniff_binary(p))
            rel = os.path.relpath(p, rootp).replace(os.sep, "/")
            self.scan_file(p, rel, binary)
        if stats.truncated:
            self.truncated = True

    def scan_arsc_bytes(self, data: bytes, location: str) -> None:
        """resources.arsc 바이트를 디코딩해 리소스 문자열을 스캔한다."""
        self.scan_lines(iter_arsc_strings(data), location, numbered=False)

    def _scan_zip_entry(self, zf: zipfile.ZipFile, info: zipfile.ZipInfo, location: str) -> None:
        if info.file_size > MAX_ENTRY_BYTES:
            self.skipped_large += 1
            return
        binary = os.path.splitext(info.filename)[1].lower() not in ARCHIVE_TEXT_EXTS
        try:
            if info.filename == ARSC_NAME:
                self.scan_arsc_bytes(zf.read(info), location)
            else:
                with zf.open(info) as f:
                    (self.scan_binary_stream if binary else self.scan_text_stream)(f, location)
            self.scanned += 1
        except (zipfile.BadZipFile, RuntimeError, OSError, EOFError, zlib.error) as e:
            self.errors.append(f"{location}: 엔트리 읽기 실패 ({e})")

    def scan_apk(self, path: str | Path) -> None:
        name = os.path.basename(str(path))
        try:
            zf = zipfile.ZipFile(path)
        except (zipfile.BadZipFile, OSError) as e:
            self.errors.append(f"{name}: 압축 파일 열기 실패 ({e})")
            return
        with zf:
            for info in zf.infolist():
                if info.is_dir() or not apk_entry_selected(info.filename):
                    continue
                self._scan_zip_entry(zf, info, f"{name}!{info.filename}")

    def scan_ipa(self, path: str | Path) -> None:
        name = os.path.basename(str(path))
        try:
            zf = zipfile.ZipFile(path)
        except (zipfile.BadZipFile, OSError) as e:
            self.errors.append(f"{name}: 압축 파일 열기 실패 ({e})")
            return
        with zf:
            prefixes = sorted({m.group(0) for m in (APP_PREFIX_RX.match(n) for n in zf.namelist()) if m})
            if not prefixes:
                self.errors.append(f"{name}: Payload/*.app 구조를 찾지 못함")
                return
            for prefix in prefixes:
                exe = _bundle_executable(lambda n=prefix + "Info.plist": zf.read(n), prefix[len("Payload/"):-5])
                for info in zf.infolist():
                    if info.is_dir() or not info.filename.startswith(prefix):
                        continue
                    if ipa_entry_selected(info.filename[len(prefix):], exe):
                        self._scan_zip_entry(zf, info, f"{name}!{info.filename}")

    def scan_app_dir(self, app_dir: str | Path) -> None:
        app = resolve_app_bundle(app_dir)
        exe = _bundle_executable(lambda: (app / "Info.plist").read_bytes(), app.stem)
        for dirpath, dirnames, filenames in os.walk(app):
            dirnames.sort()
            for fn in sorted(filenames):
                p = os.path.join(dirpath, fn)
                rel = os.path.relpath(p, app).replace(os.sep, "/")
                if not ipa_entry_selected(rel, exe):
                    continue
                try:
                    if os.path.getsize(p) > MAX_ENTRY_BYTES:
                        self.skipped_large += 1
                        continue
                except OSError:
                    continue
                binary = os.path.splitext(fn)[1].lower() not in ARCHIVE_TEXT_EXTS
                self.scan_file(p, f"{app.name}/{rel}", binary)

    # -- 결과 --
    @property
    def evidence(self) -> list[str]:
        return list(self.hits.values())


def _sniff_binary(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return b"\x00" in f.read(4096)
    except OSError:
        return False


def _dir_scan_candidate(filename: str) -> bool:
    """source_dir 스캔 대상 판정: 텍스트 확장자, 바이너리(.so/.dex 등) 확장자, 확장자 없는 파일."""
    ext = os.path.splitext(filename)[1].lower()
    return ext in TEXT_EXTS or ext in BINARY_EXTS or ext == ""


def _is_binary_path(path: str) -> bool:
    ext = os.path.splitext(path)[1].lower()
    if ext in TEXT_EXTS:
        return False
    if ext in BINARY_EXTS:
        return True
    return _sniff_binary(path)


def apk_entry_selected(name: str) -> bool:
    """APK 엔트리 중 스캔 대상: classes*.dex, resources.arsc(컴파일된 문자열 리소스), assets/**, res/raw/**, lib/**/*.so,
    *.json/*.xml/*.properties/*.js."""
    if name == ARSC_NAME:
        return True
    if "/" not in name and name.startswith("classes") and name.endswith(".dex"):
        return True
    if name.startswith(("assets/", "res/raw/")):
        return True
    if name.startswith("lib/") and name.endswith(".so"):
        return True
    return name.endswith((".json", ".xml", ".properties", ".js"))


def ipa_entry_selected(rel: str, executable: str) -> bool:
    """.app 상대 경로 중 스캔 대상: 실행 파일, *.plist/*.json/*.js, Frameworks 의 실행 파일·dylib."""
    if rel == executable:
        return True
    if rel.startswith("_CodeSignature/"):
        return False
    if rel.endswith((".plist", ".json", ".js")):
        return True
    if rel.startswith("Frameworks/"):
        ext = os.path.splitext(rel.rsplit("/", 1)[-1])[1].lower()
        return ext in ("", ".dylib")
    return False


def _bundle_executable(read_info_plist: Any, fallback: str) -> str:
    try:
        data = plistlib.loads(read_info_plist())
        exe = data.get("CFBundleExecutable") if isinstance(data, dict) else None
        if isinstance(exe, str) and exe:
            return exe
    except Exception:
        pass
    return fallback


def resolve_app_bundle(app_dir: str | Path) -> Path:
    """app_dir 이 .app 자체가 아니면 하위(Payload/*.app, *.app) 에서 번들을 찾는다. 없으면 app_dir 자체."""
    p = Path(app_dir)
    if p.suffix == ".app" or (p / "Info.plist").is_file():
        return p
    for cand in sorted(list(p.glob("*.app")) + list(p.glob("Payload/*.app"))):
        if cand.is_dir():
            return cand
    return p


def scan_text(text: str, location: str = "text", min_entropy: float = DEFAULT_MIN_ENTROPY,
              extra_patterns: Iterable[Any] = ()) -> list[str]:
    """문자열 한 덩어리를 줄 단위로 스캔해 증적 목록을 반환 (테스트·다른 플러그인용)."""
    sc = SecretScanner(min_entropy=min_entropy, extra_rules=compile_extra_patterns(extra_patterns))
    sc.scan_lines(text.splitlines(), location)
    return sc.evidence


# --- 증적 발췌문 마스킹 (ios.binary_strings 등 원문을 그대로 보여주는 플러그인용) ----------------------
# 내장 규칙 외에 값 부분만 가릴 추가 패턴: (정규식, 값 그룹 번호)
_REDACT_EXTRA: tuple[tuple[re.Pattern[str], int], ...] = (
    (re.compile(r"\bBasic\s+([A-Za-z0-9+/=]{16,})"), 1),      # Basic 인증 헤더의 base64 자격증명
)
_COMMON_SENSITIVE: tuple[re.Pattern[str], ...] = tuple(re.compile(p["regex"]) for p in SENSITIVE_PATTERNS)


def _rule_value_span(rule: SecretRule, m: re.Match[str]) -> tuple[int, int] | None:
    """규칙 일치에서 실제 비밀값에 해당하는 구간. PEM 헤더만 있는 일치는 값이 없으므로 None."""
    if rule.url_cred:
        return m.span(2)
    if rule.pem:
        return m.span(2) if m.group(2) else None
    return m.span(rule.value_group) if rule.value_group else m.span()


def secret_spans(text: str, min_entropy: float = DEFAULT_MIN_ENTROPY) -> list[tuple[int, int, bool]]:
    """텍스트에서 시크릿으로 추정되는 구간 목록 [(시작, 끝, 키 포함 여부)] (겹침 병합, 위치순).

    내장 규칙(RULES: AWS·Google·Slack·GitHub 키, JWT, PEM, URL 자격증명, 고엔트로피 시크릿 할당)과 Basic 인증 값은
    값 부분만 가리키는 구간(키 포함 여부 False), 공통 민감 패턴(checks.adb.SENSITIVE_PATTERNS: password=·token=·Bearer·
    JWT·주민번호·카드번호·휴대폰번호)은 키를 포함할 수 있는 구간(True)이다. 겹치는 구간은 하나로 합치고 한쪽이라도 키를
    포함하면 키 포함 구간으로 본다.
    """
    spans: list[tuple[int, int, bool]] = []
    for rule in RULES:
        for m in rule.pattern.finditer(text):
            span = _rule_value_span(rule, m)
            if span is None or span[1] <= span[0]:
                continue
            value = text[span[0]:span[1]]
            if rule.url_cred and _is_placeholder(value):
                continue
            if rule.filtered and (_is_placeholder(value) or _followed_by_call(text, span[1])):
                continue
            if rule.entropy and shannon_entropy(value) < min_entropy:
                continue
            spans.append((span[0], span[1], False))
    for rx, group in _REDACT_EXTRA:
        for m in rx.finditer(text):
            if m.end(group) > m.start(group):
                spans.append((m.start(group), m.end(group), False))
    for rx in _COMMON_SENSITIVE:
        for m in rx.finditer(text):
            if m.end() > m.start():
                spans.append((m.start(), m.end(), True))
    merged: list[tuple[int, int, bool]] = []
    for s, e, keyed in sorted(spans):
        if merged and s <= merged[-1][1]:
            ps, pe, pk = merged[-1]
            merged[-1] = (ps, max(pe, e), pk or keyed)
        else:
            merged.append((s, e, keyed))
    return merged


def redact_secrets(text: str, min_entropy: float = DEFAULT_MIN_ENTROPY) -> str:
    """텍스트 안의 시크릿 형태 부분 문자열을 길이를 유지한 채 마스킹한다 (증적 발췌용, 위치 보존).

    키를 포함할 수 있는 구간(`password=값`, `Authorization: Basic 값`)은 키를 남기고 값만 가리고(checks.adb.mask_match),
    값만으로 이루어진 구간(AWS 키, JWT, URL 비밀번호 등)은 전체를 가린다(checks.adb.mask_value). 포맷 자리표시자
    (`password=%@`, `{0}`)는 비밀값이 아니므로 그대로 두며, API 이름·경로·심볼처럼 시크릿 형태가 아닌 문자열은 바뀌지 않는다.
    """
    spans = secret_spans(text, min_entropy)
    if not spans:
        return text
    out: list[str] = []
    pos = 0
    for s, e, keyed in spans:
        out.append(text[pos:s])
        piece = text[s:e]
        out.append(mask_match(piece, keep_placeholders=True) if keyed else mask_value(piece))
        pos = e
    out.append(text[pos:])
    return "".join(out)


# --- 플러그인 -------------------------------------------------------------

@register("secrets.scan", "소스·APK·IPA 내 하드코딩 시크릿(API 키·자격증명·개인키·토큰) 패턴 및 고엔트로피 리터럴 스캔",
          ("android", "ios"))
def secrets_scan(ctx: CheckContext, params: dict) -> Any:
    t = ctx.target
    root = params.get("root") or t.source_dir
    include_archives = bool(params.get("include_archives", True))
    max_hits = int(params.get("max_hits", DEFAULT_MAX_HITS))
    min_entropy = float(params.get("min_entropy", DEFAULT_MIN_ENTROPY))
    try:
        extra = compile_extra_patterns(params.get("extra_patterns") or [])
    except (re.error, KeyError, TypeError) as e:
        return errored(f"extra_patterns 정규식 오류 ({e}) → 파라미터 수정 필요")

    scanner = SecretScanner(min_entropy=min_entropy, extra_rules=extra, log=ctx.log)
    inputs: list[str] = []
    if root and Path(root).is_dir():
        scanner.scan_dir(root, max_files=int(params["max_files"]) if params.get("max_files") else None)
        inputs.append(f"source_dir {root}")
    if include_archives:
        if t.apk and Path(t.apk).is_file():
            scanner.scan_apk(t.apk)
            inputs.append(f"apk {os.path.basename(t.apk)}")
        if t.app_dir and Path(t.app_dir).is_dir():
            scanner.scan_app_dir(t.app_dir)
            inputs.append(f"app_dir {t.app_dir}")
        elif t.ipa and Path(t.ipa).is_file():
            scanner.scan_ipa(t.ipa)
            inputs.append(f"ipa {os.path.basename(t.ipa)}")
    if not inputs:
        return skipped("source_dir·apk·ipa/app_dir 입력 없음 → 시크릿 스캔 조건 미충족")

    public = len(scanner.hits) - scanner.credential_hits
    data: dict[str, Any] = {
        "counts": dict(sorted(scanner.counts.items(), key=lambda kv: -kv[1])),
        "unique": len(scanner.hits), "credentials": scanner.credential_hits, "public_config": public,
        "total": scanner.total, "scanned": scanner.scanned, "truncated": scanner.truncated,
        "skipped_large": scanner.skipped_large, "inputs": inputs, "errors": scanner.errors[:20],
    }
    scope = f"대상 {scanner.scanned}개 파일·엔트리 ({', '.join(inputs)})"
    if scanner.truncated:
        scope += ", 파일 수 상한 도달로 source_dir 일부만 점검"
    if scanner.skipped_large:
        scope += f", {MAX_ENTRY_BYTES // (1024 * 1024)} MB 초과 {scanner.skipped_large}건 제외"
    if scanner.errors:
        scope += f", 읽기 실패 {len(scanner.errors)}건"
    ctx.log(f"secrets.scan: {scope}, 고유 탐지 {len(scanner.hits)}건 (공개 설정 식별자 {public}건)", "info")

    if scanner.scanned == 0 and scanner.errors:
        return errored("스캔 가능한 입력 없음 (압축 파일 열기 실패) → 입력 경로·파일 형식 확인", scanner.errors[:10], **data)
    partial = " (파일 수 상한 초과로 일부만 점검)" if scanner.truncated else ""
    if scanner.hits:
        top = ", ".join(f"{k} {v}건" for k, v in list(data["counts"].items())[:4])
        evidence = scanner.evidence[:max_hits]
        if len(scanner.hits) > max_hits:
            evidence.append(f"(고유 탐지 {len(scanner.hits)}건 중 {max_hits}건 표시)")
        if scanner.truncated:
            evidence.append(scope)
        if scanner.credential_hits == 0:
            return review(f"Firebase 공개 설정 식별자 {public}건 탐지 ({top}){partial} → 자격증명 아님, "
                          f"API 키 제한(앱 서명·번들 ID) 및 Realtime Database 보안 규칙 확인 필요", evidence, **data)
        return failed(f"시크릿 패턴 고유 {scanner.credential_hits}건 탐지 ({top}){partial} → 하드코딩 자격증명 노출, "
                      f"키 폐기·회전 및 서버 측 이전 필요", evidence, **data)
    if scanner.truncated:
        return review(f"{scope} 에서 시크릿 패턴 미탐지 → 전체 점검 미완료, source_dir 범위 축소(root/max_files) 후 재점검",
                      [scope], **data)
    return passed(f"{scope} 에서 시크릿 패턴 미탐지 → 하드코딩 자격증명 노출 흔적 없음", [scope], **data)
