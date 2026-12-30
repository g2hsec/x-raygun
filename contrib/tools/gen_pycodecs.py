#!/usr/bin/env python3
"""Python 코덱 해석 자료 생성기 (xraygun Burp·Caido 전송 확장 공용).

mitmproxy 애드온(xraygun/proxy_addon.py _decode_text)은 Content-Type charset 을 codecs.lookup 으로 찾아 Python 코덱으로 본문을 해석한 뒤
마스킹한다. 전송 확장(JavaScript·Java)이 같은 결과를 내도록, 실행 중인 Python 의 코덱에서 다음 자료를 뽑아 두 확장에 같은 내용으로 기록:

- aliases : 정규화한 이름 → 코덱 모듈 (encodings.aliases + 코덱 모듈 이름, codecs.lookup 해석 순서 재현용)
- codecs  : 코덱 모듈 → [CodecInfo.name, 종류, 부가값]
    종류 utf-8·utf-8-sig·utf-16·utf-16-le·utf-16-be·utf-32·utf-32-le·utf-32-be (해석 규칙 이식), table (1바이트 표, 부가값 = 표 번호),
    euc_kr·cp949 (KS X 1001 표 + 통합형 한글 확장 규칙 + 첫가끝 조합 순서열), fallback (어떤 입력이든 해석 예외 → 애드온은 UTF-8 해석),
    unported (이식하지 않은 코덱: 부가값 = 원문 그대로 해석되지 않는 ASCII 바이트 16진 목록, null 이면 ASCII 본문도 그대로 해석되지 않음)
- tables  : 1바이트 표 (UTF-16BE 코드 단위의 base64, ASCII 호환 표는 0x80-0xFF 128자만)
- ksx1001 : KS X 1001 표 (바이트 0xA1-0xFE 두 개의 94x94 칸, U+FFFF = 미정의, UTF-16BE base64)
- makeup  : EUC-KR 첫가끝 조합 순서열(KS X 1001:1998 부속서 3)의 초성·중성·종성 바이트 → 자모 번호 (0xA1-0xFE, -1 = 불가)

출력 (ASCII 전용, 두 파일의 자료는 같음):
  contrib/caido-xraygun-forwarder/src/pycodecs.js                                   (export const PYCODECS = {...};)
  contrib/burp-xraygun-forwarder/src/main/resources/com/xraygun/burp/core/pycodecs.json

생성 전 자기 검증: 이 파일의 참조 해석기(decode_text_ref, 두 확장이 이식하는 규칙과 같은 알고리즘)가 실제 Python 코덱과 같은 결과를 내는지
모든 1·2바이트 열(한국어 코덱)·무작위 열(UTF 계열)·전체 바이트(1바이트 표)로 확인한다. 하나라도 다르면 파일을 쓰지 않는다.

  python contrib/tools/gen_pycodecs.py           → 두 파일 갱신
  python contrib/tools/gen_pycodecs.py --check   → 현재 Python 으로 만든 자료와 두 파일이 같은지 확인 (다르면 종료 코드 1)
"""
from __future__ import annotations

import argparse
import base64
import codecs
import encodings
import encodings.aliases
import json
import pkgutil
import random
import re
import sys
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
JS_OUT = ROOT / "contrib" / "caido-xraygun-forwarder" / "src" / "pycodecs.js"
JSON_OUT = ROOT / "contrib" / "burp-xraygun-forwarder" / "src" / "main" / "resources" / "com" / "xraygun" / "burp" / "core" / "pycodecs.json"
FORMAT = 1

UNICODE_KINDS = {"utf_8": "utf-8", "utf_8_sig": "utf-8-sig", "utf_16": "utf-16", "utf_16_le": "utf-16-le", "utf_16_be": "utf-16-be",
                 "utf_32": "utf-32", "utf_32_le": "utf-32-le", "utf_32_be": "utf-32-be"}
KOREAN_KINDS = {"euc_kr": "euc_kr", "cp949": "cp949"}
# Windows 전용 코덱 (mbcs = 시스템 ANSI 코드 페이지, oem = OEM 코드 페이지): 이 생성기 환경에서는 조회 불가, 애드온이 Windows 에서 실행되면
# 해석된다 → 결과가 실행 환경마다 다르므로 미이식(본문 마스킹)으로 고정
WINDOWS_ONLY = {"mbcs": "mbcs", "oem": "oem"}
NOT_CODECS = {"aliases"}
UNMAPPED = 0xFFFF
FFFD = "\ufffd"
UHC_LEADS = range(0x81, 0xC7)
# unicode_escape 계열 코덱이 잘못된 역슬래시 이스케이프마다 내는 경고 (분류 탐침 입력에서 반복 발생)
warnings.filterwarnings("ignore", category=DeprecationWarning, message="invalid escape sequence")


# ---------------------------------------------------------------------------- 이름 해석 (codecs.lookup 재현)

def c_normalize(label: str) -> str:
    """CPython _Py_normalize_encoding: UTF-8 바이트 단위, ASCII 영숫자·'.' 만 남기고(소문자) 나머지 연속 구간은 '_' 하나 (앞뒤 제거)."""
    out: list[str] = []
    punct = False
    for b in label.encode("utf-8", "surrogatepass"):
        ch = chr(b)
        if (b < 0x80 and ch.isalnum()) or ch == ".":
            if punct and out:
                out.append("_")
            punct = False
            out.append(ch.lower())
        else:
            punct = True
    return "".join(out)


def resolve(label: str, aliases: dict[str, str], codec_keys) -> str | None:
    """encodings.search_function 의 모듈 선택 순서: 별칭(정규화 이름, '.'→'_' 변형) → 정규화 이름 자체, '.' 포함 모듈 이름은 제외."""
    norm = c_normalize(label)
    if not norm:
        return None
    key = aliases.get(norm) or aliases.get(norm.replace(".", "_"))
    for mod in ([key, norm] if key else [norm]):
        if mod and "." not in mod and mod in codec_keys:
            return mod
    return None


# ---------------------------------------------------------------------------- 코덱 분류

def _decodes(data: bytes, name: str) -> str | None:
    try:
        return data.decode(name, "replace")
    except (LookupError, ValueError, TypeError):
        return None


def _single_byte_table(name: str) -> list[str] | None:
    """상태 없는 1바이트 코덱이면 256자 표 (모든 1바이트·2바이트 열과 무작위 열이 바이트별 해석의 이어붙임과 같아야 함)."""
    per = []
    for b in range(256):
        out = _decodes(bytes([b]), name)
        if out is None or len(out) != 1:
            return None
        per.append(out)
    for x in range(256):
        for y in range(256):
            if _decodes(bytes([x, y]), name) != per[x] + per[y]:
                return None
    rnd = random.Random(f"table:{name}")
    for _ in range(3000):
        data = bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 48)))
        if _decodes(data, name) != "".join(per[b] for b in data):
            return None
    return per


def _ascii_special(name: str) -> str | None:
    """미이식 코덱에서 원문 그대로 해석되지 않는 ASCII 바이트 (16진 문자열). 그 밖의 ASCII 만 있는 본문이 언제나 그대로 해석되는지 확인,
    아니면 None (ASCII 본문도 마스킹)."""
    special = set()
    for b in range(0x80):
        for ctx in (bytes([b]), b"a" + bytes([b]) + b"z", bytes([b, b]), b"\n" + bytes([b])):
            if _decodes(ctx, name) != ctx.decode("latin-1"):
                special.add(b)
                break
    safe = [b for b in range(0x80) if b not in special]
    if not safe:
        return None
    rnd = random.Random(f"ascii:{name}")
    probes = [bytes([x, y]) for x in safe for y in safe]
    probes += [bytes(rnd.choice(safe) for _ in range(rnd.randrange(1, 96))) for _ in range(4000)]
    for data in probes:
        if _decodes(data, name) != data.decode("latin-1"):
            return None
    return "".join(f"{b:02x}" for b in sorted(special))


def _always_raises(name: str) -> bool:
    # 빈 입력은 제외: bytes.decode 는 길이 0 이면 코덱을 거치지 않고 "" (본문 서술자는 빈 본문을 해석하지 않음)
    probes = [b"abc", b"\x80\xff", "한글".encode("utf-8"), bytes(range(256)), b"\x00"]
    return all(_decodes(p, name) is None for p in probes)


def collect() -> dict:
    """실행 중인 Python 의 코덱 → 생성 자료 (자기 검증 전)."""
    modules = sorted(m.name for m in pkgutil.iter_modules(encodings.__path__) if m.name not in NOT_CODECS)
    codec_rows: dict[str, list] = {}
    tables: list[dict] = []
    table_index: dict[str, int] = {}
    for mod in modules:
        try:
            info = codecs.lookup(mod)
        except LookupError:
            if mod in WINDOWS_ONLY:
                codec_rows[mod] = [WINDOWS_ONLY[mod], "unported", None]
            continue
        name = info.name
        if mod in UNICODE_KINDS:
            codec_rows[mod] = [name, UNICODE_KINDS[mod]]
        elif mod in KOREAN_KINDS:
            codec_rows[mod] = [name, KOREAN_KINDS[mod]]
        elif _always_raises(name):
            codec_rows[mod] = [name, "fallback"]
        else:
            per = _single_byte_table(name)
            if per is not None:
                ascii_ok = all(per[b] == chr(b) for b in range(0x80))
                units = per[0x80:] if ascii_ok else per
                packed = base64.b64encode("".join(units).encode("utf-16-be")).decode("ascii")
                key = f"{int(ascii_ok)}:{packed}"
                if key not in table_index:
                    table_index[key] = len(tables)
                    tables.append({"ascii": ascii_ok, "units": packed})
                codec_rows[mod] = [name, "table", table_index[key]]
            else:
                codec_rows[mod] = [name, "unported", _ascii_special(name)]
    aliases: dict[str, str] = {}
    for alias, mod in sorted(encodings.aliases.aliases.items()):
        if mod in codec_rows:
            aliases[alias] = mod
    # 모듈 이름 자체도 해석된다 (search_function 의 두 번째 후보): 자료 크기를 줄이려 별칭 표에는 넣지 않고 codecs 키로 판정
    ksx = []
    for lead in range(0xA1, 0xFF):
        for trail in range(0xA1, 0xFF):
            try:
                ch = bytes([lead, trail]).decode("cp949")
            except UnicodeDecodeError:
                ksx.append(UNMAPPED)
                continue
            assert len(ch) == 1 and ord(ch) < 0x10000 and ord(ch) != UNMAPPED, (hex(lead), hex(trail), ch)
            ksx.append(ord(ch))
    makeup = _makeup_tables()
    return {
        "format": FORMAT,
        "python": f"{sys.version_info[0]}.{sys.version_info[1]}",
        "aliases": aliases,
        "codecs": codec_rows,
        "tables": tables,
        "ksx1001": base64.b64encode(b"".join(u.to_bytes(2, "big") for u in ksx)).decode("ascii"),
        "makeup": makeup,
    }


def _makeup_tables() -> dict[str, list[int]]:
    """EUC-KR 조합 순서열 A4 D4 A4 초 A4 중 A4 종 → 자모 번호 (Python euc_kr 해석 결과에서 역산, 세 자리 독립성 확인)."""
    def syllable(x: int, y: int, z: int) -> int | None:
        try:
            out = bytes([0xA4, 0xD4, 0xA4, x, 0xA4, y, 0xA4, z]).decode("euc_kr")
        except UnicodeDecodeError:
            return None
        return ord(out) - 0xAC00 if len(out) == 1 and 0xAC00 <= ord(out) <= 0xD7A3 else None

    cho = [-1] * 94
    jung = [-1] * 94
    jong = [-1] * 94
    for b in range(0xA1, 0xFF):
        s = syllable(b, 0xBF, 0xD4)
        if s is not None:
            cho[b - 0xA1] = s // 588
        s = syllable(0xA1, b, 0xD4)
        if s is not None:
            jung[b - 0xA1] = (s % 588) // 28
        s = syllable(0xA1, 0xBF, b)
        if s is not None:
            jong[b - 0xA1] = s % 28
    for x in range(0x80, 0x100):
        for y in range(0x80, 0x100, 3):
            for z in range(0x80, 0x100, 5):
                got = syllable(x, y, z)
                ok = all(0xA1 <= v <= 0xFE for v in (x, y, z)) and min(cho[x - 0xA1], jung[y - 0xA1], jong[z - 0xA1]) >= 0
                want = cho[x - 0xA1] * 588 + jung[y - 0xA1] * 28 + jong[z - 0xA1] if ok else None
                assert got == want, ("makeup", hex(x), hex(y), hex(z), got, want)
    return {"cho": cho, "jung": jung, "jong": jong}


# ---------------------------------------------------------------------------- 참조 해석기 (두 확장이 이식하는 규칙)

class Ref:
    """생성 자료만으로 동작하는 해석기: JavaScript(core.js)·Java(PyCodecs.java) 와 같은 알고리즘."""

    def __init__(self, data: dict) -> None:
        self.data = data
        self.codecs = data["codecs"]
        self.aliases = data["aliases"]
        self.tables = []
        for t in data["tables"]:
            units = base64.b64decode(t["units"]).decode("utf-16-be")
            self.tables.append(("".join(chr(b) for b in range(0x80)) + units) if t["ascii"] else units)
        raw = base64.b64decode(data["ksx1001"])
        self.ksx = [int.from_bytes(raw[i:i + 2], "big") for i in range(0, len(raw), 2)]
        in_ksx = {u for u in self.ksx if 0xAC00 <= u <= 0xD7A3}
        self.uhc = [cp for cp in range(0xAC00, 0xD7A4) if cp not in in_ksx]
        self.cho, self.jung, self.jong = data["makeup"]["cho"], data["makeup"]["jung"], data["makeup"]["jong"]

    def lookup(self, label: str) -> str | None:
        return resolve(label, self.aliases, self.codecs)

    # -- UTF 계열 (CPython 오류 처리 규칙)
    @staticmethod
    def utf8(data: bytes) -> str:
        out: list[str] = []
        i, n = 0, len(data)
        while i < n:
            b = data[i]
            if b < 0x80:
                out.append(chr(b))
                i += 1
                continue
            if 0xC2 <= b <= 0xDF:
                need, lo, hi, cp = 1, 0x80, 0xBF, b & 0x1F
            elif 0xE0 <= b <= 0xEF:
                need, lo, hi, cp = 2, 0xA0 if b == 0xE0 else 0x80, 0x9F if b == 0xED else 0xBF, b & 0x0F
            elif 0xF0 <= b <= 0xF4:
                need, lo, hi, cp = 3, 0x90 if b == 0xF0 else 0x80, 0x8F if b == 0xF4 else 0xBF, b & 0x07
            else:
                out.append(FFFD)
                i += 1
                continue
            j = i + 1
            ok = True
            for k in range(need):
                if j >= n:
                    ok = False
                    break
                c = data[j]
                if not (lo <= c <= hi):
                    ok = False
                    break
                cp = (cp << 6) | (c & 0x3F)
                lo, hi = 0x80, 0xBF
                j += 1
            if ok:
                out.append(chr(cp))
                i = j
            else:
                out.append(FFFD)
                i = j            # 최대 부분열 (잘못된 바이트는 다음 해석의 시작)
        return "".join(out)

    @staticmethod
    def utf16(data: bytes, little: bool | None) -> str:
        if little is None:
            little = True
            if data[:2] == b"\xff\xfe":
                data = data[2:]
            elif data[:2] == b"\xfe\xff":
                data, little = data[2:], False
        out: list[str] = []
        q, e = 0, len(data)
        unit = (lambda k: data[k] | (data[k + 1] << 8)) if little else (lambda k: (data[k] << 8) | data[k + 1])
        while e - q >= 2:
            ch = unit(q)
            q += 2
            if not 0xD800 <= ch <= 0xDFFF:
                out.append(chr(ch))
                continue
            if ch >= 0xDC00:
                out.append(FFFD)                      # 고립 하위 서로게이트 (2바이트)
                continue
            if e - q < 2:
                out.append(FFFD)                      # 끝의 상위 서로게이트 (+ 홀수 바이트) → 대체 문자 1개로 끝
                return "".join(out)
            ch2 = unit(q)
            if not 0xDC00 <= ch2 <= 0xDFFF:
                out.append(FFFD)                      # 짝 없는 상위 서로게이트 (2바이트, 다음 단위는 다시 해석)
                continue
            q += 2
            out.append(chr(0x10000 + ((ch - 0xD800) << 10) + (ch2 - 0xDC00)))
        if q < e:
            out.append(FFFD)                          # 홀수 끝 바이트
        return "".join(out)

    @staticmethod
    def utf32(data: bytes, little: bool | None) -> str:
        if little is None:
            little = True
            if data[:4] == b"\xff\xfe\x00\x00":
                data = data[4:]
            elif data[:4] == b"\x00\x00\xfe\xff":
                data, little = data[4:], False
        out: list[str] = []
        q, e = 0, len(data)
        while e - q >= 4:
            ch = int.from_bytes(data[q:q + 4], "little" if little else "big")
            q += 4
            out.append(FFFD if (0xD800 <= ch <= 0xDFFF or ch > 0x10FFFF) else chr(ch))
        if q < e:
            out.append(FFFD)
        return "".join(out)

    # -- 한국어 코덱
    def _ksx(self, lead: int, trail: int) -> int | None:
        if 0xA1 <= lead <= 0xFE and 0xA1 <= trail <= 0xFE:
            u = self.ksx[(lead - 0xA1) * 94 + trail - 0xA1]
            return None if u == UNMAPPED else u
        return None

    def _uhc(self, lead: int, trail: int) -> int | None:
        if lead not in UHC_LEADS:
            return None
        if 0x41 <= trail <= 0x5A:
            ti = trail - 0x41
        elif 0x61 <= trail <= 0x7A:
            ti = 26 + trail - 0x61
        elif 0x81 <= trail <= (0xFE if lead < 0xA1 else 0xA0):
            ti = 52 + trail - 0x81
        else:
            return None
        k = (lead - 0x81) * 178 + ti if lead < 0xA1 else 32 * 178 + (lead - 0xA1) * 84 + ti
        return self.uhc[k] if k < len(self.uhc) else None

    def korean(self, data: bytes, euc: bool) -> str:
        out: list[str] = []
        i, n = 0, len(data)
        while i < n:
            c = data[i]
            if c < 0x80:
                out.append(chr(c))
                i += 1
                continue
            if n - i < 2:
                out.append(FFFD)                      # 불완전한 끝: 남은 바이트 전체에 대체 문자 1개
                break
            t = data[i + 1]
            if euc and c == 0xA4 and t == 0xD4:
                if n - i < 8:
                    out.append(FFFD)
                    break
                if data[i + 2] != 0xA4 or data[i + 4] != 0xA4 or data[i + 6] != 0xA4:
                    out.append(FFFD)
                    i += 1
                    continue
                parts = [table[b - 0xA1] if 0xA1 <= b <= 0xFE else -1
                         for table, b in ((self.cho, data[i + 3]), (self.jung, data[i + 5]), (self.jong, data[i + 7]))]
                if min(parts) < 0:
                    out.append(FFFD)
                    i += 1
                    continue
                out.append(chr(0xAC00 + parts[0] * 588 + parts[1] * 28 + parts[2]))
                i += 8
                continue
            u = self._ksx(c, t)
            if u is None and not euc:
                u = self._uhc(c, t)
            if u is None:
                out.append(FFFD)
                i += 1
            else:
                out.append(chr(u))
                i += 2
        return "".join(out)

    def decode_kind(self, key: str, data: bytes) -> str:
        row = self.codecs[key]
        kind = row[1]
        if kind == "utf-8":
            return self.utf8(data)
        if kind == "utf-8-sig":
            return self.utf8(data[3:] if data[:3] == b"\xef\xbb\xbf" else data)
        if kind.startswith("utf-16"):
            return self.utf16(data, {"utf-16": None, "utf-16-le": True, "utf-16-be": False}[kind])
        if kind.startswith("utf-32"):
            return self.utf32(data, {"utf-32": None, "utf-32-le": True, "utf-32-be": False}[kind])
        if kind == "table":
            table = self.tables[row[2]]
            return "".join(table[b] for b in data)
        if kind in ("euc_kr", "cp949"):
            return self.korean(data, kind == "euc_kr")
        raise ValueError(kind)

    def decode_text(self, data: bytes, label: str | None) -> str | None:
        """애드온 _decode_text 와 같은 결과 (본문 창 전체 마스킹이 필요한 미이식 코덱은 None)."""
        key = self.lookup(label) if label is not None else None
        if key is None:
            if data[:3] == b"\xef\xbb\xbf":
                return safe(self.utf8(data[3:]))
            if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
                return safe(self.utf16(data, None))
            return safe(self.utf8(data))
        kind = self.codecs[key][1]
        if kind == "fallback":
            return safe(self.utf8(data))
        if kind == "unported":
            special = self.codecs[key][2]
            if special is None or any(b >= 0x80 for b in data) or any(b in bytes.fromhex(special) for b in data):
                return None
            return data.decode("latin-1")
        return safe(self.decode_kind(key, data))


def safe(text: str) -> str:
    return text.encode("utf-8", "replace").decode("utf-8")


# ---------------------------------------------------------------------------- 자기 검증 (참조 해석기 = 실제 Python 코덱)

def _python_decode(data: bytes, name: str) -> str:
    return data.decode(name, "replace")


def self_check(data: dict) -> list[str]:
    ref = Ref(data)
    problems: list[str] = []
    rnd = random.Random(20261118)

    def check(key: str, payload: bytes) -> None:
        want = _python_decode(payload, data["codecs"][key][0])
        got = ref.decode_kind(key, payload)
        if got != want and len(problems) < 20:
            problems.append(f"{key}: {payload.hex()} → {got!r} != {want!r}")

    for key, row in data["codecs"].items():
        kind = row[1]
        if kind in ("fallback", "unported"):
            continue
        check(key, bytes(range(256)))
        if kind in ("euc_kr", "cp949"):
            for lead in range(0x80, 0x100):
                for trail in range(0x100):
                    check(key, bytes([lead, trail]))
                    check(key, bytes([lead, trail, 0x41]))
            pool = [0xA4, 0xD4, 0xA1, 0xBF, 0xB0, 0x81, 0x41, 0x5A, 0xC6, 0xFE, 0x80, 0xFF, 0x20]
            for _ in range(20000):
                check(key, bytes(rnd.choice(pool) if rnd.random() < 0.7 else rnd.randrange(256) for _ in range(rnd.randrange(1, 24))))
        elif kind.startswith(("utf-16", "utf-32")):
            pool = [0x00, 0xD8, 0xDB, 0xDC, 0xDF, 0xFF, 0xFE, 0x41, 0x10, 0x11]
            for _ in range(20000):
                check(key, bytes(rnd.choice(pool) if rnd.random() < 0.8 else rnd.randrange(256) for _ in range(rnd.randrange(0, 19))))
        elif kind.startswith("utf-8"):
            pool = [0xC2, 0xDF, 0xE0, 0xED, 0xEF, 0xF0, 0xF4, 0xF5, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xC1, 0x41, 0xBB]
            for _ in range(20000):
                check(key, bytes(rnd.choice(pool) if rnd.random() < 0.8 else rnd.randrange(256) for _ in range(rnd.randrange(0, 13))))
        else:
            for _ in range(200):
                check(key, bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 40))))
    # 이름 해석: 별칭·모듈 이름·대소문자·구두점·비ASCII 변형이 codecs.lookup 과 같은 코덱을 고르는지
    labels = set(data["aliases"]) | set(data["codecs"])
    variants = set()
    for label in labels:
        variants |= {label, label.upper(), label.replace("_", "-"), label.replace("_", "."), f"-{label}-", label.replace("_", "--"),
                     label.replace("_", "\u0130"), label.replace("_", ""), label + ".x", "x-" + label}
    variants |= {"", "-", "..", "utf.8", "iso8859.1", "ks_c_5601-1987", "KS_C_5601-1987", "x-euc-kr", "EUC-KR", "euc_kr", "CP949", "ms949", "UHC",
                 "windows-949", "unicode-1-1-utf-8", "UTF8", "utf-8", "latin-1", "Latin1", "iso-8859-1", "us-ascii", "cp65001", "dbcs", "mbcs",
                 "johab", "shift_jis", "gbk", "idna", "punycode", "base64", "rot13", "undefined"}
    for label in sorted(variants):
        try:
            want = codecs.lookup(label).name
        except LookupError:
            want = None
        key = ref.lookup(label)
        got = data["codecs"][key][0] if key is not None else None
        if key is not None and key in WINDOWS_ONLY and want is None:
            continue                                   # Windows 전용 코덱: 이 환경에서는 조회 불가, 자료에서는 미이식으로 판정
        if got != want and len(problems) < 40:
            problems.append(f"lookup {label!r}: {got!r} != {want!r}")
    return problems


# ---------------------------------------------------------------------------- 출력

JS_HEADER = """// 생성 파일 (직접 수정 금지): python contrib/tools/gen_pycodecs.py
// Python {python} codecs 기준 charset 해석 자료 (별칭·1바이트 표·KS X 1001 표·EUC-KR 조합 순서열), core.js 의 decodeText 가 사용
// Copyright (c) 2001-2024 Python Software Foundation; All Rights Reserved. 고지: THIRD_PARTY_NOTICES.txt
"""


def render(data: dict) -> tuple[str, str]:
    text = json.dumps(data, ensure_ascii=True, sort_keys=False, separators=(",", ":"))
    js = JS_HEADER.format(python=data["python"]) + f"export const PYCODECS = {text};\n"
    return js, text + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="현재 Python 으로 만든 자료와 두 출력 파일이 같은지 확인")
    args = parser.parse_args(argv)
    data = collect()
    problems = self_check(data)
    if problems:
        print("참조 해석기와 Python 코덱 불일치 → 출력하지 않음", file=sys.stderr)
        for p in problems:
            print("  " + p, file=sys.stderr)
        return 2
    js, js_json = render(data)
    if args.check:
        stale = [str(p.relative_to(ROOT)) for p, text in ((JS_OUT, js), (JSON_OUT, js_json))
                 if not p.is_file() or p.read_text(encoding="utf-8") != text]
        if stale:
            print("갱신 필요: " + ", ".join(stale) + f" (Python {data['python']} 코덱 자료와 다름)")
            return 1
        print(f"최신 상태 (Python {data['python']}, 코덱 {len(data['codecs'])}개, 별칭 {len(data['aliases'])}개, 1바이트 표 {len(data['tables'])}개)")
        return 0
    JSON_OUT.parent.mkdir(parents=True, exist_ok=True)
    JS_OUT.write_text(js, encoding="utf-8", newline="\n")
    JSON_OUT.write_text(js_json, encoding="utf-8", newline="\n")
    kinds: dict[str, int] = {}
    for row in data["codecs"].values():
        kinds[row[1]] = kinds.get(row[1], 0) + 1
    print(f"생성: {JS_OUT.relative_to(ROOT)} ({len(js)} 바이트), {JSON_OUT.relative_to(ROOT)} ({len(js_json)} 바이트)")
    print(f"Python {data['python']}: 코덱 {len(data['codecs'])}개 {json.dumps(kinds, ensure_ascii=False)}, 별칭 {len(data['aliases'])}개")
    return 0


if __name__ == "__main__":
    sys.exit(main())
