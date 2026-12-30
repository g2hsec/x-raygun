"""이미 아는 값: 이름에 뜻이 없어도 값이 같으면 찾는다.

앱마다 이름을 다르게 짓고 난독화하면 `{"a": "hunter2!x"}` 의 a 가 비밀번호인지 이름으로는 알 수 없다. 점검자가 앱에 입력한 값(프로젝트 파일의
traffic.pii_markers, 점검 중에 등록한 값)과 앱이 통신과 후킹 기록에서 분명한 이름으로 주고받은 값(password, access_token)은 뜻을 이미 알므로 값으로 찾는다.
판정(android_storage.Judge, adb.scan_sensitive, flow.sensitive)과 화면의 표시(exposure)가 이 목록 하나를 함께 쓰고, 목록은 엔진이 채운다.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import threading
import time
import unicodedata
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import parse_qsl, quote, quote_plus, urlsplit

from . import savefile

CONFIG, REGISTERED, LEARNED = "config", "registered", "learned"
SOURCES = (REGISTERED, CONFIG, LEARNED)          # 같은 값이 여러 곳에 있으면 앞의 것을 쓴다
SOURCE_KO = {CONFIG: "프로젝트 파일", REGISTERED: "등록", LEARNED: "통신·후킹 기록"}
VALUE_MIN, VALUE_MAX, LABEL_MAX, VALUES_MAX = 4, 4096, 30, 200
HEAD = 3                            # 색인이 보는 앞 글자 수이자 가장 짧은 값(한글 이름)의 길이
SHORT = 8                           # 이 자리까지의 숫자는 크기·날짜·번호와 우연히 같을 수 있다
CLAIM_SECONDS = 3.0                 # 다른 프로세스가 값 파일을 고치는 동안 기다리는 시간
DEFAULT_LABEL = "시험 값"
BY_TESTER = "점검자가 민감으로 표시한 "        # 표시 때문에 남긴 증적의 까닭은 이 말로 시작한다
MARKED = "민감 표시"                # 점검자가 종류를 적지 않고 민감하다고 표시한 값과 자리의 종류
NAME_MAX, PATH_MAX, MARKS_MAX = 1000, 1024, 500          # 이름으로 표시한 자리: 이름과 경로의 길이, 개수
LABELS = ("비밀번호", "PIN", "토큰", "인증번호", "카드번호", "주민등록번호", "계좌번호", "이메일", "전화번호", "이름", "주소", "생년월일", "회원번호")          # 입력 화면에 보여 주는 보기. 다른 말도 쓸 수 있다
VALUES_FILE = "values.json"
HASHES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512"}

_SECRET = re.compile(r"비밀번호|패스워드|비번|암호(?!화)|핀번호|^핀$|\bpin\b|password|passwd|토큰|token|인증번호|\botp\b|키$|\bkey\b|secret|시크릿|카드번호|주민(?:등록)?번호|복구 ?문구|cvc|cvv", re.I)
_TYPED = re.compile(r"비밀번호|패스워드|비번|암호(?!화)|핀번호|^핀$|\bpin\b|password|passwd", re.I)          # 서버와 앱이 해시로 바꿔 두는 값
_MAIL = re.compile(r"[^\s@]{1,64}@[\w\-]+(?:\.[\w\-]+)+")
_CARD = re.compile(r"(?:\d[- ]?){14,15}\d")
_RESIDENT = re.compile(r"\d{6}-?[1-8]\d{6}")
_COMMON = {"password", "passwd", "admin", "administrator", "test", "tester", "guest", "user", "username", "root", "demo", "sample", "default", "qwerty", "asdf", "qwer", "1q2w", "abcd", "secret", "token", "pass", "login", "null"}
_USELESS = {"true", "false", "null", "none", "undefined", "unknown"}
# 판정기의 목록(_ID_NAMES)에 없는, 숫자가 크기·위치·횟수를 뜻하는 낱말
_COUNTING = {"width", "height", "len", "step", "like", "likes", "pos", "position", "left", "top", "right", "bottom", "sec", "secs", "percent", "progress", "dpi", "density", "page", "pages", "row", "rows",
             "col", "cols", "zip", "zipcode", "delay", "timeout", "interval", "port", "pid", "tid", "status", "year", "speed", "rate", "fps", "frame", "frames", "level", "point", "usage", "volume", "weight"}
_YEAR = re.compile(r"(?:19|20)\d\d")
_ESCAPED = re.compile(r"(?:%[0-9A-Fa-f]{2}|\\[nrt]|\\u[0-9A-Fa-f]{4})$")          # 앞 글자가 부호화의 끝이면 낱말이 이어진 것이 아니다
_CODED = r"(?<=%[0-9A-Fa-f]{2})|(?<=\\[nrt])"          # 앞의 %3D 와 \n 은 부호화한 구분자이다
_UNITS = "원년월일개건점회분초명호번위배"
_B64_RUN = re.compile(r"[A-Za-z0-9+/_\-]*={0,2}")
_B64_BEFORE = re.compile(r"[A-Za-z0-9+/_\-]*$")
_DIGITS_BEFORE = re.compile(r"(?<![A-Za-z_\d])\d+.$")          # 시각과 소수의 앞부분. k7:482913 의 7 은 이름의 일부이다
_HEX_RUN = re.compile(r"[0-9A-Fa-f]*")
_HEX_BEFORE = re.compile(r"[0-9A-Fa-f]*$")
_HANGUL_NAME = re.compile(r"[가-힣]{3}")
_NAME_BEFORE = re.compile(r"([A-Za-z_가-힣][\w가-힣.\-]{0,63})[\"']?[ \t]*[:=][ \t]*[\"']?$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]")
_BROKEN = re.compile("[\ud800-\udfff\ufffd]")          # 짝이 없는 대리 문자와, 다른 문자 집합으로 읽어 잃어버린 글자
_EDGE = " \t\r\"'"


class KnownError(ValueError):
    """값 목록의 요청 거부 (status_code 는 API 응답 코드)."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code


@dataclass(frozen=True)
class Value:
    """뜻을 아는 값 하나. origin 은 증적에 적는 출처 (`등록한 시험 값(비밀번호)`, `로그인 요청의 password`)."""

    value: str
    label: str = DEFAULT_LABEL
    source: str = REGISTERED
    origin: str = ""
    id: str = ""
    added: str = ""
    marked: bool = False            # 점검자가 저장된 값을 보고 민감하다고 표시했는지. 종류와 관계없이 원문이면 취약이다
    before: str = ""                # 표시하기 전에 등록해 둔 종류. 표시를 지우면 이 종류로 되돌린다

    @property
    def secret(self) -> bool:
        """평문이면 취약으로 볼 값인지. 이메일·이름 같은 개인정보와 세션 쿠키는 판정 기준에 따라 확인필요이다."""
        return self.marked or _SECRET.search(self.label) is not None and not re.search(r"쿠키|세션", self.label)

    @property
    def why(self) -> str:
        return self.origin + (" 와 같은 값" if self.source == LEARNED else "과 같음")


@dataclass(frozen=True)
class Mark:
    """점검자가 이름으로 표시한 자리 하나: 이 파일의 이 키나 열에 저장한 값은 내용과 관계없이 민감하다. 경로와 이름이 그대로 같을 때만 맞는다."""

    path: str
    name: str                       # 키, `표.열`, JSON 경로 (stores.parse.value_name)
    label: str = ""
    id: str = ""
    added: str = ""

    @property
    def why(self) -> str:
        return BY_TESTER + "자리" + (f"({self.label})" if self.label else "")


class Match(NamedTuple):
    """글에서 찾은 자리. form 은 바꿔 적은 방식(base64, MD5 해시), 그대로 적었으면 빈 문자열이다."""

    start: int
    end: int
    value: Value
    form: str
    hashed: bool
    level: str                      # fail(비밀값의 원문이나 부호화만 한 값) | review(해시, 개인정보, 흔한 값)

    @property
    def desc(self) -> str:
        """증적에 적는 까닭."""
        if self.hashed:
            return f"{self.value.origin}의 {self.form}와 같음"
        return self.value.why + (f", {self.form}" if self.form else "")

    @property
    def label(self) -> str:
        """화면에 적는 값의 종류."""
        return f"{self.value.label} 해시" if self.hashed else self.value.label


class _Form(NamedTuple):
    text: str
    value: Value
    name: str = ""
    hashed: bool = False
    alone: bool = False             # 앞뒤에 글자가 이어지지 않는 자리에서만 맞는 짧은 값
    word: bool = False              # 낱말과 숫자뿐인 값: 더 긴 낱말이나 번호의 토막(android1 과 android12)은 같은 값이 아니다
    packed: str = ""                # 긴 글과 함께 부호화한 자리에서도 찾는 표기 (base64, hex). 풀어서 값의 앞뒤를 확인한다


# ---------------------------------------------------------------------------- 값 하나의 모양
def _digits(value: str) -> bool:
    return value.isascii() and value.isdigit()


def common(value: str) -> bool:
    """여러 앱의 설정 값과 우연히 같을 수 있는 흔한 값인지: 되풀이하거나 이어지는 숫자, 연도, 시험용 낱말."""
    low = value.lower()
    if _digits(value):
        return len(set(value)) == 1 or value in "01234567890" or value in "09876543210" or _YEAR.fullmatch(value) is not None
    return low in _COMMON or len(set(low)) == 1


def typed(label: str) -> bool:
    """비밀번호·PIN 처럼 해시로 바꿔 저장하거나 보내는 값의 종류인지."""
    return _TYPED.search(label) is not None


def _weak(value: str) -> bool:
    """글 가운데에서는 다른 뜻일 수 있는 값인지: 다섯 자리까지의 숫자, 글자만 있는 낱말."""
    return _digits(value) and len(value) <= 5 or value.replace(" ", "").isalpha()


def guess_label(value: str) -> str:
    """종류를 적지 않은 값의 종류. 모양으로 알 수 있는 것만 정한다."""
    from .checks import adb

    for form, label in ((_MAIL, "이메일"), (adb._PHONE_FORM, "전화번호"), (_RESIDENT, "주민등록번호"), (_CARD, "카드번호")):
        if form.fullmatch(value):
            return label
    return "토큰" if value.startswith("eyJ") and value.count(".") >= 2 else DEFAULT_LABEL


def _b64_cores(raw: bytes) -> Iterator[str]:
    """raw 앞에 0–2바이트가 더 있을 때 base64 로 적으면 늘 나타나는 가운데 토막. 긴 글 속에 부호화된 값(Basic 인증, JWT 의 클레임)을 풀지 않고 찾는다."""
    for shift, skip in ((0, 0), (1, 2), (2, 3)):
        yield base64.b64encode(b"\0" * shift + raw + b"\0" * 3).decode()[skip:(shift + len(raw)) * 8 // 6]


def _plain(v: Value) -> _Form:
    text = v.value
    return _Form(text, v, alone=_digits(text) or len(text) < 8 or guess_label(text) == "전화번호", word=len(text) < 12 and text.isalnum())


def _forms(v: Value) -> list[_Form]:
    """값을 적는 흔한 방법들. 앞의 것일수록 원문에 가깝다."""
    from .checks import adb

    text, raw = v.value, v.value.encode("utf-8", "replace")
    out = [_plain(v)]
    if _MAIL.fullmatch(text):
        out += [_Form(t, v) for t in (text.lower(), text.upper())]
    if not text.isascii():
        out += [_Form(unicodedata.normalize(form, text), v) for form in ("NFC", "NFD")]
    if not _digits(text) and _digits(plain := re.sub(r"[-. ]", "", text)) and len(plain) >= 8:          # 010-1234-5678, 카드번호
        out.append(_Form(plain, v, "구분 기호 제외", alone=True))
    if adb._PHONE_FORM.fullmatch(text):          # 국가번호와 구분 기호만 다른 같은 번호
        local = adb._phone_digits(text)
        for sep in ("", "-", " ", "."):
            rest = sep.join((local[1:3], local[3:-4], local[-4:]))
            out += [_Form(head + rest, v, "다르게 적은 번호", alone=True) for head in ("0", f"82{sep}", f"+82{sep}", "+82 ")]
    urls = [quote(text, safe=""), quote(text, safe="!*'()"), quote_plus(text)]
    out += [_Form(t, v, "URL 인코딩", alone=len(t) < 8) for url in urls for t in (url, re.sub(r"%[0-9A-F]{2}", lambda m: m[0].lower(), url), url.replace("%", "%25"))]
    slashed = [json.dumps(text)[1:-1], json.dumps(text, ensure_ascii=False)[1:-1]]
    out += [_Form(t, v, "JSON 이스케이프", alone=len(t) < 8) for t in (*slashed, *(s.replace("/", "\\/") for s in slashed), *(s.replace("\\", "\\\\") for s in slashed))]
    out += [_Form(t, v, "XML 이스케이프", alone=len(t) < 8) for t in (html.escape(text), html.escape(text, quote=False), html.escape(text).replace("&#x27;", "&#39;").replace("&quot;", "&#34;"))]
    whole = base64.b64encode(raw).decode()
    short = len(raw) < 6
    out += [_Form(t, v, "base64", alone=short, packed="" if short else "base64") for one in (whole, whole.rstrip("=")) for t in (one, one.replace("+", "-").replace("/", "_"))]
    out += [_Form(t, v, "base64", packed="base64") for core in _b64_cores(raw) if len(core) >= 8 for t in (core, core.replace("+", "-").replace("/", "_"))]
    out += [_Form(t, v, "16진수", alone=len(raw) < 8, packed="" if len(raw) < 8 else "hex") for t in (raw.hex(), raw.hex().upper())]
    if typed(v.label) or _digits(text):          # 숫자만 있는 값의 해시가 같으면 종류를 몰라도 우연일 수 없다
        for name, shown in HASHES.items():
            digest = hashlib.new(name, raw).digest()
            packed = base64.b64encode(digest).decode()
            out += [_Form(t, v, f"{shown} 해시", hashed=True) for t in (digest.hex(), digest.hex().upper(), packed.rstrip("="), packed.rstrip("=").replace("+", "-").replace("/", "_"))]
    return out


@lru_cache(maxsize=4096)
def counted(name: str) -> bool:
    """숫자가 크기·횟수·식별자를 뜻하는 이름인지 (size, count, user_id). 짧은 PIN 과 같은 숫자가 우연히 나오는 자리이다."""
    from .checks import android_storage as storage

    return bool(storage._tokens(name) & (storage._ID_NAMES | _COUNTING) - {"code", "key", "session"})


class _Index:
    """값의 모든 표기를 앞 글자로 찾는 색인. 글의 길이에 비례하고 값의 개수에는 거의 영향을 받지 않는다."""

    def __init__(self, values: Iterable[Value]) -> None:
        self.forms: dict[str, _Form] = {}
        # 다른 값의 다른 표기와 글이 같으면(010-1234-5678 과 01012345678) 점검자가 표시한 값이 먼저다. 뒤로 밀리면 표시해도 강조와 판정이 바뀌지 않는다
        for form in sorted((form for v in values for form in _forms(v)), key=lambda form: form.hashed or not form.value.marked):
            if len(form.text) >= HEAD:
                self.forms.setdefault(form.text, form)
        self.heads: dict[str, list[_Form]] = {}
        for form in self.forms.values():
            self.heads.setdefault(form.text[:HEAD], []).append(form)

    def _candidates(self, text: str) -> Iterator[tuple[int, _Form]]:
        if 2 * len(self.forms) < len(text) and len(self.forms) < 1000:          # 긴 글은 표기마다 찾는 편이 빠르다
            for form in self.forms.values():
                at = text.find(form.text)
                while at >= 0:
                    yield at, form
                    at = text.find(form.text, at + len(form.text))
            return
        get = self.heads.get
        for at in range(len(text) - HEAD + 1):
            if row := get(text[at:at + HEAD]):
                for form in row:
                    if text.startswith(form.text, at):
                        yield at, form

    def find(self, text: str) -> list[Match]:
        found: list[Match] = []
        for at, form in self._candidates(text):
            end = at + len(form.text)
            if form.packed:          # 부호화한 글을 풀어 본 수준. base64 는 이어진 글 전체를 구간으로 본다
                before, after = (_B64_BEFORE, _B64_RUN) if form.packed == "base64" else (_HEX_BEFORE, _HEX_RUN)
                first, last = at - len(before.search(text, max(0, at - 400), at)[0]), after.match(text, end, min(len(text), end + 400)).end()
                level = _inside(text[first:last], form)
                at, end = (first, last) if form.packed == "base64" else (at, end)
            else:
                level = _judged(text, at, end, form)
            if not level:
                continue
            found.append(Match(at, end, form.value, form.name, form.hashed, level))
        if len(found) < 2:
            return found
        out: list[Match] = []
        for m in sorted(found, key=lambda m: (m.start, m.level != "fail", -m.end, m.form != "")):
            if not out or m.start >= out[-1].end:
                out.append(m)
            elif m.level == "fail" and out[-1].level != "fail" or m.level == out[-1].level and m.end - m.start > out[-1].end - out[-1].start:
                out[-1] = m
        return out


def _judged(text: str, start: int, end: int, form: _Form) -> str:
    """찾은 자리의 수준. 다른 낱말이나 번호의 토막, 우연히 같은 숫자이면 빈 문자열."""
    if form.alone and not _alone(text, start, end, _digits(form.text)) or form.word and _joined(text, start, end):
        return ""
    return _level(text, start, end, form)


def _inside(run: str, form: _Form) -> str:
    """부호화한 글을 풀어 그 안에 적힌 값의 수준. 글의 시작을 모르므로 자리를 옮겨 가며 푼다."""
    plain, levels = _plain(form.value), set()
    for skip in range(4 if form.packed == "base64" else 2):
        body = run[skip:].rstrip("=")
        try:
            raw = bytes.fromhex(body[:len(body) // 2 * 2]) if form.packed == "hex" else base64.urlsafe_b64decode((body[:-1] if len(body) % 4 == 1 else body).replace("+", "-").replace("/", "_") + "=" * (-len(body) % 4 % 3))
        except ValueError:
            continue
        text = raw.decode("utf-8", "replace")
        levels |= {_judged(text, m.start(), m.end(), plain) for m in re.finditer(re.escape(plain.text), text)}
    return "fail" if "fail" in levels else "review" if "review" in levels else ""


def _ascii_word(c: str) -> bool:
    return c.isascii() and (c.isalnum() or c == "_")


def _joined(text: str, start: int, end: int) -> bool:
    """값의 첫 글자나 마지막 글자가 같은 종류의 글자로 이어지는지 (mytest1234, android12): 더 긴 낱말이나 번호의 토막이다."""
    def same(a: str, b: str) -> bool:
        return a.isascii() and b.isascii() and (a.isalpha() and b.isalpha() or a.isdigit() and b.isdigit())
    before = text[max(0, start - 6):start]
    return bool(before) and same(before[-1], text[start]) and not _ESCAPED.search(before) or same(text[end - 1], text[end:end + 1])


def _alone(text: str, start: int, end: int, number: bool) -> bool:
    """구간이 다른 낱말이나 번호의 일부가 아닌지. 숫자는 소수(37.482913), 색(#482913), 시각, 이어 적은 식별자(item-4829-a)의 토막도 아니어야 한다."""
    before, after = text[max(0, start - 12):start], text[end:end + 3]
    marks = ".,:" if end - start <= 5 else ".:"          # 쉼표로 이은 숫자(CSV)는 여섯 자리부터 한 칸으로 본다
    if before and not _ESCAPED.search(before):
        last = before[-1]
        if _ascii_word(last) or number and (last in "#%+-" or last in marks and _DIGITS_BEFORE.search(before) or last == "/" and end - start <= 5):
            return False
    if not after:
        return True
    if _ascii_word(after[0]):
        return False
    return not number or not (after[0] in _UNITS or after[0] == "%" and not re.match(r"%[0-9A-Fa-f]{2}", after) or after[0] in marks + "-" and after[1:2].isdigit() or after[0] == "/" and end - start <= 5)


def _by_name(name: str, digits: int) -> str:
    """크기·횟수·식별자의 이름에 든 짧은 숫자의 수준: 다섯 자리까지는 우연으로 보고(빈 문자열), 그보다 길면 확인필요로 남긴다."""
    return "fail" if digits > SHORT or not counted(name) else "" if digits <= 5 else "review"


def _level(text: str, start: int, end: int, form: _Form) -> str:
    """찾은 자리의 수준. 우연히 같은 숫자로 보면 빈 문자열."""
    value = form.value.value
    number = short(form.text)
    name = _NAME_BEFORE.search(text, max(0, start - 70), start) if number else None
    if form.value.marked and not form.hashed:          # 우연히 같을 수 있는 짧은 숫자도 빼지 않고 확인필요로 남긴다
        loose = number and (counted(name[1]) if name else len(form.text) <= 5) and not _by_itself(text, start, end)
        return "review" if loose else "fail"
    if name and (limit := _by_name(name[1], len(form.text))) != "fail":
        return limit
    if form.hashed or not form.value.secret or common(value):
        return "review"
    if (_weak(value) or number and not name) and not _by_itself(text, start, end):          # 이름이 없는 짧은 숫자와 낱말은 줄이나 칸에 그 값만 있을 때만 확정한다
        return "review"
    return "fail"


def short(text: str) -> bool:
    """다른 뜻의 숫자와 우연히 같을 수 있는 짧은 숫자인지."""
    return _digits(text) and len(text) <= SHORT


def _by_itself(text: str, start: int, end: int) -> bool:
    """줄이나 칸에 그 구간만 있는지."""
    first, last = text.rfind("\n", 0, start) + 1, text.find("\n", end)
    return not text[first:start].strip(_EDGE) and not text[end:last if last >= 0 else len(text)].strip(_EDGE + ",")


# ---------------------------------------------------------------------------- 프로세스 하나에 하나인 목록
class _State(NamedTuple):
    values: tuple[Value, ...] = ()
    names: tuple[str, ...] = ()
    index: _Index | None = None
    name_rx: re.Pattern[str] | None = None
    digest: str = ""
    marks: tuple[Mark, ...] = ()
    places: dict[str, dict[str, Mark]] = {}          # 파일 경로 → 이름 → 표시
    marking: bool = False                            # 값으로 표시한 것이 있는지


_lock = threading.RLock()
_sources: dict[str, tuple[Value, ...]] = {}
_refused: frozenset[str] | None = None          # 점검자가 목록에서 뺀 배운 값. 값 파일을 읽지 못했으면 None
_state = _State()
_listeners: list[Callable[[], None]] = []


def on_change(clear: Callable[[], None]) -> None:
    """목록이 바뀌면 부를 함수. 결과를 기억하는 모듈(exposure, android_storage, adb)이 cache_clear 를 등록한다."""
    _listeners.append(clear)


def _wildcard(names: Iterable[str]) -> re.Pattern[str] | None:
    forms = [".*".join(map(re.escape, name.split("*"))) for name in names]
    return re.compile("|".join(forms), re.I | re.S) if forms else None


def _swap(names: Iterable[str], marks: tuple[Mark, ...] | None = None) -> None:
    global _state
    marks = _state.marks if marks is None else marks
    values = tuple({v.value: v for source in reversed(SOURCES) for v in reversed(_sources.get(source, ()))}.values())[::-1]
    names = tuple(names)
    body = json.dumps([[(v.value, v.label, v.origin) for v in values], names, *([[(m.path, m.name, m.label) for m in marks]] if marks else [])], ensure_ascii=False)
    places: dict[str, dict[str, Mark]] = {}
    for mark in marks:
        places.setdefault(mark.path, {})[mark.name] = mark
    _found.cache_clear()
    _state = _State(values, names, _Index(values) if values else None, _wildcard(names), hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()[:16] if values or names or marks else "",
                    marks, places, any(v.marked for v in values))
    _found.cache_clear()          # 다른 스레드가 바꾸는 사이에 앞의 목록으로 채운 것
    for clear in _listeners:
        clear()


def put(source: str, values: Iterable[Value]) -> bool:
    """한 출처의 값을 통째로 바꾼다. 반환: 목록이 달라졌는지."""
    rows = tuple(values)[:VALUES_MAX * 5]
    with _lock:
        if _sources.get(source, ()) == rows:
            return False
        _sources[source] = rows
        _swap(_state.names)
    return True


def set_names(names: Iterable[str]) -> bool:
    """프로젝트가 민감하다고 지정한 이름 (target.sensitive_names). `*` 는 아무 글자."""
    names = tuple(dict.fromkeys(str(n).strip() for n in names if str(n).strip()))
    with _lock:
        if names == _state.names:
            return False
        _swap(names)
    return True


def set_marks(marks: Iterable[Mark]) -> bool:
    """점검자가 이름으로 표시한 자리의 목록을 바꾼다."""
    marks = tuple(marks)
    with _lock:
        if marks == _state.marks:
            return False
        _swap(_state.names, marks)
    return True


def refuse(values: Iterable[str] | None) -> None:
    global _refused
    _refused = None if values is None else frozenset(values)


def refused() -> frozenset[str] | None:
    """점검자가 목록에서 뺀 배운 값. 누적한 결과를 정리할 때 아직 다시 배우지 못한 값과 구분한다. None: 목록이 온전한지 몰라서 정리하면 안 된다."""
    return _refused


def reset() -> None:
    """목록을 비운다 (엔진 종료, 시험)."""
    refuse(None)
    with _lock:
        if _sources or _state.names or _state.marks:
            _sources.clear()
            _swap((), ())


@contextmanager
def using(values: Iterable[Value | tuple[str, str]] = (), names: Iterable[str] = (), learned: Iterable[Value] = (), marks: Iterable[Mark] = ()) -> Iterator[None]:
    """블록 안에서만 쓰는 목록 (시험, 한 번만 도는 도구). 끝나면 앞의 목록으로 되돌린다."""
    global _sources
    with _lock:
        before, before_names, before_marks = dict(_sources), _state.names, _state.marks
        _sources.clear()
        _sources[REGISTERED] = tuple(v if isinstance(v, Value) else registered(*v) for v in values)
        _sources[LEARNED] = tuple(learned)
        _swap(tuple(names), tuple(marks))
    try:
        yield
    finally:
        with _lock:
            _sources = before
            _swap(before_names, before_marks)


def values() -> tuple[Value, ...]:
    """쓰고 있는 값 (등록, 프로젝트 파일, 통신·후킹 순서). 같은 값은 한 번만 있다."""
    return _state.values


def digest() -> str:
    """값과 이름의 목록을 대표하는 글. 비어 있으면 빈 문자열이다. 판정을 재사용하는 쪽이 목록이 바뀌었는지 볼 때 쓴다."""
    return _state.digest


def marks_of(path: str) -> dict[str, Mark]:
    """이 파일에서 점검자가 표시한 이름."""
    return _state.places.get(path, {})


def marking() -> bool:
    """값으로 표시한 것이 있는지. 없으면 저장한 값을 하나씩 살필 필요가 없다."""
    return _state.marking


def mark_ids() -> list[str]:
    """지금 있는 민감 표시의 번호. 점검한 뒤에 새로 표시했는지 볼 때 쓴다."""
    return sorted([v.id for v in _state.values if v.marked] + [m.id for m in _state.marks])


def marked_in(text: str) -> Match | None:
    """글에 읽을 수 있게 적힌, 점검자가 표시한 값 (처음 하나). 해시는 원문이 아니므로 뺀다."""
    return next((m for m in find(text) if m.value.marked and not m.hashed), None) if _state.marking else None


def find(text: str) -> list[Match]:
    """글에서 아는 값과 같은 자리 (겹치지 않게, 앞에서부터)."""
    index = _state.index
    if index is None or len(text) < HEAD:
        return []
    return list(_found(text)) if len(text) <= 256 else index.find(text)


@lru_cache(maxsize=4096)
def _found(text: str) -> tuple[Match, ...]:
    """저장한 값 하나를 판정기가 여러 번 물어보므로 짧은 글의 결과는 기억한다."""
    index = _state.index
    return tuple(index.find(text)) if index is not None else ()


def find_in(name: str, text: str, chance: set[str] | None = None) -> list[Match]:
    """이름이 있는 값(저장한 항목, 줄마다 한 칸씩 적은 표의 열)에서 아는 값과 같은 자리. chance: 이름을 보고 우연으로 여긴 값을 담을 곳."""
    found = find(text)
    if not found or not name:
        return found
    limits = [_by_name(name, m.end - m.start) if not m.value.marked and _digits(text[m.start:m.end]) and _by_itself(text, m.start, m.end) else "fail" for m in found]
    if chance is not None:
        chance.update(m.value.value for m, limit in zip(found, limits) if not limit)
    return [m._replace(level="review") if limit == "review" else m for m, limit in zip(found, limits) if limit]


def named(name: str) -> bool:
    """프로젝트가 민감하다고 지정한 이름인지. 점으로 이은 이름은 마지막 토막도 본다 (flutter.k1)."""
    rx = _state.name_rx
    return rx is not None and (rx.fullmatch(name) is not None or rx.fullmatch(name.rpartition(".")[2]) is not None)


def marker_edges(marker: str) -> tuple[str, str]:
    """통신 대조에서 값의 앞뒤에 둘 조건(정규식): 점검 중에 등록한 짧은 숫자와 낱말은 다른 번호나 낱말의 일부로 찾지 않는다. 프로젝트 파일의 pii_markers 는 적은 그대로 찾는다."""
    if any(v.value == marker for v in _sources.get(CONFIG, ())) or all(v.value != marker for v in _sources.get(REGISTERED, ())):
        return "", ""
    if short(marker):
        marks = "[.,:]" if len(marker) <= 5 else "[.:]"          # _alone 과 같은 기준
        return rf"(?:(?<![0-9A-Za-z_])|{_CODED})(?<!\d{marks})", rf"(?![0-9A-Za-z_]|{marks}\d)"
    if not _plain(registered(marker)).word:
        return "", ""
    kinds = ["[0-9]" if c.isascii() and c.isdigit() else "[A-Za-z]" if c.isascii() else "[^\\s\\S]" for c in (marker[0], marker[-1])]
    return rf"(?:(?<!{kinds[0]})|{_CODED})", f"(?!{kinds[1]})"


# ---------------------------------------------------------------------------- 등록
def registered(value: str, label: str = "", source: str = REGISTERED, id: str = "", added: str = "", marked: bool = False, before: str = "") -> Value:
    label = label or guess_label(value)
    if marked:
        label = MARKED if label == DEFAULT_LABEL else label
        return Value(value, label, source, BY_TESTER + "값" + (f"({label})" if label != MARKED else ""), id or _id(value), added, True, before)
    return Value(value, label, source, "등록한 시험 값" + (f"({label})" if label != DEFAULT_LABEL else ""), id or _id(value), added)


_salt = secrets.token_bytes(16)


def _id(value: str) -> str:
    """이 프로세스에서만 같은 번호. 짧은 PIN 도 번호로 값을 짐작할 수 없다."""
    return hmac.new(_salt, value.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:10]


def checked(value: Any, label: Any = "") -> tuple[str, str]:
    """등록할 값과 종류. 쓸 수 없으면 KnownError."""
    text, kind = str(value if value is not None else "").strip(), re.sub(r"\s+", " ", str(label or "")).strip()
    if len(text) < VALUE_MIN and not _HANGUL_NAME.fullmatch(text):
        raise KnownError(400, f"값은 {VALUE_MIN}자 이상 필요, 한글 이름은 {HEAD}자부터 (짧은 값은 다른 글자와 우연히 일치)")
    if len(text) > VALUE_MAX:
        raise KnownError(400, f"값은 {VALUE_MAX:,}자 이하 필요")
    if _CONTROL.search(text) or _BROKEN.search(text):
        raise KnownError(400, "값에 줄바꿈이나 제어 문자, 깨진 글자 사용 불가 → 한 줄로 된 값 입력")
    if text.lower() in _USELESS:
        raise KnownError(400, f"설정 값에 흔한 낱말({text})은 등록 불가 → 앱에 입력한 값 등록")
    return text, _kind(kind) or guess_label(text)


def _kind(label: Any) -> str:
    """값의 종류로 쓸 짧은 말. 증적의 괄호와 구분 기호를 흐트러뜨리는 글자는 쓸 수 없다."""
    kind = re.sub(r"\s+", " ", str(label or "")).strip()
    if len(kind) > LABEL_MAX or re.search(r"[\[\]()|:<>]", kind) or _CONTROL.search(kind) or _BROKEN.search(kind):
        raise KnownError(400, f"종류는 {LABEL_MAX}자 이하, 괄호와 기호(|:<>) 제외 → 예: {', '.join(LABELS[:4])}")
    return kind


BY_NAME = " → 이름으로 표시하면 이 자리의 값은 내용과 관계없이 민감으로 판정"


def markable(value: Any) -> str:
    """값으로 표시할 글. 다른 자리에서 우연히 같거나 다시 찾을 수 없는 값이면 이름으로 표시하라는 KnownError."""
    text = str(value if value is not None else "").strip()
    why = ("빈 값" if not text else f"{len(text)}자 값은 다른 글자와 우연히 같을 수 있음" if len(text) < VALUE_MIN and not _HANGUL_NAME.fullmatch(text)
           else f"{VALUE_MAX:,}자보다 긴 값" if len(text) > VALUE_MAX else "줄바꿈이나 제어 문자, 깨진 글자가 든 값" if _CONTROL.search(text) or _BROKEN.search(text)
           else f"여러 자리에 흔한 값({text})" if text.lower() in _USELESS or common(text) else "")
    if why:
        raise KnownError(400, why + BY_NAME)
    return text


def checked_mark(path: Any, name: Any, label: Any = "") -> tuple[str, str, str]:
    """이름으로 표시할 (경로, 이름, 종류). 쓸 수 없으면 KnownError."""
    path, name = str(path or ""), str(name or "")
    if not path.strip() or not name.strip():
        raise KnownError(400, "파일 경로와 이름 필요 → 저장소 화면에 표시된 경로와 이름을 그대로 입력")
    if len(path) > PATH_MAX or len(name) > NAME_MAX:
        raise KnownError(400, f"이름은 {NAME_MAX:,}자, 경로는 {PATH_MAX:,}자 이하 필요 → 값으로 표시")
    if _CONTROL.search(path) or re.search("[\ud800-\udfff]", path + name):
        raise KnownError(400, "경로나 이름에 읽을 수 없는 글자 → 저장소 화면에 표시된 대로 입력")
    return path, name, _kind(label)


class Book:
    """점검 중에 등록한 값의 파일 (<상태 디렉터리>/values.json). 사용자만 읽을 수 있게 쓰며, 상태 파일이 없는 시뮬레이션은 메모리에만 둔다."""

    def __init__(self, path: Path | None) -> None:
        self.path = path
        self.values: list[Value] = []
        self.ignored: list[str] = []          # 통신과 후킹에서 다시 배우지 않을 값 (점검자가 목록에서 뺀 것)
        self.names: list[Mark] = []           # 점검자가 이름으로 표시한 자리

    def load(self) -> None:
        """파일을 읽는다. 없으면 빈 목록, 형식이 다르면 KnownError (읽어 둔 목록은 그대로)."""
        if self.path is None:
            return
        try:
            doc = json.loads(savefile.retry_io(self.path.read_bytes))
            rows = [registered(*checked(v["value"], v.get("label")), id=str(v.get("id") or "") or secrets.token_hex(5), added=str(v.get("added") or ""),
                               marked=v.get("marked") is True, before=str(v.get("before") or "")) for v in doc["values"]]
            ignored = [str(v) for v in doc.get("ignored") or []]
            names = [Mark(*checked_mark(m["path"], m["name"], m.get("label")), str(m.get("id") or "") or secrets.token_hex(5), str(m.get("added") or "")) for m in doc.get("names") or []]
        except FileNotFoundError:
            rows, ignored, names = [], [], []
        except OSError as e:
            raise KnownError(500, f"등록한 값 파일 읽기 실패: {self.path} ({savefile.reason(e, self.path)})") from None
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):          # 내용은 오류 문구에 싣지 않는다
            raise KnownError(500, f"등록한 값 파일 형식 오류: {self.path} → 파일을 옮기고 xraygun values add 로 다시 등록") from None
        self.values, self.ignored, self.names = rows, ignored, names

    def add(self, value: Any, label: Any = "", now: str = "", marked: bool = False) -> Value:
        """값을 더한다. 이미 있는 값이면 종류만 바꾼다. marked: 점검자가 민감하다고 표시한 값 (이미 표시한 값은 다시 등록해도 표시를 유지한다)."""
        text, kind = checked(markable(value) if marked else value, label)
        with self._changing():
            old = next((v for v in self.values if v.value == text), None)
            if old is None and len(self.values) >= VALUES_MAX:
                raise KnownError(400, f"등록 상한({VALUES_MAX}개) 초과 → 쓰지 않는 값 삭제 후 등록")
            if old is not None and marked and not _kind(label):          # 종류를 적지 않고 표시하면 등록할 때 적은 종류를 그대로 쓴다
                kind = old.label
            before = "" if old is None else old.label if marked and not old.marked else kind if old.marked and not marked else old.before          # 표시를 지우면 등록만 한 상태로 돌아간다
            new = registered(text, kind, id=old.id if old else secrets.token_hex(5), added=old.added if old else now, marked=marked or bool(old and old.marked), before=before)
            self.values = [new if v is old else v for v in self.values] if old else [*self.values, new]
            self.ignored = [v for v in self.ignored if v != text]
        return new

    def mark(self, path: Any, name: Any, label: Any = "", now: str = "") -> Mark:
        """파일의 이름 하나를 민감한 자리로 표시한다. 이미 표시한 자리이면 종류만 바꾼다."""
        path, name, kind = checked_mark(path, name, label)
        with self._changing():
            old = next((m for m in self.names if (m.path, m.name) == (path, name)), None)
            if old is None and len(self.names) >= MARKS_MAX:
                raise KnownError(400, f"이름으로 표시한 자리 상한({MARKS_MAX}개) 초과 → 쓰지 않는 표시 삭제 후 등록")
            new = Mark(path, name, kind, old.id if old else secrets.token_hex(5), old.added if old else now)
            self.names = [new if m is old else m for m in self.names] if old else [*self.names, new]
        return new

    def remove(self, number: str) -> bool:
        """등록한 값이나 이름의 표시를 지운다. 등록해 둔 값에 표시한 것이면 표시만 지운다. 반환: 그 번호가 있었는지."""
        with self._changing():
            found = any(v.id == number for v in (*self.values, *self.names))
            self.values = [registered(v.value, v.before, id=v.id, added=v.added) if v.id == number else v for v in self.values if v.id != number or v.marked and v.before]
            self.names = [m for m in self.names if m.id != number]
            return found

    def ignore(self, value: str) -> None:
        with self._changing():
            self.ignored = [*(v for v in self.ignored if v != value), value][-VALUES_MAX:]

    @contextmanager
    def _changing(self) -> Iterator[None]:
        """파일을 다시 읽고 고쳐 쓰는 한 묶음. 그 사이에 다른 프로세스(명령과 서버)가 등록한 값을 잃지 않고, 읽지 못한 파일은 덮어쓰지 않는다. 실패하면 목록도 되돌린다."""
        before = self.values, self.ignored, self.names
        try:
            if self.path is None:
                yield
                return
            with _replacing(self.path) as stream:
                self.load()
                yield
                doc = {"version": 1, "values": [{"id": v.id, "value": v.value, "label": v.label, "added": v.added, **({"marked": True, "before": v.before} if v.marked else {})} for v in self.values],
                       "ignored": self.ignored, "names": [{"id": m.id, "path": m.path, "name": m.name, "label": m.label, "added": m.added} for m in self.names]}
                stream.write((json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        except BaseException:
            self.values, self.ignored, self.names = before
            raise


@contextmanager
def _replacing(path: Path) -> Iterator[Any]:
    """path 를 대신할 새 파일. 사용자만 읽을 수 있게 만들고 끝나면 바꿔 넣는다. 이름이 하나뿐이라 한 번에 한 프로세스만 연다."""
    temporary, made = path.with_name(f".{path.name}.new"), False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with os.fdopen(_claim(temporary), "wb") as stream:
            made = True
            yield stream
        savefile.retry_io(lambda: os.replace(temporary, path))          # Windows: 다른 프로세스가 읽는 동안에는 바꿀 수 없다
        made = False
    except OSError as e:
        raise KnownError(500, f"등록한 값 파일 쓰기 실패: {path} ({savefile.reason(e, path)})") from None
    finally:
        if made:
            temporary.unlink(missing_ok=True)


def _claim(temporary: Path) -> int:
    end = time.monotonic() + CLAIM_SECONDS
    while True:
        try:
            return os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
        except (FileExistsError, PermissionError) as e:          # 다른 프로세스가 고치는 중. Windows 는 지우는 중인 파일도 권한 오류로 알린다
            if isinstance(e, PermissionError) and (os.name != "nt" or time.monotonic() > end):
                raise
            if time.monotonic() > end:
                raise KnownError(500, f"다른 명령이 등록한 값 파일을 쓰는 중: {temporary} → 잠시 뒤 다시 등록") from None
            with suppress(OSError):
                if time.time() - temporary.stat().st_mtime > CLAIM_SECONDS:          # 쓰다가 강제로 끝난 프로세스가 남긴 파일
                    temporary.unlink()
            time.sleep(0.02)


# ---------------------------------------------------------------------------- 통신과 후킹 기록에서 배우기
LEARN_PER_NAME = 3                  # 출처와 이름마다 남기는 최근 값의 수 (토큰은 새로 받을 때마다 바뀐다)
LEARN_NODES = 5000                  # 본문 하나에서 살펴보는 항목 수
BODY_MAX = 512 * 1024
_BRIEF = {"otp", "sms code", "인증번호", "cvc", "cvv"}          # 한 번 쓰고 버리는 번호와 세 자리 번호
_PLAIN_NAME = re.compile(r"[\w가-힣.\-$]{1,40}")
_LOGIN_PATH = re.compile(r"(?i)log_?in|sign_?in|auth|token|session|oauth|sso")
_FOREIGN = ("third_party_sdk", "tracker", "os_noise")
_HIDDEN = re.compile(r"<(?:masked|marker|private|binary|number|real)\b")
_LOG_CALL = re.compile(r"\bLog\b|NSLog|os_log|Timber|println|logger", re.I)
_NAMED_ARG = re.compile(r"(?P<name>[A-Za-z_가-힣][\w가-힣.\-]{0,63})=(?P<value>.*)", re.S)


def learned(name: str, value: str, place: str, cookie: bool = False) -> Value | None:
    """분명한 이름으로 주고받은 값 하나. 값이 충분히 특정되지 않으면(짧은 숫자, 낱말, 공개 식별자, 해시) None 이다: 배운 값은 다른 자리의 취약 근거가 된다."""
    from .checks import adb
    from .checks import android_storage as storage
    from .flows import masking

    text = value.strip()
    if not VALUE_MIN < len(text) <= VALUE_MAX or _HIDDEN.search(text) or not _PLAIN_NAME.fullmatch(name):
        return None
    if cookie:
        kind, noun = "세션 쿠키", "cookie"
        if not adb._cookie_secret(f"{name}={text}"):
            return None
    else:
        noun = "authorization" if name.lower() in ("authorization", "proxy-authorization") else adb._secret_noun(name)
        if not noun or noun in _BRIEF or not adb._plain_secret(noun, text) or noun == "session" and (adb._ANY_UUID.fullmatch(text) or adb._RAW_UUID.fullmatch(text)):          # 분석 도구의 방문 번호도 UUID 이다
            return None
        kind = {"비밀번호": "비밀번호", "토큰/키": "토큰", "카드번호": "카드번호", "주민등록번호": "주민등록번호", "계좌번호": "계좌번호"}.get(adb.pair_label(noun), "PIN")
        scheme, _, rest = text.partition(" ")
        if noun == "authorization" and scheme.lower() == "basic":
            _, colon, text = storage.basic_pair(value.strip()).partition(":")
            kind = "비밀번호"
        elif rest and storage._SCHEME.match(text):
            text = rest.strip()
    if re.search(r"\s|" + _CONTROL.pattern, text) or common(text) or masking.PUBLIC_API_KEY_RX.match(text) or adb._PUBLIC_TOKEN.fullmatch(text) or storage._EPOCH.match(text):
        return None
    if kind in ("비밀번호", "PIN"):
        if len(text) < 6 or _weak(text) or storage.hashed_value(text) or storage._CLASS_NAME.fullmatch(text):
            return None
    elif kind in ("토큰", "세션 쿠키"):
        code = len(text) >= storage.OPAQUE_CHARS and text.isalnum() and not text.isalpha() and storage.looks_secret(text)          # 대문자와 숫자로만 만든 OTP 비밀 키
        if not (storage.opaque(text) or code or text.startswith("eyJ")) or storage._SLUG.fullmatch(text):
            return None
    return Value(text, kind, LEARNED, f"{place} {name}", _id(text))


def _members(text: str, content_type: str = "") -> Iterator[tuple[str, str]]:
    """본문(JSON, 폼)의 이름과 값."""
    body = text.strip()[:BODY_MAX]
    if body[:1] in ("{", "["):
        try:
            stack: list[tuple[str, Any]] = [("", json.loads(body))]
        except (ValueError, RecursionError):
            return
        for _ in range(LEARN_NODES):
            if not stack:
                return
            name, node = stack.pop()
            if isinstance(node, dict):
                stack += [(str(k), v) for k, v in node.items()]
            elif isinstance(node, list):
                stack += [(name, v) for v in node]
            elif isinstance(node, (str, int)) and not isinstance(node, bool) and name:
                yield name, str(node)
    elif "=" in body and "\n" not in body and "<" not in body[:1]:
        try:
            yield from parse_qsl(body, max_num_fields=LEARN_NODES)
        except ValueError:
            return


def from_flow(flow: Any, bodies: Callable[[str], str | None] | None = None) -> Iterator[Value]:
    """플로우 하나에서 배울 값. 제3자 SDK 와 운영체제의 통신은 앱의 값이 아니므로 보지 않는다. bodies(request|response): 저장된 전체 본문."""
    if str(getattr(flow, "host_class", "") or "") in _FOREIGN:
        return
    request, response = getattr(flow, "request", None) or {}, getattr(flow, "response", None) or {}
    address = urlsplit(str(request.get("url") or request.get("path") or "")) if request else urlsplit("")
    login = "로그인 " if _LOGIN_PATH.search(address.path) else ""
    for side, shown, message in (("request", f"{login}요청의", request), ("response", f"{login}응답의", response)):
        for row in message.get("headers") or ():
            name, value = str(row[0]).strip(), str(row[1])
            low = name.lower()
            if low in ("authorization", "proxy-authorization"):
                yield from filter(None, [learned(name, value, "요청 머리글의")])
            elif low in ("cookie", "set-cookie"):
                parts = value.split(";") if low == "cookie" else [value.partition(";")[0]]
                for part in parts:
                    key, eq, text = part.strip().partition("=")
                    yield from filter(None, [learned(key, text, "쿠키", cookie=True)] if eq else [])
        body = message.get("body") or {}
        text = (bodies(side) if bodies else None) or str(body.get("text") or body.get("preview") or "")
        for name, value in _members(text, str(body.get("content_type") or "")) if text else ():
            yield from filter(None, [learned(name, value, shown)])
    for name, value in _members(address.query) if "=" in address.query else ():
        yield from filter(None, [learned(name, value, "요청 주소의")])


def from_event(event: Any) -> Iterator[Value]:
    """후킹 이벤트 하나에서 배울 값: 저장 호출의 (이름, 값)과 `이름=값` 인자. 로그 호출의 첫 인자는 이름이 아니라 태그이다."""
    args = [str(a) for a in getattr(event, "args", None) or ()]
    pairs = [(m["name"], m["value"]) for a in args if (m := _NAMED_ARG.fullmatch(a))]
    if len(args) >= 2 and _PLAIN_NAME.fullmatch(args[0]) and not _NAMED_ARG.fullmatch(args[1]) and not _LOG_CALL.search(str(getattr(event, "api", None) or "")):
        pairs.append((args[0], args[1]))
    for name, value in pairs:
        yield from filter(None, [learned(name, value.strip("\"'"), "후킹 기록의")])


class Learner:
    """통신과 후킹 기록에서 배운 값의 모음. 이름마다 최근 값 몇 개만 남긴다."""

    def __init__(self) -> None:
        self.kept: dict[str, list[Value]] = {}          # 출처와 이름 → 최근 값 (뒤가 최근)
        self.flows: set[str] = set()                    # 이미 본 플로우
        self.seq: dict[str, int] = {}                   # 후킹 세션 → 마지막으로 본 이벤트 번호

    def add(self, found: Iterable[Value], ignored: Iterable[str] = ()) -> bool:
        changed, skip = False, set(ignored)
        for v in found:
            if v.value in skip or any(old.value == v.value for rows in self.kept.values() for old in rows):
                continue
            row = self.kept.setdefault(v.origin, [])
            row.append(v)
            del row[:-LEARN_PER_NAME]
            changed = True
        return changed

    def drop(self, value: str) -> bool:
        before = sum(map(len, self.kept.values()))
        self.kept = {k: rows for k, row in self.kept.items() if (rows := [v for v in row if v.value != value])}
        return sum(map(len, self.kept.values())) != before

    def values(self) -> list[Value]:
        return [v for row in self.kept.values() for v in row]


# ---------------------------------------------------------------------------- 프로젝트 하나의 목록
GONE = "등록한 값 없음 → xraygun values list 로 번호 확인"


class Keeper:
    """프로젝트의 값을 한곳에 모은다: 프로젝트 파일의 pii_markers, 점검 중에 등록한 값, 배운 값, 지정한 이름.

    markers 는 통신 수집과 덤프 검색이 매번 읽는 설정의 목록 그 자체이다. 등록한 값을 그 뒤에 더하므로 서버를 다시 켜지 않아도 바로 쓰인다."""

    def __init__(self, path: Path | None, markers: list[str] | None = None, names: Iterable[str] = ()) -> None:
        self.book, self.learner = Book(path), Learner()
        self.markers = markers if isinstance(markers, list) else []
        self.fixed = tuple(self.markers)
        self.names = tuple(names)
        self.mirrors: list[list[str]] = []          # markers 의 사본을 따로 가진 서비스(후킹)의 목록
        self.rev = 0
        self.used = False
        self.problem = ""          # 등록한 값을 읽지 못한 까닭. 파일을 고치거나 옮긴 뒤 등록하면 지운다

    @classmethod
    def of(cls, cfg: Any) -> "Keeper":
        """프로젝트 설정의 목록. 등록한 값은 상태 파일과 같은 디렉터리에 둔다."""
        state = getattr(cfg, "state_path", None)
        return cls(Path(state).with_name(VALUES_FILE) if state else None, getattr(getattr(cfg, "traffic", None), "pii_markers", None), sensitive_names(getattr(cfg, "target", None)))

    def fill(self) -> str:
        """파일을 읽어 목록을 채운다. 반환: 등록한 값을 읽지 못한 까닭 (없으면 빈 문자열). 그때도 프로젝트 파일의 값은 쓴다."""
        self.problem = ""
        try:
            self.book.load()
        except KnownError as e:
            self.problem = str(e)
        self.used = True
        self._sync()
        return self.problem

    def release(self) -> None:
        """채운 것을 되돌린다 (서버 종료)."""
        if self.used:
            self.used = False
            self._set_markers(self.fixed)
            reset()

    def rows(self) -> list[Value]:
        seen: set[str] = set()
        rows = [*self.book.values, *self._fixed_values(), *self.learner.values()]
        return [v for v in rows if not (v.value in seen or seen.add(v.value))]

    def add(self, value: Any, label: Any = "", now: str = "", marked: bool = False) -> Value:
        new = self.book.add(value, label, now, marked)
        self.problem = ""
        self._sync()
        return new

    def mark(self, path: Any, name: Any, label: Any = "", now: str = "") -> Mark:
        new = self.book.mark(path, name, label, now)
        self.problem = ""
        self._sync()
        return new

    def remove(self, number: str) -> Value | Mark:
        """값이나 이름의 표시를 뺀다. 배운 값은 다시 배우지 않게 적어 둔다."""
        row = next((v for v in (*self.book.names, *self.rows()) if v.id == number), None)
        if row is None:
            raise KnownError(404, GONE)
        if isinstance(row, Value) and row.source == CONFIG:
            raise KnownError(409, "프로젝트 파일에 적은 값은 여기서 삭제 불가 → xraygun.yaml 의 traffic.pii_markers 에서 제거 후 서버 재시작")
        if isinstance(row, Value) and row.source == LEARNED:
            self.book.ignore(row.value)
            self.learner.drop(row.value)
        elif not self.book.remove(number):          # 그 사이에 다른 명령이 지움
            self._sync()
            raise KnownError(404, GONE)
        self.problem = ""
        self._sync()
        return row

    def learn(self, found: Iterable[Value]) -> bool:
        """통신과 후킹 기록에서 찾은 값을 더한다. 반환: 처음 보는 이름의 값이 있는지 (바뀐 토큰만으로는 저장소를 다시 읽지 않는다)."""
        names = set(self.learner.kept)
        if not self.learner.add(found, self.book.ignored):
            return False
        self._sync()
        return bool(set(self.learner.kept) - names)

    def _fixed_values(self) -> list[Value]:
        return [registered(v, source=CONFIG) for v in dict.fromkeys(self.fixed)]

    def _set_markers(self, rows: Iterable[str]) -> None:
        rows = list(rows)
        for target in (self.markers, *self.mirrors):
            target[:] = rows

    def _sync(self) -> None:
        self.rev += 1
        if not self.used:
            return
        put(REGISTERED, self.book.values)
        put(CONFIG, self._fixed_values())
        put(LEARNED, self.learner.values())
        refuse(None if self.problem else self.book.ignored)
        set_names(self.names)
        set_marks(self.book.names)
        self._set_markers([*self.fixed, *(v.value for v in self.book.values if v.value not in self.fixed)])          # 통신의 마커 번호는 이 순서이다


def sensitive_names(target: Any) -> list[str]:
    """프로젝트가 민감하다고 지정한 이름 (target.sensitive_names)."""
    return [str(n) for n in (getattr(target, "extra", None) or {}).get("sensitive_names") or ()]


__all__ = ["Book", "Keeper", "LABELS", "Learner", "MARKED", "Mark", "Match", "Value", "KnownError", "checked", "checked_mark", "counted", "digest", "find", "find_in", "from_event", "from_flow", "learned", "markable",
           "marked_in", "marking", "marks_of", "named", "on_change", "put", "refused", "registered", "reset", "sensitive_names", "set_marks", "set_names", "short", "typed", "using", "values", "marker_edges"]
