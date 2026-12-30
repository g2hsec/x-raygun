"""원문 그대로 드러난 비밀값과 개인정보의 구간: 근거 표, 저장소 표, 후킹 인자, 통신 본문에 같은 기준으로 칠할 자리를 정한다.

새 규칙을 두지 않고 판정에 쓰는 규칙을 그대로 부른다. 저장한 값은 android_storage.Judge, 로그와 통신에 적힌 이름과 값은 adb.raw_pairs·pair_secret·secret_literal,
코드의 상수는 secrets 의 시크릿 규칙이 본다. 발견이라도 읽어서 바로 쓸 수 없는 값(해시, 암호문, 가린 값)은 노출로 세지 않는다. 근거 표에는 이런 값도
판정의 까닭이 된 자리로 칠한다(asked). 값에 공개용이라고 적힌 키는 `공개용 앱 키` 로 적고, 코드에 넣은 상수일 때는 유출로 보지 않는다.
점검자가 등록했거나 통신에서 본 값(known)은 이름과 모양을 가리지 않고 칠한다. 등록한 비밀번호의 해시는 무엇의 해시인지 알게 된 값이므로 `비밀번호 해시` 로 적는다.
"""
from __future__ import annotations

import json
import re
from collections.abc import Iterator
from functools import lru_cache
from typing import Any
from urllib.parse import quote, unquote_plus

from . import known
from .checks import adb, secrets
from .checks import android_storage as storage
from .flows import masking

Span = tuple[int, int, str]
TEXT_LIMIT = 256 * 1024         # 글 하나에서 살펴보는 글자 수 (큰 통신 본문이 화면을 막지 않게 한다)
VALUE_LIMIT = 64 * 1024         # 저장한 값 하나에서 살펴보는 글자 수
NAME_LIMIT = 200                 # 이름으로 보는 글자 수. 띄어 쓰지 않은 더 긴 글은 화면 문구가 아니다
CACHE_LIMIT = 8 * 1024          # 결과를 기억하는 글의 길이 (통신 본문을 통째로 붙들고 있지 않게 한다)

TOKEN, PASSWORD, API_KEY, SECRET_KEY, CIPHER_KEY, PRIVATE_KEY = "토큰", "비밀번호", "API 키", "비밀 키", "암호화 키", "개인키"
PUBLIC_KEY = secrets.PUBLIC_KEY
# 판정 규칙의 이름 → 화면에 적는 이름. 없는 이름은 그대로 쓴다
_LABELS = {"JWT": TOKEN, "JWT 토큰": TOKEN, "Bearer 토큰": TOKEN, "휴대폰번호 추정(정수)": "휴대폰번호", "카드번호 추정": "카드번호",
           "주민등록번호 추정": "주민등록번호", "서비스 API 키": API_KEY, "URL 내 자격증명": "계정과 비밀번호", storage.BASIC: "계정과 비밀번호",
           "URL 내 Basic 인증 자격증명": "계정과 비밀번호", "Basic 인증 헤더 자격증명": "계정과 비밀번호", "PEM 개인키 블록": PRIVATE_KEY, "GCP 서비스 계정 private_key": PRIVATE_KEY,
           adb.PHONE_NOTE: adb.PHONE, "하드코딩 DB 암호화 키": "DB 암호화 키", "하드코딩 암호화 키": CIPHER_KEY, "하드코딩 비밀번호": PASSWORD, "하드코딩 키 저장소·키 유도 비밀번호": PASSWORD,
           "한국어 비밀번호·인증키 할당": PASSWORD, "신원 정보": "이름", "국제 전화번호": "전화번호", adb.RESIDENT_NOTE: "주민등록번호 추정", adb.CARD_NOTE: "카드번호 추정", adb.CARD_FORM: "카드번호 추정",
           adb.CARD_ALONE: "카드번호 추정", storage.PUBLIC_NOTE: PUBLIC_KEY}
_KIND_LABELS = {"code": "인증번호", "dbkey": "DB 암호화 키", "vault": CIPHER_KEY, "key": CIPHER_KEY, "seed": "복구 문구", "phrase": "복구 문구", "authz": TOKEN, "jwt": TOKEN, "session": "세션 값"}
_PUBLIC_KINDS = {"광고 식별자"}                                                  # 광고 회사에 넘기려고 만든 값. 판정은 확인할 개인정보로 보지만 비밀은 아니다
_NAMED_RULES = {"시크릿 변수 고엔트로피 리터럴", "시크릿 이름의 인자 리터럴"}         # 값의 종류를 이름에서 읽는 규칙
_LOOSE_DESCS = {"비밀번호", "토큰/키"}                                          # 이름 뒤의 아무 글자나 맞는 규칙. 값인지는 pair_secret 이 가른다
_READ_NOTES = {"", storage.COUNT_NOTE, storage.FRONT_NOTE, storage.SESSION_NOTE, storage.KIND_NOTE, storage.PUBLIC_NOTE}          # 확인할 것이 있어도 원문인 값

_JUDGE_RULES = [rule for rule in storage.compile_rules(None) if rule.desc != storage.GOOGLE_KEY and rule is not storage.KNOWN]          # 아는 값은 _known 이 찾는다
_VALUE_RULES = _JUDGE_RULES[len(adb.SENSITIVE_PATTERNS):]
_CODE_RULES = [rule for rule in secrets.RULES if not rule.public and not rule.pem]
_PEM_RULE = next(rule for rule in secrets.RULES if rule.pem)
_PEM_REST = re.compile(r"(?:[A-Za-z0-9+/=\s]|\\[nr])*-----END (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----")
_PUBLIC_RULES = {rule.name for rule in secrets.RULES if rule.public}
_LAST_NAME = re.compile(r"[\w가-힣.\-]{2,64}(?=[^\w가-힣]*$)")                  # 값 바로 앞에 적힌 이름
_CALL_PAIR = re.compile(r"[(,]\s*(?P<name>[A-Za-z_가-힣][\w가-힣.\-]{0,63}), (?P<value>[^\s,()]{4,2000})(?=[,)]|$)")        # 후킹 이벤트의 인자: putString(auth_token, 값)
_HIDDEN = re.compile(r"<(?:masked|marker|private|binary|number|real)\b[^>]*>|\*{3,}|^(?:sha256:[0-9a-f]{6,}|len=\d+)")          # 가린 값과 후킹 스크립트가 원문 대신 적는 해시·길이
_ASSIGNED = re.compile(r"\b(?P<name>[A-Za-z_]\w*)\s*(?::\s*\w+\s*)?=\s*@?[\"'](?P<value>[^\"']{4,400})[\"']")
_EXPRESSION = re.compile(r"[\"']\s*\+|\+\s*[\"']|^\\\([A-Za-z_$][\w$.?!]*(?:[()\[]|$)"
                         r"|^\)\s*\.\w+\(|^(?:this|self)(?:\.|->)\w|^[\w$.]+\.class$")          # 글을 이어 붙이는 코드: VALUES('" + name + "'), Swift 의 \(password)
_CODE_LEFT = re.compile(r"^\s*(?:(?:this|self)(?:\.|->)[\w$.]+\s*|(?:let|var|val|const)\s[^=\"']*"
                        r"|(?P<typed>(?:private|public|protected|static|final|int|long|char\[\]|byte\[\]|[A-Z][\w$.<>\[\]]*)\s[^=\"']*))=\s*\(?$|[=!]=\s*$")
_CALL = re.compile(r"[A-Za-z_$][\w$]*(?:\(\)|\.[\w$]+)*\(")      # 값을 읽는 코드: etPassword.getText().toString()
_PLAIN_NAME = re.compile(r"[A-Za-z][A-Za-z_.\-]*")
_CODE_END = re.compile(r"[;{]\s*$")
_USERINFO = re.compile(r"(?<=://)[^/@\s]+(?=@)")
_ADDRESS = re.compile(r"[A-Za-z][\w+.\-]{1,30}://[^\s\"'<>]{1,8192}")
_NEXT_FIELD = re.compile(r"\\[rn](?=[A-Za-z가-힣][\w가-힣 ]{0,30}\s*[:=])")        # 한 줄로 바꿔 적은 글의 다음 항목: 값\nUsername: kim
_RENAMED = re.compile(r"\s*(?P<name>[A-Za-z가-힣][\w.\-]{0,63})(?:\s*[=:]\s*[\"']?|\s+(?=\S+\s*$))")          # 값 앞에 다시 적은 이름: password=값, otp 482913
_NEXT_PAIR = re.compile(r"[&;]\s*[A-Za-z][\w.\-]*=")
_EDITION = re.compile(r"[_\-. ]?[vV]\d{1,3}$")          # refresh_token_v2: 판 번호는 이름의 뜻을 바꾸지 않는다
_AUTH_SCHEME = re.compile(r"\s*(?i:bearer|basic|token|digest)\s+(?=\S)")
_CRYPTO_WORDS = {"aes", "des", "secret", "enc", "encryption", "hmac", "cipher", "bytes", "material"}
_TO_BYTES = re.compile(r"[\"']\s*\.\s*(?:getBytes|toByteArray|encodeToByteArray)\b")
_CIPHER_SIZES = {8, 16, 24, 32}


def spans(text: str) -> list[Span]:
    """글에서 드러난 값의 (시작, 끝, 종류). 겹치는 구간은 하나로 합친다. 이름은 구간에 넣지 않는다 (`password=값` 이면 값만)."""
    text = text[:TEXT_LIMIT]
    return list((_spans if len(text) <= CACHE_LIMIT else _spans.__wrapped__)(text)) if text else []


def of(name: str, value: str) -> tuple[bool, str]:
    """이름과 함께 저장하거나 전달한 값이 드러난 값인지와 그 종류."""
    label, _ = parts(name, value)
    return bool(label), label


def parts(name: str, value: str) -> tuple[str, list[Span]]:
    """이름과 값의 (종류, 값 안의 구간). 드러난 값이 아니면 ("", []). 이름이 뜻하는 값이면 값 전체가 한 구간이다."""
    if not value:
        return "", []
    label, found = (_parts if len(value) <= CACHE_LIMIT else _parts.__wrapped__)(name[:NAME_LIMIT], value[:VALUE_LIMIT], len(value))
    return label, list(found)


def coded(rule: str, value: str) -> str:
    """secrets.scan 이 찾은 코드·설정의 값이 드러난 값이면 그 종류. 공개용 키, 해시와 자리표시자, 암호화한 개인키, 본문 없는 개인키 머리글은 빈 문자열이다."""
    if rule in _PUBLIC_RULES or "ENCRYPTED" in value[:60] or storage._public_key(value):
        return ""
    if value.startswith("-----BEGIN"):
        return _LABELS.get(rule, rule) if value.rpartition("-----")[2].strip() else ""
    if not _readable("secret", value) or _LABELS.get(rule) == PASSWORD and storage.hashed_value(value):
        return ""
    return SECRET_KEY if rule in _NAMED_RULES else _LABELS.get(rule, rule)


def assigned(code: str) -> list[Span]:
    """키나 비밀번호 이름의 변수와 SQL 컬럼에 그대로 적은 문자열의 구간. 판정이 취약으로 본 코드 줄에만 쓴다 (다른 줄에서는 설정 이름과 구분할 수 없다)."""
    found = [(*m.span("value"), name_label(m["name"]) if storage.stored_kind(m["name"]) else CIPHER_KEY) for m in _ASSIGNED.finditer(code)
             if (storage.stored_kind(m["name"]) or "key" in storage._tokens(m["name"])) and (_readable(m["name"], m["value"], "weak") or _key_literal(m))]
    return _merged(found + [(start, end, label) for column, value, start, end in adb.sql_fields([code]).get(0, ())
                            if value and not _EXPRESSION.search(value) and (label := of(column, value)[1])])


def _key_literal(m: re.Match[str]) -> bool:
    """낱말을 이은 글이라도 암호 키로 쓰는 상수인지 (`AES_KEY = "demo-secret-key1"`): 숫자가 든 키 길이의 글이고, 이름이나 바로 뒤의 바이트 변환이 키를 뜻한다."""
    return len(m["value"]) in _CIPHER_SIZES and any(map(str.isdigit, m["value"])) and _readable(m["name"], m["value"]) \
        and bool(storage._tokens(m["name"]) & _CRYPTO_WORDS or _TO_BYTES.match(m.string, m.end("value")))


def hidden(text: str) -> bool:
    """가린 값이나 후킹 스크립트가 원문 대신 적은 해시·길이인지."""
    return _HIDDEN.search(text) is not None


def asked(text: str) -> list[Span]:
    """확인필요의 까닭이 된 값의 구간: 비밀값의 이름으로 적은 해시와 암호문, 방식의 이름, 무엇의 번호인지 모르는 숫자, 공개용 키. 근거 표에서 드러난 값이 없는 줄에 쓴다."""
    found: list[Span] = []
    at = 0
    lines = text[:TEXT_LIMIT].splitlines(keepends=True)
    fields = adb.sql_fields(lines)
    for number, line in enumerate(lines):
        found += [(at + start, at + end, why) for why, start, end in adb.shaped_spans(line, sure=False)]
        found += [(at + start, at + end, why) for column, value, start, end in fields.get(number, ()) if (why := adb.column_note(column, value))]
        for noun, name, value, prose, start, end in adb.raw_pairs(line):
            if why := adb.pair_note(noun, name, value, prose):
                start, end = _bare(line, value, start, end)
                found.append((at + start, at + end, why))
        at += len(line)
    return _merged([span for span in found if not _code_word(text, span[0], span[1])])


def readable(text: str) -> bool:
    """해시나 암호문, 가린 값이 아니라 읽어서 바로 쓸 수 있는 글인지."""
    return _readable("", text) and not storage.hashed_value(text)


def _named(name: str, value: str) -> str:
    """이름과 값을 나란히 적은 자리(저장한 항목, 호출의 인자, 폼 자료)의 값이 이름이 뜻하는 비밀값이면 그 종류. 저장소 판정이 모르는 이름은 DB 컬럼의 규칙으로 본다."""
    plain = _EDITION.sub("", name)
    said = storage.loose_level(name, value) if storage.stored_kind(name) else value[0] not in "{[<" and adb._secret_noun(plain) and adb.secret_literal(plain, value)
    return name_label(name) if said and _readable(name, value, "weak") else ""


@lru_cache(maxsize=16384)
def _parts(name: str, value: str, size: int) -> tuple[str, tuple[Span, ...]]:
    text = value.strip()
    counted = bool(storage._tokens(name) & (storage._ID_NAMES - {"no", "code"} if storage.stored_kind(name) else storage._ID_NAMES)) and not storage._tokens(name) & storage._NUMBER_NAMES \
        and not (adb.sealed_named(name) and adb.log_noun(name))          # secret_no, auth_no 는 비밀값의 번호이고 pin_hash 에 적은 숫자는 PIN 이다
    chance: set[str] = set()          # 이름이 크기나 횟수를 뜻해 등록한 PIN 과 우연히 같다고 본 숫자
    if len(same := known.find_in(name, value, chance)) == 1 and value[same[0].start:same[0].end].strip() == text:
        return same[0].label, ((same[0].start, same[0].end, same[0].label),)
    if not text or counted and text.isdigit():          # 주문번호·시각도 카드번호와 자릿수가 같다
        return "", ()
    why = storage.unread(name, value) if storage.stored_kind(name) else ""
    if why not in _READ_NOTES and not same:          # 저장소 점검이 암호문, 해시, 가린 값, 안내 문구로 보는 값
        return "", ()
    judge = _Seen()
    judge.pair(name, value)
    if why == storage.PUBLIC_NOTE and judge.seen:
        return PUBLIC_KEY, _whole(value, size, PUBLIC_KEY, [])
    found = [span for span in spans(value) if value[span[0]:span[1]] not in chance]
    owners = {raw for _, _, raw in judge.seen if raw and raw in name and raw not in value}          # 이름에 든 이메일과 전화번호는 값이 아니라 값의 주인이다
    for kind, group, raw in judge.seen:
        if raw in owners:
            continue
        own = not raw or raw.strip() == text
        label = _judged_label(kind, group, name if own else _member(group), raw)
        if own and label:                               # 값 전체가 이름이 뜻하는 값이다
            return label, _whole(value, size, label, found)
        if own and "=" in raw:                          # 세션·쿠키 이름에 든 `이름=값; Path=/`
            found += _cookies(value, 0, len(value))
        elif label:
            found += _located(value, size, raw, label, found)
    found = [(m.start, m.end, m.label) for m in same] + found          # 아는 값의 이름이 먼저이다
    for (_, key, _), (_, kinds) in judge.tally.items():      # 구분 기호 없는 번호는 이름이 번호를 뜻할 때만 (값 하나로는 식별자와 구분할 수 없다)
        if storage._tokens(key) & storage._NUMBER_NAMES and not storage._tokens(key) & storage._ID_NAMES:
            for desc, (_, number) in kinds.items():
                found += _located(value, size, number, _LABELS.get(desc, desc), found)
    if merged := _merged(found):
        return merged[0][2], tuple(merged)
    label = _owned(name, text, owners) if owners else "" if storage.stored_kind(name) else _named(name, text)
    return (label, _whole(value, size, label, [])) if label else ("", ())


def _owned(name: str, value: str, owners: set[str]) -> str:
    """이메일이나 전화번호를 이름으로 저장한 값의 종류. 나머지 이름(`kim@demo.test_token`)이 뜻을 정하고, 계정만 이름이면(키체인) 자격증명 모양의 값만 본다."""
    for owner in sorted(owners, key=len, reverse=True):
        name = name.replace(owner, " ")
    if storage.name_tokens(name):
        return parts(name.strip(" _-.:/|"), value)[0]
    if not _readable("", value, "weak"):
        return ""
    return TOKEN if storage.opaque(value) else PASSWORD if storage.spoken_secret(value) and storage._TYPED.match(value) else ""


def _whole(value: str, size: int, label: str, found: list[Span]) -> tuple[Span, ...]:
    """이름이 뜻하는 값의 구간. 값에 이름이나 인증 방식을 다시 적었으면(`password=값`, `Bearer 값`) 그 뒤만 드러난 값이다."""
    if m := _AUTH_SCHEME.match(value):
        return ((m.end(), size, label),)
    if (m := _RENAMED.match(value)) and storage.stored_kind(m["name"]):
        inside = [span for span in found if span[0] >= m.end()]
        rest = _NEXT_PAIR.search(value, m.end())
        return tuple(inside) if inside and inside[0][0] == m.end() else ((m.end(), rest.start() if rest else size, label),)
    return ((0, size, label),)


class _Seen(storage.Judge):
    """저장소 판정기의 발견에서 종류와 원문만 모은다."""

    def __init__(self) -> None:
        super().__init__(_JUDGE_RULES, "")
        self.seen: list[tuple[str, str, str]] = []

    def add(self, level: str, kind: str, group: str, text: str, raw: str = "", same: bool = False) -> None:
        self.seen.append((kind if level == "fail" or kind != "hit" else "locked", group, raw))
        super().add(level, kind, group, text, raw, same)


def _judged_label(kind: str, group: str, name: str, raw: str) -> str:
    """판정기의 발견 하나가 드러난 값이면 그 종류, 아니면 빈 문자열."""
    head = group.partition("|")[0]
    if kind in ("key", "weak"):
        if head == "tink":
            return CIPHER_KEY
        return name_label(name) if head != "fields" and _readable(name, raw, kind) else ""
    if kind == "locked" or head in _LOOSE_DESCS:        # 암호화한 개인키, 이름과 구분자만으로 찾은 값
        return ""
    if head in ("pem", "der"):
        return PRIVATE_KEY
    return _LABELS.get(head, head) if kind in ("hit", "personal") and head not in _PUBLIC_KINDS else ""


def _readable(name: str, value: str, kind: str = "key") -> bool:
    """민감한 이름의 값이 그대로 쓸 수 있는 원문인지: 해시·암호문·자리표시자·화면 문구·공개 식별자는 아니다."""
    if _about(name) or "keyset" in storage._tokens(name):          # 암호화하지 않은 Tink 키셋은 판정기가 값을 풀어 따로 찾는다
        return False
    text = storage._SCHEME.sub("", value.strip(), count=1)
    if not storage.meaningful(text, name) or _HIDDEN.search(text) or storage._PLACEHOLDER.match(text) or storage.sealed_value(text) \
            or masking.PUBLIC_API_KEY_RX.match(text) or adb._PUBLIC_TOKEN.fullmatch(text):
        return False
    if (len(text) <= NAME_LIMIT or " " in text[:NAME_LIMIT]) and storage.label_text(text):
        return False
    if storage.stored_kind(name) in ("strong", "weak"):
        noun = adb.log_noun(name)
        if adb.sealed_named(name) and (not noun or _sealed(name, text)) or not adb._RANDOM_NAMES.search(noun or " ".join(adb._sql_words(name))) and storage.hashed_value(text):
            return False                                # encrypted_token, 암호화·해시 이름에 든 암호문·해시와 알고리즘 이름, 비밀번호 이름에 든 해시
    return kind == "key" or storage.looks_secret(text) and not storage._SLUG.fullmatch(text)


def _sealed(name: str, value: str) -> bool:
    """암호화하거나 해시했다는 이름에 정말 암호문이나 해시, 그 방법(SHA-256, cost=12)을 적었는지. 읽을 수 있는 값(enc_pin=123456)은 드러난 값이다."""
    return adb.sealed_named(name) and (adb.beside_seal(adb.log_noun(name), name, value) or bool(storage.unread(name, adb._unescaped(value))))


def _about(name: str) -> bool:
    words = storage.name_tokens(name)
    return len(words) > 1 and words[-1] in storage.ABOUT_WORDS or bool(storage.ABOUT_KO.search(name.strip()))


@lru_cache(maxsize=8192)
def name_label(name: str) -> str:
    """민감한 이름이 뜻하는 값의 종류 (user_pw 는 비밀번호, access_token 은 토큰)."""
    kind = storage.stored_kind(name)
    if label := TOKEN if kind == "session" and "token" in storage._tokens(name) else _KIND_LABELS.get(kind):
        return label
    noun = adb.log_noun(name) or " ".join(adb._sql_words(name))
    if re.search(r"cookie|session", noun):
        return "세션 값"
    if noun == "secret" or noun.endswith("key"):
        return API_KEY if "api" in noun else CIPHER_KEY if re.search(r"aes|enc|hmac|rsa|master|sign", noun) else SECRET_KEY
    return TOKEN if (label := adb.pair_label(noun)) == "토큰/키" else label


def _member(group: str) -> str:
    """판정기의 묶음 이름(`종류|user.auth_token`)에서 안쪽 항목의 이름."""
    return re.split(r"[.?|]", group)[-1]


def _located(value: str, size: int, raw: str, label: str, found: list[Span]) -> list[Span]:
    """원문이 값 안에 있는 자리. 그 안에서 더 좁은 구간을 이미 찾았으면 더하지 않고, 부호화를 푼 뒤에야 보이는 값(base64)이면 값 전체로 본다."""
    for text in (raw, json.dumps(raw, ensure_ascii=False)[1:-1], json.dumps(raw)[1:-1]):
        if (at := value.find(text)) >= 0:
            inside = any(start < at + len(text) and at < end for start, end, _ in found)
            return [] if inside else [(at, at + len(text), label)]
    return [(0, size, label)]


@lru_cache(maxsize=4096)
def _spans(text: str) -> tuple[Span, ...]:
    found: list[Span] = []
    lines = text.splitlines(keepends=True)
    fields = adb.sql_fields(lines)
    at = 0
    for number, line in enumerate(lines):
        found += [(at + s, at + e, name_label(column)) for column, value, s, e in fields.get(number, ()) if adb.secret_literal(column, value) and not _sealed(column, value)]
        found += [(at + s, at + e, label) for s, e, label in _line(line) if e > s]
        at += len(line)
    if "PRIVATE KEY" in text:          # 머리글만으로는 키가 아니다. 본문은 다음 줄에 있을 때가 많다
        found += [(m.start(), (_PEM_REST.match(text, m.end()) or m).end(), PRIVATE_KEY) for m in _PEM_RULE.pattern.finditer(text) if m[2]]
    found = [(start, end, PUBLIC_KEY if storage._public_key(text[start:end]) else label) for start, end, label in found
             if not _not_secret(text[start:end]) and not _code_word(text, start, end)]
    return tuple(_merged([(m.start, m.end, m.label) for m in known.find(text)] + found))


def _not_secret(part: str) -> bool:
    """가린 값, 저장소 주소(git@서버)인지."""
    return hidden(part) or part.startswith("git@")


def _code_word(text: str, start: int, end: int) -> bool:
    """구간이 값이 아니라 코드인지: 이어 붙이는 식, 값을 읽는 호출, 저장할 키의 이름이나 공개용 키를 적은 상수 (`PREF_PASSWORD = "user_password";`)."""
    part = text[start:end]
    if _EXPRESSION.search(part) or (m := _CALL.match(part)) and ("." in m.group() or text[end:end + 1] == ";") or _unquoted(text, start, end):
        return True
    constant = re.search(r"=\s*@?[\"']$", text[max(0, start - 8):start]) and re.match(r"[\"']\s*;", text[end:end + 8])
    if storage._public_key(part):
        return bool(constant or _CODE_LEFT.search(text[max(0, start - NAME_LIMIT):start].rpartition("\n")[2].rstrip("\"'@")))
    return bool(constant and _PLAIN_NAME.fullmatch(part) and storage.stored_kind(part))


def _unquoted(text: str, start: int, end: int) -> bool:
    """따옴표 없이 대입하거나 비교한 코드의 오른쪽인지: 변수 이름과 숫자 (`this.password = password;`, `int WRONG_PASSWORD = 17009;`)."""
    head = text[max(0, start - NAME_LIMIT):start].rpartition("\n")[2]
    m = _CODE_LEFT.search(head) if start == len(head) or text[start - len(head) - 1] == "\n" else None
    return m is not None and (m["typed"] is None or text[end:end + NAME_LIMIT].partition("\n")[0].rstrip().endswith(";"))


def _line(line: str) -> Iterator[Span]:
    for noun, name, value, prose, start, end in adb.raw_pairs(line):
        if adb.pair_note(noun, name, value, prose) in _READ_NOTES and not _about(name) and not _sealed(name, value):
            yield from _cookies(line, start, end) if noun == "cookie" else [(*_bare(line, value, start, end), name_label(name))]
    for desc, start, end in (*adb.shaped_spans(line), *adb.shaped_spans(line, sure=False)):          # 누구의 번호인지, 무슨 번호인지 몰라도 읽을 수 있는 원문이다
        yield (*_unschemed(line, start, end), adb.PHONE if adb._PHONE_FORM.fullmatch(line, start, end) else _LABELS.get(desc, desc))
    users = [m.span() for m in _USERINFO.finditer(line)] if "://" in line else []
    for rule in _VALUE_RULES:
        for m in rule.rx.finditer(line):
            if rule.check is not None and not rule.check(m.group()):
                continue
            start, end = next((user for user in users if user[0] < m.end() and m.start() < user[1]), m.span())          # 주소의 `계정:비밀번호@서버` 는 이메일로도 읽힌다
            yield (*_unschemed(line, start, end), _LABELS.get(rule.desc, rule.desc))
    yield from _personal(line)
    if "://" in line:
        yield from _in_address(line)
    if secrets.ANCHOR_RX.search(line):
        yield from _constants(line)
    if "(" in line and not _CODE_END.search(line):
        for m in _CALL_PAIR.finditer(line):
            if label := _named(m["name"], m["value"]):
                yield (*m.span("value"), label)
    yield from _spoken(line)


def _spoken(line: str) -> Iterator[Span]:
    """문장으로 적은 비밀번호의 값 (`비밀번호는 값`, `password is 값`). 규칙과 오류를 설명하는 문장은 판정과 같은 기준으로 뺀다."""
    for m in storage._SPOKEN_PAIR.finditer(line):
        value = m["value"].rstrip("\"'`,;:.!?)]}>")
        event = m["dash"] and storage._SPOKEN_EVENT.search(line, max(0, m.start() - 40), m.start()) and not storage._TYPED.match(m["value"])
        if len(value) >= 6 and storage.spoken_secret(value) and not event and not storage._SPOKEN_RULE.match(line, m.end()):
            yield m.start("value"), m.start("value") + len(value), PASSWORD


def _bare(line: str, value: str, start: int, end: int) -> tuple[int, int]:
    """raw_pairs 의 구간(이름부터 값의 끝까지)에서 값만. 값을 감싼 괄호와 다음 항목의 이름은 뺀다."""
    at = line.rfind(value, start, end)
    if at < 0:
        return start, end
    value = _NEXT_FIELD.split(value, maxsplit=1)[0]
    if len(value) > 2 and value[0] == "(" and value[-1] == ")":
        at, value = at + 1, value[1:-1]
    return _unschemed(line, at, at + len(value))


def _unschemed(line: str, start: int, end: int) -> tuple[int, int]:
    m = storage._SCHEME.match(line, start, end)
    return (m.end(), end) if m and m.end() < end else (start, end)


def _cookies(line: str, start: int, end: int) -> Iterator[Span]:
    """쿠키 줄에서 세션·인증에 쓰는 임의의 값만 (Path, 테마 설정은 제외)."""
    for m in storage._COOKIE_PAIR.finditer(line, start, end):
        if adb._cookie_secret(m.group()):
            yield (*m.span(2), "세션 값")


def _in_address(line: str) -> Iterator[Span]:
    """주소에 붙인 토큰 (?token=값). 통신 점검의 URL 토큰과 같은 이름을 보되, 흔한 낱말(code, key)은 임의로 만든 값일 때만 드러난 값이다."""
    for address in _ADDRESS.finditer(line):
        for m in storage._QUERY.finditer(line, *address.span()):
            kind, value = storage.stored_kind(m["name"]), unquote_plus(m["value"])
            if masking.TOKEN_PARAM_RX.match(m["name"]) and _readable(m["name"], value, "weak") and (kind in ("strong", "weak") or storage.opaque(value)):
                yield (*m.span("value"), name_label(m["name"]) if kind else TOKEN)


def _personal(line: str) -> Iterator[Span]:
    """JSON 과 폼 자료에서 이름이 개인정보나 비밀값을 뜻하는 값 ("birth":"1990-01-01", refresh_token_v2=…)과 폼 자료에 부호화해 적은 값 (em=kim%40demo.test)."""
    pairs: list[tuple[str, str, int, int]] = []
    if '"' in line and ":" in line:
        for m in masking._JSON_SCALAR_RX.finditer(line):
            quoted = m["val"].startswith('"')
            pairs.append((m["key"], m["val"][quoted:len(m["val"]) - quoted], m.start("val") + quoted, m.end("val") - quoted))
    if "=" in line:
        for m in storage._QUERY.finditer(line):
            value, start = unquote_plus(m["value"]), m.start("value")
            pairs.append((m["name"], value, start, m.end("value")))
            if "%" in m["value"] and value != m["value"] and "%25" not in value:          # 이메일의 @ 는 %40 으로 적는다. 여러 번 부호화한 글은 한 겹만 푼다
                for s, e, label in _spans(value):
                    part = next((part for part in (value[s:e], quote(value[s:e], safe="")) if part in m["value"]), m["value"])
                    at = start + m["value"].find(part)
                    yield at, at + len(part), label
    for name, value, start, end in pairs:
        if (kind := storage.personal_name(name, value)) and kind not in _PUBLIC_KINDS and not storage.lone_gender(kind, name, value):
            yield start, end, _LABELS.get(kind, kind)
        elif value and not adb.log_noun(name) and (label := _named(name, value)):          # 나머지 이름의 값은 raw_pairs 가 이미 판단했다
            yield start, end, label


def _constants(line: str) -> Iterator[Span]:
    """코드와 설정에 적은 시크릿 (secrets.scan 의 규칙). 앱에 넣어 배포하는 공개용 키는 제외."""
    for rule in _CODE_RULES:
        for start, end, shown, _ in secrets._extract(rule, line, secrets.DEFAULT_MIN_ENTROPY):
            at = line.find(shown, start, end)
            start, end = (at, at + len(shown)) if at >= 0 else _unschemed(line, start, end)
            if rest := _NEXT_PAIR.search(line, start, end):          # 폼 자료(password=값&user=kim)를 설정 파일의 한 줄로 읽은 때
                end = rest.start()
            if storage._public_key(line[start:end]):
                continue
            label, name = _LABELS.get(rule.name, rule.name), _LAST_NAME.search(line[max(0, start - 200):start])
            if name and _sealed(name.group(), line[start:end]):
                continue
            if rule.name in _NAMED_RULES:
                label = name_label(name.group()) if name and storage.stored_kind(name.group()) else SECRET_KEY
            if label != PASSWORD or not storage.hashed_value(line[start:end]):
                yield start, end, label


def _merged(found: list[Span]) -> list[Span]:
    """겹치는 구간을 하나로 합친다. 종류는 먼저 찾은 규칙의 것이다."""
    out: list[Any] = []
    for order, (start, end, label) in sorted(enumerate(found), key=lambda row: (row[1][0], row[1][1])):
        if out and start < out[-1][1]:
            kept = min((out[-1][3], out[-1][2]), (order, label))
            out[-1] = (out[-1][0], max(out[-1][1], end), kept[1], kept[0])
        else:
            out.append((start, end, label, order))
    return [(start, end, label) for start, end, label, _ in out]


for _cached in (_parts, _spans, name_label):          # 아는 값이나 지정한 이름이 바뀌면 다시 칠한다
    known.on_change(_cached.cache_clear)


__all__ = ["Span", "asked", "assigned", "coded", "hidden", "name_label", "of", "parts", "readable", "spans"]
