"""하드코딩 시크릿 스캔 플러그인 (secrets.scan).

소스 디렉터리의 텍스트 파일과 APK/IPA(또는 .app 번들) 엔트리에서 API 키·클라우드 자격증명·개인키·토큰 패턴과
고엔트로피 시크릿 할당을 탐지한다. 발견 값은 원문으로 적고 (규칙, 값) 기준으로 중복을 제거한다.
메모리 상한: 압축 엔트리 20 MB 초과 건너뜀, 파일은 줄 단위(바이너리는 인쇄 가능 문자열 단위) 스트리밍.

- APK 의 resources.arsc(컴파일된 <string> 리소스)는 전역 문자열 풀(UTF-8/UTF-16)과 리소스 항목을 디코딩해
  '<string name="key">value</string>' 형태로 재구성한 뒤 스캔한다.
- 앱에 넣어 배포하는 키(Google API 키, 카카오·페이스북·Adjust·Braze·Amplitude 의 SDK 앱 키)와 클라우드 데이터베이스·저장소 주소는
  파일 위치와 무관하게 공개용 값이므로 단독 탐지 시 fail 대신 review 로 보고한다. 위험은 키 사용 제한과 저장소의 접근 규칙에 달려 있다.
  이름이 서버·관리자·시크릿을 가리키는 Google API 키는 자격증명으로 보고한다.
- 이름만 시크릿인 상수는 값을 보고 가른다: 자격증명이 없는 주소·경로·알고리즘 이름·변수 이름을 되풀이한 이름은 대상이 아니고,
  값인지 이름인지 가릴 수 없으면 review 로 둔다.
- 값에 공개용으로 발급했음이 적힌 토큰(role 이 anon 인 JWT, Mapbox 의 pk. 토큰)도 이름과 무관하게 공개용 값이다.
- 알려진 라이브러리의 패키지 안에 있는 개인키(시험용 PEM 등)는 앱의 키인지 알 수 없어 review 로 둔다.
- PEM 개인키의 머리글만 있고 본문이 이어지지 않으면 키를 해석하거나 만드는 코드의 상수일 수 있어 review 로 둔다.
- 파일 수 상한 도달(iter_files truncated)은 '일부만 점검' 으로 보고하며 양호 판정을 내리지 않는다.
- 읽은 엔트리 0개, 크기 상한 초과, 읽기 실패, 열 수 없는 키 저장소(.p12/.jks 등), 문자열을 복원할 수 없는 형식(Hermes 바이트코드,
  IL2CPP 메타데이터, .NET 어셈블리, FairPlay 암호화 실행 파일), 앱 코드 미확보도 미탐지를 양호로 쓰지 않는다 (탐지가 있으면 취약 유지).
- 알려진 형식과 이름만 찾는 점검이므로 빠짐없이 읽은 미탐지도 보조 근거(supported)이다.
- 엔진이 중단을 요청하면(시간 초과·종료) 읽던 곳에서 멈추고 일부만 점검한 것으로 보고한다.
"""
from __future__ import annotations

import base64
import binascii
import bisect
import functools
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
from typing import Any, BinaryIO, Callable, Iterable, Iterator
from urllib.parse import unquote

from . import code_scope
from .base import CheckContext, errored, failed, register, review, searched, skipped, supported
from .sca import read_zip_entry
from .source_grep import WalkStats, blank_comments, blank_dead_code, iter_files, joined_keys, public_token, read_text_cached

MAX_ENTRY_BYTES = 20 * 1024 * 1024   # 압축 엔트리·번들 파일 상한 (초과 시 건너뜀)
CHUNK_BYTES = 1024 * 1024            # 바이너리 문자열 추출 읽기 단위
MIN_STRING_LEN = 8                   # 바이너리에서 추출하는 인쇄 가능 문자열 최소 길이
DEFAULT_MIN_ENTROPY = 3.5
DEFAULT_MAX_HITS = 50
HARD_HIT_CAP = 1000                  # 고유 탐지 건 보관 상한 (건수 집계는 계속)
MAX_DISPLAY = 400                    # 값 표시 길이 상한
MAX_PLACES = 3                       # 같은 값의 다른 위치 표시 상한
LIBRARY_NOTE = " (라이브러리 코드)"
LIBRARY_KEY = "라이브러리 코드의 개인키"
PUBLIC_KEY = "공개용 앱 키"
PUBLIC_CONFIG = "공개 설정 식별자"
REALTIME_DB, CLOUD_STORE = "Firebase Realtime Database URL", "클라우드 저장소 주소"
ANON_KEY = "공개용 JWT (role 이 anon)"
PEM_HEAD = "본문 없는 PEM 개인키 머리글"
_PEM_KEY = "PEM 개인키 블록"
_LINE_NO = re.compile(r":\d+$")
# PEM 머리글에 이어지는 본문: 같은 문자열, 이어 붙인 다음 문자열(+, 쉼표, append), 다음 줄에서 시작해 문자열이나 줄의 끝 또는 꼬리글까지 가는 base64
_PEM_BREAK = r"(?:\\{1,4}(?:[nr]|u000[aAdD])|%0[aAdD]|&#(?:10|13|x[aAdD]);|\s)"
_PEM_APPEND = r"(?:(?:[\w$]{1,60}\s{0,5})?\.\s{0,5})?append(?:Line)?\s{0,5}\("
_PEM_BODY = r"""([A-Za-z0-9+/=]{16,})(?=[\\"'`<&%\s]|-----END|$)"""
_PEM_NOTE = r"(?:Proc-Type|DEK-Info|Version|Comment):"                     # 머리글과 본문 사이의 설명 줄
_PEM_GAP = (rf"""{_PEM_BREAK}{{0,20}}(?:["']\s{{0,80}}(?:(?:[+,]|\)\s{{0,20}};?\s{{0,80}}{_PEM_APPEND})\s{{0,80}})?@?["']{_PEM_BREAK}{{0,20}}){{0,3}}"""
            rf"""(?:{_PEM_NOTE}[^"'\\\n]{{0,200}}{_PEM_BREAK}{{1,20}}){{0,4}}""")
_PEM_OPEN = re.compile(rf"""(?:{_PEM_BREAK}|["'`+,;()]){{0,40}}\\?$""")      # 머리글로 끝나 다음 줄에 본문이 올 수 있는 줄
_PEM_NEXT = re.compile(rf"""^\s*(?:(?:[+,]|{_PEM_APPEND})\s{{0,80}})?@?["']?{_PEM_BODY}""")
# 실행 파일에서 뽑은 문자열은 이웃해도 이어진 글인지 알 수 없으므로 키의 앞머리(DER, OpenSSH)만 본문으로 본다
_PEM_START = re.compile(r"^\s*(MI[IGH][A-Za-z0-9+/=]{13,}|M[A-H][A-Za-z0-9+/]CAQ[A-Za-z0-9+/=]{10,}|b3BlbnNzaC1rZXkt[A-Za-z0-9+/=]*)")
CANCEL_CHECK_LINES = 256             # 이 줄 수마다 엔진의 중단 요청을 확인

# 줄 단위로 읽는 텍스트 확장자
TEXT_EXTS: frozenset[str] = frozenset({
    ".java", ".kt", ".kts", ".smali", ".xml", ".js", ".jsx", ".ts", ".tsx", ".swift", ".m", ".mm", ".h",
    ".plist", ".json", ".properties", ".gradle", ".cfg", ".conf", ".ini", ".txt", ".html", ".htm", ".css",
    ".c", ".cc", ".cpp", ".hpp", ".yaml", ".yml", ".env", ".toml", ".strings", ".pbxproj", ".xcconfig",
    ".entitlements", ".dart", ".cs", ".py", ".rb", ".sh", ".bat", ".ps1", ".md", ".csv", ".sql", ".pem",
    ".key", ".crt", ".cer", ".pro", ".lock", ".lockfile", ".resolved", ".mobileprovision", ".config", ".tf",
    ".go", ".rs", ".php", ".pl", ".lua", ".gql", ".graphql", ".svg", ".rc", ".modulemap", ".storyboard", ".xib",
    ".mjs", ".cjs", ".bundle", ".jsbundle", ".p8", ".pub", ".asc", ".cnf", ".prefs", ".vue",
})
# 인쇄 가능 문자열만 추출해 점검하는 바이너리 확장자 (소스 디렉터리 내)
BINARY_EXTS: frozenset[str] = frozenset({".so", ".dex", ".dylib", ".odex", ".bin", ".dat"})
ARCHIVE_TEXT_EXTS: frozenset[str] = TEXT_EXTS
# 비밀번호 없이는 내용을 확인할 수 없는 키 저장소 (개인키 포함 여부 미상)
KEY_CONTAINER_EXTS: frozenset[str] = frozenset({".p12", ".pfx", ".jks", ".bks", ".keystore", ".ks", ".uber"})
# 이진(DER) 키·인증서 확장자. 개인키 여부는 확장자가 아니라 구조로 판정한다
DER_EXTS: frozenset[str] = frozenset({".der", ".pk8", ".p7b", ".p7c"})
KEY_FILE_EXTS: frozenset[str] = frozenset({".key", ".p8", ".pem"}) | DER_EXTS
# 크기 상한을 넘어도 시크릿 점검 공백으로 보지 않는 매체·모델 파일
MEDIA_EXTS: frozenset[str] = frozenset({
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".heic", ".mp3", ".mp4", ".m4a", ".m4v", ".mov", ".aac", ".ogg", ".wav", ".webm",
    ".ttf", ".otf", ".woff", ".woff2", ".pdf", ".tflite", ".onnx", ".mlmodel", ".car", ".ktx", ".astc"})
IL2CPP_MAGIC = b"\xaf\x1b\xb1\xfa"

PRINTABLE_RUN = re.compile(rb"[\x20-\x7e\t]+")
APP_PREFIX_RX = re.compile(r"^Payload/[^/]+\.app/")
ARSC_NAME = "resources.arsc"

# 시크릿 변수명 키워드 (generic 규칙)
_KEYWORD = (r"(?:api[_\-]?key|apikey|secret|token|passw(?:or)?d|pwd|passphrase|credential|private[_\-]?key|"
            r"access[_\-]?key|auth[_\-]?key|signing[_\-]?key|encryption[_\-]?key|app[_\-]?key|license[_\-]?key|(?:admin|(?<!ob)server)[_\-]?key|"
            r"consumer[_\-]?key|client[_\-]?secret)")
# 암호화 키로 읽히는 이름 (AES_KEY, encKey, hmac_key 등). design·assign 의 sign 은 서명이 아니고, 공개키(PUBLIC_SIGN_KEY)는 숨길 값이 아니다
_CRYPTO_KEYWORD = r"(?<!public)(?<!public[_\-.])(?:aes|enc(?:rypt(?:ion)?)?|crypt(?:o)?|cipher|secret|hmac|(?<!de)(?<!as)sign(?:ing|ature)?|jwt)[_\-.]?key"

# 내장 규칙 사전 필터: 하나라도 포함되지 않은 줄은 내장 규칙을 건너뛴다 (extra_patterns 는 항상 평가)
ANCHOR_RX = re.compile(
    r"AKIA|ASIA|AIza|APA91b|firebase|firestore|appspot|amazonaws|blob\.core|private_key|xox[abprs]-|xapp-|[sr]k_live_|\bSK[0-9a-fA-F]{32}|gh[pousr]_|github_pat_|"
    r"-----BEGIN|eyJ|://|key|secret|token|pass|pwd|credential|aws|\bsk-|\bhf_|database|SupportFactory|SupportOpenHelper|PRAGMA|"
    r"\bbasic\s|toCharArray|log_?in\w{0,128}\s*\(|sign_?in\w{0,128}\s*\(|authenticate\s*\(|"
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
    value_group: int = 0        # 값 그룹 (0 이면 전체 매치)
    entropy: bool = False       # 값의 Shannon 엔트로피가 min_entropy 이상일 때만 채택
    filtered: bool = False      # 플레이스홀더·식별자 형태·함수 호출 값 제외
    pem: bool = False           # PEM 블록 규칙 (그룹 1 헤더, 그룹 2 본문)
    url_cred: bool = False      # URL 자격증명 규칙 (그룹 1 사용자, 그룹 2 비밀번호)
    basic: bool = False         # Basic 인증 헤더 규칙 (그룹 1 이 '사용자:비밀번호' 의 base64)
    issued: Callable[[str], bool] | None = None         # 발급되는 값의 모양인지. 아니면 제외
    judge: Callable[[str, float], str] | None = None    # (값, 엔트로피 하한) → hit | suspect | '' (대상 아님)
    db_key: bool = False        # DB 암호화 키 규칙: 문서 예시·이름 상수·치환 표식만 제외하고 길이·엔트로피는 보지 않음
    bare: bool = False          # 따옴표 없는 값도 받는 규칙. 소스 코드의 따옴표 없는 값은 식이므로 제외
    public: str = ""            # 앱에 넣어 배포하는 값의 종류 (자격증명 아님) → 단독 탐지 시 review. 서버·관리자 이름이 붙은 앱 키는 자격증명으로 본다


_JWT = r"\beyJ(?<![A-Za-z0-9_\-]{256}eyJ)[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*"
_LIT = r"\"((?:[^\"\\\n]|\\.)+)\""                                       # 큰따옴표 문자열 리터럴 (값 그룹 1개)
_ARG = r"(?:\"[^\"\n]*\"|\([^()\n]*\)|[^,\"()\n])+"                   # 쉼표 앞까지의 인자 하나 (앞뒤 공백 포함)
# sqlite3_key 의 인자 하나. 다음 sqlite3_key 호출 앞에서 멈춘다: 닫히지 않은 호출이 이어지면 줄 길이의 제곱에 비례해 느려진다
_DB_ARG = r"(?:[^,\ns]|s(?!(?<=\bs)qlite3_(?:re)?key(?:_v2)?\s*\())+"
_BYTE = r"(?:\(byte\)\s*)?-?(?:0x)?[0-9a-fA-F]+"
_DB_KEY = "하드코딩 DB 암호화 키"
_DER_KEY = "DER 개인키 파일"
# DB 암호화 키로 읽히는 이름. 영화 정보 서비스(TMDB·IMDB 등)의 db 는 데이터베이스가 아니다
_DB_KEY_NAME = (r"(?:(?<!tm)(?<!tv)(?<!im)(?<!om)(?<!km)db|database|sqlcipher|sqlite|realm)_?(?:enc(?:rypt(?:ion)?)?_?)?"
                r"(?:key|passphrase|passcode|password|passwd|pass|pwd|pw|secret)")


def _db_rule(regex: str) -> SecretRule:
    return SecretRule(_DB_KEY, re.compile(regex), value_group=1, db_key=True)


# SQLCipher·Realm·SQLite 암호화 API 에 리터럴을 직접 넘기는 형태. 변수(Keystore 에서 온 값 등)는 대상이 아니다
DB_KEY_RULES: tuple[SecretRule, ...] = tuple(_db_rule(rx) for rx in (
    r"\b(?:openOrCreateDatabase|SQLiteDatabase\s*\.\s*openDatabase)\s*\(" + _ARG + r",\s*" + _LIT,      # 첫 리터럴은 DB 이름, 둘째가 암호
    r"\bget(?:Writable|Readable)Database\s*\(\s*" + _LIT,
    r"\b(?:SupportFactory|SupportOpenHelperFactory)\s*\(\s*(?:(?:[\w.]+\.)?getBytes\s*\(\s*)?" + _LIT,
    r"\bSQLiteDatabase\s*\.\s*getBytes\s*\(\s*" + _LIT,
    r"\b(?:SupportFactory|SupportOpenHelperFactory|encryptionKey)\s*\(\s*(?:new\s+byte\s*\[\s*\]\s*\{|byteArrayOf\s*\()\s*"
    r"(" + _BYTE + r"(?:\s*,\s*" + _BYTE + r"){7,})",
    r"(?i)\bPRAGMA\s+(?:hex)?(?:re)?key\s*=\s*\\?[\"'](?:x')?([^\"'\\%$?{}<>+]+)\\?[\"']",
    r"\bsqlite3_(?:re)?key\s*\(" + _DB_ARG + r",\s*@?" + _LIT,
    r"\bsqlite3_(?:re)?key_v2\s*\(" + _DB_ARG + "," + _DB_ARG + r",\s*@?" + _LIT,
    r"\b(?:setKey|rekey):\s*@" + _LIT,
    r"(?i)\b(?:\w*db|\w*database|connection)\s*\.\s*(?:setKey|(?:re)?key)\s*\(\s*" + _LIT,
    r"\busePassphrase\s*\(\s*" + _LIT,
    r"\bencryptionKey\s*(?:\(|:|=)\s*(?:(?:[\w.]+\.)?getBytes\s*\(\s*)?@?" + _LIT,
    r"\bopenDatabase\s*\(\s*\{[^}\n]{0,400}?\bkey\s*:\s*[\"']([^\"'\n]+)[\"']",                            # JS SQLite 플러그인
    # DB_KEY·databasePassword 류 상수 (이름 뒤에 _ALIAS·_NAME 등이 이어지면 대상 아님)
    r"(?i)(?<!\w)\w{0,64}?" + _DB_KEY_NAME + r"\s*(?::\s*[A-Za-z./;]+\??\s*)?=\s*@?" + _LIT,
    r"(?i)<string\s+name=[\"'][\w.]{0,64}?" + _DB_KEY_NAME + r"[\"']\s*>([^<\s]+)<",
))
_DOC_VALUES = frozenset({"key", "passphrase", "secret key", "passkey", "your key", "your secret key", "test key"})
# 저장소의 키·열·별칭 이름에 쓰는 낱말. 이 낱말로만 된 값(dbKey, com.acme.shop.db_password)은 암호가 아니라 이름이다.
# 다른 낱말을 이어 붙인 낱말(keystore, sqlcipher)은 넣지 않는다: 같은 값을 여러 방법으로 나눌 수 있으면 검사 시간이 길이에 따라 곱절로 는다
_NAME_WORDS = ("aes|alias|android|app|cbc|cipher|column|crypto|data|database|db|default|device|enc|encrypt|encrypted|encryption|extra|file|gcm|"
               "hash|id|iv|key|keys|kek|dek|main|master|my|name|pass|passcode|passphrase|passwd|password|pin|pref|preference|preferences|"
               "prefs|private|pw|pwd|realm|room|salt|secret|secure|secured|security|shared|sql|sqlite|storage|store|stored|table|tag|the|"
               "token|user|value|vault|wrapped")
_NAME_RUN = re.compile(rf"(?:{_NAME_WORDS})+")
_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_PASSWORD_LIKE = re.compile(r"(?i)[a-z]*(?:pass(?:word|phrase|code|wd)?|pwd|pw|secret|pin)\d*")
_KEY_SYMBOLS = re.compile(r"[!@#$^&*+=~|;%]")
_DB_CONTEXT = re.compile(r"(?i)realm|sqlcipher|sqlite|SupportFactory|openDatabase|PRAGMA")
_WEAK_KEY_API = re.compile(r"(?i)(?<!\w)encryptionkey\s*[(:]|\.\s*key\s*\(")        # DB 전용이 아닌 호출·속성 이름


def _value_shape(value: str) -> str:
    """키 자리 문자열의 형태: name(저장 이름) | word(낱말·식별자) | key(숫자·기호가 섞인 값)."""
    if len(value) <= 80 and value.isascii():
        dotted = re.fullmatch(r"[A-Za-z][A-Za-z_\-]*(?:\.[A-Za-z][\w\-]*)+", value)
        words = _WORDS.findall(value.rsplit(".", 1)[-1] if dotted else value)
        letters = [w.lower() for w in words if not w.isdigit()]
        known = [w in ("a", "v") or bool(_NAME_RUN.fullmatch(w)) for w in letters]
        plain = not _KEY_SYMBOLS.search(value) and all(len(w) <= 2 or w in ("128", "192", "256", "512") for w in words if w.isdigit())
        if letters and all(known) and plain:
            # 구분 없이 붙여 쓴 mysecretpassword·dbpass1 은 이름인지 약한 암호인지 단정하지 않는다
            return "word" if _PASSWORD_LIKE.fullmatch(value) and (value.islower() or value[-1].isdigit()) else "name"
        if len(letters) > 1 and known[-1] and plain and not _PASSWORD_LIKE.fullmatch(letters[-1]) and not any(w.isdigit() for w in words):
            return "name"                                                                            # acme_db_key, ShopVaultAlias
        tokens = value.split()
        if any(known) and (len(tokens) > 3 and all(t.isdigit() or not re.search(r"\d", t) for t in tokens)
                           or len(tokens) > 1 and not any(w.isdigit() for w in words)):              # 안내 문장
            return "name"
        if any(known) and plain and re.fullmatch(r"[A-Za-z_.\- ]+\d{1,2}", value):
            return "word"
    if re.fullmatch(r"\d{1,3}", value) or re.fullmatch(r"[A-Za-z]+(?:[_.\- ][A-Za-z]+)*[_.\- ]v?\d{1,3}", value):
        return "word"
    return "key" if any(c.isdigit() for c in value) or _KEY_SYMBOLS.search(value) else "word"


def _db_key_literal(value: str, context: str, line: str = "", db_file: bool = False) -> str:
    """DB 키 자리의 리터럴 판정: hit(실제 값) | suspect(값인지 이름인지 미상) | ''(대상 아님). context 는 일치 시작부터 값 앞까지, line 은 전체 줄,
    db_file 은 같은 파일에 암호화 DB 라이브러리 이름이 있는지.

    암호화 API 의 인자는 짧거나 흔한 낱말이어도 키이다. PRAGMA 문장은 문서 예시를, 상수·리소스는 저장 키 이름(예: "dbKey")과 화면 문구를
    제외하고, 다른 라이브러리도 쓰는 이름(encryptionKey: , .key( )은 키 형태의 값이거나 같은 줄에 DB 라이브러리 이름이 있을 때만 키로 본다.
    """
    text = value.strip()
    low = text.lower()
    if not low or re.fullmatch(r"\d+(?:\.\d+)+", low) or any(w in low for w in ("${", "{{", "%s", "%d", "%@", "@string/", "******")):
        return ""
    pragma = "pragma" in context.lower()
    resource = "<string" in context.lower()
    constant = resource or bool(re.search(r"=\s*@?\"$", context))
    weak = bool(_WEAK_KEY_API.search(context)) and "byte" not in context.lower()
    if not (pragma or constant or weak):
        return "hit"
    if low in PLACEHOLDER_EXACT or low in _DOC_VALUES or any(w in low for w in PLACEHOLDER_SUBSTR):
        return ""
    shape = _value_shape(text)
    if pragma:
        if len(text) == 1 or not any(c.isalnum() for c in text):                                        # "PRAGMA key = \"x'" + hex, '***'
            return ""
        if line.lstrip().startswith(("//", "*", "/*", "#", "--", "<!--")):
            return "" if shape == "name" else "suspect"
        return "hit"
    if constant:
        if shape == "name" or "://" in text:
            return ""
        if not text.isascii():
            return "" if resource else "suspect"
        if resource and re.fullmatch(r"[A-Z][a-z]+", text):                                            # 화면 문구 (Passwort)
            return ""
        return "hit" if shape == "key" else "suspect"
    if shape == "name":
        return ""
    if _DB_CONTEXT.search(line) or (shape == "key" and len(text) >= 8):
        return "hit"
    return "suspect" if db_file and "encryptionkey" in context.lower() else ""


# --- 암호화 키·비밀번호 자리의 리터럴 ----------------------------------------------

_ALGORITHM_NAME = re.compile(r"(?i)hmac(?:with)?(?:sha|md)-?\d+|(?:aes|des|desede|rsa|blowfish|rc4)(?:[/_\-](?:\d{3}|[a-z]{3}\d?)(?:[/_\-]\w+)?)?|"
                             r"sha-?\d+(?:with\w+)?|pbkdf2with\w+")
_SEGMENTED_NAME = re.compile(r"[A-Za-z]+(?:[_.\-](?:[A-Za-z]+|v?\d+))+")                  # 버전·연도가 붙은 이름 (acme_sign_key_2024)
_JDK_DEFAULT_PASSWORD = "changeit"                                                       # 공개된 JDK 기본 키 저장소의 비밀번호


def _is_example(value: str) -> bool:
    low = value.lower()
    return not value.isascii() or low in PLACEHOLDER_EXACT or low in _DOC_VALUES or "://" in low or any(w in low for w in PLACEHOLDER_SUBSTR)


def _character_classes(value: str) -> int:
    return sum((any(c.islower() for c in value), any(c.isupper() for c in value), any(c.isdigit() for c in value), any(not c.isalnum() for c in value)))


# 이름·문구·버전·알고리즘 표기를 이루는 조각: 낱말(refresh, AcmeShop), 버전(v2, 1.2), 숫자가 한 번 붙은 낱말(sha256, 256bits), 세 글자 이하
_NAME_PART = re.compile(r"[A-Za-z]{2,}\d{1,5}|v?\d{1,5}[A-Za-z]{2,}|v?\d{1,5}|\w{1,3}")
_NAME_SPLIT = re.compile(r"[_.\-:/|,;()\[\]{}@]+")
_RUN_LIMIT = 2.6                                                                         # 이름은 같은 종류의 글자가 평균 이보다 길게 이어진다


def _run_length(text: str) -> float:
    """같은 종류의 글자가 이어지는 평균 길이. 무작위로 만든 값은 2 안팎, 낱말로 만든 이름은 3 이상이다 (AcmeShopAes256Key 는 3.4)."""
    runs = _WORDS.findall(text)
    return sum(map(len, runs)) / len(runs) if runs else 0.0


def _unnamed_part(value: str) -> str:
    """이름을 이루는 조각을 빼고 남은 글자."""
    return "".join(part for part in _NAME_SPLIT.split(value)
                   if part and not _NAME_PART.fullmatch(part) and not (part.isalpha() and _run_length(part) >= _RUN_LIMIT))


_PACKAGE_NAME = re.compile(r"(?:com|org|net|io|android|androidx|javax?|kotlinx?|dalvik|[a-z]{2})(?:\.[A-Za-z_]\w*){2,}", re.ASCII)


# JCA 알고리즘 이름 (PBKDF2WithHmacSHA1And8BIT, PBEWithSHA256And128BitAES-CBC-BC, RSA/ECB/OAEPWithSHA-256AndMGF1Padding).
# 조각을 아무 순서로나 이어 붙인 값(aes1234bit5678)은 비밀번호일 수 있어 이름의 순서와 실제 길이까지 맞아야 한다
_DIGEST = r"(?:sha-?(?:1|224|256|384|512)(?:/(?:224|256))?|sha3-(?:224|256|384|512)|sha|md[245])"
_CIPHER = r"(?:aes(?:[_-]?(?:128|192|256))?|desede|tripledes|des|rc[245](?:_?(?:40|64|128))?|blowfish|twofish|rsa(?:ssa-pss)?|ecdsa|dsa)"
_CIPHER_MODE = r"(?:[/_-](?:cbc|gcm|ecb|ctr|cfb8?|ofb8?))"
_ALGORITHM_PARTS = re.compile(
    rf"(?i)hmac(?:pbe)?[-_]?{_DIGEST}|pbkdf2[-_]?(?:with)?[-_]?(?:hmac)?[-_]?{_DIGEST}(?:and(?:8bit|utf8))?|"
    rf"pbewith(?:hmac)?{_DIGEST}and(?:(?:40|128|192|256)bit-?)?{_CIPHER}{_CIPHER_MODE}?(?:-bc)?|"
    rf"{_DIGEST}with{_CIPHER}(?:andmgf1|/pss)?|"
    rf"{_CIPHER}{_CIPHER_MODE}(?:[/_-](?:(?:no|pkcs[157]|iso10126|oaep)padding|oaepwith{_DIGEST}andmgf1padding))?|"
    r"(?:ec(?:dsa|dh)?[-_/]?)?(?:secp\d{3}[kr]1|prime\d{3}v1)", re.ASCII)
# 알고리즘 낱말과 실제 길이만 구분자로 이은 이름 (ChaCha20-Poly1305, AES256_GCM_HKDF_4KB, ECDH-ES+A128KW). 구분자가 없는 aes1234bit5678 은 해당하지 않는다
_ALGORITHM_WORD = (r"(?:x?chacha20(?:poly1305)?|poly1305|aes(?:128|192|256)?|a(?:128|192|256)(?:gcm|cbc|ctr|siv)?(?:kw)?|gcm|cbc|ctr|ecb|ccm|eax|siv|cfb8?|ofb8?|kw|"
                   r"hkdf|hmac|cmac|pbkdf2|pbes2|argon2(?:id?|d)?|sha(?:1|224|256|384|512)?|sha3|md5|mgf1|[hrpe]s(?:256|384|512)|es256k|rsa(?:ssa|es)?|ssa|pss|oaep|"
                   r"pkcs[157]?(?:padding)?|nopadding|ecdsa|ecdh|ecies|ec|es|eddsa|ed(?:25519|448)|x(?:25519|448)|p(?:256|384|521)|secp\d{3}[kr]1|raw|ietf|"
                   r"(?:128|256)bittag|[14][km]b|f4|128|192|224|256|384|512|1024|2048|3072|4096)")
_ALGORITHM_LIST = re.compile(rf"(?i)(?=[^a-z]*[a-z]){_ALGORITHM_WORD}(?:[-_/+]{_ALGORITHM_WORD}){{0,9}}", re.ASCII)
_JCA_LOOKUP = re.compile(r"\b(?:SecretKeyFactory|KeyFactory|KeyGenerator|KeyPairGenerator|KeyAgreement|AlgorithmParameters|Cipher|Mac|Signature|MessageDigest)"
                         r"\s?\.\s?getInstance\s?\(\s?[\"']$")
_INPUT_TYPES = frozenset({"numberPassword", "textPassword", "textWebPassword", "textVisiblePassword"})      # android:inputType 의 값
# 입력란·문구의 이름 (loginPasswordField, resetTokenLabel). 숫자나 기호가 있으면 값일 수 있어 해당하지 않는다
_FIELD_NAME = re.compile(r"[A-Za-z]{0,40}(?:[Pp]ass(?:word|wd|phrase|code)|[Tt]oken|[Ss]ecret|[Cc]redential)[A-Za-z]{0,40}"
                         r"(?:Field|Input|Label|Hint|Title|View|EditText|Text|Error|Message|Action|Button|Screen|Type)")


def _is_api_name(value: str, before: str) -> bool:
    """플랫폼 API 의 이름인 값: 알고리즘 이름, JCA getInstance 의 인자, 입력 형식 이름. before 는 같은 줄에서 값 앞까지의 글자이다."""
    return value in _INPUT_TYPES or bool(_ALGORITHM_PARTS.fullmatch(value) or _ALGORITHM_LIST.fullmatch(value) or _JCA_LOOKUP.search(before[-60:]))


def _is_package_name(value: str) -> bool:
    """패키지 형식의 이름인지: 인텐트 부가 정보·액션·저장 키의 이름 (com.acme.shop.extra.AUTH_TOKEN)."""
    return bool(_PACKAGE_NAME.fullmatch(value)) and not _unnamed_part(value)


def _issued_by_aws(value: str) -> bool:
    """AWS 가 발급하는 시크릿의 모양인지. 무작위 base64 40자이므로 대문자나 소문자 한쪽만 쓴 값(커밋·SHA-1 해시)과 낱말로 된 경로는 아니다."""
    return value not in (value.lower(), value.upper()) and _run_length(value) < 4


def _key_material(value: str) -> bool:
    """사람이 지은 이름이나 문구로는 나오지 않는 글자 배열인지. 이런 값만 이름이나 자리만 보고도 실제 키·비밀번호로 단정한다.

    16진수는 128비트 이상이면 키로 본다. 그 밖의 값은 이름을 이루는 조각을 빼고 남은 부분이 16자 이상(네 종류의 글자를 섞은 값은 8자 이상)이고
    글자 종류가 자주 바뀌어야 한다. 공백이 있는 값은 문구일 수 있어 단정하지 않는다.
    """
    if re.search(r"\s", value):
        return False
    if re.fullmatch(r"(?:0[xX])?[0-9A-Fa-f]{16,}", value):
        return len(set(value.lower())) > 2
    rest = _unnamed_part(value)
    return len(rest) >= (8 if _character_classes(value) == 4 else 16) and len(set(rest)) >= 6 and _run_length(rest) < _RUN_LIMIT


def _is_path(value: str) -> bool:
    """파일 경로·URL 경로인지 (../keys/release.jks, /v2/key/issue, file:/run/secrets/key). '/' 가 든 base64 는 경로가 아니다."""
    return not _key_material(value) and bool(
        re.match(r"(?:file:|classpath:|asset:|~?/|\.{1,2}/)", value) or re.search(r"[/\\][\w.\-]+\.[A-Za-z][A-Za-z0-9]{1,7}$", value)
        or re.fullmatch(r"[\w\-]+\.(?:jks|keystore|p12|pfx|bks|pem|der|p8|pk8|key|crt|cer|json|properties|txt|bin)", value, re.IGNORECASE))


# 값 앞에 적힌 이름과 값 사이: 닫는 따옴표, 형식 표기, 구분자, 여는 따옴표. 매니페스트의 android:value 는 다음 줄에 올 수 있다
_NAME_TO_VALUE = (r"[\"'\\]{0,3}(?:\s{1,20}translatable=[\"']\w{1,5}[\"'])?\s{0,200}"
                  r"(?:(?:android:)?value\s{0,5}=|:\s{0,20}[\w./;]{1,40}\s{0,20}=|=>|[:=,>(])\s{0,40}@?[\"'\\]{0,3}")
_VALUE_LINE = re.compile(r"\s{0,200}android:value\s{0,5}=")
_GOOGLE_KEY = r"AIza[0-9A-Za-z\-_]{35}"
# 서버용으로 쓰는 Google API 키 (그룹 use): 서버·관리자 이름에 적은 값, 요청의 Authorization 머리글에 key= 로 넣는 값 (머리글과 값이 한 문자열이거나
# 따로이거나, 값 다음에 머리글 이름이 오는 형태). STORAGE-06 의 source.grep 원소와 같은 정규식이다
_SERVER_KEY = re.compile(
    r"(?i:(?:(?<!ob)server|admin|backend|secret|private)[\w.\-]{0,60}" + _NAME_TO_VALUE
    + r"|auth(?:orization)?[\w\"'\\\])]{0,20}\s{0,5}(?:[,:=]|\bto\b)\s{0,5}(?:value\s{0,3}:\s{0,3})?@?[\"'\\]{0,3}key=(?:[\"']\s{0,5}\+\s{0,5}[\"'])?"
    + rf"|key=(?={_GOOGLE_KEY}[\"'\\]{{1,3}}[,\s]{{0,5}}forHTTPHeaderField))(?P<use>{_GOOGLE_KEY})")
# 제공사가 앱에 넣어 배포하도록 안내하는 키의 이름. 제공사와 키 이름 사이에는 플랫폼·배포 환경만 올 수 있다: 같은 제공사의 REST·관리자·시크릿 키,
# 메시지 발송(KAKAO_BIZ_APP_KEY)·조회(ADJUST_API_TOKEN, BRAZE_EXPORT_API_KEY)에 쓰는 키는 서버용이라 해당하지 않는다
_CLIENT_PREFIX = r"(?:(?!server|admin|backend|secret|private|rest)[\w.\-]){0,40}?"
_CLIENT_BUILD = r"(?:[_.\-]?(?:sdk|android|ios|aos|web|dev|debug|staging|stg|prod|production|release|real|live|test|qa)){0,2}"
_CLIENT_KEY = (rf"(?<![\w.\-]){_CLIENT_PREFIX}(?:kakao(?:[_.\-]?(?:login|map))?{_CLIENT_BUILD}[_.\-]?(?:native[_.\-]?app|app|native|javascript|js)[_.\-]?key|"
               rf"(?:facebook|fb){_CLIENT_BUILD}[_.\-]?client[_.\-]?token|adjust{_CLIENT_BUILD}[_.\-]?app[_.\-]?token|"
               rf"(?:braze|appboy|amplitude){_CLIENT_BUILD}[_.\-]?api[_.\-]?key){_CLIENT_BUILD}")
_RESOURCE_NAME = re.compile(r"\bname=[\"']([^\"'<>]+)[\"'][^<>]*>\s*$")
_VARIABLE_NAME = re.compile(r"(?<![\w.\-$])([\w.\-$]+)[\"'\\]*\s*(?::\s*[\w.$/;*?]+(?:\s*\*)?\s*)?(?:=>|[:=(,>])\s*@?[\"'\\]*$")
_LOCATION_NAME = re.compile(r"(?:^|_)(?:ur[il]|path|endpoint|route)s?(?:_|$)")
# 값이 아니라 주소·저장 키·화면·오류 등의 이름을 담는 상수의 이름 (source.grep 의 이름 제외 목록과 같은 부류). KEY_PASSWORD 는 서명 키의 비밀번호이다
_DESCRIPTIVE_NAME = re.compile(
    r"(?:^|_)(?:ur[il]|path|endpoint|route|alias|field(?:_id)?|screen|type|alg(?:o(?:rithm)?)?|name|label|hint|title|message|msg|action|event|header|param|column|tag)s?$|"
    r"^(?:ur[il]|path|endpoint|route|alias|field|screen|type|algorithm|error|err|event|action|extra|prefs?|param|arg|header|column|tag|key(?!_(?:store_)?(?:pass\w*|pwd|pw)$))_")
_PASSWORD_NAMED = re.compile(r"(?:pass(?:word|wd|phrase|code)?|pwd|pw)$")
_NAME_OR_NUMBER = re.compile(r"[vV]?\d{1,3}|[A-Z]{1,3}\d{3}|(?P<word>[A-Za-z]+?)(?:[vV]\d{1,3}|\d{1,2})?", re.ASCII)
_ADDRESS = re.compile(r"^(?:[^/?#]*://|(?=[\w.\-]*/[\w./\-]*\?[\w.\-]+=))([^/?#]*)(.*)", re.DOTALL)
# 실행 중에 채우는 자리 ({token}, $token, :token, %s). 뒤에 다른 글자가 이어지는 $ecr3t 는 값이다
_TEMPLATE = re.compile(r"[\[{<](?:[\w.$\- ]*[\]}>]|$)|\$(?:\{|[A-Za-z_]+$)|:[A-Za-z_]+$|%(?![0-9A-Fa-f]{2})")
_URL_ESCAPE = re.compile(r"\\u00([2-7][0-9A-Fa-f])")            # JSON 문자열이 \u0026(&)·\u003d(=) 로 적은 글자
_URL_PARAM = re.compile(r"[?&#;]([^?&#;=]+)=([^?&#;]+)")
_SECRET_PARAM = re.compile(r"(?i)(?:token|key|secret|pass(?:word|wd|phrase|code)?|pwd|pw|pin(?:_?(?:code|no))?|sig(?:nature)?|credentials?|auth(?:orization)?)\]?$")
_SESSION_PARAM = re.compile(r"(?i)(?:access|session(?:_?id)?|sid|jwt|sas|otp)\]?$")
# 주소의 경로와 매개변수에 적는 낱말·번호·화면 코드 (reset, 20240102, pw01, web2app, MBR0301M00). 대소문자가 불규칙한 글자 배열은 비밀번호나 토큰일 수 있다
_PARAM_WORD = re.compile(r"(?:[A-Z]?[a-z]+(?:[A-Z][a-z]+)*|[A-Z]*)\d{0,2}|\d+|\d{1,3}(?:[a-z]+|[A-Z]+)|[a-z]+\d[a-z]+\d?|[A-Z]{1,6}\d{1,6}(?:[A-Z]{1,3}\d{0,4})?", re.ASCII)
_PARAM_SPLIT = re.compile(r"[\s_.\-:/|,()@+~*]+")
# 낱말과 버전으로만 된 주소의 경로: /api/v2/member/password-reset, oauth/v2/access_token, finapp://member/reset. 낱말은 대소문자가 규칙적이고, 구간 끝의 숫자는
# 한 자리까지이다. 두 구간뿐이거나 '/' 로 시작하지 않는 값은 api·버전 구간이, '/' 로 시작하는 세 구간 이상은 주소에 쓰는 낱말이 있어야 한다
# (/qwer/asdf/zxcv 는 비밀번호일 수 있다). STORAGE-06 의 source.grep 원소가 값에서 빼는 표현과 같다
_ROUTE_WORD = r"(?!v\d)(?-i:[A-Z]?[a-z]{1,30}(?:[A-Z][a-z]{1,30}){0,6}|[A-Z]{1,30})"
_ROUTE_PART = rf"(?:{_ROUTE_WORD}(?:[_\-.](?:{_ROUTE_WORD}|v\d{{1,2}}(?!\d))){{0,6}}\d?|v\d{{1,2}}(?:\.\d{{1,2}})?|\{{\w{{1,40}}\}}|%s)"
_ROUTE_TOPIC = r"(?=[^\"\s]{0,200}?(?:pass|pwd|pw|token|secret|key|auth|login|sign|member|user|account|api))"
_ROUTE_TEXT = (rf"(?:[a-z][a-z\d+.\-]{{1,20}}:/(?:/{_ROUTE_PART}){{1,10}}|{_ROUTE_TOPIC}(?:/{_ROUTE_PART}){{3,10}}|/(?:api|v\d{{1,2}})/{_ROUTE_PART}|"
               rf"(?=(?:[^\"/\s]{{1,60}}/){{0,5}}(?:api|v\d{{1,2}})/){_ROUTE_PART}(?:/{_ROUTE_PART}){{2,9}})/?")
_ROUTE = re.compile(rf"(?i){_ROUTE_TEXT}", re.ASCII)


def _constant_name(before: str) -> str:
    """값 앞에 적힌 변수·매개변수·리소스의 이름을 낱말 단위의 소문자로 적는다 (forgotPasswordUrl → forgot_password_url)."""
    m = _RESOURCE_NAME.search(before) or _VARIABLE_NAME.search(before)
    return "_".join(w.lower() for w in _WORDS.findall(m.group(1))) if m else ""


def _repeats_name(value: str, name: str) -> bool:
    """값이 변수 이름의 낱말로 된 이름인지. 두 낱말까지의 접두사와 세 자리까지의 버전·순번·오류 번호는 덧붙을 수 있다 (KEY_ACCESS_TOKEN = fin_access_token_v2).
    낱말에 세 자리 이상의 숫자나 뜻 없는 글자가 바로 붙은 값(Secret_fin123, payment_secret_9f3KdLq2)은 실제 값일 수 있어 해당하지 않는다."""
    parts = [_NAME_OR_NUMBER.fullmatch(p) for p in re.split(r"[_.\-:/]", value) if p]
    if not all(parts):
        return False
    words = [w.lower() for m in parts if m.group("word") for w in _WORDS.findall(m.group("word"))]
    other = [w for w in words if len(w) < 3 or w not in name.replace("_", "")]
    return len(other) < len(words) and len(other) <= 2


def _is_plain(value: str, letters: bool = False) -> bool:
    """값이 낱말·번호·화면 코드로만 되어 있는지. letters 이면 대소문자가 불규칙해도 글자로만 된 조각은 낱말로 본다 (주소의 getURLToken, tokenP)."""
    return all(letters and part.isalpha() or _PARAM_WORD.fullmatch(part) for part in _PARAM_SPLIT.split(value))


def _address_verdict(host: str, tail: str) -> str:
    """시크릿 이름의 상수에 적힌 주소: 사용자:비밀번호나 시크릿 매개변수의 값, 무작위 값의 매개변수가 있으면 hit. 비밀번호 없는 사용자 자리의 값,
    세션 매개변수의 값, 낱말이나 번호가 아닌 매개변수의 값과 경로 구간은 값인지 이름인지 알 수 없어 suspect. 그 밖의 주소는 자격증명이 아니다."""
    text = unquote(_URL_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), tail))
    owner, _, server = host.rpartition("@")
    _, colon, login = unquote(owner).rpartition(":")
    login = "" if _TEMPLATE.match(login) else login
    given = [(name, value) for name, value in _URL_PARAM.findall(server + text) if not _TEMPLATE.match(value)]
    named = [value for name, value in given if _SECRET_PARAM.search(name)]
    random = [value for value in (login, *(value for _, value in given)) if _key_material(value) and not value.isdigit()]
    if colon and login or random or not all(map(_is_placeholder, named)):
        return "hit"
    unsure = named or login and not _is_placeholder(login) or not ("." in server or _TEMPLATE.match(server) or _is_plain(server.partition(";")[0])) \
        or any(not _is_plain(value) or _SESSION_PARAM.search(name) and not _is_placeholder(value) for name, value in given) \
        or any(not _is_plain(part, letters=not _key_material(part)) for part in re.split(r"[/?&=#;]", text) if not _TEMPLATE.search(part))
    return "suspect" if unsure else ""


def _constant_verdict(value: str, name: str) -> str:
    """시크릿 낱말이 든 이름의 상수 판정: hit | suspect(값인지 이름인지 미상) | ''(자격증명이 아닌 주소·경로·이름).

    이름을 담는 상수(FORGOT_PASSWORD_URL, SECRET_KEY_ALIAS, KEY_ACCESS_TOKEN)는 값 자체가 키 형태일 때만 단정한다. 그 밖의 이름은 값이 자격증명이
    아니라는 근거가 없으면 단정하고, 비밀번호는 이름에 번호만 붙여 짓기도 하므로(user_password1) 이름을 되풀이한 값도 단정한다.
    """
    if address := _ADDRESS.match(value):
        return _address_verdict(*address.groups())
    if _ROUTE.fullmatch(value):
        return ""
    descriptive = bool(_DESCRIPTIVE_NAME.search(name))
    if _is_path(value):
        return "" if descriptive or re.match(r"[^/]*/[^/]+/", value) and _is_plain(value) else "suspect"
    if _LOCATION_NAME.search(name) and "/" in value and not _unnamed_part(value) and _is_plain(value):
        return ""
    if _key_material(value):
        return "hit"
    if _repeats_name(value, name):
        return "" if descriptive else "hit" if _PASSWORD_NAMED.search(name) else "suspect"
    return "suspect" if descriptive else "hit"


def _encoded_key_kind(value: str) -> str:
    """base64 로 적은 DER 키의 구조: private | encrypted | public | ''(DER 아님)."""
    head = re.sub(r"\s", "", value)[:84]
    try:
        return classify_der(base64.b64decode(head[:len(head) // 4 * 4], validate=True))[0]
    except (binascii.Error, ValueError):
        return ""


def _crypto_key_literal(value: str, min_entropy: float) -> str:
    """암호화 키 이름에 지정한 리터럴. 저장 키 이름·알고리즘 표기·경로·공개키는 대상이 아니고, 키 형태가 분명하지 않으면 suspect."""
    text = value.strip()
    if _is_example(text) or _ALGORITHM_NAME.fullmatch(text) or _value_shape(text) == "name" or _is_path(text) or _encoded_key_kind(text) == "public":
        return ""
    return "hit" if _key_material(text) else "suspect"


def _config_key_literal(value: str, min_entropy: float) -> str:
    """따옴표 없는 설정 값. 다른 항목을 가리키는 표기(cfg.key2)·숫자 상수는 제외하고, 식별자 형태는 단정하지 않는다."""
    if re.fullmatch(r"-?\d{1,10}|0[xX][0-9A-Fa-f]{1,8}|[A-Za-z_]\w*(?:\??\.[A-Za-z_]\w*)+", value):
        return ""
    verdict = _crypto_key_literal(value, min_entropy)
    return "" if verdict == "suspect" and re.fullmatch(r"[A-Za-z_]\w*", value) else verdict


def _password_literal(value: str, min_entropy: float) -> str:
    """로그인 함수의 비밀번호 자리에 적은 리터럴. 여러 종류의 글자가 섞인 한 낱말만 비밀번호로 단정한다."""
    text = value.strip()
    if _is_example(text) or _value_shape(text) != "key":
        return ""
    plain = " " in text or _SEGMENTED_NAME.fullmatch(text)
    return "hit" if len(text) >= 8 and _character_classes(text) >= 3 and not plain else "suspect"


def _named_literal(value: str, min_entropy: float) -> str:
    """시크릿 이름 다음 인자(put("client_secret", "..."), 요청 헤더·매개변수)와 비밀번호 비교 대상의 리터럴.

    같은 자리에 입력 규칙(required|min:8), 안내 문구, 오류 코드, 쓰지 못하게 할 비밀번호 목록도 오므로 무작위 값만 단정한다.
    """
    text = value.strip()
    if _is_example(text) or _value_shape(text) != "key":
        return ""
    return "hit" if _key_material(text) and shannon_entropy(text) >= min_entropy else "suspect"


def _api_literal(value: str, min_entropy: float = 0.0) -> str:
    """키·비밀번호만 받는 API 의 인자: 치환 표식과 공개된 기본값이 아니면 짧거나 흔한 낱말이어도 실제 값이다."""
    return "" if value == _JDK_DEFAULT_PASSWORD else _db_key_literal(value, "call(")


def _basic_credentials(encoded: str) -> str | None:
    """Basic 인증 헤더의 '사용자:비밀번호'. base64 가 아니거나 예시 값이면 None."""
    try:
        text = base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    user, sep, password = text.partition(":")
    documented = user == "Aladdin" and password.replace(" ", "").lower() == "opensesame"                      # RFC 7617 의 예시
    return text if sep and user and text.isprintable() and len(password) >= 4 and not documented and not _is_example(password) else None


_CRYPTO_KEY = "하드코딩 암호화 키"
_STORE_PASSWORD = "하드코딩 키 저장소·키 유도 비밀번호"
_LONG_LIT = r"\"([^\"\\\n]{8,256})\""
_NAME_END = r"(?:_?(?:str(?:ing)?|val(?:ue)?|hex|b64|base64|bytes?|\d{1,3}))?"                  # 뒤에 _ALIAS·_NAME·_SIZE 가 이어지면 키가 아니라 이름·속성이다
_PASSWORD_NAME = r"(?:passw(?:or)?d|pwd|passcode|pin_?code|secret)"
_NO_ARGS = r"(?:\s*\.\s*(?:text|toString|trim|get\w*)\s*\(\s*\)){0,8}"
_KEY_CONVERT = r"(?:(?:[\w.]+\.)?(?:getBytes|decode\w*|hex\w*|toByteArray)\s*\(\s*)?"
# load 의 첫 인자가 null 이면 빈 저장소나 AndroidKeyStore 를 여는 호출이라 비밀번호가 쓰이지 않는다
_STORE_CALL = (r"(?:\.\s*(?:store|getKey|init|load(?!\s*\(\s*(?:\w+\s*=\s*)?(?:\([\w.]+\)\s*)?null\b))\s*\([^;\n]{0,200}?,\s*|"
               r"\b(?:PBEKeySpec|PasswordProtection)\s*\(\s*)")
# 로그인 함수의 이름. log_?in 으로 시작하는 logInfo·logInit·signInt 와 loginWithGoogle 처럼 두 번째 인자가 비밀번호가 아닌 함수는 대상이 아니다
_LOGIN_CALL = (r"(?<!\w)(?i:log_?in|sign_?in|authenticate)(?:(?:_?(?i:with|by|using|as|and)_?|_{0,2})(?i:e?mail|id|user(?:_?name)?|pass(?:word|wd)?|pw|credentials?|"
               r"account|member|admin|async|sync|request|blocking|server))*\s*\(\s*\"(?!(?i:basic|digest|bearer|negotiate|ntlm|oauth\d?|mutual)\")[^\"\n]{1,128}\"\s*,\s*")


def _judged(name: str, regex: str, judge: Callable[[str, float], str], bare: bool = False) -> SecretRule:
    return SecretRule(name, re.compile(regex), value_group=1, judge=judge, bare=bare)


LITERAL_RULES: tuple[SecretRule, ...] = (
    _judged(_CRYPTO_KEY, r"\bSecretKeySpec\s*\(\s*" + _KEY_CONVERT + _LIT, _api_literal),
    _judged(_CRYPTO_KEY, r"(?i)" + _CRYPTO_KEYWORD + _NAME_END + r"[\"']?\s*(?::\s*[A-Za-z./;]+\??\s*)?(?:[:=]|=>)\s*@?" + _LONG_LIT, _crypto_key_literal),
    _judged(_CRYPTO_KEY, r"(?i)<string\s+name=[\"'][\w.\-]{0,64}?" + _CRYPTO_KEYWORD + _NAME_END + r"[\"']\s*>([^<\s]{8,256})<", _crypto_key_literal),
    _judged(_CRYPTO_KEY, r"(?i)^\s*(?:export\s+)?[\w.\-]{0,64}?" + _CRYPTO_KEYWORD + _NAME_END + r"\s*[=:]\s*([^\s\"'`;,(){}<>\[\]]{8,256})\s*$", _config_key_literal,
            bare=True),
    _judged(_STORE_PASSWORD, _STORE_CALL + _LIT + r"\s*\.\s*toCharArray\s*\(", _api_literal),
    SecretRule("Basic 인증 헤더 자격증명", re.compile(r"(?i)\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/=])"), value_group=1, basic=True),
    _judged("하드코딩 비밀번호", r"\bCredentials\s*\.\s*basic\s*\(\s*\"[^\"\n]{1,128}\"\s*,\s*" + _LIT, _api_literal),
    _judged("하드코딩 비밀번호", _LOGIN_CALL + r"\"([^\"\\\n]{6,128})\"", _password_literal),
    _judged("하드코딩 비밀번호", r"(?i)" + _PASSWORD_NAME + r"(?:\s*\(\s*\))?" + _NO_ARGS + r"\s*(?:\.\s*(?:equals|equalsIgnoreCase|contentEquals)\s*\(\s*|[=!]==?\s*)"
            r"\"([^\"\\\n]{6,128})\"", _named_literal),
    _judged("하드코딩 비밀번호", r"(?i)\"([^\"\\\n]{6,128})\"\s*\.\s*(?:equals|equalsIgnoreCase|contentEquals)\s*\(\s*\w{0,64}?" + _PASSWORD_NAME + r"\b", _named_literal),
    _judged("시크릿 이름의 인자 리터럴", r"(?i)\b(?:put\w{0,16}|(?:add|set)?(?:header|parameter|queryParameter|requestProperty)|appendQueryParameter|add|addEncoded|"
            r"addFormDataPart|addRequestProperty|set|field|to)\s*\(\s*\"[\w.\-]{0,64}?(?:" + _KEYWORD + "|" + _CRYPTO_KEYWORD + r")\"\s*,\s*\"([^\"\\\n]{6,256})\"",
            _named_literal),
    _judged("시크릿 이름의 인자 리터럴", r"(?i)\"[\w.\-]{0,64}?(?:" + _KEYWORD + "|" + _CRYPTO_KEYWORD + r")\"\s+to\s+\"([^\"\\\n]{6,256})\"", _named_literal),
)


RULES: tuple[SecretRule, ...] = (
    SecretRule("AWS Access Key ID",
               re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])")),
    SecretRule("AWS Secret Access Key",
               re.compile(r"(?i)aws.{0,60}?(?<![A-Za-z0-9/+])([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"),          # 값에 = 는 없고, name=VALUE 의 = 는 값이 아니다
               value_group=1, entropy=True, issued=_issued_by_aws),
    SecretRule("Google API 키", re.compile(_GOOGLE_KEY), public=PUBLIC_KEY),
    SecretRule("SDK 앱 키", re.compile(rf"(?i){_CLIENT_KEY}{_NAME_TO_VALUE}(?=[A-Za-z\-]{{0,64}}\d)([A-Za-z0-9\-]{{10,64}})(?![\w\-])"),
               value_group=1, filtered=True, bare=True, public=PUBLIC_KEY),
    SecretRule("FCM 서버 키", re.compile(r"(?<![\w\-])AAAA[\w\-]{7}:APA91b[\w\-]{120,}", re.ASCII)),
    SecretRule(REALTIME_DB, re.compile(r"https?://[A-Za-z0-9.\-]+\.(?:firebaseio\.com|firebasedatabase\.app)\b"), public=PUBLIC_CONFIG),
    # 버킷·계정·프로젝트 이름까지 적힌 주소만 본다. 이름이 없는 서비스 주소(s3.amazonaws.com)는 SDK 의 상수이다.
    # 순서: Firestore, Firebase Storage(버킷 이름 단독 표기 포함, https://x.appspot.com 은 App Engine 서버이므로 제외), S3, Azure Blob
    SecretRule(CLOUD_STORE, re.compile(
        r"(?i)\bfirestore\.googleapis\.com/v1(?:beta1)?/projects/[a-z0-9][\w\-]{3,62}"
        r"|\bfirebasestorage\.googleapis\.com/v0/b/[a-z0-9][\w.\-]{2,221}"
        r"|(?<![\w./@\-])(?:gs://)?[a-z0-9][a-z0-9\-]{3,62}\.(?:appspot\.com|firebasestorage\.app)(?![\w.\-])"
        r"|(?<![\w.\-])[a-z0-9][a-z0-9.\-]{1,62}\.s3(?:[.\-][a-z0-9\-]{2,25}){0,2}\.amazonaws\.com\b"
        r"|(?<![\w.\-])s3(?:[.\-][a-z0-9\-]{2,25}){0,2}\.amazonaws\.com/[a-z0-9][a-z0-9.\-]{2,62}"
        r"|(?<![\w.\-])[a-z0-9]{3,24}\.blob\.core\.windows\.net\b"), public=PUBLIC_CONFIG),
    SecretRule("GCP 서비스 계정 private_key",
               re.compile(r"\"private_key\"\s*:\s*\"(-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----[^\"]{16,})"), value_group=1),
    SecretRule("Slack 토큰", re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}|\bxapp-[0-9]-[0-9A-Za-z\-]{10,}")),
    SecretRule("Stripe Live 시크릿 키", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    SecretRule("Twilio API 키", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    SecretRule("GitHub 토큰",
               re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    # 생성형 모델 API 키: sk-proj-·sk-svcacct-·sk-admin- 뒤 124–164자, 구형 48자, sk-ant-api03- 뒤 95자, hf_ 뒤 34자
    SecretRule("OpenAI API 키",
               re.compile(r"(?<![A-Za-z0-9_\-])(?:sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b)"),
               filtered=True),
    SecretRule("Anthropic API 키", re.compile(r"(?<![A-Za-z0-9_\-])sk-ant-[a-z]{3,5}\d{2}-[A-Za-z0-9_\-]{40,}"), filtered=True),
    SecretRule("Hugging Face 토큰", re.compile(r"(?<![A-Za-z0-9_\-])hf_[A-Za-z0-9]{34}(?![A-Za-z0-9])"), filtered=True),
    *DB_KEY_RULES,
    SecretRule(_PEM_KEY,
               re.compile(rf"(-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----)(?:{_PEM_GAP}{_PEM_BODY})?"),
               pem=True),
    SecretRule("Mapbox 공개 토큰", re.compile(r"(?<![\w.\-])pk\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{10,}"), issued=public_token, public=PUBLIC_KEY),
    SecretRule(ANON_KEY, re.compile(_JWT), issued=public_token, public=PUBLIC_KEY),
    SecretRule("JWT 토큰", re.compile(_JWT)),
    SecretRule("URL 내 Basic 인증 자격증명",
               re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]{1,15}://([^\s/:@\"'<>]{0,64}):([^\s/@\"'<>]{1,128})@[A-Za-z0-9.\-]+"),
               url_cred=True),
    # 시크릿 변수에 리터럴 할당: 따옴표 값 / strings.xml 리소스 / 설정 파일 한 줄 (엔트로피 임계 적용)
    SecretRule("시크릿 변수 고엔트로피 리터럴",
               re.compile(r"(?i)" + _KEYWORD + r"[A-Za-z0-9_.\-]{0,40}[\"']?\s*(?::\s*(?:String|NSString\s*\*|NSString|str)\s*)?"
                          r"(?:[:=]\s*|\(\s*)@?[\"']([^\"'\s]{8,})[\"']"),
               value_group=1, entropy=True, filtered=True),
    SecretRule("시크릿 변수 고엔트로피 리터럴",
               re.compile(r"(?i)<string\s+name=[\"'][^\"']{0,128}" + _KEYWORD + r"[^\"']{0,128}[\"']\s*>([^<\s]{8,})<"),
               value_group=1, entropy=True, filtered=True),
    SecretRule("시크릿 변수 고엔트로피 리터럴",
               re.compile(r"(?i)^\s*(?:export\s+)?[A-Za-z0-9_.\-]{0,128}" + _KEYWORD + r"[A-Za-z0-9_.\-]{0,128}\s*[=:]\s*[\"']?"
                          r"([^\s\"'`;,]{8,})[\"']?\s*(?:;\s*)?$"),
               value_group=1, entropy=True, filtered=True, bare=True),
    SecretRule("한국어 비밀번호·인증키 할당",
               re.compile(r"(?:비밀번호|패스워드|인증\s?키|인증\s?토큰|비밀\s?키|암호\s?키|접근\s?키|시크릿)\s*[:=]\s*[\"']?"
                          r"([A-Za-z0-9!@#$%^&*+/=_.\-]{6,})"),
               value_group=1, filtered=True),
    *LITERAL_RULES,
)
RULE_NAMES: tuple[str, ...] = tuple(dict.fromkeys(r.name for r in RULES))
PUBLIC_KINDS: dict[str, str] = {r.name: r.public for r in RULES if r.public}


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


_UI_LOCATION = re.compile(r"\.strings(?::\d+)?$|\.lproj/|(?:^|[/!])(?:i18n|l10n|locales?|translations)/", re.IGNORECASE)
_LABEL_WORD = re.compile(r"[A-Z\u00c0-\u00de]?[a-z\u00df-\u024f]+|[A-Z\u00c0-\u00de]+")
_LABEL_PUNCTUATION = frozenset(".,:;!?&/'\u2019\u2026\u2013-")


def _is_label(value: str) -> bool:
    """글자와 문장 부호로만 된 낱말 (평균 4자 이상). 대소문자가 무작위로 섞인 값은 낱말 길이가 짧아 제외되지 않는다."""
    if not all(ch.isalpha() or ch in _LABEL_PUNCTUATION for ch in value):
        return False
    words = _LABEL_WORD.findall(value)
    return bool(words) and sum(map(len, words)) >= 4 * len(words)


def _is_ui_text(value: str, line: str, location: str) -> bool:
    """시크릿이 아니라 화면 문구인 값: 라틴 문자 밖의 글자(한글·한자·가나·키릴 등)가 있는 문자열, 문구 리소스 안의 숫자 없는 낱말."""
    if any(ch > "\u024f" and ch.isalpha() for ch in value):
        return True
    return (line.lstrip().startswith("<string") or bool(_UI_LOCATION.search(location))) and _is_label(value)


def _followed_by_call(line: str, end: int) -> bool:
    rest = line[end:].lstrip()
    return rest.startswith(("(", "."))


def _display(value: str) -> str:
    """증적에 적을 값 (원문, 긴 값은 가운데를 줄인다)."""
    return value if len(value) <= MAX_DISPLAY else f"{value[:MAX_DISPLAY // 2]}…{value[-MAX_DISPLAY // 2:]}"


def _decode(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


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


# 문자열과 주석을 줄 단위로 구분할 수 있는 언어. JS·TS 는 정규식 리터럴의 따옴표 때문에 넣지 않는다
_QUOTED_EXTS = (".java", ".kt", ".kts", ".gradle", ".swift", ".m", ".mm", ".h", ".c", ".cc", ".cpp", ".hpp", ".cs", ".dart")
_live_line = functools.lru_cache(maxsize=4)(blank_comments)        # 한 줄에 여러 규칙이 묻는다


def _in_comment(line: str, start: int, path: str = "") -> bool:
    """줄 안의 이 자리가 주석인지 (// 뒤, 여러 줄 주석의 본문). URL 의 // 와 문자열 안의 // 와 /* 는 주석이 아니다."""
    if line.lstrip().startswith(("//", "/*", "* ", "<!--")):
        return True
    if path.endswith(_QUOTED_EXTS):
        at = start + len(line[start:]) - len(line[start:].lstrip())
        return line[at:at + 1] != _live_line(line, path)[at:at + 1]
    before = line[:start]
    opened = before.rfind("/*")
    return re.search(r"(?<!:)//", before) is not None or opened >= 0 and "*/" not in before[opened + 2:]


def _outside_app(rule: SecretRule, line: str, start: int, location: str, is_test: Callable[[str], bool]) -> str:
    """이름이나 자리만 보고 찾은 값이 앱에 들어가지 않는 곳에 있으면 그 이유. 줄만 보고 판단하므로 형식으로 확인되는 키(AWS, PEM 등)는
    파일 내용까지 보는 SecretScanner._unshipped 가 가른다."""
    if not (rule.judge or rule.db_key or rule.basic):
        return ""
    return "시험 소스" if is_test(location) else "주석" if _in_comment(line, start, location) else ""


def _extract(rule: SecretRule, line: str, min_entropy: float, suspects: list[str] | None = None,
             location: str = "", db_file: bool = False, library: bool = False,
             is_test: Callable[[str], bool] = code_scope.is_test_source) -> list[tuple[int, int, str, bool]]:
    """규칙 1개를 한 줄에 적용. 반환: (시작, 끝, 표시값, PEM 헤더 단독 여부). 값인지 이름인지 가릴 수 없는 리터럴은 suspects 에 넣는다.
    library 는 알려진 라이브러리의 코드인지. 그 안의 상수는 변수 이름만으로 앱의 시크릿이라고 단정하지 않는다. is_test 는 시험 소스의 위치인지."""
    out: list[tuple[int, int, str, bool]] = []
    path = re.sub(r":\d+$", "", location)
    for m in rule.pattern.finditer(line):
        start, end = m.span()
        if rule.bare and path.lower().endswith(_CODE_EXTS) and line[m.start(1) - 1:m.start(1)] not in ("\"", "'"):
            continue
        if rule.url_cred:
            user, pw = m.group(1), m.group(2)
            if _is_placeholder(pw):
                continue
            out.append((start, end, _display(f"{user}:{pw}"), False))
            continue
        if rule.pem:
            header, body = m.group(1), m.group(2)
            out.append((start, end, f"{header} {_display(body)}" if body else header, body is None))
            continue
        value = m.group(rule.value_group) if rule.value_group else m.group(0)
        if not value:
            continue
        if rule.basic:
            if decoded := _basic_credentials(value):
                if (place := _outside_app(rule, line, start, path, is_test)) and suspects is not None:
                    suspects.append(f"{line.strip()[:160]} ({place})")
                else:
                    out.append((start, end, _display(f"{value} ({decoded})"), False))
            continue
        if rule.db_key or rule.judge is not None:
            verdict = rule.judge(value, min_entropy) if rule.judge is not None else _db_key_literal(value, line[start:m.start(1)], line, db_file)
            place = _outside_app(rule, line, start, path, is_test) if verdict else ""
            if suspects is not None and (place or verdict == "suspect"):
                suspects.append(line.strip()[:160] + (f" ({place})" if place else ""))
            if verdict != "hit" or place:
                continue
        if rule.filtered and (_is_placeholder(value) or _followed_by_call(line, m.end(rule.value_group))):
            continue
        if rule.entropy and shannon_entropy(value) < min_entropy or rule.issued is not None and not rule.issued(value):
            continue
        if rule.entropy and rule.filtered:
            before = line[max(0, m.start(rule.value_group) - 300):m.start(rule.value_group)]
            if _is_ui_text(value, line, location) or _is_package_name(value) or _is_api_name(value, before):
                continue
            verdict = _constant_verdict(value, _constant_name(before))
            if not verdict:
                continue
            if library and suspects is not None:
                suspects.append(line.strip()[:160] + LIBRARY_NOTE)
                continue
            if (verdict == "suspect" or _FIELD_NAME.fullmatch(value)) and suspects is not None:
                suspects.append(line.strip()[:160])
                continue
        out.append((start, end, _display(value), False))
    return out


# --- 스캐너 ---------------------------------------------------------------

class SecretScanner:
    """여러 입력(디렉터리·APK·IPA·.app)을 순회하며 탐지 결과를 누적한다."""

    def __init__(self, min_entropy: float = DEFAULT_MIN_ENTROPY, extra_rules: Iterable[SecretRule] = (),
                 hit_cap: int = HARD_HIT_CAP, log: Any = None, cancelled: Callable[[], bool] = lambda: False):
        self.min_entropy = min_entropy
        self.extra_rules = list(extra_rules)
        self.hit_cap = hit_cap
        self.log = log or (lambda *a, **k: None)
        self.hits: dict[tuple[str, str], str] = {}   # (규칙, 값) -> 증적 한 줄 (첫 발견 위치)
        self.places: dict[tuple[str, str], list[str]] = {}     # (규칙, 값) -> 첫 발견 파일이 아닌 다른 파일·엔트리의 위치 (파일마다 하나)
        self.public_keys: set[tuple[str, str]] = set()  # 공개용 값으로만 발견된 hits 키
        self.counts: dict[str, int] = {}
        self.total = 0
        self.scanned = 0
        self.skipped_large = 0
        self.truncated = False                        # source_dir 파일 수 상한 도달 (일부만 점검)
        self.errors: list[str] = []
        self.oversize: list[str] = []                 # 크기 상한으로 읽지 않은 코드·설정·바이너리 (이름, 크기)
        self.containers: list[str] = []               # 내용을 확인할 수 없는 키 저장소
        self.opaque: list[str] = []                   # 읽었으나 문자열을 복원할 수 없는 형식
        self.suspects: list[str] = []                 # 키·비밀번호 자리의 문자열이나 실제 값인지 이름인지 가릴 수 없는 줄
        self.locations: set[str] = set()              # 읽은 파일·엔트리 위치
        self.dex = 0                                  # 읽은 DEX 수 (디컴파일 소스 없이 APK 만 있는지 판단용)
        self.stopped = False                          # 엔진의 중단 요청으로 남은 입력을 읽지 않음
        self._cancelled = cancelled
        self._line_keys: set[tuple[str, str]] | None = None    # 파일 하나를 읽는 동안 나온 (규칙, 값)
        self._db_file = False                         # 지금 읽는 소스 파일에 암호화 DB 라이브러리 이름이 있는지
        self._library = False                         # 지금 읽는 파일이 알려진 라이브러리의 코드인지
        self._library_keys: set[tuple[str, str]] = set()       # 라이브러리 코드에서 찾은 개인키 (규칙, 값)
        self._above = ""                              # 바로 앞줄의 내용
        self._is_test: Callable[[str], bool] = code_scope.is_test_source       # 위치가 시험 소스인지 (소스 트리에서는 scan_dir 의 test_source)
        self._source = ""                             # 지금 읽는 소스 트리의 파일 (루트 기준). APK·IPA 엔트리를 읽는 동안에는 빈 값
        self._read_source: Callable[[], str | None] = lambda: None      # 그 파일의 본문
        self._live: list[tuple[str, str]] | None = None        # 그 파일의 (원래 줄, 주석을 비운 줄). 처음 필요할 때 만들고, 주석이 없으면 빈 목록
        self._joined: dict[int, str] | None = None             # 그 파일의 PEM 머리글의 줄 번호 → 이어 붙인 상수에 적힌 본문 (joined_keys)

    def _stop(self) -> bool:
        """엔진이 중단을 요청했으면 True. 이후의 줄·파일·엔트리는 읽지 않는다."""
        self.stopped = self.stopped or self._cancelled()
        return self.stopped

    # -- 앱에 들어가지 않는 값 --
    def _open_source(self, rel: str, read: Callable[[], str | None]) -> None:
        self._source, self._read_source, self._live, self._joined = rel, read, None, None

    def _unshipped(self, loc: str, found: str = "", start: int = 0) -> str:
        """소스 트리의 이 자리가 앱에 들어가지 않는 이유 (source.grep 의 match_is_fail 과 같은 기준): 시험 소스, 주석 처리된 코드.
        원문 그대로 배포되는 파일(assets, res/raw 등)과 설정 파일의 주석은 앱에 들어가므로 해당하지 않는다.
        found 가 줄의 start 열에 있으면 그 부분만, 아니면(긴 줄을 나눠 읽은 경우) 줄 전체가 주석인지 본다."""
        if not self._source:
            return ""
        if self._is_test(self._source):
            return "시험 소스"
        row = _LINE_NO.search(loc)
        if row is None:
            return ""
        if self._live is None:
            content = self._read_source() or ""
            live = blank_dead_code(content, self._source, True)
            self._live = [] if live == content else list(zip(content.split("\n"), live.split("\n")))
        n = int(row.group(0)[1:]) - 1
        if n >= len(self._live):
            return ""
        written, live = self._live[n]
        if found and written.startswith(found, start):
            written, live = found, live[start:start + len(found)]
        return "주석" if written.strip() and not live.strip() else ""

    def _joined_body(self, loc: str) -> str:
        """이 자리의 PEM 머리글에 이어 붙인 상수의 본문. 없으면 빈 문자열."""
        row = _LINE_NO.search(loc)
        if not self._source or row is None:
            return ""
        if self._joined is None:
            content = self._read_source() or ""
            self._joined = {content.count("\n", 0, at) + 1: body for at, (_, body) in joined_keys(content, self._source).items()}
        return self._joined.get(int(row.group(0)[1:]), "")

    # -- 줄 단위 핵심 --
    def scan_lines(self, lines: Iterable[str], location: str, numbered: bool = True, counted: set[tuple[str, str]] | None = None) -> None:
        """줄 목록을 점검한다. counted 는 같은 내용을 다른 형태로 이미 센 (규칙, 값) 으로, 건수에 다시 더하지 않는다."""
        pending: tuple[str, str, str] | None = None   # 바로 앞줄을 끝낸 PEM 머리글과 그 위치, 표시할 내용
        self._above = ""
        for n, line in enumerate(lines, 1):
            if n % CANCEL_CHECK_LINES == 0 and self._stop():
                return
            loc = f"{location}:{n}" if numbered else location
            if pending is not None and line.strip() and not re.match(_PEM_NOTE, line.strip()):
                header, at, shown = pending
                pending = None
                if m := (_PEM_NEXT if numbered else _PEM_START).match(line):
                    self._add_pem(f"{header} {_display(m.group(1))}", at, shown, counted)
                else:
                    self.suspects.append(f"{at}: {shown} ({PEM_HEAD})")
            if len(line) >= 6:
                # 매니페스트의 <meta-data> 는 android:name 과 android:value 를 줄마다 하나씩 적기도 한다
                pending = self._scan_line(f"{self._above.rstrip()} {line.lstrip()}" if _VALUE_LINE.match(line) else line, loc, counted) or pending
            self._above = line
        if pending is not None:
            self.suspects.append(f"{pending[1]}: {pending[2]} ({PEM_HEAD})")

    def _scan_line(self, line: str, loc: str, counted: set[tuple[str, str]] | None = None) -> tuple[str, str, str] | None:
        """줄 하나를 점검한다. 줄이 PEM 머리글로 끝나 본문이 다음 줄에 있을 수 있으면 (머리글, 위치, 표시할 내용)을 돌려준다."""
        spans: list[tuple[int, int]] = []
        pending: tuple[str, str, str] | None = None
        rules: list[SecretRule] = list(RULES) if ANCHOR_RX.search(line) else []
        rules.extend(self.extra_rules)
        suspects: list[str] = []
        for rule in rules:
            for start, end, display, header_only in _extract(rule, line, self.min_entropy, suspects, loc, self._db_file, self._library, self._is_test):
                if any(s < end and start < e for s, e in spans):
                    continue                      # 더 구체적인 앞선 규칙이 이미 차지한 구간
                spans.append((start, end))
                if place := self._unshipped(loc, line[start:end], start):
                    suspects.append(f"{line.strip()[:160]} ({place})")
                    continue
                if rule.pem:
                    shown = line[max(0, start - 60):start + 160].strip()
                    if not header_only:
                        self._add_pem(display, loc, shown, counted)
                    elif body := self._joined_body(loc):
                        self._add_pem(f"{display} {_display(body)}", loc, shown, counted)
                    elif _PEM_OPEN.match(line, start + len(display)):
                        pending = display, loc, shown
                    else:
                        suspects.append(f"{shown} ({PEM_HEAD})")
                    continue
                public = bool(rule.public) and not (rule.public == PUBLIC_KEY and self._is_server_key(line, start))
                self._add((rule.name, display), loc, counted, public)
        self.suspects += [f"{loc}: {s}" for s in dict.fromkeys(suspects)]
        return pending

    def _add(self, key: tuple[str, str], loc: str, counted: set[tuple[str, str]] | None, public: bool = False) -> None:
        """(규칙, 값) 하나를 탐지로 기록한다. 이미 있는 값은 위치만 더한다."""
        if self._line_keys is not None:
            self._line_keys.add(key)
        if counted is None or key not in counted:
            self.counts[key[0]] = self.counts.get(key[0], 0) + 1
            self.total += 1
        if not public:
            self.public_keys.discard(key)             # 서버·관리자 이름으로도 발견 → 자격증명으로 취급
        if key in self.hits:
            self._note_place(key, loc)
        elif len(self.hits) < self.hit_cap:
            self.hits[key] = f"{loc}: {key[0]} {key[1]}"
            if public:
                self.public_keys.add(key)

    def _add_pem(self, display: str, loc: str, shown: str, counted: set[tuple[str, str]] | None) -> None:
        """본문까지 있는 PEM 개인키를 기록한다. 라이브러리 코드의 것은 확인 대상으로 둔다."""
        key = (_PEM_KEY, display)
        if self._library:
            self._library_keys.add(key)
            self.suspects.append(f"{loc}: {shown} ({LIBRARY_KEY})")
        else:
            self._add(key, loc, counted)

    def _is_server_key(self, line: str, start: int) -> bool:
        """이 줄의 start 에 있는 Google API 키가 서버용인지 (_SERVER_KEY). 이름은 바로 앞줄에 있을 수 있다."""
        before = f"{self._above[-300:]}\n{line[max(0, start - 300):start]}"
        return any(m.start("use") == len(before) for m in _SERVER_KEY.finditer(before + line[start:start + 80]))

    @property
    def credential_hits(self) -> int:
        """공개용 값을 제외한 고유 탐지 건수."""
        return len([k for k in self.hits if k not in self.public_keys])

    def public_label(self) -> str:
        """공개용 값의 종류별 건수 (공개용 앱 키 2건·공개 설정 식별자 1건)."""
        return "·".join(f"{kind} {n}건" for kind, n in sorted(Counter(PUBLIC_KINDS[rule] for rule, _ in self.public_keys).items(), reverse=True))

    def settle_library_keys(self) -> None:
        """라이브러리 소스의 개인키와 같은 값이 DEX 문자열로만 나오면 함께 확인 대상으로 옮긴다. DEX 문자열에는 클래스 이름이 없어 출처를 소스로만 안다."""
        for key in [k for k in self.hits if k in self._library_keys]:
            loc = self.hits[key].partition(": ")[0]
            if all(place.endswith(".dex") for place in (loc, *self.places.get(key, []))):
                del self.hits[key]
                self.places.pop(key, None)
                self.suspects.append(f"{loc}: {key[1][:160]} ({LIBRARY_KEY})")

    def _note_place(self, key: tuple[str, str], loc: str) -> None:
        """이미 보고한 값이 다른 파일에서도 나오면 위치를 남긴다. 같은 파일 안의 반복은 남기지 않는다."""
        rows = self.places.setdefault(key, [])
        path = _LINE_NO.sub("", loc)
        if not self.hits[key].startswith((f"{path}: ", f"{path}:")) and all(_LINE_NO.sub("", r) != path for r in rows):
            rows.append(loc)

    def unique_counts(self) -> dict[str, int]:
        """규칙별 고유 값 수 (많은 순). 공개용 값만 찾은 경우가 아니면 자격증명만 센다."""
        keys = [k for k in self.hits if k not in self.public_keys] or list(self.hits)
        return dict(Counter(rule for rule, _ in keys).most_common())

    def report(self) -> list[str]:
        """증적 줄: 값마다 첫 발견 위치와, 같은 값이 나온 다른 파일·엔트리. 자격증명을 공개용 값보다 먼저 적는다."""
        out: list[str] = []
        for key, line in sorted(self.hits.items(), key=lambda row: row[0] in self.public_keys):
            rows = self.places.get(key, [])
            more = f" 외 {len(rows) - MAX_PLACES}곳" if len(rows) > MAX_PLACES else ""
            out.append(line + (f" (같은 값의 다른 위치: {', '.join(rows[:MAX_PLACES])}{more})" if rows else ""))
        return out

    # -- 파일·스트림 --
    def scan_text_stream(self, fobj: BinaryIO, location: str) -> None:
        head = fobj.read(64)
        if self._note_key_file(head, location):
            return
        if head.startswith((b"\xff\xfe", b"\xfe\xff")):                        # UTF-16 (.strings 등)
            self.scan_lines((head + _read_rest(fobj)).decode("utf-16", "replace").splitlines(), location, numbered=True)
            return
        if head.startswith(b"bplist00"):
            self.scan_lines(_plist_lines(head + _read_rest(fobj)), location, numbered=False)
            return
        lower = location.lower()
        if b"\x00" in head and not lower.endswith((".xml", ".cer", ".crt")):                  # 텍스트 확장자의 이진 파일
            self._note_opaque(head, location)
            self.scan_binary_stream(_Prefixed(head, fobj), location)
            return
        if lower.endswith(".plist"):                                          # 키·값이 다른 줄에 있는 XML plist 는 한 줄로도 재구성
            raw = head + _read_rest(fobj)
            self._line_keys = seen = set()
            try:
                self.scan_lines((_decode(line) for line in raw.splitlines()), location, numbered=True)
            finally:
                self._line_keys = None
            self.scan_lines(_plist_lines(raw), location, numbered=False, counted=seen)
            return
        lines: Iterable[str] = (_decode(raw.rstrip(b"\r\n")) for raw in _Prefixed(head, fobj))
        if lower.endswith(".smali"):
            rows = list(lines)
            self.scan_lines(rows, location, numbered=True)
            for n, value in smali_db_keys(rows):
                self._record(_DB_KEY, _display(value), f"{location}:{n}")
            return
        if lower.endswith(_SOURCE_EXTS):
            self.scan_code(list(lines), location)
            return
        if lower.endswith((".key", ".p8", ".pk8")):
            self._scan_key_text(list(lines), location)
            return
        self.scan_lines(lines, location, numbered=True)

    def scan_code(self, rows: list[str], location: str) -> None:
        """소스 파일의 줄 점검에 더해, 키·비밀번호 API 에 넘긴 변수가 같은 파일에서 리터럴로 지정됐는지 확인한다."""
        self._db_file = any(_DB_CONTEXT.search(row) for row in rows)
        try:
            self.scan_lines(rows, location, numbered=True)
        finally:
            self._db_file = False
        if self._stop():
            return
        known = {display for (_, display), line in self.hits.items() if line.startswith(f"{location}:")}      # 이 파일에서 이미 보고한 값
        noted = {s.partition(": ")[0] for s in self.suspects if s.startswith(f"{location}:")}
        for n, value, certain, rule in assigned_keys(rows):
            if _display(value) in known:
                continue
            place = "시험 소스" if self._is_test(location) else self._unshipped(f"{location}:{n}")
            if certain and not place:
                self._record(rule, _display(value), f"{location}:{n}")
            elif f"{location}:{n}" not in noted:
                noted.add(f"{location}:{n}")
                self.suspects.append(f"{location}:{n}: {rows[n - 1].strip()[:160]}" + (f" ({place})" if place else ""))

    def _scan_key_text(self, rows: list[str], location: str) -> None:
        """키 확장자의 텍스트 파일: PEM 머리 없이 base64 만 적은 개인키도 구조로 판정하고, 형식을 알 수 없으면 미판정으로 남긴다."""
        found = self.total
        self.scan_lines(rows, location, numbered=True)
        text = "".join(r.strip() for r in rows)
        if self.total > found or "BEGIN CERTIFICATE" in text or "PUBLIC KEY-----" in text or not text:
            return
        try:
            head = base64.b64decode(text, validate=True)[:64]
        except (binascii.Error, ValueError):
            head = b""
        if not (head and self._note_key_file(head, location)):
            self.containers.append(f"{location} (형식 미상 키 파일)")

    def _note_key_file(self, head: bytes, location: str) -> bool:
        """DER 구조·키 저장소 머리를 확인한다. 개인키는 탐지로, 암호화된 키·형식을 알 수 없는 이진 키 파일은 미판정으로 기록. 처리했으면 True."""
        ext = os.path.splitext(location)[1].lower()
        kind, label = classify_der(head)
        if kind == "private":
            self._record(_DER_KEY, f"{label} {head.hex()}", location)
        elif kind == "encrypted":
            if ext not in KEY_CONTAINER_EXTS:                                       # 저장소 확장자는 _note_container 가 기록
                self.containers.append(f"{location} ({label})")
        elif kind == "public":
            return ext in KEY_FILE_EXTS or ext in (".cer", ".crt")                  # 서명된 프로파일 등은 이어서 내용을 점검
        elif ext in KEY_FILE_EXTS and _is_binary_head(head):
            self.containers.append(f"{location} (형식 미상 키 파일)")
        else:
            return False
        return True

    def _record(self, rule: str, display: str, loc: str) -> None:
        if place := self._unshipped(loc) or (LIBRARY_KEY if self._library and rule == _DER_KEY else ""):
            self.suspects.append(f"{loc}: {rule} {display[:160]} ({place})")
            return
        self.counts[rule] = self.counts.get(rule, 0) + 1
        self.total += 1
        if (rule, display) in self.hits:
            self._note_place((rule, display), loc)
        elif len(self.hits) < self.hit_cap:
            self.hits[(rule, display)] = f"{loc}: {rule} {display}"

    def _note_opaque(self, head: bytes, location: str) -> None:
        """문자열이 구분자 없이 이어지거나 압축되어 규칙을 적용할 수 없는 형식과 이진 키 파일을 기록한다."""
        self._note_key_file(head, location)
        if head.startswith(code_scope.HERMES_MAGIC):
            self.opaque.append(f"{location} (Hermes 바이트코드)")
        elif head.startswith(IL2CPP_MAGIC):
            self.opaque.append(f"{location} (IL2CPP 문자열 표)")
        elif re.search(r"(?:assemblies\.blob|libassemblies\.[\w\-]+\.blob\.so|assemblies/[^/]+\.dll)$", location):
            self.opaque.append(f"{location} (.NET 어셈블리)")

    def _note_large(self, location: str, size: int) -> None:
        self.skipped_large += 1
        if os.path.splitext(location)[1].lower() not in MEDIA_EXTS:
            self.oversize.append(f"{location} ({code_scope.human_size(size)})")

    def _note_container(self, name: str, location: str) -> None:
        if os.path.splitext(name)[1].lower() in KEY_CONTAINER_EXTS:
            self.containers.append(location)

    def note_macho(self, data: Any, location: str, siblings: frozenset[str] = frozenset(), folder: str = "") -> None:
        """FairPlay 암호화 실행 파일은 문자열이 암호화되어 있으므로 미탐지를 근거로 쓰지 않는다. 디버그 빌드의 실행 파일은 코드가 없는
        껍데기이므로 같은 폴더(siblings)에 <앱>.debug.dylib 이 없으면 앱 코드를 읽지 못한 것으로 기록한다."""
        from .ios_static import MachoError, debug_dylibs, parse_macho
        try:
            arches = parse_macho(data)
        except (MachoError, ValueError, struct.error, IndexError):
            return
        if any(a.encrypted for a in arches):
            self.opaque.append(f"{location} (FairPlay 암호화)")
        for dylib in debug_dylibs(arches):
            if (f"{folder}/{dylib}" if folder else dylib) not in siblings:
                self.errors.append(f"{location}: 실행 파일이 참조하는 {dylib} 없음 (디버그 빌드의 앱 코드)")

    def scan_binary_stream(self, fobj: BinaryIO, location: str) -> None:
        self.scan_lines(iter_binary_strings(fobj), location, numbered=False)

    def scan_file(self, path: str | Path, location: str, binary: bool | None = None) -> None:
        p = str(path)
        if binary is None:
            binary = _is_binary_path(p)
        try:
            with open(p, "rb") as f:
                if binary:
                    head = f.read(64)
                    self._note_opaque(head, location)
                    self.scan_binary_stream(_Prefixed(head, f), location)
                else:
                    self.scan_text_stream(f, location)
            self.scanned += 1
            self.locations.add(location)
            self._note_container(p, location)
        except OSError as e:
            self.errors.append(f"{location}: 읽기 실패 ({e.strerror or e})")

    def scan_dir(self, root: str | Path, max_files: int | None = None, extra_files: Iterable[str] = (),
                 library: Callable[[str], bool] = lambda rel: False, test_source: Callable[[str], bool] = code_scope.is_test_source) -> None:
        """source_dir 의 텍스트 파일(확장자 목록 + 확장자 없는 파일) 과 일부 바이너리(.so/.dex)·키 저장소 점검.
        스캔 대상 파일만 파일 수 상한에 계산하며, 상한 도달 시 truncated 를 표시한다. extra_files 는 더 읽을 파일(루트 기준),
        library 는 파일이 알려진 라이브러리의 코드인지, test_source 는 시험 소스인지 알려 주는 함수이다."""
        rootp = Path(root)
        self._is_test = test_source
        stats = WalkStats()
        kwargs: dict[str, Any] = {"max_files": max_files} if max_files else {}
        for p in iter_files(str(rootp), (), stats=stats, accept=_dir_scan_candidate, max_bytes=MAX_ENTRY_BYTES, **kwargs):
            if self._stop():
                break
            ext = os.path.splitext(p)[1].lower()
            binary = ext in BINARY_EXTS or ext in KEY_CONTAINER_EXTS or (ext in ("", *DER_EXTS) and _sniff_binary(p))
            rel = os.path.relpath(p, rootp).replace(os.sep, "/")
            self._library = library(rel)
            self._open_source(rel, lambda path=p: read_text_cached(path))
            self.scan_file(p, rel, binary)
        self._library = False
        if stats.truncated:
            self.truncated = True
        for rel in extra_files:
            if rel not in self.locations and not self._stop():
                self._open_source(rel, lambda path=str(rootp / rel): read_text_cached(path))
                self.scan_file(rootp / rel, rel, False)
        self._open_source("", lambda: None)
        self._is_test = code_scope.is_test_source
        for path, size in stats.oversize:
            self._note_large(os.path.relpath(path, rootp).replace(os.sep, "/"), size)

    def scan_arsc_bytes(self, data: bytes, location: str) -> None:
        """resources.arsc 바이트를 디코딩해 리소스 문자열을 스캔한다."""
        self.scan_lines(iter_arsc_strings(data), location, numbered=False)

    def _scan_zip_entry(self, zf: zipfile.ZipFile, info: zipfile.ZipInfo, location: str) -> None:
        if info.file_size > MAX_ENTRY_BYTES:
            self._note_large(location, info.file_size)
            return
        self._note_container(info.filename, location)
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):                    # 풀리는 양을 제한할 수 없다 (sca.read_zip_entry)
            self.errors.append(f"{location}: 엔트리 읽기 실패 (지원하지 않는 압축 방식 {info.compress_type})")
            return
        binary = not _is_text_name(info.filename)
        try:
            with zf.open(info) as f:
                if info.filename == ARSC_NAME:
                    self.scan_arsc_bytes(_read_rest(f), location)
                elif binary:
                    head = f.read(64)
                    self._note_opaque(head, location)
                    self.scan_binary_stream(_Prefixed(head, f), location)
                else:
                    self.scan_text_stream(f, location)
            self.scanned += 1
            self.locations.add(location)
            self.dex += info.filename.endswith(".dex")
        except (zipfile.BadZipFile, RuntimeError, OSError, EOFError, zlib.error, NotImplementedError) as e:
            self.errors.append(f"{location}: 엔트리 읽기 실패 ({e})")

    def scan_apk(self, path: str | Path, library: Callable[[str], bool] = lambda rel: False) -> None:
        name = os.path.basename(str(path))
        try:
            zf = zipfile.ZipFile(path)
        except (zipfile.BadZipFile, OSError) as e:
            self.errors.append(f"{name}: 압축 파일 열기 실패 ({e})")
            return
        with zf:
            for info in zf.infolist():
                if self._stop():
                    return
                if info.is_dir() or not apk_entry_selected(info.filename):
                    continue
                self._library = library(info.filename)
                self._scan_zip_entry(zf, info, f"{name}!{info.filename}")
        self._library = False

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
                exe = _bundle_executable(lambda n=prefix + "Info.plist": _entry_bytes(zf, zf.getinfo(n)), prefix[len("Payload/"):-5])
                names = frozenset(zf.namelist())
                if prefix + exe not in names:
                    self.errors.append(f"{name}!{prefix}{exe}: 실행 파일 없음")
                for info in zf.infolist():
                    if self._stop():
                        return
                    if info.is_dir() or not info.filename.startswith(prefix):
                        continue
                    rel = info.filename[len(prefix):]
                    if ipa_entry_selected(rel, exe):
                        self._scan_zip_entry(zf, info, f"{name}!{info.filename}")
                        if _is_app_binary(rel, exe) and (data := _entry_bytes(zf, info)):                    # 읽기 실패는 _scan_zip_entry 가 errors 에 기록
                            self.note_macho(data, f"{name}!{info.filename}", siblings=names, folder=info.filename.rsplit("/", 1)[0])

    def scan_app_dir(self, app_dir: str | Path) -> None:
        app = resolve_app_bundle(app_dir)
        exe = _bundle_executable(lambda: (app / "Info.plist").read_bytes(), app.stem)
        if not (app / exe).is_file():
            self.errors.append(f"{app.name}/{exe}: 실행 파일 없음")
        for dirpath, dirnames, filenames in os.walk(app):
            dirnames.sort()
            for fn in sorted(filenames):
                if self._stop():
                    return
                p = os.path.join(dirpath, fn)
                rel = os.path.relpath(p, app).replace(os.sep, "/")
                if not ipa_entry_selected(rel, exe):
                    continue
                try:
                    if (size := os.path.getsize(p)) > MAX_ENTRY_BYTES:
                        self._note_large(f"{app.name}/{rel}", size)
                        continue
                except OSError as e:
                    self.errors.append(f"{app.name}/{rel}: 읽기 실패 ({e.strerror or e})")
                    continue
                self.scan_file(p, f"{app.name}/{rel}", not _is_text_name(fn))
                if _is_app_binary(rel, exe):
                    try:
                        self.note_macho(Path(p).read_bytes(), f"{app.name}/{rel}", siblings=frozenset(filenames), folder="")
                    except OSError:
                        pass                               # 읽기 실패는 scan_file 이 errors 에 기록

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
    """source_dir 스캔 대상 판정: 텍스트 확장자, 바이너리(.so/.dex 등) 확장자, 키 저장소, .env 계열, 확장자 없는 파일."""
    ext = os.path.splitext(filename)[1].lower()
    return ext in TEXT_EXTS or ext in BINARY_EXTS or ext in KEY_CONTAINER_EXTS or ext in DER_EXTS or ext == "" or filename.startswith(".env")


def _is_text_name(name: str) -> bool:
    """압축 엔트리·번들 파일을 줄 단위 텍스트로 읽을지 (.env, .env.production 처럼 확장자가 없는 설정 파일 포함)."""
    base = name.rsplit("/", 1)[-1]
    return os.path.splitext(base)[1].lower() in ARCHIVE_TEXT_EXTS or base.startswith(".env")


def _entry_bytes(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    """상한 이하 엔트리의 내용. 상한을 넘거나 읽을 수 없으면 빈 값."""
    return (read_zip_entry(zf, info) or b"") if info.file_size <= MAX_ENTRY_BYTES else b""


def _read_rest(fobj: BinaryIO) -> bytes:
    """스트림의 나머지. 압축 엔트리의 read() 는 적힌 크기와 무관하게 모두 풀므로 정해진 단위로 나눠 읽는다."""
    return b"".join(iter(lambda: fobj.read(CHUNK_BYTES), b""))


class _Prefixed(io.RawIOBase):
    """앞부분을 미리 읽은 스트림을 처음부터 다시 읽게 하는 래퍼 (압축 엔트리는 되감기 비용이 크다)."""

    def __init__(self, head: bytes, rest: BinaryIO):
        self._head, self._rest = head, rest

    def read(self, size: int = -1) -> bytes:
        head, self._head = self._head, b""
        return head + self._rest.read(size)

    def __iter__(self) -> Iterator[bytes]:
        head, self._head = self._head, b""
        if not head:
            yield from self._rest
            return
        if not head.endswith(b"\n"):
            head += self._rest.readline()
        yield from head.splitlines(keepends=True) if b"\n" in head else [head]
        yield from self._rest


def _plist_lines(raw: bytes) -> Iterator[str]:
    """plist(바이너리·XML) 를 '"키" = "값"' 줄로 풀어 키 이름 기반 규칙이 동작하게 한다. 해석 실패 시 인쇄 가능 문자열."""
    try:
        root = plistlib.loads(raw)
    except Exception:
        if raw.startswith(b"bplist00"):
            yield from iter_binary_strings(io.BytesIO(raw))
        return
    stack: list[tuple[str, Any]] = [("", root)]
    while stack:
        key, v = stack.pop()
        if isinstance(v, dict):
            stack.extend((str(k), x) for k, x in v.items())
        elif isinstance(v, (list, tuple)):
            stack.extend((key, x) for x in v)
        elif isinstance(v, str) and v:
            yield f'"{key}" = "{v}"' if '"' not in v and "\n" not in v else v
        elif isinstance(v, (bytes, bytearray)) and v:
            yield from iter_binary_strings(io.BytesIO(bytes(v)))


# --- smali DB 키 추적 ------------------------------------------------------

_SMALI_CONST = re.compile(r'^\s*const-string(?:/jumbo)?\s+([vp]\d+),\s*"((?:[^"\\]|\\.)*)"')
_SMALI_INVOKE = re.compile(r"^\s*invoke-[\w/\-]+\s+\{([^}]*)\},\s*(\S+)")
_SMALI_MOVE = re.compile(r"^\s*move-object(?:/\w+)?\s+([vp]\d+),\s*([vp]\d+)")
_SMALI_RESULT = re.compile(r"^\s*move-result-object\s+([vp]\d+)")
_SMALI_DEST = re.compile(r"^\s*(?!(?:invoke|iput|sput|aput|if-|return|throw|monitor|check-cast|packed-switch|sparse-switch|fill-array))"
                         r"[\w/\-]+\s+([vp]\d+)\b")
_SMALI_CONVERT = re.compile(r"Ljava/lang/String;->(?:getBytes|toCharArray)\(|SQLiteDatabase;->getBytes\(")
_SMALI_KEY_API = re.compile(
    r"^(?:Lnet/(?:sqlcipher|zetetic)/\S*;->open(?:OrCreate)?Database\((?:Ljava/io/File;|Ljava/lang/String;)(?:Ljava/lang/String;|\[[BC])|"
    r"\S+;->get(?:Writable|Readable)Database\((?:Ljava/lang/String;|\[[BC])|"
    r"\S*(?:SupportFactory|SupportOpenHelperFactory);-><init>\(\[B|Lio/realm/RealmConfiguration\$Builder;->encryptionKey\(\[B)")


def _smali_registers(text: str) -> list[str]:
    m = re.fullmatch(r"\s*([vp])(\d+)\s*\.\.\s*[vp](\d+)\s*", text)
    if m:
        return [f"{m.group(1)}{i}" for i in range(int(m.group(2)), min(int(m.group(3)), int(m.group(2)) + 255) + 1)]
    return [r.strip() for r in text.split(",") if r.strip()]


def smali_db_keys(lines: Iterable[str]) -> Iterator[tuple[int, str]]:
    """smali 에서 const-string 리터럴이 SQLCipher·Realm 키 인자로 그대로 전달되는 호출을 찾는다. 반환: (줄 번호, 리터럴).

    메서드 안에서 레지스터를 순서대로 따라가며 getBytes/toCharArray 변환만 리터럴로 이어 본다 (분기는 고려하지 않음).
    키 인자는 모두 두 번째 레지스터이다 (인스턴스 메서드는 this 다음, 정적 openOrCreateDatabase 는 경로 다음).
    """
    regs: dict[str, str] = {}
    pending: str | None = None
    for n, line in enumerate(lines, 1):
        s = line.strip()
        if not s or s.startswith("."):
            if s.startswith((".method", ".end method")):
                regs, pending = {}, None
            continue
        if m := _SMALI_CONST.match(line):
            regs[m.group(1)] = m.group(2)
        elif m := _SMALI_INVOKE.match(line):
            args, call = _smali_registers(m.group(1)), m.group(2)
            pending = next((regs[a] for a in args if a in regs), None) if _SMALI_CONVERT.search(call) else None
            if _SMALI_KEY_API.match(call) and len(args) > 1 and regs.get(args[1]):
                yield n, regs[args[1]]
        elif m := _SMALI_RESULT.match(line):
            regs.pop(m.group(1), None)
            if pending:
                regs[m.group(1)] = pending
            pending = None
        elif m := _SMALI_MOVE.match(line):
            if m.group(2) in regs:
                regs[m.group(1)] = regs[m.group(2)]
            else:
                regs.pop(m.group(1), None)
        elif m := _SMALI_DEST.match(line):
            regs.pop(m.group(1), None)


# --- 키·비밀번호 API 에 넘긴 변수의 지정값 -----------------------------------------

_SOURCE_EXTS = (".java", ".kt", ".kts", ".swift", ".m", ".mm", ".js", ".jsx", ".ts", ".tsx", ".dart", ".cs", ".c", ".cc", ".cpp", ".h", ".hpp")
# 따옴표 없는 오른쪽 값이 식인 파일
_CODE_EXTS = _SOURCE_EXTS + (".smali", ".gradle", ".mjs", ".cjs", ".vue", ".bundle", ".jsbundle", ".py", ".rb", ".go", ".rs", ".php", ".pl", ".lua")
_KEY_IDENT = (r"(?:(?:this|self|[A-Z]\w*)\s*\.\s*)?([A-Za-z_]\w*)\b(?!\s*\()"
              r"(?!\s*\??\.\s*(?!(?:toCharArray|getBytes|toByteArray|encodeToByteArray|utf8|data)\b))")
_KEY_BYTES = r"(?:(?:[\w.]+\.)?getBytes\s*\(\s*)?"
_KEY_CALLS: tuple[tuple[str, re.Pattern[str]], ...] = tuple((_DB_KEY, re.compile(rx + _KEY_IDENT)) for rx in (
    r"\b(?:openOrCreateDatabase|SQLiteDatabase\s*\.\s*openDatabase)\s*\(" + _ARG + r",\s*",
    r"\bget(?:Writable|Readable)Database\s*\(\s*",
    r"\b(?:SupportFactory|SupportOpenHelperFactory)\s*\(\s*" + _KEY_BYTES,
    r"\bSQLiteDatabase\s*\.\s*getBytes\s*\(\s*",
    r"\bsqlite3_(?:re)?key\s*\(" + _DB_ARG + r",\s*(?:\[\s*)?",
    r"\bsqlite3_(?:re)?key_v2\s*\(" + _DB_ARG + "," + _DB_ARG + r",\s*(?:\[\s*)?",
    r"\b(?:setKey|rekey):\s*",
    r"\busePassphrase\s*\(\s*",
    r"\bencryptionKey\s*[(:=]\s*" + _KEY_BYTES,
    r"(?i:\bPRAGMA\s+(?:re)?key\s*=\s*)\\?[\"'](?:[\"']?\s*\+\s*|\$\{?|\\\()",
)) + (
    (_CRYPTO_KEY, re.compile(r"\bSecretKeySpec\s*\(\s*" + _KEY_CONVERT + _KEY_IDENT)),
    (_STORE_PASSWORD, re.compile(_STORE_CALL + _KEY_IDENT + r"(?=\s*\.\s*toCharArray\b)")),
)
_KEY_CALL_HINT = re.compile(r"SecretKeySpec|toCharArray|Database\s*\(|SupportFactory|SupportOpenHelper|sqlite3_|encryptionKey|usePassphrase|(?:setKey|rekey):|(?i:PRAGMA\s)")
_METHOD_WORD = re.compile(r"\b(?:fun|func|function)\b[^=\"']*\(|^(?:init|constructor)\b|^[-+]\s*\(")
_METHOD_HEAD = re.compile(r"(?:[\w<>\[\],.?@]+\s+)*(\w+)\s*\([^(){}]*\)\s*(?:throws\s[\w.,\s]+)?\{?")
_CONTROL = re.compile(r"[})\s]*(?:if|for|while|switch|catch|else|try|do|when|guard|synchronized|return|using|lock|new)\b")
_FIELD_HEAD = re.compile(r"^\s*(?:static|const|private|public|protected|internal|fileprivate|lateinit|companion)\b|\bconst\s+val\b|\bstatic\s+final\b")
_DECLARED = re.compile(r"^(?: {0,4}|\t)(?:final\s+|export\s+)?(?:val|var|let|const|NSString|String|char|byte)\b")
# 지정문의 오른쪽 전체가 리터럴 하나인 경우 (바이트·문자 배열 변환은 허용)
_WHOLE_LITERAL = re.compile(r"@?" + _LIT + r"\s*(?:\.\s*(?:toCharArray|getBytes|toByteArray|encodeToByteArray)\s*\([^()]*\)\s*)?(?:[;,)}]|//|$)")
_LONG_ROW = 2000                                           # 이보다 긴 줄(축약된 스크립트)은 변수 추적 대상이 아니다


def _is_method_head(rows: list[str], index: int) -> bool:
    """메서드·함수·생성자 선언 줄인지 (Java·Kotlin·Swift·Objective-C·JS 의 흔한 형태)."""
    row = rows[index].strip()
    if "(" not in row or len(row) > _LONG_ROW or _CONTROL.match(row):
        return False
    if _METHOD_WORD.search(row):
        return True
    if not (row.endswith("{") or (index + 1 < len(rows) and rows[index + 1].strip() == "{")):
        return False
    m = _METHOD_HEAD.fullmatch(row)
    return bool(m) and (m.start(1) > 0 or m.group(1)[0].isupper())


_ASSIGNMENT = re.compile(r"(?<![\w.])(?=(?:this\.|self\.)?([A-Za-z_]\w*)\s*(?::\s*[\w.<>?]+\s*)?=(?!=)\s*(\S.*))")
_KOTLIN_PROPERTY = re.compile(r"\b(?:val|var)\s+(?=([A-Za-z_]\w*)\s*:[^=]*(?:[,)]|$))")     # 생성자 속성: 값은 만드는 쪽에서 온다
_PARAMETER = re.compile(r"\b([A-Za-z_]\w*)\s*(?=[,:=]|$)")


class _Assignments:
    """소스 파일 하나의 색인: 메서드 선언 줄, 변수별 지정 줄. 호출이 많은 파일도 줄 수에 비례하는 시간에 추적하기 위해 한 번만 만든다."""

    def __init__(self, rows: list[str], names: set[str]):
        self.rows = rows
        self.heads = [i for i in range(len(rows)) if _is_method_head(rows, i)]
        self.by_name: dict[str, list[tuple[int, str | None, bool]]] = {}       # 변수 → (줄, 리터럴 또는 None, 필드·상수 선언 여부)
        self.injected: set[str] = set()
        self._params: dict[int, set[str]] = {}
        for i, full in enumerate(rows):
            row = full[:_LONG_ROW]
            if "=" in row:
                found: dict[str, str] = {}
                for m in _ASSIGNMENT.finditer(row):
                    if m.group(1) in names:
                        found.setdefault(m.group(1), m.group(2))
                field = bool(found) and bool(_FIELD_HEAD.search(row) or _DECLARED.search(row))
                for name, value in found.items():
                    literal = _WHOLE_LITERAL.match(value)
                    self.by_name.setdefault(name, []).append((i, literal.group(1) if literal else None, field))
            self.injected.update(names.intersection(_KOTLIN_PROPERTY.findall(row)))

    def head(self, call: int) -> int:
        """호출을 포함한 메서드의 선언 줄 (없으면 -1)."""
        at = bisect.bisect_right(self.heads, call)
        return self.heads[at - 1] if at else -1

    def params(self, head: int) -> set[str]:
        if head not in self._params:
            found = re.search(r"\(([^()]*)\)", self.rows[head]) if head >= 0 else None
            self._params[head] = set(_PARAMETER.findall(found.group(1))) if found else set()
        return self._params[head]


def assigned_keys(rows: list[str]) -> Iterator[tuple[int, str, bool, str]]:
    """키·비밀번호 API 에 넘긴 단순 변수를 같은 파일의 지정문에서 찾는다. 반환: (지정 줄 번호, 리터럴, 확정 여부, 규칙 이름).

    같은 메서드 안의 호출 이전 지정이 우선이고, 없으면 필드·상수를 본다. 리터럴이 아닌 지정이 함께 있으면 확정하지 않는다.
    메서드 매개변수는 호출하는 쪽의 값이므로 대상이 아니다.
    """
    calls = [(n, m.group(1), rule) for n, row in enumerate(rows) if len(row) <= _LONG_ROW and _KEY_CALL_HINT.search(row)
             for rule, rx in _KEY_CALLS for m in rx.finditer(row)]
    if not calls:
        return
    index = _Assignments(rows, {name for _, name, _ in calls})
    progress: dict[tuple[int, str], list[int]] = {}               # (메서드, 변수) → [다음에 볼 지정, 본 지정 수, 그중 리터럴 수]
    fields: set[str] = set()                                      # 필드·상수를 이미 확인한 변수
    done: set[tuple[int, str]] = set()
    for call, name, rule in calls:
        head = index.head(call)
        if name in index.params(head):
            continue
        assigned = index.by_name.get(name, [])
        state = progress.setdefault((head, name), [bisect.bisect_right(assigned, head, key=lambda a: a[0]), 0, 0])
        fresh: list[tuple[int, str]] = []
        while state[0] < len(assigned) and assigned[state[0]][0] <= call:
            row, literal, _ = assigned[state[0]]
            state[0] += 1
            state[1] += 1
            if literal is not None:
                state[2] += 1
                fresh.append((row, literal))
        certain = state[1] == state[2]
        if not state[1]:
            if name in fields:
                continue
            fields.add(name)
            declared = [(row, literal) for row, literal, field in assigned if field]
            fresh = [(row, literal) for row, literal in declared if literal is not None]
            certain = len(fresh) == len(declared)
        for row, value in fresh:
            if (row, value) not in done and _api_literal(value):
                done.add((row, value))
                yield row + 1, value, certain and name not in index.injected, rule


# --- 이진 키 파일 구조 --------------------------------------------------------

_KEY_OIDS = {"2a864886f70d010101": "RSA", "2a864886f70d01010a": "RSA-PSS", "2a8648ce3d0201": "EC", "2b6570": "Ed25519", "2b6571": "Ed448",
             "2b656e": "X25519", "2b656f": "X448", "2a8648ce380401": "DSA", "2a864886f70d010301": "DH"}


def _der_item(data: bytes, pos: int) -> tuple[int, int, int]:
    """DER 항목의 (태그, 내용 시작, 내용 길이). 부정 길이(BER)는 -1. 앞부분만 읽은 자료이므로 내용이 끝까지 있는지는 보지 않는다."""
    tag, size = data[pos], data[pos + 1]
    if size < 0x80:
        return tag, pos + 2, size
    if size == 0x80:
        return tag, pos + 2, -1
    count = size & 0x7F
    if count > 4 or pos + 2 + count > len(data):
        raise ValueError("길이 형식 오류")
    return tag, pos + 2 + count, int.from_bytes(data[pos + 2:pos + 2 + count], "big")


def classify_der(head: bytes) -> tuple[str, str]:
    """파일 앞부분(64바이트)의 구조로 키 형식을 구분한다. 반환: (private | encrypted | public | '', 표시 이름)."""
    if head.startswith((b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce")):
        return "encrypted", "Java 키 저장소"
    try:
        tag, pos, size = _der_item(head, 0)
        if tag != 0x30 or (0 <= size < 16):
            return "", ""
        tag, start, size = _der_item(head, pos)
        if tag == 0x06:                                                          # ContentInfo (PKCS#7 인증서 묶음)
            return ("public", "PKCS#7") if head[start:start + 8] == bytes.fromhex("2a864886f70d0107") else ("", "")
        if tag == 0x02 and size == 1:                                            # 버전 번호로 시작하는 키
            version, after = head[start], start + size
            tag, start, size = _der_item(head, after)
            if version in (0, 1) and tag == 0x30:
                oid_tag, oid, length = _der_item(head, start)
                if oid_tag == 0x06:
                    return "private", f"PKCS#8 {_KEY_OIDS.get(head[oid:oid + length].hex(), '기타')} 개인키"
            if version == 0 and tag == 0x02 and size >= 32:
                return "private", "PKCS#1 RSA 개인키"
            if version == 1 and tag == 0x04 and 16 <= size <= 72:
                return "private", "SEC1 EC 개인키"
            if version == 3 and tag == 0x30:
                return "encrypted", "PKCS#12 키 저장소"
            return "", ""
        if tag == 0x02 and size >= 32:
            return "public", "PKCS#1 공개키"
        if tag != 0x30:
            return "", ""
        inner, start, size = _der_item(head, start)
        if inner == 0x06:
            oid = head[start:start + size].hex()
            if oid.startswith(("2a864886f70d0105", "2a864886f70d010c01")):
                return "encrypted", "암호화된 PKCS#8 개인키"
            return ("public", "공개키") if oid in _KEY_OIDS else ("", "")
        return ("public", "인증서") if inner in (0xA0, 0x02) else ("", "")
    except (IndexError, ValueError):
        return "", ""


def _is_binary_head(head: bytes) -> bool:
    if b"\x00" in head:
        return True
    try:
        head.decode("utf-8")
    except UnicodeDecodeError as e:
        return e.start < len(head) - 3                                           # 끝의 잘린 다바이트 글자는 제외
    return False


def _is_binary_path(path: str) -> bool:
    ext = os.path.splitext(path)[1].lower()
    if ext in TEXT_EXTS:
        return False
    if ext in BINARY_EXTS:
        return True
    return _sniff_binary(path)


def apk_entry_selected(name: str) -> bool:
    """APK 엔트리 중 스캔 대상: classes*.dex, resources.arsc(컴파일된 문자열 리소스), assets/**, res/raw/**, lib/**/*.so,
    위치와 무관한 텍스트 파일(.env/.json/.js/.pem/.yaml 등)과 키 저장소. META-INF 는 *.properties 등 기존 형식만 본다."""
    if name == ARSC_NAME:
        return True
    if "/" not in name and name.startswith("classes") and name.endswith(".dex"):
        return True
    if name.startswith(("assets/", "res/raw/")):
        return True
    if name.startswith("lib/") and name.endswith(".so"):
        return True
    if name.startswith("META-INF/"):
        return name.endswith((".json", ".xml", ".properties", ".js", ".key", ".pem")) or _is_key_container(name)
    return _is_text_name(name) or _is_key_container(name) or name.startswith("assemblies/")


def _is_key_container(name: str) -> bool:
    return os.path.splitext(name)[1].lower() in KEY_CONTAINER_EXTS | DER_EXTS


def ipa_entry_selected(rel: str, executable: str) -> bool:
    """.app 상대 경로 중 스캔 대상: 실행 파일, 텍스트 파일(.plist/.json/.js/.jsbundle/.env/.pem/.strings 등), 키 저장소·DER 키,
    확장자 없는 파일, dylib(앱 루트의 <앱>.debug.dylib 포함), 프레임워크 데이터(global-metadata.dat, .dll). 서명·프로비저닝 파일은 제외한다."""
    if rel == executable:
        return True
    base = rel.rsplit("/", 1)[-1]
    if "_CodeSignature/" in f"/{rel}" or base in ("PkgInfo", "embedded.mobileprovision"):
        return False
    if _is_text_name(rel) or _is_key_container(rel) or base.endswith(("global-metadata.dat", ".dll")):
        return True
    return os.path.splitext(base)[1].lower() in ("", ".dylib") and not base.startswith(".")


def _is_app_binary(rel: str, executable: str) -> bool:
    """앱 코드가 든 실행 파일: 메인 실행 파일, 확장 실행 파일, 디버그 빌드의 <앱>.debug.dylib."""
    base = rel.rsplit("/", 1)[-1]
    return rel == executable or base.endswith(".debug.dylib") or (rel.startswith("PlugIns/") and "." not in base)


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
    sc._open_source(location, lambda: "\n".join(text.splitlines()))
    sc.scan_code(text.splitlines(), location)
    return sc.evidence


# --- 플러그인 -------------------------------------------------------------

_RESOURCE_ROOT = re.compile(r"^(?:(?!assets/)[^/]+/){0,8}?(?:unknown|resources)/")       # jadx·apktool 이 APK 루트의 파일을 두는 폴더


def _in_library(rel: str, tree: "code_scope.CodeScope | None", target: Any) -> bool:
    """알려진 라이브러리의 코드이거나, 라이브러리가 자기 패키지 경로에 넣어 둔 파일인지 (unknown/org/bouncycastle/…/key.pem, APK 의 같은 엔트리)."""
    if tree is not None and tree.origin(rel) == "library":
        return True
    return code_scope.package_origin(_RESOURCE_ROOT.sub("", rel), code_scope.app_prefixes(target.package)) == "library"


@register("secrets.scan", "소스·APK·IPA 내 하드코딩 시크릿(API 키·자격증명·개인키·토큰) 패턴 및 고엔트로피 리터럴 스캔",
          ("android", "ios"))
@searched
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

    scanner = SecretScanner(min_entropy=min_entropy, extra_rules=extra, log=ctx.log, cancelled=ctx.cancelled)
    inputs: list[str] = []
    tree: code_scope.CodeScope | None = None
    if root and Path(root).is_dir():
        tree = code_scope.assess(t, root)
        scanner.scan_dir(root, max_files=int(params["max_files"]) if params.get("max_files") else None,
                         extra_files=tree.hidden_app_files(tuple(TEXT_EXTS), (), ()), library=lambda rel: _in_library(rel, tree, t),
                         test_source=tree.is_test_source)
        inputs.append(f"source_dir {root}")
    if include_archives:
        if t.apk and Path(t.apk).is_file():
            scanner.scan_apk(t.apk, library=lambda rel: _in_library(rel, None, t))
            scanner.settle_library_keys()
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
        "counts": dict(sorted(scanner.counts.items(), key=lambda kv: -kv[1])), "unique_counts": scanner.unique_counts(),
        "unique": len(scanner.hits), "credentials": scanner.credential_hits, "public_config": public,
        "total": scanner.total, "scanned": scanner.scanned, "truncated": scanner.truncated, "stopped": scanner.stopped,
        "skipped_large": scanner.skipped_large, "inputs": inputs, "errors": scanner.errors[:20],
        "oversize": scanner.oversize[:20], "containers": scanner.containers[:20], "opaque": scanner.opaque[:20],
        "candidates": len(scanner.suspects),
    }
    scope = f"대상 {scanner.scanned}개 파일·엔트리 ({', '.join(inputs)})"
    if scanner.truncated:
        scope += ", 파일 수 상한 도달로 source_dir 일부만 점검"
    if scanner.stopped:
        scope += ", 시간 초과·종료 요청으로 중단"
    if scanner.skipped_large:
        scope += f", {MAX_ENTRY_BYTES // (1024 * 1024)} MB 초과 {scanner.skipped_large}건 제외"
    if scanner.errors:
        scope += f", 읽기 실패 {len(scanner.errors)}건"
    ctx.log(f"secrets.scan: {scope}, 고유 탐지 {len(scanner.hits)}건 (공개용 값 {public}건)", "info")

    if scanner.scanned == 0 and scanner.errors:
        return errored("스캔 가능한 입력 없음 (압축 파일 열기 실패) → 입력 경로·파일 형식 확인", scanner.errors[:10], **data)
    partial = (" (시간 초과·종료 요청으로 일부만 점검)" if scanner.stopped else
               " (파일 수 상한 초과로 일부만 점검)" if scanner.truncated else "")
    if scanner.hits:
        top = ", ".join(f"{k} {v}건" for k, v in data["unique_counts"].items())     # 규칙별 고유 값 수. 합은 고유 탐지 건수와 같다
        evidence = scanner.report()[:max_hits]
        if len(scanner.hits) > max_hits:
            evidence.append(f"(고유 탐지 {len(scanner.hits)}건 중 {max_hits}건 표시)")
        if scanner.credential_hits == 0:
            rules = {rule for rule, _ in scanner.public_keys}
            kinds = {PUBLIC_KINDS[rule] for rule in rules}
            todo = [f"키 사용 제한({'번들 ID' if t.platform == 'ios' else '패키지 이름, 서명'}, 허용 API)"] \
                if any(PUBLIC_KINDS[rule] == PUBLIC_KEY for rule in rules - {ANON_KEY}) else []
            todo += ["익명 역할(anon)의 데이터 접근 규칙"] if ANON_KEY in rules else []
            todo += ["Realtime Database 보안 규칙"] if REALTIME_DB in rules else []
            todo += ["클라우드 저장소 접근 규칙"] if CLOUD_STORE in rules else []
            if PUBLIC_KEY in kinds:
                evidence.append(f"{PUBLIC_KEY}: 앱에 넣어 배포하는 키로 노출 자체는 약점이 아님, 사용 제한이 없으면 추출한 키로 제3자가 API 호출 가능")
            if PUBLIC_CONFIG in kinds:
                evidence.append(f"{PUBLIC_CONFIG}: 주소 노출 자체는 약점이 아님, 인증 없이 목록 조회나 읽기가 되면 취약 (요청은 고객과 합의한 뒤 수동으로 확인)")
            gaps = _scan_gaps(scanner, tree, t)
            return review(f"{scanner.public_label()} 탐지 ({top}){partial}{''.join(f', {reason}' for reason, _, _ in gaps)} → {' 및 '.join(todo)} 확인"
                          + (f", {gaps[0][1]}" if gaps else ""), evidence + ([scope] if partial else []) + [line for _, _, lines in gaps for line in lines], **data)
        if named := [s for s in scanner.suspects if s.endswith(LIBRARY_NOTE)]:
            evidence.append(f"취약 근거에서 제외 (라이브러리 코드의 이름 기준 일치 {len(named)}건): {named[0].removesuffix(LIBRARY_NOTE)}")
        for place in ("시험 소스", "주석", LIBRARY_KEY, PEM_HEAD):
            if rows := [s for s in scanner.suspects if s.endswith(f" ({place})")]:
                evidence.append(f"취약 근거에서 제외 ({place} {len(rows)}건): {rows[0].removesuffix(f' ({place})')}")
        if partial:
            evidence.append(scope)
        top += f"; {scanner.public_label()} 별도" if public else ""
        return failed(f"시크릿 패턴 고유 {scanner.credential_hits}건 탐지 ({top}){partial} → 하드코딩 자격증명 노출, "
                      f"키 폐기·회전 및 서버 측 이전 필요", evidence, **data)
    if scanner.stopped:
        return review(f"{scope} 에서 시크릿 패턴 미탐지 → 전체 점검 미완료, 점검 시간 제한(timeout) 조정 또는 범위 축소(root) 후 재점검",
                      [scope] + _listed("키 후보 문자열", scanner.suspects), **data)
    if scanner.truncated:
        return review(f"{scope} 에서 시크릿 패턴 미탐지 → 전체 점검 미완료, source_dir 범위 축소(root/max_files) 후 재점검",
                      [scope], **data)
    gaps = _scan_gaps(scanner, tree, t)
    if gaps:
        reasons = ", ".join(reason for reason, _, _ in gaps)
        return review(f"{scope} 에서 시크릿 패턴 미탐지, {reasons} → {gaps[0][1]}", [scope] + [line for _, _, lines in gaps for line in lines],
                      **data)
    if t.platform != "ios" and (tree is None or not tree.code_files):
        return supported(f"{scope} 에서 시크릿 패턴 미탐지 → 디컴파일 소스 없이 DEX·리소스 문자열만 확인, jadx/apktool 출력(source_dir)으로 재점검",
                         [scope], **data)
    limits = code_scope.support_limits(tree, tuple(TEXT_EXTS)) if tree is not None else []
    return supported(f"{scope} 에서 시크릿 패턴 미탐지 → 알려진 형식·이름의 리터럴 없음, 그 밖의 표기는 키·비밀번호 사용 코드에서 수동 확인",
                     [scope] + limits, **data)


def _listed(label: str, rows: list[str], limit: int = 5) -> list[str]:
    """증적 줄: 항목별 한 줄, limit 초과분은 개수만."""
    return [f"{label}: {r}" for r in rows[:limit]] + ([f"{label} {len(rows)}건 중 {limit}건 표시"] if len(rows) > limit else [])


def _scan_gaps(scanner: SecretScanner, tree: "code_scope.CodeScope | None", target: Any) -> list[tuple[str, str, list[str]]]:
    """미탐지를 양호로 쓸 수 없는 이유 목록: (관찰 사실, 조치, 증적 줄)."""
    out: list[tuple[str, str, list[str]]] = []
    if scanner.scanned == 0:
        out.append(("읽은 파일·엔트리 0개", "입력 경로·디컴파일 결과 확인 후 재점검", []))
    if scanner.containers:
        out.append((f"내용을 확인할 수 없는 키 저장소 {len(scanner.containers)}건", "개인키 포함 여부와 비밀번호 보관 위치 수동 확인",
                    _listed("키 저장소", scanner.containers)))
    heads = [s for s in scanner.suspects if s.endswith(f" ({PEM_HEAD})")]
    if others := len(scanner.suspects) - len(heads):
        out.append((f"키·비밀번호 자리의 문자열 {others}건의 값 여부 미판정", "해당 문자열이 실제 키·비밀번호로 쓰이는지 수동 확인",
                    _listed("키 후보 문자열", [s for s in scanner.suspects if not s.endswith(f" ({PEM_HEAD})")])))
    if heads:
        out.append((f"{PEM_HEAD} {len(heads)}건", "머리글이 키 해석 코드의 상수인지, 본문을 나누어 넣은 키인지 확인",
                    _listed(PEM_HEAD, [s.removesuffix(f" ({PEM_HEAD})") for s in heads])))
    if scanner.oversize:
        out.append((f"크기 상한 초과 미점검 {len(scanner.oversize)}건", "해당 파일의 문자열을 별도 추출하여 확인", _listed("크기 상한 초과 제외", scanner.oversize)))
    if scanner.errors:
        out.append((f"읽기 실패 {len(scanner.errors)}건", "파일 손상·암호화 여부 확인 후 재점검", _listed("읽기 실패", scanner.errors)))
    if scanner.opaque:
        out.append((f"문자열을 복원할 수 없는 형식 {len(scanner.opaque)}건", "전용 도구로 복원·복호화한 뒤 재점검", _listed("문자열 미복원", scanner.opaque)))
    if tree is not None and not tree.visible and (tree.code_files or not scanner.dex):
        out.append((f"앱 코드 미확보 ({tree.reasons[0]})", tree.action,
                    _listed("앱 코드 미확보", tree.reasons) + [f"패커 이름 관측(참고): {p}" for p in tree.packers]))
    names = (tree.frameworks if tree is not None else
             code_scope.detect_frameworks(code_scope.archive_names(target.ipa if target.platform == "ios" else target.apk)
                                          + code_scope.bundle_names(target.app_dir)))
    logic = {"React Native": r"\.(?:js)?bundle$", "Flutter": r"libapp\.so$|App\.framework/App$|\.dart$",
             "Unity": r"global-metadata\.dat$|\.cs$", ".NET": r"\.cs$|\.dll$|assemblies\.blob$|\.blob\.so$"}
    for fw, marks in names.items():
        rx = logic.get(fw)
        if rx and not any(re.search(rx, loc) for loc in scanner.locations) and not any(re.search(rx, o.rsplit(" (", 1)[0]) for o in scanner.oversize):
            out.append((f"{fw} 앱 로직 파일 미확보", "ABI·기능 분할 APK 를 포함한 전체 패키지로 재점검",
                        [f"프레임워크 표식: {fw} ({code_scope.shorten(marks, 2)})"]))
    return out
