"""Android 앱 저장소 점검 공용부: 파일 목록, 묶음 읽기, 형식 판별, 내용 판정.

adb.prefs_plaintext, adb.sqlite_scan, adb.file_permissions 가 함께 쓴다. 원칙은 두 가지이다.
- 읽지 못했거나 일부만 읽었거나 해석하지 못한 파일은 미판정으로 남기고 사유를 기록한다 (양호 판정의 근거로 쓰지 않음).
- 파일은 메모리와 임시 디렉터리에서만 다루고, 발견한 값은 증적과 플러그인 상태(ctx.state)에 원문으로 남긴다.
"""
from __future__ import annotations

import binascii
import csv
import ctypes
import hashlib
import html
import io
import json
import math
import os
import posixpath
import re
import secrets
import shutil
import sqlite3
import struct
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib
from bisect import bisect_left
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import date
from functools import lru_cache
from itertools import chain
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Sequence
from urllib.parse import unquote, unquote_plus, unquote_to_bytes

from .. import known
from ..models import single_line
from .adb import (_about_seal, _CARD_NOUNS, _CARD_RUN, _NAME_STRONG, _PASSWORD_NAMES, _SEALED_SAID, _SQL_NUMBERS, _SQL_SEALED, _SQL_ABOUT, _STATE_WORDS, _STRONG_PAIRS, ACCESS_ADB_ROOT, ACCESS_RUN_AS, ACCESS_SU_0, CARD, PHONE, PHONE_NOTE,
                  PHONE_RX, RESIDENT, SEALED_KO, SENSITIVE_PATTERNS, AdbError, _pb_fields, _RAW_UUID, _secret_noun, _signed, _varint, around, born, data_dir, datastore_items, external_dir, log_noun, name_tokens, number_kind, other_token, phone_kind,
                  read_failure_text, run_in_data_dir, seal_method, sealed_named, secret_literal, sensitive_name, shell_quote, short_noun, token_id)
from .base import CheckContext, errored, failed, passed, review, supported

MIB = 1024 * 1024
ANALYSER_VERSION = 23           # 판정 규칙이나 증적 문구가 바뀌면 올린다 (이전 판정 재사용 방지)
FILE_BYTES = 16 * MIB           # 파일당 읽기 상한 (params max_bytes)
RUN_BYTES = 64 * MIB            # 1회 실행 읽기 상한 (params max_total_bytes)
DB_FILE_BYTES = 64 * MIB        # SQLite 파일당 상한
DB_RUN_BYTES = 128 * MIB
PROBE_BYTES = 4096              # 형식 판별용 첫 읽기. 이보다 작은 파일은 한 번에 끝난다
BATCH_BYTES = 8 * MIB           # adb 호출 1회 전송량
BATCH_FILES = 150
SCRIPT_CHARS = 16_000           # adb 명령 1회 길이 (Windows 명령줄 상한 32,767자)
SETTLE_SECONDS = 120            # 수정 후 이 시간이 지난 파일만 판정을 재사용 (mmap 기록은 수정 시각 반영이 늦음)
SMALL_BYTES = 64 * 1024         # 이 크기까지는 형식 판별과 본문 읽기를 한 번에 한다
LARGE_BYTES = MIB               # 이보다 큰 파일은 작은 파일을 모두 판정한 뒤에 읽는다
FIRST_BYTES = MIB               # 첫 adb 호출의 전송량과 파일 수. 걸린 시간을 재어 다음 호출부터 늘리거나 줄인다
FIRST_FILES = 50
READ_SHARE = 0.8                # 실행 시간 가운데 읽기를 시작할 수 있는 구간 (나머지는 읽은 자료를 판정하는 시간)
SHOWN_NAMES = 6
LISTED_FILES = 200              # 결과 data 에 담는 파일 이름 상한 (전체 개수는 따로 기록)
FILE_FINDINGS = 20              # 파일당 증적 줄 상한 (건수는 전부 집계)
FOUND_LIMIT = 30                # 파일마다 종류별로 저장하는 발견 상한 (건수는 전부 집계)
RUN_FINDINGS = 2000             # 점검 1회에 수준별로 저장하는 발견 상한 (건수는 전부 집계)
REASONS = 5                     # 파일마다 적는 미판정 사유 상한
ROW_LIMIT = 50_000              # 테이블당 조회 행 상한
TABLE_LIMIT = 20_000            # DB 당 조회 테이블 상한
HOLD_CHARS = 8 * MIB            # 표의 값을 이만큼 모을 때마다 판정하고 비운다
PARSE_ITEMS = 2_000_000         # JSON·XML 구조 해석 상한 (쉼표·괄호 수). 넘으면 문자열만 검색
PB_FIELDS = 1_000_000           # protobuf 필드 수 상한 (안쪽 메시지까지 합산)
PB_DEPTH = 100                  # protobuf 의 안쪽 메시지 단계 상한 (protobuf 라이브러리의 기본 상한과 같음)
SHOWN_CHARS = 300               # 증적에 적는 값 하나의 길이 상한
VALUE_CHARS = 4096              # 이름과 구분자 뒤에서 첫 값을 찾는 범위
INFLATE_LIMIT = 32 * MIB        # 기기 파일 하나의 압축 해제 상한 (안쪽 압축 파일까지 합산)
ENTROPY_LIMIT = 7.2             # 바이트 엔트로피가 이 값 이상이면 암호화·압축 추정
PEEL_STEPS = 3                  # 값 하나에서 이어서 푸는 인코딩 단계 (base64 안의 gzip 안의 …)
PEEL_BYTES = 16 * MIB           # 파일 하나에서 인코딩을 푸는 분량
OPAQUE_CHARS = 16               # 세션·쿠키처럼 흔한 이름의 값을 비밀값으로 보는 최소 길이
# 사용한 앱으로 보는 저장 항목 수. 설치한 뒤 한 번 열기만 해도 실행 여부, 설치 시각, 판 번호, 언어, 테마, 안내 표시 여부 등 열 개 안팎의 항목이 생기므로
# 그 두 배보다 적고 로그인 흔적도 없으면 미발견을 양호의 근거로 쓰지 않는다. 서로 다른 이름만 세며 JSON 안쪽 항목은 바깥 항목 하나로 센다
USED_ENTRIES = 20

JUDGED, EXCLUDED, ENCRYPTED, UNREAD, SQLITE, EMPTY = "judged", "excluded", "encrypted", "unread", "sqlite", "empty"
TALLY_LIMIT = 20_000            # 구분 기호 없는 번호를 모으는 이름의 수 상한
LOCKED_DB = "SQLite 헤더 없는 DB 파일"      # DB 자리에 있는 고엔트로피 파일 (SQLCipher 등)

SQLITE_MAGIC = b"SQLite format 3\x00"
WAL_MAGIC = (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83")
JOURNAL_MAGIC = b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7"
DB_SUFFIXES = (".db", ".sqlite", ".sqlite3", ".db3", ".sqlitedb")
SIDE_SUFFIXES = ("-wal", "-journal", "-shm")

# =============================================================================
# 기기 스크립트 (POSIX sh, toybox. 이름 r 은 mksh 의 기본 별칭이므로 쓰지 않는다)
# =============================================================================

CALLS_MARK = ": XG-CALLS; "      # 함수 정의와 호출의 경계 (셸에는 아무 일도 하지 않는 명령)
# 목록: 디렉터리 권한은 1단계까지, 파일은 전체 하위. 오류 문구(2>&1)를 남겨 읽지 못한 디렉터리를 미판정으로 집계한다.
# 줄마다 실행할 때 만든 임의 표식($k)을 붙인다: 이름에 줄바꿈이 있는 파일이 목록의 다른 줄을 흉내 내지 못한다.
# stat -c 를 지원하지 않는 기기는 ls -laR 로 대체한다. find 는 심볼릭 링크를 따라가지 않는다.
LIST_PRELUDE = (
    'xgl(){ echo "$k-ROOT $1"; if [ $xs = 0 ]; then '
    'find "$1" -maxdepth 1 -type d -exec stat -c "$k-D|%A|%n" {} + 2>&1; '
    'find "$1" -type f -exec stat -c "$k-F|%s|%Y|%y|%A|%n" {} + 2>&1; '
    'else ls -laR "$1" 2>&1; fi; }; ')
# 앱 데이터 디렉터리로 이동하지 못한 채(cd 실패) 파일 시스템 전체를 훑지 않게 막는다
CWD_GUARD = 'case "$PWD" in /data/*) ;; *) echo "XG-CWD $PWD"; exit 1;; esac; '
# 읽기: 파일마다 표식 줄로 감싸 한 스트림으로 내보낸다. head -c 를 모르는 구형 toolbox 는 dd 로 읽고 PC 에서 잘라낸다.
READ_PRELUDE = (
    'if [ "$(echo ab | head -c 1 2>/dev/null)" = a ]; then xh(){ head -c $1 "$2"; }; '
    'else xh(){ dd if="$2" bs=4096 count=$((($1+4095)/4096)); }; fi; '
    'xg(){ echo; echo "$m B $1"; xh $2 "$3" 2>/dev/null; xr=$?; '
    'if [ $xr != 0 ]; then if [ -e "$3" ]; then xr=denied; else xr=gone; fi; fi; echo; echo "$m E $1 $xr"; }; ')


def new_marker() -> str:
    return "XG" + secrets.token_hex(12)


def list_script(roots: Iterable[str], guard: bool = False, use_ls: bool = False, marker: str = "XG") -> str:
    """roots 의 파일·디렉터리 목록을 내는 스크립트. guard: 현재 디렉터리가 /data 아래일 때만 실행."""
    probe = "xs=1; " if use_ls else "stat -c %s / >/dev/null 2>&1; xs=$?; "
    calls = "".join(f"xgl {shell_quote(r)}; " for r in roots)
    return (CWD_GUARD if guard else "") + f"k={marker}; " + LIST_PRELUDE + probe + 'echo "$k-NOW $(date +%s)"; ' + CALLS_MARK + calls + "echo $k-END"


def read_script(marker: str, items: Iterable[tuple[str, int]]) -> str:
    """(경로, 바이트 상한) 목록을 순서대로 내보내는 스크립트. marker 는 실행마다 새로 만든 임의 값."""
    calls = "; ".join(f"xg {i} {int(limit)} {shell_quote(path)}" for i, (path, limit) in enumerate(items))
    return f"m={marker}; " + READ_PRELUDE + CALLS_MARK + calls


# =============================================================================
# 파일 목록
# =============================================================================

@dataclass
class DeviceFile:
    path: str                   # 기기 스크립트에 넘기는 경로 (앱 데이터는 ./상대 경로, 그 외 절대 경로)
    name: str                   # 증적 표기 이름
    size: int
    mode: str = "-rw-------"
    stamp: str = ""             # 수정 시각 문자열 (나노초 포함). 비어 있으면 판정을 재사용하지 않는다
    epoch: int = 0

    @property
    def key(self) -> str:
        return path_key(self.path)


def path_key(path: str) -> str:
    return hashlib.sha256(path.encode("utf-8", "replace")).hexdigest()[:20]


@dataclass
class Listing:
    files: list[DeviceFile] = field(default_factory=list)
    dirs: list[tuple[str, str]] = field(default_factory=list)       # (권한 문자열, 이름)
    problems: list[str] = field(default_factory=list)               # 읽지 못한 디렉터리·해석하지 못한 줄
    absent: list[str] = field(default_factory=list)                 # 존재하지 않는 루트
    how: str = ""
    now: int = 0                                                    # 기기 시각 (epoch 초)


_ERROR_LINE = re.compile(r"^(?:/system/bin/)?(?:find|ls|stat|toybox|sh)\s*:\s*(?P<rest>.+)$")
_LS_LONG = re.compile(r"^([-dlcbps][rwxsStT-]{9})[.+]?\s+(?:\d+\s+)?\S+\s+\S+\s+(\d+)\s+(\S+\s+\S+)\s+(.+)$")


def _join(base: str, name: str) -> str:
    return base.rstrip("/") + "/" + name if base else name


def parse_listing(out: str, label: Callable[[str], str], marker: str = "XG") -> Listing:
    """list_script 출력 해석. label: 기기 경로 → 증적 표기 이름. 같은 이름이 두 번 나오거나 형식에 없는 줄은 미판정으로 남긴다."""
    result = Listing()
    root = current = ""
    seen: set[str] = set()
    ended = False
    stat_form = f"{marker}-D|" in out or f"{marker}-F|" in out

    def trouble(text: str) -> None:
        if text not in result.problems:
            result.problems.append(text)

    for raw in out.splitlines():
        line = raw.rstrip("\r")
        if line.startswith(marker + "-F|"):
            parts = line.split("|", 5)
            if len(parts) == 6 and parts[1].isdigit():
                if parts[5] in seen:
                    trouble(f"같은 이름이 두 번 나옴(줄바꿈이 있는 파일 이름 추정): {label(parts[5])[:60]}")
                else:
                    seen.add(parts[5])
                    result.files.append(DeviceFile(parts[5], label(parts[5]), int(parts[1]), parts[4], parts[3],
                                                   int(parts[2]) if parts[2].isdigit() else 0))
                continue
        elif line.startswith(marker + "-D|"):
            parts = line.split("|", 2)
            if len(parts) == 3:
                result.dirs.append((parts[1], label(parts[2])))
                continue
        elif line.startswith(marker + "-ROOT "):
            root = current = line[len(marker) + 6:]
            continue
        elif line.startswith(marker + "-NOW "):
            value = line[len(marker) + 5:].strip()
            result.now = result.now or (int(value) if value.isdigit() else 0)
            continue
        elif line == marker + "-END":                   # 뒤에 줄이 더 있으면 그 줄도 해석한다
            ended = True
            continue
        elif not line.strip() or not stat_form and re.match(r"^total \d+$", line):
            continue
        elif not stat_form and (m := _LS_LONG.match(line)):       # ls -laR 형식 (stat 미지원 기기)
            if m.group(4) in (".", ".."):
                if m.group(4) == "." and current == root:
                    result.dirs.append((m.group(1), label(root)))
                continue
            path = _join(current, m.group(4))
            if m.group(1)[0] == "-" and path in seen:
                trouble(f"같은 이름이 두 번 나옴(줄바꿈이 있는 파일 이름 추정): {label(path)[:60]}")
            elif m.group(1)[0] == "-":
                seen.add(path)
                result.files.append(DeviceFile(path, label(path), int(m.group(2)), m.group(1)))
            elif m.group(1)[0] == "d" and current == root:
                result.dirs.append((m.group(1), label(path)))
            continue
        elif m := _ERROR_LINE.match(line):
            rest = m.group("rest")
            low = rest.lower()
            if "no such file" in low:
                if root and root in rest and rest.split(root, 1)[1].startswith(("'", ":")):
                    if root not in result.absent:
                        result.absent.append(root)
                continue                                # 목록 작성 중 삭제된 파일
            trouble(label_error(rest, label))
            continue
        elif not stat_form and line.endswith(":") and (line.startswith(("./", "/")) or line == ".:"):
            current = line[:-1]
            continue
        trouble(f"해석하지 못한 목록 줄: {shown_name(line.strip())[:60]}")
    if not ended:
        result.problems.append("파일 목록 출력이 중간에 끊김")
    return result


def label_error(rest: str, label: Callable[[str], str]) -> str:
    """`'/data/x': Permission denied` 형태의 오류 문구 → `<이름>: <사유>`."""
    m = re.match(r"^'?(?P<path>[./][^\n]*?)'?:\s*(?P<why>[^:]+)$", rest)
    return f"{label(m.group('path'))}: {m.group('why').strip()}" if m else shown_name(rest.strip())[:100]


def shown_name(name: str) -> str:
    """증적에 적을 파일 이름 (줄바꿈·제어 문자는 표기로 바꾼다)."""
    return single_line(_clean(name))


def list_app_data(adb: Any, pkg: str, user: int) -> tuple[Listing | None, str]:
    """앱 데이터 디렉터리 두 곳(잠금 해제 후 /data/user, 잠금 해제 전 /data/user_de)의 전체 파일 목록.

    반환: (목록, 접근 방식) 또는 (None, 접근 실패 사유).
    """
    protected = f"/data/user_de/{int(user)}/{pkg}"

    def label(path: str) -> str:
        if path.startswith(protected):
            return shown_name("user_de" + path[len(protected):])
        return shown_name(path[2:] if path.startswith("./") else path)

    marker = new_marker()
    out, how = run_in_data_dir(adb, pkg, list_script([".", protected], guard=True, marker=marker), timeout=40, user=user)
    if out is None:
        return None, how
    listing = parse_listing(out, label, marker)
    if not listing.files and listing.problems:          # find/stat 옵션 미지원 기기 대비
        again, _ = run_in_data_dir(adb, pkg, list_script([".", protected], guard=True, use_ls=True, marker=marker), timeout=40, user=user)
        if again is not None:
            other = parse_listing(again, label, marker)
            if other.files or not other.problems:
                listing = other
    listing.how = how
    return listing, how


# =============================================================================
# 묶음 읽기
# =============================================================================

@dataclass(frozen=True)
class Reader:
    """exec-out 으로 여러 파일을 한 번에 읽는 접근 방식 (목록을 만든 방식과 같은 권한)."""
    adb: Any
    how: str = ""
    pkg: str = ""
    user: int = 0
    external: str = ""          # 외부 저장소: "shell", "su"(su -c), "su0"(su 0 sh -c)

    def args(self, script: str) -> list[str]:
        if self.external:
            return {"su": ["su", "-c"], "su0": ["su", "0", "sh", "-c"]}.get(self.external, ["sh", "-c"]) + [script]
        if self.how == ACCESS_RUN_AS:
            return ["run-as", self.pkg] + (["--user", str(int(self.user))] if self.user else []) + ["sh", "-c", script]
        inner = f"cd {data_dir(self.pkg, self.user)} && {{ {script}; }}"
        if self.how == ACCESS_ADB_ROOT:
            return ["sh", "-c", inner]
        return ["su", "0", "sh", "-c", inner] if self.how == ACCESS_SU_0 else ["su", "-c", inner]

    def read(self, items: list[tuple[DeviceFile, int]], timeout: int) -> list[tuple[bytes | None, str]]:
        """[(파일, 상한)] → [(내용 또는 None, 실패 사유)]. 상한까지 채운 내용은 뒷부분이 더 있을 수 있다."""
        marker = new_marker()
        script = read_script(marker, [(f.path, limit) for f, limit in items])
        try:
            data = self.adb.exec_out(self.args(script), timeout=timeout)
        except AdbError as e:
            return [(None, str(e)[:100])] * len(items)
        return parse_stream(data, marker, [limit for _, limit in items])


def parse_stream(data: bytes, marker: str, limits: list[int]) -> list[tuple[bytes | None, str]]:
    """read_script 출력 → 파일별 (내용, 실패 사유). 표식이 없으면 기기의 오류 문구를 사유로 쓴다."""
    out: list[tuple[bytes | None, str]] = []
    tag = marker.encode("ascii")
    pos = 0
    fallback = "" if tag in data else (read_failure_text(data[:1000]) or ("응답 없음" if not data else "기기 응답 형식 오류"))
    for i, limit in enumerate(limits):
        begin = b"\n%s B %d\n" % (tag, i)
        start = data.find(begin, pos)
        if start < 0:
            out.append((None, fallback or "전송 중단"))
            continue
        start += len(begin)
        end = data.find(b"\n%s E %d " % (tag, i), start)
        if end < 0:
            out.append((None, "전송 중단"))
            pos = start
            continue
        close = data.find(b"\n", end + 1)
        status = data[end + 1:close if close >= 0 else len(data)].split(b" ")[-1].strip()
        pos = close if close >= 0 else len(data)
        body = data[start:end][:limit]
        if status == b"0":
            out.append((body, ""))
        else:
            out.append((None, "gone" if status == b"gone" else "읽기 거부"))
    return out


# =============================================================================
# 판정 규칙
# =============================================================================

@dataclass(frozen=True)
class Rule:
    rx: re.Pattern[str]
    desc: str
    level: str = "fail"
    head: re.Pattern[str] | None = None     # 키 이름과 구분자로만 찾는 기본 규칙의 이름·구분자 부분 (첫 값만 떼어 보고 빈 값이면 제외)
    check: Callable[[str], bool] | None = None      # 정규식만으로는 부족한 규칙의 추가 확인 (검증 숫자, 날짜, 시크릿 규칙)
    kind: str = ""                          # 발견의 종류 (비어 있으면 수준에 따라 hit 또는 personal)
    note: Callable[[str], str] | None = None        # 일치한 문구 뒤에 덧붙이는 설명 (부호화를 푼 값)
    value: known.Value | None = None        # 값으로 찾은 발견이면 그 값 (KNOWN)
    named: bool = False                     # 모양이 같은 다른 번호가 있어 이름과 주변 글까지 보는 번호 (adb.number_kind, adb.phone_kind)


KNOWN = Rule(re.compile(r"(?!)"), "등록한 값", kind="known")          # 이미 아는 값(known)도 찾는 규칙 묶음이라는 표시. 구간은 known.find 가 정한다


def _known_rule(m: known.Match) -> Rule:
    """아는 값과 같은 자리 하나의 규칙. 개인정보와, 그대로 쓸 수 없거나 우연히 같을 수 있는 값(해시, 흔한 값)은 확인필요로 센다."""
    return Rule(KNOWN.rx, m.desc, m.level, kind="hit" if m.level == "fail" else "known" if m.value.secret else "personal", value=m.value)


@lru_cache(maxsize=1024)
def provider_secret(text: str) -> bool:
    """소스 점검(secrets.scan)의 시크릿 규칙이 서비스 키로 보는 문자열인지. 예시 값 제외 기준도 그 규칙을 따른다."""
    from .secrets import scan_text
    return bool(scan_text(text))


_BASIC = re.compile(r"(?i)\bbasic\s+(?P<body>[A-Za-z0-9+/_\-]{6,2000}={0,2})(?![A-Za-z0-9+/_=\-])")


@lru_cache(maxsize=1024)
def basic_pair(text: str) -> str:
    """HTTP Basic 인증의 `Basic 값` 을 푼 `사용자:비밀번호`. 그 형식이 아니거나 표준 문서의 예시이면 빈 문자열."""
    body = _BASIC.search(text).group("body").rstrip("=").replace("-", "+").replace("_", "/")
    try:
        pair = plain_text(binascii.a2b_base64(body + "=" * (-len(body) % 4))) or ""
    except binascii.Error:
        return ""
    return pair if re.match(r"[^\s:]{1,200}:\S", pair) and not pair.startswith("Aladdin:") else ""


def _luhn(text: str) -> bool:
    digits = [int(c) for c in reversed(text)]
    return sum(digits[::2]) % 10 == -sum(sum(divmod(2 * d, 10)) for d in digits[1::2]) % 10 and len(set(digits)) > 1


def _resident_number(text: str) -> bool:
    """구분 기호 없는 13자리 주민등록번호의 모양인지: 생년월일, 세기를 뜻하는 숫자가 맞고 시각(epoch)이나 상품 바코드(EAN-13)가 아니다."""
    if _EPOCH.match(text) or sum(int(c) * (3 if i % 2 else 1) for i, c in enumerate(text)) % 10 == 0:
        return False
    return text[6] in "12345678" and born(text) is not None


# 저장소 점검에만 쓰는 규칙 (logcat 등 다른 호출자가 쓰는 SENSITIVE_PATTERNS 에는 넣지 않는다)
BASIC = "Basic 인증정보"
STORED_RULES = [
    Rule(re.compile(r"(?<![A-Za-z0-9])(?:(?:AKIA|ASIA)[0-9A-Z]{16}|xox[abprs]-[0-9A-Za-z\-]{10,}|xapp-\d-[0-9A-Za-z\-]{10,}|[sr]k_live_[0-9A-Za-z]{16,}"
                    r"|SK[0-9a-fA-F]{32}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})(?![A-Za-z0-9])"), "서비스 API 키", check=provider_secret),
    Rule(re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]{1,15}://[^\s/:@\"'<>]{1,64}:[^\s/@\"'<>]{1,128}@[A-Za-z0-9.\-]+"), "URL 내 자격증명", check=provider_secret),
    Rule(_BASIC, BASIC, check=lambda text: bool(basic_pair(text)), note=lambda text: f" = {excerpt(basic_pair(text))} [base64 해제]"),
    Rule(_CARD_RUN, CARD, check=_luhn, named=True),
]
GOOGLE_KEY = "Google API 키"      # 앱에 배포하는 공개 식별자일 수 있어 확인필요로 두며, 웹 콘텐츠에서는 찾지 않는다
GOOGLE_KEY_RX = re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z\-_]{35}(?![0-9A-Za-z\-_])")
PERSONAL_RULES = [
    Rule(GOOGLE_KEY_RX, GOOGLE_KEY, "review", check=provider_secret, kind="hit"),
    Rule(re.compile(r"(?<![A-Za-z0-9._%+*-])[A-Za-z0-9_%+-][A-Za-z0-9._%+-]{0,63}@(?:[A-Za-z0-9-]{1,63}\.){1,5}"
                    r"(?!(?:png|jpe?g|gif|webp|svg|js|css|json|html?|xml|so|dex)\b)[A-Za-z]{2,24}(?![A-Za-z0-9-])"), "이메일", "review"),
    Rule(re.compile(r"\b\d{6}-[5-8]\d{6}\b"), "외국인등록번호", "review"),
]
# 구분 기호 없는 번호. 임의의 식별자도 앞자리·검증 숫자·날짜가 우연히 맞으므로 값 하나만으로는 판정하지 않고 이름과 같은 자리의 다른 값까지 본다 (Judge.settle)
NUMBER_RULES: list[tuple[re.Pattern[str], str, Callable[[str], bool]]] = [
    (re.compile(r"4\d{15}|5[1-5]\d{14}|2[2-7]\d{14}|3[47]\d{13}|35\d{14}|6(?:011|2\d\d|4[4-9]\d|5\d\d)\d{12}|94\d{14}"), "카드번호 추정", _luhn),
    (re.compile(r"\d{6}[1-8]\d{6}"), "주민등록번호 추정", _resident_number),
    (re.compile(r"(?:82)?10\d{8}"), "휴대폰번호 추정(정수)", lambda text: int(text) % MIB != 0),       # 앞의 0 을 뺀 정수로 저장한 010 번호. MiB 단위의 수는 크기이다
]
_NUMBER_VALUE = re.compile(r"\d{10}|\d{12,16}")
_NUMBER_RUN = re.compile(r"(?<![\w.\-])\d{13,16}(?!\w|[.\-]\d)")
_NAME_BEFORE = re.compile(r"([A-Za-z_가-힣][\w가-힣.\-]{0,63})[\"']?[ \t]*[:=][ \t]*[\"']?$")
_LOOSE = {p["regex"] for p in SENSITIVE_PATTERNS if p["desc"] in ("비밀번호", "토큰/키")}
_TOKEN_DESCS = {"Bearer 토큰", "JWT"}
_PRIVATE_KEY = re.compile(r"-----BEGIN (?P<kind>(?:[A-Z0-9]+ ){0,3}PRIVATE KEY)-----(?P<head>.{0,200})", re.S)
_KEY_FORM = re.compile(r"^[\"'<]?[\w\-. ]{1,40}[\"'\\]*\s*(?:[:=]|\"\s*>)")
_LOOSE_VALUE = re.compile(r"^[^:=]{1,60}[:=]\s*(?P<value>.*)$", re.S)
_VALUE_EDGE = " \t\"'\\,;{}[]()<>"
_BLANKS = {"", "true", "false", "null", "none", "nil", "undefined", "[]", "{}", "n/a", "unknown", "(null)", "<null>", "(nil)", "<nil>", "(none)", "<none>"}
_EPOCH = re.compile(r"^1[4-9]\d{8}(?:\d{3}|\d{6}|\d{9})?(?:\.\d+)?$", re.A)
_NUMBER = re.compile(r"^-?\d+(?:\.\d+)?$", re.A)
_MASKED = re.compile(r"^[*•●xX\s-]{3,}$")
_MASK_RUN = re.compile(r"[*•●∙·○■＊]{3}|(?<=[가-힣])[*○＊]+(?=[가-힣]|$)")          # 일부만 가린 값: 900101-1******, 홍*동
_X_RUN = re.compile(r"[xX]{4,}")          # 1234-XXXX-XXXX-3456: 나머지가 숫자와 구분 기호뿐일 때만 가린 값이다
_MASK_SPLIT = re.compile(r"[*•●∙·○■＊|,;\s]+")
# 값의 자리에 적은 [REDACTED]·<hidden>·######## 과 가운데를 줄여 적은 값 eyJ…x9Qk
_HOLDER = re.compile(r"[\[<({]{1,2}[^\W\d_]{4,20}(?:[ _-][^\W\d_]{1,20}){0,3}[\])}>]{1,2}|#{3,}|[\w\-./+=]{2,12}(?:…|\.{3})[\w\-./+=]{0,12}")
_TEXT_PAIR = re.compile(r"^[ \t]*[\"']?(?P<key>[A-Za-z_가-힣][\w가-힣.\-]{0,63})[\"']?[ \t]*[:=][ \t]*(?P<value>\S.{0,400})", re.M)

_PERSONAL_NAMES: list[tuple[set[str], str, re.Pattern[str]]] = [
    ({"phone", "mobile", "tel", "msisdn", "cellphone", "phonenumber", "mobilenumber"}, "전화번호", re.compile(r"(?:\D*\d){7,}")),
    ({"hp", "hpno", "handphone"}, "전화번호", re.compile(r"^\+?(?:82|0|10)[\d\- ]{7,13}$")),        # hp 는 게임의 체력에도 쓰는 이름
    ({"birth", "birthday", "birthdate", "dob"}, "생년월일", re.compile(r"(?:\D*\d){4,}")),
    ({"latitude", "longitude"}, "위치 좌표", re.compile(r"^-?\d{1,3}\.\d{2,}$")),
    ({"fullname", "realname", "passport"}, "신원 정보", re.compile(r"\S{2,}")),
]
_UUID = re.compile(r"[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}")
_POSTAL_KO = re.compile(r"[가-힣]{1,8}(?:특별시|광역시|시|도|군|구)\s*[가-힣0-9]{1,10}(?:구|군|시|로|길|동|읍|면)")
_POSTAL = re.compile(rf"^(?=.{{8,200}}$)(?=.*\d)(?=.*[^\W\d_]{{2}}).*\S\s+\S.*$|{_POSTAL_KO.pattern}")
GENDER, ADDRESS = "성별", "주소"
# 낱말이 모두 들어 있어야 개인정보를 뜻하는 이름. 흔한 낱말이 많으므로 값의 모양도 좁게 본다
_PERSONAL_SETS: list[tuple[list[set[str]], str, re.Pattern[str]]] = [
    ([{"first", "name"}, {"last", "name"}, {"given", "name"}, {"family", "name"}, {"firstname"}, {"lastname"}, {"givenname"}, {"familyname"}],
     "신원 정보", re.compile(r"^[^\W\d_][^\d\n]{0,60}$")),
    ([{"user", "name"}, {"member", "name"}, {"customer", "name"}, {"owner", "name"}, {"holder", "name"}, {"username"}],
     "신원 정보", re.compile(r"^(?:[가-힣]{2,5}|[A-Z][a-z]+ [A-Z][a-z]+)$")),
    ([{"gender"}, {"sex"}], GENDER, re.compile(r"(?i)^(?:[mf12]|(?:fe)?male|(?:wo)?man|[남여][성자]?)$")),
    ([{"lat"}, {"lng"}, {"lon"}], "위치 좌표", re.compile(r"^-?(?!0+\.0+$)(?:1[0-7]\d|\d{1,2})\.\d{2,}$")),
    ([{"address"}, {"addr"}, {"street"}], ADDRESS, _POSTAL),
    ([{"zip"}, {"zipcode"}, {"postcode"}, {"postalcode"}, {"postal", "code"}], "우편번호", re.compile(r"^\d{5}(?:-\d{4})?$")),
    ([{"advertiser", "id"}, {"advertising", "id"}, {"ad", "id"}, {"gaid"}, {"adid"}, {"aaid"}, {"idfa"}], "광고 식별자",
     re.compile(r"^(?![0\-]+$)" + _UUID.pattern + "$")),
    ([{"customer", "user", "id"}, {"external", "user", "id"}, {"distinct", "id"}], "고객 식별자",
     re.compile(r"^(?!(?i:anon|guest|null|none|unknown|undefined|\$device))(?!" + _UUID.pattern + r")(?=.*\w)\S{3,}$")),
]
# 개인정보가 아니라 화면 구성·입력 조건을 뜻하는 낱말과, 이름 자리에 넣는 글꼴·일반 호칭
_PERSONAL_META = {"font", "required", "default", "size", "hint", "format", "guide", "placeholder", "label", "length", "limit", "span", "enabled", "visible",
                  "pattern", "message", "error", "regex"}
_NOT_PERSON = re.compile(r"(?i)^(?:(?:noto|open|source|pt|ibm plex|spoqa)[ _-]?(?:han[ _-]?)?(?:sans|serif|mono).{0,20}|(?:sans|serif)(?:-.{1,20})?|mono(?:space)?"
                         r"|roboto\b.{0,20}|arial|helvetica(?: neue)?|pretendard\b.{0,20}|nanum.{0,20}|(?:비?회원|게스트|사용자|손님|고객)님?|guest|anonymous)$")
# 사람의 주소가 아니라 서버·기기의 주소나 화면의 주소 표시줄을 뜻하는 이름과, 값에 적힌 통신 주소 (URL, IP, MAC, 도메인, 포트).
# base·detail·host 는 넣지 않는다: 우편 주소의 앞부분·상세 주소와 숙소 주인의 주소에도 쓰는 이름이므로 값으로 구분한다
_NETWORK_NAMES = {"server", "proxy", "gateway", "dns", "ip", "mac", "bt", "ble", "bluetooth", "printer", "memory", "bar"}
_NETWORK_VALUE = re.compile(r"(?i)(?<![\w+.\-])[a-z][a-z0-9+.\-]*://\S+|(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?![\w.])|(?<!\w)(?:[0-9a-f]{2}[:\-]){5}[0-9a-f]{2}(?!\w)"
                            r"|(?<![\w.@\-])(?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+(?:com|net|org|io|kr|jp|cn|dev|app|local|internal|lan|test)(?::\d+)?(?:/\S*)?(?![\w.\-])"
                            r"|\bport\s*[:=]?\s*\d{1,5}\b")
# 한 글자·숫자 하나로 적은 성별. 상품 분류나 화면 설정에도 쓰는 표기이므로 사람을 뜻하는 이름이나 같은 앱의 다른 개인정보·로그인 흔적과 함께 있을 때만 센다
_GENDER_MARK = re.compile(r"(?i)[mf12남여]")
_PERSON_WORDS = {"user", "users", "member", "members", "customer", "customers", "account", "profile", "person", "patient", "owner", "child", "baby", "my"}
# 누구의 전화번호인지 볼 때 이름에서 빼는 말과, 사용자를 뜻하는 말, 함께 쓰여도 뜻을 바꾸지 않는 말 (user_phone_no, userInfo). store_user_tel 의 store 처럼 다른 말이 있으면 사용자의 것이라고 볼 수 없다
_PHONE_WORDS = {"phone", "mobile", "tel", "cell", "contact", "msisdn", "cellphone", "phonenumber", "mobilenumber", "hp", "hpno", "handphone", "sms", "no", "num", "number"}
_PHONE_KO = re.compile(r"(?:휴대폰|전화)[ _]?번호|휴대폰")
_USER_WORDS = _PERSON_WORDS | {"login"}
# 로그인한 앱이 남기는 항목의 이름과, 사용자를 알 수 없는 값 (비회원, 설치마다 새로 만든 식별자)
_LOGIN_ID = re.compile(r"(?:\w+_)?(?:(?:user|member|customer|login)s?(?:_?(?:info|profile|data))?_?(?:id|no|seq|idx|num|number|name)|nick_?name"
                       r"|login_?(?:time|date|at|ts|timestamp|dt)|last_?login(?:_?type)?)")
_LOGIN_FLAG = re.compile(r"(?:\w+_)?(?:(?:(?:logged|signed)_?in|is_?(?:login(?:ed)?|logged))(?:_?(?:yn|flag|state|status))?|login_?(?:yn|flag|state|status))")
_NO_LOGIN = {"not", "never", "no", "need", "needs", "require", "required", "show", "skip", "auto", "first", "try", "guest", "anonymous", "anon", "temp", "tmp", "device",
             "install", "android", "os", "system", "linux", "default"}
_NO_USER = re.compile(r"(?i)0+|-\d+|(?:guest|anon|default|unknown|\$device).*|user|name|[0-9a-f]{32}|" + _UUID.pattern)
_PERSONAL_KO = re.compile(r"생년월일|전화번호|휴대폰|이메일|주소|성명")
_PERSONAL_WORDS = set().union(*(names for names, _, _ in _PERSONAL_NAMES), {"firstname", "lastname", "gender", "sex", "lat", "lng", "address", "addr", "zipcode"})
# 값이 10–19자리 숫자일 때 시각이 아니라 번호를 뜻하는 이름과, 시각을 뜻하는 이름. 비밀번호류는 다른 단어(sent, verified 등)가 붙지 않은 이름만 번호로 본다
_ACCOUNT_NAMES = {"account", "acct", "accountno", "accountnumber", "card", "cardno", "cardnumber", "ssn", "rrn", "jumin", "iban", "계좌번호", "카드번호",
                  "주민등록번호"}
_CODE_NAMES = {"pin", "pincode", "passcode", "password", "passwd", "pwd", "pw", "pass", "otp"}
_TIME_NAMES = {"time", "at", "date", "expires", "expire", "expiry", "expiration", "exp", "ts", "timestamp", "updated", "created", "changed", "last",
               "since", "until", "millis", "ms"}
# 시각을 적은 값과 그 이름의 끝: passwordExpiresOn = 2027-01-01, 비밀번호 변경일. last_password 처럼 비밀번호로 끝나는 이름의 값은 날짜 모양이어도 비밀번호로 본다
_WHEN = re.compile(r"(?:19|20)\d{2}(?:([-/.])\d{2}\1\d{2}|(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))(?:[T ]?\d{2}:?\d{2}(?::?\d{2}(?:\.\d{1,9})?)?(?: ?(?:Z|[+-]\d{2}:?\d{2}))?)?", re.A)
_WHEN_KO = re.compile(r"(?:변경|만료|등록|수정|생성|발급|갱신)[ _]?(?:일|일시|일자|시각)$")
# 글로 적은 시각: Wed Dec 30 10:20:30 GMT+09:00 2026, Dec 30, 2026 10:20:30 AM, Wed, 30 Dec 2026 10:20:30 GMT, 2026년 12월 30일, 2026. 12. 30. 오후 3:20:11
_WHEN_TEXT = re.compile(r"(?i)(?=.*\b(?:19|20)\d{2}\b)(?:(?:mon|tue|wed|thu|fri|sat|sun)[a-z]{0,6},? )?(?:(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]{0,6}\.? \d{1,2}"
                        r"|\d{1,2} (?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]{0,6}),? [\w:+\-,. ]{4,30}"
                        r"|(?:19|20)\d{2}(?:년 ?\d{1,2}월 ?\d{1,2}일|\. ?\d{1,2}\. ?\d{1,2}\.?)(?:\([월화수목금토일]\))? ?(?:(?:오전|오후) ?)?[\d:시분초 ]{0,14}", re.A)
# 구분 기호 없는 번호를 전화·카드번호로 보지 않는 이름: 크기·횟수, 식별자, 판 번호, 계산한 값, 시각
_ID_NAMES = _TIME_NAMES - {"last", "at"} | {
    "counter", "counts", "cnt", "hits", "visits", "views", "downloads", "steps", "points", "duration", "elapsed", "distance",
    "size", "bytes", "byte", "count", "total", "limit", "max", "min", "length", "offset", "capacity", "quota", "memory", "used", "free", "available", "space", "disk",
    "id", "ids", "uid", "idx", "index", "no", "seq", "sequence", "serial", "rowid", "key", "code", "ref", "version", "ver", "revision", "rev", "build", "hash",
    "hashcode", "checksum", "crc", "sum", "color", "colour", "pixel", "rand", "random", "seed", "nonce", "salt", "nanos", "ns", "cursor", "channel", "project",
    "order", "invoice", "tracking", "transaction", "tx", "trace", "request", "session", "event", "item", "product", "article", "feed", "room", "thread", "barcode",
    "sku", "price", "amount", "balance", "score", "flags"}
_NUMBER_NAMES = {"phone", "mobile", "tel", "msisdn", "cell", "cellphone", "contact", "hp", "handphone", "sms", "card", "cardno", "cardnumber", "pan", "rrn", "jumin",
                 "resident", "ssn"}
# 자격증명을 담는 항목의 이름에 쓰는 단어. 이 단어로만 된 이름이면 표의 머리글이나 번호의 이름으로 본다 (비밀번호 값도 이름과 모양이 비슷하다)
_NAME_WORDS = {"password", "passwd", "passphrase", "pwd", "pw", "pass", "passcode", "pin", "pincode", "otp", "code", "secret", "credential", "credentials",
               "cvv", "cvc", "ssn", "rrn", "jumin", "iban", "card", "account", "number", "no", "num", "token", "auth", "access", "refresh", "session",
               "bearer", "jwt", "oauth", "id", "login", "api", "key", "private", "public", "aes", "enc", "encryption", "encrypted", "master", "hmac",
               "sign", "signing", "rsa", "user", "client", "app", "server", "db", "database", "hash", "salt", "new", "old", "current", "saved", "last",
               "confirm", "value", "data", "type", "apikey", "privatekey", "secretkey", "authtoken", "accesstoken", "refreshtoken", "idtoken",
               "sessionid", "sessionkey", "sessiontoken", "cardno", "cardnumber", "accountno", "accountnumber", "userpw", "authorization", "cookie", "sid",
               "mnemonic"}
# 객체 안에서 값 자체를 담는 이름 (`auth_token={"value": …}`)
_CARRIERS = {"value", "val", "v", "p", "s", "t", "token", "secret", "data", "key", "content", "raw", "plain", "current", "string", "text", "body"}
_PLACEHOLDER = re.compile(r"^(?:\$\{.*\}|\{\{.*\}\}|\{\w*\}|%[\w$.]*[sd@]|<[\w .\-]+>|@\w+/\w+)$")
_WORDS = re.compile(r"[^\W\d_]+(?:[-_./]+[^\W\d_]+)*[.!?:…]*")
_LINK = re.compile(r"(?i)^(?:[a-z][a-z0-9+.\-]*://|/[\w.\-]+/|[\w.\-/]+\.(?:png|jpe?g|gif|webp|svg|js|css|json|html?|xml|txt|ttf)$)")
# 이름과 구분자 뒤의 첫 값: 이스케이프한 따옴표, 따옴표, 맨글자 순서
_FIRST_VALUE = re.compile(r"""\\"(?P<esc>[^"\\\n]*)|"(?P<text>(?:[^"\\\n]|\\.)*)|'(?P<one>[^'\n]*)|(?P<bare>[^\s,;&}\])"'<\\]*)""")
_SPACES = re.compile(r"[^\S\n]*")
_SCHEME = re.compile(r"(?i)(?:bearer|basic|token)\b[^\S\n]*")
# 구분자 바로 뒤가 값의 끝을 뜻하는 자리: 줄·따옴표의 끝이나 다음 `이름=` (비밀번호가 `;` 나 `)` 로 시작하는 경우와 구분)
_BLANK_AFTER = re.compile(r"[,;&)\]}]+(?:amp;)?(?:[\s\"'\\<]|\Z|[\w.\-\[\]%]{1,64}[\"']?[^\S\n]*[:=])|</|\\[nrt]")
_VALUE_RUN = re.compile(r"[^\s\"'<]*")

# 저장 값의 이름에만 쓰는 낱말. 이름만으로는 흔한 말이므로 값의 모양까지 맞아야 한다 (다른 호출자가 쓰는 sensitive_name 에는 넣지 않는다)
# room 은 넣지 않는다: room_key·chatRoomKey 는 대화방 식별자의 흔한 이름이다 (room_db_key 는 db 로 찾는다)
_DB_KEY_WORDS = {"db", "database", "sqlcipher", "sqlite", "realm", "cipher", "crypto", "wrap", "wrapping", "hive", "mmkv", "sql", "encrypt", "decrypt"}
_VAULT_KEY_WORDS = {"data", "secure", "vault", "storage"}
_SEED_SETS = ({"mnemonic"}, {"seed", "phrase"}, {"seed", "words"}, {"wallet", "seed"}, {"recovery", "phrase"}, {"recovery", "code"}, {"recovery", "key"},
              {"backup", "phrase"}, {"backup", "code"})
_PHRASE_WORDS = {"seed", "wallet", "recovery"}          # 단독으로는 흔한 낱말: 값이 복구 문구일 때(seed 는 키 크기의 값도) 민감으로 본다
_KEY_KO = re.compile(r"(?:암호화?|복호화?|인증|세션|보안|디비|개인|비밀|서명)\s?키$")
_SESSION_WORDS = {"session", "sess", "sid", "jsessionid", "phpsessid", "cookie", "cookies", "auth", "atk", "rtk"}
# token 과 함께 쓰여도 뜻을 바꾸지 않는 낱말 (token_v2, tokenValue, usertoken)
_TOKEN_MATES = {"v", "value", "val", "data", "string", "str", "raw", "current", "new", "old", "saved", "last", "my", "main", "member", "user"}
_USER_MATES = _USER_WORDS | _TOKEN_MATES | {"info", "id", "name"}
# session 과 함께 쓰여 로그인 인증에 쓰는 값이라고 말하는 낱말 (session_token, auth_session_id, session cookie). 이런 말이 없는 session_id 는 분석 도구가 방문을 세는 번호일 수 있다
_SESSION_NAMES = {"session", "sess", "sessionid", "sessid"}
_LOGIN_SESSION = (_STRONG_PAIRS["token"] | _NAME_STRONG | _SESSION_WORDS | {"token", "key", "pin", "authorization"}) - _SESSION_NAMES - {"id"}
# 비밀값 자체가 아니라 그 속성을 뜻하는 낱말 (session_count, auth_type, db_key_alias)
_META_NAMES = {"count", "counter", "type", "name", "names", "status", "state", "version", "start", "started", "timeout", "duration", "mode", "url", "uri", "path",
               "enabled", "class", "provider", "domain", "host", "alias", "number", "index", "size", "length", "consent", "policy", "public", "primary", "event",
               "events", "method", "scope", "scheme", "config", "settings", "table", "column"}
_DATE = re.compile(r"^\d{4}[-/.]\d{2}[-/.]\d{2}")
_PHRASE = re.compile(r"^(?:[a-z]{3,10}[ ,]+){11,}[a-z]{3,10}\.?$")
# 낱말·연도·날짜·판 번호를 구분 기호로 이은 식별자 (event_banner_2026_01, OAUTH2_PKCE_V2). 임의로 만든 값이 아니다
_SLUG_PART = r"(?:(?:[A-Z]{2,}|[A-Za-z][a-z]+(?:[A-Z][a-z]+)*|[가-힣]+)\d{0,2}|(?:19|20)\d{2}(?:[01]\d[0-3]\d)?|\d{1,2}|0\d{2,3}|[vV]\d{1,3})"
_SLUG = re.compile(rf"{_SLUG_PART}(?:[_\-.:/ ]{_SLUG_PART})+", re.A)
_CLASS_NAME = re.compile(r"(?:[A-Za-z_$]+\d{0,3}\.){2,}[A-Za-z_$]+\d{0,3}", re.A)            # com.example.auth.LoginProvider2, api.example.com
_CODE_VALUE = re.compile(r"[A-Za-z_$][\w$.]*[\[(]")                                     # 코드의 식: rules[i], getToken(
_ANALYTICS_COOKIE = re.compile(r"(?:GA|GS)\d\.\d\.|fb\.\d\.\d")                       # _ga, _ga_*, _fbp 의 값 (방문자 구분용 식별자)
_DIGEST_HEX = re.compile(r"(?:0x|\*)?(?:[0-9A-Fa-f]{2}){16,64}")                    # 앞의 * 는 MySQL 의 비밀번호 해시
_HASH_FORM = re.compile(r"(?ai)\$(?:[1256yph]|2[abxy]|argon2\w{1,2}|pbkdf2[\w-]{0,10}|scrypt|s0|md5|sha\d{1,3})\$.+|\{(?:s?sha[-_]?\d{0,3}|s?md5|crypt|bcrypt|pbkdf2|scrypt)\}.+"
                        # 알고리즘 이름 뒤에 솔트·해시가 이어질 때만 해시이다 (md5$2026!, Bcrypt$2026 은 사람이 정한 비밀번호)
                        r"|(?:(?:pbkdf2|bcrypt|scrypt|argon2)[\w-]{0,20}|(?:hmac[-_]?)?s?(?:sha[-_]?(?:3[-_])?(?:1|224|256|384|512)|md5)(?:[-_]?crypt)?)[$:](?:.{16,}|(?=.{8})[^$:]+[$:].+)")
_SEALED_FORM = re.compile(r"(?ai)(?:enc(?:rypted)?|cipher(?:text)?|(?:aes|rsa)[\w-]{0,20}|vault|kms|keystore|keychain)(?:\(.+\)|\[.+\]|:.+)|(?:enc(?:rypted)?|aes|rsa|vault|kms)(?:-?\d{3,4})?/.+|\{(?:enc|cipher|(?:aes|rsa)[\w-]{0,20})\}.+"
                          r"|(?-i:U2FsdGVkX1)[A-Za-z0-9+/=\s]{12,}")          # 끝의 것은 OpenSSL 이 암호문 앞에 붙이는 Salted__ 를 base64 로 적은 것
_KEY_HEX = re.compile(r"^(?:0x|[xX]')?([0-9A-Fa-f]{32,128})'?$")
_CODE_NUMBER = re.compile(r"(?:^|_)(?:auth|cert|crtfc|athn|verify|verification)_(?:no|num|number)$")          # 인증번호일 수도, 인증서의 번호일 수도 있는 이름
_DOUBTFUL_NOUN = re.compile(r"card|account|sms|계좌|카드|인증번호|^(?:authorization|token|jwt|bearer|session|key|토큰|인증키|cookie)$")          # 값의 모양이 맞아도 확인이 필요한 이름
# 이름에 있으면 값의 용도를 짐작할 수 있는 낱말: 식별자, 해시, 판 번호, 캐시와 분석 도구의 값, 암호화한 값
_TOLD_WORDS = {"uuid", "guid", "etag", "digest", "md", "sha", "sig", "signature", "cert", "fingerprint", "cache", "config", "configuration", "analytics", "install", "installation",
               "instance", "device", "fcm", "gcm", "push", "firebase", "apns", "ad", "ads", "adid", "idfa", "gaid", "image", "img", "thumbnail", "icon", "photo", "avatar", "url", "uri", "link",
               "path", "file", "filename", "asset", "resource", "experiment", "variant", "bucket", "campaign", "referrer", "utm", "segment", "anonymous", "distinct", "sync", "continuation",
               "page", "next", "commit", "branch", "release", "sdk", "crash", "sentry", "encrypted", "enc", "cipher", "ciphertext", "iv", "identity", "schema", "nonce"}
_BODY_RUN = re.compile(r"[A-Za-z0-9+/_\-]{12,}")
# 이름에 있으면 값이 암호문이나 해시, 그 재료임을 뜻하는 낱말. 모두 다른 규칙이 이미 쓰는 것이다. 읽을 수 있는 값(encrypted_pin=123456)은 이름과 관계없이 평문이다
_SEAL_PARTS = _TOLD_WORDS & {"iv", "nonce"} | _ID_NAMES & {"salt"}
_SEALED_NAMES = _SQL_SEALED | _SEAL_PARTS
_HASH_NAMES = _SQL_SEALED & {"hash", "hashed", "digest", "md", "sha", "bcrypt", "salted"}
_SEALED_KO, _HASH_KO = re.compile(SEALED_KO), re.compile(r"해시")
_KEY_USE = re.compile(r"(?i)암호화(?![된한값]).*key")          # 암호화 secretKey: 암호화에 쓰는 키
_ISSUER_HEAD = re.compile(r"(?!(?:enc|aes|rsa|kms|iv|ct)[-_])[a-z]{2,6}[-_][A-Za-z0-9]")          # sk-proj-…, xoxb-…: 발급한 곳을 적은 머리
# 비밀값 자체가 아니라 그 성질을 적은 항목의 끝 낱말: password_changed_at, passcode_type
ABOUT_WORDS = {"at", "date", "day", "days", "time", "type", "kind", "mode", "length", "len", "strength", "hint", "policy", "format", "rule", "changed", "updated", "expiry", "expires"}
ABOUT_KO = re.compile(r"(?:변경|만료|등록|수정|생성)\s*(?:일|일시|일자|시각)$|(?:유형|종류|길이|힌트)$")
_TELLING = ABOUT_WORDS - {"hint"} | _TIME_NAMES - {"last"}
_STATE_NAMES = _TELLING | _META_NAMES - {"number", "index", "name", "names", "path", "uri", "url", "primary", "public"}
_COUNT_NAMES = _ID_NAMES - {"key", "code"} | _TELLING & (_TIME_NAMES | {"length", "len"}) | _META_NAMES & {"timeout", "start", "started", "count", "counter", "index", "version"}          # 숫자를 적는 항목의 끝 낱말
_ABOUT_ITEM = re.compile(ABOUT_KO.pattern.replace("|힌트", ""))
_STATE_FORM = re.compile(r"[^\W\d_]+\d{0,3}(?:[-_./ ][^\W\d_]*\d{0,3})*|\d{1,3}")          # PIN6, NUMERIC_6, SHA256, 180
_HEX_ONLY = re.compile(r"(?:[0-9A-Fa-f]{2})+")
_SESSION_NUMBER = re.compile(rf"{_UUID.pattern}|[0-9A-Fa-f]{{8,128}}")
_CIPHER_JOINT = re.compile(r"::|[:.,|;#@\]]|(?<==)(?=[A-Za-z0-9+/])")          # IV 와 암호문을 잇는 기호. 채움(=) 뒤에 다시 이어지면 기호 없이 이은 것이다
_BYTE_LIST = re.compile(r"\[\s*-?\d{1,3}(?:\s*,\s*-?\d{1,3}){7,}\s*\]", re.A)          # Arrays.toString(byte[])
_NOT_BINARY = re.compile(r"[\d\s\-]+|[A-Z2-7]{16,}", re.A)          # 카드번호·계좌번호, OTP 비밀키(base32)
_COUNT = re.compile(r"\d{4,15}", re.A)
_READABLE_HEAD = re.compile(rb"[\x20-\x7e]{7}")
_ISSUED_SIZES = (30, 32, 40, 48, 64, 128)      # 서버가 토큰을 임의로 만들 때 쓰는 바이트 수. 이 크기의 base64 는 암호문인지 알 수 없다
_WRAPPED_SIZES = (40, 44, 60, 128, 256, 384, 512)          # 암호화한 키의 크기: AES-KW, IV 와 태그를 붙인 AES-GCM, RSA
_MASKED_DATA = re.compile(r"[\d\-\s.*•●∙·○■＊xX]+")          # 숫자와 가린 글자뿐인 값
_DIGIT_NOUNS = re.compile(r"rrn|jumin|ssn|주민|card|카드|account|계좌|cvc|cvv|otp|sms code|인증번호")          # 원문이 숫자인 값의 이름
SEALED_NOTE, HASH_NOTE = "암호문 추정, 암호화 여부와 키 보관 위치 확인", "해시 추정, 알고리즘·솔트·반복 횟수 확인"
BLOB_NOTE = "암호문이나 서버가 발급한 토큰 추정, 암호화 여부 확인"          # 이름이나 IV 가 암호문이라고 말하지 않는 덩어리
MASKED_NOTE, SEAL_PART_NOTE, DATE_NOTE = "일부를 가린 값", "암호화·해시의 재료 추정, 비밀값 여부 확인", "날짜 추정"
WORDS_NOTE, COUNT_NOTE, FRONT_NOTE = "상태나 안내 문구 추정", "숫자뿐인 값, 비밀값 여부 확인", "주민등록번호의 앞부분 추정"
SESSION_NOTE, PUBLIC_NOTE = "세션 구분 번호 추정, 로그인 인증에 쓰는 값인지 확인", "앱에 넣어 배포하는 공개 키 형식, 키 사용 제한 확인"
KIND_NOTE = "용도를 적지 않은 토큰이나 세션 값, 로그인 인증에 쓰는 값인지 확인"          # access_token 처럼 종류를 적은 이름과 달리 token 하나로는 자격증명인지 알 수 없다
CLOSED_NOTES = (SEALED_NOTE, HASH_NOTE, BLOB_NOTE)
VALUE_NOTES = (*CLOSED_NOTES, MASKED_NOTE, SEAL_PART_NOTE, DATE_NOTE, WORDS_NOTE, COUNT_NOTE, FRONT_NOTE, SESSION_NOTE, PUBLIC_NOTE, KIND_NOTE)          # 증적에서 값 뒤에 괄호로 붙이는 까닭
BLIND_CHARS = 64                 # 낱말로 된 이름(payload, body)의 값은 이보다 길면 암호문으로 보고 개수만 센다
KEY_SIZES = (16, 24, 32, 48, 64)        # AES 키, SQLCipher 키와 salt, Realm 키의 바이트 수
_B64_BODY = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_B64_SHORT = re.compile(r"[A-Za-z0-9+/_-]{6,}={0,2}")
_ONE_BLOCK = re.compile(r"(?=.{8,16}$)(?:[A-Za-z0-9+/]{4})+(?:[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{2}==)")          # 12바이트까지의 base64: 짧은 PIN 을 DES 나 CTR 로 암호화한 값
_CUT_HASH = re.compile(r"(?=\d*[a-f])(?=[a-f]*\d)[0-9a-f]{6,15}|(?=\d*[A-F])(?=[A-F]*\d)[0-9A-F]{6,15}|[0-9A-Fa-f]{4,}\*{2,}[0-9A-Fa-f]{2,}", re.A)          # 앞부분만 적은 해시, 가운데를 가린 해시
_LETTER_RUN = re.compile(r"\d+|[A-Z]?[a-z]+|[A-Z]+|[가-힣]+")


@lru_cache(maxsize=8192)
def stored_kind(name: str) -> str:
    """저장 값의 이름 분류: "strong"·"weak"(sensitive_name), 값의 모양까지 봐야 하는 이름(dbkey, vault, key, seed, phrase, authz, jwt, session, code, noun), ""(그 밖)."""
    parts = name_tokens(name)
    if other_token(name):
        return _word_kind(name, parts) if sensitive_name(name) != "strong" else "strong"
    level = sensitive_name(name)
    if level:
        return level
    if short_noun(name):
        return "noun"
    if _CODE_NUMBER.search("_".join(parts)):
        return "code"
    return _word_kind(name, parts) or ("noun" if not _NUMBER_NAMES.intersection(parts) and _secret_noun(name) else "")          # 번호의 이름은 값의 모양으로 찾는다


def _word_kind(name: str, parts: list[str]) -> str:
    tokens, joined = set(parts), "".join(parts)
    if tokens & _META_NAMES:
        return ""
    if "key" in tokens and tokens & _DB_KEY_WORDS or tokens & {"dek", "kek"} or joined.endswith("key") and joined[:-3] in _DB_KEY_WORDS:
        return "dbkey"
    if "key" in tokens and tokens & _VAULT_KEY_WORDS and not tokens & {"cache", "image", "img", "thumbnail", "file", "object", "asset"}:
        return "vault"
    if {"priv", "key"} <= tokens or "privkey" in tokens or _KEY_KO.search(name.strip()):
        return "key"
    if any(words <= tokens for words in _SEED_SETS):
        return "seed"
    if tokens & _PHRASE_WORDS:
        return "phrase"
    if "authorization" in tokens:
        return "authz"
    if tokens & {"jwt", "bearer"}:
        return "jwt"
    if "token" in tokens and all(t.isdigit() or t in _TOKEN_MATES for t in tokens - {"token"}) or joined.endswith("token") and joined[:-5] in _TOKEN_MATES:
        return "session"
    return "session" if tokens & _SESSION_WORDS or {"biometric", "token"} <= tokens else ""


def stored_level(name: str, value: str, beside: bool = False) -> str | None:
    """저장 값의 이름과 모양으로 본 민감도: "strong"(취약), "weak"(확인필요), None. 흔한 낱말로 된 이름은 값이 키·토큰의 모양일 때만 민감으로 본다.

    비밀값의 이름이어도 상태나 날짜를 적은 값은 None, 암호문이나 해시로 보이는 값은 "weak" 이다. beside: 같은 묶음에 이 값의 IV 가 함께 있다."""
    level = _named_level(name, value)
    if level is None or state_value(name, value):
        return None
    return "weak" if level == "strong" and (unread(name, value, beside) or _label_value(name, value)) else level


def _label_value(name: str, value: str) -> bool:
    """이름이 비밀값의 말로 끝나지 않고(password_label, private_key_alias) 값도 자격증명의 모양이 아닌지. 낱말을 이은 식별자와 한글이 든 글은 화면 문구나 설정이다."""
    text = value.strip()
    if _ends_secret(re.sub(r"\.[a-z0-9]{1,5}$", "", name)) or _PHRASE.match(text):          # password.txt
        return False
    return not looks_secret(text) or re.search(r"[가-힣]", text) is not None or _SLUG.fullmatch(text.strip("_")) is not None or _WORD_LIST.fullmatch(text) is not None


_WORD_LIST = re.compile(r"[A-Za-z]+(?:[,;|] ?[A-Za-z]+)+")


_CARD_NUMBER_NAMES, _CUT_WORDS = {"cardno", "cardnumber"}, {"last", "first", "bin", "prefix", "suffix"}


@lru_cache(maxsize=8192)
def _cut_card(name: str) -> bool | None:
    """카드번호의 이름인지와, 그 가운데 화면에 보이는 일부(cardno_last4)를 뜻하는지. 카드번호의 이름이 아니면 None."""
    tokens = _tokens(name)
    if not tokens & _CARD_NUMBER_NAMES or tokens & (_NAME_STRONG | {"pin"}) - _CARD_NUMBER_NAMES or known.named(name):
        return None
    return bool(tokens & _CUT_WORDS)


known.on_change(_cut_card.cache_clear)


def _named_level(name: str, value: str) -> str | None:
    kind, text = stored_kind(name), value.strip()
    if (noun := log_noun(name)) in _CARD_NOUNS and _SQL_NUMBERS[noun].fullmatch(text):          # 카드번호라고 적은 이름의 번호는 로그와 같이 나누어 적지 않아도 취약이다
        return "weak" if _EPOCH.match(text) else "strong"
    if re.fullmatch(r"\d{4,8}", text, re.A) and (cut := _cut_card(name)) is not None:
        return None if cut else "weak"
    if token_id(name):
        return "weak" if opaque(text) or _UUID.fullmatch(text) else None
    if kind in ("", "strong", "weak"):
        return kind or None
    if kind == "noun":                                  # 줄여 적거나 로마자로 적은 이름: 로그·SQL 의 판정과 같이 값의 모양까지 본다
        return None if not secret_literal(name, text, True) else "weak" if _DOUBTFUL_NOUN.search(_secret_noun(name)) and not KIND_KO.search(name) else "strong"
    if kind == "code":
        return "weak" if re.fullmatch(r"\d{4,8}", text, re.A) else None
    if kind in ("dbkey", "vault"):
        if kind == "dbkey" and key_size(text):
            return "strong"
        return "weak" if key_size(text) or opaque(text) or kind == "dbkey" and len(text) >= 8 and looks_secret(text) else None
    if kind == "key":
        return "strong" if key_size(text) else "weak" if opaque(text) else None
    if kind == "seed":
        return "strong" if _PHRASE.match(text) or looks_secret(text) else "weak" if len(text.split()) >= 3 else None
    if kind == "phrase":
        return "strong" if _PHRASE.match(text) else "weak" if "seed" in name_tokens(name) and key_size(text) else None
    if kind == "authz":                                 # Authorization 머리글: 접두어(Basic, Bearer, Token) 뒤의 값으로 본다
        rest = _SCHEME.sub("", text, count=1)
        if len(rest) < 8 or not looks_secret(rest) or _SLUG.fullmatch(rest):
            return None
        return "strong" if rest != text or opaque(rest) else "weak"
    # 세션·쿠키·인증 헤더: `Basic 값`, `JSESSIONID=값; Path=/` 처럼 이어 적은 조각마다 본다
    pieces = [text, *(p.partition("=")[2] or p for p in re.split(r"[;,&\s]+", text[:VALUE_CHARS]))]
    if not any(len(p) >= OPAQUE_CHARS and looks_secret(p) and not _DATE.match(p) and not _SLUG.fullmatch(p) and not _ANALYTICS_COOKIE.match(p) for p in pieces):
        return None
    return "strong" if kind == "jwt" or not _tokens(name).isdisjoint(_SESSION_NAMES) and not _session_name(name) and not other_token(name) else "weak"          # login_session, auth_session


def loose_level(name: str, value: str) -> str | None:
    """글 가운데(로그 줄, 지운 레코드)에 적힌 이름과 값의 민감도. 흔한 낱말(session, auth, cookie)은 임의로 만든 값일 때만 보고, 코드의 식은 값으로 보지 않는다."""
    kind = stored_kind(name)
    if not kind or not looks_secret(value) or _CODE_VALUE.match(value) or kind == "session" and not opaque(value):
        return None
    return stored_level(name, value)


def sealed_value(text: str) -> bool:
    """암호화한 결과나 키 보관소의 위치를 적은 표기인지 (ENC(…), vault:v1:…, {cipher}…, keystore:별칭)."""
    return _SEALED_FORM.fullmatch(unquote(text) if "%" in text else text) is not None


# 로그 후킹 스크립트(logging_android.js, logging_ios.js)도 같은 판단을 한다: meaningful, looks_secret, opaque, sealed_value, hashed_value 를 고치면 함께 고친다
def hashed_value(text: str) -> bool:
    """비밀번호를 해시하거나 암호화한 결과의 모양인지: 해시 함수의 표기, 16진수·base64 해시, 그 앞뒤에 salt·반복 횟수를 이어 적은 값(반복:salt:해시)."""
    def digest(part: str) -> bool:
        raw = unbase64(part)
        # 채움(=)이 없으면 해시의 길이(16·20·28바이트)이거나 40자 이상일 때만 본다. 24자나 32자는 임의로 만든 비밀번호일 때가 많다
        return _DIGEST_HEX.fullmatch(part) is not None \
            or raw is not None and len(raw) >= 16 and plain_text(raw) is None and (part.endswith("=") or (len(part) in (22, 27, 38) or len(part) >= 40) and part[:2] != "0x" and opaque(part))
    return _HASH_FORM.fullmatch(text) is not None or any(digest(part) for part in re.split(r"[:$.|]", text) if len(part) >= 22)


def _binary(part: str) -> int:
    """16진수나 base64 로 적은, 글이 아닌 자료의 바이트 수. 그런 표기가 아니거나 번호이거나 풀면 읽을 수 있는 글이면 0."""
    if part.isdigit() or not (hexed := len(part) >= 16 and _HEX_ONLY.fullmatch(part)) and _NOT_BINARY.fullmatch(part):
        return 0
    raw = bytes.fromhex(part) if hexed else unbase64(part)
    return len(raw) if raw and plain_text(raw) is None else 0


def _listed_bytes(value: Any, least: int = 16) -> bytes | None:
    """바이트 배열을 숫자로 적은 값([-75, -38, …])이면 그 바이트, 아니면 None."""
    if isinstance(value, str):
        value = json.loads(value) if len(value) <= VALUE_CHARS and _BYTE_LIST.fullmatch(value.strip()) and not re.search(r"-?\b0\d", value) else None
    if not isinstance(value, list) or not least <= len(value) <= VALUE_CHARS or not all(type(n) is int and -128 <= n <= 255 for n in value):
        return None
    return bytes(n & 255 for n in value)


def _made(text: str, chosen: bool) -> bool:
    """이름이나 옆의 IV 가 암호문·해시라고 말하는 값이 정말 그런 모양인지. chosen: 원문이 짧은 값(비밀번호, 번호). 사람이 정한 긴 비밀번호도 base64 에 쓰는 글자로만 되어 있을 수 있다."""
    if chosen and _ONE_BLOCK.fullmatch(text):
        return plain_text(unbase64(text, short=True) or b"") is None
    size = _binary(text) if _shaped(text) else 0
    return size >= (32 if not chosen else 8 if _HEX_ONLY.fullmatch(text) else 16) or size in (16, 28)          # 한 블록, IV 와 태그를 붙인 짧은 암호문


def _shaped(text: str) -> bool:
    """16진수나 base64 로 적었다고 볼 수 있는 글인지. 낱말을 이어 붙인 글은 아니다."""
    return _HEX_ONLY.fullmatch(text) is not None or re.search(r"[+/=]", text) is not None or opaque(text) and (len(text) % 4 == 0 or len(text) in (22, 27, 38) or len(text) >= 40)


def _issued_head(head: bytes) -> bool:
    """서버가 만든 토큰의 앞부분인지: 앞 세 바이트가 0 이거나, 글이 있거나, 길이를 적고 그만큼의 글을 적었다(protobuf)."""
    return head[:3] == b"\0\0\0" or _READABLE_HEAD.search(head) is not None \
        or any(3 <= size < len(head) - at and head[at - 1] & 7 == 2 and all(0x21 <= c <= 0x7e for c in head[at + 1:at + 1 + size]) for at, size in enumerate(head) if at)


def _fernet(text: str) -> bool:
    """Fernet 의 암호문인지: 판 번호 0x80, 시각, IV, 블록 단위의 암호문, HMAC 을 이어 base64url 로 적는다."""
    raw = unbase64(text) if text.startswith("gA") else None
    return raw is not None and raw[0] == 0x80 and len(raw) >= 73 and len(raw) % 16 == 9


def _joined(whole: str, parts: list[str], chosen: bool) -> bool:
    """IV 와 암호문(과 인증 태그)을 이어 적은 값인지. 둘로 된 값은 IV 가 앞에 있을 때만 그렇게 본다: `키:비밀값`, `세션:토큰` 도 임의의 값 둘을 이은 것이다."""
    sizes = [_binary(p) for p in parts]
    if chosen and len(parts) in (3, 4) and sum(n in (12, 16) for n in sizes) >= 2:          # 인증번호나 PIN 의 암호문은 몇 바이트뿐이다
        return all(n or _B64_SHORT.fullmatch(p) or _HEX_ONLY.fullmatch(p) for n, p in zip(sizes, parts))
    if not 2 <= len(parts) <= 4 or min(sizes) < 12 or {12, 16}.isdisjoint(sizes) or sum(sizes) < 28:
        return False
    issued = "." in whole and not re.search(r"[+/=]", whole) and sizes[-1] in _ISSUED_SIZES          # 식별자.비밀값
    return chosen or len(parts) > 2 or sizes[0] in (12, 16) and sizes[1] >= 28 and not issued


def cipher_shape(text: str, beside: bool = False, chosen: bool = False, made: bool = False) -> bool:
    """암호화한 결과의 모양인지: 암호문이라고 적은 표기, IV 와 암호문을 이어 적은 값, 토큰의 크기가 아닌 표준 base64·16진수 덩어리.

    임의로 만든 토큰과 암호문은 크기가 같으면 값만으로 가를 수 없으므로(_ISSUED_SIZES) 암호문으로 보지 않는다. beside: IV 가 옆에 있거나 이름이 암호문을 뜻해 크기를 가리지 않는다.
    chosen: 원문이 짧은 값의 이름, made: 임의의 바이트를 그대로 비밀값으로 쓰는 이름(DB 비밀번호, client secret)."""
    text = text.strip("\"'")
    body = text.strip()
    if sealed_value(body) or _fernet(body):
        return True
    if re.search(r"%(?:2[BbFf]|3[Dd])", body):
        body = unquote(body)
    if (listed := _listed_bytes(body)) is not None:
        return plain_text(listed) is None
    wrapped = "\n" in text                              # 안드로이드의 Base64.DEFAULT 는 줄을 나누고 끝에도 줄바꿈을 붙인다
    whole = re.sub(r"\r?\n", "", body)
    parts = [p for p in _CIPHER_JOINT.split(whole.lstrip("[")) if p] if len(whole) <= VALUE_CHARS else [whole]
    if len(parts) == 1 and re.search(r"[+/=]", whole):  # 표준 base64 에는 - 와 _ 가 없다
        parts = [p for p in re.split(r"[-_]", whole) if p]
    if len(parts) > 1 and re.fullmatch(r"[vV]?\d{1,2}", parts[0]):          # v1:IV:암호문
        parts = parts[1:]
    if len(parts) != 1:
        return _joined(whole, parts, chosen or beside)
    whole = parts[0]
    size = _binary(whole)
    if beside:
        return _made(whole, chosen)
    if _HEX_ONLY.fullmatch(whole):
        return size > 64
    if size < 28 or (raw := unbase64(whole)) is None:
        return False
    if re.search(r"[-_]", whole) or not (wrapped or re.search(r"[+/]|=$", whole)):
        return False
    if size in _ISSUED_SIZES and (not wrapped or made and size in KEY_SIZES):
        return False
    return not _issued_head(raw[:24]) and (chosen or wrapped or size % 16 == 0 or size >= 44)


def _bare_noun(words: list[str]) -> str:
    """암호화나 해시를 뜻하는 낱말을 뺀 이름의 비밀값. 한글 낱말이 앞에 붙은 영문 이름(회원 otp_enc)은 영문만 다시 읽는다."""
    rest = [w for w in (_SEALED_SAID.sub("", w).replace("암호화용", "").removeprefix("비암호화").removeprefix("미암호화") for w in words if w not in _SEALED_NAMES) if w]
    return _secret_noun("_".join(rest)) or _secret_noun("_".join(w for w in rest if w.isascii()))


@lru_cache(maxsize=8192)
def _chosen_name(name: str) -> bool:
    """사람이 정하는 값(비밀번호, PIN)의 이름인지. 암호 키로 쓰는 passphrase 와 key 는 16진수나 base64 여도 비밀값 그대로이다."""
    noun, words = _bare_noun(name_tokens(name)), _tokens(_SEALED_SAID.sub("", name))
    return (_PASSWORD_NAMES.search(noun) is not None or "핀번호" in noun or not words.isdisjoint({"pin", "pincode", "password", "passwd", "pwd", "pw", "passcode"})) \
        and not noun.endswith(("passphrase", "key")) and words.isdisjoint({"passphrase", "key"})


def mask_run(text: str) -> re.Match[str] | None:
    """일부를 가린 값에서 가린 자리. 가리지 않은 토큰이 함께 있으면(서*늘|<토큰>) None."""
    text = text[:VALUE_CHARS]
    run = _MASK_RUN.search(text) or (_X_RUN.search(text) if _MASKED_DATA.fullmatch(text) else None)
    return None if run is None or any(len(p) >= OPAQUE_CHARS and opaque(p) for p in _MASK_SPLIT.split(text)) else run


def _sealed_name(name: str, words: list[str]) -> tuple[bool, bool]:
    """이름이 값을 (암호문이나 해시, 그 가운데 해시)라고 말하는지. enc_key 는 암호화한 키가 아니라 암호화에 쓰는 키일 때가 많고, api_key_hash 는 키의 해시이다.
    enc_api_key 의 api key 는 암호화에 쓰는 키가 아니므로 암호화한 값이고, session_enc_key 는 암호화에 쓰는 키이다."""
    said = {i for i, w in enumerate(words) if w in _SEALED_NAMES}
    at = max((i for i, w in enumerate(words) if w == "key"), default=-1)
    issued = min((i for i, w in enumerate(words) if w in ("api", "session")), default=-1)
    marked = bool(said) and (at < 0 or max(said) > at or not {"encrypted", "sealed"}.isdisjoint(words) or min(said) < issued) \
        or _SEALED_KO.search(name) is not None and (at < 0 or issued >= 0 or _KEY_USE.search(name) is None)
    return marked, marked and (not _HASH_NAMES.isdisjoint(words) or _HASH_KO.search(name) is not None)


def sealed_key(name: str) -> bool:
    """이름이 암호화하거나 해시한 값이라고 말하는지. enc_key 는 암호화에 쓰는 키라서 바이트를 그대로 출력한 글도 키 그대로이다."""
    return _sealed_name(name, name_tokens(name))[0]


def sealed_as(name: str) -> str:
    """바이트를 그대로 출력하거나 뒤를 자른 값의 까닭. 이름이 해시라고 말하면 해시이다."""
    return HASH_NOTE if not _HASH_NAMES.isdisjoint(name_tokens(name)) or _HASH_KO.search(name) else SEALED_NOTE


@lru_cache(maxsize=8192)
def _ends_secret(name: str) -> bool:
    """이름이 비밀값 자체를 뜻하는 말로 끝나는지 (user_password, 비밀번호). password_label, token_expires_in 은 아니다."""
    last = _word_end(name_tokens(name))
    return bool(_secret_noun(name)) or last in _NAME_WORDS - _STATE_NAMES - {"id", "code"} or not last.isascii() and bool(_secret_noun(last))          # password_field_id, pin_error_code / 암호화 비밀번호


def _number_ends(name: str, words: list[str]) -> bool:
    """이름에 적은 숫자가 비밀값인지. 앞에 암호화를 뜻하는 말이 붙거나 알고리즘으로 끝나도 숫자를 그대로 적었으면 원문이다 (enc_sms_code, pin_md5, 저장된 암호화 비밀번호)."""
    if words[-2:] == ["hash", "code"]:          # hashCode() 의 결과
        return False
    if _ends_secret(name) or _chosen_name(name) and _SEALED_SAID.search(words[-1]):          # password 해시
        return True
    return words[-1] not in _SEALED_NAMES and _SEALED_SAID.search(words[-1]) is None and bool(_bare_noun(words))


def _typed_name(name: str) -> bool:
    """값을 사람이 정하는 비밀번호·PIN·passphrase 의 이름인지. 그 값은 낱말이나 문장, 날짜일 수도 있다."""
    return _ends_secret(name) and (_chosen_name(name) or not _tokens(name).isdisjoint({"passphrase", "phrase", "secret", "credential", "credentials"}))


def unread(name: str, value: str, beside: bool = False) -> str:
    """비밀값의 이름이지만 평문이라고 볼 수 없는 값의 까닭(증적에 적는 말). 평문이거나 가를 수 없으면 빈 문자열. 점검자가 지정한 이름은 그대로 비밀값으로 본다."""
    words, text = name_tokens(name), value.strip()
    if known.named(name) or not words or not text:
        return ""
    if words[-1] in _SEAL_PARTS:
        return SEAL_PART_NOTE
    if mask_run(text) or len(text) <= 100 and _HOLDER.fullmatch(text):
        return MASKED_NOTE
    if _public_key(text):
        return PUBLIC_NOTE
    keyed = "key" in words and _tokens(name).isdisjoint({"api", "session"})
    marked, hashed = _sealed_name(name, words)
    marked = marked or _KEY_USE.search(name) is not None and _binary(text) not in (0, 16, 24, 32)          # 암호화 secretKey: 키로 쓰는 크기가 아니면 암호화한 값이다
    if marked and "api" in words and _ISSUER_HEAD.match(text):
        marked = hashed = False
    noun = _bare_noun(words)
    numbered = _DIGIT_NOUNS.search(noun) is not None
    chosen = numbered or _chosen_name(name)
    if _HASH_FORM.fullmatch(text) or hashed and (hashed_value(text) or _made(text, chosen) or _CUT_HASH.fullmatch(text) or _hash_code(text) and (not numbered or text[0] == "-")):
        return HASH_NOTE
    if marked or not keyed:
        made = not _DB_KEY_WORDS.isdisjoint(words) or not {"passphrase", "secret"}.isdisjoint(words)
        sealed = cipher_shape(value, marked or beside and not keyed, chosen, made)
    else:
        about = not {"encrypted", "sealed", "enc"}.isdisjoint(words)          # enc_api_key: 키로 쓸 수 없는 크기이면 암호화한 키이다
        sealed = about and _binary(text) >= 40 and _binary(text) != 64 and _shaped(text) or sealed_value(text) or _CIPHER_JOINT.search(text) is not None and cipher_shape(text) or _wrapped_key(text)
    if sealed or numbered and _made(text, True):
        lone = not (marked or beside or keyed or chosen) and not sealed_value(text) and _B64_BODY.fullmatch(re.sub(r"\s", "", text))
        return BLOB_NOTE if lone else SEALED_NOTE
    if _chosen_name(name) and _DB_KEY_WORDS.isdisjoint(words) and hashed_value(text):          # DB 비밀번호는 임의의 바이트를 base64 로 적은 키일 때가 많다
        return HASH_NOTE
    if _FRONT_NAMES.search("_".join(words)) and re.fullmatch(r"\d{6}-?\d?", text, re.A) and born(text.replace("-", "").ljust(7, "1")):          # 뒷자리 일곱 숫자는 날짜가 아니다
        return FRONT_NOTE
    if len(text) <= 64 and _typed_name(name) and (_about_text(name, text) or re.search(r"\d", text) and seal_method(text)) or sealed_named(name) and _about_seal(name, text):          # password_hash=SHA-256: 값 대신 적은 방법
        return WORDS_NOTE
    if _COUNT.fullmatch(text) and (_ISSUED_NOUN.search(noun) and len(text) <= 8 or not _number_ends(name, words) and len(words) > 1 and not _DIGIT_NOUNS.search("_".join(words))) and not _tells_when(name):
        return COUNT_NOTE
    if len(words) > 1 and _when(text) and not _number_ends(name, words):
        return DATE_NOTE
    numbered = _SESSION_NUMBER.fullmatch(text) is not None and _session_name(name)
    return "" if not (numbered or _kindless(name)) or _STATED.match(text) or _seen(text) else SESSION_NOTE if numbered else KIND_NOTE


def _public_key(text: str) -> bool:
    """앱에 넣어 배포하는 공개 식별자의 형식인지: 통신 점검과 같은 규칙의 키(Google API 키 등)와, 값에 공개용이라고 적힌 토큰(role 이 anon 인 JWT, Mapbox 의 pk.)."""
    from ..flows.masking import PUBLIC_API_KEY_RX

    text = _SCHEME.sub("", text, count=1) if text[:1] in "Bb" else text
    return text[:2] in ("AI", "pk") and PUBLIC_API_KEY_RX.match(text) is not None or public_from(text, 0, len(text)) == 0


def public_from(text: str, start: int, end: int) -> int:
    """text[start:end] 가 값에 공개용이라고 적힌 토큰이면 그 시작(pk. 까지), 아니면 -1. Bearer 뒤에 적은 토큰도 본다."""
    from .source_grep import public_token

    at = text.find("eyJ", start, end)
    if at < 0:
        return -1
    at -= 3 * (text[max(0, at - 3):at] == "pk." and not re.match(r"[\w.\-]", text[max(0, at - 4):at - 3]))
    return at if public_token(text[at:end].rstrip(".=")) else -1


@lru_cache(maxsize=8192)
def _session_name(name: str) -> bool:
    """이름에서 비밀값을 뜻하는 말이 session 뿐인지 (session_id, firstSessionId)."""
    return not _tokens(name).isdisjoint(_SESSION_NAMES) and _tokens(name).isdisjoint(_LOGIN_SESSION)


@lru_cache(maxsize=8192)
def _kindless(name: str) -> bool:
    """이름이 토큰, 세션, auth 라고만 하고 무엇에 쓰는지 말하지 않는지 (token, user_token, session_id). access_token, login_session 과 쿠키의 이름은 아니다."""
    noun, words = _bare_noun(name_tokens(name)) or _secret_noun(name), _tokens(name)
    if token_id(name):
        return True
    if noun not in ("token", "토큰", "session") or known.named(name) or KIND_KO.search(name) or "authorization" in words:
        return False
    return _session_name(name) or sensitive_name(name) != "strong" and (noun != "session" or words.isdisjoint(_SESSION_NAMES))


# 무엇에 쓰는 토큰인지 우리말로 적은 이름 (_STRONG_PAIRS 의 access, refresh, login, auth, session)
KIND_KO = re.compile(r"(?<![미비])(?:액세스|엑세스|접근|리프레시|갱신|로그인|인증|세션|(?<![A-Za-z])(?i:access|refresh|login|auth|session))[\s_\-]?토큰")
_STATED = re.compile(r"(?i:bearer|basic)\s+\S|eyJ[\w\-]{10,}\.[\w\-]{10,}", re.A)          # 값이 로그인 토큰의 형식이면 이름을 보지 않는다


def _seen(text: str) -> bool:
    """점검자가 등록했거나 통신에서 본 값 그대로인지."""
    return any(not m.hashed and (m.start, m.end) == (0, len(text)) for m in known.find(text))


_FRONT_NAMES = re.compile(r"rrn|jumin|주민")
_ISSUED_NOUN = re.compile(r"(?:^|\s)(?:token|jwt|bearer|authorization|session)$|토큰$")          # 서버가 임의로 만들어 숫자 몇 자리일 수 없는 값의 이름


def _hash_code(text: str) -> bool:
    """hashCode() 의 결과로 보이는 정수인지. 여덟 자리까지와 차례대로 적은 숫자는 사람이 정한 비밀번호일 수 있다."""
    return re.fullmatch(r"-\d{4,19}", text) is not None or re.fullmatch(r"(?!123456789|987654321)[1-9]\d{8,9}", text) is not None and int(text) < 1 << 31


def _when(text: str) -> bool:
    return len(text) <= 64 and (_WHEN.fullmatch(text) or _WHEN_TEXT.fullmatch(text)) is not None


def _wrapped_key(text: str) -> bool:
    """암호화한 키의 크기인지. DER 로 적은 개인키(0x30)와 글자·숫자로만 된 비밀값은 원문이다."""
    text = re.sub(r"\r?\n", "", text)
    raw = unbase64(text) if re.search(r"[+/=]", text) and not re.search(r"[-_]", text) else None
    return raw is not None and len(raw) in _WRAPPED_SIZES and plain_text(raw) is None and raw[:1] != b"\x30"


def _word_end(words: list[str]) -> str:
    """이름의 마지막 낱말. 끝의 번호와 판 번호는 세지 않는다 (password2, token_v3)."""
    return next((w for w in reversed(words) if not w.isdigit() and w != "v"), "")


_OBJECT_NAME = re.compile(r"(?:[a-z_]\w*\.)+[A-Z][\w$]*@[0-9a-f]{1,8}", re.A)          # 객체를 그대로 글로 바꾼 값: com.example.LoginSession@1a2b3c4d


def state_value(name: str, value: str) -> bool:
    """비밀값의 이름 아래 적은 상태나 성질인지: Y·N 같은 한두 글자(password_yn), 상태를 뜻하는 말(pin_status=REGISTERED), 종류와 길이(password_type=PIN6),
    시각(password_change_dt=20260102103055), 가린 번호(rrn=900101-1******)."""
    words, text = name_tokens(name), value.strip()
    if known.named(name) or not words:
        return False
    if len(text) <= 2 or _OBJECT_NAME.fullmatch(text):
        return True
    if (run := mask_run(text)) and _mostly_masked(text) and not _chosen_name(name) and (_MASKED_DATA.fullmatch(text) or re.search(r"[가-힣@]", text) or len(text[run.start():]) - len(text[run.start():].lstrip(run[0][-1])) > 3):
        return True
    own = _ends_secret(name)
    if not own and _plain_address(text):
        return True
    if len(text) > 64:
        return False
    if re.fullmatch(r"\d{3}", text) and not _chosen_name(name) and not _DIGIT_NOUNS.search(_secret_noun(name)):
        return True
    if _about_text(name, text):
        return not _typed_name(name) and (own or not _own_words(name, text))
    if len(words) == 1:
        return False
    if _STATE_FORM.fullmatch(text) and (words[-1] in _STATE_NAMES or _ABOUT_ITEM.search(name.strip())) and not re.search(r"[a-z]\d", text):          # Dragon99 는 비밀번호일 수 있다
        return True
    if own:
        return False
    last = words[-2] if words[-1] in ("in", "on") else _word_end(words)          # token_expires_in
    if _NUMBER.match(text) and len(text) < 16 and last in _COUNT_NAMES or _SQL_ABOUT.fullmatch(text):
        return True
    return _when(text) and (len(text) > 10 or _tells_when(name))          # 날짜만 적은 값은 생일로 정한 비밀번호와 같을 수 있다


def _mostly_masked(text: str) -> bool:
    """가린 글자가 넷에 하나 이상인지. 카드번호의 끝 세 자리만 가린 값은 원문을 거의 알 수 있다. 이메일은 @ 앞만 센다."""
    text = text.partition("@")[0]
    masked = len(re.findall(r"[*•●∙·○■＊xX]", text))
    return 4 * masked >= len(re.findall(r"\w", text)) + len(re.findall(r"[*•●∙·○■＊]", text))


def _own_words(name: str, text: str) -> bool:
    """이름이 무엇을 적은 항목인지 말해 주지 않고, 글도 비밀값을 가리키는 말 없이 쓴 문장인지 (secret_answer=우리 집 강아지 이름)."""
    return _STATE_NAMES.isdisjoint(name_tokens(name)) and not _ABOUT_ITEM.search(name.strip()) and not _WORDS.fullmatch(text) and not re.search(r"비밀번호|암호|인증|로그인", text) and _NAME_WORDS.isdisjoint(name_tokens(text))


def _about_text(name: str, text: str) -> bool:
    """값이 아니라 상태나 안내를 적은 글인지 (REGISTERED, 비밀번호를 입력하세요)."""
    return _sentence(name, text) or _WORDS.fullmatch(text) is not None and text.isascii() and _STATE_WORDS.issuperset(name_tokens(text))


def _plain_address(text: str) -> bool:
    """자격증명이 없는 주소나 파일의 경로인지 (password_reset_url)."""
    return len(text) <= 400 and _LINK.search(text) is not None and not re.search(r"[@?#=\s]", text) and not any(opaque(p) for p in re.split(r"[/.]", text))


def _sentence(name: str, text: str) -> bool:
    """비밀값의 이름 아래 적은 안내 문장인지 (password_policy_text=영문, 숫자를 섞어 8자 이상). 낱말 여럿으로 된 비밀값(복구 문구, passphrase)과 값이 든 문장은 아니다."""
    parts = text.split()
    if len(parts) < 2 or stored_kind(name) in ("seed", "phrase") or not _tokens(name).isdisjoint({"passphrase", "phrase", "mnemonic"}):
        return False
    if any(looks_secret(p.strip(_VALUE_EDGE + ".!?")) and re.search(r"\d", p) for p in parts):
        return False
    known_words = sum(w in _STATE_WORDS for w in name_tokens(text))
    return label_text(text) or known_words == len(parts) or len(parts) >= 3 and (re.search(r"[가-힣]", text) is not None or 2 * known_words >= len(parts))


def seal_owners(items: Iterable[tuple[str, Any]]) -> frozenset[tuple[str, ...]]:
    """같은 묶음에 IV 를 함께 적은 값의 이름들 (access_token_iv → access_token). 이름이 iv 뿐이면 그 묶음의 값 모두를 뜻하는 ().

    IV 의 크기(8–16바이트)인 값만 센다. 이름이 nonce 뿐인 값은 로그인 요청의 일회용 값일 수 있어 세지 않는다."""
    found = set()
    for name, value in items:
        words = name_tokens(name) if len(name) <= 100 else []
        if not {"iv", "nonce"}.isdisjoint(words) and words != ["nonce"] and _iv_value(value):
            found.add(tuple(w for w in words if w not in ("iv", "nonce")))
    return frozenset(found)


def _iv_value(value: Any) -> bool:
    if not isinstance(value, bytes):
        listed = _listed_bytes(value, 8)
        value = listed if listed is not None else bytes(_binary(value.strip())) if isinstance(value, str) and len(value) <= 100 and _shaped(value.strip()) else b""
    return 8 <= len(value) <= 16


def spoken_secret(value: str) -> bool:
    """문장으로 적은 자격증명(`password is 값`)의 값인지: 글자와 숫자가 섞인 한 덩어리. 안내 문구·기술 설명에 나오는 알고리즘·형식·길이 조건, 해시·암호문은 아니다."""
    return bool(re.search(r"[A-Za-z]", value) and re.search(r"\d", value)) and looks_secret(value) and not _DATE.match(value) \
        and not _NOT_SPOKEN.fullmatch(value) and not _CODE_VALUE.match(value) and not hashed_value(value) and not sealed_value(value)


def label_text(value: str) -> bool:
    """화면 문구의 모양인지: 항목 이름 그대로이거나(Password, 비밀번호), 문장·안내 문구(비밀번호를 입력하세요, Enter 8-20 characters)."""
    text = value.strip()
    if _WORDS.fullmatch(text):
        return stored_kind(text) in ("strong", "weak")
    words = text.split()
    if len(words) < 2 or _PHRASE.match(text) or any(opaque(w) or re.search(r"\d{4}", w) for w in words):
        return False
    return re.search(r"[가-힣]", text) is not None or text[-1] in ".…:" or len(words) >= 3 and (text[0].isupper() or text[-1] in "!?") \
        or any(w.lower().strip(".,:!?") in _NAME_WORDS for w in words)


def key_note(name: str, value: str, beside: bool = False) -> str:
    """증적 줄 끝에 붙이는 말: 평문으로 볼 수 없는 까닭, 키를 뜻하는 이름의 값이 암호 키 크기라는 사실."""
    kind = stored_kind(name)
    if kind in ("strong", "weak", "noun") and (note := unread(name, value, beside)):
        return f" ({note})"
    size = key_size(value) if kind in ("dbkey", "vault", "key") else 0
    return f" ({DB_KEY_NOTE if kind != 'key' else '암호 키'} 추정, {size}바이트)" if size else ""


def unbase64(text: str, short: bool = False) -> bytes | None:
    """base64·base64url 문자열을 푼 바이트. 형식이 아니면 None. 임의의 낱말과 구분할 수 있는 자리(Basic 뒤)에서는 short 로 16자 미만도 푼다."""
    if not (_B64_SHORT if short else _B64_BODY).fullmatch(text):
        return None
    body = text.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return binascii.a2b_base64(body + "=" * (-len(body) % 4))
    except binascii.Error:
        return None


def key_size(value: str) -> int:
    """암호 키 하나의 16진수·base64 표기이면 키의 바이트 수, 아니면 0."""
    text = value.strip()
    if m := _KEY_HEX.match(text):
        size = len(m.group(1)) / 2
        return int(size) if size in KEY_SIZES else 0
    raw = unbase64(text)
    return len(raw) if raw is not None and len(raw) in KEY_SIZES and (text.endswith("=") or opaque(text)) else 0


def opaque(value: str) -> bool:
    """임의로 만든 값(토큰, 키, 해시)의 모양인지: 글자와 숫자가 자주 바뀌는 한 덩어리. 낱말을 이어 붙인 이름·경로·날짜·판 번호는 아니다."""
    text = value.strip()[:400]
    if len(text) < OPAQUE_CHARS or not looks_secret(text) or _DATE.match(text):
        return False
    runs = _LETTER_RUN.findall(text)
    return text.isascii() and text.isdigit() or bool(runs) and sum(map(len, runs)) <= 3.5 * len(runs)


@lru_cache(maxsize=8192)
def _personal_kinds(name: str) -> tuple[tuple[str, re.Pattern[str]], ...]:
    parts = name_tokens(name)
    tokens, joined = set(parts), "".join(parts)
    return (*((desc, rx) for names, desc, rx in _PERSONAL_NAMES if tokens & names or joined in names),
            *((desc, rx) for sets, desc, rx in _PERSONAL_SETS if not tokens & _PERSONAL_META and any(words <= tokens for words in sets)))


def _network_address(name: str, text: str) -> bool:
    """이름이나 값이 서버·기기의 주소를 뜻하는지. 국내 주소의 모양이면 이름과 관계없이 사람의 주소로 본다."""
    if len(text) > 200 or _POSTAL_KO.search(text):
        return False
    rest = _NETWORK_VALUE.sub(" ", text)
    return bool(_tokens(name) & _NETWORK_NAMES) or rest != text and not _POSTAL.match(rest.strip())


def personal_name(name: str, value: str) -> str | None:
    """개인정보를 뜻하는 키·컬럼 이름이고 값의 형태도 맞으면 그 종류. 자격증명 이름은 sensitive_name 이 맡는다."""
    text = value.strip()
    if masked := mask_run(text) is not None:            # 이름만 가린 주소처럼 나머지는 읽을 수 있다
        text = " ".join(w for w in text.split() if not mask_run(w))
        if len(text) < 2:
            return None
    for desc, value_rx in _personal_kinds(name) if text.lower() not in _BLANKS else ():
        if masked and desc != ADDRESS:
            continue
        if value_rx.search(text) and not (desc == "신원 정보" and _NOT_PERSON.match(text)) and not (desc == ADDRESS and _network_address(name, text)):
            return desc
    if (m := _PERSONAL_KO.search(name)) and not (m.group(0) == ADDRESS and _network_address(name, text)) and not (masked and m.group(0) != ADDRESS):
        return m.group(0)
    tokens = set(name_tokens(name))
    if tokens & {"ci", "di"} and re.fullmatch(r"[A-Za-z0-9+/]{86}==|[A-Za-z0-9+/]{63}[A-Za-z0-9+/=]", text) and opaque(text):
        return "본인확인 연계정보(CI·DI)"
    return None


def lone_gender(kind: str, name: str, value: str, parent: str = "") -> bool:
    """값 하나만으로는 사람의 성별인지 알 수 없는 표기인지 (`sex = M`). parent: 이름을 담은 객체나 표의 이름."""
    return kind == GENDER and _GENDER_MARK.fullmatch(value.strip()) is not None and not (_tokens(name) | _tokens(parent)) & _PERSON_WORDS


# 로그·저장소 후킹 스크립트의 userNumber 와 같은 판단이다
@lru_cache(maxsize=8192)
def user_number(path: str) -> bool:
    """전화번호의 이름이 사용자의 것이라고 말하는지 (user_phone, `user.phone`). 전화번호라는 말뿐인 이름은 그것을 담은 객체나 표의 이름을 본다."""
    for part in reversed(re.split(r"[.?]", path)):
        words = {w for w in _tokens(_PHONE_KO.sub("", part)) if not w.isdigit()} - _PHONE_WORDS
        if words & _USER_WORDS or words - _USER_MATES:
            return words <= _USER_MATES
    return False


@lru_cache(maxsize=8192)
def _login_kind(name: str) -> str:
    """로그인한 앱이 남기는 항목의 이름인지: "id"(사용자 식별자·이름·로그인 시각), "flag"(로그인 여부), ""."""
    parts = name_tokens(name.rpartition(".")[2])         # flutter.user_id, com.example.USER_ID
    joined = "_".join(parts)
    if _NO_LOGIN & set(parts[:-1]):
        return ""
    return "id" if _LOGIN_ID.fullmatch(joined) else "flag" if _LOGIN_FLAG.fullmatch(joined) else ""


def login_sign(name: str, value: str, parent: str = "") -> bool:
    """로그인해서 사용한 앱이라는 흔적인지. parent: 이름을 담은 객체나 표의 이름 (`user` 안의 `id`)."""
    kind = _login_kind(name) or (_login_kind(f"{parent}_{name}") if parent else "")
    text = value.strip()
    if kind == "flag":
        return text.lower() in ("true", "1", "y", "yes")
    return kind == "id" and len(text) <= 200 and text.lower() not in _BLANKS and not _NO_USER.fullmatch(text) and not _NOT_PERSON.match(text)


def meaningful(value: str, name: str = "") -> bool:
    """비밀값일 수 있는 저장 값인지. 빈 값, 참·거짓, 두 자리 이하 숫자, 시각(epoch), 이미 가려진 값은 제외.

    name: 값의 이름. 계좌번호처럼 번호를 뜻하는 이름이면 시각과 자릿수가 같은 숫자도 번호로 보고, 만료일처럼 시각을 뜻하는 이름이면 날짜는 제외한다.
    """
    text = value.strip().strip("\"'").strip()
    if text.lower() in _BLANKS or _MASKED.match(text) or _WHEN.fullmatch(text) and _tells_when(name):
        return False
    if _NUMBER.match(text):
        return len(re.sub(r"\D", "", text)) >= 3 and not (_EPOCH.match(text) and not _means_number(name))
    return True


def _tells_when(name: str) -> bool:
    """시각을 뜻하는 말로 끝나는 이름인지 (passwordExpiresOn, token_updated_at, 비밀번호 변경일)."""
    words = name_tokens(name)
    words = words[:-1] if words[-1:] == ["on"] else words
    return len(words) > 1 and words[-1] in _TIME_NAMES - {"last"} or _WHEN_KO.search(name.strip(" \t\"':=")) is not None


def _means_number(name: str) -> bool:
    tokens = set(name_tokens(name))
    return not tokens & _TIME_NAMES and (bool(tokens & _ACCOUNT_NAMES) or bool(tokens & _CODE_NAMES) and tokens <= _NAME_WORDS)


def looks_secret(value: str) -> bool:
    """자격증명일 수 있는 모양의 값인지: 글자 종류가 섞인 한 덩어리이거나 네 자리 이상의 숫자. 낱말·문장·주소·자리표시자·시각은 아니다.

    이름만 보고는 화면 문구나 설정 항목과 구분할 수 없는 자리(XML·CSV·객체 안)의 판정에 쓴다.
    """
    text = value.strip()[:400]
    if len(text) < 4 or re.search(r"\s", text) or _PLACEHOLDER.match(text) or _LINK.search(text) or _EPOCH.match(text) or _CLASS_NAME.fullmatch(text):
        return False
    if _WORDS.fullmatch(text):
        return len(text) >= 16 and len(re.findall(r"[a-z][A-Z]", text)) >= 3
    return True


def _loose_value(text: str, start: int, at: int) -> tuple[int, bool]:
    """이름과 구분자(start–at) 뒤의 첫 값: (값의 끝, 비밀값일 수 있는지). 빈 값·null·객체의 시작이면 돌려준 위치부터 이어서 찾는다.

    공백 없는 JSON 은 뒤의 항목까지 한 덩어리이므로 첫 값만 떼어 본다. 살펴보는 범위가 정해져 있어 긴 줄에서도 느려지지 않는다.
    """
    limit = min(len(text), at + VALUE_CHARS)
    opening = text[at:at + 1]
    if opening == "[" and (listed := _BYTE_LIST.match(text, at, limit)):
        return listed.end(), True
    if opening in ("{", "["):
        inner = _SPACES.match(text, at + 1, limit).end()
        if text[inner:inner + 1] in (('"', "\\", "}", "") if opening == "{" else ("{", "[", "]", "")):
            return at + 1, False                        # 객체와 객체의 목록은 안쪽의 이름으로 따로 판정
        at = inner if opening == "[" else at
    first = _FIRST_VALUE.match(text, at, limit)
    value, end = first.group(first.lastgroup), first.end()
    if first.lastgroup == "bare" and not value:
        if at >= limit or _BLANK_AFTER.match(text, at, limit):
            return at + 1, False
        end = _VALUE_RUN.match(text, at, limit).end()
        value = text[at:end]
    elif scheme := _SCHEME.match(value):                # `Bearer 값`: 접두어 뒤의 값으로 판단
        value = value[scheme.end():]
        if first.lastgroup == "bare" and not value:
            more = _FIRST_VALUE.match(text, _SPACES.match(text, end, limit).end(), limit)
            value, end = more.group(more.lastgroup), more.end()
    if text[end:end + 1] in (")", "]") and value.count(shut := {")": "(", "]": "["}[text[end]]) > value.count(text[end]) and not value.startswith(shut):          # ENC(…)
        value, end = value + text[end], end + 1
    value = _trimmed(value) or value
    return max(end, at + 1), meaningful(value, name := _whole_name(text, start, at)) and not state_value(name, value)


def _trimmed(value: str) -> str:
    """값의 앞뒤에 붙은 따옴표와 구분 기호를 뺀다. 여는 괄호와 닫는 괄호가 맞으면(ENC(…)) 그대로 둔다."""
    text = value.strip(" \t\"'\\,;")
    return text if re.search(r"[(\[{]", text) and all(text.count(a) == text.count(b) for a, b in ("()", "[]", "{}")) else value.strip(_VALUE_EDGE)


def _whole_name(text: str, start: int, end: int) -> str:
    """이름의 가운데부터 찾은 구간(`password=`)의 온전한 이름(`db_password=`)."""
    return _NAME_LEFT.search(text[max(0, start - 64):start])[0] + text[start:end]


_NAME_LEFT = re.compile(r"[\w가-힣.\-]*\Z")


def _pieces(text: str, size: int = MIB) -> Iterator[str]:
    """긴 글을 줄 경계에서 나눈 조각 (조각 사이에서 시간 상한을 확인하기 위함)."""
    pos = 0
    while pos < len(text):
        end = text.find("\n", pos + size) + 1 or len(text)
        yield text if not pos and end == len(text) else text[pos:end]
        pos = end


def _clean(text: str) -> str:
    """UTF-8 로 저장할 수 없는 문자(짝 없는 서로게이트)를 바꾼 글. JSON 의 \\ud83d 처럼 잘린 이모지에서 나온다."""
    return text if text.isascii() else text.encode("utf-8", "replace").decode("utf-8")


def compile_rules(patterns: list[dict[str, str]] | None) -> list[Rule]:
    """params patterns(없으면 기본 민감 패턴)의 규칙. 저장소 전용 규칙은 기본 패턴을 쓸 때만 더한다 (항목이 찾는 대상을 지정했으면 그대로 따름)."""
    rules = [Rule(PHONE_RX if not patterns and p["desc"] == PHONE else re.compile(p["regex"], re.M), p["desc"], head=_loose_head(p["regex"]) if p["regex"] in _LOOSE else None, named=not patterns and p["desc"] in (RESIDENT, CARD, PHONE))
             for p in (patterns or SENSITIVE_PATTERNS)]
    return rules + ([*STORED_RULES, *PERSONAL_RULES, KNOWN] if not patterns else [])


def counted_name(text: str, at: int) -> bool:
    """번호 바로 앞에 적은 이름이 식별자, 크기, 시각을 뜻하는지 (order_no=4539…). 카드나 전화를 뜻하는 낱말이 함께 있으면 아니다."""
    before = _NAME_BEFORE.search(text[max(0, at - 70):at])
    return before is not None and _counts(before[1])


@lru_cache(maxsize=8192)
def _counts(name: str) -> bool:
    tokens = _tokens(name)
    return not tokens.isdisjoint(_ID_NAMES | _COUNT_NAMES) and tokens.isdisjoint(_NUMBER_NAMES)


def _loose_head(regex: str) -> re.Pattern[str]:
    """`이름 구분자 값` 형태인 기본 패턴에서 이름과 구분자까지의 정규식 (같은 줄에 값이 있어야 한다)."""
    return re.compile(regex.split(r"\s*[:=]")[0] + r"[^\S\n]*[:=][^\S\n]*(?=\S)")


def bounded(rules: Iterable[Rule], edge: str) -> list[Rule]:
    """번호 규칙의 낱말 경계(\\b)를 edge 문자가 이어지지 않는 자리로 바꾼 규칙. `user_01012345678` 처럼 `_` 뒤에 붙은 번호를 이름에서 찾기 위함."""
    return [replace(r, rx=re.compile(r.rx.pattern.replace(r"(?<!\w)", f"(?<!{edge})").replace(r"(?!\w|", f"(?!{edge}|"), r.rx.flags)) if r.rx is PHONE_RX
            else replace(r, rx=re.compile(f"(?<!{edge}){r.rx.pattern[2:-2]}(?!{edge})", r.rx.flags))
            if r.rx.pattern.startswith(r"\b") and r.rx.pattern.endswith(r"\b") else r for r in rules]


@lru_cache(maxsize=32)
def name_rules(rules: tuple[Rule, ...]) -> list[Rule]:
    """이름(파일·키·테이블)에 들어 있는 토큰·개인정보를 찾는 규칙 (16진수 이름의 숫자 토막은 제외)."""
    return bounded(rules, r"[^\W_]")


def excerpt(text: str, limit: int = SHOWN_CHARS) -> str:
    """증적에 적을 값: 원문 그대로 한 줄로 적고 긴 값은 뒤를 줄인다."""
    return single_line(_clean(text[:limit])) + ("…" if len(text) > limit else "")


FILE_RULES = name_rules(tuple(compile_rules(None)))     # 파일 이름에 들어 있는 개인정보·토큰


class _Known:
    """이미 기록한 값의 모음. 같은 값, 기록한 값을 품은 문구, 기록한 값의 일부인 문구를 찾으며 값의 개수에 비례해 느려지지 않는다."""

    HEAD = 8

    def __init__(self) -> None:
        self.values: set[str] = set()
        self.short: set[int] = set()                    # HEAD 자보다 짧은 값의 길이
        self.heads: dict[str, set[int]] = {}            # 앞 HEAD 자 → 그렇게 시작하는 값의 길이
        self.recent: list[str] = []
        self.joined = ""

    def add(self, raw: str) -> None:
        if raw in self.values:
            return
        self.values.add(raw)
        if len(raw) >= self.HEAD:
            self.heads.setdefault(raw[:self.HEAD], set()).add(len(raw))
        elif len(raw) >= 4:
            self.short.add(len(raw))
        if len(raw) >= 4:
            self.recent.append(raw)

    def __contains__(self, raw: str) -> bool:
        if raw in self.values:
            return True
        head = raw[:1000]
        for i in range(len(head) - 3):
            for size in chain(self.short, self.heads.get(head[i:i + self.HEAD], ())):
                if i + size <= len(head) and head[i:i + size] in self.values:
                    return True
        if len(self.recent) > 500:
            self.joined = "\n".join([self.joined, *self.recent])
            self.recent = []
        return any(raw in value for value in self.recent) or raw in self.joined


class Judge:
    """파일 하나의 판정 누적기."""

    def __init__(self, rules: list[Rule], name: str, web: bool = False, stop: Callable[[], bool] | None = None) -> None:
        self.rules = [r for r in rules if r.desc != GOOGLE_KEY] if web else rules
        self.name = name
        self.stop = stop                                # 시간 상한·중단 확인
        self.web = web                                  # 웹 콘텐츠(HTML·JS): 이름과 구분자만으로 찾는 규칙은 확인필요로 낮춘다
        self.findings: dict[tuple[str, ...], dict[str, Any]] = {}
        self.more: dict[str, int] = {}                  # 저장 상한을 넘은 발견의 "수준|종류"별 건수
        self.partial: list[str] = []                    # 이 파일에서 해석하지 못한 부분의 사유
        self.missed = 0                                 # 저장 상한을 넘은 사유의 수
        self.notes: list[str] = []
        self._known = _Known()                          # 기록한 문구와, 문구에서 이름과 구분자를 뗀 값
        self.chance: set[str] = set()                   # 이름이 크기·횟수·번호를 뜻하는 자리에서 우연으로 본 등록한 숫자 (바이트 검색에서 다시 세지 않는다)
        self._sizes: Counter[tuple[str, str]] = Counter()
        self._over: set[int] = set()
        self._shown: dict[str, str] = {}
        self._ticks = 0
        self._halted = False
        self.keys: list[str] = []                       # 이름으로는 용도를 알 수 없는 암호 키 크기의 값 (암호화된 DB 가 있을 때만 증적에 쓴다)
        self.sealed = 0                                 # 인코딩을 풀어도 내용을 알 수 없는 값의 수 (암호문, 해시, 임의 식별자)
        self.blind: dict[str, list[Any]] = {}           # 이름으로 용도를 알 수 없는 임의 값: 자리 → [개수, 처음 찾은 값] (settle 이 발견으로 옮긴다)
        self.room = PEEL_BYTES
        self.tally: dict[tuple[str, str, int], list[Any]] = {}      # (자리, 이름, 자릿수) → [구분 기호 없는 번호의 수, {종류: [맞은 수, 첫 값]}]
        self._via: list[str] = []                       # 지금 판정하는 값에서 푼 인코딩
        self.entries: set[str] = set()                  # 값이 있는 저장 항목의 이름 (USED_ENTRIES 와 견줄 수)
        self.signed = ""                                # 로그인해서 사용한 앱이라는 흔적 (처음 찾은 항목)
        self.lone: dict[str, str] = {}                  # 사람의 것인지 알 수 없는 성별 표기: 묶음 → 증적
        self.issued: list[str] = []                     # 사용자가 아니라 앱 설치를 구분하는 SDK 의 토큰 (증적에만 적는다)
        self.owners: dict[str, frozenset[tuple[str, ...]]] = {}     # 묶음(자리) → IV 를 함께 적은 값의 이름 (seal_owners)

    # --- 기록 ---
    def add(self, level: str, kind: str, group: str, text: str, raw: str = "", same: bool = False) -> None:
        """group 이 같은 발견은 한 건으로 묶고 횟수만 센다. same: 다른 줄로 이미 센 값 (합계에서 제외)."""
        key = (level, kind, group)
        if raw:
            self._known.add(raw)
            self._known.add(_bare(raw))
        if key in self.findings:
            self.findings[key]["n"] += 1
        elif self._sizes[(level, kind)] < FOUND_LIMIT:
            self._sizes[(level, kind)] += 1
            text = single_line(_clean(text[:4 * SHOWN_CHARS])) + (f" [{'·'.join(self._via)} 해제]" if self._via else "")
            self.findings[key] = {"level": level, "kind": kind, "text": text, "n": 1, "same": same}
        elif (mark := hash(key)) not in self._over:     # 이름이 긴 발견이 많아도 메모리를 쓰지 않게 해시만 둔다
            self._over.add(mark)
            if not same:
                self.more[f"{level}|{kind}"] = self.more.get(f"{level}|{kind}", 0) + 1

    def known(self, raw: str) -> bool:
        """이미 기록한 값과 같거나 서로 포함하는 값인지 (바이트 검색에서는 이웃 컬럼이 붙은 형태로 다시 나온다)."""
        return raw in self._known or _bare(raw) in self._known.values

    def halted(self, now: bool = False) -> bool:
        """시간 상한을 넘겼거나 중단된 점검인지. 남은 부분은 미판정으로 남긴다 (시각은 64번에 한 번, now 이면 바로 확인)."""
        self._ticks += 1
        if not self._halted and self.stop is not None and (now or self._ticks % 64 == 0) and self.stop():
            self._halted = True
            self.miss("시간 상한 초과(일부만 판정)")
        return self._halted

    def stored(self, name: str, value: str, place: str = "", outer: bool = False) -> None:
        """값이 있는 항목을 센다 (outer: 파일의 바깥 항목). 웹 문서는 앱이 저장한 항목이 아니다."""
        if self.web:
            return
        if outer:
            self.entries.add(name)
        if not self.signed and login_sign(name, value, _parent(place)):
            self.signed = single_line(_clean(f"{place}{name} = {excerpt(value, 80)} ({self.name})"))

    def person(self, kind: str, group: str, text: str, name: str, value: str, parent: str = "", raw: str = "", same: bool = False) -> None:
        """이름으로 찾은 개인정보를 기록한다. 단독으로는 뜻을 알 수 없는 성별 표기는 settle 까지 미룬다."""
        if not lone_gender(kind, name, value, parent):
            self.add("review", "personal", group, text, raw, same)
        elif len(self.lone) < FOUND_LIMIT:
            self.lone.setdefault(group, single_line(_clean(text)))

    def installation(self, node: Any) -> Any:
        """Firebase Installations SDK 의 파일이면 설치 식별 토큰을 따로 적고 나머지 항목을 돌려준다. 그 밖의 자료는 그대로 돌려준다."""
        state = install_state(self.name, node)
        for key in _INSTALL_TOKENS if state else ():
            if not (value := node.get(key)):
                continue
            text = f"{self.name}: {key} = {excerpt(value)}"
            if state == "sdk":
                self._known.add(value)
                self.issued.append(single_line(_clean(f"{INSTALL_NOTE}, 판정에서 제외: {text}")))
            else:
                self.add("review", "store", f"install|{key}", f"{INSTALL_NOTE} 추정: {text} (토큰에서 설치 식별자 미확인)", value)
        done = _INSTALL_TOKENS + (("Fid",) if state == "sdk" else ())        # 토큰과 맞춘 식별자는 내용을 알 수 없는 값으로 세지 않는다
        return {k: v for k, v in node.items() if k not in done} if state else node

    def miss(self, reason: str) -> None:
        reason = _clean(reason)[:200]
        if reason in self.partial:
            return
        if len(self.partial) < 50:
            self.partial.append(reason)
        else:
            self.missed += 1

    def where(self, place: str = "") -> str:
        return f"{self.name}: {place}" if place else self.name

    # --- 문자열 ---
    def matches(self, text: str, rules: list[Rule] | None = None, name: str = "", place: str = "", holder: str = "") -> list[tuple[Rule, str]]:
        """한 줄 안에서 일치한 (규칙, 원문) 목록. name: 값의 이름, place: 그 이름을 담은 자리, holder: 전화번호의 주인을 볼 때만 쓰는 자리."""
        rules = self.rules if rules is None else rules
        found = []
        for start, end, order in self._spans(text, rules):
            if rule := self._numbered(rules[order], text, start, end, f"{place} {name}", f"{place or holder}.{name}"):
                opened = public_from(text, start, end) if rule.level == "fail" and rule.desc in _TOKEN_DESCS else -1
                found.append((start, end, self._doubted(rule, text, start, end)) if opened < 0 else (opened, end, replace(rule, level="review", kind="hit", note=lambda _: f" ({PUBLIC_NOTE})")))
        if (same := known.find_in(name, text, self.chance)) and any(rule is KNOWN for rule in rules):
            found = self._with_known(found, same)
        return [(rule, text[start:end]) for start, end, rule in found]

    @staticmethod
    def _numbered(rule: Rule, text: str, start: int, end: int, name: str, path: str) -> Rule | None:
        """주민등록번호·카드번호와 모양이 같은 번호, 누구의 것인지 알 수 없는 휴대폰번호의 규칙: 이름과 주변 글이 그 번호를 뜻하지 않으면 확인필요로 낮추고, 그런 번호일 수 없으면 None."""
        if not rule.named:
            return rule
        if rule.desc.startswith(PHONE):
            return rule if phone_kind(text, start, end, path)[1] else replace(rule, desc=PHONE_NOTE, level="review")
        kind, sure = number_kind(rule.desc, text[start:end], f"{name} {around(text, start, end, rule.desc)}")
        if rule.rx is _CARD_RUN and (not sure or counted_name(text, start) or _counts(path.rpartition(".")[2])):          # 카드라는 말이 없으면 이름과 같은 자리의 다른 값까지 본다 (settle)
            return None
        return rule if sure else replace(rule, desc=kind, level="review") if kind else None

    @staticmethod
    def _doubted(rule: Rule, text: str, start: int, end: int) -> Rule:
        """이름과 구분자로 찾은 값이 암호문이나 해시, 가린 값이면 확인필요로 낮춘 규칙."""
        head = rule.head.match(text, start, end) if rule.head and rule.level == "fail" else None
        why = unread(_whole_name(text, start, head.end()), _trimmed(text[head.end():end])) if head else ""
        return replace(rule, level="review", kind="sealed" if why in CLOSED_NOTES else "weak", note=lambda _: f" ({why})") if why else rule

    @staticmethod
    def _with_known(found: list[tuple[int, int, Rule]], same: list[known.Match]) -> list[tuple[int, int, Rule]]:
        """규칙의 구간에 아는 값과 같은 자리를 더한다. 규칙이 이미 찾은 자리는 규칙의 이름을 쓰고, 아는 값의 수준이 더 높거나 등록한 개인정보 그대로일 때만 바꾼다."""
        starts, taken, more = [start for start, _, _ in found], set(), []
        for m in same:
            first = max(0, bisect_left(starts, m.start) - 1)
            near = [i for i in range(first, bisect_left(starts, m.end)) if found[i][1] > m.start and found[i][0] < m.end]
            if near and (m.level != "fail" and any(found[i][:2] != (m.start, m.end) for i in near) or any(found[i][2].level == "fail" for i in near)):
                continue
            taken.update(near)
            more.append((min([m.start, *(found[i][0] for i in near)]), max([m.end, *(found[i][1] for i in near)]), _known_rule(m)))
        return sorted([x for i, x in enumerate(found) if i not in taken] + more, key=lambda x: x[:2])

    def _spans(self, text: str, rules: list[Rule]) -> list[tuple[int, int, int]]:
        """한 줄 안에서 일치한 (시작, 끝, 규칙 순서). 겹치는 구간은 앞 순위 규칙 하나로 합친다 (scan_sensitive 와 같은 줄 단위 해석)."""
        spans: set[tuple[int, int, int]] = set()
        for order, rule in enumerate(rules):
            if rule is KNOWN:
                continue
            for start, end in self._hits(rule, text):
                if text.find("\n", start, end) < 0:
                    spans.add((start, end, order))
                    continue
                pos = text.rfind("\n", 0, start) + 1       # 줄을 넘은 일치는 걸친 줄마다 다시 찾는다
                while pos < end:
                    stop = text.find("\n", pos)
                    stop = len(text) if stop < 0 else stop
                    spans |= {(pos + s, pos + e, order) for s, e in self._hits(rule, text[pos:stop])}
                    pos = stop + 1
        out: list[tuple[int, int, int]] = []
        for start, end, order in sorted(spans):
            if out and start < out[-1][1]:
                out[-1] = (out[-1][0], max(out[-1][1], end), min(out[-1][2], order))
            else:
                out.append((start, end, order))
        return out

    def _hits(self, rule: Rule, text: str) -> Iterator[tuple[int, int]]:
        """규칙과 일치한 구간. 이름과 구분자로 찾는 규칙은 첫 값까지만 한 구간으로 보고, 빈 값이면 건너뛴다."""
        if rule.head is None:
            for m in rule.rx.finditer(text):
                if self.halted():
                    return
                if m.end() > m.start() and (rule.check is None or rule.check(m.group())):
                    yield m.span()
            return
        pos = 0
        while m := rule.head.search(text, pos):
            if self.halted():
                return
            pos, real = _loose_value(text, *m.span())
            if real:
                yield m.start(), pos



    def scan(self, text: str, place: str = "", fresh: bool = False, same: bool = False, strict: bool = False, rules: list[Rule] | None = None) -> int:
        """민감 패턴 검색. 반환: 일치 수.

        fresh: 이미 기록한 값과 겹치면 세지 않는다. strict: 구조를 이미 해석한 글이므로 이름과 구분자만으로 찾는 규칙은 쓰지 않는다.
        rules: 다른 규칙으로 검색 (키 이름처럼 낱말 경계가 다른 글).
        """
        count = 0
        rules = [r for r in self.rules if r.head is None] if strict else self.rules if rules is None else rules
        for order, variant in enumerate(self._variants(text)):
            for piece in _pieces(variant):
                if self.halted(now=True):
                    return count
                holder, _, name = place.rpartition(".")
                for rule, raw in self.matches(piece, rules, name, holder=holder):
                    if self.halted():
                        return count
                    if (fresh or order) and (self.known(raw) or rule.value and (rule.value.value in self._known.values or rule.value.value in self.chance)):
                        continue
                    if rule.value:
                        self._known.add(rule.value.value)
                        if fresh and known.short(raw):          # 이름을 잃은 바이트의 짧은 숫자는 등록한 PIN 인지 확정할 수 없다
                            rule = replace(rule, level="review", kind="known")
                    self.add(self._level(rule, raw), _hit_kind(rule), f"{rule.desc}|{place}", f"{_hit_text(rule, raw)} ({self.where(place)})", raw, same)
                    count += 1
        if "PRIVATE KEY-----" in text:
            for m in _PRIVATE_KEY.finditer(text):
                locked = "ENCRYPTED" in m.group("kind") or "ENCRYPTED" in m.group("head")
                self.add("review" if locked else "fail", "hit", f"pem|{place}",
                         f"[개인키(PEM{', 암호화' if locked else ''})] {excerpt(m.group(0))} ({self.where(place)})")
                count += 1
        return count

    def _level(self, rule: Rule, raw: str) -> str:
        return "review" if rule.level == "review" or self.web and (rule.desc == BASIC or _KEY_FORM.match(raw)) else "fail"

    def beside(self, key: str, place: str) -> bool:
        """같은 묶음에 이 값의 IV 를 함께 적었는지."""
        owners = self.owners.get(place)
        return bool(owners) and (() in owners or tuple(name_tokens(key)) in owners)

    def parse(self, text: str) -> Any:
        """JSON 객체·배열이면 해석 결과, 아니면 None. 항목이 지나치게 많으면 해석하지 않고 미판정으로 남긴다."""
        if crowded(text):
            self.miss("JSON 항목 수 상한 초과(문자열만 검색)")
            return None
        return _parse_json(text)

    @staticmethod
    def _variants(text: str) -> Iterator[str]:
        """원문과, 이스케이프를 푼 형태 (XML 개체 참조, 문자열 안에 넣은 JSON 의 역슬래시 따옴표)."""
        yield text
        if "&quot;" in text or "&#34;" in text or "&amp;" in text:
            yield html.unescape(text)
        if '\\"' in text:
            yield text.replace('\\"', '"')

    # --- 키와 값 ---
    def pair(self, key: str, value: str, place: str = "", style: str = "", depth: int = 0, soft: bool = False, named: bool = False) -> None:
        """이름과 값의 쌍 하나를 판정한다 (이름의 민감도, 값의 패턴, 값 안에 넣은 JSON, URL 질의, 부호화만 한 값).

        soft: 화면 문구·설정 항목일 수도 있는 자리(XML·CSV 등)이므로 값이 자격증명 모양이 아니면 확인필요로 낮춘다.
        named: 이름에 따른 발견을 이미 기록한 값을 풀어서 다시 볼 때이므로 값의 내용만 본다.
        """
        if not value or not value.strip():
            return
        if not named:
            self.stored(key, value, place, outer=not depth and not place)
        shown = f"{place}{self.shown(key)}"
        nested = self.parse(value) if depth < 5 else None
        if nested is not None:
            self.walk(nested, key, place, depth + 1)
            return
        if "PRIVATE KEY-----" in value:
            self.scan(value, shown)
            return
        beside = self.beside(key, place)
        level = stored_level(key, value, beside) if not named and meaningful(value, key) else None
        why = unread(key, value, beside) if stored_kind(key) else ""
        doubt = why != "" or bool(stored_kind(key)) and state_value(key, value)
        quiet = self.web or doubt or _EPOCH.match(value.strip()) is not None \
            or soft and not looks_secret(_SCHEME.sub("", value.strip(), count=1)) and not _PHRASE.match(value.strip())       # 이름만으로는 취약으로 볼 수 없는 값
        if level == "strong" and quiet:
            level = "weak"
        if level and (why == SESSION_NOTE or _UUID.fullmatch(value.strip()) and stored_kind(key) == "session") and _SDK_FILES.search(self.name):
            level = None                                # 분석·오류 수집 SDK 가 측정 구간을 구분하는 식별자
        hits = [(rule, raw, self._level(rule, raw)) for rule, raw in self.matches(value, name=key, place=place)]
        for variant in list(self._variants(value))[1:]:     # 값 안에 이스케이프하여 넣은 JSON·HTML
            hits += [(rule, raw, self._level(rule, raw)) for rule, raw in self.matches(variant, name=key) if raw not in value and (not rule.value or all(rule.value != r.value for r, _, _ in hits))]
        if level:                                       # 이름으로 이미 찾은 값: 아는 값과 같다는 사실이 수준을 높일 때만 그 까닭을 적는다
            hits = [hit for hit in hits if not hit[0].value or level == "weak" and hit[2] == "fail"]
        for rule, _, _ in hits:
            if rule.value and not self._via:
                self._known.add(rule.value.value)
        matched = {rule.desc for rule, _, _ in hits}
        hits += [(rule, raw, "review" if quiet else rule.level) for rule, raw in self._composite(key, value)
                 if rule.desc not in matched and not (quiet and rule.head)]
        if self._via:                                   # 풀기 전의 글에서 이미 찾은 값
            hits = [hit for hit in hits if not self.known(hit[1])]
        if level == "weak" and any(found == "fail" or why == PUBLIC_NOTE and rule.kind == "hit" for rule, _, found in hits):
            level = None                                # 값 패턴까지 맞으면 패턴 발견 하나로 센다
        if level:
            text = excerpt(value)
            body = f'<string name="{self.shown(key)}">{text}</string>' if style == "xml" else f"{shown} = {text}"
            self.add("fail" if level == "strong" else "review", "key" if level == "strong" else "sealed" if why in CLOSED_NOTES else "weak", f"{place}{key}",
                     f"민감 키: {self.name}: {body}{key_note(key, value, beside)}", value)
        for rule, raw, found in hits:
            self.add(found, _hit_kind(rule), f"{rule.desc}|{place}{key}", f"{_hit_text(rule, raw)} ({self.where(shown)})", raw, same=level == "strong")
        if level is None and not named:
            if not hits and (kind := personal_name(key, value)):
                self.person(kind, f"{kind}|{place}{key}", f"[{kind}] {shown} = {excerpt(value)} ({self.name})", key, value, _parent(place), value)
            else:
                self.numbers(key, value, place)
        self.inside(key, value, place, depth, soft, named or level is not None or any(rule.value and raw.strip() == value.strip() for rule, raw, _ in hits))

    def numbers(self, key: str, text: str, place: str = "") -> None:
        """구분 기호 없이 적은 번호를 이름별로 모은다. 같은 이름의 값을 모두 본 뒤 settle 이 판정한다."""
        if len(text) < 10:
            return
        if _NUMBER_VALUE.fullmatch(whole := text.strip()):
            self._number(key, whole, place)
            return
        for m in _NUMBER_RUN.finditer(text) if len(whole) > 13 else ():
            if self.halted():
                return
            before = _NAME_BEFORE.search(text[max(0, m.start() - 70):m.start()])
            self._number(before.group(1) if before else key, m.group(), place)

    def _number(self, name: str, number: str, place: str) -> None:
        if _counts(name):
            return
        key = (place, name[:200], len(number))
        if key not in self.tally and len(self.tally) >= TALLY_LIMIT:
            self.miss(f"번호를 담은 이름 상한({TALLY_LIMIT:,}개) 초과")
            return
        seen = self.tally.setdefault(key, [0, {}])
        seen[0] += 1
        for rx, desc, check in NUMBER_RULES:
            if rx.fullmatch(number) and check(number):
                seen[1].setdefault(desc, [0, number])[0] += 1

    def settle(self) -> None:
        """모아 둔 번호의 판정: 이름이 그런 번호를 뜻하거나, 같은 이름의 자릿수가 같은 값 가운데 절반이 넘게 맞을 때만 개인정보 추정으로 남긴다.

        성별 표기는 같은 파일에 로그인 흔적이나 다른 개인정보가 있으면 그 사람의 것으로 본다.
        """
        tally, self.tally = self.tally, {}
        for (place, name, _), (total, kinds) in tally.items():
            tokens = _tokens(name)
            certain = bool(tokens & _NUMBER_NAMES) and not tokens & _ID_NAMES
            for desc, (count, number) in kinds.items():
                if (certain or 2 * count > total) and not self.known(number):
                    shown = f"{place}{self.shown(name)}"
                    self.add("review", "personal", f"{desc}|{shown}", f"[{desc}] {shown + ' = ' if shown else ''}{number}{f' 등 {count}개' if count > 1 else ''} ({self.name})",
                             number)
        if self.lone and (self.signed or any(kind == "personal" for _, kind, _ in self.findings)):
            lone, self.lone = self.lone, {}
            for group, text in lone.items():
                self.add("review", "personal", group, text)
        blind, self.blind = self.blind, {}
        for at, (count, value) in blind.items():
            if not self.known(value):                   # 다른 규칙이 이미 찾은 값은 두 번 적지 않는다
                self.add("review", "blind", at, f"[{BLIND_NOTE}] {excerpt(value)} ({self.where(at)})")
                if found := self.findings.get(("review", "blind", at)):
                    found["n"] = count

    def markup(self, key: str, text: str, place: str = "", depth: int = 0) -> bool:
        """값 안에 넣은 XML(서버 응답, 설정 사본)의 요소와 속성을 XML 파일과 같은 규칙으로 판정한다. 화면을 그리는 문서는 패턴 검색으로 충분하다. 반환: XML 인지."""
        body = text.strip()
        if body[:1] != "<" or body[-1:] != ">" or not _XML_START.match(body) or web_kind("", body):
            return False
        self.room -= len(body)
        if self.room < 0 or crowded(body):
            self.miss("값 안의 XML 해석 상한 초과(문자열만 검색)")
            return True
        parsed = xml_pairs(body)
        if parsed is None:
            return False
        items, complete, screen = parsed
        web, self.web = self.web, self.web or screen
        try:
            self.pairs(items, place=_short_place(f"{place}{self.shown(key)}."), soft=True, depth=depth + 1)
        finally:
            self.web = web
        if not complete and body.startswith("<?xml"):
            self.miss("값 안의 XML 해석 실패(이름과 값만 대조)")
        return True

    def inside(self, key: str, value: str, place: str = "", depth: int = 0, soft: bool = False, named: bool = False) -> None:
        """값 안에 이어 적은 `이름=값`(URL 질의, 폼 자료, 쿠키)과 XML, 암호화가 아니라 부호화만 한 값을 판정한다."""
        if depth >= 8 or len(value) < 8:
            return
        if "<" in value and not self.web and self.markup(key, value, place, depth):
            return
        for m in _QUERY.finditer(value) if "=" in value else ():
            if self.halted():
                return
            name, text = m.group("name"), unquote_plus(m.group("value"))
            if self.known(text):
                continue
            if stored_kind(name) and looks_secret(text.rstrip(",;")) or personal_name(name, text):
                self.pair(name, text, f"{place}{self.shown(key)}?", depth=depth + 1, soft=True)
            else:
                self.peel(name, text, f"{place}{self.shown(key)}?", depth + 1, soft)
        if not named and _key_candidate(key, value) and len(self.keys) < REASONS:
            self.keys.append(f"{self.name}: {place}{self.shown(key)} = {excerpt(value)}")
        self.peel(key, value, place, depth, soft, named)

    def peel(self, key: str, value: str, place: str = "", depth: int = 0, soft: bool = False, named: bool = False) -> None:
        """퍼센트·16진수·base64 로 부호화한 값을 풀어 같은 이름으로 다시 판정한다 (부호화는 암호화가 아니므로 평문과 같은 수준)."""
        text = value.strip()
        if len(text) < OPAQUE_CHARS or len(self._via) >= PEEL_STEPS or depth >= 8:
            return
        if text.startswith("data:") and (m := _DATA_URL.match(text)):
            text = text[m.end():]
        if text.startswith(_FLUTTER_LIST):              # Flutter 가 글 목록 앞에 붙이는 표식. 뒤는 JSON 배열이나 base64(Java 직렬화)
            text = text[len(_FLUTTER_LIST):].lstrip("!")
            if text[:1] == "[":
                self.pair(key, text, place, depth=depth + 1, soft=soft, named=named)
                return
        closed = False
        for label, raw in unwrapped(text):
            if self.body(key, raw, place, depth, soft, named, label):
                return
            closed = True
        if not named and opaque(text) and not text.isdigit() and not _UUID.fullmatch(text):
            self.sealed += closed
            self._unnamed(key, text, place)

    def _unnamed(self, key: str, text: str, place: str) -> None:
        """이름으로 용도를 알 수 없는 임의 값을 자리별로 센다. 토큰인지 식별자인지 값만으로는 가를 수 없으므로 취약의 근거도 양호의 근거도 아니다."""
        if self.web or self._via or not blind_value(key, text) or _SDK_FILES.search(self.name) or sdk_database(self.name):          # SDK 가 스스로 만든 값은 식별자이다
            return
        at = f"{place}{self.shown(key)}"
        if at in self.blind:
            self.blind[at][0] += 1
        elif len(self.blind) < 1000:
            self.blind[at] = [1, text]

    def body(self, key: str, raw: bytes, place: str = "", depth: int = 0, soft: bool = False, named: bool = False, label: str = "") -> bool:
        """부호화를 푼 바이트나 바이너리 형식의 값을 같은 이름으로 판정한다. 반환: 내용을 해석했는지.

        Tink 키셋, gzip, Java 직렬화, 글을 해석한다. 그 밖의 바이트(암호문, 해시, 임의 식별자)는 문자열만 검색한다.
        """
        self.room -= len(raw)
        if self.room < 0:
            self.miss("인코딩 값 해제 상한 초과")
            return False
        self._via += [label] if label else []
        try:
            if state := tink_state(raw):
                self.tink(state, f"{place}{key}", excerpt(raw.hex()))
                return True
            if raw[:3] == b"\x1f\x8b\x08" and len(raw) >= 20 and raw[3] < 0x20:
                inner, _, why = gunzip(raw, max(1, self.room))
                if why:
                    self.miss(f"값 안의 gzip {why}")
                return self.body(key, inner, place, depth + 1, soft, named, "gzip") if inner else False
            if raw[:4] == b"\xac\xed\x00\x05":
                self._serialized(key, raw, place, depth + 1, soft, named)
                return True
            if _DER_PRIVATE.match(raw):
                self.add("fail", "hit", f"der|{place}{key}", f"[개인키(DER)] 암호화되지 않은 개인키 ({self.where(place + self.shown(key))})")
                return True
            if known_binary(raw[:64], len(raw)):
                return True                             # 이미지·글꼴·인증서
            if raw.startswith(SQLITE_MAGIC):
                self.miss("값 안의 SQLite DB(문자열만 검색)")
            text = plain_text(raw)
            if text is not None:
                self.pair(key, text, place, depth=depth + 1, soft=soft, named=named)
                return True
            # 임의 바이트에도 짧은 글자열은 우연히 생기므로 긴 것만 검색한다
            if runs := [m.group().replace(b"\x00", b"").decode("ascii") for m in _LONG_RUN.finditer(raw)]:
                self.scan("\n".join(runs), f"{place}{self.shown(key)}", fresh=True)
            return False
        finally:
            del self._via[len(self._via) - bool(label):]

    def _serialized(self, key: str, raw: bytes, place: str, depth: int, soft: bool, named: bool) -> None:
        """Java 직렬화 자료: 저장한 글을 순서대로 보며, 앞의 글이 민감한 이름이면 바로 뒤의 글을 그 값으로 본다 (Map, 쿠키 객체)."""
        texts, fields = java_strings(raw)
        self._via.append("Java 직렬화")
        inner = f"{place}{self.shown(key)}."
        if b"Cookie" in raw[:200] and len(texts) >= 2:  # 쿠키 객체는 이름, 값, 도메인 순서로 저장한다
            cookie_finding(self, texts[0], texts[1], "cookies", http_only=True)
        done = -1
        for i, text in enumerate(texts):
            if self.halted():
                break
            if i == done:
                continue
            if i + 1 < len(texts) and len(text) <= 64 and stored_level(text, texts[i + 1]) and not self.known(texts[i + 1]):
                self.pair(text, texts[i + 1], inner, depth=depth, soft=True)
                done = i + 1
            else:
                self.pair(key, text, place, depth=depth, soft=soft, named=named)
        names = [n for n in fields if stored_kind(n)]
        if names and texts:                             # 객체의 필드 이름만으로는 어느 글이 그 값인지 알 수 없다
            stored = shorten([excerpt(t, 80) for t in texts])
            self.add("review", "weak", f"fields|{place}{key}", f"민감 키: {self.name}: {place}{self.shown(key)} 의 필드 {shorten(names)} (저장한 글 {stored})")
        self._via.pop()

    def tink(self, state: str, where: str, text: str) -> None:
        """Tink 키셋의 판정. state: tink_state 의 결과."""
        if state == "clear":
            self.add("fail", "key", f"tink|{where}", f"Tink 키셋 평문 저장: {self.name}: {where} = {text} → 이 키셋으로 암호화한 자료의 보호 무력화", text)
        elif state == "unknown":
            self.miss("Tink 키셋 해석 불가(평문 여부 미확인)")

    def pairs(self, items: Iterable[tuple[str, str]], **options: Any) -> None:
        """이름과 값의 목록을 시간 상한 안에서 판정한다. 목록을 읽다가 오류가 나면 그 앞까지 판정한 뒤 오류를 넘긴다."""
        read: list[tuple[str, str]] = []
        broken: csv.Error | None = None
        try:
            for item in items:
                if self.halted():
                    break
                read.append(item)
        except csv.Error as e:                          # 한 칸이 상한(128 KiB)을 넘는 CSV
            broken = e
        self.owners[options.get("place", "")] = seal_owners(read) - {()}          # 항목이 많은 파일의 iv 하나는 무엇의 IV 인지 알 수 없다
        for key, value in read:
            if self.halted():
                return
            self.pair(key, value, **options)
        if broken is not None:
            raise broken

    def shown(self, key: str) -> str:
        """증적에 적을 키·테이블 이름. 이름에 들어 있는 토큰·개인정보도 발견으로 기록한다 (주소를 키로 쓰는 캐시 등)."""
        text = self._shown.get(key)
        if text is None:
            if len(self._shown) >= 20_000:
                self._shown.clear()
            text = self._shown[key] = excerpt(key, 80)
            self.scan(unquote(key) if "%" in key else key, "이름", fresh=True, rules=name_rules(tuple(self.rules)))
        return text

    def _object(self, key: str, node: dict[str, Any], place: str) -> None:
        """민감한 이름의 값이 객체인 항목 (`auth_token={"value": …}`): 안쪽에 민감한 이름이 없으면 바깥 이름으로 판정한다.

        값을 담는 이름(value, token 등)의 자격증명 모양인 값만 취약으로 본다. 기능 설정·화면 구성(`{"pin": {"image": …}}`)은 확인필요이다.
        """
        level = stored_kind(key)
        if not level:
            return
        leaves: list[tuple[bool, bool, int, str]] = []
        stack, seen = list(node.items()), 0
        while stack and seen < 1000:
            seen += 1
            name, value = stack.pop()
            if isinstance(value, dict):
                stack += value.items()
            elif isinstance(value, list):
                stack += [(name, v) for v in value[:1000]]
            elif isinstance(value, str) and meaningful(value, str(name)):
                if sensitive_name(str(name)) == "strong":
                    return
                carriers = _CARRIERS if level in ("strong", "weak") else _CARRIERS | {"id"}          # 세션 객체의 id 는 세션 값이다
                carried = bool(set(name_tokens(str(name))) & carriers) and len(value) >= 8 and (looks_secret(value) or _PHRASE.match(value.strip()) is not None)
                leaves.append((carried, not re.search(r"\s", value[:400]), len(value), value))
        if not leaves:
            return
        beside = () in seal_owners((str(k), v) for k, v in node.items())
        carried, _, _, leaf = max(leaves, key=lambda x: x[2:3] if beside else x[:3])          # {"ct": 암호문, "iv": …, "s": salt} 에서는 가장 긴 값이 암호문이다
        if level not in ("strong", "weak"):             # session, db_key 등: 안쪽 값이 비밀값의 모양일 때만
            level = stored_level(key, leaf) if carried else None
            if level is None:
                return
        if state_value(key, leaf):
            return
        why = unread(key, leaf, beside)
        strong = level == "strong" and not self.web and carried and not why
        self.add("fail" if strong else "review", "key" if strong else "sealed" if why in CLOSED_NOTES else "weak", f"{place}{key}(객체)",
                 f"민감 키: {self.name}: {place}{self.shown(key)}(객체) = {excerpt(leaf)}{f' ({why})' if why else ''}", leaf)

    def _bytes(self, key: str, raw: bytes, item: list[int], place: str, depth: int) -> None:
        """비밀값의 이름으로 저장한 바이트 배열. 글이면 그 글을, 키의 이름이면 키의 크기를 본다. 그 밖의 바이트는 암호문으로 본다."""
        if self.body(key, raw, place, depth, label="바이트 배열"):
            return
        if "key" in _tokens(key):
            self.pair(key, raw.hex(), place, depth=depth)
        elif level := stored_level(key, raw.hex()):
            self.add("review", "sealed", f"{place}{key}", f"민감 키: {self.name}: {place}{self.shown(key)} = {excerpt(json.dumps(item))} ({SEALED_NOTE if level else ''})", raw.hex())

    def _named_member(self, item: dict[str, Any], place: str, depth: int) -> str | None:
        """`{"name": "password", "value": …}` 처럼 이름과 값을 다른 항목에 나누어 적은 객체를 판정한다. 반환: 판정한 값의 항목 이름."""
        if not 2 <= len(item) <= 12:
            return None
        low = {str(k).lower(): k for k in item}
        name = next((item[low[c]] for c in KEY_COLUMNS if c in low and isinstance(item[low[c]], str)), None)
        if not name or len(name) > 64 or not stored_kind(name):
            return None
        at = next((low[c] for c in ("value", "val", "v", "data", "string_value") if c in low and isinstance(item[low[c]], (str, int, float))
                   and not isinstance(item[low[c]], bool)), None)
        if at is not None:
            self.pair(name, str(item[at]), place, depth=depth, soft=True)
        return at

    def _composite(self, key: str, value: str) -> list[tuple[Rule, str]]:
        """이름과 값을 붙여야 일치하는 규칙 (`password=값`, `name="access_token">값<`)."""
        if not meaningful(value):
            return []
        key, short = key[:200], value[:2000]
        found: list[tuple[Rule, str]] = []
        for text in (f"{key}={short}", f'name="{key}">{short}<'):
            found += [(r, t) for r, t in self.matches(text) if t not in short and r.desc not in {f.desc for f, _ in found}]
        return found

    def walk(self, node: Any, key: str = "", place: str = "", depth: int = 0) -> None:
        """JSON 구조의 모든 이름·값을 판정한다. 배열 원소는 가장 가까운 이름을 물려받는다."""
        stack: list[tuple[str, Any, str]] = [(key, node, place)]
        seen = 0
        while stack:
            key, item, at = stack.pop()
            seen += 1
            if self.halted():
                return
            if seen > 300_000:
                self.miss("JSON 항목 수 상한 초과")
                return
            if key and (isinstance(item, bool) or item and isinstance(item, (dict, list))):       # 글과 숫자는 pair 가 센다
                self.stored(key, str(item).lower() if isinstance(item, bool) else "", at, outer=not at and not depth)
            if isinstance(item, dict):
                inside = _short_place(f"{at}{self.shown(key)}.") if key else at
                self.owners[inside] = seal_owners((str(k), v) for k, v in item.items())
                if key:
                    self._object(key, item, at)
                for name in item:                       # 값이 참·거짓이거나 비어 있어도 이름은 확인한다
                    self.shown(str(name))
                if state := tink_json(item):
                    self.tink(state, inside.rstrip("."), excerpt(str(item.get("value"))))
                done = self._named_member(item, inside, depth)
                stack += [(str(k), v, inside) for k, v in reversed(list(item.items())) if k != done]
            elif isinstance(item, list):
                words = " ".join(item) if len(item) >= 12 and key and stored_kind(key) in ("seed", "phrase") and all(isinstance(v, str) for v in item) else ""
                if _PHRASE.match(words):                # 낱말마다 나누어 저장한 복구 문구
                    self.pair(key, words, at, depth=depth)
                elif key and stored_kind(key) and (raw := _listed_bytes(item)) is not None:
                    self._bytes(key, raw, item, at, depth)
                else:
                    stack += [(key, v, at) for v in reversed(item)]
            elif item is None or isinstance(item, bool):
                continue
            else:
                self.pair(key, item if isinstance(item, str) else repr(item), at, depth=depth)

    def lines(self, text: str, table: bool = False) -> None:
        """일반 텍스트: 패턴 검색, 줄 안의 `이름=값`, 쿠키 헤더, SQL·netrc 문장, 값 하나뿐인 파일의 이름 확인. table: 열별로 이미 판정한 CSV."""
        self.scan(text, fresh=table)
        if not table:
            self.numbers("", text)
            self.stored(posixpath.basename(self.name), "", outer=True)          # `이름=값` 이 없는 글은 파일 하나를 항목 하나로 센다
        for m in _COOKIE_LINE.finditer(text):
            if self.halted():
                return
            sent = m.group("set") is None               # Cookie: 는 모두 쿠키, Set-Cookie: 는 첫 항목만 쿠키이고 뒤는 속성이다
            closed = not sent and "httponly" in m.group("rest").lower()
            first = _COOKIE_PAIR.match(m.group("rest"))
            for name, value in _COOKIE_PAIR.findall(m.group("rest"))[:200] if sent else [first.groups()] if first else []:
                if looks_secret(value):
                    cookie_finding(self, name, value, "cookies", closed)
        self.names_in(text)
        self._statements(text)
        self._whole(text)

    def names_in(self, text: str) -> None:
        """`이름=값` 에서 이름만으로 찾는 민감값 (이름만 근거이므로 확인필요). 줄 가운데의 이름은 값이 비밀값의 모양일 때만 보고, 부호화한 값은 푼다."""
        for m in _TEXT_PAIR.finditer(text):
            if self.halted():
                return
            key, value = m.group("key"), m.group("value").strip().strip("\"',;")
            self.stored(key, value, outer=True)
            if stored_level(key, value) and meaningful(value, key) and not self.known(value):
                self.add("review", "weak", key, f"민감 키: {self.name}: {self.shown(key)} = {excerpt(value)}", value)
        if code_like(text):                             # 확장자 없는 스크립트: 식의 오른쪽을 저장한 값으로 볼 수 없다
            return
        for m in _SPOKEN_PAIR.finditer(text) if not self.web else ():
            if self.halted():
                return
            value = m.group("value").rstrip("\"'`,;:.!?)]}>")
            if m.group("dash") and _SPOKEN_EVENT.search(text, max(0, m.start() - 40), m.start()) and not _TYPED.match(m.group("value")) or _SPOKEN_RULE.match(text, m.end()):
                continue
            if len(value) >= 6 and spoken_secret(value) and not self.known(value):
                self.add("review", "weak", f"spoken|{m.group('key').lower()}", f"민감 키: {self.name}: {excerpt(m.group())}", value)
        for m in _INLINE_PAIR.finditer(text):
            if self.halted():
                return
            key, value = m.group("key"), m.group("value").rstrip(")]}.")
            if not stored_kind(key):
                if len(value) >= OPAQUE_CHARS and (packed := _PACKED_RUN.match(text, m.start("value"))):
                    self.peel(key, packed.group(), soft=True, named=_HEX_BODY.fullmatch(packed.group()) is not None)      # 16진수 해시는 세지 않는다
                continue
            if (inner := _INLINE_PAIR.match(value)) and stored_kind(inner.group("key")):     # `Otp: otp=값` 은 안쪽 이름으로 본다
                continue
            if loose_level(key, value) and meaningful(m.group("value"), key) and not self.known(value):
                self.add("review", "weak", f"line|{key}", f"민감 키: {self.name}: {self.shown(key)} = {excerpt(value)}", value)

    def _statements(self, text: str) -> None:
        """구분자 없이 이름과 값을 적는 형식: SQL INSERT 문(덤프)과 netrc."""
        for m in _SQL_INSERT.finditer(text):
            if self.halted():
                return
            columns = [c.strip(" \t\r\n\"'`[]") for c in (m.group("columns") or "").split(",")]
            values, at = [], m.end()
            while len(values) < 200 and (found := _SQL_VALUE.match(text, at)):
                values.append(found.group(1).replace("''", "'") if found.group(1) is not None else found.group(2))
                at = found.end()
            pairs = list(zip(columns, values)) if len(columns) == len(values) else []
            pairs += [(a, b) for a, b in zip(values, values[1:]) if len(a) <= 64 and looks_secret(b)]
            for key, value in pairs:
                if stored_kind(key) and not self.known(value):
                    self.pair(key, value, f"{m.group('table')}.", soft=True)
        for m in _NETRC.finditer(text) if "machine" in text else ():
            if not self.known(m.group(1)):
                self.add("review", "weak", "netrc", f"민감 키: {self.name}: netrc password = {excerpt(m.group(1))}", m.group(1))

    def _whole(self, text: str) -> None:
        """값 하나만 든 텍스트 파일: 파일 이름을 그 값의 이름으로 보고, 부호화한 값이면 푼다."""
        value = text.strip().strip("\"'")
        if "\n" in value and _B64_BODY.fullmatch(joined := re.sub(r"\r?\n", "", value)):
            value = joined                              # 줄을 나눈 base64
        name = posixpath.basename(self.name)
        phrase = stored_kind(name) in ("seed", "phrase") and _PHRASE.match(" ".join(value.split())) is not None
        if re.search(r"\s", value) and not phrase:
            return
        level = stored_level(name, " ".join(value.split())) if len(value) <= VALUE_CHARS and (phrase or looks_secret(value)) and not self.known(value) else None
        if level:
            self.add("fail" if level == "strong" else "review", "key" if level == "strong" else "sealed" if unread(name, value) in CLOSED_NOTES else "weak", "file",
                     f"민감 키: {self.name}: 파일 이름 {name}, 값 {excerpt(value)}{key_note(name, value)}", value)
        self.inside(name, value, named=level is not None)


# 값 안에 이어 적은 `이름=값`: URL 질의와 조각, 폼 자료, 쿠키. 값이 `=` 로 시작하면 base64 의 채움 문자이다
_QUERY = re.compile(r"(?:^|[?&#;]\s*)(?P<name>[A-Za-z_가-힣][\w가-힣.\-\[\]]{0,63})=(?P<value>[^=&#;\s\"'<>][^&#;\s\"'<>]{0,8191})")
# 줄 안의 `이름=값`·`이름: 값`·`"이름":"값"`. 값은 앞보기로만 읽어 `D/Login: auth_token=값` 의 뒤쪽 이름도 찾는다
_INLINE_PAIR = re.compile(r"(?<![\w가-힣.\-%])(?P<key>[A-Za-z_가-힣][\w가-힣.\-]{0,63})\\?[\"']?[ \t]*[:=][ \t]*\\?[\"']?(?=(?P<value>[^\s\"'<>,;&\\]{4,400}))")
# 문장으로 적은 자격증명: `password is 값`, `Password -값`, `비밀번호는 값`. 뜻이 분명한 이름만 보고, `->`·`=>`·`|` 는 코드와 표의 표기이므로 찾지 않는다
_SPOKEN_PAIR = re.compile(r"(?i)(?P<key>password|passwd|passphrase|passcode|pwd|(?<![A-Za-z0-9_])pw|비밀번호|(?<![가-힣])암호)[\"']?"
                          r"(?:[ \t]{1,8}is[ \t]{0,8}(?:[:=][ \t]{0,8}|(?<=[ \t]))|[은는이가][ \t]{1,8}|[ \t]{1,8}(?P<dash>[-–—])[ \t]{0,8}(?![->]))[\"'`]?(?P<value>[!-\x7e]{6,200})")
# `Wrong password - HTTP/1.1 401`, `Reset password - ticket#12345`: 줄표 뒤에 오류나 처리 번호, 계정 이름을 적는 앞말. 그 뒤에서는 비밀번호에 쓰는 기호가 있거나
# 대문자·소문자·숫자가 섞인 값(_TYPED: 잘못 입력한 비밀번호, 임시 비밀번호)만 본다. 값 뒤의 말이 `abc123 같은 쉬운 값 금지` 처럼 이어지면 규칙의 설명이고, `형태로 저장됨` 이면
# 저장했다는 기록이다
_SPOKEN_EVENT = re.compile(r"(?i)(?:\b(?:wrong|invalid|incorrect|bad|failed|expired|reset|forgot|forgotten|change)|잘못된|틀린)[ \t]{1,4}(?:(?:your|the|user|login|old|new)[ \t]{1,4}){0,2}\Z")
_TYPED = re.compile(r"(?!(?i:(?:user|account|error|err|status|code|ticket|case|issue|request|req|ref|attempt|id|no)+)[-_#]?\d+\Z|.*\*\*)"
                    r"(?:.*[!@$%^&*]|(?=.*[a-z])(?=.*[A-Z])[A-Za-z0-9]+\Z)")
_SPOKEN_RULE = re.compile(r"[ \t]{0,4}(?:(?:와|과)[ \t]{1,4})?(?:같은|같이|처럼|형식|형태|조합|금지|불가)(?![가-힣 \t]{0,12}"
                          r"(?:(?:저장|기록)(?:된|됩|한다|합니다|[ \t]*(?:[\r\n.,)]|\Z))|(?:저장|기록|설정|변경)(?:됨|됐|되었|함|했|하였)))")
# 비밀번호를 설명하는 문장에서 이름 뒤에 오는 말: 알고리즘·자료형·길이와 횟수 조건(SHA256, OAuth2, varchar(255), 8to20, minimum8), 판을 붙인 이름, 문서·이슈 번호, 메일 주소, `이름=값`.
# password1 같은 값은 실제로 쓰이는 비밀번호이므로 빼지 않는다
_NOT_SPOKEN = re.compile(r"(?i)(?:https?|err(?:or)?|status|aria|seed|lea|chacha|poly|hmac|pbkdf|with|sha|md|aes|des|rsa|ecdsa|ed|cbc|gcm|ecb|pkcs|padding|oauth|openid|base|utf|ascii|tls|ssl|bcrypt|scrypt|argon|crc|ntlm|[th]otp"
                         r"|version|ver|v|level|step|field|option|type|rule|case|attempt|try|tries|retry|minimum|min|maximum|max|length|len|at|least|most|of|to|n?varchar|characters?|chars?"
                         r"|digits?|letters?|symbols?|text|integer|int|string|bits?|bytes?|days?|hours?|hrs?|minutes?|mins|seconds?|secs?|times?|android|ios|encoded|encrypted|hashed"
                         r"|protected|based|only|required|(?<!\d)\d{1,3}(?!\d)|[-_/.,:;()+])+"
                         r"|(?:password|passwd|passphrase|passcode|pwd)[-_]?v\d{1,3}|(?:rsa|rfc|iso)[-_]?\d{3,5}(?:[-_:]\d{1,4})?|(?-i:[A-Z]{2,10}-\d{1,6})"
                         r"|(?:err(?:or)?|status|code|ticket|issue|bug|request|req|cve|cwe)[-_#:]{1,2}\d[\d-]*|.*(?:\[\^?\w-\w|\{\d{1,3},|\\[dwsDWS]).*"
                         r"|[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,10}|[a-z_]\w{0,40}=[^=].*|(?:[$#%]?\{|<).*")
_PACKED_RUN = re.compile(r"[A-Za-z0-9+/_%\-]{16,}={0,2}")
_DATA_URL = re.compile(r"data:[\w.+\-/]{0,80}(?:;[\w.+\-]{1,40}=[^;,]{0,80})*(?:;base64)?,")
_COOKIE_LINE = re.compile(r"(?i)(?<!\w)(?P<set>set-)?cookie2?[\"']?[ \t]*[:=][ \t]*[\"']?(?P<rest>[^\r\n\"']{4,4096})")
_COOKIE_PAIR = re.compile(r"([^=;,\s]{1,80})=([^;,\s]{4,4096})")
_SQL_INSERT = re.compile(r"(?i)\binsert\s+(?:or\s+\w+\s+)?into\s+[\"'`\[]?(?P<table>\w{1,64})[\"'`\]]?\s*(?:\((?P<columns>[^()]{1,2000})\)\s*)?values\s*\(")
_SQL_VALUE = re.compile(r"\s*(?:'((?:[^']|'')*)'|([^\s,()']{1,200}))\s*,?")
_NETRC = re.compile(r"(?m)^[ \t]*(?:machine[ \t]+\S+|default)(?:\s+(?:login|account|port)\s+\S+){0,3}\s+password\s+(\S{4,200})")
_PERCENT = re.compile(r"%[0-9A-Fa-f]{2}")
_LONG_RUN = re.compile(rb"[\x20-\x7e]{12,}|(?:[\x20-\x7e]\x00){12,}")
_HEX_BODY = re.compile(r"(?:0x|[xX]')?((?:[0-9A-Fa-f]{2}){8,})'?")
_FLUTTER_LIST = "VGhpcyBpcyB0aGUgcHJlZml4IGZvciBhIGxpc3Qu"      # base64("This is the prefix for a list.")
DB_KEY_NOTE = "DB 암호 키"
LONE_NOTE = "사람의 성별인지 알 수 없는 단독 표기(개인정보로 세지 않음)"
BLIND_NOTE = "이름으로 용도를 알 수 없는 임의 값"
ALIKE_NOTE = "아는 값의 해시이거나 우연히 같을 수 있는 값"


def _hit_kind(rule: Rule) -> str:
    return rule.kind or ("personal" if rule.level == "review" else "hit")


def _hit_text(rule: Rule, raw: str) -> str:
    return f"[{rule.desc}] {excerpt(raw)}{rule.note(raw) if rule.note else ''}"


@lru_cache(maxsize=8192)
def _tokens(name: str) -> frozenset[str]:
    return frozenset(name_tokens(name))


def _key_candidate(key: str, value: str) -> bool:
    """이름으로는 용도를 알 수 없지만 암호 키일 수 있는 값인지. 16·24바이트는 해시·식별자가 많아 이름에 key 가 있을 때만 본다."""
    size = key_size(value)
    return size > 0 and (size >= 32 or "key" in name_tokens(key)) and opaque(value.strip().strip("xX'"))


def blind_value(name: str, text: str) -> bool:
    """이름으로 용도를 알 수 없는 임의 값인지: 토큰의 모양이고, 이름에 비밀값·개인정보·식별자·해시·캐시를 뜻하는 낱말이 없다.

    낱말로 된 이름(payload, body)의 긴 값은 암호문일 때가 많으므로 짧은 값만 본다. 난독화한 이름(a, k1, x9)은 길이를 가리지 않는다."""
    tokens = _tokens(name)
    if tokens & (_ID_NAMES - {"key", "code", "no", "last"} | _TOLD_WORDS) or stored_kind(name) or other_token(name) or _personal_kinds(name) or not _BODY_RUN.search(text) \
            or not re.search(r"\d", text) or not re.search(r"[A-Za-z]", text) or re.search(r"\s", text) or _RAW_UUID.fullmatch(text) or _SLUG.fullmatch(text) \
            or _ANALYTICS_COOKIE.match(text) or _SEALED_FORM.fullmatch(text):
        return False
    return len(text) <= BLIND_CHARS or sum(map(str.isalpha, name.rpartition(".")[2])) <= 3


for _cached in (stored_kind, _personal_kinds, name_rules):          # 지정한 이름과 등록한 값이 바뀌면 다시 판단한다
    known.on_change(_cached.cache_clear)


def unwrapped(text: str) -> Iterator[tuple[str, bytes]]:
    """부호화한 글을 푼 (방식, 바이트) 후보. 열쇠 없이 되돌릴 수 있는 변환만 푼다."""
    if "%" in text and _PERCENT.search(text):
        yield "퍼센트 인코딩", unquote_to_bytes(text)
        return
    if m := _HEX_BODY.fullmatch(text):
        yield "16진수", bytes.fromhex(m.group(1))
    raw = unbase64(re.sub(r"\r?\n", "", text) if "\n" in text else text)
    if raw is not None:
        yield "base64", raw


def plain_text(raw: bytes) -> str | None:
    """부호화를 푼 바이트가 글이면 문자열 (UTF-8, 제어 문자 없음)."""
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
    return text if len(text) >= 4 and _BAD_CONTROLS.search(text) is None else None


_BAD_CONTROLS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def java_strings(raw: bytes) -> tuple[list[str], list[str]]:
    """Java 직렬화 자료의 (저장한 글, 객체의 필드 이름). 클래스 이름과 자료형 표기는 뺀다."""
    texts: list[str] = []
    fields: list[str] = []

    def text_at(at: int) -> tuple[str | None, int]:
        end = at + 2 + int.from_bytes(raw[at:at + 2], "big")
        text = plain_text(raw[at + 2:end].ljust(4)) if at + 2 < end <= len(raw) else None
        return (raw[at + 2:end].decode("utf-8"), end) if text is not None else (None, at)

    pos = 4
    while pos < len(raw) and len(texts) < 10_000:
        tag = raw[pos]
        if tag == 0x72:                                 # 클래스 설명: 이름, serialVersionUID, 표시, 필드 목록
            name, at = text_at(pos + 1)
            if name is not None and at + 11 <= len(raw):
                count, at = int.from_bytes(raw[at + 9:at + 11], "big"), at + 11
                for _ in range(count):
                    kind, (field_name, end) = raw[at:at + 1], text_at(at + 1)
                    if field_name is None:
                        break
                    fields.append(field_name)
                    at = end
                    if kind in (b"L", b"["):            # 자료형 이름: 새 문자열 또는 앞에 나온 것의 번호
                        at = text_at(at + 1)[1] if raw[at:at + 1] == b"t" else at + 5
                pos = at
                continue
        elif tag == 0x74:
            text, at = text_at(pos + 1)
            if text is not None:
                texts.append(text)
                pos = at
                continue
        elif tag == 0x77 and pos + 1 < len(raw):        # writeUTF 로 적은 글: 앞에 정수가 올 수 있다
            end = pos + 2 + raw[pos + 1]
            for at in range(pos + 2, min(end, pos + 14), 2):
                text, stop = text_at(at)
                if text is not None and stop == end:
                    texts.append(text)
                    break
            else:                                       # 다음이 직렬화 표식이 아니면 숫자 값 속의 우연한 0x77 이다
                end = end if end == len(raw) or raw[end:end + 1] and 0x70 <= raw[end] <= 0x7E else pos + 1
            pos = end
            continue
        pos += 1
    return texts, fields


_TINK_TYPE = b"type.googleapis.com/google.crypto.tink."


def tink_state(raw: bytes) -> str:
    """Tink 키셋의 상태: "clear"(대칭 키·개인키가 평문), "sealed"(다른 키로 암호화), "public"(공개키뿐), "unknown"(해석 불가), ""(키셋 아님)."""
    if _TINK_TYPE not in raw:
        return ""
    fields = _pb_fields(raw)
    keys = []
    for number, wire, value in fields:                  # Keyset{primary_key_id=1, key=2{key_data=1{type_url=1, value=2, key_material_type=3}}}
        data = next((v for n, w, v in _pb_fields(value) if n == 1 and w == 2), b"") if number == 2 and wire == 2 else b""
        parts = {n: v for n, _, v in _pb_fields(data)}
        if isinstance(parts.get(1), bytes) and parts[1].startswith(_TINK_TYPE):
            keys.append(bool(parts.get(2)) and parts.get(3) not in (3, 4))         # 3 공개키, 4 원격 키
    if keys:
        return "clear" if any(keys) else "public"
    return "sealed" if [n for n, _, _ in fields] == [2, 3] else "unknown"          # EncryptedKeyset{encrypted_keyset=2, keyset_info=3}


def tink_json(item: dict[str, Any]) -> str:
    """JSON 으로 적은 Tink 키셋의 keyData 이면 그 상태."""
    if not str(item.get("typeUrl") or "").startswith(_TINK_TYPE.decode()) or not item.get("value"):
        return ""
    return "public" if item.get("keyMaterialType") in ("ASYMMETRIC_PUBLIC", "REMOTE") else "clear"


def _bare(raw: str) -> str:
    """일치한 문구에서 이름과 구분자를 뗀 값 (`access_token": "값` → `값`). 짧은 값은 우연히 같을 수 있으므로 문구 그대로 둔다."""
    m = _LOOSE_VALUE.match(raw)
    value = m.group("value").strip(_VALUE_EDGE) if m else raw
    return value if len(value) >= 4 else raw


def _members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """JSON 객체. 같은 이름이 여러 번 나오면 값을 모두 목록으로 남긴다 (해석기는 마지막 값만 남기므로 앞의 값이 사라진다)."""
    node = dict(pairs)
    if len(node) == len(pairs):
        return node
    every: dict[str, list[Any]] = {}
    for name, value in pairs:
        every.setdefault(name, []).append(value)
    return {name: values if len(values) > 1 else values[0] for name, values in every.items()}


def _parse_json(text: str) -> Any:
    """JSON 객체·배열이면 해석 결과, 아니면 None."""
    body = text.strip().lstrip("\ufeff")
    if len(body) < 2 or body[0] not in "{[" or body[-1] not in "}]":
        return None
    try:
        return json.loads(body, object_pairs_hook=_members)
    except (ValueError, RecursionError):
        return None


def crowded(text: str) -> bool:
    """구조를 해석하면 메모리를 지나치게 쓰는 JSON·XML 인지 (압축을 풀면 항목이 수백만 개인 파일)."""
    if len(text) <= PARSE_ITEMS // 2:
        return False
    opening = text[:100].lstrip("\ufeff \t\r\n")[:1]
    if opening == "<":
        return text.count("<") > PARSE_ITEMS // 2
    return opening in ("{", "[") and text.count(",") + text.count("[") + text.count("{") > PARSE_ITEMS


def _parent(place: str) -> str:
    """자리(`data.user.`, `callback?`)에서 바로 바깥의 이름."""
    return re.split(r"[.?]", place.rstrip(".?"))[-1]


def _short_place(place: str) -> str:
    """증적과 상태에 적는 위치 (이름이 길고 깊은 JSON 의 경로는 가운데를 줄인다)."""
    return place if len(place) <= 200 else f"{place[:60]}…{place[-120:]}"


# =============================================================================
# 형식 판별
# =============================================================================

_MEDIA = [(0, b"\xff\xd8\xff", "이미지"), (0, b"\x89PNG\r\n\x1a\n", "이미지"), (0, b"GIF87a", "이미지"), (0, b"GIF89a", "이미지"),
          (8, b"WEBP", "이미지"), (8, b"WAVE", "소리"), (8, b"AVI ", "동영상"), (4, b"ftyp", "동영상"), (0, b"OggS", "소리"),
          (0, b"fLaC", "소리"), (0, b"ID3", "소리"), (0, b"\x1a\x45\xdf\xa3", "동영상"), (0, b"OTTO", "글꼴"), (0, b"ttcf", "글꼴"),
          (0, b"wOFF", "글꼴"), (0, b"wOF2", "글꼴")]
_CODE = [(0, b"\x7fELF", "네이티브 코드"), (0, b"pro\x00", "ART 프로파일"), (0, b"prm\x00", "ART 프로파일"), (0, b"\xca\xfe\xba\xbe", "클래스"),
         (0, b"\x00asm", "WebAssembly"), (0, b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f", "Hermes 바이트코드"), (0, b"EGL$", "셰이더 캐시"),
         (4, b"TFL3", "학습 모델")]
_ART_CODE = re.compile(rb"^(?:dex\n|cdex|vdex|oat\n|art\n)\d{3}\x00")       # 글자로 된 머리말이므로 판 번호까지 확인
_KEYSTORES = [(b"\xfe\xed\xfe\xed", "JKS"), (b"\xce\xce\xce\xce", "JCEKS"), (b"\x00\x00\x00\x01\x00\x00\x00\x14", "BKS"),
              (b"\x00\x00\x00\x02\x00\x00\x00\x14", "BKS")]
_DER_PRIVATE = re.compile(rb"^\x30(?:\x82..|\x81.|[\x20-\x7f])\x02\x01(?:\x00\x30[\x05-\x20]\x06[\x03-\x0b](?:\x2a\x86\x48|\x2b\x65)"
                          rb"|\x00\x02\x82|\x01\x04[\x14-\x42])", re.S)
_DER_PKCS12 = re.compile(rb"^\x30(?:\x82..|\x83...|\x84....|\x80)\x02\x01\x03\x30", re.S)
_DER_CERT = re.compile(rb"^\x30\x82..\x30\x82..\xa0\x03\x02\x01", re.S)
CHROME_ENTRY = b"\x30\x5c\x72\xa7\x1b\x6d\xfb\xfc"
_CHROME_EOF = b"\xd8\x41\x0d\x97\x45\x6f\xfa\xf4"
_LEVELDB_FILE = re.compile(r"^\d{5,}\.(log|ldb|sst)$")
_V8_VALUE = re.compile(rb"^(?:[\x80-\xff]{0,9}[\x00-\x7f])?\xff[\x01-\x3f]", re.S)      # IndexedDB 값: 버전 varint 뒤의 Blink·V8 직렬화 머리말
_LEVELDB_FOOT = b"\x57\xfb\x80\x8b\x24\x75\x47\xdb"
# 앱이 직접 쓰지 않는 구성 요소 파일. 형식 해석 없이 문자열 검색 결과만으로 판정한다
_FRAMEWORK = [(re.compile(p), d) for p, d in (
    (r"(^|/)app_webview[^/]*/(.*/)?(variations_seed\w*|variations_stamp|webview_data\.lock|font_unique_name_table\.pb)$", "WebView 구성"),
    (r"(^|/)(\.webview|app_webview[^/]*|WebView)/(.*/)?[^/]*\.pma$", "WebView 통계"),
    (r"(^|/)WebView/font_unique_name_table\.pb$", "WebView 구성"),
    (r"(^|/)(WebView|app_webview[^/]*)/(.*/)?No_Vary_Search/[^/]+$", "WebView 구성"),
    (r"(^|/)(WebView|app_webview[^/]*)/(.*/)?(index|the-real-index)$", "WebView 캐시 색인"),
    (r"(^|/)(WebView|app_webview[^/]*)/(.*/)?Code Cache/", "WebView 스크립트 캐시"),
    (r"(^|/)(WebView|app_webview[^/]*)/(.*/)?(GPUCache|Dawn\w*Cache|GrShaderCache|ShaderCache)/", "WebView 그래픽 캐시"),
    (r"(^|/)phenotype(_storage_info)?/(.*/)?[^/]+\.pb$", "Google Play 서비스 설정"),
    (r"(^|/)files/(profileInstalled|profileinstaller_profileWrittenFor_lastUpdateTime\.dat)$", "ART 프로파일 설치 기록"),
    (r"(^|/)MANIFEST-\d+$", "LevelDB 목록"),
)]
_LEAD_COMMENT = re.compile(r"\A(?:\s*(?://[^\n]*(?:\n|\Z)|/\*.*?\*/))+", re.S)
# 스타일시트로 볼 첫 줄: 선택자와 `{속성: 값;` 이 이어진다 (`[INFO] boot {v=3}` 같은 로그, `# 설정 {이름}` 같은 주석과 구분)
_CSS_TEXT = re.compile(r"\s*(?:@(?:media|font-face|(?:-webkit-)?keyframes|supports|page|namespace)\b[^{}\n]{0,300}\{"
                       r"|(?:[.#][A-Za-z_\-]|::?[a-z]|\*|(?:html|body|a|p|div|span|h[1-6]|[uo]l|li|table|t[dhr]|input|button|img|form|label|nav|main|header"
                       r"|footer|section|article|pre|code|abbr|hr|svg|textarea|select)(?![\w\-]))[^{}\n@=;]{0,300}"
                       r"\{\s*(?:--)?[a-z\-]{2,40}\s*:\s*[^{}\n]{1,300}[;}])")
_WEB_TEXT = re.compile(r"\s*(?:<!doctype html|<html|<svg|<(?:div|span|script|style|h[1-6]|[uo]l|li|br|img|section|article|nav|iframe)\b"
                       r"|[\"']use strict|[!(;]*\(?function|var |let |const |import |@charset|@import|:root|\(\(\)|\(self|(?:window|document|self)[.\[]"
                       r"|define\(|module\.exports|webpackJsonp|jquery|\$\(|if\s*\(|try\s*\{|async\s+function|class\s+\w+\s*(?:extends\s+[\w.]+\s*)?\{"
                       r"|export\s+(?:default|const|let|var|function|class|async|\{|\*))", re.I)


def entropy(data: bytes) -> float:
    """바이트 엔트로피 (0–8). 짧은 자료는 표본 크기의 이론 상한으로 보정한다."""
    sample = data[:65536]
    n = len(sample)
    if n < 32:
        return 0.0
    counts = Counter(sample).values()
    value = -sum(c / n * math.log2(c / n) for c in counts) + (len(counts) - 1) / (2 * n * math.log(2))
    return value * 8 / min(8.0, math.log2(n))


def web_kind(name: str, text: str) -> str:
    """스크립트·스타일시트·HTML 이면 판단 근거("name" 확장자, "text" 첫머리, "css" 스타일시트로 추정), 아니면 빈 문자열.

    주석으로 시작하는 설정 파일과 구분하려고 앞쪽 주석을 떼고 본다.
    """
    if name.lower().endswith((".js", ".css", ".html", ".htm", ".map")):
        return "name"
    body = _LEAD_COMMENT.sub("", text, count=1)
    return "text" if _WEB_TEXT.match(body) else "css" if _CSS_TEXT.match(body) else ""


_CODE_MARKS = [re.compile(p) for p in (r"\bfunction\b\s*[\w$]*\s*\(", r"\breturn\b", r"\b(?:var|let|const)\s+[\w$\[{]", r"=>", r"[!=]==", r"\btypeof\b",
                                        r"\b(?:require|import)\s*\(|\bmodule\.exports\b")]


def code_like(text: str) -> bool:
    """이름으로 알 수 없는 스크립트(CodePush 묶음, 웹 캐시의 f_000001)인지: 앞부분과 가운데 표본에 서로 다른 코드 문법이 자주 나온다."""
    half = len(text) // 2
    sample = text[:SMALL_BYTES] + (text[half:half + SMALL_BYTES] if len(text) > 2 * SMALL_BYTES else "")
    counts = [n for n in (sum(1 for _ in rx.finditer(sample)) for rx in _CODE_MARKS) if n >= 2]
    return len(counts) >= 3 and sum(counts) * 400 >= len(sample)


def known_binary(head: bytes, size: int) -> tuple[str, str] | None:
    """머리말로 확인되는 미디어·글꼴·코드 파일 → ("media"|"code", 이름)."""
    for offset, magic, desc in _MEDIA:
        if head[offset:offset + len(magic)] == magic and (offset != 8 or head[:4] == b"RIFF"):
            return "media", desc
    for offset, magic, desc in _CODE:
        if head[offset:offset + len(magic)] == magic:
            return "code", desc
    if _ART_CODE.match(head):
        return "code", "ART" if head[:3] in (b"oat", b"art") else "DEX"
    if head[:4] == b"\x00\x01\x00\x00" and 4 <= int.from_bytes(head[4:6], "big") <= 64 and head[12:16].strip().isalnum():
        return "media", "글꼴"
    if head[:2] == b"BM" and len(head) >= 6 and int.from_bytes(head[2:6], "little") == size:
        return "media", "이미지"
    if _DER_CERT.match(head):
        return "code", "인증서"
    return None


def _few_controls(text: str, spare: int = 0) -> bool:
    """글로 볼 수 있는지: 제어 문자와 해석하지 못한 문자가 200자에 하나 이하."""
    odd = sum(text.count(chr(c)) for c in range(32) if c not in (9, 10, 11, 12, 13, 27)) + text.count("\ufffd")
    return (odd - spare) * 200 <= len(text)


def decode_text(data: bytes, cut: bool = False) -> str | None:
    """텍스트 파일이면 문자열 (UTF-8, UTF-16 BOM, CP949), 바이너리면 None. cut: 뒷부분이 잘린 자료."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16", "replace")
        return text if _few_controls(text, spare=1) else None       # 끝에서 잘린 글자 하나는 허용
    text = None
    for tail in range(4 if cut else 1):
        try:
            text = data[:len(data) - tail].decode("utf-8-sig")
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        try:
            text = data.decode("cp949")
        except UnicodeDecodeError:
            return None
        wide = [c for c in text if ord(c) > 0x7F]
        if sum("가" <= c <= "힣" for c in wide) < len(wide) * 0.7:
            return None
    return text if _few_controls(text, spare=text.count("\ufffd")) else None


def binary_strings(data: bytes) -> str:
    """바이너리의 문자열 (ASCII·한글과, 두 바이트로 저장된 UTF-16LE 영문)."""
    text = re.sub(r"[^\x20-\x7e\u00a0-\uffff\n]+", "\n", data.decode("utf-8", "ignore"))
    wide = [m.group(0).decode("utf-16-le", "ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", data)]
    return text + ("\n" + "\n".join(wide) if wide else "")


# =============================================================================
# 형식별 해석기
# =============================================================================

_CHAR_REF = re.compile(r"&#(?:x([0-9A-Fa-f]{1,8})|(\d{1,8}));")
_BAD_CHARS = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def _xml_root(text: str) -> ET.Element | None:
    """XML 의 최상위 요소. Android 는 제어 문자도 &#1; 로 기록하므로 XML 이 허용하지 않는 문자는 바꾼 뒤 다시 해석한다."""
    text = text.strip()
    start = text.find("<!DOCTYPE")
    if start >= 0:                                      # 내부 선언(`[`)이 있는 문서 형식은 개체를 정의할 수 있으므로 해석하지 않는다
        end = re.compile(r"[\[>]").search(text, start, start + 2000)
        if end is None or end.group() == "[":
            return None
        text = text[:start] + text[end.end():]
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        return None

    def legal(m: re.Match[str]) -> str:
        code = int(m.group(1), 16) if m.group(1) else int(m.group(2))
        return m.group(0) if code in (9, 10, 13) or 0x20 <= code < 0xD800 or 0xE000 <= code < 0xFFFE or 0x10000 <= code <= 0x10FFFF else "\ufffd"

    for repair in (False, True):
        try:
            return ET.fromstring((_BAD_CHARS.sub("\ufffd", _CHAR_REF.sub(legal, text)) if repair else text).encode("utf-8"))
        except (ET.ParseError, ValueError, LookupError):
            continue
    return None


_PREFS_START = re.compile(r"\ufeff?\s*(?:<\?xml[^>]*\?>\s*)?<map[\s/>]")
_PREFS_ITEM = re.compile(r"<(?:string|int|long|float)\s+name=\"(?P<name>[^\"]*)\"(?:\s+value=\"(?P<value>[^\"]*)|\s*>(?P<text>[^<]*))"
                         r"|<set\s+name=\"(?P<set>[^\"]*)\"|<string>(?P<item>[^<]*)")


def loose_prefs(text: str) -> list[tuple[str, str]]:
    """끝이 잘렸거나 손상되어 해석되지 않는 shared_prefs XML 에서 찾은 (이름, 값) 목록."""
    pairs: list[tuple[str, str]] = []
    group = ""
    for m in _PREFS_ITEM.finditer(text):
        if m.group("set") is not None:
            group = html.unescape(m.group("set"))
        elif m.group("item") is not None:
            pairs.append((group, html.unescape(m.group("item"))))
        else:
            pairs.append((html.unescape(m.group("name")), html.unescape(m.group("value") or m.group("text") or "")))
    return pairs


_XML_START = re.compile(r"\ufeff?\s*<(?:\?xml\b|!--|[A-Za-z_])")
# 해석되지 않는 XML 에서 찾는 요소: 이름, 속성, 여는 태그 바로 뒤의 글
_XML_TAG = re.compile(r"<(?P<tag>[\w.:\-]{1,64})(?P<attrs>(?:\s+[\w.:\-]{1,64}\s*=\s*(?:\"[^\"<]{0,2000}\"|'[^'<]{0,2000}')){0,30})\s*/?>(?P<text>[^<]{0,2000})")
_XML_ATTRIBUTE = re.compile(r"([\w.:\-]{1,64})\s*=\s*(?:\"([^\"<]*)\"|'([^'<]*)')")
_XML_CLOSED = re.compile(r"<(?P<tag>[\w.:\-]{1,64})(?:\s[^<>]{0,400})?>[^<]{1,2000}</(?P=tag)\s*>")
_XML_SCREENS = {"resources", "html", "svg", "body", "div"}           # 화면 문구를 담는 XML 의 최상위 요소
_XML_VALUES = {"string", "value", "val", "data", "integer", "v"}


def xml_pairs(text: str) -> tuple[Iterator[tuple[str, str]], bool, bool] | None:
    """일반 XML 의 (요소·속성 이름, 값), 끝까지 해석했는지, 화면 구성 문서인지. 선언도 닫힌 요소도 없으면 XML 이 아닌 것으로 보고 None."""
    root = _xml_root(text)
    if root is None:
        if not text.lstrip("\ufeff \t\r\n").startswith("<?xml") and not _XML_CLOSED.search(text):
            return None
        return _loose_xml(text), False, False
    return _tree_xml(root), True, _xml_name(root) in _XML_SCREENS


def _xml_name(node: ET.Element) -> str:
    return str(node.tag).rsplit("}", 1)[-1].lower()


def _loose_xml(text: str) -> Iterator[tuple[str, str]]:
    for m in _XML_TAG.finditer(text):
        attributes = [(k, html.unescape(a or b)) for k, a, b in _XML_ATTRIBUTE.findall(m.group("attrs"))]
        yield from _xml_items(m.group("tag").rsplit(":", 1)[-1], attributes, html.unescape(m.group("text")))


def _tree_xml(root: ET.Element) -> Iterator[tuple[str, str]]:
    for node in root.iter():
        yield from _xml_items(str(node.tag).rsplit("}", 1)[-1], [(k.rsplit("}", 1)[-1], v) for k, v in node.items()], node.text or "")
        before = None
        for child in node:                              # 이름과 값을 이웃한 요소에 나누어 적은 형식: <key>이름</key><string>값</string>
            if before is not None and _xml_name(before) in ("key", "name") and _xml_name(child) in _XML_VALUES:
                name = (before.text or "").strip()
                if len(name) <= 64 and stored_kind(name) and (child.text or "").strip():
                    yield name, child.text.strip()
            before = child


def _xml_items(tag: str, attributes: list[tuple[str, str]], text: str) -> Iterator[tuple[str, str]]:
    label = next((value for name, value in attributes if name in ("key", "name") and value), tag)
    name = tag if stored_kind(tag) else label
    if text.strip():
        yield name, text.strip()
    for attribute, value in attributes:
        yield (name if attribute == "value" else attribute), value


def csv_pairs(text: str) -> Iterator[tuple[str, str]] | None:
    """구분자로 나눈 표에서 판정할 (이름, 값). 표가 아니면 None. 이름이 민감하지 않은 열은 안쪽을 풀어야 하는 값과 긴 번호만 돌려준다 (그 밖의 값은 패턴 검색이 맡는다).

    첫 줄을 열 이름으로 보되, 이름과 값 두 칸으로 된 줄의 모음일 수 있으면 첫 칸을 이름으로 본다.
    """
    first, _, rest = text.lstrip("\ufeff").partition("\n")
    mark = next((s for s in ",;\t|" if s in first), "")
    if not mark or not rest.strip() or len(first) > 10_000:
        return None
    try:
        names = [n.strip() for n in next(csv.reader([first.strip()], delimiter=mark))]
        width = len(next(csv.reader([rest.split("\n", 1)[0].strip()], delimiter=mark), []))
    except (csv.Error, StopIteration):
        return None
    if width != len(names) or not _CSV_NAME.fullmatch(names[0]):
        return None
    keyed = len(names) == 2 and not _plain_name(names[1])        # 둘째 칸이 열 이름이 아니면 `이름,값` 줄의 모음이다
    if not keyed and not all(_CSV_HEAD.fullmatch(n) for n in names):
        return None
    wanted = [(i, n) for i, n in enumerate(names) if stored_kind(n) or _personal_kinds(n) or _PERSONAL_KO.search(n)]
    columns = [w for w in wanted if not (keyed and w[0] == 0)]
    others = [w for w in enumerate(names) if w not in wanted]

    def values() -> Iterator[tuple[str, str]]:
        rows = csv.reader(io.StringIO(rest, newline=""), delimiter=mark)
        for number, row in enumerate(chain([names], rows)):
            named = keyed and len(row) == 2 and _CSV_NAME.fullmatch(row[0].strip()) is not None
            if named:
                yield row[0].strip(), row[1]
            for at, name in columns if number else ():
                if at < len(row):
                    yield name, row[at]
            for at, name in others if number and not named else ():
                if at < len(row) and _DEEP_CELL.match(row[at]):
                    yield name, row[at]
    return values()


# 부호화했거나 구조가 있는 값, 구분 기호 없는 번호
_DEEP_CELL = re.compile(r"[ \t]*(?:[A-Za-z0-9+/_%\-]{16,}={0,2}[ \t]*$|data:|[{\[<]|\d{13,16}$)")
_CSV_NAME = re.compile(r"[A-Za-z_가-힣][\w가-힣.\-]{0,63}")
_CSV_HEAD = re.compile(r"(?=.{1,64}\Z)[A-Za-z_가-힣][\w가-힣.\-]*(?: [\w가-힣.\-]+){0,3}")          # 열의 이름은 띄어 적기도 한다 (access token)


def _plain_name(name: str) -> bool:
    """자격증명·개인정보 항목의 이름에 쓰는 단어로만 된 이름인지."""
    return set(name_tokens(name)) <= _NAME_WORDS | _PERSONAL_WORDS or bool(re.fullmatch(r"[가-힣]{2,8}", name) and (sensitive_name(name) or _PERSONAL_KO.search(name)))


_JSON_START = re.compile(r"\ufeff?\s*(?:\{\s*(?:[\"}]|\Z)|\[\s*(?:(?:-?\d+(?:\.\d+)?|null|true|false)\s*,\s*){0,50}(?:[\[{\"\]]|\Z))")
_JSON_LINE = re.compile(r"\{\s*(?:[\"}]|\Z)|\[\s*(?:[\[{\"\]]|(?:-?\d+(?:\.\d+)?|null|true|false)\s*[,\]]|\Z)")
_JSON_PAIR = re.compile(r'"(?P<key>(?:[^"\\\n]|\\.){1,200})"\s*:\s*(?:"(?P<text>(?:[^"\\]|\\.)*)|(?P<bare>-?\d[\d.]*))')


def json_values(text: str, stop: Callable[[], bool] = lambda: False) -> tuple[Iterator[Any], list[str]]:
    """이어 붙인 JSON 값(줄마다 하나인 기록 포함)과, 해석하지 못해 남긴 줄. 남긴 줄의 목록은 값을 모두 꺼낸 뒤에 완성된다.

    한 줄 안에서 먼저 해석하고, 되지 않으면 여러 줄에 걸친 값으로 다시 해석한다. 두 번째 해석은 실패할 때마다 앞부분을 다시 훑으므로 횟수를 제한한다.
    """
    rest: list[str] = []

    def values() -> Iterator[Any]:
        decoder = json.JSONDecoder(object_pairs_hook=_members)
        pos = failures = 0
        while pos < len(text):
            end = text.find("\n", pos)
            line = text[pos:len(text) if end < 0 else end]
            at, following = 0, pos + len(line) + 1
            while at < len(line):
                if line[at] in " \t\r,\ufeff":
                    at += 1
                    continue
                if stop():
                    return
                if not _JSON_LINE.match(line, at):
                    rest.append(line[at:])
                    break
                try:
                    node, at = decoder.raw_decode(line, at)
                except (ValueError, RecursionError):
                    try:
                        if end < 0 or failures >= 30:
                            raise ValueError
                        node, following = decoder.raw_decode(text, pos + at)
                    except (ValueError, RecursionError) as e:
                        failures += 10 if isinstance(e, RecursionError) else 1       # 지나치게 깊은 구조는 몇 번이면 충분하다
                        rest.append(line[at:])
                        break
                    at = len(line)
                yield node
            pos = following
    return values(), rest


def _json_text(raw: str) -> str:
    try:
        return str(json.loads(f'"{raw}"', strict=False))
    except ValueError:
        return raw


def parse_prefs_xml(text: str) -> list[tuple[str, str]] | None:
    """shared_prefs XML 의 (이름, 값) 목록 (개체 참조를 푼 값). boolean 제외. 형식이 아니면 None."""
    root = _xml_root(text) if "<map" in text else None
    if root is None or root.tag != "map":
        return None
    pairs: list[tuple[str, str]] = []
    for item in root:
        name = item.get("name", "")
        if item.tag == "boolean":
            continue
        if item.tag == "set":
            pairs += [(name, child.text or "") for child in item]
        else:
            pairs.append((name, item.get("value") if item.get("value") is not None else (item.text or "")))
    return pairs


_PREFS_FLAG = re.compile(r'<boolean\s+name="([^"<>]*)"\s+value="(true|false)"')
_KEYSET = re.compile(r"^__androidx_security_crypto_encrypted_(?:prefs|file)_(?:.*_)?keyset__$")


def is_tink(text: str) -> bool:
    """EncryptedSharedPreferences 의 암호문인지: base64 를 풀면 Tink 판 번호 1, 키 식별자 4바이트, 16바이트 이상의 암호문이 나온다."""
    raw = unbase64(text)
    return raw is not None and raw[:1] == b"\x01" and len(raw) >= 21


def keyset_state(text: str) -> str:
    """EncryptedSharedPreferences 의 키셋 값(16진수, base64, JSON)의 상태. "clear", "sealed", "public" 이 아니면 "unknown"."""
    node = _parse_json(text)
    if isinstance(node, dict):
        parts = [k["keyData"] for k in node.get("key") or [] if isinstance(k, dict) and isinstance(k.get("keyData"), dict)]
        return "clear" if any(tink_json(p) == "clear" for p in parts) else "sealed" if node.get("encryptedKeyset") else "unknown"
    for _, raw in unwrapped(text.strip()):
        if state := tink_state(raw) or ("sealed" if raw[:1] == b"\x12" else ""):      # 첫 필드가 encrypted_keyset. 평문 키셋은 primary_key_id 로 시작한다
            return state
    return "unknown"


def pb_read(data: bytes) -> tuple[list[tuple[int, int, Any]], bool]:
    """protobuf 메시지의 ([(필드 번호, 와이어 타입, 값)], 전체 바이트가 필드로 빠짐없이 해석되는지). 손상된 뒷부분은 버린다."""
    fields: list[tuple[int, int, Any]] = []
    pos = 0
    try:
        while pos < len(data):
            tag, pos = _varint(data, pos)
            number, wire = tag >> 3, tag & 7
            if wire == 0:
                value, end = _varint(data, pos)
            else:
                size, pos = _varint(data, pos) if wire == 2 else ({1: 8, 5: 4}.get(wire, 0), pos)
                end = pos + size
                value = data[pos:end]
            if not number or wire not in (0, 1, 2, 5) or end > len(data) or len(fields) >= PB_FIELDS:
                return fields, False
            fields.append((number, wire, value))
            pos = end
    except ValueError:
        return fields, False
    return fields, True


def _utf8(raw: bytes) -> str | None:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def pb_text(raw: bytes) -> str | None:
    """protobuf 의 길이 지정 필드가 글이면 문자열 (한 글자도 포함), 제어 문자가 있으면 None."""
    text = _utf8(raw)
    return text if text is not None and _BAD_CONTROLS.search(text) is None else None


def pb_form(raw: bytes, text: str | None) -> str:
    """길이 지정 필드의 값이나 파일이 protobuf 메시지인지: "message", "text"(글이나 그 밖의 바이트), "either"(어느 쪽인지 알 수 없는 글). text: 글로 읽은 값.

    필드 번호가 1이거나 4 이상이고 길이가 9·10·13·32–126 바이트이면 번호와 길이도 글자와 같은 바이트이므로, 글로 읽히는 값도 필드로 나뉘는지 본다.
    번호가 순서대로이고 길이 지정 필드가 있으면 메시지이다. 글자만으로 된 8·4바이트 값은 실제 숫자에 거의 없고 토큰에는 흔하므로 글로 본다.
    필드가 하나이고 번호와 길이가 모두 영문자나 숫자이면(`B0…`) 토큰의 첫 두 글자와 구분할 수 없다.
    """
    fields, whole = pb_read(raw)
    if not whole or text is None or text[:1] == "\n":
        return "message" if whole else "text"
    numbers, wires = [n for n, _, _ in fields], {w for _, w, _ in fields}
    if 2 not in wires or not wires <= {0, 2} or numbers != sorted(numbers):
        return "text"
    return "either" if len(fields) == 1 and raw[:2].isalnum() else "message"


_FIELD_MARK = re.compile(r"[\x00-\x08\x0e-\x1f]")        # 글에는 없고 protobuf 의 필드 번호와 길이에 나오는 바이트
_PREFERENCE_WIRES = {1: 0, 2: 5, 3: 0, 4: 0, 5: 2, 6: 2, 7: 1, 8: 2}        # Value 의 값: 참·거짓, float, int, long, 글, 글 집합, double, bytes


def _preference(raw: bytes) -> bool:
    """Preferences DataStore 의 Value 메시지(값 하나)인지."""
    fields, whole = pb_read(raw)
    if not whole or len(fields) != 1 or _PREFERENCE_WIRES.get(fields[0][0]) != fields[0][1]:
        return False
    number, _, value = fields[0]
    if number == 6:
        members, whole = pb_read(value)
        return whole and all((n, w) == (1, 2) and _utf8(v) is not None for n, w, v in members)
    return value <= 1 if number == 1 else number != 5 or _utf8(value) is not None


def preference_keys(fields: list[tuple[int, int, Any]], named: bool) -> tuple[set[str], list[tuple[int, int, Any]]]:
    """(Preferences DataStore 의 항목으로 읽을 이름, 그 스키마(map<string, Value>)와 맞지 않는 필드). Proto DataStore 는 앱마다 스키마가 달라 여기에 맞지 않는다.

    named: 이름이 .preferences_pb 인 파일. 맞지 않는 필드가 섞여 있어도 나머지 항목은 읽는다. 다른 파일은 모든 필드가 맞아야 한다.
    map<string, string> 의 글도 우연히 Value 로 읽힐 수 있다: 9 로 시작하는 9자는 double, B 로 시작하는 긴 글은 bytes, 공백과 글자 하나는 정수와 같은 바이트이다.
    그런 값뿐이면 맞지 않는 것으로 본다 (모든 필드가 맞는 .preferences_pb 에서는 글을 담은 bytes 와 작은 정수가 실제로 나온다).
    """
    entries: list[tuple[str, str]] = []                 # (이름, 글로도 읽히는 값의 첫 글자). 맞지 않는 필드는 이름이 없다
    for number, wire, item in fields:
        parts, whole = pb_read(item) if (number, wire) == (1, 2) else ([], False)
        fit = whole and [(n, w) for n, w, _ in parts] == [(1, 2), (2, 2)] and _preference(parts[1][2])
        entries.append(((_utf8(parts[0][2]) or "", (pb_text(parts[1][2]) or "")[:1]) if fit else ("", "")))
    exact = all(key for key, _ in entries)
    sure = {key for key, first in entries if key and (not first or first not in ("9" if named and exact else "9B "))}
    if not sure or not (exact or named):
        return set(), fields
    if exact:
        return {key for key, _ in entries}, []
    return sure, [part for part, (key, _) in zip(fields, entries) if key not in sure]


_ENTRY_NAME = re.compile(r"[A-Za-z_가-힣][\w가-힣.\-/:$|]{0,63}")


def pb_entry(fields: list[tuple[int, int, Any]], member: bool) -> tuple[str, bool]:
    """메시지의 1번 글이 2번 값의 이름이면 (이름, map 의 항목인지), 아니면 빈 이름.

    member: map 의 항목일 수 있는 자리의 메시지. 필드가 1과 2뿐이면 map 의 항목과 같은 모양이다. 그 밖의 메시지는 1번 글이 자격증명의 이름일 때만 이름으로 본다.
    """
    if [n for n, _, _ in fields[:2]] != [1, 2] or fields[0][1] != 2:
        return "", False
    name = pb_text(fields[0][2]) or ""
    if member and len(fields) == 2 and _ENTRY_NAME.fullmatch(name) and not opaque(name):
        return name, True
    return (name if len(name) <= 64 and len(fields) <= 12 and "@" not in name and stored_kind(name) else ""), False


def parse_mmkv(data: bytes) -> list[tuple[str, str]] | None:
    """MMKV 파일 ([길이 4바이트][자리표시 varint][키][값]...) 의 (이름, 값) 목록. 해석할 수 없으면(암호화 등) None."""
    if len(data) < 8:
        return None
    size = int.from_bytes(data[:4], "little")
    if size == 0:
        return []
    if size > len(data) - 4:
        return None
    body = data[4:4 + size]
    pairs: list[tuple[str, str]] = []
    try:
        _, pos = _varint(body, 0)
        while pos < len(body):
            length, pos = _varint(body, pos)
            key = body[pos:pos + length].decode("utf-8")
            pos += length
            length, pos = _varint(body, pos)
            value = body[pos:pos + length]
            if not key or not key.isprintable() or len(value) != length:
                return None
            pos += length
            if value:
                pairs.append((key, _mmkv_value(value)))
    except (ValueError, UnicodeDecodeError):
        return None
    return pairs


def mmkv_rest(data: bytes) -> bytes:
    """MMKV 의 기록 길이 밖에 남은 자료 (정리하면서 짧아지기 전의 항목)."""
    return data[4 + int.from_bytes(data[:4], "little"):].strip(b"\x00")


def gunzip(data: bytes, limit: int) -> tuple[bytes, bytes, str]:
    """이어 붙인 gzip 전체의 (내용, 뒤에 붙은 다른 자료, 끝까지 풀지 못한 사유)."""
    out = bytearray()
    pos = 0
    while pos < len(data):
        if data[pos:pos + 2] != b"\x1f\x8b":
            return bytes(out), data[pos:].strip(b"\x00"), ""
        stream = zlib.decompressobj(31)
        window = 1024                                   # 작은 묶음이 많아도 나머지를 매번 복사하지 않게 조금씩 넣는다
        while not stream.eof:
            if len(out) >= limit:
                return bytes(out), b"", "압축 해제 상한 초과"
            piece = data[pos:pos + window]
            if not piece:
                return bytes(out), b"", "압축 파일 끝부분 없음"
            try:
                out += stream.decompress(piece, limit - len(out))
            except zlib.error:
                return bytes(out), b"", "압축 해제 실패"
            pos += len(piece) - len(stream.unused_data) - len(stream.unconsumed_tail)
            window = min(window * 4, MIB)
    return bytes(out), b"", ""


def _mmkv_value(value: bytes) -> str:
    try:
        length, pos = _varint(value, 0)
        if length and length == len(value) - pos:
            return value[pos:].decode("utf-8")
        if pos == len(value):
            return str(length)
    except (ValueError, UnicodeDecodeError):
        pass
    return binary_strings(value).strip() or value.hex()[:64]


def snappy_decompress(data: bytes, limit: int = INFLATE_LIMIT) -> bytes:
    """Snappy 블록 압축 해제 (LevelDB 테이블 블록용). 손상되면 ValueError. 머리말에 적힌 길이보다 길게 풀지 않는다."""
    total, pos = _varint(data, 0)
    if total > limit:
        raise ValueError("압축 해제 상한 초과")
    out = bytearray()
    size = len(data)
    while pos < size and len(out) <= total:
        tag = data[pos]
        pos += 1
        if tag & 3 == 0:
            length = tag >> 2
            if length >= 60:
                extra = length - 59
                length = int.from_bytes(data[pos:pos + extra], "little")
                pos += extra
            length += 1
            out += data[pos:pos + length]
            pos += length
            continue
        if tag & 3 == 1:
            length, offset = ((tag >> 2) & 7) + 4, (tag >> 5) << 8 | (data[pos] if pos < size else 0)
            pos += 1
        else:
            width = 2 if tag & 3 == 2 else 4
            length, offset = (tag >> 2) + 1, int.from_bytes(data[pos:pos + width], "little")
            pos += width
        start = len(out) - offset
        if offset <= 0 or start < 0:
            raise ValueError("Snappy 참조 위치 오류")
        if offset >= length:
            out += out[start:start + length]
        else:
            chunk = bytes(out[start:])
            out += (chunk * (length // offset + 1))[:length]
    if len(out) != total:
        raise ValueError("Snappy 길이 불일치")
    return bytes(out)


def leveldb_log(data: bytes, stop: Callable[[], bool] = lambda: False) -> tuple[list[tuple[bytes, bytes]], bool]:
    """LevelDB 로그(.log) 의 기록 [(키, 값)] 과 끝까지 해석했는지. 손상된 조각은 건너뛰고 다음 블록부터 이어서 읽는다."""
    records: list[bytes] = []
    pending: list[bytes] = []
    pos, whole, count = 0, True, 0
    while pos + 7 <= len(data):
        count += 1
        if count % 4096 == 0 and stop():
            return [], False
        room = 32768 - pos % 32768
        if room < 7:
            pos += room
            continue
        length, kind = struct.unpack("<HB", data[pos + 4:pos + 7])
        if kind == 0 and length == 0:                   # 미리 할당한 0 채움 영역
            pos += room
            continue
        chunk = data[pos + 7:pos + 7 + length]
        if kind not in (1, 2, 3, 4) or len(chunk) != length or length + 7 > room:
            whole = False
            pending = []
            pos += room
            continue
        pos += 7 + length
        if kind in (1, 2):
            pending = []
        pending.append(chunk)
        if kind in (1, 4):
            records.append(b"".join(pending))
            pending = []
    pairs: list[tuple[bytes, bytes]] = []
    for record in records:
        try:
            at = 12
            while at < len(record):
                count += 1
                if count % 4096 == 0 and stop():
                    return pairs, False
                kind = record[at]
                length, at = _varint(record, at + 1)
                key, at = record[at:at + length], at + length
                if kind == 1:
                    length, at = _varint(record, at)
                    pairs.append((key, record[at:at + length]))
                    at += length
                elif kind != 0:
                    raise ValueError("기록 종류 오류")
        except ValueError:
            whole = False
    return pairs, whole


def leveldb_table(data: bytes, limit: int = INFLATE_LIMIT, stop: Callable[[], bool] = lambda: False) -> tuple[list[tuple[bytes, bytes]], bool]:
    """LevelDB 테이블(.ldb, .sst) 의 [(키, 값)] 과 끝까지 해석했는지.

    limit: 압축을 푼 블록과 앞부분을 이어 붙인 키·값의 합계 상한. 압축이 손상된 블록과 여러 번 적힌 블록도 합계에 넣거나 건너뛴다.
    """
    left = limit

    def spend(size: int) -> None:
        nonlocal left
        left -= size
        if left < 0 or stop():
            raise OverflowError("해석 상한 초과")

    def block(offset: int, size: int) -> bytes:
        body, kind = data[offset:offset + size], data[offset + size:offset + size + 1]
        if len(body) != size or kind not in (b"\x00", b"\x01"):
            raise ValueError("지원하지 않는 블록 압축")
        spend(max(size, _varint(body, 0)[0] if kind == b"\x01" else 0))
        return snappy_decompress(body) if kind == b"\x01" else body

    def entries(body: bytes) -> Iterator[tuple[bytes, bytes]]:
        end = len(body) - 4 - 4 * int.from_bytes(body[-4:], "little")
        pos, key = 0, b""
        while pos < end:
            shared, pos = _varint(body, pos)
            fresh, pos = _varint(body, pos)
            length, pos = _varint(body, pos)
            key = key[:shared] + body[pos:pos + fresh]
            pos += fresh
            spend(len(key) + 64)                        # 이름 하나에 드는 메모리까지 센다
            yield key, body[pos:pos + length]
            pos += length

    if len(data) < 48 or data[-8:] != _LEVELDB_FOOT:
        return [], False
    pairs: list[tuple[bytes, bytes]] = []
    whole = True
    seen: set[int] = set()
    try:
        _, pos = _varint(data[-48:], 0)
        _, pos = _varint(data[-48:], pos)
        offset, pos = _varint(data[-48:], pos)
        size, pos = _varint(data[-48:], pos)
        handles = [value for _, value in entries(block(offset, size))]
    except (ValueError, IndexError, OverflowError):
        return [], False
    for handle in handles:
        try:
            offset, pos = _varint(handle, 0)
            size, pos = _varint(handle, pos)
            if offset in seen:
                whole = False
                continue
            seen.add(offset)
            pairs += [(key[:-8], value) for key, value in entries(block(offset, size))]
        except OverflowError:
            return pairs, False
        except (ValueError, IndexError):
            whole = False
    return pairs, whole


def _leveldb_text(raw: bytes) -> str | None:
    """LevelDB 키·값의 문자열. Chromium 은 첫 바이트로 UTF-16(0)과 한 바이트 문자(1)를 구분한다."""
    if raw[:1] == b"\x00" and len(raw) > 1 and len(raw) % 2:
        text = raw[1:].decode("utf-16-le", "replace")
        return text if _few_controls(text) else None
    if raw[:1] == b"\x01":
        text = raw[1:].decode("latin-1")
        return text if _few_controls(text) else None    # 첫 바이트가 우연히 1인 바이너리
    if len(raw) >= 4 and len(raw) % 2 == 0 and raw[1::2].count(0) == len(raw) // 2:
        return raw.decode("utf-16-le", "replace")
    return decode_text(raw)


# =============================================================================
# 파일 하나의 판정
# =============================================================================

class Analyser:
    """형식 판별과 판정. 결과는 상태 파일에 저장할 수 있는 기록(dict)이다."""

    def __init__(self, rules: list[Rule], stop: Callable[[], bool] | None = None) -> None:
        self.rules = rules
        self.stop = stop
        self.left = INFLATE_LIMIT                       # 지금 판정하는 기기 파일에 남은 압축 해제 분량

    def judge(self, name: str, web: bool = False) -> Judge:
        return Judge(self.rules, name, web, self.stop)

    @staticmethod
    def record(state: str, kind: str, reason: str = "", judge: Judge | None = None, **extra: Any) -> dict[str, Any]:
        """판정 기록. 일부라도 해석하지 못했으면 발견 여부와 관계없이 미판정으로 남긴다."""
        reasons = [reason] if reason else []
        if judge is not None:
            judge.settle()
            reasons += [r for r in judge.partial if r not in reasons]
        if reasons and state in (JUDGED, ENCRYPTED):
            state = UNREAD
        others = len(reasons[REASONS:]) + (judge.missed if judge else 0)
        if judge is not None:
            lone = [{"level": "review", "kind": "personal", "text": text, "n": 1, "same": False} for text in judge.lone.values()]
            counts = {"entries": len(judge.entries), "signed": judge.signed, "lone": lone, "issued": judge.issued}
            sealed = {"sealed": judge.sealed, "keys": judge.keys} if judge.sealed or judge.keys else {}
            extra = {**{k: v for k, v in counts.items() if v}, **sealed, **extra}
        return {"state": state, "kind": kind, "why": "; ".join(reasons[:REASONS]) + (f" 외 {others}건" if others else ""),
                "found": list(judge.findings.values()) if judge else [], "more": dict(judge.more) if judge else {},
                "notes": list(judge.notes) if judge else [], **extra}

    def content(self, name: str, data: bytes, size: int, cut: bool | str = False, siblings: Callable[[str], bool] | None = None,
                depth: int = 0, web: bool = False) -> dict[str, Any]:
        """SQLite 가 아닌 파일 하나의 판정.

        cut: 뒷부분이 없는 자료 (문자열이면 그 사유). siblings: 같은 디렉터리에 그 이름의 파일이 있는지. web: 웹 콘텐츠로 받은 자료.
        """
        if not depth:
            self.left = INFLATE_LIMIT
        has = siblings or (lambda _: False)
        limit_reason = cut if isinstance(cut, str) else f"크기 초과(앞 {human(len(data))}만 판정)" if cut else ""
        cut = bool(cut)
        base = posixpath.basename(name)
        if not data:
            return self.record(EMPTY, "빈 파일")
        known = known_binary(data[:64], size)
        if known:
            return self.record(EXCLUDED, known[1])
        if not data.strip(b"\x00"):
            return self.record(EMPTY if not cut else UNREAD, "0 으로 채운 파일", limit_reason)
        for magic, desc in _KEYSTORES:
            if data.startswith(magic):
                return self._keystore(name, desc)
        if _DER_PKCS12.match(data):
            return self._keystore(name, "PKCS12")
        if _DER_PRIVATE.match(data):
            judge = self.judge(name)
            judge.add("fail", "hit", "der", f"[개인키(DER)] 암호화되지 않은 개인키 파일 ({name})")
            return self.record(JUDGED, "개인키", judge=judge)
        framework = next((desc for rx, desc in _FRAMEWORK if rx.search(name)), None)
        if framework:
            judge = self.judge(name, web=True)
            judge.scan(binary_strings(data))
            return self.record(JUDGED, framework, limit_reason, judge, framework=True)
        if data.startswith(CHROME_ENTRY):
            return self._http_cache(name, data, limit_reason, depth)
        if data[16:20] == b"T-DB":
            judge = self.judge(name)
            self._binary_names(judge, data)
            return self.record(UNREAD, "Realm DB", "Realm DB(문자열만 검색, 구조 해석 불가)", judge)
        if data[:2] == b"\x1f\x8b":
            return self._gzip(name, data, limit_reason, depth, web)
        if data[:4] == b"PK\x03\x04":
            return self._zip(name, data, limit_reason, depth, web)
        if data[:5] == b"%PDF-":
            return self._strings(name, data, "PDF 문서", "PDF 문서(본문 해석 불가)")
        if data[:4] == b"\xac\xed\x00\x05":
            return self._strings(name, data, "Java 직렬화 객체", "Java 직렬화 객체(문자열만 검색)")
        leveldb = _LEVELDB_FILE.match(base)
        if leveldb and (has("CURRENT") or data[-8:] == _LEVELDB_FOOT):
            return self._leveldb(name, data, leveldb.group(1), limit_reason)
        if base.endswith(".crc") and has(base[:-4]) and len(data) >= 8 and decode_text(data) is None:
            return self.record(EXCLUDED, "MMKV 검사값")
        if has(base + ".crc") or "/mmkv/" in f"/{name}":
            pairs = parse_mmkv(data)
            if pairs is not None:
                judge = self.judge(name)
                judge.pairs(pairs)
                judge.entries.update(key for key, _ in pairs)
                if rest := mmkv_rest(data):
                    judge.scan(binary_strings(rest), "MMKV 이전 기록", fresh=True)
                    self._names(judge, rest)
                return self.record(JUDGED, "MMKV", limit_reason, judge)
            if decode_text(data) is None:
                return self._strings(name, data, "MMKV", "MMKV(암호화 추정, 해석 불가)")
        if base.endswith(".realm.lock"):
            return self.record(EXCLUDED, "Realm 잠금 파일")
        named, stored = base.endswith(".preferences_pb"), "/datastore/" in f"/{name}"
        packed = named or stored or base.endswith(".pb")
        fields, whole = pb_read(data) if len(data) >= 4 else ([], False)
        message = whole and any(wire == 2 for _, wire, _ in fields)         # 글을 담을 수 있는 필드가 있는 protobuf
        text = None if packed and message else decode_text(data, cut)       # 필드 번호와 길이가 모두 글자인 protobuf
        if text is not None:
            form = pb_form(data, text) if whole else "text"
            plain = _JSON_START.match(text) or _XML_START.match(text)
            torn = packed and fields and not plain                          # 끝이 잘렸거나 손상된 protobuf 일 수 있는 자료
            if form != "message" and not ((whole or torn) and _FIELD_MARK.search(text)):
                # 줄바꿈은 protobuf 의 첫 필드 표지와 같은 바이트이다: 첫 필드 안에서 잘린 파일도 글로 읽히므로 양호의 근거로 쓰지 않는다
                doubt = form == "either" or base.endswith("pb") and text[:1] == "\n" and not plain
                return self._text(name, text, "; ".join(r for r in (limit_reason, "protobuf 일 수 있음(글로 판정)" if doubt else "") if r), web)
        keys, rest = preference_keys(fields, named) if named or stored and whole else (set(), fields)
        pairs = [(key, value) for key, value in datastore_items(data) if key in keys] if keys else []
        if pairs and not rest:
            judge = self.judge(name)
            self._preferences(judge, pairs)
            if not whole:                               # 잘렸거나 손상된 파일: 해석한 항목은 판정하고 나머지는 문자열로만 본다
                judge.scan(binary_strings(data), fresh=True)
                judge.miss("DataStore 일부 해석 불가")
            return self.record(JUDGED, "DataStore", limit_reason, judge)
        rest = rest or fields                           # 항목은 있으나 값이 없는(빈 글 집합뿐인) DataStore
        if message or pairs or tink_state(data) == "clear":
            return self._protobuf(name, data, rest, limit_reason, whole, pairs)
        if entropy(data) >= ENTROPY_LIMIT and len(data) >= 64:
            return self._strings(name, data, "고엔트로피 자료", "암호화·압축 추정(해석 불가)")
        if packed and any(wire == 2 for _, wire, _ in fields):
            return self._protobuf(name, data, rest, limit_reason, whole)
        return self._strings(name, data, "바이너리", "알 수 없는 바이너리 형식(문자열만 검색)")

    def _keystore(self, name: str, desc: str) -> dict[str, Any]:
        judge = self.judge(name)
        judge.add("review", "store", "keystore", f"[키 저장소({desc})] 개인키 포함 여부와 저장소 암호 관리 확인 ({name})")
        return self.record(JUDGED, f"키 저장소({desc})", judge=judge)

    def _binary_names(self, judge: Judge, data: bytes) -> None:
        """바이너리에서 찾은 문자열의 패턴 검색과, 자격증명을 뜻하는 이름 표시."""
        judge.scan(binary_strings(data))
        self._names(judge, data)

    @staticmethod
    def _names(judge: Judge, data: bytes, done: Iterable[str] = ()) -> None:
        """바이너리 안의 자격증명 이름 (비밀번호 값도 이름처럼 생길 수 있어 함께 나올 수 있다). done: 값까지 판정한 이름."""
        found = re.findall(r"(?m)^[\"']?([A-Za-z][A-Za-z0-9_]{2,40})[\"']?$", binary_strings(data))
        names = [n for n in dict.fromkeys(found) if n not in done and sensitive_name(n) == "strong"]
        if names and not (len(data) >= 64 and entropy(data) >= ENTROPY_LIMIT):
            judge.add("review", "weak", "names", f"민감 키: {judge.name}: 이름 {shorten(names, 8)} (값 확인 필요)")

    def _strings(self, name: str, data: bytes, kind: str, reason: str) -> dict[str, Any]:
        judge = self.judge(name)
        self._binary_names(judge, data)
        return self.record(UNREAD, kind, reason, judge)

    @staticmethod
    def _preferences(judge: Judge, pairs: Sequence[tuple[str, str | bytes]]) -> None:
        """Preferences DataStore 의 항목을 판정한다."""
        judge.pairs((key, value) for key, value in pairs if isinstance(value, str))
        judge.entries.update(key for key, value in pairs if value)
        closed = sum(not judge.body(key, value) for key, value in pairs if isinstance(value, bytes))
        if closed:
            judge.miss(f"DataStore bytes 값 {closed}개 해석 불가(문자열만 검색)")

    def _protobuf(self, name: str, data: bytes, fields: list[tuple[int, int, Any]], limit_reason: str, whole: bool,
                  pairs: Sequence[tuple[str, str | bytes]] = ()) -> dict[str, Any]:
        """스키마를 모르는 protobuf. 이름 없는 필드의 뜻을 알 수 없으므로 양호의 근거로 쓰지 않는다.

        fields: 판정할 맨 바깥 필드. whole: 끝까지 해석되는 자료인지. pairs: 형식과 다른 필드(fields)가 섞인 Preferences DataStore 의 나머지 항목.
        """
        judge = self.judge(name)
        state = tink_state(data)
        if state == "clear":
            judge.tink(state, "키셋 파일", excerpt(data.hex()))
        self._preferences(judge, pairs)
        names, texts, closed, either = self._message(judge, fields)
        judge.scan(binary_strings(data), fresh=True)
        self._names(judge, data, names | {key for key, _ in pairs})
        parts = [f"DataStore 형식과 다른 항목 {len(fields)}개" if pairs else "스키마 미상"] + ([] if whole else ["일부 해석 불가"])
        parts += [f"값 {sum(closed.values())}개 해석 불가({shorten(list(closed), 3)})"] if closed else []
        parts += [f"글인지 메시지인지 알 수 없는 값 {sum(either.values())}개는 두 가지로 판정({shorten(list(either), 3)})"] if either else []
        parts += [f"글 {texts}"] if texts else []
        return self.record(UNREAD, "protobuf", "; ".join(r for r in (limit_reason, f"protobuf({', '.join(parts)})") if r), judge)

    @staticmethod
    def _message(judge: Judge, fields: list[tuple[int, int, Any]]) -> tuple[set[str], str, Counter[str], Counter[str]]:
        """protobuf 메시지의 모든 필드를 판정한다. 반환: (값까지 판정한 map 의 이름, 발견으로 적지 않은 글, 해석하지 못한 값의 자리별 개수,
        글인지 메시지인지 알 수 없는 값의 자리별 개수).

        map 의 항목은 DataStore 의 항목처럼 이름과 값으로 보고, 나머지는 필드 번호를 이름으로 삼는다. 이름이 있는 값이 다시 메시지이면
        그 안의 이름 없는 글을 JSON 객체의 값처럼 바깥 이름으로도 본다. 발견으로 적지 않은 글은 비밀값의 모양인 것부터 적고 나머지는 개수로 적는다.
        """
        names: set[str] = set()
        likely: list[str] = []
        others: list[str] = []
        closed: Counter[str] = Counter()
        either: Counter[str] = Counter()
        # 자리, 메시지(맨 바깥은 해석한 필드), 단계, 바깥 이름(자리, 이름), map 의 항목일 수 있는지
        stack: list[tuple[str, Any, int, tuple[str, str] | None, bool]] = [("필드 ", fields, 0, None, False)]
        count = unnamed = 0
        while stack and not judge.halted():
            place, body, depth, owner, member = stack.pop()
            fields = pb_read(body)[0] if depth else body
            count += len(fields)
            if count > PB_FIELDS:
                judge.miss("protobuf 필드 수 상한 초과(문자열만 검색)")
                break
            key, certain = pb_entry(fields, member)
            inner: list[tuple[str, Any, int, tuple[str, str] | None, bool]] = []
            read: list[tuple[str, str]] = []            # 이 메시지의 글 (필드 번호나 이름, 값)
            for i, (number, wire, value) in enumerate(fields):
                if judge.halted():
                    break
                if key and not i:
                    continue
                named = bool(key) and i == 1
                label = key if named else str(number)
                text = pb_text(value) if wire == 2 else None
                form = pb_form(value, text) if wire == 2 and depth < PB_DEPTH else "text"
                if form != "text" and tink_state(value) in ("", "unknown"):         # Tink 키셋은 body 가 판정한다
                    inner.append((_short_place(f"{place}{label}."), value, depth + 1, (place, key) if named else owner, not named))
                    if form == "message":
                        continue
                    either[f"{place}{label}"] += 1
                names |= {key} if named and certain else set()
                if wire != 2:                           # 이름 없는 숫자는 뜻을 알 수 없고, 8·4바이트 값은 정수인지 실수인지 구분할 수 없다
                    if named and wire == 0:
                        judge.pair(key, str(_signed(value)), place, soft=not certain)
                    elif named:
                        closed[f"{place}{key}"] += 1
                elif text is not None:
                    judge.pair(label, text, place, soft=named and (not certain or label_text(text)))
                    read.append((label, text))
                elif not judge.body(label, value, place, soft=named and not certain):
                    closed[f"{place}{label}"] += 1
            loose = [text for label, text in read if label != key]
            if owner and loose:
                names.add(owner[1])
                judge._object(owner[1], {"value": loose}, owner[0])
            for label, text in read:
                if text.strip() and not judge.known(text):
                    unnamed += 1
                    kept = likely if looks_secret(text) else others
                    if len(kept) < FILE_FINDINGS:
                        kept.append(f"{place}{label} = {excerpt(text, 80)}")
            stack += reversed(inner)
        shown = likely + others[:max(0, SHOWN_NAMES - len(likely))]
        return names, ", ".join(shown) + (f" 외 {unnamed - len(shown)}개" if unnamed > len(shown) else ""), closed, either

    def _text(self, name: str, text: str, limit_reason: str, web: bool = False) -> dict[str, Any]:
        if crowded(text):
            judge = self.judge(name, web)
            judge.lines(text)
            judge.miss("JSON·XML 항목 수 상한 초과(문자열만 검색)")
            return self.record(JUDGED, "텍스트", limit_reason, judge)
        pairs = parse_prefs_xml(text)
        whole = pairs is not None
        if pairs is None and _PREFS_START.match(text):
            pairs = loose_prefs(text)
        if pairs is not None:
            judge = self.judge(name)
            encrypted = any(_KEYSET.match(key) for key, _ in pairs)
            plain = [(k, v) for k, v in pairs if not (encrypted and (_KEYSET.match(k) or is_tink(k) and is_tink(v)))]
            judge.pairs(plain, style="xml")
            for key, value in _PREFS_FLAG.findall(text):
                judge.stored(html.unescape(key), value, outer=True)
            judge.entries.update(key for key, value in pairs if value and not _KEYSET.match(key))       # 암호문으로 저장한 항목도 센다
            if not whole:
                judge.scan(text, fresh=True)
                judge.miss("XML 해석 실패(이름과 값만 대조)")
            if encrypted:                                   # 키셋이 평문이면 옆의 암호문도 평문과 같다
                states = [(k, v, keyset_state(v)) for k, v in pairs if _KEYSET.match(k)]
                for key, value, state in states:
                    judge.tink(state, key, excerpt(value))
                broken = " 키셋 " + ("평문" if any(s == "clear" for _, _, s in states) else "미확인") if any(s != "sealed" for _, _, s in states) else ""
                return self.record(ENCRYPTED if not plain and not broken else JUDGED, f"EncryptedSharedPreferences{broken}", limit_reason, judge)
            return self.record(JUDGED, "shared_prefs", limit_reason, judge)
        node = _parse_json(text)
        if node is not None:
            judge = self.judge(name)
            judge.walk(judge.installation(node))
            judge.scan(text, fresh=True, strict=True)
            return self.record(JUDGED, "JSON", limit_reason, judge)
        if _JSON_START.match(text):
            return self._json(name, text, limit_reason)
        kind = web_kind(name, text)
        judge = self.judge(name, web=web or bool(kind))
        if judge.web:
            judge.scan(text)
            if kind == "css" and not web:                   # 스타일시트라는 근거가 첫 줄뿐이면 설정 파일일 수도 있다
                judge.names_in(text)
            return self.record(JUDGED, "웹 문서", limit_reason, judge)
        parsed = xml_pairs(text) if _XML_START.match(text) else None
        if parsed is not None:
            items, complete, judge.web = parsed
            judge.pairs(items, soft=True)
            judge.scan(text, fresh=True)
            if not complete:
                judge.miss("XML 해석 실패(이름과 값만 대조)")
            return self.record(JUDGED, "XML", limit_reason, judge)
        table = csv_pairs(text)
        if table is not None:
            try:
                judge.pairs(table, soft=True)
            except csv.Error:
                judge.miss("CSV 일부 해석 불가")
            judge.lines(text, table=True)
            return self.record(JUDGED, "CSV", limit_reason, judge)
        judge.lines(text)
        return self.record(JUDGED, "텍스트", limit_reason, judge)

    def _json(self, name: str, text: str, limit_reason: str) -> dict[str, Any]:
        """JSON 값 여러 개를 이어 붙인 기록, 또는 끝이 잘렸거나 손상된 JSON."""
        judge = self.judge(name)
        nodes, rest = json_values(text, judge.halted)
        count = 0
        for node in nodes:
            count += 1
            judge.walk(node)
        broken: list[str] = []
        others: list[str] = []                              # JSON 사이에 섞인 일반 기록
        for line in rest:
            (broken if not count or line[:1] in ("}", "]", '"') or _JSON_LINE.match(line) or _JSON_PAIR.search(line) else others).append(line)
        judge.pairs((_json_text(m.group("key")), _json_text(m.group("text")) if m.group("text") is not None else m.group("bare"))
                    for m in _JSON_PAIR.finditer("\n".join(broken)))
        judge.scan(text, fresh=True, strict=not rest)
        judge.names_in("\n".join(others))
        if broken:
            judge.miss(f"JSON 해석 실패({len(broken)}줄은 이름과 값만 대조)")
        return self.record(JUDGED, "JSON", limit_reason, judge)

    def _leveldb(self, name: str, data: bytes, kind: str, limit_reason: str) -> dict[str, Any]:
        pairs, whole = leveldb_log(data, self._stopped) if kind == "log" else leveldb_table(data, max(MIB, self.left), self._stopped)
        webview = "app_webview" in name
        judge = self.judge(name)
        indexed = "/IndexedDB/" in name                  # 웹 앱의 자료: 값이 V8 직렬화 객체이다
        unknown = internal = 0
        self.left -= sum(len(key) + len(value) for key, value in pairs)
        for raw_key, raw_value in pairs:
            if judge.halted():
                break
            key = _leveldb_text(raw_key.rsplit(b"\x00\x01", 1)[-1] if b"\x00\x01" in raw_key else raw_key)
            packed = indexed and _V8_VALUE.match(raw_value) is not None
            value = None if packed else _leveldb_text(raw_value) if raw_value else ""
            if value is None or key is None:            # 웹 앱의 자료: IndexedDB 값, Local Storage(_출처), Session Storage(map-번호)
                if packed or not webview or raw_key[:1] == b"_" and "/Local Storage/" in name or raw_key[:4] == b"map-":
                    unknown += bool(raw_value)
                else:
                    internal += bool(raw_value)
                judge.scan(binary_strings(raw_key + b"\n" + raw_value), "LevelDB 값")
            else:
                judge.pair(re.sub(r"^map-\d+-", "", key), value)
        if not whole:
            judge.scan(binary_strings(data), "LevelDB 원문", fresh=True)
            judge.miss("LevelDB 일부 해석 불가")
        if unknown:
            self._names(judge, data)
            judge.miss(f"{'IndexedDB 직렬화' if indexed else 'LevelDB 바이너리'} 값 {unknown}개(문자열만 검색)")
        if internal:
            judge.notes.append(f"WebView 내부 값 {internal}개")
        return self.record(JUDGED, "LevelDB", limit_reason, judge)

    def _nested(self, name: str, data: bytes, depth: int, cut: bool | str = False, web: bool = False) -> dict[str, Any]:
        if data.startswith(SQLITE_MAGIC):
            judge = self.judge(name)
            judge.scan(binary_strings(data))
            return self.record(UNREAD, "SQLite", "압축 파일 안의 SQLite DB(문자열만 검색)", judge)
        return self.content(name, data, len(data), cut=cut, depth=depth + 1, web=web)

    @staticmethod
    def _wrap(inner: dict[str, Any], kind: str, limit_reason: str) -> dict[str, Any]:
        """안쪽 자료의 판정을 바깥 파일의 판정으로 옮긴다."""
        why = "; ".join(r for r in (limit_reason, inner["why"]) if r)
        state = inner["state"] if inner["state"] != EMPTY else JUDGED
        return {**inner, "state": UNREAD if why else state, "kind": f"{kind}({inner['kind']})", "why": why}

    def _gzip(self, name: str, data: bytes, limit_reason: str, depth: int, web: bool = False) -> dict[str, Any]:
        if depth >= 3:
            return self.record(UNREAD, "gzip", "압축 단계 초과")
        body, rest, why = gunzip(data, max(1, self.left))
        self.left -= len(body)
        record = self._wrap(self._nested(name, body, depth, why, web), "gzip", limit_reason)
        if rest:                                        # gzip 뒤에 압축하지 않고 덧붙인 자료
            judge = self.judge(name)
            judge.scan(binary_strings(rest), "gzip 뒤의 자료")
            record = {**record, "state": UNREAD, "why": "; ".join(r for r in (record["why"], "gzip 뒤에 다른 자료(문자열만 검색)") if r)}
            join_found(record, list(judge.findings.values()), judge.more)
        if why and why not in record["why"] and record["state"] != EXCLUDED:
            record = {**record, "state": UNREAD, "why": "; ".join(r for r in (record["why"], why) if r)}
        return record

    def _zip(self, name: str, data: bytes, limit_reason: str, depth: int, web: bool = False) -> dict[str, Any]:
        if depth >= 3:
            return self.record(UNREAD, "zip", "압축 단계 초과")
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
            members = [i for i in archive.infolist() if not i.is_dir()]
        except (zipfile.BadZipFile, NotImplementedError, ValueError, OSError, struct.error):
            return self._strings(name, data, "zip", limit_reason or "압축 파일 손상")
        names = {i.filename for i in members}
        if "AndroidManifest.xml" in names or "META-INF/MANIFEST.MF" in names or any(n.endswith(".dex") for n in names):
            return self.record(EXCLUDED, "앱 코드 묶음(APK·JAR)")
        judge = self.judge(name)
        parts: list[dict[str, Any]] = []
        for info in members:
            if judge.halted(now=True):
                break
            if self.left <= 0:
                judge.miss("압축 해제 상한 초과")
                break
            if info.flag_bits & 1:
                judge.miss("암호가 걸린 압축 파일")
                continue
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                judge.miss("지원하지 않는 압축 방식(bzip2·LZMA 등)")       # zipfile 이 푸는 크기를 제한하지 못하는 방식
                continue
            try:
                with archive.open(info) as f:
                    body = f.read(self.left + 1)
            except (zipfile.BadZipFile, zlib.error, NotImplementedError, ValueError, OSError, RuntimeError, EOFError, struct.error):
                judge.miss("압축 파일 일부 손상")
                continue
            over = "압축 해제 상한 초과" if len(body) > self.left else ""
            body = body[:self.left]
            self.left -= len(body)
            inner = self._nested(f"{name}!{shown_name(info.filename)}", body, depth, over, web)
            parts.append(inner)
            if inner["why"]:
                judge.miss(inner["why"])
        result = self.record(JUDGED, "zip", limit_reason, judge)
        for inner in parts:
            join_found(result, inner["found"], inner["more"])
            if inner.get("sealed") or inner.get("keys"):
                result.update(sealed=result.get("sealed", 0) + inner["sealed"], keys=[*result.get("keys", []), *inner["keys"]][:REASONS])
            result.update(entries=result.get("entries", 0) + inner.get("entries", 0), signed=result.get("signed") or inner.get("signed", ""),
                          lone=[*result.get("lone", []), *inner.get("lone", [])][:FOUND_LIMIT])
        return result

    def _http_cache(self, name: str, data: bytes, limit_reason: str, depth: int) -> dict[str, Any]:
        """Chromium HTTP 캐시 항목: 머리말, URL, 응답 본문, 응답 헤더 순서."""
        length = int.from_bytes(data[12:16], "little")
        url, rest = data[24:24 + length], data[24 + length:]
        body, _, tail = rest.partition(_CHROME_EOF)
        judge = self.judge(name, web=True)
        headers = binary_strings(tail)
        judge.scan(binary_strings(url), "캐시 URL")
        judge.scan(headers, "응답 헤더")
        for m in re.finditer(r"(?im)^set-cookie:\s*([^=;\s]{1,80})=([^;\s]{4,})", headers):
            cookie_finding(judge, m.group(1), m.group(2), "응답 헤더")
        coding = re.search(r"(?im)^content-encoding:\s*([\w-]+)", headers)
        kind = coding.group(1).lower() if coding else "identity"
        if kind in ("br", "zstd", "dcb", "dcz") and body:
            return self.record(UNREAD, "HTTP 캐시", f"HTTP 캐시 본문 {kind} 압축", judge)
        web = re.search(r"(?im)^content-type:\s*(?:text/(?:css|html|javascript)|application/(?:x-)?javascript)", headers) is not None
        inner = self._nested(name, body, depth, web=web) if body else self.record(EMPTY, "본문 없음")
        merged = {**self._wrap(inner, "HTTP 캐시", limit_reason), "entries": 0}         # 서버의 응답은 앱이 저장한 항목으로 세지 않는다
        for item in merged["found"]:
            if item["kind"] in ("key", "weak") and item["level"] == "fail":
                item["level"], item["kind"] = "review", "weak"
        if count := merged["more"].pop("fail|key", 0):
            merged["more"]["review|weak"] = merged["more"].get("review|weak", 0) + count
        if merged["state"] == EXCLUDED and judge.findings:
            merged["state"] = JUDGED
        join_found(merged, list(judge.findings.values()), judge.more)
        return merged

    def _stopped(self) -> bool:
        return self.stop is not None and self.stop()


def join_found(record: dict[str, Any], found: list[dict[str, Any]], more: dict[str, int]) -> None:
    """다른 부분의 발견을 기록에 합친다. 저장 상한을 넘는 발견은 건수만 더한다."""
    record["found"], record["more"] = list(record["found"]), dict(record["more"])
    sizes = Counter((x["level"], x["kind"]) for x in record["found"])
    for x in found:
        kind = (x["level"], x["kind"])
        if sizes[kind] < FOUND_LIMIT:
            sizes[kind] += 1
            record["found"].append(x)
        elif not x["same"]:
            record["more"]["|".join(kind)] = record["more"].get("|".join(kind), 0) + 1
    for name, count in more.items():
        record["more"][name] = record["more"].get(name, 0) + count


def count_found(record: dict[str, Any], *kinds: str) -> int:
    """기록 하나의 종류별 발견 수 (저장 상한을 넘은 건수 포함)."""
    return sum(1 for x in record["found"] if x["kind"] in kinds) + sum(
        n for name, n in (record.get("more") or {}).items() if name.split("|")[1] in kinds)


def human(size: int) -> str:
    return f"{size} bytes" if size < 10_000 else (f"{size / 1024:.0f} KB" if size < 10 * MIB else f"{size / MIB:.0f} MB")


_SESSION_COOKIE = re.compile(r"(?i)sess|(?:^|[^a-z])sid(?:$|[^a-z])|phpsessid|auth|token|login|remember|jwt|sso")


def cookie_finding(judge: Judge, name: str, value: str, place: str, http_only: bool = False) -> bool:
    """쿠키 하나의 판정. 세션 쿠키는 로그아웃 뒤에도 남는지를 봐야 하므로 확인필요로 둔다.

    http_only: 스크립트가 읽을 수 없게 둔 쿠키. 이름으로 용도를 알 수 없어도 값이 길면 세션 쿠키로 추정한다.
    """
    if not meaningful(value):
        return False
    level = sensitive_name(name)
    session = "sess" in name.lower() or re.search(r"(?i)(?:^|[^a-z])sid(?:$|[^a-z])", name) is not None
    if level == "strong" and not session and place == "cookies" and not unread(name, value):
        judge.add("fail", "key", f"cookie|{name}", f"민감 키: {judge.name}: 쿠키 {judge.shown(name)} = {excerpt(value)}", value)
        return True
    if level or session or _SESSION_COOKIE.search(name) or (http_only and len(value) >= 16):
        judge.add("review", "weak", f"cookie|{name}",
                  f"세션 쿠키: {judge.name}: {judge.shown(name)} = {excerpt(value)} (로그아웃 후 삭제 여부 비교)", value)
        return True
    return False


# =============================================================================
# SQLite
# =============================================================================

KEY_COLUMNS = {"key", "name", "k", "item_key", "itemkey", "pref_key", "setting", "property", "field", "attr", "attribute", "param"}
VALUE_COLUMNS = {"value", "val", "v", "data", "content", "item_value", "itemvalue", "json", "string_value", "text", "blob", "body"}
# 앱이 값을 직접 넣지 않는 Google 라이브러리의 DB: BLOB 은 문자열 검색으로 판정하고 개수를 증적에 적는다
_LIBRARY_DBS = re.compile(r"(^|/)(google_app_measurement(_local)?\.db|com\.google\.android\.datatransport\.events)$")
# WebView 가 스스로 만드는 DB: BLOB 은 웹 앱의 자료가 아니라 내부 값이다. 이 밖의 DB(IndexedDB, DOM 저장소)는 웹 앱이 저장한 자료이므로 판정 대상이다
_BROWSER_DBS = re.compile(r"(^|/)(Cookies|Safe Browsing Cookies|Extension Cookies|Web Data|Account Web Data|Login Data( For Account)?|History|Favicons|Top Sites"
                          r"|Shortcuts|QuotaManager|Network Action Predictor|Trust Tokens|Reporting and NEL|SharedStorage|InterestGroups|PrivateAggregation"
                          r"|AggregationService|Conversions|BrowsingTopicsSiteData|DIPS|MediaDeviceSalts|Databases\.db|first_party_sets\.db"
                          r"|heavy_ad_intervention_opt_out\.db|previews_opt_out\.db)$")
# 이름과 값을 나누어 담는 표의 컬럼 이름에서 마지막 낱말 (config_key 와 config_value, attr_name 과 attr_str)
_KEY_ENDS = {"key", "name", "k", "id", "code", "attr", "attribute", "property", "prop", "setting", "param", "field", "item"}
_VALUE_ENDS = {"value", "val", "v", "data", "content", "text", "json", "str", "string", "blob", "body"}
_PLACE_ENDS = {"path", "url", "uri", "link", "route", "href", "src", "file", "icon", "image", "screen", "class", "package", "type"}     # 값이 아니라 위치·종류를 담는 컬럼
# 앱을 쓰지 않아도 만들어지는 자료: DB 도구가 스스로 적는 표, SDK 의 DB, SDK 의 설정·기록 파일. 앱이 저장한 자료를 보았는지 정할 때 뺀다.
# 발견은 다른 파일과 똑같이 판정한다 (사용자의 로그인 토큰이나 앱이 넘긴 값도 들어 있다). 앱 설치·측정 구간의 식별자임이 확인된 값만 예외이다:
# Firebase 설치 식별 토큰(install_state)과 세션을 구분하는 UUID·16진수(Judge.pair)
_BOOKKEEPING = {"room_master_table", "android_metadata"}
_SDK_DBS = re.compile(r"(^|/)(androidx\.work\.workdb|exoplayer_internal\.db|OneSignal\.db|google_analytics[\w.]*\.db|com\.amplitude\.api\w*|mixpanel|ua_\w+\.db"
                      r"|com\.google\.[\w.\-]+)$")
_SDK_FILES = re.compile(r"(^|/)(shared_prefs/(com\.google\.(android\.gms|firebase|maps|android\.datatransport)[\w.\-]*|com\.crashlytics[\w.\-]*|com\.facebook\.(sdk|internal|login)[\w.\-]*"
                        r"|WebView\w*Prefs|FirebaseAppHeartBeat\w*|FirebaseHeartBeat[\w+=\-]*|appsflyer-data|admob\w*|OneSignal\w*|androidx\.work\.[\w.]+)\.xml"
                        r"|(files|cache|no_backup)/(\.?sentry|\.?crashlytics[\w.]*|\.com\.google\.firebase\.crashlytics[\w.\-]*"
                        r"|datadog[\w\-]*|bugsnag[\w\-]*|\.Fabric)/.+"
                        r"|(files|no_backup)/PersistedInstallation[\w.+=\-]*\.json|files/(frc_[\w.\-]+\.json|generatefid\.lock)"
                        r"|files/datastore/(firebase|Firebase|aqs\.)[^/]*|files/firebaseSessions/[^/]+)$")
# Firebase Installations SDK 가 스스로 만들고 갱신하는 파일. 앱이 쓰는 자리가 아니며 앱이 저장 방식을 바꿀 수 없다
_INSTALL_FILE = re.compile(r"(?:user_de/)?(?:files|no_backup)/PersistedInstallation\.[\w.+=\-]+\.json", re.A)
_INSTALL_ITEMS = {"Fid": str, "Status": int, "AuthToken": str, "RefreshToken": str, "TokenCreationEpochInSecs": int, "ExpiresInSecs": int, "FisError": str}
_INSTALL_TOKENS = ("AuthToken", "RefreshToken")
_INSTALL_CLAIMS = {"appId", "exp", "fid", "projectNumber"}
INSTALL_NOTE = "Firebase 설치 식별 토큰(SDK 생성)"


def install_state(name: str, node: Any) -> str:
    """Firebase Installations SDK 의 파일인지: "sdk"(두 토큰의 내용까지 일치), "likely"(이름과 항목만 일치), ""(그 밖의 자료).

    이름, 항목의 이름과 자료형이 모두 맞아야 한다. 항목이 하나라도 더 있거나, 토큰이 설치 식별자(fid) 없는 JWT(사용자의 토큰)이면 다른 파일과 똑같이 판정한다.
    내용의 일치: AuthToken 은 이 파일의 Fid 와 앱·프로젝트 번호만 담은 JWT, RefreshToken 은 없거나 `숫자_난수` 형식.
    """
    if not _INSTALL_FILE.fullmatch(name) or not isinstance(node, dict) or not {"Fid", "Status"} <= node.keys() <= _INSTALL_ITEMS.keys() \
            or any(v is not None and type(v) is not _INSTALL_ITEMS[k] for k, v in node.items()) or not re.fullmatch(r"[\w\-]{8,64}", node["Fid"] or "", re.A):
        return ""
    auth, refresh = (node.get(key) or "" for key in _INSTALL_TOKENS)
    claims, other = _claims(auth), _claims(refresh)
    if claims is not None and "fid" not in claims or other is not None:
        return ""
    exact = claims is not None and claims["fid"] == node["Fid"] and claims.keys() <= _INSTALL_CLAIMS
    return "sdk" if exact and re.fullmatch(r"(\d{1,3}_[\w\-]{20,})?", refresh, re.A) else "likely"


def _claims(token: str) -> dict[str, Any] | None:
    """JWT 의 내용. JWT 가 아니거나 풀 수 없으면 None."""
    parts = token.split(".")
    raw = unbase64(parts[1]) if len(parts) == 3 else None
    claims = _parse_json(plain_text(raw) or "") if raw is not None else None
    return claims if isinstance(claims, dict) else None


_EMPTY_BLOBS = (b"\xac\xed\x00\x05w\x04\x00\x00\x00\x00", b"\xab\xef\x00\x01\x00\x00\x00\x00")       # WorkManager 의 빈 입력 자료 (이전 형식, 2.10 이후 형식)


def _running(pid: int) -> bool:
    """그 번호의 프로세스가 실행 중인지. 확인할 수 없으면 실행 중으로 본다."""
    if os.name == "nt":
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.restype = ctypes.c_void_p
        handle = kernel.OpenProcess(0x1000, False, pid)              # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return ctypes.get_last_error() != 87                     # ERROR_INVALID_PARAMETER: 그 번호의 프로세스 없음
        code = ctypes.c_ulong()
        known = kernel.GetExitCodeProcess(ctypes.c_void_p(handle), ctypes.byref(code))
        kernel.CloseHandle(ctypes.c_void_p(handle))
        return not known or code.value == 259                        # STILL_ACTIVE
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def clear_leftovers() -> None:
    """강제 종료된 실행이 남긴 DB 사본 디렉터리를 지운다 (이름에 적힌 프로세스가 끝난 것만)."""
    for path in Path(tempfile.gettempdir()).glob("xraygun-db-*-*"):
        m = re.match(r"xraygun-db-(\d{1,10})-", path.name, re.ASCII)
        if m and int(m.group(1)) < 2 ** 32 and int(m.group(1)) != os.getpid() and not _running(int(m.group(1))):
            shutil.rmtree(path, ignore_errors=True)


@contextmanager
def private_dir() -> Iterator[Path]:
    """DB 사본용 임시 디렉터리. 예외가 나도 삭제하며, Windows 의 파일 잠금 해제가 늦으면 몇 번 다시 시도한다."""
    path = Path(tempfile.mkdtemp(prefix=f"xraygun-db-{os.getpid()}-"))
    try:
        yield path
    finally:
        for attempt in range(6):
            shutil.rmtree(path, ignore_errors=True)
            if not path.exists():
                break
            time.sleep(0.05 * (attempt + 1))


def _wal_sum(data: bytes, order: str, a: int = 0, b: int = 0) -> tuple[int, int]:
    words = struct.unpack(f"{order}{len(data) // 4}I", data)
    for x, y in zip(words[::2], words[1::2]):
        a = (a + x + b) & 0xFFFFFFFF
        b = (b + y + a) & 0xFFFFFFFF
    return a, b


def wal_state(wal: bytes, stop: Callable[[], bool] = lambda: False) -> tuple[int, str]:
    """SQLite 가 이 WAL 에서 적용하는 (마지막 커밋의 DB 페이지 수, 적용하지 못하는 부분의 사유). 적용할 커밋이 없으면 0.

    SQLite 는 검사값이 맞지 않는 프레임부터 뒤를 버린다. 머리말과 salt 가 다른 프레임은 정리(체크포인트)하고 남은 이전 기록이므로 정상이다.
    """
    if not wal.strip(b"\x00"):
        return 0, ""
    if wal[:4] not in WAL_MAGIC or len(wal) < 32:
        return 0, "WAL 머리말 아님"
    order = ">" if wal[3] & 1 else "<"
    page = int.from_bytes(wal[8:12], "big")
    total = _wal_sum(wal[:24], order)
    if total != struct.unpack(">2I", wal[24:32]) or not 512 <= page <= 65536 or page & (page - 1):
        return 0, "WAL 머리말 손상"
    pages = 0
    whole = True                                        # 마지막으로 확인한 프레임이 커밋인지
    for count, pos in enumerate(range(32, len(wal), 24 + page)):
        frame = wal[pos:pos + 24 + page]
        place = "WAL 첫 프레임" if not count else f"WAL {count + 1}번째 프레임"
        if len(frame) >= 16 and frame[8:16] != wal[16:24]:
            if not count:
                return 0, f"{place} 손상"
            break
        if len(frame) < 24 + page:
            return pages, f"{place} 불완전"
        total = _wal_sum(frame[:8] + frame[24:], order, *total)
        if total != struct.unpack(">2I", frame[16:24]):
            return pages, f"{place} 손상"
        if stop():
            return pages, "시간 상한 초과"
        commit = int.from_bytes(frame[4:8], "big")
        pages, whole = commit or pages, bool(commit)
    return pages, "" if whole else "WAL 마지막 트랜잭션 미완료"


def wal_problem(wal: bytes) -> str:
    """SQLite 가 이 WAL 의 전부 또는 일부를 적용하지 못하는 이유 (정상이면 빈 문자열)."""
    return wal_state(wal)[1]


def journal_problem(journal: bytes, main: bytes, page: int) -> str:
    """롤백 저널을 사본에 적용하면 안 되는 이유. SQLite 는 저널에 적힌 크기로 DB 파일을 늘리므로 앱이 적은 크기를 확인한다."""
    if journal[:8] != JOURNAL_MAGIC or len(journal) < 28:
        return "머리말 손상"
    pages, _, size = struct.unpack(">III", journal[16:28])
    if size != page:
        return "페이지 크기 불일치"
    return "DB 크기 값 오류" if pages * page > len(main) + len(journal) else ""


def _quote_name(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


@dataclass
class DatabaseParts:
    main: bytes
    wal: bytes = b""
    journal: bytes = b""


_MANY_DIGITS = re.compile(r"(?:\d\D*){4}")        # 이름이 아니라 식별자·해시인 셀
_NAME_CELL = re.compile(r"[A-Za-z_가-힣][\w가-힣\-]*(?:[.:][\w가-힣\-]+)?")
# 레코드 안에서 값이 바로 이어 붙을 수 있는 이름 (소문자로 바꾼 바이트에서 찾는다). 앞에 레코드 머리말의 글자 하나가 붙을 수 있으므로 낱말 경계를 그대로 요구하지 않는다.
# clear 는 이름만으로 자격증명을 뜻하고, common 은 값이 임의로 만든 모양일 때, code 는 값이 4–8자리 숫자일 때만 본다
_AFTER_HEADER = rb"(?:(?<![a-z])|(?<=[\x00-\x20][a-z]))"
_GLUED_NAME = re.compile(rb"(?P<clear>passw(?:or)?d|passphrase|passcode|pin_?code|secret_?key|client_?secret|secret|credentials?|mnemonic"
                         rb"|(?:access|refresh|auth|id|session|login|bearer|user)_?token|session_?(?:id|key)"
                         rb"|(?:api|private|priv|master|aes|encryption|db|database|sqlcipher|realm|cipher)_?key|(?<=[a-z]{2})_pw(?=\d{4}))"
                         rb"|(?P<common>token|jsessionid|phpsessid|session|cookies?|authorization(?:basic |bearer |token )?|" + _AFTER_HEADER + rb"(?:sid|sess|jwt|bearer))"
                         rb"|(?P<code>(?:" + _AFTER_HEADER + rb"|(?<=_))(?:pin|otp)(?=\d{4}))")
_GLUED_VALUE = re.compile(rb"[!#$%&*+/0-9;?@A-Z\[\]^`a-z{}~][!-~]{3,399}")
_GLUED_DATE = re.compile(r"(?:19|20)\d{2}-[01]\d-[0-3]\d")
_GLUED_CLOCK = re.compile(r"(?i)(?:[01YN]|true|false|on|off)?1[4-9]\d{8}(?:\d{3})?\D{0,3}")      # 켬·끔 값과 시각
_GLUED_DIGITS = re.compile(r"\d{4,8}(?!\d)")
_IN_PATH = re.compile(rb"(?:://[!#-&(-;=?-~]*|/[\w.\-%]*)$")
_LEFT_PAIR = re.compile(rb"(?<![\w.\-%])(?P<key>[A-Za-z_][\w.\-]{0,63})\\?[\"']?[ \t]*[:=][ \t]*\\?[\"']?(?P<value>[!#-%(-+\-./0-:=?-\[\]-~]{4,400})")


def glued_pairs(data: bytes) -> Iterator[tuple[str, str]]:
    """바이트에서 민감한 이름과 비밀값 모양의 글이 구분자 없이 이어진 (이름, 값). 뒤에 이어 붙은 날짜는 떼고, 주소·경로 속의 낱말과 켬·끔 값은 뺀다."""
    for m in _GLUED_NAME.finditer(data.lower()):
        found = _GLUED_VALUE.match(data, m.end())
        if not found:
            continue
        name = "Authorization" if data[m.start():m.start() + 13].lower() == b"authorization" else data[m.start():m.end()].decode("latin-1")
        value = _GLUED_DATE.split(found.group().decode("latin-1"), maxsplit=1)[0]
        if m.lastgroup == "code":
            if digits := _GLUED_DIGITS.match(value):
                yield name, digits.group()
            continue
        if not looks_secret(value) or len(value) < 6 and name[0] != "_" or value[0] == "/" or _GLUED_CLOCK.fullmatch(value):
            continue
        if m.lastgroup == "common" and (not opaque(value) or _SLUG.fullmatch(value)):
            continue
        if _IN_PATH.search(data[max(0, m.start() - 200):m.start()]) and (value[0] in "?&#" or not opaque(value)):
            continue
        yield name, value


def leftover_pairs(data: bytes) -> Iterator[tuple[str, str]]:
    """지운 레코드에 남은 (이름, 값): 구분자 없이 이어진 것과, JSON·질의 문자열처럼 이름과 구분자 뒤에 적힌 것."""
    yield from glued_pairs(data)
    for m in _LEFT_PAIR.finditer(data):
        name, value = m.group("key").decode("latin-1"), m.group("value").decode("latin-1").rstrip(")]}.")
        if loose_level(name, value):
            yield name, value


def free_space(main: bytes, stale: set[int]) -> Iterator[bytes]:
    """DB 본문에서 지금 쓰지 않는 자리의 바이트: 여유 페이지, B-트리 페이지의 빈 구간과 해제 블록.

    stale: WAL 에 새 내용이 있어 본문에는 이전 내용이 남은 페이지 번호. 이런 페이지와 B-트리가 아닌 페이지(넘침 페이지)는 통째로 돌려준다.
    """
    page = int.from_bytes(main[16:18], "big")
    page = 65536 if page == 1 else page
    if page < 512 or page & (page - 1):
        yield main
        return
    free = set(stale)
    trunk = int.from_bytes(main[32:36], "big")          # 여유 페이지 목록: [다음 목록 페이지][개수][페이지 번호 …]
    chain_seen: set[int] = set()
    while trunk and trunk not in chain_seen and trunk * page <= len(main):
        chain_seen.add(trunk)
        body = main[(trunk - 1) * page:trunk * page]
        count = min(int.from_bytes(body[4:8], "big"), page // 4 - 2)
        free.update(struct.unpack(f">{count}I", body[8:8 + 4 * count]))
        trunk = int.from_bytes(body[:4], "big")
    free |= chain_seen
    for number, start in enumerate(range(0, len(main), page), 1):
        body = main[start:start + page]
        base = 100 if number == 1 else 0
        if number in free or len(body) < page or body[base] not in (2, 5, 10, 13):
            yield body
            continue
        at, cells, top = struct.unpack(">HHH", body[base + 1:base + 7])
        yield body[base + (12 if body[base] in (2, 5) else 8) + 2 * cells:top or 65536]
        while base + 8 <= at <= page - 4:               # 해제 블록의 사슬: [다음 위치][크기][남은 내용]
            following, size = struct.unpack(">HH", body[at:at + 4])
            yield body[at + 4:at + size]
            if following <= at:
                break
            at = following


def stored_bytes(value: Any) -> bytes:
    """SQLite 레코드 안에서 셀 하나가 차지하는 바이트 (이어 붙은 이름과 값을 파일의 바이트와 같은 모양으로 만들기 위함)."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8", "replace")
    if isinstance(value, float):
        return struct.pack(">d", value)
    if value is None or value in (0, 1):
        return b""
    size = next(n for n in (1, 2, 3, 4, 6, 8) if -(1 << (8 * n - 1)) <= value < 1 << (8 * n - 1))
    return value.to_bytes(size, "big", signed=True)


def column_line(judge: Judge, table: str, cols: list[str], level: str, note: str) -> None:
    judge.add(level, "column", f"{table}|{level}|{note}",
              f"CREATE TABLE {judge.shown(table)}: 민감 컬럼 {', '.join(judge.shown(c) for c in cols)} ({note})")


_PACKED = (b"\x1f\x8b\x08\x00", b"\x1f\x8b\x08\x08", b"\xac\xed\x00\x05")      # BLOB 으로 저장한 gzip 과 Java 직렬화


class _Columns:
    """표 하나의 컬럼별 값. 모은 글은 HOLD_CHARS 마다 판정하고 비우므로 큰 표도 메모리를 쓰지 않는다."""

    def __init__(self, judge: Judge, table: str, columns: list[str], skip: set[int | None], serial: set[int] = frozenset()) -> None:
        self.judge, self.table, self.columns = judge, table, columns
        self.serial = serial                            # 행 번호인 컬럼 (INTEGER PRIMARY KEY)
        kinds = ["" if i in skip else "shape" if token_id(c) or _cut_card(c) or log_noun(c) in _CARD_NOUNS and not stored_kind(c) else stored_kind(c) for i, c in enumerate(columns)]
        self.levels = [kind if kind in ("strong", "weak") else None for kind in kinds]
        self.kinds = ["" if kind in ("strong", "weak") else kind for kind in kinds]      # 값의 모양까지 맞아야 민감한 이름
        self.texts: list[list[str]] = [[] for _ in columns]
        self.filled = [0] * len(columns)
        self.sample = [""] * len(columns)
        self.kept: list[set[str]] = [set() for _ in columns]       # 서로 다른 값 2개까지 (증적의 값이 표본인지 정함)
        self.plain = [False] * len(columns)             # 시각이 아닌 글·숫자 값이 있는지 (시각만 있는 컬럼은 확인필요)
        self.binary = [False] * len(columns)
        self.personal: dict[tuple[int, str], list[Any]] = {}       # (컬럼, 종류) → [행 수, 처음 맞은 값, 다른 값이 있는지]
        self.notes = [""] * len(columns)                # 평문으로 볼 수 없는 값의 까닭 (암호문, 해시)
        self.stated = [False] * len(columns)            # 상태나 날짜만 적은 컬럼
        self.sealing = any(not {"iv", "nonce"}.isdisjoint(name_tokens(c)) for c in columns)
        self.owners: frozenset[tuple[str, ...]] = frozenset()       # 지금 읽는 행에 IV 를 함께 적은 컬럼 (seal_owners)
        self.login = [bool(_login_kind(c) or _login_kind(f"{table}_{c}")) for c in columns]        # 로그인 흔적을 담는 이름
        self.held = 0

    def row(self, cells: Iterable[Any]) -> None:
        """행 하나를 읽기 시작한다. IV 가 비어 있는 행의 값은 암호화하지 않은 것일 수 있다."""
        if self.sealing:
            self.owners = seal_owners(zip(self.columns, cells))

    def keep(self, i: int, text: str) -> None:
        if text:
            self.texts[i].append(text)
            self.held += len(text)

    def _keep_kind(self, i: int, value: str) -> None:
        if len(self.kept[i]) < 2:
            self.kept[i].add(value[:200])

    def blob(self, i: int, value: bytes) -> None:
        if value:
            self.binary[i] = self.binary[i] or not self.sample[i]
            self.sample[i] = self.sample[i] or f"BLOB {len(value)} bytes"
            self.filled[i] += 1
            self._keep_kind(i, f"BLOB {len(value)} bytes")
            if self.kinds[i] in ("dbkey", "vault") and len(value) in KEY_SIZES:
                self.levels[i] = self.levels[i] or "weak"
            if value[:4] in _PACKED or _TINK_TYPE in value[:4096]:
                self.judge.body(self.columns[i], value, f"{self.table}.")
            self.keep(i, binary_strings(value))

    def text(self, i: int, text: str, keep: bool) -> None:
        named = self.levels[i] is not None or bool(self.kinds[i])
        if named and text.lstrip()[:1] in ("{", "[") and isinstance(_parse_json(text), (dict, list)):          # 객체는 flush 가 안쪽 이름으로 판정한다
            self.stated[i] = keep = True
        elif named and state_value(self.columns[i], text):
            self.stated[i] = self.stated[i] or text.strip().lower() not in _BLANKS
        elif meaningful(text, self.columns[i]):
            self.filled[i] += 1
            self._keep_kind(i, text)
            beside = bool(self.owners) and (() in self.owners or tuple(name_tokens(self.columns[i])) in self.owners)
            note = unread(self.columns[i], text, beside) if named else ""
            self.notes[i] = self.notes[i] or note
            timed = _EPOCH.match(text.strip()) is not None or note != "" or named and self.levels[i] == "strong" and _label_value(self.columns[i], text)
            if not self.sample[i] or not (timed or self.plain[i] or self.binary[i]):
                self.sample[i] = excerpt(text, 200)
            self.plain[i] = self.plain[i] or not timed
            if named and self.levels[i] != "strong" and (level := stored_level(self.columns[i], text, beside)):
                self.levels[i] = level
                self.sample[i] = excerpt(text, 200)
            if self.login[i] and not self.judge.signed:
                self.judge.stored(self.columns[i], text, f"{self.table}.")
            if kind := personal_name(self.columns[i], text) if len(self.personal) < 50 else None:
                seen = self.personal.setdefault((i, kind), [0, excerpt(text, 200), False])
                seen[0] += 1
                seen[2] = seen[2] or excerpt(text, 200) != seen[1]
            elif self.levels[i] is None and i not in self.serial and _NUMBER_VALUE.fullmatch(text):
                self.judge.numbers(self.columns[i], text, f"{self.table}.")
        elif text.strip().lower() not in _BLANKS:       # 시각과 가린 값도 저장한 값이다
            self.stated[i] = True
        if keep:
            self.keep(i, text)

    def _strong(self, i: int) -> bool:
        """저장된 비밀값으로 볼 컬럼인지. 암호문일 수 있는 BLOB 과 시각은 확인필요로 둔다."""
        return self.levels[i] == "strong" and self.plain[i] and not self.binary[i]

    def flush(self) -> None:
        label = self.judge.shown(self.table)
        for i, column in enumerate(self.columns):
            values, self.texts[i] = self.texts[i], []
            if not values:
                continue
            place = f"{label}.{self.judge.shown(column)}"
            plain: list[str] = []
            packed: list[str] = []
            for value in values:
                node = self.judge.parse(value)
                (plain if node is None else packed).append(value)
                if node is not None and (self.levels[i] is not None or self.kinds[i]):
                    self.judge.walk(node, column, f"{label}.")
                elif node is not None:
                    self.judge.walk(node, place=f"{place}.")
            text, rules = "\n".join(plain), None
            if i in self.serial:                        # 행 번호는 등록한 PIN 과 우연히 같을 수 있다
                rules = [r for r in self.judge.rules if r is not KNOWN]
                self.judge.chance.update(m.value.value for m in known.find(text))
            self.judge.scan(text, place, same=self._strong(i), rules=rules)
            for value in plain:                         # URL 질의와 부호화한 값
                if self.judge.halted():
                    break
                self.judge.inside(column, value, f"{label}.", named=self.levels[i] is not None)
                if len(value) > 16:
                    self.judge.numbers(column, value, f"{self.table}.")
            if packed:
                self.judge.scan("\n".join(packed), place, fresh=True, same=self._strong(i), strict=True)
        self.held = 0

    def close(self) -> None:
        """남은 글을 판정하고, 민감한 이름의 컬럼을 기록한다."""
        self.flush()
        judge, label = self.judge, self.judge.shown(self.table)
        spots = {group.partition("|")[2] for _, kind, group in judge.findings if kind != "column"}

        def counted(i: int, sample: str) -> bool:
            """이 컬럼의 값이 값 패턴의 발견으로 이미 한 건인지. 이름으로 찾은 줄은 보여 주되 건수에는 넣지 않는다 (XML·JSON 의 판정과 같은 기준)."""
            return f"{label}.{judge.shown(self.columns[i])}" in spots and judge.known(sample)

        stored: dict[bool, list[str]] = {True: [], False: []}
        closed: list[str] = []                          # 암호문이나 해시만 담은 컬럼
        fresh = False                                   # 값 패턴으로 찾지 못한 민감 추정 컬럼이 있는지
        empty: list[str] = []
        for i, column in enumerate(self.columns):
            judge.shown(column)
            if self.levels[i] is not None and self.filled[i]:
                why = self.notes[i] if not self.plain[i] else ""
                shown = f"{judge.shown(column)}={self.sample[i]}{' 등' if len(self.kept[i]) > 1 else ''} {self.filled[i]}행{f' ({why})' if why else ''}"
                if why in CLOSED_NOTES and not self._strong(i):
                    closed.append(shown)
                    continue
                stored[self._strong(i)].append(shown)
                fresh = fresh or not self._strong(i) and not counted(i, self.sample[i])
            elif self.levels[i] is not None and not self.stated[i]:
                empty.append(column)
        if stored[True]:
            judge.add("fail", "column", f"{self.table}|strong", f"CREATE TABLE {label}: 민감 컬럼 {', '.join(stored[True])}")
        if stored[False]:
            judge.add("review", "column", f"{self.table}|weak", f"CREATE TABLE {label}: 민감 추정 컬럼 {', '.join(stored[False])}", same=not fresh)
        if closed:
            judge.add("review", "sealed", f"{self.table}|sealed", f"CREATE TABLE {label}: 민감 추정 컬럼 {', '.join(closed)}")
        if empty:
            column_line(judge, self.table, empty, "review", "저장 값 없음")
        for (i, kind), (count, sample, varied) in self.personal.items():
            if sensitive_name(self.columns[i]) is None:
                judge.person(kind, f"{kind}|{self.table}.{self.columns[i]}", f"[{kind}] {judge.shown(self.columns[i])}={sample}{' 등' if varied else ''} {count}행 ({judge.where(label)})",
                             self.columns[i], sample, self.table, same=counted(i, sample))


class DatabaseJudge:
    """SQLite 파일 하나(본문, WAL, 롤백 저널)의 판정. 사본을 임시 디렉터리에 두고 연다."""

    def __init__(self, rules: list[Rule], name: str, stop: Callable[[], bool]) -> None:
        self.judge = Judge(rules, name, stop=stop)
        self.name = name
        self.stop = stop
        self.tables = self.rows = self.own = 0              # own: DB 도구가 적은 표를 뺀 행 수
        self.columns: list[dict[str, Any]] = []
        self.wal = ""                                       # WAL 적용 결과 (증적용)
        self.room = 0                                       # 표 하나에서 읽는 글의 상한
        self.left: dict[str, str] = {}                      # 쓰지 않는 자리에서 찾은 {값: 이름}. 지금 표에 있는 값(live)을 뺀 것이 삭제된 레코드이다
        self.live: set[str] = set()
        self._heads: set[str] = set()                       # left 의 값마다 앞 4자

    def run(self, parts: DatabaseParts, cut: str = "") -> dict[str, Any]:
        judge = self.judge
        opened = ""
        if cut:
            judge.miss(cut)
        else:
            self._find_left(parts)
            opened = self._open(parts)
            if opened:
                judge.miss(f"DB 구조 해석 실패({opened}, 문자열만 검색)")
        logical = not cut and not opened
        # 바이트 검색: 삭제된 레코드, 여유 페이지, 손상되었거나 일부만 읽은 파일. 표로 이미 찾은 값은 다시 세지 않는다
        place = "삭제 레코드·여유 페이지" if logical else "파일 바이트"
        text = binary_strings(parts.main)
        hits = judge.scan(text, place, fresh=True)
        for label, data in (("WAL 이전 기록", parts.wal[32:]), ("롤백 저널", parts.journal)):
            if data:
                hits += judge.scan(binary_strings(data), label, fresh=True)
        if not logical:
            self._schema_names(text)
        self._report_left("삭제 레코드" if logical and not judge.partial else "삭제 레코드 또는 조회하지 못한 행")
        judge.settle()
        judge.notes += [f"{LONE_NOTE}: {text}" for text in judge.lone.values()]
        return Analyser.record(JUDGED, "SQLite", judge=judge, tables=self.tables, rows=self.rows, own=self.own, bytes_hits=hits,
                               columns=self.columns)

    def _schema_names(self, text: str) -> None:
        """구조를 열지 못한 파일: CREATE TABLE 문의 민감 컬럼 이름 (값 저장 여부를 모르므로 확인필요)."""
        from .android_extra import sensitive_tables
        for table, cols in sensitive_tables(text, self.stop):
            self._column_line(table, cols, "review", "값 저장 여부 미확인")

    def _column_line(self, table: str, cols: list[str], level: str, note: str) -> None:
        column_line(self.judge, table, cols, level, note)

    def _open(self, parts: DatabaseParts) -> str:
        """사본을 열어 모든 테이블을 판정한다. 반환: 실패 사유 (성공이면 빈 문자열)."""
        with private_dir() as tmp:
            path = tmp / "copy.db"
            path.write_bytes(parts.main)
            self._sides(parts, tmp)
            size = len(parts.main) + len(parts.wal) + len(parts.journal)
            self.room = 2 * size + 4 * MIB
            conn = None
            try:
                conn = sqlite3.connect(str(path), timeout=2)
                conn.set_progress_handler(lambda: 1 if self.stop() else 0, 1000)
                conn.text_factory = lambda b: b.decode("utf-8", "replace")
                if hasattr(conn, "setconfig"):              # Python 3.12 이상: 닫을 때 사본을 다시 쓰지 않는다
                    conn.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
                if hasattr(conn, "setlimit"):               # Python 3.11 이상: 생성 컬럼이 만드는 거대한 값 제한
                    conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, max(MIB, size))
                conn.execute("PRAGMA trusted_schema=OFF")
                self._judge_tables(conn)
            except (sqlite3.Error, ValueError, OverflowError) as e:
                return "시간 상한 초과" if self.stop() else excerpt(str(e), 80)
            finally:
                if conn is not None:
                    conn.close()
        return ""

    def _judge_tables(self, conn: sqlite3.Connection) -> None:
        schema = conn.execute(f"SELECT name, sql FROM sqlite_master WHERE type='table' AND substr(name, 1, 7) <> 'sqlite_' LIMIT {TABLE_LIMIT + 1}").fetchall()
        if len(schema) > TABLE_LIMIT:
            self.judge.miss(f"테이블 상한({TABLE_LIMIT:,}개) 초과")
        for name, sql in schema[:TABLE_LIMIT]:
            if sql and re.match(r"\s*CREATE\s+VIRTUAL", sql, re.I):
                continue                                    # 가상 테이블의 내용은 그림자 테이블(<이름>_content 등)에서 판정
            self.tables += 1
            if self.left and sql:
                self._live((name, name, sql))
            try:
                self._judge_table(conn, name)
            except (sqlite3.OperationalError, sqlite3.DataError) as e:       # DataError: 길이 상한을 넘는 생성 컬럼의 값
                if self.stop():
                    raise
                self.judge.miss(f"테이블 {self.judge.shown(name)} 조회 실패({excerpt(str(e), 60)})")
        room = next((name for name, _ in schema if name == "room_master_table"), None)
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if room:
            row = conn.execute("SELECT identity_hash FROM room_master_table LIMIT 1").fetchone()
            self.judge.notes.append(f"Room DB(user_version {version}, identity_hash {str(row[0])[:8] if row else '-'})")

    def _judge_table(self, conn: sqlite3.Connection, table: str) -> None:
        info = [r for r in conn.execute(f"PRAGMA table_xinfo({_quote_name(table)})") if r[6] != 1]      # 생성 컬럼(2, 3) 포함
        columns = [r[1] for r in info]
        if not columns:
            return
        keys = [i for i, r in enumerate(info) if r[5]]
        serial = set(keys) if len(keys) == 1 and str(info[keys[0]][2]).upper() == "INTEGER" else set()
        label = self.judge.shown(table)
        cookies = {"host_key", "name", "value"} <= set(columns)
        low = [c.lower() for c in columns]
        key_at = next((i for i, c in enumerate(low) if c in KEY_COLUMNS), None)
        value_ats = [] if key_at is None else [low.index("value")] if cookies else [i for i, c in enumerate(low) if c in VALUE_COLUMNS and i != key_at]
        content = _Columns(self.judge, table, columns, skip={key_at, *value_ats} if key_at is not None else set(), serial=serial)
        ends = [name_tokens(c)[-1:] for c in columns]
        key_like = {i for i, end in enumerate(ends) if end and end[0] in _KEY_ENDS}
        value_like = {i for i, end in enumerate(ends) if end and end[0] in _VALUE_ENDS and not stored_kind(columns[i])}
        places = {i for i, end in enumerate(ends) if end and end[0] in _PLACE_ENDS}
        website = "app_webview" in self.name and not _BROWSER_DBS.search(self.name)       # 웹 앱이 저장한 자료 (IndexedDB, DOM 저장소)
        unread: list[bytes] = []
        blobs = rows = sealed = size = 0
        other_cookies: dict[str, None] = {}
        if value_ats and not cookies:                   # 이름과 값을 행마다 나누어 적은 표: 값보다 뒤의 행에 있는 IV 도 먼저 찾는다
            name_at, value_at = _quote_name(columns[key_at]), _quote_name(columns[value_ats[0]])
            self.judge.owners[f"{label}."] = seal_owners((n, v) for n, v in conn.execute(
                f"SELECT {name_at}, {value_at} FROM {_quote_name(table)} WHERE ({name_at} LIKE '%iv%' OR {name_at} LIKE '%nonce%') AND length({value_at}) <= 100 LIMIT 1000")
                if isinstance(n, str)) - {()}
        cursor = conn.execute(f"SELECT {', '.join(_quote_name(c) for c in columns)} FROM {_quote_name(table)} LIMIT {ROW_LIMIT + 1}")
        for row in cursor:
            rows += 1
            if self.judge.halted(now=True):
                break
            size += sum(len(v) for v in row if isinstance(v, (str, bytes)))
            if rows > ROW_LIMIT or size > self.room:        # 생성 컬럼·기본값은 파일보다 훨씬 큰 값을 만들 수 있다
                self.judge.miss(f"테이블 {label} 행 상한({ROW_LIMIT:,}행) 초과" if rows > ROW_LIMIT else f"테이블 {label} 값 크기 상한 초과({rows}행부터 미판정)")
                rows -= 1
                break
            cells: list[str] = []
            for i, value in enumerate(row):
                if isinstance(value, bytes):
                    text = decode_text(value) if not website else None if _V8_VALUE.match(value) else _leveldb_text(value)
                    if text is None:
                        blobs += bool(value) and value not in _EMPTY_BLOBS and not known_binary(value[:64], len(value))
                        if website and len(unread) < 1000:
                            unread.append(value[:SMALL_BYTES])
                        content.blob(i, value)
                        cells.append("")
                        continue
                else:
                    text = "" if value is None else str(value)
                cells.append(text)
            paired = self._loose_pairs(cells, label, key_like, value_like, places, key_at if value_ats else None, value_ats) if not cookies else set()
            if self.left:                                   # 행 번호(serial)와 저장하지 않는 생성 컬럼은 레코드에 없다
                self._live(v for i, v in enumerate(row) if i not in serial and info[i][6] != 2)
            content.row(row)
            for i, text in enumerate(cells):
                if text:
                    content.text(i, text, keep=i not in value_ats and i not in paired)
            for at in value_ats:
                if key_at is None or not cells[key_at]:
                    content.keep(at, cells[at])
                elif cookies:
                    flags = dict(zip(low, row))
                    sealed += not cells[at] and bool(flags.get("encrypted_value"))
                    if not cookie_finding(self.judge, cells[key_at], cells[at], "cookies", bool(flags.get("is_httponly"))):
                        content.keep(at, cells[at])
                        if meaningful(cells[at]):
                            other_cookies[self.judge.shown(cells[key_at])] = None
                else:
                    self.judge.pair(cells[key_at], cells[at], f"{label}.")
            if content.held > HOLD_CHARS:
                content.flush()
        self.rows += rows
        self.own += 0 if table in _BOOKKEEPING else rows
        content.close()
        if sealed:
            self.judge.miss(f"암호화 저장된 쿠키 {sealed}개(값 해석 불가)")
        if other_cookies:
            self.judge.notes.append(f"그 밖의 쿠키 {len(other_cookies)}개({shorten(list(other_cookies))})")
        if blobs and website:
            Analyser._names(self.judge, b"\n".join(unread))
            self.judge.miss(f"테이블 {label} 의 {'IndexedDB 직렬화' if '/IndexedDB/' in self.name else 'BLOB'} 값 {blobs}개(문자열만 검색)")
        elif blobs and (_LIBRARY_DBS.search(self.name) or "app_webview" in self.name):
            self.judge.notes.append(f"테이블 {label} 의 BLOB {blobs}개는 문자열 검색으로 판정")
        elif blobs:
            self.judge.miss(f"테이블 {label} 의 BLOB {blobs}개(문자열만 검색)")

    def _loose_pairs(self, cells: list[str], label: str, key_like: set[int], value_like: set[int], ignored: set[int], key_at: int | None,
                     judged: list[int]) -> set[int]:
        """이름이 민감한 셀이 있으면 같은 행의 다른 셀을 그 값으로 본다 (컬럼 이름이 key·value 가 아닌 표). 반환: 값으로 판정한 컬럼.

        key_like, value_like: 이름·값의 자리를 뜻하는 컬럼, ignored: 위치·종류를 담는 컬럼, key_at, judged: 이미 이름·값으로 판정한 컬럼.
        컬럼 이름이 이름·값의 자리를 뜻하지 않으면 앱 화면의 항목 표일 수도 있으므로 확인필요로만 남긴다.
        """
        paired: set[int] = set()
        wide = len(cells) > 4                           # 컬럼이 많은 업무용 표에서는 임의로 만든 값의 모양일 때만
        for i, cell in enumerate(cells):
            if not cell or i in judged or len(cell) > (256 if i in key_like else 64) or not stored_kind(cell):
                continue
            if i in key_like:                           # 이름의 자리이므로 com.example.password, user/1234/password 같은 이름도 본다. 화면 문구와 주소는 비밀값이 아니다
                targets = [j for j in value_like if j != i and j not in judged and cells[j] and not label_text(cells[j]) and not _LINK.search(cells[j])]
            else:
                targets = [j for j in value_like if j != i and j not in judged and looks_secret(cells[j])]
            if not (i in key_like and targets) and (len(cell) > 64 or not _NAME_CELL.fullmatch(cell) or _MANY_DIGITS.search(cell)):
                continue
            if targets:
                for j in targets:
                    self.judge.pair(cell, cells[j], f"{label}.", soft=True)
                paired.update(targets)
            elif i != key_at and set(name_tokens(cell)) <= _NAME_WORDS:
                for j, value in enumerate(cells):
                    if j != i and j not in judged and j not in ignored and stored_level(cell, value) and (opaque if wide else looks_secret)(value) \
                            and not _DATE.match(value) and not _UUID.fullmatch(value) and not _SLUG.fullmatch(value) and not self.judge.known(value):
                        self.judge.add("review", "weak", f"row|{label}|{cell}",
                                       f"민감 키: {self.name}: {label} 의 행 {self.judge.shown(cell)}, {excerpt(value)}", value)
        return paired

    # --- 삭제된 레코드 ---
    def _find_left(self, parts: DatabaseParts) -> None:
        """지금 쓰지 않는 자리에 남은 민감한 이름과 값. SQLite 는 레코드의 컬럼을 구분자 없이 잇고, 지운 레코드의 바이트를 바로 지우지 않는다.

        WAL 과 롤백 저널에는 지금의 행과 이전 행이 섞여 있으므로 전체에서 찾고, 표를 조회하면서 지금 있는 값을 뺀다.
        """
        page = int.from_bytes(parts.wal[8:12], "big")
        stale = {int.from_bytes(parts.wal[at:at + 4], "big") for at in range(32, len(parts.wal), 24 + page)} if page >= 512 else set()
        size = 0
        for data in (parts.main if parts.journal else b"\0".join(free_space(parts.main, stale)), parts.wal[32:], parts.journal):
            for name, value in leftover_pairs(data):
                if self.judge.halted():
                    return
                size += 0 if value in self.left else len(value)
                if size > HOLD_CHARS:
                    self.judge.miss("삭제 레코드 후보 상한 초과(문자열만 검색)")
                    return
                self.left.setdefault(value, name)
        self._heads = {value[:4] for value in self.left}

    def _live(self, cells: Iterable[Any]) -> None:
        """지금 있는 행 하나를 파일에 적힌 모양으로 이어 같은 방법으로 찾은 값을 기억한다."""
        # 파일에서는 이름 앞과 마지막 값 뒤에 다른 레코드의 머리말이 붙어 값이 길어질 수 있으므로, 앞뒤에 글자를 붙여 넉넉하게 찾는다.
        # 색인의 레코드는 일부 컬럼만 담으므로 이웃한 두 셀만 이은 모양도 본다
        parts = [stored_bytes(v) for v in cells]
        raw = b"aa" + b"".join(parts) + b"z9Z"
        raw += b"".join(b"\0aa" + a + b + b"z9Z" for a, b in zip(parts, parts[1:]) if 0 < len(a) <= 256) if len(parts) > 2 else b""
        self.live.update(value for _, value in leftover_pairs(raw) if value[:4] in self._heads)

    def _report_left(self, place: str) -> None:
        """찾은 값에서 지금 있는 값을 빼고 이름별로 한 건씩 기록한다. 지금 있는 값도 페이지 끝에서 잘리고 그 뒤에 다른 바이트가 붙은 모양으로 남으므로 앞부분이 같으면 뺀다."""
        live = sorted(self.live)
        whole = {value.removesuffix("z9Z") for value in live}

        def is_live(value: str) -> bool:
            at = bisect_left(live, value)
            return at < len(live) and live[at].startswith(value)
        found: dict[str, list[str]] = {}
        for value, name in self.left.items():
            if any(is_live(value[:len(value) - n]) for n in range(min(4, max(1, len(value) - 5)))) or self.judge.known(value) \
                    or whole and any(value[:n] in whole for n in range(12, len(value))):
                continue
            found.setdefault(name.lower(), []).append(value)
        for name, values in found.items():
            self.judge.add("review", "weak", f"deleted|{name}",
                           f"{place}에 민감 키 잔존: {self.name}: {name} 바로 뒤의 값 {shorten([excerpt(v, 80) for v in values], 3)}", values[0])

    def _sides(self, parts: DatabaseParts, folder: Path) -> None:
        """본문의 사본 옆에 둘 WAL·저널. SQLite 가 적용하지 못하거나 사본의 크기를 마음대로 늘리는 것은 두지 않고 문자열로만 검색한다."""
        page = int.from_bytes(parts.main[16:18], "big")
        page = 65536 if page == 1 else page
        if parts.wal.strip(b"\x00"):
            pages, fault = wal_state(parts.wal, self.stop)
            if pages and pages * page > 2 * (len(parts.main) + len(parts.wal)) + 1000 * page:
                pages, fault = 0, "DB 크기 값 오류"
            if pages:
                (folder / "copy.db-wal").write_bytes(parts.wal)
            if fault:
                self.judge.miss(f"WAL {'일부 ' if pages else ''}적용 불가({fault}, 문자열만 검색)")
            self.wal = f"wal {'일부 포함' if pages else '적용 불가'}({fault})" if fault else f"wal 포함({len(parts.wal)} bytes)"
        if parts.journal[:28].strip(b"\x00"):               # 머리말을 0 으로 지운 저널은 끝난 트랜잭션이다
            fault = journal_problem(parts.journal, parts.main, page)
            if fault:
                self.judge.miss(f"롤백 저널 적용 제외({fault}, 문자열만 검색)")
            else:
                # 저널 끝에 적힌 상위 저널은 SQLite 가 복구한 뒤 그 이름의 PC 파일을 지운다. 앱이 정한 이름을 따르지 않게 끝을 0 으로 덮는다
                (folder / "copy.db-journal").write_bytes(parts.journal + bytes(16))


# =============================================================================
# 점검 1회 실행
# =============================================================================

@dataclass
class Entry:
    file: DeviceFile
    record: dict[str, Any]


class StorageScan:
    """목록에 있는 파일을 읽고 판정한다. 변경 없는 파일은 이전 판정을 다시 쓴다."""

    def __init__(self, ctx: CheckContext, reader: Reader, params: dict[str, Any], *, mode: str, seconds: float,
                 file_bytes: int = FILE_BYTES, run_bytes: int = RUN_BYTES, include_wal: bool = True, slot: str = "files") -> None:
        self.ctx = ctx
        self.reader = reader
        self.mode = mode                                # content(SQLite 제외), sqlite(SQLite 만), all
        self.rules = compile_rules(params.get("patterns"))
        self.analyser = Analyser(self.rules, self.expired)
        self.file_bytes = max(1, int(params.get("max_bytes", file_bytes)))
        self.run_bytes = max(1, int(params.get("max_total_bytes", run_bytes)))
        self.include_wal = include_wal
        self.started = time.monotonic()
        self.seconds = seconds
        self.deadline = self.started + seconds
        self.read_bytes = self.body_bytes = self.reused = self.vanished = 0
        self.side_paths: set[str] = set()               # DB 와 함께 센 WAL·저널·shm 파일
        self.now = 0
        self.entries: list[Entry] = []
        self.name_found: list[dict[str, Any]] = []      # 파일 이름에 들어 있는 개인정보·토큰
        self.lone: list[dict[str, Any]] = []            # 다른 파일을 보아도 사람의 것인지 알 수 없는 성별 표기 (link_keys 뒤에 정해진다)
        self._named: set[str] = set()
        self._own: set[str] = set()                     # 이름만 WAL·저널과 같고 따로 판정한 파일
        self._kept: Counter[str] = Counter()            # 수준별로 저장한 발견 수
        source = [str(getattr(reader.adb, "serial", "") or ""), ctx.target.package, reader.user, reader.external]        # 다른 기기·앱의 판정은 쓰지 않는다
        signature = hashlib.sha256(json.dumps([ANALYSER_VERSION, mode, self.file_bytes, include_wal, params.get("patterns"), source],
                                              ensure_ascii=False, default=str).encode("utf-8", "replace")).hexdigest()[:16]
        stored = ctx.state.get(slot)
        stored = stored if isinstance(stored, dict) and stored.get("sig") == signature else {}
        self.old: dict[str, Any] = stored.get("v") or {}
        self.values = known.digest()
        if (stored.get("known") or "") != self.values:          # 아는 값이 바뀌었으면 모두 다시 판정하되, 큰 파일을 읽은 차례는 이어 간다
            self.old = {key: ["", {"t": hit[1]["t"]}] for key, hit in self.old.items() if isinstance(hit, list) and len(hit) == 2 and isinstance(hit[1], dict) and "t" in hit[1]}
        self.turn = int(stored.get("n") or 0) + 1       # 몇 번째 주기인지 (한 번에 다 읽지 못하는 큰 파일의 순서)
        self.batch_bytes, self.batch_files = stored.get("pace") or (FIRST_BYTES, FIRST_FILES)       # 다음 adb 호출 1회의 전송량과 파일 수
        self.new: dict[str, Any] = {}
        self.slot, self.signature = slot, signature

    # --- 실행 제어 ---
    def expired(self) -> bool:
        return time.monotonic() > self.deadline or self.ctx.cancelled()

    def _stamp(self, files: Iterable[DeviceFile]) -> str:
        """판정 재사용 키. 최근에 바뀐 파일은 빈 문자열 (재사용하지 않음)."""
        parts = []
        for f in files:
            if not f.stamp or not self.now or self.now - f.epoch < SETTLE_SECONDS:
                return ""
            parts.append(f"{f.size}|{f.stamp}")
        return "&".join(parts)

    def _recall(self, file: DeviceFile, stamp: str) -> dict[str, Any] | None:
        hit = self.old.get(file.key)
        if stamp and isinstance(hit, list) and len(hit) == 2 and hit[0] == stamp and isinstance(hit[1], dict):
            self.new[file.key] = hit
            self.reused += 1
            self._enter(file, hit[1])
            return hit[1]
        return None

    def _store(self, file: DeviceFile, stamp: str, record: dict[str, Any], keep: bool = True) -> None:
        record = self._enter(file, {**record, "own": True} if file.path in self._own else record)
        turn = {"t": self.turn}
        if stamp and keep:
            self.new[file.key] = [stamp, {**record, **turn} if file.size > LARGE_BYTES else record]
        elif file.size > LARGE_BYTES or "시간 상한 초과" in record["why"]:       # 다시 읽어야 하는 큰 파일: 읽은 차례만 남겨 다음 주기에 다른 큰 파일을 먼저 읽는다
            self.new[file.key] = ["", turn]

    def _unread(self, file: DeviceFile, reason: str, failed: bool = False) -> None:
        if file.key in self.old:
            self.new.setdefault(file.key, self.old[file.key])
        self._enter(file, {"state": UNREAD, "kind": "", "why": reason, "found": [], "notes": [], "failed": failed})

    def _batches(self, items: list[tuple[DeviceFile, int]]) -> Iterator[list[tuple[DeviceFile, int]]]:
        batch: list[tuple[DeviceFile, int]] = []
        size = chars = 0
        for f, limit in items:
            cost, length = min(f.size, limit), len(shell_quote(f.path)) + 24
            if batch and (size + cost > min(self.batch_bytes, BATCH_BYTES, self.run_bytes) or chars + length > SCRIPT_CHARS
                          or len(batch) >= min(self.batch_files, BATCH_FILES)):
                yield batch
                batch, size, chars = [], 0, 0
            batch.append((f, limit))
            size, chars = size + cost, chars + length
        if batch:
            yield batch

    def _read(self, items: list[tuple[DeviceFile, int]], probe: bool = False, together: bool = False) -> Iterator[tuple[DeviceFile, bytes | None, str, bool]]:
        """상한·시간을 지키며 읽는다. 읽지 못한 파일은 (파일, None, 사유, 기기가 읽기를 거부했는지).

        상한보다 큰 파일이 영원히 남지 않도록 본문의 첫 묶음은 상한과 관계없이 읽는다. 읽기는 시간 상한의 앞부분에서만 시작한다.
        probe: 형식 판별용 첫 읽기. together: 나누지 않고 한 번에 읽을 파일 (DB 본문과 WAL·저널).
        """
        for batch in [items] if together else self._batches(items):
            cost = sum(min(f.size, limit) for f, limit in batch)
            spent = self.read_bytes if probe else self.body_bytes
            if self.ctx.cancelled() or time.monotonic() > self.started + self.seconds * READ_SHARE:
                yield from ((f, None, self._late(f), False) for f, _ in batch)
                continue
            if spent and self.read_bytes + cost > self.run_bytes:
                yield from ((f, None, f"1회 읽기 상한 초과({'다음 주기에 이어서 판정' if f.stamp else 'max_total_bytes 상향 필요'})", False) for f, _ in batch)
                continue
            began = time.monotonic()
            left = max(5, int(self.deadline - began) + 5)
            results = self.reader.read(batch, min(left, 30 + cost // MIB))
            size = sum(len(body or b"") for body, _ in results)
            self._pace(time.monotonic() - began, size, len(batch), all(body is None and reason not in ("gone", "읽기 거부") for body, reason in results))
            self.read_bytes += size
            self.body_bytes += 0 if probe else size
            for (f, _), (body, reason) in zip(batch, results):
                yield f, body, reason, body is None

    def _late(self, file: DeviceFile) -> str:
        """시간 상한·중단으로 판정하지 못한 사유. 수정 시각을 모르는 파일은 이전 판정을 쓸 수 없어 다음 주기에도 같은 곳에서 멈춘다."""
        if self.ctx.cancelled():
            return "점검 중단"
        return f"시간 상한 초과({'다음 주기에 이어서 판정' if file.stamp else '파일 수·크기 확인'})"

    # --- 본 처리 ---
    def run(self, listing: Listing, relist: Callable[[], Listing | None] | None = None) -> "StorageScan":
        """목록의 파일을 모두 판정한다. 읽는 동안 사라진 파일이 있으면 목록을 다시 만들어 삭제를 확인하고, 이름이 바뀌었거나 내용이 바뀐 파일을 다시 읽는다."""
        self.now = listing.now
        gone = self._pass(listing.files, {f.path for f in listing.files})
        again = relist() if gone and relist and not self.ctx.cancelled() else None
        left = {f.path: f for f in again.files} if again is not None else {}
        doubts = again is not None and bool(set(again.problems) - set(listing.problems))
        redo = self._changed(listing, left) if again is not None else {}
        for f in gone:
            if f.path in redo:
                continue
            if again is None or f.path in left:
                self._unread(f, "점검 중단" if self.ctx.cancelled() else "읽기 실패", failed=not self.ctx.cancelled())
            elif doubts:
                self._unread(f, "삭제 여부 확인 불가(다시 만든 목록에 읽지 못한 경로)", failed=True)
            else:
                self.vanished += 1
        if redo:
            listing.files[:] = [f for f in listing.files if f.path not in redo] + list(redo.values())
            for f in self._pass(list(redo.values()), set(left)):
                self._unread(f, "점검 중 이동·삭제됨", failed=True)
        self.ctx.state[self.slot] = {"sig": self.signature, "known": self.values, "v": self.new, "n": self.turn, "pace": [self.batch_bytes, self.batch_files]}
        return self

    def _order(self, f: DeviceFile) -> tuple[int, int, int, str]:
        """판정 순서: 작은 파일(과 DB), 판정한 적 없는 큰 파일, 이미 읽었던 큰 파일(오래전에 읽은 것부터). 같은 순위에서는 앱이 직접 쓰는 저장소가 먼저."""
        hit = self.old.get(f.key)
        turn = hit[1].get("t", 0) if isinstance(hit, list) and len(hit) == 2 and isinstance(hit[1], dict) else 0
        large = f.size > LARGE_BYTES and not (self.mode == "sqlite" and is_db_place(f.path))
        return (2 if turn else 1 if large else 0, turn, *_priority(f))

    def _pass(self, files: list[DeviceFile], names: set[str]) -> list[DeviceFile]:
        """파일을 adb 호출 1회 분량씩(DB 와 WAL·저널은 함께) 읽고 판정한다. 반환: 읽는 동안 사라진 파일."""
        units: dict[str, list[DeviceFile]] = {}
        listed = {f.path for f in files}
        for f in sorted(files, key=self._order):
            owner, suffix = _owner(f.path)
            units.setdefault(owner if suffix and owner in listed else f.path, []).append(f)
        order = {f.path: self._order(f) for f in files}
        gone: list[DeviceFile] = []
        chunk: list[DeviceFile] = []
        size = 0
        for path in sorted(units, key=lambda p: order[p]):
            cost = sum(min(f.size, self._first_limit(f)) for f in units[path] if not self._kind(f))
            if chunk and (len(chunk) + len(units[path]) > self.batch_files or size + cost > self.batch_bytes):
                gone += self._chunk(chunk, names)
                chunk, size = [], 0
            chunk += units[path]
            size += cost
        return gone + (self._chunk(chunk, names) if chunk else [])

    def _chunk(self, files: list[DeviceFile], names: set[str]) -> list[DeviceFile]:
        self._file_names(files)
        gone: list[DeviceFile] = []
        heads: dict[str, bytes] = {}
        whole: set[str] = set()                         # heads 가 본문 전체(또는 파일당 상한까지)인 경로
        kinds = {f.path: self._kind(f) for f in files}  # 경로 → "sqlite", "side", "other", "failed", "gone"
        pending = [(f, self._first_limit(f)) for f in files if not kinds[f.path]]
        limits = {f.path: limit for f, limit in pending}
        refused: list[tuple[DeviceFile, str, bool]] = []
        for f, body, reason, failed in self._read(pending, probe=True):
            if body is None:
                kinds[f.path] = "gone" if reason == "gone" else "failed"
                if reason == "gone":
                    gone.append(f)
                else:
                    refused.append((f, reason, failed))
                continue
            heads[f.path] = body
            if len(body) < limits[f.path] or len(body) > self.file_bytes:
                whole.add(f.path)
            kinds[f.path] = "sqlite" if body.startswith(SQLITE_MAGIC) else "other"
        noted = {f.path for f in gone}
        for f, reason, failed in refused:               # 본문이 SQLite 로 확인된 WAL·저널의 실패는 그 DB 의 미판정 부분으로 센다
            if kinds.get(_owner(f.path)[0]) != "sqlite":
                noted.add(f.path)
                self._unread(f, reason, failed)
        groups: dict[str, dict[str, DeviceFile]] = {}
        rest: list[DeviceFile] = []
        for f in files:
            owner, suffix = _owner(f.path)
            owned = suffix and (kinds.get(owner) in ("sqlite", "failed") or self._locked_db(owner, kinds, heads))
            if owned and (not f.size or kinds[f.path] in ("side", "failed", "gone") or f.path in heads and is_side(suffix, heads[f.path])):
                groups.setdefault(owner, {})[suffix] = f
            elif kinds[f.path] not in ("failed", "gone"):
                rest.append(f)
                if owned:
                    self._own.add(f.path)
        for path, sides in groups.items():              # 본문을 읽지 못한 DB 의 WAL·저널, 암호화 추정 DB 의 WAL
            for side in sides.values():
                if side.path in noted:
                    continue
                if kinds[path] != "sqlite" and self.mode != "content" and side.size and not side.path.endswith("-shm"):
                    self._unread(side, f"본문({posixpath.basename(path)})을 해석하지 못한 DB 의 기록")
                else:
                    self.side_paths.add(side.path)
        for f in rest:
            if kinds[f.path] == "sqlite":
                self._database(f, {s: x for s, x in groups.get(f.path, {}).items() if kinds[x.path] != "gone"}, heads.get(f.path), f.path in whole)
            elif self.mode == "sqlite":
                self._not_database(f, heads.get(f.path), names)
        if self.mode != "sqlite":
            self._contents([f for f in rest if kinds[f.path] != "sqlite"], heads, whole, names, gone)
        return gone

    def _locked_db(self, owner: str, kinds: dict[str, str], heads: dict[str, bytes]) -> bool:
        """SQLite 헤더가 없지만 DB 자리에 있는 고엔트로피 파일 (SQLCipher 등)."""
        head = heads.get(owner)
        return kinds.get(owner) == "other" and head is not None and is_db_place(owner) and entropy(head) >= ENTROPY_LIMIT

    def _contents(self, files: list[DeviceFile], heads: dict[str, bytes], whole: set[str], names: set[str], gone: list[DeviceFile]) -> None:
        def judge(f: DeviceFile, data: bytes) -> None:
            if self.expired():
                self._unread(f, self._late(f))
                return
            folder = posixpath.dirname(f.path)
            cut = len(data) > self.file_bytes
            try:
                record = self.analyser.content(f.name, data[:self.file_bytes], f.size, cut, lambda n: f"{folder}/{n}" in names)
            except Exception as e:  # noqa: BLE001  해석기의 예외가 다른 파일의 판정까지 없애지 않게 그 파일만 미판정으로 남긴다
                record = self.analyser.record(UNREAD, "", f"해석 중 오류({type(e).__name__})")
            record = self._marked(f.name, f.path, data[:self.file_bytes], record, cut)
            complete = cut or len(data) == f.size or record["state"] == EXCLUDED
            self._store(f, self._stamp([f]), record, keep=complete and record["kind"] != "MMKV" and not self.expired())

        larger: list[tuple[DeviceFile, int]] = []
        for f in files:
            if f.size == 0:
                self._store(f, "", self.analyser.record(EMPTY, "빈 파일"))
                continue
            head = heads.get(f.path)
            if head is None:
                if self._recall(f, self._stamp([f])) is None:
                    larger.append((f, self.file_bytes + 1))
                continue
            if self.mode == "content" and is_db_place(f.path) and entropy(head) >= ENTROPY_LIMIT and not known_binary(head[:64], f.size):
                self._store(f, "", self.analyser.record(SQLITE, LOCKED_DB))
            elif f.path in whole or known_binary(head[:64], f.size):
                judge(f, head)
            else:
                larger.append((f, self.file_bytes + 1))
        for f, body, reason, failed in self._read(larger):
            if body is not None:
                judge(f, body)
            elif reason == "gone":
                gone.append(f)
            else:
                self._unread(f, reason, failed)

    def _not_database(self, f: DeviceFile, head: bytes | None, names: set[str]) -> None:
        """sqlite 모드에서 SQLite 가 아닌 파일. DB 자리에 있으면 형식을 확인해야 하므로 미판정으로 남긴다."""
        if head is None:
            if not f.size:
                self._enter(f, self.analyser.record(EMPTY, "빈 파일"))
            elif self._recall(f, self._stamp([f])) is None:
                self._unread(f, "형식 확인 실패", True)
            return
        if head[:4] in WAL_MAGIC or head[:8] == JOURNAL_MAGIC:
            self._store(f, "", self.analyser.record(UNREAD, "비 SQLite", "본문 DB 가 없는 WAL·저널"))
            return
        if not is_db_place(f.path) or not head.strip(b"\x00") or known_binary(head[:64], f.size):
            self._store(f, self._stamp([f]), self.analyser.record(EXCLUDED, "other"))
            return
        why = "SQLCipher 등 암호화 추정" if entropy(head) >= ENTROPY_LIMIT else (
            "Realm DB" if head[16:20] == b"T-DB" else "텍스트 등 비 SQLite 형식" if decode_text(head, True) is not None else "비 SQLite 형식")
        self._store(f, "", self.analyser.record(UNREAD, "비 SQLite", why, non_sqlite=True))

    def _database(self, f: DeviceFile, sides: dict[str, DeviceFile], head: bytes | None, whole: bool) -> None:
        checked = {suffix: self._stamp([side]) for suffix, side in sides.items() if side.size}
        if self.mode == "content":
            self._store(f, self._stamp([f]), self.analyser.record(SQLITE, "SQLite", sides=checked))
            return
        wal = sides.get("-wal")
        journal = sides.get("-journal")
        parts = [f] + [s for s in (wal, journal) if s is not None and s.size]
        stamp = self._stamp(parts)
        if self._recall(f, stamp) is not None:
            return
        # 앱이 쓰는 동안 읽어도 기록이 빠지지 않는 순서로 한 번에 읽는다: WAL 의 내용은 본문으로 옮겨지고, 저널은 본문을 고치기 전에 만들어진다
        wanted = [p for p in (wal, f, journal) if p is not None and p.size and (p is not wal or self.include_wal)]
        bodies: dict[str, bytes] = {f.path: head} if whole and head is not None else {}
        problems: list[str] = []
        wal_note = ""
        settled = True                                  # 목록을 만든 뒤 바뀌지 않았는지. 바뀐 DB 도 판정은 하되 재사용하지 않는다
        for part, body, reason, failed in self._read([(p, self.file_bytes + 1) for p in wanted], together=True) if len(wanted) > 1 or not bodies else ():
            if body is None:
                text = "읽는 동안 삭제됨" if reason == "gone" else reason
                if part is f:
                    self._unread(f, text, failed)
                    return
                settled = False
                if reason != "gone":
                    problems.append(f"{'WAL' if part is wal else '롤백 저널'} 읽기 실패({text})")
                    wal_note = f"wal 읽기 실패({text})" if part is wal else wal_note
                continue
            bodies[part.path] = body
            settled = settled and len(body) == min(part.size, self.file_bytes + 1)
        main = bodies[f.path]
        cut = ""
        if len(main) > self.file_bytes:
            main, cut = main[:self.file_bytes], f"크기 초과(max_bytes 초과분 제외, 앞 {self.file_bytes} bytes 만 검색)"
        wal_body = bodies.get(wal.path, b"") if wal else b""
        journal_body = bodies.get(journal.path, b"") if journal else b""
        if len(wal_body) > self.file_bytes or len(journal_body) > self.file_bytes:
            wal_body, journal_body = wal_body[:self.file_bytes], journal_body[:self.file_bytes]
            problems.append("WAL·저널 크기 초과(앞부분만 검색)")
        if wal and wal.size and not self.include_wal:
            problems.append("WAL 점검 제외(include_wal: false)")
        checker = DatabaseJudge(self.rules, f.name, self.expired)
        for problem in problems:
            checker.judge.miss(problem)
        try:
            record = checker.run(DatabaseParts(main, wal_body, journal_body), cut)
        except Exception as e:  # noqa: BLE001  손상된 DB 하나의 예외가 다른 DB 의 판정까지 없애지 않게 한다
            checker.judge.miss(f"DB 해석 중 오류({type(e).__name__})")
            record = self.analyser.record(UNREAD, "SQLite", judge=checker.judge)
        record = self._marked(f.name, f.path, main, record, bool(cut), {"-wal": wal_body, "-journal": journal_body})
        record.update(wal=wal_note or checker.wal, sides=checked)
        self._store(f, stamp, record, keep=not problems and settled and not self.expired())

    def _marked(self, name: str, path: str, data: bytes, record: dict[str, Any], cut: bool = False, sides: dict[str, bytes] | None = None) -> dict[str, Any]:
        """점검자가 민감하다고 표시한 값과 자리를 증적의 맨 앞에 더한다. 화면에서 표시한 이름을 그대로 찾도록 저장소 화면과 같은 해석기로 읽는다."""
        from ..stores.classify import relative
        from ..stores.parse import marked

        platform = self.ctx.target.platform
        if platform == "ios":
            place = relative(platform, path)
        else:                                           # 저장소 화면이 기기의 파일에 붙이는 경로 (stores.sources.DeviceSource). 앱 데이터는 표기 이름 그대로이다
            outside = re.fullmatch(rf"/(?:sdcard|storage/emulated/\d+)/(?:Android/(data|media|obb)/)?{re.escape(self.ctx.target.package or '')}/(.+)", name, re.S)
            place = f"external/{outside[1] or 'root'}/{outside[2]}" if outside else name
        fails = [x["text"] for x in record["found"] if x["level"] == "fail"]
        more = []
        for m in marked(place, data, platform=platform, cut=cut, sides=sides):
            shown = excerpt(m.value)
            if any(text.startswith(f"[{m.why}] ") and shown in text for text in fails):          # 위의 판정이 같은 표시로 이미 센 값
                continue
            more.append({"level": m.level, "kind": "hit" if m.level == "fail" else "known", "text": mark_text(m, name),
                         "n": m.count, "same": m.level == "fail" and any(shown in text for text in fails)})
        if not more:
            return record
        return {**record, "state": JUDGED if record["state"] == EXCLUDED else record["state"], "found": [*more, *record["found"]]}

    # --- 집계 ---
    def of(self, *states: str) -> list[Entry]:
        return [e for e in self.entries if e.record["state"] in states]

    def findings(self, level: str, *kinds: str) -> list[dict[str, Any]]:
        found = [x for e in self.entries for x in e.record["found"]] + self.name_found
        return [x for x in found if x["level"] == level and (not kinds or x["kind"] in kinds)]

    def _more(self, level: str, *kinds: str) -> int:
        """저장 상한을 넘어 건수만 남긴 발견."""
        return sum(n for e in self.entries for name, n in (e.record.get("more") or {}).items()
                   if name.split("|")[0] == level and (not kinds or name.split("|")[1] in kinds))

    def total(self, level: str, *kinds: str) -> int:
        return sum(1 for x in self.findings(level, *kinds) if not x["same"]) + self._more(level, *kinds)

    def count(self, level: str, *kinds: str) -> int:
        return len(self.findings(level, *kinds)) + self._more(level, *kinds)

    def finding_lines(self, limit: int = 60) -> list[str]:
        """발견 증적: 점검자가 민감하다고 표시한 것, 취약 근거, 확인할 것의 순서로 파일당 FILE_FINDINGS 줄까지. 생략한 건수는 따로 적는다."""
        lines: list[str] = []
        left = 0                                        # 같은 값을 다른 규칙으로 다시 찾은 발견(same)은 건수에 넣지 않는다
        own = f"[{known.BY_TESTER}"
        for level, told in (("fail", True), ("fail", False), ("review", False)):          # 다른 파일의 자동 발견이 많아도 표시한 자리는 증적에 남는다
            for group in [e.record["found"] for e in self.entries] + [self.name_found]:
                found = [x for x in group if x["level"] == level and (level != "fail" or x["text"].startswith(own) == told)]
                for x in found[:FILE_FINDINGS]:
                    if len(lines) >= limit:
                        left += not x["same"]
                    else:
                        lines.append(x["text"] + (f" 외 {x['n'] - 1}건" if x["n"] > 1 else ""))
                left += sum(not x["same"] for x in found[FILE_FINDINGS:])
            left += 0 if told else self._more(level)
        return lines + ([f"발견 {left}건 추가 (증적 줄 상한으로 생략)"] if left else [])

    def unread_lines(self, problems: Iterable[str] = ()) -> list[str]:
        """미판정 파일을 사유별로 묶은 증적."""
        groups: dict[str, list[str]] = {}
        for e in self.of(UNREAD):
            groups.setdefault(e.record["why"], []).append(f"{e.file.name}({human(e.file.size)})")
        lines = [f"미판정 {len(names)}개, 사유 {why}: {shorten(names)}" for why, names in sorted(groups.items(), key=lambda g: -len(g[1]))]
        listed = list(problems)
        if listed:
            lines.append(f"미판정 경로 {len(listed)}건, 사유 목록 조회 실패: {shorten(listed)}")
        return lines

    def summary_line(self) -> str:
        spent = f"이번 읽기 {human(self.read_bytes)}"
        if self.reused:
            spent += f", 변경 없는 파일 {self.reused}개는 이전 판정 재사용"
        if self.vanished:
            spent += f", 점검 중 삭제된 파일 {self.vanished}개"
        return spent

    def _enter(self, file: DeviceFile, record: dict[str, Any]) -> dict[str, Any]:
        """판정을 결과에 더한다. 점검 1회의 저장 상한을 넘는 발견은 건수만 남긴다."""
        if any(self._kept[level] + sum(x["level"] == level for x in record["found"]) > RUN_FINDINGS for level in ("fail", "review")):
            found, more = [], dict(record.get("more") or {})
            for x in record["found"]:
                if self._kept[x["level"]] < RUN_FINDINGS:
                    self._kept[x["level"]] += 1
                    found.append(x)
                elif not x["same"]:
                    name = f"{x['level']}|{x['kind']}"
                    more[name] = more.get(name, 0) + 1
            record = {**record, "found": found, "more": more}
        else:
            self._kept.update(x["level"] for x in record["found"])
        self.entries.append(Entry(file, record))
        return record

    def _pace(self, seconds: float, size: int, count: int, lost: bool) -> None:
        """다음 호출의 크기: 지금 속도로 시간 상한의 1/5 안에 끝날 만큼. 응답을 받지 못했으면 크게 줄인다."""
        if lost:
            self.batch_bytes, self.batch_files = max(FIRST_BYTES // 16, self.batch_bytes // 4), max(5, self.batch_files // 4)
            return
        factor = self.seconds / 5 / max(seconds, 0.001)
        self.batch_bytes = int(min(BATCH_BYTES, max(FIRST_BYTES // 4, size * factor)))
        self.batch_files = int(min(BATCH_FILES, max(10, count * factor)))

    def _changed(self, listing: Listing, left: dict[str, DeviceFile]) -> dict[str, DeviceFile]:
        """다시 만든 목록에서 새로 생겼거나 크기·수정 시각이 달라진 파일 (DB 는 WAL·저널까지 한 묶음). 이미 한 판정은 지운다."""
        known = {f.path: f for f in listing.files}

        def unit(path: str) -> str:
            owner = _owner(path)[0]
            return owner if owner in left or owner in known else path

        units = {unit(p) for p, f in left.items() if p not in known or (f.size, f.stamp) != (known[p].size, known[p].stamp)}
        redo = {p: f for p, f in left.items() if unit(p) in units}
        self.entries = [e for e in self.entries if unit(e.file.path) not in units]
        self._kept = Counter(x["level"] for e in self.entries for x in e.record["found"])
        self.side_paths = {p for p in self.side_paths if unit(p) not in units}
        for f in redo.values():
            self.new.pop(f.key, None)
        return redo

    def _first_limit(self, f: DeviceFile) -> int:
        """형식 판별용 첫 읽기의 크기. 작은 파일은 본문까지 한 번에 읽는다."""
        small = f.size <= SMALL_BYTES and (self.mode != "sqlite" or is_db_place(f.path))
        return max(PROBE_BYTES, self.file_bytes if small else 0) + 1

    def _kind(self, f: DeviceFile) -> str:
        """읽지 않고 알 수 있는 형식: "sqlite", "side"(확인한 WAL·저널), "other". 알 수 없으면 빈 문자열."""
        if not f.size:
            return "other"
        stamp = self._stamp([f])
        hit = self.old.get(f.key)
        owner, suffix = _owner(f.path)
        if stamp and isinstance(hit, list) and len(hit) == 2 and str(hit[0]).split("&")[0] == stamp and (not suffix or hit[1].get("own")):
            return "sqlite" if hit[1].get("kind") == "SQLite" else "other"
        hit = self.old.get(path_key(owner)) if suffix else None
        return "side" if stamp and isinstance(hit, list) and len(hit) == 2 and (hit[1].get("sides") or {}).get(suffix) == stamp else ""

    def _file_names(self, files: list[DeviceFile]) -> None:
        """파일 이름에 들어 있는 개인정보·토큰."""
        for f in files:
            if f.path in self._named:
                continue
            self._named.add(f.path)
            for desc in {rule.desc for rule, _ in Judge(FILE_RULES, "").matches(unquote(f.path)) if rule.head is None}:
                self.name_found.append({"level": "review", "kind": "personal", "text": f"[{desc}] 파일 이름에 포함: {f.name}", "n": 1, "same": False})

    def link_keys(self) -> list[str]:
        """파일 하나로는 뜻을 알 수 없던 값을 다른 파일과 맞추어 본다. 반환: 암호화 추정 DB 이름.

        암호화된 DB 가 있으면 용도를 알 수 없는 키 크기의 값을 그 DB 의 키 후보로, 다른 파일에 로그인 흔적이나 개인정보가 있으면 단독 성별 표기를
        그 사람의 것으로 남긴다.
        """
        self.lone = [x for e in self.entries for x in e.record.get("lone") or ()]
        if self.signed() or self.count("review", "personal"):
            self.name_found += self.lone
            self.lone = []
        closed = [e.file.name for e in self.entries if e.record["kind"] == LOCKED_DB or "암호화 추정" in e.record["why"]]
        keys = [text for e in self.entries for text in e.record.get("keys") or ()] if closed else []
        self.name_found += [{"level": "review", "kind": "weak", "text": f"{DB_KEY_NOTE} 후보: {text} (암호화 추정 DB {shorten(closed, 3)})", "n": 1, "same": False}
                            for text in keys[:FILE_FINDINGS]]
        return closed

    def signed(self, entries: Iterable[Entry] | None = None) -> str:
        """로그인해서 사용한 앱이라는 흔적 (처음 찾은 항목, 없으면 빈 문자열)."""
        return next((e.record["signed"] for e in (self.entries if entries is None else entries) if e.record.get("signed")), "")

    def key_found(self) -> bool:
        """DB 의 암호 키로 보이는 값을 증적에 남겼는지 (link_keys 뒤에 부른다)."""
        return any(DB_KEY_NOTE in x["text"] or "암호 키 추정" in x["text"] for level in ("fail", "review") for x in self.findings(level))

    @property
    def sides(self) -> int:
        return len(self.side_paths)


# 앱이 로그인 상태를 적어 두는 설정 파일 (SharedPreferences, DataStore)
_SETTINGS_FILES = re.compile(r"(^|/)(shared_prefs/[^/]+\.xml|datastore/[^/]+\.(?:preferences_pb|pb|json))$")


def settings_sign(ctx: CheckContext, reader: Reader, listing: Listing) -> str:
    """앱의 설정 파일에 남은 로그인 흔적. DB 만 판정하는 점검이 사용자 자료가 저장된 뒤의 상태인지 정할 때 쓴다."""
    files = [f for f in listing.files if _SETTINGS_FILES.search(f.name) and not _SDK_FILES.search(f.name)]
    if not files:
        return ""
    scan = StorageScan(ctx, reader, {}, mode="content", seconds=30, slot="settings")
    return scan.run(Listing(files=files, how=listing.how, now=listing.now)).signed()


def aside_note(unsure: int, missing: int = 0) -> str:
    """취약 요약의 건수 뒤에 붙이는 ` (확인할 저장 항목 N건, 미판정 N개 별도)`. 증적에는 값을 확인해야 하는 항목도 함께 적히므로
    취약 근거의 건수만 적으면 증적의 줄 수와 어긋나 보인다. 따로 볼 것이 없으면 빈 문자열."""
    parts = ([f"확인할 저장 항목 {unsure}건"] if unsure else []) + ([f"미판정 {missing}개"] if missing else [])
    return f" ({', '.join(parts)} 별도)" if parts else ""


def verdict(scan: StorageScan, listing: Listing, ev: list[str], data: dict[str, Any], place: str, clean: str) -> Any:
    """내용 판정의 결론. 취약 근거 → 읽기 전부 실패 → 확인할 것 → 저장된 자료 없음·부족 → 양호 순으로 정한다.

    미발견은 앱이 자료를 저장한 뒤에만 양호의 근거이다: 앱 파일에 항목이 없으면 확인필요, 항목이 USED_ENTRIES 보다 적고 로그인 흔적도 없으면 보조 근거.
    """
    fails, weak, personal, closed = scan.total("fail"), scan.total("review", "weak"), scan.total("review", "personal"), scan.total("review", "sealed")
    alike = scan.total("review", "known")                       # 등록하거나 통신에서 본 값의 해시, 흔해서 우연히 같을 수 있는 값
    blind = scan.total("review", "blind")
    other = scan.total("review") - weak - personal - alike - blind - closed          # 웹 캐시 속 일치, 키 저장소, 암호화된 개인키 등
    unread = scan.of(UNREAD)
    missing = len(unread) + len(listing.problems)
    judged = scan.of(JUDGED, ENCRYPTED)
    ev = [*ev, *[text for e in scan.entries for text in e.record.get("issued") or ()][:FILE_FINDINGS]]
    if fails:
        rest = aside_note(scan.total("review"), missing)
        return failed(f"{place}에 평문 민감정보 추정 {fails}건{rest} → 기기 접근(루팅·백업 추출) 시 자격증명·개인정보 직접 노출", ev, **data)
    denied = [e for e in unread if e.record.get("failed")]
    if denied and len(denied) == len([e for e in scan.entries if e.file.size]):
        return errored(f"파일 {len(denied)}개 모두 읽기 실패({denied[0].record['why']}) → 접근 방식({listing.how})의 exec-out 읽기 명령·권한 확인",
                       ev, **data)
    parts = [f"민감 추정 키 {weak}건, 값 패턴 미일치"] if weak else []
    parts += [f"암호문·해시로 보이는 민감 키 {closed}건"] if closed else []
    parts += [f"개인정보 추정 {personal}건"] if personal else []
    parts += [f"{ALIKE_NOTE} {alike}건"] if alike else []
    parts += [f"확인할 저장 항목 {other}건(웹 캐시 일치·키 저장소 등)"] if other else []
    parts += [f"{BLIND_NOTE} {blind}개"] if blind else []
    parts += [f"미판정 파일 {missing}개"] if missing else []
    if parts:
        todo = (["저장 값의 민감성·암호화 여부"] if weak or personal or alike or other else []) + (["암호화 여부와 키 보관 위치"] if closed else []) + (["임의 값의 용도"] if blind else []) + (["미판정 파일"] if missing else [])
        return review(f"{', '.join(parts)} → {'·'.join(todo)} 수동 확인", ev, **data)
    if not listing.files:
        return review("앱이 저장한 파일 없음 → 로그인 등 주요 기능 수행 후 재점검", ev, **data)
    sdk = [e for e in judged if not e.record.get("framework") and _SDK_FILES.search(e.file.name)]
    own = [e for e in judged if not e.record.get("framework") and e not in sdk]
    in_db = any(e.record["kind"] == "SQLite" and not sdk_database(e.file.name) for e in scan.of(SQLITE))       # 앱의 자료가 DB 에 있는 경우
    if not own:             # 앱이 저장한 파일을 하나도 판정하지 않았으면 양호의 근거도 없다
        kinds = [(len(scan.of(SQLITE)), "SQLite"), (len(scan.of(EXCLUDED)), "미디어·코드"), (len(scan.of(EMPTY)), "빈 파일"),
                 (len(judged) - len(sdk), "WebView·ART 구성 요소"), (len(sdk), "SDK 설정·기록")]
        listed = ", ".join(f"{desc} {n}개" for n, desc in kinds if n)
        if sdk and in_db:
            return supported(f"SDK 파일 {len(sdk)}개에 평문 민감정보 패턴 없음 → 앱이 직접 쓴 일반 파일은 없음({listed}), 앱 자료는 adb.sqlite_scan 결과로 확정", ev, **data)
        return review(f"판정할 데이터 파일 없음({listed}) → "
                      f"{'DB 는 adb.sqlite_scan 결과 확인, ' if scan.of(SQLITE) else ''}로그인 등 주요 기능 수행 후 재점검", ev, **data)
    stored, signed = sum(e.record.get("entries", 0) for e in own), scan.signed(own)
    data["entries"] = stored
    ev = [*ev, f"앱 파일 {len(own)}개에 저장된 항목 {stored}개, 로그인 흔적: {signed or '없음'}"]
    ev += [f"{LONE_NOTE}: {x['text']}" for x in scan.lone[:FILE_FINDINGS]]
    data["sealed"], note, more = sealed_values(judged)
    ev += more
    if not stored and not signed:
        if in_db:
            return supported(f"앱 파일 {len(own)}개에 저장된 항목 없음 → 앱 자료는 adb.sqlite_scan 결과로 확정", ev, **data)
        return review(f"앱 파일 {len(own)}개에 저장된 항목 없음 → 로그인·주요 기능 수행 후 재점검", ev, **data)
    if stored < USED_ENTRIES and not signed:
        return supported(f"앱 파일 {len(own)}개에 평문 민감정보 패턴 없음, 저장된 항목 {stored}개뿐이고 로그인 흔적 없음 → 로그인·주요 기능 수행 후 재점검하여 확정", ev, **data)
    return passed(clean.format(n=len(judged)) + note, ev, **data)


def sealed_values(entries: Iterable[Entry]) -> tuple[int, str, list[str]]:
    """인코딩을 풀어도 내용을 알 수 없는 값의 (개수, 요약에 덧붙이는 말, 증적)."""
    count = sum(e.record.get("sealed", 0) for e in entries)
    if not count:
        return 0, "", []
    return count, f", 해독 불가 인코딩 값 {count}개 별도", [f"인코딩을 풀어도 내용을 알 수 없는 값 {count}개(암호문·해시·식별자 추정): 이름이 민감하지 않아 판정에서 제외"]


def sdk_database(name: str) -> bool:
    """SDK 나 WebView 가 스스로 만든 DB 인지 (앱이 저장한 자료를 보았는지 정할 때 쓴다)."""
    return any(rx.search(name) for rx in (_LIBRARY_DBS, _BROWSER_DBS, _SDK_DBS))


def shorten(names: list[str], limit: int = SHOWN_NAMES) -> str:
    return ", ".join(names[:limit]) + (f" 외 {len(names) - limit}개" if len(names) > limit else "")


def _owner(path: str) -> tuple[str, str]:
    """WAL·저널 파일 경로 → (본문 DB 경로, 접미사). 해당하지 않으면 빈 문자열."""
    suffix = next((s for s in SIDE_SUFFIXES if path.endswith(s)), "")
    return (path[:-len(suffix)], suffix) if suffix else ("", "")


def is_side(suffix: str, head: bytes) -> bool:
    """이름이 `<DB>-wal` 등인 파일이 실제로 그 DB 의 기록인지. 이름만 같은 다른 DB·글이면 따로 판정한다. head: 파일의 앞부분."""
    if not head[:48].strip(b"\x00"):    # 비었거나 머리말을 0 으로 지운 기록
        return True
    if suffix == "-shm":
        return head[:4] == b"\x18\xe2\x2d\x00"         # wal-index 판 번호 3007000
    if head[:4] in WAL_MAGIC or head[:8] == JOURNAL_MAGIC or not head[:28].strip(b"\x00"):
        return True
    return not head.startswith(SQLITE_MAGIC) and decode_text(head[:PROBE_BYTES], True) is None       # 머리말이 손상된 기록


def is_db_place(path: str) -> bool:
    """이름이나 위치로 보아 DB 파일인지 (databases 디렉터리 또는 DB 확장자)."""
    low = path.lower()
    return "/databases/" in f"/{low}" and not low.endswith(SIDE_SUFFIXES) or low.endswith(DB_SUFFIXES)


def _priority(f: DeviceFile) -> tuple[int, str]:
    """읽기 순서: 앱이 직접 쓰는 저장소를 먼저, 캐시를 나중에."""
    path = f.path.removeprefix("./")
    order = ("shared_prefs/", "databases/", "files/", "no_backup/", "app_webview")
    rank = next((i for i, p in enumerate(order) if path.startswith(p)), len(order))
    return (rank + 10 if "cache/" in path.lower() else rank), path


# =============================================================================
# 외부 저장소
# =============================================================================

EXTERNAL_ROOTS = ("{root}/Android/data/{pkg}", "{root}/Android/media/{pkg}", "{root}/Android/obb/{pkg}", "{root}/{pkg}")
def mark_text(m: Any, name: str) -> str:
    """점검자의 표시(stores.parse.Marked)가 맞은 자리의 증적 한 줄."""
    return f"[{m.why}] {excerpt(m.value)} ({name}: {single_line(_clean(m.name))})"


PUBLIC_FOLDER_NOTE = ("공용 폴더(Download·Documents·Pictures): 목록만으로 앱이 만든 파일을 구분할 수 없어 점검 제외, "
                      "파일 내보내기 기능 수행 후 수동 확인")


def list_external(adb: Any, pkg: str, user: int, only: str = "") -> tuple[Listing | None, str, str]:
    """외부 저장소의 앱 디렉터리 전체 목록. shell 권한으로 막히면 su 로 /data/media 를 본다.

    only: 이 방식으로만 읽는다 (다시 만든 목록을 앞의 목록과 비교할 때. 방식마다 경로가 다르다).
    반환: (목록 또는 None, 읽기 방식 "shell"|"su"|"su0", 실패 문구).
    """
    root = external_dir(user)
    error = ""
    best: Listing | None = None
    media = f"/data/media/{int(user)}"
    for via, base, prefix in (("shell", root, ""), ("su", media, "su -c "), ("su0", media, "su 0 sh -c ")):
        if only not in ("", via):
            continue
        marker = new_marker()
        script = list_script([r.format(root=base, pkg=pkg) for r in EXTERNAL_ROOTS], marker=marker)

        def label(path: str, base: str = base) -> str:
            return shown_name(root + path[len(base):] if path.startswith(base) else path)

        try:
            out = adb.shell(prefix + shell_quote(script) if prefix else script, timeout=30)
        except AdbError as e:
            error = error or str(e)
            continue
        if f"{marker}-ROOT" not in out:
            error = error or (out.strip().splitlines() or ["응답 없음"])[0][:100]
            continue
        listing = parse_listing(out, label, marker)
        listing.how = via
        if not listing.problems:
            return listing, via, ""
        if best is None or len(listing.files) > len(best.files):
            best = listing
        error = error or listing.problems[0]
    return best, best.how if best else "shell", error
