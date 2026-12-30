"""명령줄 화면 그리기: status, vulns, vuln, store, manual, dump 의 자료를 줄 단위 글로 바꾼다.

- 여기서는 자료를 받아 줄을 만들기만 한다. 서버 요청, JSON 출력, 오류 처리는 cli.py 가 맡는다
- 값은 원문 그대로 보인다. 폭이 모자라면 줄을 바꾸고, 줄여 보일 때는 남은 글자 수와 전체를 보는 방법을 함께 적는다
- 앱이 정한 글자는 _safe 를 거쳐야 화면에 나간다. 제어 문자가 단말에 닿으면 화면을 지우거나 줄을 끼워 넣을 수 있다
- 본문은 터미널의 글자색을 그대로 쓴다. 나머지 색은 밝은 바탕과 어두운 바탕에서 모두 읽히는 밝기로 고름
- 항목은 결과와 수동 점검표로 나뉜다(findings.lane). 판정의 수는 결과만 세고 점검표의 수는 따로 적는다. 둘을 더하면 전체 항목 수이다
"""
from __future__ import annotations

import os
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from rich.cells import cell_len

from . import exposure
from .dump.store import CANCELLED
from .known import MARKED
from .models import SEVERITY_KO, STATUS_KO, single_line
from .report import escape_controls

Seg = tuple[str, str]                   # (글자, 꾸밈)
Data = dict[str, Any]

INK, MARK = "#17212E", "#FFE95C"
DIM, RED = "#737B85", "#E5343F"
# 색은 두 곳에만 쓴다: 취약(빨강), 그대로 노출된 값(노란 표시). 나머지는 굵기와 흐린 글자로 구분한다. 다른 명령의 표(cli.py)도 이 값을 쓴다
TONE = {"fail": RED, "review": "", "pass": DIM, "na": DIM, "pending": DIM, "running": "", "error": ""}
HI = f"{INK} on {MARK}"                 # 그대로 노출된 값
STATUSES = ("fail", "review", "pass", "na", "pending", "running", "error")

UNLIMITED = 1_000_000                   # 파일로 저장하거나 다른 명령에 넘길 때의 폭: 줄을 나누지 않는다
LABEL = 23                              # 이름표 자리
PROSE = 100                             # 설명 글의 최대 폭 (넓은 화면에서도 읽기 쉬운 길이)
COLUMN = 60                             # 줄을 나누지 않는 표에서 열을 맞추는 최대 폭
FIRST_COLUMN = 20                       # 여러 줄로 적는 표에서 첫 열(ID, 이름)을 다른 열보다 우대하는 폭
VALUE_LIMIT = 400                       # --full 없이 보이는 값의 글자 수
FIRST_ITEMS = 6                         # status 가 보이는 '먼저 고칠 취약점' 수
SAME_PLACE = 8                          # vuln 이 한 위치에서 보이는, 노출된 값이 없는 근거 수 (--full 은 전체)
SKIPPED_SHOWN = 10                      # dump 가 보이는 미수집 항목 수 (전체는 manifest.json)
FILES_SHOWN = 20                        # dump 가 보이는 저장 파일 수

AREAS = {"STORAGE": "저장소", "CRYPTO": "암호화", "AUTH": "로그인·권한", "NETWORK": "통신", "PLATFORM": "앱 연동", "CODE": "코드", "RESILIENCE": "앱 보호",
         "PRIVACY": "개인정보"}
STORE_GROUPS = {"android": {"app": "앱 내부", "external": "외부 저장소", "system": "시스템, 외부 SDK"},
                "ios": {"app": "앱 내부", "external": "공유, 클라우드", "system": "시스템, 외부 SDK"}}
SPOTS = {"blocked": "구조상 볼 수 없는 곳", "pending": "아직 자동으로 못 보는 곳"}
NO_SUSPICION = "의심 근거 없음, 직접 확인만 남음"
NO_MARKS = "자동 표시 없음, 직접 확인"            # 알아보지 못한 값은 안전한 값이 아니므로 '노출된 값 없음' 으로 적지 않는다
BY_HAND = "직접 확인"                      # NO_MARKS 를 목록의 좁은 열에 적을 때
NOT_PROOF = "표시가 없는 값도 안전하다는 뜻은 아님. 값 전체를 보고 민감한 값에 직접 표시"
UNSURE = "도구가 판단할 수 없어 사람이 확인하는 항목이며 확인하기 전에는 양호로 보면 안 됨"
LEADS = "자동으로 찾은 단서"                 # 수동 점검표의 항목에서 나온 의심 근거 (findings.leads)
VALUE_HEADS = ("값", "value")             # 이름과 값으로 된 표에서 값의 열. 이 열의 값은 그 행의 이름으로 부른다 (stores.parse.value_name)
NAMES = ("이름", "계정", "별칭", "항목", "name")                          # 이 열이 처음인 표는 행이 값의 이름을 가진다
FILE_STATE = {"locked": "암호화되어 열지 못함", "unread": "읽지 못함", "binary": "글자가 아닌 파일", "empty": "빈 파일"}
STANDARDS = (("masvs", "MASVS", "모바일 앱 보안 기준"), ("maswe", "MASWE", "모바일 약점 목록"), ("mastg", "MASTG", "시험 방법"), ("cwe", "CWE", "공통 약점 번호"))
FOUND_BY = {        # 점검 이름 → 쉬운 말. 없는 이름은 점(.) 앞부분으로 찾는다
    "source.grep": "소스 코드 검색", "source.obfuscation": "난독화 확인", "source.sdk_inventory": "외부 SDK 목록 확인", "secrets.scan": "비밀 값 검색",
    "sca.osv": "공개 취약점 조회", "manifest": "앱 설정 파일 분석", "apk.native_libs": "네이티브 라이브러리 확인", "apk.signing_cert": "앱 서명 확인",
    "net.tls_scan": "서버 통신 설정 확인", "flow": "통신 기록", "hook.observe": "실행 중 함수 감시", "hook.probe": "후킹 탐지 반응 확인",
    "adb.prefs_plaintext": "기기 저장 파일 읽기", "adb.sqlite_scan": "기기 DB 읽기", "adb.logcat_sensitive": "기기 로그 읽기", "adb.file_permissions": "기기 파일 권한 읽기",
    "adb.clipboard": "클립보드 상태 읽기", "adb.flag_secure": "화면 보호 설정 읽기", "adb.screenshot": "화면 캡처", "adb.proxy_settings": "기기 프록시 설정 읽기",
    "adb.allow_backup": "설치된 앱 설정 읽기", "adb.debuggable": "설치된 앱 설정 읽기", "adb.webview_debug": "웹 화면 디버그 확인", "adb.root_detection": "루팅 탐지 반응 확인",
    "adb.emulator_detection": "가상 휴대폰 탐지 반응 확인", "adb.frida_detection": "후킹 탐지 반응 확인", "adb.device_info": "기기 정보 읽기",
    "ios.plist_ats": "앱 설정 파일 분석", "ios.plist_url_schemes": "앱 설정 파일 분석", "ios.privacy_manifest": "개인정보 선언 파일 분석", "ios.entitlements": "앱 권한 설정 확인",
    "ios.binary_protections": "실행 파일 보호 설정 확인", "ios.binary_strings": "실행 파일 문자열 검색", "ios.bundle_inventory": "앱 구성 파일 확인",
    "ios.jailbreak_detection": "탈옥 탐지 반응 확인", "ios.device_info": "기기 정보 읽기", "ios.screenshot": "화면 캡처", "ios.syslog_sensitive": "기기 로그 읽기",
    "ios.storage_scan": "기기 저장 파일과 키체인 읽기",
}
DUMPS = {           # 종류: (묶음, 한 줄 설명). iOS 의 앱 파일은 Frida 로 읽는다
    "files": "이 앱이 기기에 저장한 파일 전부", "memory": "비밀번호, 토큰, 키 찾기와 저장", "dex": "메모리에 올라온 실행 코드", "module": "앱이 불러온 네이티브 모듈",
    "keychain": "키체인 항목과 접근 가능 시점"}
DUMP_GROUPS = (("전체 덤프", "기기에 저장된 파일을 복사"), ("프리다 덤프", "실행 중인 앱의 메모리에서 꺼냄, Frida 필요"))
SHELL = re.compile(r"(?:adb|cd|xraygun|frida\S*|objection|sqlcipher|sqlite3|unzip|strings|su|python3?|apksigner|ssh|scp|idevice\S*|iproxy|curl|jadx|apktool|exiftool|pdftotext|file|grep|find"
                   r"|protoc|brotli|zstd|java|tar|pip|npm|keytool|openssl|bmgr|log|plutil|npx|pymobiledevice3|mvt-ios|xcrun|docker|mkdir|scrcpy|rabin2)\b")
NUMBERS = ("INT", "REAL", "NUM", "DEC", "DOUB", "FLOA")


# ---------------------------------------------------------------------------- 글자 폭과 줄바꿈

def _safe(text: Any, lines: bool = False) -> str:
    """앱이 정한 글자 → 단말에 써도 되는 글자. lines 면 줄바꿈을 남기고, 아니면 \\n 으로 적어 한 줄로 만든다."""
    return (escape_controls(str(text)) if lines else single_line(text)).replace("\t", "    ")


def _end(text: str, at: int, end: int, width: int) -> int:
    """at 부터 폭 width 안에 들어가는 끝 자리. 한 글자는 항상 넣는다."""
    used = 0
    for i in range(at, end):
        used += 1 if text[i] < "\u0300" else cell_len(text[i])
        if used > width:
            return max(i, at + 1)
    return end


def _slices(text: str, width: int) -> list[tuple[int, int]]:
    """줄을 나눌 자리 (시작, 끝). 낱말 사이에서 나누고, 한 줄보다 긴 토큰과 경로는 구분 기호 뒤에서 나눈다. 빠지는 글자는 나눈 자리의 빈칸뿐이다."""
    out: list[tuple[int, int]] = []
    start = 0
    for para in text.split("\n"):
        at, end = start, start + len(para)
        while (cut := _end(text, at, end, width)) < end:
            space = text.rfind(" ", at, cut)
            if text[cut] == " ":
                stop, after = cut, cut + 1
            elif space > at and text[at:space].strip():
                word = (text.find(" ", cut, end) + 1 or end + 1) - 1
                if cut - space > 12 and _end(text, space + 1, word, width) < word:      # 한 줄보다 긴 낱말은 남은 자리부터 채운다
                    stop = after = cut
                else:
                    stop, after = space, space + 1
            else:
                mark = max(text.rfind(c, at, cut) for c in "/.,;&|_") + 1
                stop = after = mark if mark - at > (cut - at) * 0.6 else cut
            out.append((at, stop))
            at = after
        out.append((at, end))
        start = end + 1
    return out


def _flow(segs: Sequence[Seg], width: int) -> list[list[Seg]]:
    """색이 섞인 글의 줄바꿈."""
    out = []
    for start, end in _slices("".join(t for t, _ in segs), width):
        line, at = [], 0
        for text, style in segs:
            low, high = max(start, at), min(end, at + len(text))
            if low < high:
                line.append((text[low - at:high - at], style))
            at += len(text)
        out.append(line)
    return out


def _size(segs: Iterable[Seg]) -> int:
    return sum(cell_len(t) for t, _ in segs)


def _pad(text: str, width: int, right: bool = False) -> str:
    gap = " " * (width - cell_len(text))
    return gap + text if right else text + gap


def _seg(x: str | Seg) -> Seg:
    return (x, "") if isinstance(x, str) else x


def _many(x: Any) -> list[str]:
    return [str(t) for t in x if str(t).strip()] if isinstance(x, (list, tuple)) else [str(x)] if x else []


def clock(stamp: str | None, now: datetime | None = None) -> str:
    """저장 시각을 짧게: 오늘이면 시각만, 올해면 월일과 시각, 그보다 오래되면 날짜만."""
    try:
        at = datetime.fromisoformat(str(stamp))
    except ValueError:
        return ""
    now = now or datetime.now(at.tzinfo)
    return f"{at:%H:%M:%S}" if at.date() == now.date() else f"{at:%m-%d %H:%M}" if at.year == now.year else f"{at:%Y-%m-%d}"


def amount(size: int) -> str:
    """파일 크기."""
    value = float(size)
    for unit in ("bytes", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:,.0f} {unit}" if unit == "bytes" or value >= 10 else f"{value:.1f} {unit}"
        value /= 1024
    raise AssertionError


# ---------------------------------------------------------------------------- 화면 한 벌

class Page:
    """출력할 줄 모음. width 가 None 이면 줄을 나누지 않고, plain 이면 색 대신 글자로 구분한다. full 은 값을 줄이지 않는다(--full).

    suffix 는 '다음' 명령의 뒤에 붙일 옵션이다 {첫 낱말: 옵션}. 기본 주소가 아닌 서버를 볼 때 안내한 명령을 그대로 복사해 쓰게 한다."""

    def __init__(self, width: int | None = None, *, plain: bool = False, full: bool = False, suffix: dict[str, str] | None = None) -> None:
        self.wide = width is None
        self.width = UNLIMITED if width is None else max(40, width)
        self.plain, self.full, self.suffix = plain, full, suffix or {}
        self.lines: list[list[Seg]] = []
        self.marked = False                         # 색 없는 출력에서 노출 표시(!)를 썼는지

    @property
    def text(self) -> str:
        return "\n".join("".join(t for t, _ in line).rstrip() for line in self.lines)

    def line(self, *segs: str | Seg) -> None:
        self.lines.append([_seg(x) for x in segs])

    def gap(self) -> None:
        """빈 줄 하나. 이미 비어 있으면 넣지 않는다."""
        if self.lines and any(t.strip() for t, _ in self.lines[-1]):
            self.line()

    def row(self, lead: Sequence[str | Seg], *segs: str | Seg, cap: int = UNLIMITED) -> None:
        """앞부분 뒤에 글을 놓고, 넘치면 같은 자리에서 이어 쓴다. cap 은 글의 최대 폭. 앞부분이 한 줄을 거의 다 쓰면 글과 함께 줄을 바꾼다."""
        head = [_seg(x) for x in lead]
        at = _size(head)
        if at > self.width - 12:
            head, segs, at = [], (*head, *segs), 0
        for n, part in enumerate(_flow([_seg(x) for x in segs], self.width if self.wide else min(cap, max(12, self.width - at)))):
            self.line(*(head if not n else [(" " * at, "")]), *part)

    def chip(self, status: str) -> Seg:
        name = STATUS_KO.get(status, status)
        return name, f"bold {TONE.get(status, '')}".strip()

    def value(self, text: Any, spans: Iterable[Sequence[int]] = ()) -> list[Seg]:
        """앱의 값. 노출된 부분은 형광으로, 색이 없으면 값 앞에 ! 를 붙인다."""
        text = str(text)
        shown = text if self.full else text[:VALUE_LIMIT]
        left = len(text) - len(shown)
        spans = [(int(a), int(b)) for a, b in spans if b > a]
        out: list[Seg] = []
        at = 0
        for a, b in spans:
            a, b = max(a, at), min(b, len(shown))
            if a < b:
                out += [(shown[at:a], ""), (shown[a:b], "" if self.plain else HI)]
                at = b
        out = [(_safe(t, not self.wide), style) for t, style in [*out, (shown[at:], "")] if t]
        if spans and self.plain:
            self.marked = True
            out.insert(0, ("! ", "bold"))
        if left > 0:
            beyond = any(b > len(shown) for _, b in spans)
            out.append((f" … 나머지 {left:,}자{'에도 노출된 값' if beyond else ''}, 전체는 --full", DIM))
        return out

    def head(self, title: str, note: str = "") -> None:
        self.gap()
        self.row([(title, "bold"), "  " if note else ""], (note, DIM))

    def para(self, label: str, text: Any, *, number: bool = False, tone: str = "", style: str = "") -> None:
        """이름표와 글. 여러 개면 줄마다 하나씩, number 면 번호를 붙인다."""
        items = _many(text)
        for n, t in enumerate(items, 1):
            self.row([(_pad(label if n == 1 else "", LABEL), f"bold {tone}".strip()), (f"{n}  " if number and len(items) > 1 else "", DIM)],
                     (_safe(t, not self.wide), style), cap=PROSE)
        if items:
            self.line()

    def next(self, *commands: tuple[str, str]) -> None:
        """마지막 안내: 이어서 쓸 명령."""
        self.gap()
        if self.marked:
            self.line(("! 표시  취약이나 확인할 근거가 된 원문", DIM))
            self.line()
        cmds = [(f"xraygun {c}{self.suffix.get(c.split()[0], '')}", t) for c, t in commands]
        width = max(cell_len(c) for c, _ in cmds) + 3
        beside = self.width >= 6 + width + max(cell_len(t) for _, t in cmds)
        for n, (command, text) in enumerate(cmds):
            self.line(("다음  " if not n else "      ", DIM), (_pad(command, width) if beside else command, "bold"), (text if beside else "", DIM))
            if not beside:                              # 명령을 복사할 수 있게 명령만 한 줄에 둔다
                self.row(["        "], (text, DIM))

    def grid(self, cols: Sequence[tuple[str, str]], rows: Sequence[Sequence[list[Seg]]], *, numbers: Sequence[int] | None = None, fresh: Iterable[int] = (),
             right: Iterable[int] = ()) -> None:
        """표. 폭이 모자라면 가장 넓은 열부터 줄이고 칸 안에서 줄을 바꾼다. 열이 너무 많으면 행마다 이름과 값을 한 줄씩 적는다.

        numbers 는 행 번호, fresh 는 앞에 + 를 붙일 행 번호, right 는 숫자처럼 오른쪽으로 맞출 열이다."""
        names = [(_safe(name), _safe(kind).lower()) for name, kind in cols]
        fresh, right = set(fresh), set(right) | {k for k, (_, kind) in enumerate(names) if kind.upper().startswith(NUMBERS)}
        digits = max((len(str(n)) for n in numbers or ()), default=0)
        lead = max(6, digits + 4) if numbers is not None else 2
        width = [min(self.width, max([cell_len(name), cell_len(kind), *(max(map(_size, self._broken(r[k]))) for r in rows)])) for k, (name, kind) in enumerate(names)]
        floor = [max(min(w, 9), min(cell_len(name), 24)) for w, (name, _) in zip(width, names)]
        room = self.width - lead - 2 * (len(width) - 1)
        if self.wide:
            width = [min(w, COLUMN) for w in width]
        elif sum(floor) > room:
            return self._cards(names, rows, numbers, fresh)
        while not self.wide and sum(width) > room:
            k = max((k for k in range(len(width)) if width[k] > floor[k]), key=lambda k: width[k])
            width[k] -= 1

        def put(front: list[Seg], cells: Sequence[list[Seg]]) -> None:
            line = front
            for k, cell in enumerate(cells):
                space = (" " * (width[k] - _size(cell)), "")
                line = [*line, ("  " if k else "", ""), *([space, *cell] if k in right else [*cell, space])]
            self.line(*line)
        title = [_flow([(name, "bold")], width[k]) for k, (name, _) in enumerate(names)]
        for y in range(max(map(len, title))):
            put([(" " * lead, "")], [t[y] if y < len(t) else [] for t in title])
        if any(kind for _, kind in names):
            put([(" " * lead, "")], [_flow([(kind, DIM)], width[k])[0] for k, (_, kind) in enumerate(names)])
        self.line(("  " + "─" * (lead - 2) + "──".join("─" * w for w in width), DIM))
        for n, r in enumerate(rows):
            parts = [_flow(cell, UNLIMITED if self.wide else width[k]) for k, cell in enumerate(r)]
            for y in range(max(map(len, parts))):
                put(self._number(numbers, n, fresh, lead) if not y else [(" " * lead, "")], [p[y] if y < len(p) else [] for p in parts])

    def stacked(self, title: str, cols: Sequence[tuple[str, int, bool]], rows: Sequence[Sequence[list[Seg]]]) -> None:
        """한 줄에 담기지 않는 표. 짧은 열은 표로 맞추고, 긴 열은 행 아래에 이름과 함께 적는다. 값이 없는 칸은 아래에 적지 않는다.

        cols 는 (이름, 내용의 폭, 긴 글인지). 긴 글인 열부터 아래로 내리고, 첫 열은 다른 열보다 훨씬 길 때만 행의 제목으로 올린다."""
        width = [max([w, *(cell_len(word) for word in name.split())]) for name, w, _ in cols]
        kept = list(range(len(cols)))

        def room() -> int:
            return self.width - (1 if 0 in kept else 3) - 2 * (len(kept) - 1)
        while len(kept) > 1 and sum(width[k] for k in kept) > room():
            kept.remove(max(kept, key=lambda k: (cols[k][2] and k > 0, width[k] - (0 if k else FIRST_COLUMN))))
        width[kept[0]] = min(width[kept[0]], room())        # 하나만 남은 열도 화면보다 길면 칸 안에서 줄을 바꾼다
        above, lead = 0 not in kept, " " if 0 in kept else "   "
        if title:
            self.row([], (title, "bold"))
        self.line()
        if above:
            self.line(" ", (cols[0][0], "bold"))
        heads = [_flow([(cols[k][0], "bold")], width[k]) for k in kept]
        self._aligned(lead, heads, [width[k] for k in kept])
        self.line(" " + "━" * min(self.width - 2, sum(width[k] for k in kept) + 2 * (len(kept) - 1) + len(lead) - 1))
        for r in rows:
            if above:
                self.row([" "], *r[0])
            self._aligned(lead, [_flow(r[k], width[k]) for k in kept], [width[k] for k in kept])
            self._below([(cols[k][0], cell) for k, cell in enumerate(r) if k and k not in kept and "".join(t for t, _ in cell).strip() not in ("", "-")])

    def _aligned(self, lead: str, cells: Sequence[Sequence[list[Seg]]], width: Sequence[int]) -> None:
        for y in range(max(map(len, cells))):
            line: list[Seg] = [(lead, "")]
            for k, (cell, w) in enumerate(zip(cells, width)):
                part = cell[y] if y < len(cell) else []
                line += [*part, (" " * (w - _size(part) + 2 if k < len(cells) - 1 else 0), "")]          # 마지막 열 뒤의 빈칸은 단말의 폭을 넘길 수 있다
            self.line(*line)

    def _below(self, cells: Sequence[tuple[str, list[Seg]]]) -> None:
        if cells:
            self.pairs(["   "], cells)

    def pairs(self, lead: Sequence[str | Seg], cells: Sequence[tuple[str, list[Seg]]]) -> None:
        """앞부분 뒤에 이름과 값을 한 줄에 들어가는 만큼 이어 적는다. 한 줄보다 긴 값은 따로 적고 줄을 바꾼다. 이름이 비면 값만 적는다."""
        head = [_seg(x) for x in lead]
        at = _size(head)
        line: list[Seg] = []
        for name, cell in cells:
            part = [*([(f"{name} ", DIM)] if name else []), *cell]
            long = _size(part) > self.width - at or any("\n" in t for t, _ in cell)
            if line and (long or _size(line) + 3 + _size(part) > self.width - at):
                self.line(*head, *line)
                head, line = [(" " * at, "")], []
            if long:
                self.row([*head, *part[:len(part) - len(cell)]], *cell)
                head = [(" " * at, "")]
            else:
                line += [("   ", ""), *part] if line else part
        if line or not cells:
            self.line(*head, *line)

    @staticmethod
    def _broken(cell: list[Seg]) -> list[list[Seg]]:
        return _flow(cell, UNLIMITED)

    @staticmethod
    def _number(numbers: Sequence[int] | None, n: int, fresh: set[int], lead: int) -> list[Seg]:
        if numbers is None:
            return [(" " * lead, "")]
        return [(" +" if numbers[n] in fresh else "  ", "bold"), (f"{numbers[n]:>{lead - 4}}  ", DIM)]

    def _cards(self, names: Sequence[tuple[str, str]], rows: Sequence[Sequence[list[Seg]]], numbers: Sequence[int] | None, fresh: set[int]) -> None:
        wide = min(max(cell_len(name) for name, _ in names), self.width // 3) + 2
        lead = max((len(str(n)) for n in numbers or ()), default=0) + 4 if numbers is not None else 2
        for n, r in enumerate(rows):
            for k, cell in enumerate(r):
                title = _flow([(names[k][0], DIM)], wide - 2)
                front = self._number(numbers, n, fresh, lead) if not k else [(" " * lead, "")]
                if len(title) > 1:                      # 이름이 길면 이름을 먼저 적고 값은 다음 줄에
                    self.row(front, (names[k][0], DIM))
                    front, title = [(" " * lead, "")], [[]]
                self.row([*front, *title[0], " " * (wide - _size(title[0]))], *(cell or [("", "")]))


# ---------------------------------------------------------------------------- 머리말과 순서

def banner(page: Page, snap: Data) -> None:
    """앱과 버전, 기기, 마지막 점검 시각."""
    target, env = snap.get("target") or {}, snap.get("environment") or {}
    props, ios = env.get("props") or {}, env.get("device") or {}
    if isinstance(ios, dict) and ios.get("ProductType"):
        device = ", ".join(t for t in (ios.get("DeviceName") or ios["ProductType"], ios.get("ProductVersion") and f"iOS {ios['ProductVersion']}") if t)
    else:
        device = ", ".join(t for t in (props.get("ro.product.model"), props.get("ro.build.version.release") and f"Android {props['ro.build.version.release']}") if t)
    link = (snap.get("summary") or {}).get("device") or {}
    device = device or _safe(link.get("detail") or snap.get("backend") or "")
    if link and not link.get("connected"):
        device = f"{device}, 연결 안 됨" if device else "기기 연결 안 됨"
    done = max((str(s["evaluated_at"]) for i in snap.get("items") or () if (s := i.get("state") or {}).get("evaluated_at")), default="")
    when = f"{done[:16].replace('T', ' ')} 점검" if done else "점검 전"
    line = [("x-raygun", DIM), "  ", (_safe(f"{target.get('package') or '앱 미지정'} {_version(snap)}".strip()), "bold"),
            ("   " + _safe(device), DIM)]
    if _size(map(_seg, line)) + 3 + cell_len(when) <= page.width:
        page.line(*line, "   ", (when, DIM))
    else:
        page.row(line[:2], *line[2:])
        page.row([], (when, DIM))


def _version(snap: Data) -> str:
    """점검한 앱의 버전: 입력 파일, 기기에 설치된 앱, 점검 결과에 적힌 버전 순."""
    app = (snap.get("environment") or {}).get("app") or {}
    if found := (snap.get("artifact") or {}).get("version") or app.get("CFBundleShortVersionString"):
        return str(found)
    builds = (((r.get("basis") or {}).get("build") or {}).get("version") for i in snap.get("items") or () for r in ((i.get("state") or {}).get("results") or {}).values())
    return next((str(b).split()[0] for b in builds if b), "")


def status_of(item: Data) -> str:
    """판정. 다시 점검하는 동안에도 직전 판정을 유지하므로 첫 점검 중인 항목만 running 이다."""
    return str((item.get("state") or {}).get("status") or "pending")


def unsuspected(item: Data) -> bool:
    """의심 근거 없이 직접 확인만 남은 항목."""
    return status_of(item) == "review" and not item.get("suspect")


def listed(item: Data) -> bool:
    """수동 점검표에 있는 항목. 취약이나 오류가 되면 서버가 결과로 옮긴다."""
    return item.get("lane") == "manual"


def leads(item: Data) -> int:
    """도구가 찾은 의심 근거의 수."""
    return item.get("finding_count") or 0


def checked(item: Data) -> bool:
    """수동 점검표에서 확인을 마친 항목."""
    return status_of(item) in ("pass", "na")


def ordered(items: Iterable[Data]) -> list[Data]:
    """먼저 볼 순서: 심각도, 노출된 값, 공격 난이도. 의심 근거가 없는 항목은 맨 뒤."""
    return sorted(items, key=lambda i: (unsuspected(i), i.get("order") or [9]))


def headline(item: Data) -> str:
    return _safe(item.get("headline") or item.get("title") or item.get("id"))


def area(group: Data) -> str:
    """분류의 짧은 이름. 점검표를 바꿔 모르는 분류이면 그 제목."""
    return AREAS.get(str(group.get("id")), "") or _safe(re.sub(r"\s*\(.*\)$", "", str(group.get("title") or group.get("id"))))


def found_by(check: str) -> str:
    return FOUND_BY.get(check) or FOUND_BY.get(check.split(".")[0]) or _safe(check)


def severity(item: Data) -> str:
    return SEVERITY_KO.get(str(item.get("severity")), str(item.get("severity") or "-"))


# ---------------------------------------------------------------------------- status

def status(page: Page, snap: Data, stores: Data | None) -> None:
    """점검 요약: 저장소, 분류별 판정, 수동 점검표, 먼저 고칠 취약점. 값 자체는 싣지 않는다."""
    every = snap.get("items") or []
    items = [i for i in every if not listed(i)]
    kinds = Counter(map(status_of, items))
    fail, review = ([i for i in ordered(items) if status_of(i) == k] for k in ("fail", "review"))
    high, weak = sum(i.get("severity") == "high" for i in fail), sum(map(unsuspected, review))
    banner(page, snap)
    if stores:
        _stored(page, stores)
    page.gap()
    page.row([("취약 ", "bold"), (f"{len(fail)}건", f"bold {TONE['fail'] if fail else ''}".strip())], (f", 이 중 심각도 상 {high}건" if fail else "", "bold"))
    rest = "".join(f", {text} {kinds[k]}개" for k, text in (("pending", "미점검"), ("running", "점검 중"), ("error", "점검 오류")) if kinds[k])
    page.row([], (f"{'수동 점검표를 뺀 ' if len(items) < len(every) else ''}{len(items)}개 항목 중 {len(items) - kinds['na']}개 적용. "
                  f"의심 근거가 있어 확인할 항목 {len(review) - weak}개, 직접 확인만 남은 항목 {weak}개{rest}", DIM))
    page.line()
    _matrix(page, (snap.get("checklist") or {}).get("groups") or [], items)
    _checklist(page, every)
    if fail:
        page.head("먼저 고칠 취약점", (f"{len(fail)}건 중 {FIRST_ITEMS}건, " if len(fail) > FIRST_ITEMS else "") + "심각도, 노출된 값, 공격 난이도 순")
        wide = max(cell_len(str(i["id"])) for i in fail[:FIRST_ITEMS]) + 2
        for i in fail[:FIRST_ITEMS]:
            page.row([(_pad(str(i["id"]), wide), f"bold {TONE['fail']}")], (headline(i), "bold"))
            if i.get("risk"):
                page.row([" " * wide], (_safe(i["risk"]), DIM))
    first = next(iter([*fail, *review]), None)
    page.next(*([("store --all", "저장된 값 전체, 자동 표시가 놓친 값 찾기")] if stores else []),
              *([(f"vuln {first['id']}", "무슨 취약점인지, 왜 취약한지")] if first else []),
              *([("vulns", "취약 항목 전체")] if len(fail) > FIRST_ITEMS else []),
              *([("manual", "수동 점검표, 도구가 읽지 못하는 저장소")] if stores else []),
              *([] if first else [("run --all", "자동 점검 실행")]))


def _checklist(page: Page, items: Sequence[Data], note: str = "") -> None:
    """수동 점검표의 수. 결과의 표에 없는 항목이 어디에 있는지 알린다."""
    part = [i for i in items if listed(i)]
    if part:
        page.gap()
        left = [i for i in part if not checked(i)]
        count, command, found = f"수동 점검표 {len(part)}개 중 {len(left)}개 남음", "→ xraygun manual", sum(leads(i) > 0 for i in left)
        note = (note or "도구가 판단할 수 없어 직접 확인할 항목") + (f", 단서 있음 {found}개" if found else "")
        if page.wide or cell_len(f"{count}  {note} {command}") <= page.width:
            page.line((count, "bold"), (f"  {note} {command}", DIM))
        else:                                               # 명령이 두 줄로 나뉘지 않게 한다
            page.line((count, "bold"), (f"  {command}", DIM))
            page.row(["  "], (note, DIM))


def _matrix(page: Page, groups: Sequence[Data], items: Sequence[Data]) -> None:
    """분류별 판정 수와 취약 항목의 번호. 다른 명령에 넘길 때(색 없음)는 판정마다 번호를 나누어 적는다."""
    parts = [(area(g), [i for i in items if i.get("group") == g.get("id")]) for g in groups]
    parts = [(name, part) for name, part in parts if part]
    if not parts:
        return page.row([], ("점검 항목 없음", DIM))
    number = lambda i: str(i["id"]).rpartition("-")[2]
    wide = max(cell_len(name) for name, _ in parts) + 2
    if page.plain:
        for name, part in parts:
            for n, k in enumerate(k for k in STATUSES if any(status_of(i) == k for i in part)):
                ids = [number(i) for i in part if status_of(i) == k]
                page.row([(_pad("" if n else name, wide), "bold"), _pad(STATUS_KO[k], 10), f"{len(ids):>2}  "], " ".join(ids))
        return
    every = [i for _, part in parts for i in part]
    have = Counter(map(status_of, every))
    shown = [k for k in STATUSES if have[k] or k in ("fail", "review", "pass", "na")]
    space = 4 if wide + sum(cell_len(STATUS_KO[k]) + 4 for k in shown) + 8 <= page.width else 2       # 좁은 화면에서는 열 사이를 먼저 좁힌다
    room = lambda k: cell_len(STATUS_KO[k]) + space
    size = lambda: wide + sum(map(room, shown)) + 4 + space
    for k in ("na", "pending", "pass"):                 # 그래도 넘치면 덜 급한 열부터 빼고 표 아래에 수를 적는다
        if size() > page.width and k in shown:
            shown.remove(k)
    cut = [k for k in STATUSES if have[k] and k not in shown]
    beside = page.width - size() - 4 >= 24
    page.line((" " * wide + "".join(_pad(STATUS_KO[k], room(k), True) for k in shown) + _pad("전체", 4 + space, True) + ("    취약 항목 번호" if beside else ""), DIM))
    for name, part in [*parts, ("전체", every)]:
        kinds, last = Counter(map(status_of, part)), part is every
        line = [(_pad(name, wide), "bold"), *((f"{kinds[k]:>{room(k)}}", f"bold {TONE['fail']}" if k == "fail" and kinds[k] else "" if kinds[k] else DIM) for k in shown), (f"{len(part):>{4 + space}}", "bold" if last else "")]
        ids = [] if last else [x for i in part if status_of(i) == "fail" for x in ((number(i), "bold" if i.get("severity") == "high" else ""), (" ", ""))]
        if beside and ids:
            page.row([*line, "    "], *ids)
        else:
            page.line(*line)
            if ids:
                page.row([(_pad("  취약", wide), DIM)], *ids)
    if cut:
        page.row([], (f"표에서 뺀 판정: {', '.join(f'{STATUS_KO[k]} {have[k]}개' for k in cut)}", DIM))
    if have["fail"]:
        page.line(("굵은 번호는 심각도 상", DIM))


def _stored(page: Page, data: Data) -> None:
    """저장소마다 저장된 행과 표시된 값의 수. 쌓이기만 하는 로그는 맨 뒤에 둔다."""
    stores = sorted(data.get("stores") or [], key=lambda s: s["kind"] == "log")
    part = [s for s in stores if s["files"]]
    page.head("저장된 값", f"{sum(s['rows'] for s in stores):,}행, 표시된 값 {data['exposed']:,}개" if data.get("read_at") else "")
    for text, tone in store_state(data):
        page.row([], (text, tone))
    if not data.get("read_at") and not part:
        return
    wide = max([18, *(cell_len(_safe(s["name"])) for s in stores)]) + 2
    if part:
        page.line((" " * (wide + 2) + "저장된 행  표시된 값", DIM))
    for s in part:
        lead = [_pad(_safe(s["name"]), wide), f"{s['rows']:>11,}"]
        if s["exposed"]:
            part_only = [s["reason"]] if s["reason"] and not unread(s) else []                      # 로그는 최근 것만 읽음
            page.row([*lead, (f"{s['exposed']:>11,}  ", "bold")], (", ".join(map(_safe, [*s["labels"], *part_only])), DIM))
        else:
            page.row([*lead, "  "], (NO_MARKS, DIM))
    if empty := ", ".join(_safe(s["name"]) for s in stores if not s["files"] and not unread(s)):
        page.row([_pad("저장된 것 없음", wide + 2)], (empty, DIM))
    mark = (_pad("[수동]", wide + 2), "bold")
    if shut := ", ".join(_safe(s["name"]) for s in stores if unread(s)):
        page.row([mark], f"{shut} (도구가 읽지 못한 것 있음)")
    if manual := data.get("manual"):
        page.row([mark], ", ".join(f"{title} {_spots(manual, group)}" for group, title in SPOTS.items()))
    if part:
        page.row([], (NOT_PROOF, DIM))


def store_state(data: Data) -> list[tuple[str, str]]:
    """저장소 읽기 상태를 알리는 문구와 색. 다 읽었고 문제가 없으면 비어 있다."""
    state, done = data.get("state"), data.get("progress") or {}
    out = []
    if state == "idle":
        out.append(("아직 읽지 않음 → xraygun store 로 읽기 시작", DIM))
    elif state == "reading":
        out.append(("읽는 중" + (f", 파일 {done['done']}/{done['total']}" if done.get("total") else ""), ""))
    if data.get("error"):
        out.append((_safe(data["error"]), TONE["review"]))
    return out + [(_safe(p), TONE["review"]) for p in data.get("problems") or ()]


def unread(store: Data) -> bool:
    """도구가 읽지 못한 것이 있는 저장소. 최근 것만 읽는 로그의 안내는 읽지 못한 것이 아니다."""
    return bool(store.get("reason")) and not (store["kind"] == "log" and store["rows"]) or any(f["state"] in ("locked", "unread") for f in store["files"])


def _spots(manual: Iterable[Data], group: str) -> int:
    """직접 확인할 곳의 수. 이 기기에 해당 없는 곳은 세지 않는다."""
    return sum(m["group"] == group and m.get("applies") is not False for m in manual)


# ---------------------------------------------------------------------------- vulns

def vulns(page: Page, snap: Data, items: Sequence[Data], wanted: str) -> None:
    """판정별 결과 항목과 항목마다 대표 값 하나. 수동 점검표의 항목은 싣지 않고 어디에 있는지 적는다."""
    every, items = wanted == "all", [i for i in items if not listed(i)]
    elsewhere = "이 목록에 없는 항목, 도구가 판단할 수 없어 직접 확인"
    banner(page, snap)
    page.line()
    page.line(*([("전체", "bold")] if every else [page.chip(wanted)]), (f" {len(items)}건", "bold"))
    if not items:
        page.line()
        page.row([], (f"{'' if every else STATUS_KO[wanted] + ' '}항목 없음", DIM))
        _checklist(page, snap.get("items") or [], elsewhere)
        return page.next(("status", "점검 결과 요약"), ("vulns all", "모든 항목"))
    wide = max(cell_len(headline(i)) for i in items) + 3
    front = max(cell_len(str(i["id"])) for i in items) + 2
    level = lambda i: NO_SUSPICION if unsuspected(i) else f"심각도 {severity(i)}"
    for name in dict.fromkeys(map(level, items)):
        part = [i for i in items if level(i) == name]
        page.head(name, f"{len(part)}건")
        for i in part:
            tone = TONE.get(status_of(i), "")
            lead = [(_pad(str(i["id"]), front), tone), *([(_pad(STATUS_KO.get(status_of(i), ""), 10), tone)] if every else [])]
            value = _top(page, i.get("top"))
            if not value or _size(map(_seg, lead)) + wide + _size(value) <= page.width:
                page.row(lead, _pad(headline(i), wide) if value else headline(i), *value)
            else:
                page.row(lead, headline(i))
                page.row([" " * _size(map(_seg, lead))], *value)
    _checklist(page, snap.get("items") or [], elsewhere)
    page.next((f"vuln {items[0]['id']}", "무슨 취약점인지, 왜 취약한지"), ("status", "점검 결과 요약"))


def _top(page: Page, top: Data | None) -> list[Seg]:
    """항목의 대표 값. 노출된 값이 아니면 이름도 적는다."""
    if not top:
        return []
    value = page.value(top["value"], top.get("spans") or ([(0, len(top["value"]))] if top["exposed"] else ()))
    return value if top["exposed"] or not top["name"] else [(_safe(top["name"]) + "  ", DIM), *value]


# ---------------------------------------------------------------------------- vuln

def vuln(page: Page, item: Data, group: str, store: str | None) -> None:
    """항목 하나: 무슨 취약점이고 왜 취약한지, 찾은 근거, 고치는 방법. store 는 근거가 나온 저장소의 id (아직 읽지 않아 모르면 빈 글, 저장소와 무관하면 None)."""
    kind, known, state = status_of(item), item.get("explain") or {}, item.get("state") or {}
    page.row([("남음", "bold") if listed(item) and kind in ("review", "pending") else page.chip(kind), "  "], (str(item["id"]), "bold"),
             (f"  심각도 {severity(item)}  {group}" + ("  수동 점검표" if listed(item) else "") + ("  수동 판정 고정" if state.get("locked") else ""), DIM))
    page.line()
    page.row([], (headline(item), "bold"))
    if headline(item) != _safe(item.get("title")):
        page.row([], (_safe(item.get("title")), DIM))
    page.line()
    asks = ("무슨 취약점인가", "왜 취약한가") if kind == "fail" else ("어떤 문제일 수 있나", "왜 위험한가")
    if kind == "na":
        page.para("적용하지 않은 이유", state.get("note") or "이 앱에 해당하지 않는 항목")
    else:
        page.para(asks[0], known.get("what") or item.get("description"))
        page.para(asks[1], known.get("why"), tone=TONE[kind] if kind in ("fail", "review") else "")
    if state.get("note_manual") and state.get("note") and kind != "na":
        page.para("점검자 비고", state["note"])
    rows = item.get("findings") or []
    if rows or kind in ("fail", "review"):
        _found(page, item, rows)
    if kind != "fail" and kind != "na":
        _results(page, state.get("results") or {})
    if kind in ("review", "pending", "error"):
        page.para("확인할 것", known.get("retest"), number=True)
    if kind in ("fail", "review"):
        page.para("어떻게 악용되나", known.get("attack"), number=True)
        page.para("예상 피해", known.get("impact"))
        page.para("고치는 방법", known.get("fix"), number=True)
        _code(page, known.get("code"))
    if kind == "fail":
        page.para("다시 확인하는 방법", known.get("retest"), number=True)
    if kind in ("fail", "review"):
        page.para(f"심각도 {severity(item)}, 이유", known.get("basis"))
    if kind == "fail":
        page.para("찾은 방법", [_methods(state.get("results") or {}, rows), _silent(state.get("results") or {})])
    if pins := state.get("pinned"):
        page.para("직접 지정한 증적", [f"{'요청' if p.get('kind') == 'flow' else '후킹 기록'} {p.get('ref')}  {p.get('label') or ''}".rstrip()
                                 + (f", {p['note']}" if p.get("note") else "") for p in pins])
    if page.full and item.get("notes"):
        page.para("점검 조건", item["notes"], style=DIM)
    standards = [(name, _many(item.get(key) or known.get(key)), text) for key, name, text in STANDARDS]
    for n, (name, ids, text) in enumerate(s for s in standards if s[1]):
        page.row([(_pad("" if n else "기준", LABEL), "bold"), _pad(name, 7)], ", ".join(ids), (f"  {text}", DIM))
    page.next(*([(f"store {store}".strip(), "근거가 나온 저장소" if store else "저장된 값을 표로")] if store is not None else []),
              *([(f"set {item['id']} pass --note \"확인한 내용\"", "직접 확인한 결과 저장 (pass, fail, na)"), ("manual", "수동 점검표")] if listed(item)
                else [(f"vulns {kind}", f"{STATUS_KO.get(kind, kind)} 항목 목록")]))


def _found(page: Page, item: Data, rows: Sequence[Data]) -> None:
    """근거. 위치마다 묶고 값은 끝까지 보인다. 항목의 판정과 다른 근거는 그 판정을 함께 적는다."""
    total, counted = item.get("findings_total", len(rows)), item.get("finding_count", len(rows))
    title, note = "이 앱에서 찾은 근거", "자동으로 찾은 근거 없음, 직접 확인 필요" if not rows else f"{total}건" + (f", 이 중 의심 근거 {counted}건" if counted != total else "")
    if listed(item) and leads(item):
        title, note = LEADS, f"{counted}건" + (f", 참고할 근거 {total - counted}건" if counted != total else "")
    page.row([(title, "bold")], (f"  {note}", DIM))
    widest = min(28, max(16, page.width // 5))
    wide = max((n for r in rows if (n := cell_len(_safe(r["name"]))) <= widest), default=0) + 2
    for where in dict.fromkeys(r["where"] for r in rows):
        page.row(["  "], (_safe(where), ""))
        part = [r for r in rows if r["where"] == where]
        left = set() if page.full else {id(r) for r in [r for r in part if not r["exposed"]][SAME_PLACE:]}
        for r in (r for r in part if id(r) not in left):
            name, at = _safe(r["name"]), " " * (4 + wide)
            if cell_len(name) > widest:                         # 긴 이름은 한 줄을 따로 쓰고 값은 다음 줄에 맞춘다
                page.row(["    "], name)
            other = [(f"  {STATUS_KO.get(r['status'], r['status'])}", TONE.get(r["status"], DIM))] if r["status"] != status_of(item) else []
            page.row(["    ", _pad(name, wide)] if cell_len(name) <= widest else [at], *page.value(r["value"], r["spans"]), *other)
            if r.get("frame"):
                page.row(["      "], (f"호출한 코드 {_safe(r['frame'])}", DIM))
        if left:
            page.row(["    "], (f"나머지 {len(left)}건은 --full", DIM))
    if total > len(rows):
        page.row(["  "], (f"나머지 {total - len(rows)}건은 보고서나 웹 화면에서 확인", DIM))
    page.line()


def _results(page: Page, results: dict[str, Data]) -> None:
    """점검 방법별 결과. 확정한 취약점이 아닐 때 무엇을 보고 그 판정이 나왔는지 알린다. 나온 것이 없는 검색은 한 줄로 접고 --full 에서만 내용을 적는다."""
    done = [(name, r) for name, r in results.items() if r.get("status") != "skip"]
    if not done:
        return page.para("자동 점검", "이 항목은 자동 점검이 없음, 직접 확인해 판정" if not results else "이 앱과 기기에서 실행할 수 있는 자동 점검이 없음")
    told = lambda name, r: ((f"{found_by(name)}  ", "bold"), _safe(r.get("summary") or ""))
    lines = [((_pad(STATUS_KO.get(code := str(r.get("status")), code), 10), TONE.get(code, "")), told(name, r)) for name, r in done if not r.get("quiet")]
    if folded := _silent(results):
        lines += [(("", ""), [(folded, DIM)]), *((("  ", ""), told(name, r)) for name, r in done if page.full and r.get("quiet"))]
    for n, (mark, text) in enumerate(lines):
        page.row([(_pad("" if n else "자동 점검 결과", LABEL), "bold"), mark], *text, cap=PROSE - _size([mark]))
    page.line()


def _silent(results: dict[str, Data]) -> str:
    """코드에서 찾아보았으나 나온 것이 없는 점검 (findings.quiet_rows). 앱에 대해 알려 주는 것이 없으므로 수만 적는다."""
    names = [found_by(name) for name, r in results.items() if r.get("quiet")]
    return f"찾았으나 나오지 않은 것 {len(names)}개 ({', '.join(dict.fromkeys(names))})" if names else ""


def _methods(results: dict[str, Data], rows: Sequence[Data]) -> str:
    """찾은 방법, 함께 확인했지만 취약의 근거가 아니던 방법, 실행하지 못한 방법."""
    seen = {r["check"] for r in rows}
    ran = {k: str(r.get("status")) for k, r in results.items() if r.get("status") != "skip" and not r.get("quiet")}
    hit = list(dict.fromkeys(found_by(k) for k, s in ran.items() if k in seen or s == "fail"))
    names = lambda pick: ", ".join(n for n in dict.fromkeys(found_by(k) for k, s in ran.items() if k not in seen and pick(s)) if n not in hit)
    miss, broken = names(lambda s: s not in ("fail", "error")), names(lambda s: s == "error")
    return ". ".join(t for t in (", ".join(hit) or "점검자가 직접 판정", miss and f"함께 확인, 취약의 근거 없음: {miss}", broken and f"실행 오류: {broken}") if t)


def _code(page: Page, code: Data | None) -> None:
    if not code:
        return
    for title, text, sign in (("문제가 되는 코드 예시", code.get("bad"), "- "), ("고친 코드", code.get("good"), "+ ")):
        if text:
            page.row([" " * LABEL], (title, "bold"))
            for line in str(text).rstrip("\n").split("\n"):
                page.row([" " * LABEL, (sign, DIM)], _safe(line))
            page.line()


# ---------------------------------------------------------------------------- store

def stores(page: Page, snap: Data, data: Data, manual: Sequence[Data]) -> None:
    """저장소 목록과 직접 확인할 저장소."""
    banner(page, snap)
    source = data.get("source") or {}
    page.row([], (", ".join(t for t in (_safe(source.get("label") or ""), f"{clock(data['read_at'])} 읽음" if data.get("read_at") else "", "바뀐 값 확인 중" if data.get("watch") else "") if t), DIM))
    for text, tone in store_state(data):
        page.row([], (text, tone))
    every = data.get("stores") or []
    front = max((cell_len(s["id"]) for s in every), default=0) + 2
    names = max((cell_len(_safe(s["name"])) for s in every), default=0) + 2
    column = 2 + front + names + 35                         # 경로를 쓰는 자리: 저장된 행 11, 표시된 값 9, 마지막 변경 15
    for key, title in STORE_GROUPS[data["platform"]].items():
        part = [s for s in every if s["group"] == key]
        if not part:
            continue
        root = _shared_root([_safe(s["path"]) for s in part]) if any(column + cell_len(_safe(s["path"])) > page.width for s in part) else ""
        page.head(title, root)                              # 같은 앞부분은 제목 옆에 한 번만 적어 경로를 한 줄에 둔다
        if key == "app":
            titles = "  " + _pad("이름", front + names) + "저장된 행  표시된 값"
            more = [titles + "  마지막 변경  경로", titles + "  마지막 변경", titles]           # 좁은 화면에 들어가지 않는 열 이름은 뺀다
            page.line((next(t for t in more if cell_len(t) <= page.width or t is titles), DIM))
        for s in part:
            lead, path = ["  ", (_pad(s["id"], front), "bold"), _pad(_safe(s["name"]), names), *_store_facts(s)], _safe(s["path"])[len(root):]
            if _size(map(_seg, lead)) + cell_len(path) <= page.width:
                page.line(*lead, (path, DIM))
            else:                                           # 좁은 칸에서 경로를 여러 줄로 나누지 않고 아래 한 줄에 둔다
                page.line(*lead)
                page.row([" " * (2 + front)], (path, DIM))
            if s["reason"]:
                page.row([" " * (2 + front + names)], (_safe(s["reason"]), TONE["review"]))
    if any(s["files"] and not s["exposed"] and not unread(s) for s in every):
        page.gap()
        page.row(["  "], (f"{BY_HAND}  {NO_MARKS.partition(',')[0]}. {NOT_PROOF}", DIM))
    if data.get("hidden"):
        page.gap()
        page.row([], (f"어느 저장소에도 속하지 않아 목록에서 뺀 파일 {data['hidden']}개", DIM))
    for key, title in SPOTS.items():
        part = [(n, m) for n, m in enumerate(manual, 1) if m["group"] == key]
        if part:
            page.head(title, f"{_spots((m for _, m in part), key)}곳")
        for n, m in part:
            _spot(page, n, m)
    best = max(every, key=lambda s: s["exposed"], default=None)
    page.next(*([("store --all", "모든 저장소의 값을 한 목록으로")] if any(s["rows"] for s in every) else []),
              *([(f"store {best['id']}", "표시된 값이 가장 많은 저장소를 표로")] if best and best["exposed"] else [("status", "점검 결과 요약")]),
              *([("manual 1", "1번 저장소의 탐색 방법")] if manual else []))


def _shared_root(paths: Sequence[str]) -> str:
    """저장소 경로들이 함께 쓰는 폴더. 두 곳 이상일 때만."""
    same = os.path.commonprefix(list(paths)) if len(paths) > 1 else ""
    return same[:same.rfind("/") + 1]


def _store_facts(s: Data) -> list[Seg]:
    """저장된 행, 표시된 값, 마지막 변경."""
    changed = max((f["mtime"] for f in s["files"] if f.get("mtime")), default=None)
    kept = f"{s['rows']:>9,}  " if s["files"] else ("기록 없음  " if s["kind"] in ("key", "log", "sdk") else "파일 없음  ", DIM)
    if s["exposed"]:
        lit = (f"{s['exposed']:>9,}", "bold")
    else:
        lit = ("   [수동]", "bold") if unread(s) else (BY_HAND if s["files"] else " " * 9, DIM)
    return [kept, lit, "  ", (_pad(clock(changed), 13), DIM)]


def _spot(page: Page, n: int, m: Data) -> None:
    """직접 확인할 저장소 한 곳: 번호, 이름, 경로. 저장한 판정이 있으면 함께 적는다."""
    lead = ["  ", (f"{n:>2}  ", "bold"), ("[수동] ", "bold")]
    paths, state = ", ".join(map(_safe, m["paths"])), _spot_state(m)
    if not state and 13 + max(30, cell_len(m["short"]) + 2) + cell_len(paths) <= page.width:
        page.row([*lead, _pad(_safe(m["short"]), 30)], (paths, DIM))
    else:
        page.row(lead, _safe(m["short"]), *state)
        page.row([" " * 13], (paths, DIM))


def _spot_state(m: Data) -> list[Seg]:
    if m.get("result"):
        return [("  " + STATUS_KO[m["result"]], TONE[m["result"]])]
    return [("  해당 없음", DIM)] if m.get("applies") is False else [("  비고 있음", DIM)] if m.get("note") else []


def store(page: Page, info: Data, tables: Sequence[tuple[Data, Data]], manual: Sequence[Data], filters: str, *, whole: bool = True) -> None:
    """저장소 하나의 표. tables 는 (파일, 표 내용), filters 는 거른 조건, whole 은 표를 고르지 않고 저장소 전체를 보는지."""
    page.row([(_safe(info["name"]), "bold"), "  "], (_safe(info["path"]), ""), (f"  {_safe(info['backup'])}" if info.get("backup") else "", DIM))
    if info.get("note"):
        page.row([], (_safe(info["note"]), DIM))
    if info.get("reason"):
        page.row([], (_safe(info["reason"]), TONE["review"]))
    if filters:
        page.row([], (f"조건: {filters}", DIM))
    shown = {f["path"] for f, _ in tables}
    for f, table in tables:
        _sheet(page, f, table, filters)
    if whole and not filters:
        for f in (f for f in info["files"] if f["path"] not in shown):
            page.gap()
            page.row([(_safe(f["name"]), "bold"), "  "], (_facts(f), DIM))
            page.row(["  "], *_file_state(f))
        if not info["files"] and not info.get("reason"):
            page.line()
            page.row([], ("저장된 것 없음", DIM))
    elif not tables:
        page.line()
        page.row([], ("조건에 맞는 행 없음", DIM))
    order = {m["id"]: n for n, m in enumerate(manual, 1)}
    guides = [g for g in dict.fromkeys([info.get("manual"), *(f.get("manual") for f in info["files"])]) if g in order]
    page.next(*[(f"manual {order[g]}", f"직접 여는 방법, {_safe(manual[order[g] - 1]['name'])}") for g in guides],
              *[(f"vuln {i}", "이 저장소와 연결된 점검 항목") for i in info["items"][:1]],
              *([(f"store {info['id']} --all", "값마다 한 줄로, 민감 표시에 쓸 경로와 이름 포함")] if any(t["rows"] for _, t in tables) else []), ("store", "저장소 목록"))


def matches(page: Page, stores: Sequence[tuple[Data, Sequence[tuple[Data, Data]]]], filters: str) -> None:
    """모든 저장소에서 찾은 행."""
    count = sum(t["total"] for _, tables in stores for _, t in tables)
    page.row([(filters, "bold"), "  "], (f"{count:,}행" if count else "없음", DIM))
    for info, tables in stores:
        page.gap()
        page.row([(_safe(info["id"]), "bold"), "  "], _safe(info["name"]), (f"  {_safe(info['path'])}", DIM))
        for f, table in tables:
            _sheet(page, f, table, filters)
    page.next(*([(f"store {stores[0][0]['id']}", "이 저장소 전체")] if stores else []), ("store", "저장소 목록"))


def values(page: Page, data: Data, kinds: dict[str, str], title: str, filters: str) -> None:
    """store --all: 모든 저장소의 값을 한 줄에 하나씩. data 는 받은 행(rows)과 전체 수(total), kinds 는 저장소 id 와 종류.

    단말에서는 파일마다 묶고, 다른 명령에 넘길 때는 행마다 저장소와 경로를 적어 한 줄만 골라내도 어디의 값인지 알 수 있게 한다."""
    rows, total = data["rows"], data["total"]
    page.row([(title, "bold"), "  "], (f"{total:,}행" + (f", 이 중 {len(rows):,}행 표시. 나머지 {total - len(rows):,}행은 --full" if total > len(rows) else ""), DIM))
    if filters:
        page.row([], (f"조건: {filters}", DIM))
    if data.get("note"):
        page.row([], (_safe(data["note"]), ""))
    if not rows:
        page.line()
        page.row([], ("조건에 맞는 행 없음" if filters else "저장된 것 없음", DIM))
        return page.next(("store", "저장소 목록"))
    place = lambda r: (r["store"], r["path"], r["table"])
    column = lambda text: min(COLUMN, max(map(cell_len, map(text, rows)))) + 2
    if page.wide:
        page.line()
        path = lambda r: _safe(r["path"])
        store, where, name = column(lambda r: r["store"]), column(path), column(_row_label)
        for r in rows:
            page.pairs([_pad(r["store"], store), _pad(path(r), where), _pad(_row_label(r), name)], _named_cells(page, r, kinds))
    else:
        groups: dict[tuple[str, str, str], list[Data]] = {}
        for r in rows:
            groups.setdefault(place(r), []).append(r)
        for (store, path, table), part in groups.items():
            page.gap()
            page.row([(f"{store}  ", "bold")], (_safe(path) + (f" › {_safe(table)}" if table else ""), "bold"), (f"  {_safe(part[0]['store_name'])}", DIM))
            _listed_rows(page, part, kinds)
    page.next(("values mark --path 경로 --name 이름", "자동 표시가 놓친 값에 민감 표시. 이름은 위에 나온 이름, DB는 표.열"), ("store", "저장소 목록"))


def _listed_rows(page: Page, rows: Sequence[Data], kinds: dict[str, str]) -> None:
    """한 파일의 행. 긴 이름은 한 줄을 따로 쓰고 값은 다음 줄에 맞춘다."""
    most = min(28, max(16, page.width // 5))
    names = [_safe(r["name"]) if named(r) else f"{r['ref']['row']:,}행" for r in rows]
    wide = max((n for n in map(cell_len, names) if n <= most), default=0) + 2
    for name, r in zip(names, rows):
        lead = ["  ", (_pad(name, wide), "" if named(r) else DIM)]
        if cell_len(name) > most:
            page.row(["  "], name)
            lead = [" " * (2 + wide)]
        page.pairs(lead, _named_cells(page, r, kinds))


def named(row: Data) -> bool:
    """이름과 값으로 된 행 (설정 키, JSON 경로). 아니면 열마다 이름이 있는 표의 한 행."""
    return row["name"] != f"{row['table']} {row['ref']['row']}행".strip()


def mark_name(row: Data, cell: Data) -> str:
    """이 값을 이름으로 표시할 때 쓰는 이름 (stores.parse.value_name 과 같은 규칙): 키, 표.열, JSON 경로."""
    name = row["name"] if named(row) and cell["n"] in VALUE_HEADS else cell["n"]
    return f"{row['table']}.{name}" if row["table"] else name


def _row_label(row: Data) -> str:
    return _safe(f"{row['table']}.{row['name']}" if named(row) and row["table"] else row["name"])


def _named_cells(page: Page, row: Data, kinds: dict[str, str]) -> list[tuple[str, list[Seg]]]:
    """한 행의 값과 그 이름. 값이 하나인 행과 로그처럼 열이 늘 같은 기록은 값만 적는다. 알아본 종류는 값이 하나이거나 점검자가 표시한 값에만 적는다."""
    cells = row["cells"]
    alone = len(cells) == 1 and (named(row) or cells[0]["n"] in VALUE_HEADS)
    out = []
    for c in cells:
        if not c["v"] and not alone:
            continue
        shown = _cell(page, c["n"] if len(cells) > 1 else row["name"], c) if c["v"] else [("(빈 값)", DIM)]
        kind = f"{c['t']}, 점검자 표시" if c["m"] and c["t"] != MARKED else c["t"]
        out.append(("" if alone or kinds.get(row["store"]) == "log" else _safe(c["n"]) + (":" if page.plain else ""), [*shown, *([(f"  {_safe(kind)}", DIM)] if c["x"] and kind and (alone or c["m"]) else [])]))
    return out


def _facts(f: Data) -> str:
    return "  ".join(t for t in (amount(f["size"]) if f["size"] else "", f"마지막 변경 {clock(f['mtime'])}" if f.get("mtime") else "") if t)


def _file_state(f: Data) -> list[Seg]:
    """표가 없는 파일의 설명."""
    text = FILE_STATE.get(f["state"], "표로 나눌 내용 없음")
    why = _safe(f["reason"]) if f["reason"] else ""
    return [("[수동]  " if f["state"] in ("locked", "unread") else "", "bold"), (why or text, "")]


def table_title(f: Data, name: str) -> str:
    return _safe(f["name"]) + (f" › {_safe(name)}" if name else "")


def _sheet(page: Page, f: Data, table: Data, filters: str) -> None:
    """표 하나. 값을 다 읽지 못했거나 행을 줄여 보이면 표 아래에 적는다."""
    page.gap()
    page.row([(table_title(f, table["table"]), "bold"), "  "], (_facts(f), DIM))
    rows, total = table["rows"], table["total"]
    if rows:
        page.grid([(c["name"], c["type"]) for c in table["cols"]], [_cells(page, r, table["cols"]) for r in rows], numbers=[r["n"] for r in rows], fresh=[r["n"] for r in rows if r["fresh"]])
    exposed, fresh = sum(c["x"] for r in rows for c in r["cells"]), sum(r["fresh"] for r in rows)
    part = f", 이 중 {len(rows):,}행 표시. 나머지 {total - len(rows):,}행은 --full" if total > len(rows) else ""
    page.row(["  "], (f"{'조건에 맞는 ' if filters else ''}{total:,}행{part}", DIM), *((f"   표시된 값 {exposed}개", "") if exposed else (f"   {NO_MARKS}", DIM),) if rows else (),
             *([(f"   + 새로 생기거나 바뀐 {fresh}행", "")] if fresh else []))
    for text in (table.get("note"), f["reason"]):
        if text:
            page.row(["  "], (_safe(text), TONE["review"]))


def marks(name: str, x: Data) -> list[tuple[int, int]]:
    """칸에서 노출된 값의 구간. 로그처럼 글 안에 든 값은 그 부분만이고, 구간을 정할 수 없으면 칸 전체다. 터미널 화면도 이 구간을 칠한다."""
    if not x["x"]:
        return []
    return [(a, b) for a, b, _ in exposure.parts(name, x["v"])[1]] or [(0, len(x["v"]))]


def _cell(page: Page, name: str, c: Data) -> list[Seg]:
    """한 칸. name 은 키나 열의 이름. 그 사이 표가 바뀌어 전체를 받지 못한 값(cut)은 길이를 알 수 없으므로 더 있다고만 적는다."""
    return [*page.value(c["v"], marks(name, c)), *([(" … 뒤에 더 있음", DIM)] if c["cut"] else [])]


def _cells(page: Page, row: Data, cols: Sequence[Data]) -> list[list[Seg]]:
    key = row["cells"][0]["v"] if cols[0]["name"] in NAMES else ""
    return [_cell(page, key if key and k else col["name"], c) or [("", "")] for k, (col, c) in enumerate(zip(cols, row["cells"]))]


def changes(page: Page, f: Data, table: Data, rows: Sequence[Data]) -> None:
    """--watch: 새로 생기거나 바뀐 행. 열 이름을 매번 적어 앞의 표가 없어도 읽을 수 있게 한다."""
    page.row([(f"{datetime.now():%H:%M:%S}  ", DIM), ("+ ", "bold")], (table_title(f, table["table"]), "bold"), (f"  {len(rows)}행", DIM))
    page.grid([(c["name"], "") for c in table["cols"]], [_cells(page, r, table["cols"]) for r in rows], numbers=[r["n"] for r in rows], fresh=[r["n"] for r in rows])


# ---------------------------------------------------------------------------- manual

def manuals(page: Page, snap: Data, entries: Sequence[Data], items: Sequence[Data], moved: Sequence[Data]) -> None:
    """직접 확인할 것: 수동 점검표의 항목, 도구가 읽지 못하는 저장소. items 의 how 는 확인 방법, moved 는 취약이나 오류여서 결과로 옮긴 점검표 항목.
    자동으로 찾은 단서가 있는 항목이 먼저, 나머지는 분류별로, 확인을 마친 항목은 끝에 놓는다."""
    banner(page, snap)
    left = sorted((i for i in items if not checked(i)), key=lambda i: not leads(i))
    if items:
        page.head("수동 점검표", f"{len(items)}개 중 {len(left)}개 남음")
        page.row([], (UNSURE, DIM))
        wide = max(cell_len(str(i["id"])) for i in items) + 2
        part = lambda i: "확인함" if checked(i) else f"{LEADS} 있음" if leads(i) else area({"id": i.get("group"), "title": i.get("group_title")})
        parts: dict[str, list[Data]] = {}
        for i in [*left, *(i for i in items if checked(i))]:
            parts.setdefault(part(i), []).append(i)
        for name, rows in parts.items():
            page.gap()
            page.line("  ", (name, "bold"), (f"  {len(rows)}개", DIM))
            for i in rows:
                done = f"  {STATUS_KO[status_of(i)]} ({'점검자' if (i.get('state') or {}).get('locked') else '도구'})" if checked(i) else ""
                page.row(["    ", (_pad(str(i["id"]), wide), "bold")], headline(i), (f"  심각도 {severity(i)}", DIM), f"  단서 {n}건" if (n := leads(i)) else "", done)
                if not done and i.get("how"):
                    page.row([" " * (4 + wide)], (_safe(i["how"]), DIM), cap=PROSE)
        if moved:
            page.gap()
            page.row(["  "], (f"결과로 옮긴 점검표 항목 {len(moved)}개: {', '.join(str(i['id']) for i in moved)}", DIM))
    ids = min(77, page.width - max((cell_len(m["id"]) for m in entries), default=0))     # 번호를 쓰는 자리. 번호가 두 줄로 나뉘면 복사할 수 없다
    for key, title in SPOTS.items():
        part = [(n, m) for n, m in enumerate(entries, 1) if m["group"] == key]
        page.head(title, f"저장소 {_spots((m for _, m in part), key)}곳")
        for n, m in part:
            lead = ["  ", (f"{n:>2}  ", "bold"), ("[수동] ", "bold")]
            name = _safe(m["name"] if page.width >= PROSE else m["short"])
            state = _spot_state(m)
            if page.width >= PROSE and 15 + cell_len(name) + _size(state) <= ids:
                page.line(*lead, name, *state, " " * (ids - 13 - cell_len(name) - _size(state)), (m["id"], DIM))
            else:
                page.row(lead, name, *state, ("  " + m["id"], DIM))
    page.next(*([(f"vuln {left[0]['id']}", "항목 하나의 설명과 확인할 것"), (f"set {left[0]['id']} pass --note \"확인한 내용\"", "직접 확인한 결과 저장 (pass, fail, na)")] if left else []),
              *([("manual 1", "1번 저장소를 볼 수 없는 이유와 탐색 방법")] if entries else []), ("status", "점검 결과 요약"))


def manual(page: Page, n: int, m: Data, tools: Sequence[Data], titles: dict[str, str]) -> None:
    """직접 확인할 저장소 하나: 경로, 이유, 탐색 방법, 판정 기준. titles 는 항목 번호와 제목."""
    page.row([("[수동] ", "bold")], (_safe(m["name"]), "bold"))
    page.row([], (f"{n}번, {SPOTS[m['group']]}  {m['id']}", DIM))
    if m.get("when"):
        page.row([], ("해당하는 경우: " + _safe(m["when"]) + (". 이 기기는 해당 없음" if m.get("applies") is False else ""), TONE["review"] if m.get("applies") is False else DIM))
    page.line()
    for k, path in enumerate(m["paths"]):
        page.row([(_pad("" if k else "경로", LABEL), "bold")], (_safe(path), ""))
    page.line()
    page.para("볼 수 없는 이유" if m["group"] == "blocked" else "자동으로 못 보는 이유", m["why"])
    for k, step in enumerate(m["steps"], 1):
        page.row([(_pad("" if k > 1 else "탐색 방법", LABEL), "bold"), (f"{k}  ", DIM)], _safe(step["text"]), cap=PROSE)
        for line in str(step.get("cmd") or "").split("\n"):
            if line:
                page.line(" " * (LABEL + 3), ("$ " if SHELL.match(line) else "  ", DIM), (_safe(line), "bold"))
        page.line()
    rules = [(k, m[key]) for k, key in (("fail", "bad"), ("review", "maybe"), ("pass", "good")) if m.get(key)]
    for k, (kind, text) in enumerate(rules):
        page.row([(_pad("" if k else "판정 기준", LABEL), "bold"), (_pad(STATUS_KO[kind], 10 if m.get("maybe") else 6), f"bold {TONE[kind]}")], _safe(text), cap=PROSE - 6)
    page.line()
    known = {t["name"]: t for t in tools}
    for k, name in enumerate(m["tools"]):
        tool = known.get(name) or {}
        page.row([(_pad("" if k else "필요한 도구", LABEL), "bold"), _pad(_safe(name), 20)], ("설치됨", TONE["pass"]) if tool.get("found") else ("설치 필요", "bold"),
                 ("" if tool.get("found") or not tool.get("install") else f"  {_safe(tool['install'])}", DIM))
    if m["tools"]:
        page.line()
    listed = [i for i in m["items"] if i in titles]
    for k, i in enumerate(listed):
        page.row([(_pad("" if k else "점검 항목", LABEL), "bold"), (_pad(i, 15), "")], titles[i])
    if m.get("result") or m.get("note"):
        page.gap()
        page.row([(_pad("저장한 결과", LABEL), "bold")], *([(STATUS_KO[m["result"]], f"bold {TONE[m['result']]}")] if m.get("result") else ["판정 없음"]),
                 (f"  {clock(m['at'])}" if m.get("at") else "", DIM))
        if m.get("note"):
            page.row([" " * LABEL], _safe(m["note"], not page.wide), cap=PROSE)
    page.next(*([] if m.get("result") else [(f"manual {n} --result fail --note \"비고\"", "직접 확인한 결과 저장 (fail, review, pass)")]),
              *[(f"vuln {i}", titles[i]) for i in listed[:2]], ("manual", "[수동] 저장소 목록"))


# ---------------------------------------------------------------------------- dump

def dumps(page: Page, snap: Data | None, target: Data, data: Data) -> None:
    """덤프 종류와 최근 결과. snap 은 이 프로젝트의 서버가 켜져 있을 때의 스냅샷."""
    if snap:
        banner(page, snap)
    else:
        page.row([("x-raygun", DIM), "  "], (_safe(target["package"] or "앱 미지정"), "bold"), (f"   {'iOS' if target['platform'] == 'ios' else 'Android'}", DIM))
    last: dict[str, Data] = {}
    for d in data["dumps"]:
        last.setdefault(d["kind"], d)
    kinds = [k for k in data["kinds"] if k["available"]]
    page.line((f"저장 위치 {_safe(target['folder'])}", DIM))
    if data["reason"]:
        page.row([], (_safe(data["reason"]), TONE["review"]))
    for n, (title, note) in enumerate(DUMP_GROUPS):
        part = [k for k in kinds if (k["kind"] == "files") != bool(n)]
        if not part:
            continue
        page.head(title, note + (f", {'Frida 필요 없음' if part[0]['method'] == 'adb' else 'Frida 필요'}" if not n else ""))
        for k in part:
            lead, facts = ["  ", (_pad(f"xraygun dump {k['kind']}", 25), "bold")], _last(last.get(k["kind"]))
            if page.width >= 112:
                page.row([*lead, _pad(DUMPS[k["kind"]], 36)], *facts)
            else:
                page.row(lead, DUMPS[k["kind"]])
                page.row([" " * 27], *facts)
    page.next(("dump memory --search 값", "메모리에서 값 찾기"), ("dump files", "앱이 저장한 파일 전부 복사"))


def _last(d: Data | None) -> list[Seg]:
    if not d:
        return [("덤프한 적 없음", DIM)]
    if not d["complete"]:
        return [("진행 중이거나 중간에 끝난 덤프", TONE["review"]), *([(f", 그때까지 저장한 파일 {d['files_total']}개", DIM)] if d.get("files_total") else [])]
    cancelled = d["error"] == CANCELLED
    text = f"최근 {clock(d['started'])}{' 중단' if cancelled else ' 실패' if d['error'] else ''}, 파일 {d['files_total']}개, {amount(d['total_bytes'])}"
    return [(text + (f", 미수집 {d['skipped_total']}건" if d["skipped_total"] else ""), DIM), *([(f", {_safe(d['error'])}", TONE["review"])] if d["error"] and not cancelled else [])]


def dumped(page: Page, kind: str, folder: str, manifest: Data) -> None:
    """덤프 한 번의 결과: 찾은 값, 저장한 파일, 이어서 할 일."""
    _searched(page, manifest.get("search") or {})
    if items := (manifest.get("keychain") or {}).get("items"):
        page.head("키체인 항목", f"{len(items)}개")
        page.grid([(name, "") for name in ("종류", "이름", "계정", "값", "접근 가능 시점")],
                  [[[(_safe(v), "")] for v in (i["class"], i["service"] or i["tag"] or i["label"], i["account"])]
                   + [[("인증 필요 또는 값 없음", DIM)] if i["value"] is None else page.value(i["value"])] + [[(_safe(i["accessible"]), "")]] for i in items])
    if strings := (manifest.get("memory") or {}).get("sensitive"):
        total = manifest["memory"]["sensitive_total"]
        page.head("메모리에 남은 민감한 값", f"{total}종" + (f", 앞의 {len(strings)}종은 manifest.json 에 기록" if total > len(strings) else "")
                  + ("" if manifest["memory"].get("complete", True) else ", 중간에 끝나기 전까지 찾은 값"))
        for s in strings[:None if page.full else FILES_SHOWN]:
            page.row(["  "], *page.value(s["text"]), (f"  {s['count']}곳", DIM))
        if not page.full and len(strings) > FILES_SHOWN:
            page.row(["  "], (f"나머지 {len(strings) - FILES_SHOWN}종은 manifest.json 의 memory.sensitive", DIM))
    files = manifest["files"]
    if files:
        page.head("저장한 파일", f"{len(files)}개")
        extra = {"dex": ("클래스", "classes"), "module": ("형태", "form")}.get(kind)
        cols = [("파일", ""), ("크기", ""), *([(extra[0], "")] if extra else [])]
        page.grid(cols, [[[(_safe(f["file"]), "")], [(amount(f["size"]), "")], *([[(_safe(f.get(extra[1]) if f.get(extra[1]) is not None else "-"), "")]] if extra else [])]
                         for f in files[:None if page.full else FILES_SHOWN]], right=(1,))
        if not page.full and len(files) > FILES_SHOWN:
            page.row(["  "], (f"나머지 {len(files) - FILES_SHOWN}개는 manifest.json 의 files", DIM))
    page.gap()
    page.row([], f"저장: 파일 {len(files)}개, {manifest['total_bytes']:,} bytes")
    page.line((f"위치: {_safe(folder)}", "bold"))
    if skipped := manifest["skipped"]:
        page.head("미수집", f"{len(skipped)}건" + (f", 앞의 {SKIPPED_SHOWN}건. 전체는 manifest.json 의 skipped" if len(skipped) > SKIPPED_SHOWN else ""))
        for s in skipped[:SKIPPED_SHOWN]:
            page.row(["  "], (_safe(s["source"]), ""), (f"  {_safe(s['reason'])}", TONE["review"]))
    _after_dump(page, kind, folder, files)


def _searched(page: Page, search: Data) -> None:
    results = search.get("results") or []
    if not results:
        return
    page.head("메모리 검색 결과", f"구역 {search['ranges']}개, {amount(search['bytes'])}")
    page.grid([("검색어", ""), ("문자 형식", ""), ("찾은 수", ""), ("앞의 주소", "")],
              [[[(_safe(r["search"]), "")], [(r["encoding"], "")], [(f"{r['total']:,}", "bold" if r["total"] else DIM)],
                [(", ".join(a["address"] for a in r["addresses"][:3]) or "-", DIM)]] for r in results], right=(2,))


def _after_dump(page: Page, kind: str, folder: str, files: Sequence[Data]) -> None:
    """덤프한 뒤 할 일. 도구를 쓰는 단계는 명령을 그대로 복사할 수 있게 적는다."""
    quote = lambda path: f'"{path}"' if " " in str(path) else str(path)
    names = [_safe(f["file"]) for f in files]
    if kind == "dex" and names:
        page.head("다음에 할 일")
        page.row([], "저장한 DEX를 소스 코드로 풀어 APK에는 없던 코드가 있는지 확인")
        page.line(("$ ", DIM), (f"jadx -d dex-src {quote(Path(folder) / 'dex')}", "bold"))
    if kind == "module" and names:
        page.head("다음에 할 일")
        page.row([], "스택 보호(canary)와 주소 무작위 배치(pic)가 켜져 있는지 확인")
        page.line(("$ ", DIM), (f"rabin2 -I {quote(Path(folder) / names[0])}", "bold"))
    item = {"dex": ("vuln RESILIENCE-11", "관련 점검 항목"), "module": ("vuln CODE-06", "관련 점검 항목"), "keychain": ("vuln STORAGE-05", "접근 가능 시점이 왜 문제인지"),
            "files": ("store", "저장된 값을 표로"), "memory": ("vuln STORAGE-01", "같은 값이 저장소에도 있는지")}.get(kind)
    page.next(*([item] if item and files else []), ("dump", "덤프 종류와 최근 결과"))
