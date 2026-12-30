"""근거 줄 → 표의 행: 점검이 남긴 증적 줄을 위치·이름·값으로 나누고, 원문이 드러난 값을 표시한다.

- 점검은 증적을 사람이 읽는 줄로 남긴다. 화면마다 줄을 따로 풀면 같은 값이 다르게 보이므로 웹, 터미널, 보고서가 이 모듈의 행을 함께 쓴다
- 점검 조건만 적은 줄(접근 방식, 스캔 수, 증적 파일)은 notes 로 보낸다. 나눌 수 없는 줄은 줄 전체를 값으로 남겨 빠지는 근거가 없게 한다
- 드러난 값인지는 exposure 가 판정 규칙으로 정한다. 여기에는 값을 판단하는 규칙을 두지 않는다
- 찾아보았으나 나온 것이 없는 결과(quiet)는 행도 조건 줄도 만들지 않는다. 무엇을 찾아보았는지는 quiet_rows 가 따로 준다
- 항목이 결과와 수동 점검표 가운데 어디에 속하는지(lane)와 그 수(split)도 여기서 정해 엔진, 보고서, 화면이 같은 답을 쓴다
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from functools import lru_cache
from typing import Any, NamedTuple

from . import exposure, knowledge, known
from .checks import adb, android_storage, secrets
from .checks.android_extra import NSC_WEAKNESS
from .checks.flow import DEFAULT_WEAK_CIPHERS, _legacy_set
from .checks.hook import _short_api
from .flows.model import FLAG_KO, HOST_CLASS_KO
from .models import STATUS_KO

ROW_LIMIT = 200
TOP_CHARS = 120                         # 목록에 보이는 대표 값의 글자 수
CUT_CHARS = 16                          # 같은 키의 값이 앞부분만 같아도 한 값으로 보는 최소 길이
UNKNOWN_EASE = 4                        # 설명이 없는 항목은 난이도 순서의 끝
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
STATUS_ORDER = {"fail": 0, "review": 1, "pass": 2}
RESULT, MANUAL = "result", "manual"     # lane 의 값: 결과, 수동 점검표
Ref = tuple[tuple[str, Any], ...]


class _Row(NamedTuple):
    """표의 한 행. keyed 는 이름이 저장소의 키나 변수 이름인지, weak 는 관찰만 한 행(의심 근거로 세지 않음)인지를 뜻한다."""

    where: str
    name: str
    value: str
    kind: str = "other"
    status: str = ""                    # 빈 값이면 점검 결과의 판정
    ref: Ref | None = None
    keyed: bool = False
    weak: bool = False
    lead: bool = False                  # 제목을 바로 뒷받침하는 행. 같은 판정의 다른 행보다 먼저 보인다
    told: bool = False                  # 점검의 판정 문구를 옮긴 행. 결론이므로 드러난 값의 뒤에 보인다
    spans: tuple[tuple[int, int], ...] = ()
    asked: tuple[tuple[int, int], ...] = ()          # 드러난 값은 아니지만 판정이 말하는 값 (비밀번호의 해시, 공개용 키). spans 가 없을 때 칠한다
    more: str = ""                      # 이름 뒤에 붙이는 말 (외 2건)
    frame: str = ""
    raw: str = ""
    check: str = ""


class _Facts(NamedTuple):
    """점검 하나의 결과에서 행을 만드는 데 쓰는 것만 모은 값 (캐시 열쇠)."""

    check: str
    status: str
    evidence: tuple[str, ...]
    rules: tuple[Any, ...] = ()         # 점검 종류별 판정 규칙과 구조화된 자료
    summary: str = ""                   # 취약 판정의 이유


class _Run:
    """점검 하나의 증적을 읽는 동안 앞 줄에서 정해진 것: 판정 중인 DB·파일, 지금까지 나온 줄의 수."""

    def __init__(self, facts: _Facts) -> None:
        self.check, self.status, _, self.rules, _ = facts
        self.place = ""
        self.count = 0
        self.unproven = False


Parser = Callable[[_Run, str], "Iterable[_Row] | None"]           # None 이면 조건만 적은 줄

# ---------------------------------------------------------------------------- 모든 점검에 공통인 조건 줄
_NOTE = re.compile(r"\s*(?:집계 시작|첫 점검|증적 파일|접근 방식|이번 읽기|스캔 라인|앱 실행 여부|앱 프로세스 없음|판정 기준|미확인 범위|관측 부족|탐색 경로|저장 경로|점검 범위|점검 파일 |대상 [\d,]+개 파일"
                   r"|조회 실패|프레임워크 표식|패커 이름 관측|앱 코드 미확보|미확인: |bypass_active|\(.*(?:표시|제외|생략)\)$|\S.{0,40} \d+건 중 \d+건 표시$)")
_HEAD = re.compile(r"(?P<name>(?=[^\s(])(?:[^:=→()]|\((?:[^()=]|\([^()=]*\))*\)){1,80}?)\s*(?:: |=)(?P<value>\S.*)", re.S)          # 괄호 안의 = 는 이름과 값의 구분이 아니다
_ABSENT_KEY = re.compile(r"(?P<name>[\w\-]+(?:\.[\w\-]+)+) (?P<value>(?:미설정|없음) → .+)", re.S)          # com.apple.developer.… 미설정 → 영향
_SAFE = re.compile(r"→ (?:signature 수준 보호|차단|전송 대상 없음|비대상|FLAG_SECURE 설정|추적 선언됨)|→ 전송 대상 제외")


_BUNDLE = re.compile(r"(?P<path>[^:→]+?\.appex)(?:: |/[^:→\s]+ )(?=\S)")          # 앱 확장의 줄: `PlugIns/X.appex: 줄`, `PlugIns/X.appex/X arm64 줄`


def _plain(where: str, kind: str = "device", notes: str = "", weak: bool = False, only: str = "", strong: str = "", bad: str = "", name: str = "확인 내용") -> Parser:
    """`이름: 값`, `이름=값` 으로 적는 점검의 줄. notes 에 맞는 줄은 조건, only 를 주면 그에 맞는 줄만 행이다.
    선언을 모두 적는 점검은 결함인 줄(bad)과 확인할 줄(strong)의 모양을 준다. 어느 쪽도 아닌 줄은 관찰이다."""
    skip, keep, ask, fault = (re.compile(form) if form else None for form in (notes, only, strong, bad))

    def parse(run: _Run, line: str) -> Iterable[_Row] | None:
        text, place = line.strip(), where
        if m := _BUNDLE.match(text):
            text, place = text[m.end():], f"{where} ({_base(m['path'])})"
        if skip and skip.match(text) or keep and not keep.search(text):
            return None
        row = _split(place, text, kind, weak, name)
        if run.status not in ("fail", "review") or run.status == "fail" and (fault is None or fault.search(text)):
            return [row]
        return [row._replace(status=row.status or "review", weak=weak or ask is not None and not ask.search(text))]
    return parse


def _split(where: str, text: str, kind: str, weak: bool = False, name: str = "확인 내용") -> _Row:
    status = "pass" if _SAFE.search(text) else ""
    if m := _ABSENT_KEY.match(text) or _HEAD.match(text):
        return _Row(where, m["name"], m["value"], kind, status, keyed=True, weak=weak)
    head, arrow, tail = text.partition(" → ")
    if arrow and len(head) <= 40:
        return _Row(where, head, tail, kind, status, keyed=True, weak=weak)
    return _Row(where, name, text.removeprefix(f"{name} "), kind, status, weak=weak)


def _base(path: str) -> str:
    return re.split(r"[\\/!]", path.rstrip("\\/"))[-1] or path


# ---------------------------------------------------------------------------- 코드
_CODE = re.compile(r"\[(?P<name>.+?)\] (?P<path>[^\[\]:]+):(?P<line>\d+): ?(?P<value>.*)", re.S)
_SYMBOL = re.compile(r"\[(?P<name>.+?)\] (?P<path>[^\[\]:]+): (?P<value>.*)", re.S)          # 네이티브 라이브러리와 실행 파일의 이름은 줄 번호가 없다
_OTHER_CALLS = "그 밖의 확인 대상 호출"


def _code_place(path: str, line: str | None) -> tuple[str, Ref | None]:
    name = _base(path)
    return (f"{name} {line}줄", (("tab", "code"), ("file", path), ("line", int(line)))) if line else (name, None)


def _code(run: _Run, line: str) -> Iterable[_Row] | None:
    """`[설명] 경로:줄: 코드`. 증적의 순서는 취약 패턴, 확인할 코드, 안전 여부를 알 수 없는 호출이고 앞의 두 수는 자료(counts, review_hits)에 있다."""
    if line.startswith(_OTHER_CALLS):
        run.unproven = True
        return None
    m = _CODE.match(line) or _SYMBOL.match(line)
    if m is None:
        return None
    mode, hits, asks = run.rules
    at, run.count = run.count, run.count + 1
    if run.unproven:
        status = "review"
    elif mode == "match_is_pass":
        status = "review" if at < asks or not hits else "pass"
    else:
        status = "fail" if at < hits and mode != "match_is_review" else "review"
    status = _capped(status, run.status)
    unknown = run.unproven or at >= hits + asks
    where, ref = _code_place(m["path"], m.groupdict().get("line"))
    value = m["value"].strip()
    spans = _free(value) or (tuple((start, end) for start, end, _ in exposure.assigned(value)) if status == "fail" else ())
    return [_Row(where, m["name"], value, "code", status, ref, weak=unknown, spans=spans, asked=_asked(value))]


_SECRET = re.compile(r"(?P<path>.+?)(?::(?P<line>\d+))?: (?P<rule>" + "|".join(re.escape(r) for r in sorted(secrets.RULE_NAMES, key=len, reverse=True))
                     + r") (?P<value>\S.*?)(?P<same> \(같은 값의 다른 위치: .*\))?$", re.S)
_SECRET_PLACE = re.compile(r"(?P<path>[^:]+?):(?P<line>\d+): (?P<value>\S.*)", re.S)


def _secret(run: _Run, line: str) -> Iterable[_Row] | None:
    label, _, rest = line.partition(": ")
    if label in ("키 후보 문자열", secrets.PEM_HEAD):
        m = _SECRET_PLACE.match(rest)
        where, ref = _code_place(m["path"], m["line"]) if m else ("앱 파일", None)
        value = m["value"] if m else rest
        return [_Row(where, label, value, "code", ref=ref, spans=_free(value), asked=_asked(value))]
    if label == "키 저장소":
        return [_Row(_base(rest.partition(" (")[0]), label, rest, "code")]
    if m := _SECRET.match(line):
        where, ref = _code_place(m["path"], m["line"])
        shown = exposure.coded(m["rule"], m["value"])
        whole = ((0, len(m["value"])),)
        return [_Row(where, m["rule"], m["value"], "code", ref=ref, spans=whole if shown else (), asked=whole)]
    if label in ("읽기 실패", "문자열 미복원", "크기 상한 초과 제외", "공개용 앱 키") or label.startswith("취약 근거에서 제외"):
        return None
    m = _SECRET_PLACE.match(line)                       # 점검자가 더한 패턴의 이름은 규칙 목록에 없다
    where, ref = _code_place(m["path"], m["line"]) if m else ("앱 파일", None)
    value = m["value"] if m else line
    return [_Row(where, "시크릿", value, "code", ref=ref, spans=_free(value))]


def _free(text: str) -> tuple[tuple[int, int], ...]:
    return tuple((start, end) for start, end, _ in exposure.spans(text))


def _asked(text: str) -> tuple[tuple[int, int], ...]:
    return tuple((start, end) for start, end, _ in exposure.asked(text))


# ---------------------------------------------------------------------------- 기기 저장소
_MORE = re.compile(r" (?P<more>외 \d+건)$")
_HIT = re.compile(r"\[(?P<desc>(?:[^\[\]()]|\([^()]*\))+)\] (?P<value>.*?) ?\((?P<place>(?:[^()]|\([^()]*\))*)\)$", re.S)
_SENSITIVE = re.compile(r"(?P<label>민감 키|세션 쿠키|Tink 키셋 평문 저장|Firebase 설치 식별 토큰\(SDK 생성\) 추정): (?P<path>.+?): (?P<rest>.+)", re.S)
_REASON = re.compile(rf" \((?:{'|'.join(map(re.escape, android_storage.VALUE_NOTES))})\)$")          # 값 뒤에 적은 까닭. 값이 아니다
_LISTED = re.compile(r"이름 |.+? 의 필드 ")          # 값이 아니라 이름만 적은 줄
_FORMS = tuple(re.compile(form, re.S) for form in (
    r'<string name="(?P<name>[^"]*)">(?P<value>.*?)(?:</string>(?P<note> \(.+\))?)?$',
    r"파일 이름 (?P<name>\S+), 값 (?P<value>.+)",
    r"(?P<name>.+? 의 행 [^,]+), (?P<value>.+)",
    r"(?P<name>.+?) 의 필드 (?P<value>.+)",
    r"(?P<name>이름) (?P<value>.+ \(값 확인 필요\))",
    r"(?:쿠키 )?(?P<name>[^=]{1,200}?)(?:\(객체\))? = (?P<value>.+)",
    r"(?P<name>(?i:password|passwd|pwd|pin|token|secret|비밀번호|암호)\b)\s*(?:is|[:=\-])\s*(?P<value>.+)"))
_KEY_NOTE = re.compile(r"(?: \((?:DB )?암호 키 추정, \d+바이트\)| \(로그아웃 후 삭제 여부 비교\)| \(토큰에서 설치 식별자 미확인\)| → 이 키셋으로 .+)$")
_OWN_NAME = re.compile(r'(?:name=")?(?P<name>[\w가-힣.\-]{1,120})(?:">|"?\s*[=:]\s*"?)(?P<value>.+?)<?$', re.S)
_TABLE = re.compile(r"CREATE TABLE (?P<table>.+?): 민감 (?:추정 )?컬럼 (?P<columns>.+)", re.S)
_COLUMN = re.compile(r"(?P<name>[^=,]+)=(?P<value>.*?)(?: 등)? \d+행(?P<note> \((?:[^()]|\([^()]*\))*\))?(?:, |$)", re.S)
_DATABASE = re.compile(r"(?P<name>\S.*?): (?:\d+ bytes, |SQLite 헤더 없음)")
_LEFT = re.compile(r"(?P<place>.+?)에 민감 키 잔존: (?P<path>.+?): (?P<name>.+?) 바로 뒤의 값 (?P<value>.+)", re.S)
_MODE = re.compile(r"(?P<label>파일|디렉터리): (?P<mode>\S+) (?P<path>.+?)(?P<note> \([^()]*(?:world|읽기|쓰기)[^()]*\))?$")
_STORE_NOTE = re.compile(r"(?:파일 \d+개|미판정|앱 파일 \d+개|DB 파일 \d+개|DB 목록|SQLite 파일|WebView|암호화 추정 DB|EncryptedSharedPreferences|발견 \d+건 추가|DB·설정 파일의 로그인 흔적"
                         r"|내부 파일 \d+개|외부 저장소|공용 폴더|권한 미확인|Firebase 설치 식별 토큰\(SDK 생성\), 판정에서 제외)")


def _storage(run: _Run, line: str) -> Iterable[_Row] | None:
    """prefs_plaintext, sqlite_scan, file_permissions 가 함께 쓰는 저장소 줄."""
    text = line.strip()
    if m := _DATABASE.match(text):
        run.place = m["name"] if "/" in m["name"] else f"databases/{m['name']}"
        return None
    if _STORE_NOTE.match(text):
        return None
    more = ""
    if m := _MORE.search(text):
        text, more = text[:m.start()], m["more"]
    if m := _SENSITIVE.match(text):
        return [_member(m["path"], m["label"], m["rest"])._replace(more=more)]
    if m := _LEFT.match(text):
        return [_stored(m["path"], m["name"], m["value"], more=f"({m['place']})")]
    if m := _TABLE.match(text):
        return list(_columns(run.place or "databases", m["table"], m["columns"]))
    if m := _MODE.match(text):
        return [_Row(m["path"], f"{m['label']} 권한", m["mode"] + (m["note"] or ""), "store", ref=_store_ref(m["path"]))] if m["note"] else None
    if m := _HIT.match(text):
        return [_hit(m["desc"], m["value"], m["place"])._replace(more=more)]
    head, _, rest = text.partition(": ")
    if head.startswith("[") and head.endswith("] 파일 이름에 포함"):
        return [_stored(rest, head[1:head.index("]")], rest, keyed=False)]
    if head.endswith("키 후보"):
        return [_stored("앱 데이터", head, rest, keyed=False)]
    return [_Row("앱 데이터", head, rest, "store", weak=True)] if head and rest else [_Row("앱 데이터", "확인 내용", text, "store", weak=True)]


def _member(path: str, label: str, rest: str) -> _Row:
    """`민감 키: 파일: ` 뒤의 글을 이름과 값으로 나눈다."""
    rest = _KEY_NOTE.sub("", rest)
    m = next((m for form in _FORMS if (m := form.match(rest))), None)
    row = _stored(path, m["name"], m["value"] + (m.groupdict().get("note") or "")) if m else _stored(path, label, rest, keyed=False)
    return row._replace(asked=()) if _LISTED.match(rest) else row


def _hit(desc: str, value: str, place: str) -> _Row:
    """`[종류] 값 (파일: 키)`. 키가 없으면 종류가 이름이다. 값 앞에 이름을 다시 적은 `password=값` 은 값만 남긴다."""
    path, colon, key = place.partition(": ")
    if own := _OWN_NAME.match(value):
        if not colon:
            return _stored(path, own["name"], own["value"])
        if own["name"] == key.rpartition(".")[2]:
            value = own["value"]
    row = _stored(path, key if colon else desc, value, keyed=bool(colon))
    return row._replace(spans=((0, len(value)),)) if desc.startswith(known.BY_TESTER) and value else row          # 값의 모양과 관계없이 점검자가 민감하다고 정한 값


def _columns(path: str, table: str, columns: str) -> Iterator[_Row]:
    if columns.endswith("(저장 값 없음)"):
        for name in columns.removesuffix("(저장 값 없음)").strip().split(", "):
            yield _Row(path, f"{table}.{name}", "저장 값 없음", "store", ref=_store_ref(path, f"{table}.{name}"), keyed=True, weak=True)
        return
    found = list(_COLUMN.finditer(columns))
    if not found:
        yield _stored(path, table, columns)
    for m in found:
        yield _stored(path, f"{table}.{m['name']}", m["value"] + (m["note"] or ""))


def _stored(path: str, name: str, value: str, keyed: bool = True, more: str = "") -> _Row:
    text = _REASON.sub("", value)
    _, found = exposure.parts(name.rpartition(".")[2], text)
    ref = _store_ref(path, name if keyed else "")
    return _Row(path, name, value, "store", ref=ref, keyed=keyed, spans=tuple((start, end) for start, end, _ in found), asked=((0, len(text)),) if text else (), more=more)


def _store_ref(path: str, key: str = "") -> Ref:
    return (("tab", "stores"), ("path", path), ("key", key))


# ---------------------------------------------------------------------------- 로그와 클립보드
_LOGCAT = re.compile(r"\[(?P<name>.+?)\] \d\d-\d\d \d\d:\d\d:\d\d\.\d+\s+\d+\s+\d+ [VDIWEFAS][ /](?P<tag>.*?)[\s:]*: (?P<value>\S.*|)", re.S)
_SYSLOG = re.compile(r"\[(?P<name>.+?)\] (?:\w{3} +\d+ \d\d:\d\d:\d\d )?(?:\S+ )?(?P<tag>[^\s\[(]+)(?:\([^)]*\))?\[\d+\] <\w+>: (?P<value>.*)", re.S)
_CUT_LOG = re.compile(r"\[(?P<name>.+?)\] (?P<value>….*)", re.S)          # 줄이 길어 앞을 줄인 로그
_LOG_NOTE = re.compile(r"(?:logcat 응답|프로세스 |비공개\(|수집된 로그 줄 없음|로그 표본|앱 로그)")
_CLIP = re.compile(r"(?:\d\d:\d\d:\d\d )?(?:현재 클립보드: |\[(?P<name>[^\]]+)\] )(?P<value>.*?)(?: \(label=(?P<label>[^()]*)\)| \(소유 [^()]*\))*$", re.S)


def _log(run: _Run, line: str) -> Iterable[_Row] | None:
    m = _LOGCAT.match(line) or _SYSLOG.match(line)
    if m is None and (m := _CUT_LOG.match(line)) is None:
        return None if _LOG_NOTE.match(line) else [_split("기기 로그", line, "log", name="로그")]
    return [_Row(f"기기 로그 {m.groupdict().get('tag', '').strip()}".rstrip(), m["name"], m["value"], "log", spans=_free(m["value"]), asked=_asked(m["value"]))]


def _clipboard(run: _Run, line: str) -> Iterable[_Row] | None:
    m = _CLIP.match(line.strip())
    value = m["value"] if m else ""
    if not value or value.startswith("(비어 있음") or re.match(r"텍스트 (?:\d+자|항목 없음)", value):
        return None
    name = m["name"] or m["label"] or "복사한 글"
    _, found = exposure.parts(name, value)
    spans = tuple((start, end) for start, end, _ in found)
    return [_Row("클립보드", name, value, "log", spans=_free(value) or spans if m["name"] else spans or _free(value))]          # 규칙의 이름은 값의 이름이 아니다


# ---------------------------------------------------------------------------- 매니페스트와 앱 설정 파일
MANIFEST = "AndroidManifest.xml"
_FILE_HEAD = re.compile(r"^\S.*?\.(?:xml|apk|aab)(?:[!/][^:]*)?(?: \([^()]*\))?: (?=\S)")
_COMPONENT = re.compile(r"\[(?P<kind>activity|activity-alias|service|receiver|provider)\] (?P<name>\S+) ?(?P<value>.*)", re.S)
_COMPONENT_KO = {"activity": "화면", "activity-alias": "화면", "service": "서비스", "receiver": "알림 수신", "provider": "데이터 제공"}
_NAMED_FILE = re.compile(r"(?:NSC 파일|경로 파일|규칙 파일): (?P<path>.+?)(?: \([^()]*\))?$")
_TAG = re.compile(r"\S+: <(?P<name>[\w\-]+)(?P<value>.*)", re.S)
_ABSENT = {"None": "지정 없음", "-": "없음", "True": "true", "False": "false"}


def _settings(run: _Run, line: str) -> Iterable[_Row] | None:
    """manifest.* 의 줄. 규칙 파일의 이름이 나오면 뒤의 줄은 그 파일의 내용이다."""
    if m := _NAMED_FILE.match(line.strip()):
        run.place = _base(m["path"])
        return None
    text = _FILE_HEAD.sub("", line.strip(), count=1)
    place = run.place if line[:1] == " " or text == line.strip() else MANIFEST
    if m := _COMPONENT.match(text):
        return [_Row(MANIFEST, f"{_short(m['name'])} ({_COMPONENT_KO[m['kind']]})", m["value"] or m["name"], "manifest", "pass" if _SAFE.search(text) else "",
                     keyed=True, weak=run.check == "manifest.fileprovider")]
    if re.match(r"(?:컴포넌트|provider) \d+개|총 권한 ", text):
        return None
    if parse := _ASSIGNED.get(run.check):
        return parse(run, text)
    if text.startswith("<"):                            # 경로 파일의 항목. 넓은 항목은 `클래스: <root-path> …` 줄에서 판정한다
        return None
    if m := _TAG.match(text):
        return [_Row(place or MANIFEST, m["name"], f"<{m['name']}{m['value']}", "manifest", "review" if "확인" in text else "")]
    row = _split(place or MANIFEST, text, "manifest")
    return [row._replace(name=_short(row.name)) if row.name.count(".") > 1 and row.name[:7] != "android" else row]


def _short(name: str) -> str:
    return name.rpartition(".")[2] or name


def _pairs(text: str) -> dict[str, str]:
    return dict(re.findall(r"(?:^|, )(\w+)=([^,\s]+)", text))


def _backup(run: _Run, text: str) -> Iterable[_Row]:
    values = _pairs(text)
    if "allowBackup" not in values:
        return [_split(run.place or MANIFEST, text, "manifest", weak=not re.match(r"(?:cloud-backup|device-transfer|adb backup)[(:]", text))]
    rules = [k for k in ("dataExtractionRules", "fullBackupContent") if values.get(k, "-") != "-"]
    off = values["allowBackup"] == "false"
    return [_Row(MANIFEST, "allowBackup", values["allowBackup"], "manifest", "pass" if off else ""),
            *(_Row(MANIFEST, k, values[k], "manifest", weak=True) for k in rules), *([] if rules or off else [_Row(MANIFEST, "백업 규칙", "없음", "manifest")])]


def _cleartext(run: _Run, text: str) -> Iterable[_Row]:
    values = _pairs(text)
    shown = _ABSENT.get(values.get("usesCleartextTraffic", ""), values.get("usesCleartextTraffic", ""))
    if not shown:
        return [_split(MANIFEST, text, "manifest")]
    return [_Row(MANIFEST, "usesCleartextTraffic", shown if shown != "지정 없음" else f"{shown}, targetSdk {values.get('targetSdk', '?')}", "manifest",
                 weak=shown == "지정 없음" and run.status != "fail")]


def _debuggable(run: _Run, text: str) -> Iterable[_Row]:
    m = re.search(r'debuggable="?(\w+)', text)
    return [_Row(MANIFEST, "android:debuggable", _ABSENT.get(m[1], m[1]), "manifest")] if m else [_split(MANIFEST, text, "manifest")]


def _sdk(run: _Run, text: str) -> Iterable[_Row]:
    name = "minSdk" if run.check == "manifest.min_sdk" else "targetSdk"
    m = re.search(rf"\b{name}=(\d+)(?: ?(\(Android [^()]*\)))?", text)
    return [_Row(MANIFEST, name, " ".join(filter(None, m.groups())), "manifest")] if m else [_split(MANIFEST, text, "manifest")]


_NSC_KINDS = (("cleartext", "cleartextTrafficPermitted="), ("user_anchors", "사용자 CA 신뢰"), ("user_anchors", "실제 적용됨"),          # android_extra 의 문제 구분 → 줄
              ("expired", "pin-set 만료"), ("expired", "pin-set expiration"), ("expired", "pin 값 없음"))
_NSC_DOUBT = re.compile(r"만료 임박|pin 값 없음|(?:검증|ECH) 해제|주소만 해당")                       # 취약의 이유는 아니지만 확인할 것이 있는 줄


def _nsc(run: _Run, text: str) -> Iterable[_Row] | None:
    """NSC 의 줄. 항목마다 보는 약점이 다르므로(NSC_WEAKNESS) 다른 약점의 줄은 관찰로만 남긴다."""
    if text.startswith("networkSecurityConfig=@"):
        return None
    row = _split(run.place or MANIFEST, text, "manifest", name="보안 설정")
    if text.startswith("cleartextTrafficPermitted="):
        row = row._replace(name="평문 허용", value=text.partition(": ")[2] or text)
    seen = run.rules[0]
    if text.startswith(("pin-set: ", "피닝 대상 도메인")):          # 만료가 취약인 결과에서는 고정한 인증서가 있다는 사실이 양호의 근거가 아니다
        return [row._replace(weak=True) if run.status == "fail" and seen in ("", "expired") else row._replace(status="pass")]
    if _NSC_DOUBT.search(text):
        row = row._replace(status="review")
        if "해제" in text:                                  # 어느 항목에서나 확인할 설정이다
            return [row]
    kind = next((kind for kind, mark in _NSC_KINDS if mark in text), "")
    return [row._replace(weak=not kind or seen not in ("", kind))]


_ASSIGNED: dict[str, Parser] = {"manifest.allow_backup": _backup, "manifest.cleartext": _cleartext, "manifest.debuggable": _debuggable,
                                "manifest.target_sdk": _sdk, "manifest.min_sdk": _sdk, "manifest.nsc": _nsc}


# ---------------------------------------------------------------------------- 설치된 앱과 점검 휴대폰
def _package(run: _Run, line: str) -> Iterable[_Row] | None:
    """adb.debuggable, adb.allow_backup: 설치된 앱의 플래그 가운데 이 점검이 보는 것."""
    wanted = {"adb.debuggable": "DEBUGGABLE", "adb.allow_backup": "ALLOW_BACKUP"}[run.check]
    if line.startswith("flags="):
        on = wanted in line.removeprefix("flags=").split()
        return [_Row("설치된 앱", "flags", wanted if on else f"{wanted} 없음", "device", "" if on else "pass")]
    if "jdwp 목록에 포함" in line:
        return [_split("설치된 앱", line, "device")]
    return None


def _environment(run: _Run, line: str) -> Iterable[_Row] | None:
    """루팅, 에뮬레이터, 조작 도구의 흔적. 앱이 그 환경에서 실행된 것을 확인한 때(취약)에만 앱의 결함을 가리키므로 그 행이 먼저이다."""
    runs = line.startswith("앱 프로세스")
    if run.status != "fail" and runs:
        return None
    return [_split("점검 휴대폰", line.strip(), "device", weak=run.status != "fail", name="열린 포트" if line.startswith("TCP ") else "확인 내용")._replace(lead=runs)]


_WINDOW = re.compile(r"(?:Window #\d+ )?(?:Window\{\S+ \S+ )?(?P<name>[^{}]+?)\}?:? ?→ (?P<value>.+)")


def _window(run: _Run, line: str) -> Iterable[_Row] | None:
    if line.startswith(("현재 포커스", "정보")):
        return None
    m = _WINDOW.match(line)
    if m is None:
        return [_split("화면", line, "device")]
    value = m["value"].removeprefix("FLAG_SECURE ")
    return [_Row(f"화면 {_short(_base(m['name'])) if '/' in m['name'] else m['name']}", "FLAG_SECURE", value, "device", "pass" if value == "설정" else "")]


def _webview(run: _Run, line: str) -> Iterable[_Row] | None:
    text = line.strip()
    if m := re.match(r"페이지: (?P<name>.*) \((?P<value>[^()]*)\)(?: \[[^\]]*\])?$", text):
        return [_Row("열린 웹 페이지", m["name"].strip(" -") or "제목 없음", m["value"].strip(" -") or "주소 없음", "device", spans=_free(m["value"]))]
    if m := re.match(r"DevTools 소켓: (?P<value>\S+)", text):
        return [_Row("실행 중인 앱", "연결 통로", m["value"], "device")]
    return None


# ---------------------------------------------------------------------------- 라이브러리와 서명
_COORD = re.compile(r"(?P<name>[^\s@]+)@(?P<version>[^:()]+?)(?:: (?P<ids>.+)| \((?P<source>.+)\))$")
_SCA_NOTE = re.compile(r"조회 \d+건|\((?:버전|컴포넌트)|버전 미상\(미조회\)")


def _component(run: _Run, line: str) -> Iterable[_Row] | None:
    """sca.osv: 알려진 취약점이 있는 라이브러리는 취약. 목록에만 있는 것은 등록된 취약점이 없거나 조회하지 못한 라이브러리여서 관찰로 남긴다."""
    if _SCA_NOTE.match(line):
        return None
    m = _COORD.match(line)
    if m is None:
        return [_split("앱에 든 라이브러리", line, "other", name="라이브러리")]
    place = re.split(r", ", m["source"])[1:2] if m["source"] else []
    value = f"{m['name']}@{m['version']}" + (f": {m['ids']}" if m["ids"] else "")
    return [_Row(_base(place[0]) if place else "앱에 든 라이브러리", re.split(r"[:/]", m["name"])[-1], value, "other", "" if m["ids"] else "review", weak=not m["ids"])]


def _library(run: _Run, line: str) -> Iterable[_Row] | None:
    """apk.native_libs: 보호 기능이 빠진 라이브러리만 확인할 근거로 센다."""
    label, colon, text = line.partition(": ")
    if not colon or not label or label.startswith("("):
        return None
    return [_Row(_base(label), "보호 기능", text, "other", weak=label not in run.rules)]


def _signature(run: _Run, line: str) -> Iterable[_Row] | None:
    """apk.signing_cert: 취약의 이유는 인증서의 주체이다. 인증서를 읽지 못했다는 줄은 관찰로만 남긴다."""
    return None if line.startswith("minSdk ") else [_split("앱 서명", line, "other", weak=not line.startswith("서명자" if run.status == "fail" else "서명"))]


_TLS_HOST = re.compile(r"(?P<host>\S+:\d+|'[^']*'): ?(?P<value>.+)|(?P<host2>\S+:\d+) (?P<value2>.+)")


def _tls(run: _Run, line: str) -> Iterable[_Row] | None:
    if line.startswith("프록시 경유"):
        return None
    if line[:1] != " " and (m := _TLS_HOST.match(line)):
        run.place = m["host"] or m["host2"]
        value = m["value"] or m["value2"]
        good = value.startswith("기본 협상")
        return [_Row(run.place, "기본 협상" if good else "인증서", value.removeprefix("기본 협상 "), "other", "pass" if good else "review")]
    row = _split(run.place or "서버", line.strip(), "other")
    if "협상 성공" in line or "만료 임박" in line:
        return [row]
    return [row._replace(status="pass" if "거부" in line else "review", weak=True)]


# ---------------------------------------------------------------------------- 후킹
_EVENT = re.compile(r"\[\d\d:\d\d:\d\d\](?: 복원\+신규| 복원)?(?: 신규)? (?P<body>.+?)(?: ×\d+(?: \(복원 \d+건 포함\))?)?$", re.S)
_TAGS = re.compile(r" \[(?P<tags>[^\[\]]+(?:\[[^\[\]]*\][^\[\]]*)*)\]$")
_CALL = re.compile(r"(?P<api>[+-]\[[^\]]+\]|[^\s(]+(?:\([A-Za-z]\w*\)(?=\())?)\((?P<rest>.*)", re.S)          # completionHandler(결정)(인자)
_VERDICT = re.compile(r"판정 메시지\((?P<status>\w+)\) (?P<value>.+?)(?: \((?P<api>[+-]\[[^\]()]+\]?|[^\s()]+)\)?)?(?: \[[a-z][\w\-]*(?:, [^\[\]]+)*\])?$", re.S)
_HOOK_NOTE = re.compile(r"\[(?!\d\d:)|(?:세션 |복원 세션|앱 프로세스 종료|스크립트 판정|우회 스크립트|고유 이벤트|대상 API|프로브 |프로세스 종료|flow\.\*)")
_KEYED_CALL = re.compile(r"(?:put|set|add|insert|append)\w*|header")
_KEY = re.compile(r"[\w가-힣][\w가-힣.\- ]{0,79}")
_NAMED_ARG = re.compile(r"(?P<name>[A-Za-z_]\w*)=(?P<value>.*)", re.S)
_ENTRY = re.compile(r"key=(?P<name>.+?), value=(?P<value>.*?)(?:, (?:suite|type)=.*)?$", re.S)          # iOS 저장 스크립트
_ITEM_NAME = re.compile(r"(?:^|, )(?:service|account|alias)=(?P<value>.*?)(?=, \w+=|$)", re.S)              # 키체인·키 저장소의 항목을 가리키는 이름. 저장한 값이 아니다
_HOOK_REASON = re.compile(rf", (?:{'|'.join(map(re.escape, (*android_storage.VALUE_NOTES, *adb.DOUBT_NOTES)))})$")          # 후킹 스크립트가 마지막 인자로 적은 까닭
_LAST_PAIR = re.compile(r"(?:^|[,\s])[\w가-힣][\w가-힣.\- ]{0,63}=(?P<value>[^,]+)$")
_COPIED = re.compile(r", text=(?P<value>.*?)(?=, \w+=|$)", re.S)                                          # iOS 붙여넣기 스크립트
UNDETERMINED = "undetermined"
# 보호 기능이 적용된 기록. 점검은 확인할 이벤트로 남기지만 결함을 의심할 근거는 아니다. 키체인은 값을 암호화하는 저장소이고, 보호가 약한 항목에는 다른 태그가 붙는다
_GUARD_TAGS = frozenset({"keychain", "pin-ok", "pin-config", "pin-fail", "secure-set", "overlay-protection", "cover-added", "root-hidden", "rationale", "secure-enclave",
                         "user-presence", "capture-check", "screenshot-observer"})
_AUTHENTICATED = re.compile(r"\b(?:GCM|CCM|EAX|SIV)\b|Poly1305", re.I)
# 이벤트 태그 → 이름 칸에 적는 말. 앞에 있는 태그가 먼저이다
_TAG_NAMES = {
    "broken-alg": "암호 방식", "ecb": "암호 방식", "ecb-default": "암호 방식", "iv-null": "초기값", "iv-fixed": "초기값", "iv-reuse": "초기값", "iv-seen": "초기값",
    "raw-key": "암호 키", "keystore-param": "암호 키", "key-multiuse": "암호 키", "cipher": "암호 방식", "crypto-op": "암호화", "weak-hash": "해시 방식",
    "insecure-random": "난수 생성", "secure-random": "난수 생성", "hostname-verifier-true": "주소 검사", "accept-all": "인증서 검사", "proceed": "인증서 오류 무시",
    "custom-tm": "인증서 검사", "pin-ok": "인증서 고정", "pin-fail": "인증서 고정", "pin-config": "인증서 고정", "trust-eval": "인증서 검사", "auth-header": "인증 헤더",
    "cleartext": "평문 접속", "plain-socket": "평문 접속", "weak-tls": "통신 암호화 버전", "url": "접속 주소", "connect": "접속 주소", "clipboard": "복사한 글",
    "pasteboard": "복사한 글", "external": "공용 저장 공간의 파일", "app-specific": "앱 전용 폴더의 파일", "file-create": "만든 파일", "sqlite-write": "DB 저장", "file-write": "파일 저장",
    "keychain": "키체인", "content-load": "여는 주소", "file-load": "여는 주소", "webview-setting": "웹 화면 설정", "bridge": "연결 통로", "biometric": "생체 인증",
    "event-bound": "생체 인증", "root-check": "루팅 검사", "emu-check": "에뮬레이터 검사", "dbg-check": "디버거 검사", "hook-check": "조작 도구 검사",
    "advertising-id": "광고 ID", "hardware-id": "기기 고유 번호", "install-id": "설치 식별자", "account": "계정 정보", "sdk-call": "외부 SDK 호출",
    "permission-request": "권한 요청", "deeplink": "받은 링크", "implicit": "보낸 인텐트", "input-type": "입력란", "hierarchy": "화면 구성", "log": "로그"}


def _hook(run: _Run, line: str) -> Iterable[_Row] | None:
    m = _EVENT.match(line)
    if m is None:
        return None if _HOOK_NOTE.match(line) else [_split("후킹", line, "hook", weak=True)]
    ref = _hook_ref(run)
    if v := _VERDICT.match(m["body"]):
        return [_Row(_short_api(v["api"]) if v["api"] else "후킹 스크립트", "스크립트 판정", v["value"], "hook", _capped(v["status"], run.status), ref, spans=_free(v["value"]))]
    body, tags = m["body"], []
    if t := _TAGS.search(body):
        body, tags = body[:t.start()], t["tags"].split(", ")
    c = _CALL.match(body)
    if c is None:
        return [_Row("후킹", "호출", body, "hook", ref=ref, spans=_free(body))]
    args, arrow, ret = c["rest"].rpartition(") → ")
    args = args if arrow else c["rest"].removesuffix(")")
    status, weak = _hook_status(run, tags, args)
    reason = _HOOK_REASON.search(args)
    args = args[:reason.start()] if reason else args
    name, value, spans = _call(c["api"], args, ret if arrow else "", tags)
    asked: tuple[tuple[int, int], ...] = ()
    said = reason.group() if reason else ""
    judged = said or any(tag.endswith("sensitive") for tag in tags)          # 그 밖의 행은 값이 아니라 호출의 이야기이다
    if value and judged and not spans and (android_storage.MASKED_NOTE in said or not exposure.hidden(value)):
        pair = _LAST_PAIR.search(value)
        asked = _asked(value) or (pair.span("value") if pair else (0, len(value)),)
    return [_Row(_short_api(c["api"]), name, value + said, "hook", status, ref, weak=weak, spans=spans, asked=asked)]


def _hook_ref(run: _Run) -> Ref | None:
    """이벤트 줄의 순서에 맞는 `세션:번호` (자료의 event_refs). 없으면 연결하지 않는다."""
    refs, at, run.count = run.rules[-1], run.count, run.count + 1
    return (("tab", "hooks"), ("ref", refs[at])) if at < len(refs) else None


def _hook_status(run: _Run, tags: list[str], args: str) -> tuple[str, bool]:
    """(판정, 관찰만 한 이벤트인지). hook._Rules.classify 와 같은 순서이다. 항목의 판정보다 나쁘게 적지 않는다."""
    fails, reviews, passes, other, pattern, _ = run.rules
    if not fails.isdisjoint(tags):
        return _capped("fail", run.status), False
    if any(tag.startswith("패턴:") for tag in tags):
        return _capped(pattern, run.status), False
    if asked := reviews.intersection(tags):
        return _capped("review", run.status), _guarded(asked, args)
    if UNDETERMINED not in tags and not passes.isdisjoint(tags):
        return "pass", True
    return ("pass" if other == "pass" and UNDETERMINED not in tags else _capped("review", run.status)), True


def _guarded(tags: frozenset[str], args: str) -> bool:
    """확인할 태그가 모두 보호 기능의 기록인지: 피닝 적용, 화면 가림, 변조를 검사하는 암호 방식, 조건을 끄지 않은 키 설정."""
    rest = tags - _GUARD_TAGS
    if not tags.isdisjoint(("cover-added", "root-hidden")):
        rest -= {"background"}
    return not rest or rest == {"keystore-param"} and "false" not in args or rest == {"cipher"} and _AUTHENTICATED.search(args) is not None


def _capped(status: str, limit: str) -> str:
    return max(status, limit, key=lambda s: STATUS_ORDER.get(s, 1))


def _copied(label: str, text: str, judged: bool) -> tuple[tuple[int, int], ...]:
    """복사한 글의 드러난 구간. 후킹 스크립트가 민감한 값으로 본 글(sensitive)은 이름으로 알 수 없어도 전체가 드러난 값이다."""
    _, found = exposure.parts(label, text)
    return tuple((start, end) for start, end, _ in found) or (((0, len(text)),) if judged and exposure.readable(text) else ())


def _call(api: str, args: str, ret: str, tags: list[str]) -> tuple[str, str, tuple[tuple[int, int], ...]]:
    """호출의 (이름, 값, 드러난 구간). 키와 값을 넘기는 호출은 키가 이름이고, 로그는 태그가 이름이다."""
    method = re.split(r"[.\s:\]]", api.rstrip("]"))[-1] or api
    head, comma, tail = args.partition(", ")
    named = _NAMED_ARG.match(head)
    if args and not comma and named is None and _KEY.fullmatch(args) and (method.startswith("put") or "forKey:" in api):
        return args, "값 기록 없음", ()
    if comma and named is None and _KEY.fullmatch(head) and _KEYED_CALL.fullmatch(method):
        _, found = exposure.parts(head, tail)
        return head, tail, tuple((start, end) for start, end, _ in found) or _free(tail)
    if m := _ENTRY.match(args):
        _, found = exposure.parts(m["name"], m["value"])
        return m["name"], m["value"], tuple((start, end) for start, end, _ in found)
    if comma and "log" in tags and named is None:
        return head, tail, _free(tail)
    if named and named["name"] == "label" and comma:       # setPrimaryClip(label=otp, 복사한 글, items=1)
        text = re.split(r", \w+=", tail)[0]
        return named["value"], tail, _copied(named["value"], text, "sensitive" in tags) or _free(tail)
    if m := re.search(rf"(?:^|, ){re.escape(method)}=(?P<value>[^,]*)$", args):
        return method, m["value"], ()
    name = next((label for tag, label in _TAG_NAMES.items() if tag in tags), "호출 내용")
    value = f"{args} → {ret}" if args and ret else args or ret or f"{method}()"
    m = _COPIED.search(args) if "sensitive" in tags else None
    names = [m.span("value") for m in _ITEM_NAME.finditer(args)]
    spans = tuple((start, end) for start, end in _free(value) if not any(first <= start and end <= last for first, last in names))
    return name, value, spans or ((m.span("value"),) if m and exposure.readable(m["value"]) else ())


# ---------------------------------------------------------------------------- 트래픽
_FLOW = re.compile(r"\[\d\d:\d\d:\d\d\](?: 신규)? (?P<kind>HTTP|WebSocket|TCP|TLS 협상|TLS 실패) (?P<target>.+?) → (?P<result>.*?)(?: \| (?P<detail>.*?))?"
                   r"(?: ×\d+)?(?: \(귀속=[^()]*\)?)?$", re.S)
_URL = re.compile(r"(?:(?P<method>[A-Z]+) )?(?:(?P<scheme>[a-z]+)://)?(?P<host>\[[^\]]*\](?::\d+)?|[^/?#\s]*)(?P<path>[^?#]*)(?P<query>.*)", re.S)
_SENT = re.compile(r"(?P<party>1차|제3자)(?: \| 마커 (?P<marker>.*?))?(?: \| \[(?P<desc>.+?)\] (?P<place>[^:\[\]]+): (?P<value>.*))?$", re.S)
_HOST = re.compile(r"\[호스트\] (?P<host>\S+) (?P<facts>.*?)(?: \| (?P<status>fail|review|pass): (?P<value>.*))?$", re.S)
_CANDIDATE = re.compile(r"인가 누락 후보 URL: (?P<url>.+?)(?: \(플로우 (?P<ids>[^()]*)\))?$", re.S)
_REUSED = re.compile(r"로그아웃 요청 \d+건, 동일 토큰 재사용 2xx [1-9]")
_TLS_FLOOR = re.compile(r"프록시 최소 버전 .*기준 (?P<version>TLSv[\d.]+)")
_WEAK_CIPHER = re.compile(rf"cipher=\S*(?:{DEFAULT_WEAK_CIPHERS})")
_BAD_FLAGS = ("cleartext", "ws_cleartext", "tls_legacy", "weak_cipher", "token_in_url", "basic_auth", "jwt_alg_none", "jwt_no_exp")
_WARN_FLAGS = ("cookie_insecure", "cookie_nohttponly", "cookie_nosamesite", "no_store_missing", "pii", "marker", "consent_before")
_DEFAULT_PORTS = {"http": ":80", "https": ":443", "ws": ":80", "wss": ":443"}


def _flow(run: _Run, line: str) -> Iterable[_Row] | None:
    if m := _FLOW.match(line):
        return [_request(run, m)]
    if m := _TLS_FLOOR.match(line):
        run.place = m["version"]
        return None
    if (m := _HOST.match(line)) and m["host"] != "외":
        return [_host(run, m)]
    if m := _CANDIDATE.match(line):
        first = (m["ids"] or "").split(", ")[0]
        where, _ = _address(m["url"])
        return [_Row(where, "인가 누락 후보", m["url"], "flow", "review", _flow_ref(first), spans=_free(m["url"]))]
    if line.startswith(("추가 결함", "추가 관찰", "서버 구간 TLS")) or _REUSED.match(line):
        return [_split("통신 기록", line, "flow", weak=line.startswith("추가 관찰"))._replace(status="" if line.startswith("추가 결함") else "review")]
    return None


def _address(target: str) -> tuple[str, str]:
    """요청 대상 → (위치, 전체 주소). 위치에는 방식과 기본 포트, 질의를 적지 않는다."""
    m = _URL.match(target)
    if m is None:
        return target, target
    port = _DEFAULT_PORTS.get(m["scheme"] or "", "")
    host = m["host"].removesuffix(port) if port else m["host"]
    where = f"{m['method']} {host}{m['path']}" if m["method"] else host + m["path"]
    return where, f"{m['scheme']}://{host}{m['path']}{m['query']}" if m["scheme"] else host + m["path"] + m["query"]


def _flow_ref(flow_id: str) -> Ref | None:
    return (("tab", "flows"), ("id", flow_id)) if flow_id else None


def _request(run: _Run, m: re.Match[str]) -> _Row:
    """요청 한 줄. 줄의 순서가 자료의 flow_ids 와 같으므로 같은 자리의 번호로 연결한다."""
    ids, at, run.count = run.rules, run.count, run.count + 1
    where, url = _address(m["target"])
    row = _Row(where, "", url, "flow", ref=_flow_ref(ids[at] if at < len(ids) else ""))
    detail = m["detail"] or ""
    if run.check == "flow.sensitive" and (s := _SENT.match(detail)):
        name = f"{s['desc']} ({s['place']})" if s["desc"] else f"마커 {s['marker']}" if s["marker"] else "전송 데이터"
        value = s["value"] or url
        return row._replace(name=name, value=value, spans=_free(value))
    if run.check == "flow.update":
        return row._replace(name="버전 확인", value=f"{detail}, {url}" if detail else url, weak=run.status == "review" and "요청 필드 -" in detail, spans=_free(url))
    if m["kind"] == "TLS 협상":
        old = any(f"client={v} " in f"{detail} " for v in _legacy_set(run.place or "TLSv1.2"))
        return row._replace(name="통신 암호화 버전", value=detail or m["result"], status="" if old else _capped("review", run.status), weak=not old and not _WEAK_CIPHER.search(detail))
    if m["kind"] == "TLS 실패":                         # 앱이 가로챈 연결을 거부한 기록이다. 피닝의 판정은 호스트 줄에 있다
        return row._replace(name="연결 거부", value=m["result"], status="pass", weak=True)
    tags = detail.split(", ")
    if run.check == "flow.pinning" and "decrypted" in tags:          # 여기서는 내용이 보였다는 사실이 근거이다. 요청의 다른 문제는 그 항목에 적힌다
        return row._replace(name="복호화된 요청", spans=_free(url))
    flags = [f for f in (*_BAD_FLAGS, *_WARN_FLAGS) if f in tags]
    name = ", ".join(FLAG_KO[f] for f in flags) or ("복호화된 요청" if "decrypted" in tags else "요청")
    return row._replace(name=name, status="" if any(f in _BAD_FLAGS for f in flags) else _capped("review", run.status), weak=not flags, spans=_free(url))


def _host(run: _Run, m: re.Match[str]) -> _Row:
    facts, status = m["facts"], m["status"]
    if run.check == "flow.pinning" and not status:          # 다른 신뢰 조건의 관측을 참고로 적은 줄
        return _Row(m["host"], "인증서 고정", facts, "flow", _capped("review", run.status), weak=True)
    if status:                                          # flow.pinning: 복호화된 요청이 없는 확인필요는 관측이 모자란다는 뜻이다
        seen = not re.search(r"복호화 0건", facts)
        return _Row(m["host"], "인증서 고정", m["value"], "flow", _capped(status, run.status), weak=status == "review" and not seen, lead=True)
    kind = re.search(r"분류=(\w+)", facts)
    tracked = "미선언" in facts
    label = HOST_CLASS_KO.get(kind[1], kind[1]) if kind else ""
    return _Row(m["host"], "추적 서버" if "추적" in facts else "접속 서버", facts.replace(kind[0], label) if kind else facts, "flow",
                "pass" if "선언됨" in facts else "" if tracked else _capped("review", run.status), weak=not tracked and (not kind or kind[1] != "ip_literal"))


# ---------------------------------------------------------------------------- 점검 이름 → 읽는 방법
def _all_notes(run: _Run, line: str) -> Iterable[_Row] | None:
    return None


_BUNDLE_NOTE = r"entitlements (?:출처|\d+개)|프로비저닝 프로파일|번들:|빌드 환경|아키텍처|등록 기기|LC_RPATH|범위: |실행파일: |문자열 미확인|이름의 존재만"
PARSERS: dict[str, Parser] = {
    "source.grep": _code, "ios.binary_strings": _code, "secrets.scan": _secret,
    "source.obfuscation": _plain("앱 코드", "code", r"원래 이름 유지|매니페스트|앱 패키지 경로", name="클래스 이름"),
    "source.sdk_inventory": _plain("앱에 든 라이브러리", "other", r"\((?:총|실행)", weak=True, name="라이브러리"),
    "sca.osv": _component, "apk.native_libs": _library,
    "apk.signing_cert": _signature, "net.tls_scan": _tls,
    "adb.prefs_plaintext": _storage, "adb.sqlite_scan": _storage, "adb.file_permissions": _storage, "ios.storage_scan": _storage,
    "adb.logcat_sensitive": _log, "ios.syslog_sensitive": _log, "adb.clipboard": _clipboard,
    "adb.debuggable": _package, "adb.allow_backup": _package, "adb.flag_secure": _window, "adb.webview_debug": _webview,
    "adb.root_detection": _environment, "adb.emulator_detection": _environment, "adb.frida_detection": _environment, "ios.jailbreak_detection": _environment,
    "adb.device_info": _all_notes, "adb.proxy_settings": _all_notes, "adb.screenshot": _all_notes, "ios.device_info": _all_notes, "ios.screenshot": _all_notes,
    "ios.plist_ats": _plain("Info.plist", "manifest", strong=r" → (?!iOS 10 이상에서 무시됨|.*확인 불가$)", bad=r"ATS 비활성화|평문 HTTP 통신 허용|TLS 1\.2 미만"),
    "ios.plist_url_schemes": _plain("Info.plist", "manifest", name="URL 스킴"),
    "ios.entitlements": _plain("entitlements", "manifest", _BUNDLE_NOTE, strong=r"비공개\(|디버거 연결 허용|^\[", bad="get-task-allow=true|=NSFileProtectionNone"),
    "ios.privacy_manifest": _plain("PrivacyInfo.xcprivacy", "manifest", strong=" → ", bad=r"xcprivacy 없음|Required Reason API 심볼: (?!없음)"),
    "ios.binary_protections": _plain("실행 파일", "other", _BUNDLE_NOTE, only=" → ", bad="(?:미적용|심볼 없음) → "),
    "ios.bundle_inventory": _plain("앱 번들", "other", _BUNDLE_NOTE, strong=" → |잔존")}
_FAMILIES: tuple[tuple[str, Parser], ...] = (("hook.", _hook), ("flow.", _flow), ("manifest.", _settings))
_ANY = _plain("점검 결과", "other", weak=True)


def _parser(check: str) -> Parser:
    return PARSERS.get(check) or next((parser for head, parser in _FAMILIES if check.startswith(head)), _ANY)


# ---------------------------------------------------------------------------- 결과 → 행
def _get(source: Any, name: str, default: Any = None) -> Any:
    value = source.get(name, default) if isinstance(source, dict) else getattr(source, name, default)
    return default if value is None else value


def _status(state: Any) -> str:
    status = _get(state, "status", "pending")
    return str(getattr(status, "value", status))


def _facts(item: Any, state: Any) -> tuple[_Facts, ...]:
    """항목의 점검 순서대로 정리한 결과 (나온 것이 없는 검색은 제외). 화면 갱신마다 부르므로 값을 풀지 않고 그대로 옮긴다."""
    params: dict[str, Any] = {}
    for spec in _get(item, "checks", ()):
        if isinstance(spec, str):
            params.setdefault(spec, {})
        else:
            params.setdefault(str(_get(spec, "name", "")), _get(spec, "params", {}))
    results = _get(state, "results", {})
    names = [n for n in params if n in results] + [n for n in results if n not in params]
    return tuple(_Facts(name, status := str(row.get("status") or ""), tuple(map(str, row.get("evidence") or ())),
                        _rules(name, params.get(name, {}), row.get("data") or {}, item), str(row.get("summary") or "") if status == "fail" else "")
                 for name in names if isinstance(row := results[name], dict) and not row.get("quiet"))


def quiet_rows(state: Any) -> dict[str, dict[str, Any]]:
    """코드에서 찾아보았으나 나온 것이 없는 점검의 결과: 점검 이름 → 결과. 항목의 근거에서 빼고 '찾았으나 나오지 않은 것 N개' 로 접어 둔다."""
    return {name: row for name, row in _get(state, "results", {}).items() if isinstance(row, dict) and row.get("quiet")}


def _rules(check: str, params: dict[str, Any], data: dict[str, Any], item: Any) -> tuple[Any, ...]:
    if check == "manifest.nsc":
        return (NSC_WEAKNESS.get(str(_get(item, "id", ""))) or "",)
    if check in ("source.grep", "ios.binary_strings"):
        cap = _whole(params.get("max_hits"), 50)
        return str(params.get("mode") or ""), min(sum(_whole(n) for n in (data.get("counts") or {}).values()), cap), min(_whole(data.get("review_hits")), cap)
    if check.startswith("hook."):
        tags = (_names(params.get(key)) for key in ("fail_tags", "review_tags", "pass_tags"))
        pattern = "review" if params.get("pattern_status") == "review" else "fail"
        return *map(frozenset, tags), str(params.get("other_status") or "review"), pattern, _names(data.get("event_refs"))
    if check.startswith("flow."):
        return _names(data.get("flow_ids"))
    return _names(data.get("weak")) if check == "apk.native_libs" else ()


def _whole(value: Any, default: int = 0) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _names(value: Any) -> tuple[str, ...]:
    return tuple(map(str, value)) if isinstance(value, (list, tuple)) else ()


@lru_cache(maxsize=4096)
def _read(facts: _Facts) -> tuple[tuple[_Row, ...], tuple[str, ...]]:
    """점검 하나의 (행, 조건 줄)."""
    if facts.status in ("skip", "error"):
        return (), facts.evidence
    run, parse = _Run(facts), _parser(facts.check)
    found: list[_Row] = []
    aside: list[str] = []
    stack = facts.check.startswith("hook.")
    for line in facts.evidence:
        if stack and found and line.startswith("    "):         # 호출한 자리: 바로 앞 이벤트의 스택
            last = found[-1]
            found[-1] = last._replace(raw=f"{last.raw}\n{line}", frame=last.frame or line.strip())
        elif _NOTE.match(line) or (rows := parse(run, line)) is None:
            aside.append(line.strip())
        else:
            found += [_settled(row, line, facts) for row in rows]
    if facts.summary and all(row.status != "fail" for row in found):          # 값이 없다는 사실로 취약인 결과는 이유가 판정 문구에만 있다
        found.append(_settled(_Row("점검 결과", "판정", facts.summary, spans=_free(facts.summary), told=True), facts.summary, facts))
    return tuple(found), tuple(aside)


def _settled(row: _Row, line: str, facts: _Facts) -> _Row:
    """줄의 원문과 판정을 채운다. 판정은 점검의 결과보다 나쁘게 적지 않는다."""
    limit = facts.status if facts.status in STATUS_ORDER else "review"
    status = _capped(row.status or limit, limit)
    return row._replace(raw=line, check=facts.check, status="review" if row.weak and status == "fail" else status)


@lru_cache(maxsize=1024)
def _table(facts: tuple[_Facts, ...]) -> tuple[_Row, ...]:
    """항목의 행: 같은 값을 합치고 취약, 확인필요, 양호의 순서로 놓는다. 같은 판정에서는 제목을 바로 뒷받침하는 행과 드러난 값이 먼저이다."""
    merged = _fold_code(_merge(row for fact in facts for row in _read(fact)[0]))
    return tuple(sorted(merged, key=lambda row: (STATUS_ORDER.get("review" if row.told else row.status, 1), not row.lead, not row.spans, row.weak, not row.told,
                                                 _named_only(row))))


def _named_only(row: _Row) -> bool:
    """실행 파일에 이름이 있다는 것만 아는 행인지. 코드의 줄이나 앱의 동작보다 약한 근거이다."""
    return row.kind == "code" and row.ref is None


def _merge(rows: Iterable[_Row]) -> list[_Row]:
    """같은 자리의 같은 값을 한 행으로 합친다. 이름이 저장소의 키인 행은 키까지 같을 때만 합친다 (비밀번호와 비밀번호 확인은 다른 항목이다)."""
    out: list[_Row] = []
    values: dict[tuple[str, str], list[int]] = {}
    keys: dict[tuple[str, str], list[int]] = {}
    for row in rows:
        same = values.setdefault((row.where, row.value), [])
        cut = keys.setdefault((row.where, row.name), []) if row.kind in ("store", "manifest") and row.keyed else []
        hit = next((i for i in same if out[i].name == row.name or not (out[i].keyed and row.keyed)), None)
        if hit is None:
            hit = next((i for i in cut if (_cut_short if row.kind == "store" else _explained)(out[i].value, row.value)), None)
        if hit is not None:
            out[hit] = _joined(out[hit], row)
            continue
        same.append(len(out))
        cut.append(len(out))
        out.append(row)
    return out


def _cut_short(first: str, other: str) -> bool:
    """한쪽이 다른 쪽의 앞부분인지: JWT 규칙은 서명 앞까지만 잡고, 긴 값은 뒤를 줄여(…) 적는다."""
    short, long = sorted((first.removesuffix("…"), other.removesuffix("…")), key=len)
    return len(short) >= CUT_CHARS and long.startswith(short)


def _explained(first: str, other: str) -> bool:
    """같은 설정을 값만 적은 줄과 영향까지 적은 줄인지: `true` 와 `true → 디버거 연결 허용`."""
    short, long = sorted((first, other), key=len)
    return long.startswith(f"{short} → ")


def _joined(first: _Row, other: _Row) -> _Row:
    named = first if first.keyed or not other.keyed else other
    full = max(first, other, key=lambda row: len(row.value.removesuffix("…")))
    name = named.name if first.keyed or other.keyed or other.name in first.name.split(", ") else f"{first.name}, {other.name}"
    raw = first.raw if other.raw in first.raw.split("\n") else f"{first.raw}\n{other.raw}"
    status = min(first.status, other.status, key=lambda s: STATUS_ORDER.get(s, 1))
    spans = full.spans or (first.spans or other.spans if first.value == other.value else ())
    asked = full.asked or (first.asked or other.asked if first.value == other.value else ())
    return named._replace(name=name, value=full.value, status=status, weak=first.weak and other.weak, lead=first.lead or other.lead, spans=spans, asked=asked, raw=raw, more=first.more or other.more,
                          frame=first.frame or other.frame, ref=named.ref or first.ref or other.ref, check=first.check)


_VARIABLE = re.compile(r"(?P<name>[A-Za-z_$][\w$.\-]{0,63})(?=[^\w]*(?:(?:new|String|byte|char|getBytes)\W+)*$)")
_XML_NAME = re.compile(r'<[^<>]*\bname="(?P<name>[^"]+)"[^<>]*>[^<]*$')
_LINK_HEAD = re.compile(r"[A-Za-z][\w+.\-]*://\S*$")


def _variable(before: str) -> str:
    """코드에서 값 앞에 적힌 이름: XML 자원은 name 속성, 그 밖은 변수. 값이 주소 안에 있으면 주소의 앞을 본다."""
    m = _XML_NAME.search(before) or _VARIABLE.search(_LINK_HEAD.sub("", before))
    return m["name"] if m else ""


def _fold_code(rows: list[_Row]) -> list[_Row]:
    """secrets.scan 의 값과 그 값이 적힌 코드 줄(source.grep)이나 실행 파일의 문자열을 한 행으로 합친다. 이름은 값 앞에 적힌 변수이다."""
    lines: dict[str, list[int]] = {}
    for i, row in enumerate(rows):
        if row.check in ("source.grep", "ios.binary_strings"):
            lines.setdefault(row.where, []).append(i)
    if not lines:
        return rows
    gone: set[int] = set()
    out = list(rows)
    for i, row in enumerate(rows):
        if row.check != "secrets.scan" or not row.spans:
            continue
        for j in lines.get(row.where, ()):
            if j not in gone and (at := rows[j].value.find(row.value)) >= 0:
                gone.add(j)
                name = _variable(rows[j].value[:at])
                out[i] = _joined(out[i], rows[j]._replace(name=name or row.name, value=row.value, keyed=bool(name)))
    return [row for i, row in enumerate(out) if i not in gone]


# ---------------------------------------------------------------------------- 공개 함수
def rows(item: Any, state: Any, limit: int = ROW_LIMIT) -> list[dict[str, Any]]:
    """항목의 근거 표. 판정이 나쁜 행이 먼저, 같은 판정에서는 드러난 값이 먼저 나온다."""
    return [_shown(row) for row in _table(_facts(item, state))[:limit]]


def _shown(row: _Row) -> dict[str, Any]:
    """화면에 주는 행. exposed 는 그대로 드러난 값이 있는지, spans 는 칠할 자리이다. 드러난 값이 아니어도(해시, 공개용 키) 취약과 확인필요가 말하는 값은 칠한다."""
    marks = row.spans or (row.asked if row.status != "pass" else ())
    out = {"where": row.where, "name": f"{row.name} {row.more}".rstrip(), "value": row.value, "exposed": bool(row.spans), "spans": [list(s) for s in marks],
           "kind": row.kind, "check": row.check, "status": row.status, "ref": dict(row.ref) if row.ref else None, "raw": row.raw}
    return {**out, "frame": row.frame} if row.frame else out


def notes(item: Any, state: Any) -> list[str]:
    """점검 조건만 적은 증적 줄 (접근 방식, 이번 읽기, 스캔 라인). 실행하지 못한 점검의 줄도 여기에 넣는다."""
    facts = _facts(item, state)
    lines = [line for fact in facts for line in _read(fact)[1]] if _get(state, "results", {}) else [str(line).strip() for line in _get(state, "evidence", ())]
    return list(dict.fromkeys(line for line in lines if line))


def leads(item: Any, state: Any) -> int:
    """의심할 근거로 세는 행의 수 (payload 의 finding_count). 수동 점검표에서는 자동으로 찾은 단서로 보인다."""
    return sum(map(_counted, _table(_facts(item, state))))


def suspect(item: Any, state: Any) -> bool:
    """확인필요 항목에 의심할 근거가 있는지. 없으면 점검자가 직접 확인할 항목이다."""
    return _status(state) == "review" and leads(item, state) > 0


def lane(item: Any, state: Any) -> str:
    """항목이 보이는 곳: 결과 또는 수동 점검표. 점검표의 항목(manual_list)은 취약이거나 오류일 때만 결과이다. 의심할 근거(leads)는 항목을 옮기지 않고
    점검표에서 단서로 보인다. 판정이 바뀔 때마다 다시 정하므로 취약이 아니게 되면 점검표로 돌아간다."""
    listed = _get(item, "manual_list", False) is True and _status(state) not in ("fail", "error")
    return MANUAL if listed else RESULT


def split(pairs: Iterable[tuple[str, str]]) -> dict[str, dict[str, Any]]:
    """항목마다의 (lane, 상태) → 결과의 수와 수동 점검표의 수. 두 total 의 합은 전체 항목 수이다. left 는 점검자의 판정이 남은 항목이며 점검 중인 항목도 센다."""
    counts = {place: dict.fromkeys(STATUS_KO, 0) for place in (RESULT, MANUAL)}
    for place, status in pairs:
        counts[place][status] += 1
    shown, listed = counts[RESULT], counts[MANUAL]
    total, listed_total = sum(shown.values()), sum(listed.values())
    return {"results": {"counts": shown, "total": total, "applicable": total - shown["na"], "done": shown["pass"] + shown["fail"]},
            "manual_list": {"total": listed_total, "left": listed_total - listed["pass"] - listed["na"], "pass": listed["pass"], "na": listed["na"]}}


def _counted(row: _Row) -> bool:
    return row.status != "pass" and not row.weak


def headline(item: Any, state: Any, platform: str) -> str:
    """항목의 제목: 취약은 결함, 확인필요와 미점검은 확인할 것, 양호와 해당없음은 점검 항목의 이름."""
    status = _status(state)
    known = _known(str(_get(item, "id", "")), platform)
    title = "" if status in ("pass", "na") else known.get("title_fail" if status == "fail" else "title_review", "")
    return title or str(_get(item, "title", ""))


def order_key(item: Any, state: Any, platform: str = "android") -> tuple[Any, ...]:
    """먼저 고칠 순서: 심각도, 드러난 값의 수, 악용 난이도, 근거의 수, 항목 ID."""
    table = _table(_facts(item, state))
    severity = SEVERITY_ORDER.get(str(_get(item, "severity", "")), len(SEVERITY_ORDER))
    ease = _known(str(_get(item, "id", "")), platform).get("ease", UNKNOWN_EASE)
    return severity, -sum(bool(row.spans) for row in table), ease, -leads(item, state), str(_get(item, "id", ""))


def exposed_spans(text: str) -> list[list[int]]:
    """아무 글에서나 드러난 값의 구간 (후킹 인자, 통신 본문, 로그)."""
    return [[start, end] for start, end, _ in exposure.spans(text)]


def payload(item: Any, state: Any, platform: str) -> dict[str, Any]:
    """항목 목록의 한 줄에 필요한 값. 화면 갱신마다 모든 항목에 부르므로 표는 한 번만 만든다."""
    table = _table(_facts(item, state))
    first = next((row for row in table if row.spans or _counted(row)), None)
    risk = _known(str(_get(item, "id", "")), platform).get("risk", "")
    return {"headline": headline(item, state, platform), "risk": risk, "suspect": suspect(item, state), "lane": lane(item, state),
            "finding_count": leads(item, state), "exposed_count": sum(bool(row.spans) for row in table),
            "top": {"name": first.name[:TOP_CHARS], "value": _top_value(first), "exposed": bool(first.spans)} if first else None,
            "order": list(order_key(item, state, platform))}


def _top_value(row: _Row) -> str:
    """목록에 적을 값의 첫 부분. 드러난 값이 뒤쪽에 있으면 그 값부터 적는다."""
    start, end = next(iter(row.spans), (0, 0))
    return row.value[start if end > TOP_CHARS else 0:][:TOP_CHARS]


@lru_cache(maxsize=None)
def _known(item_id: str, platform: str) -> dict[str, Any]:
    return knowledge.explain(item_id, platform) or {}


__all__ = ["MANUAL", "RESULT", "exposed_spans", "headline", "lane", "leads", "notes", "order_key", "payload", "quiet_rows", "rows", "split", "suspect"]
