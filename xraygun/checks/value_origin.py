"""호출 대상이 만들어진 곳을 같은 파일 안에서 따라간다 (source.grep 의 patterns 원소 origin).

같은 호출도 대상 객체에 따라 약점이 되기도 하고 아니기도 한다 (평문 설정 파일과 암호화 저장소의 putString). Java·Kotlin 파일 하나에서
호출 앞의 식 → 변수·필드의 초기값과 대입(선언된 블록으로 같은 이름을 구분) → 같은 파일의 메서드가 돌려주는 식을 차례로 본다.
다른 곳에서 정해지는 값(생성자·메서드의 인자, 다른 파일에 있는 클래스의 필드)은 추정하지 않고 출처 미확인으로 둔다.
저장하는 값도 같은 방법으로 따라가 암호화·해시한 값인지 보고(sealed_keys), 어떤 조건에서만 실행되는 문장을 찾는다(only_if). 둘은 행의 harmless 가 쓴다.
호출의 인자는 거꾸로 따라간다(reached): 어떤 문자열 상수, 키의 바이트, 바깥에서 온 값이 그 인자에 닿는지 본다. patterns 원소의 where 와 harmless 가 쓴다.
"""
from __future__ import annotations

import bisect
import functools
import itertools
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Iterator, NamedTuple

WEAK, GUARDED, UNSEEN = "weak", "guarded", ""
MAX_STEPS = 8                         # 변수에서 변수로, 메서드에서 메서드로 따라가는 횟수
MAX_VALUES = 50_000                   # 파일 하나에서 풀어 보는 식의 수
MAX_NESTING = 40                      # 바깥 람다를 찾으며 지나는 블록 수
MAX_ASSIGNED = 50                     # 이름 하나에서 보는 대입의 수 (지역 변수는 호출 앞의 가까운 것부터)
_IDENT = r"[A-Za-z_$][\w$]*"
_NOT_TYPES = frozenset("return new else throw case in is as import package instanceof goto do yield".split())
_CONTROL = frozenset("if else for while when switch try catch finally do synchronized".split())
_CAST_RX = re.compile(r"\(\s*(?:[a-z_][\w$]*\.)*[A-Z][\w.$]*(?:<[^()]{0,200}>)?\s*\)\s*(?=[\w$(])")
_AFTER_PARAMS_RX = re.compile(r"\s*(?:throws\s[^{};=]{0,300}|:\s*[^{};=]{0,300})?(\{|=(?!=)|->)")          # 메서드 머리의 닫는 괄호 뒤
_INITIAL_RX = re.compile(r"(?:\s*:\s*[\w.$<>?*, \[\]]{1,200}?)?\s*(?:=(?!=)|\bby\b|(?:(?:private|internal|protected)\s+)?get\(\)\s*(?:=|(?=\{)))")
_CLASS_BLOCK_RX = re.compile(r"\b(?:class|object|interface|enum|record)\b|\bnew\s+[\w.$<>?, ]+\([^{};]*\)\s*$")
_BODY_WORD_RX = re.compile(r"(?<![\w$.])(?:fun|class|object|interface|init|constructor|get|set)\b")
_CLASS_RX = re.compile(rf"\b(?:class|object|interface|enum)\s+({_IDENT})")
_SELF = frozenset(("this", "super", "Companion", "INSTANCE"))                # 이 클래스를 가리키는 말
_COMPANION_RX = re.compile(r"\bcompanion\s+object\b")
_SCOPED_RX = re.compile(r"\.\s*(?:run|apply)$")                  # 람다 안의 이름이 받는 객체의 것이 되는 Kotlin 표준 함수
_ASSIGNED_RX = re.compile(rf"(?<![\w$.])(?P<owner>(?:[\w$]+\.)*)(?P<name>{_IDENT})\s*=(?!=)")
_METHOD_RX = re.compile(rf"(?:(?<![\w$>\]?])(?P<type>[\w$>\]?]+)\s+|\bfun\s+(?:<[^>(]{{0,80}}>\s*)?[\w.$<>?]{{1,80}}\.)(?P<name>{_IDENT})\s*\(")
_JAVA_DECLARED_RX = re.compile(rf"(?<![\w$.])(?P<type>{_IDENT}(?:\.{_IDENT})*(?:<[^;(){{}}=]{{0,200}}>)?(?:\[\])?)\s+(?P<name>{_IDENT})\s*(?=[=;,):])")
_KOTLIN_DECLARED_RX = re.compile(
    rf"\bva[lr]\s+(?:<[^>(]{{0,80}}>\s*)?(?P<on>[\w.$<>?]{{1,80}}\.)?(?P<a>{_IDENT})|(?<=[(,])\s*(?:@\w+\s+)*(?:(?:private|internal|public|protected|override|vararg)\s+)*(?P<b>{_IDENT})\s*:"
    rf"|(?<=\{{)\s*(?:\w+\s*,\s*)?(?P<c>{_IDENT})\s*(?:,\s*\w+\s*)?->")
_CALLED_RX = re.compile(rf"({_IDENT})\s*\(")
_MEMBER_RX = re.compile(rf"\.\s*({_IDENT})\b(?!\s*\()")
_KOTLIN_TYPE_RX = re.compile(r"\s*:\s*[\w.$]+")
_NAME_RX = re.compile(_IDENT)
_DOT_RX = re.compile(r"[\s?!]{0,200}\.")

# 값을 암호화·해시하는 메서드. 키·저장소를 가리키는 말(keystore, vault)과 암호문·키를 읽어 오는 이름(getEncryptedString, encryptionKey)은 값을 바꾸는 호출이 아니다
SEAL_RX = re.compile(r"(?-i:[Ee]n(?:crypt|cipher)|EN(?:CRYPT|CIPHER))(?!ion|ed|or|er)|[bs]crypt(?!ed|o)|hash(?!map|set|table|tag|ed|er)|digest|hmac|pbkdf|sha_?\d|^seal|obfuscat", re.I)
_NOT_SEAL_RX = re.compile(r"^(?:[A-Z][a-z]|(?:get|is|has|load|read|fetch|find|need|should|can)(?=[A-Z_]))|(?i:de(?:crypt|cipher|hash|obfus)|un(?:seal|hash|encrypt|obfus)|keys?$)")
# 표기만 바꾸는 호출: 첫 인자를 바꾸는 것과 부른 대상을 바꾸는 것
_RECODES = frozenset("String valueOf encodeToString encode requireNonNull toHexString bytesToHex toHex encodeHexString formatHex".split())
_RESHAPES = frozenset("toString trim replace getBytes toByteArray encodeToByteArray toCharArray orEmpty toUpperCase toLowerCase uppercase lowercase toHexString toHex".split())
_INIT_RX = re.compile(r"(?:(?<![\w$])([\w$]+)[?!]{0,2}\.)?\binit\s*\(\s*(?:\w+\.)*(\w+)")
_ENCRYPT_MODES = frozenset(("ENCRYPT_MODE", "1"))                # 디컴파일한 코드에는 상수의 값이 남는다
_APPENDED_RX = re.compile(rf"(?<![\w$])(?P<name>{_IDENT})\s*\+=")
_CHOICE_RX = re.compile(r"\b(?:switch|when)\b")
_NOT_A_STEP_RX = re.compile(r"(?:\b(?:else|do|return)|[-=+*/%&|?:,.<>(\[])$")          # 다음 줄의 식이 이 줄의 문장에 속하는 끝
_OPERATOR_RX = re.compile(r"[-*/%<>=&|^;,:]|\?(?![.?])|\b(?:when|try|in|is|instanceof)\b")
_IF_RX = re.compile(r"(?<![\w$.#])if\s{0,20}\(")
_STATEMENT_RX = re.compile(r"[;,(){}\[\]\n]|\belse\b")
_PUT_RX = re.compile(r'\bput(?:String)?\s{0,20}\(\s{0,200}(?=")')
_DATASTORE_KEY_RX = re.compile(r'\b\w{1,40}PreferencesKey\s{0,20}\((?=\s{0,80}")')
_KEY_NAME_RX = re.compile(r"\bval\s{1,20}(\w{1,80})\s{0,20}(?::[^=\n;]{0,80})?=\s{0,80}$")
_KEY_USE_RX = re.compile(r"\[\s{0,20}(?:\w{1,80}\.){0,8}(?P<at>\w{1,80})\s{0,20}\](?:\s{0,20}(?:(?P<set>=(?!=))|(?P<add>[-+]=)))?"
                         r"|\b(?:remove|contains)\s{0,20}\(\s{0,20}(?:\w{1,80}\.){0,8}(?P<call>\w{1,80})\s{0,20}\)")
_PRIVATE_RX = re.compile(r"\bprivate\b[^;{}\n]{0,80}$")
_PATH_RX = re.compile(rf"{_IDENT}(?:\s*\.\s*{_IDENT})*")
_VALUE_OF_RX = re.compile(rf"(?<![\w$])({_IDENT})\s*(?::\s*[\w.$<>?]+\s*)?=\s*(?:(?:[\w$]+\s*\.\s*)*)$")          # 이름 = (Cipher.getInstance)
# 이어 부르는 append. Kotlin 컴파일러는 appendLine 을 append 두 번으로 풀고 그 사이에 null 검사를 넣는다
_APPEND_RX = re.compile(rf"(?:[\w$.]+\s+)?(?:(?P<kept>{_IDENT})\s*=\s*)?(?:(?:this\s*\.\s*)?(?P<to>{_IDENT})[?!]{{0,2}}\s*\.\s*)?append(?:Line)?\s*\(")
_CHAINED_RX = re.compile(r"\s*[?!]{0,2}\s*\.\s*append(?:Line)?\s*\(")
_NULL_CHECK_RX = re.compile(r"[\s;]*Intrinsics\s*\.\s*check\w*\s*\(")
_EMPTY = ("null", '""')
_TEXT_TYPES = frozenset(("String", "CharSequence", "Editable"))
# 밖에 알려지면 안 되는 키의 형식과, 그런 키를 만드는 호출. generateSecret 이 만든 값은 비밀번호의 해시로도 쓰므로 키로 단정하지 않는다
_KEY_TYPES = frozenset("SecretKey SecretKeySpec PrivateKey RSAPrivateKey ECPrivateKey DSAPrivateKey".split())
_KEY_MAKERS = frozenset("generateKey getPrivate private SecretKeySpec".split())
_KEY_BYTES_RX = re.compile(r"\s*[?!]{0,2}\s*\.\s*(?:getEncoded\s*\(\s*\)|encoded)[\s?!]*$")
_INPUT_CALL_RX = re.compile(rf"(?:(?<![\w$.])(?:this\s*\.\s*)?({_IDENT})[?!]{{0,2}}\s*|(?<=\))\s*)?\.\s*(?:update|doFinal)\s*\(")
_ARRAY_RX = re.compile(r"(?:new\s+byte\s*\[(?P<a>[^\[\]]*)\]|ByteArray\s*\((?P<b>(?:[^()]|\(\s*\))*)\)|(?:[\w$.]+\.\s*)?copyOf\s*\((?:[^(),]*,)?(?P<c>(?:[^(),]|\(\s*\))*)\))")
_RANGE_RX = re.compile(r"(?:(?P<on>[\w$.]+)\.\s*)?copyOfRange\s*\((?:(?P<of>[^(),]*),)?(?P<a>[^(),]*),(?P<b>[^(),]*)\)")
AES_BLOCK = 16
ONE_BLOCK, LOOPED, MORE = range(3)    # Tracer.block_use 의 답: 한 블록, 반복해서 한 블록씩, 여러 블록이거나 알 수 없음
_BARE_LOOP_RX = re.compile(r"(?<![\w$.])(?:for|while)\s*\(")
_REPEATING = frozenset("for while do repeat forEach forEachIndexed forEachOrdered onEach map mapIndexed mapToObj flatMap fold foldIndexed".split())
_CHANGED_RX = re.compile(r"\s*(?:\+\+|--|[-+*/]=|=(?!=|\s*\d+\s*[;,\n])|(?:,\s*\w+\s*)?\)?\s*->)|\s+in\b")          # 이름 뒤: i += 16, i in, i ->
_MEASURED_RX = re.compile(r"\s*(?:\.\s*(?:length|size|indices|lastIndex)\b|(?::\s*\w+\s*)?=(?!=))")          # 배열의 길이, 배열을 새로 담는 대입
_COPIED_RX = re.compile(r"\s*\.\s*copyOfRange\s*\(")
MAX_VALUE = 4000                      # 암호화한 값인지, 디버그 빌드의 조건인지 보는 식의 길이


@dataclass(frozen=True)
class Origin:
    """origin 조건. call 이 있으면 일치 안의 그 호출의 대상을, 없으면 파일 전체를 본다."""

    weak: re.Pattern                  # 약점이 되는 대상을 만드는 식: 일치를 그대로 센다
    guarded: re.Pattern               # 보호된 대상을 만드는 식: 취약으로 세지 않고 확인 대상으로 둔다
    desc: str                         # 보호된 대상의 이름 (증적 문구)
    call: re.Pattern | None = None

    def judge(self, text: str) -> str:
        """두 식이 모두 있으면 어느 쪽이 쓰이는지 모르므로 취약의 근거로 쓰지 않는다."""
        return GUARDED if self.guarded.search(text) else WEAK if self.weak.search(text) else UNSEEN


def compile_origin(raw: dict[str, Any], flags: int = 0) -> Origin:
    """체크리스트의 origin (weak·guarded·desc, 선택 call) 을 컴파일한다. flags 는 원소의 regex 와 같은 플래그이다."""
    call = re.compile(raw["call"], flags | re.MULTILINE) if raw.get("call") else None
    return Origin(re.compile(raw["weak"], flags | re.MULTILINE), re.compile(raw["guarded"], flags | re.MULTILINE), str(raw["desc"]), call)


EDITOR = Origin(re.compile(r"\bedit\b"), re.compile(r"(?!)"), "설정 편집기")


class Goal(NamedTuple):
    """Tracer.reached 가 찾는 식."""

    leaf: Callable[[int, int], bool | None]                       # 식의 구간 → 찾는 식이면 True, 더 풀지 않을 식이면 None
    joins: bool = True                                            # 이어 붙인 문자열의 조각도 따라가는지


def _either(found: Iterable[str]) -> str:
    """여러 값 가운데 하나라도 보호된 대상이면 GUARDED (어느 쪽이 쓰이는지 모른다)."""
    seen = set(found)
    return GUARDED if GUARDED in seen else WEAK if WEAK in seen else UNSEEN


@dataclass(frozen=True)
class _Declared:
    pos: int                          # 이름의 위치
    start: int                        # 이름이 보이는 구간
    end: int
    values: tuple[tuple[int, int], ...] = ()    # 초기값의 구간
    is_field: bool = False
    type: str = ""                    # 적힌 형식의 이름 (패키지와 형식 인자 제외)
    owner: str = ""                   # 필드이면 선언한 클래스의 이름


class _Cut(NamedTuple):
    """배열에서 한 블록을 잘라 온 자리."""

    arrays: tuple[str, ...]           # 자른 배열과, 자른 것을 담은 변수의 이름
    offset: tuple[int, int]           # 자르는 위치의 식


class Tracer:
    """파일 하나. code 는 주석과 문자열의 내용을 같은 길이의 공백으로 바꾼 본문이다 (괄호의 짝과 위치 유지)."""

    def __init__(self, code: str, kotlin: bool, origin: Origin | None = None) -> None:
        self.code, self.kotlin, self.origin = code, kotlin, origin
        self._brackets: list[list[int]] = []                      # [여는 위치, 닫는 위치, 바깥 괄호 번호]
        self._pair: dict[int, int] = {}                           # 괄호의 위치 → 짝의 위치 (양쪽 모두)
        self._marks, self._inner = [0], [-1]                      # 이 위치부터 가장 안쪽인 괄호 번호
        inside = [-1]
        for m in re.finditer(r"[(){}\[\]]", code):
            if m.group() in "([{":
                self._brackets.append([m.start(), len(code), inside[-1]])
                inside.append(len(self._brackets) - 1)
            elif len(inside) > 1:
                opened = self._brackets[inside.pop()]
                opened[1] = m.start()
                self._pair[opened[0]], self._pair[m.start()] = m.start(), opened[0]
            self._marks.append(m.end())
            self._inner.append(inside[-1])
        self._outer_class: dict[int, int] = {}                    # 중괄호 번호 → 그 블록이 속한 클래스 본문의 번호 (_class_block)
        self._homes: dict[str, dict[int, list[re.Match]]] = {}    # 메서드 이름 → {선언한 클래스 본문: 정의}
        self._home_of: dict[tuple[str, str], int] = {}            # (메서드 이름, 클래스 이름) → 그 클래스 본문
        self._declared: dict[str, list[_Declared]] = {}
        self._fields: dict[str, dict[str, _Declared]] = {}        # 이름 → {클래스: 그 클래스의 필드}
        self._assignments: dict[str, dict[_Declared | None, list[int]]] = {}       # 이름 → {변수: 대입한 값의 시작 위치}
        self._values: dict[Any, str] = {}                         # 풀어 본 식·변수·메서드의 출처 (푸는 중에는 UNSEEN: 서로를 가리키는 값)
        self._seals: dict[tuple[int, int], bool | None] = {}      # 풀어 본 식 → 암호화·해시한 값인지 (_sealed)
        self._cuts: dict[tuple[int, int], list[_Cut] | None] = {}                    # 풀어 본 식 → 한 블록을 잘라 온 자리 (_cut)
        self._block_inputs: dict[tuple[int, int], dict[str | None, int]] = {}        # 메서드 본문 → {암호 객체의 이름: 넣는 입력의 모양}
        self._loop_of: dict[int, tuple[int, int] | None] = {}     # 괄호 번호 → 그 괄호를 되풀이하는 반복문의 구간

    @functools.cached_property
    def _classes(self) -> set[str]:
        """이 파일이 선언한 클래스."""
        return set(_CLASS_RX.findall(self.code))

    @functools.cached_property
    def _methods(self) -> dict[str, list[re.Match]]:
        return self._index(_METHOD_RX)

    @functools.cached_property
    def _assigned(self) -> dict[str, list[re.Match]]:
        return self._index(_ASSIGNED_RX)

    @functools.cached_property
    def _named(self) -> dict[str, list[re.Match]]:
        return self._index(_KOTLIN_DECLARED_RX if self.kotlin else _JAVA_DECLARED_RX)

    def trace(self, pos: int) -> str:
        """pos 에서 시작하는 호출의 대상이 만들어진 곳: WEAK | GUARDED | UNSEEN."""
        dot = _DOT_RX.match(self.code, pos)                       # 점부터 적은 call (\.write\()
        end = dot.end() if dot else self._back(pos)
        if end and self.code[end - 1] == ".":
            return self._value(self._start(end - 1), end - 1, 0)
        if self.kotlin:                                           # 대상을 적지 않은 호출: 바깥 람다를 받는 식 (prefs.edit { putString(…) })
            return next((found for span in self._receivers(pos) if (found := self._value(*span, 0))), UNSEEN)
        return UNSEEN

    def type_at(self, name: str, at: int) -> str:
        """at 에서 보이는 변수의 선언에 적힌 형식의 이름. 선언이 보이지 않거나 형식을 적지 않았으면 빈 문자열."""
        declared = self._declaration(name, at)
        return declared.type if declared else ""

    def _index(self, rx: re.Pattern) -> dict[str, list[re.Match]]:
        out: dict[str, list[re.Match]] = {}
        for m in rx.finditer(self.code):
            out.setdefault(m.group(m.lastgroup), []).append(m)
        return out

    def _once(self, key: Any, step: int, solve: Any) -> str:
        if key not in self._values:
            if step > MAX_STEPS or len(self._values) >= MAX_VALUES:
                return UNSEEN
            self._values[key] = UNSEEN
            self._values[key] = solve()
        return self._values[key]

    # --- 식과 괄호의 범위 -------------------------------------------------------------------------

    def _back(self, i: int, skip: str = " \t\n") -> int:
        while i and self.code[i - 1] in skip:
            i -= 1
        return i

    def _forward(self, i: int, stop: int) -> int:
        while i < stop and self.code[i] in " \t\n":
            i += 1
        return i

    def _start(self, end: int) -> int:
        """end 에서 끝나는 식 a.b(c).d { … } 의 시작 위치."""
        i = self._back(end, " \t\n?!")
        while True:
            at = i
            while i and self.code[i - 1] in ")]}":
                if i - 1 not in self._pair:
                    return i
                i = self._back(self._pair[i - 1], " \t")
            name = i
            while name and (self.code[name - 1].isalnum() or self.code[name - 1] in "_$"):
                name -= 1
            if name == i:                                         # 괄호로 묶은 식: (형변환) 값
                return self._forward(i, at)
            i = name
            before = self._back(i, " \t\n?!")
            if not before or self.code[before - 1] != ".":
                return i
            i = self._back(before - 1, " \t\n?!")

    def _end(self, start: int) -> int:
        """start 에서 시작하는 식의 끝. Kotlin 은 문장 끝의 ; 이 없으므로 식이 이어지지 않는 줄바꿈에서 끝난다."""
        i, seen = start, False
        while i < len(self.code):
            c = self.code[i]
            if c in "([{":
                i, seen = self._pair.get(i, i) + 1, True
                continue
            if c in ";,)]}":
                return i
            if c == "\n" and self.kotlin and seen and not self.code[i:i + 200].lstrip().startswith(
                    (".", "?", ":", "&&", "||", "+", "else", "catch", "as ", "{")) and self.code[self._back(i) - 1] not in "=+-(,?:&|":
                return i
            seen = seen or not c.isspace()
            i += 1
        return i

    def _enclosing(self, pos: int) -> int:
        """pos 를 감싼 가장 안쪽 괄호의 번호. 없으면 -1."""
        return self._inner[bisect.bisect_right(self._marks, pos) - 1]

    def _block(self, bracket: int) -> int:
        """괄호 번호에서 시작하여 바깥으로 처음 만나는 중괄호의 번호. 없으면 -1."""
        while bracket >= 0 and self.code[self._brackets[bracket][0]] != "{":
            bracket = self._brackets[bracket][2]
        return bracket

    def _header(self, block: int) -> str:
        """여는 중괄호 앞의 문장."""
        at = self._brackets[block][0]
        return re.split(r"[;{}]", self.code[max(0, at - 400):at])[-1]

    def _receivers(self, pos: int) -> Iterator[tuple[int, int]]:
        """pos 를 감싼 람다를 받는 식의 구간을 안쪽부터 (제어문의 블록은 건너뛰고 함수·클래스의 본문에서 멈춘다)."""
        block = self._block(self._enclosing(pos))
        for _ in range(MAX_NESTING):
            if block < 0 or self._is_body(block):
                return
            stop = self._back(self._brackets[block][0])
            start = self._start(stop)
            if start == stop:
                return
            if re.match(r"\w*", self.code[start:stop]).group() not in _CONTROL:
                yield start, stop
            block = self._block(self._brackets[block][2])

    def _is_body(self, block: int) -> bool:
        """Kotlin 의 함수·클래스 본문인지 (fun a() = prefs.edit { … } 의 람다는 아니다)."""
        at = self._brackets[block][0]
        words = list(_BODY_WORD_RX.finditer(self.code, max(0, at - 400), at))
        if not words or re.search(r"[;{}]", self.code[words[-1].end():at]):
            return False
        opened = self.code.find("(", words[-1].end(), at)
        if words[-1].group() in ("fun", "constructor", "get", "set") and opened >= 0:
            after = _AFTER_PARAMS_RX.match(self.code, self._pair.get(opened, opened) + 1)
            return bool(after) and after.end() - 1 == at
        return "=" not in self._outer(words[-1].end(), at)

    # --- 식의 출처 ------------------------------------------------------------------------------

    def _value(self, start: int, end: int, step: int) -> str:
        return self._once((start, end), step, lambda: self._resolve(start, end, step + 1)) if start < end else UNSEEN

    def _resolve(self, start: int, end: int, step: int) -> str:
        code = self.code
        at, own, owner = self._root(start, end)
        m = _NAME_RX.match(code, at, end)
        root = m.group() if m else ""
        paren = self._forward(m.end(), end) if m else end
        called = paren < end and code[paren] == "("
        if called and root == "with":                             # with(prefs.edit()) { … }
            return self._value(paren + 1, self._pair.get(paren, end), step)
        if called and (found := self._method(root, step, at, owner)):
            return found
        outer = self._outer(start, end)
        if found := self.origin.judge(outer):
            return found
        if m and not called:
            if self.kotlin and root == "it" and (receiver := next(self._receivers(at), None)):
                return self._value(*receiver, step)
            if found := self._variable(root, at, step, own, owner):
                return found
        declared = None if called else self._declaration(root, at, own, owner)
        foreign = declared is not None and declared.type not in ("", "var", *self._classes)      # 다른 파일의 클래스: 이 파일의 확장 함수만 부를 수 있다
        for name in _CALLED_RX.findall(outer):                    # context.securePrefs(), Companion.open(context)
            if name != root and (found := self._method(name, step, foreign=foreign)):
                return found
        for name in _MEMBER_RX.findall(outer) if self.kotlin else ():      # context.prefs 의 확장 속성
            if found := self._extension(name, step):
                return found
        if self.kotlin and called and root not in self._methods:  # prefs.run { edit()… }
            for begin, stop in self._receivers(at):
                scoped = code.startswith("with", begin) or _SCOPED_RX.search(code[max(begin, stop - 40):stop])
                if scoped and (found := self._value(begin, stop, step)):
                    return found
        if declared is not None:
            return UNSEEN                                         # 다른 곳에서 정해진 변수. 호출의 인자는 대상이 아니다
        if found := self.origin.judge(code[start:end]):           # lazy { … }, requireNonNull(…), 익명 클래스의 본문
            return found
        inner = sorted(set(_CALLED_RX.findall(code, start, end)) - {root})
        return next((found for name in inner if (found := self._method(name, step))), UNSEEN)

    def _root(self, start: int, end: int) -> tuple[int, bool, str]:
        """괄호·형변환·return·new 와 이 파일의 클래스를 가리키는 말(this, A.this, Companion, 형식이 그 클래스인 변수)을 지난 위치,
        그 말이 있어 필드·메서드임이 분명한지, 이름을 적은 클래스."""
        i, field, owner = start, False, ""
        while i < end:
            if self.code[i] in " \t\n":
                i += 1
            elif m := _CAST_RX.match(self.code, i, end):
                i = m.end()
            elif self.code[i] == "(":
                i += 1
            elif not (m := _NAME_RX.match(self.code, i, end)):
                break
            elif m.group() in ("return", "new", "await"):
                i = m.end()
            else:
                name, dot = m.group(), self._forward(m.end(), end)
                if dot >= end or self.code[dot] != ".":
                    break
                if name in self._classes:
                    owner = name
                elif name not in _SELF and not name.startswith("this$"):
                    declared = self._declaration(name, m.start(), field, owner)
                    if declared is None or declared.type not in self._classes:
                        break
                    owner = declared.type
                i, field = dot + 1, True
        return i, field, owner

    def _outer(self, start: int, end: int, depth: int = 0) -> str:
        """괄호 안을 뺀 식 (호출의 인자에 있는 다른 저장소와 구분). 바깥을 묶은 괄호는 벗긴다."""
        out: list[str] = []
        i, bare = start, True
        while i < end:
            closed = min(self._pair.get(i, i), end)
            if closed > i:
                if bare and depth < MAX_STEPS and not _CAST_RX.match(self.code, i, end):
                    out.append(f" {self._outer(i + 1, closed, depth + 1)} ")
                else:
                    out.append(self.code[i] + " " + self.code[closed:closed + 1])
                i, bare = closed + 1, False
            else:
                out.append(self.code[i])
                bare = bare and self.code[i].isspace()
                i += 1
        return "".join(out)

    def _method(self, name: str, step: int, at: int = -1, owner: str = "", foreign: bool = False) -> str:
        """이 파일에 정의된 메서드가 돌려주는 값의 출처. 정의가 없으면 UNSEEN.
        이름이 같은 메서드가 여러 클래스에 있으면 owner 의 것, 대상 없이 부른 호출(at)은 가까운 바깥 클래스의 것이고, 알 수 없으면 모두 본다."""
        if name not in self._methods:
            return UNSEEN
        home, chosen = self._definitions(name, at, owner)
        if foreign:
            chosen = [m for m in chosen if m.group("type") is None]
        return self._once(("method", name, home, foreign), step, lambda: _either(self._returned(m, step) for m in chosen))

    def _definitions(self, name: str, at: int = -1, owner: str = "") -> tuple[int | None, list[re.Match]]:
        """부른 메서드의 (클래스 본문, 정의들). 어느 클래스의 것인지 알 수 없으면 (None, 이름이 같은 정의 모두)."""
        if name not in self._homes:
            self._homes[name] = {}
            for m in self._methods.get(name, ()):
                self._homes[name].setdefault(block := self._class_block(m.start()), []).append(m)
                self._home_of.setdefault((name, self._class_name(block)), block)
        homes, home = self._homes[name], None
        if len(homes) > 1 and owner:
            home = self._home_of.get((name, owner))
        elif len(homes) > 1 and at >= 0:
            home = self._class_block(at)
            while home not in homes and home >= 0:
                home = self._class_block(self._brackets[home][0])
        return (home, homes[home]) if home in homes else (None, self._methods.get(name, []))

    def _extension(self, name: str, step: int) -> str:
        """이 파일의 확장 속성(val Context.prefs) 이 돌려주는 값의 출처."""
        spans = (v for m in self._named.get(name, ()) if m.group("on") and (d := self._declare(m)) for v in d.values)
        return self._once(("extension", name), step, lambda: _either(self._value(*v, step) for v in spans))

    def _class_block(self, pos: int) -> int:
        """pos 를 감싼 클래스 본문의 번호 (companion object 는 바깥 클래스). 없으면 -1."""
        block, passed = self._block(self._enclosing(pos)), []
        while block >= 0 and block not in self._outer_class:
            passed.append(block)
            header = self._header(block)
            if _CLASS_BLOCK_RX.search(header) and not _COMPANION_RX.search(header):
                self._outer_class[block] = block
            else:
                block = self._block(self._brackets[block][2])
        found = self._outer_class.get(block, -1)
        self._outer_class.update(dict.fromkeys(passed, found))
        return found

    def _class_name(self, block: int) -> str:
        return (_CLASS_RX.findall(self._header(block)) or [""])[-1] if block >= 0 else ""

    def _returned(self, m: re.Match, step: int) -> str:
        spans, body = self._results(m)
        return _either(self._value(*span, step) for span in spans) or (self.origin.judge(self.code[slice(*body)]) if body else UNSEEN)

    def _results(self, m: re.Match) -> tuple[list[tuple[int, int]], tuple[int, int] | None]:
        """메서드가 돌려주는 식들과 중괄호로 묶은 본문의 구간 (본문이 식 하나이면 None)."""
        after = _AFTER_PARAMS_RX.match(self.code, self._pair.get(m.end() - 1, len(self.code)) + 1)
        if m.group("type") in _NOT_TYPES or not after or after.group(1) == "->":
            return [], None
        at = after.end()
        if after.group(1) == "=":
            return [(at, self._end(at))], None
        stop = self._pair.get(at - 1, len(self.code))
        return [(r.end(), self._end(r.end())) for r in re.compile(r"\breturn\b").finditer(self.code, at, stop)], (at, stop)

    # --- 변수와 필드 -----------------------------------------------------------------------------

    def _variable(self, name: str, at: int, step: int, own: bool = False, owner: str = "") -> str:
        """at 에서 쓰인 이름에 담긴 값의 출처: 초기값과 대입. 지역 변수는 at 앞의 대입만 본다. own 이면 (클래스 owner 의) 필드의 이름이다."""
        declared = self._declaration(name, at, own, owner)
        spans = self._given(name, declared)
        if declared is None or declared.is_field:
            spans = spans[:MAX_ASSIGNED]
        else:
            until = bisect.bisect_right(spans, at)
            spans = spans[max(0, until - MAX_ASSIGNED):until]
        key = ("name", name, declared.pos if declared else -1, spans[-1] if spans else -1)
        return self._once(key, step, lambda: _either([self._value(*v, step) for v in (declared.values if declared else ())]
                                                     + [self._value(i, self._end(i), step) for i in spans]))

    def _given(self, name: str, declared: _Declared | None) -> list[int]:
        """변수에 대입한 값들의 시작 위치."""
        if name not in self._assignments:
            self._assignments[name] = self._assign(name)
        return self._assignments[name].get(declared, [])

    def _assign(self, name: str) -> dict[_Declared | None, list[int]]:
        """이름의 대입을 변수별로 나눈다. 선언이 없는 이름은 물려받은 필드(None)로 본다."""
        out: dict[_Declared | None, list[int]] = {}
        others: dict[_Declared | None, list[int]] = {}
        for m in self._assigned.get(name, ()):
            at, owner = m.start("name"), m.group("owner")[:-1]
            if self.code[self._back(m.start()) - 1:][:1] in ("(", ","):     # Kotlin 의 이름 붙은 인자
                continue
            words = owner.split(".")
            named = next((w for w in reversed(words) if w in self._classes), "")
            target = self._declaration(name, at, bool(owner), named)
            if owner:
                own = all(w in _SELF or w in self._classes for w in words)
                if own or "." not in owner:                       # me.prefs = … : 만든 객체의 필드. 이 클래스의 대입이 없을 때만 쓴다
                    (out if own else others).setdefault(target, []).append(m.end())
            elif target is None or target.pos != at:
                out.setdefault(target, []).append(m.end())
        return {**others, **out}

    def _declaration(self, name: str, at: int, field: bool = False, owner: str = "") -> _Declared | None:
        """at 에서 보이는 이름의 선언 (가장 안쪽 구간). field 이면 필드의 선언만 보고(owner 가 있으면 그 클래스의 필드 먼저), 보이는 것이 없으면
        이 파일에 하나뿐인 필드이다 (Holder.prefs)."""
        if name not in self._declared:
            self._declared[name] = sorted((d for m in self._named.get(name, ()) if (d := self._declare(m))), key=lambda d: (d.start, d.pos))
            self._fields[name] = {d.owner: d for d in self._declared[name] if d.is_field and d.owner}
        known = self._declared[name]
        if owner and owner in self._fields[name]:
            return self._fields[name][owner]
        for i in range(bisect.bisect_right(known, at, key=lambda d: d.start) - 1, -1, -1):        # 뒤에서 시작한 구간일수록 안쪽이다
            if at < known[i].end and (known[i].is_field or known[i].pos <= at and not field):
                return known[i]
        fields = [d for d in known if d.is_field] if field else ()
        return fields[0] if len(fields) == 1 else None

    def _declare(self, m: re.Match) -> _Declared | None:
        if not self.kotlin and m.group("type") in _NOT_TYPES:
            return None
        pos, after = m.span(m.lastgroup)
        inside = self._enclosing(pos)
        if m.lastgroup == "c":                                    # 람다의 인자: 람다를 받는 식
            return _Declared(pos, pos, self._brackets[inside][1], tuple(itertools.islice(self._receivers(pos), 1)))
        written = m.group("type") if not self.kotlin else (_KOTLIN_TYPE_RX.match(self.code, after) or [""])[0]
        kind = re.split(r"[<\[?]", written)[0].rpartition(".")[2].strip(" :")
        value = _INITIAL_RX.match(self.code, after)
        values = ((value.end(), self._end(value.end())),) if value else ()
        opened, closed = self._brackets[inside][:2] if inside >= 0 else (0, len(self.code))
        if inside >= 0 and self.code[opened] == "(":              # 메서드·생성자의 인자
            if body := _AFTER_PARAMS_RX.match(self.code, closed + 1):
                stop = self._pair.get(body.end() - 1, len(self.code)) if body.group(1) == "{" else self._end(body.end())
                head = re.split(r"[;{}\n]", self.code[max(0, opened - 300):opened])[-1]
                of = _CLASS_RX.findall(head) if self.kotlin else []
                return _Declared(pos, opened, stop, values, bool(of), kind, of[-1] if of else "")
            if self.kotlin or ";" not in self.code[pos:closed]:   # for (SharedPreferences p : list) 등 본문이 없는 인자 목록
                return None
        block = self._block(inside)
        if self.kotlin and block >= 0 and _COMPANION_RX.search(self._header(block)):      # 바깥 클래스에서도 이름만으로 쓴다
            block = self._block(self._brackets[block][2])
        start, stop = self._brackets[block][:2] if block >= 0 else (0, len(self.code))
        is_field = block < 0 or bool(_CLASS_BLOCK_RX.search(self._header(block)))
        return _Declared(pos, start, stop, values, is_field, kind, self._class_name(block) if is_field else "")

    # --- 저장하는 값 ------------------------------------------------------------------------------

    def sealed_keys(self, elsewhere: Callable[[str], bool]) -> Iterator[tuple[int, int]]:
        """암호화·해시한 값만 넣는 키의 이름(문자열)이 적힌 구간: putString("access_token", enc), prefs[stringPreferencesKey("token")] = enc.
        이름을 붙인 DataStore 키는 그 키로 저장하는 값이 모두 그런 값일 때만이다. elsewhere 는 다른 파일에도 그 이름이 있는지 묻는다."""
        for m in _PUT_RX.finditer(self.code):
            args = self._arguments(m.start() + m.group().index("("))
            if len(args) == 2 and self._is_text(*args[0]) and self._sealed(*args[1], 0):
                yield args[0]
        for m in _DATASTORE_KEY_RX.finditer(self.code):
            args = self._arguments(m.end() - 1)
            if len(args) != 1 or not self._is_text(*args[0]):
                continue
            after = re.compile(r"\s*\]\s*=(?!=)").match(self.code, self._pair[m.end() - 1] + 1)
            named = _KEY_NAME_RX.search(self.code, max(0, m.start() - 200), m.start())
            if after and self._sealed(after.end(), self._end(after.end()), 0) or named and self._only_sealed(named, elsewhere):
                yield args[0]

    def _only_sealed(self, key: re.Match, elsewhere: Callable[[str], bool]) -> bool:
        """이름을 붙인 키로 저장하는 값이 모두 암호화·해시한 값인지. 다른 함수에 넘기는 키처럼 저장하는 값이 보이지 않으면 아니다."""
        words, written, read = self._key_uses
        stored = written.get(key.group(1), [])
        if not stored or len(stored) > MAX_ASSIGNED or words[key.group(1)] != 1 + len(stored) + read[key.group(1)]:
            return False
        if not all(self._sealed(at, self._end(at), 0) for at in stored):
            return False
        block = self._block(self._enclosing(key.start()))
        heads = self.code[max(0, key.start() - 100):key.start()], self._header(block) if block >= 0 else ""
        return any(_PRIVATE_RX.search(head) for head in heads) or not elsewhere(key.group(1))

    @functools.cached_property
    def _key_uses(self) -> tuple[Counter[str], dict[str, list[int]], Counter[str]]:
        """(이름 → 나온 횟수, 이름 → prefs[이름] = 에 넣는 값의 위치, 이름 → 읽거나 지운 횟수)."""
        written: dict[str, list[int]] = {}
        read: Counter[str] = Counter()
        for m in _KEY_USE_RX.finditer(self.code):
            if m.group("set"):
                written.setdefault(m.group("at"), []).append(m.end())
            elif not m.group("add"):
                read[m.group("at") or m.group("call")] += 1
        return Counter(re.findall(r"\w+", self.code)), written, read

    def _is_text(self, start: int, end: int) -> bool:
        return re.compile(r'"[^"\n]*"').fullmatch(self.code, start, end) is not None

    def _trim(self, start: int, end: int) -> tuple[int, int]:
        start = self._forward(start, end)
        while end > start and self.code[end - 1].isspace():
            end -= 1
        return start, end

    def _arguments(self, opened: int) -> list[tuple[int, int]]:
        """opened 에서 여는 괄호 안의 인자들. 짝이 없거나 너무 길면 빈 목록."""
        closed = self._pair.get(opened, -1)
        if not 0 <= closed - opened <= MAX_VALUE:
            return []
        return [self._trim(*span) for span in self._parts(opened + 1, closed, ",")]

    def _flat(self, start: int, end: int) -> str:
        """괄호와 따옴표의 안을 같은 길이의 공백으로 바꾼 식."""
        out, i = [], start
        while i < end:
            c = self.code[i]
            stop = min(self._pair.get(i, i), end - 1) if c in "([{" else self.code.find(c, i + 1, end) if c in "\"'" else i
            if stop <= i:
                out.append(c)
                i += 1
            else:
                out.append(c + " " * (stop - i - 1) + self.code[stop])
                i = stop + 1
        return "".join(out)

    def _parts(self, start: int, end: int, mark: str) -> list[tuple[int, int]]:
        """괄호 밖의 mark 로 나눈 구간들."""
        out, at = [], start
        for m in re.finditer(re.escape(mark), self._flat(start, end)):
            out.append((at, start + m.start()))
            at = start + m.end()
        return [*out, (at, end)]

    def _sealed(self, start: int, end: int, step: int) -> bool | None:
        """식의 값이 암호화·해시한 값인지. 비어 있는 값(null, "")이면 None 이고, 평문이거나 코드에 드러나지 않으면 False 이다."""
        start, end = self._trim(start, end)
        if step > MAX_STEPS or not 0 < end - start <= MAX_VALUE:
            return False
        if (start, end) not in self._seals:
            self._seals[start, end] = False                       # 푸는 중에는 False: 자기 자신을 가리키는 값
            self._seals[start, end] = self._is_sealed(start, end, step + 1)
        return self._seals[start, end]

    @staticmethod
    def _all_sealed(found: list[bool | None]) -> bool | None:
        """갈래마다 정해지는 값: 평문이 하나라도 있으면 False."""
        return False if False in found else True if True in found else None

    def _is_sealed(self, start: int, end: int, step: int) -> bool | None:
        code = self.code
        if cast := _CAST_RX.match(code, start, end):
            return self._sealed(cast.end(), end, step)
        if code[start] == "(" and self._pair.get(start) == end - 1:
            return self._sealed(start + 1, end - 1, step)
        flat = self._flat(start, end)
        if flat in ("null", '""') or self.kotlin and re.match(r"(?:return|throw)\b", flat):
            return None
        if self.kotlin and (cast := re.search(r"\s+as\??\s+[\w.]+\??$", flat)):
            return self._sealed(start, start + cast.start(), step)
        if branches := self._branches(start, end, flat):
            return self._all_sealed([self._sealed(*span, step) for span in branches])
        if _OPERATOR_RX.search(flat):
            return False
        if "+" in flat:                                           # "v1:" + enc. Java 의 문자열 상수는 비밀값이 아니다 (Kotlin 은 안에 변수를 적을 수 있다)
            return self._all_sealed([None if not self.kotlin and self._is_text(*self._trim(*span)) else self._sealed(*span, step)
                                     for span in self._parts(start, end, "+")]) or False
        end = self._back(end, " \t\n?!")
        if code[end - 1] == ")" and self._pair.get(end - 1, -1) > start:
            return self._sealed_call(start, self._pair[end - 1], step)
        m = re.compile(rf"(this\s*\.\s*)?({_IDENT})").fullmatch(code, start, end)
        return self._sealed_name(m.group(2), m.start(2), bool(m.group(1)), step) if m else False

    def _branches(self, start: int, end: int, flat: str) -> list[tuple[int, int]]:
        """조건에 따라 값이 갈리는 식의 갈래들: a ? b : c, a ?: b, if (a) b else c. 갈리지 않으면 빈 목록."""
        if not self.kotlin:
            if (asked := flat.find("?")) < 0:
                return []
            depth = 0
            for m in re.compile(r"[?:]").finditer(flat, asked):
                depth += 1 if m.group() == "?" else -1
                if not depth:
                    return [(start + asked + 1, start + m.start()), (start + m.end(), end)]
            return []
        if (m := re.match(r"if\s*\(", flat)) and (other := re.search(r"\belse\b", flat)):
            chosen = (self._pair.get(start + m.end() - 1, end) + 1, start + other.start()), (start + other.end(), end)
            return [self._unwrap(*span) for span in chosen]
        return self._parts(start, end, "?:") if "?:" in flat else []

    def _unwrap(self, start: int, end: int) -> tuple[int, int]:
        """{ 식 } 의 안쪽. 문장이 여럿이면 식으로 풀리지 않아 암호화한 값으로 보지 않는다."""
        start, end = self._trim(start, end)
        return (start + 1, end - 1) if start < end and self.code[start] == "{" and self._pair.get(start) == end - 1 else (start, end)

    def _sealed_call(self, start: int, opened: int, step: int) -> bool | None:
        """start 에서 시작하고 opened 에서 마지막 인자 목록이 열리는 호출의 값."""
        name, begin, dot = self._callee(start, opened)
        if SEAL_RX.search(name) and not _NOT_SEAL_RX.search(name):
            return True
        if name == "doFinal":
            return dot > start and self._encrypts(begin, self.code[start:dot].rpartition(".")[2].strip(" \t\n?!"))
        args = self._arguments(opened)
        if name in _RECODES and args and args[0][0] < args[0][1]:
            return self._sealed(*args[0], step)
        return self._sealed(start, dot, step) if dot > start and name in _RESHAPES else False

    def _callee(self, start: int, opened: int) -> tuple[str, int, int]:
        """start 에서 시작하고 opened 에서 인자 목록이 열리는 호출의 (메서드 이름, 이름의 위치, 대상 뒤의 점의 위치). 대상을 적지 않았으면 점은 -1."""
        stop = begin = self._back(opened)
        while begin > start and (self.code[begin - 1].isalnum() or self.code[begin - 1] in "_$"):
            begin -= 1
        before = self._back(begin, " \t\n?!")
        return self.code[begin:stop], begin, before - 1 if before > start and self.code[before - 1] == "." else -1

    def _encrypts(self, at: int, cipher: str) -> bool:
        """at 에서 부른 cipher.doFinal 이 암호화인지: 같은 메서드에서 부른 cipher.init 이 모두 암호화 모드이거나 cipher 가 Mac 이다."""
        if (span := self._body(at)) is None:
            return False
        body = self.code[slice(*span)]
        if re.search(rf"(?<![\w$.]){re.escape(cipher)}\s*(?::\s*[\w.]+\s*)?=\s*(?:[\w.]+\.)?Mac\s*\.\s*getInstance\b", body):
            return True
        modes = {mode for owner, mode in set(_INIT_RX.findall(body)) if owner in ("", cipher)}          # getInstance(…).apply { init(1, key) } 는 대상을 적지 않는다
        return bool(modes) and modes <= _ENCRYPT_MODES

    def _body(self, at: int) -> tuple[int, int] | None:
        """at 을 감싼 메서드 본문의 구간."""
        block, home = self._block(self._enclosing(at)), self._class_block(at)
        while block >= 0 and block != home and (outer := self._block(self._brackets[block][2])) not in (-1, home):
            block = outer
        return None if block < 0 or block == home else (self._brackets[block][0], self._brackets[block][1])

    def _sealed_name(self, name: str, at: int, field: bool, step: int) -> bool | None:
        spans, settled = self._stored(name, at, self._declaration(name, at, field))
        return self._all_sealed([self._sealed(*span, step) for span in spans]) if settled else False

    def _stored(self, name: str, at: int, declared: _Declared | None) -> tuple[list[tuple[int, int]], bool]:
        """at 에서 쓰인 변수에 담길 수 있는 값의 식들과, 그 밖의 값이 없는지. 앞의 대입을 가까운 것부터, at 보다 먼저 늘 실행되는 대입까지 모두 본다."""
        spans = self._given(name, declared)
        local = declared is not None and not declared.is_field
        appended = self._appended.get(name, ())
        if len(appended) > MAX_ASSIGNED or any(not local or declared.start <= m.start() < declared.end for m in appended):
            return [], False
        until = bisect.bisect_left(spans, at)
        until -= until > 0 and self._end(spans[until - 1]) > at   # s = encode(s) 의 오른쪽 s 는 이 대입의 결과가 아니다
        found: list[tuple[int, int]] = []
        settled = None
        for i in reversed(spans[max(0, until - MAX_ASSIGNED):until]):
            found.append((i, self._end(i)))
            if (settled := self._settles(i, at)) is not None:
                break
        if settled is None:
            if not local or until > MAX_ASSIGNED or self._is_argument(declared):
                return found, False                               # 메서드의 인자, 다른 메서드에서 정하는 필드
            found += declared.values
            settled = self._block(self._enclosing(declared.pos))
        if settled != self._block(self._enclosing(at)):           # 반복문과 람다 안에서는 뒤에 적은 대입의 값도 쓴다
            later = spans[bisect.bisect_left(spans, at):][:MAX_ASSIGNED + 1]
            if len(later) > MAX_ASSIGNED:
                return found, False
            found += [(i, self._end(i)) for i in later]
        return found, True

    def _is_argument(self, declared: _Declared) -> bool:
        """메서드·생성자의 인자로 선언한 이름인지."""
        inside = self._enclosing(declared.pos)
        return inside >= 0 and self.code[self._brackets[inside][0]] == "("

    @functools.cached_property
    def _appended(self) -> dict[str, list[re.Match]]:
        return self._index(_APPENDED_RX)

    def _settles(self, value: int, at: int) -> int | None:
        """value 를 넣는 대입이 at 보다 먼저 늘 실행되면 그 대입이 있는 블록의 번호 (없으면 -1), 아니면 None: 다른 블록, case 의 문장, 중괄호 없는 if·else 의 문장."""
        start = self._start(value - 1)
        inside, before = self._enclosing(start), self._back(start)
        if inside >= 0 and (self.code[self._brackets[inside][0]] != "{" or self._brackets[inside][1] < at or _CHOICE_RX.search(self._header(inside))):
            return None
        if not before or self.code[before - 1] in ";{}":
            return inside
        if not self.kotlin or "\n" not in self.code[before:start] or _NOT_A_STEP_RX.search(self.code[max(0, before - 12):before]):
            return None
        if self.code[before - 1] == ")":                          # if (…) 줄바꿈 enc = …
            opened = self._pair.get(before - 1, 0)
            word = re.search(r"(\w+)\s*$", self.code[max(0, opened - 40):opened])
            if word is None or word.group(1) in _CONTROL:
                return None
        return inside

    # --- 인자에 닿는 값 ----------------------------------------------------------------------------

    def operand(self, start: int) -> tuple[int, int]:
        """start 에서 시작하는 식 하나의 구간: 이어 붙이는 + 나 인자·문장의 끝에서 멈춘다."""
        i = start
        while i < len(self.code) and self.code[i] not in "+;,)]}" and not (self.kotlin and self.code[i] == "\n"):
            i = self._pair.get(i, i) + 1
        return self._trim(start, i)

    def joined(self, end: int, blank: Callable[[int, int], bool]) -> tuple[int, int] | None:
        """end 에서 끝나는 문자열 바로 뒤에 이어 붙이는 식의 구간: + 다음의 식, 같은 대상에 이어 부르는 append 의 인자. blank 인 식(줄바꿈)은 지나간다."""
        names: set[str | None] = set()                            # 앞의 append 를 부른 대상의 이름들
        for _ in range(MAX_STEPS):
            at = self._forward(end, len(self.code))
            if self.code[at:at + 1] != "+" and (at := self._append_after(at, names)) < 0:
                return None
            start, end = self.operand(self._forward(at + 1, len(self.code)))
            if not blank(start, end):
                return start, end
        return None

    def _append_after(self, closed: int, names: set[str | None]) -> int:
        """closed 에서 닫는 append 호출 다음에 같은 대상에 부르는 append 의 여는 괄호. 그런 호출이 바로 이어지지 않으면 -1."""
        if self.code[closed:closed + 1] != ")" or closed not in self._pair:
            return -1
        name, begin, dot = self._callee(0, self._pair[closed])
        if name not in ("append", "appendLine"):
            return -1
        start = self._start(dot) if dot > 0 else begin
        to = _NAME_RX.match(self.code, self._root(start, dot)[0]) if dot > 0 else None
        kept = _VALUE_OF_RX.search(self.code, max(0, start - 200), start)
        names.update([to.group() if to else None, *([kept.group(1)] if kept else [])])
        if chained := _CHAINED_RX.match(self.code, closed + 1):
            return chained.end() - 1
        at = closed + 1
        while check := _NULL_CHECK_RX.match(self.code, at):
            at = self._pair.get(check.end() - 1, len(self.code)) + 1
        while self.code[at:at + 1] in (" ", "\t", "\n", ";"):
            at += 1
        m = _APPEND_RX.match(self.code, at)
        return m.end() - 1 if m and m["to"] in names else -1

    def reached(self, start: int, end: int, goal: Goal, step: int = 0, seen: dict[tuple[int, int], set[int]] | None = None) -> set[int]:
        """식의 값이 될 수 있는 식 가운데 goal 이 찾는 것의 시작 위치. 갈래, 표기만 바꾸는 호출, 변수·필드, 이 파일의 메서드와 그 인자를 따라간다."""
        seen = {} if seen is None else seen
        start, end = self._trim(start, end)
        if step > MAX_STEPS or not 0 < end - start <= MAX_VALUE:
            return set()
        if (start, end) not in seen:
            seen[start, end] = set()                              # 푸는 중에는 빈 집합: 자기 자신을 가리키는 값
            found = goal.leaf(start, end)
            seen[start, end] = {start} if found else set() if found is None else self._inside(start, end, goal, step + 1, seen)
        return seen[start, end]

    def _inside(self, start: int, end: int, goal: Goal, step: int, seen: dict[tuple[int, int], set[int]]) -> set[int]:
        code = self.code

        def into(*spans: tuple[int, int]) -> set[int]:
            return set().union(*(self.reached(*span, goal, step, seen) for span in spans))

        if cast := _CAST_RX.match(code, start, end):
            return into((cast.end(), end))
        if code[start] == "(" and self._pair.get(start) == end - 1:
            return into((start + 1, end - 1))
        flat = self._flat(start, end)
        if self.kotlin and (cast := re.search(r"\s+as\??\s+[\w.]+\??$", flat)):
            return into((start, start + cast.start()))
        if branches := self._branches(start, end, flat):
            return into(*branches)
        if _OPERATOR_RX.search(flat):
            return set()
        if "+" in flat:
            return into(*self._parts(start, end, "+")) if goal.joins else set()
        end = self._back(end, " \t\n?!")
        at, own, owner = self._root(start, end)
        if code[end - 1] == ")" and (opened := self._pair.get(end - 1, -1)) > start:
            name, begin, dot = self._callee(start, opened)
            args = self._arguments(opened)
            if name in _RECODES and args and args[0][0] < args[0][1]:
                return into(args[0])
            if begin == at:
                return into(*(span for m in self._definitions(name, at, owner)[1] for span in self._results(m)[0]))
            return into((start, dot)) if dot > start and name in _RESHAPES else set()
        if _NAME_RX.fullmatch(code, at, end) is None or (declared := self._declaration(code[at:end], at, own, owner)) is None:
            return set()
        name = code[at:end]
        spans, settled = self._stored(name, at, declared)
        if settled:
            return into(*spans)
        if self._is_argument(declared):
            return into(*spans, *declared.values, *self._passed(declared))
        spans = [*declared.values, *((i, self._end(i)) for i in self._given(name, declared))]
        found = [into(span) for span in spans[:MAX_ASSIGNED + 1] if self._flat(*self._trim(*span)) not in _EMPTY]
        # 여러 곳에서 대입하는 필드는 어느 값이 쓰이는지 모르므로 모든 대입이 닿아야 한다
        return set().union(*found) if len(spans) <= MAX_ASSIGNED and name not in self._appended and all(found) else set()

    @functools.cached_property
    def _calls(self) -> dict[str, list[re.Match]]:
        """이름 → 그 이름 뒤에 괄호가 열리는 자리 (호출과 정의)."""
        return self._index(re.compile(rf"(?<![\w$])(?P<name>{_IDENT})\s*\("))

    def _parameter(self, declared: _Declared) -> tuple[int, str, int, int]:
        """인자로 선언한 이름의 (메서드의 여는 괄호, 메서드의 이름, 인자의 순서, 인자의 수)."""
        opened = self._brackets[self._enclosing(declared.pos)][0]
        params = self._arguments(opened)
        return opened, self._callee(0, opened)[0], next((i for i, (start, end) in enumerate(params) if start <= declared.pos < end), -1), len(params)

    def _passed(self, declared: _Declared) -> list[tuple[int, int]]:
        """이 파일의 호출이 메서드·생성자의 인자에 넣는 값들."""
        opened, name, index, count = self._parameter(declared)
        if not name or name in _CONTROL or index < 0:
            return []
        written = re.compile(rf"{re.escape(_NAME_RX.match(self.code, declared.pos).group())}\s*=(?!=)")          # Kotlin 의 이름 붙은 인자
        out: list[tuple[int, int]] = []
        for m in self._calls.get(name, ()):
            given = self._arguments(m.end() - 1)
            at, _, owner = self._root(self._start(m.end("name")), m.end() - 1)
            if m.end() - 1 == opened or at != m.start() or len(given) > count or len(given) < count and not self.kotlin:
                continue
            known = self._definitions(name, at, owner)[1]
            if known and all(d.end() - 1 != opened for d in known):          # 다른 클래스의 같은 이름
                continue
            named = [(kw.end(), end) for start, end in given if self.kotlin and (kw := written.match(self.code, start, end))]
            out += named or given[index:index + 1]
        return out[:MAX_ASSIGNED]

    def passed_texts(self, call: re.Pattern, wanted: set[int]) -> dict[int, list[int]]:
        """call 이 여는 호출의 첫 인자에 닿는 문자열 상수의 위치 → 그 호출의 위치들. wanted 의 상수만 찾고, 이어 붙이거나 일부를 바꾼 문자열은 아니다."""
        return self._first_arguments(call, self._texts(wanted))

    def _texts(self, wanted: set[int]) -> Goal:
        def leaf(start: int, end: int) -> bool | None:
            return None if re.search(r"\breplace\w*\s*\(\s*\)$", self._flat(start, end)) else start in wanted and self._is_text(start, end)
        return Goal(leaf, joins=False)

    def foreign_names(self, call: re.Pattern) -> list[tuple[str, int, list[int]]]:
        """call 이 여는 호출의 첫 인자에 닿는 이 파일에 선언이 보이지 않는 이름 (Const.T, 물려받은 T) 의 (이름, 적은 위치, 그 호출의 위치들)."""
        def leaf(start: int, end: int) -> bool:
            if _PATH_RX.fullmatch(self.code, start, end) is None or self._root(start, end)[0] != start:
                return False
            return self._declaration(_NAME_RX.match(self.code, start).group(), start) is None
        return [(re.sub(r"\s", "", _PATH_RX.match(self.code, start).group()), start, calls)
                for start, calls in self._first_arguments(call, Goal(leaf, joins=False)).items()]

    def text_parameters(self, call: re.Pattern) -> list[tuple[str, int, int, list[int]]]:
        """메서드가 받아 call 이 여는 호출의 첫 인자에 그대로 넘기는 문자열 인자의 (메서드의 이름 Aes.enc, 인자의 순서, 인자의 수, 그 호출의 위치들)."""
        out = []
        for start, calls in self._first_arguments(call, Goal(self.is_text_argument, joins=False)).items():
            opened, name, index, count = self._parameter(self._declaration(_NAME_RX.match(self.code, start).group(), start))
            if name and index >= 0:
                out.append((".".join([*self.class_names(opened)[:1], name]), index, count, calls))
        return out

    def calls_of(self, names: Iterable[str]) -> Iterator[tuple[str, int]]:
        """이름이 names 에 있는, 이 파일에 정의하지 않은 메서드를 부르는 곳의 (적은 이름 Aes.enc, 여는 괄호)."""
        for name in names:
            defined = any(m.group("type") not in _NOT_TYPES for m in self._methods.get(name, ()))
            for m in self._calls.get(name, ()):
                written = re.sub(r"\s", "", self.code[self._start(m.end("name")):m.end("name")])
                if _PATH_RX.fullmatch(written) and (written != name or not defined):
                    yield written, m.end() - 1

    def given_texts(self, opened: int, index: int, count: int, wanted: set[int]) -> set[int]:
        """opened 에서 여는 인자 count 개의 호출에서 index 번째 인자에 닿는 문자열 상수의 위치 (passed_texts 와 같은 기준)."""
        args = self._arguments(opened)
        return self.reached(*args[index], self._texts(wanted)) if len(args) == count else set()

    def _first_arguments(self, call: re.Pattern, goal: Goal) -> dict[int, list[int]]:
        out: dict[int, list[int]] = {}
        for m in call.finditer(self.code):
            for start in self.reached(*args[0], goal) if (args := self._arguments(m.end() - 1)) else ():
                out.setdefault(start, []).append(m.start())
        return out

    def constant_name(self, pos: int) -> str:
        """pos 의 문자열이 값의 전부이고 다시 대입하지 않는 필드의 이름 (바깥 클래스부터 Const.T). 그런 필드가 아니면 빈 문자열."""
        m = _VALUE_OF_RX.search(self.code, max(0, pos - 200), pos)
        declared = self._declaration(m.group(1), m.start(1)) if m else None
        if declared is None or declared.pos != m.start(1) or not declared.is_field or self._is_argument(declared):
            return ""
        if not self._is_text(*self._trim(*declared.values[0])) or self._given(m.group(1), declared) or m.group(1) in self._appended:
            return ""
        return ".".join([*self.class_names(pos)[:1], m.group(1)])

    def class_names(self, pos: int) -> list[str]:
        """pos 를 감싼 클래스들의 이름을 안쪽부터: Outer.Inner, Outer."""
        names, block = [], self._class_block(pos)
        while block >= 0:
            names.insert(0, self._class_name(block))
            block = self._class_block(self._brackets[block][0])
        return [".".join(names[:n]) for n in range(len(names), 0, -1)]

    def field_owners(self, name: str) -> set[str]:
        """name 을 필드로 선언한 클래스들의 이름 (Outer.Inner)."""
        declared = {found.pos for at in self._names.get(name, ()) if (found := self._declaration(name, at)) is not None and found.is_field}
        return {names[0] for pos in declared if (names := self.class_names(pos))}

    def constant_uses(self, pos: int) -> Iterator[int]:
        """pos 의 문자열이 값의 전부인 상수(constant_name)를 이 파일에서 쓰는 이름의 끝."""
        if name := self.constant_name(pos).rpartition(".")[2]:
            made = _VALUE_OF_RX.search(self.code, max(0, pos - 200), pos).start(1)
            for at in self._names[name]:
                if self.names_field(self._start(at + len(name)), at + len(name), {made}):
                    yield at + len(name)

    def stores_key(self, opened: int) -> bool:
        """opened 에서 여는 putString("이름", 값) 이 설정 편집기에 비밀 키·개인키의 바이트(getEncoded)를 넣는지. 감싸거나 암호화한 값은 아니다."""
        args, (_, begin, dot) = self._arguments(opened), self._callee(0, opened)
        if len(args) != 2 or self.trace(begin) != WEAK and self.type_at(self.code[self._start(dot):dot].strip(" \t\n?!") if dot > 0 else "", begin) != "Editor":
            return False
        return bool(self.reached(*args[1], Goal(self._is_key_bytes)))

    def _is_key_bytes(self, start: int, end: int) -> bool:
        if (m := _KEY_BYTES_RX.search(self.code, start, end)) is None or m.start() <= start:
            return False
        of = start, m.start()
        if self.reached(*of, Goal(lambda a, b: self._made_by(a, b) in _KEY_MAKERS)):
            return True
        return not self.reached(*of, Goal(lambda a, b: self._made_by(a, b) == "generateSecret")) and self._declared_type(*of) in _KEY_TYPES

    def _made_by(self, start: int, end: int) -> str:
        """식의 바깥 호출이나 속성의 이름: factory.generateKey() → generateKey, pair.private → private."""
        end = self._back(end, " \t\n?!")
        if self.code[end - 1] == ")" and (opened := self._pair.get(end - 1, -1)) > start:
            return self._callee(start, opened)[0]
        last = self.code.rfind(".", start, end) + 1
        return self.code[last:end].strip() if last > start and _NAME_RX.fullmatch(self.code, self._forward(last, end), end) else ""

    def _declared_type(self, start: int, end: int) -> str:
        """변수나 이 파일의 메서드에 적힌 형식의 이름."""
        at, own, owner = self._root(start, end)
        if _NAME_RX.fullmatch(self.code, at, end):
            declared = self._declaration(self.code[at:end], at, own, owner)
            return declared.type if declared else ""
        if self.code[end - 1] != ")" or (called := self._callee(start, self._pair.get(end - 1, end - 1)))[1] != at:
            return ""
        types = {m.group("type") or (written.group(1) if (written := re.compile(r"\s*:\s*([\w$]+)").match(self.code, self._pair.get(m.end() - 1, 0) + 1)) else "")
                 for m in self._definitions(called[0], at, owner)[1]}
        return types.pop() if len(types) == 1 else ""

    def is_text_argument(self, start: int, end: int) -> bool:
        """메서드가 받은 문자열 인자를 그대로 쓰는 이름인지. 다시 대입한 값이 늘 쓰이는 이름은 아니다."""
        if _NAME_RX.fullmatch(self.code, start, end) is None:
            return False
        name = self.code[start:end]
        declared = self._declaration(name, start)
        return declared is not None and declared.type in _TEXT_TYPES and self._is_argument(declared) and not self._stored(name, start, declared)[1]

    def block_use(self, at: int) -> int:
        """at 에서 만드는 AES 객체에 같은 메서드가 넣는 입력(update·doFinal)의 모양. 모두 한 블록이면 ONE_BLOCK, 반복문 안에서 한 블록씩 넣으면 LOOPED 이다.
        자료를 한 블록씩 잘라 그대로 넣는 반복은 자료 전체를 넣는 것과 같으므로, 한 블록임이 보이지 않는 입력과 함께 MORE 이다."""
        if (body := self._body(at)) is None:
            return MORE
        if body not in self._block_inputs:
            self._block_inputs[body] = self._inputs(body)
        made, inputs = _VALUE_OF_RX.search(self.code, max(0, at - 200), at), self._block_inputs[body]
        return max((inputs[name] for name in ((None, made.group(1)) if made else ("",)) if name in inputs), default=MORE)

    def _inputs(self, body: tuple[int, int]) -> dict[str | None, int]:
        """메서드 본문의 update·doFinal 을 부른 대상의 이름 → 넣는 입력의 모양. 대상을 적지 않은 호출은 None, 모든 호출을 합친 것은 빈 문자열에 둔다."""
        calls: list[tuple[str | None, int, list[_Cut] | None]] = []
        for m in _INPUT_CALL_RX.finditer(self.code, *body):
            args = self._arguments(m.end() - 1)
            if len(args) == 1 and args[0][0] < args[0][1]:
                calls.append((m.group(1), m.end() - 1, self._cut(*args[0], 0)))
            elif len(args) > 2:                                   # update(입력, 시작, 길이, …)
                whole = self._size(*args[2]) != AES_BLOCK
                calls.append((m.group(1), m.end() - 1, None if whole else [_Cut(tuple(_NAME_RX.findall(self.code, *args[0])[-1:]), args[1])]))
        sliced = {self._enclosing(cut.offset[0]) for _, _, cuts in calls for cut in cuts or ()}
        known: dict[tuple[str, tuple[int, int]], tuple[bool, bool]] = {}
        out: dict[str | None, int] = {}
        for owner, opened, cuts in calls:
            use = MORE if cuts is None else ONE_BLOCK if (loop := self._loop(opened, body[0])) is None else LOOPED
            if use == LOOPED and any(self._cuts_through(cut, loop, sliced, known) for cut in cuts):
                use = MORE
            for name in {owner, ""}:
                out[name] = max(out.get(name, ONE_BLOCK), use)
        return out

    def _cut(self, start: int, end: int, step: int) -> list[_Cut] | None:
        """한 블록인 식이 배열에서 잘라 온 자리들 (잘라 온 것이 아니면 빈 목록). 한 블록임이 보이지 않으면 None."""
        start, end = self._trim(start, end)
        if (start, end) not in self._cuts:
            self._cuts[start, end] = None                         # 푸는 중에는 None: 자기 자신을 가리키는 값
            self._cuts[start, end] = self._cut_from(start, end, step)
        return self._cuts[start, end]

    def _cut_from(self, start: int, end: int, step: int) -> list[_Cut] | None:
        if m := _ARRAY_RX.fullmatch(self.code, start, end):
            return [] if self._size(*m.span(m.lastgroup)) == AES_BLOCK else None
        if m := _RANGE_RX.fullmatch(self.code, start, end):
            first, last = (re.sub(r"\s", "", m.group(side)) for side in "ab")
            if last == f"{first}+{AES_BLOCK}":
                return [_Cut(tuple(_NAME_RX.findall(m.group("of") or m.group("on") or "")[-1:]), self._trim(*m.span("a")))]
            return [] if first == "0" and self._size(*m.span("b")) == AES_BLOCK else None
        at, own, owner = self._root(start, end)
        if step > MAX_STEPS or _NAME_RX.fullmatch(self.code, at, end) is None:
            return None
        name = self.code[at:end]
        spans, settled = self._stored(name, at, self._declaration(name, at, own, owner))
        found = [self._cut(*span, step + 1) for span in spans]
        if not settled or not found or None in found:
            return None
        return [_Cut((name, *cut.arrays), cut.offset) for cuts in found for cut in cuts]

    def _loop(self, at: int, body: int) -> tuple[int, int] | None:
        """body 에서 열리는 메서드 본문 안에서 at 을 되풀이하는 가장 바깥 반복문의 구간. 없으면 None."""
        found, inside = self._bare_loop(at), self._enclosing(at)
        for _ in range(MAX_NESTING):
            if inside < 0 or self._brackets[inside][0] <= body:
                break
            if inside not in self._loop_of:
                self._loop_of[inside] = self._bare_loop(self._brackets[inside][0]) or self._repeated(inside)
            found, inside = self._loop_of[inside] or found, self._brackets[inside][2]
        return found

    def _repeated(self, bracket: int) -> tuple[int, int] | None:
        """괄호가 반복문의 블록이나 되풀이해 부르는 람다이면 그 구간: for (…) {, do {, repeat(n) {, forEach {, forEach(i ->."""
        opened, closed = self._brackets[bracket][:2]
        name, begin, _ = self._callee(0, opened)
        before = self._back(opened) - 1
        if not name and self.code[opened] == "{" and before in self._pair and self.code[before] == ")":
            name, begin, _ = self._callee(0, self._pair[before])
        return (begin, closed) if name in _REPEATING and self.code[opened] != "[" else None

    def _bare_loop(self, at: int) -> tuple[int, int] | None:
        """at 이 중괄호 없는 for·while 의 문장 안이면 그 반복문의 구간."""
        for m in _BARE_LOOP_RX.finditer(self.code, max(0, at - 400), at):
            closed = self._pair.get(m.end() - 1, at)
            before = self._back(m.start()) - 1
            if closed >= at or self.code[before] == "}" and self._callee(0, self._pair.get(before, 0))[0] == "do":          # do { … } while (…)
                continue
            if (end := self._statement(self._forward(closed + 1, len(self.code)))) > at:
                return m.start(), end
        return None

    @functools.cached_property
    def _names(self) -> dict[str, list[int]]:
        """이름 → 나온 위치들."""
        out: dict[str, list[int]] = {}
        for m in _NAME_RX.finditer(self.code):
            out.setdefault(m.group(), []).append(m.start())
        return out

    def _cuts_through(self, cut: _Cut, loop: tuple[int, int], sliced: set[int], known: dict[tuple[str, tuple[int, int]], tuple[bool, bool]]) -> bool:
        """반복문이 자르는 위치를 옮기면서, 자른 배열을 다른 곳에 쓰지 않는지: 자료를 블록마다 그대로 넣는 반복이다.
        배열을 섞거나 다시 읽는 반복(CMAC, CBC 를 직접 만든 코드)은 아니다."""
        def seen(name: str) -> tuple[bool, bool]:
            if (name, loop) not in known:
                spots = self._names.get(name, [])
                spots = spots[bisect.bisect_left(spots, loop[0]):bisect.bisect_left(spots, loop[1])]
                known[name, loop] = any(self._changes(at, at + len(name)) for at in spots), any(self._mixes(at, at + len(name), sliced) for at in spots)
            return known[name, loop]

        names = _NAME_RX.findall(self.code, *cut.offset)
        moving = any(self.kotlin and name == "it" or seen(name)[0] for name in names)
        return moving and bool(cut.arrays) and not any(seen(name)[1] for name in cut.arrays)

    def _changes(self, start: int, end: int) -> bool:
        """[start, end) 의 이름이 값이 바뀌는 자리인지: 증감, 숫자가 아닌 값의 대입, 반복문·람다의 변수."""
        before = self._back(start)
        return _CHANGED_RX.match(self.code, end) is not None or self.code[max(0, before - 2):before] in ("++", "--")

    def _mixes(self, start: int, end: int, sliced: set[int]) -> bool:
        """[start, end) 의 배열을 암호 객체에 넣거나 sliced 의 괄호로 자르거나 길이를 보는 것 말고 다른 데 쓰는지."""
        if _MEASURED_RX.match(self.code, end):
            return False
        if copied := _COPIED_RX.match(self.code, end):
            return self._enclosing(copied.end()) not in sliced
        inside = self._enclosing(start)
        name = self._callee(0, self._brackets[inside][0])[0] if inside >= 0 else ""
        return name not in ("update", "doFinal") and not (name == "copyOfRange" and inside in sliced)

    def _size(self, start: int, end: int) -> int:
        """숫자나 숫자 상수, 암호 객체의 블록 크기로 적은 길이. 알 수 없으면 -1."""
        start, end = self._trim(start, end)
        text = self.code[start:end]
        if text.isdigit():
            return int(text)
        if re.search(r"\.\s*(?:getBlockSize\s*\(\s*\)|blockSize)$", text):
            return AES_BLOCK
        at, own, owner = self._root(start, end)
        declared = self._declaration(self.code[at:end], at, own, owner) if _NAME_RX.fullmatch(self.code, at, end) else None
        if declared is None or not declared.values or self._given(self.code[at:end], declared) or self.code[at:end] in self._appended:
            return -1
        value = self.code[slice(*self._trim(*declared.values[0]))]
        return int(value) if value.isdigit() else -1

    # --- 실행 조건 --------------------------------------------------------------------------------

    def only_if(self, flag: re.Pattern, holds: Callable[[re.Match], bool] = lambda m: True) -> Iterator[tuple[int, int]]:
        """flag 가 참일 때만 실행되는 구간: if (flag) 와 && 로 이은 조건 뒤의 블록이나 문장 하나. holds 는 flag 의 일치가 찾는 조건이 맞는지 한 번 더 묻는다."""
        for m in _IF_RX.finditer(self.code):
            closed = self._pair.get(m.end() - 1, -1)
            if flag.search(self.code, m.end(), closed) and self._implies(m.end(), closed, flag, holds):
                start = self._forward(closed + 1, len(self.code))
                yield start, self._statement(start)

    def names_field(self, start: int, end: int, fields: set[int]) -> bool:
        """[start, end) 에 적은 이름(D, this.D, A.D)이 fields 의 위치에 선언한 필드인지. 가리는 인자·지역 변수, 다른 객체나 다른 파일의 클래스에 있는
        같은 이름은 아니다."""
        at, field, owner = self._root(start, end)
        if (m := _NAME_RX.fullmatch(self.code, at, self._trim(at, end)[1])) is None:
            return False
        declared = self._declaration(m.group(), at, field, owner)
        return declared is not None and declared.pos in fields and (declared.owner == owner if owner else declared.start <= at < declared.end)

    def _implies(self, start: int, end: int, flag: re.Pattern, holds: Callable[[re.Match], bool], step: int = 0) -> bool:
        """조건이 참이면 flag 도 참인지: && 로 이은 항 하나가 flag 이다. ||, 부정, 비교가 있으면 아니다."""
        start, end = self._trim(start, end)
        if step > MAX_STEPS or not 0 < end - start <= MAX_VALUE:
            return False
        if self.code[start] == "(" and self._pair.get(start) == end - 1:
            return self._implies(start + 1, end - 1, flag, holds, step + 1)
        flat = self._flat(start, end)
        if "||" in flat or "?" in flat and not self.kotlin:
            return False
        parts = self._parts(start, end, "&&")
        if len(parts) > 1:
            return any(self._implies(*part, flag, holds, step + 1) for part in parts)
        return (m := flag.fullmatch(self.code, start, end)) is not None and holds(m)

    def _statement(self, start: int) -> int:
        """start 에서 시작하는 블록이나 문장 하나의 끝. 문장 안의 블록 뒤는 넣지 않고(for (…) { … } 다음 문장), 괄호의 짝이 없거나 블록 없이 너무 길면 start 이다."""
        at = start
        while mark := _STATEMENT_RX.search(self.code, at, start + MAX_VALUE):
            if mark.group() in ("(", "[", "{"):
                if (closed := self._pair.get(mark.start())) is None:
                    return start
                at = closed + 1
                if mark.group() == "{":
                    return at
            elif mark.group() == "\n" and not self.kotlin:        # Kotlin 은 문장 끝에 ; 이 없다
                at = mark.end()
            else:
                return mark.start()
        return start
