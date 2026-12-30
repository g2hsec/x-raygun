"""입력 칸의 글과 값 바로 앞에 적은 문구 (source.grep 의 저장·로그 규칙).

변수 이름만으로는 무슨 값인지 모르는 호출을 코드에 드러난 것으로 가른다: 입력 칸에서 바로 꺼낸 글(getText()), 값 앞의 문구("access token: "),
선언에 적은 형식, 저장소를 만드는 식. 무엇이 비밀값의 이름인지는 adb 의 이름 규칙이 정하고 여기서 낱말을 더하지 않는다.
"""
from __future__ import annotations

import re
from typing import Iterable, Iterator

from . import adb, value_origin
from .value_origin import MAX_STEPS, MAX_VALUE, WEAK, Origin

NEAR = 400                                     # 값 앞에서 문구를 찾는 글자 수
_CHAIN = r"(?:[\w$]{1,60}(?:\(\s{0,5}\))?[?!]{0,2}\s{0,5}\.\s{0,5}){0,4}"          # 이름 앞의 대상: resp., getSession().
_OPENED = r"(?:(?:\([\w.]{1,40}\)|\(|(?:String\s?\.\s?)?valueOf\()\s{0,5}){0,3}"          # 값을 감싼 형변환과 괄호: ((Object) x)
_BESIDE_RX = re.compile(rf"""(?P<q>["'`])(?P<said>(?:(?!(?P=q))[^\\\n]|\\.){{0,300}})(?P=q)(?P<args>(?:\s{{0,20}},[^,;"'`\n]{{1,120}}){{0,8}})\s{{0,20}}(?P<mark>[+,])\s{{0,20}}{_OPENED}{_CHAIN}\Z""")
_INSIDE_RX = re.compile(rf"(?P<said>[^\"'`\n]{{0,400}})(?:\$\{{?|\\\()\s?{_CHAIN}\Z")          # 문자열 안에 적은 값: "Bearer $token", "\(token)"
_TEMPLATED = (".kt", ".js", ".jsx", ".ts", ".tsx", ".dart", ".swift", ".html")
_SPEC_RX = re.compile(r"%(?:\d{1,2}\$)?[-#+ 0,(]{0,5}\d{0,3}(?:\.\d{1,2})?[a-zA-Z@]|\{\}")          # 서식 문자열에서 값이 들어갈 자리
# HTTP 의 인증 머리글과 방식 이름 (RFC 6750, RFC 6265)
_HTTP_LOGIN_RX = re.compile(r"\b(?:Authorization|(?:Set-)?Cookie)\b[\"'\\]{0,4}\s{0,5}[:=]\s{0,5}[\"'\\]{0,4}(?:\w{1,20}\s{1,5})?\Z|\bBearer\b[\s:=\"'\\]{0,5}\Z", re.I)
_WORD_RX = re.compile(r"[\w가-힣]+")
# 문구의 뜻을 바꾸지 않고 뒤의 값에 잇는 말: password is, password entered, PIN 번호, 비밀번호 입력값은
_SAID_RX = re.compile(r"(?:\s{1,5}(?:is|was|entered|typed|input|field)|(?:(?<=pin)|(?<=otp)|(?<=cv[cv]))\s?번호|\s?입력\s?값?)?(?:은|는|이|가|을|를)?[\s:=]{0,10}\Z", re.I)
# 토큰·세션 앞에 적어 로그인의 것임을 나타내는 우리말. adb 의 영문 이름 규칙(login token, access token)으로 읽는다
_KIND_KO = {"로그인": "login", "액세스": "access", "엑세스": "access", "접근": "access", "인증": "auth", "리프레시": "refresh", "갱신": "refresh", "세션": "session", "토큰": "token"}
_KIND_KO_RX = re.compile(r"(?<![미비])(로그인|액세스|엑세스|접근|인증|리프레시|갱신|세션)[\s_\-]?(토큰|세션)|(?<=[a-z])[\s_\-]?토큰", re.I)
_VIEW_RX = re.compile(r"(?:EditText|TextView)$")          # 안드로이드의 입력 칸 클래스와 그 하위 클래스의 이름
_VIEW_CAST_RX = re.compile(r"\(\s{0,5}(?:\w{1,60}\.){0,6}\w{0,60}(?:EditText|TextView)\s{0,5}\)")
_TEXT_TYPES = frozenset("String CharSequence Editable StringBuilder StringBuffer char Char Character CharArray byte Byte ByteArray Object Any "
                        "short int long float double Short Integer Int Long Float Double BigInteger BigDecimal".split())
_TEXT_INSIDE = r"<[^;(){}=\n]{0,200}\b(?:String|CharSequence)\b[^;(){}=\n]{0,200}>"          # Optional<String> 은 출력하면 안의 글이 나온다
_JAVA_HOLDER_RX = re.compile(rf"{_TEXT_INSIDE}(?:\[\])?\s{{1,20}}\Z")
_KOTLIN_HOLDER_RX = re.compile(rf"\s{{0,20}}:\s{{0,20}}[\w.$]{{1,80}}{_TEXT_INSIDE}")
_SCRIPT_RX = re.compile(r"\b(?:setJavaScriptEnabled\s{0,20}\(|javaScriptEnabled\s{0,20}=(?!=))\s{0,20}(\w{1,60})?")
_FILE_ORIGIN_RX = re.compile(r"\b(?:setAllow|allow)(?:File|Universal)AccessFromFileURLs\b")
_CREATED_RX = re.compile(r"\s{0,20}(?:new\s{1,20})?(?:[a-z]\w{0,60}\.){0,8}([A-Z]\w{0,80})\s{0,20}\(")


# --- 이름과 문구 ---------------------------------------------------------------------------------

def names_secret(text: str) -> bool:
    """글에 적은 이름 하나라도 비밀값의 이름인지: etPassword, findViewById(R.id.pin_input)."""
    return any(adb.sensitive_name(word) == "strong" for word in set(_WORD_RX.findall(text)))


def _last_words(label: str, count: int) -> list[str]:
    """값 바로 앞 구절의 끝 낱말들. 쉼표나 마침표 앞은 다른 값을 설명하는 말이다."""
    return adb.name_tokens(re.split(r"[,;|/\n]|[.!?]\s", label)[-1])[-count:]


def label_secret(label: str) -> bool:
    """값 앞의 문구가 비밀값을 가리키는지: "password: ", "password is ", "비밀번호 = ". 비밀번호의 힌트·정책·길이를 적은 문구는 아니다."""
    said = _SAID_RX.sub("", label)
    return _secret_key("_".join(_last_words(said, 2)))


def says_login(label: str) -> bool:
    """값 앞의 문구나 값의 이름이 로그인의 토큰·세션이라고 적었는지: "access token: ", "login session id: ", "JSESSIONID=", "Authorization: Bearer ".
    세션 앞의 낱말은 토큰 앞에 있을 때 로그인 토큰의 이름이 되는 것만이다 (login, auth 는 그렇고 ga, media 는 아니다)."""
    if _HTTP_LOGIN_RX.search(label):
        return True
    words = _last_words(_KIND_KO_RX.sub(lambda m: f" {_KIND_KO[m[1]]} {_KIND_KO[m[2]]} " if m[1] else " token ", label), 4)
    if words and adb.log_noun(words[-1]) == "cookie":
        return True
    at = max((i for i, word in enumerate(words) if word in ("token", "tokens", "session")), default=0)
    name = "_".join([*words[max(0, at - 2):at], "token"])          # instance id token 의 종류는 두 낱말 앞에 있다
    return at > 0 and not adb.other_token(name) and adb.sensitive_name(f"{words[at - 1]}_token") == "strong"


def label_before(content: str, at: int, rel: str) -> str:
    """at 에 적은 값의 바로 앞 문구: 이어 붙인 문자열("token: " + x), 문자열 안에 적은 값("token: $x"), 서식 문자열의 그 자리("%s"). 없으면 빈 문자열."""
    templated = rel.endswith(_TEMPLATED)
    if at and content[at - 1] == "$" and not templated:          # 디컴파일한 변수의 이름($token)
        at -= 1
    if not at or content[at - 1] not in " \t\n.+,({$":
        return ""
    head = content[max(0, at - NEAR):at]
    if templated and (m := _INSIDE_RX.match(head, max(head.rfind(mark) for mark in "\"'`\n") + 1)):
        return m["said"]
    if (m := _BESIDE_RX.search(head)) is None:
        return ""
    said, nth = m["said"], m["args"].count(",")
    if m["mark"] == "," and (specs := list(_SPEC_RX.finditer(said))):
        return said[specs[nth - 1].end() if nth else 0:specs[nth].start()] if nth < len(specs) else ""
    return "" if nth else said


def operand(content: str, end: int) -> str:
    """end 앞에서 끝나는 식 하나 (메서드를 부른 대상). 괄호의 짝을 세어 이어 붙인 앞의 값과 나눈다."""
    depth, at = 0, end
    while at and end - at < NEAR:
        mark = content[at - 1]
        if mark in ")]":
            depth += 1
        elif mark in "([":
            if not depth:
                break
            depth -= 1
        elif not depth and mark in "+,;={}\"'`\n":
            break
        at -= 1
    return content[at:end]


# --- 변수와 식 -----------------------------------------------------------------------------------

class Reader(value_origin.Tracer):
    """입력 칸의 글이 들어가는 식과 변수에 담긴 것의 종류를 읽는다."""

    def holds_text(self, name: str, at: int) -> bool | None:
        """at 에서 보이는 변수가 글이나 숫자인지. 다른 객체로 선언했으면 False, 선언이나 형식이 보이지 않으면 None."""
        declared = self._declaration(name, at)
        if declared is None:
            return None
        if declared.type in ("", "var", "val"):
            if not declared.values or declared.values[0][0] < declared.pos:          # 람다의 인자
                return None
            made = _CREATED_RX.match(self.code, declared.values[0][0])
            return made is None or made.group(1) in _TEXT_TYPES
        if declared.type in _TEXT_TYPES or len(declared.type) == 1:                   # 형식 인자 T
            return True
        after = declared.pos + len(name)
        inside = _KOTLIN_HOLDER_RX.match(self.code, after) if self.kotlin else _JAVA_HOLDER_RX.search(self.code, max(0, declared.pos - NEAR), declared.pos)
        return inside is not None

    def given(self, name: str, at: int) -> list[tuple[int, int]]:
        """at 에서 보이는 변수의 선언과 대입에 적은 값의 구간."""
        declared = self._declaration(name, at)
        return [*(declared.values if declared else ()), *((i, self._end(i)) for i in self._given(name, declared))]

    def typed(self, start: int, end: int, step: int = 0, turned: bool = False) -> Iterator[tuple[int, int, bool]]:
        """식의 값에 그대로 들어가는 입력 칸의 글 X.getText() 의 (X 의 구간, 화면의 글임이 코드에 드러나는지). 표기만 바꾸는 호출, 이어 붙인 문자열,
        대입이 모두 보이는 지역 변수를 따라가고, 다른 호출(암호화, 가리기)에 넘긴 값과 조건에 따라 갈리는 값은 넣지 않는다.
        turned: 바깥에서 toString() 으로 글로 바꾸었다 (화면의 글은 Editable 이라 필요하고, 해석기의 getText() 는 이미 문자열이다)."""
        start, end = self._trim(start, end)
        if step > MAX_STEPS or not 0 < end - start <= MAX_VALUE:
            return
        code = self.code
        if len(parts := self._parts(start, end, "+")) > 1:
            for part in parts:
                yield from self.typed(*part, step + 1)
            return
        if code[start] == "(" and self._pair.get(start) == end - 1:
            yield from self.typed(start + 1, end - 1, step + 1, turned)
            return
        if cast := value_origin._CAST_RX.match(code, start, end):
            yield from self.typed(cast.end(), end, step + 1, turned)
            return
        if value_origin._OPERATOR_RX.search(self._flat(start, end)):
            return
        end = self._back(end, " \t\n?!")
        called = code[end - 1] == ")"
        opened = self._pair.get(end - 1, -1) if called else end
        if opened <= start:
            return
        begin = stop = self._back(opened)
        while begin > start and (code[begin - 1].isalnum() or code[begin - 1] in "_$"):
            begin -= 1
        name, before = code[begin:stop], self._back(begin, " \t\n?!")
        owner = (start, before - 1) if before - 1 > start and code[before - 1] == "." else None
        args = [span for span in self._arguments(opened) if span[0] < span[1]] if called else []
        if owner and not args and name in (("getText", "getEditableText") if called else ("text", "editableText") if self.kotlin else ()):
            yield *owner, turned or self._is_view(*owner)
        elif owner and called and name in value_origin._RESHAPES:
            yield from self.typed(*owner, step + 1, turned or name == "toString")
        elif called and args and (name in value_origin._RECODES or name == "format"):
            for arg in args if name == "format" else args[:1]:
                yield from self.typed(*arg, step + 1, turned or name == "valueOf")
        elif not owner and not called and begin == start:
            yield from self._typed_name(name, start, step)

    def _typed_name(self, name: str, at: int, step: int) -> Iterator[tuple[int, int, bool]]:
        """지역 변수에 담길 수 있는 값이 모두 입력 칸의 글일 때 그 글."""
        declared = self._declaration(name, at)
        if declared is None or declared.is_field:
            return
        spans, settled = self._stored(name, at, declared)
        found = [list(self.typed(*span, step + 1)) for span in spans] if settled else []
        if found and all(found):
            yield from found[0]

    def script_off(self) -> Iterator[tuple[int, int]]:
        """file 출처 제한을 푸는 설정 가운데 같은 메서드에서 같은 WebSettings 의 JavaScript 를 끈 것의 구간. 파일의 다른 곳에서 그 대상의 JavaScript 를
        켜거나 값을 알 수 없게 정하면 아니다."""
        off: dict[str, set[tuple[int, int] | None]] = {}          # 대상 → JavaScript 를 끈 메서드의 본문
        on: set[str] = set()
        for m in _SCRIPT_RX.finditer(self.code):
            of = self._target(m.start())
            if m.group(1) == "false":
                off.setdefault(of, set()).add(self._body(m.start()))
            else:
                on.add(of)
        for m in _FILE_ORIGIN_RX.finditer(self.code) if off else ():
            of, body = self._target(m.start()), self._body(m.start())
            if of and body and of not in on and body in off.get(of, ()):
                yield m.span()

    def _target(self, pos: int) -> str:
        """pos 의 호출이나 대입의 대상을 적은 글: s, w.getSettings(), 대상을 적지 않은 Kotlin 람다는 람다를 받는 식."""
        before = self._back(pos, " \t\n?!")
        span = (self._start(before - 1), before - 1) if before and self.code[before - 1] == "." else next(self._receivers(pos), None) if self.kotlin else None
        return re.sub(r"[\s?!]", "", self.code[slice(*span)]) if span else ""

    def writes_shared(self, content: str, pos: int) -> bool:
        """pos 에서 시작하는 쓰기 호출의 대상이 외부 저장소의 파일인지. 대상을 만든 식과 거기에 적은 변수·메서드의 값을 이 파일 안에서 따라간다."""
        end = self._back(value_origin._DOT_RX.match(self.code, pos).end() - 1, " \t\n?!")
        todo, seen = [(self._start(end), end)], set()
        while todo and len(seen) < value_origin.MAX_ASSIGNED:
            if (span := todo.pop()) in seen:
                continue
            seen.add(span)
            if _SHARED_RX.search(self.code, *span) or _SHARED_TEXT_RX.search(content, *span):
                return True
            for m in value_origin._NAME_RX.finditer(self.code, *span):
                if self.code.startswith("(", self._forward(m.end(), len(self.code))):
                    todo += (made for of in self._methods.get(m.group(), ()) for made in self._results(of)[0])
                elif self.kotlin and m.group() == "it":
                    todo += [*self._receivers(m.start())][:1]
                else:
                    todo += self.given(m.group(), m.start())
        return False

    def _is_view(self, start: int, end: int) -> bool:
        """입력 칸으로 형변환했거나 입력 칸으로 선언한 변수인지."""
        text = self.code[start:end]
        return _VIEW_CAST_RX.search(text) is not None or text.isidentifier() and _VIEW_RX.search(self.type_at(text, start)) is not None


# --- 평문 저장 -----------------------------------------------------------------------------------

_PUT_RX = re.compile(r"\bput(?P<prefs>String)?\s{0,20}\(")
_WRITE_RX = re.compile(r"\.\s{0,20}(?:write|writeBytes|writeChars|writeUTF|writeText|print|println|append|appendText|appendBytes)\s{0,20}\(")
_VALUES = Origin(re.compile(r"\bContentValues\s{0,5}\("), re.compile(r"(?!)"), "")
_STREAMS = "BufferedWriter|PrintWriter|OutputStreamWriter|BufferedOutputStream|DataOutputStream|ObjectOutputStream|PrintStream"
# 파일로 연 스트림. 암호화 스트림이거나 java.io 의 것이 아닌 클래스·함수에 스트림을 넘겼으면 평문인지 알 수 없다.
# 인자가 없는 openFileOutput() 은 파일 이름을 받는 Context 의 것이 아니라 EncryptedFile 의 것이다
_FILES = Origin(
    re.compile(r"\b(?:FileWriter|FileOutputStream|RandomAccessFile|openFileOutput|File)\s{0,5}\((?!\s{0,5}\))"),
    re.compile(rf"(?i:crypt|cipher)|\b(?!(?:{_STREAMS})\b)\w{{1,80}}\s{{0,5}}\(\s{{0,20}}(?:new\s{{1,20}})?(?:FileWriter|FileOutputStream|openFileOutput)\s{{0,5}}\("), "")
# 외부 저장소의 경로: 다른 앱과 PC 가 읽는 곳이라 앱 내부 저장소와 항목이 다르다
_SHARED_RX = re.compile(r"\bgetExternal(?:Storage(?:Public)?Directory|(?:Files|Cache|Media)Dirs?)\b|\bexternal(?:CacheDirs?|MediaDirs)\b")
_SHARED_TEXT_RX = re.compile(r"[\"'](?:file:/{2,3})?/(?:sdcard|mnt/sdcard|storage/emulated)(?![\w.\-])")
_DEFAULTS_NAME_RX = re.compile(r"\b(?:let|var)\s{1,10}(\w{1,60})\s{0,10}(?::\s{0,10}UserDefaults\s{0,10})?=\s{0,10}UserDefaults\b"
                               r"|\bNSUserDefaults\s{0,10}\*\s{0,10}(\w{1,60})\s{0,10}=")
# 선언한 상수에 넣은 값: 입력 칸의 글 그대로이거나 다른 상수의 이름. 없으면 if let pw { 처럼 같은 이름의 상수를 연 것이다
_SWIFT_GIVEN_RX = re.compile(r"\s{0,10}(?::\s{0,10}String[?!]?\s{0,10})?(?:=\s{0,20}(?:(?P<of>\w[\w.?!]{0,120}?)[?!]?\.text(?:!|\s{0,10}\?\?\s{0,10}\"\")?|(?P<name>\w{1,60})[?!]?))?"
                             r"(?=[ \t]{0,20}(?:[,;{}\n]|else\b|\Z))(?!\s{0,200}[.?])")
_KEYED = r"(?P<key>[\w.\- ]{1,80})\""
_DEFAULTS_SET_RX = (
    re.compile(r"(?<![\w.])(?:self\s{0,5}\.\s{0,5})?(?P<on>\w{1,60})(?:\s{0,10}\.\s{0,10}standard\b)?\s{0,10}\.\s{0,10}set(?:Value)?\(\s{0,20}"
               r"(?:\"(?P<text>[^\"\\\n]{1,200})\"|(?P<of>\w[\w.?!]{0,120}?)[?!]?\.text(?:!|\s{0,10}\?\?\s{0,10}\"\")?|(?P<name>\w{1,60})(?:!|\s{0,10}\?\?\s{0,10}\"\")?)"
               r"\s{0,20},\s{0,20}forKey:\s{0,20}\"" + _KEYED),
    re.compile(r"\[\s{0,10}(?:\[\s{0,10}(?P<cls>NSUserDefaults)\s{1,10}standardUserDefaults\s{0,10}\]|(?P<on>\w{1,60}))\s{0,10}set(?:Object|Value):\s{0,10}"
               r"(?:@\"(?P<text>[^\"\\\n]{1,200})\"|(?P<of>\w[\w.]{0,120}?)\.text)\s{1,20}forKey:\s{0,10}@\"" + _KEYED),
)


def _key_name(text: str) -> str:
    """저장하는 키의 이름: 문자열이면 그 내용, 상수(Keys.PASSWORD)면 마지막 이름."""
    return text.strip("\"") if text.startswith('"') else (re.findall(r"\w+", text) or [""])[-1]


def _secret_key(name: str) -> bool:
    return adb.sensitive_name(name) == "strong" and bool(adb.log_noun(name))          # password_hint 는 비밀번호의 자리가 아니다


def _password_literal(name: str, text: str) -> bool:
    """비밀번호 이름의 키에 넣은 글자가 상태나 자리표시자, 다른 키의 이름("user_password")이 아니라 비밀번호의 모양인지."""
    if adb.sensitive_name(text) and re.fullmatch(r"[A-Za-z_.\- ]+", text):
        return False
    return adb._PASSWORD_NAMES.search(adb.log_noun(name)) is not None and adb.secret_literal(name, text, True)


def plain_stores(content: str, code: str, rel: str, origins: Iterable[Origin], shared: bool = False) -> Iterator[tuple[int, int]]:
    """입력 칸의 비밀값이나 코드에 적은 비밀번호를 암호화하지 않은 저장소에 넣는 호출의 구간. 값과 저장소가 모두 이 파일에 드러난 것만이다.
    content 는 주석을 비운 본문, code 는 문자열의 내용까지 비운 본문, origins 는 행의 patterns 에 적은 저장소의 출처 조건이다.
    shared 이면 외부 저장소의 파일에 쓰는 호출만, 아니면 그 밖의 저장소에 넣는 호출만이다."""
    if rel.endswith((".java", ".kt")):
        yield from _android_stores(content, code, rel, list(origins), shared)
    elif rel.endswith((".swift", ".m", ".mm")) and "UserDefaults" in content and not shared:
        yield from _defaults_stores(content, code)


def _android_stores(content: str, code: str, rel: str, origins: list[Origin], shared: bool) -> Iterator[tuple[int, int]]:
    kotlin = rel.endswith(".kt")
    prefs = next((o for o in origins if o.call is not None and o.call.search("putString(")), None)
    database = any(o.call is None and o.judge(code) == WEAK for o in origins)
    reader = Reader(code, kotlin, prefs)
    values, files = Reader(code, kotlin, _VALUES), Reader(code, kotlin, _FILES)

    def typed_secret(start: int, end: int, named: bool) -> bool:
        for a, b, shown in reader.typed(start, end):
            of = names_secret(content[a:b])
            label = label_before(content[start:end], a - start, rel) if start <= a < end else label_before(content, a, rel)          # 저장하는 키는 값의 문구가 아니다
            if (shown or of) and (named or of or label_secret(label)):
                return True
        return False

    for m in _PUT_RX.finditer(code) if not shared else ():
        args = reader._arguments(m.end() - 1)
        if len(args) != 2:
            continue
        name = _key_name(content[slice(*args[0])])
        named = _secret_key(name)
        if not named and adb.sensitive_name(name) == "strong":          # password_hint, password_screen 의 값은 비밀번호가 아니다
            continue
        text = content[args[1][0] + 1:args[1][1] - 1] if named and reader._is_text(*args[1]) else ""
        if not typed_secret(*args[1], named) and not (text and not (kotlin and "$" in text) and _password_literal(name, text)):
            continue
        if prefs is not None and reader.trace(m.start()) == WEAK if m["prefs"] else database and values.trace(m.start()) == WEAK:
            yield m.start(), args[1][1]
    for m in _WRITE_RX.finditer(code):
        args = reader._arguments(m.end() - 1)
        if args and typed_secret(*args[0], False) and files.trace(m.start()) == WEAK and files.writes_shared(content, m.start()) is shared:
            yield m.start(), args[0][1]


def _defaults_stores(content: str, code: str) -> Iterator[tuple[int, int]]:
    stores = {"UserDefaults", *(m[1] or m[2] for m in _DEFAULTS_NAME_RX.finditer(content))}
    for rx in _DEFAULTS_SET_RX:
        for m in rx.finditer(content):
            if m["on"] and m["on"] not in stores or not _secret_key(m["key"]):
                continue
            if m["text"]:
                if _password_literal(m["key"], m["text"]):
                    yield m.span()
                continue
            of = m["of"] or _swift_field(code, m["name"], m.start())
            if of and (names_secret(of) or _is_outlet(content, of)):
                yield m.span()


def _swift_field(code: str, name: str, at: int) -> str:
    """at 에서 보이는 Swift 상수에 그대로 담은 입력 칸: let pw = field.text, if let pw = field.text { … }, guard let pw = field.text else { … }.
    값을 바꿀 수 있는 var, 다른 함수나 끝난 블록의 상수, 글을 바꾸거나 감싼 값은 빈 문자열이다."""
    for _ in range(MAX_STEPS):
        found = _swift_declared(code, name, at)
        given = _SWIFT_GIVEN_RX.match(code, found.end()) if found and found["kind"] == "let" else None
        if given is None or given["of"]:
            return given["of"] if given else ""
        name, at = given["name"] or name, found.start()          # if let pw = pw, if let pw: 앞에 선언한 상수의 값
    return ""


_SWIFT_HEAD_RX = re.compile(r"(?:\bfunc\b|\binit\b|\bfor\b|\bcase\b|\bcatch\b)[^{}]*\Z")
_SWIFT_CLOSURE_RX = re.compile(r"\{\s*(?:\[[^\]{}]*\]\s*)?(?P<names>[^{}=]{1,300}?)\sin\b")


def _swift_binds(code: str, name: str, opened: int) -> bool:
    """opened 의 블록이 name 을 새로 정하는지: 함수의 인자, for 의 변수, 클로저의 인자. 바깥의 같은 이름은 블록 안에서 보이지 않는다."""
    word = re.compile(rf"(?<![\w.]){re.escape(name)}\b")
    head = _SWIFT_HEAD_RX.search(code, max(0, opened - 600), opened)
    if head and (re.search(rf"(?<![\w.]){re.escape(name)}\s*:", head.group()) if head.group()[:1] in "fi" and not head.group().startswith("for") else word.search(re.split(r"\sin\s", head.group())[0])):
        return True
    closure = _SWIFT_CLOSURE_RX.match(code, opened)
    return closure is not None and word.search(closure["names"]) is not None


def _swift_declared(code: str, name: str, at: int) -> re.Match | None:
    """at 에서 보이는 name 의 가장 가까운 선언. 블록의 인자가 같은 이름이면 None. 뒤에서부터 읽으며 닫힌 블록의 안은 건너뛴다. if·while 의 조건에서 선언한 상수는 그 블록 안에서만 보인다."""
    marks = [*re.compile(rf"[{{}}]|(?<![#\w.])(?:if|while|guard)\b|\b(?P<kind>let|var)\s{{1,10}}{re.escape(name)}\b").finditer(code, max(0, at - MAX_VALUE), at)]
    depth, closed = 0, False
    for i in range(len(marks) - 1, -1, -1):
        mark = marks[i].group()
        if mark == "}":
            depth += 1
        elif mark == "{":
            closed = depth > 0
            depth -= closed
            if not closed and _swift_binds(code, name, marks[i].start()):
                return None
        elif not depth and marks[i]["kind"]:
            head = next((m.group() for m in reversed(marks[:i]) if not m["kind"]), "")
            if not closed or head not in ("if", "while"):
                return marks[i]
    return None


def _is_outlet(content: str, name: str) -> bool:
    """입력 칸으로 선언한 변수인지: var field: UITextField!"""
    of = re.escape(re.findall(r"\w+", name)[-1])
    return re.search(rf"\b{of}\s{{0,10}}:\s{{0,10}}UIText(?:Field|View)\b|\bUIText(?:Field|View)\s{{0,10}}\*\s{{0,10}}{of}\b", content) is not None
