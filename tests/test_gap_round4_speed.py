"""정적 점검 정규식의 검색 시간 회귀.

앱이 넣은 글자열로 점검이 멈추지 않아야 한다. 체크리스트의 source.grep·ios.binary_strings 정규식과 점검 모듈의 정규식을 실행 시점에 모두 모아,
구문 트리에서 만든 입력(반복 본문이 받는 문자열을 이어 붙이고 끝에서 어긋나게 함)으로 시간을 잰다. 두 가지를 본다.

- 반복 본문이 같은 글을 두 가지로 읽으면(hash·has 가 모두 받는 hasHeader) 시간이 길이에 따라 곱절로 는다 → 읽는 방법의 수를 센다
- 그 밖의 느린 형태는 16 KB 에서 시간 제한을 넘는지 본다

고친 정규식마다 느려지던 입력과, 판정이 그대로여야 하는 가까운 코드를 하나씩 둔다. 키·토큰 값은 모두 지어낸 값이다.
"""
from __future__ import annotations

import dataclasses
import importlib
import random
import re
import sys
import time
import types
from pathlib import Path

try:
    from re import _constants as C, _parser as P
except ImportError:                      # Python 3.10
    import sre_constants as C
    import sre_parse as P

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest
import yaml

from tests.test_api_families import PKG, binary_item, grep_item, j, k
from xraygun.checks import ios_static, sca, secrets
from xraygun.checks import source_grep as sg

CHECKLIST = Path(sg.__file__).parents[1] / "checklists" / "mobile_masvs_ko.yaml"
MODULES = ("source_grep", "code_scope", "secrets", "android_manifest", "apk_signing", "native_libs", "sca", "ios_static")
LIMIT = 1.5          # 초. 지금 가장 느린 정규식이 16 KB 에 0.3초쯤이다


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


# ── 정규식 수집 ─────────────────────────────────────────
def _checklist_regexes() -> dict[str, dict[str, re.Pattern]]:
    """항목 ID → {위치: 정규식}. 정규식은 점검이 쓰는 함수로 컴파일한다."""
    out: dict[str, dict[str, re.Pattern]] = {}
    for item in yaml.load(CHECKLIST.read_text(encoding="utf-8"), getattr(yaml, "CSafeLoader", yaml.SafeLoader))["items"]:
        found = out.setdefault(item["id"], {})
        for n, check in enumerate(item.get("checks", [])):
            for key, raw in (check.get("params") or {}).items():
                if not key.endswith("patterns") or not isinstance(raw, (list, dict)):
                    continue
                if check["name"] != "source.grep":
                    found.update({f"{n} {key}[{i}]": rx for i, (rx, _) in enumerate(ios_static._compile(raw))})
                    continue
                multiline = 0 if key == "native_patterns" else re.M
                found.update({f"{n} {key}[{i}]": re.compile(rx.pattern, rx.flags | multiline) for i, (rx, _) in enumerate(sg._compile(raw))})
                if key in ("usage_patterns", "review_patterns"):
                    for i, usage in enumerate(sg._compile_usages(raw)):
                        found.update({f"{n} {key}[{i}].safe[{m}]": rx for m, rx in enumerate(usage.safe)})
                        if usage.requires:
                            found[f"{n} {key}[{i}].requires"] = usage.requires
    return {k: v for k, v in out.items() if v}


def _module_regexes() -> dict[str, dict[str, re.Pattern]]:
    out: dict[str, dict[str, re.Pattern]] = {}

    def walk(value, path: str, found: dict[str, re.Pattern]) -> None:
        if isinstance(value, re.Pattern):
            found[path] = value
        elif isinstance(value, dict):
            for k, v in value.items():
                walk(v, f"{path}[{k!r}]", found)
        elif isinstance(value, (list, tuple, set, frozenset)):
            for i, v in enumerate(value):
                walk(v, f"{path}[{i}]", found)
        elif dataclasses.is_dataclass(value) and not isinstance(value, type):
            for f in dataclasses.fields(value):
                walk(getattr(value, f.name), f"{path}.{f.name}", found)

    for name in MODULES:
        module = importlib.import_module(f"xraygun.checks.{name}")
        for k, v in vars(module).items():
            if not isinstance(v, (types.ModuleType, types.FunctionType, type)):
                walk(v, k, out.setdefault(name, {}))
    return out


REGEXES = {**_checklist_regexes(), **_module_regexes()}
# 이름 하나·줄 하나에 match·fullmatch 로만 쓰는 모듈 정규식은 그 방식으로 잰다
SOURCE = {name: (Path(sg.__file__).parent / f"{name}.py").read_text(encoding="utf-8") for name in MODULES}


def _runner(group: str, where: str, rx: re.Pattern):
    if ".safe[" in where:            # safe 는 앞의 일치와 겹치는 자리도 다시 찾는다
        return lambda text: sg._spans(rx, text)
    used = set(re.findall(rf"(?<!\w){re.escape(re.split(r'[.\[]', where)[0])}\.(\w+)\(", SOURCE.get(group, "")))
    if used and used <= {"match", "fullmatch"}:
        return getattr(rx, sorted(used)[0])
    return lambda text: sum(1 for _ in rx.finditer(text))

# ── 구문 트리에서 입력 만들기 ───────────────────────────
ALL = frozenset([chr(c) for c in range(32, 127)] + ["\n", "\t", "\r", "가"])
WORD, DIGIT, SPACE = frozenset(c for c in ALL if c.isalnum() or c == "_"), frozenset("0123456789"), frozenset(" \n\t\r")
CATEGORY = {C.CATEGORY_WORD: WORD, C.CATEGORY_DIGIT: DIGIT, C.CATEGORY_SPACE: SPACE,
            C.CATEGORY_NOT_WORD: ALL - WORD, C.CATEGORY_NOT_DIGIT: ALL - DIGIT, C.CATEGORY_NOT_SPACE: ALL - SPACE}
ONE, REPEAT = (C.LITERAL, C.NOT_LITERAL, C.ANY, C.IN), (C.MAX_REPEAT, C.MIN_REPEAT)


def _chars(op, av, flags: int) -> frozenset[str]:
    """한 글자를 받는 노드가 받는 글자."""
    if op is C.ANY:
        return ALL if flags & re.S else ALL - {"\n"}
    negated, out = op is C.NOT_LITERAL, set()
    for o, a in [(C.LITERAL, av)] if op is not C.IN else av:
        if o is C.NEGATE:
            negated = True
        elif o is C.LITERAL:
            out.add(chr(a))
        elif o is C.RANGE:
            out |= {c for c in ALL if a[0] <= ord(c) <= a[1]} or {chr(a[0])}
        else:
            out |= CATEGORY[a]
    if flags & re.I:
        out |= {c.lower() for c in out} | {c.upper() for c in out}
    return frozenset(ALL - out if negated else out)


def _inner(op, av, flags: int) -> list:
    """(하위 구문열, 플래그) 목록."""
    if op in REPEAT:
        return [(av[2], flags)]
    if op is C.SUBPATTERN:
        return [(av[3], (flags | av[1]) & ~av[2])]
    if op is C.BRANCH:
        return [(a, flags) for a in av[1]]
    if op in (C.ASSERT, C.ASSERT_NOT):
        return [(av[1], flags)]
    return []


def _sample(seq, flags: int, rng: random.Random, lean: bool = True) -> str:
    """구문열이 받는 글 하나 (경계·역참조 조건은 보지 않는다)."""
    out = []
    for op, av in seq:
        if op in ONE:
            out.append(rng.choice(sorted(_chars(op, av, flags)) or ["x"]) if op is not C.LITERAL else chr(av))
        elif op in REPEAT:
            n = av[0] if lean else min(av[1], av[0] + rng.randrange(3))
            out += [_sample(av[2], flags, rng, lean) for _ in range(min(n, 40))]
        elif op is C.BRANCH:
            out.append(_sample(rng.choice(av[1]), flags, rng, lean))
        elif op is C.SUBPATTERN or op is C.ASSERT and av[0] > 0 and rng.random() < .3:
            out += [_sample(s, f, rng, lean) for s, f in _inner(op, av, flags)]
    return "".join(out)


def _repeats(seq, flags: int, head=()):
    """(앞에 오는 구문열들, 최대 횟수, 본문, 플래그)."""
    for i, (op, av) in enumerate(seq):
        here = head + ((seq[:i], flags),)
        if op in REPEAT:
            yield here, av[1], av[2], flags
        for sub, f in _inner(op, av, flags):
            yield from _repeats(sub, f, here)


# ── 읽는 방법의 수 ──────────────────────────────────────
class _TooLong(Exception):
    pass


class _Readings:
    """구문 트리로 글을 읽는 방법의 수를 끝 위치마다 센다. re 와 달리 첫 방법에서 멈추지 않는다."""

    def __init__(self, text: str, steps: int = 20000):
        self.text, self.steps, self.sets = text, steps, {}

    def seq(self, items, start: int, flags: int) -> dict[int, int]:
        now = {start: 1}
        for op, av in items:
            after: dict[int, int] = {}
            for i, n in now.items():
                for end, m in self.one(op, av, i, flags).items():
                    after[end] = after.get(end, 0) + n * m
            now = after
        return now

    def one(self, op, av, i: int, flags: int) -> dict[int, int]:
        self.steps -= 1
        if self.steps < 0:
            raise _TooLong
        text = self.text
        if op in ONE:
            key = (id(av), op, flags) if op is C.IN else (av, op, flags)
            if key not in self.sets:
                self.sets[key] = _chars(op, av, flags)
            return {i + 1: 1} if i < len(text) and text[i] in self.sets[key] else {}
        if op in REPEAT:
            low, high, body = av
            out, now, n = ({i: 1} if not low else {}), {i: 1}, 0
            while now and n < min(high, 300):
                after: dict[int, int] = {}
                for at, count in now.items():
                    for end, m in self.seq(body, at, flags).items():
                        if end > at or n < low:
                            after[end] = after.get(end, 0) + count * m
                now, n = after, n + 1
                if n >= low:
                    for end, count in now.items():
                        out[end] = out.get(end, 0) + count
            return out
        if op is C.AT:
            before, here = i > 0 and text[i - 1] in WORD, i < len(text) and text[i] in WORD
            ok = {C.AT_BOUNDARY: before != here, C.AT_NON_BOUNDARY: before == here}.get(av)
            if ok is None:
                begin = av in (C.AT_BEGINNING, C.AT_BEGINNING_STRING)
                ok = i == (0 if begin else len(text)) or bool(flags & re.M) and av in (C.AT_BEGINNING, C.AT_END) and text[i - 1 if begin else i] == "\n"
            return {i: 1} if ok else {}
        if op in (C.ASSERT, C.ASSERT_NOT):
            width = av[1].getwidth()[0] if av[0] < 0 else 0
            ends = self.seq(av[1], i - width, flags) if i >= width else {}
            return {i: 1} if (i in ends if av[0] < 0 else bool(ends)) == (op is C.ASSERT) else {}
        out = {}
        for sub, f in _inner(op, av, flags):
            for end, m in self.seq(sub, i, f).items():
                out[end] = out.get(end, 0) + m
        return out


def _ambiguous(rx: re.Pattern, rng: random.Random, samples: int) -> str | None:
    """반복 본문이 두 가지로 읽는 글. 없으면 None."""
    seen = set()
    for _, high, body, flags in _repeats(P.parse(rx.pattern, rx.flags), rx.flags):
        key = (str(body), flags)
        if high < 8 or len(body) == 1 and body[0][0] in ONE or key in seen:
            continue
        seen.add(key)
        for _ in range(samples):
            text = "".join(_sample(body, flags, rng, rng.random() < .4) for _ in range(rng.choice((1, 1, 2))))[:50]
            if flags & re.I and rng.random() < .4:
                text = "".join(c.upper() if rng.random() < .3 else c for c in text)
            if not text:
                continue
            # 같은 글을 앞뒤에 두어 낱말 경계 조건도 실제 반복과 같게 본다
            try:
                ways = _Readings(text * 3).one(C.MAX_REPEAT, (0, 60, body), len(text), flags).get(2 * len(text), 0)
            except _TooLong:
                continue
            if ways > 1:
                return text
    return None


# ── 시간 ────────────────────────────────────────────────
def _slow(find, head: str, unit: str, tail: str = "\0", size: int = 16384, limit: float = LIMIT) -> str | None:
    """head + unit x n + tail 의 검색 시간이 limit 을 넘으면 그 설명. n 을 조금씩 늘려, 길이에 따라 곱절로 느는 정규식에서도 멈추지 않는다."""
    n, most = 6, max(1, (size - len(head)) // len(unit))
    while True:
        n = min(n, most)
        text = head + unit * n + tail
        start = time.perf_counter()
        find(text)
        took = time.perf_counter() - start
        if took > limit * (.3 if len(text) <= 2048 else 1):
            return f"{len(text)}자 {took:.2f}초: {head[:60]!r} + {unit[:60]!r} x {n}"
        # 길이의 세제곱에 비례해 늘어도 제한 안이면 더 재지 않는다
        if n == most or len(text) > 512 and took * (most / n) ** 3 < limit:
            return None
        n = n + 3 if n < 30 else n * 2


@pytest.mark.parametrize("group", REGEXES)
def test_no_regex_blows_up_on_crafted_text(group):
    """체크리스트와 점검 모듈의 모든 정규식: 어긋나는 글을 되풀이해도 16 KB 를 제한 시간 안에 읽는다."""
    bad = []
    for where, rx in REGEXES[group].items():
        if isinstance(rx.pattern, bytes):
            continue
        rng = random.Random(4)
        if (text := _ambiguous(rx, rng, 40)) is not None:
            bad.append(f"{where}: 반복 본문이 두 가지로 읽는 글 {text!r}")
            continue
        tree = P.parse(rx.pattern, rx.flags)
        shapes = [("", _sample(tree[:i], rx.flags, rng)) for i in sorted({len(tree), len(tree) // 2, 1})]
        found = [r for r in _repeats(tree, rx.flags) if r[1] >= 8]
        for head, _, body, flags in rng.sample(found, min(len(found), 5)):
            before, unit = "".join(_sample(s, f, rng) for s, f in head), _sample(body, flags, rng, False)
            shapes += [(before, unit), ("", before + unit)]
        find = _runner(group, where, rx)
        bad += [f"{where}: {slow}" for slow in [next(filter(None, (_slow(find, h, u) for h, u in dict.fromkeys(shapes) if u)), None)] if slow]
    assert not bad, "\n".join(bad)


@pytest.mark.parametrize("regex,unit", [(r"x(?:(?:pass|word|password)_?)*$", "password"), (r"x(?:mask\w*\(|has[A-Z]\w*\(|hash\w*\(|[^)])*;", "mask("), (r"x(?i:hash\w*\(|has[A-Z]\w*\()*;", "hasHd(")])
def test_the_search_finds_known_slow_forms(regex, unit):
    """검색 자체의 확인: 같은 글을 두 가지로 읽는 반복은 읽는 방법의 수로도, 시간으로도 찾는다."""
    assert _ambiguous(re.compile(regex), random.Random(4), 200) is not None
    assert _slow(re.compile(regex).search, "x", unit, "!", limit=.3) is not None


@pytest.mark.parametrize("regex", [r"x(?:(?:pass|word)_?)*$", r"x(?:\w+(?!\w)|[^\w)])*;", r'x(?:"(?:[^"\\\n]|\\.)*"|[^";])*;', r"x(?:(?:is|has)(?=[A-Z])\w*\(|hash\w*\()*;"])
def test_the_search_accepts_forms_read_in_one_way(regex):
    """대조군: 갈래가 겹치지 않는 반복은 알리지 않는다."""
    assert _ambiguous(re.compile(regex), random.Random(4), 200) is None


# ── 고친 정규식: 느려지던 글 ────────────────────────────
WRITER = 'out = File(d, "a").writer()\nout.write('
CAMEL = "TokenAbBoken_aBaB--KeyKey.-ssPass-AbApasaAAApassAbAB-passPass--b.ababpassPassPwss_AbToken--AbAbkeykey-_.aBAb--aB-Tok--b"
# (항목 또는 모듈, 정규식 위치의 앞부분, 받는 글, 받지 않는 글, 느려지던 글의 머리, 되풀이되는 부분, 꼬리, 길이)
FIXED = [
    ("STORAGE-01", "0 review_patterns", 'val out = File(d, "a").writer()\nout.write(authToken)', 'val out = File(d, "a").writer()\nout.write(theme)', WRITER, "append (", "", 16384),
    ("STORAGE-01", "0 review_patterns", "FileWriter(f).use { it.write(authToken) }", "FileWriter(f).use { it.write(theme) }", "File().outputStream(.also{it.write(", "toString (", "", 16384),
    ("STORAGE-01", "0 review_patterns", 'f.appendText("t=" + authToken)', 'f.appendText("t=" + theme)', "writeBytes$default(", "format (", "", 16384),
    ("STORAGE-01", "0 review_patterns", "FileWriter(f).use { it.write(authToken) }", "FileWriter(f).use { it.write(theme) }", "", 'File().printWriter(.use{append(\\"', "", 81920),
    ("STORAGE-01", "0 review_patterns", 'f.appendText("t=" + authToken)', 'f.appendText("t=" + theme)', "", 'appendText(StringBuilder(lJpasscode7\\"', "", 98304),
    ("STORAGE-04", "0 review_patterns", 'AES_KEY = "k3JfLq82mZx01vBn"', 'AES_KEY = "com.acme.shop.dbPassword"', "", 'AES_KEY="' + CAMEL + '";', "", 262144),
    ("STORAGE-04", "0 review_patterns", 'AES_KEY = "com.acme.shop.dbPassword"', 'AES_KEY = "k3JfLq82mZx01vBn"', "", 'AES_KEY="' + CAMEL + '";', "", 262144),
    ("STORAGE-06", "1 patterns", 'CLIENT_SECRET = "k3JfLq82mZx01vBn"', 'CLIENT_SECRET = "userAccessToken"', "", 'api_key="' + CAMEL + '";', "", 262144),
    ("STORAGE-06", "1 patterns", 'x.password = "Winter2024Blue"', 'x.password = "user_password"', "", 'pwd="' + CAMEL + '";', "", 262144),
    ("STORAGE-06", "1 patterns", '<string name="client_secret">k3JfLq82mZx01vBnQ7</string>', '<string name="client_secret">userAccessToken</string>', "", '<string name="api_key">' + CAMEL + "\n", "", 262144),
    ("STORAGE-06", "1 review_patterns", 'x.password = "user_password"', 'x.password = "Winter2024Blue"', "", 'pwd="' + CAMEL + '";', "", 262144),
    ("STORAGE-06", "1 review_patterns", "client_secret=user_access_token", "client_secret=k3JfLq82mZx01vBnQ7", "", "pwd=" + CAMEL + "\n", "", 262144),
    ("STORAGE-06", "2 patterns", "eyJhbGciOiJub25l.eyJ1c2VyIjoiYSJ9.c2lnbmF0dXJl", "eyJhbGciOiJub25l.eyJ1c2VyIjoiYSJ9", "", "eyJ", "\n", 262144),
    ("STORAGE-07", "0 patterns", 'Log.d("T", "v=" + password.trim());', 'Log.d("T", "v=" + hasPassword(password));', "", "Log.e (", " ", 262144),
    ("STORAGE-07", "0 patterns", 'System.out.println("v=" + password);', 'System.out.println("password");', "", "Timber.e(($$$", "", 65536),
    ("STORAGE-07", "0 patterns", 'console.log("v=" + password);', 'console.log("password");', "debugPrint(", "hasHd(x)", "", 16384),
    ("STORAGE-07", "0 patterns", 'Sentry.captureMessage("v=" + password);', 'Sentry.captureMessage("password");', "Bugsnag.setContext(", "hasH(x)", "", 16384),
    ("STORAGE-07", "0 patterns", 'Log.d("T", String.valueOf(apiKey));', 'Log.d("T", "apiKey");', "System.out.print(", "toHexString (", "", 16384),
    ("STORAGE-07", "0 patterns", 'Log.d("T", "k=${apiKey}");', 'Log.d("T", "apiKey");', "", "Datadog.qBreadcrumb (((`\'\'\'", " ", 16384),
    ("STORAGE-07", "0 patterns", 'Log.d("T", print(id) + apiKey);', 'Log.d("T", print(id) + "apiKey");', "", 'print((\\"', "", 65536),
    ("STORAGE-07", "0 patterns", 'println("v=$password")', 'println("password")', "", 'print(,"\\`Q\\((""""', ";", 65536),
    ("STORAGE-07", "0 patterns", 'Sentry.captureMessage("v=$password")', 'Sentry.captureMessage("password")', "", 'Bugsnag.setCustomValue(|\\"Ib\\W\\($r', "", 131072),
    ("STORAGE-07", "0 patterns", "console.log(n.replace(/'/g, \"''\") + ' ' + apiKey);", "console.log(n.replace(/'/g, \"''\") + ' apiKey');", "Log.v(((/-/", "(/(\\&/)N", "", 16384),
    ("STORAGE-07", "0 patterns", "console.log(n.replace(/'/g, \"''\") + ' ' + password);", "console.log(n.replace(/'/g, \"''\") + ' password');", "", "Timber.w((((/\\b\\x/(/\\`?'/'\\?", "", 16384),
    ("STORAGE-07", "0 review_patterns", 'line = "v=" + password;\nLog.d("T", line);', 'line = "v";\nLog.d("T", line);', "a=", "format (", "", 16384),
    ("STORAGE-07", "0 usage_patterns", 'os_log("%@", x)', 'os_log("start")', "", "os_log(", "", 262144),
    ("STORAGE-07", "0 usage_patterns", "log(TAG, null)", "log(TAG, x)", "", "log(" + "TAG," * 8 + "?", "", 262144),
    ("CRYPTO-01", "0 patterns", 'Cipher.getInstance("PBEWithSHA1AndDESede")', 'Cipher.getInstance("PBEWithHmacSHA256AndAES_256")', 'Cipher.getInstance("PBEWith', "ARC4", "", 65536),
    ("CRYPTO-01", "0 usage_patterns", 'Cipher.getInstance("PBEWithSHA1AndDESede")', 'Cipher.getInstance("PBEWithHmacSHA256AndAES_256")', 'Cipher.getInstance("PBEWith', "AES", "", 65536),
    ("CRYPTO-02", "0 usage_patterns", "byte[] iv = new byte[12]; return iv;", "byte[] iv = new byte[12]; System.arraycopy(d, 0, iv, 0, 12);", "", "nonce=new byte[A]arraycopy(,", "", 65536),
    ("CRYPTO-03", "0 usage_patterns", 'new KeyGenParameterSpec.Builder("k", p)', 'new KeyGenParameterSpec.Builder("k", KeyProperties.PURPOSE_SIGN)', "", "KeyProtection.Builder(", "", 262144),
    ("CRYPTO-03", "0 usage_patterns", 'KeyPairGenerator.getInstance("RSA");', 'KeyPairGenerator.getInstance("EC"); new KeyGenParameterSpec.Builder("k", KeyProperties.PURPOSE_SIGN)', "", "KeyPairGenerator.getInstance(", "", 262144),
    ("CRYPTO-08", "0 usage_patterns[0].safe", "Collections.shuffle(list, new SecureRandom());", "Collections.shuffle(list);", "{", 'Collections.shuffle(\\"', "", 131072),
    ("CRYPTO-09", "0 usage_patterns", 'KeyGenerator g = KeyGenerator.getInstance("AES"); g.init(64);', 'KeyGenerator g = KeyGenerator.getInstance("AES"); g.init(256);', "", "KeyGenerator.getInstance(", "", 262144),
    ("CRYPTO-13", "0 patterns", "const v0, 0x800f\ninvoke-virtual {p0, v0}, Landroidx/biometric/BiometricManager;->canAuthenticate(I)I",
     "const v0, 0x800f\nconst v0, 0xf\ninvoke-virtual {p0, v0}, Landroidx/biometric/BiometricManager;->canAuthenticate(I)I", "", "const;", "", 131072),
    ("NETWORK-06", "1 review_patterns", "OkHttpClient.Builder()\n.certificatePinner(pinner)", "OkHttpClient.Builder()\n.certificatePinner()", "OkHttpClient.Builder()OkHttpClient", "\n", "", 262144),
    ("NETWORK-06", "1 review_patterns", "Retrofit.Builder()\n.client(http)", "Retrofit.Builder()\n.client()", "Retrofit.Builder()", "\n", "", 524288),
    ("PLATFORM-07", "0 patterns", '(Intent) i.getParcelableExtra("n")', '(Uri) i.getParcelableExtra("n")', "", "(Intent)", "\n", 131072),
    ("PLATFORM-11", "0 review_patterns", "String s = user.password; view.setText(s);", "String s = user.theme; view.setText(s);", "", "String\nZ=cvc\n", " ", 524288),
    ("CODE-08", "1 patterns", "rc4Encrypt", "rc4Table", "", "rc4", ";", 65536),
    ("CODE-11", "0 usage_patterns", 'db.query("t", c, "name=" + n)', 'db.query("t", c, "name=?")', '.update(">', "<", "", 65536),
    ("RESILIENCE-04", "1 patterns", 'Build.MODEL.contains("google_sdk")', 'Build.MODEL.contains("x")', "", 'Build.BOARD"', "", 262144),
    ("RESILIENCE-06", "0 patterns", "check(pm.getInstalledPackages(0), remoteList)", "check(pm.getInstalledPackages(0), list)", "", "getInstalledPackages", "", 131072),
    ("PRIVACY-03", "0 patterns", 't.logEvent("x", user.email)', 't.logEvent("x", user.level)', "", "capture(", "", 1048576),
    ("PRIVACY-14", "0 patterns", "marketingBox.isChecked = true", "darkBox.isChecked = true", "", "동의", "", 1048576),
    ("source_grep", "_COMMENT_RULES[3]", 'x("a\\"b"); // y', "x", "", '"\\', "", 65536),
    ("source_grep", "_COMMENT_RULES[2]", "x(`a\\`b`); // y", "x", "", "`\\", "", 65536),
    ("source_grep", "_DECLARATIONS_RX", '@Metadata(k = 1, d2 = {"getMetadata()Lcom/acme/shop/Box;", "a)"})', "@Metadata", "", '@Metadata("b3\\"', "", 131072),
    ("code_scope", "_LOADER_RX", 'void attachBaseContext(Context c) { System.load("a"); }', "void attachBaseContext(Context c) { }", "", "attachBaseContext", "", 262144),
    ("code_scope", "_TEST_CONFIGURATION_RX", "    freeReleaseLintChecks 'a:b:1'", "    implementation 'a:b:1'", "", "lintTTT", "", 16384),
    ("code_scope", "_PACKAGE_RX", "\n  package com.acme.shop;", "\n  package com-acme;", "package", "\n", "", 65536),
    ("code_scope", "_SMALI_CLASS_RX", ".class public final Lcom/acme/shop/Box;", ".class public final Box;", ".class ", "L", "", 65536),
    ("code_scope", "_NATIVE_METHOD_RX", "public static native byte[] seal(byte[] a);", "// native code (seal)", "{", ")", "", 65536),
    ("android_manifest", "_APKTOOL_SDK", "sdkInfo:\n  minSdkVersion: '24'", "sdkInfo:\n  minSdkVersion: x", "", "\n", "", 131072),
    ("android_manifest", "_APKTOOL_SDK", "sdkInfo:\n  targetSdkVersion: '34'", "sdkInfo:\n  targetSdkVersion: x", "", "\n", "", 131072),
    ("android_manifest", "_GRADLE_SDK", "minSdkVersion(24)", "minSdkVersion(x)", "minSdk", "\t", "", 65536),
    ("android_manifest", "_GRADLE_SDK", "targetSdk = 34", "targetSdk = x", "targetSdk", "\t", "", 65536),
    ("sca", "GRADLE_STR_RX", "  implementation('com.acme:shop:1.2')", "  implementation(project(':shop'))", "ksp", "\n", "", 65536),
    ("sca", "GRADLE_MAP_RX", "  implementation group: 'com.acme', name: 'shop', version: '1.2'", "  implementation group: 'com.acme', name: 'shop'", "implementation", "\n", "", 131072),
    ("sca", "RUNTIME_DECL_RX", "  releaseImplementation(libs.shop)", "  testImplementation(libs.shop)", "{runtimeOnly", " \t", "", 65536),
    ("secrets", "ANCHOR_RX", "loginUser (a, b)", "logout(a, b)", "", "login", "", 65536),
    ("secrets", "DB_KEY_RULES[0]", 'openOrCreateDatabase("a.db", "k3JfLq82")', 'openOrCreateDatabase("a.db", key)', "openOrCreateDatabase(", "\r", "", 65536),
    ("secrets", "DB_KEY_RULES[6]", 'sqlite3_key(db, "k3JfLq82", 8)', "sqlite3_key(db, key, 8)", "sqlite3_key(", " ", "", 65536),
    ("secrets", "DB_KEY_RULES[7]", 'sqlite3_key_v2(db, "main", "k3JfLq82", 8)', 'sqlite3_key_v2(db, "main", key, 8)', "sqlite3_key_v2(", " ", "", 65536),
    ("secrets", "_KEY_CALLS[0]", 'openOrCreateDatabase("a.db", key)', 'openOrCreateDatabase("a.db")', "openOrCreateDatabase(", " ", "", 65536),
    ("secrets", "_KEY_CALLS[4]", "sqlite3_key(db, key, 8)", "sqlite3_key(db)", "sqlite3_key(o,", "\r", "", 65536),
    ("secrets", "_KEY_CALLS[5]", 'sqlite3_key_v2(db, "main", key, 8)', "sqlite3_key_v2(db)", "sqlite3_key_v2(s,s,", "\r", "", 65536),
    ("secrets", "_NAME_RUN", "keystore", "blob", "", "sqlcipher", "!", 16384),
    ("secrets", "LITERAL_RULES[7]", 'signInWithEmailAndPassword("a@acme.com", "Winter2024Blue")', 'signInWithEmailAndPassword(mail, pw)', "authenticate", "_passwd", "", 16384),
    ("secrets", "LITERAL_RULES[8]", 'password.getText().toString().equals("Winter2024Blue")', "password.getText().toString().equals(other)", "passcode", " . getText ( )", "", 16384),
    ("secrets", "_METHOD_HEAD", "void a(int b) throws IOException {", "int a = b;", "a()throws", " ", "=", 32768),
    ("secrets", "_WHOLE_LITERAL", '"k3JfLq82" . toCharArray ( ) ;', '"k3JfLq82" + salt;', '"k3JfLq82"', "\t", "=", 65536),
    ("secrets", "RULES[33]", "eyJhbGciOiJub25l.eyJ1c2VyIjoiYSJ9.c2ln", "eyJhbGciOiJub25l.c2ln", "", "eyJ---", " ", 262144),
    ("secrets", "RULES[35]", 'apiKey: String = "k3JfLq82mZx01vBn"', "apiKey: String = other", "apikey:NSString", "\n\r", "", 65536),
    ("secrets", "RULES[37]", "client_secret=k3JfLq82mZx01vBn ;", "client_secret=k3Jf", "clientsecret=zHg412Pj", "\r", "=", 65536),
]


@pytest.mark.parametrize("group,where,yes,no,head,unit,tail,size", FIXED, ids=[f"{f[0]}-{i}" for i, f in enumerate(FIXED)])
def test_fixed_regex_stays_fast_and_keeps_its_matches(group, where, yes, no, head, unit, tail, size):
    """느려지던 글을 빠르게 읽고, 받던 글은 받으며 가까운 다른 글은 받지 않는다."""
    found = {w: rx for w, rx in REGEXES[group].items() if w.startswith(where)}
    kept = {w: rx for w, rx in found.items() if rx.search(yes)}
    assert kept and any(not rx.search(no) for rx in kept.values()), kept.keys()
    slow = [f"{w}: {s}" for w, rx in kept.items() if not rx.search(no) and (s := _slow(_runner(group, w, rx), head, unit, tail, size))]
    assert not slow, "\n".join(slow)


def test_comment_and_catalog_readers_stay_fast(tmp_path):
    """모듈 함수 안의 정규식: 닫히지 않은 /* 와 { 가 이어져도 빠르다. 대조군: 주석 판별과 버전 목록의 값은 그대로다."""
    assert _slow(lambda text: secrets._in_comment(text, len(text)), "", "/*", " x", 131072) is None
    assert secrets._in_comment("a(); /* key = 1", 13) and not secrets._in_comment("a(); /* b */ key = 1", 19)
    assert secrets._in_comment("a(); // key = 1", 13) and not secrets._in_comment('u = "https://a.b/key"', 18)
    catalog = tmp_path / "libs.versions.toml"

    def read(text: str) -> dict:
        catalog.write_text(text, encoding="utf-8")
        return sca.catalog_libraries(catalog)
    assert _slow(read, "[libraries]\n", "a = {\n", "", 65536) is None
    assert read('[versions]\nv = "1.2"\n[libraries]\nshop = {\n group = "com.acme", name = "shop",\n version.ref = "v" }\npay = "com.acme:pay:2.0"\n[bundles]\nall = [\n "shop",\n "pay" ]\n') == {
        "libs.shop": [("com.acme:shop", "1.2")], "libs.pay": [("com.acme:pay", "2.0")], "libs.bundles.all": [("com.acme:shop", "1.2"), ("com.acme:pay", "2.0")]}


# ── 고친 정규식: 항목의 상태 ────────────────────────────
SRC = f"sources/{PKG.replace('.', '/')}"


def _kt(body: str) -> dict[str, str]:
    return k(f"class Box {{\n{body}\n}}")


def _smali(body: str) -> dict[str, str]:
    name = PKG.replace(".", "/")
    return {f"{SRC}/Box.smali": f".class public L{name}/Box;\n.method public a()V\n    const v0, 0x800f\n{body}    invoke-virtual {{p0, v0}}, Landroidx/biometric/BiometricManager;->canAuthenticate(I)I\n.end method\n"}


def _js(body: str) -> dict[str, str]:
    return {"resources/assets/www/app.js": f"function a(n, password, apiKey) {{ {body} }}\n"}


def _strings(value: str) -> dict[str, str]:
    return {"resources/res/values/strings.xml": f'<resources><string name="client_secret">{value}</string></resources>'}


# (항목, 고친 정규식의 설명, 코드, 상태, 가까운 다른 코드, 상태)
STATUS = [
    ("STORAGE-01", "비밀번호·토큰 이름의 값을 쓰는 파일 출력", _kt('  fun s(c: Context, authToken: String) {\n    val out = File(c.filesDir, "a").writer()\n    out.write(authToken)\n  }'), "review",
     _kt('  fun s(c: Context, theme: String) {\n    val out = File(c.filesDir, "a").writer()\n    out.write(theme)\n  }'), "pass"),
    ("STORAGE-01", "비밀번호·토큰 이름의 값을 쓰는 파일 출력", _kt('  fun s(f: File, authToken: String) = FileWriter(f).use { it.write(buildString { append(authToken) }) }'), "review",
     _kt('  fun s(f: File, theme: String) = FileWriter(f).use { it.write(buildString { append(theme) }) }'), "pass"),
    ("STORAGE-01", "비밀번호·토큰 이름의 값을 쓰는 파일 출력", _kt('  fun s(f: File, authToken: String) = f.appendText("t=" + authToken)'), "review",
     _kt('  fun s(f: File, theme: String) = f.appendText("t=" + theme)'), "pass"),
    ("STORAGE-04", "키 이름의 문자열 상수", j('  static final String AES_KEY = "k3JfLq82mZx01vBn";'), "review",
     j('  static final String AES_KEY = "com.acme.shop.dbPassword";'), "review"),
    ("STORAGE-04", "이름 형태의 키 상수", j('  static final String AES_KEY = "com.acme.shop.dbPassword";'), "review",
     j('  static final String AES_NAME = "com.acme.shop.dbPassword";'), "pass"),
    ("STORAGE-06", "시크릿 변수에 리터럴 값 할당", j('  static final String CLIENT_SECRET = "k3JfLq82mZx01vBn";'), "fail",
     j('  static final String CLIENT_SECRET = "userAccessToken";'), "review"),
    ("STORAGE-06", "이름 형태의 시크릿 리터럴", j('  static final String CLIENT_SECRET = "userAccessToken";'), "review",
     j('  static final String CLIENT_NAME = "userAccessToken";'), "pass"),
    ("STORAGE-06", "비밀번호 리터럴 할당", j('  static final String PASSWORD = "Winter2024Blue";'), "fail",
     j('  static final String PASSWORD = "user_password";'), "review"),
    ("STORAGE-06", "strings.xml 시크릿 리소스", _strings("k3JfLq82mZx01vBnQ7"), "fail",
     _strings("userAccessToken"), "pass"),
    ("STORAGE-06", "설정 파일 시크릿 항목", {"resources/assets/app.properties": 'client_secret=k3JfLq82mZx01vBnQ7\n'}, "fail",
     {"resources/assets/app.properties": 'client_secret=user_access_token\n'}, "review"),
    ("STORAGE-07", "Android Log 호출에 민감 변수 전달", j('  void a(String password) { Log.d("T", "v=" + password.trim()); }'), "fail",
     j('  void a(String password) { Log.d("T", "v=" + hasPassword(password)); }'), "review"),
    ("STORAGE-07", "콘솔 출력·Timber 에 민감 변수 전달", j('  void a(String password) { System.out.println("v=" + password); }'), "fail",
     j('  void a(String password) { System.out.println("v"); }'), "pass"),
    ("STORAGE-07", "크래시 리포트 SDK 에 민감 변수 전달", j('  void a(String password) { Sentry.captureMessage("v=" + password); }'), "fail",
     j('  void a(String password) { Sentry.captureMessage("v"); }'), "pass"),
    ("STORAGE-07", "로그·크래시 리포트 호출에 API 키·비밀키 변수 전달", j('  void a(String apiKey) { Log.d("T", String.valueOf(apiKey)); }'), "fail",
     j('  void a(String apiKey) { Log.d("T", "apiKey"); }'), "pass"),
    ("STORAGE-07", "로그·크래시 리포트 호출에 API 키·비밀키 변수 전달", j('  void a(String apiKey) { Log.d("T", fmt.print(id) + " " + apiKey); }'), "fail",
     j('  void a(String apiKey) { Log.d("T", fmt.print(id) + " apiKey"); }'), "review"),
    ("STORAGE-07", "로그 문자열 템플릿에 민감 변수 전달", _kt('  fun a(password: String) { Timber.d("v=${password}") }'), "fail",
     _kt('  fun a(password: String) { Timber.d("password") }'), "pass"),
    ("STORAGE-07", "크래시 리포트 SDK 문자열 템플릿에 민감 변수 전달", _kt('  fun a(password: String) { Sentry.captureMessage("v=$password") }'), "fail",
     _kt('  fun a(password: String) { Sentry.captureMessage("password") }'), "pass"),
    # 보간식 안의 "\\": 역슬래시 두 개 뒤의 따옴표는 문자열의 끝이다
    ("STORAGE-07", "Android Log 호출에 민감 변수 전달", _kt('  fun a(p: String, password: String) { Log.d("T", "${p.replace("\\\\", "/")} " + password) }'), "fail",
     _kt('  fun a(p: String, password: String) { Log.d("T", "${p.replace("\\\\", "/")} " + "password") }'), "review"),
    ("STORAGE-07", "로그·크래시 리포트 호출에 API 키·비밀키 변수 전달", _kt('  fun a(p: String, apiKey: String) { println("${p.split("\\\\")[0]}" + apiKey) }'), "fail",
     _kt('  fun a(p: String, apiKey: String) { println("${p.split("\\\\")[0]}" + "apiKey") }'), "review"),
    ("STORAGE-07", "iOS·JS 로그 API 에 민감 변수 전달 (보간·포맷 인자)", {f"{SRC}/Box.swift": 'func a(p: String, password: String) { print("\\(p.replacingOccurrences(of: "\\\\", with: "/")) " + password) }\n'}, "fail",
     {f"{SRC}/Box.swift": 'func a(p: String, password: String) { print("\\(p.replacingOccurrences(of: "\\\\", with: "/")) " + "password") }\n'}, "pass"),
    # JS 정규식 리터럴 안의 따옴표는 문자열의 시작이 아니다
    ("STORAGE-07", "로그·크래시 리포트 호출에 API 키·비밀키 변수 전달", _js("console.log(n.replace(/'/g, \"''\") + ' ' + apiKey);"), "fail",
     _js("console.log(n.replace(/'/g, \"''\") + ' apiKey');"), "pass"),
    ("STORAGE-07", "iOS·JS 로그 API 에 민감 변수 전달 (보간·포맷 인자)", _js("console.log('v=' + n.replace(/\"/g, '\\\\\"') + ' ' + password);"), "fail",
     _js("console.log('v=' + n.replace(/\"/g, '\\\\\"') + ' password');"), "review"),
    ("STORAGE-07", "iOS·JS 로그 API 에 민감 변수 전달 (보간·포맷 인자)", _js("console.log(n.replace(/\\(/g, \"'\") + ' ' + password);"), "fail",
     _js("console.log(/[\"']/.test(password), /\\\"/.test(password));"), "review"),
    ("STORAGE-07", "비밀번호·토큰 이름의 값으로 만든 문자열을 남기는 로그 호출", j('  void a(String password) {\n    String line = "v=" + password;\n    Log.d("T", line);\n  }'), "review",
     j('  void a(String password) {\n    String line = "v";\n    Log.d("T", "x");\n  }'), "pass"),
    ("CRYPTO-01", "", j('  Object a() { return Cipher.getInstance("PBEWithSHA1AndDESede"); }'), "fail",
     j('  Object a() { return Cipher.getInstance("PBEWithHmacSHA256AndAES_256"); }'), "review"),
    # 보간식 안의 "\\" 뒤에 오는 문자열의 /* 는 주석이 아니다: 주석으로 읽으면 파일의 나머지가 근거에서 빠진다
    ("CRYPTO-01", "", _kt('  fun f(r: String) = File("${r.replace("\\\\", "/")}/*.txt")\n  fun a() = Cipher.getInstance("DES/ECB/PKCS5Padding")'), "fail",
     _kt('  fun f(r: String) = File("${r.replace("\\\\", "/")}/a.txt")\n  /* fun a() = Cipher.getInstance("DES/ECB/PKCS5Padding") */'), "review"),
    ("CRYPTO-02", "난수를 채우는 코드가 보이지 않는 0 배열 IV", j('  byte[] a() { byte[] iv = new byte[12]; return iv; }'), "review",
     j('  byte[] a() { byte[] iv = new byte[12]; new SecureRandom().nextBytes(iv); return iv; }'), "pass"),
    ("CRYPTO-02", "난수를 채우는 코드가 보이지 않는 0 배열 IV", j('  byte[] a(byte[] d) { byte[] iv = new byte[12]; return iv; }'), "review",
     j('  byte[] a(byte[] d) { byte[] iv = new byte[12]; System.arraycopy(d, 0, iv, 0, 12); return iv; }'), "pass"),
    ("CRYPTO-03", "키 용도가 리터럴이 아닌 키 생성", j('  Object a(int p) { return new KeyGenParameterSpec.Builder("k", p).build(); }'), "review",
     j('  Object a() { return new KeyGenParameterSpec.Builder("k", KeyProperties.PURPOSE_SIGN).build(); }'), "pass"),
    ("CRYPTO-03", "용도 지정(KeyGenParameterSpec)이 보이지 않는 비대칭 키 생성", j('  Object a() { return KeyPairGenerator.getInstance("RSA"); }'), "review",
     j('  Object a() { Object g = KeyPairGenerator.getInstance("EC"); g.initialize(new KeyGenParameterSpec.Builder("k", KeyProperties.PURPOSE_SIGN).build()); return g; }'), "pass"),
    ("CRYPTO-08", "난수 생성기를 지정하지 않은 섞기", j('  void a(List<String> pins) { CollectionsKt.shuffled(pins); }'), "review",
     j('  void a(List<String> pins) { CollectionsKt.shuffled(pins, new SecureRandom()); }'), "pass"),
    ("CRYPTO-09", "키 생성기 뒤에 나오는 128비트 미만 초기화", j('  void a() { KeyGenerator g = KeyGenerator.getInstance("AES"); g.init(64); }'), "review",
     j('  void a() { KeyGenerator g = KeyGenerator.getInstance("AES"); g.init(256); }'), "pass"),
    ("CRYPTO-13", "", _smali(""), "pass",
     _smali("    const v0, 0xf\n"), "review"),
    ("NETWORK-06", "certificatePinner 지정이 보이지 않는 OkHttp 클라이언트", _kt('  val c = OkHttpClient.Builder()\n    .callTimeout(1)\n    .build()'), "review",
     _kt('  val c = OkHttpClient.Builder()\n    .certificatePinner(pinner)\n    .build()'), "pass"),
    ("NETWORK-06", "client 지정이 보이지 않는 Retrofit", _kt('  val r = Retrofit.Builder()\n    .baseUrl(u)\n    .build()'), "review",
     _kt('  val r = Retrofit.Builder()\n    .client(http)\n    .build()'), "review"),
    ("PLATFORM-07", "Intent 를 extra 로 수신", j('  void a(Intent i) { startActivity((Intent) i.getParcelableExtra("next")); }'), "review",
     j('  void a(Intent i) { startActivity(i.setPackage("a")); }'), "pass"),
    ("PLATFORM-07", "Intent 를 extra 로 수신", _kt('  fun a(i: Intent) = i.getParcelableExtra("n", Intent::class.java)'), "review",
     _kt('  fun a(i: Intent) = i.getParcelableExtra("n", Uri::class.java)'), "pass"),
    ("PLATFORM-11", "비밀 이름의 값을 화면에 표시", j('  void a() { String s = user.password; view.setText(s); }'), "review",
     j('  void a() { String s = user.theme; view.setText(s); }'), "review"),
    ("CODE-11", "조건절에 변수를 결합한 질의", j('  void a(String n) { db.query("t", null, "name=\'" + n + "\'", null, null, null, null); }'), "review",
     j('  void a(String n) { db.query("t", null, "name=?", new String[]{n}, null, null, null); }'), "pass"),
    ("RESILIENCE-04", "Build 필드와 에뮬레이터 식별 문자열 비교", j('  boolean a() { return Build.MODEL.contains("nox"); }'), "pass",
     j('  String a() { return Build.MODEL + "x"; }'), "review"),
    ("RESILIENCE-06", "원격 제어 앱 패키지·악성 앱 목록 검사", j('  boolean a() { return check(pm.getInstalledPackages(0), remoteList); }'), "pass",
     j('  boolean a() { return check(pm.getInstalledPackages(0), list); }'), "review"),
    ("PRIVACY-03", "이벤트 파라미터에 개인정보 필드 전달 가능성", j('  void a() { t.logEvent("x", user.email); }'), "review",
     j('  void a() { t.logEvent("x", user.level); }'), "pass"),
    ("PRIVACY-14", "동의 체크박스 사전 선택 가능성", j('  void a() { marketingBox.isChecked = true; }'), "review",
     j('  void a() { darkBox.isChecked = true; }'), "pass"),
    ("PRIVACY-14", "동의 체크박스 사전 선택 가능성", _kt('  fun a() { x.isChecked = true; agree() }'), "review",
     _kt('  fun a() { x.isChecked = true; close() }'), "pass"),
]


def test_a_comment_mark_inside_a_template_does_not_hide_the_next_call(tmp_path):
    """보간식 안의 "/*" 뒤에 있는 파일 출력은 코드의 일치로 센다. 대조군: 같은 줄을 주석으로 바꾸면 코드의 일치가 아니라 제외한 근거로 남는다."""
    head = '  fun f(r: String) = File("${r.replace("\\\\", "/")}/*.txt")\n'
    call = 'fun s(f: File, authToken: String) = f.appendText("t=" + authToken)'
    live, dead = grep_item(tmp_path / "a", "STORAGE-01", _kt(f"{head}  {call}")), grep_item(tmp_path / "b", "STORAGE-01", _kt(f"{head}  // {call}"))
    assert (live.status, live.data.get("review_hits"), live.data.get("aside_hits")) == ("review", 1, None), (live.summary, live.evidence)
    assert (dead.status, dead.data.get("review_hits"), dead.data.get("aside_hits")) == ("review", None, 1), (dead.summary, dead.evidence)


@pytest.mark.parametrize("iid,desc,code,status,near,near_status", STATUS, ids=[f"{c[0]}-{i}" for i, c in enumerate(STATUS)])
def test_items_keep_their_status(tmp_path, iid, desc, code, status, near, near_status):
    """고친 정규식이 근거인 코드의 상태는 그대로다. 대조군: 가까운 다른 코드에는 그 설명이 붙지 않는다."""
    result, other = grep_item(tmp_path / "a", iid, code), grep_item(tmp_path / "b", iid, near)
    assert (result.status, other.status) == (status, near_status), (result.summary, other.summary)
    if desc:
        assert desc in result.summary + " ".join(result.evidence), (result.summary, result.evidence)
        assert desc not in other.summary + " ".join(other.evidence), (other.summary, other.evidence)


@pytest.mark.parametrize("iid,found,near,status", [
    ("STORAGE-06", "eyJhbGciOiJub25l.eyJ1c2VyIjoiYSJ9.c2lnbmF0dXJl", "eyJhbGciOiJub25l.eyJ1c2VyIjoiYSJ9", "fail"), ("CODE-08", "rc4Encrypt", "rc4Table", "review")])
def test_ios_binary_rows_keep_their_status(tmp_path, iid, found, near, status):
    """iOS 실행파일 행: 토큰 리터럴과 자체 암호 이름은 그대로 근거가 된다. 대조군: 한 구간이 모자란 토큰과 다른 이름은 근거가 아니다."""
    assert binary_item(tmp_path / "a", iid, strings=[found]).status == status
    assert binary_item(tmp_path / "b", iid, strings=[near]).status != status
