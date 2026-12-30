"""Python 코덱 해석 자료(contrib/tools/gen_pycodecs.py)와 두 전송 확장 공용 charset 규칙 시험 (P13 FIX-contrib R-01·R-02·R-08).

- 생성 자료가 실행 중인 Python 코덱과 같은지 (--check, 같은 major.minor 일 때), Caido(src/pycodecs.js)·Burp(pycodecs.json) 자료가 같은지, ASCII 전용인지
- 생성기의 참조 해석기(두 확장이 이식한 알고리즘)가 애드온 _decode_text 와 같은 결과를 내는지: 이식한 코덱은 문자 단위로 같고, 이식하지 않은
  코덱은 원문 그대로 해석되는 ASCII 본문만 같고 그 밖에는 None (본문 전체 마스킹 신호)
- tests/test_contrib_caido.py·tests/test_contrib_burp.py 가 같은 입력 집합(아래 도우미)으로 JavaScript·Java 구현을 Python 코덱과 비교한다.
- 괄호 호스트 URL 의 기준값은 두 확장이 구현한 CPython 3.13 urlsplit 규칙(forwarder_urlsplit_rule)으로 계산한다: 3.10·3.11·3.12 의 urlsplit 은
  IPvFuture 대문자 V(`http://[V1.x]/`)를 거부해 실행 Python 결과만으로는 버전마다 기준값이 달라짐 (P14).
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import codecs
import contextlib
import functools
import importlib.util
import inspect
import ipaddress
import json
import random
import re
import urllib.parse

import pytest

import xraygun.proxy_addon as pa
from tests.test_core_tone import EMOJI, FORBIDDEN_ARROWS, FORBIDDEN_WORDS, POLITE

GENERATOR = ROOT / "contrib" / "tools" / "gen_pycodecs.py"
JS_DATA = ROOT / "contrib" / "caido-xraygun-forwarder" / "src" / "pycodecs.js"
JSON_DATA = ROOT / "contrib" / "burp-xraygun-forwarder" / "src" / "main" / "resources" / "com" / "xraygun" / "burp" / "core" / "pycodecs.json"
DATA = json.loads(JSON_DATA.read_text(encoding="utf-8"))
PYTHON_MATCHES_DATA = DATA["python"] == f"{sys.version_info[0]}.{sys.version_info[1]}"
NEEDS_DATA_PYTHON = pytest.mark.skipif(not PYTHON_MATCHES_DATA,
                                       reason=f"코덱 자료는 Python {DATA['python']} 기준 (별칭 표가 버전마다 다름) → 같은 버전에서만 비교")


@functools.lru_cache(maxsize=1)
def load_generator():
    """생성기 모듈 적재 (contrib 트리에 __pycache__ 를 남기지 않음)."""
    spec = importlib.util.spec_from_file_location("gen_pycodecs", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


# ---------------------------------------------------------------------------- 공용 입력 (Caido·Burp 시험이 같은 집합 사용)

PORTED_KINDS = ("utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be", "table", "euc_kr", "cp949")
KOREAN_POOL = [0xA4, 0xD4, 0xA1, 0xBF, 0xB0, 0x81, 0x41, 0x5A, 0xC6, 0xFE, 0x80, 0xFF, 0x20, 0x0A]
UTF16_POOL = [0x00, 0xD8, 0xDB, 0xDC, 0xDF, 0xFF, 0xFE, 0x41, 0x10, 0x11]
UTF8_POOL = [0xC2, 0xDF, 0xE0, 0xED, 0xEF, 0xF0, 0xF4, 0xF5, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xC1, 0x41, 0xBB]


def ported_codecs() -> dict[str, list]:
    return {key: row for key, row in DATA["codecs"].items() if row[1] in PORTED_KINDS}


def codec_inputs(kind: str, seed: str, random_count: int = 1500) -> list[bytes]:
    """코덱 종류별 비교 입력: 전체 바이트 1개 열, 한국어 코덱은 모든 2바이트 쌍(구분 바이트 둘)과 조합 순서열 주변 무작위 열, UTF 계열은 오류
    경계(서로게이트·잘린 열) 위주 무작위 열, 1바이트 표는 무작위 열."""
    rnd = random.Random(f"{seed}:{kind}")
    inputs = [bytes(range(256)), b""]
    if kind in ("euc_kr", "cp949"):
        inputs.append(b"".join(bytes([lead, trail, 0x0A]) for lead in range(0x80, 0x100) for trail in range(0x100)))
        inputs.append(b"".join(bytes([lead, trail, 0x41]) for lead in range(0x80, 0x100) for trail in range(0x100)))
        pool = KOREAN_POOL
    elif kind.startswith(("utf-16", "utf-32")):
        pool = UTF16_POOL
    elif kind.startswith("utf-8"):
        pool = UTF8_POOL
    else:
        pool = list(range(256))
    for _ in range(random_count):
        inputs.append(bytes(rnd.choice(pool) if rnd.random() < 0.75 else rnd.randrange(256) for _ in range(rnd.randrange(1, 26))))
    return inputs


def label_variants() -> list[str]:
    """codecs.lookup 비교용 charset 이름: 모든 별칭·모듈 이름과 대소문자·구두점·비ASCII 문자(İ) 변형, 알려진 함정 이름."""
    out: set[str] = set()
    for label in set(DATA["aliases"]) | set(DATA["codecs"]):
        out |= {label, label.upper(), label.replace("_", "-"), label.replace("_", "."), f"-{label}-", label.replace("_", "İ"), "x-" + label}
    out |= {"", "-", "..", "utf.8", "iso8859.1", "KS_C_5601-1987", "ks_c_5601-1987", "x-euc-kr", "EUC-KR", "CP949", "UHC", "windows-949",
            "unicode-1-1-utf-8", "latin-1", "utf-16le", "UTF-16BE", "cp65001", "dbcs", "mbcs", "oem", "rot13", "base64", "idna", "undefined"}
    return sorted(out)


def python_lookup(label: str) -> str | None:
    try:
        return codecs.lookup(label).name
    except LookupError:
        return None


CHARSET_TYPES = [
    "application/json; charset=EUC-KR", "text/html;charset=ks_c_5601-1987", "text/plain; charset=cp949", "application/x-www-form-urlencoded; charset=euc-kr",
    "text/plain; charset=utf-16-le", "text/plain; charset=UTF-16BE", "text/plain; charset=utf-16", "text/plain; charset=utf-32", "text/plain; charset=latin-1",
    "text/plain; charset=iso-8859-1", "text/plain; charset=windows-1252", "text/plain; charset=koi8-r", "text/plain; charset=cp037",
    "text/plain; charset=utf-8-sig", "text/plain; charset=bogus", "text/plain; charset=idna", "text/plain; charset=base64", "text/plain", "",
    'text/plain; charset="utf8"', "x; charset=us-ascii", "text/plain; charset=gbk", "text/plain; charset=shift_jis", "text/plain; charset=iso-2022-kr",
    "text/plain; charset=utf-7", "text/plain; charset=hz", "text/plain; charset=johab", "text/plain; charset=mbcs", "text/plain; charset=euc-krİ",
    "text/plain; charset=iso8859İ1", "text/plain; charſet=latin1", "text/plain; charset=shift_jis_2004", "text/plain; charset=unicode_escape",
]
CHARSET_BODIES = [
    '{"성명":"홍길동","계좌번호":"110-123-456789","비밀번호":"q1w2e3r4"}'.encode("euc-kr"), "똠방 계좌=1".encode("cp949"), b"plain ascii body",
    b"\xa4\xd4\xa4\xa1\xa4\xbf\xa4\xd4x", "é~ü".encode("latin-1"), "한글".encode("utf-16-le") + b"\x00", b"\x00\xd8A", "\U0001F600".encode("utf-32"),
    b"\xef\xbb\xbfhi", b"\xff\xfeh\x00", b"a+b~{c\\x", bytes(range(256)), b"\xed\xa0\x80z", b"\x81", b"user=a&password=pw-ascii-only", b"\x1b$Bx",
]


def decode_text_expectation(data: bytes, content_type: str) -> str | None:
    """두 확장의 decodeText 기대값: 애드온 _decode_text 결과, 단 미이식 코덱이고 본문이 원문 그대로 해석되는 ASCII 가 아니면 None."""
    m = pa._CHARSET_RX.search(content_type or "")
    key = None
    if m:
        gen = load_generator()
        key = gen.resolve(m.group(1), DATA["aliases"], DATA["codecs"])
    if key is not None and DATA["codecs"][key][1] == "unported":
        special = DATA["codecs"][key][2]
        if special is None or any(b >= 0x80 or b in bytes.fromhex(special) for b in data):
            return None
    return pa._decode_text(data, content_type)


# ---------------------------------------------------------------------------- urlsplit 괄호 호스트 규칙 (두 확장 = CPython 3.13)

IPVFUTURE_313 = r"\A[vV][a-fA-F0-9]+\..+\Z"


def _cpython313_check_bracketed_host(hostname: str) -> None:
    """CPython 3.13 의 urllib.parse._check_bracketed_host: IPvFuture 첫 글자 v·V 허용, 그 밖은 IPv6 만 (괄호 IPv4 거부)."""
    if hostname.startswith(("v", "V")):
        if not re.match(IPVFUTURE_313, hostname):
            raise ValueError("IPvFuture address is invalid")
    else:
        ip = ipaddress.ip_address(hostname)
        if isinstance(ip, ipaddress.IPv4Address):
            raise ValueError("An IPv4 address cannot be in brackets")


def native_urlsplit_accepts_upper_ipvfuture() -> bool:
    """실행 Python 의 urlsplit 이 `http://[V1.x]/` 를 받아들이는지 (3.13: 참, 3.10.20·3.11.18·3.12.3: 거짓)."""
    try:
        urllib.parse.urlsplit("http://[V1.x]/")
    except ValueError:
        return False
    return True


@contextlib.contextmanager
def forwarder_urlsplit_rule():
    """애드온 함수의 기준값을 두 확장과 같은 urlsplit 괄호 규칙(CPython 3.13)으로 계산하는 구간.

    실행 Python 이 이미 3.13 규칙이면 그대로, 대문자 V 를 거부하는 버전이면 urllib.parse._check_bracketed_host 만 3.13 규칙으로 바꾸고
    urlsplit 캐시(3.10 _parse_cache, 3.11 이상 lru_cache: urllib.parse.clear_cache)를 앞뒤로 비운다 (바뀐 판정 결과가 구간 밖으로 남지
    않게). 괄호 호스트 검사가 없는 urlsplit (보안 수정 이전 배포본)은 3.13 판정을 재현할 수 없어 skip."""
    if native_urlsplit_accepts_upper_ipvfuture():
        yield
        return
    if not callable(getattr(urllib.parse, "_check_bracketed_host", None)):
        pytest.skip("이 Python 의 urlsplit 에 괄호 호스트 검사 없음 (보안 수정 이전 배포본) → CPython 3.13 판정 재현 불가")
    original = urllib.parse._check_bracketed_host
    urllib.parse.clear_cache()
    urllib.parse._check_bracketed_host = _cpython313_check_bracketed_host
    try:
        yield
    finally:
        urllib.parse._check_bracketed_host = original
        urllib.parse.clear_cache()


def _splits(url: str) -> bool:
    try:
        urllib.parse.urlsplit(url)
    except ValueError:
        return False
    return True


def test_forwarder_urlsplit_rule_is_the_cpython_313_rule_on_every_python():
    """구간 안의 urlsplit 판정이 실행 Python 과 무관하게 CPython 3.13 과 같고(대문자 V IPvFuture 허용, 잘못된 IPvFuture·괄호 IPv4·괄호 앞뒤
    문자 거부), 구간 밖은 실행 Python 고유 판정으로 돌아온다. 3.13 이면 표준 라이브러리 판정 함수가 이 규칙을 그대로 쓴다."""
    cases = {"http://[V1.x]/?token=t": True, "http://[v1.x]/": True, "http://[v1. ]/": True, "http://[vg.x]/": False, "http://[v1.]/": False,
             "http://[1.2.3.4]/": False, "http://[::1]:8080/": True, "http://a[::1]/": False, "http://[::1]x/": False, "http://[Vg.x]/": False}
    native = native_urlsplit_accepts_upper_ipvfuture()
    with forwarder_urlsplit_rule():
        assert {url: _splits(url) for url in cases} == cases
        assert pa._mask_url("http://[V1.x]/?token=t-5", "full", []) == "http://[V1.x]/?token=<masked:3>"
    assert native_urlsplit_accepts_upper_ipvfuture() == native and _splits("http://[V1.x]/?token=t") == native
    if sys.version_info >= (3, 13):
        source = inspect.getsource(urllib.parse._check_bracketed_host)
        assert native and "('v', 'V')" in source and IPVFUTURE_313 in source


# ---------------------------------------------------------------------------- 자료 시험

@NEEDS_DATA_PYTHON
def test_generated_codec_data_is_current_for_this_python(capsys):
    gen = load_generator()
    assert gen.main(["--check"]) == 0, capsys.readouterr().out
    assert "최신 상태" in capsys.readouterr().out


def test_docs_codec_counts_match_the_generated_data():
    """P13 verify-r1 check 11: docs/SPEC.md·확장 README 의 charset 자료 수치(1바이트 표 코덱 수, 해석 예외·미이식 코덱 수, 별칭·표 수)가 생성 자료와 같다."""
    kinds: dict[str, int] = {}
    for row in DATA["codecs"].values():
        kinds[row[1]] = kinds.get(row[1], 0) + 1
    readme = "".join(p.read_text(encoding="utf-8") for p in sorted(ROOT.glob("contrib/*/README.md")))
    guide = (ROOT / "docs" / "guide" / "ko" / "development.md").read_text(encoding="utf-8")
    spec = (ROOT / "docs" / "SPEC.md").read_text(encoding="utf-8")
    assert set(re.findall(r"1바이트 표 코덱 (\d+)종", readme + spec)) == {str(kinds["table"])}
    assert set(re.findall(r"해석 예외 코덱 (\d+)종", spec)) == {str(kinds["fallback"])}
    assert set(re.findall(r"미이식 코덱 (\d+)종", spec)) == {str(kinds["unported"])}
    assert f"별칭 {len(DATA['aliases'])}개·1바이트 표 {len(DATA['tables'])}개" in spec
    assert "contrib/tools/gen_pycodecs.py" in guide and "tests/test_contrib_pycodecs.py" in readme and "tests/test_contrib_pycodecs.py" in spec


def test_both_forwarders_ship_the_same_ascii_codec_data():
    js = JS_DATA.read_text(encoding="utf-8")
    m = re.search(r"^export const PYCODECS = (\{.*\});\n\Z", js, re.MULTILINE | re.DOTALL)
    assert m, "pycodecs.js 형식"
    assert json.loads(m.group(1)) == DATA
    for path in (JS_DATA, JSON_DATA):
        body = path.read_text(encoding="utf-8")
        payload = body[body.index("{"):] if path is JS_DATA else body
        assert payload.isascii(), path.name
    kinds = {row[1] for row in DATA["codecs"].values()}
    assert kinds == set(PORTED_KINDS) | {"fallback", "unported"}
    assert DATA["codecs"]["euc_kr"][1] == "euc_kr" and DATA["codecs"]["cp949"][1] == "cp949"
    assert DATA["aliases"]["ks_c_5601_1987"] == "euc_kr" and DATA["aliases"]["uhc"] == "cp949" and DATA["aliases"]["latin1"] == "latin_1"
    assert DATA["codecs"]["johab"][1] == "unported" and DATA["codecs"]["gbk"][1] == "unported" and DATA["codecs"]["idna"][1] == "fallback"


@NEEDS_DATA_PYTHON
def test_reference_decoder_matches_python_codecs_and_the_addon():
    gen = load_generator()
    ref = gen.Ref(DATA)
    for key, row in ported_codecs().items():
        for data in codec_inputs(row[1], "ref", random_count=200):
            assert ref.decode_kind(key, data) == data.decode(row[0], "replace"), (key, data[:24].hex())
    for label in label_variants():
        key = ref.lookup(label)
        if key in ("mbcs", "oem"):
            continue                       # Windows 전용 코덱: 이 환경의 codecs.lookup 은 실패, 자료는 미이식(본문 마스킹)
        assert (DATA["codecs"][key][0] if key else None) == python_lookup(label), label
    nulls = 0
    for ct in CHARSET_TYPES:
        for data in CHARSET_BODIES:
            want = decode_text_expectation(data, ct)
            got = ref.decode_text(data, pa._CHARSET_RX.search(ct).group(1) if pa._CHARSET_RX.search(ct) else None)
            assert got == want, (ct, data[:20])
            nulls += got is None
    assert nulls > 0                        # 미이식 코덱의 비ASCII 본문은 마스킹 신호


def test_generator_and_generated_header_follow_the_writing_rules():
    violations = []
    for path in (GENERATOR, JS_DATA):
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if POLITE.search(line) or EMOJI.search(line) or FORBIDDEN_WORDS.search(line) or FORBIDDEN_ARROWS.search(line):
                violations.append(f"{path.name}:{lineno}: {line.strip()[:100]}")
            if re.search(r"[가-힣]", line) and re.search(r"[!~]|->|=>", line):
                violations.append(f"{path.name}:{lineno}: {line.strip()[:100]}")
    assert not violations, "\n".join(violations)
