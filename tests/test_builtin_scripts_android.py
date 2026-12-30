"""Android 내장 관측 스크립트(G2b, 23개)와 데모 고정 파일 테스트 (DESIGN §4.5 머리말 문법, §4.7 프리루드 API, §5.6 태그 어휘, §5.7 고정 파일).

xraygun.hooks 는 임포트하지 않는다: §4.5 머리말 정규식, 메시지 상한, DemoFridaDriver 의 브레이스 검사와 같은 규칙을 이 파일이 자체 복사본으로 적용한다.
frida 가 설치되어 있으면 frida.attach(0).compile_script 로 QuickJS 구문 검사까지 수행하고, 없으면 그 검사만 건너뛴다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import json
import re

import pytest

try:
    import frida
except Exception:  # noqa: BLE001 - frida 는 선택 의존성
    frida = None

BUILTIN = ROOT / "xraygun" / "hooks" / "builtin"
FIXTURE_DIR = ROOT / "xraygun" / "demo" / "hooks" / "android"
STANDARDS = ROOT / "xraygun" / "standards" / "mastg_tests.json"

NAMES = ["external_storage_android", "strictmode_android", "screen_lock_android", "biometric_android", "deeplink_android", "clipboard_android",
         "implicit_intents_android", "intent_results_android", "webview_settings_android", "webview_cleanup_android", "webview_urlloading_android",
         "webview_bridge_android", "webview_debug_android", "text_fields_android", "notifications_android", "screenshot_flags_android",
         "accessibility_android", "enforced_update_android", "sdk_data_android", "emulator_detection_android", "debugger_detection_android",
         "permissions_android", "identifiers_android"]
COMMON_TAGS = {"sensitive", "raw", "unsupported", "undetermined"}
# §5.6 고정 태그 어휘 (스크립트와 YAML 사이의 계약)
VOCAB: dict[str, set[str]] = {
    "external_storage_android": {"external", "external-sensitive", "app-specific", "shared"},
    "strictmode_android": {"strictmode", "strictmode-lib", "strictmode-policy"},
    "screen_lock_android": {"screen-lock-check"},
    "biometric_android": {"biometric", "cryptoobject", "no-cryptoobject", "device-credential", "no-confirmation", "validity-positive", "invalidate-false",
                          "invalidate-true"},
    "deeplink_android": {"deeplink", "webview-redirect", "parsed"},
    "clipboard_android": {"clipboard", "sensitive", "contact-or-code", "is-sensitive-flag"},
    "implicit_intents_android": {"implicit", "explicit", "mutable-pi", "sensitive-extra", "no-permission"},
    "intent_results_android": {"result-intent", "path-separator", "dotdot", "path-traversal-sink"},
    "webview_settings_android": {"webview-setting", "js-on", "file-access", "file-url-access", "universal-access", "content-access", "file-access-combo",
                                 "content-access-combo", "file-load", "content-load"},
    "webview_cleanup_android": {"storage-on", "cleanup", "no-cleanup-at-destroy"},
    "webview_urlloading_android": {"url-handler", "validated", "unvalidated"},
    "webview_bridge_android": {"bridge", "message-listener"},
    "webview_debug_android": {"debug-enabled", "debug-conditional"},
    "text_fields_android": {"input-type", "password", "no-suggestions", "unmasked", "unmasked-toggle", "personal-field", "card-field", "one-time-code", "cache-eligible"},
    "notifications_android": {"notification", "sensitive", "private-visibility"},
    "screenshot_flags_android": {"secure-set", "secure-cleared"},
    "accessibility_android": {"a11y-setting", "hierarchy", "sensitive-view-not-protected", "sensitive-view-unconfirmed", "overlay-protection", "unsupported"},
    "enforced_update_android": {"in-app-update", "store-redirect"},
    "sdk_data_android": {"sdk-call", "pii-pattern", "marker", "id-number"},
    "emulator_detection_android": {"emu-check", "emu-check-telephony", "emu-check-prop", "emu-check-file", "emu-check-package", "emu-check-gl", "emu-check-generic"},
    "debugger_detection_android": {"dbg-check", "dbg-check-api", "dbg-check-ptrace", "dbg-check-procfs", "dbg-check-timing", "dbg-check-fork"},
    "permissions_android": {"permission-request", "sdk-caller", "rationale"},
    "identifiers_android": {"hardware-id", "advertising-id", "lat-ignored", "account", "install-id"},
}
FIXTURES = ["clipboard_android", "webview_settings_android", "identifiers_android", "sdk_data_android"]
FIXTURE_VERDICTS = [("clipboard_android", "PLATFORM-03", "fail"), ("webview_settings_android", "PLATFORM-09", "fail"),
                    ("identifiers_android", "PRIVACY-04", "review"), ("sdk_data_android", "PRIVACY-09", "review")]

# §4.5 머리말 문법 (자체 복사본)
HEADER_RX = re.compile(r"^\s*//\s*@xraygun\s+(?P<key>[a-z_]+)\s*:\s*(?P<value>.*?)\s*$")
HEADER_KEYS = {"name", "platforms", "mode", "items", "tests", "autorun", "run_last", "priority", "bridges", "params", "frida", "description", "version",
               "author", "timeout"}
HEADER_SCAN_LINES = 40
NAME_RX = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
ITEM_RX = re.compile(r"^(STORAGE|CRYPTO|AUTH|NETWORK|PLATFORM|CODE|RESILIENCE|PRIVACY)-\d{2}$")
TEST_RX = re.compile(r"^MASTG-TEST-\d{4}$")
TAG_RX = re.compile(r"^[a-z0-9:_-]{1,40}$")
FILE_NAME_RX = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
DESCRIPTION_LIMIT = 200
# §4.7 프리루드 API (Appendix A) + 프리루드 상수 (package, osVersion)
PRELUDE_API = {"send", "evidence", "finding", "verdict", "log", "file", "progress", "str", "javaText", "mask", "argList", "maskLike", "looksSensitive", "redact", "trunc", "hash", "bt", "bridgeState", "ratelimit", "once", "onRelease",
               "applied", "require", "gap", "watchLibs", "ownExport", "watchClasses", "isAppModule", "fromApp", "sdkCaller", "namedCaller", "generalCaller",
               "javaUse", "attach", "hookAll", "objcHook", "cHook", "hello", "params", "stage", "platform", "apiLevel", "package", "osVersion", "session", "script", "value"}
XR_MEMBER_RX = re.compile(r"\bxr\.([A-Za-z_]+)")
# Frida 16 전용 API·GumJS 미지원 전역 (§4.5 lint 휴리스틱)
FRIDA16_RXS = [re.compile(r"Module\.(getExportByName|findExportByName|ensureInitialized|findBaseAddress|getBaseAddress|enumerateExports|enumerateImports|"
                          r"enumerateSymbols|getSymbolByName|findSymbolByName)\s*\("),
               re.compile(r"Memory\.(read|write)[A-Z]\w*\("), re.compile(r"\.enumerate\w+Sync\("), re.compile(r"enumerateModules\(\s*\{"),
               re.compile(r"\b(TextDecoder|TextEncoder|atob|btoa|fetch|structuredClone)\b")]
OBSERVE_FORBIDDEN_RX = re.compile(r"xr\.finding\(|xr\.verdict\(|[\"']kind[\"']\s*:\s*[\"'](finding|verdict)[\"']")
# 표현 규칙 (tests/test_core_tone.py, tests/test_hooks_demo.py 와 같은 규칙)
EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿⭐⭕‼⁉™ℹ↔-↪⌚-⏿▪-◾]")
POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|세요|십시오|해요)")
FORBIDDEN_WORDS = re.compile(r"(?<![A-Za-z])AI(?![A-Za-z])|인공지능|스마트")
FORBIDDEN_ARROWS = re.compile("[←↔⇒]|->|=>")
HANGUL_EXCLAMATION = re.compile(r"[가-힣].*!|!.*[가-힣]")
HYPHEN_LITERAL_RX = re.compile(r'"([a-z0-9]+(?:-[a-z0-9]+)+)"')
BRACKET_RX = re.compile(r"\[([^\]]*)\]")
PUSH_RX = re.compile(r"\.push\(([^)]*)\)")
QUOTED_RX = re.compile(r'"([^"]*)"')
ITEMS_LITERAL_RX = re.compile(r"items:\s*\[([^\]]*)\]")
TEST_LITERAL_RX = re.compile(r"test:\s*\"(MASTG-TEST-\d{4})\"")
PARAM_USE_RX = re.compile(r"\bP\.([a-z_]+)")


def source_of(name: str) -> str:
    return (BUILTIN / f"{name}.js").read_text(encoding="utf-8")


def parse_header(source: str) -> tuple[dict[str, str], list[str], list[str]]:
    """첫 40줄의 지시문 → (키→값, 중복 키, 알 수 없는 키). 마지막 값이 적용된다 (§4.5)."""
    lines = source.splitlines()
    start = 1 if lines and lines[0].startswith("#!") else 0
    values: dict[str, str] = {}
    duplicates: list[str] = []
    unknown: list[str] = []
    for line in lines[start:start + HEADER_SCAN_LINES]:
        m = HEADER_RX.match(line)
        if not m:
            continue
        key, value = m.group("key"), m.group("value")
        if key not in HEADER_KEYS:
            unknown.append(key)
            continue
        if key in values:
            duplicates.append(key)
        values[key] = value
    return values, duplicates, unknown


def split_list(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def code_lines(source: str) -> list[tuple[int, str]]:
    """주석 전용 줄(//, *, /*) 을 뺀 (줄 번호, 내용)."""
    out: list[tuple[int, str]] = []
    for idx, line in enumerate(source.splitlines(), start=1):
        s = line.strip()
        if not s or s.startswith("//") or s.startswith("*") or s.startswith("/*"):
            continue
        out.append((idx, line))
    return out


def check_braces(source: str) -> str | None:
    """DemoFridaDriver 의 시연용 구문 검사와 같은 규칙: 문자열·주석을 건너뛰며 중괄호 균형을 본다 (정규식 리터럴은 인식하지 않는다)."""
    depth, line, i = 0, 1, 0
    in_str: str | None = None
    while i < len(source):
        ch = source[i]
        if ch == "\n":
            line += 1
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in ("'", '"', "`"):
            in_str = ch
        elif source.startswith("//", i):
            end = source.find("\n", i)
            i = len(source) if end < 0 else end
            continue
        elif source.startswith("/*", i):
            end = source.find("*/", i + 2)
            if end < 0:
                return f"line {line}: unterminated comment"
            line += source[i:end].count("\n")
            i = end + 2
            continue
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return f"line {line}: unexpected closing brace"
        i += 1
    return None if depth == 0 else f"line {line}: unexpected end of input (depth {depth})"


def tag_literals(source: str) -> set[str]:
    """xr.evidence 에 전달되는 태그 문자열: tags 를 다루는 줄의 배열·push 리터럴과 파일 전체의 하이픈 소문자 리터럴."""
    found: set[str] = set()
    for _n, line in code_lines(source):
        if "tags" in line or "? [" in line:
            for group in BRACKET_RX.findall(line) + PUSH_RX.findall(line):
                found.update(s for s in QUOTED_RX.findall(group) if TAG_RX.match(s))
    found.update(HYPHEN_LITERAL_RX.findall(source))
    return found


def mastg_test_ids() -> set[str]:
    ids: set[str] = set()

    def walk(obj) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k == "id" and isinstance(v, str) and TEST_RX.match(v):
                    ids.add(v)
                walk(v)
        elif isinstance(obj, list):
            for v in obj:
                walk(v)
    walk(json.loads(STANDARDS.read_text(encoding="utf-8")))
    return ids


MASTG_IDS = mastg_test_ids()


def assert_writing_rules(text: str, where) -> None:
    """사용자 대면 문자열 규칙: 이모지·금지 화살표·공손 어미·금지 단어·물결표·느낌표 없음."""
    assert not EMOJI.search(text), where
    assert not FORBIDDEN_ARROWS.search(text), where
    assert not POLITE.search(text), where
    assert not FORBIDDEN_WORDS.search(text), where
    assert "~" not in text, where
    assert not HANGUL_EXCLAMATION.search(text), where


def assert_code_line_rules(line: str, where) -> None:
    """코드 줄 규칙: 줄 전체에는 이모지·유니코드 금지 화살표·공손 어미·금지 단어가 없고, 한국어 문자열 리터럴 안에는 느낌표·물결표·ASCII 화살표도 없다."""
    assert not EMOJI.search(line), where
    assert not re.search("[←↔⇒]", line), where
    assert not POLITE.search(line), where
    assert not FORBIDDEN_WORDS.search(line), where
    for literal in re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"', line):
        if re.search(r"[가-힣]", literal):
            assert_writing_rules(literal, where)


# ---------------------------------------------------------------------------- 파일 집합

def test_the_23_owned_scripts_exist_and_the_vocabulary_covers_exactly_them():
    assert len(NAMES) == 23 and len(set(NAMES)) == 23 and set(VOCAB) == set(NAMES)
    for name in NAMES:
        path = BUILTIN / f"{name}.js"
        assert path.is_file() and name.endswith("_android"), name
        assert path.read_text(encoding="utf-8").startswith("// @xraygun name: " + name + "\n"), name
    assert len(MASTG_IDS) > 200 and "MASTG-TEST-0404" in MASTG_IDS
    assert check_braces("function f() { return { a: '}' }; } // }") is None and check_braces("if (a) { b(); ") is not None


# ---------------------------------------------------------------------------- 머리말 (§4.5)

@pytest.mark.parametrize("name", NAMES)
def test_header_follows_the_section_4_5_grammar(name):
    values, duplicates, unknown = parse_header(source_of(name))
    assert not duplicates and not unknown, (name, duplicates, unknown)
    assert values["name"] == name and NAME_RX.match(values["name"])
    assert split_list(values["platforms"]) == ["android"]
    assert values["mode"] == "observe"
    items = split_list(values["items"])
    assert items and all(ITEM_RX.match(i) for i in items) and len(items) == len(set(items)), (name, items)
    tests = split_list(values.get("tests", ""))
    assert all(TEST_RX.match(t) for t in tests) and len(tests) == len(set(tests)), (name, tests)
    missing = [t for t in tests if t not in MASTG_IDS]
    assert not missing, (name, missing)
    assert values["autorun"] == "true" and values["bridges"] == "java" and values["version"] == "1"
    assert values["priority"].isdigit() and 0 <= int(values["priority"]) <= 99
    params = json.loads(values["params"])
    assert isinstance(params, dict) and params, (name, "params 는 기본값이 문서화된 JSON 객체")
    assert "\n" not in values["params"]
    description = values["description"]
    assert 20 <= len(description) <= DESCRIPTION_LIMIT, (name, len(description))
    assert re.search(r"[가-힣]", description), (name, "description 은 한국어")
    assert_writing_rules(description, (name, description))
    assert "mode: observe" in source_of(name).splitlines()[2]    # name, platforms, mode 순서로 시작


@pytest.mark.parametrize("name", NAMES)
def test_header_params_document_every_parameter_the_script_reads(name):
    source = source_of(name)
    values, _d, _u = parse_header(source)
    params = json.loads(values["params"])
    used = {m.group(1) for _n, line in code_lines(source) for m in PARAM_USE_RX.finditer(line)}
    assert used, (name, "스크립트는 P.<param> 으로 파라미터를 읽는다")
    assert used <= set(params), (name, sorted(used - set(params)))
    assert "backtrace_frames" in params, name


# ---------------------------------------------------------------------------- 태그·항목·테스트 ID (§5.6)

@pytest.mark.parametrize("name", NAMES)
def test_tags_items_and_test_ids_match_the_contract(name):
    source = source_of(name)
    values, _d, _u = parse_header(source)
    tags = tag_literals(source)
    allowed = VOCAB[name] | COMMON_TAGS
    assert tags and tags <= allowed, (name, sorted(tags - allowed))
    assert tags & VOCAB[name], (name, "스크립트 고유 태그 미사용")
    header_items = set(split_list(values["items"]))
    for group in ITEMS_LITERAL_RX.findall(source):
        literal_items = set(QUOTED_RX.findall(group))
        assert literal_items <= header_items, (name, sorted(literal_items - header_items))
    header_tests = set(split_list(values.get("tests", "")))
    used_tests = set(TEST_LITERAL_RX.findall(source))
    assert used_tests <= header_tests, (name, sorted(used_tests - header_tests))
    assert used_tests <= MASTG_IDS


# ---------------------------------------------------------------------------- Frida 17 API·프리루드·관측 모드 규약 (§4.7)

@pytest.mark.parametrize("name", NAMES)
def test_scripts_use_frida_17_apis_and_the_prelude_only(name):
    source = source_of(name)
    code = code_lines(source)
    hits = [(n, rx.pattern) for n, line in code for rx in FRIDA16_RXS if rx.search(line)]
    assert not hits, (name, hits)
    members = {m.group(1) for _n, line in code for m in XR_MEMBER_RX.finditer(line)}
    assert members <= PRELUDE_API, (name, sorted(members - PRELUDE_API))
    assert {"evidence", "progress", "javaUse", "hookAll", "log", "bt"} <= members, (name, sorted(members))
    assert 'xr.progress("hooked", { hooked: hooked, failed: failed })' in source, name
    assert 'xr.progress("unsupported"' in source, name
    assert "Java.perform(" in source and source.count("(function () {") >= 1 and source.rstrip().endswith("})();"), name
    assert not any(OBSERVE_FORBIDDEN_RX.search(line) for _n, line in code), name
    assert not any("recv(" in line for _n, line in code), name
    assert sum(1 for _n, line in code if "try {" in line or "try{" in line) >= 1, name


@pytest.mark.parametrize("name", NAMES)
def test_every_line_follows_the_writing_rules(name):
    source = source_of(name)
    assert "->" not in source and "=>" not in source, (name, "ASCII 화살표 대신 → 사용")
    for idx, line in enumerate(source.splitlines(), start=1):
        assert_code_line_rules(line, (name, idx, line.strip()[:100]))


def test_class_searches_skip_the_boot_loader_classes():
    """실기기 회귀: `*!checkServerTrusted` 처럼 시스템 클래스까지 훑는 탐색은 첫 질의에 약 10초가 걸려 부착이 늦어졌다 → 모든 탐색 질의는 "/u"(앱
    클래스만)로 끝난다. 앱이 직접 넘기는 플랫폼의 구형 Apache 검증기는 trust_eval_android 가 이름으로 후킹한다."""
    literal = re.compile(r'"([A-Za-z0-9_.*$]*\*!)([A-Za-z]*)(/[a-z]+)?"')
    found: dict[str, int] = {}
    for path in sorted(BUILTIN.glob("*_android.js")):
        for number, line in code_lines(path.read_text(encoding="utf-8")):
            for m in literal.finditer(line):
                found[path.stem] = found.get(path.stem, 0) + 1
                assert (m.group(3) == "/u") if m.group(2) else ('+ "/u"' in line), (path.name, number, line.strip())
    assert found == {"biometric_android": 1, "enforced_update_android": 1, "identifiers_android": 1, "trust_eval_android": 1,
                     "webview_cleanup_android": 4}
    source = source_of("trust_eval_android")
    # 참·거짓을 돌려주는 verify(String, SSLSession) 은 상위 클래스 AbstractVerifier 에만 있다 (나머지는 void verify)
    for name in ("AbstractVerifier", "AllowAllHostnameVerifier", "BrowserCompatHostnameVerifier", "StrictHostnameVerifier"):
        assert f'"org.apache.http.conn.ssl.{name}"' in source, name


@pytest.mark.parametrize("name", NAMES)
def test_scripts_pass_the_demo_driver_brace_check(name):
    assert check_braces(source_of(name)) is None, name


@pytest.fixture(scope="module")
def frida_session():
    if frida is None:
        pytest.skip("frida 미설치 → 구문 검사 생략")
    try:
        session = frida.attach(0)
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"frida.attach(0) 불가: {exc}")
    yield session
    try:
        session.detach()
    except Exception:  # noqa: BLE001
        pass


@pytest.mark.parametrize("name", NAMES)
def test_scripts_compile_with_frida_17(name, frida_session):
    # compile_script 는 QuickJS 구문만 검사한다 (xr/Java 전역은 런타임에 프리루드·브리지가 제공)
    frida_session.compile_script(source_of(name), name=f"{name}.js")
    with pytest.raises(Exception, match="SyntaxError"):
        frida_session.compile_script("const broken = ;", name="broken.js")


# ---------------------------------------------------------------------------- 데모 고정 파일 (§5.7)

def fixture_lines(name: str) -> list[dict]:
    return [json.loads(line) for line in (FIXTURE_DIR / f"{name}.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]


def strings_of(obj) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in strings_of(v)]
    if isinstance(obj, list):
        return [s for v in obj for s in strings_of(v)]
    return []


def test_fixture_files_exist_for_the_section_5_7_scripts():
    for name in FIXTURES:
        assert (FIXTURE_DIR / f"{name}.jsonl").is_file() and (BUILTIN / f"{name}.js").is_file(), name


@pytest.mark.parametrize("name", FIXTURES)
def test_fixture_lines_follow_the_message_schema_with_one_invalid_and_one_file(name):
    lines = fixture_lines(name)
    assert len(lines) >= 8
    times = [float(e["t"]) for e in lines]
    assert times == sorted(times) and times[0] >= 0
    seqs = [e["message"]["payload"]["seq"] for e in lines]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs) and all(isinstance(s, int) for s in seqs)
    kinds: list[str] = []
    for entry in lines:
        assert set(entry) == {"t", "message", "data"} and entry["data"] is None
        assert entry["message"]["type"] == "send"
        payload = entry["message"]["payload"]
        assert payload["schema"] == "xraygun.hook/1" and payload["script"] == name and isinstance(payload["ts"], int) and isinstance(payload["tid"], int)
        kind = payload["kind"]
        if kind == "evidence" and "api" not in payload:
            kinds.append("invalid")
            continue
        kinds.append(kind)
        if kind == "evidence":
            assert isinstance(payload["api"], str) and 1 <= len(payload["api"]) <= 160
            args = payload["args"]
            assert isinstance(args, list) and len(args) <= 32 and all(isinstance(a, str) and len(a) <= 512 for a in args)
            tags = payload.get("tags", [])
            assert set(tags) <= VOCAB[name] | COMMON_TAGS and all(TAG_RX.match(t) for t in tags) and len(tags) <= 16, (name, tags)
            assert all(ITEM_RX.match(i) for i in payload.get("items", []))
            if "test" in payload:
                assert payload["test"] in MASTG_IDS
            backtrace = payload.get("backtrace", [])
            assert len(backtrace) <= 24 and all(len(b) <= 200 for b in backtrace)
            if "ret" in payload:
                assert isinstance(payload["ret"], str) and len(payload["ret"]) <= 512
        elif kind == "file":
            assert FILE_NAME_RX.match(payload["name"]) and (payload["mime"].startswith("text/") or payload["mime"] == "application/json")
            assert isinstance(payload["extra"]["text"], str) and payload["extra"]["text"] and payload["size"] == len(payload["extra"]["text"].encode("utf-8"))
            assert payload["note"] and all(ITEM_RX.match(i) for i in payload["items"])
        elif kind == "progress":
            assert payload["phase"] in ("init", "hooked", "idle", "error", "unsupported")
        elif kind == "log":
            assert payload["level"] in ("debug", "info", "warn", "warning", "error") and payload["msg"]
        else:
            raise AssertionError((name, kind))
    assert kinds[0] == "progress" and "hello" not in kinds and "finding" not in kinds and "verdict" not in kinds
    assert kinds.count("invalid") == 1 and kinds.count("file") == 1 and kinds.count("evidence") >= 4, kinds


@pytest.mark.parametrize("name", FIXTURES)
def test_fixture_text_holds_raw_fictitious_values_and_follows_the_writing_rules(name):
    for entry in fixture_lines(name):
        for value in strings_of(entry):
            assert_writing_rules(value, (name, value))
            assert "<masked:" not in value and "<marker:" not in value, (name, value)      # 스크립트의 기본 출력(원문)과 같은 형태의 가상 값
    evidence = [e["message"]["payload"] for e in fixture_lines(name) if e["message"]["payload"]["kind"] == "evidence" and "api" in e["message"]["payload"]]
    tags = {t for p in evidence for t in p.get("tags", [])}
    expected = {"clipboard_android": {"clipboard", "sensitive", "is-sensitive-flag"},
                "webview_settings_android": {"webview-setting", "js-on", "file-access", "universal-access", "file-access-combo", "file-load"},
                "identifiers_android": {"hardware-id", "advertising-id", "lat-ignored", "install-id", "account"},
                "sdk_data_android": {"sdk-call", "pii-pattern", "marker"}}[name]
    assert expected <= tags, (name, sorted(tags))


@pytest.mark.parametrize("name,item,expected", FIXTURE_VERDICTS, ids=[f"{n}:{i}" for n, i, _e in FIXTURE_VERDICTS])
def test_fixture_events_drive_the_section_7_2_verdicts(name, item, expected):
    from tests import test_hook_checks as checks     # FakeHooksService + hook.observe 만 사용 (xraygun.hooks 미사용)
    svc = checks.fixture_service("android", name, item)
    result = checks.observe(svc, checks.SPECS[item], item=item, platform="android")
    assert result.status == expected, (name, item, result.summary)
    assert "→" in result.summary and result.data["events"] >= 4
    assert_writing_rules(result.summary, (name, result.summary))


# ---------------------------------------------------------------------------- 실행 검사: 첫 묶음 스크립트의 스크립트 측 마스킹 (node + 스텁, SEC-01)

import shutil  # noqa: E402
import subprocess  # noqa: E402

NODE = shutil.which("node")
# 개발 전용 스텁 (출하 안 함): 실제 프리루드와 스크립트를 node 에서 실행하고, xr.javaUse/hookAll/cHook 을 기록형 스텁으로 바꿔 후킹 콜백을
# 직접 호출한다. send() 로 나간 메시지만 검사한다 (호스트 마스킹 전 = 스크립트가 보내는 값).
NODE_HARNESS = r"""
// 개발 전용 스텁: 실제 프리루드 + 스크립트를 node 에서 실행한다. xr.javaUse 는 오버로드 객체(overload().implementation 대입 포함)를 흉내 내고,
// 호출 명세는 {hook, args, ret, self, bt, repeat}, {hook: "libc:<함수>", args, ret, null_ret: NULL 포인터 반환, from: 호출 모듈 경로} (Interceptor 로 건 네이티브 훅) 또는 {hook: "impl:<cls>.<method>", ...} (스크립트가 대입한 implementation 을 this=self 로 호출).
// 값 명세: 원시값·배열 그대로, {"__obj__": {...}} 는 메서드(함수)·__props__(속성)를 가진 객체, {"__sockaddr__": {family, ip, port}} 는
// sockaddr 를 가리키는 NativePointer 스텁. 환경 변수 XRAYGUN_STUB_MODULES(JSON [{name, path}]) 가 Process.enumerateModules() 결과이고
// XRAYGUN_STUB_MISSING(JSON [이름]) 은 그 기기에 없는 클래스·메서드다.
const fs = require("fs");
const crypto = require("crypto");
const [preludePath, scriptPath, initJson, callsJson] = process.argv.slice(2);
const sent = [];
const hooks = {};
const impls = {};
let btFrames = [];
globalThis.__RET__ = null;
globalThis.send = function (body, data) { sent.push(Object.assign(JSON.parse(JSON.stringify(body)), data ? { data: Buffer.from(data).toString("utf8") } : {})); };
globalThis.recv = function () { return { wait: function () {} }; };
globalThis.setTimeout = function () { return 0; };
globalThis.setInterval = function () { return 0; };
globalThis.clearInterval = function () {};
const natives = {}, NATIVE_LIBS = ["libc.so", "liblog.so"];
const modules = process.env.XRAYGUN_STUB_MODULES ? JSON.parse(process.env.XRAYGUN_STUB_MODULES) : [];
globalThis.Process = { id: 4242, arch: "arm64", platform: "linux", getCurrentThreadId: function () { return 7; },
  findModuleByName: function (n) { return NATIVE_LIBS.indexOf(n) < 0 ? null : { name: n, path: "/system/lib64/" + n, findExportByName: function (sym) { return { sym: sym }; } }; },
  findModuleByAddress: function (a) { return { name: "caller", path: a }; }, getModuleByName: function (n) { throw new Error("module not found: " + n); },
  enumerateModules: function () { return modules; } };
globalThis.Frida = { version: "17.26.2" };
globalThis.Script = { runtime: "QJS" };
globalThis.Checksum = { compute: function (alg, v) { return crypto.createHash(alg).update(typeof v === "string" ? v : Buffer.from(v)).digest("hex"); } };
globalThis.Module = { findGlobalExportByName: function () { return null; } };
globalThis.Interceptor = { attach: function (target, listener) { if (target && target.sym) natives[target.sym] = Object.assign({}, natives[target.sym], listener); return { detach: function () {} }; } };
globalThis.Thread = { backtrace: function () { return []; } };
globalThis.Backtracer = { ACCURATE: 0, FUZZY: 1 };
globalThis.DebugSymbol = { fromAddress: function (a) { return String(a); } };
function overloadObj(key) {
  const ov = { apply: function () { return globalThis.__RET__; }, call: function () { return globalThis.__RET__; } };
  Object.defineProperty(ov, "implementation", { set: function (fn) { impls[key] = fn; }, get: function () { return impls[key]; } });
  return ov;
}
function methodObj(cls, name) {
  const key = cls + "." + name;
  const ov = overloadObj(key);
  const m = { overloads: [ov], $name: name, overload: function () { return ov; } };
  Object.defineProperty(m, "implementation", { set: function (fn) { impls[key] = fn; }, get: function () { return impls[key]; } });
  return m;
}
function stubClass(name) {
  const target = { $className: name, class: { isInterface: function () { return false; }, isAssignableFrom: function () { return false; },
    isInstance: function (o) { return !!(o && o.__cls__ === name); }, getDeclaredMethods: function () { return /WebViewClient$/.test(name) ? [{ getName: function () { return "shouldOverrideUrlLoading"; } }] : []; } } };
  return new Proxy(target, { get: function (t, p) { if (p in t) return t[p]; if (typeof p !== "string") return undefined; return methodObj(name, p); } });
}
globalThis.Java = { available: true, perform: function (fn) { fn(); }, performNow: function (fn) { fn(); }, use: stubClass,
  cast: function (o) { return o; }, enumerateLoadedClasses: function (cb) { if (cb && cb.onComplete) cb.onComplete(); }, enumerateMethods: function () { return []; },
  ClassFactory: { get: function () { return { use: stubClass }; } }, registerClass: function () { return { $new: function () { return {}; } }; }, choose: function () {} };
globalThis.__XRAYGUN__ = JSON.parse(initJson);
(0, eval)(fs.readFileSync(preludePath, "utf8"));
const xr = globalThis.xr;
const missing = process.env.XRAYGUN_STUB_MISSING ? JSON.parse(process.env.XRAYGUN_STUB_MISSING) : [];      // 없는 클래스 또는 "클래스.메서드"
xr.javaUse = function (name) { return missing.indexOf(name) < 0 ? stubClass(name) : null; };
xr.hookAll = function (cls, method, fn) { if (!cls || missing.indexOf(cls.$className + "." + method) >= 0) return 0; hooks[(cls && cls.$className) + "." + method] = fn; if (xr.applied) xr.applied(cls, method); return 1; };
xr.cHook = function (mod, sym, fn) { hooks["native:" + sym] = fn; if (xr.applied) xr.applied(sym); return { detach: function () {} }; };
xr.objcHook = function (cls, sel, fn) { hooks["objc:" + cls + " " + sel] = fn; if (xr.applied) xr.applied(cls, sel); return { detach: function () {} }; };
xr.bt = function () { return btFrames.slice(); };
(0, eval)(fs.readFileSync(scriptPath, "utf8"));
function ptrOf(bytes) {
  return { isNull: function () { return false; }, add: function (n) { return ptrOf(bytes.slice(n)); }, readU8: function () { return bytes[0]; },
    readU16: function () { return bytes[0] | (bytes[1] << 8); }, readByteArray: function (n) { return Uint8Array.from(bytes.slice(0, n)).buffer; },
    toString: function () { return "0x7f00"; } };
}
function sockaddrBytes(spec) {
  const bytes = new Array(28).fill(0);
  const family = spec.family || 2;
  bytes[0] = family & 0xff; bytes[1] = family >> 8;
  bytes[2] = (spec.port >> 8) & 0xff; bytes[3] = spec.port & 0xff;
  if (family === 2) { String(spec.ip).split(".").forEach(function (o, i) { bytes[4 + i] = Number(o); }); }
  else { const parts = String(spec.ip).split(":"); parts.forEach(function (h, i) { const v = parseInt(h || "0", 16); bytes[8 + 2 * i] = v >> 8; bytes[9 + 2 * i] = v & 0xff; }); }
  return bytes;
}
function mapObj(entries, cls) {                                  // Bundle·ContentValues 모양: 키 순회와 값 조회
  const keys = Object.keys(entries), get = function (k) { return entries[k]; };
  return { getClass: function () { return { getName: function () { return cls || "android.os.Bundle"; } }; }, get: get, getCharSequence: get,
    containsKey: function (k) { return keys.indexOf(k) >= 0; }, toString: function () { return keys.map(function (k) { return k + "=" + entries[k]; }).join(" "); },
    keySet: function () {
      let i = 0;
      return { toString: function () { return "[" + keys.join(", ") + "]"; },
        iterator: function () { return { hasNext: function () { return i < keys.length; }, next: function () { return keys[i++]; } }; } };
    } };
}
function buildObj(spec) {
  const obj = {};
  for (const k of Object.keys(spec)) {
    if (k === "__props__") { Object.assign(obj, spec[k]); continue; }
    if (k === "__cls__") { obj.__cls__ = spec[k]; continue; }
    obj[k] = buildFn(spec[k]);
  }
  return obj;
}
function buildFn(spec) {
  if (spec !== null && typeof spec === "object" && !Array.isArray(spec)) {
    if (spec.__obj__ !== undefined || spec.__map__ !== undefined) {
      const inner = spec.__map__ ? mapObj(spec.__map__, spec.cls) : buildObj(spec.__obj__);
      const f = function () { return inner; };
      Object.assign(f, inner);
      return f;
    }
    const inner = buildObj(spec);
    const f = function () { return inner; };
    Object.assign(f, inner);
    return f;
  }
  const f = function () { return spec; };
  f.value = spec;
  return f;
}
function value(spec) {
  if (spec !== null && typeof spec === "object" && !Array.isArray(spec)) {
    if (spec.__obj__ !== undefined) return buildObj(spec.__obj__);
    if (spec.__map__ !== undefined) return mapObj(spec.__map__, spec.cls);
    if (spec.__sockaddr__ !== undefined) return ptrOf(sockaddrBytes(spec.__sockaddr__));
  }
  return spec;
}
for (const c of JSON.parse(callsJson)) {
  btFrames = c.bt || [];
  const args = (c.args || []).map(value);
  const ret = c.ret === undefined ? null : value(c.ret);
  const self = c.self === undefined ? null : buildObj(c.self);
  globalThis.__RET__ = ret;
  if (c.hook.indexOf("libc:") === 0) {
    const listener = natives[c.hook.slice(5)];
    if (!listener) { process.stdout.write(JSON.stringify({ missing: c.hook, known: Object.keys(natives) })); process.exit(3); }
    const native = function (v) { return { isNull: function () { return v === null; }, toInt32: function () { return Number(v); }, toString: function () { return String(v); },
      readUtf8String: function () { return String(v); }, readCString: function () { return String(v); } }; };
    const state = { threadId: 7, context: {}, returnAddress: c.from || "/system/lib64/libc.so" }, nargs = (c.args || []).map(native);
    if (listener.onEnter) listener.onEnter.call(state, nargs);
    if (listener.onLeave) listener.onLeave.call(state, native(c.null_ret ? null : ret === null ? 0 : ret));
    continue;
  }
  if (c.hook.indexOf("impl:") === 0) {
    const fn = impls[c.hook.slice(5)];
    if (!fn) { process.stdout.write(JSON.stringify({ missing: c.hook, known: Object.keys(impls) })); process.exit(3); }
    for (let i = 0; i < (c.repeat || 1); i++) fn.apply(self, args);
    continue;
  }
  const fn = hooks[c.hook];
  if (!fn) { process.stdout.write(JSON.stringify({ missing: c.hook, known: Object.keys(hooks) })); process.exit(3); }
  for (let i = 0; i < (c.repeat || 1); i++) fn(args, ret, self);
}
process.stdout.write(JSON.stringify(sent));
"""
node_only = pytest.mark.skipif(NODE is None, reason="node 없음 → 스크립트 실행 검사 생략")
SECRETS = ("Zx9TfQ2pL7mN4vB8kQ", "hunter2-Passw0rd!", "8f14e45fceea167a5a36dedd4bea2543", "482913", "A1B2C3D4E5F6", "Zx9TfQ2pL7mN4vB8")
EDITOR = "android.app.SharedPreferencesImpl$EditorImpl"


def run_with_stubs(tmp_path: Path, name: str, calls: list[dict], *, params: dict | None = None, modules: list[dict] | None = None,
                   stage: str = "late", mask: str = "full", ui: list[dict] | None = None, missing: list[str] | None = None,
                   package: str = "com.example.demoapp") -> list[dict]:
    """mask: 호스트가 넘기는 표시 방식 (traffic.mask_mode). ui: UI 스레드 작업을 실행하고 Java.choose 가 이 인스턴스들을 돌려준다."""
    import os
    values, _dups, _unknown = parse_header(source_of(name))
    merged = json.loads(values.get("params", "{}"))
    merged.update(params or {})
    init = {"params": merged, "script": name, "session": "hk-test", "stage": stage, "platform": "android",
            "package": package, "apiLevel": 34, "osVersion": "14", "frida": "17.26.2", "maxEvents": 5000, "mask": mask}
    harness = tmp_path / "harness.js"
    source = NODE_HARNESS
    if ui is not None:
        load, last = '(0, eval)(fs.readFileSync(scriptPath, "utf8"));\n', "process.stdout.write(JSON.stringify(sent));"
        choose = "Java.choose = function (name, cb) { %s.forEach(function (o) { cb.onMatch(buildObj(o)); }); cb.onComplete(); };\n" % json.dumps(ui)
        source = source.replace(load, RUNNABLE_STUBS + choose + load).replace(last, "queue.forEach(function (q) { q[1].run(); }); " + last)
    harness.write_text(source, encoding="utf-8")
    env = dict(os.environ)
    env["XRAYGUN_STUB_MODULES"] = json.dumps(modules or [])
    env["XRAYGUN_STUB_MISSING"] = json.dumps(missing or [])
    proc = subprocess.run([NODE, str(harness), str(BUILTIN / "_prelude.js"), str(BUILTIN / f"{name}.js"), json.dumps(init), json.dumps(calls)],
                          capture_output=True, encoding="utf-8", timeout=60, env=env)      # node 출력은 시스템 코드 페이지와 무관하게 UTF-8
    assert proc.returncode == 0, (proc.returncode, proc.stdout[:500], proc.stderr[:500])
    return [m for m in json.loads(proc.stdout) if isinstance(m, dict)]


RUNNABLE_STUBS = r"""
let queue = [], handlers = 0;
globalThis.setTimeout = function (fn) { fn(); return 1; };
globalThis.setInterval = function (fn) { fn(); fn(); return 1; };
const plainUse = Java.use;
function newHandler() {
  const id = handlers++;                                       // 기기처럼 Handler 마다 자기가 넣은 항목만 뺀다
  return { post: function (r) { queue.push([id, r]); return true; },
    removeCallbacksAndMessages: function (token) { if (token === null) queue = queue.filter(function (q) { return q[0] !== id; }); } };
}
Java.use = function (name) {
  if (name === "android.os.Looper") return { getMainLooper: function () { return {}; } };
  return name === "android.os.Handler" ? { $new: { overload: function () { return { call: newHandler }; } } } : plainUse(name);
};
Java.registerClass = function (spec) { return { $new: function () { return { run: spec.methods.run }; } }; };
Java.retain = function (o) { return o; };
Java.choose = function (name, cb) { cb.onMatch({}); cb.onComplete(); };
"""


@pytest.mark.skipif(NODE is None, reason="node 미설치 → 해제 준비 검사 생략")
@pytest.mark.parametrize("name,hook", [("accessibility_android", "android.app.Instrumentation.callActivityOnResume"), ("webview_settings_android", None)])
def test_queued_ui_work_is_removed_before_the_script_is_unloaded(tmp_path, name, hook):
    """실기기 회귀: UI 스레드 대기열에 남은 Runnable 이 스크립트가 내려간 뒤 실행되면 해제된 코드로 들어가 앱이 종료됐다 → 해제 요청 때 대기열에서 뺀다."""
    harness = tmp_path / "harness.js"
    load = '(0, eval)(fs.readFileSync(scriptPath, "utf8"));\n'
    last = "process.stdout.write(JSON.stringify(sent));"
    assert NODE_HARNESS.count(load) == 1 and NODE_HARNESS.count(last) == 1
    harness.write_text(NODE_HARNESS.replace(load, RUNNABLE_STUBS + load).replace(
        last, "const queued = queue.length; xr._release.forEach(function (fn) { fn(); }); process.stdout.write(JSON.stringify([queued, queue.length]));"),
        encoding="utf-8")
    values, _dups, _unknown = parse_header(source_of(name))
    init = {"params": json.loads(values.get("params", "{}")), "script": name, "session": "hk-test", "stage": "late", "platform": "android", "package": "com.example.demoapp",
            "apiLevel": 34, "osVersion": "14", "frida": "17.26.2", "maxEvents": 5000}
    calls = [{"hook": hook, "args": [{"__obj__": {}}], "repeat": 3}] if hook else []
    proc = subprocess.run([NODE, str(harness), str(BUILTIN / "_prelude.js"), str(BUILTIN / f"{name}.js"), json.dumps(init), json.dumps(calls)],
                          capture_output=True, encoding="utf-8", timeout=60)
    assert proc.returncode == 0, (proc.stdout[:500], proc.stderr[:800])
    queued, left = json.loads(proc.stdout)
    assert queued == (3 if hook else 2) and left == 0


def test_ui_thread_runnables_always_have_a_release_cleanup():
    for path in sorted(BUILTIN.glob("*_android.js")):
        source = path.read_text(encoding="utf-8")
        if "Java.registerClass(" in source:
            assert "xr.onRelease(" in source and "removeCallbacksAndMessages(null)" in source, path.name


def evidence_of(sent: list[dict], api_prefix: str = "") -> list[tuple[str, list, list[str]]]:
    return [(m.get("api"), m.get("args"), m.get("tags")) for m in sent if m.get("kind") == "evidence" and str(m.get("api", "")).startswith(api_prefix)]


@pytest.mark.skipif(NODE is None, reason="node 없음 → 스크립트 실행 검사 생략")
def test_storage_writes_android_never_sends_sensitive_preference_values(tmp_path):
    calls = [{"hook": f"{EDITOR}.putString", "args": ["auth_token", "Zx9TfQ2pL7mN4vB8kQ"]},
             {"hook": f"{EDITOR}.putString", "args": ["user_pw", "hunter2-Passw0rd!"]},
             {"hook": f"{EDITOR}.putInt", "args": ["pin", 482913]},
             {"hook": f"{EDITOR}.putString", "args": ["user_id", "demo_user"]},
             {"hook": f"{EDITOR}.putString", "args": ["pin_code", "1234"]}]
    sent = run_with_stubs(tmp_path, "storage_writes_android", calls)
    evidence = [(m["args"], m["tags"]) for m in sent if m.get("kind") == "evidence" and str(m.get("api", "")).startswith(EDITOR)]
    assert evidence == [(["auth_token", "<masked:18>"], ["prefs-write", "plaintext", "plaintext-sensitive"]),
                        (["user_pw", "<masked:17>"], ["prefs-write", "plaintext", "plaintext-sensitive"]),
                        (["pin", "<masked:6>"], ["prefs-write", "plaintext-sensitive"]),
                        (["user_id", "demo_user"], ["prefs-write", "plaintext"]),
                        (["pin_code", "<masked:4>"], ["prefs-write", "plaintext", "plaintext-sensitive"])]
    blob = json.dumps(sent, ensure_ascii=False)
    assert not any(secret in blob for secret in SECRETS)


@pytest.mark.skipif(NODE is None, reason="node 없음 → 스크립트 실행 검사 생략")
def test_storage_writes_android_rate_limits_preference_floods(tmp_path):
    rate = json.loads(parse_header(source_of("storage_writes_android"))[0]["params"])["prefs_rate"]
    calls = [{"hook": f"{EDITOR}.putString", "args": ["counter", "value"], "repeat": rate * 4}]
    sent = run_with_stubs(tmp_path, "storage_writes_android", calls)
    writes = [m for m in sent if m.get("kind") == "evidence" and m.get("api") == f"{EDITOR}.putString"]
    assert rate <= len(writes) <= rate + 1                       # 같은 순간의 폭주는 초당 상한(prefs_rate)까지만 송신


@pytest.mark.skipif(NODE is None, reason="node 없음 → 스크립트 실행 검사 생략")
def test_logging_android_hides_secret_key_values_in_messages(tmp_path):
    message = ("login session=8f14e45fceea167a5a36dedd4bea2543 otp=482913 pin: 1234 cookie: JSESSIONID=A1B2C3D4E5F6 auth=Zx9TfQ2pL7mN4vB8 "
               "user_pw=hunter2-Passw0rd! password=<masked:9>")
    calls = [{"hook": "android.util.Log.d", "args": ["Auth", message]},
             {"hook": "android.util.Log.i", "args": ["Net", "pins=3 authenticators=15 mapping=ok"]}]
    sent = [m for m in run_with_stubs(tmp_path, "logging_android", calls) if m.get("kind") == "evidence"]
    assert sent[0]["args"] == ["Auth", "login session=<masked:32> otp=<masked:6> pin: <masked:4> cookie: <masked:23> auth=<masked:16> "
                                       "user_pw=<masked:17> password=<masked:9>"]
    assert "sensitive" in sent[0]["tags"] and sent[1]["args"] == ["Net", "pins=3 authenticators=15 mapping=ok"] and "sensitive" not in sent[1]["tags"]
    assert not any(secret in json.dumps(sent, ensure_ascii=False) for secret in SECRETS)


APP_BT = ["at com.example.demoapp.util.DeviceInfo.read(DeviceInfo.java:20)"]
TOKEN, JWT_DEMO = "Zx9TfQ2pL7mN4vB8kQ", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl"
UI_PIN = {"__cls__": "android.widget.TextView", "getClass": {"getName": "android.widget.EditText"}, "getId": 7, "getResources": {"getResourceEntryName": "code_input"},
          "getHint": {"__obj__": {"toString": "예: 010-1234-5678"}}, "getInputType": 0x81}
UI_WEBVIEW = {"getSettings": {"__obj__": {"hashCode": 9, "getClass": {"getName": "com.android.webview.chromium.ContentSettingsAdapter"}, "getJavaScriptEnabled": True,
                                          "getAllowFileAccess": False, "getAllowFileAccessFromFileURLs": False, "getAllowUniversalAccessFromFileURLs": False,
                                          "getAllowContentAccess": True, "getMixedContentMode": 1, "getDomStorageEnabled": True, "getDatabaseEnabled": False}}, "getUrl": f"https://www.demo.test/pay?session={TOKEN}"}


def intent(uri: str | None = None, **extras) -> dict:
    out: dict = {"getAction": "android.intent.action.VIEW", "getComponent": None, "getPackage": None, "getClipData": None, "getData": None, "getExtras": None}
    if uri:
        out["getData"] = {"__obj__": {"toString": uri}}
    if extras:
        out["getExtras"] = {"__map__": extras}
    return {"__obj__": out}


# mask_mode off 시나리오: raw 는 off 에서 보이고 full 에서는 보이지 않아야 하는 시험 값 (모두 지어낸 값)
OFF_MODE: dict[str, dict] = {
    "accessibility_android": dict(ui=[], raw=["010-1234-5678"], calls=[
        {"hook": "android.app.Instrumentation.callActivityOnResume",
         "args": [{"__obj__": {"getClass": {"getName": "com.example.demoapp.PayActivity"}, "getWindow": {"getDecorView": {"__obj__": UI_PIN}}}}]}]),
    "clipboard_android": dict(raw=[JWT_DEMO], calls=[{"hook": "android.content.ClipboardManager.setText", "args": [JWT_DEMO]}]),
    "notifications_android": dict(raw=["010-1234-5678"], calls=[
        {"hook": "android.app.NotificationManager.notify", "args": [5, {"__obj__": {"extras": {"value": {"__map__": {
            "android.title": "인증번호 482913", "android.text": "받는 번호 010-1234-5678"}}}, "visibility": 1, "getChannelId": "otp"}}]}]),
    "logging_android": dict(raw=[TOKEN, "hunter2-Passw0rd!", "alice@demo.test"], params={"pii_markers": ["alice@demo.test"]}, calls=[
        {"hook": "android.util.Log.d", "args": ["Auth", f"session={TOKEN} user_pw=hunter2-Passw0rd!"]},
        {"hook": "android.util.Log.i", "args": ["User", "login alice@demo.test ok"]}, {"hook": "android.util.Log.i", "args": ["Net", "auth=success"]}]),
    "identifiers_android": dict(raw=["a1b2c3d4e5f60718", "02:1a:2b:3c:4d:5e", "38400000-8cf0-11bd-b23e-10b96e40000d", "0a0b0c0d", "350000000000006"], calls=[
        {"hook": "android.provider.Settings$Secure.getString", "args": [None, "android_id"], "ret": "a1b2c3d4e5f60718", "bt": APP_BT},
        {"hook": "java.net.NetworkInterface.getHardwareAddress", "ret": [2, 26, 43, 60, 77, 94], "self": {"getName": "wlan0"}, "bt": APP_BT},
        {"hook": "com.google.android.gms.ads.identifier.AdvertisingIdClient$Info.getId", "ret": "38400000-8cf0-11bd-b23e-10b96e40000d", "self": {"hashCode": 4}},
        {"hook": "android.media.MediaDrm.getPropertyByteArray", "args": ["deviceUniqueId"], "ret": [10, 11, 12, 13]},
        {"hook": "impl:android.telephony.TelephonyManager.getImei", "ret": "350000000000006"}]),
    "deeplink_android": dict(raw=["token=reset-4f9a&next=home", "https://evil.demo.test/?u=reset-4f9a"], calls=[
        {"hook": "android.app.Instrumentation.callActivityOnNewIntent", "args": [{"__obj__": {"getClass": {"getName": "com.example.demoapp.LinkActivity"}}},
                                                                                 intent("demoapp://reset/start?token=reset-4f9a&next=home")]},
        {"hook": "android.webkit.WebView.loadUrl", "args": ["https://evil.demo.test/?u=reset-4f9a"]}]),
    "webview_urlloading_android": dict(raw=["code=77aa88bb"], calls=[
        {"hook": "android.webkit.WebView.setWebViewClient", "args": [{"__obj__": {"getClass": {"__obj__": {"getName": "com.example.demoapp.PayWebViewClient", "getSuperclass": None}}}}]},
        {"hook": "impl:com.example.demoapp.PayWebViewClient.shouldOverrideUrlLoading", "args": [None, "https://www.demo.test/cb?code=77aa88bb"], "ret": False}]),
    "network_apis_android": dict(raw=[f"Basic {TOKEN}"], calls=[{"hook": "java.net.URLConnection.setRequestProperty", "args": ["Authorization", f"Basic {TOKEN}"]},
                                                                {"hook": "java.net.URL.$init", "args": ["http://api.demo.test/login?id=demo"]}]),
    "implicit_intents_android": dict(raw=["user_token=" + TOKEN, "ref=abc-1"], calls=[
        {"hook": "android.app.ContextImpl.sendBroadcast", "args": [intent("https://www.demo.test/open?ref=abc-1", user_token=TOKEN, page=3)]}]),
    "intent_results_android": dict(raw=["result_code=" + TOKEN, "sig=abc-1"], calls=[
        {"hook": "android.app.Activity.dispatchActivityResult", "args": ["who", 7, -1, intent("content://docs.demo.test/doc?sig=abc-1", result_code=TOKEN)]},
        {"hook": "android.content.ContentResolver.openInputStream", "args": [{"__obj__": {"toString": "content://docs.demo.test/doc?sig=abc-1"}}]}]),
    "crypto_params_android": dict(raw=["raw=00112233445566778899aabbccddeeff", "iv=0102030405060708090a0b0c"], calls=[
        {"hook": "javax.crypto.Cipher.init", "args": [1, {"__obj__": {"getAlgorithm": "AES", "getEncoded": [0, 17, 34, 51, 68, 85, 102, 119, 136, 153, 170, 187, 204, 221, 238, 255]}},
                                                      {"__obj__": {"getIV": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]}}], "self": {"getAlgorithm": "AES/GCM/NoPadding"}, "repeat": 2},
        {"hook": "javax.crypto.spec.SecretKeySpec.$init", "args": [[0, 17, 34, 51, 68, 85, 102, 119, 136, 153, 170, 187, 204, 221, 238, 255], "AES"]}]),
    "emulator_detection_android": dict(raw=["EMU-SERIAL-7788"], calls=[{"hook": "impl:android.os.Build.getSerial", "ret": "EMU-SERIAL-7788", "bt": APP_BT}]),
    "external_storage_android": dict(raw=[JWT_DEMO], calls=[
        {"hook": "impl:java.io.FileOutputStream.$init", "args": ["/sdcard/Download/note.bin"], "self": {"hashCode": 3}},
        {"hook": "java.io.FileOutputStream.write", "args": [list(f"v {JWT_DEMO}".encode())], "self": {"hashCode": 3}},
        {"hook": "impl:android.content.ContentResolver.insert", "args": ["content://media/external/images", {"__map__": {"_display_name": "010-1234-5678.png"}}], "ret": None}]),
    "sdk_data_android": dict(raw=["alice@demo.test", "bob@demo.test", "010-1234-5678"], params={"pii_markers": ["alice@demo.test"]}, calls=[
        {"hook": "com.google.firebase.analytics.FirebaseAnalytics.setUserId", "args": ["alice@demo.test"]},
        {"hook": "com.google.firebase.analytics.FirebaseAnalytics.logEvent", "args": ["purchase", {"__map__": {"email": "bob@demo.test", "item": "book"}}]},
        {"hook": "com.google.firebase.analytics.FirebaseAnalytics.logEvent", "args": ["call", {"__obj__": {"toString": "to 010-1234-5678"}}]}]),
    "storage_writes_android": dict(raw=[TOKEN, "482913", "'demo-pass-1'", "body=memo-77", "secret-note-1"], calls=[
        {"hook": f"{EDITOR}.putString", "args": ["auth_token", TOKEN]}, {"hook": f"{EDITOR}.putInt", "args": ["pin", 482913]}, {"hook": f"{EDITOR}.putString", "args": ["theme", "dark"]},
        {"hook": "androidx.security.crypto.EncryptedSharedPreferences$Editor.putString", "args": ["note", "secret-note-1"]},
        {"hook": "android.database.sqlite.SQLiteDatabase.execSQL", "args": ["INSERT INTO users VALUES (1, 'demo-pass-1')"]},
        {"hook": "android.database.sqlite.SQLiteDatabase.insert", "args": ["notes", None, {"__map__": {"user_token": TOKEN, "body": "memo-77"}}]}]),
    "webview_settings_android": dict(ui=[UI_WEBVIEW], raw=["pay?session=" + TOKEN, "help?ticket=abc-1"], calls=[
        {"hook": "android.webkit.WebView.loadUrl", "args": ["https://www.demo.test/help?ticket=abc-1"],
         "self": {"getSettings": {"__obj__": {"hashCode": 9, "getClass": {"getName": "com.android.webview.chromium.ContentSettingsAdapter"}}}}}]),
    "hook_detection_probe_android": dict(raw=["706179", "wallet_key"], calls=[
        {"hook": "javax.crypto.Cipher.doFinal", "args": [[1, 2]], "ret": [112, 97, 121]}, {"hook": "java.security.KeyStore.getKey", "args": ["wallet_key", None], "ret": {"__obj__": {"toString": "key"}}}]),
}


@node_only
@pytest.mark.parametrize("name", sorted(OFF_MODE))
def test_mask_mode_off_shows_the_original_values_with_the_same_judgement(tmp_path, name):
    """mask_mode off: 값은 원문 그대로 표시, 이벤트 수·API·태그·항목·테스트 ID 는 full 과 같다 (판단 근거는 표시 방식과 무관)."""
    spec = OFF_MODE[name]
    full, off = (run_with_stubs(tmp_path, name, spec["calls"], params=spec.get("params"), ui=spec.get("ui"), mask=mode) for mode in ("full", "off"))

    def judged(sent: list[dict]) -> list[tuple]:
        return [(m.get("kind"), m.get("api"), m.get("tags"), m.get("items"), m.get("test"), m.get("status")) for m in sent]

    assert judged(off) == judged(full) and any(m.get("kind") == "evidence" for m in off), name
    assert not [m for m in off + full if m.get("kind") == "log" and m.get("level") == "warn"], name
    shown, hidden = (json.dumps([m for m in sent if m.get("kind") in ("evidence", "file")], ensure_ascii=False) for sent in (off, full))
    for value in spec["raw"]:
        assert value in shown, (name, value, shown[:1500])
        assert value not in hidden, (name, value)
    assert "<masked:" not in shown and "<marker:" not in shown, name


LONG_VALUES = {f"field_number_{i}": f"value-{i}-" + "x" * 40 for i in range(9)} | {"auth_token": TOKEN}
LONG_LISTS: dict[str, list[dict]] = {
    "implicit_intents_android": [{"hook": "android.app.ContextImpl.sendBroadcast", "args": [intent(**LONG_VALUES)]}],
    "intent_results_android": [{"hook": "android.app.Activity.dispatchActivityResult", "args": ["w", 1, -1, intent(**LONG_VALUES)]}],
    "storage_writes_android": [{"hook": "android.database.sqlite.SQLiteDatabase.insert", "args": ["users", None, {"__map__": LONG_VALUES}]}],
    "deeplink_android": [{"hook": "android.app.Instrumentation.callActivityOnNewIntent", "args": [
        {"__obj__": {"getClass": {"getName": "com.example.demoapp.LinkActivity"}}}, intent("demoapp://reset?" + "&".join(f"{k}={v}" for k, v in LONG_VALUES.items()))]}],
}


@node_only
@pytest.mark.parametrize("name", sorted(LONG_LISTS))
def test_mask_mode_off_keeps_every_name_and_value_of_a_long_list(tmp_path, name):
    """이름=값 목록이 인자 1개의 256자 절단을 넘으면 뒤 항목의 이름(민감 태그의 근거 포함)과 값이 함께 사라지던 결함: off 는 여러 인자로 나눈다."""
    full, off = ([m for m in run_with_stubs(tmp_path, name, LONG_LISTS[name], mask=mode) if m.get("kind") == "evidence"] for mode in ("full", "off"))
    assert len(off) == len(full) == 1 and [m["tags"] for m in off] == [m["tags"] for m in full], name
    shown, args = "\n".join(off[0]["args"]), off[0]["args"]
    assert all(f"{k}={v}" in shown for k, v in LONG_VALUES.items()), (name, args)
    assert len(args) <= 32 and max(len(a) for a in args) <= 256, (name, args)
    listed = "\n".join(full[0]["args"])
    assert all(k in listed for k in list(LONG_VALUES)[:5]) and TOKEN not in listed and "x" * 40 not in listed, (name, full[0]["args"])


@node_only
def test_storage_writes_android_falls_back_to_the_text_of_unreadable_content_values(tmp_path):
    """값 조회가 실패하는 ContentValues 변형에서도 이벤트는 남는다 (off 표시용 순회 실패 → toString)."""
    values = {"__obj__": {"keySet": {"__obj__": {"toString": "[user_token]"}}, "toString": f"user_token={TOKEN}"}}
    calls = [{"hook": "android.database.sqlite.SQLiteDatabase.insert", "args": ["users", None, values]}]
    full, off = ([m for m in run_with_stubs(tmp_path, "storage_writes_android", calls, mask=mode) if m.get("kind") == "evidence"] for mode in ("full", "off"))
    assert [m["args"] for m in full] == [["users", "[user_token]"]] and [m["args"] for m in off] == [["users", f"user_token={TOKEN}"]]
    assert [m["tags"] for m in off] == [m["tags"] for m in full] == [["sqlite-write", "plaintext"]]


@node_only
@pytest.mark.parametrize("method, args", [
    ("insert", ["users", None, "V"]), ("insertOrThrow", ["users", None, "V"]), ("replace", ["users", None, "V"]),
    ("insertWithOnConflict", ["users", None, "V", 5]), ("update", ["users", "V", "id=?", ["1"]]), ("update", ["users", "V", None, None]),
])
@pytest.mark.parametrize("mask", ["off", "full"])
def test_storage_writes_android_reads_the_content_values_of_every_sqlite_method(tmp_path, method, args, mask):
    """마지막 인자를 ContentValues 로 보아 update(조건 인자)·insertWithOnConflict(충돌 정책)의 열과 평문 저장 태그를 놓치던 결함."""
    call = [{"__map__": {"user_token": TOKEN, "body": "memo-77"}} if a == "V" else a for a in args]
    sent = run_with_stubs(tmp_path, "storage_writes_android", [{"hook": f"android.database.sqlite.SQLiteDatabase.{method}", "args": call}], mask=mask)
    [event] = [m for m in sent if m.get("kind") == "evidence"]
    assert event["api"].endswith("." + method) and event["tags"] == ["sqlite-write", "plaintext"]
    shown = " ".join(event["args"])
    assert "user_token" in shown and "body" in shown and (TOKEN in shown) == (mask == "off")


@node_only
@pytest.mark.parametrize("count", [8, 14])
def test_webview_snapshot_files_over_the_extra_limit_are_sent_as_binary_data(tmp_path, count):
    """호스트는 extra 가 4 KiB 를 넘는 메시지를 버린다: 원문 URL 로 길어진 스냅샷도 두 모드에서 똑같이 저장 가능한 형태로 보낸다."""
    views = []
    for i in range(count):
        settings = {"__obj__": {**UI_WEBVIEW["getSettings"]["__obj__"], "hashCode": 900000000 + i}}
        views.append({**UI_WEBVIEW, "getSettings": settings, "getUrl": f"https://www.demo.test/p{i}?session=" + TOKEN * 4})
    full, off = ([m for m in run_with_stubs(tmp_path, "webview_settings_android", [], ui=views, mask=mode) if m.get("kind") == "file"] for mode in ("full", "off"))
    assert len(full) == len(off) == 1
    for sent in (full[0], off[0]):
        assert len(json.dumps(sent["extra"], ensure_ascii=False)) <= 4096 and bool(sent.get("data")) != bool(sent["extra"].get("text"))
        assert len(json.loads(sent.get("data") or sent["extra"]["text"])) == count
    assert "data" in off[0] and all(v["getUrl"] in off[0]["data"] for v in views)
    assert TOKEN not in json.dumps(full[0])


@node_only
def test_accessibility_view_hierarchy_count_does_not_depend_on_the_mask_mode(tmp_path):
    """힌트의 개인정보 값만 바뀐 재개는 full 과 같이 같은 계층으로 본다 (변화 판단에 표시 문자열을 쓰지 않음)."""
    def resume(phone: str) -> dict:
        root = {**UI_PIN, "getHint": {"__obj__": {"toString": f"예: {phone}"}}}
        return {"hook": "android.app.Instrumentation.callActivityOnResume", "args": [
            {"__obj__": {"getClass": {"getName": "com.example.demoapp.PayActivity"}, "getWindow": {"getDecorView": {"__obj__": root}}}}]}

    calls = [resume("010-1234-5678"), resume("010-8765-4321")]
    full, off = ([m for m in run_with_stubs(tmp_path, "accessibility_android", calls, ui=[], mask=mode)] for mode in ("full", "off"))
    assert [(m["kind"], m.get("api"), m.get("tags")) for m in off] == [(m["kind"], m.get("api"), m.get("tags")) for m in full]
    assert len([m for m in off if m["kind"] == "file"]) == 1 and "010-1234-5678" in json.dumps(off) and "010-1234-5678" not in json.dumps(full)


def test_builtin_scripts_judge_with_the_mode_independent_detector():
    """xr.maskLike 는 off 에서 원문을 돌려주므로 결과 비교로 민감 여부를 판단하면 안 된다 → xr.looksSensitive 사용."""
    for path in sorted(BUILTIN.glob("*.js")):
        assert not re.search(r"xr\.maskLike\([^()]*\)\s*[!=]==?|[!=]==?\s*xr\.maskLike\(", path.read_text(encoding="utf-8")), path.name


def test_logging_scripts_share_the_same_in_script_secret_masking():
    def block(name: str) -> list[str]:
        lines = source_of(name).splitlines()
        start = next(i for i, line in enumerate(lines) if "const SECRET_PAIR_RX" in line)
        hide = next(i for i, line in enumerate(lines) if "function hideSecrets(" in line)
        return [lines[start].strip(), lines[start + 1].strip()] + [line.strip() for line in lines[hide:hide + 5]]
    assert block("logging_android") == block("logging_ios")
    assert "hideSecrets(xr.maskLike(" in source_of("logging_ios") and "hideSecrets(xr.maskLike(" in source_of("logging_android")


def test_hash_identifiers_use_the_sha256_prefix_form_the_collector_keeps():
    """키 식별자·프로브 반환 해시는 sha256 앞 12자 (호스트의 16진 16자 ANDROID_ID 규칙과 겹치지 않음)."""
    assert '"k:sha256:" + bytesToHash(enc).slice(0, 12)' in source_of("crypto_params_android")
    probe_android = source_of("hook_detection_probe_android")
    assert probe_android.count('.slice(0, 12)') == 2 and ".slice(0, 16)" not in probe_android
    probe_ios = (BUILTIN / "hook_detection_probe_ios.js").read_text(encoding="utf-8")
    assert ".slice(0, 12)" in probe_ios and ".slice(0, 16)" not in probe_ios
    assert '"tokenID=" + token' in (BUILTIN / "crypto_params_ios.js").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------- gap-hunt r1: 판정 의미 수정 (SEM-03/04/05/06/09/10/11/12/13) — node 스텁 실행 검사


@node_only
def test_storage_writes_keys_match_on_token_boundaries_and_values_must_look_secret(tmp_path):
    """SEM-03 FP: session_active·last_token_refresh·auth_failures·card_type·pin_enabled 는 상태 플래그라 plaintext-sensitive 가 아니다;
    auth_token/user_pw/pin(482913)/pin_code 는 그대로 민감. sessionId 의 16진수와 무엇에 쓰는지 적지 않은 user_auth 는 가리기만 한다."""
    calls = [{"hook": f"{EDITOR}.putBoolean", "args": ["session_active", True]}, {"hook": f"{EDITOR}.putLong", "args": ["last_token_refresh", 1700000000]},
             {"hook": f"{EDITOR}.putInt", "args": ["auth_failures", 2]}, {"hook": f"{EDITOR}.putString", "args": ["card_type", "VISA"]},
             {"hook": f"{EDITOR}.putBoolean", "args": ["pin_enabled", True]}, {"hook": f"{EDITOR}.putString", "args": ["token", "refreshed"]},
             {"hook": f"{EDITOR}.putString", "args": ["auth_token", "Zx9TfQ2pL7mN4vB8kQ"]}, {"hook": f"{EDITOR}.putString", "args": ["refreshToken", "Zx9TfQ2pL7mN4vB8kQ22"]},
             {"hook": f"{EDITOR}.putInt", "args": ["pin", 482913]}, {"hook": f"{EDITOR}.putString", "args": ["sessionId", "8f14e45fceea167a5a36dedd4bea2543"]},
             {"hook": f"{EDITOR}.putString", "args": ["session_token", "8f14e45fceea167a5a36dedd4bea2543"]},
             # RT-08: 마지막 토큰이 기간·주소·카드 메타데이터인 키와 auth 단독 키 (공급자 값) 는 비밀이 아니다; auth 의 JWT 값은 값 패턴으로 민감
             {"hook": f"{EDITOR}.putInt", "args": ["access_token_expires_in", 3600]}, {"hook": f"{EDITOR}.putLong", "args": ["token_ttl", 86400]},
             {"hook": f"{EDITOR}.putString", "args": ["card_last4", "4242"]}, {"hook": f"{EDITOR}.putString", "args": ["card_brand", "VISA"]},
             {"hook": f"{EDITOR}.putString", "args": ["auth", "google"]}, {"hook": f"{EDITOR}.putString", "args": ["token_endpoint", "https://auth.example.com/oauth2/token"]},
             {"hook": f"{EDITOR}.putInt", "args": ["session_count", 1234]}, {"hook": f"{EDITOR}.putInt", "args": ["pin_length", 6]},
             {"hook": f"{EDITOR}.putString", "args": ["Auth", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl"]},
             {"hook": f"{EDITOR}.putString", "args": ["user_auth", "Zx9TfQ2pL7mN4vB8kQ33"]}]
    rows = evidence_of(run_with_stubs(tmp_path, "storage_writes_android", calls), EDITOR)
    by_key = {args[0]: tags for _api, args, tags in rows}
    for key in ("session_active", "last_token_refresh", "auth_failures", "card_type", "pin_enabled", "token",
                "access_token_expires_in", "token_ttl", "card_last4", "card_brand", "auth", "token_endpoint", "session_count", "pin_length", "sessionId", "user_auth"):
        assert "plaintext-sensitive" not in by_key[key], (key, by_key[key])
    for key in ("auth_token", "refreshToken", "pin", "session_token", "Auth"):
        assert "plaintext-sensitive" in by_key[key], (key, by_key[key])
    assert by_key["card_last4"] == ["prefs-write", "plaintext"] and by_key["access_token_expires_in"] == ["prefs-write"]
    shown = {args[0]: args[1] for _api, args, _t in rows}
    assert shown["token_endpoint"] == "https://auth.example.com/oauth2/token" and shown["auth"] == "google" and shown["card_last4"] == "4242"
    assert shown["Auth"].startswith("<masked:") and shown["user_auth"] == "<masked:20>"
    assert not any("Zx9TfQ2pL7mN4vB8kQ" in a or "8f14e45f" in a or "eyJhbGci" in a for _api, args, _t in rows for a in args)


@node_only
def test_storage_writes_crypto_window_counts_only_encryption(tmp_path):
    """SEM-03 FN: Base64 와 DECRYPT_MODE init 은 선행 암호화가 아니다 (뒤따르는 민감 평문 저장은 그대로 fail 태그); ENCRYPT_MODE init 과 그
    Cipher 의 doFinal 은 선행 암호화로 센다."""
    base64_then_write = [{"hook": "android.util.Base64.encodeToString", "args": [[1, 2, 3, 4]]},
                         {"hook": f"{EDITOR}.putString", "args": ["auth_token", "Zx9TfQ2pL7mN4vB8kQ"]}]
    rows = evidence_of(run_with_stubs(tmp_path, "storage_writes_android", base64_then_write))
    assert [t for _a, _g, t in rows if _a.startswith("android.util.Base64")] == [["encoding-op"]]
    assert "plaintext-sensitive" in [t for a, _g, t in rows if a.startswith(EDITOR)][0]
    decrypt_then_write = [{"hook": "javax.crypto.Cipher.init", "args": [2, None], "self": {"getAlgorithm": "AES/GCM/NoPadding", "hashCode": 11}},
                          {"hook": "javax.crypto.Cipher.doFinal", "args": [[1, 2, 3]], "ret": [1, 2, 3, 4], "self": {"getAlgorithm": "AES/GCM/NoPadding", "hashCode": 11}},
                          {"hook": f"{EDITOR}.putString", "args": ["refresh_token", "Zx9TfQ2pL7mN4vB8kQ22"]}]
    rows = evidence_of(run_with_stubs(tmp_path, "storage_writes_android", decrypt_then_write), EDITOR)
    assert rows and "plaintext-sensitive" in rows[0][2]
    encrypt_then_write = [{"hook": "javax.crypto.Cipher.init", "args": [1, None], "self": {"getAlgorithm": "AES/GCM/NoPadding", "hashCode": 12}},
                          {"hook": "javax.crypto.Cipher.doFinal", "args": [[1, 2, 3]], "ret": [1, 2, 3, 4], "self": {"getAlgorithm": "AES/GCM/NoPadding", "hashCode": 12}},
                          {"hook": f"{EDITOR}.putString", "args": ["refresh_token", "Zx9TfQ2pL7mN4vB8kQ22"]}]
    rows = evidence_of(run_with_stubs(tmp_path, "storage_writes_android", encrypt_then_write), EDITOR)
    assert rows and "plaintext-sensitive" not in rows[0][2] and "plaintext" in rows[0][2]


@node_only
def test_crypto_params_does_not_call_rsa_ecb_an_ecb_mode_and_judges_keystore_ecb_on_symmetric_keys(tmp_path):
    """SEM-04: RSA/ECB/… 는 비대칭 변환 표기(ecb 태그 없음, asymmetric); AES/ECB 는 ecb. setBlockModes(ECB) 는 빌더에서는 keystore-param 만,
    대칭 KeyGenerator.init(스펙에 ECB) 와 KeyStore.setEntry(SecretKeyEntry) 에서 ecb 로 판정한다."""
    calls = [{"hook": "javax.crypto.Cipher.getInstance", "args": ["RSA/ECB/OAEPWithSHA-256AndMGF1Padding"]},
             {"hook": "javax.crypto.Cipher.getInstance", "args": ["RSA/ECB/PKCS1Padding"]},
             {"hook": "javax.crypto.Cipher.getInstance", "args": ["AES/ECB/PKCS5Padding"]},
             {"hook": "javax.crypto.Cipher.getInstance", "args": ["AES"]},
             {"hook": "android.security.keystore.KeyGenParameterSpec$Builder.setBlockModes", "args": [["ECB"]]},
             {"hook": "javax.crypto.KeyGenerator.init", "args": [{"__obj__": {"getBlockModes": ["ECB"]}}], "self": {"getAlgorithm": "AES"}},
             {"hook": "javax.crypto.KeyGenerator.init", "args": [{"__obj__": {"getBlockModes": ["GCM"]}}], "self": {"getAlgorithm": "AES"}},
             {"hook": "javax.crypto.KeyGenerator.init", "args": [256]},
             {"hook": "java.security.KeyStore.setEntry", "args": ["alias", {"__obj__": {"__cls__": "java.security.KeyStore$SecretKeyEntry"}}, {"__obj__": {"getBlockModes": ["ECB"]}}]}]
    rows = evidence_of(run_with_stubs(tmp_path, "crypto_params_android", [{**c, "bt": APP_BT} for c in calls]))
    by_arg = {tuple(args): tags for _api, args, tags in rows}
    assert by_arg[("RSA/ECB/OAEPWithSHA-256AndMGF1Padding",)] == ["cipher", "asymmetric"] and by_arg[("RSA/ECB/PKCS1Padding",)] == ["cipher", "asymmetric"]
    assert by_arg[("AES/ECB/PKCS5Padding",)] == ["cipher", "ecb"] and by_arg[("AES",)] == ["cipher", "ecb-default"]
    assert by_arg[("ECB",)] == ["keystore-param"]
    assert by_arg[("AES", "blockModes=ECB")] == ["keystore-param", "ecb"] and by_arg[("AES", "blockModes=GCM")] == ["keystore-param"]
    assert by_arg[("alias", "blockModes=ECB")] == ["keystore-param", "ecb"]
    assert not any(args == ["256"] for _a, args, _t in rows)


@node_only
def test_crypto_params_calls_a_weak_cipher_a_weakness_unless_a_library_asks_for_it(tmp_path):
    """Tink 은 AES-CMAC 에 AES/ECB/NoPadding 을 부른다 (EncryptedSharedPreferences). 라이브러리의 호출은 확인필요, 앱 코드와 이름을 모르는 호출자의 ECB·DES 는 취약."""
    tink = ["at javax.crypto.Cipher.getInstance(Cipher.java:560)", "at com.google.crypto.tink.subtle.PrfAesCmac.instance(PrfAesCmac.java:26)", *APP_BT]
    api = "javax.crypto.Cipher.getInstance"
    ecb_key = {"hook": "javax.crypto.KeyGenerator.init", "args": [{"__obj__": {"getBlockModes": ["ECB"]}}], "self": {"getAlgorithm": "AES"}}
    calls = [{"hook": api, "args": [t], "bt": bt} for t, bt in (("AES/ECB/NoPadding", tink), ("DES", tink), ("AES/ECB/NoPadding", []), ("AES/ECB/NoPadding", ["at a.b.c.a(Unknown Source:12)"]))] + [{**ecb_key, "bt": tink}]
    rows = [m for m in run_with_stubs(tmp_path, "crypto_params_android", calls) if m.get("kind") == "evidence"]
    assert [m["tags"] for m in rows] == [["cipher"]] * 4 + [["keystore-param", "cipher"]]
    assert all("확인" in m["args"][-1] for m in rows) and [len(m["backtrace"]) > 0 for m in rows] == [True, True, False, True, True]
    calls = [{"hook": api, "args": ["DES"], "bt": bt} for bt in ([], ["at a.b.c.a(Unknown Source:12)"])] + [{**ecb_key, "bt": ["at a.b.c.a(Unknown Source:12)"]}]
    assert [t for _a, _g, t in evidence_of(run_with_stubs(tmp_path, "crypto_params_android", calls))] == [["cipher", "ecb-default", "broken-alg"]] * 2 + [["keystore-param", "ecb"]]
    calls = [{"hook": api, "args": [t], "bt": APP_BT} for t in ("AES/ECB/PKCS5Padding", "AES", "DES/CBC/PKCS5Padding", "DESede/ECB/NoPadding")] + [{**ecb_key, "bt": APP_BT}]
    assert [t for _a, _g, t in evidence_of(run_with_stubs(tmp_path, "crypto_params_android", calls))] == [["cipher", "ecb"], ["cipher", "ecb-default"], ["cipher", "broken-alg"], ["cipher", "ecb", "broken-alg"],
                                                                                                         ["keystore-param", "ecb"]]
    # 패키지 이름이 com.android. 로 시작하는 앱의 코드도 앱 코드이다
    calls = [{"hook": api, "args": ["DES"], "bt": ["at com.android.insecurebankv2.CryptoClass.aes256decrypt(CryptoClass.java:20)"]}]
    assert [t for _a, _g, t in evidence_of(run_with_stubs(tmp_path, "crypto_params_android", calls, package="com.android.insecurebankv2"))] == [["cipher", "ecb-default", "broken-alg"]]


@node_only
def test_enforced_update_own_version_read_is_logged_not_evidence(tmp_path):
    """SEM-05: 앱 자체 versionName 조회(getPackageInfo)는 업데이트 확인 근거가 아니다 → 로그만, CODE-04 증적 없음."""
    calls = [{"hook": "android.app.ApplicationPackageManager.getPackageInfo", "args": ["com.example.demoapp", 0],
              "ret": {"__obj__": {"versionName": {"__props__": {"value": "3.2.0"}}, "getLongVersionCode": 32}}}]
    sent = run_with_stubs(tmp_path, "enforced_update_android", calls)
    assert evidence_of(sent) == []
    logs = [m["msg"] for m in sent if m.get("kind") == "log"]
    assert any(m.startswith("앱 자체 버전 조회: PackageManager.getPackageInfo(com.example.demoapp) → 3.2.0 (32)") for m in logs)
    assert "version-read" not in source_of("enforced_update_android") and "version-read" not in (BUILTIN / "enforced_update_ios.js").read_text(encoding="utf-8")


@node_only
def test_root_and_emulator_generic_calls_count_only_next_to_a_specific_indicator(tmp_path):
    """SEM-06: getRunningAppProcesses/getNetworkInterfaces/getSensorList 홀로는 증적이 아니다(로그만); 특정 지표 직후에는 *-generic 로 집계."""
    app_bt = ["at com.example.demoapp.util.NetUtils.getLocalIp(NetUtils.java:40)"]
    am = {"hook": "android.app.ActivityManager.getRunningAppProcesses", "args": [], "ret": {"__obj__": {"size": 12}}, "bt": app_bt}
    alone = run_with_stubs(tmp_path, "root_detection_android", [am])
    assert evidence_of(alone) == [] and any("미집계" in m.get("msg", "") for m in alone if m.get("kind") == "log")
    corroborated = run_with_stubs(tmp_path, "root_detection_android", [
        {"hook": "java.io.File.exists", "args": [], "ret": True, "self": {"getPath": "/system/xbin/su"}, "bt": app_bt}, am])
    tags = [t for _a, _g, t in evidence_of(corroborated)]
    assert tags == [["root-check", "root-check-file"], ["root-check", "root-check-generic"]]
    netif = {"hook": "java.net.NetworkInterface.getNetworkInterfaces", "args": [], "bt": app_bt}
    sensors = {"hook": "android.hardware.SensorManager.getSensorList", "args": [-1], "ret": {"__obj__": {"size": 40}}, "bt": app_bt}
    assert evidence_of(run_with_stubs(tmp_path, "emulator_detection_android", [netif, sensors])) == []
    corroborated = run_with_stubs(tmp_path, "emulator_detection_android", [
        {"hook": "android.os.SystemProperties.get", "args": ["ro.kernel.qemu"], "ret": "1", "bt": app_bt}, netif, sensors])
    tags = [t for _a, _g, t in evidence_of(corroborated)]
    assert tags == [["emu-check", "emu-check-prop"], ["emu-check", "emu-check-generic"], ["emu-check", "emu-check-generic"]]


@node_only
def test_logging_sensitive_tag_needs_a_secret_looking_value_and_emails_are_candidates(tmp_path):
    """SEM-10: auth=success·session=null·token: refreshed 는 민감 아님, session=16진수는 확인필요; 32자 토큰·JWT·Bearer 는 민감; 이메일은 pii-candidate, 입력 마커 이메일은 sensitive+marker."""
    calls = [{"hook": "android.util.Log.d", "args": ["Net", "auth=success"]}, {"hook": "android.util.Log.i", "args": ["App", "session=null"]},
             {"hook": "android.util.Log.d", "args": ["Cfg", "token: refreshed"]}, {"hook": "android.util.Log.e", "args": ["Mail", "contact support@example.com for help"]},
             {"hook": "android.util.Log.d", "args": ["Auth", "session_token=8f14e45fceea167a5a36dedd4bea2543"]},
             {"hook": "android.util.Log.d", "args": ["Auth", "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123"]},
             {"hook": "android.util.Log.d", "args": ["User", "login alice@demo.test ok"]}, {"hook": "android.util.Log.d", "args": ["App", "session=8f14e45fceea167a5a36dedd4bea2543"]}]
    rows = evidence_of(run_with_stubs(tmp_path, "logging_android", calls, params={"pii_markers": ["alice@demo.test"]}))
    tags = [t for _a, _g, t in rows]
    assert tags[0] == ["log"] and tags[1] == ["log"] and tags[2] == ["log"]
    assert tags[3] == ["log", "pii-candidate"] and "sensitive" in tags[4] and "sensitive" in tags[5]
    assert tags[6] == ["log", "sensitive", "marker"] and tags[7] == ["log"]
    blob = json.dumps(rows, ensure_ascii=False)
    assert "8f14e45fceea167a5a36dedd4bea2543" not in blob and "abcdefghijklmnopqrstuvwxyz0123" not in blob and "alice@demo.test" not in blob


@node_only
def test_text_fields_hints_match_tokens_and_card_or_toggle_fields_are_review_not_unmasked(tmp_path):
    """SEM-11: shipping_address 는 pin 이 아니다; card_number 는 card-field; VISIBLE_PASSWORD 와 표시 전환은 unmasked-toggle; pin_input 은 화면에 붙은 뒤 unmasked."""
    def view(idname, hint, hc):
        return {"getClass": {"getName": "android.widget.EditText"}, "getId": 123, "getResources": {"getResourceEntryName": idname}, "getHint": hint, "hashCode": hc,
                "getInputType": 1, "getTransformationMethod": None, "isAttachedToWindow": hc in (15, 16, 24)}
    calls = [{"hook": "impl:android.widget.TextView.setInputType", "args": [1], "self": view("shipping_address", "Shipping address", 11)},
             {"hook": "impl:android.widget.TextView.setInputType", "args": [2], "self": view("card_number", "Card number", 12)},
             {"hook": "impl:android.widget.TextView.setInputType", "args": [0x91], "self": view("wifi_key", "Wi-Fi key", 13)},
             {"hook": "impl:android.widget.TextView.setInputType", "args": [0x81], "self": view("password", "Password", 14)},
             {"hook": "android.widget.TextView.setTransformationMethod", "args": [None], "self": view("password", "Password", 14)},
             {"hook": "impl:android.widget.TextView.setInputType", "args": [1], "self": view("pin_input", "PIN", 15)},
             {"hook": "impl:android.widget.TextView.setInputType", "args": [1], "self": view("userPin", "", 16)},
             # RT-10 (card 단어 보정): postcard·keycard 는 카드 필드가 아니고 credit card·cardholder 는 카드 필드다
             {"hook": "impl:android.widget.TextView.setInputType", "args": [1], "self": view("postcard_message", "Postcard message", 17)},
             {"hook": "impl:android.widget.TextView.setInputType", "args": [1], "self": view("keycard_id", "Keycard", 18)},
             {"hook": "impl:android.widget.TextView.setInputType", "args": [2], "self": view("creditcard_no", "Credit card", 19)},
             {"hook": "impl:android.widget.TextView.setInputType", "args": [1], "self": view("cardholder", "Cardholder name", 20)},
             # 리뷰 수정 F-4: 카드 단어 전부(card/cvv/cvc/카드)가 기본 힌트 → 한국어 카드 번호·CVC 도 card-field, "카드 비밀번호" 는 비밀 단어가 이긴다
             {"hook": "impl:android.widget.TextView.setInputType", "args": [2], "self": view("card_no_ko", "카드 번호", 21)},
             {"hook": "impl:android.widget.TextView.setInputType", "args": [1], "self": view("card_input_ko", "신용카드번호 입력", 22)},
             {"hook": "impl:android.widget.TextView.setInputType", "args": [2], "self": view("cvc_code", "CVC", 23)},
             {"hook": "impl:android.widget.TextView.setInputType", "args": [2], "self": view("card_pw_ko", "카드 비밀번호", 24)}]
    rows = evidence_of(run_with_stubs(tmp_path, "text_fields_android", calls, ui=[]))
    by_id = {}
    for api, args, tags in rows:
        by_id.setdefault(args[1], []).append((api.rsplit(".", 1)[-1], tags))
    assert by_id["id=shipping_address"] == [("setInputType", ["input-type"])]
    assert by_id["id=card_number"] == [("setInputType", ["input-type", "card-field"])]
    assert by_id["id=wifi_key"] == [("setInputType", ["input-type", "unmasked-toggle"])]
    assert by_id["id=password"] == [("setInputType", ["input-type", "password"]), ("setTransformationMethod", ["input-type", "unmasked-toggle"])]
    judged = [("setInputType", ["input-type"]), ("onAttachedToWindow", ["input-type", "unmasked"])]
    assert by_id["id=pin_input"] == judged and by_id["id=userPin"] == judged
    assert "unmasked" not in [t for _api, _args, tags in rows for t in tags if _args[1] in ("id=shipping_address", "id=card_number", "id=wifi_key")]
    assert by_id["id=postcard_message"] == [("setInputType", ["input-type"])] and by_id["id=keycard_id"] == [("setInputType", ["input-type"])]
    assert by_id["id=creditcard_no"] == [("setInputType", ["input-type", "card-field"])] and by_id["id=cardholder"] == [("setInputType", ["input-type", "card-field"])]
    assert by_id["id=card_no_ko"] == by_id["id=card_input_ko"] == by_id["id=cvc_code"] == [("setInputType", ["input-type", "card-field"])], by_id
    assert by_id["id=card_pw_ko"] == judged, by_id["id=card_pw_ko"]


def test_storage_scripts_share_the_same_key_token_rules():
    """RT-09: iOS 저장 스크립트는 Android 와 같은 토큰 규칙(SECRET_TOKEN_RX·SECRET_TAIL_RX·NON_SECRET_LAST_RX)을 쓴다 (부분 문자열 KEY_RX 없음)."""
    def block(name: str) -> list[str]:
        return [line.strip() for line in source_of(name).splitlines()
                if line.strip().startswith(("const SECRET_TOKEN_RX", "const SECRET_TAIL_RX", "const NON_SECRET_LAST_RX"))]
    assert block("storage_writes_android") == block("storage_writes_ios") and len(block("storage_writes_ios")) == 3
    ios = source_of("storage_writes_ios")
    assert "KEY_RX" not in ios and "k.indexOf(h)" not in ios and "function keyTokens(" in ios and "function secretKey(" in ios


@node_only
def test_network_loopback_urls_are_not_cleartext_and_native_stacks_report_partial_observation(tmp_path):
    """SEM-12/SEM-09: localhost/127.* http 는 loopback(NETWORK-03 힌트), 10.0.2.2 는 cleartext; 비JVM 스택(libflutter) 감지 시 progress.partial 과
    libc connect 관측(plain-socket, 루프백·DNS 제외)."""
    calls = [{"hook": "java.net.URL.$init", "args": ["http://localhost:8080/health"]}, {"hook": "android.webkit.WebView.loadUrl", "args": ["http://127.0.0.1/index.html"]},
             {"hook": "java.net.URL.openConnection", "self": {"toString": "http://10.0.2.2:8000/api"}}, {"hook": "java.net.URL.openConnection", "self": {"toString": "http://api.demo.test/v1"}}]
    rows = evidence_of(run_with_stubs(tmp_path, "network_apis_android", calls))
    assert [t for _a, _g, t in rows] == [["url", "loopback"], ["url", "loopback"], ["url", "cleartext"], ["url", "cleartext"]]
    sent = run_with_stubs(tmp_path, "network_apis_android", [], modules=[{"name": "libc.so", "path": "/apex/com.android.runtime/lib64/bionic/libc.so"}])
    progress = [m for m in sent if m.get("kind") == "progress"][-1]
    assert progress.get("partial") is None and "native:connect" not in json.dumps(sent)
    sent = run_with_stubs(tmp_path, "network_apis_android", [
        {"hook": "native:connect", "args": [7, {"__sockaddr__": {"family": 2, "ip": "93.184.216.34", "port": 80}}, 16]},
        {"hook": "native:connect", "args": [7, {"__sockaddr__": {"family": 2, "ip": "93.184.216.34", "port": 443}}, 16]},
        {"hook": "native:connect", "args": [7, {"__sockaddr__": {"family": 2, "ip": "127.0.0.1", "port": 8080}}, 16]},
        {"hook": "native:connect", "args": [7, {"__sockaddr__": {"family": 2, "ip": "8.8.8.8", "port": 53}}, 16]},
        {"hook": "native:connect", "args": [7, {"__sockaddr__": {"family": 10, "ip": "2606:4700:4700:0:0:0:0:1111", "port": 8080}}, 28]}],
        modules=[{"name": "libflutter.so", "path": "/data/app/com.example.demoapp/lib/arm64/libflutter.so"}])
    progress = [m for m in sent if m.get("kind") == "progress"][-1]
    assert progress["partial"] is True and "libflutter.so" in progress["detail"] and "flow.cleartext" in progress["detail"]
    rows = evidence_of(sent, "libc.connect")
    assert [(args[0], args[1], tags) for _a, args, tags in rows] == [("93.184.216.34", "port=80", ["connect", "plain-socket"]),
                                                                    ("93.184.216.34", "port=443", ["connect"]),
                                                                    ("2606:4700:4700:0:0:0:0:1111", "port=8080", ["connect", "plain-socket"])]


@node_only
def test_webview_file_access_combo_needs_a_relaxed_origin_flag(tmp_path):
    """SEM-13: JS + setAllowFileAccess(true) 는 file:// 페이지를 열어도 file-access·file-load(검토)이고, setAllowFileAccessFromFileURLs/Universal(true) 에서 조합(fail).
    file 출처 격리가 있으면 로컬 페이지의 스크립트는 다른 파일을 읽지 못한다 (MASTG-TEST-0252)."""
    settings_ret = {"__obj__": {"getClass": {"getName": "com.android.webview.chromium.ContentSettingsAdapter", "getClassLoader": {}}, "hashCode": 9}}
    settings_self = {"getClass": {"getName": "com.android.webview.chromium.ContentSettingsAdapter", "getClassLoader": {}}, "hashCode": 9}
    base = [{"hook": "android.webkit.WebView.getSettings", "args": [], "ret": settings_ret},
            {"hook": "com.android.webview.chromium.ContentSettingsAdapter.setJavaScriptEnabled", "args": [True], "self": settings_self},
            {"hook": "com.android.webview.chromium.ContentSettingsAdapter.setAllowFileAccess", "args": [True], "self": settings_self}]
    rows = evidence_of(run_with_stubs(tmp_path, "webview_settings_android", base))
    assert [t for _a, _g, t in rows] == [["webview-setting", "js-on"], ["webview-setting", "file-access"]]
    webview_self = {"getSettings": {"hashCode": 9, "getClass": {"getName": "com.android.webview.chromium.ContentSettingsAdapter"}}}
    with_load = base + [{"hook": "android.webkit.WebView.loadUrl", "args": ["file:///android_asset/help/index.html"], "self": webview_self}]
    rows = evidence_of(run_with_stubs(tmp_path, "webview_settings_android", with_load))
    assert rows[-1][2] == ["file-load"]
    relaxed = base[:2] + [{"hook": "com.android.webview.chromium.ContentSettingsAdapter.setAllowUniversalAccessFromFileURLs", "args": [True], "self": settings_self}]
    rows = evidence_of(run_with_stubs(tmp_path, "webview_settings_android", relaxed))
    assert rows[-1][2] == ["webview-setting", "universal-access", "file-access-combo"]
    content = base[:2] + [{"hook": "com.android.webview.chromium.ContentSettingsAdapter.setAllowContentAccess", "args": [True], "self": settings_self}]
    rows = evidence_of(run_with_stubs(tmp_path, "webview_settings_android", content))
    assert rows[-1][2] == ["webview-setting", "content-access"]
    open_content = {"hook": "android.webkit.WebView.loadUrl", "args": ["content://com.example.demoapp.docs/help.html"], "self": webview_self}
    rows = evidence_of(run_with_stubs(tmp_path, "webview_settings_android", [*content, open_content]))
    assert rows[-1][2] == ["content-load"]
    rows = evidence_of(run_with_stubs(tmp_path, "webview_settings_android", [*relaxed, content[-1], open_content]))
    assert "content-access-combo" in rows[-1][2]


@node_only
def test_strictmode_calls_of_the_platform_and_the_system_webview_are_not_the_app(tmp_path):
    """실기기에서 확인: 프레임워크(LoadedApk·QueuedWork)와 시스템 WebView 는 모든 앱에서 StrictMode 정책을 바꾼다. 앱·앱에 포함된 코드의 호출만 센다."""
    at = "at android.os.StrictMode.setVmPolicy(Native Method)"
    platform = [["at android.app.LoadedApk.setVmPolicy(LoadedApk.java:854)", "at android.app.LoadedApk.canAccessDataDir(LoadedApk.java:1143)"],
                ["at android.app.QueuedWork.waitToFinish(QueuedWork.java:207)", "at android.app.ActivityThread.handleStopActivity(ActivityThread.java:6463)"],
                ["at org.chromium.content.browser.ChildProcessLauncherHelperImpl.a(chromium-SystemWebViewGoogle6432.aab-stable-815410703:549)"],
                ["at WV.rh2.b(chromium-SystemWebViewGoogle6432.aab-stable-815410703:14)", "at com.example.demoapp.HelpActivity.onCreate(HelpActivity.java:20)"],
                ["at com.google.android.gms.common.internal.GmsClientSupervisorImpl$GmsClientConnectionStatus.a(chromium-SystemWebViewGoogle6432.aab-stable-815410703:42)"]]
    app = [["at com.example.demoapp.App.onCreate(App.java:12)"],
           ["at android.os.StrictMode.enableDefaults(StrictMode.java:1300)", "at com.example.demoapp.App.onCreate(App.java:13)"],
           ["at java.lang.reflect.Method.invoke(Native Method)", "at com.example.demoapp.Tools.on(Tools.java:8)"], []]
    policy = {"toString": "[StrictMode.VmPolicy; mask=0]"}
    calls = [{"hook": "android.os.StrictMode.setVmPolicy", "args": [{"__obj__": policy}], "bt": [at, *frames]} for frames in platform]
    calls.append({"hook": "android.os.StrictMode$VmPolicy$Builder.penaltyLog", "args": [], "bt": [at, *platform[0]]})
    sent = run_with_stubs(tmp_path, "strictmode_android", calls)
    assert evidence_of(sent) == [] and sum("집계 제외" in str(m.get("msg")) for m in sent) == 1, sent
    calls = [{"hook": "android.os.StrictMode.setVmPolicy", "args": [{"__obj__": policy}], "bt": [at, *frames] if frames else []} for frames in app]
    rows = evidence_of(run_with_stubs(tmp_path, "strictmode_android", calls))
    assert [tags for _api, _args, tags in rows] == [["strictmode-policy"]] * len(app), rows


@node_only
def test_strictmode_caller_is_the_app_a_library_or_the_platform(tmp_path):
    """앱 패키지는 com.android. 로 시작해도 앱이고, java.* 는 대신 부를 뿐이다. Firebase 등은 운영 빌드에서도 정책을 바꾸므로 따로 표시한다."""
    at = "at android.os.StrictMode.setVmPolicy(Native Method)"
    load = ["at java.lang.Runtime.nativeLoad(Runtime.java:1131)", "at java.lang.System.loadLibrary(System.java:1661)", "at com.example.shop.App.<clinit>(App.java:8)"]
    cases = [("strictmode-policy", load),
             ("strictmode-policy", ["at java.lang.invoke.MethodHandle.invokeWithArguments(MethodHandle.java:637)", "at com.example.shop.App.onCreate(App.java:8)"]),
             ("strictmode-policy", ["at java.lang.Runtime.nativeLoad(Native Method)"]),
             ("strictmode-lib", ["at com.google.firebase.concurrent.CustomThreadFactory.lambda$newThread$0(CustomThreadFactory.java:49)"]),
             ("strictmode-lib", ["at androidx.core.graphics.TypefaceCompatUtil.copyToFile(TypefaceCompatUtil.java:166)"]),
             ("strictmode-lib", ["at com.google.android.gms.common.util.ProcessUtils.zza(ProcessUtils.java:3)"]),
             (None, ["at java.lang.reflect.Method.invoke(Native Method)", "at android.app.LoadedApk.setVmPolicy(LoadedApk.java:854)"])]
    calls = [{"hook": "android.os.StrictMode.setVmPolicy", "args": [{"__obj__": {"toString": "[p]"}}], "bt": [at, *frames]} for _tag, frames in cases]
    rows = evidence_of(run_with_stubs(tmp_path, "strictmode_android", calls))
    assert [tags for _api, _args, tags in rows] == [[tag] for tag, _frames in cases if tag], rows


@node_only
def test_strictmode_call_of_an_app_package_under_com_android_is_the_app(tmp_path):
    frames = ["at android.os.StrictMode.setVmPolicy(Native Method)", "at com.android.keepdemo.App.onCreate(App.java:5)"]
    calls = [{"hook": "android.os.StrictMode.setVmPolicy", "args": [{"__obj__": {"toString": "[p]"}}], "bt": frames}]
    assert evidence_of(run_with_stubs(tmp_path, "strictmode_android", calls)) == []                  # 다른 앱에서는 플랫폼 코드이다
    rows = evidence_of(run_with_stubs(tmp_path, "strictmode_android", calls, package="com.android.keepdemo"))
    assert [tags for _api, _args, tags in rows] == [["strictmode-policy"]], rows


def test_strictmode_and_webview_debug_report_partial_observation_in_attach_mode():
    """SEM-09: attach 모드(stage late)에서는 Application.onCreate 구간을 보지 못한다 → progress.partial 로 알려 부재 pass 를 막는다."""
    for name in ("strictmode_android", "webview_debug_android"):
        src = source_of(name)
        assert 'partial: true' in src and "spawn 모드로 재평가" in src, name


def test_header_tests_cite_tests_of_the_script_platform_and_not_placeholders_only():
    """SEM-16: 단일 플랫폼 스크립트가 다른 플랫폼 전용 MASTG 테스트를 인용하지 않고, 플레이스홀더만 인용하지 않는다."""
    tests = {t["id"]: t for t in json.loads(STANDARDS.read_text(encoding="utf-8"))}
    for name in NAMES + ["trust_eval_android", "root_detection_android", "storage_writes_android", "crypto_params_android", "logging_android",
                         "network_apis_android", "pinning_observe_android"]:
        values, _d, _u = parse_header(source_of(name))
        ids = split_list(values.get("tests", ""))
        if not ids:
            continue
        for tid in ids:
            assert tests[tid].get("platform") in ("android", "network", None), (name, tid, tests[tid].get("platform"))
        assert any(tests[tid].get("status") != "placeholder" for tid in ids), (name, ids)


def test_storage_writes_header_items_name_only_the_item_its_events_target():
    """SEM-01 나머지 (FIX-checklist-r1 잔여 4): storage_writes_android 의 모든 증적은 items 힌트 STORAGE-01 로 가므로 머리말 items 도 STORAGE-01
    뿐이다 (STORAGE-07 로그 항목은 logging_* 담당). 머리말 items 는 HOOKS.md 17절 카탈로그 표와 검증기의 머리말 연결 규칙이 읽는다."""
    source = source_of("storage_writes_android")
    values, _d, _u = parse_header(source)
    assert [i.strip() for i in values["items"].split(",")] == ["STORAGE-01"]
    hinted = set(re.findall(r'items:\s*\[\s*"([A-Z]+-\d{2})"\s*\]', source))
    assert hinted == {"STORAGE-01"} and "STORAGE-07" not in source.split("\n(function", 1)[-1]
