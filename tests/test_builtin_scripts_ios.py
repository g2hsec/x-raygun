"""iOS 내장 관측 스크립트(G2b-ios, 24개)와 데모 고정 파일 테스트 (DESIGN §4.5 머리말 문법, §4.7 프리루드 API, §5.6 태그 어휘, §5.7 고정 파일).

xraygun.hooks 는 임포트하지 않는다: §4.5 머리말 정규식, 메시지 상한, DemoFridaDriver 의 브레이스 검사와 같은 규칙을 이 파일이 자체 복사본으로 적용한다.
frida 가 설치되어 있으면 이 테스트가 띄운 sleep 자식 프로세스 세션(없으면 attach(0))의 compile_script 로 QuickJS 구문 검사를 하고, 리눅스에서는
스텁 ObjC 브리지(CModule 함수를 메서드 구현으로 쓰는 시험용 대역)로 각 스크립트를 실제 Frida 런타임에 적재해 작업 스레드에서 후킹 대상을 호출,
콜백 본문까지 실행한다 (XRAYGUN_SKIP_REAL_FRIDA=1 이면 실행 검사만 생략). 자식 프로세스는 모듈 종료 시 항상 종료한다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import json
import os
import re
import shutil
import subprocess
import time

import pytest

try:
    import frida
except Exception:  # noqa: BLE001 - frida 는 선택 의존성
    frida = None

BUILTIN = ROOT / "xraygun" / "hooks" / "builtin"
FIXTURE_DIR = ROOT / "xraygun" / "demo" / "hooks" / "ios"
STANDARDS = ROOT / "xraygun" / "standards" / "mastg_tests.json"

NAMES = ["storage_writes_ios", "file_protection_ios", "backup_eligible_ios", "crypto_params_ios", "random_ios", "screen_lock_ios", "biometric_ios",
         "network_apis_ios", "trust_eval_ios", "deeplink_ios", "pasteboard_ios", "webview_file_access_ios", "webview_bridge_ios", "webview_debug_ios",
         "text_fields_ios", "background_snapshot_ios", "enforced_update_ios", "jailbreak_detection_ios", "virtual_device_ios", "debugger_detection_ios",
         "protected_resources_ios", "entitlement_apis_ios", "identifiers_ios", "sdk_data_ios"]
COMMON_TAGS = {"sensitive", "raw", "unsupported", "undetermined"}
# §5.6 고정 태그 어휘 (스크립트와 YAML 사이의 계약)
VOCAB: dict[str, set[str]] = {
    "storage_writes_ios": {"userdefaults", "file-write", "plaintext", "plaintext-sensitive", "coredata", "sqlite", "realm", "appgroup", "encrypted-store"},
    "file_protection_ios": {"protection-none", "complete", "complete-unless-open", "until-first-auth"},
    "backup_eligible_ios": {"backup-eligible", "backup-sensitive", "excluded", "icloud-kvs"},
    "crypto_params_ios": {"cipher", "ecb", "broken-alg", "weak-hash", "iv-null", "iv-seen", "iv-reuse", "key-multiuse", "low-rounds"},
    "random_ios": {"insecure-random", "secure-random"},
    "screen_lock_ios": {"screen-lock-check"},
    "biometric_ios": {"event-bound", "keychain-bound", "fallback-passcode", "biometry-current-set", "biometry-any", "domain-state-compared", "fallback-title-empty"},
    "network_apis_ios": {"url", "cleartext", "weak-tls", "validation-off", "plain-tcp-80", "auth-header", "connect"},
    "trust_eval_ios": {"trust-eval", "accept-all", "custom-anchor"},
    "deeplink_ios": {"custom-scheme", "universal-link", "outgoing", "parsed"},
    "pasteboard_ios": {"pasteboard", "general", "named", "sensitive", "contact-or-code", "local-only", "expires"},
    "webview_file_access_ios": {"file-url-relaxed", "universal-relaxed", "js-on", "broad-read-access", "file-load", "uiwebview", "deeplink-derived"},
    "webview_bridge_ios": {"bridge", "page-world", "custom-world", "user-script"},
    "webview_debug_ios": {"debug-enabled", "unsupported"},
    "text_fields_ios": {"text-field", "sensitive-field", "cache-eligible", "secure", "sensitive-field-cache-eligible", "sensitive-field-unmasked", "unmask-toggle",
                        "personal-field", "card-field", "one-time-code"},
    "background_snapshot_ios": {"background", "cover-added", "root-hidden", "screenshot-observer", "capture-check"},
    "enforced_update_ios": {"lookup", "store-redirect"},
    "jailbreak_detection_ios": {"jb-check", "jb-check-file", "jb-check-url", "jb-check-fork", "jb-check-write", "jb-check-dyld", "jb-check-dlopen", "jb-check-sysctl",
                                "jb-check-symlink", "frida-port-check"},
    "virtual_device_ios": {"vd-check", "vd-check-gpu", "vd-check-sysctl", "vd-check-file", "vd-check-nfc", "vd-check-bt", "vd-check-env", "vd-check-attest", "vd-check-camera"},
    "debugger_detection_ios": {"dbg-check", "dbg-check-ptrace", "dbg-check-ptrace-dlsym", "dbg-check-sysctl", "dbg-check-getppid", "dbg-check-exception-ports"},
    "protected_resources_ios": {"protected-resource", "purpose-key-present", "purpose-key-missing", "sdk-caller"},
    "entitlement_apis_ios": {"entitlement-api", "entitlement-app-groups", "entitlement-icloud", "entitlement-keychain-sharing", "entitlement-healthkit",
                             "entitlement-homekit", "entitlement-nfc", "entitlement-network-ext", "entitlement-push", "entitlement-siri", "entitlement-signin"},
    "identifiers_ios": {"idfa", "att-status", "idfv", "devicecheck", "install-id", "carrier", "device-name", "shared-id"},
    "sdk_data_ios": {"sdk-call", "pii-pattern", "marker", "id-number"},
}
# 항목 라우팅 (머리말 items): §7.2 의 iOS hook.observe 행과 R5 §2.3 의 증적 대상
HEADER_ITEMS: dict[str, set[str]] = {
    "storage_writes_ios": {"STORAGE-01"}, "file_protection_ios": {"STORAGE-02"}, "backup_eligible_ios": {"STORAGE-09"},
    "crypto_params_ios": {"CRYPTO-01", "CRYPTO-02", "CRYPTO-03", "CRYPTO-04"}, "random_ios": {"CRYPTO-08"}, "screen_lock_ios": {"CRYPTO-13"},
    "biometric_ios": {"AUTH-04", "AUTH-05", "AUTH-06", "CRYPTO-12"}, "network_apis_ios": {"NETWORK-03", "AUTH-02"}, "trust_eval_ios": {"NETWORK-04", "NETWORK-06"},
    "deeplink_ios": {"PLATFORM-02"}, "pasteboard_ios": {"PLATFORM-03"}, "webview_file_access_ios": {"PLATFORM-09", "PLATFORM-10"},
    "webview_bridge_ios": {"PLATFORM-08"}, "webview_debug_ios": {"RESILIENCE-16"}, "text_fields_ios": {"PLATFORM-11"}, "background_snapshot_ios": {"PLATFORM-14"},
    "enforced_update_ios": {"CODE-04"}, "jailbreak_detection_ios": {"RESILIENCE-02"}, "virtual_device_ios": {"RESILIENCE-04"},
    "debugger_detection_ios": {"RESILIENCE-18"}, "protected_resources_ios": {"PRIVACY-02"}, "entitlement_apis_ios": {"PRIVACY-02"},
    "identifiers_ios": {"PRIVACY-04"}, "sdk_data_ios": {"PRIVACY-09"},
}
NO_BRIDGE = {"random_ios"}          # C 함수만 후킹 → bridges: none
FIXTURES = ["biometric_ios", "crypto_params_ios", "pasteboard_ios", "jailbreak_detection_ios", "network_apis_ios", "trust_eval_ios", "sdk_data_ios"]
FIXTURE_TAGS = {
    "biometric_ios": {"event-bound", "fallback-title-empty"},
    "crypto_params_ios": {"cipher", "ecb", "broken-alg", "iv-null", "iv-seen", "iv-reuse", "weak-hash", "low-rounds"},
    "pasteboard_ios": {"pasteboard", "general", "named", "sensitive", "local-only", "expires"},
    "jailbreak_detection_ios": {"jb-check", "jb-check-file", "jb-check-symlink", "jb-check-url", "jb-check-fork", "jb-check-write", "jb-check-dyld", "frida-port-check"},
    "network_apis_ios": {"url", "cleartext", "weak-tls", "validation-off", "plain-tcp-80", "auth-header", "connect"},
    "trust_eval_ios": {"trust-eval", "accept-all", "custom-anchor"},
    "sdk_data_ios": {"sdk-call", "pii-pattern", "marker"},
}
FIXTURE_VERDICTS = [("biometric_ios", "AUTH-04", "fail"), ("biometric_ios", "AUTH-05", "review"), ("biometric_ios", "AUTH-06", "review"),
                    ("crypto_params_ios", "CRYPTO-01", "fail"), ("crypto_params_ios", "CRYPTO-02", "fail"), ("crypto_params_ios", "CRYPTO-04", "review"),
                    ("pasteboard_ios", "PLATFORM-03", "fail"), ("jailbreak_detection_ios", "RESILIENCE-02", "pass"),
                    ("network_apis_ios", "NETWORK-03", "review"), ("trust_eval_ios", "NETWORK-04", "review"), ("sdk_data_ios", "PRIVACY-09", "review")]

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
# §4.7 메시지 상한 (xraygun.hook/1, 자체 복사본)
KINDS = {"hello", "evidence", "finding", "verdict", "log", "file", "progress"}
LOG_LEVELS = {"debug", "info", "warn", "warning", "error"}
PROGRESS_PHASES = {"init", "hooked", "idle", "error", "unsupported"}
API_LEN, ARGS_MAX, ARG_LEN, RET_LEN, TAGS_MAX, BACKTRACE_MAX, BACKTRACE_LEN, EXTRA_BYTES, MSG_LEN = 160, 32, 512, 512, 16, 24, 200, 4096, 1000
# §4.7 프리루드 API (Appendix A 목록 그대로: xr.objcStr 등 프리루드 추가 멤버는 쓰지 않는다)
PRELUDE_API = {"send", "evidence", "finding", "verdict", "log", "file", "progress", "str", "mask", "argList", "maskLike", "looksSensitive", "redact", "trunc", "hash", "bt", "bridgeState", "ratelimit", "once",
               "applied", "require", "gap", "watchLibs", "ownExport", "watchClasses", "isAppModule", "sdkCaller", "namedCaller",
               "javaUse", "attach", "hookAll", "objcHook", "cHook", "hello", "params", "stage", "platform", "apiLevel", "value"}
XR_MEMBER_RX = re.compile(r"\bxr\.([A-Za-z_]+)")
# Frida 16 전용 API·GumJS 미지원 전역 (§4.5 lint 휴리스틱)
FRIDA16_RXS = [re.compile(r"Module\.(getExportByName|findExportByName|ensureInitialized|findBaseAddress|getBaseAddress|enumerateExports|enumerateImports|"
                          r"enumerateSymbols|getSymbolByName|findSymbolByName)\s*\("),
               re.compile(r"Memory\.(read|write)[A-Z]\w*\("), re.compile(r"\.enumerate\w+Sync\("), re.compile(r"enumerateModules\(\s*\{"),
               re.compile(r"\b(TextDecoder|TextEncoder|atob|btoa|fetch|structuredClone)\b")]
OBSERVE_FORBIDDEN_RX = re.compile(r"xr\.finding\(|xr\.verdict\(|[\"']kind[\"']\s*:\s*[\"'](finding|verdict)[\"']")
# 크기 지정 문자열 읽기는 NUL 종료 C 문자열 인자에 쓰지 않는다 (버퍼 밖 읽기): 허용된 형태만 통과
SIZED_READ_RX = re.compile(r"\.read(CString|Utf8String)\((?!\))")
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
TAG_MAP_RX = re.compile(r"\b[A-Z_]*TAGS?\s*=\s*\{")
MAP_VALUE_RX = re.compile(r':\s*"([a-z0-9:_-]+)"')
ITEMS_LITERAL_RX = re.compile(r"items:\s*\[([^\]]*)\]")
ITEM_LITERAL_RX = re.compile(r'"((?:STORAGE|CRYPTO|AUTH|NETWORK|PLATFORM|CODE|RESILIENCE|PRIVACY)-\d{2})"')
TEST_LITERAL_RX = re.compile(r"\"(MASTG-TEST-\d{4})\"")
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
    """xr.evidence 에 전달되는 태그 문자열: tags 를 다루는 줄의 배열·push 리터럴, TAG 상수 사전의 값, 파일 전체의 하이픈 소문자 리터럴."""
    found: set[str] = set()
    for _n, line in code_lines(source):
        if "tags" in line or "? [" in line:
            for group in BRACKET_RX.findall(line) + PUSH_RX.findall(line):
                found.update(s for s in QUOTED_RX.findall(group) if TAG_RX.match(s))
        if TAG_MAP_RX.search(line):
            found.update(v for v in MAP_VALUE_RX.findall(line) if TAG_RX.match(v))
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

def test_the_24_owned_scripts_exist_and_the_vocabulary_covers_exactly_them():
    assert len(NAMES) == 24 and len(set(NAMES)) == 24 and set(VOCAB) == set(NAMES) == set(HEADER_ITEMS)
    for name in NAMES:
        path = BUILTIN / f"{name}.js"
        assert path.is_file() and name.endswith("_ios"), name
        assert path.read_text(encoding="utf-8").startswith("// @xraygun name: " + name + "\n"), name
    assert len(MASTG_IDS) > 200 and "MASTG-TEST-0402" in MASTG_IDS
    assert check_braces("function f() { return { a: '}' }; } // }") is None and check_braces("if (a) { b(); ") is not None
    assert tag_literals('const tags = ["x-y"];\nconst TAG = { a: "idfa", b: "att-status" };\nfoo("plain");') == {"x-y", "idfa", "att-status"}


# ---------------------------------------------------------------------------- 머리말 (§4.5)

@pytest.mark.parametrize("name", NAMES)
def test_header_follows_the_section_4_5_grammar(name):
    values, duplicates, unknown = parse_header(source_of(name))
    assert not duplicates and not unknown, (name, duplicates, unknown)
    assert values["name"] == name and NAME_RX.match(values["name"])
    assert split_list(values["platforms"]) == ["ios"]
    assert values["mode"] == "observe"
    items = split_list(values["items"])
    assert items and all(ITEM_RX.match(i) for i in items) and len(items) == len(set(items)), (name, items)
    assert set(items) == HEADER_ITEMS[name], (name, items)
    tests = split_list(values.get("tests", ""))
    assert all(TEST_RX.match(t) for t in tests) and len(tests) == len(set(tests)), (name, tests)
    missing = [t for t in tests if t not in MASTG_IDS]
    assert not missing, (name, missing)
    assert values["autorun"] == "true" and values["version"] == "1"
    assert values["bridges"] == ("none" if name in NO_BRIDGE else "objc"), (name, values["bridges"])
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
    assert "backtrace_frames" in params and "rate" in params, name


# ---------------------------------------------------------------------------- 태그·항목·테스트 ID (§5.6)

@pytest.mark.parametrize("name", NAMES)
def test_tags_items_and_test_ids_match_the_contract(name):
    source = source_of(name)
    values, _d, _u = parse_header(source)
    tags = tag_literals(source)
    allowed = VOCAB[name] | COMMON_TAGS
    assert tags <= allowed, (name, sorted(tags - allowed))
    assert VOCAB[name] <= tags, (name, "어휘 전체를 송신해야 한다", sorted(VOCAB[name] - tags))
    header_items = set(split_list(values["items"]))
    literal_items = set(ITEM_LITERAL_RX.findall(source.split("\n(function", 1)[1]))
    assert literal_items and literal_items <= header_items, (name, sorted(literal_items - header_items))
    for group in ITEMS_LITERAL_RX.findall(source):
        assert set(QUOTED_RX.findall(group)) <= header_items, (name, group)
    header_tests = set(split_list(values.get("tests", "")))
    used_tests = set(TEST_LITERAL_RX.findall(source.split("\n(function", 1)[1]))
    assert used_tests <= header_tests, (name, sorted(used_tests - header_tests))
    assert used_tests <= MASTG_IDS


def _code_only(line: str) -> str:
    """줄 끝 주석을 뗀 코드 (비교 대상 줄의 문자열·정규식 리터럴에는 // 가 없다)."""
    return re.sub(r"\s*//.*$", "", line.strip())


def _js_function(source: str, name: str) -> list[str]:
    """function <name>( 부터 같은 들여쓰기의 닫는 중괄호까지의 코드 줄 (주석 제거, 빈 줄 제외)."""
    lines = source.splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip().startswith(f"function {name}("))
    indent = len(lines[start]) - len(lines[start].lstrip())
    end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith(" " * indent + "}"))
    return [_code_only(line) for line in lines[start:end + 1] if _code_only(line)]


def test_text_fields_card_rule_and_card_field_condition_match_text_fields_android():
    """P13 E2: 두 text_fields 스크립트는 같은 카드 단어·복합어 규칙, 토큰 분리·일치 함수, 기본 sensitive_hints, 힌트 종류 결정(비밀 단어 우선)을 쓰고,
    card-field 는 카드 종류이면서 마스킹 입력이 아닐 때만 낸다 (Android: password 입력 유형 아님, iOS: isSecureTextEntry 아님). iOS 보안 입력 해제 토글
    이벤트에는 Android 표시 전환(unmasked-toggle)처럼 card-field 가 붙지 않는다. frida 없이 도는 정적 검사 (실행 검사는 스텁 브리지 시나리오)."""
    ios, android = source_of("text_fields_ios"), (BUILTIN / "text_fields_android.js").read_text(encoding="utf-8")

    def consts(source: str) -> list[str]:
        return [_code_only(line) for line in source.splitlines() if line.strip().startswith(("const CARD_WORDS", "const CARD_COMPOUND_RX"))]

    assert consts(ios) == consts(android) and len(consts(ios)) == 2, (consts(ios), consts(android))
    for fn in ("hintTokens", "tokenMatches", "fieldValue", "namedKind"):
        assert _js_function(ios, fn) == _js_function(android, fn) and len(_js_function(ios, fn)) >= 4, fn
    assert header_params(ios)["sensitive_hints"] == header_params(android)["sensitive_hints"]
    defaults = header_params(ios)["sensitive_hints"]          # 리뷰 수정 F-4: 카드 단어 전부가 기본 힌트 (PLATFORM-11 howto 의 card/cvv/cvc/카드)
    card_words = re.search(r"const CARD_WORDS = \{([^}]*)\};", ios).group(1)
    assert {a or b for a, b in re.findall(r'(?:"([^"]+)"|([a-z]+)): 1', card_words)} == {"card", "cvv", "cvc", "카드"} <= set(defaults), defaults
    fallback = re.search(r"P\.sensitive_hints : (\[[^\]]*\])\)", android).group(1)
    assert json.loads(fallback) == defaults, (fallback, defaults)      # Android 코드 대체 목록도 같은 기본값
    ios_pushes = [_code_only(line) for _n, line in code_lines(ios) if '"card-field"' in line]
    assert ios_pushes == ['if (d.hintKind === "card" && !d.secure) tags.push("card-field");'], ios_pushes
    android_pushes = [_code_only(line) for _n, line in code_lines(android) if '"card-field"' in line]
    assert 'else if (kind === "card" && !d.password) tags.push("card-field");' in android_pushes, android_pushes
    assert android_pushes and all('kind === "card"' in line for line in android_pushes), android_pushes
    toggle = ios.split('"- setSecureTextEntry:"', 1)[1].split("});", 1)[0]
    assert '"unmask-toggle"' in toggle and "card-field" not in toggle, toggle


# ---------------------------------------------------------------------------- Frida 17 API·프리루드·관측 모드 규약 (§4.7)

@pytest.mark.parametrize("name", NAMES)
def test_scripts_use_frida_17_apis_and_the_prelude_only(name):
    source = source_of(name)
    code = code_lines(source)
    hits = [(n, rx.pattern) for n, line in code for rx in FRIDA16_RXS if rx.search(line)]
    assert not hits, (name, hits)
    members = {m.group(1) for _n, line in code for m in XR_MEMBER_RX.finditer(line)}
    assert members <= PRELUDE_API, (name, sorted(members - PRELUDE_API))
    assert {"evidence", "progress", "bt", "ratelimit"} <= members, (name, sorted(members))
    assert members & {"objcHook", "cHook"} or "function guard(" in source, (name, "프리루드 후킹 헬퍼 또는 예외 차단 래퍼 사용")
    assert 'xr.progress("hooked", { hooked: hooked, failed: failed })' in source, name
    assert 'xr.progress("unsupported"' in source, name
    if name not in NO_BRIDGE:
        assert 'if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }' in source, name
    else:
        assert "ObjC." not in source, name
    assert source.count("\n(function () {") == 1 and source.rstrip().endswith("})();"), name
    assert not any(OBSERVE_FORBIDDEN_RX.search(line) for _n, line in code), name
    assert not any("recv(" in line for _n, line in code), name
    if "// @xraygun mode: technique" not in source:
        assert not any("Interceptor.replace" in line or ".implementation =" in line for _n, line in code), (name, "관측 스크립트: 구현 교체 없음")
    assert "`" not in source, (name, "템플릿 리터럴 없음 (데모 구문 검사 호환)")
    sized = [(n, line.strip()[:80]) for n, line in code for m in SIZED_READ_RX.finditer(line)
             if not re.search(r"read(CString|Utf8String)\((Math\.min|len|n \?|36\b|n > 0)", line)]
    assert not sized, (name, sized)


@pytest.mark.parametrize("name", NAMES)
def test_every_interceptor_callback_is_guarded(name):
    """xr.attach 를 직접 쓰는 곳은 예외 차단 래퍼(listener/guard)로 만든 콜백을 넘기거나 본문을 try 로 감싼다 (앱 비정상 종료 방지)."""
    lines = source_of(name).splitlines()
    for idx, line in enumerate(lines):
        if "xr.attach(" not in line or line.strip().startswith("//"):
            continue
        window = "\n".join(lines[max(0, idx - 3):idx + 8])
        assert re.search(r"listener\(|guard\(|try \{", window), (name, idx + 1, line.strip()[:100])


@pytest.mark.parametrize("name", NAMES)
def test_every_line_follows_the_writing_rules(name):
    source = source_of(name)
    assert "->" not in source and "=>" not in source, (name, "ASCII 화살표·화살표 함수 대신 → 와 function 사용")
    for idx, line in enumerate(source.splitlines(), start=1):
        assert_code_line_rules(line, (name, idx, line.strip()[:100]))


@pytest.mark.parametrize("name", NAMES)
def test_scripts_pass_the_demo_driver_brace_check(name):
    assert check_braces(source_of(name)) is None, name


@pytest.fixture(scope="module")
def frida_target():
    """(세션, 자식 프로세스 부착 여부). 이 테스트가 띄운 sleep 자식 프로세스에 우선 부착하고 (attach(0) 의 시스템 세션은 호스트 종료 뒤에도
    한동안 남는 보조 프로세스를 띄운다), 자식 프로세스를 쓸 수 없으면 attach(0) 로 구문 검사만 한다. 자식 프로세스는 finally 에서 항상 종료한다."""
    if frida is None:
        pytest.skip("frida 미설치 → 구문·실행 검사 생략")
    sleeper = shutil.which("sleep") if not sys.platform.startswith("win") else None
    proc = subprocess.Popen([sleeper, "600"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) if sleeper else None
    session = None
    try:
        if proc is not None:
            deadline = time.monotonic() + 5
            while session is None and time.monotonic() <= deadline:
                try:
                    session = frida.attach(proc.pid)
                except Exception:  # noqa: BLE001 - 프로세스 기동 직후 재시도, 끝내 실패하면 attach(0)
                    time.sleep(0.02)
        child = session is not None
        if session is None:
            try:
                session = frida.attach(0)
            except Exception as exc:  # noqa: BLE001
                pytest.skip(f"frida 세션 불가: {exc}")
        yield session, child
        try:
            session.detach()
        except Exception:  # noqa: BLE001
            pass
    finally:
        if proc is not None:
            proc.kill()
            proc.wait()


@pytest.mark.parametrize("name", NAMES)
def test_scripts_compile_with_frida_17(name, frida_target):
    frida_session = frida_target[0]
    # compile_script 는 QuickJS 구문만 검사한다 (xr/ObjC 전역은 런타임에 프리루드·브리지가 제공)
    frida_session.compile_script(source_of(name), name=f"{name}.js")
    with pytest.raises(Exception, match="SyntaxError"):
        frida_session.compile_script("const broken = ;", name="broken.js")


# ---------------------------------------------------------------------------- 실행 검사: 스텁 ObjC 브리지 + 작업 스레드 호출 (리눅스, frida 필요)

PRELUDE_PATH = BUILTIN / "_prelude.js"
LEAK_PROBES = ("hunter2", "abc123", "abcd1234", "eyJhbGci", "abcdefghijklmnopqrstuvwxyz", "user@example.com", "6D92078A-8246", "4111 1111", "AAAAAAAA-BBBB",
               "DEMO-MARKER-4242", "482913", "11111111-2222", "Zx9TfQ2pL7mN4vB8kQ")

STUB_OBJC_JS = r"""
// Dev-only stub ObjC bridge for the G2b-ios smoke harness (never shipped). Every ObjC method and C export resolves to a distinct
// CModule function f<i>(a0..a11, r) that returns r, so Interceptor.attach works on real code; scenarios call those functions from a
// worker thread (pthread) so the scripts' callbacks run on a non-script thread with fake objects resolved through new ObjC.Object(p).
(function () {
  const N = 1200;
  const pc = Module.findGlobalExportByName("pthread_create");
  const pj = Module.findGlobalExportByName("pthread_join");
  let src = "extern int pthread_create(unsigned long *t, const void *attr, void *(*start)(void *), void *arg);\n" +
    "extern int pthread_join(unsigned long t, void **ret);\n" +
    "typedef void (*cb_t)(void);\n" +
    "static void *runner(void *arg) { ((cb_t) arg)(); return 0; }\n" +
    "void run_on_thread(void *cb) { unsigned long t = 0; pthread_create(&t, 0, runner, cb); pthread_join(t, 0); }\n";
  for (let i = 0; i < N; i++) src += "long f" + i + "(long a0,long a1,long a2,long a3,long a4,long a5,long a6,long a7,long a8,long a9,long a10,long a11,long r){return r+a0*0;}\n";
  const cm = new CModule(src, { pthread_create: pc, pthread_join: pj });
  const runOnThread = new NativeFunction(cm.run_on_thread, "void", ["pointer"]);
  const impls = {};
  let nextFn = 0;
  function implFor(key) { if (!impls[key]) { if (nextFn >= N) throw new Error("stub: out of functions"); impls[key] = cm["f" + (nextFn++)]; } return impls[key]; }
  const CFG = globalThis.__STUB_CFG || {};
  const missingClasses = CFG.missingClasses || {};
  const missingSelectors = CFG.missingSelectors || {};
  const nullExports = Object.assign({ NSHomeDirectory: true, SecKeyCopyAttributes: true, CFRelease: true, SecTaskCreateFromSelf: true, SecTaskCopyValueForEntitlement: true,
    nw_endpoint_get_hostname: true, nw_endpoint_get_port: true, UIPasteboardOptionLocalOnly: true, UIPasteboardOptionExpirationDate: true,
    pthread_create: true, pthread_join: true }, CFG.nullExports || {});
  const APP = "/private/var/containers/Bundle/Application/DEMO-APP/DemoApp.app/";
  const HOME = "/var/mobile/Containers/Data/Application/DEMO-0001";
  globalThis.__HOME = HOME;
  globalThis.__callerKind = "app";

  // ---------------------------------------------------------------- Frida API 대체 (모듈·프로세스)
  Module.findGlobalExportByName = function (name) { return nullExports[name] ? null : implFor("C|" + name); };
  Process.findModuleByName = function () { return null; };
  Process.getHomeDir = function () { return HOME; };
  const mainModule = { name: "DemoApp", path: APP + "DemoApp", base: ptr(0x100000), size: 0x1000, enumerateImports: function () { return [{ name: "x", module: "/System/Library/Frameworks/CryptoKit.framework/CryptoKit" }]; } };
  Object.defineProperty(Process, "mainModule", { value: mainModule, configurable: true });
  Process.findModuleByAddress = function () {
    if (globalThis.__callerKind === "sdk") return { name: "AnalyticsKit", path: APP + "Frameworks/AnalyticsKit.framework/AnalyticsKit" };
    if (globalThis.__callerKind === "system") return { name: "UIKitCore", path: "/System/Library/PrivateFrameworks/UIKitCore.framework/UIKitCore" };
    return mainModule;
  };

  // ---------------------------------------------------------------- 가짜 객체
  const fakes = {};
  const selNames = {};
  function selPtr(name) { if (!selNames[name]) { selNames[name] = Memory.allocUtf8String(name); } return selNames[name]; }
  function mk(spec) {
    if (spec === null || spec === undefined) return NULL;
    if (spec instanceof NativePointer) return spec;
    if (typeof spec === "string") spec = { cls: "NSString", str: spec };
    if (!spec.__ptr) { spec.__ptr = Memory.alloc(64); fakes[spec.__ptr.toString()] = spec; }
    return spec.__ptr;
  }
  function bytesOf(spec) {
    if (spec.__bytes) return spec.__bytes;
    let arr = spec.bytes;
    if (arr === undefined && spec.text !== undefined) { arr = []; for (let i = 0; i < spec.text.length; i++) arr.push(spec.text.charCodeAt(i) & 0xff); }
    const p = Memory.alloc(Math.max(arr.length, 1));
    if (arr.length > 0) p.writeByteArray(arr);
    spec.__bytes = { ptr: p, len: arr.length };
    return spec.__bytes;
  }
  function strOf(spec) {
    if (spec.str !== undefined) return spec.str;
    if (spec.url !== undefined) return spec.url;
    if (spec.uuid !== undefined) return spec.uuid;
    if (spec.num !== undefined) return String(spec.num);
    if (spec.text !== undefined) return "{length = " + spec.text.length + ", bytes = 0x...}";
    if (spec.dict !== undefined) return "{" + Object.keys(spec.dict).map(function (k) { const v = spec.dict[k]; return k + " = " + (typeof v === "object" && v !== null ? strOf(v) : String(v)); }).join("; ") + "}";
    if (spec.items !== undefined) return "(" + spec.items.map(function (v) { return typeof v === "object" && v !== null ? strOf(v) : String(v); }).join(", ") + ")";
    return "<" + (spec.cls || "FakeObject") + ">";
  }
  function wrapValue(v) {
    if (v === null || v === undefined) return null;
    if (v instanceof NativePointer) return v;
    if (typeof v === "string") return fakeObj({ cls: "NSString", str: v });
    if (Array.isArray(v)) return fakeObj({ cls: "NSArray", items: v });
    if (typeof v === "object") return fakeObj(v);
    return v;
  }
  function keyStr(k) { if (typeof k === "string") return k; if (k && k.toString) return k.toString(); return String(k); }
  function jsName(sel) { return sel.replace(/:/g, "_"); }
  function responds(spec, name) {
    const js = jsName(name);
    if (spec.m && Object.prototype.hasOwnProperty.call(spec.m, js)) return true;
    if (name === "allKeys" || name === "objectForKey:") return spec.dict !== undefined;
    if (name === "count") return spec.items !== undefined || spec.dict !== undefined;
    if (name === "objectAtIndex:") return spec.items !== undefined;
    if (name === "bytes" || name === "length") return spec.bytes !== undefined || spec.text !== undefined;
    if (name === "UUIDString") return spec.uuid !== undefined;
    if (name === "absoluteString") return spec.url !== undefined;
    return false;
  }
  function fakeObj(spec) {
    mk(spec);
    if (spec.__proxy) return spec.__proxy;
    spec.__proxy = new Proxy({}, { get: function (t, prop) { return member(spec, prop); } });
    return spec.__proxy;
  }
  function member(spec, prop) {
    if (prop === "handle") return spec.__ptr;
    if (prop === "$className") return spec.cls || "FakeObject";
    if (prop === "$kind") return "instance";
    if (prop === "toString" || prop === "valueOf" || prop === "toJSON") return function () { return strOf(spec); };
    if (typeof prop === "symbol") return undefined;
    if (spec.m && Object.prototype.hasOwnProperty.call(spec.m, prop)) {
      const v = spec.m[prop];
      return function () { return wrapValue(typeof v === "function" ? v.apply(null, arguments) : v); };
    }
    switch (prop) {
      case "respondsToSelector_": return function (sel) { return responds(spec, sel instanceof NativePointer ? sel.readUtf8String() : String(sel)); };
      case "isKindOfClass_": return function (c) {
        if (spec.kindOf !== undefined) return !!spec.kindOf;
        const want = c && c.$className ? String(c.$className) : "";
        const have = spec.cls || "";
        if (!want) return false;
        if (want === have) return true;
        const base = want.replace(/^(NS|UI)/, "");
        return have.length >= base.length && have.slice(have.length - base.length) === base;
      };
      case "count": if (spec.items !== undefined || spec.dict !== undefined) return function () { return spec.items !== undefined ? spec.items.length : Object.keys(spec.dict).length; }; break;
      case "objectAtIndex_": if (spec.items !== undefined) return function (i) { return wrapValue(spec.items[i]); }; break;
      case "allObjects": if (spec.items !== undefined) return function () { return fakeObj({ cls: "NSArray", items: spec.items }); }; break;
      case "allKeys": if (spec.dict !== undefined) return function () { return fakeObj({ cls: "NSArray", items: Object.keys(spec.dict).map(function (k) { return { cls: "NSString", str: k }; }) }); }; break;
      case "objectForKey_": if (spec.dict !== undefined) return function (k) { const ks = keyStr(k); return Object.prototype.hasOwnProperty.call(spec.dict, ks) ? wrapValue(spec.dict[ks]) : null; }; break;
      case "length": if (spec.bytes !== undefined || spec.text !== undefined) return function () { return bytesOf(spec).len; }; break;
      case "bytes": if (spec.bytes !== undefined || spec.text !== undefined) return function () { return bytesOf(spec).ptr; }; break;
      case "boolValue": case "intValue": if (spec.num !== undefined) return function () { return spec.num; }; break;
      case "absoluteString": if (spec.url !== undefined) return function () { return fakeObj({ cls: "NSString", str: spec.url }); }; break;
      case "isFileURL": if (spec.url !== undefined) return function () { return /^file:/.test(spec.url); }; break;
      case "path": if (spec.url !== undefined) return function () { return fakeObj({ cls: "NSString", str: spec.url.replace(/^file:[/][/]/, "") }); }; break;
      case "UUIDString": if (spec.uuid !== undefined) return function () { return fakeObj({ cls: "NSString", str: spec.uuid }); }; break;
      case "release": return function () { };
      default: break;
    }
    return undefined;
  }

  // ---------------------------------------------------------------- 클래스·메서드
  const classHandles = {};    // handle → class name
  const classObjs = {};
  const methodKeys = {};      // method handle → "Class|- sel"
  const methodHandles = {};
  function classHandle(name) {
    if (!classObjs[name]) { const h = Memory.alloc(16); classHandles[h.toString()] = name; classObjs[name] = { handle: h }; }
    return classObjs[name].handle;
  }
  function methodHandle(key) { if (!methodHandles[key]) { const h = Memory.alloc(16); methodKeys[h.toString()] = key; methodHandles[key] = h; } return methodHandles[key]; }
  const classMethods = CFG.classMethods || {};
  function classProxy(name) {
    const h = classHandle(name);
    if (classObjs[name].proxy) return classObjs[name].proxy;
    const proxy = new Proxy({}, {
      get: function (t, prop) {
        if (prop === "handle") return h;
        if (prop === "$className") return name;
        if (prop === "toString") return function () { return name; };
        if (typeof prop === "symbol") return undefined;
        if (prop.charAt(0) === "-" || prop.charAt(0) === "+") {
          if (missingSelectors[name + "|" + prop]) return undefined;
          const key = name + "|" + prop;
          return { implementation: implFor(key), handle: methodHandle(key), selector: selPtr(prop.slice(2)) };
        }
        const cm2 = classMethods[name];
        if (cm2 && Object.prototype.hasOwnProperty.call(cm2, prop)) { const v = cm2[prop]; return function () { return wrapValue(typeof v === "function" ? v.apply(null, arguments) : v); }; }
        if (prop === "alloc") return function () { return fakeObj({ cls: name, m: { init: function () { return { cls: name }; } } }); };
        return undefined;
      }
    });
    classObjs[name].proxy = proxy;
    return proxy;
  }
  const appClasses = CFG.appClasses || {};      // name → [selectors implemented]
  const encodings = CFG.encodings || {};
  function encodingFor(key) {
    if (encodings[key]) return encodings[key];
    const sel = key.split("|")[1].slice(2);
    const n = (sel.match(/:/g) || []).length;
    let e = "v" + (16 + 8 * n) + "@0:8";
    for (let i = 0; i < n; i++) e += "@" + (16 + 8 * i);
    return e;
  }
  const api = {
    objc_lookUpClass: function (namePtr) {
      const name = namePtr.readUtf8String();
      return missingClasses[name] ? NULL : classHandle(name);
    },
    class_getInstanceMethod: function (cls, sel) {
      const name = classHandles[cls.toString()];
      const s = sel.readUtf8String();
      if (name === undefined) return NULL;
      if (appClasses[name] !== undefined) return appClasses[name].indexOf(s) >= 0 ? methodHandle(name + "|- " + s) : NULL;
      return missingSelectors[name + "|- " + s] ? NULL : methodHandle(name + "|- " + s);
    },
    class_getClassMethod: function (cls, sel) {
      const name = classHandles[cls.toString()];
      const s = sel.readUtf8String();
      return name === undefined || missingSelectors[name + "|+ " + s] ? NULL : methodHandle(name + "|+ " + s);
    },
    method_getImplementation: function (m) { return implFor(methodKeys[m.toString()]); },
    class_getSuperclass: function () { return NULL; },
    method_getTypeEncoding: function (m) { return Memory.allocUtf8String(encodingFor(methodKeys[m.toString()])); }
  };
  function ObjCObject(p) {
    const spec = fakes[p.toString()];
    if (spec) return fakeObj(spec);
    const g = { cls: "FakeObject", __ptr: p };
    fakes[p.toString()] = g;
    return fakeObj(g);
  }
  globalThis.ObjC = {
    available: true,
    api: api,
    classes: new Proxy({}, { get: function (t, name) { if (typeof name === "symbol") return undefined; return missingClasses[name] ? undefined : classProxy(name); } }),
    Object: ObjCObject,
    selector: function (name) { return selPtr(name); },
    mainQueue: ptr(1),
    schedule: function (q, fn) { fn(); },
    enumerateLoadedClasses: function (opts, cb) { Object.keys(appClasses).forEach(function (n) { cb.onMatch(n, APP + "DemoApp"); }); cb.onComplete(); },
    choose: function (cls, cb) { ((CFG.choose || {})[cls.$className] || []).forEach(function (s) { cb.onMatch(fakeObj(s)); }); cb.onComplete(); }
  };

  // ---------------------------------------------------------------- 시나리오 호출 (작업 스레드)
  const SIG = ["pointer", "pointer", "pointer", "pointer", "pointer", "pointer", "pointer", "pointer", "pointer", "pointer", "pointer", "pointer", "pointer"];
  function toPtr(v) {
    if (v === null || v === undefined) return NULL;
    if (v instanceof NativePointer) return v;
    if (typeof v === "number") return v < 0 ? ptr("0x" + (v >>> 0).toString(16)) : ptr(v);
    if (typeof v === "boolean") return ptr(v ? 1 : 0);
    return mk(v);
  }
  function invoke(impl, args, ret) {
    const a = args.map(toPtr);
    while (a.length < 12) a.push(NULL);
    a.push(toPtr(ret === undefined ? 1 : ret));
    return new NativeFunction(impl, "pointer", SIG).apply(null, a);
  }
  globalThis.__obj = function (spec) { return mk(spec); };
  globalThis.__fake = function (p) { return fakes[p.toString()]; };
  globalThis.__objc = function (cls, sel, self, args, ret) { return invoke(implFor(cls + "|" + sel), [toPtr(self), selPtr(sel.slice(2))].concat(args || []), ret); };
  globalThis.__c = function (name, args, ret) { return invoke(implFor("C|" + name), args || [], ret); };
  globalThis.__impl = function (key) { return implFor(key); };
  globalThis.__cstr = function (s) { return Memory.allocUtf8String(s); };
  globalThis.__bytes = function (arr) { const p = Memory.alloc(Math.max(arr.length, 1)); if (arr.length) p.writeByteArray(arr); return p; };
  globalThis.__run = function (fn) {
    const cb = new NativeCallback(function () {
      try { fn(); } catch (e) { send({ stub: "scenario-error", error: String(e), stack: String(e && e.stack) }); }
    }, "void", []);
    runOnThread(cb);
  };
  globalThis.__later = function (ms, fn) { setTimeout(function () { globalThis.__run(fn); }, ms); };
})();
"""

SCENARIOS: dict[str, dict] = {}
SCENARIOS["storage_writes_ios"] = dict(stage="late", wait=0.8, expect={"userdefaults", "plaintext", "plaintext-sensitive", "appgroup", "file-write", "sqlite", "encrypted-store", "realm", "coredata"}, run=r"""
__run(function () {
  const H = __HOME;
  __objc("NSUserDefaults", "- setObject:forKey:", {cls: "NSUserDefaults"}, ["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl", "auth_token"]);
  const suite = {cls: "NSUserDefaults"};
  __objc("NSUserDefaults", "- initWithSuiteName:", suite, ["group.com.demo.shared"], suite);
  __objc("NSUserDefaults", "- setObject:forKey:", suite, ["hello", "greeting"]);
  __objc("NSUserDefaults", "- setInteger:forKey:", {cls: "NSUserDefaults"}, [482913, "user_pin"]);
  __objc("NSUserDefaults", "- setObject:forKey:", {cls: "NSUserDefaults"}, ["hunter22", "userPassword"]);
  __objc("NSUserDefaults", "- setObject:forKey:", {cls: "NSUserDefaults"}, ["Zx9TfQ2pL7mN4vB8kQ", "authToken"]);
  __objc("NSData", "- writeToFile:atomically:", {cls: "NSConcreteData", text: "password=hunter22&user=demo"}, [H + "/Documents/creds.txt", 1], 1);
  __objc("NSString", "- writeToFile:atomically:encoding:error:", {cls: "__NSCFString", str: "hello world"}, [H + "/Documents/note.txt", 1, 4, null], 1);
  const out = Memory.alloc(8); const db = Memory.alloc(8); out.writePointer(db);
  __c("sqlite3_open_v2", [__cstr(H + "/Library/app.db"), out, 6, null], 0);
  __c("sqlite3_prepare_v2", [db, __cstr("INSERT INTO users (email, password) VALUES (?, ?)"), -1, null, null], 0);
  __c("sqlite3_key", [db, __cstr("k"), 32], 0);
  __c("sqlite3_prepare_v2", [db, __cstr("INSERT INTO notes (body) VALUES (?)"), -1, null, null], 0);
  __objc("RLMRealm", "+ realmWithConfiguration:error:", {cls: "RLMRealm"}, [{cls: "RLMRealmConfiguration", m: {fileURL: {cls: "NSURL", url: "file://" + H + "/Documents/default.realm"}, encryptionKey: null}}, null]);
  __objc("NSPersistentStoreCoordinator", "- addPersistentStoreWithType:configuration:URL:options:error:", {cls: "NSPersistentStoreCoordinator"},
    ["SQLite", null, {cls: "NSURL", url: "file://" + H + "/Library/Model.sqlite"}, {cls: "NSDictionary", dict: {}}, null]);
  __c("open", [__cstr(H + "/Library/Caches/cache.bin"), 0x201, 0x1a4], 3);
});
""")

# RT-09: 비밀 토큰이 부분 문자열로만 들어 있거나(shippingAddress 의 pin, lastPassengerName 의 pass) 마지막 토큰이 메타데이터인 키
# (sessionCount, tokenEndpoint, cardBrand, card_last4, access_token_expires_in, pin_length) 와 auth 단독 키는 plaintext-sensitive 가 아니다
SCENARIOS["storage_writes_ios:nonsecret"] = dict(script="storage_writes_ios", stage="late", wait=0.6, expect={"userdefaults", "plaintext"},
                                                 forbid={"plaintext-sensitive"}, min_events=9, run=r"""
__run(function () {
  const D = {cls: "NSUserDefaults"};
  __objc("NSUserDefaults", "- setObject:forKey:", D, ["12 Main St, Seoul", "shippingAddress"]);
  __objc("NSUserDefaults", "- setObject:forKey:", D, ["VISA", "cardBrand"]);
  __objc("NSUserDefaults", "- setObject:forKey:", D, ["1234", "sessionCount"]);
  __objc("NSUserDefaults", "- setObject:forKey:", D, ["https://auth.example.com/oauth2/token", "tokenEndpoint"]);
  __objc("NSUserDefaults", "- setObject:forKey:", D, ["Smith", "lastPassengerName"]);
  __objc("NSUserDefaults", "- setObject:forKey:", D, ["google", "auth"]);
  __objc("NSUserDefaults", "- setObject:forKey:", D, ["4242", "card_last4"]);
  __objc("NSUserDefaults", "- setInteger:forKey:", D, [3600, "access_token_expires_in"]);
  __objc("NSUserDefaults", "- setInteger:forKey:", D, [6, "pin_length"]);
});
""")

SCENARIOS["file_protection_ios"] = dict(stage="late", wait=1.0, params={"settle_ms": 100}, expect={"protection-none", "complete", "complete-unless-open", "until-first-auth"}, cfg=r"""
return { classMethods: { NSFileManager: { defaultManager: { cls: "NSFileManager", m: { attributesOfItemAtPath_error_: function () {
  return { cls: "NSDictionary", dict: { NSFileProtectionKey: "NSFileProtectionCompleteUntilFirstUserAuthentication" } }; } } } } } };
""", run=r"""
__run(function () {
  const H = __HOME;
  __objc("NSData", "- writeToFile:options:error:", {cls: "NSConcreteData", text: "x"}, [H + "/Documents/a.bin", 0x10000001, null], 1);
  __objc("NSData", "- writeToFile:options:error:", {cls: "NSConcreteData", text: "x"}, [H + "/Documents/b.bin", 0x20000000, null], 1);
  __objc("NSFileManager", "- createFileAtPath:contents:attributes:", {cls: "NSFileManager"}, [H + "/Documents/c.bin", {cls: "NSConcreteData", text: "y"},
    {cls: "NSDictionary", dict: {NSFileProtectionKey: "NSFileProtectionCompleteUnlessOpen"}}], 1);
  __objc("NSData", "- writeToFile:atomically:", {cls: "NSConcreteData", text: "z"}, [H + "/Documents/d.bin", 1], 1);
  __c("open", [__cstr(H + "/Library/e.db"), 0x202, 0x1a4], 3);
});
""")

SCENARIOS["backup_eligible_ios"] = dict(stage="late", wait=1.0, params={"settle_ms": 100}, expect={"backup-eligible", "backup-sensitive", "excluded", "icloud-kvs"}, cfg=r"""
return { classMethods: { NSURL: { fileURLWithPath_: function (p) {
  return { cls: "NSURL", url: "file://" + p, m: { getResourceValue_forKey_error_: function (out) {
    out.writePointer(__obj({ cls: "__NSCFBoolean", num: String(p).indexOf("Excluded") >= 0 ? 1 : 0 })); return 1; } } }; } } } };
""", run=r"""
__run(function () {
  const H = __HOME;
  __objc("NSData", "- writeToFile:atomically:", {cls: "NSConcreteData", text: "token=abcdef123456"}, [H + "/Documents/session_token.json", 1], 1);
  __objc("NSData", "- writeToFile:atomically:", {cls: "NSConcreteData", text: "plain"}, [H + "/Documents/Excluded/cache.json", 1], 1);
  __objc("NSData", "- writeToFile:atomically:", {cls: "NSConcreteData", text: "skip"}, [H + "/tmp/skip.json", 1], 1);
  __objc("NSURL", "- setResourceValue:forKey:error:", {cls: "NSURL", url: "file://" + H + "/Documents/big.db"}, [{cls: "__NSCFBoolean", num: 1}, "NSURLIsExcludedFromBackupKey", null], 1);
  __objc("NSUbiquitousKeyValueStore", "- setString:forKey:", {cls: "NSUbiquitousKeyValueStore"}, ["v", "lastScreen"]);
  __objc("NSUbiquitousKeyValueStore", "- setString:forKey:", {cls: "NSUbiquitousKeyValueStore"}, ["abcd1234", "session_token"]);
});
""")

SCENARIOS["crypto_params_ios"] = dict(stage="late", wait=0.6, expect={"cipher", "ecb", "broken-alg", "iv-null", "iv-seen", "iv-reuse", "weak-hash", "low-rounds", "key-multiuse"}, run=r"""
__run(function () {
  const key = __bytes([1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]);
  const iv = __bytes([9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9]);
  const zero = __bytes([0,0,0,0,0,0,0,0]);
  const moved = Memory.alloc(8);
  __c("CCCrypt", [0, 0, 2, key, 16, null, __bytes([1,2]), 2, Memory.alloc(32), 32, moved], 0);
  __c("CCCrypt", [0, 1, 1, key, 8, zero, __bytes([1,2]), 2, Memory.alloc(32), 32, moved], 0);
  __c("CCCrypt", [0, 0, 1, key, 16, iv, __bytes([1,2]), 2, Memory.alloc(32), 32, moved], 0);
  __c("CCCrypt", [0, 0, 1, key, 16, iv, __bytes([1,2]), 2, Memory.alloc(32), 32, moved], 0);
  const ref = Memory.alloc(8); ref.writePointer(Memory.alloc(8));
  __c("CCCryptorCreateWithMode", [0, 11, 0, 0, null, key, 16, null, 0, 0, 0, ref], 0);
  __c("CCCryptorGCMAddIV", [ref.readPointer(), __bytes([1,2,3,4,5,6,7,8,9,10,11,12]), 12], 0);
  __c("CC_MD5", [__bytes([1]), 1, Memory.alloc(16)], 1);
  __c("CCKeyDerivationPBKDF", [2, __cstr("pw"), 2, __bytes([1,2,3,4]), 4, 3, 1000, Memory.alloc(32), 32], 0);
  const k = Memory.alloc(8);
  __c("SecKeyCreateSignature", [k, "algid:sign:ECDSA:message-X962:SHA256", null, null], 1);
  __c("SecKeyCreateEncryptedData", [k, "algid:encrypt:ECIES:ECDH", null, null], 1);
  __c("SecKeyCreateRandomKey", [{cls: "NSDictionary", dict: {type: "42", bsiz: {cls: "__NSCFNumber", num: 1024}}}, null], 1);
});
""")

SCENARIOS["random_ios"] = dict(stage="late", wait=0.4, expect={"insecure-random", "secure-random"}, min_events=3, run=r"""
__run(function () { __c("rand", [], 5); __c("arc4random", [], 7); __c("SecRandomCopyBytes", [null, 16, Memory.alloc(16)], 0); });
""")

SCENARIOS["screen_lock_ios"] = dict(stage="late", wait=0.4, expect={"screen-lock-check"}, min_events=2, run=r"""
__run(function () {
  const err = Memory.alloc(8); err.writePointer(__obj({cls: "NSError", m: {code: -5}}));
  __objc("LAContext", "- canEvaluatePolicy:error:", {cls: "LAContext"}, [2, err], 0);
  __c("SecItemAdd", [{cls: "NSDictionary", dict: {pdmn: "akpu", svce: "lock"}}, null], 0);
});
""")

SCENARIOS["biometric_ios"] = dict(stage="late", wait=1.4, params={"domain_state_window_ms": 200, "summary_seconds": 1}, expect={"event-bound", "fallback-title-empty", "keychain-bound",
    "biometry-current-set", "biometry-any", "fallback-passcode", "domain-state-compared"}, files={"biometric_summary.txt"}, run=r"""
__run(function () {
  const ctx = {cls: "LAContext"};
  __objc("LAContext", "- evaluatePolicy:localizedReason:reply:", ctx, [1, "로그인 확인", null]);
  __objc("LAContext", "- evaluatePolicy:localizedReason:reply:", ctx, [2, "이체 확인", null]);
  __objc("LAContext", "- setLocalizedFallbackTitle:", ctx, [""]);
  __c("SecAccessControlCreateWithFlags", [null, "aku", 8 | 0x40000000, null], 1);
  __c("SecAccessControlCreateWithFlags", [null, "aku", 1, null], 1);
  __c("SecAccessControlCreateWithFlags", [null, "aku", 0x40000000, null], 1);
  const st = {cls: "_NSInlineData", text: "state"};
  __objc("LAContext", "- evaluatedPolicyDomainState", ctx, [], st);
  __objc("NSData", "- isEqualToData:", st, [{cls: "_NSInlineData", text: "state"}], 1);
  __objc("LAContext", "- evaluatedPolicyDomainState", ctx, [], {cls: "_NSInlineData", text: "other"});
  __c("SecItemCopyMatching", [{cls: "NSDictionary", dict: {u_OpPrompt: "인증", svce: "auth"}}, null], 0);
});
""")

# 리뷰 수정 F-2: Authorization 계열 헤더를 실은 요청(auth-header)만 AUTH-02 증적 행에도 힌트, 헤더 없는 요청·TLS 설정은 NETWORK-03 만
SCENARIOS["network_apis_ios"] = dict(stage="late", wait=0.5, expect={"url", "cleartext", "auth-header", "weak-tls", "validation-off", "connect", "plain-tcp-80"},
                                     items_by_arg={"authHeaders=Authorization": ["NETWORK-03", "AUTH-02"], "GET": ["NETWORK-03"], "min=TLSv1.0": ["NETWORK-03"]},
                                     run=r"""
__run(function () {
  const req = {cls: "NSMutableURLRequest", m: {URL: {cls: "NSURL", url: "http://api.demo.test/v1/login?user=demo&token=abc"}, HTTPMethod: "POST",
    allHTTPHeaderFields: {cls: "NSDictionary", dict: {Authorization: "Bearer abcdefghijklmnopqrstuvwxyz", Accept: "*/*"}}}};
  __objc("__NSCFLocalDataTask", "- resume", {cls: "__NSCFLocalDataTask", m: {currentRequest: req, originalRequest: req}}, []);
  const plain = {cls: "NSMutableURLRequest", m: {URL: {cls: "NSURL", url: "https://cdn.demo.test/config.json"}, HTTPMethod: "GET",
    allHTTPHeaderFields: {cls: "NSDictionary", dict: {Accept: "*/*"}}}};
  __objc("__NSCFLocalDataTask", "- resume", {cls: "__NSCFLocalDataTask", m: {currentRequest: plain, originalRequest: plain}}, []);
  __objc("NSURLSessionConfiguration", "- setTLSMinimumSupportedProtocolVersion:", {cls: "__NSCFURLSessionConfiguration"}, [0x0301]);
  __c("SSLSetEnableCertVerify", [Memory.alloc(8), 0], 0);
  __c("CFReadStreamSetProperty", [Memory.alloc(8), "kCFStreamPropertySSLSettings", {cls: "NSDictionary", dict: {kCFStreamSSLValidatesCertificateChain: {cls: "__NSCFBoolean", num: 0}}}], 1);
  __c("connect", [3, __bytes([16, 2, 0, 80, 10, 0, 0, 1, 0,0,0,0,0,0,0,0]), 16], 0);
});
""")

# 리뷰 수정 F-2: 앱 인증 챌린지 처리기·그 문맥의 SecTrust 평가·앵커 지정(수동 피닝 후보)은 NETWORK-06 증적 행에도, 자격증명·처분은 NETWORK-04 만
PIN_HINT, TRUST_HINT = ["NETWORK-04", "NETWORK-06"], ["NETWORK-04"]
SCENARIOS["trust_eval_ios"] = dict(stage="early", wait=0.9, expect={"trust-eval", "accept-all", "custom-anchor"},
                                   items_by_api={"DemoApp.SessionDelegate URLSession:didReceiveChallenge:completionHandler:": PIN_HINT,
                                                 "SecTrustEvaluateWithError": PIN_HINT, "SecTrustSetAnchorCertificates": PIN_HINT,
                                                 "+[NSURLCredential credentialForTrust:]": TRUST_HINT,
                                                 "completionHandler(NSURLSessionAuthChallengeDisposition)": TRUST_HINT}, cfg=r"""
return { appClasses: { "DemoApp.SessionDelegate": ["URLSession:didReceiveChallenge:completionHandler:"] } };
""", run=r"""
__run(function () {
  const T = Memory.alloc(16);
  const space = {cls: "NSURLProtectionSpace", m: {authenticationMethod: "NSURLAuthenticationMethodServerTrust", serverTrust: T, host: "api.demo.test"}};
  const challenge = {cls: "NSURLAuthenticationChallenge", m: {protectionSpace: space}};
  const block = Memory.alloc(32); block.add(16).writePointer(__impl("C|block_invoke"));
  __objc("DemoApp.SessionDelegate", "- URLSession:didReceiveChallenge:completionHandler:", {cls: "DemoApp.SessionDelegate"}, [{cls: "NSURLSession"}, challenge, block]);
  const cred = {cls: "NSURLCredential"};
  __objc("NSURLCredential", "+ credentialForTrust:", {cls: "NSURLCredential"}, [T], cred);
  globalThis.__cred = cred;
  const T2 = Memory.alloc(16);
  __c("SecTrustEvaluateWithError", [T2, null], 1);
  __c("SecTrustSetAnchorCertificates", [T2, {cls: "NSArray", items: [{cls: "SecCertificate"}]}], 0);
  const T3 = Memory.alloc(16);
  const pinned = {cls: "NSURLAuthenticationChallenge", m: {protectionSpace: {cls: "NSURLProtectionSpace",
    m: {authenticationMethod: "NSURLAuthenticationMethodServerTrust", serverTrust: T3, host: "pinned.demo.test"}}}};
  __objc("DemoApp.SessionDelegate", "- URLSession:didReceiveChallenge:completionHandler:", {cls: "DemoApp.SessionDelegate"}, [{cls: "NSURLSession"}, pinned, block]);
  __c("SecTrustEvaluateWithError", [T3, null], 1);
});
__later(400, function () { __c("block_invoke", [Memory.alloc(32), 0, __obj(globalThis.__cred)], 0); });
""")

SCENARIOS["deeplink_ios"] = dict(stage="early", wait=0.5, expect={"custom-scheme", "parsed", "universal-link", "outgoing"}, cfg=r"""
return { appClasses: { "DemoApp.AppDelegate": ["application:openURL:options:", "application:continueUserActivity:restorationHandler:"] } };
""", run=r"""
__run(function () {
  const url = {cls: "NSURL", url: "demoapp://reset?token=abc123&email=a@b.test"};
  __objc("DemoApp.AppDelegate", "- application:openURL:options:", {cls: "DemoApp.AppDelegate"}, [{cls: "UIApplication"}, url,
    {cls: "NSDictionary", dict: {UIApplicationOpenURLOptionsSourceApplicationKey: "com.apple.mobilesafari"}}], 1);
  const comp = {cls: "NSURLComponents"};
  __objc("NSURLComponents", "+ componentsWithURL:resolvingAgainstBaseURL:", {cls: "NSURLComponents"}, [url, 0], comp);
  __objc("NSURLComponents", "- queryItems", comp, [], {cls: "NSArray", items: []});
  const act = {cls: "NSUserActivity", m: {activityType: "NSUserActivityTypeBrowsingWeb", webpageURL: {cls: "NSURL", url: "https://www.demo.test/item/42?ref=mail"}}};
  __objc("DemoApp.AppDelegate", "- application:continueUserActivity:restorationHandler:", {cls: "DemoApp.AppDelegate"}, [{cls: "UIApplication"}, act, null], 1);
  __objc("UIApplication", "- openURL:options:completionHandler:", {cls: "UIApplication"}, [{cls: "NSURL", url: "https://partner.demo.test/share?id=7"}, {cls: "NSDictionary", dict: {}}, null]);
});
""")

SCENARIOS["pasteboard_ios"] = dict(stage="late", wait=2.6, params={"poll_seconds": 1, "summary_seconds": 1}, expect={"pasteboard", "general", "sensitive", "contact-or-code", "local-only", "expires", "named"},
    files={"pasteboard_writes.txt"}, cfg=r"""
return { classMethods: {
  UIApplication: { sharedApplication: { cls: "UIApplication", m: { applicationState: 0 } } },
  UIPasteboard: { generalPasteboard: function () { globalThis.__cc = (globalThis.__cc || 10) + 1;
    return { cls: "_UIConcretePasteboard", m: { changeCount: globalThis.__cc, hasStrings: 1, hasURLs: 0, hasImages: 0, numberOfItems: 1 } }; } } } };
""", run=r"""
__run(function () {
  const pb = {cls: "_UIConcretePasteboard", m: {name: "com.apple.UIKit.pboard.general", changeCount: 3}};
  __objc("UIPasteboard", "- setString:", pb, ["Bearer abcdefghijklmnopqrstuvwxyz123456"]);
  __objc("UIPasteboard", "- setString:", pb, ["482913"]);
  __objc("UIPasteboard", "- setItems:options:", pb, [{cls: "NSArray", items: [{cls: "NSDictionary", dict: {"public.utf8-plain-text": "hello"}}]},
    {cls: "NSDictionary", dict: {"com.apple.UIKit.pboard.localOnly": {cls: "__NSCFBoolean", num: 1}, "com.apple.UIKit.pboard.expirationDate": {cls: "__NSDate"}}}]);
  __objc("UIPasteboard", "+ pasteboardWithName:create:", {cls: "UIPasteboard"}, ["com.demo.shared", 1], {cls: "_UIConcretePasteboard", m: {name: "com.demo.shared"}});
});
""")

SCENARIOS["webview_file_access_ios"] = dict(stage="early", wait=0.5, expect={"file-url-relaxed", "universal-relaxed", "js-on", "file-load", "broad-read-access", "uiwebview", "deeplink-derived"}, cfg=r"""
return { appClasses: { "DemoApp.AppDelegate": ["application:openURL:options:"] } };
""", run=r"""
__run(function () {
  __objc("WKPreferences", "- _setAllowFileAccessFromFileURLs:", {cls: "WKPreferences"}, [1]);
  __objc("WKWebViewConfiguration", "- _setAllowUniversalAccessFromFileURLs:", {cls: "WKWebViewConfiguration"}, [1]);
  __objc("WKPreferences", "- setJavaScriptEnabled:", {cls: "WKPreferences"}, [1]);
  __objc("WKWebView", "- loadFileURL:allowingReadAccessToURL:", {cls: "WKWebView"}, [{cls: "NSURL", url: "file://" + __HOME + "/Documents/help/index.html"}, {cls: "NSURL", url: "file://" + __HOME + "/Documents"}]);
  __objc("UIWebView", "- loadRequest:", {cls: "UIWebView"}, [{cls: "NSURLRequest", m: {URL: {cls: "NSURL", url: "file://" + __HOME + "/Library/page.html"}}}]);
  __objc("DemoApp.AppDelegate", "- application:openURL:options:", {cls: "DemoApp.AppDelegate"}, [{cls: "UIApplication"}, {cls: "NSURL", url: "demoapp://open?url=https%3A%2F%2Fevil.demo.test%2Fpage"}, null], 1);
  __objc("WKWebView", "- loadRequest:", {cls: "WKWebView"}, [{cls: "NSURLRequest", m: {URL: {cls: "NSURL", url: "https://evil.demo.test/page"}}}]);
});
""")

SCENARIOS["webview_bridge_ios"] = dict(stage="early", wait=0.5, expect={"bridge", "page-world", "custom-world", "user-script", "sensitive"}, cfg=r"""
const PW = { cls: "WKContentWorld", m: { name: null } };
const DW = { cls: "WKContentWorld", m: { name: "defaultClient" } };
return { appClasses: { "DemoApp.BridgeHandler": ["userContentController:didReceiveScriptMessage:"] }, classMethods: { WKContentWorld: { pageWorld: PW, defaultClientWorld: DW } } };
""", run=r"""
__run(function () {
  const ucc = {cls: "WKUserContentController"};
  __objc("WKUserContentController", "- addScriptMessageHandler:name:", ucc, [{cls: "DemoApp.BridgeHandler"}, "nativeBridge"]);
  __objc("WKUserContentController", "- addScriptMessageHandler:contentWorld:name:", ucc, [{cls: "DemoApp.BridgeHandler"}, {cls: "WKContentWorld", m: {name: "isolated"}}, "payments"]);
  __objc("WKUserContentController", "- addUserScript:", ucc, [{cls: "WKUserScript", m: {source: "window.appVersion = 1;", injectionTime: 0, isForMainFrameOnly: 1}}]);
  __objc("WKWebView", "- evaluateJavaScript:completionHandler:", {cls: "WKWebView"}, ["setToken(eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2ln)", null]);
  __objc("DemoApp.BridgeHandler", "- userContentController:didReceiveScriptMessage:", {cls: "DemoApp.BridgeHandler"}, [ucc, {cls: "WKScriptMessage", m: {name: "nativeBridge",
    body: {cls: "NSDictionary", dict: {action: "pay", amount: "10"}}, frameInfo: {cls: "WKFrameInfo", m: {isMainFrame: 1, securityOrigin: {cls: "WKSecurityOrigin", m: {protocol: "https", host: "www.demo.test"}}}}}}]);
});
""")

SCENARIOS["webview_debug_ios"] = dict(stage="late", wait=0.6, params={"snapshot_delay_ms": 150}, expect={"debug-enabled"}, cfg=r"""
return { choose: { WKWebView: [{ cls: "WKWebView", m: { isInspectable: 1 } }] } };
""", run=r"""
__run(function () { __objc("WKWebView", "- setInspectable:", {cls: "WKWebView"}, [1]); __objc("JSContext", "- setInspectable:", {cls: "JSContext"}, [1]); });
""")

SCENARIOS["webview_debug_ios:old"] = dict(script="webview_debug_ios", stage="late", wait=0.4, expect={"unsupported"}, progress="unsupported", cfg=r"""
return { missingSelectors: { "WKWebView|- setInspectable:": true, "JSContext|- setInspectable:": true } };
""", run="")

SCENARIOS["text_fields_ios"] = dict(stage="late", wait=0.4, expect={"text-field", "cache-eligible", "sensitive-field", "sensitive-field-cache-eligible", "sensitive-field-unmasked", "secure", "unmask-toggle",
                                                                           "personal-field", "one-time-code"},
                                    tags_by_arg={"id=memo": {"text-field", "cache-eligible", "personal-field"},
                                                 "id=login.otpCode": {"text-field", "cache-eligible", "one-time-code"}}, run=r"""
__run(function () {
  const pw = {cls: "UITextField", m: {isSecureTextEntry: 0, autocorrectionType: 0, spellCheckingType: 0, textContentType: null, keyboardType: 0, placeholder: "비밀번호",
    accessibilityIdentifier: "login.password", accessibilityLabel: null, text: "hunter2"}};
  __objc("UITextField", "- becomeFirstResponder", pw, [], 1);
  const sec = {cls: "UITextField", m: {isSecureTextEntry: 1, autocorrectionType: 1, spellCheckingType: 1, textContentType: "password", keyboardType: 0, placeholder: "PIN",
    accessibilityIdentifier: "pin", accessibilityLabel: null, text: "1234"}};
  __objc("UITextField", "- resignFirstResponder", sec, [], 1);
  __objc("UITextField", "- setSecureTextEntry:", sec, [0]);
  __objc("UITextView", "- resignFirstResponder", {cls: "UITextView", m: {isSecureTextEntry: 0, autocorrectionType: 2, spellCheckingType: 0, textContentType: null, keyboardType: 0,
    accessibilityIdentifier: "memo", accessibilityLabel: null, text: "4111 1111 1111 1111"}}, [], 1);
  __objc("UITextField", "- resignFirstResponder", {cls: "UITextField", m: {isSecureTextEntry: 0, autocorrectionType: 0, spellCheckingType: 0, textContentType: null, keyboardType: 4,
    placeholder: "Enter code", accessibilityIdentifier: "login.otpCode", accessibilityLabel: null, text: "123456"}}, [], 1);
});
""")

# RT-10: 힌트는 토큰 경계로 맞춘다 (Shipping address 의 pin, Postcard 의 card, spinner 의 pin 은 아니다); 카드 번호 필드(힌트·creditCard 콘텐츠 타입)는
# 민감 필드로 세지 않고 hint=card 와 card-field 로 표시한다 (표시 관례, P13 E2: text_fields_android 의 card-field 와 같은 조건). 이벤트 단위로 확인
SCENARIOS["text_fields_ios:nonsecret"] = dict(script="text_fields_ios", stage="late", wait=0.4, expect={"text-field", "cache-eligible", "card-field"}, min_events=5,
                                              forbid={"sensitive-field", "sensitive-field-cache-eligible", "sensitive-field-unmasked", "secure"},
                                              expect_args={"hint=card", "hint=-", "placeholder=Shipping address", "placeholder=Postcard message", "id=cart.spinner.value"},
                                              tags_by_arg={"id=checkout.shipping": {"text-field", "cache-eligible"},
                                                           "id=greeting.postcard": {"text-field", "cache-eligible"},
                                                           "id=cart.spinner.value": {"text-field", "cache-eligible"},
                                                           "id=social.pinterest": {"text-field", "cache-eligible"},
                                                           "id=reset.email": {"text-field", "cache-eligible"},
                                                           "id=payment.card": {"text-field", "cache-eligible", "card-field"},
                                                           "id=payment.cardnumber": {"text-field", "cache-eligible", "card-field"}}, run=r"""
__run(function () {
  function field(id, placeholder, text, ct) {
    return {cls: "UITextField", m: {isSecureTextEntry: 0, autocorrectionType: 0, spellCheckingType: 0, textContentType: ct || null, keyboardType: 0,
      placeholder: placeholder, accessibilityIdentifier: id, accessibilityLabel: null, text: text}};
  }
  __objc("UITextField", "- resignFirstResponder", field("checkout.shipping", "Shipping address", "12 Main St"), [], 1);
  __objc("UITextField", "- resignFirstResponder", field("greeting.postcard", "Postcard message", "Happy birthday"), [], 1);
  __objc("UITextField", "- resignFirstResponder", field("cart.spinner.value", "Quantity", "3"), [], 1);
  __objc("UITextField", "- resignFirstResponder", field("social.pinterest", "Pinterest profile", ""), [], 1);
  __objc("UITextField", "- resignFirstResponder", field("reset.email", "비밀번호 재설정 메일 주소", ""), [], 1);
  __objc("UITextField", "- resignFirstResponder", field("payment.card", "Credit card number", "4242"), [], 1);
  __objc("UITextField", "- resignFirstResponder", field("payment.cardnumber", "", "", "creditCardNumber"), [], 1);
});
""")

# P13 E2: card-field 는 text_fields_android 와 같은 조건(카드 종류 + 마스킹 입력 아님 = isSecureTextEntry 아님)에서만 낸다. 비밀 힌트가 섞이면(Card PIN)
# 비밀 필드가 이기고, 보안 입력 카드 필드(CVV)와 보안 입력 해제 토글(Android 표시 전환과 같은 취급)에는 card-field 가 없으며, 입력값이
# 카드 번호 형태여도 카드 필드로 남는다(표시는 관례). 포커스 획득 이벤트도 같은 규칙. 입력값 원문은 송신하지 않는다(LEAK_PROBES)
SCENARIOS["text_fields_ios:card"] = dict(
    script="text_fields_ios", stage="late", wait=0.4, min_events=8,
    expect={"text-field", "cache-eligible", "card-field", "secure", "sensitive-field", "sensitive-field-cache-eligible", "sensitive-field-unmasked", "unmask-toggle"},
    expect_args={"hint=card", "hint=secret", "shape=card"},
    tags_by_arg={"id=payment.cvv": {"text-field", "cache-eligible", "card-field"},
                 "id=payment.holder": {"text-field", "cache-eligible", "card-field"},
                 "id=payment.focus": {"text-field", "cache-eligible", "card-field"},
                 "id=door.keycard": {"text-field", "cache-eligible"},
                 "id=payment.cvv.secure": {"text-field", "secure", "sensitive-field"},
                 "id=payment.cardpin": {"text-field", "cache-eligible", "sensitive-field", "sensitive-field-cache-eligible", "sensitive-field-unmasked"},
                 "id=payment.typed": {"text-field", "cache-eligible", "card-field"},
                 "id=payment.toggle": {"text-field", "unmask-toggle"}}, run=r"""
__run(function () {
  function field(id, placeholder, text, secure) {
    return {cls: "UITextField", m: {isSecureTextEntry: secure ? 1 : 0, autocorrectionType: secure ? 1 : 0, spellCheckingType: 0, textContentType: null, keyboardType: 4,
      placeholder: placeholder, accessibilityIdentifier: id, accessibilityLabel: null, text: text}};
  }
  __objc("UITextField", "- resignFirstResponder", field("payment.cvv", "CVV", ""), [], 1);
  __objc("UITextField", "- resignFirstResponder", field("payment.holder", "Cardholder name", "Kim"), [], 1);
  __objc("UITextField", "- becomeFirstResponder", field("payment.focus", "Card number", ""), [], 1);
  __objc("UITextField", "- resignFirstResponder", field("door.keycard", "Keycard", ""), [], 1);
  __objc("UITextField", "- resignFirstResponder", field("payment.cvv.secure", "CVV", "123", true), [], 1);
  __objc("UITextField", "- resignFirstResponder", field("payment.cardpin", "Card PIN", ""), [], 1);
  __objc("UITextField", "- resignFirstResponder", field("payment.typed", "Card number", "4111 1111 1111 1111"), [], 1);
  __objc("UITextField", "- setSecureTextEntry:", field("payment.toggle", "Card number", "", true), [0]);
});
""")

# 리뷰 수정 F-4: 카드 단어(card/cvv/cvc/카드) 전부가 기본 sensitive_hints → 한국어 "카드 번호"·"신용카드번호 입력"·"CVC" 필드도 card-field,
# 비밀 단어가 함께 있으면("카드 비밀번호") 비밀 필드가 이긴다 (종전: 카드·cvc 가 기본 힌트에 없어 일반 필드로 수집)
SCENARIOS["text_fields_ios:korean"] = dict(
    script="text_fields_ios", stage="late", wait=0.4, min_events=4,
    expect={"text-field", "cache-eligible", "card-field", "sensitive-field", "sensitive-field-cache-eligible", "sensitive-field-unmasked"},
    expect_args={"hint=card", "hint=secret"},
    tags_by_arg={"id=pay.card.ko": {"text-field", "cache-eligible", "card-field"},
                 "id=pay.card.ko2": {"text-field", "cache-eligible", "card-field"},
                 "id=pay.cvc": {"text-field", "cache-eligible", "card-field"},
                 "id=pay.cardpw.ko": {"text-field", "cache-eligible", "sensitive-field", "sensitive-field-cache-eligible", "sensitive-field-unmasked"}}, run=r"""
__run(function () {
  function field(id, placeholder) {
    return {cls: "UITextField", m: {isSecureTextEntry: 0, autocorrectionType: 0, spellCheckingType: 0, textContentType: null, keyboardType: 4,
      placeholder: placeholder, accessibilityIdentifier: id, accessibilityLabel: null, text: ""}};
  }
  __objc("UITextField", "- resignFirstResponder", field("pay.card.ko", "카드 번호"), [], 1);
  __objc("UITextField", "- resignFirstResponder", field("pay.card.ko2", "신용카드번호 입력"), [], 1);
  __objc("UITextField", "- resignFirstResponder", field("pay.cvc", "CVC"), [], 1);
  __objc("UITextField", "- resignFirstResponder", field("pay.cardpw.ko", "카드 비밀번호"), [], 1);
});
""")

SCENARIOS["background_snapshot_ios"] = dict(stage="early", wait=0.6, params={"inspect_delay_ms": 100}, expect={"background", "cover-added", "root-hidden", "screenshot-observer", "capture-check"}, cfg=r"""
let calls = 0;
const A = { cls: "UIView", m: { isHidden: 0 } };
const COVER = { cls: "UIVisualEffectView", m: { isHidden: 0 } };
const ROOTVIEW = { cls: "UIView", m: { isHidden: function () { return calls > 1 ? 1 : 0; }, alpha: 1 } };
const WIN = { cls: "UIWindow", m: { isHidden: 0, subviews: function () { calls++; return { cls: "NSArray", items: calls > 1 ? [A, COVER] : [A] }; },
  rootViewController: { cls: "UIViewController", m: { view: ROOTVIEW } } } };
return { appClasses: { "DemoApp.SceneDelegate": ["sceneDidEnterBackground:"] },
  classMethods: { UIApplication: { sharedApplication: { cls: "UIApplication", m: { windows: { cls: "NSArray", items: [WIN] } } } } } };
""", run=r"""
__run(function () {
  __objc("DemoApp.SceneDelegate", "- sceneDidEnterBackground:", {cls: "DemoApp.SceneDelegate"}, [{cls: "UIWindowScene"}]);
  __objc("NSNotificationCenter", "- addObserver:selector:name:object:", {cls: "NSNotificationCenter"}, [{cls: "DemoApp.Observer"}, null, "UIApplicationUserDidTakeScreenshotNotification", null]);
  __objc("UIScreen", "- isCaptured", {cls: "UIScreen"}, [], 0);
});
""")

SCENARIOS["enforced_update_ios"] = dict(stage="late", wait=0.4, expect={"lookup", "store-redirect"}, cfg=r"""
globalThis.__MB = { cls: "NSBundle" };
return { classMethods: { NSBundle: { mainBundle: globalThis.__MB } } };
""", run=r"""
__run(function () {
  __objc("NSBundle", "- objectForInfoDictionaryKey:", globalThis.__MB, ["CFBundleShortVersionString"], {cls: "NSString", str: "1.2.3"});
  const req = {cls: "NSURLRequest", m: {URL: {cls: "NSURL", url: "https://itunes.apple.com/lookup?bundleId=com.example.demoapp"}}};
  __objc("__NSCFLocalDataTask", "- resume", {cls: "__NSCFLocalDataTask", m: {currentRequest: req, originalRequest: req}}, []);
  __objc("UIApplication", "- openURL:options:completionHandler:", {cls: "UIApplication"}, [{cls: "NSURL", url: "itms-apps://apps.apple.com/app/id1234567890"}, null, null]);
  __objc("SKStoreProductViewController", "- loadProductWithParameters:completionBlock:", {cls: "SKStoreProductViewController"}, [{cls: "NSDictionary", dict: {id: "1234567890"}}, null]);
});
""")

SCENARIOS["jailbreak_detection_ios"] = dict(stage="late", wait=1.4, params={"summary_seconds": 1}, files={"jb_checks.txt"},
    expect={"jb-check", "jb-check-file", "jb-check-symlink", "jb-check-url", "jb-check-fork", "jb-check-write", "jb-check-dyld", "jb-check-dlopen", "jb-check-sysctl", "frida-port-check"}, run=r"""
__run(function () {
  __objc("NSFileManager", "- fileExistsAtPath:", {cls: "NSFileManager"}, ["/Applications/Cydia.app"], 0);
  __c("stat", [__cstr("/bin/bash"), Memory.alloc(256)], -1);
  __c("access", [__cstr("/var/jb/usr/bin/ssh"), 0], -1);
  __c("lstat", [__cstr("/Applications"), Memory.alloc(256)], 0);
  __objc("UIApplication", "- canOpenURL:", {cls: "UIApplication"}, [{cls: "NSURL", url: "cydia://package/com.example.package"}], 0);
  __c("fork", [], -1);
  __objc("NSString", "- writeToFile:atomically:encoding:error:", {cls: "__NSCFString", str: "jb"}, ["/private/jailbreak.txt", 1, 4, null], 0);
  __c("_dyld_image_count", [], 300);
  __c("getenv", [__cstr("DYLD_INSERT_LIBRARIES")], 0);
  __c("dlopen", [__cstr("/usr/lib/libsubstrate.dylib"), 1], 0);
  const mib = Memory.alloc(16); mib.writeS32(1); mib.add(4).writeS32(14); mib.add(8).writeS32(0);
  __c("sysctl", [mib, 3, null, Memory.alloc(8), null, 0], 0);
  __c("connect", [5, __bytes([16, 2, 0x69, 0xa2, 127, 0, 0, 1, 0,0,0,0,0,0,0,0]), 16], -1);
  __objc("DTTJailbreakDetection", "+ isJailbroken", {cls: "DTTJailbreakDetection"}, [], 0);
});
""")

SCENARIOS["virtual_device_ios"] = dict(stage="late", wait=0.5, expect={"vd-check", "vd-check-env", "vd-check-file", "vd-check-attest", "vd-check-nfc", "vd-check-sysctl", "vd-check-gpu", "vd-check-bt",
                                                                "vd-check-camera"}, run=r"""
__run(function () {
  __c("getenv", [__cstr("SIMULATOR_DEVICE_NAME")], 0);
  __c("stat", [__cstr("/usr/libexec/corelliumd"), Memory.alloc(256)], -1);
  __objc("DCAppAttestService", "- isSupported", {cls: "DCAppAttestService"}, [], 1);
  __objc("NFCNDEFReaderSession", "+ readingAvailable", {cls: "NFCNDEFReaderSession"}, [], 1);
  const len = Memory.alloc(8); len.writeU64(16);
  __c("sysctlbyname", [__cstr("hw.machine"), __cstr("x86_64"), len, null, 0], 0);
  __c("MTLCreateSystemDefaultDevice", [], 0);
  __objc("CBCentralManager", "- initWithDelegate:queue:", {cls: "CBCentralManager"}, [null, null], 1);
  __objc("AVCaptureDevice", "+ defaultDeviceWithMediaType:", {cls: "AVCaptureDevice"}, ["vide"], 0);
  __objc("UIDevice", "- model", {cls: "UIDevice"}, [], {cls: "NSString", str: "iPhone"});
});
""")

SCENARIOS["debugger_detection_ios"] = dict(stage="late", wait=0.4, expect={"dbg-check", "dbg-check-ptrace", "dbg-check-ptrace-dlsym", "dbg-check-sysctl", "dbg-check-getppid", "dbg-check-exception-ports"}, run=r"""
__run(function () {
  __c("ptrace", [31, 0, null, 0], 0);
  __c("dlsym", [ptr(1), __cstr("ptrace")], 1);
  const mib = Memory.alloc(16); mib.writeS32(1); mib.add(4).writeS32(14); mib.add(8).writeS32(1); mib.add(12).writeS32(Process.id);
  const kp = Memory.alloc(648);
  __c("sysctl", [mib, 4, kp, Memory.alloc(8), null, 0], 0);
  __c("getppid", [], 1);
  __c("task_get_exception_ports", [1, 0x1e, null, null, null, null, null], 0);
  __c("isatty", [0], 0);
});
""")

SCENARIOS["protected_resources_ios"] = dict(stage="late", wait=0.4, expect={"protected-resource", "purpose-key-present", "purpose-key-missing", "sdk-caller"}, cfg=r"""
return { classMethods: { NSBundle: { mainBundle: { cls: "NSBundle", m: { infoDictionary: { cls: "NSDictionary", dict: { NSCameraUsageDescription: "QR 코드 촬영",
  NSLocationWhenInUseUsageDescription: "주변 매장 검색", CFBundleName: "Demo" } } } } } } };
""", run=r"""
__run(function () {
  __objc("CLLocationManager", "- requestWhenInUseAuthorization", {cls: "CLLocationManager"}, []);
  __objc("CLLocationManager", "- requestAlwaysAuthorization", {cls: "CLLocationManager"}, []);
  __objc("AVCaptureDevice", "+ requestAccessForMediaType:completionHandler:", {cls: "AVCaptureDevice"}, ["vide", null]);
  globalThis.__callerKind = "sdk";
  __objc("CNContactStore", "- requestAccessForEntityType:completionHandler:", {cls: "CNContactStore"}, [0, null]);
  globalThis.__callerKind = "system";
  __objc("UNUserNotificationCenter", "- requestAuthorizationWithOptions:completionHandler:", {cls: "UNUserNotificationCenter"}, [7, null]);
  globalThis.__callerKind = "app";
  __objc("UNUserNotificationCenter", "- requestAuthorizationWithOptions:completionHandler:", {cls: "UNUserNotificationCenter"}, [7, null]);
});
""")

SCENARIOS["entitlement_apis_ios"] = dict(stage="late", wait=0.4, expect=set(VOCAB["entitlement_apis_ios"]), run=r"""
__run(function () {
  __objc("NSFileManager", "- containerURLForSecurityApplicationGroupIdentifier:", {cls: "NSFileManager"}, ["group.com.example.shared"], {cls: "NSURL", url: "file:///var/mobile/Containers/Shared/AppGroup/X"});
  __objc("NSFileManager", "- URLForUbiquityContainerIdentifier:", {cls: "NSFileManager"}, [null], null);
  __c("SecItemAdd", [{cls: "NSDictionary", dict: {agrp: "ABCDE12345.com.example.shared", svce: "s"}}, null], 0);
  __objc("HKHealthStore", "+ isHealthDataAvailable", {cls: "HKHealthStore"}, [], 1);
  __objc("HMHomeManager", "- init", {cls: "HMHomeManager"}, [], {cls: "HMHomeManager"});
  __objc("NFCNDEFReaderSession", "- initWithDelegate:queue:invalidateAfterFirstRead:", {cls: "NFCNDEFReaderSession"}, [null, null, 1], {cls: "NFCNDEFReaderSession"});
  __objc("NEVPNManager", "+ sharedManager", {cls: "NEVPNManager"}, [], {cls: "NEVPNManager"});
  __objc("UIApplication", "- registerForRemoteNotifications", {cls: "UIApplication"}, []);
  __objc("INInteraction", "- donateInteractionWithCompletion:", {cls: "INInteraction"}, [null]);
  __objc("ASAuthorizationAppleIDProvider", "- createRequest", {cls: "ASAuthorizationAppleIDProvider"}, [], {cls: "ASAuthorizationAppleIDRequest"});
});
""")

SCENARIOS["identifiers_ios"] = dict(stage="late", wait=0.4, expect=set(VOCAB["identifiers_ios"]), run=r"""
__run(function () {
  __objc("ASIdentifierManager", "- advertisingIdentifier", {cls: "ASIdentifierManager"}, [], {cls: "__NSConcreteUUID", uuid: "6D92078A-8246-4BA4-AE5B-76104861E7DC"});
  __objc("ATTrackingManager", "+ trackingAuthorizationStatus", {cls: "ATTrackingManager"}, [], 3);
  __objc("UIDevice", "- identifierForVendor", {cls: "UIDevice"}, [], {cls: "__NSConcreteUUID", uuid: "11111111-2222-3333-4444-555555555555"});
  __objc("DCDevice", "- generateTokenWithCompletionHandler:", {cls: "DCDevice"}, [null]);
  __objc("NSUUID", "+ UUID", {cls: "NSUUID"}, [], {cls: "__NSConcreteUUID", uuid: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"});
  __objc("NSUserDefaults", "- setObject:forKey:", {cls: "NSUserDefaults"}, ["AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", "install_id"]);
  __objc("CTCarrier", "- carrierName", {cls: "CTCarrier"}, [], "DemoTel");
  __objc("UIDevice", "- name", {cls: "UIDevice"}, [], "Demo iPhone of Hong");
  __c("SecItemAdd", [{cls: "NSDictionary", dict: {agrp: "ABCDE12345.com.example.shared", acct: "device_id", svce: "ids"}}, null], 0);
});
""")

SCENARIOS["sdk_data_ios"] = dict(stage="late", wait=0.4, params={"pii_markers": ["DEMO-MARKER-4242"]}, expect=set(VOCAB["sdk_data_ios"]), run=r"""
__run(function () {
  __objc("FIRAnalytics", "+ logEventWithName:parameters:", {cls: "FIRAnalytics"}, ["purchase", {cls: "NSDictionary", dict: {email: "user@example.com", item: "book"}}]);
  __objc("AppsFlyerLib", "- setCustomerUserID:", {cls: "AppsFlyerLib"}, ["DEMO-MARKER-4242"]);
  __objc("Mixpanel", "- track:properties:", {cls: "Mixpanel"}, ["screen_view", {cls: "NSDictionary", dict: {screen: "home"}}]);
  __objc("SentrySDK", "+ captureMessage:", {cls: "SentrySDK"}, ["card 4111 1111 1111 1111"]);
});
""")


def validate_payload(name: str, message: dict) -> tuple[str, dict]:
    """xraygun.hook/1 송신 메시지 검사 (protocol.parse_message 상한의 자체 복사본) → (kind, payload)."""
    assert message.get("type") == "send", (name, message)
    p = message["payload"]
    assert p["schema"] == "xraygun.hook/1" and p["kind"] in KINDS and p["script"] == name, (name, p)
    assert isinstance(p["seq"], int) and isinstance(p["ts"], (int, float)) and isinstance(p["tid"], int)
    kind = p["kind"]
    if kind == "evidence":
        assert isinstance(p["api"], str) and 0 < len(p["api"]) <= API_LEN + 1, (name, p["api"])
        assert isinstance(p["args"], list) and len(p["args"]) <= ARGS_MAX and all(isinstance(a, str) and len(a) <= ARG_LEN for a in p["args"]), (name, p["args"])
        assert all(TAG_RX.match(t) for t in p.get("tags", [])) and len(p.get("tags", [])) <= TAGS_MAX, (name, p.get("tags"))
        assert all(ITEM_RX.match(i) for i in p.get("items", [])), (name, p.get("items"))
        assert p.get("test") is None or (TEST_RX.match(p["test"]) and p["test"] in MASTG_IDS), (name, p.get("test"))
        assert p.get("ret") is None or (isinstance(p["ret"], str) and len(p["ret"]) <= RET_LEN), (name, p.get("ret"))
        bt = p.get("backtrace", [])
        assert len(bt) <= BACKTRACE_MAX and all(len(b) <= BACKTRACE_LEN + 1 for b in bt), (name, bt)
        if "extra" in p:
            assert isinstance(p["extra"], dict) and len(json.dumps(p["extra"])) <= EXTRA_BYTES, (name, p["extra"])
    elif kind == "file":
        assert FILE_NAME_RX.match(p["name"]) and p["mime"].startswith("text/") and p.get("note"), (name, p)
        assert all(ITEM_RX.match(i) for i in p.get("items", [])) and p.get("test") in MASTG_IDS, (name, p)
    elif kind == "progress":
        assert p["phase"] in PROGRESS_PHASES and (p["phase"] != "hooked" or (isinstance(p["hooked"], int) and isinstance(p["failed"], int))), (name, p)
    elif kind == "hello":
        assert all(k in p for k in ("fridaVersion", "runtime", "pid", "arch", "platform", "deviceNow")), (name, p)
        assert isinstance(p["deviceNow"], (int, float)) and not isinstance(p["deviceNow"], bool), (name, p)
    elif kind == "log":
        assert p["level"] in LOG_LEVELS and isinstance(p["msg"], str) and len(p["msg"]) <= MSG_LEN, (name, p)
    else:
        raise AssertionError((name, "관측 스크립트가 보낼 수 없는 kind", kind))   # finding·verdict 는 관측 모드에서 금지
    return kind, p


@pytest.fixture(scope="module")
def stub_target(frida_target):
    """스텁 브리지 실행 검사용 세션: 리눅스, sleep 자식 프로세스 부착, CModule(TinyCC) 사용 가능일 때만."""
    session, child = frida_target
    if os.environ.get("XRAYGUN_SKIP_REAL_FRIDA") == "1":
        pytest.skip("XRAYGUN_SKIP_REAL_FRIDA=1 → 실행 검사 생략")
    if not sys.platform.startswith("linux"):
        pytest.skip("스텁 브리지(CModule·pthread) 실행 검사는 리눅스 전용")
    if not child:
        pytest.skip("sleep 자식 프로세스 부착 불가 → 실행 검사 생략")
    try:
        probe = session.create_script("new CModule('int xr_probe(void) { return 1; }');", name="cmodule_probe.js")
        probe.load()
        probe.unload()
    except Exception as exc:  # noqa: BLE001 - TinyCC 미탑재 빌드
        pytest.skip(f"CModule 미지원 → 실행 검사 생략: {exc}")
    return session


def header_params(source: str) -> dict:
    values, _d, _u = parse_header(source)
    return json.loads(values.get("params", "{}"))


@pytest.mark.parametrize("key", sorted(SCENARIOS))
def test_scripts_run_under_frida_with_a_stub_objc_bridge(key, stub_target):
    """실제 Frida 17 런타임 + 실제 프리루드 + 스텁 ObjC 브리지: 시나리오가 작업 스레드에서 후킹 대상을 호출하면 콜백이 어휘 태그를 송신하고,
    모든 메시지가 스키마를 지키며, 콜백 오류·비밀 원문 유출이 없다."""
    spec = SCENARIOS[key]
    name = spec.get("script", key)
    src = source_of(name)
    params = header_params(src)
    params.update(spec.get("params", {}))
    init = json.dumps({"params": params, "script": name, "session": "hk-test", "stage": spec.get("stage", "late"), "platform": "ios",
                       "package": "com.example.demoapp", "apiLevel": None, "osVersion": "17.2", "frida": getattr(frida, "__version__", "17"), "maxEvents": 5000, "mask": "full"})
    source = (f"const __XRAYGUN__ = {init};\n" + PRELUDE_PATH.read_text(encoding="utf-8") + "\nglobalThis.__STUB_CFG = (function () {\n" +
              spec.get("cfg", "return {};") + "\n})();\n" + STUB_OBJC_JS + "\n" + src + "\n" + spec.get("run", ""))
    messages: list = []
    script = stub_target.create_script(source, name=f"{name}.js")
    script.on("message", lambda m, d: messages.append(m))
    script.load()
    want_tags, want_files = set(spec["expect"]), set(spec.get("files", set()))
    want_progress = spec.get("progress", "hooked")
    exact: dict[str, set[str]] = spec.get("tags_by_arg", {})      # 인자 → 그 인자를 가진 모든 evidence 의 태그 집합 (합집합 검사 보완)
    tag_sets: dict[str, list[set[str]]] = {}
    items_arg: dict[str, list[str]] = spec.get("items_by_arg", {})   # 인자 → 그 인자를 가진 모든 evidence 의 items 힌트 (항목 라우팅)
    items_api: dict[str, list[str]] = spec.get("items_by_api", {})   # API → 그 API 의 모든 evidence 의 items 힌트
    arg_items: dict[str, list[list[str]]] = {}
    api_items: dict[str, list[list[str]]] = {}
    deadline = time.monotonic() + max(4.0, 3 * float(spec.get("wait", 1.0)))
    tags: set[str] = set()
    args_seen: set[str] = set()
    files: set[str] = set()
    progress: list[str] = []
    evidence = 0
    seen = 0
    settle_until = None
    try:
        while True:
            for m in messages[seen:]:
                if m.get("type") == "error":
                    raise AssertionError((name, "스크립트 미처리 예외", m.get("description"), m.get("lineNumber")))
                payload = m.get("payload") or {}
                if payload.get("stub") == "scenario-error":
                    raise AssertionError((name, "시나리오 오류", payload.get("error")))
                if "schema" in payload and "args" in payload and "api" not in payload:
                    raise AssertionError((name, "api 없는 evidence", payload))
                kind, p = validate_payload(name, m)
                if kind == "evidence":
                    evidence += 1
                    tags.update(p.get("tags", []))
                    args_seen.update(p.get("args", []))
                    for arg in p.get("args", []):
                        if arg in exact:
                            tag_sets.setdefault(arg, []).append(set(p.get("tags", [])))
                        if arg in items_arg:
                            arg_items.setdefault(arg, []).append(list(p.get("items", [])))
                    if p["api"] in items_api:
                        api_items.setdefault(p["api"], []).append(list(p.get("items", [])))
                    blob = json.dumps([p["args"], p.get("ret")], ensure_ascii=False)
                    leaked = [s for s in LEAK_PROBES if s in blob]
                    assert not leaked, (name, "비밀 원문 유출", leaked, p["api"], blob[:200])
                    assert set(p.get("tags", [])) <= VOCAB[name] | COMMON_TAGS, (name, p.get("tags"))
                elif kind == "file":
                    files.add(p["name"])
                elif kind == "progress":
                    progress.append(p["phase"])
                elif kind == "log" and p["level"] in ("warn", "error"):
                    assert "콜백 오류" not in p["msg"] and "후킹 실패" not in p["msg"] and "callback error" not in p["msg"], (name, p["msg"])
            seen = len(messages)
            done = (want_tags <= tags and want_files <= files and progress[-1:] == [want_progress] and evidence >= spec.get("min_events", 0)
                    and set(exact) <= set(tag_sets) and set(items_arg) <= set(arg_items) and set(items_api) <= set(api_items))
            now = time.monotonic()
            if done and settle_until is None:
                settle_until = now + 0.1
            if (settle_until is not None and now >= settle_until) or now > deadline:
                break
            time.sleep(0.02)
    finally:
        script.unload()
    assert want_tags <= tags, (key, sorted(want_tags - tags), sorted(tags))
    assert not (tags & set(spec.get("forbid", ()))), (key, sorted(tags & set(spec.get("forbid", ()))))      # 오탐 시나리오: 금지 태그 부재
    assert set(spec.get("expect_args", ())) <= args_seen, (key, sorted(set(spec.get("expect_args", ())) - args_seen))
    for arg, want in exact.items():                                  # 이벤트 단위: 어느 필드가 어떤 태그를 냈는지 (합집합으로는 구분 불가)
        got = tag_sets.get(arg, [])
        assert got and all(t == set(want) for t in got), (key, arg, sorted(want), [sorted(t) for t in got])
    for label, want, seen_items in [(a, w, arg_items.get(a, [])) for a, w in items_arg.items()] + [(a, w, api_items.get(a, [])) for a, w in items_api.items()]:
        assert seen_items and all(got == list(want) for got in seen_items), (key, label, want, seen_items)   # 항목 라우팅: 이벤트마다 같은 힌트
    assert want_files <= files, (key, sorted(want_files - files))
    assert progress and progress[-1] == want_progress, (key, progress)
    assert evidence >= spec.get("min_events", 0), (key, evidence)


def _stub_evidence(stub_target, name: str, run: str, *, count: int, stage: str = "late", wait: float = 4.0) -> list[dict]:
    """스텁 ObjC 브리지 + 실제 프리루드로 스크립트를 적재하고 시나리오를 실행해 evidence count 건을 모은다 (모든 메시지 스키마 검사 포함).
    SCENARIOS 표(소유 24개 스크립트 어휘 검사) 밖의 1차 스크립트 실행 검사용."""
    src = source_of(name)
    init = json.dumps({"params": header_params(src), "script": name, "session": "hk-test", "stage": stage, "platform": "ios", "package": "com.example.demoapp",
                       "apiLevel": None, "osVersion": "17.2", "frida": getattr(frida, "__version__", "17"), "maxEvents": 5000, "mask": "full"})
    source = (f"const __XRAYGUN__ = {init};\n" + PRELUDE_PATH.read_text(encoding="utf-8") + "\nglobalThis.__STUB_CFG = (function () {\nreturn {};\n})();\n" +
              STUB_OBJC_JS + "\n" + src + "\n" + run)
    messages: list = []
    script = stub_target.create_script(source, name=f"{name}.js")
    script.on("message", lambda m, d: messages.append(m))
    script.load()
    deadline = time.monotonic() + wait
    try:
        while time.monotonic() < deadline:
            if sum(1 for m in list(messages) if (m.get("payload") or {}).get("kind") == "evidence") >= count:
                time.sleep(0.1)
                break
            time.sleep(0.02)
    finally:
        script.unload()
    evidence: list[dict] = []
    for m in messages:
        assert m.get("type") != "error", (name, m.get("description"), m.get("lineNumber"))
        assert (m.get("payload") or {}).get("stub") != "scenario-error", m.get("payload")
        kind, p = validate_payload(name, m)
        if kind == "evidence":
            evidence.append(p)
        elif kind == "log":
            assert p["level"] not in ("warn", "error"), (name, p["msg"])
    return evidence


# ---------------------------------------------------------------------------- 실행 검사: node 용 Frida 대체 + 같은 스텁 브리지 (mask_mode off 와 full 비교)

NODE = shutil.which("node")
NODE_FRIDA_JS = r"""
// 스텁 브리지가 쓰는 Frida API 만 흉내 낸다: 메모리는 Buffer 하나, 네이티브 함수는 주소로 구분, 시간은 가상 시계
const fs = require("fs"), crypto = require("crypto"), vm = require("vm");
const BASE = 0x10000000n, FN = 0x700000000n, MEM = Buffer.alloc(16 * 1024 * 1024);
let top = 64;
let tid = 1;
const attached = {}, natives = {}, sent = [];
class NativePointer {
  constructor(v) { this.v = BigInt.asUintN(64, v instanceof NativePointer ? v.v : BigInt(v)); }
  get o() { const o = Number(this.v - BASE); if (o < 0 || o >= MEM.length) throw new Error("access violation accessing " + this); return o; }
  isNull() { return this.v === 0n; }
  add(n) { return new NativePointer(this.v + new NativePointer(n).v); }
  sub(n) { return new NativePointer(this.v - new NativePointer(n).v); }
  and(n) { return new NativePointer(this.v & new NativePointer(n).v); }
  strip() { return this; }
  equals(p) { return this.v === new NativePointer(p).v; }
  compare(p) { const d = this.v - new NativePointer(p).v; return d < 0n ? -1 : d > 0n ? 1 : 0; }
  toInt32() { return Number(BigInt.asIntN(32, this.v)); }
  toUInt32() { return Number(BigInt.asUintN(32, this.v)); }
  toString(r) { return r === undefined ? "0x" + this.v.toString(16) : this.v.toString(r); }
  toJSON() { return this.toString(); }
  readPointer() { return new NativePointer(MEM.readBigUInt64LE(this.o)); }
  writePointer(p) { MEM.writeBigUInt64LE(new NativePointer(p).v, this.o); return this; }
  readU8() { return MEM.readUInt8(this.o); }
  readU16() { return MEM.readUInt16LE(this.o); }
  readU32() { return MEM.readUInt32LE(this.o); }
  readS32() { return MEM.readInt32LE(this.o); }
  readS64() { return Number(MEM.readBigInt64LE(this.o)); }
  readU64() { return Number(MEM.readBigUInt64LE(this.o)); }
  writeU32(n) { MEM.writeUInt32LE(n >>> 0, this.o); return this; }
  writeU64(n) { MEM.writeBigUInt64LE(BigInt(n), this.o); return this; }
  writeS32(n) { MEM.writeInt32LE(n, this.o); return this; }
  writeU8(n) { MEM.writeUInt8(n, this.o); return this; }
  readByteArray(n) { const o = this.o; return Uint8Array.from(MEM.subarray(o, o + n)).buffer; }
  writeByteArray(a) { MEM.set(a instanceof ArrayBuffer ? new Uint8Array(a) : a, this.o); return this; }
  readUtf8String(n) { if (this.isNull()) return null; const o = this.o; let e = o; const m = n === undefined || n < 0 ? MEM.length : o + n; while (e < m && MEM[e] !== 0) e++; const s = MEM.subarray(o, e).toString("utf8"); if (s.indexOf("�") >= 0) throw new Error("can't decode byte"); return s; }
  readCString(n) { return this.isNull() ? null : (function (p) { const o = p.o; let e = o; const m = n === undefined || n < 0 ? MEM.length : o + n; while (e < m && MEM[e] !== 0) e++; return MEM.subarray(o, e).toString("utf8"); })(this); }
}
Object.assign(globalThis, {
  NativePointer: NativePointer, NULL: new NativePointer(0), ptr: function (v) { return new NativePointer(v); }, Frida: { version: "17" }, Script: { runtime: "QJS" },
  Memory: {
    alloc: function (n) { const p = new NativePointer(BASE + BigInt(top)); top += (Number(n) + 47) & ~15; return p; },
    allocUtf8String: function (s) { const b = Buffer.from(String(s) + "\0", "utf8"); const p = Memory.alloc(b.length); p.writeByteArray(b); return p; }
  },
  CModule: function () { const m = { run_on_thread: new NativePointer(FN - 16n) }; for (let i = 0; i < 1200; i++) m["f" + i] = new NativePointer(FN + BigInt(i * 16)); return m; },
  NativeCallback: function (fn) { const p = new NativePointer(FN + 0x100000n + BigInt(16 * Object.keys(natives).length)); natives[p.toString()] = fn; return p; },
  NativeFunction: function (p) {
    return function () {
      const a = Array.prototype.slice.call(arguments);
      if (p.v === FN - 16n) { tid = 77; try { natives[a[0].toString()](); } finally { tid = 1; } return; }
      const ls = attached[p.toString()] || [], ctx = ls.map(function () { return { context: {}, returnAddress: new NativePointer(0x100010), threadId: tid }; });
      const args = a.map(function (x) { return new NativePointer(x); });
      ls.forEach(function (l, i) { if (l.onEnter) l.onEnter.call(ctx[i], args); });
      const r = new NativePointer(a[12] === undefined ? 0 : a[12]); r.replace = function () {};
      ls.forEach(function (l, i) { if (l.onLeave) l.onLeave.call(ctx[i], r); });
      return r;
    };
  },
  Interceptor: { attach: function (p, l) { const k = p.toString(); (attached[k] = attached[k] || []).push(l); return { detach: function () { attached[k].splice(attached[k].indexOf(l), 1); } }; }, flush: function () {} },
  Module: { findGlobalExportByName: function () { return null; } },
  Process: { pointerSize: 8, arch: "arm64", platform: "darwin", id: 1, getCurrentThreadId: function () { return tid; }, enumerateModules: function () { return []; } },
  Thread: { backtrace: function () { return []; } }, Backtracer: { ACCURATE: 0, FUZZY: 1 },
  DebugSymbol: { fromAddress: function (a) { return String(a); } },
  Checksum: { compute: function (alg, v) { return crypto.createHash(alg).update(typeof v === "string" ? v : Buffer.from(v)).digest("hex"); } },
  ModuleMap: function () { this.has = function () { return true; }; this.find = function () { return null; }; this.update = function () {}; this.values = function () { return []; }; },
  rpc: { exports: {} }, recv: function () { return { wait: function () {} }; }, Java: { available: false }, Swift: { available: false },
  send: function (m, d) { sent.push(Object.assign({}, m, d ? { data: Buffer.from(d).toString("utf8") } : {})); }
});
let clock = 1700000000000, order = 0, timers = [];
Date.now = function () { return clock; };
function later(fn, ms, every) { const t = { at: clock + Math.max(ms || 0, 1), n: order++, fn: fn, every: every }; timers.push(t); return t; }
globalThis.setTimeout = function (fn, ms) { return later(fn, ms, 0); };
globalThis.setInterval = function (fn, ms) { return later(fn, ms, Math.max(ms, 1)); };
globalThis.clearTimeout = globalThis.clearInterval = function (t) { if (t) t.fn = null; };
function advance(ms) {
  const end = clock + ms;
  for (;;) {
    timers = timers.filter(function (t) { return t.fn; }).sort(function (a, b) { return a.at - b.at || a.n - b.n; });
    const t = timers[0];
    if (!t || t.at > end) break;
    clock = t.at;
    if (t.every) t.at += t.every; else timers.shift();
    t.fn();
  }
  clock = end;
}
vm.runInThisContext(fs.readFileSync(process.argv[2], "utf8"));
advance(Number(process.argv[3]));
process.stdout.write(JSON.stringify(sent));
"""
JWT_DEMO = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl"
# mask_mode off 에서는 보이고 full 에서는 보이지 않아야 하는 시험 값 (SCENARIOS 의 지어낸 값)
OFF_RAW: dict[str, list[str]] = {
    "storage_writes_ios": ["value=482913", "value=hunter22", "value=Zx9TfQ2pL7mN4vB8kQ", "head=password=hunter22&user=demo", "key=6b00"],
    "backup_eligible_ios": ["value=abcd1234"],
    "crypto_params_ios": ["raw=0102030405060708090a0b0c0d0e0f10", "iv=0102030405060708090a0b0c", "iv=09090909"],
    "deeplink_ios": ["demoapp://reset?token=abc123&email=a@b.test", "https://partner.demo.test/share?id=7"],
    "enforced_update_ios": ["lookup?bundleId=com.example.demoapp"],
    "identifiers_ios": ["6D92078A-8246", "11111111-2222", "AAAAAAAA-BBBB", "DemoTel", "custom:Demo iPhone"],
    "network_apis_ios": ["login?user=demo&token=abc", "authHeaders=Authorization=Bearer abcdefghijklmnopqrstuvwxyz"],
    "pasteboard_ios": ["text=Bearer abcdefghijklmnopqrstuvwxyz123456"],
    "sdk_data_ios": ["email=user@example.com", "DEMO-MARKER-4242"],
    "text_fields_ios": ["text=1234", "text=4111 1111 1111 1111", "text=123456"],
    "webview_bridge_ios": ["js=setToken(eyJhbGciOiJIUzI1NiJ9", "keys=action=pay,amount=10"],
}
OFF_SCENARIOS: dict[str, dict] = {
    "keychain_access_ios": dict(raw=["value=Zx9TfQ2pL7mN4vB8kQ", "generic=hex:00ff10", "value=new-pass-1"], run=r"""
__run(function () {
  __c("SecItemAdd", [{cls: "NSDictionary", dict: {class: "genp", svce: "login", acct: "demo", pdmn: "ak", v_Data: {cls: "NSData", text: "Zx9TfQ2pL7mN4vB8kQ"},
    gena: {cls: "NSData", bytes: [0, 255, 16]}}}, null], 0);
  __c("SecItemUpdate", [{cls: "NSDictionary", dict: {class: "genp", svce: "login"}}, {cls: "NSDictionary", dict: {v_Data: {cls: "NSData", text: "new-pass-1"}}}], 0);
});
"""),
    "logging_ios": dict(raw=["session=8f14e45fceea167a5a36dedd4bea2543", "Bearer abcdefghijklmnopqrstuvwxyz0123", "010-1234-5678"], cfg="return { nullExports: { __stdoutp: true, __stderrp: true } };", run=r"""
__run(function () {
  __c("NSLog", ["auth Bearer abcdefghijklmnopqrstuvwxyz0123"]);
  __c("NSLog", ["call 010-1234-5678"]);
  __c("NSLog", ["plain message"]);
});
__later(100, function () { __c("puts", [__cstr("session=8f14e45fceea167a5a36dedd4bea2543 auth=success")], 0); });
"""),
    "hook_detection_probe_ios": dict(raw=["Zx9TfQ2pL7mN4vB8kQ", "key=01020304", "in=706179", "이체 확인 010-1234-5678", "https://api.demo.test/v1?sig=abc-1"], run=r"""
__run(function () {
  const moved = Memory.alloc(8); moved.writeU64(3);
  __c("SecItemAdd", [{cls: "NSDictionary", dict: {svce: "login", secret: "Zx9TfQ2pL7mN4vB8kQ"}}, null], 0);
  __c("CCCrypt", [0, 0, 1, __bytes([1,2,3,4]), 4, null, __bytes([112,97,121]), 3, __bytes([170,187,204]), 3, moved], 0);
  __objc("LAContext", "- evaluatePolicy:localizedReason:reply:", {cls: "LAContext"}, [2, "이체 확인 010-1234-5678", null]);
  __objc("NSURLSession", "- dataTaskWithRequest:completionHandler:", {cls: "NSURLSession"}, [{cls: "NSURLRequest", m: {URL: {cls: "NSURL", url: "https://api.demo.test/v1?sig=abc-1", m: {host: "api.demo.test"}}}}, null]);
});
"""),
    "storage_writes_ios:realm": dict(raw=["key=0a0b0c0d"], run=r"""
__run(function () { __objc("RLMRealmConfiguration", "- setEncryptionKey:", {cls: "RLMRealmConfiguration"}, [{cls: "NSData", bytes: [10, 11, 12, 13]}]); });
"""),
    "webview_bridge_ios:text": dict(raw=["text=pay:482913"], stage="early", cfg="""
return { appClasses: { "DemoApp.BridgeHandler": ["userContentController:didReceiveScriptMessage:"] } };
""", run=r"""
__run(function () {
  __objc("DemoApp.BridgeHandler", "- userContentController:didReceiveScriptMessage:", {cls: "DemoApp.BridgeHandler"}, [{cls: "WKUserContentController"},
    {cls: "WKScriptMessage", m: {name: "nativeBridge", body: "pay:482913", frameInfo: {cls: "WKFrameInfo", m: {isMainFrame: 1}}}}]);
});
"""),
}


def run_in_node(tmp_path: Path, name: str, spec: dict, mask: str) -> list[dict]:
    src = source_of(name)
    init = {"params": {**header_params(src), **spec.get("params", {})}, "script": name, "session": "hk-test", "stage": spec.get("stage", "late"), "platform": "ios",
            "package": "com.example.demoapp", "apiLevel": None, "osVersion": "17.2", "frida": "17", "maxEvents": 5000, "mask": mask}
    shim, bundle = tmp_path / "frida_node.js", tmp_path / f"bundle_{mask}.js"
    shim.write_text(NODE_FRIDA_JS, encoding="utf-8")
    bundle.write_text(f"const __XRAYGUN__ = {json.dumps(init)};\n" + PRELUDE_PATH.read_text(encoding="utf-8") + "\nglobalThis.__STUB_CFG = (function () {\n" +
                      spec.get("cfg", "return {};") + "\n})();\n" + STUB_OBJC_JS + "\n" + src + "\n" + spec["run"], encoding="utf-8")
    proc = subprocess.run([NODE, str(shim), str(bundle), str(int(1000 * spec.get("wait", 1)) + 500)], capture_output=True, encoding="utf-8", timeout=60)
    assert proc.returncode == 0, (name, proc.stdout[:500], proc.stderr[:1500])
    return json.loads(proc.stdout)


@pytest.mark.skipif(NODE is None, reason="node 없음 → 스크립트 실행 검사 생략")
@pytest.mark.parametrize("key", sorted(SCENARIOS) + sorted(OFF_SCENARIOS))
def test_mask_mode_off_shows_the_original_values_with_the_same_judgement(tmp_path, key):
    """mask_mode off: 값은 원문 그대로 표시, 이벤트 수·API·태그·항목·테스트 ID 는 full 과 같다 (판단 근거는 표시 방식과 무관)."""
    spec = SCENARIOS.get(key) or OFF_SCENARIOS[key]
    name = spec.get("script", key.split(":")[0])
    full, off = run_in_node(tmp_path, name, spec, "full"), run_in_node(tmp_path, name, spec, "off")

    def judged(sent: list[dict]) -> list[tuple]:
        return [(m.get("kind"), m.get("api"), m.get("tags"), m.get("items"), m.get("test"), m.get("status")) for m in sent]

    assert judged(off) == judged(full), key
    assert not [m for m in off + full if m.get("stub") or (m.get("kind") == "log" and m.get("level") in ("warn", "error"))], key
    assert set(spec.get("expect", ())) <= {t for m in off for t in m.get("tags") or []}, key
    shown, hidden = (json.dumps([m for m in sent if m.get("kind") in ("evidence", "file")], ensure_ascii=False) for sent in (off, full))
    for value in spec.get("raw", OFF_RAW.get(key, ())):
        assert value in shown, (key, value, shown[:1500])
        assert value not in hidden, (key, value)
    assert not [s for s in LEAK_PROBES if s in hidden], key
    assert "<masked:" not in shown and "<marker:" not in shown and "자리>" not in shown, key


@pytest.mark.skipif(NODE is None, reason="node 없음 → 스크립트 실행 검사 생략")
def test_mask_mode_off_shows_the_raw_key_after_many_distinct_keys(tmp_path):
    """키 원문 표가 256개에서 멈춰 메시지마다 새 키를 쓰는 앱의 257번째 키부터 해시 접두만 보이던 결함."""
    spec = dict(stage="late", wait=1, params={"rate": 5000}, run=r"""
__run(function () {
  for (let i = 0; i < 300; i++) {
    const key = [i & 255, i >> 8]; while (key.length < 16) key.push(7);
    __c("CCCrypt", [0, 0, 1, __bytes(key), 16, __bytes([1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]), null, 0, null, 0, null, 0], 0);
  }
});
""")
    full, off = ([m for m in run_in_node(tmp_path, "crypto_params_ios", spec, mode) if m.get("kind") == "evidence"] for mode in ("full", "off"))
    assert len(off) == len(full) == 600 and [m["tags"] for m in off] == [m["tags"] for m in full]
    keys = [next(a for a in m["args"] if a.startswith("key=")) for m in off]
    assert not [k for k in keys if " raw=" not in k] and keys[-1].endswith(" raw=2b01" + "07" * 14) and "raw=" not in json.dumps(full)


@pytest.mark.skipif(NODE is None, reason="node 없음 → 스크립트 실행 검사 생략")
def test_mask_mode_off_keeps_every_name_and_value_of_a_long_list(tmp_path):
    """이름=값 목록이 인자 1개의 256자 절단을 넘으면 뒤 항목의 이름과 값이 함께 사라지던 결함: off 는 여러 인자로 나눈다."""
    token = "Zx9TfQ2pL7mN4vB8kQ"
    values = {f"field_number_{i}": f"value-{i}-" + "x" * 40 for i in range(9)} | {"auth_token": token}
    headers = {"Authorization": "Bearer " + "a1B2" * 36, "Cookie": "sid=" + "c3D4" * 36, "X-Api-Key": token}
    bridge = dict(stage="early", wait=1, cfg="""
return { appClasses: { "DemoApp.BridgeHandler": ["userContentController:didReceiveScriptMessage:"] } };
""", run="""
__run(function () {
  __objc("DemoApp.BridgeHandler", "- userContentController:didReceiveScriptMessage:", {cls: "DemoApp.BridgeHandler"}, [{cls: "WKUserContentController"},
    {cls: "WKScriptMessage", m: {name: "nativeBridge", body: {cls: "NSDictionary", dict: %s}, frameInfo: {cls: "WKFrameInfo", m: {isMainFrame: 1}}}}]);
});
""" % json.dumps(values))
    request = dict(stage="late", wait=1, run="""
__run(function () {
  const request = {cls: "NSURLRequest", m: {URL: {cls: "NSURL", url: "https://api.demo.test/v1"}, HTTPMethod: "GET", allHTTPHeaderFields: {cls: "NSDictionary", dict: %s}}};
  __objc("NSURLSessionTask", "- resume", {cls: "NSURLSessionTask", m: {currentRequest: request, originalRequest: request}}, []);
});
""" % json.dumps(headers))
    for name, spec, expected, tag in (("webview_bridge_ios", bridge, values, "bridge"), ("network_apis_ios", request, headers, "auth-header")):
        full, off = ([m for m in run_in_node(tmp_path, name, spec, mode) if tag in (m.get("tags") or [])] for mode in ("full", "off"))
        assert [(m["api"], m["tags"]) for m in off] == [(m["api"], m["tags"]) for m in full] and len(off) == 1, name
        args = off[0]["args"]
        assert all(f"{k}={v}" in "\n".join(args) for k, v in expected.items()), (name, args)
        assert len(args) <= 32 and max(len(a) for a in args) <= 256 and token not in json.dumps(full), name


KEYCHAIN_CONDITION_ITEMS, KEYCHAIN_STORAGE_ITEMS = ["STORAGE-05", "STORAGE-01", "CRYPTO-12"], ["STORAGE-05", "STORAGE-01"]
KEYCHAIN_RUN = r"""
__run(function () {
  __c("SecItemCopyMatching", [{cls: "NSDictionary", dict: {class: "genp", svce: "auth", u_OpPrompt: "인증", r_Data: 1}}, null], 0);
  __c("SecItemCopyMatching", [{cls: "NSDictionary", dict: {class: "genp", svce: "plain"}}, null], 0);
  __c("SecAccessControlCreateWithFlags", [null, "aku", 8, null], 1);
  __c("SecItemAdd", [{cls: "NSDictionary", dict: {class: "genp", svce: "bio", pdmn: "aku", accc: {cls: "SecAccessControl"}}}, null], 0);
  __c("SecItemAdd", [{cls: "NSDictionary", dict: {class: "genp", svce: "ctx", pdmn: "aku", u_AuthCtx: {cls: "LAContext"}}}, null], 0);
  __c("SecItemAdd", [{cls: "NSDictionary", dict: {class: "genp", svce: "token", pdmn: "ck"}}, null], 0);
  __c("SecItemDelete", [{cls: "NSDictionary", dict: {class: "genp", svce: "token"}}, null], 0);
});
"""


def test_keychain_access_ios_tags_authentication_context_and_routes_only_key_usage_conditions_to_crypto12(stub_target):
    """리뷰 수정 F-3 (실제 Frida 17 + 스텁 브리지): 인증 컨텍스트·조작 프롬프트·인증 UI 정책을 붙인 Keychain 조회·기록은 user-presence 와
    authContext= 인자로 기록되고, 사용 조건 태그(keychain-bound·user-presence·secure-enclave)가 있는 이벤트만 CRYPTO-12 힌트를 갖는다
    (일반 조회·기록·삭제는 STORAGE-05/STORAGE-01 만). 배포 CRYPTO-12 스펙으로 평가하면 사용 조건 4건만 집계되고 인증 결속 조회가 증적에 보인다."""
    evidence = _stub_evidence(stub_target, "keychain_access_ios", KEYCHAIN_RUN, count=7)
    by_service = {a.removeprefix("service="): p for p in evidence for a in p["args"] if a.startswith("service=")}
    acl = [p for p in evidence if p["api"] == "SecAccessControlCreateWithFlags"]
    assert len(evidence) == 7 and len(acl) == 1, [(p["api"], p["args"]) for p in evidence]
    auth_read = by_service["auth"]
    assert auth_read["api"] == "SecItemCopyMatching" and auth_read["tags"] == ["keychain", "user-presence", "undetermined"], auth_read      # 이전에 만든 항목: 보호 클래스 미상
    assert auth_read["args"][-1] == "authContext=kSecUseOperationPrompt" and auth_read["items"] == KEYCHAIN_CONDITION_ITEMS
    assert by_service["plain"]["tags"] == ["keychain", "undetermined"] and by_service["plain"]["items"] == KEYCHAIN_STORAGE_ITEMS
    assert not any(a.startswith("authContext=") for a in by_service["plain"]["args"])
    assert acl[0]["tags"] == ["keychain-bound", "user-presence"] and acl[0]["items"] == KEYCHAIN_CONDITION_ITEMS, acl[0]
    assert by_service["bio"]["tags"] == ["keychain", "this-device-only", "keychain-bound", "user-presence"] and by_service["bio"]["items"] == KEYCHAIN_CONDITION_ITEMS
    assert by_service["ctx"]["tags"] == ["keychain", "this-device-only", "user-presence"] and by_service["ctx"]["args"][-1] == "authContext=kSecUseAuthenticationContext"
    assert by_service["ctx"]["items"] == KEYCHAIN_CONDITION_ITEMS
    token = [p for p in evidence if "service=token" in p["args"]]
    assert sorted(p["api"] for p in token) == ["SecItemAdd", "SecItemDelete"] and all(p["items"] == KEYCHAIN_STORAGE_ITEMS for p in token), token
    assert all("인증" not in json.dumps(p, ensure_ascii=False) for p in evidence)             # 프롬프트 문구 등 값은 기록하지 않음 (키 이름만)
    from tests import test_hook_checks as checks
    from tests.fakes import FakeHooksService

    spec = checks.SPECS["CRYPTO-12"]
    svc = FakeHooksService(scripts=["keychain_access_ios"], platform="ios", attached_seconds=300, builtin_names=set(spec["scripts"]) - {"keychain_access_ios"})
    for p in evidence:
        svc.add_event(script="keychain_access_ios", kind="evidence", **{k: p[k] for k in ("api", "args", "ret", "tags", "test", "items", "backtrace") if k in p})
    result = checks.observe(svc, spec, item="CRYPTO-12", platform="ios")
    assert result.status == "review" and result.data["events"] == 4 and result.data["counts"]["review"] == 4, result.summary
    assert result.summary.startswith("Keystore/Keychain 키 생성·사용 조건 호출 4건(") and "user-presence" in result.summary, result.summary
    assert any("authContext=kSecUseOperationPrompt" in line for line in result.evidence), result.evidence
    assert not any("service=plain" in line or "service=token" in line for line in result.evidence), result.evidence


def test_runtime_scenarios_cover_every_script_and_its_whole_vocabulary():
    covered = {spec.get("script", key) for key, spec in SCENARIOS.items()}
    assert covered == set(NAMES)
    for name in NAMES:
        expected = set().union(*(set(spec["expect"]) for key, spec in SCENARIOS.items() if spec.get("script", key) == name))
        assert VOCAB[name] <= expected | ({"sensitive"} if "sensitive" in VOCAB[name] else set()), (name, sorted(VOCAB[name] - expected))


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
        payload = entry["message"]["payload"]
        if payload["kind"] == "evidence" and "api" not in payload:
            assert payload["schema"] == "xraygun.hook/1" and payload["script"] == name
            kinds.append("invalid")
            continue
        kind, p = validate_payload(name, entry["message"])
        kinds.append(kind)
        if kind == "evidence":
            assert set(p.get("tags", [])) <= VOCAB[name] | COMMON_TAGS, (name, p.get("tags"))
            assert p.get("items") and set(p["items"]) <= HEADER_ITEMS[name], (name, p.get("items"))
        elif kind == "file":
            assert isinstance(p["extra"]["text"], str) and p["extra"]["text"] and p["size"] == len(p["extra"]["text"].encode("utf-8"))
    assert kinds[0] == "progress" and "hello" not in kinds and "finding" not in kinds and "verdict" not in kinds
    assert kinds.count("invalid") == 1 and kinds.count("file") == 1 and kinds.count("log") == 1 and kinds.count("evidence") >= 4, kinds


@pytest.mark.parametrize("name", FIXTURES)
def test_fixture_text_holds_raw_fictitious_values_follows_the_writing_rules_and_matches_the_script(name):
    entries = fixture_lines(name)
    for entry in entries:
        for value in strings_of(entry):
            assert_writing_rules(re.sub(r"[A-Za-z0-9_$.:\[\]+-]+!", "", value), (name, value))
            assert "<masked:" not in value and "<marker:" not in value, (name, value)      # 스크립트의 기본 출력(원문)과 같은 형태의 가상 값
    evidence = [e["message"]["payload"] for e in entries if e["message"]["payload"]["kind"] == "evidence" and "api" in e["message"]["payload"]]
    tags = {t for p in evidence for t in p.get("tags", [])}
    assert FIXTURE_TAGS[name] <= tags, (name, sorted(FIXTURE_TAGS[name] - tags))
    source = source_of(name)
    for p in evidence:
        api = p["api"]
        token = re.match(r"^[-+]\[\S+ ([^\]]+)\]$", api)
        needle = token.group(1) if token else api.split("(")[0].split(" ")[0]
        assert needle in source, (name, api, "고정 파일의 API 는 스크립트가 보내는 형태")
    if name == "biometric_ios":
        assert "keychain-bound" not in tags      # AUTH-04 fail 전제: 사용자 존재 플래그 결속 없음
    if name in ("pasteboard_ios", "crypto_params_ios"):
        assert any("text=access_token=" in a or "key=" in a for p in evidence for a in p["args"]), name


@pytest.mark.parametrize("name,item,expected", FIXTURE_VERDICTS, ids=[f"{n}:{i}" for n, i, _e in FIXTURE_VERDICTS])
def test_fixture_events_drive_the_section_7_2_verdicts(name, item, expected):
    from tests import test_hook_checks as checks     # FakeHooksService + hook.observe 만 사용 (xraygun.hooks 미사용)
    svc = checks.fixture_service("ios", name, item)
    result = checks.observe(svc, checks.SPECS[item], item=item, platform="ios")
    assert result.status == expected, (name, item, result.summary)
    assert "→" in result.summary and result.data["events"] >= 1
    assert_writing_rules(result.summary, (name, result.summary))
