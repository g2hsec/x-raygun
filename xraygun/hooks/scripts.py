"""후킹 스크립트 카탈로그 (DESIGN §4.5): 머리말 문법, 이름 정규화, 디렉터리 스캔(크기·mtime 캐시), 내장 카탈로그, 참조 해석,
자동 내장 선택, lint (머리말·구문·Frida 16 전용 API 휴리스틱·모드 규칙), 템플릿 렌더링, hooks/ 디렉터리 안내문.

머리말: 첫 40줄 안의 `// @xraygun key: value` 지시문 (한 줄에 하나, 정규식 해석, `#!` 첫 줄은 건너뜀). 지시문이 전혀 없는 파일은
mode=custom, autorun=true, items=[], bridges=auto 로 받아들이고 이름은 sanitize_name(파일 이름) 으로 만든다 (CodeShare/objection 스니펫
호환). ESM 번들(첫 줄 U+1F4E6 마커)은 머리말을 담을 수 없으므로 `<file>.js.json` 사이드카가 같은 키를 JSON 객체로 전달한다.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass, field
from importlib import resources
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable

from .bridges import BRIDGE_NAMES, ESM_MARKER, is_esm_bundle
from .driver import FridaUnavailable

SCRIPT_MODE_KO = {"observe": "관측", "probe": "프로브", "technique": "우회", "custom": "사용자"}
ORIGIN_KO = {"builtin": "내장", "project": "프로젝트"}
HOOK_MODES = tuple(SCRIPT_MODE_KO)
PLATFORMS = ("android", "ios")
TEMPLATES = ("basic", "java-method", "objc-method", "native-export")
TEMPLATE_PLACEHOLDERS = ("__NAME__", "__PLATFORMS__", "__ITEMS__", "__MODE__")
HEADER_KEYS = ("name", "platforms", "mode", "items", "tests", "autorun", "run_last", "priority", "bridges", "params", "frida",
               "description", "version", "author", "timeout")
HEADER_SCAN_LINES = 40
MAX_SCRIPT_BYTES = 2 * 1024 * 1024
DESCRIPTION_LIMIT = 200
BUILTIN_REF_PREFIX = "builtin:"
HEADER_RX = re.compile(r"^\s*//\s*@xraygun\s+(?P<key>[a-z_]+)\s*:\s*(?P<value>.*?)\s*$")
NAME_RX = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
ITEM_RX = re.compile(r"^(STORAGE|CRYPTO|AUTH|NETWORK|PLATFORM|CODE|RESILIENCE|PRIVACY)-\d{2}$")
TEST_RX = re.compile(r"^MASTG-TEST-\d{4}$")
FRIDA_REQ_RX = re.compile(r"^>=\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?$")
COMPILE_ERROR_RX = re.compile(r"script\(line (\d+)\):\s*(.*)")
OBSERVE_FORBIDDEN_RX = re.compile(r"xr\.finding\(|xr\.verdict\(|[\"']kind[\"']\s*:\s*[\"'](finding|verdict)[\"']")
RECV_WAIT_RX = re.compile(r"\.wait\(\)")
# hooks new 템플릿의 코드 자리표시자(__CLASS__/__METHOD__/__SELECTOR__/__MODULE__/__EXPORT__/__TAG__): 치환하지 않은 스크립트는 구문은 맞지만
# 아무것도 관측하지 못하므로 lint 오류로 막는다 (E2E-05). 프리루드 초기화 상수와 브리지 전역은 자리표시자가 아니다.
TEMPLATE_PLACEHOLDER_RX = re.compile(r"__[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*__")
PLACEHOLDER_ALLOWED = frozenset({"__XRAYGUN__", "__BRIDGE_GLOBALS__"})
INLINE_COMMENT_RX = re.compile(r"(^|\s)//.*$")
PLACEHOLDER_ISSUE = "템플릿 자리표시자 미치환: {token} → 실제 값으로 교체 후 재검사"

# Frida 16 → 17 호환 휴리스틱 (R1 §6.2/§7.4). (정규식, 메시지 템플릿) — {m} 은 일치한 API 이름.
# 왼쪽 경계 (?<![\w$.]) : 전역 Module·Memory·TextDecoder 등만 잡고 libcModule.getExportByName·myMemory.readU32·obj.fetch 같은
# 식별자·속성 접근(Frida 17 에서도 올바른 코드)은 제외한다
_NOT_MEMBER = r"(?<![\w$.])"
FRIDA16_HINTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(_NOT_MEMBER + r"Module\.(getExportByName|findExportByName|ensureInitialized|findBaseAddress|getBaseAddress|enumerateExports|"
                r"enumerateImports|enumerateSymbols|getSymbolByName|findSymbolByName)\s*\("),
     "Frida 16 전용 API 사용 (Module.{m}) → Process.getModuleByName(...).{m} 또는 Module.findGlobalExportByName 로 변경 권고"),
    (re.compile(_NOT_MEMBER + r"Memory\.((?:read|write)[A-Z]\w*)\("),
     "Frida 16 전용 API 사용 (Memory.{m}) → NativePointer 메서드(ptr.readU32() 등) 사용"),
    (re.compile(r"\.(enumerate\w+Sync)\("),
     "Frida 16 전용 API 사용 ({m}) → 배열을 반환하는 enumerate*() 호출로 변경 권고"),
    (re.compile(r"(?<![\w$])(enumerateModules)\(\s*\{"),
     "Frida 16 전용 API 사용 (콜백형 {m}) → Process.enumerateModules() 배열 사용"),
    (re.compile(_NOT_MEMBER + r"\b(TextDecoder|TextEncoder|atob|btoa|fetch|structuredClone)\b"),
     "GumJS 미지원 전역 ({m}) → NativePointer 읽기 API 또는 수동 변환 사용"),
)


@dataclass
class LintIssue:
    level: str                 # error | warning | info
    line: int | None
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class LintResult:
    name: str
    path: str
    ok: bool
    issues: list[LintIssue]
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "path": self.path, "ok": self.ok, "issues": [i.to_dict() for i in self.issues], "sha256": self.sha256}


@dataclass
class ScriptMeta:
    """스크립트 1개의 머리말·파일 정보 (§4.12 ScriptMeta). source/size/mtime_ns 는 런타임용이며 to_dict 에 들어가지 않는다."""

    name: str
    path: str
    origin: str = "project"                     # builtin | project
    platforms: list[str] = field(default_factory=lambda: list(PLATFORMS))
    mode: str = "custom"                        # observe | probe | technique | custom
    items: list[str] = field(default_factory=list)
    tests: list[str] = field(default_factory=list)
    autorun: bool = True
    run_last: bool = False
    priority: int = 50
    bridges: Any = "auto"                       # "auto" | "none" | [java, objc, swift]
    params: dict[str, Any] = field(default_factory=dict)
    frida: str = ">=17"
    description: str = ""
    version: str = "1"
    author: str = ""
    timeout: int = 30
    is_bundle: bool = False
    sha256: str = ""
    lint: dict[str, int] = field(default_factory=lambda: {"errors": 0, "warnings": 0})
    disabled: bool = False                      # _/. 접두 이름, .disabled 확장자, 크기 초과 → 목록에만 표시, 로드 안 함
    disabled_reason: str | None = None
    source: str = field(default="", repr=False, compare=False)
    size: int = field(default=0, repr=False, compare=False)
    mtime_ns: int = field(default=0, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "path": self.path, "origin": self.origin, "platforms": list(self.platforms), "mode": self.mode,
            "items": list(self.items), "tests": list(self.tests), "autorun": self.autorun, "run_last": self.run_last,
            "priority": self.priority, "bridges": list(self.bridges) if isinstance(self.bridges, list) else self.bridges,
            "params": dict(self.params), "frida": self.frida, "description": self.description, "version": self.version,
            "author": self.author, "timeout": self.timeout, "is_bundle": self.is_bundle, "sha256": self.sha256,
            "lint": dict(self.lint), "disabled": self.disabled, "disabled_reason": self.disabled_reason,
        }

    def applies_to(self, platform: str) -> bool:
        return platform in self.platforms

    def default_autorun(self) -> bool:
        return self.mode in ("observe", "custom")


# ---------------------------------------------------------------------------- 이름·버전 도우미

def sanitize_name(stem: str) -> str:
    """머리말 없는 파일의 이름: 소문자, [a-z0-9_] 외 → _, 연속 _ 축약, 양끝 _ 제거, 숫자 시작이면 s_ 접두, 64자 절단."""
    text = re.sub(r"[^a-z0-9_]", "_", str(stem).lower())
    text = re.sub(r"_+", "_", text).strip("_")
    if not text:
        text = "script"
    if text[0].isdigit():
        text = "s_" + text
    return text[:64].rstrip("_") or "script"


def script_sha256(source: str) -> str:
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def parse_version(text: str) -> tuple[int, ...]:
    parts: list[int] = []
    for piece in re.split(r"[.\-+]", str(text).strip()):
        if piece.isdigit():
            parts.append(int(piece))
        else:
            break
    return tuple(parts) or (0,)


def frida_requirement_ok(requirement: str, version: str | None) -> bool:
    """머리말 frida (`>=17`, `>=17.26`) 와 호스트 버전 비교. 버전을 모르면 통과."""
    if not version:
        return True
    m = FRIDA_REQ_RX.match(str(requirement or ">=17").strip())
    if not m:
        return True
    need = tuple(int(g) for g in m.groups() if g is not None)
    have = parse_version(version)
    have = have + (0,) * (len(need) - len(have))
    return have[:len(need)] >= need


def platforms_from_stem(stem: str) -> list[str]:
    if stem.endswith("_android"):
        return ["android"]
    if stem.endswith("_ios"):
        return ["ios"]
    return list(PLATFORMS)


def _parse_bool(value: str) -> bool | None:
    v = value.strip().lower()
    if v in ("true", "yes", "on", "1"):
        return True
    if v in ("false", "no", "off", "0"):
        return False
    return None


def _parse_list(value: str) -> list[str]:
    return [p.strip() for p in str(value).split(",") if p.strip()]


def parse_params_value(value: str) -> dict[str, Any] | None:
    """params 값: 한 줄 JSON 객체 또는 `k=v;k2=v2` (값은 JSON 으로 해석 가능하면 그 값, 아니면 문자열)."""
    text = str(value).strip()
    if not text:
        return {}
    if text.startswith("{"):
        try:
            data = json.loads(text)
        except ValueError:
            return None
        return data if isinstance(data, dict) else None
    out: dict[str, Any] = {}
    for pair in text.split(";"):
        pair = pair.strip()
        if not pair:
            continue
        if "=" not in pair:
            return None
        key, _, raw = pair.partition("=")
        key = key.strip()
        if not key:
            return None
        raw = raw.strip()
        try:
            out[key] = json.loads(raw)
        except ValueError:
            out[key] = raw
    return out


# ---------------------------------------------------------------------------- 머리말 해석

def extract_directives(source: str) -> tuple[list[tuple[int, str, str]], bool]:
    """첫 40줄의 (줄 번호, key, value) 목록과 지시문 존재 여부. `#!` 첫 줄은 건너뛴다."""
    lines = source.splitlines()
    start = 1 if lines and lines[0].startswith("#!") else 0
    out: list[tuple[int, str, str]] = []
    for idx, line in enumerate(lines[start:start + HEADER_SCAN_LINES], start=start + 1):
        m = HEADER_RX.match(line)
        if m:
            out.append((idx, m.group("key"), m.group("value")))
    return out, bool(out)


def parse_header(source: str, *, stem: str, path: str = "", origin: str = "project", script_timeout: int = 30,
                 sidecar: dict[str, Any] | None = None) -> tuple[ScriptMeta, list[LintIssue]]:
    """머리말 해석 → (ScriptMeta, lint 이슈). 값 오류는 error, 알 수 없는 키·중복·정규화는 warning.

    sidecar: ESM 번들의 `<file>.js.json` 내용 (머리말 키 → 값). 번들은 소스에서 지시문을 읽지 않는다.
    """
    text = source.lstrip("﻿")
    issues: list[LintIssue] = []
    bundle = is_esm_bundle(text)
    directives: list[tuple[int, str, str]] = []
    if sidecar:
        for key, value in sidecar.items():
            if isinstance(value, (list, tuple)):
                value = ", ".join(str(v) for v in value)
            elif isinstance(value, dict):
                value = json.dumps(value, ensure_ascii=False)
            elif isinstance(value, bool):
                value = "true" if value else "false"
            directives.append((0, str(key), str(value)))
    has_header = False
    if not bundle:
        found, has_header = extract_directives(text)
        directives.extend(found)
    meta = ScriptMeta(name=sanitize_name(stem), path=path, origin=origin, platforms=platforms_from_stem(stem),
                      mode="observe" if origin == "builtin" else "custom", timeout=int(script_timeout),
                      is_bundle=bundle, sha256=script_sha256(text), source=text, size=len(text.encode("utf-8")))
    if bundle:
        issues.append(LintIssue("info", 1, "ESM 번들 → 프리루드 미적용, 메시지 스키마 직접 준수 필요"))
        if not sidecar:
            meta.autorun = False
    values: dict[str, tuple[int, str]] = {}
    for line_no, key, value in directives:
        if key not in HEADER_KEYS:
            issues.append(LintIssue("warning", line_no or None, f"머리말 키 알 수 없음: {key}"))
            continue
        if key in values:
            issues.append(LintIssue("warning", line_no or None, f"머리말 키 중복: {key} (마지막 값 적용)"))
        values[key] = (line_no, value)
    if not has_header and not bundle and not sidecar:
        issues.append(LintIssue("warning", None, "머리말 없음 → 기본값 적용 (mode=custom, bridges=auto)"))
        meta.mode, meta.autorun, meta.items, meta.bridges = "custom", True, [], "auto"
    explicit_autorun: bool | None = None
    explicit_run_last: bool | None = None

    def ln(key: str) -> int | None:
        n = values[key][0] if key in values else 0
        return n or None

    if "name" in values:
        raw = values["name"][1].strip()
        if NAME_RX.match(raw):
            meta.name = raw
        else:
            issues.append(LintIssue("error", ln("name"), f"name 형식 오류: {raw} (허용: [a-z][a-z0-9_]{{1,63}})"))
    elif meta.name != stem:
        issues.append(LintIssue("warning", None, f"스크립트 이름 정규화: {stem} → {meta.name}"))
    if "platforms" in values:
        raw = values["platforms"][1]
        plats = [p.lower() for p in _parse_list(raw)]
        if plats and all(p in PLATFORMS for p in plats):
            meta.platforms = [p for p in PLATFORMS if p in plats]
        else:
            issues.append(LintIssue("error", ln("platforms"), f"platforms 형식 오류: {raw} (허용: android, ios)"))
    if "mode" in values:
        raw = values["mode"][1].strip().lower()
        if raw in HOOK_MODES:
            meta.mode = raw
        else:
            issues.append(LintIssue("error", ln("mode"), f"mode 형식 오류: {values['mode'][1]} (observe|probe|technique|custom)"))
    if "items" in values:
        raw = values["items"][1]
        ids = [i.upper() for i in _parse_list(raw)]
        if all(ITEM_RX.match(i) for i in ids):
            meta.items = ids
        else:
            issues.append(LintIssue("error", ln("items"), f"items 형식 오류: {raw}"))
    if "tests" in values:
        raw = values["tests"][1]
        tests = [t.upper() for t in _parse_list(raw)]
        if all(TEST_RX.match(t) for t in tests):
            meta.tests = tests
        else:
            issues.append(LintIssue("warning", ln("tests"), f"tests 형식 오류: {raw} (MASTG-TEST-NNNN)"))
            meta.tests = [t for t in tests if TEST_RX.match(t)]
    for key in ("autorun", "run_last"):
        if key in values:
            parsed = _parse_bool(values[key][1])
            if parsed is None:
                issues.append(LintIssue("error", ln(key), f"{key} 형식 오류: {values[key][1]} (true|false)"))
            elif key == "autorun":
                explicit_autorun = parsed
            else:
                explicit_run_last = parsed
    meta.autorun = explicit_autorun if explicit_autorun is not None else (False if (bundle and not sidecar) else meta.default_autorun())
    meta.run_last = explicit_run_last if explicit_run_last is not None else (meta.mode == "probe")
    if "priority" in values:
        raw = values["priority"][1].strip()
        if raw.isdigit() and 0 <= int(raw) <= 99:
            meta.priority = int(raw)
        else:
            issues.append(LintIssue("error", ln("priority"), f"priority 형식 오류: {raw} (0 이상 99 이하 정수)"))
    if "bridges" in values:
        raw = values["bridges"][1].strip().lower()
        if raw in ("auto", "none"):
            meta.bridges = raw
        else:
            names = _parse_list(raw)
            if names and all(n in BRIDGE_NAMES for n in names):
                meta.bridges = [n for n in BRIDGE_NAMES if n in names]
            else:
                issues.append(LintIssue("error", ln("bridges"), f"bridges 형식 오류: {values['bridges'][1]} (java, objc, swift | auto | none)"))
    if isinstance(meta.bridges, list):
        if "java" in meta.bridges and meta.platforms == ["ios"]:
            issues.append(LintIssue("error", ln("bridges"), "bridges=java 는 Android 전용"))
        if any(b in meta.bridges for b in ("objc", "swift")) and meta.platforms == ["android"]:
            issues.append(LintIssue("warning", ln("bridges"), "bridges=objc/swift 는 iOS 전용 → Android 대상에서는 미사용"))
    if "params" in values:
        parsed_params = parse_params_value(values["params"][1])
        if parsed_params is None:
            issues.append(LintIssue("error", ln("params"), f"params 형식 오류: {values['params'][1]} (JSON 객체 또는 k=v;k2=v2)"))
        else:
            meta.params = parsed_params
    if "frida" in values:
        raw = values["frida"][1].strip()
        if FRIDA_REQ_RX.match(raw):
            meta.frida = raw.replace(" ", "")
        else:
            issues.append(LintIssue("warning", ln("frida"), f"frida 형식 오류: {raw} (>=17 또는 >=17.26) → 기본값 >=17 적용"))
    if "description" in values:
        desc = values["description"][1].strip()
        if len(desc) > DESCRIPTION_LIMIT:
            issues.append(LintIssue("warning", ln("description"), f"description {DESCRIPTION_LIMIT}자 초과 → 절단"))
            desc = desc[:DESCRIPTION_LIMIT]
        meta.description = desc
    if "version" in values:
        meta.version = values["version"][1].strip() or "1"
    if "author" in values:
        meta.author = values["author"][1].strip()
    if "timeout" in values:
        raw = values["timeout"][1].strip()
        if raw.isdigit() and 5 <= int(raw) <= 300:
            meta.timeout = int(raw)
        else:
            issues.append(LintIssue("error", ln("timeout"), f"timeout 형식 오류: {raw} (5 이상 300 이하 정수)"))
    meta.lint = count_issues(issues)
    return meta, issues


def count_issues(issues: Iterable[LintIssue]) -> dict[str, int]:
    errors = sum(1 for i in issues if i.level == "error")
    warnings = sum(1 for i in issues if i.level == "warning")
    return {"errors": errors, "warnings": warnings}


# ---------------------------------------------------------------------------- 디렉터리 스캔 (캐시)

def read_script_text(path: Path) -> str:
    """UTF-8 (BOM 제거) 로 읽는다. 해석 불가 바이트는 대체 문자로 바꾼다."""
    data = path.read_bytes()
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    return data.decode("utf-8", errors="replace")


def _read_sidecar(path: Path) -> dict[str, Any] | None:
    side = path.with_name(path.name + ".json")
    if not side.is_file():
        return None
    try:
        data = json.loads(side.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _list_script_files(directory: Path) -> list[Path]:
    """디렉터리 바로 아래와 한 단계 아래의 *.js / *.js.disabled (이름순)."""
    out: list[Path] = []
    try:
        entries = sorted(directory.iterdir(), key=lambda p: p.name)
    except OSError:
        return out
    for entry in entries:
        if entry.is_file() and (entry.name.endswith(".js") or entry.name.endswith(".js.disabled")):
            out.append(entry)
        elif entry.is_dir() and not entry.name.startswith((".", "_")):
            try:
                for sub in sorted(entry.iterdir(), key=lambda p: p.name):
                    if sub.is_file() and (sub.name.endswith(".js") or sub.name.endswith(".js.disabled")):
                        out.append(sub)
            except OSError:
                continue
    return out


def load_script_file(path: Path, *, origin: str = "project", script_timeout: int = 30,
                     cache: dict[str, tuple[tuple[int, int], ScriptMeta, list[LintIssue]]] | None = None
                     ) -> tuple[ScriptMeta, list[LintIssue]]:
    """파일 1개 → (ScriptMeta, 머리말 이슈). cache 가 있으면 (size, mtime_ns) 가 같을 때 재해석·재해시하지 않는다."""
    key = str(path)
    try:
        st = path.stat()
        sig = (st.st_size, st.st_mtime_ns)
    except OSError as e:
        meta = ScriptMeta(name=sanitize_name(_stem(path)), path=key, origin=origin, disabled=True, disabled_reason=f"읽기 실패: {e}")
        return meta, [LintIssue("error", None, f"스크립트 읽기 실패: {path.name} ({e})")]
    if cache is not None and key in cache and cache[key][0] == sig:
        return cache[key][1], cache[key][2]
    stem = _stem(path)
    name_disabled = path.name.startswith(("_", "."))
    ext_disabled = path.name.endswith(".disabled")
    if st.st_size > MAX_SCRIPT_BYTES:
        meta = ScriptMeta(name=sanitize_name(stem), path=key, origin=origin, platforms=platforms_from_stem(stem), disabled=True,
                          disabled_reason="크기 초과", size=st.st_size, mtime_ns=st.st_mtime_ns)
        issues = [LintIssue("error", None, "스크립트 크기 초과(2 MiB) → 번들 분할")]
        meta.lint = count_issues(issues)
    else:
        try:
            text = read_script_text(path)
        except OSError as e:
            meta = ScriptMeta(name=sanitize_name(stem), path=key, origin=origin, disabled=True, disabled_reason=f"읽기 실패: {e}")
            return meta, [LintIssue("error", None, f"스크립트 읽기 실패: {path.name} ({e})")]
        meta, issues = parse_header(text, stem=stem, path=key, origin=origin, script_timeout=script_timeout, sidecar=_read_sidecar(path))
        meta.size, meta.mtime_ns = st.st_size, st.st_mtime_ns
        if name_disabled:
            meta.disabled, meta.disabled_reason = True, "이름이 _ 또는 . 으로 시작"
        elif ext_disabled:
            meta.disabled, meta.disabled_reason = True, ".disabled 확장자"
    if cache is not None:
        cache[key] = (sig, meta, issues)
    return meta, issues


def _stem(path: Path) -> str:
    name = path.name
    if name.endswith(".js.disabled"):
        name = name[:-len(".js.disabled")]
    elif name.endswith(".js"):
        name = name[:-3]
    return name


def scan_scripts(scripts_dir: str | os.PathLike[str] | None, *, origin: str = "project", script_timeout: int = 30,
                 cache: dict[str, tuple[tuple[int, int], ScriptMeta, list[LintIssue]]] | None = None,
                 issues_out: dict[str, list[LintIssue]] | None = None) -> list[ScriptMeta]:
    """프로젝트 hooks/ 디렉터리 스캔 → ScriptMeta 목록 (이름순). 비활성 파일도 disabled=True 로 포함한다.

    cache: 경로 → ((size, mtime_ns), meta, issues). 바뀐 파일만 다시 읽고 해시한다. issues_out 에 경로별 머리말 이슈를 담는다.
    같은 이름이 둘이면 뒤의 파일(이름순)이 경고와 함께 남는다.
    """
    if not scripts_dir:
        return []
    directory = Path(scripts_dir)
    if not directory.is_dir():
        return []
    metas: dict[str, ScriptMeta] = {}
    for path in _list_script_files(directory):
        meta, issues = load_script_file(path, origin=origin, script_timeout=script_timeout, cache=cache)
        if issues_out is not None:
            issues_out[str(path)] = list(issues)
        if meta.name in metas and not meta.disabled and not metas[meta.name].disabled:
            dup = LintIssue("warning", None, f"스크립트 이름 중복: {meta.name} ({metas[meta.name].path}) → 뒤 파일 적용")
            if issues_out is not None:
                issues_out.setdefault(str(path), []).append(dup)
        if meta.name in metas and meta.disabled and not metas[meta.name].disabled:
            continue
        metas[meta.name] = meta
    return sorted(metas.values(), key=lambda m: m.name)


def builtin_dir() -> Path | None:
    try:
        root = resources.files("xraygun") / "hooks" / "builtin"
        path = Path(str(root))
    except (TypeError, ModuleNotFoundError, OSError):
        return None
    return path if path.is_dir() else None


def builtin_catalog(*, script_timeout: int = 30,
                    cache: dict[str, tuple[tuple[int, int], ScriptMeta, list[LintIssue]]] | None = None,
                    issues_out: dict[str, list[LintIssue]] | None = None) -> list[ScriptMeta]:
    """내장 스크립트 카탈로그 (xraygun/hooks/builtin/*.js, `_` 접두 프리루드 제외, 이름순)."""
    directory = builtin_dir()
    if directory is None:
        return []
    out: list[ScriptMeta] = []
    for path in sorted(directory.glob("*.js"), key=lambda p: p.name):
        if path.name.startswith("_"):
            continue
        meta, issues = load_script_file(path, origin="builtin", script_timeout=script_timeout, cache=cache)
        if issues_out is not None:
            issues_out[str(path)] = list(issues)
        out.append(meta)
    return sorted(out, key=lambda m: m.name)


def builtin_names() -> set[str]:
    directory = builtin_dir()
    if directory is None:
        return set()
    return {p.name[:-3] for p in directory.glob("*.js") if not p.name.startswith("_")}


# ---------------------------------------------------------------------------- 참조 해석·자동 선택

def complete_platform_suffix(ref: str, platform: str, names: Iterable[str]) -> str | None:
    """`crypto_params` → `crypto_params_android` 보완. 그대로 있으면 그 이름, 타 플랫폼 접미사면 None."""
    known = set(names)
    other = "_ios" if platform == "android" else "_android"
    if ref in known:
        return None if ref.endswith(other) else ref
    if f"{ref}_{platform}" in known:
        return f"{ref}_{platform}"
    return None


def resolve_ref(ref: str, project_dir: str | os.PathLike[str] | None, *, catalogue: Iterable[ScriptMeta],
                platform: str | None = None, script_timeout: int = 30, scripts_dir: str | os.PathLike[str] | None = None) -> ScriptMeta:
    """참조 → ScriptMeta. 형식: `builtin:<name>`, `<name>` (프로젝트 우선, 그다음 내장; 플랫폼 접미사 보완),
    `custom/<file>.js` 또는 구분자가 있는 경로(프로젝트 디렉터리, scripts_dir, 프로젝트의 hooks/ 순으로 해석). 없으면
    KeyError('후킹 스크립트 없음: ...')."""
    text = str(ref).strip()
    entries = list(catalogue)
    error = KeyError(f"후킹 스크립트 없음: {text} → xraygun hooks list 로 확인")
    if not text:
        raise error
    if text.startswith(BUILTIN_REF_PREFIX):
        name = text[len(BUILTIN_REF_PREFIX):]
        builtins = [m for m in entries if m.origin == "builtin"]
        for m in builtins:
            if m.name == name:
                return m
        if platform:
            done = complete_platform_suffix(name, platform, [m.name for m in builtins])
            for m in builtins:
                if done and m.name == done:
                    return m
        raise error
    if "/" in text or "\\" in text or text.endswith(".js"):
        base = Path(project_dir) if project_dir else Path.cwd()
        given = Path(text)
        candidates = [given] if given.is_absolute() else [base / given, base / "hooks" / given]
        if scripts_dir and not given.is_absolute():
            candidates.insert(1, Path(scripts_dir) / given)
        for candidate in candidates:
            resolved = str(candidate.resolve()) if candidate.exists() else None
            for m in entries:
                try:
                    if m.path and resolved is not None and str(Path(m.path).resolve()) == resolved:
                        return m
                except OSError:
                    continue
        suffix = PurePosixPath(*Path(text).parts).as_posix()
        for m in entries:
            if m.path and PurePosixPath(*Path(m.path).parts).as_posix().endswith("/" + suffix.lstrip("./")):
                return m
        for candidate in candidates:
            if candidate.is_file():
                meta, _ = load_script_file(candidate, origin="project", script_timeout=script_timeout)
                return meta
        raise error
    for origin in ("project", "builtin"):
        for m in entries:
            if m.origin == origin and m.name == text:
                return m
    if platform:
        for origin in ("project", "builtin"):
            names = [m.name for m in entries if m.origin == origin]
            done = complete_platform_suffix(text, platform, names)
            if done:
                for m in entries:
                    if m.origin == origin and m.name == done:
                        return m
    raise error


def _item_platforms(item: Any) -> list[str]:
    plats = getattr(item, "platforms", None)
    if plats is None:
        plats = getattr(item, "platform", None)
    if isinstance(item, dict):
        plats = item.get("platforms", item.get("platform"))
    if not plats:
        return list(PLATFORMS)
    if isinstance(plats, str):
        return [plats]
    return [str(p) for p in plats]


def _spec_refs(spec: Any) -> list[str]:
    params = spec.get("params", {}) if isinstance(spec, dict) else getattr(spec, "params", {}) or {}
    refs: list[str] = []
    scripts = params.get("scripts")
    if isinstance(scripts, (list, tuple)):
        refs.extend(str(s) for s in scripts)
    elif isinstance(scripts, str):
        refs.append(scripts)
    single = params.get("script")
    if isinstance(single, str):
        refs.append(single)
    return refs


def auto_builtin_set(items: Iterable[Any], platform: str, *, builtin_names_set: Iterable[str] | None = None) -> list[str]:
    """`hooks.builtin: auto` 의 내장 스크립트 집합: platform 에 적용되는 항목의 hook.* 스펙이 참조하는 내장 이름 (정렬).

    items 는 CheckItem 또는 사전(checks[].name/params, platform(s)) 어느 쪽이든 덕 타이핑으로 읽는다. hook.probe 스펙에 script 가 없으면
    기본값 hook_detection_probe_<platform> 을 포함한다. builtin_names_set 을 주면 내장 카탈로그 대신 그 집합으로 판정한다.
    """
    known = set(builtin_names_set) if builtin_names_set is not None else builtin_names()
    chosen: set[str] = set()
    for item in items:
        if platform not in _item_platforms(item):
            continue
        checks = item.get("checks", []) if isinstance(item, dict) else getattr(item, "checks", []) or []
        for spec in checks:
            spec_name = spec.get("name") if isinstance(spec, dict) else getattr(spec, "name", "")
            if not str(spec_name).startswith("hook."):
                continue
            refs = _spec_refs(spec)
            if spec_name == "hook.probe" and not refs:
                refs = [f"hook_detection_probe_{platform}"]
            for ref in refs:
                name = ref[len(BUILTIN_REF_PREFIX):] if ref.startswith(BUILTIN_REF_PREFIX) else ref
                if "/" in name or "\\" in name:
                    continue
                done = complete_platform_suffix(name, platform, known)
                if done:
                    chosen.add(done)
    return sorted(chosen)


# ---------------------------------------------------------------------------- lint

CompileCheck = Callable[[str, str], "str | None"]


def _code_lines(source: str) -> list[tuple[int, str]]:
    """주석 전용 줄(//, *, /*) 을 뺀 (줄 번호, 내용)."""
    out: list[tuple[int, str]] = []
    for idx, line in enumerate(source.splitlines(), start=1):
        s = line.strip()
        if not s or s.startswith("//") or s.startswith("*") or s.startswith("/*"):
            continue
        out.append((idx, line))
    return out


def lint_placeholders(source: str) -> list[LintIssue]:
    """치환하지 않은 템플릿 자리표시자(주석 밖의 __UPPER__ 토큰) → 자리표시자마다 error 1건 (첫 줄 번호)."""
    issues: list[LintIssue] = []
    seen: set[str] = set()
    for line_no, line in _code_lines(source):
        for m in TEMPLATE_PLACEHOLDER_RX.finditer(INLINE_COMMENT_RX.sub("", line)):
            token = m.group(0)
            if token in PLACEHOLDER_ALLOWED or token in seen:
                continue
            seen.add(token)
            issues.append(LintIssue("error", line_no, PLACEHOLDER_ISSUE.format(token=token)))
    return issues


def lint_source_rules(meta: ScriptMeta, source: str) -> list[LintIssue]:
    """정규식 규칙: Frida 16 전용 API, GumJS 미지원 전역, 관측 모드의 finding/verdict, recv().wait(), 미치환 템플릿 자리표시자."""
    issues: list[LintIssue] = []
    code = _code_lines(source)
    seen: set[tuple[str, str]] = set()
    for line_no, line in code:
        for rx, template in FRIDA16_HINTS:
            for m in rx.finditer(line):
                api = m.group(1)
                key = (template, api)
                if key in seen:
                    continue
                seen.add(key)
                issues.append(LintIssue("warning", line_no, template.format(m=api)))
    if meta.mode == "observe":
        for line_no, line in code:
            if OBSERVE_FORBIDDEN_RX.search(line):
                issues.append(LintIssue("error", line_no, "관측 스크립트는 finding/verdict 송신 불가 → mode: custom 또는 probe 지정"))
                break
    has_recv = any("recv(" in line for _, line in code)
    wait_line = next((n for n, line in code if RECV_WAIT_RX.search(line)), None)
    if has_recv and wait_line is not None:
        issues.append(LintIssue("warning", wait_line, "recv().wait() 사용 → JS 스레드 차단, 브리지 로더 외 사용 비권장"))
    issues.extend(lint_placeholders(source))
    return issues


LINT_RULES_VERSION = 3            # lint 규칙 판 (캐시 키에 들어가 규칙이 바뀌면 이전 결과를 다시 쓰지 않는다); 3 = 자리표시자 규칙 (E2E-05)
SKIPPED_SYNTAX_PREFIX = "구문 검사 생략"


def lint_test_refs(meta: ScriptMeta) -> list[LintIssue]:
    """머리말 tests 의 MASTG 테스트 ID 검증 (SEM-16): 표준 색인에 없는 ID, 단일 플랫폼 스크립트가 다른 플랫폼 전용 테스트를 인용, 플레이스홀더
    (본문 없는 자리) 테스트만 인용. 모두 warning."""
    if not meta.tests:
        return []
    try:
        from ..standards import mastg_index  # noqa: PLC0415
        index = mastg_index()
    except Exception:  # noqa: BLE001 - 표준 데이터가 없어도 lint 는 계속한다
        return []
    issues: list[LintIssue] = []
    placeholders: list[str] = []
    real = 0
    for tid in meta.tests:
        info = index.get(str(tid).upper())
        if info is None:
            issues.append(LintIssue("warning", None, f"알 수 없는 MASTG 테스트 ID: {tid} → 머리말 tests 확인"))
            continue
        platform = str(info.get("platform") or "")
        if platform in ("android", "ios") and len(meta.platforms) == 1 and platform not in meta.platforms:
            issues.append(LintIssue("warning", None, f"MASTG 테스트 플랫폼 불일치: {tid} ({platform} 전용, 스크립트 {meta.platforms[0]}) → 머리말 tests 확인"))
        if info.get("status") == "placeholder":
            placeholders.append(str(tid))
        else:
            real += 1
    if placeholders and real == 0:
        issues.append(LintIssue("warning", None, f"플레이스홀더 MASTG 테스트만 인용 ({', '.join(placeholders)}) → 실제 테스트 ID 추가"))
    return issues


def lint_script(path_or_source: str | os.PathLike[str], name: str | None = None, *, compile_check: CompileCheck | None = None,
                origin: str = "project", script_timeout: int = 30, known_items: Iterable[str] | None = None,
                host_version: str | None = None, meta: ScriptMeta | None = None) -> list[LintIssue]:
    """스크립트 lint (§4.5): 머리말 → 종류 판별(ESM 은 구문 검사 생략) → compile_check(QuickJS 구문) → 정규식 규칙.

    path_or_source: 파일 경로(존재하면 읽음) 또는 소스 문자열. compile_check(source, name) 는 None(정상) 또는 frida 오류 문자열을 돌려주며
    FridaUnavailable 을 던지면 `구문 검사 생략 (...) → 정규식 검사만 수행` 경고로 대체한다. None 이면 frida 미설치로 간주한다.
    """
    text: str
    path_text = ""
    candidate = Path(str(path_or_source)) if isinstance(path_or_source, (str, os.PathLike)) else None
    is_path = candidate is not None and len(str(path_or_source)) < 1024 and "\n" not in str(path_or_source) and candidate.is_file()
    if is_path and candidate is not None:
        path_text = str(candidate)
        if meta is None:
            meta, issues = load_script_file(candidate, origin=origin, script_timeout=script_timeout)
        else:
            issues = []
        text = meta.source if meta.source else (read_script_text(candidate) if candidate.stat().st_size <= MAX_SCRIPT_BYTES else "")
    else:
        text = str(path_or_source).lstrip("﻿")
        stem = name or "script"
        if meta is None:
            meta, issues = parse_header(text, stem=stem, path=path_text, origin=origin, script_timeout=script_timeout)
        else:
            issues = []
    if known_items is not None:
        known = set(known_items)
        for item in meta.items:
            if item not in known:
                issues.append(LintIssue("warning", None, f"알 수 없는 항목 ID: {item} ({meta.name}) → 머리말 items 확인"))
    issues.extend(lint_test_refs(meta))
    if host_version and not frida_requirement_ok(meta.frida, host_version):
        issues.append(LintIssue("warning", None, f"Frida 버전 요구 미충족 ({meta.frida}) → 스크립트 건너뜀"))
    if meta.disabled and meta.disabled_reason == "크기 초과":
        return issues
    if meta.is_bundle:
        if not any(i.message.startswith("ESM 번들") for i in issues):
            issues.append(LintIssue("info", 1, "ESM 번들 → 프리루드 미적용, 메시지 스키마 직접 준수 필요"))
        return issues
    display = Path(path_text).name if path_text else f"{meta.name}.js"
    if compile_check is None:
        issues.append(LintIssue("warning", None, "구문 검사 생략 (frida.attach(0) 불가: frida 패키지 미설치) → 정규식 검사만 수행"))
    else:
        try:
            error = compile_check(text, display)
        except FridaUnavailable as e:
            issues.append(LintIssue("warning", None, f"구문 검사 생략 (frida.attach(0) 불가: {e.reason}) → 정규식 검사만 수행"))
        else:
            if error:
                m = COMPILE_ERROR_RX.search(str(error))
                line = int(m.group(1)) if m else None
                message = m.group(2).strip() if m else str(error).strip()
                issues.append(LintIssue("error", line, f"훅 스크립트 구문 오류 {display}:{line if line is not None else '?'} → {message}"))
    issues.extend(lint_source_rules(meta, text))
    return issues


def lint_result(meta: ScriptMeta, issues: Iterable[LintIssue]) -> LintResult:
    items = list(issues)
    return LintResult(name=meta.name, path=meta.path, ok=not any(i.level == "error" for i in items), issues=items, sha256=meta.sha256)


class LintCache:
    """sha256 → 이슈 목록 캐시 (`<evidence_dir>/hooks/lint-cache.json`). 파일이 없거나 깨져도 동작한다."""

    def __init__(self, path: str | os.PathLike[str] | None) -> None:
        self.path = Path(path) if path else None
        self.data: dict[str, list[dict[str, Any]]] = {}
        self.dirty = False
        if self.path is not None and self.path.is_file():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    self.data = {str(k): v for k, v in raw.items() if isinstance(v, list)}
            except (OSError, ValueError):
                self.data = {}

    def get(self, sha256: str) -> list[LintIssue] | None:
        raw = self.data.get(sha256)
        if raw is None:
            return None
        out: list[LintIssue] = []
        for entry in raw:
            if isinstance(entry, dict) and "message" in entry:
                out.append(LintIssue(str(entry.get("level", "warning")), entry.get("line"), str(entry["message"])))
        return out

    def put(self, sha256: str, issues: Iterable[LintIssue]) -> None:
        self.data[sha256] = [i.to_dict() for i in issues]
        self.dirty = True

    def save(self) -> None:
        if self.path is None or not self.dirty:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(tmp, self.path)
            self.dirty = False
        except OSError:
            return


# ---------------------------------------------------------------------------- 템플릿·안내문

def template_source(template: str) -> str:
    if template not in TEMPLATES:
        raise KeyError(f"알 수 없는 템플릿: {template} (허용: {', '.join(TEMPLATES)})")
    root = resources.files("xraygun") / "hooks" / "templates" / f"{template}.js"
    return root.read_text(encoding="utf-8")


def render_template(template: str, *, name: str, platforms: Iterable[str] | str = PLATFORMS, items: Iterable[str] = (),
                    mode: str = "custom") -> str:
    """`hooks new --template` 렌더링: __NAME__/__PLATFORMS__/__ITEMS__/__MODE__ 치환. 이름은 strict 규칙을 따라야 한다."""
    if not NAME_RX.match(name):
        raise ValueError(f"스크립트 이름 형식 오류: {name} (허용: [a-z][a-z0-9_]{{1,63}})")
    if mode not in HOOK_MODES:
        raise ValueError(f"mode 는 {', '.join(HOOK_MODES)} 중 하나 (현재 값: {mode!r})")
    if isinstance(platforms, str):
        plats = [p.strip() for p in platforms.split(",") if p.strip()] if platforms != "both" else list(PLATFORMS)
    else:
        plats = list(platforms) or list(PLATFORMS)
    if any(p not in PLATFORMS for p in plats):
        raise ValueError(f"platforms 는 android, ios 중에서 선택 (현재 값: {plats!r})")
    text = template_source(template)
    return (text.replace("__NAME__", name).replace("__PLATFORMS__", ", ".join(p for p in PLATFORMS if p in plats))
            .replace("__ITEMS__", ", ".join(items)).replace("__MODE__", mode))


EXAMPLE_SCRIPT_DISABLED = """// @xraygun name: example_observe
// @xraygun platforms: android
// @xraygun mode: custom
// @xraygun items: STORAGE-01
// @xraygun tests: MASTG-TEST-0287
// @xraygun autorun: false
// @xraygun bridges: java
// @xraygun params: {"keys": ["token", "password"]}
// @xraygun description: SharedPreferences putString 키 관측 예제
Java.perform(function () {
  const Editor = xr.javaUse("android.app.SharedPreferencesImpl$EditorImpl");
  if (!Editor) { xr.log("warn", "EditorImpl 미발견"); return; }
  xr.hookAll(Editor, "putString", function (args, ret) {
    xr.evidence("SharedPreferences.Editor.putString", [args[0], args[1]], { tags: ["prefs-write"], backtrace: xr.bt() });
  });
});
"""

HOOKS_README = """# hooks/ 저장 후킹 스크립트 디렉터리

이 디렉터리의 `*.js` 파일(바로 아래와 한 단계 아래 `custom/` 등)은 `xraygun hooks list` 에 표시, `autorun: true` 면 부착 시
자동 적용. 머리말 `items` 에 적힌 항목은 엔진 시작 시 `hook.observe` 스펙으로 자동 연결 (hooks.autobind).

## 머리말 (첫 40줄, 한 줄에 지시문 하나)

    // @xraygun name: my_script            [a-z][a-z0-9_]{1,63} (생략 시 파일 이름 정규화)
    // @xraygun platforms: android, ios    생략 시 파일 이름 접미사(_android/_ios) 또는 둘 다
    // @xraygun mode: custom               observe | probe | technique | custom (프로젝트 기본값 custom)
    // @xraygun items: STORAGE-01          쉼표 구분 항목 ID → 자동 연결·기본 라우팅
    // @xraygun tests: MASTG-TEST-0287     참고용 MASTG 테스트 ID
    // @xraygun autorun: true              observe/custom 기본 true, probe/technique 기본 false
    // @xraygun bridges: auto              java, objc, swift | auto | none
    // @xraygun params: {"keys": ["token"]} 한 줄 JSON 객체 또는 k=v;k2=v2
    // @xraygun description: 한 줄 설명 (200자 이내)

머리말 없는 파일도 수용 (mode=custom, bridges=auto, 이름 정규화 경고). 이름이 `_` 또는 `.` 으로 시작하거나 확장자가
`.disabled` 인 파일은 목록에만 표시, 적용 대상에서 제외.

## 메시지 규약 (xraygun.hook/1)

프리루드 제공 `xr.*` 헬퍼로 송신: `xr.evidence(api, args, extra)`, `xr.finding(status, summary)`,
`xr.verdict(item, status, summary)`, `xr.log(level, msg)`, `xr.file(name, mime, buf)`, `xr.progress(phase, extra)`.
관측(observe) 스크립트는 finding/verdict 송신 불가. 값 표시는 `traffic.mask_mode` 기준: `off`(기본)는 원문 유지,
`partial`·`full` 은 호스트가 모든 문자열 재마스킹 (이미 가린 `<masked:N>` 자리표시자는 유지). 민감 여부 판단은 `xr.looksSensitive(s)` 사용.

## 검증과 적용

    xraygun hooks lint                   머리말·구문(frida.attach(0) compile_script)·Frida 17 호환 검사
    xraygun hooks new NAME --template java-method --items STORAGE-01
    xraygun hooks run --script my_script --duration 60

Frida 17 규칙: `Module.getExportByName(mod, name)` 대신 `Process.getModuleByName(mod).getExportByName(name)` 또는
`Module.findGlobalExportByName(name)`, `Memory.readU32(p)` 대신 `p.readU32()`. `recv().wait()` 는 브리지 로더 전용.
"""

__all__ = ["LINT_RULES_VERSION", "SKIPPED_SYNTAX_PREFIX", "lint_test_refs", "lint_placeholders", "TEMPLATE_PLACEHOLDER_RX", "PLACEHOLDER_ALLOWED",
           "PLACEHOLDER_ISSUE",
           "SCRIPT_MODE_KO", "ORIGIN_KO", "HOOK_MODES", "PLATFORMS", "TEMPLATES", "TEMPLATE_PLACEHOLDERS", "HEADER_KEYS",
           "HEADER_SCAN_LINES", "MAX_SCRIPT_BYTES", "BUILTIN_REF_PREFIX", "HEADER_RX", "NAME_RX", "ITEM_RX", "TEST_RX", "FRIDA16_HINTS",
           "ESM_MARKER", "LintIssue", "LintResult", "ScriptMeta", "sanitize_name", "script_sha256", "parse_version",
           "frida_requirement_ok", "platforms_from_stem", "parse_params_value", "extract_directives", "parse_header", "count_issues",
           "read_script_text", "load_script_file", "scan_scripts", "builtin_dir", "builtin_catalog", "builtin_names",
           "complete_platform_suffix", "resolve_ref", "auto_builtin_set", "lint_source_rules", "lint_script", "lint_result",
           "LintCache", "template_source", "render_template", "is_esm_bundle", "EXAMPLE_SCRIPT_DISABLED", "HOOKS_README"]
