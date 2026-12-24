"""Frida 17 브리지 번들 처리 (DESIGN §4.6): 번들 탐색(hooks.bridges_dir → 내장 번들(MANIFEST sha256 검증) → frida_tools 대체 → 없음),
지연 로더 프리루드(REPL 호환 frida:load-bridge / frida:bridge-loaded 프로토콜), 선행 삽입(prepend) 래퍼, 스크립트 조립.

Frida 17 은 Java/ObjC/Swift 전역을 제공하지 않는다. 고전 스크립트는 다음 순서로 조립한다 (assemble_source):
  init_const(1줄) + 브리지 블록(lazy: 접근자 설치 / prepend: 번들 래핑 / none: 없음) + _prelude.js + 사용자 소스
ESM 번들(첫 줄이 U+1F4E6 마커)은 그대로 전달한다 (앞에 무엇을 붙이면 구문 오류, R1 §5.6). 반환되는 line_offset 은 앞에 붙인 줄 수이며
런타임 오류의 lineNumber 를 사용자 줄 번호로 되돌릴 때 쓴다.

frida_tools 는 모듈 수준에서 import 하지 않는다 (importlib.util.find_spec 으로 경로만 찾는다).
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

BRIDGE_NAMES = ("java", "objc", "swift")
BRIDGE_GLOBALS = {"java": "Java", "objc": "ObjC", "swift": "Swift"}
GLOBAL_TO_BRIDGE = {v: k for k, v in BRIDGE_GLOBALS.items()}
AUTO_BRIDGES = {"android": ("java",), "ios": ("objc", "swift")}
LOAD_BRIDGE_TYPE = "frida:load-bridge"          # 스크립트 → 호스트: 번들 요청 {"type": ..., "name": "Java"}
BRIDGE_LOADED_TYPE = "frida:bridge-loaded"      # 호스트 → 스크립트: {"type": ..., "filename": "java.js", "source": "..."}
MANIFEST_FILE = "MANIFEST.json"
LICENCE_FILE = "COPYING"
PRELUDE_FILE = "_prelude.js"
VIRTUAL_PATH_PREFIX = "/xraygun/"               # 스택 추적·오류 fileName 에 보이는 가상 파일 이름 접두어 (/xraygun/<name>.js)

# ESM 번들 마커 (U+1F4E6 + 줄바꿈). 런타임에 만들어 어떤 모듈에도 픽토그램 상수가 들어가지 않게 한다 (tests/test_core_tone.py).
ESM_MARKER = chr(0x1F4E6) + "\n"

# 지연 로더 (R1 §2.5 Recipe B). 접근자는 __BRIDGE_GLOBALS__ 에 나열된 전역에만 설치되며 첫 접근에서 frida:load-bridge 를 보내고
# 호스트의 frida:bridge-loaded 응답을 recv().wait() 로 기다린다 (호스트는 콜백 안에서 동기적으로 post 해야 한다). 프리루드와
# 사용자 스크립트는 typeof Java 조차 쓰지 않아야 한다 (접근자 호출 → 번들 로드).
LAZY_PRELUDE = (
    "(function () {\n"
    "  function __xraygunLoadBridge(name) {\n"
    "    send({ type: \"" + LOAD_BRIDGE_TYPE + "\", name: name });\n"
    "    let bridge;\n"
    "    recv(\"" + BRIDGE_LOADED_TYPE + "\", function (m) {\n"
    "      bridge = Script.evaluate(\"/frida/bridges/\" + m.filename, \"(function () { \" + [m.source, "
    "\"Object.defineProperty(globalThis, '\" + name + \"', { value: bridge });\", \"return bridge;\"].join(\"\\n\") + \" })();\");\n"
    "    }).wait();\n"
    "    return bridge;\n"
    "  }\n"
    "  for (const name of __BRIDGE_GLOBALS__) {\n"
    "    Object.defineProperty(globalThis, name, { enumerable: true, configurable: true, get() { return __xraygunLoadBridge(name); } });\n"
    "  }\n"
    "})();\n"
)

# 번들을 서비스할 수 없을 때 보내는 대체 소스: 전역 접근 시 'Java' is not defined 형태의 ReferenceError 를 내어 §4.6 규칙으로 처리된다
UNAVAILABLE_BUNDLE = ("var bridge = new Proxy({}, { get: function (t, p) { throw new ReferenceError(\"'__NAME__' is not defined "
                      "(bridge bundle unavailable)\"); } });")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_esm_bundle(source: str) -> bool:
    """frida-compile ESM 번들 여부 (첫 줄이 U+1F4E6 마커). BOM 은 무시한다."""
    return source.lstrip("\ufeff").startswith(ESM_MARKER)


def vendored_dir() -> Path | None:
    try:
        root = resources.files("xraygun") / "hooks" / "bridges"
        path = Path(str(root))
    except (TypeError, ModuleNotFoundError, OSError):
        return None
    return path if path.is_dir() else None


def frida_tools_bridges_dir() -> Path | None:
    """설치된 frida_tools 의 bridges 디렉터리 (대체 공급원). 모듈을 import 하지 않고 경로만 찾는다."""
    try:
        spec = importlib.util.find_spec("frida_tools")
    except (ImportError, ValueError):
        return None
    if spec is None or not spec.origin:
        return None
    path = Path(spec.origin).parent / "bridges"
    return path if path.is_dir() else None


def read_manifest(directory: Path | None) -> dict[str, Any]:
    if directory is None:
        return {}
    path = directory / MANIFEST_FILE
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def prelude_source() -> str:
    """내장 프리루드(_prelude.js) 본문."""
    root = resources.files("xraygun") / "hooks" / "builtin" / PRELUDE_FILE
    return root.read_text(encoding="utf-8")


@dataclass
class BridgeBundles:
    """번들 공급원 결정 + 번들 본문 캐시 + 해시 검증.

    origin: config(hooks.bridges_dir) | vendored(xraygun/hooks/bridges) | frida_tools | none.
    warnings: 공급원 결정 중 생긴 경고 (브리지 번들 해시 불일치 / 브리지 번들 없음).
    """

    bridges_dir: str | None = None
    directory: Path | None = None
    origin: str = "none"
    manifest: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    _cache: dict[str, str] = field(default_factory=dict, repr=False)
    _hashes: dict[str, str] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        self._locate()

    def _locate(self) -> None:
        candidates: list[tuple[str, Path | None]] = []
        if self.bridges_dir:
            candidates.append(("config", Path(self.bridges_dir)))
        candidates.append(("vendored", vendored_dir()))
        candidates.append(("frida_tools", frida_tools_bridges_dir()))
        for origin, path in candidates:
            if path is None or not path.is_dir():
                continue
            if not all((path / f"{name}.js").is_file() for name in BRIDGE_NAMES):
                continue
            self.directory, self.origin = path, origin
            self.manifest = read_manifest(path) if origin == "vendored" else {}
            if origin == "vendored":
                self._verify_manifest()
            return
        self.directory, self.origin = None, "none"
        self.warnings.append("브리지 번들 없음 → 패키지 재설치 또는 hooks.bridges_dir 지정")

    def _verify_manifest(self) -> None:
        files = self.manifest.get("files") if isinstance(self.manifest.get("files"), dict) else {}
        for name in BRIDGE_NAMES:
            filename = f"{name}.js"
            expected = (files.get(filename) or {}).get("sha256") if files else None
            actual = self.sha256(name)
            if expected and actual and expected != actual:
                self.warnings.append(f"브리지 번들 해시 불일치: {filename} → 패키지 재설치 권고")

    @property
    def available(self) -> bool:
        return self.directory is not None

    def filename(self, name: str) -> str:
        return f"{name.lower()}.js"

    def get(self, name: str) -> str | None:
        """번들 본문 (이름은 java|objc|swift 또는 Java|ObjC|Swift). 없으면 None."""
        key = GLOBAL_TO_BRIDGE.get(name, name.lower())
        if key not in BRIDGE_NAMES or self.directory is None:
            return None
        if key not in self._cache:
            try:
                self._cache[key] = (self.directory / self.filename(key)).read_text(encoding="utf-8")
            except OSError:
                return None
        return self._cache[key]

    def sha256(self, name: str) -> str | None:
        key = GLOBAL_TO_BRIDGE.get(name, name.lower())
        if key not in self._hashes:
            text = self.get(key)
            if text is None:
                return None
            self._hashes[key] = sha256_text(text)
        return self._hashes[key]

    def reply_for(self, global_name: str) -> dict[str, Any]:
        """frida:load-bridge 요청에 대한 응답 메시지. 번들이 없으면 접근 시 ReferenceError 를 내는 대체 소스를 보낸다."""
        key = GLOBAL_TO_BRIDGE.get(global_name, str(global_name).lower())
        source = self.get(key) if key in BRIDGE_NAMES else None
        if source is None:
            source = UNAVAILABLE_BUNDLE.replace("__NAME__", BRIDGE_GLOBALS.get(key, str(global_name)))
        return {"type": BRIDGE_LOADED_TYPE, "filename": f"{key}.js", "source": source}

    def info(self) -> dict[str, Any]:
        """doctor 출력용: 공급원, 라이선스, 번들별 버전·해시·검증 결과."""
        files = self.manifest.get("files") if isinstance(self.manifest.get("files"), dict) else {}
        vendored = vendored_dir()
        vendored_manifest = read_manifest(vendored) if vendored else {}
        ref_files = vendored_manifest.get("files") if isinstance(vendored_manifest.get("files"), dict) else {}
        bundles: dict[str, Any] = {}
        for name in BRIDGE_NAMES:
            filename = f"{name}.js"
            entry = (files.get(filename) if files else None) or (ref_files.get(filename) if ref_files else None) or {}
            actual = self.sha256(name)
            expected = entry.get("sha256")
            bundles[name] = {
                "file": filename, "present": actual is not None, "sha256": actual, "expected_sha256": expected,
                "match": (actual == expected) if (actual and expected) else None,
                "package": entry.get("package"), "version": entry.get("version"),
                "size": len(self.get(name) or "") if actual else 0,
            }
        return {
            "origin": self.origin, "directory": str(self.directory) if self.directory else None,
            "source": self.manifest.get("source") or vendored_manifest.get("source"),
            "licence": self.manifest.get("licence") or vendored_manifest.get("licence"),
            "licence_file": str(vendored / LICENCE_FILE) if vendored and (vendored / LICENCE_FILE).is_file() else None,
            "bundles": bundles, "warnings": list(self.warnings),
        }

    def summary(self) -> str:
        """한 줄 요약 (doctor detail): 'java 7.0.13 · objc 8.0.6 · swift (frida-tools 14.13.1)'."""
        info = self.info()
        parts = []
        for name in BRIDGE_NAMES:
            b = info["bundles"][name]
            parts.append(f"{name} {b['version']}" if b.get("version") else name)
        src = info.get("source")
        return " · ".join(parts) + (f" ({src})" if src else "")


def script_resource_name(name: str) -> str:
    """create_script(name=) 에 넘길 이름. Frida 는 앞에 '/' 를, 뒤에 '.js' 를 붙여 스택 추적에 보이므로 'xraygun/<name>' 을 넘기면
    가상 파일 이름이 VIRTUAL_PATH_PREFIX + '<name>.js' (= /xraygun/<name>.js) 가 된다 (실측: frida 17.26.2)."""
    return VIRTUAL_PATH_PREFIX.strip("/") + "/" + str(name)


def bridge_names_for(bridges: Any, platform: str) -> list[str]:
    """머리말 bridges 값(auto|none|목록)을 실제 번들 이름 목록으로 바꾼다."""
    if bridges in (None, "auto", ["auto"], ("auto",)):
        return list(AUTO_BRIDGES.get(platform, ()))
    if bridges in ("none", ["none"], ("none",), [], ()):
        return []
    if isinstance(bridges, str):
        bridges = [b.strip() for b in bridges.split(",") if b.strip()]
    out: list[str] = []
    for b in bridges:
        key = GLOBAL_TO_BRIDGE.get(str(b), str(b).lower())
        if key == "auto":
            out.extend(n for n in AUTO_BRIDGES.get(platform, ()) if n not in out)
        elif key in BRIDGE_NAMES and key not in out:
            out.append(key)
    return out


def lazy_block(names: list[str]) -> str:
    """지정한 번들 이름들에 대해서만 접근자를 설치하는 지연 로더 블록. 이름이 없으면 빈 문자열."""
    globals_ = [BRIDGE_GLOBALS[n] for n in names if n in BRIDGE_GLOBALS]
    if not globals_:
        return ""
    return LAZY_PRELUDE.replace("__BRIDGE_GLOBALS__", json.dumps(globals_))


def wrap_prepend(name: str, bundle_source: str) -> str:
    """선행 삽입(Recipe A) 래퍼: 번들을 즉시 실행 함수로 감싸 전역 정의 (번들 1줄 + 래퍼 2줄 = 3줄 이상)."""
    global_name = BRIDGE_GLOBALS.get(GLOBAL_TO_BRIDGE.get(name, name.lower()), name)
    return "(function () { " + bundle_source.rstrip("\n") + "\nObject.defineProperty(globalThis, '" + global_name + "', { value: bridge });\n})();\n"


def build_init_const(init: dict[str, Any]) -> str:
    """`const __XRAYGUN__ = {...};` 한 줄 (§4.7)."""
    return "const __XRAYGUN__ = " + json.dumps(init, ensure_ascii=False, separators=(",", ":")) + ";"


def assemble_source(meta: Any, user_source: str, cfg: Any, init_const: str | dict[str, Any], *,
                    bundles: BridgeBundles | None = None, platform: str | None = None,
                    bridge_mode: str | None = None, prelude: str | None = None) -> tuple[str, int]:
    """스크립트 소스 조립 (§4.6). 반환 (source, line_offset).

    meta: ScriptMeta 또는 bridges/platforms 속성이 있는 객체. cfg: HooksConfig(bridges 설정) 또는 None.
    bridge_mode 가 주어지면 cfg.bridges 대신 쓴다 (ReferenceError 후 lazy 재적용). init_const 는 사전이면 한 줄 상수로 만든다.
    ESM 번들은 그대로 돌려준다 (line_offset 0).
    """
    source = user_source.lstrip("\ufeff")
    if is_esm_bundle(source):
        return source, 0
    mode = bridge_mode or (getattr(cfg, "bridges", None) if cfg is not None else None) or "lazy"
    plat = platform or (getattr(meta, "platforms", None) or ["android"])[0]
    names = bridge_names_for(getattr(meta, "bridges", "auto"), plat)
    if isinstance(init_const, dict):
        init_const = build_init_const(init_const)
    head = init_const.rstrip("\n") + "\n"
    if mode == "lazy":
        head += lazy_block(names)
    elif mode == "prepend":
        bundles = bundles or BridgeBundles()
        for name in names:
            text = bundles.get(name)
            if text is not None:
                head += wrap_prepend(name, text)
            else:
                head += lazy_block([name])      # 번들 없음 → 해당 전역만 지연 접근자 (호스트가 대체 소스로 응답)
    head += (prelude if prelude is not None else prelude_source()).rstrip("\n") + "\n"
    return head + source, head.count("\n")


def remap_line(line_number: Any, line_offset: int) -> int | None:
    """런타임 오류 lineNumber → 사용자 줄 번호 (양수일 때만)."""
    try:
        n = int(line_number) - int(line_offset)
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None


__all__ = ["BRIDGE_NAMES", "BRIDGE_GLOBALS", "GLOBAL_TO_BRIDGE", "AUTO_BRIDGES", "LOAD_BRIDGE_TYPE", "BRIDGE_LOADED_TYPE",
           "MANIFEST_FILE", "LICENCE_FILE", "ESM_MARKER", "LAZY_PRELUDE", "UNAVAILABLE_BUNDLE", "VIRTUAL_PATH_PREFIX", "script_resource_name",
           "BridgeBundles",
           "is_esm_bundle", "vendored_dir", "frida_tools_bridges_dir", "read_manifest", "prelude_source", "bridge_names_for",
           "lazy_block", "wrap_prepend", "build_init_const", "assemble_source", "remap_line", "sha256_text"]
