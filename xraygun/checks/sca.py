"""소프트웨어 구성 분석(SCA) 플러그인: sca.osv (의존성 인벤토리 + OSV 조회), source.sdk_inventory (서드파티 SDK 목록).

인벤토리 출처
- APK: META-INF/<group>_<artifact>.version (androidx 등), META-INF/maven/<group>/<artifact>/pom.properties
- 소스·프로젝트 디렉터리: gradle.lockfile(*.lockfile), build.gradle(.kts)와 버전 카탈로그(gradle/*.versions.toml), Podfile.lock,
  Package.resolved(v1/v2), 디컴파일 출력에 남은 META-INF/*.version, pom.properties
- 디컴파일 코드의 버전 상수: okhttp3/internal(2.x 는 com/squareup/okhttp/internal) 의 "okhttp/x.y.z" (androidx 밖의 라이브러리는 META-INF 에 버전 파일이 없는 경우가 많다)
앱에 들어 있으나 인벤토리에 좌표가 없는 SDK 패키지는 '버전 미상' 으로 나열하고 조회한 것으로 세지 않는다. 하나라도 있으면 미발견은 review 이다.
확정 근거의 조건: 배포되는 실행 구성을 담은 잠금 파일이 있고, 모든 모듈의 선언이 잠금 파일에 있으며, 목록 밖의 라이브러리(직접 넣은 jar·aar·so,
다른 패키지 관리자의 목록)가 없을 때만 미발견이 pass 이다.
OSV 조회는 https://api.osv.dev/v1/querybatch 에 100건 단위로 POST 한다 (Maven, SwiftURL). CocoaPods 는 인벤토리 전용.
서버 인증서는 httpx 기본 목록(certifi)으로 검증하고, Windows 에서는 그 PC 에 따로 설치된 신뢰 루트를 더한다 (osv_tls_context).
네트워크 실패 시 인벤토리를 첨부해 review 로 강등한다.
"""
from __future__ import annotations

import json
import os
import plistlib
import re
import ssl
import sys
import zipfile
import zlib
from contextlib import suppress
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path
from typing import Any, Callable, Iterable

import httpx

from .base import CheckContext, failed, passed, register, review, skipped, supported
from .source_grep import EXCLUDE_DIRS, blank_comments

OSV_URL = "https://api.osv.dev/v1/querybatch"
OSV_BATCH = 100
DEFAULT_TIMEOUT = 20.0
DEFAULT_MAX_ITEMS = 80
QUERYABLE_ECOSYSTEMS = ("Maven", "SwiftURL")
OKHTTP_COORDINATE = "com.squareup.okhttp3:okhttp"
# User-Agent 버전 상수가 남는 internal 패키지 → 좌표. 2.x 는 패키지와 배포 좌표가 모두 다르다
OKHTTP_PACKAGES = {"okhttp3": OKHTTP_COORDINATE, "com/squareup/okhttp": "com.squareup.okhttp:okhttp"}
# OkHttp 가 User-Agent 로 쓰는 버전 상수. 2.x·3.x internal/Version, 4.x internal/Util, 5.x internal/_Util*·BridgeInterceptor 에 남는다
OKHTTP_VERSION_RX = re.compile(r'"okhttp/(\d{1,3}\.\d{1,3}\.\d{1,4}(?:-[\w.]{1,30})?)"')
MAX_CONSTANT_FILE = 2 * 1024 * 1024
DEP_FILE_NAMES = frozenset({"gradle.lockfile", "build.gradle", "build.gradle.kts", "Podfile.lock", "Package.resolved"})
GRADLE_BUILD_FILES = ("build.gradle", "build.gradle.kts")
WALK_EXCLUDE = EXCLUDE_DIRS | {"Pods", ".build", "DerivedData", ".venv", "venv"}
MAX_WALK_DEPTH = 4
MAX_WALK_FILES = 20000
# 상위 디렉터리를 의존성 탐색 루트로 삼는 조건: 앱 프로젝트 루트 또는 디컴파일 출력 루트의 표지 파일이 있을 때만
# (여러 진단 대상이 나란히 놓인 작업 디렉터리에서 형제 프로젝트의 잠금 파일이 혼입되는 것을 막는다)
PROJECT_ROOT_MARKERS = frozenset({"settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts",
                                  "gradle.lockfile", "gradlew", "Podfile", "Podfile.lock", "Package.swift",
                                  "Package.resolved", "pubspec.yaml", "apktool.yml", "AndroidManifest.xml"})
PROJECT_ROOT_SUFFIXES = (".xcodeproj", ".xcworkspace")


def looks_like_project_root(path: str | Path) -> bool:
    """디렉터리가 앱 프로젝트 루트(gradle/CocoaPods/SwiftPM/Xcode) 또는 jadx·apktool 출력 루트처럼 보이는지."""
    p = Path(path)
    if not p.is_dir():
        return False
    try:
        names = {e.name for e in os.scandir(p)}
    except OSError:
        return False
    if names & PROJECT_ROOT_MARKERS or any(n.endswith(PROJECT_ROOT_SUFFIXES) for n in names):
        return True
    return (p / "resources" / "AndroidManifest.xml").is_file()       # jadx 출력 (sources/ + resources/)

VERSION_RX = re.compile(r"^\d[\w.+\-]*$")
LOCKFILE_RX = re.compile(r"^([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+):([^=\s]+)=")
GRADLE_CONFS = r"(?:implementation|api|compileOnly|runtimeOnly|kapt|ksp|annotationProcessor|debugImplementation|releaseImplementation)"
GRADLE_STR_RX = re.compile(r"^\s*" + GRADLE_CONFS + r"\s*(?:\(\s*)?[\"']([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+):([^\"'\s]+)[\"']")
GRADLE_MAP_RX = re.compile(r"^\s*" + GRADLE_CONFS + r"\s*(?:\(\s*)?group\s*[:=]\s*[\"']([^\"']+)[\"']\s*,\s*name\s*[:=]\s*[\"']([^\"']+)[\"']\s*,\s*version\s*[:=]\s*[\"']([^\"']+)[\"']")
POD_RX = re.compile(r"^  - ([^\s(]+) \(([^)\s]+)\)")
# 배포되는 앱에 들어가는 선언 (시험·디버그 변형, 애노테이션 처리기, compileOnly 는 제외). 인자는 줄 끝까지
RUNTIME_DECL_RX = re.compile(r"(?:^|[{;])[ \t]*(?!(?:test|androidTest|debug|lint)[A-Z])(?:\w*[iI]mplementation|api|\w+Api|\w*[rR]untimeOnly)\b(?:[ \t]*\(\s*|\s+)(\S.*)$", re.MULTILINE)
DECL_COORD_RX = re.compile(r"[\"']([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+)(?=[:\"'@])(?::([^\"'@\s]+))?")
DECL_MAP_RX = re.compile(r"group\s*[:=]\s*[\"']([^\"']+)[\"']\s*,\s*name\s*[:=]\s*[\"']([^\"']+)[\"'](?:\s*,\s*version\s*[:=]\s*[\"']([^\"']+)[\"'])?")
DECL_ALIAS_RX = re.compile(r"(?<![\w.\"'])([a-zA-Z]\w*)((?:\.\w+)+)")
CATALOG_SUFFIX = ".versions.toml"
BUILD_TOOL_DIRS = frozenset({"buildSrc", "build-logic", "buildLogic", "gradle"})      # 빌드 스크립트의 의존성: 앱에 들어가지 않는다
# 이 점검이 조회하지 않는 패키지 관리자의 목록
OTHER_DEP_FILES = frozenset({"package.json", "pubspec.yaml", "conanfile.txt", "conanfile.py", "vcpkg.json", "Cargo.toml", "go.mod", "packages.config"})
LOCAL_LIBRARY_EXTS = (".jar", ".aar", ".so", ".a")
FRAMEWORK_DIR_EXTS = (".framework", ".xcframework")
MAX_NATIVE_BYTES = 64 * 1024 * 1024
MAX_GAP_LINES = 20
# 네이티브 라이브러리에 남는 서드파티 버전 문자열
NATIVE_VERSION_RX = re.compile(rb"OpenSSL \d+\.\d+\.\d+[a-z]*|libcurl/\d+\.\d+(?:\.\d+)?|libpng version \d+\.\d+\.\d+|(?:de|in)flate 1\.\d+(?:\.\d+)+(?= Copyright)"
                               rb"|FFmpeg version [\w.\-]+|mbed TLS \d+\.\d+\.\d+|wolfSSL \d+\.\d+\.\d+|libjpeg-turbo version \d+\.\d+\.\d+|expat_\d+\.\d+\.\d+"
                               rb"|LIBTIFF, Version \d+\.\d+\.\d+|OpenCV \d+\.\d+\.\d+|SQLite (?:version )?3\.\d+\.\d+")
META_VERSION_RX = re.compile(r"(?:^|/)META-INF/([A-Za-z0-9_.\-]+)\.version$")
POM_PROPS_RX = re.compile(r"(?:^|/)META-INF/maven/([^/]+)/([^/]+)/pom\.properties$")
# META-INF/*.version 중 Maven 좌표(group_artifact) 규칙을 따르지 않는 알려진 파일명
META_VERSION_ALIASES = {
    "kotlinx_coroutines_core": ("org.jetbrains.kotlinx", "kotlinx-coroutines-core"),
    "kotlinx_coroutines_android": ("org.jetbrains.kotlinx", "kotlinx-coroutines-android"),
}


ZIP_READ_ERRORS = (zipfile.BadZipFile, OSError, KeyError, ValueError, RuntimeError, NotImplementedError, EOFError, zlib.error)


def read_zip_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes | None:
    """ZIP 엔트리를 선언된 크기까지만 읽는다. 읽을 수 없으면 None.

    ZipFile.read 는 선언된 크기와 무관하게 압축 데이터를 모두 풀어, 크기를 작게 적은 압축 폭탄이 상한 검사를 지나 메모리를 소진한다.
    Android 가 쓰지 않는 압축 방식(bzip2·LZMA)은 풀리는 양을 제한할 수 없어 읽지 않는다."""
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        return None
    try:
        with zf.open(info) as f:
            return f.read(info.file_size)
    except ZIP_READ_ERRORS:
        return None


class OsvError(RuntimeError):
    """OSV 조회 실패 (네트워크·응답 형식)."""


@dataclass
class Component:
    """의존성 컴포넌트 1건."""

    name: str                 # Maven: group:artifact, CocoaPods: 포드명, SwiftURL: 패키지명
    version: str | None
    ecosystem: str            # Maven | CocoaPods | SwiftURL
    source: str               # 발견 위치 (파일명 또는 archive!entry)
    url: str | None = None    # SwiftURL: 저장소 URL

    @property
    def label(self) -> str:
        return f"{self.name}@{self.version or '버전 미상'}"

    @property
    def queryable(self) -> bool:
        if not self.version or self.ecosystem not in QUERYABLE_ECOSYSTEMS:
            return False
        return bool(self.url) if self.ecosystem == "SwiftURL" else True

    def osv_query(self) -> dict[str, Any]:
        pkg_name = self.url if self.ecosystem == "SwiftURL" else self.name
        return {"package": {"name": pkg_name, "ecosystem": self.ecosystem}, "version": self.version}

    def describe(self) -> str:
        extra = f", {self.url}" if self.url else ""
        return f"{self.label} ({self.ecosystem}, {self.source}{extra})"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# --- 파서 ---------------------------------------------------------------

def _clean_version(v: str | None) -> str | None:
    if not v:
        return None
    v = v.strip().strip("\"'")
    return v if VERSION_RX.match(v) and "$" not in v and "+" not in v else None


# 앱에 배포되지 않는 Gradle 구성: 시험, 컴파일러와 그 플러그인, 주석 처리기, 빌드 도구. 이름을 모르는 구성은 배포되는 것으로 본다
_TOOL_CONFIG_RX = re.compile(r"^test(?=[A-Z]|$)|Test(?=[A-Z]|$)|unified-test-platform|Compiler(?:Plugin|Classpath)|BuildTools|KlibCommonizer"
                             r"|[aA]nnotationProcessor|ProcessorClasspath|^(?:kapt|ksp|lint|jacoco|ktlint|detekt|classpath$)")
_DEBUG_CONFIG_RX = re.compile(r"^debug(?=[A-Z]|$)|Debug(?=[A-Z]|$)")


def _is_release_runtime(config: str) -> bool:
    return config.lower().endswith("runtimeclasspath") and not re.search(r"debug|test", config, re.IGNORECASE)


def parse_gradle_lockfile(text: str, source: str = "gradle.lockfile") -> list[Component]:
    """앱에 배포되는 컴포넌트. 구성이 모두 빌드 도구·시험용인 줄은 뺀다. 디버그 구성에만 있는 줄은 같은 파일이 릴리즈 구성도 잠글 때 뺀다."""
    rows: list[tuple[re.Match, list[str]]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("empty="):
            continue
        m = LOCKFILE_RX.match(line)
        if m:
            rows.append((m, [c.strip() for c in line[m.end():].split(",")]))
    release = any(_is_release_runtime(c) for _, configs in rows for c in configs)
    return [Component(f"{m.group(1)}:{m.group(2)}", _clean_version(m.group(3)), "Maven", source) for m, configs in rows
            if not all(_TOOL_CONFIG_RX.search(c) or release and _DEBUG_CONFIG_RX.search(c) for c in configs)]


def parse_build_gradle(text: str, source: str = "build.gradle") -> list[Component]:
    """implementation/api/compileOnly 등 선언 중 명시적 group:artifact:version 만 추출 (변수·동적 버전 제외)."""
    out: list[Component] = []
    for line in text.splitlines():
        m = GRADLE_STR_RX.match(line) or GRADLE_MAP_RX.match(line)
        if not m:
            continue
        version = _clean_version(m.group(3))
        if version:
            out.append(Component(f"{m.group(1)}:{m.group(2)}", version, "Maven", source))
    return out


def parse_podfile_lock(text: str, source: str = "Podfile.lock") -> list[Component]:
    """PODS: 절의 최상위 '  - Name (version)' 줄만 추출 (하위 의존성 제약 제외)."""
    out: list[Component] = []
    in_pods = False
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line.startswith(" "):
            in_pods = line.strip() == "PODS:"
            continue
        if not in_pods:
            continue
        m = POD_RX.match(line)
        if m and VERSION_RX.match(m.group(2)):
            out.append(Component(m.group(1), m.group(2), "CocoaPods", source))
    return out


def parse_package_resolved(text: str, source: str = "Package.resolved") -> list[Component]:
    """SwiftPM Package.resolved v1(object.pins[].package/repositoryURL) 및 v2/v3(pins[].identity/location)."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    pins = data.get("pins")
    if pins is None and isinstance(data.get("object"), dict):
        pins = data["object"].get("pins")
    out: list[Component] = []
    for pin in pins or []:
        if not isinstance(pin, dict):
            continue
        name = pin.get("identity") or pin.get("package")
        url = pin.get("location") or pin.get("repositoryURL")
        state = pin.get("state") if isinstance(pin.get("state"), dict) else {}
        version = state.get("version") if isinstance(state.get("version"), str) else None
        if not name:
            continue
        out.append(Component(str(name), version, "SwiftURL", source, url=str(url) if url else None))
    return out


def parse_meta_inf_version(entry: str, content: str, source: str) -> Component | None:
    """META-INF/<group>_<artifact>.version → group:artifact@내용. 좌표 규칙에 맞지 않으면 None."""
    m = META_VERSION_RX.search(entry)
    if not m:
        return None
    stem = m.group(1)
    version = _clean_version(content.strip().splitlines()[0] if content.strip() else "")
    if stem in META_VERSION_ALIASES:
        group, artifact = META_VERSION_ALIASES[stem]
    elif "_" in stem:
        group, artifact = stem.split("_", 1)
        if "." not in group:
            return None
    else:
        return None
    return Component(f"{group}:{artifact}", version, "Maven", source)


def parse_pom_properties(entry: str, content: str, source: str) -> Component | None:
    m = POM_PROPS_RX.search(entry)
    if not m:
        return None
    props: dict[str, str] = {}
    for line in content.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, _, v = line.partition("=")
            props[k.strip()] = v.strip()
    group = props.get("groupId") or m.group(1)
    artifact = props.get("artifactId") or m.group(2)
    return Component(f"{group}:{artifact}", _clean_version(props.get("version")), "Maven", source)


def inventory_from_apk(path: str | Path, unread: list[str] | None = None) -> list[Component]:
    """APK 의 META-INF/*.version, META-INF/maven/**/pom.properties 로 컴포넌트 목록 구성. unread 에는 읽지 못한 버전 파일을 채운다."""
    out: list[Component] = []
    name = os.path.basename(str(path))
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            n = info.filename
            if not n.startswith("META-INF/") or info.file_size > 64 * 1024:
                continue
            if n.endswith(".version") or n.endswith("/pom.properties"):
                raw = read_zip_entry(zf, info)
                if raw is None:
                    if unread is not None:
                        unread.append(n)
                    continue
                content = raw.decode("utf-8", "replace")
                comp = parse_meta_inf_version(n, content, f"{name}!{n}") if n.endswith(".version") \
                    else parse_pom_properties(n, content, f"{name}!{n}")
                if comp:
                    out.append(comp)
    return out


def parse_dependency_file(path: str | Path, source: str | None = None) -> list[Component]:
    """의존성 파일 1개를 파싱한다. source 는 증적에 표시할 출처(기본: 파일명, 호출자가 루트 기준 상대 경로를 줄 수 있음)."""
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    name = p.name
    posix = p.as_posix()
    label = source or name
    if name.endswith(".lockfile"):
        return parse_gradle_lockfile(text, label)
    if name in ("build.gradle", "build.gradle.kts"):
        return parse_build_gradle(text, label)
    if name == "Podfile.lock":
        return parse_podfile_lock(text, label)
    if name == "Package.resolved":
        return parse_package_resolved(text, label)
    if name.endswith(".version"):
        comp = parse_meta_inf_version(posix, text, source or f"META-INF/{name}")
        return [comp] if comp else []
    if name == "pom.properties":
        comp = parse_pom_properties(posix, text, source or (posix[posix.find("META-INF/"):] if "META-INF/" in posix else name))
        return [comp] if comp else []
    return []


def _is_dependency_file(path: str) -> bool:
    name = os.path.basename(path)
    if name in DEP_FILE_NAMES or name.endswith(".lockfile"):
        return True
    posix = path.replace(os.sep, "/")
    if name.endswith(".version") and "/META-INF/" in f"/{posix}":
        return True
    return name == "pom.properties" and "/META-INF/maven/" in f"/{posix}"


def is_complete_source(name: str) -> bool:
    """앱의 전이 의존성까지 확정 버전으로 기록하는 잠금 파일인지 (build.gradle·META-INF 는 일부 의존성만 담고, buildscript-·settings- 잠금 파일은
    빌드 도구의 것이다)."""
    base = os.path.basename(name)
    return base.endswith(".lockfile") and not base.startswith(("buildscript-", "settings-")) or base in ("Podfile.lock", "Package.resolved")


def locks_release(path: str | Path) -> bool:
    """잠금 파일이 배포되는 앱의 실행 구성을 담는지. Gradle 잠금 파일은 줄마다 구성 이름을 적으므로 시험·컴파일 구성만 잠근 파일을 구분한다."""
    if not is_complete_source(str(path)):
        return False
    if not str(path).endswith(".lockfile"):
        return True
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    names = {c.strip() for line in lines if "=" in line and not line.startswith("#") for c in line.split("=", 1)[1].split(",")}
    return any(_is_release_runtime(n) for n in names)


def find_dependency_files(roots: Iterable[str | Path], max_depth: int = MAX_WALK_DEPTH,
                          max_files: int = MAX_WALK_FILES, truncated: list[str] | None = None) -> list[Path]:
    """루트 디렉터리들을 제한 깊이로 순회해 의존성 선언·잠금 파일을 찾는다 (중복 제거, 정렬). truncated 에는 중단 사유를 채운다."""
    found: dict[str, Path] = {}
    seen_roots: set[str] = set()
    visited = 0
    for root in roots:
        if not root:
            continue
        rp = Path(root)
        if not rp.is_dir():
            continue
        real = os.path.realpath(rp)
        if real in seen_roots:
            continue
        seen_roots.add(real)
        for dirpath, dirnames, filenames in os.walk(rp):
            depth = 0 if dirpath == str(rp) else os.path.relpath(dirpath, rp).count(os.sep) + 1
            deep = "/META-INF" in dirpath.replace(os.sep, "/")[-240:]          # maven/<group>/<artifact>/pom.properties 는 깊이 제한보다 아래에 있다
            dirnames[:] = sorted(d for d in dirnames if d not in WALK_EXCLUDE) if depth < max_depth or deep and depth < max_depth + 4 else []
            for fn in filenames:
                visited += 1
                if visited > max_files:
                    if truncated is not None:
                        truncated.append(f"의존성 파일 탐색 한도 {max_files}개 초과, {os.path.relpath(dirpath, rp)} 이후 미확인")
                    return sorted(found.values(), key=str)
                p = os.path.join(dirpath, fn)
                if _is_dependency_file(p):
                    found.setdefault(os.path.realpath(p), Path(p))
    return sorted(found.values(), key=str)


def catalog_libraries(path: Path) -> dict[str, list[tuple[str, str | None]]]:
    """버전 카탈로그의 접근자(libs.okhttp.core, libs.bundles.net) → [(group:artifact, 버전 또는 None)]. 파일 이름이 접근자의 첫 조각이다."""
    try:
        text = re.sub(r"(?m)^[ \t]*#.*$", "", path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return {}
    root = path.name[:-len(CATALOG_SUFFIX)]
    parts = re.split(r"(?m)^[ \t]*\[(\w+)\][ \t]*$", text)
    entries = {parts[i]: re.findall(r"(?ms)^[ \t]*([\w.\-]+)[ \t]*=[ \t]*(\{[^}]{0,4000}\}|\[[^\]]{0,10000}\]|[\"'][^\"'\n]*[\"'])", parts[i + 1]) for i in range(1, len(parts) - 1, 2)}

    def field(body: str, key: str) -> str | None:
        m = re.search(rf"(?<![\w.]){key}\s*=\s*[\"']([^\"']+)[\"']", body)
        return m.group(1) if m else None

    def accessor(alias: str) -> str:
        return re.sub(r"[-_]", ".", alias)
    versions = {k: (v.strip("\"'") if v[0] in "\"'" else field(v, "strictly") or field(v, "require")) for k, v in entries.get("versions", [])}
    out: dict[str, list[tuple[str, str | None]]] = {}
    for alias, body in entries.get("libraries", []):
        if body[0] == "{":
            name = field(body, "module") or ":".join(filter(None, (field(body, "group"), field(body, "name"))))
            version = field(body, "version") or versions.get(field(body, r"version\.ref") or "")
        else:
            name, _, version = body.strip("\"'").rpartition(":") if body.count(":") > 1 else (body.strip("\"'"), "", None)
        if name.count(":") == 1:
            out[f"{root}.{accessor(alias)}"] = [(name, _clean_version(version))]
    for alias, body in entries.get("bundles", []):
        members = [f"{root}.{accessor(a)}" for a in re.findall(r"[\"']([^\"']+)[\"']", body)]
        out[f"{root}.bundles.{accessor(alias)}"] = [lib for m in members for lib in out.get(m, [])]
    return out


def declared_libraries(path: Path, catalogs: dict[str, list[tuple[str, str | None]]]) -> tuple[list[tuple[str, str | None]], list[str]]:
    """build.gradle(.kts) 이 배포되는 앱에 넣는 외부 라이브러리 → ([(group:artifact, 버전 또는 None)], 좌표를 알 수 없는 선언).

    같은 빌드의 모듈(project), 버전만 정하는 플랫폼(BOM), 파일 지정(files·fileTree, 목록 밖 라이브러리로 따로 센다)은 제외한다."""
    try:
        text = blank_comments(path.read_text(encoding="utf-8", errors="replace"), "build.kts")
    except OSError:
        return [], [path.name]
    found: list[tuple[str, str | None]] = []
    unknown: list[str] = []
    for m in RUNTIME_DECL_RX.finditer(text):
        arg = m.group(1).strip()
        if arg.startswith(("=", "{", ".")) or re.match(r"\(?\s*(?:project\b|projects\.|(?:enforcedP|p)latform\b|files\b|fileTree\b|gradleApi\b|localGroovy\b)", arg):
            continue
        libs = [(f"{g}:{a}", _clean_version(v)) for g, a, v in DECL_COORD_RX.findall(arg) + DECL_MAP_RX.findall(arg)]
        if kotlin := re.match(r"kotlin\(\s*[\"']([\w\-]+)[\"']", arg):
            libs = [(f"org.jetbrains.kotlin:kotlin-{kotlin.group(1)}", None)]
        for root, rest in [] if libs else DECL_ALIAS_RX.findall(arg):
            libs += catalogs.get(root + rest, [])
        found += libs
        if not libs:
            unknown.append(arg[:80])
    return found, unknown


def dedupe_components(components: Iterable[Component]) -> list[Component]:
    seen: dict[tuple[str, str, str | None], Component] = {}
    for c in components:
        seen.setdefault((c.ecosystem, c.name.lower(), c.version), c)
    return list(seen.values())


def _project_ancestors(path: Path, levels: int) -> list[str]:
    """path 의 상위 디렉터리 중 프로젝트/디컴파일 루트 표지가 있는 것만 (levels 단계까지)."""
    out: list[str] = []
    cur = path
    for _ in range(levels):
        if cur.parent == cur:
            break
        cur = cur.parent
        if looks_like_project_root(cur):
            out.append(str(cur))
    return out


def _candidate_roots(ctx: CheckContext, params: dict) -> list[str]:
    """의존성 파일 탐색 루트: 명시 root, source_dir(+표지가 있는 상위 1단계), manifest 디렉터리,
    app_dir(+표지가 있는 상위 2단계). 표지 없는 상위 디렉터리는 포함하지 않는다."""
    t = ctx.target
    roots: list[str] = []
    if params.get("root"):
        roots.append(str(params["root"]))
    if t.source_dir:
        roots.append(t.source_dir)
        roots += _project_ancestors(Path(t.source_dir), 1)
    if t.manifest:
        roots.append(str(Path(t.manifest).parent))
    if t.app_dir:
        p = Path(t.app_dir)
        roots.append(str(p))
        roots += _project_ancestors(p, 2)
    out: list[str] = []
    for r in roots:
        if r not in out and Path(r).is_dir():
            out.append(r)
    return out


def _display_source(path: Path, roots: Iterable[str | Path]) -> str:
    """증적용 출처: 파일을 포함하는 가장 깊은 탐색 루트 기준 상대 경로 (없으면 파일명)."""
    real = os.path.realpath(path)
    best: str | None = None
    for root in roots:
        rr = os.path.realpath(root)
        if real.startswith(rr.rstrip(os.sep) + os.sep) and (best is None or len(rr) > len(best)):
            best = rr
    return os.path.relpath(real, best).replace(os.sep, "/") if best else path.name


def collect_inventory(ctx: CheckContext, params: dict) -> tuple[list[Component], list[str], list[str]]:
    """대상에서 수집 가능한 모든 의존성 컴포넌트. 반환: (컴포넌트, 출처 목록, 오류 메시지).
    출처는 탐색 루트 기준 상대 경로로 기록해 어느 디렉터리에서 온 파일인지 증적에서 식별할 수 있게 한다."""
    comps: list[Component] = []
    sources: list[str] = []
    errors: list[str] = []
    t = ctx.target
    if t.apk and Path(t.apk).is_file():
        try:
            unread: list[str] = []
            found = inventory_from_apk(t.apk, unread)
            comps += found
            errors += [f"{os.path.basename(t.apk)}!{n}: 버전 파일 읽기 실패" for n in unread[:MAX_GAP_LINES]]
            sources.append(f"{os.path.basename(t.apk)} (META-INF {len(found)}건)")
        except ZIP_READ_ERRORS as e:
            errors.append(f"{os.path.basename(t.apk)}: APK 열기 실패 ({e})")
    explicit = [str(p) for p in (params.get("files") or []) + list(t.extra.get("sca_files") or [])]
    files = [Path(p) for p in explicit if Path(p).is_file()]
    located: list[tuple[Path, str]] = [(f, f.name) for f in files]
    roots = _candidate_roots(ctx, params)
    for f in find_dependency_files(roots, truncated=errors):
        if f not in files:
            located.append((f, _display_source(f, roots)))
    catalogs = _catalogs(roots)
    locked = {c.name for f, src in located if is_complete_source(f.name) for c in parse_dependency_file(f, source=src)}
    for f, src in located:
        found = parse_dependency_file(f, source=src)
        if f.name in GRADLE_BUILD_FILES:                   # 카탈로그로 선언한 라이브러리. 잠금 파일에 있으면 그 버전이 실제 배포 버전이다
            known = {c.name for c in found} | locked
            found += [Component(name, version, "Maven", src) for name, version in declared_libraries(f, catalogs)[0] if version and name not in known]
        if found:
            comps += found
            sources.append(f"{src} ({len(found)}건)")
        elif is_complete_source(f.name):
            errors.append(f"{src}: 잠금 파일에서 컴포넌트를 해석하지 못함")
    for package, coordinate in OKHTTP_PACKAGES.items() if ctx.target.platform == "android" and t.source_dir and Path(t.source_dir).is_dir() else ():
        if any(c.name == coordinate and c.version for c in comps):
            continue
        # 5.x 는 okhttp·okhttp-jvm·okhttp-android 로 나뉜다. 다른 좌표의 빈 응답이 '취약점 없음' 으로 읽히지 않도록 버전 미상에 둔다
        known = {v: src for v, src in okhttp_constants(t.source_dir, package).items() if int(v.partition(".")[0]) < 5}
        comps += [Component(coordinate, v, "Maven", f"{src} 버전 상수") for v, src in known.items()]
        sources += [f"{src} (버전 상수 1건)" for src in dict.fromkeys(known.values())]
    return dedupe_components(comps), sources, errors


def _catalogs(roots: Iterable[str | Path]) -> dict[str, list[tuple[str, str | None]]]:
    return {k: v for r in roots for p in sorted(Path(r).glob(f"gradle/*{CATALOG_SUFFIX}")) for k, v in catalog_libraries(p).items()}


def okhttp_constants(source_dir: str | Path, package: str = "okhttp3") -> dict[str, str]:
    """소스 트리의 <package>/internal 에 남은 버전 상수 → {버전: 파일 상대 경로}. 앱 코드가 만든 User-Agent 문자열은 보지 않는다."""
    found: dict[str, str] = {}
    for root in android_package_roots(source_dir):
        base = root / package / "internal"
        for path in sorted([*base.glob("*"), *(base / "http").glob("BridgeInterceptor.*")]):
            try:
                if path.suffix not in CLASS_EXTS or not path.is_file() or path.stat().st_size > MAX_CONSTANT_FILE:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for version in OKHTTP_VERSION_RX.findall(text):
                found.setdefault(version, _display_source(path, [source_dir]))
    return found


def unlisted_sdks(ctx: CheckContext, components: Iterable[Component], constants: dict[str, str] | None = None) -> list[str]:
    """앱에 들어 있는 서드파티 패키지 중 인벤토리에 좌표가 없는 것. 앱 자신의 패키지와 빌드용 주석 패키지는 제외한다.

    이름을 모르는 패키지는 디컴파일 결과에서만 나열한다. 개발 프로젝트의 소스 트리에 있는 미분류 패키지는 앱의 다른 모듈일 수 있다."""
    from .code_scope import _manifest_package, app_prefixes, package_origin, shared_vendors
    t = ctx.target
    if ctx.target.platform != "android" or not t.source_dir or not Path(t.source_dir).is_dir():
        return []
    roots = android_package_roots(t.source_dir)
    decompiled = any(r.name == "sources" or r.name.startswith("smali") for r in roots)
    package = t.package or (_manifest_package(Path(t.manifest)) if t.manifest else "")
    prefixes, shared = app_prefixes(package), shared_vendors(package)
    groups = {c.name.partition(":")[0] for c in components if c.ecosystem == "Maven"}
    listed = {MAVEN_GROUP_PACKAGES.get(g) or sdk_group(g)[0] for g in groups}
    out: list[str] = []
    for row in android_sdk_inventory(t.source_dir, package):
        prefix, sdk = row["prefix"], row["sdk"]
        origin = package_origin(prefix.replace(".", "/") + "/", prefixes, shared)
        if prefix in listed and prefix in SHARED_PREFIXES:
            out += [f"{sdk} ({child})" for child in _child_packages(roots, prefix)
                    if not any(g == child or g.startswith(child + ".") for g in groups) and package_origin(child.replace(".", "/") + "/", prefixes, shared) != "app"]
        if prefix in listed or origin == "app" or not (decompiled and package) and (sdk is None or origin == "unknown" and prefix not in SDK_DISPLAY_NAMES):
            continue
        name = f"{sdk} ({prefix}) 클래스 {row['classes']}개" if sdk else f"{prefix} 클래스 {row['classes']}개 (미분류 패키지)"
        if prefix == "okhttp3" and constants:
            name += f", 코드 상수 {', '.join(sorted(constants))} (5.x 는 배포 좌표가 나뉘어 미조회)"
        out.append(name)
    if decompiled and not any(g == "org.jetbrains.kotlin" for g in groups) and any((r / "kotlin").is_dir() for r in roots):
        out.append("Kotlin 표준 라이브러리 (kotlin)")
    return out


def _child_packages(roots: Iterable[Path], prefix: str) -> list[str]:
    """prefix 바로 아래의 패키지 이름."""
    found = {d.name for r in roots for d in r.joinpath(*prefix.split(".")).glob("*") if d.is_dir()}
    return [f"{prefix}.{name}" for name in sorted(found)]


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _native_version(data: bytes) -> str:
    return ", ".join(sorted({m.decode("ascii", "replace") for m in NATIVE_VERSION_RX.findall(data)}))


def _local_libraries(roots: Iterable[str | Path], known: set[str]) -> tuple[list[str], list[str]]:
    """탐색 루트에서 의존성 목록 밖의 라이브러리 파일(jar·aar·so·a·framework)과 다른 패키지 관리자의 목록을 찾는다 → (라이브러리, 목록).

    디컴파일 결과의 lib/<abi>/ 에 있는 so 는 잠금 파일에 적힌 라이브러리가 넣은 것일 수 있으므로 서드파티 버전 문자열이 있을 때만 센다."""
    libraries: dict[str, str] = {}
    others: set[str] = set()
    seen: set[str] = set()
    for root in roots:
        project = any((Path(root) / n).is_file() for n in PROJECT_ROOT_MARKERS - {"apktool.yml", "AndroidManifest.xml"})
        for dirpath, dirnames, filenames in os.walk(root):
            real = os.path.realpath(dirpath)
            if real in seen:
                dirnames[:] = []
                continue
            seen.add(real)
            rel = os.path.relpath(dirpath, root).replace(os.sep, "/")
            for d in [d for d in dirnames if d.endswith(FRAMEWORK_DIR_EXTS)]:
                if _norm(d.rsplit(".", 1)[0]) not in known:
                    libraries.setdefault(d, f"{rel}/{d}")
            dirnames[:] = [d for d in dirnames if d not in WALK_EXCLUDE and not d.endswith(FRAMEWORK_DIR_EXTS)]
            for fn in filenames:
                path = Path(dirpath) / fn
                if fn in OTHER_DEP_FILES:
                    others.add(f"{rel}/{fn}".removeprefix("./"))
                if not fn.endswith(LOCAL_LIBRARY_EXTS) or fn == "gradle-wrapper.jar" or fn in libraries:
                    continue
                version = ""
                if fn.endswith((".jar", ".aar")) and _has_coordinates(path):
                    continue
                if fn.endswith(".so"):
                    try:
                        version = _native_version(path.read_bytes()) if path.stat().st_size <= MAX_NATIVE_BYTES else "크기 초과로 버전 미확인"
                    except OSError:
                        version = "읽기 실패로 버전 미확인"
                    if not version and not (project and re.search(r"(?:^|/)(?:jniLibs|libs)(?:/|$)", rel)):
                        continue
                libraries[fn] = f"{rel}/{fn}".removeprefix("./") + (f" ({version})" if version else "")
    return list(libraries.values()), sorted(others)


def _has_coordinates(path: Path) -> bool:
    """jar·aar 안에 Maven 좌표가 있는지. 있으면 collect_inventory 가 컴포넌트로 조회한다."""
    try:
        return bool(inventory_from_apk(path))
    except ZIP_READ_ERRORS:
        return False


def lock_gaps(ctx: CheckContext, params: dict, components: list[Component]) -> list[str]:
    """잠금 파일이 있어도 조회 목록에 들어가지 않은 의존성 (모듈의 선언, 직접 넣은 라이브러리, 다른 패키지 관리자)."""
    t = ctx.target
    roots = _candidate_roots(ctx, params)
    files = find_dependency_files(roots)
    locked = {c.name for f in files if is_complete_source(f.name) for c in parse_dependency_file(f)}
    catalogs = _catalogs(roots)
    gaps: list[str] = []
    for f in files:
        src = _display_source(f, roots)
        if f.name not in GRADLE_BUILD_FILES or BUILD_TOOL_DIRS & set(src.split("/")[:-1]):
            continue
        declared, unknown = declared_libraries(f, catalogs)
        gaps += [f"{src}: {name} 선언이 잠금 파일에 없음" for name in dict.fromkeys(n for n, _ in declared if n not in locked)]
        gaps += [f"{src}: 좌표를 해석하지 못한 선언 {arg}" for arg in unknown]
    libraries, others = _local_libraries(roots, {_norm(c.name.rsplit("/", 1)[-1]) for c in components})
    gaps += [f"잠금 파일에 적히지 않는 라이브러리 {lib}" for lib in libraries]
    gaps += [f"조회하지 않는 패키지 목록 {name}" for name in others]
    if t.apk and Path(t.apk).is_file():
        try:
            with zipfile.ZipFile(t.apk) as zf:
                natives: dict[str, zipfile.ZipInfo] = {}
                for info in zf.infolist():
                    if info.filename.startswith("lib/") and info.filename.endswith(".so"):
                        natives.setdefault(info.filename.rsplit("/", 1)[-1], info)
                for info in natives.values():
                    raw = read_zip_entry(zf, info) if info.file_size <= MAX_NATIVE_BYTES else b""
                    version = "크기 초과로 버전 미확인" if info.file_size > MAX_NATIVE_BYTES else "읽기 실패로 버전 미확인" if raw is None else _native_version(raw)
                    if version:
                        gaps.append(f"잠금 파일에 적히지 않는 라이브러리 {os.path.basename(t.apk)}!{info.filename} ({version})")
        except ZIP_READ_ERRORS as e:
            gaps.append(f"{os.path.basename(t.apk)}: 네이티브 라이브러리 확인 실패 ({e})")
    return list(dict.fromkeys(gaps))


# --- OSV 조회 -------------------------------------------------------------

def osv_tls_context() -> ssl.SSLContext:
    """OSV 조회 전용 TLS 설정. httpx 기본 목록에 Windows PC 에 따로 설치된 신뢰 루트(서버 인증 용도)를 더한다. 검증은 그대로 수행한다.

    사내망의 TLS 검사 장비는 자체 루트로 서명한 인증서를 보내며, 그 루트는 Windows 의 ROOT 저장소에만 등록되고 httpx 기본 목록에는 없다.
    Microsoft 가 배포하는 공인 루트(AuthRoot 저장소)는 더하지 않는다. 신뢰를 거둔 기관도 목록에 남고 그 표시는 ssl 모듈로 읽을 수 없으며,
    유효한 기관은 기본 목록에 있다. 중간 인증서 저장소(CA)도 신뢰 대상 목록이 아니므로 읽지 않는다.
    SSL_CERT_FILE·SSL_CERT_DIR 로 목록을 지정한 환경에는 더하지 않는다."""
    context = httpx.create_ssl_context()
    if sys.platform != "win32" or os.environ.get("SSL_CERT_FILE") or os.environ.get("SSL_CERT_DIR"):
        return context
    with suppress(OSError):                          # 저장소를 읽을 권한이 없으면 기본 목록만 사용
        public = {der for der, _, _ in ssl.enum_certificates("AuthRoot")}
        for der, encoding, trust in ssl.enum_certificates("ROOT"):
            if der not in public and encoding == "x509_asn" and (trust is True or ssl.Purpose.SERVER_AUTH.oid in trust):
                with suppress(ssl.SSLError):         # 형식이 잘못된 인증서 하나 때문에 나머지를 버리지 않는다
                    context.load_verify_locations(cadata=der)
    return context


def query_osv(components: list[Component], timeout: float = DEFAULT_TIMEOUT, url: str = OSV_URL,
              batch: int = OSV_BATCH, post: Callable[..., Any] | None = None) -> dict[str, list[str]]:
    """OSV querybatch 조회. 반환: {컴포넌트 label: [취약점 ID...]} (조회된 모든 컴포넌트 포함). 실패 시 OsvError."""
    results: dict[str, list[str]] = {}
    for i in range(0, len(components), batch):
        chunk = components[i:i + batch]
        payload = {"queries": [c.osv_query() for c in chunk]}
        try:
            if post is None:
                post = partial(httpx.post, verify=osv_tls_context())
            resp = post(url, json=payload, timeout=timeout)
            resp.raise_for_status()
            data = resp.json()
        except (httpx.HTTPError, OSError, ValueError) as e:
            raise OsvError(f"{type(e).__name__}: {str(e)[:160]}") from e
        rows = data.get("results") if isinstance(data, dict) else None
        if not isinstance(rows, list) or len(rows) != len(chunk):
            raise OsvError("응답 형식 불일치 (results 길이가 질의 수와 다름)")
        for comp, row in zip(chunk, rows):
            vulns = row.get("vulns") if isinstance(row, dict) else None
            ids = [str(v.get("id")) for v in vulns or [] if isinstance(v, dict) and v.get("id")]
            results[comp.label] = sorted(set(ids))
    return results


def _inventory_lines(components: list[Component], limit: int) -> list[str]:
    lines = [c.describe() for c in components[:limit]]
    if len(components) > limit:
        lines.append(f"(컴포넌트 {len(components)}건 중 {limit}건 표시)")
    return lines


def _unlisted_lines(unlisted: list[str]) -> list[str]:
    lines = [f"버전 미상(미조회): {name}" for name in unlisted[:MAX_GAP_LINES]]
    if len(unlisted) > MAX_GAP_LINES:
        lines.append(f"(버전 미상 {len(unlisted)}건 중 {MAX_GAP_LINES}건 표시)")
    return lines


@register("sca.osv", "의존성 인벤토리(APK META-INF, 디컴파일 코드의 OkHttp 버전 상수, gradle.lockfile/build.gradle, Podfile.lock, Package.resolved) 구성 후 OSV 취약점 조회. "
          "좌표가 없는 SDK 는 버전 미상으로 나열",
          ("android", "ios"))
def sca_osv(ctx: CheckContext, params: dict) -> Any:
    timeout = float(params.get("timeout", DEFAULT_TIMEOUT))
    offline = bool(params.get("offline", False))
    max_items = int(params.get("max_items", DEFAULT_MAX_ITEMS))
    url = str(params.get("osv_url") or OSV_URL)
    components, sources, errors = collect_inventory(ctx, params)
    unlisted = unlisted_sdks(ctx, components, okhttp_constants(ctx.target.source_dir) if ctx.target.source_dir else None)
    unknown = _unlisted_lines(unlisted)
    if not components and unlisted:
        return review(f"버전을 확인한 컴포넌트 없음, 버전 미상 SDK·패키지 {len(unlisted)}건 → 개발사의 의존성 목록으로 버전을 확인해 취약점 DB 와 수동 대조",
                      unknown + errors, inventory=[], sources=sources, errors=errors, queryable=0, inventory_only=0, unlisted=unlisted)
    if not components:
        msg = "의존성 인벤토리 없음 (APK META-INF·gradle.lockfile·build.gradle·Podfile.lock·Package.resolved 미발견) → SCA 조회 조건 미충족"
        if errors:
            msg += f" ({'; '.join(errors)})"
        return skipped(msg)
    queryable = [c for c in components if c.queryable]
    inventory_only = [c for c in components if not c.queryable]
    data: dict[str, Any] = {
        "inventory": [c.to_dict() for c in components], "sources": sources, "errors": errors,
        "queryable": len(queryable), "inventory_only": len(inventory_only), "unlisted": unlisted,
    }
    inv_lines = unknown + _inventory_lines(components, max_items)
    extra, targets = (f", 버전 미상 SDK·패키지 {len(unlisted)}건", "인벤토리와 버전 미상 항목") if unlisted else ("", "인벤토리")
    roots = _candidate_roots(ctx, params)
    data["roots"] = roots
    ctx.log(f"sca.osv: 컴포넌트 {len(components)}건 (조회 대상 {len(queryable)}건, 출처 {', '.join(sources)}; "
            f"탐색 루트 {', '.join(roots) or '-'})", "info")
    if offline:
        return review(f"오프라인 모드로 OSV 미조회, 컴포넌트 {len(components)}건 수집{extra} → {targets + ('을' if unlisted else '를')} OSV/NVD 와 수동 대조 필요",
                      inv_lines, **data)
    if not queryable:
        return review(f"컴포넌트 {len(components)}건 수집, OSV 조회 가능 생태계(Maven/SwiftURL) 컴포넌트 없음{extra} → CocoaPods 등 인벤토리 수동 대조 필요",
                      inv_lines, **data)
    try:
        results = query_osv(queryable, timeout=timeout, url=url)
    except OsvError as e:
        ctx.log(f"sca.osv: OSV 조회 실패 ({e})", "warn")
        data["error"] = str(e)
        return review(f"OSV 조회 실패 ({e}){extra} → 네트워크·프록시 환경 확인 후 재조회, 인벤토리 {len(components)}건 수동 대조",
                      inv_lines, **data)
    vulnerable = {label: ids for label, ids in results.items() if ids}
    data["vulns"] = vulnerable
    if vulnerable:
        total = sum(len(v) for v in vulnerable.values())
        evidence = [f"{label}: {', '.join(ids)}" for label, ids in vulnerable.items()][:max_items]
        evidence.append(f"조회 {len(queryable)}건 중 취약 {len(vulnerable)}건, 조회 제외(CocoaPods 등) {len(inventory_only)}건")
        evidence += unknown
        return failed(f"OSV 등록 취약점 보유 컴포넌트 {len(vulnerable)}건 (취약점 {total}건) → 공개 취약점이 등록된 버전, 패치 버전으로 교체 필요 (취약한 기능의 사용 여부는 미확인)",
                      evidence, **data)
    note = f"OSV 조회 {len(queryable)}건 모두 등록 취약점 없음"
    if inventory_only:
        return review(f"{note}, 조회 제외(CocoaPods·버전 미상) {len(inventory_only)}건{extra} → 제외된 컴포넌트를 취약점 DB 와 수동 대조", inv_lines, **data)
    if errors:
        return review(f"{note}, 확인하지 못한 의존성 출처 {len(errors)}건{extra} → 해당 파일 확인 후 재조회", inv_lines + errors, **data)
    if unlisted:
        return review(f"{note}{extra} → 개발사의 의존성 목록으로 버전을 확인해 취약점 DB 와 수동 대조", inv_lines, **data)
    explicit = [Path(p) for p in (params.get("files") or []) + list(ctx.target.extra.get("sca_files") or [])]
    if not any(locks_release(f) for f in [*find_dependency_files(roots), *explicit]):
        # 직접 선언·META-INF 만으로는 전이 의존성과 네이티브 라이브러리를 알 수 없다
        return supported(f"{note}, 잠금 파일 없음(일부 의존성만 확인) → gradle.lockfile 또는 빌드의 전체 의존성 목록으로 확정 필요", inv_lines, **data)
    gaps = lock_gaps(ctx, params, components)
    if gaps:
        more = [f"(미조회 {len(gaps)}건 중 {MAX_GAP_LINES}건 표시)"] if len(gaps) > MAX_GAP_LINES else []
        return review(f"{note}, 조회 목록에 없는 의존성 {len(gaps)}건 → 이름·버전을 확인해 취약점 DB 와 수동 대조", gaps[:MAX_GAP_LINES] + more + inv_lines, **data, gaps=gaps)
    return passed(f"{note} → 알려진 공급망 취약점 미확인", inv_lines, **data)


# --- 서드파티 SDK 인벤토리 ------------------------------------------------

KNOWN_SDK_PREFIXES: dict[str, str] = {
    "com.google.firebase": "Firebase", "com.google.android.gms": "Google Play Services", "com.facebook": "Facebook SDK",
    "com.appsflyer": "AppsFlyer", "com.adjust": "Adjust", "com.kakao": "Kakao SDK", "com.naver": "Naver SDK",
    "com.nhn": "NHN SDK", "io.sentry": "Sentry", "com.bugsnag": "Bugsnag", "com.crashlytics": "Crashlytics",
    "com.onesignal": "OneSignal", "com.amplitude": "Amplitude", "com.braze": "Braze", "com.airbnb": "Airbnb (Lottie/Epoxy)",
    "okhttp3": "OkHttp", "retrofit2": "Retrofit", "com.squareup": "Square (OkHttp/Retrofit/Okio/Moshi)",
    "io.reactivex": "RxJava", "org.json": "org.json", "com.bumptech.glide": "Glide", "com.github": "GitHub 배포 라이브러리",
    "io.branch": "Branch", "com.mixpanel": "Mixpanel", "com.flurry": "Flurry", "com.unity3d": "Unity",
    "com.applovin": "AppLovin", "com.vungle": "Vungle", "com.ironsource": "ironSource", "com.chartboost": "Chartboost",
    "com.tapjoy": "Tapjoy", "com.inmobi": "InMobi", "com.mopub": "MoPub",
}
# 목록에 표시할 이름만 정하는 표. KNOWN_SDK_PREFIXES 는 code_scope 가 라이브러리 코드의 범위로도 쓰므로 여기에 둔 항목을 그쪽으로 옮기지 않는다
# (디컴파일하지 못한 메서드가 라이브러리 몫으로 바뀌어 다른 항목의 보조 근거가 확정 근거로 올라간다)
SDK_DISPLAY_NAMES: dict[str, str] = {
    "okio": "Okio", "com.google.android.material": "Material Components", "com.google.zxing": "ZXing", "com.budiyev.android.codescanner": "Code Scanner",
}
_SDK_NAMES = {**KNOWN_SDK_PREFIXES, **SDK_DISPLAY_NAMES}
_KNOWN_SORTED = sorted(_SDK_NAMES, key=lambda k: -k.count("."))
# 주석(annotation) 선언만 있는 패키지. 실행되는 코드가 없어 데이터 수집 고지·취약점 대조의 대상이 아니다
ANNOTATION_PACKAGES = ("com.google.errorprone.annotations", "org.intellij.lang.annotations", "org.jetbrains.annotations")
# Maven group 과 패키지 이름이 다른 라이브러리 (group → 인벤토리의 패키지 접두사)
MAVEN_GROUP_PACKAGES = {
    "com.squareup.okhttp3": "okhttp3", "com.squareup.okio": "okio", "com.squareup.retrofit2": "retrofit2", "com.google.code.gson": "com.google.gson",
    "com.github.bumptech.glide": "com.bumptech.glide", "com.budiyev.android": "com.budiyev.android.codescanner", "com.google.guava": "com.google.common",
}
# 서로 다른 라이브러리가 함께 쓰는 접두사. 한 라이브러리의 좌표가 나머지의 버전을 알려 주지 않는다
SHARED_PREFIXES = frozenset({"com.squareup", "com.github"})
EXCLUDED_TOP = frozenset({"android", "androidx", "kotlin", "kotlinx", "java", "javax", "dalvik"})
TLD_LIKE = frozenset({"com", "org", "net", "io", "me", "co", "de", "kr", "jp", "cn", "uk", "ru", "fr", "in", "tv",
                      "dev", "us", "eu", "info", "biz", "edu", "gov", "mobi", "name", "pro", "ai", "ly", "sh", "to"})
CLASS_EXTS = (".java", ".kt", ".smali")


def android_package_roots(source_dir: str | Path) -> list[Path]:
    """jadx(sources/), apktool(smali*/), 일반 프로젝트(src/main/java) 레이아웃의 패키지 루트. 없으면 source_dir 자체."""
    src = Path(source_dir)
    cands = [src / "sources", *sorted(p for p in src.glob("smali*") if p.is_dir()),
             src / "src" / "main" / "java", src / "src" / "main" / "kotlin", src / "java", src / "kotlin"]
    roots = [p for p in cands if p.is_dir()]
    return roots or [src]


def _package_from_parts(parts: list[str]) -> list[str]:
    """상대 경로 디렉터리 조각에서 패키지 조각 추출 (sources/, smali*/, src/main/java 마커 이후)."""
    for i, seg in enumerate(parts):
        if seg == "sources" or seg.startswith("smali"):
            return parts[i + 1:]
        if seg == "src" and parts[i + 1:i + 3] in (["main", "java"], ["main", "kotlin"]):
            return parts[i + 3:]
    return parts


def sdk_group(package: str) -> tuple[str, str | None]:
    """패키지명을 SDK 그룹 접두사와 알려진 SDK 이름으로 변환. 알려진 접두사가 없으면 2–3조각 접두사."""
    for prefix in _KNOWN_SORTED:
        if package == prefix or package.startswith(prefix + "."):
            return prefix, _SDK_NAMES[prefix]
    parts = package.split(".")
    n = 3 if parts[0] in TLD_LIKE and len(parts) >= 3 else min(2, len(parts))
    return ".".join(parts[:n]), None


def android_sdk_inventory(source_dir: str | Path, app_package: str = "", max_files: int = 200000, omitted: set[str] | None = None) -> list[dict[str, Any]]:
    """소스 트리의 최상위 패키지 경로를 SDK 단위로 묶어 클래스 수를 센다 (앱 패키지·플랫폼 패키지·주석 전용 패키지 제외).
    omitted 에는 목록에서 뺀 주석 전용 패키지를 채운다."""
    counts: dict[str, int] = {}
    names: dict[str, str | None] = {}
    seen = 0
    app_pkg = (app_package or "").strip()
    for root in android_package_roots(source_dir):
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_DIRS)
            class_files = [f for f in filenames if f.endswith(CLASS_EXTS) and "$" not in f]
            if not class_files:
                continue
            seen += len(class_files)
            if seen > max_files:
                break
            rel = os.path.relpath(dirpath, root)
            parts = [] if rel == "." else rel.split(os.sep)
            pkg_parts = _package_from_parts(parts)
            if not pkg_parts or pkg_parts[0] in EXCLUDED_TOP:
                continue
            package = ".".join(pkg_parts)
            if app_pkg and (package == app_pkg or package.startswith(app_pkg + ".")):
                continue
            if annotations := next((a for a in ANNOTATION_PACKAGES if package == a or package.startswith(a + ".")), None):
                if omitted is not None:
                    omitted.add(annotations)
                continue
            prefix, sdk = sdk_group(package)
            counts[prefix] = counts.get(prefix, 0) + len(class_files)
            names.setdefault(prefix, sdk)
    return [{"prefix": p, "sdk": names[p], "classes": c}
            for p, c in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]


def _read_plist(data: bytes) -> dict[str, Any]:
    try:
        d = plistlib.loads(data)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def ios_framework_inventory(app_dir: str | Path | None = None, ipa: str | Path | None = None) -> list[dict[str, Any]]:
    """Frameworks/*.framework (Info.plist 의 CFBundleShortVersionString) 와 *.dylib 목록."""
    out: list[dict[str, Any]] = []
    if app_dir and Path(app_dir).is_dir():
        from .secrets import resolve_app_bundle
        fw_dir = resolve_app_bundle(app_dir) / "Frameworks"
        if fw_dir.is_dir():
            for child in sorted(fw_dir.iterdir()):
                if child.is_dir() and child.suffix == ".framework":
                    info = _read_plist((child / "Info.plist").read_bytes()) if (child / "Info.plist").is_file() else {}
                    out.append({"name": child.name, "version": info.get("CFBundleShortVersionString") or info.get("CFBundleVersion"),
                                "bundle_id": info.get("CFBundleIdentifier"), "kind": "framework"})
                elif child.is_file() and child.suffix == ".dylib":
                    out.append({"name": child.name, "version": None, "bundle_id": None, "kind": "dylib"})
        return out
    if ipa and Path(ipa).is_file():
        try:
            with zipfile.ZipFile(ipa) as zf:
                names = zf.namelist()
                for n in sorted(names):
                    m = re.match(r"^Payload/[^/]+\.app/Frameworks/([^/]+\.framework)/Info\.plist$", n)
                    if m:
                        info = _read_plist(read_zip_entry(zf, zf.getinfo(n)) or b"")
                        out.append({"name": m.group(1), "version": info.get("CFBundleShortVersionString") or info.get("CFBundleVersion"),
                                    "bundle_id": info.get("CFBundleIdentifier"), "kind": "framework"})
                        continue
                    m = re.match(r"^Payload/[^/]+\.app/Frameworks/([^/]+\.dylib)$", n)
                    if m:
                        out.append({"name": m.group(1), "version": None, "bundle_id": None, "kind": "dylib"})
        except ZIP_READ_ERRORS:
            return out
    return out


@register("source.sdk_inventory", "서드파티 SDK·프레임워크 인벤토리 (Android 패키지 경로, iOS Frameworks·CocoaPods·SwiftPM) → review(정보)",
          ("android", "ios"))
def sdk_inventory(ctx: CheckContext, params: dict) -> Any:
    t = ctx.target
    max_items = int(params.get("max_items", DEFAULT_MAX_ITEMS))
    evidence: list[str] = []
    inventory: dict[str, Any] = {"android": [], "ios_frameworks": [], "dependencies": []}

    omitted: set[str] = set()
    if t.source_dir and Path(t.source_dir).is_dir():
        android = android_sdk_inventory(t.source_dir, t.package, omitted=omitted)
        inventory["android"] = android
        for row in android:
            if row["sdk"]:
                evidence.append(f"{row['sdk']} ({row['prefix']}) 클래스 {row['classes']}개")
            else:
                evidence.append(f"{row['prefix']} 클래스 {row['classes']}개 (미분류 패키지)")

    frameworks = ios_framework_inventory(t.app_dir, t.ipa)
    inventory["ios_frameworks"] = frameworks
    for fw in frameworks:
        if fw["kind"] == "framework":
            ver = fw["version"] or "버전 미상"
            bid = f", {fw['bundle_id']}" if fw.get("bundle_id") else ""
            evidence.append(f"{fw['name']} {ver}{bid}")
        else:
            evidence.append(f"{fw['name']} (동적 라이브러리)")

    deps: list[Component] = []
    roots = _candidate_roots(ctx, params)
    dep_files = [f for f in find_dependency_files(roots) if f.name in ("Podfile.lock", "Package.resolved")]
    for f in dep_files:
        deps += parse_dependency_file(f, source=_display_source(f, roots))
    deps = dedupe_components(deps)
    inventory["dependencies"] = [c.to_dict() for c in deps]
    for c in deps:
        evidence.append(f"{c.ecosystem} {c.label} ({c.source}{', ' + c.url if c.url else ''})")

    if not evidence:
        # 입력이 없는 경우와, 입력은 있으나 서드파티 항목이 없는 경우(자사 코드만 있는 jadx 출력 등)를 구분해 안내
        present = [name for name, ok in (
            ("source_dir", bool(t.source_dir and Path(t.source_dir).is_dir())),
            ("app_dir/ipa", bool((t.app_dir and Path(t.app_dir).is_dir()) or (t.ipa and Path(t.ipa).is_file()))),
            ("Podfile.lock/Package.resolved", bool(dep_files)),
        ) if ok]
        reason = (f"{', '.join(present)} 에서 서드파티 패키지·프레임워크·의존성 항목 미발견" if present
                  else "source_dir/app_dir/Podfile.lock/Package.resolved 미지정")
        return skipped(f"서드파티 SDK·프레임워크·의존성 선언을 찾지 못함 ({reason}) → 인벤토리 조건 미충족")
    n_android = len(inventory["android"])
    parts = []
    if n_android:
        parts.append(f"Android 패키지 그룹 {n_android}종")
    if frameworks:
        parts.append(f"iOS 프레임워크 {len(frameworks)}종")
    if deps:
        parts.append(f"CocoaPods/SwiftPM {len(deps)}건")
    ctx.log(f"source.sdk_inventory: {', '.join(parts)}", "info")
    shown = evidence[:max_items]
    if len(evidence) > max_items:
        shown.append(f"(총 {len(evidence)}건 중 {max_items}건 표시)")
    if omitted:
        shown.append(f"(실행 코드가 없는 주석 패키지 제외: {', '.join(sorted(omitted))})")
    return review(f"서드파티 SDK·프레임워크 {len(evidence)}건 식별 ({', '.join(parts)}) → 용도·데이터 수집 고지·알려진 취약점 대조 필요",
                  shown, inventory=inventory, count=len(evidence))
