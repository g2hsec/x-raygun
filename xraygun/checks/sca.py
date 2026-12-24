"""소프트웨어 구성 분석(SCA) 플러그인: sca.osv (의존성 인벤토리 + OSV 조회), source.sdk_inventory (서드파티 SDK 목록).

인벤토리 출처
- APK: META-INF/<group>_<artifact>.version (androidx 등), META-INF/maven/<group>/<artifact>/pom.properties
- 소스·프로젝트 디렉터리: gradle.lockfile(*.lockfile), build.gradle(.kts), Podfile.lock, Package.resolved(v1/v2),
  디컴파일 출력에 남은 META-INF/*.version, pom.properties
OSV 조회는 https://api.osv.dev/v1/querybatch 에 100건 단위로 POST 한다 (Maven, SwiftURL). CocoaPods 는 인벤토리 전용.
네트워크 실패 시 인벤토리를 첨부해 review 로 강등한다.
"""
from __future__ import annotations

import json
import os
import plistlib
import re
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

import httpx

from .base import CheckContext, failed, passed, register, review, skipped
from .source_grep import EXCLUDE_DIRS

OSV_URL = "https://api.osv.dev/v1/querybatch"
OSV_BATCH = 100
DEFAULT_TIMEOUT = 20.0
DEFAULT_MAX_ITEMS = 80
QUERYABLE_ECOSYSTEMS = ("Maven", "SwiftURL")
DEP_FILE_NAMES = frozenset({"gradle.lockfile", "build.gradle", "build.gradle.kts", "Podfile.lock", "Package.resolved"})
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
GRADLE_STR_RX = re.compile(r"^\s*" + GRADLE_CONFS + r"\s*\(?\s*[\"']([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+):([^\"'\s]+)[\"']")
GRADLE_MAP_RX = re.compile(r"^\s*" + GRADLE_CONFS + r"\s*\(?\s*group\s*[:=]\s*[\"']([^\"']+)[\"']\s*,\s*name\s*[:=]\s*[\"']([^\"']+)[\"']\s*,\s*version\s*[:=]\s*[\"']([^\"']+)[\"']")
POD_RX = re.compile(r"^  - ([^\s(]+) \(([^)\s]+)\)")
META_VERSION_RX = re.compile(r"(?:^|/)META-INF/([A-Za-z0-9_.\-]+)\.version$")
POM_PROPS_RX = re.compile(r"(?:^|/)META-INF/maven/([^/]+)/([^/]+)/pom\.properties$")
# META-INF/*.version 중 Maven 좌표(group_artifact) 규칙을 따르지 않는 알려진 파일명
META_VERSION_ALIASES = {
    "kotlinx_coroutines_core": ("org.jetbrains.kotlinx", "kotlinx-coroutines-core"),
    "kotlinx_coroutines_android": ("org.jetbrains.kotlinx", "kotlinx-coroutines-android"),
}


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


def parse_gradle_lockfile(text: str, source: str = "gradle.lockfile") -> list[Component]:
    out: list[Component] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("empty="):
            continue
        m = LOCKFILE_RX.match(line)
        if m:
            out.append(Component(f"{m.group(1)}:{m.group(2)}", _clean_version(m.group(3)), "Maven", source))
    return out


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
    except ValueError:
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


def inventory_from_apk(path: str | Path) -> list[Component]:
    """APK 의 META-INF/*.version, META-INF/maven/**/pom.properties 로 컴포넌트 목록 구성."""
    out: list[Component] = []
    name = os.path.basename(str(path))
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            n = info.filename
            if not n.startswith("META-INF/") or info.file_size > 64 * 1024:
                continue
            if n.endswith(".version") or n.endswith("/pom.properties"):
                content = zf.read(info).decode("utf-8", "replace")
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


def find_dependency_files(roots: Iterable[str | Path], max_depth: int = MAX_WALK_DEPTH,
                          max_files: int = MAX_WALK_FILES) -> list[Path]:
    """루트 디렉터리들을 제한 깊이로 순회해 의존성 선언·잠금 파일을 찾는다 (중복 제거, 정렬)."""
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
            dirnames[:] = sorted(d for d in dirnames if d not in WALK_EXCLUDE) if depth < max_depth else []
            for fn in filenames:
                visited += 1
                if visited > max_files:
                    return sorted(found.values(), key=str)
                p = os.path.join(dirpath, fn)
                if _is_dependency_file(p):
                    found.setdefault(os.path.realpath(p), Path(p))
    return sorted(found.values(), key=str)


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
            found = inventory_from_apk(t.apk)
            comps += found
            sources.append(f"{os.path.basename(t.apk)} (META-INF {len(found)}건)")
        except (zipfile.BadZipFile, OSError) as e:
            errors.append(f"{os.path.basename(t.apk)}: APK 열기 실패 ({e})")
    explicit = [str(p) for p in (params.get("files") or []) + list(t.extra.get("sca_files") or [])]
    files = [Path(p) for p in explicit if Path(p).is_file()]
    located: list[tuple[Path, str]] = [(f, f.name) for f in files]
    roots = _candidate_roots(ctx, params)
    for f in find_dependency_files(roots):
        if f not in files:
            located.append((f, _display_source(f, roots)))
    for f, src in located:
        found = parse_dependency_file(f, source=src)
        if found:
            comps += found
            sources.append(f"{src} ({len(found)}건)")
    return dedupe_components(comps), sources, errors


# --- OSV 조회 -------------------------------------------------------------

def query_osv(components: list[Component], timeout: float = DEFAULT_TIMEOUT, url: str = OSV_URL,
              batch: int = OSV_BATCH, post: Callable[..., Any] | None = None) -> dict[str, list[str]]:
    """OSV querybatch 조회. 반환: {컴포넌트 label: [취약점 ID...]} (조회된 모든 컴포넌트 포함). 실패 시 OsvError."""
    results: dict[str, list[str]] = {}
    for i in range(0, len(components), batch):
        chunk = components[i:i + batch]
        payload = {"queries": [c.osv_query() for c in chunk]}
        try:
            poster = post or httpx.post
            resp = poster(url, json=payload, timeout=timeout)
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


@register("sca.osv", "의존성 인벤토리(APK META-INF, gradle.lockfile/build.gradle, Podfile.lock, Package.resolved) 구성 후 OSV 취약점 조회",
          ("android", "ios"))
def sca_osv(ctx: CheckContext, params: dict) -> Any:
    timeout = float(params.get("timeout", DEFAULT_TIMEOUT))
    offline = bool(params.get("offline", False))
    max_items = int(params.get("max_items", DEFAULT_MAX_ITEMS))
    url = str(params.get("osv_url") or OSV_URL)
    components, sources, errors = collect_inventory(ctx, params)
    if not components:
        msg = "의존성 인벤토리 없음 (APK META-INF·gradle.lockfile·build.gradle·Podfile.lock·Package.resolved 미발견) → SCA 조회 조건 미충족"
        if errors:
            msg += f" ({'; '.join(errors)})"
        return skipped(msg)
    queryable = [c for c in components if c.queryable]
    inventory_only = [c for c in components if not c.queryable]
    data: dict[str, Any] = {
        "inventory": [c.to_dict() for c in components], "sources": sources, "errors": errors,
        "queryable": len(queryable), "inventory_only": len(inventory_only),
    }
    inv_lines = _inventory_lines(components, max_items)
    roots = _candidate_roots(ctx, params)
    data["roots"] = roots
    ctx.log(f"sca.osv: 컴포넌트 {len(components)}건 (조회 대상 {len(queryable)}건, 출처 {', '.join(sources)}; "
            f"탐색 루트 {', '.join(roots) or '-'})", "info")
    if offline:
        return review(f"오프라인 모드로 OSV 미조회, 컴포넌트 {len(components)}건 수집 → 인벤토리를 OSV/NVD 와 수동 대조 필요",
                      inv_lines, **data)
    if not queryable:
        return review(f"컴포넌트 {len(components)}건 수집, OSV 조회 가능 생태계(Maven/SwiftURL) 컴포넌트 없음 → CocoaPods 등 인벤토리 수동 대조 필요",
                      inv_lines, **data)
    try:
        results = query_osv(queryable, timeout=timeout, url=url)
    except OsvError as e:
        ctx.log(f"sca.osv: OSV 조회 실패 ({e})", "warn")
        data["error"] = str(e)
        return review(f"OSV 조회 실패 ({e}) → 네트워크·프록시 환경 확인 후 재조회, 인벤토리 {len(components)}건 수동 대조",
                      inv_lines, **data)
    vulnerable = {label: ids for label, ids in results.items() if ids}
    data["vulns"] = vulnerable
    if vulnerable:
        total = sum(len(v) for v in vulnerable.values())
        evidence = [f"{label}: {', '.join(ids)}" for label, ids in vulnerable.items()][:max_items]
        evidence.append(f"조회 {len(queryable)}건 중 취약 {len(vulnerable)}건, 조회 제외(CocoaPods 등) {len(inventory_only)}건")
        return failed(f"OSV 등록 취약점 보유 컴포넌트 {len(vulnerable)}건 (취약점 {total}건) → 공급망 취약점 노출, 패치 버전 적용 필요",
                      evidence, **data)
    note = f"OSV 조회 {len(queryable)}건 모두 등록 취약점 없음"
    if inventory_only:
        note += f", 조회 제외(CocoaPods 등) {len(inventory_only)}건은 수동 대조"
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
_KNOWN_SORTED = sorted(KNOWN_SDK_PREFIXES, key=lambda k: -k.count("."))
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
            return prefix, KNOWN_SDK_PREFIXES[prefix]
    parts = package.split(".")
    n = 3 if parts[0] in TLD_LIKE and len(parts) >= 3 else min(2, len(parts))
    return ".".join(parts[:n]), None


def android_sdk_inventory(source_dir: str | Path, app_package: str = "", max_files: int = 200000) -> list[dict[str, Any]]:
    """소스 트리의 최상위 패키지 경로를 SDK 단위로 묶어 클래스 수를 센다 (앱 패키지·플랫폼 패키지 제외)."""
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
                        info = _read_plist(zf.read(n))
                        out.append({"name": m.group(1), "version": info.get("CFBundleShortVersionString") or info.get("CFBundleVersion"),
                                    "bundle_id": info.get("CFBundleIdentifier"), "kind": "framework"})
                        continue
                    m = re.match(r"^Payload/[^/]+\.app/Frameworks/([^/]+\.dylib)$", n)
                    if m:
                        out.append({"name": m.group(1), "version": None, "bundle_id": None, "kind": "dylib"})
        except (zipfile.BadZipFile, OSError):
            return out
    return out


@register("source.sdk_inventory", "서드파티 SDK·프레임워크 인벤토리 (Android 패키지 경로, iOS Frameworks·CocoaPods·SwiftPM) → review(정보)",
          ("android", "ios"))
def sdk_inventory(ctx: CheckContext, params: dict) -> Any:
    t = ctx.target
    max_items = int(params.get("max_items", DEFAULT_MAX_ITEMS))
    evidence: list[str] = []
    inventory: dict[str, Any] = {"android": [], "ios_frameworks": [], "dependencies": []}

    if t.source_dir and Path(t.source_dir).is_dir():
        android = android_sdk_inventory(t.source_dir, t.package)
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
    return review(f"서드파티 SDK·프레임워크 {len(evidence)}건 식별 ({', '.join(parts)}) → 용도·데이터 수집 고지·알려진 취약점 대조 필요",
                  shown, inventory=inventory, count=len(evidence))
