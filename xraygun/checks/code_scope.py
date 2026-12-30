"""앱 코드 가시성 판단 (source.grep · source.obfuscation · secrets.scan · ios.binary_strings 공용).

'패턴 없음' 은 앱 코드를 실제로 읽었을 때만 근거가 된다. 소스 트리마다 한 번(디렉터리 mtime 으로 검증하는 캐시) 다음을 정한다.
- visible / reasons: 앱 자체 코드가 트리에 있는지. 코드 파일 없음, 라이브러리 클래스만 존재, 매니페스트 컴포넌트 클래스 부재(패킹),
  디컴파일 실패 표식 다수, 로더 클래스 + 고엔트로피 에셋 조합이면 보이지 않는다고 본다. 패커 라이브러리 이름은 참고 표시만 한다.
- partial: 트리가 앱 전체 코드인지 대조할 자료(매니페스트·APK, 앱 번들·IPA)가 없는 이유. 이때의 미발견은 보조 근거에 그친다.
- frameworks: React Native·Flutter·Cordova·Unity·.NET 표식. 로직이 있는 파일을 그 행이 읽지 못했거나 행의 패턴이 그 언어를 다루지
  않으면 미발견을 근거로 쓰지 않는다.
- smali_only / failed_app: 자바·코틀린 표기의 패턴이 닿지 않는 앱 클래스 (smali 로만 존재, 디컴파일 실패).
- missing_components / outside_modules / binaries: 앱에 들어가지만 트리에서 읽을 수 없는 코드 (클래스 파일이 없는 매니페스트 컴포넌트,
  소스 디렉터리 밖의 Gradle 모듈, 디컴파일하지 않은 DEX·APK·JAR·AAR).
- oversize: 크기 상한(source_grep.size_limit)으로 읽지 않은 파일.
- origin(): 일치 위치를 앱·라이브러리·미상 패키지로 구분한다. excluded_reason()·unproven_reason(): 앱의 코드·구현 근거로 쓰지 않는 파일(시험 소스 등)의 사유.
- native_code(): 앱 클래스의 네이티브 메서드 선언, 앱 자체 네이티브 라이브러리의 문자열, 부르지만 확보하지 못한 라이브러리.
"""
from __future__ import annotations

import functools
import io
import math
import os
import re
import threading
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

IOS_CODE_EXTS = (".swift", ".m", ".mm")
CODE_EXTS = (".java", ".kt", ".smali") + IOS_CODE_EXTS
SCRIPT_EXTS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".bundle", ".jsbundle")
FOREIGN_EXTS = {".dart": "Flutter", ".cs": ".NET·Unity"}       # 기본 점검 확장자에 없는 앱 코드 언어
# 점검 확장자에 딸려 오는 같은 언어의 다른 확장자 (빠지면 React Native 번들·Objective-C++ 파일이 조용히 누락된다)
EXT_COMPANIONS = {".js": (".jsx", ".mjs", ".cjs", ".bundle", ".jsbundle"), ".ts": (".tsx",), ".m": (".mm",), ".cpp": (".cc", ".cxx", ".hpp")}
NATIVE_SOURCE_EXTS = (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp")
RN_PROJECT_FILE = "package.json"                               # react-native 의존성이 있으면 앱 로직이 JS·TS 소스에 있는 프로젝트
GENERATED_STEMS = frozenset({"R", "BuildConfig", "Manifest"})
HERMES_MAGIC = bytes.fromhex("c61fbc03c103191f")
DATA_EXTS = (".json", ".txt", ".csv")                          # assets·res/raw 아래에서는 코드·설정이 아닌 데이터로 본다

# 라이브러리 클래스 경로 접두사. org/ 전체는 앱 패키지(org.*)와 겹치므로 알려진 하위 경로만 둔다
LIBRARY_PREFIXES: tuple[str, ...] = (
    "android/", "androidx/", "kotlin/", "kotlinx/", "java/", "javax/", "dalvik/", "sun/", "com/android/",
    "com/google/", "okhttp3/", "okio/", "retrofit2/", "io/reactivex/", "rx/", "dagger/", "coil/", "coil3/", "timber/",
    "com/squareup/", "com/facebook/", "com/bumptech/", "com/fasterxml/", "com/nimbusds/", "com/scottyab/", "com/microsoft/",
    "com/amazonaws/", "com/datadog/", "com/newrelic/", "com/kakao/sdk/", "com/navercorp/", "com/nhncorp/", "com/tencent/",
    "com/unity3d/", "com/airbnb/lottie/", "com/airbnb/epoxy/", "io/grpc/", "io/netty/", "io/ktor/", "io/realm/", "io/flutter/",
    "net/sqlcipher/", "net/zetetic/", "bolts/",
    "org/apache/", "org/bouncycastle/", "org/chromium/", "org/conscrypt/", "org/greenrobot/", "org/intellij/", "org/jetbrains/",
    "org/joda/", "org/json/", "org/jsoup/", "org/junit/", "org/koin/", "org/objectweb/", "org/osmdroid/", "org/reactivestreams/",
    "org/slf4j/", "org/spongycastle/", "org/threeten/", "org/tensorflow/", "org/w3c/", "org/webrtc/", "org/xml/", "org/xmlpull/",
)
# 앱 회사와 SDK 제공사가 같은 접두사를 쓰는 곳의 SDK 하위 패키지. 앱 패키지가 그 접두사 아래이면 이 목록만 라이브러리로 본다
VENDOR_SDK_PACKAGES: tuple[str, ...] = (
    "com/kakao/sdk/", "com/kakao/adfit/", "com/kakao/vectormap/", "com/kakao/auth/", "com/kakao/usermgmt/", "com/kakao/network/",
    "com/kakao/kakaolink/", "com/naver/maps/", "com/naver/ads/", "com/naver/gfpsdk/", "com/nhn/android/naverlogin/", "com/nhn/android/oauth/",
    "com/google/android/gms/", "com/google/android/material/", "com/google/android/play/", "com/google/android/exoplayer2/",
    "com/google/firebase/", "com/google/common/", "com/google/crypto/", "com/google/gson/", "com/google/protobuf/", "com/google/mlkit/",
    "com/google/zxing/", "com/facebook/react/", "com/facebook/login/", "com/facebook/appevents/", "com/facebook/share/",
    "com/microsoft/identity/", "com/microsoft/appcenter/", "com/microsoft/intune/",
)
LIBRARY_DIRS = frozenset({"Pods", "Carthage", "SourcePackages", "node_modules", "checkouts"})   # iOS·JS 의존성 디렉터리 이름
VENDORED_DIRS = frozenset({"vendor", "vendors", "vendored", "thirdparty", "third_party", "third-party", "3rdparty", "external", "externals"})   # 외부 코드 사본
# 라이브러리 제외용 디렉터리 이름이 앱 패키지 안에도 있을 때(com/acme/app/google 등) 앱 코드로 되살리는 이름
LIBRARY_DIR_NAMES = frozenset({"okhttp3", "okio", "retrofit2", "androidx", "kotlin", "kotlinx", "conscrypt", "bouncycastle",
                               "spongycastle", "google", "apache", "squareup", "facebook", "tink", "sqlcipher", "jackson", "gson"})

_FRAMEWORK_RULES: tuple[tuple[str, re.Pattern[str]], ...] = tuple((name, re.compile(rx, re.IGNORECASE)) for name, rx in (
    ("React Native", r"(?:^|/)(?:index\.(?:android|ios)\.bundle$|[\w.\-]+\.jsbundle$|libreactnative(?:jni)?\.so$|libhermes[\w\-]*\.so$|"
                     r"libjscexecutor\.so$|hermes\.framework/|React\.framework/)"),
    ("Flutter", r"(?:^|/)(?:libflutter\.so$|libapp\.so$|flutter_assets/|Flutter\.framework/|App\.framework/App$|pubspec\.yaml$)"),
    ("Cordova·Capacitor", r"(?:^|/)(?:cordova\.js|cordova_plugins\.js|capacitor\.config\.(?:json|ts)|capacitor\.plugins\.json)$"),
    ("Unity", r"(?:^|/)(?:libil2cpp\.so$|libunity\.so$|global-metadata\.dat$|Assembly-CSharp\.dll$|UnityFramework\.framework/)"),
    (".NET", r"(?:^|/)(?:libmonodroid\.so|libmonosgen-2\.0\.so|libxamarin-app\.so|assemblies\.(?:blob|manifest)|"
             r"libassemblies\.[\w\-]+\.blob\.so|Mono\.Android\.dll|Xamarin\.iOS\.dll|Microsoft\.iOS\.dll)$"),
))
_WEB_JS_RX = re.compile(r"(?:^|/)(?:www|public)/.*\.(?:js|mjs|html?)$", re.IGNORECASE)

# 패커가 쓰는 라이브러리·에셋 이름 (참고 표시용, 단독으로 판정하지 않음)
_PACKER_RULES: tuple[tuple[re.Pattern[str], str], ...] = tuple((re.compile(rx), name) for rx, name in (
    (r"(?:^|/)libjiagu[\w\-]*\.so$", "360 Jiagu"), (r"(?:^|/)libshell[ax][\w.\-]*\.so$|(?:^|/)libshell-super[\w.\-]*\.so$", "Tencent Legu"),
    (r"(?:^|/)lib(?:secexe|secmain|SecShell|DexHelper)[\w\-]*\.so$", "Bangcle/SecNeo"),
    (r"(?:^|/)ijiami[\w.\-]*\.(?:dat|ajm)$|(?:^|/)libexecmain\.so$", "iJiami"), (r"(?:^|/)libbaiduprotect[\w\-]*\.so$", "Baidu"),
    (r"(?:^|/)libmobisec[\w\-]*\.so$", "Alibaba"), (r"(?:^|/)libcovault[\w\-]*\.so$|(?:^|/)appsealing[\w.\-]*$", "AppSealing"),
    (r"(?:^|/)libdexprotector[\w.\-]*\.so$|(?:^|/)libdpboot\.so$", "DexProtector"), (r"(?:^|/)LIAPP\w*", "LIAPP"),
))

_FAILURE_MARKS = (                    # jadx, CFR, Fernflower·Vineflower, Procyon 이 본문을 남기지 못한 메서드에 적는 문구
    "JADX ERROR", "Method not decompiled", "Exception decompiling", "This method has failed to decompile",
    "Couldn't be decompiled", "This method could not be decompiled",
)
_DUMP_MARKS = ("Code restructure failed", "Code decompiled incorrectly")   # 본문 대신 명령 목록을 주석으로 남긴 메서드 (jadx 판에 따라 WARN·WARNING)
_LOADER_RX = re.compile(r"\b(?:InMemory)?DexClassLoader\b|\bDexFile\b|(?s:\A(?=.*?attachBaseContext)(?=.*?(?:System\.load|loadLibrary)))")
_MEDIA_EXTS = frozenset({".png", ".jpg", ".jpeg", ".webp", ".gif", ".mp3", ".mp4", ".ogg", ".wav", ".m4a", ".aac", ".webm", ".ttf",
                         ".otf", ".woff", ".woff2", ".pdf", ".avif", ".heic", ".arsc", ".so"})
OPAQUE_MIN_BYTES = 64 * 1024
OPAQUE_ENTROPY = 7.5
FEW_CLASSES = 10                      # 로더 조합 판단을 적용하는 앱 클래스 수 상한
BASE_SAMPLE = 40                      # 트리 루트의 패키지 위치를 확인하는 코드 파일 표본 수
CLASS_SEARCH_LIMIT = 3000             # 한 파일에 여러 클래스를 둔 Kotlin 소스의 본문 검색 상한

ANDROID_ACTION = "패킹·디컴파일 범위 확인, xraygun dump dex 로 실행 중 DEX 확보 후 재디컴파일하여 재점검"
IOS_ACTION = "Swift·Objective-C 소스 전체 또는 복호화된 실행 파일로 재점검"
SCRIPT_SYNTAX_GAP = "행의 패턴이 JS·TS 문법 미포함"
DART_SYNTAX_GAP = "행의 패턴이 Dart 문법 미포함"


# 시험 소스 세트와 시험 디렉터리: 배포되는 앱에 들어가지 않는 코드
_TEST_SOURCE_RX = re.compile(r"(?:^|/)src/(?:test|(?:android|shared|common|jvm|ios)\w*Test|testFixtures)(?:[A-Z]\w*)?/|"
                             r"(?:^|/)(?:[^/]*(?:Tests|Specs)|__tests__|__mocks__)/|\.(?:test|spec)\.[jt]sx?$")
_SHIPPED_ASSET_RX = re.compile(r"^assets/|\.(?:apk|ipa)!|(?:^|/)(?:resources|src/main)/assets/")       # APK 에 그대로 들어가는(들어 있던) 에셋, APK·IPA 의 엔트리
_SOURCE_SET_RX = re.compile(r"(?:^|/)src/\w+/(?:java|kotlin)/")                         # Gradle 프로젝트의 소스 세트 (디컴파일 결과가 아니다)
_PLATFORM_ONLY = {                    # 한 플랫폼에서만 쓰는 파일 확장자
    "android": (".java", ".kt", ".kts", ".smali", ".gradle"),
    "ios": IOS_CODE_EXTS + (".plist", ".strings", ".pbxproj", ".entitlements", ".storyboard", ".xib"),
}
_DOCUMENT_EXTS = (".txt", ".md")
# 빌드 도구·라이브러리가 남기는 .json/.txt/.csv: 앱이 읽는 데이터가 아니다 (라이선스 고지, META-INF, Firebase·Play 설정, npm 의 패키지 정보).
# 흔한 이름의 빌드 출력(R8·Gradle)은 assets·res/raw 밖에서만 그렇게 본다
_BUILD_DATA_RX = re.compile(
    r"(?:^|/)(?:META-INF|kotlin|licen[cs]es?)/|(?:^|/)[^/]*(?:licen[cs]e|notice|third[_\-]?party|open[_\-]?source|copyright)[^/]*$"
    r"|(?:^|/)(?:(?:google|agconnect)[_\-]services|(?:firebase|play[_\-]services)[^/]*|androidsupportmultidexversion|package(?:-lock)?|[jt]sconfig|Contents)\.(?:json|txt|csv)$", re.IGNORECASE)
_BUILD_OUTPUT_RX = re.compile(r"(?:^|/)(?:[^/]*(?:proguard|metadata|lockfile)[^/]*|(?:mapping|usage|seeds|configuration|R|symbols|baseline-prof|dependencies|CMakeLists|output))\.(?:json|txt|csv)$")


def is_test_source(rel: str) -> bool:
    """배포되는 앱에 들어가지 않는 시험 코드인지. 디컴파일 결과(sources/, smali*/)의 클래스와 APK 의 에셋은 배포본에서 나온 것이므로
    그 아래의 이름(com.acme.speedTests, assets/www/app.spec.js)은 보지 않는다."""
    if not _TEST_SOURCE_RX.search(rel):
        return False
    shipped = _SHIPPED_ASSET_RX.search(rel)
    if shipped is None and rel.endswith((".java", ".kt", ".smali")) and not _SOURCE_SET_RX.search(rel):
        shipped = _PACKAGE_ROOT_RX.search(rel)
    return shipped is None or bool(_TEST_SOURCE_RX.search(rel[:shipped.end()]))


def has_instruction_dump(content: str) -> bool:
    """디컴파일러가 구조를 복원하지 못해 메서드의 명령을 주석으로 남긴 파일인지."""
    return any(mark in content for mark in _DUMP_MARKS + _FAILURE_MARKS)


def is_other_platform(rel: str, platform: str) -> bool:
    """점검 대상과 다른 플랫폼의 파일인지 (언어·설정 확장자, 교차 플랫폼 프로젝트의 ios/·android/ 폴더, index.ios.js 형식의 이름)."""
    other = {"android": "ios", "ios": "android"}.get(platform)
    if other is None or rel.endswith(_PLATFORM_ONLY[platform]):
        return False
    return rel.endswith(_PLATFORM_ONLY[other]) or other in rel.split("/")[:-1] \
        or bool(re.search(rf"\.{other}\.[jt]sx?$", rel))


def effective_exts(exts: Iterable[str]) -> tuple[str, ...]:
    """점검 확장자에 같은 언어의 딸린 확장자를 더한다 (순서 유지, 중복 제거)."""
    out = list(dict.fromkeys(exts))
    for e in list(out):
        out.extend(c for c in EXT_COMPANIONS.get(e, ()) if c not in out)
    return tuple(out)


def needs_code(exts: Iterable[str]) -> bool:
    """행이 앱 코드(.java/.kt/.smali/.swift/.m/.mm)를 읽는지. 설정 파일만 보는 행은 코드 가시성과 무관하다."""
    return any(e in CODE_EXTS for e in exts)


def detect_frameworks(names: Iterable[str]) -> dict[str, list[str]]:
    """파일 경로 목록에서 크로스 플랫폼 프레임워크 표식을 찾는다. 반환: 프레임워크 → 표식 경로 (최대 3개)."""
    out: dict[str, list[str]] = {}
    for n in names:
        for fw, rx in _FRAMEWORK_RULES:
            if rx.search(n):
                marks = out.setdefault(fw, [])
                if len(marks) < 3:
                    marks.append(n)
    return out


def detect_packers(names: Iterable[str]) -> list[str]:
    """알려진 패커 라이브러리·에셋 이름 (참고용 표시 문자열)."""
    out: list[str] = []
    for n in names:
        for rx, label in _PACKER_RULES:
            if rx.search(n):
                out.append(f"{n} ({label} 추정)")
    return out[:3]


def human_size(size: int) -> str:
    return f"{size / (1024 * 1024):.1f} MB" if size >= 1024 * 1024 else f"{max(1, size // 1024)} KB"


def shorten(items: Iterable[str], limit: int = 3) -> str:
    """목록을 '첫 N개 외 M개' 형태로 줄인다."""
    rows = list(items)
    return ", ".join(rows[:limit]) + (f" 외 {len(rows) - limit}개" if len(rows) > limit else "")


def class_path(rel: str) -> str:
    """루트 기준 경로에서 클래스 경로만 남긴다 (sources/, smali*/, src/main/java 등 레이아웃 접두사 제거, 확장자 제거)."""
    parts = rel.split("/")
    for i, seg in enumerate(parts[:-1]):
        if seg == "sources" or re.fullmatch(r"smali(?:_\w+)?", seg):
            parts = parts[i + 1:]
            break
        if seg == "src":
            parts = parts[i + 3:] if len(parts) > i + 3 and parts[i + 2] in ("java", "kotlin") else parts[i + 1:]
            break
    return "/".join(parts).rsplit(".", 1)[0] if parts else ""


@functools.lru_cache(maxsize=1)
def _known_library_prefixes() -> tuple[str, ...]:
    from .sca import KNOWN_SDK_PREFIXES
    return LIBRARY_PREFIXES + tuple(k.replace(".", "/") + "/" for k in KNOWN_SDK_PREFIXES)


def is_library_class(path: str) -> bool:
    """클래스 경로(com/x/Y)가 알려진 플랫폼·라이브러리 패키지에 속하는지."""
    return f"{path}/".startswith(_known_library_prefixes())


_SECOND_LEVEL = frozenset({"co", "com", "or", "go", "ne", "ac", "re", "pe", "org", "net", "gov", "edu"})     # kr.co.acme 의 co 자리
_CODE_HOSTS = frozenset({"github", "gitlab", "bitbucket"})                                                 # io.github.<사용자>


def _vendor_path(segs: list[str]) -> str:
    """패키지의 회사 구간 경로 (com.acme.app → com/acme/, kr.co.acme.app → kr/co/acme/). 패키지가 그보다 길지 않으면 빈 문자열."""
    n = 3 if len(segs) > 1 and (len(segs[0]) == 2 and segs[1] in _SECOND_LEVEL or segs[1] in _CODE_HOSTS) else 2
    return "/".join(segs[:n]) + "/" if len(segs) > n else ""


def _shares_library(vendor: str) -> bool:
    return any(p.startswith(vendor) or vendor.startswith(p) for p in _known_library_prefixes())


def app_prefixes(*packages: str) -> tuple[str, ...]:
    """앱 패키지 경로 접두사: 패키지 전체와, 라이브러리와 겹치지 않는 회사 구간 (com.acme.app.debug → com/acme/)."""
    out: list[str] = []
    for pkg in packages:
        segs = [s for s in str(pkg or "").split(".") if s]
        if len(segs) < 2:
            continue
        out.append("/".join(segs) + "/")
        vendor = _vendor_path(segs)
        if vendor and not _shares_library(vendor):
            out.append(vendor)
    return tuple(dict.fromkeys(out))


def shared_vendors(*packages: str) -> tuple[str, ...]:
    """앱 패키지의 회사 구간 중 SDK 도 함께 쓰는 접두사 (com.kakao.taxi → com/kakao/)."""
    vendors = (_vendor_path([s for s in str(pkg or "").split(".") if s]) for pkg in packages)
    return tuple(dict.fromkeys(v for v in vendors if v and _shares_library(v)))


@functools.lru_cache(maxsize=16)
def _vendor_sdks(shared: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(p for p in _known_library_prefixes() + VENDOR_SDK_PACKAGES if p.startswith(shared) and p not in shared) if shared else ()


def _company(prefixes: Iterable[str]) -> str:
    """앱 패키지의 회사 이름 구간 (com/acme/app/ → acme). 회사 구간이 따로 없으면 빈 문자열."""
    vendor = _vendor_path([s for s in next(iter(prefixes), "").split("/") if s]).strip("/")
    return vendor.rpartition("/")[2].lower()


# 라이브러리 안에도 흔한 패키지 구간. 회사 이름이 이 중 하나이면 라이브러리 패키지 속의 앱 코드를 이름으로 구분하지 않는다
_COMMON_SEGMENTS = frozenset({"android", "base", "client", "common", "commons", "core", "data", "demo", "device", "example", "internal", "main",
                              "media", "mobile", "network", "sample", "service", "services", "share", "store", "support", "test", "tools", "util",
                              "utils", "view", "work"})


@functools.lru_cache(maxsize=16)
def _company_segment(prefixes: tuple[str, ...]) -> str:
    """라이브러리 패키지에 둔 앱 코드(okhttp3/acme/ 등)를 알아볼 회사 이름. 이름이 짧거나 흔하거나 라이브러리와 겹치면 빈 문자열."""
    name = _company(prefixes)
    if len(name) < 4 or name in _COMMON_SEGMENTS or any(name in p.split("/") for p in _known_library_prefixes() + VENDOR_SDK_PACKAGES):
        return ""
    return name


def package_origin(path: str, prefixes: tuple[str, ...], shared: tuple[str, ...] = ()) -> str:
    """클래스 경로의 출처: app | library | unknown. 앱 회사가 SDK 제공사이면 SDK 하위 패키지 밖은 라이브러리로 단정하지 않는다."""
    if prefixes and path.startswith(prefixes):
        return "app"
    if prefixes and (company := _company_segment(prefixes)) and company in path.split("/")[:-1]:
        return "app"
    if shared and path.startswith(shared):
        return "library" if path.startswith(_vendor_sdks(shared)) else "unknown"
    return "library" if is_library_class(path) else "unknown"


def is_own_module(app_id: str, module_id: str) -> bool:
    """iOS 프레임워크 번들 ID 가 앱과 같은 회사 접두사를 쓰는 자체 모듈인지 (com.acme.shop 과 com.acme.ShopSecurity).

    서명의 팀 ID 는 배포 시 모든 내장 프레임워크를 앱 팀으로 다시 서명하므로 구분 근거로 쓰지 않는다.
    """
    app_id, path = app_id.lower(), module_id.lower().replace(".", "/") + "/"
    shared = shared_vendors(app_id)
    origin = package_origin(path, app_prefixes(app_id), shared)
    return origin == "app" or (origin == "unknown" and bool(shared) and path.startswith(shared))


@dataclass
class CodeScope:
    """소스 트리 한 벌의 가시성 판단 결과."""

    visible: bool = True
    reasons: list[str] = field(default_factory=list)              # 앱 코드가 보이지 않는다고 본 근거
    frameworks: dict[str, list[str]] = field(default_factory=dict)
    packers: list[str] = field(default_factory=list)
    code_files: int = 0
    app_files: list[str] = field(default_factory=list)            # 앱 패키지 경로의 코드 파일 (루트 기준)
    partial: list[str] = field(default_factory=list)              # 트리가 앱 전체 코드인지 확인할 수 없는 이유
    smali_only: list[str] = field(default_factory=list)           # 자바·코틀린 파일 없이 smali 로만 있는 앱·미상 클래스
    failed_app: list[str] = field(default_factory=list)           # 디컴파일 실패 표식이 있는 앱 패키지 클래스
    failed_unknown: list[str] = field(default_factory=list)       # 디컴파일 실패 표식이 있는 소유 미상 클래스
    oversize: list[tuple[str, int]] = field(default_factory=list)
    bundles: dict[str, str] = field(default_factory=dict)         # JS 번들 경로 → text | hermes | oversize
    foreign: dict[str, int] = field(default_factory=dict)         # .dart/.cs 파일 수
    prefixes: tuple[str, ...] = ()
    shared: tuple[str, ...] = ()                                  # SDK 와 함께 쓰는 회사 접두사 (com/kakao/ 등)
    base: str = ""                                                # 트리 루트가 패키지 안쪽일 때 파일 경로에 빠진 앞부분 (com/acme/app/)
    platform: str = "android"
    package_root: bool = False                                    # 트리 루트가 디컴파일 결과의 패키지 디렉터리 (jadx 의 sources, apktool 의 smali*)
    own_files: list[str] = field(default_factory=list)            # 라이브러리·생성·시험 코드가 아닌 코드 파일
    libraries: dict[str, tuple[str, str]] = field(default_factory=dict)   # 앱 자체 네이티브 라이브러리 이름 → (표시 경로, 파일 경로 또는 APK)
    library_names: set[str] = field(default_factory=set)          # 트리·APK 에 있는 모든 네이티브 라이브러리 파일 이름
    native_sources: list[str] = field(default_factory=list)       # 앱의 C·C++ 소스
    missing_components: list[str] = field(default_factory=list)   # 매니페스트가 선언했으나 클래스 파일이 없는 앱 컴포넌트
    outside_modules: list[str] = field(default_factory=list)      # 앱이 의존하지만 트리에 없는 Gradle 모듈 (:core:crypto)
    binaries: list[str] = field(default_factory=list)             # 디컴파일하지 않은 코드 묶음 (DEX·APK·JAR·AAR)
    library_named: list[str] = field(default_factory=list)        # 라이브러리 이름의 디렉터리 아래에 있으나 알려진 라이브러리가 아닌 코드 파일
    native: "NativeCode | None" = None                            # native_code() 의 결과 (트리마다 한 번)

    @property
    def action(self) -> str:
        return IOS_ACTION if self.platform == "ios" else ANDROID_ACTION

    def origin(self, rel: str) -> str:
        """일치 위치의 출처: app(앱 패키지·비코드 파일) | library(알려진 라이브러리) | unknown(그 밖의 패키지)."""
        segs = rel.split("/")
        if LIBRARY_DIRS.intersection(segs[:-1]):
            return "library"
        if self.platform == "ios":                                # Swift·Objective-C 는 패키지 선언이 없어 폴더로만 구분한다
            return "unknown" if any(s.lower() in VENDORED_DIRS for s in segs[:-1]) else "app"
        if not rel.endswith(CODE_EXTS):
            return "app"
        return package_origin(self.class_of(rel), self.prefixes, self.shared)

    def class_of(self, rel: str) -> str:
        """코드 파일의 클래스 경로 (com/acme/app/Main). 트리 루트가 패키지 안쪽이어도 전체 패키지로 돌려준다."""
        return self.base + class_path(rel)

    def is_test_source(self, rel: str) -> bool:
        return is_test_source(f"sources/{rel}" if self.package_root else rel)

    def excluded_reason(self, rel: str) -> str:
        """앱의 코드로 보지 않는 파일의 사유. 앱의 코드이면 빈 문자열."""
        if self.is_test_source(rel):
            return "시험 소스"
        if is_other_platform(rel, self.platform):
            return "다른 플랫폼 파일"
        return "생성 파일·문서" if _is_generated(rel) or is_data_asset(rel) or rel.endswith(_DOCUMENT_EXTS) else ""

    def unproven_reason(self, rel: str) -> str:
        """구현이 있다는 근거(match_is_pass)로 쓰지 않는 파일의 사유. 배포된 클래스여도 이름이 시험 코드 같으면 앱의 보호 동작으로 단정하지 않는다."""
        return self.excluded_reason(rel) or ("시험 코드 같은 이름" if _TEST_SOURCE_RX.search(rel) else "")

    def aside_reason(self, rel: str) -> str:
        """근거에서 빼되 일치를 알리는 파일의 사유: 시험 소스, 앱에 들어가는 데이터 파일. 다른 플랫폼 파일과 빌드·라이브러리가 남긴 파일은 빈 문자열."""
        reason = self.excluded_reason(rel)
        if reason == "생성 파일·문서":
            built = _BUILD_DATA_RX.search(rel) or not is_data_asset(rel) and _BUILD_OUTPUT_RX.search(rel)
            return "데이터 파일" if rel.endswith(DATA_EXTS) and not built else ""
        return reason if reason == "시험 소스" else ""

    def framework_gaps(self, exts: Iterable[str], examined: set[str], script_patterns: bool = False) -> list[str]:
        """행이 점검하지 못한 프레임워크 로직 (표시 문자열). examined 는 실제로 읽은 파일의 루트 기준 경로,
        script_patterns 는 행의 패턴이 JS·TS·Dart 문법도 다루는지. 스크립트를 읽었어도 자바·Swift 문법의 패턴으로는 확인되지 않는다."""
        exts = tuple(exts)
        gaps: list[str] = []
        for fw, marks in self.frameworks.items():
            why = self._framework_gap(fw, exts, examined)
            if not why and not script_patterns and (fw in ("React Native", "Flutter") or fw.startswith("Cordova")):
                why = DART_SYNTAX_GAP if fw == "Flutter" else SCRIPT_SYNTAX_GAP
            if why:
                gaps.append(f"{fw} ({shorten(marks, 2)}; {why})")
        return gaps

    def _framework_gap(self, fw: str, exts: tuple[str, ...], examined: set[str]) -> str:
        if fw == "React Native":
            if not self.bundles and self.frameworks[fw] == [RN_PROJECT_FILE]:                       # 빌드 전 프로젝트 소스
                return "" if any(r.endswith(SCRIPT_EXTS) for r in examined) else "JS·TS 소스 미점검"
            if not self.bundles:
                return "JS 번들 미확보"
            for rel, kind in self.bundles.items():
                if kind == "hermes":
                    return "Hermes 바이트코드"
                if kind == "oversize":
                    return "JS 번들 크기 상한 초과"
                if rel not in examined:
                    return "JS 번들이 점검 확장자·범위 밖"
            return ""
        if fw.startswith("Cordova"):
            return "" if any(_WEB_JS_RX.search(r) and r.endswith(SCRIPT_EXTS) for r in examined) else "www 스크립트 미점검"
        ext = ".dart" if fw == "Flutter" else ".cs"
        if self.foreign.get(ext) and ext in exts and any(r.endswith(ext) for r in examined):
            return ""
        return "Dart 코드 미점검" if fw == "Flutter" else "C# 코드 미점검"

    def oversize_for(self, exts: Iterable[str], exclude_dirs: Iterable[str] = (), prefixes: tuple[str, ...] = ()) -> list[tuple[str, int]]:
        """행의 확장자·제외 조건에 해당하지만 크기 상한으로 읽지 않은 코드·설정 파일 (라이브러리·생성 파일·에셋 데이터 제외).
        라이브러리 이름의 디렉터리에 있는 앱·소유 미상 코드(library_named)는 순회에서 빠져도 점검 대상이므로 함께 센다."""
        exts, exclude, named = tuple(exts), set(exclude_dirs), set(self.library_named)
        return [(rel, size) for rel, size in self.oversize
                if (not exts or rel.endswith(exts)) and not (exclude - LIBRARY_DIR_NAMES if rel in named else exclude).intersection(rel.split("/")[:-1])
                and not any(rel == p or rel.startswith(p + "/") for p in prefixes if rel not in named or p.rsplit("/", 1)[-1] not in LIBRARY_DIR_NAMES)
                and not _is_generated(rel) and not is_data_asset(rel) and self.origin(rel) != "library"]

    def hidden_app_files(self, exts: Iterable[str], exclude_dirs: Iterable[str], prefixes: tuple[str, ...]) -> list[str]:
        """라이브러리 제외용 디렉터리 이름(google, facebook 등)·경로(sources/kotlin) 때문에 순회에서 빠지는 앱·소유 미상 코드 파일.
        com/vendor/okio 처럼 이름만 같은 패키지의 코드가 읽히지 않은 채 미발견이 되지 않게 한다. 알려진 라이브러리는 되살리지 않는다."""
        from .source_grep import EXCLUDE_DIRS
        exts = tuple(exts)
        names = (set(exclude_dirs) & LIBRARY_DIR_NAMES) | EXCLUDE_DIRS
        custom = set(exclude_dirs) - LIBRARY_DIR_NAMES - EXCLUDE_DIRS
        library_paths = {p for p in prefixes if p.rsplit("/", 1)[-1] in LIBRARY_DIR_NAMES}
        big = {rel for rel, _ in self.oversize}
        out = []
        for rel in self.library_named:
            dirs = set(rel.split("/")[:-1])
            hidden = dirs & names or any(rel.startswith(p + "/") for p in library_paths)
            if hidden and not dirs & custom and rel.endswith(exts) and rel not in big \
                    and not any(rel == p or rel.startswith(p + "/") for p in prefixes if p not in library_paths):
                out.append(rel)
        return out


def _is_generated(rel: str) -> bool:
    stem = rel.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    return stem.split("$")[0] in GENERATED_STEMS or rel.endswith("res/values/public.xml")


def is_data_asset(rel: str) -> bool:
    return rel.endswith(DATA_EXTS) and bool({"assets", "raw"}.intersection(rel.split("/")[:-1]))


# --- 트리 순회 ------------------------------------------------------------

@dataclass
class _Tree:
    dirs: dict[str, int] = field(default_factory=dict)
    code: list[str] = field(default_factory=list)
    names: list[str] = field(default_factory=list)                # 표식 후보 (코드가 아닌 파일 경로)
    foreign: Counter = field(default_factory=Counter)
    oversize: list[tuple[str, int]] = field(default_factory=list)
    opaque: list[tuple[str, Path]] = field(default_factory=list)  # 큰 비매체 에셋 (표시 경로, 실제 경로)


_PACKAGE_ROOT_RX = re.compile(r"(?:^|/)(?:sources|smali(?:_\w+)?)/")       # jadx·apktool 출력에서 패키지 디렉터리가 시작하는 자리
_GRADLE_FILE_RX = re.compile(r"(?:^|/)build\.gradle(?:\.kts)?$")


def _walk(root: str, prefixes: tuple[str, ...], limit: int) -> _Tree:
    from .source_grep import EXCLUDE_DIRS, size_limit
    tree = _Tree()
    seen = 0
    package_root = bool(_PACKAGE_ROOT_RX.search(f"{Path(root).name}/"))
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        rel_dir = "" if rel_dir == "." else rel_dir
        in_app = bool(prefixes) and f"{class_path(f'{rel_dir}/x.x')}/".startswith(prefixes) if rel_dir else False
        if not in_app:                                            # 디컴파일 결과의 build 는 패키지 이름이다. 빌드 산출물은 build.gradle 옆에 있다
            package = "build" in dirnames and (package_root or _PACKAGE_ROOT_RX.search(f"{rel_dir}/")) and not any(map(_GRADLE_FILE_RX.search, filenames))
            dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS or d == "build" and package]
        try:
            tree.dirs[dirpath] = os.stat(dirpath).st_mtime_ns
        except OSError:
            pass
        for fn in filenames:
            seen += 1
            if seen > limit:
                return tree
            rel = f"{rel_dir}/{fn}" if rel_dir else fn
            ext = os.path.splitext(fn)[1].lower()
            if ext in CODE_EXTS:
                tree.code.append(rel)
            else:
                tree.names.append(rel)
                if ext in FOREIGN_EXTS:
                    tree.foreign[ext] += 1
            try:
                size = os.path.getsize(os.path.join(dirpath, fn))
            except OSError:
                continue
            if size > size_limit(rel):
                tree.oversize.append((rel, size))
            if size >= OPAQUE_MIN_BYTES and ext not in _MEDIA_EXTS and ext not in CODE_EXTS and "res" not in rel.split("/")[:-1]:
                tree.opaque.append((rel, Path(dirpath) / fn))
    return tree


def _entropy(path: Path) -> float:
    try:
        with open(path, "rb") as f:
            return _data_entropy(f.read(OPAQUE_MIN_BYTES))
    except OSError:
        return 0.0


def _data_entropy(data: bytes) -> float:
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) if n else 0.0


def _archive_blob(path: str | Path | None) -> str | None:
    """APK assets/ 에서 암호화된 것으로 보이는 큰 파일 하나 (소스 트리에 리소스가 없을 때의 로더 조합 판단용)."""
    if not path or not Path(path).is_file():
        return None
    try:
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.filename.startswith("assets/") and info.file_size >= OPAQUE_MIN_BYTES and info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) \
                        and os.path.splitext(info.filename)[1].lower() not in _MEDIA_EXTS:
                    with zf.open(info) as f:
                        if _data_entropy(f.read(OPAQUE_MIN_BYTES)) >= OPAQUE_ENTROPY:
                            return f"{info.filename} ({Path(path).name})"
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError, EOFError, zlib.error):
        return None
    return None


def _bundle_kind(path: Path, oversize: bool) -> str:
    try:
        with open(path, "rb") as f:
            head = f.read(64)
    except OSError:
        return "oversize"
    if head.startswith(HERMES_MAGIC) or b"\x00" in head:
        return "hermes"
    return "oversize" if oversize else "text"


def archive_names(path: str | Path | None) -> list[str]:
    """APK·IPA 엔트리 이름 목록 (열 수 없으면 빈 목록)."""
    if not path or not Path(path).is_file():
        return []
    try:
        with zipfile.ZipFile(path) as zf:
            return zf.namelist()
    except (zipfile.BadZipFile, OSError, ValueError):
        return []


# --- 매니페스트 컴포넌트 대조 ----------------------------------------------

def _manifest_package(path: Path) -> str:
    try:
        return ET.parse(str(path)).getroot().get("package") or ""
    except (ET.ParseError, OSError):
        return ""


@functools.lru_cache(maxsize=4)
def _apk_components(path: str, stamp: int, package: str) -> tuple[str, frozenset[str]]:
    """APK 안의 컴파일된 매니페스트가 선언한 (패키지, 컴포넌트 클래스). androguard 가 없거나 해석하지 못하면 빈 값."""
    from .android_manifest import open_apk_manifest
    from .source_grep import component_classes
    try:
        root = open_apk_manifest(path)[1]
    except Exception:  # noqa: BLE001 - 선택 의존성 없음, 손상된 APK
        return "", frozenset()
    return root.get("package") or "", frozenset(component_classes(root, package))


def _missing_components(root: Path, tree: _Tree, classes: Iterable[str], scope: "CodeScope") -> tuple[list[str], int]:
    """매니페스트가 선언한 앱 컴포넌트 중 트리에 클래스 파일이 없는 목록과 앱 컴포넌트 수."""
    from .source_grep import read_text_cached
    declared = {c.split("$")[0].lstrip("/") for c in classes if "${" not in c}
    origins = {c: package_origin(c, scope.prefixes, scope.shared) for c in declared}
    own = {c for c, o in origins.items() if o == "app"} or {c for c, o in origins.items() if o != "library"}
    present = {scope.class_of(rel).split("$")[0] for rel in tree.code}
    missing = sorted(c for c in own if c not in present)
    if not missing or any(rel.startswith(("sources/", "smali")) for rel in tree.code):
        return missing, len(own)
    # 디컴파일 결과가 아닌 프로젝트 소스: 네임스페이스와 디렉터리가 다르거나 한 Kotlin 파일에 여러 클래스가 있을 수 있다
    stems = {rel.rsplit("/", 1)[-1].rsplit(".", 1)[0] for rel in tree.code}
    missing = [c for c in missing if c.rsplit("/", 1)[-1] not in stems]
    if missing and len(tree.code) <= CLASS_SEARCH_LIMIT:
        text = "\n".join(read_text_cached(str(root / rel)) or "" for rel in tree.code if rel.endswith((".kt", ".java")))
        missing = [c for c in missing if not re.search(rf"\b(?:class|object)\s+{re.escape(c.rsplit('/', 1)[-1])}\b", text)]
    return missing, len(own)


_MODULE_RX = re.compile(r"\bproject\s*\(\s*(?:path\s*[:=]\s*)?[\"']:([\w:.\-]+)[\"']|\bprojects\.([\w.]+)")
_TEST_CONFIGURATION_RX = re.compile(r"^\s*(?:test|lint|(?=\w*(?:Test|Lint)))\w*\s*[( ]")       # testImplementation, androidTestApi, freeReleaseLintChecks


def _outside_modules(root: Path, names: list[str]) -> list[str]:
    """빌드 파일이 의존한다고 적은 프로젝트 모듈 중 트리에 디렉터리가 없는 것. 모듈 이름의 - 와 _ 는 접근자 표기에서 빠지므로 무시한다."""
    from .source_grep import read_text_cached
    builds = [n for n in names if _GRADLE_FILE_RX.search(n)]
    present = {re.sub(r"[-_]", "", n.rpartition("/")[0]).lower() for n in builds}
    out: dict[str, None] = {}
    for rel in builds:
        for line in (read_text_cached(str(root / rel)) or "").split("\n"):
            if _TEST_CONFIGURATION_RX.search(line) or line.lstrip().startswith(("//", "*")):
                continue
            for m in _MODULE_RX.finditer(line):
                module = (m.group(1) or m.group(2).replace(".", ":")).strip(":")
                want = re.sub(r"[-_]", "", module.replace(":", "/")).lower()
                if not any(d == want or d.endswith("/" + want) for d in present):
                    out[f":{module}"] = None
    return list(out)


_BINARY_ANYWHERE = (".dex", ".jar", ".aar")
_BINARY_ASSET = (".apk", ".apks", ".apkm", ".xapk", ".aab")


def _is_library_archive(path: Path) -> bool:
    """JAR·AAR 의 클래스가 모두 알려진 라이브러리 패키지인지. 열 수 없으면 False."""
    from .sca import read_zip_entry
    try:
        with zipfile.ZipFile(path) as zf:
            entries = zf.namelist()
            if path.suffix.lower() == ".aar":
                if "classes.jar" not in entries:
                    return False
                info = zf.getinfo("classes.jar")
                inner = read_zip_entry(zf, info) if info.file_size <= NATIVE_LIBRARY_BYTES else None
                if inner is None:
                    return False
                with zipfile.ZipFile(io.BytesIO(inner)) as jar:
                    entries = jar.namelist()
    except (zipfile.BadZipFile, OSError, KeyError, ValueError, RuntimeError, NotImplementedError, EOFError, zlib.error):
        return False
    classes = [e for e in entries if e.endswith((".class", ".dex")) and not e.startswith("META-INF/") and e != "module-info.class"]
    return all(is_library_class(e.rsplit(".", 1)[0]) for e in classes)


def _binary_code(root: Path, names: list[str]) -> list[str]:
    """트리에 들어 있으나 디컴파일되지 않은 코드 묶음. 빌드 도구(gradle-wrapper.jar)와 알려진 라이브러리만 담은 묶음은 제외한다."""
    out = []
    for rel in names:
        low = rel.lower()
        if low.endswith("gradle-wrapper.jar"):
            continue
        if low.endswith(_BINARY_ANYWHERE) or low.endswith(_BINARY_ASSET) and {"assets", "raw"}.intersection(rel.split("/")[:-1]):
            if not low.endswith((".jar", ".aar")) or not _is_library_archive(root / rel):
                out.append(rel)
    return out


def _has_failure(path: Path) -> bool:
    """디컴파일러가 본문을 복원하지 못한 메서드·클래스의 표식이 파일에 있는지."""
    from .source_grep import read_text_cached
    text = read_text_cached(str(path)) or ""
    return any(mark in text for mark in _FAILURE_MARKS)


_PACKAGE_RX = re.compile(r"^[^\S\n]*package\s+([\w.`]+)\s*(?:;|$)", re.MULTILINE)
_SMALI_CLASS_RX = re.compile(r"^\.class\s[^\n]*?(?<=\s)L([^;\s]+)/[^/;\s]+;", re.MULTILINE)


def _package_base(root: Path, files: list[str]) -> str:
    """코드의 package 선언과 파일 위치의 차이로 구한 트리 루트의 패키지 위치 (com/acme/app/). 루트가 패키지 경로의 시작이면 빈 문자열."""
    from .source_grep import read_text_cached
    bases: Counter = Counter()
    for rel in files[::max(1, len(files) // BASE_SAMPLE)]:
        head = (read_text_cached(str(root / rel)) or "")[:8192]
        found = _SMALI_CLASS_RX.search(head) if rel.endswith(".smali") else _PACKAGE_RX.search(head)
        if found:
            declared = found.group(1).replace("`", "").replace(".", "/")
            here = class_path(rel).rpartition("/")[0]
            matches = not here or f"/{declared}".endswith(f"/{here}")
            bases[declared[:len(declared) - len(here)].strip("/") if matches else ""] += 1
    base, count = bases.most_common(1)[0] if bases else ("", 0)
    return f"{base}/" if base and count * 2 > sum(bases.values()) else ""


def _partial_reasons(scope: "CodeScope", target_known: bool, manifest: bool, packages: Iterable[str]) -> list[str]:
    """소스 트리가 앱 전체 코드인지 대조할 수 없는 이유. target_known 은 비교할 매니페스트(Android)·앱 번들(iOS)을 읽었는지."""
    if scope.platform not in ("android", "ios"):
        return []
    out = []
    if not target_known:
        out.append("앱 번들·IPA 미지정" if scope.platform == "ios" else "매니페스트 내용 미해석" if manifest else "매니페스트·APK 미지정")
    inner = next((p for p in packages if p and scope.base.startswith(f"{p}/") and scope.base != f"{p}/"), None)
    if inner:
        out.append(f"소스 디렉터리가 앱 패키지의 하위 폴더({scope.base.rstrip('/')})")
    return out


def _library_named(scope: "CodeScope", tree: _Tree) -> list[str]:
    """라이브러리 제외용 이름의 디렉터리에 있으나 앱 또는 소유 미상인 코드·스크립트. 외부 코드 사본 폴더(iOS 의 vendor/google 등)는 라이브러리로 본다."""
    from .source_grep import EXCLUDE_DIRS
    names = LIBRARY_DIR_NAMES | EXCLUDE_DIRS
    files = tree.code + [n for n in tree.names if n.endswith(SCRIPT_EXTS)]
    return [r for r in files if not names.isdisjoint(r.split("/")[:-1]) and (origin := scope.origin(r)) != "library"
            and (origin == "app" or scope.platform != "ios")]


def _smali_only(scope: "CodeScope") -> list[str]:
    """자바·코틀린 파일이 없는 smali 클래스. 내부·합성 클래스는 바깥 클래스의 파일로 확인한다."""
    sources = {scope.class_of(r).split("$")[0] for r in scope.own_files if r.endswith((".java", ".kt"))}
    out = []
    for rel in scope.own_files:
        if rel.endswith(".smali"):
            outer = scope.class_of(rel).split("$")[0]
            if outer not in sources and outer.removesuffix("Kt") not in sources and not (sources and outer.endswith("/-")):
                out.append(rel)
    return out


# --- 네이티브 라이브러리 ---------------------------------------------------

_LIBRARY_PATH_RX = re.compile(r"(?:^|/)(?:lib|libs|jniLibs)/([\w\-]+)/(lib[^/]+\.so)$")
_ABI_ORDER = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86", "armeabi")
# 널리 쓰는 외부 라이브러리와 프레임워크의 네이티브 파일 이름. 여기에 없는 이름은 앱 자체 라이브러리로 본다.
# 앞 묶음은 이름 전체(뒤에 버전 표기만 허용), 뒤 묶음은 이름의 앞부분이다
_THIRD_PARTY_LIB_RX = re.compile(
    r"lib(?:(?:c\+\+_shared|gnustl_shared|stlport_shared|crypto|ssl|flutter|unity|il2cpp|fb|jsi|rn(?:screens|svg|skia|gesturehandler|reanimated|"
    r"worklets|mmkv|\w*modules)|sqlite|sqliteX|webp|yuv|iconv|sodium|cronet|toolbox|toolChecker|jnidispatch|zstd|lz4|snappy)(?:[-._]?\d[\d._]*[a-z]?)?|"
    r"(?:reactnative|react_|hermes|jscexecutor|jscruntime|fbjni|folly|glog|yoga|turbomodule|reanimated|worklets|native-imagetranscoder|"
    r"native-filters|imagepipeline|static-webp|gifimage|glide-webp|sqlcipher|realm|conscrypt|crashlytics|sentry|bugsnag|breakpad|crashpad|"
    r"datadog|newrelic|mono|xamarin|xa-internal|assemblies|opencv|tensorflow|tflite|mlkit|barhopper|face_detector|image_processing_util|androidx|"
    r"datastore_shared|mmkv|surface_util|graphics-core|pl_droidsonroids|jingle|webrtc|avcodec|avformat|avutil|avfilter|swscale|swresample|ffmpeg|"
    r"mapbox|navermap|K3fAndroid|FirebaseCpp|objectbox|leveldb|VkLayer)[^/]*)\.so")
# 문장의 시작(줄 머리, ; { } 뒤, 애노테이션 인자 뒤)에서 시작하는 native 선언. JNA 는 인터페이스로 네이티브 함수를 부른다
_NATIVE_METHOD_RX = re.compile(r"(?:^|[;{})])[^\n\"();{}/*]*\bnative\s+(?=\S)[\w<>\[\]., ?]{1,300}\(|\bexternal\s+fun\b|\bcom\.sun\.jna\b", re.MULTILINE)
_LOAD_LIBRARY_RX = re.compile(r"\b(?:loadLibrary|Native\s*\.\s*(?:load|register|synchronizedLibrary))\s*\([^;\"\n]{0,80}\"([\w.+\-]+)\"")
_NATIVE_ACTIVITY_RX = re.compile(r"\bandroid\.app\.(?:NativeActivity|lib_name)\b")
_PRINTABLE_RX = re.compile(rb"[\x20-\x7e]{4,}")
NATIVE_LIBRARY_BYTES = 64 * 1024 * 1024        # 라이브러리 하나의 읽기 상한
NATIVE_TOTAL_BYTES = 192 * 1024 * 1024         # 한 트리에서 읽는 라이브러리의 합계 상한


@dataclass
class NativeCode:
    """앱 클래스가 부르는 네이티브 코드와 앱 자체 라이브러리의 문자열."""

    declared: list[str] = field(default_factory=list)             # 네이티브 메서드를 선언하거나 앱 라이브러리를 부르는 앱 클래스·매니페스트
    strings: dict[str, str] = field(default_factory=dict)         # 라이브러리 표시 경로 → 인쇄 가능 문자열 (한 줄에 하나)
    unread: list[str] = field(default_factory=list)               # 크기 상한·읽기 실패로 확인하지 못한 라이브러리
    missing: list[str] = field(default_factory=list)              # 앱 클래스가 부르지만 트리·APK 에 없는 라이브러리


def _is_third_party_library(name: str, company: str) -> bool:
    return bool(_THIRD_PARTY_LIB_RX.fullmatch(name)) and not (len(company) > 2 and company in name.lower())


def _own_libraries(files: Iterable[tuple[str, str]], company: str = "") -> dict[str, tuple[str, str]]:
    """(표시 경로, 읽을 곳) 목록에서 앱 자체 라이브러리를 이름마다 ABI 하나씩 고른다."""
    out: dict[str, tuple[int, str, str]] = {}
    for label, source in files:
        m = _LIBRARY_PATH_RX.search(label)
        if not m or _is_third_party_library(m.group(2), company):
            continue
        rank = _ABI_ORDER.index(m.group(1)) if m.group(1) in _ABI_ORDER else len(_ABI_ORDER)
        if m.group(2) not in out or rank < out[m.group(2)][0]:
            out[m.group(2)] = (rank, label, source)
    return {name: (label, source) for name, (_, label, source) in sorted(out.items())}


def _read_library(label: str, source: str) -> bytes | None:
    """라이브러리 파일 또는 APK 엔트리의 내용. 상한을 넘거나 읽을 수 없으면 None."""
    from .sca import read_zip_entry
    try:
        if not source.endswith(".so"):                                         # APK 엔트리
            with zipfile.ZipFile(source) as zf:
                info = zf.getinfo(label)
                return read_zip_entry(zf, info) if info.file_size <= NATIVE_LIBRARY_BYTES else None
        return Path(source).read_bytes() if os.path.getsize(source) <= NATIVE_LIBRARY_BYTES else None
    except (zipfile.BadZipFile, OSError, KeyError, ValueError, RuntimeError, NotImplementedError, EOFError, zlib.error):
        return None


def is_native_source(scope: CodeScope, rel: str) -> bool:
    """앱의 C·C++ 소스인지 (외부 코드 사본·시험 코드·다른 플랫폼 파일 제외)."""
    return rel.endswith(NATIVE_SOURCE_EXTS) and scope.origin(rel) != "library" and not scope.excluded_reason(rel) \
        and not any(s.lower() in VENDORED_DIRS for s in rel.split("/")[:-1])


def native_code(scope: CodeScope, root: str | Path) -> NativeCode:
    """앱 클래스의 네이티브 메서드 선언과 앱 라이브러리 호출(NativeActivity 포함), 앱 자체 라이브러리의 문자열, 확보하지 못한 라이브러리.
    선언·호출이 없으면 라이브러리를 읽지 않으며, 트리마다 한 번만 만든다. C·C++ 소스가 트리에 있으면 그 소스로 만드는 라이브러리는 빠진 것으로 보지 않는다."""
    from .source_grep import read_text_cached
    if scope.native is None:
        code = NativeCode()
        loaded: dict[str, None] = {}
        company = _company(scope.prefixes)
        for rel in scope.own_files:
            text = read_text_cached(os.path.join(str(root), rel)) or ""
            names = [f"lib{m.group(1).removeprefix('lib').removesuffix('.so')}.so" for m in _LOAD_LIBRARY_RX.finditer(text)]
            loaded.update(dict.fromkeys(names))
            if any(not _is_third_party_library(n, company) for n in names) \
                    or ("native " in text or "external " in text or "com.sun.jna" in text) and _NATIVE_METHOD_RX.search(text):
                code.declared.append(rel)
        if scope.platform == "android":                          # 네이티브 메서드 선언 없이 매니페스트가 지정한 라이브러리로 실행하는 앱
            code.declared += [m.name for m in tree_manifests(root) if m.is_file()
                              and _NATIVE_ACTIVITY_RX.search(read_text_cached(str(m)) or "")][:1]
        if code.declared and scope.platform == "android" and not scope.native_sources:
            code.missing = [n for n in loaded if n not in scope.library_names and not _is_third_party_library(n, company)]
            if not code.missing and not loaded and not scope.libraries:
                code.missing = ["라이브러리 이름 미확인"]
        total = 0
        for label, source in scope.libraries.values() if code.declared else ():
            data = _read_library(label, source) if total <= NATIVE_TOTAL_BYTES else None
            if data is None:
                code.unread.append(label)
                continue
            total += len(data)
            code.strings[label] = b"\n".join(_PRINTABLE_RX.findall(data)).decode("ascii")
        scope.native = code
    return scope.native


# --- 판단 ------------------------------------------------------------------

def _build(root: Path, platform: str, package: str, manifests: list[Path], extra_names: list[str],
           apk: str | None = None, has_bundle: bool = False) -> tuple[CodeScope, dict[str, int]]:
    from .source_grep import MAX_FILES, manifest_component_classes, read_text_cached
    manifest = next((m for m in manifests if m.is_file()), None)
    if manifest is not None:
        declared_package, classes = _manifest_package(manifest), frozenset(manifest_component_classes(manifest, package))
    else:                                                                      # 트리에 매니페스트가 없으면 APK 안의 것으로 대조
        declared_package, classes = _apk_components(*_stamp(apk), package) if apk else ("", frozenset())
    prefixes = app_prefixes(package, declared_package)
    tree = _walk(str(root), prefixes, MAX_FILES)
    names = list(tree.names) + extra_names
    libraries = [(n, str(root / n)) for n in tree.names if n.endswith(".so")]
    has_resources = bool({"assets", "res"}.intersection(seg for n in tree.names for seg in n.split("/")[:3]))
    if root.name == "sources" and (root.parent / "resources").is_dir():      # jadx 출력의 sources 만 지정한 경우
        side = _walk(str(root.parent / "resources"), (), MAX_FILES)
        names += side.names
        libraries += [(n, str(root.parent / "resources" / n)) for n in side.names if n.endswith(".so")]
        tree.opaque += [(f"../resources/{rel}", path) for rel, path in side.opaque]
        tree.dirs.update(side.dirs)
        has_resources = True
    if apk and not any(_LIBRARY_PATH_RX.search(n) for n, _ in libraries):
        libraries += [(n, apk) for n in extra_names if n.endswith(".so")]
    scope = CodeScope(platform=platform, prefixes=prefixes, shared=shared_vendors(package, declared_package), code_files=len(tree.code),
                      base=_package_base(root, tree.code) if platform != "ios" else "", package_root=bool(_PACKAGE_ROOT_RX.search(f"{root.name}/")),
                      libraries=_own_libraries(libraries, _company(prefixes)), library_names={n.rsplit("/", 1)[-1] for n, _ in libraries},
                      oversize=tree.oversize, frameworks=detect_frameworks(names), packers=detect_packers(names), foreign=dict(tree.foreign))
    for ext, label in FOREIGN_EXTS.items():
        known = {"Flutter"} if ext == ".dart" else {"Unity", ".NET"}
        if tree.foreign.get(ext) and not known & set(scope.frameworks):
            scope.frameworks[label] = [n for n in tree.names if n.endswith(ext)][:1]
    if RN_PROJECT_FILE in tree.names and "React Native" not in scope.frameworks \
            and '"react-native"' in (read_text_cached(str(root / RN_PROJECT_FILE)) or ""):
        scope.frameworks["React Native"] = [RN_PROJECT_FILE]
    big = {rel for rel, _ in tree.oversize}
    for rel in tree.names:
        if re.search(r"(?:^|/)index\.(?:android|ios)\.bundle$|\.jsbundle$", rel):
            scope.bundles[rel] = _bundle_kind(root / rel, rel in big)
    scope.native_sources = [n for n in tree.names if is_native_source(scope, n)]
    if platform == "android":
        scope.outside_modules = _outside_modules(root, tree.names)
        scope.binaries = _binary_code(root, tree.names) + [
            f"{n} ({Path(str(apk)).name})" for n in extra_names if apk and not has_resources
            and n.startswith(("assets/", "res/raw/")) and n.lower().endswith(_BINARY_ANYWHERE + _BINARY_ASSET)]
    scope.app_files = [r for r in tree.code if prefixes and package_origin(scope.class_of(r), prefixes) == "app"]
    scope.library_named = _library_named(scope, tree)
    own = scope.own_files = [r for r in tree.code if scope.origin(r) != "library" and not _is_generated(r)
                             and not scope.is_test_source(r) and not is_other_platform(r, platform)]
    scope.smali_only = _smali_only(scope)
    if platform == "ios" and not any(r.endswith(IOS_CODE_EXTS) for r in tree.code):
        scope.reasons.append("Swift·Objective-C 소스 파일 없음")
    elif not tree.code:
        scope.reasons.append("클래스 파일(.java·.kt·.smali) 없음")
    elif not own:
        scope.reasons.append(f"코드 파일 {len(tree.code):,}개가 모두 라이브러리·생성 클래스 또는 시험·다른 플랫폼 코드")
    if tree.code and platform == "android":
        missing, total = _missing_components(root, tree, classes, scope)
        if own and package and not total and not scope.app_files:
            scope.reasons.append(f"대상 패키지({package})의 클래스 파일 없음, 매니페스트 컴포넌트 목록 미확보")
        if missing and len(missing) * 2 > total:
            shown = shorten([c.rsplit("/", 1)[-1] for c in missing])
            scope.reasons.append(f"매니페스트 앱 컴포넌트 {total}개 중 {len(missing)}개의 클래스 파일 없음 ({shown})")
        scope.missing_components = [c.replace("/", ".") for c in missing]
    if own:
        app = set(scope.app_files)
        decompiled = [r for r in own if r.endswith((".java", ".kt"))]
        failed = {r for r in decompiled if _has_failure(root / r)}
        scope.failed_app = [r for r in decompiled if r in failed and r in app]
        scope.failed_unknown = [r for r in decompiled if r in failed and r not in app]
        judged = [r for r in decompiled if r in app] or decompiled
        broken = [r for r in judged if r in failed]
        if len(broken) * 2 > len(judged):
            scope.reasons.append(f"앱 클래스 {len(judged)}개 중 {len(broken)}개에 디컴파일 실패 표식")
    if not scope.reasons and own and len(own) <= FEW_CLASSES and platform != "ios" \
            and any(_LOADER_RX.search(read_text_cached(str(root / r)) or "") for r in own):
        blob = next((rel for rel, path in tree.opaque if _entropy(path) >= OPAQUE_ENTROPY), None)
        if blob is None and not has_resources:
            blob = _archive_blob(apk)
        if blob:
            scope.reasons.append(f"앱 클래스 {len(own)}개에 코드 로더 존재, 암호화 추정 에셋 {blob}")
    scope.visible = not scope.reasons
    known = has_bundle if platform == "ios" else bool(declared_package or classes)
    scope.partial = _partial_reasons(scope, known, manifest is not None or bool(apk), (p.replace(".", "/") for p in (package, declared_package)))
    return scope, tree.dirs


# --- 캐시·진입점 -----------------------------------------------------------

_CACHE: dict[tuple, tuple[float, dict[str, int], CodeScope]] = {}
_LOCK = threading.Lock()
_CACHE_MAX = 8


def clear() -> None:
    """캐시를 비운다 (source_grep.clear_file_cache 가 호출)."""
    with _LOCK:
        _CACHE.clear()


def _stamp(path: str | Path | None) -> tuple[str, int]:
    try:
        return (str(path), os.stat(str(path)).st_mtime_ns) if path else ("", 0)
    except OSError:
        return (str(path), 0)


def tree_manifests(root: str | Path) -> list[Path]:
    """소스 트리 안에서 앱의 AndroidManifest.xml 이 놓이는 자리 (있는지는 확인하지 않는다): apktool·jadx 출력, Gradle·Flutter 프로젝트."""
    root = Path(root)
    found = [root / folder / "AndroidManifest.xml" for folder in ("", "resources", "app/src/main", "src/main", "android/app/src/main")]
    return found + ([root.parent / "resources" / "AndroidManifest.xml"] if root.name == "sources" else [])


def assess(target: Any, root: str | Path) -> CodeScope:
    """대상과 소스 트리의 가시성 판단. 같은 트리는 디렉터리·매니페스트·패키지 파일이 그대로인 동안 결과를 재사용한다."""
    from .source_grep import LIST_TTL, _dirs_unchanged
    rootp = Path(root)
    platform = str(getattr(target, "platform", "") or "android")
    package = str(getattr(target, "package", "") or "")
    manifests = [Path(m) for m in (getattr(target, "manifest", None),) if m]
    manifests += tree_manifests(rootp)
    archive = getattr(target, "apk", None) if platform != "ios" else getattr(target, "ipa", None)
    bundle = getattr(target, "app_dir", None) if platform == "ios" else None
    key = (os.path.abspath(str(root)), platform, package, tuple(_stamp(m) for m in manifests if m.is_file()), _stamp(archive), str(bundle or ""))
    now = time.monotonic()
    with _LOCK:
        hit = _CACHE.get(key)
    if hit and hit[0] > now and _dirs_unchanged(hit[1]):
        return hit[2]
    extra = archive_names(archive) + (bundle_names(bundle) if bundle else [])
    apk = str(archive) if archive and platform != "ios" and Path(archive).is_file() else None
    scope, dirs = _build(rootp, platform, package, manifests, extra, apk, has_bundle=platform == "ios" and bool(extra))
    with _LOCK:
        if len(_CACHE) >= _CACHE_MAX:
            del _CACHE[min(_CACHE, key=lambda k: _CACHE[k][0])]
        _CACHE[key] = (now + LIST_TTL, dirs, scope)
    return scope


def bundle_names(app_dir: str | Path | None) -> list[str]:
    """.app 번들 디렉터리의 상대 경로 목록."""
    if not app_dir or not Path(app_dir).is_dir():
        return []
    root = str(app_dir)
    return [os.path.relpath(os.path.join(d, f), root).replace(os.sep, "/") for d, _, fs in os.walk(root) for f in fs]


def target_frameworks(target: Any) -> dict[str, list[str]]:
    """점검 대상(소스 트리, APK·IPA, .app 번들, 디코딩된 매니페스트 옆 lib/)에서 보이는 크로스 플랫폼 프레임워크."""
    root = getattr(target, "source_dir", None)
    if root and Path(root).is_dir():
        found = dict(assess(target, root).frameworks)
    else:
        ios = getattr(target, "platform", "") == "ios"
        found = detect_frameworks(archive_names(getattr(target, "ipa" if ios else "apk", None))
                                  + (bundle_names(getattr(target, "app_dir", None)) if ios else []))
    manifest = getattr(target, "manifest", None)
    if manifest and not found:
        found = detect_frameworks(p.as_posix() for p in Path(manifest).parent.glob("lib/*/*.so"))
    return found


def dart_network_note(target: Any) -> str | None:
    """Flutter 앱이면 플랫폼 네트워크 정책(usesCleartextTraffic·NSC·ATS)의 적용 한계를 적은 증적 줄, 아니면 None.

    Dart 의 HttpClient 는 플랫폼 HTTP 스택을 거치지 않아 이 설정들이 앱 통신을 막는다는 근거가 되지 않는다.
    """
    marks = target_frameworks(target).get("Flutter")
    return f"프레임워크 표식: Flutter ({shorten(marks, 2)}) → Dart 통신에는 플랫폼 네트워크 정책 미적용" if marks else None


def absence_gap(scope: CodeScope, exts: Iterable[str], examined: Iterable[str], *, framework_neutral: bool = False,
                exclude_dirs: Iterable[str] = (), prefixes: tuple[str, ...] = (), script_patterns: bool = False,
                smali_patterns: bool = False) -> tuple[str, str, list[str]] | None:
    """'발견되지 않음' 을 근거로 쓸 수 없는 이유. 반환: (관찰 사실, 조치, 증적 줄) 또는 근거가 충분하면 None.

    확인 순서: 읽은 파일 0개, 크기 상한으로 제외한 파일, 앱 코드 미확보, 코드 파일 제외, 트리에 없는 컴포넌트·Gradle 모듈과 디컴파일하지
    않은 코드 묶음, smali 로만 있는 앱 클래스, 디컴파일에 실패한 앱 클래스, 프레임워크 로직 미점검.
    script_patterns·smali_patterns 는 행의 패턴이 JS·TS·Dart, smali 문법도 다루는지이다.
    """
    exts = tuple(exts)
    seen = set(examined)
    ev: list[str] = []
    found: list[tuple[str, str]] = []
    if not seen:                                                 # 빌드 설정(.gradle, CMakeLists.txt 등)은 디컴파일 결과에 없는 것이 정상이다
        found.append(("점검 조건에 맞는 파일 0개", "source_dir·확장자·제외 조건 확인 후 재점검" if needs_code(exts) else
                      "소스 프로젝트에만 있는 파일이면 빌드 산출물 점검 결과로 판정, 그 외에는 source_dir·제외 조건 확인 후 재점검"))
    big = scope.oversize_for(exts, exclude_dirs, prefixes)
    if big:
        found.append((f"크기 상한 초과로 읽지 않은 파일 {len(big)}개", "해당 파일을 분할·정리하여 재점검 또는 수동 확인"))
        ev += [f"크기 상한 초과 제외: {rel} ({human_size(size)})" for rel, size in big[:5]]
        if len(big) > 5:
            ev.append(f"크기 상한 초과 제외 {len(big)}개 중 5개 표시")
    if needs_code(exts):
        if not scope.visible:
            found.append((f"앱 코드 미확보 ({scope.reasons[0]})", scope.action))
            ev += [f"앱 코드 미확보: {r}" for r in scope.reasons]
        elif seen and not any(r.endswith(CODE_EXTS) for r in seen):
            found.append((f"코드 파일 {scope.code_files:,}개가 점검 확장자·제외 조건 밖", "exts·exclude_dirs 확인 후 재점검"))
        elif not framework_neutral:
            if scope.missing_components:
                found.append((f"매니페스트 컴포넌트 {len(scope.missing_components)}개의 클래스 파일 없음",
                              "빠진 DEX·기능 모듈까지 디컴파일하여 source_dir 에 포함 후 재점검"))
                ev.append(f"클래스 파일이 없는 컴포넌트: {shorten(scope.missing_components, 10)}")
            if scope.outside_modules:
                found.append((f"source_dir 밖의 Gradle 모듈 {len(scope.outside_modules)}개", "프로젝트 최상위 디렉터리를 source_dir 로 지정하여 재점검"))
                ev.append(f"source_dir 밖의 Gradle 모듈: {shorten(scope.outside_modules, 10)}")
            if scope.binaries:
                found.append((f"디컴파일하지 않은 코드 묶음 {len(scope.binaries)}개", "해당 DEX·APK·JAR·AAR 를 디컴파일하여 재점검"))
                ev.append(f"디컴파일하지 않은 코드 묶음: {shorten(scope.binaries, 10)}")
            if scope.smali_only and not (smali_patterns and ".smali" in exts):
                found.append((f"앱 클래스 {len(scope.smali_only):,}개가 smali 로만 존재해 자바·코틀린 표기의 패턴 적용 불가",
                              "jadx 디컴파일 결과를 source_dir 로 지정하여 재점검"))
                ev.append(f"smali 로만 존재: {shorten(scope.smali_only, 5)}")
            if scope.failed_app:
                found.append((f"디컴파일 실패 앱 클래스 {len(scope.failed_app)}개 미점검", "해당 클래스의 smali 확인 또는 재디컴파일 후 재점검"))
                ev.append(f"디컴파일 실패 앱 클래스: {shorten(scope.failed_app, 10)}")
    if not framework_neutral and (needs_code(exts) or any(e in SCRIPT_EXTS for e in exts)):
        gaps = scope.framework_gaps(exts, seen, script_patterns)
        if gaps:
            read = all(g.endswith((f"{SCRIPT_SYNTAX_GAP})", f"{DART_SYNTAX_GAP})")) for g in gaps)
            found.append((f"앱 로직이 {', '.join(g.split(' (')[0] for g in gaps)} 코드에 있어 점검 범위 밖",
                          "JS·TS·Dart 코드에서 해당 동작 수동 확인" if read else "프레임워크 전용 도구로 복원하여 수동 확인"))
            ev += [f"미점검 프레임워크 로직: {g}" for g in gaps]
    if not found:
        return None
    ev += [f"패커 이름 관측(참고): {p}" for p in scope.packers]
    return ", ".join(f for f, _ in found), found[0][1], ev


def support_limits(scope: CodeScope, exts: Iterable[str]) -> list[str]:
    """미발견이 사실이어도 단독 근거로는 부족한 이유 (증적 줄). 비어 있으면 앱 전체를 확인한 것으로 본다."""
    out = [f"점검 범위 미확정: {r} → 앱 전체 코드인지 대조 불가, 단독 근거로 부족" for r in scope.partial]
    if needs_code(exts) and scope.failed_unknown:
        out.append(f"소유 미상 클래스 {len(scope.failed_unknown)}개 디컴파일 실패 ({shorten(scope.failed_unknown)}) → 앱 코드 여부와 smali 확인")
    return out
