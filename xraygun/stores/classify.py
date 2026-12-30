"""앱이 자료를 남기는 저장소의 목록과, 파일 경로가 어느 저장소의 것인지의 규칙.

경로는 앱 데이터 디렉터리 기준이다 (shared_prefs/auth.xml). 디렉터리 밖의 파일은 앞에 자리를 적는다: external/data/files/a.csv,
public/a.pdf, user_de/shared_prefs/a.xml, group/group.com.example/Library/a.plist, plugin/com.example.widget/Library/a.plist,
mobile/Library/Mobile Documents/iCloud/a.txt, CrashReporter/App-2026-12-29.ips.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from ..checks import android_storage as storage
from .parse import BINARY, LOCKED, UNREAD, Parsed, locked_db

INCLUDED, EXCLUDED, UNRELATED = "백업에 포함", "백업에서 제외", "백업과 무관"


@dataclass(frozen=True)
class StoreInfo:
    """저장소 하나. path 의 {pkg} 는 패키지 이름이나 번들 ID 로 바꾼다."""
    id: str
    name: str
    path: str
    group: str                  # app(앱 전용) | external(외부, 공유) | system(시스템)
    kind: str                   # kv | db | file | key | log | sdk | web | lock | card
    items: tuple[str, ...]      # 이 저장소를 다루는 점검 항목
    backup: str                 # 플랫폼이 정한 백업 여부. 앱의 규칙에 따라 다르면 빈 문자열 (backup_of 로 정한다)
    note: str = ""


_DATA = "/data/data/{pkg}/"
STORES: dict[str, list[StoreInfo]] = {
    "android": [
        StoreInfo("prefs", "SharedPreferences", _DATA + "shared_prefs/", "app", "kv", ("STORAGE-01",), "", "설정값을 XML 파일에 저장, 암호화하지 않음"),
        StoreInfo("ds", "DataStore", _DATA + "files/datastore/", "app", "kv", ("STORAGE-01",), "", "설정값을 protobuf 파일에 저장, 암호화하지 않음"),
        StoreInfo("db", "SQLite, Room", _DATA + "databases/", "app", "db", ("STORAGE-01",), "", "지운 행도 파일에 남을 수 있음"),
        StoreInfo("edb", "암호화 DB", _DATA + "databases/", "app", "lock", ("STORAGE-04",), "", "키가 있어야 열리므로 키를 둔 자리를 확인"),
        StoreInfo("files", "내부 파일", _DATA + "files/", "app", "file", ("STORAGE-01",), "", "앱이 형식을 정해 저장한 파일"),
        StoreInfo("cache", "캐시", _DATA + "cache/", "app", "file", ("STORAGE-01",), EXCLUDED, "응답 본문이나 임시 파일이 남는 자리"),
        StoreInfo("code", "코드 캐시", _DATA + "code_cache/", "app", "file", (), EXCLUDED, "앱을 업데이트하면 시스템이 비우는 자리"),
        StoreInfo("web", "WebView", _DATA + "app_webview/Default/", "app", "web", ("PLATFORM-09",), "", "쿠키, 웹 저장소, 웹 캐시"),
        StoreInfo("nb", "백업 제외 파일", _DATA + "no_backup/", "app", "file", (), EXCLUDED, "기기마다 다른 값을 두는 자리"),
        StoreInfo("ext", "외부 저장소", "/sdcard/Android/data/{pkg}/files/", "external", "card", ("STORAGE-03",), "", "Android 10 이하에서는 저장소 권한이 있는 다른 앱도 읽음"),
        StoreInfo("pub", "공용 폴더", "/sdcard/Download/", "external", "card", ("STORAGE-03",), UNRELATED, "앱을 지워도 남고 다른 앱도 읽을 수 있음"),
        StoreInfo("key", "Keystore", "Android Keystore", "system", "key", ("STORAGE-04",), EXCLUDED, "키 원문은 꺼낼 수 없고 속성만 확인"),
        StoreInfo("log", "로그", "logcat", "system", "log", ("STORAGE-07",), UNRELATED, "앱과 라이브러리가 남긴 로그"),
        StoreInfo("sdk", "외부 SDK", "Firebase, Crashlytics", "system", "sdk", ("PRIVACY-09",), "", "앱에 넣은 SDK 가 스스로 저장한 파일"),
    ],
    "ios": [
        StoreInfo("ud", "UserDefaults", "Library/Preferences/", "app", "kv", ("STORAGE-01",), INCLUDED, "설정값을 plist 파일에 저장, 암호화하지 않음"),
        StoreInfo("kc", "Keychain", "기기 키체인", "app", "key", ("STORAGE-05",), "접근성 설정에 따름", "앱을 지워도 항목이 남음"),
        StoreInfo("cd", "SQLite, Core Data", "Library/Application Support/", "app", "db", ("STORAGE-01",), "", "지운 행도 파일에 남을 수 있음"),
        StoreInfo("doc", "Documents", "Documents/", "app", "file", ("STORAGE-09",), "", "파일 공유를 켠 앱은 PC에서도 읽음"),
        StoreInfo("as", "Application Support", "Library/Application Support/", "app", "file", ("STORAGE-01",), "", "앱이 형식을 정해 저장한 파일"),
        StoreInfo("cc", "Caches", "Library/Caches/", "app", "file", ("STORAGE-01",), EXCLUDED, "응답 본문이나 화면 사본이 남는 자리"),
        StoreInfo("tmp", "tmp", "tmp/", "app", "file", (), EXCLUDED, "시스템이 비울 때까지 남는 임시 파일"),
        StoreInfo("wk", "WebKit, Cookies", "Library/WebKit/, Cookies/, HTTPStorages/", "app", "web", ("PLATFORM-09",), "", "쿠키, 웹 저장소, 웹 캐시"),
        StoreInfo("ag", "App Group", "group.{pkg}", "external", "file", ("STORAGE-01",), "", "같은 개발사의 앱과 확장이 함께 읽는 자리"),
        StoreInfo("ic", "iCloud, 백업", "iCloud 컨테이너", "external", "card", (), "iCloud로 전송", "서버의 사본은 기기에서 확인할 수 없음"),
        StoreInfo("sl", "로그", "시스템 로그", "system", "log", ("STORAGE-07",), UNRELATED, "앱과 라이브러리가 남긴 로그"),
        StoreInfo("sk", "외부 SDK", "Firebase, Crashlytics", "system", "sdk", ("PRIVACY-09",), "", "앱에 넣은 SDK 가 스스로 저장한 파일"),
    ],
}

# 저장소 화면에 보이지 않는 파일: 실행 코드와 시스템이 만든 앱 관리 파일
_CODE_NAME = re.compile(r"(?i)^(?:lib|oat)/|\.(?:so|dex|odex|vdex|oat|art|dylib|prof|dm)$|\.framework/|\.appex?/|(?:^|/)\.com\.apple\.mobile_container_manager")
_CODE_HEADS = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe")           # Mach-O 와 여러 CPU 용 묶음
_WEBVIEW = re.compile(r"^(?:app_(?:[\w.\-]*_)?webview[^/]*/|cache/(?:WebView|org\.chromium\.android_webview)/|shared_prefs/(?:WebView\w*Prefs|AwOriginVisitLoggerPrefs)\.xml$|databases/webview\w*\.db)", re.I)
_ANDROID_ROOTS = {"shared_prefs": "prefs", "databases": "db", "cache": "cache", "code_cache": "code", "no_backup": "nb"}
_PLUGIN = re.compile(r"^plugin/[^/]+/")
_IOS_WEB = re.compile(r"^Library/(?:WebKit|Cookies|HTTPStorages|Caches/WebKit)/")
_IOS_SDK = re.compile(r"^Library/(?:Preferences|Application Support|Caches|Private Documents)/(?:\.?Google/|google-sdks|(?:com\.)?(?:google|firebase|crashlytics|facebook|"
                      r"appsflyer|adjust|amplitude|mixpanel|onesignal|braze|appboy|bugsnag|datadoghq|segment|airbridge|kakao)[.\-/]|io\.(?:sentry|branch)[./]|"
                      r"FIR\w*|\.?FirebaseInstallations|Amplitude|Mixpanel|OneSignal|AppsFlyer|Sentry|Bugsnag|Airbridge)", re.I)


def relative(platform: str, path: str) -> str:
    """덤프와 화면의 경로를 앱 데이터 디렉터리 기준으로 (data/shared_prefs/a.xml, /data/data/<패키지>/shared_prefs/a.xml)."""
    path = path.removeprefix("./")
    if platform == "ios":
        return path.removeprefix("container/")
    path = re.sub(r"^/data/(?:data|user/\d+)/[^/]+/", "", path)
    path = re.sub(r"^/data/user_de/\d+/[^/]+/", "user_de/", path)
    path = re.sub(r"^/(?:sdcard|storage/emulated/\d+)/Android/(data|media|obb)/[^/]+/", r"external/\1/", path)
    head, _, rest = path.partition("/")
    return rest if head == "data" and rest.partition("/")[0] in {*_ANDROID_ROOTS, "files"} else path


def store_of(platform: str, path: str, head: bytes = b"") -> str:
    """파일이 속한 저장소의 id. 실행 코드처럼 앱의 자료가 아니면 빈 문자열. head: 파일의 앞부분 (4 KB 이상이면 암호화한 DB 도 가린다)."""
    path = relative(platform, path)
    owner = next((path[:-len(s)] for s in (*storage.SIDE_SUFFIXES, ".crc") if path.endswith(s)), path)
    if _is_code(owner, head):
        return ""
    if owner != path:                                   # 짝 파일의 머리말은 본 파일의 형식을 말해 주지 않는다
        head = b""
    return _ios_store(owner, head) if platform == "ios" else _android_store(owner, head)


def _is_code(path: str, head: bytes) -> bool:
    known = storage.known_binary(head[:64], max(len(head), storage.PROBE_BYTES)) if head else None
    return (bool(_CODE_NAME.search(path)) or head.startswith(_CODE_HEADS) or known is not None and known[0] == "code"
            or any(rx.search(path) for rx, _ in storage._FRAMEWORK))


def _android_store(path: str, head: bytes) -> str:
    root, _, rest = path.removeprefix("user_de/").partition("/")
    if root in ("external", "public"):
        return "ext" if root == "external" else "pub"
    path = path.removeprefix("user_de/")
    if _WEBVIEW.search(path):
        return "web"
    if storage._SDK_FILES.search(path) or storage.sdk_database(path):
        return "sdk"
    if path.startswith("files/datastore/") or path.endswith(".preferences_pb"):
        return "ds"
    if _ANDROID_ROOTS.get(root, "db") == "db":          # databases, files 와 앱이 만든 디렉터리
        if locked_db(path, head):
            return "edb"
        if head.startswith(storage.SQLITE_MAGIC) or root != "databases" and path.lower().endswith(storage.DB_SUFFIXES):
            return "db"
    return _ANDROID_ROOTS.get(root, "files") if rest else "files"


def _ios_store(path: str, head: bytes) -> str:
    if path == "keychain.json":
        return "kc"
    path = _PLUGIN.sub("", path)                        # 앱 확장의 폴더는 앱과 같은 구조
    if path.startswith("group/"):
        return "ag"
    if path.startswith("CrashReporter/"):
        return "sl"
    if _IOS_WEB.match(path):
        return "wk"
    if _IOS_SDK.match(path):
        return "sk"
    if path.startswith("Library/Preferences/"):
        return "ud"
    if path.startswith(("Library/SyncedPreferences/", "Library/Mobile Documents/", "mobile/Library/")):
        return "ic"
    if path.startswith(("Library/Caches/", "Library/SplashBoard/", "SystemData/")):
        return "cc"
    if path.startswith("tmp/"):
        return "tmp"
    if head.startswith(storage.SQLITE_MAGIC) or path.lower().endswith((*storage.DB_SUFFIXES, ".realm")) or locked_db(path, head):
        return "cd"
    return "doc" if path.startswith("Documents/") else "as"


_MANUAL = {
    ("android", LOCKED): {"esp": "and-esp", "encfile": "and-esp", "sealed": "and-esp", "sqlcipher": "and-sqlcipher", "realm": "and-realm-mmkv-enc",
                          "mmkv": "and-realm-mmkv-enc"},
    ("android", UNREAD): {"realm": "and-realm-objectbox", "objectbox": "and-realm-objectbox", "http": "and-http-cache"},
    ("android", BINARY): {"media": "and-media", "pdf": "and-doc-meta"},
    ("ios", LOCKED): {"sqlcipher": "ios-sqlcipher", "realm": "ios-sqlcipher"},
    ("ios", BINARY): {"media": "ios-media"},
}


def manual_for(platform: str, store_id: str, parsed: Parsed) -> str | None:
    """열지 못한 파일을 직접 여는 방법의 id (knowledge/manual_stores.yaml). 도구가 다 읽었거나 맞는 설명이 없으면 None."""
    if parsed.kind == "keychain" and any(row[2].v == "" and row[4].v.endswith("비밀번호") for table in parsed.tables for row in table.rows):
        return "ios-keychain-auth"
    if store_id in ("cache", "web") and parsed.kind == "sealed":       # 캐시의 압축 자료는 EncryptedFile 이 아니다
        return "and-http-cache"
    return _MANUAL.get((platform, parsed.state), {}).get(parsed.kind)


# =============================================================================
# 백업
# =============================================================================

_RULE = re.compile(r"\[(?P<section>[^\]]+)\] domain=(?P<domain>\S+) path=(?P<path>.*?)(?: requireFlags=(?P<flags>\S+))?$")
_DOMAINS = {"shared_prefs": "sharedpref", "databases": "database", "files": "file"}
_NEVER = ("cache", "code_cache", "no_backup")


def backup_of(platform: str, store_id: str, path: str = "", manifest_info: Mapping[str, Any] | None = None) -> str:
    """백업에 들어가는지의 글. 알 수 없으면 빈 문자열.

    path: 파일의 경로. 비우면 저장소 전체. manifest_info: manifest.allow_backup 점검 결과의 data (channels, includes, excludes).
    """
    info = next((s for s in STORES.get(platform, []) if s.id == store_id), None)
    if info is None:
        return ""
    place = relative(platform, path)
    if info.backup:
        return info.backup
    if platform == "ios":                               # 그 밖의 파일은 백업에서 빼는 속성을 앱이 정할 수 있고, 그 값은 덤프에 없다
        return EXCLUDED if place.startswith(("Library/Caches/", "tmp/")) else INCLUDED if place.startswith("Library/Preferences/") else ""
    place = place or relative(platform, info.path.replace("{pkg}", "app"))
    inside = place.removeprefix("user_de/")
    if inside.startswith(tuple(f"{root}/" for root in _NEVER)) or place.startswith("external/") and not place.startswith("external/data/files/"):
        return EXCLUDED
    if "/" not in place or not manifest_info:
        return ""
    channels = manifest_info.get("channels") or {}
    cloud, transfer = (_sent(channels.get(name), name, place, manifest_info) for name in ("cloud-backup", "device-transfer"))
    if cloud == transfer:
        if cloud == "none" and channels.get("adb") == "all":
            return "adb 백업에만 포함"
        return {"all": INCLUDED, "none": EXCLUDED, "partial": "일부만 백업에 포함"}.get(cloud, "")
    words = {"all": "포함", "none": "제외", "partial": "일부 포함"}
    return ", ".join(f"{name}: {words[state]}" for name, state in (("클라우드 백업", cloud), ("기기 간 전송", transfer)) if state)


def _sent(policy: str | None, channel: str, path: str, info: Mapping[str, Any]) -> str:
    """전송 경로 하나에 이 파일이 들어가는지: all | none | partial, 알 수 없으면 빈 문자열."""
    if policy != "partial":
        return policy or ""
    domain, name = _domain(path)
    rules = {kind: [m for m in map(_RULE.match, info.get(kind) or []) if m] for kind in ("includes", "excludes")}
    sections = {m["section"] for found in rules.values() for m in found}
    section = channel if channel in sections else "full-backup-content"
    state = {}
    for kind, found in rules.items():
        reach = [_reach(m, name) for m in found if m["section"] == section and m["domain"] == domain]
        state[kind] = "" if "?" in reach else "all" if "all" in reach else "partial" if "partial" in reach else "none"
    if section not in sections or "" in state.values():
        return ""
    taken = state["includes"] if any(m["section"] == section for m in rules["includes"]) else "all"
    if taken == "none" or state["excludes"] == "all":
        return "none"
    return "partial" if "partial" in (taken, state["excludes"]) else "all"


def _domain(path: str) -> tuple[str, str]:
    """백업 규칙의 (도메인, 그 안의 경로)."""
    if path.startswith("external/data/files/"):
        return "external", path.removeprefix("external/data/files/")
    prefix = "device_" if path.startswith("user_de/") else ""
    path = path.removeprefix("user_de/")
    root, _, rest = path.partition("/")
    return (prefix + _DOMAINS[root], rest) if root in _DOMAINS else (prefix + "root", path)


def _reach(rule: re.Match[str], name: str) -> str:
    """규칙 하나가 파일이나 폴더에 미치는 범위: all, partial(폴더 안의 일부), none, ?(암호화 여부 같은 조건에 따라 다름)."""
    target = rule["path"].strip().strip("/")
    whole = target in ("", ".") or name.strip("/") == target or name.startswith(f"{target}/")
    if not whole:
        return "partial" if not name or name.endswith("/") and target.startswith(name) else "none"
    return "?" if rule["flags"] else "all"
