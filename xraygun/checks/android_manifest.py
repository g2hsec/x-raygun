"""AndroidManifest.xml 정적 점검 (디코딩된 XML 또는 APK)."""
from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .base import CheckContext, failed, passed, register, review, skipped, errored

ANDROID_NS = "http://schemas.android.com/apk/res/android"
A = "{%s}" % ANDROID_NS

# Android 14(API 34) 기준 protectionLevel=dangerous 런타임 권한 (권한 그룹 순: 연락처·캘린더·SMS·저장소·미디어·위치·통화 기록·
# 전화·마이크·신체 활동·카메라·센서·근거리 기기·알림)
RUNTIME_DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS", "android.permission.GET_ACCOUNTS",
    "android.permission.READ_CALENDAR", "android.permission.WRITE_CALENDAR",
    "android.permission.SEND_SMS", "android.permission.RECEIVE_SMS", "android.permission.READ_SMS",
    "android.permission.RECEIVE_WAP_PUSH", "android.permission.RECEIVE_MMS", "android.permission.READ_CELL_BROADCASTS",
    "android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.ACCESS_MEDIA_LOCATION",
    "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO", "android.permission.READ_MEDIA_AUDIO",
    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_CALL_LOG", "android.permission.WRITE_CALL_LOG", "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.READ_PHONE_STATE", "android.permission.READ_PHONE_NUMBERS", "android.permission.CALL_PHONE",
    "android.permission.ADD_VOICEMAIL", "android.permission.USE_SIP", "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.ACCEPT_HANDOVER",
    "android.permission.RECORD_AUDIO",
    "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.CAMERA",
    "android.permission.BODY_SENSORS", "android.permission.BODY_SENSORS_BACKGROUND",
    "android.permission.BLUETOOTH_SCAN", "android.permission.BLUETOOTH_ADVERTISE", "android.permission.BLUETOOTH_CONNECT",
    "android.permission.UWB_RANGING", "android.permission.NEARBY_WIFI_DEVICES",
    "android.permission.POST_NOTIFICATIONS",
}
# 런타임 대화상자가 아닌 설정 화면·appop 으로 부여되는 특수 권한 (과다 권한 판단에 함께 포함)
SPECIAL_PERMISSIONS = {
    "android.permission.MANAGE_EXTERNAL_STORAGE", "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.PACKAGE_USAGE_STATS",
    "android.permission.WRITE_SETTINGS", "android.permission.SCHEDULE_EXACT_ALARM",
    "android.permission.MANAGE_MEDIA", "android.permission.BIND_DEVICE_ADMIN",
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE", "android.permission.BIND_VPN_SERVICE",
}
DANGEROUS_PERMISSIONS = RUNTIME_DANGEROUS_PERMISSIONS | SPECIAL_PERMISSIONS


def normalize_permission(name: str) -> str:
    """체크리스트 params(extra_dangerous)의 권한 이름 정규화: 점이 없으면 android.permission. 접두를 붙인다."""
    text = str(name).strip()
    return text if "." in text else f"android.permission.{text}"


def extra_dangerous_permissions(params: dict) -> set[str]:
    raw = params.get("extra_dangerous") or []
    if isinstance(raw, str):
        raw = [raw]
    return {normalize_permission(n) for n in raw if str(n).strip()}


@dataclass
class Component:
    kind: str
    name: str
    exported: bool
    explicit: bool
    has_intent_filter: bool
    permission: str | None
    is_launcher: bool
    schemes: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    autoverify: bool = False
    authorities: str | None = None                        # provider android:authorities
    grant_uri_permissions: bool = False                   # provider android:grantUriPermissions
    grant_uri_patterns: list[dict[str, str]] = field(default_factory=list)  # <grant-uri-permission> 속성
    read_permission: str | None = None
    write_permission: str | None = None
    meta_data: dict[str, str] = field(default_factory=dict)  # <meta-data name → resource|value>


@dataclass
class ManifestInfo:
    package: str = ""
    debuggable: bool | None = None
    allow_backup: bool | None = None
    cleartext: bool | None = None
    network_security_config: bool = False
    target_sdk: int | None = None
    min_sdk: int | None = None
    permissions: list[str] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)
    source: str = ""
    network_security_config_ref: str | None = None       # "@xml/network_security_config"
    data_extraction_rules: str | None = None             # android:dataExtractionRules (API 31+)
    full_backup_content: str | None = None               # android:fullBackupContent
    app_permission: str | None = None                    # <application android:permission>
    declared_permissions: dict[str, str] = field(default_factory=dict)  # <permission name → protectionLevel>
    sdk_source: str | None = None                        # min/targetSdk 를 보조 파일(apktool.yml, build.gradle)에서 읽은 경우 그 경로
    extra_sources: list[str] = field(default_factory=list)  # 병합한 feature split 매니페스트 경로 (target.extra.manifests)

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package, "debuggable": self.debuggable, "allow_backup": self.allow_backup,
            "cleartext": self.cleartext, "network_security_config": self.network_security_config,
            "target_sdk": self.target_sdk, "min_sdk": self.min_sdk, "permissions": self.permissions,
            "components": [c.__dict__ for c in self.components], "source": self.source,
            "network_security_config_ref": self.network_security_config_ref,
            "data_extraction_rules": self.data_extraction_rules, "full_backup_content": self.full_backup_content,
            "app_permission": self.app_permission, "declared_permissions": self.declared_permissions,
            "sdk_source": self.sdk_source, "extra_sources": self.extra_sources,
        }

    @property
    def target_sdk_text(self) -> str:
        return str(self.target_sdk) if self.target_sdk is not None else "?"


def _bool(v: str | None) -> bool | None:
    if v is None:
        return None
    return str(v).strip().lower() in ("true", "1")


def _int(v: str | None) -> int | None:
    if v is None:
        return None
    try:
        return int(str(v).strip())
    except ValueError:
        return None


def parse_manifest_xml(root: ET.Element, source: str = "", sdk_hint: dict[str, int] | None = None) -> ManifestInfo:
    """매니페스트 트리 → ManifestInfo. sdk_hint 는 <uses-sdk> 가 없을 때(apktool 디코딩 결과) 쓰는 {min_sdk, target_sdk}."""
    info = ManifestInfo(package=root.get("package", ""), source=source)
    uses_sdk = root.find("uses-sdk")
    if uses_sdk is not None:
        info.target_sdk = _int(uses_sdk.get(A + "targetSdkVersion"))
        info.min_sdk = _int(uses_sdk.get(A + "minSdkVersion"))
    # apktool 은 <uses-sdk> 를 제거하고 apktool.yml(sdkInfo) 에 두므로 루트 속성·보조 파일 값으로 보완
    if info.target_sdk is None:
        info.target_sdk = _int(root.get("targetSdkVersion")) or _int(root.get(A + "targetSdkVersion"))
    if sdk_hint:
        if info.target_sdk is None and sdk_hint.get("target_sdk") is not None:
            info.target_sdk = int(sdk_hint["target_sdk"])
        if info.min_sdk is None and sdk_hint.get("min_sdk") is not None:
            info.min_sdk = int(sdk_hint["min_sdk"])
    for p in root.findall("uses-permission") + root.findall("uses-permission-sdk-23"):
        name = p.get(A + "name")
        if name:
            info.permissions.append(name)
    for p in root.findall("permission"):
        name = p.get(A + "name")
        if name:
            info.declared_permissions[name] = p.get(A + "protectionLevel") or "normal"
    app = root.find("application")
    if app is None:
        return info
    info.debuggable = _bool(app.get(A + "debuggable"))
    info.allow_backup = _bool(app.get(A + "allowBackup"))
    info.cleartext = _bool(app.get(A + "usesCleartextTraffic"))
    info.network_security_config = app.get(A + "networkSecurityConfig") is not None
    info.network_security_config_ref = app.get(A + "networkSecurityConfig")
    info.data_extraction_rules = app.get(A + "dataExtractionRules")
    info.full_backup_content = app.get(A + "fullBackupContent")
    info.app_permission = app.get(A + "permission")
    for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
        for el in app.findall(kind):
            name = el.get(A + "name", "")
            filters = el.findall("intent-filter")
            exported_attr = _bool(el.get(A + "exported"))
            is_launcher = any(
                any(c.get(A + "name") == "android.intent.category.LAUNCHER" for c in f.findall("category"))
                for f in filters
            )
            schemes: list[str] = []
            hosts: list[str] = []
            autoverify = False
            for f in filters:
                if _bool(f.get(A + "autoVerify")):
                    autoverify = True
                for d in f.findall("data"):
                    s = d.get(A + "scheme")
                    h = d.get(A + "host")
                    if s and s not in schemes:
                        schemes.append(s)
                    if h and h not in hosts:
                        hosts.append(h)
            grants: list[dict[str, str]] = []
            for g in el.findall("grant-uri-permission"):
                attrs = {k: g.get(A + k) for k in ("path", "pathPrefix", "pathPattern", "pathAdvancedPattern", "pathSuffix")}
                grants.append({k: v for k, v in attrs.items() if v is not None})
            meta: dict[str, str] = {}
            for md in el.findall("meta-data"):
                mname = md.get(A + "name")
                if mname:
                    meta[mname] = md.get(A + "resource") or md.get(A + "value") or ""
            if exported_attr is None:
                # exported 미지정: intent-filter 가 있으면 기본 exported (targetSdk < 31 에서 허용).
                # provider 는 targetSdk < 17 일 때만 기본 exported (PackageParser 규칙); targetSdk 미확인이면 exported 로 보지 않음
                exported = bool(filters) or (kind == "provider" and info.target_sdk is not None and info.target_sdk < 17)
            else:
                exported = exported_attr
            info.components.append(Component(
                kind=kind, name=name, exported=exported, explicit=exported_attr is not None,
                has_intent_filter=bool(filters), permission=el.get(A + "permission"),
                is_launcher=is_launcher, schemes=schemes, hosts=hosts, autoverify=autoverify,
                authorities=el.get(A + "authorities"),
                grant_uri_permissions=bool(_bool(el.get(A + "grantUriPermissions"))),
                grant_uri_patterns=grants, read_permission=el.get(A + "readPermission"),
                write_permission=el.get(A + "writePermission"), meta_data=meta,
            ))
    return info


_APKTOOL_SDK = {"min_sdk": re.compile(r"(?m)^\s*minSdkVersion:\s*['\"]?(\d+)"),
                "target_sdk": re.compile(r"(?m)^\s*targetSdkVersion:\s*['\"]?(\d+)")}
_GRADLE_SDK = {"min_sdk": re.compile(r"\bminSdk(?:Version)?\s*(?:=|\(|\s)\s*(\d+)"),
               "target_sdk": re.compile(r"\btargetSdk(?:Version)?\s*(?:=|\(|\s)\s*(\d+)")}


def sdk_hints(manifest_path: str | Path | None, source_dir: str | Path | None = None) -> tuple[dict[str, int], str | None]:
    """apktool.yml(sdkInfo) 또는 build.gradle(.kts) 에서 min/targetSdk 보조 정보 읽기. 반환: ({min_sdk, target_sdk}, 출처 경로).

    apktool.yml 은 `!!brut.androlib.meta.MetaInfo` 태그 때문에 yaml.safe_load 가 실패하므로 정규식으로 읽는다.
    """
    cands: list[tuple[Path, dict[str, re.Pattern[str]]]] = []
    if manifest_path:
        cands.append((Path(manifest_path).parent / "apktool.yml", _APKTOOL_SDK))
    if source_dir:
        sd = Path(source_dir)
        cands += [(sd / "apktool.yml", _APKTOOL_SDK), (sd.parent / "apktool.yml", _APKTOOL_SDK)]
        for name in ("build.gradle", "build.gradle.kts"):
            cands += [(sd / name, _GRADLE_SDK), (sd / "app" / name, _GRADLE_SDK)]
            try:
                cands += [(p, _GRADLE_SDK) for p in sorted(sd.glob(f"*/{name}"))[:10]]
            except OSError:
                pass
    for path, patterns in cands:
        try:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")[:200_000]
        except OSError:
            continue
        found = {k: int(m.group(1)) for k, rx in patterns.items() if (m := rx.search(text))}
        if found:
            return found, str(path)
    return {}, None


def load_manifest_from_xml(path: str | Path, source_dir: str | Path | None = None) -> ManifestInfo:
    root = ET.parse(str(path)).getroot()
    uses_sdk = root.find("uses-sdk")
    hints: dict[str, int] = {}
    hint_src: str | None = None
    if uses_sdk is None or uses_sdk.get(A + "targetSdkVersion") is None or uses_sdk.get(A + "minSdkVersion") is None:
        hints, hint_src = sdk_hints(path, source_dir)
    before = (None, None)
    if uses_sdk is not None:
        before = (_int(uses_sdk.get(A + "targetSdkVersion")), _int(uses_sdk.get(A + "minSdkVersion")))
    info = parse_manifest_xml(root, source=str(path), sdk_hint=hints)
    if hint_src and (info.target_sdk, info.min_sdk) != before:
        info.sdk_source = hint_src
    return info


def load_manifest_from_apk(path: str | Path) -> ManifestInfo:
    try:
        from androguard.core.apk import APK  # type: ignore
    except ImportError as e:  # pragma: no cover - 선택 의존성
        raise RuntimeError("APK 분석에 androguard 필요 (pip install 'xraygun[apk]')") from e
    apk = APK(str(path))
    xml = apk.get_android_manifest_xml()
    from lxml import etree  # androguard 의존성
    root = ET.fromstring(etree.tostring(xml))
    info = parse_manifest_xml(root, source=str(path))
    if info.target_sdk is None:
        try:
            info.target_sdk = _int(apk.get_target_sdk_version())
        except Exception:
            pass
    if info.min_sdk is None:
        try:
            info.min_sdk = _int(apk.get_min_sdk_version())
        except Exception:
            pass
    if not info.package:
        info.package = apk.get_package() or ""
    return info


def _resolve_project_relative(path: str, anchors: list[str | None]) -> str:
    """프로젝트 파일 기준 상대 경로를 절대 경로로. 설정 로더가 target.manifest/source_dir/apk 는 절대 경로로 바꾸므로, 그 상위
    디렉터리들 중 상대 경로가 실제로 존재하는 곳(프로젝트 디렉터리)을 찾는다. 못 찾으면 원문 그대로 (호출자가 경로 없음 오류)."""
    candidate = Path(path).expanduser()
    if candidate.is_absolute() or candidate.is_file():
        return str(candidate)
    for anchor in anchors:
        if not anchor:
            continue
        for parent in Path(anchor).resolve().parents:
            if (parent / candidate).is_file():
                return str(parent / candidate)
    return path


def extra_manifest_paths(target: Any) -> list[str]:
    """target.extra.manifests: feature split(동적 기능 모듈) 의 디코딩된 AndroidManifest.xml 경로 목록 (문자열 하나도 허용).

    xraygun pull --update 는 프로젝트 기준 상대 경로를 기록하므로 manifest/source_dir/apk 의 상위 디렉터리에서 상대 경로를 해석한다.
    """
    extra = getattr(target, "extra", None)
    raw = extra.get("manifests") if isinstance(extra, dict) else None
    if not raw:
        return []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"target.extra.manifests 는 경로 목록이어야 함: {raw!r}")
    anchors = [getattr(target, "manifest", None), getattr(target, "source_dir", None), getattr(target, "apk", None)]
    return [_resolve_project_relative(str(p).strip(), anchors) for p in raw if str(p).strip()]


def merge_manifest(base: ManifestInfo, extra: ManifestInfo) -> None:
    """feature split 매니페스트의 컴포넌트·권한·선언 권한을 base 에 병합 (같은 종류·이름의 컴포넌트는 base 우선)."""
    seen = {(c.kind, c.name) for c in base.components}
    for c in extra.components:
        if (c.kind, c.name) not in seen:
            base.components.append(c)
            seen.add((c.kind, c.name))
    for perm in extra.permissions:
        if perm not in base.permissions:
            base.permissions.append(perm)
    for name, level in extra.declared_permissions.items():
        base.declared_permissions.setdefault(name, level)
    base.extra_sources.append(extra.source)


def load_manifest(ctx: CheckContext):
    """컨텍스트에서 매니페스트를 로드. (ManifestInfo | None, skip/error 결과)

    target.manifest(디코딩 XML) 또는 target.apk 의 base 매니페스트에 target.extra.manifests(feature split 매니페스트)의 컴포넌트를
    병합한다. 결과는 (경로, mtime) 기준으로 플러그인 상태에 캐시한다.
    """
    t = ctx.target
    if t.platform != "android":
        return None, skipped("Android 대상에서만 수행")
    try:
        extras = extra_manifest_paths(t)
    except ValueError as e:
        return None, errored(f"매니페스트 설정 오류: {e}")
    cache = ctx.state.get("_manifest_cache")
    base_src = t.manifest or t.apk
    src = (base_src, tuple(extras))
    mtimes = tuple(_mtime(p) for p in (base_src, *extras))
    if cache and cache.get("src") == src and cache.get("mtime") == mtimes:
        return cache["info"], None
    try:
        if t.manifest and Path(t.manifest).exists():
            info = load_manifest_from_xml(t.manifest, source_dir=t.source_dir)
        elif t.apk and Path(t.apk).exists():
            info = load_manifest_from_apk(t.apk)
        else:
            return None, skipped("target.manifest(디코딩된 XML) 또는 target.apk 경로가 설정되지 않음")
        for extra_path in extras:
            if not Path(extra_path).is_file():
                return None, errored(f"target.extra.manifests 경로 없음: {extra_path} → feature split 의 apktool 출력 AndroidManifest.xml 경로 확인")
            merge_manifest(info, load_manifest_from_xml(extra_path, source_dir=t.source_dir))
    except Exception as e:  # noqa: BLE001
        return None, errored(f"매니페스트 분석 실패: {e}")
    if info.extra_sources:
        info.source = f"{info.source} (+split manifest {len(info.extra_sources)}개)"
    ctx.state["_manifest_cache"] = {"src": src, "mtime": mtimes, "info": info}
    return info, None


def _mtime(p: str | None) -> float | None:
    try:
        return Path(p).stat().st_mtime if p else None
    except OSError:
        return None


# --- 리소스(res/xml) 탐색 ------------------------------------------------------

_RES_SKIP_DIRS = {".git", "node_modules", "__pycache__", "assets", "lib", "libs", "kotlin", "original", "unknown",
                  "META-INF", "sources", "build"}
_RES_MAX_DIRS = 20000


def resource_name(ref: str | None) -> str | None:
    """"@xml/name", "@com.pkg:xml/name", "res/xml/name.xml" → "name"."""
    if not ref:
        return None
    s = str(ref).strip()
    if s.startswith("@"):
        s = s[1:]
        if ":" in s:
            s = s.split(":", 1)[1]
        if "/" in s:
            s = s.split("/", 1)[1]
    s = s.rsplit("/", 1)[-1]
    if s.endswith(".xml"):
        s = s[:-4]
    return s or None


def resource_roots(ctx: CheckContext) -> list[str]:
    """res/xml 탐색 기준 디렉터리: 매니페스트 디렉터리, extra.res_dir, source_dir(및 sources/src 의 상위)."""
    t = ctx.target
    cands: list[str] = []
    if t.manifest:
        cands.append(str(Path(t.manifest).parent))
    extra_res = t.extra.get("res_dir") if isinstance(t.extra, dict) else None
    if extra_res:
        cands.append(str(extra_res))
    if t.source_dir:
        sd = Path(t.source_dir)
        cands.append(str(sd))
        if sd.name in ("sources", "src", "java", "smali"):
            cands.append(str(sd.parent))
    roots: list[str] = []
    for c in cands:
        if c not in roots and Path(c).is_dir():
            roots.append(c)
    return roots


def find_res_xml(ctx: CheckContext, ref: str | None) -> Path | None:
    """매니페스트 속성값 "@xml/<name>" 에 해당하는 <name>.xml 을 xml 디렉터리(res/xml, resources/res/xml)에서 탐색."""
    name = resource_name(ref)
    if not name:
        return None
    target = f"{name}.xml"
    for root in resource_roots(ctx):
        direct = Path(root) / "res" / "xml" / target
        if direct.is_file():
            return direct
        visited = 0
        for dirpath, dirnames, filenames in os.walk(root):
            visited += 1
            if visited > _RES_MAX_DIRS:
                break
            dirnames[:] = [d for d in dirnames if d not in _RES_SKIP_DIRS and not d.startswith("smali")]
            if os.path.basename(dirpath) == "xml" and target in filenames:
                return Path(dirpath) / target
    return None


# --- 백업 규칙(fullBackupContent / dataExtractionRules) ---------------------------

def parse_backup_rules(path: str | Path) -> dict[str, Any]:
    """백업 규칙 XML → {"kind": 루트 태그, "includes": [...], "excludes": [...], "flags": [...]}."""
    root = ET.parse(str(path)).getroot()
    includes: list[str] = []
    excludes: list[str] = []
    flags: list[str] = []
    for section in root.iter():
        if section.tag == "cloud-backup" and section.get("disableIfNoEncryptionCapabilities") is not None:
            flags.append(f"cloud-backup disableIfNoEncryptionCapabilities={section.get('disableIfNoEncryptionCapabilities')}")
        for rule in list(section):
            if rule.tag not in ("include", "exclude"):
                continue
            desc = f"[{section.tag}] domain={rule.get('domain') or '?'} path={rule.get('path') or '.'}"
            if rule.get("requireFlags"):
                desc += f" requireFlags={rule.get('requireFlags')}"
            (includes if rule.tag == "include" else excludes).append(desc)
    return {"kind": root.tag, "includes": includes, "excludes": excludes, "flags": flags}


# --- 권한 보호 수준 ------------------------------------------------------------

_LEVEL_BY_NUM = {0: "normal", 1: "dangerous", 2: "signature", 3: "signatureOrSystem"}


def protection_level(info: ManifestInfo, permission: str) -> str | None:
    """매니페스트에 선언된 <permission> 의 protectionLevel (이 매니페스트에 선언되지 않은 권한이면 None)."""
    raw = info.declared_permissions.get(permission)
    if raw is None:
        return None
    raw = raw.strip()
    if not raw:
        return "normal"
    base = raw.split("|")[0].strip()
    try:
        num = int(base, 16) if base.lower().startswith("0x") else int(base)
    except ValueError:
        return raw
    level = _LEVEL_BY_NUM.get(num & 0xF, raw)
    flags = num & ~0xF
    return level + (f"|0x{flags:x}" if flags else "")


def is_weak_level(level: str | None) -> bool:
    return level is not None and level.split("|")[0].strip().lower() in ("normal", "dangerous")


def is_broad_grant(pattern: dict[str, str]) -> bool:
    """<grant-uri-permission> 이 전체 경로를 허용하는지 (pathPattern=".*", pathPrefix="/" 등)."""
    pat = pattern.get("pathPattern") or pattern.get("pathAdvancedPattern")
    if pat is not None and re.fullmatch(r"/?\.\*", pat.strip()):
        return True
    prefix = pattern.get("pathPrefix")
    if prefix is not None and prefix.strip() in ("", "/"):
        return True
    return False


# --- 플러그인 ---------------------------------------------------------------

@register("manifest.debuggable", "android:debuggable 설정 여부", ("android",))
def check_debuggable(ctx: CheckContext, params: dict) -> Any:
    info, r = load_manifest(ctx)
    if r:
        return r
    if info.debuggable:
        return failed("android:debuggable=\"true\" 설정 → 디버거 연결·run-as 로 내부 데이터 접근 가능",
                      [f"{info.source}: <application android:debuggable=\"true\">"])
    return passed("android:debuggable 비활성 → 디버거 연결·run-as 접근 차단", [f"{info.source}: debuggable={info.debuggable}"])


@register("manifest.allow_backup", "android:allowBackup 설정과 백업 규칙(dataExtractionRules/fullBackupContent)", ("android",))
def check_allow_backup(ctx: CheckContext, params: dict) -> Any:
    info, r = load_manifest(ctx)
    if r:
        return r
    target = info.target_sdk  # None 이면 미확인 (0 으로 간주하지 않음)
    ev = [f"{info.source}: allowBackup={'미지정' if info.allow_backup is None else str(info.allow_backup).lower()}, "
          f"targetSdk={info.target_sdk_text}" + (f" ({info.sdk_source})" if info.sdk_source else "") + ", "
          f"dataExtractionRules={info.data_extraction_rules or '-'}, fullBackupContent={info.full_backup_content or '-'}"]
    if info.allow_backup is False:
        return passed('android:allowBackup="false" 설정 → adb backup·클라우드 백업을 통한 앱 데이터 추출 차단', ev)
    state = 'android:allowBackup="true" 설정' if info.allow_backup else "android:allowBackup 미지정(기본값 true)"
    # targetSdk 31 이상(또는 미확인)은 dataExtractionRules 가 우선, 30 이하는 fullBackupContent 가 우선
    if target is None or target >= 31:
        candidates = [("dataExtractionRules", info.data_extraction_rules), ("fullBackupContent", info.full_backup_content)]
    else:
        candidates = [("fullBackupContent", info.full_backup_content), ("dataExtractionRules", info.data_extraction_rules)]
    attr, ref = next(((a, v) for a, v in candidates if v), (None, None))
    if not ref:
        return failed(f"{state}, 백업 규칙 없음 → adb backup·클라우드 백업으로 shared_prefs·databases 등 앱 데이터 전체 추출 가능", ev)
    if target is None:
        ev.append("targetSdk 미확인(apktool.yml·build.gradle 없음) → 규칙 적용 범위(fullBackupContent: 30 이하, dataExtractionRules: 31 이상) 수동 확인")
    elif target >= 31 and attr == "fullBackupContent":
        ev.append("targetSdk 31 이상에서 fullBackupContent 만 선언 → dataExtractionRules 로 전환 권장")
    elif target < 31 and attr == "dataExtractionRules":
        ev.append("dataExtractionRules 는 Android 12 이상에서만 적용 → 하위 버전 기기에서는 전체 백업 허용")
    path = find_res_xml(ctx, ref)
    if path is None:
        return review(f"{state}, {attr}={ref} 참조되나 규칙 파일 미확인 → res/xml 규칙의 exclude 범위 수동 확인",
                      ev + [f"탐색 경로: {', '.join(resource_roots(ctx)) or '-'}"])
    try:
        rules = parse_backup_rules(path)
    except (ET.ParseError, OSError) as e:
        return errored(f"백업 규칙 파일 분석 실패: {path}: {e}", ev)
    ev.append(f"규칙 파일: {path} (<{rules['kind']}>)")
    ev += rules["flags"]
    ev += [f"include {d}" for d in rules["includes"]] + [f"exclude {d}" for d in rules["excludes"]]
    n_ex, n_in = len(rules["excludes"]), len(rules["includes"])
    if not n_ex and not n_in:
        ev.append("include/exclude 규칙 없음 → 전체 데이터가 백업 대상")
    return review(f"{state}, {attr} 규칙 적용(exclude {n_ex}개, include {n_in}개) → 제외 목록이 인증 토큰·개인정보 저장 파일을 포함하는지 확인",
                  ev, excludes=rules["excludes"], includes=rules["includes"], rules_file=str(path))


@register("manifest.cleartext", "평문(HTTP) 통신 허용 여부", ("android",))
def check_cleartext(ctx: CheckContext, params: dict) -> Any:
    info, r = load_manifest(ctx)
    if r:
        return r
    ev = [f"usesCleartextTraffic={info.cleartext}, networkSecurityConfig={info.network_security_config}, "
          f"targetSdk={info.target_sdk_text}" + (f" ({info.sdk_source})" if info.sdk_source else "")]
    if info.cleartext:
        return failed("android:usesCleartextTraffic=\"true\" → HTTP 평문 통신 허용", ev)
    if info.cleartext is None and not info.network_security_config:
        if info.target_sdk is None:
            return review("usesCleartextTraffic·NSC 미지정, targetSdk 미확인 → apktool.yml 또는 build.gradle 의 targetSdkVersion 확인 "
                          "(28 미만이면 평문 통신 기본 허용)", ev)
        if info.target_sdk < 28:
            return failed("targetSdk<28 이고 cleartext 설정/NSC 없음 → 기본 평문 통신 허용", ev)
    if info.network_security_config:
        return review("networkSecurityConfig 사용 중 → res/xml 의 cleartextTrafficPermitted 값 확인 필요", ev)
    if info.cleartext is None and info.target_sdk is None:
        return review("usesCleartextTraffic 미지정, targetSdk 미확인 → targetSdk 28 이상 여부 확인 후 평문 기본 허용 판정", ev)
    return passed("평문 통신 기본 차단 (targetSdk>=28 또는 usesCleartextTraffic=false) → HTTP 평문 요청 차단", ev)


@register("manifest.exported", "외부에 노출(exported)된 컴포넌트와 보호 권한의 protectionLevel", ("android",))
def check_exported(ctx: CheckContext, params: dict) -> Any:
    info, r = load_manifest(ctx)
    if r:
        return r
    exposed = [c for c in info.components if c.exported and not c.is_launcher]
    unprotected: list[Component] = []
    weak: list[Component] = []
    unknown: list[Component] = []
    ev: list[str] = []
    for c in exposed:
        perms: list[str] = []
        note = ""
        if c.permission:
            perms = [c.permission]
        elif c.kind == "provider" and (c.read_permission or c.write_permission):
            if c.read_permission and c.write_permission:
                perms = [c.read_permission, c.write_permission]
            else:
                note = f" (readPermission={c.read_permission or '-'}, writePermission={c.write_permission or '-'} 중 한쪽만 보호)"
        elif info.app_permission:
            perms = [info.app_permission]
        implied = "암시(intent-filter)" if c.has_intent_filter else "암시(targetSdk<17 provider 기본값)"
        line = f"[{c.kind}] {c.name} exported={'명시' if c.explicit else implied}"
        if not perms:
            unprotected.append(c)
            line += f" permission=없음{note} → 보호 없음"
        else:
            levels = {p: protection_level(info, p) for p in perms}
            desc = ", ".join(f"{p}(protectionLevel={lv or '외부 정의'})" for p, lv in levels.items())
            if any(is_weak_level(lv) for lv in levels.values()):
                weak.append(c)
                line += f" permission={desc} → normal/dangerous 수준으로 보호 미흡"
            elif any(lv is None for lv in levels.values()):
                unknown.append(c)
                line += f" permission={desc} → 보호 수준 확인 필요"
            else:
                line += f" permission={desc} → signature 수준 보호"
        ev.append(line)
    broad: list[Component] = []
    for c in info.components:
        if c.kind != "provider":
            continue
        broad_patterns = [p for p in c.grant_uri_patterns if is_broad_grant(p)]
        if broad_patterns:
            broad.append(c)
            pats = "; ".join(", ".join(f'{k}="{v}"' for k, v in p.items()) for p in broad_patterns)
            ev.append(f"[provider] {c.name} grantUriPermissions={str(c.grant_uri_permissions).lower()} "
                      f"<grant-uri-permission {pats}> exported={str(c.exported).lower()} → 전체 경로 URI 권한 위임 가능")
    problems = []
    if unprotected:
        problems.append(f"권한 보호 없는 exported 컴포넌트 {len(unprotected)}개")
    if weak:
        problems.append(f"normal/dangerous 권한으로만 보호된 컴포넌트 {len(weak)}개")
    if broad:
        problems.append(f"전체 경로 URI 권한 위임 provider {len(broad)}개")
    if problems:
        return failed(", ".join(problems) + f" (exported 총 {len(exposed)}개) → 외부 앱의 Intent 호출·URI 권한 탈취로 내부 기능·데이터 접근 가능",
                      ev, count=len(unprotected) + len(weak) + len(broad), unprotected=[c.name for c in unprotected],
                      weak=[c.name for c in weak], broad_grant=[c.name for c in broad])
    if exposed:
        note = " (외부 정의 권한 포함)" if unknown else ""
        return review(f"exported 컴포넌트 {len(exposed)}개 모두 signature 수준 권한으로 보호{note} → 권한 선언 주체와 서명 검증 범위 확인",
                      ev, count=0)
    return passed("런처 외 exported 컴포넌트 없음 → 외부 Intent 진입점 부재", ev, count=0)


@register("manifest.permissions", "위험 권한(Android 14 런타임 dangerous·특수 권한) 사용 목록", ("android",))
def check_permissions(ctx: CheckContext, params: dict) -> Any:
    """params.extra_dangerous: 추가로 위험 권한으로 볼 권한 이름 목록 (android.permission. 접두 생략 가능)."""
    info, r = load_manifest(ctx)
    if r:
        return r
    extra = extra_dangerous_permissions(params)
    runtime = sorted(p for p in info.permissions if p in RUNTIME_DANGEROUS_PERMISSIONS)
    special = sorted(p for p in info.permissions if p in SPECIAL_PERMISSIONS)
    custom = sorted(p for p in info.permissions if p in extra and p not in RUNTIME_DANGEROUS_PERMISSIONS and p not in SPECIAL_PERMISSIONS)
    dangerous = sorted(set(runtime) | set(special) | set(custom))
    ev = ([f"총 권한 {len(info.permissions)}개 (런타임 위험 {len(runtime)}, 특수 {len(special)}, extra_dangerous {len(custom)})"]
          + [f"위험 권한(런타임): {p}" for p in runtime] + [f"특수 권한: {p}" for p in special]
          + [f"위험 권한(extra_dangerous): {p}" for p in custom])
    if dangerous:
        return review(f"위험 권한 {len(dangerous)}개 요청 → 서비스 기능 대비 과다 여부 수동 판단", ev, dangerous=dangerous,
                      runtime=runtime, special=special, extra=custom)
    return passed("위험 권한 요청 없음 → 과다 권한 요인 부재", ev, dangerous=[], runtime=[], special=[], extra=[])


@register("manifest.deeplinks", "딥링크/URL 스킴 핸들러", ("android",))
def check_deeplinks(ctx: CheckContext, params: dict) -> Any:
    info, r = load_manifest(ctx)
    if r:
        return r
    handlers = [c for c in info.components if c.schemes]
    ev = [f"[{c.kind}] {c.name} schemes={','.join(c.schemes)} hosts={','.join(c.hosts) or '-'} autoVerify={c.autoverify}"
          for c in handlers]
    if handlers:
        custom = [c for c in handlers if any(s not in ("http", "https") for s in c.schemes)]
        return review(f"딥링크 핸들러 {len(handlers)}개 (커스텀 스킴 {len(custom)}개) → 파라미터 검증/오픈리다이렉트/민감 기능 호출 여부 확인", ev)
    return passed("딥링크 핸들러 없음 → URL 스킴 진입점 부재")


@register("manifest.target_sdk", "targetSdkVersion 최신 여부", ("android",))
def check_target_sdk(ctx: CheckContext, params: dict) -> Any:
    info, r = load_manifest(ctx)
    if r:
        return r
    min_target = int(params.get("min_target", 33))
    if info.target_sdk is None:
        return review("targetSdkVersion 미확인 → apktool.yml(sdkInfo) 또는 build.gradle 의 targetSdkVersion 확인")
    ev = [f"targetSdk={info.target_sdk}, minSdk={info.min_sdk if info.min_sdk is not None else '?'}"
          + (f" ({info.sdk_source})" if info.sdk_source else "")]
    if info.target_sdk < min_target:
        return failed(f"targetSdkVersion={info.target_sdk} < {min_target} → 최신 플랫폼 보안 기능 미적용", ev)
    return passed(f"targetSdkVersion={info.target_sdk} → 최신 플랫폼 보안 기능 적용", ev)
