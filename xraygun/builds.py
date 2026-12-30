"""점검 입력(APK·매니페스트·디컴파일 소스·기기에 설치된 앱)이 같은 빌드의 것인지 비교하기 위한 버전 읽기.

한 대상으로 묶인 입력 가운데 하나라도 다른 빌드의 것이면 그 입력을 읽은 점검의 미발견은 현재 앱의 근거가 아니다. 엔진은 여기서 읽은 값을
결과 행의 basis 와 견준다. 버전은 사람이 올리는 값이므로 버전 표기가 같은 다른 빌드는 이 비교로 구분되지 않는다 (엔진이 APK 해시와 입력의
변경 여부로 보완한다).
"""
from __future__ import annotations

import os
import plistlib
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from .checks import code_scope
from .checks.adb import parse_version_info, shell_quote
from .checks.android_manifest import nested_manifests
from .checks.sca import read_zip_entry
from .checks.secrets import _arsc_string_pool

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
_APKTOOL_VERSION = re.compile(r"^\s*(versionCode|versionName):\s*['\"]?([^'\"\r\n]+?)['\"]?\s*$", re.MULTILINE)
# 컴파일된 AndroidManifest.xml 의 속성 (리소스 id → 이름)과 값 형식
_AXML_ATTRIBUTES = {0x0101021B: "version_code", 0x0101021C: "version", 0x01010576: "version_major"}
_XML_TYPE, _POOL_TYPE, _RESOURCE_MAP_TYPE, _START_ELEMENT_TYPE = 0x0003, 0x0001, 0x0180, 0x0102
_VALUE_STRING, _VALUE_FIRST_INT, _VALUE_LAST_INT = 0x03, 0x10, 0x1F
MAX_VERSION_FILE_BYTES = 20 * 1024 * 1024               # 압축 파일 안의 매니페스트·Info.plist 읽기 상한


def _entry(zf: zipfile.ZipFile, name: str) -> bytes:
    """엔트리의 내용. 상한을 넘거나 읽을 수 없으면 빈 값 (버전 미확인)."""
    info = zf.getinfo(name)
    return (read_zip_entry(zf, info) or b"") if info.file_size <= MAX_VERSION_FILE_BYTES else b""


def label(info: dict[str, Any]) -> str:
    """버전 표기 '<versionName> <versionCode>' (iOS 는 짧은 버전과 빌드 번호). 읽은 값이 없으면 빈 문자열."""
    return " ".join(str(info[k]) for k in ("version", "version_code") if info.get(k) not in (None, ""))


def versions_differ(a: str, b: str) -> bool:
    """두 버전 표기가 서로 다른 빌드의 것인지. 한쪽에 이름이나 코드 하나만 있으면 그 부분만 견준다."""
    short, long = sorted((a, b), key=len)
    return not (short == long or long.startswith(f"{short} ") or long.endswith(f" {short}"))


def manifest_version(manifest: str | Path | None) -> dict[str, Any]:
    """디코딩된 AndroidManifest.xml 의 versionName / versionCode (없거나 해석 불가면 빈 사전). apktool 은 버전을 옆의 apktool.yml 로 옮긴다."""
    if not manifest:
        return {}
    p = Path(manifest)
    if not p.is_file():
        return {}
    try:
        root = ET.parse(str(p)).getroot()
    except (ET.ParseError, OSError):
        return {}
    name, code = root.get(f"{ANDROID_NS}versionName"), root.get(f"{ANDROID_NS}versionCode")
    major = root.get(f"{ANDROID_NS}versionCodeMajor") or "0"
    if not name and not code:
        try:
            found = dict(_APKTOOL_VERSION.findall((p.parent / "apktool.yml").read_text(encoding="utf-8", errors="replace")))
        except OSError:
            found = {}
        name, code = (None if found.get(k) == "null" else found.get(k) for k in ("versionName", "versionCode"))
    out: dict[str, Any] = {}
    if name and not name.startswith("@"):                 # 리소스 참조로 남은 이름은 다른 입력과 비교할 수 없다
        out["version"] = str(name)
    if code and str(code).lstrip("-").isdigit():
        out["version_code"] = int(code) | (int(major) << 32 if major.isdigit() else 0)
    pkg = root.get("package")
    if pkg:
        out["manifest_package"] = str(pkg)
    if out:
        out["version_source"] = "manifest"
    return out


def plist_version(path: Path) -> dict[str, Any]:
    """IPA(zip) 의 Payload/*.app/Info.plist 또는 .app 디렉터리의 Info.plist 에서 번들 버전·ID."""
    data: bytes | None = None
    try:
        if path.is_dir():
            plist = path / "Info.plist"
            if plist.is_file():
                data = plist.read_bytes()
        elif path.is_file() and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as zf:
                names = [n for n in zf.namelist()
                         if n.startswith("Payload/") and n.endswith(".app/Info.plist") and n.count("/") == 2]
                if names:
                    data = _entry(zf, sorted(names)[0])
    except (OSError, zipfile.BadZipFile):
        return {}
    if not data:
        return {}
    try:
        info = plistlib.loads(data)
    except Exception:  # noqa: BLE001 - 손상된 plist
        return {}
    if not isinstance(info, dict):
        return {}
    out: dict[str, Any] = {}
    if info.get("CFBundleShortVersionString"):
        out["version"] = str(info["CFBundleShortVersionString"])
    if info.get("CFBundleVersion"):
        out["version_code"] = str(info["CFBundleVersion"])
    if info.get("CFBundleIdentifier"):
        out["bundle_id"] = str(info["CFBundleIdentifier"])
    if out:
        out["version_source"] = "Info.plist"
    return out


def axml_version(data: bytes) -> dict[str, Any]:
    """컴파일된 AndroidManifest.xml 의 첫 요소에서 읽은 버전. 형식이 다르면 ValueError. versionName 이 리소스 참조이면 versionCode 만 읽는다."""
    try:
        kind, header, _ = struct.unpack_from("<HHI", data, 0)
        if kind != _XML_TYPE:
            raise ValueError("컴파일된 XML 이 아님")
        pool: list[str] = []
        ids: tuple[int, ...] = ()
        pos = header
        while pos + 8 <= len(data):
            kind, header, size = struct.unpack_from("<HHI", data, pos)
            if size < 8:
                break
            if kind == _POOL_TYPE:
                pool = _arsc_string_pool(data, pos)
            elif kind == _RESOURCE_MAP_TYPE:
                ids = struct.unpack_from(f"<{(size - header) // 4}I", data, pos + header)
            elif kind == _START_ELEMENT_TYPE:
                body = pos + header
                start, width, count = struct.unpack_from("<HHH", data, body + 8)
                values: dict[str, Any] = {}
                for n in range(count):
                    _, name, _, _, _, value_type, value = struct.unpack_from("<IIIHBBI", data, body + start + n * width)
                    key = _AXML_ATTRIBUTES.get(ids[name]) if name < len(ids) else None
                    if key == "version" and value_type == _VALUE_STRING:
                        values[key] = pool[value]
                    elif key and key != "version" and _VALUE_FIRST_INT <= value_type <= _VALUE_LAST_INT:
                        values[key] = value
                if major := values.pop("version_major", 0):
                    values["version_code"] = (major << 32) | values.get("version_code", 0)
                return values
            pos += size
    except (struct.error, IndexError) as e:
        raise ValueError(f"컴파일된 XML 해석 실패 ({e})") from e
    raise ValueError("요소 없음")


def apk_version(apk: str | Path) -> dict[str, Any]:
    """APK 안의 매니페스트에 적힌 버전 (읽지 못하면 빈 사전)."""
    try:
        with zipfile.ZipFile(apk) as zf:
            return axml_version(_entry(zf, "AndroidManifest.xml"))
    except (OSError, zipfile.BadZipFile, KeyError, ValueError, RuntimeError, NotImplementedError):
        return {}


def source_version(source_dir: str | Path | None, package: str = "") -> dict[str, Any]:
    """디컴파일 결과(source_dir)에 함께 있는 앱 매니페스트의 버전. 개발 프로젝트의 매니페스트에는 버전이 없으므로 빈 사전이다."""
    if not source_dir or not Path(source_dir).is_dir():
        return {}
    for path in [*code_scope.tree_manifests(source_dir), *nested_manifests(source_dir)]:
        info = manifest_version(path)
        if label(info) and (not package or info.get("manifest_package") in (None, package)):
            return {**info, "version_source": "source_dir"}
    return {}


def declared_version(target: Any) -> dict[str, Any]:
    """Android 대상의 디코딩된 매니페스트(없으면 source_dir 의 매니페스트)에 적힌 버전."""
    info = manifest_version(target.manifest)
    return info if label(info) else {**source_version(target.source_dir, target.package or ""), **info}


def input_conflict(target: Any) -> tuple[bool | None, str]:
    """정적 점검이 읽는 입력들의 버전 비교 → (다른 빌드인지, 설명). 같거나 비교할 것이 없으면 (False, ""), APK·IPA 의 버전을 읽지 못하면 (None, 설명)."""
    if target.platform == "ios":
        found = {k: label(plist_version(Path(v))) for k in ("ipa", "app_dir") if (v := getattr(target, k, None)) and Path(v).exists()}
    else:
        found = {"manifest": label(manifest_version(target.manifest)), "source_dir": label(source_version(target.source_dir, target.package or ""))}
        if target.apk and Path(target.apk).is_file():
            found = {"apk": label(apk_version(target.apk)), **found}
    known = {k: v for k, v in found.items() if v}
    first = next(iter(known.values()), "")
    if any(versions_differ(first, v) for v in known.values()):
        return True, ", ".join(f"{k} {v}" for k, v in known.items())
    unread = next((k for k in ("apk", "ipa") if found.get(k) == ""), "")
    if known and unread:
        return None, f"{unread} 의 버전 확인 불가, {', '.join(f'{k} {v}' for k, v in known.items())}"
    return False, ""


def source_mark(source_dir: str | Path | None) -> str:
    """디컴파일 결과의 변경 여부를 알 수 있는 표시 (파일 수, 크기 합, 가장 늦은 수정 시각). 디컴파일 결과가 아니면 빈 문자열."""
    if not source_dir or not Path(source_dir).is_dir():
        return ""
    root = Path(source_dir)
    if not (root.name == "sources" or (root / "resources" / "AndroidManifest.xml").is_file() or (root / "apktool.yml").is_file() or nested_manifests(root)):
        return ""
    count = total = latest = 0
    for folder, _, files in os.walk(root):
        try:
            with os.scandir(folder) as entries:
                stats = [e.stat() for e in entries if e.is_file()] if files else []
        except OSError:
            continue
        count, total, latest = count + len(stats), total + sum(s.st_size for s in stats), max([latest, *(s.st_mtime_ns for s in stats)])
    return f"{count}|{total}|{latest}"


def installed_app(adb: Any, ios: Any, target: Any) -> dict[str, str] | None:
    """기기에 설치된 대상 앱의 {version, mark}. mark 는 다시 설치하면 바뀐다. 조회할 백엔드가 없으면 None, 읽지 못하면 version 이 빈 문자열."""
    package = target.package or ""
    if target.platform == "ios":
        if ios is None:
            return None
        try:
            app = next((a for a in ios.installed_apps() if a.get("CFBundleIdentifier") == package), {})
        except Exception:  # noqa: BLE001 - 조회 실패는 버전 미확인과 같다
            app = {}
        version = label({"version": app.get("CFBundleShortVersionString"), "version_code": app.get("CFBundleVersion")})
        return {"version": version, "mark": version}
    if adb is None:
        return None
    try:
        dump = str(adb.shell(f"dumpsys package {shell_quote(package)}"))
    except Exception:  # noqa: BLE001 - 조회 실패는 버전 미확인과 같다
        dump = ""
    info = parse_version_info(dump)
    name = re.search(r"\bversionName=(.*)", dump)                # 이름에는 공백이 있을 수 있다
    version = label({"version": name.group(1).strip() if name else info["version_name"], "version_code": info["version_code"]})
    places = [m.group(1).strip() for rx in (r"\blastUpdateTime=(.+)", r"\bcodePath=(\S+)") if (m := re.search(rx, dump))]
    return {"version": version, "mark": "|".join([version, *places]) if version else ""}


def installed_sha256(adb: Any, target: Any) -> str:
    """기기에 설치된 대상 앱의 base.apk 해시. 읽지 못하면 빈 문자열."""
    if adb is None or target.platform == "ios":
        return ""
    try:
        paths = [line[8:].strip() for line in str(adb.shell(f"pm path {shell_quote(target.package or '')}")).splitlines() if line.startswith("package:")]
        base = next((p for p in paths if p.endswith("/base.apk")), paths[0] if len(paths) == 1 else "")
        found = re.match(r"\\?([0-9a-f]{64})\s", str(adb.shell(f"sha256sum {shell_quote(base)}", timeout=60))) if base else None
    except Exception:  # noqa: BLE001 - 조회 실패는 해시 미확인과 같다
        return ""
    return found.group(1) if found else ""
