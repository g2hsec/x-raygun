"""iOS 정적 점검: 번들(.app/.ipa) 해석, Info.plist·entitlements·Privacy Manifest·Mach-O 분석.

번들 해석(`resolve_bundle`)은 `target.app_dir` 또는 `target.ipa` 에서 `.app` 을 찾아 `BundleInfo` 를 돌려준다.
IPA 는 `evidence_dir/ipa/<ipa-stem>/` 에 1회 추출하고 mtime·크기로 캐시한다. Mach-O 해석은 순수 Python(struct)
으로 수행하며 fat(FAT_MAGIC) 과 64/32비트 thin 바이너리를 지원한다.
"""
from __future__ import annotations

import functools
import json
import mmap
import os
import plistlib
import re
import shutil
import struct
import tempfile
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator
import zipfile

from . import code_scope
from .base import CheckContext, CheckResult, ensure_judgement, errored, failed, passed, register, review, searched, skipped, supported
from .source_grep import ABSENT_STATUSES

# --- 번들 해석 ----------------------------------------------------------------

SOURCE_EXTRA = "target.extra.entitlements"
SOURCE_CODESIGN = "실행파일 코드서명 블록"
SOURCE_PROFILE = "embedded.mobileprovision"

# ios.binary_strings 의 scope 파라미터: all = 주 실행파일 + Frameworks 바이너리, main = 주 실행파일(CFBundleExecutable)만
SCOPE_ALL = "all"
SCOPE_MAIN = "main"
SCOPES = (SCOPE_ALL, SCOPE_MAIN)

_EXTRACT_LOCK = threading.Lock()
_CACHE_LOCK = threading.Lock()
_ENTITLEMENT_CACHE: "OrderedDict[tuple[str, float, int], dict[str, Any] | None]" = OrderedDict()
_MACHO_CACHE: "OrderedDict[tuple[str, float, int], list[MachoArch]]" = OrderedDict()
_STRINGS_CACHE: "OrderedDict[tuple[str, float, int], str]" = OrderedDict()
_BUILD_LOCKS: dict[Any, threading.Lock] = {}
_CACHE_MAX = 64                                  # Mach-O 헤더·entitlements 캐시 항목 수 (프레임워크 수십 개 앱 대응)
_STRINGS_CACHE_BUDGET = 256 * 1024 * 1024        # 바이너리 문자열 텍스트 캐시 총량 (문자 수 기준)
_IPA_MAX_BYTES = 4 * 1024 * 1024 * 1024          # IPA 압축 해제 총량 한도
_IPA_MAX_ENTRIES = 200_000                       # IPA 항목 수 한도


class BundleError(RuntimeError):
    """번들 해석 실패. kind: 'skip'(전제 조건 미충족) | 'error'(입력 손상·추출 실패)."""

    def __init__(self, message: str, kind: str = "skip"):
        super().__init__(message)
        self.kind = kind


@dataclass
class BundleInfo:
    """해석된 .app 번들 정보."""

    app_dir: str
    info_plist: dict[str, Any] = field(default_factory=dict)
    executable: str | None = None                      # 주 실행파일 경로 (CFBundleExecutable)
    entitlements: dict[str, Any] = field(default_factory=dict)
    entitlements_source: str = ""                      # SOURCE_EXTRA | SOURCE_CODESIGN | SOURCE_PROFILE | ""
    mobileprovision: dict[str, Any] | None = None      # embedded.mobileprovision 내용
    privacy_manifest: dict[str, Any] | None = None     # PrivacyInfo.xcprivacy 내용
    frameworks: list[str] = field(default_factory=list)  # Frameworks/*.framework 디렉터리·*.dylib 경로
    code_dylibs: list[str] = field(default_factory=list)  # 번들 루트의 *.dylib (Xcode 16 디버그 빌드의 <앱>.debug.dylib 등 앱 코드)
    info_plist_path: str | None = None
    mobileprovision_path: str | None = None
    privacy_manifest_path: str | None = None
    source: str = ""                                   # "app_dir" | "ipa"
    warnings: list[str] = field(default_factory=list)
    extensions: list[BundleInfo] = field(default_factory=list)   # PlugIns/*.appex 앱 확장 번들 (각각 BundleInfo)
    broken_extensions: list[str] = field(default_factory=list)   # 해석하지 못해 extensions 에 없는 앱 확장 ("PlugIns/X.appex (사유)")
    label: str = ""                                    # 주 번들 기준 상대 라벨 (앱 확장: "PlugIns/X.appex", 주 번들: "")

    @property
    def bundle_id(self) -> str:
        return str(self.info_plist.get("CFBundleIdentifier") or "")

    @property
    def executable_name(self) -> str:
        return str(self.info_plist.get("CFBundleExecutable") or Path(self.app_dir).stem)

    def relpath(self, path: str) -> str:
        try:
            return os.path.relpath(path, self.app_dir).replace(os.sep, "/")
        except ValueError:
            return path


def _cache_put(cache: OrderedDict, key: Any, value: Any) -> None:
    with _CACHE_LOCK:
        cache[key] = value
        cache.move_to_end(key)
        while len(cache) > _CACHE_MAX:
            cache.popitem(last=False)


def _cache_get(cache: OrderedDict, key: Any) -> tuple[bool, Any]:
    with _CACHE_LOCK:
        if key in cache:
            cache.move_to_end(key)
            return True, cache[key]
    return False, None


def _build_lock(key: Any) -> threading.Lock:
    """같은 파일을 여러 스레드가 동시에 해석하지 않도록 하는 키별 잠금."""
    with _CACHE_LOCK:
        lock = _BUILD_LOCKS.get(key)
        if lock is None:
            while len(_BUILD_LOCKS) >= 512:
                _BUILD_LOCKS.pop(next(iter(_BUILD_LOCKS)))
            lock = _BUILD_LOCKS[key] = threading.Lock()
        return lock


def _file_key(path: str | Path) -> tuple[str, float, int]:
    st = os.stat(path)
    return str(path), st.st_mtime, st.st_size


@contextmanager
def _mapped(path: str | Path) -> Iterator[Any]:
    """파일을 읽기 전용 mmap 으로 연다 (전체 read_bytes 없이 해석). 빈 파일·mmap 불가 시 bytes."""
    with open(path, "rb") as f:
        try:
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        except (ValueError, OSError):
            yield f.read()
            return
        try:
            yield mm
        finally:
            mm.close()


def load_plist(path: str | Path) -> dict[str, Any]:
    """XML/바이너리 plist 파일을 dict 로 읽는다 (dict 가 아니면 빈 dict)."""
    with open(path, "rb") as f:
        data = plistlib.load(f)
    return data if isinstance(data, dict) else {}


def _plist_from_bytes(data: bytes) -> dict[str, Any] | None:
    """바이트에서 plist 를 읽는다. 직접 해석이 실패하면 `<?xml ... </plist>` 구간을 잘라 재시도."""
    try:
        obj = plistlib.loads(data)
        return obj if isinstance(obj, dict) else None
    except Exception:
        pass
    start = data.find(b"<?xml")
    if start < 0:
        start = data.find(b"<plist")
    end = data.find(b"</plist>", start if start >= 0 else 0)
    if start < 0 or end < 0:
        return None
    try:
        obj = plistlib.loads(data[start:end + len(b"</plist>")])
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def parse_mobileprovision(path: str | Path) -> dict[str, Any] | None:
    """embedded.mobileprovision(CMS 서명 또는 평문 plist) 에서 plist dict 를 추출."""
    try:
        data = Path(path).read_bytes()
    except OSError:
        return None
    return _plist_from_bytes(data)


_ENTITLEMENT_BLOCK_MAX = 2 * 1024 * 1024


def entitlements_from_codesign(data: Any) -> dict[str, Any] | None:
    """LC_CODE_SIGNATURE → CS SuperBlob(0xfade0cc0) → CSSLOT_ENTITLEMENTS(0xfade7171) 블록의 XML plist 를 해석.

    서명 구조가 없거나(Mach-O 아님, 미서명) entitlements 슬롯이 없으면 None.
    """
    try:
        arches = parse_macho(data)
    except MachoError:
        return None
    size = len(data)
    for a in arches:
        if not a.cs_size:
            continue
        base = a.offset + a.cs_offset
        if base + 12 > size:
            continue
        magic, _length, count = struct.unpack_from(">III", data, base)
        if magic != CSMAGIC_EMBEDDED_SIGNATURE:
            continue
        for i in range(min(count, 64)):
            p = base + 12 + i * 8
            if p + 8 > size:
                break
            slot_type, slot_off = struct.unpack_from(">II", data, p)
            if slot_type != CSSLOT_ENTITLEMENTS:
                continue
            bp = base + slot_off
            if bp + 8 > size:
                break
            bmagic, blen = struct.unpack_from(">II", data, bp)
            if bmagic != CSMAGIC_EMBEDDED_ENTITLEMENTS or blen < 8 or blen > _ENTITLEMENT_BLOCK_MAX:
                break
            obj = _plist_from_bytes(bytes(data[bp + 8:bp + blen]))
            if obj is not None:
                return obj
    return None


def _scan_entitlement_blocks(data: Any) -> dict[str, Any] | None:
    """`<?xml ... <plist ... </plist>` 블록을 탐색해 application-identifier 를 포함하는 entitlements 를 고른다.

    서명 구조를 읽을 수 없을 때의 보조 수단. 실패한 `<?xml` 리터럴(SOAP·XML 템플릿 등) 뒤에서 탐색을 이어 가며,
    `<?xml` 바로 뒤에 `<plist` 가 없는 리터럴은 건너뛴다.
    """
    fallback: dict[str, Any] | None = None
    size = len(data)
    pos = 0
    while pos < size:
        start = data.find(b"<?xml", pos)
        if start < 0:
            break
        pos = start + len(b"<?xml")
        head = data.find(b"<plist", start, start + 512)
        if head < 0:
            continue
        end = data.find(b"</plist>", head, head + _ENTITLEMENT_BLOCK_MAX)
        if end < 0:
            continue
        block = bytes(data[start:end + len(b"</plist>")])
        try:
            obj = plistlib.loads(block)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        if "application-identifier" in obj:
            return obj
        if fallback is None and any(k in obj for k in ("get-task-allow", "keychain-access-groups")):
            fallback = obj
    return fallback


def entitlements_from_macho(data: Any) -> dict[str, Any] | None:
    """실행파일(bytes 또는 mmap)에서 entitlements 를 추출한다.

    LC_CODE_SIGNATURE 의 CSSLOT_ENTITLEMENTS 블록을 우선 해석하고, 서명 구조가 없으면 `<?xml ... </plist>` 블록 중
    application-identifier 를 포함하는 것을 고른다.
    """
    obj = entitlements_from_codesign(data)
    if obj is not None:
        return obj
    return _scan_entitlement_blocks(data)


def _entitlements_from_executable(path: str) -> dict[str, Any] | None:
    key = _file_key(path)
    hit, value = _cache_get(_ENTITLEMENT_CACHE, key)
    if hit:
        return value
    with _build_lock(key):
        hit, value = _cache_get(_ENTITLEMENT_CACHE, key)
        if hit:
            return value
        try:
            with _mapped(path) as data:
                value = entitlements_from_macho(data)
        except OSError:
            return None
        _cache_put(_ENTITLEMENT_CACHE, key, value)
    return value


def _resolve_entitlements(extra: dict[str, Any], executable: str | None,
                          profile: dict[str, Any] | None, warnings: list[str]) -> tuple[dict[str, Any], str]:
    """우선순위: target.extra.entitlements > 실행파일 코드서명 블록 > embedded.mobileprovision 의 Entitlements."""
    ent = (extra or {}).get("entitlements")
    if isinstance(ent, dict) and ent:
        return dict(ent), SOURCE_EXTRA
    if isinstance(ent, str) and ent:
        p = Path(ent)
        if p.is_file():
            try:
                obj = _plist_from_bytes(p.read_bytes())
            except OSError:
                obj = None
            if obj:
                return obj, SOURCE_EXTRA
            warnings.append(f"target.extra.entitlements 해석 실패: {p}")
        else:
            warnings.append(f"target.extra.entitlements 경로가 존재하지 않음: {p}")
    if executable:
        obj = _entitlements_from_executable(executable)
        if obj:
            return obj, SOURCE_CODESIGN
    if profile:
        pe = profile.get("Entitlements")
        if isinstance(pe, dict) and pe:
            return dict(pe), SOURCE_PROFILE
    return {}, ""


def _locate_app(root: Path) -> Path:
    """root 자체가 .app 이면 그대로, 아니면 Payload/*.app 또는 */*.app 을 찾는다."""
    if (root / "Info.plist").is_file():
        return root
    candidates = sorted(root.glob("Payload/*.app")) + sorted(root.glob("*.app")) + sorted(root.glob("*/*.app"))
    for c in candidates:
        if c.is_dir() and (c / "Info.plist").is_file():
            return c
    raise BundleError(f".app 번들(Info.plist)을 찾을 수 없음: {root}", "error")


def _safe_extract(zf: zipfile.ZipFile, dest: Path) -> int:
    """zip-slip 을 방지하며 추출. 압축 해제 총량·항목 수 한도를 넘거나 iOS 가 쓰지 않는 압축 방식이면 BundleError. 반환: 추출 파일 수.
    bzip2·LZMA 는 읽는 크기를 정해도 압축 블록 전체가 메모리에 풀려 총량 한도가 듣지 않는다. 일부만 추출한 번들은 미발견의 근거가 되므로 건너뛰지 않는다."""
    dest = dest.resolve()
    members = zf.infolist()
    if len(members) > _IPA_MAX_ENTRIES:
        raise BundleError(f"IPA 항목 수 초과 ({len(members)}개 > 한도 {_IPA_MAX_ENTRIES}개)", "error")
    declared = sum(m.file_size for m in members)
    if declared > _IPA_MAX_BYTES:
        raise BundleError(f"IPA 크기 초과 (압축 해제 {declared >> 20} MB > 한도 {_IPA_MAX_BYTES >> 20} MB)", "error")
    odd = next((m for m in members if m.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)), None)
    if odd is not None:
        raise BundleError(f"IPA 항목의 압축 방식 {odd.compress_type} 미지원 (무압축·Deflate 만 추출): {odd.filename[:120]}", "error")
    written = 0
    count = 0
    for member in members:
        name = member.filename.replace("\\", "/")
        if not name or name.startswith("/") or any(part in ("..", "") for part in name.strip("/").split("/") if part != ""):
            continue
        if ".." in name.split("/"):
            continue
        target = (dest / name).resolve()
        if target != dest and dest not in target.parents:
            continue
        if member.is_dir() or name.endswith("/"):
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(member) as src, open(target, "wb") as out:
            while True:
                buf = src.read(1 << 20)
                if not buf:
                    break
                written += len(buf)
                if written > _IPA_MAX_BYTES:
                    raise BundleError(f"IPA 크기 초과 (압축 해제 데이터가 한도 {_IPA_MAX_BYTES >> 20} MB 를 넘음)", "error")
                out.write(buf)
        count += 1
    return count


def _extract_ipa(ctx: CheckContext) -> tuple[Path, str]:
    target = ctx.target
    ipa = Path(str(target.ipa))
    if not ipa.is_file():
        raise BundleError(f"target.ipa 경로가 존재하지 않음: {ipa}", "error")
    st = ipa.stat()
    key = {"path": str(ipa), "mtime": st.st_mtime, "size": st.st_size}
    cached = ctx.state.get("ipa_extract") if isinstance(ctx.state, dict) else None
    if (isinstance(cached, dict) and all(cached.get(k) == v for k, v in key.items())
            and cached.get("app_dir") and Path(cached["app_dir"]).is_dir()):
        return Path(cached["app_dir"]), "ipa"
    ev_dir = ctx.evidence_dir or target.evidence_dir or os.path.join(tempfile.gettempdir(), "xraygun")
    base = Path(ev_dir) / "ipa" / ipa.stem
    marker = base / ".xraygun-ipa.json"
    with _EXTRACT_LOCK:
        reuse = False
        if marker.is_file():
            try:
                info = json.loads(marker.read_text(encoding="utf-8"))
                reuse = all(info.get(k) == v for k, v in key.items())
            except (OSError, ValueError):
                reuse = False
        if not reuse:
            if base.exists():
                shutil.rmtree(base, ignore_errors=True)
            base.mkdir(parents=True, exist_ok=True)
            try:
                with zipfile.ZipFile(ipa) as zf:
                    n = _safe_extract(zf, base)
            except (zipfile.BadZipFile, OSError) as e:
                raise BundleError(f"IPA 추출 실패 ({ipa.name}): {e}", "error") from e
            if n == 0:
                raise BundleError(f"IPA 에 추출할 파일이 없음: {ipa}", "error")
            marker.write_text(json.dumps({**key, "extracted_at": time.time()}), encoding="utf-8")
            ctx.log(f"IPA 추출 완료: {ipa.name} → {base} ({n}개 파일)")
        app_dir = _locate_app(base)
    if isinstance(ctx.state, dict):
        ctx.state["ipa_extract"] = {**key, "app_dir": str(app_dir)}
    return app_dir, "ipa"


def load_bundle(app_dir: str | Path, extra: dict[str, Any] | None = None, source: str = "app_dir", *,
                nested: bool = False) -> BundleInfo:
    """.app 디렉터리에서 BundleInfo 를 구성한다. PlugIns/*.appex 앱 확장은 같은 방식으로 해석해 extensions 에 담는다.

    nested=True 는 앱 확장 자체를 해석할 때 (확장 안의 PlugIns 는 더 찾지 않고, target.extra 의 entitlements 는 주 번들에만 적용).
    """
    app = Path(app_dir)
    warnings: list[str] = []
    info_path = app / "Info.plist"
    info: dict[str, Any] = {}
    if info_path.is_file():
        try:
            info = load_plist(info_path)
        except Exception as e:  # noqa: BLE001
            raise BundleError(f"Info.plist 해석 실패: {e}", "error") from e
    else:
        warnings.append("Info.plist 없음")
    exe_name = str(info.get("CFBundleExecutable") or app.stem)
    exe = app / exe_name
    executable = str(exe) if exe.is_file() else None
    if executable is None:
        warnings.append(f"실행파일 없음: {exe_name}")
    mp_path = app / "embedded.mobileprovision"
    profile = parse_mobileprovision(mp_path) if mp_path.is_file() else None
    if mp_path.is_file() and profile is None:
        warnings.append("embedded.mobileprovision 해석 실패")
    entitlements, ent_source = _resolve_entitlements(extra or {}, executable, profile, warnings)
    pm_path = app / "PrivacyInfo.xcprivacy"
    manifest: dict[str, Any] | None = None
    if pm_path.is_file():
        try:
            manifest = load_plist(pm_path)
        except Exception as e:  # noqa: BLE001
            warnings.append(f"PrivacyInfo.xcprivacy 해석 실패: {e}")
    frameworks: list[str] = []
    fw_dir = app / "Frameworks"
    if fw_dir.is_dir():
        for p in sorted(fw_dir.iterdir()):
            if (p.is_dir() and p.suffix == ".framework") or (p.is_file() and p.suffix == ".dylib"):
                frameworks.append(str(p))
    extensions: list[BundleInfo] = []
    broken: list[str] = []
    plugins_dir = app / "PlugIns"
    if not nested and plugins_dir.is_dir():
        for p in sorted(plugins_dir.iterdir()):
            if not (p.is_dir() and p.suffix == ".appex"):
                continue
            try:
                ext = load_bundle(p, None, source, nested=True)
            except BundleError as e:
                warnings.append(f"앱 확장 {p.name} 해석 실패: {e}")
                broken.append(f"PlugIns/{p.name} ({e})")
                continue
            ext.label = f"PlugIns/{p.name}"
            extensions.append(ext)
    return BundleInfo(
        app_dir=str(app), info_plist=info, executable=executable,
        entitlements=entitlements, entitlements_source=ent_source,
        mobileprovision=profile, privacy_manifest=manifest, frameworks=frameworks,
        code_dylibs=[str(p) for p in sorted(app.glob("*.dylib")) if p.is_file()],
        info_plist_path=str(info_path) if info_path.is_file() else None,
        mobileprovision_path=str(mp_path) if mp_path.is_file() else None,
        privacy_manifest_path=str(pm_path) if pm_path.is_file() else None,
        source=source, warnings=warnings, extensions=extensions, broken_extensions=broken,
    )


def resolve_bundle(ctx: CheckContext) -> BundleInfo:
    """target.app_dir 또는 target.ipa 에서 .app 번들을 찾아 BundleInfo 를 돌려준다.

    전제 조건 미충족(플랫폼 불일치, 입력 미설정)은 BundleError(kind="skip"),
    설정된 경로가 없거나 추출·해석에 실패하면 BundleError(kind="error").
    """
    target = ctx.target
    if target.platform != "ios":
        raise BundleError("iOS 대상에서만 수행", "skip")
    if target.app_dir:
        root = Path(str(target.app_dir))
        if not root.is_dir():
            raise BundleError(f"target.app_dir 경로가 존재하지 않음: {root}", "error")
        app_dir, source = _locate_app(root), "app_dir"
    elif target.ipa:
        app_dir, source = _extract_ipa(ctx)
    else:
        raise BundleError("target.app_dir 또는 target.ipa 가 설정되지 않음", "skip")
    return load_bundle(app_dir, target.extra, source)


def _get_bundle(ctx: CheckContext) -> tuple[BundleInfo | None, CheckResult | None]:
    try:
        return resolve_bundle(ctx), None
    except BundleError as e:
        return None, (skipped(str(e)) if e.kind == "skip" else errored(str(e)))


def _safe(fn: Callable[[CheckContext, dict], Any]) -> Callable[[CheckContext, dict], Any]:
    """플러그인 내부 예외를 skip/error 결과로 변환한다 (번들 손상·Mach-O 해석 실패·예상 밖 예외를 엔진 밖으로 내보내지 않음)."""

    @functools.wraps(fn)
    def wrapper(ctx: CheckContext, params: dict) -> Any:
        try:
            return fn(ctx, params)
        except BundleError as e:
            return skipped(str(e)) if e.kind == "skip" else errored(str(e))
        except MachoError as e:
            return errored(f"Mach-O 해석 실패: {e}")
        except Exception as e:  # noqa: BLE001
            return errored(f"플러그인 내부 오류({fn.__name__}): {type(e).__name__}: {e}")

    return wrapper


def framework_binaries(bundle: BundleInfo, missing: list[str] | None = None) -> list[tuple[str, str]]:
    """Frameworks/*.framework/<CFBundleExecutable> 와 *.dylib 의 (상대 경로 라벨, 절대 경로) 목록.

    missing 을 주면 실행파일이 없는 프레임워크 디렉터리의 절대 경로를 채운다.
    """
    out: list[tuple[str, str]] = []
    for fw in bundle.frameworks:
        p = Path(fw)
        if p.is_file():
            out.append((bundle.relpath(str(p)), str(p)))
            continue
        name = p.stem
        info_path = p / "Info.plist"
        if info_path.is_file():
            try:
                name = str(load_plist(info_path).get("CFBundleExecutable") or name)
            except Exception:  # noqa: BLE001
                pass
        binary = p / name
        if binary.is_file():
            out.append((bundle.relpath(str(binary)), str(binary)))
        elif missing is not None:
            missing.append(str(p))
    return out


def profile_type(profile: dict[str, Any] | None) -> str:
    """프로비저닝 프로파일 유형: development / ad-hoc / enterprise / App Store."""
    if not profile:
        return "없음"
    if _truthy(profile.get("ProvisionsAllDevices")):
        return "enterprise"
    ent = profile.get("Entitlements") if isinstance(profile.get("Entitlements"), dict) else {}
    if profile.get("ProvisionedDevices"):
        return "development" if _truthy(ent.get("get-task-allow")) else "ad-hoc"
    return "App Store"


def _truthy(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    return str(v).strip().lower() in ("true", "yes", "1")


# --- Mach-O 해석 ----------------------------------------------------------------

FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
MH_PIE = 0x200000

LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO = 0x21
LC_VERSION_MIN_IPHONEOS = 0x25
LC_ENCRYPTION_INFO_64 = 0x2C
LC_BUILD_VERSION = 0x32
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_RPATH = 0x8000001C
LC_REEXPORT_DYLIB = 0x8000001F
LC_LOAD_UPWARD_DYLIB = 0x80000023

CPU_TYPE_ARM = 0xC
CPU_TYPE_ARM64 = 0x0100000C
CPU_TYPE_I386 = 0x7
CPU_TYPE_X86_64 = 0x01000007
CPU_SUBTYPE_MASK = 0x00FFFFFF

CANARY_SYMBOLS = (b"___stack_chk_fail", b"___stack_chk_guard")
ARC_SYMBOLS = (b"_objc_release",)
SWIFT_SYMBOLS = (b"_swift_release", b"_swift_retain")

# 코드 서명 (SuperBlob, 빅엔디언)
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSSLOT_ENTITLEMENTS = 5


class MachoError(ValueError):
    pass


@dataclass
class MachoArch:
    arch: str
    offset: int
    size: int
    is64: bool
    filetype: int
    flags: int
    pie: bool
    segments: list[str] = field(default_factory=list)
    cryptid: int | None = None         # LC_ENCRYPTION_INFO(_64) 없음 → None
    nsyms: int = 0
    strtab_size: int = 0
    stack_canary: bool = False
    arc: bool = False
    swift: bool = False
    restrict: bool = False
    dylibs: list[str] = field(default_factory=list)
    rpaths: list[str] = field(default_factory=list)
    uuid: str = ""
    min_os: str = ""
    cs_offset: int = 0                 # LC_CODE_SIGNATURE dataoff (슬라이스 기준), 없으면 0
    cs_size: int = 0

    @property
    def encrypted(self) -> bool:
        return bool(self.cryptid)

    def to_dict(self) -> dict[str, Any]:
        return {"arch": self.arch, "pie": self.pie, "stack_canary": self.stack_canary, "arc": self.arc,
                "swift": self.swift, "cryptid": self.cryptid, "restrict": self.restrict, "nsyms": self.nsyms,
                "segments": self.segments, "dylibs": self.dylibs, "rpaths": self.rpaths, "uuid": self.uuid,
                "min_os": self.min_os}


def _arch_name(cputype: int, cpusubtype: int) -> str:
    sub = cpusubtype & CPU_SUBTYPE_MASK
    if cputype == CPU_TYPE_ARM64:
        return "arm64e" if sub == 2 else "arm64"
    if cputype == CPU_TYPE_ARM:
        return {9: "armv7", 11: "armv7s", 12: "armv7k"}.get(sub, "arm")
    if cputype == CPU_TYPE_X86_64:
        return "x86_64"
    if cputype == CPU_TYPE_I386:
        return "i386"
    return f"cputype 0x{cputype:x}"


def _cstr(data: bytes, start: int, end: int) -> str:
    raw = data[start:end].split(b"\0", 1)[0]
    return raw.decode("utf-8", "replace")


def _version(v: int) -> str:
    return f"{(v >> 16) & 0xFFFF}.{(v >> 8) & 0xFF}.{v & 0xFF}"


def _parse_slice(data: Any, offset: int, size: int) -> MachoArch:
    """thin Mach-O 슬라이스 해석. 손상된 load command 는 길이 검사로 건너뛰거나 해석을 멈춘다 (struct.error 없음)."""
    if offset + 28 > len(data):
        raise MachoError("Mach-O 헤더를 읽을 수 없음 (파일 크기 부족)")
    magic_le = struct.unpack_from("<I", data, offset)[0]
    if magic_le == MH_MAGIC_64:
        end, is64 = "<", True
    elif magic_le == MH_CIGAM_64:
        end, is64 = ">", True
    elif magic_le == MH_MAGIC:
        end, is64 = "<", False
    elif magic_le == MH_CIGAM:
        end, is64 = ">", False
    else:
        raise MachoError(f"Mach-O 매직 불일치: 0x{magic_le:08x}")
    header_size = 32 if is64 else 28
    _magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(end + "IiIIIII", data, offset)
    arch = MachoArch(arch=_arch_name(cputype, cpusubtype), offset=offset, size=size, is64=is64,
                     filetype=filetype, flags=flags, pie=bool(flags & MH_PIE))
    limit = min(len(data), offset + size) if size else len(data)
    pos = offset + header_size
    strtab: bytes = b""
    for _ in range(ncmds):
        if pos + 8 > limit:
            break
        cmd, cmdsize = struct.unpack_from(end + "II", data, pos)
        if cmdsize < 8 or pos + cmdsize > limit:
            break
        if cmd in (LC_SEGMENT, LC_SEGMENT_64) and cmdsize >= 24:
            name = _cstr(data, pos + 8, pos + 24)
            arch.segments.append(name)
            if name == "__RESTRICT":
                arch.restrict = True
        elif cmd == LC_SYMTAB and cmdsize >= 24:
            _symoff, nsyms, stroff, strsize = struct.unpack_from(end + "IIII", data, pos + 8)
            arch.nsyms = nsyms
            arch.strtab_size = strsize
            s0 = offset + stroff
            if 0 <= s0 < len(data):
                strtab = bytes(data[s0:min(len(data), s0 + strsize)])
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and cmdsize >= 20:
            _cryptoff, _cryptsize, cryptid = struct.unpack_from(end + "III", data, pos + 8)
            arch.cryptid = cryptid
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB, LC_ID_DYLIB) and cmdsize >= 12:
            name_off = struct.unpack_from(end + "I", data, pos + 8)[0]
            if 8 <= name_off < cmdsize:
                arch.dylibs.append(_cstr(data, pos + name_off, pos + cmdsize))
        elif cmd == LC_RPATH and cmdsize >= 12:
            name_off = struct.unpack_from(end + "I", data, pos + 8)[0]
            if 8 <= name_off < cmdsize:
                arch.rpaths.append(_cstr(data, pos + name_off, pos + cmdsize))
        elif cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            arch.cs_offset, arch.cs_size = struct.unpack_from(end + "II", data, pos + 8)
        elif cmd == LC_UUID and cmdsize >= 24:
            raw = bytes(data[pos + 8:pos + 24]).hex().upper()
            arch.uuid = f"{raw[:8]}-{raw[8:12]}-{raw[12:16]}-{raw[16:20]}-{raw[20:]}"
        elif cmd == LC_VERSION_MIN_IPHONEOS and cmdsize >= 16:
            arch.min_os = _version(struct.unpack_from(end + "I", data, pos + 8)[0])
        elif cmd == LC_BUILD_VERSION and cmdsize >= 20:
            _platform, minos = struct.unpack_from(end + "II", data, pos + 8)
            arch.min_os = _version(minos)
        pos += cmdsize
    if strtab:
        names = set(strtab.split(b"\0"))
        arch.stack_canary = any(s in names for s in CANARY_SYMBOLS)
        arch.arc = any(s in names for s in ARC_SYMBOLS)
        arch.swift = any(s in names for s in SWIFT_SYMBOLS)
    return arch


def parse_macho(data: Any) -> list[MachoArch]:
    """Mach-O(thin 또는 fat) 바이트(bytes 또는 mmap)를 해석해 아키텍처별 정보를 돌려준다.

    fat 바이너리에서 손상된 슬라이스는 건너뛰고 유효한 슬라이스만 돌려준다 (모두 손상이면 MachoError).
    """
    try:
        return _parse_macho(data)
    except struct.error as e:
        raise MachoError(f"Mach-O 구조 손상 (load command 해석 실패): {e}") from e


def _parse_macho(data: Any) -> list[MachoArch]:
    if len(data) < 28:
        raise MachoError("Mach-O 형식이 아님 (파일 크기 부족)")
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be in (FAT_MAGIC, FAT_MAGIC_64):
        nfat = struct.unpack_from(">I", data, 4)[0]
        arches: list[MachoArch] = []
        errors: list[str] = []
        pos = 8
        for i in range(min(nfat, 32)):
            if magic_be == FAT_MAGIC:
                if pos + 20 > len(data):
                    break
                _ct, _cs, off, size, _align = struct.unpack_from(">iIIII", data, pos)
                pos += 20
            else:
                if pos + 32 > len(data):
                    break
                _ct, _cs, off, size, _align, _res = struct.unpack_from(">iIQQII", data, pos)
                pos += 32
            if off + 28 > len(data):
                errors.append(f"슬라이스 {i}: 오프셋 {off} 이 파일 범위를 벗어남")
                continue
            try:
                arches.append(_parse_slice(data, off, size))
            except (MachoError, struct.error) as e:
                errors.append(f"슬라이스 {i}: {e}")
        if not arches:
            raise MachoError("fat 바이너리에 유효한 슬라이스가 없음" + (f" ({errors[0]})" if errors else ""))
        return arches
    return [_parse_slice(data, 0, len(data))]


def parse_macho_file(path: str) -> list[MachoArch]:
    key = _file_key(path)
    hit, value = _cache_get(_MACHO_CACHE, key)
    if hit:
        return value
    with _build_lock(key):
        hit, value = _cache_get(_MACHO_CACHE, key)
        if hit:
            return value
        with _mapped(path) as data:
            arches = parse_macho(data)
        _cache_put(_MACHO_CACHE, key, arches)
    return arches


# --- 바이너리 문자열 ------------------------------------------------------------

MIN_STRING_LEN = 4
_STRINGS_CHUNK = 8 * 1024 * 1024
_STRINGS_TAIL = 64 * 1024
# strings(1) 의미론: 출력 가능 ASCII(탭 포함)와 올바른 UTF-8 문자의 연속. UTF-8 로 해석되지 않는 바이트(U+FFFD 로 대체),
# 제어 문자(개행 포함), DEL, C1 제어 문자는 구분자.
_STRING_RUN_RX = re.compile(r"[^\x00-\x08\x0a-\x1f\x7f-\x9f�]{4,}")


def _runs(data: bytes, min_len: int) -> Iterator[str]:
    text = data.decode("utf-8", "replace")
    if min_len <= MIN_STRING_LEN:
        for m in _STRING_RUN_RX.finditer(text):
            yield m.group(0)
    else:
        for m in _STRING_RUN_RX.finditer(text):
            if len(m.group(0)) >= min_len:
                yield m.group(0)


def _chunks(data: Any) -> Iterator[bytes]:
    """bytes 또는 mmap 을 청크로 나눈다. 문자열이 경계에서 끊기지 않도록 마지막 NUL 뒤 부분을 다음 청크로 넘긴다."""
    size = len(data)
    if size <= _STRINGS_CHUNK:
        yield bytes(data)
        return
    carry = b""
    pos = 0
    while pos < size:
        buf = carry + bytes(data[pos:pos + _STRINGS_CHUNK])
        pos += _STRINGS_CHUNK
        if pos >= size:
            yield buf
            return
        cut = buf.rfind(b"\0", max(0, len(buf) - _STRINGS_TAIL))
        if cut < 0:
            cut = len(buf) - 4
        yield buf[:cut + 1]
        carry = buf[cut + 1:]


def iter_strings(data: Any, min_len: int = MIN_STRING_LEN) -> Iterator[str]:
    """bytes 또는 mmap 에서 strings(1) 방식으로 문자열을 차례로 돌려준다 (UTF-8 해석, 길이 min_len 이상)."""
    min_len = max(min_len, MIN_STRING_LEN)
    for chunk in _chunks(data):
        yield from _runs(chunk, min_len)


def extract_strings(data: Any, min_len: int = MIN_STRING_LEN) -> list[str]:
    """바이트에서 strings(1) 방식으로 뽑은 고유 문자열 목록 (순서 유지, UTF-8 해석, 길이 min_len 이상)."""
    return list(dict.fromkeys(iter_strings(data, min_len)))


# PEM 개인키의 첫 줄: DER 의 SEQUENCE 로 시작하는 base64, OpenSSH 형식, 암호화된 키의 속성
_KEY_BODY_RX = re.compile(r"[ \t]{0,40}(?:MI[IGH][A-Za-z0-9+/]{13}|M[A-H][A-Za-z0-9+/]CAQ|b3BlbnNzaC1rZXkt|Proc-Type:)")


def _build_strings_text(path: str) -> str:
    """바이너리 파일의 고유 문자열을 개행으로 이은 텍스트.

    파일은 mmap 으로 청크 단위 처리하고, 중복 제거는 해시 집합으로 하여 문자열 객체 전체를 동시에 메모리에 두지 않는다
    (결과 텍스트만 유지). PEM 머리글은 본문과 이어져 있어야 키로 확인되므로, 키 해석 코드의 같은 머리글이 앞에 있었어도 본문 앞에 다시 둔다.
    """
    parts: list[str] = []
    seen: set[int] = set()
    header = ""                                       # 직전 문자열이 이미 나온 PEM 머리글이면 그 값
    with _mapped(path) as data:
        for chunk in _chunks(data):
            fresh: list[str] = []
            for s in _runs(chunk, MIN_STRING_LEN):
                h = hash(s)
                if h in seen:
                    header = s if s.startswith("-----BEGIN ") else ""
                    continue
                seen.add(h)
                if header and _KEY_BODY_RX.match(s):
                    fresh.append(header)
                header = ""
                fresh.append(s)
            if fresh:
                parts.append("\n".join(fresh))
    return "\n".join(parts)


def _strings_cache_put(key: Any, text: str) -> None:
    with _CACHE_LOCK:
        _STRINGS_CACHE[key] = text
        _STRINGS_CACHE.move_to_end(key)
        while len(_STRINGS_CACHE) > 1 and sum(len(v) for v in _STRINGS_CACHE.values()) > _STRINGS_CACHE_BUDGET:
            _STRINGS_CACHE.popitem(last=False)


def _strings_text(path: str) -> str:
    """바이너리의 고유 문자열을 개행으로 이은 텍스트 (총량 한도 LRU 캐시, 같은 파일은 한 번만 해석)."""
    key = _file_key(path)
    hit, value = _cache_get(_STRINGS_CACHE, key)
    if hit:
        return value
    with _build_lock(key):
        hit, value = _cache_get(_STRINGS_CACHE, key)
        if hit:
            return value
        text = _build_strings_text(path)
        _strings_cache_put(key, text)
    return text


def _compile(patterns: list[Any]) -> list[tuple[re.Pattern, str]]:
    out: list[tuple[re.Pattern, str]] = []
    for p in patterns:
        if isinstance(p, str):
            out.append((re.compile(p, re.M), p))
        else:
            flags = re.M | (re.I if "i" in str(p.get("flags", "")) else 0)
            out.append((re.compile(p["regex"], flags), p.get("desc") or p["regex"]))
    return out


def _printable(s: str, limit: int = 160) -> str:
    s = "".join(ch if ch.isprintable() else "." for ch in s.strip())
    return s[:limit]


def _excerpt(frag: str, start: int, end: int, limit: int = 160, context: int = 60) -> str:
    """증적용 발췌. 짧은 문자열은 전체, 긴 문자열은 일치 구간(start..end) 주변만 보여준다."""
    if len(frag) <= limit:
        return _printable(frag, limit)
    s = max(0, start - context)
    e = min(len(frag), s + limit)
    window = "".join(ch if ch.isprintable() else "." for ch in frag[s:e])
    return ("..." if s > 0 else "") + window + ("..." if e < len(frag) else "")


def grep_strings(text: str, compiled: list[tuple[re.Pattern, str]]) -> list[tuple[int, str, str, tuple[int, int]]]:
    """개행으로 이은 문자열 텍스트에서 패턴별 일치를 찾는다.

    반환: [(위치, 문자열, 설명, (문자열 내 일치 시작, 끝))] (문자열당 1건).
    """
    claimed: set[int] = set()
    found: list[tuple[int, str, str, tuple[int, int]]] = []
    for rx, desc in compiled:
        for m in rx.finditer(text):
            s = text.rfind("\n", 0, m.start()) + 1
            if s in claimed:
                continue
            e = text.find("\n", m.end())
            e = len(text) if e < 0 else e
            frag = text[s:e]
            span = (m.start() - s, min(m.end(), e) - s)
            if "\n" in m.group(0):
                inner = rx.search(frag)
                if not inner:
                    continue
                span = (inner.start(), inner.end())
            claimed.add(s)
            found.append((s, frag, desc, span))
    found.sort(key=lambda t: t[0])
    return found


def debug_dylibs(arches: Iterable[MachoArch]) -> list[str]:
    """실행 파일이 링크하는 <이름>.debug.dylib 이름. Xcode 16 이후 디버그 빌드는 앱 코드를 여기에 두고 실행 파일은 껍데기로 남긴다."""
    return sorted({d.rsplit("/", 1)[-1] for a in arches for d in a.dylibs if d.endswith(".debug.dylib")})


def _debug_build_state(bundle: BundleInfo) -> tuple[list[str], list[str]]:
    """디버그 빌드의 앱 코드 라이브러리: (있는 파일의 라벨, 읽을 수 없는 것과 이유). 앱 확장을 포함한다."""
    present: list[str] = []
    unread: list[str] = []
    for part in [bundle, *bundle.extensions]:
        names = {Path(p).name for p in part.code_dylibs}
        for path in part.code_dylibs:
            label = bundle.relpath(path)
            if path.endswith(".debug.dylib"):
                present.append(label)
            try:
                parse_macho_file(path)
            except (MachoError, OSError) as e:
                unread.append(f"{label} (Mach-O 해석 실패: {e})")
        try:
            linked = debug_dylibs(parse_macho_file(part.executable)) if part.executable else []
        except (MachoError, OSError):
            linked = []
        unread += [f"{bundle.relpath(str(Path(part.app_dir) / name))} (파일 없음)" for name in linked if name not in names]
    return present, unread


def extension_binaries(bundle: BundleInfo) -> list[tuple[str, str]]:
    """PlugIns/*.appex 앱 확장의 실행파일과 확장 내부 Frameworks 바이너리의 (주 번들 기준 상대 경로 라벨, 절대 경로) 목록.

    라벨 예: PlugIns/Share.appex/Share, PlugIns/Share.appex/Frameworks/Kit.framework/Kit
    """
    out: list[tuple[str, str]] = []
    for ext in bundle.extensions:
        if ext.executable:
            out.append((bundle.relpath(ext.executable), ext.executable))
        out += [(bundle.relpath(path), path) for path in ext.code_dylibs]
        out += [(bundle.relpath(path), path) for _label, path in framework_binaries(ext)]
    return out


def secondary_binaries(bundle: BundleInfo) -> list[tuple[str, str]]:
    """주 실행파일 외의 점검 대상 바이너리: Frameworks 바이너리 + 앱 확장(PlugIns) 바이너리."""
    return framework_binaries(bundle) + extension_binaries(bundle)


def embedded_frameworks(bundle: BundleInfo) -> tuple[list[tuple[str, str]], list[str]]:
    """앱과 앱 확장의 Frameworks 바이너리 (주 번들 기준 상대 경로 라벨, 절대 경로)와 실행파일이 없는 프레임워크의 라벨."""
    missing: list[str] = []
    found = [path for part in [bundle, *bundle.extensions] for _label, path in framework_binaries(part, missing)]
    return [(bundle.relpath(p), p) for p in found], [bundle.relpath(p) for p in missing]


def scan_targets(bundle: BundleInfo, scope: str = SCOPE_ALL) -> list[tuple[str, str]]:
    """점검 대상 바이너리 (라벨, 경로). scope=main 은 주 실행파일(CFBundleExecutable)과 번들 루트의 dylib(디버그 빌드의 앱 코드)만,
    all 은 Frameworks 바이너리와 앱 확장(PlugIns/*.appex 실행파일·확장 내부 Frameworks) 포함."""
    targets: list[tuple[str, str]] = []
    if bundle.executable:
        targets.append((bundle.relpath(bundle.executable), bundle.executable))
    targets += [(bundle.relpath(path), path) for path in bundle.code_dylibs]
    if scope != SCOPE_MAIN:
        targets += secondary_binaries(bundle)
    return targets


def _framework_id(bundle: BundleInfo, label: str) -> str:
    """내장 프레임워크의 번들 ID. .framework 가 아니거나 Info.plist 를 읽지 못하면 빈 문자열."""
    folder = Path(bundle.app_dir) / Path(label).parent
    if folder.suffix != ".framework":
        return ""
    try:
        info = plistlib.loads((folder / "Info.plist").read_bytes())
    except Exception:  # noqa: BLE001 - Info.plist 없는 프레임워크, 손상된 plist
        return ""
    return str(info.get("CFBundleIdentifier") or "") if isinstance(info, dict) else ""


def is_embedded_library(bundle: BundleInfo, label: str) -> bool:
    """라벨이 외부 라이브러리로 볼 내장 프레임워크·dylib 인지.

    주 실행파일·앱 확장 실행파일과, 번들 ID 의 회사 구간이 앱과 같은 자체 모듈(com.acme.shop 과 com.acme.ShopSecurity),
    Flutter 앱 코드(App.framework)는 앱 코드로 본다.
    """
    if "/Frameworks/" not in f"/{label}":
        return False
    if label.endswith("App.framework/App"):
        return False
    ident = _framework_id(bundle, label)
    if not ident or not bundle.bundle_id:
        return True
    return not (ident.startswith(f"{bundle.bundle_id}.") or code_scope.is_own_module(bundle.bundle_id, ident))


# 이름으로 알 수 있는 공개 라이브러리. CocoaPods 는 번들 ID 를 org.cocoapods.<이름> 으로 바꾸므로 자체 Pod 와 ID 로 구분되지 않는다
_KNOWN_FRAMEWORK_RX = re.compile(
    r"(?:AFNetworking|Alamofire|CocoaLumberjack|Crashlytics|CryptoSwift|FBLPromises|FBSDK\w+|Firebase\w*|FMDB|GRDB|GTMSessionFetcher\w*|"
    r"GoogleDataTransport|GoogleUtilities|KeychainAccess|Kingfisher|Lottie|Masonry|Moya|ObjectMapper|openssl|OpenSSL|PromiseKit|Realm|"
    r"RealmSwift|RxCocoa|RxRelay|RxSwift|SDWebImage\w*|SnapKit|SQLCipher|Starscream|SwiftyJSON|TrustKit|hermes|nanopb)")
_SWIFT_RUNTIME_RX = re.compile(r"libswift\w+\.dylib")            # Apple 이 배포하는 Swift 런타임 (최소 iOS 12.2 미만 앱에 내장)
_APP_CODE_FRAMEWORKS = ("UnityFramework",)                        # 제공사 ID 를 쓰지만 IL2CPP 로 변환한 앱 코드가 들어 있는 프레임워크


def framework_origin(bundle: BundleInfo, label: str) -> str:
    """내장 프레임워크·dylib 의 출처: app(자체 모듈) | library(알려진 외부 라이브러리) | unknown(구분할 근거 없음)."""
    name = label.rsplit("/", 1)[-1]
    if name in _APP_CODE_FRAMEWORKS or not is_embedded_library(bundle, label):
        return "app"
    if _SWIFT_RUNTIME_RX.fullmatch(name) or _KNOWN_FRAMEWORK_RX.fullmatch(name):
        return "library"
    path = _framework_id(bundle, label).lower().replace(".", "/") + "/"
    return code_scope.package_origin(path, code_scope.app_prefixes(bundle.bundle_id), code_scope.shared_vendors(bundle.bundle_id))


def scan_binaries(bundle: BundleInfo, patterns: list[Any], max_hits: int = 50, scope: str = SCOPE_ALL,
                  per_binary: dict[str, int] | None = None, unread: list[str] | None = None) -> tuple[list[str], dict[str, int], list[str]]:
    """대상 바이너리(scan_targets)에서 패턴 일치를 찾는다. 반환: (증적, 설명별 건수, 검사 바이너리 라벨).

    증적 한 줄은 `[설명] <바이너리>: <발췌>` 형식이며, 발췌는 원문이다. per_binary 를 주면 바이너리별 일치 수를,
    unread 를 주면 읽지 못했거나 암호화되어 문자열을 확인할 수 없는 바이너리를 채운다.
    """
    compiled = _compile(patterns)
    hits: list[str] = []
    counts: dict[str, int] = {}
    labels: list[str] = []
    for label, path in scan_targets(bundle, scope):
        try:
            text = _strings_text(path)
        except OSError as e:
            if unread is not None:
                unread.append(f"{label} (읽기 실패: {e.strerror or e})")
            continue
        labels.append(label)
        if unread is not None and _is_encrypted(path):
            unread.append(f"{label} (FairPlay 암호화)")
        for _pos, frag, desc, (ms, me) in grep_strings(text, compiled):
            counts[desc] = counts.get(desc, 0) + 1
            if per_binary is not None:
                per_binary[label] = per_binary.get(label, 0) + 1
            if len(hits) < max_hits:
                hits.append(f"[{desc}] {label}: {_excerpt(frag, ms, me)}")
    return hits, counts, labels


def _linked_frameworks(bundle: BundleInfo, scope: str, names: Iterable[str]) -> list[str]:
    """점검 대상 바이너리가 링크한 시스템 프레임워크 중 names 에 있는 것 ('WebKit (App)'). 읽지 못한 바이너리는 unread 가 따로 알린다."""
    wanted = {str(n) for n in names}
    found: dict[str, dict[str, None]] = {}
    for label, path in scan_targets(bundle, scope) if wanted else ():
        try:
            arches = parse_macho_file(path)
        except (MachoError, OSError):
            continue
        for dylib in (d for a in arches for d in a.dylibs):
            name = dylib.rsplit("/", 1)[-1]
            if name in wanted and f"/{name}.framework/" in dylib:
                found.setdefault(name, {})[label] = None
    return [f"{name} ({code_scope.shorten(list(labels), 3)})" for name, labels in found.items()]


def _is_encrypted(path: str) -> bool:
    try:
        arches = parse_macho_file(path)
    except (MachoError, OSError):
        return False
    return bool(arches) and all(a.encrypted for a in arches)


def scope_line(scope: str, labels: list[str], excluded: int = 0, excluded_label: str = "Frameworks 바이너리") -> str:
    """증적용 점검 범위 표기: '범위: 메인 실행 파일 (...)' 또는 '범위: 전체 바이너리 N개 (...)'."""
    if scope == SCOPE_MAIN:
        main = labels[0] if labels else "-"
        note = f"; {excluded_label} {excluded}개 제외" if excluded else ""
        return f"범위: 메인 실행 파일 ({main}{note})"
    shown = ", ".join(labels[:6]) + (f" 외 {len(labels) - 6}개" if len(labels) > 6 else "")
    return f"범위: 전체 바이너리 {len(labels)}개 ({shown or '-'})"


# ios.binary_strings 가 체크리스트 요약에 판단 절(→)이 없을 때 덧붙이는 기본 판단 절 (checks.base.ensure_judgement 로 적용)
BIN_PRESENT_JUDGEMENT = "실제 동작은 동적 점검으로 확인"
BIN_PRESENT_NOTE = "이름의 존재만 확인한 보조 근거: 정적 링크된 SDK 의 문자열과 앱 자체 구현이 구분되지 않음"
BIN_MISSING_JUDGEMENT = "미구현 가능성, 동적 점검으로 확인"
BIN_REVIEW_JUDGEMENT = "사용 문맥 수동 확인"
BIN_FAIL_JUDGEMENT = "취약 패턴 존재, 해당 구현 확인"
BIN_ABSENT_JUDGEMENT = "정적 분석 범위에서 해당 위험 미확인"


# --- 공통 표현 ------------------------------------------------------------------

def _compact(v: Any, limit: int = 120) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (list, tuple)):
        s = ", ".join(_compact(x, limit) for x in v)
    elif isinstance(v, dict):
        s = json.dumps(v, ensure_ascii=False, default=str)
    elif isinstance(v, bytes):
        s = f"<{len(v)} bytes>"
    else:
        s = str(v)
    return s if len(s) <= limit else s[:limit - 3] + "..."


def _tls_below_12(v: Any) -> bool:
    m = re.match(r"TLSv?(\d+)(?:\.(\d+))?", str(v))
    if not m:
        return False
    major, minor = int(m.group(1)), int(m.group(2) or 0)
    return (major, minor) < (1, 2)


# --- 앱 확장(PlugIns) 결과 집계 ------------------------------------------------------

_STATUS_ORDER = {"fail": 0, "review": 1, "error": 2, "pass": 3}   # 엔진 _aggregate 와 같은 우선순위 (최악 상태)


def _with_extensions(main: CheckResult, bundle: BundleInfo,
                     evaluate: Callable[[BundleInfo], CheckResult | str | None]) -> CheckResult:
    """주 번들 결과에 앱 확장(PlugIns/*.appex) 결과를 병합한다.

    확장별 결과의 요약·증적을 라벨("PlugIns/X.appex: ...")과 함께 덧붙이고 최악 상태로 집계한다. 확장 상태가 주 번들보다
    나쁘면 요약은 그 확장의 요약(라벨 포함)으로 바꾼다. evaluate 가 문자열을 돌려주면 증적 한 줄만 남기고(상태 불변),
    None 이면 건너뛴다. 결과 data["extensions"] 에 확장별 {status, summary, ...data} 를 둔다.
    """
    if not bundle.extensions:
        return main
    ev = list(main.evidence)
    results: list[tuple[str, CheckResult]] = []
    ext_data: dict[str, Any] = {}
    for ext in bundle.extensions:
        r = evaluate(ext)
        if r is None:
            continue
        if isinstance(r, str):
            ev.append(f"{ext.label}: {r}")
            continue
        results.append((ext.label, r))
        ev.append(f"{ext.label}: {r.summary}")
        ev += [f"{ext.label}: {line}" for line in r.evidence]
        ext_data[ext.label] = {"status": r.status, "summary": r.summary, **r.data}
    status, summary = main.status, main.summary
    if results:
        worst_label, worst = min(results, key=lambda t: _STATUS_ORDER.get(t[1].status, 9))
        if _STATUS_ORDER.get(worst.status, 9) < _STATUS_ORDER.get(status, 9):
            status, summary = worst.status, f"{worst_label}: {worst.summary}"
    data = dict(main.data)
    if ext_data:
        data["extensions"] = ext_data
    return CheckResult(status=status, summary=summary, evidence=ev, data=data)


# --- 플러그인: Info.plist -------------------------------------------------------

# 이 키 중 하나라도 존재하면 iOS 10 이상에서 NSAllowsArbitraryLoads 값은 무시된다 (Apple NSAppTransportSecurity 문서)
ATS_OVERRIDE_KEYS = ("NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia", "NSAllowsLocalNetworking")


def _min_os_major(info: dict[str, Any]) -> int | None:
    m = re.match(r"\s*(\d+)", str(info.get("MinimumOSVersion") or ""))
    return int(m.group(1)) if m else None


def _ats_findings(info: dict[str, Any]) -> tuple[list[str], list[str], list[str], dict[str, Any]] | None:
    """Info.plist 의 ATS 설정 평가. 반환: (fails, reviews, 정보 줄, data) / NSAppTransportSecurity 키가 없으면 None."""
    ats = info.get("NSAppTransportSecurity")
    if ats is not None and not isinstance(ats, dict):
        return [], [f"NSAppTransportSecurity 값 형식 오류({type(ats).__name__}) → 적용되는 ATS 설정 확인 불가"], [], {"ats": {}, "exception_domains": []}
    if not ats:
        return None
    fails: list[str] = []
    reviews: list[str] = []
    notes: list[str] = []
    if _truthy(ats.get("NSAllowsArbitraryLoads")):
        override = [k for k in ATS_OVERRIDE_KEYS if k in ats]
        min_os = _min_os_major(info)
        if override and (min_os is None or min_os >= 10):
            notes.append(f"NSAllowsArbitraryLoads=true → iOS 10 이상에서 무시됨 (iOS 9 전용; {', '.join(override)} 존재 시 세부 키만 적용, "
                         f"MinimumOSVersion {info.get('MinimumOSVersion') or '미지정'})")
        else:
            fails.append("NSAllowsArbitraryLoads=true → 모든 도메인에 대해 ATS 비활성화 (평문 HTTP·취약 TLS 허용)")
    if _truthy(ats.get("NSAllowsArbitraryLoadsInWebContent")):
        reviews.append("NSAllowsArbitraryLoadsInWebContent=true → WebView 콘텐츠에 한해 ATS 예외, 로드 콘텐츠 출처 확인")
    if _truthy(ats.get("NSAllowsArbitraryLoadsForMedia")):
        reviews.append("NSAllowsArbitraryLoadsForMedia=true → 미디어 로드에 한해 ATS 예외, 미디어 출처 확인")
    if _truthy(ats.get("NSAllowsLocalNetworking")):
        notes.append("NSAllowsLocalNetworking=true (로컬 네트워크 통신에 한해 ATS 예외)")
    domains = ats.get("NSExceptionDomains")
    domains = domains if isinstance(domains, dict) else {}
    for dom, cfg in domains.items():
        if not isinstance(cfg, dict):
            reviews.append(f"예외 도메인 {dom}: 설정 형식 오류({type(cfg).__name__}) → 적용되는 예외 확인 불가")
            continue
        if _truthy(cfg.get("NSExceptionAllowsInsecureHTTPLoads")) or _truthy(cfg.get("NSThirdPartyExceptionAllowsInsecureHTTPLoads")):
            fails.append(f"예외 도메인 {dom}: NSExceptionAllowsInsecureHTTPLoads=true → 평문 HTTP 통신 허용")
        tls = cfg.get("NSExceptionMinimumTLSVersion") or cfg.get("NSThirdPartyExceptionMinimumTLSVersion")
        if tls and _tls_below_12(tls):
            fails.append(f"예외 도메인 {dom}: NSExceptionMinimumTLSVersion={tls} → TLS 1.2 미만 협상 허용")
        elif tls and not re.match(r"TLSv?1\.[23]$", str(tls)):
            reviews.append(f"예외 도메인 {dom}: NSExceptionMinimumTLSVersion={tls} → 알 수 없는 값, 적용되는 최소 버전 확인 필요")
        elif tls:
            notes.append(f"예외 도메인 {dom}: NSExceptionMinimumTLSVersion={tls}")
        fs = cfg.get("NSExceptionRequiresForwardSecrecy", cfg.get("NSThirdPartyExceptionRequiresForwardSecrecy"))
        if fs is not None and not _truthy(fs):
            reviews.append(f"예외 도메인 {dom}: NSExceptionRequiresForwardSecrecy=false → 전방향 비밀성 미보장 암호 스위트 허용")
        if _truthy(cfg.get("NSIncludesSubdomains")):
            notes.append(f"예외 도메인 {dom}: NSIncludesSubdomains=true (하위 도메인 포함)")
        if "NSRequiresCertificateTransparency" in cfg:
            notes.append(f"예외 도메인 {dom}: NSRequiresCertificateTransparency={_compact(cfg.get('NSRequiresCertificateTransparency'))}")
    pinned = ats.get("NSPinnedDomains")
    if isinstance(pinned, dict) and pinned:
        notes.append(f"NSPinnedDomains 선언 {len(pinned)}개: {', '.join(list(pinned)[:5])} (ATS 인증서 피닝)")
    data = {"ats": {k: v for k, v in ats.items() if k != "NSExceptionDomains"}, "exception_domains": list(domains)}
    return fails, reviews, notes, data


@register("ios.plist_ats", "Info.plist 의 App Transport Security(ATS) 완화 설정 (앱 확장 Info.plist 포함)", ("ios",))
@_safe
def plist_ats(ctx: CheckContext, params: dict) -> Any:
    bundle, r = _get_bundle(ctx)
    if r:
        return r
    main = _ats_findings(bundle.info_plist)
    if bundle.info_plist_path is None:
        return review("Info.plist 없음, ATS 설정 확인 불가 → 원본 IPA 의 .app 번들로 재점검", list(bundle.warnings), ats={}, exception_domains=[])
    if main is None:
        fails, reviews, notes = [], [], []
        data: dict[str, Any] = {"ats": {}, "exception_domains": []}
    else:
        fails, reviews, notes, data = list(main[0]), list(main[1]), list(main[2]), dict(main[3])
    ext_data: dict[str, Any] = {}
    reviews += [f"앱 확장 해석 실패: {b} → 확장의 ATS 설정 확인 불가" for b in bundle.broken_extensions]
    for ext in bundle.extensions:
        found = _ats_findings(ext.info_plist)
        if ext.info_plist_path is None:
            reviews.append(f"{ext.label}: Info.plist 없음 → 확장의 ATS 설정 확인 불가")
            continue
        if found is None:
            notes.append(f"{ext.label}: NSAppTransportSecurity 키 없음 (ATS 기본값 적용)")
            ext_data[ext.label] = {}
            continue
        fails += [f"{ext.label}: {x}" for x in found[0]]
        reviews += [f"{ext.label}: {x}" for x in found[1]]
        notes += [f"{ext.label}: {x}" for x in found[2]]
        ext_data[ext.label] = found[3]["ats"]
    if ext_data:
        data["extensions"] = ext_data
    ev = fails + reviews + notes
    local = [label for label, ats in [("앱", data["ats"]), *ext_data.items()] if _truthy(ats.get("NSAllowsLocalNetworking"))]
    state = f"로컬 네트워크 예외만 허용(NSAllowsLocalNetworking=true: {', '.join(local)})" if local else "ATS 완화 설정 없음"
    note = None if fails or reviews else code_scope.dart_network_note(ctx.target)
    if note:
        return supported(f"{state} → 플랫폼 통신에만 적용, Dart 통신은 트래픽 점검으로 확정", ev + [note], **data)
    if main is None and not fails and not reviews:
        return passed(f"{state} → 그 밖의 통신은 ATS 기본값(HTTPS·TLS 1.2 이상) 적용" if local else "NSAppTransportSecurity 미설정 → ATS 기본값(HTTPS·TLS 1.2 이상) 적용",
                      ["Info.plist: NSAppTransportSecurity 키 없음"] + notes, **data)
    if fails:
        return failed(f"ATS 완화 설정 {len(fails)}건 → 평문 HTTP 또는 TLS 1.2 미만 통신 허용", ev, **data)
    if reviews:
        unread = [x for x in reviews if x.endswith(("확인 불가", "확인 필요"))]
        if len(unread) == len(reviews):
            return review(f"ATS 설정을 해석하지 못한 항목 {len(unread)}건 → 해당 Info.plist 값 수동 확인", ev, **data)
        return review(f"ATS 부분 예외 {len(reviews)}건 → 예외 범위와 로드 콘텐츠 출처 확인", ev, **data)
    count = len(data["exception_domains"])
    return passed(f"{state} → " + (f"그 밖의 통신은 기본 보호(HTTPS·TLS 1.2 이상) 적용 (예외 도메인 {count}개)" if local else
                                   f"기본 보호(HTTPS·TLS 1.2 이상) 적용 (예외 도메인 {count}개, 보안 완화 없음)"),
                  ev or ["NSAppTransportSecurity 설정에 완화 항목 없음"], **data)


GENERIC_SCHEMES = {"http", "https", "file", "tel", "mailto", "sms", "ftp", "ftps", "ws", "wss"}
# 다른 앱의 데이터나 호출을 받지 않는 앱 확장 지점. 그 밖의 확장(공유·동작·키보드·파일 제공자·Siri 등)은 외부 진입점이다
CLOSED_EXTENSION_POINTS = {"com.apple.widgetkit-extension", "com.apple.widget-extension", "com.apple.usernotifications.service",
                           "com.apple.usernotifications.content-extension"}


def _external_extensions(bundle: BundleInfo) -> list[str]:
    """다른 앱이 데이터를 넘기거나 호출할 수 있는 앱 확장. 확장 지점을 알 수 없는 확장도 포함한다."""
    out = [f"{x} (해석 실패)" for x in bundle.broken_extensions]
    for ext in bundle.extensions:
        info = ext.info_plist
        point = next((str(v) for section, key in (("NSExtension", "NSExtensionPointIdentifier"), ("EXAppExtensionAttributes", "EXExtensionPointIdentifier"))
                      if isinstance(info.get(section), dict) and (v := info[section].get(key))), "")
        if point not in CLOSED_EXTENSION_POINTS:
            out.append(f"{ext.label} ({point or '확장 지점 미확인'})")
    return out


@register("ios.plist_url_schemes", "Info.plist URL 스킴(CFBundleURLTypes)·associated domains·문서 형식 선언과 앱 확장 목록", ("ios",))
@_safe
def plist_url_schemes(ctx: CheckContext, params: dict) -> Any:
    bundle, r = _get_bundle(ctx)
    if r:
        return r
    ev: list[str] = []
    schemes: list[str] = []
    url_types = bundle.info_plist.get("CFBundleURLTypes")
    for t in url_types if isinstance(url_types, list) else []:
        if not isinstance(t, dict):
            continue
        name = t.get("CFBundleURLName") or "-"
        role = t.get("CFBundleTypeRole") or "-"
        for s in t.get("CFBundleURLSchemes") or []:
            schemes.append(str(s))
            ev.append(f"URL 스킴 {s}:// (CFBundleURLName={name}, CFBundleTypeRole={role})")
    generic = [s for s in schemes if s.lower() in GENERIC_SCHEMES]
    if generic:
        ev.append(f"일반 스킴 선언 {', '.join(generic)} → 다른 앱과 충돌·하이재킹 가능성")
    assoc = bundle.entitlements.get("com.apple.developer.associated-domains")
    assoc = [str(a) for a in assoc] if isinstance(assoc, list) else ([str(assoc)] if assoc else [])
    for a in assoc:
        ev.append(f"associated-domains: {a}")
    if not bundle.entitlements_source:
        ev.append("entitlements 미확보 → associated-domains(Universal Links) 선언 확인 불가")
    queries = bundle.info_plist.get("LSApplicationQueriesSchemes")
    if isinstance(queries, list) and queries:
        ev.append(f"LSApplicationQueriesSchemes {len(queries)}개 (canOpenURL 대상): {', '.join(str(q) for q in queries[:10])}")
    documents = bundle.info_plist.get("CFBundleDocumentTypes")
    documents = [d for d in documents if isinstance(d, dict)] if isinstance(documents, list) else []
    ev += [f"문서 형식 {d.get('CFBundleTypeName') or '-'} ({', '.join(map(str, d.get('LSItemContentTypes') or [])) or '-'}): 다른 앱이 파일을 열어 전달"
           for d in documents]
    extensions = _external_extensions(bundle)
    ev += [f"앱 확장 진입점: {x}" for x in extensions]
    data = {"schemes": schemes, "associated_domains": assoc, "document_types": len(documents), "entry_extensions": extensions}
    others = " · ".join([f"문서 형식 {len(documents)}개"] * bool(documents) + [f"앱 확장 {len(extensions)}개"] * bool(extensions))
    if others and not schemes and not assoc:
        return review(f"외부 진입점 {others} 선언 → 전달받은 파일·데이터의 검증과 인증 상태 확인 로직 수동 점검", ev, **data)
    if not schemes and not assoc and (bundle.info_plist_path is None or not bundle.entitlements_source):
        missing = "Info.plist 없음" if bundle.info_plist_path is None else "CFBundleURLTypes 선언 없음, entitlements 미확보"
        return review(f"{missing} → Universal Links(associated-domains) 등 외부 진입점 유무 미확인, codesign 출력으로 수동 확인", ev, **data)
    if not schemes and not assoc:
        return passed("CFBundleURLTypes·associated-domains 선언 없음 → URL 스킴·Universal Links 진입점 없음", ev, **data)
    return review(f"URL 스킴 {len(schemes)}개·associated domains {len(assoc)}개{' · ' * bool(others)}{others} 선언 → 수신 URL 검증과 호출 출처 확인 로직 수동 점검",
                  ev, **data)


# --- 플러그인: entitlements ------------------------------------------------------

DATA_PROTECTION_KEY = "com.apple.developer.default-data-protection"
APP_ATTEST_KEY = "com.apple.developer.devicecheck.appattest-environment"
NOTABLE_ENTITLEMENTS = ("get-task-allow", "keychain-access-groups", "com.apple.developer.associated-domains",
                        "aps-environment", "com.apple.security.application-groups", DATA_PROTECTION_KEY, APP_ATTEST_KEY)


# 기본 보호 클래스보다 낮은 클래스를 파일마다 지정하는 이름과, 따로 지정하지 않으면 최초 잠금 해제 이후 열리는 Core Data 저장소
WEAKER_PROTECTION = [
    {"regex": r"NSFileProtection(?:None|CompleteUnlessOpen|CompleteUntilFirstUserAuthentication|CompleteWhenUserInactive)", "desc": "낮은 파일 보호 클래스"},
    {"regex": r"NSPersistentContainer|NSPersistentCloudKitContainer|NSPersistentStoreFileProtectionKey|\bSwiftData\b", "desc": "Core Data 저장소"},
]


def _entitlements_eval(bundle: BundleInfo, check: str) -> CheckResult:
    """번들(주 앱 또는 앱 확장) 하나의 entitlements 판정."""
    ent = bundle.entitlements
    if not ent:
        return review("entitlements 를 추출하지 못함 (코드서명 블록·embedded.mobileprovision 없음) → "
                      "codesign -d --entitlements :- <App> 출력으로 수동 확인", list(bundle.warnings), check=check)
    base_ev = [f"entitlements 출처: {bundle.entitlements_source}"]
    ptype = profile_type(bundle.mobileprovision)
    if bundle.mobileprovision:
        base_ev.append(f"프로비저닝 프로파일 유형: {ptype}")
    if check == "get-task-allow":
        v = ent.get("get-task-allow")
        ev = base_ev + [f"get-task-allow={_compact(v) if v is not None else '미설정'}"]
        if _truthy(v):
            return failed("get-task-allow=true → 디버거 연결(task_for_pid) 허용, 개발용 서명 빌드로 추정", ev, check=check, value=True)
        return passed("get-task-allow 비활성 → 디버거 연결 불가 (배포용 서명)", ev, check=check, value=False)
    if check == "data-protection":
        v = ent.get(DATA_PROTECTION_KEY)
        ev = base_ev + [f"{DATA_PROTECTION_KEY}={_compact(v) if v is not None else '미설정'}"]
        if v is None:
            return review(f"{DATA_PROTECTION_KEY} 미설정 → 기본 보호 클래스(NSFileProtectionCompleteUntilFirstUserAuthentication) 적용, "
                          "민감 파일별 Complete 적용 여부 확인", ev, check=check, value=None)
        if v in ("NSFileProtectionComplete", "NSFileProtectionCompleteUnlessOpen") and bundle.entitlements_source == SOURCE_PROFILE:
            return supported(f"프로비저닝 프로파일의 {DATA_PROTECTION_KEY}={v} → 허용 범위 기준, 실행파일 코드서명의 entitlements 로 확정 필요",
                             ev, check=check, value=v)
        if v in ("NSFileProtectionComplete", "NSFileProtectionCompleteUnlessOpen"):
            unread: list[str] = []
            hits, _counts, labels = scan_binaries(bundle, WEAKER_PROTECTION, 10, SCOPE_ALL, None, unread)
            if hits or unread or not labels:
                what = "실행파일에 파일별 보호 클래스 변경 흔적 존재" if hits else "파일별 보호 클래스 변경 여부를 실행파일에서 확인하지 못함"
                return supported(f"{DATA_PROTECTION_KEY}={v}, {what} → 민감 파일의 실제 보호 클래스는 기기에서 확인", ev + hits + [f"확인하지 못한 실행파일: {u}" for u in unread],
                                 check=check, value=v)
            return passed(f"{DATA_PROTECTION_KEY}={v} → 잠금 상태에서 파일 암호화 보호 적용", ev, check=check, value=v)
        if v == "NSFileProtectionNone":
            return failed(f"{DATA_PROTECTION_KEY}=NSFileProtectionNone → 데이터 보호 클래스 미적용, 잠금 상태에서도 파일 평문 접근 가능",
                          ev, check=check, value=v)
        return review(f"{DATA_PROTECTION_KEY}={v} → 최초 잠금 해제 이후 상시 접근 가능, 민감 파일에 Complete 적용 여부 확인",
                      ev, check=check, value=v)
    if check == "app-attest":
        v = ent.get(APP_ATTEST_KEY)
        ev = base_ev + [f"{APP_ATTEST_KEY}={_compact(v) if v is not None else '미설정'}"]
        if v is None:
            return review(f"{APP_ATTEST_KEY} 없음 → App Attest 미사용 추정, 서버 측 대체 기기 증명 여부 확인",
                          ev, check=check, value=None)
        return review(f"{APP_ATTEST_KEY}={v} → 서버 측 attestation·assertion 검증 구현 여부 확인", ev, check=check, value=v)
    # summary
    lines = base_ev[:]
    private = 0
    for k in sorted(ent):
        v = ent[k]
        tag = ""
        if k.startswith("com.apple.private."):
            private += 1
            tag = " (비공개 entitlement)"
        elif k == "get-task-allow" and _truthy(v):
            tag = " (디버거 연결 허용)"
        lines.append(f"{k}={_compact(v)}{tag}")
    if private:
        lines.append(f"비공개(com.apple.private.*) entitlement {private}개 → 서명 경로와 사용 목적 확인")
    return review(f"entitlements {len(ent)}개 (출처: {bundle.entitlements_source}) → 권한 범위 적정성 확인", lines,
                  check=check, keys=sorted(ent))


@register("ios.entitlements", "entitlements 점검 (check: get-task-allow | data-protection | app-attest | summary; 앱 확장 포함)", ("ios",))
@_safe
def entitlements_check(ctx: CheckContext, params: dict) -> Any:
    bundle, r = _get_bundle(ctx)
    if r:
        return r
    check = str(params.get("check") or "summary")
    main = _entitlements_eval(bundle, check)

    def for_extension(ext: BundleInfo) -> CheckResult | str:
        # 확장의 entitlements 를 추출하지 못하면 증적을 남기고, 주 번들이 양호이면 아래에서 확인필요로 둔다
        if not ext.entitlements:
            missing.append(ext.label)
            return "entitlements 미추출 (코드서명 블록·embedded.mobileprovision 없음)"
        return _entitlements_eval(ext, check)

    missing: list[str] = [b.split(" (", 1)[0] for b in bundle.broken_extensions]
    result = _with_extensions(main, bundle, for_extension)
    if result.status == "pass" and missing:
        return review(f"앱 확장 {len(missing)}개({code_scope.shorten(missing)})의 entitlements 미추출 → 확장의 {check} 값 수동 확인",
                      list(result.evidence), **result.data)
    return result


# --- 플러그인: Privacy Manifest --------------------------------------------------

USAGE_TO_DATA_TYPES: dict[str, tuple[str, ...]] = {
    "NSLocationWhenInUseUsageDescription": ("NSPrivacyCollectedDataTypePreciseLocation", "NSPrivacyCollectedDataTypeCoarseLocation"),
    "NSLocationAlwaysAndWhenInUseUsageDescription": ("NSPrivacyCollectedDataTypePreciseLocation", "NSPrivacyCollectedDataTypeCoarseLocation"),
    "NSLocationAlwaysUsageDescription": ("NSPrivacyCollectedDataTypePreciseLocation", "NSPrivacyCollectedDataTypeCoarseLocation"),
    "NSLocationUsageDescription": ("NSPrivacyCollectedDataTypePreciseLocation", "NSPrivacyCollectedDataTypeCoarseLocation"),
    "NSCameraUsageDescription": ("NSPrivacyCollectedDataTypePhotosorVideos",),
    "NSPhotoLibraryUsageDescription": ("NSPrivacyCollectedDataTypePhotosorVideos",),
    "NSPhotoLibraryAddUsageDescription": ("NSPrivacyCollectedDataTypePhotosorVideos",),
    "NSMicrophoneUsageDescription": ("NSPrivacyCollectedDataTypeAudioData",),
    "NSSpeechRecognitionUsageDescription": ("NSPrivacyCollectedDataTypeAudioData",),
    "NSContactsUsageDescription": ("NSPrivacyCollectedDataTypeContacts",),
    "NSHealthShareUsageDescription": ("NSPrivacyCollectedDataTypeHealth", "NSPrivacyCollectedDataTypeFitness"),
    "NSHealthUpdateUsageDescription": ("NSPrivacyCollectedDataTypeHealth", "NSPrivacyCollectedDataTypeFitness"),
    "NSMotionUsageDescription": ("NSPrivacyCollectedDataTypeFitness",),
}
TRACKING_USAGE_KEY = "NSUserTrackingUsageDescription"

# Required Reason API (Apple "Describing use of required reason API"): 카테고리 → (표기, 바이너리 심볼군, 승인 사유 코드)
REQUIRED_REASON_APIS: dict[str, tuple[str, tuple[str, ...], tuple[str, ...]]] = {
    "NSPrivacyAccessedAPICategoryFileTimestamp": (
        "파일 타임스탬프",
        ("NSFileCreationDate", "NSFileModificationDate", "NSURLContentModificationDateKey", "NSURLCreationDateKey",
         "getattrlist", "getattrlistbulk", "fgetattrlist", "getattrlistat"),
        ("DDA9.1", "C617.1", "3B52.1", "0A2A.1")),
    "NSPrivacyAccessedAPICategorySystemBootTime": (
        "시스템 부팅 시간", ("systemUptime", "mach_absolute_time"), ("35F9.1", "8FFB.1", "3D61.1")),
    "NSPrivacyAccessedAPICategoryDiskSpace": (
        "디스크 공간",
        ("NSFileSystemFreeSize", "NSFileSystemSize", "NSURLVolumeAvailableCapacityKey",
         "NSURLVolumeAvailableCapacityForImportantUsageKey", "NSURLVolumeAvailableCapacityForOpportunisticUsageKey",
         "NSURLVolumeTotalCapacityKey", "statfs", "statvfs", "fstatfs", "fstatvfs"),
        ("85F4.1", "E174.1", "7D9E.1", "B728.1")),
    "NSPrivacyAccessedAPICategoryActiveKeyboards": ("활성 키보드", ("activeInputModes",), ("3EC4.1", "54BD.1")),
    "NSPrivacyAccessedAPICategoryUserDefaults": ("UserDefaults", ("NSUserDefaults",), ("CA92.1", "1C8F.1", "C56D.1", "AC6B.1")),
}
# 심볼은 식별자 경계로 찾는다: `_OBJC_CLASS_$_NSUserDefaults`·`_statfs` 는 일치, `fstatfs` 안의 statfs 나 `statfs64` 는 불일치
_REQUIRED_REASON_RX: dict[str, list[tuple[str, re.Pattern]]] = {
    cat: [(sym, re.compile(r"(?<![A-Za-z0-9])" + re.escape(sym) + r"(?![a-z0-9])")) for sym in syms]
    for cat, (_label, syms, _codes) in REQUIRED_REASON_APIS.items()
}


def required_reason_usage(path: str | None) -> dict[str, list[str]]:
    """실행파일 문자열(심볼 테이블·셀렉터)에서 Required Reason API 심볼군 사용 흔적: {카테고리: [심볼, ...]}."""
    if not path:
        return {}
    try:
        text = _strings_text(path)
    except OSError:
        return {}
    found: dict[str, list[str]] = {}
    for cat, pairs in _REQUIRED_REASON_RX.items():
        syms = [sym for sym, rx in pairs if rx.search(text)]
        if syms:
            found[cat] = syms
    return found


def _own_reason_usage(bundle: BundleInfo) -> dict[str, list[str]]:
    """번들 자체 코드(실행파일과 번들 루트의 dylib)의 Required Reason API 사용 흔적."""
    found = required_reason_usage(bundle.executable)
    for path in bundle.code_dylibs:
        for cat, syms in required_reason_usage(path).items():
            found[cat] = found.get(cat, []) + [s for s in syms if s not in found.get(cat, [])]
    return found


def _required_reason_line(cat: str, syms: list[str]) -> str:
    return f"{REQUIRED_REASON_APIS[cat][0]}({cat}): {', '.join(syms)}"


def _resource_manifests(app_dir: str) -> list[tuple[str, dict[str, Any] | None]]:
    """앱 번들 바로 아래 리소스 번들(정적으로 링크한 패키지의 App_Core.bundle 등)의 PrivacyInfo.xcprivacy: (상대 경로, 내용. 해석하지 못하면 None)."""
    found: list[tuple[str, dict[str, Any] | None]] = []
    for path in sorted(Path(app_dir).glob("*.bundle/PrivacyInfo.xcprivacy")):
        try:
            content = load_plist(path)
        except Exception:  # noqa: BLE001 - 깨진 plist
            content = None
        found.append((f"{path.parent.name}/{path.name}", content))
    return found


def _accessed_api_flags(pm: dict[str, Any], prefix: str = "") -> tuple[set[str], list[str], list[str]]:
    """NSPrivacyAccessedAPITypes 의 카테고리·사유 코드 검증. 반환: (선언 카테고리, 증적 줄, 불일치)."""
    apis = pm.get("NSPrivacyAccessedAPITypes")
    apis = [a for a in apis if isinstance(a, dict)] if isinstance(apis, list) else []
    declared: set[str] = set()
    ev: list[str] = []
    flags: list[str] = []
    for a in apis:
        t = str(a.get("NSPrivacyAccessedAPIType") or "?")
        reasons = a.get("NSPrivacyAccessedAPITypeReasons") or []
        reasons = [str(c) for c in reasons] if isinstance(reasons, list) else [str(reasons)]
        declared.add(t)
        ev.append(f"{prefix}Required Reason API {t}: reasons={_compact(reasons)}")
        spec = REQUIRED_REASON_APIS.get(t)
        if not reasons:
            flags.append(f"{prefix}{t} 에 NSPrivacyAccessedAPITypeReasons 없음 → 사유 코드 누락")
        elif spec is None:
            flags.append(f"{prefix}{t} 는 Required Reason API 카테고리 목록에 없음 → 카테고리 이름 확인")
        else:
            bad = [c for c in reasons if c not in spec[2]]
            if bad:
                flags.append(f"{prefix}{t} 사유 코드 {', '.join(bad)} 는 승인 목록({', '.join(spec[2])})에 없음 → 사유 코드 오류")
    return declared, ev, flags


@register("ios.privacy_manifest", "PrivacyInfo.xcprivacy 존재 여부와 선언 내용·사용 설명 키·Required Reason API 심볼 대조 (앱 확장 포함)",
          ("ios",))
@_safe
def privacy_manifest(ctx: CheckContext, params: dict) -> Any:
    bundle, r = _get_bundle(ctx)
    if r:
        return r
    info = bundle.info_plist
    usage_keys = {k: v for k, v in info.items() if isinstance(k, str) and k.endswith("UsageDescription")}
    usage = _own_reason_usage(bundle)
    ext_usage: dict[str, dict[str, list[str]]] = {ext.label: _own_reason_usage(ext) for ext in bundle.extensions}
    if bundle.privacy_manifest is None:
        ev = [f"{Path(bundle.app_dir).name}/PrivacyInfo.xcprivacy 없음"]
        ev += [f"실행파일 Required Reason API 심볼: {_required_reason_line(cat, syms)}" for cat, syms in usage.items()]
        undeclared: dict[str, list[str]] = {cat: list(syms) for cat, syms in usage.items()}
        for ext in bundle.extensions:
            u = ext_usage.get(ext.label) or {}
            if ext.privacy_manifest is not None:
                declared_ext, _lines, _flags = _accessed_api_flags(ext.privacy_manifest)
                ev.append(f"{ext.label}: PrivacyInfo.xcprivacy 있음 (Required Reason API {len(declared_ext)}개 선언)")
                u = {c: s for c, s in u.items() if c not in declared_ext}
            else:
                ev.append(f"{ext.label}: PrivacyInfo.xcprivacy 없음")
            for cat, syms in u.items():
                ev.append(f"{ext.label}: Required Reason API 심볼: {_required_reason_line(cat, syms)}")
                undeclared.setdefault(cat, [])
                undeclared[cat] += [s for s in syms if s not in undeclared[cat]]
        # 정적으로 링크한 패키지의 코드는 실행파일에 들어가고 선언은 리소스 번들에 남는다
        shared = _resource_manifests(bundle.app_dir)
        for name, content in shared:
            declared_res, lines, _flags = _accessed_api_flags(content or {}, prefix=f"{name}: ")
            ev += [f"{name}: " + ("해석 실패" if content is None else f"Required Reason API {len(declared_res)}개 선언")] + lines
            undeclared = {cat: syms for cat, syms in undeclared.items() if cat not in declared_res}
        if usage_keys:
            ev.append(f"Info.plist 사용 설명 키 {len(usage_keys)}개: {', '.join(sorted(usage_keys))}")
        data = {"usage_keys": sorted(usage_keys), "required_reason": undeclared}
        unread = [name for name, content in shared if content is None]
        if undeclared and not unread:
            names = sorted({s for syms in undeclared.values() for s in syms})
            others = [name for name, _ in shared] + [ext.label for ext in bundle.extensions if ext.privacy_manifest is not None]
            missing = (f"앱 번들 루트에 PrivacyInfo.xcprivacy 없음, 그 밖의 선언({code_scope.shorten(others)})도 이 코드의 사용을 포함하지 않음" if others else
                       "앱과 그 안의 확장·리소스 번들에 PrivacyInfo.xcprivacy 없음")
            return failed(f"앱 실행 코드에 Required Reason API 심볼 {len(names)}개 포함({code_scope.shorten(names, 6)}), {missing} → "
                          "NSPrivacyAccessedAPITypes 사유 선언 누락", ev, **data)
        if shared:
            what = f"리소스 번들의 선언 해석 실패({code_scope.shorten(unread)})" if unread else f"리소스 번들에만 선언({code_scope.shorten([n for n, _ in shared])})"
            return review(f"앱 번들 루트에 PrivacyInfo.xcprivacy 없음, {what} → 그 선언이 앱 자체 코드까지 포함하는지 확인", ev, **data)
        return review("PrivacyInfo.xcprivacy 없음, Required Reason API 심볼 미발견 → 추적 도메인·수집 데이터 유형 선언 의무 여부 확인",
                      ev, **data)
    pm = bundle.privacy_manifest
    ev: list[str] = [f"Privacy Manifest: {bundle.relpath(bundle.privacy_manifest_path or '')}"]
    flags: list[str] = []
    tracking = _truthy(pm.get("NSPrivacyTracking"))
    domains = pm.get("NSPrivacyTrackingDomains")
    domains = [str(d) for d in domains] if isinstance(domains, list) else []
    ev.append(f"NSPrivacyTracking={_compact(tracking)}, NSPrivacyTrackingDomains {len(domains)}개"
              + (f": {', '.join(domains[:8])}" if domains else ""))
    if tracking and TRACKING_USAGE_KEY not in usage_keys:
        flags.append("NSPrivacyTracking=true 이나 NSUserTrackingUsageDescription 없음 → ATT 요청 문구 누락")
    if tracking and not domains:
        flags.append("NSPrivacyTracking=true 이나 NSPrivacyTrackingDomains 비어 있음 → 추적 도메인 선언 누락")
    if not tracking and domains:
        flags.append("NSPrivacyTracking=false 이나 NSPrivacyTrackingDomains 선언 → 선언 불일치")
    collected = pm.get("NSPrivacyCollectedDataTypes")
    collected = [c for c in collected if isinstance(c, dict)] if isinstance(collected, list) else []
    declared_types: set[str] = set()
    for c in collected:
        t = str(c.get("NSPrivacyCollectedDataType") or "?")
        declared_types.add(t)
        purposes = c.get("NSPrivacyCollectedDataTypePurposes") or []
        ev.append(f"수집 데이터 유형 {t}: linked={_compact(c.get('NSPrivacyCollectedDataTypeLinked', False))}, "
                  f"tracking={_compact(c.get('NSPrivacyCollectedDataTypeTracking', False))}, purposes={_compact(purposes)}")
        if c.get("NSPrivacyCollectedDataTypeTracking") and not tracking:
            flags.append(f"{t} 가 추적 용도로 선언되었으나 NSPrivacyTracking=false → 선언 불일치")
    declared_apis, api_lines, api_flags = _accessed_api_flags(pm)
    ev += api_lines
    flags += api_flags
    # 실행파일의 Required Reason API 심볼과 선언 카테고리 대조
    ev.append("실행파일 Required Reason API 심볼: " + ("; ".join(_required_reason_line(c, s) for c, s in usage.items()) if usage else "없음"))
    for cat, syms in usage.items():
        if cat not in declared_apis:
            flags.append(f"실행파일에 {REQUIRED_REASON_APIS[cat][0]} API 심볼({', '.join(syms)}) 이나 NSPrivacyAccessedAPITypes 에 "
                         f"{cat} 미선언 → 사유 선언 누락")
    # 사용 설명 키와 수집 유형 선언 대조 (키별 한 줄: 설명 문구 / 대응 선언)
    for k in sorted(usage_keys):
        text = str(usage_keys[k] or "")
        quality = "" if len(text.strip()) >= 10 else " (설명 문구 미흡)"
        mapped = USAGE_TO_DATA_TYPES.get(k)
        if k == TRACKING_USAGE_KEY:
            match = "추적 선언: NSPrivacyTracking=true" if tracking else "추적 선언: NSPrivacyTracking=false (선언 불일치 가능성)"
        elif mapped:
            present = [t for t in mapped if t in declared_types]
            match = f"수집 유형: 선언 {', '.join(present)}" if present else "수집 유형: 선언 없음 (미수집이면 적정, 수집 시 선언 누락)"
        else:
            match = "수집 유형: 대응 유형 없음 (해당 시 NSPrivacyCollectedDataTypeOtherDataTypes)"
        ev.append(f"{k}='{_compact(text, 60)}'{quality} / {match}")
        if quality:
            flags.append(f"{k} 설명 문구 미흡 → 목적 명시 필요")
    for t in sorted(declared_types):
        keys = [k for k, types in USAGE_TO_DATA_TYPES.items() if t in types]
        if keys and not any(k in usage_keys for k in keys):
            flags.append(f"수집 유형 {t} 선언이나 관련 사용 설명 키 없음 → SDK 수집 또는 선언 불일치 가능성")
    # 프레임워크 Privacy Manifest
    fw_dirs = [Path(f) for f in bundle.frameworks if Path(f).is_dir()]
    missing = [p.name for p in fw_dirs if not (p / "PrivacyInfo.xcprivacy").is_file()]
    if fw_dirs:
        ev.append(f"프레임워크 {len(fw_dirs)}개 중 PrivacyInfo.xcprivacy 없음 {len(missing)}개"
                  + (f": {', '.join(missing[:8])}" if missing else ""))
    # 앱 확장(PlugIns): 확장 자체 매니페스트가 있으면 사유 코드를 검증하고, 없으면 앱 매니페스트 선언과 대조
    ext_info: dict[str, Any] = {}
    for ext in bundle.extensions:
        u = ext_usage.get(ext.label) or {}
        if ext.privacy_manifest is not None:
            declared_ext, lines, ext_flags = _accessed_api_flags(ext.privacy_manifest, prefix=f"{ext.label}: ")
            ev.append(f"{ext.label}: PrivacyInfo.xcprivacy 있음 (Required Reason API {len(declared_ext)}개 선언, "
                      f"NSPrivacyTracking={_compact(_truthy(ext.privacy_manifest.get('NSPrivacyTracking')))})")
            ev += lines
            flags += ext_flags
        else:
            declared_ext = set()
            ev.append(f"{ext.label}: PrivacyInfo.xcprivacy 없음 (앱 매니페스트 선언과 대조)")
        if u:
            ev.append(f"{ext.label}: Required Reason API 심볼: " + "; ".join(_required_reason_line(c, s) for c, s in u.items()))
        for cat, syms in u.items():
            if cat not in declared_apis and cat not in declared_ext:
                flags.append(f"{ext.label}: {REQUIRED_REASON_APIS[cat][0]} API 심볼({', '.join(syms)}) 이나 앱·확장 매니페스트에 "
                             f"{cat} 미선언 → 사유 선언 누락")
        ext_info[ext.label] = {"manifest": ext.privacy_manifest is not None, "required_reason": u}
    ev += [f"불일치: {f}" for f in flags]
    summary = (f"PrivacyInfo.xcprivacy 존재 (추적 {'선언' if tracking else '미선언'}, 수집 유형 {len(collected)}개, "
               f"Required Reason API {len(declared_apis)}개, 불일치 의심 {len(flags)}건) → 선언 내용과 실제 동작 대조")
    data: dict[str, Any] = {"required_reason": usage}
    if ext_info:
        data["extensions"] = ext_info
    return review(summary, ev, tracking=tracking, tracking_domains=domains, collected_types=sorted(declared_types),
                  accessed_apis=sorted(declared_apis), flags=flags, usage_keys=sorted(usage_keys), **data)


# --- 플러그인: Mach-O ------------------------------------------------------------

def _symbol_parts(a: MachoArch) -> list[str]:
    return ["스택 카나리(___stack_chk_fail) 있음" if a.stack_canary else "스택 카나리 심볼 없음",
            "ARC(_objc_release) 있음" if a.arc else ("ARC 심볼 없음 (Swift 런타임 참조)" if a.swift else "ARC 심볼 없음")]


def _arch_line(a: MachoArch) -> str:
    parts = [
        "PIE 적용" if a.pie else "PIE 미적용",
        *_symbol_parts(a),
        f"cryptid={a.cryptid} ({'FairPlay 암호화' if a.encrypted else '미암호화'})" if a.cryptid is not None else "LC_ENCRYPTION_INFO 없음",
        "__RESTRICT 세그먼트 있음" if a.restrict else "__RESTRICT 세그먼트 없음",
        f"심볼 {a.nsyms}개",
    ]
    return f"{a.arch}: " + ", ".join(parts)


def _protection_findings(arches: list[MachoArch], prefix: str = "") -> tuple[list[str], list[str], list[str], list[str]]:
    """아키텍처별 보호 메커니즘 판정. 반환: (취약 사유, 카나리 심볼 부재 안내, ARC 없는 아키텍처, Swift 전용 아키텍처).

    PIE 는 헤더의 값이라 미적용이 곧 취약이다. 카나리 심볼은 스택에 배열을 두는 함수가 있을 때만 생기므로(_framework_gaps 와 같은 이유)
    코드를 프레임워크로 옮긴 작은 실행파일에는 옵션을 켜도 없다. 부재는 취약이 아닌 확인필요이다.
    """
    problems: list[str] = []
    notes: list[str] = []
    no_arc: list[str] = []
    swift_only: list[str] = []
    for a in arches:
        tag = f"{prefix}{a.arch}"
        if not a.pie:
            problems.append(f"{tag} PIE 미적용 → ASLR 효과 저하, 메모리 손상 취약점 악용 용이")
        if not a.stack_canary:
            if a.swift and not a.arc:
                notes.append(f"{tag} Swift 전용 바이너리: 스택 보호 심볼 부재는 언어 특성 → C/ObjC 혼재 코드(브리징 헤더·.c/.m 소스) 여부 확인")
            else:
                notes.append(f"{tag} 스택 카나리 심볼 없음: 스택에 배열을 두는 코드가 없어도 생기지 않음 → 빌드 설정(-fstack-protector-strong) 확인")
        if not a.arc and not a.swift:
            no_arc.append(tag)
        elif not a.arc and a.swift:
            swift_only.append(tag)
    return problems, notes, no_arc, swift_only


def _framework_gaps(arches: list[MachoArch]) -> list[str]:
    """내장 프레임워크의 보호 기능 중 확인되지 않은 것. PIE 는 실행파일(MH_EXECUTE)의 옵션이므로 dylib 에서는 보지 않는다.

    스택에 배열을 두지 않는 모듈은 옵션을 켜고 빌드해도 카나리 심볼이 없으므로 취약의 근거로 쓰지 않는다. ObjC 런타임을 링크하지 않는
    C·C++ 모듈은 ARC 대상이 아니다.
    """
    gaps: list[str] = []
    for a in arches:
        if not a.stack_canary:
            gaps.append(f"{a.arch} 스택 카나리 심볼 없음" + (" (Swift 전용)" if a.swift and not a.arc else ""))
        if not a.arc and not a.swift and any("/libobjc." in d for d in a.dylibs):
            gaps.append(f"{a.arch} ARC 심볼 없음")
    return gaps


FRAMEWORK_ORIGINS = {"app": "자체 모듈", "unknown": "출처 미상", "library": "알려진 외부 라이브러리"}


def _framework_protections(bundle: BundleInfo) -> tuple[list[str], list[str], list[str], dict[str, Any]]:
    """앱·앱 확장에 내장된 프레임워크의 보호 기능. 반환: (증적, 미확인 보호 기능, 읽지 못한 프레임워크, 결과 데이터).

    자체 모듈과 출처를 알 수 없는 모듈만 판정에 쓰고, 알려진 외부 라이브러리는 증적에 나열만 한다.
    """
    gaps: list[str] = []
    data: dict[str, Any] = {}
    found, missing = embedded_frameworks(bundle)
    unread = [f"{label} (실행파일 없음)" for label in missing if framework_origin(bundle, f"{label}/{Path(label).stem}") != "library"]
    ev = [f"내장 프레임워크 {u}" for u in unread]
    has_flutter = any(label.endswith("Flutter.framework/Flutter") for label, _path in found)
    for label, path in found:
        origin = framework_origin(bundle, label)
        head = f"내장 프레임워크 {label} ({FRAMEWORK_ORIGINS[origin]})"
        if has_flutter and label.endswith("App.framework/App"):
            ev.append(f"{head}: Dart AOT 코드, 스택 카나리·ARC 대상 아님")
            continue
        try:
            arches = parse_macho_file(path)
        except (MachoError, OSError) as e:
            ev.append(f"{head}: Mach-O 해석 실패 ({e})")
            if origin != "library":
                unread.append(f"{label} (Mach-O 해석 실패)")
            continue
        ev += [f"{head} {a.arch}: {', '.join(_symbol_parts(a))}" for a in arches]
        data[label] = {"origin": origin, "arches": [
            {"arch": a.arch, "stack_canary": a.stack_canary, "arc": a.arc, "swift": a.swift} for a in arches]}
        if origin != "library" and (g := _framework_gaps(arches)):
            gaps.append(f"{label} {', '.join(g)}")
    return ev, gaps, unread, data


@register("ios.binary_protections", "Mach-O 보호 메커니즘 (PIE, 스택 카나리, ARC, 암호화, RESTRICT; 앱 확장 실행파일·내장 프레임워크 포함)", ("ios",))
@_safe
def binary_protections(ctx: CheckContext, params: dict) -> Any:
    bundle, r = _get_bundle(ctx)
    if r:
        return r
    if not bundle.executable:
        return skipped(f"번들에 실행파일({bundle.executable_name})이 없음")
    try:
        arches = parse_macho_file(bundle.executable)
    except MachoError as e:
        return errored(f"Mach-O 해석 실패 ({bundle.relpath(bundle.executable)}): {e}")
    except OSError as e:
        return errored(f"실행파일 읽기 실패: {e}")
    ev = [f"실행파일: {bundle.relpath(bundle.executable)} ({len(arches)}개 아키텍처)"] + [_arch_line(a) for a in arches]
    for a in arches:
        if a.min_os:
            ev.append(f"{a.arch}: 최소 iOS 버전 {a.min_os}")
            break
    problems, notes, no_arc, swift_only = _protection_findings(arches)
    data: dict[str, Any] = {"arches": [a.to_dict() for a in arches]}
    ext_data: dict[str, Any] = {}
    unread = list(bundle.broken_extensions)              # 보호 옵션을 확인하지 못한 앱 확장
    ev += [f"앱 확장 해석 실패: {b}" for b in bundle.broken_extensions]
    for ext in bundle.extensions:
        if not ext.executable:
            ev.append(f"{ext.label}: 실행파일 없음 ({ext.executable_name})")
            unread.append(f"{ext.label} (실행파일 없음)")
            continue
        label = bundle.relpath(ext.executable)
        try:
            ext_arches = parse_macho_file(ext.executable)
        except (MachoError, OSError) as e:
            ev.append(f"{label}: Mach-O 해석 실패 ({e})")
            unread.append(f"{label} (Mach-O 해석 실패)")
            continue
        ev.append(f"앱 확장 실행파일: {label} ({len(ext_arches)}개 아키텍처)")
        ev += [f"{label} {_arch_line(a)}" for a in ext_arches]
        p, n, na, so = _protection_findings(ext_arches, prefix=f"{label} ")
        problems += p
        notes += n
        no_arc += na
        swift_only += so
        ext_data[label] = [a.to_dict() for a in ext_arches]
    if ext_data:
        data["extensions"] = ext_data
    fw_ev, fw_gaps, fw_unread, fw_data = _framework_protections(bundle)
    ev += fw_ev
    if fw_data:
        data["frameworks"] = fw_data
    if problems:
        return failed("; ".join(problems), ev + problems + notes, **data)
    doubts: list[str] = []
    if no_arc:
        doubts.append(f"{', '.join(no_arc)} ARC 심볼(_objc_release) 없음 → 수동 메모리 관리 추정, 메모리 안전성 수동 확인")
    for mark, text in ((" 스택 카나리", "스택 카나리 심볼 없음 → 보호 옵션 미적용 또는 보호할 스택 배열이 없는 코드, 빌드 설정(-fstack-protector-strong) 확인"),
                       (" Swift 전용", "Swift 전용 바이너리에 스택 카나리 심볼 없음 → 언어 특성으로 추정, C/ObjC 혼재 코드(브리징 헤더·.c/.m 소스) 여부 확인")):
        if tags := [n.split(mark, 1)[0] for n in notes if mark in n]:
            doubts.append(f"{', '.join(tags)} {text}")
    if doubts:
        return review("; ".join(doubts), ev + notes, **data)
    if swift_only:
        ev.append(f"{', '.join(swift_only)}: Swift 런타임 참조(_swift_release) → Swift ARC 적용으로 간주")
    if fw_gaps:
        return review(f"내장 프레임워크 {len(fw_gaps)}개의 보호 기능 미확인: {code_scope.shorten(fw_gaps)} → 해당 모듈의 빌드 설정"
                      "(-fstack-protector-strong, CLANG_ENABLE_OBJC_ARC)과 C·ObjC 코드 포함 여부 확인", ev, **data)
    if not arches or unread or fw_unread:
        rows = [("앱 확장", unread), ("내장 프레임워크", fw_unread)]
        what = ", ".join(f"{kind} {len(names)}개({code_scope.shorten(names)})" for kind, names in rows if names) if arches \
            else "주 실행파일의 아키텍처 정보"
        return review(f"{what}의 보호 옵션 미확인 → 해당 실행파일을 확보하여 재점검", ev, **data)
    debug_code, debug_unread = _debug_build_state(bundle)
    if debug_code or debug_unread:
        ev += [f"디버그 빌드의 앱 코드: {x}" for x in debug_code] + [f"확인하지 못한 앱 코드: {x}" for x in debug_unread]
        where = code_scope.shorten(debug_code or debug_unread)
        return review(f"앱 코드가 실행파일이 아닌 디버그 빌드 라이브러리에 위치 ({where}) → 배포(Release) 빌드 실행파일로 보호 옵션 재점검", ev, **data)
    enc = [a.arch for a in arches if a.encrypted]
    tail = f" (FairPlay 암호화: {', '.join(enc)})" if enc else ""
    third = [label for label, d in fw_data.items() if d["origin"] == "library" and not all(a["stack_canary"] for a in d["arches"])]
    if third:
        tail += f", 카나리 심볼 없는 외부 라이브러리 {len(third)}개({code_scope.shorten(third)})는 제공사 빌드 확인"
    return passed(f"PIE·스택 카나리·ARC 적용 → 바이너리 보호 메커니즘 정상{tail}", ev, **data)


@register("ios.binary_strings", "실행파일(+Frameworks) 문자열 정규식 점검 (source.grep 과 동일 의미론, scope: all | main)", ("ios",))
@_safe
@searched
def binary_strings(ctx: CheckContext, params: dict) -> Any:
    """문자열·심볼 이름의 존재와 부재로 판정한다. 정적 링크한 코드의 이름은 배포 빌드에서 지워지므로 이름의 부재만으로 기능의 부재를 단정하지 않는다.

    linked_frameworks: 그 기능을 쓰려면 반드시 링크해야 하는 시스템 프레임워크 이름 목록. 미발견이라도 하나라도 링크되어 있으면 확인필요이고,
    모두 링크되지 않았으면 미발견이 근거가 된다. 이런 프레임워크가 없는 기능(암호·난수·SQL 등)의 행은 support_only 로 둔다.
    review_patterns: 값인지 이름인지 문자열만으로 가릴 수 없는 형태. patterns 와 따로 항상 찾으므로 patterns 가 잡는 형태는 정규식에서 뺀다.
    일치하면 미발견과 구현 흔적은 확인필요가 되고(요약은 review_summary), 취약·확인필요는 상태를 유지한 채 증적이 늘어난다.
    """
    bundle, r = _get_bundle(ctx)
    if r:
        return r
    if not bundle.executable:
        return skipped(f"번들에 실행파일({bundle.executable_name})이 없음")
    patterns = params.get("patterns") or []
    if not patterns:
        return skipped("patterns 파라미터가 비어 있음")
    # scope: all(기본) = 주 실행파일 + Frameworks 바이너리 + 앱 확장(PlugIns/*.appex 실행파일과 확장 내부 Frameworks),
    # main = CFBundleExecutable 만 (Alamofire·AFNetworking·TrustKit 등 프레임워크 내부 심볼을 앱 자체 사용으로 세지 않아야 하는 항목용)
    scope = str(params.get("scope") or SCOPE_ALL).strip().lower()
    if scope not in SCOPES:
        return errored(f"scope 파라미터 값 오류({scope!r}) → all(주 실행파일+Frameworks) 또는 main(주 실행파일만) 지정")
    review_patterns = params.get("review_patterns") or []
    for key, rows in (("patterns", patterns), ("review_patterns", review_patterns)):
        try:
            _compile(rows)
        except (re.error, KeyError, TypeError, AttributeError) as e:
            return errored(f"{key} 정규식 오류 ({e}) → 체크리스트 패턴 수정 필요")
    # mode / absent_status 의미론은 source.grep 과 동일: match_is_fail·match_is_review 의 미일치는 absent_status
    # pass(기본) | review | fail 로 판정하고 요약은 absent_summary(없으면 pass_summary); match_is_pass 는 review(기본) | fail.
    # match_is_pass 의 일치는 보조 근거다: 정적 링크된 SDK 의 문자열은 실행파일 안에서 앱 코드와 구분되지 않는다
    mode = str(params.get("mode", "match_is_fail"))
    absent = str(params.get("absent_status") or ("review" if mode == "match_is_pass" else "pass"))
    if mode != "match_is_pass" and absent not in ABSENT_STATUSES:
        return errored(f"absent_status 값 오류 ({absent!r}) → {' | '.join(ABSENT_STATUSES)} 중 하나로 수정 필요")
    unread: list[str] = []                    # 문자열을 확인하지 못한 바이너리: 미발견이면 확인필요
    try:
        arches = parse_macho_file(bundle.executable)
    except (MachoError, OSError) as e:
        arches = []
        unread.append(f"{bundle.relpath(bundle.executable)} (Mach-O 해석 실패: {e})")
    if arches and all(a.encrypted for a in arches):
        return review("실행파일이 FairPlay 암호화 상태(cryptid=1) → 문자열 분석 불가, 복호화된 IPA(frida-ios-dump 등)로 재점검",
                      [_arch_line(a) for a in arches], encrypted=True, scope=scope)
    unread += _debug_build_state(bundle)[1]
    per_binary: dict[str, int] = {}
    try:
        max_hits = int(params.get("max_hits", 50))
        hits, counts, labels = scan_binaries(bundle, patterns, max_hits, scope, per_binary, unread)
        asks, ask_counts, _ = scan_binaries(bundle, review_patterns, max_hits, scope) if review_patterns else ([], {}, [])
    except OSError as e:
        return errored(f"바이너리 읽기 실패: {e}")
    total = sum(counts.values())
    summary_counts = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1])[:6])
    secondary = secondary_binaries(bundle) if scope == SCOPE_MAIN else []
    excluded_label = "Frameworks·PlugIns 바이너리" if any(l.startswith("PlugIns/") for l, _p in secondary) else "Frameworks 바이너리"
    scope_ev = scope_line(scope, labels, len(secondary), excluded_label)
    data = {"counts": counts, "binaries": labels, "scope": scope}
    embedded = sum(n for label, n in per_binary.items() if is_embedded_library(bundle, label))
    if scope != SCOPE_MAIN:
        unread += [f"{x} 해석 실패" for x in bundle.broken_extensions]
        unread += [f"{x.label} (실행파일 없음)" for x in bundle.extensions if not x.executable]
        unread += [f"{x} (실행파일 없음)" for x in embedded_frameworks(bundle)[1]]

    def unproven(msg: str, evidence: list[str]) -> CheckResult | None:
        """미발견을 근거로 쓸 수 없으면 review: 읽지 못한 바이너리, 크로스 플랫폼 프레임워크에 있는 앱 로직, 링크된 관련 시스템 프레임워크."""
        frameworks = {} if params.get("framework_neutral") else code_scope.detect_frameworks(code_scope.bundle_names(bundle.app_dir))
        linked = _linked_frameworks(bundle, scope, params.get("linked_frameworks") or []) if mode != "match_is_pass" else []
        if not unread and not frameworks and not linked:
            return None
        reasons = ([f"문자열을 확인하지 못한 바이너리 {len(unread)}개"] if unread else []) + (
            [f"앱 로직이 {', '.join(frameworks)} 코드에 있어 점검 범위 밖"] if frameworks else []) + (
            [f"관련 시스템 프레임워크 {', '.join(x.split(' (', 1)[0] for x in linked)} 링크"] if linked else [])
        action = "복호화·재추출한 바이너리로 재점검" if unread else "프레임워크 전용 도구로 복원하여 수동 확인" if frameworks \
            else "해당 프레임워크를 쓰는 화면·설정을 소스 또는 Frida 로 확인"
        lines = [f"문자열 미확인: {u}" for u in unread[:10]] + [f"프레임워크 표식: {fw} ({code_scope.shorten(m, 2)})" for fw, m in frameworks.items()] \
            + [f"링크된 시스템 프레임워크: {x}" for x in linked]
        data["unproven"] = ", ".join(reasons)
        if linked:
            data["linked"] = len(linked)
        return review(f"{msg.split('→', 1)[0].strip()}; {data['unproven']} → {action}", evidence + lines, **data)

    ask = ""
    if asks:
        data["review_hits"] = sum(ask_counts.values())
        fact, _, judgement = str(params.get("review_summary") or "확인할 문자열 발견").partition("→")
        ask = f"{fact.strip()} ({data['review_hits']}건: {', '.join(f'{k}: {v}' for k, v in ask_counts.items())})"
        if mode == "match_is_pass" or not hits:
            msg, evidence = f"{ask} → {judgement.strip() or BIN_REVIEW_JUDGEMENT}", asks + hits + [scope_ev]
            return unproven(msg, evidence) or review(msg, evidence, **data)
    if mode == "match_is_pass":
        data["framework_hits"] = embedded
        if total > embedded:
            observed = f"{params.get('pass_summary', '관련 구현 흔적 발견')} ({total}건)"
            return supported(ensure_judgement(observed, BIN_PRESENT_JUDGEMENT), hits + [BIN_PRESENT_NOTE, scope_ev], **data)
        msg = ensure_judgement(str(params.get("absent_summary", "관련 구현 흔적을 찾지 못함")), BIN_MISSING_JUDGEMENT)
        if embedded:
            msg = f"관련 이름이 내장 프레임워크에만 존재 ({embedded}건), 앱 실행파일의 사용 미확인 → {BIN_MISSING_JUDGEMENT}"
        return (unproven(msg, hits + [scope_ev])
                or (failed(msg, hits + [scope_ev], **data) if absent == "fail" else review(msg, hits + [scope_ev], **data)))
    if hits:
        observed = f"{params.get('fail_summary', '취약 패턴 발견')} ({total}건: {summary_counts})"
        if ask:
            fact, arrow, judgement = observed.partition(" → ")
            observed = f"{fact}; {ask}{arrow}{judgement}"
        if mode == "match_is_review":
            return review(ensure_judgement(observed, BIN_REVIEW_JUDGEMENT), hits + asks + [scope_ev], **data)
        return failed(ensure_judgement(observed, BIN_FAIL_JUDGEMENT), hits + asks + [scope_ev], **data)
    msg = ensure_judgement(str(params.get("absent_summary") or params.get("pass_summary", "취약 패턴 없음")), BIN_ABSENT_JUDGEMENT)
    if (gap := unproven(msg, [scope_ev])) is not None:
        return gap
    if absent == "fail":
        return failed(msg, [scope_ev], **data)
    if absent == "review":
        return review(msg, [scope_ev], **data)
    return passed(msg, [scope_ev], **data)


# --- 플러그인: 번들 인벤토리 ------------------------------------------------------

DEBUG_SUFFIXES = (".dSYM", ".bcsymbolmap", ".swp", ".orig", ".log", ".map", ".xcconfig", ".pch", ".xctest",
                  ".entitlements", ".swift", ".m", ".h", ".sh", ".py", ".bak")
DEBUG_NAMES = {".DS_Store", "Podfile", "Podfile.lock", ".gitignore", ".git", ".svn", "__MACOSX", "README.md", "CHANGELOG.md"}
DEBUG_LIBS = ("FLEX", "Reveal", "Flipper", "Pulse", "netfox", "Wormholy", "DoraemonKit", "LookinServer")


def residual_debug_files(app_dir: str, limit: int = 30) -> list[str]:
    """번들 내 잔존 디버그·개발 파일 상대 경로 목록."""
    found: list[str] = []
    root = Path(app_dir)
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        keep: list[str] = []
        for d in dirnames:
            if d in DEBUG_NAMES or d.endswith(DEBUG_SUFFIXES):
                found.append(os.path.join(rel_dir, d).replace(os.sep, "/").removeprefix("./") + "/")
            else:
                keep.append(d)
        dirnames[:] = keep
        for fn in filenames:
            if fn in DEBUG_NAMES or fn.endswith(DEBUG_SUFFIXES):
                found.append(os.path.join(rel_dir, fn).replace(os.sep, "/").removeprefix("./"))
        if len(found) >= limit:
            break
    return found[:limit]


_BUILD_SDK = re.compile(r"iphoneos(\d+)(?:\.\d+)*$")


def _build_sdk(info: dict[str, Any], min_sdk: int) -> Any:
    """Info.plist 의 DTSDKName(빌드할 때 Xcode 가 적는 값)을 기준과 비교. 시뮬레이터 빌드와 읽지 못한 값은 확인필요."""
    name = str(info.get("DTSDKName") or "")
    ev = [", ".join(f"{k}={info.get(k, '없음')}" for k in ("DTSDKName", "DTPlatformVersion", "DTXcode", "MinimumOSVersion"))]
    m = _BUILD_SDK.match(name)
    if m is None:
        return review(f"빌드 SDK 미확인 (DTSDKName={name or '없음'}) → 배포 IPA 의 Info.plist 에서 DTSDKName 확인", ev)
    if int(m[1]) < min_sdk:
        return failed(f"빌드 SDK {name} < iOS {min_sdk} → 최신 SDK 의 보안 동작 미적용, App Store 제출 요건 미달", ev, sdk=int(m[1]))
    return passed(f"빌드 SDK {name} (기준 iOS {min_sdk}) → App Store 제출 요건 이상의 SDK 로 빌드", ev, sdk=int(m[1]))


FILE_SHARING_KEYS = ("UIFileSharingEnabled", "LSSupportsOpeningDocumentsInPlace")


def _file_sharing(info: dict[str, Any]) -> Any:
    """Documents 폴더를 앱 밖에 여는 Info.plist 키 (MASTG-TEST-0303). 켜진 것만으로는 약점이 아니고 그 폴더에 두는 파일의 내용이 정한다."""
    ev = [", ".join(f"{k}={_compact(info.get(k, '없음'))}" for k in FILE_SHARING_KEYS)]
    shared = [k for k in FILE_SHARING_KEYS if _truthy(info.get(k))]
    if shared:
        return review(f"Documents 폴더 공개 설정 {', '.join(shared)} → 파일 앱·PC 로 열리는 폴더에 민감 파일을 평문으로 두는지 확인", ev, keys=shared)
    return supported("Documents 폴더 공개 설정 없음 → 파일 앱·PC 연결로는 열리지 않음, App Group·iCloud 저장은 따로 확인", ev)


@register("ios.bundle_inventory", "번들 구성 인벤토리 (프레임워크, 프로비저닝 프로파일, 잔존 디버그 파일). min_sdk 를 주면 빌드 SDK 버전만, "
          "file_sharing 을 주면 Documents 폴더 공개 설정만 판정", ("ios",))
@_safe
def bundle_inventory(ctx: CheckContext, params: dict) -> Any:
    bundle, r = _get_bundle(ctx)
    if r:
        return r
    info = bundle.info_plist
    if "min_sdk" in params:
        return _build_sdk(info, int(params["min_sdk"]))
    if params.get("file_sharing"):
        return _file_sharing(info)
    ev: list[str] = []
    ev.append(f"번들: {bundle.bundle_id or '?'} {info.get('CFBundleShortVersionString', '?')} ({info.get('CFBundleVersion', '?')}), "
              f"실행파일 {bundle.executable_name}, MinimumOSVersion {info.get('MinimumOSVersion', '?')}")
    if bundle.bundle_id and ctx.target.package and bundle.bundle_id != ctx.target.package:
        ev.append(f"번들 ID {bundle.bundle_id} 와 target.package {ctx.target.package} 불일치 → 대상 설정 확인")
    build_env = ", ".join(f"{k}={info[k]}" for k in ("DTXcode", "DTSDKName", "DTPlatformVersion", "BuildMachineOSBuild") if info.get(k))
    if build_env:
        ev.append(f"빌드 환경: {build_env}")
    arches: list[MachoArch] = []
    if bundle.executable:
        try:
            arches = parse_macho_file(bundle.executable)
            ev.append(f"아키텍처: {', '.join(a.arch for a in arches)}; "
                      + "; ".join(f"{a.arch} cryptid={a.cryptid if a.cryptid is not None else '-'} UUID={a.uuid or '-'}" for a in arches))
            dylibs = sorted({d for a in arches for d in a.dylibs})
            custom = [d for d in dylibs if not d.startswith(("/usr/lib/", "/System/Library/"))]
            ev.append(f"링크 라이브러리 {len(dylibs)}개" + (f", 비시스템 경로 {len(custom)}개: {', '.join(custom[:8])}" if custom else ""))
            rpaths = sorted({p for a in arches for p in a.rpaths})
            if rpaths:
                ev.append(f"LC_RPATH: {', '.join(rpaths[:6])}")
        except (MachoError, OSError) as e:
            ev.append(f"실행파일 해석 실패: {e}")
    fw_lines: list[str] = []
    debug_libs: list[str] = []
    for fw in bundle.frameworks:
        p = Path(fw)
        if p.is_file():
            fw_lines.append(f"{p.name} (dylib)")
            continue
        meta: dict[str, Any] = {}
        if (p / "Info.plist").is_file():
            try:
                meta = load_plist(p / "Info.plist")
            except Exception:  # noqa: BLE001
                meta = {}
        pm = "Privacy Manifest 있음" if (p / "PrivacyInfo.xcprivacy").is_file() else "Privacy Manifest 없음"
        fw_lines.append(f"{p.name} {meta.get('CFBundleShortVersionString', '?')} ({meta.get('CFBundleIdentifier', '?')}, {pm})")
        if any(tag.lower() in p.stem.lower() for tag in DEBUG_LIBS):
            debug_libs.append(p.name)
    ev.append(f"Frameworks {len(bundle.frameworks)}개" + (": " + "; ".join(fw_lines[:12]) if fw_lines else ""))
    if bundle.extensions:
        ext_lines = []
        for ext in bundle.extensions:
            point = (ext.info_plist.get("NSExtension") or {}) if isinstance(ext.info_plist.get("NSExtension"), dict) else {}
            ext_lines.append(f"{Path(ext.app_dir).name} ({ext.bundle_id or '?'}, 실행파일 {ext.executable_name}, "
                             f"{point.get('NSExtensionPointIdentifier') or '확장 지점 미지정'}, Frameworks {len(ext.frameworks)}개)")
        ev.append(f"PlugIns {len(bundle.extensions)}개: {'; '.join(ext_lines[:8])}")
    ptype = profile_type(bundle.mobileprovision)
    mp = bundle.mobileprovision or {}
    if mp:
        devices = mp.get("ProvisionedDevices") or []
        exp = mp.get("ExpirationDate")
        exp_s = ""
        if isinstance(exp, datetime):
            now = datetime.now(timezone.utc) if exp.tzinfo else datetime.now()
            exp_s = f", 만료 {exp.date()}" + (" (만료됨)" if exp < now else "")
        ev.append(f"프로비저닝 프로파일: {ptype} (Name={mp.get('Name', '?')}, TeamName={mp.get('TeamName', '?')}, "
                  f"기기 {len(devices)}대{exp_s})")
        if devices:
            ev.append("등록 기기: " + ", ".join(str(d) for d in list(devices)[:5]))
        if ptype in ("development", "ad-hoc", "enterprise"):
            ev.append(f"{ptype} 프로파일 → App Store 배포 빌드 여부 확인")
    else:
        ev.append("embedded.mobileprovision 없음 (App Store 배포 빌드 또는 프로파일 제거)")
    ev.append(f"entitlements 출처: {bundle.entitlements_source or '없음'}, get-task-allow={_compact(bundle.entitlements.get('get-task-allow', '미설정'))}")
    debug_files = residual_debug_files(bundle.app_dir)
    if debug_files:
        ev.append(f"잔존 디버그·개발 파일 {len(debug_files)}개: {', '.join(debug_files[:10])}")
    if debug_libs:
        ev.append(f"디버그 전용 라이브러리 잔존: {', '.join(debug_libs)}")
    for key in FILE_SHARING_KEYS:
        if _truthy(info.get(key)):
            ev.append(f"Info.plist {key}=true → 앱 컨테이너 문서 노출 범위 확인")
    ev += bundle.warnings
    summary = (f"프레임워크 {len(bundle.frameworks)}개, 프로비저닝 유형 {ptype}, 잔존 디버그 파일 {len(debug_files) + len(debug_libs)}개 "
               "→ 서드파티 구성과 빌드 유형 확인")
    return review(summary, ev, frameworks=[Path(f).name for f in bundle.frameworks], profile_type=ptype,
                  debug_files=debug_files, debug_libs=debug_libs, arches=[a.arch for a in arches],
                  bundle_id=bundle.bundle_id, source=bundle.source,
                  extensions=[Path(ext.app_dir).name for ext in bundle.extensions])
