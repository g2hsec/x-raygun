"""iOS 플러그인(정적·동적), 번들 해석, 데모 픽스처 테스트. 기기·네트워크 불필요."""
from __future__ import annotations

import os
import plistlib
import re
import struct
import time
import types
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path

import pytest

from xraygun import known
from xraygun.checks import REGISTRY
from xraygun.checks.base import CheckContext, is_support_only
from xraygun.checks.ios import (
    APPS_CACHE_TTL, DemoIos, Ios, IosError, filter_syslog, is_syslog_status_line, make_ios, parse_installer_text,
    syslog_process,
)
from xraygun.checks.ios_dynamic import (
    IOS17_SCREENSHOT_NOTE, jailbreak_indicators, resolve_process_name, scan_syslog_sensitive, sideload_indicators,
)
from xraygun.checks.ios_static import (
    SOURCE_CODESIGN, SOURCE_EXTRA, SOURCE_PROFILE, BundleError, MachoError, entitlements_from_macho,
    extract_strings, parse_macho, profile_type, required_reason_usage, resolve_bundle, scan_targets,
)
from xraygun.config import demo_project
from xraygun.models import CheckItem, Target

ROOT = Path(__file__).resolve().parents[1]
DEMO_APP = ROOT / "xraygun" / "demo" / "ios" / "DemoApp.app"
FIXTURE_SCRIPT = ROOT / "xraygun" / "demo" / "ios" / "_make_fixtures.py"

IOS_PLUGINS = [
    "ios.plist_ats", "ios.plist_url_schemes", "ios.entitlements", "ios.privacy_manifest", "ios.binary_protections",
    "ios.binary_strings", "ios.bundle_inventory", "ios.device_info", "ios.syslog_sensitive", "ios.jailbreak_detection",
    "ios.screenshot",
]
ENTITLEMENT_XML = ('<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>'
                   '<key>application-identifier</key><string>TEAM123456.com.example.clean</string>'
                   '<key>get-task-allow</key><false/>'
                   '<key>com.apple.developer.default-data-protection</key><string>NSFileProtectionComplete</string>'
                   '</dict></plist>')
DECOY_XML = '<?xml version="1.0"?><plist version="1.0"><dict><key>foo</key><string>bar</string></dict></plist>'


def _load_fixture_module():
    """픽스처 생성 스크립트를 모듈로 로드한다 (픽스처 트리에 __pycache__ 가 생기지 않도록 직접 컴파일)."""
    mod = types.ModuleType("ios_make_fixtures")
    mod.__file__ = str(FIXTURE_SCRIPT)
    code = compile(FIXTURE_SCRIPT.read_text(encoding="utf-8"), str(FIXTURE_SCRIPT), "exec")
    exec(code, mod.__dict__)  # 저장소 내 자체 스크립트
    return mod


mk = _load_fixture_module()


# --- 헬퍼 --------------------------------------------------------------------

def make_ctx(target: Target, *, state: dict | None = None, ios=None, evidence_dir: str | None = None) -> CheckContext:
    return CheckContext(target=target, item=CheckItem(id="TEST-01", group="TEST", title="테스트 항목"),
                        state=state if state is not None else {}, ios=ios,
                        evidence_dir=evidence_dir or target.evidence_dir)


def run(name: str, target: Target, params: dict | None = None, **kw):
    return REGISTRY[name].fn(make_ctx(target, **kw), dict(params or {}))


def write_plist(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(plistlib.dumps(obj))


CLEAN_ENTITLEMENTS = {
    "application-identifier": "TEAM123456.com.example.clean",
    "get-task-allow": False,
    "com.apple.developer.default-data-protection": "NSFileProtectionComplete",
    "com.apple.developer.devicecheck.appattest-environment": "production",
}


def clean_binary(extra_strings=(), symbols=("_main", "_objc_msgSend"), **kw) -> bytes:
    opts = dict(pie=True, canary=True, arc=True, cryptid=0, seed="CleanApp")
    opts.update(kw)
    return mk.build_macho(["Hello", "https://api.example.com/v1", *extra_strings], list(symbols), **opts)


def make_clean_app(tmp_path: Path, *, name: str = "CleanApp", info_extra: dict | None = None,
                   entitlements: dict | None = None, profile: bool = True, with_manifest: bool = True,
                   binary: bytes | None = None) -> Path:
    """양호 판정이 나오는 .app 번들을 임시 디렉터리에 생성."""
    app = tmp_path / f"{name}.app"
    info = {
        "CFBundleIdentifier": "com.example.clean", "CFBundleExecutable": name, "CFBundleName": name,
        "CFBundleShortVersionString": "2.0.0", "CFBundleVersion": "200", "MinimumOSVersion": "15.0",
        "NSCameraUsageDescription": "서류 촬영을 위해 카메라를 사용합니다.",
    }
    info.update(info_extra or {})
    write_plist(app / "Info.plist", info)
    if profile:
        write_plist(app / "embedded.mobileprovision", {
            "Name": "Clean Distribution", "TeamName": "Example Corp", "UUID": "11111111-2222-3333-4444-555555555555",
            "Entitlements": CLEAN_ENTITLEMENTS if entitlements is None else entitlements,
            "ExpirationDate": datetime(2030, 1, 1, tzinfo=timezone.utc),
        })
    if with_manifest:
        write_plist(app / "PrivacyInfo.xcprivacy", {
            "NSPrivacyTracking": False, "NSPrivacyTrackingDomains": [],
            "NSPrivacyCollectedDataTypes": [{
                "NSPrivacyCollectedDataType": "NSPrivacyCollectedDataTypePhotosorVideos",
                "NSPrivacyCollectedDataTypeLinked": False, "NSPrivacyCollectedDataTypeTracking": False,
                "NSPrivacyCollectedDataTypePurposes": ["NSPrivacyCollectedDataTypePurposeAppFunctionality"],
            }],
            "NSPrivacyAccessedAPITypes": [],
        })
    (app / name).write_bytes(binary if binary is not None else clean_binary())
    return app


def target_for(app: Path, tmp_path: Path, **kw) -> Target:
    base = dict(platform="ios", package="com.example.clean", app_dir=str(app), evidence_dir=str(tmp_path / "evidence"))
    base.update(kw)
    return Target(**base)


def make_ipa(tmp_path: Path, name: str = "Demo", app_dir: Path = DEMO_APP, extra_files: dict | None = None) -> Path:
    ipa = tmp_path / f"{name}.ipa"
    with zipfile.ZipFile(ipa, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(app_dir.rglob("*")):
            if p.is_file():
                zf.write(p, f"Payload/{app_dir.name}/{p.relative_to(app_dir).as_posix()}")
        for arc, data in (extra_files or {}).items():
            zf.writestr(arc, data)
    return ipa


class StubIos:
    """테스트용 iOS 백엔드. 응답을 고정한다."""

    description = "stub"

    def __init__(self, apps=None, syslog: str = "", ok=(True, "ok"), info=None, shot: bool = True,
                 raise_apps: bool = False):
        self.apps = list(apps or [])
        self.syslog = syslog
        self.ok = ok
        self._info = info if info is not None else {"ProductType": "iPhone12,1", "ProductVersion": "16.7",
                                                     "UniqueDeviceID": "00008030-001234567890ABCD", "PasswordProtected": False}
        self.shot = shot
        self.raise_apps = raise_apps
        self.syslog_calls: list = []

    def available(self):
        return self.ok

    def info(self, key=None, domain=None):
        return self._info.get(key, "") if key else dict(self._info)

    def installed_apps(self, option="list_user"):
        if self.raise_apps:
            raise IosError("ideviceinstaller 실패: 페어링 필요")
        return list(self.apps)

    def syslog_sample(self, seconds=4.0, process=None):
        self.syslog_calls.append(process)
        return self.syslog

    def screenshot(self, dest):
        if self.shot:
            Path(dest).parent.mkdir(parents=True, exist_ok=True)
            Path(dest).write_bytes(b"\x89PNG\r\n\x1a\n")
        return self.shot


DEMO_APP_ENTRY = {"CFBundleIdentifier": "com.example.clean", "CFBundleShortVersionString": "2.0.0",
                  "CFBundleDisplayName": "Clean", "CFBundleExecutable": "CleanApp"}
SILEO_ENTRY = {"CFBundleIdentifier": "org.coolstar.SileoStore", "CFBundleShortVersionString": "2.4", "CFBundleDisplayName": "Sileo"}


@pytest.fixture
def demo_target(tmp_path: Path) -> Target:
    t = demo_project("ios").target
    t.evidence_dir = str(tmp_path / "evidence")
    return t


@pytest.fixture
def clean_target(tmp_path: Path) -> Target:
    return target_for(make_clean_app(tmp_path), tmp_path)


# --- 레지스트리·백엔드 -----------------------------------------------------------

def test_registry_has_all_ios_plugins():
    for name in IOS_PLUGINS:
        assert name in REGISTRY, name
        assert REGISTRY[name].platforms == ("ios",), name
        assert REGISTRY[name].description


def test_make_ios_backends():
    assert isinstance(make_ios("demo"), DemoIos)
    real = make_ios("00008110-ABCDEF")
    assert isinstance(real, Ios) and real.udid == "00008110-ABCDEF"


def test_demo_ios_keeps_existing_interface():
    ios = DemoIos(seed=1)
    ios.started = time.time()
    assert ios.available() == (True, "ok")
    assert ios.info("ProductVersion") == "16.7.10"   # iOS 16 기기: idevicescreenshot(screenshotr) 사용 가능 범위
    apps = ios.installed_apps()
    ids = [a["CFBundleIdentifier"] for a in apps]
    assert "com.example.demoapp" in ids and "org.coolstar.SileoStore" in ids
    assert apps[0]["CFBundleExecutable"] == "DemoApp"
    assert ios.syslog_sample(1, "DemoApp").strip()
    assert ios.syslog_sample(1, "OtherApp") == ""
    # 20초 주기 상태 변화: tick 1 에서는 탈옥 스토어가 사라진다
    ios.started = time.time() - 25
    assert not ios.jailbroken()
    assert "org.coolstar.SileoStore" not in [a["CFBundleIdentifier"] for a in ios.installed_apps()]


# --- 픽스처 ---------------------------------------------------------------------

def test_fixture_generator_is_deterministic_and_committed(tmp_path: Path):
    out = tmp_path / "DemoApp.app"
    mk.write_fixtures(out)
    assert (out / "DemoApp").read_bytes() == (DEMO_APP / "DemoApp").read_bytes()
    assert ((out / "Frameworks" / "DemoAnalytics.framework" / "DemoAnalytics").read_bytes()
            == (DEMO_APP / "Frameworks" / "DemoAnalytics.framework" / "DemoAnalytics").read_bytes())
    for rel in ("PlugIns/DemoShare.appex/DemoShare", "PlugIns/DemoShare.appex/Info.plist"):
        assert (out / rel).read_bytes() == (DEMO_APP / rel).read_bytes(), rel


def test_demo_macho_structure_and_strings():
    data = (DEMO_APP / "DemoApp").read_bytes()
    arches = parse_macho(data)
    assert len(arches) == 1
    a = arches[0]
    assert a.arch == "arm64" and a.is64 and not a.pie and not a.stack_canary and a.arc and not a.restrict
    assert a.cryptid == 0 and a.nsyms > 0
    assert "__TEXT" in a.segments and "__LINKEDIT" in a.segments
    assert "/usr/lib/libobjc.A.dylib" in a.dylibs and a.min_os == "13.0.0" and a.uuid
    strings = set(extract_strings(data))
    for s in ("/Applications/Cydia.app", "/bin/bash", "ptrace", "kSecAttrAccessibleAlways", "CC_MD5", "UIPasteboard",
              "NSLog", "SecTrustEvaluate", "_objc_release"):
        assert s in strings, s
    for s in ("DCAppAttestService", "userDidTakeScreenshotNotification", "___stack_chk_fail"):
        assert s not in strings, s
    fw = parse_macho((DEMO_APP / "Frameworks" / "DemoAnalytics.framework" / "DemoAnalytics").read_bytes())[0]
    assert fw.pie and fw.stack_canary and fw.filetype == mk.MH_DYLIB
    # 앱 확장: Swift 전용(ObjC 런타임 참조 없음), PIE, 카나리 없음, 코드서명 블록 entitlements
    ext_data = (DEMO_APP / "PlugIns" / "DemoShare.appex" / "DemoShare").read_bytes()
    ext = parse_macho(ext_data)[0]
    assert ext.pie and not ext.stack_canary and ext.swift and not ext.arc and ext.cs_size > 0
    assert entitlements_from_macho(ext_data)["get-task-allow"] is True
    assert "systemUptime" in set(extract_strings(ext_data))


def test_demo_fixture_files_present():
    for rel in ("Info.plist", "embedded.mobileprovision", "PrivacyInfo.xcprivacy", "DemoApp",
                "Frameworks/DemoAnalytics.framework/Info.plist", "Frameworks/DemoAnalytics.framework/DemoAnalytics",
                "PlugIns/DemoShare.appex/Info.plist", "PlugIns/DemoShare.appex/DemoShare"):
        assert (DEMO_APP / rel).is_file(), rel
    assert not (DEMO_APP / "PlugIns" / "DemoShare.appex" / "PrivacyInfo.xcprivacy").exists()   # 확장 매니페스트 없음 시나리오
    assert list((DEMO_APP.parent / "src").glob("*.swift"))


# --- 번들 해석 -------------------------------------------------------------------

def test_resolve_bundle_from_app_dir(demo_target: Target):
    b = resolve_bundle(make_ctx(demo_target))
    assert b.bundle_id == "com.example.demoapp" and b.executable_name == "DemoApp"
    assert b.executable and b.executable.endswith("DemoApp") and b.source == "app_dir"
    assert b.entitlements_source == SOURCE_PROFILE
    assert b.entitlements["get-task-allow"] is True
    assert b.mobileprovision and b.mobileprovision["TeamName"] == "Example Corp"
    assert b.privacy_manifest and b.privacy_manifest["NSPrivacyTracking"] is True
    assert [Path(f).name for f in b.frameworks] == ["DemoAnalytics.framework"]
    assert b.warnings == [] and b.label == ""
    # 앱 확장(PlugIns/*.appex)은 BundleInfo 로 재귀 해석된다
    assert [e.label for e in b.extensions] == ["PlugIns/DemoShare.appex"]
    ext = b.extensions[0]
    assert ext.bundle_id == "com.example.demoapp.share" and ext.executable_name == "DemoShare" and ext.executable
    assert ext.entitlements_source == SOURCE_CODESIGN and ext.entitlements["get-task-allow"] is True
    assert ext.privacy_manifest is None and ext.extensions == []


def test_resolve_bundle_preconditions(tmp_path: Path):
    with pytest.raises(BundleError) as e:
        resolve_bundle(make_ctx(Target(platform="android", package="x", app_dir=str(DEMO_APP))))
    assert e.value.kind == "skip"
    with pytest.raises(BundleError) as e:
        resolve_bundle(make_ctx(Target(platform="ios", package="x")))
    assert e.value.kind == "skip"
    with pytest.raises(BundleError) as e:
        resolve_bundle(make_ctx(Target(platform="ios", package="x", app_dir=str(tmp_path / "missing.app"))))
    assert e.value.kind == "error"
    with pytest.raises(BundleError) as e:
        resolve_bundle(make_ctx(Target(platform="ios", package="x", ipa=str(tmp_path / "missing.ipa"))))
    assert e.value.kind == "error"
    # 플러그인 결과 매핑: skip / error
    assert run("ios.plist_ats", Target(platform="ios", package="x")).status == "skip"
    assert run("ios.plist_ats", Target(platform="android", package="x", app_dir=str(DEMO_APP))).status == "skip"
    assert run("ios.plist_ats", Target(platform="ios", package="x", app_dir=str(tmp_path / "nope.app"))).status == "error"


def test_resolve_bundle_locates_app_inside_directory(tmp_path: Path):
    root = tmp_path / "extracted"
    app = make_clean_app(root / "Payload")
    b = resolve_bundle(make_ctx(target_for(root, tmp_path)))
    assert Path(b.app_dir) == app


def test_ipa_extraction_cache_and_reextract(tmp_path: Path):
    ipa = make_ipa(tmp_path)
    target = Target(platform="ios", package="com.example.demoapp", ipa=str(ipa), evidence_dir=str(tmp_path / "evidence"))
    state: dict = {}
    b = resolve_bundle(make_ctx(target, state=state))
    expected = tmp_path / "evidence" / "ipa" / "Demo" / "Payload" / "DemoApp.app"
    assert Path(b.app_dir) == expected and b.source == "ipa"
    assert b.bundle_id == "com.example.demoapp" and b.entitlements["get-task-allow"] is True
    assert state["ipa_extract"]["app_dir"] == str(expected)
    assert (expected.parent.parent / ".xraygun-ipa.json").is_file()
    # 캐시 재사용: 추출 디렉터리에 표식 파일을 두고 다시 해석해도 유지된다 (같은 state, 다른 state 모두)
    sentinel = expected / "sentinel.txt"
    sentinel.write_text("x")
    resolve_bundle(make_ctx(target, state=state))
    resolve_bundle(make_ctx(target, state={}))
    assert sentinel.is_file()
    # IPA 변경(mtime·크기) → 재추출
    ipa2 = make_ipa(tmp_path, extra_files={"Payload/DemoApp.app/extra.txt": "changed"})
    st = ipa.stat()
    os.utime(ipa2, (st.st_atime + 10, st.st_mtime + 10))
    b2 = resolve_bundle(make_ctx(target, state=state))
    assert Path(b2.app_dir) == expected
    assert not sentinel.exists() and (expected / "extra.txt").is_file()


def test_ipa_extraction_ignores_zip_slip_entries(tmp_path: Path):
    ipa = make_ipa(tmp_path, name="Slip", extra_files={"../evil.txt": "x", "/abs.txt": "y"})
    target = Target(platform="ios", package="com.example.demoapp", ipa=str(ipa), evidence_dir=str(tmp_path / "evidence"))
    resolve_bundle(make_ctx(target))
    assert not (tmp_path / "evidence" / "ipa" / "evil.txt").exists()
    assert not (tmp_path / "evil.txt").exists()
    assert not Path("/abs.txt").exists()


def test_ipa_invalid_zip_is_error(tmp_path: Path):
    bad = tmp_path / "bad.ipa"
    bad.write_bytes(b"not a zip")
    r = run("ios.plist_ats", Target(platform="ios", package="x", ipa=str(bad), evidence_dir=str(tmp_path / "ev")))
    assert r.status == "error" and "IPA 추출 실패" in r.summary


def test_plugins_run_from_ipa(tmp_path: Path):
    ipa = make_ipa(tmp_path)
    target = Target(platform="ios", package="com.example.demoapp", ipa=str(ipa), evidence_dir=str(tmp_path / "evidence"))
    assert run("ios.plist_ats", target).status == "fail"
    assert run("ios.binary_protections", target).status == "fail"
    inv = run("ios.bundle_inventory", target)
    assert inv.status == "review" and inv.data["source"] == "ipa"


# --- entitlements 추출 우선순위 ------------------------------------------------------

def test_entitlements_from_codesign_block_preferred_over_profile(tmp_path: Path):
    binary = clean_binary(extra_strings=[DECOY_XML, ENTITLEMENT_XML])
    app = make_clean_app(tmp_path, binary=binary, entitlements={"application-identifier": "X", "get-task-allow": True})
    b = resolve_bundle(make_ctx(target_for(app, tmp_path)))
    assert b.entitlements_source == SOURCE_CODESIGN
    assert b.entitlements["get-task-allow"] is False
    assert run("ios.entitlements", target_for(app, tmp_path), {"check": "get-task-allow"}).status == "pass"


def test_entitlements_from_macho_picks_block_with_application_identifier():
    data = b"junk\0" + DECOY_XML.encode() + b"\0\0" + ENTITLEMENT_XML.encode() + b"\0tail"
    ent = entitlements_from_macho(data)
    assert ent and ent["application-identifier"] == "TEAM123456.com.example.clean"
    assert entitlements_from_macho(b"\xca\xfe\x00no plist here") is None
    fallback = ('<?xml version="1.0"?><plist version="1.0"><dict><key>get-task-allow</key><true/></dict></plist>').encode()
    assert entitlements_from_macho(fallback) == {"get-task-allow": True}


def test_entitlements_extra_path_has_highest_priority(tmp_path: Path):
    ent_file = tmp_path / "ent.plist"
    write_plist(ent_file, {"application-identifier": "X.y", "get-task-allow": True})
    binary = clean_binary(extra_strings=[ENTITLEMENT_XML])
    app = make_clean_app(tmp_path, binary=binary)
    target = target_for(app, tmp_path, extra={"entitlements": str(ent_file)})
    b = resolve_bundle(make_ctx(target))
    assert b.entitlements_source == SOURCE_EXTRA and b.entitlements["get-task-allow"] is True
    assert run("ios.entitlements", target, {"check": "get-task-allow"}).status == "fail"
    # 경로가 없으면 경고를 남기고 다음 후보(코드서명 블록) 사용
    target2 = target_for(app, tmp_path, extra={"entitlements": str(tmp_path / "missing.plist")})
    b2 = resolve_bundle(make_ctx(target2))
    assert b2.entitlements_source == SOURCE_CODESIGN and any("존재하지 않음" in w for w in b2.warnings)


def test_mobileprovision_cms_wrapped_is_sliced(tmp_path: Path):
    app = make_clean_app(tmp_path)
    xml = plistlib.dumps({"Name": "Wrapped", "Entitlements": {"application-identifier": "T.a", "get-task-allow": True},
                          "ProvisionedDevices": ["00008110-0000000000000001"]})
    (app / "embedded.mobileprovision").write_bytes(b"\x30\x82\x1a\x2b\x06\x09junk" + xml + b"\x00\x00trailer-signature")
    b = resolve_bundle(make_ctx(target_for(app, tmp_path)))
    assert b.entitlements_source == SOURCE_PROFILE and b.mobileprovision["Name"] == "Wrapped"
    assert profile_type(b.mobileprovision) == "development"


def test_entitlements_missing_is_review(tmp_path: Path):
    app = make_clean_app(tmp_path, profile=False)
    r = run("ios.entitlements", target_for(app, tmp_path), {"check": "get-task-allow"})
    assert r.status == "review" and "codesign" in r.summary


# --- ios.plist_ats ---------------------------------------------------------------

def test_plist_ats_fail_on_demo(demo_target: Target):
    r = run("ios.plist_ats", demo_target)
    assert r.status == "fail"
    joined = "\n".join(r.evidence)
    assert "NSAllowsArbitraryLoads=true" in joined
    assert "legacy-api.example.com" in joined and "TLSv1.0" in joined
    assert "NSExceptionRequiresForwardSecrecy=false" in joined
    assert "→" in r.summary


def test_plist_ats_pass_without_ats(clean_target: Target):
    r = run("ios.plist_ats", clean_target)
    assert r.status == "pass" and "미설정" in r.summary


def test_plist_ats_review_and_pass_variants(tmp_path: Path):
    app = make_clean_app(tmp_path, name="Web", info_extra={"NSAppTransportSecurity": {"NSAllowsArbitraryLoadsInWebContent": True}})
    r = run("ios.plist_ats", target_for(app, tmp_path))
    assert r.status == "review" and "NSAllowsArbitraryLoadsInWebContent" in r.evidence[0]
    app2 = make_clean_app(tmp_path, name="Strict", info_extra={"NSAppTransportSecurity": {
        "NSExceptionDomains": {"api.example.com": {"NSExceptionMinimumTLSVersion": "TLSv1.2", "NSIncludesSubdomains": True}},
        "NSPinnedDomains": {"api.example.com": {}}}})
    r2 = run("ios.plist_ats", target_for(app2, tmp_path))
    assert r2.status == "pass" and any("NSPinnedDomains" in e for e in r2.evidence)
    app3 = make_clean_app(tmp_path, name="Tls11", info_extra={"NSAppTransportSecurity": {
        "NSExceptionDomains": {"old.example.com": {"NSExceptionMinimumTLSVersion": "TLSv1.1"}}}})
    assert run("ios.plist_ats", target_for(app3, tmp_path)).status == "fail"


# --- ios.plist_url_schemes ---------------------------------------------------------

def test_url_schemes_review_on_demo(demo_target: Target):
    r = run("ios.plist_url_schemes", demo_target)
    assert r.status == "review"
    assert r.data["schemes"] == ["demoapp"]
    assert "applinks:demo.example.com" in r.data["associated_domains"]
    assert any(e.startswith("URL 스킴 demoapp://") for e in r.evidence)
    assert any("LSApplicationQueriesSchemes" in e for e in r.evidence)


def test_url_schemes_pass_when_absent(clean_target: Target):
    r = run("ios.plist_url_schemes", clean_target)
    assert r.status == "pass" and r.data["schemes"] == [] and r.data["associated_domains"] == []


def test_url_schemes_flags_generic_scheme(tmp_path: Path):
    app = make_clean_app(tmp_path, info_extra={"CFBundleURLTypes": [{"CFBundleURLSchemes": ["https", "myapp"]}]})
    r = run("ios.plist_url_schemes", target_for(app, tmp_path))
    assert r.status == "review" and any("일반 스킴" in e for e in r.evidence)


# --- ios.entitlements ---------------------------------------------------------------

def test_entitlements_get_task_allow(demo_target: Target, clean_target: Target):
    r = run("ios.entitlements", demo_target, {"check": "get-task-allow"})
    assert r.status == "fail" and "get-task-allow=true" in r.summary
    assert any("development" in e for e in r.evidence)
    assert run("ios.entitlements", clean_target, {"check": "get-task-allow"}).status == "pass"


def test_entitlements_data_protection(demo_target: Target, clean_target: Target, tmp_path: Path):
    r = run("ios.entitlements", demo_target, {"check": "data-protection"})
    assert r.status == "review" and "미설정" in r.summary
    assert run("ios.entitlements", clean_target, {"check": "data-protection"}).status == "pass"
    for value, status in (("NSFileProtectionCompleteUnlessOpen", "pass"), ("NSFileProtectionNone", "fail"),
                          ("NSFileProtectionCompleteUntilFirstUserAuthentication", "review")):
        app = make_clean_app(tmp_path / value, entitlements={**CLEAN_ENTITLEMENTS, "com.apple.developer.default-data-protection": value})
        res = run("ios.entitlements", target_for(app, tmp_path), {"check": "data-protection"})
        assert res.status == status, (value, res.summary)


def test_entitlements_app_attest_and_summary(demo_target: Target, clean_target: Target):
    r = run("ios.entitlements", demo_target, {"check": "app-attest"})
    assert r.status == "review" and "appattest-environment 없음" in r.summary
    r2 = run("ios.entitlements", clean_target, {"check": "app-attest"})
    assert r2.status == "review" and "production" in r2.summary
    s = run("ios.entitlements", demo_target, {"check": "summary"})
    assert s.status == "review" and "keychain-access-groups" in s.data["keys"]
    assert any(e.startswith("get-task-allow=true") for e in s.evidence)
    assert run("ios.entitlements", demo_target).status == "review"  # 기본값 summary


# --- ios.privacy_manifest -----------------------------------------------------------

def test_privacy_manifest_missing_depends_on_required_reason_api_usage(tmp_path: Path):
    """매니페스트 부재는 Required Reason API 심볼이 실행파일에 있을 때만 취약, 없으면 선언 의무 여부 확인(확인필요)."""
    app = make_clean_app(tmp_path / "none", with_manifest=False)
    r = run("ios.privacy_manifest", target_for(app, tmp_path))
    assert r.status == "review" and "PrivacyInfo.xcprivacy 없음" in r.summary and "→" in r.summary
    assert "NSCameraUsageDescription" in r.data["usage_keys"] and r.data["required_reason"] == {}
    uses = make_clean_app(tmp_path / "uses", with_manifest=False,
                          binary=clean_binary(extra_strings=["standardUserDefaults", "_OBJC_CLASS_$_NSUserDefaults", "systemUptime"],
                                              symbols=("_main", "_statfs", "_fstatfs64")))
    r2 = run("ios.privacy_manifest", target_for(uses, tmp_path))
    assert r2.status == "fail" and "NSUserDefaults" in r2.summary and "systemUptime" in r2.summary and "→" in r2.summary
    assert r2.data["required_reason"] == {"NSPrivacyAccessedAPICategorySystemBootTime": ["systemUptime"],
                                          "NSPrivacyAccessedAPICategoryDiskSpace": ["statfs"],
                                          "NSPrivacyAccessedAPICategoryUserDefaults": ["NSUserDefaults"]}
    assert any("시스템 부팅 시간(NSPrivacyAccessedAPICategorySystemBootTime): systemUptime" in e for e in r2.evidence)


def test_required_reason_usage_matches_symbol_boundaries(tmp_path: Path):
    p = tmp_path / "bin"
    p.write_bytes(b"\0".join([b"_fstatfs", b"statfs64", b"NSUserDefaultsDidChangeNotification", b"activeInputModes", b"abc"]) + b"\0")
    found = required_reason_usage(str(p))
    assert found["NSPrivacyAccessedAPICategoryDiskSpace"] == ["fstatfs"]            # statfs 는 fstatfs·statfs64 안에서 일치하지 않음
    assert found["NSPrivacyAccessedAPICategoryUserDefaults"] == ["NSUserDefaults"]
    assert found["NSPrivacyAccessedAPICategoryActiveKeyboards"] == ["activeInputModes"]
    assert "NSPrivacyAccessedAPICategorySystemBootTime" not in found
    assert required_reason_usage(None) == {} and required_reason_usage(str(tmp_path / "missing")) == {}


def test_privacy_manifest_review_on_demo(demo_target: Target):
    r = run("ios.privacy_manifest", demo_target)
    assert r.status == "review"
    assert r.data["tracking"] is True and r.data["tracking_domains"] == ["analytics.example.com"]
    assert "NSPrivacyCollectedDataTypeDeviceID" in r.data["collected_types"]
    assert r.data["accessed_apis"] == ["NSPrivacyAccessedAPICategoryUserDefaults"]
    assert r.data["required_reason"] == {"NSPrivacyAccessedAPICategoryUserDefaults": ["NSUserDefaults"]}   # 주 실행파일, 선언과 일치
    joined = "\n".join(r.evidence)
    assert "NSLocationWhenInUseUsageDescription" in joined and "/ 수집 유형: 선언 없음" in joined
    assert not re.search(r"[↔←≠]", joined)  # 대조 구분자는 텍스트(" / 수집 유형: "), 허용 화살표는 → 뿐
    assert "DemoAnalytics.framework" in joined
    assert any("NSContactsUsageDescription 설명 문구 미흡" in f for f in r.data["flags"])
    # 앱 확장: 매니페스트 없음 + systemUptime 사용 → 앱 매니페스트에 SystemBootTime 미선언 불일치
    assert any(f.startswith("PlugIns/DemoShare.appex: 시스템 부팅 시간 API 심볼(systemUptime)") and "미선언" in f for f in r.data["flags"])
    assert not any("UserDefaults" in f and "PlugIns" in f for f in r.data["flags"])   # UserDefaults 는 앱 매니페스트가 선언
    assert r.data["extensions"]["PlugIns/DemoShare.appex"]["manifest"] is False


def test_privacy_manifest_validates_reason_codes_and_binary_symbols(tmp_path: Path):
    app = make_clean_app(tmp_path, binary=clean_binary(extra_strings=["activeInputModes"]))
    write_plist(app / "PrivacyInfo.xcprivacy", {
        "NSPrivacyTracking": False, "NSPrivacyTrackingDomains": [],
        "NSPrivacyAccessedAPITypes": [
            {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults", "NSPrivacyAccessedAPITypeReasons": ["CA92.1"]},
            {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryDiskSpace", "NSPrivacyAccessedAPITypeReasons": ["E174.1", "XXXX.9"]},
            {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryBogus", "NSPrivacyAccessedAPITypeReasons": ["35F9.1"]},
        ]})
    r = run("ios.privacy_manifest", target_for(app, tmp_path))
    flags = "\n".join(r.data["flags"])
    assert r.status == "review"
    assert "NSPrivacyAccessedAPICategoryDiskSpace 사유 코드 XXXX.9 는 승인 목록" in flags
    assert "NSPrivacyAccessedAPICategoryBogus 는 Required Reason API 카테고리 목록에 없음" in flags
    assert "활성 키보드 API 심볼(activeInputModes) 이나 NSPrivacyAccessedAPITypes 에 NSPrivacyAccessedAPICategoryActiveKeyboards 미선언" in flags
    assert not any("UserDefaults" in f for f in r.data["flags"])


def test_privacy_manifest_clean_has_no_flags(clean_target: Target):
    r = run("ios.privacy_manifest", clean_target)
    assert r.status == "review" and r.data["flags"] == []
    assert any("NSCameraUsageDescription" in e and "NSPrivacyCollectedDataTypePhotosorVideos" in e for e in r.evidence)


def test_privacy_manifest_detects_tracking_inconsistencies(tmp_path: Path):
    app = make_clean_app(tmp_path)
    write_plist(app / "PrivacyInfo.xcprivacy", {"NSPrivacyTracking": True, "NSPrivacyTrackingDomains": [],
                                                "NSPrivacyAccessedAPITypes": [{"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryFileTimestamp"}]})
    r = run("ios.privacy_manifest", target_for(app, tmp_path))
    flags = "\n".join(r.data["flags"])
    assert "NSUserTrackingUsageDescription 없음" in flags and "NSPrivacyTrackingDomains 비어 있음" in flags
    assert "사유 코드 누락" in flags


# --- ios.binary_protections -----------------------------------------------------------

def test_binary_protections_fail_on_demo(demo_target: Target):
    r = run("ios.binary_protections", demo_target)
    assert r.status == "fail"
    assert "PIE 미적용" in r.summary and "카나리" not in r.summary and any("스택 카나리 심볼 없음" in e for e in r.evidence)
    assert r.data["arches"][0]["arch"] == "arm64" and r.data["arches"][0]["cryptid"] == 0
    assert any("__RESTRICT 세그먼트 없음" in e for e in r.evidence)


def test_binary_protections_pass_on_clean(clean_target: Target):
    r = run("ios.binary_protections", clean_target)
    assert r.status == "pass" and "PIE·스택 카나리·ARC 적용" in r.summary


def test_binary_protections_arc_variants(tmp_path: Path):
    no_arc = make_clean_app(tmp_path / "noarc", binary=clean_binary(arc=False))
    r = run("ios.binary_protections", target_for(no_arc, tmp_path))
    assert r.status == "review" and "_objc_release" in r.summary
    swift = make_clean_app(tmp_path / "swift", binary=clean_binary(arc=False, symbols=("_main", "_swift_release")))
    r2 = run("ios.binary_protections", target_for(swift, tmp_path))
    assert r2.status == "pass" and any("Swift 런타임" in e for e in r2.evidence)


def test_binary_protections_fat_encrypted_restrict(tmp_path: Path):
    arm = clean_binary(cputype=mk.CPU_TYPE_ARM64, cpusubtype=mk.CPU_SUBTYPE_ARM64_ALL)
    x86 = clean_binary(pie=False, cputype=mk.CPU_TYPE_X86_64, cpusubtype=mk.CPU_SUBTYPE_X86_64_ALL)
    fat = mk.build_fat([(mk.CPU_TYPE_ARM64, mk.CPU_SUBTYPE_ARM64_ALL, arm), (mk.CPU_TYPE_X86_64, mk.CPU_SUBTYPE_X86_64_ALL, x86)])
    arches = parse_macho(fat)
    assert [a.arch for a in arches] == ["arm64", "x86_64"] and arches[0].pie and not arches[1].pie
    app = make_clean_app(tmp_path / "fat", binary=fat)
    r = run("ios.binary_protections", target_for(app, tmp_path))
    assert r.status == "fail" and "x86_64 PIE 미적용" in r.summary and "arm64 PIE" not in r.summary
    enc = make_clean_app(tmp_path / "enc", binary=clean_binary(cryptid=1, restrict=True))
    r2 = run("ios.binary_protections", target_for(enc, tmp_path))
    assert r2.status == "pass" and "FairPlay 암호화" in r2.summary
    assert any("__RESTRICT 세그먼트 있음" in e for e in r2.evidence)


def test_binary_protections_not_macho_and_missing(tmp_path: Path):
    app = make_clean_app(tmp_path / "txt", binary=b"#!/bin/sh\necho not a macho binary at all\n")
    r = run("ios.binary_protections", target_for(app, tmp_path))
    assert r.status == "error" and "Mach-O" in r.summary
    app2 = make_clean_app(tmp_path / "gone")
    (app2 / "CleanApp").unlink()
    assert run("ios.binary_protections", target_for(app2, tmp_path)).status == "skip"
    with pytest.raises(MachoError):
        parse_macho(b"\xca\xfe\xba\xbe\x00\x00\x00\x00")


def add_framework(app: Path, name: str, bundle_id: str | None, **macho) -> str:
    """app/Frameworks 에 프레임워크를 만들고 라벨을 돌려준다. 실제 dylib 처럼 MH_PIE 는 없다."""
    folder = app / "Frameworks" / f"{name}.framework"
    folder.mkdir(parents=True)
    if bundle_id:
        write_plist(folder / "Info.plist", {"CFBundleIdentifier": bundle_id, "CFBundleExecutable": name})
    (folder / name).write_bytes(clean_binary(**{"seed": name, "pie": False, "filetype": mk.MH_DYLIB, **macho}))
    return f"Frameworks/{name}.framework/{name}"


def framework_result(app: Path, tmp_path: Path):
    return run("ios.binary_protections", target_for(app, tmp_path))


SWIFT_ONLY = {"arc": False, "symbols": ("_swift_release", "_swift_retain")}


@pytest.mark.parametrize("name,bundle_id,macho,reason", [
    ("CleanCore", "com.example.clean.core", {"canary": False}, "스택 카나리 심볼 없음"),
    ("CleanCore", "com.example.clean.core", {"arc": False}, "ARC 심볼 없음"),
    ("CleanCore", "com.example.clean.core", {"canary": False, **SWIFT_ONLY}, "스택 카나리 심볼 없음 (Swift 전용)"),
    ("AcmePay", "org.cocoapods.AcmePay", {"canary": False}, "스택 카나리 심볼 없음"),
    ("NoInfo", None, {"canary": False}, "스택 카나리 심볼 없음"),
    ("UnityFramework", "com.unity3d.framework", {"canary": False}, "스택 카나리 심볼 없음"),
], ids=["canary", "arc", "swift-only", "unknown-pod", "no-info", "unity"])
def test_binary_protections_of_app_frameworks_without_protection_are_review(tmp_path: Path, name, bundle_id, macho, reason):
    """자체 모듈과 출처를 알 수 없는 프레임워크에 보호 기능이 보이지 않으면 이름을 밝히고 확인필요. 취약으로는 올리지 않는다."""
    app = make_clean_app(tmp_path)
    label = add_framework(app, name, bundle_id, **macho)
    r = framework_result(app, tmp_path)
    assert r.status == "review" and f"{label} arm64 {reason}" in r.summary, r.summary
    lines = [e for e in r.evidence if label in e]
    assert lines and not any("PIE" in e for e in lines)                 # PIE 는 실행파일의 옵션
    assert r.data["frameworks"][label]["origin"] in ("app", "unknown")


def test_binary_protections_cover_frameworks_inside_extensions(tmp_path: Path):
    """앱 확장 내부의 프레임워크도 주 번들 기준 라벨로 판정에 들어간다."""
    app = make_clean_app(tmp_path)
    ext = app / "PlugIns" / "Share.appex"
    write_plist(ext / "Info.plist", {"CFBundleIdentifier": "com.example.clean.share", "CFBundleExecutable": "Share"})
    (ext / "Share").write_bytes(clean_binary(seed="Share"))
    add_framework(ext, "Kit", "com.example.clean.kit", canary=False)
    r = framework_result(app, tmp_path)
    assert r.status == "review" and "PlugIns/Share.appex/Frameworks/Kit.framework/Kit arm64 스택 카나리 심볼 없음" in r.summary


def test_binary_protections_unread_framework_is_review(tmp_path: Path):
    """해석되지 않는 프레임워크와 실행파일이 없는 프레임워크는 이름을 밝히고 확인필요."""
    broken = make_clean_app(tmp_path / "broken")
    label = add_framework(broken, "CleanCore", "com.example.clean.core")
    (broken / label).write_bytes(b"!<arch>\nstatic archive, not a mach-o image")
    r = framework_result(broken, tmp_path)
    assert r.status == "review" and f"{label} (Mach-O 해석 실패)" in r.summary and "보호 옵션 미확인" in r.summary
    gone = make_clean_app(tmp_path / "gone")
    (gone / add_framework(gone, "CleanCore", "com.example.clean.core")).unlink()
    r = framework_result(gone, tmp_path)
    assert r.status == "review" and "Frameworks/CleanCore.framework (실행파일 없음)" in r.summary


def test_binary_protections_control_protected_frameworks_pass(tmp_path: Path):
    """대조군: 자체 모듈의 보호 기능이 확인되면 양호의 근거가 된다. ObjC 런타임을 링크하지 않는 C 모듈은 ARC 대상이 아니다."""
    app = make_clean_app(tmp_path)
    labels = [add_framework(app, "CleanCore", "com.example.clean.core"),
              add_framework(app, "CleanUI", "com.example.clean.ui", **SWIFT_ONLY),
              add_framework(app, "CleanCodec", "com.example.clean.codec", arc=False, symbols=(), dylibs=("/usr/lib/libSystem.B.dylib",))]
    r = framework_result(app, tmp_path)
    assert r.status == "pass" and not is_support_only(r) and "PIE·스택 카나리·ARC 적용" in r.summary
    for label in labels:
        assert any(e.startswith(f"내장 프레임워크 {label} (자체 모듈) arm64: 스택 카나리(___stack_chk_fail) 있음") for e in r.evidence)


def test_binary_protections_known_libraries_are_listed_without_deciding(tmp_path: Path):
    """알려진 외부 라이브러리, Apple Swift 런타임, Flutter 의 Dart AOT 코드는 증적에 남기고 판정에는 쓰지 않는다."""
    app = make_clean_app(tmp_path)
    labels = [add_framework(app, "FirebaseCore", "com.google.firebase.core", canary=False),
              add_framework(app, "Alamofire", "org.cocoapods.Alamofire", canary=False, **SWIFT_ONLY),
              add_framework(app, "Flutter", "io.flutter.flutter", canary=False),
              add_framework(app, "App", "io.flutter.flutter.app", canary=False, arc=False, symbols=("_kDartVmSnapshotInstructions",)),
              add_framework(app, "openssl", "org.openssl.ios", canary=False)]
    (app / "Frameworks" / "libswiftCore.dylib").write_bytes(clean_binary(canary=False, pie=False, filetype=mk.MH_DYLIB, seed="swiftCore"))
    (app / labels[-1]).write_bytes(b"not a mach-o image, only text")
    r = framework_result(app, tmp_path)
    assert r.status == "pass" and not is_support_only(r), r.summary
    assert "카나리 심볼 없는 외부 라이브러리 4개" in r.summary and "FirebaseCore" in r.summary
    for label in [*labels, "Frameworks/libswiftCore.dylib"]:
        assert any(label in e for e in r.evidence), label
    assert any(e.startswith(f"내장 프레임워크 {labels[3]} ") and "Dart AOT" in e for e in r.evidence)


def test_binary_protections_main_executable_still_decides_a_fail(tmp_path: Path):
    """실행파일의 PIE·카나리 미적용은 프레임워크 상태와 관계없이 취약이고 프레임워크 결과는 증적에 남는다."""
    app = make_clean_app(tmp_path, binary=clean_binary(pie=False))
    label = add_framework(app, "CleanCore", "com.example.clean.core", canary=False)
    r = framework_result(app, tmp_path)
    assert r.status == "fail" and "PIE 미적용" in r.summary and label not in r.summary
    assert any(label in e and "스택 카나리 심볼 없음" in e for e in r.evidence)


# --- ios.binary_strings -----------------------------------------------------------------

@pytest.mark.parametrize("where", ["main", "extension", "own-framework"])
def test_binary_strings_names_found_are_supporting_evidence(tmp_path: Path, where: str):
    """match_is_pass 의 일치는 정적 링크된 SDK 의 문자열일 수 있으므로 위치와 관계없이 보조 근거이고, 이유를 증적에 적는다."""
    marker = ("_task_get_exception_ports",)
    app = make_clean_app(tmp_path, binary=clean_binary(extra_strings=marker if where == "main" else ()))
    if where == "extension":
        ext = app / "PlugIns" / "Share.appex"
        write_plist(ext / "Info.plist", {"CFBundleIdentifier": "com.example.clean.share", "CFBundleExecutable": "Share"})
        (ext / "Share").write_bytes(clean_binary(extra_strings=marker, seed="Share"))
    elif where == "own-framework":
        add_framework(app, "CleanCore", "com.example.clean.core", extra_strings=marker)
    params = {"mode": "match_is_pass", "pass_summary": "디버거 탐지 구현 흔적", "patterns": [{"regex": "task_get_exception_ports", "desc": "디버거 탐지"}]}
    r = run("ios.binary_strings", target_for(app, tmp_path), params)
    assert r.status == "pass" and is_support_only(r) and r.data["framework_hits"] == 0
    assert any("정적 링크된 SDK" in e for e in r.evidence) and r.evidence[0].startswith("[디버거 탐지] ")


def test_binary_strings_control_searched_absence_is_still_proof(tmp_path: Path):
    """대조군: 모든 바이너리를 읽은 미발견은 그대로 양호의 근거가 된다. 실행파일이 없는 프레임워크가 있으면 확인필요."""
    params = {"patterns": [{"regex": "kSecAttrAccessibleAlways", "desc": "상시 접근 키체인"}]}
    app = make_clean_app(tmp_path)
    label = add_framework(app, "CleanCore", "com.example.clean.core")
    r = run("ios.binary_strings", target_for(app, tmp_path), params)
    assert r.status == "pass" and not is_support_only(r)
    (app / label).unlink()
    r = run("ios.binary_strings", target_for(app, tmp_path), params)
    assert r.status == "review" and any("Frameworks/CleanCore.framework (실행파일 없음)" in e for e in r.evidence)
    main = run("ios.binary_strings", target_for(app, tmp_path), {**params, "scope": "main"})
    assert main.status == "pass" and not is_support_only(main)


def test_binary_strings_match_is_fail(demo_target: Target):
    r = run("ios.binary_strings", demo_target, {
        "mode": "match_is_fail", "fail_summary": "탈옥 경로 문자열",
        "patterns": [{"regex": r"/Applications/Cydia\.app|/bin/bash", "desc": "탈옥 경로"}]})
    assert r.status == "fail" and r.summary.startswith("탈옥 경로 문자열 (2건")
    assert "[탈옥 경로] DemoApp: /Applications/Cydia.app" in r.evidence   # `[설명] <바이너리>: <발췌>` (화살표는 → 만 허용)
    assert r.data["counts"] == {"탈옥 경로": 2}
    assert r.data["binaries"] == DEMO_BINARIES
    assert r.data["scope"] == "all"
    assert r.evidence[-1] == DEMO_SCOPE_ALL


def test_binary_strings_scans_frameworks(demo_target: Target):
    r = run("ios.binary_strings", demo_target, {"mode": "match_is_review", "patterns": [{"regex": r"amplitude\.com", "desc": "분석 도메인"}]})
    assert r.status == "review"
    assert any(e.startswith("[분석 도메인] Frameworks/DemoAnalytics.framework/DemoAnalytics: https://api.amplitude.com") for e in r.evidence)


def test_binary_strings_modes(demo_target: Target):
    present = [{"regex": "ptrace", "desc": "디버거 탐지"}]
    absent = [{"regex": "DCAppAttestService", "desc": "App Attest"}]
    assert is_support_only(run("ios.binary_strings", demo_target, {"mode": "match_is_pass", "patterns": present}))
    r = run("ios.binary_strings", demo_target, {"mode": "match_is_pass", "patterns": absent, "absent_summary": "미구현 → 확인"})
    assert r.status == "review" and r.summary == "미구현 → 확인"
    assert run("ios.binary_strings", demo_target, {"mode": "match_is_pass", "patterns": absent, "absent_status": "fail"}).status == "fail"
    r2 = run("ios.binary_strings", demo_target, {"mode": "match_is_fail", "patterns": absent, "pass_summary": "없음"})
    assert r2.status == "pass" and r2.summary.startswith("없음 → ")  # 판단 절이 없는 요약에는 기본 판단 절을 덧붙인다
    r3 = run("ios.binary_strings", demo_target, {"mode": "match_is_fail", "patterns": absent, "pass_summary": "없음 → 양호"})
    assert r3.summary == "없음 → 양호" and r3.summary.count("→") == 1
    assert run("ios.binary_strings", demo_target, {"mode": "match_is_review", "patterns": present}).status == "review"
    assert run("ios.binary_strings", demo_target, {"patterns": []}).status == "skip"
    ci = run("ios.binary_strings", demo_target, {"patterns": [{"regex": "cydia", "desc": "대소문자 무시", "flags": "i"}]})
    assert ci.status == "fail"
    assert run("ios.binary_strings", demo_target, {"patterns": [{"regex": "cydia", "desc": "대소문자 구분"}]}).status == "pass"


DEMO_BINARIES = ["DemoApp", "Frameworks/DemoAnalytics.framework/DemoAnalytics", "PlugIns/DemoShare.appex/DemoShare"]
DEMO_SCOPE_ALL = ("범위: 전체 바이너리 3개 (DemoApp, Frameworks/DemoAnalytics.framework/DemoAnalytics, "
                  "PlugIns/DemoShare.appex/DemoShare)")
DEMO_SCOPE_MAIN = "범위: 메인 실행 파일 (DemoApp; Frameworks·PlugIns 바이너리 2개 제외)"
ABSENT_PATTERNS = [{"regex": "DCAppAttestService", "desc": "App Attest"}]
PRESENT_PATTERNS = [{"regex": "ptrace", "desc": "디버거 탐지"}]


@pytest.mark.parametrize("mode", ["match_is_fail", "match_is_review"])
def test_binary_strings_absent_status_applies_in_fail_and_review_modes(demo_target: Target, mode: str):
    """ios.binary_strings 의 absent_status 는 source.grep 과 같은 의미론으로 모든 모드에서 반영된다: fail/review 모드의 미일치는
    pass(기본) | review | fail, 요약은 absent_summary(없으면 pass_summary)에 판단 절을 보강하고 증적에는 범위 줄을 유지한다."""
    base = {"mode": mode, "patterns": ABSENT_PATTERNS, "pass_summary": "참조 없음 → 양호"}
    default = run("ios.binary_strings", demo_target, base)
    assert default.status == "pass" and default.summary == "참조 없음 → 양호" and default.evidence == [DEMO_SCOPE_ALL]
    assert run("ios.binary_strings", demo_target, dict(base, absent_status="pass")).status == "pass"
    rv = run("ios.binary_strings", demo_target, dict(base, absent_status="review", absent_summary="참조 없음 → 적용 여부 수동 확인"))
    assert rv.status == "review" and rv.summary == "참조 없음 → 적용 여부 수동 확인" and rv.evidence == [DEMO_SCOPE_ALL]
    assert rv.data["counts"] == {} and rv.data["scope"] == "all" and rv.data["binaries"] == DEMO_BINARIES
    fl = run("ios.binary_strings", demo_target, dict(base, absent_status="fail", absent_summary="보호 구현 없음 → 취약"))
    assert fl.status == "fail" and fl.summary == "보호 구현 없음 → 취약" and fl.evidence == [DEMO_SCOPE_ALL]
    # absent_summary 가 없으면 pass_summary 를 쓰고, 판단 절이 없으면 기본 판단 절을 덧붙인다 (checks.base.ensure_judgement)
    fallback = run("ios.binary_strings", demo_target, {"mode": mode, "patterns": ABSENT_PATTERNS, "absent_status": "review",
                                                       "pass_summary": "참조 없음"})
    assert fallback.status == "review" and fallback.summary == "참조 없음 → 정적 분석 범위에서 해당 위험 미확인"
    empty = run("ios.binary_strings", demo_target, {"mode": mode, "patterns": ABSENT_PATTERNS, "pass_summary": ""})
    assert empty.status == "pass" and empty.summary == "정적 분석 범위에서 해당 위험 미확인"       # 빈 요약은 기본 판단 절만
    # scope main 에서도 범위 줄을 유지한다
    main = run("ios.binary_strings", demo_target, dict(base, absent_status="review", scope="main"))
    assert main.status == "review" and main.evidence == [DEMO_SCOPE_MAIN] and main.data["binaries"] == ["DemoApp"]
    # 일치가 있으면 absent_status 와 무관하게 모드별로 판정한다
    present = run("ios.binary_strings", demo_target, {"mode": mode, "patterns": PRESENT_PATTERNS, "absent_status": "fail",
                                                      "fail_summary": "디버거 탐지 문자열 → 영향 확인"})
    assert present.status == ("fail" if mode == "match_is_fail" else "review")
    assert present.summary.startswith("디버거 탐지 문자열 → 영향 확인 (") and present.summary.count("→") == 1
    assert present.evidence[-1] == DEMO_SCOPE_ALL and any(e.startswith("[디버거 탐지] ") for e in present.evidence)


def test_binary_strings_invalid_absent_status_is_structured_error(demo_target: Target):
    for mode in ("match_is_fail", "match_is_review"):
        bad = run("ios.binary_strings", demo_target, {"mode": mode, "patterns": PRESENT_PATTERNS, "absent_status": "skip"})
        assert bad.status == "error", mode
        assert bad.summary == "absent_status 값 오류 ('skip') → pass | review | fail 중 하나로 수정 필요"
    # 빈 값은 기본값(pass)으로 처리한다 (source.grep 과 동일)
    assert run("ios.binary_strings", demo_target, {"mode": "match_is_fail", "patterns": ABSENT_PATTERNS, "absent_status": ""}).status == "pass"


def test_binary_strings_match_is_pass_absent_handling_is_unchanged(demo_target: Target):
    base = {"mode": "match_is_pass", "patterns": ABSENT_PATTERNS, "pass_summary": "구현 흔적", "absent_summary": "흔적 없음 → 미구현 가능성"}
    r = run("ios.binary_strings", demo_target, base)
    assert r.status == "review" and r.summary == "흔적 없음 → 미구현 가능성" and r.evidence == [DEMO_SCOPE_ALL]
    assert run("ios.binary_strings", demo_target, dict(base, absent_status="review")).status == "review"
    assert run("ios.binary_strings", demo_target, dict(base, absent_status="fail")).status == "fail"
    assert run("ios.binary_strings", demo_target, dict(base, absent_status="pass")).status == "review"   # 비허용 값은 기본값 처리 (검증기가 거부)
    plain = run("ios.binary_strings", demo_target, dict(base, absent_summary="흔적 없음"))
    assert plain.summary == "흔적 없음 → 미구현 가능성, 동적 점검으로 확인"
    present = run("ios.binary_strings", demo_target, {"mode": "match_is_pass", "patterns": PRESENT_PATTERNS, "pass_summary": "디버거 탐지 구현",
                                                      "absent_status": "fail"})
    assert is_support_only(present) and present.summary.startswith("디버거 탐지 구현 (")
    assert present.summary.endswith("건) → 실제 동작은 동적 점검으로 확인") and present.evidence[-1] == DEMO_SCOPE_ALL


def test_binary_strings_uses_shared_judgement_helper():
    """플러그인 전용 _with_judgement 는 checks.base.ensure_judgement 로 대체되었다 (판단 절 보강 규칙의 단일 구현)."""
    import xraygun.checks.ios_static as S
    from xraygun.checks.base import ensure_judgement
    assert not hasattr(S, "_with_judgement") and S.ensure_judgement is ensure_judgement
    assert ensure_judgement("관찰", "판단") == "관찰 → 판단" and ensure_judgement("관찰 → 이미 있음", "판단") == "관찰 → 이미 있음"
    assert ensure_judgement("", "판단") == "판단"


def test_binary_strings_anchors_and_min_length(tmp_path: Path):
    app = make_clean_app(tmp_path, binary=clean_binary(extra_strings=["systemVersion", "abc", "abcd"], symbols=("_main", "_system")))
    target = target_for(app, tmp_path)
    r = run("ios.binary_strings", target, {"patterns": [{"regex": r"^_?(posix_spawn|popen|system)$", "desc": "명령 실행"}]})
    assert r.status == "fail" and r.evidence[0] == "[명령 실행] CleanApp: _system" and r.data["counts"] == {"명령 실행": 1}
    assert run("ios.binary_strings", target, {"patterns": ["^abc$"]}).status == "pass"
    assert run("ios.binary_strings", target, {"patterns": ["^abcd$"]}).status == "fail"
    many = run("ios.binary_strings", target, {"patterns": [{"regex": ".", "desc": "모두"}], "max_hits": 3})
    assert len([e for e in many.evidence if e.startswith("[모두] ")]) == 3 and sum(many.data["counts"].values()) > 3
    assert many.evidence[-1] == "범위: 전체 바이너리 1개 (CleanApp)"


def test_binary_strings_encrypted_is_review(tmp_path: Path):
    app = make_clean_app(tmp_path, binary=clean_binary(cryptid=1, extra_strings=["/bin/bash"]))
    r = run("ios.binary_strings", target_for(app, tmp_path), {"patterns": ["/bin/bash"]})
    assert r.status == "review" and "FairPlay" in r.summary and r.data["encrypted"] is True


# --- ios.bundle_inventory -----------------------------------------------------------------

def test_bundle_inventory_on_demo(demo_target: Target):
    r = run("ios.bundle_inventory", demo_target)
    assert r.status == "review"
    assert r.data["profile_type"] == "development" and r.data["frameworks"] == ["DemoAnalytics.framework"]
    assert "DemoApp.app.dSYM/" in r.data["debug_files"] and r.data["extensions"] == ["DemoShare.appex"]
    joined = "\n".join(r.evidence)
    assert "Example Corp" in joined and "UIFileSharingEnabled" in joined and "@rpath/DemoAnalytics" in joined
    assert "PlugIns 1개: DemoShare.appex (com.example.demoapp.share, 실행파일 DemoShare, com.apple.share-services, Frameworks 0개)" in joined
    assert "00008110-000000000000001E" in joined


def test_bundle_inventory_app_store_profile(clean_target: Target):
    r = run("ios.bundle_inventory", clean_target)
    assert r.status == "review" and r.data["profile_type"] == "App Store" and r.data["debug_files"] == []


def test_bundle_inventory_reviews_a_documents_folder_opened_to_others(demo_target: Target, clean_target: Target):
    """MASTG-TEST-0303: 공개 설정은 확인할 곳이다. 설정이 없다는 것도 단독으로는 양호가 아닌 보조 근거이다."""
    r = run("ios.bundle_inventory", demo_target, {"file_sharing": True})
    assert r.status == "review" and "UIFileSharingEnabled" in r.data["keys"] and "Documents" in r.summary, (r.summary, r.evidence)
    r = run("ios.bundle_inventory", clean_target, {"file_sharing": True})
    assert r.status == "pass" and r.data["support_only"] is True and "없음" in r.summary, (r.summary, r.data)


def test_profile_type_rules():
    assert profile_type(None) == "없음"
    assert profile_type({"ProvisionsAllDevices": True}) == "enterprise"
    assert profile_type({"ProvisionedDevices": ["x"], "Entitlements": {"get-task-allow": True}}) == "development"
    assert profile_type({"ProvisionedDevices": ["x"], "Entitlements": {"get-task-allow": False}}) == "ad-hoc"
    assert profile_type({"Entitlements": {}}) == "App Store"


# --- 동적 플러그인 -------------------------------------------------------------------------

def test_dynamic_preconditions(demo_target: Target):
    for name in ("ios.device_info", "ios.syslog_sensitive", "ios.jailbreak_detection", "ios.screenshot"):
        assert run(name, demo_target, ios=None).status == "skip", name
        assert run(name, Target(platform="android", package="x"), ios=DemoIos()).status == "skip", name
        r = run(name, demo_target, ios=StubIos(ok=(False, "기기 없음")))
        assert r.status == "error" and "기기 없음" in r.summary, name


def test_device_info(demo_target: Target):
    ios = DemoIos(seed=1)
    r = run("ios.device_info", demo_target, ios=ios)
    assert r.status == "review" and r.data["app"]["CFBundleIdentifier"] == "com.example.demoapp"
    joined = "\n".join(r.evidence)
    assert "ProductVersion=16.7.10" in joined and "UniqueDeviceID=00008110-000000000000001E" in joined
    stub = StubIos(apps=[SILEO_ENTRY])
    r2 = run("ios.device_info", target_for(DEMO_APP, Path("/tmp"), package="com.example.clean"), ios=stub)
    assert r2.status == "review" and "미설치" in r2.summary and r2.data["app"] is None
    assert any("패스코드 미설정" in e for e in r2.evidence)
    r3 = run("ios.device_info", demo_target, ios=StubIos(raise_apps=True))
    assert r3.status == "review" and "조회 불가" in r3.summary


def test_syslog_sensitive_cumulative_state(tmp_path: Path):
    app = make_clean_app(tmp_path)
    target = target_for(app, tmp_path)
    leak = "Nov 08 10:00:00 iphone CleanApp[412] <Notice>: login password=Secret123 ok\n"
    stub = StubIos(syslog=leak)
    state: dict = {}
    r = run("ios.syslog_sensitive", target, {"seconds": 1, "keep": 5}, ios=stub, state=state)
    assert r.status == "fail" and r.data["new"] == 1 and r.data["total"] == 1
    assert state["total_hits"] == 1 and state["scanned"] == 1 and state["process"] == "CleanApp"
    assert stub.syslog_calls == ["CleanApp"]
    assert any("[비밀번호]" in e and "password=Secret123" in e for e in r.evidence)
    stub.syslog = "Nov 08 10:00:01 iphone CleanApp[412] <Notice>: viewDidAppear\n"
    r2 = run("ios.syslog_sensitive", target, {"seconds": 1, "keep": 5}, ios=stub, state=state)
    assert r2.status == "fail" and r2.data["new"] == 0 and r2.data["total"] == 1 and state["scanned"] == 2 and state["samples"] == 2
    clean = run("ios.syslog_sensitive", target, {"seconds": 1}, ios=StubIos(syslog="x normal line\n"))
    assert clean.status == "pass" and clean.data["total"] == 0
    custom = run("ios.syslog_sensitive", target, {"patterns": [{"regex": r"otp=\d{6}", "desc": "OTP"}]},
                 ios=StubIos(syslog="CleanApp[1] <Notice>: otp=123456\n"))
    assert custom.status == "fail" and custom.evidence[0].startswith("집계 시작 ") and "[OTP]" in custom.evidence[2]


def test_removed_value_leaves_the_syslog_result(tmp_path: Path):
    """등록한 값을 빼면 그 값 때문에 센 줄과 건수도 누적에서 빠진다. 다른 까닭으로 찾은 줄은 남는다."""
    target, state = target_for(make_clean_app(tmp_path), tmp_path), {}
    head = "Nov 08 10:00:00 iphone CleanApp[412] <Notice>: "
    stub = StubIos(syslog=f"{head}sent blue-river-7 ok\n{head}login password=Secret123 ok\n")
    keeper = known.Keeper(None, [])
    keeper.fill()
    try:
        row = keeper.add("blue-river-7", "비밀번호")
        assert run("ios.syslog_sensitive", target, {"seconds": 1}, ios=stub, state=state).data["total"] == 2
        keeper.remove(row.id)
        stub.syslog = f"{head}viewDidAppear\n"
        res = run("ios.syslog_sensitive", target, {"seconds": 1}, ios=stub, state=state)
        assert res.data["total"] == 1 and "blue-river-7" not in "\n".join(res.evidence) and any("Secret123" in e for e in res.evidence)
    finally:
        keeper.release()


def test_marking_a_value_judges_the_syslog_lines_already_read_again(tmp_path: Path):
    """시스템 로그는 다시 읽을 수 없으므로 확인할 줄도 남겨 두고, 그 값을 민감하다고 표시하거나 표시를 지우면 다시 판정한다."""
    target, state = target_for(make_clean_app(tmp_path), tmp_path), {}
    head, mail = "Nov 08 10:00:00 iphone CleanApp[412] <Notice>: ", "kim.demo@example.test"
    stub = StubIos(syslog=f"{head}open {mail}\n")
    keeper = known.Keeper(None, [])
    keeper.fill()
    judge = lambda: run("ios.syslog_sensitive", target, {"seconds": 1}, ios=stub, state=state)
    try:
        keeper.add(mail, "이메일")
        res = judge()
        assert res.status == "review" and any(mail in e for e in res.evidence), (res.summary, res.evidence)
        stub.syslog = f"{head}viewDidAppear\n"
        row = keeper.add(mail, marked=True)
        for _ in range(2):
            res = judge()
            assert res.status == "fail" and res.data["total"] == 1 and sum(known.BY_TESTER in e for e in res.evidence) == 1, (res.summary, res.evidence)
        keeper.remove(row.id)
        res = judge()
        assert res.status == "review" and res.data["total"] == 0 and not any(known.BY_TESTER in e for e in res.evidence), (res.summary, res.evidence)
        keeper.remove(row.id)
        assert not any(mail in e for e in judge().evidence)
    finally:
        keeper.release()


def test_syslog_sensitive_on_demo_backend(demo_target: Target):
    ios = DemoIos(seed=7)
    r = run("ios.syslog_sensitive", demo_target, {"seconds": 1}, ios=ios)
    assert r.status in ("pass", "fail", "review") and r.data["process"] == "DemoApp"   # review: <private> 마스킹만 관측된 표본


def test_process_name_resolution(tmp_path: Path, demo_target: Target):
    assert resolve_process_name(make_ctx(demo_target)) == "DemoApp"
    t = Target(platform="ios", package="com.example.other", extra={"process": "OtherProc"})
    assert resolve_process_name(make_ctx(t)) == "OtherProc"
    # 번들·extra 가 없으면 기기 설치 앱 목록의 CFBundleExecutable (idevicesyslog -p 는 정확한 실행파일명이 필요)
    t2 = Target(platform="ios", package="com.example.lastpart")
    state: dict = {}
    stub = StubIos(apps=[{"CFBundleIdentifier": "com.example.lastpart", "CFBundleExecutable": "LastPartApp"}])
    assert resolve_process_name(make_ctx(t2, state=state, ios=stub)) == "LastPartApp"
    assert state["process"] == "LastPartApp" and state["process_source"] == "device"
    assert resolve_process_name(make_ctx(t2, state=state, ios=StubIos())) == "LastPartApp"  # 캐시
    # 기기에서도 찾지 못하면 번들 ID 마지막 요소를 추정값으로 쓰되 캐시하지 않는다 (다음 실행에서 재조회)
    state2: dict = {}
    assert resolve_process_name(make_ctx(t2, state=state2, ios=StubIos(apps=[SILEO_ENTRY]))) == "lastpart"
    assert "process" not in state2 and state2["process_source"] == "package"
    assert resolve_process_name(make_ctx(t2, state=state2)) == "lastpart"  # 백엔드 없음
    t3 = Target(platform="ios", package="com.example.x", app_dir=str(tmp_path / "missing.app"), extra={"process": "Fallback"})
    assert resolve_process_name(make_ctx(t3)) == "Fallback"
    # jailbreak_detection 처럼 이미 조회한 앱 목록을 넘기면 다시 조회하지 않는다
    apps = [{"CFBundleIdentifier": "com.example.lastpart", "CFBundleExecutable": "Given"}]
    assert resolve_process_name(make_ctx(t2, state={}, ios=StubIos(raise_apps=True)), apps=apps) == "Given"


def test_jailbreak_detection_paths(tmp_path: Path):
    app = make_clean_app(tmp_path)
    target = target_for(app, tmp_path)
    log = "Nov 08 10:00:00 iphone CleanApp[412] <Notice>: started\n"
    r = run("ios.jailbreak_detection", target, ios=StubIos(apps=[DEMO_APP_ENTRY, SILEO_ENTRY], syslog=log))
    assert r.status == "review" and r.data == {"jailbroken": True, "active": True, "sideload": []}           # 로그는 앱이 실행됐다는 뜻일 뿐이다
    assert any("org.coolstar.SileoStore (Sileo 2.4)" in e for e in r.evidence)
    r2 = run("ios.jailbreak_detection", target, ios=StubIos(apps=[SILEO_ENTRY], syslog=""))
    assert r2.status == "review" and r2.data == {"jailbroken": True, "active": False, "sideload": []}
    r3 = run("ios.jailbreak_detection", target, ios=StubIos(apps=[DEMO_APP_ENTRY], syslog=log))
    assert r3.status == "review" and r3.data["jailbroken"] is False and "탈옥 흔적 없음" in r3.summary
    assert run("ios.jailbreak_detection", target, ios=StubIos(raise_apps=True)).status == "error"
    demo = DemoIos(seed=3)
    demo.started = time.time()
    assert run("ios.jailbreak_detection", demo_project("ios").target, ios=demo).data["active"] is True


def test_jailbreak_indicators_matching():
    apps = [{"CFBundleIdentifier": "com.saurik.Cydia", "CFBundleDisplayName": "Cydia"},
            {"CFBundleIdentifier": "com.zebra.scanner", "CFBundleDisplayName": "Zebra Scanner"},
            {"CFBundleIdentifier": "xyz.willy.Zebra", "CFBundleDisplayName": "Zebra"},
            {"CFBundleIdentifier": "com.example.bank", "CFBundleDisplayName": "Bank"}]
    ind = jailbreak_indicators(apps)
    assert len(ind) == 2 and any("Cydia" in i for i in ind) and any("xyz.willy.Zebra" in i for i in ind)


def test_screenshot_rotation_and_failure(demo_target: Target, tmp_path: Path):
    ios = DemoIos()
    state: dict = {}
    for _ in range(3):
        r = run("ios.screenshot", demo_target, {"keep": 2}, ios=ios, state=state)
        assert r.status == "review" and Path(r.data["path"]).is_file()
    shots = sorted((tmp_path / "evidence" / "screenshots").glob("ios_*.png"))
    assert len(shots) == 2 and state["count"] == 3 and r.data["kept"] == 2
    assert run("ios.screenshot", demo_target, ios=StubIos(shot=False)).status == "error"


# --- 표현 규칙 --------------------------------------------------------------------------

def test_summaries_follow_writing_rules(demo_target: Target, clean_target: Target):
    emoji = re.compile(r"[\U0001F000-\U0001FAFF☀-➿]")
    results = []
    for name in IOS_PLUGINS:
        for target in (demo_target, clean_target):
            params = {"patterns": [{"regex": "ptrace", "desc": "디버거"}]} if name == "ios.binary_strings" else {}
            ios = DemoIos(seed=1) if name.split(".")[1] in ("device_info", "syslog_sensitive", "jailbreak_detection", "screenshot") else None
            results.append((name, REGISTRY[name].fn(make_ctx(target, ios=ios), params)))
    for name, r in results:
        assert r.status in ("pass", "fail", "review"), (name, r.status, r.summary)
        assert "→" in r.summary, (name, r.summary)  # <관찰 사실> → <영향/판단>
        assert "!" not in r.summary and not emoji.search(r.summary), (name, r.summary)
        assert not re.search(r"\bAI\b|인공지능|스마트", r.summary), (name, r.summary)
        if name != "ios.syslog_sensitive":  # 로그 증적은 기기 출력 원문(마스킹) 을 포함한다
            for e in r.evidence:
                assert not emoji.search(e), (name, e)


# --- 검토 지적 사항 회귀 테스트 (iOS 그룹) ------------------------------------------------

def test_syslog_sensitive_zero_lines_is_review_not_pass(tmp_path: Path):
    """IOS-01: 로그가 한 줄도 수집되지 않은 표본은 양호가 아니라 확인필요."""
    app = make_clean_app(tmp_path)
    target = target_for(app, tmp_path)
    stub = StubIos(syslog="")
    state: dict = {}
    r = run("ios.syslog_sensitive", target, {"seconds": 1}, ios=stub, state=state)
    assert r.status == "review" and "0라인" in r.summary and "→" in r.summary and r.data["scanned"] == 0
    assert any("로그 줄 없음" in e for e in r.evidence)
    # 한 번이라도 로그를 관찰한 뒤의 빈 표본은 누적 기준으로 양호 유지
    stub.syslog = "Nov 08 10:00:00 iphone CleanApp[412] <Notice>: viewDidAppear\n"
    r2 = run("ios.syslog_sensitive", target, {"seconds": 1}, ios=stub, state=state)
    assert r2.status == "pass" and "→" in r2.summary and "스캔 1라인" in r2.summary
    stub.syslog = ""
    r3 = run("ios.syslog_sensitive", target, {"seconds": 1}, ios=stub, state=state)
    assert r3.status == "pass" and state["scanned"] == 1 and state["samples"] == 3


def test_syslog_sensitive_resolves_executable_from_installed_apps(tmp_path: Path):
    """IOS-02: 번들 없이 기기만 연결한 경우 ideviceinstaller 목록의 CFBundleExecutable 로 필터링한다."""
    target = Target(platform="ios", package="com.example.demoapp", device="demo", evidence_dir=str(tmp_path))
    ios = DemoIos(seed=3)
    state: dict = {}
    seen = set()
    for _ in range(4):
        r = run("ios.syslog_sensitive", target, {"seconds": 1}, ios=ios, state=state)
        seen.add(r.status)
        assert r.data["process"] == "DemoApp" and state["process"] == "DemoApp" and state["process_source"] == "device"
    assert state["scanned"] > 0 and seen <= {"pass", "fail", "review"}
    # 기기에서도 못 찾으면 추정 이름을 쓰고 증적에 표시한다
    stub = StubIos(apps=[SILEO_ENTRY], syslog="Nov 08 10:00:00 iphone other[1] <Notice>: hello\n")
    r2 = run("ios.syslog_sensitive", Target(platform="ios", package="com.example.other", device="x"), {"seconds": 1}, ios=stub)
    assert r2.data["process"] == "other" and stub.syslog_calls == ["other"]
    assert any("프로세스 other (패키지명 추정)" in e for e in r2.evidence)


def test_syslog_sensitive_backend_error_is_error(clean_target: Target):
    class Failing(StubIos):
        def syslog_sample(self, seconds=4.0, process=None):
            raise IosError("idevicesyslog 조기 종료 (코드 255): No device found.")
    r = run("ios.syslog_sensitive", clean_target, {"seconds": 1}, ios=Failing())
    assert r.status == "error" and "No device found" in r.summary


def test_jailbreak_detection_without_process_name_is_review(tmp_path: Path):
    """IOS-06: 프로세스명을 확정할 수 없으면 전체 로그로 '활성' 을 판단하지 않고 확인필요."""
    log = "Nov 08 10:00:00 iphone backboardd[60] <Notice>: daemon noise\n"
    stub = StubIos(apps=[SILEO_ENTRY], syslog=log)
    r = run("ios.jailbreak_detection", Target(platform="ios", package="", device="x", evidence_dir=str(tmp_path)), ios=stub)
    assert r.status == "review" and "프로세스명 미확정" in r.summary and "→" in r.summary
    assert r.data == {"jailbroken": True, "active": False, "sideload": []}
    assert stub.syslog_calls == []  # 전체 로그 표본을 뜨지 않는다
    assert any("프로세스명 미확정" in e for e in r.evidence)
    r2 = run("ios.jailbreak_detection", Target(platform="ios", package="", device="x"), ios=StubIos(apps=[DEMO_APP_ENTRY], syslog=log))
    assert r2.status == "review" and r2.data["jailbroken"] is False


def test_jailbreak_detection_log_failure_is_distinguished(tmp_path: Path):
    """IOS-01: 로그 수집 실패(도구 오류)는 '미관측' 과 구분해 확인필요로 남긴다."""
    class Failing(StubIos):
        def syslog_sample(self, seconds=4.0, process=None):
            raise IosError("idevicesyslog 로그 수신 없음: ERROR: Could not connect to lockdownd: Invalid HostID (-21)")
    app = make_clean_app(tmp_path)
    r = run("ios.jailbreak_detection", target_for(app, tmp_path), ios=Failing(apps=[DEMO_APP_ENTRY, SILEO_ENTRY]))
    assert r.status == "review" and "로그 표본 수집 실패" in r.summary and r.data == {"jailbroken": True, "active": False, "sideload": []}
    assert any("lockdownd" in e for e in r.evidence)
    # 프로세스명은 기기 설치 앱 목록에서 확정 (번들 없음) → 활성 판정 가능
    stub = StubIos(apps=[DEMO_APP_ENTRY, SILEO_ENTRY], syslog="Nov 08 10:00:00 iphone CleanApp[412] <Notice>: started\n")
    r2 = run("ios.jailbreak_detection", Target(platform="ios", package="com.example.clean", device="x"), ios=stub)
    assert r2.status == "review" and r2.data["active"] is True and stub.syslog_calls == ["CleanApp"]
    assert any("프로세스 CleanApp" in e for e in r2.evidence)


def test_device_info_data_is_allow_listed(tmp_path: Path):
    """IOS-05: 결과 data 에는 허용 목록 키만 남는다 (state.json·API·리포트로 전파되므로)."""
    import json
    info = {"ProductType": "iPhone14,2", "ProductVersion": "17.5.1", "PhoneNumber": "+82 10-1234-5678",
            "InternationalMobileEquipmentIdentity": "356789012345678", "IntegratedCircuitCardIdentity": "89820000000000000001",
            "UniqueDeviceID": "00008110-000000000000001E", "SerialNumber": "F2LDEMO0001E", "WiFiAddress": "aa:bb:cc:dd:ee:ff",
            "PasswordProtected": True}
    app = {"CFBundleIdentifier": "com.example.clean", "CFBundleShortVersionString": "2.0.0", "CFBundleExecutable": "CleanApp",
           "Path": "/private/var/containers/Bundle/Application/UUID/CleanApp.app", "Entitlements": {"get-task-allow": True}}
    r = run("ios.device_info", Target(platform="ios", package="com.example.clean", device="x"), ios=StubIos(info=info, apps=[app]))
    assert r.status == "review" and r.summary == "기기 정보·앱 설치 상태 수집 완료 → 판정 없음 (정보 항목)"
    dumped = json.dumps(r.to_dict(), ensure_ascii=False)
    for secret in ("+82 10-1234-5678", "356789012345678", "89820000000000000001", "/private/var/containers"):
        assert secret not in dumped, secret
    assert r.data["device"]["ProductType"] == "iPhone14,2" and r.data["device"]["PasswordProtected"] == "true"
    assert r.data["device"]["UniqueDeviceID"] == "00008110-000000000000001E" and "PhoneNumber" not in r.data["device"]
    assert r.data["app"] == {"CFBundleIdentifier": "com.example.clean", "CFBundleShortVersionString": "2.0.0", "CFBundleExecutable": "CleanApp"}


def test_installed_apps_queries_list_all_once():
    """IOS-10: list_all 은 list_user 의 상위 집합이므로 한 번만 조회하고, 실패 시에만 list_user 로 대체."""
    from xraygun.checks.ios_dynamic import _installed_apps

    class Recording(StubIos):
        def __init__(self, fail_all=False):
            super().__init__(apps=[DEMO_APP_ENTRY, SILEO_ENTRY])
            self.options: list[str] = []
            self.fail_all = fail_all

        def installed_apps(self, option="list_user"):
            self.options.append(option)
            if self.fail_all and option == "list_all":
                raise IosError("ideviceinstaller 실패: unknown option list_all")
            return list(self.apps)

    rec = Recording()
    apps, err = _installed_apps(rec)
    assert rec.options == ["list_all"] and len(apps) == 2 and err == ""
    rec2 = Recording(fail_all=True)
    apps2, err2 = _installed_apps(rec2)
    assert rec2.options == ["list_all", "list_user"] and len(apps2) == 2 and err2 == ""
    apps3, err3 = _installed_apps(StubIos(raise_apps=True))
    assert apps3 == [] and "페어링" in err3


def test_entitlements_from_codesign_superblob(tmp_path: Path):
    """IOS-03: LC_CODE_SIGNATURE 의 CSSLOT_ENTITLEMENTS 블록을 직접 해석하므로 앞선 `<?xml` 리터럴에 영향받지 않는다."""
    soap = ('<?xml version="1.0" encoding="UTF-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
            '<soap:Body>%s</soap:Body></soap:Envelope>')
    tmpl = '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN">'
    signed = mk.build_macho(["Hello", soap, tmpl, DECOY_XML], ["_main"], pie=True, canary=True, entitlements=ENTITLEMENT_XML)
    arches = parse_macho(signed)
    assert arches[0].cs_size > 0 and arches[0].pie and arches[0].stack_canary
    ent = entitlements_from_macho(signed)
    assert ent == {"application-identifier": "TEAM123456.com.example.clean", "get-task-allow": False,
                   "com.apple.developer.default-data-protection": "NSFileProtectionComplete"}
    app = make_clean_app(tmp_path, binary=signed, entitlements={"application-identifier": "X", "get-task-allow": True})
    b = resolve_bundle(make_ctx(target_for(app, tmp_path)))
    assert b.entitlements_source == SOURCE_CODESIGN and b.entitlements["get-task-allow"] is False
    # fat 바이너리의 슬라이스 오프셋도 반영된다
    fat = mk.build_fat([(mk.CPU_TYPE_ARM64, mk.CPU_SUBTYPE_ARM64_ALL, signed)])
    assert entitlements_from_macho(fat)["get-task-allow"] is False


def test_entitlements_scan_skips_stray_xml_literals():
    """IOS-03: 서명 구조가 없을 때의 탐색도 `<?xml` 리터럴(SOAP 템플릿·plist 헤더) 뒤의 진짜 블록을 찾는다."""
    soap = b'<?xml version="1.0" encoding="UTF-8"?><soap:Envelope><soap:Body>%s</soap:Body></soap:Envelope>'
    header_only = b'<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN">'
    data = b"junk\0" + soap + b"\0" + header_only + b"\0" * 64 + ENTITLEMENT_XML.encode() + b"\0tail"
    ent = entitlements_from_macho(data)
    assert ent and ent["application-identifier"] == "TEAM123456.com.example.clean"
    # 같은 리터럴이 __cstring 에 있는 비서명 Mach-O (코드서명 블록은 파일 끝에 덧붙인 형태)
    unsigned = mk.build_macho(["Hello", soap.decode(), header_only.decode()], ["_main"]) + b"\0" * 64 + ENTITLEMENT_XML.encode()
    assert entitlements_from_macho(unsigned)["get-task-allow"] is False


def test_parse_macho_tolerates_corrupted_commands_and_fat_slices():
    """IOS-09: 잘린 load command 는 struct.error 대신 건너뛰고, fat 의 손상 슬라이스는 유효 슬라이스를 남긴다."""
    import struct

    def hdr(ncmds, sizeofcmds):
        return struct.pack("<IiIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, ncmds, sizeofcmds, 0x200000, 0)

    for cmd in (0x2, 0xC, 0x21, 0x8000001C, 0x1D):
        data = hdr(1, 8) + struct.pack("<II", cmd, 8)  # 파일 끝에서 잘린 명령
        assert parse_macho(data)[0].arch == "arm64", hex(cmd)
    good = mk.build_macho(["Hello"], ["_main"], pie=True, canary=True)
    bad = b"\xde\xad\xbe\xef" + b"\0" * 60
    fat = struct.pack(">II", 0xCAFEBABE, 2) + struct.pack(">iIIII", 7, 3, 4096, len(bad), 12) \
        + struct.pack(">iIIII", 0x0100000C, 0, 8192, len(good), 12)
    fat = fat.ljust(4096, b"\0") + bad.ljust(4096, b"\0") + good
    assert [a.arch for a in parse_macho(fat)] == ["arm64"]
    with pytest.raises(MachoError):
        parse_macho(struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">iIIII", 7, 3, 4096, 64, 12).ljust(4096, b"\0") + bad)


def test_ipa_extraction_size_limits(tmp_path: Path, monkeypatch):
    """IOS-09: 압축 해제 총량·항목 수 한도를 넘는 IPA 는 오류로 중단한다."""
    import xraygun.checks.ios_static as S
    ipa = make_ipa(tmp_path)
    target = Target(platform="ios", package="com.example.demoapp", ipa=str(ipa), evidence_dir=str(tmp_path / "evidence"))
    monkeypatch.setattr(S, "_IPA_MAX_BYTES", 1024)
    r = run("ios.plist_ats", target)
    assert r.status == "error" and "IPA 크기 초과" in r.summary
    monkeypatch.setattr(S, "_IPA_MAX_BYTES", 4 << 30)
    monkeypatch.setattr(S, "_IPA_MAX_ENTRIES", 2)
    r2 = run("ios.plist_ats", target, evidence_dir=str(tmp_path / "evidence2"))
    assert r2.status == "error" and "IPA 항목 수 초과" in r2.summary


def test_extract_strings_utf8_and_separators():
    """IOS-08: strings(1) 의미론 - 제어 문자로 분리, UTF-8 문자열 보존 (latin-1 깨짐 없음)."""
    data = b"\0".join([b"abc", b"abcd", "비밀번호=%@".encode("utf-8"), b"tab\there", b"line\nbreak", b"ctl\x01split",
                       b"\xff\xfejunk", "héllo wörld".encode("utf-8")]) + b"\0"
    strings = extract_strings(data)
    assert "abc" not in strings and "abcd" in strings
    assert "비밀번호=%@" in strings and "tab\there" in strings and "héllo wörld" in strings
    assert "line" in strings and "break" in strings and "line\nbreak" not in strings  # 개행은 구분자
    assert "ctl" not in strings and "split" in strings  # 제어 문자로 분리, 3자 조각은 제외
    assert "junk" in strings and not any("ë" in s or "�" in s for s in strings)
    # 청크 경계: 8MB 를 넘는 입력에서도 경계에 걸친 문자열이 끊기지 않는다
    from xraygun.checks.ios_static import _STRINGS_CHUNK
    big = b"\0" * (_STRINGS_CHUNK - 10) + b"boundary-string-here\0" + b"after\0"
    assert "boundary-string-here" in extract_strings(big) and "after" in extract_strings(big)


def test_binary_strings_evidence_shows_match_window_and_utf8(tmp_path: Path):
    """IOS-08: 긴 문자열에서 일치 구간 주변을 보여주고, 비ASCII 패턴도 일치한다."""
    html = ('<html><head><meta charset="utf-8"><title>Account statement</title><link rel="stylesheet" href="styles/main.css">'
            '<script src="js/vendor.js"></script></head><body><div class="header"><h1>Statement</h1></div><div class="content">'
            '<p>Your statement is ready.</p><img src="http://legacy-cdn.example.com/logo.png"></div></body></html>')
    assert html.find("http://") > 160
    app = make_clean_app(tmp_path, binary=clean_binary(extra_strings=[html, "비밀번호=%@"]))
    target = target_for(app, tmp_path)
    r = run("ios.binary_strings", target, {"patterns": [{"regex": r"http://[A-Za-z0-9.-]+", "desc": "평문 HTTP URL"}]})
    assert r.status == "fail"
    line = [e for e in r.evidence if "평문 HTTP URL" in e][0]
    assert "http://legacy-cdn.example.com" in line and line.startswith("[평문 HTTP URL] CleanApp: ...") and len(line) < 260
    r2 = run("ios.binary_strings", target, {"patterns": [{"regex": "비밀번호", "desc": "한글 민감 키"}]})
    assert r2.status == "fail" and "[한글 민감 키] CleanApp: 비밀번호=%@" in r2.evidence   # 포맷 자리표시자는 비밀값이 아니므로 유지


def test_strings_cache_builds_each_binary_once(tmp_path: Path, monkeypatch):
    """IOS-04: 프레임워크가 많아도 바이너리별 문자열 추출은 1회 (캐시 항목 수 대신 총량 기준 LRU)."""
    import xraygun.checks.ios_static as S
    files = []
    for i in range(12):
        p = tmp_path / f"bin{i}"
        p.write_bytes(os.urandom(2000) + f"\0unique-marker-{i}\0".encode())
        files.append(str(p))
    calls = {"n": 0}
    orig = S._build_strings_text

    def counting(path):
        calls["n"] += 1
        return orig(path)

    monkeypatch.setattr(S, "_build_strings_text", counting)
    for _ in range(3):
        for f in files:
            assert "unique-marker-" in S._strings_text(f)
    assert calls["n"] == 12
    assert S._CACHE_MAX >= 32


def test_binary_strings_summaries_have_judgement_clause(demo_target: Target):
    """IOS-11: 체크리스트 파라미터의 요약에 → 가 없어도 결과 요약은 <관찰> → <판단> 형식."""
    present = [{"regex": "ptrace", "desc": "디버거 탐지"}]
    absent = [{"regex": "DCAppAttestService", "desc": "App Attest"}]
    for params in ({"mode": "match_is_fail", "patterns": present, "fail_summary": "취약 문자열"},
                   {"mode": "match_is_review", "patterns": present, "fail_summary": "확인 문자열"},
                   {"mode": "match_is_fail", "patterns": absent, "pass_summary": "없음"},
                   {"mode": "match_is_pass", "patterns": present, "pass_summary": "구현 흔적"},
                   {"mode": "match_is_pass", "patterns": absent, "absent_summary": "흔적 없음"},
                   {"mode": "match_is_pass", "patterns": absent, "absent_summary": "흔적 없음", "absent_status": "fail"}):
        r = run("ios.binary_strings", demo_target, params)
        assert r.summary.count("→") == 1, (params, r.summary)
    r = run("ios.binary_strings", demo_target, {"mode": "match_is_fail", "patterns": present, "fail_summary": "탐지 → 영향"})
    assert r.summary.startswith("탐지 → 영향 (") and r.summary.count("→") == 1


# --- 실제 Ios 래퍼: PATH 에 가짜 libimobiledevice 도구를 두고 subprocess 경로를 검증 (IOS-12) -------------------

FAKE_TOOL_SOURCE = r'''#!{python}
import os, plistlib, sys, time
tool = os.path.basename(sys.argv[0])
args = sys.argv[1:]
log = os.environ.get("FAKE_ARGV_LOG")
if log:
    with open(log, "a", encoding="utf-8") as f:
        f.write(tool + " " + " ".join(args) + "\n")
mode = os.environ.get("FAKE_MODE", "")


def die(msg, code=255, stream=None):
    out = stream or sys.stderr
    out.write(msg + "\n")
    out.flush()
    sys.exit(code)


if tool == "idevice_id":
    sys.stdout.write(os.environ.get("FAKE_DEVICES", "00008110-000000000000001E").replace("|", "\n") + "\n")
elif tool == "ideviceinfo":
    if mode == "fail":
        die("ERROR: Could not connect to lockdownd: Invalid HostID (-21)")
    if mode == "stdout_nodevice":
        die("ERROR: No device found!", 255, sys.stdout)   # 1.3.0 tools/ideviceinfo.c: printf(stdout) 후 -1 종료
    info = {"ProductType": "iPhone14,2", "ProductVersion": os.environ.get("FAKE_IOS_VERSION", "16.7.10"),
            "UniqueDeviceID": "00008110-000000000000001E", "PasswordProtected": True}
    if "-k" in args:
        print(info.get(args[args.index("-k") + 1], ""))
    else:
        sys.stdout.buffer.write(plistlib.dumps(info))
elif tool == "ideviceinstaller":
    version = os.environ.get("FAKE_INSTALLER", "1.1.1")     # 1.1.1: -l -o <option> 구문 / 1.2.0: list --all 명령 구문
    apps = [{"CFBundleIdentifier": "com.example.foo", "CFBundleShortVersionString": "1.0", "CFBundleVersion": "100",
             "CFBundleDisplayName": "Foo, Inc. Banking", "CFBundleExecutable": "FooBank"},
            {"CFBundleIdentifier": "org.coolstar.SileoStore", "CFBundleShortVersionString": "2.4", "CFBundleVersion": "2.4",
             "CFBundleDisplayName": "Sileo"}]
    if "--help" in args or "-h" in args:
        if version == "1.1.1":
            print("Usage: ideviceinstaller OPTIONS\nManage apps on iOS devices.\n\nOPTIONS:\n  -u, --udid UDID\tTarget specific device by UDID\n"
                  "  -l, --list-apps\tList apps, possible options:\n       -o list_user\t- list user apps only (this is the default)\n"
                  "       -o list_system\t- list system apps only\n       -o list_all\t- list all types of apps\n       -o xml\t\t- print full output as xml plist")
        else:
            print("Usage: ideviceinstaller [OPTIONS] COMMAND\n\nManage apps on iOS devices.\n\nCOMMANDS:\n  list\t\tList installed apps on the device.\n"
                  "\t\t--user\t\tList user apps only (apps installed by the user).\n\t\t--system\tList system apps only.\n"
                  "\t\t--all\t\tList all apps.\n\t\t--xml\t\tPrint output as XML Property List.\n\nOPTIONS:\n  -u, --udid UDID\ttarget specific device by UDID")
        sys.exit(0)
    if mode == "installer_fail":
        die("ERROR: Could not connect to installation_proxy!", 255)
    if version == "1.1.1":
        if "-l" not in args:
            die("ERROR: Missing command.\nUsage: ideviceinstaller OPTIONS", 2)
        xml = "xml" in args
        if xml and mode == "noxml":
            die("ERROR: Unknown option 'xml'", 2)
    else:
        if "list" not in args or "-l" in args:
            die("ideviceinstaller: invalid option -- 'l'\nUsage: ideviceinstaller [OPTIONS] COMMAND", 2)
        xml = "--xml" in args
    if xml:
        sys.stdout.buffer.write(plistlib.dumps(apps))
    else:
        if os.environ.get("FAKE_INSTALLER_HEADER", "1") == "1":
            print("CFBundleIdentifier, CFBundleVersion, CFBundleDisplayName")   # 1.1.1 print_apps_header
        for a in apps:
            print('%s, "%s", "%s"' % (a["CFBundleIdentifier"], a["CFBundleVersion"], a["CFBundleDisplayName"]))
        print("Total: %d apps" % len(apps))
elif tool == "idevicesyslog":
    # 출력 형식: legacy(1.2.x 이전: 기기명 포함, 상태 줄 없음, -p 미지원) / 130(1.3.0: 기기명 없음, "[connected]") /
    # master(os_trace: 마이크로초, "[connected:UDID]")
    fmt = os.environ.get("FAKE_SYSLOG_FORMAT") or ("legacy" if mode in ("badopt", "oldusage") else "master")
    prefix = {"legacy": "Nov  8 10:00:00 iPhone ", "130": "Nov  8 10:00:00 ", "master": "Nov  8 10:00:00.123456 "}[fmt]
    records = [("FooBank", "FooBank(UIKitCore)[412] <Notice>: Scene activation completed"),
               ("kernel", "kernel[0] <Notice>: AppleUSBHostPort noise"),
               ("FooBank", "FooBank[412] <Notice>: login password=Secret123"),
               ("FooBank", "FooBank[412] <Notice>: session refresh_token=<private> renewed"),
               ("Foo", "Foo[600] <Notice>: Authorization: Bearer ZZZZZZZZZZZZZZZZZZZZZZZZ"),
               ("OtherApp", "OtherApp[500] <Notice>: hello")]
    if mode == "nodevice":
        die("No device found. Plug in a device or pass UDID with -u to wait for device to be available.")
    if mode == "lockdownd":
        sys.stderr.write("ERROR: Could not connect to lockdownd: Invalid HostID (-21)\n")
        sys.stderr.flush()
        time.sleep(30)
    if "-p" in args and mode == "badopt":
        die("idevicesyslog: invalid option -- 'p'", 2)
    if "-p" in args and mode == "oldusage":
        print("Usage: idevicesyslog [OPTIONS]\nRelay syslog of a connected device.")
        sys.exit(0)
    if fmt == "130":
        print("[connected]", flush=True)             # 1.3.0: UDID 없는 상태 줄, -p 필터와 무관하게 항상 출력
    elif fmt == "master":
        print("[connected:00008110-000000000000001E]", flush=True)
    if mode != "quiet":
        proc = args[args.index("-p") + 1] if "-p" in args else None
        for name, line in records:
            # 1.3.0·master 의 -p 는 접두 비교 strncmp(filter, process_name, strlen(process_name)): FooBank 필터에 Foo 줄도 통과
            if proc is None or proc.startswith(name):
                print(prefix + line, flush=True)
    time.sleep(30)
elif tool == "idevicescreenshot":
    if mode == "fail":   # 1.3.0 tools/idevicescreenshot.c: printf(stdout) 후 -1 종료
        die("Could not start screenshotr service! Remember that you have to mount the Developer disk image on your device "
            "if you want to use the screenshotr service.", 255, sys.stdout)
    if mode == "nodevice":
        die("No device found.", 255, sys.stdout)
    if mode == "silent":
        sys.exit(0)
    dest = args[-1]
    with open(dest, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
    print("Screenshot saved to " + dest)
'''


@pytest.fixture
def fake_tools(tmp_path: Path, monkeypatch):
    """PATH 앞에 가짜 idevice_* 도구 디렉터리를 둔다. 반환: argv 기록 파일 경로."""
    import sys
    bindir = tmp_path / "fakebin"
    bindir.mkdir()
    for name in ("idevice_id", "ideviceinfo", "ideviceinstaller", "idevicesyslog", "idevicescreenshot"):
        p = bindir / name
        p.write_text(FAKE_TOOL_SOURCE.replace("{python}", sys.executable), encoding="utf-8")
        p.chmod(0o755)
    log = tmp_path / "argv.log"
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setenv("FAKE_ARGV_LOG", str(log))
    for name in ("FAKE_MODE", "FAKE_DEVICES", "FAKE_IOS_VERSION", "FAKE_INSTALLER", "FAKE_INSTALLER_HEADER", "FAKE_SYSLOG_FORMAT"):
        monkeypatch.delenv(name, raising=False)
    return log


def _argv_lines(log: Path) -> list[str]:
    return [l.rstrip() for l in log.read_text(encoding="utf-8").splitlines()] if log.is_file() else []


def test_ios_wrapper_available_and_udid_argument_order(fake_tools: Path, monkeypatch):
    ios = Ios(udid="00008110-000000000000001E")
    assert ios.available() == (True, "ok")
    assert Ios(udid="0000-OTHER").available()[0] is False
    monkeypatch.setenv("FAKE_DEVICES", "")
    assert "연결된 iOS 기기 없음" in Ios().available()[1]
    monkeypatch.delenv("FAKE_DEVICES")
    assert ios.info("ProductVersion") == "16.7.10"
    info = ios.info()
    assert info["ProductType"] == "iPhone14,2" and info["PasswordProtected"] is True
    ios.installed_apps("list_all")
    calls = _argv_lines(fake_tools)
    assert "ideviceinfo -u 00008110-000000000000001E -k ProductVersion" in calls
    assert "ideviceinfo -u 00008110-000000000000001E -x" in calls
    assert "ideviceinstaller -u 00008110-000000000000001E -l -o list_all -o xml" in calls
    assert "idevice_id -l" in calls  # idevice_id 에는 -u 를 붙이지 않는다


def test_ios_wrapper_nonzero_exit_raises_with_stderr(fake_tools: Path, monkeypatch):
    monkeypatch.setenv("FAKE_MODE", "fail")
    with pytest.raises(IosError) as e:
        Ios().info()
    assert "lockdownd" in str(e.value)
    with pytest.raises(IosError):
        Ios().run("idevicenotinstalled", [])
    r = run("ios.device_info", Target(platform="ios", package="com.example.foo", device="x"), ios=Ios())
    assert r.status == "error" and "ideviceinfo 실패" in r.summary and "lockdownd" in r.summary


def test_ios_wrapper_installed_apps_xml_and_csv_fallback(fake_tools: Path, monkeypatch):
    """1.1.1 구문: xml 출력 우선, 거부 시 텍스트(CSV) 출력. 텍스트 머리글 2열은 CFBundleVersion 이다 (print_apps_header)."""
    apps = Ios().installed_apps("list_all")
    assert apps[0]["CFBundleIdentifier"] == "com.example.foo" and apps[0]["CFBundleExecutable"] == "FooBank"
    monkeypatch.setenv("FAKE_MODE", "noxml")
    apps2 = Ios().installed_apps("list_all")
    assert apps2 == [{"CFBundleIdentifier": "com.example.foo", "CFBundleVersion": "100", "CFBundleDisplayName": "Foo, Inc. Banking"},
                     {"CFBundleIdentifier": "org.coolstar.SileoStore", "CFBundleVersion": "2.4", "CFBundleDisplayName": "Sileo"}]
    calls = _argv_lines(fake_tools)
    assert calls[-2:] == ["ideviceinstaller -l -o list_all -o xml", "ideviceinstaller -l -o list_all"]
    assert calls.count("ideviceinstaller --help") == 2   # 인스턴스마다 1회 판별 (구문 캐시)
    # 머리글이 없는 출력도 1.1.1 기본 열로 해석한다
    monkeypatch.setenv("FAKE_INSTALLER_HEADER", "0")
    apps3 = Ios().installed_apps("list_user")
    assert apps3[0] == {"CFBundleIdentifier": "com.example.foo", "CFBundleVersion": "100", "CFBundleDisplayName": "Foo, Inc. Banking"}


def test_parse_installer_text_maps_header_columns():
    text = ("CFBundleIdentifier, CFBundleShortVersionString, CFBundleDisplayName\n"
            'com.example.foo, "1.0", "Foo, Inc. Banking"\n'
            "Total: 1 apps\n")
    assert parse_installer_text(text) == [{"CFBundleIdentifier": "com.example.foo", "CFBundleShortVersionString": "1.0",
                                           "CFBundleDisplayName": "Foo, Inc. Banking"}]
    no_header = 'com.example.foo, "100", "Foo"\nnot-a-bundle-row\n'
    assert parse_installer_text(no_header) == [{"CFBundleIdentifier": "com.example.foo", "CFBundleVersion": "100", "CFBundleDisplayName": "Foo"}]
    assert parse_installer_text("") == []


def test_ios_wrapper_syslog_streaming_returns_partial_output(fake_tools: Path):
    ios = Ios(udid="00008110-000000000000001E")
    text = ios.syslog_sample(seconds=0.8, process="FooBank")
    lines = text.splitlines()
    assert len(lines) == 3 and all("FooBank" in l for l in lines) and not any(l.startswith("[connected") for l in lines)
    assert _argv_lines(fake_tools)[-1] == "idevicesyslog -u 00008110-000000000000001E -p FooBank"
    full = ios.syslog_sample(seconds=0.8)
    assert len(full.splitlines()) == 6 and "[connected" not in full


def test_ios_wrapper_syslog_process_option_fallback_filters_locally(fake_tools: Path, monkeypatch):
    """IOS-01: -p 를 거부하는 구버전(getopt 오류 또는 사용법 출력)에서는 전체 로그를 받아 로컬에서 거른다."""
    for mode in ("badopt", "oldusage"):
        monkeypatch.setenv("FAKE_MODE", mode)
        ios = Ios()
        text = ios.syslog_sample(seconds=0.6, process="FooBank")
        lines = text.splitlines()
        assert len(lines) == 3 and all("FooBank" in l for l in lines), (mode, text)
        assert _argv_lines(fake_tools)[-2:] == ["idevicesyslog -p FooBank", "idevicesyslog"], mode
        assert ios._syslog_filter_supported is False
        ios.syslog_sample(seconds=0.6, process="FooBank")
        assert _argv_lines(fake_tools)[-1] == "idevicesyslog"  # 두 번째부터는 바로 전체 수집
        # 프로세스명 불일치(대소문자) → 0줄, 오류 아님
        assert ios.syslog_sample(seconds=0.6, process="foobank") == ""


def test_ios_wrapper_syslog_tool_failures_raise(fake_tools: Path, monkeypatch):
    """IOS-01: 기기 없음(조기 종료)·lockdownd 오류(로그 없이 대기) 는 빈 표본이 아니라 IosError."""
    monkeypatch.setenv("FAKE_MODE", "nodevice")
    with pytest.raises(IosError) as e:
        Ios().syslog_sample(seconds=0.6, process="FooBank")
    assert "조기 종료" in str(e.value) and "No device found" in str(e.value)
    monkeypatch.setenv("FAKE_MODE", "lockdownd")
    with pytest.raises(IosError) as e2:
        Ios().syslog_sample(seconds=0.6, process="FooBank")
    assert "lockdownd" in str(e2.value)
    target = Target(platform="ios", package="com.example.foo", device="00008110-000000000000001E")
    r = run("ios.syslog_sensitive", target, {"seconds": 0.6}, ios=Ios(udid="00008110-000000000000001E"))
    assert r.status == "error" and "lockdownd" in r.summary
    r2 = run("ios.jailbreak_detection", target, {"seconds": 0.6}, ios=Ios(udid="00008110-000000000000001E"))
    assert r2.status == "review" and "로그 표본 수집 실패" in r2.summary and any("lockdownd" in e for e in r2.evidence)


def test_ios_wrapper_quiet_app_is_review_and_real_device_flow(fake_tools: Path, monkeypatch):
    """IOS-01/02: 상태 줄만 있고 로그가 없으면 빈 표본(오류 아님) → 플러그인은 확인필요. 정상 흐름은 기기 목록의 실행파일명 사용."""
    monkeypatch.setenv("FAKE_MODE", "quiet")
    ios = Ios(udid="00008110-000000000000001E")
    assert ios.syslog_sample(seconds=0.6, process="FooBank") == ""
    target = Target(platform="ios", package="com.example.foo", device="00008110-000000000000001E")
    state: dict = {}
    r = run("ios.syslog_sensitive", target, {"seconds": 0.6}, ios=ios, state=state)
    assert r.status == "review" and "0라인" in r.summary and state["process"] == "FooBank"
    monkeypatch.delenv("FAKE_MODE")
    r2 = run("ios.syslog_sensitive", target, {"seconds": 0.8}, ios=ios, state=state)
    assert r2.status == "fail" and r2.data["new"] == 1 and "password=Secret123" in "\n".join(r2.evidence)
    assert _argv_lines(fake_tools)[-1] == "idevicesyslog -u 00008110-000000000000001E -p FooBank"
    r3 = run("ios.jailbreak_detection", target, {"seconds": 0.8}, ios=ios)
    assert (r3.status, r3.data["jailbroken"], r3.data["active"]) == ("review", True, True) and any("Sileo" in e for e in r3.evidence) and any("프로세스 FooBank" in e for e in r3.evidence)


def test_ios_wrapper_screenshot_error_message_is_kept(fake_tools: Path, monkeypatch, tmp_path: Path):
    """IOS-10: idevicescreenshot 의 오류 문구(1.3.0 은 stdout 출력 후 비정상 종료)가 결과 요약에 남는다 (iOS 16 기기)."""
    target = Target(platform="ios", package="com.example.foo", device="x", evidence_dir=str(tmp_path / "ev"))
    state: dict = {}
    r = run("ios.screenshot", target, ios=Ios(), state=state)
    assert r.status == "review" and Path(r.data["path"]).is_file()
    assert r.data["files"] == [f"screenshots/{Path(r.data['path']).name}"] and state["product_version"] == "16.7.10"
    monkeypatch.setenv("FAKE_MODE", "fail")
    with pytest.raises(IosError) as e:
        Ios().screenshot(str(tmp_path / "x.png"))
    assert "screenshotr" in str(e.value) and "종료 코드 255" in str(e.value)
    r2 = run("ios.screenshot", target, ios=Ios(), state={})
    assert r2.status == "error" and "screenshotr" in r2.summary and "DeveloperDiskImage" in r2.summary and "→" in r2.summary


# --- 마무리 검토 회귀 테스트 (CLA-01/CLA-07 scope, REQ-08 집계 시각, 증적 마스킹, never-raise) -------------------

def test_binary_strings_scope_main_excludes_framework_binaries(demo_target: Target):
    """CLA-01/CLA-07: scope=main 은 CFBundleExecutable 만 검사해 프레임워크 내부 심볼을 앱 자체 사용으로 세지 않는다."""
    analytics_only = [{"regex": r"amplitude\.com", "desc": "분석 도메인"}]
    all_scope = run("ios.binary_strings", demo_target, {"mode": "match_is_review", "patterns": analytics_only})
    assert all_scope.status == "review" and all_scope.data["scope"] == "all"
    assert all_scope.data["binaries"] == DEMO_BINARIES
    assert all_scope.evidence[-1] == DEMO_SCOPE_ALL
    main = run("ios.binary_strings", demo_target, {"mode": "match_is_review", "patterns": analytics_only, "scope": "main"})
    assert main.status == "pass" and main.data["scope"] == "main" and main.data["binaries"] == ["DemoApp"]
    assert main.evidence == [DEMO_SCOPE_MAIN]
    # match_is_pass 항목(피닝·접근 제어 구현 흔적): 프레임워크·확장에만 있는 심볼은 main 범위에서 구현으로 인정되지 않는다
    fw_symbol = [{"regex": "_SecRandomCopyBytes", "desc": "보안 난수 API"}]
    assert run("ios.binary_strings", demo_target, {"mode": "match_is_pass", "patterns": fw_symbol}).status == "pass"
    absent = run("ios.binary_strings", demo_target, {"mode": "match_is_pass", "patterns": fw_symbol, "scope": "main"})
    assert absent.status == "review" and absent.evidence == [DEMO_SCOPE_MAIN]
    ext_symbol = [{"regex": "systemUptime", "desc": "확장 전용 심볼"}]
    assert run("ios.binary_strings", demo_target, {"mode": "match_is_pass", "patterns": ext_symbol}).status == "pass"
    assert run("ios.binary_strings", demo_target, {"mode": "match_is_pass", "patterns": ext_symbol, "scope": "main"}).status == "review"
    # 값은 대소문자·공백을 무시하고, 알 수 없는 값은 예외 대신 구조화된 오류
    assert run("ios.binary_strings", demo_target, {"patterns": analytics_only, "scope": " MAIN "}).data["scope"] == "main"
    bad = run("ios.binary_strings", demo_target, {"patterns": analytics_only, "scope": "frameworks"})
    assert bad.status == "error" and "scope" in bad.summary and "→" in bad.summary


def test_binary_strings_evidence_shows_secret_values_and_api_names(tmp_path: Path):
    """증적 발췌문은 시크릿 값(키·토큰·자격증명)과 API 이름·포맷 문자열을 모두 원문으로 싣는다."""
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789"
    google_key = "AIzaSyA0123456789abcdefghijklmnopqrstuv"
    strings = ["aws_access_key_id=AKIAIOSFODNN7EXAMPLE", "Authorization: Basic dXNlcjpzdXBlcnNlY3JldA==", jwt,
               "password=hunter22", "login user=%@ password=%@", "kSecAttrAccessibleAlways",
               "https://svc:Secr3tPass@legacy.example.com/api", google_key]
    patterns = [{"regex": "AKIA[0-9A-Z]{16}", "desc": "AWS Access Key ID"},
                {"regex": "Basic [A-Za-z0-9+/=]{16,}", "desc": "하드코딩 Basic 인증 헤더"},
                {"regex": r"eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}", "desc": "JWT"},
                {"regex": r"(?i)password\s*[:=]", "desc": "비밀번호 문자열"},
                {"regex": "kSecAttrAccessibleAlways", "desc": "접근성 클래스"},
                {"regex": r"https?://[^\s/]+:[^\s/]+@", "desc": "URL 자격증명"},
                {"regex": r"AIza[0-9A-Za-z\-_]{35}", "desc": "Google API 키"}]
    app = make_clean_app(tmp_path, binary=clean_binary(extra_strings=strings))
    r = run("ios.binary_strings", target_for(app, tmp_path), {"patterns": patterns, "max_hits": 20})
    assert r.status == "fail" and r.data["counts"]["비밀번호 문자열"] == 2
    joined = "\n".join(r.evidence)
    for raw in ("AKIAIOSFODNN7EXAMPLE", "dXNlcjpzdXBlcnNlY3JldA==", jwt, "hunter22", "Secr3tPass", google_key):
        assert raw in joined, raw
    assert "[AWS Access Key ID] CleanApp: aws_access_key_id=AKIAIOSFODNN7EXAMPLE" in r.evidence
    assert any(e.startswith("[하드코딩 Basic 인증 헤더] CleanApp: Authorization: Basic dXNl") for e in r.evidence)
    assert "[비밀번호 문자열] CleanApp: password=hunter22" in r.evidence
    assert "[비밀번호 문자열] CleanApp: login user=%@ password=%@" in r.evidence                   # 포맷 자리표시자 유지
    assert "[접근성 클래스] CleanApp: kSecAttrAccessibleAlways" in r.evidence                       # API 이름 유지
    assert any(e.startswith("[URL 자격증명] CleanApp: https://svc:S") and "@legacy.example.com/api" in e for e in r.evidence)
    assert any(e.startswith("[JWT] CleanApp: eyJh") for e in r.evidence)
    assert all(len(e) < 260 for e in r.evidence)


@pytest.mark.parametrize("name", ["ios.device_info", "ios.syslog_sensitive", "ios.jailbreak_detection", "ios.screenshot"])
def test_ios_dynamic_plugins_never_raise_on_backend_failures(name: str, tmp_path: Path):
    """실기기 경로: 백엔드가 어떤 예외를 내더라도(IosError, 예상 밖 예외) 구조화된 결과(error/review) 를 돌려준다."""
    polite = re.compile(r"(합니다|습니다|하세요|십시오|해요|예요)[.!]?(\s|$|\)|:)")

    class Exploding(StubIos):
        def __init__(self, exc: Exception):
            super().__init__(apps=[DEMO_APP_ENTRY], syslog="x")
            self.exc = exc

        def info(self, key=None, domain=None):
            raise self.exc

        def installed_apps(self, option="list_user"):
            raise self.exc

        def syslog_sample(self, seconds=4.0, process=None):
            raise self.exc

        def screenshot(self, dest):
            raise self.exc

    target = Target(platform="ios", package="com.example.clean", device="x", evidence_dir=str(tmp_path / "ev"))
    for exc in (IosError("idevice_id 실패: no device"), RuntimeError("backend exploded"), TypeError("bad payload"), KeyError("k")):
        r = run(name, target, {"seconds": 1}, ios=Exploding(exc))
        assert r.status in ("error", "review"), (name, type(exc).__name__, r.status, r.summary)
        assert "!" not in r.summary and not polite.search(r.summary), (name, r.summary)
        assert "\n" not in r.summary and "Traceback" not in r.summary, (name, r.summary)


def test_ios_static_plugins_never_raise_on_unexpected_errors(demo_target: Target, monkeypatch):
    """정적 플러그인도 해석기 예외·잘못된 파라미터를 예외 대신 구조화된 오류로 돌려준다."""
    import xraygun.checks.ios_static as S

    def boom(path):
        raise RuntimeError("parser exploded")

    monkeypatch.setattr(S, "parse_macho_file", boom)
    for name in ("ios.binary_protections", "ios.binary_strings", "ios.bundle_inventory"):
        params = {"patterns": ["ptrace"]} if name == "ios.binary_strings" else {}
        r = run(name, demo_target, params)
        assert r.status == "error" and "parser exploded" in r.summary, (name, r.status, r.summary)
    assert run("ios.binary_protections", demo_target).summary.startswith("플러그인 내부 오류(binary_protections)")
    monkeypatch.undo()
    # 정규식 오류·형식 오류 패턴: 예외 대신 구조화된 오류 (source.grep 과 동일)
    bad = run("ios.binary_strings", demo_target, {"patterns": ["("]})
    assert bad.status == "error" and "정규식" in bad.summary and "→" in bad.summary
    assert run("ios.binary_strings", demo_target, {"patterns": [{"desc": "regex 없음"}]}).status == "error"
    assert run("ios.binary_strings", demo_target, {"patterns": [42]}).status == "error"
    assert run("ios.binary_strings", demo_target, {"patterns": ["ptrace"], "max_hits": "many"}).status == "error"


def test_syslog_sensitive_reports_aggregation_start_first(tmp_path: Path):
    """REQ-08: 누적 수치의 기준 시각을 첫 실행에 상태에 기록하고 모든 결과의 첫 증적 줄로 남긴다 (상태 초기화 시 재시작)."""
    app = make_clean_app(tmp_path)
    target = target_for(app, tmp_path)
    stub = StubIos(syslog="Nov 08 10:00:00 iphone CleanApp[412] <Notice>: login password=Secret123 ok\n")
    state: dict = {}
    r1 = run("ios.syslog_sensitive", target, {"seconds": 1}, ios=stub, state=state)
    since = state["since"]
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}", since)
    assert r1.status == "fail" and r1.evidence[0] == f"집계 시작 {since}" and r1.evidence[1].startswith("프로세스 CleanApp")
    stub.syslog = "Nov 08 10:00:01 iphone CleanApp[412] <Notice>: viewDidAppear\n"
    r2 = run("ios.syslog_sensitive", target, {"seconds": 1}, ios=stub, state=state)
    assert r2.status == "fail" and r2.evidence[0] == f"집계 시작 {since}" and state["since"] == since   # 상태 유지 중 고정
    r3 = run("ios.syslog_sensitive", target, {"seconds": 1}, ios=StubIos(syslog=""), state={})
    assert r3.status == "review" and r3.evidence[0].startswith("집계 시작 ")

    class Failing(StubIos):
        def syslog_sample(self, seconds=4.0, process=None):
            raise IosError("idevicesyslog 조기 종료 (코드 255): No device found.")

    r4 = run("ios.syslog_sensitive", target, {"seconds": 1}, ios=Failing(), state={})
    assert r4.status == "error" and len(r4.evidence) == 1 and r4.evidence[0].startswith("집계 시작 ")
    # 엔진이 항목 초기화 시 플러그인 상태를 비우면(새 state) 집계 시각도 새로 시작한다
    preset = {"since": "2001-01-01T00:00:00+09:00"}
    assert run("ios.syslog_sensitive", target, {"seconds": 1}, ios=stub, state=preset).evidence[0] == "집계 시작 2001-01-01T00:00:00+09:00"
    assert run("ios.syslog_sensitive", target, {"seconds": 1}, ios=stub, state={}).evidence[0] != "집계 시작 2001-01-01T00:00:00+09:00"
    # 데모 백엔드도 같은 형식
    demo = run("ios.syslog_sensitive", demo_project("ios").target, {"seconds": 1}, ios=DemoIos(seed=2))
    assert demo.evidence[0].startswith("집계 시작 ") and demo.status in ("pass", "fail", "review")


# --- 실기기 드라이런 회귀 테스트 (libimobiledevice 1.3.0·master, ideviceinstaller 1.2.0, unified logging) -------------------

class RecordingIos(StubIos):
    """StubIos + 호출 기록 (screenshot 호출 횟수, info 키)."""

    def __init__(self, *a, raise_info: Exception | None = None, raise_shot: Exception | None = None, **kw):
        super().__init__(*a, **kw)
        self.shot_calls = 0
        self.info_calls: list = []
        self.raise_info = raise_info
        self.raise_shot = raise_shot

    def info(self, key=None, domain=None):
        self.info_calls.append(key)
        if self.raise_info is not None:
            raise self.raise_info
        return super().info(key, domain)

    def screenshot(self, dest):
        self.shot_calls += 1
        if self.raise_shot is not None:
            raise self.raise_shot
        return super().screenshot(dest)


def test_syslog_status_lines_of_all_tool_versions_are_filtered():
    """D1: 1.3.0 의 `[connected]`(UDID 없음)·master 의 `[connected:UDID]`·`[disconnected...]` 는 로그 줄이 아니다."""
    for line in ("[connected]", "[disconnected]", "[connected:00008110-000000000000001E]", "[disconnected:00008110-000000000000001E]",
                 "  [connected]  "):
        assert is_syslog_status_line(line), line
    for line in ("[connected] extra", "Nov  8 10:00:00 App[1] <Notice>: [connected]", "connected"):
        assert not is_syslog_status_line(line), line
    raw = ("[connected]\nNov  8 10:00:00 DemoApp[412] <Notice>: first\n  continuation line of first\n"
           "Nov  8 10:00:00 Other[1] <Notice>: other\n\n[disconnected]\n")
    assert filter_syslog(raw) == "Nov  8 10:00:00 DemoApp[412] <Notice>: first\n  continuation line of first\nNov  8 10:00:00 Other[1] <Notice>: other\n"
    # 프로세스 필터: 정확 일치, 연속 줄은 직전 머리줄의 판정을 따른다
    assert filter_syslog(raw, "DemoApp") == "Nov  8 10:00:00 DemoApp[412] <Notice>: first\n  continuation line of first\n"
    assert filter_syslog(raw, "Demo") == "" and filter_syslog("[connected]\n", "DemoApp") == ""


def test_syslog_line_rx_accepts_real_output_formats():
    """D10: 기기명이 없는 1.3.0 형식, 마이크로초가 붙는 master(os_trace) 형식, 기기명이 있는 구형식을 모두 해석한다."""
    assert syslog_process("Nov  8 10:00:00 iPhone DemoApp(UIKitCore)[412] <Notice>: msg") == "DemoApp"      # 1.2.x 이전
    assert syslog_process("Nov  8 10:00:00 DemoApp(UIKitCore)[412] <Notice>: msg") == "DemoApp"             # 1.3.0
    assert syslog_process("Nov  8 10:00:00 DemoApp[412] <Notice>: msg") == "DemoApp"
    assert syslog_process("Nov  8 10:00:00.123456 DemoApp(CFNetwork)[412] <Error>: msg") == "DemoApp"      # master
    assert syslog_process("Nov 18 23:59:59.000001 kernel[0] <Notice>: AppleUSBHostPort") == "kernel"
    assert syslog_process("Nov  8 10:00:00 DemoApp[412] <Notice>: msg [1] <x>: tail") == "DemoApp"
    assert syslog_process("[connected]") is None and syslog_process("random text") is None
    # 공백이 든 프로세스명은 1.3.0 형식에서 기기명+프로세스명으로도 해석되므로 정확 일치 필터는 두 해석을 모두 받아들인다
    line = "Nov  8 10:00:00 Demo App[412] <Notice>: msg"
    assert filter_syslog(line + "\n", "Demo App") == line + "\n" and filter_syslog(line + "\n", "App") == line + "\n"
    assert filter_syslog(line + "\n", "Demo") == ""


def test_ios_wrapper_130_status_line_is_not_a_log_line(fake_tools: Path, monkeypatch):
    """D1: libimobiledevice 1.3.0 은 `-p` 와 무관하게 `[connected]` 를 출력한다. 로그가 없는 앱은 0라인(확인필요)이어야 하고,
    탈옥 기기에서 앱 로그 활성으로 오판(취약)하지 않아야 한다."""
    monkeypatch.setenv("FAKE_SYSLOG_FORMAT", "130")
    monkeypatch.setenv("FAKE_MODE", "quiet")
    ios = Ios(udid="00008110-000000000000001E")
    assert ios.syslog_sample(seconds=0.6, process="FooBank") == ""
    target = Target(platform="ios", package="com.example.foo", device="00008110-000000000000001E")
    state: dict = {}
    r = run("ios.syslog_sensitive", target, {"seconds": 0.6}, ios=ios, state=state)
    assert r.status == "review" and "0라인" in r.summary and state["scanned"] == 0
    r2 = run("ios.jailbreak_detection", target, {"seconds": 0.6}, ios=ios)
    assert r2.status == "review" and r2.data["jailbroken"] is True and r2.data["active"] is False
    assert any("앱 로그: 미관측" in e for e in r2.evidence)
    # 로그가 있으면 1.3.0 형식(기기명 없음)도 정상 해석되어 민감정보가 탐지된다
    monkeypatch.delenv("FAKE_MODE")
    text = ios.syslog_sample(seconds=0.8, process="FooBank")
    assert len(text.splitlines()) == 3 and "[connected" not in text and all(syslog_process(l) == "FooBank" for l in text.splitlines())
    r3 = run("ios.syslog_sensitive", target, {"seconds": 0.8}, ios=ios, state=state)
    assert r3.status == "fail" and r3.data["new"] == 1 and r3.data["private"] == 1 and state["scanned"] == 3


def test_ios_wrapper_syslog_exact_process_match_after_prefix_filter(fake_tools: Path, monkeypatch):
    """D10: 1.3.0·master 의 -p 는 접두 비교라 `-p FooBank` 에 프로세스 Foo 의 줄도 섞인다. 로컬에서 정확 일치로 걸러낸다."""
    for fmt in ("master", "130"):
        monkeypatch.setenv("FAKE_SYSLOG_FORMAT", fmt)
        ios = Ios()
        text = ios.syslog_sample(seconds=0.8, process="FooBank")
        procs = {syslog_process(l) for l in text.splitlines()}
        assert procs == {"FooBank"} and "Bearer ZZZZ" not in text, (fmt, text)
        assert _argv_lines(fake_tools)[-1] == "idevicesyslog -p FooBank"
        assert ios.syslog_sample(seconds=0.6, process="Foo").count("\n") == 1   # Foo 자체는 1줄
    target = Target(platform="ios", package="com.example.foo", device="x", extra={"process": "FooBank"})
    r = run("ios.syslog_sensitive", target, {"seconds": 0.8}, ios=Ios())
    assert r.status == "fail" and r.data["new"] == 1 and not any("Bearer" in e for e in r.evidence)


def test_ios_wrapper_installer_command_syntax_is_detected_and_cached(fake_tools: Path, monkeypatch):
    """D2: ideviceinstaller 1.2.0 은 `-l -o list_all` 을 거부하고 `list --all --xml` 명령 구문을 쓴다. `--help` 의 COMMANDS: 로
    1회 판별해 캐시하고, 두 구문 모두 실패하면 stderr 를 담은 IosError."""
    monkeypatch.setenv("FAKE_INSTALLER", "1.2.0")
    ios = Ios(udid="00008110-000000000000001E")
    apps = ios.installed_apps("list_all")
    assert apps[0]["CFBundleExecutable"] == "FooBank" and ios.installer_syntax() == "command"
    calls = _argv_lines(fake_tools)
    assert calls == ["ideviceinstaller --help", "ideviceinstaller -u 00008110-000000000000001E list --all --xml"]
    ios.installed_apps("list_user", use_cache=False)
    assert _argv_lines(fake_tools)[-1] == "ideviceinstaller -u 00008110-000000000000001E list --user --xml"
    assert _argv_lines(fake_tools).count("ideviceinstaller --help") == 1
    # 1.1.1 은 구구문 유지
    monkeypatch.setenv("FAKE_INSTALLER", "1.1.1")
    legacy = Ios()
    legacy.installed_apps("list_all")
    assert legacy.installer_syntax() == "legacy" and _argv_lines(fake_tools)[-1] == "ideviceinstaller -l -o list_all -o xml"
    # 두 구문(xml·텍스트) 모두 실패 → stderr 포함 IosError → 플러그인은 오류
    monkeypatch.setenv("FAKE_MODE", "installer_fail")
    with pytest.raises(IosError) as e:
        Ios().installed_apps("list_all")
    assert "installation_proxy" in str(e.value) and "xml·텍스트 출력 모두 실패" in str(e.value)
    r = run("ios.jailbreak_detection", Target(platform="ios", package="com.example.foo", device="x"), ios=Ios())
    assert r.status == "error" and "installation_proxy" in r.summary


def test_ios_wrapper_installed_apps_cached_per_instance(fake_tools: Path, monkeypatch):
    """D13: 30초 주기 플러그인이 매번 전체 앱 목록을 재조회하지 않도록 인스턴스 안에서 120초 캐시."""
    import xraygun.checks.ios as M
    ios = Ios()
    assert ios.installed_apps("list_all") == ios.installed_apps("list_all")
    assert _argv_lines(fake_tools).count("ideviceinstaller -l -o list_all -o xml") == 1
    ios.installed_apps("list_user")     # 다른 옵션은 별도 조회
    assert _argv_lines(fake_tools).count("ideviceinstaller -l -o list_user -o xml") == 1
    assert APPS_CACHE_TTL == 120
    monkeypatch.setattr(M, "APPS_CACHE_TTL", 0.0)
    ios.installed_apps("list_all")
    assert _argv_lines(fake_tools).count("ideviceinstaller -l -o list_all -o xml") == 2
    # 플러그인 경로: device_info 와 jailbreak_detection 이 같은 백엔드를 공유하면 목록은 1회만 조회
    monkeypatch.setattr(M, "APPS_CACHE_TTL", 120.0)
    shared = Ios()
    target = Target(platform="ios", package="com.example.foo", device="x")
    run("ios.device_info", target, ios=shared)
    run("ios.jailbreak_detection", target, {"seconds": 0.5}, ios=shared)
    assert _argv_lines(fake_tools).count("ideviceinstaller -l -o list_all -o xml") == 3


def test_ios_wrapper_available_rejects_two_devices_without_udid(fake_tools: Path, monkeypatch):
    """D13: UDID 미지정 + 기기 2대 이상은 Android(adb 시리얼)와 같이 오류로 막는다."""
    monkeypatch.setenv("FAKE_DEVICES", "00008110-000000000000001E|00008030-000000000000002F")
    ok, why = Ios().available()
    assert ok is False and why.startswith("기기 2대 이상 연결 → target.device 에 UDID 지정 필요")
    assert "00008030-000000000000002F" in why
    assert Ios(udid="00008030-000000000000002F").available() == (True, "ok")
    r = run("ios.syslog_sensitive", Target(platform="ios", package="com.example.foo"), {"seconds": 0.5}, ios=Ios())
    assert r.status == "error" and "UDID 지정 필요" in r.summary


def test_ios_wrapper_strict_tools_fail_on_stdout_errors(fake_tools: Path, monkeypatch, tmp_path: Path):
    """D4: ideviceinfo·idevicescreenshot 은 오류를 stdout 으로 내므로 종료 코드로 실패를 판정하고 stdout 문구를 보존한다."""
    monkeypatch.setenv("FAKE_MODE", "stdout_nodevice")
    with pytest.raises(IosError) as e:
        Ios().info()
    assert "No device found" in str(e.value)
    with pytest.raises(IosError):
        Ios().info("ProductVersion")
    monkeypatch.setenv("FAKE_MODE", "nodevice")
    with pytest.raises(IosError) as e2:
        Ios().screenshot(str(tmp_path / "a.png"))
    assert "No device found" in str(e2.value) and not (tmp_path / "a.png").exists()
    # 정상 종료했으나 저장 메시지도 파일도 없으면 실패
    monkeypatch.setenv("FAKE_MODE", "silent")
    with pytest.raises(IosError) as e3:
        Ios().screenshot(str(tmp_path / "b.png"))
    assert "저장 확인" in str(e3.value)
    target = Target(platform="ios", package="com.example.foo", device="x", evidence_dir=str(tmp_path / "ev"))
    r = run("ios.screenshot", target, ios=Ios())
    assert r.status == "error" and "저장 확인" in r.summary and "→" in r.summary


def test_ios_wrapper_ios17_screenshot_is_review_once_without_tool_calls(fake_tools: Path, monkeypatch, tmp_path: Path):
    """D5: iOS 17 이상 기기에서는 idevicescreenshot 을 호출하지 않고 대체 수단을 안내한 뒤 재시도를 멈춘다."""
    monkeypatch.setenv("FAKE_IOS_VERSION", "17.5.1")
    target = Target(platform="ios", package="com.example.foo", device="x", evidence_dir=str(tmp_path / "ev"))
    state: dict = {}
    r = run("ios.screenshot", target, ios=Ios(), state=state)
    assert r.status == "review" and r.summary == IOS17_SCREENSHOT_NOTE and r.data["unsupported"] is True and r.data["files"] == []
    assert state["unsupported"] is True and state["product_version"] == "17.5.1"
    r2 = run("ios.screenshot", target, ios=Ios(), state=state)
    assert r2.status == "review" and r2.summary == IOS17_SCREENSHOT_NOTE
    calls = _argv_lines(fake_tools)
    assert not any(c.startswith("idevicescreenshot") for c in calls)
    assert calls.count("ideviceinfo -k ProductVersion") == 1   # 버전은 1회만 조회
    assert not (tmp_path / "ev" / "screenshots").exists() or not list((tmp_path / "ev" / "screenshots").iterdir())


def test_screenshot_ios17_gate_and_ddi_failure_paths(tmp_path: Path):
    target = Target(platform="ios", package="com.example.clean", device="x", evidence_dir=str(tmp_path / "ev"))
    ddi = IosError("idevicescreenshot 실패 (종료 코드 255): Could not start screenshotr service! Remember that you have to mount the "
                   "Developer disk image on your device if you want to use the screenshotr service.")
    # iOS 16: 정상 캡처, 버전은 상태에 캐시
    ok16 = RecordingIos(info={"ProductVersion": "16.7.10"})
    state: dict = {}
    r = run("ios.screenshot", target, ios=ok16, state=state)
    assert r.status == "review" and ok16.shot_calls == 1 and state["product_version"] == "16.7.10"
    run("ios.screenshot", target, ios=ok16, state=state)
    assert ok16.info_calls.count("ProductVersion") == 1 and ok16.shot_calls == 2
    # iOS 16 에서 DDI 오류 → 오류(마운트 안내), 재시도 계속
    bad16 = RecordingIos(info={"ProductVersion": "16.7.10"}, raise_shot=ddi)
    state2: dict = {}
    r2 = run("ios.screenshot", target, ios=bad16, state=state2)
    assert r2.status == "error" and "DeveloperDiskImage" in r2.summary and "unsupported" not in state2
    run("ios.screenshot", target, ios=bad16, state=state2)
    assert bad16.shot_calls == 2
    # iOS 17: 캡처 시도 없이 확인필요 1회, 이후 재시도 중단
    ios17 = RecordingIos(info={"ProductVersion": "17.5.1"})
    state3: dict = {}
    for _ in range(3):
        r3 = run("ios.screenshot", target, ios=ios17, state=state3)
        assert r3.status == "review" and r3.summary == IOS17_SCREENSHOT_NOTE and "pymobiledevice3" in r3.summary
    assert ios17.shot_calls == 0 and ios17.info_calls.count("ProductVersion") == 1 and state3["unsupported"] is True
    assert any("17.5.1" in e for e in r3.evidence) and any("재시도 중단" in e for e in r3.evidence)
    # 버전 조회가 실패한 상태에서 DDI 오류가 나면 버전을 재조회해 iOS 17 이면 같은 처리
    class FlakyInfo(RecordingIos):
        def info(self, key=None, domain=None):
            self.info_calls.append(key)
            if len(self.info_calls) == 1:
                raise IosError("ideviceinfo 실패 (종료 코드 255): ERROR: Could not connect to lockdownd")
            return "17.0.3"
    flaky = FlakyInfo(raise_shot=ddi)
    state4: dict = {}
    r4 = run("ios.screenshot", target, ios=flaky, state=state4)
    assert r4.status == "review" and r4.summary == IOS17_SCREENSHOT_NOTE and flaky.shot_calls == 1 and state4["unsupported"] is True
    assert any("screenshotr" in e for e in r4.evidence)
    assert run("ios.screenshot", target, ios=flaky, state=state4).status == "review" and flaky.shot_calls == 1


def test_screenshot_data_files_are_evidence_relative(demo_target: Target, tmp_path: Path):
    """D14: data["files"] 는 evidence_dir 기준 상대 경로(POSIX) 로, 보관 중인 파일만 담는다 (GET /evidence/<경로> 연계)."""
    ios = DemoIos()
    state: dict = {}
    for _ in range(3):
        r = run("ios.screenshot", demo_target, {"keep": 2}, ios=ios, state=state)
    assert len(r.data["files"]) == 2 and all(f.startswith("screenshots/ios_") and f.endswith(".png") and "\\" not in f for f in r.data["files"])
    assert r.data["files"][-1] == f"screenshots/{Path(r.data['path']).name}"
    for rel in r.data["files"]:
        assert (Path(demo_target.evidence_dir) / rel).is_file()


def test_syslog_sensitive_private_masking_tokens_are_not_hits(tmp_path: Path):
    """D3: unified logging 이 `<private>`·`<mask.hash: '...'>` 로 가린 값은 노출이 아니다. 마스킹만 관측되면 확인필요,
    실제 값이 함께 있으면 취약, 건수는 private 로 별도 집계한다."""
    app = make_clean_app(tmp_path)
    target = target_for(app, tmp_path)
    masked = ("Nov  8 10:00:00 CleanApp[412] <Notice>: login user=<private> password=<private>\n"
              "Nov  8 10:00:00 CleanApp[412] <Notice>: Authorization: Bearer <private>\n"
              "Nov  8 10:00:00 CleanApp[412] <Notice>: refresh_token=<mask.hash: 'Zm9vYmFyYmF6cXV4'> ok\n"
              "Nov  8 10:00:00 CleanApp[412] <Notice>: api_key='<private>'\n")
    state: dict = {}
    r = run("ios.syslog_sensitive", target, {"seconds": 1}, ios=StubIos(syslog=masked), state=state)
    assert r.status == "review" and "<private>" in r.summary and "로깅 프로파일" in r.summary and "→" in r.summary
    assert r.data == {"new": 0, "total": 0, "process": "CleanApp", "private": 4} and state["private_hits"] == 4 and state["scanned"] == 4
    assert "비공개(<private>) 마스킹 4건 → 로깅 프로파일 미설치 시 값 확인 불가" in r.evidence
    assert len(r.evidence) == 3                      # 집계 시작, 요약, 마스킹 줄 (증적 hit 없음)
    # 실제 값이 섞이면 취약이고, 마스킹 토큰 뒤에 값이 이어지면 노출로 본다
    mixed = masked + ("Nov  8 10:00:00 CleanApp[412] <Notice>: password=<private>hunter22\n"
                      "Nov  8 10:00:00 CleanApp[412] <Notice>: Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc\n")
    r2 = run("ios.syslog_sensitive", target, {"seconds": 1}, ios=StubIos(syslog=mixed), state=state)
    assert r2.status == "fail" and r2.data["new"] == 2 and r2.data["private"] == 8 and state["total_hits"] == 2
    joined = "\n".join(r2.evidence)
    assert "password=<private>hunter22" in joined and "비공개(<private>) 마스킹 8건" in joined and "user=<private>" not in joined
    # 체크리스트 패턴(\S{8,} 류)도 같은 규칙
    crypto = [{"regex": r"(?i)(encrypt|decrypt|cipher)[^\n]{0,40}\b(key|iv)\s*[:=]\s*\S{8,}", "desc": "암복호화 로그에 키/IV 포함"}]
    r3 = run("ios.syslog_sensitive", target, {"seconds": 1, "patterns": crypto},
             ios=StubIos(syslog="Nov  8 10:00:00 CleanApp[412] <Notice>: encrypt key=<private>\n"))
    assert r3.status == "review" and r3.data["private"] == 1
    r4 = run("ios.syslog_sensitive", target, {"seconds": 1, "patterns": crypto},
             ios=StubIos(syslog="Nov  8 10:00:00 CleanApp[412] <Notice>: encrypt key=0123456789abcdef\n"))
    assert r4.status == "fail"


def test_scan_syslog_sensitive_unit():
    hits, private = scan_syslog_sensitive(["password=<private>", "password=<private>,", "password=<private>abc",
                                            "api_key: '<mask.hash: 'abc=='>'", "card=1234-5678-9012-3456", "x normal"])
    assert private == 3 and len(hits) == 2
    assert hits[0].startswith("[비밀번호] password=<private>abc")
    assert hits[1].startswith("[카드번호] ")
    # 배열은 전체가 한 건이고(adb.scan_sensitive 와 같은 형식), iOS 가 숨긴 자리(<private>)도 그대로 보인다
    hits, _p = scan_syslog_sensitive(['App[12] <Notice>: {"password": ["first-pass-1", "<private>", "third-pass-3"], "id": ["kept"]}'])
    assert len(hits) == 1 and "first-pass-1" in hits[0] and "third-pass-3" in hits[0] and '"<private>"' in hits[0] and '["kept"]' in hits[0]
    assert scan_syslog_sensitive([]) == ([], 0)
    many, _p = scan_syslog_sensitive([f"password=secret{i}" for i in range(40)], max_hits=5)
    assert len(many) == 5


def test_jailbreak_detection_counts_only_real_log_lines_as_active(tmp_path: Path):
    """D1: 백엔드가 상태 줄을 남기더라도 `[connected]` 만으로 '앱 로그 활성' 이 되지 않는다."""
    app = make_clean_app(tmp_path)
    target = target_for(app, tmp_path)
    r = run("ios.jailbreak_detection", target, ios=StubIos(apps=[DEMO_APP_ENTRY, SILEO_ENTRY], syslog="[connected]\n"))
    assert r.status == "review" and r.data["active"] is False and "미관측" in r.summary
    r2 = run("ios.jailbreak_detection", target, ios=StubIos(apps=[DEMO_APP_ENTRY, SILEO_ENTRY],
                                                           syslog="[connected]\nNov  8 10:00:00 CleanApp[412] <Notice>: up\n"))
    assert r2.status == "review" and r2.data["active"] is True
    # 다른 프로세스의 줄(접두 일치로 섞인 Clean)은 활성 근거가 아니다
    r3 = run("ios.jailbreak_detection", target, ios=StubIos(apps=[DEMO_APP_ENTRY, SILEO_ENTRY],
                                                           syslog="Nov  8 10:00:00 Clean[412] <Notice>: up\n"))
    assert r3.status == "review" and r3.data["active"] is False


def test_jailbreak_indicators_generic_names_and_sideload_tools():
    """D9: 일반 명사 표시명(Odyssey·Zebra)·`jailbreak` 토큰은 흔적이 아니고, TrollStore 는 사이드로드 도구로 분리한다."""
    apps = [{"CFBundleIdentifier": "com.acme.odysseyapp", "CFBundleDisplayName": "Odyssey"},
            {"CFBundleIdentifier": "com.zebra.printersetup", "CFBundleDisplayName": "Zebra"},
            {"CFBundleIdentifier": "com.example.jailbreakchecker", "CFBundleDisplayName": "Jailbreak Checker"},
            {"CFBundleIdentifier": "com.opa334.TrollStore", "CFBundleDisplayName": "TrollStore", "CFBundleShortVersionString": "2.0.9"},
            {"CFBundleIdentifier": "org.coolstar.odyssey", "CFBundleDisplayName": "Odyssey"},
            {"CFBundleIdentifier": "xyz.willy.Zebra", "CFBundleDisplayName": "Zebra"},
            {"CFBundleIdentifier": "com.random.id", "CFBundleDisplayName": "Sileo"},
            {"CFBundleIdentifier": "com.random.palera1n-loader", "CFBundleDisplayName": "Loader"},
            {"CFBundleIdentifier": "com.random.id2", "CFBundleDisplayName": "Chimera"}]
    ind = jailbreak_indicators(apps)
    assert [i.split(": ", 1)[1].split(" (")[0] for i in ind] == ["org.coolstar.odyssey", "xyz.willy.Zebra", "com.random.id",
                                                                 "com.random.palera1n-loader"]
    assert sideload_indicators(apps) == ["사이드로드 도구(비탈옥): com.opa334.TrollStore (TrollStore 2.0.9)"]
    assert not any("trollstore" in i.lower() for i in ind)


def test_jailbreak_detection_trollstore_is_not_a_jailbreak(tmp_path: Path):
    app = make_clean_app(tmp_path)
    target = target_for(app, tmp_path)
    troll = {"CFBundleIdentifier": "com.opa334.TrollStore", "CFBundleDisplayName": "TrollStore", "CFBundleShortVersionString": "2.0.9"}
    log = "Nov  8 10:00:00 CleanApp[412] <Notice>: started\n"
    r = run("ios.jailbreak_detection", target, ios=StubIos(apps=[DEMO_APP_ENTRY, troll], syslog=log))
    assert r.status == "review" and r.data == {"jailbroken": False, "active": True, "sideload": ["com.opa334.TrollStore"]}
    assert "탈옥 흔적 없음" in r.summary and any(e.startswith("사이드로드 도구(비탈옥): com.opa334.TrollStore") for e in r.evidence)
    assert any("사이드로드 도구 1개는 탈옥 지표에서 제외" in e for e in r.evidence)
    r2 = run("ios.jailbreak_detection", target, ios=StubIos(apps=[DEMO_APP_ENTRY, troll, SILEO_ENTRY], syslog=log))
    assert r2.status == "review" and r2.data["sideload"] == ["com.opa334.TrollStore"] and r2.data["jailbroken"] is True


def test_plist_ats_arbitrary_loads_is_ignored_on_ios10_plus_when_specific_keys_exist(tmp_path: Path):
    """D6: InWebContent/ForMedia/LocalNetworking 키가 있으면 iOS 10 이상에서 NSAllowsArbitraryLoads 는 무시된다 (정보),
    MinimumOSVersion 10 미만이면 취약 유지, 미지정이면 10 이상으로 간주."""
    ats = {"NSAllowsArbitraryLoads": True, "NSAllowsArbitraryLoadsInWebContent": True}
    web = make_clean_app(tmp_path / "web", info_extra={"NSAppTransportSecurity": ats})
    r = run("ios.plist_ats", target_for(web, tmp_path))
    assert r.status == "review" and "ATS 부분 예외 1건" in r.summary
    assert any(e.startswith("NSAllowsArbitraryLoads=true → iOS 10 이상에서 무시됨 (iOS 9 전용") for e in r.evidence)
    assert r.evidence[0].startswith("NSAllowsArbitraryLoadsInWebContent=true")
    local = make_clean_app(tmp_path / "local", info_extra={"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True,
                                                                                       "NSAllowsLocalNetworking": True}})
    r2 = run("ios.plist_ats", target_for(local, tmp_path))
    assert r2.status == "pass" and any("iOS 10 이상에서 무시됨" in e for e in r2.evidence)
    media_false = make_clean_app(tmp_path / "media", info_extra={"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True,
                                                                                            "NSAllowsArbitraryLoadsForMedia": False}})
    assert run("ios.plist_ats", target_for(media_false, tmp_path)).status == "pass"     # 키 존재 자체로 무시 (값 무관)
    old = make_clean_app(tmp_path / "old", info_extra={"NSAppTransportSecurity": ats, "MinimumOSVersion": "9.0"})
    r3 = run("ios.plist_ats", target_for(old, tmp_path))
    assert r3.status == "fail" and any(e.startswith("NSAllowsArbitraryLoads=true → 모든 도메인") for e in r3.evidence)
    unknown = make_clean_app(tmp_path / "unknown", info_extra={"NSAppTransportSecurity": ats, "MinimumOSVersion": ""})
    assert run("ios.plist_ats", target_for(unknown, tmp_path)).status == "review"
    alone = make_clean_app(tmp_path / "alone", info_extra={"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}})
    assert run("ios.plist_ats", target_for(alone, tmp_path)).status == "fail"           # 세부 키 없음 → 취약 유지


def make_app_with_extension(tmp_path: Path) -> Path:
    """양호한 주 앱 + 취약한 공유 확장(PlugIns/Share.appex): 비PIE 실행파일, 중첩 프레임워크, ATS 전면 허용, get-task-allow, 매니페스트 없음."""
    app = make_clean_app(tmp_path)
    ext = app / "PlugIns" / "Share.appex"
    write_plist(ext / "Info.plist", {"CFBundleIdentifier": "com.example.clean.share", "CFBundleExecutable": "Share",
                                     "CFBundleName": "Share", "MinimumOSVersion": "15.0",
                                     "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
                                     "NSExtension": {"NSExtensionPointIdentifier": "com.apple.share-services"}})
    ext_xml = ENTITLEMENT_XML.replace("<false/>", "<true/>").replace("com.example.clean", "com.example.clean.share")
    (ext / "Share").write_bytes(mk.build_macho(["Share", "kSecAttrAccessibleAlways", "systemUptime"], ["_main", "_objc_msgSend"],
                                               pie=False, canary=True, arc=True, seed="Share", entitlements=ext_xml))
    nested = ext / "Frameworks" / "Nested.framework"
    write_plist(nested / "Info.plist", {"CFBundleExecutable": "Nested", "CFBundleIdentifier": "com.example.nested"})
    (nested / "Nested").write_bytes(mk.build_macho(["/bin/bash", "nested-marker"], ["_main"], pie=True, canary=True, arc=True,
                                                   filetype=mk.MH_DYLIB, seed="Nested"))
    return app


def test_app_extensions_are_scanned_and_aggregated(tmp_path: Path):
    """D7: PlugIns/*.appex 실행파일과 확장 내부 Frameworks 가 점검 대상이고, 정적 플러그인은 확장 결과를 최악 상태로 집계한다."""
    app = make_app_with_extension(tmp_path)
    target = target_for(app, tmp_path)
    b = resolve_bundle(make_ctx(target))
    assert [e.label for e in b.extensions] == ["PlugIns/Share.appex"] and b.extensions[0].frameworks
    assert [l for l, _p in scan_targets(b)] == ["CleanApp", "PlugIns/Share.appex/Share", "PlugIns/Share.appex/Frameworks/Nested.framework/Nested"]
    assert [l for l, _p in scan_targets(b, "main")] == ["CleanApp"]
    # binary_strings: 확장·중첩 프레임워크의 문자열이 라벨과 함께 잡힌다, scope main 은 제외 건수를 표기
    r = run("ios.binary_strings", target, {"patterns": [{"regex": r"kSecAttrAccessibleAlways|/bin/bash", "desc": "확장 문자열"}]})
    assert r.status == "fail" and r.data["counts"] == {"확장 문자열": 2}
    assert "[확장 문자열] PlugIns/Share.appex/Share: kSecAttrAccessibleAlways" in r.evidence
    assert "[확장 문자열] PlugIns/Share.appex/Frameworks/Nested.framework/Nested: /bin/bash" in r.evidence
    main = run("ios.binary_strings", target, {"patterns": [{"regex": "nested-marker", "desc": "x"}], "scope": "main"})
    assert main.status == "pass" and main.evidence == ["범위: 메인 실행 파일 (CleanApp; Frameworks·PlugIns 바이너리 2개 제외)"]
    # plist_ats: 주 앱은 ATS 미설정이지만 확장의 전면 허용이 취약으로 집계
    ats = run("ios.plist_ats", target)
    assert ats.status == "fail" and "ATS 완화 설정 1건" in ats.summary
    assert ats.evidence[0] == "PlugIns/Share.appex: NSAllowsArbitraryLoads=true → 모든 도메인에 대해 ATS 비활성화 (평문 HTTP·취약 TLS 허용)"
    assert ats.data["extensions"]["PlugIns/Share.appex"]["NSAllowsArbitraryLoads"] is True
    # binary_protections: 확장 실행파일의 PIE 미적용이 취약, 라벨 포함
    bp = run("ios.binary_protections", target)
    assert bp.status == "fail" and bp.summary == "PlugIns/Share.appex/Share arm64 PIE 미적용 → ASLR 효과 저하, 메모리 손상 취약점 악용 용이"
    assert any(e.startswith("앱 확장 실행파일: PlugIns/Share.appex/Share") for e in bp.evidence) and "PlugIns/Share.appex/Share" in bp.data["extensions"]
    # entitlements: 확장의 get-task-allow=true 가 취약으로 집계, 요약에 확장 라벨
    ent = run("ios.entitlements", target, {"check": "get-task-allow"})
    assert ent.status == "fail" and ent.summary.startswith("PlugIns/Share.appex: get-task-allow=true")
    assert ent.data["extensions"]["PlugIns/Share.appex"]["status"] == "fail" and ent.data["value"] is False
    assert any(e.startswith("PlugIns/Share.appex: entitlements 출처: 실행파일 코드서명 블록") for e in ent.evidence)
    summary = run("ios.entitlements", target, {"check": "summary"})
    assert summary.status == "review" and any(e.startswith("PlugIns/Share.appex: get-task-allow=true (디버거 연결 허용)") for e in summary.evidence)
    # privacy_manifest: 확장에 매니페스트가 없고 systemUptime 을 쓰는데 앱 매니페스트에 SystemBootTime 미선언 → 불일치
    pm = run("ios.privacy_manifest", target)
    assert pm.status == "review" and pm.data["extensions"]["PlugIns/Share.appex"]["manifest"] is False
    assert any(f.startswith("PlugIns/Share.appex: 시스템 부팅 시간 API 심볼(systemUptime)") for f in pm.data["flags"])
    assert any(e == "PlugIns/Share.appex: PrivacyInfo.xcprivacy 없음 (앱 매니페스트 선언과 대조)" for e in pm.evidence)
    # bundle_inventory 는 확장 구성을 나열
    inv = run("ios.bundle_inventory", target)
    assert inv.data["extensions"] == ["Share.appex"] and any("PlugIns 1개: Share.appex (com.example.clean.share, 실행파일 Share, com.apple.share-services, Frameworks 1개)" in e for e in inv.evidence)


def test_app_extension_without_findings_keeps_main_verdict(tmp_path: Path):
    """확장이 양호하면 주 번들 판정을 유지하고 확장 증적만 덧붙는다; entitlements 를 추출하지 못한 확장이 있으면 확인필요."""
    app = make_clean_app(tmp_path)
    ext = app / "PlugIns" / "Widget.appex"
    write_plist(ext / "Info.plist", {"CFBundleIdentifier": "com.example.clean.widget", "CFBundleExecutable": "Widget", "MinimumOSVersion": "15.0"})
    (ext / "Widget").write_bytes(clean_binary(seed="Widget"))
    target = target_for(app, tmp_path)
    assert run("ios.plist_ats", target).status == "pass"
    bp = run("ios.binary_protections", target)
    assert bp.status == "pass" and "PlugIns/Widget.appex/Widget" in bp.data["extensions"]
    ent = run("ios.entitlements", target, {"check": "get-task-allow"})
    assert ent.status == "review" and "PlugIns/Widget.appex" in ent.summary and "미추출" in ent.summary
    assert "extensions" not in ent.data and any("PlugIns/Widget.appex: entitlements 미추출" in e for e in ent.evidence)
    # 매니페스트가 없는 주 앱 + Required Reason API 를 쓰는 확장 → 취약 (선언이 어디에도 없음)
    (ext / "Widget").write_bytes(clean_binary(seed="Widget", extra_strings=["NSFileCreationDate"]))
    (app / "PrivacyInfo.xcprivacy").unlink()
    pm = run("ios.privacy_manifest", target)
    assert pm.status == "fail" and "NSFileCreationDate" in pm.summary
    assert pm.data["required_reason"] == {"NSPrivacyAccessedAPICategoryFileTimestamp": ["NSFileCreationDate"]}


def test_demo_extension_fixture_is_reflected_in_static_verdicts(demo_target: Target):
    """데모 번들의 PlugIns/DemoShare.appex: ATS 무시 규칙(정보), Swift 전용 카나리 안내, 코드서명 entitlements, 매니페스트 미선언 불일치."""
    ats = run("ios.plist_ats", demo_target)
    assert ats.status == "fail"
    assert any(e.startswith("PlugIns/DemoShare.appex: NSAllowsArbitraryLoads=true → iOS 10 이상에서 무시됨 (iOS 9 전용") for e in ats.evidence)
    assert any(e.startswith("PlugIns/DemoShare.appex: NSAllowsArbitraryLoadsInWebContent=true") for e in ats.evidence)
    assert ats.data["extensions"]["PlugIns/DemoShare.appex"]["NSAllowsArbitraryLoads"] is True
    bp = run("ios.binary_protections", demo_target)
    assert bp.status == "fail" and "PlugIns/DemoShare.appex/DemoShare" not in bp.summary     # 확장 자체는 취약 사유 없음
    assert any(e.startswith("PlugIns/DemoShare.appex/DemoShare arm64 Swift 전용 바이너리: 스택 보호 심볼 부재는 언어 특성") for e in bp.evidence)
    ent = run("ios.entitlements", demo_target, {"check": "get-task-allow"})
    assert ent.status == "fail" and ent.data["extensions"]["PlugIns/DemoShare.appex"]["status"] == "fail"
    assert any("PlugIns/DemoShare.appex: entitlements 출처: 실행파일 코드서명 블록" in e for e in ent.evidence)
    strings = run("ios.binary_strings", demo_target, {"patterns": [{"regex": "group\\.com\\.example\\.demoapp", "desc": "App Group"}]})
    assert strings.status == "fail" and "[App Group] PlugIns/DemoShare.appex/DemoShare: group.com.example.demoapp" in strings.evidence


def test_binary_protections_swift_only_canary_absence_is_review(tmp_path: Path):
    """D8: Swift 전용 바이너리(ObjC 런타임 참조 없음)의 스택 카나리 심볼 부재는 언어 특성 → 확인필요.
    ObjC 가 섞인 실행파일도 스택에 배열을 두는 코드가 없으면 심볼이 없으므로 확인필요이고, PIE 부재만 취약이다."""
    swift = make_clean_app(tmp_path / "swift", binary=clean_binary(canary=False, arc=False, symbols=("_main", "_swift_release", "_swift_retain")))
    r = run("ios.binary_protections", target_for(swift, tmp_path))
    assert r.status == "review" and r.summary.startswith("arm64 Swift 전용 바이너리에 스택 카나리 심볼 없음 → 언어 특성으로 추정")
    assert any("브리징 헤더" in e for e in r.evidence) and r.data["arches"][0]["swift"] is True
    mixed = make_clean_app(tmp_path / "mixed", binary=clean_binary(canary=False, arc=True, symbols=("_main", "_swift_release")))
    r2 = run("ios.binary_protections", target_for(mixed, tmp_path))
    assert r2.status == "review" and "스택 카나리 심볼 없음" in r2.summary and "빌드 설정" in r2.summary
    objc = make_clean_app(tmp_path / "objc", binary=clean_binary(canary=False, arc=True))
    assert run("ios.binary_protections", target_for(objc, tmp_path)).status == "review"
    # Swift 전용이라도 PIE 미적용은 취약
    nopie = make_clean_app(tmp_path / "nopie", binary=clean_binary(pie=False, canary=False, arc=False, symbols=("_main", "_swift_release")))
    r3 = run("ios.binary_protections", target_for(nopie, tmp_path))
    assert r3.status == "fail" and "PIE 미적용" in r3.summary and "카나리" not in r3.summary and any("언어 특성" in e for e in r3.evidence)


def test_demo_ios_screenshot_is_a_decodable_png(tmp_path: Path):
    """VERIFY-r2: 시연 스크린샷은 PNG 서명 8바이트만이 아니라 대시보드 증적 갤러리가 해석할 수 있는 유효한 PNG (IHDR·IDAT·IEND, CRC·zlib 정상)."""
    dest = tmp_path / "shots" / "ios_1.png"
    assert DemoIos().screenshot(str(dest)) is True
    data = dest.read_bytes()
    assert data.startswith(b"\x89PNG\r\n\x1a\n") and len(data) > 8
    pos, chunks = 8, []
    while pos < len(data):
        length = int.from_bytes(data[pos:pos + 4], "big")
        tag, body = data[pos + 4:pos + 8], data[pos + 8:pos + 8 + length]
        assert zlib.crc32(tag + body) & 0xFFFFFFFF == int.from_bytes(data[pos + 8 + length:pos + 12 + length], "big"), tag
        chunks.append((tag, body))
        pos += 12 + length
    assert [tag for tag, _body in chunks] == [b"IHDR", b"IDAT", b"IEND"]
    width, height = struct.unpack(">II", chunks[0][1][:8])
    assert width >= 1 and height >= 1 and zlib.decompress(chunks[1][1])


# ---------------------------------------------------------------- idevice* 도구가 없는 PC (usbmuxd 에 직접 물음)
@pytest.fixture
def no_tools(monkeypatch):
    """no_tools(기기, …): iOS 도구가 하나도 없고 usbmuxd 만 답하는 PC."""
    from test_usbmux import FakeUsbmuxd
    from xraygun import usbmux
    from xraygun.checks import ios as ios_mod
    monkeypatch.setattr(ios_mod.shutil, "which", lambda name, *a, **kw: None)
    opened = []

    def start(*devices):
        opened.append(FakeUsbmuxd(*devices))
        monkeypatch.setenv(usbmux.ADDRESS_ENV, opened[-1].address)
        return opened[-1]
    yield start
    for fake in opened:
        fake.close()


def test_without_tools_the_connection_and_basic_info_come_from_usbmuxd(no_tools):
    from test_usbmux import UDID, VALUES
    no_tools({"values": {**VALUES, "PasswordProtected": False, "DevicePublicKey": b"key"}})
    ios = Ios(None)
    assert ios.available() == (True, "ok") and ios.description == "usbmuxd"
    assert ios.info("ProductVersion") == "16.7.10" and ios.info("NoSuchKey") == ""
    assert ios.info()["DeviceName"] == "점검용 iPhone" and ios.info()["UniqueDeviceID"] == UDID
    assert Ios(UDID.replace("-", "").lower()).available()[0]                                     # 설정 파일의 UDID 는 - 없이 적기도 한다


@pytest.mark.parametrize("udid, phones, words", [
    (None, [], "연결된 iOS 기기 없음"),
    (None, [{}, {"udid": "b" * 40}], "target.device 에 UDID 지정 필요"),
    ("c" * 40, [{}], "연결되어 있지 않음"),
    (None, [{"type": "Network"}], "연결된 iOS 기기 없음"),
])
def test_without_tools_a_missing_or_ambiguous_iphone_is_told_the_same_way(no_tools, udid, phones, words):
    no_tools(*phones)
    ok, text = Ios(udid).available()
    assert not ok and words in text


def test_without_tools_and_without_usbmuxd_both_are_named(monkeypatch):
    from xraygun.checks import ios as ios_mod
    monkeypatch.setattr(ios_mod.shutil, "which", lambda name, *a, **kw: None)
    ok, text = Ios(None).available()
    assert not ok and "libimobiledevice 도구 없음: idevice_id, ideviceinfo" in text and "USBMUXD_SOCKET_ADDRESS" in text      # conftest 가 정한 닿지 않는 주소
    with pytest.raises(IosError, match="기기 정보 읽기 실패"):
        Ios(None).info()


def test_what_needs_a_tool_still_names_the_tool(no_tools, tmp_path):
    no_tools({})
    ios = Ios(None)
    for call, tool in ((ios.installed_apps, "ideviceinstaller"), (lambda: ios.syslog_sample(1), "idevicesyslog"), (lambda: ios.screenshot(str(tmp_path / "s.png")), "idevicescreenshot"), (lambda: ios.info("X", domain="com.apple.mobile.battery"), "ideviceinfo")):
        with pytest.raises(IosError, match=tool):
            call()


def test_device_info_check_runs_without_tools(no_tools, tmp_path):
    from test_usbmux import UDID, VALUES
    no_tools({"values": {**VALUES, "PasswordProtected": False, "DevicePublicKey": b"key"}})
    target = Target(platform="ios", package="com.example.clean", device=UDID, evidence_dir=str(tmp_path))
    r = REGISTRY["ios.device_info"].fn(CheckContext(target=target, item=CheckItem(id="X", group="X", title="x"), state={}, ios=Ios(UDID)), {})
    text = "\n".join(r.evidence)
    assert r.status == "review" and "ideviceinstaller" in r.summary and "ProductVersion=16.7.10" in text and "기기 패스코드 미설정" in text and "DevicePublicKey" not in text
