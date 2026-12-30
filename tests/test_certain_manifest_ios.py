"""매니페스트·통신 설정·FileProvider·iOS 선언 파일의 판정 근거: 취약과 확인필요가 갈리는 경계를 짝으로 시험한다.

플랫폼 문서가 다른 앱이나 시스템이 시작하도록 정한 입구는 확인필요, 앱이 정한 입구가 하나라도 있으면 취약이다. 패키지·도메인은 모두 지어낸 값이다.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from tests import test_ios_checks as apple
from tests.test_findings import table
from tests.test_fp_entry_tls import BOOT, CUSTOM, REDIRECT, SHARE, flt, part
from tests.test_unproven_static import BASE, PKG, decoded, is_proven, is_support, item_status, manifest, nsc, run
from xraygun.models import Status

# ---------------------------------------------------------------------------- AUTH-01·PLATFORM-05: 플랫폼이 정한 입구

MIME = '<data android:mimeType="application/pdf"/>'
CONFIGURE = flt("android.appwidget.action.APPWIDGET_CONFIGURE")
OPEN = flt("VIEW", data=MIME)
MEDIA3, BROWSER, BUTTON = flt("androidx.media3.session.MediaSessionService"), flt("android.media.browse.MediaBrowserService"), flt("MEDIA_BUTTON")
WEAR = "com.google.android.gms.wearable."
MESSAGE = flt(f"{WEAR}MESSAGE_RECEIVED", f"{WEAR}DATA_CHANGED", data='<data android:scheme="wear" android:host="*" android:pathPrefix="/sync"/>')
NDEF = flt("android.nfc.action.NDEF_DISCOVERED", data='<data android:mimeType="text/plain"/>')
RATIONALE = flt("androidx.health.ACTION_SHOW_PERMISSIONS_RATIONALE")
MAIN = flt("MAIN")
NOTIFICATION = MAIN.replace("</intent-filter>", '<category android:name="android.intent.category.NOTIFICATION_PREFERENCES"/></intent-filter>')


def exported(tmp_path: Path, body: str, *, item: str = "AUTH-01", target_sdk: int | None = 36, apktool: str = ""):
    target = decoded(tmp_path, manifest(body=body, target_sdk=target_sdk))
    if apktool:
        Path(target.manifest).with_name("apktool.yml").write_text(apktool, encoding="utf-8")
    return run("manifest.exported", target, item=item)


@pytest.mark.parametrize("item", ["AUTH-01", "PLATFORM-05"])
@pytest.mark.parametrize("body, name, asked", [
    (part("activity", CONFIGURE), "위젯 설정 전용 액티비티", "로그인 없이 보이는 정보"),
    (part("activity", OPEN), "파일 열기 전용 액티비티", "받은 파일 주소"),
    (part("activity", flt("VIEW", data=MIME, browsable=True)), "파일 열기 전용 액티비티", "받은 파일 주소"),
    (part("activity-alias", flt("VIEW", "SEND", data=MIME)), "파일 열기 전용 액티비티", "받은 파일 주소"),
    (part("activity", NDEF), "NFC 태그 전용 액티비티", "꾸민 값"),
    (part("activity", RATIONALE), "Health Connect 안내 전용 액티비티", "로그인 뒤의 화면"),
    (part("activity", NOTIFICATION), "알림 설정 전용 액티비티", "노출이 필요한지"),
    (part("service", MEDIA3 + BROWSER + BUTTON), "미디어 연결 전용 서비스", "onGetSession"),
    (part("service", MESSAGE), "Wear OS 수신 전용 서비스", "받은 메시지·데이터"),
], ids=["위젯 설정", "파일 열기", "브라우저의 파일 열기", "파일 열기와 공유", "NFC", "건강 정보 안내", "알림 설정", "미디어", "Wear"])
def test_an_entry_the_platform_documents_is_a_question(tmp_path, item, body, name, asked):
    """시스템·런처·다른 앱이 시작해야 하는 입구는 노출만으로 취약이 아니다. 다른 앱도 부를 수 있으므로 양호도 아니고, 요약이 확인할 것을 적는다."""
    r = exported(tmp_path, body, item=item)
    assert r.status == Status.REVIEW and f"{name} 1개" in r.summary and asked in r.summary, (r.status, r.summary)
    assert r.data["open_entries"] == [".Entry"] and any("전용(" in e and asked in e for e in r.evidence), r.evidence


@pytest.mark.parametrize("body", [
    part("activity", CONFIGURE + CUSTOM), part("activity", OPEN + CUSTOM), part("activity", flt("VIEW", "com.example.fake.OPEN", data=MIME)),
    part("activity", flt("VIEW")), part("activity", MAIN), part("activity", flt("com.example.fake.APPWIDGET_CONFIGURE")),
    part("activity", flt("VIEW_PERMISSION_USAGE")), part("activity", MEDIA3), part("activity", CONFIGURE + "<intent-filter/>"),
    part("service", MEDIA3 + CUSTOM), part("service", BUTTON), part("service", MESSAGE + BUTTON), part("service", MESSAGE + CUSTOM),
    part("service", flt(f"{WEAR}BIND_LISTENER")), part("service", OPEN), part("service", CONFIGURE), part("receiver", CONFIGURE), part("receiver", MESSAGE),
], ids=["위젯과 자체 동작", "파일과 자체 동작", "같은 필터의 자체 동작", "형식 없는 VIEW", "MAIN 만", "이름만 같은 동작", "권한이 필요한 안내", "화면의 미디어 동작", "동작 없는 필터",
        "미디어와 자체 동작", "미디어 버튼만", "Wear 와 미디어 버튼", "Wear 와 자체 동작", "문서에 없는 Wear 동작", "서비스의 VIEW", "서비스의 위젯 설정", "리시버의 위젯 설정", "리시버의 Wear"])
def test_an_entry_the_app_defines_stays_a_weakness(tmp_path, body):
    """앱이 정한 동작이 섞였거나 플랫폼이 그 종류의 컴포넌트를 부르지 않는 입구는 그대로 취약이다."""
    r = exported(tmp_path, body)
    assert r.status == Status.FAIL and r.data["unprotected"] == [".Entry"] and "open_entries" not in r.data, (r.status, r.summary)


def test_nfc_entry_needs_the_permission_from_target_sdk_37(tmp_path):
    """targetSdk 37 부터는 NFC 입구를 DISPATCH_NFC_MESSAGE 권한으로 막아야 하므로 권한이 없으면 취약이다. apktool.yml 의 targetSdk 도 같은 기준이다."""
    assert exported(tmp_path / "a", part("activity", NDEF), target_sdk=None).status == Status.REVIEW
    for name, options in (("b", {"target_sdk": 37}), ("c", {"target_sdk": None, "apktool": "sdkInfo:\n  minSdkVersion: 24\n  targetSdkVersion: 37\n"})):
        r = exported(tmp_path / name, part("activity", NDEF), **options)
        assert r.status == Status.FAIL and any("DISPATCH_NFC_MESSAGE" in e for e in r.evidence), (r.summary, r.evidence)
    guarded = exported(tmp_path / "d", part("activity", NDEF, attrs='android:permission="android.permission.DISPATCH_NFC_MESSAGE"'), target_sdk=37)
    assert guarded.status == Status.REVIEW and "open_entries" not in guarded.data, guarded.summary


def test_a_component_with_two_kinds_of_entry_is_counted_once_and_names_both(tmp_path):
    r = exported(tmp_path, part("activity", OPEN + REDIRECT + SHARE) + part("receiver", BOOT, ".Boot"))
    assert r.status == Status.REVIEW and "링크·공유·파일 열기 전용 액티비티 1개" in r.summary and "시스템 알림 전용 리시버 1개" in r.summary, r.summary
    assert "로그인·인증 절차를 건너뛰는지" in r.summary and "받은 파일 주소" in r.summary, r.summary
    mixed = exported(tmp_path / "mixed", part("activity", CONFIGURE, ".Configure") + part("service", name=".Sync"))
    assert mixed.status == Status.FAIL and mixed.data["unprotected"] == [".Sync"] and "위젯 설정 전용 액티비티 1개 제외" in mixed.summary, mixed.summary


# ---------------------------------------------------------------------------- NETWORK-01: NSC 에 평문 허용 값이 없을 때의 플랫폼 기본값

DEBUG = '<debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>'
OWN_DOMAIN = '<domain-config cleartextTrafficPermitted="false"><domain>api.example.com</domain></domain-config>'
NO_VALUE = '<base-config><trust-anchors><certificates src="system"/></trust-anchors></base-config>'


@pytest.mark.parametrize("xml", ["", DEBUG, OWN_DOMAIN, NO_VALUE, NO_VALUE + DEBUG], ids=["빈 설정", "디버그 설정만", "도메인 하나만", "값 없는 base", "값 없는 base 와 디버그"])
def test_the_platform_default_decides_the_domains_the_config_does_not_name(tmp_path, xml):
    """base-config 에 값이 없으면 targetSdk 27 까지는 평문이 허용되고 28 부터 막힌다. 어느 쪽이든 요약이 그 사실을 적는다."""
    old = nsc(tmp_path / "old", xml, target_sdk=27)
    assert old.status == Status.FAIL and "targetSdk 28 미만(27)" in old.summary and "평문 통신 기본 허용" in old.summary, old.summary
    assert any(e.startswith("cleartextTrafficPermitted=true(플랫폼 기본값)") for e in old.evidence), old.evidence
    new = nsc(tmp_path / "new", xml, target_sdk=28)
    assert new.status == ("review" if DEBUG in xml else "pass") and "targetSdk 28 의 기본값으로 평문 차단" in new.summary, new.summary
    unknown = nsc(tmp_path / "unknown", xml, target_sdk=None)
    assert unknown.status == Status.REVIEW and "targetSdk 미확인" in unknown.summary and "평문 통신 기본 허용" in unknown.summary, unknown.summary


def test_a_written_value_is_stronger_than_the_platform_default(tmp_path):
    assert is_proven(nsc(tmp_path / "off", BASE.format(""), target_sdk=27))
    unread = nsc(tmp_path / "ref", '<base-config cleartextTrafficPermitted="@bool/clear"/>', target_sdk=27)
    assert unread.status == Status.REVIEW and "미해석" in unread.summary, unread.summary
    both = nsc(tmp_path / "both", OWN_DOMAIN.replace("false", "true"), target_sdk=27)
    assert both.status == Status.FAIL and both.summary.startswith('cleartextTrafficPermitted="true" 1건, base-config 미선언'), both.summary


def test_the_default_is_a_weakness_of_the_cleartext_item_only(tmp_path):
    for item in ("NETWORK-05", "NETWORK-06"):
        r = nsc(tmp_path / item, OWN_DOMAIN, item=item, target_sdk=27)
        assert r.status == Status.REVIEW and "이 항목의 약점이 아닌 NSC 문제" in r.summary, r.summary


def test_an_ignored_attribute_does_not_hide_the_default_that_applies(tmp_path):
    """usesCleartextTraffic 이 무시되는 앱도 NSC 의 빈자리로 평문이 허용되면 항목은 취약이다."""
    attrs = 'android:usesCleartextTraffic="{}" android:networkSecurityConfig="@xml/nsc"'
    for flag in ("true", "false"):
        target = decoded(tmp_path / flag, manifest(app_attrs=attrs.format(flag), target_sdk=27, min_sdk=24),
                         {"xml/nsc.xml": f"<network-security-config>{DEBUG}</network-security-config>"})
        rows = run("manifest.cleartext", target, item="NETWORK-01"), run("manifest.nsc", target, item="NETWORK-01")
        assert is_support(rows[0]) and item_status(*rows) is Status.FAIL, [r.summary for r in rows]


def test_the_default_is_listed_as_the_reason_of_the_item(tmp_path):
    r = nsc(tmp_path, OWN_DOMAIN, target_sdk=27)
    rows = {row["name"]: (row["value"], row["status"]) for row in table("manifest.nsc", "fail", *r.evidence, id="NETWORK-01")}
    assert rows["평문 허용"] == ("base-config 미선언, targetSdk 27 → NSC 에 없는 모든 도메인", "fail"), rows


# ---------------------------------------------------------------------------- PLATFORM-06: 앱이 저장한 값이 모이는 폴더

def fileprovider(tmp_path: Path, tag: str, path: str):
    body = ('<provider android:name="androidx.core.content.FileProvider" android:authorities="com.example.fake.files" android:exported="false" '
            'android:grantUriPermissions="true"><meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:resource="@xml/paths"/></provider>')
    return run("manifest.fileprovider", decoded(tmp_path, manifest(body=body), {"xml/paths.xml": f'<paths><{tag} name="n" path="{path}"/></paths>'}), item="PLATFORM-06")


@pytest.mark.parametrize("tag, path, folder", [
    ("root-path", f"data/data/{PKG}/shared_prefs/", "shared_prefs"), ("root-path", f"data/data/{PKG}/databases", "databases"),
    ("root-path", f"/data/user/0/{PKG}/app_webview", "app_webview"), ("root-path", f"data/user/0/{PKG}/app_webview/Default/", "app_webview/Default"),
    ("root-path", f"data/user_de/0/{PKG}/files/../shared_prefs/", "shared_prefs"),
    ("files-path", "../shared_prefs/", "shared_prefs"), ("cache-path", "images/../../databases", "databases"),
])
def test_sharing_a_whole_folder_of_stored_values_is_a_weakness(tmp_path, tag, path, folder):
    """설정·DB·WebView 저장소 폴더 전체는 어느 태그로 가리켜도 데이터 디렉터리 전체와 같이 본다."""
    r = fileprovider(tmp_path, tag, path)
    assert r.status == Status.FAIL and any(f"{folder} 폴더 전체 공유 가능" in e for e in r.evidence), (r.summary, r.evidence)


@pytest.mark.parametrize("tag, path", [
    ("root-path", f"data/data/{PKG}/shared_prefs/theme.xml"), ("root-path", f"data/data/{PKG}/databases/export/"), ("root-path", f"data/data/{PKG}/files/share/"),
    ("root-path", f"data/data/{PKG}/shared_prefs_export/"), ("root-path", "storage/emulated/0/databases/"), ("root-path", "data/local/shared_prefs/"),
    ("files-path", "../shared_prefs/theme.xml"), ("files-path", "../no_backup/"), ("external-files-path", "../shared_prefs/"),
])
def test_a_narrower_path_outside_the_shared_folder_is_a_question(tmp_path, tag, path):
    r = fileprovider(tmp_path, tag, path)
    assert r.status == Status.REVIEW, (r.summary, r.evidence)


def test_a_folder_of_that_name_inside_files_is_an_ordinary_folder(tmp_path):
    assert is_proven(fileprovider(tmp_path, "files-path", "shared_prefs/"))


# ---------------------------------------------------------------------------- PRIVACY-10: 선언 누락의 문장

SYMBOLS = ("_main", "_objc_msgSend", "_OBJC_CLASS_$_NSUserDefaults", "_mach_absolute_time")


def privacy(tmp_path: Path, app: Path):
    return apple.run("ios.privacy_manifest", apple.target_for(app, tmp_path))


def test_the_missing_declaration_is_stated_as_a_fact(tmp_path):
    """실행 파일의 심볼과 없는 파일은 본 사실이므로 추정이라고 쓰지 않는다. 심볼이 없으면 취약이 아니다."""
    r = privacy(tmp_path, apple.make_clean_app(tmp_path / "uses", with_manifest=False, binary=apple.clean_binary(symbols=SYMBOLS)))
    assert r.status == Status.FAIL and "추정" not in r.summary, r.summary
    assert "심볼 2개 포함(NSUserDefaults, mach_absolute_time)" in r.summary and "앱과 그 안의 확장·리소스 번들에 PrivacyInfo.xcprivacy 없음" in r.summary, r.summary
    assert privacy(tmp_path, apple.make_clean_app(tmp_path / "none", with_manifest=False)).status == Status.REVIEW


def test_the_sentence_stays_true_when_another_bundle_has_a_declaration(tmp_path):
    """확장이나 리소스 번들에 다른 내용의 선언이 있으면 파일이 전혀 없다고 쓰지 않는다."""
    disk = {"NSPrivacyAccessedAPITypes": [{"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryDiskSpace", "NSPrivacyAccessedAPITypeReasons": ["E174.1"]}]}
    app = apple.make_clean_app(tmp_path, with_manifest=False, binary=apple.clean_binary(symbols=SYMBOLS))
    extension(app, {})
    apple.write_plist(app / "PlugIns" / "Share.appex" / "PrivacyInfo.xcprivacy", disk)
    apple.write_plist(app / "App_Core.bundle" / "PrivacyInfo.xcprivacy", disk)
    r = privacy(tmp_path, app)
    assert r.status == Status.FAIL and "앱 번들 루트에 PrivacyInfo.xcprivacy 없음" in r.summary, r.summary
    assert "App_Core.bundle/PrivacyInfo.xcprivacy" in r.summary and "PlugIns/Share.appex" in r.summary and "확장·리소스 번들에" not in r.summary, r.summary


# ---------------------------------------------------------------------------- NETWORK-02: 로컬 네트워크 예외

LOCAL = {"NSAllowsLocalNetworking": True}


def extension(app: Path, ats: dict) -> None:
    ext = app / "PlugIns" / "Share.appex"
    apple.write_plist(ext / "Info.plist", {"CFBundleIdentifier": "com.example.clean.share", "CFBundleExecutable": "Share", "MinimumOSVersion": "15.0",
                                           **({"NSAppTransportSecurity": ats} if ats else {})})
    (ext / "Share").write_bytes(apple.clean_binary(seed="Share"))


def ats(tmp_path: Path, main: dict | None, ext: dict | None = None, *, flutter: bool = False):
    app = apple.make_clean_app(tmp_path, info_extra={"NSAppTransportSecurity": main} if main is not None else None)
    if ext is not None:
        extension(app, ext)
    if flutter:
        framework = app / "Frameworks" / "Flutter.framework"
        framework.mkdir(parents=True)
        (framework / "Flutter").write_bytes(apple.clean_binary(seed="Flutter"))
    return apple.run("ios.plist_ats", apple.target_for(app, tmp_path))


@pytest.mark.parametrize("main, ext, where", [(LOCAL, None, "앱"), (LOCAL, LOCAL, "앱, PlugIns/Share.appex"), (None, LOCAL, "PlugIns/Share.appex"),
                                              ({"NSExceptionDomains": {"api.example.com": {"NSIncludesSubdomains": True}}}, LOCAL, "PlugIns/Share.appex")],
                         ids=["앱", "앱과 확장", "설정 없는 앱의 확장", "확장만"])
def test_the_summary_names_the_local_network_exception(tmp_path, main, ext, where):
    """로컬 네트워크 예외를 켠 앱의 요약은 완화가 없다고 쓰지 않는다."""
    r = ats(tmp_path / "native", main, ext)
    assert is_proven(r) and r.summary.startswith(f"로컬 네트워크 예외만 허용(NSAllowsLocalNetworking=true: {where})") and "완화 없음" not in r.summary, r.summary
    assert any("NSAllowsLocalNetworking=true" in e for e in r.evidence)
    dart = ats(tmp_path / "flutter", main, ext, flutter=True)
    assert is_support(dart) and dart.summary.startswith("로컬 네트워크 예외만 허용"), dart.summary


@pytest.mark.parametrize("main, words", [(None, "NSAppTransportSecurity 미설정"), ({"NSAllowsLocalNetworking": False}, "ATS 완화 설정 없음")])
def test_an_app_without_the_exception_keeps_the_plain_summary(tmp_path, main, words):
    r = ats(tmp_path, main, {})
    assert is_proven(r) and r.summary.startswith(words) and "로컬 네트워크" not in r.summary, r.summary


def test_the_local_exception_does_not_hide_a_real_one(tmp_path):
    r = ats(tmp_path / "a", LOCAL | {"NSExceptionDomains": {"api.example.com": {"NSExceptionAllowsInsecureHTTPLoads": True}}})
    assert r.status == Status.FAIL and "ATS 완화 설정 1건" in r.summary, r.summary
    assert ats(tmp_path / "b", LOCAL | {"NSAllowsArbitraryLoadsInWebContent": True}).status == Status.REVIEW
