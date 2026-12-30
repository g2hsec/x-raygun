"""열린 입구(manifest.exported)·평문 설정(manifest.cleartext)·서버 TLS(net.tls_scan)·이전 TLS 버전(NETWORK-03 source.grep) 의 오탐 회귀.

해롭지 않은 형태가 취약으로 끝나지 않는지와, 바로 옆의 실제 취약 형태가 그대로 취약인지를 짝으로 시험한다. 양호로 바뀌는 형태는 없다.
패키지·스킴·호스트 값은 모두 지어낸 값이다.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import ITEMS, app
from tests.test_unproven_static import APP, PKG, android, decoded, is_support, item_status, manifest, run, write_tree
from xraygun.checks import get_check, network as net, source_grep as sg
from xraygun.checks.base import CheckContext
from xraygun.models import CheckItem, Status, Target


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


# --- manifest.exported: 링크·공유·시스템 알림 전용 입구 ----------------------------------------------

def flt(*actions: str, data: str = "", browsable: bool = False) -> str:
    names = "".join(f'<action android:name="{a if "." in a else "android.intent.action." + a}"/>' for a in actions)
    category = '<category android:name="android.intent.category.DEFAULT"/>' + '<category android:name="android.intent.category.BROWSABLE"/>' * browsable
    return f"<intent-filter>{names}{category}{data}</intent-filter>"


def part(kind: str, filters: str = "", name: str = ".Entry", attrs: str = "") -> str:
    return f'<{kind} android:name="{name}" android:exported="true" {attrs}>{filters}</{kind}>'


REDIRECT = flt("VIEW", data='<data android:scheme="examplefake" android:host="oauth"/>', browsable=True)
SHARE = flt("SEND", "SEND_MULTIPLE", data='<data android:mimeType="image/*"/>')
WIDGET = flt("android.appwidget.action.APPWIDGET_UPDATE")
BOOT = flt("BOOT_COMPLETED")
SMS = flt("android.provider.Telephony.SMS_RECEIVED")
CUSTOM = flt("com.example.fake.REFRESH")


def exported(tmp_path: Path, body: str, item: str = "AUTH-01"):
    return run("manifest.exported", decoded(tmp_path, manifest(body=body)), item=item)


@pytest.mark.parametrize("item", ["AUTH-01", "PLATFORM-05"])
@pytest.mark.parametrize("body, word", [
    (part("activity", REDIRECT, "net.openid.appauth.RedirectUriReceiverActivity"), "링크·공유 전용 액티비티"),
    (part("activity", REDIRECT, "com.kakao.sdk.auth.AuthCodeHandlerActivity"), "링크·공유 전용 액티비티"),
    (part("activity", SHARE), "링크·공유 전용 액티비티"),
    (part("activity", REDIRECT + SHARE), "링크·공유 전용 액티비티"),
    (part("receiver", WIDGET), "시스템 알림 전용 리시버"),
    (part("receiver", BOOT), "시스템 알림 전용 리시버"),
    (part("receiver", BOOT, attrs='android:permission="android.permission.RECEIVE_BOOT_COMPLETED"'), "시스템 알림 전용 리시버"),
], ids=["로그인 결과 스킴", "SDK 로그인 결과", "공유 대상", "스킴과 공유", "위젯", "부팅", "부팅 권한"])
def test_entry_that_a_permission_cannot_close_is_review(tmp_path, item, body, word):
    """브라우저·공유 화면·시스템이 불러야 하는 입구는 노출만으로 취약이 아니다. 다른 앱도 부를 수 있어 양호도 아니다."""
    r = exported(tmp_path, body, item)
    assert r.status == Status.REVIEW and word in r.summary and len(r.data["open_entries"]) == 1, (r.status, r.summary)
    assert r.data["count"] == 0 and any("전용(" in e and "→" in e for e in r.evidence), r.evidence


@pytest.mark.parametrize("body", [
    part("receiver", CUSTOM), part("receiver", BOOT + CUSTOM), part("receiver", SMS), part("receiver"),
    part("activity", REDIRECT + CUSTOM), part("activity", SHARE + CUSTOM), part("activity"), part("activity", flt("VIEW", data='<data android:scheme="examplefake"/>')),
    part("service", BOOT), part("service", REDIRECT), part("provider", attrs='android:authorities="com.example.fake.data"'),
], ids=["자체 동작 리시버", "부팅과 자체 동작", "문자 수신", "필터 없는 리시버", "스킴과 자체 동작", "공유와 자체 동작", "필터 없는 화면",
        "브라우저 밖의 VIEW", "서비스", "스킴 서비스", "제공자"])
def test_open_component_with_another_way_in_stays_fail(tmp_path, body):
    """앱끼리 부르는 입구, 송신 앱의 권한을 확인해야 하는 문자 수신, 서비스와 제공자는 그대로 취약이다."""
    r = exported(tmp_path, body)
    assert r.status == Status.FAIL and r.data["unprotected"] and "open_entries" not in r.data, (r.status, r.summary)


def test_only_the_open_component_is_counted(tmp_path):
    """취약 건수에는 보호 없는 컴포넌트만 들어가고 함께 열린 전용 입구는 따로 적는다."""
    r = exported(tmp_path, part("activity", REDIRECT, ".Redirect") + part("receiver", WIDGET, ".Widget") + part("service", name=".Sync"))
    assert r.status == Status.FAIL and r.data["unprotected"] == [".Sync"] and "컴포넌트 1개" in r.summary, r.summary
    assert sorted(r.data["open_entries"]) == [".Redirect", ".Widget"]
    assert "링크·공유 전용 액티비티 1개" in r.summary and "시스템 알림 전용 리시버 1개" in r.summary, r.summary


# --- manifest.cleartext: 통신 설정 파일이 있으면 적용되지 않는 값 ------------------------------------

NSC = {"xml/net.xml": '<network-security-config><base-config cleartextTrafficPermitted="{}"/></network-security-config>'}
FLAG = 'android:usesCleartextTraffic="true"'
BOTH = FLAG + ' android:networkSecurityConfig="@xml/net"'


def cleartext(tmp_path: Path, attrs: str, min_sdk: int, permitted: str = "false"):
    target = decoded(tmp_path, manifest(app_attrs=attrs, min_sdk=min_sdk), {k: v.format(permitted) for k, v in NSC.items()})
    return run("manifest.cleartext", target, item="NETWORK-01"), run("manifest.nsc", target, item="NETWORK-01")


def test_flag_that_the_network_config_overrides_is_not_a_fail(tmp_path):
    """Android 7.0 이상은 통신 설정 파일이 있으면 usesCleartextTraffic 을 읽지 않는다. 항목의 판정은 설정 파일의 결과가 정한다."""
    flag, nsc = cleartext(tmp_path / "a", BOTH, 26)
    assert is_support(flag) and "적용되지 않음" in flag.summary, (flag.status, flag.summary)
    assert item_status(flag) is Status.REVIEW
    flag, nsc = cleartext(tmp_path / "b", BOTH, 26, permitted="true")
    assert nsc.status == Status.FAIL and item_status(flag, nsc) is Status.FAIL


def test_flag_that_reaches_a_device_is_not_dropped(tmp_path):
    """설정 파일을 읽지 않는 6.0 이하 기기가 남으면 확인필요, 설정 파일이 없으면 그대로 취약이다."""
    old, _ = cleartext(tmp_path / "a", BOTH, 21)
    assert old.status == Status.REVIEW and not is_support(old), (old.status, old.summary)
    alone, _ = cleartext(tmp_path / "b", FLAG, 26)
    assert alone.status == Status.FAIL, alone.summary


# --- net.tls_scan: 인증서 만료와 프록시 경유 -----------------------------------------------------------

def scan(monkeypatch, *, days: int = 200, accepted: bool = False, via: str | None = None, env: tuple | None = None):
    monkeypatch.setattr(net, "proxy_for", lambda host: env)
    monkeypatch.setattr(net, "cert_info", lambda host, port, timeout=5.0: {
        "version": "TLSv1.2", "cipher": "ECDHE-RSA-AES128-GCM-SHA256", "subject": host, "issuer": "Example CA", "san": [host],
        "not_after": "Dec  1 00:00:00 2030 GMT", "days_left": days, "via": via})
    answer = (net.ACCEPTED, "협상 성공 TLSv1") if accepted else (net.REJECTED, "서버 거부 (TLSV1_ALERT_PROTOCOL_VERSION)")
    monkeypatch.setattr(net, "probe_version", lambda host, port, ver, timeout=5.0: answer)
    ctx = CheckContext(target=Target(platform="android", api_hosts=["api.example.com"]), item=CheckItem(id="NETWORK-03", group="G", title="t"), state={})
    return get_check("net.tls_scan").fn(ctx, {})


def test_expiring_certificate_is_a_note(monkeypatch):
    """유효한 인증서의 남은 기간은 약점이 아니다. 갱신 안내로 증적에만 남긴다."""
    r = scan(monkeypatch, days=5)
    assert r.status == Status.PASS and r.data["bad"] == 0 and any("만료 5일 전" in e for e in r.evidence), (r.status, r.evidence)


@pytest.mark.parametrize("route", [{"via": "127.0.0.1:8080"}, {"env": ("127.0.0.1", 8080, None)}], ids=["접속 정보", "환경 변수"])
def test_old_version_accepted_behind_a_proxy_is_review(monkeypatch, route):
    """프록시를 거친 협상 성공은 프록시가 수락한 것일 수 있다. 서버가 직접 수락하면 취약이고 만료가 가까워도 건수에 더하지 않는다."""
    relayed = scan(monkeypatch, accepted=True, **route)
    assert relayed.status == Status.REVIEW and relayed.data["bad"] == 0 and "프록시" in relayed.summary, (relayed.status, relayed.summary)
    direct = scan(monkeypatch, accepted=True, days=5)
    assert direct.status == Status.FAIL and direct.data["bad"] == 2, (direct.status, direct.summary)


# --- NETWORK-03 source.grep: 허용 버전을 정하는 호출과 이름만 나온 코드 ---------------------------------

def grep_params(iid: str) -> dict:
    return next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep")


def tls(tmp_path: Path, name: str, code: str):
    code = code.replace("⏎", "\n")
    if name.endswith((".java", ".kt")):
        tail = "" if name.endswith(".kt") else ";"
        body = code if code.startswith("class ") else f"class Box {{\n    {code}\n}}"
        files = app({f"{APP}/{name}": f"package {PKG}{tail}\n\n{body}\n"})
        return run("source.grep", android(write_tree(tmp_path / "jadx", files)), grep_params("NETWORK-03"), item="NETWORK-03")
    tree = write_tree(tmp_path / "src", {f"App/{name}": code + "\n", "App/Main.swift": "import UIKit\n"})
    return run("source.grep", Target(platform="ios", source_dir=str(tree)), grep_params("NETWORK-03"), item="NETWORK-03")


@pytest.mark.parametrize("name, code", [
    ("Box.java", 'void a() { SSLContext c = SSLContext.getInstance("TLSv1.1"); }'),
    ("Box.kt", "val names = mapOf(ConnectionSpec.COMPATIBLE_TLS to 1)"),
    ("Box.kt", "val specs = all.minus(ConnectionSpec.COMPATIBLE_TLS)"),
    ("Net.swift", "if config.tlsMinimumSupportedProtocolVersion.rawValue < limit { warn(.TLSv10) }"),
    ("Net.swift", "guard negotiated != .TLSv11 else { return reject() }"),
    ("net.m", "if (version == kTLSProtocol1) { return NO; }"),
    ("ssl.h", "const SSL_METHOD *TLSv1_client_method(void);"),
    ("tls.c", "if (ssl->minor_ver < MBEDTLS_SSL_MINOR_VERSION_2) return -1;"),
], ids=["컨텍스트 이름", "규격 비교", "규격 제외", "설정값 비교", "협상 결과 거부", "상수 비교", "함수 선언", "이전 버전 거부"])
def test_old_version_name_without_a_setting_is_review(tmp_path, name, code):
    """이전 버전을 이름으로 부르기만 하는 코드는 취약이 아니다. 어디에 쓰는지 알 수 없으므로 확인필요로 남긴다."""
    r = tls(tmp_path, name, code)
    assert r.status == Status.REVIEW, (r.status, r.summary, r.evidence)


@pytest.mark.parametrize("name, code", [
    ("Box.kt", "val c = OkHttpClient.Builder().connectionSpecs(listOf(ConnectionSpec.MODERN_TLS, ConnectionSpec.COMPATIBLE_TLS)).build()"),
    ("Box.java", "void a() { b.connectionSpecs(Arrays.asList(ConnectionSpec.MODERN_TLS,⏎        ConnectionSpec.COMPATIBLE_TLS)); }"),
    ("Box.java", "void a() { b.connectionSpecs(CollectionsKt.listOf((Object[]) new ConnectionSpec[]{ConnectionSpec.COMPATIBLE_TLS, ConnectionSpec.CLEARTEXT})); }"),
    ("Box.java", "void a() { new ConnectionSpec.Builder(ConnectionSpec.COMPATIBLE_TLS).tlsVersions(TlsVersion.TLS_1_2, TlsVersion.TLS_1_0).build(); }"),
    ("Net.swift", "config.tlsMinimumSupportedProtocolVersion = .TLSv11"),
    ("Net.swift", "config.tlsMinimumSupportedProtocolVersion = tls_protocol_version_t.TLSv10"),
    ("Net.swift", "sec_protocol_options_set_min_tls_protocol_version(options.securityProtocolOptions, .TLSv10)"),
    ("net.m", "config.TLSMinimumSupportedProtocolVersion = tls_protocol_version_TLSv11;"),
    ("net.m", "[config setTLSMinimumSupportedProtocol:kTLSProtocol1];"),
    ("net.m", "SSLSetProtocolVersionMin(context, kSSLProtocol3);"),
    ("tls.c", "SSL_CTX *ctx = SSL_CTX_new(TLSv1_method());"),
    ("tls.c", "mbedtls_ssl_conf_min_version(&conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_1);"),
], ids=["규격 목록", "여러 줄 목록", "디컴파일 배열", "빌더 버전 지정", "최소 버전", "형식 이름", "Network 옵션", "속성 대입", "설정 메서드",
        "Secure Transport", "OpenSSL", "mbedTLS"])
def test_old_version_passed_to_a_setting_stays_fail(tmp_path, name, code):
    """이전 버전을 허용 버전이나 최소 버전으로 넘기는 호출은 그대로 취약이다."""
    r = tls(tmp_path, name, code)
    assert r.status == Status.FAIL, (r.status, r.summary, r.evidence)


def test_compatible_spec_with_new_versions_is_not_reported(tmp_path):
    """COMPATIBLE_TLS 에서 시작해도 허용 버전을 1.2 이상으로 다시 지정하면 이전 버전을 허용하지 않는다. 행은 support_only 라 단독으로 양호가 되지 않는다."""
    r = tls(tmp_path, "Box.java", "void a() { new ConnectionSpec.Builder(ConnectionSpec.COMPATIBLE_TLS).tlsVersions(TlsVersion.TLS_1_2).build(); }")
    assert r.status == Status.PASS and not any("COMPATIBLE_TLS" in e for e in r.evidence), (r.status, r.evidence)
    assert grep_params("NETWORK-03")["support_only"] is True


@pytest.mark.parametrize("rel, expected", [
    ("sources/com/fasterxml/jackson/Tls.java", Status.REVIEW), ("sources/org/unknownvendor/net/Tls.java", Status.FAIL),
], ids=["알려진 라이브러리", "모르는 패키지"])
def test_setting_in_a_known_library_is_not_the_app_setting(tmp_path, rel, expected):
    """알려진 라이브러리의 버전 목록은 앱의 설정이 아니다. 앱이 쓰는지 모르므로 '없음' 이 아니라 확인필요이고, 모르는 패키지는 그대로 취약이다."""
    pkg = rel.removeprefix("sources/").rpartition("/")[0].replace("/", ".")
    code = f'package {pkg};\n\nclass Tls {{\n    void a(SSLSocket s) {{ s.setEnabledProtocols(new String[]{{"TLSv1"}}); }}\n}}\n'
    r = run("source.grep", android(write_tree(tmp_path / "jadx", app({rel: code}))), grep_params("NETWORK-03"), item="NETWORK-03")
    assert r.status == expected, (r.status, r.summary, r.evidence)
    assert "없음" not in r.summary and ("모두 라이브러리 코드" in r.summary) is (expected == Status.REVIEW)


# --- 체크리스트 묶음 --------------------------------------------------------------------------------

def test_items_without_a_certain_result_are_handed_to_the_manual_list():
    """자동으로 확정할 수 없는 인증 항목은 수동 점검표로 넘기고, 절차 끝에 취약·양호·해당없음의 기준을 적는다."""
    for iid in ("AUTH-03", "AUTH-04", "AUTH-07", "AUTH-09"):
        assert ITEMS[iid].get("manual_list") is True and grep_params(iid).get("app_code_only") is True, iid
    for iid, item in ITEMS.items():
        if iid.startswith(("AUTH-", "NETWORK-")) and item.get("manual_list"):
            last = item["howto"].strip().splitlines()[-1]
            assert last.startswith("[판정]") and all(word in last for word in ("취약", "양호", "해당없음")), iid


def test_network_items_have_no_row_that_can_never_pass():
    """프록시 설정 확인은 점검 환경의 상태라 앱의 판정을 막지 않도록 항목에서 뺀다. 플러그인은 환경 확인 용도로 남아 있다."""
    for iid in ("NETWORK-03", "NETWORK-05"):
        assert "adb.proxy_settings" not in [c["name"] for c in ITEMS[iid]["checks"]], iid
    assert get_check("adb.proxy_settings")
