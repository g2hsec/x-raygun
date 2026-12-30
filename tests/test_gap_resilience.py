"""RESILIENCE 항목의 정적 점검 회귀: 실제 앱에서 잘못 세거나 놓친 형태.

- RESILIENCE-01·09·19: 구현 근거는 앱의 코드만 센다. 라이브러리 일치는 건수만 따로 적고, import 문과 Kotlin @Metadata 는 근거가 아니다.
- RESILIENCE-07: 서명자 인증서를 APK(v1 서명 파일, APK Signing Block)나 디컴파일 결과의 META-INF 에서 읽는다. 디버그 인증서만 취약이고,
  읽지 못한 인증서를 디버그가 아니라고 판단하지 않는다.
- RESILIENCE-09: 보안 관련 이름의 저장값을 읽는 위치를 무결성 검증 확인 대상으로 제시한다.
- RESILIENCE-11·13·06: 라이브러리 클래스 이름, Swift 가 아닌 dump(, isCapturedViewUnder( 처럼 이름만 닮은 코드를 세지 않는다.
인증서와 서명 파일은 이 파일이 만든 바이트이고(서명값은 임의 값), 이름·키는 모두 지어낸 값이다.
"""
from __future__ import annotations

import hashlib
import io
import random
import re
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import ITEMS, app, grep_item, j, k
from tests.test_ios_checks import clean_binary, make_clean_app, target_for
from tests.test_unproven_static import APP, PKG, android, is_proven, is_support, item_status, manifest, run, write_tree
from xraygun.checks import source_grep as sg
from xraygun.models import Status, Target


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def params_of(iid: str, name: str = "source.grep") -> dict:
    return next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == name)


def row(tmp_path: Path, iid: str, files: dict[str, str | bytes]):
    """항목의 source.grep 행. 엔진처럼 params 의 support_only 를 결과에 반영한다."""
    result = grep_item(tmp_path, iid, files)
    if params_of(iid).get("support_only"):
        result.data["support_only"] = True
    return result


def lines(result, needle: str) -> list[str]:
    return [e for e in result.evidence if needle in e]


# --- 53·61: 구현 근거는 앱의 호출만 --------------------------------------------

LAYOUT = {"sources/androidx/constraintlayout/core/Graph.java": "package androidx.constraintlayout.core;\nclass Graph {\n  void a(boolean checkRoot) { b(checkRoot); }\n"
          "  int c() { return checkRoot(1); }\n}\n",
          "sources/kotlin/io/PathParts.java": "package kotlin.io;\npublic final class PathParts {\n  public final boolean isRooted() { return true; }\n}\n"}
GUARD = f"""package {PKG};
import com.scottyab.rootbeer.RootBeer;
public final class Guard {{
  void open() {{ if (isRooted()) {{ warn(); }} }}
  public final boolean isRooted() {{
    String[] files = {{"/system/app/Superuser.apk", "/system/xbin/su"}};
    return exists(files);
  }}
  private final boolean isRooted1() throws Exception {{ return Runtime.getRuntime().exec(new String[]{{"su", "id"}}) != null; }}
  boolean lib(android.content.Context c) {{ return new RootBeer(c).isRooted(); }}
}}
"""


def test_53_library_methods_are_not_counted_as_root_detection(tmp_path):
    """53: 레이아웃 계산의 checkRoot, 파일 경로의 isRooted 는 루팅 탐지가 아니다. 앱의 줄만 보이고 라이브러리는 건수로만 적는다."""
    result = row(tmp_path, "RESILIENCE-01", {f"{APP}/Guard.java": GUARD, **LAYOUT})
    assert is_support(result)
    for lineno in (4, 5, 6, 9, 10):                                                 # 호출되지 않는 isRooted1 도 구현 흔적으로는 센다
        assert lines(result, f"Guard.java:{lineno}:"), lineno
    assert not lines(result, "androidx/") and not lines(result, "kotlin/")
    app_hits = len(lines(result, "Guard.java:"))
    assert f"({app_hits}건, 라이브러리 {result.data['library_hits']}건 제외)" in result.summary and result.data["library_hits"] >= 2


def test_53_library_only_names_leave_the_item_open(tmp_path):
    """53: 라이브러리의 이름만 있으면 미구현 가능성이고 그 사실을 요약에 적는다."""
    result = row(tmp_path, "RESILIENCE-01", LAYOUT)
    assert result.status == "review" and "라이브러리 코드에만 존재" in result.summary


def test_53_unknown_owner_and_app_calls_of_a_library_still_count(tmp_path):
    """53: 소유를 알 수 없는 패키지의 탐지 코드와 앱이 부르는 라이브러리 호출은 빠지지 않는다."""
    unknown = row(tmp_path / "a", "RESILIENCE-01", {"sources/kr/vendor/shield/Probe.java": "package kr.vendor.shield;\nclass Probe { boolean isRooted() { return true; } }\n"})
    assert is_support(unknown) and lines(unknown, "Probe.java:2:")
    call = row(tmp_path / "b", "RESILIENCE-01", j("  boolean a(Context c) {\n    return new RootBeer(c).isRooted();\n  }", "import com.scottyab.rootbeer.RootBeer;"))
    assert is_support(call) and lines(call, "Box.java:5:") and not lines(call, "import com.scottyab")


def test_53_exposed_dropdown_menu_is_not_xposed(tmp_path):
    """53: 화면 구성 요소 ExposedDropdownMenu 는 계측 도구 탐지 흔적이 아니다. 대조: Xposed 패키지 이름 검사."""
    xml = '<resources>\n  <style name="ThemeOverlay.Material3.AutoCompleteTextView.ExposedDropdownMenu"/>\n  <item name="exposedDropdownMenuStyle">@null</item>\n</resources>\n'
    menu = row(tmp_path / "a", "RESILIENCE-19", {"resources/res/values/styles.xml": xml, **k("fun a() = ExposedDropdownMenuBox(true)")})
    assert menu.status == "review" and not lines(menu, "xposedDropdown")
    assert is_support(row(tmp_path / "b", "RESILIENCE-19", j('  String[] p = {"de.robv.android.xposed.installer"};')))


META = ('@Metadata(mv = {1, 9, 0}, k = 1, d1 = {"x"}, d2 = {"Lcom/example/fake/Box;", "crc", "Ljava/util/zip/CRC32;", "expected", "", "verify"})\n')


@pytest.mark.parametrize("files", [
    j("  int a = 1;", "import java.security.Signature;\nimport javax.crypto.Mac;"),
    k("class Box(val a: Int)", "import java.security.Signature\nimport javax.crypto.Mac"),
    {f"{APP}/Box.java": f"package {PKG};\n{META}public final class Box {{\n}}\n"},
], ids=["java-import", "kotlin-import", "metadata"])
def test_61_imports_and_metadata_are_not_integrity_checks(tmp_path, files):
    """61: 이름만 적힌 선언은 무결성 검증 구현이 아니며, 제외한 줄은 이유와 함께 증적에 남는다."""
    result = row(tmp_path, "RESILIENCE-09", files)
    assert result.status == "review" and result.data["counts"] == {}
    assert lines(result, "구현 근거에서 제외")


@pytest.mark.parametrize("body", ['  byte[] a(byte[] d) throws Exception { return Mac.getInstance("HmacSHA256").doFinal(d); }',
                                  '  boolean a(byte[] s) throws Exception { return Signature.getInstance("SHA256withRSA").verify(s); }',
                                  '  boolean a(long expected) { CRC32 c = new CRC32(); return expected == c.getValue(); }\n  boolean verify(CRC32 c, long expected) { return c.getValue() == expected; }'],
                         ids=["hmac", "signature", "checksum"])
def test_61_real_calls_still_count(tmp_path, body):
    """61: 같은 파일에 import 와 @Metadata 가 있어도 실제 호출은 그대로 근거가 된다."""
    code = f"package {PKG};\nimport javax.crypto.Mac;\nimport java.security.Signature;\n{META}public final class Box {{\n{body}\n}}\n"
    result = row(tmp_path, "RESILIENCE-09", {f"{APP}/Box.java": code})
    assert is_support(result) and all(not e.split(": ", 1)[1].startswith(("import", "@Metadata")) for e in lines(result, "Box.java:"))


# --- 54: APK 서명자 인증서 --------------------------------------------------------

def der(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    n = len(body)
    size = bytes([n]) if n < 128 else bytes([0x80 | (n.bit_length() + 7) // 8]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + size + body


def seq(*parts: bytes) -> bytes:
    return der(0x30, *parts)


def oid(hexa: str) -> bytes:
    return der(0x06, bytes.fromhex(hexa))


def integer(value: int) -> bytes:
    return der(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


RDN = {"CN": "550403", "O": "55040a", "OU": "55040b", "C": "550406"}
RSA, EC, P256, DATA, SIGNED, SHA256 = "2a864886f70d010101", "2a8648ce3d0201", "2a8648ce3d030107", "2a864886f70d010701", "2a864886f70d010702", "608648016503040201"


def name(*pairs: tuple[str, str], tag: int = 0x0C) -> bytes:
    text = {0x0C: "utf-8", 0x13: "ascii", 0x1E: "utf-16-be"}[tag]
    return seq(*[der(0x31, seq(oid(RDN[key]), der(tag, value.encode(text)))) for key, value in pairs])


DEBUG = name(("CN", "Android Debug"), ("O", "Android"), ("C", "US"))
RELEASE = name(("CN", "Fake Wallet Release"), ("O", "Example Labs"), ("C", "KR"))


def cert(subject: bytes = RELEASE, *, serial: int = 7, bits: int = 2048, ec: bool = False, issuer: bytes | None = None) -> bytes:
    """서명값이 임의 값인 X.509 인증서."""
    if ec:
        key = seq(seq(oid(EC), oid(P256)), der(0x03, b"\0\x04" + bytes(64)))
    else:
        key = seq(seq(oid(RSA), der(0x05)), der(0x03, b"\0", seq(integer((1 << bits - 1) + 12345), integer(65537))))
    validity = seq(der(0x17, b"250101000000Z"), der(0x17, b"550101000000Z"))
    algorithm = seq(oid("2a864886f70d01010b"), der(0x05))
    tbs = seq(der(0xA0, integer(2)), integer(serial), algorithm, issuer or subject, validity, subject, key)
    return seq(tbs, algorithm, der(0x03, b"\0" + bytes(32)))


def pkcs7(*certs: bytes, issuer: bytes = RELEASE, serial: int = 7) -> bytes:
    algorithm = seq(oid(SHA256), der(0x05))
    info = seq(integer(1), seq(issuer, integer(serial)), algorithm, seq(oid(RSA), der(0x05)), der(0x04, bytes(32)))
    return seq(oid(SIGNED), der(0xA0, seq(integer(1), der(0x31, algorithm), seq(oid(DATA)), der(0xA0, *certs), der(0x31, info))))


def lp(*parts: bytes) -> bytes:
    body = b"".join(parts)
    return len(body).to_bytes(4, "little") + body


V2, V3, V31, PADDING = 0x7109871A, 0xF05368C0, 0x1B93AD61, 0x42726577


def signer(certificate: bytes, *more: bytes) -> bytes:
    """v2·v3 서명자 하나: 서명 대상(다이제스트, 인증서, 부가 속성), 서명, 공개 키."""
    return lp(lp(lp(lp(b"\x03\x01\0\0" + lp(bytes(32)))), lp(lp(certificate), *map(lp, more)), lp()), lp(lp(b"\x03\x01\0\0" + lp(bytes(8)))), lp(b"key"))


def block(**schemes: list[bytes]) -> bytes:
    """APK Signing Block. 4 KiB 정렬용 채움 항목을 함께 둔다."""
    ids = {"v2": V2, "v3": V3, "v31": V31}
    pairs = [(PADDING, bytes(40))] + [(ids[s], lp(*signers)) for s, signers in schemes.items()]
    body = b"".join((len(v) + 4).to_bytes(8, "little") + i.to_bytes(4, "little") + v for i, v in pairs)
    size = (len(body) + 24).to_bytes(8, "little")
    return size + body + size + b"APK Sig Block 42"


SF = "Signature-Version: 1.0\r\nCreated-By: 1.0 (Fake)\r\n{}\r\n\r\nName: classes.dex\r\nSHA-256-Digest: AAAA\r\n"
SF_V1, SF_V2 = SF.format("X-Test: 1").encode(), SF.format("X-Android-APK-Signed: 2, 3").encode()


def apk_bytes(files: dict[str, bytes] | None = None, sign: bytes = b"", *, comment: bytes = b"", zip64: bool = False) -> bytes:
    """META-INF 파일과 APK Signing Block 을 넣은 APK."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("classes.dex", b"dex\n035\0" + bytes(200))
        for rel, body in (files or {}).items():
            zf.writestr(f"META-INF/{rel}", body)
        zf.comment = comment
    raw = buf.getvalue()
    end = len(raw) - 22 - len(comment)
    start = int.from_bytes(raw[end + 16:end + 20], "little")
    at = start + len(sign)
    if not zip64:
        return raw[:start] + sign + raw[start:end + 16] + at.to_bytes(4, "little") + raw[end + 20:]
    record = b"PK\x06\x06" + (44).to_bytes(8, "little") + bytes(12) + raw[end + 8:end + 10] + bytes(6) + raw[end + 10:end + 12] + bytes(6) + \
        (end - start).to_bytes(8, "little") + at.to_bytes(8, "little")
    locator = b"PK\x06\x07" + bytes(4) + (end + len(sign)).to_bytes(8, "little") + (1).to_bytes(4, "little")
    return raw[:start] + sign + raw[start:end] + record + locator + raw[end:end + 16] + b"\xff" * 4 + raw[end + 20:]


def signed(tmp_path: Path, raw: bytes | None = None, tree: dict[str, str | bytes] | None = None, *, min_sdk: int | None = 24):
    """apk.signing_cert 를 만든 APK·디컴파일 결과에 실행한다."""
    kw = {}
    if raw is not None:
        kw["apk"] = str(write_tree(tmp_path / "in", {"base.apk": raw}) / "base.apk")
    if min_sdk is not None:
        kw["manifest"] = str(write_tree(tmp_path / "m", {"AndroidManifest.xml": manifest(min_sdk=min_sdk)}) / "AndroidManifest.xml")
    if tree is not None:
        kw["source_dir"] = str(write_tree(tmp_path / "tree", tree))
    return run("apk.signing_cert", Target(platform="android", package=PKG, **kw), item="RESILIENCE-07")


V1_DEBUG = {"CERT.RSA": pkcs7(cert(DEBUG), issuer=DEBUG), "CERT.SF": SF_V1}
V1_RELEASE = {"APP.RSA": pkcs7(cert()), "APP.SF": SF_V2}


@pytest.mark.parametrize("raw", [
    apk_bytes(V1_DEBUG), apk_bytes(sign=block(v2=[signer(cert(DEBUG))])), apk_bytes(sign=block(v3=[signer(cert(DEBUG))])),
    apk_bytes(V1_RELEASE, block(v2=[signer(cert())], v31=[signer(cert(DEBUG))])), apk_bytes({"A.EC": pkcs7(cert(DEBUG, ec=True), issuer=DEBUG), "A.SF": SF_V1}),
    apk_bytes(sign=block(v2=[signer(cert(name(("C", "US"), ("O", "Android"), ("CN", "Android Debug"), tag=0x13)))])),
    apk_bytes(sign=block(v2=[signer(cert(name(("CN", "ANDROID  debug"), tag=0x1E)))])),
    apk_bytes(sign=block(v2=[signer(cert(DEBUG))]), comment=b"PK\x05\x06" + bytes(30_000)), apk_bytes(sign=block(v2=[signer(cert(DEBUG))]), zip64=True),
], ids=["v1", "v2-only", "v3-only", "v3.1-differs", "ec", "reversed-name", "bmp-string", "long-zip-comment", "zip64"])
def test_54_debug_certificate_is_a_finding(tmp_path, raw):
    """54: 서명 체계와 이름 표기에 관계없이 디버그 인증서로 서명한 APK 는 취약이다."""
    result = signed(tmp_path, raw)
    assert result.status == "fail" and "CN=Android Debug" in result.summary
    assert item_status(result) is Status.FAIL and lines(result, "SHA-256 ")


@pytest.mark.parametrize("folder", ["resources/META-INF", "original/META-INF", "META-INF", "jadx_base/resources/META-INF", "apktool_base/original/META-INF"])
def test_54_decompiled_trees_keep_the_v1_certificate(tmp_path, folder):
    """54: APK 없이 jadx·apktool 결과만 지정해도 남은 서명 파일로 디버그 인증서를 찾는다. source_dir 이 sources 폴더인 경우도 같다."""
    tree = {f"{folder}/{rel}": body for rel, body in V1_DEBUG.items()}
    assert signed(tmp_path / "a", tree=tree, min_sdk=None).status == "fail"
    if folder == "resources/META-INF":
        root = write_tree(tmp_path / "b", {**tree, f"{APP}/A.java": "class A {}\n"})
        assert run("apk.signing_cert", android(root / "sources")).status == "fail"


def test_54_other_certificate_is_only_supporting_evidence(tmp_path):
    """54: 디버그가 아닌 인증서는 배포 키라는 증명이 아니다. 주체·지문·서명 체계를 보이는 보조 근거까지만이다."""
    body = cert()
    result = signed(tmp_path, apk_bytes(V1_RELEASE, block(v2=[signer(body)], v3=[signer(body)])), min_sdk=23)
    assert is_support(result) and item_status(result) is Status.REVIEW
    assert "C=KR, O=Example Labs, CN=Fake Wallet Release" in result.summary and "v1, v2, v3" in result.summary
    assert len(lines(result, hashlib.sha256(body).hexdigest())) == 1 and lines(result, "RSA 2048비트")
    assert result.data["schemes"] == ["v1", "v2", "v3"] and [c["sha256"] for c in result.data["certificates"]] == [hashlib.sha256(body).hexdigest()]
    assert lines(result, "minSdk 23")                                                    # Android 6.0 이하 기기는 v1 만 확인한다
    ec = signed(tmp_path / "ec", apk_bytes(sign=block(v2=[signer(cert(ec=True))])))
    assert is_support(ec) and lines(ec, "EC 256비트")


@pytest.mark.parametrize("subject", [name(("CN", "Android Debugger Tools"), ("O", "Android Debug")), name(("CN", "Debug"), ("O", "Android")), name(("O", "Android Debug"))],
                         ids=["longer-name", "debug-only", "organisation"])
def test_54_similar_names_are_not_the_debug_certificate(tmp_path, subject):
    """54: CN 이 디버그 인증서와 같을 때만 취약이다."""
    assert is_support(signed(tmp_path, apk_bytes(sign=block(v2=[signer(cert(subject))]))))


def test_54_signer_is_chosen_from_the_chain(tmp_path):
    """54: 서명 파일에 인증서가 여러 개면 서명자 정보가 가리키는 것이 서명자이다. v2 는 목록의 첫 인증서가 서명자이다."""
    chain = (cert(DEBUG, serial=3), cert(serial=7))
    ours = {"A.RSA": pkcs7(*chain, issuer=RELEASE, serial=7), "A.SF": SF_V2}
    assert is_support(signed(tmp_path / "a", apk_bytes(ours, block(v2=[signer(cert(), cert(DEBUG))]))))
    theirs = {"A.RSA": pkcs7(*chain, issuer=DEBUG, serial=3), "A.SF": SF_V2}
    assert signed(tmp_path / "b", apk_bytes(theirs, block(v2=[signer(cert())])), min_sdk=21).status == "fail"                 # v1 을 검증하는 Android 6.0 이하 지원
    assert signed(tmp_path / "c", apk_bytes(sign=block(v2=[signer(cert()), signer(cert(DEBUG))]))).status == "fail"           # 서명자가 둘인 APK


@pytest.mark.parametrize("min_sdk,janus", [(24, True), (21, True), (None, True), (28, False)])
def test_54_v1_only_is_review(tmp_path, min_sdk, janus):
    """54: v1 서명만 있으면 확인필요. Janus 는 Android 8.0 이하 기기의 취약점이므로 minSdk 가 그보다 높으면 언급하지 않는다."""
    result = signed(tmp_path, apk_bytes({**V1_RELEASE, "APP.SF": SF_V1}), min_sdk=min_sdk)
    assert result.status == "review" and "v1(JAR) 서명만" in result.summary and ("CVE-2017-13156" in result.summary) is janus
    stripped = signed(tmp_path / "s", apk_bytes(V1_RELEASE), min_sdk=min_sdk)                                                  # .SF 는 v2 를 적었으나 블록이 없음
    assert stripped.status == "review" and lines(stripped, "APK Signing Block 없음")


def test_54_tree_without_the_apk_shows_v2_only_through_the_signature_file(tmp_path):
    """54: 디컴파일 결과에는 APK Signing Block 이 남지 않는다. .SF 가 v2 를 적지 않았으면 APK 로 다시 확인할 대상이다."""
    folder = "resources/META-INF"
    assert is_support(signed(tmp_path / "a", tree={f"{folder}/{rel}": body for rel, body in V1_RELEASE.items()}))
    only = signed(tmp_path / "b", tree={f"{folder}/APP.RSA": V1_RELEASE["APP.RSA"], f"{folder}/APP.SF": SF_V1})
    assert only.status == "review" and "target.apk" in only.summary and "CVE" not in only.summary


def test_54_weak_key_is_review(tmp_path):
    """54: 1024비트 RSA 서명 키는 권고 크기에 못 미친다."""
    result = signed(tmp_path, apk_bytes(sign=block(v2=[signer(cert(bits=1024))])))
    assert result.status == "review" and "RSA 1024비트" in result.summary


ONE_SIGNER = block(v2=[signer(cert())])
UNREAD = {
    "unsigned": apk_bytes(), "not-a-zip": b"hello" * 20, "empty": b"", "leftover-certificate": apk_bytes({"CERT.RSA": pkcs7(cert())}),
    "garbage-certificate": apk_bytes({"CERT.RSA": b"\x30\x84\xff\xff\xff\xff" + bytes(50), "CERT.SF": SF_V1}),
    "hollow-certificate": apk_bytes(sign=block(v2=[signer(seq())])), "certificate-without-names": apk_bytes(sign=block(v2=[signer(seq(seq(integer(1)), seq(), der(0x03, b"\0")))])),
    "indefinite-length": apk_bytes({"CERT.RSA": b"\x30\x80" + pkcs7(cert())[4:], "CERT.SF": SF_V1}),
    "no-certificate-inside": apk_bytes({"CERT.RSA": pkcs7(), "CERT.SF": SF_V1}),
    "wrong-block-size": apk_bytes(sign=(9999).to_bytes(8, "little") + ONE_SIGNER[8:]), "empty-signers": apk_bytes(sign=block(v2=[])),
    "huge-pair": apk_bytes(sign=ONE_SIGNER[:8] + b"\xff" * 8 + ONE_SIGNER[16:]),
    "damaged-v2-next-to-v1": apk_bytes(V1_RELEASE, block(v2=[lp(b"\xff\xff\xff\x7f" + bytes(20))])),
    "damaged-v1-next-to-v2": apk_bytes({"APP.RSA": b"\x30\x03\x02\x01", "APP.SF": SF_V2}, ONE_SIGNER),
}


@pytest.mark.parametrize("raw", UNREAD.values(), ids=UNREAD)
def test_54_unread_signatures_are_never_called_clean(tmp_path, raw):
    """54: 읽지 못한 서명이 있으면 디버그 인증서가 아니라고 하지 않는다."""
    result = signed(tmp_path, raw)
    assert result.status == "review" and "미확인" in result.summary and "디버그 인증서 아님" not in result.summary and result.evidence


def test_54_missing_inputs(tmp_path):
    """54: 입력이 없으면 건너뛰고, 지정한 파일이 없거나 APK 와 디컴파일 결과의 서명이 다르면 확인필요이다."""
    assert run("apk.signing_cert", Target(platform="android", package=PKG)).status == "skip"
    assert run("apk.signing_cert", Target(platform="ios", package=PKG, app_dir=str(tmp_path))).status == "skip"
    gone = run("apk.signing_cert", Target(platform="android", package=PKG, apk=str(tmp_path / "none.apk")))
    assert gone.status == "review" and lines(gone, "target.apk 파일 없음")
    assert signed(tmp_path / "a", tree={"sources/a/A.java": "class A {}\n"}).status == "review"
    tree = {f"resources/META-INF/{rel}": body for rel, body in V1_RELEASE.items()}
    other = signed(tmp_path / "b", apk_bytes(), tree)
    assert other.status == "review" and lines(other, "base.apk: 서명자 인증서 없음")


def test_54_hostile_files_do_not_escape_and_never_prove(tmp_path):
    """54: 잘리거나 바이트가 바뀐 APK 에서 예외가 새지 않고, 잘린 파일은 양호의 근거가 되지 않는다."""
    whole = apk_bytes(V1_RELEASE, block(v2=[signer(cert())]))
    rng = random.Random(54)
    began = time.perf_counter()
    for i, cut in enumerate(sorted(rng.sample(range(len(whole)), 60))):
        assert signed(tmp_path / f"c{i}", whole[:cut], min_sdk=None).status == "review", cut
    for i in range(250):
        raw = bytearray(whole)
        for _ in range(rng.choice((1, 3, 8))):
            raw[rng.randrange(len(raw))] = rng.randrange(256)
        result = signed(tmp_path / f"m{i % 5}", bytes(raw), min_sdk=None)
        assert result.status in ("review", "pass", "fail") and not is_proven(result)
    bomb = apk_bytes({"CERT.RSA": bytes(40_000_000), "CERT.SF": SF_V1})
    assert signed(tmp_path / "z", bomb).status == "review"
    nested = der(0x30, *[der(0x30, *[der(0x30)] * 200)] * 200)
    assert signed(tmp_path / "n", apk_bytes({"CERT.RSA": nested, "CERT.SF": SF_V1})).status == "review"
    assert time.perf_counter() - began < 60


def test_54_control_characters_in_a_name_stay_on_one_line(tmp_path):
    """54: 인증서의 이름은 파일을 만든 쪽이 정한다. 줄바꿈이 증적과 요약의 다른 줄로 보이지 않는다."""
    result = signed(tmp_path, apk_bytes(sign=block(v2=[signer(cert(name(("CN", "Fake\n[양호] 위조된 줄\r\0" + "A" * 5000))))])))
    assert is_support(result) and "\n" not in result.summary + "".join(result.evidence) and len(result.summary) < 400


def test_54_checklist_row_and_howto():
    """54: RESILIENCE-07 이 인증서 점검을 실행하고 절차에 자동·수동 구분을 적는다."""
    item = ITEMS["RESILIENCE-07"]
    assert [c["name"] for c in item["checks"]] == ["source.grep", "apk.signing_cert"]
    assert "[자동] apk.signing_cert" in item["howto"] and "apksigner verify" in item["howto"]


# --- 55: 저장값을 읽는 위치 ---------------------------------------------------------

PREFS = "  SharedPreferences p;\n"
STORED = {
    "키 리터럴": j(PREFS + '  int a() { return p.getInt("score", 0); }'),
    "여러 줄에 나뉜 읽기": j('  void a() {\n    SharedPreferences sp = getSharedPreferences("g", 0);\n    int n = sp.getInt("level", 1);\n  }'),
    "상수 키": j(PREFS + "  String a() { return p.getString(StoreKeys.USER_ROLE, null); }"),
    "인자가 다음 줄인 읽기": j(PREFS + '  String a() { return p.getString(\n      "role",\n      null); }'),
    "이어 붙인 키": j(PREFS + '  long a(String id) { return p.getLong("acct_" + id + "_balance", 0L); }'),
    "리소스에 둔 키": j(PREFS + '  String a() { return p.getString(getString(R.string.pref_role), ""); }'),
    "감싼 도우미": j('  boolean a(Context c) { return PrefUtils.getBoolean(c, "is_admin", false); }'),
    "PIN 설정 여부": j(PREFS + '  boolean a() { return p.getBoolean("pinSet", false); }'),
    "서버 주소": j(PREFS + "  String a() { return p.getString(LOGIN_URL_KEY, null); }"),
    "뜻 없는 키, 보안 관련 변수": j(PREFS + '  void a() { boolean isPremium = p.getBoolean("k1", false); }'),
    "뜻 없는 키, 보안 관련 메서드": j(PREFS + '  public final boolean isRooted() {\n    return this.p.getBoolean("k2", false);\n  }'),
    "Kotlin 속성": k('class S(private val prefs: SharedPreferences) {\n  val isPremium: Boolean\n    get() = prefs.getBoolean("p", false)\n}'),
    "Kotlin 식 본문": k('class S(private val prefs: SharedPreferences) {\n  fun isAdmin(): Boolean = prefs.getBoolean("a", false)\n}'),
    "DataStore 키": k('val Context.dataStore by preferencesDataStore("s")\nval PREMIUM = booleanPreferencesKey("is_premium")'),
    "smali": {f"smali/{PKG.replace('.', '/')}/Box.smali": f".class public L{PKG.replace('.', '/')}/Box;\n.super Ljava/lang/Object;\n.method a()I\n    const-string v1, \"score\"\n\n"
              "    const/4 v2, 0x0\n\n    invoke-interface {v0, v1, v2}, Landroid/content/SharedPreferences;->getInt(Ljava/lang/String;I)I\n.end method\n"},
}
ASK = "저장값을 읽는 코드"


@pytest.mark.parametrize("files", STORED.values(), ids=STORED)
def test_55_security_relevant_stored_values_are_shown(tmp_path, files):
    """55: 검증 API 가 없는 앱은 그대로 확인필요이고, 이제 저장값을 읽는 위치가 함께 나온다. 문구는 검증 여부를 단정하지 않는다."""
    result = row(tmp_path, "RESILIENCE-09", files)
    assert result.status == "review" and ASK in result.summary and "검증 없이" not in result.summary
    assert result.summary.endswith("→ 저장값 사용 위치, 무결성 검증 확인") or ".smali:" in result.evidence[0]            # smali 만 있는 앱은 재디컴파일 안내가 이어진다
    assert result.data["review_hits"] == 1 and result.evidence[0].startswith("[저장값 읽기(보안 관련 ")


def test_55_every_read_of_a_game_screen_is_listed(tmp_path):
    """55: 화면을 열 때, 조건에서, 대입에서 읽는 줄이 모두 나온다 (한 줄에 두 번 읽어도 한 줄)."""
    body = ('  void open() { SharedPreferences sp = getSharedPreferences("g", 0);\n    int now = sp.getInt("level", 1); }\n  void load(SharedPreferences sp) {\n'
            '    if (sp.getInt("score", 0) != 0 && sp.getInt("level", 0) != 0) {\n      score = sp.getInt("score", 0);\n      level = sp.getInt("level", 0);\n    }\n  }')
    result = row(tmp_path, "RESILIENCE-09", j(body))
    assert [int(re.search(r"Box\.java:(\d+):", e).group(1)) for e in lines(result, "[저장값")] == [5, 7, 8, 9]


NOT_STORED = {
    "화면·동작 설정": j(PREFS + '  Object a() { return p.getString("theme", "") + p.getInt("volume_level", 1) + p.getInt("log_level", 0) + p.getString("email", null); }'),
    "안내 표시 여부": j(PREFS + '  boolean a() { return p.getBoolean("premium_banner_dismissed", false) || p.getBoolean("biometric_tip_seen", false); }'),
    "이름의 일부": j(PREFS + '  Object a() { return p.getString("mapping", "") + p.getString("shipping", "") + p.getString("profile", "") + p.getString("provider", "") + p.getBoolean("open_source_licenses", false); }'),
    "키를 담은 클래스 이름": j(PREFS + "  String a() { return p.getString(LevelActivity.KEY_TITLE, null); }"),
    "저장": j(PREFS + '  void a() { p.edit().putInt("score", 3).putBoolean("is_admin", false).apply(); }'),
    "번들·인텐트": j(PREFS + '  void a(Bundle bundle) { int level = bundle.getInt("level", 0); String role = getArguments().getString("role", ""); int s = getIntent().getIntExtra("score", 0); }'),
    "커서·문자열 리소스": j(PREFS + '  void a(Cursor c) { String role = c.getString(c.getColumnIndex("role")); String t = getString(R.string.level_label, 3); }'),
    "화면 속성": j(PREFS + "  void a(TypedArray t) { int level = t.getInt(R.styleable.Bar_level, 0); int limit = t.getInt(2, 0); }"),
    "저장소가 없는 파일": j('  void a(Config c) { int score = c.getInt("score", 0); }'),
    "주석": j(PREFS + '  // int a = p.getInt("score", 0);\n  int b;'),
}


@pytest.mark.parametrize("files", NOT_STORED.values(), ids=NOT_STORED)
def test_55_ordinary_reads_are_not_shown(tmp_path, files):
    """55: 화면 설정, 번들·커서·리소스 읽기, 이름이 우연히 겹친 키는 제시하지 않는다."""
    result = row(tmp_path, "RESILIENCE-09", files)
    assert result.status == "review" and ASK not in result.summary and "review_hits" not in result.data


@pytest.mark.parametrize("body", [
    '  String a() throws Exception { String v = p.getString("role", ""); Mac m = Mac.getInstance("HmacSHA256"); return eq(m.doFinal(v.getBytes()), p.getString("role_mac", "")) ? v : null; }',
    '  String a() throws Exception { Signature s = Signature.getInstance("SHA256withECDSA"); return p.getString("role", ""); }',
    '  String a() { String v = p.getString("role", ""); return verifyChecksum(v) ? v : null; }',
    '  void b(Context c) { p = EncryptedSharedPreferences.create("s", k, c, x, y); }\n  String a() { return p.getString("role", ""); }',
], ids=["hmac", "signature", "own-check", "encrypted"])
def test_55_files_that_verify_are_not_shown(tmp_path, body):
    """55: 같은 파일에서 HMAC·서명을 검증하면 저장값 읽기를 확인 대상으로 들지 않는다."""
    assert ASK not in row(tmp_path, "RESILIENCE-09", j(PREFS + body)).summary


def test_55_one_verified_file_does_not_hide_another(tmp_path):
    """55: 다른 파일의 HMAC 은 이 저장값의 검증이 아니다. 구현 흔적이 있어도 확인할 위치가 남으면 확인필요이다."""
    files = {**j('  byte[] a(byte[] d) throws Exception { return Mac.getInstance("HmacSHA256").doFinal(d); }', cls="Sealer"), **j(PREFS + '  int a() { return p.getInt("score", 0); }')}
    result = row(tmp_path, "RESILIENCE-09", files)
    assert result.status == "review" and "사용 흔적 발견" in result.summary and ASK in result.summary


def test_55_password_view_check_is_not_an_integrity_check(tmp_path):
    """55: 입력값을 확인하는 화면 메서드 이름(verifyPINView 등)은 무결성 검증이 아니다."""
    body = PREFS + '  void verifyPINView() { }\n  boolean a() { return p.getBoolean("pinSet", false); }\n  String b() { return p.getString(Provider.PIN, null); }'
    assert row(tmp_path, "RESILIENCE-09", j(body)).data["review_hits"] == 2


def test_55_library_reads_are_not_shown(tmp_path):
    """55: 라이브러리가 자기 저장값을 읽는 코드는 앱의 확인 대상이 아니다."""
    lib = {"sources/androidx/core/Store.java": 'package androidx.core;\nclass Store { SharedPreferences p; int a() { return p.getInt("level", 0); } }\n'}
    assert ASK not in row(tmp_path, "RESILIENCE-09", lib).summary


@pytest.mark.parametrize("rel,code,shown", [
    ("App/Store.swift", 'import Foundation\nstruct Store {\n  var pro: Bool { UserDefaults.standard.bool(forKey: "isPremium") }\n}\n', True),
    ("App/Store.swift", "import Foundation\nfunc a() {\n  let n = UserDefaults.standard.integer(forKey: Keys.balance.rawValue)\n}\n", True),
    ("App/Store.m", '#import "Store.h"\n@implementation Store\n- (BOOL)a { return [[NSUserDefaults standardUserDefaults] boolForKey:@"isAdmin"]; }\n@end\n', True),
    ("App/Store.swift", 'import Foundation\nlet t = UserDefaults.standard.string(forKey: "theme")\n', False),
    ("App/Store.swift", 'import CryptoKit\nlet r = UserDefaults.standard.string(forKey: "role")\nlet ok = HMAC<SHA256>.isValidAuthenticationCode(m, authenticating: d, using: k)\n', False),
], ids=["swift-literal", "swift-constant", "objc", "theme", "verified"])
def test_55_user_defaults(tmp_path, rel, code, shown):
    """55: iOS 소스의 UserDefaults 읽기도 같은 기준이다."""
    root = write_tree(tmp_path / "src", {rel: code, "App/View.swift": "import UIKit\nclass V: UIView {}\n"})
    result = run("source.grep", Target(platform="ios", package=PKG, source_dir=str(root)), params_of("RESILIENCE-09"), item="RESILIENCE-09")
    assert (ASK in result.summary) is shown


# --- 56: 라이브러리 클래스 이름은 앱의 보안 로직이 아니다 -----------------------------------

LIB_NAMES = {"sources/okhttp3/CipherSuite.java": "package okhttp3;\npublic final class CipherSuite {}\n",
             "sources/androidx/appcompat/widget/Res.java": "package androidx.appcompat.widget;\npublic interface ResourceManagerHooks {}\n",
             "sources/kotlin/io/PathParts.java": LAYOUT["sources/kotlin/io/PathParts.java"]}


def test_56_only_app_names_are_listed(tmp_path):
    """56: 앱과 소유 미상 클래스의 이름만 세고 라이브러리는 건수 한 줄로 남긴다."""
    own = {f"{APP}/RootDetectionActivity.java": f"package {PKG};\npublic final class RootDetectionActivity {{\n  void a() {{ if (isRooted()) b(); }}\n  boolean isRooted() {{ return true; }}\n}}\n",
           f"{APP}/Probe.java": f"package {PKG};\nclass Probe {{\n  private final boolean isEmulator() {{ return true; }}\n}}\n",
           "sources/kr/vendor/sec/TokenCipher.java": "package kr.vendor.sec;\npublic class TokenCipher {}\n"}
    result = row(tmp_path, "RESILIENCE-11", {**own, **LIB_NAMES})
    assert result.status == "review" and "라이브러리 코드 3건 제외" in result.summary
    for where in ("RootDetectionActivity.java:2:", "RootDetectionActivity.java:3:", "RootDetectionActivity.java:4:", "Probe.java:3:", "TokenCipher.java:2:"):
        assert lines(result, where), where
    assert len(lines(result, "알려진 라이브러리 코드의 일치 3건")) == 1
    assert not [e for e in result.evidence if e.startswith("[") and ("okhttp3" in e or "androidx" in e or "kotlin/" in e)]


@pytest.mark.parametrize("rel,text", [("proguard-rules.pro", "-dontobfuscate\n"), ("app/build.gradle", "android { buildTypes { release {\n  minifyEnabled false\n} } }\n"),
                                      ("app/build.gradle.kts", "android { buildTypes { release {\n  isMinifyEnabled = false\n} } }\n")], ids=["pro", "gradle", "kts"])
def test_56_build_settings_are_still_reported(tmp_path, rel, text):
    """56: 라이브러리 이름을 빼도 난독화를 끈 빌드 설정은 그대로 보고한다."""
    result = row(tmp_path, "RESILIENCE-11", {rel: text, **LIB_NAMES})
    assert result.status == "review" and lines(result, "R8/ProGuard 비활성화") and rel in result.evidence[0]


def test_56_library_only_names_do_not_prove_obfuscation(tmp_path):
    """56: 라이브러리 이름만 남은 앱의 미발견은 보조 근거이며 항목은 양호가 되지 않는다."""
    result = row(tmp_path, "RESILIENCE-11", LIB_NAMES)
    assert is_support(result) and item_status(result) is Status.REVIEW


# --- 57: dump( 는 Swift 의 함수 ----------------------------------------------------

SWIFT_DUMP = "Swift dump 객체 내용 출력"


@pytest.mark.parametrize("code", ["dump(self.user)", 'dump(user, name: "x")', "Swift.dump(user)", "let s = String(); dump(s); // 확인"])
def test_57_swift_dump_is_reported(tmp_path, code):
    """57: Swift 소스의 dump 호출은 객체의 모든 필드를 출력한다."""
    root = write_tree(tmp_path / "src", {"App/View.swift": f"import UIKit\nclass V {{\n  func a() {{\n    {code}\n  }}\n}}\n"})
    result = run("source.grep", Target(platform="ios", package=PKG, source_dir=str(root)), params_of("RESILIENCE-13"), item="RESILIENCE-13")
    assert result.status == "review" and SWIFT_DUMP in result.summary and lines(result, "View.swift:4:")


@pytest.mark.parametrize("files", [
    j("  public void dump(String prefix, FileDescriptor fd, PrintWriter w, String[] a) { this.view.dump(prefix, fd, w, a); dump(prefix); }"),
    k("fun dump(w: PrintWriter) { inner.dump(w) }"),
    {"App/Heap.swift": "class Heap { func dump(to p: String) {}\n  func b() { heap.dump(to: p); memdump(p); _dump(p) }\n}\n"},
    {"sources/androidx/fragment/app/Manager.java": "package androidx.fragment.app;\nclass Manager { void a() { host.dump(p, fd, w, args); dump(x); } }\n"},
], ids=["java", "kotlin", "swift-method", "library"])
def test_57_other_dump_methods_are_not_ios_logging(tmp_path, files):
    """57: Android 의 dump(…) 재정의, 라이브러리의 dump, Swift 의 같은 이름 메서드는 디버그 출력이 아니다."""
    result = row(tmp_path, "RESILIENCE-13", files)
    assert "dump" not in result.summary and not lines(result, "[iOS 로깅") and not lines(result, SWIFT_DUMP)


def test_57_quieter_row_does_not_become_a_proven_pass(tmp_path):
    """57: dump( 만 있던 앱에서 일치가 사라져도 네이티브 심볼과 런타임 로그는 확인되지 않았다. 미발견은 보조 근거이다."""
    result = row(tmp_path, "RESILIENCE-13", {"sources/androidx/core/View.java": "package androidx.core;\nclass View { void a() { dump(b); } }\n"})
    assert not is_proven(result) and item_status(result) is not Status.PASS


@pytest.mark.parametrize("rel,code,desc", [("App/A.m", '  NSLog(@"token %@", t);', "iOS 로깅"), ("App/A.swift", "  debugPrint(user)", "iOS 로깅"), ("App/A.swift", '  os_log("x", log: l, type: .debug)', "iOS 로깅")],
                         ids=["nslog", "debugprint", "os-log"])
def test_57_other_ios_logging_still_matches(tmp_path, rel, code, desc):
    """57: 나누어 둔 뒤에도 나머지 iOS 로깅 호출은 그대로 잡힌다."""
    root = write_tree(tmp_path / "src", {rel: f"// a\n{code}\n", "App/View.swift": "import UIKit\nclass V: UIView {}\n"})
    result = run("source.grep", Target(platform="ios", package=PKG, source_dir=str(root)), params_of("RESILIENCE-13"), item="RESILIENCE-13")
    assert result.status == "review" and lines(result, f"[{desc}")


# --- 60: isCaptured --------------------------------------------------------------

def ios_screen(tmp_path: Path, rel: str, code: str):
    root = write_tree(tmp_path / "src", {rel: code, "App/View.swift": "import UIKit\nclass V: UIView {}\n"})
    return run("source.grep", Target(platform="ios", package=PKG, source_dir=str(root)), params_of("RESILIENCE-06"), item="RESILIENCE-06")


@pytest.mark.parametrize("rel,code", [
    ("App/A.swift", "if UIScreen.main.isCaptured { hide() }"), ("App/A.swift", "let on = view.window?.screen.isCaptured ?? false"), ("App/A.swift", "guard screen.isCaptured == false else { return }"),
    ("App/A.m", "if ([UIScreen mainScreen].isCaptured) { [self hide]; }"), ("App/A.m", "BOOL on = [[UIScreen mainScreen] isCaptured];"),
    ("App/A.swift", "center.addObserver(forName: UIScreen.capturedDidChangeNotification, object: nil, queue: .main) { _ in }"),
    ("App/A.m", "name:UIScreenCapturedDidChangeNotification"),
])
def test_60_screen_capture_state_is_found(tmp_path, rel, code):
    """60: 화면 녹화 상태를 읽는 Swift·Objective-C 표기."""
    assert ios_screen(tmp_path, rel, f"// a\n{code}\n").status == "pass"


@pytest.mark.parametrize("files", [
    j("  boolean a(int x, int y) { return this.helper.isCapturedViewUnder(x, y) || isCapturedImageValid(x); }"),
    j("  boolean isCaptured;\n  void a() { this.isCaptured = true; }"),
    k("class Shot { var isCaptured = false }"),
], ids=["drag-helper", "java-field", "kotlin-field"])
def test_60_similar_names_are_not_screen_capture_checks(tmp_path, files):
    """60: 드래그 도우미의 isCapturedViewUnder( 나 사진 촬영 여부 필드는 화면 녹화 검사가 아니다."""
    result = row(tmp_path, "RESILIENCE-06", files)
    assert result.status == "review" and not lines(result, "녹화 상태")


def test_60_swift_property_of_the_app_is_not_the_screen_state(tmp_path):
    """60: 앱이 만든 같은 이름의 속성 선언과 대입, 이름이 더 긴 메서드는 화면 상태를 읽지 않는다."""
    code = "class Shot {\n  var isCaptured = false\n  func a() { isCaptured = true; if isCapturedImageValid(img) { b() } }\n}\n"
    assert ios_screen(tmp_path, "App/Shot.swift", code).status == "review"


@pytest.mark.parametrize("strings,found", [(["isCaptured"], True), (["UIScreenCapturedDidChangeNotification"], True), (["isCapturedViewUnder:", "isCapturedImageValid"], False)],
                         ids=["selector", "notification", "longer-selector"])
def test_60_binary_strings(tmp_path, strings, found):
    """60: 실행파일 문자열도 이름 전체가 같을 때만 근거이다."""
    target = target_for(make_clean_app(tmp_path, binary=clean_binary(extra_strings=strings)), tmp_path)
    result = run("ios.binary_strings", target, params_of("RESILIENCE-06", "ios.binary_strings"), item="RESILIENCE-06")
    assert bool(lines(result, "[화면 미러링·녹화 상태 검사]")) is found


# --- 정규식 비용 ------------------------------------------------------------------

UNITS = ["level ", "isLevel=", "getInt(", "x.getInt(aaaa+", 'getString("aa', "getInt(p,", 'const-string v0, "level"\n', 'const-string v0, "level" ', "string(forKey:a", "verifya",
         "aLevelB_ ", "Pref ", "args.get", "level: X get() ", "getString(getString(R.string.a", "isLevel(){ return ", "dump(", "isCaptured ", "a"]


def test_changed_patterns_stay_linear():
    """한 줄로 합쳐진 16 KB 와 200 KB 파일에서 새 정규식의 비용이 길이에 비례한다 (부하가 있는 기기를 고려해 세 번 중 가장 빠른 값)."""
    usage = params_of("RESILIENCE-09")["review_patterns"]
    rxs = [u[key] for u in usage for key in ("regex", "requires", "safe") if key in u] + [p["regex"] for iid in ("RESILIENCE-06", "RESILIENCE-13") for p in params_of(iid)["patterns"]]

    def cost(rx: re.Pattern, text: str) -> float:
        spent = []
        for _ in range(3):
            began = time.perf_counter()
            sum(1 for _ in rx.finditer(text))
            spent.append(time.perf_counter() - began)
        return min(spent)

    java = '    if (prefs.getInt("scre", 0) != 0) { int leve = 3; String abc = foo(bar); }\n'
    for source in dict.fromkeys(rxs):
        rx = re.compile(source, re.MULTILINE)
        slow = {u: round(cost(rx, (u * (16_384 // len(u) + 1))[:16_384]) * 1000) for u in UNITS}
        assert max(slow.values()) < 60, (source[:60], slow)
        assert cost(rx, java * (200_000 // len(java))) < 0.5, source[:60]
