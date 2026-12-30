"""실제 앱 점검에서 확인한 CODE 항목·SDK 인벤토리의 누락과 잘못된 표시 회귀.

번호는 점검 결과 대조표의 문제 번호이다. 40: Kotlin 표준 함수로 만든 OTP, 41: 좌표가 없는 라이브러리, 43: 네이티브 라이브러리 유무, 44: 루팅 탐지
경로 목록, 45: 변수로 구성한 명령, 46: 상수로 만든 Uri, 47: file URL 접근 설정, 48: minSdkVersion, 49·73: SDK 이름과 주석 전용 패키지.
각 번호는 놓친 형태(자바·코틀린 소스와 디컴파일 결과의 표기)와 비슷하지만 해당하지 않는 형태를 함께 시험한다. 코드와 값은 모두 지어낸 것이다.
"""
from __future__ import annotations

import re
import struct
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import ITEMS, app, grep_item, j, k
from tests.test_secrets_sca import install_fake_post
from tests.test_unproven_static import APP, PKG, android, is_proven, is_support, item_status, manifest, run, write_tree
from xraygun.checks import code_scope, sca
from xraygun.checks import source_grep as sg
from xraygun.models import Status, Target


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def row_params(iid: str, name: str) -> dict:
    return next(dict(c.get("params") or {}) for c in ITEMS[iid]["checks"] if c["name"] == name)


def java_line(statement: str) -> dict[str, str]:
    return j("  void a(Context c, String host, Uri uri) throws Exception {\n    " + statement + "\n  }")


# --- 40: 보안 값에 쓴 비암호학적 난수 (CODE-08) ---------------------------------------------------------

RANDOM_SECRETS = [
    ("디컴파일된 shuffled", java_line("int otp = ((Number) CollectionsKt.first(CollectionsKt.shuffled(new IntRange(100000, 999999)))).intValue();")),
    ("디컴파일된 random", java_line("String token = String.valueOf(RangesKt.random(new IntRange(1, 9), Random.INSTANCE));")),
    ("디컴파일된 Random.INSTANCE", java_line("this.sessionKey = Random.INSTANCE.nextBytes(16);")),
    ("디컴파일된 Random.Default", java_line("byte[] ivBytes = Random.Default.nextBytes(12);")),
    ("ThreadLocalRandom", java_line("long nonce = ThreadLocalRandom.current().nextLong();")),
    ("RandomStringUtils", java_line("String tempPassword = RandomStringUtils.randomAlphanumeric(12);")),
    ("상수형 이름", java_line("USER_PIN = RandomStringUtils.randomNumeric(4);")),
    ("인증번호", java_line("String smsVerificationCode = CollectionsKt.joinToString$default(CollectionsKt.shuffled(digits), \"\", null, null, 0, null, null, 62, null);")),
    ("변수를 거친 대입", java_line("List shuffled = CollectionsKt.shuffled(new IntRange(1000, 9999));\n    Object first = CollectionsKt.first(shuffled);\n    int otpCode = ((Number) shuffled.get(0)).intValue();")),
    ("java.util.Random 변수", java_line("Random random = new Random();\n    int pin = random.nextInt(9000) + 1000;")),
    ("Kotlin 소스 shuffled", k("fun a() {\n  val otp = (100000..999999).shuffled().first()\n}")),
    ("Kotlin 소스 Random", k("fun a() {\n  val authCode: String = List(6) { Random.nextInt(0, 10) }.joinToString(\"\")\n}")),
    ("Kotlin 여러 줄 체인", k("fun a(chars: List<Char>) {\n  val accessToken = (1..32)\n    .map { chars[Random.nextInt(chars.size)] }\n    .joinToString(\"\")\n}")),
    ("Kotlin 시드 생성자", k("fun a() {\n  val salt = Random(System.nanoTime()).nextBytes(8)\n}")),
    ("전체 이름", k("fun a() {\n  val secret = kotlin.random.Random.nextLong()\n}")),
]


@pytest.mark.parametrize("name, files", RANDOM_SECRETS, ids=[n for n, _ in RANDOM_SECRETS])
def test_40_non_cryptographic_random_of_a_security_value_is_review(tmp_path, name, files):
    """40: OTP·토큰·키 이름의 변수에 Kotlin 표준 라이브러리·유틸리티의 난수를 대입하면 확인필요이고 그 줄을 증적으로 남긴다."""
    r = grep_item(tmp_path, "CODE-08", files)
    assert r.status == "review" and "비암호학적 난수" in r.summary, (name, r.summary)
    assert any("비암호학적 난수" in e and "Box." in e for e in r.evidence), r.evidence


ORDINARY_RANDOM = [
    ("SecureRandom 인자", java_line("List keyBytes = CollectionsKt.shuffled(alphabet, new SecureRandom());")),
    ("SecureRandom 변수 인자", java_line("int otp = RangesKt.random(new IntRange(0, 9), RandomKt.asKotlinRandom(secureRandom));")),
    ("SecureRandom 여러 줄", k("fun a(chars: List<Char>) {\n  val token = chars\n    .shuffled(SecureRandom())\n    .joinToString(\"\")\n}")),
    ("SecureRandom 사용", java_line("byte[] salt = new byte[16];\n    new SecureRandom().nextBytes(salt);")),
    ("commons-lang 보안 난수", java_line("String token = RandomStringUtils.secure().nextAlphanumeric(32);")),
    ("목록 섞기", java_line("List keys = CollectionsKt.shuffled(list);")),
    ("목록 섞기 단수", java_line("List keyList = CollectionsKt.shuffled(list);")),
    ("화면 색상", java_line("int color = Random.INSTANCE.nextInt(255);")),
    ("이름 일부만 같은 변수", java_line("Object monkey = CollectionsKt.random(animals, Random.INSTANCE);\n    int pinned = Random.INSTANCE.nextInt(3);")),
    ("앞 문장의 난수", java_line("int n = Random.INSTANCE.nextInt(5); String token = prefs.load();")),
]


@pytest.mark.parametrize("name, files", ORDINARY_RANDOM, ids=[n for n, _ in ORDINARY_RANDOM])
def test_40_secure_random_and_ordinary_names_are_not_reported(tmp_path, name, files):
    """40: SecureRandom 을 넘긴 호출, 목록 섞기, 보안 값이 아닌 이름은 비암호학적 난수의 보안 용도가 아니다. 행은 보조 근거로만 남는다."""
    r = grep_item(tmp_path, "CODE-08", files)
    assert r.status == "pass", (name, r.summary, r.evidence)


# --- 41: 좌표가 없는 라이브러리 (sca.osv) --------------------------------------------------------------

OKHTTP_UTIL = "package okhttp3.internal;\npublic final class Util {\n    public static final String userAgent = \"okhttp/%s\";\n}\n"
BUNDLED = {
    "sources/okhttp3/OkHttpClient.java": "package okhttp3; class OkHttpClient {}\n",
    "sources/okio/Buffer.java": "package okio; class Buffer {}\n", "sources/okio/internal/Zip.java": "package okio.internal; class Zip {}\n",
    "sources/com/google/zxing/Reader.java": "package com.google.zxing; class Reader {}\n",
    "sources/com/budiyev/android/codescanner/CodeScanner.java": "package com.budiyev.android.codescanner; class CodeScanner {}\n",
    "sources/com/google/android/material/Sheet.java": "package com.google.android.material; class Sheet {}\n",
    "resources/META-INF/com.google.android.material_material.version": "1.9.0\n",
    "sources/com/vendorx/pay/Pay.java": "package com.vendorx.pay; class Pay {}\n",
    f"{APP}/Main.java": f"package {PKG}; class Main {{ String ua = \"okhttp/1.2.3\"; }}\n",
    "sources/com/example/core/Core.java": "package com.example.core; class Core {}\n",
    "sources/org/jetbrains/annotations/NotNull.java": "package org.jetbrains.annotations; public @interface NotNull {}\n",
}


def osv(monkeypatch, root: Path, vulns: dict | None = None, **target):
    calls = install_fake_post(monkeypatch, vulns or {})
    r = run("sca.osv", android(root, **target))
    return r, {q["package"]["name"]: q["version"] for c in calls for q in c["json"]["queries"]}


@pytest.mark.parametrize("path, body", [
    ("sources/okhttp3/internal/Util.java", OKHTTP_UTIL % "4.9.3"),
    ("sources/okhttp3/internal/Version.java", 'package okhttp3.internal;\npublic final class Version {\n  public static String userAgent() { return "okhttp/4.9.3"; }\n}\n'),
    ("smali_classes2/okhttp3/internal/Util.smali", '.class public final Lokhttp3/internal/Util;\n.field public static final userAgent:Ljava/lang/String; = "okhttp/4.9.3"\n'),
])
def test_41_okhttp_version_constant_is_looked_up(monkeypatch, tmp_path, path, body):
    """41: META-INF 에 버전 파일이 없는 OkHttp 는 코드의 버전 상수로 조회한다. 앱 클래스가 만든 User-Agent 문자열은 버전으로 쓰지 않는다."""
    root = write_tree(tmp_path / "out", {**BUNDLED, path: body})
    r, asked = osv(monkeypatch, root, {"com.squareup.okhttp3:okhttp": ["CVE-2099-0001"]})
    assert asked["com.squareup.okhttp3:okhttp"] == "4.9.3" and r.status == "fail"
    assert any(c["name"] == "com.squareup.okhttp3:okhttp" and path in c["source"] for c in r.data["inventory"])


def test_41_bundled_sdk_without_a_coordinate_is_named_and_never_counted_as_looked_up(monkeypatch, tmp_path):
    """41: 좌표가 없는 SDK 는 '버전 미상' 으로 이름을 적고 확인필요로 둔다. 앱 자신의 패키지와 주석 전용 패키지는 라이브러리로 적지 않는다."""
    root = write_tree(tmp_path / "out", {**BUNDLED, "sources/okhttp3/internal/Util.java": OKHTTP_UTIL % "4.9.3"})
    r, asked = osv(monkeypatch, root)
    unknown = [e for e in r.evidence if e.startswith("버전 미상(미조회)")]
    assert r.status == "review" and "버전 미상 SDK·패키지 4건" in r.summary and set(asked) == {"com.squareup.okhttp3:okhttp", "com.google.android.material:material"}
    assert [sum(name in e for e in unknown) for name in ("Okio (okio) 클래스 2개", "ZXing", "Code Scanner", "com.vendorx.pay")] == [1, 1, 1, 1], unknown
    joined = "\n".join(unknown)
    assert not any(name in joined for name in ("com.example", "OkHttp", "Material", "annotations")), unknown
    offline = run("sca.osv", android(root), {"offline": True})
    assert offline.status == "review" and "버전 미상 SDK·패키지 4건" in offline.summary


def test_41_vulnerable_result_still_lists_the_unknown_sdks(monkeypatch, tmp_path):
    """41: 취약점이 나온 결과에도 조회하지 못한 SDK 를 함께 적는다."""
    root = write_tree(tmp_path / "out", {**BUNDLED, "sources/okhttp3/internal/Util.java": OKHTTP_UTIL % "4.9.3"})
    r, _ = osv(monkeypatch, root, {"com.squareup.okhttp3:okhttp": ["CVE-2099-0001"]})
    assert r.status == "fail" and any("버전 미상(미조회): Okio" in e for e in r.evidence), r.evidence


def test_41_only_unknown_sdks_is_review_not_skip(monkeypatch, tmp_path):
    """41: 버전을 확인한 컴포넌트가 하나도 없어도 들어 있는 SDK 가 있으면 건너뛰지 않고 이름을 적는다."""
    root = write_tree(tmp_path / "out", {"sources/okio/Buffer.java": BUNDLED["sources/okio/Buffer.java"]})
    r, asked = osv(monkeypatch, root)
    assert r.status == "review" and not asked and any("Okio" in e for e in r.evidence)


def test_41_okhttp5_is_not_queried_under_the_old_coordinate(monkeypatch, tmp_path):
    """41: 5.x 는 배포 좌표가 나뉘었다. 다른 좌표의 빈 응답이 '취약점 없음' 으로 읽히지 않도록 조회하지 않고 버전과 함께 버전 미상에 적는다."""
    root = write_tree(tmp_path / "out", {**BUNDLED, "sources/okhttp3/internal/_UtilJvmKt.java": 'class _UtilJvmKt {\n  public static final String USER_AGENT = "okhttp/5.1.0";\n}\n'})
    r, asked = osv(monkeypatch, root)
    assert r.status == "review" and "com.squareup.okhttp3:okhttp" not in asked
    assert any("OkHttp" in e and "5.1.0" in e and e.startswith("버전 미상(미조회)") for e in r.evidence), r.evidence


def test_41_inventory_without_a_lock_file_is_never_a_proven_pass(monkeypatch, tmp_path):
    """41: 모든 SDK 의 좌표를 알아도 잠금 파일이 없으면 보조 근거이다. 좌표가 이미 있으면 상수로 다시 조회하지 않는다."""
    root = write_tree(tmp_path / "out", {
        "sources/okhttp3/internal/Util.java": OKHTTP_UTIL % "4.9.3", "sources/okio/Buffer.java": BUNDLED["sources/okio/Buffer.java"],
        "resources/META-INF/maven/com.squareup.okhttp3/okhttp/pom.properties": "version=4.9.3\ngroupId=com.squareup.okhttp3\nartifactId=okhttp\n",
        "resources/META-INF/maven/com.squareup.okio/okio-jvm/pom.properties": "version=3.6.0\ngroupId=com.squareup.okio\nartifactId=okio-jvm\n"})
    r, asked = osv(monkeypatch, root)
    assert is_support(r) and asked == {"com.squareup.okhttp3:okhttp": "4.9.3", "com.squareup.okio:okio-jvm": "3.6.0"}, (r.summary, asked)


def test_41_other_module_of_a_source_project_is_not_an_unknown_sdk(monkeypatch, tmp_path):
    """41: 개발 프로젝트의 소스 트리에서는 이름을 모르는 패키지가 앱의 다른 모듈일 수 있어 나열하지 않는다. 소스에 넣은 알려진 SDK 는 나열한다."""
    lock = "com.squareup.okhttp3:okhttp:4.12.0=releaseRuntimeClasspath\nempty=\n"
    files = {"settings.gradle": "include ':app'\n", "app/build.gradle": "dependencies {\n  implementation 'com.squareup.okhttp3:okhttp:4.12.0'\n}\n",
             "app/gradle.lockfile": lock, "app/src/main/java/net/acmecore/Core.java": "package net.acmecore; class Core {}\n"}
    r, _ = osv(monkeypatch, write_tree(tmp_path / "proj", files))
    assert is_proven(r), r.summary
    vendored = {**files, "app/src/main/java/com/google/zxing/Reader.java": "package com.google.zxing; class Reader {}\n"}
    r, _ = osv(monkeypatch, write_tree(tmp_path / "vendored", vendored))
    assert r.status == "review" and any("ZXing" in e for e in r.evidence), r.summary


# --- 49·73: SDK 인벤토리의 이름과 개수 ------------------------------------------------------------------

def test_49_73_inventory_counts_each_sdk_once_with_its_name(tmp_path):
    """49·73: okio 는 한 번만 세고 Material·ZXing·Code Scanner 는 이름으로 적는다. 주석 전용 패키지는 세지 않고, 모르는 패키지는 미분류로 남긴다."""
    root = write_tree(tmp_path / "out", {
        **BUNDLED, "sources/com/google/errorprone/annotations/Immutable.java": "package com.google.errorprone.annotations; public @interface Immutable {}\n",
        "sources/com/google/errorprone/refaster/Refaster.java": "package com.google.errorprone.refaster; class Refaster {}\n",
        "sources/org/intellij/lang/annotations/Language.java": "package org.intellij.lang.annotations; public @interface Language {}\n",
        "sources/com/google/android/gms/common/Api.java": "package com.google.android.gms.common; class Api {}\n"})
    r = run("source.sdk_inventory", android(root))
    names = [e for e in r.evidence if "클래스" in e]
    assert [e for e in names if "okio" in e] == ["Okio (okio) 클래스 2개"]
    assert {"Material Components (com.google.android.material) 클래스 1개", "ZXing (com.google.zxing) 클래스 1개",
            "Code Scanner (com.budiyev.android.codescanner) 클래스 1개", "OkHttp (okhttp3) 클래스 1개",
            "Google Play Services (com.google.android.gms) 클래스 1개", "com.vendorx.pay 클래스 1개 (미분류 패키지)",
            "com.google.errorprone 클래스 1개 (미분류 패키지)"} <= set(names), names
    assert not any("intellij" in e or "jetbrains" in e for e in names) and r.data["count"] == len(names)
    assert "org.jetbrains.annotations" in r.evidence[-1] and "주석 패키지 제외" in r.evidence[-1]


def test_73_display_names_do_not_change_what_counts_as_library_code(tmp_path):
    """73: 표시 이름은 앱·라이브러리 구분에 쓰지 않는다. 표시 이름을 붙인 패키지에서 디컴파일하지 못한 클래스는 계속 한계로 남아 근거가 보조에 그친다."""
    assert not code_scope.is_library_class("com/budiyev/android/codescanner/Decoder.java")
    assert "com.budiyev.android.codescanner" not in sca.KNOWN_SDK_PREFIXES and not set(sca.SDK_DISPLAY_NAMES) & set(sca.KNOWN_SDK_PREFIXES)
    broken = "package com.budiyev.android.codescanner;\nclass Decoder {\n  /* JADX ERROR: Method load error */\n  void run() {\n    throw new UnsupportedOperationException(\"Method not decompiled: Decoder.run():void\");\n  }\n}\n"
    r = grep_item(tmp_path, "CRYPTO-01", {"sources/com/budiyev/android/codescanner/Decoder.java": broken})
    assert not is_proven(r) and any("Decoder.java" in e for e in r.evidence), (r.summary, r.evidence)


# --- 43: 네이티브 라이브러리 (apk.native_libs, CODE-06) --------------------------------------------------

def elf(*, wide: bool = True, dyn: bool = True, relro: bool = True, now: bool = True, canary: bool = True, nx: bool | None = True, textrel: bool = False) -> bytes:
    """프로그램 헤더와 동적 섹션만 있는 최소 ELF."""
    names = b"\0libc.so\0" + (b"__stack_chk_fail\0" if canary else b"memcpy\0")
    ehsize, phsize, entry = (64, 56, "<QQ") if wide else (52, 32, "<II")
    count = 2 + relro + (nx is not None)
    strtab = ehsize + phsize * count
    tags = [(5, 0x1000 + strtab), (10, len(names)), *([(30, 8)] if now else []), *([(22, 0)] if textrel else []), (0, 0)]
    dynamic = b"".join(struct.pack(entry, *t) for t in tags)
    at, size = strtab + len(names), strtab + len(names) + len(dynamic)

    def header(kind: int, offset: int, length: int, flags: int) -> bytes:
        if wide:
            return struct.pack("<IIQQQQQQ", kind, flags, offset, 0x1000 + offset, 0, length, length, 8)
        return struct.pack("<IIIIIIII", kind, offset, 0x1000 + offset, 0, length, length, flags, 4)

    heads = header(1, 0, size, 5) + header(2, at, len(dynamic), 6)
    heads += header(0x6474E552, at, len(dynamic), 4) if relro else b""
    heads += header(0x6474E551, 0, 0, 6 if nx else 7) if nx is not None else b""
    ident = b"\x7fELF" + bytes([2 if wide else 1, 1, 1]) + b"\0" * 9
    body = struct.pack("<HHI" + ("QQQ" if wide else "III") + "IHHHHHH", 3 if dyn else 2, 183, 1, 0, ehsize, 0, 0, ehsize, phsize, count, 0, 0, 0)
    return ident + body + heads + names + dynamic


def apk(path: Path, entries: dict[str, bytes] | None = None) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in {"AndroidManifest.xml": b"\x03\x00", "classes.dex": b"dex\n035\x00", **(entries or {})}.items():
            zf.writestr(name, data)
    return str(path)


def native(tmp_path: Path, entries: dict[str, bytes] | None, *, root_attrs: str = "", body: str = "", splits: dict[str, dict[str, bytes]] | None = None, tree=None):
    root = write_tree(tmp_path / "out", {"resources/AndroidManifest.xml": manifest(root_attrs=root_attrs, body=body), **(tree or {})})
    for name, content in (splits or {}).items():
        apk(tmp_path / "apks" / name, content)
    target = android(root, manifest=str(root / "resources/AndroidManifest.xml"), **({"apk": apk(tmp_path / "apks" / "base.apk", entries)} if entries is not None else {}))
    return run("apk.native_libs", target, row_params("CODE-06", "apk.native_libs"))


def test_43_apk_without_native_code_says_so_and_is_only_supporting_evidence(tmp_path):
    """43: 네이티브 라이브러리가 없는 APK 는 그 사실을 적는다. 실행 중 내려받는 코드는 알 수 없으므로 보조 근거이고 항목은 양호가 되지 않는다."""
    r = native(tmp_path, {})
    assert is_support(r) and "네이티브 라이브러리(.so) 없음" in r.summary
    assert item_status(r) is not Status.PASS


@pytest.mark.parametrize("root_attrs, body", [
    ('android:isSplitRequired="true"', ""), ('android:requiredSplitTypes="base__abi,base__density"', ""),
    ("", '<meta-data android:name="com.android.vending.splits" android:resource="@xml/splits0"/>'),
])
def test_43_missing_abi_split_is_review(tmp_path, root_attrs, body):
    """43: App Bundle 의 base 에는 lib/ 가 없다. ABI split 을 확보하지 못했으면 라이브러리가 없다는 결과를 근거로 쓰지 않는다."""
    r = native(tmp_path, {}, root_attrs=root_attrs, body=body)
    assert r.status == "review" and "split" in r.summary, r.summary


def test_43_splits_next_to_the_base_are_read(tmp_path):
    """43: base.apk 옆에 함께 추출한 split 의 라이브러리를 읽고, 언어·밀도 split 까지 있는데 라이브러리가 없으면 없다고 본다."""
    r = native(tmp_path, {}, root_attrs='android:isSplitRequired="true"', splits={"split_config.arm64_v8a.apk": {"lib/arm64-v8a/libpay.so": elf()}})
    assert r.status == "review" and any("split_config.arm64_v8a.apk!lib/arm64-v8a/libpay.so" in e for e in r.evidence), r.evidence
    r = native(tmp_path / "b", {}, root_attrs='android:isSplitRequired="true"', splits={"split_config.ko.apk": {}, "split_config.xxhdpi.apk": {}})
    assert is_support(r), r.summary


def test_43_libraries_are_named_with_their_elf_protections(tmp_path):
    """43: 라이브러리가 있으면 확인필요이고 이름과 PIC·RELRO·스택 카나리·NX 를 적는다. 미적용 항목이 있는 라이브러리가 앞에 온다."""
    r = native(tmp_path, {"lib/arm64-v8a/libgood.so": elf(), "lib/armeabi-v7a/libgood.so": elf(wide=False),
                          "lib/arm64-v8a/libweak.so": elf(relro=False, canary=False, nx=False), "lib/arm64-v8a/libhalf.so": elf(now=False, textrel=True),
                          "lib/x86/libold.so": elf(wide=False, dyn=False, nx=None), "assets/payload.bin": elf(), "lib/arm64-v8a/libcut.so": b"\x7fELF\x02\x01"})
    line = {name: next(e for e in r.evidence if name in e) for name in ("libgood", "libweak", "libhalf", "libold", "payload.bin", "libcut")}
    assert r.status == "review" and "네이티브 라이브러리 6종" in r.summary
    assert "arm64-v8a,armeabi-v7a" in line["libgood"] and "PIC(ET_DYN), RELRO 전체, 스택 카나리 심볼 있음, NX 스택" in line["libgood"]
    assert "RELRO 없음, 스택 카나리 심볼 없음, 실행 가능 스택" in line["libweak"]
    assert "RELRO 부분" in line["libhalf"] and "텍스트 재배치 있음" in line["libhalf"]
    assert "PIC 미적용" in line["libold"] and "NX 헤더 없음" in line["libold"] and "ELF 해석 실패" in line["libcut"]
    assert r.evidence.index(line["libweak"]) < r.evidence.index(line["libgood"]) and "libweak" in " ".join(r.data["weak"]) and "libgood" not in " ".join(r.data["weak"])


def test_43_protected_libraries_still_need_a_review(tmp_path):
    """43: ELF 보호 기능이 모두 있어도 FORTIFY·CFI 와 정적으로 링크한 코드는 알 수 없으므로 통과시키지 않는다."""
    r = native(tmp_path, {"lib/arm64-v8a/libgood.so": elf()})
    assert r.status == "review" and "ELF 보호 기능 적용" in r.summary


@pytest.mark.parametrize("data", [b"", b"\x7fELF", b"\x7fELF\x02\x01" + b"\xff" * 58, b"\x7fELF\x01\x02" + b"\xff" * 200, elf()[:80], b"MZ" + b"\0" * 100])
def test_43_malformed_elf_is_reported_not_raised(tmp_path, data):
    """43: 잘린 파일과 조작된 헤더는 오류가 아니라 해석 실패로 적고 확인필요로 둔다."""
    r = native(tmp_path, {"lib/arm64-v8a/libx.so": data})
    assert r.status == "review" and "libx.so" in " ".join(r.evidence) and "미확인" in r.summary


def test_43_tree_without_an_apk_is_review(tmp_path):
    """43: APK 없이 소스 트리만 있으면 라이브러리가 없어도 확인필요이고, 트리의 .so 는 이름을 적는다. 입력이 없으면 건너뛴다."""
    assert native(tmp_path, None).status == "review"
    r = native(tmp_path / "b", None, tree={"app/src/main/jniLibs/arm64-v8a/libpay.so": elf()})
    assert r.status == "review" and any("jniLibs/arm64-v8a/libpay.so" in e for e in r.evidence)
    assert run("apk.native_libs", Target(platform="android")).status == "skip"
    broken = tmp_path / "broken.apk"
    broken.write_bytes(b"not a zip")
    assert run("apk.native_libs", Target(platform="android", apk=str(broken))).status == "review"


@pytest.mark.parametrize("path, body", [
    ("app/src/main/cpp/CMakeLists.txt", "set(CMAKE_C_FLAGS \"-fno-stack-protector\")\n"), ("app/src/main/jni/Android.mk", "LOCAL_CFLAGS := -fno-stack-protector\n"),
    ("cmake/flags.cmake", "add_compile_options(-fno-stack-protector)\n"), ("app/build.gradle", "android { defaultConfig { externalNativeBuild { cmake { cppFlags '-fno-stack-protector' } } } }\n"),
])
def test_43_disabled_protection_flags_in_build_files_are_still_found(tmp_path, path, body):
    """43: 확장자 목록을 좁혀도 빌드 파일의 보호 기능 비활성화 플래그는 계속 찾는다."""
    r = grep_item(tmp_path, "CODE-06", {path: body})
    assert r.status == "review" and any("-fno-stack-protector" in e for e in r.evidence), r.summary


def test_43_plain_text_resources_are_not_build_files(tmp_path):
    """43: multidex 의 버전 텍스트는 빌드 파일로 세지 않는다. 점검한 파일이 없으므로 행은 확인필요로 남는다."""
    r = grep_item(tmp_path, "CODE-06", {"resources/androidsupportmultidexversion.txt": "git.version=deadbeef\n"})
    assert r.status == "review" and "점검 파일 0개" in " ".join(r.evidence), (r.summary, r.evidence)


# --- 44: 루팅 탐지 경로 목록 (CODE-10) ------------------------------------------------------------------

ROOT_LIST = '    String[] files = {"/system/app/Superuser/Superuser.apk", "/system/app/SuperSU.apk", "re.robv.android.xposed.installer-1.apk", "/data/app/eu.chainfire.supersu-1/base.apk"};\n' \
            "    for (String f : files) { if (new File(f).exists()) { found = true; } }"


def test_44_root_detection_paths_are_not_dynamic_code_loading(tmp_path):
    """44: 루팅·후킹 도구의 파일 존재 확인은 동적 코드 로딩 흔적이 아니다. 로더 API 계열은 usage_patterns 로도 찾으므로 없다는 결과를 근거로 쓸 수 있다."""
    r = grep_item(tmp_path, "CODE-10", j("  void a() {\n" + ROOT_LIST + "\n  }"))
    assert is_proven(r), (r.summary, r.evidence)


LOADERS = [
    ("DexClassLoader", 'Object o = new DexClassLoader("/data/app/eu.chainfire.supersu-1/base.apk", dir, null, loader);'),
    ("PathClassLoader", 'Object o = new PathClassLoader("/system/app/Superuser/Superuser.apk", loader);'),
    ("DexFile", 'Object o = new DexFile("/data/app/com.topjohnwu.magisk-1/base.apk");'),
    ("System.load", 'System.load("/system/lib64/libxposed_art.so");'),
    ("리플렉션", 'Object o = Class.forName("dalvik.system.PathClassLoader").getConstructor(String.class, ClassLoader.class).newInstance("/data/app/eu.chainfire.supersu-1/base.apk", null);'),
]


@pytest.mark.parametrize("name, statement", LOADERS, ids=[n for n, _ in LOADERS])
def test_44_loading_from_the_same_paths_is_still_review(tmp_path, name, statement):
    """44: 같은 경로라도 클래스 로더·DexFile·System.load·리플렉션으로 읽으면 확인필요."""
    r = grep_item(tmp_path, "CODE-10", java_line(statement))
    assert r.status == "review" and any("Box.java" in e for e in r.evidence), (name, r.summary)


@pytest.mark.parametrize("literal", ["payload.dex", "/data/data/x/libfoo.so", "/sdcard/Download/update.apk", "/plugin.apk", "/sdcard/xposed_plugin.apk",
                                     "/data/local/tmp/magisk/patch.jar", "/data/user/0/x/files/hot.odex"])
def test_44_other_code_files_still_match(tmp_path, literal):
    """44: 앱이 쓸 수 있는 위치와 이름만 있는 코드 파일은 도구 이름이 들어 있어도 로딩 대상 후보로 남는다."""
    r = grep_item(tmp_path, "CODE-10", java_line(f'wrapper.start("{literal}");'))
    assert r.status == "review" and "동적 코드 로딩" in r.summary and any("코드 파일 경로 문자열" in e for e in r.evidence), r.summary


def test_44_system_path_without_a_tool_name_is_not_called_loading_but_not_proven_either(tmp_path):
    """44: 도구 이름이 없는 시스템·설치된 앱 경로는 로딩 흔적으로 단정하지 않으며, 다른 흔적이 없어도 양호의 근거로 쓰지 않는다."""
    r = grep_item(tmp_path, "CODE-10", java_line('wrapper.start("/data/app/com.vendorx.addon-1/base.apk");'))
    assert r.status == "review" and "동적 코드 로딩 API 또는" not in r.summary, r.summary
    assert any("시스템·설치된 앱 경로" in e for e in r.evidence), r.evidence


# --- 45: 변수로 구성한 운영체제 명령 (CODE-12) -----------------------------------------------------------

COMMANDS = [
    ("이어 붙인 변수", java_line('String cmd = "ping " + ((Object) this.view.getText());\n    Process p = Runtime.getRuntime().exec(cmd);')),
    ("인자에서 이어 붙임", java_line('Runtime.getRuntime().exec("ping -c 1 " + host);')),
    ("셸 배열", java_line('Runtime.getRuntime().exec(new String[]{"sh", "-c", host});')),
    ("셸 배열 안에서 이어 붙임", java_line('Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c", "echo " + host});')),
    ("여러 줄 배열", java_line('Runtime.getRuntime().exec(new String[]{\n        "sh",\n        "-c",\n        host\n    }, null, dir);')),
    ("StringBuilder", java_line('Runtime.getRuntime().exec(new StringBuilder("ping ").append(host).toString());')),
    ("format", java_line('Runtime.getRuntime().exec(String.format("ping %s", host));')),
    ("Runtime 지역 변수", java_line("Runtime rt = Runtime.getRuntime();\n    Process p = rt.exec(host);")),
    ("Runtime 필드", j("  private final Runtime runtime = Runtime.getRuntime();\n  void a(String cmd) throws Exception { this.runtime.exec(cmd); }")),
    ("ProcessBuilder", java_line('new ProcessBuilder("sh", "-c", host).start();')),
    ("ProcessBuilder 배열", java_line('new ProcessBuilder(new String[]{"ping", host}).start();')),
    ("ProcessBuilder 목록", java_line('new ProcessBuilder(Arrays.asList("ping", "-c", "1", host)).start();')),
    ("ProcessBuilder.command", java_line('new ProcessBuilder(new String[0]).command("sh", "-c", host).redirectErrorStream(true).start();')),
    ("ProcessBuilder 변수의 command", java_line("ProcessBuilder pb = new ProcessBuilder(new String[0]);\n    pb.command(host);")),
    ("Kotlin 템플릿", k('fun a(host: String) { Runtime.getRuntime().exec("ping -c 1 $host") }')),
    ("Kotlin arrayOf", k('fun a(cmd: String) { Runtime.getRuntime().exec(arrayOf("sh", "-c", cmd)) }')),
    ("Kotlin arrayOf 템플릿", k('fun a(x: Req) { Runtime.getRuntime().exec(arrayOf("sh", "-c", "ls ${x.dir}")) }')),
    ("Kotlin ProcessBuilder", k('fun a(cmd: String) = ProcessBuilder("sh", "-c", cmd).start()')),
    ("Kotlin listOf", k('fun a(cmd: String) = ProcessBuilder(listOf("sh", "-c", cmd)).start()')),
    ("Kotlin Runtime 변수", k("fun a(cmd: String) {\n  val rt = Runtime.getRuntime()\n  rt.exec(cmd)\n}")),
]


@pytest.mark.parametrize("name, files", COMMANDS, ids=[n for n, _ in COMMANDS])
def test_45_command_built_from_a_variable_is_a_code12_review(tmp_path, name, files):
    """45: 변수가 들어간 명령 실행은 입력 검증 항목(CODE-12)의 확인필요이며 외부 입력에서 오는지 확인을 안내한다."""
    r = grep_item(tmp_path, "CODE-12", files)
    assert r.status == "review" and "운영체제 명령 실행" in r.summary, (name, r.summary)
    assert any("운영체제 명령 실행" in e and "Box." in e for e in r.evidence), r.evidence


ORDINARY_EXEC = [
    ("상수 su", java_line('Runtime.getRuntime().exec(new String[]{"su", "-c", "id"});')),
    ("상수 명령", java_line('Runtime.getRuntime().exec("getprop ro.debuggable");')),
    ("상수 이어 붙임", java_line('Runtime.getRuntime().exec("logcat " + "-d");')),
    ("상수 명령과 작업 디렉터리", java_line('Runtime.getRuntime().exec("ls", null, dir);')),
    ("대문자 상수", java_line("Runtime.getRuntime().exec(Commands.LIST_PROPS);\n    Runtime.getRuntime().exec(new String[]{SU_BINARY, \"-v\"});")),
    ("상수 ProcessBuilder", java_line('new ProcessBuilder("logcat", "-d").start();\n    new ProcessBuilder(new String[0]);')),
    ("Kotlin 상수", k('fun a() { Runtime.getRuntime().exec(arrayOf("su", "-v"))\n  ProcessBuilder(listOf("id")).start() }')),
    ("정규식", java_line("Object m = regexp.exec(host);")),
    ("실행기", java_line("this.executor.exec(task);\n    session.exec(host);")),
    ("선언", j("  void exec(Runnable r) { r.run(); }\n  interface Shell { int exec(String command); }")),
    ("Runtime 의 다른 호출", java_line("Runtime rt = Runtime.getRuntime();\n    long free = rt.freeMemory();\n    executor.exec(host);")),
    ("Java 문자열의 달러", java_line('Runtime.getRuntime().exec("echo $PATH");')),
    ("주석의 상수 명령", java_line("// Runtime.getRuntime().exec(\"id\");\n    int v = 1;")),
]


@pytest.mark.parametrize("name, files", ORDINARY_EXEC, ids=[n for n, _ in ORDINARY_EXEC])
def test_45_constant_commands_and_other_exec_methods_are_not_reported(tmp_path, name, files):
    """45: 상수 명령과 이름만 같은 메서드는 CODE-12 의 입력 검증 대상이 아니다."""
    r = grep_item(tmp_path, "CODE-12", files)
    assert is_proven(r), (name, r.summary, r.evidence)


def test_45_a_commented_command_with_input_is_only_an_excluded_line(tmp_path):
    """45: 주석 처리된 입력 기반 명령은 건수로 세지 않고, 확인필요와 제외한 줄로만 남긴다."""
    r = grep_item(tmp_path, "CODE-12", java_line("// Runtime.getRuntime().exec(host);\n    int v = 1;"))
    assert r.status == "review" and "review_hits" not in r.data and r.data["aside_hits"] == 1, (r.summary, r.evidence)


def test_45_other_input_evidence_is_still_listed_and_code09_is_unchanged(tmp_path):
    """45: 명령 실행이 있어도 외부 입력 수신 줄은 그대로 나열하고, CODE-09 는 상수 명령까지 계속 표시한다."""
    files = j('  void a(Uri uri, String cmd) throws Exception {\n    String id = uri.getLastPathSegment();\n    Runtime.getRuntime().exec(cmd);\n'
              '    Runtime.getRuntime().exec(new String[]{"su", "-c", "id"});\n  }')
    r = grep_item(tmp_path, "CODE-12", files)
    assert any("외부 입력" in e and ":5:" in e for e in r.evidence) and any("운영체제 명령" in e and ":6:" in e for e in r.evidence), r.evidence
    assert not any(":7:" in e for e in r.evidence), r.evidence
    nine = grep_item(tmp_path / "b", "CODE-09", files)
    assert nine.status == "review" and all(any(f":{n}:" in e for e in nine.evidence) for n in (6, 7)), nine.evidence


# --- 46: 상수로 만든 Uri (CODE-12) ---------------------------------------------------------------------

CONSTANT_URI = [
    ("디컴파일 결과", java_line('Uri url = Uri.parse("https://files.example.org/a/report.txt");\n    Intrinsics.checkNotNullExpressionValue(url, "parse(url1)");\n'
                         "    DownloadManager.Request q = new DownloadManager.Request(url);\n    String name = url.getLastPathSegment();")),
    ("Kotlin", k('fun a() {\n  val url = Uri.parse("https://files.example.org/a.txt")\n  val name = url.getQueryParameter("v")\n}')),
]


@pytest.mark.parametrize("name, files", CONSTANT_URI, ids=[n for n, _ in CONSTANT_URI])
def test_46_uri_of_a_constant_string_is_not_external_input(tmp_path, name, files):
    """46: 같은 블록에서 상수 문자열로 만든 지역 Uri 의 값은 외부 입력이 아니다."""
    r = grep_item(tmp_path, "CODE-12", files)
    assert is_proven(r), (r.summary, r.evidence)


EXTERNAL_URI = [
    ("다른 메서드의 매개변수", j('  void a() { Uri uri = Uri.parse("https://x.example/z"); show(uri); }\n  void b(Uri uri) { open(new File(dir, name(uri.getLastPathSegment()))); }')),
    ("필드와 다른 메서드", j('  private Uri uri = Uri.parse("https://x.example/z");\n  void b() { String s = uri.getLastPathSegment(); }')),
    ("필드 대입 뒤 다른 메서드", j('  void a() { uri = Uri.parse("https://x.example/z"); }\n  void b(Uri uri) { String s = uri.getLastPathSegment(); }')),
    ("재대입", java_line('Uri u = Uri.parse("https://x.example/z");\n    u = getIntent().getData();\n    String s = u.getLastPathSegment();')),
    ("조건부 재대입", java_line('Uri u = Uri.parse("https://x.example/z");\n    if (extra) { u = next(); }\n    String s = u.getLastPathSegment();')),
    ("변수 문자열", java_line("Uri u = Uri.parse(host);\n    String s = u.getLastPathSegment();")),
    ("이어 붙인 문자열", java_line('Uri u = Uri.parse("https://x.example/" + host);\n    String s = u.getLastPathSegment();')),
    ("이어지는 빌더", java_line('Uri u = Uri.parse("https://x.example/z").buildUpon().appendPath(host).build();\n    String s = u.getLastPathSegment();')),
    ("Kotlin 템플릿", k('fun a(id: String) {\n  val u = Uri.parse("https://x.example/$id")\n  val s = u.getLastPathSegment()\n}')),
    ("Kotlin 최상위 함수", k('val u = Uri.parse("https://x.example/z")\nfun b(u: Uri) = u.getLastPathSegment()')),
    ("Kotlin 람다", k('val u = Uri.parse("https://x.example/z")\nval f = { u: Uri -> u.getLastPathSegment() }')),
    ("다른 변수", java_line('Uri u = Uri.parse("https://x.example/z");\n    String s = uri.getLastPathSegment();')),
]


@pytest.mark.parametrize("name, files", EXTERNAL_URI, ids=[n for n, _ in EXTERNAL_URI])
def test_46_the_exclusion_does_not_cross_methods_or_reassignments(tmp_path, name, files):
    """46: 이름만 같은 매개변수·필드, 재대입, 변수가 들어간 주소는 제외하지 않는다. 제외하면 외부 입력으로 파일 경로를 만드는 앱이 양호가 된다."""
    r = grep_item(tmp_path, "CODE-12", files)
    assert r.status == "review" and any("외부 입력" in e for e in r.evidence), (name, r.summary)


# --- 47: file URL 접근 설정 (CODE-07) ------------------------------------------------------------------

@pytest.mark.parametrize("files", [
    java_line("settings.setAllowFileAccessFromFileURLs(true);"), java_line("webView.getSettings().setAllowUniversalAccessFromFileURLs(true);"),
    k("fun a(w: WebView) { w.settings.allowUniversalAccessFromFileURLs = true }"), k("fun a(w: WebView) { w.settings.apply {\n  allowFileAccessFromFileURLs = true\n} }"),
])
def test_47_file_url_access_settings_are_deprecated_apis(tmp_path, files):
    """47: API 30 에서 지원 종료된 file URL 교차 출처 접근 허용은 CODE-07 의 확인필요."""
    r = grep_item(tmp_path, "CODE-07", files)
    assert r.status == "review" and any("file URL" in e for e in r.evidence), r.summary


def test_47_disabled_setting_is_not_reported_and_platform09_still_fails(tmp_path):
    """47: false 로 끈 설정은 표시하지 않는다. WebView 의 영향은 PLATFORM-09 가 계속 취약으로 판정한다."""
    off = java_line("settings.setAllowFileAccessFromFileURLs(false);\n    settings.setAllowUniversalAccessFromFileURLs(false);")
    assert grep_item(tmp_path, "CODE-07", off).status == "pass"
    assert grep_item(tmp_path / "k", "CODE-07", k("fun a(w: WebView) { w.settings.allowFileAccessFromFileURLs = false }")).status == "pass"
    assert grep_item(tmp_path / "b", "PLATFORM-09", java_line("settings.setAllowUniversalAccessFromFileURLs(true);")).status == "fail"


# --- 48: minSdkVersion (manifest.min_sdk, CODE-01) -----------------------------------------------------

def min_sdk(tmp_path: Path, xml: str, **params):
    path = write_tree(tmp_path / "m", {"AndroidManifest.xml": xml}) / "AndroidManifest.xml"
    return run("manifest.min_sdk", Target(platform="android", package=PKG, manifest=str(path)), {**row_params("CODE-01", "manifest.min_sdk"), **params})


def test_48_low_min_sdk_is_shown_and_needs_review(tmp_path):
    """48: 지원이 끝난 Android 버전에 설치되는 앱은 minSdkVersion 값을 요약과 증적에 적어 확인필요로 둔다."""
    r = min_sdk(tmp_path, manifest(min_sdk=19))
    assert r.status == "review" and "minSdkVersion=19" in r.summary and any("minSdk=19(Android 4.4)" in e for e in r.evidence)


@pytest.mark.parametrize("sdk", ["", '<uses-sdk android:targetSdkVersion="34"/>'])
def test_48_unknown_min_sdk_is_review(tmp_path, sdk):
    """48: 선언이 없거나 읽지 못한 값은 최신으로 보지 않는다."""
    r = min_sdk(tmp_path, re.sub(r"<uses-sdk[^>]*/>", sdk, manifest()))
    assert r.status == "review" and "minSdkVersion 미확인" in r.summary


def test_48_recent_min_sdk_alone_does_not_make_the_item_good(tmp_path):
    """48: 최신 minSdkVersion 은 보조 근거이다. 앱의 버전 검사·안내를 확인하지 못하면 항목은 양호가 되지 않는다."""
    r = min_sdk(tmp_path, manifest(min_sdk=35))
    assert is_support(r) and item_status(r) is not Status.PASS
    grep = grep_item(tmp_path, "CODE-01", {})
    assert item_status(r, grep) is Status.REVIEW
    assert min_sdk(tmp_path / "b", manifest(min_sdk=35), min_supported=36).status == "review"


# --- 정규식 실행 시간 ----------------------------------------------------------------------------------

@pytest.mark.parametrize("iid", ["CODE-07", "CODE-08", "CODE-10", "CODE-12"])
def test_new_patterns_stay_linear_on_long_lines(tmp_path, iid):
    """한 줄로 묶인 코드와 같은 조각이 반복되는 줄에서도 행의 실행 시간이 크게 늘지 않는다 (16KB 줄, 200KB 파일)."""
    parts = ["otp=", "a=b;", "otp=Random.Default,", "k = shuffled(x);", "Runtime r=", 'Runtime.getRuntime().exec("a"+', 'new ProcessBuilder("a",', 'Uri u = Uri.parse("a");x.y(z);', '"/system/', '"a",', "aB_"]
    files = {f"{APP}/Line{i}.java": f"package {PKG};\nclass Line{i} {{\n// 시험\n{(p * (16384 // len(p) + 1))[:16384]}\n}}\n" for i, p in enumerate(parts)}
    files[f"{APP}/Big.java"] = f"package {PKG};\nclass Big {{\n" + "  int value(int a) { String name = this.table.get(a); return name.length() + a; }\n" * 2500 + "}\n"
    began = time.perf_counter()
    grep_item(tmp_path, iid, files)
    assert time.perf_counter() - began < 8, iid
