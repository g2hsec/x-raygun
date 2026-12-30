"""source.grep·secrets.scan 엔진 보완 회귀: 라이브러리 이름의 디렉터리, 압축 폭탄, JS 정규식 리터럴, 한 줄 일치의 증적, 시크릿 오탐.

- 이름만 라이브러리와 같은 패키지(com/vendor/okio)의 코드는 읽고, 알려진 라이브러리는 그대로 제외한다.
- 압축 엔트리는 적힌 크기까지만 풀고, 읽지 못한 엔트리는 예외가 아니라 읽기 실패로 남긴다.
- JS·TS 의 정규식 리터럴에 든 // 는 확인할 코드를 가리지 않고, 주석은 구현이나 안전한 형태의 근거가 되지 않는다.
- 패키지 형식의 이름, 커밋 해시, 라이브러리의 상수는 하드코딩 시크릿으로 단정하지 않는다.
키·토큰·패키지 이름은 모두 지어낸 값이다.
"""
from __future__ import annotations

import plistlib
import sys
import time
import tracemalloc
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import app, grep_item, j
from tests.test_unproven_static import APP, PKG, android, is_proven, run, write_tree
from xraygun import builds
from xraygun.checks import code_scope, secrets
from xraygun.checks import source_grep as sg
from xraygun.models import Status, Target

MB = 1024 * 1024
WEAK = {"patterns": [{"regex": r"weakCall\(", "desc": "약한 호출"}], "fail_summary": "약한 호출 발견 → 영향 확인", "pass_summary": "약한 호출 없음 → 위험 낮음"}
GUARD = {"patterns": [{"regex": r"guardCall\(", "desc": "보호 호출"}], "mode": "match_is_pass", "pass_summary": "보호 호출 발견", "absent_summary": "보호 호출 없음 → 미보호 가능성"}
SCRIPT = "resources/assets/www/app.js"
AWS = "Tq7VbX2nLw9ZrK4mHs8JdF3cYg6PaN1e/Uo5Ri0B"
COMMIT = "3f786850e387550fdab836ed7e6dc881de23001b"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def grep(tmp_path: Path, files: dict[str, str | bytes], **params):
    return run("source.grep", android(write_tree(tmp_path / "jadx", app(files))), params)


def java(folder: str, body: str, name: str = "A") -> dict[str, str]:
    """folder(sources/com/vendor/okio 등)의 패키지에 둔 클래스 하나."""
    return {f"{folder}/{name}.java": f"package {folder.split('/', 1)[1].replace('/', '.')};\npublic class {name} {{\n{body}\n}}\n"}


DES = '  Object c() throws Exception { return javax.crypto.Cipher.getInstance("DES/ECB/PKCS5Padding"); }'
LOG = '  void c(String password) { android.util.Log.d("t", "password=" + password); }'
SQL = '  void c(android.database.sqlite.SQLiteDatabase db, String n) { db.rawQuery("SELECT * FROM t WHERE n = \'" + n + "\'", null); }'


# --- 1. 라이브러리와 이름이 같은 디렉터리 --------------------------------------------------------------

@pytest.mark.parametrize("iid, body", [("CRYPTO-01", DES), ("STORAGE-07", LOG), ("CODE-11", SQL)])
@pytest.mark.parametrize("folder", ["sources/com/vendor/okio", "sources/com/vendor/google/net", "sources/com/vendor/build", "smali_classes2/io/vendor/facebook"])
def test_unknown_code_below_a_library_name_is_read(tmp_path, iid, body, folder):
    """com/vendor/okio 의 취약 코드가 읽히지 않은 채 양호가 되던 경우. CRYPTO-01 은 앱 패키지 밖의 호출을 확인필요로 둔다 (unknown_review)."""
    result = grep_item(tmp_path, iid, java(folder, body))
    assert result.status == ("review" if iid == "CRYPTO-01" else "fail") and any(f"{folder}/A.java:3" in line for line in result.evidence), result.summary


@pytest.mark.parametrize("folder", ["sources/okio", "sources/com/google/crypto/tink", "sources/androidx/vendor", "sources/com/facebook/vendor", "sources/org/apache/vendor"])
def test_known_libraries_stay_excluded(tmp_path, folder):
    result = grep_item(tmp_path, "CRYPTO-01", java(folder, DES))
    assert is_proven(result) and result.data["scanned"] == 13, result.summary


def test_only_names_of_libraries_are_brought_back(tmp_path):
    """행이 따로 적은 디렉터리 이름과 경로는 소유와 무관하게 제외한다."""
    tree = {**java("sources/com/vendor/legacy", "  void a() { weakCall(1); }"), **java("sources/com/vendor/okio/legacy", "  void a() { weakCall(1); }")}
    assert grep(tmp_path / "a", tree, **WEAK, exclude_dirs=["okio", "legacy"]).status == "pass"
    assert grep(tmp_path / "b", tree, **WEAK, exclude_dirs=["okio"], exclude_prefixes=["sources/com/vendor/okio/legacy"]).data["counts"] == {"약한 호출": 1}
    assert grep(tmp_path / "c", tree, **WEAK, exclude_dirs=["okio"]).data["counts"] == {"약한 호출": 2}


@pytest.mark.parametrize("folder", ["sources/com/vendor/okio", f"{APP}/google"])
def test_an_oversize_file_below_a_library_name_is_reported(tmp_path, folder):
    """제외 이름 아래의 큰 파일이 크기 상한에도 제외 목록에도 남지 않던 경우."""
    big = java(folder, "  // " + "x" * (sg.MAX_FILE_BYTES + 10))
    result = grep(tmp_path / "a", big, **WEAK, exclude_dirs=["okio", "google"])
    assert result.status == "review" and f"크기 상한 초과 제외: {folder}/A.java" in "\n".join(result.evidence), result.summary
    library = java("sources/okio", "  // " + "x" * (sg.MAX_FILE_BYTES + 10))
    assert is_proven(grep(tmp_path / "b", library, **WEAK, exclude_dirs=["okio", "google"]))


def test_a_script_below_a_library_name_is_read(tmp_path):
    result = grep(tmp_path, {"resources/assets/facebook/login.js": "weakCall(pin);"}, **WEAK, exclude_dirs=["facebook"])
    assert result.status == "fail" and "assets/facebook/login.js:1" in result.evidence[0]
    dependency = grep(tmp_path / "b", {"resources/assets/node_modules/facebook/login.js": "weakCall(pin);"}, **WEAK, exclude_dirs=["facebook"])
    assert dependency.status == "pass"


def test_build_output_of_a_gradle_module_is_not_a_package(tmp_path):
    """디컴파일 결과의 build 는 패키지 이름이지만 build.gradle 옆의 build 는 빌드 산출물이다."""
    files = {"sources/app/build.gradle": "android {}\n", "sources/app/build/generated/A.java": "class A { void a() { weakCall(1); } }\n"}
    assert grep(tmp_path / "a", files, **WEAK).status == "pass"
    root = write_tree(tmp_path / "b" / "sources", {"com/vendor/build/A.java": "package com.vendor.build;\nclass A { void a() { weakCall(1); } }\n"})
    assert run("source.grep", android(root), WEAK).status == "fail"


def test_ios_app_folder_with_a_library_name_is_read(tmp_path):
    root = write_tree(tmp_path / "ios", {"Shop/facebook/Login.swift": "func a() { weakCall(1) }\n", "Shop/Main.swift": "func b() {}\n"})
    params = {**WEAK, "exts": [".swift"], "exclude_dirs": ["facebook", "google", "Pods"]}
    assert run("source.grep", Target(platform="ios", package=PKG, source_dir=str(root)), params).status == "fail"
    vendored = write_tree(tmp_path / "vendored", {"Shop/vendor/google/Login.swift": "func a() { weakCall(1) }\n", "Shop/Main.swift": "func b() {}\n"})
    assert run("source.grep", Target(platform="ios", package=PKG, source_dir=str(vendored)), params).status == "pass"


def test_ownership_is_decided_once_per_tree(tmp_path, monkeypatch):
    """행마다 모든 파일의 소유를 다시 판단하면 라이브러리가 많은 앱에서 점검이 느려진다."""
    root = write_tree(tmp_path, app({**java("sources/com/vendor/okio", DES), **java("sources/okio", DES)}))
    scope = code_scope.assess(android(root), root)
    monkeypatch.setattr(code_scope.CodeScope, "origin", lambda self, rel: pytest.fail("소유를 다시 판단"))
    assert scope.hidden_app_files((".java",), ["okio"], ()) == ["sources/com/vendor/okio/A.java"]
    assert scope.hidden_app_files((".kt",), ["okio"], ()) == [] == scope.hidden_app_files((".java",), ["google"], ())


# --- 2. 크기를 속인 압축 엔트리 ------------------------------------------------------------------------

def bomb(path: Path, entries: dict[str, bytes], *, declared: int | None = 1000, crc: bool = True, method: int = zipfile.ZIP_DEFLATED) -> Path:
    """엔트리의 크기를 declared 로 적은 압축 파일. crc 는 검사값도 적은 크기에 맞출지."""
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data, method)
            if declared is not None:
                info = zf.getinfo(name)
                info.file_size = declared
                if crc:
                    info.CRC = zlib.crc32(data[:declared])
    return path


def bounded(work, limit: int = 8 * MB):
    """work 의 결과. 실행 중 메모리가 limit 를 넘으면 실패."""
    tracemalloc.start()
    try:
        result = work()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < limit, f"{peak / MB:.0f} MB"
    return result


ZEROS = b"A" * (48 * MB)
APK_ENTRIES = {"resources.arsc": ZEROS, "AndroidManifest.xml": ZEROS, "lib/arm64-v8a/libshop.so": ZEROS, "assets/a.plist": ZEROS, "assets/b.strings": b"\xff\xfe" + ZEROS}
BUNDLE = "Payload/Shop.app/"


@pytest.mark.parametrize("crc", [True, False])
def test_an_apk_entry_with_a_false_size_does_not_exhaust_memory(tmp_path, crc):
    """크기를 작게 적은 엔트리를 모두 풀어 메모리를 소진하던 경우. 검사값이 맞지 않으면 읽기 실패로 남는다."""
    apk = bomb(tmp_path / "a.apk", APK_ENTRIES, crc=crc)

    def scan():
        scanner = secrets.SecretScanner()
        scanner.scan_apk(apk)
        return scanner
    scanner = bounded(scan)
    assert (scanner.scanned, len(scanner.errors)) == ((5, 0) if crc else (0, 5)), scanner.errors
    assert bounded(lambda: builds.apk_version(apk)) == {}
    data = bounded(lambda: code_scope._read_library("lib/arm64-v8a/libshop.so", str(apk)))
    assert (data == b"A" * 1000) if crc else data is None


@pytest.mark.parametrize("crc", [True, False])
def test_an_ipa_entry_with_a_false_size_does_not_exhaust_memory(tmp_path, crc):
    ipa = bomb(tmp_path / "a.ipa", {f"{BUNDLE}Info.plist": ZEROS, f"{BUNDLE}Shop": ZEROS}, crc=crc)

    def scan():
        scanner = secrets.SecretScanner()
        scanner.scan_ipa(ipa)
        return scanner
    assert bounded(scan).scanned == (2 if crc else 0)
    assert bounded(lambda: builds.plist_version(ipa)) == {}


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_a_method_that_cannot_be_bounded_is_unread(tmp_path, method):
    """Android 가 쓰지 않는 압축 방식은 풀리는 양을 제한할 수 없어 읽지 않고, 미탐지의 근거로도 쓰지 않는다."""
    apk = bomb(tmp_path / "a.apk", {"assets/a.json": ZEROS, "lib/arm64-v8a/libshop.so": ZEROS}, method=method)
    result = bounded(lambda: run("secrets.scan", Target(platform="android", package=PKG, apk=str(apk))))
    assert result.status == "error" and len(result.data["errors"]) == 2 and "지원하지 않는 압축 방식" in result.data["errors"][0]
    assert bounded(lambda: code_scope._read_library("lib/arm64-v8a/libshop.so", str(apk))) is None
    asset = bomb(tmp_path / "b.apk", {"assets/payload": ZEROS}, declared=None, method=method)
    assert bounded(lambda: code_scope._archive_blob(asset)) is None


def test_an_archive_with_a_false_size_is_code_that_was_not_read(tmp_path):
    root = write_tree(tmp_path / "jadx", app({}))
    bomb(root / "module.aar", {"classes.jar": ZEROS})
    result = bounded(lambda: run("source.grep", android(root), WEAK))
    assert result.status == "review" and "디컴파일하지 않은 코드 묶음: module.aar" in result.evidence, result.summary


def test_honest_entries_are_read_as_before(tmp_path):
    plist = plistlib.dumps({"CFBundleExecutable": "Shop", "CFBundleShortVersionString": "2.1", "CFBundleVersion": "40"})
    ipa = bomb(tmp_path / "a.ipa", {f"{BUNDLE}Info.plist": plist, f"{BUNDLE}Shop": b"key AKIAX7Q2M4T9B1C6D8EF end", f"{BUNDLE}big.strings": ("x" * 2 * MB).encode("utf-16")}, declared=None)
    assert builds.plist_version(ipa)["version"] == "2.1"
    scanner = secrets.SecretScanner()
    scanner.scan_ipa(ipa)
    assert scanner.scanned == 3 and not scanner.errors and [rule for rule, _ in scanner.hits] == ["AWS Access Key ID"]
    aar = bomb(tmp_path / "a.aar", {"classes.jar": bomb(tmp_path / "c.jar", {"okio/A.class": b"x"}, declared=None).read_bytes()}, declared=None)
    assert code_scope._is_library_archive(aar) and code_scope._read_library(f"{BUNDLE}Shop", str(ipa)) == b"key AKIAX7Q2M4T9B1C6D8EF end"


@pytest.mark.parametrize("damaged", [True, False])
def test_an_unreadable_version_is_named(tmp_path, damaged):
    """손상된 Info.plist·매니페스트가 예외로 버전 비교를 멈추거나 비교에서 조용히 빠지던 경우."""
    info = plistlib.dumps({"CFBundleShortVersionString": "2.1", "CFBundleVersion": "40"})
    bundle = write_tree(tmp_path / "Shop.app", {"Info.plist": info})
    ipa = bomb(tmp_path / "a.ipa", {f"{BUNDLE}Info.plist": info * (40 if damaged else 1)}, declared=None)
    if damaged:
        raw = bytearray(ipa.read_bytes())
        at = raw.index(b"Info.plist") + len("Info.plist")
        raw[at:at + 40] = b"\xff" * 40
        ipa.write_bytes(raw)
    different, detail = builds.input_conflict(Target(platform="ios", package=PKG, ipa=str(ipa), app_dir=str(bundle)))
    assert (different, detail) == ((None, "ipa 의 버전 확인 불가, app_dir 2.1 40") if damaged else (False, ""))


# --- 3. JS·TS 의 정규식 리터럴 --------------------------------------------------------------------------

ASK = {"review_patterns": [{"regex": r"openField\(", "desc": "열린 필드", "safe": r"openField\(\w+, true\)"}], "review_summary": "열린 필드 존재 → 확인", "script_patterns": True}


@pytest.mark.parametrize("rel", [SCRIPT, "resources/assets/www/a.ts", "resources/assets/index.android.bundle"])
@pytest.mark.parametrize("literal", [r"/https?:\/\//", r"/[^/]*\/\/x/", r"/\/\*/"])
def test_a_regex_literal_does_not_hide_the_rest_of_a_bundle(tmp_path, rel, literal):
    """한 줄로 묶인 번들에서 정규식 리터럴의 // 뒤가 주석으로 읽혀 확인할 코드가 사라지던 경우."""
    result = grep(tmp_path / "a", {rel: f"var u={literal};openField(pin);"}, **WEAK, **ASK)
    assert result.status == "review" and result.data.get("review_hits") == 1, result.summary
    usage = grep(tmp_path / "b", {rel: f"var u={literal};openField(pin);"}, **WEAK, usage_patterns=ASK["review_patterns"], script_patterns=True)
    assert usage.status == "review" and usage.data.get("usage_hits") == 1, usage.summary


def test_a_pin_check_behind_a_regex_literal_is_shown(tmp_path):
    result = grep_item(tmp_path, "AUTH-04", {SCRIPT: r"var u=/https?:\/\//;function checkPin(p){return p===stored}"})
    assert result.status == "review" and "checkPin" in result.evidence[0], result.summary


@pytest.mark.parametrize("text, hits, status", [
    (r"var u=/https?:\/\//;openField(pin, true);", None, "pass"), (r"var u=/[\"']/;openField(pin, true);", None, "pass"),
    ("  // openField(pin);\nrun();", None, "review"), ("/* openField(a, true) */openField(pin);", 1, "review"),
    ('var u="//cdn";openField(pin, true);', None, "pass"), ("var u=a/b;// openField(a, true)\nopenField(pin);", 2, "review"),
])
def test_safe_forms_are_read_from_code_and_not_from_comments(tmp_path, text, hits, status):
    """정규식 리터럴 뒤의 안전한 형태는 그대로 안전이고, 주석에 적힌 안전한 형태는 실제 호출을 가리지 않는다."""
    result = grep(tmp_path, {SCRIPT: text}, **WEAK, **ASK)
    assert (result.data.get("review_hits"), result.status) == (hits, status), result.evidence


def test_a_safe_form_in_a_comment_does_not_cover_the_next_line(tmp_path):
    ask = {**ASK, "review_patterns": [{"regex": r"openField\(", "desc": "열린 필드", "safe": r"sealed\((?s:.{0,40}?)(?P<use>openField\()"}]}
    assert grep(tmp_path / "a", {SCRIPT: "run(); // sealed(pin)\nopenField(pin);"}, **WEAK, **ask).status == "review"
    assert grep(tmp_path / "b", {SCRIPT: "run(); sealed(pin);\nopenField(pin);"}, **WEAK, **ask).status == "pass"


@pytest.mark.parametrize("text, status", [
    ("guardCall(1);", "pass"), ("// guardCall(1)\n", "review"), ("/* guardCall(1) */", "review"),
    ('var q=/[\"]/g; // guardCall("x")\n', "review"), ("var q=/[']/g; /* guardCall('x') */\n", "review"), ('var q=/[\"]/g; guardCall("x")\n', "pass"),
])
def test_script_comments_are_not_evidence_of_an_implementation(tmp_path, text, status):
    """정규식 리터럴의 따옴표 때문에 문자열로 읽힌 주석이 구현의 근거가 되던 경우."""
    assert grep(tmp_path, {SCRIPT: text}, **GUARD).status == status


@pytest.mark.parametrize("unit", ["(/[", "(/a", "= ", "\\/", "'\"`", "/*", "=/\\", "return /", "(\t\n"])
def test_script_comments_are_blanked_in_linear_time(unit):
    text = (unit * 300_000)[:300_000]
    start = time.perf_counter()
    assert len(sg._blank_script_comments(text)) == len(text)
    assert time.perf_counter() - start < 1.0


# --- 4. 한 줄에 든 여러 줄 패턴의 증적 --------------------------------------------------------------------

MULTI = {**WEAK, "patterns": [{"regex": r"hideNode\([^)]{0,80}?(?:pass|pin)", "desc": "가림 호출", "multiline": True}]}


def test_evidence_of_a_match_within_one_line_shows_the_line(tmp_path):
    """일치한 조각만 남아 호출 대상과 값이 잘리던 경우 ('hideNode(this.pass')."""
    call = "  void a() { this.root.hideNode(this.passwordView, 2); }"
    result = grep(tmp_path, j(call), **MULTI)
    assert result.evidence[0] == f"[가림 호출] {APP}/Box.java:4: {call.strip()}"


def test_evidence_of_a_long_line_shows_the_part_around_the_match(tmp_path):
    line = "a();" * 900 + "root.hideNode(this.passwordView, 2);" + "b();" * 900
    shown = grep(tmp_path, {SCRIPT: line}, **MULTI).evidence[0]
    assert "a();root.hideNode(this.passwordView, 2);b();" in shown and len(shown) < 260


def test_evidence_of_a_match_over_several_lines_stays_the_matched_text(tmp_path):
    result = grep(tmp_path, j("  void a() { this.root.hideNode(\n      this.passwordView, 2); }"), **MULTI)
    assert result.evidence[0] == f"[가림 호출] {APP}/Box.java:4: hideNode( this.pass"


def test_checklist_evidence_keeps_the_receiver_and_the_value(tmp_path):
    result = grep_item(tmp_path, "PLATFORM-16", j("  void a() { this.root.setImportantForAccessibility(this.passwordView, 2); }"))
    assert "this.root.setImportantForAccessibility(this.passwordView, 2);" in result.evidence[0]


# --- 5. 시크릿 규칙의 오탐 -------------------------------------------------------------------------------

@pytest.mark.parametrize("line", [
    'static final String EXTRA_TOKEN = "com.acme.shop.extra.TOKEN";', 'String KEY_TOKEN = "kr.co.acme.shop.v2.sessionToken";',
    'String ACTION_API_KEY = "android.support.v4.media.session.SESSION_TOKEN2_BUNDLE";',
])
def test_a_name_in_package_form_is_not_a_secret(line):
    """인텐트 부가 정보·저장 키의 이름이 하드코딩 자격증명으로 집계되던 경우."""
    assert secrets.scan_text(line, "A.java") == []


@pytest.mark.parametrize("line, value", [
    ('String token = "com.acme.Xk29fjS83kd02KsL3k2q";', "com.acme.Xk29fjS83kd02KsL3k2q"), ('String token = "f8Qz.Kp2v.Wx9r.Lm4t";', "f8Qz.Kp2v.Wx9r.Lm4t"),
    ('String token = "Summer.2024.Rain";', "Summer.2024.Rain"), ('String token = "8f3kQ9xLm2Vb7Tz1";', "8f3kQ9xLm2Vb7Tz1"),
])
def test_values_with_dots_stay_findings(line, value):
    assert any(value in row for row in secrets.scan_text(line, "A.java"))


@pytest.mark.parametrize("text", [f"aws-sdk-core sha1 {COMMIT}", f'"aws-sdk": "git#{COMMIT}"', f"https://s3.amazonaws.com/a?rev={COMMIT}",
                                  'String awsBanner = "assets/images/banners/2023/summersales12";', f'open("aws[pool]={AWS[1:]}");'])
def test_digests_and_paths_are_not_aws_secrets(text):
    """커밋 해시, 40자 경로, = 를 붙여 읽은 39자 값이 AWS 시크릿으로 집계되던 경우."""
    assert not any("AWS Secret" in row for row in secrets.scan_text(text, "a.properties"))


@pytest.mark.parametrize("text", [f"AWS_SECRET_ACCESS_KEY={AWS}", f"aws.sk={AWS}", f"aws_secret_access_key = {AWS}", f'String awsSecret = "{AWS}";', f"// aws {AWS}"])
def test_an_aws_secret_is_found_in_every_form_of_assignment(text):
    """name=VALUE 의 = 가 값의 글자로 읽혀 시크릿 규칙이 적용되지 않던 경우."""
    found = secrets.scan_text(text, "a.properties")
    assert len(found) == 1 and found[0].endswith(f"AWS Secret Access Key {AWS}"), found


LIBRARY = java("sources/com/google/firebase/vendor", '  static final String DEFAULT_TOKEN = "eyJlcnIiOiJOT19BTlNXRVJfMDEifQ==";', "Result")


def test_a_library_constant_is_review_and_not_a_finding(tmp_path):
    """알려진 라이브러리의 상수를 이름만 보고 앱의 시크릿으로 단정하던 경우. 양호로 만들지 않는다."""
    result = run("secrets.scan", android(write_tree(tmp_path / "a", app(LIBRARY))))
    assert result.status == "review" and any("DEFAULT_TOKEN" in line and "(라이브러리 코드)" in line for line in result.evidence), result.summary
    own = {rel.replace("com/google/firebase/vendor", "com/example/fake/net"): text for rel, text in LIBRARY.items()}
    assert run("secrets.scan", android(write_tree(tmp_path / "b", app(own)))).status == Status.FAIL


def test_a_key_with_a_known_format_in_a_library_stays_a_finding(tmp_path):
    files = {**LIBRARY, **java("sources/com/google/vendor", '  String k = "AKIAX7Q2M4T9B1C6D8EF";', "Keys")}
    result = run("secrets.scan", android(write_tree(tmp_path, app(files))))
    assert result.status == "fail" and result.data["unique_counts"] == {"AWS Access Key ID": 1}
    assert result.evidence[-1].startswith("취약 근거에서 제외 (라이브러리 코드의 이름 기준 일치 1건): sources/com/google/firebase/vendor/Result.java:3: "), result.evidence
