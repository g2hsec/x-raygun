"""근거 부족 양호 회귀 (정적 점검): 보지 못한 범위가 있는데 양호가 되던 입력은 확인필요, 충분히 확인한 입력은 그대로 양호.

CR-01: 앱 코드 미확보(패킹·디컴파일 실패·점검 파일 0개), CR-02: 크로스 플랫폼 프레임워크·크기 상한 초과 파일,
CR-04·L01·EDB-02: secrets.scan 의 미점검 파일·키 컨테이너·LLM 키·DB 암호화 키, CR-05: 라이브러리에만 있는 구현 흔적,
A1·A2·A8: 백업 경로별 판정, A01: 인증서 투명성·ECH 해제와 pin-set 없는 피닝 항목, AUDIT: 그 밖의 양호 반환 지점,
R01–R19: 재검토에서 나온 과잉 확인필요·오탐과 남은 근거 부족 양호.
각 규칙은 근거가 부족한 경우와 충분한 경우(대조군)를 함께 시험한다. 키·토큰·도메인 값은 모두 시험용으로 지어낸 값이다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import random
import re
import time
import zipfile

import httpx
import pytest

from tests.test_ios_checks import CLEAN_ENTITLEMENTS, clean_binary, make_clean_app, target_for, write_plist
from xraygun.checks import CheckContext, get_check
from xraygun.checks import network as net
from xraygun.checks import source_grep as sg
from xraygun.engine import Engine
from xraygun.models import CheckItem, Status, Target

NS = 'xmlns:android="http://schemas.android.com/apk/res/android"'
PKG = "com.example.fake"
APP = "sources/com/example/fake"
HERMES = bytes.fromhex("c61fbc03c103191f") + bytes(range(256)) * 4
CHARS = "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7" * 8                          # 형식만 맞춘 가짜 키 재료
OPENAI_KEY = "sk-proj-" + CHARS[:74] + "T3BlbkFJ" + CHARS[3:77]
ANTHROPIC_KEY = "sk-ant-api03-" + CHARS[:93] + "AA"
HF_TOKEN = "hf_" + re.sub(r"\d", "x", CHARS)[:34]
SLACK = "xoxb-123456789012-ABCDEFGHIJKLMNOPQRSTUVWX"
WEAK = [{"regex": r"MODE_WORLD_READABLE", "desc": "전역 읽기 허용 모드"}]
PINNER = [{"regex": r"CertificatePinner", "desc": "인증서 피닝 구현"}]


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


# --- 도우미 ----------------------------------------------------------------------------------

def write_tree(root: Path, files: dict[str, str | bytes]) -> Path:
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(body if isinstance(body, bytes) else body.encode("utf-8"))
    return root


def run(name: str, target: Target, params: dict | None = None, *, item: str = "TEST-01"):
    ctx = CheckContext(target=target, item=CheckItem(id=item, group="G", title="t"), state={})
    result = get_check(name).fn(ctx, dict(params or {}))
    if result.status in ("pass", "review", "fail"):
        assert "→" in result.summary and "!" not in result.summary, result.summary
    return result


def android(root: Path, **kw) -> Target:
    return Target(**{"platform": "android", "package": PKG, "source_dir": str(root), **kw})


def grep(root: Path, patterns=WEAK, **params):
    platform = params.pop("platform", "android")
    return run("source.grep", Target(platform=platform, package=PKG, source_dir=str(root)), {"patterns": patterns, **params})


def manifest(*, app_attrs: str = "", body: str = "", permissions: str = "", target_sdk: int | None = 34, min_sdk: int = 24,
             root_attrs: str = "", components: str = ".MainActivity") -> str:
    sdk = f'<uses-sdk android:minSdkVersion="{min_sdk}"' + (f' android:targetSdkVersion="{target_sdk}"' if target_sdk else "") + "/>"
    acts = "".join(f'<activity android:name="{c}" android:exported="false"/>' for c in components.split())
    return f'<manifest {NS} package="{PKG}" {root_attrs}>{sdk}{permissions}<application android:label="x" {app_attrs}>{acts}{body}</application></manifest>'


def decoded(tmp_path: Path, xml: str, res: dict[str, str] | None = None) -> Target:
    """apktool 출력 형태(AndroidManifest.xml, res/)의 매니페스트 대상."""
    root = write_tree(tmp_path / "decoded", {"AndroidManifest.xml": xml, **{f"res/{k}": v for k, v in (res or {}).items()}})
    return Target(platform="android", package=PKG, manifest=str(root / "AndroidManifest.xml"))


def item_status(*results) -> Status:
    """행 결과들을 엔진과 같은 규칙으로 집계한 항목 상태."""
    rows = {f"row{i}": {"check": f"row{i}", "status": r.status, "summary": r.summary, "evidence": r.evidence, "data": r.data, "ts": ""}
            for i, r in enumerate(results)}
    return Engine._aggregate(rows)[0]


def is_support(result) -> bool:
    return result.status == "pass" and result.data.get("support_only") is True


def is_proven(result) -> bool:
    return result.status == "pass" and not result.data.get("support_only")


def app_classes(n: int = 12) -> dict[str, str]:
    """앱 전체로 대조되는 디컴파일 결과: 매니페스트와 그 컴포넌트를 포함한 앱 클래스 n개."""
    return {"resources/AndroidManifest.xml": manifest(components=".Feature0"),
            **{f"{APP}/Feature{i}.java": f"package {PKG};\npublic class Feature{i} {{ int value = {i}; }}\n" for i in range(n)}}


STUB = {f"{APP}/StubApp.java": f"package {PKG};\npublic class StubApp extends android.app.Application {{\n"
                              "  protected void attachBaseContext(android.content.Context c) { System.loadLibrary(\"shield\"); }\n}\n"}
PACKED = {"resources/AndroidManifest.xml": manifest(app_attrs='android:name=".StubApp"', components=".MainActivity .LoginActivity .PayActivity"),
          "resources/assets/classes.enc": random.Random(7).randbytes(200_000), **STUB}


# --- CR-01: 앱 코드 미확보 ---------------------------------------------------------------------

def test_cr01_packed_app_absence_is_review(tmp_path):
    """CR-01: 매니페스트의 컴포넌트 클래스가 없는 패킹 앱은 미발견·시크릿·난독화 모두 확인필요, 조치(dump dex)를 안내."""
    root = write_tree(tmp_path / "jadx", PACKED)
    for result in (grep(root), run("source.obfuscation", android(root)), run("secrets.scan", android(root))):
        assert result.status == "review", result.summary
        assert "xraygun dump dex" in result.summary, result.summary
    assert "컴포넌트 3개" in " ".join(grep(root).evidence) or "컴포넌트 4개" in " ".join(grep(root).evidence)


def test_cr01_control_unpacked_app_passes(tmp_path):
    """CR-01 대조군: 선언된 컴포넌트의 클래스가 있는 디컴파일 결과는 미발견이 양호. 시크릿 미탐지는 부재의 증명이 아니므로 보조 근거."""
    root = write_tree(tmp_path / "jadx", {"resources/AndroidManifest.xml": manifest(), **app_classes(),
                                          f"{APP}/MainActivity.java": f"package {PKG};\npublic class MainActivity {{}}\n"})
    assert is_proven(grep(root))
    assert is_support(run("secrets.scan", android(root)))


def test_cr01_library_only_tree_and_decompile_failure_are_review(tmp_path):
    """CR-01: 라이브러리 클래스만 있는 트리, 앱 클래스 과반에 디컴파일 실패 표식이 있는 트리는 근거가 아니다."""
    libs = write_tree(tmp_path / "libs", {f"sources/okhttp3/C{i}.java": "package okhttp3; class C {}\n" for i in range(5)})
    result = grep(libs)
    assert result.status == "review" and "앱 코드" in result.summary
    broken = write_tree(tmp_path / "broken", {f"{APP}/F{i}.java": "class F { void a() { /* JADX ERROR: Method load error */ } }\n" for i in range(4)})
    result = grep(broken)
    assert result.status == "review" and any("디컴파일 실패" in e for e in result.evidence)


def test_cr01_zero_examined_files_is_review_and_config_rows_ignore_packing(tmp_path):
    """CR-01: 점검 파일 0개는 확인필요. 코드 확장자가 없는 행은 읽은 파일이 있으면 패킹 여부와 무관하게 양호."""
    root = write_tree(tmp_path / "jadx", PACKED)
    result = grep(root, exts=[".gradle"])
    assert result.status == "review" and "0개" in " ".join([result.summary, *result.evidence])
    assert is_proven(grep(root, exts=[".xml"]))


def test_cr01_packer_name_alone_does_not_decide(tmp_path):
    """CR-01: 패커로 알려진 라이브러리 이름은 증적의 참고 정보일 뿐, 앱 클래스가 보이면 양호를 막지 않는다."""
    lib = {"resources/lib/arm64-v8a/libjiagu.so": b"\x7fELF"}
    assert is_proven(grep(write_tree(tmp_path / "open", {**app_classes(), **lib})))
    packed = grep(write_tree(tmp_path / "packed", {**PACKED, **lib}))
    assert packed.status == "review" and any("libjiagu.so" in e for e in packed.evidence)


def test_cr01_ios_source_tree_without_swift_or_objc_is_review(tmp_path):
    """CR-01: Swift·Objective-C 파일이 없는 iOS 소스 디렉터리의 미발견은 확인필요, 앱 번들과 함께 소스가 있으면 양호."""
    headers = write_tree(tmp_path / "headers", {"App/Info.plist": "<plist/>", "App/README.txt": "notes"})
    assert grep(headers, platform="ios", exts=[".swift", ".m", ".plist"]).status == "review"
    source = write_tree(tmp_path / "source", {"App/Login.swift": "final class Login {}\n"})
    assert is_support(grep(source, platform="ios", exts=[".swift", ".m"]))          # 소스만으로는 앱 전체인지 알 수 없다
    bundle = target_for(make_clean_app(tmp_path / "bundle"), tmp_path)
    bundle.source_dir = str(source)
    assert is_proven(run("source.grep", bundle, {"patterns": WEAK, "exts": [".swift", ".m"]}))


def test_cr01_tiny_tree_without_manifest_stays_visible(tmp_path):
    """CR-01 대조군: 앱 클래스 한두 개짜리 트리도 보이는 코드로 본다. 매니페스트와 대조되면 양호, 대조할 것이 없으면 보조 근거."""
    assert is_proven(grep(write_tree(tmp_path / "whole", {"resources/AndroidManifest.xml": manifest(), **MAIN})))
    assert is_support(grep(write_tree(tmp_path / "src", MAIN)))


# --- CR-02: 크로스 플랫폼 프레임워크, 크기 상한 ---------------------------------------------------

@pytest.mark.parametrize("name,files", [
    ("React Native", {"resources/assets/index.android.bundle": HERMES, "resources/lib/arm64-v8a/libhermes.so": b"\x7fELF"}),
    ("Flutter", {"resources/lib/arm64-v8a/libapp.so": b"\x7fELF", "resources/lib/arm64-v8a/libflutter.so": b"\x7fELF"}),
    ("Unity", {"resources/lib/arm64-v8a/libil2cpp.so": b"\x7fELF"}),
    (".NET", {"resources/lib/arm64-v8a/libmonodroid.so": b"\x7fELF"}),
], ids=["hermes", "flutter", "unity", "dotnet"])
def test_cr02_framework_logic_outside_the_row_is_review(tmp_path, name, files):
    """CR-02: 로직이 행이 읽지 못하는 코드(Hermes·Dart·IL2CPP·C#)에 있으면 미발견은 확인필요이고 프레임워크 이름을 밝힌다."""
    root = write_tree(tmp_path / "jadx", {**app_classes(), **files})
    result = grep(root)
    assert result.status == "review" and name in " ".join([result.summary, *result.evidence]), result.summary
    assert is_proven(grep(root, framework_neutral=True))             # 플랫폼 선언만 보는 행


def test_cr02_readable_scripts_that_were_searched_pass(tmp_path):
    """CR-02 대조군: JS 문법까지 다루는 패턴(script_patterns)으로 검색한 평문 JS(React Native 텍스트 번들, Cordova www)는 근거가 된다."""
    rn = write_tree(tmp_path / "rn", {**app_classes(), "resources/assets/index.android.bundle": "var a=1;function b(){return a}\n"})
    assert is_proven(grep(rn, exts=[".java", ".js"], script_patterns=True))
    assert grep(rn, exts=[".java"], script_patterns=True).status == "review"         # 스크립트를 읽지 않은 행
    www = write_tree(tmp_path / "www", {**app_classes(), "resources/assets/www/cordova.js": "var cordova={};\n",
                                       "resources/assets/www/js/index.js": "document.title='home';\n"})
    assert is_proven(grep(www, exts=[".java", ".js"], script_patterns=True))
    result = grep(www, patterns=[{"regex": "document\\.title", "desc": "제목"}], exts=[".java", ".js"])
    assert result.status == "fail" and any("index.js" in e for e in result.evidence)


def test_cr02_oversize_code_file_is_counted_and_reported(tmp_path):
    """CR-02: 크기 상한(MAX_FILE_BYTES)을 넘어 읽지 않은 코드 파일은 이름·크기를 밝히고 확인필요. 상한 이하는 양호."""
    big = f"class Big {{ /* {'x' * (sg.MAX_FILE_BYTES + 1000)} */ int MODE_WORLD_READABLE; }}\n"
    root = write_tree(tmp_path / "jadx", {**app_classes(), f"{APP}/Big.java": big})
    result = grep(root)
    text = " ".join([result.summary, *result.evidence])
    assert result.status == "review" and "Big.java" in text and "MB" in text, text
    # 에셋의 큰 JSON 데이터는 코드·설정이 아니므로 양호를 막지 않는다
    data = write_tree(tmp_path / "data", {**app_classes(), "resources/assets/cities.json": "[" + "1," * sg.MAX_FILE_BYTES + "1]"})
    assert is_proven(grep(data, exts=[".java", ".json"]))


def test_cr02_ios_binary_strings_with_flutter_logic_is_review(tmp_path):
    """CR-02: Flutter 앱의 실행파일 문자열 미발견은 확인필요, framework_neutral 행과 네이티브 앱은 양호."""
    app = make_clean_app(tmp_path / "a", name="Fl")
    write_tree(app, {"Frameworks/App.framework/App": clean_binary(seed="App"), "Frameworks/Flutter.framework/Flutter": clean_binary(seed="Flutter")})
    params = {"patterns": [{"regex": "kSecAttrAccessibleAlways", "desc": "상시 접근 키체인"}]}
    result = run("ios.binary_strings", target_for(app, tmp_path), params)
    assert result.status == "review" and "Flutter" in result.summary
    assert is_proven(run("ios.binary_strings", target_for(app, tmp_path), {**params, "framework_neutral": True}))
    assert is_proven(run("ios.binary_strings", target_for(make_clean_app(tmp_path / "b", name="Native"), tmp_path), params))


def test_cr02_platform_network_policy_does_not_cover_dart(tmp_path):
    """CR-02: Dart 통신은 usesCleartextTraffic·NSC·ATS 의 적용을 받지 않으므로 Flutter 앱에서는 보조 근거, 네이티브 앱은 양호."""
    xml = manifest(app_attrs='android:networkSecurityConfig="@xml/nsc"')
    policy = {"xml/nsc.xml": '<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>'}
    for name, sub, rules in (("manifest.cleartext", "a", manifest()), ("manifest.nsc", "b", xml)):
        native = decoded(tmp_path / sub, rules, policy)
        assert is_proven(run(name, native)), name
        write_tree(tmp_path / sub / "decoded", {"lib/arm64-v8a/libflutter.so": b"\x7fELF", "lib/arm64-v8a/libapp.so": b"\x7fELF"})
        result = run(name, native)
        assert is_support(result) and "Flutter" in " ".join(result.evidence) and item_status(result) is Status.REVIEW, name
    app = make_clean_app(tmp_path / "ios")
    assert is_proven(run("ios.plist_ats", target_for(app, tmp_path)))
    write_tree(app, {"Frameworks/Flutter.framework/Flutter": clean_binary(seed="Flutter")})
    assert is_support(run("ios.plist_ats", target_for(app, tmp_path)))


# --- CR-04·L01·EDB-02: secrets.scan ------------------------------------------------------------

def test_cr04_key_containers_and_unread_entries_are_review(tmp_path):
    """CR-04: 열 수 없는 키 컨테이너(.p12·.jks)와 크기 상한 초과 파일은 이름을 밝히고 확인필요."""
    root = write_tree(tmp_path / "jadx", {**app_classes(), "resources/assets/client.p12": b"\x30\x82\x01\x02" + bytes(64)})
    result = run("secrets.scan", android(root))
    assert result.status == "review" and "client.p12" in " ".join(result.evidence)
    from xraygun.checks import secrets
    limit = getattr(secrets, "MAX_ENTRY_BYTES")
    big = write_tree(tmp_path / "big", {**app_classes(), f"{APP}/Huge.java": b"class Huge {} //" + b"x" * (limit + 10)})
    result = run("secrets.scan", android(big))
    assert result.status == "review" and "Huge.java" in " ".join(result.evidence)


def test_cr04_zero_scanned_entries_is_review(tmp_path):
    """CR-04: 스캔한 파일·엔트리가 0개이면 미탐지가 아니라 확인필요."""
    root = write_tree(tmp_path / "empty", {"logo.png": b"\x89PNG"})
    assert run("secrets.scan", android(root)).status == "review"


@pytest.mark.parametrize("rel,body", [
    (".env", f"SLACK={SLACK}\n"), ("flutter_assets/.env", f"SLACK={SLACK}\n"), ("client.pem", "-----BEGIN PRIVATE KEY-----\nMIIEvfakefakefakefakefakefakefakefakefake\n"),
    ("main.jsbundle", f"var t='{SLACK}';"), ("config.xml", f"<widget><preference name='t' value='{SLACK}'/></widget>"),
    ("ko.lproj/Extra.strings", f'"t" = "{SLACK}";'), ("PlugIns/W.appex/W", clean_binary(extra_strings=[SLACK], seed="W")),
], ids=lambda v: v if isinstance(v, str) and len(v) < 30 and "=" not in v else "")
def test_cr04_text_files_and_extension_binaries_are_opened(tmp_path, rel, body):
    """CR-04: 번들의 .env·.pem·JS 번들·설정 파일과 앱 확장 실행파일을 열어 평문 키를 찾는다."""
    app = make_clean_app(tmp_path)
    write_tree(app, {rel: body})
    if ".appex" in rel:
        write_plist(app / "PlugIns" / "W.appex" / "Info.plist", {"CFBundleIdentifier": "com.example.clean.w", "CFBundleExecutable": "W"})
    result = run("secrets.scan", target_for(app, tmp_path))
    assert result.status == "fail" and any(rel in e for e in result.evidence), result.summary


def test_cr04_encrypted_executable_is_review_and_clean_bundle_passes(tmp_path):
    """CR-04: FairPlay 암호화 실행파일은 문자열을 볼 수 없으므로 확인필요, 복호화된 깨끗한 번들은 양호."""
    locked = make_clean_app(tmp_path / "a", binary=clean_binary(cryptid=1))
    result = run("secrets.scan", target_for(locked, tmp_path))
    assert result.status == "review" and "CleanApp" in " ".join(result.evidence)
    assert is_support(run("secrets.scan", target_for(make_clean_app(tmp_path / "b"), tmp_path)))


def test_cr04_apk_without_decompiled_source_is_supporting_evidence_only(tmp_path):
    """CR-04: APK 만 훑은 미탐지는 보조 근거. 항목은 확정 근거가 없으면 확인필요."""
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("assets/config.json", '{"theme": "light"}')
    result = run("secrets.scan", Target(platform="android", package=PKG, apk=str(apk)))
    assert result.status == "review" or is_support(result), result.summary
    assert item_status(result) is Status.REVIEW


@pytest.mark.parametrize("name,value", [("OpenAI", OPENAI_KEY), ("Anthropic", ANTHROPIC_KEY), ("Hugging Face", HF_TOKEN)])
def test_l01_llm_service_keys_are_reported(tmp_path, name, value):
    """L01: 변수 이름과 무관하게 LLM 서비스 키 형식의 리터럴을 취약으로 보고. 짧은 접두사 문자열은 제외."""
    root = write_tree(tmp_path / "jadx", {**app_classes(), f"{APP}/Chat.java": f'class Chat {{ String c = "{value}"; }}\n'})
    result = run("secrets.scan", android(root))
    assert result.status == "fail" and any(name in e and value in e for e in result.evidence)
    plain = write_tree(tmp_path / "plain", {**app_classes(), f"{APP}/Chat.java": f'class Chat {{ String c = "{value[:12]}"; }}\n'})
    assert is_support(run("secrets.scan", android(plain)))


@pytest.mark.parametrize("rel,code", [
    (f"{APP}/Db.java", 'SQLiteDatabase.openOrCreateDatabase(path, "fixture-Pass-01", null);'),
    (f"{APP}/Db.java", 'new SupportFactory(SQLiteDatabase.getBytes("fixture-Pass-01".toCharArray()));'),
    (f"{APP}/Db.java", 'helper.getWritableDatabase("fixture-Pass-01");'),
    (f"{APP}/Db.java", 'db.execSQL("PRAGMA key = \'fixture-Pass-01\'");'),
    (f"{APP}/Keys.java", 'static final String DB_KEY = "Zq8kfixtureLm29";'),
    ("smali/com/example/fake/Db.smali", '    const-string v2, "fixture-Pass-01"\n\n    invoke-virtual {p0, v2}, '
     "Lnet/sqlcipher/database/SQLiteOpenHelper;->getWritableDatabase(Ljava/lang/String;)Lnet/sqlcipher/database/SQLiteDatabase;"),
], ids=["open", "factory", "writable", "pragma", "constant", "smali"])
def test_edb02_literal_database_key_is_reported(tmp_path, rel, code):
    """EDB-02: DB 암호화 API 에 넘긴 상수 문자열은 하드코딩 DB 암호화 키로 취약."""
    root = write_tree(tmp_path / "jadx", {**app_classes(), rel: code + "\n"})
    result = run("secrets.scan", android(root))
    assert result.status == "fail" and any(re.search("fixture(-Pass-01|Lm29)", e) and "DB 암호화 키" in e for e in result.evidence), result.summary


def test_edb02_undecidable_constant_is_review(tmp_path):
    """EDB-02: 암호인지 저장 키 이름인지 정할 수 없는 DB_KEY 상수는 확인필요, 저장 키 이름 형태(db_key)는 양호."""
    def scan(sub: str, value: str):
        body = f'class Keys {{ static final String DB_KEY = "{value}"; }}\n'
        return run("secrets.scan", android(write_tree(tmp_path / sub, {**app_classes(), f"{APP}/Keys.java": body})))

    result = scan("a", "fixture-Pass-01")
    assert result.status == "review" and "Keys.java" in " ".join(result.evidence)
    assert is_support(scan("b", "db_key"))


def test_edb02_control_runtime_key_is_not_reported(tmp_path):
    """EDB-02 대조군: 실행 중 얻은 키(Keystore·변수)와 자리표시 문자열은 탐지하지 않는다."""
    code = ("class Db {\n  byte[] key = store.unwrap(alias);\n  Object a = new SupportFactory(key);\n"
            "  Object b = helper.getWritableDatabase(passphrase);\n  void c() { db.rawExecSQL(\"PRAGMA cipher_version\"); }\n}\n")
    assert is_support(run("secrets.scan", android(write_tree(tmp_path / "jadx", {**app_classes(), f"{APP}/Db.java": code}))))


# --- CR-05: 라이브러리에만 있는 구현 흔적 ----------------------------------------------------------

def test_cr05_library_only_hits_do_not_prove_the_app_uses_it(tmp_path):
    """CR-05: match_is_pass 의 일치가 라이브러리 패키지에만 있으면 미발견과 같은 상태이고 일치 줄은 증적에 남긴다."""
    lib = {"sources/okhttp3/CertificatePinner.java": "package okhttp3;\npublic final class CertificatePinner {}\n"}
    root = write_tree(tmp_path / "lib", {**app_classes(), **lib})
    result = grep(root, PINNER, mode="match_is_pass")
    assert result.status == "review" and "라이브러리 코드에만" in result.summary
    assert any("okhttp3/CertificatePinner.java" in e for e in result.evidence)
    assert grep(root, PINNER, mode="match_is_pass", absent_status="fail").status == "fail"


@pytest.mark.parametrize("rel,proven", [(f"{APP}/Net.java", True), ("sources/kr/co/unknown/Net.java", False), ("resources/res/xml/net.xml", True)],
                         ids=["app", "unknown-package", "non-code"])
def test_cr05_control_app_hits_still_pass(tmp_path, rel, proven):
    """CR-05 대조군: 앱 패키지와 앱의 비코드 파일의 일치는 양호. 주인을 알 수 없는 패키지의 일치는 보조 근거."""
    root = write_tree(tmp_path / "app", {**app_classes(), rel: "class Net { Object p = new CertificatePinner.Builder(); }\n",
                                         "sources/okhttp3/CertificatePinner.java": "package okhttp3; class CertificatePinner {}\n"})
    result = grep(root, PINNER, mode="match_is_pass", exts=[".java", ".xml"])
    assert (is_proven(result) if proven else is_support(result)) and rel in result.evidence[0]


def test_cr05_ios_hits_in_embedded_frameworks_only(tmp_path):
    """CR-05: iOS 문자열이 외부 프레임워크에만 있으면 미발견과 같은 상태. 실행파일·앱 확장·자체 모듈에 있어도 정적 링크된 SDK 와
    구분되지 않으므로 보조 근거."""
    def status(sub: str, label: str, bundle_id: str) -> object:
        app = make_clean_app(tmp_path / sub, binary=clean_binary(extra_strings=["TrustKitPin"] if label == "main" else []))
        if label != "main":
            write_tree(app, {f"{label}/Mod": clean_binary(extra_strings=["TrustKitPin"], seed="Mod")})
            write_plist(app / label / "Info.plist", {"CFBundleIdentifier": bundle_id, "CFBundleExecutable": "Mod"})
        return run("ios.binary_strings", target_for(app, tmp_path), {"mode": "match_is_pass", "patterns": [{"regex": "TrustKitPin", "desc": "피닝"}]})

    vendor = status("v", "Frameworks/Mod.framework", "org.vendor.mod")
    assert vendor.status == "review" and "내장 프레임워크에만" in vendor.summary and any("Mod.framework/Mod" in e for e in vendor.evidence)
    assert is_support(status("m", "main", ""))
    assert is_support(status("x", "PlugIns/Mod.appex", "com.example.clean.mod"))
    assert is_support(status("o", "Frameworks/Mod.framework", "com.example.clean.core"))


# --- A1·A2·A8: 백업 -------------------------------------------------------------------------------

ALL_DOMAINS = "".join(f'<exclude domain="{d}"/>' for d in ("root", "file", "database", "sharedpref", "external"))


def backup(tmp_path: Path, rules: str | None = None, **kw):
    attrs = f'android:allowBackup="{kw.pop("allow", "false")}"' + (' android:dataExtractionRules="@xml/rules"' if rules is not None else "")
    attrs += kw.pop("extra", "")
    res = {"xml/rules.xml": f"<data-extraction-rules>{rules}</data-extraction-rules>"} if rules is not None else {}
    return run("manifest.allow_backup", decoded(tmp_path, manifest(app_attrs=attrs, **kw), {**res}))


def test_a1_allow_backup_false_does_not_stop_device_transfer_on_31(tmp_path):
    """A1: targetSdk 31 이상·미확인은 allowBackup=false 만으로 기기 간 전송이 막히지 않으므로 확인필요, 30 이하는 양호."""
    for i, sdk in enumerate((31, 36, None)):
        result = backup(tmp_path / str(i), target_sdk=sdk)
        text = " ".join([result.summary, *result.evidence])
        assert result.status == "review" and "기기 간 전송" in result.summary and "device-transfer" in text, text
        assert "cloud-backup" in text and "차단" in text
    result = backup(tmp_path / "old", target_sdk=30)
    assert is_proven(result) and "targetSdk 30" in result.summary


@pytest.mark.parametrize("rules,expected", [
    (f"<cloud-backup>{ALL_DOMAINS}</cloud-backup>", "섹션 미선언"),
    ("<device-transfer/>", "규칙 없음"),
    ('<device-transfer><exclude domain="sharedpref" path="auth.xml"/></device-transfer>', "exclude 1개"),
    ('<device-transfer><exclude domain="root"/></device-transfer>', "sharedpref"),
    ('<device-transfer><include domain="file" path="public/"/></device-transfer>', "include 1개"),
], ids=["cloud-only", "empty", "one-file", "root-only", "include"])
def test_a2_each_section_is_evaluated_on_its_own(tmp_path, rules, expected):
    """A2: 섹션별로 판정한다. device-transfer 가 없거나 일부만 제외하면 무엇이 허용되는지 밝히고 확인필요."""
    result = backup(tmp_path, rules)
    line = next(e for e in result.evidence if e.startswith("device-transfer("))
    assert result.status == "review" and expected in line, result.evidence
    assert any(e.startswith("cloud-backup(") for e in result.evidence)


def test_a2_control_device_transfer_fully_excluded_passes(tmp_path):
    """A2 대조군: device-transfer 가 모든 도메인을 제외하면 targetSdk 31 이상도 양호. 다른 플랫폼 전송의 선언 내용은 증적에 남긴다."""
    result = backup(tmp_path, f"<device-transfer>{ALL_DOMAINS}</device-transfer>", target_sdk=36)
    assert is_proven(result) and "device-transfer" in result.summary
    cross = backup(tmp_path / "c", f'<device-transfer>{ALL_DOMAINS}</device-transfer><cross-platform-transfer platform="ios">'
                                   '<include domain="file" path="shared/"/></cross-platform-transfer>', target_sdk=36)
    assert any(e.startswith("cross-platform-transfer[ios]") and "include 1개" in e for e in cross.evidence)


def test_a2_debuggable_app_remains_open_to_adb_backup(tmp_path):
    """A2: targetSdk 31 이상 debuggable 앱은 allowBackup=false 여도 adb backup 대상이므로 양호가 아니다."""
    result = backup(tmp_path, f"<device-transfer>{ALL_DOMAINS}</device-transfer>", extra=' android:debuggable="true"')
    assert result.status == "review" and "adb backup" in result.summary


def test_a8_wording_follows_target_sdk(tmp_path):
    """A8: targetSdk 31 이상 비디버그 앱에는 adb backup 추출 가능이라고 쓰지 않고, 30 이하·debuggable 앱에만 쓴다."""
    modern = backup(tmp_path / "a", allow="true", target_sdk=34)
    assert modern.status == "fail" and "adb backup" not in modern.summary and "기기 간 전송" in modern.summary
    assert any(e.startswith("adb backup:") and "비대상" in e for e in modern.evidence)
    legacy = backup(tmp_path / "b", allow="true", target_sdk=29)
    assert legacy.status == "fail" and "adb backup" in legacy.summary and "기기 간 전송" not in legacy.summary
    debug = backup(tmp_path / "c", allow="true", target_sdk=34, extra=' android:debuggable="true"')
    assert debug.status == "fail" and "adb backup" in debug.summary


# --- A01·NETWORK-06: Network Security Config --------------------------------------------------------

BASE = '<base-config cleartextTrafficPermitted="false">{}<trust-anchors><certificates src="system"/></trust-anchors></base-config>'
PIN = ('<domain-config><domain>api.example.com</domain><pin-set expiration="2099-01-01">'
       '<pin digest="SHA-256">AAAA</pin><pin digest="SHA-256">BBBB</pin></pin-set></domain-config>')


def nsc(tmp_path: Path, xml: str, *, item: str = "NETWORK-01", target_sdk: int | None = 37, hosts: tuple[str, ...] = ()):
    t = decoded(tmp_path, manifest(app_attrs='android:networkSecurityConfig="@xml/nsc"', target_sdk=target_sdk),
                {"xml/nsc.xml": f"<network-security-config>{xml}</network-security-config>"})
    t.api_hosts = list(hosts)
    return run("manifest.nsc", t, item=item)


@pytest.mark.parametrize("element,name", [('<certificateTransparency enabled="false"/>', "인증서 투명성"),
                                          ('<domainEncryption mode="disabled"/>', "ECH")], ids=["ct", "ech"])
def test_a01_explicit_opt_out_is_review_and_named(tmp_path, element, name):
    """A01: 인증서 투명성(CT)·ECH 를 명시적으로 끈 설정은 확인필요이고 증적에 요소 이름을 남긴다."""
    result = nsc(tmp_path, BASE.format(element))
    assert result.status == "review" and name in result.summary
    assert any(element[1:].split()[0] in e for e in result.evidence)
    assert is_proven(nsc(tmp_path / "on", BASE.format('<certificateTransparency enabled="true"/>')))
    assert is_proven(nsc(tmp_path / "none", BASE.format("")))


def test_nsc_problem_of_another_item_is_neither_a_weakness_nor_a_proof(tmp_path):
    """NSC 의 문제는 그 약점을 묻는 항목에서만 취약이다. 나머지 항목은 피닝이 앱 호스트를 덮어도 양호로 두지 않는다."""
    cleartext = '<domain-config cleartextTrafficPermitted="true"><domain>ads.example.net</domain></domain-config>'
    user_ca = '<base-config cleartextTrafficPermitted="false"><trust-anchors><certificates src="system"/><certificates src="user"/></trust-anchors></base-config>'
    expired = PIN.replace("2099-01-01", "2020-01-01")
    cases = {"cleartext": (BASE.format("") + cleartext + PIN, "NETWORK-01", "cleartextTrafficPermitted"),
             "user-ca": (user_ca + PIN, "NETWORK-05", "사용자 CA"), "expired": (BASE.format("") + expired, "NETWORK-06", "pin-set 만료")}
    for name, (xml, owner, words) in cases.items():
        for item in ("NETWORK-01", "NETWORK-05", "NETWORK-06"):
            result = nsc(tmp_path / f"{name}-{item}", xml, item=item, hosts=("api.example.com",))
            assert result.status == ("fail" if item == owner else "review") and words in result.summary, (name, item, result.summary)
    both = nsc(tmp_path / "both", user_ca.replace('Permitted="false"', 'Permitted="true"'), item="NETWORK-05")
    assert both.status == "fail" and "사용자 CA" in both.summary


def test_nsc_problem_of_another_item_does_not_hide_the_doubt_of_this_item(tmp_path):
    """다른 항목의 NSC 문제가 있어도 이 항목의 확인 사유(플랫폼 기본값, 미해석 값, 피닝 무시 앵커)를 요약에 남긴다."""
    user = '<trust-anchors><certificates src="system"/><certificates src="user"/></trust-anchors>'
    host = "<domain>api.example.com</domain>"
    override = PIN.replace("<pin-set", user.replace('src="user"', 'src="user" overridePins="true"') + "<pin-set", 1)
    empty = PIN.replace('<pin digest="SHA-256">AAAA</pin><pin digest="SHA-256">BBBB</pin>', "")
    local = '<domain-config cleartextTrafficPermitted="true"><domain>localhost</domain></domain-config>'
    cases = [("NETWORK-01", f"<base-config>{user}</base-config>", None, "평문 통신 기본 허용"),
             ("NETWORK-01", f'<base-config cleartextTrafficPermitted="@bool/ct">{user}</base-config>', 35, "미해석"),
             ("NETWORK-05", '<base-config cleartextTrafficPermitted="true"/>', 23, "사용자 CA 기본 신뢰"),
             ("NETWORK-06", BASE.format("") + override, 35, "overridePins=true"),
             ("NETWORK-06", BASE.format("") + local + empty, 35, "피닝 미적용")]
    for n, (item, xml, sdk, words) in enumerate(cases):
        result = nsc(tmp_path / str(n), xml, item=item, target_sdk=sdk, hosts=("api.example.com",))
        assert result.status == "review" and words in result.summary and "약점이 아닌" not in result.summary, (item, result.summary)
    assert host in PIN or "api.example.com" in PIN
    # 이 항목과 무관한 사유는 이 항목의 확인 사유로 적지 않는다
    other = nsc(tmp_path / "other", f"<base-config>{user}</base-config>" + PIN, item="NETWORK-06", target_sdk=27, hosts=("api.example.com",))
    assert other.status == "review" and "이 항목의 약점이 아닌 NSC 문제" in other.summary


def test_a01_network06_without_pin_set_is_supporting_only(tmp_path):
    """A01: 피닝 항목(NETWORK-06)에서 pin-set 없는 NSC 는 보조 근거. 단독이면 항목은 확인필요, 앱 API 호스트의 피닝 근거가 있으면 양호."""
    result = nsc(tmp_path, BASE.format(""), item="NETWORK-06")
    assert is_support(result) and "pin-set 없음" in result.summary
    assert item_status(result) is Status.REVIEW
    pinned = nsc(tmp_path / "pin", BASE.format("") + PIN, item="NETWORK-06", hosts=("api.example.com",))
    assert is_proven(pinned) and item_status(result, pinned) is Status.PASS
    assert is_proven(nsc(tmp_path / "other", BASE.format(""), item="NETWORK-05"))


def test_a01_network06_empty_or_overridden_pins_are_review(tmp_path):
    """A01: pin 값이 없는 pin-set 과 pin-set 을 무시하는 앵커(overridePins)는 피닝 근거가 아니다."""
    empty = PIN.replace('<pin digest="SHA-256">AAAA</pin><pin digest="SHA-256">BBBB</pin>', "")
    assert nsc(tmp_path / "a", BASE.format("") + empty, item="NETWORK-06").status == "review"
    override = BASE.format("").replace('src="system"', 'src="system" overridePins="true"') + PIN
    assert nsc(tmp_path / "b", override, item="NETWORK-06").status == "review"


@pytest.mark.parametrize("xml,sdk", [
    ("<base-config><trust-anchors><certificates src=\"system\"/></trust-anchors></base-config>", None),
    ('<base-config cleartextTrafficPermitted="false"/>', 23),
    ('<base-config cleartextTrafficPermitted="@bool/clear"/>', 34),
], ids=["cleartext-default-unknown", "user-ca-default-23", "bool-reference"])
def test_audit_nsc_platform_defaults_are_not_assumed_safe(tmp_path, xml, sdk):
    """AUDIT: 값이 생략되어 플랫폼 기본값(평문 허용·사용자 CA 신뢰)이 적용될 수 있거나 참조 값을 모르면 확인필요."""
    assert nsc(tmp_path, xml, target_sdk=sdk).status == "review"


# --- AUDIT: 매니페스트 ------------------------------------------------------------------------------

def test_audit_unresolved_boolean_reference_is_review_and_resolved_value_is_used(tmp_path):
    """AUDIT: @bool 참조를 해석하지 못하면 false 로 보지 않고 확인필요, res/values 에 값이 있으면 그 값으로 판정."""
    xml = manifest(app_attrs='android:debuggable="@bool/dbg" android:usesCleartextTraffic="@bool/clear" android:allowBackup="@bool/bak"', target_sdk=30)
    for name in ("manifest.debuggable", "manifest.cleartext", "manifest.allow_backup"):
        result = run(name, decoded(tmp_path / "a", xml))
        assert result.status == "review" and "@bool/" in result.summary, (name, result.summary)
        off = decoded(tmp_path / "b", xml, {"values/bools.xml": '<resources><bool name="dbg">false</bool><bool name="clear">false</bool><bool name="bak">false</bool></resources>'})
        assert is_proven(run(name, off)), name
        on = decoded(tmp_path / "c", xml, {"values/bools.xml": '<resources><bool name="dbg">true</bool><bool name="clear">true</bool><bool name="bak">true</bool></resources>'})
        assert run(name, on).status == "fail", name


def test_audit_unresolved_exported_value_is_review(tmp_path):
    """AUDIT: exported 값이 해석되지 않은 컴포넌트가 있으면 노출 컴포넌트 없음으로 단정하지 않는다."""
    result = run("manifest.exported", decoded(tmp_path, manifest(body='<service android:name=".Sync" android:exported="@bool/exp"/>')))
    assert result.status == "review" and any(".Sync" in e for e in result.evidence)


ABSENCE_PLUGINS = ["manifest.exported", "manifest.permissions", "manifest.deeplinks", "manifest.fileprovider"]


@pytest.mark.parametrize("name", ABSENCE_PLUGINS)
def test_audit_partial_manifest_absence_is_review(tmp_path, name):
    """AUDIT: 병합 전 소스 매니페스트, split APK 매니페스트, <application> 없는 매니페스트의 선언 없음은 확인필요."""
    source = write_tree(tmp_path / "proj", {"app/src/main/AndroidManifest.xml": manifest()})
    split = decoded(tmp_path / "s", manifest(root_attrs='split="config.arm64_v8a"'))
    bare = decoded(tmp_path / "n", f'<manifest {NS} package="{PKG}"/>')
    for t in (Target(platform="android", package=PKG, manifest=str(source / "app/src/main/AndroidManifest.xml")), split, bare):
        assert run(name, t).status == "review", (name, t.manifest)
    whole = decoded(tmp_path / "w", manifest())
    whole.source_dir = str(tmp_path / "w" / "decoded")
    whole = run(name, whole)
    assert is_proven(whole) and whole.evidence, name


def test_audit_debuggable_unknown_in_source_manifest_is_review(tmp_path):
    """AUDIT: debuggable 은 빌드 유형이 정하므로 병합 전 매니페스트의 미지정은 확인필요, 빌드 결과물의 미지정은 양호."""
    source = write_tree(tmp_path / "proj", {"app/src/main/AndroidManifest.xml": manifest()})
    assert run("manifest.debuggable", Target(platform="android", package=PKG, manifest=str(source / "app/src/main/AndroidManifest.xml"))).status == "review"
    assert is_proven(run("manifest.debuggable", decoded(tmp_path, manifest())))


def test_audit_fileprovider_empty_paths_and_unmarked_subclass_are_review(tmp_path):
    """AUDIT: 해석된 경로가 0개이거나 알 수 없는 태그뿐인 경로 파일, 경로를 생성자로 정한 하위 클래스 후보는 확인필요."""
    provider = ('<provider android:name="androidx.core.content.FileProvider" android:authorities="x" android:exported="false" android:grantUriPermissions="true">'
                '<meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:resource="@xml/paths"/></provider>')
    for i, body in enumerate(("<paths/>", '<paths><all-path name="a" path="x/"/></paths>')):
        assert run("manifest.fileprovider", decoded(tmp_path / str(i), manifest(body=provider), {"xml/paths.xml": body})).status == "review"
    subclass = '<provider android:name=".ShareProvider" android:authorities="x" android:exported="false" android:grantUriPermissions="true"/>'
    result = run("manifest.fileprovider", decoded(tmp_path / "s", manifest(body=subclass)))
    assert result.status == "review" and "ShareProvider" in " ".join(result.evidence)
    narrow = decoded(tmp_path / "ok", manifest(body=provider), {"xml/paths.xml": '<paths><cache-path name="c" path="share/"/></paths>'})
    assert is_proven(run("manifest.fileprovider", narrow))


# --- AUDIT: iOS -------------------------------------------------------------------------------------

def with_extension(app: Path, *, binary: bytes | None = None, info: bool = True) -> Path:
    ext = app / "PlugIns" / "Share.appex"
    ext.mkdir(parents=True)
    if info:
        write_plist(ext / "Info.plist", {"CFBundleIdentifier": "com.example.clean.share", "CFBundleExecutable": "Share"})
    if binary is not None:
        (ext / "Share").write_bytes(binary)
    return app


def test_audit_ios_extension_that_could_not_be_checked_is_review(tmp_path):
    """AUDIT: 실행파일이 없거나 해석되지 않는 앱 확장이 있으면 보호 옵션·문자열·entitlements 를 양호로 두지 않는다."""
    strings = {"patterns": [{"regex": "kSecAttrAccessibleAlways", "desc": "상시 접근 키체인"}]}
    for i, binary in enumerate((None, b"not a mach-o")):
        t = target_for(with_extension(make_clean_app(tmp_path / str(i)), binary=binary), tmp_path)
        result = run("ios.binary_protections", t)
        assert result.status == "review" and "Share" in result.summary, result.summary
        result = run("ios.entitlements", t, {"check": "get-task-allow"})
        assert result.status == "review" and "Share.appex" in result.summary
    assert run("ios.binary_strings", target_for(with_extension(make_clean_app(tmp_path / "s")), tmp_path), strings).status == "review"
    clean = target_for(with_extension(make_clean_app(tmp_path / "ok"), binary=clean_binary(seed="Share")), tmp_path)
    assert is_proven(run("ios.binary_protections", clean)) and is_proven(run("ios.binary_strings", clean, strings))


def test_audit_ios_encrypted_secondary_binary_is_review(tmp_path):
    """AUDIT: 점검 범위의 앱 확장·프레임워크가 FairPlay 암호화이면 문자열 미발견은 확인필요."""
    t = target_for(with_extension(make_clean_app(tmp_path), binary=clean_binary(seed="Share", cryptid=1)), tmp_path)
    params = {"patterns": [{"regex": "kSecAttrAccessibleAlways", "desc": "상시 접근 키체인"}]}
    result = run("ios.binary_strings", t, params)
    assert result.status == "review" and any("FairPlay" in e and "Share" in e for e in result.evidence)
    assert is_proven(run("ios.binary_strings", t, {**params, "scope": "main"}))


@pytest.mark.parametrize("value", ["YES", {"NSExceptionDomains": {"api.example.com": "YES"}},
                                   {"NSExceptionDomains": {"api.example.com": {"NSExceptionMinimumTLSVersion": "1.0"}}}],
                         ids=["not-a-dict", "domain-not-a-dict", "unknown-tls"])
def test_audit_ios_malformed_ats_is_review(tmp_path, value):
    """AUDIT: 해석하지 못한 ATS 설정은 설정 없음과 다르므로 확인필요."""
    app = make_clean_app(tmp_path, info_extra={"NSAppTransportSecurity": value})
    assert run("ios.plist_ats", target_for(app, tmp_path)).status == "review"
    assert is_proven(run("ios.plist_ats", target_for(make_clean_app(tmp_path / "ok"), tmp_path)))


def test_audit_ios_url_entry_points_need_entitlements(tmp_path):
    """AUDIT: entitlements 를 얻지 못하면 Universal Links 유무를 알 수 없으므로 진입점 없음으로 단정하지 않는다."""
    result = run("ios.plist_url_schemes", target_for(make_clean_app(tmp_path / "a", profile=False), tmp_path))
    assert result.status == "review" and "entitlements" in result.summary
    assert is_proven(run("ios.plist_url_schemes", target_for(make_clean_app(tmp_path / "b"), tmp_path)))


def test_audit_ios_data_protection_from_profile_only_is_supporting(tmp_path):
    """AUDIT: 프로비저닝 프로파일의 데이터 보호 값은 허용 범위이므로 보조 근거, 코드서명 entitlements 의 값은 확정 근거."""
    app = make_clean_app(tmp_path, entitlements=CLEAN_ENTITLEMENTS)
    result = run("ios.entitlements", target_for(app, tmp_path), {"check": "data-protection"})
    assert is_support(result) and item_status(result) is Status.REVIEW
    signed = target_for(app, tmp_path, extra={"entitlements": dict(CLEAN_ENTITLEMENTS)})
    assert is_proven(run("ios.entitlements", signed, {"check": "data-protection"}))


# --- AUDIT: SCA·TLS -----------------------------------------------------------------------------------

class _Response:
    status_code = 200

    def __init__(self, count: int):
        self.count = count

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return {"results": [{} for _ in range(self.count)]}


def test_audit_sca_needs_a_complete_and_queryable_inventory(monkeypatch, tmp_path):
    """AUDIT: 조회하지 못한 컴포넌트는 확인필요, 직접 의존성 선언만 있으면 보조 근거, 잠금 파일 전체를 조회하면 양호."""
    monkeypatch.setattr(httpx, "post", lambda url, json=None, timeout=None, **kw: _Response(len(json["queries"])))
    monkeypatch.setattr("xraygun.checks.sca.osv_tls_context", lambda: True)          # 이 PC 의 인증서 목록과 무관하게 실행
    gradle = "dependencies {\n    implementation 'com.example.lib:core:1.2.3'\n}\n"
    lock = "com.example.lib:core:1.2.3=releaseRuntimeClasspath\ncom.example.lib:net:2.0.0=releaseRuntimeClasspath\n"
    pods = "PODS:\n  - ExamplePod (1.0.0)\n\nDEPENDENCIES:\n  - ExamplePod\n"
    direct = run("sca.osv", android(write_tree(tmp_path / "direct", {"build.gradle": gradle})))
    assert is_support(direct) and "잠금 파일 없음" in direct.summary and item_status(direct) is Status.REVIEW
    assert is_proven(run("sca.osv", android(write_tree(tmp_path / "locked", {"build.gradle": gradle, "gradle.lockfile": lock}))))
    mixed = run("sca.osv", android(write_tree(tmp_path / "mixed", {"gradle.lockfile": lock, "Podfile.lock": pods})))
    assert mixed.status == "review" and "조회 제외" in mixed.summary
    broken = run("sca.osv", android(write_tree(tmp_path / "broken", {"gradle.lockfile": lock, "Package.resolved": "{ truncated"})))
    assert broken.status == "review" and any("Package.resolved" in e for e in broken.evidence)


@pytest.mark.parametrize("via,proven", [("127.0.0.1:8080", False), (None, True)], ids=["proxy", "direct"])
def test_audit_tls_scan_through_a_proxy_is_supporting(monkeypatch, via, proven):
    """AUDIT: 프록시를 거친 TLS 결과는 프록시 설정일 수 있으므로 보조 근거, 직접 연결한 결과는 양호."""
    monkeypatch.setattr(net, "cert_info", lambda host, port, timeout=5.0: {
        "version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "subject": host, "issuer": "Example CA", "san": [host],
        "not_after": "Dec  1 00:00:00 2099 GMT", "days_left": 900, "via": via})
    monkeypatch.setattr(net, "probe_version", lambda host, port, ver, timeout=5.0: (net.REJECTED, "서버 거부"))
    result = run("net.tls_scan", Target(platform="android", package=PKG, api_hosts=["api.example.com"]))
    assert (is_proven(result) if proven else is_support(result)), result.summary
    assert item_status(result) is (Status.PASS if proven else Status.REVIEW)


# --- 재검토(R01–R19): 과잉 확인필요·오탐과 남은 근거 부족 양호 ----------------------------------------------

AXML = b"\x03\x00\x08\x00" + bytes(60)                             # 컴파일된 AndroidManifest.xml 의 머리
MAIN = {f"{APP}/MainActivity.java": f"package {PKG};\npublic class MainActivity {{}}\n"}
DB_KEY = "Zq8kLm29VbTr"                                            # 지어낸 DB 키


def secrets(root: Path, **kw):
    return run("secrets.scan", android(root, **kw))


def source(tmp_path: Path, code: str, name: str = "Store.java") -> Path:
    """정상 앱 트리에 소스 파일 하나를 더한 것."""
    return write_tree(tmp_path / "jadx", {"resources/AndroidManifest.xml": manifest(), **MAIN, f"{APP}/{name}": code})


def test_r01_apktool_original_copy_is_not_an_unread_file(tmp_path):
    """R01: apktool 이 original/ 에 남기는 이진 매니페스트는 디코딩본이 있으므로 미확인 파일이 아니다. 디코딩본이 없으면 확인필요."""
    smali = {f"smali/com/example/fake/{n}.smali": f".class public Lcom/example/fake/{n};\n" for n in ("MainActivity", "Cart")}
    single = write_tree(tmp_path / "single", {"AndroidManifest.xml": manifest(), "apktool.yml": "version: 2.9.3\n",
                                              "original/AndroidManifest.xml": AXML, **smali})
    assert is_proven(grep(single, smali_patterns=True))
    split = write_tree(tmp_path / "split", {"apktool_base/AndroidManifest.xml": manifest(), "apktool_base/original/AndroidManifest.xml": AXML,
                                            **{f"jadx_base/{k}": v for k, v in MAIN.items()}})           # xraygun pull --decompile 배치
    assert is_proven(run("source.grep", android(split, manifest=str(split / "apktool_base/AndroidManifest.xml")), {"patterns": WEAK}))
    layouts = write_tree(tmp_path / "assets", {"AndroidManifest.xml": manifest(), "assets/sdk/layout.xml": AXML, **smali})
    assert is_proven(grep(layouts, smali_patterns=True))
    for i, rel in enumerate(("original/AndroidManifest.xml", "res/xml/network.xml")):
        result = grep(write_tree(tmp_path / f"raw{i}", {**smali, rel: AXML}), smali_patterns=True)
        assert result.status == "review" and rel in " ".join(result.evidence)


@pytest.mark.parametrize("code", [
    'static final String DB_KEY = "dbKey";', 'static final String DATABASE_KEY = "databaseKey";', 'const val PREF_DB_PASSWORD = "dbPassword"',
    'static final String REALM_KEY = "realmKey";', 'val DB_KEY = "com.example.fake.dbKey"', 'static let dbKey = "DBEncryptionKey"',
    'String DB_KEY = "acme_db_key";', 'String DB_KEY = "dbKeyV2";', 'const errors = {dbPassword: "Database password is required"}',
    'String TMDB_KEY = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";',
])
def test_r02_storage_names_are_not_database_keys(tmp_path, code):
    """R02: Keystore 로 감싼 키를 저장하는 이름(dbKey 등)·안내 문구·다른 서비스의 키 이름은 DB 암호화 키가 아니다."""
    assert is_support(secrets(source(tmp_path, f"class Store {{\n    {code}\n}}\n")))


def test_r02_labels_in_resources_and_real_values(tmp_path):
    """R02: 문자열 리소스의 화면 문구는 대상이 아니고, 숫자·기호가 섞인 값은 취약, 이름인지 약한 암호인지 모를 값은 확인필요."""
    labels = '<resources><string name="db_password">Passwort</string><string name="database_password">비밀번호</string></resources>'
    assert is_support(secrets(write_tree(source(tmp_path / "a", "class A {}"), {"resources/res/values/strings.xml": labels})))
    stored = f'<resources><string name="db_password">{DB_KEY}</string></resources>'
    assert secrets(write_tree(source(tmp_path / "b", "class A {}"), {"resources/res/values/strings.xml": stored})).status == "fail"
    for i, value in enumerate((DB_KEY, "open!sesame", "0f1e2d3c4b5a6978", "password123")):
        result = secrets(source(tmp_path / f"v{i}", f'class A {{\n    String DB_KEY = "{value}";\n}}\n'))
        assert result.status == "fail" and value in " ".join(result.evidence)
    for i, value in enumerate(("mysecretpassword", "OpenSesame")):
        assert secrets(source(tmp_path / f"w{i}", f'class A {{\n    String DB_PASSWORD = "{value}";\n}}\n')).status == "review"


def test_r03_localized_labels_are_not_secrets(tmp_path):
    """R03: 비밀번호 안내 문구의 번역(.strings, resources, i18n json)은 시크릿이 아니다. 같은 자리의 키 값은 취약."""
    app = make_clean_app(tmp_path / "ios")
    write_tree(app, {"ja.lproj/Localizable.strings": '"password_rule" = "パスワードは8文字以上で入力してください";\n'.encode("utf-16"),
                     "zh-Hans.lproj/Localizable.strings": '"password_rule" = "请输入8到16位数字和字母组合的密码";\n',
                     "ko.lproj/Localizable.strings": '"password_rule" = "비밀번호는8자이상입력하세요";\n',
                     "de.lproj/Localizable.strings": '"password_reset" = "Passwortwiederherstellung";\n"token_error" = "Überprüfung-fehlgeschlagen";\n'})
    assert is_support(run("secrets.scan", target_for(app, tmp_path)))
    write_tree(app, {"en.lproj/Localizable.strings": '"api_secret" = "aZ9kLm29VbTrQx71NwPs";\n'})
    assert run("secrets.scan", target_for(app, tmp_path)).status == "fail"
    tree = write_tree(source(tmp_path / "and", "class A {}"), {
        "resources/res/values-de/strings.xml": '<resources><string name="password_forgotten">Passwort-vergessen</string></resources>'})
    assert is_support(secrets(tree))
    write_tree(tree, {"resources/res/values/strings.xml": '<resources><string name="api_secret">qWeRtYuIoPaSdFgHjKl</string></resources>'})
    assert secrets(tree).status == "fail"                                                    # 대소문자가 무작위로 섞인 값은 문구가 아니다


def fake_apk(tmp_path: Path, monkeypatch, xml: str | None, entries: dict[str, bytes] | None = None) -> str:
    """매니페스트가 APK 안에만 있는 대상. xml 이 None 이면 해석하지 못하는 APK."""
    from xraygun.checks import android_manifest

    def opened(_path):
        if xml is None:
            raise RuntimeError("androguard 없음")
        return None, android_manifest.ET.fromstring(xml)
    monkeypatch.setattr(android_manifest, "open_apk_manifest", opened, raising=False)
    tmp_path.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(tmp_path / "base.apk", "w") as zf:
        for name, body in {"AndroidManifest.xml": AXML, **(entries or {})}.items():
            zf.writestr(name, body)
    return str(tmp_path / "base.apk")


def test_r04_manifest_inside_the_apk_is_compared(tmp_path, monkeypatch):
    """R04: 트리에 매니페스트가 없으면 APK 안의 컴포넌트와 대조한다. APK 도 읽지 못하면 대상 패키지 클래스가 하나는 있어야 앱 코드로
    보고, 앱 전체인지 대조할 수 없으므로 보조 근거."""
    stub = write_tree(tmp_path / "stub", {"sources/com/stub/StubApp.java": "package com.stub;\npublic class StubApp {}\n"})
    for i, xml in enumerate((manifest(components=".MainActivity .PayActivity"), None)):
        result = run("source.grep", android(stub, apk=fake_apk(tmp_path / f"p{i}", monkeypatch, xml)), {"patterns": WEAK})
        assert result.status == "review" and "앱 코드 미확보" in result.summary, result.summary
        sg.clear_file_cache()
    whole = write_tree(tmp_path / "ok", MAIN)
    for i, xml in enumerate((manifest(), None)):
        result = run("source.grep", android(whole, apk=fake_apk(tmp_path / f"o{i}", monkeypatch, xml)), {"patterns": WEAK})
        assert is_proven(result) if xml else is_support(result), result.evidence
        sg.clear_file_cache()


def test_r05_encrypted_asset_is_seen_from_the_sources_directory(tmp_path, monkeypatch):
    """R05: jadx 의 sources/ 만 지정해도 옆의 resources/assets 와 APK 의 assets 에서 암호화 추정 에셋을 찾는다."""
    loader = {f"{APP}/MainActivity.java": f"package {PKG};\nclass MainActivity {{ void a() {{ new DexClassLoader(p, o, null, c); }} }}\n"}
    blob, plain = random.Random(5).randbytes(200_000), b"plain text " * 20_000
    for name, body, status in (("enc", blob, "review"), ("txt", plain, "pass")):
        out = write_tree(tmp_path / name, {"resources/AndroidManifest.xml": manifest(), "resources/assets/data.enc": body, **loader})
        assert grep(out / "sources").status == status
        bare = write_tree(tmp_path / f"{name}-nores", loader)
        apk = fake_apk(tmp_path / f"{name}-apk", monkeypatch, manifest(), {"assets/data.enc": body})
        assert run("source.grep", android(bare / "sources", apk=apk), {"patterns": WEAK}).status == status


def renamed(folder: str, n: int = 60) -> dict[str, str]:
    return {f"sources/{folder}/{chr(97 + i % 26)}{i // 26 or ''}.java": "class a {}\n" for i in range(n)}


@pytest.mark.parametrize("folder", ["defpackage", "p000", "a/b"])
def test_r06_root_package_names_written_by_jadx(tmp_path, folder):
    """R06: 루트 패키지로 재배치된 클래스를 jadx 는 defpackage·p000 아래에 쓴다 → 재배치 난독화로 인정."""
    root = write_tree(tmp_path, {"resources/AndroidManifest.xml": manifest(), **MAIN, **renamed(folder)})
    result = run("source.obfuscation", android(root))
    assert is_proven(result) and "재배치" in result.summary, result.summary


def test_r07_readable_app_classes_are_not_covered_by_an_obfuscated_sdk(tmp_path):
    """R07: 컴포넌트가 아닌 앱 클래스의 이름이 그대로이면 다른 패키지의 짧은 이름만으로 난독화 적용으로 보지 않는다."""
    root = write_tree(tmp_path / "a", {"resources/AndroidManifest.xml": manifest(), **MAIN, **app_classes(8), **renamed("a/a")})
    result = run("source.obfuscation", android(root))
    assert result.status == "review" and "앱 패키지 식별자 유지" in result.summary
    inner = {f"{APP}/MainActivity$1.java": "class x {}\n"}                                  # 컴포넌트의 내부 클래스는 이름이 남는다
    assert is_proven(run("source.obfuscation", android(write_tree(tmp_path / "b", {
        "resources/AndroidManifest.xml": manifest(), **MAIN, **inner, **renamed("a/a")}))))


def der(*parts: tuple[int, bytes]) -> bytes:
    """(태그, 내용) 목록을 SEQUENCE 로 감싼 DER."""
    def item(tag: int, body: bytes) -> bytes:
        size = bytes([len(body)]) if len(body) < 0x80 else b"\x82" + len(body).to_bytes(2, "big")
        return bytes([tag]) + size + body
    return item(0x30, b"".join(item(t, b) for t, b in parts))


FILLER = random.Random(11).randbytes(600)                                   # 키 본문 자리의 무작위 값 (실제 키 아님)
RSA_ALG = (0x30, bytes.fromhex("06092a864886f70d0101010500"))
DER_KEYS = {"pkcs8": der((2, b"\0"), RSA_ALG, (4, FILLER)), "pkcs1": der((2, b"\0"), (2, FILLER[:257]), (2, b"\1\0\1")),
            "sec1": der((2, b"\1"), (4, FILLER[:32]), (0xA0, bytes.fromhex("06082a8648ce3d030107")))}
DER_LOCKED = {"pbes2": der((0x30, bytes.fromhex("06092a864886f70d01050d") + FILLER[:60]), (4, FILLER)),
              "pkcs12": der((2, b"\3"), (0x30, bytes.fromhex("06092a864886f70d010701") + FILLER)), "unknown": b"\0\1\2" + FILLER}
DER_PUBLIC = {"spki": der(RSA_ALG, (3, FILLER[:290])), "cert": der((0x30, bytes.fromhex("a003020102") + FILLER), RSA_ALG, (3, FILLER[:257])),
              "pkcs7": der((6, bytes.fromhex("2a864886f70d010702")), (0xA0, FILLER))}


@pytest.mark.parametrize("rel", ["resources/assets/client.key", "resources/res/raw/client.der", "resources/assets/client.pk8",
                                 "resources/assets/client.p7b", "resources/assets/clientkey"])
def test_r08_der_private_keys_are_reported_by_structure(tmp_path, rel):
    """R08: 이진(DER) 개인키는 취약, 암호화되었거나 형식을 모르는 키 파일은 확인필요, 공개키·인증서는 대상 아님."""
    def status(name: str, body: bytes) -> str:
        sg.clear_file_cache()
        return secrets(write_tree(source(tmp_path / name, "class A {}"), {rel: body})).status
    for name, body in DER_KEYS.items():
        assert status(name, body) == "fail", name
    for name, body in DER_LOCKED.items():
        if name != "unknown" or "." in rel.rsplit("/", 1)[-1]:
            assert status(name, body) == "review", name
    for name, body in DER_PUBLIC.items():
        assert status(name, body) == "pass", name


def test_r08_der_keys_in_ios_bundles_and_base64_key_files(tmp_path):
    """R08: .app 의 확장자 없는 파일과, PEM 머리 없이 base64 만 적은 키 파일도 구조로 판정한다."""
    import base64
    app = write_tree(make_clean_app(tmp_path / "a"), {"clientkey": DER_KEYS["pkcs8"]})
    result = run("secrets.scan", target_for(app, tmp_path))
    assert result.status == "fail" and "PKCS#8 RSA 개인키" in " ".join(result.evidence)
    for name, body, status in (("key", DER_KEYS["sec1"], "fail"), ("pub", DER_PUBLIC["spki"], "pass")):
        app = write_tree(make_clean_app(tmp_path / name), {"client.key": base64.encodebytes(body)})
        assert run("secrets.scan", target_for(app, tmp_path)).status == status


@pytest.mark.parametrize("name,code", [
    ("Db.java", f'class Db {{\n    static final String DB_PASS = "{DB_KEY}";\n}}\n'),
    ("Db.java", f'class Db {{\n    static final String PHRASE = "{DB_KEY}";\n    void open() {{\n        SQLiteDatabase.openOrCreateDatabase(f, PHRASE, null);\n    }}\n}}\n'),
    ("Db.java", f'class Db {{\n    void open() {{\n        String p = "{DB_KEY}";\n        helper.getWritableDatabase(p);\n    }}\n}}\n'),
    ("Db.kt", f'object Db {{\n    private const val PHRASE = "{DB_KEY}"\n    fun open() = SupportFactory(PHRASE.toByteArray())\n}}\n'),
    ("Db.kt", f'class Db {{\n    private val phrase = "{DB_KEY}"\n    fun open() {{\n        db.execSQL("PRAGMA key = \'$phrase\'")\n    }}\n}}\n'),
], ids=["pass-name", "constant", "local", "kotlin", "pragma"])
def test_r09_literal_behind_a_variable_is_reported(tmp_path, name, code):
    """R09: DB_PASS 상수와, 같은 파일에서 리터럴로 지정된 뒤 DB 키 API 에 넘겨지는 변수는 하드코딩 키."""
    result = secrets(source(tmp_path, code, name))
    assert result.status == "fail" and DB_KEY in " ".join(result.evidence), result.summary


def test_r09_control_variables_without_a_literal(tmp_path):
    """R09 대조군: Keystore 값·매개변수·다른 메서드의 같은 이름 지역 변수는 대상이 아니고, 리터럴과 다른 지정이 섞이면 확인필요."""
    clean = ('class Db {\n    void list() {\n        String str = "users table 1";\n        query(str);\n    }\n'
             '    void open(String str) {\n        helper.getWritableDatabase(str);\n    }\n'
             '    void vault() {\n        String str = KeyVault.load("dbKey");\n        helper.getWritableDatabase(str);\n    }\n}\n')
    assert is_support(secrets(source(tmp_path / "a", clean, "Db.java")))
    mixed = (f'class Db {{\n    void open() {{\n        String p = "{DB_KEY}";\n        if (ready) {{\n            p = KeyVault.load();\n        }}\n'
             '        helper.getWritableDatabase(p);\n    }\n}\n')
    result = secrets(source(tmp_path / "b", mixed, "Db.java"))
    assert result.status == "review" and "값 여부 미판정" in result.summary and any("Db.java:3: " in e for e in result.evidence)


def test_r10_pin_set_must_cover_the_app_hosts(tmp_path):
    """R10: pin-set 이 앱 API 호스트를 모두 덮을 때만 확정 근거. 제3자 도메인만 고정했거나 호스트를 모르면 보조 근거."""
    def result(name: str, hosts: list[str], xml: str = PIN):
        t = decoded(tmp_path / name, manifest(app_attrs='android:networkSecurityConfig="@xml/nsc"', target_sdk=37),
                    {"xml/nsc.xml": f"<network-security-config>{BASE.format('')}{xml}</network-security-config>"})
        t.api_hosts = hosts
        return run("manifest.nsc", t, item="NETWORK-06")

    assert is_proven(result("covered", ["api.example.com:443"]))
    for name, hosts in (("unknown", []), ("other", ["api.other.example"]), ("partly", ["api.example.com", "pay.example.com"])):
        found = result(name, hosts)
        assert is_support(found) and "api.example.com" in found.summary and item_status(found) is Status.REVIEW
    nested = ('<domain-config><domain includeSubdomains="true">example.com</domain><pin-set><pin digest="SHA-256">AAAA</pin></pin-set>'
              '<domain-config><domain>api.example.com</domain></domain-config></domain-config>')
    assert is_proven(result("nested", ["api.example.com", "www.example.com"], nested))          # 중첩 설정은 상위의 pin-set 을 물려받는다
    unpinned = nested.replace("<domain>api.example.com</domain>", "<domain>api.example.com</domain><pin-set></pin-set>")
    assert not is_proven(result("override", ["api.example.com"], unpinned))


def test_r11_sibling_bundle_ids_are_app_modules(tmp_path):
    """R11: 번들 ID 의 회사 구간이 같은 프레임워크는 자체 모듈, 회사가 다르거나 SDK 하위 패키지이면 외부 라이브러리."""
    def status(sub: str, app_id: str, module_id: str) -> str:
        app = make_clean_app(tmp_path / sub, info_extra={"CFBundleIdentifier": app_id})
        write_tree(app, {"Frameworks/Mod.framework/Mod": clean_binary(extra_strings=["TrustKitPin"], seed="Mod")})
        write_plist(app / "Frameworks/Mod.framework/Info.plist", {"CFBundleIdentifier": module_id, "CFBundleExecutable": "Mod"})
        return run("ios.binary_strings", target_for(app, tmp_path), {"mode": "match_is_pass", "patterns": [{"regex": "TrustKitPin", "desc": "피닝"}]}).status

    assert status("a", "com.acme.shop", "com.acme.ShopSecurity") == "pass"
    assert status("b", "kr.co.acme.shop", "kr.co.acme.security") == "pass"
    assert status("c", "kr.co.acme.shop", "kr.co.vendor.security") == "review"
    assert status("d", "com.kakao.taxi", "com.kakao.common") == "pass"
    assert status("e", "com.kakao.taxi", "com.kakao.sdk.auth") == "review"


DEBUG_STUB = ("/usr/lib/libSystem.B.dylib", "@rpath/CleanApp.debug.dylib")


def test_r12_debug_dylib_holds_the_app_code(tmp_path):
    """R12: Xcode 16 디버그 빌드의 <앱>.debug.dylib 은 앱 코드로 점검하고, 없거나 읽을 수 없으면 미발견을 근거로 쓰지 않는다."""
    params = {"patterns": [{"regex": "kSecAttrAccessibleAlways", "desc": "상시 접근 키체인"}]}

    def results(sub: str, dylib: bytes | None):
        app = make_clean_app(tmp_path / sub, binary=clean_binary(dylibs=DEBUG_STUB))
        if dylib is not None:
            write_tree(app, {"CleanApp.debug.dylib": dylib})
        t = target_for(app, tmp_path)
        return [run("ios.binary_strings", t, {**params, "scope": scope}) for scope in ("all", "main")] + [run("secrets.scan", t), run("ios.binary_protections", t)]

    hit = results("hit", clean_binary(extra_strings=["kSecAttrAccessibleAlways", SLACK], seed="D"))
    assert [r.status for r in hit] == ["fail", "fail", "fail", "review"]
    clean = results("clean", clean_binary(seed="D"))
    assert all(is_proven(r) for r in clean[:2]) and is_support(clean[2]) and "CleanApp.debug.dylib" in clean[3].summary
    assert [r.status for r in results("missing", None)] == ["review"] * 4
    assert [r.status for r in results("broken", b"not a mach-o")][:2] == ["review"] * 2


def test_r13_cross_platform_transfer_is_part_of_the_decision(tmp_path):
    """R13: 선언된 다른 플랫폼 전송 섹션이 열려 있으면 양호로 단정하지 않고, 전 도메인을 제외하면 양호."""
    device = f"<device-transfer>{ALL_DOMAINS}</device-transfer>"
    result = backup(tmp_path / "a", device + '<cross-platform-transfer platform="ios"/>', target_sdk=36)
    assert result.status == "review" and "cross-platform-transfer[ios]" in result.summary
    assert result.data["channels"]["cross-platform-transfer[ios]"] == "all"
    closed = f'{device}<cross-platform-transfer platform="ios">{ALL_DOMAINS}</cross-platform-transfer>'
    assert is_proven(backup(tmp_path / "b", closed, target_sdk=36))


@pytest.mark.parametrize("path,status", [("../", "fail"), ("images/../..", "fail"), ("../shared_prefs", "fail"), ("../no_backup", "review"), ("images/..", "review"),
                                         ("images/", "pass"), ("a/../images/", "pass")])
def test_r14_fileprovider_paths_that_leave_the_directory(tmp_path, path, status):
    """R14: '..' 로 기준 디렉터리를 벗어나는 FileProvider 경로는 제한된 경로가 아니다."""
    body = ('<provider android:name="androidx.core.content.FileProvider" android:authorities="a.b" android:exported="false" '
            'android:grantUriPermissions="true"><meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:resource="@xml/paths"/></provider>')
    t = decoded(tmp_path, manifest(body=body), {"xml/paths.xml": f'<paths><cache-path name="i" path="{path}"/></paths>'})
    assert run("manifest.fileprovider", t).status == status


def test_r15_xml_plist_values_are_counted_once(tmp_path):
    """R15: XML plist 는 두 형태로 읽지만 같은 값의 건수는 한 번만 센다. 키·값이 나뉜 시크릿은 계속 찾는다."""
    app = make_clean_app(tmp_path)
    write_plist(app / "Config.plist", {"SlackToken": SLACK, "ApiSecret": "aZ9kLm29VbTrQx71NwPs"})
    result = run("secrets.scan", target_for(app, tmp_path))
    assert result.status == "fail" and result.data["counts"] == {"Slack 토큰": 1, "시크릿 변수 고엔트로피 리터럴": 1}
    assert result.data["total"] == 2


@pytest.mark.parametrize("code,status", [
    ('const s = {encryptionKey: "Buffer"}', "pass"), ('store.db.key("users")', "pass"), ('// PRAGMA key = \'secret-passphrase\'', "pass"),
    ('log("PRAGMA key=\'***\'")', "pass"), ('db.execSQL("PRAGMA key = \\"x\'" + hex + "\'\\"")', "pass"),
    ('Realm.open({schema, encryptionKey: "opensesame"})', "fail"), (f'const s = {{encryptionKey: "{DB_KEY}"}}', "fail"),
    (f'db.execSQL("PRAGMA key = \'{DB_KEY}\'")', "fail"),
])
def test_r16_general_names_need_a_key_like_value(tmp_path, code, status):
    """R16: encryptionKey·key( 는 DB 전용 이름이 아니므로 키 형태의 값이거나 DB 라이브러리 이름이 있을 때만 취약, 문서·표시용 PRAGMA 는 제외."""
    assert secrets(source(tmp_path, f"{code}\n", "store.js")).status == status


def test_r17_long_words_do_not_stall_the_scanner():
    """R17: 밑줄로 이어진 긴 낱말에서 시간이 길이의 제곱으로 늘지 않는다. 짧은 이름의 탐지는 유지."""
    from xraygun.checks.secrets import scan_text
    start = time.perf_counter()
    for text in ("db_key_" * 20_000, "key=" + "_" * 100_000, "token_" * 20_000, '<string name="' + "token_" * 20_000):
        assert scan_text(text) == []
    assert time.perf_counter() - start < 5
    assert scan_text(f'{"a_" * 20}DB_KEY = "{DB_KEY}";')


def test_r18_single_line_bundles_are_searched_in_windows(tmp_path):
    """R18: 한 줄짜리 번들은 겹치는 구간으로 검색해 제곱 시간이 걸리지 않고, 구간 경계에 걸친 일치도 찾는다."""
    slow = [{"regex": r"password[^\n]*Clipboard", "desc": "비밀번호 복사"}]
    line = "var password=1;" * 60_000
    start = time.perf_counter()
    assert sg.grep_dir(str(write_tree(tmp_path / "a", {"index.android.bundle": line})), slow, (".bundle",)) == ([], {})
    assert time.perf_counter() - start < 10
    for pad in range(2 * sg.WINDOW - 30, 2 * sg.WINDOW + 5, 7):
        text = "x;" + "y" * pad + "password=v;Clipboard.set(v);" + "z" * 40_000
        hits, counts = sg.grep_dir(str(write_tree(tmp_path / f"b{pad}", {"index.android.bundle": f"head\n{text}\n"})), slow, (".bundle",))
        assert counts == {"비밀번호 복사": 1} and "index.android.bundle:2:" in hits[0] and "Clipboard" in hits[0]


def test_r19_app_of_an_sdk_vendor_keeps_its_own_code(tmp_path):
    """R19: 앱 회사가 SDK 제공사(com.kakao 등)이면 SDK 하위 패키지만 라이브러리로 본다. 앱 ID 밖의 나머지 패키지는 앱인지 SDK 인지
    갈리므로 보조 근거, 앱 ID 의 패키지는 확정 근거."""
    def result(rel: str):
        root = write_tree(tmp_path / rel.replace("/", "_"), {"sources/com/kakao/taxi/App.java": "package com.kakao.taxi;\nclass App {}\n",
                                                             f"sources/{rel}/Pin.java": "class Pin { CertificatePinner p; }\n"})
        return run("source.grep", android(root, package="com.kakao.taxi"), {"mode": "match_is_pass", "patterns": PINNER})
    assert is_support(result("com/kakao/common/net")) and is_proven(result("com/kakao/taxi/net"))
    vendor = result("com/kakao/sdk/network")
    assert vendor.status == "review" and "라이브러리 코드에만" in vendor.summary


def test_r19_second_level_domains_do_not_merge_companies(tmp_path):
    """R19: kr.co.acme 앱의 회사 구간은 kr/co/acme 이다. kr/co 를 쓰는 다른 회사의 클래스만 있는 트리는 앱 코드가 아니다."""
    from xraygun.checks import code_scope
    assert code_scope.app_prefixes("kr.co.acme.shop") == ("kr/co/acme/shop/", "kr/co/acme/")
    assert code_scope.app_prefixes("com.acme.shop") == ("com/acme/shop/", "com/acme/")


def test_cr02_react_native_project_sources_need_script_files(tmp_path):
    """CR-02: 빌드 전 React Native 프로젝트에서 자바·코틀린만 보는 행은 앱 로직(JS·TS)을 읽지 않았으므로 확인필요."""
    root = write_tree(tmp_path, {"package.json": '{"dependencies": {"react-native": "0.76.0"}}', "App.tsx": "export default 1\n",
                                 "android/app/src/main/AndroidManifest.xml": manifest(),
                                 "android/app/src/main/java/com/example/fake/MainActivity.kt": f"package {PKG}\nclass MainActivity\n"})
    assert grep(root, exts=[".java", ".kt"], script_patterns=True).status == "review"
    assert is_proven(grep(root, script_patterns=True))


# --- 구현 근거의 출처: 소유 미상 패키지, 주석, 시험 소스, 다른 플랫폼 ------------------------------------------------

def app_tree(tmp_path: Path, files: dict[str, str | bytes] | None = None) -> Path:
    """앱 전체로 대조되는 트리(app_classes)에 파일을 더한 것."""
    return write_tree(tmp_path / "jadx", {**app_classes(), **(files or {})})


def java(body: str, name: str = "Net", package: str = PKG) -> str:
    return f"package {package};\npublic class {name} {{\n{body}\n}}\n"


@pytest.mark.parametrize("rel", ["sources/a/b/c.java", "sources/com/vendor/sdk/Pin.java", "sources/defpackage/x.java"])
def test_match_is_pass_needs_the_owner_of_the_class(tmp_path, rel):
    """match_is_pass 의 일치가 난독화된 패키지나 모르는 회사의 패키지에만 있으면 앱의 구현인지 알 수 없으므로 보조 근거이고 항목은 확인필요."""
    result = grep(app_tree(tmp_path, {rel: "class c { Object p = new CertificatePinner.Builder(); }\n"}), PINNER, mode="match_is_pass")
    assert is_support(result) and item_status(result) is Status.REVIEW
    assert result.data["unknown_hits"] == 1 and any("소유" in e for e in result.evidence)
    both = grep(app_tree(tmp_path / "b", {rel: "class c { Object p = new CertificatePinner.Builder(); }\n",
                                          f"{APP}/Net.java": java("  Object p = new CertificatePinner.Builder();")}), PINNER, mode="match_is_pass")
    assert is_proven(both) and f"{APP}/Net.java" in both.evidence[0]


@pytest.mark.parametrize("rel,code", [
    (f"{APP}/Net.java", java("  // new CertificatePinner.Builder() 는 다음 배포에서 적용")),
    (f"{APP}/Net.java", java("  /* 이전 구현\n   CertificatePinner pinner;\n  */")),
    (f"{APP}/Net.java", java("  /**\n   * CertificatePinner 미사용\n   */\n  int a;")),
    ("resources/res/xml/net.xml", "<config>\n  <!-- CertificatePinner\n       CertificatePinner -->\n</config>\n"),
], ids=["line", "block", "javadoc", "xml"])
def test_match_is_pass_ignores_comments(tmp_path, rel, code):
    """주석에만 있는 이름은 구현이 아니다. 미발견과 같은 상태로 두고 제외한 줄을 증적에 남긴다."""
    root = app_tree(tmp_path, {rel: code})
    result = grep(root, PINNER, mode="match_is_pass", exts=[".java", ".xml"])
    assert result.status == "review" and any("주석" in e and rel in e for e in result.evidence), result.evidence
    assert grep(root, PINNER, mode="match_is_pass", exts=[".java", ".xml"], absent_status="fail").status == "fail"


def test_match_is_pass_control_code_next_to_a_comment_or_url(tmp_path):
    """대조군: 문자열 안의 // 는 주석이 아니고, 주석과 같은 파일의 실제 코드는 근거이다. 취약 패턴 행은 주석에만 있는 일치를 확인필요로 두고 그 줄을 보고한다."""
    code = java('  String u = "https://api.example.com"; Object p = new CertificatePinner.Builder(); // CertificatePinner\n  /* CertificatePinner */')
    result = grep(app_tree(tmp_path, {f"{APP}/Net.java": code}), PINNER, mode="match_is_pass")
    assert is_proven(result) and "(1건)" in result.summary and "Net.java:3:" in result.evidence[0]
    weak = grep(app_tree(tmp_path / "w", {f"{APP}/Net.java": java("  // MODE_WORLD_READABLE")}))
    assert weak.status == "review" and "주석에만 있는 일치 1건" in weak.summary
    assert any("Net.java:3: // MODE_WORLD_READABLE" in e for e in weak.evidence), weak.evidence


@pytest.mark.parametrize("rel,reason", [
    ("app/src/test/java/com/example/fake/PinTest.java", "시험 소스"), ("app/src/androidTest/java/com/example/fake/PinTest.kt", "시험 소스"),
    ("ios/App/Pinning.swift", "다른 플랫폼 파일"),
])
def test_match_is_pass_ignores_code_that_is_not_shipped(tmp_path, rel, reason):
    """시험 소스 세트와 다른 플랫폼 폴더의 구현은 점검 대상 앱에 들어가지 않는다."""
    project = {"app/src/main/AndroidManifest.xml": manifest(), "app/src/main/java/com/example/fake/MainActivity.java": java("", "MainActivity")}
    exts = [".java", ".kt", ".swift"]
    result = grep(write_tree(tmp_path / "a", {**project, rel: "class Pin { val p = CertificatePinner() }\n"}), PINNER, mode="match_is_pass", exts=exts)
    assert result.status == "review" and any(reason in e and rel in e for e in result.evidence), result.evidence
    main = {**project, "app/src/main/java/com/example/fake/Net.kt": "class Net { val p = CertificatePinner() }\n"}
    assert is_proven(grep(write_tree(tmp_path / "b", main), PINNER, mode="match_is_pass", exts=exts))


# --- usage_patterns: 값이 드러나지 않는 호출 --------------------------------------------------------------------

ECB = {"patterns": [{"regex": r'Cipher\.getInstance\(\s*"[^"]*ECB', "desc": "ECB 모드"}],
       "usage_patterns": [{"regex": r'Cipher\.getInstance\s*\(\s*(?![\s"])', "desc": "변수로 지정한 변환"}]}


@pytest.mark.parametrize("rel,code", [
    (f"{APP}/Net.java", java("  Cipher c() { return Cipher.getInstance(TRANSFORM); }")),
    (f"{APP}/Net.java", java("  Cipher c() { return Cipher.getInstance(\n      Config.mode()); }")),
    ("sources/a/b/c.java", "class c { Object a = Cipher.getInstance(d.a(12)); }\n"),
], ids=["variable", "next-line", "unknown-owner"])
def test_usage_patterns_make_the_absence_unproven(tmp_path, rel, code):
    """결정적 인자가 리터럴이 아닌 호출이 앱·소유 미상 클래스에 있으면 취약 패턴의 미발견은 근거가 아니다. 호출부를 증적에 남긴다."""
    root = app_tree(tmp_path, {rel: code})
    result = grep(root, **ECB)
    assert result.status == "review" and result.data["usage_hits"] == 1, result.summary
    assert "안전 여부가 코드에 드러나지 않는 관련 호출 1건" in result.summary and any(e.startswith("[변수로 지정한 변환] " + rel) for e in result.evidence)
    assert is_proven(grep(root, ECB["patterns"]))                                                    # 파라미터가 없는 행은 그대로


@pytest.mark.parametrize("rel,code", [
    (f"{APP}/Net.java", java('  Cipher c() { return Cipher.getInstance("AES/GCM/NoPadding"); }')),
    (f"{APP}/Net.java", java('  Cipher c() { return Cipher.getInstance( \n      "AES/GCM/NoPadding"); }')),
    (f"{APP}/Net.java", java("  // Cipher.getInstance(TRANSFORM)")),
    ("sources/okhttp3/Tls.java", "package okhttp3; class Tls { Object a = Cipher.getInstance(name); }\n"),
], ids=["literal", "literal-next-line", "comment", "library"])
def test_usage_patterns_control_safe_calls(tmp_path, rel, code):
    """대조군: 안전한 리터럴 호출, 주석, 알려진 라이브러리의 호출은 미발견의 근거를 해치지 않는다."""
    assert is_proven(grep(app_tree(tmp_path, {rel: code}), **ECB))


def test_usage_patterns_do_not_weaken_a_finding(tmp_path):
    """취약 패턴의 일치가 있으면 usage_patterns 와 무관하게 취약이다. 잘못된 정규식은 오류로 알린다."""
    root = app_tree(tmp_path, {f"{APP}/Net.java": java('  Object a = Cipher.getInstance("AES/ECB/PKCS5Padding"), b = Cipher.getInstance(m);')})
    assert grep(root, **ECB).status == "fail"
    for key in ("usage_patterns", "native_patterns"):
        assert grep(root, WEAK, **{key: [{"regex": "("}]}).status == "error"


# --- smali·스크립트·네이티브 코드 --------------------------------------------------------------------------------

def test_app_classes_that_exist_only_as_smali_need_smali_patterns(tmp_path):
    """자바 표기의 패턴은 smali 에서 일치하지 않는다. smali 로만 있는 앱 클래스가 하나라도 있으면 smali_patterns 없는 행의 미발견은 확인필요."""
    pay = {"smali/com/example/fake/Pay.smali": ".class public Lcom/example/fake/Pay;\n"}
    root = app_tree(tmp_path, pay)
    result = grep(root)
    assert result.status == "review" and "smali" in result.summary and any("Pay.smali" in e for e in result.evidence)
    assert is_proven(grep(root, smali_patterns=True))
    assert grep(root, exts=[".java"], smali_patterns=True).status == "review"                        # smali 를 읽지 않은 행
    inner = {f"smali/com/example/fake/Feature1{x}.smali": f".class Lcom/example/fake/Feature1{x};\n" for x in ("", "$1", "$a")}
    assert is_proven(grep(app_tree(tmp_path / "both", {**inner, "smali/okhttp3/Call.smali": ".class Lokhttp3/Call;\n"})))


@pytest.mark.parametrize("files", [
    {"resources/assets/index.android.bundle": "var a=1;function b(){return a}\n"},
    {"resources/assets/www/cordova.js": "var cordova={};\n", "resources/assets/www/js/index.js": "document.title='home';\n"},
], ids=["react-native", "cordova"])
def test_script_apps_need_script_patterns(tmp_path, files):
    """JS 를 읽었어도 패턴이 자바·코틀린 문법뿐이면 React Native·Cordova 앱의 미발견은 확인필요. JS 가 없는 앱에는 영향이 없다."""
    exts = [".java", ".js", ".bundle"]
    root = app_tree(tmp_path, files)
    result = grep(root, exts=exts)
    assert result.status == "review" and any("JS·TS" in e for e in result.evidence), result.evidence
    assert is_proven(grep(root, exts=exts, script_patterns=True))
    assert is_proven(grep(app_tree(tmp_path / "plain"), exts=exts))


NATIVE = [{"regex": r"EVP_des|DES_ecb", "desc": "약한 암호 함수"}]
JNI = {f"{APP}/Vault.java": java("  public static native byte[] seal(byte[] a);", "Vault")}


def test_native_patterns_search_the_libraries_of_the_app(tmp_path, monkeypatch):
    """앱 클래스가 네이티브 메서드를 선언하고 앱 자체 라이브러리에 관련 이름이 있으면 미발견은 근거가 아니다 (트리 또는 APK 의 lib/)."""
    weak, clean = b"\x7fELF\0\0EVP_des_ecb\0", b"\x7fELF\0\0EVP_aes_256_gcm\0"
    so = "lib/arm64-v8a/libvault.so"
    result = grep(app_tree(tmp_path / "a", {**JNI, f"resources/{so}": weak}), native_patterns=NATIVE)
    assert result.status == "review" and any("libvault.so" in e and "EVP_des_ecb" in e for e in result.evidence), result.evidence
    assert any("Vault.java" in e for e in result.evidence)
    packed = run("source.grep", android(app_tree(tmp_path / "b", JNI), apk=fake_apk(tmp_path / "p", monkeypatch, manifest(), {so: weak})),
                 {"patterns": WEAK, "native_patterns": NATIVE})
    assert packed.status == "review" and any("libvault.so" in e for e in packed.evidence)
    assert is_proven(grep(app_tree(tmp_path / "c", {**JNI, f"resources/{so}": clean}), native_patterns=NATIVE))
    assert is_proven(grep(app_tree(tmp_path / "d", {f"resources/{so}": weak}), native_patterns=NATIVE))              # 네이티브 메서드 선언 없음
    openssl = {f"{APP}/Vault.java": java('  static { System.loadLibrary("crypto"); }\n  public static native byte[] seal(byte[] a);', "Vault")}
    assert is_proven(grep(app_tree(tmp_path / "e", {**openssl, "resources/lib/arm64-v8a/libcrypto.so": weak}), native_patterns=NATIVE))
    assert is_proven(grep(app_tree(tmp_path / "f", {**JNI, f"resources/{so}": weak})))                                 # 파라미터가 없는 행


@pytest.mark.parametrize("vault,files,shown", [
    ('  static { System.loadLibrary("vault"); }\n  public static native byte[] seal(byte[] a);', {}, "libvault.so"),
    ("  public static native byte[] seal(byte[] a);", {}, "라이브러리 이름 미확인"),
    ('  static { System.loadLibrary("vault"); } public static native byte[] seal(byte[] a);', {}, "libvault.so"),
    ('  interface A extends com.sun.jna.Library { byte[] seal(byte[] a); }\n  A a = Native.load("vault", A.class);', {}, "libvault.so"),
    ('  static { System.loadLibrary("vault"); } public static native byte[] seal(byte[] a);',
     {"resources/lib/arm64-v8a/libvault.so": b"\x7fELF\0\0EVP_des_ecb\0"}, "EVP_des_ecb"),
    ('  static { System.loadLibrary("crypto-fake"); }\n  public static native byte[] seal(byte[] a);',
     {"resources/lib/arm64-v8a/libcrypto-fake.so": b"\x7fELF\0\0EVP_des_ecb\0"}, "EVP_des_ecb"),
    ('  static { System.loadLibrary("vault"); }\n  public static native byte[] seal(byte[] a);',
     {"app/src/main/cpp/vault.cpp": 'void seal() {\n  EVP_EncryptInit_ex(ctx,\n    EVP_des_ecb(), nullptr, KEY, nullptr);\n}\n'}, "EVP_des_ecb"),
], ids=["library-missing", "library-unnamed", "missing-one-line", "missing-jna", "one-line", "name-like-openssl", "cpp-source"])
def test_native_code_that_cannot_be_ruled_out_is_review(tmp_path, vault, files, shown):
    """앱이 부르는 라이브러리가 트리·APK 에 없거나, 그 라이브러리·C++ 소스에 관련 이름이 있으면 자바 코드의 미발견은 근거가 아니다."""
    result = grep(app_tree(tmp_path, {f"{APP}/Vault.java": java(vault, "Vault"), **files}), native_patterns=NATIVE)
    assert result.status == "review" and shown in " ".join([result.summary, *result.evidence]), (result.summary, result.evidence)


def test_native_code_control_cpp_source_without_the_names(tmp_path):
    """대조군: 네이티브 코드의 C++ 소스가 트리에 있고 관련 이름이 없으면 미발견은 그대로 근거다."""
    vault = '  static { System.loadLibrary("vault"); }\n  public static native byte[] seal(byte[] a);'
    files = {f"{APP}/Vault.java": java(vault, "Vault"), "app/src/main/cpp/vault.cpp": "// EVP_des_ecb 사용 금지\nvoid seal() { EVP_aes_256_gcm(); }\n"}
    assert is_proven(grep(app_tree(tmp_path, files), native_patterns=NATIVE))


def test_native_library_that_could_not_be_read_is_review(tmp_path, monkeypatch):
    """크기 상한을 넘어 읽지 않은 앱 라이브러리는 이름을 밝히고 확인필요."""
    from xraygun.checks import code_scope
    monkeypatch.setattr(code_scope, "NATIVE_LIBRARY_BYTES", 16)
    result = grep(app_tree(tmp_path, {**JNI, "resources/lib/arm64-v8a/libvault.so": bytes(64)}), native_patterns=NATIVE)
    assert result.status == "review" and "libvault.so" in " ".join(result.evidence)


STRIPPED = {"resources/lib/arm64-v8a/libvault.so": b"\x7fELF\0\0JNI_OnLoad\0memcpy\0malloc\0"}
SIGNED_BY_JAVA = {f"{APP}/Vault.java": java("  byte[] seal(byte[] a) { return a; }", "Vault")}
NATIVE_ACTIVITY = manifest(body='<activity android:name="android.app.NativeActivity" android:exported="true">'
                                '<meta-data android:name="android.app.lib_name" android:value="vault"/></activity>')


@pytest.mark.parametrize("files", [
    {**JNI, **STRIPPED},
    {f"{APP}/Vault.java": java('  static { System.loadLibrary("vault"); }', "Vault"), **STRIPPED},
    {"resources/AndroidManifest.xml": NATIVE_ACTIVITY, **STRIPPED},
    {f"{APP}/Vault.java": java('  static { System.loadLibrary("crypto"); }\n  public static native byte[] seal(byte[] a);', "Vault"),
     "resources/lib/arm64-v8a/libcrypto.so": b"\x7fELF"},
], ids=["native-method", "load-only", "native-activity", "third-party-library-only"])
@pytest.mark.parametrize("params", [{}, {"native_patterns": NATIVE}], ids=["no-names", "with-names"])
def test_stripped_native_code_cannot_prove_an_absence(tmp_path, files, params):
    """라이브러리에 정적으로 넣은 암호 구현은 이름을 남기지 않으므로, 앱이 네이티브 코드를 부르면 이름이 없어도 미발견은 근거가 아니다."""
    result = grep(app_tree(tmp_path, files), native_opaque=True, **params)
    assert result.status == "review" and "네이티브" in result.summary, result.summary


@pytest.mark.parametrize("files", [
    SIGNED_BY_JAVA, {**SIGNED_BY_JAVA, **STRIPPED},
    {f"{APP}/Vault.java": java('  static { System.loadLibrary("vault"); }\n  public static native byte[] seal(byte[] a);', "Vault"),
     "app/src/main/cpp/vault.cpp": "void seal() { EVP_aes_256_gcm(); }\n"},
], ids=["java-only", "library-not-called", "cpp-source"])
def test_control_native_opaque_needs_a_native_call_without_its_source(tmp_path, files):
    """대조군: 네이티브 코드를 부르지 않거나 그 C++ 소스를 읽었으면 미발견은 그대로 근거다."""
    assert is_proven(grep(app_tree(tmp_path, files), native_opaque=True, native_patterns=NATIVE))


# --- 앱 전체인지 대조할 수 없는 트리, 디컴파일되지 않은 클래스 --------------------------------------------------------

@pytest.mark.parametrize("case", ["one-class", "sub-folder"])
def test_part_of_the_app_is_supporting_only(tmp_path, case):
    """매니페스트·APK 없이 클래스 일부만 준 트리의 미발견은 보조 근거. 항목은 확인필요이고, 미발견을 취약의 근거로도 쓰지 않는다."""
    root = write_tree(tmp_path / "src", {f"{APP}/pay/Pay.java": java("", "Pay", f"{PKG}.pay")})
    if case == "sub-folder":
        root = root / APP / "pay"
    result = grep(root)
    assert is_support(result) and item_status(result) is Status.REVIEW and any("앱 전체 코드인지 대조 불가" in e for e in result.evidence)
    missing = grep(root, PINNER, mode="match_is_pass", absent_status="fail")
    assert missing.status == "review", missing.summary


def test_source_folder_of_another_package_is_not_the_app(tmp_path):
    """대상 패키지의 클래스가 하나도 없는 트리는 매니페스트·APK 가 없어도 앱 코드 미확보로 확인필요."""
    root = write_tree(tmp_path, {f"sources/com/other/tool/T{i}.java": java("", f"T{i}", "com.other.tool") for i in range(4)})
    result = grep(root)
    assert result.status == "review" and "앱 코드 미확보" in result.summary and PKG in result.summary


def test_single_undecompiled_app_class_is_named(tmp_path):
    """앱 클래스 하나라도 디컴파일에 실패했으면 그 안의 코드는 보지 못했다: 클래스 이름을 밝히고 확인필요. 코드를 보지 않는 행은 영향이 없다."""
    broken = "  /*  JADX ERROR: Method code generation error */\n  void pay() { throw new UnsupportedOperationException(\"Method not decompiled\"); }"
    root = app_tree(tmp_path, {f"{APP}/Pay.java": java(broken, "Pay")})
    result = grep(root)
    assert result.status == "review" and "디컴파일 실패 앱 클래스 1개" in result.summary and any("Pay.java" in e for e in result.evidence)
    assert is_proven(grep(root, exts=[".xml"]))
    unknown = grep(app_tree(tmp_path / "u", {"sources/a/b/c.java": java(broken, "c", "a.b")}))
    assert is_support(unknown) and any("a/b/c.java" in e for e in unknown.evidence)
    library = {"sources/okhttp3/Call.java": java(broken, "Call", "okhttp3")}
    assert is_proven(grep(app_tree(tmp_path / "l", library)))


# --- 큰 문자열 리소스 ----------------------------------------------------------------------------------------

def test_large_string_resources_are_read(tmp_path):
    """기본 상한을 넘는 res/values*/strings.xml 도 읽고 검색한다. 같은 크기의 코드 파일과 다른 XML 은 계속 미점검으로 알린다."""
    rows = "".join(f'<string name="m{i}">{"가나다" * 20}</string>\n' for i in range(sg.MAX_FILE_BYTES // 180))
    big = f"<resources>\n{rows}</resources>\n"
    assert len(big.encode()) > sg.MAX_FILE_BYTES
    clean = app_tree(tmp_path, {"resources/res/values-ko/strings.xml": big})
    assert is_proven(grep(clean, exts=[".java", ".xml"]))
    marked = app_tree(tmp_path / "m", {"resources/res/values-ko/strings.xml": big.replace("</resources>", '<string name="z">MODE_WORLD_READABLE</string></resources>')})
    result = grep(marked, exts=[".java", ".xml"])
    assert result.status == "fail" and "values-ko/strings.xml" in result.evidence[0]
    layout = grep(app_tree(tmp_path / "l", {"resources/res/layout/main.xml": big}), exts=[".java", ".xml"])
    assert layout.status == "review" and "main.xml" in " ".join(layout.evidence)


# --- secrets.scan: 지정값 추적, 실행 시간, 중단 ----------------------------------------------------------------------

@pytest.mark.parametrize("code", [
    'object K { private const val KEY = "myFixtureKey1234"\n  fun s() = SecretKeySpec(KEY.toByteArray(), "AES") }',
    'class K {\n  private static final String SEED = "myFixtureKey1234";\n  Key s() {\n    return new SecretKeySpec(SEED.getBytes(), "AES");\n  }\n}',
    'class K {\n  void open() {\n    String pw = "myFixtureKey1234";\n    ks.load(in, pw.toCharArray());\n  }\n}',
], ids=["kotlin-const", "field", "local"])
def test_literal_passed_to_a_key_api_through_a_variable(tmp_path, code):
    """이름만으로는 키인지 알 수 없는 변수도 같은 파일에서 키·비밀번호 API 에 넘기면 하드코딩 키이다."""
    result = secrets(source(tmp_path, f"package {PKG};\n{code}\n", "K.java"))
    assert result.status == "fail" and any("myFixtureKey1234" in e and "K.java:" in e for e in result.evidence), result.summary


def test_key_variable_with_runtime_values_is_not_confirmed(tmp_path):
    """대조군: 매개변수·Keystore 값은 대상이 아니고, 리터럴과 다른 지정이 섞이면 취약으로 단정하지 않는다."""
    clean = ('class K {\n  Key a(String key) {\n    return new SecretKeySpec(key.getBytes(), "AES");\n  }\n'
             '  Key b() {\n    String key = store.load();\n    return new SecretKeySpec(key.getBytes(), "AES");\n  }\n}\n')
    assert is_support(secrets(source(tmp_path / "a", clean, "K.java")))
    mixed = ('class K {\n  Key b() {\n    String key = "initial00";\n    key = store.load();\n    return new SecretKeySpec(key.getBytes(), "AES");\n  }\n}\n')
    result = secrets(source(tmp_path / "b", mixed, "K.java"))
    assert result.status == "review" and any("K.java:3:" in e for e in result.evidence)


def test_clean_secret_scan_never_proves_the_item(tmp_path):
    """시크릿 미탐지는 알려진 형식·이름에 대한 결과이므로 항상 보조 근거이고, 단독이면 항목은 확인필요."""
    result = secrets(app_tree(tmp_path))
    assert is_support(result) and item_status(result) is Status.REVIEW and "수동 확인" in result.summary


def test_many_key_calls_are_traced_in_linear_time():
    """DB 열기 호출과 지정문이 많은 파일에서 시간이 호출 수의 제곱으로 늘지 않는다."""
    from xraygun.checks.secrets import SecretScanner

    def seconds(n: int) -> float:
        rows = ["class K {"] + [r for i in range(n) for r in (f'  String k{i % 300} = cfg.get("p{i}");',
                                                               f"  SQLiteDatabase.openOrCreateDatabase(path, k{i % 300}, null);")] + ["}"]
        start = time.perf_counter()
        SecretScanner().scan_code(rows, "K.java")
        return time.perf_counter() - start
    assert seconds(8000) < 8


def test_cancelled_secret_scan_stops_and_is_not_a_result(tmp_path):
    """엔진이 중단을 요청하면 남은 파일을 읽지 않고, 일부만 본 미탐지는 확인필요로 알린다. 그때까지의 탐지는 취약으로 유지."""
    def scan(sub: str, files: dict[str, str], after: int):
        root = app_tree(tmp_path / sub, files)
        ctx = CheckContext(target=android(root), item=CheckItem(id="TEST-01", group="G", title="t"), state={})
        asked = []
        ctx.cancelled = lambda: asked.append(1) or len(asked) > after
        return get_check("secrets.scan").fn(ctx, {})

    stopped = scan("a", {}, 3)
    assert stopped.status == "review" and stopped.data["stopped"] is True and stopped.data["scanned"] < 13
    assert "전체 점검 미완료" in stopped.summary and "중단" in stopped.summary
    long_file = scan("b", {"resources/A.txt": "x = 1\n" * 100_000}, 2)
    assert long_file.status == "review" and long_file.data["stopped"] is True
    found = scan("c", {"A.java": f'class A {{ String t = "{SLACK}"; }}\n'}, 4)
    assert found.status == "fail" and "일부만 점검" in found.summary


@pytest.mark.parametrize("short,named,status", [(24, 2, "pass"), (24, 6, "pass"), (24, 7, "review"), (10, 20, "review"), (2, 20, "fail")])
def test_partly_renamed_app_package_is_review(tmp_path, short, named, status):
    """짧은 이름이 일부뿐이면 남은 클래스가 무엇인지 확인해야 한다. 앱 클래스의 대부분(80%)이 바뀐 경우만 난독화 적용의 근거이고, 중간 구간은 취약이 아니다."""
    files = {f"{APP}/{chr(97 + i)}.java": "class a {}\n" for i in range(short)}
    names = {f"{APP}/OrderHistory{i}.java": f"class OrderHistory{i} {{}}\n" for i in range(named)}
    inner = {f"{APP}/MainActivity${i}.java": "class x {}\n" for i in range(9) if status == "pass"}      # 컴포넌트의 내부 클래스는 이름이 남는다
    result = run("source.obfuscation", android(write_tree(tmp_path, {"resources/AndroidManifest.xml": manifest(), **MAIN, **files, **names, **inner})))
    assert result.status == status and (status != "pass" or is_proven(result)), result.summary
    if status == "review":
        assert f"중 {named}개의 원래 이름 유지" in result.summary and any("OrderHistory0" in line for line in result.evidence)


def test_repackaged_build_with_many_kept_app_classes_is_review(tmp_path):
    """루트로 재배치된 클래스가 많아도 앱 패키지의 로직 클래스 다수가 원래 이름이면 난독화 범위를 확인해야 한다."""
    kept = {f"{APP}/OrderHistory{i}.java": "class O {}\n" for i in range(9)}
    short = {f"{APP}/{chr(97 + i)}.java": "class a {}\n" for i in range(9)}
    root = write_tree(tmp_path, {"resources/AndroidManifest.xml": manifest(), **MAIN, **kept, **short, **renamed("a/a", 20)})
    result = run("source.obfuscation", android(root))
    assert result.status == "review" and "중 9개의 원래 이름 유지" in result.summary, result.summary
