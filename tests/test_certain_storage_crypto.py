"""저장소·암호화 항목의 판정 근거 회귀.

이름이나 선언만 보고 취약으로 적던 행은 확인필요로 남고, 값이나 호출이 그대로 드러난 코드는 계속 취약인지 함께 시험한다.
근거가 부족한 경우가 양호로 바뀌지 않는지도 확인한다. 코드·키·계정·주소는 모두 지어낸 값이다.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import ITEMS, app, j, k
from tests.test_unproven_static import android, manifest, run, write_tree
from xraygun.checks import source_grep as sg
from xraygun.models import Status, Target

PEM_HEAD = "-----BEGIN " + "PRIVATE KEY-----"
BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + "fixtureFixtureFixture0123456789"
WEAK_CIPHER = "실제 사용이 드러나지 않는 ECB·깨진 알고리즘 변환 문자열"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def specs(iid: str, name: str) -> list[dict]:
    return [c.get("params") or {} for c in ITEMS[iid]["checks"] if c["name"] == name]


def grep(tmp_path: Path, iid: str, files: dict[str, str]):
    """체크리스트에 적힌 params 를 그대로 써서 항목의 source.grep 행을 실행한다."""
    return run("source.grep", android(write_tree(tmp_path / "jadx", app(files))), specs(iid, "source.grep")[0], item=iid)


def library(code: str) -> dict[str, str]:
    return {"sources/android/support/v4/media/Compat.java": f"package android.support.v4.media;\npublic class Compat {{\n{code}\n}}\n",
            **j("    void open() { track(1); }")}


# ---------------------------------------------------------------------------- 이름만 본 근거
@pytest.mark.parametrize("files", [
    j('    void a(String enc) { p.edit().putString("password", enc).apply(); }'),
    j('    public void onNewToken(String token) { p.edit().putString("token", token).apply(); }'),
    j('    void a(SQLiteDatabase db) { db.execSQL("CREATE TABLE users(id INTEGER, password TEXT)"); }'),
    j("    void a(int mode) { if (mode == Context.MODE_WORLD_READABLE) throw new SecurityException(); }"),
    j('    void a(String password) { p.edit().putString("password", password).apply(); }'),
], ids=["encrypted", "push-token", "column", "mode-check", "plain"])
def test_storing_code_is_reviewed_and_the_stored_value_decides(tmp_path, files):
    """저장하는 코드는 이름만 보여 준다. 평문인지는 기기에서 읽은 값과 후킹 증적이 정하고, 코드가 있다고 양호가 되지도 않는다."""
    result = grep(tmp_path, "STORAGE-01", files)
    assert result.status == Status.REVIEW, (result.summary, result.evidence)
    assert not specs("STORAGE-01", "adb.prefs_plaintext")[0].get("fail_as_review")


def test_a_reference_to_the_none_protection_class_is_reviewed(tmp_path):
    """NSFileProtectionNone 은 찾아서 바꾸는 코드에도 나온다. 후킹이 관측한 지정은 취약 근거로 남는다."""
    code = "import Foundation\nfunc fix(u: URL) { if cls(u) == FileProtectionType.none { harden(u) } }\n"
    target = Target(platform="ios", source_dir=str(write_tree(tmp_path / "src", {"App/Files.swift": code})))
    result = run("source.grep", target, specs("STORAGE-02", "source.grep")[0], item="STORAGE-02")
    assert result.status == Status.REVIEW, (result.summary, result.evidence)
    assert specs("STORAGE-02", "ios.binary_strings")[0]["mode"] == "match_is_review"
    assert "protection-none" in json.dumps(specs("STORAGE-02", "hook.observe"), ensure_ascii=False)


# ---------------------------------------------------------------------------- 키 값
@pytest.mark.parametrize("files", [
    j('    static final String SECRET_KEY = "MySecretKeyAlias";'),
    j('    static final String ENCRYPTION_KEY = "encryption_key_alias_v1";'),
    j('    void a(String wrapped) { p.edit().putString("aes_key", wrapped).apply(); }'),
    j('    void a() { c.init(1, key, new IvParameterSpec("0123456789abcdef".getBytes())); }'),
    j('    void a() throws Exception { InputStream in = assets.open("pinned.bks"); }'),
], ids=["alias", "alias-v1", "wrapped", "iv", "file-name"])
def test_a_key_name_is_not_a_key(tmp_path, files):
    result = grep(tmp_path, "STORAGE-04", files)
    assert result.status == Status.REVIEW, (result.summary, result.evidence)


@pytest.mark.parametrize("files", [
    j('    void a() { s = new SecretKeySpec(new byte[]{18, 52, 86, 120, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}, "AES"); }'),
    j('    void a() { s = new SecretKeySpec("minipay-key-2021".getBytes(), "AES"); }'),
    j('    void a() { s = new SecretKeySpec(Base64.decode("bXlGaXh0dXJlS2V5MTIzNA==", 0), "AES"); }'),
    j(f'    static final String PEM = "{PEM_HEAD}\\n{BODY}\\n";'),
    j('    void a() throws Exception { KeyStore ks = KeyStore.getInstance("BKS"); ks.load(in, "Fixture2024!".toCharArray()); }'),
], ids=["bytes", "string", "base64", "pem", "key-store"])
def test_key_material_in_the_code_stays_a_weakness(tmp_path, files):
    result = grep(tmp_path, "STORAGE-04", files)
    assert result.status == Status.FAIL, (result.summary, result.evidence)


# ---------------------------------------------------------------------------- 로그
def test_a_media_session_token_of_the_support_library_is_not_a_login_token(tmp_path):
    result = grep(tmp_path, "STORAGE-07", library('    void a() { Log.d("MediaSession", "token=" + this.mMediaSessionToken); }'))
    assert result.status != Status.FAIL, (result.summary, result.evidence)


@pytest.mark.parametrize("flag, status", [("false", Status.REVIEW), ("true", Status.FAIL)])
def test_a_log_behind_a_flag_follows_the_flag(tmp_path, flag, status):
    """같은 파일에서 거짓으로 고정한 표시 뒤의 로그는 실행되지 않는다. 대조군: 참이면 취약이다."""
    files = j(f'    private static final boolean D = {flag};\n    void a(String password) {{ if (D) Log.d("Auth", "pw=" + password); }}')
    result = grep(tmp_path, "STORAGE-07", files)
    assert result.status == status, (result.summary, result.evidence)


@pytest.mark.parametrize("name", ["password", "clientSecret", "apiKey", "accessToken", "session.token"])
def test_logging_a_credential_stays_a_weakness(tmp_path, name):
    result = grep(tmp_path, "STORAGE-07", j(f'    void a() {{ Log.d("Auth", "v=" + {name}); }}'))
    assert result.status == Status.FAIL, (result.summary, result.evidence)


# ---------------------------------------------------------------------------- 주소
@pytest.mark.parametrize("url, status", [
    ("https://user:password@example.org/api", Status.PASS), ("ftp://username:pass@host/path", Status.PASS),
    ("https://admin:password@db.fixture.example/api", Status.FAIL), ("https://admin:password123@db.fixture.example/api", Status.FAIL),
])
def test_a_url_is_a_credential_unless_both_parts_are_placeholders(tmp_path, url, status):
    result = grep(tmp_path, "STORAGE-06", j(f'    static final String U = "{url}";'))
    assert result.status == status, (result.summary, result.evidence)


CLOUD = [
    '"https://firestore.googleapis.com/v1/projects/fixture-app/databases/(default)/documents/users"',
    '"https://firebasestorage.googleapis.com/v0/b/fixture-app.appspot.com/o"', '"gs://fixture-app.firebasestorage.app"',
    '<string name="google_storage_bucket">fixture-app.appspot.com</string>', '"https://fixture-files.s3.ap-northeast-2.amazonaws.com/a.png"',
    '"https://s3.amazonaws.com/fixture-files/a.png"', '"https://fixturestore.blob.core.windows.net/files"',
]


@pytest.mark.parametrize("line", CLOUD)
def test_a_cloud_storage_address_is_a_place_to_check(tmp_path, line):
    """버킷·계정 이름이 적힌 주소는 공개 설정이다. 접근 규칙은 요청해 보아야 알 수 있으므로 취약도 양호도 아니다."""
    path = "resources/res/values/strings.xml" if line.startswith("<") else "sources/com/example/fake/Net.java"
    body = f"<resources>{line}</resources>\n" if line.startswith("<") else f"class Net {{ String u = {line}; }}\n"
    result = run("secrets.scan", android(write_tree(tmp_path / "src", {path: body})), specs("STORAGE-06", "secrets.scan")[0], item="STORAGE-06")
    assert result.status == Status.REVIEW and "클라우드 저장소 접근 규칙 확인" in result.summary, (result.summary, result.evidence)
    assert result.data["credentials"] == 0 and any("인증 없이 목록 조회나 읽기가 되면 취약" in e for e in result.evidence), result.evidence


@pytest.mark.parametrize("line", ['"https://firestore.googleapis.com"', '"https://s3.amazonaws.com"', '"s3.ap-northeast-2.amazonaws.com"', '"https://fixture-app.appspot.com/_ah/api"',
                                  '"blob.core.windows.net"'])
def test_a_service_address_without_a_store_name_is_not_reported(tmp_path, line):
    target = android(write_tree(tmp_path / "src", {"sources/com/example/fake/Net.java": f"class Net {{ String u = {line}; }}\n"}))
    result = run("secrets.scan", target, specs("STORAGE-06", "secrets.scan")[0], item="STORAGE-06")
    assert not any("클라우드 저장소" in text for text in [result.summary, *result.evidence]), (result.summary, result.evidence)


# ---------------------------------------------------------------------------- 매니페스트
@pytest.mark.parametrize("value, found", [("true", True), ("false", False)])
def test_data_kept_after_uninstall_is_reviewed(tmp_path, value, found):
    xml = manifest(app_attrs=f'android:hasFragileUserData="{value}"')
    target = android(write_tree(tmp_path / "jadx", {"resources/AndroidManifest.xml": xml, **j("    void open() { track(1); }")}))
    result = run("source.grep", target, specs("STORAGE-08", "source.grep")[0], item="STORAGE-08")
    assert any("앱 삭제 시 데이터 유지 선택 허용" in e for e in result.evidence) is found, (result.summary, result.evidence)
    assert result.status == Status.REVIEW or not found


# ---------------------------------------------------------------------------- 암호 알고리즘
@pytest.mark.parametrize("files", [
    j('    static final String LEGACY = "AES/ECB/PKCS5Padding";'),
    j('    boolean weak(String t) { return t.equals("DES/ECB/PKCS5Padding"); }'),
    j('    void a() throws Exception { Cipher c = Cipher.getInstance("AES/ECB/NoPadding"); mac(c.doFinal(new byte[16])); }'),
    library('    void a() throws Exception { Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding"); }'),
], ids=["constant", "comparison", "single-block", "library"])
def test_a_weak_cipher_name_without_an_app_call_is_reviewed(tmp_path, files):
    """상수·비교 대상·한 블록 연산·라이브러리 안의 호출은 앱이 데이터를 약하게 암호화한다는 근거가 아니다. 양호로도 보지 않는다."""
    result = grep(tmp_path, "CRYPTO-01", files)
    assert result.status == Status.REVIEW, (result.summary, result.evidence)


@pytest.mark.parametrize("files", [
    j('    void a() throws Exception { Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding"); }'),
    j('    void a() throws Exception { Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding"); }'),
    j('    static final String T = "DESede/ECB/PKCS5Padding";\n    void a() throws Exception { Cipher c = Cipher.getInstance(T); }'),
    k('    fun a() = Cipher.getInstance(\n        "Blowfish/ECB/PKCS5Padding"\n    )'),
], ids=["ecb", "des", "constant-used", "next-line"])
def test_a_weak_cipher_the_app_asks_for_stays_a_weakness(tmp_path, files):
    result = grep(tmp_path, "CRYPTO-01", files)
    assert result.status == Status.FAIL, (result.summary, result.evidence)
    assert not any(e.startswith(f"[{WEAK_CIPHER}]") for e in result.evidence), result.evidence


# ---------------------------------------------------------------------------- 검증기와 표시
def test_the_items_are_on_the_manual_list():
    assert {iid for iid in ITEMS if iid.startswith(("STORAGE-", "CRYPTO-")) and ITEMS[iid].get("manual_list")} >= {
        "STORAGE-04", "STORAGE-09", "CRYPTO-04", "CRYPTO-08", "CRYPTO-10"}


def test_the_validator_knows_the_parameters():
    location = importlib.util.spec_from_file_location("validate_checklist_storage", ROOT / "scripts" / "validate_checklist.py")
    module = importlib.util.module_from_spec(location)
    location.loader.exec_module(module)

    def problems(iid: str, name: str, **change) -> list[str]:
        item = json.loads(json.dumps(ITEMS[iid]))
        for spec in item["checks"]:
            if spec["name"] == name:
                spec["params"] = {**(spec.get("params") or {}), **change}
        return module.validate({"items": [item]}, part=True)

    assert problems("STORAGE-01", "source.grep") == problems("STORAGE-03", "ios.bundle_inventory") == []
    assert problems("STORAGE-01", "source.grep", mode="match_is_review", harmless=None) and problems("STORAGE-01", "source.grep", fail_as_review="")
    assert problems("STORAGE-03", "ios.bundle_inventory", file_sharing="on")
