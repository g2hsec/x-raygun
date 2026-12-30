"""암호·네트워크 행의 세 번째 재검토 회귀.

취약으로 보고하던 무해한 코드(저장된 nonce 의 디코딩, 목록 식별자, 금지 목록의 비교, 버퍼 초기화, 이전 TLS 버전의 비교)와 그 옆의 실제 약점을 짝으로 시험한다.
근거 있는 미발견으로 끝나던 코드(라이브러리에 넘기는 리터럴 키, CryptoJS, 서명 없는 JWT, 시각으로 만든 토큰, 평문 프로토콜)는 취약 또는 확인필요인지 본다.
코드·키·토큰·호스트 값은 모두 지어낸 값이다.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import ITEMS, app
from tests.test_unproven_static import APP, PKG, android, is_proven, run, write_tree
from xraygun.checks import source_grep as sg
from xraygun.models import Status, Target

BUNDLE = "resources/assets/index.android.bundle"
WWW = "resources/assets/www/js/app.js"
SMALI = "smali/com/example/app/Box.smali"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def cases(text: str) -> list[tuple[str, str]]:
    """'언어 코드' 줄 목록. 코드의 ⏎ 는 줄바꿈이다."""
    return [tuple(line.split(" ", 1)) for line in text.strip().splitlines()]


def grep_params(iid: str) -> dict:
    return next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep")


def check(tmp_path: Path, iid: str, kind: str, code: str):
    """코드 한 조각을 앱 클래스(java·cls·kt·smali), JS(js·www), iOS 소스(swift) 또는 지정한 경로의 파일로 두고 항목의 source.grep 행을 실행한다."""
    code = code.replace("⏎", "\n")
    if kind == "swift":
        files = {"App/Box.swift": f"import Foundation\nfunc save() {{\n    {code}\n}}\n"}
        return run("source.grep", Target(platform="ios", source_dir=str(write_tree(tmp_path / "src", files))), grep_params(iid), item=iid)
    smali = f".class public Lcom/example/app/Box;\n.super Ljava/lang/Object;\n\n.method static id()V\n    .locals 4\n\n    {code}\n\n    return-void\n.end method\n"
    files = {"java": {f"{APP}/Box.java": f"package {PKG};\n\npublic class Box {{\n    void save(View v) {{\n        {code}\n    }}\n}}\n"},
             "cls": {f"{APP}/Box.java": f"package {PKG};\n\npublic class Box {{\n    {code}\n}}\n"},
             "kt": {f"{APP}/Box.kt": f"package {PKG}\n\nfun save(v: View) {{\n    {code}\n}}\n"},
             "js": {BUNDLE: code + "\n"}, "www": {WWW: code + "\n"}, "smali": {SMALI: smali}}.get(kind, {kind: code + "\n"})
    return run("source.grep", android(write_tree(tmp_path / "jadx", app(files))), grep_params(iid), item=iid)


def shown(result, label: str) -> bool:
    return any(e.startswith(f"[{label}") for e in result.evidence)


def assert_review(tmp_path: Path, iid: str, kind: str, code: str, label: str = ""):
    """취약도 미발견도 아닌 확인필요이고 그 줄이 증적에 남는지."""
    result = check(tmp_path, iid, kind, code)
    assert result.status == Status.REVIEW, (result.status, result.summary, result.evidence)
    assert not label or shown(result, label), result.evidence


def assert_fail(tmp_path: Path, iid: str, kind: str, code: str, label: str = ""):
    result = check(tmp_path, iid, kind, code)
    assert result.status == Status.FAIL, (result.status, result.summary, result.evidence)
    assert not label or shown(result, label), result.evidence


# --- CRYPTO-02: GCM nonce ---------------------------------------------------------------------------------

@pytest.mark.parametrize("kind, code", cases(r'''
java cipher.init(2, secretKey, new GCMParameterSpec(128, Base64.decode(strArr[0], 0)));
java cipher.init(1, secretKey, new GCMParameterSpec(128, Base64.decode(str, 2)));
kt cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, Base64.decode(parts[0], Base64.NO_WRAP)))
'''))
def test_decoded_stored_nonce_is_not_a_fixed_nonce(tmp_path, kind, code):
    """암호문과 함께 저장한 nonce 를 디코딩하는 정상 복호화는 고정 nonce 의 근거가 아니다."""
    assert_review(tmp_path, "CRYPTO-02", kind, code, "값의 출처가 드러나지 않는 GCM nonce")


@pytest.mark.parametrize("kind, code", cases(r'''
java cipher.init(1, secretKey, new GCMParameterSpec(128, Base64.decode("AAECAwQFBgcICQoL", 0)));
java cipher.init(1, secretKey, new GCMParameterSpec(128, Base64.decode("AAECAwQFBgcICQoL".getBytes(), 0)));
java cipher.init(1, secretKey, new GCMParameterSpec(128, new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}));
java cipher.init(1, secretKey, new GCMParameterSpec(128, new byte[12]));
java cipher.init(1, secretKey, new GCMParameterSpec(128, new byte[i]));
java cipher.init(1, secretKey, new GCMParameterSpec(128, "fake-nonce-1".getBytes()));
java cipher.init(1, secretKey, new GCMParameterSpec(128, GCM_IV));
java cipher.init(1, secretKey, new GCMParameterSpec(128, Base64.decode(NONCE_B64, 0)));
java cipher.init(1, secretKey, new GCMParameterSpec(128, Base64.decode(Config.NONCE_B64, 0)));
'''))
def test_literal_or_zero_nonce_stays_fail(tmp_path, kind, code):
    """대조군: 리터럴·상수 nonce 와 새로 만든 배열(언제나 0)은 고정 nonce 다."""
    assert_fail(tmp_path, "CRYPTO-02", kind, code, "GCM nonce 고정값")


# --- CRYPTO-02: 16진 상수 ---------------------------------------------------------------------------------

@pytest.mark.parametrize("kind, code", cases(r'''
js __d(function(g,r,i){e.items=[{key:"5f3e9a1b2c4d6e7f",title:"home"},{key:"0a1b2c3d4e5f6071",title:"cart"}]},1,[]);
resources/assets/menu.js var menu = [{ key: "5f3e9a1b2c4d6e7f", title: "home" }];
resources/assets/menu.js var menu = [⏎  {⏎    key: "5f3e9a1b2c4d6e7f",⏎    title: "home",⏎  },⏎];
swift let row = Row(key: "00112233445566778899aabbccddeeff", title: "a")
'''))
def test_hex_label_of_a_list_item_is_review(tmp_path, kind, code):
    """목록 항목의 key 는 식별자일 수 있다. 암호 키라는 근거가 없으면 확인필요."""
    assert_review(tmp_path, "CRYPTO-02", kind, code, "key/iv 라벨에 16진 문자열 리터럴")


@pytest.mark.parametrize("kind, code", cases(r'''
js var c={key:"00112233445566778899aabbccddeeff",iv:"0102030405060708090a0b0c0d0e0f10"};
js var c={iv:"0102030405060708090a0b0c0d0e0f10",mode:1,key:"00112233445566778899aabbccddeeff"};
js var c=t.encryptText({data:e,key:"00112233445566778899aabbccddeeff"});
resources/assets/conf.js var c = {⏎  key: "00112233445566778899aabbccddeeff",⏎  iv: "0102030405060708090a0b0c0d0e0f10",⏎};
swift let c = Box.encrypt(data, key: "00112233445566778899aabbccddeeff")
swift let c = Box.encrypt(⏎        data,⏎        key: "00112233445566778899aabbccddeeff"⏎    )
swift let aes = try AES(key: Array("0123456789abcdef".utf8), blockMode: CBC(iv: iv))
swift let aes = try AES(key: k, blockMode: CBC(iv: "abcdefghijklmnop"))
swift let iv : [UInt8]   = [ 0x00, 0x01, 0x02, 0x03 ]
'''))
def test_hex_label_that_is_a_key_stays_fail(tmp_path, kind, code):
    """대조군: key 와 iv 가 함께 있는 객체와 암호 호출의 key 인자는 하드코딩 키다."""
    assert_fail(tmp_path, "CRYPTO-02", kind, code)


HEX = 'const-string v0, "00112233445566778899aabbccddeeff"'
SPEC = "new-instance v2, Ljavax/crypto/spec/{0};⏎⏎    invoke-direct {{v2, v1{1}}}, Ljavax/crypto/spec/{0};-><init>([B{2})V"
KEY_SPEC, IV_SPEC = SPEC.format("SecretKeySpec", ", v3", "Ljava/lang/String;"), SPEC.format("IvParameterSpec", "", "")


@pytest.mark.parametrize("code", [
    'const-string v0, "9e107d9d372bb6826bd81d3542a419d6"',
    HEX + "⏎⏎    invoke-virtual {v5, v0}, Lcom/example/app/Api;->tag(Ljava/lang/String;)V⏎⏎    invoke-virtual {p0}, Lcom/example/app/Box;->key()[B⏎⏎    move-result-object v1⏎⏎    " + KEY_SPEC,
], ids=["alone", "other-key"])
def test_lone_smali_hex_constant_is_review(tmp_path, code):
    """32자리 16진 상수 하나로는 해시·식별자와 구분되지 않는다. 다른 값으로 만든 키가 같은 메서드에 있어도 마찬가지다."""
    assert_review(tmp_path, "CRYPTO-02", "smali", code, "smali 16진 키 길이 문자열 상수")


@pytest.mark.parametrize("code", [
    HEX + "⏎⏎    .line 12⏎    invoke-virtual {v0}, Ljava/lang/String;->getBytes()[B⏎⏎    move-result-object v1⏎⏎    const-string v3, \"AES\"⏎⏎    " + KEY_SPEC,
    HEX + "⏎⏎    invoke-static {v0}, Lcom/example/app/Hex;->decode(Ljava/lang/String;)[B⏎⏎    move-result-object v1⏎⏎    " + IV_SPEC,
], ids=["key", "iv"])
def test_smali_hex_constant_used_as_key_stays_fail(tmp_path, code):
    """대조군: 상수를 바이트로 바꿔 SecretKeySpec·IvParameterSpec 에 넘기는 흐름은 하드코딩 키·IV 다."""
    assert_fail(tmp_path, "CRYPTO-02", "smali", code, "smali 16진 문자열 상수로 만든 키/IV")


def test_moved_matches_in_library_code_do_not_disappear(tmp_path):
    """라이브러리 코드에서 보고하던 일치도 확인필요로 남고 양호가 되지 않는다."""
    lib = "sources/com/airbnb/lottie/Box.java"
    for i, (iid, code) in enumerate([
        ("CRYPTO-01", 'boolean a(String t) { return "AES/ECB/PKCS5Padding".equals(t); }'),
        ("CRYPTO-02", "Object a(String s) { return new GCMParameterSpec(128, Base64.decode(s, 0)); }"),
        ("CRYPTO-09", "void a(Pool p) { p.initialize(1024); }"),
        ("NETWORK-03", "boolean a(TlsVersion v) { return v == TlsVersion.TLS_1_0; }"),
    ]):
        result = check(tmp_path / str(i), iid, lib, "package com.airbnb.lottie;\nclass Box { " + code + " }")
        assert result.status == Status.REVIEW and any(lib in e for e in result.evidence), (iid, result.summary, result.evidence)


# --- CRYPTO-02: 라이브러리에 넘기는 리터럴 키 ---------------------------------------------------------------

@pytest.mark.parametrize("kind, code", cases(r'''
java Object o = Algorithm.HMAC256("fake-signing-secret-2024");
kt val a = Algorithm.HMAC512("fake-signing-secret-2024".toByteArray())
java Object o = Jwts.builder().signWith(SignatureAlgorithm.HS256, "fake-signing-secret-2024").compact();
java Object o = Keys.hmacShaKeyFor("fake-signing-secret-2024-fake-secret".getBytes(StandardCharsets.UTF_8));
kt val k = Keys.hmacShaKeyFor(Decoders.BASE64.decode("ZmFrZS1zZWNyZXQtZmFrZS1zZWNyZXQtZmFrZS1zZWNyZXQ="))
java Object o = SQLiteDatabase.openOrCreateDatabase(file, "fake-db-pass-2024", (SQLiteDatabase.CursorFactory) null);
kt val db = SQLiteDatabase.openOrCreateDatabase(⏎        ctx.getDatabasePath("shop.db"),⏎        "fake-db-pass-2024",⏎        null⏎    )
java Object o = new SupportFactory(SQLiteDatabase.getBytes("fake-db-pass-2024".toCharArray()));
kt val f = SupportFactory("fake-db-pass-2024".toByteArray())
java Object o = new RealmConfiguration.Builder().encryptionKey("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".getBytes()).build();
www function enc(m) {⏎  return CryptoJS.AES.encrypt(m, "fake-front-secret").toString();⏎}
www var c = CryptoJS.AES.encrypt(JSON.stringify({a: 1}), CryptoJS.enc.Utf8.parse("fake-key-0123456"), {iv: iv});
www var c = CryptoJS.HmacSHA256(body, 'fake-hmac-key');
'''))
def test_literal_key_given_to_a_library_is_fail(tmp_path, kind, code):
    """JWT·SQLCipher·Realm·CryptoJS 의 키 인자가 문자열 리터럴이면 하드코딩 키다."""
    assert_fail(tmp_path, "CRYPTO-02", kind, code)


@pytest.mark.parametrize("kind, code", cases(r'''
kt val a = Algorithm.HMAC256(secret)
kt val a = Algorithm.HMAC256("$secret")
java Object o = Algorithm.HMAC256("fake-" + BuildConfig.S);
java Object o = Jwts.builder().signWith(getKey(), SignatureAlgorithm.HS256).compact();
java Object o = Keys.hmacShaKeyFor(Decoders.BASE64.decode(str));
kt val f = SupportFactory(passphrase)
kt val db = helper.getWritableDatabase("shop")
kt val c = RealmConfiguration.Builder().encryptionKey(key).build()
www var c = CryptoJS.AES.encrypt(m, k);
sources/com/example/fake/Db.java package com.example.fake;⏎import net.sqlcipher.database.SQLiteDatabase;⏎class Db { Object a(File f, String p) { return SQLiteDatabase.openOrCreateDatabase(f, p, null); } }
'''))
def test_key_of_unknown_source_given_to_a_library_is_review(tmp_path, kind, code):
    """같은 호출의 키가 리터럴이 아니면 출처를 알 수 없으므로 확인필요."""
    assert_review(tmp_path, "CRYPTO-02", kind, code)


@pytest.mark.parametrize("kind, code", cases(r'''
java SQLiteDatabase d = openOrCreateDatabase("shop.db", 0, null);
java Object d = SQLiteDatabase.openOrCreateDatabase(file, (SQLiteDatabase.CursorFactory) null); Object e = helper.getWritableDatabase();
www var db = window.openDatabase("shopdb", "1.0", "Shop DB", 200000);
'''))
def test_database_calls_without_a_key_keep_their_status(tmp_path, kind, code):
    """대조군: 암호를 쓰지 않는 안드로이드·WebSQL 데이터베이스 호출에는 키 인자가 없다."""
    assert is_proven(check(tmp_path, "CRYPTO-02", kind, code))


# --- CRYPTO-01: 변환 문자열의 비교 ------------------------------------------------------------------------

@pytest.mark.parametrize("kind, code", cases(r'''
java if ("AES/ECB/PKCS5Padding".equals(str)) { throw new IllegalArgumentException(); }
java if (str.equals("AES/ECB/PKCS5Padding")) { throw new IllegalArgumentException(); }
java if (Intrinsics.areEqual(str, "AES/ECB/PKCS5Padding") || str.contains("DES/CBC/PKCS5Padding")) { throw new IllegalArgumentException(); }
java switch (str) {⏎        case "AES/ECB/PKCS5Padding":⏎            throw new IllegalArgumentException();⏎        }
kt if (t == "RSA/ECB/NoPadding") error("weak")
kt val denied = t ==⏎        "AES/ECB/PKCS5Padding"
kt val denied =⏎        "AES/ECB/PKCS5Padding".equals(t, ignoreCase = true)
kt val denied = setOf("AES/ECB/PKCS5Padding", "DESede/CBC/PKCS5Padding")
kt val denied = setOf(⏎        "AES/ECB/PKCS5Padding",⏎        "DESede/CBC/PKCS5Padding"⏎    )
kt when (t) {⏎        "AES/ECB/PKCS5Padding", "DES/ECB/PKCS5Padding" -> error("weak")⏎        else -> Unit⏎    }
java String t = "gcm".equals(mode) ? "AES/GCM/NoPadding" : "AES/ECB/PKCS5Padding"; run(t);
java byte[] b = encrypt(data.getBytes(), getKey(), "DES/CBC/PKCS5Padding");
java String label = "AES/ECB/PKCS5Padding"; Object c = Cipher.getInstance(other);
cls Object a(String t) throws Exception { return Cipher.getInstance(t); }⏎    void b() { String t = "AES/ECB/PKCS5Padding"; log(t); }
cls String t() {⏎        return "Blowfish/CBC/PKCS5Padding";⏎    }
kt fun enc(d: ByteArray, t: String = "AES/ECB/PKCS5Padding") = run(d, t)
kt const val T = "RSA/ECB/NoPadding"
kt val t: String =⏎        "AES/ECB/PKCS5Padding"
smali const-string v0, "AES/ECB/PKCS5Padding"
smali const-string v0, "AES/ECB/PKCS5Padding"⏎    const-string v0, "AES/GCM/NoPadding"⏎    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
cls static final String[] DENY = {"AES/ECB/PKCS5Padding", "DES/ECB/NoPadding"};
java Object c = Cipher.getInstance("AESWrap/ECB/NoPadding");
smali const-string v0, "AESWrap/ECB/NoPadding"
'''))
def test_compared_transformation_is_review(tmp_path, kind, code):
    """비교 대상·목록 원소, 선언만 있는 상수, 어디에 쓰이는지 같은 파일에 없는 문자열은 암호화에 쓰인다는 근거가 아니다.
    AESWrap 은 ECB 로 적어도 키 래핑이다. AES/ECB/NoPadding 호출의 판정은 test_certain_code_values 에서 시험한다."""
    assert_review(tmp_path, "CRYPTO-01", kind, code, "실제 사용이 드러나지 않는 ECB·깨진 알고리즘 변환 문자열")


@pytest.mark.parametrize("kind, code", cases(r'''
java Object c = Cipher.getInstance("AES/ECB/PKCS5Padding");
java if (!"AES/ECB/PKCS5Padding".equals(str)) { throw new IllegalArgumentException(); }⏎        Object c = Cipher.getInstance("AES/ECB/PKCS5Padding");
java Object c = Cipher.getInstance("gcm".equals(mode) ? "AES/GCM/NoPadding" : "AES/ECB/PKCS5Padding");
java String t = "AES/ECB/PKCS5Padding"; log(t);⏎        Object c = Cipher.getInstance(t, "BC");
cls static final String T = "AES/ECB/PKCS5Padding"; Object a() throws Exception { return Cipher.getInstance(T); }
cls static final String T = "DESede/CBC/PKCS5Padding"; Object a() throws Exception { return Cipher.getInstance(Box.T); }
kt val c = Cipher.getInstance(if (old) "DES/CBC/PKCS5Padding" else "AES/GCM/NoPadding")
kt val c = Cipher.getInstance(⏎        "AES/ECB/PKCS5Padding"⏎    )
kt val c = Cipher.getInstance(⏎        "DES/CBC/PKCS5Padding",⏎        "BC"⏎    )
kt val t: String =⏎        "AES/ECB/PKCS5Padding"⏎    val c = Cipher.getInstance(t)
smali const-string v0, "AES/ECB/PKCS5Padding"⏎    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
'''))
def test_used_transformation_stays_fail(tmp_path, kind, code):
    """대조군: Cipher.getInstance 에 넘기는 ECB·깨진 알고리즘은 문자열을 다음 줄이나 같은 파일의 변수·상수에 적어도 그대로 취약."""
    assert_fail(tmp_path, "CRYPTO-01", kind, code)


@pytest.mark.parametrize("tail", ['!function(e,t){var a="AES/ECB/PKCS5Padding",b=1;t.m=a}(1,2);', '!function(e,t){"AES/ECB/PKCS5Padding"===t&&q()}(1,2);'], ids=["assigned", "compared"])
def test_transformation_far_inside_a_long_line(tmp_path, tail):
    """한 줄이 긴 번들의 뒤쪽에 있는 변환 문자열도 확인할 곳으로 남긴다."""
    assert_review(tmp_path, "CRYPTO-01", "js", "var q=1;" * 4000 + tail, "실제 사용이 드러나지 않는 ECB·깨진 알고리즘 변환 문자열")


@pytest.mark.parametrize("kind, code", cases(r'''
www function enc(m, k) {⏎  return CryptoJS.DES.encrypt(m, k, { mode: CryptoJS.mode.ECB }).toString();⏎}
www var c = CryptoJS.TripleDES.decrypt(m, k).toString();
www var c = CryptoJS.RC4.encrypt(m, k);
www var c = lib.AES.encrypt(m, k, { mode: lib.mode.ECB });
'''))
def test_cryptojs_weak_cipher_is_review(tmp_path, kind, code):
    """CryptoJS 의 DES·3DES·RC4·ECB 호출이 있으면 취약 알고리즘이 없다는 근거가 되지 않는다."""
    assert_review(tmp_path, "CRYPTO-01", kind, code, "CryptoJS 의 깨진 알고리즘·ECB")


# --- CRYPTO-04·06: HMAC-MD5, 서명 없는 JWT ----------------------------------------------------------------

@pytest.mark.parametrize("iid, kind, code", [
    ("CRYPTO-04", "java", 'Object m = Mac.getInstance("HmacMD5");'),
    ("CRYPTO-04", "smali", 'const-string v0, "HmacMD5"'),
    ("CRYPTO-06", "java", "Object t = JWT.create().sign(Algorithm.none());"),
    ("CRYPTO-06", "java", "Object t = Jwts.builder().signWith(SignatureAlgorithm.NONE, (Key) null).compact();"),
])
def test_weak_mac_and_unsigned_jwt_are_review(tmp_path, iid, kind, code):
    """MD5 기반 HMAC 과 서명 없는 JWT 지정은 미발견으로 끝나지 않는다."""
    assert_review(tmp_path, iid, kind, code, "MD5 기반 HMAC" if iid == "CRYPTO-04" else "서명 없는 JWT 알고리즘 지정")


@pytest.mark.parametrize("iid, code", [
    ("CRYPTO-04", 'Object m = Mac.getInstance("HmacSHA256");'),
    ("CRYPTO-06", "Object t = JWT.create().sign(Algorithm.HMAC256(k)); Object m = Mode.NONE; list.none();"),
])
def test_strong_mac_and_signed_jwt_keep_their_status(tmp_path, iid, code):
    """대조군: 안전한 HMAC·서명 지정과 이름만 비슷한 호출은 그대로 둔다."""
    assert is_proven(check(tmp_path, iid, "java", code))


# --- CRYPTO-08: 시각으로 만든 보안 값 ---------------------------------------------------------------------

@pytest.mark.parametrize("kind, code", cases(r'''
java String token = String.valueOf(System.currentTimeMillis());
java String sessionId = "s" + user.getId() + "-" + System.currentTimeMillis();
java hashMap.put("session_id", String.valueOf(System.nanoTime()));
cls String createSessionId() {⏎        return Long.toHexString(System.nanoTime());⏎    }
cls String generateToken() {⏎        StringBuilder sb = new StringBuilder();⏎        sb.append(System.currentTimeMillis());⏎        return sb.toString();⏎    }
kt fun newToken() = System.currentTimeMillis().toString(16)
js var token=Date.now().toString(36);
swift let sessionId = "\(Date().timeIntervalSince1970)"
'''))
def test_security_value_made_from_the_clock_is_review(tmp_path, kind, code):
    """현재 시각으로 만든 토큰·세션 ID 는 예측할 수 있으므로 난수 API 가 없어도 확인필요."""
    assert_review(tmp_path, "CRYPTO-08", kind, code, "현재 시각으로 만든 토큰·세션 ID·nonce")


@pytest.mark.parametrize("kind, code", cases(r'''
java long tokenExpiry = System.currentTimeMillis() + 3600000L; long sessionStart = System.currentTimeMillis();
java boolean validToken = expiry > System.currentTimeMillis();
java long start = System.currentTimeMillis(); String token = prefs.getString("token", "");
cls boolean isValidToken() { return System.currentTimeMillis() < this.expiry; }
cls void setToken(String t) { this.token = t; this.savedAt = System.currentTimeMillis(); }
cls void refreshToken() { this.next = System.currentTimeMillis() + 1000; }
'''))
def test_clock_used_for_expiry_keeps_its_status(tmp_path, kind, code):
    """대조군: 만료 시각의 계산·비교와 저장 시각의 기록은 보안 값 생성이 아니다."""
    assert is_proven(check(tmp_path, "CRYPTO-08", kind, code))


# --- CRYPTO-09: initialize 의 대상 ------------------------------------------------------------------------

@pytest.mark.parametrize("kind, code", cases(r'''
java audioBuffer.initialize(1024);⏎        this.pool.initialize(512, 4);
cls void a(Pool p) { p.initialize(1024); }⏎    KeyPairGenerator b() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048); return g; }
cls KeyPairGenerator a() { return null; }⏎    void b() { a.initialize(1024); }
kt class K(val pool: Pool, val gen: KeyPairGenerator) { fun a() { pool.initialize(1024); gen.initialize(2048) } }
'''))
def test_initialize_of_another_object_is_review(tmp_path, kind, code):
    """버퍼·풀의 initialize(1024) 는 RSA 키 길이가 아니다. KeyPairGenerator 가 같은 파일에 있어도 대상 변수로 구분한다."""
    assert_review(tmp_path, "CRYPTO-09", kind, code, "KeyPairGenerator 인지 드러나지 않는 initialize 호출")


@pytest.mark.parametrize("kind, code", cases(r'''
java KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");⏎        g.initialize(1024);
java KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA"); keyPairGenerator.initialize(512, new SecureRandom());
cls private KeyPairGenerator gen;⏎    void a() throws Exception {⏎        this.gen = KeyPairGenerator.getInstance("RSA");⏎        this.gen.initialize(1024);⏎    }
kt val gen = KeyPairGenerator.getInstance("RSA")⏎    gen.initialize(1024)
java KeyPairGenerator.getInstance("RSA").initialize(1024);
kt val kp = KeyPairGenerator.getInstance("RSA").also { it.initialize(1024) }.generateKeyPair()
kt val kp = KeyPairGenerator.getInstance("RSA", "BC").let { g ->⏎        g.initialize(1024, SecureRandom())⏎        g.genKeyPair()⏎    }
sources/com/example/fake/K.kt package com.example.fake⏎class K {⏎    private lateinit var gen: KeyPairGenerator⏎    fun a() = gen.initialize(1024)⏎}
sources/com/example/fake/K.kt package com.example.fake⏎class K {⏎    private var gen: KeyPairGenerator? = null⏎    fun a() = gen!!.initialize(1024)⏎}
java g.initialize(new RSAKeyGenParameterSpec(1024, RSAKeyGenParameterSpec.F4));
java builder.setKeySize(1024);
'''))
def test_short_rsa_key_stays_fail(tmp_path, kind, code):
    """대조군: KeyPairGenerator 변수의 initialize 와 RSA 전용 설정은 그대로 취약."""
    assert_fail(tmp_path, "CRYPTO-09", kind, code, "RSA 키 길이 2048비트 미만")


# --- NETWORK-03: 이전 TLS 버전 ----------------------------------------------------------------------------

@pytest.mark.parametrize("kind, code, label", [
    ("cls", "boolean a(TlsVersion v) { return v == TlsVersion.TLS_1_0 || v == TlsVersion.TLS_1_1; }", "tlsVersions 인자가 아닌 이전 TLS 버전 상수 참조"),
    ("kt", 'when (v) { TlsVersion.TLS_1_0, TlsVersion.SSL_3_0 -> error("weak"); else -> Unit }', "tlsVersions 인자가 아닌 이전 TLS 버전 상수 참조"),
    ("java", 'Object c = SSLContext.getInstance("SSL");', 'SSLContext 이름 "SSL"'),
    ("java", 'Object c = SSLContext.getInstance("TLSv1");', 'SSLContext 이름 "SSL"'),
    ("java", 'Object c = SSLContext.getInstance("SSLv3");', 'SSLContext 이름 "SSL"'),
])
def test_old_tls_name_without_a_setting_is_review(tmp_path, kind, code, label):
    """이전 버전을 알아보는 비교와 SSLContext 이름은 그 버전을 허용한다는 근거가 아니다 (허용 버전은 플랫폼 기본값)."""
    assert_review(tmp_path, "NETWORK-03", kind, code, label)


@pytest.mark.parametrize("kind, code", cases(r'''
java Object c = new ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_2, TlsVersion.TLS_1_0).build();
kt val s = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)⏎        .tlsVersions(⏎            TlsVersion.TLS_1_2,⏎            TlsVersion.TLS_1_1,⏎        ).build()
java Object c = SSLContext.getInstance("SSL"); s.setEnabledProtocols(new String[]{"TLSv1"});
'''))
def test_old_tls_setting_stays_fail(tmp_path, kind, code):
    """대조군: tlsVersions·setEnabledProtocols 로 이전 버전을 지정하는 코드는 그대로 취약."""
    assert_fail(tmp_path, "NETWORK-03", kind, code)


# --- NETWORK-01: http 밖의 평문 프로토콜 ------------------------------------------------------------------

@pytest.mark.parametrize("kind, code", cases(r'''
java new MqttClient("tcp://broker.example.com:1883", "id").connect();
java String u = "tcp://" + host + ":1883";
cls static final String U = "ftp://files.example.com/pub";
kt val u = "mqtt://$host:1883"
resources/res/values/strings.xml <resources><string name="b">tcp://broker.example.com:1883</string></resources>
java ManagedChannelBuilder.forAddress(h, 80).usePlaintext().build();
'''))
def test_other_plaintext_protocols_are_review(tmp_path, kind, code):
    """MQTT·FTP 주소와 gRPC 평문 채널도 평문 통신이므로 미발견으로 끝나지 않는다."""
    assert_review(tmp_path, "NETWORK-01", kind, code)


@pytest.mark.parametrize("kind, code", cases(r'''
java String u = "ssl://broker.example.com:8883"; String v = "sftp://files.example.com"; String w = "mqtts://broker.example.com"; String l = "tcp://localhost:1883";
java Object o = ManagedChannelBuilder.forAddress(h, 443).usePlaintext(false).build();
sources/io/grpc/ForwardingChannelBuilder.java package io.grpc;⏎public class ForwardingChannelBuilder { Object usePlaintext() { delegate().usePlaintext(); return this; } }
'''))
def test_encrypted_protocols_keep_their_status(tmp_path, kind, code):
    """대조군: TLS 를 쓰는 스킴, 로컬 주소, gRPC 라이브러리 자신의 코드는 평문 통신의 근거가 아니다."""
    assert is_proven(check(tmp_path, "NETWORK-01", kind, code))


# --- 옮긴 추정이 놓치던 형태 --------------------------------------------------------------------------------

@pytest.mark.parametrize("iid, kind, code", [
    ("CRYPTO-02", "resources/assets/config.json", '{key: "00112233445566778899aabbccddeeff"}'),
    ("CRYPTO-02", "resources/assets/conf/key.txt", 'iv: "0102030405060708090a0b0c0d0e0f10"'),
])
def test_data_files_do_not_become_a_proven_absence(tmp_path, iid, kind, code):
    """review_patterns 는 데이터 파일의 일치를 건수로 세지 않으므로 .json·.txt 의 16진 key/iv 는 patterns 가 그대로 센다."""
    assert_fail(tmp_path, iid, kind, code)


@pytest.mark.parametrize("kind, code", [
    ("resources/assets/config.json", '{"transformation": "AES/ECB/PKCS5Padding"}'),
    ("resources/res/raw/config.json", '{⏎  "ciphers": [⏎    "DESede/CBC/PKCS5Padding"⏎  ]⏎}'),
    ("resources/assets/conf/cipher.txt", 'cipher: "AES/ECB/PKCS5Padding"'),
])
def test_a_transformation_in_a_data_file_is_reviewed(tmp_path, kind, code):
    """설정 파일의 변환 문자열은 읽는 코드를 확인해야 쓰임을 알 수 있다. 취약도 근거 있는 양호도 아니다."""
    result = check(tmp_path, "CRYPTO-01", kind, code)
    assert result.status == Status.REVIEW and any("데이터 파일" in e and kind.rsplit("/", 1)[1] in e for e in result.evidence), (result.summary, result.evidence)


@pytest.mark.parametrize("kind, code", cases(r'''
kt val t = when (mode) {⏎        "ecb" -> "AES/ECB/PKCS5Padding"⏎        else -> "AES/GCM/NoPadding"⏎    }
js var o={"mode":"AES/ECB/PKCS5Padding","k":1};enc(o)
swift let c = ["mode": "AES/ECB/PKCS5Padding"]
java map.put("alg", "AES/ECB/PKCS5Padding");
js t[e]="AES/ECB/PKCS5Padding"
kt val t by lazy { "AES/ECB/PKCS5Padding" }
kt val t = if (legacy) {⏎        "AES/ECB/PKCS5Padding"⏎    } else {⏎        "AES/GCM/NoPadding"⏎    }
'''))
def test_transformation_given_to_a_name_is_review(tmp_path, kind, code):
    """when 분기와 블록의 값, 객체 속성, put 의 값은 설정하는 값이지만 Cipher.getInstance 에 닿는지는 호출부를 봐야 한다."""
    assert_review(tmp_path, "CRYPTO-01", kind, code, "실제 사용이 드러나지 않는 ECB·깨진 알고리즘 변환 문자열")


@pytest.mark.parametrize("kind, code", cases(r'''
kt when (t) {⏎        "AES/ECB/PKCS5Padding" -> "AES/GCM/NoPadding"⏎        else -> t⏎    }
js var o={"AES/ECB/PKCS5Padding":!0,"DES/CBC/PKCS5Padding":!0};
js var o=["AES/ECB/PKCS5Padding","DES/CBC/PKCS5Padding"];o.includes(x)
java hashMap.put("AES/ECB/PKCS5Padding", Boolean.TRUE);
java Object s = ImmutableSet.of("AES/ECB/PKCS5Padding");
java Object o = new String[] {"AES/ECB/PKCS5Padding"};
'''))
def test_transformation_used_as_a_name_is_review(tmp_path, kind, code):
    """when 의 조건, 객체·맵의 키, 스크립트 배열의 원소는 금지 목록일 수 있다."""
    assert_review(tmp_path, "CRYPTO-01", kind, code, "실제 사용이 드러나지 않는 ECB·깨진 알고리즘 변환 문자열")


@pytest.mark.parametrize("kind, code", cases(r'''
swift let c = Box.encrypt(data: text.data(using: .utf8)!, key: "00112233445566778899aabbccddeeff")
swift let v = decryptValue(Data(base64Encoded: s), key: "00112233445566778899aabbccddeeff")
js var c=t.encrypt(JSON.stringify(e(1)),{key:"00112233445566778899aabbccddeeff"});
swift let aes = try AES(Box(key: "abcdefghijklmnop").bytes, blockMode: mode)
kt val s = GCMParameterSpec(128, Base64.decode(⏎        "AAECAwQFBgcICQoL", 0))
'''))
def test_literal_key_after_a_nested_call_stays_fail(tmp_path, kind, code):
    """암호 호출의 앞 인자에 괄호가 있거나 리터럴이 다음 줄에 있어도 하드코딩 키·nonce 다."""
    assert_fail(tmp_path, "CRYPTO-02", kind, code)


@pytest.mark.parametrize("kind, code", cases(r'''
java Object o = DbUtil.openOrCreateDatabase(context, "shop.db", null);
java Object o = this.helper.openOrCreateDatabase(context, "shop.db", 1);
'''))
def test_database_name_of_a_helper_is_not_a_key(tmp_path, kind, code):
    """앱의 도우미 메서드는 두 번째 인자로 DB 이름을 받을 수 있다. 암호 인자는 SQLCipher 의 SQLiteDatabase 정적 메서드에서만 확실하다."""
    assert is_proven(check(tmp_path, "CRYPTO-02", kind, code))


def test_cryptojs_module_import_is_review(tmp_path):
    """crypto-js 의 하위 모듈만 불러오는 코드도 키의 출처를 확인할 대상이다."""
    assert_review(tmp_path, "CRYPTO-02", "www", 'import AES from "crypto-js/aes";⏎var c = AES.encrypt(m, "fake-front-secret");')


@pytest.mark.parametrize("code", [
    HEX + "⏎    invoke-virtual {v5, v0}, Lcom/example/app/Api;->tag(Ljava/lang/String;)V⏎    iget-object v0, p0, Lcom/example/app/Box;->k:Ljava/lang/String;⏎"
          "    invoke-virtual {v0}, Ljava/lang/String;->getBytes()[B⏎    move-result-object v1⏎    " + KEY_SPEC,
    HEX + "⏎    invoke-virtual {v0}, Ljava/lang/String;->getBytes()[B⏎    move-result-object v1⏎    invoke-virtual {v4, v1}, Ljava/security/MessageDigest;->update([B)V⏎"
          "    sget-object v1, Lcom/example/app/Box;->k:[B⏎    " + KEY_SPEC,
], ids=["string", "bytes"])
def test_reused_register_breaks_the_smali_flow(tmp_path, code):
    """상수가 든 레지스터에 다른 값을 넣은 뒤 만든 키는 그 상수의 키가 아니다."""
    assert_review(tmp_path, "CRYPTO-02", "smali", code, "smali 16진 키 길이 문자열 상수")


FAR = "⏎".join(f"    int f{i}(int a) {{ return a + {i}; }}" for i in range(60))


@pytest.mark.parametrize("kind, code", [
    ("cls", "private KeyPairGenerator gen;⏎" + FAR + '⏎    void a() throws Exception {⏎        this.gen = KeyPairGenerator.getInstance("RSA");⏎        this.gen.initialize(1024);⏎    }'),
    ("java", 'KeyPairGenerator.getInstance("RSA", Security.getProvider("BC")).initialize(1024);'),
    ("java", "((KeyPairGenerator) this.f12a.getValue()).initialize(1024);"),
    ("kt", "(provider.get() as KeyPairGenerator).initialize(1024)"),
], ids=["far-field", "provider-call", "java-cast", "kotlin-cast"])
def test_short_rsa_key_of_other_spellings_stays_fail(tmp_path, kind, code):
    """선언이 멀리 있는 필드, 인자에 호출이 있는 getInstance, 형 변환도 대상이 KeyPairGenerator 임이 드러난다."""
    assert_fail(tmp_path, "CRYPTO-09", kind, code, "RSA 키 길이 2048비트 미만")


def test_initialize_after_another_generator_is_review(tmp_path):
    """대조군: 다른 변수에 넣은 KeyPairGenerator 는 버퍼의 initialize 를 RSA 키 길이로 만들지 않는다."""
    assert_review(tmp_path, "CRYPTO-09", "java", 'this.gen = KeyPairGenerator.getInstance("RSA"); buffer.initialize(1024);', "KeyPairGenerator 인지 드러나지 않는")


@pytest.mark.parametrize("kind, code", cases(r'''
java Object c = builder.tlsVersions(first(), TlsVersion.TLS_1_0).build();
kt val s = builder.tlsVersions(*listOf(TlsVersion.TLS_1_2).toTypedArray(), TlsVersion.TLS_1_1).build()
sources/com/example/fake/Tls.kt package com.example.fake⏎import okhttp3.TlsVersion.TLS_1_0⏎fun a(b: ConnectionSpec.Builder) = b.tlsVersions(TLS_1_0)
'''))
def test_old_tls_argument_of_other_spellings_stays_fail(tmp_path, kind, code):
    """앞 인자에 괄호가 있거나 상수를 import 해도 tlsVersions 의 인자다."""
    assert_fail(tmp_path, "NETWORK-03", kind, code, "OkHttp 취약 TLS 버전 허용")


# --- 속도 -------------------------------------------------------------------------------------------------

LINE = 16_000
SPACES = {
    "CRYPTO-01": ['Cipher.getInstance(\n', 't =\n', 'f("AES/ECB/X",', 'equals("a","b",', '{x("DES/a/b" ', ';["a","AES/ECB/X"', '"a": ', "{", 'Cipher.getInstance(a?', 't="AES/ECB/X";',
                  'const-string v0, "AES/ECB/X" '],
    "CRYPTO-02": ["key ", 'key:"0123456789abcdef",', "crypt(a,", "iv [", "ECB(", "IvParameterSpec(a", "SecretKeySpec(a.", "CryptoJS.AES.encrypt(a,", "openOrCreateDatabase((a),", '.encryptionKey("a".getBytes(', "crypt((a(b)),", "crypt((", "CBC((", "GCMParameterSpec(1,"],
    "CRYPTO-03": ["KeyGenParameterSpec.Builder(", "KeyGenParameterSpec.Builder(a, PURPOSE_SIGN", "PURPOSE_SIGN|"],
    "CRYPTO-07": ["a.verify()", "Jwts."],
    "CRYPTO-08": ["token=", '"token",', "createToken(){", "token(){return "],
    "CRYPTO-09": ["KeyPairGenerator a ", "a: KeyPairGenerator a ", "KeyPairGenerator.getInstance(a).also{", "val a=KeyPairGenerator.getInstance ", "a=KeyPairGenerator.getInstance((a),", "((KeyPairGenerator)a(", "KeyGenerator"],
    "CRYPTO-10": ["PBEKeySpec( a,", "PBEKeySpec(", "SHA256.hash (data :"],
    "CRYPTO-11": ["rotate", "rotate_"],
    "CRYPTO-13": ["const v1, 0x8000{", "canAuthenticate("],
    "NETWORK-01": ["tcp://", ".usePlaintext("],
    "NETWORK-03": ["tlsVersions(", "tlsVersions((a),", "SSL_CTX_set_min_proto_version (a"],
    "NETWORK-04": ["hostnameVerifier (->", "SslErrorHandler"],
    "NETWORK-05": ["minSdk ", "minSdk = "],
    "NETWORK-06": ["checkServerTrusted"],
}


def hostile(unit: str) -> list[str]:
    """한 줄 16 KB: 반복, 긴 공백, 공백이 끼인 반복, 긴 식별자가 끼인 반복."""
    return [(unit * LINE)[:LINE], (unit + " " * LINE)[:LINE], ((unit + " " * 60) * LINE)[:LINE], ((unit + "a" * 300) * 60)[:LINE]]


@pytest.mark.parametrize("iid", sorted(SPACES))
def test_long_spaces_and_repeats_stay_fast(tmp_path, iid):
    """긴 공백과 반복이 든 16 KB 한 줄에서 정규식 하나가 오래 걸리지 않는다. 상한은 느린 시험 환경을 고려했다."""
    params, slow = grep_params(iid), []
    for key in ("patterns", "usage_patterns", "review_patterns"):
        for rx, desc in sg._compile(params.get(key) or []):
            for text in (t for unit in SPACES[iid] for t in hostile(unit)):
                began = time.perf_counter()
                sum(1 for _ in rx.finditer(text))
                if (spent := time.perf_counter() - began) > 0.12:
                    slow.append((desc, round(spent, 3), text[:40]))
    assert not slow, slow
    for usage in sg._compile_usages([*(params.get("usage_patterns") or []), *(params.get("review_patterns") or [])]):
        for rx in usage.safe:
            for text in (t for unit in SPACES[iid] for t in hostile(unit)):
                began = time.perf_counter()
                sg._spans(rx, text)
                if (spent := time.perf_counter() - began) > 0.12:
                    slow.append((usage.desc, round(spent, 3), text[:40]))
    assert not slow, slow


@pytest.mark.parametrize("iid", sorted(SPACES))
def test_long_line_of_one_file_stays_fast(tmp_path, iid):
    """긴 공백이 든 한 줄이 있는 앱에서 항목의 source.grep 행 전체 시간."""
    root = write_tree(tmp_path, app({f"{APP}/Big{i}.java": f"package {PKG};\n{text}\n" for i, text in enumerate(hostile(SPACES[iid][0]))}))
    began = time.perf_counter()
    run("source.grep", android(root), grep_params(iid), item=iid)
    assert time.perf_counter() - began < 1.5


def test_blank_lines_stay_fast(tmp_path):
    """줄머리의 공백을 허용하는 verify() 패턴이 빈 줄이 이어진 파일에서 줄을 넘어 찾지 않는다."""
    root = write_tree(tmp_path, app({f"{APP}/Blank.java": f"package {PKG};\n" + "\n" * 200_000 + "class Blank {\n    void a() {\n        sig.verify(b);\n    }\n}\n"}))
    began = time.perf_counter()
    result = run("source.grep", android(root), grep_params("CRYPTO-07"), item="CRYPTO-07")
    assert time.perf_counter() - began < 3 and any("Blank.java:200004:" in e for e in result.evidence), result.evidence
