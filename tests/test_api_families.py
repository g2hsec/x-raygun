"""미발견이 단독 근거가 되는 source.grep 행의 API 계열 회귀.

취약한 표기를 나열한 패턴이 일치하지 않는 것은 그 표기가 없다는 뜻일 뿐이다. 그래서 각 행은 해당 API 계열의 사용을 usage_patterns 로 모두 찾고,
안전하다고 코드에서 확인되는 형태(safe)만 제외한다. UNSEEN 은 같은 취약점을 다른 표기로 쓴 코드(확인필요), SAFE 는 계열을 쓰지만 안전이
확인되는 코드(근거가 되는 pass)이다. 같은 규칙의 iOS 실행파일 행(이름의 부재와 링크된 시스템 프레임워크), 코드에서
등록하는 Receiver, 트리에서 읽을 수 없는 앱 코드도 함께 시험한다. 키·토큰 값은 모두 지어낸 값이다.
"""
from __future__ import annotations

import plistlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest
import yaml

from tests.test_ios_checks import clean_binary, make_clean_app, target_for, write_plist
from tests.test_unproven_static import APP, NS, PKG, android, is_proven, is_support, item_status, manifest, run, write_tree
from xraygun.checks import code_scope
from xraygun.checks import source_grep as sg
from xraygun.models import Status

ITEMS = {i["id"]: i for f in sorted((ROOT / "xraygun/checklists/parts").glob("*.yaml")) for i in yaml.safe_load(f.read_text(encoding="utf-8"))["items"]}


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def app(files: dict[str, str | bytes], *, sdk: int = 34) -> dict[str, str | bytes]:
    base = {"resources/AndroidManifest.xml": manifest(components=".Feature0", target_sdk=sdk)}
    return {**base, **{f"{APP}/Feature{i}.java": f"package {PKG};\npublic class Feature{i} {{ int v = {i}; }}\n" for i in range(12)}, **files}


def counted(params: dict) -> dict:
    """patterns 가 무엇을 세는지 볼 때의 params. fail_as_review 는 센 일치를 확인필요로 적을 뿐이므로 빼고 fail 로 구분한다."""
    return {key: value for key, value in params.items() if key != "fail_as_review"}


def grep_item(tmp_path: Path, iid: str, files: dict[str, str | bytes], *, sdk: int = 34, row: int = 0):
    """체크리스트 항목의 source.grep 행을 앱 전체로 대조되는 트리에 실행한다 (params 는 counted)."""
    params = [c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep"][row]
    return run("source.grep", android(write_tree(tmp_path / "jadx", app(files, sdk=sdk))), counted(params), item=iid)


def j(body: str, imports: str = "", cls: str = "Box") -> dict[str, str]:
    return {f"{APP}/{cls.split()[0]}.java": f"package {PKG};\n{imports}\npublic class {cls} {{\n{body}\n}}\n"}


def k(body: str, imports: str = "") -> dict[str, str]:
    return {f"{APP}/Box.kt": f"package {PKG}\n{imports}\n\n{body}\n"}


GCM = 'Cipher c = Cipher.getInstance("AES/GCM/NoPadding"); '
UNSEEN: list[tuple[str, str, dict[str, str]]] = [
    ("CRYPTO-01", "줄바꿈 체인 리터럴", k('fun e(d: ByteArray) = Cipher\n    .getInstance("SEED/CBC/PKCS5Padding")\n    .doFinal(d)')),
    ("CRYPTO-01", "줄바꿈 체인 상수", k('fun e(d: ByteArray) = Cipher\n    .getInstance(Names.ALG)\n    .doFinal(d)')),
    ("CRYPTO-01", "정적 import", j("  Object a = getInstance(Algs.LEGACY);", "import static javax.crypto.Cipher.getInstance;")),
    ("CRYPTO-01", "별칭 import", k("fun e(a: String) = C.getInstance(a)", "import javax.crypto.Cipher as C")),
    ("CRYPTO-02", "키에서 자른 IV", j("  void e(SecretKey key) throws Exception { " + GCM + "c.init(1, key, new GCMParameterSpec(128, Arrays.copyOfRange(key.getEncoded(), 0, 12))); }")),
    ("CRYPTO-02", "인자로 받은 IV", j("  static void e(SecretKey key, byte[] iv) throws Exception { " + GCM + "c.init(1, key, new GCMParameterSpec(128, iv)); }")),
    ("CRYPTO-02", "다른 클래스의 IV", j("  void e(SecretKey key) throws Exception { " + GCM + "c.init(1, key, new GCMParameterSpec(128, Vault.iv())); }")),
    ("CRYPTO-02", "무관한 get 호출이 있는 0 IV", k('fun e(key: SecretKey, m: Map<String, String>) {\n  val iv = ByteArray(12)\n  val alias = m.get("alias")\n'
     '  c.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))\n}')),
    ("CRYPTO-02", "변수 바이트로 만든 키", j('  Object s(String p) { return new SecretKeySpec(p.getBytes(), "AES"); }')),
    ("CRYPTO-03", "여러 줄 Kotlin 용도", k("fun s(a: String) = KeyGenParameterSpec.Builder(\n  a,\n  KeyProperties.PURPOSE_ENCRYPT or\n    KeyProperties.PURPOSE_DECRYPT or\n"
     "    KeyProperties.PURPOSE_SIGN\n).build()")),
    ("CRYPTO-03", "여러 줄 Java 용도", j("  Object s(String a) { return new KeyGenParameterSpec.Builder(a, KeyProperties.PURPOSE_DECRYPT\n      | KeyProperties.PURPOSE_SIGN).build(); }")),
    ("CRYPTO-03", "변수 용도", j("  Object s(String a, int p) { return new KeyGenParameterSpec.Builder(a, p).build(); }")),
    ("CRYPTO-04", "줄바꿈 체인", k("fun h(a: String, d: ByteArray) = MessageDigest\n    .getInstance(a)\n    .digest(d)")),
    ("CRYPTO-06", "줄바꿈 체인", k("fun h(a: String) = Signature\n    .getInstance(a)")),
    ("CRYPTO-08", "java.util 전체 import", k("fun otp() = Random().nextInt(999999)", "import java.util.*")),
    ("CRYPTO-08", "kotlin.random 전체 import", k("fun token() = Random.nextBytes(32)", "import kotlin.random.*")),
    ("CRYPTO-09", "apply 블록", k('fun g() = KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }.generateKeyPair()')),
    ("CRYPTO-09", "다른 클래스 상수", j('  void g() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(CryptoConfig.RSA_BITS); }')),
    ("CRYPTO-09", "필드", j('  int bits = 1024;\n  void g() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(this.bits); }')),
    ("CRYPTO-09", "생성기 인자", j('  void a(KeyPairGenerator g, int i) { g.initialize(i); }\n  void b() throws Exception { a(KeyPairGenerator.getInstance("RSA"), 1 << 10); }')),
    ("STORAGE-07", "Ktor", k("val c = HttpClient(CIO) { install(Logging) { level = LogLevel.ALL } }")),
    ("STORAGE-07", "Napier", k("fun a(r: LoginResponse) { Napier.d(r.toString()) }")),
    ("STORAGE-07", "Logger", j("  void a(LoginResponse r) { Logger.json(r.body()); }")),
    ("STORAGE-07", "래퍼", j('  void a(String r) { XLog.d("resp", r); LogUtils.e(r); }')),
    ("PLATFORM-07", "빈 Intent 와 setAction", j('  void a(Activity a, String t) { Intent i = new Intent(); i.setAction("com.acme.PAY"); i.putExtra("t", t); a.startActivity(i); }')),
    ("PLATFORM-07", "Intent apply", k('fun a(c: Context) { c.startActivity(Intent().apply { action = "com.acme.PAY" }) }')),
    ("PLATFORM-07", "Bundle 에서 꺼낸 Intent", j('  void a() { Intent n = (Intent) getIntent().getExtras().get("next"); startActivity(n); }')),
    ("PLATFORM-07", "공유 Intent", k('fun a(c: Context, card: String) { c.startActivity(Intent(Intent.ACTION_SEND).putExtra(Intent.EXTRA_TEXT, card)) }')),
    ("PLATFORM-08", "콘솔 메시지 통로", k("class C : WebChromeClient() { override fun onConsoleMessage(m: ConsoleMessage): Boolean { pay.run(m.message()); return true } }")),
    ("PLATFORM-08", "변수로 켠 JavaScript", k("fun a(w: WebView) { w.settings.setJavaScriptEnabled(Flags.JS) }")),
    ("PLATFORM-10", "WebView 하위 클래스", j("  void open(String u) { loadUrl(u); }", cls="PayView extends android.webkit.WebView")),
    ("PLATFORM-10", "apply 블록", k("fun a(webView: WebView, url: String) { webView.apply {\n  loadUrl(url)\n} }")),
    ("PLATFORM-10", "평문 주소", j('  void a(WebView w) { w.loadUrl("http://m.acme.com/event"); }')),
    ("CODE-10", "클래스 로더 하위 클래스", j("  Box(String a, ClassLoader c) { super(a, null, null, c); }", cls="Box extends dalvik.system.DexClassLoader")),
    ("CODE-10", "스크립트 엔진", j('  Object a(org.mozilla.javascript.Context c, String s) { return c.evaluateString(null, s, "r", 1, null); }')),
    ("CODE-11", "변수 조건절", j("  Object a(SQLiteDatabase db, String n, String[] v) { String str2 = \"name = '\" + n + \"' AND id = ?\"; return db.query(\"u\", null, str2, v, null, null, null); }")),
    ("CODE-11", "String.format 조건절", j("  Object a(SQLiteDatabase db, String n) { return db.query(\"u\", null, String.format(\"name = '%s'\", n), null, null, null, null); }")),
    ("CODE-11", "수신 객체 없는 호출", k("fun a(db: SQLiteDatabase, sql: String) = with(db) { rawQuery(sql, null) }")),
    ("CODE-11", "결합한 정렬 조건", j('  Object a(SQLiteDatabase db, String o) { return db.query("u", null, null, null, null, null, o + " DESC"); }')),
    ("CODE-11", "변수 조건 삭제", j('  int a(SQLiteDatabase db, String w) { return db.delete("u", w, null); }')),
    ("CODE-12", "onNewIntent 의 URI", j("  protected void onNewIntent(Intent intent) { Uri u = intent.getData(); router.open(u.toString()); }")),
    ("CODE-12", "Kotlin Intent 속성", k("fun a(i: Intent, router: Router) { val u = i.data ?: return\n router.open(u.toString()) }")),
    ("CODE-12", "Binder 입력", j("  public boolean onTransact(int i, Parcel p, Parcel r, int f) { return new File(dir, p.readString()).delete(); }")),
    ("PRIVACY-04", "Kotlin 전화 속성", k("fun a(t: TelephonyManager, w: WifiInfo) = listOf(t.imei, t.subscriberId, t.line1Number, w.macAddress)")),
    ("PRIVACY-04", "네트워크 인터페이스 주소", k('fun a() = NetworkInterface.getByName("wlan0")?.hardwareAddress')),
]
SAFE: list[tuple[str, str, dict[str, str]]] = [
    ("CRYPTO-01", "줄바꿈 체인 GCM", k('fun e(d: ByteArray) = Cipher\n    .getInstance("AES/GCM/NoPadding")\n    .doFinal(d)')),
    ("CRYPTO-01", "RSA OAEP", j('  Object a = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");')),
    ("CRYPTO-02", "난수 IV", j("  void e(SecretKey key) throws Exception { " + GCM + "byte[] iv = new byte[12]; new SecureRandom().nextBytes(iv); c.init(1, key, new GCMParameterSpec(128, iv)); }")),
    ("CRYPTO-02", "Kotlin 난수 IV", k("fun e(key: SecretKey) {\n  val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }\n  c.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))\n}")),
    ("CRYPTO-02", "복호화에 쓰는 저장된 IV", j("  void d(SecretKey key, byte[] b) throws Exception { " + GCM + "c.init(2, key, new GCMParameterSpec(128, Arrays.copyOfRange(b, 0, 12))); }")),
    ("CRYPTO-03", "여러 줄 암복호화 용도", k("fun s(a: String) = KeyGenParameterSpec.Builder(\n  a,\n  KeyProperties.PURPOSE_ENCRYPT or\n    KeyProperties.PURPOSE_DECRYPT\n).build()")),
    ("CRYPTO-04", "줄바꿈 체인 SHA-256", k('fun h(d: ByteArray) = MessageDigest\n    .getInstance("SHA-256")\n    .digest(d)')),
    ("CRYPTO-06", "SHA256withECDSA", j('  Object a = Signature.getInstance("SHA256withECDSA");')),
    ("CRYPTO-08", "SecureRandom 으로 만든 Random", j("  int r() { Random r = new SecureRandom(); return r.nextInt(); }", "import java.security.SecureRandom;")),
    ("CRYPTO-09", "apply 블록 3072", k('fun g() = KeyPairGenerator.getInstance("RSA").apply { initialize(3072) }.generateKeyPair()')),
    ("CRYPTO-09", "Keystore 키", j('  Object g() throws Exception { return KeyGenerator.getInstance("AES", "AndroidKeyStore"); }')),
    ("STORAGE-07", "고정 문구", j('  void a() { XLog.d("app", "started"); Napier.d("ready"); }')),
    ("PLATFORM-07", "명시 Intent", k("fun a(c: Context) { c.startActivity(Intent(c, MainActivity::class.java)) }")),
    ("PLATFORM-10", "고정 https 주소", j('  void a(WebView w) { w.loadUrl("https://m.acme.com/"); }')),
    ("CODE-11", "바인딩", j('  Object a(SQLiteDatabase db, String n) { return db.query("u", null, "name = ?", new String[]{n}, null, null, "id DESC"); }')),
    ("CODE-11", "컬렉션 query", k("fun a(repo: Repo, q: String) = repo.query(q, 10)")),
    ("CODE-12", "앱 내부 파일", j('  Object a() { return new File(getFilesDir(), "cache.bin"); }')),
    ("PRIVACY-04", "무관한 속성", k("fun a(u: User) = listOf(u.name, u.address, u.serialized)")),
]


@pytest.mark.parametrize("iid,files", [(i, f) for i, _, f in UNSEEN], ids=[f"{i}:{n}" for i, n, _ in UNSEEN])
def test_unlisted_spelling_of_a_risky_call_is_review(tmp_path, iid, files):
    """취약 패턴에 없는 표기의 호출은 안전이 코드에서 확인되지 않으므로 확인필요. 추정으로 취약 처리하지 않고 위치를 증적에 남긴다."""
    result = grep_item(tmp_path, iid, files)
    assert result.status == "review", result.summary
    assert any("Box." in e or "PayView." in e for e in result.evidence), result.evidence


@pytest.mark.parametrize("iid,files", [(i, f) for i, _, f in SAFE], ids=[f"{i}:{n}" for i, n, _ in SAFE])
def test_calls_with_a_visible_safe_value_stay_proof(tmp_path, iid, files):
    """대조군: 같은 API 계열이라도 안전한 값이 코드에서 확인되면 미발견은 그대로 단독 근거다."""
    result = grep_item(tmp_path, iid, files)
    assert is_proven(result), (result.status, result.summary, result.evidence)


def test_file_access_default_depends_on_the_target_sdk(tmp_path):
    """setAllowFileAccess 의 기본값은 targetSdk 29 이하에서 허용이다. 끄는 코드가 없는 WebView 는 그때만 확인필요."""
    view = j('  void a(WebView w) { w.loadUrl("https://m.acme.com/"); }')
    closed = j("  void a(WebView w) { w.getSettings().setAllowFileAccess(false); }")
    assert grep_item(tmp_path / "a", "PLATFORM-09", view, sdk=28).status == "review"
    assert is_proven(grep_item(tmp_path / "b", "PLATFORM-09", view, sdk=34))
    assert is_proven(grep_item(tmp_path / "c", "PLATFORM-09", closed, sdk=28))


@pytest.mark.parametrize("params,text,proven", [
    ({"regex": r"\bopen\s*\(", "safe": r'\bopen\s*\(\s*"r"'}, 'a.open("r"); b.open("r");', True),
    ({"regex": r"\bopen\s*\(", "safe": r'\bopen\s*\(\s*"r"'}, 'a.open("r"); b.open(m);', False),
    ({"regex": r"\bopen\s*\(", "safe": [r'\bopen\s*\(\s*"r"', r"\bopen\s*\(\s*READ"]}, 'a.open("r"); b.open(READ);', True),
    ({"regex": r"\bopen\s*\(", "safe": r"\bfill\((\w+)\)[^#]*?(?P<use>open\(\1\))"}, "fill(a); open(a);", True),
    ({"regex": r"\bopen\s*\(", "safe": r"\bfill\((\w+)\)[^#]*?(?P<use>open\(\1\))"}, "fill(a); open(b);", False),
    ({"regex": r"\bopen\s*\(", "requires": r"\bFileStore\b"}, "x.open(m);", True),
    ({"regex": r"\bopen\s*\(", "requires": r"\bFileStore\b"}, "FileStore x; x.open(m);", False),
    ({"regex": r"\bopen\s*\(", "target_sdk_max": 29}, "x.open(m);", True),
    ({"regex": r"\bopen\s*\(", "target_sdk_max": 34}, "x.open(m);", False),
], ids=["safe", "one-unsafe", "safe-list", "safe-use-group", "safe-use-other", "requires-absent", "requires-present", "sdk-above", "sdk-within"])
def test_usage_pattern_conditions(tmp_path, params, text, proven):
    """usage_patterns 의 조건: safe 는 그 형태 안의 호출만 제외하고, requires 는 같은 파일의 전제, target_sdk_max 는 적용되는 targetSdk 상한이다."""
    root = write_tree(tmp_path, app(j(text)))
    result = run("source.grep", android(root), {"patterns": [{"regex": "NEVER_USED"}], "usage_patterns": [{"desc": "열기", **params}]})
    assert (result.status == "review") is not proven and is_proven(result) is proven, (result.status, result.summary)


@pytest.mark.parametrize("key", ["patterns", "usage_patterns", "native_patterns"])
def test_regex_error_names_the_parameter(tmp_path, key):
    """어느 목록의 정규식이 잘못되었는지 결과에서 알 수 있어야 한다."""
    root = write_tree(tmp_path, app({}))
    result = run("source.grep", android(root), {"patterns": [{"regex": "x"}], key: [{"regex": "("}]})
    assert result.status == "error" and result.summary.startswith(key), result.summary


# --- 트리에서 읽을 수 없는 앱 코드 ----------------------------------------------------------------

WEAK_ROW = {"patterns": [{"regex": r"MODE_WORLD_READABLE", "desc": "전역 읽기 허용 모드"}]}
GRADLE = {"app/src/main/AndroidManifest.xml": manifest(components=".MainActivity"),
          "app/src/main/java/com/example/fake/MainActivity.kt": f"package {PKG}\nclass MainActivity : Activity()\n"}


def weak_row(tmp_path: Path, files: dict[str, str | bytes], sub: str = ""):
    root = write_tree(tmp_path / "t", files)
    return run("source.grep", android(root / sub if sub else root), WEAK_ROW)


@pytest.mark.parametrize("files,sub,shown", [
    (app({"resources/AndroidManifest.xml": manifest(components=" ".join([f".Feature{i}" for i in range(6)] + [".pay.PayActivity", ".pay.CardActivity"]))}), "",
     "PayActivity"),
    ({**GRADLE, "app/build.gradle.kts": 'dependencies { implementation(project(":core:crypto")) }\n', "core/crypto/src/main/java/Des.kt": "class Des\n"}, "app", ":core:crypto"),
    ({**GRADLE, "app/build.gradle.kts": 'dependencies { implementation(files("libs/fake-crypto.aar")) }\n', "app/libs/fake-crypto.aar": b"PK\x03\x04" + bytes(200)}, "app", "fake-crypto.aar"),
    (app({"resources/assets/plugin.dex": b"dex\n035\0" + bytes(400)}), "", "plugin.dex"),
    (app({"resources/assets/feature_pay.apk": b"PK\x03\x04" + bytes(400)}), "", "feature_pay.apk"),
    (app(j("  /* This method has failed to decompile.  When submitting a bug report, please provide this stack trace */\n  void a() { }")), "", "디컴파일"),
    (app(j("  void a() {\n    // $FF: Couldn't be decompiled\n  }")), "", "디컴파일"),
], ids=["component-without-class", "module-outside", "aar", "dex", "apk", "cfr", "fernflower"])
def test_app_code_that_cannot_be_read_is_review(tmp_path, files, sub, shown):
    """앱에 들어가지만 읽지 못한 코드가 있으면 읽은 코드의 미발견은 단독 근거가 아니다. 읽지 못한 대상을 밝힌다."""
    result = weak_row(tmp_path, files, sub)
    assert result.status == "review", result.summary
    assert shown in " ".join([result.summary, *result.evidence]), (result.summary, result.evidence)


def test_readable_project_is_proof(tmp_path):
    """대조군: 모듈이 모두 트리 안에 있고, 빌드 도구(gradle-wrapper.jar)와 시험 의존성뿐인 프로젝트의 미발견은 단독 근거다."""
    files = {**GRADLE, "settings.gradle.kts": 'include(":app", ":core:crypto")\n',
             "app/build.gradle.kts": 'dependencies { implementation(project(":core:crypto"))\n testImplementation(project(":testing")) }\n',
             "core/crypto/build.gradle.kts": "plugins { id(\"com.android.library\") }\n",
             "core/crypto/src/main/java/com/example/fake/core/Aes.kt": "package com.example.fake.core\nclass Aes\n",
             "gradle/wrapper/gradle-wrapper.jar": b"PK\x03\x04" + bytes(200)}
    assert is_proven(weak_row(tmp_path, files))


def test_app_class_in_a_library_package_is_app_code(tmp_path):
    """라이브러리 패키지 아래에 회사 이름의 하위 패키지를 만든 클래스는 앱 코드다. 라이브러리 자신의 클래스는 그대로 제외한다."""
    code = "class Enc { int m = MODE_WORLD_READABLE; }\n"
    prefixes = code_scope.app_prefixes("com.fakeshop.app")
    assert code_scope.package_origin("okhttp3/fakeshop/Enc", prefixes) == "app"
    assert code_scope.package_origin("okhttp3/internal/Util", prefixes) == "library"
    files = {"resources/AndroidManifest.xml": f'<manifest {NS} package="com.fakeshop.app"><application><activity android:name=".Main"/></application></manifest>',
             **{f"sources/com/fakeshop/app/{n}.java": f"package com.fakeshop.app;\nclass {n} {{}}\n" for n in ["Main", *[f"F{i}" for i in range(12)]]},
             "sources/okhttp3/fakeshop/Enc.java": "package okhttp3.fakeshop;\n" + code, "sources/okhttp3/internal/Util.java": "package okhttp3.internal;\n" + code}
    root = write_tree(tmp_path, files)
    result = run("source.grep", android(root, package="com.fakeshop.app"), WEAK_ROW)
    assert result.status == "fail" and any("okhttp3/fakeshop/Enc.java" in e for e in result.evidence), result.evidence

# --- iOS 실행파일: 이름의 부재 ----------------------------------------------------------------

SYSTEM = ("/usr/lib/libobjc.A.dylib", "/usr/lib/libSystem.B.dylib", "/System/Library/Frameworks/UIKit.framework/UIKit")


def binary_item(tmp_path: Path, iid: str, strings=(), symbols=(), frameworks: tuple[str, ...] = ()):
    """체크리스트 항목의 ios.binary_strings 행을 그 params 그대로 실행한다. 결과에는 엔진과 같이 support_only 표시를 반영한다."""
    dylibs = SYSTEM + tuple(f"/System/Library/Frameworks/{n}.framework/{n}" for n in frameworks)
    body = clean_binary(extra_strings=strings, symbols=("_main", "_objc_msgSend", *symbols), dylibs=dylibs)
    params = next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "ios.binary_strings")
    result = run("ios.binary_strings", target_for(make_clean_app(tmp_path, binary=body), tmp_path), params, item=iid)
    if params.get("support_only") and result.status == "pass":
        result.data["support_only"] = True
    return result


LINKED = [("AUTH-04", "LocalAuthentication"), ("AUTH-05", "_LocalAuthentication_SwiftUI"), ("PLATFORM-08", "WebKit"), ("PLATFORM-09", "WebKit"),
          ("PLATFORM-10", "_WebKit_SwiftUI"), ("CODE-10", "JavaScriptCore")]


@pytest.mark.parametrize("iid,framework", LINKED, ids=[f"{i}-{f}" for i, f in LINKED])
def test_linked_system_framework_makes_the_missing_names_unproven(tmp_path, iid, framework):
    """그 기능에 필요한 시스템 프레임워크를 링크했으면 이름의 미발견은 근거가 아니다. 대조군: 링크하지 않은 실행파일의 미발견은 보조 근거다."""
    result = binary_item(tmp_path / "a", iid, frameworks=(framework,))
    assert result.status == "review" and framework in result.summary, result.summary
    assert any(framework in e and "CleanApp" in e for e in result.evidence), result.evidence
    clean = binary_item(tmp_path / "b", iid)
    assert clean.status == "pass" and not is_proven(clean), clean.summary


@pytest.mark.parametrize("iid,strings,symbols", [
    ("AUTH-04", ["LARight", "authorizeWithLocalizedReason:completion:"], ["_OBJC_CLASS_$_LARight"]),
    ("AUTH-05", [], ["_OBJC_CLASS_$_LAAuthenticationRequirement"]),
    ("PLATFORM-08", ["setURLSchemeHandler:forURLScheme:"], []),
    ("PLATFORM-08", ["webView:runJavaScriptTextInputPanelWithPrompt:defaultText:initiatedByFrame:completionHandler:"], []),
    ("PLATFORM-09", ["loadFileRequest:allowingReadAccessToURL:"], []),
    ("PLATFORM-09", ["loadData:MIMEType:characterEncodingName:baseURL:"], []),
    ("PLATFORM-10", [], ["_$s15_WebKit_SwiftUI0A4ViewV"]),
    ("CODE-10", [], ["_JSGlobalContextCreate", "_JSEvaluateScript"]),
    ("CODE-10", ["Lua 5.3"], ["_luaL_loadbufferx"]),
    ("CODE-10", ["bundleWithURL:"], []),
    ("CODE-10", [], ["_dlopen_preflight"]),
], ids=lambda v: v if isinstance(v, str) else (v[0][:28] if v else "-"))
def test_other_names_of_the_same_feature_are_review(tmp_path, iid, strings, symbols):
    """같은 기능의 다른 API 이름이 남아 있으면 링크 정보가 없어도 확인필요."""
    result = binary_item(tmp_path, iid, strings, symbols)
    assert result.status == "review" and result.data["counts"], result.summary


@pytest.mark.parametrize("iid", ["CRYPTO-01", "CRYPTO-04", "CRYPTO-08", "CODE-11", "RESILIENCE-13", "PRIVACY-04"])
def test_missing_names_of_statically_linkable_code_only_support(tmp_path, iid):
    """정적 링크한 암호·난수·SQL 코드의 이름은 배포 빌드에서 지워진다. 이름의 부재는 보조 근거이고 항목은 확인필요로 남는다."""
    result = binary_item(tmp_path, iid)
    assert is_support(result) and item_status(result) is Status.REVIEW


def test_url_scheme_check_counts_documents_and_extensions(tmp_path):
    """다른 앱이 파일을 넘기는 문서 형식과 공유 확장도 외부 진입점이다. 대조군: 위젯·알림 확장은 다른 앱의 입력을 받지 않는다."""
    def entry(folder: str, info: dict | None = None, point: str | None = None):
        app_dir = make_clean_app(tmp_path / folder, info_extra=info)
        if point is not None:
            ext = app_dir / "PlugIns" / "Side.appex"
            section = {"NSExtension": {"NSExtensionPointIdentifier": point}} if point else {}
            write_plist(ext / "Info.plist", {"CFBundleIdentifier": "com.example.clean.side", "CFBundleExecutable": "Side", **section})
            (ext / "Side").write_bytes(clean_binary(seed="Side"))
        return run("ios.plist_url_schemes", target_for(app_dir, tmp_path))
    documents = entry("a", {"CFBundleDocumentTypes": [{"CFBundleTypeName": "Shop", "LSItemContentTypes": ["public.data"]}]})
    assert documents.status == "review" and "문서 형식 1개" in documents.summary and any("public.data" in e for e in documents.evidence)
    for folder, point in (("b", "com.apple.share-services"), ("c", "")):
        shared = entry(folder, point=point)
        assert shared.status == "review" and "앱 확장 1개" in shared.summary and any("Side.appex" in e for e in shared.evidence)
    for folder, point in (("d", "com.apple.widgetkit-extension"), ("e", "com.apple.usernotifications.service"), ("f", None)):
        assert is_proven(entry(folder, point=point)), point


@pytest.mark.parametrize("strings,proven", [
    ([], True), (["NSFileProtectionComplete"], True), (["NSFileProtectionNone"], False),
    (["NSFileProtectionCompleteUntilFirstUserAuthentication"], False), (["NSPersistentContainer"], False),
], ids=["none", "same-class", "no-protection", "first-unlock", "core-data"])
def test_default_data_protection_can_be_lowered_per_file(tmp_path, strings, proven):
    """기본 보호 클래스는 파일마다 낮출 수 있다. 낮은 클래스나 Core Data 저장소의 이름이 있으면 entitlements 의 값은 보조 근거다."""
    signed = plistlib.dumps({"application-identifier": "TEAM123456.com.example.clean", "get-task-allow": False,
                             "com.apple.developer.default-data-protection": "NSFileProtectionComplete"}).decode()
    app_dir = make_clean_app(tmp_path, binary=clean_binary(extra_strings=strings, entitlements=signed))
    result = run("ios.entitlements", target_for(app_dir, tmp_path), {"check": "data-protection"})
    assert result.status == "pass" and is_proven(result) is proven, (result.summary, result.evidence)


# --- 실행 중에 등록하는 Receiver -----------------------------------------------------------------

RECEIVERS = [
    ("flag-2", "registerReceiver(r, new IntentFilter(\"com.fake.PAY\"), 2);", False),
    ("compat-exported", "ContextCompat.registerReceiver(this, r, f, ContextCompat.RECEIVER_EXPORTED);", False),
    ("null-permission", "registerReceiver(r, f, null, null);", False),
    ("two-arguments", "registerReceiver(r, f);", False),
    ("permission-of-unknown-level", "registerReceiver(r, f, PERMISSION, null);", False),
    ("not-exported", "ContextCompat.registerReceiver(this, r, f, ContextCompat.RECEIVER_NOT_EXPORTED);", True),
    ("flag-4", "registerReceiver(r, new IntentFilter(\"com.fake.PAY\"), 4);", True),
    ("sticky", "Intent i = registerReceiver(null, new IntentFilter(\"android.intent.action.BATTERY_CHANGED\"));", True),
    ("local-broadcast", "LocalBroadcastManager.getInstance(this).registerReceiver(r, f);", True),
    ("system-broadcast", "registerReceiver(r, new IntentFilter(Intent.ACTION_SCREEN_OFF));", True),
    ("none", "", True),
]


@pytest.mark.parametrize("iid", ["AUTH-01", "PLATFORM-05"])
@pytest.mark.parametrize("call,closed", [(c, ok) for _, c, ok in RECEIVERS], ids=[n for n, _, _ in RECEIVERS])
def test_receiver_registered_in_code_is_an_entry_point(tmp_path, iid, call, closed):
    """매니페스트에 없는 Receiver 도 코드에서 등록하면 외부 진입점이다. 닫힌 등록이 코드에서 확인될 때만 매니페스트 판정이 항목의 근거가 된다."""
    code = grep_item(tmp_path, iid, j(f"  void a() {{ {call} }}"))
    code.data["support_only"] = True                                                # 두 항목의 source.grep 행은 support_only
    root = tmp_path / "jadx"
    exported = run("manifest.exported", android(root, manifest=str(root / "resources/AndroidManifest.xml")))
    assert is_proven(exported), exported.summary
    assert item_status(code, exported) is (Status.PASS if closed else Status.REVIEW), (code.summary, code.evidence)


def test_manifest_alone_does_not_close_the_receivers_of_the_code(tmp_path):
    """소스가 없으면 코드에서 등록하는 Receiver 를 볼 수 없으므로 매니페스트의 미발견은 보조 근거다."""
    root = write_tree(tmp_path, {"AndroidManifest.xml": manifest()})
    result = run("manifest.exported", android(root, source_dir=None, manifest=str(root / "AndroidManifest.xml")))
    assert is_support(result) and item_status(result) is Status.REVIEW and "Receiver" in result.summary, result.summary


# --- feature split 의 매니페스트 -----------------------------------------------------------------

SPLIT_META = '<meta-data android:name="com.android.vending.splits.required" android:value="true"/><meta-data android:name="com.android.vending.splits" android:resource="@xml/splits0"/>'
SPLIT_LIST = '<splits><module name=""><language><entry key="ko" split="config.ko"/></language></module>{}</splits>'
FEATURE = (f'<manifest {NS} package="{PKG}" split="feature_pay"><uses-permission android:name="android.permission.READ_CONTACTS"/><application>'
           '<activity android:name=".PayActivity" android:exported="true"><intent-filter><data android:scheme="fakepay"/></intent-filter></activity></application></manifest>')
SPLIT_PLUGINS = ["manifest.exported", "manifest.permissions", "manifest.deeplinks", "manifest.fileprovider"]


@pytest.mark.parametrize("base", [
    {"body": SPLIT_META}, {"app_attrs": 'android:isSplitRequired="true"'}, {"root_attrs": 'android:requiredSplitTypes="base__abi,feature_pay"'},
], ids=["meta-data", "isSplitRequired", "requiredSplitTypes"])
@pytest.mark.parametrize("plugin", SPLIT_PLUGINS)
def test_base_that_needs_splits_does_not_prove_absence(tmp_path, base, plugin):
    """split 이 있어야 설치되는 base 만 읽었으면 feature split 의 권한·컴포넌트 선언을 보지 못한 것이다. 취약으로 바꾸지는 않는다."""
    root = write_tree(tmp_path, {"resources/AndroidManifest.xml": manifest(**base), **j("")})
    result = run(plugin, android(root, manifest=str(root / "resources/AndroidManifest.xml")))
    assert result.status == "review" and "feature split" in result.summary, result.summary


@pytest.mark.parametrize("plugin", SPLIT_PLUGINS)
def test_split_list_without_feature_modules_is_a_whole_app(tmp_path, plugin):
    """대조군: 모듈별 split 목록이나 함께 추출한 APK 이름에 feature split 이 없으면(ABI·언어·밀도뿐) base 의 선언이 앱 전체다."""
    listed = write_tree(tmp_path / "a", {"resources/AndroidManifest.xml": manifest(body=SPLIT_META), "resources/res/xml/splits0.xml": SPLIT_LIST.format(""), **j("")})
    assert is_proven(run(plugin, android(listed, manifest=str(listed / "resources/AndroidManifest.xml"))))
    pulled = write_tree(tmp_path / "b", {"base.apk": b"PK", "split_config.ko.apk": b"PK", "out/resources/AndroidManifest.xml": manifest(body=SPLIT_META), "out/" + APP + "/Box.java": "class Box {}"})
    target = android(pulled / "out", manifest=str(pulled / "out/resources/AndroidManifest.xml"), apk=str(pulled / "base.apk"))
    assert is_proven(run(plugin, target))
    (pulled / "split_feature_pay.apk").write_bytes(b"PK")
    other = android(pulled / "out", manifest=target.manifest, apk=target.apk)
    assert run(plugin, other).status == "review" and "feature_pay" in run(plugin, other).summary


def test_split_manifest_next_to_the_base_is_read(tmp_path):
    """source_dir 에 함께 디컴파일된 feature split 의 매니페스트는 extra.manifests 에 적지 않아도 병합한다. 나머지 모듈은 이름을 밝힌다."""
    files = {"jadx_base/resources/AndroidManifest.xml": manifest(body=SPLIT_META), "jadx_base/resources/res/xml/splits0.xml": SPLIT_LIST.format('<module name="feature_pay"/>'),
             "jadx_split_feature_pay/resources/AndroidManifest.xml": FEATURE, "apktool_split_feature_pay/AndroidManifest.xml": FEATURE,
             "jadx_split_config/resources/AndroidManifest.xml": FEATURE.replace("feature_pay", "config.ko").replace(".PayActivity", ".Ko")}
    root = write_tree(tmp_path / "a", files)
    target = android(root, manifest=str(root / "jadx_base/resources/AndroidManifest.xml"))
    exported = run("manifest.exported", target)
    assert exported.status == "fail" and any("PayActivity" in e for e in exported.evidence) and not any(".Ko " in e for e in exported.evidence)
    assert "READ_CONTACTS" in " ".join(run("manifest.permissions", target).evidence)
    assert "fakepay" in " ".join(run("manifest.deeplinks", target).evidence)
    assert is_proven(run("manifest.fileprovider", target))                                                     # 모든 모듈을 읽었다
    more = write_tree(tmp_path / "b", {**files, "jadx_base/resources/res/xml/splits0.xml": SPLIT_LIST.format('<module name="feature_pay"/><module name="feature_card"/>')})
    result = run("manifest.fileprovider", android(more, manifest=str(more / "jadx_base/resources/AndroidManifest.xml")))
    assert result.status == "review" and "feature_card" in result.summary and "feature_pay" not in result.summary
