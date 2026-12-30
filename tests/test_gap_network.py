"""실제 앱 점검에서 확인된 누락·잘못된 표시의 회귀: 피닝 없는 클라이언트(NETWORK-06), 비밀번호 해시(CRYPTO-10),
숫자로 남은 인증 상수(CRYPTO-13), 디컴파일된 Kotlin 난수(CRYPTO-08).

- NETWORK-06: 피닝 구현이 있어도 certificatePinner 없이 만든 OkHttp·Retrofit 클라이언트를 따로 알린다. pin-set 하나는 구현 하나다.
- CRYPTO-10: jadx 가 여러 문장으로 나눈 해시 호출도 알린다. 이름의 일부가 pin 인 값(mappingFile 등)은 PIN 이 아니다.
- CRYPTO-13: canAuthenticate(32768)처럼 숫자로 남은 DEVICE_CREDENTIAL 도 잠금 검사다. 생체 전용 값(15, 255)은 아니다.
- CRYPTO-08: CollectionsKt.shuffled(..), RangesKt.random(.., Random.INSTANCE)도 비암호학적 난수다. SecureRandom 을 넘기면 아니다.
핀·키 값과 코드는 모두 지어낸 것이다.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import ITEMS, app, grep_item, j, k
from tests.test_unproven_static import APP, PKG, android, is_proven, is_support, run, write_tree
from xraygun.checks import source_grep as sg

BOX = f"{APP}/Box.java"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def lines(result, desc: str) -> list[int]:
    """설명이 desc 로 시작하는 증적의 줄 번호."""
    return [int(e.split(": ")[0].rsplit(":", 1)[1]) for e in result.evidence if e.startswith(f"[{desc}")]


# --- NETWORK-06: 피닝 없이 만든 클라이언트 -------------------------------------------------------

PIN_A, PIN_B = "sha256/" + "A" * 43 + "=", "sha256/" + "B" * 43 + "="
PINNER = f'new CertificatePinner.Builder().add("api.fake.test", "{PIN_A}").build()'
PINNED = f"  OkHttpClient pinned() {{ return new OkHttpClient.Builder().certificatePinner({PINNER}).build(); }}\n"
CLIENT, RETROFIT = "certificatePinner 지정이 보이지 않는 OkHttp 클라이언트", "client 지정이 보이지 않는 Retrofit"

UNPINNED = [
    ("field", j("  private final OkHttpClient client = new OkHttpClient();\n" + PINNED), CLIENT, 4),
    ("chain", j(PINNED + "  void a() {\n    OkHttpClient c = new OkHttpClient.Builder().build();\n  }"), CLIENT, 6),
    ("chain-options", j("  void a() {\n    OkHttpClient c = new OkHttpClient.Builder().connectTimeout(30L, TimeUnit.SECONDS).addInterceptor(new Interceptor() {\n"
                        "      public Response intercept(Interceptor.Chain chain) { return chain.proceed(chain.request()); }\n    }).build();\n  }\n" + PINNED), CLIENT, 5),
    ("split", j("  OkHttpClient a() {\n    OkHttpClient.Builder builder = new OkHttpClient.Builder();\n    builder.readTimeout(10L, TimeUnit.SECONDS);\n"
                "    return builder.build();\n  }\n" + PINNED), CLIENT, 5),
    ("same-name-in-another-method", j("  Call a(Request r) {\n    OkHttpClient.Builder builder = new OkHttpClient.Builder();\n    return builder.build().newCall(r);\n  }\n"
                                      "  Call b(Request r) {\n    OkHttpClient.Builder builder = new OkHttpClient.Builder();\n    builder.certificatePinner(this.pinner);\n"
                                      "    return builder.build().newCall(r);\n  }"), CLIENT, 5),
    ("pinned-in-a-helper-of-another-builder", j("  Object a() { return new OkHttpClient.Builder().build(); }\n"
                                                "  void pin(OkHttpClient.Builder other) { other.certificatePinner(this.pinner); }"), CLIENT, 4),
    ("default-pinner", j("  Object a = new OkHttpClient.Builder().certificatePinner(CertificatePinner.DEFAULT).build();\n" + PINNED), CLIENT, 4),
    ("getter", j("  void a() { OkHttpClient c = new OkHttpClient.Builder().build(); log(c.certificatePinner()); }\n" + PINNED), CLIENT, 4),
    ("field-used-both-ways", j("  private final OkHttpClient client = new OkHttpClient();\n  public Call a(Request r) { return this.client.newCall(r); }\n"
                               "  public Call b(Request r) { return this.client.newBuilder().certificatePinner(this.pinner).build().newCall(r); }"), CLIENT, 4),
    ("built-client-used-both-ways", j("  private final OkHttpClient client = new OkHttpClient.Builder().build();\n  public Call a(Request r) { return this.client.newCall(r); }\n"
                                      "  public Call b(Request r) { return this.client.newBuilder().certificatePinner(this.pinner).build().newCall(r); }"), CLIENT, 4),
    ("other-tls-settings", j("  Object a = new OkHttpClient.Builder().sslSocketFactory(factory, tm).hostnameVerifier(verifier).build();\n" + PINNED), CLIENT, 4),
    ("kotlin", k("private val client = OkHttpClient()\nval pinned = OkHttpClient.Builder().certificatePinner(pinner).build()"), CLIENT, 4),
    ("kotlin-builder", k("fun pinned(p: CertificatePinner) = OkHttpClient.Builder().certificatePinner(p).build()\nfun plain() = OkHttpClient.Builder()\n    .cache(cache)\n    .build()"), CLIENT, 5),
    ("method-reference", j("  Supplier<OkHttpClient> s = OkHttpClient::new;\n" + PINNED), CLIENT, 4),
    ("retrofit", j('  Retrofit a = new Retrofit.Builder().baseUrl("https://api.fake.test/").addConverterFactory(GsonConverterFactory.create()).build();\n' + PINNED), RETROFIT, 4),
    ("retrofit-split", j("  Retrofit a() {\n    Retrofit.Builder builder = new Retrofit.Builder();\n    builder.baseUrl(BASE);\n    return builder.build();\n  }\n"
                         "  Object b(Api api) { return api.client(1); }\n" + PINNED), RETROFIT, 5),
    ("retrofit-kotlin", k("val pinned = OkHttpClient.Builder().certificatePinner(pinner).build()\nval api = Retrofit.Builder()\n    .baseUrl(BASE)\n    .build()\n    .create(Api::class.java)"),
     RETROFIT, 5),
]


@pytest.mark.parametrize("files,desc,line", [c[1:] for c in UNPINNED], ids=[c[0] for c in UNPINNED])
def test_client_built_without_a_pinner_is_shown_next_to_the_pinned_one(tmp_path, files, desc, line):
    """피닝 구현 흔적이 있어도 핀 없이 만든 클라이언트가 있으면 확인필요이고, 그 생성 위치만 따로 적는다."""
    result = grep_item(tmp_path, "NETWORK-06", files)
    assert result.status == "review" and result.data["review_hits"] == 1, (result.summary, result.evidence)
    assert lines(result, desc) == [line], result.evidence
    assert result.summary.startswith("피닝 구현 흔적 발견 (") and "코드 피닝이 보이지 않는 HTTP 클라이언트 또는 실행 중에 정해지는 핀 값 존재 (1건" in result.summary and "NSC pin-set" in result.summary, result.summary


ALL_PINNED = [
    ("chain", j(PINNED)),
    ("chain-after-interceptor", j("  Object a = new OkHttpClient.Builder().addInterceptor(new Interceptor() {\n      public Response intercept(Interceptor.Chain chain) {\n"
                                  "        Request r = chain.request();\n        return chain.proceed(r);\n      }\n    }).certificatePinner(this.pinner).build();")),
    ("later-statement", j("  OkHttpClient a() {\n    OkHttpClient.Builder builder = new OkHttpClient.Builder();\n    builder.readTimeout(10L, TimeUnit.SECONDS);\n"
                          "    if (!BuildConfig.DEBUG) {\n      builder.certificatePinner(this.pinner);\n    }\n    return builder.build();\n  }")),
    ("derived-chain", j("  Object a = new OkHttpClient().newBuilder().certificatePinner(this.pinner).build();")),
    ("derived-later", j("  public Object a() {\n    OkHttpClient base = new OkHttpClient();\n    return base.newBuilder().cache(null).certificatePinner(this.pinner).build();\n  }")),
    ("okhttp2", j("  Object a() { OkHttpClient c = new OkHttpClient(); c.setCertificatePinner(this.pinner); return c; }")),
    ("trustkit", j("  Object a = new OkHttpClient.Builder().sslSocketFactory(TrustKit.getInstance().getSSLSocketFactory(h), TrustKit.getInstance().getTrustManager(h)).build();")),
    ("trustkit-variables", j("  Object a(String h) {\n    SSLSocketFactory f = TrustKit.getInstance().getSSLSocketFactory(h);\n    X509TrustManager t = TrustKit.getInstance().getTrustManager(h);\n"
                             "    return new OkHttpClient.Builder().sslSocketFactory(f, t).build();\n  }")),
    ("request-builder-in-interceptor", j("  Object a = new OkHttpClient.Builder().addInterceptor(new Interceptor() {\n      public Response intercept(Interceptor.Chain chain) {\n"
                                         "        return chain.proceed(chain.request().newBuilder().header(N, V).build());\n      }\n    }).certificatePinner(this.pinner).build();")),
    ("pinning-trust-manager", j('  String p = "' + PIN_A + '";\n  Object a = new OkHttpClient.Builder().sslSocketFactory(factory, pinningTrustManager).build();')),
    ("retrofit-with-client", j('  Retrofit a(OkHttpClient c) { return new Retrofit.Builder().baseUrl("https://api.fake.test/").client(c).build(); }\n' + PINNED)),
    ("retrofit-client-later", j("  Retrofit a(OkHttpClient c) {\n    Retrofit.Builder b = new Retrofit.Builder().baseUrl(BASE);\n    b.addConverterFactory(f);\n    return b.client(c).build();\n  }\n" + PINNED)),
    ("kotlin-apply", k("fun a() = OkHttpClient.Builder().apply {\n    if (!debug) certificatePinner(pinner)\n    certificatePinner(pinner)\n}.build()\n"
                       "fun b(c: OkHttpClient) = Retrofit.Builder().apply {\n    baseUrl(BASE)\n    client(c)\n}.build()")),
    ("jadx-apply", j("  public final Object a() {\n    OkHttpClient.Builder builder = new OkHttpClient.Builder();\n    OkHttpClient.Builder $this$a_u24lambda_u240 = builder;\n"
                     "    $this$a_u24lambda_u240.certificatePinner(this.pinner);\n    OkHttpClient c = builder.build();\n"
                     "    Retrofit.Builder builder2 = new Retrofit.Builder();\n    Retrofit.Builder $this$a_u24lambda_u241 = builder2;\n"
                     "    $this$a_u24lambda_u241.baseUrl(BASE);\n    $this$a_u24lambda_u241.client(c);\n    return builder2.build();\n  }")),
    ("provider-method", j("  OkHttpClient provideOkHttpClient() { return getOkHttpClient(); }\n" + PINNED)),
]


@pytest.mark.parametrize("files", [f for _, f in ALL_PINNED], ids=[n for n, _ in ALL_PINNED])
def test_pinned_clients_are_not_reported(tmp_path, files):
    """대조군: 같은 체인·뒤의 문장·파생 빌더·TrustKit 으로 핀을 지정한 클라이언트와 클라이언트를 넘긴 Retrofit 은 세지 않는다. 행은 보조 근거로 남는다."""
    result = grep_item(tmp_path, "NETWORK-06", files)
    assert result.status == "pass" and "review_hits" not in result.data, (result.summary, result.evidence)


def test_a_commented_unpinned_client_is_only_an_excluded_line(tmp_path):
    """주석 처리된 클라이언트는 세지 않고, 확인필요와 제외한 줄로만 남긴다."""
    result = grep_item(tmp_path, "NETWORK-06", j("  // OkHttpClient c = new OkHttpClient();\n" + PINNED))
    assert result.status == "review" and "review_hits" not in result.data and result.data["aside_hits"] == 1, (result.summary, result.evidence)


def test_unpinned_client_without_any_pinning_is_named(tmp_path):
    """피닝 흔적이 전혀 없는 앱도 어느 클라이언트를 볼지 알려 준다. 라이브러리 안의 생성은 세지 않는다."""
    lib = {"sources/okhttp3/internal/Dns.java": "package okhttp3.internal;\nclass Dns { Object a = new OkHttpClient(); }\n"}
    result = grep_item(tmp_path, "NETWORK-06", {**j("  Object a = new OkHttpClient();"), **lib})
    assert result.status == "review" and result.data["review_hits"] == 1 and lines(result, CLIENT) == [4], result.evidence
    assert "피닝 구현 흔적(" in result.summary and "없음; 코드 피닝이 보이지 않는" in result.summary
    only_lib = grep_item(tmp_path / "lib", "NETWORK-06", lib)
    assert only_lib.status == "review" and "review_hits" not in only_lib.data


SMALI = ".class public L{}/Net;\n.super Ljava/lang/Object;\n.method public a()V\n    new-instance v0, Lokhttp3/{};\n    invoke-direct {{v0}}, Lokhttp3/{};-><init>()V\n{}    return-void\n.end method\n"
SMALI_PIN = "    invoke-virtual {v0, v1}, Lokhttp3/OkHttpClient$Builder;->certificatePinner(Lokhttp3/CertificatePinner;)Lokhttp3/OkHttpClient$Builder;\n"


@pytest.mark.parametrize("cls,tail,found", [("OkHttpClient", "", [5]), ("OkHttpClient$Builder", "", [5]), ("OkHttpClient$Builder", SMALI_PIN, [])], ids=["plain", "builder", "pinned"])
def test_unpinned_client_in_smali(tmp_path, cls, tail, found):
    body = SMALI.format(PKG.replace(".", "/"), cls, cls, tail)
    result = grep_item(tmp_path, "NETWORK-06", {"smali/com/example/fake/Net.smali": body})
    assert lines(result, CLIENT) == found, result.evidence


NSC = ('<network-security-config>\n  <domain-config>\n    <domain>api.fake.test</domain>\n    <pin-set expiration="2099-01-01">\n'
       '      <pin digest="SHA-256">AAAA</pin>\n      <pin digest="SHA-256">BBBB</pin>\n    </pin-set>\n  </domain-config>\n</network-security-config>\n')


def test_one_pin_set_is_one_finding(tmp_path):
    """pin-set 안의 주 핀·백업 핀은 별개의 구현이 아니다."""
    result = grep_item(tmp_path, "NETWORK-06", {"resources/res/xml/nsc.xml": NSC})
    assert result.status == "pass" and result.data["counts"] == {"NSC pin-set 선언": 1}, result.data
    assert lines(result, "NSC pin-set 선언") == [4] and "(1건)" in result.summary


def test_listed_pin_values_are_one_finding(tmp_path):
    """이어서 적은 핀 값은 구현 하나로 센다. 따로 둔 상수는 각각 센다."""
    listed = grep_item(tmp_path / "a", "NETWORK-06", j(f'  static final String[] PINS = {{\n    "{PIN_A}",\n    "{PIN_B}"\n  }};'))
    assert listed.data["counts"] == {"SPKI SHA-256 핀 값": 1} and lines(listed, "SPKI") == [5], listed.evidence
    apart = grep_item(tmp_path / "b", "NETWORK-06", j(f'  static final String A = "{PIN_A}";\n  static final String B = "{PIN_B}";'))
    assert apart.data["counts"] == {"SPKI SHA-256 핀 값": 2}


def test_pinner_import_is_not_an_implementation(tmp_path):
    """import 문만 있으면 확인필요, 구현이 함께 있으면 구현한 줄만 센다."""
    imports = "import okhttp3.CertificatePinner;"
    assert grep_item(tmp_path / "a", "NETWORK-06", j("", imports)).status == "review"
    body = f"  CertificatePinner p = {PINNER};\n  Object c = new OkHttpClient.Builder().certificatePinner(this.p).build();"
    result = grep_item(tmp_path / "b", "NETWORK-06", j(body, imports))
    assert result.status == "pass" and lines(result, "OkHttp CertificatePinner") == [4, 5], result.evidence
    assert "(2건)" in result.summary


# --- CRYPTO-10: 비밀번호·PIN 의 해시 --------------------------------------------------------------

HASH, ONE_LINE = "MessageDigest 해시 호출", "비밀번호 단순 해시로 키 파생 가능성"
SPLIT = ('  private final String hashCode{0}(String {1}) throws NoSuchAlgorithmException {{\n    MessageDigest messageDigest = MessageDigest.getInstance("{2}");\n'
         "    byte[] bytes = {1}.getBytes(Charsets.UTF_8);\n    Intrinsics.checkNotNullExpressionValue(bytes, \"getBytes(...)\");\n"
         "    byte[] bArrDigest = messageDigest.digest(bytes);\n    return toHex(bArrDigest);\n  }}")


@pytest.mark.parametrize("files", [
    j(SPLIT.format("", "pinValue", "MD5")), j(SPLIT.format("", "input", "SHA-256")),
    k("fun h(input: String) = MessageDigest\n    .getInstance(\"SHA-256\")\n    .digest(input.toByteArray())"),
    j('  void a(String s) { MessageDigest md = MessageDigest.getInstance("SHA-256"); md.update(s.getBytes(), 0, s.length()); this.key = new SecretKeySpec(md.digest(), "AES"); }'),
    j('  byte[] a(byte[] input) { MessageDigest md = MessageDigest.getInstance("MD5"); md.update(input); return new SecretKeySpec(md.digest(), "AES").getEncoded(); }'),
    j('  byte[] a(String s) { MessageDigest md = MessageDigest.getInstance("MD5"); return sum(md, s.getBytes()); }\n'
      "  static byte[] file(InputStream in, MessageDigest md) { byte[] b = new byte[4096]; int n; while ((n = in.read(b)) > 0) { md.update(b, 0, n); } return md.digest(); }"),
], ids=["pin", "helper-parameter", "kotlin-chain", "update-with-length", "encoded-key-afterwards", "file-helper-below"])
def test_split_digest_call_is_shown(tmp_path, files):
    """이름만으로는 입력을 알 수 없으므로 앱의 해시 사용을 중립적인 문구로 알리고 확인필요로 둔다."""
    result = grep_item(tmp_path, "CRYPTO-10", files)
    assert result.status == "review" and result.data["review_hits"] == 1 and result.data["counts"] == {}, result.evidence
    assert len(lines(result, HASH)) == 1 and "비밀번호·PIN 인지" in result.summary and "KDF" in result.summary


def test_digest_in_smali_is_shown(tmp_path):
    body = (f".class public L{PKG.replace('.', '/')}/Hash;\n.method public a([B)[B\n    const-string v0, \"MD5\"\n"
            "    invoke-static {v0}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;\n.end method\n")
    assert lines(grep_item(tmp_path, "CRYPTO-10", {"smali/com/example/fake/Hash.smali": body}), HASH) == [4]


def test_digest_is_shown_next_to_another_finding(tmp_path):
    """다른 패턴이 일치해도 해시 위치를 빠뜨리지 않고, 한 문장 형태는 두 번 적지 않는다."""
    kdf = '  Object f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1");\n'
    both = grep_item(tmp_path / "a", "CRYPTO-10", j(kdf + SPLIT.format("", "input", "MD5")))
    assert both.status == "review" and both.data["counts"] == {"레거시 PRF 또는 취약 PBE 조합": 1} and lines(both, HASH) == [6], both.evidence
    once = grep_item(tmp_path / "b", "CRYPTO-10", k('fun h(pinValue: String) = MessageDigest.getInstance("MD5").digest(pinValue.toByteArray())'))
    assert once.data["counts"] == {ONE_LINE: 1} and "review_hits" not in once.data, once.evidence


@pytest.mark.parametrize("name", ["pin", "pinValue", "userPin", "PIN", "USER_PIN", "pin_code", "pinCode", "pincode", "this.pin", "str_pin", "password", "newPassword", "PWD"])
def test_password_names_still_match_in_one_statement(tmp_path, name):
    result = grep_item(tmp_path, "CRYPTO-10", j(f'  void a() {{ k = MessageDigest.getInstance("SHA-256").digest({name}.getBytes()); }}'))
    assert result.data["counts"] == {ONE_LINE: 1}, result.evidence


@pytest.mark.parametrize("name", ["mappingFile", "spinner", "shippingAddress", "pinnedCert", "opinion", "zipInput", "Pinterest", "typing", "certPins"])
def test_pin_inside_another_word_is_not_a_pin(tmp_path, name):
    result = grep_item(tmp_path, "CRYPTO-10", j(f'  void a() {{ k = MessageDigest.getInstance("SHA-256").digest({name}.readAll()); }}'))
    assert result.data["counts"] == {} and lines(result, HASH) == [4], result.evidence
    key = grep_item(tmp_path / "key", "CRYPTO-10", j('  void a() { k = new SecretKeySpec(pinnedKey.getBytes(), "AES"); }'))
    assert is_support(key) or key.data["counts"] == {}, key.summary


ORDINARY_HASH = [
    ("file-checksum", '  String a(File f) throws Exception {\n    MessageDigest md = MessageDigest.getInstance("SHA-256");\n    FileInputStream in = new FileInputStream(f);\n'
                      "    byte[] bArr = new byte[8192];\n    while (true) {\n      int i = in.read(bArr);\n      if (i <= 0) { break; }\n      md.update(bArr, 0, i);\n    }\n    return hex(md.digest());\n  }"),
    ("app-signature", '  String a(Signature signature) throws Exception {\n    MessageDigest md = MessageDigest.getInstance("SHA");\n    md.update(signature.toByteArray());\n    return hex(md.digest());\n  }'),
    ("signature-array", '  void a(PackageInfo info) throws Exception { MessageDigest md = MessageDigest.getInstance("SHA-256"); md.update(info.signatures[0].toByteArray()); b(md.digest()); }'),
    ("certificate", '  byte[] a(X509Certificate c) throws Exception { return MessageDigest.getInstance("SHA-256").digest(c.getPublicKey().getEncoded()); }'),
    ("pkce", '  byte[] a(String codeVerifier) throws Exception {\n    MessageDigest messageDigest = MessageDigest.getInstance("SHA-256");\n    byte[] bytes = codeVerifier.getBytes(Charsets.US_ASCII);\n'
             "    return messageDigest.digest(bytes);\n  }"),
]


@pytest.mark.parametrize("body", [b for _, b in ORDINARY_HASH], ids=[n for n, _ in ORDINARY_HASH])
def test_hash_of_a_file_or_certificate_is_not_a_password_hash(tmp_path, body):
    """대조군: 입력이 파일 내용·서명·인증서·PKCE 값임이 코드에 보이면 알리지 않는다. 이 행은 근거가 되는 양호를 내지 않는다."""
    result = grep_item(tmp_path, "CRYPTO-10", j(body))
    assert result.status == "pass" and "review_hits" not in result.data, result.evidence
    assert row("CRYPTO-10")["support_only"] is True
    mixed = grep_item(tmp_path / "mixed", "CRYPTO-10", j(SPLIT.format("", "secretInput", "MD5") + "\n" + body))
    assert lines(mixed, HASH) == [5], mixed.evidence


def test_digest_in_a_library_is_not_the_apps(tmp_path):
    lib = {"sources/org/apache/commons/io/Sum.java": 'package org.apache.commons.io;\nclass Sum { Object a = MessageDigest.getInstance("MD5"); }\n'}
    assert grep_item(tmp_path, "CRYPTO-10", lib).status == "pass"


def row(iid: str) -> dict:
    return next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep")


# --- CRYPTO-13: 숫자로 남은 인증 상수 -------------------------------------------------------------

LOCK = "기기 보안 잠금 검사 API"


@pytest.mark.parametrize("files", [
    j("  void a(BiometricManager m) {\n    switch (m.canAuthenticate(32768)) { }\n  }"),
    j("  void a(BiometricManager m) {\n    if (m.canAuthenticate(32783) == 0) { b(); }\n  }"),
    j("  boolean a(Context c) {\n    return BiometricManager.from(c).canAuthenticate(33023) == 0;\n  }"),
    j("  void a(BiometricManager m) {\n    m.canAuthenticate(Build.VERSION.SDK_INT >= 30 ? 32783 : 255);\n  }"),
    j("  void a(BiometricManager m) {\n    int i = Build.VERSION.SDK_INT >= 30 ? 32783 : 33023;\n    m.canAuthenticate(i);\n  }"),
    k("fun a(m: BiometricManager) =\n  m.canAuthenticate(\n    BIOMETRIC_STRONG or DEVICE_CREDENTIAL\n  )"),
    k("fun a(m: BiometricManager): Int {\n  val allowed = Authenticators.BIOMETRIC_WEAK or Authenticators.DEVICE_CREDENTIAL\n  return m.canAuthenticate(allowed)\n}"),
    {"smali/com/example/fake/Lock.smali": f".class public L{PKG.replace('.', '/')}/Lock;\n.method public a(Landroidx/biometric/BiometricManager;)I\n    const v0, 0x80ff\n"
     "    invoke-virtual {p1, v0}, Landroidx/biometric/BiometricManager;->canAuthenticate(I)I\n.end method\n"},
], ids=["credential", "strong", "weak", "conditional", "variable", "kotlin-lines", "kotlin-variable", "smali"])
def test_device_credential_check_is_recognised_as_a_number(tmp_path, files):
    """DEVICE_CREDENTIAL 이 든 값의 조회는 잠금 검사 구현의 흔적이다. 행은 보조 근거까지만 준다."""
    result = grep_item(tmp_path, "CRYPTO-13", files)
    assert result.status == "pass" and sum(result.data["counts"].values()) == 1, (result.summary, result.evidence)
    assert len(lines(result, LOCK)) == 1 and row("CRYPTO-13")["support_only"] is True


@pytest.mark.parametrize("files", [
    j("  boolean a(BiometricManager m) { return m.canAuthenticate(15) == 0; }"),
    j("  boolean a(BiometricManager m) { return m.canAuthenticate(255) == 0; }"),
    j("  boolean a(BiometricManager m) { return m.canAuthenticate() == 0; }"),
    j("  boolean a(BiometricManager m) { return m.canAuthenticate(132768) == 0; }"),
    j("  boolean a(BiometricManager m) { int flags = 32768; use(flags); int i = 255; return m.canAuthenticate(i) == 0; }"),
    j("  void a(PromptInfo.Builder b) { b.setAllowedAuthenticators(32783); }"),
    {"smali/com/example/fake/Lock.smali": f".class public L{PKG.replace('.', '/')}/Lock;\n.method public a(Landroidx/biometric/BiometricManager;)I\n    const v0, 0x80ff\n    const/16 v0, 0xff\n"
     "    invoke-virtual {p1, v0}, Landroidx/biometric/BiometricManager;->canAuthenticate(I)I\n.end method\n"},
], ids=["15", "255", "no-argument", "longer-number", "another-variable", "prompt-setting", "smali-overwritten"])
def test_biometric_only_check_is_not_a_lock_check(tmp_path, files):
    result = grep_item(tmp_path, "CRYPTO-13", files)
    assert result.status == "review" and result.data["counts"] == {}, result.evidence


# --- CRYPTO-08: 디컴파일된 Kotlin 의 난수 ----------------------------------------------------------

NAMED = "보안 값 이름의 변수에 비암호학적 난수 대입"
RANGE = "new IntRange(100000, 999999)"

INSECURE = [
    ("shuffled", j(f"  void a() {{ int otp = ((Number) CollectionsKt.first(CollectionsKt.shuffled({RANGE}))).intValue(); }}")),
    ("shuffled-joined", j('  void a() { String sessionToken = CollectionsKt.joinToString$default(CollectionsKt.shuffled(this.chars), "", null, null, 0, null, null, 62, null); }')),
    ("range", j(f"  void a() {{ String otpCode = String.valueOf(RangesKt.random({RANGE}, Random.INSTANCE)); }}")),
    ("instance", j("  void a() { this.verificationCode = Random.INSTANCE.nextInt(1000, 9999); }")),
    ("default", j("  void a() { int pin = Random.Default.nextInt(1000, 9999); }")),
    ("array-element", j("  void a() { for (int i = 0; i < 16; i++) { salt[i] = (byte) Random.INSTANCE.nextInt(256); } }")),
    ("append", j("  void a() { strOtp += RangesKt.random(new CharRange('0', '9'), Random.INSTANCE); }")),
    ("auth-number", j("  void a() { String authNo = String.valueOf(Random.INSTANCE.nextInt(100000, 999999)); }")),
    ("thread-local", j("  void a() { long nonce = ThreadLocalRandom.current().nextLong(); }")),
    ("string-utils", j("  void a() { String temp_password = RandomStringUtils.randomAlphanumeric(12); }")),
    ("java-random", j("  void a() { byte[] aesKey = seed(new Random()); }")),
    ("constant-name", j("  static final String CSRF_TOKEN = Long.toHexString(ThreadLocalRandom.current().nextLong());")),
    ("kotlin-range", k('fun a() { val otp: String = (100000..999999).random().toString() }')),
    ("kotlin-function", k("fun newSessionId() = Random.nextBytes(16).toHex()")),
    ("kotlin-shuffled", k('val token = ("abc".toList()).shuffled().joinToString("")')),
    ("full-name", j("  void a() { byte[] iv = kotlin.random.Random.INSTANCE.nextBytes(12); }")),
]


@pytest.mark.parametrize("files", [f for _, f in INSECURE], ids=[n for n, _ in INSECURE])
def test_security_value_from_a_plain_random_source_is_named(tmp_path, files):
    """OTP·토큰·키·IV 등의 이름에 비암호학적 난수를 넣는 문장은 Kotlin 의 디컴파일 표기라도 확인필요이고, 그 줄을 가리킨다."""
    result = grep_item(tmp_path, "CRYPTO-08", files)
    assert result.status == "review" and result.data["counts"] == {NAMED: 1}, (result.summary, result.evidence)


NEUTRAL = [
    ("keys", j("  void a() { List keys = CollectionsKt.shuffled(list); }")),
    ("keyboard", j("  void a() { this.keyboard = CollectionsKt.shuffled(this.digits); }")),
    ("no-name", j("  void a() { arrayList.add(CollectionsKt.first(CollectionsKt.shuffled(this.digits))); }")),
    ("in-place", j("  void a() { CollectionsKt.shuffle(this.digits); }")),
    ("java-list", j("  void a() { Collections.shuffle(Arrays.asList(this.digits)); }")),
    ("kotlin-in-place", k("fun a() { digits.shuffle() }")),
    ("quoted-comma", j('  void a() { b(CollectionsKt.shuffled(StringsKt.toList("0,1)"))); }')),
]


@pytest.mark.parametrize("files", [f for _, f in NEUTRAL], ids=[n for n, _ in NEUTRAL])
def test_shuffle_without_a_security_name_is_not_called_one(tmp_path, files):
    """이름이 보안 값이 아니면 보안 값이라고 적지 않는다. 용도를 알 수 없는 기본 난수이므로 미발견의 근거로도 쓰지 않는다."""
    result = grep_item(tmp_path, "CRYPTO-08", files)
    assert result.status == "review" and result.data["counts"] == {} and result.data["usage_hits"] == 1, (result.summary, result.evidence)
    assert any("섞기" in e for e in result.evidence)


@pytest.mark.parametrize("name", ["keys", "keyboard", "keyCode", "monkey", "spinner", "pinned", "mapping", "ivAvatar", "tokenizer", "sessions", "shipping", "drive"])
def test_similar_names_are_not_security_values(tmp_path, name):
    result = grep_item(tmp_path, "CRYPTO-08", j(f"  void a() {{ {name} = Random.INSTANCE.nextInt(9); }}"))
    assert result.data["counts"] == {"비암호학적 난수 API": 1}, result.evidence


SECURE = [
    ("shuffled", j(f"  void a() {{ List otp = CollectionsKt.shuffled({RANGE}, new SecureRandom()); }}")),
    ("shuffled-field", j("  private final SecureRandom secureRandom = new SecureRandom();\n  void a() { List token = CollectionsKt.shuffled(this.chars, this.secureRandom); }")),
    ("shuffled-variable", j("  void a() { SecureRandom r = new SecureRandom(); List token = CollectionsKt.shuffled(CollectionsKt.toList(new CharRange('0', '9')), r); }")),
    ("java-shuffle", j("  void a() { Collections.shuffle(Arrays.asList(this.digits), new SecureRandom()); }")),
    ("next-int", j("  private final SecureRandom secureRandom = new SecureRandom();\n  void a() { int otp = this.secureRandom.nextInt(900000) + 100000; }")),
    ("next-bytes", j("  void a() { byte[] iv = new byte[12]; new SecureRandom().nextBytes(iv); }")),
    ("other-variable-name", j("  private final SecureRandom sRandom = new SecureRandom();\n  void a(byte[] iv) { sRandom.nextBytes(iv); }")),
    ("range", j(f"  void a() {{ int otp = RangesKt.random({RANGE}, PlatformRandomKt.asKotlinRandom(new SecureRandom())); }}", "import kotlin.random.PlatformRandomKt;")),
    ("string-utils", j("  void a() { String token = RandomStringUtils.random(16, 0, 0, true, true, null, new SecureRandom()); }")),
    ("string-utils-secure", j("  void a() { String token = RandomStringUtils.secure().nextAlphanumeric(16); }")),
    ("kotlin", k("fun a() { val otp = digits.shuffled(SecureRandom()) }")),
    ("uuid", j("  void a() { String token = UUID.randomUUID().toString(); }")),
]


@pytest.mark.parametrize("files", [f for _, f in SECURE], ids=[n for n, _ in SECURE])
def test_secure_random_is_not_reported(tmp_path, files):
    """대조군: SecureRandom 을 넘기거나 직접 쓰는 생성은 일치가 아니며, 값의 출처가 코드에 보이므로 미발견이 근거로 남는다."""
    result = grep_item(tmp_path, "CRYPTO-08", files)
    assert is_proven(result), (result.status, result.summary, result.evidence)


def test_a_random_named_like_a_secure_one_is_still_found(tmp_path):
    """변수 이름만 secureRandom 인 java.util.Random 은 생성한 곳에서 드러난다."""
    named = j("  private final Random secureRandom = new Random();\n  int a() { return this.secureRandom.nextInt(9); }")
    assert grep_item(tmp_path / "a", "CRYPTO-08", named).status == "review"
    given = j("  int a(Random secureRandom) { return secureRandom.nextInt(9); }", "import java.util.Random;")
    assert grep_item(tmp_path / "b", "CRYPTO-08", given).status == "review"
    other = j("  void a() { b(RandomStringUtils.randomNumeric(6), new SecureRandom()); }")
    assert grep_item(tmp_path / "c", "CRYPTO-08", other).status == "review", "SecureRandom 이 다른 호출의 인자이면 제외하지 않는다"


# --- 처리 시간 ---------------------------------------------------------------------------------

LONG = [
    "OkHttpClient.Builder().a(b)." * 600, "x = new OkHttpClient();x.newBuilder()." * 450, "x = new Retrofit.Builder().client " * 480, 'MessageDigest.getInstance("MD5") ' * 500,
    "CollectionsKt.shuffled((((" * 620, "otp = x.random" * 1100, "aTokenKeyOtp" * 1300, "v = 32768 + " * 1300, f'"{PIN_A}" ' * 300, "a" * 16384, "certificatePinner(" * 900,
]


@pytest.mark.parametrize("iid", ["NETWORK-06", "CRYPTO-08", "CRYPTO-10", "CRYPTO-13"])
def test_rules_stay_fast_on_long_lines_and_large_files(tmp_path, iid):
    """한 줄 16 KB 의 반복 코드와 200 KB 파일에서도 정규식의 처리 시간이 입력 길이에 비례한다."""
    files = {f"{APP}/Long{i}.java": f"package {PKG};\nclass Long{i} {{ {text} }}\n" for i, text in enumerate(LONG)}
    files[f"{APP}/Big.java"] = f"package {PKG};\nclass Big {{\n" + "  void a() { b.add(c, new D(1, 2)); String s = \"x\"; }\n" * 3800 + "}\n"
    root = write_tree(tmp_path, app(files))
    began = time.perf_counter()
    run("source.grep", android(root), row(iid), item=iid)
    assert time.perf_counter() - began < 6.0
