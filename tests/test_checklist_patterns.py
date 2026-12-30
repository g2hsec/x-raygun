"""체크리스트 조각 01_storage / 02_crypto / 03_auth / 04_network 의 정적 패턴 회귀 테스트와 scripts/validate_checklist.py 규칙 테스트.

실제 플러그인(source.grep, ios.binary_strings)에 조각의 params 를 그대로 넣어 임시 소스 트리·합성 Mach-O 에 대해 실행한다.
- 양성 코퍼스: 패턴별 실제 취약(또는 보호 구현) 코드 한 줄씩 → 항목 모드에 따른 일치 상태(fail/review/pass)
- 음성 코퍼스: 비슷한 식별자·범용 API·안전한 설정을 모은 트리 → 미일치 상태(pass 또는 absent_status), 일치 건수 0
- 부재 판정의 근거: 구현 흔적 행의 support_only, 인자 출처가 드러나지 않는 호출(usage_patterns)과 앱 자체 네이티브 라이브러리(native_patterns)의
  확인필요, 권장 구성(AndroidKeyStore + AES/GCM)의 양호 유지, 패턴 매핑의 알 수 없는 키를 막는 검증기 규칙
- 서드파티 라이브러리 디렉터리(exclude_dirs) 의 일치는 집계하지 않음
- jadx kotlin 표준 라이브러리는 exclude_prefixes(kotlin, kotlinx, sources/kotlin, sources/kotlinx) 로 제외하고 Gradle 소스 루트(app/src/main/kotlin) 는 검사
- ios.binary_strings scope main (NETWORK-06, AUTH-06, AUTH-07, CRYPTO-13): 프레임워크 바이너리에만 있는 심볼은 앱 사용으로 세지 않음
- 흔적이 있어도 약점 부재를 증명하지 못하는 항목(STORAGE-09, AUTH-07, AUTH-09 의 source.grep 과 ios.binary_strings): match_is_review +
  absent_status review 로 양쪽 모두 확인필요 (ios.binary_strings 도 모든 모드에서 absent_status 반영)
- validate_checklist.py: 신규 params 키(max_files, exclude_prefixes, scope, absent_status 전 모드, include_wal, strict_windows,
  extra_dangerous), check 매핑 키 집합(name|check, params, interval, timeout), timeout 범위(5–3600), 요약 문구 형식(CLA-11),
  refs URL(UI-15), MASTG 소속 MASWE 교집합(CLB-01), --part 모드와 병합 파일 검증
- RESILIENCE-15(REQ-03): hybrid 전환과 userdebug/eng·에뮬레이터 jdwp 노출 판정 절차
- 후킹·트래픽 바인딩(P12, DESIGN §7): validate_checklist.py 의 hook.*·flow.* 규칙(스크립트 참조 해석·우회 스크립트 금지·태그 어휘·
  주기와 timeout·session 형식·params 값 형식·요약 문구 표현 규칙·중복 이름·flow.pinning 항목 제한), 병합 체크리스트 수치(스펙 282,
  주기 92, hook.* 48, flow.* 17), 모든 스크립트 참조의 내장 해석, howto 자동화 문단, export_checklist.py 의 scripts·(증적) 표기
- 문장 표현 규칙(CKD-07): 항목 title·description·howto 와 모든 스펙 요약 문구·패턴 설명의 금지 기호(전각 포함)·서술형 종결(해요체 포함)·금지 단어
- hook.observe 판정 의미(CKD-01..04): 병합 스펙을 실제 플러그인과 FakeHooksService 로 평가해 모든 pass 태그의 도달성, 스크립트 기본 태그의
  review/fail 목록 배제, STORAGE-05·AUTH-04/05/06·PLATFORM-10/12 의 판정·요약, 스펙 args 가 hooks.params 를 가리지 않음을 확인
- 머리말 items 와 스펙 scripts 의 정합(GAP SEM-01): 스펙 태그를 내며 머리말 items 로 항목에 연결된 플랫폼의 내장 스크립트는 그 스펙 scripts 에 있어야
  함(검증기 경고 + 병합 체크리스트 전수 확인), 데모 고정 파일의 logging_android verbose 이벤트가 RESILIENCE-13 에서 review 로 집계됨을 실제 플러그인으로 확인
- 문서 정합성(SEC-14, CKD-05/06/08/09): SPEC flow.* 표 = 바인딩, 물결표 범위 금지, 문서 명령의 하위 명령·옵션 실재, 서버 포트 adb reverse 금지,
  HOOKS.md 자동 연결 예제 = 엔진 동작
- 라운드 2(GAP R2-04/R2-16/R2-23): absent_status: pass 의 absent_summary 판단 절은 없음·미사용 등 단정으로 끝날 수 없음(검증기 규칙 + 병합 체크리스트
  전수 + 플러그인 렌더링), docs/HOOKS.md 17절 내장 카탈로그 표 = builtin_catalogue_rows()/--hooks-table, SUMMARY_PLACEHOLDERS = 플러그인 values 키({e} 포함)
- P13 결정 E1: AUTH-02 증적 전용 hook.observe(auth-header), NETWORK-06 의 trust_eval_* 증적, CRYPTO-03 양 플랫폼(crypto_params_ios SecKey 용도 혼용),
  CRYPTO-12 의 biometric_ios 미중복 사유, text_fields_ios card-field 어휘(E2). 리뷰 수정(FIX-checklist_ui_docs): network_apis_ios·trust_eval_ios 의
  E1 행 라우팅(검증기 경고 0건), CRYPTO-03 iOS 정적 점검(SecKey 연산·용도 속성, 주 실행파일 심볼), keychain_access_ios 의 키 사용 조건 태그·라우팅,
  카드 단어 전부가 text_fields 기본 sensitive_hints
기기·네트워크 불필요, 전체 20초 이내.
"""
from __future__ import annotations

import importlib.util
import itertools
import plistlib
import re
import subprocess
import sys
import types
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from xraygun import models as gmodels
from xraygun.checklist import ChecklistError, load_checklist
from xraygun.checks import REGISTRY
from xraygun.checks.base import CheckContext
from xraygun.checks.source_grep import clear_file_cache
from xraygun.models import CheckItem, Target
from xraygun.standards import mastg_index

PARTS = ROOT / "xraygun" / "checklists" / "parts"
MERGED = ROOT / "xraygun" / "checklists" / "mobile_masvs_ko.yaml"
VALIDATOR = ROOT / "scripts" / "validate_checklist.py"
FIXTURE_SCRIPT = ROOT / "xraygun" / "demo" / "ios" / "_make_fixtures.py"
GROUP_A = ["01_storage.yaml", "02_crypto.yaml", "03_auth.yaml", "04_network.yaml"]
ALL_PARTS = sorted(p.name for p in PARTS.glob("*.yaml"))
_PARTS_CACHE: dict[str, dict] = {}
_SEQ = itertools.count()


def _load_module(path: Path, name: str) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


vc = _load_module(VALIDATOR, "validate_checklist_under_test")
mk = _load_module(FIXTURE_SCRIPT, "ios_make_fixtures_a")


# --- 헬퍼 --------------------------------------------------------------------

def part(name: str) -> dict:
    if name not in _PARTS_CACHE:
        _PARTS_CACHE[name] = yaml.safe_load((PARTS / name).read_text(encoding="utf-8"))
    return _PARTS_CACHE[name]


def item(name: str, iid: str) -> dict:
    return next(i for i in part(name)["items"] if i["id"] == iid)


def check_params(it: dict, plugin: str) -> dict | None:
    for c in it.get("checks") or []:
        if isinstance(c, dict) and c.get("name") == plugin:
            return dict(c.get("params") or {})
    return None


def expected_statuses(params: dict) -> tuple[str, str]:
    """(일치 시 상태, 미일치 시 상태) - 플러그인 모드 의미론."""
    mode = params.get("mode", "match_is_fail")
    if mode == "match_is_pass":
        return "pass", str(params.get("absent_status", "review"))
    return ("fail" if mode == "match_is_fail" else "review"), str(params.get("absent_status", "pass"))


def _ctx(target: Target, it: dict) -> CheckContext:
    return CheckContext(target=target, item=CheckItem(id=it["id"], group=it["group"], title=it["title"]), state={})


IOS_FILES = (".swift", ".m", ".plist")


def split_platforms(files: dict[str, str]) -> list[dict[str, str]]:
    """코퍼스를 Android 파일과 iOS 파일로 나눈다. 구현 흔적 행은 점검 대상 플랫폼의 파일만 근거로 세기 때문이다."""
    ios = {rel: text for rel, text in files.items() if rel.endswith(IOS_FILES)}
    return [part for part in ({rel: text for rel, text in files.items() if rel not in ios}, ios) if part]


def grep(tmp_path: Path, name: str, iid: str, files: dict[str, str]):
    """조각 항목의 source.grep params 로 임시 소스 트리를 점검한다. iOS 파일만 있으면 iOS 대상이다. 매니페스트는 트리 밖에 둔다."""
    clear_file_cache()
    root = tmp_path / f"src_{iid}_{next(_SEQ)}"
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    it = item(name, iid)
    params = check_params(it, "source.grep")
    assert params is not None, f"{iid} 에 source.grep 없음"
    params = {key: value for key, value in params.items() if key != "fail_as_review"}      # 센 일치를 확인필요로 적기 전의 판정
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text('<manifest package="com.acme.app"><application/></manifest>', encoding="utf-8")
    ios = all(rel.endswith(IOS_FILES) for rel in files)
    target = Target(platform="ios" if ios else "android", package="com.acme.app", source_dir=str(root), manifest=None if ios else str(manifest))
    return REGISTRY["source.grep"].fn(_ctx(target, it), params)


def binstr(tmp_path: Path, name: str, iid: str, strings: list[str], symbols=("_main", "_objc_msgSend"),
           frameworks: dict[str, list[str]] | None = None, dylibs: tuple[str, ...] = mk.DEFAULT_DYLIBS):
    """조각 항목의 ios.binary_strings params 로 합성 Mach-O 번들을 점검한다.

    frameworks 는 {프레임워크 이름: 문자열 목록} 으로, Frameworks/<이름>.framework/<이름> dylib 를 함께 만든다
    (scope main 이 프레임워크 내부 심볼을 앱 사용으로 세지 않는지 검증용)."""
    app = tmp_path / f"bin_{iid}_{next(_SEQ)}" / "Acme.app"
    app.mkdir(parents=True)
    (app / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": "com.acme.app", "CFBundleExecutable": "Acme", "CFBundleShortVersionString": "1.0",
        "CFBundleVersion": "1", "MinimumOSVersion": "15.0"}))
    (app / "Acme").write_bytes(mk.build_macho(["Hello", *strings], list(symbols), pie=True, canary=True, arc=True, dylibs=dylibs))
    for fw_name, fw_strings in (frameworks or {}).items():
        fw_dir = app / "Frameworks" / f"{fw_name}.framework"
        fw_dir.mkdir(parents=True)
        (fw_dir / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": f"com.acme.{fw_name.lower()}",
                                                            "CFBundleExecutable": fw_name}))
        (fw_dir / fw_name).write_bytes(mk.build_macho(fw_strings, ["_objc_msgSend"], pie=True, canary=True, arc=True,
                                                      filetype=mk.MH_DYLIB, install_name=f"@rpath/{fw_name}.framework/{fw_name}",
                                                      dylibs=mk.DEFAULT_DYLIBS[:5], rpaths=(), seed=fw_name))
    it = item(name, iid)
    params = check_params(it, "ios.binary_strings")
    assert params is not None, f"{iid} 에 ios.binary_strings 없음"
    target = Target(platform="ios", package="com.acme.app", app_dir=str(app))
    return REGISTRY["ios.binary_strings"].fn(_ctx(target, it), params)


def total_hits(result) -> int:
    return sum(result.data.get("counts", {}).values())


# --- 코퍼스 --------------------------------------------------------------------
# POSITIVE: (조각, 항목, 파일명, 내용) - 한 줄씩 단독으로 일치 상태를 내야 한다 (패턴별 회귀).
POSITIVE: list[tuple[str, str, str, str]] = [
    # STORAGE-01 민감 키 저장 (SharedPreferences/DataStore/파일/SQLite/UserDefaults/아카이브, world-readable)
    ("01_storage.yaml", "STORAGE-01", "Prefs.java", 'prefs.edit().putString("password", pw).apply();\n'),
    ("01_storage.yaml", "STORAGE-01", "Session.kt", 'editor.putString("auth_token", token)\n'),
    ("01_storage.yaml", "STORAGE-01", "Store.kt", 'val PIN = stringPreferencesKey("pin_code")\n'),
    ("01_storage.yaml", "STORAGE-01", "Files.java", 'FileOutputStream fos = openFileOutput("password.txt", MODE_PRIVATE);\n'),
    ("01_storage.yaml", "STORAGE-01", "Db.java", 'db.execSQL("CREATE TABLE users (id INTEGER PRIMARY KEY, password TEXT)");\n'),
    ("01_storage.yaml", "STORAGE-01", "Settings.swift", 'UserDefaults.standard.set(pin, forKey: "pin_code")\n'),
    ("01_storage.yaml", "STORAGE-01", "Archive.swift", 'try data.write(to: dir.appendingPathComponent("session_token.dat"))\n'),
    ("01_storage.yaml", "STORAGE-01", "Mode.java", 'SharedPreferences p = getSharedPreferences("app", Context.MODE_WORLD_READABLE);\n'),
    # STORAGE-06 하드코딩 시크릿
    ("01_storage.yaml", "STORAGE-06", "Aws.java", 'static final String ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE";\n'),
    ("01_storage.yaml", "STORAGE-06", "res/values/strings.xml",
     '<string name="maps_server_api_key">AIzaSyA1234567890abcdefghijklmnopqrstuv</string>\n'),      # 앱용 키는 확인필요: test_verdict_fixes_secrets
    ("01_storage.yaml", "STORAGE-06", "keys.txt", "-----BEGIN RSA PRIVATE KEY-----\nMIIEfixtureFixture0123456789\n"),
    ("01_storage.yaml", "STORAGE-06", "Pay.kt", 'val stripe = "sk_live_abcdefghijklmnopqrstuvwxyz"\n'),
    ("01_storage.yaml", "STORAGE-06", "Cfg.java", 'String apiKey = "ZmFrZS1hcGkta2V5LXZhbHVl";\n'),
    ("01_storage.yaml", "STORAGE-06", "local.properties", "api_key=4f3c2e1d9a8b7c6d5e4f\n"),
    ("01_storage.yaml", "STORAGE-06", "build.gradle", 'buildConfigField("String", "API_SECRET", "\\"abc\\"")\n'),
    ("01_storage.yaml", "STORAGE-06", "Auth.java", 'String url = "https://admin:Passw0rd@api.acme.com/v1";\n'),
    ("01_storage.yaml", "STORAGE-06", "Db.kt", 'val password = "Sup3rSecret!"\n'),
    ("01_storage.yaml", "STORAGE-06", "Jwt.swift",
     'let token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"\n'),
    # STORAGE-07 로그·크래시 리포트에 민감 변수 전달
    ("01_storage.yaml", "STORAGE-07", "A.java", 'Log.d(TAG, "pw=" + password);\n'),
    ("01_storage.yaml", "STORAGE-07", "B.kt", 'Log.i("Auth", "token: " + authToken)\n'),
    ("01_storage.yaml", "STORAGE-07", "C.kt", 'println("otp=$otp")\n'),
    ("01_storage.yaml", "STORAGE-07", "D.m", 'NSLog(@"pin %@", pinCode);\n'),
    ("01_storage.yaml", "STORAGE-07", "E.swift", 'print("session \\(sessionToken)")\n'),
    ("01_storage.yaml", "STORAGE-07", "F.java", 'Crashlytics.getInstance().log("user " + password);\n'),
    ("01_storage.yaml", "STORAGE-07", "G.java", 'Log.d(TAG, "input: " + etPassword.getText());\n'),
    ("01_storage.yaml", "STORAGE-07", "H.kt", 'Timber.d("card %s", cardNumber)\n'),
    # CRYPTO-01 취약 대칭 암호·ECB
    ("02_crypto.yaml", "CRYPTO-01", "A.java", 'Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");\n'),
    ("02_crypto.yaml", "CRYPTO-01", "B.java", 'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'),
    ("02_crypto.yaml", "CRYPTO-01", "C.kt", 'val c = Cipher.getInstance("AES")\n'),
    ("02_crypto.yaml", "CRYPTO-01", "D.m", "CCCrypt(kCCEncrypt, kCCAlgorithmDES, kCCOptionPKCS7Padding, key, 8, iv, in, inLen, out, outLen, &moved);\n"),
    ("02_crypto.yaml", "CRYPTO-01", "E.swift", "let opts = CCOptions(kCCOptionECBMode)\n"),
    ("02_crypto.yaml", "CRYPTO-01", "F.smali", 'const-string v0, "DES/ECB/PKCS5Padding"\n\n    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;\n'),
    ("02_crypto.yaml", "CRYPTO-01", "G.java", 'Cipher c = Cipher.getInstance("RSA/ECB/NoPadding");\n'),
    ("02_crypto.yaml", "CRYPTO-01", "H.c", "RC4_set_key(&key, 16, k);\n"),
    ("02_crypto.yaml", "CRYPTO-01", "I.swift", "let aes = try AES(key: key, blockMode: ECB())\n"),
    # CRYPTO-02 하드코딩 키/IV
    ("02_crypto.yaml", "CRYPTO-02", "A.java", 'IvParameterSpec iv = new IvParameterSpec("1234567890abcdef".getBytes());\n'),
    ("02_crypto.yaml", "CRYPTO-02", "B.java", 'SecretKeySpec k = new SecretKeySpec(KEY_BYTES, "AES");\n'),
    ("02_crypto.yaml", "CRYPTO-02", "C.kt", "val spec = IvParameterSpec(ByteArray(16))\n"),
    ("02_crypto.yaml", "CRYPTO-02", "D.java", "GCMParameterSpec g = new GCMParameterSpec(128, IV_BYTES);\n"),
    ("02_crypto.yaml", "CRYPTO-02", "E.swift", "let iv: [UInt8] = [0x00, 0x01, 0x02, 0x03]\n"),
    ("02_crypto.yaml", "CRYPTO-02", "F.swift", 'let aes = try AES(key: "0123456789abcdef", iv: "abcdefghijklmnop")\n'),
    ("02_crypto.yaml", "CRYPTO-02", "G.c", "unsigned char key[16] = { 0x01, 0x02, 0x03 };\n"),
    ("02_crypto.yaml", "CRYPTO-02", "H.smali", 'const-string v0, "0123456789abcdef0123456789abcdef"\ninvoke-virtual {v0}, Ljava/lang/String;->getBytes()[B\nmove-result-object v1\n'
                                             "invoke-direct {v2, v1, v3}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V\n"),
    ("02_crypto.yaml", "CRYPTO-02", "I.m", 'CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, "mysecretkey12345", 16, NULL, in, n, out, m, &moved);\n'),
    # CRYPTO-06 취약 서명 알고리즘 (review)
    ("02_crypto.yaml", "CRYPTO-06", "A.java", 'Signature s = Signature.getInstance("SHA1withRSA");\n'),
    ("02_crypto.yaml", "CRYPTO-06", "B.java", 'KeyPairGenerator g = KeyPairGenerator.getInstance("DSA");\n'),
    ("02_crypto.yaml", "CRYPTO-06", "C.swift", "let sig = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA1, data as CFData, &error)\n"),
    ("02_crypto.yaml", "CRYPTO-06", "D.m", "SecKeyAlgorithm alg = kSecKeyAlgorithmRSASignatureRaw;\n"),
    ("02_crypto.yaml", "CRYPTO-06", "E.smali", 'const-string v1, "MD5withRSA"\n'),
    ("02_crypto.yaml", "CRYPTO-06", "F.c", "EVP_SignInit(ctx, EVP_sha1());\n"),
    # CRYPTO-11 키 교체·유효기간 (match_is_pass)
    ("02_crypto.yaml", "CRYPTO-11", "A.kt", "fun rotateEncryptionKey() {\n"),
    ("02_crypto.yaml", "CRYPTO-11", "B.java", "private static final int KEY_VERSION = 3;\n"),
    ("02_crypto.yaml", "CRYPTO-11", "C.java", "builder.setKeyValidityEnd(expiry);\n"),
    ("02_crypto.yaml", "CRYPTO-11", "D.kt", "val policy = keyRotationPolicy()\n"),
    ("02_crypto.yaml", "CRYPTO-11", "E.swift", "func rekeyDatabase() {\n"),
    # CRYPTO-13 기기 보안 잠금 검사 (match_is_pass)
    ("02_crypto.yaml", "CRYPTO-13", "A.java", "if (keyguardManager.isDeviceSecure()) {\n"),
    ("02_crypto.yaml", "CRYPTO-13", "B.kt", "val secure = km.isKeyguardSecure()\n"),
    ("02_crypto.yaml", "CRYPTO-13", "C.kt", "biometricManager.canAuthenticate(BiometricManager.Authenticators.DEVICE_CREDENTIAL)\n"),
    ("02_crypto.yaml", "CRYPTO-13", "D.swift", "if context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) {\n"),
    ("02_crypto.yaml", "CRYPTO-13", "E.swift", "kSecAttrAccessible as String: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,\n"),
    ("02_crypto.yaml", "CRYPTO-13", "F.java", "int q = dpm.getPasswordQuality(admin);\n"),
    # AUTH-07 추가 인증 (match_is_pass)
    ("03_auth.yaml", "AUTH-07", "A.kt", "val prompt = BiometricPrompt(this, executor, callback)\n"),
    ("03_auth.yaml", "AUTH-07", "B.java", "Intent i = km.createConfirmDeviceCredentialIntent(title, desc);\n"),
    ("03_auth.yaml", "AUTH-07", "C.kt", "fun verifyOtp(code: String): Boolean {\n"),
    ("03_auth.yaml", "AUTH-07", "D.kt", '@POST("/auth/mfa/verify")\n'),
    ("03_auth.yaml", "AUTH-07", "E.swift", "let context = LAContext()\n"),
    ("03_auth.yaml", "AUTH-07", "F.java", "authService.reauthenticate(user);\n"),
    ("03_auth.yaml", "AUTH-07", "G.kt", "fun confirmTransactionPin(pin: String) {\n"),
    # AUTH-09 거래 서명·Protected Confirmation (match_is_pass)
    ("03_auth.yaml", "AUTH-09", "A.java", "ConfirmationPrompt.Builder b = new ConfirmationPrompt.Builder(context);\n"),
    ("03_auth.yaml", "AUTH-09", "B.kt", ".setUserConfirmationRequired(true)\n"),
    ("03_auth.yaml", "AUTH-09", "C.java", "signature.initSign(privateKey);\n"),
    ("03_auth.yaml", "AUTH-09", "D.swift", "guard let sig = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, data as CFData, &error) else {\n"),
    ("03_auth.yaml", "AUTH-09", "E.swift", "kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,\n"),
    ("03_auth.yaml", "AUTH-09", "F.swift", "let key = try SecureEnclave.P256.Signing.PrivateKey()\n"),
    ("03_auth.yaml", "AUTH-09", "G.swift", "let signature = try key.signature(for: digest)\n"),
    # NETWORK-03 TLS 1.2 미만 허용
    ("04_network.yaml", "NETWORK-03", "A.java", 'sslSocket.setEnabledProtocols(new String[]{"TLSv1"});\n'),
    ("04_network.yaml", "NETWORK-03", "B.m", "SSLSetProtocolVersionMin(sslContext, kTLSProtocol1);\n"),
    ("04_network.yaml", "NETWORK-03", "C.kt", ".connectionSpecs(listOf(ConnectionSpec.COMPATIBLE_TLS))\n"),
    ("04_network.yaml", "NETWORK-03", "D.kt", ".tlsVersions(TlsVersion.TLS_1_0)\n"),
    ("04_network.yaml", "NETWORK-03", "E.swift", "config.tlsMinimumSupportedProtocolVersion = .TLSv10\n"),
    ("04_network.yaml", "NETWORK-03", "F.m", "[settings setObject:@(kTLSProtocol1) forKey:(id)kCFStreamSSLLevel];\n"),
    ("04_network.yaml", "NETWORK-03", "G.c", "SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);\n"),
    ("04_network.yaml", "NETWORK-03", "H.c", "const SSL_METHOD *m = TLSv1_client_method();\n"),
    # NETWORK-04 인증서·호스트명 검증 우회 (review)
    ("04_network.yaml", "NETWORK-04", "A.java", "HttpsURLConnection.setDefaultHostnameVerifier(new NullHostnameVerifier());\n"),
    ("04_network.yaml", "NETWORK-04", "B.kt", ".hostnameVerifier { _, _ -> true }\n"),
    ("04_network.yaml", "NETWORK-04", "C.java", "public void checkServerTrusted(X509Certificate[] chain, String authType) {}\n"),
    ("04_network.yaml", "NETWORK-04", "D.java", "class TrustAll implements X509TrustManager {\n"),
    ("04_network.yaml", "NETWORK-04", "E.kt", "override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {\n"),
    ("04_network.yaml", "NETWORK-04", "F.kt", "val trustAllCerts = arrayOf<TrustManager>(object : X509TrustManager {\n"),
    ("04_network.yaml", "NETWORK-04", "G.java", "handler.proceed();\n"),
    ("04_network.yaml", "NETWORK-04", "H.m", "manager.securityPolicy.allowInvalidCertificates = YES;\n"),
    ("04_network.yaml", "NETWORK-04", "I.swift",
     "func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {\n"),
    ("04_network.yaml", "NETWORK-04", "J.kt", "override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()\n"),
    # NETWORK-06 피닝 구현 (match_is_pass)
    ("04_network.yaml", "NETWORK-06", "A.kt",
     'val pinner = CertificatePinner.Builder().add("api.acme.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").build()\n'),
    ("04_network.yaml", "NETWORK-06", "res/xml/network_security_config.xml",
     '<pin-set expiration="2027-01-01"><pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin></pin-set>\n'),
    ("04_network.yaml", "NETWORK-06", "B.swift", "TrustKit.initSharedInstance(withConfiguration: config)\n"),
    ("04_network.yaml", "NETWORK-06", "Info.plist", "<key>NSPinnedDomains</key>\n"),
    ("04_network.yaml", "NETWORK-06", "C.swift", 'let evaluators = ["api.acme.com": PinnedCertificatesTrustEvaluator()]\n'),
    ("04_network.yaml", "NETWORK-06", "D.swift", "let key = SecTrustCopyKey(trust)\n"),
    ("04_network.yaml", "NETWORK-06", "E.java",
     "public void checkServerTrusted(X509Certificate[] chain, String t) { String pk = chain[0].getPublicKey().toString();\n"),
]

# NEGATIVE: (조각, 항목) → 파일 묶음. 비슷한 식별자·범용 API·안전 설정만 있어 일치가 0건이어야 한다.
NEGATIVE: dict[tuple[str, str], dict[str, str]] = {
    ("01_storage.yaml", "STORAGE-01"): {
        "Hint.java": 'prefs.edit().putString("password_hint", hint).apply();\n',
        "Flags.kt": 'editor.putBoolean("pin_enabled", true)\n',
        "Type.java": 'editor.putString("token_type", "Bearer");\n',
        "Len.kt": 'editor.putInt("passwordLength", 8)\n',
        "Passenger.kt": 'editor.putString("passenger_name", name)\n',
        "Theme.java": 'prefs.edit().putString("theme", "dark").apply();\n',
        "Notes.java": 'db.execSQL("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)");\n',
        "Onboard.swift": 'UserDefaults.standard.set(true, forKey: "onboarding_done")\n',
        # 서드파티 라이브러리 디렉터리의 일치는 exclude_dirs 로 제외
        "okhttp3/internal/Cache.java": 'prefs.edit().putString("token", t);\n',
    },
    ("01_storage.yaml", "STORAGE-06"): {
        "res/values/strings.xml": '<string name="api_key_hint">API 키 입력</string>\n'
                                  '<string name="api_key">@string/placeholder</string>\n'
                                  '<string name="app_name">Acme</string>\n',
        "Ui.kt": 'val apiKeyLabel = "API Key"\n',
        "Cfg.java": 'String apiKey = BuildConfig.API_KEY;\nString password = "";\n',
        "local.properties": "sdk.dir=/opt/android-sdk\napi_key=${API_KEY}\n",
        "Net.kt": 'val url = "https://api.acme.com/v1/users"\n',
        "build.gradle": 'buildConfigField("String", "BASE_URL", "\\"https://api.acme.com\\"")\n',
    },
    ("01_storage.yaml", "STORAGE-07"): {
        "A.java": 'Log.d(TAG, "token refreshed");\n',
        "B.kt": 'Log.e(TAG, "login failed", e)\n',
        "C.kt": 'println("retry count " + retryCount)\n',
        "D.swift": 'print("view did load")\n',
        "E.m": 'NSLog(@"sync finished in %d ms", elapsed);\n',
        "F.java": "Crashlytics.getInstance().setUserId(hashedUserId);\n",
        "G.kt": 'Timber.d("sync done in %d ms", elapsed)\n',
    },
    ("02_crypto.yaml", "CRYPTO-01"): {
        "A.java": 'Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\n',
        "B.java": 'Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");\n',
        "C.swift": "let sealed = try AES.GCM.seal(data, using: key)\n",
        "D.m": "CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, 32, iv, in, n, out, m, &moved);\n",
        "E.kt": 'val c = Cipher.getInstance("ChaCha20-Poly1305")\n',
        "F.smali": 'const-string v0, "AES/CBC/PKCS5Padding"\n',
    },
    ("02_crypto.yaml", "CRYPTO-02"): {
        "A.java": "IvParameterSpec spec = new IvParameterSpec(iv);\n",
        "B.java": 'SecretKeySpec k = new SecretKeySpec(keyBytes, "AES");\n',
        "C.kt": "val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }\n",
        "D.java": "GCMParameterSpec g = new GCMParameterSpec(128, nonce);\n",
        "E.swift": "let key = SymmetricKey(size: .bits256)\n",
        "F.java": 'SecretKeySpec k = new SecretKeySpec(Base64.decode(encodedKey, Base64.DEFAULT), "AES");\n',
        "G.smali": 'const-string v0, "com.acme.app.PREFS"\n',
        "H.swift": "let aes = try AES(key: keyBytes, blockMode: GCM(iv: nonce))\n",
    },
    ("02_crypto.yaml", "CRYPTO-06"): {
        "A.java": 'Signature s = Signature.getInstance("SHA256withECDSA");\n',
        "B.java": 'KeyPairGenerator g = KeyPairGenerator.getInstance("EC");\n',
        "C.swift": "let sig = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, data as CFData, &error)\n",
        "D.java": 'Signature s = Signature.getInstance("SHA256withRSA/PSS");\n',
        "E.c": "EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, pkey);\n",
    },
    ("02_crypto.yaml", "CRYPTO-11"): {
        "A.kt": "imageView.rotation = 90f\n",
        "B.java": "setRotationAnimation(ROTATION_ANIMATION_SEAMLESS);\n",
        "C.java": "Key key = keyStore.getKey(alias, null);\n",
        "D.swift": "let keyboardHeight = frame.height\n",
        "E.java": "int keyCode = event.getKeyCode();\n",
    },
    ("02_crypto.yaml", "CRYPTO-13"): {
        "A.swift": "context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)\n",
        "B.kt": "biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)\n",
        "C.swift": "kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,\n",
        "D.java": "KeyguardManager km = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);\n",
    },
    ("03_auth.yaml", "AUTH-07"): {
        "A.kt": "fun verifyEmail(token: String) {\n",
        "B.kt": '@GET("/users/profile")\n',
        "C.java": "boolean validateInput(String s) {\n",
        "D.kt": "fun confirmPassword(pw: String) {\n",
        "E.kt": '@POST("/auth/login")\n',
        "F.swift": "let timer = otpTimer()\n",
    },
    ("03_auth.yaml", "AUTH-09"): {
        "A.java": "signature.initVerify(publicKey);\n",
        "B.kt": ".setUserConfirmationRequired(false)\n",
        "C.swift": "let ok = SecKeyVerifySignature(pub, alg, data as CFData, sig as CFData, &error)\n",
        "D.swift": "let key = P256.Signing.PrivateKey()\n",
        "E.java": "Intent i = new Intent(context, ConfirmationActivity.class);\n",
    },
    ("04_network.yaml", "NETWORK-03"): {
        "A.java": 'SSLContext ctx = SSLContext.getInstance("TLSv1.2");\n',
        "B.java": 'sslSocket.setEnabledProtocols(new String[]{"TLSv1.2", "TLSv1.3"});\n',
        "C.kt": ".connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))\n.tlsVersions(TlsVersion.TLS_1_2)\n",
        "D.swift": "config.tlsMinimumSupportedProtocolVersion = .TLSv12\n",
        "E.c": "SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);\n",
        "F.java": 'SSLContext ctx = SSLContext.getInstance("TLS");\n',
    },
    ("04_network.yaml", "NETWORK-04"): {
        "A.kt": "val client = OkHttpClient.Builder().connectTimeout(10, TimeUnit.SECONDS).build()\n",
        "B.java": "HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();\n",
        "C.kt": 'webView.loadUrl("https://api.acme.com")\n',
        "D.swift": "let session = URLSession(configuration: .default)\n",
        "E.java": "webView.setWebViewClient(new WebViewClient());\n",
        "F.kt": "override fun onPageFinished(view: WebView?, url: String?) {\n",
    },
    ("04_network.yaml", "NETWORK-06"): {
        "A.kt": "val client = OkHttpClient.Builder().build()\n",
        "res/xml/network_security_config.xml":
            '<network-security-config><domain-config><domain includeSubdomains="true">api.acme.com</domain>'
            "</domain-config></network-security-config>\n",
        "B.swift": "let session = URLSession(configuration: .default)\n",
        "C.m": "policy = [AFSecurityPolicy policyWithPinningMode:AFSSLPinningModeNone];\n",
        "D.java": "public void checkServerTrusted(X509Certificate[] chain, String t) throws CertificateException {\n",
    },
}
ITEMS_UNDER_TEST = sorted({(n, i) for n, i, _, _ in POSITIVE})


def test_corpus_covers_every_requested_item():
    """요구된 13개 항목 모두 양성·음성 코퍼스를 갖는다."""
    wanted = {"STORAGE-01", "STORAGE-06", "STORAGE-07", "CRYPTO-01", "CRYPTO-02", "CRYPTO-06", "CRYPTO-11", "CRYPTO-13",
              "AUTH-07", "AUTH-09", "NETWORK-03", "NETWORK-04", "NETWORK-06"}
    assert {i for _, i in ITEMS_UNDER_TEST} == wanted
    assert set(NEGATIVE) == set(ITEMS_UNDER_TEST)


@pytest.mark.parametrize("name, iid, filename, content", POSITIVE, ids=[f"{i}:{f}" for _, i, f, _ in POSITIVE])
def test_positive_line_matches(tmp_path, name, iid, filename, content):
    params = check_params(item(name, iid), "source.grep")
    hit, _ = expected_statuses(params)
    r = grep(tmp_path, name, iid, {filename: content})
    assert r.status == hit, (iid, filename, r.status, r.summary)
    assert total_hits(r) >= 1 and r.evidence, (iid, filename, r.evidence)
    assert "→" in r.summary


# 취약 패턴과는 맞지 않지만 값의 출처가 드러나지 않는 호출(변수 로그, 변수 키·IV)이 든 코퍼스: 일치 0건이어도 양호가 아니라 확인필요
UNSEEN_VALUE_CORPUS = {"STORAGE-07", "CRYPTO-02"}
# 앱의 C·C++ 소스에 관련 함수가 든 코퍼스: 자바·코틀린 표기의 패턴으로는 그 함수의 인자를 판단하지 못하므로 확인필요
NATIVE_CALL_CORPUS = {"CRYPTO-06"}


@pytest.mark.parametrize("name, iid", sorted(NEGATIVE), ids=[i for _, i in sorted(NEGATIVE)])
def test_negative_corpus_has_no_hits(tmp_path, name, iid):
    params = check_params(item(name, iid), "source.grep")
    _, absent = expected_statuses(params)
    # smali 는 같은 클래스의 자바 파일 옆에 둔다: smali 로만 있는 앱 클래스가 있으면 자바 표기의 패턴은 부재를 증명하지 못한다
    corpus = {"com/acme/app/Main.smali" if rel.endswith(".smali") else rel: text for rel, text in NEGATIVE[(name, iid)].items()}
    r = grep(tmp_path, name, iid, {**corpus, "com/acme/app/Main.java": CLEAN_CLASS})
    assert r.status == ("review" if iid in UNSEEN_VALUE_CORPUS | NATIVE_CALL_CORPUS else absent), (iid, r.status, r.summary, r.evidence)
    assert bool(r.data.get("usage_hits")) is (iid in UNSEEN_VALUE_CORPUS), (iid, r.data)
    assert total_hits(r) == 0, (iid, r.data.get("counts"), r.evidence)
    assert "→" in r.summary


def test_positive_lines_together_count_each_once(tmp_path):
    """같은 항목의 양성 줄을 한 트리에 모으면 줄마다 한 번씩 집계된다 (패턴 간 중복 집계 없음)."""
    for name, iid in ITEMS_UNDER_TEST:
        files = {f: c for n, i, f, c in POSITIVE if (n, i) == (name, iid)}
        results = [grep(tmp_path, name, iid, part) for part in split_platforms(files)]
        assert sum(map(total_hits, results)) == len(files), (iid, [r.data.get("counts") for r in results])


CLEAN_CLASS = "package com.acme.app;\npublic class Main { int add(int a, int b) { return a + b; } }\n"


def test_exclude_dirs_skip_third_party_library_trees(tmp_path):
    """exclude_dirs 에 있는 라이브러리 디렉터리의 일치는 집계하지 않고, 앱 코드의 같은 줄은 집계한다."""
    line = 'prefs.edit().putString("password", pw).apply();\n'
    libs = {"okhttp3/internal/Cache.java": line, "androidx/core/Prefs.java": line}
    only = grep(tmp_path, "01_storage.yaml", "STORAGE-01", libs)
    assert only.status == "review" and total_hits(only) == 0          # 라이브러리만 있는 트리: 앱 코드 미확보
    lib = grep(tmp_path, "01_storage.yaml", "STORAGE-01", libs | {"com/acme/app/Main.java": CLEAN_CLASS})
    assert lib.status == "pass" and total_hits(lib) == 0 and lib.data["scanned"] == 1
    app = grep(tmp_path, "01_storage.yaml", "STORAGE-01", {"com/acme/app/Cache.java": line})
    assert app.status == "fail" and total_hits(app) == 1


# --- ios.binary_strings (newpat 바이너리 패턴) -------------------------------------------

def test_crypto01_commoncrypto_symbol_is_review_not_fail(tmp_path):
    r = binstr(tmp_path, "02_crypto.yaml", "CRYPTO-01", ["_CCCrypt", "_CCCryptorCreateWithMode"])
    assert r.status == "review" and total_hits(r) == 2, (r.summary, r.evidence)
    none = binstr(tmp_path, "02_crypto.yaml", "CRYPTO-01", ["_CC_SHA256", "CryptoSwift.AES"])
    assert none.status == "pass" and total_hits(none) == 0


def test_network03_tls_version_api_symbol_is_review(tmp_path):
    r = binstr(tmp_path, "04_network.yaml", "NETWORK-03", ["tlsMinimumSupportedProtocolVersion", "SSL_CTX_set_min_proto_version"])
    assert r.status == "review" and total_hits(r) == 2
    assert binstr(tmp_path, "04_network.yaml", "NETWORK-03", ["NSURLSession", "kCFStreamPropertySSLSettings"]).status == "pass"


def test_auth09_signing_symbols_and_absence_are_both_review(tmp_path):
    """서명·Secure Enclave API 참조는 거래 부인 방지를 증명하지 못하므로 일치는 fail_summary 로, 부재는 absent_summary 로 확인필요."""
    params = check_params(item("03_auth.yaml", "AUTH-09"), "ios.binary_strings")
    r = binstr(tmp_path, "03_auth.yaml", "AUTH-09", ["SecKeyCreateSignature", "kSecAttrTokenIDSecureEnclave"])
    assert r.status == "review" and total_hits(r) == 2, (r.summary, r.evidence)
    assert r.summary.startswith(params["fail_summary"]) and "(2건" in r.summary and r.summary.count("→") == 1
    none = binstr(tmp_path, "03_auth.yaml", "AUTH-09", ["SecKeyVerifySignature", "_$s9CryptoKit4P256O"])
    assert none.status == "review" and total_hits(none) == 0 and none.summary == params["absent_summary"]


def test_network06_pinning_identifiers_pass_and_framework_classes_alone_are_review(tmp_path):
    """scope main: 주 실행파일의 피닝 식별자·피닝 API 사용은 양호, Frameworks 바이너리에만 있는 Alamofire·TrustKit·SecTrust 심볼은
    링크만 한 상태이므로 집계하지 않고 부재 → 확인필요."""
    params = check_params(item("04_network.yaml", "NETWORK-06"), "ios.binary_strings")
    assert params["scope"] == "main" and params["mode"] == "match_is_pass" and params["absent_status"] == "review"
    r = binstr(tmp_path, "04_network.yaml", "NETWORK-06", ["TSKPinnedDomains", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="])
    assert r.status == "pass" and total_hits(r) == 2
    # 앱 코드가 호출한 Alamofire 평가기·SecTrust 비교 API 는 주 실행파일에 남으므로 피닝 사용 흔적으로 집계 (프레임워크 노이즈로 뺐던 패턴 복원)
    app = binstr(tmp_path, "04_network.yaml", "NETWORK-06", ["PinnedCertificatesTrustEvaluator", "SecTrustCopyKey", "AFSSLPinningModeNone"])
    assert app.status == "pass" and total_hits(app) == 2 and app.data["binaries"] == ["Acme"], app.evidence
    assert app.evidence[-1] == "범위: 메인 실행 파일 (Acme)"
    # 범용 TLS 검증 문자열(SecTrustEvaluate 등)만 있는 주 실행파일 + 프레임워크 내부 피닝 심볼 → 집계 0건, 확인필요
    fw = binstr(tmp_path, "04_network.yaml", "NETWORK-06", ["NSURLSession", "SecTrustEvaluate", "NSURLAuthenticationMethodServerTrust"],
                frameworks={"Alamofire": ["PinnedCertificatesTrustEvaluator", "ServerTrustManager", "SecTrustCopyKey"],
                            "TrustKit": ["TSKPinnedDomains", "TSKPublicKeyHashes"]})
    assert fw.status == "review" and total_hits(fw) == 0, fw.evidence
    assert fw.data["binaries"] == ["Acme"] and fw.evidence == ["범위: 메인 실행 파일 (Acme; Frameworks 바이너리 2개 제외)"]
    assert fw.summary == params["absent_summary"] and "주 실행파일" in fw.summary


SCOPE_MAIN_ITEMS = {
    ("02_crypto.yaml", "CRYPTO-13"): ("kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly", "KeychainAccess"),
    ("03_auth.yaml", "AUTH-06"): ("evaluatedPolicyDomainState", "BiometricSDK"),
    ("03_auth.yaml", "AUTH-07"): ("LAContext", "AuthSDK"),
    ("04_network.yaml", "NETWORK-06"): ("TSKPinnedDomains", "TrustKit"),
}


@pytest.mark.parametrize("name, iid", sorted(SCOPE_MAIN_ITEMS), ids=[i for _, i in sorted(SCOPE_MAIN_ITEMS)])
def test_scope_main_counts_only_app_binary_usage(tmp_path, name, iid):
    """프레임워크 바이너리에만 있는 심볼은 앱 사용으로 세지 않고(부재 → 확인필요), 주 실행파일의 같은 심볼은 모드별 일치 상태
    (match_is_pass → 양호, AUTH-07 의 match_is_review → 확인필요)로 집계한다."""
    symbol, fw_name = SCOPE_MAIN_ITEMS[(name, iid)]
    params = check_params(item(name, iid), "ios.binary_strings")
    hit_status, absent_status = expected_statuses(params)
    assert params["scope"] == "main" and absent_status == "review"
    assert params["mode"] == ("match_is_review" if iid == "AUTH-07" else "match_is_pass")
    fw_only = binstr(tmp_path, name, iid, ["NSURLSession"], frameworks={fw_name: [symbol]})
    assert fw_only.status == "review" and total_hits(fw_only) == 0, fw_only.evidence
    assert fw_only.data["scope"] == "main" and fw_only.data["binaries"] == ["Acme"]
    assert fw_only.evidence == ["범위: 메인 실행 파일 (Acme; Frameworks 바이너리 1개 제외)"]
    assert fw_only.summary == params["absent_summary"]
    in_app = binstr(tmp_path, name, iid, [symbol], frameworks={fw_name: [symbol]})
    assert in_app.status == hit_status and total_hits(in_app) == 1, in_app.evidence
    observed = params["pass_summary"] if params["mode"] == "match_is_pass" else params["fail_summary"]
    assert in_app.summary.startswith(observed) and "(1건" in in_app.summary and in_app.summary.count("→") == 1


# --- 흔적이 있어도 확인필요인 항목 (match_is_review + absent_status review) ----------------

REVIEW_BOTH_WAYS = {
    ("01_storage.yaml", "STORAGE-09"): {"Files.swift": "var values = URLResourceValues()\nvalues.isExcludedFromBackup = true\n"},
    ("03_auth.yaml", "AUTH-07"): {"Transfer.kt": "val prompt = BiometricPrompt(this, executor, callback)\n"},
    ("03_auth.yaml", "AUTH-09"): {"Sign.java": "signature.initSign(privateKey);\n"},
}


@pytest.mark.parametrize("name, iid", sorted(REVIEW_BOTH_WAYS), ids=[i for _, i in sorted(REVIEW_BOTH_WAYS)])
def test_evidence_only_items_review_on_hit_and_on_absence(tmp_path, name, iid):
    """백업 제외 API·로컬 인증 API·서명 API 참조는 적용 대상(민감 파일·민감 작업·거래 내용)을 증명하지 못하므로
    일치는 fail_summary 로 확인필요, 미일치는 absent_summary 로 확인필요 (양호 판정 없음)."""
    params = check_params(item(name, iid), "source.grep")
    assert params["mode"] == "match_is_review" and params["absent_status"] == "review"
    for key in ("fail_summary", "pass_summary", "absent_summary"):
        assert "→" in params[key], (iid, key)
    hit = grep(tmp_path, name, iid, REVIEW_BOTH_WAYS[(name, iid)])
    assert hit.status == "review" and total_hits(hit) >= 1, (hit.summary, hit.evidence)
    assert hit.summary.startswith(params["fail_summary"]) and hit.summary.count("→") == 1
    absent = grep(tmp_path, name, iid, {"com/acme/app/Main.java": CLEAN_CLASS})
    assert absent.status == "review" and total_hits(absent) == 0
    assert absent.summary == params["absent_summary"] and absent.evidence[0].startswith("점검 파일")


REVIEW_BOTH_WAYS_BINARY = {
    ("01_storage.yaml", "STORAGE-09"): "NSURLIsExcludedFromBackupKey",
    ("03_auth.yaml", "AUTH-07"): "evaluatePolicy:localizedReason:reply:",
    ("03_auth.yaml", "AUTH-09"): "SecKeyCreateSignature",
}


@pytest.mark.parametrize("name, iid", sorted(REVIEW_BOTH_WAYS_BINARY), ids=[i for _, i in sorted(REVIEW_BOTH_WAYS_BINARY)])
def test_binary_checks_of_review_both_ways_items_review_on_hit_and_on_absence(tmp_path, name, iid):
    """ios.binary_strings 도 모든 모드에서 absent_status 를 반영하므로 같은 항목의 바이너리 점검은 source.grep 과 같은
    match_is_review + absent_status review 조합이다: 일치는 fail_summary 로, 부재는 absent_summary 로 확인필요 (양호 판정 없음)."""
    assert set(REVIEW_BOTH_WAYS_BINARY) == set(REVIEW_BOTH_WAYS)
    p = check_params(item(name, iid), "ios.binary_strings")
    assert p["mode"] == "match_is_review" and p["absent_status"] == "review", iid
    for key in ("fail_summary", "pass_summary", "absent_summary"):
        assert "→" in p[key], (iid, key)
    hit = binstr(tmp_path, name, iid, [REVIEW_BOTH_WAYS_BINARY[(name, iid)]])
    assert hit.status == "review" and total_hits(hit) == 1, (hit.summary, hit.evidence)
    assert hit.summary.startswith(p["fail_summary"]) and "(1건" in hit.summary and hit.summary.count("→") == 1
    absent = binstr(tmp_path, name, iid, ["NSURLSession"])
    assert absent.status == "review" and total_hits(absent) == 0, (absent.summary, absent.evidence)
    assert absent.summary == p["absent_summary"] and absent.evidence[-1].startswith("범위: ")


def test_auth07_login_biometric_without_step_up_is_review_not_pass(tmp_path):
    """데모 픽스처: 로그인 생체 인증(BiometricLoginHelper)만 있고 송금 화면(TransferActivity)에 재인증이 없는 코드는 양호가 아니라 확인필요."""
    demo = ROOT / "xraygun" / "demo" / "android" / "src" / "com" / "example" / "demoapp"
    files = {n: (demo / n).read_text(encoding="utf-8")
             for n in ("BiometricLoginHelper.java", "TransferActivity.java", "SecurePreferencesStore.java")}
    r = grep(tmp_path, "03_auth.yaml", "AUTH-07", files)
    assert r.status == "review", r.summary
    assert "민감 작업" in r.summary and "서버 측 검증" in r.summary
    assert any("] BiometricLoginHelper.java:" in e and "BiometricPrompt" in e for e in r.evidence), r.evidence   # "[설명] 경로:줄: 내용"
    assert not any("] TransferActivity.java:" in e for e in r.evidence)   # 송금 화면에는 재인증 흔적 없음


def test_auth07_access_control_and_auth_bound_key_patterns_are_collected(tmp_path):
    """howto 의 SecAccessControl 플래그·인증 결속 키(CryptoObject) 메커니즘도 증적으로 수집한다 (확인필요, 양호 아님)."""
    r = grep(tmp_path, "03_auth.yaml", "AUTH-07", {
        "Keychain.swift": "let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, "
                          "[.biometryCurrentSet, .devicePasscode], &error)\n",
        "Keys.java": "spec.setUserAuthenticationRequired(true);\nBiometricPrompt.CryptoObject crypto = new BiometricPrompt.CryptoObject(cipher);\n"})
    assert r.status == "review" and total_hits(r) == 3, (r.summary, r.evidence)
    descs = set(r.data["counts"])
    assert any("SecAccessControl" in d for d in descs) and any("CryptoObject" in d for d in descs), descs


# --- exclude_prefixes: jadx kotlin 표준 라이브러리 -------------------------------------------

KOTLIN_PREFIXES = ["kotlin", "kotlinx", "sources/kotlin", "sources/kotlinx"]


def test_library_exclusions_use_prefixes_for_jadx_kotlin_stdlib():
    """exclude_dirs 에서 kotlin 을 뺀(kotlinx 만 남긴) 모든 source.grep 은 jadx 레이아웃 접두사로 표준 라이브러리를 제외한다."""
    seen = 0
    for name in GROUP_A:
        for it in part(name)["items"]:
            for c in it.get("checks") or []:
                if not isinstance(c, dict) or c.get("name") != "source.grep":
                    continue
                p = c.get("params") or {}
                ex = set(p.get("exclude_dirs") or [])
                assert not ({"kotlin", "java", "src", "main"} & ex), (it["id"], sorted(ex))
                if "kotlinx" in ex:
                    assert p.get("exclude_prefixes") == KOTLIN_PREFIXES, (it["id"], p.get("exclude_prefixes"))
                    seen += 1
    assert seen == 37


def test_jadx_kotlin_stdlib_is_excluded_but_gradle_kotlin_root_is_scanned(tmp_path):
    """source_dir 가 jadx sources/ 이든 그 상위(jadx/)든 kotlin 표준 라이브러리는 제외되고, app/src/main/kotlin 과 앱 패키지는 검사된다."""
    line = 'Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");\n'
    libs = {"kotlin/io/ConsoleKt.java": line, "kotlinx/coroutines/Dispatchers.java": line,
            "sources/kotlin/collections/CollectionsKt.java": line, "sources/kotlinx/serialization/Json.java": line}
    only = grep(tmp_path, "02_crypto.yaml", "CRYPTO-01", libs)
    assert only.status == "review" and total_hits(only) == 0 and only.data["scanned"] == 0, only.evidence    # 앱 코드 미확보
    stdlib = grep(tmp_path, "02_crypto.yaml", "CRYPTO-01", libs | {"sources/com/acme/app/Main.java": CLEAN_CLASS})
    assert stdlib.status == "pass" and total_hits(stdlib) == 0 and stdlib.data["scanned"] == 1, stdlib.evidence
    app = grep(tmp_path, "02_crypto.yaml", "CRYPTO-01", {
        "app/src/main/kotlin/com/acme/Crypto.kt": line,      # Gradle 소스 루트 (디렉터리 이름 kotlin)
        "sources/com/acme/app/Legacy.java": line,             # jadx 앱 패키지
        "kotlin/io/ConsoleKt.java": line})                    # jadx kotlin 표준 라이브러리
    assert app.status == "fail" and total_hits(app) == 2 and app.data["scanned"] == 2, app.evidence
    assert not any(e.startswith("kotlin/") for e in app.evidence)


# --- validate_checklist.py 규칙 -----------------------------------------------------

def _grep_check(**params) -> dict:
    base = {"mode": "match_is_fail", "support_only": True, "fail_summary": "취약 패턴 발견 → 영향", "pass_summary": "취약 패턴 없음 → 수동 확인",
            "patterns": [{"regex": "MODE_WORLD_READABLE", "desc": "world-readable"}]}
    base.update(params)
    return {"name": "source.grep", "params": base}


def _item(**overrides) -> dict:
    it = {"id": "STORAGE-01", "group": "STORAGE", "title": "검증용 항목", "masvs": "MASVS-STORAGE-1", "maswe": ["MASWE-0001"],
          "mastg": ["MASTG-TEST-0207"], "mtop10": ["M9"], "platform": ["android"], "severity": "high", "method": "hybrid",
          "description": "검증용 항목 설명.", "howto": "[Android] 검증용 점검 절차 설명. " * 3,
          "checks": [_grep_check()], "refs": ["https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0001/"]}
    it.update(overrides)
    return it


def errors_for(**overrides) -> list[str]:
    return vc.validate({"items": [_item(**overrides)]}, part=True)


def test_validator_baseline_item_passes():
    assert errors_for() == []


@pytest.mark.parametrize("params", [
    {"max_files": 20000}, {"exclude_prefixes": ["sources/kotlin", "sources/androidx"]},
    {"mode": "match_is_review", "absent_status": "review"}, {"mode": "match_is_fail", "absent_status": "fail"},
    {"mode": "match_is_fail", "absent_status": "pass"},
])
def test_validator_accepts_new_source_grep_params(params):
    assert errors_for(checks=[_grep_check(**params)]) == []


@pytest.mark.parametrize("params, fragment", [
    ({"max_files": 0}, "max_files"), ({"max_files": "many"}, "max_files"), ({"exclude_prefixes": "sources/kotlin,x"}, "exclude_prefixes"),
    ({"absent_status": "bogus"}, "absent_status"), ({"mode": "match_is_review", "absent_status": "skip"}, "absent_status"),
    ({"unknown_key": 1}, "알 수 없는 params 키"), ({"mode": "match_is_maybe"}, "mode 값 오류"),
])
def test_validator_rejects_bad_source_grep_params(params, fragment):
    errs = errors_for(checks=[_grep_check(**params)])
    assert errs and all(fragment in e for e in errs), errs


def test_validator_match_is_pass_absent_status_must_be_review_or_fail():
    ok = _grep_check(mode="match_is_pass", pass_summary="구현 흔적 발견", absent_summary="구현 흔적 없음 → 미구현 가능성")
    assert errors_for(checks=[dict(ok, params=dict(ok["params"], absent_status="fail"))]) == []
    assert errors_for(checks=[dict(ok, params=dict(ok["params"], absent_status="review"))]) == []
    errs = errors_for(checks=[dict(ok, params=dict(ok["params"], absent_status="pass"))])
    assert errs and "absent_status" in errs[0] and "review|fail" in errs[0]


def _bin_check(**params) -> dict:
    base = {"mode": "match_is_review", "support_only": True, "fail_summary": "심볼 참조 → 확인", "pass_summary": "심볼 없음 → 추정",
            "patterns": [{"regex": "CCCrypt", "desc": "CommonCrypto"}]}
    base.update(params)
    return {"name": "ios.binary_strings", "params": base}


def test_validator_ios_binary_strings_scope_param():
    assert errors_for(platform=["ios"], checks=[_bin_check(scope="main")]) == []
    assert errors_for(platform=["ios"], checks=[_bin_check(scope="all")]) == []
    errs = errors_for(platform=["ios"], checks=[_bin_check(scope="frameworks")])
    assert errs and "scope 값 오류" in errs[0]
    assert errors_for(platform=["ios"], checks=[_bin_check(absent_status="review")]) == []  # match_is_review 에서도 허용
    errs = errors_for(checks=[_grep_check(scope="main")])   # scope 는 ios.binary_strings 전용
    assert errs and "알 수 없는 params 키 scope" in errs[0]


@pytest.mark.parametrize("plugin_check", [_grep_check, _bin_check])
def test_validator_cla11_fail_and_review_modes_need_arrow_in_summaries(plugin_check):
    plat = ["ios"] if plugin_check is _bin_check else ["android"]
    for mode in ("match_is_fail", "match_is_review"):
        assert errors_for(platform=plat, checks=[plugin_check(mode=mode)]) == []
        errs = errors_for(platform=plat, checks=[plugin_check(mode=mode, fail_summary="취약 패턴 발견")])
        assert errs and "fail_summary 에 판단 절(→) 없음" in errs[0], errs
        errs = errors_for(platform=plat, checks=[plugin_check(mode=mode, pass_summary="패턴 없음")])
        assert errs and "pass_summary 에 판단 절(→) 없음" in errs[0], errs
        errs = errors_for(platform=plat, checks=[plugin_check(mode=mode, absent_summary="패턴 없음")])
        assert errs and "absent_summary 에 판단 절(→) 없음" in errs[0], errs
        missing = plugin_check(mode=mode)
        del missing["params"]["fail_summary"]
        errs = errors_for(platform=plat, checks=[missing])
        assert errs and "fail_summary" in errs[0] and "필요" in errs[0], errs


@pytest.mark.parametrize("plugin_check", [_grep_check, _bin_check])
def test_validator_cla11_match_is_pass_summaries(plugin_check):
    plat = ["ios"] if plugin_check is _bin_check else ["android"]
    good = plugin_check(mode="match_is_pass", pass_summary="구현 흔적 발견", absent_summary="구현 흔적 없음 → 미구현 가능성")
    del good["params"]["fail_summary"]
    assert errors_for(platform=plat, checks=[good]) == []
    arrow = dict(good, params=dict(good["params"], pass_summary="구현 흔적 발견 → 동작 확인"))
    errs = errors_for(platform=plat, checks=[arrow])
    assert errs and "pass_summary 에는 판단 절(→) 금지" in errs[0], errs
    plain = dict(good, params=dict(good["params"], absent_summary="구현 흔적 없음"))
    errs = errors_for(platform=plat, checks=[plain])
    assert errs and "absent_summary 에 판단 절(→) 없음" in errs[0], errs
    no_absent = dict(good, params={k: v for k, v in good["params"].items() if k != "absent_summary"})
    errs = errors_for(platform=plat, checks=[no_absent])
    assert errs and "absent_summary" in errs[0] and "필요" in errs[0], errs


@pytest.mark.parametrize("ref", ["mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0001/", "ftp://example.org/x", "MASWE-0001", ""])
def test_validator_ui15_refs_must_be_http_urls(ref):
    errs = errors_for(refs=[ref])
    assert errs and "refs URL" in errs[0], errs
    assert errors_for(refs=["http://example.org/a", "https://mas.owasp.org/MASWE/"]) == []
    assert errors_for(refs=None) == []


def test_validator_clb01_mastg_owner_maswe_must_intersect_item_maswe():
    idx = mastg_index()
    assert idx["MASTG-TEST-0206"]["maswe"] == ["MASWE-0073"]
    errs = errors_for(mastg=["MASTG-TEST-0207", "MASTG-TEST-0206"])
    assert len(errs) == 1 and "MASTG-TEST-0206" in errs[0] and "MASWE-0073" in errs[0], errs
    assert errors_for(mastg=["MASTG-TEST-0207", "MASTG-TEST-0206"], maswe=["MASWE-0001", "MASWE-0073"]) == []
    orphan = next(t for t, info in idx.items() if not info["maswe"] and info["status"] != "deprecated") \
        if any(not i["maswe"] and i["status"] != "deprecated" for i in idx.values()) \
        else next(t for t, info in idx.items() if not info["maswe"])
    assert errors_for(mastg=["MASTG-TEST-0207", orphan]) == []   # 소속 MASWE 없는 테스트는 면제
    errs = errors_for(mastg=["MASTG-TEST-9999"])
    assert errs == ["STORAGE-01: 알 수 없는 MASTG 테스트 ID MASTG-TEST-9999"]


def test_validator_part_mode_still_checks_group_consistency_and_category_coverage():
    data = {"group": {"id": "CRYPTO"}, "items": [_item()]}
    errs = vc.validate(data, part=True)
    assert any("조각 그룹 CRYPTO 과 다름" in e for e in errs)
    assert any("CRYPTO 카테고리 MASWE 미커버" in e for e in errs)
    full = vc.validate({"items": [_item()]}, part=False)
    assert any(e.startswith("MASWE 미커버") for e in full) and any("MASVS 컨트롤 미커버" in e for e in full)


@pytest.mark.parametrize("name", GROUP_A)
def test_fragment_passes_validator_part_mode(name):
    proc = subprocess.run([sys.executable, str(VALIDATOR), "--part", str(PARTS / name)],
                          capture_output=True, text=True, cwd=str(ROOT), timeout=120, check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "검증 통과" in proc.stdout


def test_merged_checklist_passes_full_validation_and_is_current():
    proc = subprocess.run([sys.executable, str(VALIDATOR), str(MERGED)], capture_output=True, text=True,
                          cwd=str(ROOT), timeout=120, check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    merged = yaml.safe_load(MERGED.read_text(encoding="utf-8"))
    parts_items = [it for name in ALL_PARTS for it in part(name)["items"]]
    assert [it["id"] for it in merged["items"]] == [it["id"] for it in parts_items]
    assert {it["id"]: it["method"] for it in merged["items"]} == {it["id"]: it["method"] for it in parts_items}


def test_all_fragments_follow_summary_format_rules():
    """모든 조각의 source.grep / ios.binary_strings 요약이 CLA-11 규칙을 만족한다 (validate_checklist 와 독립 검사)."""
    for name in ALL_PARTS:
        for it in part(name)["items"]:
            for c in it.get("checks") or []:
                if not isinstance(c, dict) or c.get("name") not in ("source.grep", "ios.binary_strings"):
                    continue
                p = c.get("params") or {}
                mode = p.get("mode", "match_is_fail")
                if mode == "match_is_pass":
                    assert "→" not in p["pass_summary"], (it["id"], c["name"], p["pass_summary"])
                    assert "→" in p["absent_summary"], (it["id"], c["name"])
                else:
                    assert "→" in p["fail_summary"] and "→" in p["pass_summary"], (it["id"], c["name"])
                if "absent_summary" in p:
                    assert "→" in p["absent_summary"], (it["id"], c["name"])
            for r in it.get("refs") or []:
                assert r.startswith(("http://", "https://")), (it["id"], r)


def test_auth09_binary_summaries_carry_single_arrow_with_count(tmp_path):
    params = check_params(item("03_auth.yaml", "AUTH-09"), "ios.binary_strings")
    assert params["mode"] == "match_is_review" and "→" in params["fail_summary"]
    r = binstr(tmp_path, "03_auth.yaml", "AUTH-09", ["SecKeyCreateSignature"])
    assert r.status == "review" and r.summary.count("→") == 1 and "(1건: 서명 생성 API 참조: 1)" in r.summary


# --- RESILIENCE-15 (REQ-03) -----------------------------------------------------------

def test_resilience15_is_hybrid_with_debuggable_device_guidance():
    it = item("07_resilience.yaml", "RESILIENCE-15")
    assert it["method"] == "hybrid"
    names = [c["name"] if isinstance(c, dict) else c for c in it["checks"]]
    assert names == ["manifest.debuggable", "adb.debuggable"]
    howto = it["howto"]
    for needle in ("확인필요", "userdebug/eng", "에뮬레이터", "ro.debuggable", "adb jdwp", "dumpsys package", "DEBUGGABLE",
                   "application-debuggable", "user 빌드"):
        assert needle in howto, needle
    assert not any(ch in howto for ch in "!~") and "합니다" not in howto and "하세요" not in howto
    assert "jdwp" in it["description"] or "JDWP" in it["description"]


# --- timeout / 신규 params 키 / adb.webview_debug (하드닝 라운드) -------------------------------

DEFAULT_TIMEOUT = getattr(gmodels, "DEFAULT_CHECK_TIMEOUT", 120)


@pytest.mark.parametrize("timeout", [5, 120, 3600])
def test_validator_accepts_timeout_within_range(timeout):
    assert errors_for(checks=[_grep_check(), {"name": "adb.sqlite_scan", "interval": 120, "timeout": timeout, "params": {"support_only": True}}]) == []


@pytest.mark.parametrize("timeout", [4, 0, -1, 3601, "120", True, 12.5])
def test_validator_rejects_timeout_out_of_range_or_wrong_type(timeout):
    errs = errors_for(checks=[{"name": "adb.sqlite_scan", "timeout": timeout, "params": {"support_only": True}}])
    assert len(errs) == 1 and "timeout 은 5 이상 3600 이하의 정수(초)" in errs[0], errs


def test_validator_rejects_unknown_check_mapping_keys():
    errs = errors_for(checks=[{"name": "adb.sqlite_scan", "timeut": 60, "params": {"support_only": True}}])
    assert len(errs) == 1 and "알 수 없는 키 timeut" in errs[0] and "timeout" in errs[0], errs
    assert errors_for(checks=[{"check": "adb.sqlite_scan", "interval": 60, "timeout": 300, "params": {"support_only": True}}]) == []


def test_validator_keeps_interval_rule_alongside_timeout():
    assert errors_for(checks=[{"name": "adb.sqlite_scan", "interval": 4, "params": {"support_only": True}}]) == ["STORAGE-01: interval 은 5 이상의 정수: 4"]
    errs = errors_for(checks=[{"name": "adb.sqlite_scan", "interval": True, "timeout": 4, "params": {"support_only": True}}])
    assert len(errs) == 2 and "interval 은 5 이상의 정수" in errs[0] and "timeout 은 5 이상" in errs[1], errs


def test_validator_roster_and_registry_include_webview_debug_without_params():
    assert "adb.webview_debug" in vc.ROSTER and "adb.webview_debug" in REGISTRY
    assert vc.PLUGIN_PARAM_KEYS["adb.webview_debug"] == set()
    assert errors_for(checks=[{"name": "adb.webview_debug", "interval": 60}]) == []
    errs = errors_for(checks=[{"name": "adb.webview_debug", "interval": 60, "params": {"port": 9222}}])
    assert len(errs) == 1 and "알 수 없는 params 키 port" in errs[0], errs


@pytest.mark.parametrize("plugin, key", [("adb.sqlite_scan", "include_wal"), ("adb.flag_secure", "strict_windows")])
def test_validator_boolean_params_accept_only_yaml_booleans(plugin, key):
    for ok in (True, False):
        assert errors_for(checks=[{"name": plugin, "params": {key: ok, "support_only": True}}]) == []
    for bad in ("yes", "true", 1, None):
        errs = errors_for(checks=[{"name": plugin, "params": {key: bad, "support_only": True}}])
        assert len(errs) == 1 and f"{key} 는 true 또는 false" in errs[0], (bad, errs)


def test_validator_sqlite_scan_and_flag_secure_param_keys():
    assert errors_for(checks=[{"name": "adb.sqlite_scan", "interval": 120, "timeout": 300,
                               "params": {"include_wal": True, "support_only": True, "max_bytes": 1024, "patterns": []}}]) == []
    errs = errors_for(checks=[{"name": "adb.flag_secure", "params": {"strict": True}}])
    assert len(errs) == 1 and "알 수 없는 params 키 strict" in errs[0], errs
    errs = errors_for(checks=[{"name": "adb.sqlite_scan", "params": {"include_wal": True, "support_only": True, "wal": False}}])
    assert len(errs) == 1 and "알 수 없는 params 키 wal" in errs[0], errs


def test_validator_extra_dangerous_must_be_string_list():
    ok = {"name": "manifest.permissions", "params": {"extra_dangerous": ["READ_MEDIA_IMAGES", "com.acme.permission.PAY"]}}
    assert errors_for(checks=[ok]) == []
    for bad in ("READ_MEDIA_IMAGES", [""], [1], ["A", 2], {"a": 1}):
        errs = errors_for(checks=[{"name": "manifest.permissions", "params": {"extra_dangerous": bad}}])
        assert len(errs) == 1 and "extra_dangerous 는 비어 있지 않은 문자열 목록" in errs[0], (bad, errs)
    errs = errors_for(checks=[{"name": "manifest.permissions", "params": {"dangerous": ["X"]}}])
    assert len(errs) == 1 and "알 수 없는 params 키 dangerous" in errs[0], errs


def _write_checklist(tmp_path: Path, checks: list) -> Path:
    data = {"name": "t", "version": "1", "groups": [{"id": "STORAGE", "title": "s"}],
            "items": [{"id": "STORAGE-01", "group": "STORAGE", "title": "t", "method": "hybrid", "platform": ["android"],
                       "severity": "high", "checks": checks}]}
    p = tmp_path / f"cl_{next(_SEQ)}.yaml"
    p.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
    return p


def test_loader_parses_timeout_into_check_spec(tmp_path):
    p = _write_checklist(tmp_path, ["manifest.debuggable", {"name": "adb.sqlite_scan", "interval": 120, "timeout": 300},
                                    {"check": "adb.flag_secure", "params": {"strict_windows": True}}])
    specs = load_checklist(str(p)).items[0].checks
    assert [s.name for s in specs] == ["manifest.debuggable", "adb.sqlite_scan", "adb.flag_secure"]
    assert specs[0].timeout == DEFAULT_TIMEOUT and specs[0].interval is None
    assert specs[1].timeout == 300 and specs[1].interval == 120
    assert specs[2].timeout == DEFAULT_TIMEOUT and specs[2].params == {"strict_windows": True}


@pytest.mark.parametrize("timeout", [4, 0, "abc", True, [5]])
def test_loader_rejects_invalid_timeout(tmp_path, timeout):
    p = _write_checklist(tmp_path, [{"name": "adb.sqlite_scan", "timeout": timeout}])
    with pytest.raises(ChecklistError, match=r"STORAGE-01: adb\.sqlite_scan: timeout 은 5 이상의 정수"):
        load_checklist(str(p))


def test_loader_timeout_rule_matches_models_default_and_minimum():
    assert DEFAULT_TIMEOUT == 120 and getattr(gmodels, "MIN_CHECK_TIMEOUT", 5) == 5 == vc.MIN_TIMEOUT
    spec = gmodels.CheckSpec(name="adb.sqlite_scan")
    assert spec.timeout == DEFAULT_TIMEOUT


def test_storage01_sqlite_scan_declares_wal_scan_and_timeout():
    it = item("01_storage.yaml", "STORAGE-01")
    spec = next(c for c in it["checks"] if isinstance(c, dict) and c["name"] == "adb.sqlite_scan")
    assert spec["params"] == {"include_wal": True, "support_only": True} and spec["interval"] == 120 and spec["timeout"] == 300
    assert "WAL" in it["howto"]


def test_storage03_file_permissions_has_explicit_timeout():
    spec = next(c for c in item("01_storage.yaml", "STORAGE-03")["checks"]
                if isinstance(c, dict) and c["name"] == "adb.file_permissions")
    assert spec["interval"] == 120 and spec["timeout"] == 180


def test_long_running_device_specs_declare_timeout_within_validator_range():
    """장시간 기기 플러그인(여러 파일·전체 앱 목록 조회)은 명시 timeout 을 가지며 모든 timeout 은 5–3600 초 범위."""
    long_running = {"adb.sqlite_scan", "adb.file_permissions", "ios.jailbreak_detection"}
    seen: set[str] = set()
    for name in ALL_PARTS:
        for it in part(name)["items"]:
            for c in it.get("checks") or []:
                if not isinstance(c, dict):
                    continue
                if c["name"] in long_running:
                    assert "timeout" in c, (it["id"], c["name"])
                    seen.add(c["name"])
                if "timeout" in c:
                    assert vc.MIN_TIMEOUT <= c["timeout"] <= vc.MAX_TIMEOUT, (it["id"], c["name"], c["timeout"])
                assert set(c) <= vc.CHECK_KEYS, (it["id"], sorted(c))
    assert seen == long_running


def test_merged_checklist_loads_timeouts_through_loader():
    by_id = load_checklist(str(MERGED)).by_id()
    s01 = {s.name: s for s in by_id["STORAGE-01"].checks}
    assert s01["adb.sqlite_scan"].timeout == 300 and s01["adb.sqlite_scan"].params["include_wal"] is True
    assert s01["adb.prefs_plaintext"].timeout == DEFAULT_TIMEOUT
    assert {s.name: s.timeout for s in by_id["RESILIENCE-02"].checks}["ios.jailbreak_detection"] == 180
    assert {s.name: s.interval for s in by_id["RESILIENCE-16"].checks}["adb.webview_debug"] == 60


def test_checklist_markdown_export_is_current():
    """docs/CHECKLIST.md 는 병합 체크리스트에서 생성된 문서이므로 YAML 변경 후 재생성되어 있어야 한다."""
    proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "export_checklist.py"), "--check"],
                          capture_output=True, text=True, cwd=str(ROOT), timeout=120, check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr


# --- 후킹·트래픽 바인딩 (P12, DESIGN §7: hook.*·flow.* 스펙, 검증 규칙 §7.3, 내보내기 표기) -------------------------------

import functools  # noqa: E402
from collections import Counter  # noqa: E402
from fnmatch import fnmatchcase  # noqa: E402

from xraygun.flows import model as flow_model  # noqa: E402
from xraygun.hooks import scripts as hook_scripts  # noqa: E402

ex = _load_module(ROOT / "scripts" / "export_checklist.py", "export_checklist_under_test")
HOOK_SOURCE = (ROOT / "xraygun" / "checks" / "hook.py").read_text(encoding="utf-8")
FLOW_SOURCE = (ROOT / "xraygun" / "checks" / "flow.py").read_text(encoding="utf-8")
# DESIGN §7.2 의 우회 스크립트 이름 → YAML suspend_on 은 같은 이름을 덮는 글롭으로 기재
DESIGN_SUSPEND_NAMES = {"AUTH-04": ["bypass_biometric_ios"], "RESILIENCE-01": ["bypass_root_detection_android"],
                        "RESILIENCE-02": ["bypass_jailbreak_detection_ios"],
                        "RESILIENCE-18": ["bypass_debugger_detection_android", "bypass_debugger_detection_ios"]}
POLITE_RX = re.compile(r"[가-힣](합니다|습니다|입니다|됩니다|세요|십시오|해요|예요)")
# DESIGN §7.1 증적 전용 목록 + NETWORK-01 의 flow.cleartext(§7.2, 판정은 NETWORK-03) + AUTH-02 의 hook.observe(P13 결정 E1, 판정은 flow.session)
EVIDENCE_ONLY_ITEMS = {"STORAGE-04", "CRYPTO-04", "CRYPTO-12", "NETWORK-01", "NETWORK-02", "NETWORK-03", "NETWORK-06", "PLATFORM-13",
                       "PLATFORM-14", "PLATFORM-15", "CODE-09", "RESILIENCE-14", "PRIVACY-01", "PRIVACY-04", "PRIVACY-09", "AUTH-02"}


def _hook(**params) -> dict:
    base = {"scripts": ["storage_writes_android"], "fail_tags": ["plaintext-sensitive"], "review_tags": ["prefs-write"],
            "absent_status": "pass", "summary_fail": "평문 저장 호출 {k}건({apis}) → 자격증명 노출"}
    base.update(params)
    return {"name": "hook.observe", "interval": 20, "timeout": 30, "params": {k: v for k, v in base.items() if v is not None}}


def _flow(name: str = "flow.cleartext", interval=20, timeout=60, **params) -> dict:
    spec = {"name": name, "interval": interval, "timeout": timeout}
    spec = {k: v for k, v in spec.items() if v is not None}
    if params:
        spec["params"] = params
    return spec


def _probe(**params) -> dict:
    return {"name": "hook.probe", "interval": 30, "timeout": 30, "params": dict(params)}


def spec_errors(*specs, **overrides) -> list[str]:
    return errors_for(checks=[_grep_check(), *specs], **overrides)


def network_item(iid: str = "NETWORK-05") -> dict:
    it = dict(item("04_network.yaml", iid))
    it["checks"] = [c for c in it["checks"] if not (isinstance(c, dict) and str(c.get("name", "")).startswith(("hook.", "flow.")))]
    return it


@functools.lru_cache(maxsize=1)
def _merged_data() -> dict:
    """병합 체크리스트 1회 파싱 (읽기 전용 사용; 가능하면 libyaml 로더)."""
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    return yaml.load(MERGED.read_text(encoding="utf-8"), Loader=loader)  # noqa: S506 - SafeLoader 계열만 사용


def merged_items() -> list[dict]:
    return _merged_data()["items"]


@pytest.fixture(autouse=True, scope="module")
def _release_parsed_checklists():
    """모듈 종료 시 파싱 캐시 해제: 전체 시험 세션에 큰 YAML 객체 그래프를 남기지 않는다 (뒤 모듈의 GC 일시 정지·메모리 영향 방지)."""
    yield
    _merged_data.cache_clear()
    _PARTS_CACHE.clear()


def package_plugins() -> set[str]:
    """xraygun 패키지가 등록한 플러그인 (다른 시험 모듈이 등록한 coretest.* 같은 시험 전용 플러그인 제외)."""
    return {name for name, info in REGISTRY.items() if str(getattr(info.fn, "__module__", "")).startswith("xraygun.")}


def merged_specs(prefix: str) -> list[tuple[dict, dict]]:
    return [(it, c) for it in merged_items() for c in it.get("checks") or [] if isinstance(c, dict) and str(c["name"]).startswith(prefix)]


def item_platforms(it: dict) -> list[str]:
    plat = it.get("platform")
    return [plat] if isinstance(plat, str) else list(plat or [])


def test_validator_tables_cover_the_registered_hook_and_flow_plugins():
    assert vc.HOOK_PLUGINS == ("hook.observe", "hook.probe")
    assert vc.FLOW_PLUGINS == ("flow.cleartext", "flow.tls", "flow.pinning", "flow.sensitive", "flow.session", "flow.hosts", "flow.update")
    assert set(vc.HOOK_PLUGINS) | set(vc.FLOW_PLUGINS) <= vc.ROSTER and set(vc.HOOK_PLUGINS) | set(vc.FLOW_PLUGINS) <= set(REGISTRY)
    assert vc.ROSTER == package_plugins() and len(package_plugins()) == 54
    for name in vc.FLOW_PLUGINS:
        assert vc.FLOW_COMMON <= vc.PLUGIN_PARAM_KEYS[name], name
        assert vc.PATTERN_PARAMS[(name, "session")] is flow_model.SESSION_PARAM_RX
        assert (name, "keep") in vc.INT_PARAMS and (name, "min_attribution") in vc.FLOAT_PARAMS
        assert {(name, "include_os_noise"), (name, "evidence_only")} <= vc.BOOL_PARAMS
    assert vc.PLUGIN_PARAM_KEYS["hook.probe"] == {"script", "targets", "grace_seconds", "auto_load", "delay_seconds", "keep"}
    assert "items" not in vc.PLUGIN_PARAM_KEYS["hook.observe"]       # §5.2 라우팅 힌트는 플러그인 미구현 → 지정해도 무시되므로 거부
    assert errors_for(checks=[_grep_check(), _hook(items=["STORAGE-01"])]) == ["STORAGE-01: hook.observe 에 알 수 없는 params 키 items"]


def test_validator_param_keys_follow_the_plugin_sources():
    """검증기의 hook.*·flow.* params 키는 플러그인 모듈이 실제로 읽는 키와 같다 (양방향 드리프트 방지)."""
    read_hook = set(re.findall(r'params\.get\("([a-z_]+)"', HOOK_SOURCE)) | {"summary_fail", "summary_review", "summary_pass"}
    assert 'params.get(f"summary_{final}")' in HOOK_SOURCE
    assert vc.PLUGIN_PARAM_KEYS["hook.observe"] | vc.PLUGIN_PARAM_KEYS["hook.probe"] == read_hook
    read_flow = set(re.findall(r'params\.get\("([a-z_]+)"', FLOW_SOURCE))
    assert set().union(*(vc.PLUGIN_PARAM_KEYS[n] for n in vc.FLOW_PLUGINS)) == read_flow


def test_validator_accepts_hook_and_flow_baseline_specs():
    assert spec_errors(_hook()) == []
    assert spec_errors(_hook(scripts=None, script="storage_writes_android")) == []
    assert spec_errors(_hook(scripts=["builtin:storage_writes_android"])) == []
    assert spec_errors(_hook(scripts=["storage_writes"])) == []                       # 플랫폼 접미사 보완
    assert spec_errors(_probe(grace_seconds=20, auto_load=False)) == []
    assert spec_errors(_probe(script="hook_detection_probe_android", delay_seconds=120, targets=["javax.crypto.Cipher.doFinal"])) == []
    assert spec_errors(_flow("flow.cleartext", include_websocket=True, include_non_http=True, allow_hosts_cleartext=["ocsp.example"])) == []
    assert spec_errors(_flow("flow.session", interval=30, jwt_max_age_hours=24, logout_paths="logout|signout")) == []
    assert spec_errors(_flow("flow.hosts", interval=60, consent_marker="2026-01-01T09:00:00+09:00", declared_domains=["t.example"])) == []
    assert spec_errors(_flow("flow.update", interval=30, absent_status="review", min_session_seconds=120)) == []


@pytest.mark.parametrize("params, fragment", [
    ({"scripts": None}, "scripts 또는 script 필요"),
    ({"scripts": []}, "scripts 또는 script 필요"),
    ({"script": "storage_writes_android"}, "scripts 와 script 중 하나만 지정"),
    ({"scripts": ["nope_android"]}, "알 수 없는 내장 스크립트 nope_android"),
    ({"scripts": ["Storage-Writes"]}, "스크립트 참조 형식 오류"),
    ({"scripts": ["custom/../x.sh"]}, "스크립트 참조 형식 오류"),
    ({"scripts": ["bypass_root_detection_android"]}, "우회 스크립트 bypass_root_detection_android 는 scripts 에 지정 불가"),
    ({"scripts": ["builtin:bypass_pinning_android"]}, "우회 스크립트"),
    ({"scripts": ["logging_ios"], "fail_tags": ["sensitive"], "review_tags": None}, "항목 platform(android) 과 겹치지 않음"),
])
def test_validator_rejects_bad_hook_script_references(params, fragment):
    errs = spec_errors(_hook(**params))
    assert len(errs) == 1 and fragment in errs[0], errs


def test_validator_custom_and_project_script_refs():
    warnings: list[str] = []
    custom = _hook(scripts=["custom/my_hook.js"], fail_tags=["my-own-tag"], review_tags=None)
    assert vc.validate({"items": [_item(checks=[_grep_check(), custom])]}, part=True, warnings_out=warnings) == []
    assert any("custom/my_hook.js" in w and "검증 생략" in w for w in warnings), warnings
    local = _hook(scripts=["my_local"], fail_tags=["any-tag"], review_tags=None)
    errs = spec_errors(local)
    assert len(errs) == 1 and "알 수 없는 내장 스크립트 my_local" in errs[0], errs
    assert vc.validate({"items": [_item(checks=[_grep_check(), local])]}, part=True, project_scripts={"my_local"}) == []
    assert vc.validate({"items": [_item(checks=[_grep_check(), _hook(scripts=["my"], fail_tags=["x"], review_tags=None)])]},
                       part=True, project_scripts={"my_android"}) == []              # 프로젝트 이름도 플랫폼 접미사 보완


def test_validator_project_scripts_dir_option(tmp_path):
    hooks_dir = tmp_path / "hooks"
    hooks_dir.mkdir()
    (hooks_dir / "my_local.js").write_text("// @xraygun name: my_local\n// @xraygun items: STORAGE-01\nsend('x');\n", encoding="utf-8")
    assert vc.project_script_names(hooks_dir) == {"my_local"}
    path = tmp_path / "part.yaml"
    path.write_text(yaml.safe_dump({"items": [_item(checks=[_grep_check(), _hook(scripts=["my_local"], fail_tags=["t"],
                                                                                  review_tags=None)])]},
                                   allow_unicode=True), encoding="utf-8")
    without = subprocess.run([sys.executable, str(VALIDATOR), "--part", str(path)], capture_output=True, text=True, cwd=str(ROOT),
                             timeout=120, check=False)
    assert without.returncode == 1 and "알 수 없는 내장 스크립트 my_local" in without.stdout
    with_dir = subprocess.run([sys.executable, str(VALIDATOR), "--part", "--scripts-dir", str(hooks_dir), str(path)],
                              capture_output=True, text=True, cwd=str(ROOT), timeout=120, check=False)
    assert with_dir.returncode == 0 and "알 수 없는 내장 스크립트" not in with_dir.stdout and "검증 통과" in with_dir.stdout, with_dir.stdout


@pytest.mark.parametrize("params, fragment", [
    ({"fail_tags": ["not-a-tag"]}, "fail_tags 의 태그 not-a-tag 는 스크립트(storage_writes_android) 태그 어휘에 없음"),
    ({"review_tags": ["keychain"]}, "review_tags 의 태그 keychain"),                   # 다른 스크립트(keychain_access_ios)의 태그
    ({"pass_tags": ["Upper"]}, "pass_tags 의 태그 형식 오류 'Upper'"),
    ({"fail_tags_unless": ["keychain-bound"]}, "fail_tags_unless 의 태그 keychain-bound"),
])
def test_validator_checks_tags_against_the_builtin_vocabulary(params, fragment):
    errs = spec_errors(_hook(**params))
    assert len(errs) == 1 and fragment in errs[0], errs


def test_validator_tag_vocabulary_unions_listed_scripts_and_common_tags():
    assert spec_errors(_hook(fail_tags=["sensitive", "raw", "unsupported"])) == []
    both = _hook(scripts=["storage_writes_android", "keychain_access_ios"], review_tags=["keychain", "prefs-write"])
    assert errors_for(platform=["android", "ios"], checks=[_grep_check(), both]) == []
    completed = _hook(scripts=["crypto_params"], fail_tags=["ecb-default", "iv-null"], review_tags=None, summary_fail=None)
    assert errors_for(platform=["android", "ios"], checks=[_grep_check(), completed]) == []      # crypto_params_android + _ios


def test_validator_tag_vocabulary_matches_the_builtin_script_contract():
    """SCRIPT_TAGS 는 내장 스크립트 시험의 §5.6 어휘와 같고, 모든 태그는 스크립트 원문에 문자열로 존재한다 (P13 E2: text_fields_ios 의 card-field 포함)."""
    from tests.test_builtin_scripts_android import COMMON_TAGS, VOCAB as android_vocab
    from tests.test_builtin_scripts_ios import VOCAB as ios_vocab
    from tests.test_hooks_demo import VOCAB as first_wave

    expected: dict[str, set[str]] = {}
    for vocab in (first_wave, android_vocab, ios_vocab):
        for name, tags in vocab.items():
            expected.setdefault(name, set()).update(tags)
    expected.pop("custom_demo", None)
    expected["logging_android"].add("verbose-platform")      # 시험 자료를 만든 뒤에 추가된 태그 (플랫폼·시스템 WebView 가 남긴 상세 로그)
    assert set(vc.SCRIPT_TAGS) == hook_scripts.builtin_names() == set(expected)
    assert {name: set(tags) for name, tags in vc.SCRIPT_TAGS.items()} == expected
    assert vc.COMMON_SCRIPT_TAGS == COMMON_TAGS
    assert "card-field" in expected["text_fields_ios"] and "card-field" in expected["text_fields_android"]
    for name, tags in vc.SCRIPT_TAGS.items():
        source = (ROOT / "xraygun" / "hooks" / "builtin" / f"{name}.js").read_text(encoding="utf-8")
        assert all(f'"{tag}"' in source for tag in tags), (name, sorted(t for t in tags if f'"{t}"' not in source))


@pytest.mark.parametrize("spec, fragment", [
    (_hook() | {"interval": None}, "주기 없는 hook.observe 스펙 → interval 15 이상 30 이하 지정"),
    (_hook() | {"interval": 10}, "hook.observe: interval 은 15 이상 30 이하 (현재 값: 10)"),
    (_hook() | {"interval": 31}, "hook.observe: interval 은 15 이상 30 이하 (현재 값: 31)"),
    (_hook() | {"timeout": None}, "hook.observe: timeout 지정 필요 (30 이하)"),
    (_hook() | {"timeout": 60}, "hook.observe: timeout 은 30 이하 (현재 값: 60)"),
    (_probe() | {"interval": 60}, "hook.probe: interval 은 15 이상 30 이하"),
    (_flow(interval=None), "주기 없는 flow.cleartext 스펙 → interval 20 이상 60 이하 지정"),
    (_flow(interval=15), "flow.cleartext: interval 은 20 이상 60 이하 (현재 값: 15)"),
    (_flow(interval=61), "flow.cleartext: interval 은 20 이상 60 이하 (현재 값: 61)"),
    (_flow(timeout=None), "flow.cleartext: timeout 지정 필요 (60 이하)"),
    (_flow(timeout=120), "flow.cleartext: timeout 은 60 이하 (현재 값: 120)"),
    ("flow.hosts", "주기 없는 flow.hosts 스펙"),
])
def test_validator_hook_and_flow_specs_are_periodic_with_bounded_timeout(spec, fragment):
    if isinstance(spec, dict):
        spec = {k: v for k, v in spec.items() if v is not None}
    errs = spec_errors(spec)
    assert errs and fragment in errs[0], errs
    if isinstance(spec, dict) and spec.get("timeout") is not None and spec.get("interval") is not None:
        assert len(errs) == 1, errs


def test_validator_periodic_rule_does_not_double_report_generic_range_errors():
    errs = spec_errors(_hook() | {"interval": 4})
    assert errs == ["STORAGE-01: interval 은 5 이상의 정수: 4"]
    errs = spec_errors(_flow(timeout=4000))
    assert errs == ["STORAGE-01: flow.cleartext: timeout 은 5 이상 3600 이하의 정수(초): 4000"]


def test_validator_rejects_duplicate_check_names_within_an_item():
    errs = spec_errors(_hook(), _hook(scripts=["logging_android"], fail_tags=["sensitive"], review_tags=None))
    assert "STORAGE-01: 중복 check 이름 hook.observe → scripts 목록으로 통합" in errs
    errs = spec_errors(_flow("flow.hosts", interval=30), _flow("flow.hosts", interval=30))
    assert errs == ["STORAGE-01: 중복 check 이름 flow.hosts → 결과가 스펙 이름으로 저장되므로 한 스펙으로 통합"]
    assert spec_errors(_hook(), _probe(), _flow("flow.cleartext"), _flow("flow.tls", interval=30)) == []


def test_validator_flow_pinning_is_limited_to_network_04_05_06():
    errs = spec_errors(_flow("flow.pinning", ca_trust="auto"))
    assert errs == ["STORAGE-01: flow.pinning 은 NETWORK-04/05/06 전용"]
    for iid in ("NETWORK-04", "NETWORK-05", "NETWORK-06"):
        it = network_item(iid)
        it["checks"] = it["checks"] + [_flow("flow.pinning", ca_trust="auto", require_ca_trust_known=True, treat_third_party="ignore")]
        assert vc.validate({"items": [it]}, part=True) == [], iid
    it = network_item("NETWORK-05")
    it["checks"] = it["checks"] + [_flow("flow.pinning", ca_trust="full", pin_failure_patterns=["unknown ca", "("])]
    errs = vc.validate({"items": [it]}, part=True)
    assert len(errs) == 2 and "ca_trust 값 오류 'full' (auto|system|user|none)" in errs[0] and "pin_failure_patterns 정규식 오류" in errs[1], errs


@pytest.mark.parametrize("session", ["current", "latest", "all", "unsessioned", "cap-20260101-120000", "cap-demo"])
def test_validator_session_param_accepts_the_flow_session_policies(session):
    assert spec_errors(_flow("flow.cleartext", session=session)) == []


@pytest.mark.parametrize("session", ["cap-1", "cap-20260101", "now", "", "CURRENT", 3, ["current"]])
def test_validator_session_param_rejects_unknown_policies(session):
    errs = spec_errors(_flow("flow.sensitive", interval=30, session=session))
    assert len(errs) == 1 and "flow.sensitive: session 형식 오류" in errs[0], errs


@pytest.mark.parametrize("spec, fragment", [
    (_flow(include_websocket="yes"), "flow.cleartext: include_websocket 는 true 또는 false"),
    (_flow(evidence_only=1), "flow.cleartext: evidence_only 는 true 또는 false"),
    (_flow(min_attribution=1.5), "flow.cleartext: min_attribution 는 0.0 이상 1.0 이하의 수"),
    (_flow(min_attribution=True), "min_attribution 는 0.0 이상 1.0 이하의 수"),
    (_flow(keep=0), "flow.cleartext: keep 는 1 이상 200 이하의 정수"),
    (_flow(ignore_hosts="cdn.example"), "flow.cleartext: ignore_hosts 는 비어 있지 않은 문자열 목록"),
    (_flow(allow_hosts=["x"]), "flow.cleartext 에 알 수 없는 params 키 allow_hosts"),
    (_flow("flow.tls", interval=30, min_version="TLSv1.1"), "flow.tls: min_version 값 오류 'TLSv1.1' (TLSv1.2|TLSv1.3)"),
    (_flow("flow.tls", interval=30, weak_ciphers="RC4|("), "flow.tls: weak_ciphers 정규식 오류"),
    (_flow("flow.session", interval=30, jwt_max_age_hours=0), "flow.session: jwt_max_age_hours 는 1 이상 8760 이하의 정수"),
    (_flow("flow.session", interval=30, logout_paths=["logout"]), "flow.session: logout_paths 는 정규식 문자열"),
    (_flow("flow.sensitive", interval=30, patterns=[{"regex": "(", "desc": "x"}]), "정규식 오류 '('"),
    (_flow("flow.sensitive", interval=30, patterns="email"), "flow.sensitive: patterns 는 {regex, desc} 매핑의 비어 있지 않은 목록"),
    (_flow("flow.sensitive", interval=30, pii_markers="alice@demo.test"), "flow.sensitive: pii_markers 는 비어 있지 않은 문자열 목록"),
    (_flow("flow.hosts", interval=30, consent_marker="yesterday"), "flow.hosts: consent_marker 는 ISO 8601 시각 문자열"),
    (_flow("flow.hosts", interval=30, tracker_list=3), "flow.hosts: tracker_list 는 추적 도메인 목록 파일 경로 문자열"),
    (_flow("flow.update", interval=30, absent_status="skip"), "flow.update: absent_status 값 오류 'skip' (pass|review|fail)"),
    (_flow("flow.update", interval=30, min_session_seconds=5), "flow.update: min_session_seconds 는 10 이상 3600 이하의 정수"),
    (_hook(other_status="skip"), "hook.observe: other_status 값 오류 'skip' (review|pass|ignore)"),
    (_hook(pattern_status="pass"), "hook.observe: pattern_status 값 오류 'pass' (fail|review)"),
    (_hook(absent_status="maybe"), "hook.observe: absent_status 값 오류 'maybe' (pass|review|fail)"),
    (_hook(min_session_seconds=5), "hook.observe: min_session_seconds 는 10 이상 3600 이하의 정수"),
    (_hook(duration=-1), "hook.observe: duration 는 0 이상 86400 이하의 정수"),
    (_hook(keep=500), "hook.observe: keep 는 1 이상 200 이하의 정수"),
    (_hook(evidence_only="true"), "hook.observe: evidence_only 는 true 또는 false"),
    (_hook(args="track_iv_reuse"), "hook.observe: args 는 매핑"),
    (_hook(args={"blob": "x" * 5000}), "hook.observe: args 는 4096 바이트 이하"),
    (_hook(suspend_on=["bypass root"]), "hook.observe: suspend_on 항목 형식 오류 'bypass root'"),
    (_hook(suspend_on="bypass_root_*"), "hook.observe: suspend_on 는 비어 있지 않은 문자열 목록"),
    (_hook(patterns=[{"regex": "(", "desc": "x"}]), "정규식 오류 '('"),
    (_hook(patterns=[{"desc": "x"}]), "hook.observe: patterns 원소는 {regex, desc} 매핑"),
    (_hook(patterns=[{"regex": "x", "flags": "i"}]), "hook.observe: patterns 원소에 알 수 없는 키 flags"),
    (_hook(fail_tags="plaintext-sensitive"), "hook.observe: fail_tags 는 비어 있지 않은 문자열 목록"),
    (_probe(script="crypto_params_android"), "hook.probe: script 는 probe 모드 스크립트여야 함 (crypto_params_android 는 observe)"),
    (_probe(script="hook_detection_probe_ios"), "hook.probe: 스크립트 hook_detection_probe_ios 의 플랫폼(ios) 이 항목 platform(android)"),
    (_probe(grace_seconds=2), "hook.probe: grace_seconds 는 5 이상 300 이하의 정수"),
    (_probe(delay_seconds=5), "hook.probe: delay_seconds 는 10 이상 3600 이하의 정수"),
    (_probe(auto_load="no"), "hook.probe: auto_load 는 true 또는 false"),
    (_probe(targets="Cipher.doFinal"), "hook.probe: targets 는 비어 있지 않은 문자열 목록"),
])
def test_validator_rejects_bad_hook_and_flow_param_values(spec, fragment):
    errs = spec_errors(spec)
    assert len(errs) == 1 and fragment in errs[0], errs


@pytest.mark.parametrize("summary, fragment", [
    ("평문 저장 {k}건", "summary_fail 에 판단 절(→) 없음"),
    ("평문 저장 {k}건 → 자격증명 노출!", "금지 기호 !"),
    ("평문 저장 {k}건 ~ 다수 → 자격증명 노출", "금지 기호 ~"),
    ("평문 저장 {k}건 -> 자격증명 노출 → 판단", "금지 기호 ->"),
    ("평문 저장 {k}건 ⇒ 노출 → 판단", "금지 기호 ⇒"),
    ("평문 저장 {k}건 → 자격증명이 노출됩니다", "서술형 종결 '출됩니다'"),
    ("평문 저장 {k}건 → 확인하세요", "서술형 종결 '하세요'"),
    ("AI 추정 평문 저장 {k}건 → 노출", "금지 표현 'AI'"),
    ("스마트 저장 {k}건 → 노출", "금지 표현 '스마트'"),
    ("평문 저장 {x}건 → 노출", "알 수 없는 자리표시자 {x}"),
    ("평문 저장 {}건 → 노출", "알 수 없는 자리표시자 {}"),
    ("평문 저장 {k건 → 노출", "중괄호 형식 오류"),
    ("", "summary_fail 는 비어 있지 않은 문자열"),
])
def test_validator_hook_summaries_follow_the_writing_rules(summary, fragment):
    errs = spec_errors(_hook(summary_fail=summary))
    assert errs and any(fragment in e for e in errs), errs


def test_validator_hook_summary_accepts_every_documented_placeholder():
    text = "이벤트 {n}건 중 {k}건({u}건 고유, 폐기 {d}건, 버퍼 밖 {e}건; 세션 {s}초; {tags}; {apis}; {scripts}) → 증적 수동 확인"
    params = {"summary_fail": text, "summary_review": text, "summary_pass": text, "absent_summary": text}
    assert spec_errors(_hook(**params)) == []


def test_validator_warns_when_a_builtin_script_does_not_route_to_the_item():
    warnings: list[str] = []
    spec = _hook(scripts=["logging_android"], fail_tags=["sensitive"], review_tags=None)
    assert vc.validate({"items": [_item(checks=[_grep_check(), spec])]}, part=True, warnings_out=warnings) == []
    assert warnings == ["STORAGE-01: hook.observe: 스크립트 logging_android 머리말 items 에 STORAGE-01 없음 → 이벤트 항목 라우팅 확인"]


def test_merged_checklist_spec_counts_after_hook_and_flow_bindings(capsys):
    """병합 체크리스트 수치 (README/SPEC 수치의 근거): 항목 98, 스펙 282(주기 92), hook.* 48, flow.* 17, 플러그인 54, 내장 스크립트 59.
    P13 결정 E1 로 AUTH-02 에 증적 전용 hook.observe 가 더해져 276/88/47 → 277/89/48, CRYPTO-03 이 양 플랫폼이 되어 Android+iOS 공통 70 → 71,
    리뷰 수정 F-1 로 CRYPTO-03 에 iOS 주 실행파일 SecKey 연산 심볼 점검(ios.binary_strings)이 더해져 277 → 278(1회성 188 → 189),
    로그아웃 뒤 남은 DB 를 보도록 AUTH-08 에 adb.sqlite_scan 이 더해져 278/89 → 279/90(기기 24 → 25),
    CODE-01 에 manifest.min_sdk, CODE-06 에 apk.native_libs, RESILIENCE-07 에 apk.signing_cert 가 더해져 279 → 282(1회성 189 → 192),
    iOS 저장소 점검 ios.storage_scan 이 STORAGE-01·02·05 와 AUTH-08 에 더해져 282/90 → 286/94(기기 25 → 29),
    흔적이 없다는 것만 말하는 행(NETWORK-03·05 의 adb.proxy_settings, CODE-02·03 의 source.grep, RESILIENCE-17 의 ios.bundle_inventory)을 빼고 STORAGE-03 에
    ios.bundle_inventory 를 더해 282/92(기기 27)."""
    items = merged_items()
    assert len(items) == 98
    assert vc.spec_counts(items) == {"specs": 282, "periodic": 92, "hook": 48, "flow": 17}
    names = Counter(str(c if isinstance(c, str) else c["name"]) for it in items for c in it.get("checks") or [])
    assert names["hook.observe"] == 47 and names["hook.probe"] == 1
    assert names["source.grep"] == 92 and names["ios.binary_strings"] == 63
    platforms = Counter("+".join(sorted(item_platforms(it))) for it in items)
    assert platforms == {"android+ios": 71, "android": 14, "ios": 13}
    periodic = [(it["id"], str(c["name"])) for it in items for c in it.get("checks") or [] if isinstance(c, dict) and c.get("interval")]
    assert len({iid for iid, _ in periodic}) == 59 and sum(1 for _, n in periodic if n.startswith(("adb.", "ios."))) == 27
    assert len({iid for iid, n in periodic if n.startswith("hook.")}) == 48 and len({iid for iid, n in periodic if n.startswith("flow.")}) == 16
    assert {n: names[n] for n in vc.FLOW_PLUGINS} == {"flow.cleartext": 3, "flow.tls": 1, "flow.pinning": 3, "flow.sensitive": 3,
                                                       "flow.session": 2, "flow.hosts": 4, "flow.update": 1}
    registered = package_plugins()
    assert len(registered) == 54 and registered - set(names) == {"adb.device_info", "adb.proxy_settings", "ios.device_info"}   # 환경을 적어 두는 3종 제외
    assert len(set(names)) == 51 and set(names) <= registered
    assert len(vc.builtin_scripts()) == 59 == len(hook_scripts.builtin_names())
    bound = {it["id"] for it, _c in merged_specs("hook.") + merged_specs("flow.")}
    assert len(bound) == 56 and all(it["method"] == "hybrid" for it in items if it["id"] in bound)
    assert vc.main([str(MERGED)]) == 0
    out = capsys.readouterr().out
    warned = [line.removeprefix("[warn] ") for line in out.splitlines() if line.startswith("[warn]")]
    assert warned == [] and "검증 통과" in out, out          # 모든 스펙 스크립트가 머리말 items 로 항목을 지목 (E1 iOS 라우팅 포함, 경고 0건)
    assert "점검 스펙 282개 (주기 지정 92개, hook.* 48개, flow.* 17개), 내장 후킹 스크립트 59개" in out


def test_merged_hook_and_flow_specs_keep_the_periodic_contract():
    for it, c in merged_specs("hook."):
        assert 15 <= c["interval"] <= 30 and c["timeout"] == 30, (it["id"], c)
    for it, c in merged_specs("flow."):
        assert 20 <= c["interval"] <= 30 and c["timeout"] == 60, (it["id"], c)
    pinning = {it["id"] for it, c in merged_specs("flow.pinning")}
    assert pinning == set(flow_model.PIN_ITEMS)
    evidence = {it["id"] for it, c in merged_specs("") if isinstance(c.get("params"), dict) and c["params"].get("evidence_only") is True}
    assert evidence == EVIDENCE_ONLY_ITEMS


def test_every_hook_script_reference_in_the_merged_checklist_resolves_to_a_builtin():
    referenced: set[str] = set()
    for it, c in merged_specs("hook."):
        params = c.get("params") or {}
        refs = params.get("scripts") or ([params["script"]] if params.get("script") else [])
        if c["name"] == "hook.probe":
            assert not refs and params == {"grace_seconds": 20, "auto_load": False}, it["id"]
            referenced |= {f"hook_detection_probe_{p}" for p in item_platforms(it)}
            continue
        assert refs, it["id"]
        for ref in refs:
            kind, names = vc.classify_script_ref(ref, item_platforms(it))
            assert kind == "builtin" and names == [ref], (it["id"], ref, kind)
            assert not ref.startswith(("bypass_", "builtin:bypass_")), (it["id"], ref)
            assert set(vc.builtin_scripts()[ref].platforms) <= set(item_platforms(it)), (it["id"], ref)
            referenced.add(ref)
    observed = {m.name for m in hook_scripts.builtin_catalog() if m.mode != "technique"}    # 우회 스크립트는 수동 적용 (스펙이 참조하지 않음)
    assert referenced == observed
    crypto12 = next(c for it, c in merged_specs("hook.observe") if it["id"] == "CRYPTO-12")
    assert crypto12["params"]["scripts"] == ["crypto_params_android", "biometric_android", "keychain_access_ios"]
    for platform in ("android", "ios"):
        expected = sorted(n for n in observed if n.endswith(f"_{platform}"))
        assert hook_scripts.auto_builtin_set(merged_items(), platform) == expected, platform


def test_suspend_on_globs_cover_the_design_bypass_names():
    seen = set()
    for it, c in merged_specs("hook.observe"):
        suspend = (c.get("params") or {}).get("suspend_on")
        if not suspend:
            continue
        seen.add(it["id"])
        for name in DESIGN_SUSPEND_NAMES[it["id"]]:
            assert any(fnmatchcase(name, pattern) for pattern in suspend), (it["id"], name, suspend)
        assert all("*" in pattern and pattern.startswith("bypass_") for pattern in suspend), suspend
    assert seen == set(DESIGN_SUSPEND_NAMES)


def test_rewritten_howto_texts_describe_the_automation_and_keep_mastg_ids():
    by_id = {it["id"]: it for it in merged_items()}
    for it, c in merged_specs("hook.") + merged_specs("flow."):
        howto = it["howto"]
        assert "[자동]" in howto and c["name"] in howto and f"{c['interval']}초" in howto, (it["id"], c["name"])
        for ref in (c.get("params") or {}).get("scripts") or []:
            assert ref in howto, (it["id"], ref)
        assert not re.search(r"objection `?(android|ios) hooking watch|frida-trace|Burp 에서", howto), it["id"]
        assert not POLITE_RX.search(howto) and not re.search(r"[!~←↔⇒]|->|=>", howto), it["id"]
    for iid in ("NETWORK-04", "NETWORK-05", "NETWORK-06"):
        howto = by_id[iid]["howto"]
        assert "4단계" in howto and "flows session start --ca-trust" in howto and f"flows pin FLOW_ID --item {iid}" in howto, iid
    assert "xraygun hooks probe" in by_id["RESILIENCE-10"]["howto"]
    assert "mitmdump --set tls_version_client_min=TLS1" in by_id["NETWORK-03"]["howto"]
    assert "adb.frida_detection" in by_id["RESILIENCE-19"]["howto"] and "RESILIENCE-10" in by_id["RESILIENCE-19"]["howto"]
    for iid in ("STORAGE-04", "CRYPTO-12", "PLATFORM-15", "CODE-09", "RESILIENCE-14"):
        assert "MASTG 동적 테스트 없음, 런타임 증적은 참고용 (판정은 정적 점검·수동 확인)" in by_id[iid]["howto"], iid
    original = {it["id"]: it for name in ALL_PARTS for it in part(name)["items"]}
    for iid, it in by_id.items():
        listed = set(it.get("mastg") or [])
        cited = set(re.findall(r"MASTG-TEST-\d{4}", it["howto"]))
        assert cited <= set(mastg_index()), (iid, sorted(cited - set(mastg_index())))   # D8: 인용 테스트는 표준 인덱스에 존재
        assert listed == set(original[iid].get("mastg") or []), iid


def test_export_labels_show_hook_scripts_and_evidence_only_specs():
    by_id = {it["id"]: it for it in merged_items()}
    labels = ex.check_labels(by_id["STORAGE-01"])
    assert labels[-1] == "hook.observe (scripts=storage_writes_android, storage_writes_ios, keychain_access_ios) (주기 20초) (상한 30초)"
    assert ex.check_labels(by_id["STORAGE-01"], scripts=False)[-1] == "hook.observe (주기 20초) (상한 30초)"
    assert "flow.cleartext (증적) (주기 20초) (상한 60초)" in ex.check_labels(by_id["NETWORK-02"])
    assert "hook.observe (scripts=crypto_params_android) (증적) (주기 30초) (상한 30초)" in ex.check_labels(by_id["STORAGE-04"])
    assert "hook.probe (주기 30초) (상한 30초)" in ex.check_labels(by_id["RESILIENCE-10"])
    assert "flow.pinning (주기 20초) (상한 60초)" in ex.check_labels(by_id["NETWORK-06"])
    synthetic = {"checks": [{"name": "hook.observe", "params": {"scripts": ["builtin:crypto_params_android", "custom/x.js"]}},
                            {"name": "hook.observe", "params": {"script": "builtin:logging_ios", "evidence_only": True}},
                            {"name": "flow.hosts", "params": {"evidence_only": False}}, "flow.update"]}
    assert ex.check_labels(synthetic) == ["hook.observe (scripts=crypto_params_android, custom/x.js)",
                                          "hook.observe (scripts=logging_ios) (증적)", "flow.hosts", "flow.update"]
    summary = ex.spec_summary(merged_items())
    assert (summary["specs"], summary["periodic"], summary["hook"], summary["flow"]) == (282, 92, 48, 17)
    assert summary["scripts"] == hook_scripts.builtin_names()
    assert ("hook.observe (scripts=network_apis_android, network_apis_ios) (증적) (주기 30초) (상한 30초)"
            in ex.check_labels(by_id["AUTH-02"]))                                                  # E1: AUTH-02 증적 전용 행
    assert ("hook.observe (scripts=pinning_observe_android, pinning_observe_ios, trust_eval_android, trust_eval_ios) (증적) (주기 30초) "
            "(상한 30초)" in ex.check_labels(by_id["NETWORK-06"]))
    assert ex.check_labels(by_id["CRYPTO-03"]) == ["source.grep", "ios.binary_strings",
                                                 "hook.observe (scripts=crypto_params_android, crypto_params_ios) (주기 30초) (상한 30초)"]
    text = (ROOT / "docs" / "CHECKLIST.md").read_text(encoding="utf-8")
    assert "| 자동 점검 스펙 | 전체 282, 주기 지정 92, 후킹 hook.* 48, 트래픽 flow.* 17 |" in text
    assert "| 플랫폼 | android+ios 71, android 전용 14, ios 전용 13 |" in text
    assert "| 후킹 스크립트 | 59종 연결 |" in text and "사용 플러그인 51종" in text
    assert "hook.observe (scripts=storage_writes_android, storage_writes_ios, keychain_access_ios) (주기 20초) (상한 30초)" in text
    assert not POLITE_RX.search(text) and not re.search(r"[←↔⇒]", text)


# --- 문장 표현 규칙: 항목 title·description·howto 와 스펙 요약 문구·패턴 설명 (CKD-07) -----------------------------------------
# 운영자가 작성한 체크리스트도 같은 규칙을 지키도록 검증기가 문장 필드 전체를 검사한다 (tests/test_core_tone.py 는 내장 코퍼스만 검사).

@pytest.mark.parametrize("field, text, fragment", [
    ("howto", "[Android] 5~15분 동안 동적 점검 수행 후 결과 확인 절차 기록. " * 2, "howto 에 금지 기호 ~"),
    ("howto", "[Android] 점검 절차 수행 결과 확인 필요! 로그 수집 후 판단 기록. " * 2, "howto 에 금지 기호 !"),
    ("howto", "[Android] 점검 결과 -> 판단 절차 기록, 로그 수집 후 판단 기록. " * 2, "howto 에 금지 기호 ->"),
    ("howto", "[Android] 점검 결과 => 판단 절차 기록, 로그 수집 후 판단 기록. " * 2, "howto 에 금지 기호 =>"),
    ("howto", "[Android] 점검 결과 1～3건 확인, 로그 수집 후 판단 절차 기록. " * 2, "howto 에 금지 기호 ～"),
    ("howto", "[Android] 점검 결과 확인！ 로그 수집 후 판단 절차 기록 정리. " * 2, "howto 에 금지 기호 ！"),
    ("howto", "[Android] 점검 결과 1〜3건 확인, 로그 수집 후 판단 절차 기록. " * 2, "howto 에 금지 기호 〜"),
    ("howto", "[Android] 로그를 수집한 뒤 결과를 수동으로 확인합니다. 판단 절차 기록. " * 2, "howto 에 서술형 종결 '인합니다'"),
    ("description", "저장소 평문 기록 여부를 확인하세요. 영향 범위 기록.", "description 에 서술형 종결 '하세요'"),
    ("description", "평문 기록이 노출되어요. 영향 범위 기록.", "description 에 서술형 종결 '되어요'"),
    ("description", "평문 기록은 위험해요. 영향 범위 기록.", "description 에 서술형 종결 '험해요'"),
    ("title", "검증 항목 ⇒ 확인", "title 에 금지 기호 ⇒"),
    ("title", "AI 기반 저장 점검", "title 에 금지 표현 'AI'"),
    ("title", "스마트 저장 점검", "title 에 금지 표현 '스마트'"),
    ("title", "혁신 저장 점검", "title 에 금지 표현 포함: '혁신'"),
    ("title", "검증 항목 \U0001F600", "title 에 이모지 사용 금지"),
])
def test_validator_item_prose_follows_the_writing_rules(field, text, fragment):
    errs = errors_for(**{field: text})
    assert errs and any(fragment in e for e in errs), errs


def test_validator_item_prose_rules_have_word_boundaries():
    """AI 는 단어 경계로만 금지(EMAIL·MAIN 허용), 해요체는 어절 끝에서만 (제어요소·피해요인 같은 합성어 허용), 경로 물결표 없음."""
    howto = ("[Android] EMAIL·MAIN 액티비티와 제어요소·피해요인 목록을 확인하고 5–15분 동안 /data/app 경로를 관찰해 결과 기록. "
             "로그 수집 후 판단 절차 기록.")
    assert errors_for(howto=howto, title="MAIN 화면 EMAIL 입력 점검") == []


@pytest.mark.parametrize("params, fragment", [
    ({"fail_summary": "평문 기록 발견! → 노출"}, "source.grep.fail_summary 에 금지 기호 !"),
    ({"pass_summary": "평문 기록 없음 → 수동 확인 필요해요"}, "source.grep.pass_summary 에 서술형 종결 '요해요'"),
    ({"patterns": [{"regex": "MODE_WORLD_READABLE", "desc": "world-readable 모드~"}]}, "source.grep.patterns.desc 에 금지 기호 ~"),
])
def test_validator_checks_the_writing_rules_of_every_spec_summary_and_pattern_desc(params, fragment):
    errs = errors_for(checks=[_grep_check(**params)])
    assert errs and any(fragment in e for e in errs), errs


@pytest.mark.parametrize("summary, fragment", [
    ("평문 저장 {k}건！ → 노출", "금지 기호 ！"),
    ("평문 저장 1～3건 → 노출", "금지 기호 ～"),
    ("평문 저장 {k}건 → 노출되어요", "서술형 종결 '되어요'"),
    ("평문 저장 {k}건 → 위험해요", "서술형 종결 '험해요'"),
    ("평문 저장 {k}건 → 혁신 필요", "금지 표현 포함: '혁신'"),
])
def test_validator_hook_summaries_reject_full_width_marks_and_haeyo_endings(summary, fragment):
    errs = spec_errors(_hook(summary_fail=summary))
    assert errs and any(fragment in e for e in errs), errs
    assert len([e for e in errs if fragment in e]) == 1, errs                    # 같은 위반을 두 번 보고하지 않음


def test_validator_prose_regexes_follow_the_tone_test_baseline():
    """검증기 규칙은 tests/test_core_tone.py 의 코퍼스 규칙을 모두 포함하고 그보다 넓다 (해요체·전각 기호)."""
    for text in ("확인합니다", "확인하세요", "확인입니다", "확인하십시오", "노출되어요", "위험해요", "보관해요"):
        assert vc.POLITE.search(text), text
    for text in ("제어요소", "피해요인 분석", "확인 필요", "노출 여부"):
        assert not vc.POLITE.search(text), text
    for mark in ("!", "~", "！", "～", "〜", "←", "↔", "⇒", "->", "=>"):
        assert vc.FORBIDDEN_MARKS.search(f"a {mark} b"), mark
    assert not vc.FORBIDDEN_MARKS.search("관찰 → 판단 (5–3600)")


# --- hook.observe 판정 의미: 병합 체크리스트 스펙 × 실제 플러그인 × FakeHooksService (CKD-01..03) -------------------------------
# 스크립트가 모든 이벤트에 붙이는 기본 태그(biometric·url-handler·notification)를 review_tags 에 두면 pass_tags 가 영구히 무효가 되고,
# other_status 기본값(review)은 판정 근거가 아닌 조회·등록 이벤트를 요약의 '{k}건' 에 섞는다. 병합 YAML 을 그대로 플러그인에 넣어 확인한다.

from tests.fakes import FakeHooksService, make_hook_event, make_script  # noqa: E402

OBSERVE = REGISTRY["hook.observe"].fn
BUILTIN_DIR = ROOT / "xraygun" / "hooks" / "builtin"
# 내장 스크립트가 (해당 API 의) 모든 이벤트에 붙이는 기본 태그와 그 근거가 되는 원문 조각
SCRIPT_BASE_TAGS: dict[str, frozenset[str]] = {
    "biometric_android": frozenset({"biometric"}),
    "keychain_access_ios": frozenset({"keychain"}),
    "notifications_android": frozenset({"notification"}),
    "webview_urlloading_android": frozenset({"url-handler"}),
}
BASE_TAG_SOURCES = {
    "biometric_android": 'const tags = ["biometric"].concat(extraTags || []);',
    "keychain_access_ios": 'const tags = ["keychain"];',
    "notifications_android": 'const tags = ["notification"];',
    "webview_urlloading_android": 'const tags = ["url-handler"];',
}
# pass 태그와 항상 함께 오는 태그 (biometric_ios: SecAccessControlCreateWithFlags 의 사용자 존재 플래그 → keychain-bound 먼저 추가)
PASS_TAG_COMPANIONS: dict[tuple[str, str], frozenset[str]] = {
    ("biometric_ios", "biometry-current-set"): frozenset({"keychain-bound"}),
    ("biometric_ios", "biometry-any"): frozenset({"keychain-bound"}),
}


def hook_params(iid: str) -> dict:
    spec = next(c for it, c in merged_specs("hook.observe") if it["id"] == iid)
    return dict(spec["params"])


def script_platform(name: str) -> str:
    return "ios" if name.endswith("_ios") else "android"


def observe_item(iid: str, platform: str, *events, params: dict | None = None):
    """병합 체크리스트의 hook.observe params 를 실제 플러그인에 넣고 FakeHooksService 의 이벤트(부착 300초)로 평가한다."""
    p = dict(params if params is not None else hook_params(iid))
    hooked = {"phase": "hooked", "hooked": 3, "failed": 0}    # 훅 적용 결과를 알리지 않은 스크립트의 미관측은 확인필요
    svc = FakeHooksService(scripts=[make_script(name=n, progress=hooked) for n in p["scripts"]], events=list(events), platform=platform)
    ctx = CheckContext(target=Target(platform=platform, package="com.example.app", device="demo"),
                       item=CheckItem(id=iid, group=iid.split("-")[0], title=iid), state={}, hooks=svc)
    return OBSERVE(ctx, p)


def hev(script: str, api: str, tags, items=(), args=(), ret=None):
    return make_hook_event(script=script, api=api, args=list(args), ret=ret, tags=list(tags), items=list(items), test=None)


def test_script_base_tags_and_companions_match_the_script_sources():
    for name, snippet in BASE_TAG_SOURCES.items():
        assert snippet in (BUILTIN_DIR / f"{name}.js").read_text(encoding="utf-8"), name
    assert set(SCRIPT_BASE_TAGS) == set(BASE_TAG_SOURCES)
    ios = (BUILTIN_DIR / "biometric_ios.js").read_text(encoding="utf-8")
    block = ios[ios.index('xr.cHook(null, "SecAccessControlCreateWithFlags"'):]
    assert block.index('tags.push("keychain-bound")') < block.index('tags.push("biometry-current-set")') < block.index('tags.push("biometry-any")')
    # AUTH-06 의 Android 통과 경로: biometric_android 에서 AUTH-06 으로 라우팅되는 관측은 setInvalidatedByBiometricEnrollment 뿐이고
    # 인자에 따라 invalidate-true(양호)·invalidate-false(취약) 태그가 명시적으로 붙는다 (기본 태그 biometric 만으로는 통과하지 않는다)
    android = (BUILTIN_DIR / "biometric_android.js").read_text(encoding="utf-8")
    routed = [line for line in android.splitlines() if "bio(" in line and '"AUTH-06"' in line]
    assert routed and all("setInvalidatedByBiometricEnrollment" in line and '"invalidate-false"' in line and '"invalidate-true"' in line
                          for line in routed), routed


def test_every_pass_tag_of_the_shipped_hook_specs_is_reachable():
    """각 pass 태그 이벤트(스크립트 기본 태그 + 동반 태그 + pass 태그)는 그 항목에서 pass 로 판정되고 요약은 판단 절을 갖는다."""
    failures: list[str] = []
    cases = 0
    for it, c in merged_specs("hook.observe"):
        params = dict(c.get("params") or {})
        for tag in params.get("pass_tags") or []:
            for script in params["scripts"]:
                if tag not in vc.SCRIPT_TAGS.get(script, frozenset()):
                    continue
                cases += 1
                tags = sorted(SCRIPT_BASE_TAGS.get(script, frozenset()) | PASS_TAG_COMPANIONS.get((script, tag), frozenset()) | {tag})
                r = observe_item(it["id"], script_platform(script), hev(script, "observed.api", tags, items=[it["id"]]), params=params)
                if r.status != "pass" or "→" not in r.summary or re.search(r"\{[a-z]+\}", r.summary):
                    failures.append(f"{it['id']} {script} {tags}: {r.status} {r.summary}")
    assert cases >= 15 and not failures, "\n".join(failures)


def test_review_and_fail_tags_never_hold_a_base_tag_of_a_script_that_must_reach_pass():
    """pass_tags 또는 other_status pass/ignore 스펙에서 스크립트 기본 태그가 review/fail 목록에 있으면 그 스크립트 이벤트는 pass·제외 불가."""
    for it, c in merged_specs("hook.observe"):
        p = c.get("params") or {}
        if not (p.get("pass_tags") or p.get("other_status") in ("pass", "ignore")):
            continue
        blocked = set(p.get("review_tags") or []) | set(p.get("fail_tags") or [])
        for script in p["scripts"]:
            assert not (SCRIPT_BASE_TAGS.get(script, frozenset()) & blocked), (it["id"], script, sorted(blocked))


KEYCHAIN_ATTRS = ["genp", "service=<masked:8>", "account=<masked:8>"]


def keychain_write(accessible: str, *tags: str, api: str = "SecItemAdd", access_control: bool = False):
    args = KEYCHAIN_ATTRS + [f"accessible={accessible}", "synchronizable=0", f"accessControl={str(access_control).lower()}", "tokenID=-",
                             "accessGroup=-"]
    return hev("keychain_access_ios", api, ["keychain", *tags], args=args, ret="status=0")


def test_storage05_reads_deletes_and_device_only_acl_objects_do_not_block_a_pass():
    """CKD-02: Keychain 조회·삭제·ThisDeviceOnly 접근 제어 객체는 판정 제외, 기록의 접근성 클래스만 판정한다."""
    s = "keychain_access_ios"
    add = keychain_write("WhenUnlockedThisDeviceOnly", "this-device-only")
    read = hev(s, "SecItemCopyMatching", ["keychain"], args=KEYCHAIN_ATTRS + ["returnData=true"], ret="status=0")
    delete = hev(s, "SecItemDelete", ["keychain"], args=["genp", "service=<masked:8>"], ret="status=-25300")
    acl_ok = hev(s, "SecAccessControlCreateWithFlags", ["keychain-bound", "user-presence"],
                 args=["protection=WhenPasscodeSetThisDeviceOnly", "flags=BiometryCurrentSet"], ret="SecAccessControlRef")
    r = observe_item("STORAGE-05", "ios", add, read, delete, acl_ok)
    assert r.status == "pass" and r.data["support_only"] is True, r.summary
    assert r.summary == "관측된 Keychain 기록 1건 전부 ThisDeviceOnly 접근성 클래스 → 관측 범위에서 이전 경로 미확인, 세션 이전 항목은 수동 확인"
    assert r.data["counts"]["review"] == 0 and r.data["events"] == 4
    # 접근성 클래스를 지정하지 않은 SecItemAdd(기본 WhenUnlocked, 접근 제어 객체 없음) → 확인필요
    r = observe_item("STORAGE-05", "ios", add, read, keychain_write("default"))
    assert r.status == "review" and r.data["counts"]["review"] == 1 and "미지정 시 기본 WhenUnlocked" in r.summary, r.summary
    assert any("패턴:접근성 클래스 미지정 SecItemAdd" in line for line in r.evidence), r.evidence
    # 보호 클래스를 접근 제어 객체로 준 기록은 객체 쪽에서 판정: ThisDeviceOnly 면 제외, 아니면 확인필요
    acl_add = keychain_write("default", "keychain-bound", "user-presence", access_control=True)
    assert observe_item("STORAGE-05", "ios", add, acl_ok, acl_add).status == "pass"
    acl_weak = hev(s, "SecAccessControlCreateWithFlags", ["keychain-bound", "user-presence"], args=["protection=AfterFirstUnlock", "flags=UserPresence"],
                   ret="SecAccessControlRef")
    assert observe_item("STORAGE-05", "ios", add, acl_weak, acl_add).status == "review"
    # 조회·삭제만 관측 → 판정 대상 기록 없음 (absent_status 기본 review, 제외 건수 표기)
    r = observe_item("STORAGE-05", "ios", read, delete)
    assert r.status == "review" and r.summary.startswith("접근성 클래스 판정 대상 Keychain 기록 미관측(세션 300초, 조회·삭제 등 판정 제외 이벤트 2건)"), r.summary
    # 동기화 허용·kSecAttrAccessibleAlways 는 그대로 확인필요·취약
    assert observe_item("STORAGE-05", "ios", add, keychain_write("WhenUnlocked", "not-this-device-only", "synchronizable")).status == "review"
    assert observe_item("STORAGE-05", "ios", add, read, keychain_write("Always", "always", "not-this-device-only")).status == "fail"


BIO_A, BIO_I = "biometric_android", "biometric_ios"
PROMPT = "androidx.biometric.BiometricPrompt.authenticate"
EVALUATE = "-[LAContext evaluatePolicy:localizedReason:reply:]"


def test_auth04_cryptoobject_bound_prompts_pass_and_key_settings_are_not_counted():
    """CKD-03: CryptoObject 결속 인증은 양호, 미결속은 확인필요, 키 인증 조건 설정은 판정 제외."""
    bound = hev(BIO_A, PROMPT, ["biometric", "cryptoobject"], items=["AUTH-04", "AUTH-05"], args=["authenticators=BIOMETRIC_STRONG (15)", "cryptoObject=true"])
    key = hev(BIO_A, "android.security.keystore.KeyGenParameterSpec$Builder.setUserAuthenticationRequired", ["biometric"], items=["AUTH-04", "CRYPTO-12"],
              args=["alias=k", "true"])
    r = observe_item("AUTH-04", "android", bound, key)
    assert r.status == "pass" and r.summary.startswith("BiometricPrompt·FingerprintManager 인증 1건 전부 CryptoObject 결속"), r.summary
    unbound = hev(BIO_A, "android.hardware.biometrics.BiometricPrompt.authenticate", ["biometric", "no-cryptoobject"], items=["AUTH-04", "AUTH-05"],
                  args=["cryptoObject=false"])
    r = observe_item("AUTH-04", "android", bound, key, unbound)
    assert r.status == "review" and r.data["counts"]["review"] == 1 and "CryptoObject 미결속" in r.summary
    r = observe_item("AUTH-04", "android", key)                                    # 근거 없음 → absent_status pass
    assert r.status == "pass" and "키 인증 조건" in r.summary, r.summary
    policy = hev(BIO_I, EVALUATE, ["event-bound"], items=["AUTH-04"], args=["deviceOwnerAuthenticationWithBiometrics", "reason=<masked:6>"])
    acl = hev(BIO_I, "SecAccessControlCreateWithFlags", ["keychain-bound", "biometry-current-set"], items=["CRYPTO-12", "AUTH-05", "AUTH-06"],
              args=["protection=WhenPasscodeSetThisDeviceOnly", "flags=BiometryCurrentSet"])
    assert observe_item("AUTH-04", "ios", policy).status == "fail"
    assert observe_item("AUTH-04", "ios", policy, acl).status == "review"           # Keychain 결속 동시 관측 → fail_tags_unless


def test_auth05_biometric_only_settings_pass_and_device_credential_needs_review():
    """CKD-03: DEVICE_CREDENTIAL 미포함 생체 전용 설정은 양호, 포함·deviceOwnerAuthentication 은 확인필요, 대체 버튼 문구는 판정 제외."""
    strong = hev(BIO_A, PROMPT, ["biometric", "cryptoobject"], items=["AUTH-04", "AUTH-05"], args=["authenticators=BIOMETRIC_STRONG (15)", "cryptoObject=true"])
    negative = hev(BIO_A, "androidx.biometric.BiometricPrompt$PromptInfo$Builder.setNegativeButtonText", ["biometric"], items=["AUTH-05"], args=["<masked:2>"])
    r = observe_item("AUTH-05", "android", strong, negative)
    assert r.status == "pass" and "DEVICE_CREDENTIAL 미포함" in r.summary and "→ 관측된 설정은 패스코드 폴백 미허용" in r.summary, r.summary
    credential = hev(BIO_A, "androidx.biometric.BiometricPrompt$PromptInfo$Builder.setAllowedAuthenticators", ["biometric", "device-credential"],
                     items=["AUTH-05"], args=["BIOMETRIC_STRONG|DEVICE_CREDENTIAL (32783)"])
    r = observe_item("AUTH-05", "android", strong, negative, credential)
    assert r.status == "review" and r.data["counts"]["review"] == 1 and "DEVICE_CREDENTIAL 포함" in r.summary
    biometrics_only = hev(BIO_I, EVALUATE, ["event-bound"], items=["AUTH-04"], args=["deviceOwnerAuthenticationWithBiometrics", "reason=<masked:6>"])
    owner = hev(BIO_I, EVALUATE, ["event-bound"], items=["AUTH-04", "AUTH-05"], args=["deviceOwnerAuthentication", "reason=<masked:6>"])
    current = hev(BIO_I, "SecAccessControlCreateWithFlags", ["keychain-bound", "biometry-current-set"], items=["CRYPTO-12", "AUTH-05", "AUTH-06"],
                  args=["protection=WhenPasscodeSetThisDeviceOnly", "flags=BiometryCurrentSet"])
    presence = hev(BIO_I, "SecAccessControlCreateWithFlags", ["keychain-bound", "biometry-any", "fallback-passcode"], items=["CRYPTO-12", "AUTH-05", "AUTH-06"],
                   args=["protection=WhenUnlockedThisDeviceOnly", "flags=UserPresence"])
    title = hev(BIO_I, "-[LAContext setLocalizedFallbackTitle:]", ["fallback-title-empty"], items=["AUTH-05"], args=["title=(empty)"])
    assert observe_item("AUTH-05", "ios", biometrics_only, current, title).status == "pass"
    assert observe_item("AUTH-05", "ios", current, owner).status == "review"
    assert observe_item("AUTH-05", "ios", current, presence).status == "fail"
    r = observe_item("AUTH-05", "ios", biometrics_only, title)                       # 판정 근거 없음 → absent_status 기본 review
    assert r.status == "review" and r.summary.startswith("패스코드 폴백 판정 근거"), r.summary


def test_auth06_enrollment_invalidation_true_passes_on_android_and_unmatched_domain_reads_need_review():
    """CKD-03: setInvalidatedByBiometricEnrollment(true) 는 양호(Android 통과 경로), false 는 취약; iOS 비교 없는 도메인 상태 조회는 확인필요."""
    api = "android.security.keystore.KeyGenParameterSpec$Builder.setInvalidatedByBiometricEnrollment"
    on = hev(BIO_A, api, ["biometric", "invalidate-true"], items=["AUTH-06"], args=["alias=k", "true"])
    off = hev(BIO_A, api, ["biometric", "invalidate-false"], items=["AUTH-06"], args=["alias=k2", "false"])
    r = observe_item("AUTH-06", "android", on)
    assert r.status == "pass" and "setInvalidatedByBiometricEnrollment(true)" in r.summary, r.summary
    assert observe_item("AUTH-06", "android", on, off).status == "fail"
    untagged = hev(BIO_A, api, ["biometric"], items=["AUTH-06"], args=["alias=k", "true"])      # 기본 태그만으로는 통과하지 않는다
    assert observe_item("AUTH-06", "android", untagged).status == "review"
    read = hev(BIO_I, "-[LAContext evaluatedPolicyDomainState]", [], items=["AUTH-06"], args=["state=data", "compare=not_observed"])
    compared = hev(BIO_I, "-[NSData isEqualToData:] (-[LAContext evaluatedPolicyDomainState])", ["domain-state-compared"], items=["AUTH-06"],
                   args=["window_ms=12"])
    r = observe_item("AUTH-06", "ios", read)
    assert r.status == "review" and r.summary.startswith("evaluatedPolicyDomainState 조회 후 비교 미관측"), r.summary
    assert observe_item("AUTH-06", "ios", compared).status == "pass"


def test_platform10_validated_handlers_pass_and_registration_events_are_not_counted():
    """CKD-01: url-handler 는 모든 이벤트의 기본 태그 → 판정 근거가 아니며, 검사 관측(validated) 핸들러만 있으면 양호."""
    w = "webview_urlloading_android"
    register = hev(w, "android.webkit.WebView.setWebViewClient", ["url-handler"], items=["PLATFORM-10"],
                   args=["com.example.app.SafeClient", "shouldOverrideUrlLoading=true", "shouldInterceptRequest=false"])
    checked = hev(w, "com.example.app.SafeClient.shouldOverrideUrlLoading", ["url-handler", "validated"], items=["PLATFORM-10"],
                  args=["https://evil.example/<masked:8>", "inspected=true"], ret="true")
    r = observe_item("PLATFORM-10", "android", register, checked)
    assert r.status == "pass" and "검사 없이" not in r.summary and "Uri·URL 검사 관측" in r.summary, r.summary
    unchecked = hev(w, "com.example.app.LooseClient.shouldOverrideUrlLoading", ["url-handler", "unvalidated"], items=["PLATFORM-10"],
                    args=["https://evil.example/", "inspected=false"], ret="false")
    r = observe_item("PLATFORM-10", "android", register, checked, unchecked)
    assert r.status == "review" and r.data["counts"]["review"] == 1 and "1건(LooseClient.shouldOverrideUrlLoading; " in r.summary, r.summary
    r = observe_item("PLATFORM-10", "android", register)
    assert r.status == "review" and r.summary.startswith("URL 로드 판정 근거") and "판정 제외 이벤트 1건" in r.summary, r.summary
    f = "webview_file_access_ios"
    plain = hev(f, "-[WKWebView loadRequest:]", [], items=["PLATFORM-10"], args=["url=https://www.example.com/<masked:4>"])
    derived = hev(f, "-[WKWebView loadRequest:]", ["deeplink-derived"], items=["PLATFORM-10"], args=["url=https://attacker.example/"])
    legacy = hev(f, "-[UIWebView loadRequest:]", ["uiwebview"], items=["PLATFORM-09", "PLATFORM-10"], args=["url=https://www.example.com/"])
    assert observe_item("PLATFORM-10", "ios", plain).summary.startswith("URL 로드 판정 근거")
    r = observe_item("PLATFORM-10", "ios", plain, derived)
    assert r.status == "review" and r.data["counts"]["review"] == 1
    assert observe_item("PLATFORM-10", "ios", plain, legacy).status == "review"


def test_platform12_private_notifications_pass_and_plain_ones_need_review():
    """CKD-01: notification 은 모든 알림 이벤트의 기본 태그 → 잠금 화면 비공개(private-visibility) 알림만 있으면 양호."""
    n = "notifications_android"
    api = "android.app.NotificationManager.notify"

    def notify(visibility: str, public: bool, *tags: str):
        return hev(n, api, ["notification", *tags], items=["PLATFORM-12"],
                   args=["id=7", "title=<masked:6>", "text=<masked:20>", "bigText=null", "subText=null", f"visibility={visibility}",
                         f"publicVersion={str(public).lower()}", "channel=otp"])

    hidden = notify("PRIVATE", True, "private-visibility")
    r = observe_item("PLATFORM-12", "android", hidden, notify("SECRET", False, "private-visibility"))
    assert r.status == "pass" and r.summary.startswith("알림 게시 2건 전부") and "잠금 화면 내용 비공개" in r.summary, r.summary
    r = observe_item("PLATFORM-12", "android", hidden, notify("PUBLIC", False))
    assert r.status == "review" and r.summary.startswith("알림 게시 1건(민감 패턴 미일치, 잠금 화면 비공개 설정 없음)"), r.summary
    assert observe_item("PLATFORM-12", "android", hidden, notify("PUBLIC", False, "sensitive")).status == "fail"


# --- 스크립트 머리말 items 와 스펙 scripts 의 정합 (GAP SEM-01) ------------------------------------------------------------------
# hook.observe 는 스펙 scripts 로 좁힌 버퍼(svc.snapshot(names))에서 items 힌트가 비어 있거나 항목을 포함하는 이벤트만 후보로 삼는다
# (xraygun/checks/hook.py _candidates). logging_android 는 verbose 이벤트를 items 없이 보내 STORAGE-07·RESILIENCE-13 이 공유하므로 두 스펙이
# 모두 이 스크립트를 지정해야 닿는다. RESILIENCE-13 스펙이 strictmode_android·logging_ios 만 지정하던 동안 Android 상세 로그는 집계되지 않고
# 세션 120초 뒤 부재 pass '이상 없음' 이 났다 (데모 android 동일).

import json  # noqa: E402

FIXTURE_HOOKS = ROOT / "xraygun" / "demo" / "hooks"
R13_STRICT = make_hook_event(script="strictmode_android", api="android.os.StrictMode$VmPolicy$Builder.penaltyLog", args=[],
                             tags=["strictmode"], items=["RESILIENCE-13"], test="MASTG-TEST-0264")


def fixture_events(platform: str, script: str) -> list:
    """데모 고정 파일(xraygun/demo/hooks/<platform>/<script>.jsonl)의 evidence 메시지 → HookEvent (xraygun.hooks 미사용, JSON 만 읽음)."""
    out = []
    for line in (FIXTURE_HOOKS / platform / f"{script}.jsonl").read_text(encoding="utf-8").splitlines():
        payload = (json.loads(line).get("message") or {}).get("payload") or {}
        if payload.get("kind") != "evidence" or "api" not in payload:
            continue
        fields = {k: payload[k] for k in ("api", "args", "ret", "tags", "test", "items", "backtrace", "extra") if k in payload}
        out.append(make_hook_event(script=script, **fields))
    return out


def test_resilience13_android_verbose_logs_reach_the_row_through_logging_android():
    """SEM-01: 데모 고정 파일의 logging_android verbose 이벤트 2건(빌드 문자열·내부 경로, items 없음)은 RESILIENCE-13 에서 review 로 집계되고
    민감 로그(items STORAGE-07)는 세지 않는다. 상세 로그가 없으면 종전처럼 부재 pass, StrictMode 호출이 있으면 fail, iOS 는 logging_ios 로 같은 경로."""
    params = hook_params("RESILIENCE-13")
    assert params["scripts"] == ["strictmode_android", "logging_android", "logging_ios"] and params["review_tags"] == ["strictmode-policy", "verbose"]
    events = fixture_events("android", "logging_android")
    verbose = [e for e in events if "verbose" in e.tags]
    assert len(events) == 6 and len(verbose) == 2 and all(e.items == [] for e in verbose)
    assert all(e.items == ["STORAGE-07"] for e in events if "verbose" not in e.tags)
    r = observe_item("RESILIENCE-13", "android", *events)
    assert r.status == "review", r.summary
    assert r.summary.startswith("StrictMode 정책 설정·상세 로그 2건(log, verbose) → 운영 빌드 포함 여부 확인"), r.summary
    assert r.data["scripts"] == ["strictmode_android", "logging_android"] and r.data["events"] == 2
    assert r.data["tags"] == {"log": 2, "verbose": 2} and r.data["counts"]["review"] == 2 and r.data["counts"]["fail"] == 0
    assert any("build=1.4.2-debug" in line for line in r.evidence) and any("/data/user/0/com.example.demoapp/files" in line for line in r.evidence)
    quiet = [e for e in events if "verbose" not in e.tags]                       # 민감 로그만 있는 세션: 상세 로그 미관측 → 종전처럼 부재 pass
    assert observe_item("RESILIENCE-13", "android", *quiet).status == "pass"
    assert observe_item("RESILIENCE-13", "android", *events, R13_STRICT).status == "fail"
    library = make_hook_event(script="strictmode_android", api="android.os.StrictMode.setThreadPolicy", args=["[p]"], tags=["strictmode-lib"],
                              items=["RESILIENCE-13"], test="MASTG-TEST-0264")
    only = observe_item("RESILIENCE-13", "android", library)                     # 라이브러리의 호출은 앱의 디버그 설정이라는 근거가 아니다
    assert only.status == "pass" and "앱 코드의 StrictMode 호출" in only.summary, only.summary
    storage07 = observe_item("STORAGE-07", "android", *events)                   # 같은 이벤트가 STORAGE-07 에도 그대로 닿는다 (공유 관측)
    assert storage07.status == "fail" and storage07.data["events"] == 6 and storage07.data["tags"]["verbose"] == 2
    ios = observe_item("RESILIENCE-13", "ios", *fixture_events("ios", "logging_ios"))
    assert ios.status == "review" and ios.data["scripts"] == ["logging_ios"] and ios.data["tags"].get("verbose") == 3, ios.summary


def test_header_linked_scripts_emitting_a_spec_tag_are_listed_on_every_item_platform():
    """SEM-01 일반화: 스펙 태그 T 를 내고 머리말 items 로 그 항목에 연결된 플랫폼 P 의 내장 관측 스크립트는 그 스펙 scripts 에 있어야 한다. 없으면
    그 스크립트의 미라우팅 이벤트는 항목에 닿지 않아 P 에서 T 는 영구히 미관측(부재 판정)이다. 검증기(scripts/validate_checklist.py)도 같은 규칙을
    경고로 내므로 병합 체크리스트는 경고 없이 통과해야 한다."""
    catalogue = vc.builtin_scripts()
    problems: list[str] = []
    for it, c in merged_specs("hook.observe"):
        p = c["params"]
        wanted = {t for key in vc.TAG_PARAMS for t in (p.get(key) or [])}
        for script, meta in sorted(catalogue.items()):
            if script in p["scripts"] or it["id"] not in (meta.items or []) or meta.mode != "observe":
                continue
            dead = sorted(wanted & vc.SCRIPT_TAGS[script])
            if dead and set(meta.platforms) & set(item_platforms(it)):
                problems.append(f"{it['id']}: {script} emits {dead} on {sorted(meta.platforms)} but is not in scripts {p['scripts']}")
    assert problems == []
    warnings: list[str] = []
    assert vc.validate(_merged_data(), part=False, warnings_out=warnings) == []
    assert warnings == []                                          # E1 iOS 행 포함 모든 스펙 스크립트가 머리말 items 로 항목 지목
    # 양 플랫폼이 같은 관측을 공유하는 로깅 스크립트 쌍은 같은 항목 집합에 연결되어 두 스펙에 함께 있다
    assert set(catalogue["logging_android"].items) == set(catalogue["logging_ios"].items) == {"STORAGE-07", "RESILIENCE-13"}
    for iid in ("STORAGE-07", "RESILIENCE-13"):
        assert {"logging_android", "logging_ios"} <= set(hook_params(iid)["scripts"]), iid


def test_validator_warns_when_a_header_linked_script_emitting_a_spec_tag_is_missing_from_scripts():
    """SEM-01 의 형태: 양 플랫폼 RESILIENCE-13 항목이 review_tags: [verbose] 를 두고 scripts 에 strictmode_android·logging_ios 만 지정하면 android 에서
    verbose 를 내는 logging_android 가 빠졌다는 경고가 나고, 더하면 사라진다. 플랫폼이 겹치지 않는 스크립트와 스펙 태그를 내지 않는 머리말 연결
    스크립트는 경고 대상이 아니다."""
    def r13(scripts, platform=("android", "ios"), fail_tags=("strictmode",)):
        spec = _hook(scripts=list(scripts), fail_tags=list(fail_tags) or None, review_tags=["verbose"],
                     summary_fail="StrictMode 호출 {k}건 → 디버그 아티팩트 잔존", summary_review="상세 로그 {k}건 → 운영 빌드 포함 여부 확인")
        return _item(id="RESILIENCE-13", group="RESILIENCE", masvs="MASVS-RESILIENCE-3", maswe=["MASWE-0061"], mastg=["MASTG-TEST-0264"],
                     mtop10=["M7"], platform=list(platform), checks=[_grep_check(), spec])

    def warnings_for(item: dict) -> list[str]:
        out: list[str] = []
        assert vc.validate({"items": [item]}, part=True, warnings_out=out) == []
        return out

    assert warnings_for(r13(["strictmode_android", "logging_ios"])) == [
        "RESILIENCE-13: hook.observe: 태그 verbose 를 내는 머리말 items 연결 스크립트 logging_android(android) 가 scripts 에 없음 "
        "→ android 에서 verbose 미관측, scripts 에 추가"]
    assert warnings_for(r13(["strictmode_android", "logging_android", "logging_ios"])) == []
    assert warnings_for(r13(["strictmode_android", "logging_android"], platform=("android",))) == []      # iOS 스크립트 부재는 android 전용 항목과 무관
    assert warnings_for(r13(["logging_android", "logging_ios"], fail_tags=())) == []                      # strictmode_android 는 verbose 를 내지 않음
    # 지정한 스크립트 어디에도 없는 태그는 종전 어휘 오류가 막고, 새 경고는 어느 머리말 연결 스크립트가 그 태그를 내는지 함께 알린다
    out: list[str] = []
    assert vc.validate({"items": [r13(["logging_android", "logging_ios"])]}, part=True, warnings_out=out) == [
        "RESILIENCE-13: hook.observe: fail_tags 의 태그 strictmode 는 스크립트(logging_android, logging_ios) 태그 어휘에 없음"]
    assert out == ["RESILIENCE-13: hook.observe: 태그 strictmode 를 내는 머리말 items 연결 스크립트 strictmode_android(android) 가 scripts 에 없음 "
                   "→ android 에서 strictmode 미관측, scripts 에 추가"]


# --- 스펙 args 와 hooks.params (CKD-04) --------------------------------------------------------------------------------------
# 병합 순서는 머리말 params < hooks.params < 스펙 args 이므로 머리말 기본값과 같은 args 는 운영자의 hooks.params 덮어쓰기만 무력화한다.

def documented_hook_params() -> set[tuple[str, str]]:
    """공개 문서의 YAML 예시가 hooks.params 로 덮어쓰는 (스크립트, 키)."""
    found: set[tuple[str, str]] = set()
    for rel in DOC_FILES:
        text = (ROOT / rel).read_text(encoding="utf-8")
        for block in re.findall(r"```ya?ml\n(.*?)```", text, re.S):
            data = yaml.safe_load(block)
            hooks = data.get("hooks") if isinstance(data, dict) else None
            if isinstance(hooks, dict) and isinstance(hooks.get("params"), dict):
                found |= {(script, key) for script, values in hooks["params"].items() for key in (values or {})}
    return found


def test_shipped_hook_spec_args_never_restate_header_defaults_or_shadow_documented_hooks_params():
    catalogue = vc.builtin_scripts()
    documented = documented_hook_params()
    assert ("text_fields_android", "sensitive_hints") in documented                  # 설정 파일 장의 예시
    for it, c in merged_specs("hook.observe"):
        params = c.get("params") or {}
        args = params.get("args") or {}
        for script in params.get("scripts") or []:
            defaults = dict(catalogue[script].params) if script in catalogue else {}
            assert not {k for k, v in args.items() if k in defaults and defaults[k] == v}, (it["id"], script, args)
            assert not {(script, k) for k in args} & documented, (it["id"], script, sorted(args))
    for script, key in documented:
        assert script in catalogue and key in catalogue[script].params, (script, key)  # 문서 예시 키는 실제 머리말 파라미터


# --- 문서 정합성: README·docs/guide·docs/SPEC.md·docs/HOOKS.md·docs/CHECKLIST.md (SEC-14, CKD-05, CKD-06, CKD-08, CKD-09) -----------------

GUIDE = tuple(p.relative_to(ROOT).as_posix() for p in sorted((ROOT / "docs" / "guide").glob("*/*.md")))
DOC_FILES = ("README.md", "README.en.md", *GUIDE, "docs/SPEC.md", "docs/HOOKS.md", "docs/CHECKLIST.md")


def doc_text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_spec_flow_plugin_table_lists_exactly_the_checklist_bindings():
    """CKD-06: SPEC 13.13절 flow.* 표의 항목 열 = 병합 체크리스트의 실제 바인딩."""
    def ids(cell: str) -> set[str]:
        out: set[str] = set()
        for m in re.finditer(r"\b([A-Z]+)-(\d{2})((?:/\d{2})*)", cell):
            out |= {f"{m.group(1)}-{m.group(2)}"} | {f"{m.group(1)}-{n}" for n in m.group(3).split("/") if n}
        return out

    rows = {m.group(1): ids(m.group(2)) for m in re.finditer(r"^\| `(flow\.[a-z]+)` \| ([^|]+) \|", doc_text("docs/SPEC.md"), re.M)}
    assert set(rows) == set(vc.FLOW_PLUGINS)
    assert rows == {name: {it["id"] for it, c in merged_specs(name) if c["name"] == name} for name in vc.FLOW_PLUGINS}


def test_docs_write_ranges_with_en_dash_not_tilde():
    """CKD-08: 물결표 범위 표기 금지 (코드 블록 안의 한국어 주석 포함). 경로의 ~ (~/.mitmproxy, /data/app/~~…) 는 허용."""
    tilde_range = re.compile(r"\d\s*~\s*\d|[가-힣]\s*~(?![~/])|(?<![~/])~\s*[가-힣]")
    hits = [f"{rel}:{n}: {line.strip()[:100]}" for rel in DOC_FILES for n, line in enumerate(doc_text(rel).splitlines(), 1)
            if tilde_range.search(line)]
    assert not hits, "\n".join(hits)


def _cli_tree():
    import argparse

    from xraygun.cli import build_parser

    def subparsers(parser) -> dict:
        for action in parser._actions:  # noqa: SLF001 - argparse 공개 API 에 하위 파서 목록 접근자가 없음
            if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
                return action.choices
        return {}

    def options(parser) -> set[str]:
        return {s for action in parser._actions for s in action.option_strings}  # noqa: SLF001

    return build_parser(), subparsers, options


def documented_commands() -> list[tuple[str, int, str]]:
    """문서의 `xraygun …` 인라인 코드와 코드 블록의 xraygun 명령 줄 (주석 제외)."""
    out: list[tuple[str, int, str]] = []
    for rel in DOC_FILES:
        text = doc_text(rel)
        out += [(rel, text.count("\n", 0, m.start()) + 1, m.group(1)) for m in re.finditer(r"`(xraygun [^`\n]+)`", text)]
        fenced = False
        for n, line in enumerate(text.split("\n"), 1):
            stripped = line.strip()
            if stripped.startswith("```"):
                fenced = not fenced
                continue
            command = re.sub(r"^\$\s+", "", stripped)
            if fenced and command.startswith("xraygun "):
                out.append((rel, n, command.split("  #")[0].split(" # ")[0]))
    return out


def unknown_cli_words(command: str, tree=None) -> list[str]:
    """명령의 하위 명령·옵션을 실제 argparse 트리로 확인한다 (a|b 대안은 첫 대안, 대괄호·괄호 기호와 셸 파이프 이후는 무시)."""
    root, subparsers, options = tree or _cli_tree()
    chain, bad = [root], []
    for raw in command.split()[1:]:
        if raw.startswith("#") or raw in ("→", "|", "||", "&&", ":", ">", "2>&1"):
            break
        token = raw.strip("()[],;")
        if not token:
            continue
        if token.startswith("-") and len(token) > 1 and not re.match(r"^-\d", token):
            for part in token.split("=", 1)[0].split("/"):
                part = part.strip("()[],;")
                if part.startswith("-") and not any(part in options(p) for p in chain):
                    bad.append(part)
            continue
        subs = subparsers(chain[-1])
        first = token.split("|")[0]
        if subs and first in subs:
            chain.append(subs[first])
        elif subs and re.fullmatch(r"[a-z][a-z0-9-]*", token):
            bad.append(token)
    return bad


def test_documented_xraygun_commands_use_existing_subcommands_and_options():
    """CKD-09: 문서가 인용한 명령의 하위 명령·옵션은 실제 CLI 에 존재한다 (예: --file 은 ca check|push|install 에만 있음)."""
    tree = _cli_tree()
    assert unknown_cli_words("xraygun ca --file", tree) == ["--file"]
    assert unknown_cli_words("xraygun ca check|push|install --file FILE", tree) == []
    assert unknown_cli_words("xraygun hooks lnt", tree) == ["lnt"]
    commands = documented_commands()
    assert len(commands) > 200
    bad = [f"{rel}:{n}: {cmd[:120]} → {words}" for rel, n, cmd in commands if (words := unknown_cli_words(cmd, tree))]
    assert not bad, "\n".join(bad)


def test_docs_never_reverse_forward_the_server_port_to_the_device():
    """SEC-14: 서버 포트를 기기로 adb reverse 하면 기기의 모든 앱이 루프백 피어로 인증 없는 제어 API 에 도달한다."""
    for rel in DOC_FILES:
        text = doc_text(rel)
        assert not re.search(r"adb reverse tcp:8765|reverse tcp:\{?port\}? tcp:8765", text), rel
    guide = doc_text("docs/guide/ko/security.md")
    assert "서버 포트(기본 8765)를 `adb reverse` 나 다른 터널로 점검 기기에 연결하지 않는다" in guide and "`adb reverse` 는 프록시 포트에만 쓴다" in guide
    assert "서버 포트를 점검 대상 기기로 `adb reverse` 하면" in doc_text("docs/SPEC.md")


def test_hooks_doc_autobind_example_matches_the_engine(tmp_path):
    """CKD-05: 기존 hook.observe 스펙이 있는 항목에는 스크립트가 추가되고 그 스펙의 규칙·주기가 유지된다 (HOOKS.md 작성 예제 1)."""
    from xraygun.engine import Engine

    svc = FakeHooksService(scripts=[make_script(name="prefs_sensitive_keys", origin="project", mode="custom", items=["STORAGE-01"],
                                                platforms=["android"])])
    engine = Engine(load_checklist(str(MERGED)), Target(platform="android", package="com.example.app", evidence_dir=str(tmp_path / "evidence")),
                    run_on_start=False, device_poll=0, watch_inputs=False, adb=object(), hooks=svc)
    engine._autobind_hooks()  # noqa: SLF001 - 엔진 시작 전 자동 연결 단계만 실행
    specs = [s for s in engine.items["STORAGE-01"].checks if s.name == "hook.observe"]
    assert len(specs) == 1 and specs[0].params["scripts"][-1] == "prefs_sensitive_keys"
    assert specs[0].params["absent_status"] == "pass" and specs[0].interval == 20
    line = "사용자 스크립트 자동 연결: prefs_sensitive_keys → STORAGE-01 (hook.observe, 기존 스펙에 추가)"
    assert any(entry["msg"] == line for entry in engine.logs)
    hooks_doc = doc_text("docs/HOOKS.md")
    example = hooks_doc[hooks_doc.index("## 12. 작성 예제 1"):hooks_doc.index("## 13. 작성 예제 2")]
    assert line in example and "주기 20초, `absent_status: pass`" in example
    assert "`scripts: [prefs_sensitive_keys]`, `absent_status: review`" not in example


# --- 라운드 2 (GAP R2-04 / R2-16 / R2-23): 부재 판정 문구, 내장 카탈로그 표, 자리표시자 {e} ------------------------------------------
# absent_status: pass 행은 세션 120초 뒤 관측이 없으면 양호가 되므로, 판단 절이 '이상 없음' 처럼 단정하면 점검자가 그 기능을 수행하지 않은
# 세션에서도 리포트가 '없음' 을 주장한다 (hunt-r2 R2-04). 문구는 '수행한 기능 범위' 한정과 재평가 지시로 쓰고 검증기가 단정 끝맺음을 거부한다.

CATEGORICAL_ABSENT_SUMMARIES = [                                                   # 이 라운드 전의 출시 문구 11건
    ("STORAGE-07", "로깅 API 호출 미관측(세션 {s}초) → 런타임 로그 출력 없음"),
    ("STORAGE-09", "백업 대상 디렉터리 기록 없음 또는 전부 제외 속성 설정 → 백업 포함 민감 파일 없음"),
    ("CRYPTO-02", "IV 반복·고정 미관측(세션 {s}초) → 이상 없음"),
    ("CRYPTO-03", "키 용도 혼용 미관측(세션 {s}초) → 이상 없음"),
    ("AUTH-04", "로컬 인증 호출(evaluatePolicy·BiometricPrompt) 미관측 또는 키 인증 조건·Keychain 접근 제어 결속만 관측(세션 {s}초) → 이벤트 기반 인증 미사용"),
    ("NETWORK-01", "평문 URL·비TLS 소켓 연결 미관측(세션 {s}초) → 이상 없음"),
    ("PLATFORM-03", "클립보드/pasteboard 기록 미관측(세션 {s}초) → 이상 없음"),
    ("PLATFORM-07", "암시적 Intent·mutable PendingIntent 미관측(세션 {s}초) → 가로채기 가능한 IPC 없음"),
    ("PLATFORM-12", "알림 게시 미관측(세션 {s}초) → 이상 없음"),
    ("RESILIENCE-13", "StrictMode API·상세 로그 미관측(세션 {s}초) → 이상 없음"),
    ("RESILIENCE-16", "WebView 디버깅 활성 호출 미관측(세션 {s}초) → 이상 없음"),
]
ABSENT_PASS_RULE = ("absent_status pass 의 absent_summary 판단 절이 단정 표현({word})으로 끝남 → 미관측은 기능 미수행 가능성 포함, "
                    "'수행한 기능 범위에서 … 미확인, … 수행 후 재평가' 형태로 작성")


@pytest.mark.parametrize("iid, summary", CATEGORICAL_ABSENT_SUMMARIES)
def test_validator_rejects_categorical_absent_pass_summaries(iid, summary):
    """단정 끝맺음(없음·미사용)은 absent_status: pass 에서만 오류다: 같은 문구라도 review 행은 양호 주장이 아니므로 허용."""
    word = summary.rsplit("→", 1)[1].split()[-1]
    assert word in vc.CATEGORICAL_ABSENT_ENDINGS, (iid, word)
    assert spec_errors(_hook(absent_summary=summary)) == ["STORAGE-01: hook.observe: " + ABSENT_PASS_RULE.format(word=word)]
    assert spec_errors(_hook(absent_summary=summary, absent_status="review")) == []
    assert spec_errors(_hook(absent_summary=summary, absent_status="fail")) == []


@pytest.mark.parametrize("summary", [
    "외부 저장소 API 호출 미관측(세션 {s}초) → 외부 저장소 미사용 추정",
    "세션 중 민감 패턴 저장 호출 미관측(세션 {s}초) → 평문 저장 흔적 없음, 수행한 기능 범위 확인",
    "딥링크 수신 미관측(세션 {s}초) → 매니페스트 선언과 대조",
    "SDK 식별·이벤트 API 호출 미관측(세션 {s}초) → SDK 미사용 또는 기능 미수행",
    "알림 게시 미관측(세션 {s}초) → 수행한 기능 범위에서 알림 노출 미확인, 알림 발생 기능 수행 후 재평가",
    "평문 URL·비TLS 소켓 연결 미관측(세션 {s}초) → 수행한 기능 범위에서 평문 연결 미확인, 네트워크 기능 수행 후 재평가 (프록시 실측은 flow.cleartext)",
])
def test_validator_accepts_hedged_or_instructive_absent_pass_summaries(summary):
    assert spec_errors(_hook(absent_summary=summary)) == []


def test_absent_pass_problem_reads_the_last_word_of_the_judgement_clause():
    assert vc.absent_pass_problem("저장 호출 관측 없음 → 기능 수행 후 재평가") is None            # 관찰 사실 절의 '없음' 은 무관
    assert vc.absent_pass_problem("미관측 → 기능 수행 후 재평가 (이상 없음)") == "없음"           # 괄호로 닫힌 단정도 판단 절
    assert vc.absent_pass_problem("미관측 → 이상 없음.") == "없음"
    for word in vc.CATEGORICAL_ABSENT_ENDINGS:
        assert vc.absent_pass_problem(f"미관측 → 상태 {word}") == word
    assert vc.absent_pass_problem("판단 절 없는 문구") is None and vc.absent_pass_problem(None) is None
    assert vc.CATEGORICAL_ABSENT_ENDINGS == ("없음", "미사용", "미적용", "정상", "안전", "양호")


def test_merged_absent_pass_summaries_are_provisional():
    """병합 체크리스트의 absent_status: pass 스펙은 모두 기능 범위 한정·재평가 지시 문구이고, 라운드 2 에서 고친 11건은 {s} 와 재평가 지시를 담는다.
    같은 문구가 플러그인을 거쳐 그대로 요약이 된다 (RESILIENCE-13: 민감 로그만 있는 세션 → 부재 pass, 단정 없음)."""
    reworded = {iid for iid, _ in CATEGORICAL_ABSENT_SUMMARIES}
    absent_pass = [(it["id"], c["params"]) for it, c in merged_specs("hook.observe") if (c.get("params") or {}).get("absent_status") == "pass"]
    assert len(absent_pass) == 19 and reworded <= {iid for iid, _ in absent_pass}          # 출시 체크리스트의 부재 pass 스펙 수 (FIX-hooks-r1 §4)
    for iid, params in absent_pass:
        assert vc.absent_pass_problem(params.get("absent_summary")) is None, (iid, params.get("absent_summary"))
        if iid in reworded:
            summary = params["absent_summary"]
            assert "{s}" in summary and "수행한 기능 범위" in summary and summary.rsplit("→", 1)[1].rstrip(")").rstrip().endswith(("재평가", "flow.cleartext", "adb.webview_debug")), (iid, summary)
    assert vc.validate(_merged_data(), part=False) == []
    quiet = [e for e in fixture_events("android", "logging_android") if "verbose" not in e.tags]
    r = observe_item("RESILIENCE-13", "android", *quiet)
    assert r.status == "pass" and r.summary.startswith("앱 코드의 StrictMode 호출·상세 로그 미관측(세션 ") and r.summary.endswith("주요 기능 수행 후 재평가"), r.summary
    assert vc.absent_pass_problem(r.summary) is None and "이상 없음" not in r.summary


def test_hooks_md_builtin_catalogue_table_matches_the_script_contract():
    """docs/HOOKS.md 17절 표 = validate_checklist.builtin_catalogue_rows() (머리말 platforms·mode·items + SCRIPT_TAGS, 즉 VOCAB 계약);
    `python scripts/validate_checklist.py --hooks-table` 이 같은 행을 출력한다 (R2-16: SEM-03/05/06/10/11/12 의 태그 변경이 표에 누락됐던 사례)."""
    lines = doc_text("docs/HOOKS.md").split("\n")
    start = lines.index("| 스크립트 | 플랫폼 | 모드 | 연결 항목 (머리말 items) | 송신 태그 |")
    rows: list[str] = []
    for line in lines[start + 2:]:
        if not line.startswith("|"):
            break
        rows.append(line)
    expected = vc.builtin_catalogue_rows()
    assert rows == expected and len(rows) == 59
    names = [row.split("`")[1] for row in rows]
    assert set(names) == hook_scripts.builtin_names() and names[:31] == sorted(n for n in names if n.endswith("_android"))
    catalogue = {m.name: m for m in hook_scripts.builtin_catalog()}
    for row in rows:
        cells = [c.strip() for c in row.strip("|").split("|")]
        name = cells[0].strip("`")
        tags = {t.strip("`") for t in cells[4].split(", ")} if cells[4] else set()
        assert cells[1] == catalogue[name].platforms[0] and cells[2] == catalogue[name].mode, row
        assert cells[3] == ", ".join(catalogue[name].items) and tags == set(vc.SCRIPT_TAGS[name]), row
    for stale in ("`emu-check-sensor`", "`version-read`"):                                       # 라운드 1 에서 사라진 태그
        assert stale not in "\n".join(rows)
    assert "--hooks-table" in "\n".join(lines[max(0, start - 12):start])
    proc = subprocess.run([sys.executable, str(VALIDATOR), "--hooks-table"], capture_output=True, text=True, cwd=str(ROOT), timeout=120)
    assert proc.returncode == 0 and proc.stdout.rstrip("\n").split("\n") == expected, proc.stderr


def test_validator_placeholders_match_the_plugin_template_values():
    """SUMMARY_PLACEHOLDERS = hook.observe 가 _render 에 넘기는 values 의 키 (R2-23: 플러그인이 받는 {e} 버퍼 밖 건수를 검증기가 거부했던 사례)."""
    block = re.search(r"values = \{(.*?)\}\n", HOOK_SOURCE, re.S)
    assert block is not None
    keys = set(re.findall(r'"([a-z]+)": ', block.group(1)))
    assert "e" in keys and vc.SUMMARY_PLACEHOLDERS == frozenset(keys)
    text = "이벤트 {n}건 중 {k}건({u}건 고유, 폐기 {d}건, 버퍼 밖 {e}건; 세션 {s}초; {tags}; {apis}; {scripts}) → 증적 수동 확인"
    assert spec_errors(_hook(summary_fail=text, summary_review=text, summary_pass=text, absent_summary=text)) == []
    errs = spec_errors(_hook(summary_fail="폐기 {dropped}건 → 확인"))
    assert errs == ["STORAGE-01: hook.observe: summary_fail 에 알 수 없는 자리표시자 {dropped} (허용: apis, d, e, k, n, s, scripts, tags, u)"]


def test_platform09_fail_summary_names_the_combination_rule_of_the_scripts():
    """SEM-13 나머지: webview_settings_android 는 setAllowFileAccess(true) 와 file:// 로드를 확인필요로만 내고, 조합(file-access-combo)은
    JavaScript 활성 + file 출처 격리 해제 플래그(AllowFileAccessFromFileURLs·AllowUniversalAccessFromFileURLs)에만 낸다. PLATFORM-09 취약 요약도
    이 규칙을 그대로 적는다 (종전: '파일/콘텐츠 접근 허용 조합' 단독을 취약처럼 표기, 앱에 든 도움말 페이지를 여는 것도 취약)."""
    item = next(it for it in merged_items() if it["id"] == "PLATFORM-09")
    spec = next(c for c in item["checks"] if c["name"] == "hook.observe")
    summary = spec["params"]["summary_fail"]
    assert "파일/콘텐츠 접근 허용 조합" not in summary
    assert "file 출처 격리 해제 설정(AllowFileAccessFromFileURLs·AllowUniversalAccessFromFileURLs)" in summary
    assert "로드" not in summary
    source = (ROOT / "xraygun" / "hooks" / "builtin" / "webview_settings_android.js").read_text(encoding="utf-8")
    assert 'if (st.js && (relaxedOrigin || (loadedFile && (effective(st, "fileUrl") || effective(st, "universal"))))) out.push("file-access-combo");' in source
    assert 'if (st.js && loadedContent && effective(st, "content") && effective(st, "universal")) out.push("content-access-combo");' in source


# --- P13 결정 E1 (AUTH-02·NETWORK-06·CRYPTO-03·CRYPTO-12) 과 E2 card-field 어휘 ----------------------------------------------------------
# E1: AUTH-02 에 증적 전용 hook.observe(network_apis_android, network_apis_ios; auth-header), NETWORK-06 증적 행에 trust_eval_android/ios 추가(판정은
# flow.pinning), CRYPTO-03 을 양 플랫폼으로 넓혀 crypto_params_ios 의 SecKey 용도 혼용 증적(key-multiuse)을 판정에 사용, CRYPTO-12 는 iOS 에서
# keychain_access_ios 만(biometric_ios 미중복, howto 에 사유). 병합 YAML 을 실제 hook.observe 플러그인과 FakeHooksService 로 평가한다.
# iOS 두 스크립트도 머리말 items·이벤트 힌트로 E1 행을 지목한다(리뷰 수정 F-2): network_apis_ios 는 Authorization 계열 헤더를 실은 요청(auth-header)을
# AUTH-02 에도, trust_eval_ios 는 앱 인증 챌린지 처리기·그 SecTrust 평가·앵커 지정(수동 피닝 후보)을 NETWORK-06 에도 보낸다(자격증명·처분·정책·예외·
# SecureTransport 옵션은 NETWORK-04 전용). 검증기 라우팅 경고는 0건이다.

E1_IOS_ROUTING = (("AUTH-02", "network_apis_ios"), ("NETWORK-06", "trust_eval_ios"))


def check_names(iid: str) -> list[str]:
    it = next(i for i in merged_items() if i["id"] == iid)
    return [str(c if isinstance(c, str) else c["name"]) for c in it.get("checks") or []]


def test_e1_auth02_evidence_only_row_collects_authorization_header_calls():
    """network_apis_android 의 auth-header 이벤트(items AUTH-02)는 E1 이전에는 어느 행에도 닿지 않았다(AUTH-02 는 flow.session 만, NETWORK-01/03 은
    힌트로 제외). 이제 AUTH-02 의 증적 전용 행이 review 로 집계하고, 같은 스크립트의 평문 URL·취약 TLS·비TLS 소켓(items 없음)은 other_status: ignore 로
    판정 문구에서 빠진다(판정은 NETWORK-01/03). 관측이 없어도 증적 전용이라 pass 가 아니라 review 이고 판정은 flow.session 이 맡는다."""
    params = hook_params("AUTH-02")
    assert params["scripts"] == ["network_apis_android", "network_apis_ios"] and params["review_tags"] == ["auth-header"]
    assert params["evidence_only"] is True and params["other_status"] == "ignore"
    assert not {"fail_tags", "pass_tags", "fail_tags_unless", "absent_status"} & set(params)
    assert check_names("AUTH-02") == ["source.grep", "ios.binary_strings", "flow.session", "hook.observe"]
    spec = next(c for it, c in merged_specs("hook.observe") if it["id"] == "AUTH-02")
    assert (spec["interval"], spec["timeout"]) == (30, 30)
    events = fixture_events("android", "network_apis_android")
    auth = [e for e in events if "auth-header" in e.tags]
    assert len(auth) == 1 and auth[0].items == ["AUTH-02"] and auth[0].args == ["Authorization", "Bearer dGVzdC1kZW1vLWJlYXJlci10b2tlbi0wMDAx"]
    r = observe_item("AUTH-02", "android", *events)
    assert r.status == "review", r.summary
    assert r.summary == ("Authorization 계열 요청 헤더 설정 1건 → 토큰 전달 경로 증적, 토큰 형식·수명·서버 측 인가는 "
                         "flow.session·프록시 점검으로 확정"), r.summary
    assert r.data["counts"] == {"fail": 0, "review": 1, "pass": 0, "other": 4} and r.data["events"] == 5
    assert r.data["scripts"] == ["network_apis_android"] and r.data["tags"]["auth-header"] == 1
    assert any("okhttp3.Request$Builder.header(Authorization, Bearer dGVzdC1kZW1vLWJlYXJlci10b2tlbi0wMDAx)" in line and line.endswith("[auth-header]")
               for line in r.evidence), r.evidence
    assert not any("api.demo.test:443" in line for line in r.evidence)              # NETWORK-03 전용 힌트 이벤트는 후보 아님
    quiet = observe_item("AUTH-02", "android", *[e for e in events if "auth-header" not in e.tags])
    assert quiet.status == "review" and quiet.data["counts"]["review"] == 0, quiet.summary
    assert quiet.summary == ("Authorization 계열 요청 헤더 설정 미관측(세션 300초) → 로그인 후 인증 API 호출 기능 수행 후 재평가 "
                             "(판정은 flow.session·프록시 점검)"), quiet.summary
    for iid in ("NETWORK-01", "NETWORK-03"):                                          # 판정 행은 auth-header 를 계속 보지 않는다
        assert observe_item(iid, "android", *auth).data["events"] == 0, iid
    howto = next(it for it in merged_items() if it["id"] == "AUTH-02")["howto"]
    assert "hook.observe(network_apis_android, network_apis_ios) 는 증적 전용(evidence_only)" in howto and "other_status: ignore" in howto


def test_e1_ios_scripts_route_auth_header_and_pinning_candidate_events_to_the_e1_rows():
    """F-2 회귀: 머리말 items·원문 힌트·데모 고정 파일이 함께 E1 항목을 지목하고, 고정 파일 재생만으로 iOS 의 AUTH-02·NETWORK-06 증적 행이 관측을 집계한다
    (종전: 힌트가 NETWORK-03/NETWORK-04 만 지목해 두 iOS 행은 미관측으로 남고 검증기 라우팅 경고 2건). 판정 행(NETWORK-03/04)의 집계는 그대로다."""
    catalogue = vc.builtin_scripts()
    for iid, script in E1_IOS_ROUTING:
        assert script in hook_params(iid)["scripts"] and catalogue[script].platforms == ["ios"], (iid, script)
        assert iid in (catalogue[script].items or []), (iid, script, catalogue[script].items)
        assert f'"{iid}"' in (BUILTIN_DIR / f"{script}.js").read_text(encoding="utf-8"), (iid, script)
    warnings: list[str] = []
    assert vc.validate(_merged_data(), part=False, warnings_out=warnings) == [] and warnings == []
    net = (BUILTIN_DIR / "network_apis_ios.js").read_text(encoding="utf-8")
    assert 'const AUTH_ITEMS = ["NETWORK-03", "AUTH-02"];' in net and net.count("AUTH_ITEMS") == 2     # 정의 1 + auth-header 요청 1
    assert 'emit(api, shown, tags, ctx, tags.indexOf("cleartext") >= 0 ? "MASTG-TEST-0321" : null, info.auth.length > 0 ? AUTH_ITEMS : TLS_ITEMS);' in net
    trust = (BUILTIN_DIR / "trust_eval_ios.js").read_text(encoding="utf-8")
    assert 'const PIN_ITEMS = ["NETWORK-04", "NETWORK-06"];' in trust
    pinned = [line.strip() for line in trust.splitlines() if "PIN_ITEMS);" in line]
    assert len(pinned) == 4 and all('["trust-eval"]' in line or '["custom-anchor"]' in line for line in pinned), pinned
    assert any("className + " in line for line in pinned) and any('"SecTrustSetAnchorCertificatesOnly"' in line for line in pinned)
    # 고정 파일 재생: AUTH-02 는 auth-header 요청 1건, NETWORK-06 은 앵커 지정 2건·처리기 문맥의 SecTrust 평가 1건 (수락·처분·SecureTransport 옵션 제외)
    net_events = fixture_events("ios", "network_apis_ios")
    auth = [e for e in net_events if "auth-header" in e.tags]
    assert len(auth) == 1 and auth[0].items == ["NETWORK-03", "AUTH-02"], [(e.api, e.items) for e in auth]
    assert all(e.items == ["NETWORK-03"] for e in net_events if "auth-header" not in e.tags)
    r = observe_item("AUTH-02", "ios", *net_events)
    assert r.status == "review" and r.data["counts"]["review"] == 1 and r.data["events"] == 1, r.summary
    assert r.data["scripts"] == ["network_apis_ios"] and r.data["tags"]["auth-header"] == 1, r.data
    assert r.summary == ("Authorization 계열 요청 헤더 설정 1건 → 토큰 전달 경로 증적, 토큰 형식·수명·서버 측 인가는 "
                         "flow.session·프록시 점검으로 확정"), r.summary
    assert any("-[NSURLSessionTask resume](GET, https://api.demo.test/v1/profile?fields=*, authHeaders=Authorization)" in line for line in r.evidence), r.evidence
    assert observe_item("NETWORK-03", "ios", *auth).data["events"] == 1          # 판정 행(NETWORK-03)도 같은 요청을 계속 본다
    trust_events = fixture_events("ios", "trust_eval_ios")
    routed = sorted(e.api for e in trust_events if "NETWORK-06" in e.items)
    assert routed == ["SecTrustEvaluateWithError", "SecTrustSetAnchorCertificates", "SecTrustSetAnchorCertificatesOnly"], routed
    assert all(e.items == ["NETWORK-04"] for e in trust_events if "accept-all" in e.tags or e.api == "SSLSetSessionOption")
    r = observe_item("NETWORK-06", "ios", *trust_events)
    assert r.status == "review" and r.data["events"] == 3 and r.data["counts"]["review"] == 3, r.summary
    assert r.data["tags"] == {"custom-anchor": 2, "trust-eval": 1} and r.data["scripts"] == ["pinning_observe_ios", "trust_eval_ios"], r.data
    assert not any(k in line for line in r.evidence for k in ("credentialForTrust", "completionHandler(", "SSLSetSessionOption")), r.evidence
    n04 = observe_item("NETWORK-04", "ios", *trust_events)
    assert n04.status == "review" and n04.data["events"] == len(trust_events) == 6, n04.summary     # NETWORK-04 은 모든 신뢰 평가 이벤트를 계속 본다
    # Android 짝도 머리말·힌트로 E1 행을 지목한다
    assert "AUTH-02" in catalogue["network_apis_android"].items and "NETWORK-06" in catalogue["trust_eval_android"].items


def test_e1_network06_collects_trust_manager_evidence_and_leaves_the_verdict_to_flow_pinning():
    """trust_eval_android 는 앱 정의 X509TrustManager.checkServerTrusted 이벤트만 NETWORK-06 에도 힌트로 보낸다(수동 핀 비교 후보). E1 이전에는
    NETWORK-06 스펙에 스크립트가 없어 버려졌고, 이제 증적 전용 행이 review 로 모은다. HostnameVerifier·SslErrorHandler 등 NETWORK-04 전용
    이벤트는 후보가 아니고, 같은 이벤트의 NETWORK-04 판정은 그대로다."""
    params = hook_params("NETWORK-06")
    assert params["scripts"] == ["pinning_observe_android", "pinning_observe_ios", "trust_eval_android", "trust_eval_ios"]
    assert params["evidence_only"] is True and {"trust-eval", "custom-tm", "custom-anchor"} <= set(params["review_tags"])
    assert not {"fail_tags", "pass_tags"} & set(params)
    assert check_names("NETWORK-06")[-2:] == ["flow.pinning", "hook.observe"]       # 판정 스펙(flow.pinning) 유지
    trust = fixture_events("android", "trust_eval_android")
    events = trust + fixture_events("android", "pinning_observe_android")
    routed = [e for e in events if not e.items or "NETWORK-06" in e.items]
    r = observe_item("NETWORK-06", "android", *events)
    assert r.status == "review", r.summary
    assert r.data["events"] == len(routed) == 5 and sum(1 for e in routed if e.script == "trust_eval_android") == 1
    assert r.data["scripts"] == ["pinning_observe_android", "trust_eval_android"] and r.data["counts"]["review"] == 5
    assert any("UnsafeTrustManager.checkServerTrusted(RSA, chain=2" in line for line in r.evidence), r.evidence
    assert not any(".verify(" in line or "onReceivedSslError" in line for line in r.evidence)
    assert r.summary == ("피닝 검증·신뢰 평가 관련 호출 5건(CertificatePinner.check, UnsafeTrustManager.checkServerTrusted, CertificatePinner$Builder.add; "
                         "pin-config, trust-eval, custom-tm) → 프록시 실증(flow.pinning)으로 실효성 확정"), r.summary
    only_trust = observe_item("NETWORK-06", "android", *trust)
    assert only_trust.status == "review" and only_trust.data["events"] == 1, only_trust.summary
    n04 = observe_item("NETWORK-04", "android", *trust)
    assert n04.status == "review" and n04.data["events"] == 6, n04.summary
    howto = next(it for it in merged_items() if it["id"] == "NETWORK-06")["howto"]
    assert "hook.observe(trust_eval_android)" in howto and "hook.observe(trust_eval_ios)" in howto


def test_e1_crypto03_covers_ios_seckey_multi_use_with_the_android_rules(tmp_path):
    """crypto_params_ios 는 같은 SecKey 의 암복호화·서명 사용을 Security.SecKey.multiuse(key-multiuse, items CRYPTO-03)로 상관하지만 E1 이전 CRYPTO-03 은
    Android 전용이라 iOS 대상에서 쓰이지 않았다. 이제 iOS 도 같은 규칙: 용도 혼용 → fail, 단일 용도 SecKey 연산·키 생성 → review, CommonCrypto 이벤트
    (CRYPTO-01/02/04 힌트)만 있는 세션은 한정 문구의 부재 pass."""
    item = next(it for it in merged_items() if it["id"] == "CRYPTO-03")
    assert item_platforms(item) == ["android", "ios"] and "ios-keychain" in item["tags"]
    assert "[iOS] MASTG v2 의 iOS 키 용도 테스트 미정의 → MASWE-0007 설명과 Android MASTG-TEST-0307/0308 절차의 iOS 대응" in item["howto"]
    assert "hook.observe(crypto_params_ios)" in item["howto"] and "SecKeyCreateSignature" in item["description"]
    params = hook_params("CRYPTO-03")
    assert params["scripts"] == ["crypto_params_android", "crypto_params_ios"]
    assert params["fail_tags"] == ["key-multiuse"] and params["review_tags"] == ["provider-explicit"] and params["absent_status"] == "pass"
    assert "CRYPTO-03" in vc.builtin_scripts()["crypto_params_ios"].items and "key-multiuse" in vc.SCRIPT_TAGS["crypto_params_ios"]
    source = (BUILTIN_DIR / "crypto_params_ios.js").read_text(encoding="utf-8")
    assert 'xr.evidence("Security.SecKey.multiuse", ["key=" + kid, "purposes=encrypt+sign"], { tags: tags, items: ["CRYPTO-03"]' in source
    s, key = "crypto_params_ios", "key=label:1a2b3c4d5e6f"
    sign = hev(s, "Security.SecKeyCreateSignature", [], items=["CRYPTO-03"], args=["ecdsaSignatureMessageX962SHA256", key])
    enc = hev(s, "Security.SecKeyCreateEncryptedData", [], items=["CRYPTO-03"], args=["eciesEncryptionCofactorX963SHA256AESGCM", key])
    multi = hev(s, "Security.SecKey.multiuse", ["key-multiuse"], items=["CRYPTO-03"], args=[key, "purposes=encrypt+sign"])
    r = observe_item("CRYPTO-03", "ios", sign, enc, multi)
    assert r.status == "fail" and r.data["scripts"] == ["crypto_params_ios"], r.summary
    assert r.summary == ("동일 키(Keystore alias·SecKey 식별자)가 암복호화와 서명/검증(또는 키 래핑)에 함께 사용 1건 → 한 용도의 오라클로 다른 용도 약화"), r.summary
    single = observe_item("CRYPTO-03", "ios", sign)
    assert single.status == "review", single.summary
    assert single.summary == "키 생성·단일 용도 사용 또는 Provider 명시 지정 1건 → 키 용도 분리 설계 확인, 명시 Provider 는 정적 결과와 대조", single.summary
    quiet = observe_item("CRYPTO-03", "ios", *fixture_events("ios", "crypto_params_ios"))
    assert quiet.status == "pass" and quiet.data["events"] == 0, quiet.summary
    assert quiet.summary == ("키 용도 혼용·Provider 명시 지정 미관측(세션 300초) → 수행한 기능 범위에서 키 혼용 미확인, 암호 키 사용 기능 수행 후 재평가")
    android_only = observe_item("CRYPTO-03", "ios", multi, params={**params, "scripts": ["crypto_params_android"]})   # E1 이전 스펙 모양
    assert android_only.status == "skip" and "iOS 대상 스크립트 없음" in android_only.summary, android_only.summary
    android = observe_item("CRYPTO-03", "android", *fixture_events("android", "crypto_params_android"))           # Android 판정 회귀 없음
    assert android.data["scripts"] == ["crypto_params_android"]
    # F-1: source.grep 은 iOS SecKey 연산도 확인필요로 표시한다 (종전: Android 전용 패턴이라 같은 Swift 소스가 양호로 집계)
    swift = grep(tmp_path, "02_crypto.yaml", "CRYPTO-03", {"KeyStore.swift": "let sig = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, data, &e)\n"
                                                                "let enc = SecKeyCreateEncryptedData(key, .eciesEncryptionCofactorX963SHA256AESGCM, data, &e)\n"})
    assert swift.status == "review" and total_hits(swift) == 2, swift.summary
    assert swift.data["counts"] == {"SecKey 서명·검증 연산 (iOS)": 1, "SecKey 암복호화 연산 (iOS)": 1}, swift.data["counts"]


# F-1: CRYPTO-03 은 E1 로 iOS 에도 적용되므로 정적 점검도 iOS 를 본다. source.grep 은 SecKey 암복호화·서명·키 합의 연산과 용도 속성(kSecAttrCan*)을,
# ios.binary_strings 는 주 실행파일의 같은 연산 심볼을 확인필요로 표시하고, 미발견만 양호(정적 범위 한정 문구)다. 프레임워크(인증·분석 SDK)의 자체 SecKey
# 연산은 앱 키 관리로 세지 않는다(scope main).
CRYPTO03_IOS_HITS = {
    "Keys.swift": ("kSecAttrCanEncrypt as String: true, kSecAttrCanDecrypt as String: true,\n", "SecKey 용도 속성 지정 (kSecAttrCan*, iOS)"),
    "Sign.swift": ("let sig = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA256, data as CFData, &err)\n", "SecKey 서명·검증 연산 (iOS)"),
    "Verify.m": ("BOOL ok = SecKeyVerifySignature(pub, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, data, sig, &err);\n", "SecKey 서명·검증 연산 (iOS)"),
    "Legacy.m": ("OSStatus st = SecKeyRawSign(priv, kSecPaddingPKCS1, digest, len, sig, &sigLen);\n", "SecKey 서명·검증 연산 (iOS)"),
    "Enc.swift": ("let ct = SecKeyCreateEncryptedData(pub, .rsaEncryptionOAEPSHA256, data as CFData, &err)\n", "SecKey 암복호화 연산 (iOS)"),
    "Dec.m": ("CFDataRef pt = SecKeyCreateDecryptedData(priv, kSecKeyAlgorithmRSAEncryptionOAEPSHA256, ct, &err);\n", "SecKey 암복호화 연산 (iOS)"),
    "Legacy2.m": ("st = SecKeyEncrypt(pub, kSecPaddingOAEP, plain, plainLen, cipher, &cipherLen);\n", "SecKey 암복호화 연산 (iOS)"),
    "Ecdh.swift": ("let shared = SecKeyCopyKeyExchangeResult(priv, .ecdhKeyExchangeStandard, peer, params as CFDictionary, &err)\n", "SecKey 키 합의 연산 (iOS)"),
}
CRYPTO03_IOS_MISSES = {
    "Hash.swift": "let digest = SHA256.hash(data: data)\n",
    "CryptoKit.swift": "let sig = try P256.Signing.PrivateKey().signature(for: data)\n",          # CryptoKit 키는 용도별 타입 (후킹·소스 확인)
    "Keychain.swift": "SecItemAdd(query as CFDictionary, nil)\n",
    "Alg.swift": "let alg: SecKeyAlgorithm = .ecdsaSignatureMessageX962SHA256\n",                  # 알고리즘 상수만, 연산 호출 아님
    "Helper.swift": "final class SecKeyEncryptionHelper {}\n",                                     # 비슷한 식별자 (호출 아님)
    "Pub.m": "SecKeyRef pub = SecKeyCopyPublicKey(priv);\n",
}


def test_crypto03_ios_static_checks_flag_seckey_operations_and_pass_only_without_them(tmp_path):
    """F-1 회귀: iOS SecKey 연산·용도 속성은 줄마다 한 번 확인필요로 집계되고(설명별 건수), 비슷한 식별자·CryptoKit·알고리즘 상수만 있는 소스는 범위를
    밝힌 양호 문구로 끝난다. 바이너리는 주 실행파일 심볼만 세고 프레임워크 심볼만 있으면 양호, Android 패턴 판정은 그대로다."""
    params = check_params(item("02_crypto.yaml", "CRYPTO-03"), "source.grep")
    assert params["mode"] == "match_is_review" and "absent_status" not in params
    for filename, (content, desc) in CRYPTO03_IOS_HITS.items():
        r = grep(tmp_path, "02_crypto.yaml", "CRYPTO-03", {filename: content})
        assert r.status == "review" and r.data["counts"] == {desc: 1}, (filename, r.data["counts"], r.summary)
        assert r.summary.startswith(params["fail_summary"]) and r.summary.count("→") == 1, r.summary
    together = grep(tmp_path, "02_crypto.yaml", "CRYPTO-03", {f: c for f, (c, _d) in CRYPTO03_IOS_HITS.items()})
    assert total_hits(together) == len(CRYPTO03_IOS_HITS) == 8, together.data["counts"]
    miss = grep(tmp_path, "02_crypto.yaml", "CRYPTO-03", CRYPTO03_IOS_MISSES)
    assert miss.status == "pass" and total_hits(miss) == 0 and miss.summary == params["pass_summary"], (miss.summary, miss.evidence)
    assert miss.summary == ("Android 키 용도 혼용·Provider 명시 패턴과 iOS SecKey 연산·용도 속성 사용 없음 → 정적 분석 범위에서 키 용도 혼용 미확인, "
                            "런타임 키 사용은 Frida 후킹(crypto_params_android, crypto_params_ios)으로 확인")
    android = grep(tmp_path, "02_crypto.yaml", "CRYPTO-03", {"Keys.kt": "KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_SIGN)\n"})
    assert android.status == "review" and android.data["counts"] == {"암호화·서명 용도 동시 지정 (KeyGenParameterSpec)": 1}, android.data
    binp = check_params(item("02_crypto.yaml", "CRYPTO-03"), "ios.binary_strings")
    assert binp["mode"] == "match_is_review" and binp["scope"] == "main" and "absent_status" not in binp
    hit = binstr(tmp_path, "02_crypto.yaml", "CRYPTO-03", ["_SecKeyCreateSignature", "_SecKeyCreateEncryptedData"])
    assert hit.status == "review" and total_hits(hit) == 2 and hit.summary.startswith(binp["fail_summary"]), (hit.summary, hit.evidence)
    assert hit.data["counts"] == {"SecKey 서명·검증 연산 심볼": 1, "SecKey 암복호화 연산 심볼": 1}, hit.data["counts"]
    legacy = binstr(tmp_path, "02_crypto.yaml", "CRYPTO-03", ["_SecKeyRawVerify", "_SecKeyCopyKeyExchangeResult"])
    assert legacy.status == "review" and legacy.data["counts"] == {"SecKey 서명·검증 연산 심볼": 1, "SecKey 키 합의 연산 심볼": 1}, legacy.data
    fw_only = binstr(tmp_path, "02_crypto.yaml", "CRYPTO-03", ["NSURLSession"], frameworks={"AuthSDK": ["_SecKeyCreateSignature", "_SecKeyCreateDecryptedData"]})
    assert fw_only.status == "pass" and total_hits(fw_only) == 0 and fw_only.summary == binp["pass_summary"], (fw_only.summary, fw_only.evidence)
    assert fw_only.evidence == ["범위: 메인 실행 파일 (Acme; Frameworks 바이너리 1개 제외)"]
    other = binstr(tmp_path, "02_crypto.yaml", "CRYPTO-03", ["_SecKeyCopyPublicKey", "_SecItemAdd", "_SecKeyCreateRandomKey"])
    assert other.status == "pass" and total_hits(other) == 0, other.evidence


CRYPTO03_REVIEW_SWIFT = """import Security
final class KeyStore {
    func makeKey() throws -> SecKey {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
            kSecAttrCanEncrypt as String: true, kSecAttrCanDecrypt as String: true,
            kSecAttrCanSign as String: true, kSecAttrCanVerify as String: true,
            kSecAttrApplicationTag as String: "com.example.shared".data(using: .utf8)!]
        var err: Unmanaged<CFError>?
        return SecKeyCreateRandomKey(attrs as CFDictionary, &err)!
    }
    func use(_ key: SecKey, _ data: Data) {
        let pub = SecKeyCopyPublicKey(key)!
        _ = SecKeyCreateEncryptedData(pub, .rsaEncryptionOAEPSHA256, data as CFData, nil)
        _ = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA256, data as CFData, nil)
    }
}
"""


def test_crypto03_ios_target_with_seckey_multi_use_source_is_not_pass(tmp_path):
    """F-1 회귀 (리뷰 재현 그대로): 실제 Engine·배포 체크리스트(후킹 비활성)·iOS 대상 source_dir 에 같은 RSA SecKey 로 암호화와 서명을 하는 Swift 소스가
    있으면 CRYPTO-03 은 양호가 아니라 확인필요이고, source.grep 이 SecKey 용도 속성·연산 일치를 근거로 남긴다 (종전: Android 전용 grep 미일치 → pass)."""
    import asyncio

    from xraygun.engine import Engine

    src = tmp_path / "src" / "App"
    src.mkdir(parents=True)
    (src / "KeyStore.swift").write_text(CRYPTO03_REVIEW_SWIFT, encoding="utf-8")
    clear_file_cache()

    async def run():
        target = Target(platform="ios", package="com.example.app", source_dir=str(tmp_path / "src"), device="demo", evidence_dir=str(tmp_path / "ev"))
        engine = Engine(load_checklist("mobile_masvs_ko"), target, run_on_start=False, watch_inputs=False, device_poll=0)
        await engine.start()
        try:
            return await engine.run_item("CRYPTO-03", by="request")
        finally:
            await engine.stop()

    state = asyncio.run(run())
    assert state.status.value == "review", (state.status, state.results)
    grep_result = state.results["source.grep"]
    assert grep_result["status"] == "review", grep_result
    assert "(4건: SecKey 용도 속성 지정 (kSecAttrCan*, iOS): 2, SecKey 암복호화 연산 (iOS): 1, SecKey 서명·검증 연산 (iOS): 1)" in grep_result["summary"]
    assert state.results["ios.binary_strings"]["status"] == "skip" and state.results["hook.observe"]["status"] == "skip"


def test_e1_crypto12_keeps_keychain_access_ios_and_routes_only_key_usage_conditions_there():
    """CRYPTO-12 의 iOS 증적은 keychain_access_ios 하나(biometric_ios 미중복). F-3 회귀: keychain_access_ios 가 접근 제어 생성(keychain-bound, 사용자 존재
    계열 플래그면 user-presence)·접근 제어 기록(keychain-bound)·Secure Enclave 토큰 기록(secure-enclave)·인증 컨텍스트를 붙인 조회·기록(user-presence,
    인자 authContext=)을 기록하고 그런 이벤트만 CRYPTO-12 로 보내므로, biometric_ios 가 keychain-bound 로 보는 같은 호출의 사용자 인증 결속이 이 행에
    보이고 일반 조회·삭제·기록은 '키 사용 조건' 건수에 섞이지 않는다 (종전: 사유 문장이 접근 제어 호출을 secure-enclave 로 기록한다고 적었으나 실제로는
    keychain-bound 였고, 인증 컨텍스트 조회는 keychain 태그만이라 결속이 보이지 않았으며, 일반 조회도 키 사용 조건 1건으로 집계)."""
    params = hook_params("CRYPTO-12")
    assert params["scripts"] == ["crypto_params_android", "biometric_android", "keychain_access_ios"] and params["evidence_only"] is True
    howto = next(it for it in merged_items() if it["id"] == "CRYPTO-12")["howto"]
    assert "keychain_access_ios 가 같은 호출을 secure-enclave·user-presence 로 이미 기록" not in howto               # 사실과 달랐던 종전 사유
    for fragment in ("SecAccessControlCreateWithFlags 접근 제어 생성(keychain-bound, 사용자 존재 계열 플래그면 user-presence)",
                     "Secure Enclave 토큰 항목(secure-enclave)",
                     "인증 컨텍스트(kSecUseAuthenticationContext·kSecUseOperationPrompt·kSecUseAuthenticationUI)를 붙인 Keychain 조회·기록(user-presence, 인자 authContext=)",
                     "keychain_access_ios 는 사용 조건 태그가 있는 이벤트만 CRYPTO-12 로 보내고",
                     "keychain_access_ios 가 같은 호출을 위 태그로 이미 기록하므로 중복 관측을 피하려 scripts 에서 제외"):
        assert fragment in howto, fragment
    assert "CRYPTO-12" in vc.builtin_scripts()["biometric_ios"].items
    assert not set(params["review_tags"]) & vc.SCRIPT_TAGS["biometric_ios"]
    assert {"secure-enclave", "user-presence"} <= vc.SCRIPT_TAGS["keychain_access_ios"] & set(params["review_tags"])
    source = (BUILTIN_DIR / "keychain_access_ios.js").read_text(encoding="utf-8")
    assert ('const AUTH_CONTEXT_KEYS = [["u_AuthCtx", "kSecUseAuthenticationContext"], ["u_OpPrompt", "kSecUseOperationPrompt"], '
            '["u_AuthUI", "kSecUseAuthenticationUI"]];') in source
    assert 'const CONDITION_ITEMS = ["STORAGE-05", "STORAGE-01", "CRYPTO-12"];' in source and 'const STORAGE_ITEMS = ["STORAGE-05", "STORAGE-01"];' in source
    for name in ("keychain_access_ios", "biometric_ios"):
        assert "SecAccessControlCreateWithFlags" in (BUILTIN_DIR / f"{name}.js").read_text(encoding="utf-8"), name
    # 데모 고정 파일 재생: 사용 조건 이벤트 3건(접근 제어 생성, Secure Enclave 기록, 인증 컨텍스트 조회)만 집계, 일반 기록·조회·삭제는 STORAGE 증적
    events = fixture_events("ios", "keychain_access_ios")
    conditions = {"keychain-bound", "user-presence", "secure-enclave"}
    assert all(("CRYPTO-12" in e.items) == bool(conditions & set(e.tags)) for e in events), [(e.api, e.tags, e.items) for e in events]
    r = observe_item("CRYPTO-12", "ios", *events)
    assert r.status == "review" and r.data["events"] == 3 and r.data["counts"]["review"] == 3, r.summary
    assert r.summary == ("Keystore/Keychain 키 생성·사용 조건 호출 3건(SecAccessControlCreateWithFlags, SecItemAdd, SecItemCopyMatching; user-presence, "
                         "keychain-bound, keychain) → 인증 요구·StrongBox·Secure Enclave 의 민감 키 전체 적용 여부 수동 확인"), r.summary
    assert any("authContext=kSecUseOperationPrompt" in line and "user-presence" in line for line in r.evidence), r.evidence
    assert not any("SecItemDelete" in line or "accessible=Always" in line for line in r.evidence), r.evidence
    # 같은 인증 컨텍스트 조회를 biometric_ios 가 keychain-bound 로 내도 이 행은 keychain_access_ios 의 user-presence 증적 하나만 집계 (중복 관측 없음)
    read = next(e for e in events if e.api == "SecItemCopyMatching" and "user-presence" in e.tags)
    bio = hev("biometric_ios", "SecItemCopyMatching", ["keychain-bound"], items=["CRYPTO-12"], args=["service=auth", "kSecUseOperationPrompt"])
    both = observe_item("CRYPTO-12", "ios", read, bio)
    assert both.data["events"] == 1 and both.data["scripts"] == ["keychain_access_ios"], both.data


def test_e2_card_field_is_in_both_text_field_vocabularies_and_platform11_reviews_it():
    """카드 번호 필드는 표시가 관례라 민감 필드와 분리한 card-field 로 낸다(Android 기존, iOS 는 E2 로 명시 태그). 검증기 어휘가 양 플랫폼에 있어야
    PLATFORM-11 review_tags 에 둘 수 있고, card-field 이벤트는 review 로 집계된다 (fail 태그와 함께 오면 fail 이 우선)."""
    assert "card-field" in vc.SCRIPT_TAGS["text_fields_android"] and "card-field" in vc.SCRIPT_TAGS["text_fields_ios"]
    params = hook_params("PLATFORM-11")
    assert params["review_tags"][-1] == "card-field" and "card-field" not in params["fail_tags"]
    howto = next(it for it in merged_items() if it["id"] == "PLATFORM-11")["howto"]
    assert "card-field 로 확인필요" in howto and "카드 번호 필드(기본 sensitive_hints 의 card/cvv/cvc/카드 힌트·creditCard 콘텐츠 타입)" in howto
    for name in ("text_fields_ios", "text_fields_android"):                     # F-4: howto 가 말하는 카드 단어는 전부 기본 힌트 (카드 번호 → card-field)
        source = (BUILTIN_DIR / f"{name}.js").read_text(encoding="utf-8")
        defaults = json.loads(re.search(r"^// @xraygun params: (.*)$", source, re.M).group(1))["sensitive_hints"]
        words = re.findall(r'(?:"([^"]+)"|([a-z]+)): 1', re.search(r"const CARD_WORDS = \{([^}]*)\};", source).group(1))
        assert {a or b for a, b in words} == {"card", "cvv", "cvc", "카드"} and {"card", "cvv", "cvc", "카드"} <= set(defaults), (name, defaults)
    only_ios = _hook(scripts=["text_fields_ios"], fail_tags=None, review_tags=["card-field"], absent_status=None, summary_fail=None)
    assert spec_errors(only_ios, id="PLATFORM-11", group="PLATFORM", masvs="MASVS-PLATFORM-3", maswe=["MASWE-0036"],
                       mastg=["MASTG-TEST-0314"], mtop10=["M8"], platform=["ios"]) == []
    card = hev("text_fields_ios", "-[UITextField resignFirstResponder]", ["text-field", "cache-eligible", "card-field"], items=["PLATFORM-11"],
               args=["class=UITextField", "id=card_number", "placeholder=카드 번호", "secure=false", "hint=card"])
    r = observe_item("PLATFORM-11", "ios", card)
    assert r.status == "review" and r.data["tags"]["card-field"] == 1, r.summary
    leaked = hev("text_fields_ios", "-[UITextField resignFirstResponder]", ["text-field", "cache-eligible", "card-field", "sensitive-field",
                                                                            "sensitive-field-cache-eligible"], items=["PLATFORM-11"])
    assert observe_item("PLATFORM-11", "ios", leaked).status == "fail"


def test_documented_item_counts_follow_the_merged_checklist():
    """README 와 `점검 항목과 표준` 장의 항목 수, 분류별 자동·수동 수, 표준 수는 병합 체크리스트에서 센 값과 같다."""
    items = merged_items()
    manual = [it for it in items if it.get("manual_list")]
    groups = Counter(it["id"].rsplit("-", 1)[0] for it in items)
    listed = Counter(it["id"].rsplit("-", 1)[0] for it in manual)
    for rel, total, left in (("README.md", rf"점검 항목은 {len(items)}개", rf"이 가운데 {len(manual)}개는"),
                             ("README.en.md", rf"Of the {len(items)} check items", rf"{len(manual)} depend on")):
        text = re.sub(r"\s+", " ", doc_text(rel))
        assert re.search(total, text) and re.search(left, text), rel
    for rel, total in (("docs/guide/ko/checks.md", f"점검 항목은 {len(items)}개이다"), ("docs/guide/en/checks.md", f"There are {len(items)} check items.")):
        text = doc_text(rel)
        assert total in text
        rows = {m[1]: (int(m[2]), int(m[3]), int(m[4])) for m in re.finditer(r"^\| ([A-Z]+)[^|]*\| (\d+) \| (\d+) \| (\d+) \|", text, re.M)}
        assert rows == {g: (n, n - listed[g], listed[g]) for g, n in groups.items()}, rel
        assert str(len({w for it in items for w in it.get("maswe") or []})) in text and str(len({w for it in items for w in it.get("mastg") or []})) in text


def test_spec_labels_every_attribution_device_fact_as_unverified():
    """A14 회귀: 트래픽 귀속의 기기 의존 사실 가운데 실기기로 확인하지 못한 것을 SPEC 13.12 에 적는다. 문서의 수치는 코드 상수와 같다."""
    from xraygun.flows import attribution as fattr, service as fsvc
    from xraygun.hooks import protocol as hproto, service as hsvc

    assert (fsvc.UID_LOOKUP_INTERVAL_S, fsvc.UID_PACKAGES_MAX_AGE_S, fsvc.HOOK_POLL_S, fattr.HOOK_JOIN_WINDOW_S) == (1.0, 300.0, 0.5, 2.0)
    assert (hproto.COUNT_LINE_EVERY, hsvc.STATUS_PUBLISH_SECONDS) == (100, 10)
    spec = re.sub(r"\s+", " ", doc_text("docs/SPEC.md"))
    section = spec[spec.index("### 13.12"):spec.index("### 13.13")]
    assert "실기기 미검증 (설계·데모·가짜 adb 로만 확인" in section
    for needle in ("`/proc/net/tcp`·`tcp6`·`/proc/sys/kernel/random/boot_id`", "Magisk 승인 대화상자 지연", "다중 사용자·업무 프로필",
                   "에뮬레이터(10.0.2.2)·테더링", "iOS WireGuard 앱의 앱별 터널 미지원", "플로우 시작 시각 차이(±2초 창)", "`skew_ms` 정확도", "`dumpsys activity` 형식"):
        assert needle in section, needle
    warnings: list[str] = []
    assert vc.validate(_merged_data(), part=False, warnings_out=warnings) == [] and warnings == []


# --- 부재 판정의 근거 (보조 근거 표시, 인자 출처가 드러나지 않는 호출, 네이티브 코드) -------------------------------

PRESENCE_PLUGINS = ("source.grep", "ios.binary_strings")
KEYSTORE_GCM_JAVA = '''
  SecretKey key() {
    KeyGenerator g = KeyGenerator.getInstance("AES", "AndroidKeyStore");
    g.init(new KeyGenParameterSpec.Builder("app_key", 3).setBlockModes("GCM").setEncryptionPaddings("NoPadding").setKeySize(256).build());
    return g.generateKey();
  }
  byte[] seal(byte[] b) { Cipher c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(1, key()); this.iv = c.getIV(); return c.doFinal(b); }
  byte[] open(byte[] b, byte[] iv) {
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(2, key(), new GCMParameterSpec(128, iv)); return c.doFinal(b);
  }'''
KEYSTORE_GCM_KOTLIN = '''
  private fun key(): SecretKey {
    val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    g.init(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setKeySize(256).build())
    return g.generateKey()
  }
  fun open(b: ByteArray): ByteArray {
    val iv = b.copyOfRange(0, 12)
    val c = Cipher.getInstance("AES/GCM/NoPadding")
    c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, iv))
    return c.doFinal(b, 12, b.size - 12)
  }'''


def part_of(iid: str) -> str:
    return next(n for n in ALL_PARTS if any(i["id"] == iid for i in part(n)["items"]))


def java(body: str) -> dict[str, str]:
    return {"com/acme/app/Vault.java": f"package com.acme.app;\npublic class Vault {{\n{body}\n}}\n"}


def kotlin(body: str) -> dict[str, str]:
    return {"com/acme/app/Vault.kt": f"package com.acme.app\nclass Vault {{\n{body}\n}}\n"}


def swift(body: str) -> dict[str, str]:
    return {"Vault.swift": body + "\n"}


def verdict(result, params: dict) -> str:
    """행 결과. 항목을 단독으로 양호로 만들지 못하는 pass 는 support."""
    return "support" if result.status == "pass" and (params.get("support_only") or (result.data or {}).get("support_only")) else result.status


def grep_verdict(tmp_path: Path, iid: str, files: dict[str, str]):
    """앱 클래스 여러 개가 있는 트리에 코드를 더해 항목의 source.grep 행을 판정한다."""
    clean = {} if all(rel.endswith(IOS_FILES) for rel in files) else {
        f"com/acme/app/Feature{i}.java": CLEAN_CLASS.replace("Main", f"Feature{i}") for i in range(3)}
    r = grep(tmp_path, part_of(iid), iid, {**clean, **files})
    return verdict(r, check_params(item(part_of(iid), iid), "source.grep")), r


def test_presence_rows_of_static_patterns_are_supporting_evidence_only():
    """코드에 이름이 있다는 사실은 보호가 동작한다는 근거가 아니다: 흔적을 양호로 읽는 정적 행은 모두 보조 근거로만 센다."""
    rows = [(it["id"], c["name"], c["params"]) for name in ALL_PARTS for it in part(name)["items"] for c in it.get("checks") or []
            if isinstance(c, dict) and c["name"] in PRESENCE_PLUGINS and (c.get("params") or {}).get("mode") == "match_is_pass"]
    assert len(rows) > 40
    assert [(i, n) for i, n, params in rows if params.get("support_only") is not True] == []


# 결정적인 인자가 리터럴이 아니어서 취약 여부가 코드에 드러나지 않는 호출. jadx 출력처럼 상수 이름·생성 이름이 남는 표기를 포함한다
UNSEEN_ARGUMENTS = [
    ("CRYPTO-01", java("  void e() { Cipher c = Cipher.getInstance(Names.ALG); }")),
    ("CRYPTO-01", java('  void e() { Cipher c = Cipher.getInstance("AES/" + mode + "/PKCS5Padding"); }')),
    ("CRYPTO-01", java("  void e() { Cipher c = Cipher.getInstance(C0123a.m45a(new byte[]{12, 33, 7}, 91)); }")),
    ("CRYPTO-01", java('  void e() { Cipher c = Cipher.getInstance("SEED/CBC/PKCS5Padding"); }')),
    ("CRYPTO-01", kotlin('  fun e(m: String) = Cipher.getInstance("AES/$m/NoPadding")')),
    ("CRYPTO-01", swift("let s = CCCrypt(op, alg, opt, k, 16, iv, d, n, o, m, &c)")),
    ("CRYPTO-02", java('  private static final String K = "mySecretKey12345";\n  void e() { s = new SecretKeySpec(K.getBytes(), "AES"); }')),
    ("CRYPTO-02", java("  byte[] iv = new byte[16];\n  void e() { s = new IvParameterSpec(iv); }")),
    ("CRYPTO-02", java("  void e(byte[] bArr) { s = new GCMParameterSpec(128, bArr); }")),
    ("CRYPTO-02", java('  void e() { s = new SecretKeySpec(\n      keyBytes, "AES"); }')),
    ("CRYPTO-02", kotlin('  private val KEY = "mySecretKey12345"\n  fun s() = SecretKeySpec(KEY.toByteArray(), "AES")')),
    ("CRYPTO-02", swift("let k = SymmetricKey(data: bytes)")),
    ("CRYPTO-03", java('  void e() { b = new KeyGenParameterSpec.Builder("a", purposes); }')),
    ("CRYPTO-03", java('  void e() { k = KeyPairGenerator.getInstance("RSA"); k.initialize(2048); }')),
    ("CRYPTO-04", java("  void e() { d = MessageDigest.getInstance(H); }")),
    ("CRYPTO-04", kotlin('  fun e(n: Int) = MessageDigest.getInstance("MD" + n)')),
    ("CRYPTO-06", java("  void e() { s = Signature.getInstance(alg); }")),
    ("CRYPTO-06", swift("let s = SecKeyCreateSignature(key, algorithm, d, &e)")),
    ("CRYPTO-09", java('  static final int BITS = 1024;\n  void e() { KeyPairGenerator k = KeyPairGenerator.getInstance("RSA");\n    k.initialize(BITS); }')),
    ("CRYPTO-09", java('  void e(String password) { s = new SecretKeySpec(password.getBytes(), "AES"); }')),
    ("CRYPTO-09", swift("let a = [kSecAttrKeySizeInBits as String: bits]")),
    ("NETWORK-01", java('  String u = scheme + "://" + host;')),
    ("NETWORK-01", kotlin('  fun u(s: String, h: String) = "$s://$h/v1"')),
    ("STORAGE-07", java('  void a(Response r) { Log.d("HTTP", r.body().string()); }')),
    ("STORAGE-07", java("  void a() { i.setLevel(HttpLoggingInterceptor.Level.BODY); }")),
    ("STORAGE-07", kotlin('  fun a(u: User) { Log.d("USER", "u=$u") }')),
    ("STORAGE-07", swift('print("user \\(user)")')),
]


@pytest.mark.parametrize("iid, files", UNSEEN_ARGUMENTS, ids=lambda v: v if isinstance(v, str) else next(iter(v)).rsplit(".")[-1])
def test_calls_with_an_argument_the_code_does_not_show_need_review(tmp_path, iid, files):
    """취약한 값이 보이지 않아도 호출의 결정적인 인자가 변수·상수이면 부재가 증명되지 않는다: 위치를 증적으로 남기고 확인필요."""
    status, r = grep_verdict(tmp_path, iid, files)
    assert status == "review", (iid, status, r.summary)
    assert r.data["usage_hits"] and total_hits(r) == 0, (iid, r.data)
    assert any("Vault" in line for line in r.evidence), r.evidence


@pytest.mark.parametrize("iid", ["CRYPTO-01", "CRYPTO-02", "CRYPTO-03", "CRYPTO-04", "CRYPTO-06", "CRYPTO-08", "CRYPTO-09"])
@pytest.mark.parametrize("files", [java(KEYSTORE_GCM_JAVA), kotlin(KEYSTORE_GCM_KOTLIN)], ids=["java", "kotlin"])
def test_keystore_backed_gcm_app_leaves_nothing_to_review(tmp_path, iid, files):
    """대조 시험: 권장 구성(AndroidKeyStore 키, AES/GCM/NoPadding, 라이브러리가 만든 IV)에서는 확인할 위치가 나오지 않는다. 미발견은 보조 근거이다."""
    status, r = grep_verdict(tmp_path, iid, files)
    assert status == "support", (iid, r.summary, r.evidence)


# 정상 코드에서 흔한 호출: 인자가 리터럴이거나 출처가 같은 줄에 드러난다
ORDINARY_CALLS = [
    ("CRYPTO-01", java('  void e() { Cipher c = Cipher.getInstance(\n    "AES/GCM/NoPadding"); Cipher d = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); }')),
    ("CRYPTO-02", java('  void e() { s = new SecretKeySpec(factory.generateSecret(spec).getEncoded(), "AES"); g = new GCMParameterSpec(128, cipher.getIV()); }')),
    ("CRYPTO-02", java('  static final String KEY_USER = "user"; static final int[] KEY_CODES = {19, 20};')),
    ("CRYPTO-03", java('  void e() { k = KeyGenerator.getInstance("AES", ANDROID_KEYSTORE); d = MessageDigest.getInstance("SHA-256"); }')),
    ("CRYPTO-04", java('  void e() { d = MessageDigest.getInstance("SHA-256"); s = DigestUtils.sha256Hex(x); }')),
    ("CRYPTO-06", java('  void e() { s = Signature.getInstance("SHA256withECDSA"); t = Signature.getInstance("SHA256withRSA/PSS"); }')),
    ("CRYPTO-08", java("  void e() { new SecureRandom().nextBytes(b); Collections.shuffle(list, new SecureRandom()); }")),
    ("CRYPTO-09", java('  void e() { KeyPairGenerator k = KeyPairGenerator.getInstance("RSA");\n    k.initialize(3072); p = new ECGenParameterSpec("secp256r1"); }')),
    ("STORAGE-07", java('  void a() { Log.d("BOOT", "앱 시작"); System.out.println("ready"); Timber.d("ok"); double b = Math.log(x); }')),
    ("STORAGE-07", kotlin('  fun a() { println("start"); Log.d("USER", "opened") }')),
]


@pytest.mark.parametrize("iid, files", ORDINARY_CALLS, ids=lambda v: v if isinstance(v, str) else next(iter(v)).rsplit(".")[-1])
def test_ordinary_calls_with_literal_arguments_leave_nothing_to_review(tmp_path, iid, files):
    status, r = grep_verdict(tmp_path, iid, files)
    assert status == "support", (iid, r.summary, r.evidence)


# 표기만 다른 같은 약점 (대소문자, 다른 생성 API, 다른 언어 표기)
VARIANT_SPELLINGS = [
    ("CRYPTO-01", "fail", java('  void e() { Cipher c = Cipher.getInstance("aes/ecb/pkcs5padding"); }')),
    ("CRYPTO-01", "fail", java('  void e() { Cipher c = Cipher.getInstance("AES", "BC"); }')),
    ("CRYPTO-01", "fail", java('  void e() { Cipher c = Cipher.getInstance("PBEWithMD5AndDES"); }')),
    ("CRYPTO-02", "fail", java('  void e() { k = new PBEKeySpec("passw0rd".toCharArray(), salt, 10000, 256); }')),
    ("CRYPTO-03", "review", java('  void e() { b = new KeyGenParameterSpec.Builder("a", 15); }')),
    ("CRYPTO-04", "review", java('  void e() { d = MessageDigest.getInstance("md5"); }')),
    ("CRYPTO-04", "review", java("  void e() { s = DigestUtils.getMd5Digest(); }")),
    ("CRYPTO-06", "review", java('  void e() { s = Signature.getInstance("SHA1WithRSA"); }')),
    ("CRYPTO-08", "review", kotlin('  fun otp() = (1..6).map { (0..9).random() }.joinToString("")')),
    ("CRYPTO-08", "review", java("  void e() { s = RandomStringUtils.randomAlphanumeric(16); }")),
    ("CRYPTO-09", "fail", java('  void e() { KeyGenerator kg = KeyGenerator.getInstance("DES"); }')),
    ("CRYPTO-09", "fail", swift("let k = SymmetricKey(size: SymmetricKeySize(bitCount: 64))")),
    ("NETWORK-01", "review", java('  void a() { new URL("http", host, 80, "/"); }')),
    ("NETWORK-01", "review", java('  String w = "ws://chat.acme.com/x";')),
]


@pytest.mark.parametrize("iid, want, files", VARIANT_SPELLINGS,
                         ids=[f"{i}-{n}" for n, (i, _, _) in enumerate(VARIANT_SPELLINGS)])
def test_variant_spellings_of_the_same_weakness_are_found(tmp_path, iid, want, files):
    status, r = grep_verdict(tmp_path, iid, files)
    assert status == want and total_hits(r) >= 1, (iid, status, r.summary)


def native_app(strings: bytes) -> tuple[dict[str, str], bytes]:
    return java('  static { System.loadLibrary("vault"); }\n  public native byte[] seal(byte[] bArr);'), b"\x7fELF" + b"\0" * 60 + strings


NATIVE_NAMES = [("CRYPTO-01", b"EVP_des_ecb"), ("CRYPTO-01", b"AES_ECB_encrypt"), ("CRYPTO-02", b"AES_set_encrypt_key"), ("CRYPTO-04", b"MD5_Init"),
                ("CRYPTO-06", b"RSA_sign"), ("CRYPTO-08", b"srand\0rand"), ("CRYPTO-09", b"RSA_generate_key_ex"), ("CODE-10", b"dlopen"),
                ("RESILIENCE-13", b".debug_info")]


def grep_native(tmp_path: Path, iid: str, strings: bytes) -> str:
    files, library = native_app(strings)
    root = tmp_path / f"native_{iid}_{next(_SEQ)}"
    for rel, content in {**files, **{f"com/acme/app/Feature{i}.java": CLEAN_CLASS.replace("Main", f"Feature{i}") for i in range(3)}}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(content, encoding="utf-8")
    (root / "lib" / "arm64-v8a").mkdir(parents=True)
    (root / "lib" / "arm64-v8a" / "libvault.so").write_bytes(library)
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text('<manifest package="com.acme.app"><application/></manifest>', encoding="utf-8")
    clear_file_cache()
    it = item(part_of(iid), iid)
    params = check_params(it, "source.grep")
    target = Target(platform="android", package="com.acme.app", source_dir=str(root), manifest=str(manifest))
    return verdict(REGISTRY["source.grep"].fn(_ctx(target, it), params), params)


@pytest.mark.parametrize("iid, name", NATIVE_NAMES, ids=[f"{i}-{n.decode().split(chr(0))[0]}" for i, n in NATIVE_NAMES])
def test_native_library_of_the_app_is_part_of_the_absence_claim(tmp_path, iid, name):
    """앱이 네이티브 메서드로 암호·로딩을 처리하면 자바 코드의 부재만으로 양호가 되지 않는다. 관련 이름이 없는 라이브러리도 암호 항목에는
    근거가 아니다(정적 링크된 구현은 이름을 남기지 않음). 대조: 시스템 함수 이름이 반드시 남는 항목은 영향 없음.
    RESILIENCE-13 행의 미발견은 심볼·런타임 로그를 증명하지 않고, CODE-10 은 사람이 확정하는 항목이므로 보조 근거이다."""
    assert grep_native(tmp_path, iid, name + b"\0") == "review"
    without = grep_native(tmp_path, iid, b"Java_com_acme_app_Vault_seal\0memcpy\0SHA256_Init\0branding\0.shstrtab\0")
    assert without == ("review" if iid.startswith("CRYPTO") else "support" if iid in ("RESILIENCE-13", "CODE-10") else "pass")


CRYPTO_ABSENCE = ["CRYPTO-01", "CRYPTO-02", "CRYPTO-03", "CRYPTO-04", "CRYPTO-06", "CRYPTO-08", "CRYPTO-09"]


def test_every_deciding_crypto_source_row_treats_native_code_as_opaque():
    """단독으로 양호를 만들 수 있는 source.grep 암호 행은 모두 native_opaque 를 켠다."""
    deciding = [it["id"] for it in part(part_of("CRYPTO-01"))["items"] for c in it["checks"]
                if c["name"] == "source.grep" and (p := c["params"]).get("mode") != "match_is_pass"
                and not p.get("support_only") and p.get("absent_status", "pass") == "pass" and p.get("native_opaque") is not True]
    assert deciding == []
    assert all(check_params(item(part_of(i), i), "source.grep").get("native_opaque") is True for i in CRYPTO_ABSENCE)


def test_stripped_native_crypto_keeps_the_key_usage_item_open(tmp_path):
    assert grep_native(tmp_path, "CRYPTO-03", b"Java_com_acme_app_Vault_seal\0memcpy\0") == "review"


BINARY_REVIEW = [
    ("CRYPTO-01", ["_$s11CryptoSwift3AESC"]), ("CRYPTO-04", ["_$s11CryptoSwift3MD5C"]), ("CRYPTO-04", ["_$s9CryptoKit8InsecureO3MD5V"]),
    ("CRYPTO-01", ["OpenSSL 1.1.1w  11 Sep 2023"]), ("AUTH-05", ["_SecAccessControlCreateWithFlags"]),
]


@pytest.mark.parametrize("iid, strings", BINARY_REVIEW, ids=[f"{i}-{s[0][:24]}" for i, s in BINARY_REVIEW])
def test_ios_embedded_crypto_and_access_control_symbols_need_review(tmp_path, iid, strings):
    """앱에 정적 링크된 암호 라이브러리와 Keychain 접근 제어는 시스템 함수 이름 없이도 남는다. 대조: 관련 심볼이 없는 실행파일은 확인필요가
    아니다. 정적 링크한 암호 코드의 이름은 지워질 수 있고 인증 항목은 사람이 확정하므로 모두 보조 근거이다."""
    params = check_params(item(part_of(iid), iid), "ios.binary_strings")
    assert verdict(binstr(tmp_path, part_of(iid), iid, strings, symbols=("_main", "_objc_msgSend", *strings)), params) == "review"
    clean = binstr(tmp_path, part_of(iid), iid, ["CryptoSettings", "AccessControlView"], dylibs=mk.DEFAULT_DYLIBS[:6])
    assert verdict(clean, params) == "support"


def test_scope_flags_are_set_only_on_rows_that_were_proven():
    """smali_patterns 는 smali 표기를 실제로 찾는 행(PLATFORM-08, RESILIENCE-16)에만, framework_neutral 은 매니페스트가 단독으로 확정하는 항목에만 쓴다."""
    def rows(key: str) -> set[str]:
        return {it["id"] for it in merged_items() for c in it.get("checks") or [] if isinstance(c, dict) and c["name"] == "source.grep"
                and (c.get("params") or {}).get(key) is True}
    assert rows("smali_patterns") == {"PLATFORM-08", "RESILIENCE-16"}
    assert rows("script_patterns") == set()
    assert rows("framework_neutral") == {"STORAGE-08", "PLATFORM-01", "PRIVACY-01"}


@pytest.mark.parametrize("params, fragment", [
    ({"patterns": [{"regex": "abc", "desc": "이름", "다음 단어": None}]}, "다음 단어"),
    ({"patterns": [{"regex": "abc", "desc": "이름", "flags": "x"}]}, "flags"),
    ({"patterns": [{"regex": "abc", "desc": "이름", "확인 필요": None}]}, "알 수 없는 키 '확인 필요'"),
    ({"usage_patterns": [{"regex": "("}]}, "usage_patterns 의 regex 정규식 오류"),
    ({"native_patterns": [{"regex": "("}]}, "native_patterns 의 regex 정규식 오류"),
    ({"usage_patterns": [{"regex": "a", "safe": ["b", "("]}]}, "usage_patterns 의 safe 정규식 오류"),
    ({"usage_patterns": [{"regex": "a", "safe": []}]}, "safe"),
    ({"usage_patterns": [{"regex": "a", "requires": ["b"]}]}, "requires"),
    ({"usage_patterns": [{"regex": "a", "target_sdk_max": "29"}]}, "target_sdk_max"),
    ({"patterns": [{"regex": "a", "desc": "이름", "safe": "b"}]}, "알 수 없는 키 'safe'"),
    ({"native_patterns": [{"desc": "이름"}]}, "native_patterns"),
    ({"usage_patterns": "abc"}, "usage_patterns"),
    ({"smali_patterns": "yes"}, "smali_patterns"), ({"script_patterns": 1}, "script_patterns"),
])
def test_validator_checks_every_pattern_entry(params, fragment):
    """따옴표 없는 desc 의 쉼표 뒷부분은 별도 키가 되어 설명이 잘린다: 패턴 매핑의 알 수 없는 키를 오류로 본다."""
    errs = errors_for(checks=[_grep_check(**params)])
    assert errs and any(fragment in e for e in errs), errs


def test_validator_accepts_the_usage_and_native_pattern_lists():
    entry = [{"regex": "getInstance", "desc": "호출", "flags": "i"}]
    assert errors_for(checks=[_grep_check(usage_patterns=entry, native_patterns=entry, native_opaque=True, smali_patterns=True,
                                          script_patterns=True)]) == []
    usage = [{**entry[0], "safe": "a", "requires": "b", "target_sdk_max": 29}, {**entry[0], "safe": ["a", "b"]}]
    assert errors_for(checks=[_grep_check(usage_patterns=usage)]) == []


@pytest.mark.parametrize("value, ok", [(30, True), (0, False), ("many", False), (True, False)])
def test_validator_min_sample_of_the_obfuscation_check(value, ok):
    errors: list[str] = []
    vc.check_typed_params("X-01: ", "source.obfuscation", {"min_sample": value}, errors)
    assert (errors == []) is ok, errors


def test_summaries_of_supporting_hook_rows_name_the_remaining_step():
    """안전한 호출만 관측된 행은 관측 범위의 사실만 말한다: 판단 절에 남은 확인 절차를 함께 적는다."""
    texts = [(it["id"], c["params"]["summary_pass"]) for it, c in merged_specs("hook.observe")
             if c["params"].get("pass_tags") and c["params"].get("other_status") != "pass" and c["params"].get("summary_pass")]
    assert len(texts) >= 8
    assert [i for i, text in texts if "," not in text.split("→")[-1]] == []


def test_auth03_one_time_code_and_apple_sign_in_are_not_password_autofill(tmp_path):
    """OTP 자동 채움과 Apple 로그인은 비밀번호 관리자 지원의 흔적이 아니다. 대조: 비밀번호 컨텐츠 타입은 흔적으로 센다."""
    other = binstr(tmp_path, "03_auth.yaml", "AUTH-03", ["textContentType", "_UITextContentTypeOneTimeCode", "ASAuthorizationController"])
    assert other.status == "review" and total_hits(other) == 0, other.evidence
    assert binstr(tmp_path, "03_auth.yaml", "AUTH-03", ["_UITextContentTypePassword"]).status == "pass"


@pytest.mark.parametrize("iid, plugin", [("NETWORK-02", "source.grep"), ("CRYPTO-03", "ios.binary_strings")])
def test_absence_of_a_known_api_list_is_supporting_evidence(iid, plugin):
    """NETWORK-02 는 매니페스트·네트워크 보안 설정이, CRYPTO-03 은 프레임워크를 포함한 실제 키 사용이 결론을 정한다."""
    assert check_params(item(part_of(iid), iid), plugin)["support_only"] is True
