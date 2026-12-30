"""저장소 행과 시크릿 점검의 세 번째 재검토 회귀.

이름만 보고 취약으로 보고하던 코드(색·상단 고정 설정, Bundle 전달, 암호화한 값, 키 별칭, 빈 키 저장소, 알고리즘 이름)와
그 옆의 실제 노출을 짝으로 시험한다. 근거 있는 미발견으로 끝나던 로그 래퍼·분석 SDK 호출은 확인필요인지, 고정 문구만 남기는 호출은
그대로 미발견인지 본다. 코드·키·토큰·계정 값은 모두 지어낸 값이다.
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
from tests.test_gap_round2_storage import cases, check, harmless, shown
from tests.test_unproven_static import APP, PKG, android, run, write_tree
from xraygun.checks import secrets
from xraygun.checks import source_grep as sg
from xraygun.models import Status

STORED = "[민감 이름 키의 설정 저장 (값·저장 위치 확인)]"
COMPARED = "[비밀번호 비교에 쓰인 문자열 상수]"
KEY_FROM_CONST = "[소스 상수를 키 바이트로 쓰는 코드]"
AWS = "AKIA" + "Q3EXMNGO4F7K2WZB"
GOOGLE = "AIza" + "SyD3mango00fake11Kx92LmPqRsTuVwXyZa"
PEM = "-----BEGIN RSA PRIVATE KEY-----\n" + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7mango00fake11\n" * 2 + "-----END RSA PRIVATE KEY-----"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


# --- STORAGE-01: 이름만으로 값을 알 수 없는 저장 -------------------------------------------------------------------

NAME_ONLY_STORE = r'''
java prefs.edit().putInt("pin_color", 3).apply();
java prefs.edit().putBoolean("pin_to_top", z).apply();
java prefs.edit().putBoolean("push_token_registered", z).apply();
java prefs.edit().putString("season_pass", "gold").apply();
java prefs.edit().putString("next_page_token", str).apply();
java prefs.edit().putInt("map_pin", 3).apply();
java bundle.putString("token", str);
java fragment.getArguments().putString("token", str);
java outState.putString("password", str);
java new Data.Builder().putString("token", str).build();
java prefs.edit().putString("password", Base64.encodeToString(cipher.doFinal(b), 2)).apply();
java prefs.edit().putString("password", sha256(str)).apply();
java prefs.edit().putString("encrypted_password", str).apply();
java EncryptedSharedPreferences.create(a, b, c).edit().putString("access_token", str).apply();
java this.securePrefs.edit().putString("password", str).apply();
cls void a(String t) { this.p.edit().putString("access_token", t).apply(); } static SharedPreferences b(Context c) { return EncryptedSharedPreferences.create(c); }
kt val b = Bundle().apply {⏎        putString("token", t)⏎    }
kt val PIN = intPreferencesKey("pin_color")
swift UserDefaults.standard.set(3, forKey: "pin_color")
swift UserDefaults.standard.set(crypto.encrypt(pw), forKey: "password")
'''


@pytest.mark.parametrize("kind, code", cases(NAME_ONLY_STORE))
def test_a_sensitive_looking_key_name_alone_is_not_a_plain_store(tmp_path, kind, code):
    """설정값·화면 전달·암호화한 값·암호화 저장소는 평문 저장의 증명이 아니다. 조용히 사라지지 않고 확인 대상으로 남는다."""
    result = check(tmp_path, "STORAGE-01", kind, code)
    assert result.status == Status.REVIEW, (result.summary, result.evidence)


NAME_ONLY_FILE_OR_TABLE = r'''
java d.execSQL("CREATE TABLE map (id INTEGER PRIMARY KEY, pin_x REAL, pin_y REAL)");
java d.execSQL("CREATE TABLE search_index (token TEXT, doc INTEGER)");
java d.execSQL("CREATE TABLE users (id INTEGER, encrypted_password TEXT)");
java contentValues.put("password", encrypt(str));
java FileOutputStream f = new FileOutputStream(new File(d, "password_help.pdf"));
java FileOutputStream f = new FileOutputStream(new File(d, "token.png"));
swift try data.write(to: dir.appendingPathComponent("password_help.pdf"))
'''


@pytest.mark.parametrize("kind, code", cases(NAME_ONLY_FILE_OR_TABLE))
def test_coordinates_index_tokens_and_help_files_are_not_a_plain_store(tmp_path, kind, code):
    """좌표·검색 색인의 컬럼, 암호화한 컬럼, 도움말·그림 파일의 이름은 비밀번호 저장이 아니다."""
    result = check(tmp_path, "STORAGE-01", kind, code)
    assert result.status == Status.REVIEW, (result.summary, result.evidence)


PLAIN_STORE = r'''
java prefs.edit().putString("password", pw).apply();
java SharedPreferences.Editor e = p.edit(); e.putString("user_password", s); e.commit();
java this.f$prefs.edit().putInt("a", 1).putString("password", str).apply();
java PreferenceManager.getDefaultSharedPreferences(this).edit().putString("refresh_token", r.body().getToken()).apply();
java prefs.edit().putInt("pin_code", i).apply();
java prefs.edit().putInt("user_pin", i).apply();
java prefs.edit().putLong("card_number", n).apply();
java prefs.edit().putString("password_" + str2, str).apply();
java prefs.edit().putString("password", decrypt(str)).apply();
java prefs.edit().putInt("pin_color", 3).putString("password", str).apply();
java db.execSQL("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, token TEXT)");
java db.execSQL("create table cards(card_number text, cvv text)");
java contentValues.put("password", str);
java FileOutputStream fos = openFileOutput("password.txt", 0);
java FileOutputStream f = new FileOutputStream(new File(dir, "user_credentials.json"));
kt prefs.edit {⏎        putInt("n", 1)⏎        putString("password", pw)⏎    }
kt with(prefs.edit()) {⏎        putString("password", pw)⏎        apply()⏎    }
kt val PIN = stringPreferencesKey("pin_code")
kt file.writeText("password=$password")
swift UserDefaults.standard.set(token, forKey: "access_token")
swift try data.write(to: dir.appendingPathComponent("session_token.dat"))
objc [[NSUserDefaults standardUserDefaults] setObject:pw forKey:@"password"];
'''


@pytest.mark.parametrize("kind, code", cases(PLAIN_STORE))
def test_a_password_or_token_value_in_a_plain_store_stays_a_weakness(tmp_path, kind, code):
    """비밀번호·토큰 값을 평문 설정·DB·파일에 쓰는 코드는 이름 규칙을 좁힌 뒤에도 취약이다."""
    result = check(tmp_path, "STORAGE-01", kind, code)
    assert result.status == Status.FAIL, (result.summary, result.evidence)


def test_harmless_settings_do_not_become_candidates(tmp_path):
    """힌트·종류·사용 여부처럼 값이 아닌 것이 분명한 이름은 확인 대상에도 오르지 않는다."""
    code = ('prefs.edit().putString("password_hint", str).putString("token_type", str).putBoolean("pin_enabled", true)'
            '.putInt("passwordLength", i).putString("theme", str).apply();')
    result = check(tmp_path, "STORAGE-01", "java", code)
    assert harmless(result, "STORAGE-01") and not shown(result, STORED), (result.summary, result.evidence)


STORE_IN_OTHER_FORMS = r'''
java SharedPreferences.Editor putString = this.a.edit().putString("password", str);
java getSharedPreferences("secure_prefs", 0).edit().putString("password", str).apply();
java this.prefs.edit().putString("password", str).putString("password_hash", str2).apply();
java String s = bundle.getString("id"); this.prefs.edit().putString("password", str).apply();
java this.prefs.edit().putString("transaction_pin", str).apply();
java this.prefs.edit().putString("mPin", str).apply();
java // TODO EncryptedSharedPreferences⏎        this.prefs.edit().putString("password", str).apply();
java d.execSQL("CREATE TABLE members (id INTEGER, pw TEXT)");
java d.execSQL("CREATE TABLE wallet (id INTEGER, user_pin TEXT)");
java d.execSQL("CREATE TABLE info (id INTEGER, \"password\" TEXT)");
java FileOutputStream f = new FileOutputStream(new File(dir, "login_password_backup.txt"));
kt with (sharedPref.edit()) {⏎        putString("password", pw)⏎        apply()⏎    }
kt prefs.edit {⏎        if (keep) {⏎            putString("password", pw)⏎        }⏎    }
kt prefs.edit().let { it.putString("password", pw).apply() }
kt File(filesDir, "a.txt").writeText("$id:$password")
kt File(filesDir, "a.txt").writeText(id + ":" + password)
kt prefs.edit().putString("password", pw).apply()⏎    val r = Request.Builder().url(u).build()
swift NSKeyedArchiver.archiveRootObject(password, toFile: path)
swift FileManager.default.createFile(atPath: path, contents: password.data(using: .utf8))
'''


@pytest.mark.parametrize("kind, code", cases(STORE_IN_OTHER_FORMS))
def test_the_name_filters_do_not_hide_a_plain_store(tmp_path, kind, code):
    """변수 이름(putString), 설정 파일 이름(secure_prefs), 같은 줄의 Bundle, 이어지는 해시 저장, 주석의 언급은 평문 저장을 가리지 않는다."""
    result = check(tmp_path, "STORAGE-01", kind, code)
    assert result.status == Status.FAIL, (result.summary, result.evidence)


OTHER_STORE_FORMS_TO_REVIEW = r'''
kt securePrefs.edit { putString("password", pw) }
kt with(encryptedPrefs.edit()) {⏎        putString("password", pw)⏎        apply()⏎    }
kt prefs.edit { putString("name", n) }⏎    val b = Bundle().apply {⏎        putString("password", pw)⏎    }
java bundle.putString("password", str); this.prefs.edit().putString("name", n).apply();
java this.prefs.edit().putString("name", n).putString("password", sha256(str)).apply();
'''


@pytest.mark.parametrize("kind, code", cases(OTHER_STORE_FORMS_TO_REVIEW))
def test_an_encrypted_or_other_receiver_in_the_same_forms_is_reviewed(tmp_path, kind, code):
    """같은 모양이라도 암호화 저장소, 설정 저장 뒤의 Bundle, 해시한 값은 취약으로 단정하지 않는다."""
    result = check(tmp_path, "STORAGE-01", kind, code)
    assert result.status == Status.REVIEW, (result.summary, result.evidence)


# --- STORAGE-04: 키가 아닌 상수와 키로 쓰는 상수 ---------------------------------------------------------------------

NOT_A_KEY = r'''
java KeyStore ks = KeyStore.getInstance("PKCS12");⏎        ks.load(null, null);
java KeyStore ks = KeyStore.getInstance("PKCS12");⏎        ks.load(in, cArr);
java KeyStore trustStore = KeyStore.getInstance("BKS");⏎        trustStore.load(in, "changeit".toCharArray());
cls static final String ENCRYPTION_KEY = "encryption_key_alias";
cls static final String MASTER_KEY = "_androidx_security_master_key_";
cls static final String ENCRYPTION_KEY = "minipay_storage_alias";
cls static final String MASTER_KEY = "payment-entry";
java byte[] b = Base64.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ", 0);
java byte[] b = "ContentDispositionFormData".getBytes();
java bundle.putString("private_key", str);
cls static final String AES_KEY = "0123456789abcdef";
cls static final String SECRET_KEY = "MySecretKeyAlias";
cls static final String ENCRYPTION_KEY = "encryption_key_alias_v1";
java prefs.edit().putString("aes_key", Base64.encodeToString(wrap.wrap(key), 0)).apply();
java IvParameterSpec iv = new IvParameterSpec(new byte[]{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
java GCMParameterSpec g = new GCMParameterSpec(128, "k9Lm2QxZ1234".getBytes());
'''


@pytest.mark.parametrize("kind, code", cases(NOT_A_KEY))
def test_aliases_empty_key_stores_and_other_literals_are_not_a_key(tmp_path, kind, code):
    """별칭, 이름만 키인 상수, 빈 상태로 만드는 키 저장소, 그림의 Base64, Keystore 키로 감쌌을 수 있는 저장 값, IV 는 키의 증명이 아니다."""
    result = check(tmp_path, "STORAGE-04", kind, code)
    assert result.status == Status.REVIEW, (result.summary, result.evidence)


def test_an_array_filled_at_run_time_is_not_a_literal_key(tmp_path):
    result = check(tmp_path, "STORAGE-04", "java", 'SecretKeySpec s = new SecretKeySpec(new byte[]{x, y, z}, "AES");')
    assert harmless(result, "STORAGE-04"), (result.summary, result.evidence)


CONST_AS_KEY = r'''
cls static final String K = "minipay-key-2021"; static SecretKeySpec a() { return new SecretKeySpec(K.getBytes(), "AES"); }
cls static SecretKeySpec a() { return new SecretKeySpec(Box.K.getBytes(), "AES"); }⏎    static final String K = "minipay-key-2021";
cls static final String K = "minipay-key-2021"; void a() { byte[] b = K.getBytes(StandardCharsets.UTF_8); c.init(1, new SecretKeySpec(b, "AES")); }
cls static final String K = "bWluaXBheS1rZXktMjAyMQ=="; void a() { c.init(1, new SecretKeySpec(Base64.decode(K, 0), "AES")); }
kt val key = "minipay-key-2021"⏎    val s = SecretKeySpec(key.toByteArray(), "AES")
'''


@pytest.mark.parametrize("kind, code", cases(CONST_AS_KEY))
def test_a_constant_used_as_key_bytes_in_the_same_file_is_reviewed(tmp_path, kind, code):
    """이름이 키 같지 않은 상수도 같은 파일에서 SecretKeySpec 의 키 바이트가 되면 증적에 남긴다."""
    result = check(tmp_path, "STORAGE-04", kind, code)
    assert result.status == Status.REVIEW and shown(result, KEY_FROM_CONST), (result.summary, result.evidence)


REAL_KEY = r'''
java new SecretKeySpec("0123456789abcdef".getBytes(), "AES");
java new SecretKeySpec(Base64.decode("cTdacjJwTDl4VjRzVzhuQg==", 0), "AES");
java byte[] bArr = Base64.decode("cTdacjJwTDl4VjRzVzhuQg==", 0);⏎        x();⏎        c.init(1, new SecretKeySpec(bArr, "AES"));
java KeyStore ks = KeyStore.getInstance("BKS");⏎        ks.load(ctx.getAssets().open("client.bin"), "Sh0p!pw".toCharArray());
java new SecretKeySpec(new byte[]{18, 52, -86, Byte.MAX_VALUE, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}, "AES");
kt val s = SecretKeySpec(byteArrayOf(0x12, 0x34, 0x56, 0x78, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12), "AES")
'''


@pytest.mark.parametrize("kind, code", cases(REAL_KEY))
def test_a_literal_key_or_key_store_password_stays_a_weakness(tmp_path, kind, code):
    """키 바이트로 쓰는 리터럴과 코드에 있는 키 저장소 비밀번호는 취약이다."""
    result = check(tmp_path, "STORAGE-04", kind, code)
    assert result.status == Status.FAIL, (result.summary, result.evidence)


KEY_IN_OTHER_FORMS = r'''
java DESKeySpec k = new DESKeySpec("k9Lm2QxZ".getBytes());
java DESedeKeySpec k = new DESedeKeySpec("k9Lm2QxZk9Lm2QxZk9Lm2QxZ".getBytes());
java SecretKeySpec k = new SecretKeySpec(MessageDigest.getInstance("SHA-256").digest("k9Lm2QxZ".getBytes()), "AES");
java SecretKeySpec k = new SecretKeySpec(Arrays.copyOf("k9Lm2QxZ".getBytes(), 16), "AES");
kt val k = SecretKeySpec(⏎        "k9Lm2QxZk9Lm2QxZ".toByteArray(),⏎        "AES"⏎    )
kt val k = Keys.hmacShaKeyFor("k9Lm2QxZk9Lm2QxZk9Lm2QxZk9Lm2QxZ".toByteArray())
kt val s = KeyStore.getInstance("BKS").apply { load(input, "Mango!7781".toCharArray()) }
'''


@pytest.mark.parametrize("kind, code", cases(KEY_IN_OTHER_FORMS))
def test_a_literal_given_to_any_key_class_stays_a_weakness(tmp_path, kind, code):
    """"문자열".getBytes() 추측을 확인 대상으로 옮겼어도 키 클래스에 직접 넘기는 리터럴은 하드코딩 키이다."""
    result = check(tmp_path, "STORAGE-04", kind, code)
    assert result.status == Status.FAIL, (result.summary, result.evidence)


OTHER_DIGESTS_AND_STORES = r'''
java byte[] b = MessageDigest.getInstance("SHA-256").digest("k9Lm2QxZk9Lm2QxZ".getBytes());
java byte[] b = Arrays.copyOf("k9Lm2QxZk9Lm2QxZ".getBytes(), 16);
kt val s = KeyStore.getInstance("BKS").apply { load(null, null) }
'''


@pytest.mark.parametrize("kind, code", cases(OTHER_DIGESTS_AND_STORES))
def test_the_same_calls_without_a_key_class_are_reviewed(tmp_path, kind, code):
    """키로 쓰인다는 근거가 없는 바이트 변환과 빈 키 저장소."""
    result = check(tmp_path, "STORAGE-04", kind, code)
    assert result.status == Status.REVIEW, (result.summary, result.evidence)


NO_KEY_CONST = r'''
cls static final String ALGO = "HmacSHA256"; void a(byte[] k) { mac.init(new SecretKeySpec(k, ALGO)); }
cls static final String TAG = "Vault"; void a(byte[] k) { Log.d(TAG, "x"); c.init(1, new SecretKeySpec(k, "AES")); }
java KeyStore ks = KeyStore.getInstance("AndroidKeyStore");⏎        ks.load(null);
'''


@pytest.mark.parametrize("kind, code", cases(NO_KEY_CONST))
def test_algorithm_and_tag_constants_are_not_key_bytes(tmp_path, kind, code):
    """알고리즘 이름과 로그 태그 상수, AndroidKeyStore 는 확인 대상이 아니다."""
    result = check(tmp_path, "STORAGE-04", kind, code)
    assert harmless(result, "STORAGE-04") and not shown(result, KEY_FROM_CONST) and result.status == Status.PASS, (result.summary, result.evidence)


# --- STORAGE-06: 이름·문구와 비교 상수 ------------------------------------------------------------------------------

STRINGS = "resources/res/values/strings.xml"


@pytest.mark.parametrize("line, status", [
    ('<string name="access_token_expired_title">session_expired_please_login</string>', Status.REVIEW),
    ('<string name="auth_token_error">sessionExpiredPleaseLogin</string>', Status.REVIEW),
    ('<string name="private_key_label">LABEL_PRIVATE_IMPORT</string>', Status.REVIEW),
    ('<string name="api_key">q7Zr2pL9xV4sW8nB1kM6tY3u</string>', Status.FAIL),
    ('<string name="client_secret">minipay-secret-key-2021-prod</string>', Status.FAIL),
    ('<string name="password">@string/password</string>', Status.PASS),
])
def test_word_only_labels_in_string_resources_are_not_a_secret(tmp_path, line, status):
    """낱말만 이어 붙인 문자열 리소스는 화면 문구의 이름일 수 있어 확인 대상이고, 숫자가 섞인 키 값은 취약이다."""
    result = check(tmp_path, "STORAGE-06", STRINGS, f"<resources>\n    {line}\n</resources>")
    assert result.status == status and (status == Status.FAIL or harmless(result, "STORAGE-06")), (result.summary, result.evidence)


NAME_CONSTANTS = r'''
cls static final String HEADER_ACCESS_TOKEN = "X-Access-Token";
cls static final String accessTokenHeader = "X-Auth-Access-Token";
cls static final String PASSWORD_REGEX = "^(?=.*[A-Z]).{8,}$";
cls static final String KEY_ACCESS_TOKEN = "access_token";
'''


@pytest.mark.parametrize("kind, code", cases(NAME_CONSTANTS))
def test_header_names_and_validation_rules_are_not_a_secret(tmp_path, kind, code):
    """머리글 이름, 검증 정규식, 저장 키 이름 상수는 시크릿 값이 아니다."""
    result = check(tmp_path, "STORAGE-06", kind, code)
    assert harmless(result, "STORAGE-06"), (result.summary, result.evidence)


LITERAL_COMPARISON = r'''
java return Intrinsics.areEqual(password, "S3cure!Pa55");
java return password.equals("letmein1");
java return "letmein1".equals(password);
java if (userPassword.contentEquals("admin1234")) { open(); }
java if (Objects.equals("4821", pin)) { open(); }
java if (this.etPassword.getText().toString().equals("open-sesame")) { open(); }
kt if (password == "letmein1") open()
swift if password == "letmein1" { open() }
objc if ([password isEqualToString:@"letmein1"]) { [self open]; }
java if (StringsKt.equals$default(password, "letmein1", false, 2, null)) {
resources/assets/app.js if(t.password==='letmein1'){a()}
swift if passwordTextField.text! == "letmein1" {
'''


@pytest.mark.parametrize("kind, code", cases(LITERAL_COMPARISON))
def test_a_password_compared_with_a_literal_is_reviewed(tmp_path, kind, code):
    """비밀번호 이름의 값과 비교하는 문자열 상수는 코드에 둔 비밀번호일 수 있어 증적에 남긴다."""
    result = check(tmp_path, "STORAGE-06", kind, code)
    assert result.status == Status.REVIEW and shown(result, COMPARED), (result.summary, result.evidence)


OTHER_COMPARISON = r'''
java if (password.equals("")) { a(); }
java if (password.equals(confirmPassword)) { a(); }
java if (name.equals("password")) { a(); }
java if ("password".equals(str)) { a(); }
java if (tokenType.equals("Bearer")) { a(); }
java if (passwordType.equals("numberPassword")) { a(); }
'''


@pytest.mark.parametrize("kind, code", cases(OTHER_COMPARISON))
def test_other_comparisons_are_not_listed(tmp_path, kind, code):
    """빈 값 검사, 재입력 확인, 이름·종류 비교는 비밀번호 상수가 아니다."""
    result = check(tmp_path, "STORAGE-06", kind, code)
    assert harmless(result, "STORAGE-06") and not shown(result, COMPARED), (result.summary, result.evidence)


SQL_SEED = r'''
java db.execSQL("INSERT INTO users (id, name, password) VALUES (1, 'admin', 'letmein')");
java db.execSQL("INSERT INTO users(id,password) VALUES(1,'a'),(2,'S3cret')");
java db.execSQL("INSERT OR REPLACE INTO user2024 (id, pin) VALUES (1, 4821)");
java db.execSQL("INSERT INTO users (id, name, password) " + "VALUES (1, 'admin', 'letmein')");
'''


@pytest.mark.parametrize("kind, code", cases(SQL_SEED))
def test_seed_accounts_are_found_by_the_faster_patterns(tmp_path, kind, code):
    """되짚기를 없앤 SQL 패턴도 초기 계정의 비밀번호를 취약으로 찾는다."""
    result = check(tmp_path, "STORAGE-06", kind, code)
    assert result.status == Status.FAIL, (result.summary, result.evidence)


@pytest.mark.parametrize("line", [
    "db.execSQL(\"INSERT INTO session (id, token) VALUES (1, 'tok-mango-77')\");", "db.execSQL(\"INSERT INTO conf (name, api_key) VALUES ('a', 'k-mango-7781')\");",
])
def test_seed_token_columns_are_still_reviewed(tmp_path, line):
    result = check(tmp_path, "STORAGE-06", "java", line)
    assert result.status == Status.REVIEW and shown(result, "[SQL 초기 데이터의 토큰·키 컬럼 리터럴]"), (result.summary, result.evidence)


# --- STORAGE-06: secrets.scan ------------------------------------------------------------------------------------

@pytest.mark.parametrize("line", [
    'SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");', 'return SecretKeyFactory.getInstance("PBEWithSHA256And128BitAES-CBC-BC");',
    'String secretAlgorithm = "PBKDF2WithHmacSHA1And8BIT";', 'String passwordInputType = "numberPassword";', 'if (passwordType.equals("textVisiblePassword")) {',
    'Intent passwordIntent = new Intent("android.app.action.SET_NEW_PASSWORD");',
])
def test_api_names_are_not_a_secret(line):
    """JCA 알고리즘 이름, 입력 형식 이름, 플랫폼 액션 이름은 값이 아니다."""
    scanner = secrets.SecretScanner()
    scanner.scan_code([line], "src/App.java")
    assert scanner.hits == {}, scanner.hits


@pytest.mark.parametrize("line", ['String secretKey = "PBKDF2WithMango7781x";', 'String password = "aes1234bit5678";', 'String password = "withaes128and256";',
                                  'String SECRET_KEY = "des1234aes5678bit";', 'String SECRET_KEY = "aes128bc256md5";', 'String password = "MySecretPassword";', 'String password = "Kx92LmPq!Rs7";'])
def test_values_next_to_api_names_stay_a_secret(line):
    """알고리즘 이름으로 시작하거나 password 로 끝나는 것만으로 값이 아니게 되지는 않는다."""
    scanner = secrets.SecretScanner()
    scanner.scan_code([line], "src/App.java")
    assert len(scanner.hits) == 1, (scanner.hits, scanner.suspects)


def test_a_field_name_is_a_candidate():
    """입력란의 이름으로 끝나는 낱말은 화면 요소의 이름일 수 있어 후보로 남긴다."""
    scanner = secrets.SecretScanner()
    scanner.scan_code(['String password = "loginPasswordField";'], "src/App.java")
    assert scanner.hits == {} and len(scanner.suspects) == 1, (scanner.hits, scanner.suspects)


def scan(tmp_path: Path, files: dict[str, str]):
    return run("secrets.scan", android(write_tree(tmp_path / "jadx", app(files))), {}, item="STORAGE-06")


def box(body: str) -> dict[str, str]:
    return {f"{APP}/Box.java": f"package {PKG};\n\npublic class Box {{\n    {body}\n}}\n"}


@pytest.mark.parametrize("files, place", [
    (box(f'// String a = "{GOOGLE}";'), "주석"), (box(f'/* old\n    String a = "{GOOGLE}";\n    */'), "주석"), (box(f"int i; // {AWS}"), "주석"), (box(f"/*\n{PEM}\n*/"), "주석"),
    (box('// String password = "Kx92LmPq!Rs7";'), "주석"), (box("int a; " * 3000 + f'// "{AWS}"'), "주석"),
    ({"app/src/test/java/com/example/fake/ATest.java": f'class ATest {{ String a = "{GOOGLE}"; }}\n'}, "시험 소스"), ({"app/src/test/resources/k.pem": PEM + "\n"}, "시험 소스"),
])
def test_a_secret_that_is_not_shipped_is_reviewed(tmp_path, files, place):
    """시험 소스와 주석 처리된 코드에만 있는 값은 앱에 들어간다는 근거가 없어 취약이 아니며, 찾은 줄은 증적에 남는다."""
    result = scan(tmp_path, files)
    assert result.status == Status.REVIEW and any(f"({place})" in e for e in result.evidence), (result.summary, result.evidence)


@pytest.mark.parametrize("files", [
    box(f'String a = "{AWS}";'), box(f'a("https://api.example.com", "{AWS}");'), box("int a; " * 3000 + f'String s = "{AWS}"; // x'), {"resources/assets/k.pem": PEM + "\n"},
    {"resources/assets/app.js": f"// key {AWS}\nvar a = 1;\n"}, {"resources/res/raw/cfg.txt": f"// {AWS}\n"}, {"resources/assets/app.properties": f"# key={AWS}\na=1\n"},
    {"resources/assets/web.js": '// var password = "Kx92LmPq!Rs7";\n'},
])
def test_a_shipped_secret_stays_a_weakness(tmp_path, files):
    """코드의 값과, 원문 그대로 배포되는 파일의 주석에 적힌 값은 패키지에서 꺼낼 수 있으므로 취약이다."""
    result = scan(tmp_path, files)
    assert result.status == Status.FAIL, (result.summary, result.evidence)


def test_a_live_secret_with_a_commented_copy_stays_a_weakness(tmp_path):
    """같은 값이 주석에도 있으면 실제 코드의 줄로 취약이고, 주석의 줄은 근거에서 뺐다고 적는다."""
    result = scan(tmp_path, box(f'// "{AWS}"\n    String a = "{AWS}";'))
    assert result.status == Status.FAIL and result.evidence[0].startswith(f"{APP}/Box.java:5:"), result.evidence
    assert any(e.startswith("취약 근거에서 제외 (주석 1건)") for e in result.evidence), result.evidence


# --- STORAGE-07: 로그 래퍼와 분석 SDK --------------------------------------------------------------------------------

WRAPPED_LOG = r'''
java AppLogger.INSTANCE.d("Login", "password=" + password);
java AppLogger.INSTANCE.d(password);
java AppLog.Companion.d("password=" + password);
java AppLogger.d$default(AppLogger.INSTANCE, "password=" + password, null, 2, null);
java this.logger.d("password=" + password);
java logger.i(str);
java MyLog.write("password=" + password);
java LogExtKt.logd(this, "password=" + password);
java LogExtKt.logd(this, str);
java a.a("password=" + password);
java a.a("token: " + str);
java c.b("login", "pw=" + str);
java f.a.a.a.a("password=" + password, new Object[0]);
java bundle.putString("pw", password);⏎        FirebaseAnalytics.getInstance(this).logEvent("login", bundle);
java bundle.putString("password", str);⏎        this.a.logEvent("login", bundle);
java new FileWriter(new File(dir, "app.log"), true).append(str);
kt logD("password=$password")
kt logd { "password=$password" }
kt this.logd(message)
kt analytics.logEvent("login") { param("password", password) }
swift logger.d("password=\(password)")
swift Analytics.logEvent("login", parameters: ["password": password])
java LogUtils.d(TAG, PASSWORD);
java LogUtils.d("a %s", null);
java LogKt.log(str);
java LoggerKt.debug(this, str);
java LogExtKt.logd(password, "Login");
java LogManager.getInstance().d(TAG, str);
java XLog.tag("Login").d(str);
java addLog("password=" + str);
java showLog(str);
java a.a(String.format("password=%s", str));
java a.a("password=".concat(str));
java a.a(Intrinsics.stringPlus("password=", str));
java a.a(new StringBuilder("password=").append(str).toString());
java Bundle bundle = new Bundle();⏎        bundle.putString("password", str);⏎        this.firebaseAnalytics.a("login", bundle);
java hashMap.put("password", str);⏎        this.mixpanel.track("login", hashMap);
kt "password=$password".logd()
kt password.logd()
kt logger.d { "password=$password" }
kt val b = bundleOf("password" to password)⏎    analytics.logEvent("login", b)
kt val b = Bundle()⏎    b.putString("password", password)⏎    analytics.logEvent("login", b)
objc [FIRAnalytics logEventWithName:@"login" parameters:@{@"password": pw}];
'''


@pytest.mark.parametrize("kind, code", cases(WRAPPED_LOG))
def test_a_value_given_to_a_log_wrapper_blocks_the_proven_pass(tmp_path, kind, code):
    """앱의 로그 래퍼·확장 함수, 이름이 바뀐 메서드, 분석 SDK 로 넘기는 값은 무엇이 남는지 알 수 없어 미발견의 근거를 깬다."""
    result = check(tmp_path, "STORAGE-07", kind, code)
    assert result.status == Status.REVIEW, (result.summary, result.evidence)


FIXED_TEXT_LOG = r'''
java AppLogger.INSTANCE.d("Login", "started");
java AppLog.Companion.d(TAG, "started");
java AppLogger.d$default(AppLogger.INSTANCE, "started", null, 2, null);
java this.logger.d("started");
java MyLog.write("started");
java LogExtKt.logd(this, "started");
java a.a("password must be longer", 8);
java a.a("password: too short");
java Request r = a.b("https://api.example.com/?token=" + str);
java throw new IllegalStateException("token=" + str);
java bundle.putString("method", "password");⏎        FirebaseAnalytics.getInstance(this).logEvent("login", bundle);
java Math.log(d); dialog.d(x); blog.e(x); catalog.i(x);
java this.db.rawQuery("SELECT * FROM t WHERE token=" + str, null);
kt logd { "started" }
kt fun logD(msg: String) { x = msg }
java LogKt.log("started");
java LoggerKt.debug(this, "started");
java MathKt.log(x, 2.0d);
java LogManager.getInstance().d(TAG, "started");
java XLog.tag("Login").d("started");
java showLog("started");
java String u = String.format("password=%s", str);
java audioTrack.track(token);
java hashMap.put("password", str);⏎        this.api.login(hashMap);⏎        this.firebaseAnalytics.logEvent("login", bundle);
kt "started".logd()
kt logger.info { "started" }
kt viewModel.login()
kt val body = mapOf("password" to password)⏎    api.login(body)⏎    analytics.logEvent("login", null)
'''


@pytest.mark.parametrize("kind, code", cases(FIXED_TEXT_LOG))
def test_fixed_texts_and_other_calls_keep_the_proven_pass(tmp_path, kind, code):
    """고정 문구만 남기는 래퍼 호출과 로그가 아닌 호출은 확인 대상으로 바뀌지 않는다."""
    result = check(tmp_path, "STORAGE-07", kind, code)
    assert result.status == Status.PASS, (result.summary, result.evidence)


@pytest.mark.parametrize("code", ['Log.d("Login", "password=" + password);', 'FirebaseCrashlytics.getInstance().setCustomKey("tok", accessToken);',
                                  'Sentry.captureMessage("login " + accessToken);'])
def test_a_password_in_the_platform_log_stays_a_weakness(tmp_path, code):
    result = check(tmp_path, "STORAGE-07", "java", code)
    assert result.status == Status.FAIL, (result.summary, result.evidence)


# --- 길이 제한 --------------------------------------------------------------------------------------------------

COLUMNS = "".join(f"col_{i} TEXT, " for i in range(250))
NOTE = "x" * 700
CALLS = "a.b(c), " * 60


@pytest.mark.parametrize("iid, kind, code, status", [
    ("STORAGE-01", "java", f'db.execSQL("CREATE TABLE users (id INTEGER, {COLUMNS}password TEXT)");', Status.FAIL),
    ("STORAGE-01", "java", f'FileOutputStream f = new FileOutputStream(new File(dir, "{NOTE[:200]}/password.txt"));', Status.FAIL),
    ("STORAGE-01", "swift", f'try data.write(to: g({CALLS}"password.txt"))', Status.FAIL),
    ("STORAGE-05", "swift", f'UserDefaults.standard.set(f({CALLS}k), forKey: "encryption_key")', Status.REVIEW),
    ("STORAGE-06", "java", f"db.execSQL(\"INSERT INTO users (id, note, password) VALUES (1, '{NOTE}', 'letmein')\");", Status.FAIL),
    ("STORAGE-07", "java", f'Log.d("Login", "{NOTE} " + password);', Status.FAIL),
], ids=["컬럼 250개", "긴 경로", "iOS 파일 기록", "UserDefaults", "긴 본문 뒤의 비밀번호", "긴 로그 문구"])
def test_distance_limits_do_not_silence_long_statements(tmp_path, iid, kind, code, status):
    """속도를 위해 둔 길이 제한 때문에 실제로 나오는 긴 문장의 저장·기록이 사라지지 않는다."""
    result = check(tmp_path, iid, kind, code)
    assert result.status == status, (result.summary, result.evidence)


# --- 처리 시간 ------------------------------------------------------------------------------------------------

LINE = 16000
SLOW_LINE = {
    "STORAGE-01": ["ContentValues().apply { put(", 'putString("password", ', "SQLiteDatabase", "Defaults.set(", '.write(to', "CREATE TABLE users (",
                   "bundle", "edit {{}"],
    "STORAGE-04": ['String K = "abcdefgh"; ', "SecretKeySpec(", 'KeyStore.getInstance("BKS").load(', 'K="abcd";\n'],
    "STORAGE-05": ["Defaults.set(", 'Defaults forKey: "'],
    "STORAGE-06": ["INSERT INTO a(b,c,d,e,f,g,h,token,", "INSERT INTO users (id, password) VALUES (1,", ", , , , ,", "password = ", "password.equals("],
    "STORAGE-07": ['Log.d(T, "a" + b); ', 'Sentry.log("${a', "x.logEvent(", '"password=" + ', "    sb.append(token).append(token);\n",
                   "param(a, password)", 'val b = bundleOf("password" to a)\n', "analytics.a(", "logger.info { ", '"$a".logd('],
}


def timed(tmp_path: Path, iid: str, text: str) -> float:
    """항목의 모든 source.grep 행을 한 파일에 실행한 시간."""
    root = write_tree(tmp_path, app({f"{APP}/Big.java": text}))
    began = time.perf_counter()
    for params in (c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep"):
        run("source.grep", android(root), params, item=iid)
    return time.perf_counter() - began


@pytest.mark.parametrize("iid, unit", [(iid, unit) for iid, units in SLOW_LINE.items() for unit in units])
def test_repeated_code_on_one_line_stays_fast(tmp_path, iid, unit):
    """16 KB 한 줄의 반복 코드. 토큰·키 컬럼 패턴은 22초, 로그 문자열 패턴은 16초가 걸렸다. 상한은 느린 시험 환경을 고려했다."""
    assert timed(tmp_path, iid, (unit * (LINE // len(unit) + 1))[:LINE]) < 1.5


@pytest.mark.parametrize("iid", list(SLOW_LINE))
@pytest.mark.parametrize("head, fill", [("", " "), ("", "\n"), ('String password = "abc"', " "), ("INSERT INTO users (id, password) VALUES (", " "), ("INSERT INTO user", "1")])
def test_long_runs_of_one_character_stay_fast(tmp_path, iid, head, fill):
    """공백·줄바꿈·숫자 100,000개. STORAGE-06 은 공백에서 38초가 걸렸다."""
    assert timed(tmp_path, iid, head + fill * 100_000) < 2


@pytest.mark.parametrize("iid", list(SLOW_LINE))
def test_the_patterns_themselves_are_linear(iid):
    """엔진이 긴 줄을 나누지 않아도 패턴 하나가 16 KB 반복 입력에서 오래 걸리지 않는다."""
    slow = []
    for params in (c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep"):
        for key in ("patterns", "review_patterns", "usage_patterns"):
            for p in params.get(key) or []:
                p = p if isinstance(p, dict) else {"regex": p}
                rx = sg.re.compile(p["regex"], sg.re.M | (sg.re.I if "i" in p.get("flags", "") else 0))
                for unit in SLOW_LINE[iid]:
                    text = (unit * (LINE // len(unit) + 1))[:LINE]
                    began = time.perf_counter()
                    for _ in rx.finditer(text):
                        pass
                    if (took := time.perf_counter() - began) > 0.25:
                        slow.append((p.get("desc"), unit, round(took, 2)))
    assert slow == []
