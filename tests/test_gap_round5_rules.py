"""체크리스트 규칙의 다섯 번째 재검토 회귀.

약한 코드인데 근거 있는 미발견으로 끝나던 형태, 무해한 코드인데 취약으로 보고하던 형태, 아무 증적도 남기지 않던 형태를 그 옆의 판정이 그대로여야 하는 코드와 짝으로 시험한다.
코드·키·토큰·호스트 값은 모두 지어낸 값이다.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import ITEMS, app, counted
from tests.test_unproven_static import APP, PKG, android, is_support, manifest, run, write_tree
from xraygun.checks import source_grep as sg
from xraygun.models import Status

HOOK = "https://hooks.slack" + ".com/services/"      # 저장소의 시크릿 검사에 걸리지 않게 나누어 적는다


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def cases(text: str) -> list:
    """'항목[:targetSdk] 판정 언어 코드' 줄 목록. 판정은 F 취약, R 확인필요, S 단독으로는 양호가 되지 않는 미발견(support_only)이고 코드의 ⏎ 는 줄바꿈이다."""
    rows = [line.split(" ", 3) for line in text.strip().splitlines()]
    return [pytest.param(*row, id=f"{row[0]}-{row[1]}-{n}") for n, row in enumerate(rows)]


def grep_params(iid: str) -> dict:
    return counted(next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep"))


def verdict(tmp_path: Path, item: str, kind: str, code: str):
    """코드 한 조각을 앱의 메서드 본문(java·kt), 클래스 본문(cls), 파일 전체(full), 웹 코드(www) 또는 지정한 경로의 파일로 두고 항목의 source.grep 행을 실행한다."""
    iid, _, sdk = item.partition(":")
    code = code.replace("⏎", "\n").replace("@HOOK@", HOOK)
    java, kt = f"{APP}/Box.java", f"{APP}/Box.kt"
    files = {"java": {java: f"package {PKG};\n\npublic class Box {{\n    void save(View v) {{\n        {code}\n    }}\n}}\n"},
             "cls": {java: f"package {PKG};\n\npublic class Box {{\n    {code}\n}}\n"},
             "full": {java: f"package {PKG};\n\n{code}\n"},
             "kt": {kt: f"package {PKG}\n\nfun save(v: View) {{\n    {code}\n}}\n"},
             "www": {"resources/assets/www/js/app.js": code + "\n"}}.get(kind, {kind: code + "\n"})
    return run("source.grep", android(write_tree(tmp_path / "jadx", app(files, sdk=int(sdk or 34)))), grep_params(iid), item=iid)


def assert_verdict(tmp_path: Path, item: str, expected: str, kind: str, code: str):
    r = verdict(tmp_path, item, kind, code)
    support = is_support(r) or r.status == Status.PASS and grep_params(item.partition(":")[0]).get("support_only")
    got = {Status.FAIL: "F", Status.REVIEW: "R"}.get(r.status) or ("S" if support else str(r.status))
    assert got == expected, (r.summary, r.evidence)
    assert got == "S" or any("점검 파일" not in e for e in r.evidence), r.evidence      # 확인할 곳을 적는다


CRYPTO = cases(r'''
CRYPTO-01 F java Cipher c = Cipher⏎            .getInstance(⏎                "DES/ECB/PKCS5Padding");
CRYPTO-01 F kt val c = Cipher⏎        .getInstance(⏎            "AES/ECB/PKCS5Padding"⏎        )
CRYPTO-01 F java Cipher c = Cipher.getInstance(⏎                "DES/ECB/PKCS5Padding");
CRYPTO-01 S java Cipher c = Cipher⏎            .getInstance(⏎                "AES/GCM/NoPadding");
CRYPTO-01 R java check(⏎                "DES/ECB/PKCS5Padding");
CRYPTO-01 R java Object s = new KeyGenParameterSpec.Builder(alias, 3).setBlockModes(KeyProperties.BLOCK_MODE_ECB).build();
CRYPTO-01 R java Object s = b.setBlockModes("ECB").build();
CRYPTO-01 R kt val s = b.setBlockModes(KeyProperties.BLOCK_MODE_GCM, "ECB").build()
CRYPTO-01 S java Object s = b.setBlockModes(KeyProperties.BLOCK_MODE_GCM).build();
CRYPTO-01 S java Object s = b.setBlockModes("GCM").build();
CRYPTO-01 F java SecretKey k = KeyGenerator.getInstance("DES").generateKey();
CRYPTO-01 F java SecretKeyFactory f = SecretKeyFactory.getInstance("DESede"); k = f.generateSecret(new DESedeKeySpec(raw));
CRYPTO-01 F java SecretKeyFactory f = SecretKeyFactory.getInstance("PBEWithMD5AndDES");
CRYPTO-01 F java SecretKeySpec s = new SecretKeySpec(str.getBytes(), "DES");
CRYPTO-01 F kt val s = SecretKeySpec(raw, "Blowfish")
CRYPTO-01 S java SecretKey k = KeyGenerator.getInstance("AES").generateKey();
CRYPTO-01 S java SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
CRYPTO-01 S java SecretKeySpec s = new SecretKeySpec(raw, "AES");
CRYPTO-01 S java if (key.getAlgorithm().equals("DES")) { throw new SecurityException(); }
CRYPTO-01 R java Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
CRYPTO-01 R java String t = "RSA/ECB/PKCS1Padding"; Cipher c = Cipher.getInstance(t);
CRYPTO-01 S java Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
CRYPTO-01 R java b[i] = (byte) (b[i] ^ 42);
CRYPTO-01 R java out[i] = (byte) (in[i] ^ key[i % key.length]);
CRYPTO-01 R kt val o = s.map { (it.code xor 42).toChar() }
CRYPTO-01 R java String e = DESCrypto.encrypt(str);
CRYPTO-01 R java String e = new DesUtil().encode(str);
CRYPTO-01 S java int h = a ^ b; hash = (hash ^ x) * 16777619;
CRYPTO-01 S java String e = AesGcm.encrypt(str);
CRYPTO-01 S java byte crc = (byte) (table[(crc ^ v) & 255] ^ (crc >> 8));
CRYPTO-03 R java SecureRandom r = SecureRandom.getInstance("SHA1PRNG", "Crypto");
CRYPTO-03 R java SecureRandom r = SecureRandom.getInstance("SHA1PRNG", "Crypto"); r.setSeed(seed); KeyGenerator g = KeyGenerator.getInstance("AES"); g.init(128, r);
CRYPTO-03 R java SecureRandom r = new SecureRandom(); r.setSeed(12345L);
CRYPTO-03 R java SecureRandom r = new SecureRandom("seed".getBytes());
CRYPTO-03 R java SecureRandom r = new SecureRandom(new byte[]{1, 2, 3});
CRYPTO-03 R java SecureRandom r = new SecureRandom(); r.setSeed(str.getBytes());
CRYPTO-03 S java SecureRandom r = new SecureRandom(); byte[] b = new byte[32]; r.nextBytes(b);
CRYPTO-03 S java SecureRandom r = SecureRandom.getInstance("SHA1PRNG");
CRYPTO-03 S java SecureRandom r = SecureRandom.getInstanceStrong();
CRYPTO-03 S java Random r = new Random(); r.setSeed(7);
CRYPTO-06 R java String h = "{\"alg\":\"none\"}";
CRYPTO-06 S java if ("none".equals(header.get("alg"))) { throw new SecurityException(); }
CRYPTO-06 R java String t = Jwts.builder().setHeaderParam("alg", "none").setSubject(s).compact();
CRYPTO-06 R java JWT t = new PlainJWT(claims);
CRYPTO-06 R kt val t = PlainJWT(claims)
CRYPTO-06 S java String t = Jwts.builder().setHeaderParam("typ", "JWT").signWith(key).compact();
CRYPTO-06 S java if (jwt instanceof PlainJWT) { throw new SecurityException(); }
CRYPTO-08 R java SecureRandom r = new SecureRandom(); r.setSeed(System.currentTimeMillis());
CRYPTO-08 R java String token2 = String.valueOf(System.currentTimeMillis());
CRYPTO-08 R java String key = "k" + System.nanoTime();
CRYPTO-08 R java String secretKey = Long.toHexString(System.nanoTime());
CRYPTO-08 R java String t = String.valueOf(System.currentTimeMillis()); this.token = t;
CRYPTO-08 R java long now = System.currentTimeMillis(); String sessionId = md5("a" + now);
CRYPTO-08 R kt val now = System.currentTimeMillis()⏎    val token = md5("a" + now)
CRYPTO-08 S java long start = System.currentTimeMillis(); run(); long took = System.currentTimeMillis() - start;
CRYPTO-08 S java long tokenExpiry = System.currentTimeMillis() + 3600; 
CRYPTO-08 S java long now = System.currentTimeMillis(); boolean ok = token.expiresAt > now;
CRYPTO-08 S java String cacheKey = "k" + System.nanoTime();
CRYPTO-08 S java int keyCode = event.getKeyCode(); long t = System.currentTimeMillis();
CRYPTO-08 R java long millis = System.currentTimeMillis();⏎        String key = "k" + millis;
CRYPTO-08 S java long now = System.currentTimeMillis(); String token = Jwts.builder().claim("t", "" + now).signWith(k).compact();
CRYPTO-08 S java long now = System.currentTimeMillis(); String cacheKey = "a" + now;
CRYPTO-08 S cls void a() { long t = System.currentTimeMillis(); log(t); }⏎    public void b(String t) { String token = "Bearer " + t; }
CRYPTO-08 S java long session = System.currentTimeMillis();
CRYPTO-09 F cls private KeyPairGenerator gen;⏎    KeyPairGenerator c() { return gen; }⏎    void b() { gen.initialize(1024); }
CRYPTO-09 F kt val g = KeyPairGenerator.getInstance("RSA")⏎    g.initialize(1024)
CRYPTO-09 R kt val g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048) }⏎fun b(g: ByteArena) { g.initialize(1024)
CRYPTO-09 F kt val g: KeyPairGenerator = KeyPairGenerator.getInstance("RSA")⏎    g.initialize(1024)
CRYPTO-09 F java KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(1024);
CRYPTO-09 R cls void a() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048); }⏎    void b(Pool p) { ByteArena g = p.arena(); g.initialize(1024); }
CRYPTO-09 R cls void a() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048); }⏎    void b(ByteArena g) { g.initialize(1024); }
CRYPTO-09 F cls private KeyPairGenerator gen;⏎    void a() { }⏎    void b() { gen.initialize(1024); }
CRYPTO-10 S java KeySpec s = new PBEKeySpec(password.toCharArray(), salt, 600000, 256);
CRYPTO-10 S cls static final int ITER = 600000;⏎    void a() { KeySpec s = new PBEKeySpec(password.toCharArray(), salt, ITER, 256); }
CRYPTO-10 R cls static final int ITER = 1000;⏎    void a() { KeySpec s = new PBEKeySpec(password.toCharArray(), salt, ITER, 256); }
CRYPTO-10 R cls static final int ITER = 1_000;⏎    void a() { KeySpec s = new PBEKeySpec(password.toCharArray(), salt, ITER, 256); }
CRYPTO-10 R java KeySpec s = new PBEKeySpec(password.toCharArray(), salt, ITER, 256);
CRYPTO-01 S kt val k = SecretKeySpec(raw, "AES")⏎    require(algo !in listOf("RC4", "DES"))
CRYPTO-01 S java log(new SecretKeySpec(raw, "AES"), "DES");
CRYPTO-01 F java SecretKeySpec s = new SecretKeySpec(Arrays.copyOf(MessageDigest.getInstance("SHA-1").digest(str.getBytes()), 24), "DESede");
CRYPTO-01 R kt val a = KeyGenParameterSpec.Builder("a", 3).setBlockModes(KeyProperties.BLOCK_MODE_ECB).build()⏎    val b = KeyGenParameterSpec.Builder("b", 3).setBlockModes(KeyProperties.BLOCK_MODE_ECB).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP).build()
CRYPTO-01 S kt val b = KeyGenParameterSpec.Builder("b", 3).setBlockModes(KeyProperties.BLOCK_MODE_ECB).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP).build()
CRYPTO-01 R java char c = (char) (str.charAt(i) ^ "k3y".charAt(i % 3));
CRYPTO-01 S java int h = seed ^ "k3y".charAt(0);
CRYPTO-01 R java byte[] e = DES.encrypt(b, k);
CRYPTO-01 S java byte[] e = AES.encrypt(b, k);
CRYPTO-03 S cls void a() { SecureRandom r = new SecureRandom(); r.nextBytes(iv); }⏎    void b() { Random r = new Random(); r.setSeed(5); }
CRYPTO-03 S cls void a() { SecureRandom r = new SecureRandom(); r.nextBytes(iv); }⏎    void b(Random r) { r.setSeed(5); }
CRYPTO-03 R cls void a() { SecureRandom r = new SecureRandom(); r.nextBytes(iv); r.setSeed(5); }
CRYPTO-08 S java Session session = new Session(id, System.currentTimeMillis());
CRYPTO-08 R java String session = new StringBuilder().append(System.currentTimeMillis()).toString();
CRYPTO-09 F kt val g = KeyPairGenerator.getInstance("RSA")⏎    log("x", g)⏎    g.initialize(1024)
CRYPTO-09 F java KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");⏎        // use g, then start⏎        g.initialize(1024);
CRYPTO-09 R kt val g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048) }⏎fun b(n: Int, g: ByteArena) { g.initialize(1024)
CRYPTO-09 R cls void a() { KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048); }⏎    void b(int n, final ByteArena g) { g.initialize(1024); }
''')


@pytest.mark.parametrize("item, expected, kind, code", CRYPTO)
def test_crypto_rules_split_weak_from_neighbour(tmp_path, item, expected, kind, code):
    """세 줄로 나눈 Cipher.getInstance, 깨진 알고리즘의 키 생성·키 사양은 취약, 쓰임을 확정할 수 없는 ECB·PKCS#1 v1.5·XOR·고정 시드·시각 값은 확인필요이다.
    권장 형태와 다른 객체의 같은 이름 호출은 판정이 그대로이다."""
    assert_verdict(tmp_path, item, expected, kind, code)


STORAGE = cases(r'''
STORAGE-01 F java prefs.edit().putString("remember_password", password).apply();
STORAGE-01 F java prefs.edit().putString("save_password", pwd).apply();
STORAGE-01 F java prefs.edit().putString("auto_password", userPassword).apply();
STORAGE-01 S java prefs.edit().putBoolean("remember_password", true).apply();
STORAGE-01 R java prefs.edit().putString("remember_password", "Y").apply();
STORAGE-01 R java prefs.edit().putString("save_password", saveFlag).apply();
STORAGE-01 R java prefs.edit().putBoolean("save_password", rememberPassword).apply();
STORAGE-01 R java prefs.edit().putString("remember_password", String.valueOf(rememberPassword)).apply();
STORAGE-01 F java prefs.edit().putString("encPassword", Base64.encodeToString(password.getBytes(), 0)).apply();
STORAGE-01 R java prefs.edit().putString("encPassword", encrypt(password)).apply();
STORAGE-01 R java prefs.edit().putString("encPassword", Base64.encodeToString(cipher.doFinal(password.getBytes()), 0)).apply();
STORAGE-01 R java prefs.edit().putString("encPassword", encPassword).apply();
STORAGE-01 F java String noCipherPassword = et.getText().toString(); prefs.edit().putString("password", noCipherPassword).apply();
STORAGE-01 R java prefs.edit().putString("password", cipherPassword).apply();
STORAGE-01 R java prefs.edit().putString("jwt", token).apply();
STORAGE-01 R java prefs.edit().putString("session", str).apply();
STORAGE-01 R java prefs.edit().putString("ssn", str).apply();
STORAGE-01 R java prefs.edit().putString("api_key", str).apply();
STORAGE-01 R java prefs.edit().putStringSet("access_tokens", set).apply();
STORAGE-01 R java prefs.edit().putString(PREF_USER_PW, password).apply();
STORAGE-01 R java PreferenceHelper.setString(context, "password", password);
STORAGE-01 R java Hawk.put("password", password);
STORAGE-01 R java MMKV.defaultMMKV().encode("token", token);
STORAGE-01 R java Paper.book().write("password", password);
STORAGE-01 S java Hawk.put("theme", theme);
STORAGE-01 S java prefs.edit().putString("session_count", str).apply();
STORAGE-01 F java String q = "CREATE TABLE users (" +⏎                "id INTEGER PRIMARY KEY," +⏎                "password TEXT)";
STORAGE-01 F kt val q = """⏎        CREATE TABLE users (⏎          id INTEGER PRIMARY KEY,⏎          password TEXT⏎        )⏎    """
STORAGE-01 S java String q = "CREATE TABLE notes (" +⏎                "id INTEGER PRIMARY KEY," +⏎                "title TEXT)";
STORAGE-01 S java HashMap<String, String> values = new HashMap<>(); values.put("password", password); api.login(values);
STORAGE-01 F java ContentValues values = new ContentValues(); values.put("password", password); db.insert("users", null, values);
STORAGE-01 S java HttpsURLConnection conn = (HttpsURLConnection) url.openConnection(); DataOutputStream out = new DataOutputStream(conn.getOutputStream()); out.writeBytes("password=" + password);
STORAGE-01 F java FileOutputStream fos = openFileOutput("a.txt", 0); DataOutputStream out = new DataOutputStream(fos); out.writeBytes("password=" + password);
STORAGE-01 F java prefs.edit().putBoolean("a", true).putString("b", str).putString("remember_password", password).apply();
STORAGE-01 R java SharedPreferences prefs = EncryptedSharedPreferences.create("a", k, this, x, y); prefs.edit().putString("remember_password", password).apply();
STORAGE-01 R java securePrefs.edit().putString("save_password", password).apply();
STORAGE-01 R java prefs.edit().putString("remember_password", passwordHash).apply();
STORAGE-01 F java prefs.edit().putString("encToken", Base64.encodeToString(token.getBytes(StandardCharsets.UTF_8), Base64.DEFAULT)).apply();
STORAGE-01 R java prefs.edit().putString("encPassword", Base64.encodeToString(encrypt(password), 0)).apply();
STORAGE-01 F kt val sp = getSharedPreferences("a", 0)⏎    sp.edit {⏎        putBoolean("save_password", true)⏎        putString("remember_password", password)⏎    }
STORAGE-01 R kt val sp = EncryptedSharedPreferences.create(c, "a", k, x, y)⏎    sp.edit {⏎        putString("remember_password", password)⏎    }
STORAGE-01 S java Bundle b = new Bundle(); b.putString("api_key", str);
STORAGE-01 S java prefs.edit().putString("session", null).apply();
STORAGE-01 S java prefs.edit().putString(KEY_THEME, theme).apply();
STORAGE-01 S java securePrefs.setString("password", password);
STORAGE-01 S java Hawk.put("password", null);
STORAGE-01 S java Hawk.put("password_hint", str);
STORAGE-01 S java PreferenceHelper.setString(context, "theme", theme);
STORAGE-01 R java Hawk.put(KEY_ACCESS_TOKEN, token);
STORAGE-01 R kt kv.encode("access_token", token)
STORAGE-01 S java URLEncoder.encode("password", "UTF-8");
STORAGE-01 S java String q = "CREATE TABLE users (" +⏎                "id INTEGER PRIMARY KEY," +⏎                "password_hash TEXT)";
STORAGE-01 F java db.execSQL("CREATE TABLE users (id INTEGER, password TEXT)");
STORAGE-01 S cls void a() { ContentValues values = new ContentValues(); values.put("name", n); }⏎    void b() { HashMap<String, String> values = new HashMap<>(); values.put("password", password); }
STORAGE-01 F cls void b() { HashMap<String, String> values = new HashMap<>(); values.put("password", password); }⏎    void a() { ContentValues values = new ContentValues(); values.put("password", n); }
STORAGE-01 F cls void a(ContentValues values, String s) { values.put("password", s); }
STORAGE-01 R java ContentValues values = new ContentValues(); values.put("password", encrypt(password));
STORAGE-01 R java values.put("password", password);
STORAGE-01 S java JSONObject values = new JSONObject(); values.put("password", password); values.put("token", token);
STORAGE-01 S java DataOutputStream out = new DataOutputStream(socket.getOutputStream()); out.writeBytes("token=" + token);
STORAGE-01 S kt val c = url.openConnection() as HttpsURLConnection⏎    val out = DataOutputStream(c.outputStream)⏎    out.writeBytes("password=" + password)
STORAGE-01 F java RandomAccessFile f = new RandomAccessFile(file, "rw"); f.writeBytes("token=" + token);
STORAGE-01 F kt File(filesDir, "a").writeBytes(password.toByteArray())
STORAGE-01 F sources/com/example/fake/Box.kt fun a(values: ContentValues, p: String) { values.put("password", p) }
STORAGE-01 R sources/com/example/fake/Box.kt fun a(values: MutableMap<String, String>, p: String) { values.put("password", p) }
STORAGE-01 F kt val values: ContentValues = buildValues()⏎    values.put("password", p)
STORAGE-01 F kt val values = ContentValues().apply {⏎        put("name", name)⏎        put("password", password)⏎    }
STORAGE-01 F kt val values = ContentValues().also {⏎        it.put("password", password)⏎    }
STORAGE-01 S kt val values = ContentValues().apply {⏎        put("name", name)⏎        json.put("password", password)⏎    }
STORAGE-01 S kt val values = ContentValues().apply {⏎        put("name", name)⏎    }⏎    val m = HashMap<String, String>().apply {⏎        put("password", password)⏎    }
STORAGE-01 R java prefs.edit().putString("remember_password", encodedPw).apply();
STORAGE-01 F java prefs.edit().putString("encPw", Base64.encodeToString(pw.getBytes(), 0)).apply();
STORAGE-01 S java prefs.edit().putString("encPwm", Base64.encodeToString(frame, 0)).apply();
STORAGE-01 S kt val a = "CREATE TABLE notes (id INTEGER)"⏎    val b = "Enter password text here"
STORAGE-01 F java db.execSQL("CREATE TABLE users ("⏎                + "price DECIMAL(10,2) DEFAULT (0), "⏎                + "password" + " TEXT)");
STORAGE-01 S java prefs.addOnChange("token", listener); userPreferences.addListener("password", cb); preference.setKey("password", 1);
STORAGE-01 R java userPrefs.addValue("password", str);
''')


@pytest.mark.parametrize("item, expected, kind, code", STORAGE)
def test_storage_rules_split_weak_from_neighbour(tmp_path, item, expected, kind, code):
    """키 이름이 아니라 넣는 값으로 가른다: 평문 비밀번호·토큰 변수는 취약, 설정값·암호문·암호화 저장소는 확인필요, 요청 본문(Map·연결 스트림)은 저장이 아니다."""
    assert_verdict(tmp_path, item, expected, kind, code)


SECRETS = cases(r'''
STORAGE-06 R java if (str.equals("vendorsecretkey")) { a(); }
STORAGE-06 R java if (secretKey.equals("vendorsecretkey")) { a(); }
STORAGE-06 F java Connection c = DriverManager.getConnection("jdbc:mysql://db.example-fake.kr/app", "root", "R00tP@ss!");
STORAGE-06 F java String u = "@HOOK@T0ABCDEFG/B0ABCDEFG/abcdefghijklmnopqrstuvwx";
STORAGE-06 F java Object a = new PasswordAuthentication("a@example-fake.kr", "Mail#2024pw");
STORAGE-06 R cls static final String USER = "jdoe"; static final String PASS = "correcthorse";
STORAGE-06 R cls static final String ADMIN_PW = "adminpass";
STORAGE-06 F resources/res/values/strings.xml <resources><string name="admin_password">password123</string></resources>
STORAGE-06 F resources/res/values/strings.xml <resources><string name="admin_pin">482913</string></resources>
STORAGE-06 S resources/res/values/strings.xml <resources><string name="admin_password">관리자 비밀번호</string></resources>
STORAGE-06 S resources/res/values/strings.xml <resources><string name="password">Password</string></resources>
STORAGE-06 F resources/assets/config.properties db.user=admin⏎db.password=Sup3rS3cr3t
STORAGE-06 F resources/assets/config.json {"client_secret": "9f8e7d6c5b4a39281706f5e4d3c2b1a0"}
STORAGE-06 F www var cfg = {user: "admin", password: "Sup3rS3cr3t!"};
STORAGE-06 S java Connection c = DriverManager.getConnection("jdbc:mysql://db.example-fake.kr/app", user, password);
STORAGE-06 S java Connection c = DriverManager.getConnection("jdbc:mysql://db.example-fake.kr/app", "root", "");
STORAGE-06 S java Object a = new PasswordAuthentication(user, password);
STORAGE-06 F java props.put("mail.smtp.password", "Mail#2024pw");
STORAGE-06 S java props.put("mail.smtp.password", password);
STORAGE-06 S java String u = "@HOOK@T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX";
STORAGE-06 S cls static final String KEY_PASS = "pass"; static final String KEY_PW = "user_pw_v2";
STORAGE-06 S cls static final String PASS = "PASS"; static final String TEST_PASS = "passed";
STORAGE-06 R cls static final String DEFAULT_PIN = "4829";
STORAGE-06 S resources/res/values/strings.xml <resources><string name="admin_password_hint">abcd1234</string></resources>
STORAGE-06 S resources/res/values/strings.xml <resources><string name="path_password_eye">M12,4.5C7,4.5</string></resources>
STORAGE-06 F resources/assets/config.properties db.password=letmein
STORAGE-06 S resources/assets/config.properties db.password=${DB_PASSWORD}
STORAGE-06 S resources/assets/messages.properties login.password=Password⏎error.password=Incorrect
STORAGE-06 F resources/assets/config.json {"db": {"password": "Sup3rS3cr3t"}}
STORAGE-06 S resources/assets/config.json {"client_secret": "YOUR_CLIENT_SECRET", "password": "Password"}
STORAGE-06 S www var t = {password: "Password", type: "password"}; var f = {password: this.password};
STORAGE-06 S java if (name.equals("client_secret")) { a(); }
STORAGE-06 S java if (name.equals("secretkey")) { a(); }
STORAGE-06 S resources/assets/messages.properties admin.password=Adminkennwort⏎server.password=Required
STORAGE-06 R resources/assets/config.properties smtp.password=letmein
STORAGE-06 F resources/assets/config.properties smtp.password=Mail2024pw
STORAGE-06 R www var t = {password: "password2"};
STORAGE-06 R www var t = {password: "login_v2_password"};
STORAGE-06 R www var t = {password: "abc12345"};
STORAGE-06 F www var t = {password: "Abc12345"};
STORAGE-06 F www var t = {password: "abc!12345"};
STORAGE-06 R resources/assets/config.json {"access_token": "x-access-token-v2"}
STORAGE-06 R resources/assets/config.json {"client_secret": "my-secret-key-123"}
STORAGE-06 F resources/assets/config.json {"clientSecret": "k9Xq2Lm7Zt4Bv8Nw"}
STORAGE-06 S www var t = {password: "비밀번호1"};
STORAGE-06 S java if (publicKey.equals("abcdef123456")) { a(); }
STORAGE-06 R www e.exports = {container: "_1XyZa9", password: "_3kLm9QzT"};
STORAGE-06 R www var css = {password: "css-1q2w3eAB"};
STORAGE-06 R www var a = {password: "Argon2id"};
STORAGE-06 F www var a = {password: "Argus2id!"};
STORAGE-06 S resources/assets/config.properties db.password=ENC(abcd1234)
STORAGE-06 S resources/assets/config.properties db.password=@db.password@
STORAGE-06 F resources/assets/config.properties db.password=ENCab@cd1234
STORAGE-06 S cls static final String SCREEN_PIN = "pin_screen"; static final String ROUTE_PIN = "route_pin_setup"; static final String ICON_PIN = "ic_pin_black";
STORAGE-06 R cls static final String DB_PASS = "correct_horse";
STORAGE-06 S java if (apiKey.equals("YOUR_API_KEY")) { a(); }
STORAGE-06 R java if ("vendorsecretkey".equals(secretKey)) { a(); }
STORAGE-06 R java if (Intrinsics.areEqual(secretKey, "vendorsecretkey")) { a(); }
STORAGE-06 S java if ("access_token".equals(key)) { a(); } if (Intrinsics.areEqual(str, "client_secret")) { b(); }
''')


@pytest.mark.parametrize("item, expected, kind, code", SECRETS)
def test_secrets_rules_split_weak_from_neighbour(tmp_path, item, expected, kind, code):
    """접속 비밀번호·웹훅·관리자 비밀번호처럼 값임이 분명한 리터럴은 취약, 쓰임을 알 수 없는 상수는 확인필요, 화면 문구·자리표시·변수는 판정이 그대로이다."""
    assert_verdict(tmp_path, item, expected, kind, code)


OTHERS = cases(r'''
AUTH-04 R java fingerprintManager.authenticate(null, cancel, 0, cb, null);
AUTH-04 S java fm.authenticate(new CryptoObject(cipher), cancel, 0, cb, null);
AUTH-04 S java authenticator.authenticate(null, response);
CODE-08 R cls public String encrypt(String s) { return Base64.encodeToString(s.getBytes(), 0); }
CODE-08 R cls public static String decrypt(String s) {⏎        byte[] b = Base64.decode(s, 0);⏎        return new String(b);⏎    }
CODE-08 R kt fun encryptPw(s: String) = Base64.encodeToString(s.toByteArray(), 0)
CODE-08 S cls public String encrypt(String s) { return Base64.encodeToString(cipher.doFinal(s.getBytes()), 0); }
CODE-08 S cls public String encrypt(String s) throws Exception { byte[] b = cipher.doFinal(s.getBytes()); return Base64.encodeToString(b, 0); }
CODE-08 S cls public String decrypt(String s) throws Exception {⏎        byte[] b = Base64.decode(s, 0);⏎        return new String(cipher.doFinal(b));⏎    }
CODE-08 S cls public String encode(String s) { return Base64.encodeToString(s.getBytes(), 0); }
CODE-11 R java Cursor c = db.query("u", p, selection, a, null, null, o);
CODE-11 R java Cursor c = db.query("u", null, null, null, null, null, "name " + str);
CODE-11 R java Cursor c = db.query("u", null, "id=" + id, null, null, null, null);
CODE-11 R java return db.delete("users", selection, selectionArgs);
CODE-11 R java return db.update("users", values, selection, selectionArgs);
CODE-11 S java Cursor c = db.query("u", null, "id=?", new String[]{id}, null, null, "id DESC");
CODE-11 S java List r = repo.query(q, 10);
CODE-11 S java db.delete("users", "id=?", new String[]{id});
CODE-12 R full import org.apache.cordova.CordovaActivity;⏎public class Box extends CordovaActivity { public void onCreate(Bundle b) { super.onCreate(b); loadUrl(launchUrl); } }
CODE-12 R resources/assets/www/cordova.js // Platform: android⏎;(function() { var PLATFORM_VERSION_BUILD_LABEL = '12.0.1'; })();
CODE-12 S resources/assets/www/app.js function a() { return 1; }
NETWORK-03 F java ConnectionSpec s = new ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions("TLSv1").build();
NETWORK-03 F java b.tlsVersions("TLSv1.2", "TLSv1.1");
NETWORK-03 S java b.tlsVersions("TLSv1.2", "TLSv1.3");
NETWORK-04 R java HostnameVerifier v = NoopHostnameVerifier.INSTANCE;
NETWORK-04 R java SSLContextBuilder b = SSLContexts.custom().loadTrustMaterial(null, new TrustAllStrategy());
NETWORK-04 R java HostnameVerifier v = SSLConnectionSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER;
NETWORK-04 S java HostnameVerifier v = new DefaultHostnameVerifier();
PLATFORM-08 R full import org.apache.cordova.CordovaActivity;⏎public class Box extends CordovaActivity { public void onCreate(Bundle b) { super.onCreate(b); loadUrl(launchUrl); } }
PLATFORM-08 R resources/assets/www/cordova.js // Platform: android⏎;(function() { var PLATFORM_VERSION_BUILD_LABEL = '12.0.1'; })();
PLATFORM-08 S resources/assets/www/app.js function a() { return 1; }
PLATFORM-09 R java WebView w = new WebView(this); w.getSettings().setAllowContentAccess(true); w.loadUrl("https://m.example-fake.kr/");
PLATFORM-09 R kt binding.web.settings.allowContentAccess = true
PLATFORM-09 S java w.getSettings().setAllowContentAccess(false);
PLATFORM-09 R java w.loadUrl("file:///sdcard/a.html");
PLATFORM-09 R java w.loadUrl("file://" + Environment.getExternalStorageDirectory() + "/a.html");
PLATFORM-09 S java w.loadUrl("file:///android_asset/a.html");
PLATFORM-09:28 R java webView.getSettings().setJavaScriptEnabled(true); webView.loadUrl(str);
PLATFORM-09:28 R java webView.getSettings().setAllowFileAccess(false); webView.loadUrl(str);
PLATFORM-09:34 R java webView.getSettings().setJavaScriptEnabled(true); webView.loadUrl(str);
PLATFORM-09:28 S java imageLoader.loadUrl(str, view);
STORAGE-04 R java new FileOutputStream("/data/data/a/key").write(secretKey.getEncoded());
STORAGE-04 R java Files.write(path, key.getEncoded());
STORAGE-04 R kt File(dir, "k").writeBytes(secretKey.encoded)
STORAGE-04 S java out.write(data.getEncoded());
STORAGE-04 S java out.write(publicKey.getEncoded());
STORAGE-04 S java out.write(cipher.doFinal(dataKey.getEncoded()));
STORAGE-04 R java out.write(Base64.encode(aesKey.getEncoded(), 0));
STORAGE-07 R full import static android.util.Log.d;⏎public class Box { void a(String password) { d(password, "x"); d("login", password); } }
STORAGE-07 R full import static timber.log.Timber.d;⏎public class Box { void a(String password) { d(password); } }
STORAGE-07 S full import static android.util.Log.d;⏎public class Box { void a(String name) { d("x", "start"); } }
CODE-08 S cls byte[] decrypt(String s) {⏎        byte[] raw = Base64.decode(s, 0);⏎        try {⏎            return gcm.doFinal(raw);⏎        } catch (Exception e) { return null; }⏎    }
CODE-08 R cls String encrypt(String s) {⏎        return Base64.encodeToString(s.getBytes(), 0);⏎    }⏎    public byte[] seal(byte[] b) { return cipher.doFinal(b); }
CODE-11 R java Cursor c = db.query(true, "u", null, str, null, null, null, null, null);
CODE-11 S java Cursor c = db.query(true, "u", null, "id=?", args, null, null, null, null);
PLATFORM-09 R java String str = "file:///sdcard/a.html"; webView.loadUrl(str);
PLATFORM-09 R java String str = "file:///android_asset/a.html"; webView.loadUrl(str);
PLATFORM-09 S java String str = "file:///sdcard/a.html"; open(str);
PLATFORM-09 S kt if (url == "file:///sdcard/a.html") { return }⏎    webView.loadUrl("https://m.example-fake.kr/")
PLATFORM-09:29 R kt binding.webView.apply {⏎        settings.javaScriptEnabled = true⏎        loadUrl(url)⏎    }
PLATFORM-09:29 R kt binding.webView.apply {⏎        settings.allowFileAccess = false⏎        settings.javaScriptEnabled = true⏎        loadUrl(url)⏎    }
STORAGE-04 R java out.write(keyPair.getPrivate().getEncoded());
STORAGE-04 S java out.write(keyPair.getPublic().getEncoded());
STORAGE-04 S java out.write(key.getEncoded().length);
''')


@pytest.mark.parametrize("item, expected, kind, code", OTHERS)
def test_others_rules_split_weak_from_neighbour(tmp_path, item, expected, kind, code):
    """화면·네트워크·DB·로그 행: 약한 형태는 확인필요나 취약, 옆의 안전한 형태는 판정이 그대로이다."""
    assert_verdict(tmp_path, item, expected, kind, code)


def test_long_edit_block_still_reaches_the_password(tmp_path):
    """prefs.edit { } 블록이 길어도 안에서 저장하는 비밀번호는 취약이고, 별명만 저장하는 같은 길이의 블록은 그대로이다."""
    block = "\n        ".join(f'putInt("counter_{i}_value", {i} + readCounterFromSomewhere({i}))' for i in range(20))
    for expected, last in (("F", 'putString("password", password)'), ("S", 'putString("nickname", nickname)')):
        sg.clear_file_cache()
        code = f'val prefs = ctx.getSharedPreferences("a", 0)\n    prefs.edit {{\n        {block}\n        {last}\n    }}'
        assert_verdict(tmp_path / expected, "STORAGE-01", expected, "kt", code)


def test_split_transformation_without_visible_caller_says_so(tmp_path):
    """호출이 보이지 않는 변환 문자열은 확인필요이고, 요약은 사용처가 드러나지 않는다고 적는다."""
    r = verdict(tmp_path / "a", "CRYPTO-01", "java", 'check(⏎                "DES/ECB/PKCS5Padding");')
    assert r.status == Status.REVIEW and r.summary.startswith("사용처가 드러나지 않는"), r.summary
    sg.clear_file_cache()
    r = verdict(tmp_path / "b", "CRYPTO-01", "java", 'Cipher c = Cipher⏎            .getInstance(⏎                "DES/ECB/PKCS5Padding");')
    assert r.status == Status.FAIL and "사용처가 드러나지 않는" not in r.summary, r.summary


@pytest.mark.parametrize("item, code, line, shown", [
    ("STORAGE-01", 'db.execSQL("CREATE TABLE users ("⏎            + "' + "a" * 90 + ' TEXT, "⏎            + "' + "b" * 90 + ' TEXT, "⏎            + "user_pin TEXT)");', 8, "user_pin TEXT"),
    ("CRYPTO-03", 'SecureRandom r = new SecureRandom();⏎        byte[] b = new byte[16];⏎        r.setSeed(12345L);', 7, "r.setSeed(12345L)"),
], ids=["긴 테이블", "고정 시드"])
def test_evidence_points_at_the_weak_line(tmp_path, item, code, line, shown):
    """여러 줄에 걸친 일치의 증적은 선언이 시작된 줄이 아니라 약한 부분이 있는 줄이다."""
    r = verdict(tmp_path, item, "java", code)
    assert any(f"Box.java:{line}: " in e and shown in e for e in r.evidence), r.evidence


def test_howto_reports_only_boolean_variables():
    """안내문은 boolean 변수의 저장만 확인필요로 적고, 리터럴 true·false 는 제외한다고 적는다."""
    howto = ITEMS["STORAGE-01"]["howto"]
    assert "boolean 변수의 저장" in howto and "리터럴 true·false" in howto and "(boolean 저장" not in howto


# --- manifest.exported: App Link 화면 ---------------------------------------------------------------

LINK = ('<intent-filter android:autoVerify="{verify}"><action android:name="android.intent.action.VIEW"/>'
        '<category android:name="android.intent.category.DEFAULT"/><category android:name="android.intent.category.BROWSABLE"/>'
        '<data android:scheme="{scheme}" android:host="{host}"/></intent-filter>')


def link(verify: str = "true", scheme: str = "https", host: str = "m.example-fake.kr") -> str:
    return LINK.format(verify=verify, scheme=scheme, host=host)


def activity(filters: str, name: str = ".LinkActivity", attrs: str = "") -> str:
    return f'<activity android:name="{name}" android:exported="true" {attrs}>{filters}</activity>'


def exported(tmp_path: Path, body: str):
    path = tmp_path / "AndroidManifest.xml"
    path.write_text(manifest(body=body), encoding="utf-8")
    return run("manifest.exported", android(tmp_path, manifest=str(path)), item="PLATFORM-05")


def test_verified_app_link_screen_is_review_and_never_a_pass(tmp_path):
    """autoVerify https App Link 만 받는 화면은 권한으로 막을 수 없어 취약이 아니지만, 다른 앱도 시작할 수 있어 양호도 아니다."""
    r = exported(tmp_path, activity(link()))
    assert r.status == Status.REVIEW and r.data["open_entries"] == [".LinkActivity"], (r.status, r.summary)
    assert "다른 앱도 직접 시작" in r.summary and "signature" not in r.summary


@pytest.mark.parametrize("filters", [
    link(verify="false"), link(scheme="examplefake"), link(host="*"), link(host=""), link() + link(scheme="examplefake"),
], ids=["미검증", "사용자 스킴", "모든 호스트", "호스트 없음", "스킴 혼합"])
def test_browser_link_screen_is_review(tmp_path, filters):
    """브라우저가 여는 링크만 받는 화면은 도메인 검증이 없어도 권한으로 막을 수 없으므로 확인필요이다."""
    r = exported(tmp_path, activity(filters))
    assert r.status == Status.REVIEW and r.data["open_entries"] == [".LinkActivity"], r.summary


@pytest.mark.parametrize("body", [
    activity(link() + '<intent-filter><action android:name="com.example.fake.OPEN"/></intent-filter>'),
    activity(""), '<service android:name=".S" android:exported="true"/>',
], ids=["다른 동작", "필터 없음", "서비스"])
def test_other_open_components_stay_fail(tmp_path, body):
    """링크 밖의 입구가 함께 열렸거나 필터 없이 열린 컴포넌트는 그대로 취약이다."""
    r = exported(tmp_path, body)
    assert r.status == Status.FAIL, r.summary


def test_app_link_beside_open_component_is_not_counted(tmp_path):
    """보호 없는 다른 컴포넌트가 있으면 취약이고, App Link 화면은 개수에서 뺀 것을 적는다."""
    r = exported(tmp_path, activity(link()) + activity("", ".OpenActivity"))
    assert r.status == Status.FAIL and r.data["unprotected"] == [".OpenActivity"] and "App Link 전용 액티비티 1개 제외" in r.summary, r.summary


def test_disabled_app_link_screen_keeps_the_disabled_text(tmp_path):
    """매니페스트에서 꺼 둔 화면은 종전처럼 실행 중 활성화 여부를 확인한다."""
    r = exported(tmp_path, activity(link(), attrs='android:enabled="false"'))
    assert r.status == Status.REVIEW and r.data["disabled"] == [".LinkActivity"], r.summary


def test_disabled_component_text_keeps_the_open_app_link_screen(tmp_path):
    """꺼 둔 컴포넌트와 열린 App Link 화면이 함께 있으면 요약과 자료에 둘 다 적는다. App Link 화면이 없으면 종전 문구이다."""
    off = activity("", ".OffActivity", 'android:enabled="false"')
    r = exported(tmp_path, activity(link()) + off)
    assert r.status == Status.REVIEW and r.data["disabled"] == [".OffActivity"] and r.data["open_entries"] == [".LinkActivity"], r.data
    assert "App Link 전용 액티비티 1개" in r.summary and "링크 값" in r.summary, r.summary
    r = exported(tmp_path, off)
    assert r.status == Status.REVIEW and "open_entries" not in r.data and "App Link" not in r.summary, r.summary
