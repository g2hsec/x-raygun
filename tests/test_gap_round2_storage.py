"""저장소·암호·네이티브·입력 검증 행의 두 번째 재검토 회귀.

취약으로 보고하던 무해한 코드(값을 지우는 저장, 이름뿐인 리터럴, PEM 머리글 처리, 파서의 구문 토큰)와 그 옆의 실제 노출을 짝으로 시험한다.
근거 있는 미발견으로 끝나던 코드(타입을 알 수 없는 난수, 루트 셸 라이브러리, 컬럼 이름 없는 INSERT)는 확인필요인지 본다.
코드·키·토큰·계정 값은 모두 지어낸 값이다.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import ITEMS, app, counted, grep_item
from tests.test_unproven_static import APP, PKG, android, is_proven, run, write_tree
from xraygun.checks import source_grep as sg
from xraygun.models import Status, Target

HEAD = "-----BEGIN PRIVATE KEY-----"
BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7mango00fake11"
PEM_CODE = "[본문 없는 PEM 개인키 머리글"
NAME_ONLY = "[이름 형태의 시크릿 리터럴]"
NO_COLUMNS = "[SQL 초기 데이터의 계정 테이블 값 (컬럼 이름 없음)]"
DOUBLE_QUOTED = "[SQL 초기 데이터의 비밀번호·토큰 컬럼 리터럴 (큰따옴표)]"
UNTYPED_RANDOM = "[SecureRandom 으로 확인되지 않는 객체의 난수 생성 호출]"
ROOT_SHELL = "[변수로 구성한 루트 셸 명령 실행 (libsu·libsuperuser·RootTools)]"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def cases(text: str) -> list[tuple[str, str]]:
    """'언어 코드' 줄 목록. 코드의 ⏎ 는 줄바꿈이다."""
    return [tuple(line.split(" ", 1)) for line in text.strip().splitlines()]


def check(tmp_path: Path, iid: str, kind: str, code: str, name: str = "source.grep"):
    """코드 한 조각을 앱 클래스(java·cls·kt), iOS 소스(swift·objc) 또는 지정한 경로의 파일로 두고 항목의 행을 실행한다."""
    code = code.replace("⏎", "\n")
    params = counted(next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == name))
    if kind in ("swift", "objc"):
        files = {"App/Box.swift": f"import Foundation\nfunc save() {{\n    {code}\n}}\n"} if kind == "swift" else {"App/Box.m": f"- (void)save {{\n    {code}\n}}\n"}
        return run(name, Target(platform="ios", source_dir=str(write_tree(tmp_path / "src", files))), params, item=iid)
    files = {"java": {f"{APP}/Box.java": f"package {PKG};\n\npublic class Box {{\n    void save(View v) {{\n        {code}\n    }}\n}}\n"},
             "cls": {f"{APP}/Box.java": f"package {PKG};\n\npublic class Box {{\n    {code}\n}}\n"},
             "kt": {f"{APP}/Box.kt": f"package {PKG}\n\nfun save(v: View) {{\n    {code}\n}}\n"}}.get(kind, {kind: code + "\n"})
    return run(name, android(write_tree(tmp_path / "jadx", app(files))), params, item=iid)


def harmless(result, iid: str) -> bool:
    """취약도 근거 있는 양호도 아닌지. 양호는 행이 support_only 라 보조 근거까지만 인정될 때 허용한다."""
    alone = next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep").get("support_only") is not True
    return result.status == Status.REVIEW or result.status == Status.PASS and not (alone and is_proven(result))


def shown(result, label: str) -> bool:
    return any(e.startswith(label) for e in result.evidence)


# --- STORAGE-01: 값을 지우는 저장 -------------------------------------------------------------------------

CLEARED = r'''
java edit.putString("access_token", null);
java edit.putString("access_token", "");
java edit.putString("access_token", (String) null).apply();
java edit.putString("access_token",⏎            null);
java edit.putString("password", "").putString("nick", nick);
java edit.putStringSet("access_token", Collections.emptySet());
java values.put("password", "");
java values.put("password", (String) null);
kt edit.putString("token", null)
kt edit.putString("token", "").apply()
kt prefs.edit()⏎        .putString("token", null)⏎        .apply()
kt it[stringPreferencesKey("token")] = ""
kt it.remove(stringPreferencesKey("token"))
swift UserDefaults.standard.set(nil, forKey: "access_token")
swift UserDefaults.standard.set("", forKey: "access_token")
'''
STORED = r'''
java edit.putString("access_token", str);
java edit.putString("access_token", "" + str);
java edit.putString("access_token", null == str ? x : str);
java edit.putString("access_token", nullable);
java edit.putString("access_token", "").putString("password", str);
java edit.putString("access_token", "tok-mango-77");
java contentValues.put("password", str);
kt prefs.edit().putString("token", null).putString("password", pw).apply()
kt prefs.edit()⏎        .putString(⏎            "token",⏎            value⏎        )
kt it[stringPreferencesKey("token")] = v
kt it[stringPreferencesKey("token")] = "" + v
swift UserDefaults.standard.set(token, forKey: "access_token")
'''


@pytest.mark.parametrize("kind, code", cases(CLEARED))
def test_clearing_an_entry_is_not_a_stored_secret(tmp_path, kind, code):
    """null·빈 문자열을 쓰는 호출은 항목을 지울 뿐 저장되는 값이 없다."""
    result = check(tmp_path, "STORAGE-01", kind, code)
    assert harmless(result, "STORAGE-01"), (result.summary, result.evidence)


@pytest.mark.parametrize("kind, code", cases(STORED))
def test_a_stored_secret_stays_vulnerable(tmp_path, kind, code):
    """값이 있는 저장은 같은 문장에 지우는 호출이 있거나 줄이 나뉘어도 취약이다."""
    assert check(tmp_path, "STORAGE-01", kind, code).status == Status.FAIL


def test_a_constant_key_with_a_joined_value_is_reviewed(tmp_path):
    """상수 키에 빈 문자열을 이어 붙인 값은 지우는 호출이 아니다."""
    edit = "SharedPreferences.Editor edit = p.edit(); "
    assert check(tmp_path / "a", "STORAGE-01", "java", edit + 'edit.putString(KEY_TOKEN, "" + str);').status == Status.REVIEW
    cleared = check(tmp_path / "b", "STORAGE-01", "java", edit + 'edit.putString(KEY_TOKEN, "");')
    assert harmless(cleared, "STORAGE-01"), (cleared.summary, cleared.evidence)


# --- STORAGE-06: 이름뿐인 리터럴 --------------------------------------------------------------------------

NAMES = r'''
cls static final String KEY_PASSWORD = "password";
cls static final String PREF_TOKEN = "token";
cls static final String PREF_ACCESS_TOKEN = "access_token";
cls public static final String EXTRA_PASSWORD = "extra_password";
cls public static final String PARAM_PASSWORD = "userPassword";
cls public static final String COLUMN_PASSWORD = "user_password";
cls public static final String GRANT_PASSWORD = "password";
cls String labelPassword = "Password";
cls String hintPassword = "enter password";
cls String labelPassword = "비밀번호를 입력하세요";
cls String password = "@string/password";
cls String password = "%s";
cls String password = "null";
cls String password = "********";
cls String password = "${password}";
cls String password = "REPLACE_ME";
kt const val ACCESS_TOKEN = "access_token"
kt password = currentInput
res/values/strings.xml <resources><string name="access_token">access_token_label</string></resources>
assets/a.properties password=${DB_PASSWORD}
'''
AMBIGUOUS = r'''
cls String password = "password";
assets/a.properties password=password
'''
LITERALS = r'''
cls String password = "admin123";
cls String password = "password123";
cls String password = "letmein";
cls String password = "supersecret";
cls String KEY_PASSWORD = "changeit";
cls String PREF_PASSWORD = "hunter2!";
cls String PASSWORD = "admin:password";
cls String dbPassword = "my_password_2024";
cls String secretKey = "my-secret-key";
cls String apiKey = "api_key_4f9c2e81ab";
kt val password: String = "Mango!77"
swift let password = "admin123"
objc NSString *password = @"Mango!77";
assets/a.properties password=S3cretValue
assets/a.yml password: letmein99
'''


@pytest.mark.parametrize("kind, code", cases(NAMES))
def test_a_literal_that_only_names_a_field_is_not_a_credential(tmp_path, kind, code):
    """저장 키·열 이름·화면 문구·자리표시는 자격증명의 값이 아니다."""
    result = check(tmp_path, "STORAGE-06", kind, code)
    assert harmless(result, "STORAGE-06"), (result.summary, result.evidence)


@pytest.mark.parametrize("kind, code", cases(AMBIGUOUS))
def test_a_name_shaped_value_without_a_label_is_reviewed(tmp_path, kind, code):
    """이름표가 없는 변수의 "password" 는 약한 비밀번호일 수도 있으므로 확인필요로 남긴다."""
    result = check(tmp_path, "STORAGE-06", kind, code)
    assert result.status == Status.REVIEW and shown(result, NAME_ONLY[:-1]), (result.summary, result.evidence)


@pytest.mark.parametrize("kind, code", cases(LITERALS))
def test_a_real_literal_stays_vulnerable(tmp_path, kind, code):
    """약한 비밀번호와 이름표가 붙은 변수의 실제 값은 계속 취약이다."""
    assert check(tmp_path, "STORAGE-06", kind, code).status == Status.FAIL


def test_a_key_constant_named_like_itself_is_not_key_material(tmp_path):
    """STORAGE-04 는 상수의 이름만으로 단정하지 않는다. 실제 키 문자열은 STORAGE-06 의 secrets.scan 이 취약으로 본다."""
    named = check(tmp_path / "a", "STORAGE-04", "cls", 'static final String MASTER_KEY = "_master_key_";')
    assert named.status == Status.REVIEW and shown(named, "[이름 형태의 키 상수]"), (named.summary, named.evidence)
    real = 'static final String AES_KEY = "0123456789abcdef";'
    assert shown(check(tmp_path / "b", "STORAGE-04", "cls", real), "[키 이름의 문자열 상수 (키 값인지 확인)]")
    assert check(tmp_path / "c", "STORAGE-06", "cls", real, "secrets.scan").status == Status.FAIL


# --- STORAGE-04·05·06: PEM 머리글을 지우거나 비교하는 코드 ---------------------------------------------------

HEADER_CODE = r'''
java String k = key.replace("HEAD", "");
java if (s.startsWith("HEAD")) { x(); }
java return s.startsWith("HEAD");
java String a = s.replaceAll("HEAD|-----END PRIVATE KEY-----|\\s", "");
java String a = s.replaceAll("HEAD\\s*", "");
kt val k = pem.removePrefix("HEAD")
kt val k = pem.replace(oldValue = "HEAD", newValue = "")
swift let k = pem.replacingOccurrences(of: "HEAD", with: "")
swift return s.hasPrefix("HEAD")
objc NSString *k = [pem stringByReplacingOccurrencesOfString:@"HEAD" withString:@""];
objc return [pem hasPrefix:@"HEAD"];
java sb.append("HEAD\n").append(b64);
'''
KEY_BLOCKS = r'''
java String k = "HEAD\nBODY";
java String k = "HEAD" + "BODY";
java return s.contains("HEAD\nBODY");
java sb.append("HEAD\n").append("BODY");
swift let k = "HEAD\nBODY"
objc NSString *k = @"HEAD\nBODY";
assets/k.txt HEAD⏎BODY⏎-----END PRIVATE KEY-----
'''


def pem(code: str) -> str:
    return code.replace("HEAD", HEAD).replace("BODY", BODY)


@pytest.mark.parametrize("kind, code", cases(HEADER_CODE))
def test_code_that_handles_a_pem_header_is_not_a_key(tmp_path, kind, code):
    """머리글을 지우거나 비교하는 코드와 다른 곳의 값에 머리글을 붙이는 코드에는 키가 없다. STORAGE-04 는 키의 출처를 확인하도록 확인필요로 둔다."""
    kept = check(tmp_path / "a", "STORAGE-04", kind, pem(code))
    assert kept.status == Status.REVIEW and shown(kept, PEM_CODE), (kept.summary, kept.evidence)
    assert check(tmp_path / "b", "STORAGE-05", kind, pem(code)).status != Status.FAIL
    for name in ("source.grep", "secrets.scan"):
        found = check(tmp_path / name, "STORAGE-06", kind, pem(code), name)
        assert harmless(found, "STORAGE-06"), (name, found.summary, found.evidence)


@pytest.mark.parametrize("kind, code", cases(KEY_BLOCKS))
def test_a_pem_block_stays_vulnerable(tmp_path, kind, code):
    """본문이 이어지는 머리글은 비교 호출 안에 있거나 나누어 적었어도 계속 취약이다."""
    for iid in ("STORAGE-04", "STORAGE-06"):
        assert check(tmp_path / iid, iid, kind, pem(code)).status == Status.FAIL, iid


# --- STORAGE-07: 파서의 구문 토큰과 Dart 로그 ----------------------------------------------------------------

SYNTAX_TOKENS = r'''
java Log.d(TAG, "tok " + parser.currentToken());
java Log.d(TAG, "tok " + jsonParser.nextToken());
java Log.d(TAG, "tok " + tokenizer.nextToken());
java Log.d(TAG, "tok " + lexer.peekToken());
java Log.d(TAG, "tok " + jp.getCurrentToken());
java Log.d(TAG, "tok " + lexer.nextToken().getText());
java System.out.println("tok " + parser.currentToken());
java Timber.d("tok %s", parser.currentToken());
java Log.d("Auth", "has token: " + hasToken);
kt Log.d(TAG, "tok ${parser.currentToken()}")
swift print("tok \(parser.currentToken)")
'''
AUTH_TOKENS = r'''
java Log.d("Auth", "tok " + session.currentToken());
java Log.d("Auth", "tok " + authManager.currentToken());
java Log.d("Auth", "tok " + parser.getAccessToken());
java Log.d(TAG, "tok " + jwtParser.currentToken());
java Log.d(TAG, "tok " + parser.currentToken() + " " + session.token);
java Log.d(TAG, "tok " + currentAccessToken);
java Log.d(TAG, "pw " + etPassword.getText());
kt Log.d(TAG, "tok ${parser.currentToken()} ${session.token}")
swift print("tok \(session.currentToken)")
lib/main.dart void a() { print("k $apiKey"); }
lib/main.dart void a() { print('k $authToken'); }
lib/main.dart void a() { debugPrint("k ${user.password}"); }
'''


@pytest.mark.parametrize("kind, code", cases(SYNTAX_TOKENS))
def test_a_parser_token_in_a_log_is_reviewed(tmp_path, kind, code):
    """파서·토크나이저가 읽는 중인 토큰은 인증 값이 아니다. 값을 남기는 로그이므로 확인필요로 남긴다."""
    result = check(tmp_path, "STORAGE-07", kind, code)
    assert result.status == Status.REVIEW, (result.summary, result.evidence)


@pytest.mark.parametrize("kind, code", cases(AUTH_TOKENS))
def test_an_auth_token_in_a_log_stays_vulnerable(tmp_path, kind, code):
    """세션·인증 객체의 토큰과 Dart 로그의 비밀 값은 취약이다. .dart 는 규칙에 있으면서 읽지 않던 확장자이다."""
    assert check(tmp_path, "STORAGE-07", kind, code).status == Status.FAIL


@pytest.mark.parametrize("code, reason", [('void a() { print("started"); }', "행의 패턴이 Dart 문법 미포함"), ('// print("k $token");', "주석")])
def test_reading_dart_never_proves_a_clean_log(tmp_path, code, reason):
    """Dart 전용 로그 API 는 패턴에 없으므로 .dart 를 읽은 미발견은 근거가 아니고, 주석의 호출은 배포되지 않는다."""
    result = check(tmp_path, "STORAGE-07", "lib/main.dart", code)
    assert result.status == Status.REVIEW and any(reason in e for e in result.evidence), (result.summary, result.evidence)


# --- STORAGE-06: 컬럼 이름 없는 INSERT 와 큰따옴표 값 ----------------------------------------------------------

SEEDED = r'''
java db.execSQL("INSERT INTO users VALUES (1, 'admin', 'letmein')");
java db.execSQL("INSERT INTO users VALUES (1, \"admin\", \"letmein\")");
java db.execSQL("INSERT OR REPLACE INTO user_accounts VALUES (null, 'admin', 'letmein');");
java db.execSQL("insert into login values('admin','letmein')");
java db.execSQL("INSERT INTO " + TABLE_USERS + " VALUES (1, 'admin', 'letmein')");
java db.execSQL("INSERT INTO users VALUES ('" + name + "', 'letmein')");
assets/seed.sql INSERT INTO credentials VALUES (1, "admin", "letmein");
assets/seed.sql INSERT INTO [users] VALUES⏎(1, 'admin', 'letmein'),⏎(2, 'bob', 'mango77');
'''
NOT_SEEDED = r'''
java db.execSQL("INSERT INTO users VALUES (?, ?, ?)", args);
java db.execSQL("INSERT INTO users VALUES ('" + name + "', '" + pw + "')");
java db.execSQL("INSERT INTO users VALUES (1, 2, 3)");
java db.execSQL("INSERT INTO users VALUES (1, '', NULL)");
java db.execSQL("INSERT INTO products VALUES (1, 'apple', 'red')");
java db.execSQL("INSERT INTO user_guide VALUES (1, 'apple', 'red')");
java db.execSQL("INSERT INTO authors VALUES (1, 'kim')");
java db.execSQL("INSERT INTO users (id, password) VALUES (1, \"" + pw + "\")");
'''


@pytest.mark.parametrize("kind, code", cases(SEEDED))
def test_an_account_row_without_column_names_is_reviewed(tmp_path, kind, code):
    """어느 값이 비밀번호인지 알 수 없으므로 취약이 아니라 확인필요이다."""
    result = check(tmp_path, "STORAGE-06", kind, code)
    assert result.status == Status.REVIEW and shown(result, NO_COLUMNS), (result.summary, result.evidence)


@pytest.mark.parametrize("kind, code", cases(NOT_SEEDED))
def test_other_rows_are_not_reported(tmp_path, kind, code):
    """바인딩·변수로 채우는 행, 문자열이 없는 행, 계정이 아닌 테이블은 대상이 아니다."""
    result = check(tmp_path, "STORAGE-06", kind, code)
    assert not shown(result, NO_COLUMNS) and not shown(result, DOUBLE_QUOTED) and result.status != Status.FAIL, result.evidence


def test_a_double_quoted_password_column_is_reviewed(tmp_path):
    """SQLite 는 큰따옴표 값을 문자열로 받는다. 작은따옴표로 적은 비밀번호 컬럼은 계속 취약이다."""
    for i, (kind, code) in enumerate((("assets/seed.sql", 'INSERT INTO users (id, name, password) VALUES (1, "bob", "letmein");'),
                                      ("java", 'db.execSQL("INSERT INTO users (id, password) VALUES (1, \\"letmein\\")");'))):
        result = check(tmp_path / str(i), "STORAGE-06", kind, code)
        assert result.status == Status.REVIEW and shown(result, DOUBLE_QUOTED), (result.summary, result.evidence)
    assert check(tmp_path / "s", "STORAGE-06", "assets/seed.sql", "INSERT INTO users (id, password) VALUES (1, 'letmein');").status == Status.FAIL


# --- CRYPTO-08: 타입이 드러나지 않는 난수 ----------------------------------------------------------------------

UNTYPED = r'''
java int a = ((Rng) rng).nextInt(10);
java int[] a = rnd.ints(6, 0, 10).toArray();
java int a = this.rng.nextInt(10);
java byte[] b = new byte[8]; holder.rng.nextBytes(b);
java int a = new Rng(seed).nextInt(10);
java double a = r.nextDouble();
java int a = ((SecureRandom) x).nextInt(5) + ((Rng) y).nextInt(5);
kt val a = (rng as Rng).nextInt(10)
kt val a = Rng.INSTANCE.nextInt(5)
'''
TYPED = r'''
java SecureRandom rnd = new SecureRandom(); int[] a = rnd.ints(6, 0, 10).toArray();
java int a = new SecureRandom().nextInt(10);
java int a = ((SecureRandom) r).nextInt(10);
java int a = ((java.security.SecureRandom) r).nextInt(10);
java int a = SecureRandom.getInstanceStrong().nextInt(10);
java int a = scanner.nextInt(16);
java int a = ((JsonReader) x).nextInt();
java JsonReader aVar = open(); int a = aVar.nextInt();
java Object a = it.next(); String t = tokenizer.nextToken();
java int a = Points.ints(3);
kt val i = list.iterator(); val x = i.nextInt()
kt val a = (secure as SecureRandom).nextInt(5)
'''


@pytest.mark.parametrize("kind, code", cases(UNTYPED))
def test_a_random_call_on_an_unknown_type_is_reviewed(tmp_path, kind, code):
    """Random 타입 이름이 파일에 없어도 난수를 만드는 호출이다. 생성기를 모르므로 미발견의 근거로 쓰지 않는다."""
    result = check(tmp_path, "CRYPTO-08", kind, code)
    assert result.status == Status.REVIEW and shown(result, UNTYPED_RANDOM), (result.summary, result.evidence)


@pytest.mark.parametrize("kind, code", cases(TYPED))
def test_secure_random_and_readers_are_not_reported(tmp_path, kind, code):
    """SecureRandom 의 호출과 이름이 같은 리더·반복자의 호출은 대상이 아니다."""
    assert is_proven(check(tmp_path, "CRYPTO-08", kind, code))


# --- CODE-12: 루트 셸 라이브러리 -----------------------------------------------------------------------------

SHELL_VARIABLE = r'''
java Shell.cmd("rm " + host).exec();
java Shell.cmd("ls", cmd).exec();
java Shell.su(cmd).exec();
java Shell.SU.run("rm " + host);
java Shell.SU.run(new String[]{"id", cmd});
java Shell.Pool.SU.run(cmd);
java Shell.run("su", cmds, null, true);
java Shell.getShell().newJob().add("rm " + host).exec();
java RootTools.getShell(true).add(new Command(0, "rm " + host));
java RootShell.getShell(true).add(new Command(0, false, cmd));
java RootTools.sendShell("rm " + host, 100);
java new Shell.Builder().useSU().addCommand(cmd).open();
kt Shell.cmd("rm $host").exec()
kt Shell.SU.run("rm ${a.host}")
'''
SHELL_CONSTANT = r'''
java Shell.cmd("ls -l", "id").exec();
java Shell.cmd(CMD_ID).exec();
java Shell.SU.run("id");
java Shell.SU.run(new String[]{"id", "ls"});
java Shell.Pool.SU.run("id");
java Shell.run("su", new String[]{"id"}, null, true);
java RootTools.getShell(true).add(new Command(0, "id"));
java Shell.cmd(getResources().openRawResource(R.raw.x)).exec();
java Shell.isAppGrantedRoot(); Shell.SU.available(); RootTools.findBinary(name);
java Shell shell = new Shell(display); shell.open(name);
java CommandLine a = new Command(name, args);
kt Shell.cmd("ls $DATA_DIR").exec()
'''


@pytest.mark.parametrize("kind, code", cases(SHELL_VARIABLE))
def test_a_root_shell_command_with_a_variable_is_reviewed(tmp_path, kind, code):
    """Runtime.exec 를 라이브러리가 대신 부를 뿐 앱이 만든 명령이 셸에서 실행된다."""
    result = check(tmp_path, "CODE-12", kind, code)
    assert result.status == Status.REVIEW and shown(result, ROOT_SHELL), (result.summary, result.evidence)


@pytest.mark.parametrize("kind, code", cases(SHELL_CONSTANT))
def test_a_constant_root_shell_command_is_not_reported(tmp_path, kind, code):
    """고정 명령과 셸 상태 확인은 입력 검증의 대상이 아니다."""
    assert is_proven(check(tmp_path, "CODE-12", kind, code))


# --- CODE-06: APK 만 있는 대상 --------------------------------------------------------------------------------

def test_the_build_flag_row_is_true_for_an_apk_only_target(tmp_path):
    """디컴파일 결과에는 빌드 설정 파일이 없는 것이 정상이다. 플래그가 없다고 적지 않고 산출물 점검 결과로 판정하게 한다."""
    result = grep_item(tmp_path, "CODE-06", {})
    assert result.status == Status.REVIEW, result.summary
    assert "소스 프로젝트의 빌드 설정 파일에서" in result.summary and "파일 0개" in result.summary, result.summary
    assert "빌드 산출물 점검 결과로 판정" in result.summary and "플래그 없음" not in result.summary, result.summary


def test_the_build_flag_row_still_reads_a_source_project(tmp_path):
    """소스 프로젝트가 있으면 비활성화 플래그를 찾고, 없으면 산출물 점검으로 넘긴다."""
    build = "app/src/main/cpp/CMakeLists.txt"
    found = grep_item(tmp_path / "a", "CODE-06", {build: 'set(CMAKE_C_FLAGS "-fno-stack-protector")\n'})
    assert found.status == Status.REVIEW and any("-fno-stack-protector" in e for e in found.evidence), found.evidence
    clean = grep_item(tmp_path / "b", "CODE-06", {build: "add_library(a SHARED a.c)\n"})
    assert clean.status == Status.REVIEW and "파일 0개" not in clean.summary and "ios.binary_protections" in clean.summary, clean.summary


def test_a_code_row_without_files_still_asks_for_the_source_dir(tmp_path):
    """앱 코드를 읽는 행이 읽은 파일이 없으면 여전히 입력 경로를 확인하게 한다."""
    root = write_tree(tmp_path / "jadx", app({}))
    result = run("source.grep", android(root), {"patterns": [{"regex": "zz", "desc": "x"}], "exts": [".swift"]})
    assert result.status == Status.REVIEW and "점검 조건에 맞는 파일 0개 → source_dir·확장자·제외 조건 확인" in result.summary, result.summary


# --- 처리 시간 ------------------------------------------------------------------------------------------------

LINE = 16000
STREAM = 'FileOutputStream o = new FileOutputStream(f); String password = "'
SLOW_LINE = {
    "STORAGE-01": ['String password = "', 'edit.putString("token", '],
    "STORAGE-04": ["-----BEGIN ", 'static final String KEY_'],
    "STORAGE-06": ["INSERT INTO users VALUES ('a',", 'KEY_PASSWORD = "', HEAD],
    "STORAGE-07": ['Log.d(TAG, "tok" + parser.', 'print("${a.'],
    "CRYPTO-08": ["((a) b)", "r.ints(", "a_a_a_"],
    "CODE-12": ['Shell.cmd("a" + ', 'new Command(0, "a", '],
}


def timed(tmp_path: Path, iid: str, text: str) -> float:
    root = write_tree(tmp_path, app({f"{APP}/Big.java": text}))
    params = next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep")
    began = time.perf_counter()
    run("source.grep", android(root), params, item=iid)
    return time.perf_counter() - began


@pytest.mark.parametrize("iid, unit", [(iid, unit) for iid, units in SLOW_LINE.items() for unit in units])
def test_repeated_code_on_one_line_stays_fast(tmp_path, iid, unit):
    """16 KB 한 줄의 반복 코드. 상한은 느린 시험 환경을 고려했다."""
    assert timed(tmp_path, iid, (unit * (LINE // len(unit) + 1))[:LINE]) < 0.8


@pytest.mark.parametrize("head, unit, limit", [(STREAM + "\n", 'String password = "' * 4 + "\n", 0.9), ("", STREAM + "\n", 0.7)],
                         ids=["한 스트림과 반복 대입", "줄마다 스트림"])
def test_the_stream_search_skips_assignments_without_a_write(tmp_path, head, unit, limit):
    """100 KB 파일. 스트림에 쓰는 문장이 뒤에 없어도 대입마다 블록을 다시 읽어 1.4초가 걸렸다."""
    assert timed(tmp_path, "STORAGE-01", head + unit * (100_000 // len(unit))) < limit


def test_a_secret_written_to_a_stream_is_still_reviewed(tmp_path):
    """앞질러 거르는 조건을 더해도 스트림에 쓰는 비밀번호는 그대로 찾는다."""
    code = 'FileOutputStream o = openFileOutput("a.txt", 0); o.write(password.getBytes()); o.close();'
    result = check(tmp_path, "STORAGE-01", "java", code)
    assert result.status == Status.REVIEW and shown(result, "[비밀번호·토큰 이름의 값을 쓰는 파일 출력"), (result.summary, result.evidence)
