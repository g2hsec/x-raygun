"""source.grep 엔진의 네 번째 재검토 회귀.

- 저장 대상: 암호화 저장소에 저장하는 호출을 키 이름만으로 취약으로 보고하던 행 (patterns 원소의 origin)
- 확인 후보: 주석·시험 소스·데이터 파일에만 있는 review_patterns 일치가 흔적 없이 사라져 근거 있는 양호로 끝나던 경우
- 증적 위치: 매개변수 선언이 보여야 약점인 SQL 호출의 증적이 호출이 아니라 선언 줄이던 경우 (그룹 use)
- 로그 래퍼: 본문이 점검한 코드에 없는 클래스에 비밀번호를 넘기는 호출 (unseen_class)

각 항목은 잘못되던 경우와 상태가 그대로여야 하는 이웃 경우를 함께 시험한다. 코드·이름·값은 모두 지어낸 값이다.
"""
from __future__ import annotations

import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from scripts import validate_checklist as vc
from tests.test_api_families import ITEMS, app, grep_item, j, k
from tests.test_gap_round3_code import verdict
from tests.test_unproven_static import APP, PKG, android, is_proven, run, write_tree
from xraygun.checks import source_grep as sg
from xraygun.checks import value_origin

ENC = 'EncryptedSharedPreferences.create(c, "s", key, KeyScheme.A, ValueScheme.B)'
PLAIN = 'c.getSharedPreferences("s", 0)'
PUT = 'putString("access_token", t)'
FIELD = "  private SharedPreferences prefs;\n"
SAVE = f"  void save(String t) {{ this.prefs.edit().{PUT}.apply(); }}"
KSAVE = f"  fun save(t: String) {{ prefs.edit().{PUT}.apply() }}\n}}"
PROVIDER = j(f"  static SharedPreferences open(Context c) {{ return {ENC}; }}", cls="Provider")


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def grep(tmp_path: Path, files: dict[str, str], **params):
    return run("source.grep", android(write_tree(tmp_path / "jadx", app(files))), params)


def shown(result, start: str) -> list[str]:
    return [e for e in result.evidence if e.startswith(start)]


# --- 1. 저장 대상이 만들어진 곳 -------------------------------------------------------------------------

def set_in_constructor(store: str) -> str:
    return FIELD + f"  Box(Context c) {{ this.prefs = {store}; }}\n"


GUARDED = [
    ("생성자에서 만든 필드", j(set_in_constructor(ENC) + SAVE)),
    ("저장 메서드 뒤의 생성자", j(FIELD + SAVE + f"\n  Box(Context c) {{ this.prefs = {ENC}; }}")),
    ("jadx 의 지역 변수를 거친 필드", j(FIELD + f"  Box(Context c) {{\n    SharedPreferences create = {ENC};\n    this.prefs = create;\n  }}\n" + SAVE)),
    ("Editor 변수", j(set_in_constructor(ENC) + f"  void save(String t) {{\n    SharedPreferences.Editor e = this.prefs.edit();\n    e.{PUT};\n    e.apply();\n  }}")),
    ("Editor 필드", j(FIELD + f"  private SharedPreferences.Editor editor;\n  Box(Context c) {{\n    this.prefs = {ENC};\n    this.editor = this.prefs.edit();\n  }}\n"
                      f"  void save(String t) {{ this.editor.{PUT}; }}")),
    ("여러 줄 호출", j(FIELD + f"  Box(Context c) {{\n    this.prefs = EncryptedSharedPreferences\n        .create(c, \"s\", k);\n  }}\n"
                    f"  void save(String t) {{\n    this.prefs\n        .edit()\n        .{PUT}\n        .apply();\n  }}")),
    ("같은 파일의 메서드", j(f"  static SharedPreferences b(Context c) {{\n    try {{\n      return {ENC};\n    }} catch (Exception e) {{\n      throw new RuntimeException(e);\n    }}\n  }}\n"
                       f"  void save(Context c, String t) {{ b(c).edit().{PUT}.apply(); }}")),
    ("암호화 실패 시 평문", j(FIELD + f"  Box(Context c) {{ if (x) {{ this.prefs = {ENC}; }} else {{ this.prefs = {PLAIN}; }} }}\n" + SAVE)),
    ("내부 클래스의 바깥 필드", j(set_in_constructor(ENC) + f"  void save(final String t) {{\n    run(new Runnable() {{\n      public void run() {{ Box.this.prefs.edit().{PUT}.apply(); }}\n    }});\n  }}")),
    ("둘 다 쓰는 파일의 암호화 저장소", j(f"  void save(Context c, String t) {{\n    SharedPreferences old = {PLAIN};\n    SharedPreferences sealed = {ENC};\n    sealed.edit().{PUT}.apply();\n  }}")),
    ("이름이 같은 다른 메서드의 변수", j(f"  void a(Context c, String t) {{\n    SharedPreferences p = {PLAIN};\n    p.edit().putString(\"theme\", t).apply();\n  }}\n"
                               f"  void b(Context c, String t) {{\n    SharedPreferences p = {ENC};\n    p.edit().{PUT}.apply();\n  }}")),
    ("Kotlin val", k(f"class Box(c: Context) {{\n  private val prefs = {ENC}\n" + KSAVE)),
    ("Kotlin by lazy 와 edit 람다", k(f"class Box(c: Context) {{\n  private val prefs: SharedPreferences by lazy {{\n    {ENC}\n  }}\n  fun save(t: String) {{\n    prefs.edit {{\n      {PUT}\n    }}\n  }}\n}}")),
    ("Kotlin with", k(f"class Box(c: Context) {{\n  private val prefs = {ENC}\n  fun save(t: String) {{\n    with(prefs.edit()) {{\n      {PUT}\n      apply()\n    }}\n  }}\n}}")),
    ("Kotlin getter", k(f"class Box(val c: Context) {{\n  private val prefs: SharedPreferences\n    get() = {ENC}\n" + KSAVE)),
    ("Kotlin companion 의 lateinit", k(f"class Box {{\n  companion object {{\n    private lateinit var prefs: SharedPreferences\n    fun init(c: Context) {{ prefs = {ENC} }}\n  }}\n" + KSAVE)),
    ("싱글턴이 채운 필드", j(f"  private static Box me;\n{FIELD}  static Box get(Context c) {{\n    me = new Box();\n    me.prefs = {ENC};\n    return me;\n  }}\n" + SAVE)),
    ("파일 안의 다른 클래스", j(f"  void save(String t) {{ Holder.store.edit().{PUT}.apply(); }}\n  static class Holder {{\n    static SharedPreferences store;\n    static void init(Context c) {{ store = {ENC}; }}\n  }}")),
    ("Kotlin 지역 변수가 평문 필드를 가림", k(f"class Box(c: Context) {{\n  private val prefs = {PLAIN}\n  fun save(t: String) {{\n    val prefs = {ENC}\n    prefs.edit().{PUT}.apply()\n  }}\n}}")),
]


@pytest.mark.parametrize("files", [c[1] for c in GUARDED], ids=[c[0] for c in GUARDED])
def test_saving_to_an_encrypted_store_of_the_file_is_review(tmp_path, files):
    """키 이름이 토큰이어도 암호화 저장소에 저장하면 취약이 아니다. 뺀 호출은 증적에 남는다."""
    result = grep_item(tmp_path, "STORAGE-01", files)
    assert result.status == "review" and result.data["doubt_hits"] == 1, (result.status, result.summary, result.evidence)
    assert any("access_token" in e for e in shown(result, "취약 근거에서 제외 (대상이 암호화 저장소): [SharedPreferences 민감 키 저장]")), result.evidence


PLAIN_STORES = [
    ("생성자에서 만든 필드", j(set_in_constructor(PLAIN) + SAVE)),
    ("기본 설정 파일", j(set_in_constructor("PreferenceManager.getDefaultSharedPreferences(c)") + SAVE)),
    ("액티비티의 getPreferences", j(f"  void save(String t) {{\n    SharedPreferences p = getPreferences(0);\n    p.edit().{PUT}.apply();\n  }}")),
    ("Editor 변수", j(set_in_constructor(PLAIN) + f"  void save(String t) {{\n    SharedPreferences.Editor e = this.prefs.edit();\n    e.{PUT};\n    e.apply();\n  }}")),
    ("같은 파일의 메서드", j(f"  private SharedPreferences open() {{ return this.c.getSharedPreferences(\"s\", 0); }}\n  void save(String t) {{ open().edit().{PUT}.apply(); }}")),
    ("안전해 보이는 파일 이름", j(set_in_constructor('c.getSharedPreferences(SECURE_PREFS, 0)') + SAVE)),
    ("둘 다 쓰는 파일의 평문 저장소", j(f"  void save(Context c, String t) {{\n    SharedPreferences old = {PLAIN};\n    SharedPreferences sealed = {ENC};\n    old.edit().{PUT}.apply();\n  }}")),
    ("이름이 같은 다른 메서드의 변수", j(f"  void a(Context c, String t) {{\n    SharedPreferences p = {PLAIN};\n    p.edit().{PUT}.apply();\n  }}\n"
                               f"  void b(Context c, String t) {{\n    SharedPreferences p = {ENC};\n    p.edit().putString(\"theme\", t).apply();\n  }}")),
    ("값만 암호화 저장소에서 읽음", j(f"  private SharedPreferences hidden = {ENC};\n  void save(Context c) {{ {PLAIN}.edit().putString(\"access_token\", this.hidden.getString(\"a\", \"\")).apply(); }}")),
    ("싱글턴이 채운 필드", j(f"  private static Box me;\n{FIELD}  static Box get(Context c) {{\n    me = new Box();\n    me.prefs = {PLAIN};\n    return me;\n  }}\n" + SAVE)),
    ("파일 안의 다른 클래스", j(f"  void save(String t) {{ Holder.store.edit().{PUT}.apply(); }}\n  static class Holder {{\n    static SharedPreferences store;\n    static void init(Context c) {{ store = {PLAIN}; }}\n  }}")),
    ("Kotlin companion 의 lateinit", k(f"class Box {{\n  companion object {{\n    private lateinit var prefs: SharedPreferences\n    fun init(c: Context) {{ prefs = {PLAIN} }}\n  }}\n" + KSAVE)),
    ("Kotlin by lazy 와 edit 람다", k(f"class Box(c: Context) {{\n  private val prefs: SharedPreferences by lazy {{\n    {PLAIN}\n  }}\n  fun save(t: String) {{\n    prefs.edit {{\n      {PUT}\n    }}\n  }}\n}}")),
    ("Kotlin 의 다른 필드가 암호화", k(f"class Box(c: Context) {{\n  private val prefs = {PLAIN}\n  private val sealed = {ENC}\n" + KSAVE)),
    ("Kotlin 의 이름 붙은 인자", k(f"class Box(c: Context) {{\n  private val prefs = {PLAIN}\n  val other = Store(prefs = {ENC})\n" + KSAVE)),
]


@pytest.mark.parametrize("files", [c[1] for c in PLAIN_STORES], ids=[c[0] for c in PLAIN_STORES])
def test_saving_to_a_plain_store_stays_a_weakness(tmp_path, files):
    """대조군: 앱의 다른 곳에 암호화 저장소가 있어도 평문 설정 파일에 저장하는 호출은 취약이다."""
    result = grep_item(tmp_path, "STORAGE-01", {**files, **PROVIDER})
    assert result.status == "fail" and result.data["counts"] == {"SharedPreferences 민감 키 저장": 1}, (result.status, result.summary)
    assert any("access_token" in e for e in shown(result, "[SharedPreferences 민감 키 저장]")), result.evidence


INJECTED = [
    ("생성자 주입", j(FIELD + "  @Inject Box(SharedPreferences prefs) { this.prefs = prefs; }\n" + SAVE)),
    ("다른 클래스가 제공", j(f"  void save(Context c, String t) {{ Provider.open(c).edit().{PUT}.apply(); }}")),
    ("다른 객체의 필드", j(set_in_constructor(PLAIN) + f"  void save(App app, String t) {{ app.prefs.edit().{PUT}.apply(); }}")),
    ("Kotlin 주 생성자", k(f"class Box @Inject constructor(private val prefs: SharedPreferences) {{\n" + KSAVE)),
]


@pytest.mark.parametrize("files", [c[1] for c in INJECTED], ids=[c[0] for c in INJECTED])
def test_a_store_made_elsewhere_depends_on_the_stores_of_the_app(tmp_path, files):
    """저장소를 만든 곳이 파일에 없으면 앱 코드가 암호화 저장소를 만들 때만 확인필요이고, 만드는 위치가 증적에 남는다."""
    result = grep_item(tmp_path / "a", "STORAGE-01", {**files, **PROVIDER})
    assert result.status == "review" and "access_token" in shown(result, "취약 근거에서 제외 (대상의 출처 미확인, 앱에 암호화 저장소 사용)")[0], result.evidence
    assert shown(result, f"암호화 저장소 사용 위치: {APP}/Provider.java:4: "), result.evidence
    assert grep_item(tmp_path / "b", "STORAGE-01", files).status == "fail"


@pytest.mark.parametrize("rel, code", [
    ("sources/com/google/firebase/x/V.java", f"package com.google.firebase.x;\nclass V {{ Object a(Context c) {{ return {ENC}; }} }}\n"),
    (f"src/test/java/{PKG.replace('.', '/')}/VTest.java", f"package {PKG};\nclass VTest {{ Object a(Context c) {{ return {ENC}; }} }}\n"),
    (f"{APP}/V.java", f"package {PKG};\nclass V {{\n  // Object x = {ENC};\n  String s = \"EncryptedSharedPreferences.create(\";\n}}\n"),
], ids=["라이브러리", "시험 소스", "주석과 문자열"])
def test_an_encrypted_store_outside_the_running_app_code_does_not_excuse_a_save(tmp_path, rel, code):
    assert grep_item(tmp_path, "STORAGE-01", {**INJECTED[0][1], rel: code}).status == "fail"


def in_box(body: str) -> dict[str, str]:
    return k(f"class Box(c: Context) {{\n{body}\n}}")


TWO_CLASSES = ("  static class Open {{ static SharedPreferences store; static void init(Context c) {{ store = {0}; }} static SharedPreferences get(Context c) {{ return {0}; }} }}\n"
               "  static class Shut {{ static SharedPreferences store; static void init(Context c) {{ store = {1}; }} static SharedPreferences get(Context c) {{ return {1}; }} }}\n")
OTHER = {PLAIN: ENC, ENC: PLAIN}
FORMS = [
    ("Kotlin run", lambda s: in_box(f"  private val prefs = {s}\n  fun save(t: String) {{\n    prefs.run {{\n      edit().{PUT}.apply()\n    }}\n  }}")),
    ("Kotlin with 와 edit", lambda s: in_box(f"  private val prefs = {s}\n  fun save(t: String) = with(prefs) {{ edit().{PUT}.apply() }}")),
    ("Kotlin 확장 속성", lambda s: k(f"private val Context.prefs: SharedPreferences\n  get() = {s}\nfun save(c: Context, t: String) {{ c.prefs.edit().{PUT}.apply() }}")),
    ("Kotlin 확장 속성의 this", lambda s: k(f"private val Context.prefs get() = {s}\nclass Main : Activity() {{\n  fun save(t: String) {{ prefs.edit {{ {PUT} }} }}\n}}")),
    ("jadx 의 접근 메서드", lambda s: j(set_in_constructor(s) + "  static SharedPreferences access$getPrefs$p(Box box) { return box.prefs; }\n"
                                  f"  class Save implements Runnable {{\n    final Box this$0;\n    public void run() {{ Box.access$getPrefs$p(this.this$0).edit().{PUT}.apply(); }}\n  }}")),
    ("다른 클래스에도 있는 메서드 이름", lambda s: j(TWO_CLASSES.format(s, OTHER[s]) + f"  void save(Context c, String t) {{ Open.get(c).edit().{PUT}.apply(); }}")),
    ("다른 클래스에도 있는 필드 이름", lambda s: j(TWO_CLASSES.format(s, OTHER[s]) + f"  void save(String t) {{ Open.store.edit().{PUT}.apply(); }}")),
    ("형식이 파일의 클래스인 변수", lambda s: j(TWO_CLASSES.format(s, OTHER[s]).replace("static SharedPreferences store", "SharedPreferences store") + f"  void save(Open o, String t) {{ o.store.edit().{PUT}.apply(); }}")),
    ("클래스마다 자신의 메서드", lambda s: j("".join(f"  static class S{n} {{ Context c; SharedPreferences open() {{ return {store}; }} void a(String t) {{ open().edit().{put}.apply(); }} }}\n"
                                          for n, (store, put) in enumerate([(s, PUT), (OTHER[s], 'putString("theme", t)')])))),
]


@pytest.mark.parametrize("form", [c[1] for c in FORMS], ids=[c[0] for c in FORMS])
def test_the_store_of_the_call_decides_in_every_form(tmp_path, form):
    """대상을 적지 않은 호출, 확장 속성, 접근 메서드, 여러 클래스에 있는 이름도 그 호출의 저장소로 가른다."""
    plain = grep_item(tmp_path / "a", "STORAGE-01", {**form(PLAIN), **PROVIDER})
    assert plain.status == "fail" and plain.data["counts"] == {"SharedPreferences 민감 키 저장": 1}, (plain.summary, plain.evidence)
    sealed = grep_item(tmp_path / "b", "STORAGE-01", form(ENC))
    assert sealed.status == "review" and shown(sealed, "취약 근거에서 제외 (대상이 암호화 저장소): "), (sealed.summary, sealed.evidence)


def test_the_kotlin_property_of_the_preference_manager_is_a_plain_store(tmp_path):
    """preferenceManager.sharedPreferences 는 getSharedPreferences() 의 Kotlin 표기이다. 인자로 받은 저장소는 앱의 저장소를 본다."""
    body = "class Box : PreferenceFragmentCompat() {{\n  fun save({}t: String) {{\n    {}?.edit()?." + PUT + "?.apply()\n  }}\n}}"
    assert grep_item(tmp_path / "a", "STORAGE-01", {**k(body.format("", "preferenceManager.sharedPreferences")), **PROVIDER}).status == "fail"
    assert grep_item(tmp_path / "b", "STORAGE-01", {**k(body.format("p: SharedPreferences?, ", "p")), **PROVIDER}).status == "review"


def test_a_method_of_the_file_is_not_the_method_of_a_given_store(tmp_path):
    """인자로 받은 저장소의 edit() 은 이 파일이 정의한 edit() 이 아니다."""
    own = set_in_constructor(PLAIN) + "  SharedPreferences.Editor edit() { return this.prefs.edit(); }\n"
    assert grep_item(tmp_path / "a", "STORAGE-01", {**j(own + f"  void save(SharedPreferences p, String t) {{ p.edit().{PUT}.apply(); }}"), **PROVIDER}).status == "review"
    assert grep_item(tmp_path / "b", "STORAGE-01", {**j(own + f"  void save(String t) {{ edit().{PUT}.apply(); }}"), **PROVIDER}).status == "fail"


@pytest.mark.parametrize("line, status", [
    ('if (x) sealed.edit().putString("access_token", t).apply(); else old.edit().putString("access_token", t).apply();', "fail"),
    ('if (x) sealed.edit().putString("access_token", t).apply(); else sealed.edit().putString("refresh_token", t).apply();', "review"),
    ('sealed.edit().putString("access_token", t).apply(); old.edit().putString("theme", t).apply();', "review"),
], ids=["평문에도 저장", "둘 다 암호화", "평문에는 테마"])
def test_a_plain_save_after_an_encrypted_one_on_the_same_line_is_a_weakness(tmp_path, line, status):
    """줄 단위로 세므로, 앞 호출의 저장소가 암호화되어 있어도 같은 줄의 뒤 호출을 따로 본다."""
    fields = f"  private SharedPreferences sealed, old;\n  Box(Context c) {{ sealed = {ENC}; old = {PLAIN}; }}\n"
    result = grep_item(tmp_path, "STORAGE-01", j(fields + f"  void save(String t) {{\n    {line}\n  }}"))
    assert result.status == status, (result.summary, result.evidence)


@pytest.mark.parametrize("code, status", [
    ("void a() { castOrThrowSecurityException(e); }", "fail"), ("boolean a() { return isConscryptPreferred(); }", "fail"), ("Object a() { return decryptWithKeyStore(x); }", "fail"),
    ("void a() { clearSecurityHistory(); }", "fail"), ('void a() { throw new SecureStorageException("x"); }', "fail"), ("Object a() { return new SecurityPreferenceFragment(); }", "fail"),
    (f"static SharedPreferences getSecurePrefs(Context c) {{ return {PLAIN}; }}", "fail"),
    ("Object a() { return new SecurePreferences(c); }", "review"), ("Object a() { return EncryptedPrefs.getInstance(c); }", "review"), ("Object a() { return new CipherStorageAesCbc(c); }", "review"),
])
def test_a_similar_name_is_not_an_encrypted_store_of_the_app(tmp_path, code, status):
    """주입받은 저장소는 앱이 암호화 저장소를 만들 때만 확인필요이다. 이름에 secur·crypt 와 stor·pref 가 들어간 다른 메서드·예외·화면은 저장소가 아니다."""
    result = grep_item(tmp_path, "STORAGE-01", {**INJECTED[0][1], **j(f"  {code}", cls="Misc")})
    assert result.status == status, (result.summary, result.evidence)


@pytest.mark.parametrize("store, status", [("createEncryptedPrefs(c)", "review"), ("PrefUtil.getSecurePreferences(c)", "review"), ("decryptWithKeyStore(c)", "fail"), ("openPrefs(c)", "fail")])
def test_a_store_from_a_method_named_encrypted_is_review(tmp_path, store, status):
    """본문이 없는 메서드는 그 호출이 저장소를 만드는 식이고 이름이 암호화 저장소일 때만 확인필요이다."""
    assert grep_item(tmp_path, "STORAGE-01", j(set_in_constructor(store) + SAVE)).status == status


def test_both_kinds_of_calls_stay_visible_in_a_finding(tmp_path):
    """평문 저장이 있으면 취약이고, 암호화 저장소의 호출은 건수에서 빠진 채 증적에 남는다."""
    files = j(f"  void save(Context c, String t) {{\n    SharedPreferences old = {PLAIN};\n    SharedPreferences sealed = {ENC};\n"
              f"    old.edit().{PUT}.apply();\n    sealed.edit().putString(\"refresh_token\", t).apply();\n  }}")
    result = grep_item(tmp_path, "STORAGE-01", files)
    assert result.status == "fail" and result.data["counts"] == {"SharedPreferences 민감 키 저장": 1} and result.data["doubt_hits"] == 1
    assert "refresh_token" in shown(result, "취약 근거에서 제외 (대상이 암호화 저장소)")[0], result.evidence


@pytest.mark.parametrize("store, status", [(ENC, "review"), (PLAIN, "fail")])
def test_key_material_in_preferences_is_judged_by_the_store(tmp_path, store, status):
    """STORAGE-04: SecretKey 의 바이트를 평문 설정에 그대로 넣으면 취약이고, 암호화 저장소에 넣으면 확인할 곳으로 남긴다."""
    save = '  void save(SecretKey k) { this.prefs.edit().putString("aes_key", Base64.encodeToString(k.getEncoded(), 0)).apply(); }'
    result = grep_item(tmp_path, "STORAGE-04", j(set_in_constructor(store) + save))
    label = "[키 이름의 설정 저장 (값·저장 위치 확인)]" if status == "review" else "[암호 키의 바이트를 설정에 그대로 저장]"
    assert result.status == status and shown(result, label), (result.summary, result.evidence)


HELPER = ('public class Db extends SQLiteOpenHelper {\n  public void onCreate(SQLiteDatabase db) { db.execSQL("CREATE TABLE users (id INTEGER, password TEXT)"); }\n}\n')
ENTITY = {f"{APP}/User.kt": f'package {PKG}\n@Entity\ndata class User(@PrimaryKey val id: Int, @ColumnInfo(name = "password") val password: String)\n'}
STORE = 'val Context.store by {}(name = "s")\nval KEY = stringPreferencesKey("access_token")\nsuspend fun a(c: Context, t: String) {{ c.store.edit {{ it[KEY] = t }} }}'


def room(factory: str) -> dict[str, str]:
    return {f"{APP}/AppDb.kt": f'package {PKG}\nimport net.sqlcipher.database.*\nfun build(c: Context, key: ByteArray) = Room.databaseBuilder(c, AppDb::class.java, "a"){factory}.build()\n'
            if factory else f'package {PKG}\nfun build(c: Context) = Room.databaseBuilder(c, AppDb::class.java, "a").build()\n'}


@pytest.mark.parametrize("files, status", [
    ({f"{APP}/Db.java": f"package {PKG};\nimport net.sqlcipher.database.SQLiteOpenHelper;\nimport net.sqlcipher.database.SQLiteDatabase;\n" + HELPER}, "review"),
    ({f"{APP}/Db.java": f"package {PKG};\nimport android.database.sqlite.SQLiteOpenHelper;\n" + HELPER}, "fail"),
    ({f"{APP}/Db.java": f"package {PKG};\nimport android.database.sqlite.SQLiteOpenHelper;\n" + HELPER, **room(".openHelperFactory(SupportFactory(key))")}, "fail"),
    ({**ENTITY, **room(".openHelperFactory(SupportFactory(key))")}, "review"),
    ({**ENTITY, **room("")}, "fail"),
    (k(STORE.format("encryptedPreferencesDataStore")), "review"),
    (k(STORE.format("preferencesDataStore")), "fail"),
], ids=["SQLCipher 도우미", "평문 도우미", "평문 도우미와 다른 파일의 SQLCipher", "Room 과 SupportFactory", "Room 평문", "암호화 DataStore", "DataStore 평문"])
def test_databases_and_datastore_follow_the_same_rule(tmp_path, files, status):
    """따라갈 호출이 없는 테이블·키 정의는 파일 전체를 대상으로 본다."""
    result = grep_item(tmp_path, "STORAGE-01", files)
    assert result.status == status, (result.summary, result.evidence)


OPEN = {"regex": r"\.write\(\w+", "desc": "값 기록", "multiline": True,
        "origin": {"call": r"\.write\(", "weak": r"\bopenPlain\(", "guarded": r"\bopenSealed\(", "desc": "봉인 저장소"}}
ROW = {"fail_summary": "평문 기록 존재 → 노출", "pass_summary": "평문 기록 없음 → 문제 없음"}


def test_origin_is_a_general_option_of_a_pattern(tmp_path):
    """항목과 무관한 이름으로도 같은 규칙이 적용되고, 양호로 끝나지 않는다."""
    call = "\n  void a() {{ Out o = {}; o.write(pin); }}"
    assert grep(tmp_path / "a", j(call.format("openPlain(x)")), patterns=[OPEN], **ROW).status == "fail"
    sealed = grep(tmp_path / "b", j(call.format("openSealed(x)")), patterns=[OPEN], **ROW)
    assert sealed.status == "review" and "counts" in sealed.data and not sealed.data["counts"], sealed.data
    assert sealed.summary == "평문 기록 없음; 대상이 보호되었거나 출처가 드러나지 않는 일치 1건 → 대상을 만드는 코드 확인"
    assert grep(tmp_path / "c", j("  void a() { read(pin); }"), patterns=[OPEN], **ROW).status == "pass"
    both = j("\n  void a() {\n    Out s = openSealed(x);\n    Out o = openPlain(x);\n    o.write(pin);\n    s\n      .write(pin);\n  }")
    for name, start in (("e", r"\.write\("), ("f", r"\bwrite\(")):                            # call 은 점부터 적어도 이름부터 적은 것과 같다
        result = grep(tmp_path / name, both, patterns=[{**OPEN, "origin": {**OPEN["origin"], "call": start}}], **ROW)
        assert (result.status, sum(result.data["counts"].values()), result.data["doubt_hits"]) == ("fail", 1, 1), (start, result.evidence)
    without = {key: value for key, value in OPEN.items() if key != "origin"}
    assert grep(tmp_path / "d", j(call.format("openSealed(x)")), patterns=[without], **ROW).status == "fail"


def test_a_library_match_stays_a_library_match(tmp_path):
    """app_code_only 행은 origin 이 있어도 라이브러리의 일치를 그대로 알리고, 근거 있는 양호로 끝나지 않는다."""
    lib = {"sources/com/google/firebase/x/V.java": "package com.google.firebase.x;\nclass V { void a() { Out o = openSealed(x); o.write(pin); } }\n"}
    result = grep(tmp_path / "a", {**j("  int x;"), **lib}, patterns=[OPEN], **ROW, app_code_only=True)
    assert result.status == "pass" and not is_proven(result) and result.data["library_hits"] == 1, (result.summary, result.evidence)
    own = grep(tmp_path / "b", {**lib, **j("  void a() { Out o = openSealed(x); o.write(pin); }")}, patterns=[OPEN], **ROW, app_code_only=True)
    assert own.status == "review" and own.data["doubt_hits"] == 1 and own.data["library_hits"] == 1, (own.summary, own.evidence)


@pytest.mark.parametrize("change, message", [
    ({}, ""), ({"multiline": None}, "multiline: true"), ({"origin": {"weak": "a", "guarded": "b"}}, "weak·guarded·desc"), ({"origin": "openPlain"}, "weak·guarded·desc"),
    ({"origin": {**OPEN["origin"], "plain": "a"}}, "weak·guarded·desc"), ({"origin": {**OPEN["origin"], "call": "("}}, "origin.call 정규식 오류"),
])
def test_the_validator_checks_origin(change, message):
    pattern = {key: value for key, value in {**OPEN, **change}.items() if value is not None}
    errors: list[str] = []
    vc.check_grep_params("X: ", "source.grep", {"patterns": [pattern], **ROW}, errors)
    assert bool(errors) == bool(message) and all(message in e for e in errors), errors


def test_origin_and_unseen_class_belong_to_their_own_lists():
    """origin 은 match_is_fail 의 patterns, unseen_class 는 그룹 cls 가 있는 usage_patterns·review_patterns 에만 쓴다."""
    def errors(**params) -> str:
        out: list[str] = []
        vc.check_grep_params("X: ", "source.grep", {"patterns": ["weakCall"], **ROW, **params}, out)
        return "\n".join(out)
    called = {"regex": r"\b(?P<cls>[A-Z]\w*)\.d\(pin", "desc": "로그 후보", "unseen_class": True}
    assert not errors(usage_patterns=[called])
    assert "unseen_class" in errors(usage_patterns=[{**called, "regex": "pin"}]) and "unseen_class" in errors(usage_patterns=[{**called, "unseen_class": 1}])
    assert "'unseen_class'" in errors(patterns=[called]) and "'origin'" in errors(usage_patterns=[{**called, "origin": OPEN["origin"]}])
    assert "match_is_fail 전용" in errors(patterns=[OPEN], mode="match_is_review")


@pytest.mark.parametrize("params", [{"patterns": [{**OPEN, "origin": {"weak": "a", "desc": "b"}}]}, {"patterns": [{**OPEN, "origin": {**OPEN["origin"], "weak": "("}}]},
                                    {"patterns": ["weakCall"], "usage_patterns": [{"regex": "pin", "unseen_class": True}]}])
def test_a_broken_option_is_an_error_and_not_a_result(tmp_path, params):
    assert grep(tmp_path, j("  void a() { Out o = openPlain(x); o.write(pin); }"), **params, **ROW).status == "error"


N = 3000
def spent(work, size: int) -> float:
    """가장 빠른 실행의 처리 시간. 다른 프로세스가 쓴 시간은 들어가지 않는다."""
    times = []
    for _ in range(3):
        start = time.process_time()
        work(size)
        times.append(time.process_time() - start)
    return min(times)


def grows_linearly(work, size: int) -> bool:
    """입력이 4배일 때의 시간 비교 (제곱으로 늘면 16배). 장비의 속도와 무관하다. 0.05초 아래는 시계의 눈금이라 비교하지 않는다."""
    return spent(work, size * 4) < 9 * max(spent(work, size), 0.05)


HOSTILE = {
    "메서드마다 같은 이름": lambda n: "class A {\n" + "".join(f"void m{i}(X c) {{ Out p = openPlain(c); Out e = p.edit(); e.write(a); }}\n" for i in range(n)) + "}",
    "재대입 반복": lambda n: "class A { void m() {\nOut p = x;\n" + "p = q; p.write(a);\n" * n + "} }",
    "필드 하나에 많은 대입": lambda n: "class A { X p;\n" + "".join(f"void m{i}() {{ this.p = q{i}; this.p.write(a); }}\n" for i in range(n)) + "}",
    "서로를 가리키는 필드": lambda n: "class A {\n" + "".join(f"X p{i} = p{(i + 1) % n};\n" for i in range(n)) + "void m() {\n" + "".join(f"this.p{i}.write(a);\n" for i in range(n)) + "} }",
    "서로를 부르는 메서드": lambda n: "class A {\n" + "".join(f"X g{i}() {{ return g{(i + 1) % n}(); }}\n" for i in range(n)) + "void m() {" + "g1().write(a);\n" * n + "} }",
    "깊은 괄호": lambda n: "class A { void m() { X p = " + "(" * n + "a" + ")" * n + "; p.write(a); } }",
    "짝 없는 괄호": lambda n: "class A { void m() { " + "(" * n * 9 + " p.write(a);",
    "긴 호출 사슬": lambda n: "class A { void m() { p" + ".a()" * n * 3 + ".write(a); } }",
    "람다 중첩": lambda n: "class A { fun m() { " + "a.let { " * n + "write(a)" + " }" * n + " } }",
    "긴 공백": lambda n: "class A { void m() { X p =" + " " * n * 60 + "; p.write(a); } }",
    "클래스마다 같은 메서드 이름": lambda n: ("".join(f"class C{i} {{ static X open() {{ return openPlain(c); }} }}\n" for i in range(n))
                                 + "class A { void m() {" + "".join(f"C{i}.open().write(a);\n" for i in range(n)) + "} }"),
    "클래스마다 같은 필드 이름": lambda n: ("".join(f"class C{i} {{ static X p = openPlain(c); }}\n" for i in range(n))
                                + "class A { void m() {" + "".join(f"C{i}.p.write(a);\n" for i in range(n)) + "} }"),
    "확장 속성 반복": lambda n: "".join(f"val A{i}.prefs get() = openPlain(c)\n" for i in range(n)) + "fun m() { " + "c.prefs.write(a)\n" * n + "}",
    "람다 중첩 안의 많은 호출": lambda n: "class A { fun m(x: F) { " + "x.let { " * n + "write(a)\n" * n + " }" * n + " } }",
    "run 중첩 안의 많은 호출": lambda n: "class A { fun m(x: F) { " + "x.run { " * n + "edit().write(a)\n" * n + " }" * n + " } }",
    "run 중첩": lambda n: "class A { val x = openPlain(c)\n fun m() { " + "x.run { " * n + "edit().write(a)" + " }" * n + " } }",
}


@pytest.mark.parametrize("kotlin", [False, True])
@pytest.mark.parametrize("name", HOSTILE)
def test_tracing_a_hostile_file_ends_in_short_time(name, kotlin):
    """이름마다 선언·대입·메서드를 다시 읽지 않는다."""
    def work(n: int) -> None:
        code = HOSTILE[name](n)
        tracer = value_origin.Tracer(code, kotlin, value_origin.compile_origin(OPEN["origin"]))
        found = {tracer.trace(m.start()) for m in re.finditer(r"\bwrite\(", code)}
        assert found and found <= {value_origin.WEAK, value_origin.UNSEEN}

    assert grows_linearly(work, N // 4)


def test_values_that_point_at_each_other_have_no_origin():
    """끝나지 않는 참조에서 멈추고 출처 미확인으로 둔다."""
    code = "class A { Out a = b; Out b = a; void m() { this.a.write(x); } }"
    assert value_origin.Tracer(code, False, value_origin.compile_origin(OPEN["origin"])).trace(code.index("write")) == value_origin.UNSEEN


# --- 2. 배포되는 코드 밖의 확인 후보 ---------------------------------------------------------------------

ASK = {"patterns": [{"regex": r"weakCall\(", "desc": "약한 호출"}], "review_patterns": [{"regex": r"openField\(\w+\)?", "desc": "열린 필드", "safe": r"openField\(sealed"}],
       "review_summary": "열린 필드 존재 → 확인", "pass_summary": "약한 호출 없음 → 문제 없음", "fail_summary": "약한 호출 존재 → 노출",
       "exts": [".java", ".kt", ".json", ".txt", ".csv", ".swift"]}
CLEAN = j("  void a() { run(); }")
OUTSIDE = [
    ("주석", "줄 주석", {f"{APP}/C.java": f"package {PKG};\nclass C {{\n  // openField(pin);\n}}\n"}),
    ("주석", "블록 주석", {f"{APP}/C.kt": f"package {PKG}\nclass C {{\n  /* openField(pin) */\n}}\n"}),
    ("시험 소스", "시험 소스", {f"src/test/java/{PKG.replace('.', '/')}/BoxTest.java": f"package {PKG};\nclass BoxTest {{ void a() {{ openField(pin); }} }}\n"}),
    ("데이터 파일", "앱의 JSON", {"resources/assets/rules.json": '{"q": "openField(pin)"}\n'}),
    ("데이터 파일", "앱의 텍스트", {"resources/res/raw/rules.txt": "openField(pin)\n"}),
    ("데이터 파일", "앱의 CSV", {"resources/assets/conf/rules.csv": "1,openField(pin)\n"}),
    ("데이터 파일", "빌드 출력과 이름이 같은 앱의 설정", {"resources/assets/configuration.json": '{"q": "openField(pin)"}\n'}),
]


@pytest.mark.parametrize("reason, files", [(c[0], c[2]) for c in OUTSIDE], ids=[c[1] for c in OUTSIDE])
def test_candidates_outside_the_running_code_leave_a_trace(tmp_path, reason, files):
    """patterns 의 일치와 같이 확인필요로 두고 그 줄을 증적에 남긴다. 건수(review_hits)에는 넣지 않는다."""
    result = grep(tmp_path, {**CLEAN, **files}, **ASK)
    assert result.status == "review" and result.data["aside_hits"] == 1 and "review_hits" not in result.data, (result.status, result.summary)
    assert result.summary == f"약한 호출 없음; {reason}에만 있는 일치 1건 → 배포되는 코드에서도 쓰이는지 확인"
    assert shown(result, f"취약 근거에서 제외 ({reason} 1건): [열린 필드] {next(iter(files))}:"), result.evidence


NOISE = [
    ("안전한 형태의 주석", {f"{APP}/C.java": f"package {PKG};\nclass C {{\n  // openField(sealed);\n}}\n"}),
    ("라이선스 목록", {"resources/res/raw/third_party_licenses.txt": "openField(pin)\n"}),
    ("라이선스 JSON", {"resources/assets/open_source_licenses.json": '{"a": "openField(pin)"}\n'}),
    ("META-INF 와 Kotlin 정보", {"resources/META-INF/a/info.txt": "openField(pin)\n", "resources/kotlin/info.txt": "openField(pin)\n"}),
    ("Firebase 설정", {"app/src/main/assets/google-services.json": '{"a": "openField(pin)"}\n', "resources/assets/firebase-config.json": '{"a": "openField(pin)"}\n'}),
    ("Play 설정", {"resources/play-services-base.txt": "openField(pin)\n"}),
    ("난독화 대응표", {"app/build/outputs/mapping.txt": "openField(pin)\n"}),
    ("다른 플랫폼 파일", {"ios/Runner/A.swift": "func a() { openField(pin) }\n"}),
    ("라이브러리의 주석", {"sources/com/google/firebase/x/V.java": "package com.google.firebase.x;\nclass V {\n  // openField(pin);\n}\n"}),
]


@pytest.mark.parametrize("files", [c[1] for c in NOISE], ids=[c[0] for c in NOISE])
def test_build_and_library_files_do_not_become_candidates(tmp_path, files):
    """대조군: 빌드와 라이브러리가 남긴 파일, 다른 플랫폼 파일, 안전한 형태는 미발견을 바꾸지 않는다."""
    result = grep(tmp_path, {**CLEAN, **files}, **ASK)
    assert result.status == "pass" and "aside_hits" not in result.data, (result.summary, result.evidence)


def test_a_commented_candidate_keeps_a_seen_protection_from_ending_as_proof(tmp_path):
    """match_is_pass 행도 같다. 실제 후보가 있으면 그 후보가 요약을 이끌고 뺀 줄은 증적에 남는다."""
    row = {**ASK, "patterns": [{"regex": r"guardCall\(", "desc": "보호 호출"}], "mode": "match_is_pass", "pass_summary": "보호 호출 발견", "absent_summary": "보호 호출 없음 → 확인"}
    guarded = j("  void a() { guardCall(1); }")
    comment = {f"{APP}/C.java": f"package {PKG};\nclass C {{\n  // openField(pin);\n}}\n"}
    assert is_proven(grep(tmp_path / "a", guarded, **row))
    result = grep(tmp_path / "b", {**guarded, **comment}, **row)
    assert result.status == "review" and "주석에만 있는 일치 1건" in result.summary and shown(result, "취약 근거에서 제외 (주석 1건)"), result.evidence
    both = grep(tmp_path / "c", {**guarded, **comment, **j("  void b() { openField(pin); }", cls="D")}, **row)
    assert both.status == "review" and both.data["review_hits"] == 1 and "열린 필드 존재" in both.summary and shown(both, "취약 근거에서 제외 (주석 1건)")


def test_a_line_of_both_lists_is_excluded_once(tmp_path):
    """같은 주석 줄이 patterns 와 review_patterns 에 모두 맞으면 한 번만 적는다."""
    row = {**ASK, "patterns": [{"regex": r"openField\(pin", "desc": "약한 호출"}]}
    result = grep(tmp_path, {**CLEAN, f"{APP}/C.java": f"package {PKG};\nclass C {{\n  // openField(pin);\n}}\n"}, **row)
    assert result.status == "review" and result.data["aside_hits"] == 1 and len(shown(result, "취약 근거에서 제외")) == 1, result.evidence


def test_usage_patterns_still_read_only_the_running_code(tmp_path):
    """usage_patterns 는 관련 API 의 사용이지 약점의 후보가 아니므로 주석과 데이터 파일을 세지 않는다."""
    row = {key: value for key, value in ASK.items() if not key.startswith("review_")} | {"usage_patterns": ASK["review_patterns"]}
    for name, (_, _, files) in enumerate(OUTSIDE):
        assert grep(tmp_path / str(name), {**CLEAN, **files}, **row).status == "pass"


# --- 3. 증적은 호출이 있는 줄 -------------------------------------------------------------------------

def sql(result) -> list[int]:
    """[String 매개변수 …] 증적의 줄 번호."""
    return [int(re.search(r"\.\w+:(\d+): ", e).group(1)) for e in shown(result, "[String 매개변수")]


def test_the_evidence_of_a_joined_query_is_the_call(tmp_path):
    """매개변수의 선언 줄이 아니라 SQL 호출 줄이고, 같은 호출을 확인필요 줄로 다시 적지 않는다."""
    result = grep_item(tmp_path, "CODE-11", j('  void a(SQLiteDatabase db,\n      String q) {\n    int n = 1;\n    db.rawQuery("SELECT * FROM t WHERE a = " + q, null);\n  }'))
    assert result.status == "fail" and sum(result.data["counts"].values()) == 1 and "review_hits" not in result.data, result.evidence
    assert sql(result) == [7] and 'db.rawQuery("SELECT * FROM t' in result.evidence[0], result.evidence


@pytest.mark.parametrize("files, lines", [
    (j('  void a(SQLiteDatabase db, String q, String r) {\n    db.rawQuery("SELECT * FROM t WHERE a = " + q, null);\n    db.execSQL("DELETE FROM t WHERE a = " + r);\n  }'), [5, 6]),
    (j('  void a(SQLiteDatabase db, String q, String r) {\n    db.execSQL("DELETE FROM t WHERE a = " + r);\n    db.rawQuery("SELECT * FROM t WHERE a = " + q, null);\n  }'), [5, 6]),
    (j('  void a(SQLiteDatabase db, String q) {\n    db.rawQuery("SELECT * FROM t WHERE a = " + q, null);\n  }\n  void b(SQLiteDatabase db, String q) {\n'
       '    db.execSQL("DELETE FROM t WHERE a = " + q);\n  }'), [5, 8]),
], ids=["매개변수 둘", "매개변수와 반대 순서", "메서드 둘"])
def test_two_calls_are_two_weaknesses(tmp_path, files, lines):
    result = grep_item(tmp_path, "CODE-11", files)
    assert result.status == "fail" and sql(result) == lines and sum(result.data["counts"].values()) == 2, result.evidence


@pytest.mark.parametrize("files", [
    j('  void a(SQLiteDatabase db, String q) {\n    db.rawQuery("SELECT * FROM t WHERE a = " + q, null);\n    db.execSQL("DELETE FROM t WHERE a = " + q);\n  }'),
    k('fun a(db: SQLiteDatabase, q: String) {\n  db.rawQuery("SELECT * FROM t WHERE a = $q", null)\n  db.execSQL("DELETE FROM t WHERE a = $q")\n}'),
    {"App/Store.swift": 'func a(q: String) {\n  db.executeQuery("SELECT * FROM t WHERE n = \\(q)", values: nil)\n  db.executeUpdate("DELETE FROM t WHERE n = \\(q)", values: nil)\n}\n'},
], ids=["Java", "Kotlin", "Swift"])
def test_two_calls_with_one_parameter_are_both_listed(tmp_path, files):
    """매개변수 하나를 두 호출이 쓰면 두 줄이 모두 증적에 있다."""
    result = verdict(tmp_path, "CODE-11", files)
    listed = "\n".join(result.evidence)
    assert result.status == "fail" and "SELECT * FROM t" in listed and "DELETE FROM t" in listed, result.evidence


def test_a_commented_call_is_still_not_a_weakness(tmp_path):
    result = grep_item(tmp_path, "CODE-11", j('  void a(SQLiteDatabase db, String q) {\n    // db.rawQuery("SELECT * FROM t WHERE a = " + q, null);\n  }'))
    assert result.status == "review" and "counts" in result.data and not result.data["counts"], result.data
    assert "rawQuery" in shown(result, "취약 근거에서 제외 (주석 1건)")[0], result.evidence


def test_the_line_of_a_multiline_pattern_is_the_group_use(tmp_path):
    """그룹 use 가 없으면 지금까지와 같이 일치가 시작한 줄이다."""
    code = j("  void a(Text q) {\n    int n;\n    send(q);\n    send(q);\n  }")
    row = {"fail_summary": "전송 존재 → 노출", "pass_summary": "전송 없음 → 문제 없음"}
    start = grep(tmp_path / "a", code, patterns=[{"regex": r"Text (\w+)\)[^}]{0,200}?send\(\1", "desc": "전송", "multiline": True}], **row)
    use = grep(tmp_path / "b", code, patterns=[{"regex": r"Text (\w+)\)[^}]{0,200}?(?P<use>send\(\1)", "desc": "전송", "multiline": True}], **row)
    assert start.evidence[0].startswith(f"[전송] {APP}/Box.java:4: Text q) {{") and use.evidence[0] == f"[전송] {APP}/Box.java:6: send(q);", (start.evidence, use.evidence)


# --- 4. 본문을 볼 수 없는 클래스의 짧은 이름 메서드 --------------------------------------------------------------

SHORT = "[본문이 없는 클래스의 짧은 이름 메서드에 비밀번호·토큰 이름의 값을 넘기는 호출"
QUIET = "public class L {\n  public static void d(String s) { count++; }\n}\n"

HANDED = [
    ("같은 패키지의 이름", j("  void m(String password) { L.d(password); }")),
    ("import 한 클래스", j("  void m(String accessToken) { L.w(\"t\", accessToken); }", "import com.vendor.util.L;")),
    ("난독화한 클래스", j("  void m(String password) { a.d(password); }", "import c.b.a;")),
    ("패키지까지 적은 호출", j("  void m(String password) { c.b.a.e(password); }")),
    ("getter", j('  void m(User user) { L.i("u", user.getPassword()); }')),
    ("Kotlin 템플릿", k('class Box { fun m(token: String) { L.log("v ${token}") } }')),
    ("여러 줄에 적은 인자", j('  void m(String password) {\n    L.d("t",\n        password);\n  }')),
]


@pytest.mark.parametrize("files", [c[1] for c in HANDED], ids=[c[0] for c in HANDED])
def test_a_password_given_to_an_unseen_short_method_is_review(tmp_path, files):
    result = grep_item(tmp_path, "STORAGE-07", files)
    assert result.status == "review" and len(shown(result, SHORT)) == 1, (result.status, result.summary, result.evidence)


SEEN = [
    ("본문이 앱에 있음", {**j("  void m(String password) { L.d(password); }"), f"{APP}/L.java": f"package {PKG};\n{QUIET}"}),
    ("본문이 다른 패키지에 있음", {**j("  void m(String password) { L.d(password); }", "import com.vendor.util.L;"), "sources/com/vendor/util/L.java": f"package com.vendor.util;\n{QUIET}"}),
    ("중첩 클래스", j("  void m(String password) { L.d(password); }\n  static class L { static void d(String s) { count++; } }")),
    ("Kotlin 의 다른 파일", {**k("class Box { fun m(password: String) { L.d(password) } }"), f"{APP}/Util.kt": f"package {PKG}\nobject L {{ fun d(s: String) {{ n++ }} }}\n"}),
    ("고정 문구", j('  void m(String password) { L.d("password changed"); }')),
    ("다른 이름의 값", j("  void m(String str) { L.d(str); }")),
    ("키 이름 상수와 리소스", j("  void m() { L.d(KEY_TOKEN); L.d(R.string.password); }")),
    ("Kotlin 널 검사", j('  void m(String token) { i.e(token, "tok"); }', "import kotlin.jvm.internal.i;")),
    ("변수의 메서드", j("  void m(Foo a, String password) { a.d(password); }")),
    ("다른 메서드", j("  void m(String password) { L.verify(password); }")),
    ("수학 함수", j("  double m(int token) { return Math.log(token) + StrictMath.log(token); }")),
    ("여러 줄에 적은 고정 문구", j('  void m(String password) {\n    L.d("t",\n        "password changed");\n    run(password);\n  }')),
    ("주석", j("  void m(String password) { /* L.d(password); */ run(); }")),
]


@pytest.mark.parametrize("files", [c[1] for c in SEEN], ids=[c[0] for c in SEEN])
def test_seen_bodies_and_other_values_stay_proof(tmp_path, files):
    """대조군: 본문이 있으면 본문의 호출로 판단하고, 값이 비밀번호·토큰이 아니거나 로그 이름이 아닌 메서드는 근거 있는 미발견이다."""
    result = grep_item(tmp_path, "STORAGE-07", files)
    assert is_proven(result), (result.status, result.summary, result.evidence)


@pytest.mark.parametrize("unit", ["L.d(", "L.d(a.b(c), ", "a.a.a.", 'L.d("a" + ', "password", "L.d(\n", "L . d ( "])
def test_the_short_method_pattern_needs_linear_time(unit):
    entry = next(e for c in ITEMS["STORAGE-07"]["checks"] if c["name"] == "source.grep" for e in c["params"]["usage_patterns"] if isinstance(e, dict) and e.get("unseen_class"))
    rx = re.compile(entry["regex"], re.IGNORECASE | re.MULTILINE)
    assert grows_linearly(lambda n: sum(1 for _ in rx.finditer((unit * n)[:n])), 20_000)
