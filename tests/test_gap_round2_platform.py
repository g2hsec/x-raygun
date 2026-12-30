"""플랫폼·인증·탈옥 탐지·개인정보 항목의 두 번째 탐지 공백 회귀.

미발견이 양호로 확정되던 Intent 전송과 JavaScript 실행(PLATFORM-07·08), 단어가 겹쳐 잘못 세던 접근성 표시(PLATFORM-16), 숫자로 남은 URI 권한 플래그(PLATFORM-06),
찾은 것과 다른 요약·설명(AUTH-09·PRIVACY-12·RESILIENCE-01), TV 런처와 꺼 둔 컴포넌트(manifest.exported), 키 인증 유효 시간의 후킹 관측(AUTH-05),
헬스·XR 런타임 권한(PRIVACY-01). 각 규칙은 틀리던 형태와 함께 상태가 바뀌면 안 되는 이웃 코드도 시험한다. 이름과 값은 모두 지어낸 것이다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import random
import re
import time

import pytest

from tests.test_api_families import ITEMS, grep_item, j, k
from tests.test_builtin_scripts_android import node_only, run_with_stubs
from tests.test_checklist_patterns import binstr, hev, observe_item
from tests.test_unproven_static import APP, PKG, is_proven, manifest, run, write_tree
from xraygun.checks import android_manifest as am
from xraygun.checks import source_grep as sg
from xraygun.models import Target

LAYOUT = "resources/res/layout/a.xml"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def evidence(result, desc: str) -> list[str]:
    return [line for line in result.evidence if desc in line]


def grep_params(iid: str) -> dict:
    return next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep")


def is_trace(iid: str, result) -> bool:
    """행이 보조 근거로만 쓰이는 항목의 발견 (항목 상태는 확인필요)."""
    return result.status == "pass" and grep_params(iid)["support_only"] is True


# --- 1: PLATFORM-07 ----------------------------------------------------------------------------

REFERENCE, RESENT, LAUNCHED, CHOOSER = "메서드 참조로 넘긴 Intent 전송", "화면이 받은 Intent 의 재전송", "패키지 이름으로 얻은 실행 Intent", "앱 선택 화면으로 넘기는 Intent"
EXTRA, UNPROTECTED, UNKNOWN_SEND = "외부 입력에서 꺼낸 Intent", "수신자 권한 없는 브로드캐스트 전송", "수신자 권한이 확인되지 않는 브로드캐스트 전송"
OTHER_SENDER = "다른 객체를 통한 브로드캐스트 전송"

SENT = [
    ("reference-kt", REFERENCE, k("class A { fun f(ctx: Context, l: List<Msg>) { l.map { it.toIntent() }.forEach(ctx::sendBroadcast) } }")),
    ("reference-java", REFERENCE, j("  void f(Context c, List<Msg> l) { l.forEach(c::startActivity); }")),
    ("reference-bare", REFERENCE, k("class A { fun f(l: Flow<Msg>) { l.onEach(::startActivity) } }")),
    ("launch-intent", LAUNCHED, j("  void f(Context c, String p) { c.startActivity(c.getPackageManager().getLaunchIntentForPackage(p)); }")),
    ("tv-launch-intent", LAUNCHED, j("  void f(Context c, String p) { c.startActivity(c.getPackageManager().getLeanbackLaunchIntentForPackage(p)); }")),
    ("chooser", CHOOSER, j('  void f() { startActivity(Intent.createChooser(build(), "x")); }')),
    ("chooser-kt", CHOOSER, k("class A { fun f(t: Msg) { c.startActivity(Intent.createChooser(t.toShare(), null)) } }")),
    ("own-intent", RESENT, j("  void f() { startActivity(getIntent()); }")),
    ("own-intent-kt", RESENT, k("class A : Activity() { fun f() { startActivity(intent) } }")),
    ("own-intent-variable", RESENT, j("  void f() {\n    var n = getIntent();\n    log(n);\n    startActivity(n);\n  }")),
    ("extra", EXTRA, j('  void f(Msg in) { startActivity(in.getParcelableExtra("n")); }')),
    ("extra-class", EXTRA, j('  void f(Msg in) { go(in.getParcelableExtra("n", Intent.class)); }')),
    ("extra-class-lines", EXTRA, j("  void f(Msg in) { go(\n    in.getParcelableExtra(KEY,\n      Intent.class)); }")),
    ("extra-start-lines", EXTRA, j('  void f(Msg in) { startActivity(\n    in.getParcelableExtra("n")); }')),
]


@pytest.mark.parametrize("desc, files", [c[1:] for c in SENT], ids=[c[0] for c in SENT])
def test_platform07_unread_intent_sends_are_listed(tmp_path, desc, files):
    """생성 코드가 보이지 않는 Intent 를 보내는 앱은 '취약한 처리 없음' 으로 양호가 되지 않고, 증적이 그 호출을 가리킨다."""
    r = grep_item(tmp_path, "PLATFORM-07", files)
    assert r.status == "review" and evidence(r, desc), (r.summary, r.evidence)


def test_platform07_resend_evidence_points_at_the_start_call(tmp_path):
    """getIntent() 를 담은 변수의 재전송은 대입 줄이 아니라 시작 호출의 줄을 가리킨다."""
    r = grep_item(tmp_path, "PLATFORM-07", j("  void f() {\n    var n = getIntent();\n    log(n);\n    startActivity(n);\n  }"))
    assert any(":7: " in line and "startActivity(n)" in line for line in evidence(r, RESENT)), r.evidence


LOCAL = [
    ("chain", j("  void f(Context c) { LocalBroadcastManager.getInstance(c).sendBroadcast(this.i); }")),
    ("chain-kt", k("class A { fun f(m: Msg) { LocalBroadcastManager.getInstance(c).sendBroadcast(m.v) } }")),
    ("chain-lines", k("class A { fun f(m: Msg) {\n  LocalBroadcastManager\n    .getInstance(c)\n    .sendBroadcast(m.v)\n} }")),
    ("field", j("  void f() { this.localBroadcastManager.sendBroadcast(this.i); }")),
    ("short-name", j("  void f(LocalBroadcastManager lbm) { lbm.sendBroadcast(make()); }")),
    ("sync", j("  void f(Context c) { LocalBroadcastManager.getInstance(c).sendBroadcastSync(this.i); }")),
]


@pytest.mark.parametrize("files", [c[1] for c in LOCAL], ids=[c[0] for c in LOCAL])
def test_platform07_local_broadcast_is_neither_implicit_nor_a_pass(tmp_path, files):
    """앱 안에만 전달되는 LocalBroadcastManager 의 전송은 다른 앱에 나가는 브로드캐스트로 보고하지 않지만, 그것만 있다고 양호로 확정하지도 않는다."""
    r = grep_item(tmp_path, "PLATFORM-07", files)
    assert r.status == "review" and evidence(r, UNKNOWN_SEND), (r.summary, r.evidence)
    assert not evidence(r, UNPROTECTED) and not evidence(r, OTHER_SENDER), r.evidence


@pytest.mark.parametrize("code, desc", [
    ("  void f() { sendBroadcast(this.i); }", UNPROTECTED), ("  void f(Context context) { context.sendBroadcast(this.i); }", UNPROTECTED),
    ("  void f() { getContext().sendBroadcast(this.i); }", UNPROTECTED), ("  void f() { sendOrderedBroadcast(this.i, null); }", UNPROTECTED),
    ("  void f(App c) { c.sendBroadcast(this.i); }", OTHER_SENDER),
    ("  void f(App c) { LocalBroadcastManager.getInstance(c).sendBroadcast(this.i); c.sendBroadcast(this.j); }", OTHER_SENDER),
], ids=["own", "context", "get-context", "null-permission", "other-object", "next-to-local"])
def test_platform07_real_broadcasts_without_permission_are_still_reported(tmp_path, code, desc):
    r = grep_item(tmp_path, "PLATFORM-07", j(code))
    assert r.status == "review" and evidence(r, desc), (r.summary, r.evidence)


@pytest.mark.parametrize("files", [
    j('  void f(Context c) { c.sendBroadcast(this.i, "com.example.fake.RECEIVE"); }'), j("  void f(Context c) { c.sendBroadcast(this.i, Perms.RECEIVE); }"),
    j("  void sendBroadcast(Msg m) { }"), k("fun sendBroadcast(m: Msg) { }"), j("  int v = 1;"),
], ids=["literal-permission", "constant-permission", "own-method", "own-function", "nothing"])
def test_platform07_known_safe_code_keeps_its_pass(tmp_path, files):
    """수신 권한을 지정한 브로드캐스트와 Intent 를 쓰지 않는 코드의 판정은 그대로다."""
    assert is_proven(grep_item(tmp_path, "PLATFORM-07", files))


# --- 2: PLATFORM-08 ----------------------------------------------------------------------------

EVALUATE, SCRIPT_URL, SWITCH = "(evaluateJavascript, ", '("javascript:" URL, ', "avaScriptEnabled"

SCRIPTED = [
    ("evaluate", EVALUATE, j("  void f(WebView w, String s) { w.evaluateJavascript(s, null); }")),
    ("evaluate-reference", EVALUATE, k("class A { fun f(w: WebView, l: List<String>) { run(l, w::evaluateJavascript) } }")),
    ("script-url", SCRIPT_URL, j("""  void f(WebView w, String s) { w.loadUrl("javascript:cb('" + s + "')"); }""")),
    ("script-url-kt", SCRIPT_URL, k('class A { fun f(w: WebView, s: String) { w.loadUrl("javascript:cb($s)") } }')),
    ("script-url-variable", SCRIPT_URL, j('  void f(WebView w, String s) { String u = "javascript:cb(" + s + ")"; w.loadUrl(u); }')),
    ("setter-reference", SWITCH, k("class A { fun f(s: WebSettings, l: LiveData<Boolean>) { l.observe(owner, s::setJavaScriptEnabled) } }")),
    ("property-reference", SWITCH, k("class A { fun f(s: WebSettings) { bind(s::javaScriptEnabled) } }")),
    ("reflection", SWITCH, j('  void f(Object s) throws Exception { call(s, "setJavaScriptEnabled", true); }')),
]


@pytest.mark.parametrize("desc, files", [c[1:] for c in SCRIPTED], ids=[c[0] for c in SCRIPTED])
def test_platform08_javascript_without_a_visible_switch_is_listed(tmp_path, desc, files):
    """JavaScript 를 실행하거나 메서드 참조로 켜는 앱은 활성화 호출이 보이지 않아도 '브리지 없음' 으로 양호가 되지 않는다."""
    r = grep_item(tmp_path, "PLATFORM-08", files)
    assert r.status == "review" and evidence(r, desc), (r.summary, r.evidence)


@pytest.mark.parametrize("files", [
    j("  void f(WebSettings s) { s.setJavaScriptEnabled(false); }"), j('  void f(WebView w) { w.loadUrl("https://a.example/"); }'),
    j('  boolean f(String u) { return u.startsWith("javascript:"); }'), j('  boolean f(String u) { return "javascript:".equals(u); }'),
    k('fun f(u: Uri) = u.scheme + ":" == "javascript:"'),
], ids=["switched-off", "plain-url", "scheme-filter", "scheme-equals", "scheme-compare"])
def test_platform08_known_safe_code_keeps_its_pass(tmp_path, files):
    """JavaScript 를 끄는 코드와 javascript: 주소를 걸러내는 비교는 실행이 아니다."""
    assert is_proven(grep_item(tmp_path, "PLATFORM-08", files))


# --- 3: PLATFORM-16 ----------------------------------------------------------------------------

def hidden_view(name: str) -> dict[str, str]:
    return {LAYOUT: f'<ImageView android:id="@+id/{name}" android:importantForAccessibility="no"/>'}


@pytest.mark.parametrize("files", [
    j("  void f() { cardView.setImportantForAccessibility(2); }"), j("  void f() { accountAvatar.setImportantForAccessibility(2); }"),
    {LAYOUT: '<androidx.cardview.widget.CardView android:id="@+id/card_promo" android:importantForAccessibility="no"/>'},
    hidden_view("account_icon"), hidden_view("accountMenu"), hidden_view("discard_button"),
], ids=["card-view", "avatar", "card-layout", "account-icon", "account-menu", "discard"])
def test_platform16_card_and_account_words_alone_are_not_sensitive(tmp_path, files):
    """CardView 와 계정 아이콘처럼 민감한 값을 보이지 않는 화면 요소는 접근성 노출 차단의 근거로 세지 않는다."""
    r = grep_item(tmp_path, "PLATFORM-16", files)
    assert r.status == "review" and not r.data.get("counts"), (r.summary, r.evidence)


@pytest.mark.parametrize("files", [
    j(f"  void f() {{ {name}.setImportantForAccessibility(2); }}")
    for name in ("cardNumber", "cardNo", "cvcInput", "etCvv", "accountNumber", "passwordView", "pinView", "otpField")
] + [hidden_view(name) for name in ("card_number", "account_number", "acct_no", "cvc", "password", "pin_code")])
def test_platform16_sensitive_names_are_still_counted(tmp_path, files):
    r = grep_item(tmp_path, "PLATFORM-16", files)
    assert is_trace("PLATFORM-16", r) and sum(r.data["counts"].values()) == 1, (r.summary, r.evidence)


# --- 4: PLATFORM-06 ----------------------------------------------------------------------------

GRANT = "URI 권한 위임 플래그 (숫자 상수)"
URI_JAVA = '  Uri u(File f) { return FileProvider.getUriForFile(this, "a", f); }\n'
URI_KT = 'fun u(c: Context, f: File) = FileProvider.getUriForFile(c, "a", f)\n'

GRANTS = [
    ("short-name", ".java", j(URI_JAVA + '  void f() { Intent i = new Intent("a"); i.setData(u(f)); i.addFlags(1); startActivity(i); }')),
    ("parameter", ".java", j(URI_JAVA + "  void f(Intent i) {\n    i.setData(u(f));\n    i.setFlags(268435459);\n  }")),
    ("property", ".kt", k(URI_KT + 'fun f(c: Context) {\n  val intent = Intent("a", u(c, f))\n  intent.flags = 1\n}')),
    ("property-or", ".kt", k(URI_KT + 'fun f(c: Context) {\n  val intent = Intent("a", u(c, f))\n  intent.flags = intent.flags or 1\n}')),
    ("declared", ".kt", k(URI_KT + 'fun f(c: Context) {\n  val share = Intent("a", u(c, f))\n  share.flags = 1\n}')),
    ("apply", ".kt", k(URI_KT + 'fun f(c: Context) = Intent("a").apply {\n  data = u(c, f)\n  flags = 1\n}')),
]


@pytest.mark.parametrize("files", [c[2] for c in GRANTS], ids=[c[0] for c in GRANTS])
def test_platform06_numeric_grant_flags_are_found(tmp_path, files):
    """디컴파일하면 숫자로 남는 읽기·쓰기 권한 위임 플래그는 변수 이름과 Kotlin 의 flags 대입 여부에 관계없이 찾는다."""
    r = grep_item(tmp_path, "PLATFORM-06", files)
    assert r.status == "review" and evidence(r, GRANT), (r.summary, r.evidence)


@pytest.mark.parametrize("files", [
    k(URI_KT + "fun f(c: Context) {\n  paint.flags = 1\n}"), k(URI_KT + "fun f(c: Context) {\n  val p = Paint()\n  p.flags = 1\n}"),
    j(URI_JAVA + "  void f(Window w) { w.addFlags(1); }"), j(URI_JAVA + '  void f() { Intent i = new Intent("a"); i.addFlags(268435456); }'),
    j(URI_JAVA + '  void f(Window w) { Intent i = new Intent("a"); w.addFlags(1); }'),
    k(URI_KT + 'fun f(c: Context) {\n  val intent = Intent("a")\n  intent.flags = 268435456\n}'),
], ids=["paint", "paint-variable", "window", "new-task", "window-next-to-intent", "new-task-kt"])
def test_platform06_other_numeric_flags_are_not_grants(tmp_path, files):
    r = grep_item(tmp_path, "PLATFORM-06", files)
    assert not evidence(r, GRANT), r.evidence


# --- 5: AUTH-09, AUTH-02 -----------------------------------------------------------------------

def test_auth09_summary_names_only_what_was_found(tmp_path):
    """서명 생성 호출만 있는 앱의 요약에 찾지 않은 Protected Confirmation·Secure Enclave 가 나오지 않는다."""
    r = grep_item(tmp_path / "a", "AUTH-09", j("  void a() throws Exception { s.initSign(key); }"))
    assert r.status == "review" and r.evidence
    assert "Protected Confirmation" not in r.summary and "Secure Enclave" not in r.summary, r.summary
    r = binstr(tmp_path, "03_auth.yaml", "AUTH-09", ["SecKeyCreateSignature"])
    assert r.status == "review" and "(1건: 서명 생성 API 참조: 1)" in r.summary and "Secure Enclave" not in r.summary, r.summary
    (tmp_path / "b").mkdir()
    r = binstr(tmp_path / "b", "03_auth.yaml", "AUTH-09", ["kSecAttrTokenIDSecureEnclave"])
    assert r.status == "review" and "(1건: Secure Enclave API 참조: 1)" in r.summary and "서명 생성" not in r.summary, r.summary


OLD_AUTH02 = [      # 바꾸기 전의 정규식 (찾는 줄이 같아야 한다)
    r'"[^"]*\?[^"]*(password|passwd|pwd|pin)=[^"]*"',
    r'(putString|putStringSet|setObject|setValue|setString|\.set\()[^\n]*"[^"]*(access_?token|refresh_?token|id_?token|session_?(id|token|key)|jwt|auth_?token|bearer)[^"]*"',
    r"(WebView|WKWebView|loadUrl|loadRequest|load\(URLRequest)[^\n]*(oauth|authorize|openid|/login|/signin)",
]


def auth02_rewritten() -> list[re.Pattern]:
    found = [p["regex"] for desc in ("URL 쿼리 문자열에 자격증명 전달", "토큰 저장 호출 (저장소 종류 확인)", "WebView 기반 로그인·OAuth 흐름")
             for p in grep_params("AUTH-02")["patterns"] if p["desc"] == desc]
    assert len(found) == 3
    return [re.compile(rx, re.IGNORECASE) for rx in found]


def test_auth02_rewritten_patterns_find_the_same_lines():
    """조각을 무작위로 이어 붙인 줄에서 이전 정규식과 찾는 줄이 같다."""
    words = ["putString(", "putStringSet(", "setValue(", ".set(", '"', '"', '"', " ", ",", "?", "access_token", "jwt", "session_id", "pin=", "password=", "&",
             "WebView", "loadUrl(", "load(URLRequest", "oauth", "/login", "authorize", "(", ")", "; "]
    rnd = random.Random(7)
    lines = ["".join(rnd.choice(words) for _ in range(rnd.randint(2, 14))) for _ in range(20000)]
    for old, new in zip((re.compile(rx, re.IGNORECASE) for rx in OLD_AUTH02), auth02_rewritten()):
        hits = [line for line in lines if old.search(line)]
        assert len(hits) > 50 and hits == [line for line in lines if new.search(line)], new.pattern


def test_auth02_patterns_stay_fast_on_a_long_line():
    size = 16 * 1024
    for unit in ('putString("a', 'putString("', "?", "?pin=", "webview ", "loadUrl oaut", '"a?b', '"jwt', ".set("):
        text = '"' + (unit * size)[:size]
        for rx in auth02_rewritten():
            start = time.perf_counter()
            rx.search(text)
            assert time.perf_counter() - start < 0.15, (rx.pattern[:60], unit)


# --- 6: 런처와 꺼 둔 컴포넌트 ----------------------------------------------------------------------

def tv(name: str = ".TvActivity", kind: str = "activity", extra: str = "", category: str = "LEANBACK_LAUNCHER") -> str:
    return (f'<{kind} android:name="{name}" android:exported="true"{extra}><intent-filter><action android:name="android.intent.action.MAIN"/>'
            f'<category android:name="android.intent.category.{category}"/></intent-filter></{kind}>')


def exported(tmp_path: Path, body: str, app_attrs: str = ""):
    root = write_tree(tmp_path / "m", {"AndroidManifest.xml": manifest(body=body, app_attrs=app_attrs)})
    return run("manifest.exported", Target(platform="android", package=PKG, manifest=str(root / "AndroidManifest.xml")))


@pytest.mark.parametrize("body", [
    tv(), tv() + tv(".PhoneActivity", category="LAUNCHER"), tv(".Tv", "activity-alias", ' android:targetActivity=".MainActivity"'),
], ids=["tv", "tv-and-phone", "alias"])
def test_tv_launcher_is_a_launcher(tmp_path, body):
    """TV 런처(MAIN + LEANBACK_LAUNCHER)는 exported 여야 실행되므로 휴대전화 런처처럼 보호 미흡으로 세지 않는다."""
    r = exported(tmp_path, body)
    assert r.status == "pass", (r.summary, r.evidence)


@pytest.mark.parametrize("body", [
    tv(category="LEANBACK_SETTINGS"), tv(category="DEFAULT"), tv() + '<activity android:name=".Other" android:exported="true"/>',
    tv(".TvService", "service"),
], ids=["tv-settings", "default", "next-to-launcher", "service"])
def test_component_that_is_no_launcher_still_fails(tmp_path, body):
    assert exported(tmp_path, body).status == "fail"


@pytest.mark.parametrize("iid", ["AUTH-01", "PLATFORM-05"])
def test_tag_lists_label_the_tv_launcher_as_launcher(tmp_path, iid):
    xml = manifest(components=".Feature0", body="\n" + tv(".Feature1") + '\n<activity android:name=".Feature2" android:exported="true"/>\n')
    r = grep_item(tmp_path, iid, {"resources/AndroidManifest.xml": xml})
    listed = evidence(r, "exported=true 명시 컴포넌트")
    assert r.status == "review" and any(".Feature2" in line for line in listed) and not any(".Feature1" in line for line in listed), r.evidence
    assert any(".Feature1" in line for line in evidence(r, "런처 화면")), r.evidence


OFF = ' android:enabled="false"'
OPEN_SERVICE = '<service android:name=".Sync" android:exported="true"{}/>'


@pytest.mark.parametrize("body, app_attrs", [
    (OPEN_SERVICE.format(OFF), ""), (OPEN_SERVICE.format(""), OFF.strip()),
    ('<activity-alias android:name=".Alt" android:targetActivity=".MainActivity" android:exported="true"' + OFF + "/>", ""),
    ('<receiver android:name=".Rx" android:exported="true" android:permission="android.permission.CAMERA"' + OFF + "/>", ""),
], ids=["component", "application", "alias", "weak-permission"])
def test_disabled_component_needs_a_check_instead_of_failing(tmp_path, body, app_attrs):
    """매니페스트에서 꺼 둔 컴포넌트는 지금 호출할 수 없지만 앱이 실행 중 켤 수 있으므로 취약도 양호도 아닌 확인필요다."""
    r = exported(tmp_path, body, app_attrs)
    assert r.status == "review" and "비활성" in r.summary and "실행 중 활성화" in r.summary, (r.summary, r.evidence)
    assert len(r.data["disabled"]) == 1 and any("실행 중 활성화 가능" in line for line in r.evidence), (r.data, r.evidence)


@pytest.mark.parametrize("body", [
    OPEN_SERVICE.format(OFF) + '<service android:name=".Open" android:exported="true"/>', OPEN_SERVICE.format(' android:enabled="true"'),
    OPEN_SERVICE.format(' android:enabled="@bool/sync_on"'),
    '<activity android:name=".Target" android:exported="false"' + OFF + '/><activity-alias android:name=".Alt" android:targetActivity=".Target" android:exported="true"/>',
], ids=["another-open", "enabled", "unresolved", "alias-of-disabled-target"])
def test_enabled_component_still_fails(tmp_path, body):
    """켜진 컴포넌트가 하나라도 있거나, 값을 해석하지 못했거나, 별칭의 대상만 꺼진 경우의 판정은 그대로다."""
    r = exported(tmp_path, body)
    assert r.status == "fail", (r.summary, r.evidence)
    assert "@bool" not in body or r.data["disabled"] == [], r.data


def test_disabled_component_that_is_protected_keeps_its_pass(tmp_path):
    body = '<service android:name=".Sync" android:exported="false"' + OFF + "/>"
    assert exported(tmp_path, body).status == "pass"


# --- 7: 키 인증 유효 시간의 후킹 관측 ---------------------------------------------------------------

BUILDER = "android.security.keystore.KeyGenParameterSpec$Builder"
VALIDITY = "setUserAuthenticationValidityDurationSeconds"


def validity_event(tmp_path: Path, seconds: int) -> dict:
    sent = run_with_stubs(tmp_path, "biometric_android", [{"hook": f"{BUILDER}.{VALIDITY}", "args": [seconds]}])
    events = [m for m in sent if VALIDITY in str(m.get("api", ""))]
    assert len(events) == 1, sent
    return events[0]


@node_only
@pytest.mark.parametrize("seconds, tags, items", [
    (30, {"biometric", "validity-positive", "device-credential"}, {"AUTH-04", "AUTH-05", "CRYPTO-12"}),
    (0, {"biometric", "device-credential"}, {"AUTH-04", "AUTH-05", "CRYPTO-12"}),
    (-1, {"biometric"}, {"AUTH-04", "CRYPTO-12"}),
])
def test_validity_duration_reaches_auth05_as_device_credential(tmp_path, seconds, tags, items):
    """-1 이 아닌 유효 시간은 기기 자격증명으로도 키가 풀리므로 AUTH-05 가 보고, 확인필요가 된다. -1 은 AUTH-05 의 양호 근거가 되지 않도록 보내지 않는다."""
    event = validity_event(tmp_path, seconds)
    assert set(event["tags"]) == tags and set(event["items"]) == items, event
    if "AUTH-05" in items:
        r = observe_item("AUTH-05", "android", hev("biometric_android", event["api"], event["tags"], event["items"], event["args"]))
        assert r.status == "review", (r.summary, r.evidence)


def test_validity_event_overrules_a_biometric_only_prompt():
    """생체 전용 프롬프트가 함께 관측되어도 기기 자격증명으로 풀리는 키가 있으면 양호가 아니다. 생체 전용 프롬프트만 있을 때의 판정은 그대로다."""
    prompt = hev("biometric_android", "BiometricPrompt$PromptInfo$Builder.setAllowedAuthenticators", ["biometric"], ["AUTH-05"], ["BIOMETRIC_STRONG"])
    key = hev("biometric_android", f"KeyGenParameterSpec.{VALIDITY}", ["biometric", "validity-positive", "device-credential"], ["AUTH-04", "AUTH-05", "CRYPTO-12"], ["key", "seconds=30"])
    assert observe_item("AUTH-05", "android", prompt).status == "pass"
    assert observe_item("AUTH-05", "android", prompt, key).status == "review"


# --- 8: RESILIENCE-01, PRIVACY-12 --------------------------------------------------------------

CHECKED, SU_LIST, SU_DIR, SU_TEXT = "su 바이너리·Superuser·Magisk 경로 검사", "su 바이너리·Superuser·Magisk 경로 목록", "디렉터리별 su 파일 검사", "su·Superuser·Magisk 경로 문자열"

ROOT_CHECKS = [
    ("file", CHECKED, j('  boolean a() { return new File("/system/xbin/su").exists(); }')),
    ("file-kt", CHECKED, k('fun rooted() = File("/system/xbin/su").exists()')),
    ("own-helper", CHECKED, j('  boolean a() { return fileExists("/system/xbin/su"); }')),
    ("access", CHECKED, j('  boolean a() throws Exception { return Os.access("/system/xbin/su", OsConstants.F_OK); }')),
    ("constant", CHECKED, j('  static final String SU = "/system/xbin/su";\n  boolean a() { return new File(SU).exists(); }')),
    ("constant-kt", CHECKED, k('const val SU: String = "/system/xbin/su"\nfun rooted() = File(SU).exists()')),
    ("list", SU_LIST, j('  static final String[] P = {"/sbin/su", "/system/bin/su"};')),
    ("list-with-packages", SU_LIST, j('  boolean a() { return any(new String[]{"/system/app/Superuser.apk", "/sbin/su", "/data/app/eu.chainfire.supersu-1/base.apk"}); }')),
    ("list-lines", SU_LIST, k('val p = listOf(\n  "/sbin/su",\n  "/system/bin/su",\n)')),
    ("directories", SU_DIR, j('  boolean a() { for (String p : System.getenv("PATH").split(":")) { if (new File(p, "su").exists()) return true; } return false; }')),
    ("smali", CHECKED, {f"{APP}/Box.smali": ".class public Lcom/example/fake/Box;\n.method a()Z\n    new-instance v0, Ljava/io/File;\n    const-string v1, \"/system/xbin/su\"\n"
                                              "    invoke-direct {v0, v1}, Ljava/io/File;-><init>(Ljava/lang/String;)V\n.end method\n"}),
]


@pytest.mark.parametrize("desc, files", [c[1:] for c in ROOT_CHECKS], ids=[c[0] for c in ROOT_CHECKS])
def test_resilience01_checked_su_path_is_an_implementation_trace(tmp_path, desc, files):
    """su 경로 하나라도 파일 검사에 넘기면 탐지 구현 흔적이다. 보조 근거에 그치는 것은 그대로다."""
    r = grep_item(tmp_path, "RESILIENCE-01", files)
    assert is_trace("RESILIENCE-01", r) and evidence(r, desc), (r.summary, r.evidence)


@pytest.mark.parametrize("files", [
    j('  static final String SU = "/system/xbin/su";'), j('  void a() throws Exception { Runtime.getRuntime().exec("/system/xbin/su"); }'),
    j('  static final String SU = "/system/xbin/su";\n  void a() throws Exception { Runtime.getRuntime().exec(SU); }'), j('  void a() { Shell.su("/system/xbin/su"); }'),
], ids=["constant-only", "run", "run-constant", "root-shell"])
def test_resilience01_lone_su_path_is_no_detection(tmp_path, files):
    """검사에 쓰이는지 보이지 않는 경로 문자열과 su 를 실행하는 코드는 '루팅 탐지 구현 흔적' 이 아니라 쓰임새를 확인할 문자열이다."""
    r = grep_item(tmp_path, "RESILIENCE-01", files)
    assert r.status == "review" and "구현 흔적 발견" not in r.summary and evidence(r, SU_TEXT), (r.summary, r.evidence)


@pytest.mark.parametrize("files", [j('  File a(String d) { return new File(d, "sub"); }'), j('  String a = "/system/xbin/sum";')], ids=["sub-directory", "other-path"])
def test_resilience01_other_paths_are_not_su(tmp_path, files):
    r = grep_item(tmp_path, "RESILIENCE-01", files)
    assert r.status == "review" and not evidence(r, "su"), (r.summary, r.evidence)


@pytest.mark.parametrize("code, wanted, unwanted", [
    ('  void a() { sendBroadcast(new Intent("com.example.fake.action.PROFILE_UPDATED")); }', "프로필 변경을 알리는", "열람·정정 기능 참조"),
    ("  void a() { track(profileEdited); }", "프로필 변경을 알리는", "열람·정정 기능 참조"),
    ("  void a() { api.updateProfile(p); }", "열람·정정 기능 참조", "프로필 변경을 알리는"),
    ("  void a() { nav.go(R.id.profile_edit); }", "열람·정정 기능 참조", "프로필 변경을 알리는"),
    ("  void a() { go(ProfileEditActivity.class); }", "열람·정정 기능 참조", "프로필 변경을 알리는"),
], ids=["event", "edited", "update", "edit", "edit-screen"])
def test_privacy12_label_says_what_the_line_shows(tmp_path, code, wanted, unwanted):
    """PROFILE_UPDATED 는 변경을 알리는 이벤트 이름이지 열람·정정 기능이 아니다. 상태(보조 근거)는 그대로다."""
    r = grep_item(tmp_path, "PRIVACY-12", j(code))
    assert is_trace("PRIVACY-12", r) and evidence(r, wanted) and not evidence(r, unwanted), (r.summary, r.evidence)


# --- 9: PRIVACY-01 -----------------------------------------------------------------------------

def permissions(tmp_path: Path, name: str):
    root = write_tree(tmp_path / "m", {"AndroidManifest.xml": manifest(permissions=f'<uses-permission android:name="{name}"/>')})
    return run("manifest.permissions", Target(platform="android", package=PKG, manifest=str(root / "AndroidManifest.xml")))


@pytest.mark.parametrize("name", [
    "RANGING", "UWB_RANGING", "ACCESS_LOCAL_NETWORK", "health.READ_HEART_RATE", "health.READ_MEDICAL_DATA_VACCINES", "EYE_TRACKING_COARSE", "EYE_TRACKING_FINE", "FACE_TRACKING",
    "HAND_TRACKING", "HEAD_TRACKING", "BODY_TRACKING", "SCENE_UNDERSTANDING_COARSE", "SCENE_UNDERSTANDING_FINE",
])
def test_documented_runtime_permissions_are_dangerous(tmp_path, name):
    r = permissions(tmp_path, f"android.permission.{name}")
    assert r.status == "review" and any(name in line for line in r.evidence), (r.summary, r.evidence)


@pytest.mark.parametrize("name", ["health.WRITE_DEVICE_UDI", "health.START_ONBOARDING", "FOREGROUND_SERVICE_HEALTH", "INTERNET"])
def test_permissions_granted_without_a_question_are_not_dangerous(tmp_path, name):
    """공식 참조에서 일반·서명 수준인 두 헬스 권한은 사용자에게 묻는 권한이 아니다."""
    assert permissions(tmp_path, f"android.permission.{name}").status == "pass"
    assert not am.is_runtime_permission(f"android.permission.{name}")


# --- 정규식 시간 --------------------------------------------------------------------------------

SIZE = 16 * 1024
UNITS = [
    "sendBroadcast(", "sendBroadcast(a", ";a.sendBroadcast(", ".sendBroadcast(i, ", " ", "\n.", "{", ";", '"', '"/a/su",', 'a1="/a/su";File(', "File(a, ", "check(", "Intent a=b;",
    "val a = Intent(b)\n", "Intent(a).apply {", "intent.flags = a or ", "Intent a = b; a.addFlags(4);", "a = getIntent();", "startActivity(intent)", "fun f(intent: Intent) ",
    "getParcelable(", "startActivity(getParcelable", "::send", '"javascript:', "equals(a, ", "cardN", "cvc", "setImportantForAccessibility(a", "importantForAccessibility=\"no card",
    '<a b:importantForAccessibility="no" ', '<a b:id="card', 'const-string v1, "/a/su"\n', "profile_updated", "Intent =",
]
HEADS = ["", "sendBroadcast(", "startActivity(", "Intent a =", ": Intent =", "File(", '"/', "val a = Intent(b)\n"]


def numbered(form: str) -> str:
    return "".join(form.format(i) for i in range(SIZE // len(form) + 1))[:SIZE]


HOSTILE = [head + (unit * (SIZE // len(unit) + 1))[:SIZE] for head in HEADS for unit in UNITS] + [
    numbered(form) for form in ("Intent a{0}=b;", "Intent a{0}, ", "val a{0} = Intent(b)\n", "a{0}: Intent, ", "a{0} = getIntent();", 'a{0}="/a/su";', 'a{0}="/a/su";b(')]


@pytest.mark.parametrize("iid", ["AUTH-02", "PLATFORM-06", "PLATFORM-07", "PLATFORM-08", "PLATFORM-16", "PRIVACY-12", "RESILIENCE-01"])
def test_patterns_stay_fast_on_hostile_lines(iid):
    """한 줄 16 KB 에서 정규식 하나의 시간이 짧게 유지된다."""
    params = grep_params(iid)
    for key in ("patterns", "usage_patterns", "review_patterns"):
        for p in params.get(key) or []:
            safe = p.get("safe") or []
            for rx in (p["regex"], *([safe] if isinstance(safe, str) else safe)):
                compiled = re.compile(rx, re.MULTILINE | (re.IGNORECASE if "i" in str(p.get("flags", "")) else 0))
                for text in HOSTILE:
                    start = time.perf_counter()
                    for _ in compiled.finditer(text):
                        pass
                    assert time.perf_counter() - start < 0.25, (iid, rx[:120], text[:60])
