"""PLATFORM 항목 source.grep 행의 재검토에서 나온 잘못된 근거와 새 확정 양호의 회귀.

앞선 변경이 함께 들여온 결함을 시험한다: SDK 만 켠 JavaScript 가 확정 양호가 되던 일, 권한 요청·앱 자체 클래스·검사 함수·다른 메서드의 같은 이름 변수처럼
항목과 무관한 코드가 증적에 오르던 일, 길이에 비례하지 않던 정규식. 줄인 규칙마다 계속 찾아야 하는 실제 형태를 함께 둔다. 코드와 값은 모두 지어낸 것이다.
"""
from __future__ import annotations

import re
import time

import pytest

from tests.test_api_families import ITEMS, grep_item, j, k
from tests.test_gap_platform import ROWS, field, found, layout, lib, row, supports
from tests.test_grep_scope import ASK, grep_errors
from tests.test_unproven_static import grep, is_proven, write_tree
from xraygun.checks import source_grep as sg


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def cases(*items: tuple):
    """(이름, 값...) 목록을 이름이 드러나는 매개변수로 만든다."""
    return pytest.mark.parametrize("value", [i[1:] if len(i) > 2 else i[1] for i in items], ids=[i[0] for i in items])


def is_proven_row(iid: str, result) -> bool:
    """항목을 단독으로 양호로 만드는 pass 인지 (행의 support_only 까지 반영)."""
    return is_proven(result) and row(iid).get("support_only") is not True


# --- PLATFORM-08: SDK 가 켠 JavaScript -----------------------------------------------------------
@cases(
    ("자바 리터럴", "  void open(WebView w) { w.getSettings().setJavaScriptEnabled(true); }"),
    ("변수", "  void open(WebSettings s, boolean on) { s.setJavaScriptEnabled(on); }"),
    ("커스텀 스킴 통로", '  void open(WebView w) { w.getSettings().setJavaScriptEnabled(true); }\n'
                    '  public boolean shouldOverrideUrlLoading(WebView v, String u) { return u.startsWith("bridge://"); }'),
)
def test_javascript_enabled_only_by_a_library_is_not_a_proven_pass(tmp_path, value):
    """라이브러리 코드만 JavaScript 를 켜도 앱의 WebView 노출면이므로 확인필요이고, 증적이 그 파일을 가리킨다."""
    r = grep_item(tmp_path, "PLATFORM-08", lib(value))
    assert r.status == "review" and found(r, "JavaScript 활성화", "androidx/core/fake/Helper.java"), (r.summary, r.evidence)


@cases(
    ("끄는 호출", "  void open(WebSettings s) { s.setJavaScriptEnabled(false); }"),
    ("주석", "  // s.setJavaScriptEnabled(true);\n  int v;"),
    ("가로채기 콜백만", "  public boolean shouldOverrideUrlLoading(WebView v, String u) { return false; }"),
)
def test_library_code_without_enabled_javascript_keeps_the_proven_pass(tmp_path, value):
    """JavaScript 를 켜지 않은 라이브러리의 콜백은 통로가 되지 않으므로 앱의 사용으로 세지 않는다."""
    r = grep_item(tmp_path, "PLATFORM-08", lib(value))
    assert is_proven(r), (r.summary, r.evidence)


def test_app_calls_come_before_library_calls_in_the_evidence(tmp_path):
    body = "  void open(WebSettings s) { s.setJavaScriptEnabled(true); }"
    r = grep_item(tmp_path, "PLATFORM-08", {**lib(body), **j(body)})
    lines = found(r, "JavaScript 활성화")
    assert r.status == "review" and len(lines) == 2 and "Box.java" in lines[0] and "Helper.java" in lines[1], r.evidence


def test_library_usages_need_the_library_key(tmp_path):
    """library 를 적지 않은 usage_patterns 는 전과 같이 라이브러리 코드에서 찾지 않는다."""
    tree = write_tree(tmp_path, {"Pods/Fake/Web.swift": "prefs.javaScriptEnabled = true\n", "App/Main.swift": "let a = 1\n"})
    params = {**ASK, "patterns": [{"regex": "zzz_none", "desc": "없음"}], "exts": [".swift"]}
    usage = {"regex": r"javaScriptEnabled\s*=\s*true", "desc": "JavaScript 활성화"}
    assert grep(tree, platform="ios", **{**params, "usage_patterns": [usage]}).status == "pass"
    r = grep(tree, platform="ios", **{**params, "usage_patterns": [{**usage, "library": True}]})
    assert r.status == "review" and any("Pods/Fake/Web.swift:1" in e for e in r.evidence), (r.summary, r.evidence)


def test_validator_checks_the_library_key():
    usage = {"regex": "a", "desc": "d"}
    assert grep_errors(**ASK, usage_patterns=[{**usage, "library": True}]) == []
    for wrong in ("yes", False, 1):
        assert any("library" in e for e in grep_errors(**ASK, usage_patterns=[{**usage, "library": wrong}])), wrong
    assert any("library" in e for e in grep_errors(**{**ASK, "patterns": [{**usage, "library": True}]}))


# --- PLATFORM-07: Activity Result 계약 -------------------------------------------------------------
@cases(
    ("줄을 나눈 권한 요청", k("class A : B() {\n  val p = registerForActivityResult(\n    ActivityResultContracts.RequestPermission()\n  ) { }\n}")),
    ("이름 붙은 인자", k("class A : B() {\n  val p = registerForActivityResult(\n    contract = ActivityResultContracts.RequestMultiplePermissions(),\n  ) { }\n}")),
    ("Compose 권한 요청", k("@Composable fun F() {\n  val p = rememberLauncherForActivityResult(contract = RequestPermission()) { }\n}")),
    ("Compose 줄 나눔", k("@Composable fun F() {\n  val p = rememberLauncherForActivityResult(\n    contract = ActivityResultContracts.RequestPermission(),\n    onResult = { },\n  )\n}")),
    ("앱 자체 요청 객체", j("  void f() { this.queue.add(new GetContent(this.id)); }")),
    ("앱 자체 문서 명령", j("  void f() { run(new OpenDocument(this.path), new PickContact()); }")),
)
def test_permission_requests_and_own_classes_are_not_implicit_intents(tmp_path, value):
    """권한 요청 계약과 이름이 같은 앱 클래스는 다른 앱에 Intent 를 보내지 않는다."""
    r = grep_item(tmp_path, "PLATFORM-07", value)
    assert r.status == "pass" and not found(r, "Box"), (r.summary, r.evidence)


@cases(
    ("줄을 나눈 콘텐츠 선택", k("class A : B() {\n  val p = registerForActivityResult(\n    ActivityResultContracts.GetContent()\n  ) { }\n}")),
    ("이름 붙은 인자", k("@Composable fun F() {\n  val p = rememberLauncherForActivityResult(contract = TakePicture()) { }\n}")),
    ("자바 중첩 클래스 import", j("  void f() { this.l = a(new GetContent(), this.cb); }", "import androidx.activity.result.contract.ActivityResultContracts.GetContent;")),
    ("jadx 표기", j("  void f() { this.l = registerForActivityResult(new ActivityResultContracts.OpenDocument(), this.cb); }")),
)
def test_contracts_that_start_other_apps_stay_reported(tmp_path, value):
    r = grep_item(tmp_path, "PLATFORM-07", value)
    assert r.status == "review" and found(r, "암시적 Intent", "Box"), (r.summary, r.evidence)


@cases(
    ("줄을 나눈 호출", k("class A : B() {\n  fun p() = PendingIntent\n    .getActivity(this, 0, Intent(this, A::class.java), 0)\n}")),
    ("정적 import", k("class A : B() {\n  fun p() = getBroadcast(this, 0, Intent(this, A::class.java), 0)\n}", "import android.app.PendingIntent.getBroadcast")),
)
def test_pending_intents_in_other_notations_are_not_a_proven_pass(tmp_path, value):
    """명시적 Intent 를 담아도 PendingIntent 의 플래그 확인이 남으므로 패턴 없음으로 확정하지 않는다."""
    r = grep_item(tmp_path / "a", "PLATFORM-07", value)
    assert r.status == "review" and found(r, "PendingIntent 생성", "Box.kt"), (r.summary, r.evidence)
    own = {path: text.replace("PendingIntent", "ScreenIntent") for path, text in value.items()}
    assert not found(grep_item(tmp_path / "b", "PLATFORM-07", own), "Box.kt")


# --- PLATFORM-11: 화면에 표시하는 비밀 --------------------------------------------------------------
SHOWN = "비밀 이름의 값을 화면에 표시"


def java(statement: str) -> dict[str, str]:
    return j(f"  void f() {{\n    {statement}\n  }}")


def kotlin(statement: str) -> dict[str, str]:
    return k(f"fun f() {{\n    {statement}\n}}")


@cases(
    ("Snackbar 의 기준 뷰", java('Snackbar.make(passwordInput, "저장됨", 0).show();')),
    ("Snackbar 의 바인딩 뷰", java('Snackbar.make(this.binding.password, "저장됨", 0).show();')),
    ("검사 함수의 결과", java("Toast.makeText(this, this.rules.check(password), 1).show();")),
    ("오류 문구 함수", java("this.err.setText(errorFor(password));")),
    ("덧붙인 검사 결과", java('Toast.makeText(this, "결과 " + validate(pin), 1).show();')),
    ("강도 계산", java("this.bar.setText(strengthOf(password));")),
    ("코틀린 검사 함수", kotlin("label.text = validate(password)")),
    ("코틀린 when 의 대상", kotlin('label.text = when (password) { "" -> "입력 필요" else -> "입력됨" }')),
    ("문구 객체", kotlin("label.text = strings.password")),
    ("현지화 문구 객체", java("this.label.setText(L10n.password);")),
    ("입력 오류 객체", k("@Composable fun F(state: S) { Text(text = state.errors.password) }")),
    ("핀 게시물의 제목", kotlin('label.text = "${pin.title}"')),
    ("다음 인자의 토큰", kotlin("val r = Req(text = prompt, apiToken)")),
    ("마스킹 입력 필드 채우기", java("this.etPassword.setText(this.savedPassword);")),
    ("입력 필드 이름이 뒤에 오는 형태", kotlin("binding.passwordField.setText(password)")),
    ("형 변환한 클립보드", java('((ClipboardManager) getSystemService("clipboard")).setText(otp);')),
    ("변수로 받은 클립보드", java("ClipboardManager cm = this.board;\n    cm.setText(otp);")),
)
def test_values_that_are_not_displayed_are_not_reported(tmp_path, value):
    """비밀 이름이 뷰·검사 함수의 인자·문구 객체로만 쓰이면 비밀의 표시가 아니다."""
    r = grep_item(tmp_path, "PLATFORM-11", value)
    assert not found(r, SHOWN), r.evidence


@cases(
    ("표시 전용 뷰", java("this.tvOtp.setText(otp);")),
    ("이름에 password 가 든 표시 뷰", java("this.passwordTextView.setText(password);")),
    ("Snackbar 문구", java('Snackbar.make(passwordInput, "비밀번호 " + password, 0).show();')),
    ("Snackbar 의 호출로 얻은 뷰", java("Snackbar.make(this.root.getView(a, b), password, 0).show();")),
    ("널 검사를 거친 값", java("this.tv.setText(checkNotNull(password));")),
    ("검사 뒤의 표시", java("if (isValid(password)) this.tv.setText(password);")),
    ("표시 상태에 따른 값", java('this.tv.setText(isShown() ? password : "***");')),
    ("클립보드와 표시", java("ClipboardManager cm = this.board;\n    cm.setText(a);\n    this.tv.setText(password);")),
    ("긴 문구 뒤의 값", java('Toast.makeText(this.binding.getRoot().getContext().getApplicationContext(), "안내 " + this.profile.getDisplayName() + " 님의 임시 비밀번호 " + this.response.password, 1).show();')),
    ("Compose 의 이름 붙은 인자", k("@Composable fun F(state: S) {\n  Text(\n    modifier = Modifier,\n    text = state.password,\n  )\n}")),
    ("줄을 나눈 대입", kotlin("label.text =\n      user.password")),
    ("템플릿", kotlin('label.text = "인증번호 ${user.otp}"')),
)
def test_displayed_secrets_stay_reported(tmp_path, value):
    r = grep_item(tmp_path, "PLATFORM-11", value)
    assert found(r, SHOWN), r.evidence


@cases(
    ("다음 메서드의 같은 이름 인자", '  void a() {\n    String str = "Bearer " + this.token;\n    go(str);\n  }\n  public void setTitle(String str) {\n    this.title.setText(str);\n  }'),
    ("형이 다른 둘째 인자", "  void a() {\n    String str = this.password;\n    go(str);\n  }\n  public void b(int i, CharSequence str) {\n    this.title.setText(str);\n  }"),
    ("다른 형의 인자", "  void a() {\n    String str = this.password;\n    go(str);\n  }\n  public void b(Object str) {\n    this.title.setText(str);\n  }"),
    ("반복문의 새 변수", "  void a(List<String> l) {\n    String str = this.password;\n    go(str);\n    for (String str : l) { this.title.setText(str); }\n  }"),
    ("다시 넣은 값", '  void a() {\n    String s = password;\n    s = "완료";\n    this.title.setText(s);\n  }'),
    ("검사 결과", "  void a() {\n    String error = validatePassword(password);\n    this.err.setText(error);\n  }"),
    ("해시 값", "  void a() {\n    String s = sha256(password);\n    this.tv.setText(s);\n  }"),
)
def test_a_variable_of_another_scope_is_not_the_secret(tmp_path, value):
    """jadx 는 메서드마다 str 같은 이름을 다시 쓰므로 새로 선언되거나 값이 바뀐 뒤의 표시는 비밀의 표시로 보지 않는다."""
    r = grep_item(tmp_path, "PLATFORM-11", j(value))
    assert not found(r, SHOWN), r.evidence


@cases(
    ("같은 메서드", '  void a() {\n    String str = "Bearer " + this.token;\n    this.n++;\n    this.title.setText(str);\n  }'),
    ("서식 함수", '  void a() {\n    String s = String.format("%s", password);\n    this.tv.setText(s);\n  }'),
    ("비교문", "  void a() {\n    String s = this.password;\n    if (s == null) return;\n    this.tv.setText(s);\n  }"),
)
def test_a_variable_holding_the_secret_stays_reported(tmp_path, value):
    r = grep_item(tmp_path, "PLATFORM-11", j(value))
    assert found(r, SHOWN), r.evidence


# --- PLATFORM-11: 입력 필드 -----------------------------------------------------------------------
@cases(
    ("비교식이 든 바인딩", '<EditText android:id="@+id/password" android:enabled="@{a > b}" android:inputType="textPassword"/>'),
    ("작은따옴표 바인딩", "<EditText android:id=\"@+id/password\" android:enabled='@{a > b}' android:inputType=\"textPassword\"/>"),
    ("십진수 비밀번호", '<EditText android:id="@+id/password" android:inputType="129"/>'),
    ("십진수 숫자 비밀번호", '<EditText android:id="@+id/pin" android:inputType="18"/>'),
    ("비서 이름", '<EditText android:id="@+id/secretary" android:inputType="text"/>'),
    ("검색창", '<EditText android:id="@+id/search" android:hint="Search passwords"/>'),
    ("한글 검색창", '<EditText android:id="@+id/search" android:hint="비밀번호 검색"/>'),
    ("메일의 참조", '<EditText android:id="@+id/et_cc" android:hint="참조"/>'),
)
def test_protected_or_unrelated_fields_are_not_reported(tmp_path, value):
    """보호가 태그에 드러나거나 비밀을 받지 않는 필드. 한 줄과 여러 줄 표기의 결과가 같다."""
    for n, tag in enumerate((value, value.replace(" android:", "\n        android:"))):
        r = grep_item(tmp_path / str(n), "PLATFORM-11", layout(tag))
        assert not found(r, "민감 입력 필드"), r.evidence


@cases(
    ("비교식 뒤의 일반 형식", '<EditText android:id="@+id/password" android:enabled="@{a > b}" android:inputType="text"/>'),
    ("다음 태그의 보호", '<EditText android:id="@+id/password"/>\n    <EditText android:id="@+id/other" android:inputType="textPassword"/>'),
    ("십진수 보이는 비밀번호", '<EditText android:id="@+id/password" android:inputType="145"/>'),
    ("비밀 값", '<EditText android:id="@+id/api_secret" android:inputType="text"/>'),
)
def test_unmasked_fields_stay_reported(tmp_path, value):
    r = grep_item(tmp_path, "PLATFORM-11", layout(value))
    assert len(found(r, "민감 입력 필드")) == 1, r.evidence


@cases(
    ("스타일", '<EditText android:id="@+id/password" style="@style/PasswordField"/>'),
    ("정수 자원", '<EditText android:id="@+id/password" android:inputType="@integer/password_type"/>'),
)
def test_the_field_label_does_not_claim_a_missing_input_type(tmp_path, value):
    """스타일·자원으로 지정한 inputType 은 태그에서 확인되지 않을 뿐이므로 지정되지 않았다고 쓰지 않는다."""
    lines = found(grep_item(tmp_path, "PLATFORM-11", layout(value)), "민감 입력 필드")
    assert len(lines) == 1 and "드러나지 않는" in lines[0] and "지정되지 않은" not in lines[0], lines


# --- PLATFORM-03·05·06·01 ------------------------------------------------------------------------
@cases(
    ("영상 자막", java("this.tv.setText(this.textClip.getText());")),
    ("영상 편집", java('this.videoClip.setText("제목");')),
    ("미디어 조각", java("this.mediaClip.getClip();")),
    ("조각 서비스", kotlin("clipService.getClip(id)")),
    ("파일 공유의 URI 권한", java('intent.setClipData(ClipData.newRawUri("", uri));')),
    ("파일 공유의 콘텐츠 URI", java('intent.setClipData(ClipData.newUri(getContentResolver(), "a", uri));')),
)
def test_clips_that_are_not_the_clipboard_are_not_reported(tmp_path, value):
    r = grep_item(tmp_path, "PLATFORM-03", value)
    assert supports("PLATFORM-03", r) and not found(r, "Box"), (r.summary, r.evidence)


@cases(
    ("클립보드 변수", java("this.clipboard.setText(t);")),
    ("관리자 약어", java("this.clipManager.setText(t);")),
    ("널 가능 호출", kotlin("clipboardService?.getText()")),
    ("URI 복사", java('this.cm.setPrimaryClip(ClipData.newUri(r, "a", uri));')),
    ("복사할 글", java('ClipData c = ClipData.newPlainText("a", t);')),
)
def test_clipboard_calls_stay_reported(tmp_path, value):
    r = grep_item(tmp_path, "PLATFORM-03", value)
    assert r.status == "review" and found(r, "클립보드", "Box"), (r.summary, r.evidence)


@cases(
    ("함수 인자 선언", k("fun launch(callingActivity: Activity) { callingActivity.startActivity(i) }")),
    ("생성자 인자 선언", k("class Nav(callingActivity: Activity)")),
    ("인자로 넘긴 화면", k("class Nav(val callingActivity: Activity) { fun f() = Intent(callingActivity, B::class.java) }")),
    ("이름만 같은 문자열 인자", k("fun log(callingPackage: String) { }")),
)
def test_parameters_named_like_the_caller_are_not_a_permission_check(tmp_path, value):
    r = grep_item(tmp_path, "PLATFORM-05", value)
    assert not found(r, "호출자 권한 검증"), r.evidence


@cases(
    ("패키지 비교", kotlin('if (callingPackage != "com.example.peer") finish()')),
    ("허용 목록", kotlin("if (callingPackage !in allowed) finish()")),
    ("호출 화면의 패키지", kotlin('check(callingActivity?.packageName == "com.example.peer")')),
    ("반환", kotlin('return callingPackage == "com.example.peer"')),
)
def test_caller_checks_stay_reported(tmp_path, value):
    assert found(grep_item(tmp_path, "PLATFORM-05", value), "호출자 권한 검증", "Box.kt")


def test_numeric_grant_flag_in_a_new_intent_chain(tmp_path):
    """상수가 숫자로 바뀐 jadx 출력에서 변수 없이 이어 쓴 호출도 찾고, 화면 전환 플래그와 다른 객체의 플래그는 찾지 않는다."""
    r = grep_item(tmp_path / "a", "PLATFORM-06", java('startActivity(new Intent("a").setData(u).addFlags(1));'))
    assert r.status == "review" and found(r, "URI 권한 위임 플래그"), (r.summary, r.evidence)
    for n, code in enumerate(('startActivity(new Intent("a").addFlags(268435456));', 'startActivity(new Intent("a")); this.w.setFlags(1);',
                              "h(new Intent(this, A.class).setFlags(67108864), 134217728);", 'go(new Intent("a", b(c)), x.addFlags(3));')):
        assert not found(grep_item(tmp_path / str(n), "PLATFORM-06", java(code)), "URI 권한 위임"), code


NEW_INTENT = "  public void onNewIntent(Intent intent) {\n    this.w.loadUrl(intent.getData().toString());\n  }"


@pytest.mark.parametrize("result", [
    "  public void onActivityResult(int a, int b, Intent data) { super.onActivityResult(a, b, data); }",
    "  public void onActivityResult(int a, int b, Intent data) {\n    if (b == -1) {\n      this.x = data.getData();\n    }\n  }",
], ids=["한 줄 본문", "여러 줄 본문"])
def test_an_activity_result_does_not_hide_the_next_method(tmp_path, result):
    """직접 띄운 화면의 결과만 제외하고, 바로 뒤의 onNewIntent 가 받는 외부 Intent 데이터는 보고한다."""
    r = grep_item(tmp_path / "a", "PLATFORM-01", j(f"{result}\n{NEW_INTENT}"))
    assert r.status == "review" and len(found(r, "Intent 데이터(URI) 수신", "this.w.loadUrl")) == 1, (r.summary, r.evidence)
    assert not found(grep_item(tmp_path / "b", "PLATFORM-01", j(result)), "Intent 데이터(URI) 수신")


@cases(
    ("자바 intent 이름 한 줄", j("  void onActivityResult(int a, int b, Intent intent) { this.x = intent.getData(); }")),
    ("자바 intent 이름 여러 줄", j("  void onActivityResult(int a, int b, Intent intent) {\n    this.x = intent.getData();\n  }")),
    ("자바 data 이름 한 줄", j("  void onActivityResult(int a, int b, Intent data) { this.x = data.getData(); }")),
    ("코틀린 한 줄", k("class A : B() {\n  override fun onActivityResult(a: Int, b: Int, data: Intent?) { x = data?.data }\n}")),
    ("코틀린 여러 줄", k("class A : B() {\n  override fun onActivityResult(a: Int, b: Int, data: Intent?) {\n    super.onActivityResult(a, b, data)\n    x = data?.data\n  }\n}")),
)
def test_results_of_own_requests_are_not_deep_links(tmp_path, value):
    """앱이 띄운 화면이 돌려준 URI 는 외부에서 들어오는 딥링크가 아니다. 같은 코드가 다른 메서드에 있으면 보고한다."""
    r = grep_item(tmp_path / "a", "PLATFORM-01", value)
    assert supports("PLATFORM-01", r) and not found(r, "Box"), (r.summary, r.evidence)
    other = {path: text.replace("onActivityResult", "handle") for path, text in value.items()}
    assert found(grep_item(tmp_path / "b", "PLATFORM-01", other), "Intent 데이터(URI) 수신", "Box")


# --- PLATFORM-12·13·16 --------------------------------------------------------------------------
@cases(
    ("다른 메서드의 같은 이름 뷰", j('  void n() {\n    NotificationCompat.Builder b = new NotificationCompat.Builder(this, "c");\n    go(b.build());\n  }\n  void g(View b, int i) { b.setVisibility(i); }')),
    ("코틀린 같은 이름 인자", k('fun n() {\n  val b = NotificationCompat.Builder(this, "c")\n  go(b.build())\n}\nfun g(b: View, i: Int) { b.setVisibility(i) }')),
    ("알림 다음 줄의 뷰", kotlin('val n = NotificationCompat.Builder(this, "c").build()\n    progress.setVisibility(level)')),
    ("알림 체인 다음의 뷰 찾기", kotlin('val n = NotificationCompat.Builder(this, "c")\n      .build()\n    findViewById(R.id.a).setVisibility(level)')),
)
def test_view_visibility_is_not_a_lock_screen_setting(tmp_path, value):
    r = grep_item(tmp_path, "PLATFORM-12", value)
    assert not found(r, "잠금 화면 가시성"), r.evidence


@cases(
    ("한 줄 체인", kotlin('val n = NotificationCompat.Builder(this, "c").setVisibility(level).build()')),
    ("줄을 나눈 인자", kotlin('val n = NotificationCompat.Builder(\n        this, "c"\n      )\n      .setContentTitle("a")\n      .setVisibility(level)\n      .build()')),
    ("닫는 괄호 뒤", kotlin('val n = NotificationCompat.Builder(\n        this, "c"\n      ).setVisibility(level).build()')),
    ("빈 줄과 여러 줄 인자", kotlin('val n = NotificationCompat.Builder(this, "c")\n\n      .setStyle(\n        BigTextStyle()\n          .bigText(t)\n      )\n      .setContentTitle("a").setVisibility(level)\n      .build()')),
    ("also 블록", kotlin('val n = NotificationCompat.Builder(this, "c").also {\n      it.setVisibility(level)\n    }.build()')),
    ("변수", kotlin('val b = NotificationCompat.Builder(this, "c")\n    b.setContentTitle("a")\n    b.setVisibility(level)')),
    ("자바 체인", java('Notification n = new NotificationCompat.Builder(this, "c")\n        .setVisibility(level)\n        .build();')),
)
def test_notification_visibility_stays_reported(tmp_path, value):
    assert found(grep_item(tmp_path, "PLATFORM-12", value), "잠금 화면 가시성")


def test_clearing_the_secure_flag_is_not_a_protection(tmp_path):
    clear = "getWindow().setFlags(a.flags & ~WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);"
    r = grep_item(tmp_path / "a", "PLATFORM-13", java(clear))
    assert r.status == "review" and not found(r, "FLAG_SECURE 설정"), (r.summary, r.evidence)
    for n, code in enumerate(("getWindow().setFlags(on ? FLAG_SECURE : 0, FLAG_SECURE);", "getWindow().setFlags((f & ~8) | FLAG_SECURE, m);", "getWindow().addFlags(g(1) | FLAG_SECURE);")):
        assert supports("PLATFORM-13", grep_item(tmp_path / str(n), "PLATFORM-13", java(code))), code


@cases(
    ("노출로 두는 호환 호출", java("ViewCompat.setImportantForAccessibility(this.passwordView, 1);")),
    ("노출 상수", java("ViewCompat.setImportantForAccessibility(findViewById(R.id.password), ViewCompat.IMPORTANT_FOR_ACCESSIBILITY_YES);")),
    ("같은 줄의 다른 문장", java("this.logo.setImportantForAccessibility(2); login(password);")),
)
def test_exposed_views_are_not_accessibility_protection(tmp_path, value):
    r = grep_item(tmp_path, "PLATFORM-16", value)
    assert r.status == "review" and not found(r, "importantForAccessibility"), (r.summary, r.evidence)


@cases(
    ("호환 호출", java("ViewCompat.setImportantForAccessibility(findViewById(R.id.password), 4);")),
    ("뷰 호출", java("this.passwordView.setImportantForAccessibility(2);")),
    ("비교식이 든 태그", layout('<EditText android:id="@+id/password" android:enabled="@{a > b}" android:importantForAccessibility="no"/>')),
)
def test_hidden_views_stay_accessibility_protection(tmp_path, value):
    assert supports("PLATFORM-16", grep_item(tmp_path, "PLATFORM-16", value))


@cases(
    ("민감 표시", "PLATFORM-03", java('extras.putBoolean("android.content.extra.IS_SENSITIVE", true);'), "review", "클립보드 보호 옵션"),
    ("클립보드 비우기", "PLATFORM-03", java("this.board.clearPrimaryClip();"), "review", "클립보드 보호 옵션"),
    ("미리보기 화면의 보호", "PLATFORM-13", java("this.previewView.setSecure(true);"), "pass", "setSecure(true)"),
)
def test_protection_calls_are_named_in_the_evidence(tmp_path, value):
    """보호 호출은 사용 코드와 구분되는 설명으로 증적에 남고, 단독으로 항목을 양호로 만들지 않는다."""
    iid, files, status, label = value
    r = grep_item(tmp_path, iid, files)
    assert r.status == status and found(r, label, "Box.java") and not is_proven_row(iid, r), (r.summary, r.evidence)


def test_a_secure_cookie_is_not_a_screen_protection(tmp_path):
    r = grep_item(tmp_path, "PLATFORM-13", java("this.cookie.setSecure(true);"))
    assert r.status == "review" and not found(r, "Box"), (r.summary, r.evidence)


# --- 속도 ----------------------------------------------------------------------------------------
REPEATED = ["\n\n", "        ", "\n.", "\n)", "a(b)", "Text(", "text = ", 'makeText(x, "$a', "String s = password + ", "String s = a + b;\n", "Snackbar.make(a(b(c", "Notification.Builder(\n.a)",
            "Notification.Builder(a).b().c()\n", "Intent a, ", " onActivityResult(a) {", "new Intent(a).b(c) ", "setImportantForAccessibility(a(b", "registerForActivityResult( ", "ClipboardManager ",
            '<EditText a:b="c>d" ', "<EditText '", '<EditText "', "addFlags(a(b) ", "isValid(", "password = a(password); "]


@pytest.mark.parametrize("iid", ROWS)
def test_regexes_grow_with_the_length_of_the_input(iid):
    """같은 조각을 반복한 64 KB 에서도 정규식 하나가 1.5초를 넘지 않는다. 길이의 제곱으로 늘던 형태(빈 줄·공백의 반복)는 5초 이상 걸렸다."""
    params = row(iid)
    for key in ("patterns", "usage_patterns", "review_patterns"):
        for p in params.get(key) or ():
            safe = p.get("safe") or ()
            for source in (p["regex"], *filter(None, [p.get("requires")]), *([safe] if isinstance(safe, str) else safe)):
                rx = re.compile(source, re.MULTILINE | (re.IGNORECASE if "i" in str(p.get("flags", "")) else 0))
                for unit in REPEATED:
                    for head in ("", "text = ", "String s = ", "registerForActivityResult("):
                        text = (head + unit * (65536 // len(unit)))[:65536]
                        began = time.perf_counter()
                        for _ in rx.finditer(text):
                            pass
                        assert time.perf_counter() - began < 1.5, (iid, source[:120], head, unit)


def test_reviewed_rows_keep_their_status_ceiling():
    """미발견이 양호를 확정하지 못하는 행의 support_only 와 앱 코드 한정은 그대로 둔다."""
    for iid in ROWS:
        params = row(iid)
        assert params.get("support_only") is True or iid in ("PLATFORM-07", "PLATFORM-08"), iid
    assert row("PLATFORM-07").get("app_code_only") is True and ITEMS["PLATFORM-08"]
