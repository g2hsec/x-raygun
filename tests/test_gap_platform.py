"""PLATFORM 항목 source.grep 행의 탐지 누락과 잘못된 근거 회귀.

실제 앱에서 놓친 형태(마스킹 없는 비밀번호 입력 필드, 화면에 표시하는 OTP, 숫자로 바뀐 FLAG_SECURE)와 앱의 사용이 아닌데 근거로 쓰인
형태(androidx 의 클립보드·Intent 코드, 메서드 선언, 딥링크와 무관한 Uri 파싱)를 자바·코틀린 소스, jadx 출력, smali, XML 표기로 시험한다.
이름이 비슷한 일상 코드가 새 근거가 되지 않는지도 함께 확인한다. 코드와 값은 모두 지어낸 것이다.
"""
from __future__ import annotations

import re
import time

import pytest

from tests.test_api_families import ITEMS, grep_item, j, k
from tests.test_checklist_b_patterns import grep_verdict
from tests.test_unproven_static import APP, NS, is_proven, is_support
from xraygun.checks import source_grep as sg

LIB = "sources/androidx/core/fake"
LAYOUT = "resources/res/layout/activity_sign.xml"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def row(iid: str) -> dict:
    return next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep")


def supports(iid: str, result) -> bool:
    """단독으로는 항목을 양호로 만들지 못하는 pass 인지 (행의 support_only 또는 결과가 스스로 붙인 보조 표시)."""
    return result.status == "pass" and (row(iid).get("support_only") is True or is_support(result))


def found(result, *names: str) -> list[str]:
    """증적 줄 가운데 앱 파일을 가리키는 줄 ("[설명] 경로:줄: 발췌"). 라이브러리 안내 문장은 제외한다."""
    return [e for e in result.evidence if e.startswith("[") and all(n in e for n in names)]


def lib(body: str, cls: str = "Helper") -> dict[str, str]:
    return {f"{LIB}/{cls}.java": f"package androidx.core.fake;\npublic class {cls} {{\n{body}\n}}\n"}


def field(attrs: str, tag: str = "EditText") -> str:
    """jadx 가 속성을 줄로 나눠 쓴 태그."""
    return f"<{tag}\n        " + "\n        ".join(attrs.split(" android:")).replace("\n        ", "\n        android:") + "/>"


def layout(*tags: str, path: str = LAYOUT) -> dict[str, str]:
    return {path: f'<?xml version="1.0" encoding="utf-8"?>\n<LinearLayout {NS}\n    android:orientation="vertical">\n    ' + "\n    ".join(tags) + "\n</LinearLayout>\n"}


# --- 25: 마스킹이 드러나지 않는 민감 입력 필드 ---------------------------------------------------
UNMASKED = [
    ("inputType 없음", '<EditText android:id="@+id/password" android:layout_width="match_parent"/>'),
    ("일반 텍스트", '<EditText android:id="@+id/loginPassword" android:inputType="text"/>'),
    ("보이는 비밀번호", '<EditText android:id="@+id/et_passcode" android:inputType="textVisiblePassword|textNoSuggestions"/>'),
    ("숫자 PIN", '<EditText android:id="@+id/setpin" android:inputType="number"/>'),
    ("PIN 값", '<EditText android:id="@+id/pinValue" android:inputType="number"/>'),
    ("대문자 PIN", '<EditText android:id="@+id/verifyPIN"/>'),
    ("PIN 접두", '<EditText android:id="@+id/etPin1"/>'),
    ("OTP", '<EditText android:id="@+id/otp_field" android:inputType="number" android:maxLength="6"/>'),
    ("비밀번호 확인", '<EditText android:id="@+id/password_validate"/>'),
    ("CVV", '<EditText android:id="@+id/cvv" android:inputType="number"/>'),
    ("카드 번호", '<EditText android:id="@+id/cardNumber" android:inputType="number"/>'),
    ("카드 번호 약어", '<EditText android:id="@+id/cc" android:inputType="number"/>'),
    ("비밀 값", '<com.google.android.material.textfield.TextInputEditText android:id="@+id/secret"/>'),
    ("사용자 정의 위젯", '<com.example.fake.widget.ClearableEditText android:id="@+id/user_pwd"/>'),
    ("힌트 문구", '<EditText android:id="@+id/edit1" android:hint="Enter your password"/>'),
    ("한글 힌트", '<EditText android:id="@+id/edit1" android:hint="비밀번호 6자리"/>'),
    ("문자열 참조와 id", '<EditText android:id="@+id/password" android:hint="@string/label_7"/>'),
    ("문자열 이름", '<EditText android:id="@+id/edit1" android:hint="@string/enter_passcode"/>'),
    ("숫자로 쓴 보이는 비밀번호", '<EditText android:id="@+id/password" android:inputType="0x91"/>'),
    ("화살표가 든 바인딩", '<EditText android:onClick="@{() -> vm.open()}" android:id="@+id/password"/>'),
]


@pytest.mark.parametrize("name, tag", UNMASKED, ids=[c[0] for c in UNMASKED])
def test_sensitive_field_without_a_password_type_is_reported(tmp_path, name, tag):
    """25: 한 줄(apktool)과 여러 줄(jadx) 표기 모두 확인필요로 보고하고 태그의 줄을 증적으로 남긴다."""
    masked = '<EditText android:id="@+id/other" android:inputType="textPassword"/>'
    for n, text in enumerate((tag, field(tag[tag.index(" "):-2].strip(), tag[1:tag.index(" ")]))):
        r = grep_item(tmp_path / str(n), "PLATFORM-11", layout(masked, text))
        assert r.status == "review" and len(found(r, "민감 입력 필드", "activity_sign.xml:5")) == 1, (r.summary, r.evidence)
        assert "보호 속성" in r.summary and "마스킹이 드러나지 않는" in r.summary, r.summary      # 다른 필드의 보호 흔적이 있어도 숨지 않는다


MASKED = [
    '<EditText android:id="@+id/password" android:inputType="textPassword"/>',
    '<EditText android:inputType="textNoSuggestions|textPassword" android:id="@+id/password"/>',
    '<EditText android:id="@+id/pin" android:inputType="numberPassword"/>',
    '<EditText android:id="@+id/password" android:inputType="textWebPassword"/>',
    '<EditText android:id="@+id/password" android:inputType="0x81"/>',
    '<EditText android:id="@+id/password" android:inputType="0x00080081"/>',
    '<EditText android:id="@+id/pin" android:inputType="0x12"/>',
    '<EditText android:id="@+id/password" android:password="true"/>',
]
ORDINARY_FIELDS = [
    '<EditText android:id="@+id/promocode" android:hint="Promo code"/>',
    '<EditText android:id="@+id/promo_code" android:hint="@string/promo_code"/>',
    '<Spinner android:id="@+id/spinner"/>',
    '<EditText android:id="@+id/spinner_filter"/>',
    '<EditText android:id="@+id/shipping_address" android:hint="Shipping address"/>',
    '<EditText android:id="@+id/zip_code" android:hint="ZIP code"/>',
    '<EditText android:id="@+id/userName" android:hint="User name"/>',
    '<EditText android:id="@+id/email" android:hint="E-mail"/>',
    '<EditText android:id="@+id/opinion"/>',
    '<EditText android:id="@+id/shopping_list"/>',
    '<EditText android:id="@+id/password_hint"/>',
    '<EditText android:id="@+id/cardHolderName" android:hint="Card holder name"/>',
    '<EditText android:id="@+id/secret_question" android:hint="Secret question"/>',
    '<EditText android:id="@+id/forgot" android:hint="E-mail to reset your password"/>',
    '<EditText android:id="@+id/passwordEmail" android:inputType="textEmailAddress"/>',
    '<EditText android:id="@+id/memo" android:hint="암호화 메모"/>',
    '<TextView android:id="@+id/password" android:text="Password"/>',
    '<EditText android:id="@+id/amount" android:hint="Amount"/><TextView android:id="@+id/pin"/>',
    '<EditText android:id="@+id/cc"/><EditText android:id="@+id/bcc"/>',
]


@pytest.mark.parametrize("tag", MASKED + ORDINARY_FIELDS)
def test_masked_or_ordinary_field_is_not_reported(tmp_path, tag):
    """25: 비밀번호 유형이 지정된 필드와 이름이 비슷할 뿐인 필드는 세지 않는다."""
    r = grep_item(tmp_path, "PLATFORM-11", layout(tag, '<EditText android:id="@+id/other" android:inputType="textPassword"/>'))
    assert supports("PLATFORM-11", r) and not found(r, "민감 입력 필드"), (r.summary, r.evidence)


def test_field_hinted_by_its_input_layout_is_reported(tmp_path):
    """25: Material 입력 필드는 힌트가 부모 TextInputLayout 에 있다."""
    box = '<com.google.android.material.textfield.TextInputLayout android:hint="비밀번호">\n<com.google.android.material.textfield.TextInputEditText android:id="@+id/t1"{}/>\n</com.google.android.material.textfield.TextInputLayout>'
    r = grep_item(tmp_path / "a", "PLATFORM-11", layout(box.format("")))
    assert r.status == "review" and len(found(r, "민감 입력 필드", "activity_sign.xml:5")) == 1, (r.summary, r.evidence)
    assert not found(grep_item(tmp_path / "b", "PLATFORM-11", layout(box.format(' android:inputType="textPassword"'))), "민감 입력 필드")


# --- 26: 라이브러리의 보호 속성 ------------------------------------------------------------------
def test_library_masking_is_not_the_protection_of_the_app(tmp_path):
    """26: androidx·Material 의 코드와 레이아웃에 있는 비밀번호 속성은 앱 필드의 보호로 세지 않는다 (엔진의 소유 구분)."""
    library = {**lib("  boolean m(TextView v) { return v.getTransformationMethod() instanceof PasswordTransformationMethod; }"),
               **layout('<EditText android:inputType="textPassword"/>', path="resources/res/layout/mtrl_search_view.xml")}
    r = grep_item(tmp_path / "a", "PLATFORM-11", library)
    assert r.status == "review" and "라이브러리 코드에만" in r.summary, r.summary
    r = grep_item(tmp_path / "b", "PLATFORM-11", {**library, **layout('<EditText android:id="@+id/a" android:inputType="textPassword"/>')})
    assert supports("PLATFORM-11", r) and "(1건, 라이브러리 2건 제외)" in r.summary and all("activity_sign.xml" in e for e in found(r)), (r.summary, r.evidence)
    r = grep_item(tmp_path / "c", "PLATFORM-11", layout('<EditText android:inputType="textPassword"/>', path="resources/res/layout/design_login.xml"))
    assert supports("PLATFORM-11", r) and r.data["library_hits"] == 0, r.summary


# --- 34: 비밀 이름의 값 표시 ---------------------------------------------------------------------
SHOWN = [
    ("Toast 문자열 결합", j('  void f(String otp) { Toast.makeText(this, "Copied: " + otp, 1).show(); }')),
    ("jadx 바깥 클래스 필드", j('  void onClick(View v) { Toast.makeText(this$0, "key " + this$0.demoApiKey + ".", 1).show(); }')),
    ("대화상자 두 값", j('  void f() { builder.setMessage("id " + this$0.aws_access_key_id + " key " + this$0.aws_secret_access_key); }')),
    ("입력한 비밀번호", j('  void f(String inputPassword) { Toast.makeText(this, inputPassword, 0).show(); }')),
    ("setText", j("  void f(String userPin) { this.label.setText(userPin); }")),
    ("중첩 호출", j('  void f() { this.label.setText(String.format("%s / %s", name(), this.authToken)); }')),
    ("jadx 가변 인자", j('  void f(String otp) { label.setText(String.format("%s", Arrays.copyOf(new Object[]{otp}, 1))); }')),
    ("Object 형 변환", j('  void f(EditText password) { view.setText("pw=" + ((Object) password.getText())); }')),
    ("getter", j("  void f(User u) { label.setText(u.getPassword()); }")),
    ("여러 줄 호출", j('  void f() {\n    Toast.makeText(\n        ctx,\n        "PIN " + pin,\n        0).show();\n  }')),
    ("나뉜 문장", j('  void f(String otp) {\n    String str = "Your code " + otp;\n    log(1);\n    builder.setMessage(str);\n  }')),
    ("Kotlin 템플릿", k('fun f(otp: String) { Toast.makeText(ctx, "Code $otp", Toast.LENGTH_LONG).show() }')),
    ("Kotlin 템플릿 식", k('fun f(u: User) { dialog.setMessage("Pin: ${u.pin}") }')),
    ("Kotlin text 속성", k("fun f() { binding.info.text = session.accessToken }")),
    ("Compose Text", k("@Composable fun F(password: String) { Text(text = password) }")),
    ("Snackbar", k('fun f() { Snackbar.make(view, "secret: " + clientSecret, 0).show() }')),
]


@pytest.mark.parametrize("name, files", SHOWN, ids=[c[0] for c in SHOWN])
def test_secret_named_value_on_the_screen_is_reported(tmp_path, name, files):
    r = grep_item(tmp_path, "PLATFORM-11", files)
    assert r.status == "review" and len(found(r, "비밀 이름의 값을 화면에 표시", "Box.")) == 1, (r.summary, r.evidence)


NOT_SHOWN = [
    j('  void f() { Toast.makeText(this, "Password is empty", 1).show(); }'),
    j('  void f(Exception e) { Toast.makeText(this, "Cannot verify the password - " + e.getMessage(), 1).show(); }'),
    j("  void f() { Toast.makeText(this, R.string.password, 1).show(); }"),
    j("  void f() { label.setText(getString(R.string.your_pin)); }"),
    j('  void f(String password) { Toast.makeText(this, password.isEmpty() ? "empty" : "ok", 1).show(); }'),
    j('  void f(String pin) { label.setText("length " + pin.length()); }'),
    j('  void f(boolean showPassword) { label.setText(showPassword ? "on" : "off"); }'),
    j("  void f(String passwordHint, String pinterest, String opinion) { a.setText(passwordHint); b.setText(pinterest); c.setText(opinion); }"),
    j("  void f(String nextToken, int tokenCount) { a.setText(nextToken); b.setText(tokenCount); }"),
    j("  void f(String cardNumber) { label.setText(maskCard(cardNumber)); }"),
    j('  void f(String otp) { Toast.makeText(this, "Sent", 1).show(); verify(otp); }'),
    j('  void f(String password) { login(password); label.setText("done"); }'),
    j("  void f(ClipboardManager clipboard, String otp) { clipboard.setText(otp); }"),
    k('fun f(name: String) { Toast.makeText(ctx, "Hello $name", 0).show(); label.text = name }'),
    k('fun f(token: String) { label.text = "size ${token.length}" }'),
    k("fun f() { val text = password\n  check(text) }"),
    lib("  void f(String password) { view.setText(password); }"),
]


@pytest.mark.parametrize("files", NOT_SHOWN, ids=range(len(NOT_SHOWN)))
def test_messages_about_secrets_are_not_the_secret(tmp_path, files):
    r = grep_item(tmp_path, "PLATFORM-11", files)
    assert not found(r, "비밀 이름의 값"), r.evidence


# --- 27: 알림의 잠금 화면 가시성 -----------------------------------------------------------------
BUILD = '    NotificationCompat.Builder {0} = new NotificationCompat.Builder(ctx, "ch");\n'
NOTICE = [
    ("이름 있는 상수", j("  void f() { b.setVisibility(NotificationCompat.VISIBILITY_SECRET); }")),
    ("숫자 PUBLIC", j("  void f() { b.setVisibility(1); }")),
    ("jadx 변수의 PRIVATE", j("  void f() {\n" + BUILD.format("mb") + "    mb.setVisibility(0);\n  }")),
    ("값이 변수", j("  void f(int v) {\n" + BUILD.format("mb") + "    mb.setVisibility(v);\n  }")),
    ("호출 체인", j('  Object f() { return new Notification.Builder(ctx, "ch")\n        .setContentTitle("t")\n        .setVisibility(0)\n        .build(); }')),
    ("Kotlin 변수", k('fun f() {\n  val n = NotificationCompat.Builder(ctx, "ch")\n  n.setVisibility(level)\n}')),
    ("알림 채널", j("  void f(NotificationChannel c, int v) { c.setLockscreenVisibility(v); }")),
]


@pytest.mark.parametrize("name, files", NOTICE, ids=[c[0] for c in NOTICE])
def test_notification_visibility_counts(tmp_path, name, files):
    r = grep_item(tmp_path, "PLATFORM-12", files)
    assert r.status == "review" and len(found(r, "Android 잠금 화면 가시성 설정")) == 1, (r.summary, r.evidence)


def test_view_visibility_does_not_count_next_to_a_notification(tmp_path):
    """27: 알림을 만드는 파일에서도 화면 요소의 setVisibility 는 잠금 화면 설정이 아니다."""
    views = "    row.setVisibility(0); row.setVisibility(4); row.setVisibility(8); row.setVisibility(View.VISIBLE);\n"
    r = grep_item(tmp_path / "a", "PLATFORM-12", j("  void f() {\n" + BUILD.format("mb") + views + "    mb.setVisibility(0);\n  }"))
    assert [e.split(":")[1] for e in found(r, "잠금 화면")] == ["7"], r.evidence
    r = grep_item(tmp_path / "b", "PLATFORM-12", j("  void f() {\n" + views + "  }"))
    assert supports("PLATFORM-12", r) and not found(r), (r.summary, r.evidence)


def test_library_notification_code_is_not_the_notification_of_the_app(tmp_path):
    """27: androidx.core 의 알림 코드만 있는 앱에 알림 생성 코드가 있다고 적지 않는다."""
    r = grep_item(tmp_path, "PLATFORM-12", lib('  void f() { Notification.Builder b = new Notification.Builder(c, "x"); b.setContentTitle("t"); m.notify(1, n); }'))
    assert supports("PLATFORM-12", r) and "알림 생성 코드 없음" in r.summary and any("앱의 사용으로 세지 않음" in e for e in r.evidence), (r.summary, r.evidence)


# --- 28·29: 라이브러리에만 있는 FileProvider·Intent 코드 -------------------------------------------
LIB_SHARE = lib("  void s(Intent intent) { intent.addFlags(1); ctx.grantUriPermission(p, u, 1); FileProvider.getUriForFile(c, a, f); }", "ShareFake")
LIB_INTENT = lib('  Intent a() { return new Intent("android.media.action.IMAGE_CAPTURE"); }\n'
                 "  PendingIntent b() { return PendingIntent.getActivity(c, 0, i, FLAG_MUTABLE); }\n  void c() { this.context.sendBroadcast(intent); }", "ContractsFake")


def test_library_share_code_is_not_a_reason_for_review(tmp_path):
    """28: androidx.core 의 getUriForFile·URI 권한 플래그는 앱의 파일 공유가 아니다. 보조 근거까지만 준다."""
    r = grep_item(tmp_path / "a", "PLATFORM-06", LIB_SHARE)
    assert supports("PLATFORM-06", r) and any("앱의 사용으로 세지 않음" in e for e in r.evidence), (r.summary, r.evidence)
    r = grep_item(tmp_path / "b", "PLATFORM-06", {**LIB_SHARE, **j("  Uri f(File d) { return FileProvider.getUriForFile(this, A, d); }")})
    assert r.status == "review" and len(found(r)) == 1 and "Box.java" in found(r)[0] and "라이브러리 코드 1건 제외" in r.summary, (r.summary, r.evidence)


SHARED = [
    ("jadx 로 나뉜 경로 태그", {"resources/res/xml/shared_paths.xml": '<?xml version="1.0"?>\n<paths>\n    <files-path\n        name="all"\n        path="."/>\n</paths>\n'}),
    ("한 줄 경로 태그", {"resources/res/xml/shared_paths.xml": '<paths>\n<external-path name="all" path="" />\n</paths>\n'}),
    ("root-path", {"resources/res/xml/shared_paths.xml": '<paths>\n<root-path name="r" path="x/"/>\n</paths>\n'}),
    ("숫자 읽기 권한", j("  void f(Intent intent) { intent.addFlags(1); }")),
    ("숫자 결합 권한", j("  void f(Intent shareIntent) { shareIntent.setFlags(268435457); }")),
    ("숫자 쓰기 권한", j("  void f(Intent intent) { intent.addFlags(2); }")),
    ("이름 있는 권한", j("  void f(Intent i) { i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION); }")),
]


@pytest.mark.parametrize("name, files", SHARED, ids=[c[0] for c in SHARED])
def test_uri_sharing_of_the_app_still_counts(tmp_path, name, files):
    r = grep_item(tmp_path, "PLATFORM-06", {**LIB_SHARE, **files})
    assert r.status == "review" and len(found(r)) == 1, (r.summary, r.evidence)


@pytest.mark.parametrize("files", [
    j("  void f(Intent intent) { intent.addFlags(268435456); intent.setFlags(67108864); intent.addFlags(32768); intent.setFlags(268468224); }"),
    {"resources/res/xml/shared_paths.xml": '<paths>\n    <files-path\n        name="."\n        path="images/"/>\n</paths>\n'},
], ids=["태스크 플래그", "하위 디렉터리"])
def test_other_flags_and_narrow_paths_are_not_uri_grants(tmp_path, files):
    r = grep_item(tmp_path, "PLATFORM-06", files)
    assert supports("PLATFORM-06", r) and not found(r), (r.summary, r.evidence)


def test_library_intent_code_never_gives_a_proven_pass(tmp_path):
    """29: 라이브러리의 Intent 코드는 확인필요의 이유가 아니지만, 앱이 불러 쓰는지 알 수 없으므로 확정 양호도 되지 않는다."""
    r = grep_item(tmp_path, "PLATFORM-07", LIB_INTENT)
    assert supports("PLATFORM-07", r) and not is_proven(r) and any("앱의 사용으로 세지 않음" in e for e in r.evidence), (r.summary, r.evidence)


INTENTS = [
    ("촬영 계약", j("  Object a = registerForActivityResult(new ActivityResultContracts.TakePicture(), cb);")),
    ("Kotlin 계약", k("class A : Base() { val a = registerForActivityResult(ActivityResultContracts.GetContent()) { use(it) } }")),
    ("import 한 계약", k("class A : Base() { val a = registerForActivityResult(PickVisualMedia()) { use(it) } }", "import androidx.activity.result.contract.ActivityResultContracts.PickVisualMedia")),
    ("중첩 클래스 표기", j("  Object a = r(new ActivityResultContracts$OpenDocument());")),
    ("브라우저 탭", j("  void f(Uri u) { new CustomTabsIntent.Builder().build().launchUrl(this, u); }")),
    ("공유 도우미", j("  void f() { ShareCompat.IntentBuilder.from(this).startChooser(); }")),
    ("앱의 암시적 Intent", j('  void f() { startActivity(new Intent("com.example.fake.VIEW")); }')),
    ("앱의 PendingIntent", j("  void f() { x = PendingIntent.getActivity(this, 0, i, 33554432); }")),
]


@pytest.mark.parametrize("with_library", [False, True], ids=["앱만", "라이브러리 포함"])
@pytest.mark.parametrize("name, files", INTENTS, ids=[c[0] for c in INTENTS])
def test_intents_of_the_app_or_through_a_library_need_review(tmp_path, name, files, with_library):
    r = grep_item(tmp_path, "PLATFORM-07", {**(LIB_INTENT if with_library else {}), **files})
    assert r.status == "review" and found(r, "Box."), (r.summary, r.evidence)


def test_permission_contract_is_not_an_intent_to_another_app(tmp_path):
    r = grep_item(tmp_path, "PLATFORM-07", j("  Object a = registerForActivityResult(new ActivityResultContracts.RequestPermission(), cb);"))
    assert is_proven(r), (r.summary, r.evidence)


# --- 30: JavaScript 활성화는 브리지가 아니다 -------------------------------------------------------
@pytest.mark.parametrize("files", [j("  void f(WebSettings s) { s.setJavaScriptEnabled(true); }"), k("fun f(w: WebView) { w.settings.javaScriptEnabled = true }")], ids=["java", "kotlin"])
def test_enabling_javascript_is_not_called_a_bridge(tmp_path, files):
    """30: 브리지가 없다고 적되, 값이 켜져 있으므로 확인필요로 남긴다."""
    r = grep_item(tmp_path, "PLATFORM-08", files)
    assert r.status == "review" and "네이티브 브리지 코드 발견" not in r.summary and "브리지 등록 패턴 없음" in r.summary, r.summary
    assert len(found(r, "JavaScript 활성화")) == 1 and not r.data["counts"], (r.evidence, r.data["counts"])


def test_bridge_in_a_library_class_still_counts(tmp_path):
    """30: SDK 의 WebView 도 앱에서 동작한다. 라이브러리 패키지의 브리지 등록과 파일 접근 설정은 계속 확인필요다."""
    r = grep_item(tmp_path / "a", "PLATFORM-08", lib('  void f(WebView w) { w.addJavascriptInterface(new Host(), "host"); }'))
    assert r.status == "review" and "네이티브 브리지 코드 발견" in r.summary, r.summary
    r = grep_item(tmp_path / "b", "PLATFORM-09", lib("  void f(WebSettings s) { s.setAllowUniversalAccessFromFileURLs(true); }"))
    assert not is_proven(r) and r.status in ("review", "fail"), r.summary


# --- 31: 딥링크 파라미터 파싱 ---------------------------------------------------------------------
LINKS = [
    ("직접 호출", j('  void f() { Uri u = getIntent().getData(); String a = u.getQueryParameter("a"); }'), 1, 1),
    ("jadx 변수", j('  void onCreate(Bundle b) {\n    Intent intent = getIntent();\n    Uri data = intent.getData();\n    String a = data.getQueryParameter("a");\n  }'), 1, 1),
    ("조건 안의 대입", j('  void f(Intent intent) {\n    if (intent != null && (uri = intent.getData()) != null) {\n      go(uri.getLastPathSegment());\n    }\n  }'), 1, 1),
    ("이름이 다른 변수", j('  void f() {\n    Intent i = getIntent();\n    Uri u = i.getData();\n    go(u.getPathSegments());\n  }'), 1, 1),
    ("onNewIntent 인자", j('  protected void onNewIntent(Intent next) {\n    Uri u = next.getData();\n    go(u.getQueryParameterNames());\n  }'), 1, 1),
    ("문자열로 읽음", j("  void f(Intent intent) {\n    go(intent.getDataString());\n  }"), 1, 0),
    ("Kotlin 속성", k('class A : Base() { override fun onResume() {\n  val u = intent?.data\n  go(u?.getQueryParameter("a"))\n} }'), 1, 1),
    ("Kotlin 인자", k('fun handle(i: Intent) {\n  val u = i.data\n  go(u?.getQueryParameter("a"))\n}'), 1, 1),
]


@pytest.mark.parametrize("name, files, reads, parses", LINKS, ids=[c[0] for c in LINKS])
def test_uri_of_an_intent_is_a_deep_link_source(tmp_path, name, files, reads, parses):
    r = grep_item(tmp_path, "PLATFORM-01", files)
    assert r.status == "review", r.summary
    assert (len(found(r, "Intent 데이터(URI) 수신")), len(found(r, "딥링크 파라미터 파싱"))) == (reads, parses), r.evidence


NO_LINKS = [
    j("  public String getType(Uri uri) { return uri.getLastPathSegment(); }", cls="Files extends ContentProvider"),
    j('  void f(Uri url) { String name = url.getLastPathSegment(); go(Uri.parse(BASE).getQueryParameter("v")); }'),
    j("  protected void onActivityResult(int rc, int code, Intent data) {\n    Uri u = data.getData();\n    go(u.getLastPathSegment());\n  }"),
    j("  protected void onActivityResult(int rc, int code, Intent intent) {\n    if (intent != null) {\n      copy(intent.getData());\n    }\n  }\n  void copy(Uri u) { go(u.getLastPathSegment()); }"),
    lib("  void f(Intent intent) { Uri u = intent.getData(); go(u.getPathSegments()); getIntent().getData(); }"),
]


@pytest.mark.parametrize("files", NO_LINKS, ids=["ContentProvider", "내려받기 주소", "선택 결과", "이름이 intent 인 선택 결과", "라이브러리"])
def test_other_uri_parsing_is_not_called_a_deep_link(tmp_path, files):
    r = grep_item(tmp_path, "PLATFORM-01", files)
    assert supports("PLATFORM-01", r) and not found(r), (r.summary, r.evidence)


def test_link_handling_next_to_a_picked_file_still_counts(tmp_path):
    """31: onActivityResult 가 있는 화면이라도 다른 메서드가 읽는 딥링크는 남는다."""
    r = grep_item(tmp_path, "PLATFORM-01", j(
        "  protected void onActivityResult(int rc, int code, Intent intent) {\n    copy(intent.getData());\n  }\n"
        "  protected void onNewIntent(Intent intent) {\n    Uri u = intent.getData();\n  }"))
    assert [e.split(":")[1] for e in found(r, "Intent 데이터(URI) 수신")] == ["8"], r.evidence


# --- 32: 호출자 권한 검증 ------------------------------------------------------------------------
CALLERS = [
    j('  void f() { if (checkCallingPermission("p") != 0) throw new SecurityException(); }'),
    j('  void f() { this.ctx.enforceCallingOrSelfPermission("p", "m"); }'),
    j("  void f() {\n    enforceCallingUriPermission(u, 1, null);\n  }"),
    j("  int f() { return getCallingUid(); }"),
    j("  void f() { String caller = getCallingPackage(); }"),
    j("  void f() { if (!ALLOWED.equals(getCallingActivity().getPackageName())) { finish(); } }"),
    k("fun f() { val uid = Binder.getCallingUid() }"),
    k("class A : Base() { fun f() { val name = callingActivity?.packageName } }"),
    {f"{APP}/Box.smali": ".method f()V\n    invoke-static {}, Landroid/os/Binder;->getCallingUid()I\n.end method\n"},
]


@pytest.mark.parametrize("files", CALLERS, ids=range(len(CALLERS)))
def test_caller_check_of_the_app_counts(tmp_path, files):
    r = grep_item(tmp_path, "PLATFORM-05", files)
    assert r.status == "review" and len(found(r, "호출자 권한 검증 코드", "Box.")) == 1, (r.summary, r.evidence)


@pytest.mark.parametrize("files", [
    j("  public final String getCallingPackage() { return this.name; }\n  int getCallingUid() { return 0; }"),
    k("interface Info {\n  fun getCallingPackage(): String\n}"),
    {f"{APP}/Box.smali": ".method public final getCallingPackage()Ljava/lang/String;\n.end method\n"},
    lib("  int f() { return Binder.getCallingUid(); }\n  String g() { return this.impl.getCallingPackage(); }"),
], ids=["java 선언", "kotlin 선언", "smali 선언", "라이브러리 호출"])
def test_declaration_or_library_call_is_not_a_caller_check(tmp_path, files):
    r = grep_item(tmp_path, "PLATFORM-05", files)
    assert not found(r) and not r.data["counts"] and "발견" not in r.summary, (r.summary, r.evidence)


# --- 33: 컴파일러가 숫자로 바꾼 FLAG_SECURE --------------------------------------------------------
SECURE = [
    j("  void f() { getWindow().setFlags(8192, 8192); }"),
    j("  void f() { getWindow().addFlags(8192); }"),
    j("  void f() { getWindow().addFlags(0x2000); }"),
    j("  void f() { getWindow().setFlags(8320, 8320); }"),                      # FLAG_KEEP_SCREEN_ON 과 결합
    j("  void f() { getWindow().addFlags(128 | 8192); }"),
    j("  void f(boolean z) { getWindow().setFlags(z ? 8192 : 0, 8192); }"),
    j("  void f(Dialog d) { d.getWindow().setFlags(8192, 8192); }"),
    j("  void f(Dialog d) { Window window2 = d.getWindow(); window2.addFlags(8192); }"),
    j("  void f() {\n    Window w = getWindow();\n    w.addFlags(8192);\n  }"),
    j("  void f() { params.flags |= 8192; }"),
    j("  void f() { getWindow().setFlags(\n        WindowManager.LayoutParams.FLAG_SECURE,\n        WindowManager.LayoutParams.FLAG_SECURE); }"),
    j("  void f() { getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON | WindowManager.LayoutParams.FLAG_SECURE); }"),
    k("fun f() { window.addFlags(8192) }"),
    k("fun f(d: Dialog) { d.window?.setFlags(FLAG_SECURE, FLAG_SECURE) }"),
    k("fun f() { lp.flags = lp.flags or WindowManager.LayoutParams.FLAG_SECURE }"),
    {f"{APP}/Box.smali": "    const/16 v1, 0x2000\n    invoke-virtual {v0, v1, v1}, Landroid/view/Window;->setFlags(II)V\n"},
]


@pytest.mark.parametrize("files", SECURE, ids=range(len(SECURE)))
def test_secure_window_flag_is_seen(tmp_path, files):
    r = grep_item(tmp_path, "PLATFORM-13", files)
    assert supports("PLATFORM-13", r) and len(found(r, "FLAG_SECURE 설정 호출")) == 1, (r.summary, r.evidence)


NOT_SECURE = [
    j("  void f() { getWindow().clearFlags(8192); }"),
    j("  void f() { getWindow().clearFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND | WindowManager.LayoutParams.FLAG_SECURE); }"),
    j("  void f() { getWindow().setFlags(0, 8192); getWindow().setFlags(0, WindowManager.LayoutParams.FLAG_SECURE); }"),
    j("  void f() { getWindow().setFlags(1024, 1024); getWindow().addFlags(128); getWindow().addFlags(16777216); }"),
    j("  void f(Intent intent) { intent.addFlags(8192); intent.setFlags(8192); i.addFlags(0x2000); }"),
    j("  void f(ViewHolder viewHolder) { viewHolder.addFlags(8192); }"),
    j("  void f() { byte[] window = new byte[8192]; int size = 8192; }"),
    j("  void f() { params.flags &= -8193; attrs.flags = 8; }"),
    k("fun f() { window.attributes.flags = window.attributes.flags and FLAG_SECURE.inv() }"),
    {f"{APP}/Box.smali": "    const/16 v1, 0x2000\n    invoke-virtual {v0, v1}, Landroid/view/Window;->clearFlags(I)V\n    invoke-virtual {v3, v1}, Landroid/content/Intent;->addFlags(I)Landroid/content/Intent;\n"},
]


@pytest.mark.parametrize("files", NOT_SECURE, ids=range(len(NOT_SECURE)))
def test_other_flags_are_not_screen_protection(tmp_path, files):
    r = grep_item(tmp_path, "PLATFORM-13", files)
    assert r.status == "review" and not found(r), (r.summary, r.evidence)


# --- 36: 접근성에서 제외한 PIN·OTP 필드 -----------------------------------------------------------
HIDDEN = [
    j("  void f() { pinView.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO); }"),
    j("  void f() { user_pin.setImportantForAccessibility(2); }"),
    j("  void f() { this.otpField.setImportantForAccessibility(4); }"),
    j("  void f() { binding.etPin.setImportantForAccessibility(4); }"),
    k("fun f() { binding.loginOtp.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS }"),
    {LAYOUT: f'<EditText {NS} android:importantForAccessibility="no" android:id="@+id/pin"/>\n'},
    layout(field('android:id="@+id/user_pin" android:importantForAccessibility="noHideDescendants"')),
    layout(field('android:importantForAccessibility="no" android:inputType="number" android:id="@+id/loginPassword"')),
]


@pytest.mark.parametrize("files", HIDDEN, ids=range(len(HIDDEN)))
def test_pin_and_otp_fields_hidden_from_accessibility_count(tmp_path, files):
    r = grep_item(tmp_path, "PLATFORM-16", files)
    assert supports("PLATFORM-16", r) and len(found(r, "importantForAccessibility 제한")) == 1, (r.summary, r.evidence)


@pytest.mark.parametrize("name", ["pinterest", "pinkBox", "spin", "spinner", "shipping", "SHIPPING_BOX", "opinion", "mapPin", "pinIcon", "logo", "helpOtpions"])
def test_names_that_only_contain_the_letters_do_not_count(tmp_path, name):
    code = j(f"  void f() {{ {name}.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO); }}")
    xml = layout(field(f'android:id="@+id/{name}" android:importantForAccessibility="no"', "ImageView"))
    r = grep_item(tmp_path, "PLATFORM-16", {**code, **xml})
    assert r.status == "review" and not found(r), (r.summary, r.evidence)


@pytest.mark.parametrize("value", ["1", "0", "View.IMPORTANT_FOR_ACCESSIBILITY_YES", "View.IMPORTANT_FOR_ACCESSIBILITY_AUTO"])
def test_field_left_visible_to_accessibility_does_not_count(tmp_path, value):
    r = grep_item(tmp_path, "PLATFORM-16", j(f"  void f() {{ passwordField.setImportantForAccessibility({value}); }}"))
    assert r.status == "review" and not found(r), (r.summary, r.evidence)


@pytest.mark.parametrize("name, expected", [("pinView", "support"), ("user_pin", "support"), ("otpField", "support"), ("pinterestView", "review"), ("spinView", "review")])
def test_ios_view_hidden_from_voiceover_counts_by_whole_words(tmp_path, name, expected):
    status, r = grep_verdict(tmp_path, "PLATFORM-16", {"App/Screen.swift": f"final class Screen {{\n  func f() {{ {name}.isAccessibilityElement = false }}\n}}\n"})
    assert status == expected, (r.summary, r.evidence)


# --- 38: 클립보드 --------------------------------------------------------------------------------
GET = '    ClipboardManager {0} = (ClipboardManager) getSystemService("clipboard");\n'
CLIPS = [
    ("쓰기 두 줄", j("  void f(String s) {\n" + GET.format("clipboard") + '    Intrinsics.checkNotNull(clipboard, "null cannot be cast to ClipboardManager");\n'
                "    ClipData clip = ClipData.newPlainText(\"a\", s);\n    clipboard.setPrimaryClip(clip);\n  }"), 2, 0),
    ("읽기", j("  void f() {\n" + GET.format("cm") + "    ClipData c = cm.getPrimaryClip();\n  }"), 0, 1),
    ("변경 리스너", j("  void f() {\n    cm.addPrimaryClipChangedListener(this);\n  }"), 0, 1),
    ("Kotlin 대입", k("fun f() {\n  clipboard.primaryClip = clip\n}"), 1, 0),
    ("Kotlin 읽기", k("fun f() {\n  val a = clipboard.primaryClip?.getItemAt(0)\n}"), 0, 1),
    ("옛 setText", j("  void f(String s) {\n" + GET.format("cm") + "    cm.setText(s);\n  }"), 1, 0),
    ("이름에 드러난 setText", j("  void f(String s) { mClipboard.setText(s); }"), 1, 0),
    ("형 변환 후 setText", j('  void f(String s) { ((ClipboardManager) getSystemService("clipboard")).setText(s); }'), 1, 0),
    ("Compose", k("fun f() { clipboardManager.setText(AnnotatedString(code)) }"), 1, 0),
    ("smali", {f"{APP}/Box.smali": "    invoke-virtual {v0, v1}, Landroid/content/ClipboardManager;->setText(Ljava/lang/CharSequence;)V\n"}, 1, 0),
]
LIB_CLIP = lib("  ClipData f(ClipboardManager cm) { cm.setPrimaryClip(ClipData.newPlainText(a, b)); return cm.getPrimaryClip(); }", "PasteFake")


@pytest.mark.parametrize("name, files, writes, reads", CLIPS, ids=[c[0] for c in CLIPS])
def test_clipboard_writes_and_reads_are_counted_apart(tmp_path, name, files, writes, reads):
    """38: 클래스 이름·형 변환·null 검사 줄은 사용이 아니다. 앱의 호출만 쓰기와 읽기로 나눠 센다."""
    r = grep_item(tmp_path, "PLATFORM-03", {**LIB_CLIP, **files})
    assert r.status == "review" and (len(found(r, "클립보드 쓰기")), len(found(r, "클립보드 읽기"))) == (writes, reads), (r.summary, r.evidence)
    assert len(found(r)) == writes + reads and all("Box." in e for e in found(r)) and "라이브러리 코드 1건 제외" in r.summary, (r.summary, r.evidence)


def test_library_clipboard_code_is_not_the_use_of_the_app(tmp_path):
    r = grep_item(tmp_path / "a", "PLATFORM-03", LIB_CLIP)
    assert supports("PLATFORM-03", r) and "클립보드 API 사용 코드 없음" in r.summary and any("앱의 사용으로 세지 않음" in e for e in r.evidence), (r.summary, r.evidence)
    r = grep_item(tmp_path / "b", "PLATFORM-03", j("  Object a = helper(ClipboardManager.class);", "import android.content.ClipboardManager;"))
    assert r.status == "review" and len(found(r, "호출이 드러나지 않는")) == 1, (r.summary, r.evidence)      # 호출을 못 찾은 참조는 조용히 버리지 않는다
    r = grep_item(tmp_path / "c", "PLATFORM-03", j("  void f(EditText t) { t.setText(a); }", "import android.content.ClipboardManager;"))
    assert supports("PLATFORM-03", r) and not found(r), (r.summary, r.evidence)


# --- 공통 ---------------------------------------------------------------------------------------
def test_patterns_have_no_doubled_backslash():
    """36: 작은따옴표 YAML 에서 역슬래시를 두 번 적으면 글자 역슬래시를 찾는 정규식이 되어 \\b 가 단어 경계로 동작하지 않는다."""
    for iid, item in ITEMS.items():
        for check in item.get("checks") or ():
            for key in ("patterns", "usage_patterns", "review_patterns", "native_patterns"):
                for p in check.get("params", {}).get(key) or ():
                    assert not re.search(r"(?<!\\)(?:\\\\)+[bBdDsSwW]", p["regex"] if isinstance(p, dict) else p), (iid, p)


ROWS = ["PLATFORM-01", "PLATFORM-03", "PLATFORM-05", "PLATFORM-06", "PLATFORM-07", "PLATFORM-08", "PLATFORM-11", "PLATFORM-12", "PLATFORM-13", "PLATFORM-16"]
HARD_LINES = [
    "setText(" + "(a" * 8000, 'setMessage("' + 'a" + b("' * 2000, "makeText(" + 'x + "$' * 3000, "setFlags(" + "(a)" * 5000, "password " * 1800,
    "intent" * 2700, "Intent a = getIntent(); " * 680, "getWindow()." * 1300, "flags = a | " * 1300, "card setImportantForAccessibility(" * 480,
    "Notification.Builder b = " * 640, "ClipboardManager c = " * 780, "primaryClip " * 1300, "return " * 2300, "a b c " * 2700, "String a = " + "b + " * 4000,
    'text = "' + "$a" * 8000, "( " * 8000, "const v1, 0x2000 " * 960, "Window w = " * 1400,
]
HARD_XML = ["<EditText " + 'android:x="1" ' * 1200 + "/>", "<EditText " * 1600, '<EditText android:id="@+id/' + "pin" * 5000, '<TextInputLayout android:hint="password" ' + "a " * 7000,
            '<files-path name="' + "path " * 3200, '<a android:importantForAccessibility="no" android:id="' + "card" * 4000]


@pytest.mark.parametrize("iid", ROWS)
def test_patterns_stay_fast_on_long_lines_and_large_files(iid):
    """한 줄 16 KB 와 200 KB 파일에서 정규식 하나의 시간이 입력 길이에 비례하는 범위에 머문다."""
    params = row(iid)
    for key in ("patterns", "usage_patterns", "review_patterns"):
        for p in params.get(key) or ():
            flags = re.MULTILINE | (re.IGNORECASE if "i" in str(p.get("flags", "")) else 0)
            for rx in [re.compile(s, flags) for s in (p["regex"], *([p["requires"]] if p.get("requires") else []), *p.get("safe", ()))]:
                for text in HARD_XML if p.get("exts") == [".xml"] else HARD_LINES + HARD_XML:
                    start = time.perf_counter()
                    for _ in rx.finditer(text[:16 * 1024]):
                        pass
                    assert time.perf_counter() - start < 0.4, (iid, rx.pattern[:120], text[:40])


def test_whole_row_stays_fast_on_a_large_file(tmp_path):
    body = "\n".join(f'  void m{i}(Intent intent, String password) {{ label.setText("a" + b({i}) + c); intent.addFlags(268435456); go(password); }}' for i in range(1700))
    assert len(body) > 200_000
    for iid in ROWS:
        sg.clear_file_cache()
        start = time.perf_counter()
        grep_item(tmp_path / iid, iid, j(body))
        assert time.perf_counter() - start < 6, iid
