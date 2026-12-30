"""실기기 재점검의 남은 결함 회귀: iOS 로그의 판단 기준, 인터페이스 타입 인자, 클립보드 지정 패턴, 두 행의 요약, 호출자 미확인 안내, 태그 어휘.

결함마다 '고친 경우' 와 '그대로여야 하는 이웃 경우' 를 함께 고정한다. 계정·번호·토큰은 모두 지어낸 값이다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import json

import pytest

from scripts import validate_checklist as vc
from tests import test_builtin_scripts_android as droid
from tests import test_builtin_scripts_ios as ios
from tests import test_phone_recheck_scripts_b as timeline
from tests.test_android_checks import PKG, FakeAdb, android_target, make_ctx
from tests.test_android_checks import run as run_check
from tests.test_hooks_demo import COMMON_TAGS, VOCAB
from tests.test_unproven_hooks import HOOKED, SPECS, is_support, judge, replay, script, service
from xraygun.checks import adb

node_only = pytest.mark.skipif(droid.NODE is None, reason="node 없음 → 스크립트 실행 검사 생략")


def events(sent: list[dict]) -> list[dict]:
    return [m for m in sent if m.get("kind") == "evidence"]


def text_of(rows: list[dict]) -> str:
    return json.dumps([m["args"] for m in rows], ensure_ascii=False)


# ---------------------------------------------------------------------------- iOS 로그: 원문으로 판단하고 가린 문자열은 표시에만 쓴다

LOG_APIS = ("NSLog", "CFShow", "puts")
SECRETS = {
    "bearer": ("auth Bearer {}", "abcdef0123456789ghij"),
    "jwt": ("id {}", ios.JWT_DEMO),
    "card": ("card {} saved", "4111-1111-1111-1111"),
    "rrn": ("rrn {} ok", "900101-1234567"),
    "phone": ("user_phone={} now", "010-1234-5678"),
}


def log_sent(tmp_path: Path, api: str, lines: list, mask: str = "off", **params) -> list[dict]:
    arg = "__cstr(t)" if api == "puts" else "t"
    run = "__run(function () { %s.forEach(function (t) { __c(%s, [%s], 0); }); });" % (json.dumps(lines, ensure_ascii=False), json.dumps(api), arg)
    spec = {"cfg": "return { nullExports: { __stdoutp: true, __stderrp: true } };", "run": run, "params": {"rate": 100, **params}}
    sent = ios.run_in_node(tmp_path, "logging_ios", spec, mask)
    assert not [m for m in sent if m.get("stub")], sent
    return sent


@node_only
@pytest.mark.parametrize("api", LOG_APIS)
def test_a_secret_in_an_ios_log_is_sensitive_whichever_api_wrote_it(tmp_path, api):
    """NSLog·CFShow 만 이미 가린 문자열로 판단해 토큰·카드·휴대폰 번호가 든 줄이 민감 로그에서 빠지던 결함."""
    lines = [form.format(value) for form, value in SECRETS.values()]
    off, full = (log_sent(tmp_path, api, lines, mask) for mask in ("off", "full"))
    assert [m["tags"] for m in events(off)] == [m["tags"] for m in events(full)] == [["log", "sensitive"]] * len(lines)
    for (_form, value), shown, hidden in zip(SECRETS.values(), events(off), events(full)):
        assert value in text_of([shown]) and value not in text_of([hidden]) and "<masked:" in text_of([hidden]), hidden["args"]
    assert [replay(sent, "logging_ios", "STORAGE-07", "ios").status for sent in (off, full)] == ["fail", "fail"]
    # 누구의 번호인지 알 수 없는 휴대폰번호는 확인필요로 남긴다
    sent = log_sent(tmp_path, api, ["call 010-1234-5678 now"])
    assert [m["tags"] for m in events(sent)] == [["log"]] and adb.PHONE_NOTE in text_of(events(sent)) and replay(sent, "logging_ios", "STORAGE-07", "ios").status == "review"


@node_only
@pytest.mark.parametrize("api", LOG_APIS)
def test_an_operator_marker_is_found_in_every_ios_log_api(tmp_path, api):
    """시험 계정의 이메일은 표시 마스킹 대상이라 NSLog·CFShow 에서는 입력 마커로도 찾지 못했다."""
    for mask in ("off", "full"):
        rows = events(log_sent(tmp_path, api, ["user kim.demo@demo.test", "contact help@demo.test"], mask, pii_markers=["kim.demo@demo.test"]))
        assert [m["tags"] for m in rows] == [["log", "sensitive", "marker"], ["log", "pii-candidate"]]
        assert ("kim.demo@demo.test" in text_of(rows)) == (mask == "off")


@node_only
@pytest.mark.parametrize("mask", ["off", "full"])
@pytest.mark.parametrize("api", LOG_APIS)
def test_harmless_ios_logs_stay_harmless(tmp_path, api, mask):
    lines = ["view did load", "token: %@", "session=null", "auth=success", "Bearer %@", "retry 3 of 10", "pin: ****", "order 20261228-0001"]
    sent = log_sent(tmp_path, api, lines, mask)
    assert [m["tags"] for m in events(sent)] == [["log"]] * len(lines), events(sent)
    assert [m["args"][1] for m in events(sent)][:5] == lines[:5] or mask == "full"
    assert replay(sent, "logging_ios", "STORAGE-07", "ios").status != "fail"


@node_only
@pytest.mark.parametrize("mask", ["off", "full"])
@pytest.mark.parametrize("api", ["NSLog", "CFShow"])
def test_a_nil_log_argument_is_reported_without_a_judgement(tmp_path, api, mask):
    rows = events(log_sent(tmp_path, api, [None, "after nil"], mask))
    assert [m["tags"] for m in rows] == [["log"], ["log"]] and rows[1]["args"][1] == "after nil"


ANDROID_LOG_APIS = ("android.util.Log.d", "libc:__android_log_print")


def any_log(tmp_path: Path, api: str, lines: list[str], mask: str) -> list[dict]:
    if api not in ANDROID_LOG_APIS:
        return events(log_sent(tmp_path, api, lines, mask))
    head = [4] if api.startswith("libc:") else []
    return events(droid.run_with_stubs(tmp_path, "logging_android", [{"hook": api, "args": [*head, "Demo", line]} for line in lines], mask=mask))


@node_only
@pytest.mark.parametrize("api", LOG_APIS + ANDROID_LOG_APIS)
@pytest.mark.parametrize("kind", sorted(SECRETS))
def test_a_secret_across_the_display_limit_leaves_no_fragment(tmp_path, api, kind):
    """표시는 200자에서 자른다. 자른 뒤에 가리면 경계에 걸린 번호의 앞부분이 어느 규칙에도 맞지 않아 그대로 남는다."""
    form, value = SECRETS[kind]
    head = form.split("{}")[0]
    line = "." * (199 - len(head) - 12) + " " + head + value + " end"
    off, full = (any_log(tmp_path, api, [line], mask) for mask in ("off", "full"))
    assert off[0]["tags"] == full[0]["tags"] == ["log", "sensitive"]
    assert value[:12] in text_of(off) and value[:6] not in text_of(full), full[0]["args"]


@node_only
@pytest.mark.parametrize("api", LOG_APIS + ANDROID_LOG_APIS)
def test_a_masked_line_that_became_short_hides_what_its_first_cut_left(tmp_path, api):
    """먼저 가리는 앞부분(400자)의 끝에 걸린 번호는, 앞의 긴 토큰이 짧아지면 200자 안으로 들어온다. 짧은 줄은 끝까지 보인다."""
    lines = ["Bearer " + "a1" * 188 + " card 4111-1111-1111-1111 saved", "Bearer " + "a1" * 188 + " done", "." * 230 + " end"]
    rows = any_log(tmp_path, api, lines, "full")
    shown = [m["args"][-1] for m in rows]
    assert shown[0].startswith("Bearer <masked:376>") and shown[0].endswith("…") and "4111" not in shown[0], shown
    assert shown[1:] == ["Bearer <masked:376> done", "." * 200 + "…"]


# Frida 의 readUtf8String(n)·readCString(n): 정확히 n 바이트를 읽는다. NUL 이 들어 있으면 앞의 것은 실패하고 뒤의 것은 NUL 뒤까지 돌려준다 (17.32.3 에서 확인)
SIZED_READS = r"""
const __p = NativePointer.prototype, __utf8 = __p.readUtf8String, __c8 = __p.readCString;
__p.readUtf8String = function (n) { if (n === undefined || n < 0) return __utf8.call(this); if (MEM.subarray(this.o, this.o + n).indexOf(0) >= 0) throw new Error("can't decode byte 0x00"); return __utf8.call(this, n); };
__p.readCString = function (n) { return n === undefined || n < 0 ? __c8.call(this) : MEM.subarray(this.o, this.o + n).toString("utf8").replace(/\0/g, "\ufffd"); };
"""


@node_only
def test_an_ios_log_string_ends_at_its_terminator(tmp_path, monkeypatch):
    """puts·printf·os_log 의 짧은 문자열을 길이를 주고 읽어, NUL 뒤의 메모리가 로그에 붙고 그 안의 비밀번호로 민감 판정하던 결함."""
    anchor = "Object.assign(globalThis, {\n  NativePointer: NativePointer"
    assert ios.NODE_FRIDA_JS.count(anchor) == 1
    monkeypatch.setattr(ios, "NODE_FRIDA_JS", ios.NODE_FRIDA_JS.replace(anchor, SIZED_READS + anchor))
    run = """__run(function () {
  const line = __cstr("view did load"), next = __cstr("password=Pass1234!");
  __c("puts", [line], 0); __c("printf", [line], 0); __c("_os_log_impl", [ptr(0), ptr(0), 0, line, ptr(0), 0], 0); __c("puts", [next], 0); __c("write", [1, next, 8], 8);
});"""
    spec = {"cfg": "return { nullExports: { __stdoutp: true, __stderrp: true } };", "run": run, "params": {"rate": 100}}
    rows = events(ios.run_in_node(tmp_path, "logging_ios", spec, "off"))
    got = [(m["api"].split(".")[-1], m["args"][1], m["tags"]) for m in rows]
    assert got[:2] == [("puts", "view did load", ["log"]), ("printf", "view did load", ["log"])], got
    assert ("puts", "password=Pass1234!", ["log", "sensitive"]) in got and "\ufffd" not in str(got) and len([g for g in got if "Pass1234" in g[1]]) == 1, got


@node_only
def test_a_secret_in_nslog_survives_a_log_flood(tmp_path):
    """보통 상한을 넘긴 뒤의 검사도 원문을 본다."""
    lines = [f"frame {i} drawn" for i in range(60)] + ["auth Bearer abcdef0123456789ghij", "frame done"]
    for mask in ("off", "full"):
        rows = events(log_sent(tmp_path, "NSLog", lines, mask, rate=20))
        assert len(rows) == 21 and rows[-1]["tags"] == ["log", "sensitive"], rows[-1]


# ---------------------------------------------------------------------------- Android: 인터페이스 타입으로 받은 인자

# 브리지의 인터페이스 래퍼: $className 은 선언 타입이고 getClass·toString 이 없다. Java.cast 는 래퍼에만 쓸 수 있다 (배열·long 을 넘기면 실패로 친다)
TYPED = r"""
Java.cast = function (o) { if (o === null || typeof o !== "object" || !("$className" in o)) { process.stderr.write("cast of a non-wrapper"); process.exit(9); }
  if (o.__fails) throw new Error("cast failed"); return o.__real || o; };
function typed(spec) {
  const real = spec.entries ? mapObj(spec.entries, spec.cls) : buildObj({ getClass: { getName: spec.cls }, toString: spec.cls + "@1f2e3d" });
  const w = { $className: spec.__typed__, __real: real, __fails: spec.fails === true };
  if (spec.entries) { w.keySet = real.keySet; w.get = real.get; }
  return w;
}
"""


@pytest.fixture
def typed_args(monkeypatch):
    source = droid.NODE_HARNESS
    for old, new in (("function value(spec) {\n", TYPED + "function value(spec) {\n"),
                     ("    if (spec.__obj__ !== undefined) return buildObj(spec.__obj__);\n    if (spec.__map__",
                      "    if (spec.__typed__ !== undefined) return typed(spec);\n    if (spec.__obj__ !== undefined) return buildObj(spec.__obj__);\n    if (spec.__map__")):
        assert source.count(old) == 1, old
        source = source.replace(old, new)
    monkeypatch.setattr(droid, "NODE_HARNESS", source)


APPSFLYER = "com.appsflyer.AppsFlyerLib"


def map_arg(entries: dict, cls: str = "java.util.HashMap", **kw) -> dict:
    return {"__typed__": "java.util.Map", "entries": entries, "cls": cls, **kw}


def sdk_sent(tmp_path: Path, *args, mask: str = "off") -> list[dict]:
    return droid.run_with_stubs(tmp_path, "sdk_data_android", [{"hook": f"{APPSFLYER}.logEvent", "args": list(args)}], mask=mask)


@node_only
@pytest.mark.parametrize("cls, label", [("java.util.HashMap", "HashMap"), ("java.util.Collections$SingletonMap", "Collections$SingletonMap"),
                                        ("java.util.ImmutableCollections$MapN", "ImmutableCollections$MapN"), ("android.util.ArrayMap", "ArrayMap")])
def test_a_map_typed_sdk_argument_is_read_as_pairs(tmp_path, typed_args, cls, label):
    """logEvent(Context, String, Map) 의 Map 은 인터페이스 래퍼로 온다: 클래스를 읽지 못해 개인정보 키·값을 보지 않던 결함."""
    entries = {"user_email": "kim@demo.test", "plan": "pro"}
    off, full = (sdk_sent(tmp_path, None, "signup", map_arg(entries, cls), mask=mask) for mask in ("off", "full"))
    assert events(off)[0]["args"] == ["null", "signup", label + "{user_email=kim@demo.test, plan=pro}"]
    assert events(off)[0]["tags"] == events(full)[0]["tags"] == ["sdk-call", "pii-pattern"] and "kim@demo.test" not in text_of(events(full))
    assert "pii-pattern" in replay(off, "sdk_data_android", "PRIVACY-09", "android").summary


@node_only
def test_a_map_typed_argument_without_personal_data_is_only_a_call(tmp_path, typed_args):
    sent = sdk_sent(tmp_path, None, "level_up", map_arg({"level": "7", "score": "1200"}))
    assert events(sent)[0]["args"][2] == "HashMap{level=7, score=1200}" and events(sent)[0]["tags"] == ["sdk-call"]
    assert "pii-pattern" not in replay(sent, "sdk_data_android", "PRIVACY-09", "android").summary


@node_only
def test_a_map_is_still_read_when_its_class_cannot_be(tmp_path, typed_args):
    sent = sdk_sent(tmp_path, map_arg({"user_email": "kim@demo.test"}, fails=True))
    assert events(sent)[0]["args"] == ["Map{user_email=kim@demo.test}"] and events(sent)[0]["tags"] == ["sdk-call", "pii-pattern"]


@node_only
def test_the_other_sdk_arguments_are_shown_as_before(tmp_path, typed_args):
    """null·원시값·배열·클래스 타입 래퍼·Map 이 아닌 인터페이스. 래퍼가 아닌 값은 Java.cast 에 넘기지 않는다."""
    listener = {"__typed__": "com.appsflyer.Listener", "cls": "com.example.demoapp.Tracker"}
    sent = sdk_sent(tmp_path, None, 7, True, ["a", "b"], {"__map__": {"plan": "pro"}, "cls": "java.util.TreeMap"}, listener)
    assert events(sent)[0]["args"] == ["null", "7", "true", "a,b", "TreeMap{plan=pro}", "com.example.demoapp.Tracker@1f2e3d"]
    assert events(sent)[0]["tags"] == ["sdk-call"]


CLIENT = "okhttp3.OkHttpClient$Builder"


@node_only
def test_an_interface_typed_tls_argument_is_named_by_its_class(tmp_path, typed_args):
    """hostnameVerifier(HostnameVerifier), sslSocketFactory(…, X509TrustManager): 앱이 만든 클래스의 이름 대신 '클래스@해시' 가 보이던 결함."""
    verifier = {"__typed__": "javax.net.ssl.HostnameVerifier", "cls": "com.example.demoapp.net.LooseVerifier"}
    manager = {"__typed__": "javax.net.ssl.X509TrustManager", "cls": "com.example.demoapp.net.TrustAll"}
    factory = {"__obj__": {"getClass": {"getName": "com.android.org.conscrypt.OpenSSLSocketFactoryImpl"}}}
    sent = droid.run_with_stubs(tmp_path, "network_apis_android", [
        {"hook": f"{CLIENT}.hostnameVerifier", "args": [verifier]}, {"hook": f"{CLIENT}.sslSocketFactory", "args": [factory, manager]},
        {"hook": f"{CLIENT}.hostnameVerifier", "args": [None]}, {"hook": f"{CLIENT}.hostnameVerifier", "args": [{**verifier, "fails": True}]}], mask="off")
    rows = [m for m in events(sent) if m["api"].startswith(CLIENT)]
    assert [m["args"] for m in rows[:3]] == [["com.example.demoapp.net.LooseVerifier"],
                                             ["com.android.org.conscrypt.OpenSSLSocketFactoryImpl", "com.example.demoapp.net.TrustAll"], ["null"]]
    assert len(rows) == 4 and all(m["tags"] == [] and m["items"] == ["NETWORK-03"] for m in rows)         # 이름을 읽지 못해도 호출은 남는다


# ---------------------------------------------------------------------------- adb.clipboard: 지정한 패턴만 찾았다고 적는다

OTP = {"regex": r"otp \d{6}", "desc": "OTP"}
COUPON = {"regex": r"COUPON-\d+", "desc": "쿠폰 번호"}


def clipboard(text: str, state: dict | None = None, *, owner: str = PKG, **params):
    adb = FakeAdb(shell={"dumpsys clipboard": "ClipData { text/plain {T:%s} }\n  mPrimaryClipPackage=%s\n" % (text, owner)})
    return run_check("adb.clipboard", make_ctx(android_target(), adb=adb, state=state), params)


def test_a_clipboard_without_the_given_patterns_names_what_was_searched():
    """지정 패턴만 찾은 행의 '민감 패턴 없음' 은 다른 민감정보도 없다는 말이 된다."""
    result = clipboard("card 4111-1111-1111-1111", patterns=[OTP, COUPON])
    assert is_support(result) and "지정 패턴(OTP, 쿠폰 번호) 없음" in result.summary and "민감 패턴" not in result.summary, result.summary


def test_a_clipboard_match_names_the_pattern_that_was_found():
    state: dict = {}
    result = clipboard("otp 482913", state, patterns=[OTP, COUPON])
    assert result.status == "fail" and "지정 패턴(OTP) 일치 1건" in result.summary and "민감정보" not in result.summary, result.summary
    later = clipboard("COUPON-77", state, patterns=[OTP, COUPON])
    assert later.status == "fail" and "지정 패턴(OTP, 쿠폰 번호) 일치 2건" in later.summary, later.summary
    assert any(line.endswith("[OTP] otp 482913") for line in later.evidence)


def test_the_default_clipboard_wording_is_unchanged():
    assert clipboard("hello world").summary == "클립보드 텍스트에 민감 패턴 없음 → 조회 시점에 노출 미발견, 민감 화면의 복사 동작 수행 후 재확인"
    assert clipboard("card 4111-1111-1111-1111").summary == "클립보드에 민감정보 추정 문자열 노출 1건 → 다른 앱의 클립보드 읽기로 유출 가능"
    other = clipboard("card 4111-1111-1111-1111", owner="com.example.notes")
    assert other.status == "review" and other.summary == "다른 앱(com.example.notes)이 복사한 클립보드에 민감정보 추정 문자열 1건 → 점검 대상 앱의 복사 동작 수행 후 재확인"
    assert clipboard("hello world", patterns=[]).summary == clipboard("hello world").summary


# ---------------------------------------------------------------------------- PRIVACY-02·PLATFORM-11: 관측한 것만 적는다

def observed(item: str, platform: str, *rows: tuple[str, str, list[str]]):
    """rows: (스크립트, API, 태그) 이벤트. 해당 플랫폼의 배포 스크립트가 모두 적용된 세션의 판정."""
    names = [s for s in SPECS[item]["scripts"] if s.endswith("_" + platform)]
    svc = service(*(script(n) for n in names), platform=platform)
    for i, (name, api, tags) in enumerate(rows):
        svc.add_event(script=name, api=api, args=[str(i)], tags=tags, items=[item])
    return judge(svc, SPECS[item], item, platform)


HEALTH = ("entitlement_apis_ios", "-[HKHealthStore requestAuthorization]", ["entitlement-api", "entitlement-healthkit"])
CAMERA = "+[AVCaptureDevice requestAccessForMediaType:]"


def test_the_protected_resource_row_states_what_was_called():
    """entitlement API 만 부른 앱에 '목적 문자열·트리거 백트레이스' 를 확인한 것처럼 적던 요약."""
    review = observed("PRIVACY-02", "ios", HEALTH)
    assert review.status == "review" and "호출 1건(" in review.summary and HEALTH[1] in review.summary and "entitlement-healthkit" in review.summary
    assert "백트레이스" not in review.summary
    seen = ("protected_resources_ios", CAMERA, ["protected-resource", "purpose-key-present"])
    fail = observed("PRIVACY-02", "ios", HEALTH, seen, ("protected_resources_ios", "-[CLLocationManager requestAlwaysAuthorization]", ["protected-resource", "purpose-key-missing"]))
    assert fail.status == "fail" and "호출 1건(-[CLLocationManager requestAlwaysAuthorization])" in fail.summary and CAMERA not in fail.summary, fail.summary
    absent = observed("PRIVACY-02", "ios")
    assert is_support(absent) and "보호 리소스·entitlement 기반 API 호출 미관측" in absent.summary


ATTACHED = "android.widget.TextView.onAttachedToWindow"


def test_the_input_field_row_names_no_setting_that_was_not_read():
    """Android 의 마스킹 없는 필드 1건에 iOS 속성 이름과 키보드 캐시까지 확인한 것처럼 적던 요약. 미관측 문구의 '포커스 해제' 는 iOS 에만 있는 관측이다."""
    fail = observed("PLATFORM-11", "android", ("text_fields_android", ATTACHED, ["input-type", "unmasked"]), ("text_fields_android", "android.widget.TextView.setInputType", ["input-type"]))
    assert fail.status == "fail" and "관측 1건(TextView.onAttachedToWindow)" in fail.summary, fail.summary
    assert not [w for w in ("isSecureTextEntry", "autocorrection", "spellChecking", "해제") if w in fail.summary], fail.summary
    review = observed("PLATFORM-11", "android", ("text_fields_android", ATTACHED, ["input-type", "password"]))
    assert review.status == "review" and "관측 1건(" in review.summary and "password" in review.summary, review.summary
    for platform in ("android", "ios"):
        absent = observed("PLATFORM-11", platform)
        assert absent.status == "review" and "입력 필드 특성 미관측" in absent.summary and "포커스" not in absent.summary, absent.summary


# ---------------------------------------------------------------------------- 호출자 미확인 안내는 행의 증적에 보인다

DEBUGGER = "debugger_detection_android"
UNEXAMINED = "호출자 미확인: Context.getApplicationInfo 75건 (초당 확인 상한 25건 초과)"


def debugger_row(progress: dict, *, check: bool = False):
    svc = service(script(DEBUGGER, progress))
    if check:
        svc.add_event(script=DEBUGGER, api="android.os.Debug.isDebuggerConnected", args=[], tags=["dbg-check", "dbg-check-api"], items=["RESILIENCE-18"])
    return judge(svc, SPECS["RESILIENCE-18"], "RESILIENCE-18")


@pytest.mark.parametrize("check", [False, True])
def test_the_detail_of_a_working_script_is_one_evidence_line_and_changes_nothing_else(check):
    """상한을 넘겨 호출자를 보지 못한 호출이 이벤트 파일에만 남고 행에는 보이지 않던 결함. 훅은 걸려 있으므로 상태와 관측 시간은 그대로다."""
    plain, noted = debugger_row(HOOKED, check=check), debugger_row({**HOOKED, "detail": UNEXAMINED}, check=check)
    line = f"[{DEBUGGER}] {UNEXAMINED}"
    assert noted.evidence.count(line) == 1 and [e for e in noted.evidence if e != line] == plain.evidence
    assert (noted.status, noted.summary, noted.data) == (plain.status, plain.summary, plain.data)
    assert noted.status == ("pass" if check else "review")


def test_partial_and_unsupported_details_keep_their_wording():
    partial = debugger_row({**HOOKED, "partial": True, "detail": "훅 미적용: Debug.isDebuggerConnected"})
    assert [e for e in partial.evidence if "훅 미적용" in e] == [f"[{DEBUGGER}] 부분 관측: 훅 미적용: Debug.isDebuggerConnected"]
    unsupported = debugger_row({"phase": "unsupported", "detail": "android.os.Debug 클래스 미발견"})
    assert [e for e in unsupported.evidence if "미발견" in e] == [f"[{DEBUGGER}] android.os.Debug 클래스 미발견"]
    assert not [e for e in debugger_row(HOOKED).evidence if e.startswith(f"[{DEBUGGER}]")]


@node_only
def test_the_note_sent_by_the_script_reaches_the_row(tmp_path):
    calls = [timeline.dbg(timeline.APP_INFO, timeline.FRAMEWORK_CALL, 100), {"wait": 31000}]
    result = timeline.row(timeline.run(tmp_path, DEBUGGER, calls), DEBUGGER, "RESILIENCE-18")
    assert result.status == "review" and f"[{DEBUGGER}] {UNEXAMINED}" in result.evidence, result.evidence


# ---------------------------------------------------------------------------- 데모 고정 파일의 태그 어휘

def test_the_demo_vocabulary_matches_the_validator():
    known = {name: tags for name, tags in VOCAB.items() if name in vc.SCRIPT_TAGS}
    assert len(known) >= 12 and {n: t - COMMON_TAGS for n, t in known.items()} == {n: set(vc.SCRIPT_TAGS[n]) - COMMON_TAGS for n in known}


# ---------------------------------------------------------------------------- 점검 도구가 만든 파일은 앱의 기록이 아니다

@node_only
def test_the_temporary_dex_of_frida_is_not_listed_as_a_file_the_app_created(tmp_path):
    """Java 브리지는 앱 캐시 폴더에 frida<숫자>.dex 를 만들고 지운다. STORAGE-01 의 증적에 앱이 만든 파일처럼 적히던 경우."""
    cache = "/data/data/com.example.demoapp/cache/"
    own = [cache + "frida8412739827223138950.dex", cache + "frida-505085310277654246.dex"]
    app = [cache + "frida.dex", cache + "frida12.dex.bak", cache + "myfrida12.dex", cache + "plugin12.dex", "/data/user/0/com.example.demoapp/users111tmp"]
    calls = [{"hook": "libc:open", "args": [path, 0xC2], "ret": 137} for path in own + app]
    calls += [{"hook": "libc:openat", "args": [-100, path, 0xC2], "ret": 138} for path in own + app]
    rows = [m for m in events(droid.run_with_stubs(tmp_path, "storage_writes_android", calls)) if "file-create" in m["tags"]]
    assert [m["args"][0] for m in rows if m["api"] == "libc.open"] == app
    assert [m["args"][0] for m in rows if m["api"] == "libc.openat"] == app


# ---------------------------------------------------------------------------- 성공한 fopen 이 음수로 보이지 않는다

@node_only
@pytest.mark.parametrize("name, path, absent", [("emulator_detection_android", "/dev/qemu_pipe", "/dev/goldfish_pipe"), ("root_detection_android", "/system/xbin/su", "/sbin/su")])
def test_the_pointer_fopen_returns_is_not_shown_as_a_number(tmp_path, name, path, absent):
    """64비트 포인터를 32비트 정수로 줄이면 `ret=-1087281840` 처럼 실패한 호출로 읽힌다. 정수를 돌려주는 함수의 표시는 그대로."""
    guard = {"from": "/data/app/com.example.demoapp/lib/arm64/libguard.so", "bt": []}
    calls = [{"hook": "libc:fopen", "args": [path, "r"], "ret": -1087281840, **guard}, {"hook": "libc:fopen", "args": [absent, "r"], "null_ret": True, **guard},
             {"hook": "libc:open", "args": [path], "ret": -1, **guard}, {"hook": "libc:access", "args": [path], "ret": 0, **guard}]
    rows = [(m["api"], m["ret"]) for m in events(droid.run_with_stubs(tmp_path, name, calls)) if m["api"].startswith("libc.")]
    assert rows == [("libc.fopen", "FILE"), ("libc.fopen", "null"), ("libc.open", "ret=-1"), ("libc.access", "ret=0")]
