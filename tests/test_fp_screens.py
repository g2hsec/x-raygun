"""오탐 수정의 회귀 시험: 화면별 FLAG_SECURE 판정(adb.flag_secure)과 기기 안 주소의 평문 허용(manifest.nsc).

문제없는 표본마다 바로 옆의 실제 약점이 그대로 취약인 것을 함께 고정한다. 모든 자료는 시험용으로 지어낸 값이다.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_android_checks import FakeAdb, PKG, android_target, make_ctx, run, write_manifest, write_res_xml
from tests.test_findings import table
from tests.test_phone_recheck_checks import window
from xraygun.checks import adb as adb_checks
from xraygun.checks.adb import AdbError
from xraygun.checks.android_extra import parse_nsc
from xraygun.checks.base import is_support_only

# ---------------------------------------------------------------------------- manifest.nsc: 평문 허용 대상의 주소

BASE_OFF = '<base-config cleartextTrafficPermitted="false"/>'


def domains(*hosts: str, attr: str = 'cleartextTrafficPermitted="true"', inner: str = "", subdomains: bool = False) -> str:
    sub = ' includeSubdomains="true"' if subdomains else ""
    return f"<domain-config {attr}>" + "".join(f"<domain{sub}>{h}</domain>" for h in hosts) + inner + "</domain-config>"


def nsc(tmp_path: Path, *configs: str, item: str = "NETWORK-01", base: str = BASE_OFF, target_sdk: int = 33):
    target = write_manifest(tmp_path, app_attrs='android:networkSecurityConfig="@xml/nsc"', target_sdk=target_sdk)
    path = write_res_xml(target, "nsc", f"<network-security-config>{base}{''.join(configs)}</network-security-config>")
    ctx = make_ctx(target)
    ctx.item.id = item
    res = run("manifest.nsc", ctx)
    res.parsed = parse_nsc(path)
    return res


@pytest.mark.parametrize("hosts", [("localhost",), ("127.0.0.1", "localhost"), ("127.8.9.10",), ("::1",), ("[::1]",), ("web.localhost",), (" LocalHost ",)])
def test_cleartext_for_the_phone_itself_is_review(tmp_path, hosts):
    for subdomains in (False, True):
        res = nsc(tmp_path, domains(*hosts, subdomains=subdomains))
        assert res.status == "review" and "기기 안 주소뿐" in res.summary and "외부 서버의 평문 허용 아님" in res.summary, res.summary
        assert all(h.strip().lower() in res.summary for h in hosts) and "에뮬레이터" not in res.summary
        assert any(e.startswith('cleartextTrafficPermitted="true": domain-config[') for e in res.evidence)


@pytest.mark.parametrize("hosts, scope", [(("10.0.2.2",), "대상이 에뮬레이터의 PC 주소뿐(10.0.2.2)"), (("10.0.3.2", "10.0.2.2"), "대상이 에뮬레이터의 PC 주소뿐(10.0.3.2, 10.0.2.2)"),
                                          (("127.0.0.1", "10.0.2.2"), "대상이 기기 안 주소와 에뮬레이터의 PC 주소뿐(127.0.0.1, 10.0.2.2)")])
def test_cleartext_for_the_emulator_host_is_a_leftover_to_review(tmp_path, hosts, scope):
    res = nsc(tmp_path, domains(*hosts))
    assert res.status == "review" and scope in res.summary and "개발용 설정 잔존" in res.summary, res.summary


@pytest.mark.parametrize("host", ["localhost.evil.com", "127.0.0.1.nip.io", "notlocalhost", "mylocalhost.com", "192.168.0.10", "10.0.0.5", "10.0.2.3", "172.16.0.1",
                                  "128.0.0.1", "2001:db8::1", "api.fin.co.kr", ""])
def test_cleartext_for_a_real_server_stays_fail(tmp_path, host):
    """이름에 localhost·127.0.0.1 이 들어 있을 뿐인 도메인과 사설망 주소는 기기 밖의 서버이다."""
    res = nsc(tmp_path, domains(host))
    assert res.status == "fail" and res.summary.startswith('cleartextTrafficPermitted="true" 1건 → '), res.summary
    # 기기 안 주소와 함께 적어도 취약
    assert nsc(tmp_path, domains("127.0.0.1", host)).status == "fail"


def test_cleartext_summary_counts_only_configs_with_a_real_server(tmp_path):
    res = nsc(tmp_path, domains("localhost"), domains("10.0.2.2"), domains("api.fin.co.kr"))
    assert res.status == "fail" and res.summary.startswith('cleartextTrafficPermitted="true" 1건 → ')
    listed = [e for e in res.evidence if e.startswith("cleartextTrafficPermitted=")]
    assert len(listed) == 3 and len(res.data["cleartext"]) == 3 and "api.fin.co.kr" in listed[2]
    assert [e.endswith("→ 기기 안·에뮬레이터 주소만 해당") for e in listed] == [True, True, False]


def test_cleartext_for_every_domain_stays_fail(tmp_path):
    res = nsc(tmp_path, domains("localhost"), base='<base-config cleartextTrafficPermitted="true"/>')
    assert res.status == "fail" and res.summary.startswith('cleartextTrafficPermitted="true" 1건 → ')
    assert nsc(tmp_path, domains()).status == "fail"                      # 도메인을 적지 않은 설정: 대상을 알 수 없어 그대로 취약


def test_nested_config_inherits_the_cleartext_permission(tmp_path):
    """값을 적지 않은 중첩 domain-config 는 상위의 평문 허용을 물려받는다."""
    inherited = domains("localhost", inner=domains("api.fin.co.kr", attr=""))
    res = nsc(tmp_path, inherited)
    assert res.status == "fail" and any("중첩 설정이 물려받음[api.fin.co.kr]" in e for e in res.evidence), res.evidence
    deep = domains("localhost", inner=domains("127.0.0.1", attr="", inner=domains("deep.fin.co.kr", attr="")))
    assert nsc(tmp_path, deep).status == "fail"
    # 중첩 설정이 스스로 평문을 막았거나 기기 안 주소이면 외부로 나가는 평문은 없다
    for inner in (domains("api.fin.co.kr", attr='cleartextTrafficPermitted="false"'), domains("127.0.0.1", attr="")):
        res = nsc(tmp_path, domains("localhost", inner=inner))
        assert res.status == "review" and "기기 안 주소뿐" in res.summary, res.summary
    assert res.parsed["cleartext_hosts"] == [["localhost", "127.0.0.1"]]
    # 상위가 막고 중첩 설정만 허용
    assert nsc(tmp_path, domains("fin.co.kr", attr='cleartextTrafficPermitted="false"', inner=domains("api.fin.co.kr"))).status == "fail"


def test_local_cleartext_does_not_hide_the_other_doubts(tmp_path):
    unresolved = domains("api.fin.co.kr", attr='cleartextTrafficPermitted="@bool/allow"')
    for configs in ((domains("localhost"), unresolved), (domains("localhost", inner=unresolved),)):
        res = nsc(tmp_path, *configs)
        assert res.status == "review" and "기기 안 주소뿐" in res.summary and "NSC 값 1건 미해석" in res.summary, res.summary
        assert any("@bool/allow" in e for e in res.evidence)
    res = nsc(tmp_path, domains("localhost"), base="", target_sdk=27)       # NSC 에 없는 도메인은 플랫폼 기본값으로 평문이 허용된다
    assert res.status == "fail" and res.summary.startswith("base-config 미선언·targetSdk 28 미만(27)"), res.summary
    assert nsc(tmp_path, unresolved).summary.startswith("NSC 값 1건 미해석")


def test_other_network_items_keep_their_verdict(tmp_path):
    user_ca = '<base-config cleartextTrafficPermitted="false"><trust-anchors><certificates src="user"/></trust-anchors></base-config>'
    res = nsc(tmp_path, domains("localhost"), item="NETWORK-05")
    assert res.status == "review" and res.summary == 'cleartextTrafficPermitted="true" 1건 → 이 항목의 약점이 아닌 NSC 문제, 이 항목에 미치는 영향은 수동 확인'
    assert nsc(tmp_path, domains("localhost"), item="NETWORK-05", base=user_ca).status == "fail"
    res = nsc(tmp_path, domains("localhost"), base=user_ca)                 # 평문 항목에서는 사용자 CA 가 취약의 근거가 아니다
    assert res.status == "review" and "사용자 CA 신뢰 1건" in res.summary and "기기 안 주소뿐" in res.summary


# ---------------------------------------------------------------------------- adb.flag_secure: 화면별 기록

def screen(name: str) -> str:
    return f"{PKG}/{PKG}.{name}"


MAIN, EVENT, PAY, LOGIN = map(screen, ("MainActivity", "EventActivity", "PayActivity", "LoginActivity"))


def ime(kind: int = 0x81, *, package: str = PKG, served: str = f"android.widget.EditText{{fd1 VFED..CL. .F...... 0,0-9,9 #7f0a01 {PKG}:id/et_pw aid=1}}",
        service: int = 0) -> str:
    """Android 15 기기의 dumpsys input_method. 앱 쪽 상태(client)와 키보드 쪽 상태(service)에 입력 필드가 따로 적힌다. 예비 연결(mFallbackInputConnection)의 뷰는 늘 null 이다."""
    def editor(inputs: int) -> str:
        return (f"    inputType=0x{inputs:x} imeOptions=0x12000006 privateImeOptions=null\n    actionLabel=null actionId=0\n"
                f"    initialSelStart=0 initialSelEnd=0 initialToolType=1 initialCapsMode=0x0\n    hintText=null label=null\n"
                f"    packageName={package} autofillId=1073741824 fieldId=2131230 fieldName=null\n    extras=null\n")
    return ("Current Input Method Manager state:\n  Start Input Reason History:\n   #1: 12-30 10:00:00\n    inputType=0x81 imeOptions=0x6 fieldId=0x7f0a01\n"
            " \nInput method client state for ViewRootImpl@1[LoginActivity]:\n"
            "  mFallbackInputConnection=RemoteInputConnectionImpl{connection=android.view.inputmethod.BaseInputConnection@719a65f mDeactivateRequested=false mServedView=null}\n"
            "  mActive=true mRestartOnNextWindowFocus=false mBindSequence=2570 mCurImeId=com.android.inputmethod.latin/.LatinIME\n  mFullscreenMode=false\n"
            f"  mServedView={served}\n  mNextServedView=null\n  mCurrentEditorInfo:\n{editor(kind)}"
            f" \nInput method service state for com.android.inputmethod.latin.LatinIME@2:\n  mInputEditorInfo:\n{editor(service)}")


class Phone:
    """화면을 옮기며 같은 항목의 점검을 되풀이한다 (ctx.state 는 엔진처럼 JSON 으로 저장했다가 다시 읽는다)."""

    def __init__(self, params: dict | None = None, state: dict | None = None):
        self.params, self.state = params, state or {}
        self.commands: list[str] = []

    def see(self, *windows: str, focus: str = "", input_method: str | Exception = "", moved: str | None = None):
        shown = f"  mCurrentFocus=Window{{{focus}}}\n" if focus else ""
        adb = FakeAdb(shell={"grep mCurrentFocus": shown if moved is None else moved, "dumpsys window displays": shown,
                             "dumpsys window windows": "WINDOW MANAGER WINDOWS (dumpsys window windows)\n" + "".join(windows) if windows else "",
                             "dumpsys input_method": input_method})
        ctx = make_ctx(android_target(), adb=adb, state=self.state)
        res = run("adb.flag_secure", ctx, self.params)
        self.state = json.loads(json.dumps(ctx.state))
        self.commands = adb.commands
        return res

    def open(self, name: str, secure: bool = False, **kw):
        return self.see(window(5, name, secure=secure, visible=True), focus=f"5a5b u0 {name}", **kw)


def test_plain_screens_are_review_and_moving_between_them_keeps_the_verdict():
    phone = Phone()
    res = phone.open(MAIN)
    assert res.status == "review" and "FLAG_SECURE 미설정 화면 1개(MainActivity)" in res.summary and "민감 여부 확인" in res.summary
    seen = [phone.open(name, secure) for name, secure in ((EVENT, False), (PAY, True), (MAIN, False), (EVENT, False), (PAY, True), (MAIN, False))]
    assert {res.status for res in seen} == {"review"} and len({res.summary for res in seen}) == 1, [res.summary for res in seen]
    assert "미설정 화면 2개(MainActivity, EventActivity)" in seen[-1].summary
    rows = [e for e in seen[-1].evidence if re.match(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d ", e)]
    assert [row[20:] for row in rows] == [f"{MAIN} → FLAG_SECURE 없음", f"{EVENT} → FLAG_SECURE 없음", f"{PAY} → FLAG_SECURE 설정"]
    assert any(e.startswith("집계 시작 ") and "본 화면 3개 (FLAG_SECURE 설정 1개, 없음 2개, 해석 불가 0개)" in e for e in seen[-1].evidence)


def test_protected_screens_stay_supported_with_their_number():
    phone = Phone()
    phone.open(PAY, True)
    res = phone.open(LOGIN, True)
    assert res.status == "pass" and is_support_only(res.to_dict()) and "본 화면 2개 모두 FLAG_SECURE 설정" in res.summary and "현재 화면" in res.summary
    assert not any("input_method" in c for c in phone.commands)              # 보호된 화면에서는 더 조회하지 않는다
    # 보호되지 않은 화면을 하나라도 보면 보호된 화면으로 돌아와도 양호가 아니다
    assert phone.open(MAIN).status == "review" and phone.open(PAY, True).status == "review"


def test_unprotected_password_screen_fails_until_it_is_protected():
    phone = Phone()
    phone.open(MAIN)
    res = phone.open(LOGIN, input_method=ime())
    assert res.status == "fail" and "민감 화면 1개 FLAG_SECURE 미설정(LoginActivity)" in res.summary and "미설정 화면 1개는 민감 여부 확인" in res.summary
    assert f"정보(민감 화면의 근거): {LOGIN}: 비밀번호 입력 필드 표시(inputType=0x81, {PKG}:id/et_pw)" in res.evidence
    for name, secure in ((MAIN, False), (PAY, True), (EVENT, False), (LOGIN, False)):       # 다른 화면이 앞에 와도 취약
        assert phone.open(name, secure).status == "fail", name
    assert not any("input_method" in c for c in phone.commands)              # 이미 아는 화면은 다시 조회하지 않는다
    assert phone.see().status == "fail" and phone.see("  Window #1 Window{a u0 other/other.A}:\n    mAttrs={ty=1 fl=#0}\n").status == "fail"
    res = phone.open(LOGIN, True)
    assert res.status == "review" and "LoginActivity" not in res.summary       # 같은 화면이 보호된 것을 보면 갱신한다
    assert Phone().open(LOGIN, True, input_method=ime()).status == "pass"


@pytest.mark.parametrize("kind, sensitive", [(0x81, True), (0x80081, True), (0xE1, True), (0x12, True), (0x1, False), (0x21, False), (0x2, False), (0x91, False), (0x3, False),
                                             (0x20001, False), (0x0, False)])
def test_only_password_input_types_mark_a_screen(kind, sensitive):
    assert Phone().open(LOGIN, input_method=ime(kind)).status == ("fail" if sensitive else "review")


@pytest.mark.parametrize("state", ["", "garbage\ninputType=0x81", AdbError("시간 초과"), ime(package="com.other.app"), ime(served="null"), ime(0x1, service=0x81),
                                   "Input method client state for X:\n  mServedView=null\n  mCurrentEditorInfo: null\n"])
def test_password_query_without_proof_does_not_break_or_fail(state):
    """입력 상태를 읽지 못했거나 다른 앱·키보드 쪽에 남은 필드이면 민감 화면의 근거가 아니다."""
    res = Phone().open(LOGIN, input_method=state)
    assert res.status == "review" and "LoginActivity" in res.summary, res.summary


def test_password_field_is_not_attributed_to_the_screen_left_behind():
    res = Phone().open(MAIN, input_method=ime(), moved=f"  mCurrentFocus=Window{{6a6b u0 {LOGIN}}}\n")
    assert res.status == "review"
    # 보호된 대화 상자의 필드는 뒤에 보이는 화면의 것이 아니고, 보호되지 않은 대화 상자의 필드는 그 화면에 표시된 것이다
    for secure, status in ((True, "review"), (False, "fail")):
        dialog = window(6, MAIN, secure=secure, visible=True, kind="APPLICATION")
        res = Phone().see(dialog, window(5, MAIN, secure=False, visible=True), focus=f"6a6b u0 {MAIN}", input_method=ime())
        assert res.status == status, (secure, res.summary)


@pytest.mark.parametrize("chosen, status", [
    (["PayActivity"], "fail"), ("PayActivity", "fail"), (["Pay*"], "fail"), (["*pay*"], "fail"), ([f"{PKG}.PayActivity"], "fail"), ([PAY], "fail"), ([f"{PKG}/.PayActivity"], "fail"),
    ([".PayActivity"], "fail"), ([f"{PKG}.*"], "fail"), (["*"], "fail"),
    ([], "review"), (None, "review"), ([""], "review"), (["Activity"], "review"), (["Pay"], "review"), (["LoginActivity", "Transfer*"], "review"), (["Pay.ctivity"], "review")])
def test_screens_named_by_the_tester_are_sensitive(chosen, status):
    phone = Phone({"sensitive_screens": chosen})
    res = phone.open(PAY)
    assert res.status == status, res.summary
    assert any("input_method" in c for c in phone.commands) == (status == "review")      # 점검자가 지정한 화면은 조회할 것이 없다
    if status == "fail":
        assert f"정보(민감 화면의 근거): {PAY}: 점검자가 지정(sensitive_screens)" in res.evidence
        assert Phone({"sensitive_screens": chosen}).open(PAY, True).status == "pass"


def test_tester_can_name_a_screen_after_it_was_seen():
    phone = Phone()
    phone.open(PAY)
    assert phone.open(MAIN).status == "review"
    phone.params = {"sensitive_screens": ["PayActivity"]}
    assert phone.open(MAIN).status == "fail"
    # 클래스 이름의 패턴은 패키지 이름과 견주지 않는다
    phone = Phone({"sensitive_screens": ["Pay*"]})
    assert phone.open(screen("payments.ListActivity")).status == "review" and phone.open(screen("list.PayListActivity")).status == "fail"


def test_screen_that_loses_its_protection_does_not_flip_the_verdict():
    """한 액티비티가 여러 화면을 보여 주는 앱: 보호된 화면과 보호되지 않은 화면을 오가도 판정은 그대로이다."""
    phone = Phone()
    assert phone.open(MAIN, True).status == "pass"
    seen = [phone.open(MAIN, secure) for secure in (False, True, False, True)]
    assert {res.status for res in seen} == {"review"} and any(e.startswith("정보(보호가 유지되지 않음): ") for e in seen[-1].evidence)
    phone.state = {}                                                            # 항목을 초기화하면 엔진이 상태를 비운다
    assert phone.open(MAIN, True).status == "pass"


def test_strict_windows_judges_every_window_without_the_record():
    phone = Phone({"strict_windows": True, "sensitive_screens": ["PayActivity"]})
    res = phone.open(MAIN)
    assert res.status == "fail" and "모든 창 개별 판정" in res.summary and phone.open(PAY, True).status == "pass"
    assert "screens" not in phone.state and not any("input_method" in c for c in phone.commands)


def test_splash_and_dialog_windows_are_only_information():
    phone = Phone()
    splash = window(6, f"Splash Screen {PKG}", secure=False, visible=True, kind="APPLICATION_STARTING")
    res = phone.see(splash)
    assert res.status == "review" and "확인되지 않음" in res.summary and phone.state["screens"] == {}
    popup = window(7, f"PopupWindow:1a2b {PKG}", secure=False, visible=True, kind="APPLICATION_PANEL")
    res = phone.see(popup, splash, window(5, PAY, secure=True, visible=True))
    assert res.status == "pass" and list(phone.state["screens"]) == [PAY] and sum(e.startswith("정보(판정 제외): ") for e in res.evidence) == 2
    # 어느 화면인지 모르는 앱 창이 보호되지 않은 채 보이면 앞서 본 화면만으로 양호라 하지 않는다
    assert phone.see(window(5, f"결제 {PKG}", secure=False, visible=True)).status == "review"


def test_protected_dialog_does_not_mark_the_screen_behind_it_as_protected():
    """대화 상자의 창은 액티비티와 이름이 같다. 구형 기기는 포커스가 있는 대화 상자도 판정 창에 넣는다."""
    phone = Phone({"sensitive_screens": ["PayActivity"]})
    phone.open(PAY)
    dump = window(6, PAY, secure=True, visible=None, kind="APPLICATION") + window(5, PAY, secure=False, visible=None) + f"  mCurrentFocus=Window{{6a6b u0 {PAY}}}\n"
    assert phone.see(dump).status == "fail" and phone.state["screens"][PAY]["secure"] is False


def test_unreadable_flags_are_review_and_do_not_replace_what_was_seen():
    broken = f"  Window #5 Window{{5a5b u0 {PAY}}}:\n    something unexpected ty=BASE_APPLICATION\n"
    phone = Phone({"sensitive_screens": ["PayActivity"]})
    res = phone.see(broken)
    assert res.status == "review" and "해석 불가" in res.summary
    assert phone.open(PAY).status == "fail" and phone.see(broken).status == "fail"
    phone = Phone({"sensitive_screens": ["PayActivity"]})
    assert phone.open(PAY, True).status == "pass" and phone.see(broken).status == "pass"


def test_record_is_limited_and_follows_the_package(monkeypatch):
    monkeypatch.setattr(adb_checks, "SCREENS_MAX", 4)
    phone = Phone()
    phone.open(LOGIN, input_method=ime())
    for n in range(8):
        res = phone.open(screen(f"Step{n}Activity"), secure=n % 2 == 0)
    assert res.status == "fail" and len(phone.state["screens"]) == 4 and LOGIN in phone.state["screens"]
    # 다른 앱의 기록은 쓰지 않는다. 기록이 없는 예전 상태도 그대로 읽는다
    for old in ({"screens": {f"{PKG}.old/{PKG}.old.LoginActivity": {"secure": False, "first": "x", "last": "x", "field": "inputType=0x81"}}}, {"since": "2026-12-01T00:00:00+09:00"}, {"screens": None}):
        phone = Phone(state=old)
        assert phone.open(PAY, True).status == "pass" and list(phone.state["screens"]) == [PAY]


def test_window_names_are_reduced_to_the_component():
    phone = Phone()
    for hash_, title in (("1a2b", MAIN), ("9f8e", MAIN), ("77aa", f"{PKG}/.MainActivity"), ("66bb", f"{MAIN} EXITING")):
        phone.see(window(5, title, secure=False, visible=True).replace("5a5b", hash_))
    assert list(phone.state["screens"]) == [MAIN] and set(phone.state["screens"][MAIN]) == {"secure", "first", "last", "lapsed", "bare_at"}


def test_result_table_marks_only_sensitive_screens_as_weak():
    phone = Phone()
    phone.open(MAIN)
    res = phone.open(MAIN)
    assert {row["status"] for row in table("adb.flag_secure", res.status, *res.evidence)} == {"review"}
    phone.open(LOGIN, input_method=ime())
    phone.open(PAY, True)
    res = phone.open(MAIN)
    rows = {(row["where"], row["value"]): row["status"] for row in table("adb.flag_secure", res.status, *res.evidence)}
    assert res.status == "fail" and rows == {("화면 LoginActivity", "없음"): "fail", ("화면 PayActivity", "설정"): "pass"}, rows
