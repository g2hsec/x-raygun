"""실기기 재점검에서 드러난 hook.observe·hook.probe 행의 결함 회귀.

- 증적 순서: 취약으로 판정한 이벤트가 뒤에 온 프레임워크 로그 30건에 밀려 행에 하나도 보이지 않던 경우
- 요약의 API: '민감 값 전달 1건(…)' 의 괄호에 판정과 무관한 API 가 섞이던 경우
- 인자 80자 절단으로 비밀번호 바로 앞에서 끊기던 줄, 앞 3 프레임이 모두 프레임워크라 호출자가 가려지던 백트레이스
- 같은 인자로 합쳐진 호출의 다른 호출부
- 머리말: 세션 전체를 세면서 '집계 시작 <첫 점검 시각>' 으로, 남은 고유 수를 '중복 제거', 스크립트 전체의 폐기를 항목의 폐기로 적던 경우
- 호스트 유입 상한에서 버린 메시지가 있는데 '미관측' 이나 양호 사례만으로 양호가 되던 경우

각 항목은 잘못되던 경우와 그대로여야 하는 이웃 경우를 함께 시험한다. 앱 이름·계정·값은 모두 지어낸 값이다.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.fakes import FakeHooksService, make_hook_event
from tests.test_hook_checks import PROBE_SCRIPT, applied, observe, probe
from tests.test_unproven_hooks import SPECS, is_proof, is_support
from xraygun.checks import hook as H
from xraygun.checks.adb import since_line
from xraygun.engine import Engine
from xraygun.hooks import protocol

BASE = 1_700_000_000_000
APP_FRAME = "at com.example.demoapp.ui.LoginActivity.onLogin(LoginActivity.kt:42)"
SECRET = "Username: test_user01 and Password: TestPass1234 are verified"


class Service(FakeHooksService):
    """host_dropped: 호스트 유입 상한에서 버린 메시지 수 (BufferSnapshot.host_dropped, dropped 에도 들어간다)."""

    host_dropped = 0

    def snapshot(self, scripts):
        snap = super().snapshot(scripts)
        snap.host_dropped = self.host_dropped
        snap.dropped = max(snap.dropped, self.host_dropped)
        return snap


def service(*names: str, dropped: int = 0, host_dropped: int = 0, seconds: int = 300, **kw) -> Service:
    svc = Service(scripts=applied(*names), attached_seconds=seconds, **kw)
    svc.dropped, svc.host_dropped = dropped, host_dropped
    svc.add_event(script="other_script", api="demo.other", args=[], tags=[])      # 앱이 살아 있다는 것만 보이는 이벤트
    return svc


def names_of(item: str) -> list[str]:
    scripts = SPECS[item]["scripts"]
    return [s for s in scripts if s.endswith("_android")] or list(scripts)


def platform_of(item: str) -> str:
    return "android" if any(s.endswith("_android") for s in SPECS[item]["scripts"]) else "ios"


def log(svc, second: int, message: str, tags: list[str], **kw) -> None:
    svc.add_event(script="logging_android", api="android.util.Log.i", args=["Info:", message], tags=tags, items=["STORAGE-07"], ts=BASE + second * 1000, **kw)


def event_lines(result) -> list[str]:
    return [line for line in result.evidence if line.startswith("[")]


def under(result, text: str) -> list[str]:
    """text 가 든 이벤트 줄 아래의 들여쓴 줄."""
    start = next(i for i, line in enumerate(result.evidence) if line.startswith("[") and text in line)
    out: list[str] = []
    for line in result.evidence[start + 1:]:
        if not line.startswith("    "):
            break
        out.append(line.strip())
    return out


# ---------------------------------------------------------------------------- 증적 순서

def test_the_events_behind_a_fail_are_shown_before_newer_framework_logs():
    svc = service("logging_android")
    for i in range(3):
        log(svc, i, f"{SECRET} #{i}", ["log", "sensitive"], backtrace=[APP_FRAME])
    for i in range(40):
        log(svc, 100 + i, f"onDisplayChanged {i}", ["log"])
    result = observe(svc, SPECS["STORAGE-07"], item="STORAGE-07")
    lines = event_lines(result)
    assert result.status == "fail" and "민감 패턴 3건" in result.summary and len(lines) == 30
    assert [f"#{i})" in line and "TestPass1234" in line for i, line in zip((2, 1, 0), lines)] == [True] * 3      # 근거 안에서는 최신순
    assert under(result, "#0)") == [APP_FRAME]
    assert ["onDisplayChanged 39)" in lines[3], "onDisplayChanged 13)" in lines[29]] == [True, True]
    assert result.evidence.index("고유 이벤트 43건 중 일부 표시 (판정에 쓰인 이벤트 먼저)") < result.evidence.index(lines[0])


def test_the_cut_line_does_not_promise_more_events_than_the_item_shows():
    """항목 증적은 행마다 앞 40줄이다: 백트레이스가 붙은 이벤트 30건을 '30건 표시' 로 적으면 실제로 보이는 건수와 다르다."""
    svc = service("logging_android")
    for i in range(43):
        log(svc, i, f"{SECRET} #{i}", ["log", "sensitive"], backtrace=[APP_FRAME])
    result = observe(svc, SPECS["STORAGE-07"], item="STORAGE-07")
    _status, _note, evidence = Engine._aggregate({"hook.observe": {"check": "hook.observe", "status": result.status, "summary": result.summary, "ts": "t", "evidence": result.evidence}})
    shown = [line for line in evidence if line.startswith("  [")]
    cut = next(line.strip() for line in evidence if "고유 이벤트" in line)
    assert len(event_lines(result)) == 30 > len(shown) > 0 and cut == "고유 이벤트 43건 중 일부 표시 (판정에 쓰인 이벤트 먼저)"


def test_a_row_that_shows_every_event_has_no_cut_line_and_stays_newest_first():
    svc = service("logging_android")
    for i in range(30):
        log(svc, i, f"m{i:02d}", ["log"])
    result = observe(svc, SPECS["STORAGE-07"], item="STORAGE-07")
    lines = event_lines(result)
    assert result.status == "review" and [f"m{29 - i:02d})" in line for i, line in enumerate(lines)] == [True] * 30
    assert not any(line.startswith("고유 이벤트") for line in result.evidence)


def test_order_is_fail_then_review_then_pass_then_ignored_even_when_the_row_is_forced_to_review():
    """evidence_only 행의 최종 상태는 review 이지만 가장 나쁜 이벤트가 먼저 보여야 한다. 판정할 수 없는 호출은 같은 상태의 뒤."""
    params = {"scripts": ["s"], "fail_tags": ["bad"], "review_tags": ["look"], "pass_tags": ["good"], "other_status": "ignore", "keep": 4}
    svc = service("s")
    for i, tag in enumerate(["bad", "look", "undetermined", "good", "noise"]):
        svc.add_event(script="s", api=f"api.{tag}", args=[], tags=[tag], ts=BASE + i * 1000)
    for extra in ({}, {"evidence_only": True}):
        result = observe(svc, {**params, **extra})
        assert result.status == ("review" if extra else "fail")
        assert [line.split("api.")[1].split("(")[0] for line in event_lines(result)] == ["bad", "look", "undetermined", "good"]
        assert "고유 이벤트 5건 중 일부 표시 (판정에 쓰인 이벤트 먼저)" in result.evidence


def test_an_event_a_rule_matched_comes_before_newer_events_no_rule_matched():
    """STORAGE-01: 열 이름과 함께 평문으로 넣은 SQL(plaintext) 이 뒤에 온 WebView 의 파일 생성(file-create, 규칙 없음) 40건에 밀려 사라지지 않는다."""
    svc = service("storage_writes_android")
    svc.add_event(script="storage_writes_android", api="android.database.sqlite.SQLiteDatabase.execSQL", ts=BASE,
                  args=["INSERT INTO users (username, password) VALUES('test_user01','TestPass1234')"], tags=["sqlite-write", "plaintext"], items=["STORAGE-01"])
    for i in range(40):
        svc.add_event(script="storage_writes_android", api="libc.open", args=[f"/data/user/0/com.example.demoapp/app_webview/f{i:02d}", "flags=0x241"],
                      tags=["file-create"], items=["STORAGE-01"], ts=BASE + 1000 + i)
    result = observe(svc, SPECS["STORAGE-01"], item="STORAGE-01")
    lines = event_lines(result)
    assert result.status == "review" and "TestPass1234" in lines[0]
    assert ["f39," in lines[1], "f38," in lines[2]] == [True, True]          # 규칙에 걸리지 않은 이벤트끼리는 최신순


def test_events_beyond_the_cut_are_still_remembered_as_seen():
    svc = service("logging_android")
    for i in range(40):
        log(svc, i, f"m{i}", ["log"])
    state: dict = {}
    params = {**SPECS["STORAGE-07"], "keep": 5}
    assert len(observe(svc, params, item="STORAGE-07", state=state).evidence) >= 5 and len(state["seen"]) == 40
    assert not any(" 신규 " in line for line in observe(svc, {**params, "keep": 40}, item="STORAGE-07", state=state).evidence)
    log(svc, 0, SECRET, ["log", "sensitive"])                       # 시각은 가장 이르지만 처음 보는 취약 이벤트
    fresh = [line for line in observe(svc, params, item="STORAGE-07", state=state).evidence if " 신규 " in line]
    assert len(fresh) == 1 and "TestPass1234" in fresh[0] and len(state["seen"]) == 41


# ---------------------------------------------------------------------------- 요약의 API·태그

def storage_events(svc) -> None:
    prefs = "android.app.SharedPreferencesImpl$EditorImpl."
    svc.add_event(script="storage_writes_android", api=prefs + "putString", args=["password", "TestPass1234"], tags=["prefs-write", "plaintext", "plaintext-sensitive"])
    for flag in ("CachedFlagsEnabled", "CachedFlagsDisabled", "CachedParams"):
        svc.add_event(script="storage_writes_android", api=prefs + "putStringSet", args=[flag, "[]"], tags=["prefs-write", "plaintext"])
    for table in ("a", "b"):
        svc.add_event(script="storage_writes_android", api="android.database.sqlite.SQLiteDatabase.execSQL", args=[f"CREATE TABLE {table} (x)"], tags=["sqlite-write"])


def test_the_fail_summary_names_only_the_api_that_passed_the_secret():
    svc = service("storage_writes_android")
    storage_events(svc)
    result = observe(svc, SPECS["STORAGE-01"], item="STORAGE-01")
    assert result.status == "fail" and "평문 전달 1건(선행 암호화 연산 없음; SharedPreferencesImpl$EditorImpl.putString)" in result.summary, result.summary
    assert result.data["tags"]["sqlite-write"] == 2 and result.data["events"] == 6          # data 는 행 전체의 집계
    default = observe(svc, {"scripts": ["storage_writes_android"], "fail_tags": ["plaintext-sensitive"]}, item="STORAGE-01")
    assert default.summary == ("후킹 관찰 6건 중 취약 패턴 1건 (prefs-write, plaintext, plaintext-sensitive; SharedPreferencesImpl$EditorImpl.putString)"
                               " → 취약 동작 관측")


def test_the_review_summary_names_the_reviewed_events():
    svc = service("s")
    svc.add_event(script="s", api="pkg.a.Weak.call", args=[], tags=["weak"])
    svc.add_event(script="s", api="pkg.a.Good.call", args=[], tags=["good"], count=9)
    params = {"scripts": ["s"], "review_tags": ["weak"], "pass_tags": ["good"], "summary_review": "호출 {k}건({apis}; {tags}) → 수동 확인"}
    assert observe(svc, params).summary == "호출 1건(Weak.call; weak) → 수동 확인"


def test_a_summary_without_deciding_events_still_names_the_observed_apis():
    """evidence_only 가 양호 관측을 확인필요로 바꾼 행에는 그 상태의 이벤트가 없다 → 행 전체의 API 로 돌아간다."""
    svc = service("s")
    svc.add_event(script="s", api="pkg.a.Good.call", args=[], tags=["good"], count=2)
    params = {"scripts": ["s"], "pass_tags": ["good"], "evidence_only": True, "summary_review": "호출 {n}건({apis}; {tags}) → 수동 확인"}
    assert observe(svc, params).summary == "호출 2건(Good.call; good) → 수동 확인"


def test_the_identifier_row_still_names_every_counted_api():
    svc = service("identifiers_android")
    svc.add_event(script="identifiers_android", api="android.provider.Settings$Secure.getString", args=["android_id"], tags=["hardware-id"], count=2)
    svc.add_event(script="identifiers_android", api="android.telephony.TelephonyManager.getImei", args=[], tags=["other-id"])
    result = observe(svc, SPECS["PRIVACY-04"], item="PRIVACY-04")
    assert result.status == "review" and "호출 3건(Settings$Secure.getString, TelephonyManager.getImei; " in result.summary, result.summary


# ---------------------------------------------------------------------------- 인자 길이·백트레이스·다른 호출부

def test_an_argument_is_shown_up_to_the_length_the_scripts_send():
    text = "This data is stored in SdCard on Mon Dec 28 06:52:16 GMT+09:00 2026:   Username - test_user01 Password -TestPass1234 "
    svc = service("external_storage_android")
    svc.add_event(script="external_storage_android", api="java.io.FileOutputStream.write", args=["/storage/emulated/0/x_tmp", "len=117", text], tags=["external"])
    svc.add_event(script="external_storage_android", api="java.io.File.list", args=["b" * 256, "c" * 257], ret="d" * 100, tags=["external"])
    write, listed = sorted(event_lines(observe(svc, SPECS["STORAGE-03"], item="STORAGE-03")), key=lambda line: "File.list" in line)
    assert "Password -TestPass1234" in write and "…" not in write
    assert f"({'b' * 256}, {'c' * 255}…)" in listed and f"→ {'d' * 79}…" in listed       # 상한을 넘는 인자와 반환값은 여전히 자른다


WRAPPER = ["at android.app.ContextImpl.getApplicationInfo(Native Method)", "at android.content.ContextWrapper.getApplicationInfo(ContextWrapper.java:217)",
           "at android.content.ContextWrapper.getApplicationInfo(ContextWrapper.java:217)"]
PRINT = ["at android.util.Log.println(Native Method)", "at com.android.internal.os.AndroidPrintStream.log(AndroidPrintStream.java:50)",
         "at java.io.PrintStream.println(PrintStream.java:1)"]
WEBVIEW = ["at java.util.Random.nextLong(Native Method)", "at WV.lk.a(chromium-TrichromeWebViewGoogle.aab-stable-1:5)", "at org.chromium.base.Foo.b(Foo.java:1)"]
MAIN = ["at android.app.ActivityThread.main(ActivityThread.java:9000)", "at java.lang.reflect.Method.invoke(Native Method)"]
NATIVE = ["0x7a1 libc.so!open+0x10", "0x7a2 libart.so!art_quick+0x1", "0x7a3 libart.so!art_x+0x1"]


@pytest.mark.parametrize("frames, shown", [
    (WRAPPER + MAIN[:1] + [APP_FRAME, "at com.example.demoapp.Other.b(Other.kt:1)"], WRAPPER + [APP_FRAME]),
    (PRINT + ["at kotlin.io.ConsoleKt.println(Console.kt:1)", "at androidx.fragment.app.Fragment.x(Fragment.java:1)", APP_FRAME], PRINT + [APP_FRAME]),
    (WEBVIEW + [APP_FRAME], WEBVIEW + [APP_FRAME]),
    (WRAPPER + ["at com.androidlike.sdk.Tracker.a(Tracker.java:3)"], WRAPPER + ["at com.androidlike.sdk.Tracker.a(Tracker.java:3)"]),       # com.android. 이 아니다
    (WRAPPER[:2] + [APP_FRAME, "at com.example.demoapp.Other.b(Other.kt:1)"], WRAPPER[:2] + [APP_FRAME]),       # 호출자가 이미 보인다
    (WRAPPER + MAIN, WRAPPER),                                                                                  # 플랫폼 프레임뿐
    (NATIVE + ["0x7a4 libapp.so!Java_x+0x4", APP_FRAME], NATIVE),                                               # 네이티브 스택은 그대로 3줄
    (WRAPPER[:1], WRAPPER[:1]), (None, []),
])
def test_the_first_frame_outside_the_platform_is_added_only_when_the_shown_ones_hide_it(frames, shown):
    svc = service("s")
    svc.add_event(script="s", api="demo.call", args=[], tags=["x"], backtrace=frames)
    assert under(observe(svc, {"scripts": ["s"], "other_status": "review"}), "demo.call") == shown


def test_the_target_package_is_the_app_even_below_a_platform_prefix():
    own = "at com.android.demoapp.Main.run(Main.java:1)"
    frames = [own, *WRAPPER[1:], "at com.vendor.sdk.Tracker.a(Tracker.java:3)"]
    assert H._shown_frames(frames, "com.android.demoapp") == frames[:3] and H._shown_frames(frames, "com.example.demoapp") == frames


def test_other_callers_of_a_merged_event_are_listed_under_its_stack():
    """도구나 프레임워크의 호출이 먼저 오면 같은 인자의 앱 호출은 그 이벤트의 횟수로만 남는다 → 호출부를 따로 보인다."""
    svc = service("crypto_params_android")
    callers = [APP_FRAME] + [f"at com.example.demoapp.C{i}.hash(C{i}.kt:{i})" for i in range(6)]
    svc.add_event(script="crypto_params_android", api="java.security.MessageDigest.getInstance", args=["MD5"], tags=["weak-hash"], count=6,
                  backtrace=["at com.vendor.anr.Collector.save(Collector.java:9)"], extra={"callers": callers[:2]})
    result = observe(svc, SPECS["CRYPTO-04"], item="CRYPTO-04")
    assert under(result, "getInstance(MD5)") == ["at com.vendor.anr.Collector.save(Collector.java:9)", f"다른 호출부: {callers[0]}; {callers[1]}"]
    svc.events_list[-1].extra["callers"] = callers
    assert under(observe(svc, SPECS["CRYPTO-04"], item="CRYPTO-04"), "MD5")[-1] == "다른 호출부(5곳까지 기록): " + "; ".join(callers[:5])
    for nothing in ({}, {"callers": []}, {"callers": None}):
        svc.events_list[-1].extra = nothing
        assert not any("다른 호출부" in line for line in observe(svc, SPECS["CRYPTO-04"], item="CRYPTO-04").evidence)


def test_the_app_call_merged_into_a_vendor_call_reaches_the_row_through_the_real_buffer():
    svc, buffers = service("crypto_params_android"), protocol.BufferSet(100, "com.example.demoapp")
    vendor = ["at java.security.MessageDigest.getInstance(Native Method)", "at com.vendor.anr.Collector.save(Collector.java:9)"]
    for frames in [vendor] * 5 + [[vendor[0], APP_FRAME]]:
        buffers.add(make_hook_event(script="crypto_params_android", api="java.security.MessageDigest.getInstance", args=["MD5"],
                                    tags=["weak-hash"], ret=None, backtrace=frames))
    svc.events_list += buffers.events(["crypto_params_android"])
    result = observe(svc, SPECS["CRYPTO-04"], item="CRYPTO-04")
    assert event_lines(result)[0].endswith("getInstance(MD5) [weak-hash] ×6")
    assert under(result, "getInstance(MD5)") == [*vendor, f"다른 호출부: {APP_FRAME}"]


@pytest.mark.parametrize("frame", [*WRAPPER, *PRINT, *WEBVIEW, *MAIN, APP_FRAME, "at androidx.a.B.c(B.java:1)", "at kotlinx.coroutines.X.y(X.kt:1)",
                                   "at jdk.internal.A.b(A.java:1)", "at sun.misc.A.b(A.java:1)", "at com.androidlike.sdk.T.a(T.java:3)", "at a.b.c(SourceFile:1)"])
def test_the_row_and_the_buffer_agree_on_what_a_platform_frame_is(frame):
    """checks 는 선택 의존성인 xraygun.hooks 를 import 하지 않아 목록이 두 벌이다."""
    assert bool(H._PLATFORM_FRAME_RX.match(frame)) is (protocol.event_caller(make_hook_event(backtrace=[frame], extra={})) is None)


# ---------------------------------------------------------------------------- 머리말

def test_the_header_calls_the_first_check_what_it_is_and_says_what_was_counted():
    svc = service("crypto_params_android", dropped=100)
    svc.add_event(script="crypto_params_android", tags=["cipher"], count=4)
    state = {"since": "2026-12-28T06:52:50+09:00"}
    params = {"scripts": ["crypto_params_android"], "review_tags": ["cipher"]}
    first = observe(svc, params, state=state).evidence[0]
    assert first == ("첫 점검 2026-12-28T06:52:50+09:00 | 세션 hk-20260101-000000-4242 | 부착 300초 | "
                     "이벤트 4건 (세션 전체, 고유 1건, 스크립트 폐기 100건)")
    recent = observe(svc, {**params, "duration": 60}, state=state).evidence[0]
    assert recent.endswith("이벤트 0건 (최근 60초, 고유 0건, 스크립트 폐기 100건)") and "세션 전체" not in recent
    assert state["since"] == "2026-12-28T06:52:50+09:00"
    assert since_line(state) == "집계 시작 2026-12-28T06:52:50+09:00"            # logcat·클립보드 누적 카운터의 문구는 그대로


def test_the_suspended_and_probe_rows_open_with_the_same_words():
    state = {"since": "2026-12-28T06:52:50+09:00"}
    svc = service("root_detection_android", bypass_active=["bypass_root_detection_android"])
    suspended = observe(svc, SPECS["RESILIENCE-01"], item="RESILIENCE-01", state=dict(state))
    assert "판정 보류" in suspended.summary and suspended.evidence[0] == "첫 점검 2026-12-28T06:52:50+09:00"
    probing = FakeHooksService(scripts=[PROBE_SCRIPT], attached_seconds=50, load_states={"hook_detection_probe_android": "pending"})
    header = probe(probing, {"auto_load": True}, state=dict(state)).evidence[0]
    assert header.startswith("첫 점검 2026-12-28T06:52:50+09:00 | 세션 hk-20260101-000000-4242 | 부착 50초 | 프로브 hook_detection_probe_android")


# ---------------------------------------------------------------------------- 호스트 유입 상한의 폐기

LOSS = H.HOST_DROPPED_SUMMARY.format(n=501) if hasattr(H, "HOST_DROPPED_SUMMARY") else ""
NOTE = H.HOST_DROPPED_NOTE.format(n=501) if hasattr(H, "HOST_DROPPED_NOTE") else ""
ABSENT_PASS = sorted(i for i, p in SPECS.items() if p.get("absent_status") == "pass")


@pytest.mark.parametrize("item", ABSENT_PASS)
def test_absence_is_not_a_pass_when_the_host_threw_messages_away(item):
    """버린 메시지 안에 찾던 호출이 있을 수 있다. 스크립트 안의 폐기는 반복 호출을 줄인 것이라 상태를 바꾸지 않는다."""
    lost = observe(service(*names_of(item), host_dropped=501, platform=platform_of(item)), SPECS[item], item=item, platform=platform_of(item))
    assert lost.status == "review" and "support_only" not in lost.data
    assert lost.summary == LOSS and "501건 폐기" in lost.summary and lost.data["dropped"] == 501
    kept = observe(service(*names_of(item), dropped=501, platform=platform_of(item)), SPECS[item], item=item, platform=platform_of(item))
    assert is_support(kept) and "스크립트 폐기 501건" in kept.evidence[0] and not any("수집 상한" in line for line in kept.evidence)


def test_absence_is_not_a_fail_either_when_the_host_threw_messages_away():
    params = {"scripts": ["s"], "absent_status": "fail"}
    assert observe(service("s"), params).status == "fail"
    lost = observe(service("s", host_dropped=501), params)
    assert lost.status == "review" and lost.summary == LOSS


def test_the_loss_is_reported_before_the_waiting_message_but_after_a_coverage_gap():
    """기다려도 버린 메시지는 돌아오지 않는다. 스크립트가 적용되지 않은 것은 더 앞선 사유다."""
    params = SPECS["CRYPTO-01"]
    assert observe(service("crypto_params_android", seconds=10, host_dropped=501), params).summary == LOSS
    unloaded = service("strictmode_android", "logging_android", host_dropped=501, load_states={"strictmode_android": "pending"})
    gap = observe(unloaded, SPECS["RESILIENCE-13"], item="RESILIENCE-13")
    assert gap.status == "review" and gap.summary == "관찰 스크립트 미적용(strictmode_android 대기) → 적용 후 재평가"


@pytest.mark.parametrize("item, script, tag", [("AUTH-05", "biometric_android", "biometric"), ("CRYPTO-08", "crypto_params_android", "secure-random")])
def test_a_pass_resting_only_on_good_examples_needs_a_complete_record(item, script, tag):
    lost, kept = service(script, host_dropped=501), service(script, dropped=501)
    for svc in (lost, kept):
        svc.add_event(script=script, api="demo.good", args=[], tags=[tag])
    result = observe(lost, SPECS[item], item=item)
    assert result.status == "review" and result.summary == LOSS and "support_only" not in result.data
    assert is_support(observe(kept, SPECS[item], item=item))


@pytest.mark.parametrize("item, script, tag", [("RESILIENCE-01", "root_detection_android", "root-check"), ("CRYPTO-13", "screen_lock_android", "device-secure")])
def test_seeing_a_check_is_enough_even_when_messages_were_thrown_away(item, script, tag):
    svc = service(script, host_dropped=501)
    svc.add_event(script=script, api="demo.check", args=[], tags=[tag])
    result = observe(svc, SPECS[item], item=item)
    assert is_proof(result) and not any("수집 상한" in line for line in result.evidence)


def test_a_review_row_that_looks_for_a_weakness_says_what_was_lost():
    """AES/GCM 만 보인 행은 확인필요다: 버린 메시지에 ECB 호출이 있었을 수 있다는 것을 증적에 남긴다."""
    params = SPECS["CRYPTO-01"]

    def row(*tag_sets, **kw):
        svc = service("crypto_params_android", **kw)
        for i, tags in enumerate(tag_sets):
            svc.add_event(script="crypto_params_android", args=[f"AES/{i}"], tags=tags)
        return observe(svc, params)

    reviewed = row(["cipher"], host_dropped=501)
    assert reviewed.status == "review" and "증적의 변환 문자열" in reviewed.summary and reviewed.evidence.count(NOTE) == 1
    failed = row(["cipher"], ["cipher", "ecb"], host_dropped=501)
    assert failed.status == "fail" and NOTE not in failed.evidence                  # 이미 취약: 잃은 것이 판정을 바꾸지 않는다
    assert NOTE not in row(["cipher"], dropped=501).evidence
    no_fail_rule = service("deeplink_android", host_dropped=501)
    no_fail_rule.add_event(script="deeplink_android", api="demo.link", args=[], tags=["deeplink"])
    assert not any("수집 상한" in line for line in observe(no_fail_rule, SPECS["PLATFORM-01"], item="PLATFORM-01").evidence)


def test_a_fail_pattern_counts_as_looking_for_a_weakness():
    params = {"scripts": ["s"], "review_tags": ["seen"], "patterns": [{"regex": "secret=", "desc": "비밀값"}]}
    svc = service("s", host_dropped=501)
    svc.add_event(script="s", api="demo.call", args=["x"], tags=["seen"])
    assert NOTE in observe(svc, params).evidence
    assert NOTE not in observe(svc, {**params, "pattern_status": "review"}).evidence
    assert NOTE not in observe(svc, {**params, "evidence_only": True}).evidence       # 언제나 확인필요인 행


def test_an_older_snapshot_without_the_field_is_read_as_no_loss():
    svc = FakeHooksService(scripts=applied("crypto_params_android"), attached_seconds=300)
    svc.add_event(script="other_script", api="demo.other", args=[], tags=[])
    original = svc.snapshot

    def snapshot(scripts):
        snap = original(scripts)
        return {name: getattr(snap, name) for name in vars(snap) if name != "host_dropped"}

    svc.snapshot = snapshot
    assert is_support(observe(svc, SPECS["CRYPTO-01"]))
