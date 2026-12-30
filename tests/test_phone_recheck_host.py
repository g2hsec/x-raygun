"""실기기 재점검에서 나온 호스트·프리루드 결함의 회귀 시험: 병합 이벤트의 다른 호출부(extra.callers), 폐기 수 집계(뒤이은 메시지 없는 폐기,
병합 이벤트에 실린 폐기, 호스트 수집 상한)와 복원, 인터페이스 타입 Java 객체의 내용(xr.javaText), 프레임 구분(xr.platformFrame·xr.logPlumbing)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import json
import shutil
import subprocess

import pytest

from xraygun.checks.hook import HOST_DROPPED_SUMMARY, hook_observe
from xraygun.hooks import protocol as P
from tests.test_builtin_scripts_android import run_with_stubs
from tests.test_hook_checks import make_ctx
from tests.test_hooks_service import Harness, _session_rows, evidence, hello, run, write_script

PRELUDE = ROOT / "xraygun" / "hooks" / "builtin" / "_prelude.js"
NODE = shutil.which("node")
node_only = pytest.mark.skipif(NODE is None, reason="node 없음 → 프리루드 실행 검사 생략")
PKG = "com.example.app"
WEBVIEW = ["at java.security.MessageDigest.getInstance(MessageDigest.java:210)", "at WV.Ab1.run(chromium-TrichromeWebViewGoogle6432.aab-stable-1:12)",
           "at android.os.Handler.dispatchMessage(Handler.java:102)"]
APP = ["at java.security.MessageDigest.getInstance(MessageDigest.java:210)", "at com.example.app.PinActivity.hashPin(PinActivity.java:98)",
       "at android.view.View.performClick(View.java:7448)"]


# ---------------------------------------------------------------------------- 프리루드 (node)

PRELUDE_RUNNER = r"""
const fs = require("fs"), [prelude, init, body] = process.argv.slice(2);
const sent = [], timers = [];
let clock = 1700000000000, touched = 0;
Date.now = function () { return clock; };
Object.assign(globalThis, { send: function (m) { sent.push(JSON.parse(JSON.stringify(m))); }, recv: function () {}, Frida: { version: "17" }, Script: { runtime: "QJS" },
  Process: { id: 1, arch: "arm64", platform: "linux", getCurrentThreadId: function () { return 1; } },
  setTimeout: function (fn, ms) { timers.push({ at: clock + ms, fn: fn }); return timers.length; } });
function advance(ms) {
  const end = clock + ms;
  for (let t; (t = timers.filter(function (x) { return x.at <= end; }).sort(function (a, b) { return a.at - b.at; })[0]);) { timers.splice(timers.indexOf(t), 1); clock = t.at; t.fn(); }
  clock = end;
}
function drops() { return sent.filter(function (m) { return m.type === "xraygun:dropped"; }).map(function (m) { return m.dropped; }); }
function served(name) { Object.defineProperty(globalThis, name, { configurable: true, get: function () { touched += 1; throw new Error("bridge load"); } }); }
globalThis.__XRAYGUN__ = JSON.parse(init);
(0, eval)(fs.readFileSync(prelude, "utf8"));
const out = (0, eval)("(function (sent, timers, advance, drops, served, touched) {" + body + "})")(sent, timers, advance, drops, served, function () { return touched; });
process.stdout.write(JSON.stringify(out === undefined ? null : out));
"""


def prelude(tmp_path: Path, body: str, *, platform: str = "android", package: str = PKG, mask: str = "off"):
    """실제 프리루드를 가상 시계 위에서 실행하고 body(JS)의 반환값을 돌려준다."""
    runner = tmp_path / "prelude_runner.js"
    runner.write_text(PRELUDE_RUNNER, encoding="utf-8")
    init = json.dumps({"script": "demo", "platform": platform, "package": package, "mask": mask})
    proc = subprocess.run([NODE, str(runner), str(PRELUDE), init, body], capture_output=True, encoding="utf-8", timeout=60)
    assert proc.returncode == 0, proc.stderr[:1500]
    return json.loads(proc.stdout)


@node_only
def test_drops_without_a_later_message_are_reported_once(tmp_path):
    """빈도 제한에 걸린 뒤 아무 메시지도 보내지 않는 스크립트: 폐기 수가 호스트에 전달되지 않아 '폐기 0건' 으로 보이던 결함."""
    out = prelude(tmp_path, """
      for (let i = 0; i < 15; i++) xr.ratelimit("k", 2);
      const armed = timers.length, early = drops();
      advance(1400); const before = drops();
      advance(200); const after = drops();
      advance(60000);
      return { armed: armed, early: early, before: before, after: after, last: drops(), left: xr._dropped, message: sent[sent.length - 1] };
    """)
    assert out["armed"] == 1 and out["early"] == [] and out["before"] == [] and out["after"] == [13] and out["last"] == [13] and out["left"] == 0
    assert out["message"] == {"type": "xraygun:dropped", "dropped": 13}


@node_only
def test_drops_carried_by_the_next_message_are_not_reported_twice(tmp_path):
    """뒤이은 이벤트가 폐기 수를 싣고 가면 예약된 전송은 아무것도 보내지 않고, 그 뒤의 폐기는 다시 예약된다."""
    out = prelude(tmp_path, """
      for (let i = 0; i < 5; i++) xr.ratelimit("k", 2);
      xr.evidence("api", []);
      advance(5000); const quiet = drops();
      for (let i = 0; i < 9; i++) xr.ratelimit("k", 2);
      advance(5000);
      return { carried: sent[sent.length - 2].dropped, quiet: quiet, later: drops() };
    """)
    assert out == {"carried": 3, "quiet": [], "later": [7]}


@node_only
@pytest.mark.parametrize("stub, expected", [("function (fn) { fn(); return 1; }", [1, 1, 1]), ("function () { return 0; }", []), ("undefined", [])],
                         ids=["runs-at-once", "never-runs", "missing"])
def test_drop_report_survives_timer_stubs(tmp_path, stub, expected):
    """예약한 자리에서 바로 실행되거나 타이머가 없는 환경에서도 빈도 제한은 예외 없이 동작하고, 예약 표시가 남아 다음 보고를 막지 않는다."""
    out = prelude(tmp_path, "globalThis.setTimeout = %s; const ok = []; for (let i = 0; i < 5; i++) ok.push(xr.ratelimit('k', 2)); return [ok, drops(), xr._dropped];" % stub)
    assert out == [[True, True, False, False, False], expected, 0 if expected else 3]


JAVA_STUB = """
  function ObjectWrapper(v) { this.toString = function () { if (v === "boom") throw new Error("ConcurrentModificationException"); return v; }; }
  const set = function (text) { return { $className: "java.util.HashSet", $h: "0x10", text: text, toJSON: function () { return "<instance: java.util.Set>"; } }; };
  const loaded = function () { Object.defineProperty(globalThis, "Java", { configurable: true, value: { use: function (n) { return n; },
    cast: function (o, cls) { if (cls !== "java.lang.Object") throw new Error(cls); return new ObjectWrapper(o.text); } } }); };
"""


@node_only
def test_interface_typed_java_objects_show_their_content(tmp_path):
    """인터페이스로 선언된 인자(java.util.Set)는 래퍼에 toString 이 없어 내용 대신 타입만 보였다. 읽지 못하면 이전 표기, 일반 JS 객체는 JSON 그대로."""
    out = prelude(tmp_path, JAVA_STUB + """
      loaded();
      const typed = { $className: "java.io.File", toString: function () { return "/data/x"; } };
      return { text: xr.javaText(set("[a, b]")), str: xr.str(set("[a, b]")), empty: xr.javaText(set("[]")), broken: xr.javaText(set("boom")), shown: xr.str(set("boom")),
        others: [null, undefined, "s", 3, { a: 1 }, [1], typed].map(xr.javaText), plain: xr.str({ a: 1 }), typed: xr.str(typed), long: xr.str(set("x".repeat(400))).length };
    """)
    assert out["text"] == out["str"] == "[a, b]" and out["empty"] == "[]" and out["broken"] is None and out["shown"] == '"<instance: java.util.Set>"'
    assert out["others"] == [None] * 7 and out["plain"] == '{"a":1}' and out["typed"] == "/data/x" and out["long"] == 257


@node_only
@pytest.mark.parametrize("platform", ["android", "ios"])
def test_java_text_never_loads_the_bridge(tmp_path, platform):
    """브리지가 올라오기 전(지연 접근자)과 브리지가 없는 iOS 에서 Java 전역을 읽지 않는다: 읽는 것만으로 브리지가 로드된다."""
    out = prelude(tmp_path, JAVA_STUB + """
      const absent = [xr.javaText(set("[a]")), xr.str(set("[a]"))];
      served("Java");
      return { absent: absent, served: [xr.javaText(set("[a]")), xr.str(set("[a]"))], touched: touched() };
    """, platform=platform)
    shown = [None, '"<instance: java.util.Set>"']
    assert out == {"absent": shown, "served": shown, "touched": 0}


@node_only
def test_collection_content_is_masked_like_other_arguments(tmp_path):
    out = prelude(tmp_path, JAVA_STUB + 'loaded(); return xr.str(set("[Bearer abcdefghijklmnopqrstuvwxyz]"));', mask="full")
    assert out == "[Bearer <masked:26>]"


FRAMES = [
    ("at android.app.Activity.performClick(Activity.java:1)", True, False), ("at androidx.fragment.app.Fragment.a(Fragment.java:1)", True, False),
    ("at com.android.internal.os.ZygoteInit.main(ZygoteInit.java:1)", True, False), ("  at java.lang.reflect.Method.invoke(Native Method)", True, False),
    ("at kotlinx.coroutines.DispatchedTask.run(DispatchedTask.kt:1)", True, False), ("at org.chromium.base.Log.i(PG:1)", True, False),
    ("at WV.Ab1.run(chromium-TrichromeWebViewGoogle6432.aab-stable-1:12)", True, False), ("at com.example.app.Main.run(Main.java:1)", False, False),
    ("at a.b.c(SourceFile:1)", False, False), ("at javassist.Loader.run(Loader.java:1)", False, False), ("at androidshop.Cart.add(Cart.java:1)", False, False),
    ("at com.androidquery.AQuery.log(AQuery.java:1)", False, False), ("0x7f01 libc.so!open", False, False), ("0x1042 DemoApp!-[Login save]", False, False), ("", False, False),
    ("at android.util.Log.println(Log.java:1)", True, True), ("at android.util.Log$ImmediateLogWriter.write(Log.java:1)", True, True),
    ("at android.util.LogPrinter.println(LogPrinter.java:1)", True, True), ("at android.util.LogWriter.flushBuilder(LogWriter.java:1)", True, True),
    ("at android.database.DatabaseUtils.dumpCurrentRow(DatabaseUtils.java:1)", True, True), ("at android.util.TimingLogger.dumpToLog(TimingLogger.java:1)", True, True),
    ("at android.database.DatabaseUtils.readException(DatabaseUtils.java:1)", True, False), ("at android.os.Looper.loopOnce(Looper.java:1)", True, False),
    ("at androidx.fragment.app.FragmentManager.dump(FragmentManager.java:1)", True, False), ("at com.example.app.Debug.dump(Debug.java:1)", False, False),
    ("at com.android.internal.os.AndroidPrintStream.log(AndroidPrintStream.java:1)", True, True),
    ("at com.android.internal.os.LoggingPrintStream.println(LoggingPrintStream.java:1)", True, True),
    ("at com.android.internal.logging.AndroidHandler.publish(AndroidHandler.java:1)", True, True), ("at java.io.PrintStream.println(PrintStream.java:1)", True, True),
    ("at java.lang.Throwable$WrappedPrintStream.println(Throwable.java:1)", True, True), ("at java.lang.Throwable.printStackTrace(Throwable.java:1)", True, True),
    ("at java.lang.Thread.run(Thread.java:1)", True, False), ("at java.util.logging.Logger.log(Logger.java:1)", True, True),
    ("at kotlin.io.ConsoleKt.println(Console.kt:1)", True, True), ("at kotlin.jvm.internal.Intrinsics.a(Intrinsics.java:1)", True, False),
    ("at timber.log.Timber$DebugTree.log(Timber.kt:1)", False, True), ("at com.example.app.timber.log.Tree.log(Tree.java:1)", False, False),
]


@node_only
def test_frame_helpers_tell_platform_and_log_plumbing_from_app_code(tmp_path):
    out = prelude(tmp_path, "return %s.map(function (f) { return [f, xr.platformFrame(f), xr.logPlumbing(f)]; });" % json.dumps([f for f, _p, _l in FRAMES]))
    assert [tuple(row) for row in out] == FRAMES
    bare = prelude(tmp_path, "return [xr.platformFrame(null), xr.platformFrame(undefined), xr.logPlumbing(null), xr.platformFrame('java.io.File.exists(File.java:1)')];", platform="ios")
    assert bare == [False, False, False, True]


PRINT_TO_LOG = ["at android.util.Log.println_native(Native Method)", "at android.util.Log.println(Log.java:1)"]
OUT_TO_LOG = [PRINT_TO_LOG[0], "at com.android.internal.os.AndroidPrintStream.println(AndroidPrintStream.java:1)", "at java.io.PrintStream.println(PrintStream.java:1)"]
CURSOR = ["at android.database.DatabaseUtils.dumpCurrentRow(DatabaseUtils.java:1)", "at android.database.DatabaseUtils.dumpCursor(DatabaseUtils.java:1)"]
LOG_PRINTER = "at android.util.LogPrinter.println(LogPrinter.java:1)"
LOOPER = ["at android.os.Looper.loopOnce(Looper.java:1)", "at android.os.Looper.loop(Looper.java:1)", "at android.app.ActivityThread.main(ActivityThread.java:1)"]
APP_DUMP = "at com.example.demoapp.Debug.dump(Debug.java:9)"


@node_only
@pytest.mark.parametrize("stack, tag", [
    (OUT_TO_LOG + CURSOR + [APP_DUMP], "verbose"), (PRINT_TO_LOG + [LOG_PRINTER, APP_DUMP], "verbose"),
    (PRINT_TO_LOG + ["at android.util.LogWriter.flushBuilder(LogWriter.java:1)", "at java.io.PrintWriter.println(PrintWriter.java:1)", APP_DUMP], "verbose"),
    (PRINT_TO_LOG + [LOG_PRINTER, "at android.content.pm.ApplicationInfo.dump(ApplicationInfo.java:1)", APP_DUMP], "verbose"),
    (PRINT_TO_LOG + [LOG_PRINTER, *LOOPER], "verbose-platform"),                              # Looper.setMessageLogging: 플랫폼이 스스로 남긴 줄
    (OUT_TO_LOG + CURSOR + ["at android.database.CursorWindow.log(CursorWindow.java:1)", *LOOPER], "verbose-platform"),
], ids=["dump-cursor", "log-printer", "log-writer", "info-dump", "looper", "framework-dump"])
def test_a_platform_print_helper_does_not_hide_the_app_that_called_it(tmp_path, stack, tag):
    """앱이 DatabaseUtils.dumpCursor 나 LogPrinter 로 남긴 상세 로그가 플랫폼의 로그로 분류되어 RESILIENCE-13 이 양호가 되던 결함."""
    text = "path /data/data/com.example.demoapp/files/x.db"
    sent = run_with_stubs(tmp_path, "logging_android", [{"hook": "android.util.Log.println", "args": [4, "Demo", text], "bt": stack}])
    rows = [m for m in sent if m.get("kind") == "evidence"]
    assert [m["tags"] for m in rows] == [["log", tag]]
    shown = rows[0]["backtrace"][0]
    assert shown == (APP_DUMP if tag == "verbose" else next(f for f in stack if f in LOOPER or "CursorWindow" in f))


@node_only
def test_a_long_list_says_how_many_items_are_not_shown(tmp_path):
    """24개 인자를 넘는 목록은 말없이 잘려 전부 보이는 것으로 읽혔고, 부른 쪽이 끝에 적은 '외 N개' 까지 사라졌다."""
    out = prelude(tmp_path, """
      const items = function (n, size) { return Array.from({ length: n }, function (_, i) { return ("e" + i + "-").padEnd(size, "x"); }); };
      const seen = function (parts) { return parts.join(" ").split(/[ ,]+/).filter(function (t) { return /^e[0-9]+-/.test(t); }).length; };
      return [[24, 199, 0], [25, 199, 0], [30, 199, 0], [64, 199, 6], [70, 25, 6], [3, 10, 0], [90, 100, 0]].map(function (c) {
        const parts = xr.argList("", items(c[0], c[1]).concat(c[2] ? ["외 " + c[2] + "개"] : []), ", ");
        const note = /^외 ([0-9]+)개$/.exec(parts[parts.length - 1]) || /, 외 ([0-9]+)개$/.exec(parts[parts.length - 1]);
        return [parts.length, seen(parts), note ? Number(note[1]) : 0, parts.every(function (p) { return p.length <= 256; })];
      });
    """)
    assert out == [[24, 24, 0, True], [24, 23, 2, True], [24, 23, 7, True], [24, 23, 47, True], [8, 70, 6, True], [1, 3, 0, True], [24, 46, 44, True]]
    masked = prelude(tmp_path, "return xr.argList('extras=', ['a=1', 'b=2']);", mask="full")
    assert masked == ["extras=a=1,b=2"] and prelude(tmp_path, "return xr.argList('extras=', []);") == ["extras="]


@node_only
def test_an_app_below_a_platform_prefix_is_still_the_app(tmp_path):
    """패키지가 com.android. 로 시작하는 점검 대상(시연용 앱에 흔함)의 코드를 플랫폼으로 보면 그 앱의 호출이 모두 가려진다."""
    frames = ["at com.android.demobank.Login.save(Login.java:1)", "at com.android.internal.os.ZygoteInit.main(ZygoteInit.java:1)", "at com.android.demobank2.X.a(X.java:1)"]
    out = prelude(tmp_path, "return %s.map(xr.platformFrame);" % json.dumps(frames), package="com.android.demobank")
    assert out == [False, True, True]
    buffers = P.BufferSet(10, "com.android.demobank")
    buffers.add(event(bt=WEBVIEW))
    stored, _merged = buffers.add(event(bt=["at java.io.File.exists(File.java:1)", *frames]))
    assert stored.extra["callers"] == frames[:1]


@node_only
def test_native_stacks_report_the_first_app_module_frame(tmp_path):
    """네이티브 프레임은 모듈 이름만 있어 호스트가 앱 모듈인지 알 수 없다 → 스크립트가 경로로 가린 첫 앱 프레임의 번호를 함께 보낸다."""
    body = """
      globalThis.Thread = { backtrace: function () { return [1, 2, 3, 4]; } }; globalThis.Backtracer = { ACCURATE: 0 };
      globalThis.DebugSymbol = { fromAddress: function (a) { return { toString: function () { return "0x" + a + " m" + a + "!f"; } }; } };
      Process.mainModule = { path: "/private/var/containers/Bundle/Application/X/Demo.app/Demo" };
      Process.findModuleByAddress = function (a) { return a > 9 ? null : { path: a === 3 || a === 4 ? "/var/containers/Bundle/Application/X/Demo.app/Demo" : "/usr/lib/libSystem.dylib" }; };
      const all = xr.bt({}, 12), system = xr.bt({}, 2);
      xr.evidence("a", [], { backtrace: all }); xr.evidence("a", [], { backtrace: system }); xr.evidence("a", []);
      return sent.slice(1).map(function (m) { return [m.backtrace ? m.backtrace.length : 0, m.app_frame === undefined ? null : m.app_frame]; });
    """
    assert prelude(tmp_path, body, platform="ios") == [[4, 2], [2, None], [0, None]]


# ---------------------------------------------------------------------------- 병합 이벤트의 다른 호출부

def event(api: str = "java.security.MessageDigest.getInstance", args=("MD5",), *, bt=(), script: str = "crypto", ts: float = 1.0, **extra) -> P.HookEvent:
    return P.HookEvent(seq=0, ts=ts, script=script, kind="evidence", api=api, args=list(args), tags=["weak-digest"], backtrace=list(bt), extra=dict(extra))


def test_a_merged_app_call_keeps_its_caller():
    """WebView 가 먼저 부른 MD5 를 앱이 같은 인자로 부르면 건수만 늘어, 앱의 호출부가 행에도 jsonl 에도 남지 않던 결함. 건수와 병합 기준은 그대로다."""
    buffers = P.BufferSet(10)
    first, merged = buffers.add(event(bt=WEBVIEW))
    for _ in range(4):
        buffers.add(event(bt=WEBVIEW))
    assert not merged and "callers" not in first.extra
    stored, merged = buffers.add(event(bt=APP))
    buffers.add(event(bt=APP))
    assert merged and stored is first and stored.count == 7 and stored.backtrace == WEBVIEW and stored.extra["callers"] == [APP[1]]
    snap = buffers.events(["crypto"])[0]
    assert snap.extra["callers"] == [APP[1]] and snap.extra["callers"] is not stored.extra["callers"] and len(buffers.events()) == 1


def test_only_other_callers_are_listed_and_the_list_is_bounded():
    buffers = P.BufferSet(10)
    stored, _ = buffers.add(event(bt=APP))
    for bt in (APP, WEBVIEW, [], ["at java.lang.Thread.run(Thread.java:1)"], ["0x7f00 libc.so!open"]):
        buffers.add(event(bt=bt))                                            # 자기 호출부, 플랫폼뿐인 스택, 스택 없음, 앱 모듈을 모르는 네이티브 스택
    assert "callers" not in stored.extra
    frames = [f"at com.example.app.C{i}.run(C{i}.java:{i})" for i in range(9)]
    for frame in frames + frames:
        buffers.add(event(bt=["at java.security.MessageDigest.getInstance(MessageDigest.java:210)", frame]))
    assert stored.extra["callers"] == frames[:P.CALLERS_MAX] and P.CALLERS_MAX == 5 and stored.count == 24


def test_an_app_caller_replaces_a_vendor_caller_when_the_list_is_full():
    """SDK 의 호출부 다섯 곳이 먼저 오면 뒤에 같은 인자로 부른 앱의 코드가 증적에 남지 않던 결함. 앱의 호출부끼리는 먼저 본 것을 남긴다."""
    def call(frame: str) -> P.HookEvent:
        return event(bt=[APP[0], frame])

    sdk = [f"at com.google.firebase.installations.Utils.a(Utils.java:{i})" for i in range(7)]
    own = [f"at com.example.app.C{i}.hash(C{i}.java:{i})" for i in range(7)]
    near = "at com.example.application.Other.hash(Other.java:1)"                    # 다른 패키지다
    buffers = P.BufferSet(100, PKG)
    for frame in sdk + [near, own[0], own[0], sdk[6]]:
        stored, _ = buffers.add(call(frame))
    assert stored.backtrace[1] == sdk[0] and stored.extra["callers"] == [*sdk[1:5], own[0]] and stored.count == 11
    for frame in own[1:]:
        buffers.add(call(frame))
    assert stored.extra["callers"] == [own[4], own[3], own[2], own[1], own[0]]
    unknown = P.BufferSet(100)                                                       # 패키지를 모르면 먼저 본 다섯 곳
    for frame in sdk + own:
        stored, _ = unknown.add(call(frame))
    assert stored.extra["callers"] == sdk[1:6]


def test_native_callers_are_compared_without_the_load_address():
    """네이티브 프레임의 절대 주소는 실행마다 달라진다 → 주소를 빼고 비교·표시한다. 앱 모듈 프레임을 모르는 스택은 호출부가 없다."""
    buffers = P.BufferSet(10)
    stored, _ = buffers.add(event("CC_MD5", bt=["0x1a libcommonCrypto.dylib!CC_MD5", "0x1b Demo!-[Login hash]"], app_frame=1))
    buffers.add(event("CC_MD5", bt=["0x2a libcommonCrypto.dylib!CC_MD5", "0x2b Demo!-[Login hash]"], app_frame=1))
    assert "callers" not in stored.extra
    buffers.add(event("CC_MD5", bt=["0x1a libcommonCrypto.dylib!CC_MD5", "0x1c CFNetwork!x", "0x3c Demo!-[Token make]"], app_frame=2))
    buffers.add(event("CC_MD5", bt=["0x1a libcommonCrypto.dylib!CC_MD5", "0x1c CFNetwork!x"]))
    buffers.add(event("CC_MD5", bt=["0x1a libcommonCrypto.dylib!CC_MD5"], app_frame=9))
    assert stored.extra["callers"] == ["Demo!-[Token make]"]


def payload(**over) -> dict:
    return {"type": "send", "payload": evidence("crypto", **over)}


def test_the_app_frame_and_the_caller_list_are_validated_on_input():
    """app_frame 은 백트레이스 안의 번호만 받고, extra.callers 는 마스킹하지 않는 호스트 전용 값이라 스크립트가 보낸 것은 버린다."""
    bt = ["0x1 a!b", "0x2 Demo!c"]
    assert P.parse_message("crypto", payload(backtrace=bt, app_frame=1)).event.extra == {"app_frame": 1}
    for bad in (2, -1, True, "1", 1.0, None):
        assert P.parse_message("crypto", payload(backtrace=bt, app_frame=bad)).event.extra == {}, bad
    parsed = P.parse_message("crypto", payload(extra={"callers": ["token=Zx9TfQ2pL7mN4vB8kQ"], "note": "x"}))
    assert parsed.kind == "evidence" and parsed.event.extra == {"note": "x"}


@pytest.mark.parametrize("mode", ["off", "full"])
def test_callers_are_written_and_replayed(tmp_path, mode):
    """호출부 목록은 evidence_count 줄에 남아 복원된 세션도 같은 목록을 보이고, 코드 위치라 full 에서도 가리지 않는다. 다른 세션과 병합하면 합친다."""
    token = "at com.example.app.Vault.save(token=abcdefgh12345678.java:3)"        # 마스킹 패턴에 걸리는 모양의 코드 위치
    buffers, writer = P.BufferSet(10), P.SessionWriter(tmp_path, "hk-20260101-000000-1")
    for bt in (WEBVIEW, APP, ["at java.io.File.exists(File.java:1)", token]):
        stored, merged = buffers.add(P.mask_event(event(bt=bt), [], mode))
        writer.count_update(stored) if merged else writer.append(stored)
    writer.close()
    rows = [json.loads(line) for line in (writer.root / "crypto.jsonl").read_text(encoding="utf-8").splitlines()]
    assert rows[-1] == {"kind": "evidence_count", "ref": stored.seq, "count": 3, "last_ts": 1.0, "callers": [APP[1], token]}
    again = P.BufferSet(10)
    P.replay_session(writer.root, again, mode=mode)
    restored = again.events()[0]
    assert restored.count == 3 and restored.backtrace == WEBVIEW and restored.extra["callers"] == [APP[1], token]
    mixed = P.BufferSet(10)
    mixed.add(event(bt=["at com.example.app.Other.a(Other.java:1)"]))
    P.replay_session(writer.root, mixed, mode=mode)
    assert mixed.events()[0].extra["callers"] == [APP[1], token] and mixed.events()[0].count == 4


# ---------------------------------------------------------------------------- 폐기 수

def test_a_session_file_without_totals_replays_as_before(tmp_path):
    """누적 폐기 수를 기록하지 않던 버전의 파일: 이벤트에 실린 합만 세고, 다른 호출부가 없으며, 모르는 모양의 값은 무시한다."""
    root = tmp_path / "hooks" / "hk-20260101-000000-1"
    root.mkdir(parents=True)
    rows = [P.HookEvent(seq=1, ts=1, script="s", kind="evidence", api="a", args=["1"], extra={"dropped": 4, "callers": "text"}).to_dict(),
            {"kind": "evidence_count", "ref": 1, "count": 9, "last_ts": 5}, P.HookEvent(seq=2, ts=2, script="s", kind="log", level="info", msg="m", extra={"dropped": 2}).to_dict(),
            {"kind": "evidence_count", "ref": 1, "count": 11, "last_ts": 6, "dropped": "7", "host_dropped": True, "callers": None}]
    (root / "s.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    buffers = P.BufferSet(10)
    result = P.replay_session(root, buffers)
    assert result["events"] == 2 and buffers.dropped() == 6 and buffers.host_dropped() == 0 and buffers.counts()["dropped"] == 6
    assert buffers.events()[0].count == 11 and buffers.events()[0].extra == {"dropped": 4}


def test_replay_uses_the_recorded_total_without_counting_twice(tmp_path):
    """누적값은 이벤트 줄에 실린 폐기를 이미 포함한다 → 여러 번 기록돼도 최댓값만 쓴다."""
    root = tmp_path / "hooks" / "hk-20260101-000000-1"
    root.mkdir(parents=True)
    rows = [P.HookEvent(seq=1, ts=1, script="s", kind="evidence", api="a", args=["1"], extra={"dropped": 4}).to_dict(),
            {"kind": "evidence_count", "ref": 1, "count": 3, "last_ts": 5, "dropped": 30, "host_dropped": 20}, {"kind": "evidence_count", "ref": 0, "count": 0, "dropped": 76, "host_dropped": 60}]
    (root / "s.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    buffers = P.BufferSet(10)
    result = P.replay_session(root, buffers)
    assert result["events"] == 1 and buffers.dropped(["s"]) == 76 == buffers.counts(["s"])["dropped"] and buffers.host_dropped(["s"]) == 60
    assert buffers.events()[0].count == 3 and P.iter_jsonl_events(root / "s.jsonl", 1).api == "a"
    buffers.clear()
    assert buffers.dropped() == buffers.host_dropped() == 0


def fire(h: Harness, body: dict) -> None:
    h.drv.fire_message(h.drv.scripts["noisy"], {"type": "send", "payload": body}, None)


def drop_numbers(h: Harness) -> tuple[int, int]:
    snap = h.svc.snapshot(["noisy"])
    assert snap.counts["dropped"] == snap.dropped
    return snap.dropped, snap.host_dropped


def test_a_drop_report_only_raises_the_drop_count(tmp_path):
    """폐기 건수 메시지는 이벤트가 아니다: 버퍼·건수·jsonl 이벤트 줄·진행 상태에 남지 않아, 계속 폐기하는 스크립트도 증적을 밀어내지 않는다."""
    write_script(tmp_path, "noisy", mode="custom", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"max_events": 5}).start(1.0)
        fire(h, evidence("noisy", args=["secret"]))
        fire(h, {"schema": P.SCHEMA, "kind": "progress", "script": "noisy", "seq": 3, "ts": 1, "tid": 1, "phase": "hooked", "partial": True, "hooked": 2, "failed": 0})
        before, events, progress = h.svc.status()["counts"], h.script("noisy").events, dict(h.script("noisy").progress)
        for _ in range(50):
            fire(h, {"type": "xraygun:dropped", "dropped": 3})
        for bad in (0, -5, "4", True, None, 2.5):
            fire(h, {"type": "xraygun:dropped", "dropped": bad})
        counts = h.svc.status()["counts"]
        assert drop_numbers(h) == (150, 0) and counts == {**before, "dropped": 150} and h.script("noisy").events == events and h.script("noisy").progress == progress
        assert [e.kind for e in h.svc.events(["noisy"])] == ["evidence", "progress"] and h.svc.snapshot(["noisy"]).evicted == 0
        await h.stop()
        rows = _session_rows(tmp_path, h.svc.session_id, "noisy")
        assert [r["kind"] for r in rows] == ["evidence", "progress", "evidence_count"] and rows[-1] == {"kind": "evidence_count", "ref": 0, "count": 0, "dropped": 150}
    run(main())


def test_messages_over_the_collection_limit_are_counted_apart_with_the_drops_they_carry(tmp_path):
    """수집 상한이 버린 메시지는 dropped 와 host_dropped 에 함께 세고, 그 메시지가 싣고 온 스크립트 측 폐기 수도 잃지 않는다. 폐기 건수 메시지는
    상한을 넘은 뒤에도 받는다."""
    write_script(tmp_path, "noisy", mode="custom", platforms="android")
    limit = P.HOOK_EVENT_RATE * 2

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        for i in range(limit):
            fire(h, evidence("noisy", args=[f"v{i}"]))
        assert drop_numbers(h) == (0, 0)
        fire(h, evidence("noisy", args=["late"], dropped=7))
        fire(h, evidence("noisy", args=["late2"]))
        assert drop_numbers(h) == (9, 2)
        for body in ("text", ["list"], {"event": "packet", "dropped": 4000}):         # 스키마 없는 메시지도 상한에 걸린다. 그 안의 dropped 는 다른 뜻이다
            h.drv.fire_message(h.drv.scripts["noisy"], {"type": "send", "payload": body}, None)
        assert drop_numbers(h) == (12, 5)
        fire(h, {"type": "xraygun:dropped", "dropped": 11})
        assert drop_numbers(h) == (23, 5) and h.svc.snapshot(["other"]).host_dropped == 0
        await h.stop()
    run(main())


ABSENT = {"scripts": ["noisy"], "fail_tags": ["ecb"], "absent_status": "pass"}


def absent_row(h: Harness):
    """실제 서비스에 붙인 '미관측이면 양호' 행."""
    return hook_observe(make_ctx(h.svc), ABSENT)


@pytest.mark.parametrize("kind, host", [("console", 0), ("log", 0), ("evidence", 200), ("raw", 200)])
def test_only_messages_that_could_be_a_call_count_as_a_lost_observation(tmp_path, kind, host):
    """로그 출력은 판정에 쓰지 않는다: 스크립트가 console 로 많이 적었다고 '호출 미관측' 을 믿지 못할 이유는 없다. 폐기 건수에는 똑같이 센다."""
    write_script(tmp_path, "noisy", mode="custom", platforms="android")
    bodies = {"log": {"schema": P.SCHEMA, "kind": "log", "script": "noisy", "seq": 3, "ts": 1, "tid": 1, "level": "info", "msg": "line"},
              "evidence": evidence("noisy", args=["other"], tags=["aes"]), "raw": {"kind": "log", "line": 1}}       # 스키마 없는 send 는 증적으로 저장된다

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        fire(h, evidence("noisy", args=["AES/GCM"], tags=["aes"], items=["NETWORK-01"]))
        fire(h, {"schema": P.SCHEMA, "kind": "progress", "script": "noisy", "seq": 2, "ts": 1, "tid": 1, "phase": "hooked", "hooked": 2, "failed": 0})
        h.vt.clock.advance(300)
        assert absent_row(h).status == "pass"
        for i in range(P.HOOK_EVENT_RATE * 2 + 200):
            if kind == "console":
                h.drv.fire_log(h.drv.scripts["noisy"], "info", f"line {i}")
            else:
                fire(h, bodies[kind])
        assert drop_numbers(h) == (200, host)
        h.vt.clock.advance(600)
        row = absent_row(h) if kind in ("console", "log") else None
        if row is not None:
            assert row.status == "pass" and "스크립트 폐기 200건" in row.evidence[0] and not any("수집 상한" in line for line in row.evidence)
        await h.stop()
    run(main())


def test_a_lost_evidence_message_still_makes_absence_undecided(tmp_path):
    """로그와 증적이 함께 넘치면 증적이 하나라도 버려진 때부터 '미관측' 은 양호의 근거가 아니다."""
    write_script(tmp_path, "noisy", mode="custom", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        fire(h, evidence("noisy", args=["AES/GCM"], tags=["aes"], items=["NETWORK-01"]))
        fire(h, {"schema": P.SCHEMA, "kind": "progress", "script": "noisy", "seq": 2, "ts": 1, "tid": 1, "phase": "hooked", "hooked": 2, "failed": 0})
        h.vt.clock.advance(300)
        for i in range(P.HOOK_EVENT_RATE * 2 + 50):
            h.drv.fire_log(h.drv.scripts["noisy"], "info", f"line {i}")
        fire(h, evidence("noisy", args=["AES/ECB"], tags=["ecb"]))
        assert drop_numbers(h) == (51, 1)
        row = absent_row(h)
        assert row.status == "review" and row.summary == HOST_DROPPED_SUMMARY.format(n=1)
        await h.stop()
    run(main())


@pytest.mark.parametrize("value", ["abc", "7", [1], {"a": 1}, -5, 1.5, True, 10 ** 20])
def test_a_drop_count_put_in_extra_by_a_script_is_not_ours(tmp_path, value):
    """extra.dropped 는 호스트가 검증한 폐기 수를 넣는 자리다. 스크립트가 같은 이름으로 보낸 값은 이벤트를 기록하지 못하게 하거나 합계를 음수로 만들었다."""
    write_script(tmp_path, "noisy", mode="custom", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        for arg in ("A", "A", "B"):
            fire(h, evidence("noisy", args=[arg], extra={"dropped": value, "note": "x"}))
        fire(h, evidence("noisy", args=["C"], extra={"dropped": value}, dropped=3))
        assert drop_numbers(h) == (3, 0)
        assert [(e.args, e.count, e.extra) for e in h.svc.events(["noisy"])] == [(["A"], 2, {"note": "x"}), (["B"], 1, {"note": "x"}), (["C"], 1, {"dropped": 3})]
        await h.stop()
        buffers = P.BufferSet(100)
        P.replay_session(h.sessions_dir() / h.svc.session_id, buffers)
        assert [(e.args, e.count) for e in buffers.events()] == [(["A"], 2), (["B"], 1), (["C"], 1)] and buffers.dropped() == 3
    run(main())


def test_a_session_file_with_an_unreadable_drop_count_is_still_restored(tmp_path):
    """이전 버전이 받은 extra.dropped 는 검증되지 않았다 → 셀 수 없는 값 하나 때문에 세션 전체의 복원이 실패하지 않는다."""
    root = tmp_path / "hooks" / "hk-20260101-000000-1"
    root.mkdir(parents=True)
    rows = [P.HookEvent(seq=i + 1, ts=1, script="s", kind="evidence", api="a", args=[str(i)], extra={"dropped": v}).to_dict() for i, v in enumerate(["abc", -5, [2], 4])]
    (root / "s.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    buffers = P.BufferSet(10)
    assert P.replay_session(root, buffers)["events"] == 4 and buffers.dropped() == 4


def test_the_drops_on_a_refused_message_are_still_counted(tmp_path):
    """형식 오류·관측 스크립트의 finding·받지 않는 verdict: 메시지는 쓰지 않아도 싣고 온 폐기 수는 실제로 잃은 건수다."""
    write_script(tmp_path, "noisy", mode="observe", platforms="android")
    base = {"schema": P.SCHEMA, "script": "noisy", "seq": 2, "ts": 1, "tid": 1}

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        fire(h, evidence("noisy", extra={"note": "x" * 5000}, dropped=40))                                   # extra 4 KiB 초과
        assert drop_numbers(h) == (40, 0) and h.svc.snapshot(["noisy"]).counts["evidence"] == 0
        fire(h, {**base, "kind": "finding", "status": "fail", "summary": "s", "dropped": 9})
        assert drop_numbers(h) == (49, 0)
        fire(h, {**base, "kind": "verdict", "item": "CRYPTO-01", "status": "pass", "summary": "s", "dropped": 5})
        assert drop_numbers(h) == (54, 0) and not h.svc.snapshot(["noisy"]).verdicts
        for bad in (-3, "4", True, None):                                                                   # 셀 수 없는 값, 다른 스키마
            fire(h, evidence("noisy", extra={"note": "x" * 5000}, dropped=bad))
        fire(h, {**evidence("noisy", dropped=8), "schema": "other/1"})
        assert drop_numbers(h) == (54, 0)
        await h.stop()
        buffers = P.BufferSet(100)
        P.replay_session(h.sessions_dir() / h.svc.session_id, buffers)
        assert buffers.dropped() == 54
    run(main())


def test_the_drop_number_is_the_same_after_every_restore(tmp_path):
    """병합 이벤트에 실린 폐기, 뒤이은 메시지 없는 폐기, 수집 상한 폐기가 모두 복원 뒤에도 같은 수로 보이고, 다시 복원해도 늘거나 줄지 않는다."""
    write_script(tmp_path, "noisy", mode="custom", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, [("message", "noisy", hello("noisy"), None, 0.1)]).start(1.0)
        fire(h, evidence("noisy", args=["a"], dropped=5))
        fire(h, evidence("noisy", args=["a"], dropped=20))                    # 병합 → 이벤트 줄이 없다
        fire(h, {"type": "xraygun:dropped", "dropped": 51})
        for i in range(P.HOOK_EVENT_RATE * 2 + 40):
            fire(h, evidence("noisy", args=[f"v{i}"]))
        live = drop_numbers(h)
        assert live[0] - live[1] == 76 and live[1] >= 40
        await h.vt.advance(11.0)                                              # 주기 기록 뒤 비정상 종료해도 남는다
        buffers = P.BufferSet(5000)
        P.replay_session(h.sessions_dir() / h.svc.session_id, buffers)
        assert (buffers.dropped(), buffers.host_dropped()) == live
        await h.stop()
        previous = h.svc.session_id
        for n in (1, 2):
            g = Harness(tmp_path, [])
            g.vt.clock.advance(600 * n)
            await g.start(1.0)
            assert g.svc.restored_from == previous and drop_numbers(g) == live
            if n == 2:
                fire(g, {"type": "xraygun:dropped", "dropped": 1})
                assert drop_numbers(g) == (live[0] + 1, live[1])
            await g.stop()
            previous = g.svc.session_id
        k = Harness(tmp_path, [])
        k.vt.clock.advance(1800)
        await k.start(1.0)
        assert drop_numbers(k) == (live[0] + 1, live[1])
        await k.command("restart")
        assert drop_numbers(k) == (0, 0)                                      # 새 세션은 이전 손실을 이어받지 않는다
        await k.stop()
    run(main())


def test_an_imported_session_adds_its_drops_once(tmp_path):
    """가져온 세션의 누적 폐기 수는 현재 세션의 수에 더해지고, 다음 복원에서도 합계가 유지된다."""
    write_script(tmp_path, "noisy", mode="custom", platforms="android")
    old = tmp_path / "evidence" / "hooks" / "hk-20231101-100000-1"
    old.mkdir(parents=True)
    (old / "session.json").write_text(json.dumps({"schema": "xraygun.hooks/1", "package": PKG, "device": {"id": "R3CN30ABCD"}, "started": "2023-11-01T10:00:00+00:00", "attached_seconds": 60}),
                                      encoding="utf-8")
    rows = [P.HookEvent(seq=1, ts=1, script="noisy", kind="evidence", api="Old.api", args=["1"], extra={"dropped": 2}).to_dict(),
            {"kind": "evidence_count", "ref": 0, "count": 0, "dropped": 30, "host_dropped": 10}]
    (old / "noisy.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        fire(h, {"type": "xraygun:dropped", "dropped": 4})
        await h.command("import", session=old.name)
        assert drop_numbers(h) == (34, 10)
        await h.stop()
        buffers = P.BufferSet(100)
        P.replay_session(h.sessions_dir() / h.svc.session_id, buffers)
        assert (buffers.dropped(), buffers.host_dropped()) == (34, 10)
    run(main())


@node_only
def test_script_drops_reach_the_row_numbers_through_the_real_prelude(tmp_path):
    """프리루드가 보낸 메시지를 그대로 넣으면 스냅샷의 폐기 수가 실제 폐기 수와 같다 (이전: 0건)."""
    messages = prelude(tmp_path, "for (let i = 0; i < 200; i++) if (xr.ratelimit('root', 20)) xr.evidence('java.io.File.exists', [String(i)]); advance(2000); return sent;")
    write_script(tmp_path, "noisy", mode="custom", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        for body in messages:
            fire(h, body)
        assert drop_numbers(h) == (180, 0) and h.svc.snapshot(["noisy"]).counts["evidence"] == 20
        await h.stop()
    run(main())
