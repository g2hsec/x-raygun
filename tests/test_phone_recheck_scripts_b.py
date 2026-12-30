"""실기기 재점검에서 나온 관측 스크립트 결함의 회귀 시험 — 네트워크·난수·입력 필드·접근성·SDK·디버거·Intent·루팅 스크립트.

스크립트를 node 스텁에서 실행한다 (tests/test_builtin_scripts_android.py 의 스텁에 가상 시계, 이름으로 다시 부르는 뷰, 인터페이스 래퍼를 더한 것).
결함마다 '고친 경우' 와 '해가 없는 입력에서 판정이 나빠지지 않는 경우' 를 함께 고정한다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import json
import os
import re
import subprocess

import pytest

from tests import test_builtin_scripts_android as droid
from tests.test_unproven_hooks import SPECS, ios_run, is_proof, judge, replay, script, service
from xraygun.checks import adb

pytestmark = pytest.mark.skipif(droid.NODE is None, reason="node 없음 → 스크립트 실행 검사 생략")
PKG = "com.example.demoapp"


# ---------------------------------------------------------------------------- 스텁 실행 (가상 시계)

def _swap(source: str, old: str, new: str) -> str:
    assert source.count(old) == 1, (source.count(old), old)
    return source.replace(old, new)


_LOAD = '(0, eval)(fs.readFileSync(scriptPath, "utf8"));\n'
_CLOCK = r"""
let now = 1000000, timers = [], stacks = 0, posts = 0;
Date.now = function () { return now; };
globalThis.setTimeout = function (fn, ms) { timers.push({ at: now + (ms || 0), fn: fn }); return timers.length; };
function runQueue() { while (queue.length) queue.shift()[1].run(); }
function advance(ms) {                                             // 만기 순서대로 타이머를, 그 뒤 UI 스레드 대기열을 실행한다
  const end = now + ms;
  for (;;) {
    const due = timers.filter(function (t) { return t.at <= end; }).sort(function (a, b) { return a.at - b.at; })[0];
    if (!due) break;
    timers.splice(timers.indexOf(due), 1);
    now = Math.max(now, due.at);
    due.fn();
    posts += queue.length;
    if (!globalThis.__HOLD_UI__) runQueue();
  }
  now = end;
}
const plainBt = xr.bt;
xr.bt = function () { stacks += 1; return plainBt.apply(this, arguments); };
Java.cast = function (o) { return o && o.__real ? o.__real : o; };      // 인터페이스 래퍼는 Object 로 바꿔야 getClass 를 쓸 수 있다
const views = {};
"""


_APPLICATION = """
let appSdk = null;                                                 // 스크립트가 올라올 때는 Application 이 없다
const useClass = Java.use;
Java.use = function (name) {
  if (name !== "android.app.ActivityThread") return useClass(name);
  return { currentApplication: function () { return appSdk === null ? null : { getApplicationInfo: function () { return { targetSdkVersion: { value: appSdk } }; } }; } };
};
"""


def _harness() -> str:
    source = droid.NODE_HARNESS
    source = _swap(source, "return !!(o && o.__cls__ === name);", "return !!(o && [].concat(o.__cls__).indexOf(name) >= 0);")
    source = _swap(source, _LOAD, droid.RUNNABLE_STUBS.replace("globalThis.setTimeout = function (fn) { fn(); return 1; };", "")
                   .replace("globalThis.setInterval = function (fn) { fn(); fn(); return 1; };", "") + _CLOCK + _LOAD)
    source = _swap(source, "  btFrames = c.bt || [];\n", "  if (c.wait) advance(c.wait);\n  if (c.release) xr._release.forEach(function (fn) { fn(); });\n"
                   "  if (c.view) { views[c.view] = Object.assign(views[c.view] || {}, buildObj(c.set)); }\n  if (!c.hook) continue;\n  btFrames = c.bt || [];\n")
    source = _swap(source, "get = function (k) { return entries[k]; };", "get = function (k) { return value(entries[k]); };")      # 값이 Object 래퍼인 Bundle·Map
    source = _swap(source, "const self = c.self === undefined ? null : buildObj(c.self);", "const self = c.self === undefined ? null : typeof c.self === 'string' ? views[c.self] : buildObj(c.self);")
    source = _swap(source, "    if (spec.__sockaddr__ !== undefined)", "    if (spec.__iface__ !== undefined) return { __cls__: spec.__iface__, __real: buildObj({ getClass: { getName: spec.__iface__ } }) };\n"
                   "    if (spec.__sockaddr__ !== undefined)")
    source = _swap(source, "function buildFn(spec) {\n", "function buildFn(spec) {\n  if (spec && spec.__iface__ !== undefined) { const w = value(spec); return function () { return w; }; }\n")
    return _swap(source, "process.stdout.write(JSON.stringify(sent));", "process.stdout.write(JSON.stringify({ sent: sent, stacks: stacks, queued: queue.length, posts: posts, dropped: xr._dropped }));")


def run(tmp_path: Path, name: str, calls: list[dict], *, params: dict | None = None, missing: list[str] | None = None, api: int = 34, hold_ui: bool = False,
        warnings: int = 0, mask: str = "off", harness: str | None = None) -> dict:
    """calls 의 wait: 그만큼 시계를 진행, view+set: 이름 있는 뷰의 값을 정하거나 바꿈, self: 뷰 이름, release: 해제 준비 실행."""
    values, _dups, _unknown = droid.parse_header(droid.source_of(name))
    init = {"params": {**json.loads(values.get("params", "{}")), **(params or {})}, "script": name, "session": "hk-test", "stage": "late", "platform": "android",
            "package": PKG, "apiLevel": api, "osVersion": "14", "frida": "17", "maxEvents": 5000, "mask": mask}
    program, spec = tmp_path / "timeline.js", tmp_path / "calls.json"
    text = (harness or _harness()).replace("const [preludePath, scriptPath, initJson, callsJson] = process.argv.slice(2);",
                              "const [preludePath, scriptPath, initJson, callsPath] = process.argv.slice(2), callsJson = fs.readFileSync(callsPath, 'utf8');")
    program.write_text(("globalThis.__HOLD_UI__ = true;\n" if hold_ui else "") + text, encoding="utf-8")
    spec.write_text(json.dumps(calls), encoding="utf-8")
    env = {**os.environ, "XRAYGUN_STUB_MODULES": "[]", "XRAYGUN_STUB_MISSING": json.dumps(missing or [])}
    proc = subprocess.run([droid.NODE, str(program), str(droid.BUILTIN / "_prelude.js"), str(droid.BUILTIN / f"{name}.js"), json.dumps(init), str(spec)],
                          capture_output=True, encoding="utf-8", timeout=60, env=env)
    assert proc.returncode == 0, (proc.returncode, proc.stdout[:500], proc.stderr[:800])
    out = json.loads(proc.stdout)
    assert len([m for m in out["sent"] if m.get("kind") == "log" and m.get("level") in ("warn", "error")]) == warnings, out["sent"]
    return out


def events(out: dict, api: str = "") -> list[dict]:
    return [m for m in out["sent"] if m.get("kind") == "evidence" and str(m.get("api", "")).endswith(api)]


def tags(out: dict, api: str = "") -> list[list[str]]:
    return [m["tags"] for m in events(out, api)]


def lost(out: dict) -> int:
    """폐기로 알린 건수: 메시지에 실린 것, 따로 보낸 것, 아직 보내지 않은 것."""
    return sum(int(m.get("dropped") or 0) for m in out["sent"]) + out["dropped"]


def row(out: dict, name: str, item: str, platform: str = "android"):
    return replay(out["sent"], name, item, platform)


# ---------------------------------------------------------------------------- 네트워크: 평문은 상한을 따로 쓴다

def url(value: str) -> dict:
    return {"hook": "java.net.URL.$init", "args": [value]}


def opened(value: str, method: str = "openConnection") -> dict:
    return {"hook": f"java.net.URL.{method}", "args": [], "self": {"toString": value}}


def connect(host: str, port: int, cls: str) -> dict:
    return {"hook": "java.net.Socket.connect", "args": [{"__obj__": {"getHostString": host, "getPort": port}}], "self": {"getClass": {"getName": cls}}}


HTTPS_BURST = [url(f"https://cdn{i}.demo.test/a") for i in range(60)]


def test_a_cleartext_url_is_not_lost_behind_a_burst_of_https_urls(tmp_path):
    out = run(tmp_path, "network_apis_android", [*HTTPS_BURST, url("http://api.demo.test/login"), opened("http://api.demo.test/login")])
    assert [m["args"] for m in events(out) if "cleartext" in m["tags"]] == [["http", "api.demo.test"]]
    assert row(out, "network_apis_android", "NETWORK-01").status == "fail"
    assert lost(out) == 40                                              # https 는 지금처럼 초당 20건까지만 보낸다


PLAIN, TLS = "java.net.Socket", "com.android.org.conscrypt.ConscryptFileDescriptorSocket"


@pytest.mark.parametrize("address, host, port", [("http://api.demo.test/v1/login", "api.demo.test", 80), ("http://API.demo.test:8080/v1", "api.demo.test", 8080),
                                                 ("http://[2001:db8::7]:8080/x", "2001:db8::7", 8080), ("ftp://files.demo.test/a", "files.demo.test", 21)])
def test_a_plain_connection_to_the_host_of_an_http_url_object_is_a_cleartext_request(tmp_path, address, host, port):
    """이름이 바뀐 OkHttp 는 new URL() 과 Socket.connect 만 보인다: 둘이 같은 호스트·포트를 가리키면 평문 요청이다."""
    out = run(tmp_path, "network_apis_android", [url(address), *[connect(f"h{i}.demo.test", 1883, PLAIN) for i in range(30)], connect(host, port, PLAIN)])
    assert tags(out)[-1] == ["connect", "plain-socket", "cleartext"] and row(out, "network_apis_android", "NETWORK-01").status == "fail"
    assert events(out)[-1]["args"] == [host, f"port={port}", PLAIN, f"url={address.split(':')[0]}://{host}"]


@pytest.mark.parametrize("calls", [
    [url("http://license.demo.test/a"), connect("api.demo.test", 80, PLAIN)], [url("http://api.demo.test/a"), connect("api.demo.test", 443, PLAIN)],
    [url("http://api.demo.test/a"), connect("api.demo.test", 1883, PLAIN)], [url("http://api.demo.test:9443/a"), connect("api.demo.test", 9443, TLS)],
    [url("https://api.demo.test/a"), connect("api.demo.test", 80, PLAIN)], [url("http://localhost:8080/a"), connect("localhost", 8080, PLAIN)],
], ids=["another-host", "tls-port", "another-port", "tls-socket", "https-url", "loopback"])
def test_an_http_url_object_and_an_unrelated_connection_are_not_a_cleartext_request(tmp_path, calls):
    out = run(tmp_path, "network_apis_android", calls)
    assert "cleartext" not in sum(tags(out), []) and row(out, "network_apis_android", "NETWORK-01").status != "fail"


def test_a_request_that_was_already_counted_is_not_counted_again_at_the_socket(tmp_path):
    out = run(tmp_path, "network_apis_android", [url("http://api.demo.test/a"), opened("http://api.demo.test/a"), connect("api.demo.test", 80, PLAIN)])
    assert tags(out) == [["url"], ["url", "cleartext"], ["connect", "plain-socket"]]


def test_https_and_loopback_urls_keep_the_ordinary_limit(tmp_path):
    out = run(tmp_path, "network_apis_android", HTTPS_BURST)
    assert tags(out) == [["url"]] * 20 and row(out, "network_apis_android", "NETWORK-01").status != "fail"
    local = [url(f"http://127.0.0.1:{8000 + i}/x") for i in range(60)]
    out = run(tmp_path, "network_apis_android", [*local, *HTTPS_BURST, opened("http://api.demo.test/login")])
    assert tags(out).count(["url", "loopback"]) == 20 and tags(out)[-1] == ["url", "cleartext"] and len(events(out)) == 21


def test_a_cleartext_flood_is_still_limited(tmp_path):
    out = run(tmp_path, "network_apis_android", [opened(f"http://h{i}.demo.test/") for i in range(60)])
    assert tags(out) == [["url", "cleartext"]] * 20 and lost(out) == 40


def test_an_http_url_object_alone_is_not_a_cleartext_request(tmp_path):
    """라이선스 주소를 new URL() 로 만들기만 해도 취약이 됐다. 요청 여부를 모르므로 확인 대상으로 남기고, 연결을 열면 평문 요청이다."""
    links = [url(f"http://license{i}.demo.test/LICENSE-2.0") for i in range(60)]
    out = run(tmp_path, "network_apis_android", links)
    assert tags(out) == [["url"]] * 20 and events(out)[0]["args"] == ["http", "license0.demo.test"] and row(out, "network_apis_android", "NETWORK-01").status == "review"
    for request in (opened("http://api.demo.test/login"), opened("http://api.demo.test/login", "openStream"), opened("http://api.demo.test/login", "getContent"),
                    {"hook": "okhttp3.Request$Builder.url", "args": ["http://api.demo.test/login"]}, {"hook": "com.squareup.okhttp.Request$Builder.url", "args": ["http://api.demo.test/login"]},
                    {"hook": "android.webkit.WebView.loadUrl", "args": ["http://api.demo.test/login"]}):
        out = run(tmp_path, "network_apis_android", [*links, request])                      # 주소만 만드는 코드가 실제 요청을 밀어내지 않는다
        assert tags(out)[-1] == ["url", "cleartext"] and row(out, "network_apis_android", "NETWORK-01").status == "fail", request
    out = run(tmp_path, "network_apis_android", [url("https://www.demo.test/a"), opened("https://www.demo.test/a")])
    assert tags(out) == [["url"]] * 2 and row(out, "network_apis_android", "NETWORK-01").status != "fail"


@pytest.mark.parametrize("value, host, expected", [
    ("http://[::1]:8080/x", "[::1]:8080", "loopback"), ("http://[2001:db8::7]:8080/x", "[2001:db8::7]:8080", "cleartext"), ("http://user:pw@127.0.0.1/x", "127.0.0.1", "loopback"),
    ("http://user:pw@api.demo.test:81/x", "api.demo.test:81", "cleartext"), ("http://localhost.demo.test/x", "localhost.demo.test", "cleartext"), ("http://localhost:9/x", "localhost:9", "loopback"),
    ("http://api.demo.test/mail?to=a@127.0.0.1", "api.demo.test", "cleartext"),
])
def test_the_host_of_a_url_is_read_without_user_info_and_with_ipv6_brackets(tmp_path, value, host, expected):
    out = run(tmp_path, "network_apis_android", [opened(value)])
    assert events(out)[0]["args"] == ["http", host] and tags(out) == [["url", expected]]


def test_a_plain_socket_is_not_lost_behind_tls_connects(tmp_path):
    tls = [connect(f"cdn{i}.demo.test", 443, "com.android.org.conscrypt.ConscryptFileDescriptorSocket") for i in range(30)]
    out = run(tmp_path, "network_apis_android", [*tls, connect("mqtt.demo.test", 1883, "java.net.Socket")])
    assert tags(out)[-1] == ["connect", "plain-socket"] and len(events(out)) == 21
    assert row(out, "network_apis_android", "NETWORK-01").status == "review"
    out = run(tmp_path, "network_apis_android", tls)
    assert tags(out) == [["connect"]] * 20 and row(out, "network_apis_android", "NETWORK-01").status != "review"


def test_loopback_sockets_do_not_hide_a_plain_socket(tmp_path):
    """기기 안의 프록시·디버거 접속은 외부로 나가는 평문이 아니다: 평문 소켓의 상한을 쓰지 않고 판정에도 들어가지 않는다."""
    local = [connect(host, 8081, "java.net.Socket") for host in ("127.0.0.1", "localhost", "::1", "0:0:0:0:0:0:0:1")]
    out = run(tmp_path, "network_apis_android", [*local * 10, connect("mqtt.demo.test", 1883, "java.net.Socket")])
    assert tags(out) == [["connect", "loopback"]] * 20 + [["connect", "plain-socket"]] and row(out, "network_apis_android", "NETWORK-01").status == "review"
    out = run(tmp_path, "network_apis_android", local)
    assert not is_proof(row(out, "network_apis_android", "NETWORK-01")) and "plain-socket" not in sum(tags(out), [])


def test_ios_cleartext_and_weak_settings_are_not_lost_behind_https_requests(tmp_path):
    request = ('const send_ = function (u) { const r = {cls: "NSMutableURLRequest", m: {URL: {cls: "NSURL", url: u}, HTTPMethod: "GET", allHTTPHeaderFields: null}}; '
               '__objc("__NSCFLocalDataTask", "- resume", {cls: "__NSCFLocalDataTask", m: {currentRequest: r, originalRequest: r}}, []); }; ')
    burst = 'for (let i = 0; i < 40; i++) send_("https://cdn" + i + ".demo.test/a"); '
    weak = 'send_("http://api.demo.test/login"); __c("SSLSetEnableCertVerify", [Memory.alloc(8), 0], 0);'
    sent = ios_run(tmp_path, "network_apis_ios", "__run(function () { " + request + burst + weak + " });")
    seen = [m["tags"] for m in sent if m.get("kind") == "evidence"]
    assert ["url", "cleartext"] in seen and ["validation-off"] in seen and 15 <= seen.count(["url"]) < 40, seen


# ---------------------------------------------------------------------------- 난수: 프레임워크 호출과 도구 자신의 호출

FRAMEWORK_RANDOM = ["at java.util.Random.<init>(Random.java:105)", "at android.content.ContentResolver.<init>(ContentResolver.java:900)",
                    "at android.app.ContextImpl$ApplicationContentResolver.<init>(ContextImpl.java:3400)", "at android.app.ContextImpl.<init>(ContextImpl.java:3300)",
                    "at android.app.ContextImpl.createActivityContext(ContextImpl.java:3200)", "at android.app.ActivityThread.createBaseContextForActivity(ActivityThread.java:3900)"]
OBFUSCATED = ["at java.util.Random.nextInt(Random.java:390)", "at a.b.c.d(SourceFile:12)", "at android.os.Handler.dispatchMessage(Handler.java:106)"]
TOOL_TEMP = ["at java.util.Random.nextLong(Random.java:424)", "at java.lang.Math.randomLongInternal(Math.java:1250)",
             "at java.io.File$TempDirectory.generateFile(File.java:1960)", "at java.io.File.createTempFile(File.java:2100)"]


def random_call(method: str, stack: list[str], count: int = 1) -> dict:
    return {"hook": f"java.util.Random.{method}", "args": [], "bt": stack, "repeat": count}


def test_an_app_random_call_is_not_lost_behind_framework_calls(tmp_path):
    out = run(tmp_path, "crypto_params_android", [random_call("$init", FRAMEWORK_RANDOM, 9), random_call("nextInt", OBFUSCATED, 6)])
    seen = [m for m in events(out) if "insecure-random" in m["tags"]]
    assert [m["api"] for m in seen] == ["java.util.Random.$init"] * 2 + ["java.util.Random.nextInt"] * 2
    assert seen[-1]["backtrace"] == OBFUSCATED and row(out, "crypto_params_android", "CRYPTO-08").status == "review"


def test_framework_random_calls_stay_visible_and_stacks_are_capped(tmp_path):
    """잘린 스택 아래에 앱이 있을 수 있으므로 플랫폼 프레임뿐인 호출도 버리지 않는다. 스택은 API 마다 초당 10회까지만 만든다."""
    out = run(tmp_path, "crypto_params_android", [random_call("$init", FRAMEWORK_RANDOM, 100)])
    assert len(events(out)) == 2 and out["stacks"] == 10 and lost(out) == 98
    assert row(out, "crypto_params_android", "CRYPTO-08").status == "review"


def test_a_screen_change_does_not_use_up_the_stacks_of_app_random_calls(tmp_path):
    out = run(tmp_path, "crypto_params_android", [random_call("$init", FRAMEWORK_RANDOM, 25), random_call("nextInt", OBFUSCATED, 3)])
    assert [(m["api"], m["backtrace"]) for m in events(out)][-1] == ("java.util.Random.nextInt", OBFUSCATED)
    everything = [random_call(m, OBFUSCATED, 100) for m in ("$init", "nextInt", "nextBytes", "nextLong")]
    assert run(tmp_path, "crypto_params_android", everything)["stacks"] == 40                 # 앱의 난수 반복도 스택 수집은 API 수만큼으로 묶인다


def test_random_calls_of_the_tools_own_class_registration_are_not_the_app(tmp_path):
    out = run(tmp_path, "crypto_params_android", [random_call("nextLong", TOOL_TEMP)])
    assert events(out) == [] and row(out, "crypto_params_android", "CRYPTO-08").status == "pass"


def test_the_zero_seed_of_the_constructor_is_not_a_seed_of_the_app(tmp_path):
    """new SecureRandom() 마다 상위 클래스의 생성자가 setSeed(0) 을 부른다. 앱이 정한 시드로 세면 안전한 난수만 쓰는 앱도 확인필요가 된다. long 은 Int64 객체로 온다."""
    def seed(value) -> dict:
        return {"hook": "java.security.SecureRandom.setSeed", "args": [value]}
    zero, five = {"__obj__": {"toString": "0"}}, {"__obj__": {"toString": "5"}}
    drawn = {"hook": "java.security.SecureRandom.nextBytes", "args": [[1, 2, 3, 4]]}
    quiet = run(tmp_path, "crypto_params_android", [seed(zero), seed(zero), seed(0), drawn])
    assert tags(quiet) == [["secure-random"]] and row(quiet, "crypto_params_android", "CRYPTO-08").status == "pass"
    out = run(tmp_path, "crypto_params_android", [seed(zero), seed(five), seed([1, 2, 3, 4]), drawn])
    assert [m["args"] for m in events(out, "setSeed")] == [["long"], ["byte[4]"]] and row(out, "crypto_params_android", "CRYPTO-08").status == "review"


@pytest.mark.parametrize("stack", [
    [*TOOL_TEMP, f"at {PKG}.InsecureStorageTempActivity.save(InsecureStorageTempActivity.kt:30)"],                      # 앱의 임시 파일
    ["at java.util.Random.nextLong(Random.java:424)", "at java.util.Random.nextLong(Random.java:424)", *TOOL_TEMP[1:], "at java.io.File.createTempFile(File.java:2130)"],
    TOOL_TEMP[:3],
    [],
], ids=["app-caller", "full-length", "other-end", "no-stack"])
def test_every_other_random_call_stays_visible(tmp_path, stack):
    """규칙은 정확히 '짧은 스택이 createTempFile 에서 끝남' 이다: 앱 프레임이 있거나 잘렸을 수 있는 스택은 그대로 남는다."""
    out = run(tmp_path, "crypto_params_android", [random_call("nextLong", stack)])
    assert tags(out) == [["insecure-random"]] and row(out, "crypto_params_android", "CRYPTO-08").status == "review"


# ---------------------------------------------------------------------------- 입력 필드

EDIT, PTM = "android.widget.EditText", "android.text.method.PasswordTransformationMethod"
SINGLE, SHOW = "android.text.method.SingleLineTransformationMethod", "android.text.method.HideReturnsTransformationMethod"
SET_TYPE, SET_METHOD = "impl:android.widget.TextView.setInputType", "android.widget.TextView.setTransformationMethod"
ATTACH = "android.widget.TextView.onAttachedToWindow"


def field(name: str, code: int, *, hint: str = "", itype: int = 1, method: str | None = None, cls: str = EDIT) -> dict:
    """이름 있는 뷰를 만든다. android:inputType 이 없는 EditText 는 setInputType 을 거치지 않고 유형 1(TYPE_CLASS_TEXT)을 갖는다."""
    return {"view": name, "set": {"__cls__": [cls, "android.widget.TextView"], "getClass": {"getName": cls}, "getId": 100 + code, "getResources": {"getResourceEntryName": name},
                                  "getHint": hint, "hashCode": code, "getInputType": itype, "getTransformationMethod": {"__iface__": method} if method else None}}


def on(view: str, hook: str, *args) -> dict:
    return {"hook": hook, "args": list(args), "self": view}


def method_arg(name: str) -> dict:
    return {"__iface__": name}


def fields_row(out: dict):
    return row(out, "text_fields_android", "PLATFORM-11")


def test_a_secret_field_without_an_input_type_is_unmasked_after_it_is_attached(tmp_path):
    calls = [field("password", 1), on("password", ATTACH), field("setpin", 2, itype=1, method=SINGLE), on("setpin", ATTACH), field("user_name", 3), on("user_name", ATTACH)]
    early = run(tmp_path, "text_fields_android", [*calls, {"wait": 1400}])
    assert events(early) == [] and early["posts"] == 0                                    # 붙는 순간에는 판단하지 않는다
    out = run(tmp_path, "text_fields_android", [*calls, {"wait": 1600}])
    assert [(m["args"][1], m["tags"]) for m in events(out)] == [("id=password", ["input-type", "unmasked"]), ("id=setpin", ["input-type", "unmasked"])]
    assert events(out)[1]["args"][3:] == ["inputType=0x1 TYPE_CLASS_TEXT", f"method={SINGLE}", "sensitiveHint=secret"]
    assert fields_row(out).status == "fail"


@pytest.mark.parametrize("later, expected", [
    ([on("password", SET_TYPE, 0x81), on("password", SET_METHOD, method_arg(PTM))], [["input-type", "password"], ["input-type", "password"]]),                       # onViewCreated 에서 비밀번호 유형 지정
    ([on("password", SET_METHOD, method_arg(PTM)), {"view": "password", "set": {"getTransformationMethod": method_arg(PTM)}}], [["input-type", "password"], ["input-type", "cache-eligible"]]),
], ids=["input-type", "transformation"])
def test_a_field_masked_in_code_after_it_is_attached_is_not_unmasked(tmp_path, later, expected):
    """프래그먼트는 뷰를 붙인 뒤에 마스킹을 설정한다: 붙는 순간에 판단하면 취약으로 잘못 남는다."""
    out = run(tmp_path, "text_fields_android", [field("password", 1), on("password", ATTACH), *later, {"wait": 5000}])
    assert tags(out) == expected and fields_row(out).status == "review"


@pytest.mark.parametrize("itype, expected", [(1, ["input-type", "cache-eligible"]), (0x80001, ["input-type", "no-suggestions", "password"])])
def test_a_field_masked_only_by_its_transformation_is_a_keyboard_cache_review(tmp_path, itype, expected):
    """붙기 전에 변환만 건 필드: 화면은 가려지므로 화면 노출(취약)이 아니고, 입력 유형은 일반 텍스트라 키보드 캐시를 확인한다."""
    calls = [field("password", 1, itype=itype, method=PTM), on("password", SET_METHOD, method_arg(PTM)), on("password", ATTACH), {"wait": 1600}]
    out = run(tmp_path, "text_fields_android", calls)
    assert tags(out, "onAttachedToWindow") == [expected] and "unmasked" not in sum(tags(out), []) and fields_row(out).status == "review"


@pytest.mark.parametrize("view", [
    field("user_name", 1), field("setPIN", 1, itype=0, cls="android.widget.Button"), field("password_label", 1, hint="Password", itype=0, cls="android.widget.TextView"),
    field("shipping_address", 1, hint="Shipping address"), field("password", 1, itype=0x81, method=PTM),
], ids=["user-name", "button", "label", "shipping", "masked"])
def test_attached_views_that_are_not_unmasked_secret_fields_send_nothing(tmp_path, view):
    out = run(tmp_path, "text_fields_android", [view, on(view["view"], ATTACH), {"wait": 1600}])
    assert events(out) == [] and fields_row(out).status == "review"


@pytest.mark.parametrize("view, expected", [
    (field("delivery_pincode", 1, hint="Pincode", itype=2), ["input-type"]), (field("password", 1, method=f"{PKG}.ui.DotTransformation"), ["input-type"]),
    (field("card_number", 1, itype=2), ["input-type", "card-field"]), (field("password", 1, itype=0x91), ["input-type", "unmasked-toggle"]),
], ids=["postal-code", "own-transformation", "card", "visible-password"])
def test_attached_fields_that_cannot_be_called_unmasked_stay_at_review(tmp_path, view, expected):
    out = run(tmp_path, "text_fields_android", [view, on(view["view"], ATTACH), {"wait": 1600}])
    assert tags(out) == [expected] and fields_row(out).status == "review"


def test_a_masked_field_without_a_telling_name_is_a_keyboard_cache_review(tmp_path):
    """앱이 가린 필드는 이름이 없어도 비밀 입력이다: 화면 노출로 쓰지 않고 키보드 캐시만 확인 대상으로 남긴다."""
    out = run(tmp_path, "text_fields_android", [field("edit1", 1, method=PTM), on("edit1", ATTACH), {"wait": 1600}])
    assert tags(out) == [["input-type", "cache-eligible"]] and events(out)[0]["args"][-1] == "sensitiveHint=null" and fields_row(out).status == "review"


@pytest.mark.parametrize("itype, method, expected", [(1, None, [["input-type", "unmasked"]]), (1, PTM, [["input-type", "cache-eligible"]]), (0, None, [])],
                         ids=["plain", "masked", "label"])
def test_a_hint_set_after_the_check_is_read_again_later(tmp_path, itype, method, expected):
    first = field("edit1", 1, itype=itype)
    later = {"view": "edit1", "set": {"getHint": "Password", "isAttachedToWindow": True, "getTransformationMethod": method_arg(method) if method else None}}
    calls = [first, on("edit1", ATTACH), {"wait": 1600}, later, on("edit1", "android.widget.TextView.setHint", "Password")]
    assert events(run(tmp_path, "text_fields_android", calls)) == []                              # 마스킹이 이어서 설정될 수 있으므로 바로 판단하지 않는다
    assert tags(run(tmp_path, "text_fields_android", [*calls, {"wait": 1600}])) == expected


def test_a_field_that_went_through_set_input_type_is_judged_once_after_it_is_attached(tmp_path):
    shown = {**on("password", SET_TYPE, 1), "bt": [f"at {PKG}.LoginFragment.onViewCreated(LoginFragment.kt:31)"]}
    calls = [field("password", 1), shown, on("password", ATTACH), {"wait": 1600}, on("password", ATTACH), {"wait": 1600}]
    out = run(tmp_path, "text_fields_android", calls)
    assert [(m["api"].rsplit(".", 1)[-1], m["tags"]) for m in events(out)] == [("setInputType", ["input-type"]), ("onAttachedToWindow", ["input-type", "unmasked"])]
    assert events(out)[1]["backtrace"] == shown["bt"] and fields_row(out).status == "fail"                        # 판단 근거에는 유형을 정한 코드의 스택이 남는다
    never = run(tmp_path, "text_fields_android", [*calls[:2], {"wait": 5000}])
    assert tags(never) == [["input-type"]] and fields_row(never).status == "review"                               # 화면에 붙지 않은 필드는 확인 대상으로 남긴다
    out = run(tmp_path, "text_fields_android", [field("password", 1), on("password", ATTACH), on("password", ATTACH), {"wait": 1600}, on("password", ATTACH), {"wait": 1600}])
    assert tags(out) == [["input-type", "unmasked"]]


def attached(name: str, code: int, **kw) -> dict:
    view = field(name, code, **kw)
    view["set"]["isAttachedToWindow"] = True
    return view


@pytest.mark.parametrize("later, expected", [
    ([on("edit1", "android.widget.TextView.setHint", "Password"), {"view": "edit1", "set": {"getInputType": 0x81, "getTransformationMethod": method_arg(PTM)}},
      on("edit1", SET_TYPE, 0x81), on("edit1", SET_METHOD, method_arg(PTM))],
     [["input-type"], ["input-type"], ["input-type", "password"], ["input-type", "password"]]),                              # 힌트를 정한 뒤 비밀번호 유형 지정
    ([on("edit1", "android.widget.TextView.setHint", "Password"), {"view": "edit1", "set": {"getTransformationMethod": method_arg(PTM)}}, on("edit1", SET_METHOD, method_arg(PTM))],
     [["input-type"], ["input-type"], ["input-type", "password"], ["input-type", "cache-eligible"]]),                        # 변환으로만 가림
], ids=["input-type", "transformation"])
def test_a_field_on_screen_that_is_masked_after_its_hint_is_not_unmasked(tmp_path, later, expected):
    """setInputType(일반) → setHint → 마스킹 순서로 설정하는 코드: 중간 상태를 취약으로 남기지 않는다."""
    out = run(tmp_path, "text_fields_android", [attached("edit1", 1, hint="Password"), {"view": "edit1", "set": {"getHint": None}}, on("edit1", SET_TYPE, 1),
                                                {"view": "edit1", "set": {"getHint": "Password"}}, *later, {"wait": 5000}])
    assert tags(out) == expected and fields_row(out).status == "review"


def test_a_plain_field_whose_hint_is_set_in_code_is_judged_unmasked(tmp_path):
    calls = [attached("edit1", 1), on("edit1", SET_TYPE, 1), {"view": "edit1", "set": {"getHint": "Password"}}, on("edit1", "android.widget.TextView.setHint", "Password")]
    assert tags(run(tmp_path, "text_fields_android", [*calls, {"wait": 1400}])) == [["input-type"], ["input-type"]]
    out = run(tmp_path, "text_fields_android", [*calls, {"wait": 1600}, {"wait": 1600}])
    assert tags(out)[-1] == ["input-type", "unmasked"] and len(events(out)) == 3 and fields_row(out).status == "fail"


def test_a_field_masked_before_it_is_attached_is_not_unmasked(tmp_path):
    calls = [field("password", 1, method=PTM), on("password", SET_TYPE, 1), on("password", SET_METHOD, method_arg(PTM)), on("password", ATTACH), {"wait": 1600}]
    out = run(tmp_path, "text_fields_android", calls)
    assert tags(out) == [["input-type"], ["input-type", "password"], ["input-type", "cache-eligible"]] and fields_row(out).status == "review"


def test_a_plain_type_set_on_a_password_field_is_the_show_password_toggle(tmp_path):
    calls = [attached("password", 1, itype=0x81, method=PTM), on("password", SET_TYPE, 0x81), on("password", SET_METHOD, method_arg(PTM)), on("password", ATTACH), {"wait": 1600},
             {"view": "password", "set": {"getInputType": 1, "getTransformationMethod": None}}, on("password", SET_TYPE, 1), {"wait": 1600}]
    out = run(tmp_path, "text_fields_android", calls)
    assert tags(out) == [["input-type", "password"], ["input-type", "password"], ["input-type", "unmasked-toggle"]] and fields_row(out).status == "review"


# 이름·힌트에 비밀 낱말이 섞였지만 다른 값을 받는 필드
OTHER_FIELDS = [("pinterest_url", "Pinterest profile"), ("search_src", "Search pins"), ("ping_host", "Ping host"), ("pinned_note", "Pinned note"), ("pinyin", "Pinyin"),
                ("spin_count", "Spin count"), ("search_box", "주민센터 검색"), ("resident", "입주민 확인"), ("tax", "주민세"), ("forgot_password_email", "Email address"),
                ("email", "비밀번호 재설정 메일 주소"), ("password_hint", "Password hint"), ("resident_name", "주민등록상 이름"), ("delivery_pincode", "Pincode"),
                # 메일·이름을 받는 필드: 비밀 낱말은 용도를 설명할 뿐이다
                ("edit1", "Enter your email to reset your password"), ("edit1", "Email address for password recovery"), ("et_email", "비밀번호를 이메일로 보내드립니다"),
                ("edit1", "비밀번호 재설정용 이메일"), ("edit1", "OTP 받을 이메일"), ("et_password", "Email"), ("et_password_email", ""), ("edit1", "비밀번호힌트"),
                # 계좌·주민·핀을 언급할 뿐인 필드
                ("edit1", "계좌 별칭"), ("edit1", "계좌 메모"), ("edit1", "계좌번호 별칭"), ("edit1", "받는 분 계좌에 표시할 내용"), ("edit1", "예금주 (계좌 개설자)"),
                ("edit1", "주민 의견"), ("edit1", "주민에게 알릴 내용"), ("edit1", "지역주민 인사말"), ("edit1", "주민투표 제목"), ("edit1", "입주민 번호"), ("edit1", "입주민 등록"),
                ("pin_title", ""), ("pin_comment", "Describe your pin"), ("map_pin_memo", ""), ("password_length", ""), ("edit1", "비밀번호 길이"), ("edit1", "OTP 기기 별명"),
                # 우편번호일 수 있는 pincode
                ("edit1", "Enter 6 digit pincode"), ("new_address_pincode", "Pincode"), ("edit1", "Set delivery pincode")]
SECRET_FIELDS = [("password", ""), ("setpin", ""), ("userPin", ""), ("etnewpin", ""), ("mPin", ""), ("pin1", ""), ("pin_number", "PIN number"), ("card_pincode", ""), ("otp_password", ""),
                 ("edit1", "비밀번호"), ("edit1", "주민등록번호"), ("rrn", "주민번호 뒷자리"),
                 # 영문과 한글이 붙은 이름
                 ("et_input", "PIN번호 입력"), ("et_input", "PIN번호를 입력하세요"), ("et_input", "PIN을 입력하세요"), ("et_input", "간편PIN 입력"), ("et_input", "PIN코드 6자리"),
                 ("et_input", "PIN 번호 입력"), ("et_input", "OTP 비밀번호"),
                 # 메일·이름은 비밀 값을 꾸미는 말이다
                 ("edit1", "이메일 비밀번호"), ("et_password", "이메일 비밀번호를 입력하세요"), ("et_password", "Email password"), ("email_password", ""),
                 ("et_otp", "비밀번호"), ("edit1", "주민등록번호 (이름과 일치)"), ("edit_name", "비밀번호"), ("et_password", "8자 이상 입력"),
                 # 비밀번호로만 읽히는 이름
                 ("confirm_pin_code", ""), ("et_confirm_pincode", "Re-enter PIN code"), ("et_new_pin_code", "New PIN code"), ("login_pincode", "Enter PIN code to log in"),
                 ("lock_pin_code", "PIN code to unlock"), ("setup_pincode", "Set a 6-digit PIN code"), ("wallet_pincode", ""), ("current_pin_code", ""), ("pincodeview", ""),
                 ("pinconfirm", ""), ("pinedittext", ""), ("bankpin", ""), ("usimpin", ""), ("accountpin", ""), ("accesspin", ""), ("mobilepin", ""), ("transferpin", ""),
                 # 주민등록번호·계좌번호의 여러 표기
                 ("edit1", "회원주민번호"), ("edit1", "사원주민번호"), ("edit1", "사원주민등록번호"), ("edit1", "회원 주민번호"), ("edit1", "주민 번호"), ("edit1", "주민 등록 번호"),
                 ("edit1", "주민 뒷자리"), ("edit1", "회원주민 뒷자리"), ("edit1", "주민(사업자)번호"), ("edit1", "계좌 비밀번호"), ("edit1", "주민등록번호 앞자리, 뒷자리")]
# 문자로 받아 적는 일회용 번호: 잠깐만 쓰고 화면에 보이는 것이 관례이다. 여러 낱말이면 뒤의 것이 값을 정한다
CODE_FIELDS = [("otp_code", ""), ("otpEditText", ""), ("smsotp", ""), ("et_otp", "OTP"), ("et_input", "OTP번호 입력"), ("otp_view", "인증번호 6자리"), ("sms_otp", "Enter the code"),
               ("otp_input", "6-digit code"), ("et_otp", "Enter the OTP sent to your email"), ("otp_input", "Enter OTP sent to your email address"),
               ("edit1", "이메일로 받은 OTP 입력"), ("et_otp", "OTP 를 이메일로 보냈습니다"), ("edit1", "One-time password"), ("edit1", "일회용 비밀번호 입력"),
               ("et_password", "인증번호 입력"), ("edit1", "비밀번호 재설정 OTP"), ("edit1", "비밀번호 찾기 인증 번호"), ("edit1", "OTP for password reset")]
# 가리지 않고 보이는 것이 관례인 개인정보: 이체 화면의 계좌번호, 생년월일인 주민등록번호 앞자리
PERSONAL_FIELDS = [("edit1", "계좌번호"), ("edit1", "계좌 번호"), ("edit1", "계좌"), ("edit1", "환불받을 계좌를 입력하세요"), ("edit1", "입금계좌 입력"), ("edit1", "계좌번호 ('-' 없이 입력)"),
                   ("edit1", "주민등록번호 앞자리"), ("edit1", "주민번호 앞 6자리")]


@pytest.mark.parametrize("path", ["attach", "set-input-type", "set-hint"])
def test_names_that_only_contain_a_secret_word_are_not_secret_fields(tmp_path, path):
    """세 관측 경로(붙은 필드, setInputType, setHint)가 같은 규칙을 쓴다."""
    def steps(code: int, name: str, hint: str) -> list[dict]:
        view = {**attached(name, code, hint=hint), "view": f"v{code}"}
        first = {"attach": [on(f"v{code}", ATTACH)], "set-input-type": [on(f"v{code}", SET_TYPE, 1)],
                 "set-hint": [on(f"v{code}", SET_TYPE, 1), on(f"v{code}", "android.widget.TextView.setHint", hint)]}[path]
        return [view, *first, {"wait": 1600}]

    out = run(tmp_path, "text_fields_android", [c for i, (name, hint) in enumerate(OTHER_FIELDS) for c in steps(i, name, hint)])
    assert [m["args"][1:3] for m in events(out) if "unmasked" in m["tags"]] == [] and fields_row(out).status == "review"
    out = run(tmp_path, "text_fields_android", [c for i, (name, hint) in enumerate(SECRET_FIELDS) for c in steps(i, name, hint)])
    assert [m["args"][1:3] for m in events(out) if "unmasked" in m["tags"]] == [[f"id={name}", f"hint={hint}"] for name, hint in SECRET_FIELDS] and fields_row(out).status == "fail"
    out = run(tmp_path, "text_fields_android", [c for i, (name, hint) in enumerate(PERSONAL_FIELDS) for c in steps(i, name, hint)])
    assert [m["args"][1:3] for m in events(out) if "personal-field" in m["tags"]] == [[f"id={name}", f"hint={hint}"] for name, hint in PERSONAL_FIELDS]
    assert "unmasked" not in sum(tags(out), []) and fields_row(out).status == "review"
    out = run(tmp_path, "text_fields_android", [c for i, (name, hint) in enumerate(CODE_FIELDS) for c in steps(i, name, hint)])
    assert [m["args"][1:3] for m in events(out) if "one-time-code" in m["tags"]] == [[f"id={name}", f"hint={hint}"] for name, hint in CODE_FIELDS]
    assert "unmasked" not in sum(tags(out), []) and fields_row(out).status == "review"


OTHER_TYPES = {"email": 0x21, "web-email": 0xd1, "uri": 0x11, "postal-address": 0x71}


@pytest.mark.parametrize("itype", OTHER_TYPES.values(), ids=OTHER_TYPES)
def test_an_input_type_for_another_value_decides_only_when_the_hint_does_not_name_a_secret(tmp_path, itype):
    """이름만으로 추정한 필드는 메일·URL 유형이면 다른 값의 필드다. 화면 문구가 비밀번호이면 유형을 잘못 고른 비밀번호 필드다."""
    def result(name: str, hint: str) -> list[list[str]]:
        return tags(run(tmp_path, "text_fields_android", [attached(name, 1, itype=itype, hint=hint), on(name, SET_TYPE, itype), {"wait": 1600}]))

    assert result("password_reset", "") == result("password_reset", "Email address") == [["input-type"]]
    for hint in ("비밀번호", "Password", "PIN 번호", "주민등록번호"):
        assert result("edit1", hint) == [["input-type"], ["input-type", "unmasked"]], hint


def test_the_person_name_type_of_the_layout_editor_does_not_hide_a_password_field(tmp_path):
    """레이아웃 편집기의 기본 입력 상자는 textPersonName 이다: 그대로 둔 비밀번호 필드는 화면에 그대로 보인다."""
    for name, hint in (("et_password", "비밀번호"), ("et_pin", ""), ("edit1", "PIN 번호")):
        out = run(tmp_path, "text_fields_android", [attached(name, 1, itype=0x61, hint=hint), on(name, SET_TYPE, 0x61), {"wait": 1600}])
        assert tags(out)[-1] == ["input-type", "unmasked"] and fields_row(out).status == "fail", name
    for name, hint in (("et_name", "이름"), ("password_hint", ""), ("resident_name", "주민등록상 이름")):
        out = run(tmp_path, "text_fields_android", [attached(name, 1, itype=0x61, hint=hint), on(name, SET_TYPE, 0x61), {"wait": 1600}])
        assert tags(out) == [["input-type"]] and fields_row(out).status == "review", name


XML_PASSWORD = [on("password", SET_TYPE, 0x81), on("password", SET_METHOD, method_arg(PTM))]                         # XML 의 textPassword
DIGIT_TYPE = [{"view": "password", "set": {"getInputType": 2, "getTransformationMethod": method_arg(SINGLE)}}, on("password", SET_TYPE, 2), on("password", SET_METHOD, method_arg(SINGLE))]


@pytest.mark.parametrize("steps", [[*DIGIT_TYPE, on("password", ATTACH)], [on("password", ATTACH), {"wait": 40}, {"view": "password", "set": {"isAttachedToWindow": True}}, *DIGIT_TYPE]],
                         ids=["on-create", "on-view-created"])
def test_a_password_type_overwritten_before_the_screen_is_shown_is_unmasked(tmp_path, steps):
    """숫자 자판을 쓰려고 setInputType(TYPE_CLASS_NUMBER) 를 부르면 가림이 없어진다: 화면에 나오기 전의 변경은 표시 전환이 아니다."""
    out = run(tmp_path, "text_fields_android", [field("password", 1, hint="비밀번호", itype=0x81, method=PTM), *XML_PASSWORD, *steps, {"wait": 3000}])
    assert tags(out) == [["input-type", "password"], ["input-type", "password"], ["input-type"], ["input-type", "unmasked"]] and fields_row(out).status == "fail"


def test_a_password_type_overwritten_and_masked_again_is_not_unmasked(tmp_path):
    again = [{"view": "password", "set": {"getTransformationMethod": method_arg(PTM)}}, on("password", SET_METHOD, method_arg(PTM)), on("password", ATTACH)]
    out = run(tmp_path, "text_fields_android", [field("password", 1, hint="비밀번호", itype=0x81, method=PTM), *XML_PASSWORD, *DIGIT_TYPE, *again, {"wait": 3000}])
    assert "unmasked" not in sum(tags(out), []) and tags(out)[-1] == ["input-type", "cache-eligible"] and fields_row(out).status == "review"


@pytest.mark.parametrize("wait", [700, 5000])
def test_showing_a_password_on_screen_stays_a_toggle(tmp_path, wait):
    """화면에 나온 뒤의 변경은 사용자가 누른 표시 전환이다. 다시 가렸다가 또 보여도 같다."""
    masked = [{"view": "password", "set": {"getInputType": 0x81, "getTransformationMethod": method_arg(PTM)}}, *XML_PASSWORD]
    out = run(tmp_path, "text_fields_android", [field("password", 1, hint="비밀번호", itype=0x81, method=PTM), *XML_PASSWORD, on("password", ATTACH), {"wait": wait},
                                                *DIGIT_TYPE, {"wait": wait}, *masked, *DIGIT_TYPE, {"wait": 3000}])
    assert tags(out, "setInputType") == [["input-type", "password"], ["input-type", "unmasked-toggle"]] * 2 and fields_row(out).status == "review"


def layout_takes_hint(name: str, hint: str, itype: int = 1) -> list[dict]:
    """TextInputLayout 은 자식 EditText 의 힌트를 자기 것으로 옮기고 자식에는 setHint(null) 을 부른다."""
    set_hint = "android.widget.TextView.setHint"
    return [field(name, 1, itype=itype), on(name, SET_TYPE, itype), {"view": name, "set": {"getHint": hint}}, on(name, set_hint, hint), {"view": name, "set": {"getHint": None}}, on(name, set_hint, None)]


def test_a_hint_taken_over_by_the_text_input_layout_is_remembered(tmp_path):
    out = run(tmp_path, "text_fields_android", [*layout_takes_hint("et_input1", "비밀번호"), on("et_input1", ATTACH), {"wait": 3000}])
    assert (events(out)[-1]["args"][2], tags(out)[-1]) == ("hint=비밀번호", ["input-type", "unmasked"]) and fields_row(out).status == "fail"
    no_type = [c for c in layout_takes_hint("et_input1", "비밀번호") if c.get("hook") != SET_TYPE]                      # android:inputType 이 없는 필드
    out = run(tmp_path, "text_fields_android", [*no_type, on("et_input1", ATTACH), {"wait": 3000}])
    assert tags(out) == [["input-type", "unmasked"]]
    overwritten = [{"view": "et_input1", "set": {"getInputType": 2}}, on("et_input1", SET_TYPE, 2)]                       # 비밀번호 유형이었다가 덮어쓴 필드
    out = run(tmp_path, "text_fields_android", [*layout_takes_hint("et_input1", "비밀번호", 0x81), *overwritten, on("et_input1", ATTACH), {"wait": 3000}])
    assert tags(out)[-1] == ["input-type", "unmasked"]


def test_a_remembered_hint_does_not_outlive_a_new_one(tmp_path):
    renamed = [{"view": "et_input1", "set": {"getHint": "메모"}}, on("et_input1", "android.widget.TextView.setHint", "메모"),
               {"view": "et_input1", "set": {"getHint": None}}, on("et_input1", "android.widget.TextView.setHint", None)]
    for steps in (layout_takes_hint("et_input1", "메모"), [*layout_takes_hint("et_input1", "비밀번호"), *renamed]):
        out = run(tmp_path, "text_fields_android", [*steps, on("et_input1", ATTACH), {"wait": 3000}])
        assert "unmasked" not in sum(tags(out), []) and fields_row(out).status == "review"
    masked = run(tmp_path, "text_fields_android", [*layout_takes_hint("et_input1", "비밀번호", 0x81), on("et_input1", ATTACH), {"wait": 3000}])
    assert "unmasked" not in sum(tags(masked), []) and fields_row(masked).status == "review"


def ios_fields(tmp_path: Path, fields: list[tuple[str, str]]) -> list[tuple[str, str, bool]]:
    rows = json.dumps([[name, hint] for name, hint in fields], ensure_ascii=False)
    sent = ios_run(tmp_path, "text_fields_ios", "__run(function () { " + rows + """.forEach(function (f, i) {
      __objc("UITextField", "- resignFirstResponder", {cls: "UITextField", m: {isSecureTextEntry: 0, autocorrectionType: 0, spellCheckingType: 0, textContentType: null, keyboardType: 0,
        placeholder: f[1], accessibilityIdentifier: f[0], accessibilityLabel: null, text: "x".repeat(i)}}, [], 1); }); });""", rate=1000)
    return [(m["args"][1][3:], m["args"][2][12:], "sensitive-field-unmasked" in m["tags"]) for m in sent if m.get("kind") == "evidence"]


def test_ios_and_accessibility_use_the_same_names_as_the_android_field_script(tmp_path):
    """이름 규칙은 세 스크립트에 같은 코드로 들어 있다. pincode 를 우편번호로 보는 예외는 입력 유형을 판단하는 text_fields_android 에만 있다."""
    names = ("const PIN_RX", "const NOT_RESIDENT_RX", "const OTHER_FIELD_RX", "const ABOUT_FIELD_RX", "const SEARCH_RX")

    def rules(script_name: str) -> list[str]:
        source = droid.source_of(script_name)
        body = [source[source.index(f"  function {fn}("):].split("\n  }", 1)[0] for fn in ("hintTokens", "tokenMatches", "fieldValue", "namedKind")]
        return [re.sub(r"\s*//.*", "", line).strip() for line in source.splitlines() if line.strip().startswith(names)] + [re.sub(r"[ \t]*//.*", "", b) for b in body]

    assert rules("text_fields_android") == rules("text_fields_ios") == rules("accessibility_android") and len(rules("text_fields_ios")) == 9
    others = [f for f in OTHER_FIELDS if "pincode" not in "".join(f).lower()]
    qualified = [("login.email.password", "비밀번호"), ("email.login.password", ""), ("LoginViewController.nameAndPassword", "비밀번호")]
    assert [f for f in ios_fields(tmp_path, others) if f[2]] == []
    secret = [*SECRET_FIELDS, *qualified]
    assert ios_fields(tmp_path, secret) == [(name, hint or "-", True) for name, hint in secret]
    assert ios_fields(tmp_path, PERSONAL_FIELDS) == [(name, hint, False) for name, hint in PERSONAL_FIELDS]
    assert ios_fields(tmp_path, CODE_FIELDS) == [(name, hint or "-", False) for name, hint in CODE_FIELDS]


def test_a_name_the_operator_added_as_a_hint_still_counts(tmp_path):
    out = run(tmp_path, "text_fields_android", [attached("edit1", 1, hint="예금주 이름"), on("edit1", ATTACH), {"wait": 1600}], params={"sensitive_hints": ["이름"]})
    assert tags(out) == [["input-type", "unmasked"]]
    mixed = [attached("edit1", 1, hint="IC카드비번 입력"), on("edit1", ATTACH), attached("edit2", 2, hint="IC 카드 안내"), on("edit2", ATTACH), {"wait": 1600}]
    out = run(tmp_path, "text_fields_android", mixed, params={"sensitive_hints": ["IC카드비번", ""]})               # 영문과 한글이 붙은 힌트, 빈 힌트
    assert [(m["args"][1], m["tags"]) for m in events(out)] == [("id=edit1", ["input-type", "unmasked"])]


def test_attached_field_checks_are_capped_and_labels_do_not_use_the_cap(tmp_path):
    labels = [c for i in range(200) for c in (field(f"label_{i}", 1000 + i, itype=0, cls="android.widget.TextView"), on(f"label_{i}", ATTACH))]
    fields = [c for i in range(100) for c in (field(f"password_{i}", i, hint="Password"), on(f"password_{i}", ATTACH))]
    out = run(tmp_path, "text_fields_android", [*labels, *fields, {"wait": 1600}])
    assert out["posts"] == len(events(out)) == 40 and lost(out) == 60


def test_queued_field_checks_are_removed_before_the_script_is_unloaded(tmp_path):
    calls = [field("password", 1), on("password", ATTACH), {"wait": 1600}]
    held = run(tmp_path, "text_fields_android", calls, hold_ui=True)
    assert held["queued"] == 1
    released = run(tmp_path, "text_fields_android", [*calls, {"release": True}], hold_ui=True)
    assert released["queued"] == 0 and events(released) == []


def test_masking_a_password_field_is_not_recorded_as_showing_it(tmp_path):
    """생성자 순서(입력 유형 → 한 줄 변환 → 비밀번호 변환)는 가리는 동작이다. 인자는 인터페이스 래퍼라 Object 로 바꿔야 클래스 이름이 나온다."""
    build = [field("password", 1, itype=0x81), on("password", SET_TYPE, 0x81), on("password", SET_METHOD, method_arg(SINGLE)), on("password", SET_METHOD, method_arg(PTM))]
    out = run(tmp_path, "text_fields_android", build)
    assert [(m["args"][-1], m["tags"]) for m in events(out, "setTransformationMethod")] == [(f"method={PTM}", ["input-type", "password"])]
    shown = run(tmp_path, "text_fields_android", [*build, on("password", SET_METHOD, method_arg(SHOW))])
    assert [(m["args"][-1], m["tags"]) for m in events(shown)][-1] == (f"method={SHOW}", ["input-type", "unmasked-toggle"])
    removed = run(tmp_path, "text_fields_android", [*build[:2], on("password", SET_METHOD, None)])
    assert tags(removed)[-1] == ["input-type", "unmasked-toggle"]


def test_a_transformation_whose_class_is_unknown_is_kept_without_a_claim(tmp_path):
    unreadable = {"__obj__": {}}                                                         # getClass 를 부를 수 없는 객체
    out = run(tmp_path, "text_fields_android", [field("password", 1, itype=0x81), on("password", SET_TYPE, 0x81), on("password", SET_METHOD, method_arg(PTM)), on("password", SET_METHOD, unreadable)])
    assert (events(out)[-1]["args"][-1], tags(out)[-1]) == ("method=?", ["input-type"])


def test_autofill_defaults_of_labels_and_buttons_are_not_input_field_events(tmp_path):
    autofill = "android.view.View.setImportantForAutofill"
    others = [field("title", 1, itype=0, cls="androidx.appcompat.widget.AppCompatTextView"), field("btn_login", 2, itype=0, cls="android.widget.Button")]
    out = run(tmp_path, "text_fields_android", [*others, on("title", autofill, 1), on("btn_login", autofill, 1)])
    assert events(out) == [] and fields_row(out).status == "review"
    out = run(tmp_path, "text_fields_android", [*others, field("memo", 3), on("title", autofill, 1), on("memo", autofill, 2)])
    assert [(m["args"][1], m["args"][3]) for m in events(out)] == [("id=memo", "mode=IMPORTANT_FOR_AUTOFILL_NO")]


# ---------------------------------------------------------------------------- 접근성: 버튼·아이콘의 이름은 민감 뷰의 근거가 아니다

def screen(cls: str, idname: str, *, base: tuple[str, ...] = (), itype: int = 0, children: int = 0, hint: str = "", method: str | None = None) -> list[dict]:
    view = {"__cls__": [cls, *base], "getClass": {"getName": cls}, "getId": 7, "getResources": {"getResourceEntryName": idname}, "getHint": hint, "getInputType": itype,
            "getTransformationMethod": method_arg(method) if method else None, "isAccessibilityDataSensitive": False}
    if children:
        child = {"__obj__": {"__cls__": [TEXT], "getClass": {"getName": TEXT}, "getId": 0, "getHint": None, "getInputType": 0, "isAccessibilityDataSensitive": False}}
        view.update({"__cls__": [cls, *base, "android.view.ViewGroup"], "getChildCount": children, "getChildAt": child})
    activity = {"__obj__": {"getClass": {"getName": f"{PKG}.LoginActivity"}, "getWindow": {"getDecorView": {"__obj__": view}}}}
    return [{"hook": "android.app.Instrumentation.callActivityOnResume", "args": [activity]}, {"wait": 1600}]


TEXT, BUTTON, IMAGE = "android.widget.TextView", "android.widget.Button", "android.widget.ImageView"


@pytest.mark.parametrize("cls, idname, base", [
    ("androidx.appcompat.widget.AppCompatButton", "btn_forgot_password", (BUTTON, TEXT)), ("android.widget.CheckBox", "show_password", (BUTTON, TEXT)),
    ("com.google.android.material.internal.CheckableImageButton", "text_input_password_toggle", (IMAGE,)),
])
def test_a_button_or_icon_is_not_a_sensitive_view_because_of_its_name(tmp_path, cls, idname, base):
    out = run(tmp_path, "accessibility_android", screen(cls, idname, base=base))
    assert len(events(out)) == 1 and "sensitiveViews=0" in events(out)[0]["args"]
    assert row(out, "accessibility_android", "PLATFORM-16").status == "review"


@pytest.mark.parametrize("cls, idname, base, itype", [
    (EDIT, "password", (TEXT,), 1), (TEXT, "card_number", (), 0), (f"{PKG}.ui.PinView", "pin_input", (), 0), ("android.widget.FrameLayout", "password_layout", (), 0),
], ids=["edit-text", "displayed-value", "custom-view", "container"])
def test_fields_displayed_values_and_custom_views_stay_sensitive(tmp_path, cls, idname, base, itype):
    """직접 만든 PIN 입력 뷰는 ViewGroup·View 이므로 버튼과 이미지 외에는 빼지 않는다. 이름만으로 고른 뷰는 확인할 대상이지 취약의 근거가 아니다."""
    out = run(tmp_path, "accessibility_android", screen(cls, idname, base=base, itype=itype))
    assert tags(out)[-1] == ["hierarchy", "sensitive-view-unconfirmed"] and row(out, "accessibility_android", "PLATFORM-16").status == "review"


@pytest.mark.parametrize("cls, idname, base, method, expected", [
    (EDIT, "edit1", (TEXT,), None, "fail"), (EDIT, "edit1", (TEXT,), SHOW, "fail"), (BUTTON, "btn_code", (TEXT,), None, "fail"),
    (EDIT, "password", (TEXT,), PTM, "review"),
], ids=["no-transformation", "shown", "typed-button", "masked"])
def test_only_a_password_type_whose_text_is_not_masked_fails(tmp_path, cls, idname, base, method, expected):
    """접근성 서비스에는 화면에 표시한 글자가 간다: 점으로 가린 비밀번호는 점으로 전달되므로 취약이 아니다. 비밀번호 유형은 클래스와 무관하게 센다."""
    out = run(tmp_path, "accessibility_android", screen(cls, idname, base=base, itype=0x81, method=method))
    assert row(out, "accessibility_android", "PLATFORM-16").status == expected
    assert tags(out)[-1] == ["hierarchy", "sensitive-view-not-protected" if expected == "fail" else "sensitive-view-unconfirmed"]


@pytest.mark.parametrize("cls, idname, base", [
    ("androidx.cardview.widget.CardView", "card_view", ()), ("com.google.android.material.card.MaterialCardView", "credit_card", ()), ("android.widget.FrameLayout", "cardView", ()),
    ("android.view.View", "card_divider", ()), ("android.widget.LinearLayout", "pinned_header", ()), ("android.widget.ProgressBar", "password_strength", ()), (TEXT, "card_title", ()),
    (TEXT, "password_hint", ()), (TEXT, "resident_center", ()),
], ids=["card-view", "material-card", "card-container", "divider", "pinned-header", "strength-bar", "card-title", "password-hint", "label"])
def test_layout_names_are_not_sensitive_views(tmp_path, cls, idname, base):
    out = run(tmp_path, "accessibility_android", screen(cls, idname, base=base))
    assert tags(out) == [["hierarchy"]] and "sensitiveViews=0" in events(out)[0]["args"] and row(out, "accessibility_android", "PLATFORM-16").status == "review"


@pytest.mark.parametrize("cls, idname, base, itype", [
    (f"{PKG}.ui.CardNumberView", "card_number", (), 0), ("android.widget.FrameLayout", "cardNo", (), 0), (EDIT, "card", (TEXT,), 2), (EDIT, "setpin", (TEXT,), 1),
], ids=["custom-card-number", "card-no", "card-input", "setpin"])
def test_card_numbers_and_input_fields_stay_sensitive(tmp_path, cls, idname, base, itype):
    out = run(tmp_path, "accessibility_android", screen(cls, idname, base=base, itype=itype))
    assert tags(out)[-1] == ["hierarchy", "sensitive-view-unconfirmed"]


@pytest.mark.parametrize("idname, hint", [("et_input", "PIN번호 입력"), ("et_input", "PIN을 입력하세요"), ("email_password", ""), ("et_otp", "Enter the OTP sent to your email"),
                                          ("bankpin", ""), ("edit1", "회원주민번호"), ("edit1", "계좌번호")])
def test_secret_input_fields_are_sensitive_views_by_the_shared_name_rule(tmp_path, idname, hint):
    out = run(tmp_path, "accessibility_android", screen(EDIT, idname, base=(TEXT,), itype=1, hint=hint))
    assert tags(out)[-1] == ["hierarchy", "sensitive-view-unconfirmed"] and row(out, "accessibility_android", "PLATFORM-16").status == "review"


@pytest.mark.parametrize("idname, hint", [("pin_title", ""), ("edit1", "계좌 별칭"), ("edit1", "주민 의견"), ("password_length", ""), ("edit1", "Enter your email to reset your password")])
def test_fields_that_only_mention_a_secret_are_not_sensitive_views(tmp_path, idname, hint):
    out = run(tmp_path, "accessibility_android", screen(EDIT, idname, base=(TEXT,), itype=1, hint=hint))
    assert tags(out) == [["hierarchy"]] and row(out, "accessibility_android", "PLATFORM-16").status == "review"


def test_a_screen_larger_than_the_view_limit_is_reported_as_truncated(tmp_path):
    """상한 뒤의 뷰는 보지 못했다: 요약에 적지 않으면 비밀번호 필드가 없는 화면으로 읽힌다."""
    def summary(children: int) -> tuple[list[str], dict]:
        out = run(tmp_path, "accessibility_android", screen("android.widget.LinearLayout", "root", children=children), params={"max_views": 10})
        return events(out)[0]["args"], json.loads([m for m in out["sent"] if m.get("kind") == "file"][0]["extra"]["text"])

    args, saved = summary(30)
    assert (args[1], args[-1]) == ("views=10", "truncated=true (상한 10개, 나머지 뷰 미확인)") and saved["truncated"] is True and len(saved["views"]) == 10
    args, saved = summary(9)
    assert args[1] == "views=10" and not any("truncated" in a for a in args) and saved["truncated"] is False


# ---------------------------------------------------------------------------- SDK: 훅이 없는 이유와 조치가 마지막 progress 에 남는다

SDK_CLASSES = re.findall(r'^    \["([\w.$]+)", \[', droid.source_of("sdk_data_android"), re.M)


def last_progress(out: dict) -> dict:
    return [m for m in out["sent"] if m.get("kind") == "progress"][-1]


def uncovered_row(out: dict):
    """훅이 하나도 걸리지 않은 스크립트의 행: 서비스는 이런 스크립트의 관측 시간을 0 으로 센다 (RuntimeState.cover)."""
    svc = service(script("sdk_data_android", {k: v for k, v in last_progress(out).items() if k in ("phase", "hooked", "failed", "partial", "detail")}))
    svc.catalogue[0].update(observed_s=0, observing_s=0)
    return judge(svc, {**SPECS["PRIVACY-09"], "scripts": ["sdk_data_android"]}, "PRIVACY-09", "android")


def test_no_known_sdk_reports_the_reason_and_the_remedy(tmp_path):
    out = run(tmp_path, "sdk_data_android", [], missing=SDK_CLASSES)
    assert last_progress(out)["phase"] == "unsupported" and len(SDK_CLASSES) > 15
    result = uncovered_row(out)
    assert result.status == "review" and "SDK 클래스 미발견 → sdk_methods 파라미터로 대상 지정" in result.summary, result.summary


def test_configured_methods_that_do_not_exist_are_named_as_the_cause(tmp_path):
    values = {"sdk_methods": ["com.demo.tracker.Tracker!track"]}
    out = run(tmp_path, "sdk_data_android", [], missing=[*SDK_CLASSES, "com.demo.tracker.Tracker"], params=values, warnings=1)      # 설정 오류를 알리는 경고
    assert last_progress(out)["phase"] == "unsupported"
    result = uncovered_row(out)
    assert result.status == "review" and "sdk_methods 지정 1건 미적용" in result.summary, result.summary
    hooked = run(tmp_path, "sdk_data_android", [], missing=SDK_CLASSES, params=values)
    assert (last_progress(hooked)["phase"], last_progress(hooked)["hooked"]) == ("hooked", 1)


def test_an_sdk_class_without_hookable_methods_is_not_called_missing(tmp_path):
    """이름이 난독화된 메서드만 남은 SDK: 클래스는 있으므로 '미발견' 이라고 쓰지 않는다."""
    name = "com.appsflyer.AppsFlyerLib"
    methods = [f"{name}.{m}" for m in ("setCustomerUserId", "logEvent", "trackEvent", "setUserEmails", "setAdditionalData", "setPhoneNumber")]
    out = run(tmp_path, "sdk_data_android", [], missing=[*(c for c in SDK_CLASSES if c != name), *methods])
    progress = last_progress(out)
    assert (progress["phase"], progress["hooked"]) == ("hooked", 0) and "AppsFlyerLib" in progress["detail"] and "미발견" not in progress["detail"]
    result = uncovered_row(out)
    assert result.status == "review" and "sdk_methods" in result.summary, result.summary


FIREBASE = "com.google.firebase.analytics.FirebaseAnalytics"


def wrapped(text: str) -> dict:
    """Bundle.get·Map.get 의 반환값: java.lang.Object 래퍼라 typeof 가 string 이 아니다."""
    return {"__obj__": {"toString": text}}


def sdk_event(**values: str) -> dict:
    return {"hook": f"{FIREBASE}.logEvent", "args": ["open", {"__map__": {k: wrapped(v) for k, v in values.items()}}]}


@pytest.mark.parametrize("mask", ["off", "full"])
@pytest.mark.parametrize("value", ["kim@demo.test", "010-1234-5678", "주민번호 900101-1234567", "4111 1111 1111 1111"])
def test_personal_data_inside_a_bundle_is_found_in_every_mask_mode(tmp_path, mask, value):
    long = "x" * 70 + " " + value                                                      # 가리기 전에 자르면 값의 앞부분이 남는다
    calls = [sdk_event(note=value), sdk_event(note=long), {"hook": "com.appsflyer.AppsFlyerLib.setUserEmails", "args": [["memo", value]]}]
    out = run(tmp_path, "sdk_data_android", calls, mask=mask)
    number = ["id-number"] if value[-1].isdigit() and not value.startswith("010") else []                            # 주민등록번호와 카드번호는 선언으로 허용되는 수집이 아니다
    assert tags(out) == [["sdk-call", "pii-pattern", *number]] * 3 and row(out, "sdk_data_android", "PRIVACY-09").data["tags"]["pii-pattern"] == 3
    assert row(out, "sdk_data_android", "PRIVACY-09").status == ("fail" if number else "review")
    shown = json.dumps([m["args"] for m in events(out)], ensure_ascii=False)
    assert (value in shown) is (mask == "off") and (mask == "off" or value[:7] not in shown)


@pytest.mark.parametrize("mask", ["off", "full"])
def test_a_marker_inside_a_bundle_is_found_in_every_mask_mode(tmp_path, mask):
    out = run(tmp_path, "sdk_data_android", [sdk_event(note="kim@demo.test"), sdk_event(note="lee")], params={"pii_markers": ["kim@demo.test"]}, mask=mask)
    assert "marker" in tags(out)[0] and tags(out)[1] == ["sdk-call"] and ("kim@demo.test" in str(events(out)[0]["args"])) is (mask == "off")


@pytest.mark.parametrize("call", [
    sdk_event(released="2026-12-28", app_version="7.2.0.15"), sdk_event(ip_version="7.2.0.15", tip="1.2.3.4"), {"hook": "io.sentry.Sentry.setTag", "args": ["build", "7.2.0.15"]},
    {"hook": f"{FIREBASE}.setUserProperty", "args": ["last_open", "2026-12-28"]}, {"hook": "com.google.firebase.crashlytics.FirebaseCrashlytics.log", "args": ["synced 2026-12-28 with 7.2.0.15"]},
], ids=["bundle", "ip-like-names", "tag", "property", "log"])
def test_dates_and_versions_are_not_personal_data(tmp_path, call):
    out = run(tmp_path, "sdk_data_android", [call])
    assert tags(out) == [["sdk-call"]] and row(out, "sdk_data_android", "PRIVACY-09").status == "review"


@pytest.mark.parametrize("call", [
    sdk_event(birthday="1990-05-04"), sdk_event(client_ip="203.0.113.7"), sdk_event(clientIp="203.0.113.7"), {"hook": f"{FIREBASE}.setUserProperty", "args": ["dob", "1990-05-04"]},
    {"hook": "com.google.firebase.crashlytics.FirebaseCrashlytics.setCustomKey", "args": ["ip", "203.0.113.7"]}, {"hook": "com.braze.BrazeUser.setDateOfBirth", "args": ["1990-05-04"]},
    {"hook": "com.google.firebase.crashlytics.FirebaseCrashlytics.log", "args": ["birth=1990-05-04"]},
], ids=["birthday", "client-ip", "camel-case-ip", "property", "key", "method", "log"])
def test_a_birth_date_and_an_ip_address_are_still_personal_data(tmp_path, call):
    out = run(tmp_path, "sdk_data_android", [call])
    assert tags(out) == [["sdk-call", "pii-pattern"]] and "pii-pattern" in row(out, "sdk_data_android", "PRIVACY-09").summary


def sdk_tags(tmp_path: Path, calls: list[dict], mask: str = "off") -> list[bool]:
    out = run(tmp_path, "sdk_data_android", [c for call in calls for c in (call, {"wait": 1100})], mask=mask)
    found = ["pii-pattern" in t for t in tags(out)]
    assert ("pii-pattern" in row(out, "sdk_data_android", "PRIVACY-09").summary) is any(found) and len(found) == len(calls)
    return found


ORDER_NUMBERS = {"transaction_id": "2026122812345678", "order_no": "20261228-00012345", "event_ts_us": "1735344000123456", "item_id": "1000200030004000", "ad_id": "2385012345678901",
                 "tracking_no": "6881234567890123", "card_id": "1000200030004000", "seq": "0000000000000012"}


@pytest.mark.parametrize("mask", ["off", "full"])
def test_sixteen_digit_order_numbers_and_timestamps_are_not_card_numbers(tmp_path, mask):
    calls = [sdk_event(**{k: v}) for k, v in ORDER_NUMBERS.items()] + [{"hook": "io.sentry.Sentry.setTag", "args": ["order", v]} for v in ORDER_NUMBERS.values()]
    assert sdk_tags(tmp_path, calls, mask) == [False] * len(calls)


@pytest.mark.parametrize("mask", ["off", "full"])
def test_card_numbers_are_found_by_their_check_digit_or_by_their_name(tmp_path, mask):
    runs = ["5555555555554444", "2223003122003222", "3530111333300000", "6011111111111117", "6200000000000005"]
    numbers = ["4111 1111 1111 1111", "4111-1111-1111-1111", *(" ".join(run[i:i + 4] for i in range(0, 16, 4)) for run in runs)]
    named = [sdk_event(card_number="4539148803436467"), sdk_event(cardNo="1234-5678-1234-5678"), sdk_event(credit_card="1234567812345678"), sdk_event(카드번호="1234567812345678"),
             {"hook": f"{FIREBASE}.setUserProperty", "args": ["pan", "4539148803436467"]}, {"hook": "com.google.firebase.crashlytics.FirebaseCrashlytics.log", "args": ["카드 번호: 1234567812345678"]}]
    calls = [sdk_event(note=n) for n in numbers] + [{"hook": "io.sentry.Sentry.setTag", "args": ["note", n]} for n in numbers] + named
    assert sdk_tags(tmp_path, calls, mask) == [True] * len(calls)
    unsure = [sdk_event(note=n) for n in runs] + [{"hook": "io.sentry.Sentry.setTag", "args": ["note", n]} for n in runs]      # 나누지 않고 이름도 없으면 주문번호일 수 있다
    assert sdk_tags(tmp_path, unsure, mask) == [False] * len(unsure)
    assert all(adb.CARD_ALONE in m["args"] for m in events(run(tmp_path, "sdk_data_android", [c for call in unsure for c in (call, {"wait": 1100})], mask=mask)))
    other = [sdk_event(card_number="1234567812345678"), sdk_event(pan="1234567812345678"), sdk_event(credit_card="1735540000000008"), sdk_event(카드번호="1735540000000008")]      # 회원 카드의 일련번호, 마이크로초 시각
    assert sdk_tags(tmp_path, other, mask) == [False] * len(other)


BIRTH_KEYS = ["user_dob", "userDob", "customer_dob", "dob_date", "bday", "b_day", "user_bday", "userBday", "brdt", "BRDT", "cust_brdt", "brthdy", "born", "생년월일"]
IP_KEYS = ["ipaddr", "IPAddr", "ip_addr", "clientip", "userip", "wanip", "remote_addr", "remoteAddr", "x_forwarded_for", "X-Forwarded-For", "접속아이피", "접속IP"]


@pytest.mark.parametrize("mask", ["off", "full"])
def test_abbreviated_names_of_birth_dates_and_ip_addresses_are_read(tmp_path, mask):
    values = [*((k, "1990-05-04") for k in BIRTH_KEYS), ("brdt", "19900504"), *((k, "211.234.12.5") for k in IP_KEYS)]
    calls = [sdk_event(**{k: v}) for k, v in values] + [{"hook": f"{FIREBASE}.setUserProperty", "args": [k, v]} for k, v in values]
    calls.append({"hook": "com.google.firebase.crashlytics.FirebaseCrashlytics.log", "args": ['{"user_dob":"1990-05-04"}']})
    assert sdk_tags(tmp_path, calls, mask) == [True] * len(calls)


def test_names_that_only_resemble_birth_and_ip_names_are_not_personal_data(tmp_path):
    values = [("web_day", "2026-12-28"), ("reborn_on", "2026-12-28"), ("adobe_release", "2026-12-28"), ("released", "20261228"), ("equip_code", "7.2.0.15"), ("ship_no", "7.2.0.15"),
              ("client_ip_version", "7.2.0.15"), ("remote_build", "7.2.0.15"), ("tip", "1.2.3.4")]
    calls = [sdk_event(**{k: v}) for k, v in values] + [{"hook": f"{FIREBASE}.setUserProperty", "args": [k, v]} for k, v in values]
    assert sdk_tags(tmp_path, calls) == [False] * len(calls)


def ios_sdk(tmp_path: Path, name: str, calls: list[str]) -> list[bool]:
    sent = ios_run(tmp_path, "sdk_data_ios", "__run(function () { " + " ".join(calls) + " });", rate=1000)
    found = ["pii-pattern" in m["tags"] for m in sent if m.get("kind") == "evidence"]
    assert ("pii-pattern" in replay(sent, "sdk_data_ios", "PRIVACY-09", "ios").summary) is any(found) and len(found) == len(calls), name
    return found


def ios_event(key: str, value: str) -> str:
    return '__objc("FIRAnalytics", "+ logEventWithName:parameters:", {cls: "FIRAnalytics"}, ["phone_call", {cls: "NSDictionary", dict: {%s: %s}}]);' % (json.dumps(key), json.dumps(value))


def ios_property(value: str, name: str) -> str:
    return '__objc("FIRAnalytics", "+ setUserPropertyString:forName:", {cls: "FIRAnalytics"}, [%s, %s]);' % (json.dumps(value), json.dumps(name))


def test_ios_timestamps_and_order_numbers_are_not_personal_data(tmp_path):
    """숫자만 이어진 10자리(epoch 초)·13자리(밀리초)·16자리(주문번호)는 전화번호·주민등록번호·카드번호와 자릿수만 같다."""
    values = ["1735344000", "1798416000", "1735344000123", "1712284000123", "1735344000.123", "1234567890", "2026-12-28 10:11:12", *ORDER_NUMBERS.values()]
    calls = [ios_event("ts", v) for v in values] + [ios_property(v, "last_open") for v in values]
    assert ios_sdk(tmp_path, "harmless", calls) == [False] * len(calls)


def test_ios_phone_resident_and_card_numbers_are_still_personal_data(tmp_path):
    values = ["01012345678", "010-1234-5678", "010 1234 5678", "821012345678", "+821012345678", "+82 10 1234 5678", "+14155550100", "1-415-555-0100", "415-555-0100", "031-123-4567",
              "0212345678", "주민번호 900101-1234567", "주민번호 9001011234567", "4111 1111 1111 1111", "카드번호 5555555555554444", "kim@demo.test"]
    calls = [ios_event("note", v) for v in values] + [ios_property(v, "note") for v in values]
    calls += [ios_property("14155550100", "phone_number"), ios_property("14155550100", "ph"), ios_event("cell", "14155550100"), ios_property("4539148803436467", "card_number"), ios_property("1234567812345678", "credit_card"),
              '__objc("ABKUser", "- setPhone:", {cls: "ABKUser"}, ["14155550100"]);']
    assert ios_sdk(tmp_path, "personal", calls) == [True] * len(calls)


def test_both_sdk_scripts_share_the_card_rule():
    """카드번호의 규칙은 프리루드에 하나만 있고 모든 스크립트가 그것을 부른다."""
    assert [droid.source_of("_prelude").count(f"const {name} = ") for name in ("CARD_PREFIX_RX", "CARD_NAME_RX")] == [1, 1]
    assert all("xr.value.numbered(" in droid.source_of(name) for name in ("sdk_data_android", "sdk_data_ios"))
    assert not [p.name for p in droid.BUILTIN.glob("[!_]*.js") if "CARD_PREFIX_RX = " in p.read_text(encoding="utf-8")]


# ---------------------------------------------------------------------------- 디버거: 프레임워크 호출이 앱의 호출을 밀어내지 않는다

APP_INFO, CPU_TIME = "android.app.ContextImpl.getApplicationInfo", "android.os.Debug.threadCpuTimeNanos"
FRAMEWORK_CALL = ["at android.app.ContextImpl.getApplicationInfo(Native Method)", "at android.content.ContextWrapper.getApplicationInfo(ContextWrapper.java:205)",
                  "at android.view.View.hasRtlSupport(View.java:20000)", "at android.view.View.onRtlPropertiesChanged(View.java:20100)"]
APP_CALL = [*FRAMEWORK_CALL[:2], f"at {PKG}.guard.Checks.debuggable(Checks.kt:9)"]


def dbg(hook: str, stack: list[str], count: int = 1) -> dict:
    return {"hook": hook, "args": [], "ret": 1000 if hook == CPU_TIME else {"__obj__": {"flags": 2}}, "bt": stack, "repeat": count}


@pytest.mark.parametrize("hook", [APP_INFO, CPU_TIME])
def test_an_app_call_is_not_lost_behind_framework_calls(tmp_path, hook):
    out = run(tmp_path, "debugger_detection_android", [dbg(hook, FRAMEWORK_CALL, 10), dbg(hook, APP_CALL), {"wait": 60000}])
    assert len(events(out)) == 1 and "undetermined" in tags(out)[0] and lost(out) == 0                  # 앱의 호출이 아닌 것은 폐기가 아니다
    assert "detail" not in last_progress(out) and row(out, "debugger_detection_android", "RESILIENCE-18").status == "review"


@pytest.mark.parametrize("hook, api", [(APP_INFO, "Context.getApplicationInfo"), (CPU_TIME, "Debug.threadCpuTimeNanos")])
def test_calls_whose_caller_was_not_examined_are_reported_as_such(tmp_path, hook, api):
    """스택은 초당 25회까지만 만든다. 나머지는 폐기가 아니라 '호출자 미확인' 으로 알리고, 훅은 모두 걸린 상태이므로 부분 관측이 아니다."""
    out = run(tmp_path, "debugger_detection_android", [dbg(hook, FRAMEWORK_CALL, 100), {"wait": 31000}, dbg(hook, FRAMEWORK_CALL, 30), {"wait": 31000}])
    assert out["stacks"] == 50 and events(out) == [] and lost(out) == 0
    shown = [m for m in out["sent"] if m.get("kind") == "progress"]
    assert [m.get("detail") for m in shown] == [None, f"호출자 미확인: {api} 75건 (초당 확인 상한 25건 초과)", f"호출자 미확인: {api} 80건 (초당 확인 상한 25건 초과)"]
    assert all(m["phase"] == "hooked" and not m.get("partial") and m["hooked"] == shown[0]["hooked"] for m in shown)


def test_an_app_loop_stays_limited_and_a_decisive_check_still_passes(tmp_path):
    out = run(tmp_path, "debugger_detection_android", [dbg(APP_INFO, APP_CALL, 20)])
    assert len(events(out)) == 2 and lost(out) == 18 and row(out, "debugger_detection_android", "RESILIENCE-18").status == "review"
    check = {"hook": "android.os.Debug.isDebuggerConnected", "args": [], "ret": False, "bt": APP_CALL}
    out = run(tmp_path, "debugger_detection_android", [dbg(APP_INFO, FRAMEWORK_CALL, 100), check])
    assert is_proof(row(out, "debugger_detection_android", "RESILIENCE-18"))


# ---------------------------------------------------------------------------- Intent: 명시적 호출은 상한을 따로 쓴다

def test_an_implicit_intent_is_not_lost_behind_explicit_binds(tmp_path):
    explicit = droid.intent()
    explicit["__obj__"]["getPackage"] = "com.google.android.gms"
    bind = {"hook": "android.app.ContextImpl.bindService", "args": [explicit, None, 1], "repeat": 60}
    out = run(tmp_path, "implicit_intents_android", [bind, {"hook": "android.app.ContextImpl.sendBroadcast", "args": [droid.intent(user_token="demo-1")]}])
    assert tags(out)[-1] == ["implicit", "sensitive-extra", "no-permission"] and tags(out).count(["explicit"]) == 30 and lost(out) == 30
    assert row(out, "implicit_intents_android", "PLATFORM-07").status == "review"


def test_explicit_intents_with_another_tag_are_not_lost_and_floods_stay_limited(tmp_path):
    explicit, secret = droid.intent(), droid.intent(user_token="demo-1")
    explicit["__obj__"]["getPackage"] = secret["__obj__"]["getPackage"] = "com.example.other"
    start = "android.app.ContextImpl.startService"
    out = run(tmp_path, "implicit_intents_android", [{"hook": start, "args": [explicit], "repeat": 60}, {"hook": start, "args": [secret]}])
    assert tags(out)[-1] == ["explicit", "sensitive-extra"]
    out = run(tmp_path, "implicit_intents_android", [{"hook": start, "args": [droid.intent()], "repeat": 90}])
    assert tags(out) == [["implicit"]] * 30 and lost(out) == 60


def spawned(sdk: int | None, at_load: bool = False) -> str:
    """스크립트가 올라온 뒤에 Application 이 생기는 앱. at_load: 처음부터 있는 앱 (attach), sdk None: 끝내 읽지 못하는 앱."""
    ready = "appSdk = %s;\n" % json.dumps(sdk)
    return _harness().replace(_LOAD, _APPLICATION + (ready + _LOAD if at_load else _LOAD + ready))


def test_the_target_sdk_is_read_when_the_application_exists(tmp_path):
    """spawn 직후에는 Application 이 없다: 그때 한 번만 읽으면 세션 내내 0 이라 플래그 없는 PendingIntent 의 변경 가능 여부를 알 수 없다."""
    explicit = droid.intent()
    explicit["__obj__"]["getPackage"] = PKG

    def pending(sdk: int | None, flags: int) -> dict:
        return run(tmp_path, "implicit_intents_android", [{"hook": "android.app.PendingIntent.getBroadcast", "args": [None, 0, explicit, flags]}], harness=spawned(sdk))

    def result(out: dict) -> tuple[list[str], str]:
        return tags(out)[0], next(a for a in events(out)[0]["args"] if a.startswith("flags="))

    assert result(pending(30, 0)) == (["explicit", "mutable-pi"], "flags=0x0 no-mutability-flag(targetSdk=30)")
    assert result(pending(34, 0)) == (["explicit"], "flags=0x0 no-mutability-flag(targetSdk=34)")
    assert result(pending(30, 0x4000000)) == (["explicit"], "flags=0x4000000 FLAG_IMMUTABLE")
    unknown = pending(None, 0)
    assert result(unknown) == (["explicit"], "flags=0x0 no-mutability-flag(targetSdk=0)") and row(unknown, "implicit_intents_android", "PLATFORM-07").status == "review"


SETTINGS = "com.android.webview.chromium.ContentSettingsAdapter"


def web_page(address: str, *setters: tuple[str, bool]) -> list[dict]:
    settings = {"getClass": {"getName": SETTINGS, "getClassLoader": {}}, "hashCode": 9}
    calls = [{"hook": "android.webkit.WebView.getSettings", "args": [], "ret": {"__obj__": settings}}]
    calls += [{"hook": f"{SETTINGS}.{name}", "args": [value], "self": settings} for name, value in (("setJavaScriptEnabled", True), *setters)]
    return [*calls, {"hook": "android.webkit.WebView.loadUrl", "args": [address], "self": {"getSettings": settings}}]


@pytest.mark.parametrize("at_load", [True, False], ids=["attach", "spawn"])
@pytest.mark.parametrize("sdk, setters, expected", [
    (34, (), ["file-load"]), (30, (), ["file-load"]), (None, (), ["file-load"]), (28, (), ["file-load"]), (34, (("setAllowFileAccess", True),), ["file-load"]),
    (15, (), ["file-load", "file-access-combo"]), (15, (("setAllowUniversalAccessFromFileURLs", False), ("setAllowFileAccessFromFileURLs", False)), ["file-load"]),
    (34, (("setAllowUniversalAccessFromFileURLs", True),), ["file-load", "file-access-combo"]),
])
def test_the_default_file_access_follows_the_target_sdk_of_a_spawned_app(tmp_path, at_load, sdk, setters, expected):
    """spawn 에서는 스크립트가 올라올 때 Application 이 없다: targetSdk 를 0 으로 굳히면 앱에 든 assets 페이지가 취약이 된다. file 출처 제한의 기본값은
    targetSdk 16 부터 켜져 있고, 제한이 있으면 로컬 페이지의 스크립트는 다른 파일을 읽지 못한다."""
    out = run(tmp_path, "webview_settings_android", web_page("file:///android_asset/terms.html", *setters), harness=spawned(sdk, at_load))
    assert tags(out, "loadUrl") == [expected] and row(out, "webview_settings_android", "PLATFORM-09").status == ("fail" if len(expected) > 1 else "review")
    said = [m["msg"] for m in out["sent"] if m.get("kind") == "log" and "WebView 기본값" in m["msg"]]
    assert said == ([] if sdk is None else [f"WebView 기본값 (targetSdk={sdk}): allowFileAccess={str(sdk < 30).lower()}, fromFileURLs={str(sdk < 16).lower()}, contentAccess=true"])


@pytest.mark.parametrize("sdk, methods, note", [(34, "save", "targetSdk=34"), (16, "save,getClass", "targetSdk=16 (public 메서드 전체 노출)"), (None, "save", "targetSdk=0")])
def test_the_methods_of_a_javascript_bridge_follow_the_target_sdk_of_a_spawned_app(tmp_path, sdk, methods, note):
    bridge = {"__obj__": {"__props__": {}, "getClass": {"getName": f"{PKG}.Bridge"}}}
    listed = "\nconst listed = [['save', true], ['getClass', false]].map(function (m) { return { getName: function () { return m[0]; }, isAnnotationPresent: function () { return m[1]; } }; });\n"
    body = _swap(spawned(sdk), "for (const c of JSON.parse(callsJson)) {", listed + "for (const c of JSON.parse(callsJson)) {")
    body = _swap(body, "  const args = (c.args || []).map(value);\n", "  const args = (c.args || []).map(value);\n  if (args[0] && args[0].getClass) args[0].getClass().getMethods = function () { return listed; };\n")
    out = run(tmp_path, "webview_bridge_android", [{"hook": "android.webkit.WebView.addJavascriptInterface", "args": [bridge, "app"]}], harness=body)
    assert events(out)[0]["args"] == ["name=app", f"class={PKG}.Bridge", f"methods={methods}", note]


# ---------------------------------------------------------------------------- 인터페이스로 받은 인자의 클래스 이름

def test_interface_typed_arguments_show_their_class_name(tmp_path):
    """인터페이스 래퍼에는 getClass 가 없어 'Class@hash' 나 '{}' 가 남았다: 같은 객체가 호출마다 다른 값으로 보인다."""
    verifier, manager = method_arg(f"{PKG}.LaxVerifier"), method_arg(f"{PKG}.TrustAll")
    https = "javax.net.ssl.HttpsURLConnection.setDefaultHostnameVerifier"
    out = run(tmp_path, "trust_eval_android", [{"hook": https, "args": [verifier]}, {"hook": "okhttp3.OkHttpClient$Builder.sslSocketFactory", "args": [{"__obj__": {"getClass": {"getName": f"{PKG}.Tls"}}}, manager]},
                                               {"hook": https, "args": [method_arg("javax.net.ssl.HttpsURLConnection$DefaultHostnameVerifier")]}])
    assert [(m["args"], "custom-tm" in m["tags"]) for m in events(out)] == [
        ([f"{PKG}.LaxVerifier"], True), ([f"{PKG}.Tls", f"{PKG}.TrustAll"], True), (["javax.net.ssl.HttpsURLConnection$DefaultHostnameVerifier"], False)]
    origins = {"__obj__": {"toArray": ["https://app.demo.test"]}}
    out = run(tmp_path, "webview_bridge_android", [{"hook": "androidx.webkit.WebViewCompat.addWebMessageListener", "args": [None, "app", origins, method_arg(f"{PKG}.Listener")]}])
    assert events(out)[0]["args"][2] == f"listener={PKG}.Listener"


# ---------------------------------------------------------------------------- 루팅: 옛 형식의 경로

def exists(path: str, stack: list[str] | None = None) -> dict:
    return {"hook": "java.io.File.exists", "args": [], "ret": False, "self": {"getPath": path}, "bt": stack or [f"at {PKG}.guard.Root.check(Root.kt:5)"]}


@pytest.mark.parametrize("path", ["/system/app/Superuser/Superuser.apk", "/system/app/Superuser", "/data/app/eu.chainfire.supersu-1/base.apk",
                                  "/data/app/com.topjohnwu.magisk-2.apk", "/data/app/com.koushikdutta.superuser-1"])
def test_old_hard_coded_root_paths_are_detection_checks(tmp_path, path):
    out = run(tmp_path, "root_detection_android", [exists(path)])
    assert tags(out) == [["root-check", "root-check-file"]] and is_proof(row(out, "root_detection_android", "RESILIENCE-01"))


@pytest.mark.parametrize("path", [
    "/data/app/~~Zm9vYmFy==/com.topjohnwu.magisk-YmFyZm9v==/base.apk", "/data/app/com.topjohnwu.magisk-1aZ9kQ==/base.apk", "/data/app/com.demo.superuserguide-1/base.apk",
    "/data/app/com.example.magiskmanual-1.apk", "/data/app/eu.chainfire.supersu.pro-1/base.apk", "/data/app/com.example.demoapp-1/base.apk", "/system/app/SuperuserGuide/a.apk",
])
def test_installed_app_paths_and_loose_names_are_not_root_checks(tmp_path, path):
    """설치된 앱의 APK 를 여는 런처·백업 앱은 루팅 탐지가 아니다 → 양호의 근거가 되지 않는다."""
    out = run(tmp_path, "root_detection_android", [exists(path)])
    assert events(out) == [] and not is_proof(row(out, "root_detection_android", "RESILIENCE-01"))


def test_old_paths_do_not_count_where_they_are_real_install_paths_or_an_sdk_asks(tmp_path):
    path = "/data/app/com.topjohnwu.magisk-1/base.apk"
    out = run(tmp_path, "root_detection_android", [exists(path)], api=25)
    assert "undetermined" in tags(out)[0] and row(out, "root_detection_android", "RESILIENCE-01").status == "review"
    out = run(tmp_path, "root_detection_android", [exists(path, ["at com.google.firebase.crashlytics.internal.common.CommonUtils.isRooted(CommonUtils.java:200)"])])
    assert "undetermined" in tags(out)[0] and row(out, "root_detection_android", "RESILIENCE-01").status == "review"
    out = run(tmp_path, "root_detection_android", [exists("/system/app/Superuser/Superuser.apk")], api=25)
    assert is_proof(row(out, "root_detection_android", "RESILIENCE-01"))


def test_root_package_rule_kept_its_meaning(tmp_path):
    """패키지 조회 규칙은 이름 목록과 느슨한 낱말을 그대로 쓴다."""
    call = "impl:android.app.ApplicationPackageManager.getPackageInfo"
    asked = [("eu.chainfire.supersu", True), ("com.noshufou.android.su.elite", True), ("de.robv.android.xposed.installer", True), ("org.demo.MagiskHide", True),
             ("euxchainfirexsupersx", False), ("com.example.shop", False)]
    bt = [f"at {PKG}.guard.Root.check(Root.kt:5)"]
    for package, expected in asked:
        out = run(tmp_path, "root_detection_android", [{"hook": call, "args": [package, 0], "ret": None, "bt": bt}])
        assert bool(events(out)) is expected, package


# ---------------------------------------------------------------------------- 화면 결과


def test_a_permission_answer_is_not_an_activity_result(tmp_path):
    """권한 요청과 자동 완성 인증의 응답도 dispatchActivityResult 를 거치지만 앱의 onActivityResult 로는 가지 않는다."""
    def result(who) -> dict:
        return {"hook": "android.app.Activity.dispatchActivityResult", "args": [who, 7, -1, droid.intent("content://demo.files/1")]}
    system = [result("@android:requestPermissions:"), result("@android:requestPermissions:fragment-1"), result("@android:autoFillAuth:")]
    assert events(run(tmp_path, "intent_results_android", system)) == []
    assert len(events(run(tmp_path, "intent_results_android", [*system, result(None), result("fragment-1"), result("@android:view:1")]))) == 3
