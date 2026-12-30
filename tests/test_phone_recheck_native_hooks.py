"""네이티브 훅 공용 도우미(xr.attach)와 전역 Interceptor: 여러 스크립트가 같은 함수를 관찰해도 함수가 끝나는 시점의 기록이 빠지지 않고, 앱이 받는
오류 코드가 바뀌지 않는지 확인한다.

한 함수에 셋째로 걸린 훅이 호출마다 상태를 남기면(onEnter 와 onLeave 를 함께 갖거나 onEnter 에서 this 에 값을 적으면) Frida 17.32.3 은 그 함수의 어느
훅의 onLeave 도 부르지 않는다. 내장 스크립트 여럿과 사용자 스크립트가 같은 함수(파일 열기, CCCrypt, connect)를 보므로, 하나라도 상태를 남기면 앱이 만든
파일이나 취약한 암호 호출이 증적에 남지 않는다. 몇 번째로 걸릴지 스크립트는 알 수 없다.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BUILTIN = ROOT / "xraygun" / "hooks" / "builtin"
TEMPLATES = ROOT / "xraygun" / "hooks" / "templates"
PRELUDE = 'const __XRAYGUN__ = {"script": "demo", "platform": "android", "package": "com.example.app"};\n' + (BUILTIN / "_prelude.js").read_text(encoding="utf-8")

try:
    import frida
except ImportError:
    frida = None


def _code(path: Path) -> str:
    return "\n".join(line for line in path.read_text(encoding="utf-8").splitlines() if not line.strip().startswith("//"))


@pytest.mark.parametrize("path", sorted([*BUILTIN.glob("*.js"), *TEMPLATES.glob("*.js")]), ids=lambda p: p.stem)
def test_every_native_hook_goes_through_the_shared_helper(path):
    assert "Interceptor.attach(" not in _code(path), path.name


NODE_HARNESS = r"""
// Frida 17.32.3 에서 잰 동작: 셋째로 걸린 훅이 상태를 남기면 그 호출의 종료 콜백은 하나도 불리지 않는다. v8 처럼 오류 코드도 this 자신의 키로 둔다
const listeners = [], errors = [], out = {}, OWN = ["threadId", "depth", "errno"];
Object.assign(globalThis, {
  Interceptor: { defaults: {}, flush: function () { out.flushed = true; }, attach: function (target, l) {
    if (typeof l !== "function" && !(l && (l.onEnter || l.onLeave))) throw new Error("expected at least one callback");
    listeners.push(l); return { detach: function () { listeners.splice(listeners.indexOf(l), 1); } }; } },
  send: function () {}, recv: function () {}, Frida: { version: "17" }, Script: { runtime: "QJS" },
  Process: { id: 1, arch: "arm64", platform: "linux", getCurrentThreadId: function () { return 1; } }
});
const plain = Interceptor;
function call(threadId, depth, args, ret, inner) {
  // 앱 함수 1회. 반환값은 앱이 보는 오류 코드 (함수가 정한 값은 ret + 100, 부르기 전의 값은 7)
  const now = listeners.slice(), ctx = now.map(function () { return { threadId: threadId, depth: depth, errno: 7 }; });
  now.forEach(function (l, i) { if (l.onEnter) { try { l.onEnter.call(ctx[i], args); } catch (e) { errors.push(String(e.message)); } } });
  const third = now[2], broken = third && third.onEnter && (third.onLeave || Object.keys(ctx[2]).some(function (k) { return OWN.indexOf(k) < 0; }));
  if (inner) inner();
  let code = ret + 100;
  if (broken) return code;
  now.forEach(function (l, i) { if (l.onLeave) { ctx[i].errno = code; l.onLeave.call(ctx[i], ret); code = ctx[i].errno; } });
  return code;
}
"""
COUNTER = """
function hook(name, attach) {
  return (attach || xr.attach)("open", {
    onEnter: function (args) { this.path = args[0]; },
    onLeave: function (retval) { (out[name] = out[name] || []).push(this.path + "=" + retval); }
  });
}
function starts(name, attach) { return (attach || xr.attach)("open", { onEnter: function (args) { this.seen = args[0]; (out[name] = out[name] || []).push(this.seen); } }); }
"""


def _node(body: str) -> dict:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node 미설치 → 스텁 실행 생략")
    # 프리루드가 Windows 의 명령줄 길이(32767자)보다 길어 표준 입력으로 넘긴다
    done = subprocess.run([node, "-"], input=NODE_HARNESS + PRELUDE + COUNTER + body + "\nprocess.stdout.write(JSON.stringify({ out: out, errors: errors, left: listeners.length }));",
                          capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr[-800:]
    return json.loads(done.stdout)


def test_five_hooks_on_one_function_all_see_the_return():
    got = _node('for (const n of ["a", "b", "c", "d", "e"]) hook(n);\ncall(1, 0, ["/x"], 5);\ncall(1, 0, ["/y"], -1);')
    assert got["out"] == {n: ["/x=5", "/y=-1"] for n in "abcde"}


@pytest.mark.parametrize("order", ["starts('s'); hook('a');", "starts('s'); hook('a'); hook('b');", "hook('a'); starts('s'); hook('b');", "starts('t'); starts('s'); hook('a');",
                                   "xr.attach('open', { onLeave: function () {} }); hook('a');"])
def test_a_start_only_hook_before_the_others_does_not_hide_the_return(order):
    """storage_writes_ios(시작만 관찰)와 crypto_params_ios 가 같은 CCCrypt 를 볼 때 종료 콜백이 사라져 ECB·DES 호출이 기록되지 않던 결함."""
    got = _node(order + '\ncall(1, 0, ["/x"], 5);\ncall(1, 0, ["/y"], 6);')["out"]
    assert got["a"] == ["/x=5", "/y=6"] == got.get("b", got["a"]) and got.get("s", ["/x", "/y"]) == ["/x", "/y"]


@pytest.mark.parametrize("order", ["hook('a'); hook('u', Interceptor.attach);", "hook('u', Interceptor.attach); hook('a');", "hook('a'); starts('s'); hook('u', Interceptor.attach);",
                                   "starts('s', Interceptor.attach); starts('t', Interceptor.attach); hook('a');"])
def test_an_operator_script_that_attaches_directly_does_not_hide_the_return(order):
    """사용자 스크립트의 평범한 Interceptor.attach 하나가 내장 스크립트와 자신의 onLeave 를 모두 없애던 결함."""
    got = _node("out.replaced = Interceptor !== plain && Interceptor.attach !== plain.attach;\n" + order + '\ncall(1, 0, ["/x"], 5);')["out"]
    assert got["replaced"] and got["a"] == ["/x=5"] == got.get("u", got["a"])


def test_the_replaced_interceptor_keeps_its_other_functions():
    got = _node('Interceptor.flush();\nout.probe = 0; Interceptor.attach("open", function () {}); out.kinds = listeners.map(function (l) { return typeof l; });\n'
                'const native = { onEnter: 17, onLeave: 18 }; Interceptor.attach("open", native); out.same = listeners[1] === native;\n'
                'try { Interceptor.attach("open"); } catch (e) { out.error = e.message; }')
    assert got["out"] == {"flushed": True, "probe": 0, "kinds": ["function"], "same": True, "error": "expected at least one callback"}      # 명령 단위 훅·CModule 콜백은 그대로


def test_a_setting_written_to_the_replaced_interceptor_reaches_frida():
    """v8 에서 사용자 스크립트가 적은 Interceptor.defaults 가 바뀐 전역에만 남고 Frida 에는 전달되지 않던 결함."""
    got = _node('Interceptor.defaults = { redirection: "full" };\nout.native = plain.defaults; out.read = Interceptor.defaults;\n'
                'plain.defaults = { writesScratch: true }; out.later = Interceptor.defaults;\nstarts("s"); hook("a", Interceptor.attach);\ncall(1, 0, ["/x"], 5);')
    assert got["out"] == {"native": {"redirection": "full"}, "read": {"redirection": "full"}, "later": {"writesScratch": True}, "s": ["/x"], "a": ["/x=5"]}


def test_the_app_keeps_the_error_code_of_the_function():
    """v8 에서 시작 시점의 errno 를 종료 시점에 되돌려 써서, 앱이 함수가 정한 오류 코드 대신 호출 전의 값을 받던 결함. 스크립트가 고친 값은 전달한다."""
    got = _node('hook("a"); xr.attach("open", { onEnter: function () { out.before = this.errno; }, onLeave: function () { out.after = this.errno; } });\n'
                'out.code = call(1, 0, ["/x"], 5);\nxr.attach("open", { onEnter: function () {}, onLeave: function () { this.errno = 1; } });\nout.changed = call(1, 0, ["/x"], 5);')
    assert got["out"] == {"a": ["/x=5", "/x=5"], "before": 7, "after": 105, "code": 105, "changed": 1}


def test_nested_calls_and_threads_keep_their_own_state():
    got = _node('hook("a");\ncall(1, 0, ["outer"], 1, function () { call(1, 1, ["inner"], 2); call(2, 0, ["other"], 3); });')
    assert got["out"]["a"] == ["inner=2", "other=3", "outer=1"]


def test_a_return_without_a_seen_start_is_not_reported():
    got = _node('call(1, 0, ["early"], 1, function () { hook("a"); });\n'
                'listeners.forEach(function (l) { if (l.onLeave) l.onLeave.call({ threadId: 1, depth: 0 }, 1); });\ncall(1, 0, ["seen"], 2);')
    assert got["out"]["a"] == ["seen=2"]


def test_an_error_at_the_start_does_not_leak_into_the_next_call():
    got = _node('xr.attach("open", { onEnter: function (args) { this.path = args[0]; if (args[0] === "bad") throw new Error("boom"); },\n'
                '  onLeave: function (retval) { (out.a = out.a || []).push(this.path + "=" + retval); } });\n'
                'call(1, 0, ["bad"], 1);\ncall(1, 0, ["good"], 2);')
    assert got["errors"] == ["boom"] and got["out"]["a"] == ["bad=1", "good=2"]


def test_detach_removes_both_halves():
    got = _node('const h = hook("a");\nout.count = listeners.length;\nh.detach();\nout.after = listeners.length;\n'
                'const only = { onLeave: function (retval) { out.only = retval; } };\nxr.attach("open", only);\nout.same = listeners[0] === only;\ncall(1, 0, [], 7);')
    assert got["out"] == {"count": 2, "after": 0, "same": True, "only": 7}


def test_the_first_half_is_removed_when_the_second_cannot_be_attached():
    got = _node('const real = plain.attach;\nlet n = 0;\nplain.attach = function (t, l) { n += 1; if (n === 2) throw new Error("refused"); return real(t, l); };\n'
                'try { hook("a"); } catch (e) { out.error = e.message; }')
    assert got["out"] == {"error": "refused"} and got["left"] == 0


# ---------------------------------------------------------------------------- 실제 Frida (이 시험이 띄운 로컬 프로세스)

TARGETS = {"win32": ("Process.getModuleByName('kernel32.dll').getExportByName('GetFileAttributesA')", "'uint32', ['pointer']", "", "lastError", {"/xr_probe_none": 2, "/xr_probe_none/x": 3}),
           "linux": ("Module.findGlobalExportByName('access')", "'int', ['pointer', 'int']", ", 0", "errno", {"/xr_probe_none": 2, "/dev/null/x": 20})}
real_frida = pytest.mark.skipif(frida is None or sys.platform not in TARGETS, reason="frida 미설치 또는 지원하지 않는 OS → 실제 훅 검사 생략")
BOTH = """({ onEnter(args) { this.path = null; let p = ''; try { p = args[0].readUtf8String(); } catch (e) { return; }
    if (p.indexOf('/xr_probe_') !== 0) return; seen.enter += 1; this.path = p; this.from = this.returnAddress; },
  onLeave(retval) { if (this.path == null) return; seen.leave += 1; if (this.from.equals(this.returnAddress)) seen.paired += 1; } })"""
START = "({ onEnter(args) { this.x = 1; try { if (args[0].readUtf8String().indexOf('/xr_probe_') === 0) seen.enter += 1; } catch (e) { /* 다른 호출 */ } } })"
SCRIPT_KINDS = {"both": f"xr.attach(target, {BOTH});", "start": f"xr.attach(target, {START});", "user": f"Interceptor.attach(target, {BOTH});"}      # user: 사용자 스크립트의 평범한 호출


@pytest.fixture
def local_session():
    proc = subprocess.Popen([sys.executable, "-c", "import time; print('ready', flush=True); time.sleep(120)"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        assert proc.stdout.readline().strip() == b"ready"           # 시작 중인 프로세스에 부착하면 대상이 죽어 시험이 생략된다 (Linux)
        try:
            session = frida.get_local_device().attach(proc.pid)
        except (frida.PermissionDeniedError, frida.NotSupportedError) as exc:
            pytest.skip(f"로컬 프로세스 부착 불가: {exc}")
        yield session
        session.detach()
    finally:
        proc.kill()
        proc.wait(timeout=10)
        proc.stdout.close()


def _load(session, runtime: str, body: str):
    script = session.create_script(body, runtime=runtime)
    script.load()
    return script


def _hooks(session, runtime: str, kinds) -> list:
    head = PRELUDE + f"const target = {TARGETS[sys.platform][0]};\nconst seen = {{ enter: 0, leave: 0, paired: 0 }};\nrpc.exports = {{ stat() {{ return seen; }} }};\n"
    return [_load(session, runtime, head + SCRIPT_KINDS[kind]) for kind in kinds]


@real_frida
@pytest.mark.parametrize("runtime", ["qjs", "v8"])
def test_real_frida_reports_every_return_whatever_the_order_of_the_scripts(local_session, runtime):
    target, signature, tail, _name, _codes = TARGETS[sys.platform]
    caller = _load(local_session, runtime, f"const f = new NativeFunction({target}, {signature});\nrpc.exports = {{ go(n) {{ for (let i = 0; i < n; i++) "
                                           f"f(Memory.allocUtf8String('/xr_probe_' + i){tail}); return n; }} }};")
    for kinds in (["both"] * 5, ["start", "both"], ["start", "start", "both", "both"], ["both", "user"], ["user", "both"], ["user", "user", "user"], ["start", "user", "both"]):
        scripts = _hooks(local_session, runtime, kinds)
        caller.exports_sync.go(20)
        full = {"enter": 20, "leave": 20, "paired": 20}
        assert [s.exports_sync.stat() for s in scripts] == [{**full, "leave": 0, "paired": 0} if k == "start" else full for k in kinds], kinds
        for script in scripts:
            script.unload()


@real_frida
@pytest.mark.parametrize("runtime", ["qjs", "v8"])
def test_real_frida_leaves_the_error_code_of_the_function_alone(local_session, runtime):
    target, signature, tail, name, codes = TARGETS[sys.platform]
    body = f"const f = new SystemFunction({target}, {signature});\nrpc.exports = {{ go(paths) {{ return paths.map(function (p) {{ return f(Memory.allocUtf8String(p){tail}).{name}; }}); }} }};"
    caller, paths = _load(local_session, runtime, body), [*codes] * 3
    assert caller.exports_sync.go(paths) == [*codes.values()] * 3                       # 훅이 없을 때
    for kinds in (["both"], ["user"], ["start"]):                                      # 하나씩 더 건다
        _hooks(local_session, runtime, kinds)
        assert caller.exports_sync.go(paths) == [*codes.values()] * 3, kinds


@real_frida
@pytest.mark.parametrize("runtime", ["qjs", "v8"])
def test_real_frida_receives_the_defaults_a_script_sets(local_session, runtime):
    script = _load(local_session, runtime, PRELUDE + """rpc.exports = { set(v) {
      let error = null; try { Interceptor.defaults = v; } catch (e) { error = e.message; } return [error, Interceptor.defaults, xr._interceptor.defaults]; },
      wrapped() { return Interceptor.attach === xr.attach; } };""")
    for value in ({"writesScratch": True}, {"redirection": "full"}, {}):
        assert script.exports_sync.set(value) == [None, value, value]
    script.exports_sync.set({"redirection": "full"})
    for wrong in ({"relocation": "x"}, 5):                                             # 잘못된 값은 Frida 가 거절하고 앞의 설정이 남는다
        error, *kept = script.exports_sync.set(wrong)
        assert error and kept == [{"redirection": "full"}] * 2, wrong
    assert script.exports_sync.wrapped()
