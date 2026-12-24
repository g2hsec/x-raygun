"""실제 frida 로 RealFridaDriver 와 HookService 를 검증한다 (DESIGN §9.2 tests/test_hooks_real_frida.py; R1 feas1/feas2/feas4/aio_test 재현).

조건: frida import 가능, frida.get_local_device() 와 frida.attach(0) 동작, 환경변수 XRAYGUN_SKIP_REAL_FRIDA != "1". 아니면 전부 skip.
대상 프로세스는 이 테스트가 띄운 python 자식 프로세스이며 finally 에서 항상 종료한다.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import asyncio
import json
import os
import signal
import subprocess
import threading

import pytest

frida = pytest.importorskip("frida")

from xraygun.config import HooksConfig
from xraygun.hooks import bridges as B
from xraygun.hooks import protocol as P
from xraygun.hooks.driver import RealFridaDriver
from xraygun.hooks.service import HookService, HookState
from xraygun.models import Target
from tests.fakes.hooks_fakes import FakeEngineBridge

# 대상 프로세스: 이 샌드박스의 python 바이너리(/usr/local/bin/python3.13)는 frida 주입 시 ProtocolError(the connection is closed) 를
# 내므로 동적 링크된 /bin/sleep 을 부착·기동 대상으로, libc 내보내기(getppid)를 반복 호출하는 perl 루프를 Interceptor 대상으로 쓴다.
SLEEPER = ["/bin/sleep", "60"]
PERL = "/usr/bin/perl"
GETPID_LOOP = [PERL, "-e", "while(1){ getppid(); select(undef,undef,undef,0.02) }"]
LIBC_EXPORT = "getppid"


def _real_frida_usable() -> bool:
    if os.environ.get("XRAYGUN_SKIP_REAL_FRIDA") == "1" or not os.path.exists(SLEEPER[0]):
        return False
    try:
        frida.get_local_device()
        session = frida.attach(0)
        session.compile_script("send(1);", name="probe.js")
        session.detach()
        return True
    except Exception:  # noqa: BLE001
        return False


pytestmark = pytest.mark.skipif(not _real_frida_usable(), reason="실제 frida 주입 불가 (로컬 기기·attach(0) 또는 XRAYGUN_SKIP_REAL_FRIDA=1)")


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 60))


def _spawn_target(argv=SLEEPER) -> subprocess.Popen:
    return subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _kill(proc: subprocess.Popen) -> None:
    """대상 프로세스 종료. frida 주입기가 같은 프로세스에서 ptrace 로 작업 중일 때 Popen.poll() 이 추적 정지(SIGTRAP)를 종료로
    기록하면 Popen.kill() 은 신호를 보내지 않는다 → 아직 살아 있으면(/proc/<pid> 존재) 직접 SIGKILL 후 회수한다."""
    try:
        if proc.poll() is None:
            proc.kill()
        elif os.path.exists(f"/proc/{proc.pid}"):
            os.kill(proc.pid, signal.SIGKILL)
            os.waitpid(proc.pid, 0)
        proc.wait(timeout=5)
    except Exception:  # noqa: BLE001
        pass


class Collector:
    """메시지·로그 수집기 (루프 스레드 여부도 기록)."""

    def __init__(self) -> None:
        self.messages: list[tuple[dict, bytes | None, bool]] = []
        self.logs: list[tuple[str, str, bool]] = []
        self.main = threading.get_ident()
        self.event = asyncio.Event()

    def on_message(self, message, data) -> None:
        self.messages.append((message, data, threading.get_ident() == self.main))
        self.event.set()

    def on_log(self, level, text) -> None:
        self.logs.append((level, text, threading.get_ident() == self.main))
        self.event.set()

    async def wait_for(self, predicate, timeout: float = 5.0) -> None:
        deadline = asyncio.get_running_loop().time() + timeout
        while not predicate():
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise AssertionError(f"조건 미충족: messages={self.messages[-3:]} logs={self.logs[-3:]}")
            self.event.clear()
            try:
                await asyncio.wait_for(self.event.wait(), remaining)
            except asyncio.TimeoutError:
                pass

    def payloads(self) -> list[dict]:
        return [m.get("payload") for m, _d, _t in self.messages if m.get("type") == "send" and isinstance(m.get("payload"), dict)]


def _assemble(user_source: str, *, bridges="auto", mode="lazy", platform="android", name="t") -> tuple[str, int]:
    from xraygun.hooks.scripts import ScriptMeta
    meta = ScriptMeta(name=name, path="", origin="project", platforms=[platform], mode="custom", bridges=bridges)
    init = {"params": {}, "script": name, "session": "hk-test", "stage": "late", "platform": platform, "package": "t", "apiLevel": None,
            "osVersion": None, "frida": frida.__version__, "maxEvents": 100}
    return B.assemble_source(meta, user_source, None, init, bundles=B.BridgeBundles(), platform=platform, bridge_mode=mode)


def test_driver_attach_lazy_bridge_prelude_only_console_rpc_error_remap_and_detach():
    proc = _spawn_target()
    try:
        async def main() -> None:
            drv = RealFridaDriver()
            assert drv.version() == frida.__version__
            dev = await drv.get_device("local", 5)
            params = await drv.query_system_parameters(dev)
            assert params.get("access") == "full" and "os" in params
            procs = await drv.enumerate_processes(dev, "minimal")
            assert any(getattr(p, "pid", None) == proc.pid for p in procs)
            session = await drv.attach(dev, proc.pid)
            detached = asyncio.get_running_loop().create_future()
            drv.on_detached(session, lambda reason, crash: detached.set_result((reason, crash, threading.get_ident())))
            # 1) 지연 브리지: Java 전역을 건드리면 frida:load-bridge 가 오고 서비스 측 응답 뒤 Java.available 은 false
            lazy_src, offset = _assemble("xr.evidence('probe', [String(Java.available)], { tags: ['x'] });\nrpc.exports = { init(stage, params) { return 'init:' + stage; } };\n")
            col = Collector()
            script = await drv.create_script(session, lazy_src, name="/xraygun/lazy.js")
            bundles = B.BridgeBundles()

            def raw_handler(message, data):
                payload = message.get("payload") if message.get("type") == "send" else None
                if isinstance(payload, dict) and payload.get("type") == B.LOAD_BRIDGE_TYPE:
                    drv.post(script, bundles.reply_for(payload["name"]))        # 콜백 안 동기 응답 (비차단)
                col.on_message(message, data)
            drv.on_message(script, raw_handler)
            drv.on_log(script, col.on_log)
            await drv.load(script)
            await col.wait_for(lambda: any(p.get("kind") == "evidence" for p in col.payloads()))
            kinds = [p.get("kind") or p.get("type") for p in col.payloads()]
            assert kinds[0] == "hello" and B.LOAD_BRIDGE_TYPE in kinds and "evidence" in kinds
            hello = next(p for p in col.payloads() if p.get("kind") == "hello")
            assert hello["fridaVersion"] == frida.__version__ and hello["runtime"] == "QJS" and hello["bridges"]["Java"] == "served"
            evidence = next(p for p in col.payloads() if p.get("kind") == "evidence")
            assert evidence["args"] == ["false"] and evidence["schema"] == P.SCHEMA
            assert all(on_loop for _m, _d, on_loop in col.messages)              # frida.aio 는 루프 스레드로 전달
            assert "init" in await drv.list_exports(script)
            assert await drv.rpc(script, "init", "late", {}) == "init:late"
            await drv.unload(script)
            # 2) 프리루드만 쓰는 스크립트는 브리지 요청을 내지 않는다
            plain_src, plain_offset = _assemble("xr.log('info', 'no bridge here');\nconsole.log('clog');\nsetTimeout(function () { throw new Error('late'); }, 5);\n")
            col2 = Collector()
            script2 = await drv.create_script(session, plain_src, name="/xraygun/plain.js")
            drv.on_message(script2, col2.on_message)
            drv.on_log(script2, col2.on_log)
            await drv.load(script2)
            await col2.wait_for(lambda: any(m.get("type") == "error" for m, _d, _t in col2.messages) and col2.logs)
            assert not any(p.get("type") == B.LOAD_BRIDGE_TYPE for p in col2.payloads())
            assert any(p.get("kind") == "log" and p.get("msg") == "no bridge here" for p in col2.payloads())
            assert ("info", "clog", True) in col2.logs
            error = next(m for m, _d, _t in col2.messages if m.get("type") == "error")
            parsed = P.parse_message("plain", error, None, line_offset=plain_offset)
            assert parsed.kind == "error" and parsed.event.msg == "Error: late" and parsed.event.extra["line"] == 3
            # 3) 바이너리 데이터 → file 종류
            await drv.unload(script2)
            file_src, _ = _assemble("xr.file('dump.bin', 'application/octet-stream', new Uint8Array([9, 8, 7]).buffer, { note: 'bytes' });\n")
            col3 = Collector()
            script3 = await drv.create_script(session, file_src, name="/xraygun/file.js")
            drv.on_message(script3, col3.on_message)
            await drv.load(script3)
            await col3.wait_for(lambda: any(d is not None for _m, d, _t in col3.messages))
            message, data, _ = next((m, d, t) for m, d, t in col3.messages if d is not None)
            parsed_file = P.parse_message("file", message, data)
            assert parsed_file.kind == "file" and parsed_file.data == b"\t\x08\x07" and parsed_file.event.extra["size"] == 3
            # 4) 선행 삽입 레시피
            await drv.unload(script3)
            prepend_src, prepend_offset = _assemble("send({ pre: String(Java.available) });\n", mode="prepend")
            col4 = Collector()
            script4 = await drv.create_script(session, prepend_src, name="/xraygun/prepend.js")
            drv.on_message(script4, col4.on_message)
            await drv.load(script4)
            await col4.wait_for(lambda: any("pre" in p for p in col4.payloads()))
            assert prepend_offset >= 3 and next(p for p in col4.payloads() if "pre" in p)["pre"] == "false"
            assert not any(p.get("type") == B.LOAD_BRIDGE_TYPE for p in col4.payloads())
            # 5) 구문 검사
            assert drv.compile_check_sync("function ( {", "bad.js") == "script(line 1): SyntaxError: function name expected"
            assert drv.compile_check_sync("send(1);", "ok.js") is None and await drv.compile_check("const x = 1;", "ok2.js") is None
            # 6) 종료 사유
            proc.kill()
            reason, crash, ident = await asyncio.wait_for(detached, 10)
            assert reason == "process-terminated" and crash is None and ident == threading.get_ident()
            drv.close()
        run(main())
    finally:
        _kill(proc)


@pytest.mark.skipif(not os.path.exists(PERL), reason="perl 없음 (Interceptor 대상 프로세스)")
def test_driver_spawn_resume_and_shared_interceptor_targets():
    proc = _spawn_target(GETPID_LOOP)
    spawned_pid: int | None = None
    try:
        async def main() -> None:
            nonlocal spawned_pid
            drv = RealFridaDriver()
            dev = await drv.get_device("local", 5)
            spawned_pid = await drv.spawn(dev, SLEEPER)
            session = await drv.attach(dev, spawned_pid)
            col = Collector()
            script = await drv.create_script(session, _assemble("send({ spawned: Process.id });\n")[0], name="/xraygun/spawned.js")
            drv.on_message(script, col.on_message)
            await drv.load(script)
            await drv.resume(dev, spawned_pid)
            await col.wait_for(lambda: any("spawned" in p for p in col.payloads()))
            assert next(p for p in col.payloads() if "spawned" in p)["spawned"] == spawned_pid
            await drv.detach(session)
            # 같은 libc 내보내기(getpid)에 두 스크립트가 Interceptor 를 붙이고, 첫 스크립트를 해제한 뒤에도 둘째가 계속 호출된다
            session2 = await drv.attach(dev, proc.pid)
            hook = ("var n = 0;\nvar target = Module.findGlobalExportByName('" + LIBC_EXPORT + "');\n"
                    "Interceptor.attach(target, { onEnter(args) { n += 1; if (n <= 50) { send({ who: '__WHO__', n: n }); } } });\n")
            cols = {}
            scripts = {}
            for who in ("first", "second"):
                cols[who] = Collector()
                scripts[who] = await drv.create_script(session2, hook.replace("__WHO__", who), name=f"/xraygun/{who}.js")
                drv.on_message(scripts[who], cols[who].on_message)
                await drv.load(scripts[who])
            await cols["second"].wait_for(lambda: len(cols["second"].payloads()) >= 2)
            await cols["first"].wait_for(lambda: len(cols["first"].payloads()) >= 2)
            await drv.unload(scripts["first"])
            before = len(cols["second"].payloads())
            await cols["second"].wait_for(lambda: len(cols["second"].payloads()) >= before + 2, timeout=10)
            await drv.unload(scripts["second"])
            await drv.detach(session2)
            drv.close()
        run(main())
    finally:
        _kill(proc)
        if spawned_pid:
            try:
                os.kill(spawned_pid, 9)
            except OSError:
                pass


def test_hook_service_end_to_end_on_local_process(tmp_path):
    proc = _spawn_target()
    try:
        async def main() -> None:
            hooks = tmp_path / "hooks"
            hooks.mkdir()
            (hooks / "local_probe.js").write_text(
                "// @xraygun name: local_probe\n// @xraygun platforms: android\n// @xraygun mode: custom\n// @xraygun items: STORAGE-01\n"
                "// @xraygun bridges: java\n"
                "xr.evidence('Java.available', [String(Java.available)], { tags: ['bridge-check'] });\n"
                "xr.evidence('Process.id', [String(Process.id)], { tags: ['pid'] });\n"
                "xr.verdict('STORAGE-01', 'review', '로컬 프로세스 관측 → 수동 확인');\n"
                "xr.progress('hooked', { hooked: 0, failed: 0 });\n", encoding="utf-8")
            target = Target(platform="android", package="sleep", device="local", evidence_dir=str(tmp_path / "evidence"),
                            extra={"process": proc.pid})
            cfg = HooksConfig(enabled=True, scripts_dir=str(hooks), builtin="none", reconnect=False)
            svc = HookService(target, cfg, driver=None, evidence_dir=str(tmp_path / "evidence"), project_dir=tmp_path)
            bridge = FakeEngineBridge(target=target)
            task = asyncio.get_running_loop().create_task(svc.run(bridge))
            for _ in range(200):
                await asyncio.sleep(0.05)
                if svc.state == HookState.ATTACHED and any(e.kind == "verdict" for e in svc.events(["local_probe"])):
                    break
            st = svc.status()
            assert st["state"] == "attached" and st["pid"] == proc.pid and st["frida"]["server"] == frida.__version__
            assert st["frida"]["version_match"] is True and st["scripts"][0]["state"] == "loaded"
            assert st["scripts"][0]["bridges_loaded"] == ["Java"] and st["device"]["id"] == "local"
            events = svc.events(["local_probe"])
            assert any(e.kind == "evidence" and e.api == "Java.available" and e.args == ["false"] for e in events)
            assert any(e.kind == "evidence" and e.api == "Process.id" and e.args == [str(proc.pid)] for e in events)
            assert svc.buffers.verdicts[("local_probe", "STORAGE-01")].status == "review"
            assert any(m.startswith("스크립트 적용: local_probe (Frida ") for m in bridge.log_messages())
            assert st["counts"]["invalid"] == 0 and st["counts"]["legacy"] == 0
            proc.kill()
            for _ in range(100):
                await asyncio.sleep(0.05)
                if svc.state == HookState.DETACHED:
                    break
            assert svc.state == HookState.DETACHED and svc.status()["detached"]["reason"] == "process-terminated"
            await svc.stop()
            await asyncio.wait_for(task, 10)
            session_dir = tmp_path / "evidence" / "hooks" / st["session_id"]
            assert (session_dir / "local_probe.jsonl").is_file() and json.loads((session_dir / "session.json").read_text(encoding="utf-8"))["schema"] == "xraygun.hooks/1"
        run(main())
    finally:
        _kill(proc)


def test_virtual_file_name_in_stack_traces_and_lint_session_closed_at_stop(tmp_path):
    """L3: create_script(name='xraygun/<name>') → Frida 가 보여 주는 가상 파일 이름은 /xraygun/<name>.js (중복 '/'·'.js' 없음).
    SEC-20: 시작 시 lint 가 만든 시스템 세션(frida.attach(0))은 stop() 이 driver.close() 로 분리한다.
    (미처리 예외 대신 Error().stack 을 보내 같은 가상 파일 이름을 확인한다: 에이전트 예외 경로는 드라이버 테스트가 다룬다.)"""
    proc = _spawn_target()
    try:
        async def main() -> None:
            hooks = tmp_path / "hooks"
            hooks.mkdir()
            (hooks / "stack_probe.js").write_text(
                "// @xraygun name: stack_probe\n// @xraygun platforms: android\n// @xraygun mode: custom\n// @xraygun bridges: none\n"
                "xr.log('info', 'start');\nsend({ stack: String(new Error('probe').stack) });\n", encoding="utf-8")
            target = Target(platform="android", package="sleep", device="local", evidence_dir=str(tmp_path / "evidence"),
                            extra={"process": proc.pid})
            cfg = HooksConfig(enabled=True, scripts_dir=str(hooks), builtin="none", reconnect=False)
            svc = HookService(target, cfg, driver=None, evidence_dir=str(tmp_path / "evidence"), project_dir=tmp_path)
            task = asyncio.get_running_loop().create_task(svc.run(FakeEngineBridge(target=target)))
            stacks: list[str] = []
            for _ in range(200):
                await asyncio.sleep(0.05)
                stacks = [e.args[0] for e in svc.events(["stack_probe"]) if e.kind == "evidence" and "raw" in e.tags]
                if stacks:
                    break
            assert stacks, svc.status()
            assert "/xraygun/stack_probe.js:" in stacks[0] and "//xraygun/" not in stacks[0] and ".js.js" not in stacks[0], stacks[0]
            assert svc.driver._system_session is not None                    # 시작 시 lint 의 구문 검사 세션
            _kill(proc)                                                      # 대상 종료 → process-terminated 분리 (e2e 테스트와 같은 순서)
            for _ in range(100):
                await asyncio.sleep(0.05)
                if svc.state == HookState.DETACHED:
                    break
            await svc.stop()
            await asyncio.wait_for(task, 10)
            assert svc.driver._system_session is None
        run(main())
    finally:
        _kill(proc)


def _process_state(pid: int) -> str:
    """/proc 의 프로세스 상태 문자 ("t" = 추적 정지). 끝났으면 "gone"."""
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as fh:
            return next(line.split()[1] for line in fh if line.startswith("State:"))
    except (OSError, StopIteration):
        return "gone"


@pytest.mark.skipif(not os.path.exists("/proc/self/status"), reason="/proc 없음 (프로세스 상태 확인 불가)")
@pytest.mark.parametrize("stage", ["spawn", "load"])
def test_stopping_the_service_while_spawning_resumes_the_real_process(tmp_path, stage):
    """실제 frida: 기동 요청 직후 또는 초기화 전 스크립트 적용 중에 종료해도 기동한 프로세스가 정지 상태로 남지 않는다."""
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    (hooks / "slow.js").write_text("// @xraygun name: slow\n// @xraygun mode: custom\nThread.sleep(1.5);\n", encoding="utf-8")
    pids: list[int] = []

    async def main() -> None:
        drv = RealFridaDriver()
        real_spawn, called, loading = drv.spawn, asyncio.Event(), asyncio.Event()
        real_load = drv.load

        async def spawn(dev, program, **aux):
            called.set()
            pid = await real_spawn(dev, SLEEPER, **aux)                 # 인자가 있어야 재개 뒤에도 살아 있다
            pids.append(pid)
            assert _process_state(pid) == "t"
            return pid

        async def load(script):
            loading.set()
            await real_load(script)
        drv.spawn, drv.load = spawn, load
        target = Target(platform="android", package="com.example.app", device="local", evidence_dir=str(tmp_path / "evidence"))
        cfg = HooksConfig(enabled=True, scripts_dir=str(hooks), builtin="none", mode="spawn", reconnect=False)
        svc = HookService(target, cfg, driver=drv, evidence_dir=str(tmp_path / "evidence"), project_dir=tmp_path)
        bridge = FakeEngineBridge(items={}, target=target, evidence_dir=str(tmp_path / "evidence"))
        task = asyncio.create_task(svc.run(bridge))
        await asyncio.wait_for((called if stage == "spawn" else loading).wait(), 20)
        await svc.stop()
        await asyncio.wait_for(task, 5)
        # 세션을 분리하면 frida 가 에이전트를 내리는 동안(10 ms 안팎) 다시 추적 정지로 보인다 → 잠시 뒤의 상태로 판정
        await asyncio.sleep(0.5)
        assert len(pids) == 1 and _process_state(pids[0]) == "S", bridge.log_messages()
        assert f"기동 후 종료 요청 → 일시 정지 프로세스 재개 (pid {pids[0]})" in bridge.log_messages("warn")
    try:
        run(main())
    finally:
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
