"""HookService 수준 가짜 (DESIGN §9.1): FakeFridaDriver(steps) 스크립트형 드라이버, FakeEngineBridge, 가상 시간(VirtualTime).

- FakeFridaDriver(steps): 단계 튜플 목록으로 동작을 기술한다.
    ("device", ok | exc)                 get_device/get_usb_device/add_remote_device 응답 (exc 는 예외 인스턴스). 소진 후 마지막 값 반복
    ("params", dict)                     query_system_parameters 응답 (기본 Android 14 full)
    ("apps", [pid, ...] | [] | None)     enumerate_applications 의 pid (비어 있으면 미실행 pid 0, None 이면 앱 목록에 없음 = 미설치).
                                         호출마다 하나씩 소진, 마지막 값 반복
    ("attach", ok | exc)                 attach() 응답 (ok → FakeSession)
    ("spawn", pid | exc)                 spawn() 응답
    ("load", name, ok | exc | "hang" | ("delay", 초))  해당 스크립트 load() 응답 ("hang" 은 취소될 때까지 대기, delay 는 가상 시간 sleep)
    ("message", name, payload, data, delay)  첫 load 뒤 delay 초(가상 시간 schedule) 에 메시지 콜백 호출 (payload 는 send 페이로드 또는
                                         {"type": "error", ...} 전체 메시지; 재로드·재부착 뒤에는 다시 보내지 않는다, fire_message 로 직접 전달)
    ("detach", reason, crash, delay)     attach 뒤 delay 초에 detached 콜백 (crash 는 FakeCrash 또는 None)
    ("lost", delay)                      attach 뒤 delay 초에 device lost 콜백
    ("processes", [(pid, name), ...])    enumerate_processes 응답
  모든 호출을 calls 에 (이름, 인자...) 로 기록한다 (post 페이로드 포함 → frida:bridge-loaded 응답 유무 검증). threaded=True 면
  메시지 콜백을 배경 스레드에서 loop.call_soon_threadsafe 로 넘겨 비동기 도착을 흉내 낸다 (실제 frida.aio 와 같은 루프 스레드 전달).
  콜백 실행 중(_in_callback) 드라이버의 비동기 메서드가 시작되면 AssertionError (콜백 안 frida 호출 금지 검증).
- 예외 대역: frida 와 같은 이름의 클래스 (frida_exc(name, msg) 로 생성).
- FakeEngineBridge: log/publish/trigger_checks/hooks_reachable_changed 기록, items/states 보유, device_connected, hook_specs()/flow_specs().
- VirtualTime: FakeClock 기반 가상 시간. sleep(seconds) 코루틴, schedule(delay, fn) 타이머, advance(seconds) 로 만기 순서대로 실행.
"""
from __future__ import annotations

import asyncio
import heapq
import itertools
import time
import threading
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Iterable

from xraygun.hooks.bridges import HOOKS_RELEASED_TYPE, RELEASE_HOOKS_TYPE

from . import FakeClock

FRIDA_EXCEPTION_NAMES = (
    "ServerNotRunningError", "ExecutableNotFoundError", "ExecutableNotSupportedError", "ProcessNotFoundError",
    "ProcessNotRespondingError", "InvalidArgumentError", "InvalidOperationError", "PermissionDeniedError",
    "AddressInUseError", "TimedOutError", "NotSupportedError", "ProtocolError", "TransportError", "OperationCancelledError",
)
EXCEPTIONS: dict[str, type[Exception]] = {name: type(name, (Exception,), {}) for name in FRIDA_EXCEPTION_NAMES}
ServerNotRunningError = EXCEPTIONS["ServerNotRunningError"]
ProtocolError = EXCEPTIONS["ProtocolError"]
ProcessNotFoundError = EXCEPTIONS["ProcessNotFoundError"]
InvalidArgumentError = EXCEPTIONS["InvalidArgumentError"]
TimedOutError = EXCEPTIONS["TimedOutError"]
NotSupportedError = EXCEPTIONS["NotSupportedError"]
PermissionDeniedError = EXCEPTIONS["PermissionDeniedError"]
InvalidOperationError = EXCEPTIONS["InvalidOperationError"]
ExecutableNotFoundError = EXCEPTIONS["ExecutableNotFoundError"]
TransportError = EXCEPTIONS["TransportError"]
DEFAULT_PARAMS = {"os": {"id": "android", "name": "Android", "version": "14"}, "api-level": 34, "arch": "arm64", "access": "full"}
DEFAULT_PID = 12345


def frida_exc(name: str, message: str = "") -> Exception:
    """frida 예외와 같은 이름의 대역 인스턴스."""
    return EXCEPTIONS[name](message)


# ---------------------------------------------------------------------------- 가상 시간

class VirtualTime:
    """가상 시간: sleep() 대기자와 schedule() 타이머를 만기 순으로 실행한다. 실시간 대기가 없다."""

    def __init__(self, clock: FakeClock | None = None) -> None:
        self.clock = clock or FakeClock()
        self._seq = itertools.count()
        self._waiters: list[tuple[float, int, asyncio.Future]] = []
        self._timers: list[tuple[float, int, "VirtualTimer"]] = []

    def now(self) -> float:
        return self.clock.monotonic()

    async def sleep(self, seconds: float) -> None:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        heapq.heappush(self._waiters, (self.now() + max(0.0, float(seconds)), next(self._seq), fut))
        await fut

    def schedule(self, delay: float, fn: Callable[[], None]) -> "VirtualTimer":
        timer = VirtualTimer(fn)
        heapq.heappush(self._timers, (self.now() + max(0.0, float(delay)), next(self._seq), timer))
        return timer

    def pending(self) -> int:
        return len(self._waiters) + len([t for t in self._timers if not t[2].cancelled])

    async def wait_real(self, pred: Callable[[], bool], timeout: float = 3.0) -> bool:
        """실시간 대기 (가상 시계는 그대로): 서비스가 asyncio.to_thread 로 넘긴 작업(카탈로그 준비·lint·세션 정리) 뒤의 상태 전이를
        기다린다. 1 ms 간격으로 루프를 양보하며 실시간 timeout 초 안에 pred 가 참이 되면 True."""
        deadline = time.monotonic() + timeout
        while not pred():
            if time.monotonic() >= deadline:
                return False
            await asyncio.sleep(0.001)
        return True

    async def settle(self, rounds: int = 25) -> None:
        """루프를 여러 번 양보한다. 서비스가 asyncio.to_thread 로 넘긴 작업(카탈로그 준비·lint)이 끝나도록 짧은 실시간 양보도 섞는다."""
        for i in range(rounds):
            await asyncio.sleep(0.001 if i % 5 == 4 else 0)

    def _next_due(self) -> float | None:
        candidates = []
        if self._waiters:
            candidates.append(self._waiters[0][0])
        for due, _s, timer in self._timers:
            if not timer.cancelled:
                candidates.append(due)
                break
        return min(candidates) if candidates else None

    async def advance(self, seconds: float) -> None:
        """target = now + seconds 까지 전진하며 만기 대기자·타이머를 순서대로 깨운다 (각 단계 뒤 루프를 돌린다)."""
        target = self.now() + float(seconds)
        await self.settle()
        while True:
            due = self._next_due()
            if due is None or due > target:
                break
            self.clock.advance(max(0.0, due - self.now()))
            while self._waiters and self._waiters[0][0] <= self.now():
                _d, _s, fut = heapq.heappop(self._waiters)
                if not fut.done():
                    fut.set_result(None)
            while self._timers and self._timers[0][0] <= self.now():
                _d, _s, timer = heapq.heappop(self._timers)
                timer.fire()
            await self.settle()
        if target > self.now():
            self.clock.advance(target - self.now())
        await self.settle()


class VirtualTimer:
    def __init__(self, fn: Callable[[], None]) -> None:
        self.fn = fn
        self.cancelled = False
        self.fired = False

    def cancel(self) -> None:
        self.cancelled = True

    def fire(self) -> None:
        if self.cancelled or self.fired:
            return
        self.fired = True
        self.fn()


# ---------------------------------------------------------------------------- 가짜 frida 객체

@dataclass
class FakeDevice:
    id: str = "R3CN30ABCD"
    name: str = "SM-G991N"
    type: str = "usb"
    callbacks: dict[str, list[Callable[..., Any]]] = field(default_factory=dict, repr=False)


@dataclass
class FakeApplication:
    identifier: str
    name: str
    pid: int
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass
class FakeProcess:
    pid: int
    name: str
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass
class FakeCrash:
    pid: int = DEFAULT_PID
    process_name: str = "com.example.app"
    summary: str = "RASP: instrumentation detected"
    report: str = "crash report body"
    parameters: dict[str, Any] = field(default_factory=dict)


class FakeSession:
    def __init__(self, pid: int) -> None:
        self.pid = pid
        self.is_detached = False
        self.persist_timeout = 0
        self.detached_callbacks: list[Callable[..., Any]] = []
        self.scripts: list["FakeScript"] = []

    def __repr__(self) -> str:
        return f"FakeSession(pid={self.pid})"


class FakeScript:
    def __init__(self, session: FakeSession, name: str, source: str, runtime: str | None) -> None:
        self.session = session
        self.name = name
        self.source = source
        self.runtime = runtime
        self.loaded = False
        self.is_destroyed = False
        self.message_callbacks: list[Callable[..., Any]] = []
        self.log_handler: Callable[..., Any] | None = None
        self.posted: list[tuple[Any, bytes | None]] = []
        self.exports: list[str] = []

    @property
    def script_name(self) -> str:
        base = self.name.rsplit("/", 1)[-1]
        return base[:-3] if base.endswith(".js") else base


class FakeFridaDriver:
    """스크립트형 드라이버 (모듈 독스트링의 단계 문법)."""

    def __init__(self, steps: Iterable[tuple[Any, ...]] = (), *, schedule: Callable[[float, Callable[[], None]], Any] | None = None,
                 sleep: Callable[[float], Any] | None = None, threaded: bool = False, version: str = "17.26.2",
                 compile_errors: dict[str, str] | None = None, compile_unavailable: str | None = None) -> None:
        self.steps = list(steps)
        self.schedule_fn = schedule
        self.sleep_fn = sleep or asyncio.sleep
        self.post_in_callback: list[bool] = []
        self.threaded = threaded
        self._version = version
        self.compile_errors = dict(compile_errors or {})
        self.compile_unavailable = compile_unavailable
        self.calls: list[tuple[Any, ...]] = []
        self.device = FakeDevice()
        self.sessions: list[FakeSession] = []
        self.scripts: dict[str, FakeScript] = {}
        self.posts: list[tuple[str, Any]] = []
        self._in_callback = False
        self._callback_thread: int | None = None
        self._threads: list[threading.Thread] = []
        self._device_steps = [s[1] for s in self.steps if s[0] == "device"]
        self._params_steps = [s[1] for s in self.steps if s[0] == "params"]
        self._apps_steps = [s[1] for s in self.steps if s[0] == "apps"]
        self._attach_steps = [s[1] for s in self.steps if s[0] == "attach"]
        self._spawn_steps = [s[1] for s in self.steps if s[0] == "spawn"]
        self._processes = next((s[1] for s in self.steps if s[0] == "processes"), None)
        self._load_steps: dict[str, list[Any]] = {}
        for s in self.steps:
            if s[0] == "load":
                self._load_steps.setdefault(s[1], []).append(s[2])
        self._messages: dict[str, list[tuple[Any, bytes | None, float]]] = {}
        for s in self.steps:
            if s[0] == "message":
                self._messages.setdefault(s[1], []).append((s[2], s[3] if len(s) > 3 else None, float(s[4]) if len(s) > 4 else 0.0))
        self._detach_steps = [(s[1], s[2] if len(s) > 2 else None, float(s[3]) if len(s) > 3 else 0.0) for s in self.steps if s[0] == "detach"]
        self._lost_steps = [float(s[1]) if len(s) > 1 else 0.0 for s in self.steps if s[0] == "lost"]
        self.app_identifier = "com.example.app"
        self.hangs: list[asyncio.Event] = []
        self.suspended: set[int] = set()            # 기동 뒤 재개·종료되지 않은 pid (기기 쪽 상태)
        self.released_hooks: int | None = 0         # 훅 되돌림 요청의 응답 (None 이면 응답하지 않는다)
        self.busy_hooks = 0                         # 그 응답에서 앱 스레드가 아직 실행 중이라고 알리는 훅 수
        self.spawn_gate: asyncio.Event | None = None    # 지정하면 set() 될 때까지 기기의 기동이 끝나지 않는다

    # ------------------------------------------------------------------ 보조
    def _record(self, *args: Any) -> None:
        self.calls.append(args)

    def _guard(self) -> None:
        if self._in_callback:
            raise AssertionError("드라이버 메서드가 콜백 안에서 호출됨 (교착 위험)")

    def _take(self, steps: list[Any], default: Any) -> Any:
        if not steps:
            return default
        return steps.pop(0) if len(steps) > 1 else steps[0]

    @staticmethod
    def _raise_if_exc(value: Any) -> Any:
        if isinstance(value, BaseException):
            raise value
        return value

    def _schedule(self, delay: float, fn: Callable[[], None]) -> Any:
        if self.schedule_fn is not None:
            return self.schedule_fn(delay, fn)
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            fn()
            return None
        return loop.call_later(delay, fn)

    def _invoke(self, cb: Callable[..., Any], *args: Any) -> None:
        self._in_callback = True
        self._callback_thread = threading.get_ident()
        try:
            cb(*args)
        finally:
            self._in_callback = False

    def _dispatch(self, cb: Callable[..., Any], *args: Any) -> None:
        if not self.threaded:
            self._invoke(cb, *args)
            return
        loop = asyncio.get_running_loop()

        def worker() -> None:
            loop.call_soon_threadsafe(self._invoke, cb, *args)
        t = threading.Thread(target=worker, daemon=True)
        self._threads.append(t)
        t.start()
        t.join(timeout=2)

    def version(self) -> str:
        return self._version

    def calls_named(self, name: str) -> list[tuple[Any, ...]]:
        return [c for c in self.calls if c and c[0] == name]

    def posted_types(self) -> list[str]:
        return [str(m.get("type")) for _n, m in self.posts if isinstance(m, dict)]

    # ------------------------------------------------------------------ 기기
    async def enumerate_devices(self) -> list[Any]:
        self._guard()
        self._record("enumerate_devices")
        return [self.device]

    async def get_device(self, device_id: str, timeout: float) -> Any:
        self._guard()
        self._record("get_device", device_id, timeout)
        return self._raise_if_exc(self._take(self._device_steps, self.device)) or self.device

    async def get_usb_device(self, timeout: float) -> Any:
        self._guard()
        self._record("get_usb_device", timeout)
        return self._raise_if_exc(self._take(self._device_steps, self.device)) or self.device

    async def add_remote_device(self, address: str, token: str | None = None) -> Any:
        self._guard()
        self._record("add_remote_device", address, token)
        return self._raise_if_exc(self._take(self._device_steps, self.device)) or self.device

    async def query_system_parameters(self, dev: Any) -> dict[str, Any]:
        self._guard()
        self._record("query_system_parameters")
        value = self._take(self._params_steps, DEFAULT_PARAMS)
        return dict(self._raise_if_exc(value))

    def _current_pids(self) -> list[int] | None:
        """("apps", …) 단계 값: pid 목록 (빈 목록 = 설치됐지만 미실행), None = 앱 목록에 없음(미설치)."""
        value = self._take(self._apps_steps, [DEFAULT_PID])
        self._raise_if_exc(value)
        if value is None:
            return None
        return [int(p) for p in value]

    async def enumerate_applications(self, dev: Any, identifiers: list[str] | None = None, scope: str | None = None) -> list[Any]:
        self._guard()
        self._record("enumerate_applications", list(identifiers or []), scope)
        pids = self._current_pids()
        ident = (identifiers or [self.app_identifier])[0]
        self.app_identifier = ident
        if pids is None:
            return []
        return [FakeApplication(ident, "Example", pids[0] if pids else 0)]

    async def enumerate_processes(self, dev: Any, scope: str | None = None) -> list[Any]:
        self._guard()
        self._record("enumerate_processes", scope)
        if self._processes is not None:
            self._raise_if_exc(self._processes)
            return [FakeProcess(int(p), str(n)) for p, n in self._processes]
        return [FakeProcess(1, "init"), FakeProcess(DEFAULT_PID, self.app_identifier)]

    async def get_frontmost_application(self, dev: Any) -> Any:
        self._guard()
        return FakeApplication(self.app_identifier, "Example", DEFAULT_PID)

    async def get_process(self, dev, name: str) -> Any:
        self._guard()
        self._record("get_process", name)
        import fnmatch
        procs = await self.enumerate_processes(dev)
        matching = [p for p in procs if fnmatch.fnmatchcase(p.name.lower(), name.lower())]
        if len(matching) == 1:
            return matching[0]
        if len(matching) > 1:
            raise frida_exc("ProcessNotFoundError", "ambiguous name; it matches: " + ", ".join(f"{p.name} (pid: {p.pid})" for p in matching))
        raise frida_exc("ProcessNotFoundError", f"unable to find process with name '{name}'")

    async def attach(self, dev: Any, target: Any, **opts: Any) -> Any:
        self._guard()
        self._record("attach", target, dict(opts))
        value = self._take(self._attach_steps, "ok")
        self._raise_if_exc(value)
        session = FakeSession(int(target) if not isinstance(target, str) else DEFAULT_PID)
        self.sessions.append(session)
        if self._detach_steps:                      # attach 1회당 detach 단계 하나를 소모한다
            reason, crash, delay = self._detach_steps.pop(0)
            self._schedule(delay, lambda s=session, r=reason, c=crash: self.fire_detached(s, r, c))
        if self._lost_steps:
            delay = self._lost_steps.pop(0)
            self._schedule(delay, self.fire_lost)
        return session

    async def spawn(self, dev: Any, program: str, **aux: Any) -> int:
        self._guard()
        self._record("spawn", program, dict(aux))
        value = self._take(self._spawn_steps, DEFAULT_PID + 1)

        async def on_device() -> int:
            if self.spawn_gate is not None:
                await self.spawn_gate.wait()
            pid = int(self._raise_if_exc(value))
            self.suspended.add(pid)
            return pid
        # 실제 frida-server 는 호스트가 요청을 취소해도 기동을 끝까지 처리하고 앱을 정지 상태로 둔다
        return await asyncio.shield(asyncio.ensure_future(on_device()))

    async def resume(self, dev: Any, pid: int) -> None:
        self._guard()
        self._record("resume", pid)
        self.suspended.discard(pid)

    async def kill(self, dev: Any, pid: int) -> None:
        self._guard()
        self._record("kill", pid)
        self.suspended.discard(pid)

    # ------------------------------------------------------------------ 세션·스크립트
    async def detach(self, session: Any) -> None:
        self._guard()
        self._record("detach", session.pid)
        session.is_detached = True
        for script in session.scripts:
            script.is_destroyed = True

    async def create_script(self, session: Any, source: str, name: str, runtime: str | None = None) -> Any:
        self._guard()
        self._record("create_script", name, len(source), runtime)
        if session.is_detached:
            raise frida_exc("InvalidOperationError", "session is gone")
        base = name.rsplit("/", 1)[-1]
        stem = base[:-3] if base.endswith(".js") else base
        if stem in self.compile_errors:
            raise frida_exc("InvalidArgumentError", self.compile_errors[stem])
        script = FakeScript(session, name, source, runtime)
        session.scripts.append(script)
        self.scripts[stem] = script
        return script

    async def load(self, script: Any) -> None:
        self._guard()
        self._record("load", script.script_name)
        steps = self._load_steps.get(script.script_name)
        value = self._take(steps, "ok") if steps else "ok"
        if value == "hang":
            ev = asyncio.Event()
            self.hangs.append(ev)
            await ev.wait()
            return
        if isinstance(value, tuple) and value and value[0] == "delay":
            await self.sleep_fn(float(value[1]))
            value = "ok"
        self._raise_if_exc(value)
        script.loaded = True
        for payload, data, delay in self._messages.pop(script.script_name, []):      # 메시지 단계는 첫 load 에만 1회 재생
            message = payload if isinstance(payload, dict) and payload.get("type") in ("error", "log", "send") else {"type": "send", "payload": payload}
            self._schedule(delay, lambda s=script, m=message, d=data: self.fire_message(s, m, d))

    async def unload(self, script: Any) -> None:
        self._guard()
        self._record("unload", script.script_name)
        if script.is_destroyed:
            raise frida_exc("InvalidOperationError", "script has been destroyed")
        script.loaded = False
        script.is_destroyed = True

    def post(self, script: Any, message: Any, data: bytes | None = None) -> None:
        self._record("post", script.script_name, message if not isinstance(message, dict) else {k: v for k, v in message.items() if k != "source"})
        self.posts.append((script.script_name, message))
        self.post_in_callback.append(self._in_callback)
        script.posted.append((message, data))
        if isinstance(message, dict) and message.get("type") == RELEASE_HOOKS_TYPE and self.released_hooks is not None:
            self.fire_message(script, {"type": "send", "payload": {"type": HOOKS_RELEASED_TYPE, "count": self.released_hooks, "busy": self.busy_hooks}}, None)

    async def rpc(self, script: Any, name: str, *args: Any) -> Any:
        self._guard()
        self._record("rpc", script.script_name, name, args)
        return None

    async def list_exports(self, script: Any) -> list[str]:
        self._guard()
        return list(script.exports)

    def on_message(self, script: Any, cb: Callable[[dict[str, Any], bytes | None], None]) -> None:
        script.message_callbacks.append(cb)

    def on_log(self, script: Any, cb: Callable[[str, str], None]) -> None:
        script.log_handler = cb

    def on_detached(self, session: Any, cb: Callable[[str, Any], None]) -> None:
        session.detached_callbacks.append(cb)

    def on_device_lost(self, dev: Any, cb: Callable[[], None]) -> None:
        self.device.callbacks.setdefault("lost", []).append(cb)

    def on_process_crashed(self, dev: Any, cb: Callable[[Any], None]) -> None:
        self.device.callbacks.setdefault("process-crashed", []).append(cb)

    def compile_check_sync(self, source: str, name: str) -> str | None:
        if self.compile_unavailable:
            from xraygun.hooks.driver import FridaUnavailable
            raise FridaUnavailable(self.compile_unavailable)
        stem = name[:-3] if name.endswith(".js") else name
        return self.compile_errors.get(stem)

    async def compile_check(self, source: str, name: str) -> str | None:
        return self.compile_check_sync(source, name)

    # ------------------------------------------------------------------ 테스트가 직접 쏘는 이벤트
    def fire_message(self, script: Any, message: dict[str, Any], data: bytes | None = None) -> None:
        if not script.loaded or script.is_destroyed:
            return
        for cb in list(script.message_callbacks):
            self._dispatch(cb, message, data)

    def fire_log(self, script: Any, level: str, text: str) -> None:
        if script.log_handler is not None:
            self._dispatch(script.log_handler, level, text)

    def fire_detached(self, session: Any, reason: str = "process-terminated", crash: Any = None) -> None:
        if session.is_detached:
            return
        session.is_detached = True
        for script in session.scripts:
            script.is_destroyed = True
        for cb in list(session.detached_callbacks):
            self._dispatch(cb, reason, crash)

    def fire_lost(self) -> None:
        for cb in list(self.device.callbacks.get("lost", [])):
            self._dispatch(cb)

    def fire_crash(self, crash: Any) -> None:
        for cb in list(self.device.callbacks.get("process-crashed", [])):
            self._dispatch(cb, crash)

    def release_hangs(self) -> None:
        for ev in self.hangs:
            ev.set()


# ---------------------------------------------------------------------------- 엔진 브리지 가짜

class FakeEngineBridge:
    """EngineBridge 표면 (§4.9) 기록용 가짜. items 는 {id: CheckItem 또는 사전}, states 는 {id: 상태 객체(locked/status)}."""

    def __init__(self, items: dict[str, Any] | None = None, *, platform: str = "android", target: Any = None, evidence_dir: str | None = None,
                 device_connected: bool = True, states: dict[str, Any] | None = None, state_path: Any = None) -> None:
        self.items = dict(items or {})
        self._states = dict(states or {})
        self.platform = platform
        self.target = target
        self.evidence_dir = evidence_dir
        self.state_path = state_path
        self.device_connected = device_connected
        self.logs: list[tuple[str, str, str | None, str | None]] = []
        self.published: list[dict[str, Any]] = []
        self.triggers: list[tuple[str, set[str], str]] = []
        self.reachable_changes: list[bool] = []
        self.locked: set[str] = set()
        self.na: set[str] = set()
        self.bypass: list[str] = []

    @property
    def loop(self) -> asyncio.AbstractEventLoop | None:
        try:
            return asyncio.get_running_loop()
        except RuntimeError:
            return None

    @property
    def states(self) -> MappingProxyType:
        return MappingProxyType(self._states)

    async def log(self, msg: str, level: str = "info", item_id: str | None = None, category: str | None = None) -> None:
        self.logs.append((level, msg, item_id, category))

    async def publish(self, event: dict[str, Any]) -> None:
        self.published.append(event)

    def trigger_checks(self, item_id: str, names: Iterable[str], by: str = "hook") -> None:
        self.triggers.append((item_id, set(names), by))

    def hooks_reachable_changed(self, reachable: bool) -> None:
        self.reachable_changes.append(bool(reachable))

    def is_locked(self, item_id: str) -> bool:
        return item_id in self.locked

    def item_status(self, item_id: str) -> str:
        if item_id in self.na:
            return "na"
        st = self._states.get(item_id)
        status = getattr(st, "status", None) if st is not None else None
        return getattr(status, "value", status) or ("pending" if item_id in self.items else "")

    def run_in_thread(self, fn: Any, *args: Any) -> Any:
        return asyncio.to_thread(fn, *args)

    def _specs(self, prefix: str) -> dict[str, list[Any]]:
        out: dict[str, list[Any]] = {}
        for iid, item in self.items.items():
            checks = item.get("checks", []) if isinstance(item, dict) else getattr(item, "checks", [])
            specs = [s for s in checks if str(s.get("name") if isinstance(s, dict) else getattr(s, "name", "")).startswith(prefix)]
            if specs:
                out[iid] = specs
        return out

    def hook_specs(self) -> dict[str, list[Any]]:
        return self._specs("hook.")

    def flow_specs(self) -> dict[str, list[Any]]:
        return self._specs("flow.")

    def active_bypass(self) -> list[str]:
        return list(self.bypass)

    def ca_trust(self) -> str:
        return "unknown"

    def hook_session_id(self) -> str | None:
        return None

    def hook_skew_ms(self) -> int | None:
        return None

    def log_messages(self, level: str | None = None) -> list[str]:
        return [m for lv, m, _i, _c in self.logs if level is None or lv == level]

    def events_of(self, type_: str) -> list[dict[str, Any]]:
        return [e for e in self.published if e.get("type") == type_]


__all__ = ["FRIDA_EXCEPTION_NAMES", "EXCEPTIONS", "frida_exc", "VirtualTime", "VirtualTimer", "FakeDevice", "FakeApplication",
           "FakeProcess", "FakeCrash", "FakeSession", "FakeScript", "FakeFridaDriver", "FakeEngineBridge", "DEFAULT_PARAMS", "DEFAULT_PID"]
