"""DemoFrida (DESIGN §5.7): 기기·frida-server 없이 HookService 를 돌리는 순수 파이썬 드라이버와 팩토리.

DemoFridaDriver 는 FridaDriver 프로토콜을 구현한다. 기기 demo(Demo Pixel 7 / Demo iPhone 12), 앱 com.example.demoapp(pid 4242,
spawn 시 4243), load() 는 xraygun/demo/hooks/<platform>/<script>.jsonl 고정 파일을 재생한다 (한 줄 = {"t": 초, "message": {...},
"data": base64|null} 또는 {"t": 초, "detach": "process-terminated", "crash": {...}}). 재생은 schedule(delay, fn) 으로 예약하며 기본값은
이벤트 루프의 call_later (실시간), 테스트에서는 가상 시간 스케줄러를 넣는다. 20초 에포크마다 같은 파일을 새 ts 로 반복해 카운터가
늘고, 에포크 t % 3 == 2 에서는 trust_eval_android 에 accept-all 관측이 추가된다. hook_detection_probe_* 는 로드 3초 뒤 크래시
요약과 함께 process-terminated 분리를 내어 재부착 경로를 연습시킨다. 고정 파일이 없으면 1회 기록하고 hello 만 보낸다.

예외 대역은 frida 와 같은 이름(ProcessNotFoundError 등)으로 정의한다 (서비스는 클래스 이름으로 판별).
"""
from __future__ import annotations

import base64
import fnmatch
import importlib.util
import json
import random
import shutil
import time
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any, Callable

from .bridges import HOOKS_RELEASED_TYPE, LOAD_BRIDGE_TYPE, RELEASE_HOOKS_TYPE
from .service import HookService

DEMO_PACKAGE = "com.example.demoapp"
DEMO_PID = 4242
DEMO_SPAWN_PID = 4243
EPOCH_SECONDS = 20.0
PROBE_DETACH_SECONDS = 3.0
BROKEN_DEMO = "invalid-demo-message"        # 고정 파일마다 하나씩 있는, 필수 필드가 빠진 메시지의 표지
PROBE_CRASH_SUMMARY = "demo RASP: hook detected"
DEMO_DEVICE_NAMES = {"android": "Demo Pixel 7 (rooted)", "ios": "Demo iPhone 12 (jailbroken)"}
DEMO_PARAMS = {
    "android": {"os": {"id": "android", "name": "Android", "version": "13"}, "api-level": 33, "arch": "arm64", "access": "full",
                "platform": "linux"},
    # 운영체제 버전은 checks.demo 의 속성, checks.ios.DemoIos 의 ProductVersion 과 같은 값 (시연 기기 하나의 두 뷰: ios.screenshot 가 쓰는 16 이하 범위)
    "ios": {"os": {"id": "ios", "name": "iOS", "version": "16.7.10"}, "arch": "arm64", "access": "full", "platform": "darwin"},
}
CUSTOM_DEMO_SCRIPT = "custom_demo.js"


# ---------------------------------------------------------------------------- frida 예외 대역 (같은 이름)
class ServerNotRunningError(Exception):
    """frida.ServerNotRunningError 대역 (시연 드라이버)."""


class ProtocolError(Exception):
    """frida.ProtocolError 대역 (시연 드라이버)."""


class ProcessNotFoundError(Exception):
    """frida.ProcessNotFoundError 대역 (시연 드라이버)."""


class InvalidArgumentError(Exception):
    """frida.InvalidArgumentError 대역 (시연 드라이버)."""


class TimedOutError(Exception):
    """frida.TimedOutError 대역 (시연 드라이버)."""


class NotSupportedError(Exception):
    """frida.NotSupportedError 대역 (시연 드라이버)."""


class PermissionDeniedError(Exception):
    """frida.PermissionDeniedError 대역 (시연 드라이버)."""


class InvalidOperationError(Exception):
    """frida.InvalidOperationError 대역 (시연 드라이버)."""


class ExecutableNotFoundError(Exception):
    """frida.ExecutableNotFoundError 대역 (시연 드라이버)."""


class TransportError(Exception):
    """frida.TransportError 대역 (시연 드라이버)."""


@dataclass
class DemoDevice:
    id: str = "demo"
    name: str = DEMO_DEVICE_NAMES["android"]
    type: str = "usb"
    callbacks: dict[str, list[Callable[..., Any]]] = field(default_factory=dict, repr=False)


@dataclass
class DemoApplication:
    identifier: str
    name: str
    pid: int
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass
class DemoProcess:
    pid: int
    name: str
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass
class DemoCrash:
    pid: int
    process_name: str
    summary: str
    report: str
    parameters: dict[str, Any] = field(default_factory=dict)


class DemoSession:
    def __init__(self, pid: int) -> None:
        self.pid = pid
        self.is_detached = False
        self.persist_timeout = 0
        self.detached_callbacks: list[Callable[..., Any]] = []
        self.scripts: list["DemoScript"] = []

    def __repr__(self) -> str:
        return f"DemoSession(pid={self.pid})"


class DemoScript:
    def __init__(self, session: DemoSession, name: str, source: str) -> None:
        self.session = session
        self.name = name
        self.source = source
        self.loaded = False
        self.is_destroyed = False
        self.message_callbacks: list[Callable[..., Any]] = []
        self.log_handler: Callable[..., Any] | None = None
        self.posted: list[tuple[Any, bytes | None]] = []
        self.timers: list[Any] = []
        self.epoch_started: float = 0.0

    @property
    def script_name(self) -> str:
        base = self.name.rsplit("/", 1)[-1]
        return base[:-3] if base.endswith(".js") else base


def _check_braces(source: str) -> str | None:
    """괄호 균형 검사 (시연용 구문 검사). 문자열·주석을 대강 건너뛴다."""
    depth = 0
    line = 1
    in_str: str | None = None
    i = 0
    while i < len(source):
        ch = source[i]
        if ch == "\n":
            line += 1
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in ("'", '"', "`"):
            in_str = ch
        elif source.startswith("//", i):
            end = source.find("\n", i)
            i = len(source) if end < 0 else end
            continue
        elif source.startswith("/*", i):
            end = source.find("*/", i + 2)
            if end < 0:
                return f"script(line {line}): SyntaxError: unterminated comment"
            line += source[i:end].count("\n")
            i = end + 2
            continue
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return f"script(line {line}): SyntaxError: unexpected token in expression: '}}'"
        i += 1
    if depth != 0:
        return f"script(line {line}): SyntaxError: unexpected end of input"
    return None


def demo_fixtures_dir(platform: str) -> Path | None:
    try:
        root = resources.files("xraygun") / "demo" / "hooks" / platform
        path = Path(str(root))
    except (TypeError, ModuleNotFoundError, OSError):
        return None
    return path if path.is_dir() else None


def demo_custom_script_path() -> Path | None:
    try:
        path = Path(str(resources.files("xraygun") / "demo" / "hooks" / CUSTOM_DEMO_SCRIPT))
    except (TypeError, ModuleNotFoundError, OSError):
        return None
    return path if path.is_file() else None


def copy_demo_custom_script(scripts_dir: str | Path | None) -> Path | None:
    """custom_demo.js 를 프로젝트 hooks/ 디렉터리로 복사 (없거나 내용이 다를 때만, 패키지 디렉터리는 손대지 않음)."""
    source = demo_custom_script_path()
    if source is None or not scripts_dir:
        return None
    target_dir = Path(scripts_dir)
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / CUSTOM_DEMO_SCRIPT
        if not target.is_file() or target.read_bytes() != source.read_bytes():
            shutil.copyfile(source, target)
        return target
    except OSError:
        return None


class DemoFridaDriver:
    """FridaDriver 구현 (시뮬레이션). clock 은 단조 초를 돌려주는 호출 가능 객체, schedule(delay, fn) 은 타이머."""

    def __init__(self, platform: str = "android", seed: int = 1, clock: Callable[[], float] = time.monotonic, *,
                 fixtures_dir: str | Path | None = None, schedule: Callable[[float, Callable[[], None]], Any] | None = None,
                 epoch_seconds: float = EPOCH_SECONDS, log: Callable[[str, str], None] | None = None) -> None:
        self.platform = platform if platform in DEMO_PARAMS else "android"
        self.rng = random.Random(seed)
        self.clock = clock
        self.schedule_fn = schedule
        self.epoch_seconds = float(epoch_seconds)
        self.log = log or (lambda msg, level="info": None)
        self.fixtures_dir = Path(fixtures_dir) if fixtures_dir else demo_fixtures_dir(self.platform)
        self.device = DemoDevice(name=DEMO_DEVICE_NAMES[self.platform])
        self.params = json.loads(json.dumps(DEMO_PARAMS[self.platform]))
        self.started = clock()
        self.app_pid = DEMO_PID
        self.running = True
        self.sessions: list[DemoSession] = []
        self.scripts: dict[str, DemoScript] = {}
        self.calls: list[tuple[Any, ...]] = []
        self.missing_logged: set[str] = set()
        self._broken_sent = False                   # 규약에 어긋난 메시지의 시연은 실행마다 한 번
        self._fixture_cache: dict[str, list[dict[str, Any]] | None] = {}
        self._in_callback = False

    # ------------------------------------------------------------------ 보조
    def version(self) -> str:
        if importlib.util.find_spec("frida") is not None:
            try:
                import frida  # noqa: PLC0415
                return str(frida.__version__)
            except Exception:  # noqa: BLE001
                pass
        return "17.26.2"

    def _tick(self) -> int:
        return int((self.clock() - self.started) // self.epoch_seconds)

    def _schedule(self, delay: float, fn: Callable[[], None]) -> Any:
        if self.schedule_fn is not None:
            return self.schedule_fn(delay, fn)
        import asyncio  # noqa: PLC0415
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            fn()
            return None
        return loop.call_later(delay, fn)

    def _record(self, *args: Any) -> None:
        self.calls.append(args)

    # ------------------------------------------------------------------ 기기
    async def enumerate_devices(self) -> list[Any]:
        self._record("enumerate_devices")
        return [self.device]

    async def get_device(self, device_id: str, timeout: float) -> Any:
        self._record("get_device", device_id)
        if device_id in ("demo", self.device.id):
            return self.device
        raise InvalidArgumentError("device not found")

    async def get_usb_device(self, timeout: float) -> Any:
        self._record("get_usb_device")
        return self.device

    async def add_remote_device(self, address: str, token: str | None = None) -> Any:
        self._record("add_remote_device", address)
        raise ServerNotRunningError("unable to connect to remote frida-server")

    async def query_system_parameters(self, dev: Any) -> dict[str, Any]:
        self._record("query_system_parameters")
        return json.loads(json.dumps(self.params))

    def _apps(self) -> list[DemoApplication]:
        return [DemoApplication(DEMO_PACKAGE, "Demo App", self.app_pid if self.running else 0)]

    def _procs(self) -> list[DemoProcess]:
        procs = [DemoProcess(1, "init"), DemoProcess(812, "system_server" if self.platform == "android" else "launchd")]
        if self.running:
            procs.append(DemoProcess(self.app_pid, DEMO_PACKAGE))
        return procs

    async def enumerate_applications(self, dev: Any, identifiers: list[str] | None = None, scope: str | None = None) -> list[Any]:
        self._record("enumerate_applications", list(identifiers or []))
        apps = self._apps()
        if identifiers:
            apps = [a for a in apps if a.identifier in identifiers]
        return apps

    async def enumerate_processes(self, dev: Any, scope: str | None = None) -> list[Any]:
        self._record("enumerate_processes")
        return self._procs()

    async def get_frontmost_application(self, dev: Any) -> Any:
        return self._apps()[0]

    async def get_process(self, dev: Any, name: str) -> Any:
        matching = [p for p in self._procs() if fnmatch.fnmatchcase(p.name.lower(), name.lower())]
        if len(matching) == 1:
            return matching[0]
        if len(matching) > 1:
            raise ProcessNotFoundError("ambiguous name; it matches: " + ", ".join(f"{p.name} (pid: {p.pid})" for p in matching))
        raise ProcessNotFoundError(f"unable to find process with name '{name}'")

    async def attach(self, dev: Any, target: Any, **opts: Any) -> Any:
        self._record("attach", target)
        if isinstance(target, str):
            proc = await self.get_process(dev, target)
            target = proc.pid
        if not self.running or int(target) != self.app_pid:
            raise ProcessNotFoundError(f"unable to find process with pid {target}")
        session = DemoSession(int(target))
        self.sessions.append(session)
        return session

    async def spawn(self, dev: Any, program: str, **aux: Any) -> int:
        self._record("spawn", program, dict(aux))
        if program != DEMO_PACKAGE:
            raise ExecutableNotFoundError(f"unable to find executable at '{program}'")
        self.app_pid = DEMO_SPAWN_PID if self.app_pid < DEMO_SPAWN_PID else self.app_pid + 1
        self.running = True
        return self.app_pid

    async def resume(self, dev: Any, pid: int) -> None:
        self._record("resume", pid)

    async def kill(self, dev: Any, pid: int) -> None:
        self._record("kill", pid)
        self._terminate(pid, "process-terminated", None)

    # ------------------------------------------------------------------ 세션·스크립트
    async def detach(self, session: Any) -> None:
        self._record("detach", session.pid)
        if session.is_detached:
            return
        self._end_session(session, "application-requested", None)

    def _end_session(self, session: DemoSession, reason: str, crash: Any) -> None:
        session.is_detached = True
        for script in session.scripts:
            self._destroy_script(script)
        for cb in list(session.detached_callbacks):
            self._invoke(cb, reason, crash)

    def _destroy_script(self, script: DemoScript) -> None:
        script.loaded = False
        script.is_destroyed = True
        for timer in script.timers:
            cancel = getattr(timer, "cancel", None)
            if callable(cancel):
                cancel()
        script.timers = []

    def _terminate(self, pid: int, reason: str, crash: Any) -> None:
        if pid != self.app_pid:
            return
        self.running = False
        for session in [s for s in self.sessions if s.pid == pid and not s.is_detached]:
            self._end_session(session, reason, crash)
        for cb in self.device.callbacks.get("process-crashed", []) if crash is not None else []:
            self._invoke(cb, crash)
        # 시연: 1초 뒤 앱이 다시 실행된다 (새 pid) → 재부착 경로
        def restart() -> None:
            self.app_pid += 1
            self.running = True
        self._schedule(1.0, restart)

    async def create_script(self, session: Any, source: str, name: str, runtime: str | None = None) -> Any:
        self._record("create_script", name)
        if session.is_detached:
            raise InvalidOperationError("session is gone")
        error = _check_braces(source)
        if error:
            raise InvalidArgumentError(error)
        script = DemoScript(session, name, source)
        session.scripts.append(script)
        self.scripts[script.script_name] = script
        return script

    async def load(self, script: Any) -> None:
        self._record("load", script.script_name)
        if script.is_destroyed:
            raise InvalidOperationError("script has been destroyed")
        script.loaded = True
        script.epoch_started = self.clock()
        self._schedule(0.0, lambda: self._replay(script, first=True))

    async def unload(self, script: Any) -> None:
        self._record("unload", script.script_name)
        if script.is_destroyed:
            raise InvalidOperationError("script has been destroyed")
        self._destroy_script(script)

    def post(self, script: Any, message: Any, data: bytes | None = None) -> None:
        self._record("post", script.script_name, message if not isinstance(message, dict) else {k: v for k, v in message.items() if k != "source"})
        script.posted.append((message, data))
        if isinstance(message, dict) and message.get("type") == RELEASE_HOOKS_TYPE:      # 시연에는 실제 훅이 없다
            self._deliver(script, {"type": "send", "payload": {"type": HOOKS_RELEASED_TYPE, "count": 0}}, None)

    async def rpc(self, script: Any, name: str, *args: Any) -> Any:
        self._record("rpc", script.script_name, name)
        return None

    async def list_exports(self, script: Any) -> list[str]:
        return []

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
        return _check_braces(source)

    async def compile_check(self, source: str, name: str) -> str | None:
        return _check_braces(source)

    # ------------------------------------------------------------------ 재생
    def _invoke(self, cb: Callable[..., Any], *args: Any) -> None:
        self._in_callback = True
        try:
            cb(*args)
        finally:
            self._in_callback = False

    def _deliver(self, script: DemoScript, message: dict[str, Any], data: bytes | None) -> None:
        if not script.loaded or script.is_destroyed:
            return
        for cb in list(script.message_callbacks):
            self._invoke(cb, message, data)

    def _fixture_lines(self, name: str) -> list[dict[str, Any]] | None:
        if name in self._fixture_cache:
            return self._fixture_cache[name]
        lines: list[dict[str, Any]] | None = None
        path = (self.fixtures_dir / f"{name}.jsonl") if self.fixtures_dir else None
        if path is not None and path.is_file():
            lines = []
            try:
                for raw in path.read_text(encoding="utf-8").splitlines():
                    raw = raw.strip()
                    if not raw:
                        continue
                    try:
                        entry = json.loads(raw)
                    except ValueError:
                        continue
                    if isinstance(entry, dict):
                        lines.append(entry)
            except OSError:
                lines = None
        self._fixture_cache[name] = lines
        return lines

    def _hello(self, script: DemoScript) -> dict[str, Any]:
        pid = script.session.pid
        return {"type": "send", "payload": {
            "schema": "xraygun.hook/1", "kind": "hello", "script": script.script_name, "seq": 0, "ts": int(time.time() * 1000), "tid": 1,
            "fridaVersion": self.version(), "runtime": "QJS", "pid": pid, "arch": "arm64",
            "platform": "linux" if self.platform == "android" else "darwin", "deviceNow": int(time.time() * 1000),
            "bridges": {"Java": "served" if self.platform == "android" else "absent", "ObjC": "absent" if self.platform == "android" else "served",
                        "Swift": "absent" if self.platform == "android" else "served"}}}

    def _fresh(self, message: dict[str, Any]) -> dict[str, Any]:
        msg = json.loads(json.dumps(message))
        payload = msg.get("payload")
        if isinstance(payload, dict) and "schema" in payload:
            payload["ts"] = int(time.time() * 1000)
        return msg

    def _replay(self, script: DemoScript, *, first: bool = False) -> None:
        if not script.loaded or script.is_destroyed:
            return
        name = script.script_name
        lines = self._fixture_lines(name)
        if first:
            self._deliver(script, self._hello(script), None)
        if lines is None:
            if name not in self.missing_logged:
                self.missing_logged.add(name)
                self.log(f"데모 후킹 고정 파일 없음: {name}.jsonl → hello 만 재생", "info")
            if name.startswith("hook_detection_probe_"):
                self._schedule_probe_detach(script)
            return
        epoch = self._tick()
        last_t = 0.0
        for entry in lines:
            t = float(entry.get("t") or 0.0)
            last_t = max(last_t, t)
            if "detach" in entry:
                reason = str(entry.get("detach") or "process-terminated")
                crash_info = entry.get("crash") if isinstance(entry.get("crash"), dict) else None
                crash = DemoCrash(script.session.pid, DEMO_PACKAGE, str(crash_info.get("summary") or PROBE_CRASH_SUMMARY),
                                  str(crash_info.get("report") or "")) if crash_info is not None else None
                script.timers.append(self._schedule(t, lambda s=script, r=reason, c=crash: self._terminate(s.session.pid, r, c)))
                continue
            message = entry.get("message")
            if not isinstance(message, dict):
                continue
            payload = message.get("payload")
            if isinstance(payload, dict) and BROKEN_DEMO in (payload.get("args") or ()):
                if self._broken_sent:               # 스크립트마다 되풀이하면 경고가 실행 기록을 덮는다
                    continue
                self._broken_sent = True
            data = None
            raw_data = entry.get("data")
            if isinstance(raw_data, str) and raw_data:
                try:
                    data = base64.b64decode(raw_data)
                except ValueError:
                    data = None
            msg = self._fresh(message)
            script.timers.append(self._schedule(t, lambda s=script, m=msg, d=data: self._deliver(s, m, d)))
        if name == "trust_eval_android" and epoch % 3 == 2:
            extra = {"type": "send", "payload": {
                "schema": "xraygun.hook/1", "kind": "evidence", "script": name, "seq": 0, "ts": 0, "tid": 7,
                "api": "com.example.demoapp.UnsafeTrustManager.checkServerTrusted", "args": ["X509Certificate[1]", "RSA"],
                "ret": "void", "tags": ["trust-eval", "custom-tm", "accept-all"], "test": "MASTG-TEST-0242"}}
            script.timers.append(self._schedule(last_t + 0.5, lambda s=script, m=self._fresh(extra): self._deliver(s, m, None)))
            last_t += 0.5
        if name.startswith("hook_detection_probe_") and not any("detach" in e for e in lines):
            self._schedule_probe_detach(script)
        delay = max(1.0, self.epoch_seconds - last_t)
        script.timers.append(self._schedule(last_t + delay, lambda s=script: self._replay(s)))

    def _schedule_probe_detach(self, script: DemoScript) -> None:
        crash = DemoCrash(script.session.pid, DEMO_PACKAGE, PROBE_CRASH_SUMMARY, "demo RASP report\nhook detected in sensitive API\n")
        script.timers.append(self._schedule(PROBE_DETACH_SECONDS, lambda s=script, c=crash: self._terminate(s.session.pid, "process-terminated", c)))


def DemoFrida(target: Any, config: Any, *, evidence_dir: str | None = None, project_dir: Path | str | None = None,
              clock: Any = None, sleep: Callable[[float], Any] | None = None, schedule: Callable[[float, Callable[[], None]], Any] | None = None,
              seed: int = 1, markers: list[str] | None = None, fixtures_dir: str | Path | None = None,
              driver_clock: Callable[[], float] | None = None, mask_mode: str = "off") -> HookService:
    """HookService(driver=DemoFridaDriver(...)) 팩토리. clock/sleep/schedule 은 HookService 와 드라이버가 함께 쓴다."""
    platform = str(getattr(target, "platform", "android"))
    mono = driver_clock or (clock.monotonic if clock is not None and hasattr(clock, "monotonic") else time.monotonic)
    driver = DemoFridaDriver(platform, seed=seed, clock=mono, fixtures_dir=fixtures_dir, schedule=schedule)
    service = HookService(target, config, driver=driver, evidence_dir=evidence_dir, project_dir=project_dir, clock=clock, sleep=sleep,
                          markers=markers, description="demo(시뮬레이션, Frida)", schedule=schedule, mask_mode=mask_mode)
    driver.log = service._log
    return service


__all__ = ["DEMO_PACKAGE", "DEMO_PID", "DEMO_SPAWN_PID", "EPOCH_SECONDS", "PROBE_DETACH_SECONDS", "PROBE_CRASH_SUMMARY", "DemoDevice",
           "DemoApplication", "DemoProcess", "DemoCrash", "DemoSession", "DemoScript", "DemoFridaDriver", "DemoFrida", "demo_fixtures_dir",
           "demo_custom_script_path", "copy_demo_custom_script", "ServerNotRunningError", "ProtocolError", "ProcessNotFoundError",
           "InvalidArgumentError", "TimedOutError", "NotSupportedError", "PermissionDeniedError", "InvalidOperationError",
           "ExecutableNotFoundError", "TransportError"]
