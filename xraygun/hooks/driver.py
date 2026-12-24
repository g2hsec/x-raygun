"""Frida 드라이버 추상화 (DESIGN §4.2): 서비스는 frida 를 직접 import 하지 않고 FridaDriver 프로토콜만 사용한다.

- RealFridaDriver: frida.aio 위의 얇은 래퍼. frida 패키지가 없으면 생성 시 FridaUnavailable 을 던진다 (모듈 import 는 항상 성공).
  message/log 콜백은 frida.aio 가 루프 스레드로 넘기지만 session detached / device lost / process-crashed 신호는 Frida 스레드에서
  도착하므로 loop.call_soon_threadsafe 로 감싼다. 콜백 안에서는 어떤 Frida 호출도 하지 않는다 (교착, R1 §5.4).
- compile_check: 시스템 세션(frida.attach(0))의 compile_script 로 구문만 검사한다 (실행 없음). 세션은 프로세스당 1개를 지연 생성해
  잠금 아래에서 재사용하며 워커 스레드에서만 호출한다. attach(0) 이 불가한 호스트(Windows 등)에서는 FridaUnavailable 을 던져
  lint 가 정규식 검사로 대체한다.
- DemoFridaDriver(xraygun.hooks.demo) 와 FakeFridaDriver(tests/fakes/hooks_fakes.py) 는 같은 프로토콜을 순수 파이썬으로 구현하고
  frida 와 같은 이름의 예외 대역을 쓴다. 서비스는 예외를 클래스 이름으로 판별한다 (diagnose).
"""
from __future__ import annotations

import asyncio
import importlib
import threading
from typing import Any, Callable, Protocol, runtime_checkable

# frida 예외 클래스 이름 (R1 §3.6). 서비스·가짜 드라이버가 같은 이름을 쓴다.
FRIDA_EXCEPTION_NAMES = (
    "ServerNotRunningError", "ExecutableNotFoundError", "ExecutableNotSupportedError", "ProcessNotFoundError",
    "ProcessNotRespondingError", "InvalidArgumentError", "InvalidOperationError", "PermissionDeniedError",
    "AddressInUseError", "TimedOutError", "NotSupportedError", "ProtocolError", "TransportError",
    "OperationCancelledError",
)

# 세션 분리 사유 (R1 §3.4)
DETACH_REASONS = ("application-requested", "process-replaced", "process-terminated", "connection-terminated", "device-lost")


class FridaUnavailable(RuntimeError):
    """frida 패키지 미설치 또는 사용 불가 (reason 에 원인)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@runtime_checkable
class FridaDriver(Protocol):
    """frida.aio 이름을 그대로 따르는 비동기 드라이버 프로토콜 (§4.2)."""

    def version(self) -> str: ...
    async def enumerate_devices(self) -> list[Any]: ...
    async def get_device(self, device_id: str, timeout: float) -> Any: ...
    async def get_usb_device(self, timeout: float) -> Any: ...
    async def add_remote_device(self, address: str, token: str | None = None) -> Any: ...
    async def query_system_parameters(self, dev: Any) -> dict[str, Any]: ...
    async def enumerate_applications(self, dev: Any, identifiers: list[str] | None = None, scope: str | None = None) -> list[Any]: ...
    async def enumerate_processes(self, dev: Any, scope: str | None = None) -> list[Any]: ...
    async def get_frontmost_application(self, dev: Any) -> Any: ...
    async def get_process(self, dev: Any, name: str) -> Any: ...
    async def attach(self, dev: Any, target: Any, **opts: Any) -> Any: ...
    async def spawn(self, dev: Any, program: str, **aux: Any) -> int: ...
    async def resume(self, dev: Any, pid: int) -> None: ...
    async def kill(self, dev: Any, pid: int) -> None: ...
    async def detach(self, session: Any) -> None: ...
    async def create_script(self, session: Any, source: str, name: str, runtime: str | None = None) -> Any: ...
    async def load(self, script: Any) -> None: ...
    async def unload(self, script: Any) -> None: ...
    def post(self, script: Any, message: Any, data: bytes | None = None) -> None: ...
    async def rpc(self, script: Any, name: str, *args: Any) -> Any: ...
    async def list_exports(self, script: Any) -> list[str]: ...
    def on_message(self, script: Any, cb: Callable[[dict[str, Any], bytes | None], None]) -> None: ...
    def on_log(self, script: Any, cb: Callable[[str, str], None]) -> None: ...
    def on_detached(self, session: Any, cb: Callable[[str, Any], None]) -> None: ...
    def on_device_lost(self, dev: Any, cb: Callable[[], None]) -> None: ...
    def on_process_crashed(self, dev: Any, cb: Callable[[Any], None]) -> None: ...
    async def compile_check(self, source: str, name: str) -> str | None: ...


def exception_name(exc: BaseException) -> str:
    """예외 클래스 이름 (frida.X 와 가짜 대역을 같은 이름으로 판별)."""
    return type(exc).__name__


def _import_frida() -> tuple[Any, Any]:
    try:
        frida = importlib.import_module("frida")
        aio = importlib.import_module("frida.aio")
    except Exception as e:  # noqa: BLE001 - ImportError 외에 네이티브 로드 실패(OSError)도 같은 처리
        raise FridaUnavailable(f"{type(e).__name__}: {e}") from e
    return frida, aio


class RealFridaDriver:
    """frida.aio 래퍼 (§4.2). 생성 시 frida 를 import 하며 실패하면 FridaUnavailable."""

    def __init__(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        self._frida, self._aio = _import_frida()
        self._loop = loop
        self._system_session: Any = None          # frida.attach(0) 시스템 세션 (lint 전용, 지연 생성)
        self._system_lock = threading.Lock()
        self._system_error: str | None = None

    # ------------------------------------------------------------------ 보조
    def version(self) -> str:
        return str(getattr(self._frida, "__version__", "?"))

    def _get_loop(self) -> asyncio.AbstractEventLoop:
        if self._loop is None or self._loop.is_closed():
            self._loop = asyncio.get_running_loop()
        return self._loop

    def _threadsafe(self, cb: Callable[..., None]) -> Callable[..., None]:
        """Frida 스레드에서 오는 신호를 루프로 넘긴다. 루프가 닫혔으면 조용히 버린다."""
        loop = self._get_loop()

        def handler(*args: Any) -> None:
            try:
                loop.call_soon_threadsafe(cb, *args)
            except RuntimeError:
                pass
        return handler

    # ------------------------------------------------------------------ 기기
    async def enumerate_devices(self) -> list[Any]:
        return list(await self._aio.enumerate_devices())

    async def get_device(self, device_id: str, timeout: float) -> Any:
        return await self._aio.get_device(device_id, timeout=timeout)

    async def get_usb_device(self, timeout: float) -> Any:
        return await self._aio.get_usb_device(timeout=timeout)

    async def add_remote_device(self, address: str, token: str | None = None) -> Any:
        manager = self._aio.get_device_manager()
        kwargs: dict[str, Any] = {}
        if token:
            kwargs["token"] = token
        return await manager.add_remote_device(address, **kwargs)

    async def query_system_parameters(self, dev: Any) -> dict[str, Any]:
        return dict(await dev.query_system_parameters())

    async def enumerate_applications(self, dev: Any, identifiers: list[str] | None = None, scope: str | None = None) -> list[Any]:
        kwargs: dict[str, Any] = {}
        if identifiers:
            kwargs["identifiers"] = list(identifiers)
        if scope:
            kwargs["scope"] = scope
        return list(await dev.enumerate_applications(**kwargs))

    async def enumerate_processes(self, dev: Any, scope: str | None = None) -> list[Any]:
        kwargs: dict[str, Any] = {"scope": scope} if scope else {}
        return list(await dev.enumerate_processes(**kwargs))

    async def get_frontmost_application(self, dev: Any) -> Any:
        return await dev.get_frontmost_application()

    async def get_process(self, dev: Any, name: str) -> Any:
        return await dev.get_process(name)

    async def attach(self, dev: Any, target: Any, **opts: Any) -> Any:
        return await dev.attach(target, **opts)

    async def spawn(self, dev: Any, program: str, **aux: Any) -> int:
        return int(await dev.spawn(program, **aux))

    async def resume(self, dev: Any, pid: int) -> None:
        await dev.resume(pid)

    async def kill(self, dev: Any, pid: int) -> None:
        await dev.kill(pid)

    # ------------------------------------------------------------------ 세션·스크립트
    async def detach(self, session: Any) -> None:
        await session.detach()

    async def create_script(self, session: Any, source: str, name: str, runtime: str | None = None) -> Any:
        kwargs: dict[str, Any] = {"name": name}
        if runtime and runtime != "default":
            kwargs["runtime"] = runtime
        return await session.create_script(source, **kwargs)

    async def load(self, script: Any) -> None:
        await script.load()

    async def unload(self, script: Any) -> None:
        await script.unload()

    def post(self, script: Any, message: Any, data: bytes | None = None) -> None:
        script.post(message, data)

    async def rpc(self, script: Any, name: str, *args: Any) -> Any:
        return await getattr(script.exports, name)(*args)

    async def list_exports(self, script: Any) -> list[str]:
        return list(await script.list_exports())

    def on_message(self, script: Any, cb: Callable[[dict[str, Any], bytes | None], None]) -> None:
        script.on("message", cb)          # frida.aio 가 루프 스레드로 전달 (R1 §3.8)

    def on_log(self, script: Any, cb: Callable[[str, str], None]) -> None:
        script.set_log_handler(cb)        # console.* 출력 (루프 스레드)

    def on_detached(self, session: Any, cb: Callable[[str, Any], None]) -> None:
        session.on("detached", self._threadsafe(cb))

    def on_device_lost(self, dev: Any, cb: Callable[[], None]) -> None:
        dev.on("lost", self._threadsafe(cb))

    def on_process_crashed(self, dev: Any, cb: Callable[[Any], None]) -> None:
        dev.on("process-crashed", self._threadsafe(cb))

    # ------------------------------------------------------------------ 구문 검사 (시스템 세션)
    def compile_check_sync(self, source: str, name: str) -> str | None:
        """QuickJS 구문 검사 (실행 없음). 정상이면 None, 구문 오류면 frida 의 메시지('script(line N): SyntaxError: ...').

        워커 스레드에서만 호출한다 (동기 frida API 는 호출 스레드를 블록). attach(0) 이 불가하면 FridaUnavailable.
        """
        with self._system_lock:
            if self._system_error is not None:
                raise FridaUnavailable(self._system_error)
            if self._system_session is None:
                try:
                    self._system_session = self._frida.attach(0)
                except Exception as e:  # noqa: BLE001
                    self._system_error = f"{type(e).__name__}: {e}"
                    raise FridaUnavailable(self._system_error) from e
            try:
                self._system_session.compile_script(source, name=name)
            except Exception as e:  # noqa: BLE001
                if exception_name(e) == "InvalidArgumentError":
                    return str(e)
                if exception_name(e) == "InvalidOperationError":      # 세션 소실 → 다음 호출에서 재생성
                    self._system_session = None
                raise FridaUnavailable(f"{type(e).__name__}: {e}") from e
        return None

    async def compile_check(self, source: str, name: str) -> str | None:
        return await asyncio.to_thread(self.compile_check_sync, source, name)

    def close(self) -> None:
        """시스템 세션 정리 (프로세스 종료 전, 선택)."""
        with self._system_lock:
            session, self._system_session = self._system_session, None
        if session is not None:
            try:
                session.detach()
            except Exception:  # noqa: BLE001
                pass


__all__ = ["FRIDA_EXCEPTION_NAMES", "DETACH_REASONS", "FridaUnavailable", "FridaDriver", "RealFridaDriver", "exception_name"]
