"""앱 프로세스에 읽기 전용 스크립트(agent.js)를 넣고 rpc 로 부르는 Frida 세션.

후킹 서비스(hooks.HookService)와 따로 부착하므로 `xraygun serve` 가 같은 앱에 부착된 상태에서도 쓸 수 있다. 훅을 걸지 않아 분리할 때 앱에 남는 것이 없다.
"""
from __future__ import annotations

import asyncio
from importlib import resources
from types import SimpleNamespace
from typing import Any

from ..hooks.bridges import assemble_source, script_resource_name
from ..hooks.driver import FridaDriver, FridaUnavailable, RealFridaDriver, exception_name
from ..hooks.service import JAILED_TEXT, connection_lost, diagnose
from .store import MIB, DumpError

READ_CHUNK = 8 * MIB                    # rpc 응답 한 번의 크기
RPC_TIMEOUT = 180.0                     # rpc 한 번의 시간 상한(초). 메모리 전체 검색이 가장 오래 걸린다


def agent_source(bridges: tuple[str, ...] = ()) -> str:
    source = (resources.files("xraygun") / "dump" / "agent.js").read_text(encoding="utf-8")
    meta = SimpleNamespace(bridges=list(bridges) or "none", platforms=["ios" if bridges else "android"])
    return assemble_source(meta, source, None, {}, bridge_mode="prepend", prelude="")[0]


class AppProcess:
    """부착한 앱 프로세스. `async with AppProcess(...) as app:` 로 쓰며 끝나면 스크립트를 내리고 분리한다."""

    def __init__(self, target: Any, hooks: Any, *, process: str | None = None, own: bool = False, user: int | None = None,
                 bridges: tuple[str, ...] = (), driver: FridaDriver | None = None, rpc_timeout: float = RPC_TIMEOUT) -> None:
        self.target, self.hooks = target, hooks
        extra = getattr(target, "extra", None)
        self._configured = (extra.get("process") if isinstance(extra, dict) else None) or None
        self.process = process or self._configured          # 지정한 프로세스 (없으면 메인)
        self.own = own                                      # 대상 앱의 프로세스가 아니면 거부
        self.user = user                                    # 점검 대상 Android 사용자 (target.extra.user)
        self.others: list[str] = []                         # 같은 앱의 부착하지 않은 프로세스
        self.bridges = bridges
        self.rpc_timeout = rpc_timeout
        self.driver = driver
        self.pid = 0
        self.info: dict[str, Any] = {}
        self._session: Any = None
        self._script: Any = None
        self._detached: str | None = None

    # ------------------------------------------------------------------ 연결
    async def __aenter__(self) -> "AppProcess":
        try:
            if self.driver is None:
                self.driver = RealFridaDriver()
            attach_timeout = float(getattr(self.hooks, "attach_timeout", 20))
            device = await self._device()
            self.pid = await self._find_pid(device, attach_timeout)
            self._session = await asyncio.wait_for(self.driver.attach(device, self.pid), attach_timeout + 5)
            self.driver.on_detached(self._session, self._on_detached)
            self._script = await self.driver.create_script(self._session, agent_source(self.bridges), script_resource_name("dump"))
            await asyncio.wait_for(self.driver.load(self._script), attach_timeout + 5)
            self.info = dict(await self.call("info"))
            self._check_own()
            self._check_user()
            self.others = await self._other_processes(device, attach_timeout)
        except DumpError:
            await self._close()
            raise
        except asyncio.CancelledError:
            await self._close()
            raise
        except Exception as e:  # noqa: BLE001 - frida 예외는 클래스 이름으로 판별해 진단 문구로 바꾼다
            await self._close()
            raise DumpError(self._diagnose(e)) from e
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self._close()

    async def _close(self) -> None:
        assert self.driver is not None or self._session is None
        script, self._script = self._script, None
        session, self._session = self._session, None
        for step, handle in ((getattr(self.driver, "unload", None), script), (getattr(self.driver, "detach", None), session)):
            if handle is None or self._detached:
                continue
            try:
                await asyncio.wait_for(step(handle), 5)
            except Exception:  # noqa: BLE001 - 이미 끊긴 세션의 정리 실패는 결과에 영향이 없다
                pass

    @property
    def lost(self) -> bool:
        """앱이 종료되거나 연결이 끊겨 더 읽을 수 없는 상태."""
        return self._detached is not None

    def _on_detached(self, reason: str, _crash: Any = None) -> None:
        self._detached = str(reason)

    def _diagnose(self, exc: BaseException) -> str:
        if isinstance(exc, FridaUnavailable):
            return f"frida 패키지 사용 불가 ({exc.reason}) → x-raygun 폴더에서 pip install -e '.[hooks]'"
        if self._detached or connection_lost(exc):
            return f"frida 연결 끊김 ({self._detached or exception_name(exc)}) → USB 연결·frida-server·앱 상태 확인 후 재시도"
        return diagnose(exc, device_id=getattr(self.hooks, "remote", None) or getattr(self.target, "device", None), package=self.target.package,
                        host_version=self.driver.version() if self.driver is not None else None,
                        attach_timeout=getattr(self.hooks, "attach_timeout", 20)) or f"{type(exc).__name__}: {exc}"

    async def _device(self) -> Any:
        assert self.driver is not None
        timeout = float(getattr(self.hooks, "device_timeout", 10))
        remote, wanted = getattr(self.hooks, "remote", None), getattr(self.target, "device", None)
        if remote:
            device = await asyncio.wait_for(self.driver.add_remote_device(remote, getattr(self.hooks, "remote_token", None)), timeout + 5)
        elif wanted:
            device = await asyncio.wait_for(self.driver.get_device(str(wanted), timeout), timeout + 5)
        else:
            devices = await asyncio.wait_for(self.driver.enumerate_devices(), timeout + 5)
            if sum(1 for d in devices if str(getattr(d, "type", "")) == "usb") > 1:
                raise DumpError("USB 기기 2대 이상 → target.device 에 adb 시리얼 또는 UDID 지정")
            device = await asyncio.wait_for(self.driver.get_usb_device(timeout), timeout + 5)
        params = await asyncio.wait_for(self.driver.query_system_parameters(device), timeout + 5)
        os_id = str((params.get("os") or {}).get("id") or "").lower() if isinstance(params.get("os"), dict) else ""
        if os_id in ("android", "ios") and os_id != self.target.platform:
            raise DumpError(f"대상 플랫폼 불일치: 기기 OS {os_id} ≠ target.platform {self.target.platform}")
        if params.get("access") == "jailed":
            raise DumpError(JAILED_TEXT)
        return device

    async def _find_pid(self, device: Any, timeout: float) -> int:
        """부착할 pid: --process(이름 또는 pid) → target.extra.process → 대상 패키지의 메인 프로세스."""
        assert self.driver is not None
        if self.process is not None:
            if str(self.process).strip().isdigit():
                return int(str(self.process).strip())
            return int((await asyncio.wait_for(self.driver.get_process(device, str(self.process)), timeout)).pid)
        apps = await asyncio.wait_for(self.driver.enumerate_applications(device, [self.target.package], "minimal"), timeout)
        app = next((a for a in apps if str(getattr(a, "identifier", "")) == self.target.package), None)
        if app is None:
            raise DumpError(f"대상 앱 미설치 ({self.target.package}) → target.package 확인")
        if not getattr(app, "pid", 0):
            raise DumpError(f"대상 앱 미실행 ({self.target.package}) → 앱 실행 후 재시도")
        return int(app.pid)

    def _check_own(self) -> None:
        """pid 로 지정한 프로세스는 부착한 뒤에야 이름을 알 수 있다."""
        name, package = str(self.info.get("name") or ""), self.target.package
        if self.own and self.process is not None and name != package and not name.startswith(package + ":") and name != self._configured:
            raise DumpError(f"대상 앱의 프로세스가 아님 (pid {self.pid}: {name or '이름 미상'}) → {package} 의 프로세스 지정")

    def _check_user(self) -> None:
        """업무 프로필·보안 폴더에도 설치된 앱: Frida 가 알려 준 pid 가 점검 대상 사용자의 프로세스인지 확인한다."""
        uid = self.info.get("uid")
        if uid is None:
            return
        self.info["user"] = int(uid) // 100000
        if self.process is None and self.user is not None and self.info["user"] != self.user:
            raise DumpError(f"부착한 프로세스의 사용자 {self.info['user']} ≠ target.extra.user {self.user} → 대상 사용자의 앱을 실행하고 --process 에 pid 지정")

    async def _other_processes(self, device: Any, timeout: float) -> list[str]:
        """같은 앱의 다른 프로세스(`com.app:push`). 조회하지 못하면 빈 목록 (덤프는 계속)."""
        assert self.driver is not None
        try:
            processes = await asyncio.wait_for(self.driver.enumerate_processes(device, "minimal"), timeout)
        except Exception:  # noqa: BLE001
            return []
        names = {(int(getattr(p, "pid", 0) or 0), str(getattr(p, "name", ""))) for p in processes}
        prefix = self.target.package + ":"
        attached = str(self.info.get("name") or "")
        others = {name for pid, name in names if name.startswith(prefix) and pid != self.pid}
        if attached.startswith(prefix):                     # 보조 프로세스에 부착: 메인 프로세스도 이 덤프에 없음
            others.add(self.target.package)
        return sorted(others)

    # ------------------------------------------------------------------ rpc
    async def call(self, name: str, *args: Any) -> Any:
        """agent.js 의 rpc 호출. 앱 종료·연결 끊김·시간 초과·스크립트 오류는 DumpError 로 알린다."""
        assert self.driver is not None
        try:
            return await asyncio.wait_for(self.driver.rpc(self._script, name, *args), self.rpc_timeout)
        except asyncio.TimeoutError as e:
            raise DumpError(f"앱 프로세스 응답 시간 초과 ({name}, {self.rpc_timeout:.0f}초) → 앱 상태 확인 후 재시도") from e
        except Exception as e:  # noqa: BLE001
            if self._detached or exception_name(e) in ("InvalidOperationError", "TransportError"):
                self._detached = self._detached or exception_name(e)
                raise DumpError(f"앱 프로세스 연결 끊김 ({self._detached}) → 앱 재실행 후 재시도") from e
            first = str(e).splitlines()[0][:200] if str(e) else ""
            raise DumpError(f"덤프 스크립트 오류 ({name}): {first or type(e).__name__}") from e

    async def read(self, address: int, size: int) -> tuple[bytes, int]:
        """메모리 [address, address + size) 를 읽는다. 반환: (내용, 읽지 못해 0 으로 채운 바이트 수)."""
        out, missing = bytearray(), 0
        while len(out) < size:
            length = min(READ_CHUNK, size - len(out))
            meta, data = await self.call("read", hex(address + len(out)), length)
            if len(data) != length:
                raise DumpError(f"메모리 읽기 크기 불일치 (요청 {length}, 응답 {len(data)})")
            missing += sum(int(n) for _offset, n in meta["missing"])
            out += data
        return bytes(out), missing

    async def read_file(self, path: str) -> tuple[bytes, int]:
        """앱 프로세스 권한으로 기기 파일을 읽는다. 반환: (내용, 받지 못한 끝부분의 바이트 수)."""
        size = int(await self.call("file_size", path))
        out = bytearray()
        while len(out) < size:
            data = await self.call("file_read", path, len(out), min(READ_CHUNK, size - len(out)))
            if not data:                                 # 읽는 동안 파일이 줄었거나 읽기가 거부됨
                break
            out += data
        return bytes(out), max(0, size - len(out))


__all__ = ["AppProcess", "READ_CHUNK", "RPC_TIMEOUT", "agent_source"]
