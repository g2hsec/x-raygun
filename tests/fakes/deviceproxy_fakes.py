"""기기 프록시·CA 도우미 시험용 가짜 adb (DESIGN §9.1, D10: tests/fakes/deviceproxy_fakes.py::FakeAdbProxy).

FakeAdbProxy 는 xraygun.checks.adb.Adb 와 같은 백엔드 API(shell, run, exec_out, available, description)를 가진다.
- 응답: 명령 문자열에 키가 부분 문자열로 들어 있으면 그 값을 돌려준다 (선언 순서). 값이 예외면 raise, 호출 가능 객체면 호출 결과.
  shell 은 명령 문자열, run 은 인자를 공백으로 이은 문자열, exec_out 도 인자를 공백으로 이은 문자열과 비교한다.
- 기본 응답: shell 'id -u' 는 uid(기본 2000, 비루트), 그 밖의 shell·run 은 '', exec_out 은 b''.
- 기록: commands (shell 명령 순서), runs (run 인자 목록), exec_calls (exec_out 인자 목록), pushed (adb push 원격 경로 → 로컬 파일 바이트).
xraygun 패키지를 가져오지 않으며 AdbError 는 호출자가 예외 값으로 넣는다.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Iterable

Response = Any  # str | bytes | BaseException | Callable[[Any], Any]


class FakeAdbProxy:
    """부분 문자열 대응 가짜 adb. 예: FakeAdbProxy(shell={"settings get global http_proxy": "null\\n"}, run={"reverse --list": ""})."""

    description = "fake-adb-proxy"

    def __init__(self, shell: dict[str, Response] | Iterable[tuple[str, Response]] | None = None,
                 run: dict[str, Response] | Iterable[tuple[str, Response]] | None = None,
                 exec_out: dict[str, Response] | Iterable[tuple[str, Response]] | None = None, *, uid: int = 2000,
                 serial: str = "FAKE0001", available: tuple[bool, str] = (True, "ok")) -> None:
        self.shell_map = list(shell.items() if isinstance(shell, dict) else (shell or []))
        self.run_map = list(run.items() if isinstance(run, dict) else (run or []))
        self.exec_map = list(exec_out.items() if isinstance(exec_out, dict) else (exec_out or []))
        self.uid = uid
        self.serial = serial
        self._available = available
        self.commands: list[str] = []
        self.timeouts: list[int] = []
        self.runs: list[list[str]] = []
        self.exec_calls: list[list[str]] = []
        self.pushed: dict[str, bytes] = {}

    # ------------------------------------------------------------------ 응답 규칙
    def add_shell(self, key: str, value: Response, *, first: bool = True) -> None:
        """shell 응답 규칙 추가 (first=True 면 기존 규칙보다 먼저 비교)."""
        if first:
            self.shell_map.insert(0, (key, value))
        else:
            self.shell_map.append((key, value))

    @staticmethod
    def _value(value: Response, arg: Any) -> Any:
        if isinstance(value, BaseException):
            raise value
        if callable(value):
            return value(arg)
        return value

    # ------------------------------------------------------------------ 백엔드 API
    def available(self) -> tuple[bool, str]:
        return self._available

    def shell(self, cmd: str, timeout: int = 20) -> str:
        self.commands.append(cmd)
        self.timeouts.append(timeout)
        for key, value in self.shell_map:
            if key in cmd:
                return self._value(value, cmd)
        if cmd.strip() == "id -u":
            return f"{self.uid}\n"
        return ""

    def run(self, args: list[str], timeout: int = 20) -> str:
        args = [str(a) for a in args]
        self.runs.append(args)
        if args[:1] == ["push"] and len(args) >= 3:
            self.pushed[args[2]] = Path(args[1]).read_bytes()
        joined = " ".join(args)
        for key, value in self.run_map:
            if key in joined:
                return self._value(value, args)
        if args[:1] == ["shell"]:
            return self.shell(" ".join(args[1:]), timeout)
        return ""

    def exec_out(self, args: list[str], timeout: int = 60) -> bytes:
        args = [str(a) for a in args]
        self.exec_calls.append(args)
        joined = " ".join(args)
        for key, value in self.exec_map:
            if key in joined:
                return self._value(value, args)
        return b""

    # ------------------------------------------------------------------ 확인 도우미
    def ran(self, fragment: str) -> bool:
        """fragment 를 포함한 shell 명령이 실행되었는지."""
        return any(fragment in c for c in self.commands)

    def index(self, fragment: str) -> int:
        """fragment 를 포함한 첫 shell 명령의 순번 (없으면 -1)."""
        return next((i for i, c in enumerate(self.commands) if fragment in c), -1)

    def run_called(self, *fragments: str) -> bool:
        """모든 fragment 를 포함한 run 호출이 있었는지 (인자 공백 결합 기준)."""
        return any(all(f in " ".join(a) for f in fragments) for a in self.runs)


def responder(mapping: dict[str, Response]) -> Callable[[str], Any]:
    """상태 있는 응답을 만들 때 쓰는 도우미: 명령에 키가 들어 있으면 값(호출 가능 객체면 호출 결과)을, 없으면 ''."""
    def answer(cmd: str) -> Any:
        for key, value in mapping.items():
            if key in cmd:
                return value(cmd) if callable(value) else value
        return ""
    return answer


__all__ = ["FakeAdbProxy", "responder"]
