"""외부 도구 실행(xraygun.proc): 결과·예외가 subprocess.run 과 같은지, 파이프를 물려받은 프로세스가 남아도 돌아오는지."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time

import pytest

from xraygun import proc
from xraygun.proc import run_captured

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="핸들 상속은 Windows 동작")
# 출력 파이프를 물려받아 도구보다 오래 사는 프로세스를 띄우는 도구 (frida 보조 프로세스와 adb 호출이 겹친 상황)
LEAKY_TOOL = ("import subprocess, sys\n"
              "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
              "print(p.pid, 'device', flush=True)\n")


def python(code: str) -> list[str]:
    return [sys.executable, "-c", code]


def test_text_and_binary_output_match_subprocess_run():
    code = "import sys; sys.stdout.buffer.write('비밀번호\\r\\n둘째'.encode()); sys.stderr.write('경고'.encode().decode('latin-1')); sys.exit(3)"
    text = run_captured(python(code), timeout=30, encoding="utf-8", errors="replace")
    assert (text.stdout, text.returncode) == ("비밀번호\n둘째", 3) and isinstance(text.stderr, str) and text.stderr
    assert run_captured(python(code), timeout=30).stdout == "비밀번호\r\n둘째".encode()


def test_large_output_is_complete():
    out = run_captured(python("import sys; sys.stdout.buffer.write(b'x' * 3_000_000); sys.stderr.write('y' * 200_000)"), timeout=60)
    assert len(out.stdout) == 3_000_000 and len(out.stderr) == 200_000


def test_timeout_kills_the_tool_and_keeps_partial_output():
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired) as caught:
        run_captured(python("import time; print('먼저', flush=True); time.sleep(60)"), timeout=3, encoding="utf-8", errors="replace")
    assert time.monotonic() - started < 20
    assert caught.value.timeout == 3 and caught.value.stdout


def test_missing_tool_raises_oserror():
    with pytest.raises(OSError):
        run_captured(["xraygun-no-such-tool"], timeout=5)


@windows_only
def test_output_returns_while_another_process_still_holds_the_pipe(monkeypatch):
    """파이프를 쥔 프로세스가 남아도 도구가 끝나면 출력 전체를 돌려주고, 남은 읽기 스레드는 프로그램 종료를 막지 않는다."""
    monkeypatch.setattr(proc, "PIPE_DRAIN_SECONDS", 0.5)
    before = set(threading.enumerate())
    started = time.monotonic()
    out = run_captured(python(LEAKY_TOOL), timeout=30, encoding="utf-8", errors="replace")
    holder = int(out.stdout.split()[0])
    try:
        assert out.returncode == 0 and out.stdout.split()[1] == "device"
        assert time.monotonic() - started < 20
        left = set(threading.enumerate()) - before
        assert left and all(t.daemon for t in left)
    finally:
        os.kill(holder, signal.SIGTERM)
