"""외부 도구(adb, libimobiledevice 등) 실행: 출력 수집과 시간 제한."""
from __future__ import annotations

import subprocess
import sys
import threading
import time
from typing import IO, Any

# 프로세스가 끝난 뒤에도 파이프가 닫히지 않을 때, 새 출력이 없으면 수집을 마치기까지 기다리는 시간(초)
PIPE_DRAIN_SECONDS = 2.0


def run_captured(cmd: list[str], *, timeout: float, encoding: str | None = None, errors: str | None = None) -> subprocess.CompletedProcess[Any]:
    """`subprocess.run(cmd, capture_output=True)` 와 같은 결과·예외. encoding 을 주면 텍스트, 없으면 바이트.

    Windows 에서는 도구가 끝난 시점을 기준으로 돌아온다: 같은 순간에 frida 보조 프로세스나 도구의 상주 프로세스가 기동되면 출력 파이프를
    물려받아 계속 열어 두고, subprocess.run 은 시간 초과 뒤에도 파이프가 닫힐 때까지 기다려 호출 스레드와 서버 종료가 멈춘다 (실기기 확인).
    끝난 도구의 출력은 이미 파이프에 있으므로 남은 출력을 읽고 돌아온다."""
    if sys.platform != "win32":
        return subprocess.run(cmd, capture_output=True, timeout=timeout, encoding=encoding, errors=errors)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    outputs = (bytearray(), bytearray())
    readers = [threading.Thread(target=_read_into, args=(stream, out), daemon=True) for stream, out in zip((proc.stdout, proc.stderr), outputs)]
    for reader in readers:
        reader.start()
    timed_out = False
    try:
        proc.wait(timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
    finally:
        if proc.returncode is None:              # 시간 초과 또는 Ctrl-C
            proc.kill()
            proc.wait()
    size = -1
    while any(reader.is_alive() for reader in readers) and size != sum(map(len, outputs)):
        size = sum(map(len, outputs))
        until = time.monotonic() + PIPE_DRAIN_SECONDS
        for reader in readers:
            reader.join(max(0.0, until - time.monotonic()))
    stdout, stderr = (_decode(bytes(out), encoding, errors) for out in outputs)
    if timed_out:
        raise subprocess.TimeoutExpired(cmd, timeout, output=stdout, stderr=stderr)
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)


def _read_into(stream: IO[bytes] | None, out: bytearray) -> None:
    """파이프가 닫힐 때까지 읽는다. 다른 프로세스가 파이프를 쥐고 있으면 이 스레드만 남는다 (daemon: 프로그램 종료를 막지 않음)."""
    if stream is None:
        return
    with stream:
        while chunk := stream.read(65536):
            out.extend(chunk)


def _decode(data: bytes, encoding: str | None, errors: str | None) -> Any:
    if encoding is None:
        return data
    return data.decode(encoding, errors or "strict").replace("\r\n", "\n").replace("\r", "\n")      # subprocess 텍스트 모드와 같은 줄바꿈
