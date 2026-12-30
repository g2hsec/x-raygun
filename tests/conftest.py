"""시험이 PC 에 꽂힌 실제 기기를 읽지 않게 한다. Engine 은 adb 를 넘기지 않으면 PATH 에서 찾은 adb 로 시작할 때 기기 정보를 읽으므로,
기기 도구가 있는 폴더를 PATH 에서 뺀다. 가짜 도구를 쓰는 시험은 자기 폴더를 PATH 에 직접 넣는다."""
from __future__ import annotations

import os
import shutil
import tempfile

import pytest

for tool in ("adb", "idevice_id", "ideviceinfo", "ideviceinstaller"):
    while found := shutil.which(tool):
        folder = os.path.normcase(os.path.dirname(os.path.abspath(found)))
        rest = [p for p in os.environ["PATH"].split(os.pathsep) if p and os.path.normcase(os.path.abspath(p)) != folder]
        if shutil.which("sh", path=folder) or shutil.which("python3", path=folder) or len(rest) == len(os.environ["PATH"].split(os.pathsep)):
            break                       # /usr/bin 처럼 다른 도구도 있는 폴더는 뺄 수 없음
        os.environ["PATH"] = os.pathsep.join(rest)
os.environ["USBMUXD_SOCKET_ADDRESS"] = "UNIX:/nonexistent/xraygun-tests"       # PC 의 usbmuxd(Apple Mobile Device Service)에 꽂힌 iPhone 도 읽지 않게 한다
os.environ["XRAYGUN_HOME"] = os.path.join(tempfile.gettempdir(), "xraygun-tests-no-home")       # 사용자가 등록한 SSH 계정(~/.xraygun)을 읽거나 바꾸지 않게 한다
os.environ.pop("XRAYGUN_SSH", None)


@pytest.fixture(autouse=True)
def _no_known_values():
    """등록한 시험 값의 목록은 프로세스 하나에 하나이다. 한 시험이 채운 목록이 다음 시험의 판정을 바꾸지 않게 비운다."""
    from xraygun import known

    yield
    known.reset()
