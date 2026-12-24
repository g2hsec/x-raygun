"""xraygun doctor 보조 (DESIGN §3.1/§8.5): probe_frida(target, cfg) → 호스트 frida 버전, 기기 목록·도달성(enumerate_devices /
query_system_parameters), 기기 frida-server 버전(Android adb 경유, 최선 노력), 브리지 번들 해시·버전.

동기 함수이며 frida 동기 API 를 짧은 타임아웃으로만 호출한다 (doctor 는 대화형 명령). frida 가 없으면 installed=False 로 돌려주고
예외를 밖으로 내지 않는다. target.device == "demo" 는 DemoFridaDriver 값으로 답한다.
"""
from __future__ import annotations

import importlib
import re
import shlex
from typing import Any

from .bridges import BridgeBundles

DOCTOR_DEVICE_TIMEOUT = 3
# 운영자가 push 한 이름 그대로(frida-server-17.26.2-android-arm64 등)를 실행해 본다; 어느 것도 실행되지 않으면 ls 결과의 파일명이 남는다 (RD-08)
SERVER_VERSION_CMD = ("for f in /data/local/tmp/frida-server*; do [ -f \"$f\" ] && \"$f\" --version 2>/dev/null && echo \"__xraygun_exec=$f\" && break; done; "
                      "ls /data/local/tmp/frida-server* 2>/dev/null")
EXEC_MARK = "__xraygun_exec="
FILENAME_NOTE = " (파일명 기준, 실행 불가 → 실행 권한·root 확인)"
_VERSION_RX = re.compile(r"\b(\d+\.\d+(?:\.\d+)?)\b")


def _hooks_cfg(cfg: Any) -> Any:
    return getattr(cfg, "hooks", cfg)


def _match_label(host: str | None, server: str | None) -> str:
    if not host or not server:
        return "미확인"
    return "일치" if host == server else "불일치"


def _device_dict(dev: Any) -> dict[str, Any]:
    return {"id": str(getattr(dev, "id", "?")), "name": str(getattr(dev, "name", "?")), "type": str(getattr(dev, "type", "?"))}


def parse_server_version(out: Any) -> tuple[str | None, str | None]:
    """SERVER_VERSION_CMD 출력 → (버전, 출처). 출처 exec = 실행된 바이너리의 --version, filename = 실행 불가로 파일명에서만 읽은 값, None = 미확인."""
    lines = [line.strip() for line in str(out or "").splitlines() if line.strip()]
    for i, line in enumerate(lines):
        if line.startswith(EXEC_MARK):
            for prev in lines[:i][::-1]:
                m = _VERSION_RX.search(prev)
                if m:
                    return m.group(1), "exec"
            break
    for line in lines[::-1]:
        if "frida-server" in line and not line.startswith(EXEC_MARK):
            m = _VERSION_RX.search(line.rsplit("/", 1)[-1])
            if m:
                return m.group(1), "filename"
    return None, None


def _adb_server_version(target: Any) -> tuple[str | None, str | None]:
    """Android: adb 로 /data/local/tmp/frida-server* --version (최선 노력, 실패 시 (None, None)) → (버전, 출처)."""
    if str(getattr(target, "platform", "android")) != "android":
        return None, None
    try:
        from ..checks.demo import make_adb  # noqa: PLC0415
        adb = make_adb(getattr(target, "device", None), evidence_dir=getattr(target, "evidence_dir", None))
        out = adb.shell(SERVER_VERSION_CMD, timeout=5)
    except Exception:  # noqa: BLE001
        return None, None
    return parse_server_version(out)


def probe_frida(target: Any, cfg: Any) -> dict[str, Any]:
    """doctor 행 데이터. 키: installed, host_version, devices, device, device_reachable, access, os, api_level, server_version, match,
    bridges(BridgeBundles.info()), bridges_summary, detail, error."""
    hooks = _hooks_cfg(cfg)
    bundles = BridgeBundles(getattr(hooks, "bridges_dir", None))
    out: dict[str, Any] = {
        "installed": False, "host_version": None, "devices": [], "device": None, "device_reachable": False, "access": None,
        "os": None, "api_level": None, "server_version": None, "server_version_source": None, "match": "미확인", "bridges": bundles.info(),
        "bridges_summary": bundles.summary(), "detail": "", "error": None,
    }
    device_id = getattr(target, "device", None)
    platform = str(getattr(target, "platform", "android"))
    if device_id == "demo":
        from .demo import DemoFridaDriver  # noqa: PLC0415
        drv = DemoFridaDriver(platform)
        host = drv.version()
        out.update({"installed": True, "host_version": host, "devices": [_device_dict(drv.device)], "device": _device_dict(drv.device),
                    "device_reachable": True, "access": drv.params.get("access"), "server_version": host, "server_version_source": "exec",
                    "os": f"{drv.params['os']['name']} {drv.params['os']['version']}", "api_level": drv.params.get("api-level"),
                    "match": _match_label(host, host)})
        out["detail"] = f"기기 demo frida-server {host} / 호스트 {host} ({out['match']})"
        return out
    try:
        frida = importlib.import_module("frida")
    except Exception as e:  # noqa: BLE001
        out["error"] = f"{type(e).__name__}: {e}"
        out["detail"] = "frida 미설치"
        return out
    host = str(getattr(frida, "__version__", "?"))
    out["installed"] = True
    out["host_version"] = host
    try:
        devices = list(frida.enumerate_devices())
        out["devices"] = [_device_dict(d) for d in devices]
    except Exception as e:  # noqa: BLE001
        out["error"] = f"{type(e).__name__}: {e}"
        devices = []
    dev = None
    remote = getattr(hooks, "remote", None)
    try:
        if remote:
            manager = frida.get_device_manager()
            kwargs = {"token": getattr(hooks, "remote_token", None)} if getattr(hooks, "remote_token", None) else {}
            dev = manager.add_remote_device(str(remote), **kwargs)
        elif device_id:
            dev = frida.get_device(str(device_id), timeout=DOCTOR_DEVICE_TIMEOUT)
        else:
            usb = [d for d in devices if str(getattr(d, "type", "")) == "usb"]
            dev = usb[0] if len(usb) == 1 else (frida.get_usb_device(timeout=DOCTOR_DEVICE_TIMEOUT) if not usb else None)
            if len(usb) > 1:
                out["error"] = "USB 기기 2대 이상 → target.device 에 adb 시리얼 또는 UDID 지정"
    except Exception as e:  # noqa: BLE001
        out["error"] = f"{type(e).__name__}: {e}"
        dev = None
    if dev is not None:
        out["device"] = _device_dict(dev)
        try:
            params = dev.query_system_parameters()
            os_info = params.get("os") if isinstance(params.get("os"), dict) else {}
            out["access"] = params.get("access")
            out["api_level"] = params.get("api-level")
            out["os"] = " ".join(x for x in (str(os_info.get("name") or os_info.get("id") or ""), str(os_info.get("version") or "")) if x) or None
            out["device_reachable"] = params.get("access") == "full"
        except Exception as e:  # noqa: BLE001
            out["error"] = out["error"] or f"{type(e).__name__}: {e}"
    server, source = _adb_server_version(target) if device_id or platform == "android" else (None, None)
    out["server_version"] = server
    out["server_version_source"] = source
    # 파일명에서만 읽은 버전은 실행 중인 서버의 버전이 아니다 (다른 frida-server-* 파일이 섞일 수 있음) → 일치/불일치를 단정하지 않는다
    out["match"] = _match_label(host, server) if source == "exec" else "미확인"
    dev_label = out["device"]["id"] if out["device"] else (device_id or "미검출")
    shown = (server or "미확인") + (FILENAME_NOTE if source == "filename" and server else "")
    out["detail"] = f"기기 {dev_label} frida-server {shown} / 호스트 {host} ({out['match']})"
    if out["access"] == "jailed":
        out["detail"] += " · access=jailed (frida-server 미응답 또는 비루팅)"
    return out


def server_version_command(target: Any) -> str:
    """doctor 가 표시하는 기기 frida-server 버전 확인 명령 (adb shell 인용 포함)."""
    serial = getattr(target, "device", None)
    prefix = f"adb -s {shlex.quote(str(serial))} shell" if serial and serial != "demo" else "adb shell"
    return f"{prefix} {shlex.quote(SERVER_VERSION_CMD)}"


__all__ = ["DOCTOR_DEVICE_TIMEOUT", "SERVER_VERSION_CMD", "EXEC_MARK", "FILENAME_NOTE", "parse_server_version", "probe_frida",
           "server_version_command"]
