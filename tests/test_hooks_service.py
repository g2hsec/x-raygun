"""HookService 상태 기계 테스트 (DESIGN §9.2 tests/test_hooks_service.py): FakeFridaDriver + FakeEngineBridge + 가상 시간.

실시간 대기는 없다 (VirtualTime 이 sleep/타이머를 만기 순으로 깨운다). 드라이버가 멈추는 경우만 작은 실시간 타임아웃(0.1초)을 쓴다.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import asyncio
import json
import re
import time
from datetime import datetime, timedelta, timezone

import pytest

from xraygun.config import HooksConfig
from xraygun.hooks import protocol as P
from xraygun.hooks import scripts as SCRIPTS
from xraygun.hooks import service as SVC
from xraygun.hooks.bridges import BRIDGE_LOADED_TYPE, LOAD_BRIDGE_TYPE, RELEASE_HOOKS_TYPE
from xraygun.hooks.driver import FridaUnavailable
from xraygun.hooks.service import HookCommandError, HookService, HookState, diagnose
from xraygun.models import CheckItem, CheckSpec, Target
from tests.fakes.hooks_fakes import (DEFAULT_PARAMS, DEFAULT_PID, FakeApplication, FakeCrash, FakeDevice, FakeEngineBridge, FakeFridaDriver, VirtualTime,
                                     frida_exc)

EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿⭐⭕‼⁉™ℹ↔-↪⌚-⏿▪-◾]")
POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|세요|십시오)")
STATUS_KEYS = {"enabled", "state", "state_ko", "mode", "detail", "reachable", "device_reachable", "waiting_since", "app_installed", "device", "frida", "pid",
               "process", "session_id", "attached_at", "uptime_s", "reconnects", "skew_ms", "restored_from", "restored_events", "detached",
               "scripts", "bypass_active", "probe_active", "counts", "signals", "diagnostic", "evidence_dir", "message", "terminations"}


def run(coro):
    return asyncio.run(coro)


def hello(script: str, **over) -> dict:
    base = {"schema": P.SCHEMA, "kind": "hello", "script": script, "seq": 1, "ts": 1, "tid": 1, "fridaVersion": "17.26.2", "runtime": "QJS",
            "pid": DEFAULT_PID, "arch": "arm64", "platform": "linux", "deviceNow": 1_700_000_000_000,
            "bridges": {"Java": "served", "ObjC": "absent", "Swift": "absent"}}
    base.update(over)
    return base


def evidence(script: str, api: str = "javax.crypto.Cipher.getInstance", args=("AES",), **over) -> dict:
    base = {"schema": P.SCHEMA, "kind": "evidence", "script": script, "seq": 2, "ts": 1, "tid": 1, "api": api, "args": list(args),
            "tags": ["cipher"]}
    base.update(over)
    return base


def finding(script: str, status: str = "fail", **over) -> dict:
    base = {"schema": P.SCHEMA, "kind": "finding", "script": script, "seq": 3, "ts": 1, "tid": 1, "status": status, "summary": "관측 → 판정"}
    base.update(over)
    return base


def verdict(script: str, item: str, status: str = "fail") -> dict:
    return {"schema": P.SCHEMA, "kind": "verdict", "script": script, "seq": 4, "ts": 1, "tid": 1, "item": item, "status": status,
            "summary": "판정 요약 → 영향"}


def write_script(tmp_path: Path, name: str, body: str = "send(1);\n", **header) -> Path:
    lines = [f"// @xraygun name: {name}"] + [f"// @xraygun {k}: {v}" for k, v in header.items()]
    hooks = tmp_path / "hooks"
    hooks.mkdir(exist_ok=True)
    path = hooks / f"{name}.js"
    path.write_text("\n".join(lines) + "\n" + body, encoding="utf-8")
    return path


def item_with_hook(item_id: str, scripts: list[str], spec: str = "hook.observe") -> CheckItem:
    return CheckItem(id=item_id, group="G", title=item_id, checks=[CheckSpec(spec, {"scripts": scripts}, interval=20)])


class Harness:
    """서비스 + 가짜 드라이버/브리지 + 가상 시간."""

    def __init__(self, tmp_path: Path, steps=(), *, cfg: dict | None = None, items: dict | None = None, target: dict | None = None,
                 driver: dict | None = None, markers=None, evidence: bool = True, states: dict | None = None, mask_mode: str = "off") -> None:
        self.tmp = tmp_path
        self.vt = VirtualTime()
        self.drv = FakeFridaDriver(list(steps), schedule=self.vt.schedule, sleep=self.vt.sleep, **(driver or {}))
        self.target = Target(platform="android", package="com.example.app", device="R3CN30ABCD", evidence_dir=str(tmp_path / "evidence"))
        for key, value in (target or {}).items():
            setattr(self.target, key, value)
        self.cfg = HooksConfig(enabled=True, scripts_dir=str(tmp_path / "hooks"), builtin="none")
        for key, value in (cfg or {}).items():
            setattr(self.cfg, key, value)
        self.svc = HookService(self.target, self.cfg, driver=self.drv, evidence_dir=str(tmp_path / "evidence") if evidence else None,
                               project_dir=tmp_path, clock=self.vt.clock, sleep=self.vt.sleep, schedule=self.vt.schedule, markers=markers,
                               mask_mode=mask_mode)
        state_path = tmp_path / "state.json"
        if states is not None:                       # 세션 정리는 엔진이 저장한 상태 파일에서 참조 세션을 읽는다
            state_path.write_text(json.dumps({"items": {iid: st.to_dict() for iid, st in states.items()}}), encoding="utf-8")
        self.bridge = FakeEngineBridge(items=items or {}, target=self.target, evidence_dir=str(tmp_path / "evidence"), states=states,
                                       state_path=state_path)
        self.task: asyncio.Task | None = None

    async def start(self, advance: float = 1.0) -> "Harness":
        self.task = asyncio.get_running_loop().create_task(self.svc.run(self.bridge))
        # run() 의 카탈로그 준비(asyncio.to_thread, 실시간)가 끝나 attach 가 시작될 때까지 실시간으로 기다린 뒤 가상 시간을 전진시킨다.
        # 내장 스크립트가 늘어 준비 시간이 settle() 의 실시간 양보보다 길어지면, 가상 대기자가 등록되기 전에 시계가 target 으로 건너뛴다.
        # 부착 시도가 곧바로 idle 로 끝나는 경우(작업 취소)도 있으므로 첫 상태 전이(_timeline)도 시작 완료로 본다
        autostart = getattr(self.cfg, "autostart", True)
        await self.vt.wait_real(lambda: self.task.done() or ((self.svc.state != HookState.IDLE or bool(self.svc._timeline)) if autostart
                                                              else self.svc._catalogue_built))
        await self.vt.advance(advance)
        return self

    async def stop(self) -> None:
        await self.svc.stop()
        if self.task is not None:
            await asyncio.wait_for(self.task, 5)

    async def carried(self) -> None:
        """파일 증적 이월(배경 작업, 실제 스레드)이 끝날 때까지 실시간으로 기다린다."""
        assert await self.vt.wait_real(lambda: not self.svc._tasks)

    async def command(self, action: str, *, advance: float = 30.0, **kw):
        """attach/restart 처럼 가상 시간을 소비하는 명령: 작업으로 띄우고 끝날 때까지 가상 시간을 전진시킨다."""
        task = asyncio.get_running_loop().create_task(self.svc.command(action, **kw))
        spent = 0.0
        while not task.done() and spent < advance:
            await self.vt.advance(0.5)
            spent += 0.5
        assert task.done(), f"명령 {action} 이 가상 {advance}초 안에 끝나지 않음"
        return task.result()

    async def drive(self, coro, *, advance: float = 30.0):
        task = asyncio.get_running_loop().create_task(coro)
        spent = 0.0
        while not task.done() and spent < advance:
            await self.vt.advance(0.5)
            spent += 0.5
        assert task.done(), "작업이 가상 시간 안에 끝나지 않음"
        return task.result()

    def logs(self, level: str | None = None) -> list[str]:
        return self.bridge.log_messages(level)

    def script(self, name: str):
        return self.svc.runtimes[name]

    def sessions_dir(self) -> Path:
        return self.tmp / "evidence" / "hooks"


def assert_wording(messages) -> None:
    for m in messages:
        assert not EMOJI.search(m) and not POLITE.search(m) and "!" not in m, m


# ---------------------------------------------------------------------------- 부착·기동

def test_attach_happy_path_status_events_and_evidence(tmp_path):
    write_script(tmp_path, "my_custom", mode="custom", items="STORAGE-01", platforms="android")
    steps = [("message", "my_custom", hello("my_custom", deviceNow=1_700_000_000_000 + 400), None, 0.1),
             ("message", "my_custom", evidence("my_custom", args=["token=Bearer abcdefghijklmnopqrstuvwxyz"]), None, 0.2),
             ("message", "my_custom", evidence("my_custom", args=["token=Bearer abcdefghijklmnopqrstuvwxyz"]), None, 0.3),
             ("message", "my_custom", verdict("my_custom", "STORAGE-01"), None, 0.4),
             ("message", "my_custom", {"legacy": True}, None, 0.5)]
    items = {"STORAGE-01": item_with_hook("STORAGE-01", ["my_custom"])}

    async def main() -> None:
        h = await Harness(tmp_path, steps, items=items, mask_mode="full").start(1.0)
        st = h.svc.status()
        assert set(st) == STATUS_KEYS and st["state"] == "attached" and st["state_ko"] == "부착됨" and st["pid"] == DEFAULT_PID
        assert st["device"]["id"] == "R3CN30ABCD" and st["device"]["os"] == "Android 14" and st["device"]["api_level"] == 34
        assert st["frida"] == {"host": "17.26.2", "server": "17.26.2", "runtime": "QJS", "version_match": True, "policy": "warn"}
        assert 250 <= st["skew_ms"] <= 400 and st["reachable"] and st["device_reachable"] and st["session_id"].startswith("hk-")
        assert st["evidence_dir"] == f"hooks/{st['session_id']}" and st["message"].startswith("부착됨 (스크립트 1개, 이벤트")
        assert st["counts"]["evidence"] == 3 and st["counts"]["verdict"] == 1 and st["counts"]["legacy"] == 1 and st["counts"]["hello"] == 1
        script = st["scripts"][0]
        assert script["name"] == "my_custom" and script["state"] == "loaded" and script["events"] == 5 and script["origin"] == "project"
        events = h.svc.events(["my_custom"])
        assert [e.kind for e in events] == ["hello", "evidence", "verdict", "evidence"]
        assert events[1].args == ["token=Bearer <masked:26>"] and events[1].count == 2 and events[3].tags == ["raw"]
        assert h.bridge.reachable_changes == [False, True]
        assert "후킹 서비스 연결 시작: 기기 R3CN30ABCD, 대상 com.example.app, 모드 attach" in h.logs()
        assert f"후킹 세션 부착: pid {DEFAULT_PID} (Example) → 스크립트 1개 적용 시작" in h.logs()
        assert "스크립트 적용: my_custom (Frida 17.26.2, QJS)" in h.logs()
        assert all(c == "hook" for _l, _m, _i, c in h.bridge.logs)
        assert h.bridge.events_of("hook") and h.bridge.events_of("hook")[-1]["hook"]["state"] == "attached"
        batches = h.bridge.events_of("hook_events")
        assert batches and all("kind" in e for b in batches for e in b["events"])
        await h.vt.advance(2.5)
        assert h.bridge.triggers == [("STORAGE-01", {"hook.observe"}, "hook")]
        snap = h.svc.snapshot(["my_custom"])
        assert snap.events_total == 4 and snap.script_states == {"my_custom": "loaded"} and snap.verdicts[("my_custom", "STORAGE-01")].status == "fail"
        assert snap.files == [f"hooks/{st['session_id']}/my_custom.jsonl"] and snap.attached_seconds >= 0
        assert h.svc.event(events[1].ref) is not None and h.svc.event("hk-none:1") is None and h.svc.event("bad") is None
        assert h.svc.description == "frida 17.26.2 → R3CN30ABCD (usb)" and h.svc.probe_gate()
        assert not any(t == BRIDGE_LOADED_TYPE for t in h.drv.posted_types())
        assert_wording(h.logs())
        await h.stop()
        assert h.svc.state == HookState.IDLE and h.drv.calls_named("unload") and h.drv.calls_named("detach") and not h.drv.calls_named("eternalize")
        session_dir = h.sessions_dir() / st["session_id"]
        info = json.loads((session_dir / "session.json").read_text(encoding="utf-8"))
        assert info["schema"] == "xraygun.hooks/1" and info["package"] == "com.example.app" and info["attachments"][0]["pid"] == DEFAULT_PID
        lines = (session_dir / "my_custom.jsonl").read_text(encoding="utf-8").splitlines()
        events_lines = [l for l in lines if '"evidence_count"' not in l]
        assert len(events_lines) == 4 and all("abcdefghijklmnopqrstuvwxyz" not in l for l in lines)
        assert json.loads(lines[-1]) == {"kind": "evidence_count", "ref": events[1].seq, "count": 2, "last_ts": 1.0}   # 종료 시 병합 count 기록 (D5)
        assert "후킹 세션 종료 (요청)" in h.logs()
    run(main())


def test_spawn_path_loads_before_resume_and_grace(tmp_path):
    write_script(tmp_path, "a_script", mode="custom", priority="10")
    write_script(tmp_path, "b_script", mode="custom", priority="20")

    async def main() -> None:
        h = await Harness(tmp_path, [("spawn", 555), ("load", "a_script", ("delay", 2.0))], cfg={"mode": "spawn", "resume_grace": 10}).start(0.5)
        assert h.svc.state == HookState.SPAWNED and "앱 기동(일시 정지): pid 555 → 초기화 전 스크립트 2개 적용" in h.logs()
        assert not h.drv.calls_named("resume")
        await h.vt.advance(3.0)
        names = [c[0] for c in h.drv.calls]
        assert names.index("spawn") < names.index("attach") < names.index("create_script") < names.index("load") < names.index("resume")
        assert h.svc.state == HookState.ATTACHED and any(m.startswith("앱 재개: pid 555 (스크립트 2/2 적용, ") for m in h.logs())
        assert h.svc.status()["mode"] == "spawn" and h.script("a_script").stage == "early"
        await h.stop()
        g = await Harness(tmp_path, [("spawn", 556), ("load", "a_script", ("delay", 30.0))], cfg={"mode": "spawn", "resume_grace": 10}).start(0.5)
        await g.vt.advance(11.0)
        assert g.drv.calls_named("resume") == [("resume", 556)] and g.svc.state == HookState.ATTACHED
        assert any(m.startswith("앱 재개: pid 556 (스크립트 0/2 적용") for m in g.logs()) and "재개 후 적용: a_script, b_script" in g.logs()
        await g.vt.advance(25.0)
        assert g.script("a_script").state == "loaded" and g.script("b_script").state == "loaded"
        await g.stop()
    run(main())


@pytest.mark.parametrize("steps, cfg, state, fragment", [
    ([("device", frida_exc("ServerNotRunningError", "unable to connect to remote frida-server"))], {}, "detached", "frida-server 연결 실패 → 기기에서 frida-server(root) 실행 상태·버전 확인"),
    ([("device", frida_exc("ProtocolError", "Unable to communicate"))], {}, "error", "frida-server 프로토콜 불일치 → 호스트 frida 17.26.2 와 동일 버전의 frida-server 설치 필요"),
    ([("params", {**DEFAULT_PARAMS, "access": "jailed"})], {}, "detached", "비탈옥/비루팅 상태(access=jailed) 또는 frida-server 미응답"),
    ([("params", {**DEFAULT_PARAMS, "os": {"id": "ios", "version": "17"}})], {}, "error", "대상 플랫폼 불일치: 기기 OS ios ≠ target.platform android"),
    ([("device", frida_exc("InvalidArgumentError", "device not found"))], {}, "detached", "기기 미검출 (R3CN30ABCD) → adb devices / idevice_id -l 로 연결 확인, hooks.device_timeout 조정"),
    ([("attach", frida_exc("PermissionDeniedError", "denied"))], {}, "error", "계측 권한 거부 → frida-server root 실행·SELinux(--policy-softener) 확인"),
    ([("spawn", frida_exc("ExecutableNotFoundError", "no exe"))], {"mode": "spawn"}, "error", "앱 기동 실패 (com.example.app) → 패키지 설치 여부 확인"),
    ([("spawn", frida_exc("TimedOutError", "timeout"))], {"mode": "spawn"}, "detached", "앱 기동 대기 시간 초과 (20초, 기기 측 20초 제한) → 패키지명·기기 상태 확인"),
    ([("attach", frida_exc("NotSupportedError", "Need Gadget to attach on jailed Android"))], {}, "detached", "비탈옥/비루팅 상태(access=jailed)"),
])
def test_connect_failures_map_to_state_and_diagnostic(tmp_path, steps, cfg, state, fragment):
    """§4.11 표 + RD-03 편차: frida-server 미응답(ServerNotRunningError·access=jailed·Need Gadget)은 error 가 아니라 detached 로 두고
    30초 주기 폴링(시도 미소모)으로 서버 기동을 기다린다 (진단에 재접속 안내 추가)."""
    async def main() -> None:
        h = await Harness(tmp_path, steps, cfg=cfg).start(1.0)
        st = h.svc.status()
        assert st["state"] == state, st
        text = st["diagnostic"] if state == "error" else st["detail"]
        assert fragment in text and any(fragment in m for m in h.logs())
        assert h.svc.reachable() is False and h.svc._attempt == 0
        assert_wording(h.logs())
        if state == "detached":
            await h.vt.advance(6.0)                 # 백오프 후 재탐지 (기기 미검출은 시도 횟수 미소모)
            assert h.svc._attempt == 0 and h.svc.state in (HookState.DETACHED, HookState.ATTACHED)
            if "frida-server" in fragment or "jailed" in fragment:
                assert SVC.SERVER_WAIT_TEXT in (st["diagnostic"] or "") and h.svc._reconnect_task is not None and not h.svc._reconnect_task.done()
        await h.stop()
    run(main())


def test_waiting_state_polls_without_consuming_attempts(tmp_path):
    write_script(tmp_path, "my_custom", mode="custom")

    async def main() -> None:
        h = await Harness(tmp_path, [("apps", []), ("apps", []), ("apps", [777])]).start(1.0)
        st = h.svc.status()
        assert st["state"] == "waiting" and st["state_ko"] == "앱 대기" and st["waiting_since"] and st["reachable"] and st["pid"] is None
        assert "대상 앱 미실행 (com.example.app) → 기기에서 앱 실행 후 자동 부착 (3초 주기 재확인)" in h.logs()
        assert h.bridge.reachable_changes == [False, True] and h.svc.probe_gate() is False
        await h.vt.advance(3.5)
        assert h.svc.state == HookState.WAITING and not h.drv.calls_named("attach")
        await h.vt.advance(3.5)
        assert h.svc.state == HookState.ATTACHED and h.svc.pid == 777 and "앱 프로세스 탐지: pid 777 → 부착 시작" in h.logs()
        assert h.svc._attempt == 0 and h.svc.status()["waiting_since"] is None and len(h.drv.calls_named("attach")) == 1
        assert h.bridge.reachable_changes == [False, True, False, True]
        await h.stop()
    run(main())


def test_wait_for_app_false_gives_up_after_attach_timeout(tmp_path):
    """RT-04: hooks.wait_for_app: false → attach_timeout 뒤 detached, 그 뒤의 백오프 재탐지에서도 waiting 으로 가지 않고 detached 에 머문다
    (시도 미소모); 앱이 실행되면 백오프 주기 재탐지로 부착한다."""
    steps = [("apps", []), ("apps", []), ("apps", []), ("apps", [777])]

    async def main() -> None:
        h = await Harness(tmp_path, steps, cfg={"wait_for_app": False, "attach_timeout": 20}).start(1.0)
        assert h.svc.state == HookState.CONNECTING
        await h.vt.advance(20.5)
        assert h.svc.state == HookState.DETACHED and "대상 앱 미실행 (com.example.app) → 앱 실행 후 자동 부착 대기" in h.logs()
        assert h.svc._attempt == 0 and h.svc.detail == "com.example.app 미실행"
        await h.vt.advance(6.0)                                  # 첫 백오프(5초) 재탐지: 앱 여전히 미실행
        st = h.svc.status()
        assert st["state"] == "detached" and st["waiting_since"] is None and (h.svc._wait_task is None or h.svc._wait_task.done())
        assert h.svc._reconnect_task is not None and not h.svc._reconnect_task.done() and not h.drv.calls_named("attach")
        assert SVC.APP_NOT_RUNNING_BACKOFF_TEXT.format(package="com.example.app", cap=SVC.RECONNECT_BACKOFF_CAP) in h.logs()
        await h.vt.advance(11.0)                                 # 둘째 백오프(10초): 앱 실행됨 → 부착 (초기 연결, 재부착 횟수 미소모)
        assert h.svc.state == HookState.ATTACHED and h.svc.pid == 777 and h.svc._attempt == 0 and h.svc.reconnects == 0
        assert "앱 프로세스 탐지: pid 777 → 부착 시작" in h.logs() and not any("재부착 시도" in m for m in h.logs())
        assert_wording(h.logs())
        await h.stop()
    run(main())


def test_ambiguous_process_name_and_aux_processes(tmp_path):
    procs = [(1, "init"), (12345, "com.example.app"), (12346, "com.example.app:push"), (12347, "com.example.app:sync")]

    async def main() -> None:
        h = await Harness(tmp_path, [("processes", procs)], target={"extra": {"process": "com.example.app*"}}).start(1.0)
        assert h.svc.state == HookState.ERROR and h.svc.diagnostic.startswith("프로세스명 중복 일치 (")
        assert "target.extra.process 를 정확한 이름 또는 pid 로 지정" in h.svc.diagnostic
        await h.stop()
        g = await Harness(tmp_path, [("processes", procs)]).start(1.0)
        assert g.svc.state == HookState.ATTACHED
        assert "보조 프로세스 2개 미계측: com.example.app:push, com.example.app:sync → target.extra.process 로 선택 가능" in g.logs()
        await g.stop()
        k = await Harness(tmp_path, [("processes", procs)], target={"extra": {"process": 12346}}).start(1.0)
        assert k.svc.state == HookState.ATTACHED and k.svc.pid == 12346 and k.drv.calls_named("attach")[0][1] == 12346
        await k.stop()
    run(main())


# ---------------------------------------------------------------------------- 분리·재부착

def test_process_terminated_reconnects_with_same_session_and_hook_end(tmp_path):
    write_script(tmp_path, "my_custom", mode="custom", items="STORAGE-01")
    items = {"STORAGE-01": item_with_hook("STORAGE-01", ["my_custom"])}
    steps = [("message", "my_custom", evidence("my_custom"), None, 0.1), ("detach", "process-terminated", FakeCrash(), 8.0)]

    async def main() -> None:
        h = await Harness(tmp_path, steps, items=items, cfg={"reconnect_delay": 5}).start(1.0)
        sid = h.svc.session_id
        await h.vt.advance(8.0)
        st = h.svc.status()
        assert st["state"] == "detached" and st["detached"]["reason"] == "process-terminated" and st["detached"]["reason_ko"] == "프로세스 종료"
        assert st["detached"]["crash"]["summary"] == "RASP: instrumentation detected" and st["detached"]["crash"]["report_file"].startswith(f"hooks/{sid}/crash_")
        assert (h.tmp / "evidence" / st["detached"]["crash"]["report_file"]).is_file()
        assert st["reachable"] is True                                   # 버퍼에 이벤트가 있으면 분리 상태도 도달 가능
        assert ("STORAGE-01", {"hook.observe"}, "hook-end") in h.bridge.triggers
        assert "후킹 세션 분리: reason=process-terminated" in h.logs()
        assert any(m.startswith("대상 프로세스 종료 (reason=process-terminated) → 런타임 보호(RASP) 또는 크래시 가능성, 증적 저장 완료 (hooks/") for m in h.logs())
        assert h.script("my_custom").state == "destroyed" and st["signals"]["last_detach"]["reason"] == "process-terminated"
        assert st["signals"]["startup_terminated"] is False
        await h.vt.advance(6.0)
        st2 = h.svc.status()
        assert st2["state"] == "attached" and st2["session_id"] == sid and st2["reconnects"] == 1 and h.svc._attempt == 0
        assert "앱 프로세스 재탐지 → 재부착 시도 1/10" in h.logs() and h.script("my_custom").state == "loaded"
        assert "프로브·우회 스크립트는 재부착 시 자동 적용하지 않음 → 필요 시 수동 적용" in h.logs()
        assert len(h.drv.calls_named("attach")) == 2 and h.svc.events(["my_custom"])        # 버퍼 유지
        info = json.loads((h.sessions_dir() / sid / "session.json").read_text(encoding="utf-8"))
        assert len(info["attachments"]) == 2
        await h.stop()
    run(main())


def test_application_requested_and_device_lost(tmp_path):
    async def main() -> None:
        h = await Harness(tmp_path, [("detach", "application-requested", None, 2.0)]).start(1.0)
        await h.vt.advance(2.0)
        assert h.svc.state == HookState.IDLE and "후킹 세션 종료 (요청)" in h.logs() and h.svc.reachable() is False
        await h.stop()
        g = await Harness(tmp_path, [("detach", "device-lost", None, 2.0)]).start(1.0)
        await g.vt.advance(2.0)
        st = g.svc.status()
        assert st["state"] == "detached" and st["device_reachable"] is False
        assert "기기 연결 끊김 (device-lost) → USB 연결·adb/usbmuxd 상태 확인 후 자동 재부착 대기" in g.logs()
        await g.stop()
    run(main())


def test_spawn_mode_termination_falls_back_to_attach_wait_without_respawn(tmp_path):
    steps = [("spawn", 555), ("detach", "process-terminated", None, 3.0), ("apps", [])]

    async def main() -> None:
        h = await Harness(tmp_path, steps, cfg={"mode": "spawn", "reconnect_delay": 5}).start(1.0)
        assert h.svc.state == HookState.ATTACHED
        await h.vt.advance(3.0)
        assert h.svc.state == HookState.DETACHED
        assert "앱 종료 (reason=process-terminated) → 재기동은 xraygun hooks attach --mode spawn 또는 대시보드 부착" in h.logs()
        assert "재기동 감지 시 attach 모드로 부착 (초기화 구간 미관측)" in h.logs()
        await h.vt.advance(6.0)
        assert h.svc.state == HookState.WAITING and h.svc.status()["mode"] == "attach" and len(h.drv.calls_named("spawn")) == 1
        await h.stop()
    run(main())


def test_app_frozen_in_the_background_is_attached_once_it_answers(tmp_path):
    """화면이 꺼져 Android 가 앱을 동결하면 첫 부착은 시간 초과, 다음 부착은 무응답으로 끝난다. 앱이 깨어나면 조작 없이 다시 부착한다."""
    async def main() -> None:
        frozen = ("attach", frida_exc("ProcessNotRespondingError", "unexpectedly timed out trying to sync up with agent"))
        steps = [("attach", frida_exc("TimedOutError", "timeout was reached")), frozen, frozen, ("attach", "ok")]
        h = await Harness(tmp_path, steps, cfg={"reconnect_delay": 1}).start(1.0)
        states = []
        for _ in range(40):
            await h.vt.advance(1.0)
            states.append(h.svc.state)
        assert HookState.ERROR not in states and h.svc.state == HookState.ATTACHED, h.svc.status()
        assert any(m.startswith("앱 프로세스 무응답") for m in h.logs("warn"))
        await h.stop()
    run(main())


@pytest.mark.parametrize("step", ["create_script", "load"])
def test_scripts_wait_while_the_app_is_frozen_and_are_applied_once_it_wakes(tmp_path, step):
    """부착한 뒤 화면이 꺼지면 스크립트 적용이 25초 뒤 시간 초과로 끝난다 (실기기 확인). 오류로 남아 화면을 켜도 다시 적용되지 않던 결함."""
    for name in ("obs_a", "obs_b", "obs_c"):
        write_script(tmp_path, name, mode="custom")

    async def main() -> None:
        h = Harness(tmp_path, [("attach", "ok")])
        frozen, real, tries = True, getattr(h.drv, step), []

        async def answer(*args):
            if frozen:
                tries.append(args)
                await h.vt.sleep(2)
                raise frida_exc("TransportError", "timeout was reached")
            return await real(*args)
        setattr(h.drv, step, answer)
        await h.start(3.0)
        assert h.svc.status()["state"] == "attached" and h.svc.status()["diagnostic"].startswith("앱이 응답하지 않음")
        await h.vt.advance(22.0)
        status = h.svc.status()
        assert {s["name"]: s["state"] for s in status["scripts"]}["obs_b"] == "pending" and "loaded" not in {s["state"] for s in status["scripts"]}
        assert status["state"] == "attached" and status["diagnostic"].startswith("앱이 응답하지 않음") and "기기 화면을 켜고" in h.script("obs_c").error
        assert 2 <= len(tries) <= 4                                # 하나씩 기다리지 않고 하나만 다시 시도한다
        h.svc.ensure_loaded(["obs_a", "obs_b", "obs_c"])                       # 점검이 도는 동안의 요청은 시도를 늘리지 않는다
        before = len(tries)
        await h.vt.advance(5.0)
        assert len(tries) <= before + 1
        frozen = False
        await h.vt.advance(15.0)
        assert [h.script(f"obs_{n}").state for n in "abc"] == ["loaded"] * 3 and h.svc.status()["diagnostic"] is None
        assert "앱 응답 확인 → 대기하던 스크립트 3개 적용" in h.logs()
        live = [s for s in h.drv.sessions[-1].scripts if s.loaded and not s.is_destroyed]
        assert sorted(s.script_name for s in live) == ["obs_a", "obs_b", "obs_c"]          # 뒤늦게 적용된 이전 인스턴스와 겹치지 않는다
        await h.stop()
    run(main())


def test_scripts_waiting_for_a_frozen_app_start_over_in_a_new_session(tmp_path):
    for name in ("obs_a", "obs_b"):
        write_script(tmp_path, name, mode="custom")

    async def main() -> None:
        h = Harness(tmp_path, [("attach", "ok")])
        frozen, real = True, h.drv.create_script

        async def create(*args):
            if frozen:
                await h.vt.sleep(2)
                raise frida_exc("TransportError", "timeout was reached")
            return await real(*args)
        h.drv.create_script = create
        await h.start(5.0)
        assert h.script("obs_a").state == "pending"
        await h.command("restart", advance=20.0)
        await h.vt.advance(20.0)
        assert h.script("obs_b").state == "pending" and h.svc.status()["diagnostic"].startswith("앱이 응답하지 않음")
        frozen = False
        await h.vt.advance(15.0)
        assert [h.script(f"obs_{n}").state for n in "ab"] == ["loaded"] * 2 and h.svc.status()["diagnostic"] is None
        await h.stop()
    run(main())


def test_a_lost_connection_is_not_taken_for_a_frozen_app(tmp_path):
    write_script(tmp_path, "obs_a", mode="custom")

    async def main() -> None:
        h = await Harness(tmp_path, [("attach", "ok"), ("load", "obs_a", frida_exc("TransportError", "the connection is closed"))]).start(5.0)
        assert h.script("obs_a").state == "error" and h.script("obs_a").error.startswith("스크립트 로드 실패: frida 연결 끊김")
        await h.stop()
    run(main())


def test_reconnect_attempts_exhaust_then_reset_on_device(tmp_path):
    steps = [("attach", "ok"), ("attach", frida_exc("TransportError", "connection closed")), ("detach", "connection-terminated", None, 2.0)]

    async def main() -> None:
        h = await Harness(tmp_path, steps, cfg={"reconnect_delay": 1, "reconnect_max": 2}).start(1.0)
        await h.vt.advance(2.0)
        assert h.svc.state == HookState.DETACHED
        await h.vt.advance(10.0)
        assert h.svc.state == HookState.ERROR and h.svc.diagnostic == "재부착 2회 실패 → 수동 재시작 필요 (xraygun hooks attach)"
        assert any(m.startswith("frida 연결 끊김 (reason=") for m in h.logs()) and h.svc._attempt >= 2
        h.drv._attach_steps = ["ok"]
        await h.drive(h.svc.on_device(True))                     # 부착을 기다리지 않고 바로 반환 (엔진 기기 폴링 비차단)
        assert "기기 재연결 → 후킹 서비스 재시작" in h.logs() and h.svc.state == HookState.ERROR and h.svc._attempt == 0
        await h.vt.advance(3.5)                                  # frida-server 재기동 대기 3초 뒤 부착
        assert h.svc.state == HookState.ATTACHED and h.svc._attempt == 0
        await h.stop()
    run(main())


@pytest.mark.parametrize("attached_before", [False, True], ids=["first-attach", "reattach"])
def test_app_that_ends_during_attach_is_attached_again_instead_of_reported_as_a_version_mismatch(tmp_path, attached_before):
    """실기기 회귀: 부착하는 동안 앱이 종료되면 frida 는 버전이 같아도 ProtocolError(the connection is closed) 를 낸다. 이를 frida-server 버전
    불일치로 진단하고 error 로 멈춰, 앱을 다시 실행해도 부착하지 않았다."""
    async def main() -> None:
        closed = ("attach", frida_exc("ProtocolError", "the connection is closed"))
        steps = [closed, ("attach", "ok")]
        if attached_before:
            steps = [("attach", "ok"), *steps, ("detach", "connection-terminated", None, 2.0)]
        h = await Harness(tmp_path, steps, cfg={"reconnect_delay": 1}).start(1.0)
        await h.vt.advance(8.0)
        assert h.svc.state == HookState.ATTACHED, h.svc.status()
        assert not any("프로토콜 불일치" in m for m in h.logs()) and any(m.startswith("frida 연결 끊김") for m in h.logs())
        assert_wording(h.logs())
        await h.stop()
    run(main())


def test_every_failed_reattach_uses_one_attempt(tmp_path):
    """재부착 요청이 실패할 때마다 한 번만 센다: hooks.reconnect_max 만큼 요청한 뒤에 멈춘다."""
    steps = [("attach", "ok"), ("attach", frida_exc("TransportError", "connection closed")), ("detach", "connection-terminated", None, 2.0)]

    async def main() -> None:
        h = await Harness(tmp_path, steps, cfg={"reconnect_delay": 1, "reconnect_max": 4}).start(1.0)
        await h.vt.advance(200.0)
        assert h.svc.state == HookState.ERROR and h.svc.diagnostic == "재부착 4회 실패 → 수동 재시작 필요 (xraygun hooks attach)"
        assert len(h.drv.calls_named("attach")) == 1 + 4
        assert [m for m in h.logs() if "재부착 시도" in m] == [f"앱 프로세스 재탐지 → 재부착 시도 {n}/4" for n in (1, 2, 3, 4)]
        await h.stop()
    run(main())


def test_restart_starts_fresh_session_and_triggers_hook_end(tmp_path):
    write_script(tmp_path, "my_custom", mode="custom", items="STORAGE-01")
    items = {"STORAGE-01": item_with_hook("STORAGE-01", ["my_custom"])}

    async def main() -> None:
        h = await Harness(tmp_path, [("message", "my_custom", evidence("my_custom"), None, 0.1)], items=items).start(1.0)
        old = h.svc.session_id
        assert h.svc.buffers.total_events() == 1
        h.vt.clock.advance(2.0)
        st = await h.command("restart")
        await h.vt.advance(1.0)
        assert st["state"] in ("connecting", "attached") and h.svc.state == HookState.ATTACHED
        assert h.svc.session_id != old and h.svc.restored_from is None
        assert ("STORAGE-01", {"hook.observe"}, "hook-end") in h.bridge.triggers
        assert any(m.startswith("후킹 세션 재시작: 새 세션 hk-") and f"(이전 관측 버퍼 초기화, 증적은 hooks/{old}/ 에 보존)" in m for m in h.logs())
        after = h.svc.events(["my_custom"])                      # 재시작 뒤 새로 도착한 이벤트만 남는다 (seq 1 부터, 새 세션 id)
        assert all(e.session == h.svc.session_id for e in after) and (not after or after[0].seq == 1) and len(after) <= 1
        assert h.script("my_custom").state == "loaded" and h.svc.reconnects == 0
        assert (h.sessions_dir() / old / "session.json").is_file()
        await h.stop()
    run(main())


def _write_old_session(root: Path, sid: str, *, package: str = "com.example.app", device_id: str = "R3CN30ABCD", hours_ago: float = 1.0,
                       now: float = 1_700_000_000.0, script: str = "my_custom", events: int = 2) -> Path:
    d = root / "evidence" / "hooks" / sid
    d.mkdir(parents=True)
    started = datetime.fromtimestamp(now - hours_ago * 3600, tz=timezone.utc).isoformat(timespec="seconds")
    (d / "session.json").write_text(json.dumps({"schema": "xraygun.hooks/1", "package": package, "device": {"id": device_id}, "started": started,
                                                "attached_seconds": 300}), encoding="utf-8")
    lines = [json.dumps(P.HookEvent(seq=i, ts=1000 + i, script=script, kind="evidence", api="Old.api", args=[f"{sid}-v{i}"], session=sid).to_dict())
             for i in range(1, events + 1)]
    (d / f"{script}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return d


def test_auto_restore_and_import_commands(tmp_path):
    write_script(tmp_path, "my_custom", mode="custom", items="STORAGE-01")
    _write_old_session(tmp_path, "hk-20231114-200000-1111", hours_ago=1.0)
    _write_old_session(tmp_path, "hk-20231112-200000-2222", hours_ago=48.0)            # restore_hours 밖
    _write_old_session(tmp_path, "hk-20231114-210000-3333", package="com.other.app", hours_ago=0.5)
    _write_old_session(tmp_path, "hk-20231114-220000-4444", device_id="OTHER", hours_ago=0.2)

    async def main() -> None:
        h = await Harness(tmp_path, [("message", "my_custom", evidence("my_custom"), None, 0.1)]).start(1.0)
        st = h.svc.status()
        assert st["restored_from"] == "hk-20231114-200000-1111" and st["restored_events"] == 2 and st["counts"]["restored"] == 2
        # 복원은 서비스 시작 시 (부착 전) → 새 세션 id 는 부착 때 정해지고 그때 복원 이벤트가 새 세션 jsonl 로 이월된다
        assert "후킹 관측 복원: 세션 hk-20231114-200000-1111, 이벤트 2건 (1.0시간 전) → 새 세션 (부착 시 생성) 에 병합" in h.logs()
        events = h.svc.events(["my_custom"])
        assert [e.restored for e in events] == [True, True, False] and events[2].seq == 3
        snap = h.svc.snapshot(["my_custom"])
        assert snap.restored_from == "hk-20231114-200000-1111" and snap.signals.restored_seconds == 300 and snap.attached_seconds >= 300
        assert h.svc.event("hk-20231114-200000-1111:1") is not None and h.svc.event("hk-20231114-200000-1111:1").api == "Old.api"
        with pytest.raises(HookCommandError) as ei:
            await h.svc.command("import", session="hk-nope")
        assert ei.value.status_code == 404 and ei.value.detail == "복원할 후킹 세션 없음: hk-nope"
        with pytest.raises(HookCommandError) as ei2:
            await h.svc.command("import", session="hk-20231114-210000-3333")
        assert ei2.value.status_code == 409 and ei2.value.detail == "패키지 불일치: com.other.app ≠ com.example.app"
        st2 = await h.svc.command("import", session="hk-20231112-200000-2222")
        assert st2["restored_events"] == 4 and any(m.startswith("후킹 관측 병합: 세션 hk-20231112-200000-2222, 이벤트 2건 → 현재 세션") for m in h.logs())
        await h.stop()
        g = await Harness(tmp_path, [], cfg={"restore_hours": 0}).start(1.0)
        assert g.svc.restored_from is None and g.svc.restored_events == 0
        await g.stop()
    run(main())


# ---------------------------------------------------------------------------- 스크립트 로드 규칙

def test_load_budget_marks_attached_while_scripts_pending(tmp_path):
    write_script(tmp_path, "a_script", mode="custom", priority="10")
    write_script(tmp_path, "b_script", mode="custom", priority="20")

    async def main() -> None:
        h = await Harness(tmp_path, [("load", "a_script", ("delay", 15.0))], cfg={"load_budget": 10, "script_timeout": 300}).start(0.5)
        assert h.svc.state == HookState.CONNECTING and "스크립트 적용 중" in h.svc.detail
        await h.vt.advance(10.0)
        assert h.svc.state == HookState.ATTACHED and "적용 지연 스크립트 2개 → 백그라운드 계속" in h.logs("warn")
        assert h.script("a_script").state == "loading" and h.script("b_script").state == "pending"
        await h.vt.advance(6.0)
        assert h.script("a_script").state == "loaded" and h.script("b_script").state == "loaded"
        await h.stop()
    run(main())


def test_builtin_technique_script_is_listed_but_applied_only_on_request(tmp_path, monkeypatch):
    """내장 우회 스크립트: 기본 설정(hooks.builtin: auto)에서 목록에 보이고, 자동 적용되지 않으며, 수동 적용하면 판정 보류 대상이 된다."""
    builtin = tmp_path / "builtin"
    builtin.mkdir()
    (builtin / "bypass_pinning_android.js").write_text(
        "// @xraygun name: bypass_pinning_android\n// @xraygun platforms: android\n// @xraygun mode: technique\n"
        "// @xraygun bridges: none\nxr.log('적용');\n", encoding="utf-8")
    monkeypatch.setattr("xraygun.hooks.scripts.builtin_dir", lambda: builtin)

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"builtin": "auto"}).start(1.0)
        listed = {s["name"]: s for s in h.svc.status()["scripts"]}
        assert listed["bypass_pinning_android"]["origin"] == "builtin" and listed["bypass_pinning_android"]["mode"] == "technique"
        assert h.script("bypass_pinning_android").state == "pending" and h.svc.status()["bypass_active"] == []
        applied = await h.svc.command("load", script="builtin:bypass_pinning_android")
        assert applied["state"] == "loaded" and h.svc.status()["bypass_active"] == ["bypass_pinning_android"]
        await h.svc.command("unload", script="bypass_pinning_android")
        assert h.svc.status()["bypass_active"] == []
        await h.stop()
    run(main())


def test_shared_target_rule_reload_and_unload(tmp_path):
    write_script(tmp_path, "o1", mode="observe", priority="10")
    write_script(tmp_path, "o2", mode="observe", priority="20")
    write_script(tmp_path, "c1", mode="custom", priority="30")
    write_script(tmp_path, "tech", mode="technique", timeout="30")

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        assert [h.script(n).state for n in ("o1", "o2", "c1")] == ["loaded"] * 3 and h.script("tech").state == "pending"
        with pytest.raises(HookCommandError) as ei:
            await h.svc.command("unload", script="o1")
        assert ei.value.status_code == 409 and ei.value.detail == "관측 스크립트는 마지막에 적용한 것만 해제할 수 있음 → 다시 적용은 xraygun hooks restart, 빼려면 hooks.disabled 에 적고 서버 재시작"
        with pytest.raises(HookCommandError):
            await h.svc.command("load", script="o2")                       # 마지막 로드 스크립트가 아닌 관측 스크립트의 재적용도 거부
        result = await h.svc.command("load", script="c1")
        assert result["state"] == "loaded" and "스크립트 재적용: c1 (관측 버퍼 유지)" in h.logs()
        assert len([c for c in h.drv.calls_named("create_script") if c[1] == "xraygun/c1"]) == 2
        tech = await h.svc.command("load", script="tech")
        assert tech["state"] == "loaded" and h.svc.status()["bypass_active"] == ["tech"] and h.bridge.active_bypass() == []
        assert any(m.startswith("우회 스크립트 적용: tech →") for m in h.logs())
        await h.svc.command("unload", script="tech")
        assert h.svc.status()["bypass_active"] == [] and h.script("tech").state == "unloaded"
        await h.svc.command("unload", script="c1")
        await h.svc.command("unload", script="o2")                          # 이제 o2 가 마지막 로드 스크립트
        await h.svc.command("unload", script="o1")
        assert all(h.script(n).state == "unloaded" for n in ("o1", "o2", "c1"))
        with pytest.raises(HookCommandError) as ei2:
            await h.svc.command("unload", script="o1")
        assert ei2.value.status_code == 409 and "적용 상태가 아닌 스크립트" in ei2.value.detail
        with pytest.raises(HookCommandError) as ei3:
            await h.svc.command("load", script="nope")
        assert ei3.value.status_code == 404 and ei3.value.detail == "알 수 없는 스크립트: nope"
        with pytest.raises(HookCommandError) as ei4:
            await h.svc.command("bogus")
        assert ei4.value.status_code == 400
        posted = await h.svc.command("load", script="c1")
        assert posted["state"] == "loaded"
        ok = await h.svc.command("post", script="c1", params={"type": "cfg", "x": 1})
        assert ok == {"ok": True} and h.drv.posts[-1] == ("c1", {"type": "cfg", "x": 1})
        await h.svc.command("unload", script="c1")
        await h.vt.advance(31.0)
        await h.stop()
    run(main())


def _dashboard_unloadable_js(scripts: list[dict]) -> list[str] | None:
    """web/js/tabs/hooks.js 의 unloadableScripts() 를 node 로 그대로 실행한 결과 (node 가 없으면 None)."""
    import shutil
    import subprocess

    node = shutil.which("node")
    if node is None:
        return None
    module = (ROOT / "xraygun" / "web" / "js" / "tabs" / "hooks.js").as_uri()
    program = f"const {{ unloadableScripts }} = await import({json.dumps(module)});\nconsole.log(JSON.stringify(unloadableScripts({json.dumps(scripts)}).map((s) => s.name).sort()));"
    out = subprocess.run([node, "--input-type=module", "-"], input=program, capture_output=True, text=True, encoding="utf-8", timeout=30, check=True)
    return json.loads(out.stdout)


def test_script_dicts_carry_load_seq_and_the_dashboard_unload_choices_are_exactly_what_the_service_accepts(tmp_path):
    """E2E-04 나머지 (load_seq 노출): scripts() 원소가 load_seq 를 싣고, 대시보드 해제 선택(web/js/tabs/hooks.js unloadableScripts)은 적용된 비관측
    스크립트 + 가장 나중에 로드된 스크립트가 관측이면 그 하나로 서비스 규칙(_check_unload_allowed)과 정확히 같다 (종전: 관측 스크립트는 항상 제외)."""
    write_script(tmp_path, "o1", mode="observe", priority="10")
    write_script(tmp_path, "o2", mode="observe", priority="20")
    write_script(tmp_path, "c1", mode="custom", priority="30")

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)

        def dicts() -> list[dict]:
            return [rt.to_dict() for rt in h.svc.runtimes.values()]

        seqs = {d["name"]: d["load_seq"] for d in dicts()}
        assert 0 < seqs["o1"] < seqs["o2"] < seqs["c1"]                     # 우선순위 순 로드
        for expected in (["c1"], ["o2"], ["o1"]):
            scripts = dicts()
            js = _dashboard_unloadable_js(scripts)
            assert js is None or js == expected, (js, expected)
            for name in ("o1", "o2", "c1"):
                if h.script(name).state != "loaded" or name in expected:
                    continue
                with pytest.raises(HookCommandError) as ei:              # 선택에 없는 관측 스크립트는 서비스도 거부
                    await h.svc.command("unload", script=name)
                assert ei.value.status_code == 409
            for name in expected:                                         # 선택에 있는 스크립트는 서비스가 받아 준다
                await h.svc.command("unload", script=name)
                assert h.script(name).state == "unloaded"
        await h.stop()
    run(main())


def test_disabled_scripts_lint_errors_and_ensure_loaded_states(tmp_path):
    write_script(tmp_path, "obs_android", mode="observe")
    write_script(tmp_path, "probe_x", mode="probe")
    write_script(tmp_path, "ios_only_ios", mode="custom", platforms="ios")
    write_script(tmp_path, "dis", mode="custom")
    write_script(tmp_path, "broken", mode="custom", body="xr.finding(\n")

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"disabled": ["dis"]}, driver={"compile_errors": {"broken": "script(line 7): SyntaxError: unexpected end of input"}}).start(1.0)
        states = h.svc.ensure_loaded(["obs_android", "probe_x", "ios_only_ios", "dis", "nope", "broken"], {"k": 1})
        assert states == {"obs_android": "loaded", "probe_x": "pending", "ios_only_ios": "unsupported-platform", "dis": "disabled", "nope": "error",
                          "broken": "error"}
        assert h.script("broken").error.startswith("훅 스크립트 구문 오류 broken.js:")
        with pytest.raises(HookCommandError) as ei:
            await h.svc.command("load", script="dis")
        assert ei.value.status_code == 409 and "비활성 스크립트: dis" in ei.value.detail
        with pytest.raises(HookCommandError) as ei2:
            await h.svc.command("load", script="broken")
        assert ei2.value.status_code == 422 and ei2.value.detail == "훅 스크립트 검증 실패" and ei2.value.issues
        with pytest.raises(HookCommandError) as ei3:
            await h.svc.command("load", script="ios_only_ios")
        assert ei3.value.status_code == 409 and "대상 플랫폼용 스크립트 아님" in ei3.value.detail
        snap = h.svc.snapshot(["obs_android", "probe_x", "ios_only_ios", "dis", "nope"])
        assert snap.script_states == {"obs_android": "loaded", "probe_x": "pending", "ios_only_ios": "unsupported-platform", "dis": "disabled", "nope": "error"}
        assert h.svc.resolve_scripts(["obs_android", "builtin_like_ios", "x_ios"], "android") == ["obs_android"]
        with pytest.raises(KeyError) as ki:
            h.svc.resolve_scripts(["missing"], "android")
        assert "후킹 스크립트 없음: missing → xraygun hooks list 로 확인" in str(ki.value)
        results = h.svc.lint()
        assert {r.name for r in results} >= {"obs_android", "broken"} and not next(r for r in results if r.name == "broken").ok
        assert (h.tmp / "evidence" / "hooks" / "lint-cache.json").is_file()
        catalogue = h.svc.scripts()
        assert next(s for s in catalogue if s["name"] == "dis")["state"] == "pending" and next(s for s in catalogue if s["name"] == "broken")["lint"]["errors"] >= 1
        await h.stop()
    run(main())


def test_load_timeout_unloads_and_marks_error(tmp_path):
    write_script(tmp_path, "slow", mode="custom")

    async def main() -> None:
        h = await Harness(tmp_path, [("load", "slow", "hang")], cfg={"script_timeout": 0.1}).start(0.2)
        for _ in range(20):
            await asyncio.sleep(0.02)
            if h.script("slow").state == "error":
                break
        await h.vt.advance(0.5)
        rt = h.script("slow")
        assert rt.state == "error" and rt.error.startswith("스크립트 로드 시간 초과 (0.1초): slow → 초기화 코드의 동기 대기")
        assert h.drv.calls_named("unload") == [("unload", "slow")] and h.svc.state == HookState.ATTACHED
        assert h.svc.diagnostic == "로드된 스크립트 없음 → xraygun hooks lint 로 구문 확인"
        h.drv.release_hangs()
        await h.stop()
    run(main())


def _java_scripts(tmp_path, *names):
    for i, name in enumerate(names):
        write_script(tmp_path, name, mode="custom", platforms="android", bridges="java", priority=str(10 + i), body="Java.perform(function () {});\n")
    return [("message", name, {"type": LOAD_BRIDGE_TYPE, "name": "Java"}, None, 0.1) for name in names]


def test_session_teardown_unloads_scripts_in_reverse_load_order(tmp_path):
    """실기기 회귀: 같은 Java 메서드를 후킹한 스크립트를 적용 순서대로 내리면 앱이 종료된다 → 분리·재시작·종료는 항상 역순. 오류로 남은
    스크립트의 훅도 같은 순서에 든다."""
    steps = _java_scripts(tmp_path, "s1", "s2", "s3")

    async def main() -> None:
        h = await Harness(tmp_path, steps).start(1.0)
        h.drv.fire_message(h.drv.scripts["s2"], {"type": "error", "description": "Error: boom", "lineNumber": 1}, None)
        h.script("s2").state = "error"
        await h.command("detach")
        assert [c[1] for c in h.drv.calls_named("unload")] == ["s3", "s2", "s1"]
        assert h.script("s2").state == "error" and h.script("s1").state == h.script("s3").state == "unloaded"
        await h.stop()
    run(main())


def _release_timeline(drv):
    """훅 되돌림 요청과 해제가 일어난 순서와 시각."""
    events, post, unload = [], drv.post, drv.unload

    def posted(script, message, data=None):
        if message.get("type") == RELEASE_HOOKS_TYPE:
            events.append(("release", script.script_name, time.monotonic()))
        post(script, message, data)

    async def unloaded(script):
        events.append(("unload", script.script_name, time.monotonic()))
        await unload(script)
    drv.post, drv.unload = posted, unloaded
    return events


def test_java_hooks_are_released_before_any_script_is_unloaded(tmp_path, monkeypatch):
    """실기기 회귀: 앱이 훅을 실행하는 중에 스크립트를 내리면 해제된 대체 메서드로 복귀해 앱이 종료된다 → 모든 Java 훅을 역순으로 되돌리고, 앱
    스레드가 빠져나올 시간을 준 뒤 해제한다. Java 를 쓰지 않는 스크립트에는 요청하지 않는다."""
    monkeypatch.setattr(SVC, "HOOK_RELEASE_GRACE", 0.2)
    steps = _java_scripts(tmp_path, "s1", "s2")
    write_script(tmp_path, "plain", mode="custom", platforms="android", bridges="none", priority="50")

    async def main() -> None:
        h = await Harness(tmp_path, steps).start(1.0)
        events, h.drv.released_hooks = _release_timeline(h.drv), 3
        await h.svc.command("detach")
        assert [e[:2] for e in events] == [("release", "s2"), ("release", "s1"), ("unload", "plain"), ("unload", "s2"), ("unload", "s1")]
        assert events[2][2] - events[1][2] >= 0.19 and h.svc._hook_release == {}
        assert not [m for m in h.logs() if "잘못된 메시지" in m] and h.script("s1").events == 0      # 응답은 관측으로 남기지 않는다
        await h.stop()
    run(main())


def test_unload_waits_for_hooks_that_are_still_running_and_warns_when_they_never_end(tmp_path, monkeypatch):
    """훅 안에 오래 머무는 앱 스레드(연결 대기, 긴 화면 초기화)가 있으면 스크립트가 끝나기를 기다렸다 응답한다. 그래도 남으면 경고하고 해제한다."""
    monkeypatch.setattr(SVC, "HOOK_RELEASE_GRACE", 0.05)
    steps = _java_scripts(tmp_path, "s1", "s2")

    async def main() -> None:
        h = await Harness(tmp_path, steps).start(1.0)
        h.drv.released_hooks, h.drv.busy_hooks = 3, 2
        await h.svc.command("detach")
        warned = [e for e in h.logs() if e.startswith("실행 중인 훅 ")]
        assert warned == ["실행 중인 훅 4개 (s2, s1) → 해제하면 앱이 종료될 수 있음, 종료 시 앱 재실행"]
        assert h.script("s1").state == h.script("s2").state == "unloaded"
        await h.stop()
    run(main())


def test_hook_release_without_an_answer_does_not_block_the_unload(tmp_path, monkeypatch):
    monkeypatch.setattr(SVC, "HOOK_RELEASE_TIMEOUT", 0.1)
    steps = _java_scripts(tmp_path, "s1")

    async def main() -> None:
        h = await Harness(tmp_path, steps).start(1.0)
        events, h.drv.released_hooks = _release_timeline(h.drv), None
        await h.svc.command("detach")
        assert [e[0] for e in events] == ["release", "unload"] and 0.09 <= events[1][2] - events[0][2] < 2
        assert h.script("s1").state == "unloaded" and h.svc._hook_release == {}
        await h.stop()
    run(main())


def test_unloading_an_earlier_java_script_takes_down_a_failed_later_one(tmp_path):
    """오류 상태로 남은 뒤 스크립트도 훅은 걸려 있다 → 함께 역순으로 내리고, 다시 적용하지 않으며 오류 상태를 유지한다."""
    steps = _java_scripts(tmp_path, "j1", "j2")

    async def main() -> None:
        h = await Harness(tmp_path, steps).start(1.0)
        h.script("j2").state = "error"
        before = len(h.drv.calls_named("create_script"))
        await h.svc.command("unload", script="j1")
        assert [c[1] for c in h.drv.calls_named("unload")] == ["j2", "j1"] and len(h.drv.calls_named("create_script")) == before
        assert h.script("j2").state == "error" and h.script("j2").handle is None and h.script("j1").state == "unloaded"
        await h.stop()
    run(main())


def test_unloading_an_earlier_java_script_reapplies_the_later_ones(tmp_path):
    """실기기 회귀: 먼저 적용한 스크립트만 내리면 같은 메서드를 후킹한 뒤 스크립트의 훅이 끊기고 이후 해제에서 앱이 종료된다 → 뒤 스크립트를 역순으로
    내렸다가 원래 순서로 다시 적용한다. Java 를 쓰지 않는 스크립트는 건드리지 않고, 프로브는 다시 적용하지 않는다."""
    steps = _java_scripts(tmp_path, "j1", "j2", "j3")
    write_script(tmp_path, "plain", mode="custom", platforms="android", bridges="none", priority="50")
    write_script(tmp_path, "prb", mode="probe", platforms="android", bridges="java", timeout="300", body="Java.perform(function () {});\n")
    steps.append(("message", "prb", {"type": LOAD_BRIDGE_TYPE, "name": "Java"}, None, 0.1))

    async def main() -> None:
        h = await Harness(tmp_path, steps).start(1.0)
        await h.svc.command("load", script="prb")
        await h.vt.advance(0.5)
        assert h.svc.status()["probe_active"] is True and all("Java" in h.script(n).bridges_loaded for n in ("j1", "j2", "j3", "prb"))
        before = len(h.drv.calls_named("create_script"))
        result = await h.svc.command("unload", script="j1")
        assert result["state"] == "unloaded" and [c[1] for c in h.drv.calls_named("unload")] == ["prb", "j3", "j2", "j1"]
        assert [c[1] for c in h.drv.calls_named("create_script")[before:]] == ["xraygun/j2", "xraygun/j3"]
        assert [h.script(n).state for n in ("j1", "j2", "j3", "plain", "prb")] == ["unloaded", "loaded", "loaded", "loaded", "unloaded"]
        assert h.script("j2").load_seq < h.script("j3").load_seq and h.svc.status()["probe_active"] is False
        assert "공유 훅 유지: j1 뒤에 적용한 스크립트 2개 재적용 (관측 버퍼 유지)" in h.logs()
        await h.svc.command("unload", script="plain")                    # Java 훅이 없는 스크립트는 그대로 해제
        assert [c[1] for c in h.drv.calls_named("unload")][4:] == ["plain"]
        await h.stop()
    run(main())


def _java_only(tmp_path, *names, mode="custom", **header):
    """브리지를 미리 붙여(prepend) 적용하는 Java 훅 스크립트들: 다시 적용해도 Java 훅 스크립트로 판별된다."""
    for i, name in enumerate(names):
        write_script(tmp_path, name, mode=mode, platforms="android", bridges="java", priority=str(10 + i), body="Java.perform(function () {});\n", **header)
    return {"bridges": "prepend"}


def _script_calls(drv):
    return [c[:2] for c in drv.calls if c[0] in ("load", "unload")]


def test_requests_during_an_unload_do_not_bring_scripts_back(tmp_path):
    """해제는 훅을 되돌리고 뒤 스크립트를 다시 적용하는 동안 이어진다 → 그 사이의 점검 요청(ensure_loaded)이 방금 해제한 스크립트나 잠시 내려 둔
    뒤 스크립트를 다시 적용하면 앞 스크립트가 뒤 훅 아래에서 해제된다."""
    cfg = _java_only(tmp_path, "j1", "j2", "j3")

    async def main() -> None:
        h = await Harness(tmp_path, [("load", "j2", "ok"), ("load", "j2", ("delay", 3))], cfg=cfg).start(1.0)
        asked, unload, before = [], h.drv.unload, len(_script_calls(h.drv))

        async def unloading(script):
            asked.append(h.svc.ensure_loaded(["j1", "j3"]))                # 해제하는 사이의 점검 요청
            await asyncio.sleep(0)
            await unload(script)
        h.drv.unload = unloading
        task = asyncio.get_running_loop().create_task(h.svc.command("unload", script="j1"))
        await h.vt.advance(1.0)
        assert not task.done() and h.script("j2").state == "loading"
        asked.append(h.svc.ensure_loaded(["j1", "j2", "j3"]))              # 다시 적용하는 사이의 점검 요청
        await h.vt.advance(5.0)
        assert (await task)["state"] == "unloaded" and h.script("j1").manual_unloaded
        assert _script_calls(h.drv)[before:] == [("unload", "j3"), ("unload", "j2"), ("unload", "j1"), ("load", "j2"), ("load", "j3")]
        assert [h.script(n).state for n in ("j1", "j2", "j3")] == ["unloaded", "loaded", "loaded"]
        assert asked[-1] == {"j1": "unloaded", "j2": "loading", "j3": "loading"}
        await h.stop()
    run(main())


def test_unload_waits_for_a_later_script_that_is_still_loading(tmp_path):
    """적용 예산을 넘겨 배경에서 적용 중인 뒤 스크립트도 훅을 걸고 있다 → 적용이 끝난 뒤 함께 내리고 다시 적용한다."""
    cfg = _java_only(tmp_path, "j1", "j2")

    async def main() -> None:
        h = await Harness(tmp_path, [("load", "j2", ("delay", 20)), ("load", "j2", "ok")], cfg={**cfg, "load_budget": 5}).start(6.0)
        assert h.svc.state == HookState.ATTACHED and h.script("j2").state == "loading" and h.script("j2").handle is not None
        assert (await h.command("unload", script="j1", advance=60))["state"] == "unloaded"
        assert _script_calls(h.drv) == [("load", "j1"), ("load", "j2"), ("unload", "j2"), ("unload", "j1"), ("load", "j2")]
        assert h.script("j2").state == "loaded" and h.script("j1").state == "unloaded"
        await h.stop()
    run(main())


def test_a_slow_script_does_not_hold_up_other_loads_but_an_unload_runs_alone(tmp_path):
    """오래 걸리는 적용은 다른 스크립트의 적용을 막지 않는다. 해제는 진행 중인 적용이 끝나기를 기다리고, 그 뒤의 적용 요청은 해제 다음에 처리한다.
    겹쳐 적용한 스크립트는 나중에 끝난 쪽의 훅이 위에 있으므로 먼저 끝난 쪽을 내릴 때 함께 내렸다가 다시 적용한다."""
    cfg = _java_only(tmp_path, "j1", "j2", "j3")

    async def main() -> None:
        h = await Harness(tmp_path, [("load", "j1", ("delay", 20)), ("load", "j1", "ok")], cfg={**cfg, "load_budget": 5}).start(6.0)
        assert h.script("j1").state == "loading"
        assert (await h.command("load", script="j2", advance=1))["state"] == "loaded" and h.script("j1").state == "loading"
        unload = asyncio.create_task(h.svc.command("unload", script="j2"))
        await h.vt.advance(1.0)
        await asyncio.to_thread(h.svc.ensure_loaded, ["j3"], {})
        await h.vt.advance(2.0)
        assert _script_calls(h.drv) == [("load", "j1"), ("load", "j2")] and not unload.done()
        await h.vt.advance(60.0)
        await unload
        assert _script_calls(h.drv) == [("load", "j1"), ("load", "j2"), ("unload", "j1"), ("unload", "j2"), ("load", "j1"), ("load", "j3")]
        assert [h.script(n).state for n in ("j1", "j2", "j3")] == ["loaded", "unloaded", "loaded"]
        await h.stop()
    run(main())


def test_overlapping_auto_unloads_release_every_instance_before_unloading_it(tmp_path, monkeypatch):
    """자동 해제 2건이 겹쳐도 한 건씩 처리한다: 겹치면 두 번째 해제가 방금 다시 적용한 인스턴스를 훅 되돌림 없이 내린다."""
    monkeypatch.setattr(SVC, "HOOK_RELEASE_GRACE", 0.1)
    monkeypatch.setattr(SVC, "HOOK_RELEASE_TIMEOUT", 0.3)
    cfg = _java_only(tmp_path, "t1", "t2", mode="technique", timeout="60")

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg=cfg).start(1.0)
        for name in ("t1", "t2"):
            await h.svc.command("load", script=name)
        released, unreleased, post, unload = set(), [], h.drv.post, h.drv.unload

        def posted(script, message, data=None):
            if message.get("type") == RELEASE_HOOKS_TYPE:
                h.drv.released_hooks = None if id(script) in released else 1       # 스크립트는 되돌림 요청을 한 번만 받는다
                released.add(id(script))
            post(script, message, data)

        async def unloaded(script):
            if id(script) not in released:
                unreleased.append(script.script_name)
            await unload(script)
        h.drv.post, h.drv.unload = posted, unloaded
        await h.vt.advance(61.0)
        assert await h.vt.wait_real(lambda: h.script("t1").state == h.script("t2").state == "unloaded")
        await h.vt.advance(61.0)
        assert unreleased == [] and h.svc.bypass_active == []
        assert h.script("t1").handle is None and h.script("t2").handle is None
        await h.stop()
    run(main())


def test_bypass_mark_is_dropped_when_a_technique_cannot_be_reapplied(tmp_path):
    """앞 스크립트를 해제하며 내린 우회 스크립트가 다시 적용되지 않으면 관련 항목의 판정 보류도 풀린다."""
    cfg = _java_only(tmp_path, "j1")
    _java_only(tmp_path, "tech", mode="technique")

    async def main() -> None:
        failure = frida_exc("TransportError", "connection closed")
        h = await Harness(tmp_path, [("load", "tech", "ok"), ("load", "tech", failure)], cfg=cfg).start(1.0)
        await h.svc.command("load", script="tech")
        assert h.svc.bypass_active == ["tech"]
        await h.svc.command("unload", script="j1")
        assert h.script("tech").state == "error" and h.svc.bypass_active == []
        await h.stop()
        g = await Harness(tmp_path, [], cfg=cfg).start(1.0)
        await g.svc.command("load", script="tech")
        g.script("tech").state = "error"                                   # 실행 중 오류: 훅은 걸려 있으므로 보류 유지
        assert g.svc.bypass_active == ["tech"]
        await g.svc.command("unload", script="j1")
        assert g.script("tech").handle is None and g.svc.bypass_active == []
        await g.stop()
    run(main())


@pytest.mark.parametrize("action", ["load", "unload"])
def test_an_unload_left_over_from_a_closed_session_does_not_touch_the_next_one(tmp_path, monkeypatch, action):
    """해제 응답을 기다리는 사이 앱이 종료되고 다시 부착되면, 앞 세션의 해제가 이어져 새 세션에 적용한 스크립트를 내리거나 상태를 바꾸면 안 된다."""
    monkeypatch.setattr(SVC, "UNLOAD_TIMEOUT", 1.0)
    cfg = {**_java_only(tmp_path, "j1", "j2", "j3"), "reconnect_delay": 2}

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg=cfg).start(1.0)
        entered, _never = _hold(h.drv, "unload")
        task = asyncio.create_task(h.svc.command(action, script="j1"))
        await asyncio.wait_for(entered.wait(), 5)
        h.drv.fire_detached(h.drv.sessions[-1], "process-terminated", None)
        await h.vt.advance(3)
        assert await h.vt.wait_real(lambda: len(h.drv.sessions) == 2 and h.script("j3").state == "loaded")
        before = len(_script_calls(h.drv))
        assert await h.vt.wait_real(task.done)
        await h.vt.advance(5)
        assert [c for c in _script_calls(h.drv)[before:] if c[0] == "unload"] == [] and task.exception() is None
        loaded = {n: (h.script(n).state, h.script(n).handle is not None) for n in ("j2", "j3")}
        assert loaded == {"j2": ("loaded", True), "j3": ("loaded", True)}
        await h.stop()
    run(main())


def test_the_unload_timer_belongs_to_the_application_that_started_it(tmp_path):
    """자동 해제 시간은 적용할 때마다 새로 잰다: 앞 적용의 타이머가 그 뒤에 다시 적용한 우회 스크립트를 일찍 내리지 않는다."""
    cfg = _java_only(tmp_path, "tech", mode="technique", timeout="60")

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg=cfg).start(1.0)
        await h.svc.command("load", script="tech")
        await h.vt.advance(30)
        await h.svc.command("load", script="tech")
        await h.vt.advance(35)
        await asyncio.sleep(0.5)
        assert h.script("tech").state == "loaded" and h.svc.bypass_active == ["tech"]
        await h.vt.advance(30)
        assert await h.vt.wait_real(lambda: h.script("tech").state == "unloaded")
        assert len([m for m in h.logs() if "자동 해제 (60초 timeout): tech" in m]) == 1 and h.svc.bypass_active == []
        await h.stop()
    run(main())


def test_a_failed_application_of_a_closed_session_keeps_the_bypass_mark_of_the_next_one(tmp_path):
    """앞 세션에서 끝나지 않은 적용이 늦게 실패해도, 새 세션에 적용한 우회 스크립트의 판정 보류 표시는 남는다."""
    cfg = {**_java_only(tmp_path, "tech", mode="technique"), "reconnect_delay": 2, "script_timeout": 5}

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg=cfg).start(1.0)
        entered, release = _hold(h.drv, "load")
        old = asyncio.create_task(h.svc._load_script(h.script("tech"), "late"))
        await asyncio.wait_for(entered.wait(), 5)
        h.drv.fire_detached(h.drv.sessions[-1], "process-terminated", None)
        await h.vt.advance(3)
        assert await h.vt.wait_real(lambda: len(h.drv.sessions) == 2 and h.svc.state == HookState.ATTACHED)
        await h.svc.command("load", script="tech")
        assert h.svc.bypass_active == ["tech"]
        release.set()
        assert await old is False
        assert h.script("tech").state == "loaded" and h.svc.bypass_active == ["tech"]
        await h.stop()
    run(main())


def test_a_probe_taken_down_for_an_earlier_script_names_the_command_that_loads_it_again(tmp_path):
    cfg = _java_only(tmp_path, "j1")
    _java_only(tmp_path, "my_probe", mode="probe")

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg=cfg).start(1.0)
        await h.svc.command("load", script="my_probe")
        await h.svc.command("unload", script="j1")
        assert "스크립트 해제: my_probe (공유 훅 보호) → 필요 시 xraygun hooks load my_probe 로 재적용" in h.logs()
        await h.stop()
    run(main())


def test_a_script_that_never_finishes_loading_is_taken_down_in_order(tmp_path, monkeypatch):
    """적용 시간이 지난 스크립트도 훅을 걸었을 수 있다 → 겹쳐 적용하던 뒤 스크립트까지 훅을 되돌린 다음 역순으로 내리고 뒤 스크립트만 다시 적용한다."""
    monkeypatch.setattr(SVC, "HOOK_RELEASE_TIMEOUT", 0.3)               # 멈춘 스크립트는 되돌림 요청에 응답하지 못한다
    cfg = {**_java_only(tmp_path, "slow", "j2"), "script_timeout": 1.5, "load_budget": 0.5}

    async def main() -> None:
        h = await Harness(tmp_path, [("load", "slow", "hang")], cfg=cfg).start(1.0)
        assert (await h.command("load", script="j2", advance=1))["state"] == "loaded" and h.script("slow").state == "loading"
        events = _release_timeline(h.drv)
        assert await h.vt.wait_real(lambda: h.script("slow").state == "error" and h.script("slow").handle is None and h.script("j2").state == "loaded")
        assert [e[:2] for e in events] == [("release", "j2"), ("release", "slow"), ("unload", "j2"), ("unload", "slow")]
        assert _script_calls(h.drv)[-1] == ("load", "j2") and h.script("slow").error.startswith("스크립트 로드 시간 초과 (")
        h.drv.release_hangs()
        await h.stop()
    run(main())


@pytest.mark.parametrize("one", [False, True], ids=["stop", "unload_one"])
def test_hooks_are_reverted_in_the_order_they_were_really_installed_but_scripts_unload_in_load_order(tmp_path, one):
    """실기기 회귀: spawn 에서는 처음 적용한 스크립트의 훅이 맨 나중에 걸린다 → 훅은 브리지가 알린 순서의 역순으로 되돌린다. 스크립트는 적용의 역순으로 내린다:
    후킹 스레드를 VM 에 붙인 첫 스크립트를 먼저 내리면 스레드가 분리되어 남은 스크립트의 JNI 호출에서 앱이 종료된다."""
    async def main(one: bool) -> None:
        h = await Harness(tmp_path, [], cfg=_java_only(tmp_path, "j1", "j2", "j3")).start(1.0)
        seqs = {name: h.script(name).load_seq for name in ("j1", "j2", "j3")}
        for name in ("j2", "j3", "j1"):                                                       # 앱 재개 뒤 실제로 걸린 순서
            h.drv.fire_message(h.script(name).handle, {"type": "send", "payload": {"type": "xraygun:hooks-started"}}, None)
        await h.vt.advance(0.1)
        assert {name: h.script(name).load_seq for name in seqs} == seqs and h.svc.buffers.invalid == 0
        events = _release_timeline(h.drv)
        if one:
            # j3 뒤에 걸린 j1 을 내려야 하고, 그러면 j1 뒤에 적용한 j2 도 내려야 한다 → 모두 내렸다가 적용 순서대로 다시 적용
            await h.command("unload", script="j3", advance=1)
        else:
            await h.stop()
        assert [e[:2] for e in events] == [("release", "j1"), ("release", "j3"), ("release", "j2"), ("unload", "j3"), ("unload", "j2"), ("unload", "j1")]
        if not one:
            return
        assert _script_calls(h.drv)[-2:] == [("load", "j1"), ("load", "j2")]
        events.clear()
        await h.stop()
        assert [e[:2] for e in events] == [("release", "j2"), ("release", "j1"), ("unload", "j2"), ("unload", "j1")]
    run(main(one))


def test_stop_requests_every_unload_and_detaches_even_if_unloads_never_return(tmp_path, monkeypatch):
    """앱 스레드가 훅 안에 머물면 해제 요청이 돌아오지 않는다(실기기 확인). 스크립트마다 상한까지 기다리면 종료 상한을 넘겨 나머지 해제와 세션 분리를 건너뛴다."""
    monkeypatch.setattr(SVC, "STOP_UNLOAD_BUDGET", 0.3, raising=False)
    monkeypatch.setattr(SVC, "STOP_SESSION_LIMIT", 2.5)

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg=_java_only(tmp_path, "j1", "j2", "j3")).start(1.0)
        asked = []

        async def unload(script):
            asked.append(script.name.split("/")[-1])
            await asyncio.Event().wait()
        h.drv.unload = unload
        await h.stop()
        assert asked == ["j3", "j2", "j1"] and "detach" in [c[0] for c in h.drv.calls]
        assert not any("분리 확인 없이 종료" in line for line in h.logs())
    run(main())


@pytest.mark.parametrize("action", ["detach", "restart"])
def test_an_app_that_does_not_answer_does_not_hold_up_a_requested_detach(tmp_path, monkeypatch, action):
    """화면이 꺼져 동결된 앱은 해제 요청에 응답하지 않는다(실기기 확인). 스크립트마다 상한까지 기다리면 25개에 2분이 걸려 요청이 끝나지 않는다."""
    monkeypatch.setattr(SVC, "UNLOAD_TIMEOUT", 0.3)
    names = [f"j{i}" for i in range(12)]

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg=_java_only(tmp_path, *names)).start(1.0)
        asked = []
        original = h.drv.unload

        async def unload(script):
            asked.append(script.name.split("/")[-1])
            await asyncio.Event().wait()
        h.drv.unload = unload
        began = time.monotonic()
        await h.command(action)
        assert asked == names[::-1] and time.monotonic() - began < 0.3 * 6, (asked, time.monotonic() - began)
        assert "detach" in [c[0] for c in h.drv.calls]
        h.drv.unload = original
        await h.stop()
    run(main())


def test_session_closed_during_a_reload_leaves_the_scripts_ready_for_the_next_attach(tmp_path):
    """해제하는 사이 앱이 종료되면 세션을 닫은 쪽이 정한 상태를 남긴다: loading 으로 남으면 재부착에서 다시 적용되지 않는다."""
    cfg = _java_only(tmp_path, "j1", "j2")

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={**cfg, "reconnect": False}).start(1.0)
        unload = h.drv.unload

        async def unloading(script):
            await unload(script)
            h.drv.fire_detached(h.drv.sessions[-1], "process-terminated", None)
        h.drv.unload = unloading
        await h.command("load", script="j1")
        assert [h.script(n).state for n in ("j1", "j2")] == ["destroyed", "destroyed"]
        h.drv.unload = unload
        await h.command("attach")
        await h.vt.advance(2.0)
        assert h.svc.state == HookState.ATTACHED and [h.script(n).state for n in ("j1", "j2")] == ["loaded", "loaded"]
        await h.stop()
    run(main())


def test_loading_or_unloading_a_failed_script_takes_its_old_instance_down(tmp_path):
    """오류 상태로 남은 스크립트의 이전 인스턴스가 훅을 쥔 채 남지 않는다: 다시 적용하면 먼저 내리고, 해제 명령도 받는다."""
    cfg = _java_only(tmp_path, "j1", "j2")

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg=cfg).start(1.0)
        first = h.drv.scripts["j1"]
        h.script("j1").state = "error"
        assert (await h.svc.command("load", script="j1"))["state"] == "loaded"
        assert first.is_destroyed and h.drv.scripts["j1"] is not first and h.script("j1").handle is h.drv.scripts["j1"]
        assert _script_calls(h.drv)[2:] == [("unload", "j2"), ("unload", "j1"), ("load", "j2"), ("load", "j1")]
        h.script("j1").state = "error"
        assert (await h.svc.command("unload", script="j1"))["state"] == "unloaded" and h.script("j1").handle is None
        with pytest.raises(HookCommandError) as ei:
            await h.svc.command("unload", script="j1")
        assert ei.value.status_code == 409 and "적용 상태가 아닌 스크립트" in ei.value.detail
        await h.stop()
    run(main())


def test_a_script_switched_to_lazy_bridges_stays_lazy_when_applied_again(tmp_path):
    """hooks.bridges=none 에서 브리지를 자동 주입한 스크립트는 뒤이은 재적용(앞 스크립트 해제, hooks load)에서도 브리지를 받는다."""
    write_script(tmp_path, "needs_java", mode="custom", bridges="java")
    error_msg = {"type": "error", "description": "ReferenceError: 'Java' is not defined", "stack": "x", "fileName": "/xraygun/needs_java.js", "lineNumber": 230}

    async def main() -> None:
        h = await Harness(tmp_path, [("message", "needs_java", error_msg, None, 0.1)], cfg={"bridges": "none"}).start(1.0)
        assert h.script("needs_java").bridge_mode == "lazy"
        assert (await h.svc.command("load", script="needs_java"))["state"] == "loaded"
        assert h.script("needs_java").bridge_mode == "lazy"
        await h.stop()
    run(main())


def test_bridge_reference_error_reloads_once_with_lazy(tmp_path):
    write_script(tmp_path, "needs_java", mode="custom", bridges="java")
    error_msg = {"type": "error", "description": "ReferenceError: 'Java' is not defined", "stack": "x", "fileName": "/xraygun/needs_java.js", "lineNumber": 230}

    async def main() -> None:
        h = await Harness(tmp_path, [("message", "needs_java", error_msg, None, 0.1)], cfg={"bridges": "none"}).start(1.0)
        rt = h.script("needs_java")
        assert rt.bridge_mode == "lazy" and rt.state == "loaded" and rt.bridge_retry_done
        assert "Java 브리지 미탑재 스크립트 → 로더가 브리지 자동 주입 (Frida 17 호환 모드): needs_java" in h.logs("warn")
        assert len([c for c in h.drv.calls_named("create_script") if c[1] == "xraygun/needs_java"]) == 2
        await h.stop()
        g = await Harness(tmp_path, [("message", "needs_java", error_msg, None, 0.1)], cfg={"bridges": "lazy"}).start(1.0)
        rt2 = g.script("needs_java")
        assert rt2.state == "error" and rt2.error == "브리지 미탑재 (needs_java) → hooks.bridges 설정 확인 (현재 lazy)"
        assert len([c for c in g.drv.calls_named("create_script") if c[1] == "xraygun/needs_java"]) == 1
        await g.stop()
    run(main())


def test_lazy_bridge_reply_is_posted_synchronously_inside_callback(tmp_path):
    write_script(tmp_path, "needs_java", mode="custom", bridges="java", body="Java.perform(function () {});\n")

    async def main() -> None:
        h = await Harness(tmp_path, [("message", "needs_java", {"type": LOAD_BRIDGE_TYPE, "name": "Java"}, None, 0.1)]).start(1.0)
        posts = [m for name, m in h.drv.posts if name == "needs_java" and isinstance(m, dict) and m.get("type") == BRIDGE_LOADED_TYPE]
        assert len(posts) == 1 and posts[0]["filename"] == "java.js" and posts[0]["source"].startswith("var bridge=")
        assert h.drv.post_in_callback == [True]
        assert h.script("needs_java").bridges_loaded == ["Java"] and h.svc.scripts()[0]["bridges_loaded"] == ["Java"]
        assert h.svc.buffers.total_events() == 0                 # 브리지 요청은 증적이 아님
        await h.stop()
    run(main())


def test_prepend_recipe_offsets_and_error_line_remap(tmp_path):
    write_script(tmp_path, "needs_java", mode="custom", bridges="java", body="send(1);\nsend(2);\nsend(3);\nsetTimeout(function () { throw new Error('late'); }, 1);\n")

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"bridges": "prepend"}).start(1.0)
        rt = h.script("needs_java")
        create = next(c for c in h.drv.calls_named("create_script") if c[1] == "xraygun/needs_java")
        assert create[2] > 237_000 and rt.line_offset > 200 and rt.bridge_mode == "prepend"
        script = h.drv.scripts["needs_java"]
        h.drv.fire_message(script, {"type": "error", "description": "Error: late", "stack": "s", "fileName": "/xraygun/needs_java.js",
                                    "lineNumber": rt.line_offset + 5, "columnNumber": 30}, None)
        await h.vt.advance(0.3)
        errors = [e for e in h.svc.events(["needs_java"]) if e.kind == "log" and e.level == "error"]
        assert errors and errors[0].extra["line"] == 5 and errors[0].msg == "Error: late" and rt.errors == 1
        # create_script(name=) 은 'xraygun/<name>': Frida 가 '/' 와 '.js' 를 붙여 스택 추적에는 /xraygun/needs_java.js 로 보인다
        assert create[1] == "xraygun/needs_java" and "/" + create[1] + ".js" == "/xraygun/needs_java.js"
        await h.stop()
    run(main())


def test_startup_terminated_probe_gate_and_probe_outcomes(tmp_path):
    write_script(tmp_path, "my_custom", mode="custom")
    write_script(tmp_path, "hook_detection_probe_android", mode="probe", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, [("detach", "process-terminated", None, 2.0)]).start(1.0)
        await h.vt.advance(2.0)
        assert h.svc.status()["signals"]["startup_terminated"] is True
        await h.stop()
        g = await Harness(tmp_path, []).start(1.0)
        assert g.svc.probe_gate() and g.script("hook_detection_probe_android").state == "pending"
        st = await g.svc.command("probe")
        assert st["probe_active"] and st["signals"]["probe_outcome"] == "pending" and st["signals"]["probe_loaded_at"]
        await g.vt.advance(SVC.PROBE_GRACE_DEFAULT + 0.5)        # 유예(기본 20초) 동안 콜백·종료 없음 → silent
        assert g.svc.status()["signals"]["probe_outcome"] == "silent"
        g.drv.fire_message(g.drv.scripts["hook_detection_probe_android"], {"type": "send", "payload": finding("hook_detection_probe_android")}, None)
        await g.vt.advance(0.3)
        assert g.svc.status()["signals"]["probe_outcome"] == "callbacks"
        await g.stop()
        k = await Harness(tmp_path, []).start(1.0)
        await k.vt.advance(6.0)                                    # 부착 5초 경과 → 시작 직후 종료 규칙 대상이 아님
        await k.svc.command("probe")
        k.drv.fire_detached(k.drv.sessions[-1], "process-terminated", FakeCrash(summary="detector fired"))
        await k.vt.advance(0.3)
        assert k.svc.status()["signals"]["probe_outcome"] == "terminated" and k.svc.state == HookState.DETACHED
        assert k.svc.status()["signals"]["startup_terminated"] is False
        await k.stop()
        m = await Harness(tmp_path, [("apps", [])]).start(1.0)
        with pytest.raises(HookCommandError) as ei:
            await m.svc.command("probe")
        assert ei.value.status_code == 409 and "후킹 세션 미부착" in ei.value.detail
        await m.stop()
    run(main())


# ---------------------------------------------------------------------------- 명령 직렬화·정책·발행

def test_command_serialisation_stop_idempotent_and_busy(tmp_path):
    async def main() -> None:
        h = await Harness(tmp_path, [("load", "x", "ok")], cfg={"autostart": False}).start(0.5)
        assert h.svc.state == HookState.IDLE and not h.drv.calls_named("attach")
        loop = asyncio.get_running_loop()
        tasks = [loop.create_task(h.svc.command("attach")), loop.create_task(h.svc.command("attach"))]
        for _ in range(10):
            if all(t.done() for t in tasks):
                break
            await h.vt.advance(0.5)
        results = [t.exception() or t.result() for t in tasks]
        dicts = [r for r in results if isinstance(r, dict)]
        errors = [r for r in results if isinstance(r, HookCommandError)]
        assert len(dicts) == 1 and len(errors) == 1 and errors[0].status_code == 409
        assert errors[0].detail in (SVC.BUSY_DETAIL, SVC.ALREADY_ATTACHED)
        assert len(h.drv.calls_named("attach")) == 1 and h.svc.state == HookState.ATTACHED
        with pytest.raises(HookCommandError) as ei:
            await h.svc.command("attach")
        assert ei.value.detail == "이미 부착된 세션 → 분리 후 재시도"
        await h.svc.command("detach")
        assert h.svc.state == HookState.IDLE and "후킹 세션 종료 (요청)" in h.logs()
        await h.svc.stop()
        await h.svc.stop()
        await asyncio.wait_for(h.task, 5)
        assert not h.drv.calls_named("eternalize")
        with pytest.raises(HookCommandError) as ei2:
            await h.svc.command("attach")
        assert ei2.value.status_code == 409
    run(main())


@pytest.mark.parametrize("policy, expected_state", [("strict", "error"), ("warn", "attached"), ("ignore", "attached")])
def test_hello_version_policy_and_skew(tmp_path, policy, expected_state):
    write_script(tmp_path, "my_custom", mode="custom")
    msg = hello("my_custom", fridaVersion="17.20.1", deviceNow=1_700_000_000_000 + 5000)

    async def main() -> None:
        h = await Harness(tmp_path, [("message", "my_custom", msg, None, 0.1)], cfg={"version_policy": policy}).start(1.0)
        st = h.svc.status()
        assert st["state"] == expected_state and st["frida"]["server"] == "17.20.1" and st["frida"]["version_match"] is False
        text = "frida-server 버전 차이: 호스트 17.26.2, 기기 17.20.1 → 동일 버전 권고 (minor 차이는 일부 기능 미동작 가능)"
        level = {"strict": "error", "warn": "warn", "ignore": "info"}[policy]
        assert text in h.logs(level)
        if policy == "strict":
            assert st["diagnostic"] == text and h.drv.calls_named("detach")
        assert 4800 <= st["skew_ms"] <= 5000 and f"기기·호스트 시각 차이 {st['skew_ms'] / 1000:.1f}초 → 귀속 창 보정 적용" in h.logs("warn")
        assert st["signals"]["skew_ms"] == st["skew_ms"] and st["signals"]["frida_server"] == "17.20.1"
        await h.stop()
    run(main())


def test_reachability_notifications_follow_buffer_state(tmp_path):
    write_script(tmp_path, "my_custom", mode="custom")

    async def main() -> None:
        h = await Harness(tmp_path, [("detach", "process-terminated", None, 2.0)], cfg={"reconnect": False}).start(1.0)
        assert h.bridge.reachable_changes == [False, True]
        await h.vt.advance(2.0)
        assert h.svc.state == HookState.DETACHED and h.bridge.reachable_changes == [False, True, False]      # 빈 버퍼 → 비도달
        await h.stop()
        g = await Harness(tmp_path, [("message", "my_custom", evidence("my_custom"), None, 0.1), ("detach", "process-terminated", None, 2.0)],
                          cfg={"reconnect": False}).start(1.0)
        await g.vt.advance(2.0)
        assert g.svc.state == HookState.DETACHED and g.bridge.reachable_changes == [False, True]          # 버퍼 보유 → 도달 유지
        await g.stop()
    run(main())


def test_message_policies_invalid_limit_file_saving_and_markers(tmp_path):
    write_script(tmp_path, "obs", mode="observe", items="STORAGE-01")
    write_script(tmp_path, "cus", mode="custom", items="STORAGE-01")
    bad = {"schema": P.SCHEMA, "kind": "evidence", "script": "obs", "seq": 1, "ts": 1, "tid": 1, "api": "x"}
    steps = [("message", "obs", finding("obs"), None, 0.1), ("message", "obs", verdict("obs", "STORAGE-01"), None, 0.1),
             ("message", "cus", verdict("cus", "CRYPTO-01"), None, 0.1), ("message", "cus", verdict("cus", "STORAGE-01", "review"), None, 0.1)]
    steps += [("message", "obs", bad, None, 0.1)] * 5
    steps += [("message", "cus", {"schema": P.SCHEMA, "kind": "file", "script": "cus", "seq": 9, "ts": 1, "tid": 1, "name": "page.html",
                                  "mime": "text/html", "size": 30}, b"<p>Bearer abcdefghijklmnopqrstuvwxyz0123 alice@demo.test</p>", 0.2),
              ("message", "cus", {"schema": P.SCHEMA, "kind": "file", "script": "cus", "seq": 10, "ts": 1, "tid": 1, "name": "big.bin",
                                  "mime": "application/octet-stream"}, b"x" * 5000, 0.2),
              ("message", "cus", {"schema": P.SCHEMA, "kind": "log", "script": "cus", "seq": 11, "ts": 1, "tid": 1, "level": "warn",
                                  "msg": "user alice@demo.test logged"}, None, 0.3),
              ("message", "cus", {"schema": P.SCHEMA, "kind": "progress", "script": "cus", "seq": 12, "ts": 1, "tid": 1, "phase": "hooked",
                                  "hooked": 2, "failed": 0}, None, 0.3)]

    async def main() -> None:
        h = await Harness(tmp_path, steps, cfg={"max_file_bytes": 1024}, markers=["alice@demo.test"], mask_mode="full").start(1.0)
        logs = h.logs()
        assert "관측 스크립트의 finding 메시지 무시 → mode=custom 으로 선언 (obs)" in logs
        assert "verdict 메시지는 custom 스크립트만 허용 → 무시 (obs, mode=observe)" in logs
        assert "verdict 대상 항목이 머리말 items 에 없음: CRYPTO-01 (cus)" in logs
        assert len([m for m in logs if m.startswith("잘못된 메시지 (args 누락 (kind=evidence)) → 스키마 xraygun.hook/1 확인")]) == 3
        st = h.svc.status()
        assert st["counts"]["invalid"] == 5 and st["counts"]["verdict"] == 1 and st["counts"]["file"] == 2 and st["counts"]["finding"] == 0
        assert list(h.svc.buffers.verdicts) == [("cus", "STORAGE-01")]
        obs_events = h.svc.events(["obs"])
        assert any(e.kind == "log" and e.msg.startswith("finding 무시 (mode=observe)") for e in obs_events)
        files = [e for e in h.svc.events(["cus"]) if e.kind == "file"]
        assert files[0].path.endswith("_page.html.txt") and files[0].path.startswith(f"hooks/{st['session_id']}/cus/")
        saved = (h.tmp / "evidence" / files[0].path).read_text(encoding="utf-8")
        assert "Bearer <masked:30>" in saved and "<marker:1>" in saved and "alice@demo.test" not in saved
        assert files[1].path is None and "파일 증적 용량 상한 초과 → 저장 생략: big.bin" in logs
        assert "[cus] user <marker:1> logged" in logs
        assert h.script("cus").progress == {"phase": "hooked", "hooked": 2, "failed": 0}
        assert (h.tmp / "evidence" / "hooks" / st["session_id"] / "cus.log").read_text(encoding="utf-8").count("warn:") == 1
        snap = h.svc.snapshot(["cus"])
        assert files[0].path in snap.files
        await h.stop()
    run(main())


def test_mask_mode_default_is_off_and_the_factory_passes_the_setting(tmp_path):
    from xraygun.hooks import make_hooks
    target = Target(platform="android", package="com.example.app", device="R3CN30ABCD", evidence_dir=str(tmp_path / "evidence"))
    cfg = HooksConfig(enabled=True, scripts_dir=str(tmp_path / "hooks"), builtin="none")
    assert HookService(target, cfg, project_dir=tmp_path).mask_mode == "off"
    for device in ("R3CN30ABCD", "demo"):
        target.device = device
        assert make_hooks(target, cfg, evidence_dir=None, project_dir=tmp_path).mask_mode == "off"
        assert make_hooks(target, cfg, evidence_dir=None, project_dir=tmp_path, mask_mode="full").mask_mode == "full"


def test_mask_mode_off_keeps_original_values_while_facts_equal_the_full_mode(tmp_path):
    """mask_mode off(기본): 이벤트·jsonl·로그·파일 증적·크래시 보고에 원문 저장. 종류·API·태그·항목·병합 수·판정은 full 과 같고, partial 은 full 과 같은 결과."""
    secrets = ["Zx9TfQ2pL7mN4vB8kQ", "abcdefghijklmnopqrstuvwxyz0123", "alice@demo.test"]
    prefs = evidence("cus", api="android.app.SharedPreferencesImpl$EditorImpl.putString", args=["auth_token", secrets[0]], tags=["prefs-write", "plaintext-sensitive"],
                     items=["STORAGE-01"])
    steps = [("message", "cus", prefs, None, 0.1), ("message", "cus", prefs, None, 0.1),
             ("message", "cus", verdict("cus", "STORAGE-01"), None, 0.1),
             ("message", "cus", {"schema": P.SCHEMA, "kind": "file", "script": "cus", "seq": 9, "ts": 1, "tid": 1, "name": "page.html", "mime": "text/html", "size": 30},
              f"<p>Bearer {secrets[1]} {secrets[2]}</p>".encode(), 0.2),
             ("message", "cus", {"schema": P.SCHEMA, "kind": "log", "script": "cus", "seq": 11, "ts": 1, "tid": 1, "level": "warn", "msg": f"user {secrets[2]} logged"}, None, 0.3),
             ("detach", "process-terminated", FakeCrash(summary=f"signal 6 token={secrets[0]}", report=f"Bearer {secrets[1]}\nuser {secrets[2]}"), 0.5)]
    seen: dict[str, tuple] = {}

    async def main(mode: str) -> None:
        root = tmp_path / mode
        root.mkdir()
        write_script(root, "cus", mode="custom", items="STORAGE-01", platforms="android")
        h = Harness(root, steps, markers=[secrets[2]], cfg={"reattach": False}, items={"STORAGE-01": item_with_hook("STORAGE-01", ["cus"])}, mask_mode=mode)
        await h.start(2.0)
        source = next(iter(h.drv.scripts.values())).source
        const = json.loads(re.search(r"const __XRAYGUN__ = (\{.*?\});\n", source).group(1))
        session = h.sessions_dir() / h.svc.session_id
        events = [e for e in h.svc.events(["cus"]) if e.kind != "hello"]
        counts = {k: v for k, v in h.svc.status()["counts"].items()}
        await h.stop()
        text = "\n".join(p.read_text(encoding="utf-8") for p in sorted(session.rglob("*")) if p.is_file() and p.name != "session.json")
        assert any(p.name.startswith("crash_") for p in session.iterdir()) and any(p.name.endswith("page.html.txt") for p in session.rglob("*"))
        facts = [(e.kind, e.api, e.tags, e.items, e.count, e.status, e.item, e.level, e.name, bool(e.path)) for e in events]
        seen[mode] = (facts, counts, const["mask"], events, text, "\n".join(h.logs()))

    for mode in ("off", "partial", "full"):
        run(main(mode))
    assert [seen[m][2] for m in ("off", "partial", "full")] == ["off", "full", "full"]          # 스크립트 상수: partial 은 full 로 전달
    assert all(seen[m][:2] == seen["full"][:2] for m in seen), [seen[m][:2] for m in seen]
    events, text, logs = seen["off"][3:]
    assert events[0].args == ["auth_token", secrets[0]] and events[0].count == 2 and f"[cus] user {secrets[2]} logged" in logs
    assert all(s in text for s in secrets) and f"token={secrets[0]}" in text and "<masked:" not in text and "<marker:" not in text
    for mode in ("partial", "full"):
        events, text, logs = seen[mode][3:]
        assert events[0].args == ["auth_token", "<masked:18>"] and "[cus] user <marker:1> logged" in logs
        assert not any(s in text or s in logs for s in secrets) and "<masked:" in text and "<marker:1>" in text


def test_on_scripts_changed_marks_stale_and_relints(tmp_path):
    path = write_script(tmp_path, "my_custom", mode="custom")

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        assert h.script("my_custom").state == "loaded" and not h.script("my_custom").stale
        path.write_text(path.read_text(encoding="utf-8") + "send(2);\n", encoding="utf-8")
        import os
        st = path.stat()
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
        h.svc.on_scripts_changed([str(path)])
        await h.vt.advance(0.5)
        assert h.script("my_custom").stale is True
        assert "스크립트 변경 감지: my_custom → xraygun hooks load my_custom 또는 xraygun hooks restart 로 적용" in h.logs("warn")
        assert h.svc.scripts()[0]["stale"] is True
        write_script(tmp_path, "fresh_one", mode="custom")
        h.svc.on_scripts_changed([str(tmp_path / "hooks" / "fresh_one.js")])
        await h.vt.advance(0.5)
        assert "fresh_one" in h.svc.catalogue
        await h.stop()
    run(main())


def test_scripts_with_lint_errors_are_not_autorun_until_fixed(tmp_path):
    """E2E-05: lint 오류(치환하지 않은 템플릿 자리표시자)가 있는 프로젝트 스크립트는 부착 시 자동 적용하지 않고 error 상태에 첫 오류를 남긴다
    (증적 파일 없음, 수동 load 는 422); 자리표시자를 채우고 변경 감지 뒤 load 하면 적용된다."""
    path = write_script(tmp_path, "ph", mode="custom", body='const C = xr.javaUse("__CLASS__");\ngm.hookAll(C, "__METHOD__", function () {});\nsend(1);\n')
    write_script(tmp_path, "fine", mode="custom")

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        assert h.svc.state == HookState.ATTACHED and h.script("fine").state == "loaded" and "fine" in h.drv.scripts
        ph = h.script("ph")
        assert ph.state == "error" and ph.error == SCRIPTS.PLACEHOLDER_ISSUE.format(token="__CLASS__") and "ph" not in h.drv.scripts
        assert "자동 적용 제외 (lint 오류 2건): ph → xraygun hooks lint 로 확인" in h.logs("warn")
        assert not (h.tmp / "evidence" / "hooks" / h.svc.session_id / "ph.jsonl").exists()
        row = next(s for s in h.svc.scripts() if s["name"] == "ph")
        assert row["state"] == "error" and row["lint"]["errors"] == 2
        with pytest.raises(HookCommandError) as ei:
            await h.svc.command("load", script="ph")
        assert ei.value.status_code == 422 and any("템플릿 자리표시자 미치환: __CLASS__" in i["message"] for i in ei.value.issues)
        path.write_text(path.read_text(encoding="utf-8").replace("__CLASS__", "com.example.Prefs").replace("__METHOD__", "putString"), encoding="utf-8")
        import os
        st = path.stat()
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
        h.svc.on_scripts_changed([str(path)])
        await h.vt.advance(0.5)
        await h.command("load", script="ph")
        assert h.script("ph").state == "loaded" and "ph" in h.drv.scripts
        assert_wording(h.logs())
        await h.stop()
    run(main())


def test_session_pruning_and_evidence_free_mode(tmp_path):
    for i in range(25):
        _write_old_session(tmp_path, f"hk-2023110{i // 10}-00{i % 10}000-{i}", hours_ago=100 + i, events=1)

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        remaining = {p.name for p in (tmp_path / "evidence" / "hooks").iterdir() if p.is_dir()}
        assert len(remaining) == 21 and h.svc.session_id in remaining and any(m.startswith("오래된 후킹 세션 정리: 5개") for m in h.logs())
        await h.stop()
        g = await Harness(tmp_path, [("message", "x", evidence("x"), None, 0.1)], evidence=False).start(1.0)
        assert g.svc.state == HookState.ATTACHED and g.svc.status()["evidence_dir"].startswith("hooks/") and g.svc.writer is not None
        assert not g.svc.writer.enabled
        await g.stop()
    run(main())


def test_frida_unavailable_puts_service_in_error(tmp_path, monkeypatch):
    import xraygun.hooks.driver as driver_mod

    class Missing:
        def __init__(self, loop=None):
            raise FridaUnavailable("No module named 'frida'")
    monkeypatch.setattr(driver_mod, "RealFridaDriver", Missing)

    async def main() -> None:
        vt = VirtualTime()
        target = Target(platform="android", package="com.example.app", device="X")
        svc = HookService(target, HooksConfig(enabled=True, scripts_dir=str(tmp_path / "hooks"), builtin="none"), driver=None, evidence_dir=None,
                          project_dir=tmp_path, clock=vt.clock, sleep=vt.sleep, schedule=vt.schedule)
        bridge = FakeEngineBridge(target=target)
        task = asyncio.get_running_loop().create_task(svc.run(bridge))
        await vt.wait_real(lambda: svc.state != HookState.IDLE or task.done())      # 카탈로그 준비(실시간 스레드) 뒤의 오류 전이를 기다린다
        await vt.advance(1.0)
        st = svc.status()
        assert st["state"] == "error" and st["diagnostic"] == SVC.FRIDA_MISSING and st["message"].startswith("오류: frida 패키지 미설치")
        assert svc.description.startswith("frida 미설치") and f"후킹 서비스 오류: {SVC.FRIDA_MISSING}" in bridge.log_messages("error")
        again = await svc.command("attach")
        assert again["state"] == "error" and again["diagnostic"] == SVC.FRIDA_MISSING
        await svc.stop()
        await asyncio.wait_for(task, 5)
    run(main())


def test_on_device_false_is_a_hint_and_device_lost_when_probe_fails(tmp_path):
    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        await h.svc.on_device(False)
        await h.vt.advance(3.5)
        assert h.svc.state == HookState.ATTACHED and "기기 모니터 미연결 통지 → 후킹 서비스 기기 도달 확인, 계속 관측" in h.logs()
        await h.stop()
        g = await Harness(tmp_path, [("params", DEFAULT_PARAMS), ("params", frida_exc("TransportError", "gone"))], cfg={"reconnect": False}).start(1.0)
        await g.svc.on_device(False)
        await g.vt.advance(3.5)
        assert g.svc.state == HookState.DETACHED and g.svc.status()["device_reachable"] is False
        assert "기기 연결 끊김 (device-lost) → USB 연결·adb/usbmuxd 상태 확인 후 자동 재부착 대기" in g.logs()
        await g.stop()
    run(main())


def test_router_bindings_from_bridge_specs_and_headers(tmp_path):
    write_script(tmp_path, "my_custom", mode="custom", items="AUTH-02")
    items = {"CRYPTO-01": item_with_hook("CRYPTO-01", ["builtin:crypto_params", "my_custom"]),
             "RESILIENCE-10": CheckItem(id="RESILIENCE-10", group="R", title="r", checks=[CheckSpec("hook.probe", {}, interval=20)]),
             "AUTH-02": CheckItem(id="AUTH-02", group="A", title="a")}

    async def main() -> None:
        h = await Harness(tmp_path, [], items=items).start(1.0)
        bindings = h.svc.router.bindings
        assert ("CRYPTO-01", "hook.observe") in bindings["crypto_params"] and ("CRYPTO-01", "hook.observe") in bindings["crypto_params_android"]
        assert ("CRYPTO-01", "hook.observe") in bindings["my_custom"] and ("AUTH-02", "hook.observe") in bindings["my_custom"]
        assert ("RESILIENCE-10", "hook.probe") in bindings["hook_detection_probe_android"]
        h.drv.fire_message(h.drv.scripts["my_custom"], {"type": "send", "payload": finding("my_custom", items=["AUTH-02", "CODE-01"])}, None)
        await h.vt.advance(2.5)
        assert ("AUTH-02", {"hook.observe"}, "hook") in h.bridge.triggers
        assert "미연결 항목 CODE-01 (my_custom) → autobind 비활성 또는 체크리스트 스펙 없음, 로그로만 기록" in h.logs()
        h.svc.reset_item("AUTH-02")
        assert h.svc.autobind is True and h.svc.scripts_dir == str(tmp_path / "hooks")
        await h.stop()
    run(main())


def test_threaded_delivery_and_no_driver_call_inside_callbacks(tmp_path):
    write_script(tmp_path, "my_custom", mode="custom")

    async def main() -> None:
        h = Harness(tmp_path, [], driver={"threaded": True})
        await h.start(1.0)
        script = h.drv.scripts["my_custom"]
        for i in range(5):
            h.drv.fire_message(script, {"type": "send", "payload": evidence("my_custom", args=[f"v{i}"])}, None)
        h.drv.fire_log(script, "info", "console line")
        await h.vt.advance(0.5)
        for _ in range(10):
            await asyncio.sleep(0.01)
        events = h.svc.events(["my_custom"])
        assert len([e for e in events if e.kind == "evidence"]) == 5 and any(e.kind == "log" and e.msg == "console line" for e in events)
        assert not any("콜백 안에서 호출됨" in m for m in h.logs()) and not any("메시지 처리 오류" in m for m in h.logs())
        await h.stop()
    run(main())


@pytest.mark.parametrize("exc, ctx, fragment", [
    (FridaUnavailable("x"), {}, "frida 패키지 미설치 → x-raygun 폴더에서 pip install -e '.[hooks]'"),
    (frida_exc("InvalidArgumentError", "device not found"), {"device_id": "abc"}, "기기 미검출 (abc)"),
    (frida_exc("ServerNotRunningError", "x"), {}, "frida-server 연결 실패"),
    (frida_exc("ProtocolError", "x"), {"host_version": "17.26.2"}, "호스트 frida 17.26.2 와 동일 버전"),
    (frida_exc("ProtocolError", "the connection is closed"), {"host_version": "17.26.2", "attempt": 1, "attempts_max": 10},
     "frida 연결 끊김 (reason=transport) → USB 연결·frida-server 상태 확인 후 자동 재접속 1/10"),
    (frida_exc("NotSupportedError", "Need Gadget to attach on jailed iOS"), {}, "Gadget 없이는 계측 불가"),
    (frida_exc("ProcessNotFoundError", "ambiguous name; it matches: a (pid: 1), b (pid: 2)"), {}, "프로세스명 중복 일치 (a (pid: 1), b (pid: 2))"),
    (frida_exc("ProcessNotFoundError", "unable to find process"), {"attempt": 2}, "앱 프로세스 소멸 → 재탐지 (2/3)"),
    (frida_exc("ProcessNotFoundError", "unable to find process"), {"attempt": 2, "attempts_max": 10}, "앱 프로세스 소멸 → 재부착 시도 2/10"),
    (frida_exc("ServerNotRunningError", "x"), {}, "frida-server 연결 실패"),
    (frida_exc("TimedOutError", "x"), {"phase": "spawn", "attach_timeout": 20}, "앱 기동 대기 시간 초과 (20초, 기기 측 20초 제한)"),
    (asyncio.TimeoutError(), {"attach_timeout": 20}, "부착 시간 초과 (20초)"),
    (frida_exc("ProcessNotRespondingError", "unexpectedly timed out trying to sync up with agent"), {}, "앱 프로세스 무응답 → 기기 화면을 켜고 앱을 화면에 띄운 뒤 재시도"),
    (frida_exc("ExecutableNotFoundError", "x"), {"package": "p"}, "앱 기동 실패 (p)"),
    (frida_exc("PermissionDeniedError", "x"), {}, "계측 권한 거부"),
    (frida_exc("TransportError", "x"), {"reason": "connection-terminated", "attempt": 1, "attempts_max": 10}, "frida 연결 끊김 (reason=connection-terminated) → USB 연결·frida-server 상태 확인 후 자동 재접속 1/10"),
    (frida_exc("InvalidOperationError", "script has been destroyed"), {}, ""),
    (frida_exc("AddressInUseError", "x"), {}, "원격 frida-server 주소 사용 중"),
    (frida_exc("OperationCancelledError", "x"), {}, "후킹 작업 취소 (요청)"),
    (AttributeError("'_frida.SessionOptions' object has no attribute 'bogus'"), {}, "지원하지 않는 세션 옵션"),
    (RuntimeError("boom"), {}, "후킹 서비스 오류: RuntimeError: boom"),
])
def test_diagnose_table(exc, ctx, fragment):
    text = diagnose(exc, **ctx)
    assert fragment in text if fragment else text == ""
    assert not POLITE.search(text) and not EMOJI.search(text)
    assert SVC.failure_disposition(frida_exc("InvalidOperationError", "x")) == "ignore" and SVC.failure_disposition(RuntimeError()) == "error"
    assert SVC.failure_disposition(frida_exc("TransportError", "x")) == "detached" and SVC.failure_disposition(frida_exc("ProcessNotFoundError", "x")) == "retry"
    assert SVC.failure_disposition(frida_exc("ServerNotRunningError", "x")) == "server-wait"
    assert SVC.failure_disposition(frida_exc("NotSupportedError", "Need Gadget to attach on jailed iOS")) == "server-wait"
    assert SVC.failure_disposition(SVC.JailedDeviceError("x")) == "server-wait" and SVC.diagnose(SVC.JailedDeviceError("x")) == SVC.JAILED_TEXT


def test_fixed_names_and_labels():
    assert SVC.STATE_KO == {"idle": "미부착", "connecting": "연결 중", "waiting": "앱 대기", "spawned": "기동 후 부착 중", "attached": "부착됨",
                            "detached": "분리됨", "error": "오류"}        # idle 은 '미부착' (E2E-12, B71): '앱 대기'(waiting) 와 구분
    assert SVC.SCRIPT_STATE_KO["destroyed"] == "소멸" and SVC.WAIT_POLL_SECONDS == 3 and SVC.PROBE_GRACE_DEFAULT == 20
    assert set(SVC.COMMAND_ACTIONS) >= {"attach", "detach", "restart", "load", "unload", "reload", "probe", "import"}
    assert [s.value for s in HookState] == ["idle", "connecting", "waiting", "spawned", "attached", "detached", "error"]
    from xraygun.hooks import make_hooks
    assert make_hooks(Target(platform="android"), HooksConfig(enabled=False), evidence_dir=None, project_dir=None) is None
    svc = make_hooks(Target(platform="android", device="R3CN30ABCD"), HooksConfig(enabled=True), evidence_dir=None, project_dir=None)
    assert isinstance(svc, HookService) and svc.enabled and svc.driver is None and svc.description.startswith("frida")


def test_pii_markers_reach_only_scripts_whose_header_declares_the_param(tmp_path):
    """traffic.pii_markers(서비스 markers)는 머리말 params 가 pii_markers 를 선언한 스크립트(sdk_data_*)에만 params.pii_markers 로 전달되고,
    hooks.params 나 머리말의 비어 있지 않은 기본값이 있으면 그 값을 유지한다 (G2b 인터페이스 요청: 스크립트가 marker 태그를 붙이려면 값이 필요)."""
    write_script(tmp_path, "sdk_like", mode="observe", items="PRIVACY-09", params='{"pii_markers": [], "rate": 20}')
    write_script(tmp_path, "plain", mode="observe", items="STORAGE-01", params='{"rate": 5}')
    write_script(tmp_path, "pinned", mode="observe", items="PRIVACY-09", params='{"pii_markers": ["x@y.test"]}')
    write_script(tmp_path, "configured", mode="observe", items="PRIVACY-09", params='{"pii_markers": []}')
    markers = ["alice@demo.test", "010-1234-5678"]

    def init_params(h: Harness) -> dict[str, dict]:
        """__XRAYGUN__ 상수(스크립트 소스 머리)에 실리는 params: 로드된 런타임마다 _init_const 로 다시 만든다."""
        return {name: h.svc._init_const(rt, "early")["params"] for name, rt in h.svc.runtimes.items()}

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"params": {"configured": {"pii_markers": ["cfg@demo.test"]}}}, markers=markers).start(1.0)
        assert {s["name"] for s in h.svc.status()["scripts"] if s["state"] == "loaded"} == {"sdk_like", "plain", "pinned", "configured"}
        inits = init_params(h)
        assert inits["sdk_like"]["pii_markers"] == markers and inits["sdk_like"]["rate"] == 20
        assert "pii_markers" not in inits["plain"] and inits["plain"]["rate"] == 5
        assert inits["pinned"]["pii_markers"] == ["x@y.test"] and inits["configured"]["pii_markers"] == ["cfg@demo.test"]
        assert "alice@demo.test" not in json.dumps(h.svc.status())                                   # 상태에는 마커 값이 노출되지 않는다
        await h.stop()
        g = await Harness(tmp_path, []).start(1.0)                                                   # markers 없음 → 머리말 기본값 그대로
        inits = init_params(g)
        assert inits["sdk_like"]["pii_markers"] == [] and inits["pinned"]["pii_markers"] == ["x@y.test"]
        await g.stop()

    run(main())


# ---------------------------------------------------------------------------- 수정 회귀 (FIX-hooks)

def _init_of(h: Harness, name: str) -> dict:
    """가짜 드라이버가 받은 소스 머리의 __XRAYGUN__ 상수."""
    src = h.drv.scripts[name].source
    return json.loads(re.search(r"const __XRAYGUN__ = (\{.*?\});\n", src).group(1))


@pytest.mark.parametrize("exc_name, reason", [("ServerNotRunningError", "connection-terminated"), ("TransportError", "connection-terminated"),
                                              ("InvalidOperationError", "device-lost"), ("InvalidArgumentError", "device-lost")])
def test_waiting_connection_loss_goes_detached_and_reattaches_when_app_appears(tmp_path, exc_name, reason):
    """H1: waiting 의 3초 확인 중 연결 소실 → detached(+ 기기 연결 끊김 로그) → 재탐지로 앱 실행을 다시 감지해 부착."""
    steps = [("apps", []), ("apps", frida_exc(exc_name, "device not found" if exc_name == "InvalidArgumentError" else "gone")), ("apps", [4242])]

    async def main() -> None:
        h = await Harness(tmp_path, steps, cfg={"reconnect_delay": 1}).start(1.0)
        assert h.svc.state == HookState.WAITING
        await h.vt.advance(2.5)                                         # 3초 확인 1회 (재탐지는 reconnect_delay 1초 뒤)
        st = h.svc.status()
        assert st["state"] == "detached" and st["device_reachable"] is False and st["detached"]["reason"] == reason
        assert SVC.DEVICE_LOST_TEXT in h.logs("warn") and h.svc._reconnect_task is not None
        await h.vt.advance(5.0)
        assert h.svc.state == HookState.ATTACHED and h.svc.pid == 4242 and h.svc._attempt == 0
        assert_wording(h.logs())
        await h.stop()
    run(main())


def test_absence_basis_counts_only_app_events_not_hello_or_progress(tmp_path):
    """H2: hello·progress 만 있는 세션은 부재 판정 근거(events_total) 가 0 → absent_status pass 가 아니라 review."""
    from xraygun.checks import hook as H
    from xraygun.checks.base import CheckContext
    write_script(tmp_path, "storage_obs", mode="observe", platforms="android")
    progress = {"schema": P.SCHEMA, "kind": "progress", "script": "storage_obs", "seq": 2, "ts": 1, "tid": 1, "phase": "hooked", "hooked": 5, "failed": 0}
    steps = [("message", "storage_obs", hello("storage_obs"), None, 0.1), ("message", "storage_obs", progress, None, 0.2)]

    async def main() -> None:
        h = await Harness(tmp_path, steps).start(1.0)
        await h.vt.advance(25.0)
        snap = h.svc.snapshot(["storage_obs"])
        assert snap.attached_seconds >= 20 and snap.events_total == 0 and {e.kind for e in snap.events} == {"hello", "progress"}
        item = CheckItem(id="STORAGE-01", group="STORAGE", title="t", checks=[CheckSpec("hook.observe", {"scripts": ["storage_obs"]})])
        params = {"scripts": ["storage_obs"], "fail_tags": ["plaintext-sensitive"], "other_status": "ignore", "absent_status": "pass",
                  "min_session_seconds": 20}
        res = await asyncio.to_thread(H.hook_observe, CheckContext(target=h.target, item=item, state={}, hooks=h.svc), params)
        assert res.status == "review" and res.summary.startswith("관찰 ") and "앱 이벤트 0건" in res.summary
        h.drv.fire_message(h.drv.scripts["storage_obs"], {"type": "send", "payload": evidence("storage_obs", tags=["other"])}, None)
        await h.vt.advance(0.3)
        assert h.svc.snapshot(["storage_obs"]).events_total == 1
        res2 = await asyncio.to_thread(H.hook_observe, CheckContext(target=h.target, item=item, state={}, hooks=h.svc), params)
        assert res2.status == "pass"
        await h.stop()
    run(main())


def test_restore_chain_survives_two_restarts_with_cumulative_seconds(tmp_path):
    """H3: 복원 이벤트가 새 세션 jsonl 로 이월되고 session.json 이 누적 부착 시간·병합 세션을 남겨 두 번째 재시작 뒤에도 첫 관측이 남는다."""
    write_script(tmp_path, "crypto_obs", mode="observe", platforms="android")

    async def one(offset: float, api: str, tag: str):
        steps = [("message", "crypto_obs", hello("crypto_obs"), None, 0.1),
                 ("message", "crypto_obs", evidence("crypto_obs", api=api, args=(api,), tags=[tag]), None, 0.5)]
        h = Harness(tmp_path, steps)
        h.vt.clock.advance(offset)
        await h.start(1.0)
        await h.vt.advance(30.0)
        snap, st = h.svc.snapshot(["crypto_obs"]), h.svc.status()
        await h.stop()
        return st, snap

    async def main() -> None:
        st1, _ = await one(0, "Cipher.getInstance(AES/ECB)", "ecb")
        st2, snap2 = await one(600, "Cipher.getInstance(AES/GCM)", "cipher")
        st3, snap3 = await one(1200, "MessageDigest.getInstance(SHA-256)", "digest")
        assert st2["restored_from"] == st1["session_id"] and st3["restored_from"] == st2["session_id"]
        apis = {e.api: e.restored for e in snap3.events if e.kind == "evidence"}
        assert apis == {"Cipher.getInstance(AES/ECB)": True, "Cipher.getInstance(AES/GCM)": True, "MessageDigest.getInstance(SHA-256)": False}
        assert snap2.signals.restored_seconds >= 30 and snap3.signals.restored_seconds >= 60 and snap3.attached_seconds >= 90
        root = tmp_path / "evidence" / "hooks"
        info2 = json.loads((root / st2["session_id"] / "session.json").read_text(encoding="utf-8"))
        info3 = json.loads((root / st3["session_id"] / "session.json").read_text(encoding="utf-8"))
        assert info2["attached_seconds"] >= 60 and info2["merged_sessions"] == [st1["session_id"]]
        assert info3["attached_seconds"] >= 90 and set(info3["merged_sessions"]) == {st1["session_id"], st2["session_id"]}
        lines2 = [json.loads(l) for l in (root / st2["session_id"] / "crypto_obs.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
        assert [(l["api"], l["restored"]) for l in lines2 if l.get("kind") == "evidence"] == [("Cipher.getInstance(AES/ECB)", True),
                                                                                           ("Cipher.getInstance(AES/GCM)", False)]
        assert all(l["session"] == st2["session_id"] for l in lines2 if l.get("kind") == "evidence")
    run(main())


def test_restore_runs_at_service_start_while_waiting(tmp_path):
    """M1: 앱 미실행(waiting) 상태로 재시작해도 시작 시 복원 → hook.observe 가 이전 근거로 판정 (skip 아님)."""
    from xraygun.checks import hook as H
    from xraygun.checks.base import CheckContext
    write_script(tmp_path, "crypto_obs", mode="observe", platforms="android")
    steps = [("message", "crypto_obs", hello("crypto_obs"), None, 0.1),
             ("message", "crypto_obs", evidence("crypto_obs", api="Cipher.getInstance", args=("AES/ECB/PKCS5Padding",), tags=["ecb"]), None, 0.5)]

    async def main() -> None:
        h1 = await Harness(tmp_path, steps).start(1.0)
        await h1.vt.advance(20.0)
        old = h1.svc.session_id
        await h1.stop()
        h2 = Harness(tmp_path, [("apps", [])])
        h2.vt.clock.advance(600)
        await h2.start(1.0)
        st = h2.svc.status()
        assert st["state"] == "waiting" and st["restored_from"] == old and st["restored_events"] == 2 and h2.svc.reachable()
        assert st["session_id"] is None and h2.svc.snapshot(["crypto_obs"]).files == [f"hooks/{old}/crypto_obs.jsonl"]
        item = CheckItem(id="CRYPTO-01", group="CRYPTO", title="t", checks=[CheckSpec("hook.observe", {"scripts": ["crypto_obs"]})])
        res = await asyncio.to_thread(H.hook_observe, CheckContext(target=h2.target, item=item, state={}, hooks=h2.svc),
                                      {"scripts": ["crypto_obs"], "fail_tags": ["ecb"], "absent_status": "pass"})
        assert res.status == "fail" and f"복원 세션 {old} 포함 (2건)" in res.evidence
        await h2.stop()
    run(main())


def test_import_refuses_repeats_current_session_overlap_and_traversal(tmp_path):
    """M2·SEC-05: 이미 병합된 세션·현재 세션·병합 세션을 포함한 세션은 409, 형식이 아니거나 hooks/ 밖이면 404, 패키지 없으면 409."""
    write_script(tmp_path, "my_custom", mode="custom", items="STORAGE-01")
    _write_old_session(tmp_path, "hk-20231114-200000-1111", hours_ago=1.0)
    _write_old_session(tmp_path, "hk-20231114-190000-2222", hours_ago=2.0)
    chained = _write_old_session(tmp_path, "hk-20231114-180000-3333", hours_ago=3.0)
    info = json.loads((chained / "session.json").read_text(encoding="utf-8"))
    info["merged_sessions"] = ["hk-20231114-200000-1111"]
    (chained / "session.json").write_text(json.dumps(info), encoding="utf-8")
    nopkg = _write_old_session(tmp_path, "hk-20231114-170000-4444", hours_ago=4.0)
    raw = json.loads((nopkg / "session.json").read_text(encoding="utf-8"))
    raw.pop("package")
    (nopkg / "session.json").write_text(json.dumps(raw), encoding="utf-8")
    outside = tmp_path / "outside" / "planted"
    outside.mkdir(parents=True)
    (outside / "session.json").write_text(json.dumps({"schema": "xraygun.hooks/1", "package": "com.example.app"}), encoding="utf-8")
    (outside / "my_custom.jsonl").write_text(json.dumps({"seq": 1, "ts": 1, "script": "my_custom", "kind": "evidence", "api": "FORGED", "args": []}) + "\n",
                                             encoding="utf-8")

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        assert h.svc.restored_from == "hk-20231114-200000-1111"
        before = (h.svc.restored_events, h.svc.signals.restored_seconds, h.svc.attached_seconds())
        for sid, code, text in (("hk-20231114-200000-1111", 409, "이미 병합된 후킹 세션: hk-20231114-200000-1111"),
                                (h.svc.session_id, 409, f"이미 병합된 후킹 세션: {h.svc.session_id}"),
                                ("hk-20231114-180000-3333", 409, "이미 병합된 후킹 세션 포함: hk-20231114-200000-1111 → 겹치지 않는 세션만 병합 가능"),
                                ("hk-20231114-170000-4444", 409, "패키지 불일치: - ≠ com.example.app"),
                                ("../outside/planted", 404, "복원할 후킹 세션 없음: ../outside/planted"),
                                (str(outside), 404, f"복원할 후킹 세션 없음: {outside}"),
                                ("hk-nope", 404, "복원할 후킹 세션 없음: hk-nope")):
            with pytest.raises(HookCommandError) as ei:
                await h.svc.command("import", session=sid)
            assert (ei.value.status_code, ei.value.detail) == (code, text)
        assert (h.svc.restored_events, h.svc.signals.restored_seconds, h.svc.attached_seconds()) == before
        st = await h.svc.command("import", session="hk-20231114-190000-2222")
        assert st["restored_events"] == before[0] + 2 and h.svc.signals.restored_seconds == before[1] + 300
        with pytest.raises(HookCommandError) as again:
            await h.svc.command("import", session="hk-20231114-190000-2222")
        assert again.value.status_code == 409 and h.svc.status()["restored_events"] == before[0] + 2
        assert not any(e.api == "FORGED" for e in h.svc.events(None))
        h.svc.writer.flush(force=True)
        carried = (h.sessions_dir() / h.svc.session_id / "my_custom.jsonl").read_text(encoding="utf-8")
        assert carried.count("hk-20231114-190000-2222-v") == 2 and carried.count("hk-20231114-200000-1111-v") == 2   # 이월 (다음 재시작 대비)
        await h.stop()
        info = json.loads((h.sessions_dir() / st["session_id"] / "session.json").read_text(encoding="utf-8"))
        assert info["merged_sessions"] == ["hk-20231114-190000-2222", "hk-20231114-200000-1111"]
    run(main())


def test_event_refs_of_the_restored_session_resolve_from_its_own_jsonl(tmp_path):
    """M3·SEC-05: 재시작 뒤 이전 세션 참조(<old>:<seq>) 는 재번호된 버퍼가 아니라 원 세션 jsonl 로 찾는다. 경로형 참조는 거부."""
    write_script(tmp_path, "a_obs", mode="observe", platforms="android")
    write_script(tmp_path, "b_obs", mode="observe", platforms="android")
    steps = [("message", "b_obs", evidence("b_obs", api="b.firstCall", args=("1",), tags=["x"]), None, 0.2),
             ("message", "a_obs", evidence("a_obs", api="a.secondCall", args=("2",), tags=["y"]), None, 0.4),
             ("message", "b_obs", evidence("b_obs", api="b.thirdCall", args=("3",), tags=["z"]), None, 0.6)]

    async def main() -> None:
        h1 = await Harness(tmp_path, steps).start(1.0)
        await h1.vt.advance(30.0)
        old = h1.svc.session_id
        pinned = {f"{old}:{e.seq}": e.api for e in h1.svc.events(None) if e.kind == "evidence"}
        await h1.stop()
        h2 = Harness(tmp_path, [])
        h2.vt.clock.advance(600)
        await h2.start(1.0)
        assert {ref: getattr(h2.svc.event(ref), "api", None) for ref in pinned} == pinned
        live = [e for e in h2.svc.events(None) if e.kind == "evidence"]
        assert all(e.session == h2.svc.session_id for e in live)
        assert {h2.svc.event(e.ref).api for e in live} == set(pinned.values())          # 새 세션 참조는 새 세션 기준
        assert h2.svc.event(f":{live[0].seq}").api == live[0].api
        outside = tmp_path / "outside_dir"
        outside.mkdir()
        (outside / "notes.jsonl").write_text(json.dumps({"seq": 3, "ts": 1, "script": "x", "kind": "evidence", "api": "OUTSIDE"}) + "\n", encoding="utf-8")
        assert h2.svc.event(f"{outside}:3") is None and h2.svc.event("../../outside_dir:3") is None and h2.svc.event("hk-x/../..:3") is None
        await h2.stop()
    run(main())


def test_catalogue_logs_from_worker_threads_reach_the_bridge_on_the_loop(tmp_path):
    """M7: 카탈로그 준비(워커 스레드)의 '내장 스크립트 대체' 로그가 루프 스레드로 넘어가 엔진에 닿는다 (asyncio debug 위반 없음)."""
    write_script(tmp_path, "logging_android", mode="observe", platforms="android")

    async def main() -> None:
        loop = asyncio.get_running_loop()
        loop.set_debug(True)
        problems: list[str] = []
        loop.set_exception_handler(lambda _l, ctx: problems.append(str(ctx.get("message"))))
        h = Harness(tmp_path, [], cfg={"builtin": "all"})
        await h.start(1.0)
        await h.vt.advance(2.0)
        assert any(m.startswith("내장 스크립트 대체: logging_android → ") for m in h.logs())
        assert not any("카탈로그 준비 오류" in m for _lv, m in h.svc.logs)
        assert h.svc.runtimes["logging_android"].meta.origin == "project"
        await h.stop()
        assert problems == []
    run(main())


def test_background_loader_and_plugin_request_never_load_a_script_twice(tmp_path):
    """M8: load_budget 경과 뒤 백그라운드 로더와 ensure_loaded 가 같은 스크립트를 두 번 만들지 않는다 (해제 수 = 생성 수)."""
    write_script(tmp_path, "a_slow", mode="observe", platforms="android")
    write_script(tmp_path, "b_obs", mode="observe", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, [("load", "a_slow", ("delay", 20))], cfg={"load_budget": 5, "script_timeout": 300}).start(1.0)
        await h.vt.advance(10.0)
        assert h.svc.state == HookState.ATTACHED and h.script("a_slow").state == "loading" and h.script("b_obs").state == "pending"
        assert await asyncio.to_thread(h.svc.ensure_loaded, ["b_obs"], {}) == {"b_obs": "pending"}
        await h.vt.advance(1.0)
        assert h.script("b_obs").state == "loaded"
        await h.vt.advance(20.0)
        creates = [c[1] for c in h.drv.calls_named("create_script")]
        assert creates.count("xraygun/b_obs") == 1 and creates.count("xraygun/a_slow") == 1
        await h.stop()
        assert len(h.drv.calls_named("unload")) == 2
    run(main())


def test_on_device_true_returns_before_a_long_attach(tmp_path):
    """M9: on_device(True) 는 3초 지연 부착을 작업으로 예약하고 바로 반환한다 (엔진 기기 폴링 비차단)."""
    write_script(tmp_path, "slow_obs", mode="observe", platforms="android")
    steps = [("device", frida_exc("InvalidArgumentError", "device not found")), ("device", None), ("load", "slow_obs", ("delay", 20))]

    async def main() -> None:
        h = await Harness(tmp_path, steps, cfg={"reconnect": False, "script_timeout": 300}).start(1.0)
        assert h.svc.state == HookState.DETACHED
        t0 = h.vt.now()
        await h.svc.on_device(True)
        assert h.vt.now() == t0 and h.svc.state == HookState.DETACHED and h.svc._device_attach_task is not None
        await h.svc.on_device(True)                                     # 이미 예약된 부착이 있으면 다시 예약하지 않는다
        assert [m for _lv, m in h.svc.logs].count("기기 재연결 → 후킹 서비스 재시작") == 1
        await h.vt.advance(30.0)
        assert h.svc.state == HookState.ATTACHED and h.script("slow_obs").state == "loaded"
        await h.stop()
    run(main())


def test_manual_unload_is_not_undone_by_plugins_or_reattach(tmp_path):
    """M10: 운영자 unload 는 ensure_loaded·재부착이 되살리지 않고, 명시적 load 가 해제한다."""
    write_script(tmp_path, "my_custom", mode="custom", platforms="android", items="STORAGE-01")
    write_script(tmp_path, "other", mode="custom", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, [("detach", "process-terminated", None, 30.0)], cfg={"reconnect_delay": 1}).start(1.0)
        await h.command("unload", script="my_custom")
        assert h.script("my_custom").state == "unloaded" and h.script("my_custom").manual_unloaded
        assert await asyncio.to_thread(h.svc.ensure_loaded, ["my_custom"], {}) == {"my_custom": "unloaded"}
        await h.vt.advance(2.0)
        assert len([c for c in h.drv.calls_named("create_script") if c[1] == "xraygun/my_custom"]) == 1
        await h.vt.advance(40.0)                                       # 프로세스 종료 → 재부착: 해제한 스크립트는 그대로
        assert h.svc.state == HookState.ATTACHED and h.svc.reconnects == 1
        assert h.script("my_custom").state == "unloaded" and h.script("other").state == "loaded"
        assert len([c for c in h.drv.calls_named("create_script") if c[1] == "xraygun/my_custom"]) == 1
        result = await h.command("load", script="my_custom")
        assert result["state"] == "loaded" and not h.script("my_custom").manual_unloaded
        await h.stop()
    run(main())


def test_run_last_scripts_load_after_observe_scripts_and_the_probe_gate(tmp_path):
    """M11: 머리말 run_last 스크립트는 첫 일괄 적용에서 빠지고 관측 스크립트 로드 완료(probe_gate) 뒤에 적용된다."""
    write_script(tmp_path, "aaa_after_everything", mode="custom", platforms="android", run_last="true")
    write_script(tmp_path, "zzz_observe", mode="observe", platforms="android")
    write_script(tmp_path, "mmm_observe_last", mode="observe", platforms="android", run_last="true")

    async def main() -> None:
        h = await Harness(tmp_path, [("load", "zzz_observe", ("delay", 5))]).start(1.0)
        assert h.script("aaa_after_everything").state == "pending" and h.script("mmm_observe_last").state == "pending"
        assert not h.svc.probe_gate()
        # 플러그인 요청(ensure_loaded)도 게이트 전에는 run_last 스크립트를 당겨 적용하지 않는다
        assert await asyncio.to_thread(h.svc.ensure_loaded, ["aaa_after_everything"], {}) == {"aaa_after_everything": "pending"}
        await h.vt.advance(1.0)
        assert h.script("aaa_after_everything").state == "pending"
        await h.vt.advance(7.0)
        order = [c[1] for c in h.drv.calls_named("create_script")]
        assert order == ["xraygun/zzz_observe", "xraygun/aaa_after_everything", "xraygun/mmm_observe_last"]
        assert h.svc.probe_gate() and all(h.script(n).state == "loaded" for n in ("aaa_after_everything", "zzz_observe", "mmm_observe_last"))
        await h.stop()
    run(main())


def test_spawn_then_attach_failure_resumes_or_kills_the_suspended_app(tmp_path):
    """M12: spawn 성공 뒤 attach 실패 → 일시 정지 앱 재개 (기기가 재개를 거절하면 종료), 진단은 부착 단계로."""
    async def main() -> None:
        h = await Harness(tmp_path, [("spawn", 4243), ("attach", frida_exc("TimedOutError", "timeout was reached"))],
                          cfg={"mode": "spawn", "reconnect": False}).start(1.0)
        await h.vt.advance(5.0)
        calls = [c for c in h.drv.calls if c[0] in ("spawn", "attach", "resume", "kill")]
        assert [c[0] for c in calls] == ["spawn", "attach", "resume"] and calls[-1][1] == 4243
        assert h.svc.state == HookState.DETACHED and h.svc.detail.startswith("부착 시간 초과") and "기동 대기" not in h.svc.detail
        assert "기동 후 부착 실패 → 일시 정지 프로세스 재개 (pid 4243)" in h.logs("warn")
        await h.stop()
        g = Harness(tmp_path, [("spawn", 4244), ("attach", frida_exc("TransportError", "closed"))], cfg={"mode": "spawn", "reconnect": False})

        async def broken_resume(dev, pid):
            g.drv._record("resume", pid)
            raise frida_exc("NotSupportedError", "unable to resume")
        g.drv.resume = broken_resume
        await g.start(1.0)
        await g.vt.advance(5.0)
        assert [c[0] for c in g.drv.calls if c[0] in ("resume", "kill")] == ["resume", "kill"]
        assert "기동 후 부착 실패, 재개 불가 → 일시 정지 프로세스 종료 (pid 4244)" in g.logs("warn")
        await g.stop()
    run(main())


def test_connect_path_invalid_operation_and_cancellation_do_not_hang_in_connecting(tmp_path):
    """M13: 부착 중 InvalidOperationError(device is gone) → detached(device-lost) + 재탐지, OperationCancelledError → idle."""
    async def main() -> None:
        h = await Harness(tmp_path, [("attach", frida_exc("InvalidOperationError", "device is gone")), ("attach", "ok")],
                          cfg={"reconnect_delay": 1}).start(0.2)
        st = h.svc.status()
        assert st["state"] == "detached" and st["diagnostic"] == SVC.DEVICE_LOST_TEXT and st["detached"]["reason"] == "device-lost"
        await h.vt.advance(3.0)
        assert h.svc.state == HookState.ATTACHED
        await h.stop()
        g = await Harness(tmp_path, [("attach", frida_exc("OperationCancelledError", "operation was cancelled"))]).start(1.0)
        assert g.svc.state == HookState.IDLE and "후킹 작업 취소 (요청)" in g.logs() and g.svc._reconnect_task is None
        await g.stop()
    run(main())


def test_builtins_excluded_by_hooks_builtin_raise_a_distinct_error(tmp_path):
    """M14: hooks.builtin(none·목록) 으로 빠진 내장 스크립트 참조는 BuiltinExcludedError (KeyError 하위) → 플러그인 skip."""
    from xraygun.checks import hook as H
    from xraygun.checks.base import CheckContext

    async def main() -> None:
        for builtin in ("none", ["logging_android"]):
            h = await Harness(tmp_path, [], cfg={"builtin": builtin}).start(1.0)
            with pytest.raises(SVC.BuiltinExcludedError) as ei:
                h.svc.resolve_scripts(["crypto_params_android", "crypto_params_ios"], "android")
            assert ei.value.excluded == ["crypto_params_android"] and isinstance(ei.value, KeyError)
            with pytest.raises(KeyError) as unknown:
                h.svc.resolve_scripts(["no_such_script"], "android")
            assert not isinstance(unknown.value, SVC.BuiltinExcludedError)
            item = CheckItem(id="CRYPTO-01", group="CRYPTO", title="t", checks=[])
            res = await asyncio.to_thread(H.hook_observe, CheckContext(target=h.target, item=item, state={}, hooks=h.svc),
                                          {"scripts": ["crypto_params_android", "crypto_params_ios"], "fail_tags": ["ecb"]})
            assert res.status == "skip" and res.summary == ("내장 스크립트 hooks.builtin 설정으로 제외: crypto_params_android → hooks.builtin 에 "
                                                            "추가 또는 auto")
            await h.stop()
    run(main())


def test_lint_cache_key_includes_compile_availability(tmp_path):
    """M15: frida 없이 남긴 '구문 검사 생략' 결과를 캐시하지 않고, 구문 검사가 가능해지면 오류를 보고한다."""
    write_script(tmp_path, "broken", body="function ( {\n", mode="custom", platforms="android")

    async def main() -> None:
        h1 = await Harness(tmp_path, [], driver={"compile_unavailable": "attach(0) 불가"}, cfg={"autostart": False}).start(1.0)
        r1 = [r for r in h1.svc.lint() if r.name == "broken"][0]
        assert r1.ok and any(i.message.startswith("구문 검사 생략") for i in r1.issues)
        await h1.stop()
        h2 = await Harness(tmp_path, [], driver={"compile_errors": {"broken": "script(line 4): SyntaxError: function name expected"}},
                           cfg={"autostart": False}).start(1.0)
        r2 = [r for r in h2.svc.lint() if r.name == "broken"][0]
        assert not r2.ok and any("SyntaxError: function name expected" in i.message for i in r2.issues)
        assert not any(i.message.startswith("구문 검사 생략") for i in r2.issues)
        await h2.stop()
        cache = json.loads((tmp_path / "evidence" / "hooks" / "lint-cache.json").read_text(encoding="utf-8"))
        assert all(":compile:" in key for key in cache) and not any("구문 검사 생략" in json.dumps(v, ensure_ascii=False) for v in cache.values())
    run(main())


def test_probe_params_reach_the_probe_and_grace_decides_silent_and_terminated(tmp_path):
    """M16: hook.probe 의 targets·grace_seconds 가 프로브 __XRAYGUN__ 로 전달되고, 유예 안 종료 = terminated, 유예 경과 = silent."""
    name = "hook_detection_probe_android"
    write_script(tmp_path, name, mode="probe", platforms="android", params='{"targets": ["a.b.c"], "grace_seconds": 20}')

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        states = await asyncio.to_thread(h.svc.ensure_loaded, [name], {"targets": ["com.example.Secret.reveal"], "grace_seconds": 5})
        assert states == {name: "pending"} and h.script(name).params == {"targets": ["com.example.Secret.reveal"], "grace_seconds": 5}
        st = await h.svc.command("probe")
        assert st["signals"]["probe_outcome"] == "pending"
        init = _init_of(h, name)
        assert init["params"]["targets"] == ["com.example.Secret.reveal"] and init["params"]["grace_seconds"] == 5
        await h.vt.advance(4.0)
        assert h.svc.status()["signals"]["probe_outcome"] == "pending"
        await h.vt.advance(1.5)
        assert h.svc.status()["signals"]["probe_outcome"] == "silent"
        h.drv.fire_detached(h.drv.sessions[-1], "process-terminated", None)    # 유예(5초) 밖 종료 → terminated 아님
        await h.vt.advance(0.3)
        assert h.svc.status()["signals"]["probe_outcome"] == "silent"
        await h.stop()
        g = await Harness(tmp_path, []).start(1.0)
        await g.vt.advance(6.0)
        await g.svc.command("probe", params={"grace_seconds": 5})
        await g.vt.advance(2.0)
        g.drv.fire_detached(g.drv.sessions[-1], "process-terminated", FakeCrash(summary="detector fired"))
        await g.vt.advance(0.3)
        assert g.svc.status()["signals"]["probe_outcome"] == "terminated"
        await g.stop()
    run(main())


def test_checklist_spec_args_reach_autorun_scripts_before_attach(tmp_path):
    """L1: hook.observe 스펙 args 가 부착 시 로드 전에 병합된다 (머리말 < hooks.params < 스펙 args), 충돌은 항목 id 순 앞 값 + 1회 경고."""
    write_script(tmp_path, "params_obs", mode="observe", platforms="android", params='{"threshold": 1, "keep": "header"}')
    items = {"CRYPTO-02": CheckItem(id="CRYPTO-02", group="C", title="t", checks=[CheckSpec("hook.observe", {"scripts": ["params_obs"], "args": {"threshold": 7}})]),
             "CRYPTO-01": CheckItem(id="CRYPTO-01", group="C", title="t", checks=[CheckSpec("hook.observe", {"scripts": ["params_obs"], "args": {"threshold": 99}})])}

    async def main() -> None:
        h = await Harness(tmp_path, [], items=items, cfg={"params": {"params_obs": {"keep": "config"}}}).start(1.0)
        init = _init_of(h, "params_obs")
        assert init["params"] == {"threshold": 99, "keep": "config"}
        assert any(m.startswith("스펙 args 값 충돌: params_obs.threshold (CRYPTO-01 값 우선, CRYPTO-02 값 미적용)") for m in h.logs("warn"))
        assert await asyncio.to_thread(h.svc.ensure_loaded, ["params_obs"], {"threshold": 7}) == {"params_obs": "loaded"}
        assert h.script("params_obs").params == {}                 # 스펙 args 는 미리 병합 → 플러그인 실행이 덮어쓰지 않는다
        await h.stop()
    run(main())


def test_missing_bridge_bundles_are_reported_at_start_and_on_reference_error(tmp_path):
    """L4: 번들이 없으면 시작 시 경고 1회, 브리지 모드 none 으로 적용, ReferenceError 는 '브리지 번들 없음' 오류로 표시 (lazy 재적용 없음)."""
    from xraygun.hooks.bridges import BridgeBundles
    write_script(tmp_path, "needs_java", mode="custom", platforms="android", bridges="java")

    async def main() -> None:
        h = Harness(tmp_path, [])
        missing = BridgeBundles()
        missing.directory, missing.origin, missing.warnings = None, "none", [SVC.BRIDGES_MISSING]
        h.svc._bridges = missing
        await h.start(1.0)
        assert h.logs("warn").count(SVC.BRIDGES_MISSING) == 1 and h.script("needs_java").bridge_mode == "none"
        h.drv.fire_message(h.drv.scripts["needs_java"], {"type": "error", "description": "ReferenceError: 'Java' is not defined", "lineNumber": 3}, None)
        await h.vt.advance(0.5)
        rt = h.script("needs_java")
        assert rt.state == "error" and rt.error == f"{SVC.BRIDGES_MISSING} (needs_java: Java)" and not rt.bridge_retry_done
        assert len([c for c in h.drv.calls_named("create_script") if c[1] == "xraygun/needs_java"]) == 1
        await h.stop()
    run(main())


def test_autobind_false_leaves_header_items_unbound(tmp_path):
    """L5: hooks.autobind: false → 머리말 items 를 hook.observe 로 묶지 않음 → verdict 는 '미연결 항목' 로그만 남는다."""
    write_script(tmp_path, "my_custom", mode="custom", items="STORAGE-01", platforms="android")
    items = {"STORAGE-01": CheckItem(id="STORAGE-01", group="S", title="t", checks=[])}

    async def main() -> None:
        h = await Harness(tmp_path, [("message", "my_custom", verdict("my_custom", "STORAGE-01"), None, 0.1)], items=items,
                          cfg={"autobind": False}).start(1.0)
        await h.vt.advance(3.0)
        assert "my_custom" not in h.svc.router.bindings and h.bridge.triggers == []
        assert "미연결 항목 STORAGE-01 (my_custom) → autobind 비활성 또는 체크리스트 스펙 없음, 로그로만 기록" in h.logs()
        await h.stop()
        g = await Harness(tmp_path, [("message", "my_custom", verdict("my_custom", "STORAGE-01"), None, 0.1)], items=items).start(1.0)
        await g.vt.advance(3.0)
        assert g.svc.router.bindings["my_custom"] == {("STORAGE-01", "hook.observe")} and g.bridge.triggers
        await g.stop()
    run(main())


def test_quick_restarts_get_distinct_session_ids_and_directories(tmp_path):
    """SEC-11: 같은 초·같은 pid 재시작도 세션 id·디렉터리가 겹치지 않는다 (-n 접미사)."""
    write_script(tmp_path, "my_custom", mode="custom", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, [("message", "my_custom", evidence("my_custom"), None, 0.1)]).start(1.0)   # 가상 시각 = 정각 + 1초
        ids = [h.svc.session_id]
        for _ in range(3):                                              # 0.25초 단위로만 진행 → 세 번 모두 같은 초에 재시작
            task = asyncio.get_running_loop().create_task(h.svc.command("restart"))
            while not task.done():
                await h.vt.advance(0.25)
            ids.append(task.result()["session_id"] or h.svc.session_id)
        assert len(set(ids)) == 4 and all(P.is_session_id(i) for i in ids)
        assert ids[2] == ids[1] + "-2" and ids[3] == ids[1] + "-3"       # 같은 초·같은 pid → -n 접미사
        await h.stop()
        for sid in ids:
            info = json.loads((h.sessions_dir() / sid / "session.json").read_text(encoding="utf-8"))
            assert info["schema"] == "xraygun.hooks/1"
    run(main())


def test_event_flood_is_rate_limited_per_script_but_bridge_requests_pass(tmp_path):
    """SEC-15: 스크립트별 초당 상한을 넘는 evidence 는 버리고 폐기 수로 집계(로그 1회), 브리지 요청은 항상 응답한다."""
    write_script(tmp_path, "noisy", mode="custom", platforms="android", bridges="java")

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        script = h.drv.scripts["noisy"]
        for i in range(3000):
            h.drv.fire_message(script, {"type": "send", "payload": evidence("noisy", api="putString", args=[f"v{i}"], seq=i + 10)}, None)
        h.drv.fire_message(script, {"type": "send", "payload": {"type": LOAD_BRIDGE_TYPE, "name": "Java"}}, None)
        h.drv.fire_message(script, {"type": "send", "payload": verdict("noisy", "STORAGE-01")}, None)
        stored = [e for e in h.svc.events(["noisy"], limit=10**6) if e.kind == "evidence"]
        snap = h.svc.snapshot(["noisy"])
        dropped = snap.dropped
        assert len(stored) == P.HOOK_EVENT_RATE * 2 and dropped == 3000 - P.HOOK_EVENT_RATE * 2 and snap.evicted == 0   # 상한 폐기 ≠ 링 밀림 (D6)
        assert [m for _lv, m in h.svc.logs if m.startswith("후킹 이벤트 유입 과다 (noisy")] == [
            f"후킹 이벤트 유입 과다 (noisy: 초당 {P.HOOK_EVENT_RATE}건 초과) → 초과분 폐기, 폐기 건수 집계"]
        assert BRIDGE_LOADED_TYPE in h.drv.posted_types() and h.svc.status()["counts"]["verdict"] == 0   # verdict 는 custom 머리말 items 밖 → 기록만
        await h.vt.advance(1.5)
        h.drv.fire_message(script, {"type": "send", "payload": evidence("noisy", api="putString", args=["after"])}, None)
        assert any(e.args == ["after"] for e in h.svc.events(["noisy"], limit=10**6))
        await h.stop()
    run(main())


def test_stop_closes_the_driver_and_snapshot_files_exist(tmp_path):
    """SEC-20·H4: stop() 이 드라이버 close() 를 부른다 (lint 시스템 세션 정리). 스냅샷 files 에는 디스크에 있는 파일만 나온다."""
    write_script(tmp_path, "quiet", mode="custom", platforms="android")
    write_script(tmp_path, "talky", mode="custom", platforms="android")

    async def main() -> None:
        h = Harness(tmp_path, [("message", "talky", evidence("talky"), None, 0.1)])
        closed: list[bool] = []
        h.drv.close = lambda: closed.append(True)
        await h.start(1.0)
        await h.vt.advance(0.5)
        snap = h.svc.snapshot(["quiet", "talky"])
        assert snap.files == [f"hooks/{h.svc.session_id}/talky.jsonl"] and (h.tmp / "evidence" / snap.files[0]).is_file()
        assert h.svc.snapshot(["quiet"]).files == []
        await h.stop()
        assert closed == [True]
    run(main())


# ---------------------------------------------------------------------------- gap-hunt r1: RD-03 · RD-04 · RD-09 · D3 · SEC-G2 · SEC-G3 · SEC-G10 · U20

def test_frida_server_not_running_waits_with_a_slow_poll_and_attaches_when_it_appears(tmp_path, monkeypatch):
    """RD-03 (§4.11 편차): ServerNotRunningError 는 error 가 아니라 detached + 30초 주기 폴링(시도 미소모). frida-server 가 뜨면 자동 부착하고,
    폴링 실패 로그는 첫 실패 뒤 10회마다 1줄이다.

    폴링 주기는 3초로 줄여 실행한다: 판정(시도 미소모·10회마다 로그·자동 부착)은 주기와 무관하고, 30초 주기 그대로면 가상 시간 390초 동안
    250ms 주기 루프가 1,500회 넘게 깨어나 실시간 9초가 걸렸다 (주기 값 자체는 진단 문구 SERVER_WAIT_TEXT 의 '30초 주기' 로 확인)."""
    assert SVC.SERVER_WAIT_POLL_SECONDS == 30 and "30초 주기" in SVC.SERVER_WAIT_TEXT
    monkeypatch.setattr(SVC, "SERVER_WAIT_POLL_SECONDS", 3)
    steps = [("device", frida_exc("ServerNotRunningError", "unable to connect to remote frida-server"))] * 12 + [("device", "ok")]

    async def main() -> None:
        h = await Harness(tmp_path, steps, cfg={"reconnect_delay": 1, "reconnect_max": 2}).start(1.0)
        st = h.svc.status()
        assert st["state"] == "detached" and SVC.SERVER_WAIT_TEXT in st["diagnostic"] and st["detached"]["reason"] == "ServerNotRunningError"
        assert st["detail"].startswith("frida-server 연결 실패") and h.svc._attempt == 0 and h.svc._reconnect_task is not None
        await h.vt.advance(SVC.SERVER_WAIT_POLL_SECONDS * 5 + 1)
        assert h.svc.state == HookState.DETACHED and h.svc._attempt == 0        # reconnect_max=2 를 넘어도 폴링은 시도를 소모하지 않는다
        await h.vt.advance(SVC.SERVER_WAIT_POLL_SECONDS * 8)
        assert h.svc.state == HookState.ATTACHED and h.svc._attempt == 0 and h.svc.diagnostic is None
        waits = [m for m in h.logs() if SVC.SERVER_WAIT_TEXT in m]
        assert len(waits) == 3 and all(m.startswith("frida-server 연결 실패 → ") for m in waits)   # 첫 실패 + 폴링 1회째 + 11회째
        assert_wording(h.logs())
        await h.stop()
    run(main())


def test_jailed_device_parameters_wait_for_frida_server_too(tmp_path):
    steps = [("params", {**DEFAULT_PARAMS, "access": "jailed"}), ("params", DEFAULT_PARAMS)]

    async def main() -> None:
        h = await Harness(tmp_path, steps).start(1.0)
        assert h.svc.state == HookState.DETACHED and "access=jailed" in h.svc.detail and SVC.SERVER_WAIT_TEXT in (h.svc.diagnostic or "")
        await h.vt.advance(SVC.SERVER_WAIT_POLL_SECONDS + 2)
        assert h.svc.state == HookState.ATTACHED
        await h.stop()
    run(main())


def test_server_wait_without_reconnect_stays_detached_until_a_manual_attach(tmp_path):
    """RT-02: hooks.reconnect: false 면 frida-server 폴링이 예약되지 않으므로 상태 줄·진단·로그는 30초 주기 자동 재접속 대신 수동 재시도를 안내한다."""
    steps = [("device", frida_exc("ServerNotRunningError", "x")), ("device", "ok")]

    async def main() -> None:
        h = await Harness(tmp_path, steps, cfg={"reconnect": False}).start(1.0)
        assert h.svc.state == HookState.DETACHED and (h.svc._reconnect_task is None or h.svc._reconnect_task.done())
        st = h.svc.status()
        assert st["diagnostic"].endswith(", " + SVC.SERVER_WAIT_MANUAL_TEXT) and SVC.SERVER_WAIT_TEXT not in st["diagnostic"]
        assert st["diagnostic"].startswith("frida-server 연결 실패 → ") and "hooks.reconnect: false" in st["diagnostic"]
        assert any(m.endswith(SVC.SERVER_WAIT_MANUAL_TEXT) for m in h.logs()) and not any(SVC.SERVER_WAIT_TEXT in m for m in h.logs())
        await h.vt.advance(SVC.SERVER_WAIT_POLL_SECONDS * 2)
        assert h.svc.state == HookState.DETACHED and not h.drv.calls_named("attach")
        st = await h.command("attach")
        assert st["state"] == "attached"
        assert_wording(h.logs())
        await h.stop()
    run(main())


def test_process_name_target_not_running_waits_and_attaches_when_it_appears(tmp_path):
    """RT-01: target.extra.process 로 지정한 프로세스명(보조 프로세스 선택 흐름)이 아직 없으면 재부착 시도를 소모하는 백오프가 아니라 패키지 경로와
    같이 waiting (3초 주기 재확인) 이다; 프로세스가 뜨면 그 pid 에 부착한다. 숫자만인 문자열 pid 는 pid 로 본다."""
    procs = [(1, "init"), (12345, "com.example.app")]

    async def main() -> None:
        h = await Harness(tmp_path, [("processes", list(procs))], cfg={"reconnect_delay": 1, "reconnect_max": 3},
                          target={"extra": {"process": "com.example.app:push"}}).start(1.0)
        st = h.svc.status()
        assert st["state"] == "waiting" and st["detail"] == "com.example.app:push 미실행 (지정 프로세스)" and st["waiting_since"]
        assert SVC.PROCESS_MISSING_TEXT.format(process="com.example.app:push") in h.logs()
        assert h.svc._attempt == 0 and not h.drv.calls_named("attach") and (h.svc._reconnect_task is None or h.svc._reconnect_task.done())
        assert not any("앱 프로세스 소멸" in m or "재부착" in m for m in h.logs())
        await h.vt.advance(10.0)
        assert h.svc.state == HookState.WAITING and h.svc._attempt == 0 and not h.drv.calls_named("attach")
        h.drv._processes = procs + [(12346, "com.example.app:push")]
        await h.vt.advance(3.5)
        assert h.svc.state == HookState.ATTACHED and h.svc.pid == 12346 and h.svc.process == "com.example.app:push"
        assert h.drv.calls_named("attach")[0][1] == 12346 and h.svc._attempt == 0 and h.svc.status()["waiting_since"] is None
        assert_wording(h.logs())
        await h.stop()
        g = await Harness(tmp_path, [("processes", list(procs))], target={"extra": {"process": "12345"}}).start(1.0)
        assert g.svc.state == HookState.ATTACHED and g.svc.pid == 12345 and g.drv.calls_named("attach")[0][1] == 12345
        assert not g.drv.calls_named("get_process")
        await g.stop()
        k = await Harness(tmp_path, [("processes", list(procs))], target={"extra": {"process": "4242"}}).start(1.0)
        assert k.svc.state == HookState.WAITING and k.svc.detail == "pid 4242 종료" and SVC.PID_GONE_TEXT.format(pid=4242) in k.logs()
        await k.stop()
    run(main())


def test_reconnect_max_zero_does_not_block_the_initial_connection(tmp_path):
    """RT-03: hooks.reconnect_max: 0 은 분리 뒤 재부착만 끈다. 기기 미검출로 시작한 초기 연결은 기기가 나타나면 시도 소모 없이 부착한다;
    attach() 자체가 실패한 뒤의 재시도만 '재부착 비활성' 안내로 끝난다 ('재부착 0회 실패' 아님)."""
    steps = [("device", frida_exc("InvalidArgumentError", "device not found"))] * 2 + [("device", "ok")]

    async def main() -> None:
        h = await Harness(tmp_path, steps, cfg={"reconnect_delay": 1, "reconnect_max": 0}).start(1.0)
        assert h.svc.state == HookState.DETACHED and h.svc.detail.startswith("기기 미검출 (R3CN30ABCD)")
        await h.vt.advance(2.5)
        assert h.svc.state == HookState.ATTACHED and h.svc.pid == DEFAULT_PID and h.svc._attempt == 0 and h.svc.reconnects == 0
        assert f"앱 프로세스 탐지: pid {DEFAULT_PID} → 부착 시작" in h.logs() and not any("재부착" in m for m in h.logs())
        assert h.svc.status()["signals"]["reconnects"] == 0
        assert_wording(h.logs())
        await h.stop()
        g = await Harness(tmp_path, [("attach", frida_exc("TimedOutError", "timeout"))], cfg={"reconnect_delay": 1, "reconnect_max": 0}).start(0.5)
        assert g.svc.state == HookState.DETACHED and g.svc.detail.startswith("부착 시간 초과")
        await g.vt.advance(2.5)
        assert g.svc.state == HookState.ERROR and g.svc.diagnostic == SVC.RECONNECT_DISABLED_TEXT and "0회 실패" not in g.svc.diagnostic
        assert SVC.RECONNECT_DISABLED_TEXT in g.logs()
        await g.stop()
    run(main())


def test_spawn_mode_spawns_the_package_and_ignores_the_attach_selector(tmp_path):
    """RT-05: target.extra.process 는 attach 모드의 선택자다. spawn 모드는 보조 프로세스명이 지정돼 있어도 패키지를 기동하고 그 사실을 한 번 기록한다."""
    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"mode": "spawn"}, target={"extra": {"process": "com.example.app:push"}}).start(1.0)
        assert h.svc.state == HookState.ATTACHED and h.drv.calls_named("spawn") == [("spawn", "com.example.app", {})]
        assert SVC.SPAWN_SELECTOR_TEXT.format(process="com.example.app:push", package="com.example.app") in h.logs()
        assert h.svc.process == "com.example.app"
        assert_wording(h.logs())
        await h.stop()
        g = await Harness(tmp_path, [], cfg={"mode": "spawn"}, target={"extra": {"process": 12346}}).start(1.0)
        assert g.svc.state == HookState.ATTACHED and g.drv.calls_named("spawn") == [("spawn", "com.example.app", {})]
        assert not any("attach 모드 선택자" in m for m in g.logs())
        await g.stop()
    run(main())


def test_requested_detach_reads_unattached_not_waiting(tmp_path):
    """E2E-12: 요청 분리 뒤의 idle 은 '미부착 (분리됨 (요청))' 로 읽힌다. '앱 대기' 는 waiting 에만 쓴다."""
    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        assert h.svc.state == HookState.ATTACHED
        st = await h.command("detach")
        assert st["state"] == "idle" and st["state_ko"] == "미부착" and st["detail"] == "분리됨 (요청)" and st["message"].startswith("미부착 (")
        assert "대기" not in st["state_ko"]
        await h.stop()
    run(main())


def test_package_missing_from_the_device_app_list_is_reported_while_waiting(tmp_path):
    """RD-04: frida 는 설치된 앱을 pid 0 으로 나열하므로 목록에 없는 패키지는 미설치·오타다 → waiting 의 상태 줄·로그·status.app_installed 로 구분,
    나중에 설치되면 '미실행' 으로 바뀌고 실행되면 부착한다. local 백엔드(앱 목록 없음)는 미확인(None)."""
    steps = [("apps", None), ("apps", None), ("apps", []), ("apps", [777])]

    async def main() -> None:
        h = await Harness(tmp_path, steps).start(1.0)
        st = h.svc.status()
        assert st["state"] == "waiting" and st["app_installed"] is False and st["detail"] == "com.example.app 미검출 (미설치 또는 패키지명 오타)"
        assert SVC.PACKAGE_MISSING_TEXT.format(package="com.example.app") + " → 설치·실행 후 자동 부착 (3초 주기 재확인)" in h.logs()
        await h.vt.advance(3.5)
        assert h.svc.state == HookState.WAITING and h.svc.app_installed is False
        await h.vt.advance(3.0)
        st = h.svc.status()
        assert st["state"] == "waiting" and st["app_installed"] is True and st["detail"] == "com.example.app 미실행"
        assert "대상 앱 미실행 (com.example.app) → 기기에서 앱 실행 후 자동 부착 (3초 주기 재확인)" in h.logs()
        await h.vt.advance(3.0)
        assert h.svc.state == HookState.ATTACHED and h.svc.pid == 777
        assert_wording(h.logs())
        await h.stop()
        g = Harness(tmp_path, [("apps", None), ("apps", [778])])
        g.drv.device.type = "local"
        await g.start(1.0)
        assert g.svc.state == HookState.WAITING and g.svc.app_installed is None and g.svc.detail == "com.example.app 미실행"
        await g.vt.advance(3.5)
        assert g.svc.state == HookState.ATTACHED
        await g.stop()
    run(main())


def test_numeric_process_target_that_is_gone_waits_with_pid_guidance(tmp_path):
    """RD-09: target.extra.process 의 pid 가 프로세스 목록에 없으면 attach 를 반복 실패하지 않고 waiting (안내: 이름 지정 또는 hooks attach)."""
    procs = [(1, "init"), (12345, "com.example.app")]

    async def main() -> None:
        h = await Harness(tmp_path, [("processes", procs)], target={"extra": {"process": 4242}}).start(1.0)
        st = h.svc.status()
        assert st["state"] == "waiting" and st["detail"] == "pid 4242 종료" and SVC.PID_GONE_TEXT.format(pid=4242) in h.logs()
        assert not h.drv.calls_named("attach")
        h.drv._processes = [(1, "init"), (4242, "com.example.app")]
        await h.vt.advance(3.5)
        assert h.svc.state == HookState.ATTACHED and h.svc.pid == 4242 and h.svc.detail == "4242 pid 4242 (attach)"
        assert_wording(h.logs())
        await h.stop()
    run(main())


def test_pinned_and_chained_sessions_survive_pruning(tmp_path):
    """D3: 지정 증적(ItemState.pinned, kind=hook)이 참조하는 세션과 보존되는 최신 세션의 복원 원본(restored_from)은 개수 정리에서 빠진다;
    hooks.keep_sessions 가 보존 개수를 정한다."""
    from xraygun.models import ItemState
    sids = [f"hk-2023110{i // 10}-00{i % 10}000-{i}" for i in range(25)]
    for i, sid in enumerate(sids):
        _write_old_session(tmp_path, sid, hours_ago=100 + i, events=1)
    pinned_sid, chained_sid, newest = sids[24], sids[23], sids[0]
    info_path = tmp_path / "evidence" / "hooks" / newest / "session.json"
    info = json.loads(info_path.read_text(encoding="utf-8"))
    info["restored_from"] = chained_sid
    info_path.write_text(json.dumps(info), encoding="utf-8")
    st = ItemState()
    st.pinned.append({"kind": "hook", "ref": f"{pinned_sid}:1", "label": "x", "note": "", "ts": "t", "by": "manual"})

    async def main() -> None:
        h = await Harness(tmp_path, [], states={"CRYPTO-01": st}).start(1.0)
        remaining = {p.name for p in (tmp_path / "evidence" / "hooks").iterdir() if p.is_dir()}
        assert pinned_sid in remaining and chained_sid in remaining and h.svc.session_id in remaining and len(remaining) == 23
        assert any(m.startswith("오래된 후킹 세션 정리: 3개 (최신 20개 유지, 증적·복원 참조 세션 2개 보존)") for m in h.logs())
        assert h.svc.event(f"{pinned_sid}:1") is not None
        await h.stop()
        g = await Harness(tmp_path, [], cfg={"keep_sessions": 5}, states={"CRYPTO-01": st}).start(1.0)
        remaining = {p.name for p in (tmp_path / "evidence" / "hooks").iterdir() if p.is_dir()}
        assert pinned_sid in remaining and chained_sid in remaining and len(remaining) == 8 and g.svc.session_id in remaining
        assert any(m.startswith("오래된 후킹 세션 정리: 16개 (최신 5개 유지, 증적·복원 참조 세션 2개 보존)") for m in g.logs())
        await g.stop()
    run(main())


def _session_names(root: Path) -> set[str]:
    return {p.name for p in (root / "evidence" / "hooks").iterdir() if p.is_dir()}


def _file_message(name: str, seq: int = 9) -> dict:
    return {"schema": P.SCHEMA, "kind": "file", "script": "cus", "seq": seq, "ts": 1, "tid": 1, "name": name, "mime": "application/octet-stream"}


def _add_file_event(directory: Path, path: str | None = None, *, seq: int = 50, script: str = "my_custom", name: str = "dump.bin") -> str:
    """세션 디렉터리에 file 증적과 그 이벤트 줄을 추가한다. path 를 주면 파일 없이 그 경로만 가리키는 줄 (이월 전 버전의 복원 세션)."""
    if path is None:
        (directory / script).mkdir(exist_ok=True)
        (directory / script / f"{seq:06d}_{name}").write_bytes(directory.name.encode())
        path = f"hooks/{directory.name}/{script}/{seq:06d}_{name}"
    event = P.HookEvent(seq=seq, ts=2000 + seq, script=script, kind="file", name=name, mime="application/octet-stream", path=path, session=directory.name)
    with open(directory / f"{script}.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(event.to_dict()) + "\n")
    return path


def test_repeated_restarts_keep_a_bounded_number_of_sessions(tmp_path):
    """restore_hours 안에서 재시작을 반복해도 세션 디렉터리는 hooks.keep_sessions 를 기준으로 정리되고, 관측과 파일 증적은 마지막 세션까지
    이어진다 (이전: 병합 이력 merged_sessions 전체를 보호해 재시작 횟수만큼 디렉터리가 쌓임)."""
    write_script(tmp_path, "cus", mode="custom", platforms="android")
    sids: list[str] = []

    async def one(i: int) -> tuple[set[str], list, list[str]]:
        steps = [("message", "cus", evidence("cus", api=f"Api.n{i}", args=(str(i),)), None, 0.1),
                 ("message", "cus", _file_message(f"dump{i}.bin"), f"data{i}".encode(), 0.2)]
        h = Harness(tmp_path, steps, cfg={"keep_sessions": 2})
        h.vt.clock.advance(i * 600)
        await h.start(1.0)
        await h.vt.advance(2.0)
        await h.carried()
        sids.append(h.svc.session_id)
        events, files = h.svc.events(["cus"]), h.svc.snapshot(["cus"]).files
        await h.stop()
        return _session_names(tmp_path), events, files

    async def main() -> None:
        counts = []
        for i in range(9):
            names, events, files = await one(i)
            counts.append(len(names))
        # 최신 2개 + 그중 오래된 세션의 직전 복원 원본 1개 + 이번 세션
        assert counts == [1, 2, 3, 4, 4, 4, 4, 4, 4] and names == set(sids[-4:])
        assert [e.api for e in events if e.kind == "evidence"] == [f"Api.n{i}" for i in range(9)]
        dumps = [e for e in events if e.kind == "file"]
        assert [e.name for e in dumps] == [f"dump{i}.bin" for i in range(9)]
        assert all(e.path == f"hooks/{sids[-1]}/cus/{e.seq:06d}_{e.name}" for e in dumps) and len({e.path for e in dumps}) == 9
        assert [(tmp_path / "evidence" / e.path).read_bytes() for e in dumps] == [f"data{i}".encode() for i in range(9)]
        assert set(files) == {f"hooks/{sids[-1]}/cus.jsonl"} | {e.path for e in dumps}
        info = json.loads((tmp_path / "evidence" / "hooks" / sids[-1] / "session.json").read_text(encoding="utf-8"))
        assert info["merged_sessions"] == sorted(sids[:-1])                       # 중복 병합 거부(409)의 근거인 이력은 줄이지 않는다
    run(main())


def test_origin_of_file_evidence_not_yet_carried_survives_pruning(tmp_path):
    """이월 전 버전이 만든 세션의 file 이벤트는 원본 세션 디렉터리를 가리킨다 → 그 이벤트가 남아 있는 동안 원본을 보존하고, 새 세션이 파일을
    이월한 뒤 이전 세션이 정리 대상이 되면 원본도 정리한다."""
    origin, unrelated, newest = "hk-20231114-100000-1", "hk-20231114-110000-2", "hk-20231114-200000-3"
    dirs = {sid: _write_old_session(tmp_path, sid, hours_ago=hours) for sid, hours in ((origin, 12), (unrelated, 11), (newest, 2))}
    for i in range(3):                                                            # 복원 후보 3개 밖으로 밀어내는 세션
        _write_old_session(tmp_path, f"hk-20231114-15000{i}-9", hours_ago=7 - i)
    path = _add_file_event(dirs[origin])
    _add_file_event(dirs[newest], path)
    _add_file_event(dirs[unrelated], name="other.bin")
    info = json.loads((dirs[newest] / "session.json").read_text(encoding="utf-8"))
    (dirs[newest] / "session.json").write_text(json.dumps({**info, "merged_sessions": [origin, unrelated]}), encoding="utf-8")

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"keep_sessions": 1}).start(1.0)
        await h.carried()
        assert h.svc.restored_from == newest
        assert origin in _session_names(tmp_path) and unrelated not in _session_names(tmp_path)
        ev = next(e for e in h.svc.events(["my_custom"]) if e.kind == "file")
        assert ev.path == f"hooks/{h.svc.session_id}/my_custom/{ev.seq:06d}_dump.bin"
        assert (tmp_path / "evidence" / ev.path).read_bytes() == origin.encode() and ev.path in h.svc.snapshot(["my_custom"]).files
        await h.stop()
        for i in range(1, 5):
            g = Harness(tmp_path, [], cfg={"keep_sessions": 1})
            g.vt.clock.advance(i * 600)
            await g.start(1.0)
            await g.carried()
            ev = next(e for e in g.svc.events(["my_custom"]) if e.kind == "file")
            assert (tmp_path / "evidence" / ev.path).read_bytes() == origin.encode()
            await g.stop()
        assert origin not in _session_names(tmp_path) and newest not in _session_names(tmp_path)
    run(main())


def test_session_linked_from_a_locked_item_result_survives_pruning(tmp_path):
    """판정을 고정한 항목의 결과(data.files)가 가리키는 세션은 최신 개수 밖이어도 보존된다 (다시 평가되지 않으므로 링크가 바뀌지 않는다)."""
    from xraygun.models import ItemState
    sids = [f"hk-20231101-00{i:02d}00-{i}" for i in range(6)]
    for i, sid in enumerate(sids):
        _write_old_session(tmp_path, sid, hours_ago=100 + i, events=1)
    st = ItemState(locked=True)
    st.results["hook.observe"] = {"status": "fail", "data": {"files": [f"hooks/{sids[5]}/my_custom.jsonl", "flows/flows.jsonl", None, "hooks/x/y"]}}
    st.results["broken"] = {"data": None}

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"keep_sessions": 2}, states={"CRYPTO-01": st}).start(1.0)
        assert _session_names(tmp_path) == {sids[0], sids[1], sids[5], h.svc.session_id}
        await h.stop()
    run(main())


def test_restore_candidates_of_another_target_survive_pruning(tmp_path):
    """다른 앱을 keep_sessions 보다 많이 점검한 뒤 돌아와도 restore_hours 안의 세션은 남아 복원된다. restore_hours 0 이면 개수만 따른다."""
    mine = "hk-20231114-100000-1"
    _write_old_session(tmp_path, mine, hours_ago=10)
    others = [f"hk-20231114-2{i}0000-2" for i in range(4)]
    for i, sid in enumerate(others):
        _write_old_session(tmp_path, sid, package="com.other.app", hours_ago=5 - i)

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"keep_sessions": 2}).start(1.0)
        assert h.svc.restored_from == mine and h.svc.restored_events == 2
        assert _session_names(tmp_path) == {mine, h.svc.session_id, *others[1:]}                # 다른 앱의 복원 후보 3개
        await h.stop()
        g = Harness(tmp_path, [], cfg={"keep_sessions": 2, "restore_hours": 0})
        g.vt.clock.advance(600)
        await g.start(1.0)
        assert g.svc.restored_from is None and _session_names(tmp_path) == {h.svc.session_id, others[3], g.svc.session_id, mine}
        assert json.loads((tmp_path / "evidence" / "hooks" / h.svc.session_id / "session.json").read_text(encoding="utf-8"))["restored_from"] == mine
        await g.stop()
    run(main())


def test_import_carries_file_evidence_into_the_current_session(tmp_path):
    """hooks import 로 병합한 file 이벤트의 파일도 현재 세션 디렉터리로 이월된다."""
    old = "hk-20231101-100000-1"
    path = _add_file_event(_write_old_session(tmp_path, old, hours_ago=200))

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        await h.command("import", session=old)
        await h.carried()
        ev = next(e for e in h.svc.events(["my_custom"]) if e.kind == "file")
        assert ev.path != path and ev.path.startswith(f"hooks/{h.svc.session_id}/my_custom/")
        assert (tmp_path / "evidence" / ev.path).read_bytes() == (tmp_path / "evidence" / path).read_bytes() == old.encode()
        await h.stop()
        rows = _session_rows(tmp_path, h.svc.session_id)
        assert [r["kind"] for r in rows] == ["evidence", "evidence", "file", "evidence_path"]
        assert rows[2]["path"] == path and rows[3] == {"kind": "evidence_path", "ref": ev.seq, "path": ev.path}
        # 다른 세션에서 참조(<세션>:<seq>)로 조회해도 이월한 경로
        assert P.iter_jsonl_events(tmp_path / "evidence" / "hooks" / h.svc.session_id / "my_custom.jsonl", ev.seq).path == ev.path
    run(main())


def _hold_file_carry(monkeypatch):
    """adopt_files 를 붙잡아 둔다 → (진입 이벤트, 해제 이벤트)."""
    import threading
    entered, release, original = threading.Event(), threading.Event(), P.SessionWriter.adopt_files

    def adopt(self, events):
        entered.set()
        release.wait(5.0)
        return original(self, events)
    monkeypatch.setattr(P.SessionWriter, "adopt_files", adopt)
    return entered, release


def _session_rows(root: Path, sid: str, script: str = "my_custom") -> list[dict]:
    return [json.loads(line) for line in (root / "evidence" / "hooks" / sid / f"{script}.jsonl").read_text(encoding="utf-8").splitlines()]


@pytest.mark.parametrize("outcome", ["error", "cancel"])
def test_interrupted_file_carry_keeps_every_event_line(tmp_path, monkeypatch, outcome):
    """파일 증적 이월이 실패하거나 도중에 종료되어도 복원한 이벤트 줄은 새 세션에 모두 남고 파일 경로는 원본 세션을 가리킨다."""
    path = _add_file_event(_write_old_session(tmp_path, "hk-20231114-200000-1", hours_ago=1.0, events=300), seq=301)
    entered, release = _hold_file_carry(monkeypatch)
    if outcome == "error":
        def broken(self, events):
            entered.set()
            raise RuntimeError("boom")
        monkeypatch.setattr(P.SessionWriter, "adopt_files", broken)

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        assert await h.vt.wait_real(entered.is_set)
        if outcome == "error":
            await h.carried()
            assert "파일 증적 이월 오류: RuntimeError: boom → 원본 세션 경로 유지" in h.logs()
        await h.stop()
        release.set()
        rows = _session_rows(tmp_path, h.svc.session_id)
        assert len(rows) == 301 and rows[-1]["path"] == path
    run(main())


@pytest.mark.parametrize("mode", ["attach", "spawn"])
def test_file_carry_does_not_delay_attach_or_resume(tmp_path, monkeypatch, mode):
    """파일 증적이 많아도 부착과 앱 재개는 이월을 기다리지 않는다. 이벤트 줄은 이월과 무관하게 원래 순서로 기록되고, 이월이 끝나면 버퍼·스냅샷·
    다음 복원의 경로가 새 세션으로 바뀐다."""
    old = "hk-20231114-200000-1"
    path = _add_file_event(_write_old_session(tmp_path, old, hours_ago=1.0, script="cus"), script="cus")
    write_script(tmp_path, "cus", mode="custom", platforms="android")
    entered, release = _hold_file_carry(monkeypatch)

    async def main() -> None:
        steps = [("message", "cus", evidence("cus", api="Live.api"), None, 0.1)]
        h = await Harness(tmp_path, steps, cfg={"mode": mode}).start(1.0)
        assert await h.vt.wait_real(entered.is_set)
        assert await h.vt.wait_real(lambda: h.svc.state == HookState.ATTACHED) and len(h.drv.calls_named("resume")) == (mode == "spawn")
        await h.vt.advance(1.0)
        sid = h.svc.session_id
        h.svc.writer.flush(force=True)
        assert [r.get("api") or r["path"] for r in _session_rows(tmp_path, sid, "cus")] == ["Old.api", "Old.api", path, "Live.api"]
        assert path in h.svc.snapshot(["cus"]).files
        release.set()
        await h.carried()
        moved = f"hooks/{sid}/cus/000003_dump.bin"
        assert (tmp_path / "evidence" / moved).read_bytes() == old.encode()
        assert moved in h.svc.snapshot(["cus"]).files and path not in h.svc.snapshot(["cus"]).files
        await h.stop()
        g = Harness(tmp_path, [])
        g.vt.clock.advance(600)
        await g.start(1.0)
        await g.carried()
        assert [e.api or e.path for e in g.svc.events(["cus"])] == ["Old.api", "Old.api", f"hooks/{g.svc.session_id}/cus/000003_dump.bin", "Live.api"]
        await g.stop()
    run(main())


def test_file_events_do_not_displace_newer_observations_on_restore(tmp_path):
    """이월한 file 이벤트는 원래 자리를 지킨다: 버퍼 상한(max_events)에서 밀려난 file 이벤트가 다음 복원에서 새 관측을 밀어내지 않는다."""
    old = _write_old_session(tmp_path, "hk-20231114-200000-1", hours_ago=1.0, script="cus", events=0)
    for i in range(1, 5):
        _add_file_event(old, script="cus", seq=i, name=f"d{i}.bin")
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        steps = [("message", "cus", evidence("cus", api=f"Live.n{i}"), None, 0.1 * i) for i in range(1, 7)]
        h = await Harness(tmp_path, steps, cfg={"max_events": 6}).start(2.0)
        await h.carried()
        assert [e.api for e in h.svc.events(["cus"])] == [f"Live.n{i}" for i in range(1, 7)]
        await h.stop()
        g = Harness(tmp_path, [], cfg={"max_events": 6})
        g.vt.clock.advance(600)
        await g.start(1.0)
        assert [e.api for e in g.svc.events(["cus"])] == [f"Live.n{i}" for i in range(1, 7)]
        await g.stop()
    run(main())


@pytest.mark.parametrize("action", ["stop", "restart"])
def test_large_text_file_and_its_event_line_stay_in_the_receiving_session(tmp_path, monkeypatch, action):
    """큰 텍스트 파일을 마스킹하는 동안 서비스가 종료되거나 hooks restart 로 세션이 바뀌어도 파일과 이벤트 줄은 받은 세션에 함께 남는다."""
    import threading
    write_script(tmp_path, "cus", mode="custom", platforms="android")
    entered, release, original = threading.Event(), threading.Event(), P.SessionWriter.save_file

    def save(self, *a, **kw):
        entered.set()
        release.wait(5.0)
        return original(self, *a, **kw)
    monkeypatch.setattr(P.SessionWriter, "save_file", save)
    sessions: list[str] = []

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        sessions.append(h.svc.session_id)
        h.drv.fire_message(h.drv.scripts["cus"], {"type": "send", "payload": {**_file_message("dump.txt"), "mime": "text/plain"}},
                           b"x" * (SVC.FILE_MASK_INLINE_BYTES + 1))
        assert await h.vt.wait_real(entered.is_set)
        if action == "restart":
            await h.command("restart")
            sessions.append(h.svc.session_id)
        else:
            await h.stop()
        release.set()
        if action == "restart":
            rows = tmp_path / "evidence" / "hooks" / sessions[0] / "cus.jsonl"
            assert await h.vt.wait_real(rows.is_file)
            await h.stop()
    run(main())
    row, = [r for r in _session_rows(tmp_path, sessions[0], "cus") if r["kind"] == "file"]
    assert row["path"].startswith(f"hooks/{sessions[0]}/cus/") and (tmp_path / "evidence" / row["path"]).is_file()
    if action == "restart":
        assert sessions[1] != sessions[0] and not (tmp_path / "evidence" / "hooks" / sessions[1] / "cus.jsonl").exists()


@pytest.mark.parametrize("stop_early", [False, True])
def test_file_carry_works_in_batches(tmp_path, monkeypatch, stop_early):
    """한 묶음(FILE_CARRY_BATCH)보다 많은 파일도 모두 이월된다. 두 번째 묶음 도중에 종료하면 남은 이벤트는 원본 세션의 경로를 유지한다."""
    import threading
    count, original = SVC.FILE_CARRY_BATCH * 2 + 5, P.SessionWriter.adopt_files
    old = _write_old_session(tmp_path, "hk-20231114-200000-1", hours_ago=1.0)
    paths = [_add_file_event(old, seq=50 + i, name=f"f{i}.bin") for i in range(count)]
    calls, second, release = [], threading.Event(), threading.Event()

    def adopt(self, events):
        calls.append(len(events))
        if stop_early and len(calls) == 2:
            second.set()
            release.wait(5.0)
        return original(self, events)
    monkeypatch.setattr(P.SessionWriter, "adopt_files", adopt)

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        if stop_early:
            assert await h.vt.wait_real(second.is_set)
        else:
            await h.carried()
        await h.stop()
        release.set()
        directory = tmp_path / "evidence" / "hooks" / h.svc.session_id
        buffers = P.BufferSet(1000)
        P.replay_session(directory, buffers)
        restored = [e.path for e in buffers.stored() if e.kind == "file"]
        carried = SVC.FILE_CARRY_BATCH if stop_early else count
        assert len(restored) == count and restored[carried:] == paths[carried:]
        assert all(p.startswith(f"hooks/{h.svc.session_id}/") and (tmp_path / "evidence" / p).is_file() for p in restored[:carried])
        assert P.file_evidence_sessions(directory) == ({old.name} if stop_early else set())
    run(main())


def test_live_events_during_an_import_are_recorded_once(tmp_path, monkeypatch):
    """hooks import 의 재생 중 도착한 실시간 이벤트는 이미 기록되어 있으므로 이월 대상이 아니다 (다음 복원에서 건수가 두 배가 되지 않는다)."""
    old = "hk-20231101-100000-1"
    _write_old_session(tmp_path, old, hours_ago=200, script="cus")
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        loop, original = asyncio.get_running_loop(), SVC.replay_session

        async def live() -> None:
            h.drv.fire_message(h.drv.scripts["cus"], {"type": "send", "payload": evidence("cus", api="Live.api")}, None)

        def replay(*a, **kw):
            asyncio.run_coroutine_threadsafe(live(), loop).result(5)
            return original(*a, **kw)
        monkeypatch.setattr(SVC, "replay_session", replay)
        await h.command("import", session=old)
        await h.stop()
        rows = _session_rows(tmp_path, h.svc.session_id, "cus")
        assert sorted(r["api"] for r in rows) == ["Live.api", "Old.api", "Old.api"] and len({r["seq"] for r in rows}) == 3
    run(main())


def test_live_observations_during_an_import_survive_the_next_restore(tmp_path, monkeypatch):
    """가져오기 재생 중의 실시간 이벤트는 가져온 이벤트보다 앞줄에 기록되지만 seq 는 더 크다. 다음 복원은 줄 순서가 아니라 seq 순서로 최신
    이벤트를 고르므로 버퍼 상한에서 실시간 관측이 밀려나지 않고, 마지막 판정도 바뀌지 않는다."""
    old = "hk-20231101-100000-1"
    directory = _write_old_session(tmp_path, old, hours_ago=200, script="cus", events=6)
    verdict = P.HookEvent(seq=7, ts=1.0, script="cus", kind="verdict", item="AUTH-01", status="pass", summary="이전 판정")
    with open(directory / "cus.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(verdict.to_dict(), ensure_ascii=False) + "\n")
    write_script(tmp_path, "cus", mode="custom", platforms="android", items="AUTH-01")

    def seen(svc) -> list[str]:
        return [e.summary or e.args[0] for e in svc.events(["cus"])]

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"max_events": 5}).start(1.0)
        loop, original = asyncio.get_running_loop(), P.BufferSet.add

        async def live() -> None:
            for payload in (evidence("cus", api="Live.api", args=("live",)),
                            {"schema": P.SCHEMA, "kind": "verdict", "script": "cus", "seq": 1, "ts": 1, "tid": 1, "item": "AUTH-01", "status": "fail", "summary": "새 판정"}):
                h.drv.fire_message(h.drv.scripts["cus"], {"type": "send", "payload": payload}, None)

        def add(self, event, **kw):
            if event.restored and event.summary == "이전 판정":
                out = original(self, event, **kw)
                asyncio.run_coroutine_threadsafe(live(), loop).result(5)
                return out
            return original(self, event, **kw)
        monkeypatch.setattr(P.BufferSet, "add", add)
        await h.command("import", session=old)
        monkeypatch.setattr(P.BufferSet, "add", original)
        before = seen(h.svc)
        assert before[-2:] == ["live", "새 판정"] and len(before) == 5
        await h.stop()
        g = Harness(tmp_path, [], cfg={"max_events": 5})
        g.vt.clock.advance(600)
        await g.start(1.0)
        assert seen(g.svc) == before and g.svc.buffers.verdicts[("cus", "AUTH-01")].status == "fail"
        await g.stop()
    run(main())


def test_live_duplicate_right_after_an_import_replay_keeps_the_event_line(tmp_path, monkeypatch):
    """재생된 이벤트에 같은 실시간 관측이 곧바로 병합되어 restored 표시가 지워져도 그 이벤트는 현재 세션에 기록된다."""
    old = "hk-20231101-100000-1"
    _write_old_session(tmp_path, old, hours_ago=200, script="cus")
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        loop, original = asyncio.get_running_loop(), SVC.replay_session

        async def live() -> None:
            h.drv.fire_message(h.drv.scripts["cus"], {"type": "send", "payload": evidence("cus", api="Old.api", args=(f"{old}-v1",))}, None)

        def replay(*a, **kw):
            result = original(*a, **kw)
            asyncio.run_coroutine_threadsafe(live(), loop).result(5)
            return result
        monkeypatch.setattr(SVC, "replay_session", replay)
        await h.command("import", session=old)
        await h.stop()
        rows = [r for r in _session_rows(tmp_path, h.svc.session_id, "cus") if r["kind"] == "evidence"]
        assert [(r["args"], r["count"]) for r in rows] == [([f"{old}-v1"], 2), ([f"{old}-v2"], 1)]
    run(main())


def test_import_that_only_merges_records_the_new_count(tmp_path):
    """이미 있는 관측과 같은 이벤트만 가져오면 새 이벤트 줄 없이 evidence_count 줄 1개로 늘어난 건수를 남긴다."""
    old = "hk-20231101-100000-1"
    _write_old_session(tmp_path, old, hours_ago=200, script="cus", events=1)
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, [("message", "cus", evidence("cus", api="Old.api", args=(f"{old}-v1",)), None, 0.1)]).start(1.0)
        await h.command("import", session=old)
        await h.stop()
        rows = _session_rows(tmp_path, h.svc.session_id, "cus")
        assert [(r["kind"], r["count"]) for r in rows] == [("evidence", 1), ("evidence_count", 2)]
    run(main())


def test_app_starting_during_an_import_does_not_double_the_event_lines(tmp_path, monkeypatch):
    """앱 대기 중 hooks import 가 재생하는 사이 앱이 시작되어 첫 부착이 이벤트를 기록하면, 가져오기는 같은 이벤트를 다시 기록하지 않는다."""
    old = "hk-20231101-100000-1"
    _write_old_session(tmp_path, old, hours_ago=200, script="cus")

    async def main() -> None:
        h = await Harness(tmp_path, [("apps", None)]).start(1.0)
        assert h.svc.state == HookState.WAITING
        loop, original = asyncio.get_running_loop(), SVC.replay_session

        async def first_attach() -> None:
            h.svc._ensure_session_id(4242)

        def replay(*a, **kw):
            result = original(*a, **kw)
            asyncio.run_coroutine_threadsafe(first_attach(), loop).result(5)
            return result
        monkeypatch.setattr(SVC, "replay_session", replay)
        await h.command("import", session=old)
        await h.stop()
        assert [r["args"] for r in _session_rows(tmp_path, h.svc.session_id, "cus")] == [[f"{old}-v1"], [f"{old}-v2"]]
    run(main())


def test_restore_candidates_are_kept_per_device(tmp_path):
    """같은 앱을 다른 기기에서 여러 번 점검해도 현재 기기의 복원 후보는 밀려나지 않는다."""
    mine = "hk-20231114-100000-1"
    _write_old_session(tmp_path, mine, hours_ago=10)
    for i in range(4):
        _write_old_session(tmp_path, f"hk-20231114-2{i}0000-2", device_id="OTHER", hours_ago=5 - i)

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"keep_sessions": 2}).start(1.0)
        assert h.svc.restored_from == mine and mine in _session_names(tmp_path)
        await h.stop()
    run(main())


def test_origin_of_file_evidence_in_a_pinned_session_survives_pruning(tmp_path):
    """지정 증적으로 보존되는 이전 세션의 file 이벤트가 또 다른 세션의 파일을 가리키면 그 원본도 보존한다."""
    from xraygun.models import ItemState
    origin, pinned = "hk-20231101-000000-1", "hk-20231101-010000-2"
    path = _add_file_event(_write_old_session(tmp_path, origin, hours_ago=300))
    _add_file_event(_write_old_session(tmp_path, pinned, hours_ago=299), path)
    for i in range(3):
        _write_old_session(tmp_path, f"hk-20231105-0{i}0000-{i + 3}", hours_ago=200 - i)
    st = ItemState(pinned=[{"kind": "hook", "ref": f"{pinned}:50"}])

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"keep_sessions": 2}, states={"CRYPTO-01": st}).start(1.0)
        assert len(_session_names(tmp_path)) == 5 and pinned in _session_names(tmp_path) and (tmp_path / "evidence" / path).is_file()
        await h.stop()
    run(main())


def test_evidence_pinned_before_the_first_attach_keeps_its_session(tmp_path):
    """앱이 꺼진 채 복원된 이벤트를 지정하면(대시보드는 ':<seq>' 를 보낸다) 원본 세션의 참조로 바뀌어, 나중 시작에서도 같은 이벤트를 가리키고
    그 세션은 개수를 넘겨도 정리되지 않는다."""
    from xraygun.models import ItemState
    old = "hk-20231114-200000-1"
    _write_old_session(tmp_path, old, hours_ago=1.0)
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, [("apps", None)]).start(1.0)
        assert h.svc.state == HookState.WAITING and h.svc.session_id is None
        ev = h.svc.events()[-1]
        ref = h.svc.event_ref(f":{ev.seq}")
        assert ref.startswith(f"{old}:") and h.svc.event(ref).args == ev.args == [f"{old}-v2"]
        assert h.svc.event_ref(":999") == ":999" and h.svc.event_ref(ref) == ref and h.svc.event_ref("x") == "x"
        await h.stop()
        states = {"AUTH-01": ItemState(pinned=[{"kind": "hook", "ref": ref}])}
        for n in range(1, 5):
            steps = [("message", "cus", evidence("cus", api=f"Later.n{n}"), None, 0.1)]
            g = Harness(tmp_path, steps, cfg={"keep_sessions": 1}, states=states)
            g.vt.clock.advance(n * 40 * 3600)
            await g.start(1.0)
            assert g.svc.event(ref).args == [f"{old}-v2"] and g.svc.event_ref("1") == f"{g.svc.session_id}:1"
            await g.stop()
        assert old in _session_names(tmp_path) and len(_session_names(tmp_path)) <= 3
    run(main())


@pytest.mark.parametrize("link", ["restored_from", "file"])
def test_origins_of_a_session_kept_only_as_an_origin_survive_pruning(tmp_path, link):
    """다른 세션의 원본이라서 남긴 세션의 file 이벤트가 또 다른 세션의 파일을 가리키면 그 세션도 보존한다."""
    origin, middle, newest = "hk-20231101-000000-1", "hk-20231102-000000-2", "hk-20231105-000000-9"
    dirs = {sid: _write_old_session(tmp_path, sid, hours_ago=hours) for sid, hours in ((origin, 300), (middle, 280), (newest, 200))}
    path = _add_file_event(dirs[origin])
    _add_file_event(dirs[middle], path)
    if link == "file":
        _add_file_event(dirs[newest], _add_file_event(dirs[middle], seq=60, name="other.bin"))
    else:
        info = json.loads((dirs[newest] / "session.json").read_text(encoding="utf-8"))
        (dirs[newest] / "session.json").write_text(json.dumps({**info, "restored_from": middle}), encoding="utf-8")

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"keep_sessions": 1}).start(1.0)
        assert _session_names(tmp_path) == {origin, middle, newest, h.svc.session_id} and (tmp_path / "evidence" / path).is_file()
        await h.stop()
    run(main())


def test_damaged_state_file_protects_the_sessions_of_that_time(tmp_path):
    """엔진이 해석하지 못한 상태 파일(.bak)이 있으면 무엇이 참조되었는지 알 수 없으므로 그때까지 시작한 세션은 남기고, 그 뒤의 세션만
    정리한다. .bak 을 지우면 다시 개수대로 정리한다."""
    import os
    sids = [f"hk-20231101-00{i:02d}00-{i}" for i in range(6)]
    for i, sid in enumerate(sids):
        _write_old_session(tmp_path, sid, hours_ago=100 + i, events=1)
    backup = tmp_path / "state.json.bak"
    backup.write_bytes(b"")
    os.utime(backup, (1_700_000_000 - 103.5 * 3600,) * 2)

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"keep_sessions": 1}, states={}).start(1.0)
        assert _session_names(tmp_path) == {sids[0], sids[4], sids[5], h.svc.session_id}
        await h.stop()
        backup.unlink()
        g = Harness(tmp_path, [], cfg={"keep_sessions": 1})
        g.vt.clock.advance(600)
        await g.start(1.0)
        assert _session_names(tmp_path) == {h.svc.session_id, g.svc.session_id}
        await g.stop()
    run(main())


@pytest.mark.parametrize("damage", ["directory", "empty", "truncated", "no-items", "jsonl"])
def test_pruning_is_skipped_when_references_cannot_be_read(tmp_path, monkeypatch, damage):
    """상태 파일이나 남는 세션의 jsonl 을 읽지 못해 보존할 세션을 정할 수 없으면 아무 세션도 지우지 않고 경고만 남긴다. 서비스는 계속 부착한다."""
    sids = [f"hk-20231101-00{i:02d}00-{i}" for i in range(6)]
    dirs = [_write_old_session(tmp_path, sid, hours_ago=100 + i, events=1) for i, sid in enumerate(sids)]
    state = tmp_path / "state.json"
    if damage == "directory":
        state.mkdir()
    elif damage == "jsonl":
        _add_file_event(dirs[5])
        (dirs[0] / "unreadable.jsonl").mkdir()
    else:
        state.write_text({"empty": "", "truncated": '{"items": {"CRYPTO-01": {"pin', "no-items": "[]"}[damage], encoding="utf-8")

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"keep_sessions": 2}).start(1.0)
        assert h.svc.state == HookState.ATTACHED and _session_names(tmp_path) == {*sids, h.svc.session_id}
        assert [m for m in h.logs("warn") if m.startswith("후킹 세션 정리 오류: ") and m.endswith(" → 이번 시작은 정리 생략")]
        assert_wording(h.logs())
        await h.stop()
    run(main())


def test_malformed_session_files_do_not_stop_the_service_or_pruning(tmp_path):
    """시작 시각이 범위를 벗어난 session.json 이나 지나치게 중첩된 jsonl 줄이 있어도 정리와 부착은 계속된다."""
    sids = [f"hk-20231114-1{i}0000-{i}" for i in range(4)]
    dirs = [_write_old_session(tmp_path, sid, hours_ago=10 - i) for i, sid in enumerate(sids)]
    expired = _write_old_session(tmp_path, "hk-20230901-000000-9", hours_ago=900)
    _add_file_event(expired)
    info = json.loads((dirs[0] / "session.json").read_text(encoding="utf-8"))
    (dirs[0] / "session.json").write_text(json.dumps({**info, "started": "0001-01-01T00:00:00"}), encoding="utf-8")
    with open(dirs[3] / "my_custom.jsonl", "a", encoding="utf-8") as f:
        f.write('{"kind": "file", "path": ' + "[" * 200_000 + "]" * 200_000 + "}\n")

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"keep_sessions": 1}).start(1.0)
        assert h.svc.state == HookState.ATTACHED and not h.task.done()
        assert _session_names(tmp_path) == {*sids[1:], h.svc.session_id} and not [m for m in h.logs() if "정리 오류" in m]
        await h.stop()
    run(main())


def test_per_message_warnings_are_rate_limited_with_a_summary(tmp_path):
    """SEC-G10: 메시지마다 나올 수 있는 경고(파일 상한 초과·처리 오류)는 스크립트별 10초에 1줄이며 생략분은 다음 줄에 합산된다."""
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"max_file_bytes": 1024}).start(1.0)
        script = h.drv.scripts["cus"]
        big = {"schema": P.SCHEMA, "kind": "file", "script": "cus", "seq": 9, "ts": 1, "tid": 1, "name": "big.bin", "mime": "application/octet-stream"}
        for i in range(50):
            h.drv.fire_message(script, {"type": "send", "payload": {**big, "seq": 10 + i}}, b"x" * 5000)
        await h.vt.settle()
        caps = [m for m in h.logs() if "파일 증적 용량 상한 초과" in m]
        assert caps == ["파일 증적 용량 상한 초과 → 저장 생략: big.bin"]
        await h.vt.advance(SVC.LOG_LIMIT_SECONDS + 1)
        h.drv.fire_message(script, {"type": "send", "payload": {**big, "seq": 99}}, b"x" * 5000)
        await h.vt.settle()
        caps = [m for m in h.logs() if "파일 증적 용량 상한 초과" in m]
        assert len(caps) == 2 and caps[-1] == "파일 증적 용량 상한 초과 → 저장 생략: big.bin (외 49건 생략)"
        original = h.svc._handle_message

        def boom(rt, message, data):
            raise RuntimeError("boom \x01")
        h.svc._handle_message = boom
        for i in range(30):
            h.drv.fire_message(script, {"type": "send", "payload": {"x": i}}, None)
        await h.vt.settle()
        errors = [m for m in h.logs() if m.startswith("메시지 처리 오류 (cus)")]
        assert errors == ["메시지 처리 오류 (cus): RuntimeError: boom \\x01"]
        await h.vt.advance(SVC.LOG_LIMIT_SECONDS + 1)
        h.drv.fire_message(script, {"type": "send", "payload": {"x": 99}}, None)
        await h.vt.settle()
        errors = [m for m in h.logs() if m.startswith("메시지 처리 오류 (cus)")]
        assert errors[-1] == "메시지 처리 오류 (cus): RuntimeError: boom \\x01 (외 29건 생략)"
        h.svc._handle_message = original
        await h.stop()
    run(main())


def test_loading_a_builtin_of_the_other_platform_names_the_platform_mismatch(tmp_path):
    """U20: 전체 카탈로그에 있지만 다른 플랫폼 전용인 내장 스크립트는 '알 수 없는 스크립트' 가 아니라 플랫폼 불일치(409)."""
    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        with pytest.raises(HookCommandError) as info:
            await h.svc.command("load", script="builtin:storage_writes_ios")
        assert info.value.status_code == 409 and info.value.detail == "플랫폼 불일치: builtin:storage_writes_ios (ios 전용, 대상 android)"
        with pytest.raises(HookCommandError) as info2:
            await h.svc.command("load", script="storage_writes_ios")
        assert info2.value.status_code == 409 and info2.value.detail.startswith("플랫폼 불일치: storage_writes_ios")
        with pytest.raises(HookCommandError) as info3:
            await h.svc.command("load", script="no_such_script")
        assert info3.value.status_code == 404 and info3.value.detail == "알 수 없는 스크립트: no_such_script"
        await h.stop()
    run(main())


def test_large_text_file_evidence_is_masked_off_the_loop_thread(tmp_path):
    """SEC-G3: 64 KiB 를 넘는 텍스트 file 증적의 마스킹·저장은 워커 스레드에서 → 콜백이 루프를 막지 않고, 저장 뒤 경로가 jsonl 줄·스냅샷에 실린다."""
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, [], markers=["alice@demo.test"], mask_mode="full").start(1.0)
        script = h.drv.scripts["cus"]
        blob = ("0123456789abcdef" * 8 + " alice@demo.test token=Zx9TfQ2pL7mN4vB8kQ\n") * 9000      # ≈ 1.5 MB 텍스트
        msg = {"schema": P.SCHEMA, "kind": "file", "script": "cus", "seq": 9, "ts": 1, "tid": 1, "name": "dump.json", "mime": "application/json",
               "size": len(blob)}
        import time as _time
        started = _time.perf_counter()
        h.drv.fire_message(script, {"type": "send", "payload": msg}, blob.encode("utf-8"))
        elapsed = _time.perf_counter() - started
        assert elapsed < 0.3, elapsed
        assert next(e for e in h.svc.events(["cus"]) if e.kind == "file").path is None
        assert await h.vt.wait_real(lambda: next(e for e in h.svc.events(["cus"]) if e.kind == "file").path is not None, 30)
        ev = next(e for e in h.svc.events(["cus"]) if e.kind == "file")
        saved = (h.tmp / "evidence" / ev.path).read_text(encoding="utf-8")
        assert "alice@demo.test" not in saved and "Zx9TfQ2pL7mN4vB8kQ" not in saved and "<marker:1>" in saved and "token=<masked:18>" in saved
        h.svc.writer.flush(force=True)
        rows = [json.loads(l) for l in (h.sessions_dir() / h.svc.session_id / "cus.jsonl").read_text(encoding="utf-8").splitlines()]
        assert any(r.get("kind") == "file" and r.get("path") == ev.path for r in rows)
        assert ev.path in h.svc.snapshot(["cus"]).files
        small = {**msg, "seq": 10, "name": "small.json", "size": 10}
        h.drv.fire_message(script, {"type": "send", "payload": small}, b'{"a": "b"}')
        assert next(e for e in h.svc.events(["cus"]) if e.name == "small.json").path is not None   # 작은 파일은 그 자리에서 저장
        await h.stop()
    run(main())


def test_surrogate_strings_from_the_app_are_stored_and_the_periodic_loop_survives(tmp_path):
    """SEC-G2 (서비스 수준): 짝 없는 서로게이트를 담은 evidence/log 가 처리 오류 없이 저장되고 두 스크립트의 jsonl 이 모두 기록되며
    주기 루프가 살아 있다."""
    write_script(tmp_path, "obs_a", mode="observe", platforms="android", items="STORAGE-01")
    write_script(tmp_path, "obs_b", mode="observe", platforms="android", items="STORAGE-01")
    hostile_log = {"schema": P.SCHEMA, "kind": "log", "script": "obs_b", "seq": 5, "ts": 1, "tid": 1, "level": "warn", "msg": "app log \udce9 with surrogate"}
    steps = [("message", "obs_a", evidence("obs_a", api="android.util.Log.d", args=["t", "benign a"], tags=["log"]), None, 0.5),
             ("message", "obs_b", evidence("obs_b", api="android.app.SharedPreferencesImpl$EditorImpl.putString",
                                           args=["auth_token", "\udce9SECRET-VALUE-1234"], tags=["prefs-write", "plaintext-sensitive"]), None, 0.6),
             ("message", "obs_b", hostile_log, None, 0.7),
             ("message", "obs_a", evidence("obs_a", api="android.util.Log.d", args=["t", "benign a2"], tags=["log"]), None, 0.8)]

    async def main() -> None:
        h = await Harness(tmp_path, steps, mask_mode="full").start(2.0)
        await h.vt.advance(3.0)
        assert not [m for m in h.logs("warn") if "메시지 처리 오류" in m]
        b = [e for e in h.svc.events(["obs_b"]) if e.kind in ("evidence", "log")]
        assert [e.kind for e in b] == ["evidence", "log"] and b[0].args == ["auth_token", "<masked:23>"] and "\\udce9" in b[1].msg
        assert any(getattr(t.get_coro(), "__name__", "") == "_periodic_loop" and not t.done() for t in h.svc._loops)
        json.dumps([e.to_dict() for e in h.svc.events()], ensure_ascii=False).encode("utf-8")
        h.svc.writer.flush(force=True)
        session = h.sessions_dir() / h.svc.session_id
        assert (session / "obs_a.jsonl").is_file() and (session / "obs_b.jsonl").is_file()
        assert "SECRET-VALUE" not in (session / "obs_b.jsonl").read_text(encoding="utf-8")
        assert "[obs_b] app log \\udce9 with surrogate" in h.logs("warn")
        await h.stop()
    run(main())


# --- P14-2: run() 보다 먼저 불린 stop() 유지 ---------------------------------------------------------------------------------

def test_stop_before_run_is_sticky_and_run_returns_without_preparing_or_attaching(tmp_path):
    """stop() 이 run() 보다 먼저 불리면(엔진의 시작 직후 종료·직접 호출) run() 은 카탈로그 준비·세션 정리·부착 없이 곧바로 반환한다.
    이전: run() 이 종료 상태를 초기화해 요청을 잃고 autostart 부착 뒤 다음 stop() 까지 대기 (실시간 2초 안에 끝나지 않음)."""
    async def main() -> None:
        h = Harness(tmp_path, [])
        prepared: list[str] = []
        h.svc._prepare_catalogue = lambda: prepared.append("catalogue")
        await h.svc.stop()
        await asyncio.wait_for(h.svc.run(h.bridge), 2.0)
        assert h.drv.calls_named("attach") == [] and h.drv.calls_named("spawn") == [] and h.drv.calls_named("get_usb_device") == [] \
            and h.drv.calls_named("get_device") == []
        assert prepared == [] and not h.svc._loops and h.svc.state == HookState.IDLE and not h.svc._started
        assert h.svc._stop_event is not None and h.svc._stop_event.is_set()
        await h.svc.stop()                                                   # 이후 stop() 도 멱등
        await asyncio.wait_for(h.svc.run(h.bridge), 2.0)                     # 종료한 서비스의 run() 재호출도 곧바로 반환
        assert h.drv.calls_named("attach") == []
    run(main())


def test_stop_during_preparation_returns_before_loops_and_autostart_attach(tmp_path, monkeypatch):
    """run() 의 카탈로그 준비(작업 스레드) 중에 stop() 이 불리면 준비가 끝난 뒤 증적 세션 정리·관측 복원·명령·주기 루프·autostart 부착을
    하지 않고 반환한다 (이전: 종료 요청 뒤에도 남은 준비 단계를 이어 가 오래된 후킹 세션 디렉터리를 지우고 관측을 복원한 뒤 루프를 띄움 →
    루프는 종료 표식을 보고 곧 끝나 부착까지는 가지 않았지만, 종료한 서비스가 증적 디렉터리를 변경)."""
    import threading

    async def main() -> None:
        h = Harness(tmp_path, [])
        entered, release = threading.Event(), threading.Event()
        prepare = h.svc._prepare_catalogue
        after_stop: list[str] = []

        def slow_prepare() -> None:
            entered.set()
            release.wait(5.0)
            prepare()

        async def restore() -> None:
            after_stop.append("restore")

        def loop_spy(name: str):
            async def loop() -> None:
                after_stop.append(name)
            return loop

        h.svc._prepare_catalogue = slow_prepare
        h.svc._restore_at_start = restore
        h.svc._command_loop = loop_spy("command_loop")
        h.svc._periodic_loop = loop_spy("periodic_loop")
        monkeypatch.setattr(SVC, "prune_sessions", lambda *a, **kw: after_stop.append("prune") or [])
        task = asyncio.get_running_loop().create_task(h.svc.run(h.bridge))
        assert await h.vt.wait_real(entered.is_set)
        await h.svc.stop()
        release.set()
        await asyncio.wait_for(task, 2.0)
        await h.vt.advance(5.0)
        assert after_stop == []                                                   # 정리·복원·루프 없음
        assert h.drv.calls_named("attach") == [] and h.drv.calls_named("get_usb_device") == [] and h.drv.calls_named("get_device") == []
        assert not h.svc._loops
        assert h.svc.state == HookState.IDLE and not h.svc._started
    run(main())


# ---------------------------------------------------------------------------- spawn: 앱을 일시 정지 상태로 남기지 않는다

def _app_calls(h: Harness) -> list[str]:
    return [c[0] for c in h.drv.calls if c[0] in ("spawn", "attach", "resume", "kill")]


def _hold(drv: FakeFridaDriver, name: str, *, times: int = 1, exc: BaseException | None = None) -> tuple[asyncio.Event, asyncio.Event]:
    """드라이버 메서드의 처음 times 번 호출을 붙잡는다 → (진입, 해제) 이벤트. exc 를 주면 풀린 뒤 그 예외로 끝난다."""
    entered, release = asyncio.Event(), asyncio.Event()
    real, left = getattr(drv, name), [times]

    async def held(*args, **kw):
        if left[0] > 0:
            left[0] -= 1
            entered.set()
            await release.wait()
            if exc is not None:
                raise exc
        return await real(*args, **kw)
    setattr(drv, name, held)
    return entered, release


def _unhandled_errors():
    """이 루프에서 회수되지 않은 예외를 모은다 → 지금까지의 목록을 돌려주는 코루틴 함수."""
    import gc
    errors: list[str] = []
    asyncio.get_running_loop().set_exception_handler(lambda _loop, ctx: errors.append(f"{ctx.get('message')}: {ctx.get('exception')!r}"))

    async def collected() -> list[str]:
        gc.collect()
        await asyncio.sleep(0)
        return errors
    return collected


def _slow_detach(h: Harness) -> None:
    """실제 기기의 세션 분리는 시간이 걸린다: 가상 1초가 지나고, 그사이 진행 중이던 부착 요청이 끝난다."""
    real_detach = h.drv.detach

    async def detach(session):
        await h.vt.advance(1.0)
        await real_detach(session)
    h.drv.detach = detach


@pytest.mark.parametrize("stage", ["spawn", "attach", "create_script", "load", "resume"])
def test_stop_while_spawning_never_leaves_the_app_suspended(tmp_path, stage):
    """기동 요청·부착·스크립트 적용·재개 어느 단계에서 종료해도 stop() 이 돌아올 때 앱은 재개되어 있고, 강제 종료하지 않는다. 자동 부착을 중단한
    결과가 회수되지 않은 예외(콘솔의 Traceback)로 남지 않는다."""
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        errors = _unhandled_errors()
        h = Harness(tmp_path, [("spawn", 555)], cfg={"mode": "spawn"})
        if stage == "spawn":
            h.drv.spawn_gate = release = asyncio.Event()
            ready = lambda: "spawn" in _app_calls(h)                                    # noqa: E731
        else:
            entered, release = _hold(h.drv, stage)
            ready = entered.is_set
        _slow_detach(h)
        h.task = asyncio.get_running_loop().create_task(h.svc.run(h.bridge))
        for _ in range(20):
            if await h.vt.wait_real(ready, 0.05):
                break
            await h.vt.advance(0.25)
        assert ready() and h.drv.suspended == (set() if stage == "spawn" else {555})
        stopping = asyncio.get_running_loop().create_task(h.svc.stop())
        if stage == "spawn":
            await h.vt.settle()
            assert not stopping.done()                                                  # 기기의 기동 결과를 기다린다
            release.set()
        await asyncio.wait_for(stopping, 5)
        assert h.drv.suspended == set() and "kill" not in _app_calls(h) and h.svc.state == HookState.IDLE
        assert h.logs("warn").count("기동 후 종료 요청 → 일시 정지 프로세스 재개 (pid 555)") == 1
        names = [c[0] for c in h.drv.calls]
        if "detach" in names:                                                           # 재개가 스크립트 해제·세션 분리보다 먼저
            assert names.index("resume") < names.index("detach")
        if stage == "spawn":
            assert "attach" not in names                                                # 종료 중에는 늦게 기동된 앱에 부착하지 않는다
        release.set()
        await asyncio.wait_for(h.task, 5)
        assert_wording(h.logs())
        assert await errors() == []
    run(main())


def test_stop_does_not_wait_forever_for_a_spawn_that_never_answers(tmp_path, monkeypatch):
    monkeypatch.setattr(SVC, "STOP_APP_TIMEOUT", 0.05)

    async def main() -> None:
        h = Harness(tmp_path, [("spawn", 555)], cfg={"mode": "spawn"})
        h.drv.spawn_gate = asyncio.Event()
        h.task = asyncio.get_running_loop().create_task(h.svc.run(h.bridge))
        assert await h.vt.wait_real(lambda: "spawn" in _app_calls(h))
        await asyncio.wait_for(h.stop(), 3)
        assert "앱 기동·재개 응답 없음 (0초) → 앱이 멈춰 있으면 기기에서 강제 종료 후 재실행" in h.logs("error")
        assert not h.svc._app_tasks and h.svc.state == HookState.IDLE
    run(main())


def test_stop_budget_for_the_app_fits_into_the_engine_limit():
    from xraygun.engine import SERVICE_STOP_TIMEOUT
    assert SVC.RELEASE_TIMEOUT < SVC.STOP_APP_TIMEOUT < SVC.STOP_SESSION_LIMIT < SERVICE_STOP_TIMEOUT - 1
    assert SVC.HOOK_RELEASE_TIMEOUT + SVC.HOOK_RELEASE_GRACE + SVC.STOP_UNLOAD_BUDGET + 0.5 <= SVC.STOP_SESSION_LIMIT      # 세션 분리 요청까지 0.5초 이상


def test_app_spawned_after_the_wait_timed_out_is_resumed(tmp_path):
    """attach_timeout 안에 기동 응답이 없으면 분리됨으로 바뀌지만, 기기가 늦게 기동을 마치면 그 앱을 재개한다."""
    async def main() -> None:
        h = Harness(tmp_path, [("spawn", 555)], cfg={"mode": "spawn", "attach_timeout": 0.05, "reconnect": False})
        h.drv.spawn_gate = asyncio.Event()
        h.task = asyncio.get_running_loop().create_task(h.svc.run(h.bridge))
        assert await h.vt.wait_real(lambda: h.svc.state == HookState.DETACHED)
        assert h.svc.detail.startswith("앱 기동 대기 시간 초과") and _app_calls(h) == ["spawn"]
        h.drv.spawn_gate.set()
        assert await h.vt.wait_real(lambda: "resume" in _app_calls(h)) and h.drv.suspended == set()
        await h.vt.settle()
        assert _app_calls(h) == ["spawn", "resume"] and "기동 대기 종료 뒤 기동 완료 → 일시 정지 프로세스 재개 (pid 555)" in h.logs("warn")
        await h.stop()
        # 늦은 응답이 오류(기동되지 않음)면 재개할 앱이 없다
        g = Harness(tmp_path, [("spawn", frida_exc("TimedOutError", "timeout"))], cfg={"mode": "spawn", "attach_timeout": 0.05, "reconnect": False})
        g.drv.spawn_gate = asyncio.Event()
        g.task = asyncio.get_running_loop().create_task(g.svc.run(g.bridge))
        assert await g.vt.wait_real(lambda: g.svc.state == HookState.DETACHED)
        g.drv.spawn_gate.set()
        assert await g.vt.wait_real(lambda: not g.svc._app_tasks) and _app_calls(g) == ["spawn"]
        await g.stop()
    run(main())


@pytest.mark.parametrize("reason, resumed", [("connection-terminated", True), ("device-lost", True), ("process-replaced", True),
                                             ("process-terminated", False)])
def test_session_lost_while_scripts_load_resumes_the_app_at_once(tmp_path, reason, resumed):
    """초기화 전 스크립트 적용 중 세션이 끊기면 resume_grace 를 기다리지 않고 재개한다. 앱 자체가 끝났으면 재개·종료를 요청하지 않는다."""
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        steps = [("spawn", 555), ("load", "cus", ("delay", 8.0)), ("detach", reason, None, 1.0)]
        h = await Harness(tmp_path, steps, cfg={"mode": "spawn", "resume_grace": 10, "reconnect": False}).start(0.5)
        assert h.svc.state == HookState.SPAWNED and h.drv.suspended == {555}
        await h.vt.advance(1.0)
        assert h.svc.state == HookState.DETACHED
        assert _app_calls(h) == ["spawn", "attach"] + (["resume"] if resumed else [])
        assert ("기동 후 세션 분리 → 일시 정지 프로세스 재개 (pid 555)" in h.logs("warn")) == resumed
        await h.vt.advance(15.0)
        assert h.svc.state == HookState.DETACHED and _app_calls(h).count("resume") == int(resumed)      # 뒤늦게 부착됨으로 바뀌지 않는다
        assert not any(m.startswith("앱 재개: ") for m in h.logs())
        await h.stop()
        assert _app_calls(h).count("resume") == int(resumed) and "kill" not in _app_calls(h)
    run(main())


class _Link:
    """기기 연결 대역: up=False 인 동안 재개·종료 요청이 전송 오류로 실패한다 (기기 쪽 앱 상태는 그대로)."""

    def __init__(self, drv: FakeFridaDriver, *, up: bool = True, exc: tuple[str, str] = ("TransportError", "the connection is closed")) -> None:
        self.drv, self.up, self.exc = drv, up, exc
        for name in ("resume", "kill"):
            setattr(drv, name, self._wrap(name, getattr(drv, name)))

    def _wrap(self, name: str, real):
        async def call(dev, pid):
            if self.up:
                return await real(dev, pid)
            self.drv._record(name, pid)
            raise frida_exc(*self.exc)
        return call


def _stuck(h: Harness) -> set[int]:
    return {pid for _device, pid in h.svc._stuck_apps}


async def _lost_while_loading(tmp_path: Path, *, cfg: dict | None = None, apps=((555,),), target: dict | None = None) -> tuple[Harness, _Link]:
    """스크립트 적용 중 연결이 끊겨 재개 요청이 모두 실패한 상태 (앱은 정지, 연결도 아직 끊김)."""
    write_script(tmp_path, "cus", mode="custom", platforms="android")
    steps = [("spawn", 555), ("load", "cus", ("delay", 8.0)), ("load", "cus", "ok"), ("detach", "connection-terminated", None, 1.0)]
    h = Harness(tmp_path, steps + [("apps", list(a)) for a in apps], cfg={"mode": "spawn", "reconnect_delay": 5, **(cfg or {})}, target=target)
    link = _Link(h.drv, up=False)
    await h.start(1.8)
    assert h.drv.suspended == {555} and _stuck(h) == {555} and h.svc.state == HookState.DETACHED
    return h, link


def test_app_left_suspended_by_a_lost_connection_is_resumed_after_reconnect(tmp_path):
    """연결이 끊겨 재개를 확인하지 못하면 종료를 요청하지 않고, 다음 연결에서 재개한 뒤 부착한다 (frida-server 는 접속이 끊겨도 앱을 정지 상태로
    붙잡는다)."""
    async def main() -> None:
        h, link = await _lost_while_loading(tmp_path)
        assert _app_calls(h) == ["spawn", "attach", "resume", "resume"]
        assert "기동 후 세션 분리, 재개 불가 (연결 끊김) → 재연결 시 재개, 앱이 멈춰 있으면 기기에서 강제 종료 후 재실행 (pid 555)" in h.logs("error")
        link.up = True
        await h.vt.advance(20.0)
        assert h.drv.suspended == set() and _app_calls(h)[4:] == ["resume", "attach"] and h.svc.state == HookState.ATTACHED
        assert "재연결 → 일시 정지 프로세스 재개 (pid 555)" in h.logs("warn") and _stuck(h) == set()
        assert h.script("cus").state == "loaded"
        await h.stop()
        assert_wording(h.logs())
    run(main())


def test_reconnect_does_not_attach_until_the_suspended_app_is_resumed(tmp_path):
    """새 연결에서도 재개 요청이 실패하면 멈춘 앱에 부착하지 않고(관측 없는 '부착됨' 방지) 다음 연결에서 다시 재개한다."""
    async def main() -> None:
        h, link = await _lost_while_loading(tmp_path)
        await h.vt.advance(6.0)                                                          # 재접속은 됐지만 재개 요청이 다시 실패
        calls = _app_calls(h)
        assert calls[:2] == ["spawn", "attach"] and len(calls) > 4 and set(calls[2:]) == {"resume"} and h.svc.state == HookState.DETACHED
        assert h.svc._transition is None and _stuck(h) == {555}
        link.up = True
        await h.vt.advance(20.0)
        assert _app_calls(h)[len(calls):] == ["resume", "attach"] and h.svc.state == HookState.ATTACHED and h.drv.suspended == set()
        await h.stop()
    run(main())


def test_app_is_resumed_while_the_next_reconnect_is_still_far_away(tmp_path):
    """재접속 간격은 60초까지 늘어난다: 연결이 돌아오면 재접속 차례를 기다리지 않고 앱을 재개하고, 부착은 재접속할 때 한다."""
    async def main() -> None:
        h, link = await _lost_while_loading(tmp_path, cfg={"reconnect_delay": 60})
        await h.vt.advance(12.0)
        assert h.drv.suspended == {555} and h.svc.state == HookState.DETACHED
        link.up = True
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS + 0.5)
        assert h.drv.suspended == set() and _stuck(h) == set() and h.svc.state == HookState.DETACHED and _app_calls(h).count("attach") == 1
        await h.vt.advance(60.0)
        assert h.svc.state == HookState.ATTACHED and h.svc.pid == 555 and h.logs("warn").count("재연결 → 일시 정지 프로세스 재개 (pid 555)") == 1
        await h.stop()
    run(main())


@pytest.mark.parametrize("action", ["stop", "detach"])
def test_stop_or_detach_after_the_link_is_back_resumes_the_app_without_waiting_for_reconnect(tmp_path, action):
    async def main() -> None:
        h, link = await _lost_while_loading(tmp_path)
        link.up = True
        if action == "detach":
            await h.command("detach")
            assert h.svc.state == HookState.IDLE and h.drv.suspended == set()
        await h.stop()
        assert h.drv.suspended == set() and _app_calls(h) == ["spawn", "attach", "resume", "resume", "resume"]
        assert h.logs("warn").count("재연결 → 일시 정지 프로세스 재개 (pid 555)") == 1
    run(main())


def test_reconnect_does_not_kill_or_retry_an_app_that_is_no_longer_suspended(tmp_path):
    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        for exc in (frida_exc("ProcessNotFoundError", "unable to find process with pid 555"), frida_exc("InvalidArgumentError", "invalid PID")):
            h.svc._stuck_apps = {(h.drv.device.id, 555)}

            async def resume(dev, pid, exc=exc):
                h.drv._record("resume", pid)
                raise exc
            h.drv.resume = resume
            await h.svc._select_device()
            await h.vt.settle()                                                          # 로그는 루프가 한 번 돈 뒤 브리지에 닿는다
            assert _stuck(h) == set()
        assert _app_calls(h) == ["attach", "resume", "resume"] and not any("일시 정지" in m for m in h.logs())
        await h.stop()
    run(main())


def _lose_spawn_reply(h: Harness, pid: int = 555, *, gate: asyncio.Event | None = None, exc: str = "TransportError") -> None:
    """기기는 앱을 기동해 정지 상태로 두지만 응답이 오기 전에 연결이 끊긴다."""
    async def spawn(dev, program, **aux):
        h.drv._record("spawn", program, dict(aux))
        h.drv.suspended.add(pid)
        if gate is not None:
            await gate.wait()
        raise frida_exc(exc, "the connection is closed")
    h.drv.spawn = spawn


LOST_SPAWN_TEXT = "앱 기동 응답 유실 (연결 끊김) → 재연결 시 재개, 앱이 멈춰 있으면 기기에서 강제 종료 후 재실행"


@pytest.mark.parametrize("path", ["reconnect", "protocol-error", "waiting", "abandoned"])
def test_app_whose_spawn_reply_was_lost_is_resumed_before_attaching(tmp_path, path):
    """기동 응답을 받지 못하면 pid 를 모른다: 다시 연결해 찾은 앱을 부착 전에 재개한다 (멈춘 앱을 '부착됨' 으로 표시하지 않는다)."""
    async def main() -> None:
        steps = [("apps", []), ("apps", [555])] if path == "waiting" else [("apps", [555])]
        cfg = {"mode": "spawn", "reconnect_delay": 5, **({"attach_timeout": 0.05} if path == "abandoned" else {})}
        h = Harness(tmp_path, steps, cfg=cfg)
        gate = asyncio.Event() if path == "abandoned" else None
        _lose_spawn_reply(h, gate=gate, exc="ProtocolError" if path == "protocol-error" else "TransportError")
        if gate is None:
            await h.start(1.0)
        else:                                                                            # 기다리기를 그만둔 뒤에 연결이 끊긴다
            h.task = asyncio.get_running_loop().create_task(h.svc.run(h.bridge))
            assert await h.vt.wait_real(lambda: h.svc.state == HookState.DETACHED)
            gate.set()
            assert await h.vt.wait_real(lambda: not h.svc._app_tasks)
            await h.vt.settle()
            h.cfg.attach_timeout = 20
        assert h.svc.state == HookState.DETACHED and h.drv.suspended == {555} and h.logs("warn").count(LOST_SPAWN_TEXT) == 1
        await h.vt.advance(15.0)
        assert h.svc.state == HookState.ATTACHED and h.drv.suspended == set() and _app_calls(h) == ["spawn", "resume", "attach"]
        assert "재연결 → 일시 정지 프로세스 재개 (pid 555)" in h.logs("warn") and not h.svc._lost_spawns
        await h.stop()
        assert_wording(h.logs())
    run(main())


def test_app_that_appears_between_the_device_lookup_and_the_attach_is_resumed_first(tmp_path):
    """기기를 선택할 때는 없던 앱이 부착할 앱을 찾을 때 나타나면(기기가 기동을 늦게 마침), 멈춘 앱에 부착하지 않고 먼저 재개한다."""
    async def main() -> None:
        h = Harness(tmp_path, [("apps", []), ("apps", [555])], cfg={"mode": "spawn", "reconnect_delay": 1})
        _lose_spawn_reply(h)
        await h.start(0.5)
        assert h.drv.suspended == {555} and h.drv.calls_named("enumerate_applications") == []
        await h.vt.advance(2.0)                                                          # 재접속: 남은 앱 확인 → 앱 없음, 부착할 앱 찾기 → 555
        assert h.svc.state == HookState.ATTACHED and h.drv.suspended == set() and _app_calls(h) == ["spawn", "resume", "attach"]
        await h.stop()
    run(main())


def test_app_whose_spawn_reply_was_lost_is_resumed_at_stop_and_other_apps_are_left_alone(tmp_path):
    async def main() -> None:
        h = Harness(tmp_path, [("apps", [555])], cfg={"mode": "spawn", "reconnect": False})
        _lose_spawn_reply(h)
        await h.start(1.0)
        assert h.drv.suspended == {555}
        await h.stop()
        assert h.drv.suspended == set() and _app_calls(h) == ["spawn", "resume"]
        # 찾은 앱이 frida 가 기동한 것이 아니면(사용자가 다시 실행) 재개할 것이 없으므로 종료 없이 그대로 부착한다
        g = Harness(tmp_path, [("apps", [777])], cfg={"mode": "spawn", "reconnect_delay": 5})
        _lose_spawn_reply(g)
        _Link(g.drv, up=False, exc=("InvalidArgumentError", "invalid PID"))
        await g.start(1.0)
        await g.vt.advance(10.0)
        assert g.svc.state == HookState.ATTACHED and g.svc.pid == 777 and "kill" not in _app_calls(g)
        assert [c for c in _app_calls(g) if c != "resume"] == ["spawn", "attach"] and not any("일시 정지 프로세스 재개" in m for m in g.logs())
        await g.stop()
    run(main())


def _replug(h: Harness) -> None:
    """USB 재연결: 이전 Device 객체에 보내는 요청은 계속 실패하고, 새로 찾은 객체만 동작한다 (실제 frida 와 같음)."""
    old, h.drv.device = h.drv.device, FakeDevice()

    def wrap(name: str, real):
        async def call(dev, *args, **kw):
            if dev is old:
                h.drv._record(name, "device is gone")
                raise frida_exc("InvalidOperationError", "device is gone")
            return await real(dev, *args, **kw)
        return call
    for name in ("resume", "kill", "enumerate_applications", "get_process"):
        setattr(h.drv, name, wrap(name, getattr(h.drv, name)))


@pytest.mark.parametrize("action, left", [("stop", "pid"), ("stop", "lost-spawn"), ("stop", "loading"), ("detach", "pid"), ("detach", "lost-spawn")])
def test_app_is_resumed_through_the_new_device_after_a_usb_replug(tmp_path, action, left):
    """USB 를 다시 꽂으면 이전 Device 객체는 되살아나지 않는다: 재접속 전에 종료·분리하면 기기를 새로 찾아 재개한다."""
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        if left == "pid":
            h, link = await _lost_while_loading(tmp_path)
            link.up = True
        else:
            h = Harness(tmp_path, [("spawn", 555), ("load", "cus", ("delay", 8.0)), ("apps", [555])], cfg={"mode": "spawn", "reconnect_delay": 5})
            if left == "lost-spawn":
                _lose_spawn_reply(h)
            await h.start(1.0)
        assert h.drv.suspended == {555}
        _replug(h)
        if action == "detach":
            await h.command("detach")
            assert h.svc.state == HookState.IDLE and h.drv.suspended == set()
        await h.stop()
        assert h.drv.suspended == set() and "kill" not in _app_calls(h) and not any("재개 미확인" in m for m in h.logs())
    run(main())


@pytest.mark.parametrize("left", ["pid", "lost-spawn"])
def test_app_left_on_one_phone_is_not_forgotten_while_another_phone_is_connected(tmp_path, left):
    """연결이 끊긴 사이 연결된 다른 휴대폰의 답(그 pid 없음)으로는 남은 앱을 지우지 않고, 앱을 기동한 휴대폰이 돌아왔을 때 재개한 뒤 부착한다."""
    async def main() -> None:
        if left == "pid":
            h, link = await _lost_while_loading(tmp_path, target={"device": None})
            link.up = True
        else:
            h = Harness(tmp_path, [], cfg={"mode": "spawn", "reconnect_delay": 5}, target={"device": None})
            _lose_spawn_reply(h)
            await h.start(1.0)
        first, other = h.drv.device, FakeDevice(id="OTHER", name="다른 기기")
        real_resume, asked = h.drv.resume, []

        def gone(dev):                                                       # 뽑힌 휴대폰의 기기 객체는 응답하지 않는다
            if dev is first and h.drv.device is other:
                raise frida_exc("InvalidOperationError", "device is gone")

        async def apps(dev, identifiers=None, scope=None):
            gone(dev)
            return [FakeApplication("com.example.app", "Example", 0 if dev is other else 555)]

        async def resume(dev, pid):
            gone(dev)
            asked.append((dev.id, pid))
            if dev is other:
                raise frida_exc("InvalidArgumentError", "invalid PID")
            await real_resume(dev, pid)
        h.drv.enumerate_applications, h.drv.resume = apps, resume
        h.drv.device = other
        await h.vt.advance(SVC.SPAWN_SETTLE_SECONDS + 10.0)
        assert h.svc.state == HookState.WAITING and h.svc.device_info["id"] == "OTHER" and h.svc._leftover() == {first.id}
        assert set(asked) == ({("OTHER", 555)} if left == "pid" else set())
        asked.clear()
        h.drv.fire_lost()
        h.drv.device = first
        await h.vt.advance(30.0)
        assert h.svc.state == HookState.ATTACHED and h.svc.pid == 555 and h.drv.suspended == set() and asked == [(first.id, 555)]
        await h.stop()
    run(main())


@pytest.mark.parametrize("left", ["pid", "lost-spawn"])
@pytest.mark.parametrize("action", ["reconnect", "detach", "stop"])
def test_app_is_resumed_when_its_phone_returns_under_another_id(tmp_path, action, left):
    """USB 를 뽑고 무선 adb 로 다시 연결하면 같은 휴대폰의 id 가 시리얼에서 주소로 바뀐다: 그래도 재개한 뒤 부착한다."""
    async def main() -> None:
        if left == "pid":
            h, link = await _lost_while_loading(tmp_path, target={"device": None})
            link.up = True
        else:
            h = Harness(tmp_path, [("apps", [555])], cfg={"mode": "spawn", "reconnect_delay": 5}, target={"device": None})
            _lose_spawn_reply(h)
            await h.start(1.0)
        assert h.drv.suspended == {555}
        _replug(h)
        h.drv.device.id = "192.168.0.10:5555"

        async def by_id(device_id, timeout):
            raise frida_exc("InvalidArgumentError", "device not found")
        h.drv.get_device = by_id
        if action == "reconnect":
            await h.vt.advance(20.0)
            assert h.svc.state == HookState.ATTACHED and h.svc.pid == 555
        elif action == "detach":
            await h.command("detach")
        else:
            await h.stop()
        assert h.drv.suspended == set() and _stuck(h) == set() and _app_calls(h).count("kill") == 0
        assert h.logs("warn").count("재연결 → 일시 정지 프로세스 재개 (pid 555)") == 1
        await h.stop()
    run(main())


def test_refusal_from_another_phone_neither_kills_nor_forgets_the_app(tmp_path):
    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        h.svc._stuck_apps = {("FIRST", 555)}
        asked: list[str] = []

        async def refuse(dev, pid):
            asked.append(dev.id)
            raise frida_exc("PermissionDeniedError", "denied")
        h.drv.resume = refuse
        await h.svc._resume_leftover(h.drv.device, 1.0)
        assert asked == [h.drv.device.id] and h.svc._stuck_apps == {("FIRST", 555)} and "kill" not in _app_calls(h)
        h.svc._stuck_apps = set()
        await h.stop()
    run(main())


def test_app_is_resumed_on_its_own_phone_while_waiting_for_the_app_on_another(tmp_path):
    """다른 휴대폰에서 앱 실행을 기다리는 동안 처음 휴대폰이 다시 연결되면, 부착 대상은 그대로 두고 그 휴대폰의 앱을 재개한다."""
    async def main() -> None:
        h, link = await _lost_while_loading(tmp_path, target={"device": None})
        first, other = h.drv.device, FakeDevice(id="OTHER", name="다른 기기")
        connected, real_resume = {other.id: other}, h.drv.resume

        async def by_id(device_id, timeout):
            if device_id not in connected:
                raise frida_exc("InvalidArgumentError", "device not found")
            return connected[device_id]

        async def apps(dev, identifiers=None, scope=None):
            return [FakeApplication("com.example.app", "Example", 0 if dev is other else 555)]

        async def resume(dev, pid):
            if dev is other:
                raise frida_exc("InvalidArgumentError", "invalid PID")
            await real_resume(dev, pid)
        h.drv.get_device, h.drv.enumerate_applications, h.drv.resume = by_id, apps, resume
        h.drv.device, link.up = other, True
        await h.vt.advance(12.0)
        assert h.svc.state == HookState.WAITING and h.drv.suspended == {555}
        connected[first.id] = first
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS + 0.5)
        assert h.svc.state == HookState.WAITING and h.svc.device_info["id"] == "OTHER" and h.drv.suspended == set() and _stuck(h) == set()
        await h.stop()
    run(main())


@pytest.mark.parametrize("earlier", [False, True], ids=["started-by-hand", "spawned-earlier"])
def test_lost_spawn_reply_of_one_phone_survives_a_spawn_on_another_phone(tmp_path, earlier):
    """기동 응답을 잃은 뒤 다른 휴대폰에서 새로 기동해도, 처음 휴대폰의 앱을 기억하고 다른 휴대폰의 앱과 섞지 않는다. 다시 연결되면 재개한다.
    다른 휴대폰에서 실행 중이던 앱(600)이 전에 frida 로 기동한 것이면 재개 요청이 효과 없이 성공하지만, 그 답으로도 지우지 않는다."""
    async def main() -> None:
        h = Harness(tmp_path, [("spawn", 700)], cfg={"mode": "spawn", "reconnect": False}, target={"device": None})
        first, other = h.drv.device, FakeDevice(id="OTHER", name="다른 기기")
        connected, pids, asked = {first.id: first}, {first.id: 555, other.id: 600}, []
        fake_spawn, real_resume = h.drv.spawn, h.drv.resume

        async def real_spawn(dev, program, **aux):
            pids[dev.id] = await fake_spawn(dev, program, **aux)
            return pids[dev.id]

        async def by_id(device_id, timeout):
            if device_id not in connected:
                raise frida_exc("InvalidArgumentError", "device not found")
            return connected[device_id]

        async def apps(dev, identifiers=None, scope=None):
            return [FakeApplication("com.example.app", "Example", pids[dev.id])]

        async def resume(dev, pid):
            asked.append((dev.id, pid))
            if pid not in h.drv.suspended and not earlier:
                raise frida_exc("InvalidArgumentError", "invalid PID")
            await real_resume(dev, pid)
        h.drv.get_device, h.drv.enumerate_applications, h.drv.resume = by_id, apps, resume
        _lose_spawn_reply(h)
        await h.start(1.0)
        h.drv.fire_lost()
        connected.clear()
        h.drv.device, h.drv.spawn = other, real_spawn
        assert (await h.command("attach", mode="spawn"))["pid"] == 700
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS * 3)
        assert h.svc.state == HookState.ATTACHED and h.drv.suspended == {555} and asked == [(other.id, 600), (other.id, 700)]
        connected[first.id] = first
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS + 1.0)
        assert h.svc.state == HookState.ATTACHED and h.svc.pid == 700 and h.drv.suspended == set() and asked[2:] == [(first.id, 555)]
        await h.stop()
    run(main())


class _Phones:
    """휴대폰 여러 대: 연결된 기기만 id 로 찾을 수 있고, 뽑힌 기기의 요청은 실패하며, 기동하지 않은 pid 의 재개는 거절된다."""

    def __init__(self, h: Harness, apps: dict[str, int], *, connected: list[str]) -> None:
        self.h, self.pids, self.asked = h, dict(apps), []
        self.devices = {name: FakeDevice(id=name, name=name) for name in apps}
        self.connected = list(connected)
        self.suspended = {name: set() for name in apps}
        self.spawned = {name: set() for name in apps}
        drv = h.drv
        drv.get_device, drv.enumerate_devices, drv.enumerate_applications = self.by_id, self.listed, self.apps
        drv.resume, drv.spawn = self.resume, self.spawn
        self.lose: set[str] = set()                                           # 기동 응답이 유실되는 기기
        drv.device = self.devices[self.connected[0]]

    def check(self, dev) -> None:
        if dev.id not in self.connected:
            raise frida_exc("InvalidOperationError", "device is gone")

    async def by_id(self, device_id, timeout):
        if device_id not in self.connected:
            raise frida_exc("InvalidArgumentError", "device not found")
        return self.devices[device_id]

    async def listed(self):
        return [self.devices[name] for name in self.connected]

    async def apps(self, dev, identifiers=None, scope=None):
        self.check(dev)
        return [FakeApplication("com.example.app", "Example", self.pids[dev.id])]

    async def spawn(self, dev, program, **aux):
        self.check(dev)
        self.h.drv._record("spawn", dev.id)
        self.pids[dev.id] = pid = max(self.pids.values()) + 1
        self.suspended[dev.id] = {pid}                                        # 이전 앱은 기기가 종료한다
        self.spawned[dev.id].add(pid)
        if dev.id in self.lose:
            raise frida_exc("TransportError", "the connection is closed")
        return pid

    async def resume(self, dev, pid):
        self.asked.append((dev.id, pid))
        self.check(dev)
        if pid not in self.spawned[dev.id]:
            raise frida_exc("InvalidArgumentError", "invalid PID")
        self.suspended[dev.id].discard(pid)

    def plug(self, *names: str) -> None:
        self.connected = list(names)
        if names:
            self.h.drv.device = self.devices[names[0]]


@pytest.mark.parametrize("left", ["pid", "lost-spawn"])
def test_stop_keeps_looking_for_the_phone_of_the_app_while_another_one_answers(tmp_path, left):
    """종료를 기다리는 동안 앱을 기동한 휴대폰이 돌아오면, 그사이 다른 휴대폰이 대신 찾아졌더라도 그 앱을 재개한다."""
    async def main() -> None:
        h = Harness(tmp_path, [], cfg={"mode": "spawn", "reconnect": False}, target={"device": None})
        phones = _Phones(h, {"FIRST": 100, "OTHER": 200}, connected=["FIRST"])
        phones.lose = {"FIRST"}
        await h.start(1.0)
        pid = phones.pids["FIRST"]
        assert phones.suspended["FIRST"] == {pid} and set(h.svc._lost_spawns) == {"FIRST"}
        if left == "pid":
            h.svc._lost_spawns, h.svc._stuck_apps = {}, {("FIRST", pid)}
        phones.plug("OTHER")
        stop = asyncio.create_task(h.svc.stop())
        assert await h.vt.wait_real(lambda: len([a for a in phones.asked if a[0] == "OTHER"]) >= 3)
        phones.plug("OTHER", "FIRST")
        await stop
        assert phones.suspended["FIRST"] == set() and phones.asked[-1] == ("FIRST", pid) and not h.svc._leftover()
        assert not any("미확인" in m for m in h.logs())
        await h.stop()
    run(main())


@pytest.mark.parametrize(("left", "fault"), [("pid", "refused"), ("lost-spawn", "refused"), ("lost-spawn", "timed-out"), ("lost-spawn", "silent")])
def test_app_left_on_one_phone_does_not_stop_the_attach_on_another(tmp_path, left, fault):
    """다른 휴대폰의 앱을 찾는 요청일 뿐이므로, 이 휴대폰이 재개를 거절하거나 앱 목록을 주지 않아도 부착은 계속하고 남은 앱은 기억한다."""
    async def main() -> None:
        h = Harness(tmp_path, [], cfg={"mode": "spawn", "reconnect": False}, target={"device": None})
        phones = _Phones(h, {"FIRST": 100, "OTHER": 200}, connected=["FIRST"])
        phones.lose = {"FIRST"}
        await h.start(1.0)
        pid = phones.pids["FIRST"]
        if left == "pid":
            h.svc._lost_spawns, h.svc._stuck_apps = {}, {("FIRST", pid)}
        phones.plug("OTHER")
        name = "resume" if left == "pid" else "enumerate_applications"
        real = getattr(h.drv, name)

        async def faulty(dev, *args, **kw):
            if dev.id == "OTHER" and (left != "pid" or args[0] == pid):
                if fault == "silent":
                    await asyncio.Event().wait()
                raise frida_exc("PermissionDeniedError" if fault == "refused" else "TimedOutError", "no")
            return await real(dev, *args, **kw)
        setattr(h.drv, name, faulty)
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(SVC, "RELEASE_TIMEOUT", 0.05)
            res = await asyncio.wait_for(h.command("attach", mode="spawn"), 10)
        assert res["state"] == "attached" and h.svc.device_info["id"] == "OTHER" and phones.suspended["OTHER"] == set()
        assert h.svc._leftover() == {"FIRST"} and phones.suspended["FIRST"] == {pid} and "kill" not in _app_calls(h)
        setattr(h.drv, name, real)
        phones.plug("OTHER", "FIRST")
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS + 1.0)
        assert not h.svc._leftover() and phones.suspended["FIRST"] == set() and h.svc.state == HookState.ATTACHED
        await h.stop()
    run(main())


@pytest.mark.parametrize("left", ["pid", "lost-spawn"])
def test_phone_back_under_another_id_is_not_attached_until_it_answers_the_resume(tmp_path, left):
    """같은 휴대폰이 다른 id 로 돌아왔는데 재개 요청에 답하지 않으면 멈춘 앱에 부착하지 않는다 (관측 없는 '부착됨' 방지)."""
    async def main() -> None:
        h = Harness(tmp_path, [], cfg={"mode": "spawn", "reconnect_delay": 1}, target={"device": None})
        phones = _Phones(h, {"FIRST": 100, "192.168.0.10:5555": 100}, connected=["FIRST"])
        phones.lose = {"FIRST"}
        await h.start(0.5)
        pid, wifi = phones.pids["FIRST"], "192.168.0.10:5555"
        assert phones.suspended["FIRST"] == {pid}
        if left == "pid":
            h.svc._lost_spawns, h.svc._stuck_apps = {}, {("FIRST", pid)}
        for of in (phones.pids, phones.suspended, phones.spawned):
            of[wifi] = of["FIRST"]
        real_resume, asked = h.drv.resume, []

        async def unanswered(dev, pid):
            asked.append(dev.id)
            raise frida_exc("TimedOutError", "timeout")
        h.drv.resume = unanswered
        phones.plug(wifi)
        await h.vt.advance(30.0)
        assert wifi in asked and h.svc.state == HookState.DETACHED and "attach" not in _app_calls(h) and phones.suspended[wifi] == {pid}
        h.drv.resume = real_resume
        await h.vt.advance(65.0)
        assert h.svc.state == HookState.ATTACHED and h.svc.pid == pid and phones.suspended[wifi] == set()
        await h.stop()
    run(main())


@pytest.mark.parametrize("stage", ["no-reply", "loading"])
def test_app_being_spawned_on_one_phone_is_not_taken_for_the_app_left_on_another(tmp_path, stage):
    """처음 휴대폰의 앱을 찾는 요청이 진행 중일 때 다른 휴대폰에서 기동하면, 앱 목록에 보인 그 앱(기동 응답 전, 스크립트 적용 중)을 스크립트 적용 전에
    재개하지 않는다."""
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        h = Harness(tmp_path, [], cfg={"mode": "spawn", "reconnect": False}, target={"device": None})
        phones = _Phones(h, {"FIRST": 100, "OTHER": 200}, connected=["FIRST"])
        phones.lose = {"FIRST"}
        await h.start(1.0)
        phones.plug("OTHER")
        replied, real_spawn = asyncio.Event(), h.drv.spawn

        async def spawn(dev, program, **aux):
            pid = await real_spawn(dev, program, **aux)                       # 앱은 이미 목록에 보이지만 응답은 아직 오지 않음
            await replied.wait()
            return pid
        if stage == "no-reply":
            h.drv.spawn = spawn
        else:
            _loading, replied = _hold(h.drv, "load")
        looked, found = _hold(h.drv, "get_device")
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS)
        assert looked.is_set()                                                # 처음 휴대폰을 찾는 중
        attach = asyncio.create_task(h.svc.command("attach", mode="spawn"))
        await h.vt.advance(1.0)
        new = phones.pids["OTHER"]
        assert phones.suspended["OTHER"] == {new} and h.svc._spawning == (["OTHER"] if stage == "no-reply" else [])
        found.set()
        await h.vt.advance(1.0)
        assert phones.suspended["OTHER"] == {new} and ("OTHER", new) not in phones.asked
        replied.set()
        await h.vt.advance(1.0)
        assert (await attach)["pid"] == new and phones.suspended["OTHER"] == set() and h.svc._spawning == []
        assert set(h.svc._lost_spawns) == {"FIRST"}
        phones.plug("FIRST")
        await h.stop()
        assert phones.suspended["FIRST"] == set()
    run(main())


def test_stop_during_a_spawn_on_one_phone_still_resumes_the_app_left_on_another(tmp_path, monkeypatch):
    """다른 휴대폰의 기동이 끝나지 않은 채 종료해도, 처음 휴대폰이 연결되어 있으면 그 휴대폰에 남은 앱은 재개한다."""
    monkeypatch.setattr(SVC, "STOP_APP_TIMEOUT", 1.5)

    async def main() -> None:
        h = Harness(tmp_path, [], cfg={"mode": "spawn", "reconnect": False}, target={"device": None})
        phones = _Phones(h, {"FIRST": 100, "OTHER": 200}, connected=["FIRST"])
        phones.lose = {"FIRST"}
        await h.start(1.0)
        phones.plug("OTHER")

        async def never(dev, program, **aux):
            await asyncio.Event().wait()
        h.drv.spawn = never
        attach = asyncio.create_task(h.svc.command("attach", mode="spawn"))
        await h.vt.advance(1.0)
        assert h.svc._spawning == ["OTHER"] and phones.suspended["FIRST"]
        phones.plug("FIRST", "OTHER")
        await h.stop()
        assert phones.suspended["FIRST"] == set()
        await asyncio.gather(attach, return_exceptions=True)
    run(main())


@pytest.mark.parametrize("back", [["OTHER", "FIRST"], ["FIRST", "OTHER"]], ids=["last-first", "first-first"])
def test_apps_whose_spawn_reply_was_lost_on_two_phones_are_both_resumed(tmp_path, back):
    async def main() -> None:
        h = Harness(tmp_path, [], cfg={"mode": "spawn", "reconnect": False}, target={"device": None})
        phones = _Phones(h, {"FIRST": 100, "OTHER": 200}, connected=["FIRST"])
        phones.lose = {"FIRST", "OTHER"}
        await h.start(1.0)
        phones.plug("OTHER")
        assert (await h.command("attach", mode="spawn"))["state"] == "detached"
        assert set(h.svc._lost_spawns) == {"FIRST", "OTHER"} and all(phones.suspended.values())
        phones.plug()
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS * 2)
        for name in back:
            phones.plug(name)
            await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS * 2)
            assert phones.suspended[name] == set()
        assert not h.svc._leftover() and h.logs("warn").count(LOST_SPAWN_TEXT) == 2 and "kill" not in _app_calls(h)
        assert sorted(m for m in h.logs() if "재개 (pid" in m) == [f"재연결 → 일시 정지 프로세스 재개 (pid {pid})" for pid in sorted(phones.pids.values())]
        await h.stop()
    run(main())


def test_app_resumed_before_is_not_taken_for_the_app_of_the_next_lost_spawn(tmp_path):
    """기동 응답을 두 번 잃으면, 두 번째 기동이 끝나기 전 앱 목록에 보이는 이전 앱(이미 재개함)이 아니라 새로 기동한 앱을 재개해야 끝난다."""
    async def main() -> None:
        h = Harness(tmp_path, [], cfg={"mode": "spawn", "reconnect": False}, target={"device": None})
        phones = _Phones(h, {"FIRST": 100}, connected=["FIRST"])
        phones.lose = {"FIRST"}
        await h.start(1.0)
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS + 0.5)
        assert phones.suspended["FIRST"] == set() and not h.svc._leftover() and phones.asked == [("FIRST", 101)]
        real_apps, finished = h.drv.enumerate_applications, []

        async def apps(dev, identifiers=None, scope=None):
            return await real_apps(dev) if finished else [FakeApplication("com.example.app", "Example", 101)]
        h.drv.enumerate_applications = apps
        await h.command("attach", mode="spawn")
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS + 0.5)
        assert phones.suspended["FIRST"] == {102} and h.svc._leftover() == {"FIRST"} and phones.asked == [("FIRST", 101)]
        finished.append(True)
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS)
        assert phones.suspended["FIRST"] == set() and not h.svc._leftover() and phones.asked[1:] == [("FIRST", 102)]
        await h.stop()
    run(main())


def test_late_answer_for_an_earlier_app_does_not_forget_the_app_of_a_newer_lost_spawn(tmp_path):
    """먼저 보낸 재개의 응답이 늦게 오는 사이 같은 휴대폰에서 기동 응답을 또 잃음: 늦은 응답으로 새 기록을 지우지 않고, 재개는 앱마다 한 번만 알린다."""
    async def main() -> None:
        h = Harness(tmp_path, [], cfg={"mode": "spawn", "reconnect": False}, target={"device": None})
        phones = _Phones(h, {"FIRST": 100}, connected=["FIRST"])
        phones.lose = {"FIRST"}
        await h.start(1.0)
        real_resume, held, answer = h.drv.resume, [], asyncio.Event()

        async def resume(dev, pid):
            await real_resume(dev, pid)
            if not held:                                                      # 첫 요청의 응답만 늦다
                held.append(pid)
                await answer.wait()
        h.drv.resume = resume
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS + 0.5)
        assert held == [101]
        await h.command("attach", mode="spawn")
        assert phones.suspended["FIRST"] == {102} and h.svc._leftover() == {"FIRST"}
        answer.set()
        await h.vt.advance(0.5)
        assert h.svc._leftover() == {"FIRST"}
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS)
        assert phones.suspended["FIRST"] == set() and not h.svc._leftover()
        assert [m for m in h.logs() if "재개 (pid" in m] == [f"재연결 → 일시 정지 프로세스 재개 (pid {pid})" for pid in (101, 102)]
        await h.stop()
    run(main())


def test_app_left_on_a_slow_phone_is_resumed_without_a_reconnect(tmp_path, monkeypatch):
    """앱 목록 응답이 재개 제한(4초)보다 느린 기기: 재접속하지 않는 상태의 확인도 attach_timeout 까지 기다려 재개한다."""
    monkeypatch.setattr(SVC, "RELEASE_TIMEOUT", 0.02)

    async def main() -> None:
        h = Harness(tmp_path, [], cfg={"mode": "spawn", "reconnect": False}, target={"device": None})
        phones = _Phones(h, {"FIRST": 100}, connected=["FIRST"])
        phones.lose, real_apps = {"FIRST"}, h.drv.enumerate_applications
        await h.start(1.0)

        async def apps(dev, identifiers=None, scope=None):
            await asyncio.sleep(0.1)
            return await real_apps(dev)
        h.drv.enumerate_applications = apps
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS + 0.5)
        assert await h.vt.wait_real(lambda: not h.svc._leftover()) and phones.suspended["FIRST"] == set()
        await h.stop()
    run(main())


def test_resume_is_logged_again_when_a_restarted_phone_reuses_the_pid(tmp_path):
    """휴대폰을 다시 시작하면 전에 재개한 앱과 같은 pid 로 기동할 수 있다: 이때도 재개를 알린다."""
    async def main() -> None:
        h = Harness(tmp_path, [], cfg={"mode": "spawn", "reconnect": False}, target={"device": None})
        phones = _Phones(h, {"FIRST": 100}, connected=["FIRST"])
        await h.start(1.0)
        assert h.svc.state == HookState.ATTACHED and phones.asked == [("FIRST", 101)]
        await h.command("detach")
        phones.pids["FIRST"], real_resume = 100, h.drv.resume

        async def closed(dev, pid):                                     # 재개 요청이 끊긴 연결에서 실패하고, 다시 연결되면 성공한다
            raise frida_exc("TransportError", "the connection is closed")
        h.drv.resume = closed
        await h.command("attach", mode="spawn")
        assert phones.suspended["FIRST"] == {101} and _stuck(h) == {101}
        h.drv.resume = real_resume
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS + 0.5)
        assert phones.suspended["FIRST"] == set() and h.logs("warn").count("재연결 → 일시 정지 프로세스 재개 (pid 101)") == 1
        await h.stop()
    run(main())


@pytest.mark.parametrize("first", ["attached", "attach-failed"])
def test_app_resumed_earlier_on_the_same_phone_is_not_taken_for_the_app_of_a_lost_spawn(tmp_path, first):
    """휴대폰을 바꿔 쓰다 처음 휴대폰에서 기동 응답을 잃음: 앱 목록에 아직 보이는, 처음에 재개한 앱을 다시 재개하고 끝내지 않는다."""
    async def main() -> None:
        h = Harness(tmp_path, [], cfg={"mode": "spawn", "reconnect": False}, target={"device": None})
        phones = _Phones(h, {"FIRST": 100, "OTHER": 200}, connected=["FIRST"])
        real_attach = h.drv.attach

        async def refused(dev, pid):
            raise frida_exc("PermissionDeniedError", "unable to access process")
        if first == "attach-failed":
            h.drv.attach = refused
        await h.start(1.0)
        h.drv.attach, old = real_attach, phones.pids["FIRST"]
        assert h.svc.state == (HookState.ATTACHED if first == "attached" else HookState.ERROR)
        assert phones.asked == [("FIRST", old)] and phones.suspended["FIRST"] == set()
        await h.command("detach")
        phones.plug("OTHER")
        assert (await h.command("attach", mode="spawn"))["pid"] == phones.pids["OTHER"]
        await h.command("detach")
        phones.plug("FIRST")
        phones.lose = {"FIRST"}
        real_apps, finished = h.drv.enumerate_applications, []

        async def apps(dev, identifiers=None, scope=None):
            return await real_apps(dev) if finished else [FakeApplication("com.example.app", "Example", old)]
        h.drv.enumerate_applications = apps
        phones.asked.clear()
        await h.command("attach", mode="spawn")
        new = phones.pids["FIRST"]
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS + 0.5)
        assert new != old and phones.suspended["FIRST"] == {new} and h.svc._leftover() == {"FIRST"} and phones.asked == []
        finished.append(True)
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS)
        assert phones.suspended["FIRST"] == set() and not h.svc._leftover() and phones.asked == [("FIRST", new)]
        await h.stop()
    run(main())


@pytest.mark.parametrize("action", ["reconnect", "stop"])
def test_app_is_resumed_on_its_own_phone_when_two_are_connected(tmp_path, action):
    """USB 기기가 2대가 되면 부착 대상은 정할 수 없지만(오류), 남은 앱은 기동한 기기의 id 로 찾아 재개한다."""
    async def main() -> None:
        h, link = await _lost_while_loading(tmp_path, target={"device": None})
        _replug(h)
        own, link.up = h.drv.device, True

        async def devices():
            return [own, FakeDevice(id="OTHER", name="다른 기기")]

        async def by_id(device_id, timeout):
            assert device_id == own.id
            return own
        h.drv.enumerate_devices, h.drv.get_device = devices, by_id
        if action == "reconnect":
            await h.vt.advance(12.0)
            assert h.svc.state == HookState.ERROR and "USB 기기 2대 이상" in str(h.svc.status()["diagnostic"]) and h.drv.suspended == set()
        await h.stop()
        assert h.drv.suspended == set() and "kill" not in _app_calls(h) and not any("미확인" in m for m in h.logs())
    run(main())


def test_late_app_list_does_not_resume_the_app_of_a_newer_spawn(tmp_path):
    """응답을 잃은 기동의 앱을 찾는 요청이 처리되는 사이 새로 기동하면, 늦게 온 목록의 새 pid 를 스크립트 적용 전에 재개하지 않는다."""
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        h = Harness(tmp_path, [("spawn", 556), ("load", "cus", ("delay", 4.0))], cfg={"mode": "spawn", "reconnect": False})
        real_spawn = h.drv.spawn
        _lose_spawn_reply(h)
        await h.start(1.0)
        h.drv.spawn = real_spawn
        h.drv.suspended.clear()                                                # 새로 기동하면 기기가 이전 앱을 종료한다

        async def apps(dev, identifiers=None, scope=None):
            return [FakeApplication("com.example.app", "Example", max(h.drv.suspended, default=0))]
        h.drv.enumerate_applications = apps
        entered, release = _hold(h.drv, "enumerate_applications")
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS)
        assert entered.is_set() and h.svc._lost_spawns
        attach = asyncio.create_task(h.svc.command("attach", mode="spawn"))
        await h.vt.advance(1.0)
        assert h.svc.state == HookState.SPAWNED and h.drv.suspended == {556}
        release.set()
        await h.vt.advance(1.0)
        assert h.drv.suspended == {556} and "resume" not in _app_calls(h) and not h.svc._lost_spawns
        await h.vt.advance(5.0)
        assert (await attach)["state"] == "attached" and h.drv.suspended == set() and h.script("cus").state == "loaded"
        await h.stop()
    run(main())


def test_app_list_answered_before_the_reply_of_a_newer_spawn_does_not_resume_its_app(tmp_path):
    """늦게 온 앱 목록에 새로 기동한 앱이 기동 응답보다 먼저 보여도 재개하지 않는다: 아직 스크립트를 적용하지 않은 앱이다."""
    async def main() -> None:
        h = Harness(tmp_path, [], cfg={"mode": "spawn", "reconnect": False})
        _lose_spawn_reply(h)
        await h.start(1.0)
        replied = asyncio.Event()

        async def spawn(dev, program, **aux):
            h.drv.suspended = {556}                                            # 이전 앱은 기기가 종료하고 새 앱을 정지 상태로 띄웠지만 응답은 아직 오지 않음
            await replied.wait()
            return 556

        async def apps(dev, identifiers=None, scope=None):
            return [FakeApplication("com.example.app", "Example", max(h.drv.suspended - {555}, default=0))]
        h.drv.spawn, h.drv.enumerate_applications = spawn, apps
        entered, release = _hold(h.drv, "enumerate_applications")
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS)
        assert entered.is_set() and h.svc._lost_spawns
        attach = asyncio.create_task(h.svc.command("attach", mode="spawn"))
        await h.vt.advance(1.0)
        assert h.drv.suspended == {556}
        release.set()
        await h.vt.advance(1.0)
        assert h.drv.suspended == {556} and "resume" not in _app_calls(h)
        replied.set()
        await h.vt.advance(1.0)
        assert (await attach)["state"] == "attached" and h.drv.suspended == set() and _app_calls(h)[-2:] == ["attach", "resume"]
        assert not h.svc._lost_spawns
        await h.stop()
    run(main())


def test_spawn_refused_because_another_one_is_running_is_not_a_lost_reply(tmp_path):
    async def main() -> None:
        h = Harness(tmp_path, [("spawn", frida_exc("InvalidOperationError", "Spawn already in progress for the specified package name"))],
                    cfg={"mode": "spawn", "reconnect": False})
        await h.start(1.0)
        assert not h.svc._lost_spawns and not any("응답 유실" in m for m in h.logs()) and _app_calls(h) == ["spawn"]
        assert h.svc.state == HookState.DETACHED and h.svc.detail == "이전 앱 기동 요청 처리 중 → 기동 완료 후 부착"
        assert not any("연결 끊김" in m for m in h.logs())
        await h.stop()
    run(main())


@pytest.mark.parametrize("process", ["com.example.app:push", "4300"], ids=["name", "pid"])
def test_process_selector_does_not_hide_the_app_whose_spawn_reply_was_lost(tmp_path, process):
    """기동하는 앱은 항상 패키지다: target.extra.process(부착 대상)가 다른 프로세스를 가리켜도 응답을 잃은 앱을 패키지로 찾아 재개한다."""
    async def main() -> None:
        steps = [("apps", [555]), ("processes", [(4300, "com.example.app:push")])]
        h = Harness(tmp_path, steps, cfg={"mode": "spawn", "reconnect_delay": 5}, target={"extra": {"process": process}})
        _lose_spawn_reply(h)
        await h.start(1.0)
        await h.vt.advance(10.0)
        assert h.svc.state == HookState.ATTACHED and h.svc.pid == 4300 and h.drv.calls_named("resume") == [("resume", 555)]
        assert h.drv.suspended == set() and not h.svc._lost_spawns
        await h.stop()
        # 지정 프로세스가 실행 중이 아니어서 대기하는 동안에 기기가 기동을 마친 앱도 재개한다
        g = Harness(tmp_path, [("processes", [])], cfg={"mode": "spawn", "reconnect_delay": 5}, target={"extra": {"process": process}})
        _start_late(g)
        await g.start(1.0)
        await g.vt.advance(15.0)
        assert g.svc.state == HookState.WAITING and "resume" not in _app_calls(g)
        g.finish_start()
        await g.vt.advance(SVC.WAIT_POLL_SECONDS + 0.5)
        assert g.svc.state == HookState.WAITING and g.drv.suspended == set() and _app_calls(g) == ["spawn", "resume"]
        await g.stop()
    run(main())


def _start_late(h: Harness, pid: int = 555, *, before: int = 0, spawned: bool = False) -> None:
    """응답을 잃은 기동이 기기에서 아직 끝나지 않음: 앱 목록에는 before(이전 프로세스, 0 = 없음)가 보이고 h.drv.suspended 에 들어간 뒤 pid 로 바뀐다."""
    async def spawn(dev, program, **aux):
        h.drv._record("spawn", program, dict(aux))
        raise frida_exc("TransportError", "the connection is closed")

    async def apps(dev, identifiers=None, scope=None):
        h.drv._record("enumerate_applications", list(identifiers or []), scope)
        return [FakeApplication("com.example.app", "Example", pid if started[0] else before)]
    started = [False]
    h.drv.spawn, h.drv.enumerate_applications = spawn, apps

    real_resume, known = h.drv.resume, {before} if spawned else set()       # frida-server 가 기동한 앱의 재개 요청은 효과 없이 성공한다

    async def resume(dev, asked):
        if asked not in h.drv.suspended | known:
            h.drv._record("resume", asked)
            raise frida_exc("InvalidArgumentError", "invalid PID")
        await real_resume(dev, asked)
    h.drv.resume = resume

    def finish() -> None:
        started[0] = True
        h.drv.suspended.add(pid)
    h.finish_start = finish


@pytest.mark.parametrize("before", [0, 444], ids=["not-running", "old-process"])
def test_app_that_finishes_starting_after_the_reply_was_lost_is_resumed(tmp_path, before):
    """연결이 끊긴 뒤에도 기기는 기동을 마친다: 앱이 아직 없거나 이전 프로세스만 보여도 끝난 것으로 보지 않고, 종료·분리·재접속 뒤에 재개한다."""
    async def main() -> None:
        loop = asyncio.get_running_loop()
        h = Harness(tmp_path / "stop", [], cfg={"mode": "spawn", "reconnect_delay": 5})
        _start_late(h, before=before)
        await h.start(1.0)
        loop.call_later(0.5, h.finish_start)
        await h.stop()
        assert h.drv.suspended == set() and h.drv.calls_named("resume")[-1] == ("resume", 555) and "kill" not in _app_calls(h)

        g = Harness(tmp_path / "detach", [], cfg={"mode": "spawn", "reconnect_delay": 5})
        _start_late(g, before=before)
        await g.start(1.0)
        assert (await g.command("detach"))["state"] == "idle"
        g.finish_start()
        await g.vt.advance(SVC.LEFTOVER_POLL_SECONDS + 0.5)
        assert g.drv.suspended == set() and g.svc.state == HookState.IDLE and "attach" not in _app_calls(g)
        await g.stop()

        r = Harness(tmp_path / "wait", [], cfg={"mode": "spawn", "reconnect_delay": 5})
        _start_late(r)
        await r.start(1.0)
        await r.vt.advance(7.0)
        assert r.svc.state == HookState.WAITING
        r.finish_start()
        await r.vt.advance(5.0)
        assert r.svc.state == HookState.ATTACHED and r.drv.suspended == set() and _app_calls(r) == ["spawn", "resume", "attach"]
        await r.stop()

        q = Harness(tmp_path / "gone", [], cfg={"mode": "spawn", "reconnect": False})     # 기기가 기동하지 못함: 계속 찾지 않는다
        _start_late(q)
        await q.start(1.0)
        await q.vt.advance(SVC.SPAWN_SETTLE_SECONDS + 10)
        asked = len(q.drv.calls_named("enumerate_applications"))
        await q.vt.advance(60.0)
        assert not q.svc._lost_spawns and len(q.drv.calls_named("enumerate_applications")) == asked and "resume" not in _app_calls(q)
        await q.stop()
        assert not any("재개 미확인" in m for m in q.logs())
    for name in ("stop", "detach", "wait", "gone"):
        (tmp_path / name).mkdir()
    run(main())


@pytest.mark.parametrize("how", ["spawned", "attached"])
def test_previous_app_is_not_taken_for_the_one_whose_reply_was_lost(tmp_path, how):
    """이 도구(또는 이전에 실행한 도구)가 기동한 앱이 실행 중일 때 다시 기동하고 응답을 잃음: 아직 목록에 보이는 이전 앱은 재개 요청이 성공해도
    새 앱이 아니다. 새 앱이 나타날 때까지 찾는다."""
    async def main() -> None:
        steps = [("spawn", 444), ("attach", frida_exc("PermissionDeniedError", "not allowed"))] if how == "spawned" else [("apps", [444])]
        h = await Harness(tmp_path, steps, cfg={"mode": "spawn" if how == "spawned" else "attach", "reconnect": False}).start(1.0)
        assert h.svc.state == (HookState.ERROR if how == "spawned" else HookState.ATTACHED) and h.drv.suspended == set()
        _start_late(h, before=444, spawned=True)
        await h.command("restart", mode="spawn")
        asked = len(h.drv.calls_named("resume"))
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS + 0.5)
        assert h.svc._lost_spawns and len(h.drv.calls_named("resume")) == asked
        h.finish_start()
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS)
        assert h.drv.suspended == set() and not h.svc._lost_spawns and h.drv.calls_named("resume")[-1][1] == 555
        await h.stop()
    run(main())


def test_waiting_goes_on_when_the_app_ends_just_before_the_attach(tmp_path):
    """앱 대기 중 찾은 앱이 부착 직전에 종료되면 '앱 대기' 로 돌아가고, 3초 주기 재확인도 계속되어 다시 실행한 앱에 부착한다."""
    async def main() -> None:
        h = Harness(tmp_path, [("apps", []), ("apps", [100]), ("apps", [])])
        real_attach, asked = h.drv.attach, []

        async def attach(dev, pid, **kw):
            asked.append(pid)
            if pid == 100:
                raise frida_exc("ProcessNotFoundError", "unable to find process with pid 100")
            return await real_attach(dev, pid, **kw)
        h.drv.attach = attach
        await h.start(1.0)
        await h.vt.advance(6.0)
        assert h.svc.state == HookState.WAITING and asked == [100]

        async def apps(dev, identifiers=None, scope=None):
            return [FakeApplication("com.example.app", "Example", 200)]
        h.drv.enumerate_applications = apps
        await h.vt.advance(SVC.WAIT_POLL_SECONDS + 1.0)
        assert h.svc.state == HookState.ATTACHED and h.svc.pid == 200
        await h.stop()
    run(main())


@pytest.mark.parametrize("case", ["detach", "reconnect-off", "error"])
def test_app_left_during_an_outage_is_resumed_when_the_link_returns_without_a_reconnect(tmp_path, case):
    """재접속하지 않는 상태(분리 요청, hooks.reconnect: false, 오류)에서도 연결이 돌아오면 남은 앱을 재개하고, 상태는 바꾸지 않는다."""
    async def main() -> None:
        h, link = await _lost_while_loading(tmp_path, cfg={"reconnect": case != "reconnect-off", "reconnect_max": 1})
        if case == "detach":
            assert (await h.command("detach"))["state"] == "idle"                        # 연결이 끊긴 동안의 분리 요청도 정상으로 답한다
        elif case == "error":
            await h.vt.advance(60.0)
        state = {"detach": HookState.IDLE, "reconnect-off": HookState.DETACHED, "error": HookState.ERROR}[case]
        assert h.svc.state == state and h.drv.suspended == {555}
        link.up = True
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS + 0.5)
        assert h.drv.suspended == set() and h.svc.state == state and _stuck(h) == set() and _app_calls(h).count("attach") == 1
        assert h.logs("warn").count("재연결 → 일시 정지 프로세스 재개 (pid 555)") == 1
        calls = len(h.drv.calls)
        await h.vt.advance(30.0)
        assert len(h.drv.calls) == calls and h.svc._leftover_task.done()                 # 재개한 뒤에는 기기에 묻지 않는다
        await h.stop()
        assert_wording(h.logs())
    run(main())


def test_stop_keeps_trying_while_the_link_is_down_and_reports_what_it_could_not_confirm(tmp_path, monkeypatch):
    """종료 직전에 끊긴 연결이 곧 돌아오면 허용 시간 안에서 재개한다. 끝내 확인하지 못하면 종료는 마치고 한 번만 알린다."""
    async def main() -> None:
        loop = asyncio.get_running_loop()
        h, link = await _lost_while_loading(tmp_path)
        loop.call_later(0.7, setattr, link, "up", True)
        await h.stop()
        assert h.drv.suspended == set() and not any("미확인" in m for m in h.logs())
        monkeypatch.setattr(SVC, "STOP_APP_TIMEOUT", 1.5)
        for exc in (("TransportError", "the connection is closed"), ("ServerNotRunningError", "unable to connect to remote frida-server")):
            g, link = await _lost_while_loading(tmp_path)
            link.exc, errors, asked = exc, len(g.logs("error")), len(g.drv.calls_named("resume"))
            await asyncio.wait_for(g.stop(), 3)
            assert 1 <= len(g.drv.calls_named("resume")) - asked <= 5                      # 바로 실패하는 요청을 쉬지 않고 되풀이하지 않는다
            assert g.svc.state == HookState.IDLE and g.drv.suspended == {555} and "kill" not in _app_calls(g)
            assert g.logs("error")[errors:] == ["종료 전 앱 재개 미확인 → 앱이 멈춰 있으면 기기에서 강제 종료 후 재실행 (pid 555)"]
            assert_wording(g.logs())
    run(main())


def test_app_that_can_be_neither_resumed_nor_ended_at_stop_is_reported_once(tmp_path, monkeypatch):
    """종료할 때 기기가 재개와 종료를 모두 거절하면 같은 안내를 두 번 출력하지 않고 마지막 결과만 알린다."""
    monkeypatch.setattr(SVC, "STOP_APP_TIMEOUT", 1.5)
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        h = Harness(tmp_path, [("spawn", 555), ("load", "cus", ("delay", 8.0))], cfg={"mode": "spawn"})
        _Link(h.drv, up=False, exc=("PermissionDeniedError", "denied"))
        await h.start(1.0)
        assert h.svc.state == HookState.SPAWNED and h.drv.suspended == {555}
        await asyncio.wait_for(h.stop(), 5)
        assert h.logs("error") == ["종료 전 앱 재개 미확인 → 앱이 멈춰 있으면 기기에서 강제 종료 후 재실행 (pid 555)"]
        assert {"resume", "kill"} <= set(_app_calls(h))
    run(main())


def test_stop_does_not_wait_for_an_older_request_before_resuming_the_app(tmp_path, monkeypatch):
    """끊긴 연결에 보낸 이전 재개 요청이 답이 없어도, 종료할 때 새 요청을 보내 앱을 재개한다."""
    monkeypatch.setattr(SVC, "STOP_APP_TIMEOUT", 1.0)

    async def main() -> None:
        write_script(tmp_path, "cus", mode="custom", platforms="android")
        steps = [("spawn", 555), ("load", "cus", ("delay", 8.0)), ("detach", "connection-terminated", None, 1.0)]
        h = Harness(tmp_path, steps, cfg={"mode": "spawn", "reconnect": False})
        entered, _never = _hold(h.drv, "resume")
        await h.start(1.8)
        assert entered.is_set() and h.drv.suspended == {555} and _stuck(h) == {555}
        h.svc.config.attach_timeout = 1
        monkeypatch.setattr(SVC, "LOOKUP_TIMEOUT", 0.2)
        await asyncio.wait_for(h.stop(), 4)
        assert h.drv.suspended == set() and "kill" not in _app_calls(h)
    run(main())


def test_app_whose_resume_is_refused_on_a_later_connection_is_ended(tmp_path):
    """첫 재개 요청은 연결 끊김으로 실패하고 다음 연결에서 거절되면 앱을 종료한다: 멈춘 채로 두거나 부착하지 않는다."""
    async def main() -> None:
        h, link = await _lost_while_loading(tmp_path, apps=((),))
        link.exc = ("PermissionDeniedError", "not allowed")
        real_kill = FakeFridaDriver.kill

        async def kill(dev, pid):
            await real_kill(h.drv, dev, pid)
        h.drv.kill = kill
        await h.vt.advance(15.0)
        assert h.drv.suspended == set() and h.drv.calls_named("kill") == [("kill", 555)] and _app_calls(h).count("attach") == 1
        assert "재연결, 재개 불가 → 일시 정지 프로세스 종료 (pid 555)" in h.logs("warn") and h.svc.state == HookState.WAITING
        assert not h.svc._leftover()
        await h.stop()
        assert_wording(h.logs())
    run(main())


def test_app_that_can_be_neither_resumed_nor_ended_on_a_later_connection_is_not_attached(tmp_path):
    """다음 연결에서 재개와 종료가 모두 거절되면 멈춘 앱에 부착하지 않고 오류로 알린다. 원인이 해결되면 다시 요청해 재개한다."""
    async def main() -> None:
        h, link = await _lost_while_loading(tmp_path)
        link.exc = ("PermissionDeniedError", "not allowed")                               # 재개·종료 모두 거절
        await h.vt.advance(30.0)
        assert h.svc.state == HookState.ERROR and "계측 권한 거부" in h.svc.status()["diagnostic"] and _app_calls(h).count("attach") == 1
        assert h.drv.suspended == {555} == _stuck(h)
        assert h.logs("error").count("재연결, 재개·종료 불가 → 앱이 멈춰 있으면 기기에서 강제 종료 후 재실행 (pid 555)") == 1
        link.up = True
        await h.vt.advance(SVC.LEFTOVER_POLL_SECONDS + 0.5)
        assert h.drv.suspended == set() == _stuck(h) and h.svc.state == HookState.ERROR
        await h.stop()
        assert_wording(h.logs())
    run(main())


def test_waiting_service_does_not_attach_while_the_late_app_is_still_being_resumed(tmp_path):
    """기다리기를 그만둔 뒤에 기동된 앱을 대기 루프가 먼저 찾아도, 재개하기 전에는 부착하지 않는다."""
    async def main() -> None:
        h = Harness(tmp_path, [("spawn", 555), ("apps", []), ("apps", [555])], cfg={"mode": "spawn", "attach_timeout": 0.05, "reconnect_delay": 5})
        h.drv.spawn_gate = asyncio.Event()
        h.task = asyncio.get_running_loop().create_task(h.svc.run(h.bridge))
        assert await h.vt.wait_real(lambda: h.svc.state == HookState.DETACHED)
        h.cfg.attach_timeout = 20
        await h.vt.advance(6.0)
        assert h.svc.state == HookState.WAITING
        entered, answer = _hold(h.drv, "resume")
        h.drv.spawn_gate.set()
        assert await h.vt.wait_real(entered.is_set) and h.drv.suspended == {555}
        seen: list[bool] = []
        real_attach = h.drv.attach

        async def attach(dev, target, **opts):
            seen.append(555 in h.drv.suspended)
            return await real_attach(dev, target, **opts)
        h.drv.attach = attach
        await h.vt.advance(8.0)
        answer.set()
        await h.vt.advance(2.0)
        assert h.svc.state == HookState.ATTACHED and h.drv.suspended == set() and seen == [False]
        await h.stop()
    run(main())


@pytest.mark.parametrize("stage", ["spawn", "load", "late-spawn"])
def test_cancelled_shutdown_task_is_continued_and_still_resumes_the_app(tmp_path, stage):
    """서버가 모든 작업을 취소해도(Ctrl-C 재입력) stop() 은 남은 정리를 이어서 하고, 기다리던 쪽을 취소하지 않는다. 취소된 기동 요청도 기기에서는
    끝나므로 앱을 찾아 재개한다."""
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        loop, errors = asyncio.get_running_loop(), _unhandled_errors()
        h = Harness(tmp_path, [("spawn", 555), ("load", "cus", ("delay", 60.0)), ("apps", [555])], cfg={"mode": "spawn", "resume_grace": 60})
        entered, release = None, None
        if stage != "load":
            h.drv.spawn_gate = asyncio.Event()
        h.task = loop.create_task(h.svc.run(h.bridge))
        assert await h.vt.wait_real(lambda: "spawn" in _app_calls(h))
        if stage == "load":
            await h.vt.advance(1.0)
            assert h.drv.suspended == {555}
            entered, release = _hold(h.drv, "resume")
        stopping = loop.create_task(h.svc.stop())
        await h.vt.settle()
        if entered is not None:
            assert entered.is_set()
        mine = {asyncio.current_task(), stopping}
        for task in asyncio.all_tasks() - mine:                                          # asyncio.run 의 취소와 같다 (stop() 을 부른 쪽은 아직 살아 있음)
            if "on_device" not in repr(task):                                            # 기기 쪽 처리는 호스트의 취소와 무관하다
                task.cancel()
        if h.drv.spawn_gate is not None:
            loop.call_later(0.4 if stage == "late-spawn" else 0, h.drv.spawn_gate.set)
        await asyncio.wait_for(stopping, 8)
        assert h.svc.state == HookState.IDLE and h.drv.suspended == set() and "kill" not in _app_calls(h)
        if release is not None:
            release.set()
        await asyncio.wait({h.task}, timeout=2)
        assert h.task.done()
        await asyncio.wait_for(h.svc.stop(), 1)                                          # 끝난 뒤의 호출은 바로 돌아온다
        assert await errors() == []
    run(main())


@pytest.mark.parametrize("exc", [("ServerNotRunningError", "unable to connect to remote frida-server"), ("InvalidOperationError", "device is gone"),
                                 ("ProtocolError", "protocol mismatch")], ids=lambda e: e[0])
def test_errors_that_do_not_tell_whether_the_app_was_resumed_never_kill_it(tmp_path, exc):
    async def main() -> None:
        write_script(tmp_path, "cus", mode="custom", platforms="android")
        steps = [("spawn", 555), ("load", "cus", ("delay", 8.0)), ("detach", "connection-terminated", None, 1.0), ("apps", [555])]
        h = Harness(tmp_path, steps, cfg={"mode": "spawn", "reconnect_delay": 5})
        link = _Link(h.drv, up=False, exc=exc)
        await h.start(1.8)
        await h.vt.advance(8.0)
        assert "kill" not in _app_calls(h) and _stuck(h) == {555} and _app_calls(h).count("attach") == 1
        link.up = True
        await h.vt.advance(60.0)
        assert h.drv.suspended == set() and "kill" not in _app_calls(h)
        assert h.svc.state == (HookState.ERROR if exc[0] == "ProtocolError" else HookState.ATTACHED)
        await h.stop()
    run(main())


def test_spawn_reply_lost_with_the_device_is_remembered_like_a_closed_connection(tmp_path):
    async def main() -> None:
        h = Harness(tmp_path, [("apps", [555])], cfg={"mode": "spawn", "reconnect_delay": 5})

        async def spawn(dev, program, **aux):
            h.drv._record("spawn", program, dict(aux))
            h.drv.suspended.add(555)
            raise frida_exc("InvalidOperationError", "device is gone")
        h.drv.spawn = spawn
        await h.start(1.0)
        await h.vt.advance(15.0)
        assert h.svc.state == HookState.ATTACHED and h.drv.suspended == set() and _app_calls(h) == ["spawn", "resume", "attach"]
        await h.stop()
    run(main())


async def _resumed_by_the_new_connection(tmp_path: Path, exc: BaseException | None) -> tuple[Harness, asyncio.Event]:
    """이전 연결에 보낸 재개 요청이 답이 없는 동안 새 연결에서 앱을 재개하고 부착한 상태. 이벤트를 풀면 이전 요청이 exc 로 끝난다."""
    write_script(tmp_path, "cus", mode="custom", platforms="android")
    steps = [("spawn", 555), ("load", "cus", ("delay", 8.0)), ("load", "cus", "ok"), ("detach", "connection-terminated", None, 1.0), ("apps", [555])]
    h = Harness(tmp_path, steps, cfg={"mode": "spawn", "reconnect_delay": 1})
    _entered, release = _hold(h.drv, "resume", exc=exc)
    await h.start(1.8)
    await h.vt.advance(5.0)
    assert h.svc.state == HookState.ATTACHED and h.drv.suspended == set()
    return h, release


def test_late_answer_of_the_old_connection_neither_kills_nor_reports_a_resumed_app(tmp_path, monkeypatch):
    """새 연결에서 이미 재개해 관측 중인 앱을, 이전 연결의 늦은 거절이나 시간 초과 때문에 종료하거나 '멈춰 있음' 으로 안내하지 않는다."""
    async def main() -> None:
        h, release = await _resumed_by_the_new_connection(tmp_path, frida_exc("NotSupportedError", "unable to resume"))
        release.set()
        await h.vt.advance(1.0)
        assert "kill" not in _app_calls(h) and h.svc.state == HookState.ATTACHED and h.logs("error") == []
        await h.stop()
        monkeypatch.setattr(SVC, "RELEASE_TIMEOUT", 1.0)
        g, release = await _resumed_by_the_new_connection(tmp_path, None)
        assert await g.vt.wait_real(lambda: not g.svc._app_tasks)
        await g.vt.settle()
        assert g.logs("error") == [] and "kill" not in _app_calls(g)
        release.set()
        await g.stop()
    run(main())


def test_app_that_is_already_gone_when_the_kill_arrives_is_not_reported_as_stuck(tmp_path):
    async def main() -> None:
        h = Harness(tmp_path, [("spawn", 555), ("attach", frida_exc("TimedOutError", "timeout was reached"))], cfg={"mode": "spawn", "reconnect": False})

        async def resume(dev, pid):
            h.drv._record("resume", pid)
            raise frida_exc("NotSupportedError", "unable to resume")

        async def kill(dev, pid):
            h.drv._record("kill", pid)
            raise frida_exc("ProcessNotFoundError", "unable to find process with pid 555")
        h.drv.resume, h.drv.kill = resume, kill
        await h.start(1.0)
        assert _app_calls(h) == ["spawn", "attach", "resume", "kill"] and h.logs("error") == [] and not h.svc._leftover()
        await h.stop()
    run(main())


@pytest.mark.parametrize("path", ["reconnect", "waiting"])
def test_unanswered_resume_on_a_later_connection_is_named_in_the_status(tmp_path, path):
    """다음 연결에서 재개 요청이 시간 초과되면 '부착 시간 초과' 가 아니라 '앱 재개 시간 초과' 로 안내한다."""
    async def main() -> None:
        if path == "reconnect":
            h, link = await _lost_while_loading(tmp_path)
            link.exc = ("TimedOutError", "timeout was reached")
        else:
            h = Harness(tmp_path, [], cfg={"mode": "spawn", "reconnect_delay": 5})
            _start_late(h)
            await h.start(1.0)
            _Link(h.drv, up=False, exc=("TimedOutError", "timeout was reached"))
            await h.vt.advance(8.0)
            assert h.svc.state == HookState.WAITING
            h.finish_start()
        await h.vt.advance(9.0)
        assert h.svc.state == HookState.DETACHED
        texts = [m for m in h.logs() if "시간 초과" in m]
        assert texts and all(m.startswith("앱 재개 시간 초과 (20초)") for m in texts) and _app_calls(h).count("attach") == int(path == "reconnect")
        h.drv.suspended.clear()
        h.svc._stuck_apps, h.svc._lost_spawns = set(), {}
        await h.stop()
    run(main())


def test_resume_request_that_never_answers_on_a_later_connection_does_not_block_the_service(tmp_path):
    """다음 연결의 재개 요청에 답이 없으면 attach_timeout 뒤 끝내고, 그다음 재접속에서 다시 재개한 뒤 부착한다."""
    async def main() -> None:
        h, link = await _lost_while_loading(tmp_path)
        link.up, h.svc.config.attach_timeout = True, 0.3
        entered, _never = _hold(h.drv, "resume")
        await h.vt.advance(6.0)
        assert entered.is_set() and h.drv.suspended == {555}
        await asyncio.sleep(0.5)
        await h.vt.advance(1.0)
        assert h.svc.state == HookState.DETACHED and any(m.startswith("앱 재개 시간 초과") for m in h.logs())
        await h.vt.advance(30.0)
        assert h.svc.state == HookState.ATTACHED and h.drv.suspended == set() and _app_calls(h).count("attach") == 2
        await h.stop()
    run(main())


@pytest.mark.parametrize("answer", ["ok", "no-answer", "refused"])
def test_failed_resume_is_retried_and_not_reported_as_attached(tmp_path, answer):
    """재개 요청이 실패하면 앱이 멈춘 채 '부착됨' 으로 표시하지 않는다: 세션을 닫고 재개를 다시 요청하고, 분리됨에서 attach 모드로 재부착한다.
    종료는 기기가 재개를 거절했을 때만 요청한다(응답이 없으면 이미 재개됐을 수 있다)."""
    write_script(tmp_path, "cus", mode="custom", platforms="android")
    write_script(tmp_path, "slow", mode="custom", platforms="android", priority="90")

    async def main() -> None:
        steps = [("spawn", 555), ("load", "slow", ("delay", 60.0)), ("load", "slow", "ok"), ("apps", [] if answer == "refused" else [555])]
        h = Harness(tmp_path, steps, cfg={"mode": "spawn", "resume_grace": 1, "reconnect_delay": 5})
        real_resume, fails = h.drv.resume, [{"ok": 1, "no-answer": 3, "refused": 2}[answer]]

        async def resume(dev, pid):
            if fails[0] > 0:
                fails[0] -= 1
                h.drv._record("resume", pid)
                if answer == "refused" and fails[0] == 0:
                    raise frida_exc("NotSupportedError", "unable to resume")
                raise frida_exc("TimedOutError", "timeout was reached")
            await real_resume(dev, pid)
        h.drv.resume = resume
        await h.start(2.0)
        assert h.svc.state == HookState.DETACHED and h.svc.detail == "앱 재개 시간 초과 (20초) → 기기·frida-server 상태 확인"
        assert _app_calls(h) == ["spawn", "attach", "resume", "resume"] + {"ok": [], "no-answer": ["resume"], "refused": ["kill"]}[answer]
        assert h.drv.suspended == ({555} if answer == "no-answer" else set())
        assert not any(m.startswith("앱 재개: ") for m in h.logs()) and h.svc.signals.startup_terminated is False
        assert not any("런타임 보호" in m for m in h.logs())                               # 도구가 종료한 것을 앱의 자체 종료로 기록하지 않는다
        assert len([m for m in h.logs() if "앱 재개 시간 초과" in m]) == 1 and h.svc.status()["mode"] == "attach"
        if answer == "ok":                                                              # 기기 재연결 통지가 앱을 다시 기동하지 않는다
            await h.svc.on_device(True)
        await h.vt.advance(10.0)
        if answer == "refused":
            assert h.svc.state == HookState.WAITING
        else:
            assert h.svc.state == HookState.ATTACHED and {n: h.script(n).state for n in ("cus", "slow")} == {"cus": "loaded", "slow": "loaded"}
            assert h.drv.suspended == set()
        assert _app_calls(h).count("spawn") == 1
        await h.stop()
        assert_wording(h.logs())
    run(main())


def test_release_requests_are_bounded_and_a_slow_answer_does_not_kill_the_app(tmp_path, monkeypatch):
    """기기가 재개 요청에 응답하지 않아도 서비스는 연결 중에 머물지 않는다. 요청은 전송됐으므로 앱 종료를 요청하지 않는다."""
    monkeypatch.setattr(SVC, "RELEASE_TIMEOUT", 0.05)
    monkeypatch.setattr(SVC, "STOP_APP_TIMEOUT", 1.5)

    async def main() -> None:
        steps = [("spawn", 555), ("attach", frida_exc("TimedOutError", "timeout was reached"))]
        h = Harness(tmp_path, steps, cfg={"mode": "spawn", "reconnect": False})
        _entered, answer = _hold(h.drv, "resume", times=99)
        h.task = asyncio.get_running_loop().create_task(h.svc.run(h.bridge))
        assert await h.vt.wait_real(lambda: h.svc.state == HookState.DETACHED)
        await h.vt.settle()
        assert h.svc._transition is None and _stuck(h) == {555} and not h.drv.calls_named("kill")
        assert "기동 후 부착 실패, 재개 응답 없음 (0초) → 앱이 멈춰 있으면 기기에서 강제 종료 후 재실행 (pid 555)" in h.logs("error")
        h.cfg.attach_timeout = 0.05
        with pytest.raises(asyncio.TimeoutError):                                        # 새 연결의 재개 요청에도 상한이 있다
            await asyncio.wait_for(h.svc._select_device(), 3)
        await asyncio.wait_for(h.stop(), 3)
        assert not h.drv.calls_named("kill") and h.svc.state == HookState.IDLE
        answer.set()
    run(main())


def test_refused_resume_with_an_unanswered_kill_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(SVC, "RELEASE_TIMEOUT", 0.05)
    monkeypatch.setattr(SVC, "STOP_APP_TIMEOUT", 1.5)

    async def main() -> None:
        steps = [("spawn", 555), ("attach", frida_exc("TimedOutError", "timeout was reached"))]
        h = Harness(tmp_path, steps, cfg={"mode": "spawn", "reconnect": False})
        _Link(h.drv, up=False, exc=("PermissionDeniedError", "not allowed"))
        entered, _answer = _hold(h.drv, "kill", times=99)
        h.task = asyncio.get_running_loop().create_task(h.svc.run(h.bridge))
        assert await h.vt.wait_real(lambda: h.svc.state == HookState.DETACHED)
        await h.vt.settle()
        assert entered.is_set() and h.svc._transition is None and _stuck(h) == {555}
        assert "기동 후 부착 실패, 재개·종료 불가 → 앱이 멈춰 있으면 기기에서 강제 종료 후 재실행 (pid 555)" in h.logs("error")
        await asyncio.wait_for(h.stop(), 3)
    run(main())


def test_app_that_dies_while_the_resume_request_is_in_flight_is_not_reported_as_attached(tmp_path):
    async def main() -> None:
        h = Harness(tmp_path, [("spawn", 555)], cfg={"mode": "spawn", "reconnect": False})
        entered, answer = _hold(h.drv, "resume")
        await h.start(1.0)
        assert entered.is_set() and h.svc.state == HookState.SPAWNED
        h.drv.fire_detached(h.drv.sessions[-1], "process-terminated", None)
        answer.set()
        await h.vt.advance(1.0)
        assert h.svc.state == HookState.DETACHED and h.svc._session is None and not any(m.startswith("앱 재개: ") for m in h.logs())
        assert _app_calls(h) == ["spawn", "attach", "resume"]
        await h.stop()
    run(main())


def test_late_failure_of_the_first_resume_does_not_close_the_session_of_the_reconnect(tmp_path):
    """재개 요청이 답이 없는 동안 연결이 끊겨 새로 부착했으면, 뒤늦게 실패한 첫 요청이 새 세션을 닫지 않는다."""
    async def main() -> None:
        h = Harness(tmp_path, [("spawn", 555), ("apps", [555])], cfg={"mode": "spawn", "reconnect_delay": 1})
        real, late, first = h.drv.resume, asyncio.Event(), [True]

        async def resume(dev, pid):
            if first[0]:
                first[0] = False
                h.drv._record("resume", pid)
                await late.wait()
                raise frida_exc("TransportError", "the connection is closed")
            await real(dev, pid)
        h.drv.resume = resume
        await h.start(1.0)
        h.drv.fire_detached(h.drv.sessions[-1], "connection-terminated", None)
        await h.vt.advance(5.0)
        assert h.svc.state == HookState.ATTACHED and len(h.drv.sessions) == 2
        late.set()
        await h.vt.advance(1.0)
        assert h.svc.state == HookState.ATTACHED and h.svc._session is h.drv.sessions[-1] and not h.drv.calls_named("detach")
        await h.stop()
    run(main())


def test_app_that_dies_while_suspended_is_handled_by_the_detach_signal(tmp_path):
    """일시 정지 중 앱이 끝나 재개 요청이 '프로세스 없음' 으로 거절되면 재개 실패로 세션을 닫지 않고 분리 신호(크래시 증적 포함)에 맡긴다."""
    async def main() -> None:
        steps = [("spawn", 555), ("detach", "process-terminated", FakeCrash(pid=555), 0.5)]
        h = Harness(tmp_path, steps, cfg={"mode": "spawn", "reconnect": False})

        async def resume(dev, pid):
            h.drv._record("resume", pid)
            raise frida_exc("ProcessNotFoundError", "unable to find process with pid 555")
        h.drv.resume = resume
        await h.start(1.0)
        assert _app_calls(h) == ["spawn", "attach", "resume"] and h.svc.state == HookState.DETACHED
        assert h.svc.signals.startup_terminated is True and h.svc.detached_info["crash"]["report_file"]
        await h.stop()
    run(main())


def test_errors_between_spawn_and_resume_release_the_app(tmp_path, monkeypatch):
    """버전 불일치(strict)로 세션을 닫거나 증적 디렉터리를 만들지 못해도 앱을 재개한다."""
    write_script(tmp_path, "cus", mode="custom", platforms="android")
    write_script(tmp_path, "slow", mode="custom", platforms="android", priority="90")

    async def main() -> None:
        steps = [("spawn", 555), ("message", "cus", hello("cus", fridaVersion="16.0.0"), None, 0.1), ("load", "slow", ("delay", 5.0))]
        h = await Harness(tmp_path, steps, cfg={"mode": "spawn", "version_policy": "strict"}).start(1.0)
        assert h.svc.state == HookState.ERROR and h.svc.detail == "frida 버전 불일치" and h.drv.suspended == set()
        assert "기동 후 세션 종료 → 일시 정지 프로세스 재개 (pid 555)" in h.logs("warn")
        await h.vt.advance(12.0)
        assert h.svc.state == HookState.ERROR and _app_calls(h) == ["spawn", "attach", "resume"]
        await h.stop()

        g = Harness(tmp_path, [("spawn", 556)], cfg={"mode": "spawn", "reconnect": False})

        def full(pid):
            raise OSError(28, "No space left on device")
        monkeypatch.setattr(g.svc, "_ensure_session_id", full)
        await g.start(1.0)
        assert g.drv.suspended == set() and _app_calls(g) == ["spawn", "attach", "resume"] and g.svc.state == HookState.ERROR
        assert g.svc._session is None and g.drv.calls_named("detach")
        await g.stop()
    run(main())


@pytest.mark.parametrize("mode", ["spawn", "attach"])
def test_strict_version_mismatch_is_checked_on_every_attach_and_leaves_no_script_marked_loaded(tmp_path, mode):
    """strict 불일치로 닫힌 세션에서 적용 중이던 스크립트를 '로드됨' 으로 남기지 않는다(다음 부착에서 빠지면 관측 없이 '미관측' 근거가 된다).
    같은 서버에 다시 부착하면 다시 거부하고, 서버를 교체한 뒤에는 일치로 바뀌며 모든 스크립트를 적용한다."""
    for name, priority in (("one", "10"), ("two", "20")):
        write_script(tmp_path, name, mode="custom", platforms="android", priority=priority)

    async def main() -> None:
        h = Harness(tmp_path, [("spawn", 555), ("apps", [555])], cfg={"mode": mode, "version_policy": "strict", "reconnect": False})
        version, real_load = ["16.0.0"], h.drv.load

        async def load(script):                                                          # 실제 frida: hello 가 load() 의 반환보다 먼저 온다
            await real_load(script)
            h.drv.fire_message(script, {"type": "send", "payload": hello(script.script_name, fridaVersion=version[0])}, None)
            await h.vt.settle(3)
        h.drv.load = load
        await h.start(2.0)
        for _ in range(2):
            assert h.svc.state == HookState.ERROR and h.svc.detail == "frida 버전 불일치" and h.svc.status()["frida"]["version_match"] is False
            assert not [n for n, rt in h.svc.runtimes.items() if rt.state in ("loaded", "loading") or rt.handle is not None]
            await h.command("attach", mode=mode)
            await h.vt.advance(1.0)
        version[0] = "17.26.2"
        await h.command("attach", mode=mode)
        assert h.svc.state == HookState.ATTACHED and h.svc.status()["frida"]["version_match"] is True and h.drv.suspended == set()
        assert {n: h.script(n).state for n in ("one", "two")} == {"one": "loaded", "two": "loaded"}
        assert sorted(sc.script_name for sc in h.drv.sessions[-1].scripts) == ["one", "two"]
        await h.stop()
    run(main())


@pytest.mark.parametrize("policy", ["warn", "ignore", "strict"])
def test_version_difference_is_reported_once_per_server_version_and_strict_once_per_attach(tmp_path, policy):
    """warn·ignore: 다시 부착해도 같은 서버 버전은 한 번만 알리고, 버전이 바뀌면 다시 알린다. strict: 스크립트 수와 무관하게 부착마다 한 번."""
    for name in ("one", "two", "three"):
        write_script(tmp_path, name, mode="custom", platforms="android")

    async def main() -> None:
        h = Harness(tmp_path, [], cfg={"version_policy": policy, "reconnect": False})
        version, real_load = ["17.1.0"], h.drv.load

        async def load(script):
            await real_load(script)
            for _ in range(2):
                h.drv.fire_message(script, {"type": "send", "payload": hello(script.script_name, fridaVersion=version[0])}, None)
        h.drv.load = load
        await h.start(1.0)
        counts = []
        for number, server in enumerate(("17.1.0", "17.1.0", "17.2.0", "17.2.0")):
            if number:
                if policy != "strict":
                    await h.command("detach")
                version[0] = server
                await h.command("attach")
                await h.vt.advance(1.0)
            counts.append(len([m for m in h.logs() if "frida-server 버전 차이" in m]))
        assert counts == ([1, 1, 2, 2] if policy != "strict" else [counts[0] * n for n in (1, 2, 3, 4)]) and counts[0] in (1, 2)
        await h.stop()
    run(main())


@pytest.mark.parametrize("stage", ["create_script", "load", "list_exports"])
@pytest.mark.parametrize("late_error", [None, "InvalidOperationError", "TransportError", "timeout"])
def test_script_that_finishes_loading_after_the_session_closed_does_not_touch_the_new_session(tmp_path, stage, late_error):
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"reconnect_delay": 1}).start(1.0)
        rt = h.script("cus")
        rt.state, rt.handle = "unloaded", None
        exc = asyncio.TimeoutError() if late_error == "timeout" else frida_exc(late_error, "session is gone") if late_error else None
        entered, release = _hold(h.drv, stage, exc=exc)
        late = asyncio.get_running_loop().create_task(h.svc._load_script(rt, "late"))    # 명령·플러그인 요청의 적용 (로더 작업이 아님)
        await h.vt.settle()
        old = rt.handle
        assert entered.is_set() and (old is None) == (stage == "create_script")
        h.drv.fire_detached(h.drv.sessions[-1], "connection-terminated", None)
        await h.vt.advance(5.0)
        assert h.svc.state == HookState.ATTACHED and rt.state == "loaded" and rt.handle is not old
        new = rt.handle
        release.set()
        assert await late is False and rt.state == "loaded" and rt.handle is new and rt.error is None
        await h.stop()
    run(main())


def test_command_loop_survives_a_requester_that_stopped_waiting(tmp_path):
    async def main() -> None:
        h = await Harness(tmp_path, [], cfg={"autostart": False}).start(1.0)
        _entered, release = _hold(h.drv, "attach")
        waiting = asyncio.get_running_loop().create_task(h.svc.command("attach"))
        await h.vt.advance(1.0)
        waiting.cancel()
        release.set()
        await h.vt.advance(2.0)
        assert h.svc.state == HookState.ATTACHED
        assert (await h.command("detach"))["state"] == "idle"
        await h.stop()
    run(main())


def test_stop_answers_every_command_and_runs_once(tmp_path):
    """종료하면 진행 중인 부착 요청은 곧바로 끝나고, 차례를 기다리던 명령은 409 로 끝난다. 겹쳐 부른 stop() 은 같은 종료를 함께 기다린다."""
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        loop, errors = asyncio.get_running_loop(), _unhandled_errors()
        h = await Harness(tmp_path, [("spawn", 555), ("load", "cus", ("delay", 60.0))], cfg={"autostart": False, "resume_grace": 60}).start(1.0)
        attach = loop.create_task(h.svc.command("attach", mode="spawn"))
        await h.vt.advance(2.0)
        queued = loop.create_task(h.svc.command("load", script="cus"))
        await h.vt.settle()
        assert h.drv.suspended == {555} and not attach.done()
        _slow_detach(h)
        stops = [loop.create_task(h.svc.stop()) for _ in range(2)]
        await asyncio.wait_for(asyncio.gather(*stops), 3)
        assert h.drv.suspended == set() and len(h.drv.calls_named("detach")) == 1 and h.logs().count("후킹 세션 종료 (요청)") == 1
        await asyncio.wait({attach, queued}, timeout=3)
        for fut in (attach, queued):                                                     # 부착을 마치지 못한 요청을 성공으로 답하지 않는다
            assert fut.done() and isinstance(fut.exception(), HookCommandError) and fut.exception().status_code == 409
        for transition in (None, "attach"):                                              # 전환이 끝나지 않은 채 종료 중이어도 같은 안내
            h.svc._transition = transition
            for action in SVC.COMMAND_ACTIONS:
                with pytest.raises(HookCommandError) as err:
                    await h.svc.command(action)
                assert err.value.status_code == 409 and err.value.detail == SVC.STOPPING_DETAIL
        await asyncio.wait_for(h.task, 5)
        # 기기 재연결로 시작된 부착이 진행 중일 때의 종료도 회수되지 않은 예외를 남기지 않는다
        g = await Harness(tmp_path, [("attach", frida_exc("TimedOutError", "timeout")), ("spawn", 556)], cfg={"mode": "spawn", "reconnect": False}).start(1.0)
        assert g.svc.state == HookState.DETACHED
        g.svc._effective_mode, g.drv.spawn_gate = "spawn", asyncio.Event()
        await g.svc.on_device(True)
        await g.vt.advance(4.0)
        assert _app_calls(g).count("spawn") == 2
        loop.call_later(0.05, g.drv.spawn_gate.set)
        await g.stop()
        assert g.drv.suspended == set()
        del attach, queued, stops, fut
        assert await errors() == []
    run(main())


def test_evidence_is_written_even_if_the_device_never_answers_the_detach(tmp_path, monkeypatch):
    """응답 없는 기기: 세션 분리를 기다리다 상한에 걸려도 관측과 세션 정보는 저장되고 종료 상태까지 간다."""
    monkeypatch.setattr(SVC, "STOP_SESSION_LIMIT", 0.05)
    write_script(tmp_path, "cus", mode="custom", platforms="android")

    async def main() -> None:
        h = await Harness(tmp_path, []).start(1.0)
        entered, _never = _hold(h.drv, "detach")
        h.drv.fire_message(h.drv.scripts["cus"], {"type": "send", "payload": evidence("cus")}, None)
        stopping = asyncio.get_running_loop().create_task(h.svc.stop())
        assert await h.vt.wait_real(entered.is_set)
        folder = h.sessions_dir() / h.svc.session_id
        assert "Cipher.getInstance" in (folder / "cus.jsonl").read_text(encoding="utf-8")   # 분리를 기다리기 전에 이미 저장
        await asyncio.wait_for(stopping, 3)
        assert h.svc.state == HookState.IDLE and "후킹 세션 종료 응답 없음 → 분리 확인 없이 종료" in h.logs("warn")
        assert json.loads((folder / "session.json").read_text(encoding="utf-8"))["timeline"][-1]["state"] == "idle"
        await asyncio.wait_for(h.task, 5)
    run(main())
