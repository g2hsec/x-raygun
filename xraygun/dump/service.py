"""대시보드의 덤프 실행기: 한 번에 하나씩 작업 스레드에서 `run_dump` 를 돌리고, 진행 문구와 결과를 WS `dump` 이벤트로 알린다.

인증 없는 로컬 서버에서 쓰므로 CLI 보다 좁게 동작한다.
- 부착 대상은 점검 앱의 프로세스뿐이다 (그 밖의 프로세스는 `xraygun dump --process`).
- 덤프 파일은 제공하지 않는다. 목록(manifest.json)의 값과 저장 위치만 보여 준다.
"""
from __future__ import annotations

import asyncio
import json
import re
import threading
from collections import deque
from pathlib import Path
from typing import Any, Callable

from ..models import now_iso, single_line
from .runner import DEFAULT_MAX_MB, KINDS, PLATFORM_ONLY, DumpOptions, check_options, run_dump
from .store import CANCELLED, DUMP_DIR, MANIFEST, MIB, PARTIAL, DumpError

KIND_KO = {"files": "앱 파일", "memory": "메모리", "dex": "DEX", "module": "네이티브 모듈", "keychain": "Keychain"}
DEMO_REASON = "시뮬레이션 프로젝트는 덤프 미지원 → 실제 기기를 연결한 프로젝트로 서버 실행"
PROGRESS_LINES = 100                    # 화면에 유지하는 진행 문구 수
PUBLISH_INTERVAL = 0.5                  # 진행 문구를 모아 알리는 간격(초)
STOP_TIMEOUT = 15.0                     # 서버 종료 때 진행 중인 덤프의 정리를 기다리는 시간(초)
LIST_LIMIT = 100                        # 목록에 표시하는 최근 덤프 수
DETAIL_LIMIT = 200                      # 상세에 싣는 파일·미수집·구간 수 (전체는 manifest.json)
LISTS = (MANIFEST, PARTIAL) * 3         # 목록을 찾는 순서. 덤프가 목록을 저장하는 순간에는 열리지 않거나 이름이 바뀌므로 되풀이한다
UNREADABLE = (OSError, ValueError, KeyError, TypeError, AttributeError)          # 없거나 손상된 목록
_ID_RX = re.compile(r"\d{8}-\d{6}_(?:" + "|".join(KINDS) + r")(?:-\d{1,3})?")


class DumpCommandError(RuntimeError):
    """덤프 요청 거부 (status_code 는 API 응답 코드)."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code


class DumpService:
    """덤프 실행 상태와 지난 덤프 목록. 모든 메서드는 엔진의 이벤트 루프에서 부른다."""

    def __init__(self, cfg: Any, *, runner: Callable[..., Any] = run_dump) -> None:
        self.cfg = cfg
        self.stop_timeout = STOP_TIMEOUT
        self._runner = runner
        self._bridge: Any = None
        self._adb: Any = None
        self._task: asyncio.Task | None = None
        self._cancel = threading.Event()
        self._run: dict[str, Any] | None = None             # 진행 중이거나 마지막으로 끝난 실행
        self._progress: deque[dict[str, str]] = deque(maxlen=PROGRESS_LINES)
        self._summaries: dict[str, tuple[tuple[str, int], dict[str, Any]]] = {}
        self._listing = threading.Lock()                    # 목록은 요청마다 다른 작업 스레드에서 읽는다

    def bind(self, bridge: Any, adb: Any) -> None:
        self._bridge, self._adb = bridge, adb

    # ------------------------------------------------------------------ 상태
    @property
    def target(self) -> Any:
        return self.cfg.target

    @property
    def markers(self) -> list[str]:
        return [str(m) for m in getattr(getattr(self.cfg, "traffic", None), "pii_markers", None) or [] if str(m)]

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    @property
    def reason(self) -> str | None:
        """이 프로젝트에서 덤프를 실행할 수 없는 사유."""
        return DEMO_REASON if str(self.target.device or "") == "demo" else None

    def method(self, kind: str) -> str:
        return "adb" if kind == "files" and self.target.platform == "android" else "Frida"

    def status(self) -> dict[str, Any]:
        platform = self.target.platform
        kinds = [{"kind": k, "label": KIND_KO[k], "method": self.method(k), "max_mb": DEFAULT_MAX_MB[k], "available": PLATFORM_ONLY.get(k, platform) == platform} for k in KINDS]
        run = None if self._run is None else {**self._run, "progress": list(self._progress)}
        return {"available": self.reason is None, "reason": self.reason, "platform": platform, "kinds": kinds, "markers": len(self.markers),
                "running": self.running, "run": run}

    # ------------------------------------------------------------------ 실행
    async def start(self, options: DumpOptions) -> dict[str, Any]:
        """덤프 시작 (완료를 기다리지 않음). 기기에 접근하기 전에 확인할 수 있는 오류는 바로 거부한다."""
        if self.reason:
            raise DumpCommandError(409, self.reason)
        if self.running:
            raise DumpCommandError(409, f"덤프 진행 중 ({KIND_KO[self._run['kind']]}) → 완료 또는 중단 후 실행")
        if options.kind not in KINDS:
            raise DumpCommandError(400, f"알 수 없는 덤프 종류: {options.kind} ({', '.join(KINDS)})")
        options.process = self._own_process(options.process)
        options.own_process = self.target.platform == "android"
        try:
            check_options(options, self.target.platform, self.markers)
        except DumpError as e:
            raise DumpCommandError(400, str(e)) from e
        self._cancel = threading.Event()
        self._progress.clear()
        self._run = {"kind": options.kind, "label": KIND_KO[options.kind], "method": self.method(options.kind), "state": "running",
                     "started": now_iso(), "finished": None, "error": None, "dump": None}
        self._task = asyncio.create_task(self._work(options, self._run, self._cancel))
        return self.status()

    def _own_process(self, name: str | None) -> str | None:
        name = str(name or "").strip()
        configured = (getattr(self.target, "extra", None) or {}).get("process")
        package = self.target.package
        if not name or (configured is not None and name == str(configured)):
            return None                                     # 비우면 target.extra.process → 메인 프로세스 순서로 고른다
        if self.target.platform == "android" and (name.isdigit() or name == package or name.startswith(package + ":")):
            return name
        raise DumpCommandError(400, f"대상 앱의 프로세스만 지정 가능 ({package}, {package}:이름 또는 pid) → 그 밖의 프로세스는 xraygun dump --process 사용")

    async def cancel(self) -> dict[str, Any]:
        if not self.running or self._run is None:
            raise DumpCommandError(409, "진행 중인 덤프 없음")
        self._run["state"] = "stopping"
        self._cancel.set()
        await self._publish()
        return self.status()

    async def stop(self) -> None:
        """서버 종료: 진행 중인 덤프를 중단하고 목록 저장과 세션 분리를 기다린다."""
        if self.running and self._task is not None:
            self._cancel.set()
            _done, late = await asyncio.wait({self._task}, timeout=self.stop_timeout)
            if late:
                await self._log(f"덤프 중단 응답 없음 ({self.stop_timeout:g}초) → 기기의 응답이 끝날 때까지 종료 지연, 기기 연결 해제 시 바로 종료", "warn")

    async def _work(self, options: DumpOptions, run: dict[str, Any], cancel: threading.Event) -> None:
        loop = asyncio.get_running_loop()

        def say(line: str) -> None:                         # 작업 스레드에서 불린다
            loop.call_soon_threadsafe(self._progress.append, {"ts": now_iso(), "msg": single_line(line)})

        def opened(name: str) -> None:                      # 진행 중인 덤프의 디렉터리를 목록에서 구분하기 위해 알린다
            loop.call_soon_threadsafe(run.__setitem__, "dump", name)

        await self._log(f"덤프 시작: {run['label']} ({run['method']})")
        await self._publish()
        work = asyncio.ensure_future(asyncio.to_thread(self._runner, self.cfg, options, self.target.evidence_dir, say, adb=self._adb, cancel=cancel, opened=opened))
        shown: tuple[Any, Any] = (None, None)               # 마지막으로 알린 (진행 문구, 덤프 디렉터리)
        while not work.done():
            await asyncio.wait({work}, timeout=PUBLISH_INTERVAL)
            now = (self._progress[-1] if self._progress else None, run["dump"])
            if now != shown:
                shown = now
                await self._publish()
        await asyncio.sleep(0)                              # 끝나기 직전에 넘어온 진행 문구까지 반영
        try:
            store, manifest = work.result()
        except DumpError as e:
            error, result = str(e), None
        except Exception as e:  # noqa: BLE001 - 예상하지 못한 오류도 화면에 사유를 남긴다
            error, result = f"덤프 내부 오류: {type(e).__name__}: {e}", None
        else:
            error, result = manifest["error"], manifest
            run["dump"] = store.path.name
        if result is None and run["dump"] and not (self._base / run["dump"]).is_dir():
            run["dump"] = None                              # 저장한 것이 없어 지운 디렉터리
        run.update(finished=now_iso(), error=error, state="cancelled" if error == CANCELLED else "failed" if error else "done")
        await self._log(*self._outcome(run, result))
        self._task = None
        await self._publish()

    @staticmethod
    def _outcome(run: dict[str, Any], manifest: dict[str, Any] | None) -> tuple[str, str]:
        """완료 로그 (문구, 레벨)."""
        saved = ""
        if manifest is not None:
            saved = f"파일 {len(manifest['files'])}개, {manifest['total_bytes'] / MIB:.1f} MiB, 미수집 {len(manifest['skipped'])}건 ({DUMP_DIR}/{run['dump']})"
        if run["state"] == "cancelled":
            return f"덤프 중단: {run['label']}" + (f" → 중단 전까지 저장: {saved}" if saved else " → 저장한 파일 없음"), "warn"
        if run["state"] == "failed":
            return single_line(f"덤프 실패: {run['label']}: {run['error']}") + (f" → 실패 전까지 저장: {saved}" if saved else ""), "error"
        return f"덤프 완료: {run['label']} → {saved}", "warn" if manifest and manifest["skipped"] else "ok"

    async def _log(self, msg: str, level: str = "info") -> None:
        if self._bridge is not None:
            await self._bridge.log(msg, level, category="dump")

    async def _publish(self) -> None:
        if self._bridge is not None:
            await self._bridge.publish({"type": "dump", "ts": now_iso(), "dump": self.status()})

    # ------------------------------------------------------------------ 지난 덤프
    @property
    def _base(self) -> Path:
        return Path(self.target.evidence_dir) / DUMP_DIR

    def dumps(self) -> list[dict[str, Any]]:
        """최근 덤프의 요약 (새것부터). manifest.json 이 없는 디렉터리는 이 서버나 명령행에서 진행 중이거나 강제 종료된 덤프이고, 그때까지의 목록만 있다."""
        try:
            names = sorted((p.name for p in self._base.iterdir() if _ID_RX.fullmatch(p.name)), key=_order, reverse=True)[:LIST_LIMIT]
        except OSError:
            return []
        with self._listing:
            self._summaries = {k: v for k, v in self._summaries.items() if k in names}
            return [self._summary(name) for name in names]

    def _summary(self, name: str) -> dict[str, Any]:
        for file in LISTS:
            path = self._base / name / file
            try:
                stamp = (file, path.stat().st_mtime_ns)
                if name not in self._summaries or self._summaries[name][0] != stamp:
                    self._summaries[name] = (stamp, _summarize(name, *_read(path)))
                return self._summaries[name][1]
            except UNREADABLE:
                continue
        return _unlisted(name)

    def dump(self, name: str) -> dict[str, Any]:
        """덤프 하나의 목록. 긴 목록은 앞부분만 싣고 전체 수를 함께 알린다. 끝나지 않은 덤프(complete 가 False)는 그때까지의 목록이다."""
        if not _ID_RX.fullmatch(name):
            raise DumpCommandError(404, "알 수 없는 덤프")
        path = self._base / name
        if not path.is_dir():
            raise DumpCommandError(404, f"알 수 없는 덤프: {name}")
        for file in LISTS:
            try:
                manifest, complete = _read(path / file)
                summary = _summarize(name, manifest, complete)
                break
            except UNREADABLE:
                continue
        else:                                               # 아직 아무것도 저장하지 않음
            return {**_unlisted(name), "path": str(path)}
        for section in ("search", "dex"):
            part = manifest.get(section)
            if isinstance(part, dict) and isinstance(part.get("failed"), list):
                manifest[section] = {**part, "failed": part["failed"][:DETAIL_LIMIT], "failed_total": len(part["failed"])}
        roots = {k: {**v, "links": len(v.get("links") or [])} for k, v in (manifest.get("roots") or {}).items()}
        return {**manifest, **summary, "path": str(path), "roots": roots, "files": manifest["files"][:DETAIL_LIMIT], "skipped": manifest["skipped"][:DETAIL_LIMIT]}


def _kind(name: str) -> str:
    return name.split("_", 1)[1].split("-", 1)[0]


def _order(name: str) -> tuple[str, int]:
    """시각 순서. 같은 초에 시작한 덤프는 번호(-2, -3) 순서."""
    stamp, _, rest = name.partition("_")
    number = rest.partition("-")[2]
    return stamp, int(number) if number else 1


def _read(path: Path) -> tuple[dict[str, Any], bool]:
    """목록과, 끝난 덤프의 목록인지."""
    return json.loads(path.read_text(encoding="utf-8")), path.name == MANIFEST


def _unlisted(name: str) -> dict[str, Any]:
    return {"id": name, "kind": _kind(name), "label": KIND_KO[_kind(name)], "complete": False}


def _summarize(name: str, manifest: dict[str, Any], complete: bool) -> dict[str, Any]:
    return {"id": name, "kind": _kind(name), "label": KIND_KO[_kind(name)], "complete": complete, "package": manifest.get("package"),
            "started": manifest.get("started"), "finished": manifest.get("finished"), "error": manifest.get("error"),
            "files_total": len(manifest["files"]), "skipped_total": len(manifest["skipped"]), "total_bytes": int(manifest["total_bytes"])}


__all__ = ["DEMO_REASON", "KIND_KO", "DumpCommandError", "DumpService"]
