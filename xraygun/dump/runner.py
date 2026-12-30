"""`xraygun dump` 실행: 앱에 접근 → 종류별 수집 → 목록 기록. 중간에 끊겨도 그때까지 저장한 파일과 사유를 남긴다."""
from __future__ import annotations

import asyncio
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Coroutine

from ..checks.adb import android_user, detect_user
from ..hooks.driver import FridaDriver
from . import appfiles, memory
from .session import AppProcess
from .store import CANCELLED, MIB, DumpCancelled, DumpError, DumpStore

KINDS = ("files", "memory", "dex", "module", "keychain")
PLATFORM_ONLY = {"dex": "android", "keychain": "ios"}
DEFAULT_MAX_MB = {"files": 2048, "memory": 1024, "dex": 1024, "module": 1024, "keychain": 64}

Progress = Callable[[str], None]


@dataclass
class DumpOptions:
    kind: str
    process: str | None = None          # 부착할 프로세스 이름 또는 pid
    own_process: bool = False           # 대상 앱의 프로세스가 아니면 거부 (대시보드)
    max_mb: int | None = None           # 저장 합계 상한 (MiB)
    everything: bool = False            # --all: 운영체제 이미지·파일 매핑 포함
    external: bool = False              # files: Android 외부 저장소의 앱 디렉터리 포함
    search: list[str] = field(default_factory=list)
    patterns: list[str] = field(default_factory=list)
    markers: bool = False
    save: bool = False                  # memory: 쓰기 가능한 메모리 저장
    deep: bool = False                  # dex: 헤더를 지운 DEX 도 검색
    names: list[str] = field(default_factory=list)      # module: 모듈 이름 (글롭)


def build_searches(options: DumpOptions, markers: list[str]) -> list[memory.Search]:
    """검색 목록: 지정한 검색어, 점검자가 앱에 입력한 값(등록한 시험 값과 pii_markers), 바이트 패턴."""
    return ([memory.Search.text(v, n) for n, v in enumerate(dict.fromkeys(options.search), 1)]
            + [memory.Search.text(v, n, f"입력 마커 {n} ({v})") for n, v in enumerate(markers, 1) if options.markers]
            + [memory.Search.hex(v, n) for n, v in enumerate(options.patterns, 1)])


def check_options(options: DumpOptions, platform: str, markers: list[str]) -> list[memory.Search]:
    """기기에 접근하기 전에 확인할 수 있는 오류를 먼저 알린다. 반환: 메모리 검색 목록."""
    only = PLATFORM_ONLY.get(options.kind)
    if only and platform != only:
        raise DumpError(f"dump {options.kind} 는 {'Android' if only == 'android' else 'iOS'} 전용 (target.platform: {platform})")
    if options.max_mb is not None and options.max_mb < 1:
        raise DumpError("--max-mb 는 1 이상")
    if options.kind != "memory":
        return []
    if options.markers and not markers:
        raise DumpError("등록한 시험 값 없음 → xraygun values add 로 앱에 입력한 값을 등록하거나 --search 사용")
    searches = build_searches(options, markers)
    if not searches and not options.save:
        raise DumpError("검색어 또는 저장 지정 필요 → --search, --hex, --markers, --save 중 하나 이상 지정")
    return searches


def run_dump(cfg: Any, options: DumpOptions, evidence_dir: str, say: Progress, *, adb: Any = None,
             driver: FridaDriver | None = None, cancel: threading.Event | None = None,
             opened: Callable[[str], None] | None = None) -> tuple[DumpStore, dict[str, Any]]:
    """덤프 한 번. 반환: (저장소, 목록). 저장한 것이 없는 실패는 DumpError, 일부라도 저장한 실패는 목록의 error 로 알린다.

    opened 는 덤프 디렉터리를 만든 직후 그 이름으로 부른다. cancel 을 다른 스레드에서 set() 하면 진행 중인 단계를 멈추고 DumpCancelled 로 끝낸다 (일부라도 저장했으면 목록의 error)."""
    target = cfg.target
    markers = [str(m) for m in getattr(getattr(cfg, "traffic", None), "pii_markers", None) or [] if str(m)]
    searches = check_options(options, target.platform, markers)
    max_mb = options.max_mb or DEFAULT_MAX_MB[options.kind]
    store = DumpStore(evidence_dir, options.kind, package=target.package, max_bytes=max_mb * MIB, cancel=cancel)
    store.info["platform"] = target.platform
    if opened is not None:
        opened(store.path.name)
    try:
        try:
            user = android_user(target) if target.platform == "android" else None
        except ValueError as e:
            raise DumpError(str(e)) from e
        if options.kind == "files" and target.platform == "android":
            if user is None:
                user = detect_user(adb, target.package) or 0
            appfiles.dump_android_files(adb, target.package, user, store, say, external=options.external)
        else:
            asyncio.run(_until_cancelled(_in_process(cfg, options, searches, user, store, say, driver), store.cancel))
    except DumpError as e:
        if store.empty:
            store.discard()
            raise
        return store, store.finish(error=str(e))
    except BaseException as e:                       # Ctrl-C 포함: 저장한 파일의 목록은 남기고 예외는 그대로 전달
        if store.empty:
            store.discard()
        else:
            try:
                store.finish(error=CANCELLED if isinstance(e, KeyboardInterrupt) else f"{type(e).__name__}: {e}")
                say(f"중단 전까지 저장한 결과: {store.path}")
            except DumpError as failed:                     # 처음의 예외를 가리지 않는다
                say(str(failed))
        raise
    return store, store.finish()


async def _until_cancelled(work: Coroutine[Any, Any, None], cancel: threading.Event) -> None:
    """work 를 실행하며 중단 요청을 살핀다. 중단하면 앱 세션 분리까지 마친 뒤 DumpCancelled."""
    task = asyncio.ensure_future(work)
    try:
        while not task.done():
            await asyncio.wait({task}, timeout=0.2)
            if cancel.is_set() and not task.done():
                task.cancel()
                await asyncio.wait({task})
                raise DumpCancelled()
    finally:
        if not task.done():                                 # Ctrl-C: 세션 분리를 기다린다
            task.cancel()
            await asyncio.wait({task})
    task.result()


async def _in_process(cfg: Any, options: DumpOptions, searches: list[memory.Search], user: int | None, store: DumpStore,
                      say: Progress, driver: FridaDriver | None) -> None:
    ios = cfg.target.platform == "ios"
    bridges = ("objc",) if ios and options.kind in ("files", "keychain") else ()
    async with AppProcess(cfg.target, cfg.hooks, process=options.process, own=options.own_process, user=user, bridges=bridges,
                          driver=driver) as app:
        store.info.update(pid=app.pid, process=app.info)
        name = app.info.get("name")
        say("부착: " + (f"{name} " if name else "") + f"pid {app.pid} ({app.info['arch']}, frida {app.info['frida']})")
        if options.kind in ("memory", "dex", "module"):
            for other in app.others:                        # 프로세스마다 메모리가 따로라 이 덤프에 들어 있지 않음
                store.skip(f"process/{other}", "앱의 다른 프로세스 → --process 로 지정해 따로 덤프")
            if app.others:
                say(f"앱의 다른 프로세스 {len(app.others)}개 미수집: {', '.join(app.others)} → --process 로 지정해 따로 덤프")
        if options.kind == "files":
            await appfiles.dump_ios_files(app, store, say)
        elif options.kind == "keychain":
            await memory.save_keychain(app, store, say)
        elif options.kind == "dex":
            await memory.save_dex(app, store, say, deep=options.deep, everything=options.everything)
        elif options.kind == "module":
            await memory.save_modules(app, store, say, names=options.names, everything=options.everything)
        else:
            regions = await memory.region_map(app)
            if searches:
                await memory.search_memory(app, store, searches, regions, say)
            if options.save:
                await memory.save_memory(app, store, regions, say, everything=options.everything)


__all__ = ["DEFAULT_MAX_MB", "KINDS", "DumpOptions", "build_searches", "check_options", "run_dump"]
