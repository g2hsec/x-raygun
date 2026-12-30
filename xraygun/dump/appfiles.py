"""앱 파일 수집: Android 는 기기의 tar 출력을 받아 풀고, iOS 는 앱 프로세스 안에서 읽는다."""
from __future__ import annotations

import subprocess
import tarfile
import threading
import time
from dataclasses import dataclass, field
from typing import Any, BinaryIO, Callable

from ..checks.adb import ACCESS_ADB_ROOT, ACCESS_RUN_AS, ACCESS_SU_0, data_dir, external_dir, run_in_data_dir, shell_quote, shell_uid, valid_package
from .session import AppProcess
from .store import MIB, DeviceReadError, DiskFullError, DumpCancelled, DumpError, DumpStore, read_chunks

ACCESS_ADB_SHELL = "adb shell"           # 루팅 권한 없이 adb 셸 권한으로 읽음
LIST_TIMEOUT = 300.0                    # 저장 위치 하나의 목록 조회 시간 상한(초)
TAR_TIMEOUT = 1800.0                    # 저장 위치 하나의 전송 시간 상한(초)
MISSING_LISTED = 200                    # 저장 위치마다 이름을 적는 미수신 파일 수
OUTPUT_MARK = "__XRAYGUN_DUMP__"        # 이 줄 뒤부터 명령의 출력. su 나 링커가 경고를 먼저 출력하는 기기가 있다
Progress = Callable[[str], None]


def android_roots(pkg: str, user: int, external: bool) -> list[tuple[str, str]]:
    """수집할 (저장 이름, 기기 경로): 앱 데이터(CE), 기기 보호 저장소(DE), external 이면 외부 저장소의 앱 디렉터리."""
    roots = [("data", data_dir(pkg, user)), ("user_de", f"/data/user_de/{int(user)}/{pkg}")]
    if external:
        base = external_dir(user)
        roots += [(f"external/{kind}", f"{base}/Android/{kind}/{pkg}") for kind in ("data", "media", "obb")] + [("external/root", f"{base}/{pkg}")]
    return roots


def shell_args(how: str, pkg: str, user: int, script: str) -> list[str]:
    """접근 방식(run_in_data_dir 의 결과)으로 script 를 실행하는 `adb exec-out` 인자. adb 가 인자마다 인용하므로 원문을 넘긴다."""
    if how == ACCESS_RUN_AS:
        return ["run-as", pkg] + (["--user", str(int(user))] if user else []) + ["sh", "-c", script]
    if how in (ACCESS_ADB_ROOT, ACCESS_ADB_SHELL):
        return ["sh", "-c", script]
    if how == ACCESS_SU_0:
        return ["su", "0", "sh", "-c", script]
    return ["su", "-c", script]


@dataclass
class _Listing:
    """기기 디렉터리의 일반 파일 목록. state: ok | absent(디렉터리 없음) | denied(열 수 없음)."""

    state: str
    kib: int = 0
    errors: int = 0                     # find 가 열지 못한 하위 디렉터리 수
    names: list[str] = field(default_factory=list)


def dump_android_files(adb: Any, pkg: str, user: int, store: DumpStore, say: Progress, *, external: bool = False) -> None:
    if not valid_package(pkg):
        raise DumpError(f"패키지명 형식 오류: {pkg!r} → target.package 확인")
    if not hasattr(adb, "_base"):
        raise DumpError("시뮬레이션 기기는 앱 파일 수집 미지원 → 실제 기기를 연결한 프로젝트에서 실행")
    ok, why = adb.available()
    if not ok:
        raise DumpError(why)
    probe, how = run_in_data_dir(adb, pkg, "pwd", user=user)
    if probe is None:
        raise DumpError(f"앱 데이터 디렉터리 접근 불가({how}) → debuggable 빌드 또는 루팅 기기(su) 필요")
    store.info.update(access=how, user=user)
    roots: dict[str, Any] = {}
    shell = ACCESS_ADB_ROOT if external and shell_uid(adb) == 0 else ACCESS_ADB_SHELL
    for name, path in android_roots(pkg, user, external):
        store.check()
        # 외부 저장소는 adb 셸 권한으로도 읽힌다. run-as·su 의 마운트 영역에는 외부 저장소가 없을 수 있어 더 많이 보이는 쪽을 쓴다
        ways = [shell, how] if name.startswith("external/") else [how]
        listings = [(way, _list_files(adb, way, pkg, user, path, store)) for way in dict.fromkeys(ways)]
        way, listing = max(listings, key=lambda s: (s[1].state == "ok", len(s[1].names)))
        if listing.state != "ok":
            denied = listings[0][1].state == "denied"      # 외부 저장소의 유무는 adb 셸이 가장 정확하다 (앱·su 의 마운트 영역에서는 막히거나 없을 수 있음)
            roots[name] = {"path": path, "present": denied}
            store.result("roots", roots)
            say(f"{path}: " + ("디렉터리 접근 거부" if denied else "디렉터리 없음"))
            if denied:
                store.skip(name, f"디렉터리 접근 거부 ({path})")
            if name == "data":                              # 접근 확인을 통과한 앱 데이터 디렉터리가 열리지 않음
                raise DumpError(f"앱 데이터 디렉터리 조회 실패 ({path}) → 기기 연결과 루팅 권한 확인 후 재시도")
            continue
        if listing.kib * 1024 > store.remaining():
            say(f"{path}: 전체 {listing.kib / 1024:.0f} MiB, 남은 용량 상한 {store.remaining() / MIB:.0f} MiB → 일부만 저장 (--max-mb 로 조정)")
        store.expect(listing.kib * 1024)
        before, links, received = len(store.files), [], set()
        passed_over = len(store.skipped)
        error: str | None = None
        stopped: DumpError | KeyboardInterrupt | None = None        # 중단 요청, Ctrl-C, 디스크 공간 부족. 그때까지 받은 수를 목록에 남긴 뒤 알린다
        with _DeviceOutput(adb, shell_args(way, pkg, user, _marked(f"tar -C {shell_quote(path)} -cf - . 2>/dev/null")), store.cancel, TAR_TIMEOUT) as output:
            try:
                error = _receive_tar(output, name, store, links, received)
            except (DumpError, KeyboardInterrupt) as e:
                stopped = e
        missing = [n for n in listing.names if n not in received]
        saved, passed_over = len(store.files) - before, len(store.skipped) - passed_over
        roots[name] = {"path": path, "present": True, "access": way, "device_files": len(listing.names), "saved": saved, "missing": len(missing), "links": links}
        store.result("roots", roots)
        if stopped is None and store.cancel.is_set():       # 중단 요청으로 끊은 전송은 전송 오류로 적지 않는다
            stopped = DumpCancelled()
        if stopped is not None:
            if missing:
                store.skip(name, f"중단 전에 받지 못한 파일 {len(missing)}개")
            raise stopped
        if error:
            store.skip(name, error)
        for lost in missing[:MISSING_LISTED]:
            store.skip(_text(f"{name}/{lost}"), "미수신 (수집 중 삭제, 읽기 거부 또는 전송 중단)")
        if len(missing) > MISSING_LISTED:
            store.skip(name, f"그 밖의 미수신 파일 {len(missing) - MISSING_LISTED}개")
        if listing.errors:
            store.skip(name, f"열 수 없는 하위 디렉터리 등 조회 오류 {listing.errors}건 → 그 안의 파일은 목록에도 없음")
        say(f"{path}: 파일 {len(listing.names)}개 확인, {saved}개 저장" + (f", 미수집 {passed_over + len(missing)}개" if passed_over + len(missing) else "")
            + (f", 조회 오류 {listing.errors}건" if listing.errors else "") + (f" ({error})" if error else ""))


def _marked(script: str) -> str:
    return f"echo {OUTPUT_MARK}; {script}"


class _DeviceOutput:
    """기기 명령(`adb exec-out`)의 출력. 읽기는 스스로 멈출 수 없으므로 중단 요청이나 시간 상한에 adb 를 끝내 읽기를 풀어 준다."""

    def __init__(self, adb: Any, args: list[str], cancel: threading.Event, timeout: float) -> None:
        self.timeout, self.timed_out = timeout, False
        self._done = threading.Event()
        try:
            self._proc = subprocess.Popen(adb._base() + ["exec-out"] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)
        except OSError as e:
            raise DumpError(f"adb 실행 실패: {e}") from e
        assert self._proc.stdout is not None and self._proc.stderr is not None
        self.stream: BinaryIO = self._proc.stdout
        threading.Thread(target=self._watch, args=(cancel,), daemon=True).start()

    def __enter__(self) -> "_DeviceOutput":
        return self

    def __exit__(self, *_exc: object) -> None:
        self._done.set()
        self._proc.kill()
        self._proc.wait()
        self.stream.close()
        self._proc.stderr.close()               # type: ignore[union-attr]

    def _watch(self, cancel: threading.Event) -> None:
        deadline = time.monotonic() + self.timeout
        while not self._done.wait(0.2):
            self.timed_out = time.monotonic() > deadline
            if cancel.is_set() or self.timed_out:
                self._proc.kill()
                return

    def started(self) -> bool:
        """OUTPUT_MARK 줄까지 읽어 버린다. 표시 없이 끝났으면 False (기기 셸이 명령을 실행하지 못함)."""
        while line := self.stream.readline(65536):
            if line.rstrip().endswith(OUTPUT_MARK.encode()):
                return True
        return False

    def problem(self) -> str:
        """출력이 끝난 뒤: 시간 상한을 넘겼거나 adb 가 알린 오류. 없으면 빈 문자열."""
        if self.timed_out:
            return f"응답 시간 초과 ({self.timeout:.0f}초)"
        return " ".join(self._proc.stderr.read().decode("utf-8", "replace").split())[:200] if self._proc.wait() else ""      # type: ignore[union-attr]


def _list_script(path: str) -> str:
    """기기 디렉터리의 상태, 전체 크기(KiB), 조회 오류 수, 파일 이름 전체를 차례로 출력하는 기기 셸 명령. du 와 find 는 일부를 열지 못해도 나머지를 출력한다."""
    quoted = shell_quote(path)
    return (f'if ! cd {quoted} 2>/dev/null; then case "$(LC_ALL=C ls -d {quoted} 2>&1)" in *"No such file"*) echo absent;; *) echo denied;; esac; exit 0; fi; '
            'echo ok; s=$(du -sk . 2>/dev/null); echo "${s:-0}"; find . -type f 2>&1 >/dev/null | wc -l; find . -type f -print0 2>/dev/null')


def _list_files(adb: Any, how: str, pkg: str, user: int, path: str, store: DumpStore) -> _Listing:
    """기기 디렉터리의 파일 이름 전체. 받은 파일과 이름으로 대조해 빠진 파일을 찾는다."""
    with _DeviceOutput(adb, shell_args(how, pkg, user, _marked(_list_script(path))), store.cancel, LIST_TIMEOUT) as output:
        out = output.stream.read() if output.started() else b""
        store.check()                                       # 중단 요청으로 끊은 출력은 읽지 않는다
        if problem := output.problem():
            raise DumpError(f"기기 파일 목록 조회 실패: {problem}")
    return _parse_listing(out)


def _parse_listing(out: bytes) -> _Listing:
    state, _, rest = out.partition(b"\n")
    if state.strip() != b"ok":
        return _Listing("absent" if state.strip() == b"absent" else "denied")
    size, _, rest = rest.partition(b"\n")
    errors, _, names = rest.partition(b"\n")
    return _Listing("ok", _number(size), _number(errors), [n.decode("utf-8", "surrogateescape").removeprefix("./") for n in names.split(b"\0") if n])


def _number(line: bytes) -> int:
    first = line.split()[:1]
    return int(first[0]) if first and first[0].isdigit() else 0


def _receive_tar(output: _DeviceOutput, root: str, store: DumpStore, links: list[dict[str, str]], received: set[str]) -> str | None:
    """tar 스트림을 받으면서 일반 파일만 저장한다. 심볼릭 링크는 links 에 대상 경로만 남긴다 (링크를 만들거나 따라가지 않음).

    received 에는 스트림에 나온 파일 이름을 넣는다. 전송이 중간에 끊기면 사유를 돌려준다."""
    stored: dict[str, str] = {}
    try:
        if not output.started():
            return f"전송 시작 실패 ({output.problem() or '기기 응답 없음'}) → 파일 미수집"
        with tarfile.open(fileobj=output.stream, mode="r|", encoding="utf-8", errors="surrogateescape") as archive:
            for member in archive:
                inner = member.name.removeprefix("./")
                name = _text(f"{root}/{inner}")
                if member.issym():
                    links.append({"source": name, "target": _text(member.linkname)})
                elif member.islnk():
                    target = member.linkname.removeprefix("./")
                    where = f"저장한 파일: {stored[target]}" if target in stored else "그 파일도 미저장"
                    store.skip(name, f"하드 링크 (같은 내용의 파일: {_text(target)}, {where})")
                    received.add(inner)
                elif member.isreg():
                    source = archive.extractfile(member)
                    assert source is not None
                    try:
                        entry = store.write(name, read_chunks(source), size=member.size, mode=f"{member.mode & 0o7777:o}", modified=int(member.mtime))
                    except DiskFullError:                   # 이 파일의 사유는 store 가 적었다
                        received.add(inner)
                        raise
                    received.add(inner)
                    if entry is not None:
                        stored[inner] = entry["file"]
        return None
    except (tarfile.TarError, DeviceReadError, OSError, EOFError) as e:
        why = f"응답 시간 초과 ({output.timeout:.0f}초)" if output.timed_out else f"{type(e).__name__}: {str(e)[:80]}"
        return f"전송 중단 ({why}) → 이후 파일 미수집"


def _text(name: str) -> str:
    """tar 의 파일 이름(UTF-8 이 아닌 바이트는 surrogateescape) → 목록에 쓸 수 있는 문자열."""
    return name.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


async def dump_ios_files(app: AppProcess, store: DumpStore, say: Progress) -> None:
    """앱 컨테이너와 App Group 컨테이너의 파일 (앱 프로세스 권한). 파일마다 보호 클래스를 목록에 남긴다."""
    roots: dict[str, Any] = {}
    store.follow("roots", lambda: roots)
    for root in await app.call("ios_roots"):
        name, path = root[0], root[1]
        if not path:
            store.skip(name, f"App Group 경로 조회 실패: {root[2]}")
            continue
        try:
            entries = await app.call("ios_walk", path)
        except DumpError as e:
            if app.lost:
                raise
            store.skip(name, str(e))
            say(f"{name}: 목록 조회 실패 → {e}")
            continue
        links: list[dict[str, Any]] = []
        regular = [e for e in entries if e["type"] == "NSFileTypeRegular" and not e.get("error")]
        store.expect(sum(int(e["size"]) for e in regular))
        root_info = roots[name] = {"path": path, "present": True, "device_files": sum(e["type"] == "NSFileTypeRegular" for e in entries), "saved": 0, "links": links}
        passed_over = len(store.skipped)
        for entry in entries:
            source = f"{name}/{entry['path']}"
            if entry.get("error"):
                store.skip(source, f"조회 실패: {entry['error']}")
                continue
            if entry["type"] == "NSFileTypeSymbolicLink":
                links.append({"source": source, "target": entry.get("target")})
                continue
            if entry["type"] != "NSFileTypeRegular":
                continue
            if int(entry["size"]) > store.remaining():
                store.write(source, (), size=int(entry["size"]))              # 상한 초과 사유 기록
                continue
            try:
                data, missing = await app.read_file(f"{path}/{entry['path']}")
            except DumpError as e:
                if app.lost:
                    raise
                store.skip(source, str(e), size=int(entry["size"]))
                continue
            if store.write(source, data, protection=entry["protection"], missing_bytes=missing) is None:
                continue
            root_info["saved"] += 1
            if missing:
                store.skip(source, f"끝부분 {missing:,} bytes 미수신 (수집 중 파일 변경 또는 읽기 거부)")
        passed_over = len(store.skipped) - passed_over
        store.result("roots", roots)
        say(f"{name}: 파일 {root_info['device_files']}개 중 {root_info['saved']}개 저장" + (f", 미수집 {passed_over}건" if passed_over else ""))


__all__ = ["android_roots", "dump_android_files", "dump_ios_files", "shell_args"]
