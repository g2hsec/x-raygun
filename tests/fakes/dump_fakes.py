"""덤프 시험용 대역: 합성 DEX·Mach-O, 앱 프로세스 메모리를 흉내 내는 드라이버(FakeApp), tar 를 내보내는 adb(TarAdb)."""
from __future__ import annotations

import hashlib
import inspect
import json
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

from .hooks_fakes import FakeFridaDriver

PKG = "com.example.app"
PAGE = 4096


def make_dex(text: bytes = b"hello", classes: int = 0) -> bytes:
    """header, string_id 1개, string_data 1개, map_list 만 있는 최소 DEX (매직·체크섬·서명 정상)."""
    string_data = 0x74
    map_off = (string_data + 1 + len(text) + 1 + 3) // 4 * 4
    items = [(0, 1, 0), (1, 1, 0x70), (0x2002, 1, string_data), (0x1000, 1, map_off)]
    size = map_off + 4 + 12 * len(items)
    out = bytearray(size)
    out[:8] = b"dex\n035\0"
    struct.pack_into("<IIIIII", out, 0x20, size, 0x70, 0x12345678, 0, 0, map_off)
    struct.pack_into("<II", out, 0x38, 1, 0x70)
    struct.pack_into("<I", out, 0x60, classes)
    struct.pack_into("<I", out, 0x70, string_data)
    out[string_data] = len(text)
    out[string_data + 1:string_data + 1 + len(text)] = text
    struct.pack_into("<I", out, map_off, len(items))
    for i, (kind, count, offset) in enumerate(items):
        struct.pack_into("<HHII", out, map_off + 4 + i * 12, kind, 0, count, offset)
    out[12:32] = hashlib.sha1(out[32:]).digest()
    struct.pack_into("<I", out, 8, zlib.adler32(out[12:]) & 0xFFFFFFFF)
    return bytes(out)


def make_container() -> bytes:
    """DEX v041 컨테이너: 헤더 두 개가 한 파일을 나누어 쓰고, 두 번째 DEX 의 오프셋도 파일 시작 기준이다."""
    out = bytearray(0x1800)
    for at, size in ((0, 0x1000), (0x1000, 0x800)):
        out[at:at + 8] = b"dex\n041\0"
        struct.pack_into("<III", out, at + 0x20, size, 0x78, 0x12345678)
        struct.pack_into("<II", out, at + 0x70, len(out), at)
    out[0x17F0:] = b"shared-data-tail"
    return bytes(out)


def wipe_dex(data: bytes) -> bytes:
    """패커처럼 매직부터 endian_tag 까지 0 으로 지운 DEX."""
    return bytes(0x2C) + data[0x2C:]


def make_macho(plain: bytes, *, cryptid: int = 1, cpusubtype: int = 0) -> tuple[bytes, bytes]:
    """(디스크 파일, 메모리 이미지): 0x4000 부터 plain 길이만큼이 암호화 구간. 디스크에는 뒤집힌 바이트가 들어 있다."""
    offset = 0x4000
    command = struct.pack("<IIIIII", 0x2C, 24, offset, len(plain), cryptid, 0)
    other = struct.pack("<II", 0x1B, 24) + bytes(16)
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, cpusubtype, 2, 2, len(other) + len(command), 0, 0) + other + command
    head = header.ljust(offset, b"\0")
    return head + bytes(b ^ 0xFF for b in plain) + b"TAIL", head + plain + b"TAIL"


class FakeApp(FakeFridaDriver):
    """agent.js 의 rpc 를 메모리 구간 목록으로 흉내 낸다. regions: [(시작, 내용, 권한, 이름)], hole: 읽을 수 없는 페이지 주소 집합."""

    def __init__(self, regions: list[tuple[int, bytes, str, str]] = (), *, modules: list[dict[str, Any]] = (), dex: list[dict[str, Any]] = (),
                 files: dict[str, bytes] | None = None, answers: dict[str, Any] | None = None, holes: set[int] = frozenset(),
                 fail_after: int | None = None, steps: list[tuple] = ()) -> None:
        super().__init__(list(steps))
        self.regions, self.modules, self.dex, self.files = list(regions), list(modules), list(dex), dict(files or {})
        self.answers, self.holes, self.fail_after = dict(answers or {}), set(holes), fail_after
        self.reads = 0
        self.broken: set[int] = set()                       # 읽기 요청 자체가 실패하는 시작 주소

    async def rpc(self, script: Any, name: str, *args: Any) -> Any:
        self._record("rpc", script.script_name, name, args)
        if name in self.answers:
            answer = self.answers[name]
            if isinstance(answer, Exception):
                raise answer
            answer = answer(*args) if callable(answer) else answer
            return await answer if inspect.isawaitable(answer) else answer
        return getattr(self, f"_{name}")(*args)

    def _info(self) -> dict[str, Any]:
        return {"name": PKG, "uid": 10123, "pid": 12345, "arch": "arm64", "platform": "linux", "pageSize": PAGE, "frida": "17.0.0",
                "main": {"name": "app", "base": "0x1000", "size": 4096, "path": "/var/containers/Bundle/Application/X/App.app/App"}}

    def _maps(self) -> bytes:
        return "\n".join(f"{base:x}-{base + len(data):x} {prot}p 00000000 00:00 0    {name}" for base, data, prot, name in self.regions).encode("utf-8", "surrogateescape")

    def _ranges(self, protection: str) -> list[dict[str, Any]]:
        return [{"base": hex(base), "size": len(data), "protection": prot, "path": name if name.startswith("/") else None, "offset": 0}
                for base, data, prot, name in self.regions if all(w == "-" or w == p for w, p in zip(protection, prot))]

    def _bytes(self, address: int, size: int) -> bytes:
        for base, data, _prot, _name in self.regions:
            if base <= address and address + size <= base + len(data):
                return data[address - base:address - base + size]
        raise AssertionError(f"구간 밖 읽기: {address:#x}+{size}")

    def _read(self, address: str, size: int) -> tuple[dict[str, Any], bytes]:
        self.reads += 1
        if self.fail_after is not None and self.reads > self.fail_after:
            raise self.answers.get("lost") or RuntimeError("Error: script destroyed")
        start = int(address, 16)
        if start in self.broken:
            raise RuntimeError("Error: access violation")
        out, missing = bytearray(self._bytes(start, size)), []
        for page in sorted(self.holes):
            if start <= page < start + size:
                out[page - start:page - start + PAGE] = bytes(PAGE)
                missing.append([page - start, PAGE])
        return {"missing": missing}, bytes(out)

    def _search(self, patterns: list[str], limit: int, cap: int) -> dict[str, Any]:
        hits = []
        for p in patterns:
            needle = bytes.fromhex(p.replace("?", "0"))
            addresses, counts = [], []
            for base, data, _prot, _name in self.regions:
                found = [i for i in range(len(data)) if data.startswith(needle, i)]
                if found:
                    counts.append([hex(base), len(found)])
                addresses += [hex(base + i) for i in found]
            hits.append({"addresses": addresses[:limit], "counts": counts, "truncated": sum(n for _b, n in counts) >= cap})
        return {"ranges": len(self.regions), "bytes": sum(len(r[1]) for r in self.regions), "hits": hits, "failed": []}

    def _dex(self, excluded: list[str], deep: bool) -> dict[str, Any]:
        return {"dex": [{"readable": d["size"], **d} for d in self.dex], "compact": [], "failed": [], "ranges": len(self.regions)}

    def _modules(self) -> list[dict[str, Any]]:
        return self.modules

    def _file_size(self, path: str) -> int:
        return len(self.files[path])

    def _file_read(self, path: str, offset: int, size: int) -> bytes:
        return self.files[path][offset:offset + size]


FAKE_ADB = r'''
import json, os, sys, time
root, args = sys.argv[1], sys.argv[3:]
script, out = args[-1], sys.stdout.buffer
with open(os.path.join(root, "plan.json"), encoding="utf-8") as f:
    plan = json.load(f)
with open(os.path.join(root, "commands.jsonl"), "a", encoding="utf-8") as f:
    f.write(json.dumps(args) + "\n")
place = next((p for p in list(plan["names"]) + list(plan["states"]) if p in script), None)
state = plan["states"].get(place, "ok" if place else "absent")
out.write(b"WARNING: linker: unsupported flags DT_FLAGS_1\n")       # su 나 링커가 먼저 출력하는 경고
if not state:
    sys.exit()
out.write(script.split(";")[0].split()[1].encode() + b"\n")
if "tar -C" in script:
    with open(os.path.join(root, place.replace("/", "_") + ".tar"), "rb") as f:
        data = f.read()
    out.write(data if plan["mode"] not in ("cut", "stall") else data[:len(data) // 2])
elif state != "ok":
    out.write(state.encode() + b"\n")
else:
    out.write(b"ok\n12\t.\n%d\n" % plan["errors"] + "".join(f"./{n}\0" for n in plan["names"][place]).encode("utf-8", "surrogateescape"))
out.flush()
if plan["mode"] == ("stall" if "tar -C" in script else "hang"):
    time.sleep(60)
'''


class TarAdb:
    """`adb exec-out` 대역: 저장 위치별로 준비한 파일 목록과 tar 를 실제 하위 프로세스가 내보낸다. trees: {위치: [(이름, 내용 | 링크 대상 튜플)]}."""

    def __init__(self, tmp: Path, trees: dict[str, list[tuple[str, Any]]], *, how: str = "su", lost: dict[str, list[str]] | None = None,
                 errors: int = 0, states: dict[str, str] | None = None, mode: str = "") -> None:
        import io
        import tarfile

        self.tmp, self.how, self.shell_calls = tmp, how, []
        self.errors, self.states = errors, dict(states or {})       # states: {위치: absent | denied | 빈 문자열(응답 없음)}
        self.mode = mode                                            # cut: 전송이 중간에 끊김, stall: 전송이 중간에 멈춤, hang: 목록 조회가 끝나지 않음
        self.names: dict[str, list[str]] = {}                       # 기기 목록에 있는 파일. lost 는 목록에만 있고 전송되지 않는 파일
        (tmp / "adb.py").write_text(FAKE_ADB, encoding="utf-8")
        (tmp / "commands.jsonl").write_text("", encoding="utf-8")
        for place, entries in trees.items():
            with tarfile.open(tmp / (place.replace("/", "_") + ".tar"), "w", format=tarfile.GNU_FORMAT) as archive:
                for name, content in entries:
                    info = tarfile.TarInfo("./" + name)
                    if isinstance(content, tuple):
                        info.type, info.linkname = content
                        archive.addfile(info)
                    else:
                        info.size, info.mode, info.mtime = len(content), 0o600, 1_700_000_000
                        archive.addfile(info, io.BytesIO(content))
            self.names[place] = [n for n, c in entries if not isinstance(c, tuple) or c[0] == tarfile.LNKTYPE] + (lost or {}).get(place, [])

    @property
    def commands(self) -> list[list[str]]:
        """`adb exec-out` 뒤의 인자, 실행 순서대로."""
        return [json.loads(line) for line in (self.tmp / "commands.jsonl").read_text(encoding="utf-8").splitlines()]

    def _base(self) -> list[str]:
        plan = {"names": self.names, "states": self.states, "errors": self.errors, "mode": self.mode}
        (self.tmp / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
        return [sys.executable, str(self.tmp / "adb.py"), str(self.tmp)]

    def available(self) -> tuple[bool, str]:
        return True, "ok"

    def shell(self, cmd: str, timeout: int = 20) -> str:
        self.shell_calls.append(cmd)
        if cmd == "id -u" or cmd.startswith("id"):
            return "uid=2000(shell)"
        if cmd.startswith("run-as"):
            return "__XRAYGUN_OK__\n/data/user/0/x\n" if self.how == "run-as" else "run-as: package not debuggable"
        if cmd.startswith("su -c") and self.how == "su":
            return "__XRAYGUN_OK__\n/data/data/x\n"
        return "inaccessible or not found"
