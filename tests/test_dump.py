"""앱 파일·메모리 덤프 (xraygun/dump, `xraygun dump`)."""
from __future__ import annotations

import base64
import errno
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.fakes.dump_fakes import PAGE, PKG, FakeApp, TarAdb, make_container, make_dex, make_macho, wipe_dex
from tests.fakes.hooks_fakes import frida_exc
from xraygun import cli, savefile
from xraygun.config import HooksConfig
from xraygun.dump import DumpError, DumpStore
from xraygun.dump import images, memory
from xraygun.dump import store as store_module
from xraygun.dump import appfiles
from xraygun.dump.appfiles import shell_args
from xraygun.dump.runner import DumpOptions, run_dump
from xraygun.dump.session import READ_CHUNK, AppProcess
from xraygun.dump.store import COMPONENT_MAX, PATH_MAX, DiskFullError, safe_component
from xraygun.engine import resolve_evidence_path
from xraygun.models import RAW_VALUES_WARNING, Target

SECRET = "hunter2-secret-value"


def project(platform: str = "android", **target) -> SimpleNamespace:
    return SimpleNamespace(target=Target(platform=platform, package=PKG, **target), hooks=HooksConfig(enabled=False),
                           traffic=SimpleNamespace(pii_markers=["tester@example.com"]))


def dump(tmp_path: Path, driver=None, *, platform: str = "android", adb=None, target=None, cancel=None, **options):
    said: list[str] = []
    store, manifest = run_dump(project(platform, **(target or {})), DumpOptions(**options), str(tmp_path / "ev"), said.append, adb=adb, driver=driver,
                               cancel=cancel)
    on_disk = json.loads((store.path / "manifest.json").read_text(encoding="utf-8"))
    assert on_disk == manifest
    return store, manifest, said


# ---------------------------------------------------------------------------- 저장소

@pytest.mark.parametrize("name", ["a:b", "aux", "NUL.txt", "x.", "y ", "q?*", "\x01z", "", "한글.db", "k" * 300])
def test_safe_component_is_a_valid_windows_name(name):
    safe = safe_component(name)
    assert safe and len(safe) <= COMPONENT_MAX and not re.search(r'[<>:"|?*\\/\x00-\x1f]', safe) and not safe.endswith((".", " "))
    assert safe.split(".")[0].lower() not in {"aux", "nul"}
    assert safe_component("한글.db") == "한글.db"


def test_device_names_cannot_leave_the_dump_directory_or_overwrite_each_other(tmp_path):
    store = DumpStore(tmp_path, "files", package=PKG, max_bytes=1 << 20)
    names = ["data/../../../evil", "data/..\\..\\evil", "/data/abs", "data/A.xml", "data/a.xml", "data/a:b", "data/a?b", "manifest.json", "data/" + "/".join(["d" * 60] * 6) + "/f"]
    entries = [store.write(n, n.encode()) for n in names]
    paths = [store.path / e["file"] for e in entries]
    assert len(set(paths)) == len(names)   # 대소문자만 다른 이름은 파일 시스템이 구분하면 그대로, 구분하지 않으면 번호를 붙인다 (내용은 아래에서 확인)
    for name, path in zip(names, paths):
        assert path.resolve().is_relative_to(store.path.resolve()) and path.read_bytes() == name.encode() and len(str(path)) <= PATH_MAX
    assert [e["source"] for e in store.finish()["files"]] == names
    assert json.loads((store.path / "manifest.json").read_text(encoding="utf-8"))["kind"] == "files"


def test_names_that_are_the_same_file_on_the_disk_keep_their_own_content(tmp_path):
    """8.3 짧은 이름(SESSIO~1.DB)과 대소문자·디렉터리 충돌로 이미 저장한 파일을 덮어쓰거나 하위 폴더 전체를 잃지 않는다."""
    store = DumpStore(tmp_path, "files", package=PKG, max_bytes=1 << 20)
    names = ["data/files/session_credentials.db", "data/files/SESSIO~1.DB", "data/A", "data/a/b", "data/a/c", "data/x:y/f", "data/x_y", "data/x?y/f"]
    entries = [store.write(n, n.encode()) for n in names]
    assert store.skipped == [] and [e["source"] for e in entries] == names
    for name, entry in zip(names, entries):
        assert (store.path / entry["file"]).read_bytes() == name.encode(), name
    assert Path(entries[3]["file"]).parent == Path(entries[4]["file"]).parent != Path(entries[2]["file"])


def test_unusable_evidence_directory_is_a_dump_error(tmp_path):
    (tmp_path / "ev").write_text("file")
    with pytest.raises(DumpError, match="덤프 디렉터리 생성 실패"):
        DumpStore(tmp_path / "ev", "files", package=PKG, max_bytes=1)


def test_store_limit_skips_whole_files_and_an_interrupted_file_is_not_kept(tmp_path):
    store = DumpStore(tmp_path, "files", package=PKG, max_bytes=10)
    assert store.write("a", b"12345678") and store.write("big", b"123") is None and store.write("fits", b"12")
    assert store.write("unknown-size", iter([b"1", b"2"])) is None
    assert [s["source"] for s in store.skipped] == ["big", "unknown-size"] and "용량 상한" in store.skipped[0]["reason"]

    def broken():
        yield b""
        raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        store.write("half", broken())
    assert sorted(p.name for p in store.path.iterdir()) == ["a", "fits", store_module.PARTIAL]


class Disk:
    """정한 크기까지만 쓸 수 있는 디스크. 덤프 파일의 open 과 목록의 Path.write_bytes 를 가로챈다. 지운 파일의 자리는 돌려받는다."""

    def __init__(self, monkeypatch, root: Path, room: int, error: OSError | None = None, *, at_close: bool = False) -> None:
        self.root, self.room, self.error, self.at_close = root, room, error or OSError(errno.ENOSPC, "No space left on device"), at_close
        write_bytes, real, disk = Path.write_bytes, open, self

        class Stream:
            def __init__(self, f):
                self.f, self.late = f, False

            def __enter__(self):
                return self

            def __exit__(self, kind, *_rest):
                self.f.close()
                if self.late and kind is None:
                    raise disk.error

            def write(self, data):
                free = max(0, disk.free)
                self.f.write(data[:free])
                self.f.flush()
                if len(data) > free:
                    if not disk.at_close:                           # 네트워크 드라이브는 닫을 때에야 오류를 알린다
                        raise disk.error
                    self.late = True

        def save(path, data):
            if len(data) > disk.free:
                write_bytes(path, data[:max(0, disk.free)])
                raise disk.error
            return write_bytes(path, data)
        monkeypatch.setattr(store_module, "open", lambda p, mode: Stream(real(p, mode)), raising=False)
        monkeypatch.setattr(Path, "write_bytes", save)
        monkeypatch.setattr(store_module.shutil, "disk_usage", lambda _p: SimpleNamespace(free=max(0, disk.free)))

    @property
    def free(self) -> int:
        return self.room - sum(p.stat().st_size for p in self.root.rglob("*") if p.is_file())


def numbered(number: int, winerror: int | None = None) -> OSError:
    e = OSError(number, "x")
    if winerror is not None:
        e.winerror = winerror                                       # Windows 밖에서는 생성자가 받지 않는다
    return e


def test_one_unwritable_file_is_listed_and_the_dump_goes_on(tmp_path, monkeypatch):
    store = DumpStore(tmp_path / "ev", "files", package=PKG, max_bytes=1 << 20)
    disk = Disk(monkeypatch, tmp_path / "ev", 3, OSError(errno.EACCES, "denied"))
    assert store.write("data/a", b"abcdef") is None
    assert store.skipped == [{"source": "data/a", "reason": "저장 실패: PermissionError", "size": 6}] and not list(store.path.rglob("a"))
    disk.room = 1 << 20
    assert store.write("data/b", b"abcdef") and store.finish()["error"] is None


@pytest.mark.parametrize("error", [numbered(errno.ENOSPC), numbered(getattr(errno, "EDQUOT", errno.ENOSPC)), numbered(errno.ENOSPC, 112), numbered(errno.EINVAL, 39), numbered(errno.EINVAL, 1295)],
                         ids=["ENOSPC", "EDQUOT", "WinError 112", "WinError 39", "WinError 1295"])
@pytest.mark.parametrize("at_close", [False, True])
def test_full_disk_stops_the_store_with_the_reason(tmp_path, monkeypatch, error, at_close):
    store = DumpStore(tmp_path / "ev", "files", package=PKG, max_bytes=1 << 30)
    assert store.write("data/a", b"a" * 10)
    Disk(monkeypatch, tmp_path / "ev", 5000, error, at_close=at_close)
    store.expect(7 << 20)
    with pytest.raises(DiskFullError, match=re.escape("디스크 공간 부족 (저장할 크기 7.0 MiB 이상, 남은 공간 ")):
        store.write("data/b", b"b" * 6000)
    assert store.skipped == [{"source": "data/b", "reason": "디스크 공간 부족", "size": 6000}] and not list(store.path.rglob("b"))
    assert store.write("data/c", b"c" * 10)                         # 저장소 자체는 다시 쓸 수 있다


def test_list_that_does_not_fit_on_a_full_disk_takes_the_place_of_the_last_files(tmp_path, monkeypatch):
    """목록이 없으면 저장한 파일이 무엇인지 알 수 없다 → 마지막 파일을 지워 자리를 만들고 지운 사실을 적는다."""
    store = DumpStore(tmp_path / "ev", "files", package=PKG, max_bytes=1 << 30)
    for n in range(4):
        assert store.write(f"data/{n}", bytes([65 + n]) * 3000)
    (store.path / store_module.PARTIAL).unlink()
    Disk(monkeypatch, tmp_path / "ev", 12_000)
    manifest = store.finish()
    kept = [f["source"] for f in manifest["files"]]
    assert kept == ["data/0", "data/1", "data/2"] and manifest["error"].startswith("디스크 공간 부족") and manifest["total_bytes"] == 9000
    assert manifest["skipped"] == [{"source": "data/3", "reason": "디스크 공간 부족 → 목록을 저장하려고 삭제", "size": 3000}]
    assert json.loads((store.path / "manifest.json").read_text(encoding="utf-8")) == manifest and sorted(p.name for p in store.path.rglob("*") if p.is_file()) == ["0", "1", "2", "manifest.json"]


def test_full_disk_that_cannot_hold_anything_leaves_no_directory(tmp_path, monkeypatch):
    Disk(monkeypatch, tmp_path / "ev", 0)
    with pytest.raises(DiskFullError, match="디스크 공간 부족"):
        dump(tmp_path, FakeApp(REGIONS), kind="memory", save=True)
    assert list((tmp_path / "ev" / "dump").iterdir()) == []


def test_list_so_far_is_kept_on_disk_until_the_dump_ends(tmp_path, monkeypatch):
    """강제로 종료되면 finish 를 부를 수 없다: 그때까지의 목록이 파일로 남아 있어야 한다."""
    monkeypatch.setattr(store_module, "SAVE_SHARE", 0)
    store = DumpStore(tmp_path, "files", package=PKG, max_bytes=1 << 20)
    store.follow("roots", lambda: {"data": {"saved": len(store.files)}})
    store.write("data/a", b"1")
    store.write("data/b", b"2")
    partial = json.loads((store.path / store_module.PARTIAL).read_text(encoding="utf-8"))
    assert [f["source"] for f in partial["files"]] == ["data/a", "data/b"] and partial["finished"] is None and partial["roots"] == {"data": {"saved": 2}}
    assert not (store.path / "manifest.json").exists()
    store.finish()
    assert sorted(p.name for p in store.path.iterdir()) == ["data", "manifest.json"]


def test_saving_the_list_so_far_takes_a_small_share_of_a_dump_with_many_files(tmp_path, monkeypatch):
    saves = []
    clock = [100.0]
    store = DumpStore(tmp_path, "memory", package=PKG, max_bytes=1 << 20)

    def save(name, text):
        saves.append(len(text))
        clock[0] += 0.5                                             # 저장 한 번에 0.5초
    monkeypatch.setattr(store, "_save", save)
    monkeypatch.setattr(store_module, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    for n in range(1000):
        clock[0] += 0.1
        store.write(f"memory/{n}", b"x")
    assert 15 <= len(saves) <= 21 and saves[-1] > saves[0]          # 100초 걸리는 덤프에서 저장은 10초 안팎


def busy_list(monkeypatch, times: int) -> None:
    """Windows: 다른 프로그램이 읽고 있는 파일은 지워지지 않는다. 진행 중 목록의 삭제를 처음 times 번 거부한다."""
    unlink, left = Path.unlink, [times]

    def refuse(path, *args, **kwargs):
        if path.name == store_module.PARTIAL and left[0] > 0:
            left[0] -= 1
            raise PermissionError(errno.EACCES, "used by another process")
        return unlink(path, *args, **kwargs)
    monkeypatch.setattr(Path, "unlink", refuse)
    monkeypatch.setattr(store_module.time, "sleep", lambda _s: None)


def test_list_so_far_does_not_stay_after_the_dump_when_a_screen_is_reading_it(tmp_path, monkeypatch):
    store = DumpStore(tmp_path, "files", package=PKG, max_bytes=1 << 20)
    store.write("data/a", b"1")
    busy_list(monkeypatch, 3)
    store.finish()
    assert sorted(p.name for p in store.path.iterdir()) == ["data", "manifest.json"]


def test_full_disk_with_a_screen_reading_the_list_still_leaves_a_list(tmp_path, monkeypatch):
    store = DumpStore(tmp_path / "ev", "files", package=PKG, max_bytes=1 << 30)
    for n in range(3):
        assert store.write(f"data/{n}", bytes([65 + n]) * 3000)
    busy_list(monkeypatch, 1000)
    Disk(monkeypatch, tmp_path / "ev", 9000 + (store.path / store_module.PARTIAL).stat().st_size)
    manifest = store.finish(error="디스크 공간 부족")
    assert len(manifest["files"]) == 2 and json.loads((store.path / "manifest.json").read_text(encoding="utf-8")) == manifest


def test_two_dumps_in_the_same_second_use_separate_directories(tmp_path):
    assert len({DumpStore(tmp_path, "dex", package=PKG, max_bytes=1).path for _ in range(3)}) == 3


def test_dump_files_are_not_served_by_the_dashboard(tmp_path):
    """덤프는 원본 값을 담으므로 인증 없는 /evidence/ 경로에서 제외한다."""
    (tmp_path / "dump" / "x").mkdir(parents=True)
    (tmp_path / "dump" / "x" / "manifest.json").write_text("{}")
    (tmp_path / "dump.txt").write_text("ok")
    for rel in ("dump/x/manifest.json", "./dump/x/manifest.json", "DUMP/x/manifest.json", "dump\\x\\manifest.json"):
        assert resolve_evidence_path(str(tmp_path), rel) is None, rel
    assert resolve_evidence_path(str(tmp_path), "dump.txt") is not None


# ---------------------------------------------------------------------------- DEX·Mach-O

def test_wiped_dex_header_is_restored_to_the_original_bytes():
    original = make_dex()
    assert images.repair_dex(original) == (original, [])
    wiped = bytearray(wipe_dex(original))
    wiped[0x20:0x2C] = bytes(12)
    fixed, names = images.repair_dex(bytes(wiped))
    assert fixed == original and names == ["magic", "file_size", "header_size", "endian_tag", "signature", "checksum"]
    with pytest.raises(ValueError):
        images.repair_dex(b"dex\n035\0")


def test_dex_container_is_left_as_it_is():
    """v041 은 헤더마다 범위가 달라 파일 전체 기준으로 크기·서명을 다시 쓰면 망가진다."""
    assert images.repair_dex(make_container()) == (make_container(), [])


def test_macho_is_rebuilt_with_the_decrypted_range_and_cryptid_cleared():
    plain = b"PLAINTEXT-CODE!!" * 8
    disk, image = make_macho(plain)
    crypt = images.encrypted_range(image)
    assert (crypt.offset, crypt.size, crypt.cryptid) == (0x4000, len(plain), 1)
    fixed = images.decrypted_macho(disk, crypt, plain)
    assert len(fixed) == len(disk) and fixed[0x4000:0x4000 + len(plain)] == plain and fixed.endswith(b"TAIL")
    assert images.encrypted_range(fixed).cryptid == 0
    with pytest.raises(ValueError, match="크기 불일치"):
        images.decrypted_macho(disk, crypt, plain[:-1])


def test_macho_with_truncated_load_commands_is_not_called_unencrypted():
    """load command 를 다 읽지 못하면 암호화 여부를 알 수 없다 → '암호화 없음' 으로 저장하지 않는다."""
    _disk, image = make_macho(b"x" * 64)
    end = images.load_commands_end(image)
    assert images.encrypted_range(image[:end]).cryptid == 1
    with pytest.raises(ValueError, match="잘림"):
        images.encrypted_range(image[:end - 8])


@pytest.mark.parametrize("magic, entry", [(0xCAFEBABE, ">IIIII"), (0xCAFEBABF, ">IIQQII")])
def test_fat_macho_uses_the_slice_of_the_running_architecture(magic, entry):
    plain = b"x" * 64
    first, _ = make_macho(b"y" * 64, cpusubtype=0)
    second, image = make_macho(plain, cpusubtype=2)
    fat = struct.pack(">II", magic, 2)
    offsets = (0x1000, 0x8000)
    for offset, subtype, data in zip(offsets, (0, 2), (first, second)):
        fat += struct.pack(entry, *(0x0100000C, subtype, offset, len(data), 12, 0)[:len(entry) - 1])
    fat = fat.ljust(offsets[0], b"\0") + first
    fat = fat.ljust(offsets[1], b"\0") + second
    start = images.matching_slice(fat, image)
    assert start == offsets[1]
    fixed = images.decrypted_macho(fat, images.encrypted_range(image, start), plain)
    assert fixed[start + 0x4000:start + 0x4000 + 64] == plain and fixed[offsets[0]:offsets[0] + len(first)] == first
    with pytest.raises(ValueError, match="슬라이스 미발견"):
        images.matching_slice(fat, make_macho(plain, cpusubtype=9)[1])


# ---------------------------------------------------------------------------- Android 앱 파일

TREE = {"data/data": [("shared_prefs/login.xml", b"<map/>"), ("databases/a.db", b"SQLite format 3\0"), ("files/empty", b""),
                      ("lib", (tarfile.SYMTYPE, "/data/app/lib")), ("files/same.db", (tarfile.LNKTYPE, "./databases/a.db"))],
        "user_de": [("cache/x", b"1")]}


@pytest.mark.parametrize("how", ["su", "run-as"])
def test_android_files_are_streamed_from_tar_and_links_are_not_followed(tmp_path, how):
    adb = TarAdb(tmp_path, TREE, how=how)
    store, manifest, said = dump(tmp_path, adb=adb, kind="files")
    saved = {f["source"]: (store.path / f["file"]).read_bytes() for f in manifest["files"]}
    assert saved == {"data/shared_prefs/login.xml": b"<map/>", "data/databases/a.db": b"SQLite format 3\0", "data/files/empty": b"", "user_de/cache/x": b"1"}
    assert manifest["roots"]["data"]["links"] == [{"source": "data/lib", "target": "/data/app/lib"}]
    assert [(s["source"], "하드 링크" in s["reason"]) for s in manifest["skipped"]] == [("data/files/same.db", True)]
    assert manifest["skipped"][0]["reason"].endswith("저장한 파일: data/databases/a.db)")
    assert manifest["error"] is None and manifest["files"][0]["mode"] == "600"
    assert any("파일 4개 확인, 3개 저장, 미수집 1개" in line for line in said)
    assert adb.commands[0][:2] == (["su", "-c"] if how == "su" else ["run-as", PKG])


def test_files_missing_from_the_stream_are_reported(tmp_path):
    """기기 목록에 있는데 받지 못한 파일을 이름으로 적는다. 수집 중 새로 생긴 파일이 있어도 개수가 상쇄되지 않는다."""
    adb = TarAdb(tmp_path, TREE, lost={"data/data": ["files/locked.db", "files/gone"]})
    adb.names["data/data"].remove("files/empty")                # 목록 조회 뒤에 생긴 파일
    _store, manifest, said = dump(tmp_path, adb=adb, kind="files")
    assert [s["source"] for s in manifest["skipped"] if "미수신" in s["reason"]] == ["data/files/locked.db", "data/files/gone"]
    assert manifest["roots"]["data"]["missing"] == 2 and any("파일 5개 확인, 3개 저장, 미수집 3개" in line for line in said)
    big = {"data/data": [("files/a", b"a" * 200_000), ("files/b", b"b" * 200_000)]}
    store, manifest, said = dump(tmp_path, adb=TarAdb(tmp_path, big, mode="cut"), kind="files")
    assert any("전송 중단" in s["reason"] for s in manifest["skipped"]) and manifest["roots"]["data"]["missing"] >= 1
    assert all((store.path / f["file"]).stat().st_size == f["size"] == 200_000 for f in manifest["files"])


def test_directories_the_device_could_not_open_are_reported(tmp_path):
    _store, manifest, said = dump(tmp_path, adb=TarAdb(tmp_path, TREE, errors=2, states={"user_de": "denied"}), kind="files")
    reasons = {s["source"]: s["reason"] for s in manifest["skipped"]}
    assert "조회 오류 2건" in reasons["data"] and "접근 거부" in reasons["user_de"] and any("접근 거부" in line for line in said)
    _store, manifest, _said = dump(tmp_path, adb=TarAdb(tmp_path, TREE, states={"user_de": "absent"}), kind="files")
    assert [s["source"] for s in manifest["skipped"]] == ["data/files/same.db"] and manifest["roots"]["user_de"]["present"] is False
    for state in ("denied", "absent", ""):                          # 앱 데이터 디렉터리 자체를 못 읽으면 성공으로 끝내지 않는다
        _store, manifest, _said = dump(tmp_path, adb=TarAdb(tmp_path, TREE, states={"data/data": state}), kind="files")
        assert "앱 데이터 디렉터리 조회 실패" in manifest["error"] and manifest["files"] == []


def test_hard_link_to_a_file_over_the_limit_is_not_said_to_be_saved(tmp_path):
    tree = {"data/data": [("files/big", b"b" * (2 << 20)), ("files/alias", (tarfile.LNKTYPE, "./files/big"))]}
    _store, manifest, _said = dump(tmp_path, adb=TarAdb(tmp_path, tree), kind="files", max_mb=1)
    assert manifest["files"] == [] and manifest["skipped"][1]["reason"].endswith("그 파일도 미저장)")


def test_cancelled_transfer_ends_quickly_and_keeps_finished_files(tmp_path):
    tree = {"data/data": [("files/a", b"a" * 200_000), ("files/b", b"b" * 3_000_000)]}
    cancel = threading.Event()
    timer = threading.Timer(1.5, cancel.set)
    timer.start()
    began = time.monotonic()
    store, manifest, _said = dump(tmp_path, adb=TarAdb(tmp_path, tree, mode="stall"), kind="files", cancel=cancel)
    assert manifest["error"] == "사용자 중단" and [f["source"] for f in manifest["files"]] == ["data/files/a"] and time.monotonic() - began < 20
    assert not any("전송 중단" in s["reason"] for s in manifest["skipped"]) and not list(store.path.rglob("b"))


def test_ctrl_c_during_a_transfer_says_what_was_not_received(tmp_path, monkeypatch):
    """명령행의 Ctrl-C 도 대시보드의 중단과 같이 받지 못한 파일 수와 링크를 목록에 남긴다."""
    write = DumpStore.write

    def interrupted(self, name, *args, **meta):
        if len(self.files) == 2:
            raise KeyboardInterrupt
        return write(self, name, *args, **meta)
    monkeypatch.setattr(DumpStore, "write", interrupted)
    tree = {"data/data": [("lib", (tarfile.SYMTYPE, "/data/app/lib")), *((f"files/{n}", b"x" * 100) for n in range(5))]}
    with pytest.raises(KeyboardInterrupt):
        dump(tmp_path, adb=TarAdb(tmp_path, tree), kind="files")
    manifest = json.loads(next((tmp_path / "ev" / "dump").glob("*/manifest.json")).read_text(encoding="utf-8"))
    assert manifest["error"] == "사용자 중단" and manifest["skipped"] == [{"source": "data", "reason": "중단 전에 받지 못한 파일 3개"}]
    root = manifest["roots"]["data"]
    assert (root["device_files"], root["saved"], root["missing"]) == (5, 2, 3) and root["links"] == [{"source": "data/lib", "target": "/data/app/lib"}]


@pytest.mark.skipif(shutil.which("sh") is None, reason="sh 없음")
@pytest.mark.parametrize("overrides, place, expected", [
    ("", "tree", ("ok", 0, 2)),
    # 열 수 없는 하위 디렉터리: du 는 합계를 출력하고도 실패로 끝나고, find 는 오류를 출력하고 나머지를 이어서 찾는다
    ("du() { command du \"$@\"; return 1; }; find() { echo 'find: ./locked: Permission denied' >&2; command find \"$@\"; return 1; }; ", "tree", ("ok", 1, 2)),
    ("", "none", ("absent", 0, 0)),
    ("ls() { echo 'ls: x: Permission denied' >&2; return 1; }; ", "none", ("denied", 0, 0)),       # 상위 디렉터리에 들어갈 수 없음
])
def test_listing_script_in_a_real_shell(tmp_path, overrides, place, expected):
    (tmp_path / "tree" / "databases").mkdir(parents=True)
    (tmp_path / "tree" / "databases" / "b.db").write_bytes(b"x" * 5000)
    (tmp_path / "tree" / "a b.txt").write_bytes(b"x")
    shell = shutil.which("sh")
    env = {**os.environ, "PATH": os.path.dirname(shell) + os.pathsep + os.environ.get("PATH", "")}
    out = subprocess.run([shell, "-c", overrides + appfiles._list_script((tmp_path / place).as_posix())], capture_output=True, env=env, timeout=30).stdout
    listing = appfiles._parse_listing(out)
    assert (listing.state, listing.errors, len(listing.names)) == expected
    assert expected[0] != "ok" or (sorted(listing.names) == ["a b.txt", "databases/b.db"] and listing.kib > 0)


def test_slow_device_listing_can_be_cancelled_and_has_a_time_limit(tmp_path, monkeypatch):
    cancel = threading.Event()
    threading.Timer(1.0, cancel.set).start()
    began = time.monotonic()
    with pytest.raises(DumpError, match="사용자 중단"):
        dump(tmp_path, adb=TarAdb(tmp_path, TREE, mode="hang"), kind="files", cancel=cancel)
    assert time.monotonic() - began < 15 and list((tmp_path / "ev" / "dump").iterdir()) == []
    monkeypatch.setattr(appfiles, "LIST_TIMEOUT", 1.0)
    with pytest.raises(DumpError, match="기기 파일 목록 조회 실패: 응답 시간 초과"):
        dump(tmp_path, adb=TarAdb(tmp_path, TREE, mode="hang"), kind="files")


def test_a_stalled_transfer_ends_at_the_time_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(appfiles, "TAR_TIMEOUT", 1.5)
    tree = {"data/data": [("files/a", b"a" * 200_000), ("files/b", b"b" * 3_000_000)]}
    _store, manifest, _said = dump(tmp_path, adb=TarAdb(tmp_path, tree, mode="stall"), kind="files")
    reasons = {s["source"]: s["reason"] for s in manifest["skipped"]}
    assert [f["source"] for f in manifest["files"]] == ["data/files/a"] and "응답 시간 초과" in reasons["data"] and "미수신" in reasons["data/files/b"]


def test_external_storage_is_included_on_request(tmp_path):
    tree = {**TREE, "Android/data": [("files/export.csv", b"card")]}
    _s, plain, _ = dump(tmp_path, adb=TarAdb(tmp_path, tree), kind="files")
    assert not any(k.startswith("external") for k in plain["roots"])
    _s, full, _ = dump(tmp_path, adb=TarAdb(tmp_path, tree, how="run-as"), kind="files", external=True)
    assert "external/data/files/export.csv" in {f["source"] for f in full["files"]}
    assert full["roots"]["external/data"]["access"] == "adb shell" and full["roots"]["external/obb"]["present"] is False


def test_android_files_without_access_fail_and_leave_no_directory(tmp_path):
    with pytest.raises(DumpError, match="앱 데이터 디렉터리 접근 불가"):
        dump(tmp_path, adb=TarAdb(tmp_path, TREE, how="none"), kind="files")
    assert list((tmp_path / "ev" / "dump").iterdir()) == []


def test_shell_args_keep_the_script_as_one_argument():
    assert shell_args("run-as(debuggable)", PKG, 10, "a b") == ["run-as", PKG, "--user", "10", "sh", "-c", "a b"]
    assert shell_args("su 0(root)", PKG, 0, "a b") == ["su", "0", "sh", "-c", "a b"]


# ---------------------------------------------------------------------------- 메모리

HEAP = 0x7A0000000000
JAVA = 0x12C00000
TEXT = f"xx {SECRET} password=Hunter2pass token".encode().ljust(PAGE, b"\0")
UTF16 = SECRET.encode("utf-16-le").ljust(PAGE, b"\0")
LIBRARY = SECRET.encode().ljust(PAGE, b"\0")
REGIONS = [(JAVA, UTF16 + bytes(PAGE), "rw-", "[anon:dalvik-main space (region space)]"), (HEAP, bytes(PAGE) + TEXT + bytes(PAGE), "rw-", "[anon:scudo:primary]"),
           (HEAP + 0x100000, LIBRARY, "rw-", "/data/app/x/lib/arm64/libapp.so"), (HEAP + 0x200000, bytes(PAGE), "rw-", "[stack]")]


def test_memory_search_counts_by_region(tmp_path):
    driver = FakeApp(REGIONS)
    store, manifest, said = dump(tmp_path, driver, kind="memory", search=[SECRET, "no-such-value-1234"], patterns=["70 61 ?? 73"], markers=True)
    results = {(r["search"].split(" (")[0], r["encoding"]): r for r in manifest["search"]["results"]}
    assert results["검색어 1", "UTF-8"]["regions"] == {"native": 1, "file": 1} and results["검색어 1", "UTF-16"]["regions"] == {"java": 1}
    assert results["검색어 1", "UTF-16"]["addresses"] == [{"address": hex(JAVA), "region": "java", "mapping": "[anon:dalvik-main space (region space)]"}]
    assert results["검색어 2", "UTF-8"]["total"] == 0 and results["입력 마커 1", "UTF-8"]["total"] == 0
    text = json.dumps(manifest, ensure_ascii=False) + "\n".join(said)
    assert SECRET in text and manifest["files"] == []
    assert driver.calls_named("unload") and driver.calls_named("detach")


def test_memory_save_trims_unused_pages_and_lists_findings(tmp_path):
    hole = HEAP + 2 * PAGE
    store, manifest, said = dump(tmp_path, FakeApp(REGIONS, holes={hole, HEAP + 0x200000}), kind="memory", save=True)
    files = {f["address"]: f for f in manifest["files"]}
    assert set(files) == {hex(JAVA), hex(HEAP + PAGE)}                       # 파일 매핑 제외, 0 으로만 된 페이지 제외
    assert (store.path / files[hex(HEAP + PAGE)]["file"]).read_bytes() == TEXT and files[hex(HEAP + PAGE)]["region"] == "native"
    assert manifest["memory"]["excluded_file_mappings"] == 1 and manifest["memory"]["empty"] == 0
    assert [(s["reason"], s["size"]) for s in manifest["skipped"]] == [("일부 페이지 읽기 실패 (0 으로 채움)", PAGE), ("읽기 실패 (접근할 수 없는 페이지)", PAGE)]
    assert manifest["memory"]["unread_bytes"] == 2 * PAGE and any("일부만 읽은 파일 1개" in line for line in said)
    assert manifest["memory"]["sensitive_total"] == 1 and "Hunter2pass" in json.dumps(manifest)
    _s, everything, _ = dump(tmp_path, FakeApp(REGIONS), kind="memory", save=True, everything=True)
    assert hex(HEAP + 0x100000) in {f["address"] for f in everything["files"]}


def test_sensitive_scan_covers_the_whole_memory(tmp_path):
    """같은 문구가 수백 번 반복돼도 뒤쪽 토큰을 놓치지 않고, 긴 문자열의 나누는 경계에 걸친 값도 찾는다."""
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    noise = b"\0".join([b"password: Label#12"] * 500) + b"\0" + jwt.encode()
    _store, manifest, _said = dump(tmp_path, FakeApp([(HEAP, noise.ljust(4 * PAGE * 4, b"\0"), "rw-", "[heap]")]), kind="memory", save=True)
    texts = {h["text"].split("]")[0]: h["count"] for h in manifest["memory"]["sensitive"]}
    assert "[JWT" in texts and 500 in texts.values() and jwt in json.dumps(manifest)
    long_text = "x" * (memory.STRING_STEP + memory.STRING_OVERLAP - 40) + " " + jwt + " " + "y" * 30000
    assert any("JWT" in line for line in memory.sensitive_strings(long_text.encode()))
    assert any("JWT" in line for line in memory.sensitive_strings(long_text.encode("utf-16-le")))


def test_a_value_on_the_cut_of_a_long_string_is_counted_once():
    line = "password=Abcdefgh1234567Z"
    for at in (17000, memory.STRING_STEP - 10, memory.STRING_STEP - len(line), memory.STRING_STEP, memory.STRING_STEP + memory.STRING_OVERLAP - 20):
        text = ("- " * 30000)[:at] + line + " -" * 20000
        assert "".join(memory._pieces(text)) == text and len(memory.sensitive_strings(text.encode())) == 1, at


def test_memory_is_saved_in_parts_without_repeating_or_losing_any(tmp_path, monkeypatch):
    monkeypatch.setattr(memory, "SEGMENT", 4 * PAGE)
    monkeypatch.setattr(memory, "PROGRESS_INTERVAL", 0)
    monkeypatch.setattr("xraygun.dump.session.READ_CHUNK", PAGE + 100)
    content = b"".join(bytes([n + 1]) * PAGE for n in range(10))
    store, manifest, said = dump(tmp_path, FakeApp([(HEAP, content, "rw-", "[heap]")]), kind="memory", save=True)
    assert any(line.startswith("메모리 저장 중: 구역 1/1") for line in said)
    assert [f["address"] for f in manifest["files"]] == [hex(HEAP + n * PAGE) for n in (0, 4, 8)]
    assert b"".join((store.path / f["file"]).read_bytes() for f in manifest["files"]) == content and manifest["memory"]["parts"] == 3


@pytest.mark.parametrize("encoding", ["ascii", "utf-16-le"])
def test_a_value_on_the_border_of_two_files_is_found_once(tmp_path, monkeypatch, encoding):
    """파일로 나누는 자리에 걸친 값은 다음 파일에 온전히 들어간다. 나눈 파일을 이으면 원래 내용과 같다."""
    monkeypatch.setattr(memory, "SEGMENT", 4 * PAGE)
    value = "password=Hunter2pass".encode(encoding)
    for at in (4 * PAGE - 9, 4 * PAGE - len(value), 4 * PAGE, 3 * PAGE - 5):
        content = bytearray(b"\x01" * 10 * PAGE)
        content[at:at + len(value)] = value
        store, manifest, _said = dump(tmp_path, FakeApp([(HEAP, bytes(content), "rw-", "[heap]")]), kind="memory", save=True)
        parts = [(store.path / f["file"]).read_bytes() for f in manifest["files"]]
        assert manifest["memory"]["sensitive_total"] == 1 and manifest["memory"]["sensitive"][0]["count"] == 1, at
        assert b"".join(parts) == bytes(content) and sum(value in p for p in parts) == 1 and all(len(p) % PAGE == 0 for p in parts), at
    plain = b"a" * 10 * PAGE                                        # 민감 값이 아닌 긴 문자열은 나누는 자리를 바꾸지 않는다
    _store, manifest, _said = dump(tmp_path, FakeApp([(HEAP, plain, "rw-", "[heap]")]), kind="memory", save=True)
    assert [f["size"] for f in manifest["files"]] == [4 * PAGE, 4 * PAGE, 2 * PAGE]


def test_common_value_stops_the_search_and_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(memory, "MATCH_LIMIT", 3)
    _s, manifest, said = dump(tmp_path, FakeApp([(HEAP, b"ab" * 100, "rw-", "")]), kind="memory", patterns=["61 62"])
    assert manifest["search"]["results"][0]["truncated"] is True
    assert "3건에서 검색 중단" in manifest["skipped"][0]["reason"] and any("더 긴 검색어" in line for line in said)


def test_file_names_that_are_not_utf8_do_not_stop_the_dump(tmp_path):
    region = [(HEAP, SECRET.encode().ljust(PAGE, b"\0"), "rw-", "/data/data/x/bad\udcff\udcfe.bin")]
    _s, manifest, _ = dump(tmp_path, FakeApp(region), kind="memory", search=[SECRET])
    assert manifest["search"]["results"][0]["regions"] == {"file": 1}
    region = [(HEAP, region[0][1], "rw-", "/data/data/x/a.bin")]
    _s, manifest, _ = dump(tmp_path, FakeApp(region, answers={"maps": RuntimeError("Error: can't open")}), kind="memory", search=[SECRET])
    assert manifest["search"]["results"][0]["total"] == 1
    with pytest.raises(DumpError, match="검색어 1 인코딩 실패"):
        dump(tmp_path, FakeApp(region), kind="memory", search=["ab\udc80cdefgh"])


def test_cancel_stops_a_running_search_and_leaves_the_app(tmp_path):
    import asyncio
    cancel = threading.Event()

    async def search(*_args):
        cancel.set()
        await asyncio.sleep(30)
    driver = FakeApp(REGIONS, answers={"search": search})
    with pytest.raises(DumpError, match="사용자 중단"):
        dump(tmp_path, driver, kind="memory", search=[SECRET], cancel=cancel)
    assert driver.calls_named("unload") and driver.calls_named("detach") and list((tmp_path / "ev" / "dump").iterdir()) == []


@pytest.mark.parametrize("busy", [2, 99], ids=["잠깐 잠김", "계속 잠김"])
def test_list_file_waits_for_another_program_to_let_go(tmp_path, monkeypatch, busy):
    """Windows 의 백신처럼 방금 쓴 목록 파일을 잠깐 잠그는 프로그램이 있어도 덤프가 실패로 끝나지 않는다. 풀리지 않으면 이유를 알린다."""
    store, real, asked, waited = DumpStore(tmp_path, "dex", package=PKG, max_bytes=1 << 20), os.replace, [], []
    store.write("dex/a.dex", b"dex")

    def locked(new, path):
        asked.append(Path(path).name)
        if len(asked) <= busy:
            raise PermissionError(errno.EACCES, "used by another process")
        real(new, path)

    monkeypatch.setattr(os, "replace", locked)
    monkeypatch.setattr(savefile, "os", SimpleNamespace(name="nt", replace=locked))
    monkeypatch.setattr(savefile, "time", SimpleNamespace(sleep=waited.append))
    if busy < len(savefile.REPLACE_DELAYS):
        assert store.finish()["error"] is None and waited == list(savefile.REPLACE_DELAYS[:busy])
        assert json.loads((store.path / "manifest.json").read_text(encoding="utf-8"))["files"]
    else:
        with pytest.raises(DumpError, match="덤프 목록 저장 실패"):
            store.finish()
        assert waited == list(savefile.REPLACE_DELAYS) and not list(store.path.glob("*.tmp"))


def test_finished_search_is_kept_when_the_next_step_fails(tmp_path):
    driver = FakeApp(REGIONS, fail_after=0, answers={"lost": frida_exc("InvalidOperationError", "gone")})
    _store, manifest, _said = dump(tmp_path, driver, kind="memory", search=[SECRET], save=True)
    assert manifest["error"].startswith("앱 프로세스 연결 끊김") and manifest["search"]["results"][0]["total"] == 2 and manifest["files"] == []


def test_unread_ranges_are_listed_as_not_collected(tmp_path):
    answer = {"ranges": 9, "bytes": 1, "hits": [{"addresses": [], "counts": [], "truncated": False}] * 2, "failed": [[hex(HEAP), PAGE]]}
    _s, manifest, _ = dump(tmp_path, FakeApp(REGIONS, answers={"search": answer}), kind="memory", search=["abcdef"])
    assert [(s["source"], s["size"]) for s in manifest["skipped"]] == [("memory", PAGE)]
    dex = {"dex": [], "compact": ["0x10"], "failed": [[hex(HEAP), PAGE], [hex(JAVA), PAGE]], "ranges": 9}
    _s, manifest, said = dump(tmp_path, FakeApp(REGIONS, answers={"dex": dex}), kind="dex")
    assert [s["source"] for s in manifest["skipped"]] == ["dex/0x10", "dex"] and any("읽지 못한 구간 2개" in line for line in said)


def test_other_processes_of_the_app_are_reported(tmp_path):
    processes = ("processes", [(12345, PKG), (222, f"{PKG}:push"), (223, f"{PKG}:webview"), (9, "com.example.app2:x")])
    _s, manifest, said = dump(tmp_path, FakeApp(REGIONS, steps=[processes]), kind="memory", search=["only-in-push"])
    assert [s["source"] for s in manifest["skipped"]] == [f"process/{PKG}:push", f"process/{PKG}:webview"] and any("--process" in line for line in said)
    aux = {**FakeApp()._info(), "name": f"{PKG}:push"}
    _s, manifest, _ = dump(tmp_path, FakeApp(REGIONS, steps=[processes], answers={"info": aux}), kind="dex", process="222")
    assert [s["source"] for s in manifest["skipped"]] == [f"process/{PKG}", f"process/{PKG}:webview"] and manifest["process"]["name"] == f"{PKG}:push"


def test_process_of_another_android_user_is_refused(tmp_path):
    with pytest.raises(DumpError, match="사용자 0 ≠ target.extra.user 10"):
        dump(tmp_path, FakeApp(REGIONS), kind="dex", target={"extra": {"user": 10}})
    work = {**FakeApp()._info(), "uid": 1010123}
    _s, manifest, _ = dump(tmp_path, FakeApp(REGIONS, answers={"info": work}), kind="dex", target={"extra": {"user": 10}})
    assert manifest["process"]["user"] == 10
    with pytest.raises(DumpError, match="target.extra.user 형식 오류"):
        dump(tmp_path, FakeApp(REGIONS), kind="dex", target={"extra": {"user": "abc"}})


def test_memory_limit_lists_what_was_left_out(tmp_path):
    big = [(HEAP, b"A" * (3 << 20), "rw-", "[heap]"), (HEAP + (8 << 20), b"B" * PAGE, "rw-", "[heap]")]
    _store, manifest, _said = dump(tmp_path, FakeApp(big), kind="memory", save=True, max_mb=1)
    assert [f["size"] for f in manifest["files"]] == [PAGE] and "용량 상한 1 MiB 초과" in manifest["skipped"][0]["reason"]


def test_process_exit_during_a_dump_keeps_what_was_saved(tmp_path):
    driver = FakeApp(REGIONS, fail_after=1, answers={"lost": frida_exc("InvalidOperationError", "script has been destroyed")})
    store, manifest, _said = dump(tmp_path, driver, kind="memory", save=True)
    assert manifest["error"].startswith("앱 프로세스 연결 끊김") and len(manifest["files"]) == 1


def test_region_names_are_classified():
    maps = "12c00000-12c40000 rw-p 00000000 00:00 0   [anon:dalvik-main space (region space)]\n7000-8000 rw-p 00000000 00:00 0\n9000-a000 r--p 0 fd:05 12 /data/app/base.apk"
    regions = memory.RegionMap(maps)
    assert [regions.at(a).kind for a in (0x12C00010, 0x7000, 0x7FFF, 0x8000, 0x9001)] == ["java", "anon", "anon", "anon", "file"]


# ---------------------------------------------------------------------------- DEX·모듈·Keychain 저장

def test_dex_dump_repairs_headers_and_stores_duplicates_once(tmp_path):
    one, two = make_dex(b"one", classes=3), make_dex(b"two")
    blob = one.ljust(0x400, b"\0") + wipe_dex(one).ljust(0x400, b"\0") + two.ljust(0x800, b"\0")
    found = [{"address": hex(HEAP + off), "size": len(d), "path": None, "protection": "r--"} for off, d in ((0, one), (0x400, one), (0x800, two))]
    driver = FakeApp([(HEAP, blob, "r--", "")], dex=found)
    store, manifest, said = dump(tmp_path, driver, kind="dex", deep=True)
    assert sorted((store.path / f["file"]).read_bytes() for f in manifest["files"]) == sorted([one, two])
    assert manifest["files"][0]["addresses"] == [hex(HEAP), hex(HEAP + 0x400)] and manifest["files"][0]["classes"] == 3
    excluded, deep = next(c[3] for c in driver.calls_named("rpc") if c[2] == "dex")
    assert "/system/" in excluded and deep is True
    dump(tmp_path, everything := FakeApp([], dex=[]), kind="dex", everything=True)
    assert next(c[3] for c in everything.calls_named("rpc") if c[2] == "dex") == ([], False)


def test_incomplete_dex_is_saved_with_a_note(tmp_path):
    """뒷부분을 읽을 수 없거나 크기를 추정한 DEX, 상한을 넘은 DEX 를 완전한 파일로 보이지 않는다."""
    data = make_dex(b"tail" * 20)
    cut = len(data) - 50
    base = {"address": hex(HEAP), "path": None, "protection": "r--"}
    app = FakeApp([(HEAP, data[:cut], "r--", "")], dex=[{**base, "size": len(data), "readable": cut}])
    store, manifest, said = dump(tmp_path, app, kind="dex")
    saved = (store.path / manifest["files"][0]["file"]).read_bytes()
    assert len(saved) == len(data) and saved[0x70:cut] == data[0x70:cut] and saved[cut:] == bytes(50) and manifest["files"][0]["missing_bytes"] == 50
    assert manifest["skipped"][0]["size"] == 50 and any("읽지 못한 50 bytes" in line for line in said)
    _s, manifest, said = dump(tmp_path, FakeApp([(HEAP, data, "r--", "")], dex=[{**base, "size": len(data), "estimated": True}]), kind="dex")
    assert manifest["files"][0]["size_estimated"] and "크기를 알 수 없는 DEX" in manifest["skipped"][0]["reason"] and any("크기 추정" in line for line in said)
    _s, manifest, said = dump(tmp_path, FakeApp([(HEAP, data, "r--", "")], dex=[{**base, "size": len(data), "unverified": True}]), kind="dex")
    assert manifest["files"][0]["unverified"] and "헤더와 내용이 맞지 않는 DEX" in manifest["skipped"][0]["reason"] and any("내용 불일치" in line for line in said)
    huge = [{**base, "size": 3 << 20}, {**base, "address": hex(HEAP + PAGE), "size": 500 << 20, "readable": PAGE}]
    _s, manifest, _ = dump(tmp_path, FakeApp([(HEAP, data, "r--", "")], dex=huge), kind="dex", max_mb=1)
    assert manifest["files"] == [] and ["상한 1 MiB" in manifest["skipped"][0]["reason"], "만 읽기 가능" in manifest["skipped"][1]["reason"]] == [True, True]


def test_one_bad_module_does_not_lose_the_others(tmp_path):
    modules = [{"name": f"lib{n}.so", "base": hex(HEAP + n * 0x100000), "size": PAGE if n != 3 else 2 << 20, "path": f"/data/app/x/lib{n}.so"} for n in range(4)]
    app = FakeApp([(HEAP + n * 0x100000, bytes([n + 1]) * PAGE, "r-x", "") for n in range(3)], modules=modules)
    app.broken = {HEAP + 0x100000}
    _s, manifest, said = dump(tmp_path, app, kind="module", max_mb=1, names=["lib*.so", "libcrypto_typo.so"])
    assert [f["source"] for f in manifest["files"]] == ["modules/lib0.so", "modules/lib2.so"] and manifest["error"] is None
    assert {s["source"] for s in manifest["skipped"]} == {"modules/lib1.so", "modules/lib3.so", "modules/libcrypto_typo.so"}
    assert any("libcrypto_typo.so: 적재된 모듈 중 일치하는 이름 없음" in line for line in said)


def test_android_modules_default_to_native_code_shipped_with_the_app(tmp_path):
    so = b"\x7fELF" + bytes(PAGE - 4)
    modules = [{"name": n, "base": hex(HEAP), "size": PAGE, "path": p} for n, p in (
        ("libapp.so", "/data/app/~~x/com.example.app/lib/arm64/libapp.so"), ("libc.so", "/apex/com.android.runtime/lib64/bionic/libc.so"),
        ("base.odex", "/data/app/~~x/com.example.app/oat/arm64/base.odex"))]
    region = [(HEAP, so, "r-x", "")]
    store, manifest, _ = dump(tmp_path, FakeApp(region, modules=modules), kind="module")
    assert [f["source"] for f in manifest["files"]] == ["modules/libapp.so"] and (store.path / manifest["files"][0]["file"]).read_bytes() == so
    _s, named, _ = dump(tmp_path, FakeApp(region, modules=modules), kind="module", names=["libc*"])
    assert [f["source"] for f in named["files"]] == ["modules/libc.so"]
    _s, none, said = dump(tmp_path, FakeApp(region, modules=modules), kind="module", names=["nope"])
    assert none["files"] == [] and any("nope: 적재된 모듈 중 일치하는 이름 없음" in s for s in said)


IOS = {"params": {"os": {"id": "ios"}, "access": "full"}}


def test_ios_module_is_saved_decrypted_and_bad_images_are_listed(tmp_path):
    plain = b"SECRETCODE" * 100
    disk, image = make_macho(plain)
    bundle = "/var/containers/Bundle/Application/X/App.app/"
    modules = [{"name": "App", "base": hex(HEAP), "size": len(image), "path": bundle + "App"},
               {"name": "Broken", "base": hex(HEAP + 0x100000), "size": PAGE, "path": bundle + "Frameworks/Broken"},
               {"name": "UIKit", "base": hex(HEAP), "size": PAGE, "path": "/System/Library/UIKit"}]
    driver = FakeApp([(HEAP, image, "r-x", ""), (HEAP + 0x100000, bytes(PAGE), "r--", "")], modules=modules,
                     files={bundle + "App": disk, bundle + "Frameworks/Broken": b"not a mach-o"}, steps=[("params", IOS["params"])])
    store, manifest, said = dump(tmp_path, driver, platform="ios", kind="module")
    saved = (store.path / manifest["files"][0]["file"]).read_bytes()
    assert len(manifest["files"]) == 1 and plain in saved and images.encrypted_range(saved).cryptid == 0
    assert manifest["skipped"][0]["source"] == "modules/Broken" and any("복호화본" in s for s in said)


def test_ios_module_selection_uses_the_outer_app_bundle():
    paths = {"Ext": "/b/App.app/PlugIns/Ext.appex/Ext", "Core": "/b/App.app/Frameworks/Core.framework/Core", "UIKit": "/System/UIKit"}
    modules = [{"name": n, "path": p} for n, p in paths.items()]
    assert [m["name"] for m in memory.app_modules(modules, "ios", paths["Ext"], [], False)] == ["Ext", "Core"]


def test_keychain_keeps_every_attribute(tmp_path):
    binary = {"base64": base64.b64encode(b"\xff\xfe").decode()}
    items = [{"svce": "svc tester@example.com", "acct": "a", "labl": "tester@example.com", "gena": binary, "icmt": "memo", "v_PersistentRef": {"base64": "AA=="}}]
    key = [{"atag": {"base64": base64.b64encode(b"com.app.signing.key").decode()}, "klbl": binary, "type": "73", "v_PersistentRef": {"base64": "AQ=="}}]
    groups = [{"secClass": c, "attributes": {"status": 0, "items": i}, "values": {"status": 0, "items": [{**i[0], "v_Data": binary}]}}
              for c, i in (("kSecClassGenericPassword", items), ("kSecClassKey", key))]
    store, manifest, said = dump(tmp_path, FakeApp(answers={"keychain": groups}, steps=[("params", IOS["params"])]), platform="ios", kind="keychain")
    password, signing = json.loads((store.path / "keychain.json").read_text(encoding="utf-8"))
    assert password["attributes"] == {"svce": items[0]["svce"], "acct": "a", "labl": "tester@example.com", "gena": binary, "icmt": "memo"}
    assert signing["tag"] == "com.app.signing.key" and signing["attributes"]["type"] == "73" and signing["value_base64"] is True
    assert "tester@example.com" in json.dumps(manifest) + "\n".join(said) and manifest["keychain"]["items"][1]["tag"] == "com.app.signing.key"


def test_keychain_values_are_raw_in_the_file_and_the_list(tmp_path):
    ref = {"base64": base64.b64encode(b"ref1").decode()}
    attributes = [{"svce": "login", "acct": "tester-account", "pdmn": "dk", "agrp": "T.x", "v_PersistentRef": ref},
                  {"svce": "bio", "acct": "b", "pdmn": "akpu", "v_PersistentRef": {"base64": "AA=="}}]
    values = [{**attributes[0], "v_Data": {"base64": base64.b64encode(SECRET.encode()).decode()}}]
    empty = {"status": -25300, "items": []}
    groups = [{"secClass": "kSecClassGenericPassword", "attributes": {"status": 0, "items": attributes}, "values": {"status": 0, "items": values}},
              {"secClass": "kSecClassKey", "attributes": {"status": -34018, "items": []}, "values": empty}]
    store, manifest, said = dump(tmp_path, FakeApp(answers={"keychain": groups}, steps=[("params", IOS["params"])]), platform="ios", kind="keychain")
    stored = json.loads((store.path / "keychain.json").read_text(encoding="utf-8"))
    assert stored[0]["value"] == SECRET and stored[0]["accessible"] == "Always" and stored[1]["value"] is None
    text = json.dumps(manifest, ensure_ascii=False) + "\n".join(said)
    assert SECRET in text and "tester-account" in text
    reasons = [s["reason"] for s in manifest["skipped"]]
    assert "키 속성 조회 실패 (OSStatus -34018)" in reasons and "사용자 인증이 필요한 항목 1개의 값" in reasons


def test_ios_files_cover_the_container_and_app_groups(tmp_path):
    entries = [{"path": "Documents", "type": "NSFileTypeDirectory", "size": 0, "protection": None},
               {"path": "Documents/a.db", "type": "NSFileTypeRegular", "size": 3, "protection": "NSFileProtectionNone"},
               {"path": "Library/gone", "type": "NSFileTypeRegular", "size": 3, "protection": None},
               {"path": "tmp/huge", "type": "NSFileTypeRegular", "size": 5 << 20, "protection": None}]
    driver = FakeApp(files={"/c/Documents/a.db": b"abc", "/g/Documents/a.db": b"xyz"}, steps=[("params", IOS["params"])],
                     answers={"ios_roots": [["container", "/c"], ["group/x", "/g"], ["group", None, "no class"]], "ios_walk": lambda _root: entries})
    store, manifest, _said = dump(tmp_path, driver, platform="ios", kind="files", max_mb=1)
    assert {f["source"]: (store.path / f["file"]).read_bytes() for f in manifest["files"]} == {"container/Documents/a.db": b"abc", "group/x/Documents/a.db": b"xyz"}
    assert manifest["files"][0]["protection"] == "NSFileProtectionNone" and len(manifest["skipped"]) == 5
    assert [s["size"] for s in manifest["skipped"] if s["source"].endswith("tmp/huge") and "용량 상한" in s["reason"]] == [5 << 20] * 2


def test_ios_files_that_end_early_or_cannot_be_listed_are_reported(tmp_path):
    entries = [{"path": "a", "type": "NSFileTypeRegular", "size": 100, "protection": None}, {"path": "l", "type": "NSFileTypeSymbolicLink", "size": 1, "protection": None, "target": "/x"},
               {"path": "locked", "type": "NSFileTypeDirectory", "size": 0, "protection": None, "error": "디렉터리 읽기 권한 없음"}]

    def walk(root):
        if root == "/g":
            raise RuntimeError("Error: 디렉터리 목록 조회 불가")
        return entries
    driver = FakeApp(files={"/c/a": b"0123456789"}, steps=[("params", IOS["params"])],
                     answers={"ios_roots": [["container", "/c"], ["group/x", "/g"]], "ios_walk": walk, "file_size": lambda _p: 100})
    _store, manifest, _said = dump(tmp_path, driver, platform="ios", kind="files")
    assert manifest["files"][0]["missing_bytes"] == 90 and manifest["roots"]["container"]["links"] == [{"source": "container/l", "target": "/x"}]
    assert [s["source"] for s in manifest["skipped"]] == ["container/a", "container/locked", "group/x"]


# ---------------------------------------------------------------------------- 디스크 공간 부족, 중간에 끝난 덤프

BIG = 40_000                            # 첫 파일은 들어가고 두 번째 파일은 들어가지 않는 크기


def full_disk_case(tmp_path: Path, kind: str) -> dict:
    """종류마다 저장할 것이 셋 있는 덤프. 두 번째에서 디스크가 찬다."""
    ats = [HEAP + n * 0x100000 for n in range(3)]
    if kind == "files":
        return {"adb": TarAdb(tmp_path, {"data/data": [(f"files/{n}", bytes([65 + n]) * BIG) for n in range(3)]})}
    if kind == "ios_files":
        entries = [{"path": str(n), "type": "NSFileTypeRegular", "size": BIG, "protection": None} for n in range(3)]
        return {"platform": "ios", "kind": "files", "driver": FakeApp(files={f"/c/{n}": b"x" * BIG for n in range(3)}, steps=[("params", IOS["params"])],
                                                                      answers={"ios_roots": [["container", "/c"]], "ios_walk": lambda _root: entries})}
    if kind == "memory":
        return {"driver": FakeApp([(at, b"password=Hunter2pass\0".ljust(BIG, b"\x01"), "rw-", "[heap]") for at in ats]), "save": True}
    if kind == "dex":
        dexes = [make_dex(bytes([97 + n]) * 100).ljust(BIG, b"\x01") for n in range(3)]
        return {"driver": FakeApp([(at, d, "r--", "") for at, d in zip(ats, dexes)], dex=[{"address": hex(at), "size": BIG, "path": None, "protection": "r--"} for at in ats])}
    if kind == "module":
        modules = [{"name": f"lib{n}.so", "base": hex(at), "size": BIG, "path": f"/data/app/x/lib{n}.so"} for n, at in enumerate(ats)]
        return {"driver": FakeApp([(at, b"\x01" * BIG, "r-x", "") for at in ats], modules=modules)}
    items = [{"svce": "login", "acct": "a", "icmt": "m" * 2 * BIG, "v_PersistentRef": {"base64": "AA=="}}]
    groups = [{"secClass": "kSecClassGenericPassword", "attributes": {"status": 0, "items": items},
               "values": {"status": 0, "items": [{**items[0], "v_Data": {"base64": base64.b64encode(SECRET.encode()).decode()}}]}}]
    return {"platform": "ios", "driver": FakeApp(answers={"keychain": groups}, steps=[("params", IOS["params"])])}


@pytest.mark.parametrize("kind", ["files", "ios_files", "memory", "dex", "module", "keychain"])
def test_full_disk_ends_every_kind_of_dump_as_failed(tmp_path, monkeypatch, kind):
    case = {"kind": kind, **full_disk_case(tmp_path, kind)}
    Disk(monkeypatch, tmp_path / "ev", BIG + BIG // 2)
    store, manifest, _said = dump(tmp_path, **case)
    assert manifest["error"].startswith("디스크 공간 부족 (저장할 크기 ") and "남은 공간" in manifest["error"] and str(store.path) in manifest["error"]
    assert [s["reason"] for s in manifest["skipped"]].count("디스크 공간 부족") == 1            # 되풀이하지 않고 처음에 멈춘다
    assert len(manifest["files"]) == (0 if kind == "keychain" else 1)
    assert sum((store.path / f["file"]).stat().st_size for f in manifest["files"]) == manifest["total_bytes"]
    on_disk = {p.relative_to(store.path).as_posix() for p in store.path.rglob("*") if p.is_file()}
    assert on_disk == {"manifest.json", *(f["file"] for f in manifest["files"])}
    if kind in ("files", "ios_files"):
        root = manifest["roots"]["data" if kind == "files" else "container"]
        assert (root["device_files"], root["saved"]) == (3, 1)
    if kind == "files":
        assert {"source": "data", "reason": "중단 전에 받지 못한 파일 1개"} in manifest["skipped"]
    if kind == "memory":
        assert manifest["memory"]["sensitive"][0]["count"] == 1 and manifest["memory"]["complete"] is False
    if kind == "dex":
        assert manifest["dex"]["found"] == 3
    if kind == "keychain":
        assert manifest["keychain"]["items"][0]["value"] == SECRET                              # 파일로는 못 남겨도 목록에는 있다


def secrets_in(manifest: dict) -> list[str]:
    return [h["text"] for h in manifest["memory"]["sensitive"]]


HEAPS = [(HEAP + n * 0x100000, f"password=Hunter{n}pass".encode().ljust(PAGE, b"\0"), "rw-", "[heap]") for n in range(3)]


def test_values_found_before_the_app_went_away_stay_in_the_list(tmp_path):
    app = FakeApp(HEAPS, fail_after=2, answers={"lost": frida_exc("InvalidOperationError", "script has been destroyed")})
    _store, manifest, _said = dump(tmp_path, app, kind="memory", save=True)
    assert manifest["error"].startswith("앱 프로세스 연결 끊김") and len(manifest["files"]) == 2
    assert manifest["memory"]["complete"] is False and manifest["memory"]["sensitive_total"] == 2 and ["Hunter0pass" in s or "Hunter1pass" in s for s in secrets_in(manifest)] == [True, True]
    assert dump(tmp_path, FakeApp(HEAPS), kind="memory", save=True)[1]["memory"]["complete"] is True


def test_values_found_before_a_cancel_stay_in_the_list(tmp_path):
    cancel = threading.Event()

    class App(FakeApp):
        def _read(self, address, size):
            if self.reads == 2:
                cancel.set()
            return super()._read(address, size)
    _store, manifest, _said = dump(tmp_path, App(HEAPS), kind="memory", save=True, cancel=cancel)
    assert manifest["error"] == "사용자 중단" and manifest["memory"]["sensitive_total"] == len(manifest["files"]) == 2


def test_cancel_is_noticed_while_a_large_region_is_searched(tmp_path, monkeypatch):
    """문자열이 많은 구역의 검색은 수십 초 걸린다. 검색을 나누어 하고 사이마다 중단 요청을 본다."""
    monkeypatch.setattr(memory, "SCAN_BATCH", 1000)
    cancel, scans = threading.Event(), []
    real = memory.scan_sensitive

    def scan(text, **options):
        scans.append(len(text))
        if len(scans) == 3:
            cancel.set()
        return real(text, **options)
    monkeypatch.setattr(memory, "scan_sensitive", scan)
    text = b"\0".join(b"password=Hunter%dpass" % n for n in range(20_000))
    _store, manifest, _said = dump(tmp_path, FakeApp([(HEAP, text, "rw-", "[heap]")]), kind="memory", save=True, cancel=cancel)
    assert manifest["error"] == "사용자 중단" and len(scans) == 3 and max(scans) < 1100 and len(manifest["files"]) == 1
    assert manifest["memory"]["sensitive_total"] > 100 and any("Hunter0pass" in s for s in secrets_in(manifest))


def test_ctrl_c_is_noticed_while_a_large_region_is_searched(tmp_path, monkeypatch):
    """asyncio.run 은 Ctrl-C 를 작업 취소로 바꾼다: 검색 사이에 이벤트 루프로 돌아가야 취소가 전달된다."""
    import signal
    monkeypatch.setattr(memory, "SCAN_BATCH", 1000)
    scans, said = [], []
    real = memory.scan_sensitive

    def scan(text, **options):
        scans.append(len(text))
        if len(scans) == 3:
            signal.raise_signal(signal.SIGINT)
        return real(text, **options)
    monkeypatch.setattr(memory, "scan_sensitive", scan)
    text = b"\0".join(b"password=Hunter%dpass" % n for n in range(20_000))
    with pytest.raises(KeyboardInterrupt):
        run_dump(project(), DumpOptions(kind="memory", save=True), str(tmp_path / "ev"), said.append, driver=FakeApp([(HEAP, text, "rw-", "[heap]")]))
    folder = next((tmp_path / "ev" / "dump").iterdir())
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    assert len(scans) < 10 and manifest["error"] == "사용자 중단" and manifest["memory"]["sensitive_total"] > 100 and said[-1] == f"중단 전까지 저장한 결과: {folder}"


def test_a_killed_memory_dump_leaves_the_files_and_the_values_found(tmp_path):
    """강제 종료(프로세스 끝냄)에는 정리할 기회가 없다: 구역마다 저장한 목록이 남는다."""
    script = """
import os, sys
sys.path.insert(0, sys.argv[1])
from tests.test_dump import HEAPS, FakeApp, project
from xraygun.dump.runner import DumpOptions, run_dump
from xraygun.dump import store
store.SAVE_SHARE = 0
class App(FakeApp):
    def _read(self, address, size):
        if self.reads == 2:
            os._exit(9)
        return super()._read(address, size)
run_dump(project(), DumpOptions(kind="memory", save=True), sys.argv[2], print, driver=App(HEAPS))
"""
    done = subprocess.run([sys.executable, "-c", script, str(ROOT), str(tmp_path / "ev")], capture_output=True, timeout=60)
    assert done.returncode == 9, done.stderr.decode("utf-8", "replace")
    folder = next((tmp_path / "ev" / "dump").iterdir())
    partial = json.loads((folder / store_module.PARTIAL).read_text(encoding="utf-8"))
    assert not (folder / "manifest.json").exists() and len(partial["files"]) == partial["memory"]["sensitive_total"] == 2 and partial["finished"] is None


def test_searching_in_batches_finds_what_one_search_finds(monkeypatch):
    lines = [f"row {n} text" if n % 7 else f"password=Hunter{n}pass" for n in range(400)]
    for at in range(20, 400, 40):                                   # 여러 줄로 나눠 적은 문장은 값과 컬럼 이름이 다른 줄에 있다
        lines[at:at + 3] = ["INSERT INTO users (id, password)", "VALUES", f"({at}, 'Winter{at}pass')"]
    data = "\0".join(lines).encode()
    whole = memory.sensitive_strings(data)
    assert sum("Winter" in line for line in whole) == 10 and sum("Hunter" in line for line in whole) > 50
    for size in (200, 777, 1500, 5000):
        monkeypatch.setattr(memory, "SCAN_BATCH", size)
        assert memory.sensitive_strings(data) == whole, size
        assert len(list(memory.scan_strings(data))) >= len(data) // (size + memory.SQL_MAX), size


# ---------------------------------------------------------------------------- 연결·옵션·CLI

@pytest.mark.parametrize("steps, target, fragment", [
    ([("apps", [])], {}, "대상 앱 미실행"),
    ([("apps", None)], {}, "대상 앱 미설치"),
    ([("params", {"os": {"id": "ios"}, "access": "full"})], {}, "대상 플랫폼 불일치"),
    ([("attach", frida_exc("ProcessNotRespondingError", "timed out"))], {}, "앱 프로세스 무응답"),
    ([("device", frida_exc("ServerNotRunningError", "x"))], {"device": "S1"}, "frida-server 연결 실패"),
    ([("load", "dump", frida_exc("TransportError", "closed"))], {}, "frida 연결 끊김"),
])
def test_connection_problems_are_explained_and_leave_no_directory(tmp_path, steps, target, fragment):
    driver = FakeApp(REGIONS, steps=steps)
    with pytest.raises(DumpError, match=fragment):
        dump(tmp_path, driver, target=target, kind="dex")
    assert list((tmp_path / "ev" / "dump").iterdir()) == []
    if any(c[0] == "attach" for c in driver.calls) and steps[0][0] == "load":
        assert driver.calls_named("detach")


def test_process_option_attaches_to_the_given_pid(tmp_path):
    driver = FakeApp(REGIONS)
    dump(tmp_path, driver, kind="dex", process="4321")
    assert driver.calls_named("attach")[0][-1] == 4321 or 4321 in driver.calls_named("attach")[0]


@pytest.mark.parametrize("platform, options, fragment", [
    ("ios", {"kind": "dex"}, "Android 전용"), ("android", {"kind": "keychain"}, "iOS 전용"),
    ("android", {"kind": "memory"}, "검색어 또는 저장 지정 필요"), ("android", {"kind": "memory", "patterns": ["3"]}, "바이트 패턴 형식 오류"),
    ("android", {"kind": "memory", "patterns": ["?? ??"]}, "바이트 패턴 형식 오류"), ("android", {"kind": "memory", "search": [""]}, "빈 검색어"),
    ("android", {"kind": "dex", "max_mb": 0}, "--max-mb"),
])
def test_option_errors_come_before_any_device_access(tmp_path, platform, options, fragment):
    driver = FakeApp(REGIONS)
    with pytest.raises(DumpError, match=re.escape(fragment)):
        dump(tmp_path, driver, platform=platform, **options)
    assert driver.calls == [] and not (tmp_path / "ev").exists()


def cli_project(tmp_path: Path, **target) -> str:
    fields = {"platform": "android", "package": PKG, **target}
    path = tmp_path / "xraygun.yaml"
    path.write_text("name: t\ntarget:\n" + "".join(f"  {k}: {v}\n" for k, v in fields.items()), encoding="utf-8")
    return str(path)


def test_cli_dump_prints_results_and_the_warning(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("xraygun.dump.session.RealFridaDriver", lambda: FakeApp(REGIONS))
    path = cli_project(tmp_path)
    assert cli.main(["dump", "memory", "-p", path, "--search", SECRET, "--save"]) == 0
    out = capsys.readouterr()
    assert f"검색어 1 ({SECRET}, " in out.out and "저장: 파일 2개" in out.out and RAW_VALUES_WARNING in out.err
    assert cli.main(["dump", "memory", "-p", path, "--search", SECRET, "--json"]) == 0
    out = capsys.readouterr()
    data = json.loads(out.out)
    assert data["schema"] == "xraygun.dump/1" and Path(data["path"]).is_dir() and Path(data["path"]).is_relative_to(tmp_path) and RAW_VALUES_WARNING in out.err


def test_cli_dump_errors(tmp_path, monkeypatch, capsys):
    assert cli.main(["dump"]) == 1 and "dump 하위 명령 필요" in capsys.readouterr().err
    from xraygun.cli import IO, _print_dump
    _print_dump(IO(), tmp_path, {"files": [], "total_bytes": 0, "skipped": [{"source": "data/x\n저장: 파일 999개", "reason": "r"}]})
    assert "\n저장: 파일 999개" not in "".join(capsys.readouterr())
    assert cli.main(["dump", "keychain", "-p", cli_project(tmp_path)]) == 1 and "iOS 전용" in capsys.readouterr().err
    assert cli.main(["dump", "files", "-p", cli_project(tmp_path, device="demo")]) == 1 and "시뮬레이션 프로젝트는 덤프 미지원" in capsys.readouterr().err
    lost = {"lost": frida_exc("InvalidOperationError", "gone")}
    monkeypatch.setattr("xraygun.dump.session.RealFridaDriver", lambda: FakeApp(REGIONS, fail_after=1, answers=lost))
    assert cli.main(["dump", "memory", "-p", cli_project(tmp_path), "--save"]) == 1
    out = capsys.readouterr()
    assert "앱 프로세스 연결 끊김" in out.err and "저장: 파일 1개" in out.out


@pytest.mark.parametrize("as_json", [False, True])
def test_cli_dump_stopped_with_ctrl_c_shows_what_was_found(tmp_path, monkeypatch, capsys, as_json):
    import signal

    class App(FakeApp):
        def _read(self, address, size):
            if self.reads == 2:
                signal.raise_signal(signal.SIGINT)
            return super()._read(address, size)
    monkeypatch.setattr("xraygun.dump.session.RealFridaDriver", lambda: App(HEAPS))
    path = cli_project(tmp_path)
    assert cli.main(["dump", "memory", "-p", path, "--save", *(["--json"] if as_json else [])]) == 130
    out = capsys.readouterr()
    assert "Hunter0pass" in out.out and "사용자 중단" in out.err and RAW_VALUES_WARNING in out.err
    if as_json:
        manifest = json.loads(out.out)
        assert manifest["error"] == "사용자 중단" and manifest["memory"]["complete"] is False and Path(manifest["path"]).is_dir()


def test_cli_dump_on_a_full_disk_fails_and_shows_what_was_found(tmp_path, monkeypatch, capsys):
    heaps = full_disk_case(tmp_path, "memory")["driver"]
    monkeypatch.setattr("xraygun.dump.session.RealFridaDriver", lambda: heaps)
    path = cli_project(tmp_path)
    evidence = Path(cli._evidence_dir(cli._load_cfg(SimpleNamespace(project=path, demo=None))))
    Disk(monkeypatch, evidence, BIG + BIG // 2)
    assert cli.main(["dump", "memory", "-p", path, "--save"]) == 1
    out = capsys.readouterr()
    assert "오류: 디스크 공간 부족 (저장할 크기 " in out.err and "(저장한 파일은 유지)" in out.err and "저장: 파일 1개" in out.out
    assert "중간에 끝나기 전까지 찾은 값" in out.out and "Hunter2pass" in out.out
    assert cli.main(["dump", "-p", path]) == 0 and re.search(r"최근 \d\d:\d\d:\d\d 실패, 파일 1개.*디스크\s+공간\s+부족", capsys.readouterr().out, re.S)


def test_cli_dump_that_saved_no_file_does_not_say_files_are_kept(tmp_path, monkeypatch, capsys):
    """검색을 마친 뒤 저장할 디스크가 없는 덤프: 검색 결과만 남고 저장한 파일은 없다."""
    monkeypatch.setattr("xraygun.dump.session.RealFridaDriver", lambda: FakeApp([(HEAP, SECRET.encode().ljust(BIG, b"\x01"), "rw-", "[heap]")]))
    path = cli_project(tmp_path)
    Disk(monkeypatch, Path(cli._evidence_dir(cli._load_cfg(SimpleNamespace(project=path, demo=None)))), BIG // 2)
    assert cli.main(["dump", "memory", "-p", path, "--search", SECRET, "--save"]) == 1
    out = capsys.readouterr()
    assert "오류: 디스크 공간 부족" in out.err and "저장한 파일은 유지" not in out.err and "저장: 파일 0개" in out.out


# ---------------------------------------------------------------------------- 실제 Frida (이 PC 의 프로세스)

def _real_target() -> list[str]:
    return ["/bin/sleep", "60"] if os.path.exists("/bin/sleep") else [getattr(sys, "_base_executable", sys.executable), "-c", "import time; time.sleep(60)"]


@pytest.fixture
def local_app():
    """agent.js 를 실제 프로세스에 적재해 시험한다. frida 를 쓸 수 없는 환경에서는 건너뜀."""
    frida = pytest.importorskip("frida")
    if os.environ.get("XRAYGUN_SKIP_REAL_FRIDA") == "1":
        pytest.skip("XRAYGUN_SKIP_REAL_FRIDA=1")
    proc = subprocess.Popen(_real_target(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        try:
            session = frida.attach(proc.pid)
        except Exception as e:  # noqa: BLE001
            pytest.skip(f"실제 frida 주입 불가: {e}")
        script = session.create_script("""
const alloc = Process.platform === 'windows'
  ? new NativeFunction(Process.getModuleByName('kernel32.dll').getExportByName('VirtualAlloc'), 'pointer', ['pointer', 'size_t', 'uint32', 'uint32'])
  : new NativeFunction(Module.getGlobalExportByName('mmap'), 'pointer', ['pointer', 'size_t', 'int', 'int', 'int', 'int64']);
rpc.exports = { put(size, data) {
  const at = Process.platform === 'windows' ? alloc(NULL, size, 0x3000, 4) : alloc(NULL, size, 3, 0x22, -1, int64(0));
  at.add(4096).writeByteArray(data); return at.toString(); },
  fill(size, seed) {                          // 페이지마다 다른 내용 (페이지 번호 + seed)
    const at = Process.platform === 'windows' ? alloc(NULL, size, 0x3000, 4) : alloc(NULL, size, 3, 0x22, -1, int64(0));
    for (let i = 0; seed && i < size; i += Process.pageSize) at.add(i).writeU32(seed + i / Process.pageSize);
    return at.toString(); },
  write(at, data) { ptr(at).writeByteArray(data); },
  protect(at, size, access) { return Memory.protect(ptr(at), size, access); } };""")
        script.load()
        yield SimpleNamespace(pid=proc.pid, put=lambda data: int(script.exports_sync.put(1 << 20, list(data)), 16) + 4096,
                              fill=lambda size, seed=0: int(script.exports_sync.fill(size, seed), 16), write=lambda at, data: script.exports_sync.write(hex(at), list(data)),
                              protect=lambda at, size, access: script.exports_sync.protect(hex(at), size, access))
        session.detach()
    finally:
        proc.kill()
        proc.wait()


def local_driver():
    from xraygun.hooks.driver import RealFridaDriver

    class Local(RealFridaDriver):
        async def get_usb_device(self, timeout):
            return await self._aio.get_local_device()

        async def enumerate_devices(self):
            return []

        async def query_system_parameters(self, dev):
            return {}
    return Local()


def test_agent_reads_searches_and_finds_wiped_dex_in_a_real_process(tmp_path, local_app):
    pid, put = str(local_app.pid), local_app.put
    dex, needle = make_dex(b"real process"), "xraygun-dump-needle-" + os.urandom(8).hex()
    dex_at = put(wipe_dex(dex))
    needle_at = put(needle.encode())
    _s, manifest, _ = dump(tmp_path, local_driver(), kind="memory", process=pid, search=[needle, "xraygun-absent-" + os.urandom(8).hex()])
    first, _wide, absent, _absent_wide = manifest["search"]["results"]
    assert hex(needle_at) in {a["address"] for a in first["addresses"]} and absent["total"] == 0
    _s, plain, _ = dump(tmp_path, local_driver(), kind="dex", process=pid)
    assert hex(dex_at) not in {a for f in plain["files"] for a in f["addresses"]}
    store, deep, _ = dump(tmp_path, local_driver(), kind="dex", process=pid, deep=True)
    found = [f for f in deep["files"] if hex(dex_at) in f["addresses"]]
    assert found and (store.path / found[0]["file"]).read_bytes() == dex


def test_real_process_read_marks_only_the_unreadable_pages(local_app):
    """읽기 한 번의 가운데에 접근할 수 없는 페이지가 있어도 나머지는 그대로 읽고, 여러 번에 나누어 읽어도 순서가 맞다."""
    import asyncio
    size = READ_CHUNK + 40 * PAGE
    at = local_app.fill(size, seed=1000)
    assert local_app.protect(at + 20 * PAGE, 4 * PAGE, "---")

    async def read():
        async with AppProcess(Target(platform="android", package=PKG), HooksConfig(enabled=False), process=str(local_app.pid), driver=local_driver()) as app:
            return await app.read(at, size)
    data, missing = asyncio.run(read())
    numbers = [struct.unpack_from("<I", data, n * PAGE)[0] for n in range(size // PAGE)]
    assert missing == 4 * PAGE and numbers == [0 if 20 <= n < 24 else 1000 + n for n in range(size // PAGE)]


def test_real_process_search_covers_window_and_range_borders(tmp_path, local_app):
    """창(256 KiB)과 메모리 구간의 경계에 걸친 값도 한 번씩 세고, 흔한 값은 상한에서 멈춘다."""
    needle = b"xraygun-border-" + os.urandom(6).hex().encode()
    step = 256 * 1024
    at = local_app.fill(4 * step)
    places = [0, step - 9, 2 * step, 3 * step - 9, 4 * step - len(needle)]
    for offset in places:
        local_app.write(at + offset, needle)
    assert local_app.protect(at + 3 * step, step, "r--")           # 3 * step 에서 구간이 나뉜다
    _s, manifest, _ = dump(tmp_path, local_driver(), kind="memory", process=str(local_app.pid), search=[needle.decode()])
    found = [int(a["address"], 16) for a in manifest["search"]["results"][0]["addresses"]]
    assert [f - at for f in found if at <= f < at + 4 * step] == places
    local_app.fill(8 << 20)
    _s, manifest, _ = dump(tmp_path, local_driver(), kind="memory", process=str(local_app.pid), patterns=["00 00"])
    assert manifest["search"]["results"][0]["truncated"] and manifest["search"]["results"][0]["total"] == memory.MATCH_LIMIT


def test_real_process_search_finds_overlapping_and_long_values(tmp_path, local_app, monkeypatch):
    """자기 자신과 겹치는 값(중첩된 DER 등)과 메모리 구간보다 긴 값."""
    step, block = 256 * 1024, os.urandom(6)
    at = local_app.fill(2 * step)
    der = b"\x30\x82" + block[:2] + b"\x30\x82" + block[2:4] + b"\x30\x82" + block[4:]
    local_app.write(at + 0x100, der)
    local_app.write(at + step - 13, block * 4)                       # 창의 경계에도 걸친다
    long_value = os.urandom(9000)
    pages = local_app.fill(8 * PAGE)
    local_app.write(pages + 100, long_value)
    assert all(local_app.protect(pages + n * PAGE, PAGE, "r--") for n in (1, 3, 5))        # 페이지마다 다른 구간
    patterns = ["30 82 ?? ?? 30 82 " + block[2:4].hex(" ") + " 30", (block * 2).hex(" "), long_value.hex(" "), "30 82 " + block[:2].hex(" ") + " 3? 82 ?? ?? 30"]
    _s, manifest, _ = dump(tmp_path, local_driver(), kind="memory", process=str(local_app.pid), patterns=patterns)
    found = [[int(a["address"], 16) for a in r["addresses"]] for r in manifest["search"]["results"]]
    assert found == [[at + 0x100], [at + step - 13 + n for n in (0, 6, 12)], [pages + 100], [at + 0x100]]
    monkeypatch.setattr(memory, "ADDRESS_LIMIT", memory.MATCH_LIMIT)     # 프로세스의 다른 일치에 밀려나지 않게 주소를 모두 받는다
    _s, manifest, _ = dump(tmp_path, local_driver(), kind="memory", process=str(local_app.pid), patterns=["30 82 ?? ?? 30"])
    nested = [int(a["address"], 16) - at for a in manifest["search"]["results"][0]["addresses"]]
    assert [n for n in nested if 0x100 <= n < 0x100 + len(der)] == [0x100, 0x104]


def test_real_process_dex_with_damaged_headers(tmp_path, local_app):
    """크기 값이 바뀐 DEX, 앞부분만 남은 조각, 매직이 지워지고 뒷부분을 읽을 수 없는 DEX, 지워진 헤더가 두 구간에 걸친 DEX."""
    def dex() -> bytes:
        return make_dex(os.urandom(50).hex().encode())
    small, large, piece, cut, across = dex(), dex(), dex(), dex(), dex()
    ats = {}
    for name, data, size in (("small", small, 0x70), ("large", large, 0xFFFFFFFF)):
        ats[name] = local_app.fill(PAGE)
        local_app.write(ats[name], data[:0x20] + struct.pack("<I", size) + data[0x24:])
    shuffled = bytearray(dex())                                       # map_list 항목의 순서가 어긋남: 우연히 비슷한 데이터이거나 변조된 파일
    items = struct.unpack_from("<I", shuffled, 0x34)[0] + 4
    struct.pack_into("<I", shuffled, items + 2 * 12 + 8, 0x70)
    ats["shuffled"] = local_app.fill(PAGE)
    local_app.write(ats["shuffled"], bytes(shuffled))
    ats["piece"] = local_app.fill(PAGE)
    local_app.write(ats["piece"], piece[:0x90] + b"\xcc" * 0x200)
    for name, data, inside, access in (("cut", bytes(8) + cut[8:], 0x90, "---"), ("across", wipe_dex(across), 0x30, "r--")):
        ats[name] = local_app.fill(2 * PAGE) + PAGE - inside
        local_app.write(ats[name], data)
        assert local_app.protect(ats[name] + inside, PAGE, access)
    store, manifest, _ = dump(tmp_path, local_driver(), kind="dex", process=str(local_app.pid), deep=True)
    files = {a: f for f in manifest["files"] for a in f["addresses"]}
    notes = {s["source"]: s["reason"] for s in manifest["skipped"]}
    for name, data in (("small", small), ("large", large), ("across", across)):
        entry = files[hex(ats[name])]
        assert (store.path / entry["file"]).read_bytes() == data and not entry["unverified"] and entry["source"] not in notes, name
    assert files[hex(ats["small"])]["repaired"] == ["file_size"]
    assert files[hex(ats["shuffled"])]["unverified"] and files[hex(ats["shuffled"])]["size"] == len(shuffled)
    entry = files[hex(ats["piece"])]
    assert entry["unverified"] and entry["size"] == len(piece) and "일부만 남은 조각" in notes[entry["source"]]
    entry = files[hex(ats["cut"])]
    assert entry["size"] == len(cut) and entry["missing_bytes"] == len(cut) - 0x90 and "읽기 실패" in notes[entry["source"]]


def test_real_process_finds_split_cut_and_container_dex(tmp_path, local_app):
    """두 구간에 걸친 DEX, 끝을 읽을 수 없는 DEX, v041 컨테이너, map_list 가 끝이 아닌 DEX."""
    whole = make_dex(os.urandom(100).hex()[:100].encode())
    split_at, cut_at = local_app.fill(4 * PAGE), local_app.fill(4 * PAGE)
    big = bytearray(3 * PAGE)
    big[:len(whole)] = whole
    struct.pack_into("<I", big, 0x20, len(big))
    big[-8:] = b"DEX-TAIL"
    for at in (split_at, cut_at):
        local_app.write(at, bytes(big[:0x70]) + at.to_bytes(8, "little") + bytes(big[0x78:]))
    assert local_app.protect(split_at + PAGE, PAGE, "r--") and local_app.protect(cut_at + 2 * PAGE, PAGE, "---")
    container_at = local_app.put(make_container())
    struct.pack_into("<I", big, 0x20, 200 << 20)                    # 크기 값이 망가진 DEX: 200 MiB 를 0 으로 채우지 않고 map_list 의 끝까지 저장
    broken_at = local_app.put(bytes(big[:PAGE]))
    early = bytearray(wipe_dex(whole).ljust(PAGE, b"\0"))          # map_list 뒤에 다른 항목이 있음
    map_off = struct.unpack_from("<I", early, 0x34)[0]
    count = struct.unpack_from("<I", early, map_off)[0]
    struct.pack_into("<I", early, map_off, count + 1)
    struct.pack_into("<HHII", early, map_off + 4 + 12 * count, 0x2001, 0, 1, 0x800)
    early_at = local_app.fill(2 * PAGE)
    local_app.write(early_at, bytes(early))
    store, manifest, _ = dump(tmp_path, local_driver(), kind="dex", process=str(local_app.pid), deep=True)
    files = {a: f for f in manifest["files"] for a in f["addresses"]}
    assert files[hex(split_at)]["size"] == len(big) and files[hex(split_at)]["missing_bytes"] == 0
    assert (store.path / files[hex(split_at)]["file"]).read_bytes().endswith(b"DEX-TAIL")
    assert files[hex(cut_at)]["size"] == len(big) and files[hex(cut_at)]["missing_bytes"] == PAGE
    assert (store.path / files[hex(container_at)]["file"]).read_bytes() == make_container() and hex(container_at + 0x1000) not in files
    assert files[hex(broken_at)]["size"] == len(whole) and files[hex(broken_at)]["missing_bytes"] == 0 and "file_size" in files[hex(broken_at)]["repaired"]
    assert files[hex(early_at)]["size_estimated"] and files[hex(early_at)]["size"] >= 2 * PAGE


NODE_AGENT = """
const vm = require('vm'), fs = require('fs');
class P { constructor(v) { this.v = BigInt(v); } add(n) { return new P(this.v + BigInt(n instanceof P ? n.v : n)); }
  sub(n) { return new P(this.v - BigInt(n instanceof P ? n.v : n)); } compare(o) { return this.v < o.v ? -1 : this.v > o.v ? 1 : 0; }
  equals(o) { return this.v === o.v; } toUInt32() { return Number(this.v & 0xffffffffn); } toString() { return '0x' + this.v.toString(16); } }
const step = 256 * 1024;
const ranges = [{ base: new P(0x100000), size: 4 * step }, { base: new P(0x100000 + 4 * step), size: 4096 }, { base: new P(0x90000000), size: 4096 }];
const bad = new Set([0x100000 + step, 0x100000 + 2 * step, 0x90000000]);
const context = { rpc: {}, ptr: v => new P(v), NULL: new P(0), Process: { pageSize: 4096, enumerateRanges: () => ranges },
  Memory: { scanSync(at) { if (bad.has(Number(at.v))) throw new Error('access violation'); return []; } } };
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), context);
console.log(JSON.stringify([context.rpc.exports.search(['41 42'], 5, 10).failed, context.rpc.exports.dex([], true).failed]));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node 없음")
def test_agent_lists_the_parts_it_could_not_scan():
    agent = ROOT / "xraygun" / "dump" / "agent.js"
    out = subprocess.run(["node", "-e", NODE_AGENT, str(agent)], capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert out.returncode == 0, out.stderr
    step = 256 * 1024
    expected = [[hex(0x100000 + step), 2 * step], [hex(0x90000000), 4096]]
    assert json.loads(out.stdout) == [expected, expected]
