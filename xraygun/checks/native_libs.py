"""네이티브 라이브러리 보호 기능 플러그인: apk.native_libs.

대상은 target.apk 와 함께 추출한 split APK(split_*.apk), 소스 트리의 .so 이다. 라이브러리마다 ELF 헤더·동적 섹션만 읽어 위치 독립(ET_DYN),
RELRO, 스택 카나리 심볼, NX 스택을 증적에 적는다. readelf 로 보는 값과 같으며, 값이 모두 적용이어도 FORTIFY·CFI 와 정적으로 링크한 코드는
알 수 없으므로 라이브러리가 있으면 확인필요이다. APK 에 라이브러리가 없으면 점검할 대상이 없다는 보조 근거로만 쓴다: App Bundle 의 base 에는
lib/ 가 없고 실행 중 내려받는 라이브러리는 APK 에 없다. split 을 확보하지 못했거나 APK 없이 소스 트리만 있으면 확인필요이다.
"""
from __future__ import annotations

import os
import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from .android_manifest import ManifestInfo, load_manifest
from .base import CheckContext, register, review, skipped, supported
from .code_scope import _ABI_ORDER, NATIVE_LIBRARY_BYTES, NATIVE_TOTAL_BYTES, _company, _is_third_party_library, app_prefixes
from .sca import ZIP_READ_ERRORS, read_zip_entry
from .source_grep import EXCLUDE_DIRS

MAX_LINES = 60                        # 증적에 표시하는 라이브러리 묶음 수
MAX_MAGIC_ENTRIES = 3000              # 확장자가 .so 가 아닌 에셋의 ELF 머리 값을 확인하는 엔트리 수
MAX_DYNAMIC_BYTES = 256 * 1024         # 동적 섹션에서 읽는 크기
ELF_MAGIC = b"\x7fELF"
# libx.so 와 뒤에 버전·압축·암호화 확장자가 붙은 파일. 라이브러리 옆에 두는 해시·서명·설명 파일은 제외
_LIBRARY_NAME_RX = re.compile(r"\.so(?:\.(?!(?:sha\d*|md5|crc|sig|asc|json|txt|xml|properties|version|map|sym)$)[^/]*)?$", re.IGNORECASE)

ET_EXEC, ET_DYN = 2, 3
PT_LOAD, PT_DYNAMIC, PT_GNU_STACK, PT_GNU_RELRO = 1, 2, 0x6474E551, 0x6474E552
DT_STRTAB, DT_STRSZ, DT_TEXTREL, DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1 = 5, 10, 22, 24, 30, 0x6FFFFFFB
DF_TEXTREL, DF_BIND_NOW, DF_1_NOW, PF_X = 4, 8, 1, 1


class ElfError(ValueError):
    """ELF 로 해석할 수 없는 파일."""


@dataclass
class ElfInfo:
    """공유 라이브러리 하나의 보호 기능. 헤더가 없어 알 수 없는 값은 None."""

    pic: bool                          # ET_DYN (위치 독립, ASLR 대상)
    relro: str                         # full | partial | none
    canary: bool | None                # 동적 심볼 이름에 __stack_chk_fail 이 있는지 (동적 섹션이 없으면 None)
    nx: bool | None                    # PT_GNU_STACK 의 실행 권한 없음 (헤더가 없으면 None)
    textrel: bool                      # 코드 영역을 고쳐 쓰는 재배치

    def text(self) -> str:
        return ", ".join([
            "PIC(ET_DYN)" if self.pic else "PIC 미적용(ET_EXEC)",
            {"full": "RELRO 전체", "partial": "RELRO 부분(BIND_NOW 없음)", "none": "RELRO 없음"}[self.relro],
            "스택 카나리 심볼 " + {True: "있음", False: "없음", None: "미확인"}[self.canary],
            {True: "NX 스택", False: "실행 가능 스택", None: "NX 헤더 없음"}[self.nx],
            *(["텍스트 재배치 있음"] if self.textrel else []),
        ])

    def gaps(self) -> list[str]:
        return [name for name, missing in (("PIC", not self.pic), ("RELRO", self.relro != "full"), ("스택 카나리", not self.canary),
                                           ("NX", not self.nx), ("텍스트 재배치", self.textrel)) if missing]


def parse_elf(data: bytes) -> ElfInfo:
    """ELF 헤더, 프로그램 헤더, 동적 섹션에서 보호 기능을 읽는다. 섹션 헤더는 제거된 파일이 있어 쓰지 않는다. 형식이 맞지 않으면 ElfError."""
    if len(data) < 52 or data[:4] != ELF_MAGIC or data[4] not in (1, 2) or data[5] not in (1, 2):
        raise ElfError("ELF 형식 아님")
    wide, order = data[4] == 2, "<" if data[5] == 1 else ">"
    try:
        e_type = struct.unpack_from(order + "H", data, 16)[0]
        phoff = struct.unpack_from(order + ("Q" if wide else "I"), data, 32 if wide else 28)[0]
        phentsize, phnum = struct.unpack_from(order + "HH", data, 54 if wide else 42)
        if e_type not in (ET_EXEC, ET_DYN) or not phnum or phentsize < (56 if wide else 32):
            raise ElfError("프로그램 헤더 없음")
        loads: list[tuple[int, int, int]] = []
        dynamic: tuple[int, int] | None = None
        relro, nx = False, None
        for i in range(phnum):
            at = phoff + i * phentsize
            if wide:
                p_type, p_flags, offset, vaddr, _, filesz = struct.unpack_from(order + "IIQQQQ", data, at)
            else:
                p_type, offset, vaddr, _, filesz, _, p_flags = struct.unpack_from(order + "IIIIIII", data, at)
            if p_type == PT_LOAD:
                loads.append((vaddr, offset, filesz))
            elif p_type == PT_DYNAMIC:
                dynamic = (offset, filesz)
            elif p_type == PT_GNU_RELRO:
                relro = True
            elif p_type == PT_GNU_STACK:
                nx = not p_flags & PF_X
        tags: dict[int, int] = {}
        if dynamic:
            if dynamic[0] + dynamic[1] > len(data):          # 잘린 파일. 읽지 못한 값을 '미적용' 으로 적지 않는다
                raise ElfError("동적 섹션이 파일 범위를 벗어남")
            entry = struct.Struct(order + ("QQ" if wide else "II"))
            end = min(dynamic[0] + min(dynamic[1], MAX_DYNAMIC_BYTES), len(data))
            for at in range(dynamic[0], end - entry.size + 1, entry.size):
                tag, value = entry.unpack_from(data, at)
                if tag == 0:
                    break
                tags.setdefault(tag, value)
    except (struct.error, OverflowError) as e:           # OverflowError: 64비트 오프셋이 읽을 수 있는 범위를 넘음
        raise ElfError("헤더가 파일 범위를 벗어남") from e
    flags, now = tags.get(DT_FLAGS, 0), DT_BIND_NOW in tags or bool(tags.get(DT_FLAGS, 0) & DF_BIND_NOW or tags.get(DT_FLAGS_1, 0) & DF_1_NOW)
    canary: bool | None = None
    if DT_STRTAB in tags:
        for vaddr, offset, filesz in loads:
            if vaddr <= tags[DT_STRTAB] < vaddr + filesz:
                start = tags[DT_STRTAB] - vaddr + offset
                if start + tags.get(DT_STRSZ, 0) > len(data):
                    raise ElfError("심볼 이름 표가 파일 범위를 벗어남")
                canary = b"\0__stack_chk_fail\0" in data[start:start + tags.get(DT_STRSZ, filesz)]
                break
    return ElfInfo(pic=e_type == ET_DYN, relro=("full" if now else "partial") if relro else "none", canary=canary, nx=nx,
                   textrel=DT_TEXTREL in tags or bool(flags & DF_TEXTREL))


@dataclass
class _Library:
    path: str                          # 컨테이너 안의 경로 (lib/arm64-v8a/libx.so, assets/x.so)
    container: str                     # APK 파일 이름. 소스 트리이면 빈 문자열
    data: bytes | None = None          # 읽지 못했거나 상한을 넘으면 None

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]

    @property
    def abi(self) -> str:
        parent = self.path.rsplit("/", 2)[-2] if self.path.count("/") else ""
        return parent if parent in _ABI_ORDER or parent.startswith(("mips", "riscv")) else ""


def _rank(path: str) -> int:
    """읽는 순서. 합계 상한에 닿아도 라이브러리마다 주요 ABI 하나는 확인되도록 ABI 순서로 읽는다."""
    return next((i for i, abi in enumerate(_ABI_ORDER) if f"/{abi}/" in f"/{path}"), len(_ABI_ORDER))


@dataclass
class _Budget:
    left: int = NATIVE_TOTAL_BYTES

    def take(self, size: int) -> bool:
        if size > NATIVE_LIBRARY_BYTES or size > self.left:
            return False
        self.left -= size
        return True


def _is_library_name(name: str) -> bool:
    return bool(_LIBRARY_NAME_RX.search(name.rsplit("/", 1)[-1]))


def _apk_libraries(apk: Path, budget: _Budget, notes: list[str]) -> Iterator[_Library]:
    """APK 의 .so 엔트리와, 이름을 바꿔 에셋에 넣은 ELF 파일. 열 수 없는 APK 는 예외를 그대로 낸다. notes 에는 확인하지 못한 에셋을 적는다."""
    with zipfile.ZipFile(apk) as zf:
        if "AndroidManifest.xml" not in zf.namelist():
            raise zipfile.BadZipFile("AndroidManifest.xml 엔트리 없음")
        entries = [i for i in zf.infolist() if not i.is_dir()]
        for info in sorted((i for i in entries if _is_library_name(i.filename)), key=lambda i: (_rank(i.filename), i.filename)):
            yield _Library(info.filename, apk.name, read_zip_entry(zf, info) if budget.take(info.file_size) else None)
        hidden = [i for i in entries if i.filename.startswith(("assets/", "res/raw/")) and not _is_library_name(i.filename)]
        unread = len(hidden[MAX_MAGIC_ENTRIES:])
        for info in hidden[:MAX_MAGIC_ENTRIES]:
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                unread += 1                                      # bzip2·LZMA 는 4바이트만 읽어도 압축 블록 전체가 메모리에 풀린다 (read_zip_entry 와 같은 기준)
                continue
            try:
                with zf.open(info) as f:
                    if f.read(4) != ELF_MAGIC:
                        continue
            except ZIP_READ_ERRORS:
                unread += 1
                continue
            yield _Library(info.filename, apk.name, read_zip_entry(zf, info) if budget.take(info.file_size) else None)
        if unread:
            notes.append(f"{apk.name}: 이름을 바꾼 라이브러리인지 확인하지 못한 에셋 {unread}개")


def _tree_libraries(root: Path, budget: _Budget) -> Iterator[_Library]:
    paths: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_DIRS)
        paths += [os.path.relpath(os.path.join(dirpath, f), root).replace(os.sep, "/") for f in filenames if _is_library_name(f)]
    for rel in sorted(paths, key=lambda p: (_rank(p), p)):
        try:
            data = (root / rel).read_bytes() if budget.take((root / rel).stat().st_size) else None
        except OSError:
            data = None
        yield _Library(rel, "", data)


def _split_set(apk: Path, info: ManifestInfo | None) -> tuple[list[Path], str | None]:
    """함께 점검할 split APK 와, 빠진 split 이 있을 수 있는 이유. 기기에서 추출한 묶음에는 언어·밀도 split 이 함께 있다."""
    siblings = sorted(p for p in apk.parent.glob("split_*.apk") if p != apk)
    if info is None:
        return siblings if apk.name == "base.apk" else [], "매니페스트를 읽지 못해 split APK 배포 여부 미확인"
    if info.split:
        return [], f"대상이 split APK({info.split}) 하나로 base 와 다른 split 미확보"
    if not info.split_required and not info.splits_ref:
        return siblings if apk.name == "base.apk" else [], None
    abi_missing = "abi" in info.split_types and not any(abi.replace("-", "_") in p.stem for p in siblings for abi in (*_ABI_ORDER, "mips", "riscv64"))
    if any("config." in p.stem for p in siblings) and not abi_missing:
        return siblings, None
    return siblings, "split APK 가 필요한 base 이나 ABI split(split_config.<abi>.apk) 미확보"


@dataclass
class _Group:
    abis: list[str] = field(default_factory=list)
    text: str = ""
    gaps: list[str] = field(default_factory=list)


def _groups(libraries: list[_Library], company: str) -> list[tuple[str, _Group]]:
    """ABI 만 다르고 보호 기능이 같은 라이브러리를 한 줄로 묶는다. 미적용 항목이 있는 묶음이 앞에 온다."""
    out: dict[tuple[str, str, str], _Group] = {}
    for lib in libraries:
        try:
            elf = parse_elf(lib.data) if lib.data is not None else None
            text, gaps = (elf.text(), elf.gaps()) if elf else ("크기 상한 초과 또는 읽기 실패로 미확인", ["미확인"])
        except ElfError as e:
            text, gaps = f"ELF 해석 실패 ({e})", ["미확인"]
        label = lib.path.replace(f"/{lib.abi}/", "/<abi>/") if lib.abi else lib.path
        group = out.setdefault((lib.container, label, text), _Group(text=text, gaps=gaps))
        group.abis += [lib.abi] if lib.abi and lib.abi not in group.abis else []
    rows = []
    for (container, label, _), group in out.items():
        name = label.rsplit("/", 1)[-1]
        shown = label.replace("<abi>", ",".join(group.abis)) if group.abis else label
        origin = " (알려진 외부 라이브러리)" if _is_third_party_library(name, company) else ""
        rows.append((f"{container + '!' if container else ''}{shown}{origin}", group))
    return sorted(rows, key=lambda r: (not r[1].gaps, r[0]))


@register("apk.native_libs", "APK·소스 트리의 네이티브 라이브러리(.so) 목록과 ELF 보호 기능(PIC, RELRO, 스택 카나리, NX)", ("android",))
def check_native_libs(ctx: CheckContext, params: dict) -> Any:
    t = ctx.target
    apk = Path(t.apk) if t.apk and Path(t.apk).is_file() else None
    tree = Path(t.source_dir) if t.source_dir and Path(t.source_dir).is_dir() else None
    if apk is None and tree is None:
        return skipped("target.apk·source_dir 미지정 → 네이티브 라이브러리 점검 조건 미충족")
    info, _ = load_manifest(ctx)
    budget = _Budget()
    libraries: list[_Library] = []
    examined: list[str] = []
    limits: list[str] = []
    notes: list[str] = []
    if apk is not None:
        splits, gap = _split_set(apk, info)
        limits += [gap] if gap else []
        for path in [apk, *splits]:
            try:
                libraries += _apk_libraries(path, budget, notes)
                examined.append(path.name)
            except ZIP_READ_ERRORS as e:
                limits.append(f"{path.name} 읽기 실패 ({e})")
    if tree is not None:
        packed = {(lib.abi, lib.name) for lib in libraries}
        libraries += [lib for lib in _tree_libraries(tree, budget) if (lib.abi, lib.name) not in packed]
        examined.append("source_dir")
    if apk is None:
        limits.append("target.apk 미지정 (소스 트리에는 의존성의 라이브러리와 디컴파일하지 않은 lib/ 가 없을 수 있음)")
    data: dict[str, Any] = {"examined": examined, "limits": limits}
    scope = [f"점검 범위: {', '.join(examined) or '없음'}", *[f"미확인: {x}" for x in limits + notes]]
    if libraries:
        rows = _groups(libraries, _company(app_prefixes(t.package or (info.package if info else ""))))
        names = {lib.name for lib in libraries}
        weak = [row for row in rows if row[1].gaps]
        ev = [f"{label}: {group.text}" for label, group in rows[:MAX_LINES]]
        if len(rows) > MAX_LINES:
            ev.append(f"(라이브러리 묶음 {len(rows)}건 중 {MAX_LINES}건 표시)")
        data |= {"libraries": sorted(names), "abis": sorted({lib.abi for lib in libraries if lib.abi}), "weak": [label for label, _ in weak]}
        gap_names = dict.fromkeys(g for _, group in weak for g in group.gaps)
        note = f"미적용·미확인 항목({', '.join(gap_names)})이 있는 라이브러리 {len({r[0].rsplit('/', 1)[-1] for r in weak})}종" if weak else "ELF 보호 기능 적용"
        action = "라이브러리 출처와 빌드 옵션(-fstack-protector-strong, -z relro, -z now, FORTIFY_SOURCE) 확인"
        return review(f"네이티브 라이브러리 {len(names)}종 존재, {note} → {action}", ev + scope, **data)
    if limits:
        return review(f"확보한 파일에 네이티브 라이브러리 없음, {limits[0]} → 배포 APK 와 split APK 전체를 확보하여 재점검", scope, **data)
    if notes:
        return review(f"이름이 .so 인 네이티브 라이브러리 없음, {notes[0]} → 해당 에셋의 형식과 로드 여부 확인", scope, **data)
    return supported("APK 에 네이티브 라이브러리(.so) 없음 → 컴파일러 보호 기능 점검 대상 없음, 실행 중 내려받는 라이브러리는 CODE-10 결과로 확인", scope, **data)
