"""메모리에서 꺼낸 실행 파일 다듬기: DEX 헤더 복구, FairPlay 로 암호화된 Mach-O 의 복호화본 조립 (기기 없이 동작)."""
from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass

DEX_MAGIC = b"dex\n"
DEX_DEFAULT_VERSION = b"035\0"
DEX_HEADER_SIZE = 0x70
DEX_HEADER_SIZE_V41 = 0x78
DEX_ENDIAN = 0x12345678
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
MACHO_THIN = {0xFEEDFACE: 28, 0xFEEDFACF: 32}           # 매직(리틀 엔디언) → 헤더 크기
MACHO_FAT = {0xCAFEBABE: (20, ">I"), 0xCAFEBABF: (32, ">Q")}     # 매직 → (항목 크기, 항목의 +8 에 있는 슬라이스 오프셋 형식)


def repair_dex(data: bytes) -> tuple[bytes, list[str]]:
    """DEX 의 지워지거나 바뀐 헤더 값(매직, 크기, 서명, 체크섬)을 내용에 맞게 고친다. 반환: (고친 바이트, 고친 항목).

    디컴파일러(jadx, baksmali)는 매직·크기·체크섬이 맞지 않는 파일을 거절한다. v041 컨테이너는 헤더마다 범위가 달라 고치지 않는다."""
    if len(data) < DEX_HEADER_SIZE:
        raise ValueError("DEX 헤더보다 짧은 데이터")
    if data[:4] == DEX_MAGIC and struct.unpack_from("<I", data, 0x24)[0] == DEX_HEADER_SIZE_V41:
        return bytes(data), []
    out, fixed = bytearray(data), []
    if out[:4] != DEX_MAGIC or not out[4:7].isdigit() or out[7] != 0:
        out[:8] = DEX_MAGIC + DEX_DEFAULT_VERSION
        fixed.append("magic")
    for offset, value, name in ((0x20, len(out), "file_size"), (0x24, DEX_HEADER_SIZE, "header_size"), (0x28, DEX_ENDIAN, "endian_tag")):
        if struct.unpack_from("<I", out, offset)[0] != value:
            struct.pack_into("<I", out, offset, value)
            fixed.append(name)
    signature = hashlib.sha1(out[32:]).digest()             # DEX 형식이 정한 서명 알고리즘
    if out[12:32] != signature:
        out[12:32] = signature
        fixed.append("signature")
    checksum = zlib.adler32(out[12:]) & 0xFFFFFFFF
    if struct.unpack_from("<I", out, 8)[0] != checksum:
        struct.pack_into("<I", out, 8, checksum)
        fixed.append("checksum")
    return bytes(out), fixed


@dataclass
class EncryptedRange:
    """Mach-O 의 암호화 구간 (slice_offset 은 fat 파일 안의 슬라이스 시작, 나머지 오프셋은 슬라이스 기준)."""

    slice_offset: int
    offset: int
    size: int
    cryptid: int
    cryptid_at: int


def load_commands_end(header: bytes) -> int:
    """Mach-O 헤더와 load command 전체의 크기."""
    if len(header) < 28 or struct.unpack_from("<I", header)[0] not in MACHO_THIN:
        raise ValueError("Mach-O 형식이 아님")
    return MACHO_THIN[struct.unpack_from("<I", header)[0]] + struct.unpack_from("<I", header, 20)[0]


def encrypted_range(header: bytes, slice_offset: int = 0) -> EncryptedRange | None:
    """Mach-O 헤더와 load command 에서 LC_ENCRYPTION_INFO(_64) 를 찾는다. 없으면 None, 목록이 잘려 알 수 없으면 ValueError."""
    if len(header) < 28:
        raise ValueError("Mach-O 헤더보다 짧은 데이터")
    header_size = MACHO_THIN.get(struct.unpack_from("<I", header)[0])
    if header_size is None:
        raise ValueError("Mach-O 형식이 아님")
    count = struct.unpack_from("<I", header, 16)[0]
    pos = header_size
    for _ in range(count):
        if pos + 8 > len(header):
            raise ValueError("Mach-O load command 목록이 잘림")
        command, size = struct.unpack_from("<II", header, pos)
        if size < 8 or pos + size > len(header):
            raise ValueError("Mach-O load command 목록이 잘림")
        if command in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and size >= 20:
            offset, length, cryptid = struct.unpack_from("<III", header, pos + 8)
            return EncryptedRange(slice_offset, offset, length, cryptid, pos + 16)
        pos += size
    return None


def matching_slice(data: bytes, loaded_header: bytes) -> int:
    """파일(thin 또는 fat)에서 메모리에 적재된 이미지와 같은 아키텍처의 슬라이스 시작 오프셋."""
    entry_size, offset_format = MACHO_FAT.get(struct.unpack_from(">I", data)[0], (0, "")) if len(data) >= 8 else (0, "")
    if not entry_size:
        return 0
    wanted = loaded_header[4:12]                             # cputype, cpusubtype
    for i in range(min(struct.unpack_from(">I", data, 4)[0], 32)):
        entry = 8 + i * entry_size
        if entry + entry_size > len(data):
            break
        offset = struct.unpack_from(offset_format, data, entry + 8)[0]
        if data[offset:offset + 4] == loaded_header[:4] and data[offset + 4:offset + 12] == wanted:
            return offset
    raise ValueError("실행 중인 아키텍처의 슬라이스 미발견")


def decrypted_macho(data: bytes, crypt: EncryptedRange, plain: bytes) -> bytes:
    """디스크의 암호화된 파일에 메모리에서 읽은 평문 구간을 끼워 넣고 cryptid 를 0 으로 바꾼 파일."""
    if len(plain) != crypt.size:
        raise ValueError(f"복호화 구간 크기 불일치: {len(plain)} / {crypt.size}")
    start = crypt.slice_offset + crypt.offset
    if start + crypt.size > len(data):
        raise ValueError("암호화 구간이 파일 범위를 벗어남")
    out = bytearray(data)
    out[start:start + crypt.size] = plain
    struct.pack_into("<I", out, crypt.slice_offset + crypt.cryptid_at, 0)
    return bytes(out)


__all__ = ["EncryptedRange", "decrypted_macho", "encrypted_range", "load_commands_end", "matching_slice", "repair_dex"]
