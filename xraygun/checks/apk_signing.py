"""APK 서명자 인증서 정적 점검 (apk.signing_cert). 외부 도구 없이 인증서의 주체와 지문을 읽는다.

- v1(JAR) 서명: META-INF/*.RSA|DSA|EC 의 PKCS #7 인증서. target.apk 에서 읽고, APK 가 없으면 디컴파일 결과에 남은 사본
  (jadx 의 resources/META-INF, apktool 의 original/META-INF)에서 읽는다. 같은 이름의 .SF 가 없는 파일은 서명이 아니다.
- v2·v3·v3.1 서명: target.apk 의 APK Signing Block. 디컴파일 결과에는 남지 않으며 .SF 의 X-Android-APK-Signed 표기만 볼 수 있다.
- 기기는 자신이 아는 서명 체계 중 가장 새 것 하나만 검증한다. 키를 교체한 APK 는 이전 체계(v1·v2)에 교체 전 인증서가 남으므로, 디버그 인증서
  여부는 지원 기기가 검증에 쓰는 체계의 서명자로 판단한다.
- 서명값은 검증하지 않는다. 읽지 못한 서명이 하나라도 있으면 디버그 인증서가 아니라고 판단하지 않는다.
- 대상은 손상되거나 조작된 파일일 수 있다: 길이는 모두 남은 바이트와 대조하고 읽는 크기와 항목 수에 상한을 둔다. 해석 실패는 Malformed 로 모은다.
"""
from __future__ import annotations

import hashlib
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Iterable

from . import code_scope
from .android_manifest import load_manifest, load_manifest_from_xml
from .base import CheckContext, failed, register, review, skipped, supported

DEBUG_NAME = "android debug"                         # 개발 도구가 만드는 debug.keystore 인증서의 CN
MAX_SIGNATURE_BYTES = 1024 * 1024                    # 서명 파일·서명 블록 값 하나의 상한 (실제 크기는 수 KB)
MAX_ITEMS = 256                                      # 한 단계의 DER 요소·서명자·인증서 수 상한
MAX_PAIRS = 1024                                     # APK Signing Block 의 ID-값 쌍 수 상한
SF_HEAD_BYTES = 8 * 1024
BLOCK_MAGIC = b"APK Sig Block 42"
SCHEMES = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}
FIRST_API = {"v1": 1, "v2": 24, "v3": 28, "v3.1": 33}  # 서명 체계를 검증하기 시작한 Android API
_META_RX = re.compile(r"META-INF/([^/]+)\.(RSA|DSA|EC|SF)", re.IGNORECASE)
_SIGNED_RX = re.compile(r"^X-Android-APK-Signed:[ \t]*([\d, \t]+)", re.MULTILINE)
_READ_ERRORS = (zipfile.BadZipFile, OSError, RuntimeError, EOFError, ValueError, KeyError, OverflowError, struct.error, zlib.error)


class Malformed(ValueError):
    """형식이 어긋나 해석할 수 없는 서명 자료."""


# --- DER ------------------------------------------------------------------

SEQUENCE, SET, INTEGER, BIT_STRING, OID, EXPLICIT_0 = 0x30, 0x31, 0x02, 0x03, 0x06, 0xA0
_TEXT = {0x0C: "utf-8", 0x13: "ascii", 0x14: "latin-1", 0x16: "ascii", 0x1C: "utf-32-be", 0x1E: "utf-16-be"}
_NAMES = {"550403": "CN", "550406": "C", "550407": "L", "550408": "ST", "55040a": "O", "55040b": "OU", "2a864886f70d010901": "EMAILADDRESS"}
_CURVES = {"2a8648ce3d030101": 192, "2b81040021": 224, "2a8648ce3d030107": 256, "2b8104000a": 256, "2b81040022": 384, "2b81040023": 521}


def _item(der: bytes, pos: int = 0) -> tuple[int, bytes, bytes]:
    """pos 의 DER 요소: (태그, 요소 전체, 내용). 부정 길이와 여러 바이트 태그는 인증서에 쓰이지 않으므로 받지 않는다."""
    if len(der) - pos < 2 or der[pos] & 0x1F == 0x1F:
        raise Malformed("DER 요소 머리 오류")
    start, length = pos + 2, der[pos + 1]
    if length & 0x80:
        count = length & 0x7F
        if not 1 <= count <= 4:
            raise Malformed("DER 길이 형식 오류")
        length, start = int.from_bytes(der[start:start + count], "big"), start + count
    if start + length > len(der):
        raise Malformed("DER 길이가 파일 범위를 벗어남")
    return der[pos], der[pos:start + length], der[start:start + length]


def _items(der: bytes) -> list[tuple[int, bytes, bytes]]:
    """이어진 DER 요소의 목록."""
    out: list[tuple[int, bytes, bytes]] = []
    pos = 0
    while pos < len(der):
        if len(out) >= MAX_ITEMS:
            raise Malformed("DER 요소 수 상한 초과")
        out.append(_item(der, pos))
        pos += len(out[-1][1])
    return out


def _inside(item: tuple[int, bytes, bytes], tag: int, least: int = 0) -> list[tuple[int, bytes, bytes]]:
    """태그가 tag 인 구조의 하위 요소 (least 개 이상)."""
    parts = _items(item[2]) if item[0] == tag else []
    if item[0] != tag or len(parts) < least:
        raise Malformed("DER 구조 오류")
    return parts


# --- 인증서 ----------------------------------------------------------------

@dataclass(frozen=True)
class Certificate:
    subject: str                     # RFC 4514 순서의 주체 (apksigner 표기와 같은 순서)
    common_names: tuple[str, ...]
    sha256: str
    key: str                         # 공개 키 종류 (RSA, DSA, EC, 알 수 없는 종류는 OID)
    bits: int                        # 공개 키 크기, 확인하지 못하면 0
    serial_id: bytes                 # 발급자와 일련번호 (PKCS #7 서명자 정보와 대조)

    @property
    def debug(self) -> bool:
        return any(" ".join(name.split()).casefold() == DEBUG_NAME for name in self.common_names)

    @property
    def test_key(self) -> bool:
        """AOSP 가 개인 키까지 공개하는 테스트 키의 주체. 제조사가 같은 주체로 자체 키를 만들기도 하므로 지문까지 확인해야 한다."""
        return self.common_names == ("Android",) and "EMAILADDRESS=android@android.com" in self.subject

    @property
    def weak(self) -> bool:
        return 0 < self.bits < (256 if self.key == "EC" else 2048)

    def describe(self) -> str:
        return f"주체 {self.subject or '(비어 있음)'}, SHA-256 {self.sha256}, 공개 키 {self.key}" + (f" {self.bits}비트" if self.bits else "")


def _subject(name: tuple[int, bytes, bytes]) -> tuple[str, tuple[str, ...]]:
    parts: list[str] = []
    common: list[str] = []
    for rdn in _inside(name, SEQUENCE):
        for attribute in _inside(rdn, SET):
            oid, value = _inside(attribute, SEQUENCE, 2)[:2]
            label = _NAMES.get(oid[2].hex(), f"OID.{oid[2].hex()[:40]}")
            text = value[2].decode(_TEXT.get(value[0], "latin-1"), errors="replace")
            text = " ".join("".join(c if c.isprintable() else " " for c in text).split())        # 증적 한 줄을 깨는 제어 문자 제거
            if label == "CN":
                common.append(text)
            parts.append(f"{label}=" + (f'"{text[:80]}"' if re.search(r'[,+="<>;]', text) else text[:80]))      # 값 안의 ', CN=' 이 다른 속성으로 보이지 않게 구분
    return ", ".join(reversed(parts))[:300], tuple(common)


def _public_key(info: tuple[int, bytes, bytes]) -> tuple[str, int]:
    """SubjectPublicKeyInfo 의 (종류, 비트 수)."""
    try:
        algorithm, key = _inside(info, SEQUENCE, 2)[:2]
        oid, *params = _inside(algorithm, SEQUENCE, 1)
        kind = {"2a864886f70d010101": "RSA", "2a8648ce3d0201": "EC", "2a8648ce380401": "DSA"}.get(oid[2].hex(), f"OID.{oid[2].hex()[:40]}")
        if kind == "RSA":
            return kind, int.from_bytes(_inside(_item(key[2], 1), SEQUENCE)[0][2], "big").bit_length()
        if kind == "DSA":
            return kind, int.from_bytes(_inside(params[0], SEQUENCE)[0][2], "big").bit_length()
        return kind, _CURVES.get(params[0][2].hex(), 0) if kind == "EC" else 0
    except (ValueError, IndexError):                                                             # 키를 읽지 못해도 주체와 지문은 근거로 쓴다
        return "확인 불가", 0


def parse_certificate(der: bytes) -> Certificate:
    """X.509 인증서의 주체·지문·공개 키. 서명과 유효 기간은 보지 않는다."""
    whole = _item(der)
    fields = [f for f in _inside(_inside(whole, SEQUENCE, 1)[0], SEQUENCE) if f[0] != EXPLICIT_0]     # 버전 표기는 생략될 수 있다
    if len(fields) < 6 or fields[0][0] != INTEGER:
        raise Malformed("인증서 필드 부족")
    serial, _algorithm, issuer, _validity, subject, key = fields[:6]
    text, common = _subject(subject)
    kind, bits = _public_key(key)
    return Certificate(text, common, hashlib.sha256(whole[1]).hexdigest(), kind, bits, issuer[1] + serial[1])


def pkcs7_signers(der: bytes) -> list[Certificate]:
    """JAR 서명 파일(PKCS #7 SignedData)의 서명자 인증서. 인증서 체인이 함께 들어 있으면 서명자 정보가 가리키는 것만 돌려준다."""
    content = _inside(_item(der), SEQUENCE, 2)
    if content[0][2].hex() != "2a864886f70d010702" or content[1][0] != EXPLICIT_0:
        raise Malformed("PKCS #7 서명 자료가 아님")
    signed = _inside(_item(content[1][2]), SEQUENCE, 1)
    certificates = [parse_certificate(raw) for f in signed if f[0] == EXPLICIT_0 for tag, raw, _ in _items(f[2]) if tag == SEQUENCE]
    if not certificates:
        raise Malformed("서명 자료에 인증서 없음")
    infos = _items(signed[-1][2]) if signed[-1][0] == SET else []
    signer_ids = {_inside(info, SEQUENCE, 2)[1][2] for info in infos}
    return [c for c in certificates if c.serial_id in signer_ids] or certificates


# --- APK Signing Block -----------------------------------------------------

def _number(data: bytes, pos: int, size: int) -> int:
    if pos < 0 or pos + size > len(data):
        raise Malformed("APK 구조 길이 부족")
    return int.from_bytes(data[pos:pos + size], "little")


def _read_at(f: BinaryIO, pos: int, size: int) -> bytes:
    if not 0 <= pos < 1 << 62:
        raise Malformed("APK 구조 위치 오류")
    f.seek(pos)
    return f.read(size)


def _central_directory(f: BinaryIO) -> int:
    """ZIP 중앙 디렉터리의 위치. ZIP 주석 안에 끝 기록과 같은 바이트가 있어도 주석 길이가 맞는 기록만 받는다."""
    size = f.seek(0, 2)
    base = max(0, size - 22 - 0xFFFF)
    tail = _read_at(f, base, size - base)
    at = tail.rfind(b"PK\x05\x06")
    while at >= 0 and not (len(tail) - at >= 22 and _number(tail, at + 20, 2) == len(tail) - at - 22):
        at = tail.rfind(b"PK\x05\x06", 0, at)
    if at < 0:
        raise Malformed("ZIP 끝 기록 없음")
    offset = _number(tail, at + 16, 4)
    if offset == 0xFFFFFFFF:                                                                     # ZIP64: 실제 위치는 별도 기록에 있다
        locator = _read_at(f, base + at - 20, 20)
        record = _read_at(f, _number(locator, 8, 8), 56) if locator.startswith(b"PK\x06\x07") else b""
        if not record.startswith(b"PK\x06\x06"):
            raise Malformed("ZIP64 끝 기록 오류")
        offset = _number(record, 48, 8)
    if offset > base + at:
        raise Malformed("ZIP 중앙 디렉터리 위치 오류")
    return offset


def signing_block(path: str | Path) -> dict[str, bytes]:
    """APK Signing Block 의 서명 체계별 값. 블록이 없으면 빈 매핑."""
    out: dict[str, bytes] = {}
    with open(path, "rb") as f:
        directory = _central_directory(f)
        if directory < 32 or (footer := _read_at(f, directory - 24, 24))[8:] != BLOCK_MAGIC:
            return out
        size = _number(footer, 0, 8)
        start = directory - size - 8
        if size < 24 or start < 0 or _number(_read_at(f, start, 8), 0, 8) != size:
            raise Malformed("APK Signing Block 크기 오류")
        pos, end = start + 8, directory - 24
        for _ in range(MAX_PAIRS):
            if pos == end:
                return out
            head = _read_at(f, pos, 12)
            length = _number(head, 0, 8)
            if not 4 <= length <= end - pos - 8:
                raise Malformed("APK Signing Block 항목 길이 오류")
            if name := SCHEMES.get(_number(head, 8, 4)):
                if length > MAX_SIGNATURE_BYTES:
                    raise Malformed("APK Signing Block 항목 크기 상한 초과")
                out.setdefault(name, f.read(length - 4))                                         # 같은 ID 가 여럿이면 Android 는 첫 항목을 쓴다
            pos += 8 + length
    raise Malformed("APK Signing Block 항목 수 상한 초과")


def _prefixed(data: bytes, most: int = MAX_ITEMS) -> list[bytes]:
    """4바이트 길이를 앞에 둔 값의 목록 (앞에서 most 개까지)."""
    out: list[bytes] = []
    pos = 0
    while pos < len(data) and len(out) < most:
        length = _number(data, pos, 4)
        if length > len(data) - pos - 4:
            raise Malformed("서명자 자료 길이 오류")
        out.append(data[pos + 4:pos + 4 + length])
        pos += 4 + length
    return out


def scheme_signers(value: bytes) -> list[Certificate]:
    """v2·v3·v3.1 값의 서명자 인증서. 서명자마다 서명 대상 자료가 맨 앞이고, 그 두 번째 값이 인증서 목록, 목록의 첫 인증서가 서명자의 것이다."""
    out: list[Certificate] = []
    signers = _prefixed(value, 1)
    for signer in _prefixed(signers[0]) if signers else ():
        body = _prefixed(signer, 1)
        signed = _prefixed(body[0], 2) if body else []
        chain = _prefixed(signed[1], 1) if len(signed) == 2 else []
        if not chain:
            raise Malformed("서명자 인증서 없음")
        out.append(parse_certificate(chain[0]))
    if not out:
        raise Malformed("서명자 없음")
    return out


# --- 대상에서 서명 수집 -------------------------------------------------------

@dataclass
class Signatures:
    """대상에서 읽은 서명자 인증서와 읽지 못한 부분."""

    signers: list[tuple[str, str, Certificate]] = field(default_factory=list)      # (서명 체계, 위치, 인증서)
    declared: set[str] = field(default_factory=set)                                # .SF 가 적은 v2 이상의 서명 체계
    unread: list[str] = field(default_factory=list)                                # 읽지 못한 서명. 하나라도 있으면 인증서를 모두 확인한 것이 아니다
    notes: list[str] = field(default_factory=list)

    @property
    def schemes(self) -> list[str]:
        return sorted({scheme for scheme, _, _ in self.signers})


def _collect_v1(found: Signatures, files: dict[str, bytes | None], label: str) -> None:
    """META-INF 의 서명 파일(이름 → 내용, 읽지 못했으면 None)에서 v1 서명자를 모은다."""
    signature_files = {m.group(1).upper() for name in files if (m := _META_RX.fullmatch(name)) and m.group(2).upper() == "SF"}
    for name, body in sorted(files.items()):
        m = _META_RX.fullmatch(name)
        if m is None:
            continue
        paired = m.group(1).upper() in signature_files
        if m.group(2).upper() == "SF":
            text = (body or b"")[:SF_HEAD_BYTES].decode("utf-8", errors="replace").replace("\r", "")
            if signed := _SIGNED_RX.search(text.split("\n\n", 1)[0]):
                found.declared |= {f"v{n.strip()}" for n in signed.group(1).split(",") if n.strip()}
            continue
        try:
            if body is None or len(body) > MAX_SIGNATURE_BYTES:
                raise Malformed("파일을 읽지 못했거나 크기 상한 초과")
            certificates = pkcs7_signers(body)
        except ValueError as e:
            if paired:
                found.unread.append(f"{label}{name}: 서명 파일 해석 실패 ({e})")
            else:
                found.notes.append(f"{label}{name}: 같은 이름의 .SF 가 없고 인증서도 읽히지 않아 서명으로 보지 않음 ({e})")
            continue
        if paired:
            found.signers += [("v1", label + name, c) for c in certificates]
        else:
            found.notes += [f"{label}{name}: 같은 이름의 .SF 가 없어 서명으로 쓰이지 않는 인증서 ({c.describe()})" for c in certificates]


def read_apk(path: str | Path) -> Signatures:
    """APK 의 v1 서명 파일과 APK Signing Block. 어느 한쪽이 손상되어도 다른 쪽은 읽는다."""
    found = Signatures()
    files: dict[str, bytes | None] = {}
    try:
        with zipfile.ZipFile(path) as zf:
            for info in [i for i in zf.infolist() if _META_RX.fullmatch(i.filename)][:MAX_ITEMS]:
                files[info.filename] = None
                try:
                    if info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):          # Android 가 받는 두 방식
                        with zf.open(info) as f:
                            files[info.filename] = f.read(SF_HEAD_BYTES if info.filename.upper().endswith(".SF") else MAX_SIGNATURE_BYTES + 1)
                except _READ_ERRORS:
                    continue
    except _READ_ERRORS as e:
        found.unread.append(f"{Path(path).name}: ZIP 목록을 읽지 못함 ({type(e).__name__})")
    _collect_v1(found, files, "")
    try:
        block = signing_block(path)
    except (ValueError, OSError) as e:
        block = {}
        found.unread.append(f"{Path(path).name}: APK Signing Block 해석 실패 ({e})")
    for scheme, value in block.items():
        try:
            found.signers += [(scheme, "APK Signing Block", c) for c in scheme_signers(value)]
        except ValueError as e:
            found.unread.append(f"{Path(path).name}: APK Signing Block {scheme} 서명 해석 실패 ({e})")
    return found


def _meta_folders(target: Any) -> list[Path]:
    """디컴파일 결과에서 원본 META-INF 가 놓이는 폴더: 출력 루트와 그 바로 아래 폴더(xraygun pull 의 apktool_·jadx_ 폴더), 매니페스트가 있는 폴더."""
    roots: list[Path] = []
    if target.source_dir and (root := Path(target.source_dir)).is_dir():
        roots += [root.parent, root] if root.name == "sources" else [root]
        try:
            roots += sorted(d for d in root.iterdir() if d.is_dir() and d.name.startswith(("apktool", "jadx")))
        except OSError:
            pass
    if target.manifest:
        roots.append(Path(target.manifest).parent)
    folders = [r / rel for r in roots for rel in ("META-INF", "original/META-INF", "resources/META-INF")]
    return [f for f in dict.fromkeys(folders) if f.is_dir()]


def read_tree(target: Any) -> Signatures:
    """디컴파일 결과에 남은 v1 서명 파일."""
    found = Signatures()
    for folder in _meta_folders(target):
        files: dict[str, bytes | None] = {}
        try:
            names = sorted(p for p in folder.iterdir() if _META_RX.fullmatch(f"META-INF/{p.name}") and p.is_file())[:MAX_ITEMS]
        except OSError:
            continue
        for p in names:
            try:
                with open(p, "rb") as f:
                    files[f"META-INF/{p.name}"] = f.read(MAX_SIGNATURE_BYTES + 1)
            except OSError:
                files[f"META-INF/{p.name}"] = None
        _collect_v1(found, files, f"{folder.parent.name}/")
    return found


# --- 판정 ------------------------------------------------------------------

def _min_sdk(ctx: CheckContext) -> int | None:
    info, _ = load_manifest(ctx)
    if info is None and ctx.target.source_dir:
        path = next((p for p in code_scope.tree_manifests(ctx.target.source_dir) if p.is_file()), None)
        try:
            info = load_manifest_from_xml(path, source_dir=ctx.target.source_dir) if path else None
        except (ET.ParseError, OSError, ValueError):
            return None
    return info.min_sdk if info else None


def _signer_lines(signers: Iterable[tuple[str, str, Certificate]]) -> list[str]:
    """인증서마다 한 줄: 주체, 지문, 키, 읽은 위치."""
    places: dict[str, list[str]] = {}
    texts: dict[str, str] = {}
    for scheme, place, certificate in signers:
        texts[certificate.sha256] = certificate.describe()
        places.setdefault(certificate.sha256, []).append(f"{scheme} {place}")
    return [f"서명자 인증서: {texts[sha]} ({', '.join(dict.fromkeys(where))})" for sha, where in places.items()]


@register("apk.signing_cert", "APK 서명자 인증서의 주체·지문·서명 체계 확인 (디버그 인증서 서명)", ("android",))
def check_signing_cert(ctx: CheckContext, params: dict) -> Any:
    """서명자 인증서를 읽어 디버그 인증서로 서명한 빌드인지 판정한다. 디버그가 아닌 인증서는 배포 키라는 증명이 아니므로 보조 근거이다."""
    t = ctx.target
    if t.platform != "android":
        return skipped("Android 대상에서만 수행")
    if not t.apk and not t.source_dir and not t.manifest:
        return skipped("target.apk 또는 디컴파일 결과(target.source_dir) 경로가 설정되지 않음")
    apk = Path(t.apk) if t.apk and Path(t.apk).is_file() else None
    found = read_apk(apk) if apk else Signatures()
    from_apk = bool(found.signers)
    if not from_apk:
        tree = read_tree(t)
        found = Signatures(tree.signers, found.declared | tree.declared, found.unread + tree.unread, found.notes + tree.notes)
        if tree.signers and t.apk:                                                                # 디컴파일 결과의 서명이 지정한 APK 의 것인지 알 수 없다
            found.unread.append(f"{Path(t.apk).name}: " + ("서명자 인증서 없음" if apk else "파일 없음"))
    certificates = [c for _, _, c in found.signers]
    schemes = found.schemes if from_apk else sorted({*found.schemes, *found.declared})
    evidence = _signer_lines(found.signers)
    if certificates:
        evidence.append(f"서명 체계: {', '.join(schemes)}" + ("" if from_apk else " (디컴파일 결과의 서명 파일 기준, v2 이상은 .SF 의 표기)"))
    evidence += found.unread + found.notes
    data = {"schemes": schemes, "certificates": [{"subject": c.subject, "sha256": c.sha256, "key": c.key, "bits": c.bits} for c in dict.fromkeys(certificates)]}

    sdk = _min_sdk(ctx)
    used = _used_schemes(found.schemes, sdk)
    if debug := [s for s in found.schemes if any(c.debug for scheme, _, c in found.signers if scheme == s)]:
        latest = found.schemes[-1]
        if latest in debug or latest == "v2" and sdk is not None and "v1" in used:                # 서명 키 교체는 v3 부터 가능하다
            return failed("디버그 인증서(CN=Android Debug)로 서명 → 암호가 공개된 개발용 키라 서명자 신원을 보증하지 못함, 배포본이면 배포 키로 재서명 필요",
                          evidence, **data)
        return _old_debug_key(found, debug, latest, sdk, evidence, data)
    if not certificates:
        if t.apk and not apk:
            evidence.append(f"target.apk 파일 없음: {t.apk}")
        where = f"{apk.name} 에서" if apk else "디컴파일 결과에서" if t.source_dir or t.manifest else "target.apk 에서"
        return review(f"{where} 서명자 인증서를 읽지 못함 → 디버그 인증서 여부 미확인, "
                      + ("apksigner verify --print-certs 로 확인" if apk else "릴리스 APK 를 target.apk 로 지정하여 재점검"),
                      evidence or ["META-INF 의 서명 파일(.RSA/.DSA/.EC)" + ("과 APK Signing Block 없음" if apk else " 없음")], **data)
    if any(c.test_key for _, _, c in found.signers):
        return review("서명자 인증서의 주체가 AOSP 테스트 키의 기본값(CN=Android, android@android.com)과 같음 → 개인 키가 공개된 테스트 키 여부를 SHA-256 지문으로 확인",
                      evidence, **data)
    if found.unread:
        return review("읽지 못한 서명 존재 → 디버그 인증서 여부 일부 미확인, apksigner verify --print-certs 로 확인", evidence, **data)
    names = ", ".join(dict.fromkeys(c.subject[:100] for c in certificates))
    if schemes == ["v1"]:
        return _only_v1(ctx, from_apk, names, found, evidence, data)
    if weak := [c for scheme, _, c in found.signers if scheme in used and c.weak]:
        return review(f"서명 키 크기 {weak[0].key} {weak[0].bits}비트 → 권고 크기(RSA 2048비트, EC 256비트) 미만, 서명 키 교체 검토", evidence, **data)
    if "v1" in schemes and sdk is not None and sdk < 24:
        evidence.append(f"minSdk {sdk}: Android 6.0 이하 기기는 v1 서명만 검증")
    return supported(f"서명자 인증서 {names} (서명 체계 {', '.join(schemes)}) → 디버그 인증서 아님, 배포 키 여부와 서명값은 apksigner verify 로 확인", evidence, **data)


def _used_schemes(schemes: list[str], sdk: int | None) -> list[str]:
    """minSdk 가 sdk 인 앱의 지원 기기가 검증에 쓰는 서명 체계. 다음 체계를 모든 지원 기기가 알면 앞의 체계는 쓰이지 않는다."""
    return [s for s, newer in zip(schemes, [*schemes[1:], None]) if newer is None or sdk is None or sdk < FIRST_API[newer]]


def _old_debug_key(found: Signatures, debug: list[str], latest: str, sdk: int | None, evidence: list[str], data: dict[str, Any]) -> Any:
    """가장 새 서명 체계의 서명자는 디버그 인증서가 아니고 이전 체계에만 디버그 인증서가 있는 경우 (서명 키 교체, 재서명 뒤에 남은 v1 서명 파일)."""
    below = FIRST_API[found.schemes[found.schemes.index(debug[-1]) + 1]]
    names = ", ".join(dict.fromkeys(c.subject[:100] for scheme, _, c in found.signers if scheme == latest))
    if sdk is not None and sdk >= below:
        effect = f"minSdk {sdk} 이상 기기는 디버그 인증서의 서명을 검증에 쓰지 않음, 서명 키 교체·재서명 이력 확인"
    else:
        effect = (f"API {below - 1} 이하 기기를 지원하면" if sdk is None else f"API {sdk}–{below - 1} 기기에서는") + " 디버그 인증서가 서명자, 서명 키 교체 이력과 지원 범위 확인"
    return review(f"디버그 인증서(CN=Android Debug)는 이전 서명 체계({', '.join(debug)})에만 존재, {latest} 서명자는 {names} → {effect}",
                  evidence + [f"minSdk {sdk if sdk is not None else '미확인'}"], **data)


def _only_v1(ctx: CheckContext, from_apk: bool, names: str, found: Signatures, evidence: list[str], data: dict[str, Any]) -> Any:
    """v1 서명만 확인된 경우. Janus(CVE-2017-13156)는 v2 서명이 없는 앱을 2017-12 보안 패치가 없는 Android 5.0–8.0 에서 변조하는 취약점이다."""
    if not from_apk:
        return review(f"서명자 인증서 {names}, v1(JAR) 서명만 확인 → 디컴파일 결과에는 v2 이상의 서명이 남지 않음, 릴리스 APK 를 target.apk 로 지정하여 재점검",
                      evidence, **data)
    if found.declared:
        evidence = evidence + [f"서명 파일(.SF)은 {', '.join(sorted(found.declared))} 서명을 표기하나 APK 에 APK Signing Block 없음"]
    sdk = _min_sdk(ctx)
    evidence = evidence + [f"minSdk {sdk if sdk is not None else '미확인'}"]
    risk = ("APK 전체가 아닌 ZIP 항목만 서명되어 추가된 데이터를 검출하지 못함" if sdk is not None and sdk > 26 else
            "2017-12 보안 패치가 없는 Android 5.0–8.0 기기에서 서명을 유지한 변조 가능(Janus, CVE-2017-13156)")
    return review(f"v1(JAR) 서명만 존재 → {risk}, v2 이상 서명 적용 필요", evidence, **data)
