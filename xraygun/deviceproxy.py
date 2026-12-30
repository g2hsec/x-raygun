"""Android 기기 프록시·CA 신뢰 도우미와 iOS 수동 절차 안내 (DESIGN §6.7·§6.11, R3 §1·§2·§3·§6).

- 전역 HTTP 프록시: settings put global http_proxy HOST:PORT (ConnectivityService 의 ContentObserver 로 즉시 적용). 해제의 유일한
  실시간 경로는 http_proxy=:0 기록이며 그다음 키를 삭제 (settings delete 단독은 프록시 유지·재부팅 시 복원).
  USB 전송: adb reverse tcp:PORT tcp:PORT + 기기 프록시 127.0.0.1:PORT (MASTG-TECH-0011). 호스트 형식은 AOSP ProxyUtils 와 같은
  PROXY_HOST_RX (IPv6 리터럴 불가), 명령 문자열을 만들기 전에 검증.
- 도달성 프로브: 기기 셸(mksh, /dev/tcp 미지원)에서 toybox nc -w 3 으로 HTTP/1.0 요청을 보내 상태 줄 해석 (응답까지 입력 유지, -z 미사용, nc 부재 시
  /dev/tcp 대체 시도).
- CA 식별: 표준 라이브러리 DER 해석 (subject_hash_old = 주체 DER 의 MD5 앞 4바이트 리틀엔디언 8자리, openssl -subject_hash_old 와
  동일), DER SHA-256 지문, 주체·발급자·유효기간, basicConstraints CA 플래그, keyUsage keyCertSign.
- 신뢰 확인: SDK 34 이상이고 Conscrypt APEX(/apex/com.android.conscrypt/cacerts)가 비어 있지 않으면 APEX, 아니면
  /system/etc/security/cacerts 가 유효 시스템 저장소. 같은 해시 파일의 지문 비교로 설치·다른 인증서·미설치 구분, 루트 셸이면
  사용자 저장소(cacerts-added·cacerts-removed)와 zygote 마운트 네임스페이스에서의 보임 여부 확인 → ca_trust(system|user|none|unknown).
- 시스템 저장소 주입: tmpfs 섀도 마운트 + 네임스페이스별 bind (재부팅 시 소멸). --dry-run 으로 스크립트·전제 조건·롤백을 출력하고
  확인 토큰(10분 유효, 같은 CA 지문)을 발급한 뒤에만 실행. /system 디스크 수정·검증 해제·모듈 설치·패킷 필터 변경은 자동화하지 않음.
- iOS: CLI 설정 수단이 없으므로 수동 절차 안내만 출력.
- 소켓 소유자 조회 (귀속 확정, R2 §5 D): /proc/net/tcp·tcp6 행(로컬·원격 주소, 상태, uid, inode)을 shell 권한으로 읽고 읽지 못하면 루트
  셸(adb root 또는 su -c)로 다시 읽는다. 같은 cat 명령으로 /proc/sys/kernel/random/boot_id 를 함께 읽어 기기 식별 값으로 돌려준다
  (기기 교체·재부팅 판별). uid → 패키지는 pm list packages -U (구형 pm 은 dumpsys package packages 의 userId=·appId=).
  읽기 전용 명령만 보내며 기기 설정을 바꾸지 않는다.
- 모든 기기 쓰기(이전 http_proxy 값, 도구가 등록한 adb reverse 포트, CA 주입 기록)는 evidence_dir/flows/device_state.json 에 기록
  (xraygun proxy restore 의 근거).

모든 adb 호출은 기존 백엔드 API(checks.adb.Adb / checks.demo.DemoAdb 의 shell·run·exec_out)를 쓰고 셸 인자는 shell_quote 로 인용한다.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import struct
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from .checks.adb import AdbError, shell_quote, shell_uid
from .flows.model import TRANSPORT_KO   # 전송 경로 라벨 (리포트·CLI 와 한 사전을 공유, 이 모듈의 공개 이름으로 다시 내보냄)

PROXY_HOST_RX = re.compile(r"^[A-Za-z0-9]+(-[A-Za-z0-9]+)*(\.[A-Za-z0-9]+(-[A-Za-z0-9]+)*)*$")
CA_STATE_KO: dict[str, str] = {"installed": "설치", "installed-but-different-cert": "다른 인증서", "absent": "미설치",
                               "disabled": "사용자 비활성", "unknown": "확인 불가"}
PROXY_HOST_ERROR = "전역 프록시 호스트 형식 오류: 영숫자·'-'·'.' 만 허용, IPv6 리터럴 불가"

APEX_CACERTS = "/apex/com.android.conscrypt/cacerts"
SYSTEM_CACERTS = "/system/etc/security/cacerts"
DEVICE_TMP = "/data/local/tmp"
DOWNLOAD_DIR = "/sdcard/Download"
INSTALL_SCRIPT = f"{DEVICE_TMP}/xraygun_ca.sh"
UNINSTALL_SCRIPT = f"{DEVICE_TMP}/xraygun_ca_uninstall.sh"
INSTALL_OK_MARK = "XRAYGUN_CA_INSTALL_OK"
UNINSTALL_MARK = "XRAYGUN_CA_UNINSTALL"
_STATE_SUBDIR = "flows"
DEVICE_STATE_FILE = "device_state.json"
DEVICE_STATE_SCHEMA = "xraygun.device_state/1"
TOKEN_FILE = "ca_install.token"
TOKEN_TTL_S = 600
_SKEW_WARN_S = 2
# 기기 시각 차이의 실제 소비처: 후킹 서비스가 hello(deviceNow)로 잰 skew_ms 를 hook.observe/hook.probe 가 판정 창(귀속·우회 구간·세션
# 경계)과 증적 줄 시각에 적용한다 (D12). 저장 이벤트(jsonl)·후킹 패널은 기기 시각 그대로이고, 플로우·캡처 세션은 호스트 시각이므로 adb 로
# 잰 차이는 기록·참고용이며 어떤 창도 보정하지 않는다.
SKEW_NOTE = ("기기·호스트 시각 차이 {s}초 → 후킹 이벤트는 부착 시 hello 로 잰 차이로 판정 창·증적 표시에서 호스트 시각 보정(저장 이벤트는 기기 "
             "시각 유지), 플로우·캡처 세션은 호스트 시각 기준 (adb 측정값은 참고용)")
LAN_PLACEHOLDER = "<호스트 LAN 주소>"
PROXY_KEYS: tuple[str, ...] = ("http_proxy", "global_http_proxy_host", "global_http_proxy_port", "global_http_proxy_exclusion_list",
                               "global_proxy_pac_url")
PROBE_REQUEST = r"printf 'GET http://probe.invalid/ HTTP/1.0\r\nHost: probe.invalid\r\n\r\n'"
# 요청 뒤에도 nc 의 입력을 열어 둔다. printf 만 연결하면 입력이 끝나는 즉시 nc 가 송신을 닫고, adb reverse 는 이를 연결 종료로 전달해 프록시가 응답하기 전에
# 연결이 끊긴다 (Android 15 실기기 확인). sleep 은 배경으로 두어 응답을 받은 즉시 끝나게 한다.
PROBE_INPUT = f"({PROBE_REQUEST}; sleep 3 2>/dev/null &)"
CA_DOWNLOAD_URL: dict[str, str] = {"mitmproxy": "http://mitm.it", "burp": "http://burpsuite", "caido": "http://{listen}/ca.crt"}
USER_STORE_NOTE = "사용자 저장소 CA 는 targetSdk 24 이상 앱에서 기본 미신뢰 (NSC user 앵커 또는 debuggable 빌드에서만 신뢰)"
PERSISTENCE_NOTE = "시스템 CA 주입(tmpfs)은 재부팅 시 소멸 → 재부팅 후 재실행 필요"
NO_DISK_NOTE = "/system 파티션 직접 수정은 부트루프 위험으로 미지원 → tmpfs 방식 또는 Magisk/KernelSU 모듈 사용"
MODULE_NOTE = "영구 설치는 Magisk/KernelSU 모듈(APEX 지원 버전) 설치 후 재부팅 → 수동 단계"
NO_ROOT_NOTE = "시스템 CA 주입 사전 조건 미충족: 루트 셸 없음 (su 또는 adb root 필요)"

# 이름 속성 OID → 약칭 (OpenSSL 표기)
_NAME_OIDS: dict[str, str] = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "street", "2.5.4.10": "O", "2.5.4.11": "OU",
    "2.5.4.5": "serialNumber", "2.5.4.4": "SN", "2.5.4.42": "GN", "2.5.4.12": "title", "2.5.4.17": "postalCode",
    "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID",
}
_OID_BASIC_CONSTRAINTS = "2.5.29.19"
_OID_KEY_USAGE = "2.5.29.15"
_PEM_CERT_RX = re.compile(rb"-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----(.*?)-----END (?:X509 |TRUSTED )?CERTIFICATE-----", re.S)
_PRIVATE_KEY_RX = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_MAX_CERT_FILE = 1024 * 1024
_SAFE_TOOL_RX = re.compile(r"[^a-z0-9-]+")
_FORBIDDEN_IN_SCRIPT = ("remount", "avbctl", "magisk", "iptables", "disable-verity", "disable-verification")


# ---------------------------------------------------------------------------- DER 해석기 (표준 라이브러리)

def _tlv(buf: bytes, i: int) -> tuple[int, int, int, int]:
    """DER TLV 하나 → (태그, 머리 길이, 내용 길이, 끝 위치). 부정 길이·잘린 입력은 ValueError."""
    if i + 2 > len(buf):
        raise ValueError("DER 길이 부족")
    tag = buf[i]
    if tag & 0x1F == 0x1F:
        raise ValueError("DER 고번호 태그 미지원")
    length = buf[i + 1]
    head = 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or i + 2 + n > len(buf):
            raise ValueError("DER 길이 형식 오류")
        length = int.from_bytes(buf[i + 2:i + 2 + n], "big")
        head += n
    end = i + head + length
    if end > len(buf):
        raise ValueError("DER 내용 잘림")
    return tag, head, length, end


def _children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    """[start, end) 안의 TLV 목록 → [(태그, 시작, 내용 시작, 끝)]."""
    out: list[tuple[int, int, int, int]] = []
    i = start
    while i < end:
        tag, head, _length, stop = _tlv(buf, i)
        out.append((tag, i, i + head, stop))
        i = stop
    if i != end:
        raise ValueError("DER 구조 경계 불일치")
    return out


def _oid(data: bytes) -> str:
    if not data:
        raise ValueError("빈 OID")
    first = data[0]
    parts = [str(min(first // 40, 2)), str(first - 40 * min(first // 40, 2))]
    value = 0
    for b in data[1:]:
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _string_value(tag: int, data: bytes) -> str:
    if tag == 0x1E:                                      # BMPString
        return data.decode("utf-16-be", "replace")
    if tag == 0x1C:                                      # UniversalString
        return data.decode("utf-32-be", "replace")
    if tag == 0x14:                                      # T61String
        return data.decode("latin-1", "replace")
    return data.decode("utf-8", "replace")               # UTF8/Printable/IA5/Numeric/Visible


def _name(buf: bytes, start: int, end: int) -> str:
    """Name(SEQUENCE OF SET OF AttributeTypeAndValue) → 'CN=..., O=...' (인증서 내 순서)."""
    parts: list[str] = []
    for _tag, _s, rdn_start, rdn_end in _children(buf, start, end):
        for _t, _ss, atv_start, atv_end in _children(buf, rdn_start, rdn_end):
            items = _children(buf, atv_start, atv_end)
            if len(items) < 2:
                continue
            oid = _oid(buf[items[0][2]:items[0][3]])
            vtag, _vs, vstart, vend = items[1]
            parts.append(f"{_NAME_OIDS.get(oid, oid)}={_string_value(vtag, buf[vstart:vend])}")
    return ", ".join(parts)


def _time(tag: int, data: bytes) -> str:
    text = data.decode("ascii", "replace")
    if tag == 0x17:                                      # UTCTime YYMMDDHHMMSSZ
        year = int(text[:2])
        text = f"{1900 + year if year >= 50 else 2000 + year}{text[2:]}"
    if not text.endswith("Z") or len(text) < 15:
        raise ValueError("인증서 시각 형식 오류")
    dt = datetime.strptime(text[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_certificate(der: bytes) -> dict[str, Any]:
    """X.509 DER → {subject_der, subject, issuer, not_before, not_after, is_ca, key_cert_sign, end}."""
    tag, head, _length, cert_end = _tlv(der, 0)
    if tag != 0x30:
        raise ValueError("Certificate SEQUENCE 아님")
    tbs_tag, tbs_head, _tbs_len, tbs_end = _tlv(der, head)
    if tbs_tag != 0x30:
        raise ValueError("TBSCertificate SEQUENCE 아님")
    fields = _children(der, head + tbs_head, tbs_end)
    idx = 1 if fields and fields[0][0] == 0xA0 else 0
    if len(fields) < idx + 6:
        raise ValueError("TBSCertificate 필드 부족")
    issuer, validity, subject = fields[idx + 2], fields[idx + 3], fields[idx + 4]
    if issuer[0] != 0x30 or validity[0] != 0x30 or subject[0] != 0x30:
        raise ValueError("이름·유효기간 구조 오류")
    times = _children(der, validity[2], validity[3])
    if len(times) != 2:
        raise ValueError("유효기간 구조 오류")
    is_ca: bool | None = None
    key_cert_sign: bool | None = None
    for ftag, _fs, fstart, fend in fields[idx + 6:]:
        if ftag != 0xA3:
            continue
        seq = _children(der, fstart, fend)
        for _t, _s, ext_start, ext_end in (_children(der, seq[0][2], seq[0][3]) if seq else []):
            parts = _children(der, ext_start, ext_end)
            if len(parts) < 2 or parts[0][0] != 0x06:     # Extension ::= SEQUENCE { extnID OID, critical BOOLEAN?, extnValue OCTET STRING }
                raise ValueError("Extension 구조 오류")
            oid = _oid(der[parts[0][2]:parts[0][3]])
            value = parts[-1]
            if value[0] != 0x04:
                continue
            inner = der[value[2]:value[3]]
            if oid == _OID_BASIC_CONSTRAINTS:
                _it, ihead, _il, iend = _tlv(inner, 0)
                items = _children(inner, ihead, iend)
                is_ca = bool(items and items[0][0] == 0x01 and inner[items[0][2]:items[0][3]] not in (b"", b"\x00"))
            elif oid == _OID_KEY_USAGE:
                _bt, bhead, _bl, bend = _tlv(inner, 0)
                bits = inner[bhead + 1:bend]
                key_cert_sign = bool(bits and bits[0] & 0x04)
    return {"subject_der": der[subject[1]:subject[3]], "subject": _name(der, subject[2], subject[3]),
            "issuer": _name(der, issuer[2], issuer[3]), "not_before": _time(times[0][0], der[times[0][2]:times[0][3]]),
            "not_after": _time(times[1][0], der[times[1][2]:times[1][3]]), "is_ca": is_ca, "key_cert_sign": key_cert_sign,
            "end": cert_end}


def _der_from_bytes(data: bytes) -> tuple[bytes, str, bool]:
    """PEM(첫 인증서 블록) 또는 DER → (인증서 DER, 'pem'|'der', 개인 키 포함 여부). 인증서가 아니면 ValueError."""
    data = bytes(data)
    private = bool(_PRIVATE_KEY_RX.search(data))
    m = _PEM_CERT_RX.search(data)
    if m:
        try:
            der = base64.b64decode(b"".join(m.group(1).split()), validate=True)
        except (ValueError, base64.binascii.Error) as e:
            raise ValueError("PEM 본문 base64 해석 실패") from e
        fmt = "pem"
    elif data[:1] == b"\x30":
        der, fmt = data, "der"
    else:
        raise ValueError("PEM·DER X.509 아님")
    end = _parse_certificate(der)["end"]
    return der[:end], fmt, private


def subject_hash_old(data: bytes) -> str:
    """openssl x509 -subject_hash_old 와 같은 값: 주체 Name DER 의 MD5 앞 4바이트를 리틀엔디언 정수로 읽은 8자리 16진수 (PEM·DER)."""
    der, _fmt, _private = _der_from_bytes(data)
    digest = hashlib.md5(_parse_certificate(der)["subject_der"], usedforsecurity=False).digest()
    return "%08x" % struct.unpack("<I", digest[:4])[0]


def cert_fingerprint_sha256(data: bytes) -> str:
    """인증서 DER 의 SHA-256 지문 (소문자 16진수 64자, PEM·DER)."""
    der, _fmt, _private = _der_from_bytes(data)
    return hashlib.sha256(der).hexdigest()


def fingerprint_display(sha256_hex: str) -> str:
    """'ab12…' → 'AB:12:…' (openssl x509 -fingerprint -sha256 표기)."""
    return ":".join(sha256_hex[i:i + 2] for i in range(0, len(sha256_hex), 2)).upper()


@dataclass(frozen=True)
class CaIdentity:
    """프록시 CA 식별 정보. hash 는 Android 저장소 파일 이름(<hash>.0)의 subject_hash_old, sha256 은 DER 지문(소문자 16진수)."""

    hash: str
    sha256: str
    subject: str
    issuer: str
    not_after: str | None
    is_ca: bool | None
    not_before: str | None = None
    key_cert_sign: bool | None = None
    path: str | None = None
    format: str = "der"
    private_key_present: bool = False
    der: bytes = field(default=b"", repr=False, compare=False)

    def pem(self) -> bytes:
        """인증서만 담은 PEM (64자 줄바꿈). 원본 파일에 개인 키가 있어도 포함하지 않는다."""
        body = base64.b64encode(self.der).decode("ascii")
        lines = [body[i:i + 64] for i in range(0, len(body), 64)]
        return ("-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n").encode("ascii")

    @property
    def self_signed(self) -> bool:
        return self.subject == self.issuer

    def problems(self) -> list[str]:
        """시스템 저장소 주입을 막는 문제 (CA:FALSE, keyCertSign 없음)."""
        out: list[str] = []
        if self.is_ca is False:
            out.append("CA 인증서 아님(basicConstraints CA:FALSE) → 프록시 CA 파일 확인")
        if self.key_cert_sign is False:
            out.append("keyUsage 에 keyCertSign 없음 → 인증서 서명용 CA 아님, 프록시 CA 파일 확인")
        return out

    def lines(self) -> list[str]:
        ca = {True: "CA:TRUE", False: "CA:FALSE", None: "CA 여부 미표기(basicConstraints 없음)"}[self.is_ca]
        sign = {True: "keyCertSign 있음", False: "keyCertSign 없음", None: "keyUsage 미표기"}[self.key_cert_sign]
        out = [f"프록시 CA 식별: subject_hash_old={self.hash}, SHA-256={fingerprint_display(self.sha256)}",
               f"주체 {self.subject} / 발급자 {self.issuer} / 유효기간 {self.not_before} 부터 {self.not_after} 까지 / {ca} / {sign}"]
        if self.private_key_present:
            out.append("개인 키 포함 파일 → 인증서만 추출해 사용 (개인 키는 기기로 전송하지 않음)")
        out += self.problems()
        return out

    def to_dict(self) -> dict[str, Any]:
        return {"hash": self.hash, "sha256": self.sha256, "subject": self.subject, "issuer": self.issuer, "not_before": self.not_before,
                "not_after": self.not_after, "is_ca": self.is_ca, "key_cert_sign": self.key_cert_sign, "path": self.path,
                "format": self.format, "private_key_present": self.private_key_present, "self_signed": self.self_signed}


def ca_identity_from_bytes(data: bytes, *, path: str | None = None) -> CaIdentity:
    """PEM·DER 바이트 → CaIdentity. 인증서가 아니면 ValueError."""
    der, fmt, private = _der_from_bytes(data)
    info = _parse_certificate(der)
    digest = hashlib.md5(info["subject_der"], usedforsecurity=False).digest()
    return CaIdentity(hash="%08x" % struct.unpack("<I", digest[:4])[0], sha256=hashlib.sha256(der).hexdigest(), subject=info["subject"],
                      issuer=info["issuer"], not_after=info["not_after"], is_ca=info["is_ca"], not_before=info["not_before"],
                      key_cert_sign=info["key_cert_sign"], path=path, format=fmt, private_key_present=private, der=der)


def ca_identity(path: str | os.PathLike[str]) -> CaIdentity:
    """CA 파일(PEM 또는 DER) → CaIdentity. 파일 없음·크기 초과·해석 실패는 ValueError (한국어 문구)."""
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"인증서 파일 없음: {p}")
    if p.stat().st_size > _MAX_CERT_FILE:
        raise ValueError(f"인증서 파일 크기 상한(1MB) 초과: {p}")
    try:
        return ca_identity_from_bytes(p.read_bytes(), path=str(p))
    except ValueError as e:
        raise ValueError(f"인증서 해석 실패: {p} (PEM·DER X.509 아님: {e})") from e


def demo_ca_file(directory: str | os.PathLike[str]) -> Path:
    """시뮬레이션 기기(DemoAdb)가 신뢰하는 데모 프록시 CA(공개 인증서)를 directory/xraygun-demo-ca.pem 으로 기록 (--demo 용)."""
    from .checks.demo import DEMO_CA_PEM
    target = Path(directory) / "xraygun-demo-ca.pem"
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.is_file() or target.read_bytes() != DEMO_CA_PEM:
        target.write_bytes(DEMO_CA_PEM)
    return target


# ---------------------------------------------------------------------------- 공통 도우미

def _unset(value: str | None) -> bool:
    return value is None or value.strip() in ("", "null", ":0", "0")


def _now(now: float | None) -> float:
    return time.time() if now is None else float(now)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).astimezone().isoformat(timespec="seconds")


def validate_proxy_target(host: Any, port: Any) -> tuple[str, int]:
    """기기 전역 프록시 대상 검증 (AOSP ProxyUtils.validate 와 같은 규칙). 오류는 ValueError (한국어 문구)."""
    host_text = str(host or "").strip()
    if ":" in host_text or "[" in host_text or not PROXY_HOST_RX.match(host_text):
        raise ValueError(PROXY_HOST_ERROR)
    if isinstance(port, bool):
        raise ValueError(f"전역 프록시 포트 형식 오류: 1 이상 65535 이하 정수 (현재 값: {port!r})")
    try:
        number = int(str(port).strip())
    except (TypeError, ValueError):
        raise ValueError(f"전역 프록시 포트 형식 오류: 1 이상 65535 이하 정수 (현재 값: {port!r})") from None
    if not 1 <= number <= 65535:
        raise ValueError(f"전역 프록시 포트 형식 오류: 1 이상 65535 이하 정수 (현재 값: {port!r})")
    return host_text, number


def parse_proxy_target(text: str) -> tuple[str, int]:
    """'HOST:PORT' → (host, port). 포트 누락·IPv6 리터럴·형식 오류는 ValueError."""
    raw = str(text or "").strip()
    if raw.startswith("[") or raw.count(":") > 1:
        raise ValueError(PROXY_HOST_ERROR)
    host, sep, port = raw.rpartition(":")
    if not sep:
        raise ValueError(f"프록시 주소는 HOST:PORT 형식 (현재 값: {raw!r})")
    return validate_proxy_target(host, port)


def _settings_get(adb: Any, key: str) -> str | None:
    try:
        return adb.shell(f"settings get global {key}").strip()
    except AdbError:
        return None


def _reverse_list(adb: Any) -> list[dict[str, str]] | None:
    """adb reverse --list → [{remote, local}] (조회 실패는 None). 줄 형식 '<전송> <원격> <로컬>' (예: UsbFfs tcp:8080 tcp:8080)."""
    try:
        out = adb.run(["reverse", "--list"])
    except AdbError:
        return None
    rows: list[dict[str, str]] = []
    for line in out.splitlines():
        specs = [t for t in line.split() if re.match(r"^(tcp|localabstract|localreserved|localfilesystem|jdwp|vsock):", t)]
        if len(specs) >= 2:
            rows.append({"remote": specs[-2], "local": specs[-1]})
    return rows


def _sdk(adb: Any) -> int | None:
    try:
        out = adb.shell("getprop ro.build.version.sdk").strip()
    except AdbError:
        return None
    return int(out) if out.isdigit() else None


def _root_access(adb: Any) -> str | None:
    """루트 셸 경로: 'adb-root' (adb shell uid 0) | 'su' (su -c id → uid=0) | None."""
    if shell_uid(adb) == 0:
        return "adb-root"
    try:
        out = adb.shell("su -c id 2>&1", timeout=15)
    except AdbError:
        return None
    return "su" if re.search(r"\buid=0\b", out) else None


def _root_cmd(access: str, inner: str) -> str:
    if access == "adb-root":
        return f"sh -c {shell_quote(inner)} 2>&1"
    return f"su -c {shell_quote(inner)} 2>&1"


def _root_list(adb: Any, access: str, directory: str) -> list[str] | None:
    """루트 셸 ls 결과 이름 목록. 디렉터리 없음은 빈 목록, 권한·명령 오류는 None."""
    try:
        out = adb.shell(_root_cmd(access, f"ls {directory}"), timeout=20)
    except AdbError:
        return None
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    if any("no such file" in line.lower() for line in lines):
        return []
    if any(("denied" in line.lower()) or ("not found" in line.lower()) or ("inaccessible" in line.lower()) for line in lines):
        return None
    return [line.rsplit("/", 1)[-1] for line in lines]


def _root_read(adb: Any, access: str, path: str) -> bytes:
    if access == "adb-root":
        return adb.exec_out(["cat", path])
    return adb.exec_out(["su", "-c", f"cat {shell_quote(path)}"])


def _fingerprint_or_none(data: bytes) -> str | None:
    try:
        der, _fmt, _private = _der_from_bytes(data)
    except ValueError:
        return None
    return hashlib.sha256(der).hexdigest()


def _zygote_pids(adb: Any) -> list[int]:
    pids: set[int] = set()
    for name in ("zygote64", "zygote"):
        try:
            out = adb.shell(f"pidof {name}")
        except AdbError:
            continue
        pids.update(int(t) for t in out.split() if t.isdigit())
    return sorted(pids)


def _app_pids(adb: Any, zygote_pids: list[int]) -> list[int]:
    """zygote 의 자식 프로세스(실행 중 앱) pid 목록 (ps 머리글의 PID·PPID 열 기준)."""
    if not zygote_pids:
        return []
    try:
        out = adb.shell("ps -A -o PID,PPID,NAME")
    except AdbError:
        return []
    lines = [line.split() for line in out.splitlines() if line.strip()]
    if not lines or "PID" not in lines[0] or "PPID" not in lines[0]:
        return []
    pid_col, ppid_col = lines[0].index("PID"), lines[0].index("PPID")
    zset = set(zygote_pids)
    out_pids: list[int] = []
    for row in lines[1:]:
        if len(row) > max(pid_col, ppid_col) and row[pid_col].isdigit() and row[ppid_col].isdigit() and int(row[ppid_col]) in zset:
            out_pids.append(int(row[pid_col]))
    return sorted(set(out_pids))


def _boot_id(adb: Any) -> str | None:
    try:
        out = adb.shell("cat /proc/sys/kernel/random/boot_id").strip()
    except AdbError:
        return None
    return out if re.fullmatch(r"[0-9a-fA-F-]{8,64}", out) else None


def _device_label(adb: Any) -> str:
    return str(getattr(adb, "serial", None) or getattr(adb, "description", "") or "")


# ---------------------------------------------------------------------------- 기기 상태 기록 (evidence_dir/flows/device_state.json)

def bind_demo_device(adb: Any, evidence_dir: str | os.PathLike[str] | None) -> None:
    """시뮬레이션 기기(DemoAdb)의 프록시·CA 상태를 증적 디렉터리의 flows/demo_device.json 에 연결 (bind_evidence_dir 가 있는 백엔드만;
    실기기 Adb 는 무시). 헬퍼마다 호출해 proxy set → proxy status, ca install → ca check 가 CLI 호출·서버 사이에서 이어지게 한다 (E2E-10)."""
    binder = getattr(adb, "bind_evidence_dir", None)
    if evidence_dir is None or not callable(binder):
        return
    try:
        binder(evidence_dir)
    except Exception:  # noqa: BLE001 - 상태 파일 문제는 시뮬레이션 동작을 막지 않는다
        return


def device_state_path(evidence_dir: str | os.PathLike[str]) -> Path:
    return Path(evidence_dir) / _STATE_SUBDIR / DEVICE_STATE_FILE


def load_device_state(evidence_dir: str | os.PathLike[str]) -> dict[str, Any]:
    """device_state.json → 사전 (없음·손상은 빈 상태). 키: device(proxy 와 reverse 를 적은 기기), proxy{original, applied, usb, time}, reverse[포트],
    others{다른 기기: {proxy, reverse}}, ca_install{...}."""
    path = device_state_path(evidence_dir)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"schema": DEVICE_STATE_SCHEMA}
    if not isinstance(data, dict):
        return {"schema": DEVICE_STATE_SCHEMA}
    data.setdefault("schema", DEVICE_STATE_SCHEMA)
    reverse = data.get("reverse")
    data["reverse"] = sorted({int(p) for p in reverse if isinstance(p, int) or str(p).isdigit()}) if isinstance(reverse, list) else []
    return data


def _device_key(adb: Any) -> str:
    """기기를 구분하는 값: USB 와 Wi-Fi 로 연결해도 같은 ro.serialno, 읽지 못하면 adb 시리얼."""
    try:
        serial = str(adb.shell("getprop ro.serialno") or "").strip()
    except AdbError:
        serial = ""
    return serial if re.fullmatch(r"[\w.:-]{4,64}", serial) and serial != "unknown" else _device_label(adb)


def _own_state(adb: Any, state: dict[str, Any]) -> dict[str, Any]:
    """기록을 지금 연결한 기기의 것으로 바꾼다. 다른 기기의 프록시와 reverse 기록은 others 에 두고 그 기기를 다시 연결했을 때 쓴다:
    기기를 바꾼 뒤의 proxy restore 가 앞 기기의 프록시 값을 넣지 않게 한다. 기기를 적지 않은 이전 기록은 지금 기기의 것으로 본다."""
    key, owner = _device_key(adb), str(state.get("device") or "")
    if not key:
        return state
    state["device"] = key
    if owner in ("", key):
        return state
    others = dict(state.get("others") or {})
    left = {name: state.pop(name) for name in ("proxy", "reverse") if state.get(name)}
    if left:
        others[owner] = left
    state.update(others.pop(key, None) or {})
    state.setdefault("reverse", [])
    state["others"] = others
    return state


def save_device_state(evidence_dir: str | os.PathLike[str], state: dict[str, Any]) -> Path:
    """device_state.json 원자적 기록 (임시 파일 후 교체). 반환: 파일 경로."""
    path = device_state_path(evidence_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = dict(state or {})
    data["schema"] = DEVICE_STATE_SCHEMA
    data["updated"] = _iso(time.time())
    data["reverse"] = sorted({int(p) for p in data.get("reverse") or [] if isinstance(p, int) or str(p).isdigit()})
    fd, tmp = tempfile.mkstemp(prefix=".device_state.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return path


def _evidence_ref(evidence_dir: str | os.PathLike[str], path: Path) -> str:
    try:
        return str(PurePosixPath(*path.resolve().relative_to(Path(evidence_dir).resolve()).parts))
    except ValueError:
        return str(PurePosixPath(_STATE_SUBDIR, path.name))


# ---------------------------------------------------------------------------- 프록시 상태·설정·해제·프로브·복구

def android_proxy_status(adb: Any, *, now: Any = None, evidence_dir: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """전역 프록시(settings global 5개 키), adb reverse 목록, 네트워크별 프록시(dumpsys), 기기 시각 차이(date +%s)."""
    from .checks.android_extra import parse_network_proxies

    bind_demo_device(adb, evidence_dir)
    values = {key: _settings_get(adb, key) for key in PROXY_KEYS}
    lines: list[str] = []
    errors: list[str] = []
    if all(v is None for v in values.values()):
        errors.append("settings 조회 실패 → adb shell settings 명령 사용 가능 여부 확인")
    http_proxy = values["http_proxy"]
    host_key, port_key = values["global_http_proxy_host"], values["global_http_proxy_port"]
    if not _unset(http_proxy):
        global_proxy: str | None = str(http_proxy)
    elif not _unset(host_key):
        global_proxy = f"{host_key}:{port_key if not _unset(port_key) else 8080}"
    else:
        global_proxy = None
    host, port = None, None
    if global_proxy:
        host, _sep, port_text = global_proxy.rpartition(":")
        if not _sep:
            host, port_text = global_proxy, "8080"           # 포트 생략 시 AOSP 기본 8080
        port = int(port_text) if port_text.isdigit() else None
        lines.append(f"전역 HTTP 프록시 설정: {host}:{port if port is not None else port_text} (settings global http_proxy)")
    else:
        lines.append("전역 프록시 미설정")
    if not _unset(values["global_http_proxy_exclusion_list"]):
        lines.append(f"예외 목록: {values['global_http_proxy_exclusion_list']} (http_proxy 가 비어 있을 때 부팅 시에만 적용)")
    if not _unset(values["global_proxy_pac_url"]):
        lines.append(f"PAC 주소: {values['global_proxy_pac_url']} (http_proxy 삭제 후 재부팅 시 적용)")
    reverse = _reverse_list(adb)
    if reverse is None:
        lines.append("adb reverse 조회 실패 → USB 연결 상태 확인 (Wi-Fi adb 는 reverse 미지원 가능)")
    elif reverse:
        lines += [f"adb reverse: 기기 {r['remote']} → 호스트 {r['local']}" for r in reverse]
    else:
        lines.append("adb reverse 항목 없음")
    if host in ("127.0.0.1", "localhost") and port is not None and reverse is not None and not any(r["remote"] == f"tcp:{port}" for r in reverse):
        lines.append(f"adb reverse 항목 소실 → 재등록 필요 (xraygun proxy set --usb {port}, adb root 또는 재연결 후 발생)")
    try:
        connectivity = adb.shell("dumpsys connectivity 2>/dev/null | grep -iE 'HttpProxy|Proxy' || true", timeout=30)
        wifi = adb.shell("dumpsys wifi 2>/dev/null | grep -iE 'HTTP proxy|Proxy settings|PAC' || true", timeout=30)
        network = parse_network_proxies(connectivity, wifi)
    except AdbError:
        network = []
    if network:
        lines.append("네트워크별 프록시(Wi-Fi 설정): " + ", ".join(network))
    clock = now if callable(now) else time.time
    device_epoch: int | None = None
    skew: int | None = None
    try:
        before = clock()
        out = adb.shell("date +%s").strip()
        after = clock()
        if out.isdigit():
            device_epoch = int(out)
            skew = int(round(device_epoch - (before + after) / 2.0))
    except AdbError:
        pass
    if skew is not None and abs(skew) > _SKEW_WARN_S:
        lines.append(SKEW_NOTE.format(s=skew))
    return {"http_proxy": http_proxy, "global_proxy": global_proxy, "host": host, "port": port,
            "exclusion_list": values["global_http_proxy_exclusion_list"], "pac_url": values["global_proxy_pac_url"],
            "settings": values, "reverse": reverse or [], "reverse_ok": reverse is not None, "network_proxies": network,
            "device_epoch": device_epoch, "device_skew_s": skew, "lines": lines, "errors": errors}


def _classify_probe(host: str, port: int, text: str) -> dict[str, Any]:
    out = (text or "").replace("\r\n", "\n")
    first = next((line.strip() for line in out.splitlines() if line.strip()), "")
    low = out.lower()
    status = re.match(r"^HTTP/\d(?:\.\d)?\s+(\d{3})", first)
    result: dict[str, Any] = {"host": host, "port": port, "http_status": None, "server": None, "output": out[:300]}
    if status:
        code = int(status.group(1))
        server = re.search(r"(?im)^server:\s*(.+)$", out)
        result.update(http_status=code, server=server.group(1).strip() if server else None)
        if "request destination unknown" in low:
            result.update(ok=False, status="dnat",
                          line=f"프록시 응답 {code} (Request destination unknown) → DNAT 대상이 mitmproxy regular 모드, "
                               "WireGuard 모드 또는 Burp/Caido invisible proxying 필요")
        else:
            label = result["server"] or f"HTTP {code}"
            result.update(ok=True, status="reachable", line=f"프록시 도달성 확인: 기기 → {host}:{port} HTTP 응답 수신 ({label})")
        return result
    if "connection refused" in low:
        hint = f"adb reverse tcp:{port} 등록·호스트 리스너 실행 확인" if host in ("127.0.0.1", "localhost") else "리스너 바인딩 주소·포트 확인"
        result.update(ok=False, status="refused", line=f"프록시 도달 실패: 연결 거부 → {hint}")
    elif "timeout" in low or "timed out" in low:
        result.update(ok=False, status="timeout",
                      line="프록시 도달 실패: 시간 초과 → Wi-Fi 클라이언트 격리 또는 방화벽 확인, USB(adb reverse) 전환 권고")
    elif "no route to host" in low or "network is unreachable" in low:
        result.update(ok=False, status="unreachable", line="프록시 도달 실패: 경로 없음 → 기기·호스트 네트워크 대역 확인 (같은 Wi-Fi 또는 USB 전송)")
    elif "bad address" in low or "unknown host" in low or "not known" in low:
        result.update(ok=False, status="dns", line=f"프록시 호스트 이름 해석 실패: {host} → IP 주소로 지정")
    elif "/dev/tcp" in low or "redirection failure" in low:
        result.update(ok=False, status="no-tool",
                      line="기기 셸에 nc 없음, /dev/tcp 미지원(mksh) → 프로브 불가, 기기 브라우저로 프록시 경유 접속 확인")
    elif not first:
        result.update(ok=False, status="no-response", line=f"프록시 응답 없음 → {host}:{port} 리스너가 HTTP 프록시인지 확인")
    else:
        result.update(ok=False, status="error", line=f"프록시 프로브 실패: {first[:120]}")
    return result


def android_proxy_probe(adb: Any, host: Any, port: Any, *, evidence_dir: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """기기 → 프록시 도달성: toybox nc -w 3 으로 HTTP/1.0 요청 후 상태 줄 해석 (nc 부재 시 /dev/tcp 대체 시도)."""
    bind_demo_device(adb, evidence_dir)
    host, port = validate_proxy_target(host, port)
    cmd = f"{PROBE_INPUT} | nc -w 3 {shell_quote(host)} {port} 2>&1 | head -c 300"
    try:
        out = adb.shell(cmd, timeout=15)
    except AdbError as e:
        text = str(e)
        if "timed out" in text.lower() or "timeout" in text.lower():
            result = _classify_probe(host, port, "")
            result.update(ok=False, status="no-response", line=f"프록시 응답 없음(15초) → {host}:{port} 리스너가 HTTP 프록시인지 확인")
        else:
            result = _classify_probe(host, port, text)
            result.update(ok=False, status="error", line=f"프록시 프로브 실패: {text[:160]}")
        result["command"] = cmd
        return result
    low = out.lower()
    if re.search(r"\bnc: (inaccessible or not found|not found)|nc: no such file", low):
        fallback = (f"(exec 3<>/dev/tcp/{host}/{port} && {PROBE_REQUEST} >&3 && head -c 300 <&3) 2>&1")
        try:
            out = adb.shell(fallback, timeout=15)
            cmd = fallback
        except AdbError as e:
            out = str(e)
        if not re.match(r"^HTTP/", out.strip()) and "refused" not in out.lower():
            out = out if "/dev/tcp" in out else f"/dev/tcp: {out}"
    result = _classify_probe(host, port, out)
    result["command"] = cmd
    return result


def android_proxy_set(adb: Any, host: Any, port: Any, *, usb: bool = False, evidence_dir: str | os.PathLike[str] | None = None,
                      probe: bool = True) -> dict[str, Any]:
    """기기 전역 프록시 설정: (USB) adb reverse → settings put global http_proxy → 재확인 → 도달성 프로브.

    usb=True 면 host 는 127.0.0.1 로 고정. evidence_dir 이 있으면 첫 기기 쓰기 전에 device_state.json 에 도구 적용 전 값(도구가 남긴 값을
    사용자가 바꾸지 않은 동안 유지)·적용 값·등록할 reverse 포트를 기록 (중단 후에도 xraygun proxy restore 가능). 실행 중 KeyboardInterrupt 는 이 호출 이전
    값으로 되돌린 뒤 다시 전달.
    """
    bind_demo_device(adb, evidence_dir)
    if usb:
        host = "127.0.0.1"
    host, port = validate_proxy_target(host, port)
    previous = {key: _settings_get(adb, key) for key in PROXY_KEYS[:4]}
    target = f"{host}:{port}"
    lines: list[str] = []
    reverse_needed = False
    if usb:
        existing = _reverse_list(adb) or []
        reverse_needed = not any(r["remote"] == f"tcp:{port}" for r in existing)
    if evidence_dir is not None:
        state = _own_state(adb, load_device_state(evidence_dir))
        proxy = dict(state.get("proxy") or {})
        now, left = previous.get("http_proxy"), proxy.get("applied")
        if "original" not in proxy or not (_unset(now) and _unset(left)) and str(now or "").strip() != str(left or "").strip():
            proxy["original"] = previous                      # 지금 값이 도구가 남긴 값(해제했으면 없음)과 다르면 그 뒤에 사용자가 바꾼 값이다
        proxy.update(applied=target, usb=usb, time=_iso(time.time()))
        state["proxy"] = proxy
        if reverse_needed:
            state["reverse"] = sorted(set(state.get("reverse") or []) | {port})
        save_device_state(evidence_dir, state)
    reverse_added: list[int] = []
    proxy_written = False
    try:
        if usb:
            if reverse_needed:
                adb.run(["reverse", f"tcp:{port}", f"tcp:{port}"])
                reverse_added.append(port)
            else:
                lines.append(f"adb reverse tcp:{port} 기존 항목 사용")
            lines.append(f"USB 전송 구성: adb reverse tcp:{port} → 호스트 {port}, 기기 프록시 127.0.0.1:{port}")
        adb.shell(f"settings put global http_proxy {shell_quote(target)}")
        proxy_written = True
        readback = (_settings_get(adb, "http_proxy") or "").strip()
        ok = readback == target
        lines.append(f"전역 HTTP 프록시 설정: {target} (settings global http_proxy)" if ok
                     else f"전역 HTTP 프록시 재확인 불일치: 기록 {target}, 조회 {readback or '없음'} → 기기 settings 권한 확인")
        result_probe = android_proxy_probe(adb, host, port) if probe else None
    except (KeyboardInterrupt, AdbError):
        # 기기 쓰기 실패(adb reverse·settings put)도 Ctrl-C 와 같이 되돌린다: 미리 쓴 device_state.json 기록이 적용되지 않은 프록시·reverse 를
        # 주장하지 않게 (RD-07). 되돌리기 자체가 실패하면 기록을 남겨 xraygun proxy restore 로 복구할 수 있게 한다.
        try:
            _undo_set(adb, previous, reverse_added, evidence_dir, restore_proxy=proxy_written, planned_reverse=[port] if reverse_needed else [])
        except AdbError:
            pass
        raise
    if result_probe is not None:
        lines.append(result_probe["line"])
    return {"ok": ok, "host": host, "port": port, "usb": usb, "target": target, "previous": previous, "reverse_added": reverse_added,
            "readback": readback, "probe": result_probe, "lines": lines}


def _undo_set(adb: Any, previous: dict[str, Any], reverse_added: list[int], evidence_dir: str | os.PathLike[str] | None, *,
              restore_proxy: bool = True, planned_reverse: Iterable[int] = ()) -> None:
    """proxy set 중단·실패 처리: 이 호출 이전 http_proxy 값 복구(restore_proxy=False 면 아직 쓰지 않은 것이므로 생략), 이 호출이 등록한
    reverse 제거, 기록 갱신. 기록에서는 실제로 제거된 포트와 등록하려다 못 한 포트(planned_reverse)만 지운다 (제거 실패분은 남겨
    xraygun proxy restore 가 다시 시도)."""
    result = android_proxy_restore(adb, {"proxy": {"original": previous} if restore_proxy else {}, "reverse": reverse_added}, evidence_dir=None)
    if evidence_dir is None:
        return
    gone = set(result.get("reverse_removed") or []) | {int(p) for p in planned_reverse if p not in reverse_added}
    state = load_device_state(evidence_dir)
    proxy = dict(state.get("proxy") or {})
    if proxy.get("original") == previous:
        state.pop("proxy", None)                              # 첫 적용이 중단됨: 기록할 변경 없음
    elif proxy:
        proxy["applied"] = previous.get("http_proxy")
        state["proxy"] = proxy
    state["reverse"] = [p for p in state.get("reverse") or [] if p not in gone]
    save_device_state(evidence_dir, state)


def _clear_global_proxy(adb: Any) -> tuple[bool, str | None]:
    """http_proxy=:0 기록(실시간 해제) → global_http_proxy_host 비었는지 확인 → 키 삭제. 반환: (해제 확인, 남은 host 값)."""
    adb.shell("settings put global http_proxy :0")
    host_after = _settings_get(adb, "global_http_proxy_host")
    adb.shell("settings delete global http_proxy")
    return _unset(host_after), host_after


def _remove_reverse(adb: Any, ports: list[int], lines: list[str]) -> list[int]:
    removed: list[int] = []
    for port in sorted(set(int(p) for p in ports)):
        try:
            adb.run(["reverse", "--remove", f"tcp:{port}"])
            removed.append(port)
            lines.append(f"adb reverse tcp:{port} 제거")
        except AdbError as e:
            if "not found" in str(e).lower():
                removed.append(port)
                lines.append(f"adb reverse tcp:{port} 이미 없음")
            else:
                lines.append(f"adb reverse tcp:{port} 제거 실패: {str(e)[:120]}")
    return removed


def android_proxy_clear(adb: Any, *, evidence_dir: str | os.PathLike[str] | None = None, ports: list[int] | None = None) -> dict[str, Any]:
    """전역 프록시 해제 (http_proxy=:0 → 확인 → 키 삭제) 와 도구가 등록한 adb reverse 제거 (ports 또는 device_state.json 의 기록)."""
    bind_demo_device(adb, evidence_dir)
    lines: list[str] = []
    cleared, host_after = _clear_global_proxy(adb)
    lines.append("전역 HTTP 프록시 해제 완료 (http_proxy=:0 기록 → 키 삭제)" if cleared
                 else f"전역 HTTP 프록시 해제 확인 실패: global_http_proxy_host={host_after} → 기기 재부팅 후 재확인")
    state = _own_state(adb, load_device_state(evidence_dir)) if evidence_dir is not None else {}
    targets = list(ports) if ports is not None else list(state.get("reverse") or [])
    removed = _remove_reverse(adb, targets, lines)
    if evidence_dir is not None:
        proxy = dict(state.get("proxy") or {})
        if proxy:
            proxy.update(applied=None, cleared=_iso(time.time()))
            state["proxy"] = proxy                              # 원래 값은 proxy restore 용으로 유지
        state["reverse"] = [p for p in state.get("reverse") or [] if p not in removed]
        save_device_state(evidence_dir, state)
    return {"ok": cleared, "cleared": cleared, "host_after": host_after, "reverse_removed": removed, "lines": lines}


def android_proxy_restore(adb: Any, state: dict[str, Any] | None, *, evidence_dir: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """device_state.json 기준 복구: 도구 적용 전 http_proxy 값(없었으면 해제)과 도구가 등록한 adb reverse 제거."""
    bind_demo_device(adb, evidence_dir)
    state = dict(state or {})
    if state.get("device"):
        state = _own_state(adb, state)
    lines: list[str] = []
    proxy = state.get("proxy") or {}
    original = proxy.get("original") or {}
    restored: str | None = None
    ok = True
    if proxy:
        value = original.get("http_proxy") if isinstance(original, dict) else None
        if not _unset(value):
            adb.shell(f"settings put global http_proxy {shell_quote(str(value))}")
            readback = (_settings_get(adb, "http_proxy") or "").strip()
            ok = readback == str(value)
            restored = str(value)
            lines.append(f"전역 HTTP 프록시 복구: {value} (도구 적용 전 값)" if ok
                         else f"전역 HTTP 프록시 복구 재확인 불일치: 기록 {value}, 조회 {readback or '없음'}")
        else:
            ok, _host_after = _clear_global_proxy(adb)
            lines.append("전역 HTTP 프록시 복구: 미설정 (http_proxy=:0 기록 → 키 삭제)")
    else:
        lines.append("복구할 프록시 기록 없음 (device_state.json)")
        if others := sorted(state.get("others") or {}):
            lines.append(f"다른 기기의 기록 있음 ({', '.join(others)}) → 그 기기를 연결한 뒤 다시 실행")
    removed = _remove_reverse(adb, list(state.get("reverse") or []), lines)
    if state.get("ca_install"):
        lines.append("시스템 CA 주입 기록 존재 → xraygun ca uninstall 또는 재부팅으로 원복")
    if evidence_dir is not None:
        current = load_device_state(evidence_dir)
        if current.get("device"):
            current = _own_state(adb, current)
        current.pop("proxy", None)
        current["reverse"] = [p for p in current.get("reverse") or [] if p not in removed]
        save_device_state(evidence_dir, current)
    return {"ok": ok, "restored": restored, "reverse_removed": removed, "lines": lines}


# ---------------------------------------------------------------------------- CA 신뢰 확인·전송

def _store_state(adb: Any, directory: str, identity: CaIdentity) -> dict[str, Any]:
    """<directory>/<hash>.* 목록과 지문 비교 → {dir, state, files[{path, sha256, match}]}."""
    try:
        out = adb.shell(f"ls -l {directory}/{identity.hash}.* 2>&1")
    except AdbError as e:
        return {"dir": directory, "state": "unknown", "files": [], "error": str(e)[:160]}
    paths = sorted(set(re.findall(rf"({re.escape(directory)}/{identity.hash}\.\d+)\b", out)))
    if not paths:
        state = "unknown" if "permission denied" in out.lower() else "absent"
        return {"dir": directory, "state": state, "files": []}
    files = []
    for path in paths:
        try:
            fp = _fingerprint_or_none(adb.exec_out(["cat", path]))
        except AdbError:
            fp = None
        files.append({"path": path, "sha256": fp, "match": fp == identity.sha256})
    state = "installed" if any(f["match"] for f in files) else "installed-but-different-cert"
    return {"dir": directory, "state": state, "files": files}


def android_ca_check(adb: Any, identity: CaIdentity, *, user: int = 0, state: dict[str, Any] | None = None,
                     evidence_dir: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """프록시 CA 의 기기 저장소별 설치 상태와 ca_trust 판정.

    SDK 34 이상·APEX 비어 있지 않음·system.certs.enabled≠true 이면 APEX 가 유효 시스템 저장소. 루트 셸이면 사용자 저장소
    (cacerts-added, cacerts-removed)와 zygote 마운트 네임스페이스의 보임 여부도 확인. state(device_state.json)에 주입 기록이 있고
    boot_id 가 바뀌었으면 재부팅으로 주입이 소멸했음을 알린다.
    """
    bind_demo_device(adb, evidence_dir)
    lines = list(identity.lines()[:1])
    sdk = _sdk(adb)
    certs_enabled = False
    apex_entries: int | None = None
    if sdk is not None and sdk >= 34:
        try:
            certs_enabled = adb.shell("getprop system.certs.enabled").strip().lower() == "true"
            count = adb.shell(f"ls {APEX_CACERTS} 2>/dev/null | wc -l").strip()
            apex_entries = int(count) if count.isdigit() else None
        except AdbError:
            apex_entries = None
    use_apex = sdk is not None and sdk >= 34 and not certs_enabled and (apex_entries or 0) > 0
    effective = APEX_CACERTS if use_apex else SYSTEM_CACERTS
    lines.append(f"시스템 CA 저장소 위치: {APEX_CACERTS} (Android 14 이상, Conscrypt APEX)" if use_apex
                 else f"시스템 CA 저장소 위치: {SYSTEM_CACERTS} ({'Android 13 이하' if sdk is None or sdk < 34 else 'APEX 미사용'})")
    if sdk is None:
        lines.append("SDK 버전 조회 실패 → /system 저장소 기준으로 확인")
    stores = {effective: _store_state(adb, effective, identity)}
    if use_apex:
        stores[SYSTEM_CACERTS] = _store_state(adb, SYSTEM_CACERTS, identity)
    system = dict(stores[effective])
    root = _root_access(adb)
    user_store: dict[str, Any] = {"state": "unknown", "files": [], "dir": f"/data/misc/user/{user}/cacerts-added"}
    removed_hit = False
    zygote: dict[str, Any] = {"checked": False, "pids": [], "visible": None}
    if root:
        added = _root_list(adb, root, f"/data/misc/user/{user}/cacerts-added")
        removed = _root_list(adb, root, f"/data/misc/user/{user}/cacerts-removed")
        if added is not None:
            matches = [name for name in added if name.split(".")[0] == identity.hash]
            files = []
            for name in matches:
                path = f"/data/misc/user/{user}/cacerts-added/{name}"
                try:
                    fp = _fingerprint_or_none(_root_read(adb, root, path))
                except AdbError:
                    fp = None
                files.append({"path": path, "sha256": fp, "match": fp == identity.sha256})
            user_store.update(files=files, listed=len(added),
                              state="installed" if any(f["match"] for f in files) else ("installed-but-different-cert" if files else "absent"))
        removed_hit = bool(removed) and any(name.split(".")[0] == identity.hash for name in removed or [])
        if removed_hit and system["state"] == "installed":
            system["state"] = "disabled"
        pids = _zygote_pids(adb)
        zygote["pids"] = pids
        if pids:
            target = f"{effective}/{identity.hash}.0"
            try:
                out = adb.shell(_root_cmd(root, f"nsenter --mount=/proc/{pids[0]}/ns/mnt -- ls -l {target}"), timeout=20)
            except AdbError as e:
                zygote.update(checked=False, visible=None, error=str(e)[:120])
            else:
                zygote.update(_classify_zygote_probe(out, target))
    else:
        lines.append("사용자 저장소·zygote 네임스페이스 확인 불가: 루트 셸 없음 (su 또는 adb root 필요)")
    lines.append(f"프록시 CA 신뢰 상태: 시스템 저장소 {CA_STATE_KO[system['state']]} ({effective}), "
                 f"사용자 저장소 {CA_STATE_KO[user_store['state']]}")
    if system["state"] == "installed-but-different-cert" or user_store["state"] == "installed-but-different-cert":
        lines.append("동일 해시의 다른 인증서 존재 → 프록시 CA 재생성 여부 확인")
    if system["state"] == "disabled":
        lines.append(f"시스템 저장소 CA 가 사용자 설정에서 비활성(cacerts-removed/{identity.hash}.0) → 설정 > 보안 > 신뢰할 수 있는 자격증명에서 사용 설정")
    if user_store["state"] == "installed":
        lines.append(USER_STORE_NOTE)
    if zygote["checked"] and system["state"] == "installed":
        lines.append(f"시스템 CA 주입 검증: zygote 마운트 네임스페이스에서 {identity.hash}.0 확인" if zygote["visible"]
                     else f"zygote 마운트 네임스페이스에서 {identity.hash}.0 미확인 → 셸 네임스페이스에만 적용된 주입, 앱 미적용 (xraygun ca install 재실행)")
    elif zygote["pids"] and not zygote["checked"] and system["state"] == "installed":
        # 프로브 자체가 실패(SELinux 제한 su 의 nsenter 거부, nsenter 부재 등): 주입 판정을 내리지 않고 저장소 상태로 판단한다 (RD-06)
        lines.append(f"zygote 네임스페이스 확인 불가 ({zygote.get('error') or 'nsenter 출력 없음'}) → su 권한(nsenter 실행 가능 여부) 확인, "
                     "신뢰 상태는 저장소 기준으로 판정")
    effective_system = system["state"] == "installed" and zygote["visible"] is not False
    if effective_system:
        ca_trust = "system"
    elif user_store["state"] == "installed":
        ca_trust = "user"
    elif root and user_store["state"] != "unknown" and system["state"] != "unknown":
        ca_trust = "none"
    else:
        ca_trust = "unknown"
    try:
        from .flows.model import CA_TRUST_KO
        trust_label = CA_TRUST_KO.get(ca_trust, ca_trust)
    except ImportError:  # pragma: no cover - 트래픽 패키지 미설치 환경
        trust_label = ca_trust
    # 값을 직접 지정하면 신뢰 단계만 저장되므로, 기기에서 확인한 CA 의 해시·지문까지 남는 auto 로 안내한다 (flow.pinning 의 CA 확인 기록)
    lines.append(f"CA 신뢰 판정: ca_trust={ca_trust} ({trust_label}) → 캡처 세션 기록 (xraygun flows session update --ca-trust auto)"
                 if ca_trust != "unknown" else "CA 신뢰 판정: ca_trust=unknown (확인 불가) → 루트 셸 확보 후 재확인 또는 --ca-trust 직접 지정")
    install = (state or {}).get("ca_install") if isinstance(state, dict) else None
    if isinstance(install, dict) and install.get("boot_id"):
        current_boot = _boot_id(adb)
        if current_boot and current_boot != install.get("boot_id"):
            lines.append(f"기기 재부팅 감지(boot_id 변경) → {PERSISTENCE_NOTE}")
    return {"sdk": sdk, "apex_entries": apex_entries, "system_certs_enabled": certs_enabled, "effective_dir": effective,
            "system": system, "stores": stores, "user": user_store, "removed": removed_hit, "root": root, "zygote": zygote,
            "ca_trust": ca_trust, "identity": identity.to_dict(), "lines": lines}


def _classify_zygote_probe(out: str, target: str) -> dict[str, Any]:
    """nsenter … ls -l <target> 출력 분류 → {checked, visible[, error]}.

    대상 경로가 보이면 visible, ls 가 그 경로에 'No such file' 을 답하면 미보임(셸 네임스페이스에만 적용된 주입), 그 밖(nsenter 의
    Permission denied·No such file, 명령 부재, 빈 출력)은 네임스페이스에 들어가지 못한 것이므로 판정 불가(checked=False)."""
    low = out.lower()
    first = next((line.strip() for line in out.splitlines() if line.strip()), "")
    if target in out and "no such file" not in low:
        return {"checked": True, "visible": True}
    if "no such file" in low and (target in out or first.lower().startswith("ls:")):
        return {"checked": True, "visible": False}
    return {"checked": False, "visible": None, "error": (first or "출력 없음")[:120]}


def _tool_name(tool: str | None) -> str:
    name = _SAFE_TOOL_RX.sub("-", str(tool or "mitmproxy").strip().lower()).strip("-")
    return name or "proxy"


def android_ca_push(adb: Any, identity: CaIdentity, path: str | os.PathLike[str] | None = None, *, tool: str = "mitmproxy",
                    evidence_dir: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """<hash>.0(PEM, 0444)를 /data/local/tmp/ 에(시스템 저장소 주입 입력), <tool>-ca.cer(DER)를 /sdcard/Download/ 에 push.

    path 는 원본 CA 파일 (identity 에 DER 이 없을 때 읽는다). 개인 키가 함께 든 파일이어도 인증서만 전송.
    """
    bind_demo_device(adb, evidence_dir)
    if not identity.der:
        if path is None:
            raise ValueError("CA 인증서 내용 없음 → ca_identity(파일) 결과 또는 파일 경로 필요")
        identity = ca_identity(path)
    name = _tool_name(tool)
    remote_hash = f"{DEVICE_TMP}/{identity.hash}.0"
    remote_cer = f"{DOWNLOAD_DIR}/{name}-ca.cer"
    lines: list[str] = []
    files: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="xraygun-ca-") as tmp:
        local_hash = Path(tmp) / f"{identity.hash}.0"
        local_cer = Path(tmp) / f"{name}-ca.cer"
        local_hash.write_bytes(identity.pem())
        local_cer.write_bytes(identity.der)
        adb.run(["push", str(local_hash), remote_hash], timeout=60)
        adb.shell(f"chmod 444 {shell_quote(remote_hash)}")
        adb.run(["push", str(local_cer), remote_cer], timeout=60)
        files.append({"name": local_hash.name, "remote": remote_hash, "format": "pem", "bytes": local_hash.stat().st_size})
        files.append({"name": local_cer.name, "remote": remote_cer, "format": "der", "bytes": local_cer.stat().st_size})
    lines.append(f"시스템 저장소 주입 입력 전송: {remote_hash} (PEM, 0444) → xraygun ca install --dry-run")
    lines.append(f"사용자 저장소 설치 파일 전송: {remote_cer} (DER)")
    lines.append(f"사용자 저장소 설치: 설정 > 보안 > 암호화 및 사용자 인증 정보 > 인증서 설치 > CA 인증서 → Download/{name}-ca.cer 선택 "
                 "(targetSdk 24 이상 앱은 NSC user 앵커가 있어야 신뢰)")
    return {"ok": True, "files": files, "hash": identity.hash, "lines": lines}


# ---------------------------------------------------------------------------- 시스템 저장소 주입 (tmpfs, 확인 토큰)

def _comment_safe(text: str) -> str:
    """루트로 실행되는 스크립트 주석에 넣을 문자열: 제어 문자(줄바꿈 포함)·따옴표·셸 특수 문자를 '_' 로 바꿔 명령 주입을 막는다."""
    return re.sub(r"[\x00-\x1f\x7f'\"`$\\;|&<>]", "_", str(text))[:200]


def android_ca_install_script(identity: CaIdentity, sdk: int | None, zygote_pids: list[int] | tuple[int, ...]) -> str:
    """tmpfs 섀도 마운트 + zygote·앱 마운트 네임스페이스 bind 스크립트 (R3 §2.5, HTTP Toolkit injectSystemCertificate 방식).

    기존 루트 인증서를 복사한 tmpfs 를 /system/etc/security/cacerts 위에 올리고 <hash>.0 을 추가, 소유자·권한·SELinux 문맥을 맞춘다.
    SDK 34 이상은 Conscrypt APEX 경로에 bind 하고 zygote(이후 기동 앱)와 실행 중 앱의 네임스페이스에도 같은 bind 를 넣는다.
    디스크 /system 은 건드리지 않으며 재부팅 시 소멸. 롤백 명령은 끝의 주석.
    """
    pids = " ".join(str(int(p)) for p in zygote_pids) or ""
    apex = sdk is not None and int(sdk) >= 34
    if not re.fullmatch(r"[0-9a-f]{8}", identity.hash) or not re.fullmatch(r"[0-9a-f]{64}", identity.sha256):
        raise ValueError("CA 식별값 형식 오류 → ca_identity() 결과 사용")
    lines = [
        "#!/system/bin/sh",
        f"# xraygun 프록시 CA 시스템 저장소 주입 (tmpfs, 재부팅 시 소멸): {_comment_safe(identity.subject)}",
        f"# subject_hash_old={identity.hash} SHA-256={fingerprint_display(identity.sha256)}",
        f"# 대상 SDK {sdk if sdk is not None else '미확인'}, 유효 저장소 {APEX_CACERTS if apex else SYSTEM_CACERTS}, zygote pid {pids or '없음'}",
        "set -e",
        f"CA={DEVICE_TMP}/{identity.hash}.0",
        f"SYS={SYSTEM_CACERTS}",
        f"APEX={APEX_CACERTS}",
        f"COPY={DEVICE_TMP}/xraygun-ca-copy",
        '[ -f "$CA" ] || { echo "XRAYGUN_CA_INSTALL_FAIL: $CA 없음 (xraygun ca push 먼저 실행)"; exit 1; }',
        "unmount_all() {",
        "  i=0",
        '  while grep -q " $1 " /proc/self/mountinfo && [ "$i" -lt 100 ]; do',
        '    umount -l "$1" 2>/dev/null || break',
        "    i=$((i + 1))",
        "  done",
        "}",
        'unmount_all "$APEX"',
        'unmount_all "$SYS"',
        'trap \'rm -rf "$COPY"; echo "XRAYGUN_CA_INSTALL_FAIL: 중간 단계 실패"\' EXIT',
        'mkdir -p "$COPY"',
        'chmod 700 "$COPY"',
        'rm -rf "$COPY"/*',
        'if [ -d "$APEX" ] && [ -n "$(ls -A "$APEX" 2>/dev/null)" ]; then',
        '  cp "$APEX"/* "$COPY"/',
        "else",
        '  cp "$SYS"/* "$COPY"/',
        "fi",
        "# 마운트 이후 단계 실패 시 tmpfs 해제 → 원래 저장소 복귀 (빈 tmpfs 는 기기 전체 TLS 실패 유발)",
        'trap \'umount -l "$SYS" 2>/dev/null; rm -rf "$COPY"; echo "XRAYGUN_CA_INSTALL_FAIL: 중간 단계 실패, tmpfs 해제"\' EXIT',
        'mount -t tmpfs tmpfs "$SYS"',
        'mv "$COPY"/* "$SYS"/',
        f'cp "$CA" "$SYS"/{identity.hash}.0',
        'chown root:root "$SYS"/*',
        'chmod 644 "$SYS"/*',
        'chcon u:object_r:system_file:s0 "$SYS"',
        'chcon u:object_r:system_file:s0 "$SYS"/*',
    ]
    if apex:
        lines += [
            'if [ -d "$APEX" ]; then',
            '  REBIND="for i in 1 2 3 4 5; do umount -l $APEX 2>/dev/null || break; done; mount --bind $SYS $APEX"',
            '  /system/bin/sh -c "$REBIND"',
            f'  Z_PIDS="{pids}"',
            "  for Z in $Z_PIDS; do",
            '    nsenter --mount=/proc/$Z/ns/mnt -- /system/bin/sh -c "$REBIND"',
            "  done",
            '  APP_PIDS=$(for Z in $Z_PIDS; do ps -o PID -P "$Z" | grep -v PID; done || true)',
            "  for P in $APP_PIDS; do",
            '    nsenter --mount=/proc/$P/ns/mnt -- /system/bin/sh -c "$REBIND" &',
            "  done",
            "  wait",
            "fi",
        ]
    lines += [
        "trap - EXIT",
        'rm -rf "$COPY"',
        f"echo {INSTALL_OK_MARK} {identity.hash}",
        "# 롤백: 재부팅, 또는 xraygun ca uninstall (셸·zygote·앱 네임스페이스의 umount -l 반복)",
        f"#   su -c 'umount -l {APEX_CACERTS}; umount -l {SYSTEM_CACERTS}'",
        f"#   nsenter --mount=/proc/<zygote pid>/ns/mnt -- umount -l {APEX_CACERTS}",
    ]
    script = "\n".join(lines) + "\n"
    lowered = script.lower()
    for word in _FORBIDDEN_IN_SCRIPT:              # 디스크 재마운트·검증 해제·모듈·패킷 필터 명령은 생성하지 않는다
        if word in lowered:
            raise RuntimeError(f"주입 스크립트에 금지 명령 포함: {word}")
    return script


def _uninstall_script(zygote_pids: list[int] | tuple[int, ...]) -> str:
    """주입 해제 스크립트: 각 zygote·앱 네임스페이스에서 자신을 --local 로 다시 실행해 umount -l 반복, 끝으로 셸 네임스페이스."""
    pids = " ".join(str(int(p)) for p in zygote_pids)
    return "\n".join([
        "#!/system/bin/sh",
        "# xraygun 프록시 CA 시스템 저장소 주입 해제 (셸·zygote·앱 마운트 네임스페이스 umount -l 반복)",
        f"SYS={SYSTEM_CACERTS}",
        f"APEX={APEX_CACERTS}",
        f"SELF={UNINSTALL_SCRIPT}",
        "unmount_all() {",
        "  i=0",
        '  while grep -q " $1 " /proc/self/mountinfo && [ "$i" -lt 100 ]; do',
        '    umount -l "$1" 2>/dev/null || break',
        "    i=$((i + 1))",
        "  done",
        "}",
        'if [ "$1" = "--local" ]; then',
        '  unmount_all "$APEX"',
        '  unmount_all "$SYS"',
        "  exit 0",
        "fi",
        f'Z_PIDS="{pids}"',
        'APP_PIDS=$(for Z in $Z_PIDS; do ps -o PID -P "$Z" | grep -v PID; done || true)',
        "for P in $Z_PIDS $APP_PIDS; do",
        '  nsenter --mount=/proc/$P/ns/mnt -- /system/bin/sh "$SELF" --local 2>/dev/null || true',
        "done",
        'unmount_all "$APEX"',
        'unmount_all "$SYS"',
        f"rm -rf {DEVICE_TMP}/xraygun-ca-copy",
        'LEFT=$(grep -c -E " ($APEX|$SYS) " /proc/self/mountinfo || true)',
        f'echo "{UNINSTALL_MARK} remaining:$LEFT"',
    ]) + "\n"


def _token_path(evidence_dir: str | os.PathLike[str]) -> Path:
    return Path(evidence_dir) / _STATE_SUBDIR / TOKEN_FILE


def _issue_token(evidence_dir: str | os.PathLike[str], identity: CaIdentity, now: float, extra: dict[str, Any]) -> tuple[str, float]:
    token = secrets.token_hex(4)
    expires = now + TOKEN_TTL_S
    path = _token_path(evidence_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    record = {"token": token, "sha256": identity.sha256, "hash": identity.hash, "path": identity.path, "issued": now, "expires": expires,
              "issued_iso": _iso(now), **extra}
    path.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:  # pragma: no cover - 권한 변경 미지원 파일 시스템
        pass
    return token, expires


TOKEN_DEVICE_MISMATCH = "확인 토큰 발급 기기와 다른 기기 → --dry-run 재실행"
TOKEN_SDK_MISMATCH = "확인 토큰 발급 이후 기기 SDK 변경({old} → {new}) → --dry-run 재실행"


def _check_token(evidence_dir: str | os.PathLike[str], identity: CaIdentity, token: str, now: float, *, device: str | None = None
                 ) -> dict[str, Any]:
    """확인 토큰 검사: 파일 존재, 값 일치, 같은 CA 지문, 10분 이내, 발급 기기(adb 일련번호) 일치. 거부 사유는 ValueError (한국어 문구).

    device 를 주면 dry-run 이 전제 조건·스크립트를 검토한 기기와 같아야 한다 (다른 기기에 검토 없이 시스템 CA 를 주입하지 않게)."""
    path = _token_path(evidence_dir)
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ValueError("확인 토큰 없음 → xraygun ca install --dry-run 으로 발급") from None
    if not isinstance(record, dict) or not hmac.compare_digest(str(record.get("token") or ""), str(token or "").strip()):
        raise ValueError("확인 토큰 불일치 → 최근 --dry-run 출력의 토큰 사용")
    if record.get("sha256") != identity.sha256:
        raise ValueError("확인 토큰 발급 대상과 다른 CA 파일 → 같은 파일로 --dry-run 재실행")
    if now > float(record.get("expires") or 0):
        raise ValueError(f"확인 토큰 만료 ({TOKEN_TTL_S // 60}분 경과) → --dry-run 재실행")
    if device is not None and str(record.get("device") or "") != str(device or ""):
        raise ValueError(TOKEN_DEVICE_MISMATCH)
    return record


def _consume_token(evidence_dir: str | os.PathLike[str]) -> None:
    """토큰은 1회용: 기기에 스크립트를 보낸 뒤에는 결과와 상관없이 지운다 (실패한 확인으로 같은 토큰을 다시 쓰지 않게)."""
    try:
        _token_path(evidence_dir).unlink()
    except OSError:
        pass


def _tools_probe(adb: Any, access: str) -> dict[str, bool]:
    inner = "for c in nsenter mount umount chcon pidof; do command -v $c >/dev/null 2>&1 && echo ok:$c || echo missing:$c; done"
    try:
        out = adb.shell(_root_cmd(access, inner), timeout=20)
    except AdbError:
        return {}
    return {name: state == "ok" for state, name in re.findall(r"\b(ok|missing):(\w+)", out)}


def android_ca_dry_run(adb: Any, identity: CaIdentity, *, evidence_dir: str | os.PathLike[str], user: int = 0,
                       now: float | None = None) -> dict[str, Any]:
    """ca install --dry-run: 전제 조건(루트 셸·SDK·zygote·nsenter/mount), 주입 스크립트, 롤백·영속성 경고, 재마운트 대상 앱 pid 를
    모으고, 조건이 충족되면 확인 토큰(10분, 같은 CA 지문)을 evidence_dir/flows/ca_install.token 에 기록한다. 기기에는 쓰지 않는다."""
    bind_demo_device(adb, evidence_dir)
    ts = _now(now)
    lines = identity.lines()
    preconditions: list[dict[str, Any]] = []
    sdk = _sdk(adb)
    preconditions.append({"name": "sdk", "ok": sdk is not None, "detail": str(sdk) if sdk is not None else "조회 실패"})
    access = _root_access(adb)
    preconditions.append({"name": "root", "ok": access is not None, "detail": access or "없음"})
    tools = _tools_probe(adb, access) if access else {}
    missing_tools = [name for name, ok in tools.items() if not ok]
    if access:
        preconditions.append({"name": "tools", "ok": not missing_tools, "detail": ", ".join(missing_tools) or "nsenter·mount·umount·chcon·pidof"})
    zygote = _zygote_pids(adb)
    preconditions.append({"name": "zygote", "ok": bool(zygote), "detail": " ".join(map(str, zygote)) or "없음"})
    apps = _app_pids(adb, zygote)
    check = android_ca_check(adb, identity, user=user)
    script = android_ca_install_script(identity, sdk, zygote)
    problems = identity.problems()
    ok = access is not None and sdk is not None and bool(zygote) and not missing_tools and not problems
    lines += [line for line in check["lines"][1:] if line.startswith(("시스템 CA 저장소 위치", "프록시 CA 신뢰 상태"))]
    if access is None:
        lines.append(NO_ROOT_NOTE)
    else:
        lines.append(f"사전 조건: 루트 셸 확인 ({'su -c' if access == 'su' else 'adb root'}), SDK {sdk}, zygote pid {' '.join(map(str, zygote)) or '없음'}")
    if missing_tools:
        lines.append(f"시스템 CA 주입 사전 조건 미충족: 기기 도구 없음 ({', '.join(missing_tools)})")
    if not zygote:
        lines.append("시스템 CA 주입 사전 조건 미충족: zygote 프로세스 미확인 (pidof zygote64·zygote)")
    lines.append("주입 방식: tmpfs 섀도 마운트 + 마운트 네임스페이스 bind (디스크 /system 미수정)")
    lines.append(f"실행 중 앱 프로세스 {len(apps)}개 네임스페이스 재마운트 대상" + (f": {' '.join(map(str, apps[:20]))}" if apps else ""))
    rollback = [f"su -c 'umount -l {APEX_CACERTS}; umount -l {SYSTEM_CACERTS}'",
                "zygote·앱 네임스페이스 포함 원복: xraygun ca uninstall 또는 기기 재부팅"]
    lines += [f"롤백: {rollback[0]} (셸 네임스페이스)", f"롤백: {rollback[1]}", PERSISTENCE_NOTE, NO_DISK_NOTE, MODULE_NOTE]
    token: str | None = None
    expires: float | None = None
    if ok:
        token, expires = _issue_token(evidence_dir, identity, ts, {"sdk": sdk, "zygote_pids": zygote, "device": _device_label(adb)})
        lines.append(f"확인 토큰: {token} ({TOKEN_TTL_S // 60}분 유효) → xraygun ca install --confirm {token}")
    else:
        lines.append("확인 토큰 미발급: 사전 조건 미충족 → 위 항목 해결 후 --dry-run 재실행")
    return {"ok": ok, "sdk": sdk, "root": access, "tools": tools, "zygote_pids": zygote, "app_pids": apps, "preconditions": preconditions,
            "check": check, "script": script, "rollback": rollback, "token": token, "expires": expires, "lines": lines}


def android_ca_install(adb: Any, identity: CaIdentity, token: str, *, evidence_dir: str | os.PathLike[str], user: int = 0,
                       now: float | None = None) -> dict[str, Any]:
    """ca install --confirm: 같은 CA 의 --dry-run 토큰(10분)을 확인한 뒤 <hash>.0·스크립트(0444)를 push 하고 루트 셸로 실행,
    출력은 evidence_dir/flows/ca_install_<ts>.log 에 기록, 성공 표지·zygote 네임스페이스 확인 후 device_state.json 에 주입 기록.

    토큰 거부(없음·불일치·만료·다른 파일)와 CA 아님은 ValueError, 기기 조건 미충족은 ok=False 결과.
    """
    bind_demo_device(adb, evidence_dir)
    ts = _now(now)
    problems = identity.problems()
    if problems:
        raise ValueError(problems[0])
    record = _check_token(evidence_dir, identity, token, ts, device=_device_label(adb))
    lines = identity.lines()[:1]
    access = _root_access(adb)
    if access is None:
        return {"ok": False, "lines": lines + [NO_ROOT_NOTE], "log": None, "check": None}
    sdk = _sdk(adb)
    if record.get("sdk") is not None and sdk != record.get("sdk"):
        raise ValueError(TOKEN_SDK_MISMATCH.format(old=record.get("sdk"), new=sdk))
    zygote = _zygote_pids(adb)
    script = android_ca_install_script(identity, sdk, zygote)
    stamp = datetime.fromtimestamp(ts).strftime("%Y%m%d-%H%M%S")
    log_path = Path(evidence_dir) / _STATE_SUBDIR / f"ca_install_{stamp}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    remote_hash = f"{DEVICE_TMP}/{identity.hash}.0"
    with tempfile.TemporaryDirectory(prefix="xraygun-ca-") as tmp:
        local_hash = Path(tmp) / f"{identity.hash}.0"
        local_script = Path(tmp) / "xraygun_ca.sh"
        local_hash.write_bytes(identity.pem())
        local_script.write_bytes(script.encode("utf-8"))
        adb.run(["push", str(local_hash), remote_hash], timeout=60)
        adb.run(["push", str(local_script), INSTALL_SCRIPT], timeout=60)
    _consume_token(evidence_dir)                          # 스크립트를 보낸 뒤에는 성공·실패와 상관없이 1회용 토큰 폐기
    adb.shell(f"chmod 444 {remote_hash} {INSTALL_SCRIPT}")
    command = _root_cmd(access, f"sh {INSTALL_SCRIPT}")
    try:
        output = adb.shell(command, timeout=120)
    except AdbError as e:
        output = f"adb 실행 실패: {e}"
    success = INSTALL_OK_MARK in output
    header = [f"# xraygun ca install {_iso(ts)}", f"# 기기 {_device_label(adb)} SDK {sdk} 루트 {access} zygote {' '.join(map(str, zygote))}",
              f"# CA {identity.subject} subject_hash_old={identity.hash} SHA-256={identity.sha256}", f"# 명령: {command}", "", "## 스크립트", script,
              "## 출력", output, f"## 결과: {'성공' if success else '실패'}"]
    log_path.write_text("\n".join(header) + "\n", encoding="utf-8")
    log_ref = _evidence_ref(evidence_dir, log_path)
    try:
        adb.shell(f"rm -f {INSTALL_SCRIPT} {remote_hash}")        # 인증서는 시스템 저장소에 복사했으므로 보낸 파일은 남기지 않는다
    except AdbError:
        pass
    check = android_ca_check(adb, identity, user=user)
    verified = check["system"]["state"] == "installed" and check["zygote"]["visible"] is not False
    if success and verified:
        state = load_device_state(evidence_dir)
        state["ca_install"] = {"hash": identity.hash, "sha256": identity.sha256, "method": "tmpfs", "time": _iso(ts), "sdk": sdk,
                               "device": _device_label(adb), "boot_id": _boot_id(adb), "log": log_ref}
        save_device_state(evidence_dir, state)
        lines.append(f"시스템 CA 주입 완료: {check['effective_dir']}/{identity.hash}.0 (증적 {log_ref})")
    else:
        reason = "성공 표지 없음" if not success else "주입 후 확인 실패"
        lines.append(f"시스템 CA 주입 실패: {reason} → 증적 {log_ref} 확인, 기기 재부팅으로 원복 가능")
    lines += [line for line in check["lines"] if line.startswith(("시스템 CA 주입 검증", "zygote 마운트", "프록시 CA 신뢰 상태", "CA 신뢰 판정"))]
    lines.append(PERSISTENCE_NOTE)
    return {"ok": success and verified, "success_mark": success, "log": log_ref, "log_path": str(log_path), "check": check,
            "ca_trust": check["ca_trust"], "lines": lines}


def android_ca_uninstall(adb: Any, *, evidence_dir: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """시스템 CA 주입 해제: 셸·zygote·실행 중 앱 네임스페이스에서 umount -l 반복 (실패·잔존 시 재부팅 안내). 사용자 저장소 제거는 수동."""
    bind_demo_device(adb, evidence_dir)
    access = _root_access(adb)
    if access is None:
        return {"ok": False, "remaining": None, "lines": [NO_ROOT_NOTE.replace("주입 사전 조건", "주입 해제 조건"), "기기 재부팅으로 원복 가능"]}
    zygote = _zygote_pids(adb)
    with tempfile.TemporaryDirectory(prefix="xraygun-ca-") as tmp:
        local_script = Path(tmp) / "xraygun_ca_uninstall.sh"
        local_script.write_bytes(_uninstall_script(zygote).encode("utf-8"))
        adb.run(["push", str(local_script), UNINSTALL_SCRIPT], timeout=60)
    try:
        output = adb.shell(_root_cmd(access, f"sh {UNINSTALL_SCRIPT}"), timeout=120)
    except AdbError as e:
        output = f"adb 실행 실패: {e}"
    try:
        adb.shell(f"rm -f {UNINSTALL_SCRIPT}")
    except AdbError:
        pass
    m = re.search(rf"{UNINSTALL_MARK} remaining:(\d+)", output)
    remaining = int(m.group(1)) if m else None
    lines: list[str] = []
    if remaining == 0:
        lines.append("시스템 CA 주입 해제 완료: 셸·zygote·앱 네임스페이스 umount -l (남은 마운트 0)")
    elif remaining is None:
        lines.append(f"시스템 CA 주입 해제 결과 확인 불가: {output.strip()[:160]} → 기기 재부팅으로 원복")
    else:
        lines.append(f"umount 후 cacerts 마운트 {remaining}개 잔존 → 기기 재부팅으로 원복")
    lines.append("실행 중 앱은 재시작 후 원래 저장소 사용, 사용자 저장소 CA 는 설정 > 보안 > 신뢰할 수 있는 자격증명 > 사용자 탭에서 수동 제거")
    if evidence_dir is not None and remaining == 0:
        state = load_device_state(evidence_dir)
        if state.pop("ca_install", None) is not None:
            save_device_state(evidence_dir, state)
    return {"ok": remaining == 0, "remaining": remaining, "zygote_pids": zygote, "output": output[-2000:], "lines": lines}


# ---------------------------------------------------------------------------- iOS 안내·호스트 주소

def _listen_unreachable(host: str) -> bool:
    """기기에서 그대로 쓸 수 없는 리스너 주소인지: 루프백(127.0.0.0/8, ::1, localhost)·미지정(0.0.0.0, ::)."""
    value = host.strip().strip("[]").lower()
    if value in ("", "localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"):
        return True
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return addr.is_loopback or addr.is_unspecified


def _listen_unspecified(host: str) -> bool:
    try:
        return ipaddress.ip_address(host.strip().strip("[]")).is_unspecified
    except ValueError:
        return False


def ios_guidance(tool: str = "mitmproxy", *, platform_note: bool = True, listen: str | None = None,
                 lan: list[str] | None = None) -> list[str]:
    """iOS 프록시·CA 수동 절차 (CLI 설정 수단 없음, R3 §3). listen 은 프록시 리스너 host:port (없으면 자리표시).

    리스너 주소가 루프백·미지정(127.0.0.1, ::1, localhost, 0.0.0.0, ::)이면 Wi-Fi 프록시 서버·CA 내려받기 주소에 호스트 LAN 주소
    (lan 또는 host_lan_addresses() 첫 항목, 없으면 자리표시)를 쓴다: iPhone 이 127.0.0.1 로 프록시하면 자기 자신을 가리킨다.
    127.0.0.1 은 USB(iproxy·ssh -R) 대안 줄에만 남긴다."""
    name = (tool or "mitmproxy").strip().lower()
    where = listen or f"{LAN_PLACEHOLDER}:8080"
    server, sep, port = where.rpartition(":")
    if not sep or not port.isdigit():
        server, port = where, "8080"
    host = server.strip()
    loopback_note: str | None = None
    if _listen_unreachable(host):
        addresses = list(lan) if lan is not None else host_lan_addresses()
        reachable = addresses[0] if addresses else LAN_PLACEHOLDER
        if not _listen_unspecified(host):           # 0.0.0.0·:: 는 모든 인터페이스 수신 → LAN 주소로 접근 가능, 루프백만 재실행 안내
            loopback_note = (f"프록시 리스너 {where}(루프백) → iPhone 접근 불가, mitmdump --listen-host 0.0.0.0 또는 --listen-host {reachable} "
                             "지정 후 아래 서버 주소 사용 (traffic.proxy_listen 도 LAN 주소 지정 권고)")
        host = reachable
    bare_host = host.strip("[]")
    device_where = f"[{bare_host}]:{port}" if ":" in bare_host else f"{host}:{port}"
    url = CA_DOWNLOAD_URL.get(name, CA_DOWNLOAD_URL["mitmproxy"]).format(listen=device_where)
    lines: list[str] = []
    if platform_note:
        lines.append("iOS 는 프록시·CA 설정 CLI 미지원 → 아래 절차를 기기에서 수동 수행")
    if loopback_note:
        lines.append(loopback_note)
    lines += [
        f"iOS Wi-Fi 프록시: 설정 > Wi-Fi > (i) > 프록시 구성 > 수동 → 서버 {host}, 포트 {port} (네트워크별 설정, 셀룰러 미적용)",
        f"iOS CA 설치: Safari 로 {url} 접속 → 프로파일 다운로드 허용 → 설정 > 일반 > VPN 및 기기 관리 > 설치",
        "iOS CA 전체 신뢰: 설정 > 일반 > 정보 > 인증서 신뢰 설정 → 루트 인증서 전체 신뢰 활성화 (수동 확인 필수)",
        f"USB 전송 대안(탈옥 기기, OpenSSH): iproxy 2222 22 → ssh -R {port}:localhost:{port} mobile@localhost -p 2222 → Wi-Fi 프록시 "
        f"127.0.0.1:{port}",
        "GlobalHTTPProxy 프로파일은 감독(supervised) 기기 전용 → 미감독 점검 기기에서 미적용",
        "SSL Kill Switch 활성 상태에서 복호화된 트래픽은 검증 우회 판정 근거에서 제외 (flows session start --tweak ssl-kill-switch)",
        "프록시 미인식 트래픽(Flutter·자체 소켓·QUIC): mitmproxy WireGuard 모드(WireGuard 앱으로 구성 가져오기) 또는 MASTG-TECH-0110 참고",
        "신뢰 상태 기록: xraygun flows session update --ca-trust system|none",
    ]
    return lines


# ---------------------------------------------------------------------------- 소켓 소유자 조회 (트래픽 귀속, R2 §5 D)

BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"
PROC_NET_TCP_CMD = f"cat /proc/net/tcp /proc/net/tcp6 {BOOT_ID_PATH} 2>/dev/null"      # 소켓 표 + 기기 식별 값 (한 번의 adb shell)
PROC_NET_TCP_ROOT = f"cat /proc/net/tcp /proc/net/tcp6 {BOOT_ID_PATH}"
PM_UIDS_CMD = "pm list packages -U"
DUMPSYS_UIDS_CMD = "dumpsys package packages 2>/dev/null | grep -E 'Package \\[|userId=|appId=' || true"
TCP_STATES: dict[str, str] = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT",
                              "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}
APP_UID_MIN = 10000                  # Process.FIRST_APPLICATION_UID: 이보다 작은 uid 는 시스템·루트 프로세스
PER_USER_RANGE = 100000              # UserHandle.PER_USER_RANGE: uid = 사용자 번호 × 100000 + appId
SOCKET_TABLE_DENIED = "/proc/net/tcp 읽기 권한 없음, 루트 셸(adb root 또는 su) 없음 → 소켓 소유자 UID 귀속 미적용"
_PM_UID_RX = re.compile(r"^package:(?P<pkg>[A-Za-z0-9_.]+)\s+uid:(?P<uids>\d+(?:,\d+)*)", re.MULTILINE)
_DUMPSYS_PKG_RX = re.compile(r"^\s*Package \[(?P<pkg>[A-Za-z0-9_.]+)\]")
_DUMPSYS_UID_RX = re.compile(r"^\s*(?:userId|appId)=(?P<uid>\d+)\b")
_BOOT_ID_LINE_RX = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _proc_hex_ip(text: str) -> str | None:
    """/proc/net/tcp 의 16진 주소 → IP 문자열. IPv4 는 리틀엔디언 32비트 1개, IPv6 는 32비트 단어 4개 각각 리틀엔디언(커널 %08X 출력),
    IPv4 사상 IPv6(::ffff:a.b.c.d, 자바 이중 스택 소켓)는 IPv4 로 돌려준다."""
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        return None
    if len(raw) == 4:
        return str(ipaddress.IPv4Address(raw[::-1]))
    if len(raw) == 16:
        addr = ipaddress.IPv6Address(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
        return str(addr.ipv4_mapped) if addr.ipv4_mapped is not None else str(addr)
    return None


def parse_proc_net_tcp(text: str) -> list[dict[str, Any]]:
    """`cat /proc/net/tcp /proc/net/tcp6` 출력 → [{local_ip, local_port, remote_ip, remote_port, state, uid, inode}].

    머리글·형식이 다른 줄은 건너뛴다. 열 위치는 커널 tcp4_seq_show·tcp6_seq_show 와 같다 (sl, local, remote, st, tx:rx, tr:when, retrnsmt,
    uid, timeout, inode). TIME_WAIT 행은 uid·inode 가 0 이다 (소유자 정보 없음)."""
    rows: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 10 or not parts[0].endswith(":") or not parts[0][:-1].isdigit():
            continue
        try:
            local_hex, local_port = parts[1].rsplit(":", 1)
            remote_hex, remote_port = parts[2].rsplit(":", 1)
            row = {"local_port": int(local_port, 16), "remote_port": int(remote_port, 16), "state": TCP_STATES.get(parts[3].upper(), parts[3].upper()),
                   "uid": int(parts[7]), "inode": int(parts[9])}
        except ValueError:
            continue
        local_ip, remote_ip = _proc_hex_ip(local_hex), _proc_hex_ip(remote_hex)
        if local_ip is None or remote_ip is None:
            continue
        row.update(local_ip=local_ip, remote_ip=remote_ip)
        rows.append(row)
    return rows


def parse_boot_id(text: str) -> str | None:
    """소켓 표 명령 출력에서 boot_id 줄(UUID 형식, 소문자로 정규화) → 마지막 일치 값. 없으면 None (읽기 거부·형식 외 값)."""
    found: str | None = None
    for line in (text or "").splitlines():
        value = line.strip()
        if _BOOT_ID_LINE_RX.match(value):
            found = value.lower()
    return found


def _has_proc_header(text: str) -> bool:
    """출력에 /proc/net/tcp 머리글(local_address 와 rem_address 또는 remote_address)이 있는지: 읽기 성공(소켓 0개 포함)의 표식."""
    return any("local_address" in line and ("rem_address" in line or "remote_address" in line) for line in (text or "").splitlines())


def parse_pm_uids(text: str) -> dict[int, list[str]]:
    """`pm list packages -U` 출력(package:<이름> uid:<uid>[,<uid>…]) → {uid: [패키지]} (공유 UID 는 여러 패키지)."""
    out: dict[int, list[str]] = {}
    for m in _PM_UID_RX.finditer(text or ""):
        for uid in m.group("uids").split(","):
            names = out.setdefault(int(uid), [])
            if m.group("pkg") not in names:
                names.append(m.group("pkg"))
    return out


def parse_dumpsys_uids(text: str) -> dict[int, list[str]]:
    """`dumpsys package packages` 의 `Package [<이름>] (…):` 다음 userId=(구형)·appId=(Android 10 이상) 줄 → {uid: [패키지]}."""
    out: dict[int, list[str]] = {}
    current: str | None = None
    for line in (text or "").splitlines():
        m = _DUMPSYS_PKG_RX.match(line)
        if m:
            current = m.group("pkg")
            continue
        m = _DUMPSYS_UID_RX.match(line)
        if m and current:
            names = out.setdefault(int(m.group("uid")), [])
            if current not in names:
                names.append(current)
            current = None
    return out


def packages_for_uid(uid_map: dict[int, list[str]], uid: int) -> list[str]:
    """uid → 패키지 목록. 정확한 uid 가 없으면 같은 appId(uid % 100000, 다른 사용자 프로필의 같은 앱)로 찾는다. 앱 uid 가 아니면 빈 목록 가능."""
    if uid in uid_map:
        return list(uid_map[uid])
    app_id = uid % PER_USER_RANGE
    found: list[str] = []
    for known, names in uid_map.items():
        if known % PER_USER_RANGE == app_id:
            found.extend(n for n in names if n not in found)
    return found


def android_socket_table(adb: Any, *, access: str | None = None) -> dict[str, Any]:
    """기기 TCP 소켓 표 → {"rows": [...], "access": "shell"|"adb-root"|"su"|None, "boot_id": str|None, "error": str|None}.

    access 가 없거나 shell 이면 shell 권한으로 /proc/net/tcp·tcp6 을 읽는다(머리글이 있으면 성공, 소켓 0개 포함). 머리글이 없으면(권한 거부가
    2>/dev/null 로 가려진 빈 출력) 루트 셸(adb root 의 uid 0 셸 또는 su -c)로 다시 읽는다. access 가 adb-root·su 면 그 경로로 바로 읽는다
    (이전 조회에서 확인한 경로 재사용, su 확인 명령 반복 방지). boot_id 는 같은 명령으로 읽은 기기 식별 값 (읽지 못하면 None). 읽기 전용."""
    if access in (None, "shell"):
        try:
            out = adb.shell(PROC_NET_TCP_CMD, timeout=10)
        except AdbError as e:
            return {"rows": [], "access": None, "boot_id": None, "error": f"adb shell 실패 ({e})"}
        if _has_proc_header(out):
            return {"rows": parse_proc_net_tcp(out), "access": "shell", "boot_id": parse_boot_id(out), "error": None}
    root = access if access in ("adb-root", "su") else _root_access(adb)
    if root is None:
        return {"rows": [], "access": None, "boot_id": None, "error": SOCKET_TABLE_DENIED}
    try:
        out = adb.shell(_root_cmd(root, PROC_NET_TCP_ROOT), timeout=10)
    except AdbError as e:
        return {"rows": [], "access": None, "boot_id": None, "error": f"루트 셸 조회 실패 ({e})"}
    if not _has_proc_header(out):
        return {"rows": [], "access": None, "boot_id": None, "error": SOCKET_TABLE_DENIED}
    return {"rows": parse_proc_net_tcp(out), "access": root, "boot_id": parse_boot_id(out), "error": None}


def android_package_uids(adb: Any, *, users: Iterable[int] = ()) -> dict[int, list[str]]:
    """uid → 패키지 표. `pm list packages -U` (기본 사용자) 와 지정 사용자(--user N, 업무 프로필 등)를 합친다. 기본 사용자 조회가 비면
    (-U 미지원 구형 pm 또는 오류 문구) dumpsys package packages 의 userId=·appId= 로 대체한다. adb 오류는 빈 결과."""
    out: dict[int, list[str]] = {}
    wanted: list[int | None] = [None] + sorted({int(u) for u in users if int(u) > 0})
    for user in wanted:
        cmd = PM_UIDS_CMD + (f" --user {user}" if user is not None else "") + " 2>/dev/null"
        try:
            parsed = parse_pm_uids(adb.shell(cmd, timeout=30))
        except AdbError:
            parsed = {}
        if not parsed and user is None:
            try:
                parsed = parse_dumpsys_uids(adb.shell(DUMPSYS_UIDS_CMD, timeout=60))
            except AdbError:
                parsed = {}
        for uid, names in parsed.items():
            bucket = out.setdefault(uid, [])
            bucket.extend(n for n in names if n not in bucket)
    return out


def host_lan_addresses() -> list[str]:
    """호스트의 LAN IPv4 주소 (루프백·링크 로컬 제외, 최선 노력). 호스트 이름 해석 + UDP connect 기본 경로 기법 (패킷 미전송)."""
    found: list[str] = []

    def add(ip: str) -> None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return
        if addr.version == 4 and not addr.is_loopback and not addr.is_link_local and not addr.is_unspecified and ip not in found:
            found.append(ip)

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            add(str(info[4][0]))
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            add(str(s.getsockname()[0]))
    except OSError:
        pass
    return sorted(found, key=lambda ip: (not ipaddress.ip_address(ip).is_private, ip))


__all__ = ["PROXY_HOST_RX", "TRANSPORT_KO", "CA_STATE_KO", "bind_demo_device", "CaIdentity", "ca_identity", "ca_identity_from_bytes", "subject_hash_old",
           "cert_fingerprint_sha256", "fingerprint_display", "demo_ca_file", "validate_proxy_target", "parse_proxy_target",
           "android_proxy_status", "android_proxy_set", "android_proxy_clear", "android_proxy_probe", "android_proxy_restore",
           "android_ca_check", "android_ca_push", "android_ca_install_script", "android_ca_dry_run", "android_ca_install",
           "android_ca_uninstall", "ios_guidance", "host_lan_addresses", "load_device_state", "save_device_state", "device_state_path",
           "SKEW_NOTE", "LAN_PLACEHOLDER", "TOKEN_DEVICE_MISMATCH", "TOKEN_SDK_MISMATCH", "PROC_NET_TCP_CMD", "PROC_NET_TCP_ROOT", "PM_UIDS_CMD",
           "DUMPSYS_UIDS_CMD", "BOOT_ID_PATH", "TCP_STATES", "APP_UID_MIN", "PER_USER_RANGE", "SOCKET_TABLE_DENIED", "parse_proc_net_tcp",
           "parse_boot_id", "parse_pm_uids",
           "parse_dumpsys_uids", "packages_for_uid", "android_socket_table", "android_package_uids"]
