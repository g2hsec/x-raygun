"""프록시 내보내기 파서와 애드온 이벤트 정규화 (DESIGN §6.3 (b), R2 §1.8/§2/§3/§4).

모든 파서는 마스킹 전의 '정규화 플로우 사전'을 낸다 (masking.derive_and_mask 가 Flow 로 바꾼다):
  {"kind", "dedupe_key"?, "source": {tool, version, kind, file, index, listener, extra}, "ts", "ts_end", "client", "server",
   "request": {method, scheme, host, port, path, query, url, http_version, headers, body}, "response": {status, reason, http_version,
   headers, body}, "error": {msg, ts}, "websocket": {messages, from_client, close_code, samples}, "session"}
body 서술자 = {present, streamed, size, sha256, content_type, encoding(utf-8|base64), text, truncated, decoded}.

- HAR 1.2: BOM 허용, {name,value}/[name,value] 헤더, base64 본문, -1 = 미상, mitmproxy/Chrome 의 _error/_transferSize, _webSocketMessages,
  Firefox _securityState, httpVersion 정규화, serverIPAddress, startedDateTime 정렬. json.load 기반이므로 import_max_mb 상한 적용.
- Burp 저장 항목 XML: <!ENTITY / SYSTEM 사전 검사 + expat 스트리밍 파서 수준 거부(엔티티 선언·외부 DTD·외부 엔티티, 인코딩·위치 무관),
  base64 또는 CDATA 원문, Java Date.toString() 시각 추정(ts_approx).
- Burp 로그(실험): ={10,} 구분자, 'HH:MM:SS  scheme://host:port  [ip]' 머리글, 파일 mtime 기준 날짜 추정(일 경계 처리), 순서 기반 응답 매칭,
  바이트 오프셋(tail 모드).
- Caido JSON/CSV: base64 raw 메시지, created_at epoch ms, is_tls, 동적 CSV 헤더.
- .mitm: mitmproxy.io.FlowReader 지연 import (없으면 ImportUnavailable).
- 본문 Content-Encoding 해제는 출력 상한(MAX_DECODED_BODY) 안에서만 수행 (압축 폭탄 차단, 상한 초과 시 앞부분 + truncated, sha256 은 전송
  바이트 기준). 항목 하나의 해석 실패는 {"_invalid": True, "reason"} 표지로 넘기고 다음 항목을 계속 읽는다 (가져오기 중단 없음).
"""
from __future__ import annotations

import base64
import binascii
import csv
import email.parser
import hashlib
import json
import re
import time
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator
from urllib.parse import parse_qsl, urlencode, urlsplit

from .attribution import format_listener
from .masking import BROWSER_HAR_CREATORS, is_binary_content_type
from .model import EVENT_SCHEMA, parse_iso

IMPORT_KINDS: tuple[str, ...] = ("har", "burp_xml", "burp_log", "caido_json", "caido_csv", "mitm")
DERIVED_JWT_LIMIT = 10              # 애드온 derived.jwt 항목 상한 (masking.MAX_JWT 와 동일)
DERIVED_TOKEN_PARAM_LIMIT = 50      # 애드온 derived.token_params 상한
IMPORT_TIMEOUT_S = 300
IMPORT_PATTERNS: tuple[str, ...] = ("*.har", "*.xml", "*.json", "*.csv", "*.mitm", "*.txt", "*.log")
EVENT_NAMES: tuple[str, ...] = ("response", "error", "websocket_message", "tls_failed_client", "tls_established_client", "tcp_end", "tcp_error")
HTTP_FLOW_EVENTS: tuple[str, ...] = ("response", "error", "websocket_message")
SNIFF_BYTES = 2048
PRESCAN_BYTES = 65536
XML_CHUNK_BYTES = 65536
MAX_DECODED_BODY = 8 * 1024 * 1024     # 가져오기 본문 압축 해제 상한 (traffic.body_limit 최대 4 MiB 의 두 배, 압축 폭탄 차단)
INVALID_KEY = "_invalid"               # 항목 단위 해석 실패 표지 (가져오기는 계속)
# mitmproxy 12 (traffic extra) 는 Python 3.12 이상 전용: 3.10/3.11 서버에는 설치되지 않으므로 별도 환경의 mitmdump 재생·HAR 내보내기를 함께 안내
MITM_MISSING = (".mitm 가져오기는 mitmproxy 패키지 필요 (Python 3.12 이상, x-raygun 폴더에서 pip install -e '.[traffic]') → 3.10/3.11 은 별도 환경"
                "(pipx install --python 3.12 mitmproxy)의 mitmdump -nr 재생 또는 HAR 로 내보내기")
ENTITY_REJECT = "Burp XML: 엔티티 선언 포함 → 가져오기 거부"
TOO_LARGE = "가져오기 파일 크기 상한 {mb}MB 초과 → 분할 내보내기 또는 .mitm 스트림 사용 (traffic.import_max_mb)"
UNKNOWN_FORMAT = "알 수 없는 형식: {path}"
BURP_LOG_NOTE = "Burp 로그 형식 추정 해석 → 응답 매칭은 순서 기반, 실측 샘플로 검증 필요"
BURP_XML_HTTP2_NOTE = "Burp XML: HTTP/2 메시지는 HTTP/1 형식 텍스트로 평탄화 → http_version 미확정"
BURP_TEXT_VERSION = "HTTP/1.x text"
TLS_FAILURE_RX = re.compile(r"(?i)tls handshake failed|does not trust the proxy|disconnected during the handshake|unknown ca|certificate unknown|"
                            r"certificate verify failed|handshake failure|may not trust the proxy")
BURP_SEP_RX = re.compile(rb"^={10,}[ \t]*\r?$", re.M)
BURP_HEADER_RX = re.compile(r"^(?P<time>\d{1,2}:\d{2}:\d{2}(?:\s*[AP]M)?)\s+(?P<scheme>https?)://(?P<host>[^\s:/]+):(?P<port>\d+)\s+\[(?P<ip>[^\]]*)\]\s*$")
_JAVA_DATE_RX = re.compile(r"^(?P<dow>[A-Za-z]{3})\s+(?P<mon>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})\s+(?P<zone>[A-Za-z+\-:0-9]+)\s+(?P<year>\d{4})$")
_MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}
_ZONE_OFFSETS_H: dict[str, float] = {
    "UTC": 0, "GMT": 0, "Z": 0, "WET": 0, "WEST": 1, "BST": 1, "IST": 5.5, "CET": 1, "CEST": 2, "EET": 2, "EEST": 3, "MSK": 3,
    "EST": -5, "EDT": -4, "CST": -6, "CDT": -5, "MST": -7, "MDT": -6, "PST": -8, "PDT": -7, "AKST": -9, "AKDT": -8, "HST": -10,
    "KST": 9, "JST": 9, "HKT": 8, "SGT": 8, "PHT": 8, "ICT": 7, "AEST": 10, "AEDT": 11, "NZST": 12, "NZDT": 13, "BRT": -3, "ART": -3,
}


class ImportTooLarge(ValueError):
    """json.load 기반 가져오기 파일이 traffic.import_max_mb 를 넘음."""


class ImportUnavailable(RuntimeError):
    """선택 패키지(mitmproxy) 부재."""


def invalid_entry(index: Any, exc: BaseException | str) -> dict[str, Any]:
    """항목 단위 해석 실패 표지: 파서는 이 사전을 넘기고 다음 항목을 계속 읽는다 (생성기 안의 예외는 생성기를 끝내므로)."""
    reason = exc if isinstance(exc, str) else f"{type(exc).__name__}: {exc}"
    return {INVALID_KEY: True, "index": index, "reason": f"#{index} {reason}"[:240]}


def is_invalid_entry(fd: Any) -> bool:
    return isinstance(fd, dict) and bool(fd.get(INVALID_KEY))


class ImportRejected(ValueError):
    """형식 오류·보안상 거부(엔티티 선언 등)."""


# ---------------------------------------------------------------------------- 공통 도우미

def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _float(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def normalize_http_version(value: Any) -> str:
    text = str(value or "").strip()
    low = text.lower().replace(" ", "")
    if low in ("http/2", "http/2.0", "h2", "h2c", "2", "2.0"):
        return "HTTP/2"
    if low in ("http/3", "http/3.0", "h3", "3", "3.0"):
        return "HTTP/3"
    if low in ("http/1.1", "1.1"):
        return "HTTP/1.1"
    if low in ("http/1.0", "1.0", "http/1"):
        return "HTTP/1.0"
    if low in ("http/0.9", "0.9"):
        return "HTTP/0.9"
    return text.upper() if low.startswith("http/") else text


def _mostly_text(raw: bytes, charset: str | None = None) -> bool:
    """앞 4 KiB 가 텍스트인지: 선언 charset → UTF-8 → UTF-16 순으로 해석하고 제어 문자 비율을 본다 (잘린 멀티바이트 끝은 허용)."""
    sample = raw[:4096]
    if not sample:
        return True
    text: str | None = None
    for encoding in [c for c in (charset, "utf-8", "utf-16") if c]:
        try:
            text = sample.decode(encoding, errors="strict" if len(raw) <= 4096 else "ignore")
            break
        except (ValueError, LookupError, TypeError):      # 해석 실패, 알 수 없는 charset, errors= 를 거부하는 코덱(idna 등)
            continue
    if text is None:
        return False
    control = sum(1 for ch in text if ord(ch) < 0x20 and ch not in "\t\r\n")
    return control <= max(1, len(text) // 10)


def body_descriptor(raw: bytes | None, content_type: str = "", *, decoded: bool = True, declared_size: int | None = None,
                    truncated: bool = False, sha256: str | None = None) -> dict[str, Any]:
    """원시 본문 바이트 → 서술자 (binary 판정: Content-Type → NUL → 텍스트 비율).

    truncated 는 압축 해제 상한(MAX_DECODED_BODY)에서 잘린 본문: 전체 크기는 알 수 없음(size=None), sha256 은 호출자가 넘긴 전송 바이트 해시."""
    if raw is None:
        return {"present": False, "streamed": False, "size": declared_size if declared_size is not None and declared_size >= 0 else None,
                "sha256": None, "content_type": content_type or "", "encoding": None, "text": None, "truncated": False, "decoded": decoded}
    raw = bytes(raw)
    if not raw:
        return {"present": False, "streamed": False, "size": 0, "sha256": None, "content_type": content_type or "", "encoding": None,
                "text": None, "truncated": False, "decoded": decoded}
    sha = sha256 or hashlib.sha256(raw).hexdigest()
    size = None if truncated else len(raw)
    m = re.search(r"(?i)charset=\"?([A-Za-z0-9_-]+)", content_type or "")
    declared = m.group(1) if m else None
    if is_binary_content_type(content_type) or b"\x00" in raw[:4096] or not _mostly_text(raw, declared):
        return {"present": True, "streamed": False, "size": size, "sha256": sha, "content_type": content_type or "",
                "encoding": "base64", "text": base64.b64encode(raw).decode("ascii"), "truncated": truncated, "decoded": decoded}
    charset = declared or "utf-8"
    try:
        text = raw.decode(charset, errors="replace")
    except (LookupError, ValueError, TypeError):           # 알 수 없는 charset, errors="replace" 를 거부하는 코덱(idna·punycode 계열)
        text = raw.decode("utf-8", errors="replace")
    return {"present": True, "streamed": False, "size": size, "sha256": sha, "content_type": content_type or "", "encoding": "utf-8",
            "text": text, "truncated": truncated, "decoded": decoded}


def _zstd_module() -> Any:
    for name in ("compression.zstd", "backports.zstd"):
        try:
            return __import__(name, fromlist=["ZstdDecompressor"])
        except ImportError:
            continue
    return None


def inflate_body(body: bytes, encoding: str, *, limit: int = MAX_DECODED_BODY, extra_codecs: bool = False) -> tuple[bytes, bool, bool]:
    """Content-Encoding 해제를 출력 limit 바이트 안에서만 수행 → (바이트, 해제 여부, 완전 해제 여부).

    gzip·x-gzip·deflate(zlib 래퍼 또는 raw)는 zlib.decompressobj(max_length), extra_codecs 이면 br(brotli output_buffer_limit)·zstd
    (max_length)도 모듈이 있을 때 해제한다. 해석 불가·모듈 없음·스트림 손상은 원문(해제 안 함), 상한 도달은 앞 limit 바이트 + 미완료.
    해제 출력이 limit 를 넘지 않으므로 작은 파일 안의 압축 폭탄이 메모리를 소진하지 못한다."""
    data = bytes(body or b"")
    enc = str(encoding or "").strip().lower()
    if not data or enc in ("", "identity"):
        return data, True, True
    limit = max(1, int(limit))

    def finish(out: bytes, eof: bool) -> tuple[bytes, bool, bool]:
        if eof:
            return out[:limit], True, len(out) <= limit
        if len(out) >= limit:
            return out[:limit], True, False
        return data, False, True                    # 입력이 끝났는데 스트림이 끝나지 않음 = 손상·잘림 → 원문 유지

    if enc in ("gzip", "x-gzip", "deflate"):
        modes = (16 + zlib.MAX_WBITS,) if enc != "deflate" else (zlib.MAX_WBITS, -zlib.MAX_WBITS)
        for wbits in modes:
            d = zlib.decompressobj(wbits)
            try:
                out = d.decompress(data, limit)
            except zlib.error:
                continue
            if d.unconsumed_tail and len(out) < limit:      # 방어: 출력 상한 외 이유로 남은 입력
                return data, False, True
            return finish(out, d.eof)
        return data, False, True
    if extra_codecs and enc == "br":
        try:
            import brotli  # type: ignore[import-not-found]
        except ImportError:
            return data, False, True
        try:
            d = brotli.Decompressor()
            out = d.process(data, output_buffer_limit=limit)
        except TypeError:                                    # output_buffer_limit 미지원(구버전) → 상한 없는 해제는 하지 않음
            return data, False, True
        except Exception:  # noqa: BLE001 - brotli.error
            return data, False, True
        return finish(out, d.is_finished())
    if extra_codecs and enc == "zstd":
        module = _zstd_module()
        if module is None:
            return data, False, True
        try:
            d = module.ZstdDecompressor()
            out = d.decompress(data, max_length=limit)
        except Exception:  # noqa: BLE001 - ZstdError
            return data, False, True
        return finish(out, bool(getattr(d, "eof", False)))
    return data, False, True


def _text_body(text: str | None, content_type: str = "", *, declared_size: int | None = None) -> dict[str, Any]:
    if text is None:
        return body_descriptor(None, content_type, declared_size=declared_size)
    raw = str(text).encode("utf-8", "replace")
    if not raw:
        return body_descriptor(b"", content_type)
    return {"present": True, "streamed": False, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "content_type": content_type or "",
            "encoding": "utf-8", "text": str(text), "truncated": False, "decoded": True}


def _b64(text: str) -> bytes:
    try:
        return base64.b64decode("".join(str(text).split()), validate=False)
    except (binascii.Error, ValueError):
        return b""


def _header_value(headers: Iterable[Iterable[str]], name: str) -> str | None:
    name = name.lower()
    for pair in headers or []:
        try:
            if str(pair[0]).lower() == name:
                return str(pair[1])
        except (TypeError, IndexError):
            continue
    return None


def _source(tool: str, kind: str, *, version: str | None = None, file: str | None = None, index: Any = None, listener: str | None = None,
            extra: dict[str, Any] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"tool": tool, "version": version, "kind": kind, "file": file, "index": index, "listener": listener}
    if extra:
        out["extra"] = extra
    return out


def _client(ip: str | None = None, port: int | None = None, *, tls: bool = False, tls_version: str | None = None, cipher: str | None = None,
            sni: str | None = None, alpn: str | None = None) -> dict[str, Any]:
    return {"ip": ip, "port": port, "tls": bool(tls), "tls_version": tls_version, "cipher": cipher, "sni": sni, "alpn": alpn}


def _server(host: str | None, port: int | None, *, ip: str | None = None, tls_version: str | None = None, cipher: str | None = None,
            alpn: str | None = None, cert_fingerprint: str | None = None, cert_subject: str | None = None, cert_issuer: str | None = None
            ) -> dict[str, Any]:
    return {"host": host or "", "ip": ip, "port": port, "tls_version": tls_version, "cipher": cipher, "alpn": alpn,
            "cert_fingerprint": cert_fingerprint, "cert_subject": cert_subject, "cert_issuer": cert_issuer}


def _check_size(path: Path, max_mb: int) -> None:
    if max_mb and path.stat().st_size > int(max_mb) * 1024 * 1024:
        raise ImportTooLarge(TOO_LARGE.format(mb=int(max_mb)))


# ---------------------------------------------------------------------------- 형식 판별

def detect_kind(path: str | Path) -> str:
    """확장자 → 앞 2 KiB 스니핑. 판별 불가 시 ValueError('알 수 없는 형식: …')."""
    p = Path(path)
    ext = p.suffix.lower()
    try:
        head = p.read_bytes()[:SNIFF_BYTES] if p.stat().st_size <= SNIFF_BYTES else _read_head(p)
    except OSError as e:
        raise ValueError(UNKNOWN_FORMAT.format(path=p)) from e
    text = head.decode("utf-8", errors="replace").lstrip("\ufeff")
    stripped = text.lstrip()
    if ext == ".har":
        return "har"
    if ext == ".mitm" or _looks_tnetstring(head):
        return "mitm"
    if ext == ".xml" or stripped.startswith("<?xml") or stripped.startswith("<!DOCTYPE items") or stripped.startswith("<items"):
        if "<items" in text or "<!DOCTYPE items" in text:
            return "burp_xml"
        raise ValueError(UNKNOWN_FORMAT.format(path=p))
    if stripped.startswith("{"):
        if '"log"' in text and ('"entries"' in text or '"version"' in text):
            return "har"
        raise ValueError(UNKNOWN_FORMAT.format(path=p))
    if stripped.startswith("["):
        if '"raw"' in text and '"created_at"' in text:
            return "caido_json"
        if '"log"' in text:
            return "har"
        raise ValueError(UNKNOWN_FORMAT.format(path=p))
    first_line = stripped.splitlines()[0].strip() if stripped else ""
    if first_line.lower().startswith("id,host,method,path"):
        return "caido_csv"
    if re.search(r"^={10,}\s*$", text, re.M):
        return "burp_log"
    raise ValueError(UNKNOWN_FORMAT.format(path=p))


def _read_head(p: Path) -> bytes:
    with open(p, "rb") as fo:
        return fo.read(SNIFF_BYTES)


def _looks_tnetstring(head: bytes) -> bool:
    """mitmproxy 플로우 파일은 tnetstring('<길이>:' 접두사)으로 시작한다."""
    return re.match(rb"^\d{1,12}:", head) is not None and not head.lstrip().startswith((b"{", b"["))


# ---------------------------------------------------------------------------- 원시 HTTP 메시지

def _dechunk(body: bytes) -> bytes:
    """Transfer-Encoding: chunked 해제 (크기 줄은 CRLF 또는 LF, 확장 ';…' 무시, 형식이 어긋나면 남은 바이트를 그대로 붙인다)."""
    out = bytearray()
    pos = 0
    n = len(body)
    while pos < n:
        line_end = body.find(b"\n", pos)
        if line_end < 0:
            out.extend(body[pos:])
            break
        size_text = body[pos:line_end].rstrip(b"\r").split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            out.extend(body[pos:])
            break
        pos = line_end + 1
        if size == 0:
            break
        out.extend(body[pos:pos + size])
        pos += size
        if body[pos:pos + 2] == b"\r\n":
            pos += 2
        elif body[pos:pos + 1] == b"\n":
            pos += 1
    return bytes(out)


def parse_raw_http_message(data: bytes | str, *, is_request: bool, decode_limit: int = MAX_DECODED_BODY) -> dict[str, Any]:
    """원시 HTTP/1 메시지 → {start_line, method|status, path|reason, http_version, headers[[k,v]], body(bytes), decoded, truncated,
    wire_sha256, content_type}.

    시작 줄은 CRLF/LF 모두 허용, 헤더는 email.parser.BytesHeaderParser (중복 유지), chunked 해제(출력 ≤ 입력), Content-Encoding gzip/deflate
    는 zlib 로 decode_limit 바이트까지만 해제(넘으면 truncated=True, wire_sha256 = 압축 본문 해시)하고 br/zstd 는 원문 유지(decoded=False).
    """
    if isinstance(data, str):
        data = data.encode("utf-8", "surrogateescape")
    data = bytes(data or b"")
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = data.partition(b"\n\n")
    lines = head.splitlines()
    start_line = lines[0].decode("latin-1").strip() if lines else ""
    header_block = b"\n".join(line.rstrip(b"\r") for line in lines[1:]) + b"\n"
    msg = email.parser.BytesHeaderParser().parsebytes(header_block)
    headers = [[str(k), str(v).replace("\r", "").replace("\n", " ")] for k, v in msg.items()]
    out: dict[str, Any] = {"start_line": start_line, "headers": headers, "body": body, "decoded": True, "chunked": False,
                           "content_type": _header_value(headers, "content-type") or "", "method": None, "path": None, "status": None,
                           "reason": "", "http_version": "", "truncated": False, "wire_sha256": None}
    parts = start_line.split(" ", 2)
    if is_request:
        out["method"] = parts[0].upper() if parts and parts[0] else None
        out["path"] = parts[1] if len(parts) > 1 else "/"
        out["http_version"] = normalize_http_version(parts[2]) if len(parts) > 2 else ""
    else:
        out["http_version"] = normalize_http_version(parts[0]) if parts and parts[0] else ""
        out["status"] = _int(parts[1]) if len(parts) > 1 else None
        out["reason"] = parts[2].strip() if len(parts) > 2 else ""
    te = (_header_value(headers, "transfer-encoding") or "").lower()
    if "chunked" in te:
        body = _dechunk(body)
        out["chunked"] = True
    ce = (_header_value(headers, "content-encoding") or "").lower().strip()
    if body and ce in ("gzip", "x-gzip", "deflate"):
        decoded_body, decoded, complete = inflate_body(body, ce, limit=decode_limit)
        out["decoded"] = decoded
        if decoded and not complete:
            out["truncated"] = True
            out["wire_sha256"] = hashlib.sha256(body).hexdigest()
        body = decoded_body
    elif body and ce in ("br", "zstd"):
        out["decoded"] = False
    out["body"] = body
    return out


def _request_from_raw(parsed: dict[str, Any], *, scheme: str, host: str, port: int | None, url: str | None = None) -> dict[str, Any]:
    path = parsed.get("path") or "/"
    if path.startswith(("http://", "https://")):
        parts = urlsplit(path)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    host = host or (_header_value(parsed["headers"], "host") or "").split(":", 1)[0]
    if port is None:
        port = 443 if scheme == "https" else 80
    full_url = url or f"{scheme}://{host}{'' if port in (80, 443) else f':{port}'}{path}"
    query = parse_qsl(urlsplit(path).query, keep_blank_values=True)
    return {"method": parsed.get("method") or "GET", "scheme": scheme, "host": host, "port": port, "path": path,
            "query": [[k, v] for k, v in query], "url": full_url, "http_version": parsed.get("http_version") or "",
            "headers": parsed["headers"], "body": _raw_body(parsed)}


def _raw_body(parsed: dict[str, Any]) -> dict[str, Any]:
    return body_descriptor(parsed["body"], parsed.get("content_type") or "", decoded=parsed.get("decoded", True),
                           truncated=bool(parsed.get("truncated")), sha256=parsed.get("wire_sha256"))


def _response_from_raw(parsed: dict[str, Any]) -> dict[str, Any]:
    return {"status": parsed.get("status"), "reason": parsed.get("reason") or "", "http_version": parsed.get("http_version") or "",
            "headers": parsed["headers"], "body": _raw_body(parsed)}


# ---------------------------------------------------------------------------- 애드온 이벤트 (xraygun.flow/1)

def _conn_fields(conn: Any) -> dict[str, Any]:
    c = conn if isinstance(conn, dict) else {}
    peer = c.get("peername") or [None, None]
    sock = c.get("sockname") or [None, None]
    address = c.get("address") or [None, None]
    leaf = c.get("leaf_cert") if isinstance(c.get("leaf_cert"), dict) else {}
    return {"ip": peer[0] if isinstance(peer, (list, tuple)) and peer else None,
            "port": _int(peer[1]) if isinstance(peer, (list, tuple)) and len(peer) > 1 else None,
            "sock_ip": sock[0] if isinstance(sock, (list, tuple)) and sock else None,
            "sock_port": _int(sock[1]) if isinstance(sock, (list, tuple)) and len(sock) > 1 else None,
            "address_host": address[0] if isinstance(address, (list, tuple)) and address else None,
            "address_port": _int(address[1]) if isinstance(address, (list, tuple)) and len(address) > 1 else None,
            "tls": bool(c.get("tls")), "tls_version": c.get("tls_version"), "cipher": c.get("cipher"), "sni": c.get("sni"),
            "alpn": c.get("alpn"), "error": c.get("error"), "cert_fingerprint": leaf.get("fingerprint_sha256"),
            "cert_subject": str(leaf.get("subject") or leaf.get("cn") or "") or None, "cert_issuer": str(leaf.get("issuer") or "") or None}


def _event_body(body: Any) -> dict[str, Any]:
    b = body if isinstance(body, dict) else {}
    return {"present": bool(b.get("present", False)), "streamed": bool(b.get("streamed", False)), "size": _int(b.get("size")),
            "sha256": b.get("sha256"), "content_type": str(b.get("content_type") or ""), "encoding": b.get("encoding"),
            "text": b.get("text"), "truncated": bool(b.get("truncated", False)), "decoded": bool(b.get("decoded", True))}


def _derived_block(raw: Any) -> dict[str, Any] | None:
    """애드온의 derived 블록 (원문에서 먼저 뽑은 파생 정보, 전송값이 마스킹됐을 때의 판정 근거): jwt 항목 목록과 token_params 키 목록만 넘긴다 (§6.3, G3b derived)."""
    if not isinstance(raw, dict):
        return None
    jwt = [dict(j) for j in (raw.get("jwt") or []) if isinstance(j, dict)][:DERIVED_JWT_LIMIT] if isinstance(raw.get("jwt"), list) else []
    token_params = [str(k) for k in (raw.get("token_params") or []) if k] if isinstance(raw.get("token_params"), list) else []
    public_keys = [str(k) for k in (raw.get("public_key_params") or []) if k] if isinstance(raw.get("public_key_params"), list) else []
    if not jwt and not token_params and not public_keys:
        return None
    out = {"jwt": jwt, "token_params": token_params[:DERIVED_TOKEN_PARAM_LIMIT]}
    if public_keys:
        out["public_key_params"] = public_keys[:DERIVED_TOKEN_PARAM_LIMIT]      # 공개 API 키 형식(AIza…, pk.…) 값의 토큰 키
    return out


_SURROGATE_RX = re.compile("[\ud800-\udfff]")


def sanitize_text(text: str) -> str:
    """고립 서로게이트(surrogateescape 디코딩 잔재, JSON "\\udcXX" 이스케이프)를 대체 문자 U+FFFD 로 바꿔 항상 UTF-8 로 직렬화되게 한다.

    플로우 문자열 하나에 든 고립 서로게이트는 저장소의 다른 플로우까지 JSON 응답·리포트에서 UnicodeEncodeError 로 만든다 (SEC-G1).
    encode(errors="replace") 의 '?' 는 URL 의 쿼리 구분자와 겹쳐 경로를 바꾸므로 쓰지 않는다."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return _SURROGATE_RX.sub("\ufffd", text)
    return text


def sanitize_tree(value: Any) -> Any:
    """사전·목록·튜플 안의 모든 문자열(사전 키 포함)에 sanitize_text 적용. 사전·목록은 제자리 갱신, 바꿀 것이 없으면 같은 객체."""
    if isinstance(value, str):
        return sanitize_text(value)
    if isinstance(value, dict):
        for key in list(value):
            fixed_key = sanitize_text(key) if isinstance(key, str) else key
            fixed_value = sanitize_tree(value[key])
            if fixed_key is not key:
                del value[key]
            value[fixed_key] = fixed_value
        return value
    if isinstance(value, list):
        for i, item in enumerate(value):
            value[i] = sanitize_tree(item)
        return value
    if isinstance(value, tuple):
        return tuple(sanitize_tree(item) for item in value)
    return value


def event_flow_id(evt: dict[str, Any]) -> str | None:
    """수집 봉투 검증용 id: response/error/websocket_message 는 flow_id(또는 id) 필수, TLS/TCP 이벤트는 없어도 된다."""
    value = evt.get("flow_id") or evt.get("id")
    return str(value) if value else None


def envelope_error(evt: Any) -> str | None:
    """수집 봉투 검사 (마스킹 전, 이벤트 루프에서 실행): 객체·알려진 event·스키마·HTTP 이벤트의 flow_id/request. 문제없으면 None."""
    if not isinstance(evt, dict):
        return "이벤트 형식 오류 (JSON 객체 아님)"
    schema = evt.get("schema")
    if schema not in (None, "", EVENT_SCHEMA):
        return f"알 수 없는 플로우 스키마: {schema}"
    name = evt.get("event")
    if name not in EVENT_NAMES:
        return f"알 수 없는 이벤트: {str(name)[:40]}"
    if name in HTTP_FLOW_EVENTS:
        if not event_flow_id(evt):
            return "flow_id 없음"
        if not isinstance(evt.get("request"), dict):
            return "request 없음"
    return None


def normalize_event(evt: dict[str, Any]) -> dict[str, Any] | None:
    """애드온 이벤트 → 정규화 플로우 사전 (알 수 없는 event·필수 필드 누락은 None). 모든 문자열은 sanitize_tree 로 UTF-8 안전하게 한다
    (mitmproxy 의 surrogateescape 디코딩·수집 클라이언트의 "\\udcXX" 이스케이프가 저장소를 오염시키지 않게)."""
    fd = _normalize_event(evt)
    return sanitize_tree(fd) if fd is not None else None


def _normalize_event(evt: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(evt, dict):
        return None
    name = str(evt.get("event") or "")
    if name not in EVENT_NAMES:
        return None
    src_raw = evt.get("source") if isinstance(evt.get("source"), dict) else {}
    client_raw = _conn_fields(evt.get("client"))
    server_raw = _conn_fields(evt.get("server"))
    listener = format_listener(client_raw.get("sock_ip"), client_raw.get("sock_port"))     # IPv6 는 [주소]:포트 (traffic.proxy_listen 표기)
    source = _source(str(src_raw.get("tool") or "mitmproxy"), "live", version=src_raw.get("version"), listener=listener)
    session_raw = evt.get("session")
    session = str(session_raw) if session_raw and str(session_raw).lower() not in ("auto", "none", "") else None
    client = _client(client_raw["ip"], client_raw["port"], tls=client_raw["tls"], tls_version=client_raw["tls_version"], cipher=client_raw["cipher"],
                     sni=client_raw["sni"], alpn=client_raw["alpn"])
    now = time.time()
    if name in HTTP_FLOW_EVENTS:
        flow_id = event_flow_id(evt)
        req = evt.get("request")
        if not flow_id or not isinstance(req, dict):
            return None
        scheme = str(req.get("scheme") or ("https" if client_raw["tls"] else "http")).lower()
        host = str(req.get("pretty_host") or req.get("host") or server_raw["address_host"] or "")
        port = _int(req.get("port")) or server_raw["address_port"] or (443 if scheme in ("https", "wss") else 80)
        query_raw = req.get("query")
        query = ([[str(p[0]), "" if p[1] is None else str(p[1])] for p in query_raw if isinstance(p, (list, tuple)) and len(p) >= 2]
                 if isinstance(query_raw, list) else None)
        request = {"method": req.get("method") or "GET", "scheme": scheme, "host": host, "port": port, "path": req.get("path") or "/",
                   "query": query, "url": req.get("pretty_url") or req.get("url") or f"{scheme}://{host}{req.get('path') or '/'}",
                   "http_version": normalize_http_version(req.get("http_version")),
                   "headers": [[str(p[0]), "" if p[1] is None else str(p[1])] for p in (req.get("headers") or []) if isinstance(p, (list, tuple)) and len(p) >= 2],
                   "body": _event_body(req.get("body"))}
        resp = evt.get("response")
        response = None
        if isinstance(resp, dict):
            response = {"status": _int(resp.get("status_code", resp.get("status"))), "reason": str(resp.get("reason") or ""),
                        "http_version": normalize_http_version(resp.get("http_version")),
                        "headers": [[str(p[0]), "" if p[1] is None else str(p[1])] for p in (resp.get("headers") or []) if isinstance(p, (list, tuple)) and len(p) >= 2],
                        "body": _event_body(resp.get("body"))}
        err = evt.get("error")
        error = {"msg": str(err.get("msg")), "ts": _float(err.get("timestamp", err.get("ts"))) or _float(evt.get("timestamp")) or now} if isinstance(err, dict) and err.get("msg") else None
        ws_raw = evt.get("websocket")
        websocket = None
        if isinstance(ws_raw, dict):
            websocket = {"messages": _int(ws_raw.get("messages")) or 0, "from_client": ws_raw.get("closed_by_client"),
                         "close_code": ws_raw.get("close_code"), "samples": []}
        wm = evt.get("websocket_message")
        if name == "websocket_message" and isinstance(wm, dict):
            websocket = websocket or {"messages": 0, "from_client": None, "close_code": None, "samples": []}
            websocket["messages"] = max(websocket.get("messages") or 0, 1)
            websocket["samples"] = [{"from_client": bool(wm.get("from_client")), "text": wm.get("text"), "size": _int(wm.get("size")),
                                     "encoding": wm.get("encoding") or ("base64" if str(wm.get("type") or "").upper() == "BINARY" else "utf-8")}]
            if wm.get("truncated"):
                websocket["samples"][0]["truncated"] = True        # 송신 쪽 상한에서 잘린 메시지: 뒤쪽은 대조할 수 없음
        kind = "websocket" if websocket is not None or scheme in ("ws", "wss") else "http"
        ts = _float(req.get("timestamp_start")) or _float(evt.get("timestamp_created")) or _float(evt.get("timestamp")) or now
        ts_end = (_float(resp.get("timestamp_end")) if isinstance(resp, dict) else None) or (error["ts"] if error else None)
        if name == "websocket_message" and isinstance(wm, dict):
            ts_end = max(ts_end or 0.0, _float(wm.get("timestamp")) or 0.0) or ts_end
        server = _server(host or server_raw["address_host"], port, ip=server_raw["ip"], tls_version=server_raw["tls_version"],
                         cipher=server_raw["cipher"], alpn=server_raw["alpn"], cert_fingerprint=server_raw["cert_fingerprint"],
                         cert_subject=server_raw["cert_subject"], cert_issuer=server_raw["cert_issuer"])
        return {"kind": kind, "dedupe_key": f"live|{flow_id}", "source": source, "ts": ts, "ts_end": ts_end, "client": client, "server": server,
                "request": request, "response": response, "error": error, "websocket": websocket, "session": session,
                "update_kind": "websocket_message" if name == "websocket_message" else None, "derived": _derived_block(evt.get("derived"))}
    ts = _float(evt.get("timestamp")) or now
    sni = evt.get("sni") or client_raw["sni"]
    host = str(sni or server_raw["address_host"] or "")
    port = server_raw["address_port"] or 443
    server = _server(host, port, ip=server_raw["ip"], tls_version=server_raw["tls_version"], cipher=server_raw["cipher"], alpn=server_raw["alpn"])
    if name == "tls_failed_client":
        err = evt.get("error")
        msg = (err.get("msg") if isinstance(err, dict) else None) or client_raw.get("error") or "TLS handshake failed"
        dedupe = f"tls_failed|{host}|{client['ip']}|{client['port']}|{int(ts)}"
        return {"kind": "tls_failed", "dedupe_key": dedupe, "source": source, "ts": ts, "ts_end": None, "client": client, "server": server,
                "request": None, "response": None, "error": {"msg": str(msg), "ts": ts}, "websocket": None, "session": session}
    if name == "tls_established_client":
        dedupe = f"tls_ok|{host}|{client['tls_version']}|{client['cipher']}"
        return {"kind": "tls_ok", "dedupe_key": dedupe, "source": source, "ts": ts, "ts_end": None, "client": client, "server": server,
                "request": None, "response": None, "error": None, "websocket": None, "session": session}
    tcp = evt.get("tcp") if isinstance(evt.get("tcp"), dict) else {}
    host = str(server_raw["address_host"] or tcp.get("host") or sni or "")
    port = server_raw["address_port"] or _int(tcp.get("port"))
    server = _server(host, port, ip=server_raw["ip"], tls_version=server_raw["tls_version"], cipher=server_raw["cipher"], alpn=server_raw["alpn"])
    flow_id = event_flow_id(evt)
    dedupe = f"live|{flow_id}" if flow_id else f"tcp|{host}|{port}|{client['ip']}|{client['port']}|{int(ts)}"
    extra = {"messages": _int(evt.get("messages", tcp.get("messages"))) or 0, "bytes_client": _int(evt.get("bytes_client", tcp.get("bytes_client"))) or 0,
             "bytes_server": _int(evt.get("bytes_server", tcp.get("bytes_server"))) or 0}
    if evt.get("payload_tls") is True or tcp.get("payload_tls") is True:
        extra["payload_tls"] = True               # TLS 통과 연결(ignore_hosts): 첫 클라이언트 메시지가 TLS 핸드셰이크 레코드 → 평문 아님
    err = evt.get("error")
    error = {"msg": str(err.get("msg")), "ts": _float(err.get("timestamp", err.get("ts"))) or ts} if isinstance(err, dict) and err.get("msg") else None
    if name == "tcp_error" and error is None:
        error = {"msg": str(client_raw.get("error") or server_raw.get("error") or "TCP 오류"), "ts": ts}
    ts_end = _float(evt.get("timestamp_end"))
    return {"kind": "tcp", "dedupe_key": dedupe, "source": source, "ts": ts, "ts_end": ts_end, "client": client, "server": server,
            "request": None, "response": None, "error": error, "websocket": None, "session": session, "extra": extra}


# ---------------------------------------------------------------------------- HAR 1.2

def _har_headers(raw: Any) -> list[list[str]]:
    out: list[list[str]] = []
    for item in raw or []:
        if isinstance(item, dict):
            name, value = item.get("name"), item.get("value")
        elif isinstance(item, (list, tuple)) and len(item) >= 2:
            name, value = item[0], item[1]
        else:
            continue
        if name is None:
            continue
        out.append([str(name), "" if value is None else str(value)])
    return out


def _har_pairs(raw: Any) -> list[list[str]] | None:
    if not isinstance(raw, list):
        return None
    return _har_headers(raw)


def _har_body(text: Any, encoding: Any, mime: str, declared: Any) -> dict[str, Any]:
    size = _int(declared)
    if text is None:
        return body_descriptor(None, mime, declared_size=size if size is not None and size >= 0 else None)
    if str(encoding or "").lower() == "base64":
        raw = _b64(str(text))
        return body_descriptor(raw, mime)
    return _text_body(str(text), mime)


def _initiator_type(value: Any) -> str | None:
    """HAR _initiator(Chrome: {type, url, lineNumber, stack}) → 유형 문자열만. 시작 URL·스택의 URL 은 토큰 쿼리를 담을 수 있어 보관하지 않는다."""
    if isinstance(value, dict):
        kind = value.get("type")
        return str(kind)[:40] if isinstance(kind, str) and kind.strip() else None
    if isinstance(value, str) and value.strip() and re.fullmatch(r"[A-Za-z][A-Za-z0-9_ -]{0,39}", value.strip()):
        return value.strip()
    return None


def har_entry_to_flow(entry: dict[str, Any], index: int, *, tool: str, version: str | None, creator: str | None, file: str | None
                      ) -> dict[str, Any] | None:
    req = entry.get("request") if isinstance(entry.get("request"), dict) else None
    if req is None:
        return None
    resp = entry.get("response") if isinstance(entry.get("response"), dict) else {}
    url = str(req.get("url") or "")
    parts = urlsplit(url)
    scheme = (parts.scheme or "http").lower()
    host = parts.hostname or ""
    port = parts.port or (443 if scheme in ("https", "wss") else 80)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    headers = _har_headers(req.get("headers"))
    query = _har_pairs(req.get("queryString"))
    if query is None:
        query = [[k, v] for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    ts = parse_iso(entry.get("startedDateTime")) or 0.0
    time_ms = _float(entry.get("time"))
    ts_end = ts + time_ms / 1000.0 if time_ms is not None and time_ms >= 0 and ts else None
    post = req.get("postData") if isinstance(req.get("postData"), dict) else None
    req_body = body_descriptor(None, _header_value(headers, "content-type") or "", declared_size=_int(req.get("bodySize")) if (_int(req.get("bodySize")) or -1) >= 0 else None)
    if post is not None:
        text = post.get("text")
        params = post.get("params")
        if text is None and isinstance(params, list):
            text = urlencode([(str(p.get("name")), str(p.get("value") or "")) for p in params if isinstance(p, dict)])
        req_body = _har_body(text, post.get("encoding"), str(post.get("mimeType") or _header_value(headers, "content-type") or ""), req.get("bodySize"))
    extra: dict[str, Any] = {"creator": creator}
    if creator and any(name in creator.lower() for name in BROWSER_HAR_CREATORS):
        extra["browser"] = True
    for key in ("_resourceType", "_fromCache", "_priority"):
        if key in entry and entry[key] not in (None, "", {}):
            extra[key.lstrip("_")] = entry[key] if isinstance(entry[key], (str, int, float, bool)) else str(entry[key])[:120]
    initiator = _initiator_type(entry.get("_initiator"))
    if initiator:
        extra["initiator"] = initiator
    transfer = _int(resp.get("_transferSize"))
    if transfer is not None and transfer >= 0:
        extra["transfer_size"] = transfer
    source = _source(tool, "har", version=version, file=file, index=index, extra=extra)
    error_msg = resp.get("_error") or entry.get("_error")
    server_ip = entry.get("serverIPAddress") or None
    client = _client(None, None, tls=scheme in ("https", "wss"), sni=host if scheme in ("https", "wss") else None)
    server = _server(host, port, ip=str(server_ip).strip("[]") if server_ip else None)
    security_state = entry.get("_securityState")
    if security_state not in (None, ""):
        server["flags"] = [str(security_state)[:40]]
    if error_msg and TLS_FAILURE_RX.search(str(error_msg)):
        return {"kind": "tls_failed", "source": source, "ts": ts, "ts_end": ts_end, "client": client, "server": server, "request": None,
                "response": None, "error": {"msg": str(error_msg), "ts": ts}, "websocket": None, "session": None}
    status = _int(resp.get("status"))
    content = resp.get("content") if isinstance(resp.get("content"), dict) else {}
    resp_headers = _har_headers(resp.get("headers"))
    mime = str(content.get("mimeType") or _header_value(resp_headers, "content-type") or "")
    resp_body = _har_body(content.get("text"), content.get("encoding"), mime, content.get("size"))
    response: dict[str, Any] | None = None
    if status and status > 0:
        response = {"status": status, "reason": str(resp.get("statusText") or ""), "http_version": normalize_http_version(resp.get("httpVersion")),
                    "headers": resp_headers, "body": resp_body}
    error = {"msg": str(error_msg), "ts": ts} if error_msg else None
    ws_messages = entry.get("_webSocketMessages")
    websocket = None
    if isinstance(ws_messages, list):
        samples = []
        for m in ws_messages[:10]:
            if not isinstance(m, dict):
                continue
            opcode = _int(m.get("opcode"))
            data = m.get("data")
            text_frame = opcode in (None, 1)
            samples.append({"from_client": str(m.get("type") or "").lower() == "send", "text": "" if data is None else str(data),
                            "size": len(str(data or "").encode("utf-8", "replace")) if text_frame else len(_b64(str(data or ""))),
                            "encoding": "utf-8" if text_frame else "base64"})
        websocket = {"messages": len(ws_messages), "from_client": None, "close_code": None, "samples": samples}
    kind = "websocket" if websocket is not None or str(entry.get("_resourceType") or "").lower() == "websocket" or scheme in ("ws", "wss") else "http"
    request = {"method": str(req.get("method") or "GET").upper(), "scheme": scheme, "host": host, "port": port, "path": path, "query": query,
               "url": url, "http_version": normalize_http_version(req.get("httpVersion")), "headers": headers, "body": req_body}
    return {"kind": kind, "source": source, "ts": ts, "ts_end": ts_end, "client": client, "server": server, "request": request,
            "response": response, "error": error, "websocket": websocket, "session": None}


def iter_har(path: str | Path, *, max_mb: int = 64) -> Iterator[dict[str, dict[str, Any]] | dict[str, Any]]:
    """HAR 1.2 → 정규화 플로우 사전 (startedDateTime 순). 파일 크기가 max_mb 를 넘으면 ImportTooLarge."""
    p = Path(path)
    _check_size(p, max_mb)
    text = p.read_bytes().decode("utf-8-sig", errors="replace")
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError) as e:
        raise ImportRejected(f"HAR 해석 실패: {p.name} ({e})") from e
    log = doc.get("log") if isinstance(doc, dict) else None
    if not isinstance(log, dict):
        raise ImportRejected(f"HAR 형식 아님(log 없음): {p.name}")
    entries = log.get("entries") or []
    creator_raw = log.get("creator") if isinstance(log.get("creator"), dict) else {}
    creator = str(creator_raw.get("name") or "") or None
    version = str(creator_raw.get("version") or "") or None
    tool = "mitmproxy" if creator and "mitmproxy" in creator.lower() else "har"
    indexed = [(i, e) for i, e in enumerate(entries) if isinstance(e, dict)]
    indexed.sort(key=lambda ie: (parse_iso(ie[1].get("startedDateTime")) if parse_iso(ie[1].get("startedDateTime")) is not None else float("inf"), ie[0]))
    for index, entry in indexed:
        try:
            fd = har_entry_to_flow(entry, index, tool=tool, version=version, creator=creator, file=str(p))
        except Exception as e:  # noqa: BLE001 - 항목 하나의 해석 실패(잘못된 포트 등)가 나머지 항목을 막지 않게
            yield invalid_entry(index, e)
            continue
        if fd is not None:
            yield fd


# ---------------------------------------------------------------------------- Burp 저장 항목 XML

def parse_java_date(text: str | None) -> tuple[float | None, bool]:
    """Java Date.toString() ('Sun Dec 06 04:50:42 EST 2020') → (epoch, approx). 알 수 없는 시간대는 지역 시간으로 보고 approx=True."""
    if not text:
        return None, True
    m = _JAVA_DATE_RX.match(str(text).strip())
    if not m:
        return None, True
    month = _MONTHS.get(m.group("mon").lower())
    if month is None:
        return None, True
    try:
        naive = datetime(int(m.group("year")), month, int(m.group("day")), int(m.group("h")), int(m.group("m")), int(m.group("s")))
    except ValueError:
        return None, True
    zone = m.group("zone").upper()
    offset_h = _ZONE_OFFSETS_H.get(zone)
    if offset_h is None:
        gmt = re.match(r"^(?:GMT|UTC)?([+-])(\d{1,2}):?(\d{2})?$", zone)
        if gmt:
            sign = 1 if gmt.group(1) == "+" else -1
            offset_h = sign * (int(gmt.group(2)) + int(gmt.group(3) or 0) / 60.0)
    if offset_h is None:
        return naive.astimezone().timestamp(), True
    aware = naive.replace(tzinfo=timezone(timedelta(hours=offset_h)))
    return aware.timestamp(), False


def _prescan_xml(p: Path) -> None:
    """DOCTYPE 선언 안의 <!ENTITY / SYSTEM / PUBLIC 토큰을 거부한다 (Burp DTD 는 ELEMENT/ATTLIST 만 선언). 문서 앞부분 어디든
    <!ENTITY 가 있으면 거부한다. 루트 요소 이후의 본문(CDATA) 단어는 검사하지 않는다."""
    with open(p, "rb") as fo:
        head = fo.read(PRESCAN_BYTES)
    text = head.decode("utf-8", errors="replace")
    if "<!ENTITY" in text.upper():
        raise ImportRejected(ENTITY_REJECT)
    start = text.find("<!DOCTYPE")
    if start < 0:
        return
    bracket = text.find("[", start)
    close = text.find(">", start)
    if bracket >= 0 and (close < 0 or bracket < close):
        end = text.find("]>", bracket)
        region = text[start:] if end < 0 else text[start:end + 2]
    else:
        region = text[start:] if close < 0 else text[start:close + 1]
    if re.search(r"\b(SYSTEM|PUBLIC)\b", region):
        raise ImportRejected(ENTITY_REJECT)


def _iter_xml_events(p: Path) -> Iterator[tuple[str, Any]]:
    """expat 스트리밍 파서 → ('start'|'end', Element) 이벤트 (64 KiB 단위 입력).

    엔티티 선언(일반·매개변수·외부·NDATA), 외부 엔티티 참조, SYSTEM/PUBLIC 외부 DTD 는 파서 처리기에서 ImportRejected 로 거부한다.
    문자 인코딩(XML 선언·BOM, UTF-16 포함)과 선언 위치(앞부분 여백·주석 길이)에 상관없이 적용된다 (앞부분 텍스트 사전 검사의 보완)."""
    import xml.etree.ElementTree as ET
    import xml.parsers.expat as expat

    builder = ET.TreeBuilder()
    pending: list[tuple[str, Any]] = []
    parser = expat.ParserCreate()
    parser.buffer_text = True

    def reject(*_args: Any) -> int:
        raise ImportRejected(ENTITY_REJECT)

    def doctype(_name: str, system_id: str | None, public_id: str | None, _internal: int) -> None:
        if system_id or public_id:
            reject()

    def start(tag: str, attrs: dict[str, str]) -> None:
        pending.append(("start", builder.start(tag, attrs)))

    def end(tag: str) -> None:
        pending.append(("end", builder.end(tag)))

    parser.EntityDeclHandler = reject
    parser.UnparsedEntityDeclHandler = reject
    parser.ExternalEntityRefHandler = reject
    parser.StartDoctypeDeclHandler = doctype
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = builder.data
    with open(p, "rb") as fo:
        while True:
            chunk = fo.read(XML_CHUNK_BYTES)
            parser.Parse(chunk, not chunk)
            if pending:
                yield from pending
                pending.clear()
            if not chunk:
                return


def iter_burp_xml(path: str | Path) -> Iterator[dict[str, Any]]:
    """Burp 'Save items' XML → 정규화 플로우 사전 (expat 스트리밍, 엔티티 선언 거부).

    item 하나의 변환 실패는 무효 표지로 넘기고 계속 읽으며, XML 문법 오류(잘린 파일 등)는 그 지점까지의 항목을 남기고 무효 표지 1건으로
    끝낸다. 엔티티 선언은 ImportRejected (가져오기 거부)."""
    import xml.parsers.expat as expat

    p = Path(path)
    _prescan_xml(p)
    burp_version: str | None = None
    index = 0
    try:
        for event, elem in _iter_xml_events(p):
            if event == "start" and elem.tag == "items":
                burp_version = elem.get("burpVersion") or None
                continue
            if event != "end" or elem.tag != "item":
                continue
            try:
                fd = _burp_item_to_flow(elem, index, burp_version, str(p))
            except Exception as e:  # noqa: BLE001 - item 하나의 해석 실패가 나머지 item 을 막지 않게
                fd = invalid_entry(index, e)
            index += 1
            elem.clear()
            if fd is not None:
                yield fd
    except expat.ExpatError as e:
        yield invalid_entry(index, f"XML 문법 오류 ({e})")


def _burp_item_to_flow(elem: Any, index: int, burp_version: str | None, file: str) -> dict[str, Any] | None:
    def text_of(tag: str) -> str:
        node = elem.find(tag)
        return (node.text or "") if node is not None else ""

    def raw_of(tag: str) -> bytes:
        node = elem.find(tag)
        if node is None or not (node.text or "").strip():
            return b""
        content = node.text or ""
        if str(node.get("base64") or "false").lower() == "true":
            return _b64(content)
        return content.encode("utf-8", "surrogateescape")

    request_raw = raw_of("request")
    if not request_raw:
        return None
    protocol = (text_of("protocol") or "http").strip().lower()
    scheme = "https" if protocol == "https" else "http"
    host_node = elem.find("host")
    host = (host_node.text or "").strip() if host_node is not None else ""
    ip = (host_node.get("ip") or None) if host_node is not None else None
    port = _int(text_of("port")) or (443 if scheme == "https" else 80)
    url = text_of("url").strip() or None
    parsed_req = parse_raw_http_message(request_raw, is_request=True)
    start_version = parsed_req.get("http_version") or ""
    request = _request_from_raw(parsed_req, scheme=scheme, host=host, port=port, url=url)
    request["http_version"] = BURP_TEXT_VERSION
    response_raw = raw_of("response")
    response = None
    if response_raw:
        parsed_resp = parse_raw_http_message(response_raw, is_request=False)
        response = _response_from_raw(parsed_resp)
        response["http_version"] = BURP_TEXT_VERSION
    time_raw = text_of("time").strip()
    ts, approx = parse_java_date(time_raw)
    if ts is None:
        ts = 0.0
        approx = True
    extra: dict[str, Any] = {"time_raw": time_raw, "ts_approx": approx, "start_line_version": start_version}
    comment = text_of("comment").strip()
    if comment:
        extra["comment"] = comment[:200]
    mimetype = text_of("mimetype").strip()
    if mimetype:
        extra["mimetype"] = mimetype
    source = _source("burp", "burp_xml", version=burp_version, file=file, index=index, extra=extra)
    return {"kind": "http", "source": source, "ts": ts, "ts_end": None, "client": _client(tls=scheme == "https", sni=host if scheme == "https" else None),
            "server": _server(host, port, ip=ip), "request": request, "response": response, "error": None, "websocket": None, "session": None}


# ---------------------------------------------------------------------------- Burp 프로젝트 로그 (실험)

def _parse_clock(text: str) -> tuple[int, int, int] | None:
    m = re.match(r"^(\d{1,2}):(\d{2}):(\d{2})(?:\s*([AP]M))?$", text.strip(), re.I)
    if not m:
        return None
    h, mi, s = int(m.group(1)), int(m.group(2)), int(m.group(3))
    ampm = (m.group(4) or "").upper()
    if ampm == "PM" and h < 12:
        h += 12
    elif ampm == "AM" and h == 12:
        h = 0
    return h, mi, s


def _burp_log_blocks(data: bytes, base_offset: int = 0, *, complete_only: bool = False) -> list[dict[str, Any]]:
    """바이트 → [{header: dict|None, message: bytes, offset_end: int}] (구분선 ={10,} 기준). complete_only 면 끝 구분선 없는 마지막 메시지는 버린다."""
    seps = list(BURP_SEP_RX.finditer(data))
    segments: list[tuple[bytes, int]] = []           # (segment bytes, absolute offset after the terminating separator line)
    pos = 0
    for m in seps:
        seg = data[pos:m.start()]
        end = m.end()
        if data[end:end + 1] == b"\n":
            end += 1
        segments.append((seg, base_offset + end))
        pos = end
    tail = data[pos:]
    if tail.strip() and not complete_only:
        segments.append((tail, base_offset + len(data)))
    blocks: list[dict[str, Any]] = []
    header: dict[str, Any] | None = None
    for seg, offset_end in segments:
        text = seg.strip(b"\r\n")
        if not text:
            continue
        line = text.decode("utf-8", errors="replace").strip()
        hm = BURP_HEADER_RX.match(line) if "\n" not in line else None
        if hm:
            header = hm.groupdict()
            continue
        blocks.append({"header": header, "message": seg.strip(b"\r\n") + b"\r\n", "offset_end": offset_end})
        header = None
    return blocks


def _assign_dates(blocks: list[dict[str, Any]], mtime: float) -> list[float | None]:
    """시각만 있는 머리글에 파일 mtime 기준 날짜를 부여한다 (뒤에서 앞으로 걸으며 시각이 뒤집히면 하루 앞당긴다)."""
    out: list[float | None] = [None] * len(blocks)
    base = datetime.fromtimestamp(mtime).astimezone()
    day = base.replace(hour=0, minute=0, second=0, microsecond=0)
    prev_clock: tuple[int, int, int] | None = None
    for i in range(len(blocks) - 1, -1, -1):
        header = blocks[i].get("header")
        clock = _parse_clock(header["time"]) if header else None
        if clock is None:
            continue
        if prev_clock is None:
            if (clock[0], clock[1], clock[2]) > (base.hour, base.minute, base.second):
                day -= timedelta(days=1)
        elif clock > prev_clock:
            day -= timedelta(days=1)
        out[i] = (day + timedelta(hours=clock[0], minutes=clock[1], seconds=clock[2])).timestamp()
        prev_clock = clock
    return out


def iter_burp_log(path: str | Path, responses: str | Path | None = None, *, offset: int = 0, complete_only: bool = False,
                  start_index: int = 0, require_response: bool = False) -> Iterator[dict[str, Any]]:
    """Burp 프로젝트 로그(요청 파일, 선택 응답 파일) → 정규화 플로우 사전. 실험 형식: source.extra.experimental=True.

    tail 모드: offset(바이트)부터 읽고 각 플로우의 source.extra.offset_end·request_index 로 이어 읽기 위치를 남긴다. 응답은 요청 순번
    (start_index + i)과 같은 순번의 응답 블록으로 짝짓는다. require_response 이면 응답 블록이 아직 없는 요청에서 멈춘다(응답 파일이
    늦게 기록되는 경우).
    """
    p = Path(path)
    data = p.read_bytes()
    blocks = _burp_log_blocks(data[offset:], offset, complete_only=complete_only)
    mtime = p.stat().st_mtime
    dates = _assign_dates(blocks, mtime)
    resp_blocks: list[dict[str, Any]] = []
    if responses:
        rp = Path(responses)
        if rp.is_file():
            resp_blocks = [b for b in _burp_log_blocks(rp.read_bytes(), complete_only=complete_only)
                           if b["message"].lstrip().upper().startswith(b"HTTP/")]
    request_index = int(start_index)
    for index, block in enumerate(blocks):
        header = block.get("header") or {}
        message = block["message"]
        if not re.match(rb"^[A-Z]{3,10} \S+ HTTP/", message.lstrip()):
            continue
        if require_response and request_index >= len(resp_blocks):
            return
        try:
            scheme = str(header.get("scheme") or "http").lower()
            parsed_req = parse_raw_http_message(message, is_request=True)
            host = str(header.get("host") or "")
            port = _int(header.get("port")) or (443 if scheme == "https" else 80)
            request = _request_from_raw(parsed_req, scheme=scheme, host=host, port=port)
            request["http_version"] = BURP_TEXT_VERSION
            response = None
            if request_index < len(resp_blocks):
                parsed_resp = parse_raw_http_message(resp_blocks[request_index]["message"], is_request=False)
                response = _response_from_raw(parsed_resp)
                response["http_version"] = BURP_TEXT_VERSION
        except Exception as e:  # noqa: BLE001 - 블록 하나의 해석 실패는 무효 표지로 넘기고 다음 블록을 계속 읽는다
            fd_invalid = invalid_entry(request_index, e)
            fd_invalid["source"] = {"extra": {"offset_end": block["offset_end"], "request_index": request_index + 1}}
            request_index += 1
            yield fd_invalid
            continue
        ts = dates[index] if dates[index] is not None else mtime
        extra = {"experimental": True, "ts_approx": True, "time_raw": header.get("time"), "offset_end": block["offset_end"],
                 "request_index": request_index + 1, "start_line_version": parsed_req.get("http_version") or ""}
        source = _source("burp", "burp_log", file=str(p), index=request_index, extra=extra)
        request_index += 1
        yield {"kind": "http", "source": source, "ts": ts, "ts_end": None, "client": _client(tls=scheme == "https", sni=host if scheme == "https" else None),
               "server": _server(host, port, ip=str(header.get("ip") or "") or None), "request": request, "response": response, "error": None,
               "websocket": None, "session": None}


# ---------------------------------------------------------------------------- Caido

def _caido_flow(entry: dict[str, Any], index: int, file: str, *, kind: str) -> dict[str, Any] | None:
    raw = entry.get("raw")
    if not raw:
        return None
    request_raw = _b64(str(raw))
    if not request_raw:
        return None
    is_tls = str(entry.get("is_tls")).strip().lower() in ("true", "1", "yes")
    scheme = "https" if is_tls else "http"
    host = str(entry.get("host") or "")
    port = _int(entry.get("port")) or (443 if is_tls else 80)
    parsed_req = parse_raw_http_message(request_raw, is_request=True)
    request = _request_from_raw(parsed_req, scheme=scheme, host=host, port=port)
    created = _float(entry.get("created_at"))
    ts = created / 1000.0 if created and created > 1e11 else (created or 0.0)
    if ts == 0.0:
        ts = parse_iso(str(entry.get("created_at") or "")) or 0.0
    response = None
    resp = entry.get("response") if isinstance(entry.get("response"), dict) else None
    resp_raw_text = (resp.get("raw") if resp else None) or entry.get("response_raw")
    if resp_raw_text:
        resp_raw = _b64(str(resp_raw_text))
        if resp_raw:
            response = _response_from_raw(parse_raw_http_message(resp_raw, is_request=False))
    ts_end = None
    resp_created = _float((resp or {}).get("created_at") or entry.get("response_created_at"))
    if resp_created:
        ts_end = resp_created / 1000.0 if resp_created > 1e11 else resp_created
    extra = {k: entry.get(k) for k in ("source", "alteration", "edited") if entry.get(k) not in (None, "")}
    extra["id"] = entry.get("id")
    source = _source("caido", kind, file=file, index=entry.get("id") if entry.get("id") not in (None, "") else index, extra=extra)
    return {"kind": "http", "source": source, "ts": ts, "ts_end": ts_end, "client": _client(tls=is_tls, sni=host if is_tls else None),
            "server": _server(host, port), "request": request, "response": response, "error": None, "websocket": None, "session": None}


def iter_caido_json(path: str | Path, *, max_mb: int = 64) -> Iterator[dict[str, Any]]:
    """Caido JSON 내보내기(요청 객체 배열) → 정규화 플로우 사전 (created_at 순)."""
    p = Path(path)
    _check_size(p, max_mb)
    try:
        data = json.loads(p.read_bytes().decode("utf-8-sig", errors="replace"))
    except ValueError as e:
        raise ImportRejected(f"Caido JSON 해석 실패: {p.name} ({e})") from e
    if isinstance(data, dict):
        data = data.get("requests") or data.get("items") or data.get("data") or []
    if not isinstance(data, list):
        raise ImportRejected(f"Caido JSON 형식 아님: {p.name}")
    entries = [(i, e) for i, e in enumerate(data) if isinstance(e, dict)]
    entries.sort(key=lambda ie: (_created_key(ie[1]), ie[0]))
    for index, entry in entries:
        try:
            fd = _caido_flow(entry, index, str(p), kind="caido_json")
        except Exception as e:  # noqa: BLE001 - 항목 하나의 해석 실패는 무효 표지로 넘기고 계속 읽는다
            yield invalid_entry(index, e)
            continue
        if fd is not None:
            yield fd


def _created_key(entry: dict[str, Any]) -> float:
    try:
        return _float(entry.get("created_at")) or 0.0
    except Exception:  # noqa: BLE001
        return 0.0


CSV_FIELD_LIMIT_CAP = 2 ** 31 - 1          # csv.field_size_limit 는 C long (Windows 32비트) 범위 안에서만 설정 가능


def iter_caido_csv(path: str | Path, *, max_mb: int = 64) -> Iterator[dict[str, Any]]:
    """Caido CSV 내보내기 → 정규화 플로우 사전 (헤더 행을 동적으로 읽는다, created_at 순).

    파일 크기 상한(traffic.import_max_mb) 안에서 필드 길이 상한을 파일 상한까지 올린다 (기본 128 KiB 상한은 base64 응답 열 약 96 KB 에서
    전체 가져오기를 실패시킨다). 행 하나의 형식 오류·변환 실패는 무효 표지로 넘기고 다음 행을 계속 읽는다."""
    p = Path(path)
    _check_size(p, max_mb)
    wanted = min(CSV_FIELD_LIMIT_CAP, max(int(max_mb or 64), 1) * 1024 * 1024)
    if csv.field_size_limit() < wanted:
        csv.field_size_limit(wanted)
    rows: list[tuple[int, dict[str, Any]]] = []
    bad: list[dict[str, Any]] = []
    with open(p, "r", encoding="utf-8-sig", errors="replace", newline="") as fo:
        reader = csv.DictReader(fo)
        index = 0
        while True:
            try:
                row = next(reader)
            except StopIteration:
                break
            except csv.Error as e:
                bad.append(invalid_entry(index, e))
                index += 1
                continue
            rows.append((index, {str(k).strip(): v for k, v in row.items() if k is not None}))
            index += 1
    yield from bad
    rows.sort(key=lambda ir: (_created_key(ir[1]), ir[0]))
    for index, row in rows:
        try:
            fd = _caido_flow(row, index, str(p), kind="caido_csv")
        except Exception as e:  # noqa: BLE001
            yield invalid_entry(index, e)
            continue
        if fd is not None:
            yield fd


# ---------------------------------------------------------------------------- .mitm (mitmproxy.io, 지연 import)

def _mitm_conn(conn: Any) -> dict[str, Any]:
    if conn is None:
        return {}
    alpn = getattr(conn, "alpn", None)
    out: dict[str, Any] = {
        "peername": list(conn.peername) if getattr(conn, "peername", None) else None,
        "sockname": list(conn.sockname) if getattr(conn, "sockname", None) else None,
        "tls": bool(getattr(conn, "tls", False)), "tls_version": getattr(conn, "tls_version", None), "cipher": getattr(conn, "cipher", None),
        "sni": getattr(conn, "sni", None), "alpn": alpn.decode("ascii", "replace") if isinstance(alpn, bytes) else alpn,
        "error": getattr(conn, "error", None),
    }
    address = getattr(conn, "address", None)
    if address:
        out["address"] = list(address)
    certs = getattr(conn, "certificate_list", None)
    if certs:
        leaf = certs[0]
        info: dict[str, Any] = {}
        for name in ("cn", "subject", "issuer"):
            try:
                value = getattr(leaf, name)
                info[name] = value if isinstance(value, str) else str(value)
            except Exception:  # noqa: BLE001
                continue
        try:
            info["fingerprint_sha256"] = leaf.fingerprint().hex()
        except Exception:  # noqa: BLE001
            pass
        out["leaf_cert"] = info
    return out


def _mitm_body(msg: Any) -> dict[str, Any]:
    """mitmproxy 메시지 본문 → 서술자. msg.content(상한 없는 전체 해제) 대신 raw_content 를 MAX_DECODED_BODY 까지만 해제한다."""
    raw = getattr(msg, "raw_content", None)
    if raw is None:
        return {"present": False, "streamed": True, "size": None}
    headers = getattr(msg, "headers", None)
    ct = headers.get("content-type", "") if headers is not None else ""
    ce = headers.get("content-encoding", "") if headers is not None else ""
    content, decoded, complete = inflate_body(bytes(raw), ce, extra_codecs=True)
    if decoded and not complete:
        return body_descriptor(content, ct, decoded=True, truncated=True, sha256=hashlib.sha256(bytes(raw)).hexdigest())
    return body_descriptor(content, ct, decoded=decoded)


def _tls_record(data: Any) -> bool:
    """TLS 핸드셰이크 레코드 머리(0x16 0x03 0x00..0x04)로 시작하는지: TLS 통과(ignore_hosts) TCP 플로우 판별."""
    head = bytes(data or b"")[:3]
    return len(head) == 3 and head[0] == 0x16 and head[1] == 0x03 and head[2] <= 0x04


def mitm_flow_event(flow: Any, index: int) -> dict[str, Any] | None:
    """mitmproxy Flow 객체 → xraygun.flow/1 이벤트 사전 (애드온과 같은 정규화). http/tcp 만, 나머지는 None."""
    ftype = getattr(flow, "type", "")
    client = _mitm_conn(getattr(flow, "client_conn", None))
    server = _mitm_conn(getattr(flow, "server_conn", None))
    error = getattr(flow, "error", None)
    if ftype == "http":
        req = flow.request
        evt: dict[str, Any] = {
            "schema": "xraygun.flow/1", "event": "response" if flow.response is not None or error is None else "error", "session": None,
            "source": {"tool": "mitmproxy", "version": None}, "flow_id": flow.id, "flow_type": "http", "timestamp_created": flow.timestamp_created,
            "client": client, "server": server,
            "request": {"method": req.method, "scheme": req.scheme, "host": req.host, "pretty_host": req.pretty_host, "port": req.port,
                        "path": req.path, "url": req.url, "pretty_url": req.pretty_url, "http_version": req.http_version,
                        "headers": [[k, v] for k, v in req.headers.items(multi=True)],
                        "query": [[k, v] for k, v in req.query.items(multi=True)], "timestamp_start": req.timestamp_start,
                        "timestamp_end": req.timestamp_end, "body": _mitm_body(req)},
            "response": None, "error": None, "websocket": None,
        }
        if flow.response is not None:
            resp = flow.response
            evt["response"] = {"status_code": resp.status_code, "reason": resp.reason, "http_version": resp.http_version,
                               "headers": [[k, v] for k, v in resp.headers.items(multi=True)], "timestamp_start": resp.timestamp_start,
                               "timestamp_end": resp.timestamp_end, "body": _mitm_body(resp)}
        if error is not None:
            evt["error"] = {"msg": error.msg, "timestamp": error.timestamp}
        ws = getattr(flow, "websocket", None)
        if ws is not None:
            samples = []
            for m in list(ws.messages)[:10]:
                samples.append({"from_client": m.from_client, "text": m.text if m.is_text else base64.b64encode(m.content).decode("ascii"),
                                "size": len(m.content), "encoding": "utf-8" if m.is_text else "base64"})
            evt["websocket"] = {"messages": len(ws.messages), "closed_by_client": ws.closed_by_client, "close_code": ws.close_code,
                                "close_reason": ws.close_reason, "samples": samples}
        return evt
    if ftype == "tcp":
        messages = list(getattr(flow, "messages", []) or [])
        first_client = next((m for m in messages if getattr(m, "from_client", False)), None)
        evt = {"schema": "xraygun.flow/1", "event": "tcp_error" if error is not None else "tcp_end", "session": None,
               "source": {"tool": "mitmproxy", "version": None}, "flow_id": flow.id, "flow_type": "tcp", "timestamp": flow.timestamp_created,
               "client": client, "server": server, "messages": len(messages),
               "bytes_client": sum(len(m.content) for m in messages if getattr(m, "from_client", False)),
               "bytes_server": sum(len(m.content) for m in messages if not getattr(m, "from_client", False))}
        if first_client is not None and _tls_record(getattr(first_client, "content", b"")):
            evt["payload_tls"] = True
        if error is not None:
            evt["error"] = {"msg": error.msg, "timestamp": error.timestamp}
        return evt
    return None


def iter_mitm(path: str | Path, *, offset: int = 0) -> Iterator[dict[str, Any]]:
    """mitmproxy 플로우 파일(.mitm, HAR 자동 감지 포함) → 정규화 플로우 사전. mitmproxy 미설치 시 ImportUnavailable.

    offset(바이트)부터 읽어 감시 디렉터리의 자라는 -w 파일을 이어 읽는다 (tnetstring 레코드 경계). 각 플로우의
    source.extra.offset_end 에 레코드 끝 위치를 남긴다.
    """
    try:
        from mitmproxy import io as mitm_io  # type: ignore[import-not-found]
    except ImportError as e:
        raise ImportUnavailable(MITM_MISSING) from e
    p = Path(path)
    with open(p, "rb") as fo:
        if offset:
            fo.seek(int(offset))
        index = -1
        stream = mitm_io.FlowReader(fo).stream()
        while True:
            try:
                flow = next(stream)
            except StopIteration:
                break
            except Exception as e:  # noqa: BLE001 - FlowReadException(손상·잘린 레코드): 그 지점까지만 가져온다
                yield invalid_entry(index + 1, e)
                break
            index += 1
            try:
                evt = mitm_flow_event(flow, index)
                fd = normalize_event(evt) if evt is not None else None
            except Exception as e:  # noqa: BLE001 - 플로우 하나의 변환 실패는 무효 표지로 넘기고 계속 읽는다
                yield invalid_entry(index, e)
                continue
            if fd is None:
                continue
            source_extra = dict(fd["source"].get("extra") or {})
            source_extra["offset_end"] = fo.tell()
            fd["source"] = dict(fd["source"], kind="mitm", file=str(p), index=index, extra=source_extra)
            ws = fd.get("websocket")
            ws_raw = evt.get("websocket")
            if ws is not None and isinstance(ws_raw, dict) and ws_raw.get("samples"):
                ws["samples"] = list(ws_raw["samples"])
            yield fd


# ---------------------------------------------------------------------------- 디스패치

def iter_import(path: str | Path, kind: str, *, max_mb: int = 64, responses: str | Path | None = None, offset: int = 0,
                complete_only: bool = False, start_index: int = 0, require_response: bool = False) -> Iterator[dict[str, Any]]:
    """kind 별 파서 디스패치 (IMPORT_KINDS). offset/complete_only/start_index/require_response 는 감시 디렉터리 tail 모드용.

    모든 항목은 sanitize_tree 를 거친다 (HAR·Caido JSON 의 "\\udcXX" 이스케이프, 경로 문자열의 surrogateescape 잔재)."""
    raw = _iter_import_raw(path, kind, max_mb=max_mb, responses=responses, offset=offset, complete_only=complete_only,
                           start_index=start_index, require_response=require_response)
    return (sanitize_tree(fd) for fd in raw)


def _iter_import_raw(path: str | Path, kind: str, *, max_mb: int = 64, responses: str | Path | None = None, offset: int = 0,
                     complete_only: bool = False, start_index: int = 0, require_response: bool = False) -> Iterator[dict[str, Any]]:
    if kind == "har":
        return iter_har(path, max_mb=max_mb)
    if kind == "burp_xml":
        return iter_burp_xml(path)
    if kind == "burp_log":
        return iter_burp_log(path, responses, offset=offset, complete_only=complete_only, start_index=start_index,
                             require_response=require_response)
    if kind == "caido_json":
        return iter_caido_json(path, max_mb=max_mb)
    if kind == "caido_csv":
        return iter_caido_csv(path, max_mb=max_mb)
    if kind == "mitm":
        return iter_mitm(path, offset=offset)
    raise ValueError(UNKNOWN_FORMAT.format(path=kind))


__all__ = ["IMPORT_KINDS", "IMPORT_TIMEOUT_S", "IMPORT_PATTERNS", "EVENT_NAMES", "HTTP_FLOW_EVENTS", "MITM_MISSING", "ENTITY_REJECT",
           "TOO_LARGE", "UNKNOWN_FORMAT", "BURP_LOG_NOTE", "BURP_XML_HTTP2_NOTE", "BURP_TEXT_VERSION", "ImportTooLarge", "ImportUnavailable",
           "ImportRejected", "MAX_DECODED_BODY", "INVALID_KEY", "invalid_entry", "is_invalid_entry", "inflate_body",
           "normalize_http_version", "body_descriptor", "detect_kind", "parse_raw_http_message", "event_flow_id", "envelope_error",
           "sanitize_text", "sanitize_tree",
           "normalize_event", "har_entry_to_flow", "iter_har", "parse_java_date", "iter_burp_xml", "iter_burp_log", "iter_caido_json",
           "iter_caido_csv", "mitm_flow_event", "iter_mitm", "iter_import"]
