"""네트워크(TLS) 점검.

- probe_version: 레거시 TLS 버전 협상을 3상태로 돌려준다.
  accepted(서버가 수락) / rejected(서버가 거부: protocol_version·handshake_failure 알림, 핸드셰이크 중 연결 종료) /
  untested(연결 실패, 시간 초과, 클라이언트 측 프로토콜 미지원, TLS 아닌 응답). untested 는 거부로 세지 않는다.
- HTTPS_PROXY(https_proxy) 환경 변수가 있으면 CONNECT 터널로 접속한다 (NO_PROXY 준수). 프록시 경유 사실을 증적에 남긴다.
  프록시를 거친 연결에서 레거시 버전이 협상되면 수락한 쪽이 서버인지 프록시인지 모르므로 review 이다.
- 인증서 검증 실패(호스트명 불일치·비신뢰 발급자)는 TLS 가로채기 프록시 가능성으로 review 처리한다.
- 만료가 가까운 인증서는 아직 유효하므로 판정에 넣지 않고 증적에만 적는다.
"""
from __future__ import annotations

import base64
import socket
import ssl
import warnings
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit
from urllib.request import getproxies, proxy_bypass

from .base import CheckContext, failed, passed, register, review, skipped, supported

LEGACY = [("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)]
ACCEPTED, REJECTED, UNTESTED = "accepted", "rejected", "untested"
DEFAULT_TIMEOUT = 5.0
EXPIRY_WARN_DAYS = 30
# 서버의 거부가 아니라 클라이언트 측 제약 또는 TLS 가 아닌 응답을 뜻하는 OpenSSL 오류 코드
CLIENT_SIDE_REASONS = frozenset({"NO_PROTOCOLS_AVAILABLE", "UNSUPPORTED_PROTOCOL", "NO_CIPHERS_AVAILABLE",
                                 "WRONG_VERSION_NUMBER", "NO_CIPHER_MATCH", "PACKET_LENGTH_TOO_LONG",
                                 "HTTP_REQUEST", "HTTPS_PROXY_REQUEST", "UNKNOWN_PROTOCOL"})


def split_host(entry: str) -> tuple[str, int]:
    """'host', 'host:port', 'https://host:port/path' 를 (host, port) 로 정규화 (기본 443)."""
    text = str(entry).strip()
    if "://" in text:
        parts = urlsplit(text)
        try:
            port = parts.port
        except ValueError:
            port = None
        return (parts.hostname or "").lower(), port or (80 if parts.scheme == "http" else 443)
    text = text.split("/", 1)[0]
    host, port = text, 443
    if text.startswith("["):                       # [IPv6]:port
        h, _, rest = text[1:].partition("]")
        host = h
        if rest.startswith(":") and rest[1:].isdigit():
            port = int(rest[1:])
    elif text.count(":") == 1:
        h, _, p = text.partition(":")
        host = h
        if p.isdigit():
            port = int(p)
    return host.strip().lower(), port


def proxy_for(host: str) -> tuple[str, int, str | None] | None:
    """HTTPS_PROXY/https_proxy 환경 변수에 설정된 CONNECT 프록시 (호스트, 포트, Basic 인증 헤더 값). NO_PROXY 대상이면 None."""
    url = getproxies().get("https")
    if not url or proxy_bypass(host):
        return None
    parts = urlsplit(url if "://" in url else f"http://{url}")
    if not parts.hostname:
        return None
    auth = None
    if parts.username:
        auth = base64.b64encode(f"{parts.username}:{parts.password or ''}".encode()).decode("ascii")
    return parts.hostname, parts.port or (443 if parts.scheme == "https" else 80), auth


def _read_http_head(sock: socket.socket, limit: int = 16384) -> bytes:
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < limit:
        chunk = sock.recv(1024)
        if not chunk:
            break
        buf += chunk
    return buf


def open_connection(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> tuple[socket.socket, str | None]:
    """TCP 연결. HTTPS_PROXY 가 있으면 CONNECT 터널을 연다. 반환: (소켓, 경유 프록시 'host:port' 또는 None)."""
    proxy = proxy_for(host)
    if proxy is None:
        return socket.create_connection((host, port), timeout=timeout), None
    phost, pport, auth = proxy
    sock = socket.create_connection((phost, pport), timeout=timeout)
    try:
        req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
        if auth:
            req += f"Proxy-Authorization: Basic {auth}\r\n"
        sock.sendall((req + "\r\n").encode("ascii"))
        status_line = _read_http_head(sock).split(b"\r\n", 1)[0].decode("latin-1").strip()
        parts = status_line.split()
        if len(parts) < 2 or not parts[1].startswith("2"):
            raise OSError(f"프록시 CONNECT 실패 ({phost}:{pport}: {status_line[:80] or '응답 없음'})")
        return sock, f"{phost}:{pport}"
    except Exception:
        sock.close()
        raise


def probe_version(host: str, port: int, version: ssl.TLSVersion, timeout: float = DEFAULT_TIMEOUT) -> tuple[str, str]:
    """특정 TLS 버전만 제시해 협상을 시도한다. 반환: (ACCEPTED|REJECTED|UNTESTED, 설명)."""
    name = dict((v, n) for n, v in LEGACY).get(version, version.name)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)   # 레거시 버전 제시는 의도된 점검 동작
            ctx.minimum_version = version
            ctx.maximum_version = version
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ssl.SSLError, ValueError) as e:
        return UNTESTED, f"클라이언트 OpenSSL 에서 {name} 제시 불가 ({e}) → 미확인"
    try:
        sock, _ = open_connection(host, port, timeout)
    except OSError as e:
        return UNTESTED, f"연결 실패 ({e}) → 미확인"
    try:
        with sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cipher = ss.cipher()
                return ACCEPTED, f"협상 성공 {ss.version()} {cipher[0] if cipher else ''}".rstrip()
    except ssl.SSLEOFError:
        return REJECTED, "서버가 핸드셰이크 중 연결 종료 → 거부로 판단"
    except ssl.SSLError as e:
        reason = str(getattr(e, "reason", "") or "")
        if reason in CLIENT_SIDE_REASONS:
            return UNTESTED, f"협상 불가 ({reason}: 클라이언트 측 제약 또는 TLS 아닌 응답) → 미확인"
        return REJECTED, f"서버 거부 ({reason or e})"
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        return REJECTED, "서버가 핸드셰이크 중 연결 재설정 → 거부로 판단"
    except TimeoutError:
        return UNTESTED, "핸드셰이크 응답 없음 (시간 초과) → 미확인"
    except OSError as e:
        return UNTESTED, f"연결 오류 ({e}) → 미확인"


def cert_info(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> dict[str, Any]:
    """기본(시스템 신뢰 저장소) 컨텍스트로 접속해 협상 버전·암호군·인증서 정보를 얻는다. 검증 실패는 예외로 전파."""
    ctx = ssl.create_default_context()
    sock, via = open_connection(host, port, timeout)
    with sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ss:
            cert = ss.getpeercert() or {}
            exp = cert.get("notAfter")
            exp_dt = datetime.strptime(exp, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc) if exp else None
            issuer = dict(x[0] for x in cert.get("issuer", ()))
            cipher = ss.cipher()
            return {"version": ss.version(), "cipher": cipher[0] if cipher else "",
                    "subject": dict(x[0] for x in cert.get("subject", ())).get("commonName", ""),
                    "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
                    "san": [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:5],
                    "not_after": exp, "days_left": (exp_dt - datetime.now(timezone.utc)).days if exp_dt else None,
                    "via": via}


@register("net.tls_scan", "API 호스트의 레거시 TLS(1.0/1.1) 허용 및 인증서 상태")
def tls_scan(ctx: CheckContext, params: dict) -> Any:
    hosts = [str(h) for h in (params.get("hosts") or ctx.target.api_hosts or []) if str(h).strip()]
    if not hosts:
        return skipped("target.api_hosts 가 비어 있음")
    timeout = float(params.get("timeout", DEFAULT_TIMEOUT))
    ev: list[str] = []
    bad = relayed = unverified = untested = connect_fail = 0
    via_note: str | None = None
    for entry in hosts:
        host, port = split_host(entry)
        if not host:
            connect_fail += 1
            ev.append(f"{entry!r}: 호스트 형식 오류 (host 또는 host:port)")
            continue
        proxy = proxy_for(host)
        via = f"{proxy[0]}:{proxy[1]}" if proxy else None
        try:
            info = cert_info(host, port, timeout)
            via = info.get("via") or via
            ev.append(f"{host}:{port} 기본 협상 {info['version']} {info['cipher']}, CN={info['subject'] or '-'}, "
                      f"발급자={info['issuer'] or '-'}, 만료까지 {info['days_left']}일")
            if info["days_left"] is not None and info["days_left"] < EXPIRY_WARN_DAYS:
                ev.append(f"  인증서 만료 {info['days_left']}일 전 ({info['not_after']}) → 갱신 일정 확인, 취약 근거에는 넣지 않음")
        except ssl.SSLCertVerificationError as e:
            unverified += 1
            ev.append(f"{host}:{port} 인증서 검증 실패 ({getattr(e, 'verify_message', None) or e}) → 호스트명 불일치 또는 비신뢰 발급자, "
                      f"TLS 가로채기 프록시·서버 설정 확인")
        except (OSError, ssl.SSLError, ValueError) as e:
            connect_fail += 1
            ev.append(f"{host}:{port} 인증서 확인 실패 ({e})")
        for name, ver in LEGACY:
            state, msg = probe_version(host, port, ver, timeout)
            ev.append(f"  {name}: {msg}")
            if state == ACCEPTED and via:
                relayed += 1
            elif state == ACCEPTED:
                bad += 1
            elif state == UNTESTED:
                untested += 1
        via_note = via or via_note
    if via_note:
        ev.insert(0, f"프록시 경유 ({via_note}) → 프록시가 TLS 를 종단하면 결과는 프록시 설정을 반영")
    n = len(hosts)
    data = {"hosts": n, "bad": bad, "relayed": relayed, "unverified": unverified, "untested": untested, "connect_fail": connect_fail,
            "proxy": via_note}
    if bad:
        return failed(f"레거시 TLS 협상 허용 {bad}건 → 다운그레이드·중간자 공격 노출, TLS 1.2 이상 강제 필요", ev, **data)
    if relayed:
        return review(f"프록시({via_note}) 경유 연결에서 레거시 TLS 협상 성공 {relayed}건 → 서버와 프록시 중 어느 쪽이 수락했는지 서버 직접 연결로 재점검", ev, **data)
    if connect_fail == n:
        return review(f"호스트 {n}개 모두 연결 실패 → 네트워크·프록시(HTTPS_PROXY) 환경 확인 후 재점검", ev, **data)
    if connect_fail or unverified or untested:
        return review(f"호스트 {n}개 중 미확인 항목 존재 (연결 실패 {connect_fail}, 인증서 검증 실패 {unverified}, "
                      f"레거시 TLS 프로브 미확인 {untested}) → 해당 호스트 수동 확인 필요", ev, **data)
    if via_note:
        # 프록시가 TLS 를 종단하면 협상·인증서가 서버가 아니라 프록시의 것이므로 단독 근거로 쓰지 않는다
        return supported(f"호스트 {n}개 TLS 1.0/1.1 거부, 인증서 유효(프록시 {via_note} 경유) → 서버 직접 연결로 재점검하여 확정 필요", ev, **data)
    return passed(f"호스트 {n}개 TLS 1.0/1.1 거부, 인증서 유효 → 전송 계층 설정 적정", ev, **data)
