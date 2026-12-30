"""net.tls_scan 회귀 테스트 (NET-01/NET-02/REQ-10/UI-06): 3상태 프로브, 미확인 호스트의 review 강등, CONNECT 프록시,
표현 규칙(픽토그램 금지, '관찰 → 영향' 형식). 외부 네트워크 없이 로컬 소켓 서버로 검증한다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import re
import shutil
import socket
import ssl
import subprocess
import threading

import pytest

from xraygun.checks import CheckContext, get_check
from xraygun.checks import network as net
from xraygun.models import CheckItem, Target

EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿⭐⭕‼⁉™ℹ↔-↪⌚-⏿▪-◾]")
OPENSSL = shutil.which("openssl")


def make_ctx(hosts: list[str]) -> CheckContext:
    return CheckContext(target=Target(platform="android", api_hosts=hosts), item=CheckItem(id="NET-01", group="NETWORK", title="TLS"), state={})


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def assert_wording(result) -> None:
    text = result.summary + "\n" + "\n".join(result.evidence)
    assert not EMOJI.search(text), text
    assert "!" not in result.summary and not re.search(r"(합니다|습니다|세요)", text), text
    if result.status in ("pass", "fail", "review"):
        assert "→" in result.summary, result.summary


class LocalServer(threading.Thread):
    """스레드 TCP 서버. handler(conn) 를 접속마다 호출한다."""

    def __init__(self, handler):
        super().__init__(daemon=True)
        self.handler = handler
        self.port = free_port()
        self._stop_event = threading.Event()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", self.port))
        self.sock.listen(16)
        self.sock.settimeout(0.1)

    def run(self):
        while not self._stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            try:
                conn.settimeout(3)
                self.handler(conn)
            except Exception:  # noqa: BLE001
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
        self.sock.close()

    def stop(self):
        self._stop_event.set()
        self.join(timeout=3)


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    if not OPENSSL:
        pytest.skip("openssl 명령 없음")
    d = tmp_path_factory.mktemp("certs")
    out = {}
    for name, cn, san in (("good", "localhost", "DNS:localhost,IP:127.0.0.1"), ("other", "other.example", "DNS:other.example")):
        key, cert = d / f"{name}.key", d / f"{name}.pem"
        subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
                        "-days", "365", "-subj", f"/CN={cn}/O=xraygun-test", "-addext", f"subjectAltName={san}"],
                       check=True, capture_output=True)
        out[name] = (cert, key)
    return out


def tls12_server(certs, which: str = "good") -> LocalServer:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    cert, key = certs[which]
    ctx.load_cert_chain(str(cert), str(key))

    def handler(conn):
        with ctx.wrap_socket(conn, server_side=True) as ss:
            ss.recv(1)

    srv = LocalServer(handler)
    srv.start()
    return srv


@pytest.fixture
def trust_local_certs(certs, monkeypatch):
    orig = ssl.create_default_context

    def trusting(*a, **k):
        c = orig(*a, **k)
        c.load_verify_locations(str(certs["good"][0]))
        c.load_verify_locations(str(certs["other"][0]))
        return c

    monkeypatch.setattr(ssl, "create_default_context", trusting)


@pytest.fixture(autouse=True)
def no_proxy_env(monkeypatch):
    for var in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(var, raising=False)


# ---------------------------------------------------------------------------- probe_version 3상태

def test_probe_rejected_by_tls12_only_server(certs):
    srv = tls12_server(certs)
    try:
        for _, ver in net.LEGACY:
            state, msg = net.probe_version("127.0.0.1", srv.port, ver, timeout=3)
            assert state == net.REJECTED and "거부" in msg, (state, msg)
    finally:
        srv.stop()


def test_probe_untested_on_connection_failure_and_non_tls_reply():
    state, msg = net.probe_version("127.0.0.1", free_port(), ssl.TLSVersion.TLSv1, timeout=2)
    assert state == net.UNTESTED and "연결 실패" in msg and "미확인" in msg

    def http_handler(conn):
        conn.recv(4096)
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")

    srv = LocalServer(http_handler)
    srv.start()
    try:
        state, msg = net.probe_version("127.0.0.1", srv.port, ssl.TLSVersion.TLSv1, timeout=3)
        assert state == net.UNTESTED and "WRONG_VERSION_NUMBER" in msg
    finally:
        srv.stop()


def test_probe_counts_handshake_abort_as_rejected():
    srv = LocalServer(lambda conn: None)       # 핸드셰이크 중 즉시 종료
    srv.start()
    try:
        state, msg = net.probe_version("127.0.0.1", srv.port, ssl.TLSVersion.TLSv1, timeout=3)
        assert state == net.REJECTED and "거부로 판단" in msg
    finally:
        srv.stop()


def test_probe_client_side_setup_failure_is_untested(monkeypatch):
    def broken_minimum_version(self, value):
        raise ValueError("Unsupported protocol version 0x301")

    monkeypatch.setattr(ssl.SSLContext, "minimum_version", property(lambda self: None, broken_minimum_version))
    state, msg = net.probe_version("127.0.0.1", 443, ssl.TLSVersion.TLSv1)
    assert state == net.UNTESTED and "TLSv1.0" in msg and "미확인" in msg


# ---------------------------------------------------------------------------- tls_scan 집계

def test_scan_passes_only_when_every_host_rejects_legacy_tls(certs, trust_local_certs):
    srv = tls12_server(certs)
    try:
        res = get_check("net.tls_scan").fn(make_ctx([f"localhost:{srv.port}"]), {"timeout": 3})
        assert res.status == "pass", (res.summary, res.evidence)
        assert_wording(res)
        assert "발급자=xraygun-test" in res.evidence[0] and "CN=localhost" in res.evidence[0]
        assert res.data["bad"] == 0 and res.data["untested"] == 0
        # 한 호스트라도 미확인이면 양호로 판정하지 않는다 (REQ-10)
        closed = free_port()
        res = get_check("net.tls_scan").fn(make_ctx([f"localhost:{srv.port}", f"127.0.0.1:{closed}"]), {"timeout": 2})
        assert res.status == "review", res.summary
        assert_wording(res)
        assert "미확인" in res.summary and res.data["connect_fail"] == 1 and res.data["untested"] == 2
        assert any("Connection refused" in e and "미확인" in e for e in res.evidence)
    finally:
        srv.stop()


def test_scan_all_hosts_unreachable_is_review():
    res = get_check("net.tls_scan").fn(make_ctx([f"127.0.0.1:{free_port()}"]), {"timeout": 2})
    assert res.status == "review" and "모두 연결 실패" in res.summary
    assert_wording(res)


def test_scan_hostname_mismatch_is_review_with_interception_hint(certs, trust_local_certs):
    srv = tls12_server(certs, "other")          # 인증서 CN=other.example, 접속 호스트명 localhost
    try:
        res = get_check("net.tls_scan").fn(make_ctx([f"localhost:{srv.port}"]), {"timeout": 3})
        assert res.status == "review", (res.summary, res.evidence)
        assert_wording(res)
        assert res.data["unverified"] == 1 and any("인증서 검증 실패" in e and "가로채기" in e for e in res.evidence)
    finally:
        srv.stop()


def test_scan_fails_on_legacy_acceptance_and_only_notes_an_expiring_cert(monkeypatch):
    """만료가 가까운 인증서는 취약 근거가 아니다. 서버가 직접 수락한 이전 버전은 취약이고 프록시를 거친 수락은 확인필요이다."""
    info = {"via": None}
    monkeypatch.setattr(net, "cert_info", lambda host, port, timeout=5.0: {
        "version": "TLSv1.2", "cipher": "ECDHE-RSA-AES128-GCM-SHA256", "subject": host, "issuer": "Example CA",
        "san": [host], "not_after": "Dec  1 00:00:00 2030 GMT", "days_left": 12, **info})
    monkeypatch.setattr(net, "proxy_for", lambda host: None)
    monkeypatch.setattr(net, "probe_version", lambda host, port, ver, timeout=5.0: (net.REJECTED, "서버 거부 (TLSV1_ALERT_PROTOCOL_VERSION)"))
    res = get_check("net.tls_scan").fn(make_ctx(["api.example.com"]), {})
    assert res.status == "pass" and res.data["bad"] == 0, res.summary
    assert_wording(res)
    assert any("인증서 만료 12일 전" in e and "→" in e for e in res.evidence)
    monkeypatch.setattr(net, "probe_version", lambda host, port, ver, timeout=5.0: (net.ACCEPTED, "협상 성공 TLSv1"))
    res = get_check("net.tls_scan").fn(make_ctx(["https://api.example.com:8443/v1"]), {})
    assert res.status == "fail" and res.data["bad"] == 2 and "다운그레이드" in res.summary
    assert res.evidence[0].startswith("api.example.com:8443 ")
    info["via"] = "127.0.0.1:8080"
    res = get_check("net.tls_scan").fn(make_ctx(["api.example.com"]), {})
    assert res.status == "review" and res.data["bad"] == 0 and res.data["relayed"] == 2 and "프록시" in res.summary, res.summary
    assert_wording(res)


def test_split_host_variants():
    assert net.split_host("api.example.com") == ("api.example.com", 443)
    assert net.split_host("API.example.com:8443") == ("api.example.com", 8443)
    assert net.split_host("https://api.example.com/v1") == ("api.example.com", 443)
    assert net.split_host("http://api.example.com") == ("api.example.com", 80)
    assert net.split_host("[::1]:8443") == ("::1", 8443)


# ---------------------------------------------------------------------------- HTTPS_PROXY

def test_connect_tunnel_through_https_proxy(monkeypatch, certs, trust_local_certs):
    origin = tls12_server(certs)
    seen: list[bytes] = []

    def proxy_handler(conn):
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = conn.recv(4096)
            if not chunk:
                return
            head += chunk
        seen.append(head)
        target = head.split(b"\r\n")[0].split()[1].decode()          # CONNECT host:port
        host, port = target.rsplit(":", 1)
        if host != "localhost" or int(port) != origin.port:
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            return
        upstream = socket.create_connection(("127.0.0.1", origin.port), timeout=3)
        conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")

        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t = threading.Thread(target=pump, args=(upstream, conn), daemon=True)
        t.start()
        pump(conn, upstream)
        t.join(timeout=3)
        upstream.close()

    proxy = LocalServer(proxy_handler)
    proxy.start()
    monkeypatch.setenv("HTTPS_PROXY", f"http://user:secret@127.0.0.1:{proxy.port}")
    monkeypatch.setenv("https_proxy", f"http://user:secret@127.0.0.1:{proxy.port}")
    try:
        assert net.proxy_for("localhost") == ("127.0.0.1", proxy.port, "dXNlcjpzZWNyZXQ=")
        res = get_check("net.tls_scan").fn(make_ctx([f"localhost:{origin.port}"]), {"timeout": 3})
        assert res.status == "pass", (res.summary, res.evidence)
        assert res.evidence[0].startswith("프록시 경유 (127.0.0.1:") and res.data["proxy"] == f"127.0.0.1:{proxy.port}"
        assert seen and seen[0].startswith(f"CONNECT localhost:{origin.port} HTTP/1.1".encode())
        assert b"Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=" in seen[0]
        # 프록시가 거부하면 미확인(review)
        res = get_check("net.tls_scan").fn(make_ctx(["blocked.example:443"]), {"timeout": 3})
        assert res.status == "review" and any("프록시 CONNECT 실패" in e for e in res.evidence)
        # NO_PROXY 대상은 직접 접속
        monkeypatch.setenv("NO_PROXY", "localhost")
        monkeypatch.setenv("no_proxy", "localhost")
        assert net.proxy_for("localhost") is None
    finally:
        proxy.stop()
        origin.stop()


def test_network_module_has_no_pictographs_or_polite_endings():
    src = (ROOT / "xraygun" / "checks" / "network.py").read_text(encoding="utf-8")
    assert not EMOJI.search(src)
    assert not re.search(r"(합니다|습니다|세요)", src)
