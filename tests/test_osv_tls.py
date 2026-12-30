"""OSV 조회의 서버 인증서 검증: Windows PC 에 따로 설치된 신뢰 루트를 더하되 OSV 조회에만 적용하고 검증 자체는 유지한다.

사내망의 TLS 검사 장비가 자체 루트로 서명한 인증서를 보내는 상황을 루프백 HTTPS 서버로 재현한다 (외부 네트워크 없음).
Windows 저장소는 가짜 목록으로 바꾸므로 다른 운영체제에서도 같은 시험이 실행된다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    sys.path.insert(0, str(ROOT))

import datetime
import ipaddress
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import httpx
import pytest

from xraygun.checks import CheckContext, get_check, sca
from xraygun.models import CheckItem, Target

FX = Path(__file__).resolve().parent / "fixtures" / "sca"
SERVER_AUTH, CLIENT_AUTH = ssl.Purpose.SERVER_AUTH.oid, ssl.Purpose.CLIENT_AUTH.oid
OKHTTP = sca.Component("com.squareup.okhttp3:okhttp", "3.12.0", "Maven", "x")


@pytest.fixture(autouse=True)
def plain_environment(monkeypatch):
    for name in ("SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NO_PROXY", "*")


def windows_store(monkeypatch, *rows, public: tuple = (), platform: str = "win32", error: Exception | None = None) -> list[str]:
    """Windows 인증서 저장소를 바꾸고(rows 는 ROOT, public 은 Microsoft 가 배포하는 AuthRoot), 읽은 저장소 이름을 돌려준다. sys 는 sca 에서만 바꾼다."""
    asked: list[str] = []

    def enum_certificates(store):
        asked.append(store)
        if error is not None:
            raise error
        return {"ROOT": [*rows, *public], "AuthRoot": list(public)}[store]          # ROOT 는 AuthRoot 를 포함한 목록

    monkeypatch.setattr(sca, "sys", SimpleNamespace(platform=platform))
    monkeypatch.setattr(ssl, "enum_certificates", enum_certificates, raising=False)
    return asked


# ---------------------------------------------------------------------------
# 자체 루트로 서명한 서버 (TLS 검사 장비)
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def inspection_ca(tmp_path_factory):
    """자체 루트와 그 루트가 서명한 서버 인증서 (127.0.0.1 용, 다른 이름용)."""
    x509 = pytest.importorskip("cryptography.x509", reason="cryptography 없음 (apk extra 에 포함)")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    folder, now = tmp_path_factory.mktemp("inspection"), datetime.datetime.now(datetime.timezone.utc)
    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "xraygun test inspection root")])

    def signed(subject, key, *extensions):
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(root_name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                   .not_valid_after(now + datetime.timedelta(days=2))
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False))
        for extension, critical in extensions:
            builder = builder.add_extension(extension, critical=critical)
        return builder.sign(root_key, hashes.SHA256())

    usage = {name: False for name in ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment", "key_agreement",
                                      "key_cert_sign", "crl_sign", "encipher_only", "decipher_only")}
    root = signed(root_name, root_key, (x509.BasicConstraints(ca=True, path_length=None), True),
                  (x509.KeyUsage(**{**usage, "key_cert_sign": True, "crl_sign": True}), True))
    chains = {}
    for label, name in (("server", x509.IPAddress(ipaddress.ip_address("127.0.0.1"))), ("other", x509.DNSName("other.example"))):
        key = ec.generate_private_key(ec.SECP256R1())
        leaf = signed(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)]), key, (x509.SubjectAlternativeName([name]), False),
                      (x509.BasicConstraints(ca=False, path_length=None), True))
        chains[label] = folder / f"{label}.pem"
        chains[label].write_bytes(leaf.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return SimpleNamespace(der=root.public_bytes(serialization.Encoding.DER), chains=chains)


@pytest.fixture
def osv_server(inspection_ca):
    """OSV 응답을 돌려주는 루프백 HTTPS 서버를 여는 함수. 반환: (주소, 받은 질의 목록)."""
    opened = []

    def start(chain: str = "server"):
        asked: list[dict] = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                queries = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["queries"]
                asked.extend(queries)
                body = json.dumps({"results": [{"vulns": [{"id": "GHSA-test"}]} if "okhttp" in q["package"]["name"] else {} for q in queries]}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        class Server(HTTPServer):
            def handle_error(self, request, client_address):  # 클라이언트가 인증서를 거부한 접속
                pass

        server = Server(("127.0.0.1", 0), Handler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(str(inspection_ca.chains[chain]))
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        opened.append((server, thread))
        return f"https://127.0.0.1:{server.server_port}/v1/querybatch", asked

    yield start
    for server, thread in opened:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def run_osv(url: str):
    ctx = CheckContext(target=Target(platform="android", apk=str(FX / "sample.apk")), state={},
                       item=CheckItem(id="TEST-01", group="TEST", title="테스트 항목", platform=["android"]))
    return get_check("sca.osv").fn(ctx, {"osv_url": url, "timeout": 10})


def test_root_registered_in_windows_makes_the_lookup_work(monkeypatch, inspection_ca, osv_server):
    """회귀: 루트가 Windows 에 등록돼 있어도 CERTIFICATE_VERIFY_FAILED 로 조회하지 못해 항상 확인필요였다."""
    url, asked = osv_server()
    windows_store(monkeypatch, (inspection_ca.der, "x509_asn", True))
    result = run_osv(url)
    assert result.status == "fail" and result.data["vulns"] == {"com.squareup.okhttp3:okhttp@3.12.0": ["GHSA-test"]}
    assert len(asked) == 4 and "error" not in result.data


def test_unregistered_root_is_still_rejected(monkeypatch, osv_server):
    """등록되지 않은 루트의 인증서는 계속 거부한다. 의존성 목록도 보내지 않는다."""
    url, asked = osv_server()
    windows_store(monkeypatch)
    result = run_osv(url)
    assert result.status == "review" and "CERTIFICATE_VERIFY_FAILED" in result.data["error"] and not asked


def test_host_name_is_still_checked(monkeypatch, inspection_ca, osv_server):
    """등록된 루트가 서명했어도 다른 이름의 인증서는 거부한다."""
    url, asked = osv_server("other")
    windows_store(monkeypatch, (inspection_ca.der, "x509_asn", True))
    result = run_osv(url)
    assert result.status == "review" and "CERTIFICATE_VERIFY_FAILED" in result.data["error"] and not asked


def test_other_requests_do_not_trust_the_registered_root(monkeypatch, inspection_ca, osv_server):
    """적용 범위는 OSV 조회뿐이다. 조회에 성공한 뒤에도 같은 프로세스의 다른 요청은 기본 목록으로만 검증한다."""
    url, _ = osv_server()
    windows_store(monkeypatch, (inspection_ca.der, "x509_asn", True))
    assert sca.query_osv([OKHTTP], url=url) == {OKHTTP.label: ["GHSA-test"]}
    with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
        httpx.post(url, json={"queries": []}, timeout=10)
    with httpx.Client(timeout=10) as client, pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
        client.post(url, json={"queries": []})


def test_public_root_distributed_by_microsoft_is_not_added(monkeypatch, inspection_ca, osv_server):
    """회귀: 신뢰를 거둔 공인 기관(예: WoSign)도 ROOT 목록에 남아 있어 서버 인증서의 발급자로 받아들였다."""
    url, asked = osv_server()
    windows_store(monkeypatch, public=((inspection_ca.der, "x509_asn", True),))
    result = run_osv(url)
    assert result.status == "review" and "CERTIFICATE_VERIFY_FAILED" in result.data["error"] and not asked


def test_only_the_osv_lookup_adds_windows_roots():
    package = ROOT / "xraygun"
    users = {p.relative_to(package).as_posix() for p in package.rglob("*.py")
             if any(name in p.read_text(encoding="utf-8") for name in ("enum_certificates", "osv_tls_context", "load_default_certs"))}
    assert users == {"checks/sca.py"}


# ---------------------------------------------------------------------------
# 저장소에서 고르는 인증서
# ---------------------------------------------------------------------------

class RecordingContext:
    """httpx 기본 설정을 대신해 더해진 인증서를 기록한다. b'broken' 은 OpenSSL 이 읽지 못하는 인증서."""

    def __init__(self):
        self.added: list[bytes] = []

    def load_verify_locations(self, cafile=None, capath=None, cadata=None):
        if cadata == b"broken":
            raise ssl.SSLError("not enough data")
        self.added.append(cadata)


@pytest.fixture
def recorded(monkeypatch):
    context = RecordingContext()
    monkeypatch.setattr(httpx, "create_ssl_context", lambda: context)
    return context


def test_only_roots_for_server_authentication_are_added(monkeypatch, recorded):
    """ROOT 에서 공인 루트와 서버 인증 용도가 아닌 인증서를 뺀다. 읽지 못하는 인증서가 있어도 나머지는 더한다."""
    asked = windows_store(monkeypatch, (b"any-purpose", "x509_asn", True), (b"broken", "x509_asn", True),
                          (b"server", "x509_asn", frozenset({SERVER_AUTH, CLIENT_AUTH})), (b"client-only", "x509_asn", frozenset({CLIENT_AUTH})),
                          (b"no-purpose", "x509_asn", frozenset()), (b"bundle", "pkcs_7_asn", True),
                          public=((b"distrusted", "x509_asn", True), (b"public", "x509_asn", frozenset({SERVER_AUTH}))))
    assert sca.osv_tls_context() is recorded
    assert recorded.added == [b"any-purpose", b"server"] and asked == ["AuthRoot", "ROOT"]


def test_unreadable_store_keeps_the_default_list(monkeypatch, recorded):
    windows_store(monkeypatch, error=PermissionError("denied"))
    assert sca.osv_tls_context() is recorded and recorded.added == []


@pytest.mark.parametrize("platform, env", [("linux", None), ("darwin", None), ("win32", "SSL_CERT_FILE"), ("win32", "SSL_CERT_DIR")])
def test_other_systems_and_chosen_lists_are_left_alone(monkeypatch, recorded, tmp_path, platform, env):
    """Windows 가 아니거나 운영자가 신뢰 목록을 직접 지정한 환경은 이전과 같다."""
    asked = windows_store(monkeypatch, (b"root", "x509_asn", True), platform=platform)
    if env:
        monkeypatch.setenv(env, str(tmp_path))
    assert sca.osv_tls_context() is recorded and recorded.added == [] and asked == []


def test_verification_stays_on(monkeypatch):
    windows_store(monkeypatch)
    context, default = sca.osv_tls_context(), httpx.create_ssl_context()
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert (context.verify_flags, context.minimum_version) == (default.verify_flags, default.minimum_version)


# ---------------------------------------------------------------------------
# query_osv 와의 연결
# ---------------------------------------------------------------------------

def test_one_tls_setting_serves_all_batches(monkeypatch):
    """설정은 조회 1회에 한 번 만들어 모든 묶음에 쓴다."""
    made, used = [], []
    monkeypatch.setattr(sca, "osv_tls_context", lambda: made.append(object()) or made[-1])
    monkeypatch.setattr(httpx, "post", lambda url, json, timeout, verify: used.append(verify) or httpx.Response(
        200, json={"results": [{} for _ in json["queries"]]}, request=httpx.Request("POST", url)))
    sca.query_osv([sca.Component(f"g:a{i}", "1.0", "Maven", "x") for i in range(250)])
    assert len(made) == 1 and used == made * 3


def test_missing_certificate_file_is_a_lookup_failure(monkeypatch):
    """SSL_CERT_FILE 이 없는 파일을 가리켜 TLS 설정을 만들지 못해도 점검 오류가 아니라 조회 실패로 끝난다 (httpx 0.27 은 이 파일을 무시)."""
    def missing():
        raise FileNotFoundError("missing.pem")

    monkeypatch.setattr(httpx, "create_ssl_context", missing)
    with pytest.raises(sca.OsvError, match="FileNotFoundError"):
        sca.query_osv([OKHTTP], url="https://127.0.0.1:9/v1/querybatch")
