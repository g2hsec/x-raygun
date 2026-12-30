"""mitmproxy 전달 애드온 시험 (DESIGN §9.2 test_proxy_addon, §6.3 (a), §6.6 수집 계약).

- 정적: ast 로 표준 라이브러리·mitmproxy 외 import 없음(xraygun 미사용), 옵션 이름(Appendix A), 문서의 mitmdump 명령줄.
- mitmproxy 없이: 마스킹·JWT 파생·본문 서술자·옵션 검증·배치 부호화, 가짜 플로우 객체로 후크→이벤트, 로컬 수집 서버(8917~8919)로
  Content-Length·스키마·Bearer 토큰·gzip·413 분할·429 재시도·실패 계수·대기열 상한.
- XRAYGUN_MITM_PYTHON(또는 mitmproxy 설치 인터프리터)이 있을 때: python -m xraygun.proxy_addon --selftest (taddons·tflow 전 사례),
  mitmdump -nr tests/fixtures/flows/sample.mitm 재생을 로컬 수집 서버로 받아 Content-Length·스키마·Authorization·마스킹 확인.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import ast
import base64
import gzip
import hashlib
import http.server
import importlib.util
import json
import logging
import os
import re
import shutil
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

import xraygun.proxy_addon as pa
from xraygun.proxy_addon import SCHEMA, ForwarderSettings, XraygunForwarder, build_event, encode_batch, settings_from_options

ADDON = ROOT / "xraygun" / "proxy_addon.py"
SAMPLE_MITM = ROOT / "tests" / "fixtures" / "flows" / "sample.mitm"
PORTS = range(8917, 8920)
OPTIONS = {"xraygun_url", "xraygun_token", "xraygun_session", "xraygun_body_limit", "xraygun_mask_headers", "xraygun_mask_mode", "xraygun_batch_size",
           "xraygun_batch_ms", "xraygun_queue", "xraygun_events", "xraygun_insecure_env_proxy"}
POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|세요|십시오|해요)")
BAD_MARKS = re.compile(r"->|=>|⇒|↔|←|~|!")


def jwt(claims: dict, *, alg: str = "HS256", signature: str = "c2lnbmF0dXJlLXZhbHVlLTAxMjM0NTY3ODk") -> str:
    def seg(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")
    return f"{seg({'alg': alg, 'typ': 'JWT', 'kid': 'k1'})}.{seg(claims)}.{signature}"


TOKEN = jwt({"sub": "user-1", "iat": 1700000000, "exp": 1700007200, "aud": ["app", "web"]})
HEAD, CLAIMS, SIG = TOKEN.split(".")


# ---------------------------------------------------------------------------- 수집 서버 (127.0.0.1:8917~8919)

class Sink:
    """POST 본문·헤더 기록 (gzip 해제), statuses 로 응답 코드를 차례로 지정, reject_over 로 큰 배치에 413."""

    def __init__(self, port: int | None = None) -> None:
        self.records: list[dict] = []
        self.statuses: list[int] = []
        self.reject_over: int | None = None
        sink = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:  # noqa: N802
                declared = self.headers.get("Content-Length")
                raw = self.rfile.read(int(declared or 0))
                data = gzip.decompress(raw) if self.headers.get("Content-Encoding") == "gzip" else raw
                doc = json.loads(data.decode("utf-8"))
                status = sink.statuses.pop(0) if sink.statuses else 200
                if status == 200 and sink.reject_over is not None and len(doc.get("events") or []) > sink.reject_over:
                    status = 413
                sink.records.append({"headers": {k.lower(): v for k, v in self.headers.items()}, "declared": declared, "raw_len": len(raw),
                                     "doc": doc, "status": status})
                reply = json.dumps({"ok": True, "accepted": len(doc.get("events") or []), "rejected": [], "session": "cap-test"} if status == 200
                                   else {"detail": "수집 거부 시험"}).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            def log_message(self, *args) -> None:
                return

        class Server(http.server.ThreadingHTTPServer):
            allow_reuse_address = sys.platform != "win32"       # Windows 의 SO_REUSEADDR 는 다른 프로세스가 쓰는 포트도 열어 병렬 실행 시 요청이 섞인다

        self.server = None
        for candidate in ([port] if port else PORTS):
            try:
                self.server = Server(("127.0.0.1", candidate), Handler)
                break
            except OSError:
                continue
        if self.server is None:
            pytest.skip("수집 서버 포트 8917~8919 모두 사용 중")
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/api/flows"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def events(self, only_ok: bool = True) -> list[dict]:
        return [e for r in self.records if r["status"] == 200 or not only_ok for e in r["doc"]["events"]]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def sink():
    s = Sink()
    yield s
    s.close()


def no_sleep_forwarder(settings: ForwarderSettings, waits: list[float] | None = None) -> XraygunForwarder:
    record = waits if waits is not None else []
    return XraygunForwarder(settings, sleep=record.append)


# ---------------------------------------------------------------------------- 정적 검사

def test_addon_is_self_contained_and_never_imports_xraygun():
    tree = ast.parse(ADDON.read_text(encoding="utf-8"))
    top: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            top.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "상대 import 금지 (xraygun 패키지 미사용)"
            top.add((node.module or "").split(".")[0])
    assert "xraygun" not in top
    assert top - set(sys.stdlib_module_names) == {"mitmproxy"}, top - set(sys.stdlib_module_names)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "add_option"]
    assert {c.args[0].value for c in calls} == OPTIONS
    assigns = [n for n in tree.body if isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "addons" for t in n.targets)]
    assert len(assigns) == 1 and ast.unparse(assigns[0].value) == "[XraygunForwarder()]"


def test_module_doc_carries_the_mitmdump_command_lines():
    doc = pa.__doc__ or ""
    for needle in ("mitmdump -s", "--set xraygun_url=http://127.0.0.1:8765/api/flows", "--set xraygun_session=auto",
                   "--set tls_version_client_min=TLS1", "mitmdump -nr saved.mitm", "python -m xraygun.proxy_addon --selftest",
                   "XRAYGUN_INGEST_TOKEN", "--listen-host"):
        assert needle in doc, needle
    assert not POLITE.search(doc) and "~" not in doc and "->" not in doc


def test_module_imports_without_mitmproxy_and_main_prints_usage(capsys):
    assert isinstance(pa.addons[0], XraygunForwarder) and pa.DEFAULT_URL == "http://127.0.0.1:8765/api/flows"
    assert pa._EVENT_NAMES == ("response", "error", "websocket_message", "tls_failed_client", "tls_established_client", "tcp_end", "tcp_error")
    assert pa.main([]) == 0
    out = capsys.readouterr().out
    assert "tls_version_client_min=TLS1" in out and f"애드온 경로: {ADDON}" in out
    if importlib.util.find_spec("mitmproxy") is None:
        assert pa.main(["--selftest"]) == 2
        assert "mitmproxy 미설치" in capsys.readouterr().err


# ---------------------------------------------------------------------------- 마스킹 (전송 전, derive-then-mask)

def test_header_masking_rules():
    mask = pa._mask_header_value
    assert mask("Authorization", "Bearer opaque-secret-value", "full") == "Bearer <masked:19>"
    assert mask("Authorization", "Basic dXNlcjpwYXNz", "partial") == "Basic <masked:12>"
    assert mask("Authorization", f"Bearer {TOKEN}", "full") == f"Bearer <masked:{len(TOKEN)}>"
    assert mask("Authorization", f"Bearer {TOKEN}", "partial") == f"Bearer {HEAD}.{CLAIMS}.<masked:{len(SIG)}>"
    assert mask("Authorization", "Bearer <masked:12>", "full") == "Bearer <masked:12>"
    assert mask("authorization", "rawtoken", "full") == "<masked:8>"
    assert mask("Cookie", f"sid=abc123; jwt={TOKEN}", "partial") == f"sid=<masked:6>; jwt={HEAD}.{CLAIMS}.<masked:{len(SIG)}>"
    assert mask("Set-Cookie", "sid=0123456789abcdef; Path=/; HttpOnly; Secure; SameSite=Lax", "full") == \
        "sid=<masked:16>; Path=/; HttpOnly; Secure; SameSite=Lax"
    assert mask("X-Api-Key", "AKIA-SECRET", "full") == "<masked:11>"
    for name, expected in (("X-User-Password", True), ("x-session-key", True), ("Pin-Code", True), ("x-map-pin", False),
                           ("content-type", False), ("x-fcm-token", False), ("X-Refresh-Token", True), ("x-api-secret", True)):
        assert pa._header_needs_mask(name) is expected, name
    pairs = [["Authorization", "Bearer abc"], ["Accept", "*/*"], ["x-dup", "1"], ["x-dup", "2"]]
    assert pa._mask_header_pairs(pairs, "full") == [["Authorization", "Bearer <masked:3>"], ["Accept", "*/*"], ["x-dup", "1"], ["x-dup", "2"]]
    assert pa._mask_header_pairs(pairs, "full", enabled=False) == pairs


def test_url_query_and_path_masking_collects_token_params():
    params: list[str] = []
    path = pa._mask_path(f"/v1/items/{TOKEN}/a1B2c3D4e5F6g7H8i9J0k?lang=ko&access_token=abc%2Bdef&jwt={TOKEN}&q=hello+world", "partial", params)
    assert path == (f"/v1/items/{HEAD}.{CLAIMS}.<masked:{len(SIG)}>/<masked:21>?lang=ko&access_token=<masked:7>"
                    f"&jwt={HEAD}.{CLAIMS}.<masked:{len(SIG)}>&q=hello+world")
    assert params == ["access_token", "jwt"]
    params2: list[str] = []
    url = pa._mask_url("https://user:pw@api.example.test:8443/x?code=12345&next=%2Fhome#frag", "full", params2)
    assert url == "https://<masked:7>@api.example.test:8443/x?code=<masked:5>&next=%2Fhome#frag" and params2 == ["userinfo", "code"]
    assert pa._mask_query("flag&k=v", "full", []) == "flag&k=v"


def test_text_masking_json_form_multipart_xml_and_jwt():
    body = json.dumps({"user": "alice", "password": "hunter2", "pin": 1234, "otp": None, "id_token": TOKEN, "note": "eyJnot.a-jwt"})
    full = pa._mask_text(body, "full", "application/json")
    assert '"password": "<masked:7>"' in full and '"pin": "<masked:4>"' in full and '"otp": null' in full
    assert f'"id_token": "<masked:{len(TOKEN)}>"' in full and '"user": "alice"' in full and "eyJnot.a-jwt" in full
    partial = pa._mask_text(body, "partial", "application/json")
    assert f'"id_token": "{HEAD}.{CLAIMS}.<masked:{len(SIG)}>"' in partial and SIG not in partial
    assert pa._mask_text("user=alice&password=hunter2&secret=", "full", "application/x-www-form-urlencoded") == \
        "user=alice&password=<masked:7>&secret="
    multipart = ('--b\r\nContent-Disposition: form-data; name="password"\r\n\r\nhunter2\r\n--b\r\n'
                 'Content-Disposition: form-data; name="email"\r\n\r\nalice@demo.test\r\n--b--\r\n')
    masked_mp = pa._mask_text(multipart, "full", "multipart/form-data; boundary=b")
    assert "hunter2" not in masked_mp and "<masked:7>" in masked_mp and "alice@demo.test" in masked_mp
    parts = ('--b\r\nContent-Disposition: form-data; name="password"\r\nContent-Type: text/plain\r\nX-Note: a\r\n\r\nhunter2\r\n--b\r\n'
             'content-disposition: form-data; filename="a.txt"; name="otp"; x=1\n\n123456\n--b--\n')
    assert pa._mask_text(parts, "full", "multipart/form-data; boundary=b") == parts.replace("hunter2", "<masked:7>").replace("123456", "<masked:6>")
    xml = '<?xml version="1.0"?><login><user>alice</user><password type="plain">hunter2</password></login>'
    assert pa._mask_text(xml, "full", "application/xml") == \
        '<?xml version="1.0"?><login><user>alice</user><password type="plain"><masked:7></password></login>'
    assert pa._mask_text(f"token {TOKEN} end", "full") == f"token <masked:{len(TOKEN)}> end"
    unsigned = jwt({"sub": "x"}, alg="none", signature="")
    assert pa._mask_text(f"t={unsigned}", "partial") == f"t={unsigned}"                     # 서명 없는 토큰은 서버의 alg=none 판정 근거
    assert pa._mask_text("", "full") == ""


def test_jwt_derivation_before_masking():
    out: list[dict] = []
    pa._derive_jwt(f"Bearer {TOKEN} and {jwt({'sub': 'y'}, alg='none', signature='')} and eyJbroken.zzzz", "authorization", out)
    assert len(out) == 2
    first, second = out
    assert first == {"where": "authorization", "alg": "HS256", "typ": "JWT", "kid": "k1", "exp": 1700007200.0, "iat": 1700000000.0, "nbf": None,
                     "aud": "app,web", "age_hours": 2.0, "signed": True}
    assert second["alg"] == "none" and second["signed"] is False and second["exp"] is None
    many: list[dict] = []
    pa._derive_jwt(" ".join([TOKEN] * 15), "x", many)
    assert len(many) == 10


def test_binary_detection_and_text_decoding():
    assert pa._is_binary(b"abc", "image/png") and pa._is_binary(b"abc", "application/grpc") and pa._is_binary(b"a\x00b", "text/plain")
    assert not pa._is_binary("é".encode("utf-16"), "text/plain; charset=utf-16") and not pa._is_binary(b"\xff\xfea\x00", "")
    assert not pa._is_binary(b"\x01\x02\x03" * 10, "application/json") and pa._is_binary(bytes(range(256)), "")
    assert not pa._is_binary("한글 본문 텍스트".encode(), "") and not pa._mostly_binary(b"") and pa._mostly_binary(b"\x01\x02\x03\x04")
    assert pa._decode_text("caf\xe9".encode("latin-1"), "text/plain; charset=ISO-8859-1") == "café"
    assert pa._decode_text(b"\xef\xbb\xbfhello", "") == "hello" and pa._decode_text("hi".encode("utf-16"), "") == "hi"
    assert pa._decode_text(b"\xff ok", "text/plain; charset=bogus") == "� ok"
    assert pa._cut_utf8("가나다", 4) == "가" and pa._cut_utf8("abc", 10) == "abc"
    assert pa._safe("a\udcffb") == "a?b"


def test_body_descriptor_truncates_after_masking_and_hashes_full_body():
    content = b'{"token":"opaque-token-value-0123456789","k":"v"}' + b"x" * 100
    jwt_out: list[dict] = []
    desc = pa._body_descriptor({"content": content, "decoded": True, "ctype": "application/json", "size": len(content)}, 48, "full", "response_body", jwt_out)
    assert desc["present"] and desc["size"] == len(content) and desc["truncated"] and desc["sha256"] == hashlib.sha256(content).hexdigest()
    assert desc["text"].startswith('{"token":"<masked:29>"') and len(desc["text"].encode()) <= 48 and desc["encoding"] == "utf-8"
    binary = pa._body_descriptor({"content": bytes(range(200)), "ctype": "application/octet-stream"}, 16, "full", "x", [])
    assert binary["encoding"] == "base64" and base64.b64decode(binary["text"]) == bytes(range(16)) and binary["truncated"]
    assert pa._body_descriptor({"streamed": True}, 10, "full", "x", []) == {"present": False, "streamed": True, "size": None}
    assert pa._body_descriptor(None, 10, "full", "x", []) == {"present": False, "streamed": False, "size": 0}
    assert pa._body_descriptor({"content": b"", "ctype": ""}, 10, "full", "x", []) == {"present": False, "streamed": False, "size": 0}
    sliced = pa._body_descriptor({"content": b"abc", "size": 9_000_000, "sha256": "ff" * 32, "decoded": False, "ctype": "text/plain"},
                                 2, "full", "x", [])
    assert sliced["size"] == 9_000_000 and sliced["sha256"] == "ff" * 32 and sliced["decoded"] is False and sliced["text"] == "ab"
    with_jwt: list[dict] = []
    pa._body_descriptor({"content": f'{{"id_token":"{TOKEN}"}}'.encode(), "ctype": "application/json"}, 4096, "partial", "response_body", with_jwt)
    assert with_jwt and with_jwt[0]["where"] == "response_body"


# ---------------------------------------------------------------------------- 옵션·배치 부호화

def test_load_registers_appendix_options_with_defaults_and_korean_help():
    calls: list[tuple] = []
    loader = SimpleNamespace(add_option=lambda name, typespec, default, help, choices=None: calls.append((name, typespec, default, help, choices)))
    XraygunForwarder().load(loader)
    by_name = {c[0]: c for c in calls}
    assert set(by_name) == OPTIONS
    assert by_name["xraygun_url"][1:3] == (str, "http://127.0.0.1:8765/api/flows") and by_name["xraygun_session"][2] == "auto"
    assert by_name["xraygun_body_limit"][1:3] == (int, 262144) and by_name["xraygun_mask_headers"][1:3] == (bool, True)
    assert by_name["xraygun_mask_mode"][2] == "off" and by_name["xraygun_mask_mode"][4] == ["off", "partial", "full"]
    assert [by_name[n][2] for n in ("xraygun_batch_size", "xraygun_batch_ms", "xraygun_queue")] == [20, 200, 10000]
    assert by_name["xraygun_events"][2].split(",")[-2:] == ["tcp_end", "tcp_error"] and by_name["xraygun_insecure_env_proxy"][2] is False
    assert by_name["xraygun_token"][2] == "" and "XRAYGUN_INGEST_TOKEN" in by_name["xraygun_token"][3]
    for call in calls:
        assert not POLITE.search(call[3]) and not BAD_MARKS.search(call[3])


def test_configure_validates_options_through_mitmproxy_context(monkeypatch):
    class OptionsError(Exception):
        pass

    options = SimpleNamespace(xraygun_url="http://127.0.0.1:8765/api/flows", xraygun_mask_mode="partial", xraygun_batch_size=50,
                              xraygun_events="response,error")
    monkeypatch.setattr(pa, "_mitm_ctx", SimpleNamespace(options=options))
    monkeypatch.setattr(pa, "_mitm_exceptions", SimpleNamespace(OptionsError=OptionsError))
    addon = XraygunForwarder()
    addon.configure({"connection_strategy"})                         # xraygun 옵션 변경이 아니면 무시
    assert addon.settings == ForwarderSettings()
    addon.configure({"xraygun_mask_mode"})
    assert addon.settings.mask_mode == "partial" and addon.settings.batch_size == 50 and addon.settings.events == frozenset({"response", "error"})
    options.xraygun_batch_size = 501
    with pytest.raises(OptionsError, match="xraygun_batch_size 은 1 이상 500 이하"):
        addon.configure({"xraygun_batch_size"})
    assert addon.settings.batch_size == 50                            # 거부된 값은 적용하지 않는다


def test_settings_validation_messages():
    ok = settings_from_options(SimpleNamespace(xraygun_url="https://h.example:9443/api/flows", xraygun_events="response,tcp_end"))
    assert ok.events == frozenset({"response", "tcp_end", "tcp_error"}) and ok.mask_mode == "off" and ok.batch_size == 20
    assert [settings_from_options(SimpleNamespace(xraygun_mask_mode=m)).mask_mode for m in ("off", "Partial", "full")] == ["off", "partial", "full"]
    bad = [(dict(xraygun_url="ftp://x/api"), "xraygun_url 은 http:// 또는 https:// 주소"), (dict(xraygun_mask_mode="none"), "off, partial 또는 full"),
           (dict(xraygun_batch_size=0), "xraygun_batch_size 은 1 이상 500 이하"), (dict(xraygun_batch_size=True), "xraygun_batch_size"),
           (dict(xraygun_queue=10), "xraygun_queue 은 100 이상"), (dict(xraygun_body_limit=5 * 1024 * 1024), "xraygun_body_limit"),
           (dict(xraygun_batch_ms=5), "xraygun_batch_ms"), (dict(xraygun_events="response,bogus"), "알 수 없는 이벤트: bogus"),
           (dict(xraygun_events=""), "(비어 있음)")]
    for overrides, fragment in bad:
        with pytest.raises(pa.SettingsError) as e:
            settings_from_options(SimpleNamespace(**overrides))
        assert fragment in str(e.value), (overrides, str(e.value))
        assert not POLITE.search(str(e.value)) and not BAD_MARKS.search(str(e.value))


def test_settings_reject_tokens_that_cannot_be_sent_as_a_header():
    """R-05 (애드온 쪽, P13 최종 수정): 줄바꿈·제어 문자·Latin-1 밖 문자가 든 xraygun_token 은 설정 오류 (값은 문구에 넣지 않음).
    수정 전에는 그대로 받아 http.client 가 머리 값 오류(ValueError)를 내며 전송 스레드가 멈췄다. Burp·Caido 전송 확장과 같은 규칙."""
    for token, problem in (("abc\ndef-tok", "11자, 4번째 문자 U+000A"), ("a\x00b", "3자, 2번째 문자 U+0000"), ("x\x7f", "2자, 2번째 문자 U+007F"),
                           ("tok\u0100en", "6자, 4번째 문자 U+0100"), ("\r", "1자, 1번째 문자 U+000D")):
        with pytest.raises(pa.SettingsError) as e:
            settings_from_options(SimpleNamespace(xraygun_token=token))
        assert str(e.value) == f"xraygun_token 값 ({problem}) → 줄바꿈·제어 문자 없는 Latin-1 문자열 필요"
        assert token not in str(e.value) and not POLITE.search(str(e.value)) and not BAD_MARKS.search(str(e.value))
    assert settings_from_options(SimpleNamespace(xraygun_token="abc\u00e9\u00ff-0123")).token == "abc\u00e9\u00ff-0123"
    assert pa.token_problem("") is None and pa.token_problem("Bearer-ok 0123") is None


def _wait(pred, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while not pred():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.01)
    return True


def test_malformed_environment_token_fails_batches_and_keeps_the_sender_alive(sink, monkeypatch, caplog):
    """R-05 (애드온 쪽): 환경 변수 XRAYGUN_INGEST_TOKEN 의 줄바꿈은 요청을 만들 수 없으므로 배치를 보내지 않고 실패로 계수하며 전송 스레드는 유지한다
    (수정 전: http.client ValueError 로 스레드가 끝나고 이후 플로우가 조용히 전달되지 않음, 예외 문구에 토큰 값이 그대로 출력)."""
    caplog.set_level(logging.WARNING, logger="xraygun.forwarder")
    bad = "bad-env-\n-token-0123"
    monkeypatch.setenv(pa._TOKEN_ENV, bad)
    addon = no_sleep_forwarder(ForwarderSettings(url=sink.url, batch_size=1, batch_ms=10))
    addon.enqueue_event({"event": "tls_failed_client", "sni": "first"})
    addon.running()
    assert _wait(lambda: addon.failed == 1)
    assert addon.sent == 0 and sink.records == [] and addon._thread is not None and addon._thread.is_alive()
    monkeypatch.setenv(pa._TOKEN_ENV, "good-env-token-0123456789")
    addon.enqueue_event({"event": "tls_failed_client", "sni": "second"})
    assert _wait(lambda: addon.sent == 1)
    assert addon.stop(5.0) == 0
    assert [e["sni"] for e in sink.events()] == ["second"] and sink.records[0]["headers"]["authorization"] == "Bearer good-env-token-0123456789"
    messages = [r.getMessage() for r in caplog.records]
    problem = f"{len(bad)}자, {bad.index(chr(10)) + 1}번째 문자 U+000A"
    assert f"환경 변수 XRAYGUN_INGEST_TOKEN 값 ({problem}) → 줄바꿈·제어 문자 없는 Latin-1 문자열 필요, 전송 배치는 실패로 계수" in messages
    assert ("xraygun 전송 실패 누적 1건: 전송 요청 작성 실패(수집 토큰 형식 오류: 환경 변수 XRAYGUN_INGEST_TOKEN "
            f"{problem}) → 수집 주소·토큰 형식 확인") in messages
    assert not [m for m in messages if "bad-env" in m]
    for message in messages:
        assert not POLITE.search(message) and not BAD_MARKS.search(message)


def test_request_build_value_errors_are_counted_without_echoing_the_header_value(sink, monkeypatch, caplog):
    """_send 의 방어 경로: 검증을 지나친 머리 값이 http.client 에서 ValueError 가 되어도 전송 스레드는 유지하고 재시도 없이 실패 계수,
    문구에는 예외 이름만 (http.client 의 예외 문구는 머리 값, 즉 토큰을 그대로 담음)."""
    caplog.set_level(logging.WARNING, logger="xraygun.forwarder")
    monkeypatch.setattr(pa, "token_problem", lambda token: None)          # 검증 누락 상황을 흉내 (형식 검사 우회)
    monkeypatch.setenv(pa._TOKEN_ENV, "slipped-\r\n-token-0123")
    addon = no_sleep_forwarder(ForwarderSettings(url=sink.url, batch_size=1, batch_ms=10))
    addon.enqueue_event({"event": "tls_failed_client", "sni": "a"})
    addon.start()
    assert _wait(lambda: addon.failed == 1)
    assert addon._thread is not None and addon._thread.is_alive() and sink.records == [] and addon.posts == 0
    addon.stop(5.0)
    messages = [r.getMessage() for r in caplog.records]
    assert "xraygun 전송 실패 누적 1건: 전송 요청 작성 실패(ValueError) → 수집 주소·토큰 형식 확인" in messages
    assert not [m for m in messages if "slipped" in m]


def test_settings_token_resolution_and_repr(monkeypatch):
    monkeypatch.delenv(pa._TOKEN_ENV, raising=False)
    s = ForwarderSettings(token="")
    assert s.resolved_token() == ""
    monkeypatch.setenv(pa._TOKEN_ENV, "env-token-0123456789abcdef")
    assert s.resolved_token() == "env-token-0123456789abcdef"
    explicit = ForwarderSettings(token="opt-token-0123456789abcdef")
    assert explicit.resolved_token() == "opt-token-0123456789abcdef" and "opt-token" not in repr(explicit) and "설정" in repr(explicit)
    assert ForwarderSettings() == ForwarderSettings() and ForwarderSettings(batch_size=3) != ForwarderSettings()


def test_encode_batch_content_length_gzip_and_token():
    small, headers = encode_batch([{"event": "error"}], "tok-0123456789abcdef", "12.3.1")
    assert json.loads(small) == {"schema": SCHEMA, "events": [{"event": "error"}]} and "Content-Encoding" not in headers
    assert headers["Content-Length"] == str(len(small)) and headers["Authorization"] == "Bearer tok-0123456789abcdef"
    assert headers["User-Agent"] == "xraygun-mitm-forwarder/12.3.1" and headers["Content-Type"].startswith("application/json")
    big, big_headers = encode_batch([{"text": "x" * 20000}], "")
    assert big_headers["Content-Encoding"] == "gzip" and big_headers["Content-Length"] == str(len(big)) and "Authorization" not in big_headers
    assert json.loads(gzip.decompress(big))["events"][0]["text"] == "x" * 20000
    stripped = pa._strip_bodies({"request": {"body": {"text": "abc"}}, "response": {"body": {"text": ""}}, "websocket_message": {"text": "m"}})
    assert stripped["request"]["body"] == {"text": "", "truncated": True} and stripped["websocket_message"]["truncated"] is True
    assert [n for n in range(1, 2001) if pa._milestone(n)] == [1, 10, 100, 1000]
    assert pa._is_loopback_host("127.0.0.1") and pa._is_loopback_host("::1") and pa._is_loopback_host("localhost")
    assert not pa._is_loopback_host("192.168.0.10") and not pa._is_loopback_host(None)


# ---------------------------------------------------------------------------- 가짜 mitmproxy 객체로 후크 → 이벤트

class FakeHeaders:
    def __init__(self, pairs):
        self.pairs = [(str(k), str(v)) for k, v in pairs]

    def items(self, multi=False):
        return list(self.pairs)

    def get(self, name, default=None):
        return next((v for k, v in self.pairs if k.lower() == name.lower()), default)


class FakeMessage:
    def __init__(self, headers, content, *, undecodable=False, **fields):
        self.headers = FakeHeaders(headers)
        self.raw_content = content
        self._undecodable = undecodable
        self.__dict__.update(fields)

    @property
    def content(self):
        if self._undecodable:
            raise ValueError("Invalid Content-Encoding")
        return self.raw_content


class FakeCert:
    cn, altnames, serial, notbefore, notafter, keyinfo = "api.example.test", ["api.example.test"], 7, 1, 2, ("RSA", 2048)
    issuer, subject = [("CN", "Example CA")], [("CN", "api.example.test")]

    def fingerprint(self):
        return b"\xab" * 32


def conn(*, client: bool, sni="api.example.test", error=None, cid="c-1"):
    c = SimpleNamespace(id=cid, peername=("10.0.0.23", 51000) if client else ("203.0.113.10", 443), sockname=("127.0.0.1", 8080) if client else None,
                        transport_protocol="tcp", tls=True, tls_established=True, tls_version="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256",
                        sni=sni, alpn=b"h2", timestamp_start=1.0, timestamp_tls_setup=1.1, timestamp_end=9.0, error=error,
                        certificate_list=[] if client else [FakeCert()])
    if client:
        c.proxy_mode = SimpleNamespace(full_spec="regular")
    else:
        c.address = ("api.example.test", 443)
        c.timestamp_tcp_setup = 1.05
    return c


def fake_flow(*, response=True, error=None, websocket=None, req_body=b"user=alice&password=hunter2", path="/v1/login?access_token=abcdef"):
    request = FakeMessage([("Authorization", f"Bearer {TOKEN}"), ("Content-Type", "application/x-www-form-urlencoded"), ("x-dup", "1"), ("x-dup", "2")],
                          req_body, method="POST", scheme="https", host="api.example.test", pretty_host="api.example.test", host_header=None,
                          port=443, path=path, url=f"https://api.example.test{path}", pretty_url=f"https://api.example.test{path}",
                          http_version="HTTP/2.0", timestamp_start=2.0, timestamp_end=2.1)
    resp = FakeMessage([("Content-Type", "application/json"), ("Set-Cookie", "sid=0123456789abcdef; Path=/; HttpOnly")],
                       json.dumps({"ok": True, "refresh_token": "rt-secret-value"}).encode(), status_code=200, reason="OK", http_version="HTTP/2.0",
                       timestamp_start=2.2, timestamp_end=2.3) if response else None
    return SimpleNamespace(id="flow-1", type="http", live=True, is_replay=None, marked="", comment="", metadata={"obj": object()},
                           timestamp_created=1.9, client_conn=conn(client=True), server_conn=conn(client=False), request=request,
                           response=resp, error=error, websocket=websocket)


def drain(addon: XraygunForwarder) -> list[dict]:
    out = []
    while addon._q is not None and not addon._q.empty():
        item = addon._q.get_nowait()
        addon._release(item)
        out.append(build_event(item, addon.settings))
    return out


def test_hooks_build_masked_events_compatible_with_the_ingest_parser():
    addon = XraygunForwarder(ForwarderSettings(session="cap-test", mask_mode="partial"))
    addon.response(fake_flow())
    addon.error(fake_flow(response=False, error=SimpleNamespace(msg="connection reset", timestamp=3.0)))
    ws = SimpleNamespace(messages=[SimpleNamespace(from_client=True, type=SimpleNamespace(name="TEXT"), timestamp=4.0,
                                                   content=json.dumps({"token": "ws-secret"}).encode(), injected=False, dropped=False)],
                         closed_by_client=None, close_code=None, close_reason=None, timestamp_end=None)
    addon.websocket_message(fake_flow(websocket=ws))
    tcp = SimpleNamespace(id="tcp-1", type="tcp", live=True, timestamp_created=5.0, client_conn=conn(client=True, cid="c-9"),
                          server_conn=conn(client=False), error=None,
                          messages=[SimpleNamespace(from_client=True, content=b"hello", timestamp=5.1),
                                    SimpleNamespace(from_client=False, content=b"it's me", timestamp=5.4)])
    addon.tcp_end(tcp)
    addon.tcp_error(SimpleNamespace(**{**tcp.__dict__, "id": "tcp-2", "error": SimpleNamespace(msg="reset", timestamp=6.0)}))
    client = conn(client=True, error="The client does not trust the proxy's certificate for pinned.example.test", sni="pinned.example.test")
    data = SimpleNamespace(conn=client, context=SimpleNamespace(client=client, server=conn(client=False)))
    addon.tls_failed_client(data)
    addon.tls_established_client(data)
    addon.tls_established_client(data)                               # 같은 연결은 1회
    events = drain(addon)
    assert [e["event"] for e in events] == ["response", "error", "websocket_message", "tcp_end", "tcp_error", "tls_failed_client", "tls_established_client"]
    assert all(e["schema"] == SCHEMA and e["session"] == "cap-test" and e["source"]["tool"] == "mitmproxy" for e in events)
    resp = events[0]
    headers = dict((k.lower(), v) for k, v in resp["request"]["headers"])
    assert headers["authorization"] == f"Bearer {HEAD}.{CLAIMS}.<masked:{len(SIG)}>"
    assert [v for k, v in resp["request"]["headers"] if k == "x-dup"] == ["1", "2"]
    assert resp["request"]["path"] == "/v1/login?access_token=<masked:6>" and resp["request"]["query"] == [["access_token", "<masked:6>"]]
    assert resp["request"]["body"]["text"] == "user=alice&password=<masked:7>"
    assert dict((k.lower(), v) for k, v in resp["response"]["headers"])["set-cookie"] == "sid=<masked:16>; Path=/; HttpOnly"
    assert '"refresh_token": "<masked:15>"' in resp["response"]["body"]["text"] and resp["metadata"]["obj"].startswith("<object")
    assert resp["derived"]["mask_mode"] == "partial" and resp["derived"]["token_params"] == ["access_token"]
    assert resp["derived"]["jwt"][0]["where"] == "authorization" and resp["derived"]["jwt"][0]["age_hours"] == 2.0
    assert resp["server"]["address"] == ["api.example.test", 443] and "address" not in resp["client"]
    assert resp["server"]["leaf_cert"]["fingerprint_sha256"] == "ab" * 32 and resp["client"]["proxy_mode"] == "regular"
    assert (resp["client"]["port"], resp["client"]["mode"]) == (51000, "regular") and "port" not in resp["server"]   # 귀속 조인 키 (P13 F3)
    raw = json.dumps(events, default=str)
    assert not any(s in raw for s in ("hunter2", "0123456789abcdef", "rt-secret-value", "ws-secret", SIG, "abcdef\""))
    wsm = events[2]["websocket_message"]
    assert wsm["type"] == "TEXT" and wsm["encoding"] == "utf-8" and "<masked:9>" in wsm["text"]
    assert events[3]["messages"] == 2 and events[3]["bytes_client"] == 5 and events[3]["bytes_server"] == 7 and events[3]["timestamp_end"] == 5.4
    assert events[4]["error"]["msg"] == "reset" and events[5]["sni"] == "pinned.example.test" and "does not trust" in events[5]["error"]["msg"]
    from xraygun.flows import parsers
    for evt in events:
        assert parsers.envelope_error(evt) is None, evt["event"]
        fd = parsers.normalize_event(evt)
        assert fd is not None and fd["kind"] in ("http", "websocket", "tcp", "tls_failed", "tls_ok")
    assert parsers.normalize_event(events[0])["request"]["host"] == "api.example.test"


def test_event_filter_undecodable_streamed_and_queue_limits(monkeypatch):
    addon = XraygunForwarder(ForwarderSettings(events=frozenset({"error"})))
    addon.response(fake_flow())
    addon.tcp_end(SimpleNamespace(id="t", messages=[], error=None, client_conn=None, server_conn=None))
    assert addon._q is None or addon._q.empty()
    odd = fake_flow(req_body=None)
    odd.response = FakeMessage([("Content-Encoding", "gzip")], b"\x00\x01not-gzip", undecodable=True, status_code=200, reason="OK",
                               http_version="HTTP/1.1", timestamp_start=1, timestamp_end=2)
    full = XraygunForwarder(ForwarderSettings())
    full.response(odd)
    evt = drain(full)[0]
    assert evt["request"]["body"] == {"present": False, "streamed": True, "size": None} and evt["response"]["body"]["decoded"] is False
    small = XraygunForwarder(ForwarderSettings(queue=100))
    accepted = [small.enqueue_event({"event": "tls_failed_client", "sni": f"h{i}"}) for i in range(101)]
    assert accepted.count(True) == 100 and small.dropped == 1
    monkeypatch.setattr(pa, "QUEUE_BYTES_CAP", 10)
    capped = XraygunForwarder(ForwarderSettings())
    capped.response(fake_flow())
    assert capped.dropped == 1 and (capped._q is None or capped._q.empty())
    broken = XraygunForwarder(ForwarderSettings())
    broken.response(SimpleNamespace(id="x"))                          # 정규화 오류는 후크 밖으로 나가지 않는다
    assert broken.dropped == 1


# ---------------------------------------------------------------------------- 전송 (로컬 수집 서버)

def test_delivery_batches_with_content_length_schema_and_token(sink, caplog):
    caplog.set_level(logging.INFO, logger="xraygun.forwarder")
    addon = no_sleep_forwarder(ForwarderSettings(url=sink.url, token="opt-token-0123456789", batch_size=3, batch_ms=10, session="cap-x"))
    for i in range(7):
        addon.enqueue_event({"event": "tls_failed_client", "sni": f"h{i}.example.test", "timestamp": float(i)})
    addon.running()
    assert addon.stop(5.0) == 0
    assert addon.sent == 7 and addon.failed == 0 and addon.posts == len(sink.records) >= 3
    assert all(len(r["doc"]["events"]) <= 3 for r in sink.records)
    assert all(r["declared"] is not None and int(r["declared"]) == r["raw_len"] for r in sink.records)
    assert all(r["headers"]["authorization"] == "Bearer opt-token-0123456789" for r in sink.records)
    assert all(r["doc"]["schema"] == SCHEMA for r in sink.records) and sorted(e["sni"] for e in sink.events()) == [f"h{i}.example.test" for i in range(7)]
    assert all(e["session"] == "cap-x" for e in sink.events())
    assert any("xraygun 전송 시작" in r.getMessage() and "토큰 설정" in r.getMessage() for r in caplog.records)


def test_delivery_env_token_gzip_and_done_summary(sink, monkeypatch, capsys):
    monkeypatch.setenv(pa._TOKEN_ENV, "env-token-0123456789abcdef")
    addon = no_sleep_forwarder(ForwarderSettings(url=sink.url, batch_size=5, batch_ms=10))
    for i in range(5):
        addon.enqueue_event({"event": "tls_failed_client", "sni": "x" * 3000, "n": i})
    addon.start()
    addon.done()
    assert sink.records[0]["headers"]["authorization"] == "Bearer env-token-0123456789abcdef"
    assert sink.records[0]["headers"].get("content-encoding") == "gzip" and addon.sent == 5
    err = capsys.readouterr().err
    assert "xraygun 전송 종료: 전송 5건, 실패 0건, 폐기 0건, 서버 거부 0건" in err


def test_delivery_halves_on_413_and_retries_429(sink):
    sink.reject_over = 1
    sink.statuses = [429]
    waits: list[float] = []
    addon = no_sleep_forwarder(ForwarderSettings(url=sink.url, batch_size=4, batch_ms=10), waits)
    for i in range(4):
        addon.enqueue_event({"event": "tls_failed_client", "sni": f"s{i}"})
    addon.start()
    addon.stop(5.0)
    statuses = [r["status"] for r in sink.records]
    assert statuses[0] == 429 and 413 in statuses and addon.sent == 4 and addon.failed == 0
    assert waits and waits[0] == 0.25 and addon._batch_limit == 1
    assert sorted(e["sni"] for e in sink.events()) == ["s0", "s1", "s2", "s3"]


def test_single_oversized_event_is_resent_without_bodies(sink):
    sink.statuses = [413]
    addon = no_sleep_forwarder(ForwarderSettings(url=sink.url, batch_size=1, batch_ms=10))
    addon.enqueue_event({"event": "response", "flow_id": "big", "request": {"body": {"text": "abc"}}, "response": None})
    addon.start()
    addon.stop(5.0)
    assert [r["status"] for r in sink.records] == [413, 200] and addon.sent == 1
    assert sink.events()[0]["request"]["body"] == {"text": "", "truncated": True}


def test_delivery_failures_are_counted_without_retrying_client_errors(sink, caplog):
    caplog.set_level(logging.WARNING, logger="xraygun.forwarder")
    sink.statuses = [401]
    addon = no_sleep_forwarder(ForwarderSettings(url=sink.url, batch_size=2, batch_ms=10))
    addon.enqueue_event({"event": "tls_failed_client", "sni": "a"})
    addon.enqueue_event({"event": "tls_failed_client", "sni": "b"})
    addon.start()
    addon.stop(5.0)
    assert addon.failed == 2 and addon.sent == 0 and len(sink.records) == 1
    assert any("수집 토큰 불일치(401)" in r.getMessage() for r in caplog.records)
    for message in (r.getMessage() for r in caplog.records):
        assert not POLITE.search(message) and not BAD_MARKS.search(message)


def test_connection_failure_retries_with_backoff_then_holds(caplog):
    """RD-02: 연결 실패는 실패로 세지 않고 이벤트를 보존한다 (첫 배치는 3회 시도·지수 대기 후 보존, 종료 시 미전송으로 보고)."""
    caplog.set_level(logging.WARNING, logger="xraygun.forwarder")
    sink = Sink()
    url = sink.url
    sink.close()                                                     # 포트 닫힘 → 연결 거부
    waits: list[float] = []
    addon = no_sleep_forwarder(ForwarderSettings(url=url, batch_size=1, batch_ms=10), waits)
    addon.enqueue_event({"event": "tls_failed_client", "sni": "x"})
    addon.start()
    pending = addon.stop(5.0)
    assert addon.failed == 0 and addon.dropped == 0 and addon.held == 1 and pending == 1 and waits == [0.25, 0.5] and addon.last_error
    messages = [r.getMessage() for r in caplog.records]
    assert any("수집 서버 연결 실패" in m and "대기열 보존 1건" in m and "xraygun serve 실행" in m for m in messages)
    for message in messages:
        assert not POLITE.search(message) and not BAD_MARKS.search(message)


def test_held_events_are_delivered_in_order_when_the_collector_returns(caplog, capsys):
    """RD-02: 수집 서버가 없는 동안 받은 이벤트는 보존 대기열에 남고, 서버가 같은 주소에 다시 뜨면 재시도 타이머로 순서대로 전송된다."""
    caplog.set_level(logging.INFO, logger="xraygun.forwarder")
    first = Sink()
    url, port = first.url, first.port
    first.close()
    addon = XraygunForwarder(ForwarderSettings(url=url, batch_size=2, batch_ms=10), sleep=lambda s: None, retry_backoff=(0.1, 0.2, 0.3))
    second = None
    try:
        for i in range(5):
            addon.enqueue_event({"event": "tls_failed_client", "sni": f"h{i}", "n": i})
        addon.start()
        deadline = time.monotonic() + 5.0
        while addon.held < 5 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert addon.held == 5 and addon.failed == 0 and addon.dropped == 0 and addon.sent == 0
        second = Sink(port=port)                                    # 같은 주소로 복귀 → 다음 재시도에서 전송
        deadline = time.monotonic() + 5.0
        while addon.sent < 5 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert addon.sent == 5 and addon.held == 0 and addon.failed == 0
        assert [e["n"] for e in second.events()] == [0, 1, 2, 3, 4]
        addon.done()
        assert "xraygun 전송 종료: 전송 5건, 실패 0건, 폐기 0건, 서버 거부 0건" in capsys.readouterr().err
    finally:
        addon.stop(1.0)                                             # 실패 시에도 작업 스레드를 멈춘다 (다른 시험의 수집 서버로 전송하지 않게)
        if second is not None:
            second.close()
    messages = [r.getMessage() for r in caplog.records]
    assert any("수집 서버 재연결 → 보존 이벤트 전송 재개" in m for m in messages)


def test_new_batch_triggers_a_prompt_retry_and_overflow_drops_only_the_excess(monkeypatch, caplog):
    """RD-02: 중단이 길어져 재시도 간격이 커져도 새 배치가 오면 최소 간격만 지나 바로 재시도한다; 보존 상한(xraygun_queue)·용량 초과분만 폐기된다."""
    caplog.set_level(logging.WARNING, logger="xraygun.forwarder")
    monkeypatch.setattr(pa, "RETRY_MIN_GAP_S", 0.0)
    first = Sink()
    url, port = first.url, first.port
    first.close()
    addon = XraygunForwarder(ForwarderSettings(url=url, batch_size=1, batch_ms=10, queue=3), sleep=lambda s: None, retry_backoff=(60.0,))
    second = None
    try:
        for i in range(3):
            addon.enqueue_event({"event": "tls_failed_client", "sni": f"a{i}", "n": i})
        addon.start()
        deadline = time.monotonic() + 5.0
        while addon.held < 3 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert addon.held == 3 and addon._retry_at > time.monotonic() + 30
        for i in range(3, 5):                                       # 보존 상한 3건 초과분 2건 → 폐기 (오래된 보존 이벤트는 유지)
            addon.enqueue_event({"event": "tls_failed_client", "sni": f"a{i}", "n": i})
        deadline = time.monotonic() + 5.0
        while addon.dropped < 2 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert addon.dropped == 2 and addon.held == 3 and addon.failed == 0
        assert any("보존 대기열 상한 초과 → 이벤트 폐기" in r.getMessage() for r in caplog.records)
        second = Sink(port=port)
        addon.enqueue_event({"event": "tls_failed_client", "sni": "late", "n": 9})     # 새 배치 → 재시도 시각 전이라도 즉시 재연결
        deadline = time.monotonic() + 5.0
        while addon.sent < 4 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert addon.sent == 4 and addon.held == 0 and [e["n"] for e in second.events()] == [0, 1, 2, 9]
        assert addon.stop(5.0) == 0
    finally:
        addon.stop(1.0)
        if second is not None:
            second.close()


def test_decode_text_falls_back_to_utf8_for_codecs_rejecting_replace():
    """SEC-G4: charset=idna 응답이 캡처를 피하지 못한다 (_decode_text·build_event 모두 UTF-8 로 해석해 마스킹)."""
    assert pa._decode_text(b"password=hunter2", "text/plain; charset=idna") == "password=hunter2"
    assert pa._decode_text(b"password=hunter2", "text/plain; charset=bogus-charset") == "password=hunter2"
    flow = fake_flow(req_body=None)
    flow.response = FakeMessage([("Content-Type", "application/json; charset=idna")], b'{"password":"hunter2","k":"v"}', status_code=200,
                                reason="OK", http_version="HTTP/1.1", timestamp_start=1, timestamp_end=2)
    addon = XraygunForwarder(ForwarderSettings(mask_mode="full"))
    addon.response(flow)
    evt = drain(addon)[0]
    assert evt["response"]["body"]["encoding"] == "utf-8" and evt["response"]["body"]["text"] == '{"password":"<masked:7>","k":"v"}'
    assert addon.dropped == 0


def test_build_event_marks_public_api_key_query_values():
    """SEM-07: 토큰 키 자리의 공개 API 키 형식 값(AIza…, pk.…)은 마스킹하고 derived.public_key_params 로 키 이름만 알린다."""
    addon = XraygunForwarder(ForwarderSettings(mask_mode="full"))
    addon.response(fake_flow(path="/identitytoolkit/v3/relyingparty/verifyPassword?key=AIzaSyD3m0k3yF0rTh3D3m0App1234567890123&lang=ko"))
    evt = drain(addon)[0]
    assert evt["derived"]["token_params"] == ["key"] and evt["derived"]["public_key_params"] == ["key"]
    assert "AIza" not in json.dumps(evt) and ["key", "<masked:39>"] in evt["request"]["query"]
    other = XraygunForwarder(ForwarderSettings())
    other.response(fake_flow(path="/v1/login?access_token=abcdef0123456789"))
    assert "public_key_params" not in drain(other)[0]["derived"]


def test_remote_url_warning_and_configure_without_mitmproxy(caplog):
    caplog.set_level(logging.WARNING, logger="xraygun.forwarder")
    addon = XraygunForwarder()
    addon.apply_settings(ForwarderSettings(url="http://192.168.0.5:8765/api/flows"))
    addon.apply_settings(ForwarderSettings(url="http://192.168.0.6:8765/api/flows"))
    warnings = [r.getMessage() for r in caplog.records if "루프백 외 호스트" in r.getMessage()]
    assert len(warnings) == 1 and "운영자 호스트의 ssh -L 터널 권장" in warnings[0] and "adb reverse 금지" in warnings[0]
    assert "ssh -L·adb reverse" not in warnings[0]                                                   # SEC-14: 서버 포트 adb reverse 안내 금지
    if pa._mitm_ctx is None:
        addon.configure({"xraygun_url"})                               # mitmproxy 밖에서는 아무 일도 하지 않는다
    assert addon.stop() == 0


# ---------------------------------------------------------------------------- mitmproxy 환경: 자체 시험, mitmdump 재생

def mitm_python() -> str | None:
    env = os.environ.get("XRAYGUN_MITM_PYTHON")
    if env and Path(env).is_file():
        return env
    return sys.executable if importlib.util.find_spec("mitmproxy") is not None else None


def mitmdump_path() -> str | None:
    py = mitm_python()
    if py:
        candidate = Path(py).parent / ("mitmdump.exe" if os.name == "nt" else "mitmdump")
        if candidate.is_file():
            return str(candidate)
    return shutil.which("mitmdump")


def free_port() -> int:
    import socket
    for port in PORTS:
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    pytest.skip("포트 8917~8919 모두 사용 중")


@pytest.mark.skipif(mitm_python() is None, reason="mitmproxy 인터프리터 없음 (XRAYGUN_MITM_PYTHON 미설정)")
def test_selftest_runs_every_case_under_taddons():
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    env.pop(pa._TOKEN_ENV, None)
    res = subprocess.run([mitm_python(), "-m", "xraygun.proxy_addon", "--selftest", "--port", str(free_port())], cwd=ROOT, env=env,
                         capture_output=True, text=True, timeout=180)
    assert res.returncode == 0, res.stdout + res.stderr
    m = re.search(r"SENT=(\d+) FAILED=(\d+) DROPPED=(\d+)", res.stdout)
    assert m and int(m.group(1)) > 0 and m.group(2) == "0", res.stdout
    for case in ("Authorization 스킴 유지", "Set-Cookie 속성 유지", "본문 절단", "Content-Type 바이너리", "해석 불가 Content-Encoding", "스트리밍 본문",
                 "오류 이벤트", "WebSocket 메시지", "TLS 실패 이벤트", "TLS 협상 연결당 1회", "tcp_end", "tcp_error", "partial: 서명만 마스킹",
                 "환경 변수 토큰", "옵션 토큰", "429 재시도·413 분할", "gzip 배치", "Content-Length 항상 포함", "대기열 포화 폐기",
                 "X-JWT 헤더 JWT 전체 마스킹", "Referer 토큰 쿼리 마스킹", "Location 인가 코드 마스킹", "프래그먼트 토큰 마스킹",
                 "헤더 JWT·URL 원문 미전송", "압축 폭탄 해제 상한", "압축 폭탄 본문 서술자", "압축 폭탄 해제 상한 (br)", "압축 폭탄 해제 상한 (zstd)",
                 "TLS 통과 TCP payload_tls", "평문 TCP 는 payload_tls 없음", "클라이언트 소스 포트·프록시 모드"):
        assert f"통과: {case}" in res.stdout, case


@pytest.mark.skipif(mitmdump_path() is None, reason="mitmdump 없음 (XRAYGUN_MITM_PYTHON 미설정)")
def test_mitmdump_replay_of_sample_mitm_reaches_the_sink_masked(sink, tmp_path):
    env = dict(os.environ, HOME=str(tmp_path), XRAYGUN_INGEST_TOKEN="replay-token-0123456789")
    res = subprocess.run([mitmdump_path(), "-q", "-nr", str(SAMPLE_MITM), "-s", str(ADDON), "--set", f"confdir={tmp_path / 'mitmconf'}",
                          "--set", f"xraygun_url={sink.url}", "--set", "xraygun_session=replay-test", "--set", "xraygun_batch_ms=20",
                          "--set", "tls_version_client_min=TLS1", "--set", "xraygun_mask_mode=full"],
                         cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "xraygun 전송 종료: 전송 7건, 실패 0건" in res.stderr
    assert sink.records and all(r["declared"] is not None and int(r["declared"]) == r["raw_len"] for r in sink.records)
    assert all(r["headers"]["authorization"] == "Bearer replay-token-0123456789" for r in sink.records)
    assert all(r["headers"]["user-agent"].startswith("xraygun-mitm-forwarder/") and r["doc"]["schema"] == SCHEMA for r in sink.records)
    events = sink.events()
    assert sorted(e["event"] for e in events) == sorted(["response"] * 3 + ["error"] + ["websocket_message"] * 3)
    assert all(e["session"] == "replay-test" and e["schema"] == SCHEMA for e in events)
    raw = json.dumps(events)
    for secret in ("hunter2", "secret-token-value-123456", "0123456789abcdef", "another-secret"):
        assert secret not in raw, secret
    login = next(e for e in events if e["event"] == "response" and e["request"]["host"] == "api.example.test")
    headers = {k.lower(): v for k, v in login["request"]["headers"]}
    assert headers["authorization"] == "Bearer <masked:46>" and login["request"]["body"]["text"] == "user=alice&password=<masked:7>"
    assert {k.lower(): v for k, v in login["response"]["headers"]}["set-cookie"] == "sid=<masked:16>; Path=/; HttpOnly; Secure"
    png = next(e for e in events if e["event"] == "response" and e["request"]["host"] == "cdn.example.test")
    assert png["response"]["body"]["encoding"] == "base64" and png["response"]["body"]["size"] == 8 + 256 * 8
    from xraygun.flows import parsers
    assert all(parsers.envelope_error(e) is None and parsers.normalize_event(e) is not None for e in events)


# ---------------------------------------------------------------------------- 검토 지적 회귀 (FIX-flows)

def test_off_mode_sends_original_values_with_the_derived_block_of_full_mode():
    """mask_mode off(기본): 헤더·URL·쿼리·본문·WebSocket 텍스트는 원문, derived(JWT·토큰 키·공개 키)는 full 과 같다. 서버 판정도 두 전송이 같다."""
    from xraygun.flows import masking, parsers

    path = f"/v1/login/{TOKEN}?access_token=abcdef&key=AIzaSyD3m0k3yF0rTh3D3m0App1234567890123&q=a%20b&flag"
    ws = SimpleNamespace(messages=[SimpleNamespace(from_client=True, type=SimpleNamespace(name="TEXT"), timestamp=4.0,
                                                   content=json.dumps({"token": "ws-secret"}).encode(), injected=False, dropped=False)],
                         closed_by_client=None, close_code=None, close_reason=None, timestamp_end=None)
    events = {}
    for settings in (ForwarderSettings(), ForwarderSettings(mask_headers=False), ForwarderSettings(mask_mode="full")):
        addon = XraygunForwarder(settings)
        addon.response(fake_flow(path=path))
        addon.websocket_message(fake_flow(path=path, websocket=ws))
        events[(settings.mask_mode, settings.mask_headers)] = drain(addon)
    (evt, wsm), (full, _full_ws) = events[("off", True)], events[("full", True)]
    assert events[("off", False)][0]["request"] == evt["request"]                                     # xraygun_mask_headers 는 full·partial 에만 적용
    req, resp = evt["request"], evt["response"]
    assert (req["path"], req["url"], req["pretty_url"]) == (path, f"https://api.example.test{path}", f"https://api.example.test{path}")
    assert req["query"] == [["access_token", "abcdef"], ["key", "AIzaSyD3m0k3yF0rTh3D3m0App1234567890123"], ["q", "a b"], ["flag", ""]]
    assert ["Authorization", f"Bearer {TOKEN}"] in req["headers"] and req["body"]["text"] == "user=alice&password=hunter2"
    assert ["Set-Cookie", "sid=0123456789abcdef; Path=/; HttpOnly"] in resp["headers"] and '"refresh_token": "rt-secret-value"' in resp["body"]["text"]
    assert wsm["websocket_message"]["text"] == '{"token": "ws-secret"}' and "<masked:" not in json.dumps([evt, wsm])
    assert evt["derived"] == {**full["derived"], "mask_mode": "off"} and evt["derived"]["jwt"]
    assert evt["derived"]["token_params"] == ["access_token", "key"] and evt["derived"]["public_key_params"] == ["key"]
    assert "hunter2" not in json.dumps(full) and TOKEN not in json.dumps(full)
    off_flow, full_flow = (masking.derive_and_mask(parsers.normalize_event(e), mode=e["derived"]["mask_mode"]) for e in (evt, full))
    assert {"jwt", "token_in_url", "decrypted"} <= set(off_flow.tags) and len(off_flow.jwt) == len(full_flow.jwt)
    assert set(full_flow.tags) <= set(off_flow.tags) and off_flow.extra == full_flow.extra
    assert off_flow.request["path"] == path and off_flow.request["headers"] == req["headers"]


def test_non_credential_headers_mask_jwts_and_url_tokens():
    """FL-14·FL-03: 자격증명 이름이 아닌 헤더(X-JWT, X-Firebase-AppCheck 등)의 JWT 와 URL 헤더의 토큰 쿼리·프래그먼트를 전송 전에 가린다."""
    headers = [["X-JWT", TOKEN], ["X-Firebase-AppCheck", TOKEN], ["Authorization-Token", f"t {TOKEN}"],
               ["Referer", "https://app.example.test/home?token=tok-0123456789&lang=ko"],
               ["Location", "com.example.app://cb?code=code-0123456789&state=xyz"],
               ["Content-Location", "/cb#access_token=frag-0123456789&x=1"],
               ["Link", "<https://api.example.test/n?sid=sid-0123456789>; rel=next"], ["Accept", "application/json"]]
    params: list[str] = []
    full = dict(pa._mask_header_pairs(headers, "full", token_params=params))
    assert full["X-JWT"] == full["X-Firebase-AppCheck"] == f"<masked:{len(TOKEN)}>" and full["Authorization-Token"] == f"t <masked:{len(TOKEN)}>"
    assert full["Referer"] == "https://app.example.test/home?token=<masked:14>&lang=ko"
    assert full["Location"] == "com.example.app://cb?code=<masked:15>&state=xyz"
    assert full["Content-Location"] == "/cb#access_token=<masked:15>&x=1"
    assert full["Link"] == "<https://api.example.test/n?sid=<masked:14>>; rel=next" and full["Accept"] == "application/json"
    assert params == ["token", "code", "access_token", "sid"]
    raw = json.dumps(full)
    assert SIG not in raw and not any(s in raw for s in ("tok-0123456789", "code-0123456789", "frag-0123456789", "sid-0123456789"))
    partial = dict(pa._mask_header_pairs(headers, "partial"))
    assert partial["X-JWT"] == f"{HEAD}.{CLAIMS}.<masked:{len(SIG)}>"
    assert dict(pa._mask_header_pairs(headers, "full", enabled=False)) == dict(headers)       # xraygun_mask_headers=false → 원문 (서버가 마스킹)
    evt = build_event({"kind": "http", "event": "response", "flow_id": "h1", "client": {"tls": True}, "server": {"address": ["api.example.test", 443]},
                       "request": {"method": "GET", "scheme": "https", "host": "api.example.test", "port": 443, "path": "/", "url": "https://api.example.test/",
                                   "headers": [["X-JWT", TOKEN]], "body": None},
                       "response": None}, ForwarderSettings(mask_mode="full"))
    assert SIG not in json.dumps(evt) and any(j["where"] == "header:x-jwt" for j in evt["derived"]["jwt"])


def _gzip_bomb(mib: int) -> bytes:
    import zlib
    packer = zlib.compressobj(1, zlib.DEFLATED, 16 + zlib.MAX_WBITS)
    return b"".join([packer.compress(bytes(1 << 20)) for _ in range(mib)] + [packer.flush()])


def test_capture_body_bounds_decompression_of_encoded_bodies():
    """SEC-03: 압축 본문은 raw_content 를 body_limit + TEXT_SLACK 까지만 해제 (msg.content 의 상한 없는 해제 금지)."""
    import zlib
    bomb = _gzip_bomb(32)
    snap = pa._capture_body(FakeMessage([("Content-Encoding", "gzip"), ("Content-Type", "application/octet-stream")], bomb), 1024)
    assert len(snap["content"]) == 1024 + pa.TEXT_SLACK and snap["truncated"] is True and snap["size"] is None
    assert snap["sha256"] == hashlib.sha256(bomb).hexdigest() and snap["decoded"] is True
    desc = pa._body_descriptor(snap, 1024, "full", "response_body", [])
    assert desc["truncated"] is True and desc["size"] is None and desc["sha256"] == hashlib.sha256(bomb).hexdigest()
    assert desc["encoding"] == "base64" and len(base64.b64decode(desc["text"])) == 1024
    small = pa._capture_body(FakeMessage([("Content-Encoding", "gzip")], gzip.compress(b'{"a":1}')), 1024)
    assert small["content"] == b'{"a":1}' and small["size"] == 7 and small["decoded"] is True and not small.get("truncated")
    raw_deflate = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    assert pa._inflate(raw_deflate.compress(b"abc") + raw_deflate.flush(), "deflate", 100) == (b"abc", True, True)
    assert pa._inflate(zlib.compress(b"x" * 50), "deflate", 10) == (b"x" * 10, True, False)
    assert pa._inflate(b"\x00\x01", "compress", 10) == (b"\x00\x01", False, True)               # 알 수 없는 인코딩 → 원문
    assert pa._inflate(gzip.compress(b"y" * 100)[:15], "gzip", 1000)[1] is False                # 잘린 스트림 → 원문
    identity = pa._capture_body(FakeMessage([], b"plain"), 1024)
    assert identity["content"] == b"plain" and identity["size"] == 5 and identity["decoded"] is True


def test_tcp_end_marks_tls_passthrough_payload():
    """FL-13: --ignore-hosts 통과 연결(client.tls=False)의 첫 클라이언트 메시지가 TLS 레코드면 payload_tls → 서버는 평문으로 보지 않는다."""
    addon = XraygunForwarder(ForwarderSettings())
    client = conn(client=True, cid="c-7")
    client.tls = False
    hello = b"\x16\x03\x01\x00\x2f\x01\x00\x00\x2b\x03\x03" + bytes(16)
    passthrough = SimpleNamespace(id="tcp-tls", type="tcp", live=True, timestamp_created=5.0, client_conn=client, server_conn=conn(client=False),
                                  error=None, messages=[SimpleNamespace(from_client=True, content=hello, timestamp=5.1),
                                                        SimpleNamespace(from_client=False, content=b"\x16\x03\x03\x00\x10", timestamp=5.2)])
    plain = SimpleNamespace(**{**passthrough.__dict__, "id": "tcp-plain",
                               "messages": [SimpleNamespace(from_client=True, content=b"HELO mail", timestamp=5.1)]})
    addon.tcp_end(passthrough)
    addon.tcp_end(plain)
    events = drain(addon)
    assert events[0]["payload_tls"] is True and "payload_tls" not in events[1]
    from xraygun.flows import masking, parsers
    assert "cleartext" not in masking.derive_and_mask(parsers.normalize_event(events[0])).tags
    assert "cleartext" in masking.derive_and_mask(parsers.normalize_event(events[1])).tags
    assert pa._tls_record(hello) and not pa._tls_record(b"HELO") and not pa._tls_record(b"\x16\x03\x05")


# ---------------------------------------------------------------------------- 귀속 조인 키 (P13 F3)

@pytest.mark.parametrize("mode, expected", [
    (SimpleNamespace(full_spec="regular"), "regular"),
    (SimpleNamespace(full_spec="wireguard:/home/op/.mitmproxy/wg.conf@51821"), "wireguard"),
    (SimpleNamespace(full_spec="upstream:http://up.test:3128@8081"), "upstream"),
    (SimpleNamespace(type_name="wireguard", full_spec="wireguard@51820"), "wireguard"),
    (SimpleNamespace(full_spec="reverse:https://example.test@8443"), "reverse"),
    (SimpleNamespace(full_spec="!!"), None),
    ("transparent", "transparent"),
])
def test_client_connection_carries_source_port_and_proxy_mode_type(mode, expected):
    """client.port = peername[1] (기기 소켓 소유자 조회의 조인 키), client.mode = 프록시 모드 종류 (WireGuard 앱별 터널 판정). 서버 연결에는 없다."""
    client = conn(client=True)
    client.proxy_mode = mode
    out = pa._conn(client)
    assert out["port"] == 51000 and out["mode"] == expected and out["peername"] == ["10.0.0.23", 51000]
    server = pa._conn(conn(client=False))
    assert "port" not in server and "mode" not in server
    client.peername = None
    assert pa._conn(client)["port"] is None
    client.peername = ("10.0.0.23", True)
    assert pa._conn(client)["port"] is None


def test_new_client_fields_keep_the_ingest_parser_compatible_both_ways():
    """신규 애드온(client.port·mode 포함)과 이전 애드온(필드 없음) 이벤트 모두 정규화되고 클라이언트 포트는 peername 에서 같다."""
    from xraygun.flows import parsers
    addon = XraygunForwarder(ForwarderSettings(session="cap-test"))
    addon.response(fake_flow())
    new_evt = drain(addon)[0]
    old_evt = json.loads(json.dumps(new_evt))
    for key in ("port", "mode"):
        old_evt["client"].pop(key)
    for evt in (new_evt, old_evt):
        assert parsers.envelope_error(evt) is None
        fd = parsers.normalize_event(evt)
        assert fd["client"]["ip"] == "10.0.0.23" and fd["client"]["port"] == 51000
    assert new_evt["client"]["port"] == 51000 and new_evt["client"]["mode"] == "regular" and "mode" not in old_evt["client"]
