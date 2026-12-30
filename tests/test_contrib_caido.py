"""Caido 전달 플러그인 시험 (contrib/caido-xraygun-forwarder, DESIGN §6.3 의 Caido 백엔드 플러그인 경로).

node 로 플러그인 핵심 모듈(src/core.js)·진입점(src/index.js)·빌드 묶음(backend/index.js)을 실행하고, 결과를 xraygun 의 실제 함수로 검사한다:
- 정적: 패키지 배치·manifest(@caido/plugin-manifest 0.3.0 스키마 필수 항목)·버전 일치·외부 의존성 없음·node --check·결정적 ZIP 빌드
- 동등성: 마스킹·JWT 파생·바이너리 판정·charset 해석·UTF-8 자르기·SHA-256·base64·Content-Encoding 해제가 mitmproxy 애드온
  (xraygun/proxy_addon.py)과 같은 결과, 가짜 Caido Request/Response 의 스냅숏으로 만든 이벤트가 애드온 build_event 결과와 동일.
  기본 수준 off 는 원문 전송에 derived 블록은 full 과 동일
- 수집 계약: 모든 이벤트가 parsers.envelope_error·normalize_event·masking.derive_and_mask 를 통과, 배치 본문이 server.decompress_ingest·
  parse_ingest_body 를 통과, Content-Length·Bearer 토큰·500건·8 MiB 상한
- 전송: 로컬 수신기(127.0.0.1:8923)로 배치·재시도(5xx)·413/429 분할·본문 생략 재전송·401 실패 계수·연결 실패 보존 후 순서대로 전송·
  보존 상한 폐기·설정 검증·범위 필터·자기 트래픽 제외, caido:http 대체 모듈로 init(sdk) 경로 전체, 실제 xraygun 서버 수집
Caido 런타임 자체는 이 환경에 없다 (실기기 미검증 항목은 플러그인 README 에 기록).
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import base64
import gzip
import hashlib
import hmac
import http.server
import json
import random
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
import urllib.request
from urllib.parse import parse_qsl
import zipfile
import zlib

import pytest

import xraygun.proxy_addon as pa
from xraygun.flows import masking, parsers
from xraygun.server import (
    INGEST_MAX_BODY,
    INGEST_MAX_EVENTS,
    ApiError,
    decompress_ingest,
    parse_ingest_body,
)
from tests.test_core_tone import EMOJI, FORBIDDEN_ARROWS, FORBIDDEN_WORDS, POLITE
from tests.test_contrib_pycodecs import (
    CHARSET_BODIES,
    CHARSET_TYPES,
    NEEDS_DATA_PYTHON,
    codec_inputs,
    decode_text_expectation,
    forwarder_urlsplit_rule,
    label_variants,
    ported_codecs,
    python_lookup,
)
from tests.test_contrib_pycodecs import DATA as CODEC_DATA

PLUGIN = ROOT / "contrib" / "caido-xraygun-forwarder"
HARNESS = PLUGIN / "test" / "harness.mjs"
NODE = shutil.which("node")
SINK_PORT = 8923
TOKEN = "caido-ingest-token-0123456789"
POLITE_EXTRA = re.compile(r"[가-힣](해요)")
HANGUL = re.compile(r"[가-힣]")
PROSE_MARKS = re.compile(r"[!~]|->|=>")

pytestmark = pytest.mark.skipif(NODE is None, reason="node 없음 (Caido 플러그인 시험은 node 20 이상 필요)")


def run_node(cmd: dict, timeout: float = 90.0) -> dict:
    proc = subprocess.run([NODE, str(HARNESS)], input=json.dumps(cmd).encode("utf-8"), capture_output=True, timeout=timeout, cwd=str(PLUGIN), check=False)
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")[-3000:]
    return json.loads(proc.stdout.decode("utf-8"))


def call_core(calls: list[dict], **extra) -> list:
    out = run_node({"cmd": "call", "calls": calls, **extra})["results"]
    assert all(r["ok"] for r in out), [r for r in out if not r["ok"]][:3]
    return [r["value"] for r in out]


def B(data: bytes) -> dict:
    return {"$bytes": base64.b64encode(bytes(data)).decode("ascii")}


def unbytes(value):
    if isinstance(value, dict):
        if set(value) == {"$bytes"}:
            return base64.b64decode(value["$bytes"])
        return {k: unbytes(v) for k, v in value.items()}
    if isinstance(value, list):
        return [unbytes(v) for v in value]
    return value


def jwt(claims: dict, *, alg: str = "HS256", signature: str = "c2lnbmF0dXJlLXZhbHVlLTAxMjM0NTY3ODk") -> str:
    def seg(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")
    return f"{seg({'alg': alg, 'typ': 'JWT', 'kid': 'k1'})}.{seg(claims)}.{signature}"


JWT = jwt({"sub": "user-1", "iat": 1700000000, "exp": 1700007200, "aud": ["app", "web"]})
UNSIGNED = jwt({"sub": "x"}, alg="none", signature="")
HEAD, CLAIMS, SIG = JWT.split(".")


def validate_event(evt: dict) -> dict:
    """서버 수집 단계와 같은 순서: 봉투 검사 → 정규화 → 파생·마스킹 (Flow 생성)."""
    assert parsers.envelope_error(evt) is None, evt.get("flow_id")
    fd = parsers.normalize_event(evt)
    assert fd is not None and fd["kind"] in ("http", "websocket"), evt.get("flow_id")
    masking.derive_and_mask(fd)
    return fd


# ---------------------------------------------------------------------------- 수신기 (127.0.0.1:8923, 서버 수집 보호 규칙 재현)

def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Sink:
    """POST /api/flows 수신기: require_ingest_auth 의 Content-Length·8 MiB·Bearer 규칙과 decompress_ingest·parse_ingest_body 를 적용하고 기록.

    statuses 로 응답 코드를 차례로 지정, reject_over 는 이벤트 수가 더 많은 배치에 413, reject_bytes 는 본문이 더 큰 요청에 413."""

    def __init__(self, port: int | None = None, token: str | None = TOKEN) -> None:
        self.records: list[dict] = []
        self.statuses: list[int] = []
        self.reject_over: int | None = None
        self.reject_bytes: int | None = None
        self.token = token
        self.lock = threading.Lock()
        sink = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:
                declared = self.headers.get("Content-Length")
                raw = self.rfile.read(int(declared)) if declared and declared.isdigit() else b""
                rec = {"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "declared": declared, "raw": raw,
                       "status": 200, "doc": None, "error": None}
                status = 200
                auth = self.headers.get("Authorization") or ""
                scheme, _, value = auth.strip().partition(" ")
                if declared is None or not declared.strip().isdigit():
                    status = 411
                elif int(declared) > INGEST_MAX_BODY:
                    status = 413
                elif sink.token and (scheme.lower() != "bearer" or not hmac.compare_digest(value.strip().encode(), sink.token.encode())):
                    status = 401
                else:
                    try:
                        body = parse_ingest_body(decompress_ingest(raw, self.headers.get("Content-Encoding")))
                        rec["doc"] = {"schema": body.schema, "events": body.events, "batch": body.batch}
                    except ApiError as e:
                        status, rec["error"] = e.status_code, e.detail
                with sink.lock:
                    if status == 200 and sink.statuses:
                        status = sink.statuses.pop(0)
                    if status == 200 and sink.reject_over is not None and len(rec["doc"]["events"]) > sink.reject_over:
                        status = 413
                    if status == 200 and sink.reject_bytes is not None and len(raw) > sink.reject_bytes:
                        status = 413
                    rec["status"] = status
                    sink.records.append(rec)
                n = len(rec["doc"]["events"]) if rec["doc"] else 0
                reply = json.dumps({"ok": True, "accepted": n, "rejected": [], "session": "cap-test"} if status == 200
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

        candidates = [port] if port else [SINK_PORT, 0]
        self.server = None
        for candidate in candidates:
            try:
                self.server = Server(("127.0.0.1", candidate), Handler)
                break
            except OSError:
                continue
        assert self.server is not None, "수신기 포트 확보 실패"
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/api/flows"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def ok_events(self) -> list[dict]:
        with self.lock:
            return [e for r in self.records if r["status"] == 200 for e in r["doc"]["events"]]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def sink():
    s = Sink()
    yield s
    s.close()


def flow(i: int, *, host: str = "api.example.test", body: str | None = None, status: int = 200, extra_headers=None, path: str = "/v1/items",
         query: str = "lang=ko&access_token=abcdef0123456789", resp_body: str | None = None, resp_headers=None) -> dict:
    return {"request": {"id": str(i), "host": host, "tls": True, "method": "POST", "path": path, "query": query,
                        "headers": [["Host", host], ["Content-Type", "application/json"], ["Authorization", f"Bearer {JWT}"]] + (extra_headers or []),
                        "body": body if body is not None else json.dumps({"seq": i, "password": f"pw-{i}"}), "created_at_ms": 1700000000000 + i},
            "response": {"id": str(10000 + i), "status": status, "headers": resp_headers or [["Content-Type", "application/json"]],
                         "body": resp_body if resp_body is not None else json.dumps({"ok": True, "token": f"tok-secret-{i:04d}"}),
                         "created_at_ms": 1700000000050 + i}}


def deliver(sink_url: str, flows: list[dict], **cmd) -> dict:
    env = {"XRAYGUN_URL": sink_url, "XRAYGUN_INGEST_TOKEN": TOKEN, "XRAYGUN_BATCH_MS": "20", **cmd.pop("env", {})}
    base = {"cmd": "deliver", "env": env, "flows": flows, "backoff_ms": [10, 20, 40], "retry_backoff_ms": [50, 100, 200], "timeout_ms": 2000}
    base.update(cmd)
    return run_node(base)


# ---------------------------------------------------------------------------- 정적 검사·빌드

def test_package_layout_manifest_and_versions():
    for rel in ("manifest.json", "package.json", "build.mjs", "README.md", "src/core.js", "src/index.js", "src/pycodecs.js", "test/harness.mjs",
                "test/stubs/caido-http.mjs", "test/quickjs-check.mjs"):
        assert (PLUGIN / rel).is_file(), rel
    manifest = json.loads((PLUGIN / "manifest.json").read_text(encoding="utf-8"))
    # @caido/plugin-manifest 0.3.0 스키마: 필수 id·plugins·version, backend 플러그인 필수 entrypoint·id·kind·runtime(javascript)
    assert {"id", "plugins", "version"} <= set(manifest) and all(isinstance(manifest[k], str) and manifest[k] for k in ("id", "version"))
    assert set(manifest) <= {"id", "name", "version", "description", "author", "links", "plugins"}
    assert manifest["plugins"] == [{"id": "backend", "kind": "backend", "name": "backend", "entrypoint": "backend/index.js", "runtime": "javascript"}]
    package = json.loads((PLUGIN / "package.json").read_text(encoding="utf-8"))
    core = (PLUGIN / "src" / "core.js").read_text(encoding="utf-8")
    version = re.search(r'export const FORWARDER_VERSION = "([^"]+)";', core).group(1)
    assert manifest["version"] == package["version"] == version
    assert package["private"] is True and package["type"] == "module"
    assert not package.get("dependencies") and not package.get("devDependencies")


def test_mask_mode_values_and_default_match_the_addon():
    core = (PLUGIN / "src" / "core.js").read_text(encoding="utf-8")
    assert tuple(json.loads(re.search(r"export const MASK_MODES = (\[[^\]]*\]);", core).group(1))) == pa._MASK_MODES
    assert re.search(r'mask_mode: "([a-z]+)",', core).group(1) == pa.ForwarderSettings().mask_mode == "off"


def test_sources_are_self_contained_and_parse():
    core = (PLUGIN / "src" / "core.js").read_text(encoding="utf-8")
    index = (PLUGIN / "src" / "index.js").read_text(encoding="utf-8")
    data = (PLUGIN / "src" / "pycodecs.js").read_text(encoding="utf-8")
    # 순수 모듈 (Caido·node 공용): import 는 생성 자료 모듈 하나, 자료 모듈은 import 없음
    assert re.findall(r"^\s*import\b.*$", core, re.MULTILINE) == ['import { PYCODECS } from "./pycodecs.js";'] and "require(" not in core
    assert not re.search(r"^\s*import\b", data, re.MULTILINE) and re.findall(r"^export .*?=", data, re.MULTILINE) == ["export const PYCODECS ="]
    assert re.findall(r"^import .*$", index, re.MULTILINE) == ['import * as caidoHttp from "caido:http";',
                                                       'import { CaidoBridge, sdkLogger, setSha256 } from "./core.js";']
    assert 'await import("crypto")' in index and "export function init(sdk)" in index
    for text in (core, index):
        assert not re.search(r"from \"(?:node:|fs|path|http\b)", text)                    # node 전용 모듈 없음 (Caido QuickJS 런타임)
    for rel in ("src/core.js", "src/index.js", "src/pycodecs.js", "build.mjs", "test/harness.mjs", "test/stubs/caido-http.mjs", "test/quickjs-check.mjs"):
        proc = subprocess.run([NODE, "--check", str(PLUGIN / rel)], capture_output=True, check=False)
        assert proc.returncode == 0, (rel, proc.stderr.decode())
    # 유니코드(u) 정규식 문자 집합 안의 \- 는 QuickJS 가 거부한다 (Caido 런타임 = QuickJS)
    assert "\\-]" not in core and "\\-." not in core


def build_package(out_dir: Path) -> Path:
    proc = subprocess.run([NODE, str(PLUGIN / "build.mjs"), "--out", str(out_dir)], capture_output=True, timeout=60, cwd=str(PLUGIN), check=False)
    assert proc.returncode == 0, proc.stderr.decode()
    assert "패키지:" in proc.stdout.decode()
    return out_dir / "plugin_package.zip"


def test_build_produces_a_deterministic_plugin_package(tmp_path):
    first = build_package(tmp_path / "a")
    second = build_package(tmp_path / "b")
    assert first.read_bytes() == second.read_bytes()
    with zipfile.ZipFile(first) as z:
        assert z.testzip() is None
        assert [i.filename for i in z.infolist()] == ["manifest.json", "README.md", "backend/index.js"]
        assert json.loads(z.read("manifest.json")) == json.loads((PLUGIN / "manifest.json").read_text(encoding="utf-8"))
        assert z.read("README.md") == (PLUGIN / "README.md").read_bytes()
        bundle = z.read("backend/index.js").decode("utf-8")
    assert re.findall(r"^import .*$", bundle, re.MULTILINE) == ['import * as caidoHttp from "caido:http";']
    notice = (PLUGIN / "THIRD_PARTY_NOTICES.txt").read_text(encoding="utf-8").strip()          # Python 표준 라이브러리와 puff 의 고지는 배포 파일에도 남아야 함
    assert notice in bundle and "PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2" in notice and "Mark Adler" in notice
    assert "./core.js" not in bundle and "./pycodecs.js" not in bundle and "const PYCODECS = " in bundle and "export function init(sdk)" in bundle and not re.search(r"^export (?!function (init|activeBridge|caidoTransport)\b|async function caidoTransport\b)", bundle, re.MULTILINE)
    proc = subprocess.run([NODE, "--check", str(tmp_path / "a" / "plugin_package" / "backend" / "index.js")], capture_output=True, check=False)
    assert proc.returncode == 0, proc.stderr.decode()


# ---------------------------------------------------------------------------- mitmproxy 애드온과의 동등성

HEADER_CASES = [
    ("Authorization", "Bearer opaque-secret-value"), ("Authorization", "Basic dXNlcjpwYXNz"), ("Authorization", f"Bearer {JWT}"),
    ("Authorization", "Bearer <masked:12>"), ("authorization", "rawtoken"), ("Cookie", f"sid=abc123; jwt={JWT}"),
    ("Set-Cookie", "sid=0123456789abcdef; Path=/; HttpOnly; Secure; SameSite=Lax"), ("X-Api-Key", "AKIA-SECRET"), ("Cookie", "a=1; ; b; c=pw\U0001F600"),
    ("Set-Cookie", "novalue"), ("Proxy-Authorization", "Digest x=1"), ("Authorization", " Bearer  x "),
]
HEADER_NAMES = ["X-User-Password", "x-session-key", "Pin-Code", "x-map-pin", "content-type", "x-fcm-token", "X-Refresh-Token", "x-api-secret",
                "userPw", "X-Auth-Token", "x-주민번호", "SessionID", "x_api_key2", "Accept", "x-amz-security-token"]
PATHS = [f"/v1/items/{JWT}/a1B2c3D4e5F6g7H8i9J0k?lang=ko&access_token=abc%2Bdef&jwt={JWT}&q=hello+world", "/x?flag&k=v&code=",
         "/cb#access_token=frag-token-0123456789&token_type=bearer", "/a%2Fb/%E2%82%AC?token=%ED%95%9C%EA%B8%80&x=%zz", "?code=1", "/p/<masked:22>?k=1"]
URLS = ["https://user:pw@api.example.test:8443/x?code=12345&next=%2Fhome#frag", "com.example.app://callback?code=auth-code-0123456789&state=xyz",
        "https://app.example.test/home?token=tok-ref-0123456789&lang=ko", "http://[::1]:8080/a?password=x", "http://[bad/x?token=1", "https://x.test/?",
        "mailto:a@b.test", "//host/p?sid=1"]
TEXTS = [
    (json.dumps({"user": "alice", "password": "hunter2", "pin": 1234, "otp": None, "id_token": JWT, "note": "eyJnot.a-jwt"}), "application/json"),
    ("user=alice&password=hunter2&secret=", "application/x-www-form-urlencoded"),
    (('--b\r\nContent-Disposition: form-data; name="password"\r\n\r\nhunter2\r\n--b\r\nContent-Disposition: form-data; name="email"\r\n\r\n'
      'alice@demo.test\r\n--b--\r\n'), "multipart/form-data; boundary=b"),
    ('<?xml version="1.0"?><login><user>alice</user><password type="plain">hunter2</password><ns:token>abc</ns:token></login>', "application/xml"),
    (f"token {JWT} end", ""), (f"t={UNSIGNED}", ""), ("", ""), ('{"cardNumber": "4111-1111-1111-1111", "비밀번호": "1234", "x": [1,2]}', "application/json"),
    ('{"a":"\\"esc\\"","token":"v\\u00e9"}', "application/json"), ("password=pw&user=a b", ""), ('{"주민번호":"900101-1234567","emoji":"\U0001F600"}', ""),
]


def test_header_url_and_text_masking_match_the_mitmproxy_addon():
    calls: list[dict] = []
    for mode in ("full", "partial"):
        calls += [{"fn": "maskHeaderValue", "args": [n, v, mode]} for n, v in HEADER_CASES]
        calls += [{"fn": "maskPath", "args": [p, mode, []], "out_arg": 2} for p in PATHS]
        calls += [{"fn": "maskUrl", "args": [u, mode, []], "out_arg": 2} for u in URLS]
        calls += [{"fn": "maskText", "args": [t, mode, ct]} for t, ct in TEXTS]
    calls += [{"fn": "headerNeedsMask", "args": [n]} for n in HEADER_NAMES]
    got = iter(call_core(calls))
    for mode in ("full", "partial"):
        for n, v in HEADER_CASES:
            assert next(got) == pa._mask_header_value(n, v, mode), (n, v, mode)
        for fn, cases in ((pa._mask_path, PATHS), (pa._mask_url, URLS)):
            for value in cases:
                params: list[str] = []
                want = fn(value, mode, params)
                assert next(got) == {"value": want, "out": params}, (value, mode)
        for text, ct in TEXTS:
            assert next(got) == pa._mask_text(text, mode, ct), (text[:40], mode)
    for name in HEADER_NAMES:
        assert next(got) is pa._header_needs_mask(name), name


def test_jwt_binary_charset_utf8_and_hash_helpers_match_the_addon():
    rnd = random.Random(7)
    texts = [f"Bearer {JWT} and {UNSIGNED} and eyJbroken.zzzz", " ".join(jwt({"i": i}) for i in range(15)), jwt({"exp": 1700000450, "iat": 1700000000}),
             jwt({"exp": 1.5, "iat": 0, "aud": "x" * 200}), jwt({"aud": [1, None, True]}, alg=""), jwt({"nbf": 5}, signature="")]
    binaries = [(b"abc", "image/png"), (b"abc", "application/grpc"), (b"a\x00b", "text/plain"), ("é".encode("utf-16"), "text/plain; charset=utf-16"),
                (b"\xff\xfea\x00", ""), (b"\x01\x02\x03" * 10, "application/json"), (bytes(range(256)), ""), ("한글 본문 텍스트".encode(), ""), (b"", ""),
                (b"\x01\x02\x03\x04", ""), (bytes(rnd.randrange(256) for _ in range(300)), "application/x-unknown"), (b"\x80" * 120, ""),
                (("가" * 40 + "x" * 50).encode() + b"\xe0\x80", ""), (("é" * 60).encode()[:103] + b"zz", "")]
    decodes = [("caf\xe9".encode("latin-1"), "text/plain; charset=ISO-8859-1"), (b"\xef\xbb\xbfhello", ""), ("hi".encode("utf-16"), ""),
               (b"\xff ok", "text/plain; charset=bogus"), (b'{"password":"hunter2"}', "application/json; charset=idna"),
               (b"\x80abc\x81\x9d", "text/html; charset=windows-1252"), ("한글".encode("utf-16-be"), "text/plain; charset=UTF-16BE"),
               ("한글".encode("utf-16-le") + b"\x00", "text/plain;charset=utf-16le"), (b"\xe2\x82", ""), (b"\xf0\x9f\x98\x80\xf0\x9f", 'x; charset="utf8"'),
               (b"abc\x80", "x; charset=us-ascii"), (b"\xed\xa0\x80z", ""), (b"\xc0\xaf\xf5\xff", "text/plain; charset=UTF-8"), (b"\xfe\xff\x00a", "")]
    cuts = [("가나다", 4), ("abc", 10), ("\U0001F600\U0001F600", 5), ("a\U0001F600", 1), ("", 0), ("é" * 10, 7)]
    blobs = [b"", b"abc", bytes(55), bytes(56), bytes(64), bytes(rnd.randrange(256) for _ in range(70000))]
    calls = [{"fn": "deriveJwt", "args": [t, "w", []], "out_arg": 2} for t in texts]
    calls += [c for data, ct in binaries for c in ({"fn": "isBinary", "args": [B(data), ct]}, {"fn": "mostlyBinary", "args": [B(data)]})]
    calls += [{"fn": "decodeText", "args": [B(data), ct]} for data, ct in decodes]
    calls += [{"fn": "cutUtf8", "args": [t, n]} for t, n in cuts]
    calls += [c for b in blobs for c in ({"fn": "sha256HexJs", "args": [B(b)]}, {"fn": "base64Encode", "args": [B(b)]})]
    got = iter(call_core(calls))
    for text in texts:
        out: list[dict] = []
        pa._derive_jwt(text, "w", out)
        assert next(got)["out"] == json.loads(json.dumps(out)), text[:40]
    for data, ct in binaries:
        assert (next(got), next(got)) == (pa._is_binary(data, ct), pa._mostly_binary(data)), (data[:20], ct)
    for data, ct in decodes:
        assert next(got) == pa._decode_text(data, ct), (data, ct)
    for text, n in cuts:
        assert next(got) == pa._cut_utf8(text, n), (text, n)
    for blob in blobs:
        assert (next(got), next(got)) == (hashlib.sha256(blob).hexdigest(), base64.b64encode(blob).decode()), len(blob)


def _gzip_custom(data: bytes) -> bytes:
    head = b"\x1f\x8b\x08" + bytes([4 | 8 | 16 | 2]) + b"\x00\x00\x00\x00\x00\xff" + struct.pack("<H", 2) + b"ab" + b"f.txt\x00" + b"c\x00"
    head += struct.pack("<H", zlib.crc32(head) & 0xFFFF)
    packer = zlib.compressobj(6, zlib.DEFLATED, -15)
    return head + packer.compress(data) + packer.flush() + struct.pack("<II", zlib.crc32(data), len(data) & 0xFFFFFFFF)


class _AddonHeaders:
    def __init__(self, pairs):
        self.pairs = pairs

    def get(self, name, default=None):
        values = [v for k, v in self.pairs if k.lower() == name.lower()]
        return ", ".join(values) if values else default


class _AddonMessage:
    def __init__(self, raw, pairs):
        self.raw_content = raw
        self.headers = _AddonHeaders(pairs)


def test_bounded_content_decoding_matches_the_addon_capture_body():
    rnd = random.Random(11)
    text = (b"The quick brown fox jumps over the lazy dog. " * 2000)[:70000]
    noise = bytes(rnd.randrange(256) for _ in range(20000))
    raw_deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
    gz = gzip.compress(text, mtime=0)
    bomb_packer = zlib.compressobj(1, zlib.DEFLATED, 16 + zlib.MAX_WBITS)
    bomb = b"".join([bomb_packer.compress(bytes(1 << 20)) for _ in range(16)] + [bomb_packer.flush()])
    cases = [("gzip", gzip.compress(d, compresslevel=lvl, mtime=0)) for d in (text, noise, b"") for lvl in (0, 1, 9)]
    cases += [("deflate", zlib.compress(d, lvl)) for d in (text, noise) for lvl in (0, 6)]
    cases += [("deflate", raw_deflate.compress(text) + raw_deflate.flush()), ("gzip", _gzip_custom(text[:5000])), ("gzip", gz[:-4]), ("gzip", gz[:20]),
              ("gzip", gz[:-8] + b"\x00\x00\x00\x00" + gz[-4:]), ("gzip", gz + gzip.compress(b"second", mtime=0)), ("gzip", b"\x00\x01not-gzip"),
              ("x-gzip", gz), (" GZIP ", gz), ("br", b"\x8b\x02\x80hello\x03"), ("zstd", b"\x28\xb5\x2f\xfd"), ("identity", b"plain"), ("", b"plain"),
              ("deflate", b"\x78"), ("deflate", zlib.compress(text)[:-2]), ("deflate", b"plain text, not deflate"), ("gzip, br", gz), ("gzip", bomb)]
    limits = (48, 4096, 262144)
    calls = [{"fn": "captureBody", "args": [B(data), [["Content-Encoding", enc], ["Content-Type", "application/octet-stream"]], limit]}
             for enc, data in cases for limit in limits]
    got = iter(call_core(calls, native_sha256=True))
    for enc, data in cases:
        for limit in limits:
            want = pa._capture_body(_AddonMessage(data, [["Content-Encoding", enc], ["Content-Type", "application/octet-stream"]]), limit)
            assert unbytes(next(got)) == want, (enc, len(data), limit)
    bomb_snap = pa._capture_body(_AddonMessage(bomb, [["Content-Encoding", "gzip"]]), 48)
    assert bomb_snap["truncated"] is True and bomb_snap["size"] is None and len(bomb_snap["content"]) == 48 + pa.TEXT_SLACK


PARITY_FLOWS = [
    {"request": {"id": "41", "host": "api.example.test", "tls": True, "method": "POST", "path": "/v1/login",
                 "query": "lang=ko&access_token=abcdef0123456789&dup=1&dup=2&key=AIzaSyA-0123456789abcdefghijklmnopqrstu",
                 "headers": [["Host", "api.example.test"], ["Authorization", f"Bearer {JWT}"], ["Cookie", "sid=s3cr3t; theme=dark"], ["X-Dup", "1"],
                             ["x-dup", "2"], ["Content-Type", "application/x-www-form-urlencoded"],
                             ["Referer", "https://app.example.test/home?token=tok-ref-0123456789&lang=ko"]],
                 "body": "user=alice&password=hunter2", "created_at_ms": 1700000000123},
     "response": {"id": "42", "status": 200, "reason": "OK",
                  "headers": [["Content-Type", "application/json; charset=utf-8"], ["Set-Cookie", "sid=0123456789abcdef; Path=/; HttpOnly; Secure"],
                              ["Location", "com.example.app://callback?code=auth-code-0123456789&state=xyz"]],
                  "body": json.dumps({"ok": True, "token": "opaque-token-value-0123456789", "id_token": JWT}), "created_at_ms": 1700000000456,
                  "roundtrip_ms": 333}},
    {"request": {"id": "43", "host": "cdn.example.test", "port": 8080, "tls": False, "method": "GET", "path": "/img/a.png",
                 "headers": [["Host", "cdn.example.test:8080"]]},
     "response": {"id": "44", "status": 200, "headers": [["Content-Type", "image/png"]], "body_b64": base64.b64encode(bytes(range(256)) * 4).decode()}},
    {"request": {"id": "45", "host": "api.example.test", "tls": True, "path": "/gz", "headers": [["Host", "api.example.test"]]},
     "response": {"status": 200, "headers": [["Content-Type", "application/json"], ["Content-Encoding", "gzip"]],
                  "body_b64": base64.b64encode(gzip.compress(json.dumps({"password": "pw-123", "list": list(range(2000))}).encode(), mtime=0)).decode()}},
    {"request": {"id": "46", "host": "api.example.test", "tls": True, "method": "PUT", "path": "/big",
                 "headers": [["Host", "api.example.test"], ["Content-Type", "text/plain"]], "body": "x" * 70000},
     "response": {"status": 413, "reason": "Payload Too Large", "headers": [["Content-Type", "text/plain"]], "body": "too large"}},
    {"request": {"id": "47", "host": "10.0.2.2", "tls": True, "path": "/u/" + "A" * 24 + "/" + JWT, "headers": [["Host", "[::1]:8443"], ["X-JWT", JWT]],
                 "raw": False},
     "response": {"status": 204, "reason": "", "headers": [], "raw": False}},
]


@pytest.mark.parametrize("mode", ["full", "partial"])
def test_events_equal_the_addon_build_event_for_the_same_snapshot(mode):
    """가짜 Caido Request/Response → snapshotFromCaido → buildEvent(JS) 와, 같은 스냅숏을 애드온 build_event(Python)에 넣은 결과가 같다."""
    for limit in (48, 4096, 262144):
        results = run_node({"cmd": "snapshot", "flows": PARITY_FLOWS, "native_sha256": True,
                            "settings": {"mask_mode": mode, "body_limit": limit, "session": "cap-x", "listener": "127.0.0.1:8080"}})["results"]
        settings = pa.ForwarderSettings(session="cap-x", mask_mode=mode, body_limit=limit)
        for spec, result in zip(PARITY_FLOWS, results):
            snap = unbytes(result["snapshot"])
            want = json.loads(json.dumps(pa.build_event(snap, settings, source={"tool": "caido", "version": "0.53.1"})))
            assert result["event"] == want, (spec["request"]["id"], limit)
            validate_event(result["event"])
    first = results[0]["event"]
    assert first["source"] == {"tool": "caido", "version": "0.53.1"} and first["flow_type"] == "http" and first["live"] is True
    assert first["timestamp_created"] == 1700000000.123 and first["response"]["timestamp_end"] == 1700000000.456
    assert first["metadata"] == {"caido_request_id": "41", "caido_response_id": "42", "caido_roundtrip_ms": "333"}
    assert first["client"]["sockname"] == ["127.0.0.1", 8080] and first["server"]["address"] == ["api.example.test", 443]
    assert [v for k, v in first["request"]["headers"] if k.lower() == "x-dup"] == ["1", "2"]                   # 헤더 쌍의 순서·중복 유지
    assert first["request"]["http_version"] == "HTTP/1.1" and first["response"]["reason"] == "OK"
    assert first["derived"]["token_params"] == ["access_token", "key"] and first["derived"]["public_key_params"] == ["key"]
    assert first["derived"]["jwt"][0]["where"] == "authorization" and first["derived"]["jwt"][0]["age_hours"] == 2.0
    raw = json.dumps([r["event"] for r in results])
    assert not any(s in raw for s in ("hunter2", "s3cr3t", "opaque-token-value", "tok-ref-0123456789", "auth-code-0123456789", "abcdef0123456789", SIG))
    image = results[1]["event"]["response"]["body"]
    assert image["encoding"] == "base64" and base64.b64decode(image["text"]) == (bytes(range(256)) * 4)[:262144] and image["truncated"] is False
    assert results[2]["event"]["response"]["body"]["decoded"] is True and results[2]["event"]["response"]["body"]["encoding"] == "utf-8"
    assert results[3]["event"]["request"]["body"]["size"] == 70000 and results[3]["event"]["request"]["body"]["sha256"] == hashlib.sha256(b"x" * 70000).hexdigest()
    noraw = results[4]["event"]
    assert noraw["request"]["http_version"] is None and noraw["request"]["pretty_host"] == "::1" and noraw["request"]["host_header"] == "[::1]:8443"
    assert noraw["request"]["pretty_url"].startswith("https://[::1]:8443/u/<masked:24>/")


def _decoded_body(snap: dict | None, limit: int) -> str | None:
    """스냅숏 본문의 원문 텍스트 (본문 상한까지). 본문 없음·바이너리는 None."""
    if not snap or not snap["content"] or pa._is_binary(snap["content"], snap["ctype"]):
        return None
    return pa._cut_utf8(pa._decode_text(snap["content"][:limit + pa.TEXT_SLACK], snap["ctype"]), limit)


def test_off_mode_events_keep_raw_values_and_the_derived_block_of_full_mode():
    """기본 수준(off): 헤더·URL·쿼리·본문은 스냅숏 원문 그대로, derived 블록(JWT·토큰 쿼리 키·공개 키)과 본문 크기·해시·절단 표시는 full 과 동일,
    이벤트 전체는 애드온 off 결과와 동일. 서버 분석 태그는 서버 저장 수준과 무관하고 full 로 보낸 이벤트의 태그를 모두 포함 (원문을 받은 서버는
    일반 헤더·경로의 JWT 도 민감정보로 추가 판정, partial 전송과 동일). XRAYGUN_MASK_HEADERS 값은 off 에서 영향 없음."""
    flows = PARITY_FLOWS + KOREAN_FLOWS
    for limit in (48, 4096, 262144):
        off, bare, full = (run_node({"cmd": "snapshot", "flows": flows, "native_sha256": True, "settings": {"body_limit": limit, **extra}})["results"]
                           for extra in ({}, {"mask_mode": "off", "mask_headers": False}, {"mask_mode": "full"}))
        settings = pa.ForwarderSettings(mask_mode="off", body_limit=limit)
        for spec, result, plain, masked_result in zip(flows, off, bare, full):
            evt, masked_evt, snap = result["event"], masked_result["event"], unbytes(result["snapshot"])
            where = (spec["request"]["id"], limit)
            assert evt == plain["event"] == json.loads(json.dumps(pa.build_event(snap, settings, source={"tool": "caido", "version": "0.53.1"}))), where
            assert "<masked:" not in json.dumps(evt), where
            assert [evt["request"][k] for k in ("path", "url", "pretty_url", "headers")] == [snap["request"][k] for k in ("path", "url", "pretty_url", "headers")], where
            assert evt["response"]["headers"] == snap["response"]["headers"], where
            assert evt["request"]["query"] == [list(kv) for kv in parse_qsl(snap["request"]["path"].partition("?")[2], keep_blank_values=True)], where
            for side in ("request", "response"):
                text = _decoded_body(snap[side]["body"], limit)
                assert text is None or evt[side]["body"]["text"] == text, (where, side)
                assert {k: v for k, v in evt[side]["body"].items() if k != "text"} == {k: v for k, v in masked_evt[side]["body"].items() if k != "text"}
            assert evt["derived"] == {**masked_evt["derived"], "mask_mode": "off"}, where
            stored, judged = (masking.derive_and_mask(parsers.normalize_event(evt), mode=m) for m in ("off", "full"))
            seen = set(masking.derive_and_mask(parsers.normalize_event(masked_evt)).tags)
            assert stored.tags == judged.tags and seen <= set(stored.tags), (where, stored.tags, judged.tags, seen)
    login = off[0]["event"]
    assert login["request"]["body"]["text"] == "user=alice&password=hunter2" and ["access_token", "abcdef0123456789"] in login["request"]["query"]
    assert ["Authorization", f"Bearer {JWT}"] in login["request"]["headers"] and ["Cookie", "sid=s3cr3t; theme=dark"] in login["request"]["headers"]
    assert login["derived"]["token_params"] == ["access_token", "key"] and login["derived"]["public_key_params"] == ["key"]
    assert login["derived"]["jwt"][0]["alg"] == "HS256" and SIG not in json.dumps(login["derived"])
    assert "110-123-456789" in off[len(PARITY_FLOWS)]["event"]["response"]["body"]["text"]


def test_off_mode_keeps_urls_that_cannot_be_parsed_and_still_collects_token_params():
    got = iter(call_core([{"fn": fn, "args": [value, "off", []], "out_arg": 2} for fn, cases in (("maskPath", PATHS), ("maskUrl", URLS + BRACKET_URLS))
                          for value in cases]
                         + [{"fn": "maskHeaderPairs", "args": [[list(h) for h in HEADER_CASES], "off"]}]
                         + [{"fn": "maskText", "args": [text, "off", ct]} for text, ct in TEXTS]))
    with forwarder_urlsplit_rule():
        for fn, cases in ((pa._mask_path, PATHS), (pa._mask_url, URLS + BRACKET_URLS)):
            for value in cases:
                params: list[str] = []
                fn(value, "full", params)
                assert next(got) == {"value": value, "out": params}, value
    assert next(got) == [list(h) for h in HEADER_CASES]
    assert [next(got) for _ in TEXTS] == [text for text, _ct in TEXTS]


@pytest.mark.parametrize("mode", ["off", "full"])
def test_malformed_host_headers_are_not_bracketed_and_the_flow_is_stored(mode):
    """형식이 어긋난 Host 값(범위 밖·숫자 아닌 포트, 계정 포함)은 mitmproxy 처럼 괄호 없이 원문 그대로 URL 에 들어가고 서버가 해석 가능.
    "[호스트:99999]" 처럼 감싸면 원문을 받는 서버가 IPv6 오류로 흐름을 버림. IPv6 주소만 괄호로 감쌈."""
    shown = {"api.example.test:99999": "api.example.test:99999", "api.example.test:abc": "api.example.test:abc",
             "u:p@api.example.test": "u:p@api.example.test" if mode == "off" else "<masked:3>@api.example.test",
             "[2001:db8::10]:8443": "[2001:db8::10]:8443", "api.example.test:8443": "api.example.test:8443"}
    flows = [{"request": {"id": str(i), "host": "api.example.test", "tls": True, "path": "/v1/me", "query": "lang=ko", "headers": [["Host", host]]},
              "response": {"status": 200, "headers": [], "body": "ok"}} for i, host in enumerate(shown)]
    results = run_node({"cmd": "snapshot", "flows": flows, "settings": {"mask_mode": mode}})["results"]
    for (host, authority), result in zip(shown.items(), results):
        evt = result["event"]
        assert evt["request"]["host_header"] == host and evt["request"]["pretty_url"] == f"https://{authority}/v1/me?lang=ko", host
        stored = masking.derive_and_mask(parsers.normalize_event(evt), mode=mode)
        assert stored.request["url"] == f"https://{authority}/v1/me?lang=ko", host


def test_body_limit_truncation_binary_and_derived_fields_at_a_small_limit():
    results = run_node({"cmd": "snapshot", "flows": PARITY_FLOWS[:4], "settings": {"mask_mode": "full", "body_limit": 48}})["results"]
    form = results[0]["event"]["request"]["body"]
    assert form == {"present": True, "size": 27, "decoded": True, "sha256": hashlib.sha256(b"user=alice&password=hunter2").hexdigest(),
                    "content_type": "application/x-www-form-urlencoded", "truncated": False, "encoding": "utf-8", "text": "user=alice&password=<masked:7>"}
    resp = results[0]["event"]["response"]["body"]
    assert resp["truncated"] is True and len(resp["text"].encode()) <= 48 and resp["text"].startswith('{"ok": true, "token": "<masked:29>"')
    image = results[1]["event"]["response"]["body"]
    assert image["truncated"] is True and image["size"] == 1024 and base64.b64decode(image["text"]) == bytes(range(48))
    big = results[3]["event"]["request"]["body"]
    assert big["truncated"] is True and big["size"] == 70000 and big["text"] == "x" * 48


def test_snapshot_reads_header_records_chunked_bodies_and_http2_authority():
    plain = b'{"password":"chunked-pw"}'
    chunked_body = b"%x\r\n%s\r\n%x;ext=1\r\n%s\r\n0\r\n\r\n" % (7, plain[:7], len(plain) - 7, plain[7:])
    head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
    flows = [
        {"request": {"id": "1", "host": "api.example.test", "tls": True, "path": "/a", "headers": [["Host", "api.example.test"], ["X-Multi", "1"], ["x-multi", "2"]],
                     "raw": False},
         "response": {"status": 200, "headers": [["Content-Type", "application/json"], ["Transfer-Encoding", "chunked"]],
                      "body_b64": base64.b64encode(chunked_body).decode(), "raw_b64": base64.b64encode(head + chunked_body).decode()}},
        {"request": {"id": "2", "host": "api.example.test", "tls": True, "path": "/b", "headers": [["Content-Type", "text/plain"]],
                     "raw_b64": base64.b64encode(b"GET /b HTTP/2\r\n:authority: h2.example.test\r\nContent-Type: text/plain\r\n\r\n").decode()},
         "response": {"status": 200, "headers": [["Content-Type", "text/plain"], ["Transfer-Encoding", "chunked"]], "body": "not-chunked text body",
                      "raw_b64": base64.b64encode(b"HTTP/2 200\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n"
                                                  b"not-chunked text body").decode()}},
    ]
    a, b = (r["event"] for r in run_node({"cmd": "snapshot", "flows": flows, "settings": {"mask_mode": "full"}})["results"])
    assert a["request"]["headers"] == [["Host", "api.example.test"], ["X-Multi", "1"], ["X-Multi", "2"]]          # getHeaders() 기록 (raw 없음)
    assert a["response"]["body"]["text"] == '{"password":"<masked:10>"}' and a["response"]["body"]["size"] == 25     # chunked 해제 후 마스킹
    assert b["request"]["http_version"] == "HTTP/2" and b["request"]["host_header"] == "h2.example.test" and b["request"]["pretty_host"] == "h2.example.test"
    assert b["response"]["http_version"] == "HTTP/2" and b["response"]["reason"] == "" and b["response"]["body"]["text"] == "not-chunked text body"
    assert a["request"]["http_version"] is None and parsers.normalize_event(a)["request"]["http_version"] == ""         # raw 없음 → 버전 미상
    assert parsers.normalize_event(b)["request"]["http_version"] == "HTTP/2" and parsers.normalize_event(b)["request"]["host"] == "h2.example.test"


# ---------------------------------------------------------------------------- charset·URL·연결 키 (P13 FIX-contrib R-01·R-03·R-07·R-08)

@NEEDS_DATA_PYTHON
def test_charset_decoders_match_python_codecs_exhaustively():
    """이식한 코덱 전부 (UTF 계열·1바이트 표 73종·euc_kr·cp949): 전체 바이트, 한국어 코덱은 모든 2바이트 쌍(구분 바이트 두 종류)과 조합 순서열 주변
    무작위 열, UTF 계열은 서로게이트·잘린 열 위주 무작위 열이 bytes.decode(이름, "replace") 와 같다."""
    cases = [(key, row, data) for key, row in ported_codecs().items()
             for data in codec_inputs(row[1], "caido", 20 if row[1] == "table" else 1500)]
    got = call_core([{"fn": "decodeCodec", "args": [key, B(data)]} for key, _row, data in cases])
    bad = [(key, data[:24].hex()) for (key, row, data), value in zip(cases, got) if value != data.decode(row[0], "replace")]
    assert not bad, bad[:5]
    assert len(cases) > 15000


@NEEDS_DATA_PYTHON
def test_charset_labels_resolve_like_codecs_lookup():
    labels = label_variants()
    keys = call_core([{"fn": "lookupCharset", "args": [label]} for label in labels])
    for label, key in zip(labels, keys):
        if key in ("mbcs", "oem"):
            continue                       # Windows 전용 코덱: 이 환경의 codecs.lookup 은 실패, 자료는 미이식(본문 마스킹)
        assert (CODEC_DATA["codecs"][key][0] if key else None) == python_lookup(label), label
    assert len(labels) > 2000


@NEEDS_DATA_PYTHON
def test_decode_text_matches_the_addon_or_signals_masking_for_unported_codecs():
    cases = [(data, ct) for ct in CHARSET_TYPES for data in CHARSET_BODIES]
    got = call_core([{"fn": "decodeText", "args": [B(data), ct]} for data, ct in cases])
    for (data, ct), value in zip(cases, got):
        assert value == decode_text_expectation(data, ct), (ct, data[:20])
    assert any(v is None for v in got) and sum(v is not None for v in got) > len(got) // 2


EUCKR_JSON = '{"성명":"홍길동","계좌번호":"110-123-456789","비밀번호":"q1w2e3r4","안내":"'.encode("euc-kr") + bytes(
    [0xA4, 0xD4, 0xA4, 0xA1, 0xA4, 0xBF, 0xA4, 0xD4]) + b'"}'
CP949_FORM = "성명=홍길동&주민번호=900101-1234567&계좌=110-222-333333&비밀번호=pw-cp949-secret&별명=똠방".encode("cp949")
KOREAN_FLOWS = [
    {"request": {"id": "81", "host": "legacy.example.test", "tls": True, "path": "/my/account", "headers": [["Host", "legacy.example.test"]]},
     "response": {"status": 200, "headers": [["Content-Type", "application/json; charset=EUC-KR"]], "body_b64": base64.b64encode(EUCKR_JSON).decode()}},
    {"request": {"id": "82", "host": "legacy.example.test", "tls": True, "method": "POST", "path": "/legacy/join",
                 "headers": [["Host", "legacy.example.test"], ["Content-Type", "application/x-www-form-urlencoded; charset=ks_c_5601-1987"]],
                 "body_b64": base64.b64encode(CP949_FORM).decode()},
     "response": {"status": 200, "headers": [["Content-Type", "text/html; charset=cp949"]],
                  "body_b64": base64.b64encode("<html>똠방각하 가입 완료 홍길동 님</html>".encode("cp949")).decode()}},
    {"request": {"id": "83", "host": "api.example.test", "tls": True, "method": "POST", "path": "/v1/u16",
                 "headers": [["Host", "api.example.test"], ["Content-Type", "application/json; charset=utf-16-le"]],
                 "body_b64": base64.b64encode('{"password":"hunter2-utf16","token":"tok-utf16-abc-123"}'.encode("utf-16-le")).decode()},
     "response": {"status": 200, "headers": [["Content-Type", "text/plain; charset=x-unknown"]], "body_b64": base64.b64encode(b"\xed\xa0\x80ok").decode()}},
]
KOREAN_SECRETS = ["110-123-456789", "q1w2e3r4", "110-222-333333", "pw-cp949-secret", "900101-1234567", "hunter2-utf16", "tok-utf16-abc-123"]


@pytest.mark.parametrize("mode", ["full", "partial"])
def test_korean_legacy_charset_bodies_are_masked_like_the_addon(mode):
    """R-01: EUC-KR JSON(조합 순서열 포함)·ks_c_5601-1987 폼·cp949 HTML·utf-16-le JSON 의 이벤트가 애드온 build_event 와 같고, 서버 저장값
    (normalize_event + derive_and_mask)에 한국어 키(계좌번호·비밀번호·계좌)와 영문 키의 값이 남지 않는다."""
    results = run_node({"cmd": "snapshot", "flows": KOREAN_FLOWS, "native_sha256": True, "settings": {"mask_mode": mode}})["results"]
    settings = pa.ForwarderSettings(mask_mode=mode)
    for spec, result in zip(KOREAN_FLOWS, results):
        snap = unbytes(result["snapshot"])
        assert result["event"] == json.loads(json.dumps(pa.build_event(snap, settings, source={"tool": "caido", "version": "0.53.1"}))), spec["request"]["id"]
        stored = json.dumps(masking.derive_and_mask(parsers.normalize_event(result["event"])).to_dict(), ensure_ascii=False, default=str)
        for secret in KOREAN_SECRETS:
            assert secret not in stored and secret not in json.dumps(result["event"], ensure_ascii=False), (spec["request"]["id"], secret)
    first, second, third = (r["event"] for r in results)
    assert first["response"]["body"]["text"] == '{"성명":"홍길동","계좌번호":"<masked:14>","비밀번호":"<masked:8>","안내":"가"}'
    assert "계좌=<masked:14>" in second["request"]["body"]["text"] and "\ufffdc방" in second["request"]["body"]["text"]       # euc_kr: 똠 → 대체 문자 + c
    assert second["response"]["body"]["text"] == "<html>똠방각하 가입 완료 홍길동 님</html>"                                     # cp949: 확장 한글 그대로
    assert third["response"]["body"]["text"] == "\ufffd\ufffd\ufffdok"                                                       # 알 수 없는 charset → UTF-8 대체


def test_unported_charset_bodies_are_masked_whole_unless_plain_ascii():
    """이식하지 않은 Python 코덱(gbk·shift_jis·iso-2022-kr 등): 비ASCII 본문은 본문 창 전체를 자리표시자 하나로, 원문 그대로 해석되는 ASCII 본문은
    애드온과 같은 텍스트."""
    gbk = "账户 password=hunter2-gbk 中文".encode("gbk")
    flows = [
        {"request": {"id": "91", "host": "cn.example.test", "tls": True, "path": "/a", "headers": [["Host", "cn.example.test"]]},
         "response": {"status": 200, "headers": [["Content-Type", "text/plain; charset=gbk"]], "body_b64": base64.b64encode(gbk).decode()}},
        {"request": {"id": "92", "host": "cn.example.test", "tls": True, "path": "/b", "headers": [["Host", "cn.example.test"]]},
         "response": {"status": 200, "headers": [["Content-Type", "application/json; charset=gbk"]], "body": '{"password":"hunter2-ascii","n":1}'}},
        {"request": {"id": "93", "host": "kr.example.test", "tls": True, "path": "/c", "headers": [["Host", "kr.example.test"]]},
         "response": {"status": 200, "headers": [["Content-Type", "text/plain; charset=iso-2022-kr"]],
                      "body_b64": base64.b64encode("비밀번호=pw-2022".encode("iso2022_kr")).decode()}},
    ]
    results = run_node({"cmd": "snapshot", "flows": flows, "settings": {"mask_mode": "full", "body_limit": 4096}})["results"]
    first, second, third = (r["event"] for r in results)
    assert first["response"]["body"]["text"] == f"<masked:{len(gbk)}>" and first["response"]["body"]["encoding"] == "utf-8"
    assert first["response"]["body"]["size"] == len(gbk) and "hunter2" not in json.dumps(first)
    snap = unbytes(results[1]["snapshot"])
    want = json.loads(json.dumps(pa.build_event(snap, pa.ForwarderSettings(mask_mode="full", body_limit=4096), source={"tool": "caido", "version": "0.53.1"})))
    assert second == want and second["response"]["body"]["text"] == '{"password":"<masked:13>","n":1}'
    assert third["response"]["body"]["text"].startswith("<masked:") and "pw-2022" not in json.dumps(third)
    for evt in (first, second, third):
        validate_event(evt)
    # 원문 수준(off)에서도 해석을 보장할 수 없는 본문은 같은 자리표시자, ASCII 본문은 원문
    raw = [r["event"]["response"]["body"]["text"] for r in run_node({"cmd": "snapshot", "flows": flows, "settings": {"body_limit": 4096}})["results"]]
    assert raw == [first["response"]["body"]["text"], '{"password":"hunter2-ascii","n":1}', third["response"]["body"]["text"]]


BRACKET_URLS = [
    "http://[1.2.3.4]/cb?token=abc123", "https://[zz]/p/" + JWT, "http://user:pw[::1]@h/x", "http://[::1]x/?token=t-1", "http://a[::1]/?token=t-2",
    "http://[::1]:8080/?token=t-3", "http://[v1.x]/?token=t-4", "http://[V1.x]/?token=t-5", "http://[v1.]/?token=t-6", "http://[vg.x]/?token=t-7",
    "http://[fe80::1%25eth0]/?token=t-8", "http://[fe80::1%eth0]/?token=t-9", "http://[::ffff:1.2.3.4]/?token=t-10", "http://[::ffff:1.2.3.04]/?token=t-11",
    "http://[1:2:3:4:5:6:7:8:9]/?token=t-12", "http://u[x]@h/?token=t-13", "http://[::1]]/?token=t-14", "http://[[::1]/?token=t-15",
    "http://[0000:0000:0000:0000:0000:0000:0000:0001]/?token=t-16", "http://[1::2::3]/?token=t-17", "http://[v1. ]/?token=t-18",
]
FOLD_CASES = [
    ("maskQuery", ["sİd=s3cret-a&q=1", "full", []]), ("maskQuery", ["sıd=s3cret-b&q=1", "full", []]), ("maskQuery", ["apı_key=k3y-c", "full", []]),
    ("maskText", ['{"pİn":"1234","note":"x"}', "full", "application/json"]), ("maskText", ["pın=5678&x=1", "full", "application/x-www-form-urlencoded"]),
    ("maskText", ['--b\r\nContent-Dİsposition: form-data; name="password"\r\n\r\nhunter2-mp\r\n--b--\r\n', "full", "multipart/form-data; boundary=b"]),
    ("maskHeaderPairs", [[["X-Trace", "0\t\u0085İhttp://]Y"], ["X-Link", "see ıhttps://h/?token=t-fold"]], "full", True, []]),
]


def test_bracketed_hosts_and_ignorecase_letters_mask_like_python():
    """R-03: urlsplit 의 괄호 호스트 검사(_check_bracketed_netloc: IPv6·IPvFuture 만, '[' 앞·']' 뒤 문자 불허) 오류 → URL 전체 마스킹, Python re.I 의
    i 와 U+0130·U+0131 일치 (토큰 키·민감 키·multipart 머리·본문 속 URL 시작 위치)가 애드온과 같다. 괄호 URL 기준값은 플러그인이 구현한
    CPython 3.13 판정(IPvFuture 대문자 V 허용)으로 계산해 3.10·3.11 에서도 같은 기준 (forwarder_urlsplit_rule, P14)."""
    headers = [["Referer", u] for u in BRACKET_URLS]
    calls = [{"fn": "maskUrl", "args": [u, mode, []], "out_arg": 2} for u in BRACKET_URLS for mode in ("full", "partial")]
    calls.append({"fn": "maskHeaderPairs", "args": [headers, "full", True, []], "out_arg": 3})
    calls += [{"fn": fn, "args": args, **({"out_arg": len(args) - 1} if fn in ("maskQuery", "maskHeaderPairs") else {})} for fn, args in FOLD_CASES]
    got = iter(call_core(calls))
    with forwarder_urlsplit_rule():
        for url in BRACKET_URLS:
            for mode in ("full", "partial"):
                params: list[str] = []
                assert next(got) == {"value": pa._mask_url(url, mode, params), "out": params}, (url, mode)
        params = []
        assert next(got) == {"value": pa._mask_header_pairs(headers, "full", True, params), "out": params}
    for fn, args in FOLD_CASES:
        value = next(got)
        if fn == "maskQuery":
            params = []
            assert value == {"value": pa._mask_query(args[0], args[1], params), "out": params}, args[0]
        elif fn == "maskText":
            assert value == pa._mask_text(*args), args[0][:30]
        else:
            params = []
            assert value == {"value": pa._mask_header_pairs(args[0], args[1], args[2], params), "out": params}
    assert pa._mask_url("http://[1.2.3.4]/cb?token=abc123", "full", []) == "<masked:32>"


class _Client:
    """mitmproxy Client 의 _conn 이 읽는 속성만 (프록시 모드 없음)."""

    def __init__(self, sockname, tls):
        self.peername = None
        self.sockname = sockname
        self.tls = tls
        self.tls_established = tls


class _Server:
    def __init__(self, address, tls):
        self.peername = None
        self.address = address
        self.tls = tls
        self.tls_established = tls


_Client.__name__ = "Client"
_Server.__name__ = "Server"


def test_client_and_server_objects_carry_the_addon_connection_keys():
    """R-07: 플러그인의 client·server 사전이 애드온 _conn(Client)·_conn(Server) 와 같은 키·순서 (client.port 포함, Caido 는 소스 포트 미노출 → null).
    애드온 연결 사전의 형식이 바뀌면 이 시험이 실패한다."""
    evt = run_node({"cmd": "snapshot", "flows": PARITY_FLOWS[:1], "settings": {"listener": "127.0.0.1:8080"}})["results"][0]["event"]
    client = pa._conn(_Client(("127.0.0.1", 8080), True))
    server = pa._conn(_Server(("api.example.test", 443), True))
    assert list(evt["client"]) == list(client) and evt["client"] == json.loads(json.dumps(client))
    assert list(evt["server"]) == list(server) and evt["server"] == json.loads(json.dumps(server))
    assert "port" in evt["client"] and evt["client"]["port"] is None and "proxy_mode" not in evt["client"]


def test_tokens_with_control_characters_are_rejected_without_logging_the_value(sink):
    """R-05 (Caido 쪽): 줄바꿈·제어 문자·Latin-1 밖 문자가 든 XRAYGUN_INGEST_TOKEN → 설정 오류(값 대신 길이·위치·문자 번호), 이전 설정 유지 →
    전송은 계속 (전송 경로가 머리 값 오류로 멈추지 않음). 앞뒤 공백·줄바꿈은 지워서 그대로 사용."""
    bad_token = "bad-ingest-\n-value-0123456789"
    out = deliver(sink.url, [], phases=[
        {"flows": [flow(1)], "wait_sent": 1},
        {"env": {"XRAYGUN_INGEST_TOKEN": bad_token}, "force_refresh": True, "flows": [flow(2)], "wait_sent": 2},
        {"env": {"XRAYGUN_INGEST_TOKEN": "토큰-caido-0123456789"}, "force_refresh": True, "flows": [flow(3)], "wait_sent": 3},
        {"env": {"XRAYGUN_INGEST_TOKEN": f"  {TOKEN}\r\n"}, "force_refresh": True, "flows": [flow(4)], "wait_sent": 4},
    ])
    errors = [m for level, m in out["logs"] if level == "error"]
    assert errors == [
        f"[xraygun] 설정 오류: XRAYGUN_INGEST_TOKEN 값 ({len(bad_token)}자, {bad_token.index(chr(10)) + 1}번째 문자 U+000A) → 줄바꿈·제어 문자 없는 "
        "Latin-1 문자열 필요 → 이전 설정 유지",
        "[xraygun] 설정 오류: XRAYGUN_INGEST_TOKEN 값 (19자, 1번째 문자 U+D1A0) → 줄바꿈·제어 문자 없는 Latin-1 문자열 필요 → 이전 설정 유지",
    ]
    text = json.dumps(out, ensure_ascii=False)
    assert "bad-ingest-" not in text and "토큰-caido" not in text
    assert out["status"]["sent"] == 4 and out["status"]["failed"] == 0 and len(sink.ok_events()) == 4
    assert all(rec["headers"]["authorization"] == f"Bearer {TOKEN}" for rec in sink.records)
    assert call_core([{"fn": "tokenProblem", "args": ["abc\u00e9\u00ff"]}, {"fn": "tokenProblem", "args": ["a\u007fb"]}]) == [None, "3자, 2번째 문자 U+007F"]


# ---------------------------------------------------------------------------- 전송 (로컬 수신기)

@pytest.mark.parametrize("mode", ["off", "full"])
def test_batches_carry_content_length_bearer_token_and_respect_the_ingest_limits(sink, mode):
    env = {"XRAYGUN_BATCH_SIZE": "3", "XRAYGUN_SESSION": "cap-caido"}                                  # off 는 변수 없이 (기본값)
    out = deliver(sink.url, [], env=env if mode == "off" else {**env, "XRAYGUN_MASK_MODE": mode},
                  phases=[{"flows": [flow(i) for i in range(7)], "wait_sent": 7}])
    status = out["status"]
    assert status["sent"] == 7 and status["failed"] == 0 and status["dropped"] == 0 and out["pending"] == 0 and status["posts"] == len(sink.records) >= 3
    for rec in sink.records:
        assert rec["status"] == 200 and rec["declared"] is not None and int(rec["declared"]) == len(rec["raw"]) <= INGEST_MAX_BODY
        assert rec["headers"]["authorization"] == f"Bearer {TOKEN}" and rec["headers"]["user-agent"] == "xraygun-caido-forwarder/0.1.0"
        assert rec["headers"]["content-type"] == "application/json; charset=utf-8" and "content-encoding" not in rec["headers"]
        assert rec["doc"]["schema"] == "xraygun.flow/1" and rec["doc"]["batch"] is True and 1 <= len(rec["doc"]["events"]) <= min(3, INGEST_MAX_EVENTS)
    events = sink.ok_events()
    assert sorted(int(e["metadata"]["caido_request_id"]) for e in events) == list(range(7))
    for evt in events:
        fd = validate_event(evt)
        assert evt["session"] == "cap-caido" and fd["session"] == "cap-caido" and fd["source"]["tool"] == "caido"
        assert re.fullmatch(r"caido-[0-9a-f]{8}-\d+", evt["flow_id"]) and fd["dedupe_key"] == f"live|{evt['flow_id']}"
    raw = b"".join(r["raw"] for r in sink.records).decode()
    assert [s in raw for s in ("pw-3", "tok-secret-0003", "abcdef0123456789", SIG)] == [mode == "off"] * 4
    assert all(e["derived"]["mask_mode"] == mode and e["derived"]["token_params"] == ["access_token"] and e["derived"]["jwt"] for e in events)
    assert any(f"마스킹 {mode}," in m for _l, m in out["logs"])
    assert any("xraygun 전송 시작" in m and "토큰 설정" in m for _l, m in out["logs"]) and TOKEN not in json.dumps(out["logs"])


def test_token_falls_back_to_the_caido_process_environment(sink):
    out = deliver(sink.url, [flow(1)], env={"XRAYGUN_INGEST_TOKEN": ""}, os_env={"XRAYGUN_INGEST_TOKEN": TOKEN},
                  phases=[{"flows": [flow(1)], "wait_sent": 1}])
    assert out["status"]["sent"] == 1 and sink.records[0]["headers"]["authorization"] == f"Bearer {TOKEN}" and out["status"]["token"] == "설정"


def test_server_errors_are_retried_and_413_429_split_the_batch(sink):
    sink.statuses = [503, 502]
    out = deliver(sink.url, [], phases=[{"flows": [flow(i) for i in range(2)], "wait_sent": 2}], env={"XRAYGUN_BATCH_SIZE": "2"})
    assert out["status"]["sent"] == 2 and [r["status"] for r in sink.records] == [503, 502, 200] and out["status"]["failed"] == 0
    sink.records.clear()
    sink.reject_over = 2
    out = deliver(sink.url, [], phases=[{"flows": [flow(i) for i in range(8)], "wait_sent": 8}], env={"XRAYGUN_BATCH_SIZE": "8"})
    statuses = [r["status"] for r in sink.records]
    assert 413 in statuses and out["status"]["sent"] == 8 and out["status"]["failed"] == 0 and out["status"]["batch_limit"] <= 2
    assert sorted(int(e["metadata"]["caido_request_id"]) for e in sink.ok_events()) == list(range(8))
    assert any("수집 상한 응답(413) → 배치 분할 (8건 → 4+4건)" in m for _l, m in out["logs"])
    sink.records.clear()
    sink.reject_over = None
    sink.statuses = [429, 429, 429]
    out = deliver(sink.url, [], phases=[{"flows": [flow(i) for i in range(4)], "wait_sent": 4}], env={"XRAYGUN_BATCH_SIZE": "4"})
    assert [r["status"] for r in sink.records][:3] == [429, 429, 429] and out["status"]["sent"] == 4 and out["status"]["failed"] == 0


def test_single_event_rejected_413_is_resent_once_without_body_text(sink):
    sink.reject_bytes = 40000
    big = flow(1, body="z" * 60000, resp_body="y" * 60000)
    out = deliver(sink.url, [], phases=[{"flows": [big], "wait_sent": 1}])
    assert [r["status"] for r in sink.records] == [413, 200] and out["status"]["sent"] == 1
    evt = sink.ok_events()[0]
    assert evt["request"]["body"]["text"] == "" and evt["request"]["body"]["truncated"] is True and evt["request"]["body"]["size"] == 60000
    assert evt["response"]["body"]["sha256"] == hashlib.sha256(b"y" * 60000).hexdigest()
    validate_event(evt)


def test_client_errors_are_counted_as_failures_without_retry(sink):
    sink.token = "another-token-0000"
    out = deliver(sink.url, [], phases=[{"flows": [flow(1), flow(2)], "wait_ms": 400}], env={"XRAYGUN_BATCH_SIZE": "2"})
    assert [r["status"] for r in sink.records] == [401] and out["status"]["failed"] == 2 and out["status"]["sent"] == 0 and out["pending"] == 0
    assert any("xraygun 전송 실패 누적 2건: 수집 토큰 불일치(401) → Caido 환경 변수" in m for _l, m in out["logs"])


def test_connection_failures_hold_events_and_deliver_them_in_order(sink):
    out = deliver(sink.url, [], fail_first=3, retry_backoff_ms=[400, 400],
                  phases=[{"flows": [flow(i) for i in range(5)], "wait_held": 5, "wait_ms": 3000},
                          {"flows": [flow(i) for i in range(5, 8)], "wait_sent": 8, "wait_ms": 8000}],
                  env={"XRAYGUN_BATCH_SIZE": "3"})
    first, second = out["phases"]
    assert first["held"] == 5 and first["failed"] == 0 and first["dropped"] == 0 and first["outage"] is True
    assert second["sent"] == 8 and second["held"] == 0 and second["failed"] == 0 and out["pending"] == 0
    assert [int(e["metadata"]["caido_request_id"]) for e in sink.ok_events()] == list(range(8))           # 보존 이벤트 순서 유지
    messages = [m for _l, m in out["logs"]]
    assert any("수집 서버 연결 실패(ECONNREFUSED" in m and "대기열 보존" in m for m in messages)
    assert any(m.startswith("[xraygun] 수집 서버 재연결 → 보존 이벤트 전송 재개") for m in messages)


def test_real_connection_refusal_is_held_until_the_collector_starts():
    port = free_port()
    flows = [flow(i) for i in range(4)]
    cmd = {"cmd": "deliver", "env": {"XRAYGUN_URL": f"http://127.0.0.1:{port}/api/flows", "XRAYGUN_INGEST_TOKEN": TOKEN, "XRAYGUN_BATCH_MS": "20"},
           "backoff_ms": [10], "retry_backoff_ms": [100, 200, 300], "retry_min_gap_ms": 100, "timeout_ms": 1000,
           "phases": [{"flows": flows, "wait_sent": 4, "wait_ms": 15000}]}
    proc = subprocess.Popen([NODE, str(HARNESS)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=str(PLUGIN))
    proc.stdin.write(json.dumps(cmd).encode())
    proc.stdin.close()
    time.sleep(0.8)
    late = Sink(port=port)
    try:
        stdout = proc.stdout.read()
        assert proc.wait(timeout=60) == 0, proc.stderr.read().decode()
    finally:
        late.close()
        proc.stdout.close()
        proc.stderr.close()
    out = json.loads(stdout)
    assert out["status"]["sent"] == 4 and out["status"]["failed"] == 0 and out["pending"] == 0
    assert [int(e["metadata"]["caido_request_id"]) for e in late.ok_events()] == [0, 1, 2, 3]
    assert any("수집 서버 연결 실패(ECONNREFUSED" in m for _l, m in out["logs"])


def test_retention_cap_drops_only_the_excess_while_the_collector_is_down():
    port = free_port()
    out = run_node({"cmd": "deliver", "env": {"XRAYGUN_URL": f"http://127.0.0.1:{port}/api/flows", "XRAYGUN_QUEUE": "100", "XRAYGUN_BATCH_MS": "10"},
                    "fail_first": 100000, "retry_backoff_ms": [50], "backoff_ms": [5], "drain_ms": 200,
                    "phases": [{"flows": [flow(i, body="{}", resp_body="{}") for i in range(10)], "wait_held": 10, "wait_ms": 5000},
                               {"flows": [flow(i, body="{}", resp_body="{}") for i in range(10, 105)], "wait_ms": 100}]})
    assert out["phases"][0]["held"] == 10 and out["phases"][1]["held"] == 100 and out["phases"][1]["dropped"] == 5
    assert out["status"]["dropped"] == 5 and out["status"]["failed"] == 0 and out["pending"] == 100
    assert any("보존 대기열 상한 초과 → 이벤트 폐기 (이번 중단 폐기 1건" in m for _l, m in out["logs"])


def test_soft_limit_splits_batches_and_strips_a_single_oversized_event(sink):
    rnd = random.Random(5)
    blob = base64.b64encode(bytes(rnd.randrange(256) for _ in range(3 * 1024 * 1024))).decode()
    big = [{"request": {"id": str(i), "host": "cdn.example.test", "tls": True, "path": f"/f{i}", "headers": [["Host", "cdn.example.test"]]},
            "response": {"status": 200, "headers": [["Content-Type", "application/octet-stream"]], "body_b64": blob}} for i in range(3)]
    huge = {"request": {"id": "9", "host": "cdn.example.test", "tls": True, "method": "PUT", "path": "/up",
                        "headers": [["Host", "cdn.example.test"], ["Content-Type", "application/octet-stream"]], "body_b64": blob + blob[:4]},
            "response": {"status": 200, "headers": [["Content-Type", "application/octet-stream"]], "body_b64": blob}}
    out = deliver(sink.url, [], env={"XRAYGUN_BODY_LIMIT": str(4 * 1024 * 1024), "XRAYGUN_BATCH_SIZE": "10", "XRAYGUN_BATCH_MS": "200"},
                  phases=[{"flows": big + [huge], "wait_sent": 4, "wait_ms": 20000}])
    assert out["status"]["sent"] == 4 and out["status"]["failed"] == 0 and all(r["status"] == 200 for r in sink.records)
    assert all(int(r["declared"]) == len(r["raw"]) <= pa.POST_SOFT_LIMIT for r in sink.records) and len(sink.records) >= 3
    by_id = {e["metadata"]["caido_request_id"]: e for e in sink.ok_events()}
    assert by_id["0"]["response"]["body"]["encoding"] == "base64" and len(base64.b64decode(by_id["0"]["response"]["body"]["text"])) == 3 * 1024 * 1024
    stripped = by_id["9"]
    assert stripped["request"]["body"]["text"] == "" and stripped["response"]["body"]["text"] == "" and stripped["response"]["body"]["truncated"] is True
    assert any("단일 이벤트 전송 상한 초과 → 본문 텍스트 생략 후 전송" in m for _l, m in out["logs"])
    for evt in sink.ok_events():
        validate_event(evt)


def test_invalid_settings_keep_the_previous_ones_and_never_log_the_token(sink):
    secret = "tok-should-not-appear-0123456789"
    out = deliver(sink.url, [], env={"XRAYGUN_URL": "ftp://example.test/x", "XRAYGUN_BATCH_SIZE": "0", "XRAYGUN_MASK_MODE": "half",
                                     "XRAYGUN_INGEST_TOKEN": secret, "XRAYGUN_LISTENER": "nohost", "XRAYGUN_MASK_HEADERS": "maybe"},
                  phases=[{"flows": [], "wait_ms": 10},
                          {"env": {"XRAYGUN_URL": sink.url, "XRAYGUN_BATCH_SIZE": "5", "XRAYGUN_MASK_MODE": "partial", "XRAYGUN_LISTENER": "127.0.0.1:8080",
                                   "XRAYGUN_MASK_HEADERS": "false", "XRAYGUN_INGEST_TOKEN": TOKEN}, "force_refresh": True,
                           "flows": [flow(1)], "wait_sent": 1}])
    errors = [m for level, m in out["logs"] if level == "error"]
    assert errors == [
        '[xraygun] 설정 오류: XRAYGUN_URL 값 "ftp://example.test/x" → http:// 또는 https:// 주소 필요 → 이전 설정 유지',
        '[xraygun] 설정 오류: XRAYGUN_MASK_MODE 값 "half" → off, partial 또는 full 필요 → 이전 설정 유지',
        '[xraygun] 설정 오류: XRAYGUN_BATCH_SIZE 값 "0" → 1 이상 500 이하 정수 필요 → 이전 설정 유지',
        '[xraygun] 설정 오류: XRAYGUN_MASK_HEADERS 값 "maybe" → true 또는 false 필요 → 이전 설정 유지',
        '[xraygun] 설정 오류: XRAYGUN_LISTENER 값 "nohost" → 호스트:포트 형식 필요 (예: 127.0.0.1:8080) → 이전 설정 유지',
    ]
    assert out["phases"][0]["url"] == "http://127.0.0.1:8765/api/flows" and out["phases"][0]["token"] == "미설정"   # 기본값 유지 (토큰 포함)
    assert secret not in json.dumps(out)
    assert any("xraygun 전송 시작 → " + sink.url in m and "마스킹 partial" in m for _l, m in out["logs"])            # 첫 유효 설정 적용
    evt = sink.ok_events()[0]
    assert evt["derived"]["mask_mode"] == "partial" and evt["client"]["sockname"] == ["127.0.0.1", 8080]
    assert {k.lower(): v for k, v in evt["request"]["headers"]}["authorization"] == f"Bearer {JWT}"     # XRAYGUN_MASK_HEADERS=false: 원문
    assert evt["request"]["path"].endswith("access_token=<masked:16>")                                     # partial·full 의 URL 은 계속 마스킹 (애드온과 같음)


def test_scope_filter_own_traffic_project_change_and_remote_warning(sink):
    own_ua = flow(3, extra_headers=[["User-Agent", "xraygun-caido-forwarder/0.1.0"]])
    own_url = flow(4, host="127.0.0.1", path="/api/flows", query="")
    own_url["request"]["port"] = sink.port
    own_url["request"]["tls"] = False
    out = deliver(sink.url, [], env={"XRAYGUN_IN_SCOPE_ONLY": "true"}, out_of_scope=["tracker.example.test"],
                  phases=[{"flows": [flow(1), flow(2, host="tracker.example.test"), own_ua, own_url, {"project_change": True}, flow(1)],
                           "wait_sent": 2}])
    status = out["status"]
    assert status["sent"] == 2 and status["skipped_scope"] == 1 and status["skipped_self"] == 2
    ids = [e["flow_id"] for e in sink.ok_events()]
    assert len(set(ids)) == 2 and all(i.endswith("-1") for i in ids)                                          # 프로젝트 변경 → 접두 교체 (중복 제거 회피)
    assert any("범위 안 요청만" in m for _l, m in out["logs"]) and out["api"] == ["status"]
    remote = deliver("http://192.0.2.10:9/api/flows", [], phases=[{"flows": [], "wait_ms": 10}], drain_ms=50)
    warns = [m for level, m in remote["logs"] if level == "warn"]
    assert warns == [("[xraygun] 수집 주소가 루프백 외 호스트(192.0.2.10) → 수집 토큰 필수(traffic.allow_remote_ingest), 운영자 호스트의 ssh -L 터널 권장 "
                      "(xraygun 서버 포트의 adb reverse 금지)")]


# ---------------------------------------------------------------------------- 진입점 (caido:http 대체 모듈) 과 빌드 묶음

def _entry(sink: Sink, entry: Path | None = None, **extra) -> dict:
    cmd = {"cmd": "entry", "env": {"XRAYGUN_URL": sink.url, "XRAYGUN_INGEST_TOKEN": TOKEN, "XRAYGUN_BATCH_SIZE": "2", "XRAYGUN_BATCH_MS": "20"},
           "flows": [flow(i) for i in range(3)], "wait_sent": 3, **extra}
    if entry is not None:
        cmd["entry"] = str(entry)
    return run_node(cmd)


def _check_entry_result(out: dict, sink: Sink) -> None:
    assert out["status"]["sent"] == 3 and out["pending"] == 0 and out["status"]["failed"] == 0
    assert out["exported"] == ["activeBridge", "caidoTransport", "init"] and out["api"] == ["status"] and out["native_hash"] is True
    for call, rec in zip([c for c in out["fetch_calls"]], [r for r in sink.records]):
        assert call["method"] == "POST" and call["url"] == sink.url and call["body_type"] == "Blob" and call["signal"] is True
        assert call["blob_type"] == "application/json; charset=utf-8" and int(call["headers"]["content-length"]) == call["size"] == len(rec["raw"])
        assert call["headers"]["authorization"] == f"Bearer {TOKEN}"
    assert [len(r["doc"]["events"]) for r in sink.records] == [2, 1]
    for evt in sink.ok_events():
        assert validate_event(evt)["source"]["tool"] == "caido"


def test_entry_init_posts_through_caido_http_with_blob_bodies(sink):
    out = _entry(sink)
    assert out["hook_mode"] == "registerHooks"
    _check_entry_result(out, sink)


def test_built_bundle_runs_the_same_init_path(sink, tmp_path):
    build_package(tmp_path)
    _check_entry_result(_entry(sink, tmp_path / "plugin_package" / "backend" / "index.js"), sink)


def test_entry_loads_with_the_async_loader_hooks_of_older_node(sink):
    """node 20.6–22.14 (module.registerHooks 없음) 경로: module.register 비동기 로더로 caido:http 대체 모듈 적재."""
    out = _entry(sink, async_hooks=True)
    assert out["hook_mode"] == "register"
    _check_entry_result(out, sink)


def test_entry_fetch_failures_are_held_then_delivered(sink):
    out = _entry(sink, fail_first=3)                     # 배치당 3회 시도 모두 실패 → 연결 실패 보존 → 1초 뒤 재시도
    assert out["status"]["sent"] == 3 and out["status"]["failed"] == 0 and len(out["fetch_calls"]) == len(sink.records) + 3
    assert any("수집 서버 연결 실패(TypeError: fetch failed" in m for _l, m in out["logs"])


def test_entry_retries_without_content_length_when_the_runtime_rejects_the_header(sink):
    """caido:http 가 Content-Length 지정을 금지 헤더로 거부하는 경우(실기기 미검증): 1회 경고 후 헤더 없이 전송, 길이는 런타임이 본문으로 계산."""
    out = _entry(sink, reject_content_length=True)
    assert out["status"]["sent"] == 3 and out["status"]["failed"] == 0 and out["pending"] == 0
    first, *rest = out["fetch_calls"]
    assert "content-length" in first["headers"] and rest and all("content-length" not in c["headers"] for c in rest)
    assert all(r["status"] == 200 and int(r["declared"]) == len(r["raw"]) for r in sink.records)
    assert [m for level, m in out["logs"] if level == "warn"] == [
        "[xraygun] caido:http 가 Content-Length 헤더 지정을 거부 → 헤더 없이 본문 길이로 전송 (수집 서버 411 응답 시 Caido fetch 구현 확인)"]


# ---------------------------------------------------------------------------- 실제 xraygun 서버 수집 (POST /api/flows → 저장소)

def wait_for_stats(port: int, ready, timeout: float = 15.0) -> dict:
    """GET /api/flows/stats 를 ready(stats) 가 참이 될 때까지 0.05초 간격으로 읽는다 (상한 timeout 초, 넘으면 마지막 통계로 실패)."""
    deadline = time.monotonic() + timeout
    while True:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/flows/stats", timeout=10) as resp:
            stats = json.loads(resp.read())
        if ready(stats):
            return stats
        assert time.monotonic() < deadline, f"수집 저장 대기 {timeout}초 초과: {stats}"
        time.sleep(0.05)


@pytest.mark.parametrize(("worker_delay", "mode"), [(0.0, "off"), (0.5, "full")], ids=["idle-off", "slow-worker-full"])
def test_real_xraygun_server_ingests_the_forwarded_flows(tmp_path, worker_delay, mode):
    """실제 xraygun 수집 서버가 플러그인 전송분(원문)을 저장한다: 서버의 traffic.mask_mode 가 off 면 원문, full 이면 가린 값, 태그는 동일. slow-worker: 수집 워커 처리를 0.5초 늦춰 부하 상황을 재현 (전송 완료 응답 직후
    목록을 읽던 이전 시험은 이 경우 저장 전 목록을 읽어 실패, 지금은 /api/flows/stats 의 저장 완료를 기다린 뒤 읽음)."""
    from xraygun import flows as flows_pkg
    from xraygun.checklist import load_checklist
    from xraygun.config import TrafficConfig
    from xraygun.engine import Engine
    from xraygun.models import Target
    from xraygun.server import create_app, make_uvicorn_server

    evidence = tmp_path / "evidence"
    target = Target(platform="android", package="com.example.demoapp", device="demo", evidence_dir=str(evidence))
    svc = flows_pkg.FlowService(target, TrafficConfig(enabled=True, ingest_token=TOKEN, mask_mode=mode), evidence_dir=str(evidence))
    if worker_delay:
        process = svc._process_events

        def slow_process(*args, **kwargs):
            time.sleep(worker_delay)                          # 워커 스레드 (asyncio.to_thread) 안: 이벤트 루프는 막지 않는다
            return process(*args, **kwargs)

        svc._process_events = slow_process
    engine = Engine(load_checklist(str(ROOT / "tests" / "fixtures" / "cli_checklist.yaml")), target, run_on_start=False, device_poll=0,
                    watch_inputs=False, traffic=svc)
    try:
        port = SINK_PORT
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))
    except OSError:
        port = free_port()
    server = make_uvicorn_server(create_app(engine), "127.0.0.1", port)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 20
        while not server.started:
            assert time.monotonic() < deadline and thread.is_alive(), "xraygun 서버 시작 실패"
            time.sleep(0.05)
        url = f"http://127.0.0.1:{port}/api/flows"
        out = deliver(url, [], phases=[{"flows": [flow(i) for i in range(3)], "wait_sent": 3, "wait_ms": 15000}])
        assert out["status"]["sent"] == 3 and out["status"]["failed"] == 0 and out["status"]["rejected"] == 0
        # POST /api/flows 는 수집 대기열에 넣고 응답한다 (저장은 워커 스레드) → 저장 완료를 통계로 확인한 뒤 목록을 읽는다 (부하 시 경합 방지)
        stats = wait_for_stats(port, lambda st: st.get("sources", {}).get("caido", 0) >= 3)
        assert stats["sources"] == {"caido": 3} and stats["flows"] == 3, stats
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/flows?limit=50", timeout=10) as resp:
            listing = json.loads(resp.read())
        stored = [f for f in listing["flows"] if f.get("source_tool") == "caido"]
        assert len(stored) == 3 == listing["total"], listing
        assert all(f["host"] == "api.example.test" and f["scheme"] == "https" and "decrypted" in f["tags"] and "token_in_url" in f["tags"]
                   for f in stored)
        details = []
        for row in stored:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/flows/{row['id']}", timeout=10) as resp:
                details.append(json.loads(resp.read()))
        text = json.dumps(details)
        assert [s in text for s in ("pw-1", "tok-secret-0001", "abcdef0123456789", SIG)] == [mode == "off"] * 4
        assert all(d["source"]["tool"] == "caido" and d["source"]["kind"] == "live" and d["source"]["version"] == "0.53.1" for d in details), details[0]
        bad = deliver(url, [], env={"XRAYGUN_INGEST_TOKEN": "wrong-token-0000"}, phases=[{"flows": [flow(9)], "wait_ms": 500}])
        assert bad["status"]["failed"] == 1 and any("수집 토큰 불일치(401)" in m for _l, m in bad["logs"])
    finally:
        server.should_exit = True
        thread.join(timeout=20)
    assert not thread.is_alive()


# ---------------------------------------------------------------------------- 표현 규칙 (README·manifest·소스의 한국어 문구)

def _js_prose_segments(line: str) -> list[str]:
    """한 줄의 문자열 리터럴('…', "…", `…`)과 // 주석 구간 (코드의 ! 연산자 등은 제외)."""
    segments: list[str] = []
    i = 0
    while i < len(line):
        ch = line[i]
        if line.startswith("//", i):
            segments.append(line[i:])
            break
        if ch in "'\"`":
            j = i + 1
            while j < len(line) and line[j] != ch:
                j += 2 if line[j] == "\\" else 1
            segments.append(line[i:j + 1])
            i = j + 1
            continue
        i += 1
    return segments


def test_korean_text_follows_the_writing_rules():
    files = ["README.md", "manifest.json", "build.mjs", "src/core.js", "src/index.js", "src/pycodecs.js", "test/harness.mjs", "test/stubs/caido-http.mjs",
             "test/quickjs-check.mjs"]
    violations = []
    for rel in files:
        text = (PLUGIN / rel).read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), 1):
            if POLITE.search(line) or POLITE_EXTRA.search(line) or EMOJI.search(line) or FORBIDDEN_WORDS.search(line) or FORBIDDEN_ARROWS.search(line):
                violations.append(f"{rel}:{lineno}: {line.strip()[:100]}")
        if rel.endswith((".md", ".json")):
            violations += [f"{rel}:{n}: {line.strip()[:100]}" for n, line in enumerate(text.splitlines(), 1)
                           if HANGUL.search(line) and PROSE_MARKS.search(line.replace("<!--", "").replace("-->", ""))]
        else:
            violations += [f"{rel}:{n}: {seg[:100]}" for n, line in enumerate(text.splitlines(), 1) if HANGUL.search(line)
                           for seg in _js_prose_segments(line) if HANGUL.search(seg) and PROSE_MARKS.search(seg)]
    assert not violations, "\n".join(violations)
    readme = (PLUGIN / "README.md").read_text(encoding="utf-8")
    for needle in ("실기기 미검증", "XRAYGUN_INGEST_TOKEN", "XRAYGUN_URL", "node build.mjs", "plugin_package.zip", "xraygun.flow/1", "onInterceptResponse",
                   "caido:http", "tests/test_contrib_caido.py"):
        assert needle in readme, needle
