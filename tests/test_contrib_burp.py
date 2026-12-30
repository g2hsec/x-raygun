"""Burp Suite Montoya 전송 확장(contrib/burp-xraygun-forwarder) 시험 (P13 F2, DESIGN §6.3 (a) 의 Burp 실시간 경로).

- 정적 (언제나): JUnit 골든 이벤트(src/test/resources/golden/expected/*.json)가 xraygun 수집 계약을 통과
  (parsers.envelope_error · normalize_event · server.parse_ingest_body · masking.derive_and_mask), 같은 캡처를 proxy_addon.build_event 에
  넣은 결과와 일치 (프로젝트 venv 는 Brotli 해제 대신 평문, XRAYGUN_MITM_PYTHON 인터프리터는 mitmproxy 의 brotli 로 실제 해제), 사례별
  비밀값 미노출 (골든 사례의 마스킹 수준은 full·partial), 기본 수준 off 는 원문 전송에 derived 블록 동일, Java 상수·규칙 집합과 애드온 상수
  일치, 표현 규칙 (README·Java 한국어 문자열·사례 설명).
- Gradle·Java 가 있을 때: 원본 트리를 더럽히지 않는 빌드 디렉터리(-Pxraygun.buildDir)로 gradle test jar 실행 (--offline 우선, 의존성
  해석 실패만 건너뜀). 실행 동안 실제 xraygun 수집 서버(create_app + 실제 FlowService, uvicorn 127.0.0.1:8927–8929, Bearer 토큰)를 띄워
  LiveSinkTest 가 골든 사례 전부를 JDK HttpClient 로 보내고, 서버 저장소에서 플로우·태그·마스킹을 확인한다. jar 구성(Main-Class,
  Brotli 포함, Montoya 미포함)과 java -jar 연결 시험(토큰 일치 0, 불일치 1)도 확인한다.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
import zipfile

import httpx
import pytest

import xraygun.proxy_addon as pa
from xraygun.checklist import load_checklist
from xraygun.config import TrafficConfig
from xraygun.engine import Engine
from xraygun.flows import FlowService, masking, parsers
from xraygun.models import Target
from xraygun.server import create_app, make_uvicorn_server, parse_ingest_body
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

PROJECT = ROOT / "contrib" / "burp-xraygun-forwarder"
GOLDEN = PROJECT / "src" / "test" / "resources" / "golden"
JAVA_MAIN = PROJECT / "src" / "main" / "java" / "com" / "xraygun" / "burp"
JAVA_CORE = JAVA_MAIN / "core"
FIXTURE = ROOT / "tests" / "fixtures" / "cli_checklist.yaml"
PORTS = (8927, 8928, 8929)
SINK_TOKEN = "burp-sink-token-0123456789abcdef"
CASES = json.loads((GOLDEN / "cases.json").read_text(encoding="utf-8"))["cases"]
CASE_NAMES = [c["name"] for c in CASES]

EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿⭐⭕‼⁉™ℹ↔-↪⌚-⏿▪-◾]")
POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|세요|십시오|해요)")
FORBIDDEN_WORDS = re.compile(r"(?<![A-Za-z])AI(?![A-Za-z])|인공지능|스마트")
FORBIDDEN_ARROWS = re.compile("[←↔⇒]")
PROSE_MARKS = re.compile(r"[!~]|->|=>")
HANGUL = re.compile("[가-힣]")
JAVA_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"')

# 같은 캡처 → proxy_addon.build_event 입력 스냅숏. 프로젝트 venv 에서 exec 하고, XRAYGUN_MITM_PYTHON 인터프리터에서도 그대로 실행한다.
PARITY_SCRIPT = r'''
import base64, ipaddress, json, re, sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(ROOT_DIR)
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import xraygun.proxy_addon as pa


class FakeHeaders:
    def __init__(self, pairs):
        self.pairs = pairs

    def get(self, name, default=None):
        vals = [v for k, v in self.pairs if k.lower() == name.lower()]
        return ", ".join(vals) if vals else default


class FakeMsg:
    def __init__(self, raw, pairs):
        self.raw_content = raw
        self.headers = FakeHeaders(pairs)


def dechunk(body):
    out = bytearray(); pos = 0; n = len(body)
    while pos < n:
        line_end = body.find(b"\n", pos)
        if line_end < 0:
            out.extend(body[pos:]); break
        size_text = body[pos:line_end].rstrip(b"\r").split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            out.extend(body[pos:]); break
        pos = line_end + 1
        if size == 0:
            break
        out.extend(body[pos:pos + size]); pos += size
        if body[pos:pos + 2] == b"\r\n":
            pos += 2
        elif body[pos:pos + 1] == b"\n":
            pos += 1
    return bytes(out)


def body_bytes(spec):
    if spec is None:
        return b""
    if spec.get("text") is not None:
        return spec["text"].encode("utf-8")
    if spec.get("b64") is not None:
        return base64.b64decode(spec["b64"])
    r = spec["repeat"]
    return (r["text"] * r["count"]).encode("utf-8")


def snap_body(spec, pairs, limit):
    raw = body_bytes(spec)
    if "chunked" in (FakeHeaders(pairs).get("transfer-encoding", "") or "").lower():
        raw = dechunk(raw)
    enc = (FakeHeaders(pairs).get("content-encoding", "") or "").strip().lower()
    if spec is not None and spec.get("parity_plain_b64") and enc == "br" and pa._codec("brotli") is None:
        plain = base64.b64decode(spec["parity_plain_b64"])       # mitmproxy(brotli) 없는 인터프리터: 해제 결과를 평문으로 대신
        return {"content": plain, "decoded": True, "ctype": FakeHeaders(pairs).get("content-type", ""), "size": len(plain), "sha256": None}
    return pa._capture_body(FakeMsg(raw, pairs), limit)


def default_port(scheme):
    return {"http": 80, "https": 443}.get(scheme)


def unparse(scheme, host, port, path):
    try:
        ipaddress.IPv6Address(host)
        h = f"[{host}]"
    except ValueError:
        h = host                                                               # IPv6 주소가 아닌 Host 값은 원문 그대로
    return f"{scheme}://{h if default_port(scheme) == port else f'{h}:{port}'}{path}"


AUTHORITY = re.compile(r"^(?P<host>[^:]+|\[.+\])(?::(?P<port>\d+))?$")


def parse_authority(a):
    m = AUTHORITY.match(a)
    if not m:
        return a, None
    host = m.group("host")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host, int(m.group("port")) if m.group("port") else None


def origin_form(path):
    if path.lower().startswith(("http://", "https://")):
        p = urlsplit(path)
        return (p.path or "/") + (f"?{p.query}" if p.query else "")
    return path or "/"


class Client:
    """mitmproxy.connection.Client 의 _conn 이 읽는 속성만 (프록시 모드 없음 → proxy_mode·mode 키 없음, port 는 peername[1])."""

    def __init__(self, peername, sockname, tls):
        self.peername = peername
        self.sockname = sockname
        self.tls = tls
        self.tls_established = tls


class Server:
    """mitmproxy.connection.Server 의 _conn 이 읽는 속성만 (address 포함, timestamp_tcp_setup 없음)."""

    def __init__(self, peername, address, tls):
        self.peername = peername
        self.address = address
        self.tls = tls
        self.tls_established = tls


def connections(c):
    """Burp 캡처 → 애드온 _conn(client)·_conn(server) (애드온 연결 사전 형식이 바뀌면 골든 동일성 시험이 바로 실패)."""
    client = pa._conn(Client((c["client_ip"], None) if c.get("client_ip") else None, parse_listener(c.get("listener")), c["secure"]))
    server = pa._conn(Server((c["server_ip"], c["port"]) if c.get("server_ip") else None, (c["host"], c["port"]), c["secure"]))
    return client, server


def parse_listener(text):
    if not text:
        return None
    head, sep, port = text.strip().rpartition(":")
    if not sep or not head:
        return None
    if head.startswith("[") and head.endswith("]"):
        head = head[1:-1]
    try:
        return head, int(port)
    except ValueError:
        return None


def secs(ms):
    return None if ms is None else ms / 1000.0


def python_event(case):
    """Burp 캡처 사례 → 애드온 스냅숏 → pa.build_event (Burp 대응 규칙: README '이벤트 대응' 표)."""
    s = case["settings"]; c = case["capture"]; limit = s["body_limit"]
    req = c["request"]; resp = c["response"]
    scheme = "https" if c["secure"] else "http"
    path = origin_form(req["path"])
    host_header = FakeHeaders(req["headers"]).get("host")
    url = unparse(scheme, c["host"], c["port"], "" if path == "*" else path)
    pretty_host, pretty_url = c["host"], url
    if host_header:
        ph, pp = parse_authority(host_header)
        pretty_host = ph
        pretty_url = unparse(scheme, ph, pp or default_port(scheme) or 443, "" if path == "*" else path)
    client, server = connections(c)
    t = c["times_ms"]
    meta = {"burp_message_id": str(c["message_id"])}
    if c.get("listener"):
        meta["burp_listener"] = c["listener"]
    snap = {"kind": "http", "event": "response", "flow_id": c["flow_id"], "flow_type": "http", "live": True, "is_replay": None, "marked": "",
            "comment": (c.get("notes") or "")[:200], "metadata": meta,
            "timestamp_created": secs(t["request_received"] if t["request_received"] is not None else t["response_sent"]),
            "client": client, "server": server,
            "request": {"method": req["method"], "scheme": scheme, "host": c["host"], "pretty_host": pretty_host, "host_header": host_header,
                        "port": c["port"], "path": path, "url": url, "pretty_url": pretty_url, "http_version": req["http_version"],
                        "headers": [list(p) for p in req["headers"]], "timestamp_start": secs(t["request_received"]),
                        "timestamp_end": secs(t["request_sent"]), "body": snap_body(req["body"], req["headers"], limit)},
            "response": {"status_code": resp["status"], "reason": resp["reason"], "http_version": resp["http_version"],
                         "headers": [list(p) for p in resp["headers"]], "timestamp_start": secs(t["response_received"]),
                         "timestamp_end": secs(t["response_sent"]), "body": snap_body(resp["body"], resp["headers"], limit)},
            "error": None, "websocket": None,
            "cfg": {"mode": s["mask_mode"], "limit": limit, "mask_headers": s["mask_headers"], "session": s["session"]}}
    settings = pa.ForwarderSettings(mask_mode=s["mask_mode"], body_limit=limit, mask_headers=s["mask_headers"], session=s["session"])
    return json.loads(json.dumps(pa.build_event(snap, settings, source={"tool": "burp", "version": c["burp_version"]}), ensure_ascii=False))


def all_events(cases_path):
    cases = json.loads(Path(cases_path).read_text(encoding="utf-8"))["cases"]
    return {c["name"]: python_event(c) for c in cases}
'''


def parity_namespace() -> dict:
    ns: dict = {"ROOT_DIR": str(ROOT)}
    exec(compile(PARITY_SCRIPT, "parity_script", "exec"), ns)     # noqa: S102 - 시험 내부 고정 코드
    return ns


def golden(name: str) -> dict:
    return json.loads((GOLDEN / "expected" / f"{name}.json").read_text(encoding="utf-8"))


def golden_events() -> list[dict]:
    return [golden(name) for name in CASE_NAMES]


def case(name: str) -> dict:
    return next(c for c in CASES if c["name"] == name)


# ---------------------------------------------------------------------------- 수집 계약

def test_every_case_has_one_golden_file_and_no_stale_files():
    assert len(CASES) >= 17 and len(set(CASE_NAMES)) == len(CASE_NAMES)
    assert sorted(p.stem for p in (GOLDEN / "expected").glob("*.json")) == sorted(CASE_NAMES)


@pytest.mark.parametrize("name", CASE_NAMES)
def test_golden_event_passes_the_ingest_contract(name):
    evt = golden(name)
    assert evt["schema"] == "xraygun.flow/1" and evt["event"] == "response" and evt["source"] == {"tool": "burp", "version": case(name)["capture"]["burp_version"]}
    assert parsers.envelope_error(evt) is None
    fd = parsers.normalize_event(evt)
    assert fd is not None and fd["kind"] == "http" and fd["source"]["tool"] == "burp" and fd["dedupe_key"] == f"live|{evt['flow_id']}"
    assert fd["request"]["host"] == case(name)["capture"]["host"] and fd["response"]["status"] == case(name)["capture"]["response"]["status"]
    flow = masking.derive_and_mask(fd)
    assert flow.request["host"] == fd["request"]["host"]
    body = json.dumps({"schema": "xraygun.flow/1", "events": [evt]}, ensure_ascii=False).encode("utf-8")
    parsed = parse_ingest_body(body)
    assert parsed.batch and parsed.events == [evt]


def test_golden_batch_of_all_cases_is_one_valid_ingest_body():
    events = golden_events()
    raw = json.dumps({"schema": "xraygun.flow/1", "events": events}, ensure_ascii=False).encode("utf-8")
    assert len(raw) < 8 * 1024 * 1024 and len(parse_ingest_body(raw).events) == len(CASES)


def test_server_side_derivation_sees_the_forwarded_signals():
    """derived 블록(JWT·토큰 키)·평문·Basic 인증 신호가 서버 분석까지 이어진다 (마스킹된 값만 전송)."""
    tags = {name: set(masking.derive_and_mask(parsers.normalize_event(golden(name))).tags) for name in CASE_NAMES}
    assert {"jwt", "token_in_url"} <= tags["login_form_full"]
    assert {"jwt", "jwt_alg_none", "jwt_no_exp", "token_in_url"} <= tags["login_json_partial"]
    assert "cleartext" in tags["http_cleartext_ipv6"] and "cleartext" not in tags["login_form_full"]
    assert "basic_auth" in tags["headers_unmasked"] and "basic_auth" not in tags["login_form_full"]
    assert "token_in_url" in tags["public_key_query"]
    ipv6 = parsers.normalize_event(golden("http_cleartext_ipv6"))
    assert ipv6["client"]["ip"] == "::1" and ipv6["request"]["url"] == "http://[2001:db8::10]:8080/plain/login?q=1"
    assert parsers.normalize_event(golden("login_form_full"))["source"]["listener"] == "127.0.0.1:8080"
    unknown = parsers.normalize_event(golden("no_request_record"))
    assert unknown["client"]["ip"] is None and unknown["session"] == "cap-burp" and unknown["ts"] == 1763450009.999


@pytest.mark.parametrize("name", CASE_NAMES)
def test_case_secrets_never_reach_the_golden_event(name):
    text = (GOLDEN / "expected" / f"{name}.json").read_text(encoding="utf-8")
    for secret in case(name)["secrets"]:
        assert secret not in text, secret


def test_bodies_keep_size_hash_and_truncation_semantics():
    trunc = golden("gzip_truncated")["response"]["body"]
    assert trunc["size"] is None and trunc["truncated"] is True and trunc["decoded"] is True and len(trunc["text"].encode()) <= 64
    large = golden("large_identity")["response"]["body"]
    assert large["size"] == 8 * 750000 and large["truncated"] is True and len(large["text"].encode()) <= 1024
    import hashlib
    assert large["sha256"] == hashlib.sha256(("xraygun-" * 750000).encode()).hexdigest()
    png = golden("binary_png")["response"]["body"]
    assert png["encoding"] == "base64" and png["truncated"] is True
    undecodable = golden("undecodable_bodies")
    assert undecodable["request"]["body"]["decoded"] is False and undecodable["response"]["body"]["decoded"] is False
    assert "안녕하세요" in golden("chunked_text")["response"]["body"]["text"]
    assert "가나다" in golden("utf16_no_bom")["response"]["body"]["text"]
    assert golden("brotli_json")["response"]["body"]["decoded"] is True and "brotli-refresh-secret" not in json.dumps(golden("brotli_json"))


# ---------------------------------------------------------------------------- proxy_addon 와의 동일성

def test_golden_events_equal_proxy_addon_build_event_for_the_same_capture():
    ns = parity_namespace()
    for c in CASES:
        assert ns["python_event"](c) == golden(c["name"]), c["name"]


def with_mode(c: dict, mode: str) -> dict:
    return {**c, "settings": {**c["settings"], "mask_mode": mode}}


def test_off_mode_events_keep_raw_values_and_the_golden_derived_block():
    """수준 off 의 기준값(애드온 build_event): 원문 헤더·경로·본문, derived 블록·본문 크기·해시는 골든(full·partial)과 동일, 서버 분석 태그는 서버
    저장 수준과 무관. Java 출력과의 동일성은 test_java_off_mode_events_equal_the_addon_for_every_case (Gradle 필요)."""
    ns = parity_namespace()
    for c in CASES:
        evt, kept = ns["python_event"](with_mode(c, "off")), golden(c["name"])
        assert "<masked:" not in json.dumps(evt) and evt["derived"] == {**kept["derived"], "mask_mode": "off"}, c["name"]
        for side in ("request", "response"):
            assert evt[side]["headers"] == [list(h) for h in c["capture"][side]["headers"]], c["name"]
            assert {k: v for k, v in evt[side]["body"].items() if k != "text"} == {k: v for k, v in kept[side]["body"].items() if k != "text"}, c["name"]
        assert evt["request"]["path"] == ns["origin_form"](c["capture"]["request"]["path"]), c["name"]
        stored, judged = (masking.derive_and_mask(parsers.normalize_event(evt), mode=mode) for mode in ("off", "full"))
        assert stored.tags == judged.tags and set(masking.derive_and_mask(parsers.normalize_event(kept)).tags) <= set(stored.tags), c["name"]
        if c["name"] != "gzip_truncated":                              # 비밀값이 본문 상한(64바이트) 밖에 있는 사례
            assert all(secret in json.dumps(evt, ensure_ascii=False) for secret in c["secrets"]), c["name"]


def test_parity_holds_with_real_brotli_decoding_in_the_mitmproxy_interpreter():
    """XRAYGUN_MITM_PYTHON(mitmproxy 설치 인터프리터)에서는 애드온이 brotli 를 직접 해제: 평문 대체 없이도 Java 출력과 같다."""
    python = os.environ.get("XRAYGUN_MITM_PYTHON")
    if not python or not Path(python).exists():
        pytest.skip("XRAYGUN_MITM_PYTHON 미지정 → mitmproxy 인터프리터 동일성 시험 생략")
    code = PARITY_SCRIPT + "\nprint(json.dumps({'brotli': pa._codec('brotli') is not None, 'events': all_events(CASES_PATH)}, ensure_ascii=False))\n"
    proc = subprocess.run([python, "-I", "-c", f"ROOT_DIR = {str(ROOT)!r}\nCASES_PATH = {str(GOLDEN / 'cases.json')!r}\n" + code],
                          capture_output=True, text=True, encoding="utf-8", timeout=180, cwd=str(ROOT))
    assert proc.returncode == 0, proc.stderr[-2000:]
    doc = json.loads(proc.stdout)
    assert doc["brotli"] is True
    for name in CASE_NAMES:
        assert doc["events"][name] == golden(name), name


# ---------------------------------------------------------------------------- Java 상수·규칙 집합 = 애드온

def java_source(rel: str) -> str:
    return (JAVA_CORE / rel).read_text(encoding="utf-8")


def java_product(expr: str) -> int:
    """Java 정수 상수식 '4L * 1024 * 1024', '1_000_000' 의 값 (곱셈만)."""
    value = 1
    for factor in expr.replace("L", "").replace("_", "").split("*"):
        value *= int(factor.strip())
    return value


def java_int(src: str, name: str) -> int:
    m = re.search(rf"\b{name}\s*=\s*([0-9L_* ]+);", src)
    assert m, name
    return java_product(m.group(1))


def java_doubles(src: str, name: str) -> tuple[float, ...]:
    m = re.search(rf"\b{name}\s*=\s*\{{([^}}]*)\}};", src)
    assert m, name
    return tuple(float(x) for x in m.group(1).split(","))


def java_set(src: str, name: str) -> set[str]:
    m = re.search(rf"\b{name}\s*=\s*Set\.of\((.*?)\);", src, re.S)
    assert m, name
    return set(re.findall(r'"([^"]*)"', m.group(1)))


def java_regex(src: str, name: str) -> str:
    m = re.search(rf"\b{name}\s*=\s*Pattern\.compile\((.*?)(?:,\s*CI)?\);", src, re.S)
    assert m, name
    return "".join(json.loads(s) for s in re.findall(r'"(?:[^"\\]|\\.)*"', m.group(1)))


def test_java_transport_and_body_constants_match_the_addon():
    fwd, enc, body = java_source("Forwarder.java"), java_source("BatchEncoder.java"), java_source("BodyCapture.java")
    assert java_int(fwd, "SERVER_MAX_EVENTS") == pa.SERVER_MAX_EVENTS == 500
    assert java_int(fwd, "POST_SOFT_LIMIT") == pa.POST_SOFT_LIMIT
    assert java_int(fwd, "ATTEMPTS") == pa.ATTEMPTS
    assert java_int(fwd, "QUEUE_BYTES_CAP") == pa.QUEUE_BYTES_CAP
    assert java_doubles(fwd, "BACKOFF_S") == pa.BACKOFF_S and java_doubles(fwd, "RETRY_BACKOFF_S") == pa.RETRY_BACKOFF_S
    assert float(re.search(r"RETRY_MIN_GAP_S = ([0-9.]+);", fwd).group(1)) == pa.RETRY_MIN_GAP_S
    assert float(re.search(r"POST_TIMEOUT_S = ([0-9.]+);", fwd).group(1)) == pa.POST_TIMEOUT_S
    assert set(int(x) for x in re.search(r"TRANSIENT = Set\.of\(([^)]*)\)", fwd).group(1).split(",")) == {408, 425, 429, 500, 502, 503, 504}
    assert java_int(enc, "GZIP_OVER") == pa.GZIP_OVER
    assert java_int(body, "TEXT_SLACK") == pa.TEXT_SLACK and java_int(body, "HOOK_SLICE_OVER") == pa.HOOK_SLICE_OVER


def test_java_settings_names_defaults_and_limits_match_the_addon_options():
    src = java_source("ForwarderSettings.java")
    keys = set(re.findall(r'"(xraygun_[a-z_]+)"', re.search(r"KEYS = List\.of\((.*?)\);", src, re.S).group(1)))
    addon_options = {"xraygun_url", "xraygun_token", "xraygun_session", "xraygun_body_limit", "xraygun_mask_headers", "xraygun_mask_mode",
                     "xraygun_batch_size", "xraygun_batch_ms", "xraygun_queue", "xraygun_events", "xraygun_insecure_env_proxy"}
    # Burp 는 'response' 이벤트만 보내고(xraygun_events 불필요), JDK HttpClient 는 환경 변수 프록시를 읽지 않음(xraygun_insecure_env_proxy 불필요)
    assert keys == (addon_options - {"xraygun_events", "xraygun_insecure_env_proxy"}) | {"xraygun_scope_only", "xraygun_enabled"}
    for name, (lo, hi) in pa.LIMITS.items():
        m = re.search(rf'LIMITS\.put\("{name}", new long\[\] \{{([^}}]*)\}}\);', src)
        assert m, name
        values = [java_product(part.replace("Forwarder.SERVER_MAX_EVENTS", str(java_int(java_source("Forwarder.java"), "SERVER_MAX_EVENTS"))))
                  for part in m.group(1).split(",")]
        assert values == [lo, hi], name
    defaults = pa.ForwarderSettings()
    assert re.search(r'DEFAULT_URL = "([^"]+)"', src).group(1) == pa.DEFAULT_URL
    assert defaults.mask_mode == "off" and defaults.mask_headers is True
    assert f'new ForwarderSettings(DEFAULT_URL, "", "auto", {defaults.body_limit}, true, Masking.OFF, {defaults.batch_size}, ' \
           f'{defaults.batch_ms}, {defaults.queue}, false, true)' in src
    names = dict(re.findall(r'String (OFF|PARTIAL|FULL) = "([a-z]+)";', java_source("Masking.java")))
    modes = re.search(r"MODES = List\.of\(([A-Z, ]+)\);", java_source("Masking.java")).group(1).split(", ")
    assert tuple(names[m] for m in modes) == pa._MASK_MODES


def test_java_masking_rule_sets_match_the_addon():
    src = java_source("Masking.java")
    assert java_set(src, "MASKED_HEADERS") == set(pa._MASKED_HEADERS)
    assert java_set(src, "AUTH_SCHEMES") == set(pa._AUTH_SCHEMES)
    assert java_set(src, "URL_HEADERS") == set(pa._URL_HEADERS)
    assert java_set(src, "NAME_STRONG") == set(pa._NAME_STRONG)
    assert java_set(src, "PIN_UI") == set(pa._PIN_UI)
    for base, mates in pa._NAME_PAIRS.items():
        m = re.search(rf'NAME_PAIRS\.put\("{base}", Set\.of\((.*?)\)\);', src)
        assert m and set(re.findall(r'"([^"]*)"', m.group(1))) == set(mates), base
    assert java_regex(src, "TOKEN_PARAM_RX") == pa._TOKEN_PARAM_RX.pattern.replace("(?i)", "")
    assert java_regex(src, "SENSITIVE_KEY_RX") == pa._SENSITIVE_KEY_RX.pattern.replace("(?i)", "")
    assert java_regex(src, "JWT_RX") == pa._JWT_RX.pattern
    assert java_regex(src, "PUBLIC_KEY_RX") == pa._PUBLIC_KEY_RX.pattern
    bodies = java_source("Bodies.java")
    assert java_set(bodies, "BINARY_CT") == set(pa._BINARY_CT) and java_set(bodies, "TEXT_CT") == set(pa._TEXT_CT)
    assert set(re.findall(r'"([^"]+)"', re.search(r"BINARY_CT_PREFIXES = List\.of\((.*?)\);", bodies).group(1))) == set(pa._BINARY_CT_PREFIXES)


def test_versions_and_coordinates_are_consistent():
    gradle = (PROJECT / "build.gradle").read_text(encoding="utf-8")
    version = re.search(r"^version = '([^']+)'", gradle, re.M).group(1)
    assert re.search(r'VALUE = "([^"]+)"', java_source("Version.java")).group(1) == version
    assert re.search(r"def montoyaVersion = '(2025\.\d+)'", gradle), "Montoya API 2025.x"
    assert "compileOnly \"net.portswigger.burp.extensions:montoya-api:${montoyaVersion}\"" in gradle
    assert "options.release = 21" in gradle and "'Main-Class': 'com.xraygun.burp.core.Selftest'" in gradle
    readme = (PROJECT / "README.md").read_text(encoding="utf-8")
    assert f"xraygun-burp-forwarder-{version}.jar" in readme and "실기기 미검증" in readme and "실제 Burp 미검증" in readme
    assert (PROJECT / "src" / "main" / "resources" / "META-INF" / "LICENSE-brotli.txt").is_file()
    python = (PROJECT / "src" / "main" / "resources" / "META-INF" / "LICENSE-python.txt").read_text(encoding="utf-8")          # urllib.parse·ipaddress 를 옮긴 Py.java 의 고지
    assert "PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2" in python and "Changes" in python


def test_core_package_has_no_montoya_imports_so_the_jar_selftest_runs_without_burp():
    offenders = [p.name for p in JAVA_CORE.glob("*.java") if "import burp." in p.read_text(encoding="utf-8")]
    assert offenders == []
    handlers = (JAVA_MAIN / "ProxyCapture.java").read_text(encoding="utf-8")
    # 관찰 전용: 네 처리기 모두 받은 메시지를 단일 인자 continueWith 로 그대로 돌려준다 (Montoya 규약: 주석 변경 없음, drop·intercept·수정 없음)
    assert re.findall(r"\.continueWith\(([^)]*)\)", handlers) == ["request", "request", "response", "response"]
    assert "drop()" not in handlers and "intercept(" not in handlers
    assert not re.search(r"\.with[A-Z]\w*\(", handlers), "메시지 변경(with…) 호출 금지"


# ---------------------------------------------------------------------------- 표현 규칙

def contrib_text_files() -> list[Path]:
    files = [PROJECT / "README.md", PROJECT / "build.gradle", PROJECT / "settings.gradle", PROJECT / "gradle.properties"]
    files += sorted((PROJECT / "src").rglob("*.java"))
    return files


@pytest.mark.parametrize("path", contrib_text_files(), ids=lambda p: str(p.relative_to(PROJECT)))
def test_contrib_text_follows_the_writing_rules(path):
    text = path.read_text(encoding="utf-8")
    bad = [f"{lineno}: {line.strip()[:100]}" for lineno, line in enumerate(text.splitlines(), 1)
           if EMOJI.search(line) or FORBIDDEN_ARROWS.search(line) or POLITE.search(line) or FORBIDDEN_WORDS.search(line)]
    assert not bad, "\n".join(bad)
    if path.suffix == ".java":
        literals = [s for s in JAVA_STRING.findall(text) if HANGUL.search(s)]
        assert not [s for s in literals if PROSE_MARKS.search(s)], literals
    elif path.name == "README.md":
        assert not [line for line in text.splitlines() if PROSE_MARKS.search(line)]


def test_case_descriptions_follow_the_writing_rules():
    for c in CASES:
        d = c["description"]
        assert HANGUL.search(d) and not (PROSE_MARKS.search(d) or POLITE.search(d) or EMOJI.search(d) or FORBIDDEN_ARROWS.search(d)), d


def test_docs_state_the_golden_case_count_of_the_tree():
    """P13 verify-r1 check 11: docs/SPEC.md·확장 README 의 '골든 사례 N건' 이 cases.json 의 사례 수와 같다 (17건 표기 잔존 재발 방지)."""
    for path in (ROOT / "docs" / "SPEC.md", PROJECT / "README.md"):
        counts = set(re.findall(r"골든 사례 (\d+)건", path.read_text(encoding="utf-8")))
        assert counts == {str(len(CASES))}, (path.name, counts)
    assert len(list((GOLDEN / "expected").glob("*.json"))) == len(CASES)


# ---------------------------------------------------------------------------- Gradle 빌드 + 실서버 전송

def find_gradle() -> str | None:
    found = shutil.which("gradle")
    if found:
        return found
    candidate = Path("/opt/gradle/bin/gradle")
    return str(candidate) if candidate.exists() else None


def free_port() -> int | None:
    for port in PORTS:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    return None


class Collector:
    """실제 xraygun 수집 서버: create_app + 실제 FlowService(Bearer 토큰) 를 uvicorn 스레드로 실행."""

    def __init__(self, tmp: Path) -> None:
        self.port = free_port()
        if self.port is None:
            pytest.skip("수집 서버 포트 8927–8929 사용 중 → 실서버 전송 시험 생략")
        target = Target(platform="android", package="com.example.demoapp", device="demo", evidence_dir=str(tmp / "evidence"))
        config = TrafficConfig(enabled=True, ingest_token=SINK_TOKEN, first_party_hosts=["*.example.test"], mask_mode="full")
        self.svc = FlowService(target, config, evidence_dir=str(tmp / "evidence"), project_dir=str(tmp))
        engine = Engine(load_checklist(str(FIXTURE)), target, run_on_start=False, device_poll=0, watch_inputs=False, traffic=self.svc)
        self.server = make_uvicorn_server(create_app(engine), "127.0.0.1", self.port)
        self.thread = threading.Thread(target=self.server.run, name="burp-collector", daemon=True)
        self.thread.start()
        deadline = time.monotonic() + 20
        while not self.server.started:
            if not self.thread.is_alive() or time.monotonic() > deadline:
                raise AssertionError("수집 서버 시작 실패")
            time.sleep(0.05)
        self.url = f"http://127.0.0.1:{self.port}/api/flows"

    def flows(self) -> dict:
        r = httpx.get(f"http://127.0.0.1:{self.port}/api/flows", params={"limit": 500}, timeout=10, trust_env=False)
        r.raise_for_status()
        return r.json()

    def detail(self, flow_id: str) -> dict:
        """저장된 플로우 전체 (body=full: 저장소 본문 파일의 마스킹된 전체 텍스트)."""
        r = httpx.get(f"http://127.0.0.1:{self.port}/api/flows/{flow_id}", params={"body": "full"}, timeout=10, trust_env=False)
        r.raise_for_status()
        return r.json()

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=20)


RESOLUTION_FAILURE = re.compile(r"Could not resolve|Could not GET|No cached version|Could not download|offline mode")


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """gradle test jar (실서버 수집기 실행 중) → {proc, build, results, jar, collector_flows, selftest}."""
    gradle, java = find_gradle(), shutil.which("java")
    if gradle is None or java is None:
        pytest.skip("gradle 또는 java 없음 → Burp 확장 빌드 시험 생략")
    tmp = tmp_path_factory.mktemp("burp")
    collector = Collector(tmp)
    try:
        build = tmp / "build"
        base = [gradle, "-p", str(PROJECT), "--no-daemon", "--console=plain", "--project-cache-dir", str(tmp / "pcache"),
                f"-Pxraygun.buildDir={build}", f"-Pxraygun.sinkUrl={collector.url}", f"-Pxraygun.sinkToken={SINK_TOKEN}"]
        proc = None
        for extra in (["--offline"], []):
            proc = subprocess.run(base + extra + ["test", "jar"], capture_output=True, text=True, encoding="utf-8", errors="replace",
                                  timeout=900, cwd=str(tmp))
            if proc.returncode == 0 or not RESOLUTION_FAILURE.search(proc.stdout + proc.stderr):
                break
        assert proc is not None
        if proc.returncode != 0 and RESOLUTION_FAILURE.search(proc.stdout + proc.stderr):
            pytest.skip("Gradle 의존성 해석 실패 (Maven Central 접근 불가, 캐시 없음) → 빌드 시험 생략")
        deadline = time.monotonic() + 20
        flows = collector.flows()
        while flows.get("total", 0) < len(CASES) and time.monotonic() < deadline:
            time.sleep(0.1)
            flows = collector.flows()
        jars = sorted((build / "libs").glob("xraygun-burp-forwarder-*.jar"))
        env_ok = {**os.environ, "XRAYGUN_INGEST_TOKEN": SINK_TOKEN}
        env_bad = {**os.environ, "XRAYGUN_INGEST_TOKEN": "wrong-token-value-000000"}
        selftest = {}
        if jars:
            # POSIX·C 로캘(콘솔 인코딩 US-ASCII)에서도 한글 문구가 UTF-8 로 나와야 한다 (Python 의 C 로캘 강제 변환 LC_CTYPE 제거)
            env_c = {k: v for k, v in env_ok.items() if not k.startswith("LC_") and k != "LANG"}
            env_c.update({"LANG": "C", "LC_ALL": "C"})
            for label, env, args in (("ok", env_ok, ["--url", collector.url]), ("bad_token", env_bad, ["--url", collector.url]),
                                     ("version", env_ok, ["--version"]), ("c_locale", env_c, ["--url", collector.url])):
                selftest[label] = subprocess.run([java, "-jar", str(jars[0]), *args], capture_output=True, text=True, encoding="utf-8",
                                                 errors="replace", timeout=60, env=env)
        yield {"proc": proc, "build": build, "jar": jars[0] if jars else None, "flows": flows, "selftest": selftest, "collector": collector}
    finally:
        collector.stop()


def test_gradle_test_and_jar_succeed(built):
    proc = built["proc"]
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-4000:]
    results = list((built["build"] / "test-results" / "test").glob("TEST-*.xml"))
    totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    names = set()
    for path in results:
        root = ET.parse(path).getroot()
        for key in totals:
            totals[key] += int(root.get(key, 0))
        names |= {tc.get("classname").rsplit(".", 1)[-1] for tc in root.iter("testcase")}
    assert totals["tests"] >= 70 and totals["failures"] == 0 and totals["errors"] == 0, totals
    assert totals["skipped"] == 0, "LiveSinkTest 는 실서버 주소가 있으면 건너뛰지 않는다"
    assert {"GoldenEnvelopeTest", "MaskingTest", "ForwarderTest", "BodyCaptureTest", "LiveSinkTest", "ProxyCaptureTest", "ExtensionTest"} <= names
    report = (built["build"] / "golden-actual" / "live-sink-report.txt").read_text(encoding="utf-8")
    assert report.startswith(f"sent={len(CASES)} failed=0 dropped=0 rejected=0")
    for name in CASE_NAMES:
        assert json.loads((built["build"] / "golden-actual" / f"{name}.json").read_text(encoding="utf-8")) == golden(name)


def test_real_collector_stored_every_forwarded_flow_masked(built):
    """서버 저장소: 사례 수만큼 출처 burp 플로우, 저장된 전체 본문(마스킹 결과)에도 사례 비밀값 없음, 서버 분석 태그 유지."""
    flows = built["flows"]
    assert flows["total"] == len(CASES), flows.get("total")
    rows = flows["flows"]
    assert {f["source_tool"] for f in rows} == {"burp"}
    assert {"api.example.test", "cdn.example.test", "maps.example.test", "2001:db8::10"} <= {f["host"] for f in rows}
    details = [built["collector"].detail(f["id"]) for f in rows]
    assert all(d["source"]["tool"] == "burp" for d in details)
    text = json.dumps(details, ensure_ascii=False)
    for c in CASES:
        for secret in c["secrets"]:
            assert secret not in text, (c["name"], secret)
    by_path = {f["path"]: f for f in rows}
    assert "cleartext" in by_path["/plain/login?q=1"]["tags"]
    assert {"jwt", "jwt_alg_none"} <= set(next(f for f in rows if f["path"].startswith("/v2/users/"))["tags"])
    assert "안녕하세요" in json.dumps([d for d in details if d["request"]["path"] == "/v1/hello"], ensure_ascii=False)


def test_jar_layout_and_java_jar_selftest(built):
    jar = built["jar"]
    assert jar is not None and jar.name == "xraygun-burp-forwarder-0.1.0.jar"
    with zipfile.ZipFile(jar) as z:
        names = set(z.namelist())
        manifest = z.read("META-INF/MANIFEST.MF").decode("utf-8")
    assert {"com/xraygun/burp/XraygunForwarderExtension.class", "com/xraygun/burp/ProxyCapture.class", "com/xraygun/burp/core/Selftest.class",
            "org/brotli/dec/BrotliInputStream.class", "META-INF/LICENSE-brotli.txt", "META-INF/LICENSE-python.txt"} <= names
    assert not any(n.startswith("burp/api/montoya/") for n in names), "Montoya API 는 Burp 가 제공 (compileOnly)"
    assert "Main-Class: com.xraygun.burp.core.Selftest" in manifest and "Implementation-Version: 0.1.0" in manifest
    ok, bad, version = built["selftest"]["ok"], built["selftest"]["bad_token"], built["selftest"]["version"]
    assert ok.returncode == 0 and "수집 서버 응답 확인 (인증 통과" in ok.stdout, ok.stdout + ok.stderr
    assert bad.returncode == 1 and "수집 토큰 불일치(401)" in bad.stderr, bad.stdout + bad.stderr
    assert version.returncode == 0 and version.stdout.strip() == "xraygun-burp-forwarder 0.1.0"
    c_locale = built["selftest"]["c_locale"]
    assert c_locale.returncode == 0 and "수집 서버 응답 확인 (인증 통과" in c_locale.stdout, c_locale.stdout + c_locale.stderr


class WireSink:
    """요청 줄·머리·본문을 그대로 기록하는 최소 HTTP 수신기 (JDK HttpClient 의 실제 전송 형태 확인용)."""

    def __init__(self) -> None:
        self.port = free_port()
        if self.port is None:
            pytest.skip("수신 포트 8927–8929 사용 중 → 전송 형태 시험 생략")
        self.requests: list[dict] = []
        sink = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:  # noqa: N802
                length = self.headers.get("Content-Length")
                body = self.rfile.read(int(length)) if length else b""
                sink.requests.append({"line": self.requestline, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
                reply = b'{"ok":false,"accepted":0,"rejected":[]}'
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            def log_message(self, *_args) -> None:
                return

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=10)


def test_jdk_transport_wire_form_has_content_length_and_no_upgrade(built):
    """java -jar 연결 시험이 HttpTransport 로 보낸 실제 요청: HTTP/1.1, Content-Length(청크 아님), h2c 업그레이드 없음, User-Agent·Bearer."""
    jar, java = built["jar"], shutil.which("java")
    assert jar is not None and java is not None
    sink = WireSink()
    try:
        proc = subprocess.run([java, "-jar", str(jar), "--url", f"http://127.0.0.1:{sink.port}/api/flows"], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=60, env={**os.environ, "XRAYGUN_INGEST_TOKEN": SINK_TOKEN})
    finally:
        sink.stop()
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert len(sink.requests) == 1
    req = sink.requests[0]
    headers = req["headers"]
    assert req["line"] == "POST /api/flows HTTP/1.1"
    assert headers["content-length"] == str(len(req["body"])) and "transfer-encoding" not in headers
    assert "upgrade" not in headers and "http2-settings" not in headers
    assert headers["content-type"] == "application/json; charset=utf-8"
    assert headers["user-agent"] == "xraygun-burp-forwarder/0.1.0"
    assert headers["authorization"] == f"Bearer {SINK_TOKEN}"
    assert json.loads(req["body"]) == {"schema": "xraygun.flow/1", "events": []}


# ---------------------------------------------------------------------------- charset·UTF-8·URL·연결 키 (P13 FIX-contrib R-02·R-03·R-05·R-07·R-08)

def test_golden_client_and_server_objects_carry_the_addon_connection_keys():
    """R-07: 골든 이벤트(Java 출력)의 client·server 사전이 애드온 _conn(Client)·_conn(Server) 와 같은 키·순서 (client.port 포함, Burp 는 기기 소스
    포트 미노출 → null, proxy_mode·mode 없음). 애드온 연결 사전 형식이 바뀌면 이 시험과 골든 동일성 시험이 함께 실패한다."""
    ns = parity_namespace()
    for c in CASES:
        evt = golden(c["name"])
        client, server = ns["connections"](c["capture"])
        assert list(evt["client"]) == list(client) and evt["client"] == json.loads(json.dumps(client)), c["name"]
        assert list(evt["server"]) == list(server) and evt["server"] == json.loads(json.dumps(server)), c["name"]
        assert evt["client"]["port"] is None and "proxy_mode" not in evt["client"] and "mode" not in evt["client"]


def test_charset_golden_cases_mask_korean_and_utf16_keys():
    """R-01·R-02·R-08: 한국어 레거시 charset·utf-16-le·latin-1·UTF-8 서로게이트 바이트 사례의 골든 이벤트 (애드온 동일성은 위 시험)."""
    euc = golden("euc_kr_json_response")["response"]["body"]["text"]
    assert euc == '{"성명":"홍길동","계좌번호":"<masked:14>","비밀번호":"<masked:8>","안내":"가"}'
    form = golden("cp949_form_request")
    assert "계좌=<masked:14>&비밀번호=<masked:15>&별명=\ufffdc방" in form["request"]["body"]["text"]
    assert form["response"]["body"]["text"] == "<html><body>똠방각하 환영, 계좌 확인</body></html>"
    u16 = golden("utf16le_latin1_bodies")
    assert u16["response"]["body"]["text"] == '{"password":"<masked:13>","token":"<masked:17>","msg":"가나"}'
    assert u16["request"]["body"]["text"] == "nom=Renée&password=<masked:19>"
    sur = golden("utf8_surrogate_bytes")
    assert sur["response"]["body"]["text"] == '{"note":"x\ufffd\ufffd\ufffdy","password":"<masked:17>","bad":"\ufffd"}'
    assert sur["request"]["path"] == "/v1/s?token=<masked:15>&q=%E2%82"
    for name in ("euc_kr_json_response", "cp949_form_request", "utf16le_latin1_bodies", "utf8_surrogate_bytes"):
        stored = json.dumps(masking.derive_and_mask(parsers.normalize_event(golden(name))).to_dict(), ensure_ascii=False, default=str)
        for secret in case(name)["secrets"]:
            assert secret not in stored, (name, secret)


def parity_harness(built, calls: list[dict]) -> list:
    """빌드된 jar + 시험 클래스의 ParityHarness 로 Java 핵심 함수 호출 (Burp 없이 실행)."""
    java = shutil.which("java")
    assert built["jar"] is not None and java is not None
    classpath = os.pathsep.join([str(built["build"] / "classes" / "java" / "test"), str(built["jar"])])
    proc = subprocess.run([java, "-cp", classpath, "com.xraygun.burp.core.ParityHarness"], input=json.dumps({"calls": calls}).encode("utf-8"),
                          capture_output=True, timeout=600)
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")[-3000:]
    results = json.loads(proc.stdout.decode("ascii"))["results"]
    assert all(r["ok"] for r in results), [r for r in results if not r["ok"]][:3]
    return [r["value"] for r in results]


def _b64(data: bytes) -> str:
    import base64
    return base64.b64encode(data).decode("ascii")


def test_java_off_mode_events_equal_the_addon_for_every_case(built):
    """수준 off: 같은 캡처에 대한 Java 이벤트가 애드온 이벤트(원문 값 + full 과 같은 derived 블록)와 같다."""
    ns = parity_namespace()
    got = parity_harness(built, [{"fn": "event", "args": [c, "off"]} for c in CASES])
    for c, evt in zip(CASES, got):
        assert evt == ns["python_event"](with_mode(c, "off")), c["name"]


@NEEDS_DATA_PYTHON
def test_java_charset_decoders_match_python_codecs_exhaustively(built):
    """R-02·R-08: PyCodecs(Java) 의 이식 코덱 전부가 bytes.decode(이름, "replace") 와 같다 (한국어 코덱은 모든 2바이트 쌍, UTF 계열은 오류 경계)."""
    plan = [(key, row, codec_inputs(row[1], "burp", 20 if row[1] == "table" else 1500)) for key, row in ported_codecs().items()]
    got = parity_harness(built, [{"fn": "decodeMany", "args": [key, [_b64(d) for d in inputs]]} for key, _row, inputs in plan])
    bad = [(key, data[:24].hex()) for (key, row, inputs), values in zip(plan, got) for data, value in zip(inputs, values)
           if value != data.decode(row[0], "replace")]
    assert not bad, bad[:5]


@NEEDS_DATA_PYTHON
def test_java_charset_labels_and_decode_text_match_the_addon(built):
    labels = label_variants()
    texts = [(data, ct) for ct in CHARSET_TYPES for data in CHARSET_BODIES]
    got = parity_harness(built, [{"fn": "lookup", "args": [label]} for label in labels]
                         + [{"fn": "decodeText", "args": [_b64(data), ct]} for data, ct in texts])
    keys, decoded = got[:len(labels)], got[len(labels):]
    for label, key in zip(labels, keys):
        if key in ("mbcs", "oem"):
            continue
        assert (CODEC_DATA["codecs"][key][0] if key else None) == python_lookup(label), label
    for (data, ct), value in zip(texts, decoded):
        assert value == decode_text_expectation(data, ct), (ct, data[:20])


UNQUOTE_CASES = ["%ED%A0%80", "a%C3%28b", "%F0%9F%98%80", "%E2%82", "%ff%fe", "%C0%AF", "plain", "%e2%82%ac%", "x%E0%80%80y", "%F4%90%80%80",
                 "%F0%9F%98", "%ED%9F%BF%ED%A0%80", "100%", "%zz%41"]
BRACKET_URLS = [
    "http://[1.2.3.4]/cb?token=abc123", "http://user:pw[::1]@h/x", "http://[::1]x/?token=t-1", "http://a[::1]/?token=t-2", "http://[::1]:8080/?token=t-3",
    "http://[v1.x]/?token=t-4", "http://[V1.x]/?token=t-5", "http://[v1.]/?token=t-6", "http://[fe80::1%eth0]/?token=t-9", "http://[::ffff:1.2.3.04]/?token=t-11",
    "http://u[x]@h/?token=t-13", "http://[::1]]/?token=t-14", "http://[v1. ]/?token=t-18", "http://[v1.a\u0085b]/?token=t-19",
    "https://h/p?token=%ED%A0%80tok&k=%E2%82",
]


def test_java_utf8_percent_decoding_and_bracketed_hosts_follow_python(built):
    """R-08: Py.unquote 의 UTF-8 대체 개수(최대 부분열)가 urllib.parse.unquote 와 같다. R-03 대응: IPvFuture 대문자 V·줄 구분 문자도 Python 과 같은 판정.
    괄호 URL 기준값은 확장이 구현한 CPython 3.13 판정으로 계산해 3.10·3.11 에서도 같은 기준 (forwarder_urlsplit_rule, P14)."""
    from urllib.parse import unquote
    calls = [{"fn": "unquote", "args": [q]} for q in UNQUOTE_CASES]
    calls += [{"fn": "maskUrl", "args": [u, mode]} for u in BRACKET_URLS for mode in ("full", "partial")]
    got = iter(parity_harness(built, calls))
    for q in UNQUOTE_CASES:
        assert next(got) == unquote(q), q
    with forwarder_urlsplit_rule():
        for url in BRACKET_URLS:
            for mode in ("full", "partial"):
                params: list[str] = []
                assert next(got) == {"value": pa._mask_url(url, mode, params), "out": params}, (url, mode)


def test_java_unported_charset_bodies_are_masked_whole_unless_plain_ascii(built):
    gbk = "账户 password=hunter2-gbk 中文".encode("gbk")
    cases = [(gbk, "text/plain; charset=gbk"), (b'{"password":"hunter2-ascii","n":1}', "application/json; charset=gbk"),
             (b"a\\b password=pw-sjis", "text/plain; charset=shift_jis_2004"), ("비밀번호=pw-2022".encode("iso2022_kr"), "text/plain; charset=iso-2022-kr")]
    got = parity_harness(built, [{"fn": "descriptor", "args": [_b64(data), [["Content-Type", ct]], 4096, "full"]} for data, ct in cases])
    texts = [g["value"]["text"] for g in got]
    assert texts[0] == f"<masked:{len(gbk)}>" and texts[2] == f"<masked:{len(cases[2][0])}>" and texts[3].startswith("<masked:")
    assert texts[1] == '{"password":"<masked:13>","n":1}'
    assert not any(s in json.dumps(got, ensure_ascii=False) for s in ("hunter2", "pw-sjis", "pw-2022"))
    raw = parity_harness(built, [{"fn": "descriptor", "args": [_b64(data), [["Content-Type", ct]], 4096, "off"]} for data, ct in cases])
    assert [g["value"]["text"] for g in raw] == [texts[0], cases[1][0].decode("ascii"), texts[2], texts[3]]      # off 에서도 해석 불가 본문은 자리표시자
