"""트래픽 파서·정규화·마스킹 테스트 (DESIGN §9.2 tests/test_flows_parsers.py).

HAR 변형(mitmproxy/Chrome/Firefox/Slack/Fiddler), Burp 저장 항목 XML(base64 on/off, 빈 응답, ip, 시각 추정, HTTP/2 평탄화, 엔티티 거부),
Burp 로그(실험, 순서 짝짓기, 일 경계, tail), Caido JSON/CSV, 원시 HTTP 메시지(chunked, gzip, deflate, br), .mitm(지연 import),
detect_kind 스니핑, 애드온 이벤트 정규화와 봉투 검사, 모든 파서 결과의 마스킹(hunter2 미잔존), ImportReport 수치·재가져오기 중복·
import_max_mb 상한·IMPORT_TIMEOUT_S 주석.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import base64
import gzip
import json
import re
import shutil
import time
import zlib

import pytest

from xraygun.config import TrafficConfig
from xraygun.flows import masking, parsers
from xraygun.flows.model import FLOWS_SCHEMA, ImportFileError
from xraygun.flows.service import FlowService
from xraygun.models import Target
from tests.fakes import FakeClock

FIX = ROOT / "tests" / "fixtures" / "flows"
SECRET = "hunter2"


def flows_of(path: Path, kind: str, **kw) -> list:
    return [masking.derive_and_mask(fd, markers=kw.pop("markers", ())) for fd in parsers.iter_import(path, kind, **kw)]


def make_service(tmp_path: Path, **cfg) -> FlowService:
    config = TrafficConfig(enabled=True, first_party_hosts=["*.example.test"], **cfg)
    target = Target(platform="android", package="com.example.app", device="emulator-5554", evidence_dir=str(tmp_path / "evidence"))
    return FlowService(target, config, evidence_dir=str(tmp_path / "evidence"), project_dir=str(tmp_path), clock=FakeClock())


# --- detect_kind -------------------------------------------------------------------

@pytest.mark.parametrize("name,kind", [("sample.har", "har"), ("chrome.har", "har"), ("fiddler_bom.har", "har"), ("burp_items.xml", "burp_xml"),
                                       ("burp_log_requests.txt", "burp_log"), ("caido.json", "caido_json"), ("caido.csv", "caido_csv"),
                                       ("sample.mitm", "mitm")])
def test_detect_kind_by_extension_and_sniffing(name, kind):
    assert parsers.detect_kind(FIX / name) == kind


def test_detect_kind_sniffs_renamed_files_and_rejects_unknown(tmp_path):
    har_json = tmp_path / "export.json"
    har_json.write_bytes(b"\xef\xbb\xbf" + (FIX / "chrome.har").read_bytes())
    assert parsers.detect_kind(har_json) == "har"
    caido_noext = tmp_path / "caido_export"
    shutil.copy(FIX / "caido.json", caido_noext)
    assert parsers.detect_kind(caido_noext) == "caido_json"
    log_copy = tmp_path / "proxy.log"
    shutil.copy(FIX / "burp_log_requests.txt", log_copy)
    assert parsers.detect_kind(log_copy) == "burp_log"
    xml = tmp_path / "items.dat"
    shutil.copy(FIX / "burp_items.xml", xml)
    assert parsers.detect_kind(xml) == "burp_xml"
    unknown = tmp_path / "notes.txt"
    unknown.write_text("plain notes without separators", encoding="utf-8")
    with pytest.raises(ValueError, match="알 수 없는 형식"):
        parsers.detect_kind(unknown)
    other_xml = tmp_path / "other.xml"
    other_xml.write_text("<?xml version='1.0'?><root/>", encoding="utf-8")
    with pytest.raises(ValueError, match="알 수 없는 형식"):
        parsers.detect_kind(other_xml)


# --- HAR -------------------------------------------------------------------------

def test_mitmproxy_hardump_sample():
    fds = list(parsers.iter_har(FIX / "sample.har"))
    assert [fd["kind"] for fd in fds] == ["http", "http", "http", "websocket"]
    first = fds[0]
    assert first["source"]["tool"] == "mitmproxy" and first["source"]["version"] == "12.3.1" and first["source"]["kind"] == "har"
    assert first["request"]["method"] == "POST" and first["request"]["host"] == "api.example.test" and first["request"]["port"] == 443
    assert first["request"]["query"] == [["lang", "ko"], ["dup", "1"], ["dup", "2"]]
    assert first["response"]["status"] == 200 and first["request"]["http_version"] == "HTTP/1.1"
    assert first["ts_end"] == pytest.approx(first["ts"] + 5.0)
    errored = fds[2]
    assert errored["response"] is None and errored["error"]["msg"] == "error"
    ws = fds[3]
    assert ws["websocket"]["messages"] == 3 and len(ws["websocket"]["samples"]) == 3
    flow = masking.derive_and_mask(first)
    assert "decrypted" in flow.tags and "cookie_nosamesite" in flow.tags
    assert flow.request["headers"][3] == ["authorization", "Bearer <masked:46>"]


def test_chrome_har_variants():
    fds = list(parsers.iter_har(FIX / "chrome.har"))
    assert [fd["request"]["path"] for fd in fds][:2] == ["/logo.png", "/v2/login"]          # startedDateTime 정렬
    logo, login, refused, ws = fds
    assert logo["request"]["http_version"] == "HTTP/2" and login["request"]["http_version"] == "HTTP/2"
    assert logo["response"]["body"]["encoding"] == "base64" and logo["response"]["body"]["size"] == 12
    assert login["source"]["tool"] == "har" and login["source"]["extra"]["browser"] is True
    assert login["server"]["ip"] == "2001:db8::10"
    assert login["response"]["body"]["present"] is True and login["request"]["body"]["size"] == len(login["request"]["body"]["text"].encode())
    assert refused["response"] is None and refused["error"]["msg"] == "net::ERR_CONNECTION_REFUSED" and refused["ts_end"] is None
    assert ws["kind"] == "websocket" and [s["from_client"] for s in ws["websocket"]["samples"]] == [True, False]
    flows = [masking.derive_and_mask(fd) for fd in fds]
    assert all("decrypted" not in f.tags for f in flows)                  # 브라우저 HAR 는 프록시 복호화 근거가 아니다
    assert "basic_auth" in flows[1].tags and "token_in_url" in flows[2].tags
    assert flows[1].jwt and flows[1].jwt[0]["alg"] == "HS256" and flows[1].jwt[0]["age_hours"] == 24.0


def test_firefox_security_state_and_missing_body():
    fds = list(parsers.iter_har(FIX / "firefox.har"))
    assert fds[0]["server"]["flags"] == ["secure"] and fds[1]["server"]["flags"] == ["insecure"]
    assert fds[0]["server"]["ip"] == "198.51.100.7"
    image = fds[1]
    assert image["response"]["body"]["present"] is False and image["request"]["body"]["size"] is None
    flow = masking.derive_and_mask(image)
    assert "cleartext" in flow.tags and flow.response["body"]["size"] == 4096


def test_slack_array_headers_keep_duplicates_and_mask():
    fd = next(parsers.iter_har(FIX / "slack_arrays.har"))
    assert [h for h in fd["request"]["headers"] if h[0] == "X-Dup"] == [["X-Dup", "1"], ["X-Dup", "2"]]
    assert fd["request"]["query"] == [["team", "demo"]]
    flow = masking.derive_and_mask(fd)
    assert ["X-Api-Key", "<masked:7>"] in flow.request["headers"]


def test_fiddler_bom_is_ignored_and_entries_are_sorted():
    fds = list(parsers.iter_har(FIX / "fiddler_bom.har"))
    assert [fd["request"]["path"] for fd in fds] == ["/early", "/late"]
    flow = masking.derive_and_mask(fds[0])
    assert flow.request["url"].startswith("https://<masked:12>@api.example.test/early")
    assert "token_in_url" in flow.tags
    assert fds[1]["response"]["body"]["present"] is False and fds[1]["response"]["body"]["size"] is None


def test_har_parse_errors_and_size_cap(tmp_path):
    broken = tmp_path / "broken.har"
    broken.write_text("{not json", encoding="utf-8")
    with pytest.raises(parsers.ImportRejected, match="HAR 해석 실패"):
        list(parsers.iter_har(broken))
    nolog = tmp_path / "nolog.har"
    nolog.write_text(json.dumps({"entries": []}), encoding="utf-8")
    with pytest.raises(parsers.ImportRejected, match="log 없음"):
        list(parsers.iter_har(nolog))
    big = tmp_path / "big.har"
    with open(big, "wb") as fo:
        fo.write(b'{"log": {"entries": []}}')
        fo.truncate(8 * 1024 * 1024 + 1)
    with pytest.raises(parsers.ImportTooLarge) as exc:
        list(parsers.iter_har(big, max_mb=8))
    assert str(exc.value) == "가져오기 파일 크기 상한 8MB 초과 → 분할 내보내기 또는 .mitm 스트림 사용 (traffic.import_max_mb)"
    big_caido = tmp_path / "big.json"
    big.rename(big_caido)
    with pytest.raises(parsers.ImportTooLarge):
        list(parsers.iter_caido_json(big_caido, max_mb=8))


# --- Burp -------------------------------------------------------------------------

def test_burp_items_base64_export():
    fds = list(parsers.iter_burp_xml(FIX / "burp_items.xml"))
    assert len(fds) == 1
    fd = fds[0]
    assert fd["source"]["tool"] == "burp" and fd["source"]["version"] == "2025.6" and fd["source"]["kind"] == "burp_xml"
    assert fd["server"]["ip"] == "192.0.2.10" and fd["request"]["port"] == 8000 and fd["response"] is None
    assert fd["request"]["http_version"] == parsers.BURP_TEXT_VERSION
    assert fd["source"]["extra"]["time_raw"] == "Tue May 06 10:15:32 KST 2025" and fd["source"]["extra"]["ts_approx"] is False
    assert fd["ts"] == pytest.approx(1746494132.0)
    flow = masking.derive_and_mask(fd)
    assert ["Cookie", "session=<masked:54>"] in flow.request["headers"] and "cleartext" in flow.tags and "ip_literal" in flow.tags


def test_burp_plain_cdata_http2_and_unknown_zone(tmp_path):
    request = "POST /v1/login HTTP/2\r\nHost: api.example.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=a&password=hunter2"
    response = "HTTP/2 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}"
    xml = tmp_path / "plain.xml"
    xml.write_text(f'''<?xml version="1.0"?>
<!DOCTYPE items [
<!ELEMENT items (item*)>
<!ATTLIST request base64 (true|false) "false">
]>
<items burpVersion="2025.12.5" exportTime="Thu Nov 13 11:44:00 XYZ 2026">
<item><time>Thu Nov 13 11:43:52 XYZ 2026</time><url><![CDATA[https://api.example.test/v1/login]]></url>
<host ip="203.0.113.10">api.example.test</host><port>443</port><protocol>https</protocol><method><![CDATA[POST]]></method>
<path><![CDATA[/v1/login]]></path><extension>null</extension>
<request base64="false"><![CDATA[{request}]]></request><status>200</status><responselength>11</responselength><mimetype>JSON</mimetype>
<response base64="false"><![CDATA[{response}]]></response><comment>SYSTEM test comment</comment></item>
</items>''', encoding="utf-8")
    fd = next(parsers.iter_burp_xml(xml))
    assert fd["source"]["extra"]["start_line_version"] == "HTTP/2" and fd["source"]["extra"]["ts_approx"] is True
    assert fd["request"]["scheme"] == "https" and fd["response"]["status"] == 200
    flow = masking.derive_and_mask(fd)
    assert SECRET not in json.dumps(flow.to_dict()) + json.dumps(flow.full_bodies)


@pytest.mark.parametrize("doctype", ['<!DOCTYPE items [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>', '<!DOCTYPE items SYSTEM "items.dtd">',
                                     '<!DOCTYPE items [<!ELEMENT items ANY>]><!-- --><!ENTITY late "x">'])
def test_burp_entity_declarations_are_rejected(tmp_path, doctype):
    xml = tmp_path / "evil.xml"
    xml.write_text(f'<?xml version="1.0"?>\n{doctype}\n<items burpVersion="1"></items>', encoding="utf-8")
    with pytest.raises(parsers.ImportRejected, match="Burp XML: 엔티티 선언 포함 → 가져오기 거부"):
        list(parsers.iter_burp_xml(xml))
    with pytest.raises(parsers.ImportRejected):
        list(parsers.iter_burp_xml(FIX / "burp_entities.xml"))


def test_java_date_parsing():
    ts, approx = parsers.parse_java_date("Sat Feb 07 14:31:48 CET 2026")
    assert approx is False and ts == pytest.approx(1770471108.0)
    ts2, approx2 = parsers.parse_java_date("Sat Feb 07 14:31:48 GMT+09:00 2026")
    assert approx2 is False and ts2 == pytest.approx(1770442308.0)
    assert parsers.parse_java_date("not a date") == (None, True)
    assert parsers.parse_java_date(None) == (None, True)


def test_burp_log_pairing_experimental_and_day_rollover():
    fds = list(parsers.iter_burp_log(FIX / "burp_log_requests.txt", FIX / "burp_log_responses.txt"))
    assert len(fds) == 3
    assert [fd["response"]["status"] if fd["response"] else None for fd in fds] == [200, 200, None]
    assert all(fd["source"]["extra"]["experimental"] is True and fd["source"]["kind"] == "burp_log" for fd in fds)
    assert fds[0]["ts"] < fds[1]["ts"] < fds[2]["ts"] and fds[2]["ts"] - fds[0]["ts"] == pytest.approx(15.0)
    assert fds[1]["response"]["body"]["text"] == '{"me":1}'                       # chunked 해제
    assert fds[0]["server"]["ip"] == "203.0.113.10" and fds[0]["request"]["path"] == "/v1/login?lang=ko"
    assert [fd["source"]["extra"]["request_index"] for fd in fds] == [1, 2, 3]


def test_burp_log_tail_mode_offsets_and_response_gating(tmp_path):
    req = tmp_path / "proxy_requests.txt"
    resp = tmp_path / "proxy_responses.txt"
    text = (FIX / "burp_log_requests.txt").read_text(encoding="utf-8")
    req.write_text(text, encoding="utf-8")
    shutil.copy(FIX / "burp_log_responses.txt", resp)
    gated = list(parsers.iter_burp_log(req, resp, complete_only=True, require_response=True))
    assert len(gated) == 2                                                     # 응답 블록이 없는 세 번째 요청에서 멈춤
    offset = gated[-1]["source"]["extra"]["offset_end"]
    rest = list(parsers.iter_burp_log(req, resp, offset=offset, complete_only=True, start_index=2))
    assert len(rest) == 1 and rest[0]["request"]["path"] == "/v1/feed" and rest[0]["response"] is None
    partial = tmp_path / "partial_requests.txt"
    partial.write_text(text + "=" * 54 + "\n12:00:00  https://api.example.test:443  [203.0.113.10]\n" + "=" * 54 + "\nGET /v1/partial HTTP/1.1\nHost: a",
                       encoding="utf-8")
    complete = list(parsers.iter_burp_log(partial, complete_only=True))
    assert [fd["request"]["path"] for fd in complete] == ["/v1/login?lang=ko", "/v1/me", "/v1/feed"]


# --- Caido -------------------------------------------------------------------------

def test_caido_json_export():
    fds = list(parsers.iter_caido_json(FIX / "caido.json"))
    assert [fd["request"]["host"] for fd in fds] == ["cdn.example.test", "api.example.test"]       # created_at 정렬
    cdn, api = fds
    assert cdn["request"]["scheme"] == "http" and cdn["response"] is None and cdn["source"]["extra"]["edited"] is True
    assert api["source"]["tool"] == "caido" and api["source"]["index"] == "12" and api["source"]["extra"]["source"] == "intercept"
    assert api["ts"] == pytest.approx(1794538800.123) and api["ts_end"] == pytest.approx(1794538800.456)
    assert api["response"]["body"]["text"] == json.dumps({"refresh_token": SECRET, "ok": True})      # gzip 해제
    assert api["request"]["query"] == [["debug", "1"]]


def test_caido_csv_dynamic_header(tmp_path):
    fds = list(parsers.iter_caido_csv(FIX / "caido.csv"))
    assert [fd["request"]["path"] for fd in fds] == ["/v1/ping", "/v1/me?token=hunter2"]
    assert fds[1]["response"]["status"] == 200 and fds[1]["ts_end"] == pytest.approx(1794538801.2)
    assert fds[0]["source"]["extra"]["source"] == "replay" and fds[0]["response"] is None
    shuffled = tmp_path / "reordered.csv"
    lines = (FIX / "caido.csv").read_text(encoding="utf-8").splitlines()
    header = lines[0].split(",")
    import csv as _csv
    import io as _io
    rows = list(_csv.reader(_io.StringIO("\n".join(lines))))
    order = list(reversed(range(len(header)))) + [None]
    buf = _io.StringIO()
    w = _csv.writer(buf)
    for row in rows:
        w.writerow([row[i] if i is not None else ("extra_col" if row is rows[0] else "x") for i in order])
    shuffled.write_text(buf.getvalue(), encoding="utf-8")
    again = list(parsers.iter_caido_csv(shuffled))
    assert [fd["request"]["path"] for fd in again] == ["/v1/ping", "/v1/me?token=hunter2"]


# --- 원시 HTTP 메시지 ----------------------------------------------------------------

def test_parse_raw_http_message_chunked_gzip_deflate_and_br():
    req = parsers.parse_raw_http_message(b"GET /a?x=1 HTTP/1.1\nHost: h\nX-Dup: 1\nX-Dup: 2\n\n", is_request=True)
    assert req["method"] == "GET" and req["path"] == "/a?x=1" and req["http_version"] == "HTTP/1.1"
    assert [h for h in req["headers"] if h[0] == "X-Dup"] == [["X-Dup", "1"], ["X-Dup", "2"]]
    payload = b'{"k":"v"}'
    gz = gzip.compress(payload)
    resp = parsers.parse_raw_http_message(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
                                          + f"{len(gz):x}\r\n".encode() + gz + b"\r\n0\r\n\r\n", is_request=False)
    assert resp["status"] == 200 and resp["reason"] == "OK" and resp["body"] == payload and resp["decoded"] and resp["chunked"]
    raw_deflate = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    deflated = raw_deflate.compress(payload) + raw_deflate.flush()
    assert parsers.parse_raw_http_message(b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\n\r\n" + deflated, is_request=False)["body"] == payload
    assert parsers.parse_raw_http_message(b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\n\r\n" + zlib.compress(payload),
                                          is_request=False)["body"] == payload
    br = parsers.parse_raw_http_message(b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n\r\n\x8b\x03", is_request=False)
    assert br["decoded"] is False and br["body"] == b"\x8b\x03"
    bad_gzip = parsers.parse_raw_http_message(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nnot-gzip", is_request=False)
    assert bad_gzip["decoded"] is False
    assert parsers.normalize_http_version("h2") == "HTTP/2" and parsers.normalize_http_version("http/2.0") == "HTTP/2"
    assert parsers.normalize_http_version("h3") == "HTTP/3" and parsers.normalize_http_version("1.0") == "HTTP/1.0"


def test_body_descriptor_binary_detection():
    assert parsers.body_descriptor(None)["present"] is False
    assert parsers.body_descriptor(b"")["size"] == 0
    assert parsers.body_descriptor(b"\x00\x01binary")["encoding"] == "base64"
    assert parsers.body_descriptor(b"plain text", "image/png")["encoding"] == "base64"
    text = parsers.body_descriptor("한글".encode("euc-kr"), "text/plain; charset=euc-kr")
    assert text["encoding"] == "utf-8" and text["text"] == "한글"


def test_body_descriptor_falls_back_to_utf8_for_codecs_that_reject_replace():
    """SEC-G4: charset=idna·punycode 는 codecs.lookup 을 통과하지만 errors="replace" 를 거부(UnicodeError)한다 → UTF-8 로 해석해 본문을
    유지한다 (이전에는 예외로 항목 전체가 무효 처리돼 응답이 증적에서 사라졌다)."""
    for charset in ("idna", "bogus-charset", "hex"):          # punycode 는 예외 없이 (잘못) 해석되므로 대상 아님
        desc = parsers.body_descriptor(b"password=hunter2", f"text/plain; charset={charset}")
        assert desc["present"] and desc["encoding"] == "utf-8" and desc["text"] == "password=hunter2", charset
    big = parsers.body_descriptor(b"a" * 5000, "text/plain; charset=idna")          # 4 KiB 초과 → _mostly_text 가 errors="ignore" 경로
    assert big["encoding"] == "utf-8" and big["text"] == "a" * 5000


def test_normalize_event_and_importers_sanitize_lone_surrogates():
    """SEC-G1: surrogateescape 잔재·JSON "\\udcXX" 이스케이프가 든 문자열은 정규화 시점에 대체 문자가 된다 (저장소·API·리포트가 UTF-8 직렬화 가능)."""
    evt = {"schema": "xraygun.flow/1", "event": "response", "id": "sg1", "timestamp": 1.7e9,
           "request": {"method": "GET", "scheme": "https", "host": "caf\udce9.example.test", "port": 443, "path": "/caf\udce9",
                       "url": "https://api.example.test/x", "headers": [["X-Test", "caf\udce9"], ["Content-Disposition\udce9", "v"]],
                       "query": [["q", "caf\udce9"]], "body": {"present": True, "size": 4, "text": "caf\udce9 body", "content_type": "text/plain"}},
           "response": {"status_code": 200, "headers": [], "body": {"present": False}}, "error": {"msg": "caf\udce9", "timestamp": 1.7e9}}
    fd = parsers.normalize_event(evt)
    blob = json.dumps(fd, ensure_ascii=False)
    blob.encode("utf-8")                                              # 고립 서로게이트가 남아 있으면 UnicodeEncodeError
    assert "\udce9" not in blob and fd["request"]["host"] == "caf\ufffd.example.test" and fd["request"]["path"] == "/caf\ufffd"
    assert ["X-Test", "caf\ufffd"] in fd["request"]["headers"] and ["Content-Disposition\ufffd", "v"] in fd["request"]["headers"]
    flow = masking.derive_and_mask(fd)
    json.dumps(flow.to_dict(), ensure_ascii=False).encode("utf-8")
    assert parsers.sanitize_text("plain") == "plain" and parsers.sanitize_tree({"k\udce9": ["v\udce9", 1]}) == {"k\ufffd": ["v\ufffd", 1]}
    tree = {"a": "ok"}
    assert parsers.sanitize_tree(tree) is tree                         # 바꿀 것이 없으면 같은 객체


def test_har_import_sanitizes_surrogate_escapes(tmp_path):
    har = {"log": {"version": "1.2", "creator": {"name": "x", "version": "1"}, "entries": [{
        "startedDateTime": "2026-01-01T00:00:00.000Z", "time": 1,
        "request": {"method": "GET", "url": "https://api.example.test/caf\udce9", "httpVersion": "HTTP/1.1",
                    "headers": [{"name": "X-Latin", "value": "caf\udce9"}], "queryString": [], "cookies": [], "headersSize": -1, "bodySize": 0},
        "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "headers": [], "cookies": [],
                     "content": {"size": 3, "mimeType": "text/plain", "text": "ok\udce9"}, "redirectURL": "", "headersSize": -1, "bodySize": 3},
        "cache": {}, "timings": {"send": 0, "wait": 1, "receive": 0}}]}}
    path = tmp_path / "surrogate.har"
    path.write_text(json.dumps(har), encoding="utf-8")                # json.dumps 는 \udce9 를 이스케이프로 기록한다
    flows = flows_of(path, "har")
    blob = json.dumps([f.to_dict() for f in flows], ensure_ascii=False)
    blob.encode("utf-8")
    assert len(flows) == 1 and "\udce9" not in blob and flows[0].request["path"] == "/caf\ufffd"


def test_public_api_key_query_values_are_recorded_as_public_key_params():
    """SEM-07: 토큰 키(key, access_token) 자리의 공개 API 키 형식 값은 마스킹하되 키 이름을 extra.public_key_params 에 남긴다 (서버 원값 경로와
    애드온 derived 경로 모두)."""
    raw = {"kind": "http", "ts": 1794538800.0, "session": None, "request": {
        "method": "GET", "scheme": "https", "host": "www.googleapis.com", "port": 443,
        "path": "/identitytoolkit/v3/relyingparty/verifyPassword?key=AIzaSyD3m0k3yF0rTh3D3m0App1234567890123&lang=ko",
        "url": "https://www.googleapis.com/identitytoolkit/v3/relyingparty/verifyPassword?key=AIzaSyD3m0k3yF0rTh3D3m0App1234567890123&lang=ko",
        "headers": [], "query": [["key", "AIzaSyD3m0k3yF0rTh3D3m0App1234567890123"], ["lang", "ko"]], "body": {"present": False}},
        "response": {"status": 200, "headers": [], "body": {"present": False}}}
    flow = masking.derive_and_mask(raw)
    assert flow.extra["public_key_params"] == ["key"] and ["key", "<masked:39>"] in flow.request["query"] and "token_in_url" in flow.tags
    assert "AIza" not in json.dumps(flow.to_dict())
    secret = masking.derive_and_mask(json.loads(json.dumps(raw).replace("AIzaSyD3m0k3yF0rTh3D3m0App1234567890123", "opaque-session-value-0123")))
    assert "public_key_params" not in secret.extra
    mapbox = dict(raw, request=dict(raw["request"], query=[["access_token", "pk.eyJ1IjoiZGVtbyIsImEiOiJjazEyMzQ1Njc4OTAifQ.abcdefg"]]))
    assert masking.derive_and_mask(mapbox).extra["public_key_params"] == ["access_token"]
    assert masking.PUBLIC_API_KEY_RX.match("pk_live_0123456789abcdef") and not masking.PUBLIC_API_KEY_RX.match("sk_live_0123456789abcdef")
    evt = {"schema": "xraygun.flow/1", "event": "response", "flow_id": "pk1", "timestamp_created": 1794538800.0,
           "request": {"method": "GET", "scheme": "https", "host": "api.mapbox.com", "port": 443, "path": "/tiles?access_token=<masked:53>",
                       "url": "https://api.mapbox.com/tiles?access_token=<masked:53>", "headers": [], "query": [["access_token", "<masked:53>"]],
                       "body": {"present": False}},
           "response": {"status_code": 200, "headers": [], "body": {"present": False}},
           "derived": {"mask_mode": "full", "jwt": [], "token_params": ["access_token"], "public_key_params": ["access_token"]}}
    fd = parsers.normalize_event(evt)
    assert fd["derived"] == {"jwt": [], "token_params": ["access_token"], "public_key_params": ["access_token"]}
    assert masking.derive_and_mask(fd).extra["public_key_params"] == ["access_token"]


# --- .mitm (mitmproxy 지연 import) --------------------------------------------------

def test_iter_mitm_without_mitmproxy_reports_the_install_hint(monkeypatch):
    monkeypatch.setitem(sys.modules, "mitmproxy", None)
    with pytest.raises(parsers.ImportUnavailable) as exc:
        list(parsers.iter_mitm(FIX / "sample.mitm"))
    assert str(exc.value) == parsers.MITM_MISSING == (
        ".mitm 가져오기는 mitmproxy 패키지 필요 (Python 3.12 이상, x-raygun 폴더에서 pip install -e '.[traffic]') → 3.10/3.11 은 별도 환경"
        "(pipx install --python 3.12 mitmproxy)의 mitmdump -nr 재생 또는 HAR 로 내보내기")
    # GAP F3 (R2-15): mitmproxy 12 는 Requires-Python >=3.12 → 3.10/3.11 에서 실패하는 단독 pip install mitmproxy 를 안내하지 않는다
    assert "→ pip install mitmproxy" not in str(exc.value) and str(exc.value).count("→") == 1


def test_iter_mitm_with_mitmproxy():
    pytest.importorskip("mitmproxy")
    fds = list(parsers.iter_mitm(FIX / "sample.mitm"))
    assert fds and all(fd["source"]["kind"] == "mitm" for fd in fds)
    assert all(isinstance(fd["source"]["extra"]["offset_end"], int) for fd in fds)


def test_mitm_flow_event_shapes_with_stand_in_objects():
    class Headers(dict):
        def items(self, multi=False):
            return list(super().items())

        def get(self, key, default=None):
            return super().get(key, default)

    class Msg:
        def __init__(self, content):
            self.content = content
            self.raw_content = content
            self.headers = Headers({"content-type": "application/json"})

    class Req(Msg):
        method, scheme, host, pretty_host, port, path = "GET", "https", "api.example.test", "api.example.test", 443, "/v1?x=1"
        url = pretty_url = "https://api.example.test/v1?x=1"
        http_version, timestamp_start, timestamp_end = "HTTP/2", 1794538800.0, 1794538800.1

        @property
        def query(self):
            return Headers({"x": "1"})

    class Resp(Msg):
        status_code, reason, http_version, timestamp_start, timestamp_end = 200, "OK", "HTTP/2", 1794538800.2, 1794538800.3

    class Conn:
        peername, sockname, tls, tls_version, cipher, sni, alpn, error = ("127.0.0.1", 1), ("127.0.0.1", 8080), True, "TLSv1.3", "X", "api", b"h2", None
        address = ("api.example.test", 443)
        certificate_list: list = []

    class HttpFlow:
        type, id, timestamp_created, error, websocket = "http", "abc", 1794538800.0, None, None
        client_conn = server_conn = Conn()
        request = Req(b"")
        response = Resp(b'{"ok":true}')

    class TcpMsg:
        def __init__(self, from_client, content):
            self.from_client, self.content = from_client, content

    class TcpFlow:
        type, id, timestamp_created, error = "tcp", "tcp1", 1794538801.0, None
        client_conn = server_conn = Conn()
        messages = [TcpMsg(True, b"abc"), TcpMsg(False, b"de")]

    evt = parsers.mitm_flow_event(HttpFlow(), 0)
    assert evt["event"] == "response" and evt["request"]["query"] == [["x", "1"]] and evt["client"]["alpn"] == "h2"
    fd = parsers.normalize_event(evt)
    assert fd["kind"] == "http" and fd["response"]["status"] == 200
    tcp = parsers.mitm_flow_event(TcpFlow(), 1)
    assert tcp["event"] == "tcp_end" and tcp["bytes_client"] == 3 and tcp["bytes_server"] == 2
    assert parsers.normalize_event(tcp)["kind"] == "tcp"

    class Other:
        type = "dns"
        client_conn = server_conn = None
    assert parsers.mitm_flow_event(Other(), 2) is None


# --- 애드온 이벤트 ---------------------------------------------------------------------

def load_events() -> list[dict]:
    return [json.loads(line) for line in (FIX / "events.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]


def test_normalize_event_for_every_addon_event_name():
    events = load_events()
    kinds = {}
    for evt in events:
        fd = parsers.normalize_event(evt)
        assert fd is not None, evt["event"]
        kinds.setdefault(evt["event"], set()).add(fd["kind"])
    assert kinds == {"response": {"http", "websocket"}, "error": {"http"}, "websocket_message": {"websocket"},
                     "tls_failed_client": {"tls_failed"}, "tls_established_client": {"tls_ok"}}
    tls_failed = parsers.normalize_event(events[7])
    assert tls_failed["error"]["msg"].startswith("Certificate verify failed") and tls_failed["dedupe_key"].startswith("tls_failed|address|")
    ws_msg = parsers.normalize_event(events[13])
    assert ws_msg["update_kind"] == "websocket_message" and ws_msg["dedupe_key"] == f"live|{events[13]['flow_id']}"
    assert ws_msg["websocket"]["samples"][0]["encoding"] == "base64"
    login = parsers.normalize_event(events[9])
    assert login["source"]["listener"] is None and login["request"]["query"] == [["lang", "ko"], ["dup", "1"], ["dup", "2"]]
    assert login["session"] == "replay2"
    tcp = {"schema": "xraygun.flow/1", "event": "tcp_end", "flow_id": "t1", "timestamp": 1794538800.0, "messages": 3, "bytes_client": 10,
           "bytes_server": 20, "client": {"peername": ["127.0.0.1", 5], "sockname": ["127.0.0.1", 8080], "tls": False},
           "server": {"address": ["telemetry.example.test", 8081], "peername": ["203.0.113.16", 8081]}}
    fd = parsers.normalize_event(tcp)
    assert fd["kind"] == "tcp" and fd["server"]["host"] == "telemetry.example.test" and fd["server"]["port"] == 8081
    assert fd["extra"] == {"messages": 3, "bytes_client": 10, "bytes_server": 20} and fd["source"]["listener"] == "127.0.0.1:8080"
    flow = masking.derive_and_mask(fd)
    assert flow.kind == "tcp" and "cleartext" in flow.tags and flow.extra["messages"] == 3
    err = parsers.normalize_event(dict(tcp, event="tcp_error"))
    assert err["error"]["msg"] == "TCP 오류"
    assert parsers.normalize_event({"event": "unknown"}) is None and parsers.normalize_event("x") is None
    assert parsers.normalize_event({"event": "response", "request": {}}) is None


@pytest.mark.parametrize("evt,reason", [
    ("text", "이벤트 형식 오류 (JSON 객체 아님)"),
    ({"event": "nope"}, "알 수 없는 이벤트: nope"),
    ({"schema": "other/1", "event": "response"}, "알 수 없는 플로우 스키마: other/1"),
    ({"event": "response", "request": {}}, "flow_id 없음"),
    ({"event": "error", "flow_id": "x"}, "request 없음"),
])
def test_envelope_errors(evt, reason):
    assert parsers.envelope_error(evt) == reason


def test_envelope_accepts_tls_and_tcp_events_without_flow_id():
    assert parsers.envelope_error({"event": "tls_failed_client"}) is None
    assert parsers.envelope_error({"schema": "xraygun.flow/1", "event": "tcp_end"}) is None
    assert all(parsers.envelope_error(e) is None for e in load_events())


# --- 마스킹 전수 검사 ---------------------------------------------------------------------

SWEEP = [("sample.har", "har"), ("chrome.har", "har"), ("firefox.har", "har"), ("slack_arrays.har", "har"), ("fiddler_bom.har", "har"),
         ("burp_items.xml", "burp_xml"), ("caido.json", "caido_json"), ("caido.csv", "caido_csv")]


@pytest.mark.parametrize("name,kind", SWEEP)
def test_no_secret_survives_any_parser(name, kind):
    raw = (FIX / name).read_bytes()
    if kind in ("har", "caido_csv") or name == "caido.json":
        assert SECRET.encode() in raw or base64.b64encode(b"alice:" + SECRET.encode()) in raw or kind == "caido_json" or name == "sample.har"
    for flow in flows_of(FIX / name, kind):
        blob = json.dumps(flow.to_dict(), ensure_ascii=False) + json.dumps(flow.full_bodies, ensure_ascii=False)
        assert SECRET not in blob, (name, blob[blob.find(SECRET) - 120: blob.find(SECRET) + 20])


def test_no_secret_survives_burp_log_and_addon_events():
    for fd in parsers.iter_burp_log(FIX / "burp_log_requests.txt", FIX / "burp_log_responses.txt"):
        flow = masking.derive_and_mask(fd)
        assert SECRET not in json.dumps(flow.to_dict()) + json.dumps(flow.full_bodies)
    for evt in load_events():
        flow = masking.derive_and_mask(parsers.normalize_event(evt))
        blob = json.dumps(flow.to_dict()) + json.dumps(flow.full_bodies)
        assert SECRET not in blob and "another-secret" not in blob


# --- ImportReport (FlowService.import_file) ------------------------------------------------

@pytest.mark.parametrize("cfg,raw_kept", [({}, True), ({"mask_mode": "full"}, False)], ids=["default", "full"])
async def test_import_report_counts_elapsed_and_dedupe_on_reimport(tmp_path, cfg, raw_kept):
    svc = make_service(tmp_path, **cfg)
    report = await svc.import_file(FIX / "sample.har")
    assert (report.kind, report.imported, report.merged, report.invalid, report.skipped) == ("har", 4, 0, 0, 0)
    assert len(report.file_sha256) == 64 and report.elapsed_s >= 0.0 and report.notes[-1].startswith("세션 미지정 → 시각 기준 배정 0건")
    again = await svc.import_file(FIX / "sample.har")
    assert (again.imported, again.merged) == (0, 0) and again.file_sha256 == report.file_sha256       # D9: 같은 내용은 건너뜀
    assert again.notes == [f"같은 내용(sha256 일치)의 파일 이미 가져옴: sample.har ({svc.store.import_records()[0]['ts']}) → 건너뜀 "
                           "(플로우 중복 계수 방지, 다시 가져오려면 xraygun flows import --force 또는 REST 본문 force: true), 세션 없는 기록을 세션에 "
                           "넣으려면 --session ID (캡처 세션 없음 → xraygun flows session start 후 id 지정, 목록은 xraygun flows session status)"]   # R2-02: 실제 명령
    assert all(f.count == 1 for f in svc.store.all_flows())
    renamed = tmp_path / "copy-of-sample.har"
    renamed.write_bytes((FIX / "sample.har").read_bytes())
    copied = await svc.import_file(renamed)                                                           # 경로가 달라도 sha256 으로 판별
    assert (copied.imported, copied.merged) == (0, 0) and copied.notes[0].startswith("같은 내용(sha256 일치)의 파일 이미 가져옴: sample.har")
    forced = await svc.import_file(FIX / "sample.har", force=True)
    assert (forced.imported, forced.merged) == (0, 4) and svc.store.get(svc.store.all_flows()[0].id).count == 2
    burp = await svc.import_file(FIX / "burp_log_requests.txt", responses=FIX / "burp_log_responses.txt")
    assert burp.kind == "burp_log" and burp.imported == 3 and parsers.BURP_LOG_NOTE in burp.notes
    caido = await svc.import_file(FIX / "caido.csv", kind="caido_csv")
    assert caido.imported == 2
    jsonl = (tmp_path / "evidence" / "flows" / "flows.jsonl")
    svc.store.flush(force=True)
    lines = jsonl.read_text(encoding="utf-8").splitlines()
    assert json.loads(lines[0])["schema"] == FLOWS_SCHEMA and (SECRET in jsonl.read_text(encoding="utf-8")) is raw_kept
    bodies = list((tmp_path / "evidence" / "flows" / "bodies").glob("*/*.txt"))
    assert bodies and any(SECRET in p.read_text(encoding="utf-8") for p in bodies) is raw_kept


async def test_import_errors_and_size_cap_message(tmp_path):
    svc = make_service(tmp_path, import_max_mb=8)
    with pytest.raises(ImportFileError) as missing:
        await svc.import_file(tmp_path / "nope.har")
    assert missing.value.status_code == 404 and str(missing.value) == f"가져오기 파일 없음: {tmp_path / 'nope.har'}"
    with pytest.raises(ImportFileError, match="알 수 없는 형식"):
        await svc.import_file(FIX / "sample.har", kind="pcap")
    big = tmp_path / "big.har"
    with open(big, "wb") as fo:
        fo.write(b'{"log": {"entries": []}}')
        fo.truncate(8 * 1024 * 1024 + 10)
    with pytest.raises(ImportFileError) as cap:
        await svc.import_file(big)
    assert cap.value.status_code == 400 and "가져오기 파일 크기 상한 8MB 초과" in str(cap.value)
    with pytest.raises(ImportFileError, match="엔티티 선언 포함"):
        await svc.import_file(FIX / "burp_entities.xml")


async def test_explicit_kind_is_checked_against_detection_before_the_dedupe_shortcut(tmp_path):
    """E2E-09: 이미 가져온 파일에 잘못된 --kind 를 주면 sha256 건너뜀(조용한 0건 성공)이 아니라 400 형식 불일치; 새 파일도 같은 거부로 부분 가져오기
    없음. 판별 결과와 같은 명시 kind 는 그대로 진행(중복 건너뜀), 판별 불가 파일은 명시 kind 를 믿는다."""
    svc = make_service(tmp_path)
    first = await svc.import_file(FIX / "sample.har")
    assert first.imported == 4
    with pytest.raises(ImportFileError) as known:
        await svc.import_file(FIX / "sample.har", kind="burp_xml")
    assert known.value.status_code == 400 and str(known.value) == ("형식 불일치: --kind burp_xml 지정, 파일 판별 결과 HAR 1.2(har) → "
                                                                    "--kind 생략(자동 판별) 또는 --kind har")
    with pytest.raises(ImportFileError, match=r"형식 불일치: --kind caido_json 지정, 파일 판별 결과 HAR 1\.2\(har\)"):
        await svc.import_file(FIX / "chrome.har", kind="caido_json")
    assert svc.store.stats()["flows"] == 4 and len(svc.store.import_records()) == 1       # 거부된 가져오기는 기록·플로우를 남기지 않음
    same = await svc.import_file(FIX / "sample.har", kind="har")
    assert (same.imported, same.merged) == (0, 0) and same.notes[0].startswith("같은 내용(sha256 일치)의 파일 이미 가져옴")
    burp = await svc.import_file(FIX / "burp_log_requests.txt", kind="burp_log", responses=FIX / "burp_log_responses.txt")
    assert burp.imported == 3
    odd = tmp_path / "odd.txt"
    odd.write_text("hello\n", encoding="utf-8")                                             # detect_kind 판별 불가 → 명시 kind 유지
    with pytest.raises(ValueError):
        parsers.detect_kind(odd)
    report = await svc.import_file(odd, kind="caido_csv")
    assert report.kind == "caido_csv" and report.imported == 0


async def test_import_timeout_note_keeps_partial_flows(tmp_path, monkeypatch):
    svc = make_service(tmp_path)
    svc.import_timeout = 0.05
    real = parsers.iter_import
    import threading
    gate = threading.Event()

    def slow_import(path, kind, **kw):
        it = real(path, kind, **kw)
        first = next(it)
        yield first
        gate.wait(2.0)                    # 시간 초과 뒤 취소 신호를 받을 때까지 멈춘 파서
        yield from it

    monkeypatch.setattr("xraygun.flows.service.iter_import", slow_import)
    monkeypatch.setattr("xraygun.flows.service.IMPORT_BATCH", 1)
    report = await svc.import_file(FIX / "sample.har")
    gate.set()
    assert "가져오기 시간 초과 (0초) → 파일 분할" in report.notes and report.imported == 1


async def test_import_elapsed_note_for_slow_imports(tmp_path, monkeypatch):
    clock = FakeClock()
    svc = make_service(tmp_path)
    svc.clock = clock
    real = parsers.iter_import

    def ticking(path, kind, **kw):
        for fd in real(path, kind, **kw):
            clock.advance(10.0)
            yield fd

    monkeypatch.setattr("xraygun.flows.service.iter_import", ticking)
    report = await svc.import_file(FIX / "sample.har")
    assert report.elapsed_s == pytest.approx(40.0) and "가져오기 sample.har 40초 소요" in report.notes
    assert any("가져오기 sample.har 40초 소요" in m for _lv, m in svc.logs)


def test_iter_mitm_with_external_mitmproxy_python():
    """XRAYGUN_MITM_PYTHON(별도 venv 의 mitmproxy)로 .mitm 가져오기·오프셋 이어 읽기를 하위 프로세스에서 확인 (없으면 skip)."""
    import os
    import site
    import subprocess
    python = os.environ.get("XRAYGUN_MITM_PYTHON")
    if not python or not Path(python).exists():
        pytest.skip("XRAYGUN_MITM_PYTHON 미설정 (mitmproxy 가 있는 파이썬)")
    script = (
        "import json, sys\n"
        f"sys.path.insert(0, {str(ROOT)!r})\n"
        f"sys.path.extend({site.getsitepackages()!r})\n"
        "from xraygun.flows import parsers, masking\n"
        f"fds = list(parsers.iter_mitm({str(FIX / 'sample.mitm')!r}))\n"
        "flows = [masking.derive_and_mask(fd) for fd in fds]\n"
        "off = fds[1]['source']['extra']['offset_end']\n"
        f"rest = list(parsers.iter_mitm({str(FIX / 'sample.mitm')!r}, offset=off))\n"
        "blob = json.dumps([f.to_dict() for f in flows]) + json.dumps([f.full_bodies for f in flows])\n"
        "print(json.dumps({'kinds': [f.kind for f in flows], 'rest': [r['request']['host'] for r in rest],\n"
        "                  'leak': 'hunter2' in blob or 'another-secret' in blob, 'ws': flows[-1].websocket['messages']}))\n"
    )
    out = subprocess.run([python, "-c", script], capture_output=True, text=True, timeout=60, cwd=str(ROOT))
    assert out.returncode == 0, out.stderr[-2000:]
    result = json.loads(out.stdout.strip().splitlines()[-1])
    assert result == {"kinds": ["http", "http", "http", "websocket"], "rest": ["pinned.example.test", "ws.example.test"], "leak": False, "ws": 3}


# --- 마스킹 단위 (masking.py) -------------------------------------------------------------

def test_mask_headers_keep_scheme_cookie_attributes_and_names():
    headers = [["Authorization", "Bearer abcdefghijklmnop"], ["Proxy-Authorization", "Basic dXNlcjpwYXNz"], ["Cookie", "sid=hunter2; theme=dark"],
               ["Set-Cookie", "sid=hunter2; Path=/; Secure; HttpOnly; SameSite=Lax"], ["X-Api-Key", "k-123"], ["X-User-Password", "hunter2"],
               ["User-Agent", "DemoApp/1"], ["Authorization", "<masked:12>"], ["Bad"]]
    out = masking.mask_headers(headers)
    assert out[0] == ["Authorization", "Bearer <masked:16>"] and out[1] == ["Proxy-Authorization", "Basic <masked:12>"]
    assert out[2] == ["Cookie", "sid=<masked:7>; theme=<masked:4>"]
    assert out[3] == ["Set-Cookie", "sid=<masked:7>; Path=/; Secure; HttpOnly; SameSite=Lax"]
    assert out[4] == ["X-Api-Key", "<masked:5>"] and out[5] == ["X-User-Password", "<masked:7>"] and out[6] == ["User-Agent", "DemoApp/1"]
    assert out[7] == ["Authorization", "<masked:12>"] and len(out) == 8                       # 이미 마스킹된 값은 그대로, 깨진 쌍은 버림
    assert masking.header_needs_mask("x-session-token") and not masking.header_needs_mask("accept")
    assert masking.mask_header_value("set-cookie", "flagonly") == "<masked:8>"
    assert masking.parse_cookie_attrs("sid=<masked:7>; Path=/; SameSite") == {"name": "sid", "secure": False, "httponly": False, "samesite": "unset"}


def test_mask_url_query_userinfo_path_markers_and_long_segments():
    url = "https://user:hunter2@api.example.test/v1/users/alice%40demo.test/aGVsbG8td29ybGQtdG9rZW4tdmFsdWU?token=abc&lang=ko&next=010-1234-5678"
    masked_url, info = masking.mask_url(url, ["alice@demo.test"])
    assert masked_url == "https://<masked:12>@api.example.test/v1/users/<marker:1>/<masked:31>?token=<masked:3>&lang=ko&next=01*********78"
    assert info["token_params"] == ["token", "userinfo"] and info["markers"] == ["marker:1"]
    assert info["query"][0] == ["token", "<masked:3>"] and info["sensitive_hits"] and "hunter2" not in masked_url
    pairs, keys, markers, hits = masking.mask_query_pairs([["id_token", "eyJabc.def.ghi"], ["q", "alice@demo.test"], ["bad"]], ["alice@demo.test"])
    assert pairs == [["id_token", "<masked:14>"], ["q", "<marker:1>"]] and keys == ["id_token"] and markers == ["marker:1"]
    assert masking.encode_query([["a b", "<masked:3>"], ["flag", ""]]) == "a%20b=<masked:3>&flag"
    assert masking.mask_path("/v1/AAAAAAAAAAAAAAAAAAAAAAAA/x") == "/v1/<masked:24>/x"


def test_match_and_mask_markers_across_encodings():
    markers = ["alice@demo.test", "홍길동"]
    b64 = base64.b64encode("name=홍길동 mail=alice@demo.test".encode()).decode()
    b64url = base64.urlsafe_b64encode(b'{"u":"alice@demo.test","pad":"????>>>"}').decode().rstrip("=")
    text = f'raw alice@demo.test enc alice%40demo.test json "\\ud64d\\uae38\\ub3d9" b64 {b64} url {b64url}'
    hits = masking.match_markers(text, markers)
    assert (1, None) in hits and (2, "json-escaped") in hits
    assert masking.match_markers("only alice%40demo.test", markers) == [(1, "urlencoded")]
    assert masking.match_markers(f"blob {b64}", markers) == [(1, "base64"), (2, "base64")]
    assert masking.match_markers(f"blob {b64url}", markers) == [(1, "base64")]
    assert masking.match_markers("", markers) == [] and masking.match_markers("x", []) == []
    masked, labels = masking.mask_markers(text, markers)
    assert "alice" not in masked and "홍길동" not in masked and "\\ud64d" not in masked and b64 not in masked and b64url not in masked
    assert set(labels) >= {"marker:1", "marker:1 (urlencoded)", "marker:2 (json-escaped)", "marker:1 (base64)"}
    assert masking.marker_label(3, None) == "marker:3" and masking.marker_label(3, "base64") == "marker:3 (base64)"


SECRET_LISTS = [
    '{"password":["hunter2secret"]}', '{\n "password": [\n  "hunter2secret",\n  1234567, null\n ]\n}', '{"headers": {"Authorization": [\n "Bearer hunter2secret"]}}',
    '{"refresh_token": ["hunter2secret", "hunter2secret"], "items": ["a", "b"]}', '{"password": ["x-first", "hunter2sec',
    '{"refresh_token":["x-first",{"value":"hunter2secret","exp":1234567}]}', '{"password":["x-first",["hunter2secret"]]}',
    '{"password":["x-first",{"a":1},"hunter2secret"]}', '{"password":[["hunter2secret","x-first"],["hunter2secret"]]}',
    "{\"password\":['x-first','hunter2secret']}", '{"password":["x-first",["hunter2sec',
]


@pytest.mark.parametrize("text", SECRET_LISTS)
def test_secret_values_inside_json_lists_are_masked_everywhere(text):
    """비밀 키의 값이 배열이면 여는 괄호만 가려져 값이 저장되던 문제: 플로우 저장·후킹 이벤트·애드온 전송이 같은 규칙을 쓴다."""
    from xraygun.hooks.protocol import mask_text
    from xraygun.proxy_addon import _mask_text

    for mask in (lambda s: masking.mask_body_text(s, content_type="application/json")[0], mask_text, lambda s: _mask_text(s, "full", "application/json")):
        out = mask(text)
        assert "hunter2" not in out and "1234567" not in out and "x-first" not in out, out
        assert mask(out) == out and ('"items": ["a", "b"]' in out) is ("items" in text)
    kept = masking.mask_body_text('{\n "password": [\n  "hunter2secret", null\n ]\n}')[0]
    assert kept == '{\n "password": [\n  "<masked:13>", null\n ]\n}', "배열 구조 유지"
    records = '{"cards": [{"title": "안내", "rows": [1, 2]}], "password": ["hunter2secret", {"a": 7}, true], "next": "x"}'
    assert masking.mask_body_text(records)[0] == \
        '{"cards": [{"title": "안내", "rows": [1, 2]}], "password": ["<masked:13>", {"a": "<masked:1>"}, true], "next": "x"}', "레코드 목록은 유지"


@pytest.mark.parametrize("prefix", ["%22", "h=Bearer%20", "\\u0022", "\\u003d", "\\n", " ", "="])
def test_tokens_with_a_long_header_are_masked_after_an_escape(prefix):
    """인증서 사슬(x5c)이 든 JWT 헤더는 512자를 넘는다. 퍼센트·JSON 이스케이프의 끝 글자는 토큰의 앞 글자가 아니므로 시작으로 인정한다."""
    from xraygun.checks.adb import scan_sensitive
    from xraygun.hooks.protocol import mask_text
    from xraygun.proxy_addon import _mask_text

    def b64u(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    head = b64u({"alg": "ES256", "x5c": ["MIIC" + "A" * 2000]})
    jws = f"{head}.{b64u({'sub': 'user-1', 'exp': 3700})}.c2lnbmF0dXJlc2lnbmF0dXJl"
    jwe = f"{head}.a2V5a2V5a2V5.aXZpdml2aXY.Y2lwaGVydGV4dA.dGFndGFndGFn"
    for token in (jws, jwe):
        text = f"data=%7B{prefix}{token}%22%7D"
        sent = _mask_text(text, "full", "text/plain")              # 애드온은 JWE 를 그대로 보내고 서버가 저장 전에 가린다
        for out in (masking.mask_body_text(text)[0], mask_text(text), masking.mask_body_text(sent)[0], sent if token == jws else ""):
            assert head[:24] not in out, (prefix, out[:120])
        assert [hit[:5] for hit in scan_sensitive(text)] == ["[JWT]"] and head[:24] in scan_sensitive(text)[0]
    assert [j["alg"] for j in masking.extract_jwt_info(f"data=%7B{prefix}{jws}%22%7D", "body")] == ["ES256"]


def test_personal_data_and_placeholders_inside_secret_lists_keep_their_evidence():
    """비밀 키의 배열에 든 카드번호·주민등록번호·휴대폰번호·이메일·JWT 는 민감 패턴 단계가 가리고 기록한다: 배열 단계에서 먼저 <masked:N> 으로 바꾸면
    flow.sensitive 의 근거가 사라진다. 따옴표 없는 자리표시자는 쪼개지 않는다."""
    from xraygun.proxy_addon import _mask_text

    def b64u(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    jwt = f"{b64u({'alg': 'HS256', 'typ': 'JWT'})}.{b64u({'sub': 'user-1', 'exp': 3700})}.c2lnbmF0dXJl"
    for key, value, label in [("cards", "4111-1111-1111-1111", "카드번호"), ("ssn_list", "900101-1234567", "주민등록번호"), ("pins", "010-1234-5678", "휴대폰번호"),
                              ("tokens", "alice@demo.test", "이메일"), ("tokens", jwt, "JWT")]:
        raw = json.dumps({key: ["hunter2", value]})
        for text in (raw, _mask_text(raw, "full", "application/json")):
            masked, hits, _markers = masking.mask_body_text(text, content_type="application/json")
            assert value not in masked and "hunter2" not in masked and '"<masked:7>"' in masked
            if text is raw or value != jwt:                                 # JWT 는 애드온이 먼저 가리고 파생 정보로 전달한다
                assert hits and label in hits[0].split("]")[0], (key, hits)
    for text in ('{"pins": [<marker:1>, 5678, "<marker:2 (base64)>"]}', '{"password": [<masked:5>, 5678]}'):
        out = masking.mask_json_keys(text)
        assert out == text.replace("5678", '"<masked:4>"')
    assert masking.mask_body_text('{"pins": [1234, 5678]}', markers=["1234"])[0] == '{"pins": [<marker:1>, "<masked:4>"]}'
    # 배열 원소만 가리고 뒤의 필드는 남긴다: 값을 다음 단계로 넘기면 공백 없는 JSON 에서 비밀번호 패턴이 본문 끝까지 가린다
    compact = '{"password":["010-1234-5678"],"device":{"model":"SM-G991N"},"result":"ok"}'
    masked, hits, _markers = masking.mask_body_text(compact)
    assert masked == compact.replace("010-1234-5678", "<masked:13>") and "[휴대폰번호]" in hits[0] and "010-1234" not in "".join(hits)
    assert masking.mask_body_text(masked)[0] == masked
    partial = _mask_text(json.dumps({"tokens": [jwt]}), "partial", "application/json")
    jwe = f"{b64u({'alg': 'dir', 'enc': 'A256GCM'})}..{'aXZpdml2aXY'}.{'Y2lwaGVydGV4dA'}.{'dGFndGFndGFn'}"
    for text in (partial, json.dumps({"tokens": [jwe]})):
        masked, hits, _markers = masking.mask_body_text(text)
        assert hits and hits[0].startswith("[JWT]") and "eyJ" not in masked + hits[0]
    for key in ("x-api-key", "passphrase", "client_api_key"):
        assert "hunter2" not in masking.mask_json_keys('{"%s": ["hunter2", "hunter2"], "other": "hunter2"}' % key).split("other")[0]


@pytest.mark.parametrize("body", [
    '{"password":' + " " * 200_000 + '{"token":"abc"}}', '"token":[' * 25_000, '{"token":[' * 25_000, '"token":[1,' * 23_000, '"token":[a ' * 23_000,
    '"token":' + "[" * 250_000, '"token":[1' + ",[1" * 60_000 + "]" * 60_000, '\\"' * 125_000, "eyJ" * 83_000, "%22eyJ" * 41_000, "\\neyJ" * 50_000, "eyJhbGciOiJub25lIn0." * 12_500, "a" * 250_000 + "@",
    "a@" * 125_000, "a.a@a." * 41_000, 'Content-Disposition: form-data; name="a' * 6_500, 'Content-Disposition: x; name="a"\r\n' * 7_500, "Content-Disposition:" * 12_500,
    'Content-Disposition:name="a"' + "x\r\n" * 80_000,
], ids=["blanks", "open-keys", "open-objects", "values", "bare", "brackets", "nested", "escapes", "jwt-heads", "jwt-percent", "jwt-escape", "jwt-segments", "mail-local", "mail-at", "mail-dots",
        "parts", "part-lines", "part-heads", "part-headers"])
def test_masking_time_stays_linear_for_hostile_bodies(body):
    """서버 응답은 상대가 정한다: 공백·괄호를 길게 늘인 본문 하나로 수집이 멈추지 않는다 (공백 4천 자에 약 1분 걸리던 정규식 제거)."""
    from xraygun.hooks.protocol import mask_text
    from xraygun.proxy_addon import _mask_text

    started = time.perf_counter()
    for mask in (lambda s: masking.mask_body_text(s), lambda s: masking.mask_body_text(s, mode="off"), mask_text,
                 lambda s: _mask_text(s, "full", "application/json")):
        mask(body)
    assert time.perf_counter() - started < 15


def test_mask_body_text_pipeline_and_json_keys():
    text = json.dumps({"email": "alice@demo.test", "password": "hunter2", "pin": 1234, "note": "4111-1111-1111-1111", "ok": True,
                       "token": None, "otp": "<masked:6>"})
    masked, hits, markers = masking.mask_body_text(text, content_type="application/json", markers=["alice@demo.test"])
    assert '"email": "<marker:1>"' in masked and '"password": "<masked:7>"' in masked and '"pin": "<masked:4>"' in masked
    assert '"token": null' in masked and '"otp": "<masked:6>"' in masked and "4111-1111-1111-1111" not in masked
    assert markers == ["marker:1"] and hits[0].startswith("[비밀번호, 카드번호] 본문:") and "41***************11" in hits[0]
    form = masking.mask_json_keys("user=alice&secret=hunter2&n=1", "application/x-www-form-urlencoded")
    assert form == "user=alice&secret=<masked:7>&n=1"
    assert masking.mask_json_keys("", "") == ""
    plain, plain_hits = masking.mask_sensitive("line one\nRRN 900101-1234567 here\n", location="본문")
    assert "900101-1234567" not in plain and plain_hits[0].startswith("[주민등록번호] 본문:")
    assert masking.mask_sensitive("password=<masked:7>")[0] == "password=<masked:7>"
    assert masking.is_placeholder(" <masked:3> ") and masking.is_placeholder("<marker:2 (base64)>") and not masking.is_placeholder("x")


def test_extract_jwt_info_partial_unsigned_and_masked_signature():
    def b64u(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    header, claims = b64u({"alg": "HS256", "kid": "k1"}), b64u({"iss": "issuer", "sub": "user-1", "email": "alice@demo.test", "iat": 100, "exp": 3700,
                                                               "aud": ["a", "b"]})
    token = f"{header}.{claims}.c2lnbmF0dXJl"
    full = masking.extract_jwt_info(f"Bearer {token}", "authorization")
    assert full[0]["alg"] == "HS256" and full[0]["age_hours"] == 1.0 and full[0]["aud"] == "a,b" and full[0]["claims_text"] is None
    assert full[0]["signed"] is True and len(full[0]["fp"]) == 12
    partial = masking.extract_jwt_info(token, "body", mode="partial", markers=["alice@demo.test"])
    assert "alice" not in partial[0]["claims_text"] and "<marker:1>" in partial[0]["claims_text"] and '"iss":"<masked:6>"' in partial[0]["claims_text"]
    none_alg = f"{b64u({'alg': 'none'})}.{b64u({'sub': 'x'})}."
    unsigned = masking.extract_jwt_info(none_alg, "query", now=100.0)
    assert unsigned[0]["alg"] == "none" and unsigned[0]["signed"] is False and unsigned[0]["exp"] is None
    upstream = masking.extract_jwt_info(f"Bearer {header}.{claims}.<masked:43>", "authorization")
    assert upstream[0]["signed"] is True                                         # 애드온 partial 모드: 서명만 가린 토큰
    assert masking.extract_jwt_info(f"{token} {token}", "x").__len__() == 1 and masking.extract_jwt_info("eyJnotjwt.abc", "x") == []
    flow = masking.derive_and_mask({"kind": "http", "ts": 1.0, "request": {"method": "GET", "scheme": "https", "host": "api.example.test",
                                    "url": "https://api.example.test/", "headers": [["authorization", f"Bearer {none_alg}"]]},
                                    "response": {"status": 200, "headers": [], "body": {}}})
    assert {"jwt", "jwt_alg_none", "jwt_no_exp"} <= set(flow.tags)


def test_binary_runs_process_body_and_fingerprint():
    data = b"\x00\x01ab\x00contact=alice@demo.test\x00\xff" + "주민번호 900101-1234567".encode() + b"\x00"
    runs = masking.scan_binary_runs(data, 4096)
    assert "contact=alice@demo.test" in runs and any("900101-1234567" in r for r in runs) and "ab" not in runs
    assert masking.scan_binary_runs(data, 5) == [] and masking.scan_binary_runs(b"", 10) == []
    desc = {"present": True, "size": len(data), "content_type": "application/octet-stream", "encoding": "base64",
            "text": base64.b64encode(data).decode()}
    body, full, hits, markers, jwts, keys = masking.process_body(desc, side="요청", markers=["alice@demo.test"])
    assert body["preview"] == f"<binary {len(data)} bytes>" and full is None and markers == ["marker:1"]
    assert all(h.endswith("(binary 추출)") for h in hits) and len(hits) >= 2
    assert masking.process_body(desc, side="요청", scan_binary=False)[2] == []
    text_desc = {"present": True, "content_type": "application/json", "text": json.dumps({"version": "1", "a": "x" * 50})}
    tb, tfull, _h, _m, _j, tkeys = masking.process_body(text_desc, side="응답", body_preview=10, body_limit=30)
    assert tb["preview"] == tfull[:10] and len(tfull) == 30 and tb["truncated"] is True and tb["sha256"] and tkeys == []
    assert masking.is_binary_content_type("application/grpc+proto; x") and not masking.is_binary_content_type("text/plain")
    assert masking.fingerprint("token-a") == masking.fingerprint("token-a") != masking.fingerprint("token-b")
    assert masking.masked(-1) == "<masked:0>"


def test_derive_and_mask_tags_cookie_cache_version_and_tls():
    fd = {"kind": "http", "ts": 1794538800.0, "client": {"tls_version": "TLSv1.1", "cipher": "DES-CBC3-SHA", "sni": "api.example.test"},
          "request": {"method": "GET", "scheme": "https", "host": "api.example.test", "port": 443, "url": "https://api.example.test/v1/app/config?version=3",
                      "query": [["version", "3"]], "headers": [["authorization", "Basic dXNlcjpodW50ZXIy"]], "body": {}},
          "response": {"status": 200, "headers": [["content-type", "application/json"], ["set-cookie", "session_id=abc; Path=/"]],
                       "body": {"present": True, "content_type": "application/json",
                                "text": json.dumps({"min_version": "3.0", "name": "A", "phone": "010-1234-5678"})}}}
    flow = masking.derive_and_mask(fd)
    for tag in ("basic_auth", "cookie_insecure", "cookie_nohttponly", "cookie_nosamesite", "no_store_missing", "version_check", "plaintext_json",
                "tls_legacy", "weak_cipher", "decrypted", "pii"):
        assert tag in flow.tags, tag
    assert flow.request["auth_fp"] and flow.id.startswith("f-") and flow.mask_mode == "full"
    tcp = masking.derive_and_mask({"kind": "tcp", "ts": 1.0, "client": {"tls": False}, "server": {"host": "203.0.113.5", "port": 9000},
                                   "source": {"extra": {"messages": 2, "bytes_client": 3, "bytes_server": 4}}})
    assert tcp.extra == {"messages": 2, "bytes_client": 3, "bytes_server": 4} and {"cleartext", "ip_literal"} <= set(tcp.tags)
    browser = masking.derive_and_mask({"kind": "websocket", "ts": 1.0, "source": {"extra": {"browser": True}},
                                       "request": {"method": "GET", "scheme": "wss", "host": "chat.example.test", "url": "wss://chat.example.test/"},
                                       "websocket": {"messages": 1, "samples": [{"from_client": True, "text": "{\"password\":\"hunter2\"}", "size": 20},
                                                                                {"from_client": False, "encoding": "base64", "size": 4}]}})
    assert "decrypted" not in browser.tags and browser.websocket["samples"][0]["text"] == '{"password":"<masked:7>"}'
    assert browser.websocket["samples"][1]["text"] == "<binary 4 bytes>"
    assert masking.derive_and_mask({"kind": "tls_failed", "ts": 1.0, "error": {"msg": "x", "timestamp": 2.0}}).error == {"msg": "x", "ts": 2.0}


def test_version_check_tag_requires_an_update_response_field():
    """RT-07: 요청 쪽 버전 필드(appVersion/build/versionCode)만으로는 version_check 를 달지 않는다; 응답 업데이트 필드 + (요청 버전 필드 | 버전·설정
    경로) 또는 iTunes lookup 만 태그. 필드 판정은 키 토큰 완전 일치 (conversion_id 의 version, rebuild 의 build 는 버전 필드 아님)."""
    def flow(path, req_body=None, resp_body=None, query=None, host="api.example.test"):
        req_desc = {"present": True, "content_type": "application/json", "text": json.dumps(req_body)} if req_body else {}
        fd = {"kind": "http", "ts": 1794538800.0, "client": {"tls_version": "TLSv1.3", "sni": host},
              "request": {"method": "POST" if req_body else "GET", "scheme": "https", "host": host, "port": 443, "url": f"https://{host}{path}",
                          "query": query or [], "headers": [], "body": req_desc},
              "response": {"status": 200, "headers": [["content-type", "application/json"]],
                           "body": {"present": True, "content_type": "application/json", "text": json.dumps(resp_body or {"ok": True})}}}
        return masking.derive_and_mask(fd)
    assert "version_check" not in flow("/api/v2/update_profile", {"name": "Kim", "appVersion": "1.2.0"}).tags
    assert "version_check" not in flow("/api/account/update-password", {"old": "a", "new": "b", "build": "412"}).tags
    assert "version_check" not in flow("/api/app/config", query=[["versionCode", "412"]], resp_body={"theme": "dark"}).tags
    assert "version_check" not in flow("/api/version-check", {"deviceId": "x"}).tags
    assert "version_check" not in flow("/api/events", {"conversion_id": "7", "rebuild": True}, {"min_version": "1"}).tags
    assert "version_check" in flow("/v1/app/config", query=[["version", "3.2.0"]], resp_body={"min_version": "3.0.0", "force_update": False}).tags
    assert "version_check" in flow("/api/version", resp_body={"latest_version": "3.2.1", "update_required": True}).tags
    assert "version_check" in flow("/api/home", {"client_version": "3.1"}, {"minimumVersion": "3.0"}).tags
    assert "version_check" in flow("/lookup", query=[["bundleId", "com.example"]], host="itunes.apple.com").tags
    assert masking.key_matches(masking.VERSION_FIELD_RX, "x-app-ver") and not masking.key_matches(masking.VERSION_FIELD_RX, "diversion")


# --- 애드온 derived 블록 (전송 전 마스킹된 값의 파생 정보) --------------------------------------------

def _b64url(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")


def _derived_event(**over) -> dict:
    evt = {"schema": "xraygun.flow/1", "event": "response", "flow_id": "d1", "timestamp_created": 1794538800.0,
           "client": {"peername": ["10.0.0.2", 40000], "sockname": ["10.0.0.1", 8080], "tls": True, "tls_version": "TLSv1.3", "sni": "api.example.test"},
           "server": {"address": ["api.example.test", 443], "peername": ["203.0.113.10", 443], "tls": True},
           "request": {"method": "GET", "scheme": "https", "host": "api.example.test", "pretty_host": "api.example.test", "port": 443,
                       "path": "/v1/me?lang=ko&sig=<masked:120>", "pretty_url": "https://api.example.test/v1/me?lang=ko&sig=<masked:120>",
                       "http_version": "HTTP/2.0", "headers": [["Authorization", "Bearer <masked:46>"]], "query": [["lang", "ko"], ["sig", "<masked:120>"]],
                       "timestamp_start": 1794538800.0, "body": {"present": False, "streamed": False, "size": 0}},
           "response": {"status_code": 200, "reason": "OK", "http_version": "HTTP/2.0", "headers": [["Content-Type", "application/json"]],
                        "timestamp_end": 1794538800.2, "body": {"present": False, "streamed": False, "size": 0}},
           "derived": {"mask_mode": "full",
                       "jwt": [{"where": "authorization", "alg": "HS256", "typ": "JWT", "kid": None, "exp": 1700003600, "iat": 1700000000, "nbf": None,
                                "aud": None, "age_hours": 1.0, "signed": True},
                               {"where": "query", "alg": "none", "typ": "JWT", "kid": None, "exp": None, "iat": None, "nbf": None, "aud": "app",
                                "age_hours": None, "signed": False}],
                       "token_params": ["sig"]}}
    evt.update(over)
    return evt


def test_normalize_event_carries_the_addon_derived_block():
    fd = parsers.normalize_event(_derived_event())
    assert fd["derived"] == {"jwt": _derived_event()["derived"]["jwt"], "token_params": ["sig"]}
    assert parsers.normalize_event(_derived_event(derived={"mask_mode": "full", "jwt": [], "token_params": []}))["derived"] is None
    assert parsers.normalize_event(_derived_event(derived="junk"))["derived"] is None
    assert parsers.normalize_event(_derived_event(derived={"jwt": "x", "token_params": {"a": 1}}))["derived"] is None
    plain = _derived_event()
    plain.pop("derived")
    assert parsers.normalize_event(plain)["derived"] is None
    assert parsers.envelope_error(_derived_event()) is None


def test_derive_and_mask_merges_derived_jwts_and_token_params_full_mode():
    """full 모드: 저장 원문에는 JWT 가 없고(<masked:N>) 토큰 쿼리 키 이름(sig)도 TOKEN_PARAM 규칙에 걸리지 않지만, derived 로 태그가 붙는다."""
    flow = masking.derive_and_mask(parsers.normalize_event(_derived_event()))
    assert {"jwt", "jwt_alg_none", "jwt_no_exp", "token_in_url", "decrypted"} <= set(flow.tags)
    assert [j["where"] for j in flow.jwt] == ["authorization", "query"]
    assert flow.jwt[0]["exp"] == 1700003600 and flow.jwt[0]["age_hours"] == 1.0 and flow.jwt[0]["fp"] is None and flow.jwt[0]["signed"] is True
    assert flow.jwt[1]["alg"] == "none" and flow.jwt[1]["aud"] == "app" and flow.jwt[1]["signed"] is False
    plain = _derived_event()
    plain.pop("derived")
    bare = masking.derive_and_mask(parsers.normalize_event(plain))
    assert bare.jwt == [] and not {"jwt", "jwt_alg_none", "jwt_no_exp", "token_in_url"} & set(bare.tags)
    assert "<masked:46>" in dict(flow.request["headers"])["Authorization"] and "hunter2" not in json.dumps(flow.to_dict())


def test_derive_and_mask_does_not_double_count_a_jwt_the_server_still_sees_partial_mode():
    """partial 모드: header.claims.<masked:sig> 는 서버가 직접 추출한다 → derived 의 같은 토큰(alg/exp/iat 일치)은 중복 추가하지 않는다."""
    header, claims = _b64url({"alg": "HS256", "typ": "JWT"}), _b64url({"sub": "u1", "exp": 1700003600, "iat": 1700000000})
    evt = _derived_event(derived={"mask_mode": "partial",
                                  "jwt": [{"where": "authorization", "alg": "HS256", "typ": "JWT", "kid": None, "exp": 1700003600, "iat": 1700000000,
                                           "nbf": None, "aud": None, "age_hours": 1.0, "signed": True}], "token_params": []})
    evt["request"]["headers"] = [["Authorization", f"Bearer {header}.{claims}.<masked:43>"]]
    flow = masking.derive_and_mask(parsers.normalize_event(evt), mode="partial")
    assert len(flow.jwt) == 1 and flow.jwt[0]["where"] == "authorization" and flow.jwt[0]["fp"] and "jwt" in flow.tags
    assert "jwt_alg_none" not in flow.tags and "jwt_no_exp" not in flow.tags and "token_in_url" not in flow.tags


# --- 검토 지적 회귀 (FIX-flows) ----------------------------------------------------------------

def _signed_jwt(claims: dict, *, alg: str = "HS256") -> tuple[str, str]:
    import hashlib
    import hmac
    head, body = _b64url({"alg": alg, "typ": "JWT"}), _b64url(claims)
    sig = base64.urlsafe_b64encode(hmac.new(b"k", f"{head}.{body}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    return f"{head}.{body}.{sig}", sig


def _jwt_flow_dict(tok: str) -> dict:
    return {"kind": "http", "ts": 1700000100.0,
            "request": {"method": "POST", "scheme": "https", "host": "api.example.test", "port": 443,
                        "url": f"https://api.example.test/v1/verify/{tok}?next=/home",
                        "headers": [["X-JWT", tok], ["X-Goog-IAP-JWT-Assertion", f"assertion {tok}"], ["Content-Type", "application/json"]],
                        "body": {"present": True, "text": json.dumps({"jwt": tok, "credential": tok}), "content_type": "application/json"}},
            "response": {"status": 200, "headers": [["Content-Type", "text/plain"]],
                         "body": {"present": True, "text": f"token issued {tok}\nsecond line", "content_type": "text/plain"}},
            "websocket": {"messages": 1, "samples": [{"from_client": True, "text": f"AUTH {tok}", "size": 10}]}}


@pytest.mark.parametrize("mode", ["full", "partial"])
def test_jwt_signature_never_stored_anywhere(mode):
    """FL-01·SEC-09: 민감 키가 아닌 JSON 값·text/plain 본문·URL 경로·X-JWT 류 헤더·WebSocket 표본의 JWT 서명이 저장되지 않는다."""
    tok, sig = _signed_jwt({"sub": "user-1001", "iat": 1700000000, "exp": 1700003600})
    flow = masking.derive_and_mask(_jwt_flow_dict(tok), mode=mode)
    blob = json.dumps(flow.to_dict(), ensure_ascii=False) + json.dumps(flow.full_bodies, ensure_ascii=False)
    assert sig not in blob and tok not in blob
    head, claims, _ = tok.split(".")
    if mode == "full":
        assert f"<masked:{len(tok)}>" in flow.request["url"] and dict(flow.request["headers"])["X-JWT"] == f"<masked:{len(tok)}>"
        assert flow.full_bodies["request"] == json.dumps({"jwt": f"<masked:{len(tok)}>", "credential": f"<masked:{len(tok)}>"})
        assert flow.websocket["samples"][0]["text"] == f"AUTH <masked:{len(tok)}>"
    else:
        assert f".<masked:{len(sig)}>" in flow.full_bodies["response"] and claims not in blob     # 헤더·클레임은 길이 비례 마스킹
        assert dict(flow.request["headers"])["X-JWT"].endswith(f".<masked:{len(sig)}>")
    assert any(h.startswith("[JWT]") for h in flow.sensitive_hits) and {"jwt", "pii"} <= set(flow.tags)
    assert any(j["where"] == "header:x-jwt" for j in flow.jwt) and any(j["where"] == "header:x-goog-iap-jwt-assertion" for j in flow.jwt)


def test_mask_jwts_unit_forms_jwe_and_addon_partial():
    tok, sig = _signed_jwt({"sub": "u", "email": "alice@demo.test"})
    head, claims, _ = tok.split(".")
    assert masking.mask_jwts(f"x {tok} y") == (f"x <masked:{len(tok)}> y", 1, [])
    partial, n, _labels = masking.mask_jwts(tok, "partial")
    assert n == 1 and partial.endswith(f".<masked:{len(sig)}>") and partial.startswith("eyJ") and "*" in partial and sig not in partial
    upstream = f"{head}.{claims}.<masked:{len(sig)}>"                       # 애드온 partial 모드가 보낸 형태
    assert masking.mask_jwts(upstream)[0] == f"<masked:{len(tok)}>"
    assert masking.mask_jwts(upstream, "partial")[0].endswith(f".<masked:{len(sig)}>")
    marked, n, labels = masking.mask_jwts(f"t={tok}", "full", ["alice@demo.test"])
    assert marked == "t=<marker:1>" and labels == ["marker:1 (base64)"]
    assert masking.mask_jwts(tok, markers=[], marker_only=True) == (tok, 0, [])
    jwe = _b64url({"alg": "RSA-OAEP", "enc": "A256GCM"}) + ".QUJDREVGR0hJSktMTU5PUA.SVZJVklWSVZJVklW.Q0lQSEVSVEVYVENJUEhFUg.VEFHVEFHVEFHVEFHVEFH"
    assert masking.mask_jwts(f"[{jwe}]")[0] == f"[<masked:{len(jwe)}>]"
    assert masking.mask_jwts("eyJnotjson.payloadpayload.sig") == ("eyJnotjson.payloadpayload.sig", 0, [])
    path = masking.mask_path(f"/v1/{tok}/x")
    assert path == f"/v1/<masked:{len(tok)}>/x"


def test_base64_marker_after_equals_and_percent_encoded_form_values():
    """FL-02: key=<base64> 의 '=' 뒤 토큰도 검사하고, 폼 값은 URL 디코딩 후 base64 를 다시 본다."""
    b64 = base64.b64encode(b'{"email":"alice@demo.test"}').decode()
    markers = ["alice@demo.test"]
    assert masking.match_markers(f"data={b64}&verbose=1", markers) == [(1, "base64")]
    masked, labels = masking.mask_markers(f"data={b64}&verbose=1", markers)
    assert masked == "data=<marker:1>&verbose=1" and labels == ["marker:1 (base64)"]
    plus = base64.b64encode(b'{"mail":"alice@demo.test","pad":">>>?"}').decode()
    assert "+" in plus or "/" in plus
    encoded = "data=" + plus.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D") + "&x=1"
    assert masking.match_markers(encoded, markers, content_type="application/x-www-form-urlencoded") == [(1, "base64")]
    form_masked, form_labels = masking.mask_markers(encoded, markers, content_type="application/x-www-form-urlencoded")
    assert form_masked == "data=<marker:1>&x=1" and form_labels == ["marker:1 (base64)"]
    escaped = base64.b64encode(json.dumps({"n": "홍길동"}).encode()).decode()          # base64 안의 JSON 이스케이프(\uXXXX)
    assert masking.match_markers(f"d={escaped}", ["홍길동"]) == [(1, "base64")]
    assert masking.mask_markers(f"d={escaped}", ["홍길동"]) == ("d=<marker:1>", ["marker:1 (base64)"])
    flow = masking.derive_and_mask({"kind": "http", "ts": 1.0, "request": {
        "method": "POST", "scheme": "http", "host": "api.mixpanel.com", "port": 80, "url": "http://api.mixpanel.com/track",
        "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
        "body": {"present": True, "text": f"data={b64}&verbose=1", "content_type": "application/x-www-form-urlencoded"}}}, markers=markers)
    assert flow.markers == ["marker:1 (base64)"] and {"marker", "cleartext"} <= set(flow.tags) and b64 not in json.dumps(flow.full_bodies)


def test_url_valued_headers_are_masked_and_tag_token_in_url():
    """FL-03: Referer·Location·Content-Location·Link·Refresh 값의 토큰 쿼리·프래그먼트 토큰은 URL 규칙으로 가리고 token_in_url 근거가 된다."""
    fd = {"kind": "http", "ts": 1.0,
          "request": {"method": "GET", "scheme": "https", "host": "api.example.test", "port": 443, "url": "https://api.example.test/oauth/authorize?client_id=app",
                      "headers": [["Referer", "https://app.example.test/home?token=tok-9f8e7d6c5b4a39281706&sid=sid-0a1b2c3d4e5f60718293"],
                                  ["Origin", "https://app.example.test"]], "body": None},
          "response": {"status": 302, "headers": [["Location", "com.example.app://callback?code=SplxlOBeZQQYbYS6WxSbIA&state=xyz"],
                                                  ["Content-Location", "/cb#access_token=frag-0123456789&token_type=bearer"],
                                                  ["Link", '<https://api.example.test/next?session=abcdef123456>; rel="next"'],
                                                  ["Refresh", "0; url=https://api.example.test/r?key=k-0123456789"]], "body": None}}
    flow = masking.derive_and_mask(fd)
    blob = json.dumps(flow.to_dict())
    for secret in ("tok-9f8e7d6c5b4a39281706", "sid-0a1b2c3d4e5f60718293", "SplxlOBeZQQYbYS6WxSbIA", "frag-0123456789", "abcdef123456", "k-0123456789"):
        assert secret not in blob, secret
    req, resp = dict(flow.request["headers"]), dict(flow.response["headers"])
    assert req["Referer"] == "https://app.example.test/home?token=<masked:24>&sid=<masked:24>" and req["Origin"] == "https://app.example.test"
    assert resp["Location"] == "com.example.app://callback?code=<masked:22>&state=xyz"
    assert resp["Content-Location"] == "/cb#access_token=<masked:15>&token_type=bearer"
    assert resp["Link"] == '<https://api.example.test/next?session=<masked:12>>; rel="next"' and resp["Refresh"].endswith("?key=<masked:12>")
    assert "token_in_url" in flow.tags
    assert flow.extra["header_token_params"] == ["token(Referer)", "sid(Referer)", "code(Location)", "access_token(Content-Location)",
                                                 "session(Link)", "key(Refresh)"]
    text, info = masking.mask_urls_in_text("see http://[::1/broken?token=x", location="URL")
    assert text == "see <masked:26>" and info["token_params"] == []                          # 해석 불가 URL 은 통째로


def test_har_initiator_keeps_only_the_type(tmp_path):
    """FL-03: HAR _initiator 의 URL(토큰 쿼리 포함)은 보관하지 않는다."""
    har = {"log": {"version": "1.2", "creator": {"name": "WebInspector", "version": "537.36"}, "entries": [{
        "startedDateTime": "2026-11-13T10:00:00.000Z", "time": 12,
        "_initiator": {"type": "parser", "url": "https://app.example.test/l?sid=hunter2-session"},
        "request": {"method": "GET", "url": "https://api.example.test/v1/x", "httpVersion": "h2", "headers": [], "queryString": []},
        "response": {"status": 200, "httpVersion": "h2", "headers": [], "content": {"size": 0, "mimeType": "text/plain"}}}]}}
    path = tmp_path / "chrome.har"
    path.write_text(json.dumps(har), encoding="utf-8")
    flow = masking.derive_and_mask(next(parsers.iter_har(path)))
    assert flow.source["extra"]["initiator"] == "parser" and SECRET not in json.dumps(flow.to_dict())
    assert parsers._initiator_type("script") == "script" and parsers._initiator_type("https://x/?sid=1") is None
    assert parsers._initiator_type({"url": "x"}) is None


def test_markers_in_credential_fields_are_detected_before_masking():
    """FL-05: Cookie·Basic 자격증명·Bearer JWT 클레임·토큰 쿼리 값·userinfo 의 입력 마커는 마스킹 전에 판정한다 (값은 남기지 않음)."""
    markers = ["alice@demo.test"]
    tok, _sig = _signed_jwt({"sub": "1", "email": "alice@demo.test"})
    basic = base64.b64encode(b"alice@demo.test:pw").decode()
    fd = {"kind": "http", "ts": 1.0, "request": {
        "method": "GET", "scheme": "http", "host": "api.example.test", "port": 80,
        "url": "http://alice%40demo.test:pw@api.example.test/v1/me?auth=alice%40demo.test&q=1",
        "headers": [["Cookie", "uid=alice%40demo.test; theme=dark"], ["Authorization", f"Basic {basic}"],
                    ["Proxy-Authorization", f"Bearer {tok}"]], "body": None}}
    flow = masking.derive_and_mask(fd, markers=markers)
    blob = json.dumps(flow.to_dict())
    assert "alice" not in blob and basic not in blob
    assert {"marker:1 (urlencoded)", "marker:1 (base64)"} <= set(flow.markers) and "marker" in flow.tags
    assert flow.request["url"] == "http://<marker:1>@api.example.test/v1/me?auth=<marker:1>&q=1"
    assert ["auth", "<marker:1>"] in flow.request["query"] and {"token_in_url", "basic_auth"} <= set(flow.tags)
    hits = [h for h in flow.sensitive_hits if h.startswith("[마커")]
    assert any("요청 헤더 Cookie: uid=<masked:" in h for h in hits) and any("요청 헤더 Authorization: Basic <masked:" in h for h in hits)
    short = base64.b64encode(b"a@b.io:1").decode()                         # 16자 미만 base64 도 Basic 은 직접 해제
    assert masking.derive_and_mask({"kind": "http", "ts": 1.0, "request": {"method": "GET", "scheme": "https", "host": "h.example.test",
                                    "url": "https://h.example.test/", "headers": [["Authorization", f"Basic {short}"]]}},
                                   markers=["a@b.io"]).markers == ["marker:1 (base64)"]


def test_partial_claims_text_masks_personal_claims():
    """FL-06: partial 모드 claims_text 에 name·given_name·birthdate·address·phone_number 값이 남지 않는다 (마커는 <marker:k>)."""
    claims = {"sub": "1", "name": "Hong Gildong", "given_name": "Gildong", "family_name": "Hong", "birthdate": "1990-01-01",
              "email": "alice@demo.test", "phone_number": "+821012345678", "address": {"street_address": "Seoul Gangnam-daero 1"},
              "preferred_username": "gildong", "email_verified": True, "exp": 1900000000, "custom": {"nickname": "gd"}}
    tok, _sig = _signed_jwt(claims, alg="RS256")
    text = masking.extract_jwt_info(f"Bearer {tok}", "authorization", mode="partial", markers=["alice@demo.test"])[0]["claims_text"]
    for value in ("Hong", "Gildong", "1990-01-01", "+821012345678", "Seoul", "gildong", "alice@demo.test", '"gd"'):
        assert value not in text, value
    parsed = json.loads(text)
    assert parsed["email"] == "<marker:1>" and parsed["name"] == "<masked:12>" and parsed["address"].startswith("<masked:")
    assert parsed["email_verified"] is True and parsed["exp"] == 1900000000 and parsed["custom"]["nickname"] == "<masked:2>"
    assert masking.extract_jwt_info(f"Bearer {tok}", "authorization")[0]["claims_text"] is None


def _gzip_bomb(mib: int) -> bytes:
    packer = zlib.compressobj(1, zlib.DEFLATED, 16 + zlib.MAX_WBITS)
    zeros = bytes(1 << 20)
    return b"".join([packer.compress(zeros) for _ in range(mib)] + [packer.flush()])


def test_compressed_bodies_are_decoded_only_up_to_the_cap(tmp_path):
    """FL-07·SEC-02: Content-Encoding 해제는 상한까지만 (압축 폭탄 → 앞부분 + truncated, 크기 미상, sha256 = 전송 바이트)."""
    import hashlib
    bomb = _gzip_bomb(16)
    msg = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: gzip\r\n\r\n" + bomb
    parsed = parsers.parse_raw_http_message(msg, is_request=False, decode_limit=1 << 20)
    assert len(parsed["body"]) == 1 << 20 and parsed["decoded"] and parsed["truncated"]
    assert parsed["wire_sha256"] == hashlib.sha256(bomb).hexdigest()
    desc = parsers._response_from_raw(parsed)["body"]
    assert desc["truncated"] is True and desc["size"] is None and desc["sha256"] == hashlib.sha256(bomb).hexdigest()
    caido = tmp_path / "bomb.json"
    caido.write_text(json.dumps([{"id": "1", "host": "api.example.test", "port": 443, "is_tls": True, "created_at": 1763000000000,
                                  "raw": base64.b64encode(b"GET /x HTTP/1.1\r\nHost: api.example.test\r\n\r\n").decode(),
                                  "response": {"raw": base64.b64encode(msg).decode()}}]), encoding="utf-8")
    fds = list(parsers.iter_caido_json(caido))
    body = fds[0]["response"]["body"]
    assert body["truncated"] is True and body["size"] is None and len(base64.b64decode(body["text"])) == parsers.MAX_DECODED_BODY
    data, decoded, complete = parsers.inflate_body(zlib.compress(b"x" * 100), "deflate", limit=10)
    assert (data, decoded, complete) == (b"x" * 10, True, False)
    raw_deflate = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    payload = raw_deflate.compress(b"abc") + raw_deflate.flush()
    assert parsers.inflate_body(payload, "deflate") == (b"abc", True, True)
    truncated_stream = gzip.compress(b"y" * 1000)[:20]
    assert parsers.inflate_body(truncated_stream, "gzip") == (truncated_stream, False, True)       # 손상·잘린 스트림 → 원문 유지
    assert parsers.inflate_body(b"\x8b\x03", "br") == (b"\x8b\x03", False, True)                   # 가져오기 원시 메시지: br/zstd 원문 유지
    assert parsers.inflate_body(b"abc", "identity") == (b"abc", True, True)


@pytest.mark.parametrize("variant", ["utf16", "padded", "parameter", "unparsed"])
def test_burp_entity_declarations_rejected_at_parse_time(tmp_path, variant):
    """FL-08·SEC-16: 엔티티 선언은 인코딩(UTF-16)·위치(64 KiB 이후)와 관계없이 파서 처리기에서 거부한다."""
    item = ('<item><time>Sat Feb 07 14:31:40 CET 2026</time><url><![CDATA[https://api.example.test/]]></url><host ip="203.0.113.10">&x;</host>'
            '<port>443</port><protocol>https</protocol><request base64="false"><![CDATA[GET / HTTP/1.1\r\nHost: a\r\n\r\n]]></request></item>')
    decl = {"utf16": '<!ENTITY x "ENTITY-EXPANDED">', "padded": "<!-- " + "p" * 70000 + ' --><!ENTITY x "ENTITY-EXPANDED">',
            "parameter": '<!ENTITY % pe "x"><!ENTITY x "y">', "unparsed": '<!NOTATION n SYSTEM "n"><!ENTITY x SYSTEM "u" NDATA n>'}[variant]
    doc = f'<?xml version="1.0" encoding="{"UTF-16" if variant == "utf16" else "UTF-8"}"?>\n<!DOCTYPE items [\n<!ELEMENT items (item*)>\n{decl}\n]>\n' \
          f'<items burpVersion="2025.12.5">{item}</items>'
    path = tmp_path / "evil.xml"
    path.write_bytes(doc.encode("utf-16") if variant == "utf16" else doc.encode("utf-8"))
    with pytest.raises(parsers.ImportRejected, match="Burp XML: 엔티티 선언 포함 → 가져오기 거부"):
        list(parsers.iter_burp_xml(path))


def test_burp_xml_truncated_file_keeps_items_before_the_cut(tmp_path):
    good = (FIX / "burp_items.xml").read_text(encoding="utf-8")
    cut = good[:good.index("</items>")] + good[good.index("<item>"):good.index("<item>") + 40]
    path = tmp_path / "cut.xml"
    path.write_text(cut, encoding="utf-8")
    out = list(parsers.iter_burp_xml(path))
    assert len(out) == 2 and out[0]["source"]["kind"] == "burp_xml" and parsers.is_invalid_entry(out[1])
    assert "XML 문법 오류" in out[1]["reason"]


def test_caido_csv_large_fields_and_bad_rows(tmp_path):
    """FL-09: 128 KiB 를 넘는 응답 열도 가져오고(필드 상한 상향), 행 하나의 실패는 무효 표지로 넘기고 계속 읽는다."""
    import csv
    import io
    rows = io.StringIO()
    writer = csv.writer(rows)
    header = ["id", "host", "method", "path", "query", "is_tls", "port", "created_at", "raw", "response_raw"]
    writer.writerow(header)
    request = base64.b64encode(b"GET /v1/big HTTP/1.1\r\nHost: api.example.test\r\n\r\n").decode()
    big_response = base64.b64encode(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + b"z" * 150_000).decode()
    writer.writerow(["1", "api.example.test", "GET", "/v1/big", "", "true", "443", "1763000000000", request, big_response])
    writer.writerow(["2", "api.example.test", "GET", "/v1/bad", "", "true", "99999999999999999999", "1763000001000", request, ""])
    writer.writerow(["3", "api.example.test", "GET", "/v1/ok", "", "true", "443", "1763000002000", request, ""])
    path = tmp_path / "caido.csv"
    path.write_text(rows.getvalue(), encoding="utf-8")
    out = list(parsers.iter_caido_csv(path))
    good = [fd for fd in out if not parsers.is_invalid_entry(fd)]
    assert len(good) == 3 and len(good[0]["response"]["body"]["text"]) == 150_000
    with pytest.raises(parsers.ImportTooLarge):
        list(parsers.iter_caido_csv(path, max_mb=0.0001))


def test_one_malformed_entry_does_not_end_the_parser(tmp_path):
    """FL-10: 생성기 안의 항목 예외는 무효 표지로 넘기고 다음 항목을 계속 읽는다 (HAR·Caido JSON)."""
    entries = []
    for i in range(5):
        url = "https://api.example.test:99999/bad" if i == 2 else f"https://api.example.test/v1/{i}"
        entries.append({"startedDateTime": f"2026-11-13T10:00:0{i}.000Z", "time": 1, "request": {"method": "GET", "url": url, "headers": []},
                        "response": {"status": 200, "headers": [], "content": {"size": 0, "mimeType": "text/plain"}}})
    har = tmp_path / "bad.har"
    har.write_text(json.dumps({"log": {"creator": {"name": "x"}, "entries": entries}}), encoding="utf-8")
    out = list(parsers.iter_har(har))
    assert len(out) == 5 and [parsers.is_invalid_entry(fd) for fd in out] == [False, False, True, False, False]
    assert out[2]["reason"].startswith("#2 ValueError")
    bad_raw = base64.b64encode(b"GET http://[::1/x HTTP/1.1\r\nHost: a\r\n\r\n").decode()      # urlsplit ValueError (IPv6 괄호 불일치)
    ok_raw = base64.b64encode(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").decode()
    caido = tmp_path / "bad.json"
    caido.write_text(json.dumps([{"id": "1", "raw": ok_raw, "host": "a", "created_at": 1763000000000},
                                 {"id": "2", "raw": bad_raw, "host": "a", "created_at": 1763000001000},
                                 {"id": "3", "raw": ok_raw, "host": "a", "created_at": 1763000002000}]), encoding="utf-8")
    flags = [parsers.is_invalid_entry(fd) for fd in parsers.iter_caido_json(caido)]
    assert flags == [False, True, False]


# --- mask_mode off: 원문 저장, 판정은 full 과 같음 ------------------------------------------------------------------

OFF_MARKERS = ["alice@demo.test", "홍길동"]


def judged(flow) -> dict:
    """저장값의 형태와 무관해야 하는 것: 태그·마커·파생 정보·id·민감 적중의 라벨과 위치·크기·해시."""
    bodies = [(side or {}).get("body") or {} for side in (flow.request, flow.response)]
    return {"id": flow.id, "tags": flow.tags, "markers": flow.markers, "extra": flow.extra, "hits": [h.split(": ", 1)[0] for h in flow.sensitive_hits],
            "jwt": [{k: v for k, v in j.items() if k != "claims_text"} for j in flow.jwt], "auth_fp": (flow.request or {}).get("auth_fp"),
            "bodies": [(b.get("present"), b.get("size"), b.get("sha256")) for b in bodies]}


def off_and_full(fd: dict, **kw) -> tuple:
    import copy
    return tuple(masking.derive_and_mask(copy.deepcopy(fd), mode=mode, **kw) for mode in ("off", "full"))


def _off_flow_dict() -> tuple[dict, str]:
    tok, _sig = _signed_jwt({"sub": "user-1001", "email": "alice@demo.test", "iat": 1700000000, "exp": 1700003600})
    basic = base64.b64encode(b"alice@demo.test:hunter2").decode()
    text = '{\n "email": "alice@demo.test",\n "password": ["hunter2", {"pin": 1234}],\n "id_token": "%s",\n "note": "900101-1234567"\n}' % tok
    fd = {"kind": "http", "ts": 1794538800.0, "client": {"tls_version": "TLSv1.3", "sni": "api.example.test"},
          "request": {"method": "POST", "scheme": "https", "host": "api.example.test", "port": 443,
                      "url": f"https://alice%40demo.test:hunter2@api.example.test/v1/users/{tok}/010-1234-5678?auth=alice%40demo.test&access_token=hunter2-tok&q=%ED%99%8D%EA%B8%B8%EB%8F%99#sid=frag-0123",
                      "headers": [["Authorization", f"Bearer {tok}"], ["Cookie", "sid=hunter2; uid=alice@demo.test"], ["Proxy-Authorization", f"Basic {basic}"],
                                  ["Referer", "https://app.example.test/?token=ref-0123456789"], ["X-Memo", "rrn 900101-1234567 alice@demo.test"]],
                      "body": {"present": True, "content_type": "application/json", "text": text}},
          "response": {"status": 200, "headers": [["Content-Type", "application/octet-stream"], ["Set-Cookie", "session=hunter2; Path=/"]],
                       "body": {"present": True, "content_type": "application/octet-stream", "encoding": "base64", "size": 60,
                                "text": base64.b64encode(b"\x00\x01mail=alice@demo.test\x00 password=hunter2\x00\x02").decode()}},
          "websocket": {"messages": 1, "samples": [{"from_client": True, "text": '{"password":"hunter2"}', "size": 22}]},
          "error": {"msg": "reset https://api.example.test/x?token=err-0123456789 password=hunter2 alice@demo.test", "ts": 2.0}}
    return fd, tok


def test_off_mode_stores_raw_values_with_the_judgement_of_full_mode():
    fd, tok = _off_flow_dict()
    off, full = off_and_full(fd, markers=OFF_MARKERS)
    assert judged(off) == judged(full) and (off.mask_mode, full.mask_mode) == ("off", "full")
    req, resp = off.request, off.response
    assert req["url"] == fd["request"]["url"] and req["headers"] == fd["request"]["headers"] and resp["headers"] == fd["response"]["headers"]
    assert req["path"] == f"/v1/users/{tok}/010-1234-5678?auth=alice%40demo.test&access_token=hunter2-tok&q=%ED%99%8D%EA%B8%B8%EB%8F%99"
    assert req["query"] == [["auth", "alice@demo.test"], ["access_token", "hunter2-tok"], ["q", "홍길동"]]
    assert off.full_bodies["request"] == fd["request"]["body"]["text"] and req["body"]["preview"] == fd["request"]["body"]["text"]
    assert resp["body"]["preview"] == "<binary 60 bytes>" and off.websocket["samples"][0]["text"] == '{"password":"hunter2"}'
    assert off.error["msg"] == fd["error"]["msg"]
    blob = json.dumps(off.to_dict(), ensure_ascii=False)
    assert "<masked:" not in blob and "<marker:" not in blob and "***" not in blob
    # 파생 정보: 자리표시자가 없어도 URL 토큰 키와 마커 라벨이 남는다 (값은 싣지 않음)
    assert off.extra["url_secret_params"] == ["auth", "access_token", "q"] and off.extra["url_markers"][0].startswith("marker:1") and "marker:2" in off.extra["url_markers"]
    assert json.loads(off.jwt[0]["claims_text"])["email"] == "alice@demo.test" and full.jwt[0]["claims_text"] is None
    # 발췌는 걸린 줄의 원문
    hits = "\n".join(off.sensitive_hits)
    assert '[비밀번호] 요청 본문: "password": ["hunter2", {"pin": 1234}],' in hits and '[주민등록번호] 요청 본문: "note": "900101-1234567"' in hits
    assert "요청 헤더 Cookie: sid=hunter2; uid=alice@demo.test" in hits and "mail=alice@demo.test (binary 추출)" in hits
    assert "900101-1234567" not in json.dumps(full.to_dict(), ensure_ascii=False) and "hunter2" not in json.dumps(full.to_dict(), ensure_ascii=False)


@pytest.mark.parametrize("name,kind", SWEEP + [("burp_log_requests.txt", "burp_log"), ("events.jsonl", "events")])
def test_off_mode_judgement_equals_full_mode_for_every_parser(name, kind):
    if kind == "events":
        fds = [parsers.normalize_event(e) for e in load_events()]
    elif kind == "burp_log":
        fds = list(parsers.iter_burp_log(FIX / name, FIX / "burp_log_responses.txt"))
    else:
        fds = list(parsers.iter_import(FIX / name, kind))
    assert fds
    for fd in fds:
        off, full = off_and_full(fd, markers=["alice@example.test", "alice"])
        assert judged(off) == judged(full), fd.get("request")
        if off.request is not None:
            assert off.request["headers"] == [list(h) for h in fd["request"]["headers"]]
            sent = fd["request"].get("body") or {}
            if sent.get("text") and sent.get("encoding") != "base64":
                assert off.full_bodies["request"] == sent["text"]


def test_off_mode_low_level_functions_return_the_original_text():
    tok, _sig = _signed_jwt({"sub": "u", "email": "alice@demo.test"})
    markers = ["alice@demo.test"]
    assert masking.mask_jwts(f"x {tok}", "off", markers) == (f"x {tok}", 1, ["marker:1 (base64)"])
    text = '{"password": "hunter2", "mail": "alice@demo.test"}'
    kept, hits, labels = masking.mask_body_text(text, content_type="application/json", markers=markers, mode="off")
    assert kept == text and labels == masking.mask_body_text(text, content_type="application/json", markers=markers)[2] == ["marker:1"]
    assert hits == [f"[비밀번호] 본문: {text}"]
    pairs, keys, labels, _hits = masking.mask_query_pairs([["token", "abc"], ["q", "alice@demo.test"], ["n", None], "bad"][:3], markers, mode="off")
    assert pairs == [["token", "abc"], ["q", "alice@demo.test"], ["n", ""]] and keys == ["token"] and labels == ["marker:1"]
    url = "https://api.example.test/a%2Fb/alice@demo.test?token=abc&x=%20y"
    raw_url, info = masking.mask_url(url, markers=markers, mode="off")
    assert raw_url == url and info["path"] == "/a%2Fb/alice@demo.test?token=abc&x=%20y" and info["query"] == [["token", "abc"], ["x", " y"]]
    masked_url, full = masking.mask_url(url, markers=markers)
    assert (info["masked_url"], info["masked_path"], info["masked_query"]) == (masked_url, full["path"], full["query"]) and "abc" not in masked_url
    separate = masking.mask_url("https://api.example.test/a", query=[["token", "a b"]], mode="off")         # 쿼리를 따로 주는 내보내기 형식
    assert separate[0] == "https://api.example.test/a?token=a%20b" and separate[1]["query"] == [["token", "a b"]]
    assert masking.mask_urls_in_text("see http://[::1/broken?token=x", location="URL", mode="off")[0] == "see http://[::1/broken?token=x"


def test_off_mode_excerpt_is_the_matching_raw_line_even_when_a_value_spans_lines():
    """줄바꿈이 든 값은 판정용 사본에서 자리표시자 하나로 줄어 줄 수가 달라진다: 발췌는 걸린 줄의 원문이어야 한다."""
    text = '{\n"password": "first\nsecond\nthird",\n"memo": "rrn 900101-1234567",\n"mail": "bob@demo.test"\n}'
    masked, full_hits, _m = masking.mask_body_text(text, content_type="application/json", mode="full")
    kept, hits, _m = masking.mask_body_text(text, content_type="application/json", mode="off")
    assert len(masked.splitlines()) < len(text.splitlines()) and kept == text                         # 시험 전제: 줄 수가 실제로 다름
    assert [h.split(": ", 1)[0] for h in hits] == [h.split(": ", 1)[0] for h in full_hits]
    assert '[주민등록번호] 본문: "memo": "rrn 900101-1234567",' in hits and '[이메일] 본문: "mail": "bob@demo.test"' in hits


def test_off_mode_excerpt_keeps_the_match_after_a_value_with_a_line_separator():
    """값 안의 U+2028 도 줄 구분으로 세므로 원문 한 줄이 여러 조각이 된다: 발췌는 첫 조각에서 끊기지 않고 걸린 값까지 담는다."""
    text = '{"token": ["ab\u2028cd"], "phone": "010-1234-5678"}'
    _text, hits, _m = masking.mask_body_text(text, content_type="application/json", mode="off")
    assert hits == ['[휴대폰번호] 본문: {"token": ["ab cd"], "phone": "010-1234-5678"}']


def test_off_mode_keeps_the_key_names_full_mode_shows_in_the_preview():
    """긴 토큰 뒤의 키는 원문 미리보기에서 잘리고 full 미리보기에는 남는다 → 이름만 preview_keys 로 남긴다 (flow.update 판정용)."""
    sent = {"present": True, "content_type": "application/json", "text": json.dumps({"app": "x", "access_token": "t" * 5000, "min_version": "3.0"})}
    off, full = (masking.process_body(sent, side="응답", mode=mode)[0] for mode in ("off", "full"))
    assert "min_version" not in off["preview"] and "min_version" in full["preview"]                          # 시험 전제
    assert off["preview_keys"] == ["min_version"] and "preview_keys" not in full
    assert "preview_keys" not in masking.process_body({**sent, "text": '{"min_version": "3.0"}'}, side="응답", mode="off")[0]
    form = masking.process_body({"present": True, "content_type": "application/x-www-form-urlencoded", "text": "token=" + "t" * 5000 + "&app_version=1"},
                                side="요청", mode="off")[0]
    assert form["preview_keys"] == ["app_version"]


def test_off_mode_accepts_values_already_masked_by_the_sender():
    """전송 측이 full·partial 로 가린 값은 받은 그대로 저장하고 derived 블록과 자리표시자로 full 과 같게 판정한다 (서명 없는 토큰·URL 토큰)."""
    off, full = off_and_full(parsers.normalize_event(_derived_event()))
    assert judged(off) == judged(full) and {"jwt", "jwt_alg_none", "jwt_no_exp", "token_in_url"} <= set(off.tags)
    assert ["sig", "<masked:120>"] in off.request["query"] and dict(off.request["headers"])["Authorization"] == "Bearer <masked:46>"
    assert off.extra["url_secret_params"] == ["sig"]


@pytest.mark.parametrize("header, claims", [
    ({}, {"sub": "u", "iat": "1700000000", "exp": "1700003600"}),                 # 문자열 시각: 송신 쪽 derived 에서는 None
    ({"typ": {"a": 1}, "kid": ["k1"]}, {"sub": "u", "exp": 1700003600}),            # 객체·배열 typ·kid: 플로우가 버려지지 않아야 함
])
def test_off_mode_counts_an_unusual_jwt_once_with_derived(header, claims):
    from xraygun.proxy_addon import _derive_jwt
    parts = [base64.urlsafe_b64encode(json.dumps(p).encode()).rstrip(b"=").decode() for p in ({"alg": "HS256", **header}, claims)]
    tok = ".".join([*parts, "c2lnbmF0dXJlLTAxMjM0NTY3ODk"])
    infos: list[dict] = []
    _derive_jwt(tok, "authorization", infos)
    evt = _derived_event(derived={"mask_mode": "off", "jwt": infos, "token_params": []})
    evt["request"]["headers"] = [["Authorization", f"Bearer {tok}"]]
    flow = masking.derive_and_mask(parsers.normalize_event(evt), mode="off")
    assert len(infos) == 1 and [j["exp"] for j in flow.jwt] == [1700003600.0]
    assert "jwt" in flow.tags and "jwt_no_exp" not in flow.tags


def test_off_mode_counts_a_jwt_once_when_the_addon_also_sends_derived():
    """off 전송은 토큰 원문과 derived 를 함께 싣는다: 같은 토큰을 두 번 세지 않는다 (aud 는 애드온이 120자로 줄인다)."""
    from xraygun.proxy_addon import _derive_jwt
    tok, _sig = _signed_jwt({"sub": "u", "aud": [f"audience-{i:02d}.example.test" for i in range(12)], "iat": 1700000000, "exp": 1700003600})
    infos: list[dict] = []
    _derive_jwt(tok, "authorization", infos)
    evt = _derived_event(derived={"mask_mode": "off", "jwt": infos, "token_params": []})
    evt["request"]["headers"] = [["Authorization", f"Bearer {tok}"]]
    flow = masking.derive_and_mask(parsers.normalize_event(evt), mode="off")
    assert infos and len(flow.jwt) == 1 and flow.jwt[0]["fp"] and flow.mask_mode == "off"


def test_error_messages_are_masked_before_storage():
    """SEC-19: 오류 문구 안의 URL 토큰·JWT·입력 마커·민감 패턴은 저장 전에 가린다."""
    tok, sig = _signed_jwt({"sub": "1"})
    msg = (f"HTTP/2 protocol error: https://api.example.test/x?token=S3cr3tP4ssw0rdXYZ&q=alice@demo.test "
           f"Bad HTTP request line: b'GET /v1?auth={tok} HTTP/1.1' password=hunter2 " + "x" * 600)
    flow = masking.derive_and_mask({"kind": "http", "ts": 1.0, "request": {"method": "GET", "scheme": "https", "host": "api.example.test",
                                    "url": "https://api.example.test/x"}, "error": {"msg": msg, "ts": 2.0}}, markers=["alice@demo.test"])
    stored = flow.error["msg"]
    assert "S3cr3tP4ssw0rdXYZ" not in stored and sig not in stored and "alice@demo.test" not in stored and SECRET not in stored
    assert "token=<masked:17>" in stored and len(stored) <= masking.ERROR_MSG_LIMIT and flow.error["ts"] == 2.0
    assert "marker:1" in flow.markers and any(h.startswith("[마커 marker:1] 오류 메시지") for h in flow.sensitive_hits)
    tls = masking.derive_and_mask({"kind": "tls_failed", "ts": 1.0, "server": {"host": "api.example.test", "port": 443},
                                   "error": {"msg": "The client does not trust the proxy's certificate for api.example.test:443", "ts": 1.0}})
    assert tls.error["msg"] == "The client does not trust the proxy's certificate for api.example.test:443" and tls.sensitive_hits == []


def test_tcp_passthrough_with_tls_payload_is_not_cleartext():
    """FL-13: --ignore-hosts 통과 연결(client.tls=False, 첫 메시지 TLS 레코드)은 payload_tls 로 넘어와 cleartext 가 아니다."""
    evt = {"schema": "xraygun.flow/1", "event": "tcp_end", "flow_id": "t1", "timestamp": 1.0, "client": {"tls": False},
           "server": {"address": ["pinned.example.test", 443]}, "messages": 2, "bytes_client": 47, "bytes_server": 21, "payload_tls": True}
    flow = masking.derive_and_mask(parsers.normalize_event(evt))
    assert flow.kind == "tcp" and "cleartext" not in flow.tags and flow.extra["payload_tls"] is True
    plain = dict(evt)
    plain.pop("payload_tls")
    assert "cleartext" in masking.derive_and_mask(parsers.normalize_event(plain)).tags
    assert parsers._tls_record(b"\x16\x03\x01\x00\x2a") and not parsers._tls_record(b"GET / HTTP/1.1") and not parsers._tls_record(b"\x16\x03")


def test_body_preview_and_websocket_samples_escape_control_characters_but_keep_newlines():
    """SEC-12/13: 미리보기·WebSocket 표본은 표시용이므로 제어 문자·양방향 서식 문자를 표기로 바꾼다 (줄바꿈·탭은 유지, 파일 본문은 그대로)."""
    desc = {"present": True, "content_type": "text/plain", "text": "line1\n\x1b[2Jline2\u202e\tend"}
    body, full, _h, _m, _j, _k = masking.process_body(desc, side="응답", body_preview=4096)
    assert body["preview"] == "line1\n\\x1b[2Jline2\\u202e\tend" and full == "line1\n\x1b[2Jline2\u202e\tend"
    ws = list(parsers.iter_har(FIX / "sample.har"))[3]                       # 파서가 만든 WebSocket 플로우 사전에 표본만 바꿔 넣는다
    text = "hello from the demo app, a long text frame with a control sequence \x1b[31m\u202e at the end"
    ws["websocket"]["samples"][0] = {"from_client": True, "text": text, "size": len(text.encode("utf-8"))}      # 텍스트 표본 (base64 아님)
    flow = masking.derive_and_mask(ws, mode="full", markers=[])
    sample = flow.to_dict()["websocket"]["samples"][0]["text"]
    assert "\x1b" not in sample and "\u202e" not in sample and "\\x1b[31m" in sample and "\\u202e" in sample, sample


# --- 귀속 조인 키: 애드온 client.port·mode (P13 F3, 이전 이벤트와 양방향 호환) ---------------------------------------------

def test_normalize_event_accepts_addon_client_port_and_mode_with_and_without_them():
    """신규 애드온은 client 에 port(peername[1])·mode(프록시 모드 종류)를 더한다. 파서는 peername 에서 client.ip/port 를 그대로 얻고 모르는 키는
    무시한다 (mode·peername 없는 port 의 반영은 FlowService._client_extras 몫). WireGuard 모드의 sockname 은 원 목적지라 source.listener 가 된다."""
    base = _derived_event()
    base.pop("derived")
    new = json.loads(json.dumps(base))
    new["client"].update(port=40000, mode="regular", proxy_mode="regular")
    wg = json.loads(json.dumps(base))
    wg["client"] = {"peername": ["10.0.0.1", 41522], "sockname": ["203.0.113.10", 443], "port": 41522, "mode": "wireguard",
                    "proxy_mode": "wireguard:/home/op/.mitmproxy/wg.conf@51820", "tls": True, "tls_version": "TLSv1.3", "sni": "api.example.test"}
    bare = json.loads(json.dumps(base))
    bare["client"] = {"port": 40001, "tls": True}                                   # peername 없는 수집기: 포트는 서비스가 채운다
    out = {name: parsers.normalize_event(evt) for name, evt in (("old", base), ("new", new), ("wg", wg), ("bare", bare))}
    assert all(parsers.envelope_error(evt) is None for evt in (base, new, wg, bare))
    assert (out["old"]["client"]["ip"], out["old"]["client"]["port"]) == ("10.0.0.2", 40000) == (out["new"]["client"]["ip"], out["new"]["client"]["port"])
    assert out["old"]["client"] == out["new"]["client"] and "mode" not in out["new"]["client"]
    assert (out["wg"]["client"]["ip"], out["wg"]["client"]["port"], out["wg"]["source"]["listener"]) == ("10.0.0.1", 41522, "203.0.113.10:443")
    assert out["bare"]["client"]["ip"] is None and out["bare"]["client"]["port"] is None and out["bare"]["source"]["listener"] is None


# --- P14-1(c): IPv6 리스너 표기 ------------------------------------------------------------------------------------------

def test_normalize_event_brackets_ipv6_listeners_like_traffic_proxy_listen():
    """client.sockname 이 IPv6 면 source.listener 는 '[주소]:포트' (traffic.proxy_listen 과 같은 표기; 이전 '::1:8080' 은 리스너 근거와 맞지 않았다).
    대괄호가 붙어 오는 수집기, IPv4 사상 주소(IPv4 로 정규화), 영역 표기, 포트 없음도 같은 규칙. IPv4·이름 리스너는 이전 표기 그대로."""
    base = _derived_event()
    base.pop("derived")

    def listener(sock):
        evt = json.loads(json.dumps(base))
        evt["client"]["sockname"] = sock
        return parsers.normalize_event(evt)["source"]["listener"]

    assert listener(["::1", 8080]) == "[::1]:8080"
    assert listener(["::1", 8080, 0, 0]) == "[::1]:8080"                                # mitmproxy 의 IPv6 4튜플
    assert listener(["[::1]", 8080]) == "[::1]:8080"                                    # 대괄호를 붙여 보내는 수집기
    assert listener(["2001:DB8::10", "8080"]) == "[2001:db8::10]:8080"
    assert listener(["fe80::1%wlan0", 8080]) == "[fe80::1]:8080"
    assert listener(["::ffff:192.168.0.10", 8080]) == "192.168.0.10:8080"
    assert listener(["192.168.0.10", 8080]) == "192.168.0.10:8080" and listener(["*", 8080]) == "*:8080"
    assert listener(["::1", None]) is None and listener(["::1", 0]) is None and listener(None) is None


def test_token_patterns_start_with_a_literal_so_ordinary_bodies_are_skipped_quickly():
    """실기기 점검 회귀: 토큰의 시작 자리를 보는 조건을 eyJ 앞에 두면 정규식이 고정 문자열로 시작하지 않아 토큰이 없는 256 KiB 본문마다 약 7ms 가 더 걸리고
    수집이 밀렸다 → 조건은 eyJ 뒤에 둔다. 시작 자리 판정은 그대로다: 단어 중간의 긴 헤더만 512자에서 끊는다."""
    from xraygun import proxy_addon
    from xraygun.checks.adb import SENSITIVE_PATTERNS
    from xraygun.flows import masking
    from xraygun.hooks import protocol

    patterns = [masking.JWT_RX, masking._JWS_RX, masking._JWE_RX, protocol._JWS_RX, protocol._JWE_RX, proxy_addon._JWT_SCAN_RX,
                *(re.compile(p["regex"]) for p in SENSITIVE_PATTERNS if p["desc"] == "JWT"), *(rx for rx, desc in protocol.MASK_PATTERNS if desc == "JWT")]
    assert len(patterns) == 8 and all(rx.pattern.startswith("eyJ") for rx in patterns)
    token = "eyJ" + "a" * 600 + "." + "b" * 20 + "." + "c" * 20
    for before in ("", " ", '"', "%22", "\\n", "\\u0022"):
        assert masking.JWT_RX.search(before + token).group(0) == token, before
    assert masking.JWT_RX.search("x" + token) is None and masking.JWT_RX.search("x" + token.replace("a" * 600, "a" * 100)) is not None
