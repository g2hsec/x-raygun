"""secrets.scan / sca.osv / source.sdk_inventory 플러그인 테스트 (네트워크·기기 불필요, OSV 요청은 httpx.post 를 monkeypatch)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    sys.path.insert(0, str(ROOT))

import io
import re
import shutil
import struct
import zipfile

import httpx
import pytest

from xraygun.checks import REGISTRY, CheckContext, get_check
from xraygun.checks import sca, secrets
from xraygun.checks.base import mask
from xraygun.checks.secrets import iter_binary_strings, scan_text, shannon_entropy
from xraygun.models import CheckItem, Target

FX = Path(__file__).resolve().parent / "fixtures" / "sca"
PLUGINS = ["secrets.scan", "sca.osv", "source.sdk_inventory"]
EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿]")

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
GOOGLE_KEY = "AIzaSyD-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAK"
SLACK = "xoxb-123456789012-ABCDEFGHIJKLMNOPQRSTUVWX"
HIGH_ENTROPY = "q7Zr2pL9xV4sW8nB1kM6tY3uH0jF5gD2"
JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
PEM_BODY = "MIIEowIBAAKCAQEAfakefakefakefakefakefakefakefakefake"


# ---------------------------------------------------------------------------
# 공통 도우미
# ---------------------------------------------------------------------------

def make_ctx(target: Target, state: dict | None = None) -> CheckContext:
    item = CheckItem(id="TEST-01", group="TEST", title="테스트 항목", platform=["android", "ios"])
    logs: list[tuple[str, str]] = []
    ctx = CheckContext(target=target, item=item, state={} if state is None else state,
                       log=lambda msg, level="info": logs.append((msg, level)))
    ctx.logs = logs  # type: ignore[attr-defined]
    return ctx


def run(name: str, ctx: CheckContext, params: dict | None = None):
    return get_check(name).fn(ctx, params or {})


def assert_wording(result) -> None:
    """표현 규칙: 이모지·감탄문 금지, 금지어 없음, 판정 문구는 '관찰 → 영향' 형식."""
    text = result.summary + "\n" + "\n".join(result.evidence)
    assert not EMOJI.search(text), text
    assert "!" not in result.summary, result.summary
    assert not re.search(r"\bAI\b|인공지능|스마트", text), text
    if result.status in ("pass", "fail", "review"):
        assert "→" in result.summary, result.summary


def extract_ipa(dest: Path) -> Path:
    with zipfile.ZipFile(FX / "sample.ipa") as zf:
        zf.extractall(dest)
    return dest / "Payload" / "Sample.app"


class FakeResponse:
    def __init__(self, payload, status: int = 200):
        self._payload = payload
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            req = httpx.Request("POST", sca.OSV_URL)
            raise httpx.HTTPStatusError(f"HTTP {self.status_code}", request=req, response=httpx.Response(self.status_code, request=req))

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


def install_fake_post(monkeypatch, vulns_by_name: dict[str, list[str]] | None = None, *, error: Exception | None = None,
                      status: int = 200, payload_override=None):
    """httpx.post 를 가짜로 바꾸고 호출 기록을 돌려준다. vulns_by_name: 패키지명 → 취약점 ID 목록."""
    calls: list[dict] = []

    def fake_post(url, json=None, timeout=None, **kwargs):
        calls.append({"url": url, "json": json, "timeout": timeout})
        if error is not None:
            raise error
        if payload_override is not None:
            return FakeResponse(payload_override, status)
        results = []
        for q in json["queries"]:
            ids = (vulns_by_name or {}).get(q["package"]["name"], [])
            results.append({"vulns": [{"id": i, "modified": "2024-01-01T00:00:00Z"} for i in ids]} if ids else {})
        return FakeResponse({"results": results}, status)

    monkeypatch.setattr(httpx, "post", fake_post)
    return calls


# ---------------------------------------------------------------------------
# 레지스트리
# ---------------------------------------------------------------------------

def test_registry_has_plugins():
    for name in PLUGINS:
        assert name in REGISTRY, name
        info = REGISTRY[name]
        assert {"android", "ios"} <= set(info.platforms)
        assert info.description and not EMOJI.search(info.description) and "!" not in info.description


# ---------------------------------------------------------------------------
# secrets.scan: 규칙 단위
# ---------------------------------------------------------------------------

RULE_CASES = [
    (f"aws_access_key_id = {AWS_KEY}", "AWS Access Key ID", AWS_KEY),
    (f"aws_secret_access_key = {AWS_SECRET}", "AWS Secret Access Key", AWS_SECRET),
    (f'String googleKey = "{GOOGLE_KEY}";', "Google API 키", GOOGLE_KEY),
    ('<string name="db">https://sample-fixture-default-rtdb.firebaseio.com</string>', "Firebase Realtime Database URL",
     "sample-fixture-default-rtdb"),
    ('"https://app-1234.asia-southeast1.firebasedatabase.app/users"', "Firebase Realtime Database URL", "app-1234"),
    ('{"type": "service_account", "private_key": "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\\n-----END PRIVATE KEY-----\\n"}',
     "GCP 서비스 계정 private_key", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC"),
    (f'slack = "{SLACK}"', "Slack 토큰", SLACK),
    ('SLACK_APP = "xapp-1-A0123456789-1234567890123-abcdefghijklmnopqrstuvwxyz"', "Slack 토큰", "A0123456789-1234567890123"),
    ('Stripe.apiKey = "sk_live_4eC39HqLyjWDarjtT1zdp7dc";', "Stripe Live 시크릿 키", "sk_live_4eC39HqLyjWDarjtT1zdp7dc"),
    ("twilio: SK0123456789abcdef0123456789abcdef", "Twilio API 키", "SK0123456789abcdef0123456789abcdef"),
    ("GITHUB_TOKEN=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij", "GitHub 토큰", "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"),
    ("token: github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz", "GitHub 토큰",
     "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz"),
    (f'key = "-----BEGIN RSA PRIVATE KEY-----\\n{PEM_BODY}\\n"', "PEM 개인키 블록", PEM_BODY),
    (f'val jwt = "{JWT}"', "JWT 토큰", JWT),
    (f'private static final String CLIENT_SECRET = "{HIGH_ENTROPY}";', "시크릿 변수 고엔트로피 리터럴", HIGH_ENTROPY),
    (f'val apiKey: String = "{HIGH_ENTROPY}"', "시크릿 변수 고엔트로피 리터럴", HIGH_ENTROPY),
    (f'NSString *authToken = @"{HIGH_ENTROPY}";', "시크릿 변수 고엔트로피 리터럴", HIGH_ENTROPY),
    (f'"client_secret": "{HIGH_ENTROPY}",', "시크릿 변수 고엔트로피 리터럴", HIGH_ENTROPY),
    (f'<string name="server_api_key">{HIGH_ENTROPY}</string>', "시크릿 변수 고엔트로피 리터럴", HIGH_ENTROPY),
    (f"storage.password={HIGH_ENTROPY}", "시크릿 변수 고엔트로피 리터럴", HIGH_ENTROPY),
    (f"export STRIPE_SECRET={HIGH_ENTROPY}", "시크릿 변수 고엔트로피 리터럴", HIGH_ENTROPY),
    (f'setApiKey("{HIGH_ENTROPY}")', "시크릿 변수 고엔트로피 리터럴", HIGH_ENTROPY),
    ('val dbUrl = "postgres://admin:S3cr3tP%40ss@db.example.com:5432/app"', "URL 내 Basic 인증 자격증명", "S3cr3tP%40ss"),
    ('String 비밀번호 = "Qwerty!2345";', "한국어 비밀번호·인증키 할당", "Qwerty!2345"),
    ("인증키: ABCD1234efgh5678", "한국어 비밀번호·인증키 할당", "ABCD1234efgh5678"),
    ("패스워드='P@ssw0rd99'", "한국어 비밀번호·인증키 할당", "P@ssw0rd99"),
]


@pytest.mark.parametrize("line,rule,raw", RULE_CASES, ids=[c[1] + "/" + str(i) for i, c in enumerate(RULE_CASES)])
def test_each_rule_detects_and_masks(line, rule, raw):
    hits = scan_text(line, "src/App.java")
    assert len(hits) == 1, hits
    ev = hits[0]
    assert ev.startswith("src/App.java:1: " + rule + " "), ev
    assert raw not in ev, ev                      # 원문 값은 마스킹으로 가려짐
    assert "*" in ev


def test_all_builtin_rules_covered_by_cases():
    covered = {rule for _, rule, _ in RULE_CASES}
    assert covered == set(secrets.RULE_NAMES), set(secrets.RULE_NAMES) - covered


NEGATIVE_CASES = [
    'password = "password123"',                       # 엔트로피 미달
    'apiKey = "YOUR_API_KEY_HERE"',                   # 플레이스홀더
    'String tokenType = "Bearer";',                   # 짧은 저엔트로피 값
    'android:key="pref_password"',                    # 식별자 형태
    "http://user:pass@example.com",                   # 플레이스홀더 자격증명
    "비밀번호 = getString(R.string.pw)",              # 함수 호출
    "비밀번호: 8자 이상 입력",                         # 안내 문구
    'String password = "${DB_PASSWORD}";',            # 템플릿 변수
    'xmlns:android="http://schemas.android.com/apk/res/android"',
    "const-string v0, \"token\"",
    'Token.Name.Variable: "$text-secondary",',        # 변수 참조 값
    "reference_tokens = variables[ref_name]",         # 인덱싱 표현식
    "opacity_token = opacity_tokens[0]",
    "AKIAIOSFODNN7EXAMPLEXYZ",                        # 경계 불일치 (키 길이 초과)
    f"checksum = {AWS_SECRET}",                       # aws 문맥·시크릿 키워드 없는 40자 문자열
]


@pytest.mark.parametrize("line", NEGATIVE_CASES)
def test_negative_lines_not_flagged(line):
    assert scan_text(line) == []


def test_entropy_helper_and_threshold():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == pytest.approx(2.0)
    line = 'password = "password123"'
    assert scan_text(line) == []
    assert len(scan_text(line, min_entropy=2.0)) == 1


def test_pem_header_only_line_picks_up_next_line_body():
    text = f"-----BEGIN RSA PRIVATE KEY-----\n{PEM_BODY}\n-----END RSA PRIVATE KEY-----\n"
    hits = scan_text(text, "keys/server.pem")
    assert len(hits) == 1
    assert hits[0].startswith("keys/server.pem:1: PEM 개인키 블록 -----BEGIN RSA PRIVATE KEY----- MIIE")
    assert PEM_BODY not in hits[0]


def test_dedupe_by_rule_and_masked_value_and_counts():
    text = f"a = {AWS_KEY}\nb = {AWS_KEY}\n"
    sc = secrets.SecretScanner()
    sc.scan_lines(text.splitlines(), "x.properties")
    assert len(sc.hits) == 1 and sc.total == 2 and sc.counts == {"AWS Access Key ID": 2}
    assert sc.evidence[0] == f"x.properties:1: AWS Access Key ID {mask(AWS_KEY)}"


def test_specific_rule_wins_over_generic_on_same_span():
    hits = scan_text(f'String awsSecretKey = "{AWS_SECRET}";')
    assert len(hits) == 1 and "AWS Secret Access Key" in hits[0]
    hits = scan_text(f'secret = "{SLACK}"')
    assert len(hits) == 1 and "Slack 토큰" in hits[0]


def test_extra_patterns_param():
    hits = scan_text("ticket INTERNAL-123456 issued", extra_patterns=[{"regex": r"INTERNAL-[0-9]{6}", "desc": "내부 티켓 토큰"}])
    assert hits == [f"text:1: 내부 티켓 토큰 {mask('INTERNAL-123456')}"]
    hits = scan_text("ticket internal-123456", extra_patterns=[{"regex": r"internal-([0-9]{6})", "desc": "티켓", "flags": "i"}])
    assert hits == [f"text:1: 티켓 {mask('123456')}"]


def test_iter_binary_strings_spans_chunk_boundary():
    data = b"\x00" * 10 + AWS_KEY.encode() + b"\x01\x02" + b"short\x00" + b"https://api.example.com/v1\x00"
    strings = list(iter_binary_strings(io.BytesIO(data), chunk=16))
    assert AWS_KEY in strings and "https://api.example.com/v1" in strings and "short" not in strings


# ---------------------------------------------------------------------------
# secrets.scan: 플러그인 (source_dir / APK / IPA / app_dir)
# ---------------------------------------------------------------------------

def write_source_tree(root: Path) -> None:
    (root / "app" / "src" / "main" / "res" / "values").mkdir(parents=True)
    (root / "app" / "src" / "main" / "res" / "values" / "strings.xml").write_text(
        f'<resources>\n  <string name="app_name">Demo</string>\n  <string name="maps_key">{GOOGLE_KEY}</string>\n</resources>\n', encoding="utf-8")
    (root / "credentials").write_text(f"[default]\naws_access_key_id = {AWS_KEY}\naws_secret_access_key = {AWS_SECRET}\n", encoding="utf-8")
    (root / "app" / "build").mkdir()
    (root / "app" / "build" / "generated.properties").write_text(f"ignored.token={HIGH_ENTROPY}\n", encoding="utf-8")
    (root / "logo.png").write_bytes(b"\x89PNG\r\n" + SLACK.encode() + b"\x00")
    (root / "Main.java").write_text('public class Main { String url = "https://api.example.com"; }\n', encoding="utf-8")


def test_scan_source_dir_fails_with_masked_evidence(tmp_path):
    src = tmp_path / "proj" / "src"
    src.mkdir(parents=True)
    write_source_tree(src)
    res = run("secrets.scan", make_ctx(Target(platform="android", source_dir=str(src))))
    assert res.status == "fail"
    assert_wording(res)
    joined = "\n".join(res.evidence)
    assert f"credentials:2: AWS Access Key ID {mask(AWS_KEY)}" in res.evidence
    assert f"credentials:3: AWS Secret Access Key {mask(AWS_SECRET)}" in res.evidence
    assert f"app/src/main/res/values/strings.xml:3: Google API 키 {mask(GOOGLE_KEY)}" in res.evidence
    for raw in (AWS_KEY, AWS_SECRET, GOOGLE_KEY, SLACK, HIGH_ENTROPY):
        assert raw not in joined
    assert "generated.properties" not in joined and "logo.png" not in joined   # build/ 제외, 미대상 확장자 제외
    assert res.data["unique"] == 3 and res.data["scanned"] == 3                # strings.xml, credentials, Main.java
    assert all(re.match(r"^[^:]+:\d+: .+ \S+$", e) for e in res.evidence)


def test_scan_clean_source_dir_passes(tmp_path):
    src = tmp_path / "proj" / "src"
    (src / "com" / "x").mkdir(parents=True)
    (src / "com" / "x" / "A.java").write_text('class A { String s = "hello world"; int keyCount = 3; }\n', encoding="utf-8")
    res = run("secrets.scan", make_ctx(Target(platform="android", source_dir=str(src))))
    assert res.status == "pass"
    assert_wording(res)
    assert res.data["scanned"] == 1 and res.evidence


def test_scan_skips_without_inputs(tmp_path):
    assert run("secrets.scan", make_ctx(Target(platform="android"))).status == "skip"
    assert run("secrets.scan", make_ctx(Target(platform="android", source_dir=str(tmp_path / "missing")))).status == "skip"
    # include_archives=false 이면 APK 만 있는 대상은 입력 없음
    res = run("secrets.scan", make_ctx(Target(platform="android", apk=str(FX / "sample.apk"))), {"include_archives": False})
    assert res.status == "skip"


def test_scan_apk_entries(tmp_path):
    res = run("secrets.scan", make_ctx(Target(platform="android", apk=str(FX / "sample.apk"))))
    assert res.status == "fail"
    assert_wording(res)
    assert f"sample.apk!classes.dex: AWS Access Key ID {mask(AWS_KEY)}" in res.evidence
    assert f"sample.apk!assets/config.json:1: 시크릿 변수 고엔트로피 리터럴 {mask(HIGH_ENTROPY)}" in res.evidence
    assert f"sample.apk!lib/arm64-v8a/libnative.so: Slack 토큰 {mask(SLACK)}" in res.evidence
    # classes.dex, resources.arsc, assets/config.json, res/raw/keep.xml, lib/.../libnative.so, pom.properties 2건
    assert res.data["scanned"] == 7
    assert "resources.arsc" not in "\n".join(res.evidence)   # 픽스처의 arsc 는 무작위 바이트 → 탐지 없음 (스캔은 수행)


def test_scan_ipa_entries():
    res = run("secrets.scan", make_ctx(Target(platform="ios", ipa=str(FX / "sample.ipa"))))
    assert res.status == "fail"
    assert_wording(res)
    assert f"sample.ipa!Payload/Sample.app/Sample: Google API 키 {mask(GOOGLE_KEY)}" in res.evidence
    pem = [e for e in res.evidence if "PEM 개인키 블록" in e]
    assert pem and pem[0].startswith("sample.ipa!Payload/Sample.app/Sample: PEM 개인키 블록 -----BEGIN RSA PRIVATE KEY----- MIIE")
    assert any(e.startswith("sample.ipa!Payload/Sample.app/GoogleService-Info.plist:") and "Firebase Realtime Database URL" in e
               for e in res.evidence)
    assert res.data["scanned"] == 7           # Info.plist, Sample, GoogleService-Info.plist, Settings.json, Frameworks 3건
    assert "_CodeSignature" not in "\n".join(res.evidence)


def test_scan_app_dir_and_payload_parent(tmp_path):
    app = extract_ipa(tmp_path / "proj")
    res = run("secrets.scan", make_ctx(Target(platform="ios", app_dir=str(app))))
    assert res.status == "fail"
    assert f"Sample.app/Sample: Google API 키 {mask(GOOGLE_KEY)}" in res.evidence
    assert res.data["scanned"] == 7
    # Payload 상위 디렉터리를 app_dir 로 지정해도 번들을 찾는다
    res2 = run("secrets.scan", make_ctx(Target(platform="ios", app_dir=str(tmp_path / "proj"))))
    assert res2.status == "fail" and res2.data["unique"] == res.data["unique"]
    # app_dir 이 있으면 ipa 는 중복 스캔하지 않음
    res3 = run("secrets.scan", make_ctx(Target(platform="ios", app_dir=str(app), ipa=str(FX / "sample.ipa"))))
    assert res3.data["scanned"] == 7


def test_scan_skips_large_entries(monkeypatch):
    monkeypatch.setattr(secrets, "MAX_ENTRY_BYTES", 200)
    res = run("secrets.scan", make_ctx(Target(platform="android", apk=str(FX / "sample.apk"))))
    assert res.data["skipped_large"] >= 2                      # classes.dex, libnative.so
    assert not any("classes.dex" in e for e in res.evidence)


# --- resources.arsc (SEC-02) --------------------------------------------------

def _arsc_pool(strings: list[str], utf8: bool = True) -> bytes:
    data = b""
    offsets: list[int] = []
    for s in strings:
        offsets.append(len(data))
        if utf8:
            def enc(v: int) -> bytes:
                return bytes([v]) if v < 0x80 else bytes([0x80 | (v >> 8), v & 0xFF])
            b = s.encode("utf-8")
            data += enc(len(s)) + enc(len(b)) + b + b"\x00"
        else:
            data += struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\x00\x00"
    while len(data) % 4:
        data += b"\x00"
    hsize = 28
    strings_start = hsize + 4 * len(strings)
    return (struct.pack("<HHIIIIII", 0x0001, hsize, strings_start + len(data), len(strings), 0, 0x100 if utf8 else 0, strings_start, 0)
            + b"".join(struct.pack("<I", o) for o in offsets) + data)


def _arsc_type(type_id: int, entries: list[tuple[int, int]], compact: bool = False) -> bytes:
    """ResTable_type 청크. entries: (key 인덱스, 전역 풀 인덱스). compact=True 면 Android 14+ 압축 엔트리 형식."""
    config = struct.pack("<I", 28) + b"\x00" * 24
    hsize = 20 + len(config)
    body = b""
    for k, v in entries:
        if compact:
            body += struct.pack("<HHI", k, 0x0008 | (0x03 << 8), v)
        else:
            body += struct.pack("<HHI", 8, 0, k) + struct.pack("<HBBI", 8, 0, 0x03, v)
    entry_size = 8 if compact else 16
    offsets = b"".join(struct.pack("<I", entry_size * i) for i in range(len(entries)))
    entries_start = hsize + len(offsets)
    return (struct.pack("<HHI", 0x0201, hsize, entries_start + len(body))
            + struct.pack("<BBHII", type_id, 0, 0, len(entries), entries_start) + config + offsets + body)


def build_arsc(pool: list[str], type_names: list[str], key_names: list[str], types: list[bytes], utf8: bool = True) -> bytes:
    gp = _arsc_pool(pool, utf8)
    tp, kp = _arsc_pool(type_names), _arsc_pool(key_names)
    hsize = 288
    pkg_body = tp + kp + b"".join(types)
    pkg = (struct.pack("<HHI", 0x0200, hsize, hsize + len(pkg_body)) + struct.pack("<I", 0x7F)
           + "com.example".encode("utf-16-le").ljust(256, b"\x00")
           + struct.pack("<IIIII", hsize, 0, hsize + len(tp), 0, 0) + pkg_body)
    body = gp + pkg
    return struct.pack("<HHII", 0x0002, 12, 12 + len(body), 1) + body


ARSC_POOL = ["Demo", GOOGLE_KEY, HIGH_ENTROPY, f"unreferenced {AWS_KEY} value"]
ARSC_KEYS = ["app_name", "maps_key", "server_api_key"]


@pytest.mark.parametrize("utf8", [True, False], ids=["utf8", "utf16"])
def test_iter_arsc_strings_rebuilds_string_resources(utf8):
    data = build_arsc(ARSC_POOL, ["string"], ARSC_KEYS, [_arsc_type(1, [(0, 0), (1, 1), (2, 2)])], utf8=utf8)
    lines = list(secrets.iter_arsc_strings(data))
    assert lines[:3] == ['<string name="app_name">Demo</string>', f'<string name="maps_key">{GOOGLE_KEY}</string>',
                         f'<string name="server_api_key">{HIGH_ENTROPY}</string>']
    assert lines[3] == f"unreferenced {AWS_KEY} value"      # 항목에서 참조되지 않은 풀 문자열도 스캔 대상


def test_iter_arsc_strings_compact_entries_and_fallback():
    data = build_arsc(ARSC_POOL, ["string"], ARSC_KEYS, [_arsc_type(1, [(1, 1)], compact=True)])
    assert f'<string name="maps_key">{GOOGLE_KEY}</string>' in list(secrets.iter_arsc_strings(data))
    # 구조 해석 불가 → 인쇄 가능 문자열 추출로 대체
    garbage = b"\x00\x01" + AWS_KEY.encode() + b"\x00" * 8
    assert AWS_KEY in list(secrets.iter_arsc_strings(garbage))


def test_scan_apk_detects_keys_only_present_in_resources_arsc(tmp_path):
    apk = tmp_path / "strings-only.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("resources.arsc", build_arsc(ARSC_POOL, ["string"], ARSC_KEYS, [_arsc_type(1, [(0, 0), (1, 1), (2, 2)])]))
        zf.writestr("classes.dex", b"\x00" * 64)
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
    assert secrets.apk_entry_selected("resources.arsc")
    res = run("secrets.scan", make_ctx(Target(platform="android", apk=str(apk))))
    assert res.status == "fail"
    assert_wording(res)
    assert f"strings-only.apk!resources.arsc: Google API 키 {mask(GOOGLE_KEY)}" in res.evidence
    assert f"strings-only.apk!resources.arsc: 시크릿 변수 고엔트로피 리터럴 {mask(HIGH_ENTROPY)}" in res.evidence   # <string name=...> 키워드 규칙
    assert f"strings-only.apk!resources.arsc: AWS Access Key ID {mask(AWS_KEY)}" in res.evidence
    assert GOOGLE_KEY not in "\n".join(res.evidence)


# --- Firebase 공개 설정 (SEC-01) ---------------------------------------------

FIREBASE_URL = "https://demo-app-default-rtdb.firebaseio.com"


def write_firebase_config(root: Path) -> None:
    (root / "app").mkdir(parents=True, exist_ok=True)
    (root / "app" / "google-services.json").write_text(
        '{"project_info": {"firebase_url": "%s"}, "client": [{"api_key": [{"current_key": "%s"}]}]}' % (FIREBASE_URL, GOOGLE_KEY),
        encoding="utf-8")
    (root / "GoogleService-Info.plist").write_text(
        f"<plist><dict><key>API_KEY</key><string>{GOOGLE_KEY}</string><key>DATABASE_URL</key><string>{FIREBASE_URL}</string></dict></plist>",
        encoding="utf-8")


def test_firebase_client_config_alone_is_review_not_fail(tmp_path):
    src = tmp_path / "src"
    write_firebase_config(src)
    res = run("secrets.scan", make_ctx(Target(platform="android", source_dir=str(src))))
    assert res.status == "review"
    assert_wording(res)
    assert "공개 설정 식별자" in res.summary and "Realtime Database 보안 규칙" in res.summary
    assert res.data["credentials"] == 0 and res.data["public_config"] == 2 and res.data["unique"] == 2
    assert any("Google API 키" in e for e in res.evidence) and any("Firebase Realtime Database URL" in e for e in res.evidence)
    assert GOOGLE_KEY not in "\n".join(res.evidence)


def test_google_key_outside_firebase_config_stays_fail(tmp_path):
    src = tmp_path / "src"
    write_firebase_config(src)
    (src / "Main.java").write_text(f'String maps = "{GOOGLE_KEY}";\n', encoding="utf-8")
    res = run("secrets.scan", make_ctx(Target(platform="android", source_dir=str(src))))
    assert res.status == "fail" and res.data["credentials"] == 1        # 같은 키가 코드에도 있으면 자격증명으로 취급
    src2 = tmp_path / "src2"
    src2.mkdir()
    (src2 / "strings.xml").write_text(f'<string name="maps_key">{GOOGLE_KEY}</string>\n', encoding="utf-8")
    res2 = run("secrets.scan", make_ctx(Target(platform="android", source_dir=str(src2))))
    assert res2.status == "fail"


# --- 파일 수 상한 (GREP-01) ----------------------------------------------------

def test_scan_dir_file_cap_is_reported_as_review_not_pass(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    for i in range(30):
        (src / f"f{i:02d}.txt").write_text("benign\n", encoding="utf-8")
        (src / f"img{i:02d}.png").write_bytes(b"\x89PNG")       # 비대상 확장자는 상한 계산에서 제외
    (src / "zz").mkdir()
    (src / "zz" / "creds.txt").write_text(f"aws_access_key_id = {AWS_KEY}\n", encoding="utf-8")
    res = run("secrets.scan", make_ctx(Target(platform="android", source_dir=str(src))), {"max_files": 20})
    assert res.status == "review"
    assert_wording(res)
    assert res.data["truncated"] is True and res.data["scanned"] == 20
    assert "일부만 점검" in res.summary and "전체 점검 미완료" in res.summary
    full = run("secrets.scan", make_ctx(Target(platform="android", source_dir=str(src))))
    assert full.status == "fail" and full.data["truncated"] is False and full.data["scanned"] == 31


def test_scan_errors_on_unreadable_archive(tmp_path):
    bad = tmp_path / "broken.apk"
    bad.write_text("not a zip", encoding="utf-8")
    res = run("secrets.scan", make_ctx(Target(platform="android", apk=str(bad))))
    assert res.status == "error"
    assert_wording(res)


def test_scan_max_hits_and_extra_patterns_params(tmp_path):
    src = tmp_path / "proj" / "src"
    src.mkdir(parents=True)
    keys = [f"AKIA{str(i) * 2}SFODNN7EXAMPL{i}" for i in range(5)]
    (src / "keys.txt").write_text("\n".join(f"k{i} = {k}" for i, k in enumerate(keys)) + "\nref = INTERNAL-998877\n", encoding="utf-8")
    res = run("secrets.scan", make_ctx(Target(platform="android", source_dir=str(src))),
              {"max_hits": 2, "extra_patterns": [{"regex": r"INTERNAL-[0-9]{6}", "desc": "내부 티켓 토큰"}]})
    assert res.status == "fail"
    assert res.data["unique"] == 6 and res.data["counts"]["내부 티켓 토큰"] == 1
    assert len(res.evidence) == 3 and res.evidence[-1].startswith("(고유 탐지 6건 중 2건 표시")
    bad = run("secrets.scan", make_ctx(Target(platform="android", source_dir=str(src))), {"extra_patterns": [{"regex": "("}]})
    assert bad.status == "error"


# ---------------------------------------------------------------------------
# sca: 파서
# ---------------------------------------------------------------------------

def test_parse_gradle_lockfile():
    comps = sca.parse_dependency_file(FX / "gradle.lockfile")
    labels = {c.label for c in comps}
    assert len(comps) == 6 and "com.squareup.okhttp3:okhttp@3.12.0" in labels and "org.bouncycastle:bcprov-jdk15on@1.60" in labels
    assert all(c.ecosystem == "Maven" and c.queryable for c in comps)


def test_parse_build_gradle_only_explicit_versions():
    comps = sca.parse_dependency_file(FX / "build.gradle")
    labels = [c.label for c in comps]
    assert labels == ["androidx.appcompat:appcompat@1.6.1", "com.squareup.okhttp3:okhttp@3.12.0", "com.google.code.gson:gson@2.8.5",
                      "org.bouncycastle:bcprov-jdk15on@1.60", "com.facebook.android:facebook-android-sdk@5.15.3"]
    joined = " ".join(labels)
    assert "retrofit" not in joined and "glide" not in joined and "junit" not in joined


def test_parse_build_gradle_kts():
    comps = sca.parse_dependency_file(FX / "kts" / "build.gradle.kts")
    assert [c.label for c in comps] == ["io.sentry:sentry-android@6.0.0", "com.squareup.okhttp3:logging-interceptor@4.9.0"]


def test_parse_podfile_lock_top_level_pods_only():
    comps = sca.parse_dependency_file(FX / "Podfile.lock")
    assert [(c.name, c.version) for c in comps] == [("Alamofire", "5.6.4"), ("Firebase/Core", "10.15.0"), ("Firebase/CoreOnly", "10.15.0"),
                                                     ("FirebaseAnalytics", "10.15.0"), ("FirebaseCore", "10.15.0"), ("SDWebImage", "5.18.2")]
    assert all(c.ecosystem == "CocoaPods" and not c.queryable for c in comps)


def test_parse_package_resolved_v2_and_v1():
    v2 = sca.parse_dependency_file(FX / "Package.resolved")
    assert [c.name for c in v2] == ["alamofire", "swift-nio", "internal-tool"]
    assert v2[0].version == "5.6.4" and v2[0].url == "https://github.com/Alamofire/Alamofire.git" and v2[0].queryable
    assert v2[0].osv_query() == {"package": {"name": "https://github.com/Alamofire/Alamofire.git", "ecosystem": "SwiftURL"}, "version": "5.6.4"}
    assert v2[2].version is None and not v2[2].queryable      # 브랜치 고정: 버전 없음 → 인벤토리 전용
    v1 = sca.parse_dependency_file(FX / "swiftpm_v1" / "Package.resolved")
    assert [(c.name, c.version, c.url) for c in v1] == [("Alamofire", "5.4.0", "https://github.com/Alamofire/Alamofire.git"),
                                                        ("Kingfisher", "7.0.0", "https://github.com/onevcat/Kingfisher.git")]
    assert sca.parse_package_resolved("not json") == [] and sca.parse_package_resolved("[]") == []


def test_parse_meta_inf_version_and_pom_properties():
    c = sca.parse_meta_inf_version("META-INF/androidx.core_core.version", "1.9.0\n", "apk")
    assert c and c.label == "androidx.core:core@1.9.0"
    c = sca.parse_meta_inf_version("META-INF/androidx.lifecycle_lifecycle-runtime-ktx.version", "2.6.1", "apk")
    assert c and c.name == "androidx.lifecycle:lifecycle-runtime-ktx"
    c = sca.parse_meta_inf_version("META-INF/kotlinx_coroutines_core.version", "1.7.3", "apk")
    assert c and c.name == "org.jetbrains.kotlinx:kotlinx-coroutines-core"
    assert sca.parse_meta_inf_version("META-INF/proguard.version", "1", "apk") is None
    assert sca.parse_meta_inf_version("META-INF/nodot_artifact.version", "1.0", "apk") is None
    c = sca.parse_pom_properties("META-INF/maven/com.squareup.okhttp3/okhttp/pom.properties",
                                 "#comment\nversion=3.12.0\ngroupId=com.squareup.okhttp3\nartifactId=okhttp\n", "apk")
    assert c and c.label == "com.squareup.okhttp3:okhttp@3.12.0"
    c = sca.parse_pom_properties("META-INF/maven/g.example/art/pom.properties", "version=1.2.3\n", "apk")
    assert c and c.name == "g.example:art" and c.version == "1.2.3"      # 경로에서 좌표 보완


def test_inventory_from_apk_fixture():
    comps = sca.inventory_from_apk(FX / "sample.apk")
    assert sorted(c.label for c in comps) == ["androidx.appcompat:appcompat@1.6.1", "androidx.core:core@1.9.0",
                                               "com.google.code.gson:gson@2.8.5", "com.squareup.okhttp3:okhttp@3.12.0"]
    assert all(c.source.startswith("sample.apk!META-INF/") for c in comps)


def test_find_dependency_files_depth_and_exclusions(tmp_path):
    proj = tmp_path / "proj"
    deep = proj / "a" / "b" / "c" / "d" / "e"
    deep.mkdir(parents=True)
    (deep / "Podfile.lock").write_text("PODS:\n  - Deep (1.0)\n", encoding="utf-8")
    (proj / "Podfile.lock").write_text("PODS:\n  - Top (1.0)\n", encoding="utf-8")
    (proj / "Pods").mkdir()
    (proj / "Pods" / "Manifest.lock").write_text("PODS:\n  - X (1.0)\n", encoding="utf-8")
    (proj / "Pods" / "Podfile.lock").write_text("PODS:\n  - Hidden (1.0)\n", encoding="utf-8")
    (proj / "gradle").mkdir()
    (proj / "gradle" / "buildscript-gradle.lockfile").write_text("g:a:1.0=classpath\n", encoding="utf-8")
    (proj / "res" / "META-INF").mkdir(parents=True)
    (proj / "res" / "META-INF" / "androidx.core_core.version").write_text("1.9.0\n", encoding="utf-8")
    found = {p.relative_to(proj).as_posix() for p in sca.find_dependency_files([proj, proj])}
    assert found == {"Podfile.lock", "gradle/buildscript-gradle.lockfile", "res/META-INF/androidx.core_core.version"}
    fixture_files = {p.relative_to(FX).as_posix() for p in sca.find_dependency_files([FX])}
    assert fixture_files == {"Package.resolved", "Podfile.lock", "build.gradle", "gradle.lockfile", "kts/build.gradle.kts",
                             "swiftpm_v1/Package.resolved"}


def test_collect_inventory_walks_source_parent_and_explicit_files(tmp_path):
    ctx = make_ctx(Target(platform="android", source_dir=str(FX / "kts")))
    comps, sources, errors = sca.collect_inventory(ctx, {})
    labels = {c.label for c in comps}
    assert not errors and "io.sentry:sentry-android@6.0.0" in labels and "Alamofire@5.6.4" in labels
    assert len([c for c in comps if c.label == "com.squareup.okhttp3:okhttp@3.12.0"]) == 1    # lockfile·build.gradle 중복 제거
    ctx2 = make_ctx(Target(platform="ios", extra={"sca_files": [str(FX / "Podfile.lock")]}))
    comps2, sources2, _ = sca.collect_inventory(ctx2, {"files": [str(FX / "Package.resolved")]})
    assert {c.ecosystem for c in comps2} == {"CocoaPods", "SwiftURL"} and len(sources2) == 2


def test_candidate_roots_skip_sibling_projects_without_markers(tmp_path):
    """SCA-02: 작업 디렉터리에 나란히 놓인 다른 프로젝트의 잠금 파일은 대상에 귀속되지 않는다."""
    work = tmp_path / "work"
    (work / "bankapp_jadx" / "sources" / "com").mkdir(parents=True)
    (work / "other_project_android").mkdir()
    shutil.copy(FX / "gradle.lockfile", work / "other_project_android" / "gradle.lockfile")
    ctx = make_ctx(Target(platform="android", source_dir=str(work / "bankapp_jadx")))
    assert [Path(r).name for r in sca._candidate_roots(ctx, {})] == ["bankapp_jadx"]
    comps, sources, errors = sca.collect_inventory(ctx, {})
    assert comps == [] and sources == [] and not errors
    assert run("sca.osv", ctx).status == "skip"
    # jadx 출력 루트(resources/AndroidManifest.xml)는 sources/ 의 상위라도 포함되며 출처는 루트 기준 상대 경로
    (work / "bankapp_jadx" / "resources" / "META-INF").mkdir(parents=True)
    (work / "bankapp_jadx" / "resources" / "AndroidManifest.xml").write_text("<manifest/>", encoding="utf-8")
    (work / "bankapp_jadx" / "resources" / "META-INF" / "androidx.core_core.version").write_text("1.9.0\n", encoding="utf-8")
    ctx2 = make_ctx(Target(platform="android", source_dir=str(work / "bankapp_jadx" / "sources")))
    assert [Path(r).name for r in sca._candidate_roots(ctx2, {})] == ["sources", "bankapp_jadx"]
    comps2, sources2, _ = sca.collect_inventory(ctx2, {})
    assert [c.label for c in comps2] == ["androidx.core:core@1.9.0"]
    assert comps2[0].source == "resources/META-INF/androidx.core_core.version" and sources2 == [f"{comps2[0].source} (1건)"]
    # gradle 프로젝트 루트(settings.gradle)는 모듈 디렉터리의 상위라도 포함
    proj = tmp_path / "proj"
    (proj / "app" / "src").mkdir(parents=True)
    (proj / "settings.gradle").write_text("include ':app'\n", encoding="utf-8")
    shutil.copy(FX / "gradle.lockfile", proj / "app" / "gradle.lockfile")
    ctx3 = make_ctx(Target(platform="android", source_dir=str(proj / "app")))
    assert [Path(r).name for r in sca._candidate_roots(ctx3, {})] == ["app", "proj"]
    assert sca.looks_like_project_root(proj) and not sca.looks_like_project_root(work)


# ---------------------------------------------------------------------------
# sca.osv: OSV 요청 경로 (httpx.post monkeypatch)
# ---------------------------------------------------------------------------

def test_osv_reports_vulnerabilities(monkeypatch):
    calls = install_fake_post(monkeypatch, {"com.squareup.okhttp3:okhttp": ["GHSA-xxxx-yyyy-zzzz", "CVE-2021-0341"]})
    res = run("sca.osv", make_ctx(Target(platform="android", apk=str(FX / "sample.apk"))), {"timeout": 7})
    assert res.status == "fail"
    assert_wording(res)
    assert res.evidence[0] == "com.squareup.okhttp3:okhttp@3.12.0: CVE-2021-0341, GHSA-xxxx-yyyy-zzzz"
    assert res.data["vulns"] == {"com.squareup.okhttp3:okhttp@3.12.0": ["CVE-2021-0341", "GHSA-xxxx-yyyy-zzzz"]}
    assert len(calls) == 1 and calls[0]["url"] == sca.OSV_URL and calls[0]["timeout"] == 7.0
    queries = calls[0]["json"]["queries"]
    assert len(queries) == 4 and all(q["package"]["ecosystem"] == "Maven" for q in queries)
    assert {"package": {"name": "androidx.core:core", "ecosystem": "Maven"}, "version": "1.9.0"} in queries


def test_osv_passes_when_no_vulns_and_notes_inventory_only(monkeypatch):
    calls = install_fake_post(monkeypatch, {})
    ctx = make_ctx(Target(platform="ios", source_dir=str(FX / "kts")))
    res = run("sca.osv", ctx, {})
    assert res.status == "pass"
    assert_wording(res)
    queries = [q for c in calls for q in c["json"]["queries"]]
    ecosystems = {q["package"]["ecosystem"] for q in queries}
    assert ecosystems == {"Maven", "SwiftURL"}                     # CocoaPods 는 질의하지 않음
    assert any(q["package"]["name"] == "https://github.com/Alamofire/Alamofire.git" for q in queries)
    assert res.data["inventory_only"] >= 6 and "수동 대조" in res.summary
    assert calls[0]["timeout"] == sca.DEFAULT_TIMEOUT


def test_osv_network_failure_degrades_to_review_with_inventory(monkeypatch):
    install_fake_post(monkeypatch, error=httpx.ConnectError("blocked by proxy"))
    ctx = make_ctx(Target(platform="android", apk=str(FX / "sample.apk")))
    res = run("sca.osv", ctx, {})
    assert res.status == "review"
    assert_wording(res)
    assert "ConnectError" in res.data["error"] and len(res.evidence) == 4
    assert any("okhttp@3.12.0" in e for e in res.evidence)
    assert any(level == "warn" for _, level in ctx.logs)


@pytest.mark.parametrize("kind", ["http_500", "bad_json", "length_mismatch"])
def test_osv_bad_responses_degrade_to_review(monkeypatch, kind):
    if kind == "http_500":
        install_fake_post(monkeypatch, {}, status=500)
    elif kind == "bad_json":
        install_fake_post(monkeypatch, payload_override=ValueError("invalid json"))
    else:
        install_fake_post(monkeypatch, payload_override={"results": [{}]})
    res = run("sca.osv", make_ctx(Target(platform="android", apk=str(FX / "sample.apk"))))
    assert res.status == "review" and res.evidence


def test_osv_offline_param_skips_request(monkeypatch):
    calls = install_fake_post(monkeypatch, {"com.squareup.okhttp3:okhttp": ["GHSA-1"]})
    res = run("sca.osv", make_ctx(Target(platform="android", apk=str(FX / "sample.apk"))), {"offline": True})
    assert res.status == "review" and not calls
    assert_wording(res)
    assert len(res.data["inventory"]) == 4


def test_osv_inventory_only_components_review_without_request(monkeypatch, tmp_path):
    calls = install_fake_post(monkeypatch, {})
    proj = tmp_path / "proj"
    (proj / "src").mkdir(parents=True)
    shutil.copy(FX / "Podfile.lock", proj / "Podfile.lock")
    res = run("sca.osv", make_ctx(Target(platform="ios", source_dir=str(proj / "src"))))
    assert res.status == "review" and not calls and "CocoaPods" in res.summary


def test_osv_skips_without_inventory(monkeypatch, tmp_path):
    calls = install_fake_post(monkeypatch, {})
    (tmp_path / "proj" / "src").mkdir(parents=True)
    res = run("sca.osv", make_ctx(Target(platform="android", source_dir=str(tmp_path / "proj" / "src"))))
    assert res.status == "skip" and not calls
    assert run("sca.osv", make_ctx(Target(platform="android"))).status == "skip"


def test_query_osv_batches_of_100(monkeypatch):
    calls = install_fake_post(monkeypatch, {"g:a7": ["GHSA-7"]})
    comps = [sca.Component(f"g:a{i}", "1.0", "Maven", "x") for i in range(250)]
    results = sca.query_osv(comps, timeout=3)
    assert [len(c["json"]["queries"]) for c in calls] == [100, 100, 50]
    assert results["g:a7@1.0"] == ["GHSA-7"] and results["g:a8@1.0"] == [] and len(results) == 250


def test_query_osv_uses_injected_post_and_timeout():
    seen = {}

    def post(url, json=None, timeout=None):
        seen.update(url=url, timeout=timeout, n=len(json["queries"]))
        return FakeResponse({"results": [{} for _ in json["queries"]]})

    out = sca.query_osv([sca.Component("g:a", "1.0", "Maven", "x")], timeout=12.5, url="https://osv.internal/v1/querybatch", post=post)
    assert out == {"g:a@1.0": []} and seen == {"url": "https://osv.internal/v1/querybatch", "timeout": 12.5, "n": 1}
    with pytest.raises(sca.OsvError):
        sca.query_osv([sca.Component("g:a", "1.0", "Maven", "x")], post=lambda *a, **k: (_ for _ in ()).throw(httpx.ReadTimeout("t")))


# ---------------------------------------------------------------------------
# source.sdk_inventory
# ---------------------------------------------------------------------------

def touch(path: Path, content: str = "class X {}\n") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_sdk_inventory_android_jadx_layout(tmp_path):
    src = tmp_path / "proj" / "jadx"
    for rel in ["sources/com/google/firebase/analytics/FirebaseAnalytics.java", "sources/com/google/firebase/messaging/Fcm.java",
                "sources/com/example/app/MainActivity.java", "sources/com/example/app/ui/Login.java",
                "sources/androidx/core/app/A.java", "sources/kotlin/collections/C.java", "sources/java/util/U.java",
                "sources/okhttp3/OkHttpClient.java", "sources/com/acme/lib/util/Helper.java", "sources/io/sentry/Sentry.kt",
                "resources/META-INF/x.txt"]:
        touch(src / rel)
    res = run("source.sdk_inventory", make_ctx(Target(platform="android", package="com.example.app", source_dir=str(src))))
    assert res.status == "review"
    assert_wording(res)
    assert res.evidence[0] == "Firebase (com.google.firebase) 클래스 2개"
    assert "OkHttp (okhttp3) 클래스 1개" in res.evidence and "Sentry (io.sentry) 클래스 1개" in res.evidence
    assert "com.acme.lib 클래스 1개 (미분류 패키지)" in res.evidence
    joined = "\n".join(res.evidence)
    assert "com.example.app" not in joined and "androidx" not in joined and "kotlin" not in joined and "java.util" not in joined
    assert res.data["count"] == 4


def test_sdk_inventory_android_apktool_and_src_main_java(tmp_path):
    src = tmp_path / "proj" / "apktool"
    touch(src / "smali" / "com" / "facebook" / "FacebookSdk.smali", ".class public Lcom/facebook/FacebookSdk;\n")
    touch(src / "smali" / "com" / "facebook" / "FacebookSdk$1.smali", ".class Lcom/facebook/FacebookSdk$1;\n")   # 내부 클래스 미집계
    touch(src / "smali_classes2" / "com" / "facebook" / "login" / "LoginManager.smali", ".class Lcom/facebook/login/LoginManager;\n")
    touch(src / "smali_classes2" / "com" / "kakao" / "sdk" / "Kakao.smali", ".class Lcom/kakao/sdk/Kakao;\n")
    res = run("source.sdk_inventory", make_ctx(Target(platform="android", package="com.example.app", source_dir=str(src))))
    assert res.evidence == ["Facebook SDK (com.facebook) 클래스 2개", "Kakao SDK (com.kakao) 클래스 1개"]
    proj = tmp_path / "proj2"
    touch(proj / "app" / "src" / "main" / "java" / "com" / "kakao" / "sdk" / "K.java")
    touch(proj / "app" / "src" / "main" / "java" / "com" / "example" / "app" / "Main.java")
    touch(proj / "app" / "src" / "main" / "kotlin" / "com" / "naver" / "maps" / "N.kt")
    res = run("source.sdk_inventory", make_ctx(Target(platform="android", package="com.example.app", source_dir=str(proj))))
    assert res.evidence == ["Kakao SDK (com.kakao) 클래스 1개", "Naver SDK (com.naver) 클래스 1개"]


def test_sdk_group_prefix_heuristics():
    assert sca.sdk_group("com.google.firebase.analytics") == ("com.google.firebase", "Firebase")
    assert sca.sdk_group("com.google.android.gms.ads") == ("com.google.android.gms", "Google Play Services")
    assert sca.sdk_group("com.acme.lib.util") == ("com.acme.lib", None)
    assert sca.sdk_group("okio.internal") == ("okio.internal", None)
    assert sca.sdk_group("retrofit2") == ("retrofit2", "Retrofit")


def test_sdk_inventory_ios_frameworks_pods_and_swiftpm(tmp_path):
    proj = tmp_path / "proj"
    app = extract_ipa(proj)
    shutil.copy(FX / "Podfile.lock", proj / "Podfile.lock")
    shutil.copy(FX / "Package.resolved", proj / "Package.resolved")
    res = run("source.sdk_inventory", make_ctx(Target(platform="ios", package="com.example.sample", app_dir=str(app))), {"max_items": 80})
    assert res.status == "review"
    assert_wording(res)
    assert "Alamofire.framework 5.6.4, org.alamofire.Alamofire" in res.evidence
    assert "libswiftCore.dylib (동적 라이브러리)" in res.evidence
    assert "CocoaPods Alamofire@5.6.4 (Podfile.lock)" in res.evidence
    assert "SwiftURL alamofire@5.6.4 (Package.resolved, https://github.com/Alamofire/Alamofire.git)" in res.evidence
    assert res.data["inventory"]["ios_frameworks"][0]["version"] == "5.6.4"
    # app_dir 없이 ipa 만 있어도 Frameworks 목록 추출
    res2 = run("source.sdk_inventory", make_ctx(Target(platform="ios", ipa=str(FX / "sample.ipa"))))
    assert res2.status == "review" and "Alamofire.framework 5.6.4, org.alamofire.Alamofire" in res2.evidence


def test_sdk_inventory_skip_and_max_items(tmp_path):
    src = tmp_path / "proj" / "src"
    touch(src / "com" / "example" / "app" / "Main.java")
    res = run("source.sdk_inventory", make_ctx(Target(platform="android", package="com.example.app", source_dir=str(src))))
    assert res.status == "skip"
    assert run("source.sdk_inventory", make_ctx(Target(platform="ios"))).status == "skip"
    for i in range(5):
        touch(src / "com" / f"vendor{i}" / "lib" / "A.java")
    res = run("source.sdk_inventory", make_ctx(Target(platform="android", package="com.example.app", source_dir=str(src))), {"max_items": 2})
    assert res.status == "review" and len(res.evidence) == 3 and res.evidence[-1].startswith("(총 5건 중 2건 표시")
    assert res.data["count"] == 5


def test_sdk_inventory_never_passes(tmp_path):
    src = tmp_path / "proj" / "src"
    touch(src / "com" / "bumptech" / "glide" / "Glide.java")
    res = run("source.sdk_inventory", make_ctx(Target(platform="android", source_dir=str(src))))
    assert res.status == "review" and res.evidence == ["Glide (com.bumptech.glide) 클래스 1개"]


# ---------------------------------------------------------------------------
# 증적 발췌문 마스킹 (ios.binary_strings 등 원문 발췌 플러그인용)
# ---------------------------------------------------------------------------

def test_redact_secrets_masks_values_keeps_names_and_preserves_length():
    from xraygun.checks.secrets import redact_secrets, secret_spans

    for plain in ("ptrace", "kSecAttrAccessibleAlways", "/Applications/Cydia.app", "login user=%@ password=%@",
                  "-----BEGIN PRIVATE KEY-----", "token: {0}", "api_key=${API_KEY}"):
        assert redact_secrets(plain) == plain, plain
    assert secret_spans("nothing here") == []
    assert redact_secrets("password=hunter22") == "password=h******2"
    aws = "aws_access_key_id=AKIAIOSFODNN7EXAMPLE"
    assert redact_secrets(aws) == "aws_access_key_id=AK****************LE" and len(redact_secrets(aws)) == len(aws)
    basic = redact_secrets("Authorization: Basic dXNlcjpzdXBlcnNlY3JldA==")
    assert basic.startswith("Authorization: Basic dXNl") and "dXNlcjpzdXBlcnNlY3JldA==" not in basic
    bare = redact_secrets("Basic dXNlcjpzdXBlcnNlY3JldA== rest")
    assert bare.startswith("Basic dXNl") and bare.endswith(" rest") and "cjpzdXBlcnNl" not in bare
    url = redact_secrets("https://svc:Secr3tPass@legacy.example.com/api")
    assert url.startswith("https://svc:S") and url.endswith("@legacy.example.com/api") and "Secr3tPass" not in url
    jwt = "prefix eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789 suffix"
    out = redact_secrets(jwt)
    assert len(out) == len(jwt) and out.startswith("prefix eyJh") and out.endswith(" suffix") and "eyJzdWIi" not in out
    assert "900101-1234567" not in redact_secrets("rrn=900101-1234567") and "1234-5678-9012-3456" not in redact_secrets("card 1234-5678-9012-3456")
    assert redact_secrets("AIzaSyA0123456789abcdefghijklmnopqrstuv").startswith("AIza") and "0123456789abcdef" not in redact_secrets("AIzaSyA0123456789abcdefghijklmnopqrstuv")
