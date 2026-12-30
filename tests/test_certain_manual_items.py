"""사람이 확정하는 항목과 점검 방법 문구의 회귀.

- 문자·블루투스·로컬 서버처럼 자동 점검이 안전 여부를 알 수 없는 API 를 쓰는 앱은 위치를 보여 주며 확인필요로 남고, 쓰지 않는 앱과
  라이브러리에만 있는 앱은 그대로 양호에 이른다.
- 수동 점검표의 항목은 아무것도 발견되지 않았다는 이유로 양호가 되지 않고, 점검 방법은 [판정] 한 줄로 끝난다.
배포되는 params 를 그대로 넣어 실행한다. 코드·번호·주소는 모두 지어낸 값이다. 기기·네트워크 불필요.
"""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from tests.test_ios_checks import clean_binary, make_clean_app, target_for
from tests.test_unproven_static import APP, PKG, android, app_classes, manifest, run, write_tree
from xraygun.checks import source_grep as sg
from xraygun.checks.base import REGISTRY, SUPPORT_KEY, is_device_check
from xraygun.engine import Engine
from xraygun.models import Status, Target

CHECKLISTS = Path(__file__).resolve().parents[1] / "xraygun" / "checklists"
PARTS = sorted((CHECKLISTS / "parts").glob("*.yaml"))
ITEMS = {it["id"]: it for p in PARTS for it in yaml.safe_load(p.read_text(encoding="utf-8"))["items"]}
MANUAL = sorted(iid for iid, it in ITEMS.items() if it.get("manual_list"))
NSC = ('<network-security-config><base-config cleartextTrafficPermitted="false"><trust-anchors><certificates src="system"/></trust-anchors>'
       '</base-config></network-security-config>')


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def app(tmp_path: Path, files: dict[str, str] | None = None) -> Target:
    """디컴파일이 모두 읽히고 문제가 없는 앱(평문 통신 차단 포함)에 파일을 더한다."""
    xml = manifest(app_attrs='android:networkSecurityConfig="@xml/network_security_config"', components=".Feature0")
    root = write_tree(tmp_path / "jadx", {**app_classes(), "resources/AndroidManifest.xml": xml, "resources/res/xml/network_security_config.xml": NSC, **(files or {})})
    return android(root, manifest=str(root / "resources/AndroidManifest.xml"))


def ios_app(tmp_path: Path, swift: str = "", strings: tuple[str, ...] = (), source: bool = True) -> Target:
    """읽을 수 있는 실행파일과 소스가 있는 앱. source=False 는 IPA 만 받은 경우."""
    files = {f"App/F{i}.swift": f"struct F{i} {{ let n = {i} }}\n" for i in range(12)}
    src = write_tree(tmp_path / "src", {**files, "App/Main.swift": f"import Foundation\nfinal class Main {{\n{swift}\n}}\n"})
    bundle = make_clean_app(tmp_path / "ipa", binary=clean_binary(strings))
    return target_for(bundle, tmp_path, **({"source_dir": str(src)} if source else {}))


def java(body: str) -> dict[str, str]:
    return {f"{APP}/Extra.java": f"package {PKG};\npublic class Extra {{\n{body}\n}}\n"}


def static_rows(iid: str, target: Target) -> dict[str, dict]:
    """기기·후킹·트래픽 없이 실행되는 행. support_only 는 엔진과 같은 방식으로 적용한다."""
    rows = {}
    for n, spec in enumerate(ITEMS[iid].get("checks") or []):
        name, params = spec["name"], spec.get("params") or {}
        if target.platform not in REGISTRY[name].platforms or is_device_check(name) or name.startswith(("flow.", "hook.", "adb.")):
            continue
        sg.clear_file_cache()
        r = run(name, target, params, item=iid)
        data = {**(r.data or {}), **({SUPPORT_KEY: True} if r.status == "pass" and params.get(SUPPORT_KEY) is True else {})}
        rows[f"{name}#{n}"] = {"check": name, "status": r.status, "summary": r.summary, "evidence": r.evidence, "data": data, "ts": "2026-01-01T00:00:00"}
    return rows


def verdict(rows: dict[str, dict]) -> Status:
    return Engine._aggregate(rows)[0]


# ---------------------------------------------------------------------------- 자동 점검이 안전 여부를 알 수 없는 API

UNDECIDED = [
    ("NETWORK-01", '  void a(String n, String t) { SmsManager.getDefault().sendTextMessage(n, null, t, null, null); }'),
    ("NETWORK-01", '  void a(String n, String t) { startActivity(new Intent("android.intent.action.SENDTO", Uri.parse("smsto:" + n)).putExtra("sms_body", t)); }'),
    ("NETWORK-01", "  void a(BluetoothDevice d) { s = d.createInsecureRfcommSocketToServiceRecord(ID); }"),
    ("NETWORK-01", "  void a(BluetoothDevice d) { g = d.connectGatt(this, false, cb); }"),
    ("NETWORK-01", "  static class Card extends HostApduService { }"),
    ("AUTH-01", "  void a() { ServerSocket s = new ServerSocket(8080); }"),
    ("AUTH-01", "  static class Files extends NanoHTTPD { Files() { super(8080); } }"),
    ("AUTH-01", "  void a() { AsyncHttpServer s = new AsyncHttpServer(); s.listen(8080); }"),
    ("AUTH-01", "  void a() { EmbeddedServerKt.embeddedServer$default(Netty.INSTANCE, 8080, null, null, null, m, 28, null).start(true); }"),
    ("PLATFORM-09", "  public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest r) {\n"
                    '    return new WebResourceResponse("text/html", "utf-8", new FileInputStream(new File(dir, r.getUrl().getPath())));\n  }'),
]


@pytest.mark.parametrize("iid, body", UNDECIDED, ids=[f"{i}-{n}" for n, (i, _b) in enumerate(UNDECIDED)])
def test_an_app_that_uses_an_api_only_a_person_can_judge_stays_open_with_the_place(tmp_path, iid, body):
    rows = static_rows(iid, app(tmp_path, java(body)))
    assert verdict(rows) is Status.REVIEW, rows
    grep = next(r for r in rows.values() if r["check"] == "source.grep")
    assert grep["status"] == "review" and any("Extra.java" in e for e in grep["evidence"]), (grep["summary"], grep["evidence"])


ORDINARY = [
    ("NETWORK-01", '  void a(String t) { this.chat.sendTextMessage(t); if (url.startsWith("sms:")) { open(url); } }'),
    ("NETWORK-01", "  int n = 1;"),
    ("AUTH-01", '  void a() { Socket s = factory.createSocket(); String m = "ServerSocket"; }'),
    ("PLATFORM-09", "  public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest r) { return this.loader.shouldInterceptRequest(r.getUrl()); }"),
    ("PLATFORM-09", "  void a(File f) { InputStream in = new FileInputStream(f); }"),
]
LIBRARIES = {
    "sources/com/google/android/gms/nearby/Ble.java": "package com.google.android.gms.nearby;\nclass Ble extends HostApduService {\n  void a(BluetoothDevice d) {\n"
        "    d.connectGatt(c, false, b);\n    SmsManager.getDefault().sendTextMessage(n, null, t, null, null);\n  }\n}\n",
    "sources/com/facebook/react/Web.java": "package com.facebook.react;\nclass Web {\n  WebResourceResponse shouldInterceptRequest(WebView v, String u) { return r(new FileInputStream(u)); }\n"
        "  void a() { new ServerSocket(8081); }\n}\n",
}
SERVER_LIBRARIES = {
    "sources/fi/iki/elonen/NanoHTTPD.java": "package fi.iki.elonen;\npublic abstract class NanoHTTPD { ServerSocket a() { return new ServerSocket(); } }\n",
    "sources/com/koushikdutta/async/http/server/AsyncHttpServer.java": "package com.koushikdutta.async.http.server;\npublic class AsyncHttpServer { AsyncHttpServer a() { return new AsyncHttpServer(); } }\n",
}


def assert_nothing_to_review(iid: str, rows: dict[str, dict]) -> None:
    """확인할 위치가 나온 행이 없다. 매니페스트 선언을 읽는 항목은 양호이고, 코드 검색뿐인 PLATFORM-09 는 미발견만으로 양호가 되지 않는다."""
    assert {r["status"] for r in rows.values()} == {"pass"}, rows
    assert verdict(rows) is (Status.REVIEW if iid == "PLATFORM-09" else Status.PASS), rows


@pytest.mark.parametrize("iid, body", ORDINARY, ids=[f"{i}-{n}" for n, (i, _b) in enumerate(ORDINARY)])
def test_an_app_without_such_an_api_is_not_held_back(tmp_path, iid, body):
    rows = static_rows(iid, app(tmp_path, java(body)))
    assert_nothing_to_review(iid, rows)


@pytest.mark.parametrize("iid, files", [("NETWORK-01", LIBRARIES), ("PLATFORM-09", LIBRARIES), ("AUTH-01", {**LIBRARIES, **SERVER_LIBRARIES})],
                         ids=["NETWORK-01", "PLATFORM-09", "AUTH-01"])
def test_an_api_that_only_a_library_uses_does_not_block_ok(tmp_path, iid, files):
    rows = static_rows(iid, app(tmp_path, files))
    assert_nothing_to_review(iid, rows)


RUNTIME_PINS = [
    '  void a(List<String> pins) { CertificatePinner.Builder b = new CertificatePinner.Builder(); for (String p : pins) { b.add("api.example.com", p); } }',
    '  Object a(Remote r) { return new CertificatePinner.Builder().add("api.example.com", "sha256/" + r.pin()).build(); }',
]
CONSTANT_PINS = [
    f'  Object a() {{ return new CertificatePinner.Builder().add("api.example.com", "sha256/{"A" * 43}=", Pins.BACKUP).build(); }}',
    "  Object a(Context c) { return new CertificatePinner.Builder().add(c.getString(R.string.host), c.getString(R.string.pin)).build(); }",
]


@pytest.mark.parametrize("body, expected", [*((b, Status.REVIEW) for b in RUNTIME_PINS), *((b, Status.PASS) for b in CONSTANT_PINS)],
                         ids=["list", "remote", "literal", "resource"])
def test_pins_that_are_only_known_at_run_time_keep_the_pinning_item_open(tmp_path, body, expected):
    """트래픽 시험은 그때 쓰인 핀만 증명한다. 핀을 어디서 받는지 모르면 확인필요, 상수나 리소스의 핀이면 그 시험으로 양호."""
    rows = static_rows("NETWORK-06", app(tmp_path, java(body)))
    rows["flow.pinning"] = {"check": "flow.pinning", "status": "pass", "summary": "모든 접속이 피닝으로 거부됨 → 우회 없이 가로채기 불가", "evidence": [], "data": {}, "ts": ""}
    assert verdict(rows) is expected, rows


IOS_CHANNELS = ["let m = CBCentralManager(delegate: self, queue: nil)", "let s = NFCTagReaderSession(pollingOption: .iso14443, delegate: self)",
                "let s = MCSession(peer: me, securityIdentity: nil, encryptionPreference: .none)", "let c = MFMessageComposeViewController()"]


@pytest.mark.parametrize("line", IOS_CHANNELS, ids=["ble", "nfc", "multipeer", "sms"])
def test_ios_channels_outside_ats_are_shown_from_source_and_from_the_binary(tmp_path, line):
    rows = static_rows("NETWORK-02", ios_app(tmp_path / "a", swift=f"  func a() {{ {line} }}"))
    grep = next(r for r in rows.values() if r["check"] == "source.grep")
    assert grep["status"] == "review" and any("Main.swift" in e for e in grep["evidence"]), (grep["summary"], grep["evidence"])
    name = line.split("= ")[1].split("(")[0]
    rows = static_rows("NETWORK-02", ios_app(tmp_path / "b", strings=(name,), source=False))
    binary = next(r for r in rows.values() if r["check"] == "ios.binary_strings")
    assert binary["status"] == "review" and any(name in e for e in binary["evidence"]), (binary["summary"], binary["evidence"])


def test_an_ios_app_without_these_channels_is_not_held_back(tmp_path):
    for name, target in (("a", ios_app(tmp_path / "a")), ("b", ios_app(tmp_path / "b", source=False))):
        rows = static_rows("NETWORK-02", target)
        assert verdict(rows) is Status.PASS, (name, rows)


@pytest.mark.parametrize("iid, line", [("AUTH-01", "let s = GCDWebServer()"), ("AUTH-01", "let l = try NWListener(using: .tcp, on: 8080)"),
                                       ("PLATFORM-09", "conf.setURLSchemeHandler(FileHandler(), forURLScheme: \"app\")")], ids=["gcdwebserver", "nwlistener", "scheme-handler"])
def test_ios_local_servers_and_scheme_handlers_are_shown(tmp_path, iid, line):
    rows = static_rows(iid, ios_app(tmp_path / "a", swift=f"  func a() {{ {line} }}"))
    assert verdict(rows) is Status.REVIEW and any("Main.swift" in e for r in rows.values() for e in r["evidence"]), rows
    clean = static_rows(iid, ios_app(tmp_path / "b"))
    assert not any(r["status"] == "review" and "Main.swift" in " ".join(r["evidence"]) for r in clean.values()), clean


# ---------------------------------------------------------------------------- 사람이 확정하는 항목

@pytest.mark.parametrize("kind", ["android", "ios", "ios-binary"])
def test_no_manual_item_turns_ok_because_nothing_was_found(tmp_path, kind):
    """모두 읽히지만 아무 기능도 없는 앱에서 수동 항목이 양호가 되면, 사람이 볼 항목이 목록에서 사라진다."""
    target = app(tmp_path) if kind == "android" else ios_app(tmp_path, source=kind == "ios")
    ran, closed = 0, {}
    for iid in MANUAL:
        rows = static_rows(iid, target)
        ran += bool(rows)
        if verdict(rows) is Status.PASS:
            closed[iid] = [(r["check"], r["summary"]) for r in rows.values() if r["status"] == "pass"]
    assert ran > 15 and closed == {}
    control = {"android": "PLATFORM-05", "ios": "NETWORK-02", "ios-binary": "NETWORK-02"}[kind]        # 대조: 선언을 읽어 확정하는 항목은 같은 앱에서 양호
    assert control not in MANUAL and verdict(static_rows(control, target)) is Status.PASS


@pytest.mark.parametrize("iid", MANUAL)
def test_every_manual_item_ends_with_one_verdict_line(iid):
    """점검자가 무엇을 보면 취약·양호·해당없음인지 마지막 한 줄에서 찾는다. 다른 줄에 두 번째 판정 기준을 두지 않는다."""
    lines = [line.strip() for line in ITEMS[iid]["howto"].strip().splitlines()]
    assert lines[-1].startswith("[판정] ") and sum("[판정]" in line for line in lines) == 1, lines
    assert all(word in lines[-1] for word in ("취약", "양호", "해당없음")), lines[-1]
    assert not any(" 판정: " in line for line in lines), lines


def test_the_merged_checklist_carries_the_same_texts():
    merged = {it["id"]: it for it in yaml.safe_load((CHECKLISTS / "mobile_masvs_ko.yaml").read_text(encoding="utf-8"))["items"]}
    assert {i: merged[i]["howto"] for i in MANUAL} == {i: ITEMS[i]["howto"] for i in MANUAL}


# ---------------------------------------------------------------------------- 점검 방법의 사실 관계: 있어야 하는 문장과 없어져야 하는 문장

TEXTS = [
    ("CRYPTO-02", ["96비트보다 짧으면 취약", "96비트 이상 128비트 미만이면 확인필요", "NIST SP 800-38D"], ["128비트보다 짧으면"]),
    ("CRYPTO-10", ["HMAC-SHA256 60만 회", "HMAC-SHA512 22만 회", "HMAC-SHA1 140만 회", "메모리 19MiB·반복 2회·병렬 1", "N=131072·r=8·p=1"], ["60만 회 미만은 권고 미달"]),
    ("AUTH-04", ["앱 재시작·기기 시각 변경 뒤에도", "서버로 확인하는 PIN", "정책 강화를 권고로 기록", "횟수 제한이 없거나 초기화되면 취약"], ["앱 재시작·앱 데이터 삭제·기기 시각 변경"]),
    ("STORAGE-08", ["targetSdk 30 이하 앱과 debuggable 앱은 취약", "targetSdk 31 이상의 배포 빌드는 확인필요"], ["규칙이 없거나 debuggable 앱이면 취약"]),
    ("PLATFORM-05", ["시스템 알림은 exported=false 로도 받으므로"], ["시스템 알림만 받는 Receiver 는 권한으로 막으면"]),
    ("PLATFORM-16", ["방금 누른 글자가 잠깐 읽힐 수 있어"], ["(접근성 서비스에도 점으로 전달)"]),
    ("PLATFORM-13", ["전원·음량 버튼", "adb screencap 으로는 콜백이 불리지 않음", "비밀번호가 점으로 가려져도 아이디, 인증번호, 방금 누른 글자"], []),
    ("CODE-01", ["지원하는 OS 에서 위장 화면이 앱의 작업에 끼어들어도 취약"], []),
    ("NETWORK-02", ["CoreBluetooth", "CoreNFC", "MultipeerConnectivity", "MFMessageComposeViewController"], []),
    ("CRYPTO-13", ["보조 근거(검사 구현"], ["관측은 양호"]),
    *((iid, ["보조 근거(탐지 로직 존재"], ["관측은 양호"]) for iid in ("RESILIENCE-01", "RESILIENCE-02", "RESILIENCE-04", "RESILIENCE-18")),
]


@pytest.mark.parametrize("iid, present, absent", TEXTS, ids=[t[0] for t in TEXTS])
def test_the_howto_states_the_checked_facts(iid, present, absent):
    howto = ITEMS[iid]["howto"]
    assert [s for s in present if s not in howto] == [] and [s for s in absent if s in howto] == []
