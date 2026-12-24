"""대시보드 플로우 상세의 귀속 근거별 줄 (P13 F3 귀속 상향 근거의 표시).

`attributionEvidenceRows(attr)` 는 flows/attribution.py 의 근거 객체(socket_owner·wireguard·hook_match)를 `귀속` 절의 줄로 옮긴다.
라벨은 flows/model.py ATTRIBUTION_SOURCE_KO 와 같아야 하고(README·SPEC 이 같은 이름으로 안내), 값은 `<관찰 사실> → <판단>` 형식이다.
node 가 있으면 app.js 의 함수 원문을 그대로 실행해 줄 문자열을 확인한다.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

from test_web_static import fn_body  # noqa: E402

from xraygun.flows import model  # noqa: E402

JS = (ROOT / "xraygun" / "web" / "app.js").read_text(encoding="utf-8")
CONSTANTS = ("ATTRIBUTION_SOURCE_KO", "SOCKET_OWNER_MATCH_KO", "WIREGUARD_MATCH_KO", "HOOK_JOIN_KIND_KO")
POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|세요|십시오|해요)")
BAD_MARKS = re.compile(r"[!~！～〜]|->|=>|[←↔⇒]")


def js_object(name: str) -> dict[str, str]:
    """app.js 의 한 줄 상수 `const NAME = { key: '값', … };` → 사전."""
    m = re.search(rf"\n  const {name} = \{{(.*?)\}};\n", JS)
    assert m, f"{name} 없음"
    return dict(re.findall(r"(\w+): '((?:[^'\\]|\\.)*)'", m.group(1)))


def run_rows(attr: object) -> list[list[str]] | None:
    """app.js 의 attributionEvidenceRows() 와 상수 정의를 node 로 그대로 실행한 결과 (node 가 없으면 None)."""
    node = shutil.which("node")
    if node is None:
        return None
    consts = "\n".join(re.search(rf"\n  (const {name} = \{{.*?\}};)\n", JS).group(1) for name in CONSTANTS)
    body = fn_body(JS, "attributionEvidenceRows")
    program = f"{consts}\n{body}\nconsole.log(JSON.stringify(attributionEvidenceRows({json.dumps(attr, ensure_ascii=False)})));"
    out = subprocess.run([node, "-e", program], capture_output=True, text=True, encoding="utf-8", timeout=30, check=True)
    return json.loads(out.stdout)


def test_dashboard_source_labels_equal_the_flow_model_labels():
    assert js_object("ATTRIBUTION_SOURCE_KO") == model.ATTRIBUTION_SOURCE_KO
    assert set(js_object("SOCKET_OWNER_MATCH_KO")) == set(js_object("WIREGUARD_MATCH_KO")) == {"app", "shared", "other", "unknown"}
    assert js_object("HOOK_JOIN_KIND_KO") == {"url": "URL", "connect": "접속"}
    assert set(model.ATTRIBUTION_EVIDENCE_KEYS) == {"socket_owner", "wireguard", "hook_match"}
    body = fn_body(JS, "attributionEvidenceRows")
    for key in model.ATTRIBUTION_EVIDENCE_KEYS:
        assert f"a.{key}" in body, key


def test_flow_detail_attribution_section_lists_the_evidence_rows_after_the_methods():
    detail = fn_body(JS, "renderFlowDetail")
    section = detail[detail.index("el('h4', null, '귀속')"):detail.index("el('h4', null, '토큰(JWT)')")]
    assert section.index("['근거'") < section.index("...attributionEvidenceRows(attr)") < section.index("['전면 앱'")


def test_new_strings_follow_the_writing_rules():
    texts = [v for name in CONSTANTS for v in js_object(name).values()]
    body = fn_body(JS, "attributionEvidenceRows")
    texts += re.findall(r"'([^'\n]*)'", body) + re.findall(r"`([^`]*)`", body)
    korean = [t for t in texts if re.search(r"[가-힣]", t)]
    assert korean and not [t for t in korean if POLITE.search(t) or BAD_MARKS.search(t)]
    assert "innerHTML" not in body


SOCKET_APP = {"uid": 10123, "packages": ["com.example.demoapp"], "local": "192.168.0.23:40562", "remote": "192.168.0.10:8080",
              "state": "ESTABLISHED", "match": "app", "ts": 1763460000.0}


def test_rows_render_each_evidence_object_with_its_judgement():
    rows = run_rows({"level": "exact", "score": 1.0, "methods": ["session", "uid:com.example.demoapp", "hook_connect"],
                     "socket_owner": SOCKET_APP,
                     "hook_match": {"script": "network_apis_android", "event": "hk-20261118-170102-4242:17", "api": "java.net.Socket.connect",
                                    "kind": "connect", "target": "api.demo.test:443", "delta_ms": -120}})
    if rows is None:
        pytest.skip("node 없음")
    assert rows == [
        ["소켓 소유자 UID", "uid 10123 (com.example.demoapp) · 로컬 192.168.0.23:40562 · 원격 192.168.0.10:8080 · ESTABLISHED → 대상 앱 연결"],
        ["후킹 접속 조인", ("network_apis_android 접속 api.demo.test:443 (java.net.Socket.connect, 이벤트 hk-20261118-170102-4242:17, 시각 차 -120 ms)"
                     " → 호스트·시각 일치 (연결 단위 증명 아님)")],
    ]


def test_contradicting_connection_evidence_marks_the_hook_join_as_evidence_only():
    other = dict(SOCKET_APP, uid=10124, packages=["com.example.other"], match="other")
    rows = run_rows({"socket_owner": other, "wireguard": {"peer": "10.0.0.1", "apps": ["com.example.other"], "match": "other", "mode": "wireguard"},
                     "hook_match": {"script": "network_apis_ios", "event": "7", "api": "-[NSURLSession dataTaskWithRequest:]", "kind": "url",
                                    "target": "api.demo.test:443", "delta_ms": 250}})
    if rows is None:
        pytest.skip("node 없음")
    assert [r[0] for r in rows] == ["소켓 소유자 UID", "WireGuard 앱별 터널", "후킹 접속 조인"]
    assert rows[0][1].endswith("→ 대상 앱 외 연결, 근거만 기록")
    assert rows[1][1] == "피어 10.0.0.1 · 포함 앱 com.example.other → 대상 앱 미포함, 근거만 기록"
    assert "시각 차 +250 ms" in rows[2][1] and rows[2][1].endswith("→ 연결 단위 근거와 불일치, 근거만 기록")
    assert run_rows({"wireguard": {"peer": "10.0.0.1", "apps": ["com.example.demoapp", "com.example.other"], "match": "shared"}}) == [
        ["WireGuard 앱별 터널", "피어 10.0.0.1 · 포함 앱 com.example.demoapp, com.example.other → 대상 앱 외 앱 포함, 근거만 기록"]]


def test_wireguard_declaration_contradicted_by_the_socket_owner_is_shown_as_evidence_only():
    """FIX-flows R2 (P13 최종 수정): 대상 앱 단독 WireGuard 선언이어도 측정한 소켓 소유자가 다른 앱·미확인 UID 면 서비스는 선언 상향을 적용하지 않으므로
    (WG_CONTRADICTED_LOG) 근거 줄도 '대상 앱 단독 터널' 대신 불일치·근거만으로 표시한다. 소유자가 대상 앱·공유 UID 면 선언 판단 그대로."""
    wg = {"peer": "10.0.0.1", "apps": ["com.example.demoapp"], "match": "app", "mode": "wireguard"}
    for match in ("other", "unknown"):
        rows = run_rows({"socket_owner": dict(SOCKET_APP, uid=10124, packages=["com.example.other"], match=match), "wireguard": wg})
        if rows is None:
            pytest.skip("node 없음")
        assert rows[1] == ["WireGuard 앱별 터널", "피어 10.0.0.1 · 포함 앱 com.example.demoapp → 소켓 소유자와 불일치, 근거만 기록"], match
    for owner in (SOCKET_APP, dict(SOCKET_APP, match="shared"), None):
        attr = {"wireguard": wg} if owner is None else {"socket_owner": owner, "wireguard": wg}
        assert run_rows(attr)[-1] == ["WireGuard 앱별 터널", "피어 10.0.0.1 · 포함 앱 com.example.demoapp → 대상 앱 단독 터널"]


def test_flows_without_evidence_objects_keep_the_previous_detail_rows():
    for attr in ({"level": "probable", "score": 0.6, "methods": ["session", "listener"]}, {}, None, [],
                 {"socket_owner": None, "wireguard": "x", "hook_match": []}):
        rows = run_rows(attr)
        if rows is None:
            pytest.skip("node 없음")
        assert rows == [], attr
    rows = run_rows({"socket_owner": {"uid": 10200, "packages": [], "match": "unknown"}})
    assert rows == [["소켓 소유자 UID", "uid 10200 (패키지 미상) · 로컬 - · 원격 - → 패키지 미확인 UID, 근거만 기록"]]


def test_socket_owner_reason_for_sdk_sandbox_and_isolated_uids_is_shown_before_the_judgement():
    """P14-5(a): SDK 샌드박스 uid(소유 앱 uid 로 판정)·격리 프로세스 uid(판별 불가)의 사유(socket_owner.reason)를 판단 앞에 표시."""
    from xraygun.flows.attribution import ISOLATED_REASON, SDK_SANDBOX_REASON

    sandbox = dict(SOCKET_APP, uid=20123, owner_uid=10123, reason=SDK_SANDBOX_REASON.format(owner=10123))
    isolated = dict(SOCKET_APP, uid=99012, packages=[], match="unknown", reason=ISOLATED_REASON)
    rows = run_rows({"socket_owner": sandbox})
    if rows is None:
        pytest.skip("node 없음")
    assert rows == [["소켓 소유자 UID", "uid 20123 (com.example.demoapp) · 로컬 192.168.0.23:40562 · 원격 192.168.0.10:8080 · ESTABLISHED"
                     " · SDK 샌드박스 프로세스 (소유 앱 uid 10123) → 대상 앱 연결"]]
    assert run_rows({"socket_owner": isolated}) == [["소켓 소유자 UID", "uid 99012 (패키지 미상) · 로컬 192.168.0.23:40562 · 원격 192.168.0.10:8080"
                                                    f" · ESTABLISHED · {ISOLATED_REASON} → 패키지 미확인 UID, 근거만 기록"]]
    assert not POLITE.search(SDK_SANDBOX_REASON + ISOLATED_REASON) and not BAD_MARKS.search(SDK_SANDBOX_REASON + ISOLATED_REASON)
