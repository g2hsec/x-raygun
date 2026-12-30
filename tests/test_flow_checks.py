"""flow.* 플러그인 테스트 (DESIGN §9.2 tests/test_flow_checks.py): FakeFlowService·FakeHooksService 위에서 전처리(skip·0건 review),
cleartext·tls·pinning(3열 × A/B/C/D, 혼재·미확인·우회·tweaks·제3자·1차 미지정·사다리 시나리오·파생)·sensitive·session·hosts·update
규칙, 문구 규칙, 등록·기기 플러그인 여부, DemoTraffic 통합 결과."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import asyncio
import json
import re
import time

import pytest

from xraygun.checks import flow as F
from xraygun.checks.base import REGISTRY, CheckContext, get_check, is_device_check
from xraygun.models import CheckItem, CheckSpec, Target
from tests.fakes import FakeFlowService, FakeHooksService, make_body, make_flow, make_script, make_session

EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿⭐⭕‼⁉™ℹ↔-↪⌚-⏿▪-◾]")
POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|세요|십시오)")
NOW = time.time()
FAIL_MSG = "The client does not trust the proxy's certificate for {h}:443 (OpenSSL Error([('SSL routines', '', 'ssl/tls alert unknown ca')]))"


def assert_wording(result) -> None:
    text = result.summary + "\n" + "\n".join(result.evidence)
    assert not EMOJI.search(text) and not POLITE.search(text), text
    assert "!" not in result.summary and "~" not in result.summary and "->" not in text and "=>" not in text, text
    if result.status in ("pass", "fail", "review"):
        assert "→" in result.summary, result.summary


def run(name: str, item: str, svc, params: dict | None = None, *, hooks=None, platform: str = "android", state: dict | None = None):
    params = dict(params or {})
    ctx = CheckContext(target=Target(platform=platform, package="com.example.demoapp"), item=CheckItem(id=item, group="G", title="t",
                       checks=[CheckSpec(name=name, params=params)]), state=state if state is not None else {}, traffic=svc, hooks=hooks)
    result = get_check(name).fn(ctx, params)
    assert_wording(result)
    return result


def _iso_local(ts: float) -> str:
    raw = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ts))
    return raw[:-2] + ":" + raw[-2:]


def sess(sid: str, trust: str = "unknown", *, ended: bool = False, age: float = 600.0, **kw):
    # 호출 시각 기준: 수집(모듈 NOW) 후 오래 지나 실행돼도 활성 세션 경과 시간(flow.update 의 time.time() - started)이 age 와 같다
    base = time.time()
    started = _iso_local(base - age)
    end = _iso_local(base - age + 300) if ended else None
    return make_session(id=sid, ca_trust=trust, started=started, ended=end, ended_reason="operator" if ended else None, **kw)


def tls_failed(host: str, session: str, *, msg: str | None = None, ts: float = NOW, **kw):
    return make_flow(kind="tls_failed", host=host, session=session, error={"msg": msg or FAIL_MSG.format(h=host), "ts": ts}, ts=ts, **kw)


ALL = ("flow.cleartext", "flow.tls", "flow.pinning", "flow.sensitive", "flow.session", "flow.hosts", "flow.update")
ITEM_FOR = {"flow.cleartext": "NETWORK-03", "flow.tls": "NETWORK-03", "flow.pinning": "NETWORK-06", "flow.sensitive": "PRIVACY-09",
            "flow.session": "AUTH-02", "flow.hosts": "PRIVACY-07", "flow.update": "CODE-04"}


# --- 등록·전처리 ---------------------------------------------------------------------------

def test_registry_platforms_and_not_device_checks():
    for name in ALL:
        assert REGISTRY[name].platforms == ("android", "ios")
    assert is_device_check("flow.cleartext") is False and is_device_check("flow.pinning") is False


@pytest.mark.parametrize("name", ALL)
def test_preamble_skips_without_service_or_before_first_flow(name):
    disabled = run(name, ITEM_FOR[name], None)
    assert disabled.status == "skip" and disabled.summary == "트래픽 수집 비활성(traffic.enabled: false) → 트래픽 점검 미수행"
    waiting = run(name, ITEM_FOR[name], FakeFlowService())
    assert waiting.status == "skip" and waiting.summary == "트래픽 수집 대기 중 → 플로우 수신 후 재평가"
    off = FakeFlowService(enabled=False)
    assert run(name, ITEM_FOR[name], off).status == "skip"


@pytest.mark.parametrize("name", [n for n in ALL if n not in ("flow.pinning", "flow.tls")])
def test_review_when_selected_session_has_no_attributed_flows(name):
    svc = FakeFlowService(sessions=[sess("cap-demo")])
    result = run(name, ITEM_FOR[name], svc)
    assert result.status == "review" and result.summary.startswith("세션 cap-demo 귀속 플로우 0건 → 기기 프록시 설정(xraygun proxy status)")
    low = FakeFlowService(flows=[make_flow(attribution="weak")], sessions=[sess("cap-demo")])
    low_result = run(name, ITEM_FOR[name], low)
    assert low_result.status == "review" and "(귀속 불확실 1건 제외)" in low_result.summary


def test_session_param_selectors():
    svc = FakeFlowService(flows=[make_flow(scheme="http", session=None, attribution="probable"), make_flow(session="cap-b")],
                          sessions=[sess("cap-b", ended=True)], received_any=True)
    unknown = run("flow.cleartext", "NETWORK-03", svc, {"session": "cap-nope"})
    assert unknown.status == "review" and unknown.summary == "알 수 없는 캡처 세션: cap-nope → xraygun flows session status 로 세션 id 확인"
    assert run("flow.cleartext", "NETWORK-03", svc, {"session": "unsessioned"}).status == "fail"
    assert run("flow.cleartext", "NETWORK-03", svc, {"session": "latest"}).status == "pass"
    all_result = run("flow.cleartext", "NETWORK-03", svc, {"session": "all"})
    assert all_result.status == "fail" and all_result.data["session"] is None
    current = run("flow.cleartext", "NETWORK-03", svc)
    assert current.status == "pass" and current.data["session"] == "cap-b"          # 활성 없음 → 가장 최근 종료 세션


# --- flow.cleartext -------------------------------------------------------------------------

def test_cleartext_fail_counts_kinds_and_data():
    flows = [make_flow(scheme="http", host="cdn.demo.test", path="/c.json"), make_flow(kind="websocket", scheme="ws", host="chat.demo.test", tags=["ws_cleartext"]),
             make_flow(kind="tcp", scheme="http", host="telemetry.demo.test", status=None), make_flow()]
    svc = FakeFlowService(flows=flows, sessions=[sess("cap-demo")])
    result = run("flow.cleartext", "NETWORK-03", svc)
    assert result.status == "fail"
    assert result.summary == ("앱 귀속 평문 트래픽 3건(http:// 1건, ws:// 1건, 비TLS TCP 1건; 호스트 cdn.demo.test, chat.demo.test, telemetry.demo.test) → "
                              "동일 네트워크 공격자가 요청·응답 도청·변조")
    assert set(result.data) == {"session", "flows", "counts", "flow_ids", "hosts", "files"}
    assert result.data["session"] == "cap-demo" and result.data["flows"] == 4 and result.data["files"] == ["flows/flows.jsonl"]
    assert result.data["counts"]["tls"] == 1 and len(result.data["flow_ids"]) == 3
    assert result.evidence[-1] == "증적 파일: flows/flows.jsonl" and any("신규" in line for line in result.evidence)
    assert re.search(r"\[\d\d:\d\d:\d\d\] 신규 HTTP GET http://cdn\.demo\.test:80/c\.json → 200 \| cleartext \(귀속=높음, 출처=mitmproxy, 세션=cap-demo\)",
                     "\n".join(result.evidence))
    no_ws_tcp = run("flow.cleartext", "NETWORK-03", svc, {"include_websocket": False, "include_non_http": False})
    assert no_ws_tcp.summary.startswith("앱 귀속 평문 트래픽 1건(http:// 1건, ws:// 0건, 비TLS TCP 0건")
    evidence_row = run("flow.cleartext", "NETWORK-01", svc, {"evidence_only": True})
    assert evidence_row.status == "review" and evidence_row.summary == result.summary
    state: dict = {}
    run("flow.cleartext", "NETWORK-03", svc, state=state)
    again = run("flow.cleartext", "NETWORK-03", svc, state=state)
    assert not any("신규" in line for line in again.evidence) and json.dumps(state)


def test_cleartext_allowed_low_attribution_and_pass():
    svc = FakeFlowService(flows=[make_flow(scheme="http", host="captive.demo.test"), make_flow()], sessions=[sess("cap-demo")])
    allowed = run("flow.cleartext", "NETWORK-03", svc, {"allow_hosts_cleartext": ["captive.demo.test"]})
    assert allowed.status == "review" and allowed.summary == "허용 목록 호스트 평문 1건 → 캡티브 포털·OCSP 등 용도 확인"
    low = FakeFlowService(flows=[make_flow(scheme="http", host="x.other.test", attribution="weak"), make_flow()], sessions=[sess("cap-demo")])
    low_result = run("flow.cleartext", "NETWORK-03", low)
    assert low_result.status == "review" and low_result.summary == "평문 플로우 1건 관측, 귀속 신뢰도 낮음 → OS·타 앱 트래픽 가능성, 호스트별 수동 확인"
    clean = run("flow.cleartext", "NETWORK-03", FakeFlowService(flows=[make_flow(), make_flow(path="/b")], sessions=[sess("cap-demo")]), {"min_flows": 2})
    assert clean.status == "pass" and clean.summary == "앱 귀속 플로우 2건 전부 TLS → 평문 전송 없음"


def test_cleartext_excludes_pki_distribution_requests():
    """SEM-15: OCSP·CRL 요청은 설계상 평문 (응답 서명 검증) → 호스트 관례(ocsp*/crl*, CA 배포 호스트)·Content-Type·.crl 경로로 판정에서 빼고
    증적 줄로만 남긴다 (host_class 가 unknown 으로 기록된 플로우도 같은 기준)."""
    ocsp_host = make_flow(scheme="http", host="ocsp.pki.goog", host_class="unknown", path="/gts1c3/MFEwTzBNMEswSTAJBgUrDgMCGgUABBQ")
    crl_path = make_flow(scheme="http", host="crl3.digicert.com", host_class="unknown", path="/DigiCertGlobalRootG2.crl")
    by_type = make_flow(scheme="http", host="status.example-ca.test", host_class="unknown", method="POST", path="/",
                        response={"status": 200, "headers": [["content-type", "application/ocsp-response"]], "body": make_body(content_type="application/ocsp-response")})
    tls = make_flow()
    svc = FakeFlowService(flows=[ocsp_host, crl_path, by_type, tls], sessions=[sess("cap-demo")])
    result = run("flow.cleartext", "NETWORK-03", svc, {"min_flows": 1})
    assert result.status == "pass" and result.summary == "앱 귀속 플로우 1건 전부 TLS → 평문 전송 없음"       # 평문인 PKI 3건은 TLS 로 세지 않는다
    assert result.data["counts"]["pki"] == 3 and result.data["counts"]["cleartext"] == 0
    assert any(line.startswith("PKI 배포 평문 요청 3건 판정 제외 (OCSP·CRL·인증서 배포: 설계상 HTTP, 응답은 서명 검증; 호스트 crl3.digicert.com, "
                               "ocsp.pki.goog, status.example-ca.test)") for line in result.evidence)
    assert any("http://ocsp.pki.goog:80/" in line for line in result.evidence)
    real = make_flow(scheme="http", host="cdn.demo.test", path="/c.json")
    mixed = run("flow.cleartext", "NETWORK-03", FakeFlowService(flows=[ocsp_host, real], sessions=[sess("cap-demo")]))
    assert mixed.status == "fail" and mixed.summary.startswith("앱 귀속 평문 트래픽 1건(http:// 1건, ws:// 0건, 비TLS TCP 0건; 호스트 cdn.demo.test)")
    assert F._is_pki_flow(crl_path) and F._is_pki_flow(by_type) and not F._is_pki_flow(real) and not F._is_pki_flow(tls)


# --- flow.tls -------------------------------------------------------------------------------

def tls_ok(host: str, session: str, version: str, cipher: str = "TLS_AES_128_GCM_SHA256", server_version: str = "TLSv1.3"):
    return make_flow(kind="tls_ok", host=host, session=session, client={"ip": "127.0.0.1", "tls": True, "tls_version": version, "cipher": cipher,
                     "sni": host, "alpn": "http/1.1"}, server={"host": host, "port": 443, "tls_version": server_version}, tags=[])


def test_tls_uses_the_lowered_session_even_after_it_ended():
    svc = FakeFlowService(flows=[tls_ok("legacy.demo.test", "cap-floor", "TLSv1"), tls_ok("api.demo.test", "cap-now", "TLSv1.3", server_version="TLSv1.1")],
                          sessions=[sess("cap-floor", "system", ended=True, tls_floor_lowered=True), sess("cap-now", "system")], active="cap-now")
    result = run("flow.tls", "NETWORK-03", svc)
    assert result.status == "fail" and result.data["session"] == "cap-floor"
    assert result.summary == ("클라이언트 구간 TLSv1.0/1.1 협상 1건(호스트 legacy.demo.test; 프록시 최소 버전 하향 상태, 세션 cap-floor) → "
                              "다운그레이드·복호화 공격 노출")
    assert "서버 구간 TLS TLSv1.1 협상 1건 → 백엔드 설정 취약, 앱 판정과 분리" in result.evidence


def test_tls_not_lowered_weak_ciphers_pass_and_strict_minimum():
    not_lowered = FakeFlowService(flows=[tls_ok("api.demo.test", "cap-a", "TLSv1.3")], sessions=[sess("cap-a")])
    review = run("flow.tls", "NETWORK-03", not_lowered)
    assert review.status == "review" and review.summary == F.TLS_NOT_LOWERED
    observed = FakeFlowService(flows=[tls_ok("old.demo.test", "cap-a", "TLSv1.1")], sessions=[sess("cap-a")])
    seen = run("flow.tls", "NETWORK-03", observed)
    assert seen.status == "fail" and "프록시 최소 버전 미하향 상태에서도" in seen.summary
    lowered = [sess("cap-l", "system", tls_floor_lowered=True)]
    weak = run("flow.tls", "NETWORK-03", FakeFlowService(flows=[tls_ok("api.demo.test", "cap-l", "TLSv1.2", "ECDHE-RSA-DES-CBC3-SHA")], sessions=lowered))
    assert weak.status == "review" and weak.summary == "취약 암호군 협상 1건 (ECDHE-RSA-DES-CBC3-SHA) → 레거시 암호군 허용"
    ok = run("flow.tls", "NETWORK-03", FakeFlowService(flows=[tls_ok("api.demo.test", "cap-l", "TLSv1.2")], sessions=lowered))
    assert ok.status == "pass" and ok.data["support_only"] is True                  # 수락 여부는 최대 버전 제한 시험이 정한다
    assert ok.summary == ("프록시 최소 버전 하향 상태에서 협상 1건 전부 TLS1.2 이상 → 취약 버전 사용 미관측, 앱의 TLS1.0/1.1 수락 여부는 프록시 최대 버전 제한"
                          "(mitmdump --set tls_version_client_max=TLS1_1) 시험으로 확정 (세션 cap-l)")
    strict = run("flow.tls", "NETWORK-03", FakeFlowService(flows=[tls_ok("api.demo.test", "cap-l", "TLSv1.2")], sessions=lowered),
                 {"min_version": "TLSv1.3"})
    assert strict.status == "fail" and "클라이언트 구간 TLSv1.2 협상 1건" in strict.summary
    no_info = run("flow.tls", "NETWORK-03", FakeFlowService(flows=[make_flow(session="cap-l", client={"ip": "127.0.0.1"})], sessions=lowered))
    assert no_info.status == "review" and no_info.summary.startswith("TLS 협상 정보 0건(세션 cap-l)")
    bad = run("flow.tls", "NETWORK-03", not_lowered, {"min_version": "TLSv1.1"})
    assert bad.status == "error"
    explicit = run("flow.tls", "NETWORK-03", not_lowered, {"session": "cap-a", "require_lowered": True})
    assert explicit.status == "review" and explicit.data["session"] == "cap-a"
    current = run("flow.tls", "NETWORK-03", not_lowered, {"require_lowered": False})
    assert current.status == "review" and current.summary == F.TLS_NOT_LOWERED


# --- flow.pinning ----------------------------------------------------------------------------

def pin_svc(column: str, obs: str, *, host: str = "api.demo.test", extra_flows=(), **kw) -> FakeFlowService:
    sid = f"cap-{column}"
    flows = list(extra_flows)
    if obs in ("A", "C"):
        flows.append(make_flow(host=host, session=sid, ca_trust=column))
    if obs in ("B", "C"):
        flows.append(tls_failed(host, sid))
    if obs == "D" or (obs == "B" and column == "system"):          # system 열의 B: 프록시 CA 가 신뢰된다는 대조군(다른 호스트 복호화)
        flows.append(make_flow(host="graph.facebook.com", session=sid, host_class="third_party_sdk"))
    return FakeFlowService(flows=flows, sessions=[sess(sid, column)], **kw)


EXPECTED = {
    # (item, column, obs): status — 항목 자신의 단계 세션
    ("NETWORK-04", "none", "A"): "fail", ("NETWORK-04", "none", "B"): "pass", ("NETWORK-04", "none", "C"): "review", ("NETWORK-04", "none", "D"): "review",
    ("NETWORK-05", "user", "A"): "fail", ("NETWORK-05", "user", "B"): "pass", ("NETWORK-05", "user", "C"): "review", ("NETWORK-05", "user", "D"): "review",
    ("NETWORK-06", "system", "A"): "fail", ("NETWORK-06", "system", "B"): "pass", ("NETWORK-06", "system", "C"): "review",
    ("NETWORK-06", "system", "D"): "review",
}


@pytest.mark.parametrize("item,column,obs", sorted(EXPECTED))
def test_pinning_matrix_own_column(item, column, obs):
    result = run("flow.pinning", item, pin_svc(column, obs))
    assert result.status == EXPECTED[(item, column, obs)], result.summary
    assert result.summary.endswith(f"(세션 cap-{column})") and result.data["session"] == f"cap-{column}"
    host_key = "*.demo.test" if obs == "D" else "api.demo.test"                 # 미관측 1차 도메인은 패턴으로 남는다
    assert result.data["pinning_by_session"][f"cap-{column}"][host_key] in ("fail", "pass", "review")
    if obs == "A":
        assert result.summary.startswith(F.PIN_A[column].split("{")[0])
    if obs == "C":
        assert "api.demo.test 복호화 1건·실패 1건 혼재 → 경로별 피닝 적용 범위 확인" in result.summary
    if obs == "D":
        assert "QUIC/HTTP3 또는 비프록시 스택 사용 가능" in result.summary


@pytest.mark.parametrize("item,column,obs,status,fragment", [
    ("NETWORK-05", "none", "A", "fail", "상위 결함에 의한 파생 (NETWORK-05 에도 성립)"),
    ("NETWORK-06", "none", "A", "fail", "상위 결함에 의한 파생 (NETWORK-06 에도 성립)"),
    ("NETWORK-06", "user", "A", "fail", "ca_trust=사용자 저장소 세션 cap-user"),
    ("NETWORK-05", "none", "B", "review", "ca_trust=사용자 저장소 캡처 세션 없음 → xraygun flows session start --ca-trust user 후 앱 기능 수행"),
    ("NETWORK-06", "user", "B", "review", "ca_trust=시스템 저장소 캡처 세션 없음 → xraygun flows session start --ca-trust system"),
    ("NETWORK-04", "system", "A", "review", "ca_trust=미설치 캡처 세션 없음 → xraygun flows session start --ca-trust none"),
])
def test_pinning_derived_outcomes_and_missing_phase(item, column, obs, status, fragment):
    result = run("flow.pinning", item, pin_svc(column, obs))
    assert result.status == status and fragment in result.summary, result.summary


@pytest.mark.parametrize("item,trust,obs,status,fragment", [
    ("NETWORK-06", "user", "A", "fail", "(상위 결함에 의한 파생)"),
    ("NETWORK-06", "user", "B", "review", "피닝 여부 미확정 → ca_trust=system 상태에서 재점검"),
    ("NETWORK-05", "none", "B", "review", "NETWORK-05 판정 근거 아님 → ca_trust=user 상태에서 재점검"),
    ("NETWORK-06", "none", "B", "review", "NETWORK-06 판정 근거 아님 → ca_trust=system 상태에서 재점검"),
])
def test_pinning_explicit_ca_trust_param_columns(item, trust, obs, status, fragment):
    result = run("flow.pinning", item, pin_svc(trust, obs), {"ca_trust": trust})
    assert result.status == status and fragment in result.summary, result.summary


def test_pinning_wrong_column_for_explicit_session_and_wrong_item():
    svc = pin_svc("system", "A")
    wrong = run("flow.pinning", "NETWORK-04", svc, {"session": "cap-system"})
    assert wrong.status == "review" and wrong.summary.startswith("세션 cap-system 의 ca_trust=시스템 저장소 는 NETWORK-04 판정 열 아님")
    other = run("flow.pinning", "AUTH-02", svc)
    assert other.status == "error" and other.summary == "flow.pinning 은 NETWORK-04/05/06 전용 → 체크리스트 스펙 확인"
    assert run("flow.pinning", "NETWORK-06", svc, {"ca_trust": "maybe"}).status == "error"
    missing = run("flow.pinning", "NETWORK-06", svc, {"session": "cap-zzz"})
    assert missing.status == "review" and "알 수 없는 캡처 세션: cap-zzz" in missing.summary


def test_pinning_mixed_hosts_ambiguous_failures_and_custom_patterns():
    svc = FakeFlowService(flows=[make_flow(host="api.demo.test", session="cap-s"), tls_failed("pinned.demo.test", "cap-s"),
                                 tls_failed("flutter.demo.test", "cap-s", msg="connection closed early")], sessions=[sess("cap-s", "system")])
    result = run("flow.pinning", "NETWORK-06", svc)
    assert result.status == "fail" and result.data["counts"]["by_host"] == {"api.demo.test": "fail", "pinned.demo.test": "pass",
                                                                            "flutter.demo.test": "review"}
    lines = "\n".join(result.evidence)
    assert "[호스트] pinned.demo.test 복호화 0건 · 핸드셰이크 실패 1건" in lines and "connection closed early 1건" in lines
    only_ambiguous = FakeFlowService(flows=[tls_failed("flutter.demo.test", "cap-s", msg="connection closed early")], sessions=[sess("cap-s", "system")])
    amb = run("flow.pinning", "NETWORK-06", only_ambiguous)
    assert amb.status == "review" and "비프록시 스택(Flutter/Cronet) 여부 확인 (MASTG-TECH-0109/0110)" in amb.summary
    custom = FakeFlowService(flows=[tls_failed("pinned.demo.test", "cap-s", msg="peer rejected certificate chain")], sessions=[sess("cap-s", "system")])
    assert run("flow.pinning", "NETWORK-06", custom).status == "review"
    custom.add_flow(host="graph.facebook.com", session="cap-s", host_class="third_party_sdk")           # 대조군: 같은 세션의 복호화 플로우
    assert run("flow.pinning", "NETWORK-06", custom, {"pin_failure_patterns": ["rejected certificate"]}).status == "pass"
    assert run("flow.pinning", "NETWORK-06", custom, {"pin_failure_patterns": ["(unclosed"]}).status == "error"


def test_pinning_unknown_trust_and_require_known():
    svc = FakeFlowService(flows=[make_flow(session="cap-u")], sessions=[sess("cap-u", "unknown")])
    result = run("flow.pinning", "NETWORK-06", svc)
    unknown = "CA 신뢰 상태 미확인(unknown) → xraygun flows session update --ca-trust auto 실행"
    assert result.status == "review" and result.summary.startswith(unknown)
    explicit = run("flow.pinning", "NETWORK-06", svc, {"session": "cap-u"})
    assert explicit.status == "review" and explicit.summary.startswith(unknown)
    relaxed = run("flow.pinning", "NETWORK-06", svc, {"require_ca_trust_known": False})
    assert relaxed.status == "fail" and any("require_ca_trust_known: false" in line for line in relaxed.evidence)


def test_pinning_suspended_by_active_technique_scripts():
    svc = pin_svc("system", "A")
    hooks = FakeHooksService(bypass_active=["bypass_pinning_android"])
    result = run("flow.pinning", "NETWORK-06", svc, hooks=hooks)
    assert result.status == "review" and result.summary == "피닝 우회 스크립트 bypass_pinning_android 적용 중 → 판정 보류, 해제 후 재평가 (세션 cap-system)"
    custom = FakeHooksService(scripts=[make_script(name="my_trick", mode="technique", items=["NETWORK-06"])], bypass_active=["my_trick"])
    assert run("flow.pinning", "NETWORK-04", svc, hooks=custom).status == "review"
    unrelated = FakeHooksService(bypass_active=["root_bypass_android"])
    assert run("flow.pinning", "NETWORK-06", svc, hooks=unrelated).status == "fail"
    assert F._bypass_match("Frida-Multiple-UNPINNING", {}) and F._bypass_match("ssl_kill", {}) and not F._bypass_match("x", {"x": ["AUTH-02"]})


def test_pinning_excludes_flows_captured_during_bypass_and_tweaked_sessions():
    during = FakeFlowService(flows=[make_flow(session="cap-system", bypass_active=["bypass_pinning_android"])], sessions=[sess("cap-system", "system")])
    result = run("flow.pinning", "NETWORK-06", during)
    assert result.status == "review" and "피닝 우회 스크립트 적용 중 수집 → 판정 보류" in result.summary
    assert result.data["counts"]["excluded_bypass"] == 1
    tweaked = FakeFlowService(flows=[make_flow(session="cap-t")], sessions=[sess("cap-t", "system", tweaks=["ssl-kill-switch"])])
    tw = run("flow.pinning", "NETWORK-06", tweaked)
    assert tw.status == "review" and tw.summary == "기기 전역 신뢰 변경(ssl-kill-switch) 세션만 존재 → 변경 해제 후 재캡처 (세션 cap-t)"
    assert tw.data["pinning_by_session"] == {}


def test_pinning_third_party_handling_and_no_first_party():
    svc = FakeFlowService(flows=[make_flow(host="graph.facebook.com", session="cap-s", host_class="third_party_sdk"), tls_failed("api.demo.test", "cap-s")],
                          sessions=[sess("cap-s", "system")])
    ignored = run("flow.pinning", "NETWORK-06", svc)
    assert ignored.status == "pass" and "제3자 호스트 1개 판정 제외" in ignored.evidence
    evidence = run("flow.pinning", "NETWORK-06", svc, {"treat_third_party": "evidence"})
    assert any(line.startswith("제3자 호스트 1개 판정 제외(MASTG-TEST-0244 범위): graph.facebook.com") for line in evidence.evidence)
    none_fp = FakeFlowService(flows=[make_flow(host="x.unknown.test", host_class="unknown", session="cap-s")], sessions=[sess("cap-s", "system")])
    none_fp.first_party = []                       # 생성자는 빈 목록을 기본값(*.demo.test)으로 바꾸므로 직접 비운다
    assert none_fp.first_party_hosts() == ([], "none")
    result = run("flow.pinning", "NETWORK-06", none_fp)
    assert result.status == "review" and result.summary == "1차 도메인 미지정 → traffic.first_party_hosts 또는 target.api_hosts 설정 필요 (세션 cap-s)"
    explicit_host = FakeFlowService(flows=[make_flow(host="graph.facebook.com", session="cap-s", host_class="third_party_sdk")],
                                    sessions=[sess("cap-s", "system")], first_party=["api.demo.test"])
    unseen = run("flow.pinning", "NETWORK-06", explicit_host)
    assert unseen.status == "review" and "1차 도메인 api.demo.test 미관측, 다른 호스트 플로우 1건" in unseen.summary
    unreachable = FakeFlowService(flows=[make_flow(host="graph.facebook.com", session="cap-s", host_class="third_party_sdk")],
                                  sessions=[sess("cap-s", "system", proxy_reachable=False)], first_party=["api.demo.test"])
    assert "proxy_reachable=false" in run("flow.pinning", "NETWORK-06", unreachable).summary
    low = FakeFlowService(flows=[make_flow(session="cap-s", attribution="weak"), make_flow(host="graph.facebook.com", session="cap-s",
                          host_class="third_party_sdk")], sessions=[sess("cap-s", "system")])
    assert "귀속 신뢰도 낮음 → 세션 재캡처" in run("flow.pinning", "NETWORK-06", low).summary
    non_http = FakeFlowService(flows=[tls_ok("legacy.demo.test", "cap-s", "TLSv1.3")], sessions=[sess("cap-s", "system")])
    assert "TLS 협상·비HTTP 플로우 1건" in run("flow.pinning", "NETWORK-06", non_http).summary


def test_pinning_ladder_scenario_keeps_each_phase_verdict():
    """CA 미설치 → 사용자 저장소 → 시스템 저장소 세 세션을 차례로 캡처하고 시스템 세션이 활성인 상태에서 평가한다."""
    flows = [tls_failed("api.demo.test", "cap-20261113-090000", ts=NOW - 900),
             tls_failed("api.demo.test", "cap-20261113-091000", ts=NOW - 500),
             make_flow(host="api.demo.test", session="cap-20261113-092000", ts=NOW - 100)]
    sessions = [sess("cap-20261113-090000", "none", ended=True, age=1000),
                sess("cap-20261113-091000", "user", ended=True, age=600, ca_hash="0a1b2c3d"),       # ca check 로 사용자 저장소 설치 확인
                sess("cap-20261113-092000", "system", age=200)]
    svc = FakeFlowService(flows=flows, sessions=sessions, active="cap-20261113-092000")
    n04 = run("flow.pinning", "NETWORK-04", svc, {"min_flows": 1})
    n05 = run("flow.pinning", "NETWORK-05", svc, {"min_flows": 1})
    n06 = run("flow.pinning", "NETWORK-06", svc, {"min_flows": 1})
    assert (n04.status, n05.status, n06.status) == ("pass", "pass", "fail")
    assert n04.summary == "미신뢰 CA 상태에서 api.demo.test 핸드셰이크 실패 1건 → 인증서 검증 정상 (세션 cap-20261113-090000)"
    assert n05.summary == "사용자 CA 상태에서 api.demo.test 핸드셰이크 실패 → 시스템 앵커만 신뢰 (세션 cap-20261113-091000)"
    assert n06.summary.endswith("(세션 cap-20261113-092000)") and n06.data["session"] == "cap-20261113-092000"
    expected_history = {"cap-20261113-090000": {"api.demo.test": "pass"}, "cap-20261113-091000": {"api.demo.test": "pass"},
                        "cap-20261113-092000": {"api.demo.test": "fail"}}
    assert n04.data["pinning_by_session"] == n05.data["pinning_by_session"] == n06.data["pinning_by_session"] == expected_history
    assert n06.data["pinning_trust"] == {"cap-20261113-090000": "none", "cap-20261113-091000": "user", "cap-20261113-092000": "system"}
    # 사용자 단계 세션이 없고 미설치 단계에서 복호화 → NETWORK-05 파생 결함
    derived = FakeFlowService(flows=[make_flow(host="api.demo.test", session="cap-n")], sessions=[sess("cap-n", "none", ended=True)])
    d05 = run("flow.pinning", "NETWORK-05", derived)
    assert d05.status == "fail" and d05.summary.startswith("ca_trust=미설치 세션 cap-n 에서 1차 도메인 api.demo.test 플로우 1건 복호화 → 상위 결함에 의한 파생")


# --- flow.sensitive --------------------------------------------------------------------------

def test_sensitive_review_counts_names_and_pass():
    flows = [make_flow(markers=["marker:1 (urlencoded)"], sensitive_hits=["[마커 marker:1 (urlencoded)] 요청 본문: email=<marker:1>"], tags=["decrypted", "marker"]),
             make_flow(host="app-measurement.com", host_class="third_party_sdk", sensitive_hits=["[휴대폰번호] 요청 본문: phone=01*********78"],
                       tags=["decrypted", "pii"], path="/a")]
    svc = FakeFlowService(flows=flows, sessions=[sess("cap-demo")])
    result = run("flow.sensitive", "PRIVACY-09", svc, {"pii_markers": ["alice@demo.test"]})
    assert result.status == "review"
    assert result.summary == ("개인정보·자격증명 패턴 전송 2건(1차 1건, 제3자 1건; 패턴 휴대폰번호; 입력 마커 일치 1건; 바이너리 추출 0건) → "
                              "스토어 Data Safety/Privacy Nutrition Label 선언과 대조, 미선언 항목은 취약")
    third = run("flow.sensitive", "PRIVACY-09", FakeFlowService(flows=[make_flow(host="app-measurement.com", host_class="third_party_sdk",
                markers=["marker:1"], sensitive_hits=["[마커 marker:1] 요청 본문: em=<marker:1>"])], sessions=[sess("cap-demo")]),
                {"fail_on_third_party": True})
    assert third.status == "fail" and third.summary == "제3자 호스트 app-measurement.com 요청에 입력 개인정보 마커 1건 → 미선언 제3자 공유 가능성"
    clean = run("flow.sensitive", "PRIVACY-09", FakeFlowService(flows=[make_flow()], sessions=[sess("cap-demo")]), {"pii_markers": ["a@b.test", "c@d.test"]})
    assert clean.status == "pass" and clean.data["support_only"] is True
    assert clean.summary == ("내용 확인 플로우 1건에서 개인정보·자격증명 패턴 미검출(마커 2개 미발견), 서로 다른 요청 1종(기준 20종 미만), 파라미터 마커 2개는 "
                             "저장값만 대조 → 전송 노출 미관측, 마커 값을 입력한 기능 수행 후 재평가")
    evidence = run("flow.sensitive", "PRIVACY-04", svc, {"evidence_only": True})
    assert evidence.status == "review"


def test_sensitive_fail_on_url_or_cleartext_markers_but_not_binary_only():
    url = make_flow(path="/v1/me?em=<marker:1>", markers=["marker:1"], sensitive_hits=["[마커 marker:1] URL 쿼리: /v1/me?em=<marker:1>"])
    url.request["url"] = "https://api.demo.test/v1/me?em=<marker:1>"
    result = run("flow.sensitive", "PRIVACY-09", FakeFlowService(flows=[url], sessions=[sess("cap-demo")]))
    assert result.status == "fail" and result.summary == "개인정보 마커가 평문/URL 쿼리로 전송 1건 → 로그·중간자 노출"
    clear = make_flow(scheme="http", markers=["marker:2 (base64)"], sensitive_hits=["[마커 marker:2 (base64)] 요청 본문: x=<marker:2>"])
    assert run("flow.sensitive", "PRIVACY-09", FakeFlowService(flows=[clear], sessions=[sess("cap-demo")])).status == "fail"
    binary = make_flow(scheme="http", markers=["marker:1"], sensitive_hits=["[마커 marker:1] 요청 본문: contact=<marker:1> (binary 추출)"])
    bin_result = run("flow.sensitive", "PRIVACY-09", FakeFlowService(flows=[binary], sessions=[sess("cap-demo")]))
    assert bin_result.status == "review" and "바이너리 추출 1건" in bin_result.summary
    no_binary = run("flow.sensitive", "PRIVACY-09", FakeFlowService(flows=[make_flow(sensitive_hits=["[x] 요청 본문: a (binary 추출)"])],
                                                                     sessions=[sess("cap-demo")]), {"scan_binary": False, "pii_markers": ["a@b.test"]})
    assert no_binary.status == "review" and "바이너리 추출 검출 1건(scan_binary: false 로 제외)" in no_binary.summary     # 있던 검출을 설정으로 뺀 상태


def test_sensitive_without_configured_markers_is_review_not_pass():
    """SEM-14: MASTG-TEST-0206 은 점검자 입력값 추적이므로 마커 0개(traffic.pii_markers 기본값)에서는 '미발견' 을 '노출 없음' 으로 단정하지 않는다."""
    svc = FakeFlowService(flows=[make_flow(), make_flow(path="/b")], sessions=[sess("cap-demo")])
    result = run("flow.sensitive", "PRIVACY-09", svc)
    assert result.status == "review"
    assert result.summary == ("입력 마커 미설정(traffic.pii_markers), 앱 귀속 플로우 2건에서 개인정보·자격증명 패턴 미검출 → 점검자 입력값의 전송 추적 불가, "
                              "마커 설정 후 재평가")
    assert result.data["counts"]["markers_configured"] == 0 and result.data["flow_ids"] == []
    with_markers = run("flow.sensitive", "PRIVACY-09", svc, {"pii_markers": ["alice@demo.test"]})
    assert with_markers.status == "pass" and "마커 1개 미발견" in with_markers.summary
    hit = run("flow.sensitive", "PRIVACY-09", FakeFlowService(flows=[make_flow(sensitive_hits=["[휴대폰번호] 요청 본문: phone=01*********78"], tags=["decrypted", "pii"])],
                                                             sessions=[sess("cap-demo")]))
    assert hit.status == "review" and hit.summary.startswith("개인정보·자격증명 패턴 전송 1건")      # 패턴 검출은 마커와 무관하게 review


def test_sensitive_response_scan_toggle_and_custom_patterns():
    resp = make_flow(sensitive_hits=["[주민등록번호] 응답 본문: rrn 900101-1******"], tags=["decrypted", "pii"])
    svc = FakeFlowService(flows=[resp], sessions=[sess("cap-demo")])
    assert run("flow.sensitive", "PRIVACY-09", svc).status == "review"
    assert run("flow.sensitive", "PRIVACY-09", svc, {"scan_responses": False, "pii_markers": ["a@b.test"]}).status == "pass"
    custom = make_flow(response={"status": 200, "headers": [], "body": make_body(preview='{"employee_no": "E-123456"}')})
    custom_svc = FakeFlowService(flows=[custom], sessions=[sess("cap-demo")])
    hit = run("flow.sensitive", "PRIVACY-09", custom_svc, {"patterns": [{"regex": r"E-\d{6}", "desc": "사번"}]})
    assert hit.status == "review" and "패턴 사번" in hit.summary and '{"employee_no": "E-123456"}' in "\n".join(hit.evidence)       # 증적은 저장값 그대로
    marker_param = run("flow.sensitive", "PRIVACY-09", custom_svc, {"pii_markers": ["E-123456"]})
    assert marker_param.status == "review" and "입력 마커 일치 1건" in marker_param.summary
    bad = run("flow.sensitive", "PRIVACY-09", custom_svc, {"patterns": [{"regex": "(", "desc": "x"}]})
    assert bad.status == "error" and bad.summary.startswith("patterns 파라미터 오류")


# --- flow.session ------------------------------------------------------------------------------

def jwt_entry(**kw):
    entry = {"where": "authorization", "alg": "HS256", "typ": "JWT", "exp": NOW + 3600, "iat": NOW, "nbf": None, "aud": None, "age_hours": 1.0,
             "kid": None, "claims_text": None, "fp": "abc", "signed": True}
    entry.update(kw)
    return entry


def test_session_token_in_url_and_unsigned_jwt_fail():
    url = make_flow(path="/v1/me?access_token=<masked:16>", tags=["decrypted", "token_in_url"])
    url.request["query"] = [["access_token", "<masked:16>"], ["lang", "ko"]]
    result = run("flow.session", "AUTH-02", FakeFlowService(flows=[url], sessions=[sess("cap-demo")]))
    assert result.status == "fail" and result.summary == "URL 쿼리에 자격증명·세션 토큰 전달 1건(access_token) → 접근 로그·리퍼러·프록시 기록으로 토큰 노출"
    unsigned = make_flow(jwt=[jwt_entry(alg="none", signed=False)], tags=["decrypted", "jwt", "jwt_alg_none"])
    alg = run("flow.session", "AUTH-02", FakeFlowService(flows=[unsigned], sessions=[sess("cap-demo")]))
    assert alg.status == "fail" and alg.summary == "JWT alg=none 또는 서명 없는 토큰 수락 1건 → 토큰 위조 가능"
    rejected = make_flow(jwt=[jwt_entry(alg="none", signed=False)], status=401)
    refused = run("flow.session", "AUTH-02", FakeFlowService(flows=[rejected], sessions=[sess("cap-demo")]))
    assert refused.status == "review" and refused.summary.startswith("토큰 전송 관측(Bearer 1건, JWT 1건)")
    custom = make_flow(path="/v1/me?sessionkey=<masked:8>", tags=["decrypted"])
    custom.request["query"] = [["sessionkey", "<masked:8>"]]
    assert run("flow.session", "AUTH-02", FakeFlowService(flows=[custom], sessions=[sess("cap-demo")]), {"token_params": "sessionkey"}).status == "fail"


def test_session_reviews_cookies_basic_jwt_age_no_store_and_pass():
    cookie = make_flow(response={"status": 200, "headers": [["set-cookie", "sid=<masked:32>; Path=/"], ["set-cookie", "theme=dark"]], "body": make_body()})
    res = run("flow.session", "AUTH-02", FakeFlowService(flows=[cookie], sessions=[sess("cap-demo")]))
    assert res.status == "review" and res.summary == "세션 쿠키 Set-Cookie sid Secure/HttpOnly 누락 1건 / SameSite 미지정 1건 → 쿠키 탈취·CSRF 노출 가능성"
    basic = make_flow(tags=["decrypted", "basic_auth"])
    basic.request["headers"] = [["authorization", "Basic <masked:20>"]]
    assert run("flow.session", "AUTH-02", FakeFlowService(flows=[basic], sessions=[sess("cap-demo")])).summary == \
        "Authorization: Basic 1건 → 요청마다 자격증명 전송, 토큰 기반 전환 검토"
    long_lived = make_flow(jwt=[jwt_entry(age_hours=720.0)], tags=["decrypted", "jwt"])
    no_exp = make_flow(path="/x", jwt=[jwt_entry(exp=None, age_hours=None)], tags=["decrypted", "jwt", "jwt_no_exp"])
    age = run("flow.session", "AUTH-02", FakeFlowService(flows=[long_lived, no_exp], sessions=[sess("cap-demo")]))
    assert age.status == "review" and age.summary == "JWT exp 부재 1건 또는 수명 24시간 초과 1건 → 장기 토큰, 서버 측 무효화 수단 확인"
    within = run("flow.session", "AUTH-02", FakeFlowService(flows=[long_lived], sessions=[sess("cap-demo")]), {"jwt_max_age_hours": 1000})
    assert within.status == "review" and within.summary.startswith("토큰 전송 관측(Bearer 1건, JWT 1건)")          # 수명 지적은 사라진다
    cache = make_flow(tags=["decrypted", "no_store_missing"])
    assert run("flow.session", "AUTH-02", FakeFlowService(flows=[cache], sessions=[sess("cap-demo")])).summary == \
        "인증 응답에 Cache-Control: no-store 부재 1건 → URLCache/HTTP 캐시 디스크 저장 가능"
    good = run("flow.session", "AUTH-02", FakeFlowService(flows=[make_flow()], sessions=[sess("cap-demo")]))
    assert good.status == "review" and good.summary == ("토큰 전송 관측(Bearer 1건, JWT 0건), 쿼리 토큰·취약 쿠키 속성·만료 없는 JWT 미관측 → 전송 방식만 확인, "
                                                        "서버 측 인가는 계정 교차 시험·토큰 제거 요청으로 확정")
    anonymous = make_flow()
    anonymous.request["headers"] = [["user-agent", "DemoApp"]]
    none = run("flow.session", "AUTH-02", FakeFlowService(flows=[anonymous], sessions=[sess("cap-demo")]))
    assert none.status == "review" and none.summary == "인증 토큰 전송 미관측(세션 cap-demo) → 로그인 기능 수행 후 재평가"
    assert run("flow.session", "AUTH-02", FakeFlowService(flows=[good and make_flow()], sessions=[sess("cap-demo")]), {"cookie_names": "("}).status == "error"


def test_session_logout_replay_heuristic_for_auth_08():
    login = make_flow(path="/v1/me", ts=NOW - 30)
    logout = make_flow(method="POST", path="/v1/logout", ts=NOW - 20, status=204)
    reuse = make_flow(path="/v1/me", ts=NOW - 10)
    other = make_flow(path="/v1/me", ts=NOW - 5)
    for f, fp in ((login, "fp1"), (logout, "fp1"), (reuse, "fp1"), (other, "fp2")):
        f.request["auth_fp"] = fp
    svc = FakeFlowService(flows=[login, logout, reuse, other], sessions=[sess("cap-demo")])
    result = run("flow.session", "AUTH-08", svc, {"logout_paths": "logout|signout"})
    assert result.status == "review" and result.summary == "로그아웃 요청 이후 동일 토큰으로 2xx 응답 1건 → 서버 측 세션 무효화 부재 가능성, 재전송 테스트로 확정"
    assert result.data["counts"] == {"logout": 1, "replay": 1}
    clean = run("flow.session", "AUTH-08", FakeFlowService(flows=[login, logout], sessions=[sess("cap-demo")]))
    assert clean.summary == "로그아웃 요청 1건 이후 동일 토큰 재사용 미관측 → 서버 측 무효화는 재전송 테스트(Repeater)로 확정"
    nothing = run("flow.session", "AUTH-08", FakeFlowService(flows=[login], sessions=[sess("cap-demo")]))
    assert nothing.status == "review" and nothing.summary == "로그아웃 요청 미관측(logout_paths) → 로그아웃 수행 후 재평가"


# --- flow.hosts -----------------------------------------------------------------------------------

def hosts_svc(**kw) -> FakeFlowService:
    # ts 는 NOW 로 고정: make_flow 의 기본값은 호출 시각이라 수집 후 60초가 지나면 동의 마커(NOW + 60) 뒤로 밀려 판정이 바뀐다
    flows = [make_flow(ts=NOW), make_flow(host="app-measurement.com", host_class="third_party_sdk", path="/a", ts=NOW),
             make_flow(host="x.unknown.test", host_class="unknown", path="/u", ts=NOW),
             make_flow(host="203.0.113.50", host_class="ip_literal", path="/p", ts=NOW)]
    return FakeFlowService(flows=flows, sessions=[sess("cap-demo", **kw)])


def test_hosts_inventory_review_and_ios_tracker_verdicts(tmp_path):
    inventory = run("flow.hosts", "PRIVACY-07", hosts_svc())
    assert inventory.status == "review" and inventory.summary == ("접속 호스트 4개 분류(1차 1, 제3자 SDK 1, 미분류 1, IP 리터럴 1) → 미분류 호스트 소유 확인, "
                                                                 "추적 목록 미제공 시 tracker_list 지정")
    tds = tmp_path / "tds.json"
    tds.write_text(json.dumps({"trackers": {"app-measurement.com": {"owner": {"name": "Google"}}}, "domains": {}}), encoding="utf-8")
    undeclared = run("flow.hosts", "PRIVACY-10", hosts_svc(), {"tracker_list": str(tds), "declared_domains": []}, platform="ios")
    assert undeclared.status == "review" and undeclared.summary == ("추적 목록의 도메인 app-measurement.com 접속 1건, NSPrivacyTrackingDomains 미선언 → 추적 용도의 통신인지 "
                                                                    "확인 후 앱·SDK 선언 파일의 NSPrivacyTrackingDomains 와 대조")
    unread = run("flow.hosts", "PRIVACY-10", hosts_svc(), {"tracker_list": str(tds)}, platform="ios")
    assert unread.status == "review" and "앱의 선언 파일 미확인" in unread.summary and "미선언" not in unread.summary + "".join(unread.evidence)
    declared = run("flow.hosts", "PRIVACY-10", hosts_svc(), {"tracker_list": str(tds), "declared_domains": ["app-measurement.com"], "min_flows": 4},
                   platform="ios")
    assert declared.status == "pass" and declared.summary == F.HOSTS_PASS
    android = run("flow.hosts", "PRIVACY-07", hosts_svc(), {"tracker_list": str(tds)})
    assert android.status == "review" and android.data["counts"]["trackers"] == 1
    missing = run("flow.hosts", "PRIVACY-10", hosts_svc(), {"tracker_list": str(tmp_path / "none.json")}, platform="ios")
    assert missing.status == "error" and missing.summary.startswith("추적 목록 읽기 실패")
    exodus = tmp_path / "exodus.json"
    exodus.write_text(json.dumps({"trackers": [{"name": "Firebase Analytics", "network_signature": r"app-measurement\.com"}]}), encoding="utf-8")
    assert run("flow.hosts", "PRIVACY-10", hosts_svc(), {"tracker_list": str(exodus), "declared_domains": []}, platform="ios").data["counts"]["undeclared_trackers"] == 1


def test_hosts_consent_marker_review():
    consent_iso = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(NOW + 60))
    consent_iso = consent_iso[:-2] + ":" + consent_iso[-2:]
    svc = hosts_svc(markers=[{"kind": "consent", "label": "동의", "ts": consent_iso}])
    result = run("flow.hosts", "PRIVACY-14", svc)
    assert result.status == "review" and result.summary == "동의 표시 이전 분석·광고 호스트 접속 1건(app-measurement.com) → 동의 전 수집 여부 확인"
    param = run("flow.hosts", "PRIVACY-14", hosts_svc(), {"consent_marker": consent_iso})
    assert param.summary == result.summary
    code = run("flow.hosts", "CODE-09", hosts_svc(), {"evidence_only": True})
    assert code.status == "review" and any(line.startswith("[호스트] 203.0.113.50 분류=ip_literal") for line in code.evidence)


# --- flow.update ----------------------------------------------------------------------------------

def test_update_presence_absence_and_wait():
    check = make_flow(path="/v1/app/config?version=3.2.0", tags=["decrypted", "version_check"],
                      response={"status": 200, "headers": [], "body": make_body(preview='{"min_version": "3.0.0", "force_update": false}')})
    check.request["query"] = [["version", "3.2.0"]]
    svc = FakeFlowService(flows=[check], sessions=[sess("cap-demo")])
    result = run("flow.update", "CODE-04", svc)
    assert result.status == "pass" and result.summary == ("버전 확인 요청 1건(api.demo.test; 요청 필드 version, 응답 필드 min_version, force_update) → "
                                                          "업데이트 확인 통신 존재, 강제성은 응답 변조 후 재진입으로 확정")
    lookup = make_flow(host="itunes.apple.com", path="/lookup?bundleId=com.example.demoapp", host_class="unknown", attribution="probable")
    assert run("flow.update", "CODE-04", FakeFlowService(flows=[lookup], sessions=[sess("cap-demo")])).status == "pass"
    absent = run("flow.update", "CODE-04", FakeFlowService(flows=[make_flow()], sessions=[sess("cap-demo", age=600)]))
    assert absent.status == "review" and re.fullmatch(r"버전 확인 요청 미관측\(세션 6\d\d초\) → 강제 업데이트 미구현 추정 또는 미실행 경로", absent.summary)
    as_fail = run("flow.update", "CODE-04", FakeFlowService(flows=[make_flow()], sessions=[sess("cap-demo", age=600)]), {"absent_status": "fail"})
    assert as_fail.status == "fail"
    short = run("flow.update", "CODE-04", FakeFlowService(flows=[make_flow()], sessions=[sess("cap-demo", age=30)]))
    assert short.status == "review" and "기준 120초 미만) → 세션 지속 후 재평가" in short.summary
    assert run("flow.update", "CODE-04", svc, {"version_fields": "["}).status == "error"


def test_update_fields_are_the_same_when_a_long_token_pushes_keys_out_of_the_raw_preview():
    """mask_mode off: 긴 토큰 뒤의 버전 필드가 원문 미리보기 밖에 있어도 full 과 같은 필드·판정."""
    from xraygun.flows import masking
    results = []
    for mode in ("off", "full"):
        def stored(doc, side):
            return masking.process_body({"present": True, "content_type": "application/json", "text": json.dumps(doc)}, side=side, mode=mode)[0]
        flow = make_flow(method="POST", path="/v1/app/config", response={"status": 200, "headers": [], "body": stored({"access_token": "t" * 5000, "min_version": "3.0"}, "응답")})
        flow.request["body"] = stored({"attestation_token": "t" * 5000, "app_version": "1.0"}, "요청")
        results.append(run("flow.update", "CODE-04", FakeFlowService(flows=[flow], sessions=[sess("cap-demo")])))
    assert results[0].status == results[1].status == "pass" and results[0].summary == results[1].summary
    assert "요청 필드 app_version, 응답 필드 min_version" in results[0].summary


def test_update_pass_requires_an_update_response_field():
    """RT-07 (GAP-r2): 요청 쪽 버전 필드(분석용 appVersion/build/versionCode)만으로 CODE-04 가 양호가 되지 않는다. update_profile·update-password
    같은 일반 자원 경로는 후보도 아니고(미관측), 버전·설정 경로 위의 요청 전용 필드는 후보(확인필요 `버전 비교 응답 미관측`), 응답 업데이트 필드가
    함께 관측될 때만 양호. 필드 판정은 키 토큰 완전 일치 (conversion_id 는 버전 필드 아님)."""
    def http(path, body="", method="POST", resp='{"ok":true}', query=None):
        f = make_flow(method=method, path=path, response={"status": 200, "headers": [["content-type", "application/json"]],
                                                         "body": make_body(preview=resp)})
        f.request["body"] = make_body(preview=body, content_type="application/json")
        f.request["query"] = query or []
        return f

    def verdict(flow, **params):
        return run("flow.update", "CODE-04", FakeFlowService(flows=[flow], sessions=[sess("cap-demo")]), params or None)

    profile = verdict(http("/api/v2/update_profile", '{"name":"Kim","appVersion":"1.2.0"}'))
    password = verdict(http("/api/account/update-password", '{"old":"<masked:8>","new":"<masked:10>","build":"412"}'))
    for result in (profile, password):
        assert result.status == "review" and result.summary.startswith("버전 확인 요청 미관측(세션 6"), result.summary
        assert result.data["counts"]["version_candidates"] == 0 and result.data["counts"]["version_checks"] == 0
    config = verdict(http("/api/app/config", "", method="GET", resp='{"theme":"dark"}', query=[["versionCode", "412"]]))
    assert config.status == "review" and config.summary == ("버전 확인 요청 후보 1건(api.demo.test; 요청 필드 versionCode, 응답 필드 없음) → "
                                                           "버전 비교 응답 미관측, 강제 업데이트 응답 필드(response_fields) 확인 후 재평가")
    assert config.data["counts"]["version_checks"] == 0 and config.data["counts"]["version_candidates"] == 1
    assert any("요청 필드 versionCode | 응답 필드 -" in line for line in config.evidence)
    control = verdict(http("/api/version-check", '{"deviceId":"<masked:16>"}'))
    assert control.status == "review" and control.summary.startswith("버전 확인 요청 미관측")
    candidate = verdict(http("/api/version-check", "", method="GET", resp='{"latest":"1.2"}', query=[["version", "1.0"]]))
    assert candidate.status == "review" and candidate.summary.startswith("버전 확인 요청 후보 1건")
    confirmed = verdict(http("/api/app/config", "", method="GET", resp='{"min_version":"3.0.0","force_update":false}', query=[["versionCode", "412"]]))
    assert confirmed.status == "pass" and "요청 필드 versionCode, 응답 필드 min_version, force_update" in confirmed.summary
    body_only = verdict(http("/api/app/bootstrap", '{"client_version":"3.1"}', resp='{"minimumVersion":"3.0","latest_version":"3.2"}'))
    assert body_only.status == "pass" and body_only.data["counts"]["version_checks"] == 1
    tokens = verdict(http("/api/version", '{"conversion_id":"7","rebuild":true}', resp='{"min_version":"3.0"}'))
    assert tokens.status == "pass" and "요청 필드 경로, 응답 필드 min_version" in tokens.summary      # 요청 버전 필드 없음 → 경로 근거
    generic = verdict(http("/api/home", '{"conversion_id":"7"}', resp='{"mandatory":true}'))
    assert generic.status == "review" and generic.summary.startswith("버전 확인 요청 미관측")
    assert verdict(make_flow(path="/api/anything", tags=["decrypted", "version_check"])).status == "pass"
    assert verdict(http("/api/version", "", method="GET", query=[["ver", "1"]]), version_fields="ver").status == "review"


# --- DemoTraffic 통합 --------------------------------------------------------------------------------

async def test_demo_traffic_outcomes_match_the_design(tmp_path):
    from xraygun.config import demo_project
    from xraygun.flows import make_traffic
    from tests.fakes import FakeClock
    from tests.fakes.hooks_fakes import FakeEngineBridge

    cfg = demo_project("android")
    cfg.target.evidence_dir = str(tmp_path)
    svc = make_traffic(cfg.target, cfg.traffic, evidence_dir=str(tmp_path), clock=FakeClock(now=time.time()))
    task = asyncio.create_task(svc.run(FakeEngineBridge(platform="android")))
    for _ in range(400):
        await asyncio.sleep(0.005)
        if svc._last_demo_tick is not None:
            break
    expected = {("NETWORK-03", "flow.cleartext"): "fail", ("NETWORK-03", "flow.tls"): "fail", ("NETWORK-06", "flow.pinning"): "fail",
                ("NETWORK-04", "flow.pinning"): "review", ("NETWORK-05", "flow.pinning"): "review", ("AUTH-02", "flow.session"): "fail",
                ("AUTH-08", "flow.session"): "review", ("PRIVACY-09", "flow.sensitive"): "review", ("CODE-04", "flow.update"): "pass",
                ("PRIVACY-07", "flow.hosts"): "review"}
    for (item, name), status in expected.items():
        result = await asyncio.to_thread(run, name, item, svc)
        assert result.status == status, (item, name, result.summary)
    pinning = await asyncio.to_thread(run, "flow.pinning", "NETWORK-06", svc)
    assert pinning.data["counts"]["by_host"]["pinned.demo.test"] == "pass" and pinning.data["counts"]["by_host"]["api.demo.test"] == "fail"
    n04 = await asyncio.to_thread(run, "flow.pinning", "NETWORK-04", svc)
    assert n04.summary.startswith("ca_trust=미설치 캡처 세션 없음")
    svc.end_active_session("server-stop")
    await svc.stop()
    await asyncio.wait_for(task, 2.0)


# --- 검토 지적 회귀 (FIX-flows) ----------------------------------------------------------------

def test_session_ages_do_not_depend_on_test_collection_time(monkeypatch):
    """FL-17: sess() 는 호출 시각 기준 → 수집(모듈 NOW) 후 오래 지나 실행돼도 flow.update 의 세션 경과 판정이 바뀌지 않는다."""
    monkeypatch.setattr(sys.modules[__name__], "NOW", NOW - 900)
    short = run("flow.update", "CODE-04", FakeFlowService(flows=[make_flow()], sessions=[sess("cap-demo", age=30)]))
    assert short.status == "review" and "기준 120초 미만) → 세션 지속 후 재평가" in short.summary
    long_ = run("flow.update", "CODE-04", FakeFlowService(flows=[make_flow()], sessions=[sess("cap-demo", age=600)]))
    assert re.search(r"세션 6\d\d초", long_.summary)


@pytest.mark.parametrize("msgs,template", [
    (["connection closed early", "connection closed early"], F.PIN_B_AMBIGUOUS),
    (["Client and mitmproxy cannot agree on a TLS version to use. You may need to adjust mitmproxy's tls_version_client_min option.",
      "connection closed early"], F.PIN_B_TLS_VERSION),
    (["peer reset during record layer!", "connection closed early"], F.PIN_B_UNCLASSIFIED),
])
def test_pinning_unclassified_failures_use_a_matching_template(msgs, template):
    """FL-18: 피닝 실패 문구와 맞지 않는 실패는 'connection closed early' 뿐일 때만 비프록시 스택 안내, TLS 버전 불일치는 flow.tls 안내,
    그 밖에는 첫 문구를 인용한 중립 안내."""
    svc = FakeFlowService(flows=[tls_failed("api.demo.test", "cap-s", msg=m, ts=NOW - i) for i, m in enumerate(msgs)],
                          sessions=[sess("cap-s", "system")])
    result = run("flow.pinning", "NETWORK-06", svc)
    head = template.split("{n}")[-1].split("{msg}")[-1][:12]
    assert result.status == "review" and head in result.summary, result.summary
    if template == F.PIN_B_UNCLASSIFIED:
        assert "원인 문구 미분류: peer reset during record layer)" in result.summary
        assert F._quote_msg("a -> b => c ~ d!" + "x" * 100) == "a → b → c d" + "x" * 69 + "…"
    if template != F.PIN_B_AMBIGUOUS:
        assert "Flutter/Cronet" not in result.summary


def test_session_counts_header_url_tokens_and_marker_query_values():
    """FL-03·FL-05 연계: 헤더 URL 토큰(extra.header_token_params)과 <marker:k> 로 남은 토큰 쿼리 값도 URL 토큰 판정에 쓰인다."""
    redirect = make_flow(path="/login/redirect", tags=["decrypted", "token_in_url"], status=302)
    redirect.extra = {"header_token_params": ["token(Location)"]}              # 실제 Flow.extra (가짜 Flow 에는 필드 없음)
    result = run("flow.session", "AUTH-02", FakeFlowService(flows=[redirect], sessions=[sess("cap-demo")]))
    assert result.status == "fail" and "token(Location)" in result.summary
    authorize = make_flow(path="/oauth/authorize", tags=["decrypted", "token_in_url"], status=302)
    authorize.extra = {"header_token_params": ["code(Location)"]}             # 인가 응답 리다이렉트의 code 는 표준 흐름 → review (SEM-07)
    oauth = run("flow.session", "AUTH-02", FakeFlowService(flows=[authorize], sessions=[sess("cap-demo")]))
    assert oauth.status == "review" and oauth.summary.startswith("OAuth 인가 코드 쿼리 전달 1건 → 표준 인가 흐름(RFC 6749 §4.1.2)")
    marked = make_flow(path="/v1/me?auth=<marker:1>", tags=["decrypted", "token_in_url"])
    marked.request["query"] = [["auth", "<marker:1>"]]
    out = run("flow.session", "AUTH-02", FakeFlowService(flows=[marked], sessions=[sess("cap-demo")]))
    assert out.status == "fail" and "(auth)" in out.summary


def test_raw_stored_url_values_are_judged_from_the_derived_extra():
    """mask_mode off: 저장된 쿼리 값에 자리표시자가 없어도 수집 때 남긴 extra.url_secret_params·url_markers 로 같은 판정을 낸다.
    근거가 없는 같은 이름의 쿼리 키(값이 비밀값으로 판정되지 않음)는 세지 않는다."""
    def session(path, query, extra=None, params=None):
        flow = make_flow(path=path, tags=["decrypted", "token_in_url"])
        flow.request["query"] = query
        flow.extra = extra or {}
        return run("flow.session", "AUTH-02", FakeFlowService(flows=[flow], sessions=[sess("cap-demo")]), params)
    raw = session("/v1/me?access_token=raw-token-0123", [["access_token", "raw-token-0123"], ["lang", "ko"]], {"url_secret_params": ["access_token"]})
    old = session("/v1/me?access_token=<masked:14>", [["access_token", "<masked:14>"], ["lang", "ko"]])
    assert (raw.status, raw.summary) == (old.status, old.summary) and raw.status == "fail" and "(access_token)" in raw.summary
    assert "(access_token)" not in session("/v1/me?access_token=", [["access_token", ""]]).summary

    def sensitive(path, extra):
        flow = make_flow(host="www.google-analytics.com", host_class="third_party_sdk", path=path, tags=["decrypted", "marker"], markers=["marker:1"],
                         sensitive_hits=[f"[마커 marker:1] URL 쿼리: {path}"])
        flow.extra = extra
        return run("flow.sensitive", "PRIVACY-09", FakeFlowService(flows=[flow], sessions=[sess("cap-demo")]))
    raw_url, old_url = sensitive("/collect?uid=alice@demo.test", {"url_markers": ["marker:1"]}), sensitive("/collect?uid=<marker:1>", {})
    assert (raw_url.status, raw_url.summary) == (old_url.status, old_url.summary)
    assert "alice@demo.test" in "\n".join(raw_url.evidence)


def test_session_third_party_keys_oauth_codes_and_public_keys_are_review_not_fail():
    """SEM-07: 제3자 호스트의 쿼리 키(Firebase ?key=, Mapbox ?access_token=), OAuth 인가 코드(?code=&state=, 인가·콜백 경로), 공개 API 키 형식 값
    (extra.public_key_params)은 AUTH-02 의 '세션 토큰 URL 전달' fail 이 아니라 review 관찰이다; 1차 도메인의 세션 토큰은 그대로 fail."""
    firebase = make_flow(host="www.googleapis.com", host_class="third_party_sdk", method="POST", path="/identitytoolkit/v3/relyingparty/verifyPassword?key=<masked:39>",
                         tags=["decrypted", "token_in_url"])
    firebase.request["query"] = [["key", "<masked:39>"]]
    mapbox = make_flow(host="api.mapbox.com", host_class="unknown", path="/styles/v1/tiles?access_token=<masked:53>", tags=["decrypted", "token_in_url"])
    mapbox.request["query"] = [["access_token", "<masked:53>"]]
    third = run("flow.session", "AUTH-02", FakeFlowService(flows=[firebase, mapbox], sessions=[sess("cap-demo")]))
    assert third.status == "review" and third.summary == ("제3자 호스트 URL 쿼리 토큰 2건(key, access_token; api.mapbox.com, www.googleapis.com) → "
                                                          "SDK 공개 키·추적 매개변수 여부 확인, 1차 세션 토큰 판정 제외")
    assert third.data["counts"]["token_in_url"] == 0 and third.data["counts"]["third_party_url"] == 2
    callback = make_flow(path="/oauth/callback?code=<masked:26>&state=xyz", tags=["decrypted", "token_in_url"], status=302)
    callback.request["query"] = [["code", "<masked:26>"], ["state", "xyz"]]
    code = run("flow.session", "AUTH-02", FakeFlowService(flows=[callback], sessions=[sess("cap-demo")]))
    assert code.status == "review" and code.summary == "OAuth 인가 코드 쿼리 전달 1건 → 표준 인가 흐름(RFC 6749 §4.1.2), 일회성·PKCE 적용 여부 확인 (세션 토큰 아님)"
    with_state = make_flow(path="/app/landing?code=<masked:26>&state=abc", tags=["decrypted", "token_in_url"])
    with_state.request["query"] = [["code", "<masked:26>"], ["state", "abc"]]
    assert run("flow.session", "AUTH-02", FakeFlowService(flows=[with_state], sessions=[sess("cap-demo")])).status == "review"
    bare_code = make_flow(path="/v1/verify?code=<masked:6>", tags=["decrypted", "token_in_url"])        # state 도 인가 경로도 아닌 code → 누출 판정 유지
    bare_code.request["query"] = [["code", "<masked:6>"]]
    assert run("flow.session", "AUTH-02", FakeFlowService(flows=[bare_code], sessions=[sess("cap-demo")])).status == "fail"
    public = make_flow(path="/maps/tile?key=<masked:39>", tags=["decrypted", "token_in_url"])
    public.request["query"] = [["key", "<masked:39>"]]
    public.extra = {"public_key_params": ["key"]}
    pub = run("flow.session", "AUTH-02", FakeFlowService(flows=[public], sessions=[sess("cap-demo")]))
    assert pub.status == "review" and pub.summary == "공개 API 키 쿼리 전달 1건(key) → 세션 토큰 아님, 키 사용 제한(패키지·번들·리퍼러·API 범위) 확인"
    secret = make_flow(path="/maps/tile?key=<masked:32>", tags=["decrypted", "token_in_url"])
    secret.request["query"] = [["key", "<masked:32>"]]
    leak = run("flow.session", "AUTH-02", FakeFlowService(flows=[secret, firebase, callback], sessions=[sess("cap-demo")]))
    assert leak.status == "fail" and leak.summary == "URL 쿼리에 자격증명·세션 토큰 전달 1건(key) → 접근 로그·리퍼러·프록시 기록으로 토큰 노출"
    assert any(line.startswith("집계: URL 토큰 1건(key), 제3자 호스트 URL 토큰 1건, 인가 코드 1건, 공개 키 0건") for line in leak.evidence)


def test_pinning_excludes_flows_accepted_under_another_trust_state():
    """D2: flows session update --ca-trust 로 단계를 바꾼 세션에서 이전 단계(알려진 다른 ca_trust)로 수락된 플로우는 판정에 쓰지 않고 증적 줄로만
    알린다; 미확인(unknown) 으로 수락된 플로우는 세션 값으로 평가한다 (서비스가 갱신 시 기록)."""
    stale = make_flow(host="api.demo.test", session="cap-s", ca_trust="system")                 # 시스템 단계에서 복호화된 플로우
    now_failed = tls_failed("api.demo.test", "cap-s", ca_trust="user")                            # 사용자 단계: 핸드셰이크 실패
    svc = FakeFlowService(flows=[stale, now_failed], sessions=[sess("cap-s", "user", ca_hash="0a1b2c3d")])
    result = run("flow.pinning", "NETWORK-05", svc, {"min_flows": 1})
    assert result.status == "pass" and result.summary.startswith("사용자 CA 상태에서 api.demo.test 핸드셰이크 실패 → 시스템 앵커만 신뢰")
    line = next(l for l in result.evidence if l.startswith("수락 시 CA 신뢰 상태"))
    assert line == ("수락 시 CA 신뢰 상태 시스템 저장소 플로우 1건 판정 제외 (세션 cap-s 의 ca_trust=user 와 불일치) → 같은 단계 플로우면 "
                    "flows session update --ca-trust user --retag 로 재지정")
    assert result.data["flows"] == 1 and result.data["counts"]["decrypted"] == 0
    only_stale = run("flow.pinning", "NETWORK-05", FakeFlowService(flows=[stale], sessions=[sess("cap-s", "user")]))
    assert only_stale.status == "review" and "플로우·실패 모두 미관측" in only_stale.summary and any("판정 제외" in l for l in only_stale.evidence)
    unknown_ok = run("flow.pinning", "NETWORK-05", FakeFlowService(flows=[make_flow(host="api.demo.test", session="cap-s", ca_trust="unknown")],
                                                                  sessions=[sess("cap-s", "user")]))
    assert unknown_ok.status == "fail" and not any("판정 제외" in l for l in unknown_ok.evidence)
    history = run("flow.pinning", "NETWORK-06", FakeFlowService(flows=[stale, now_failed], sessions=[sess("cap-s", "user", ca_hash="0a1b2c3d")]), {"min_flows": 1})
    assert history.data["pinning_by_session"] == {"cap-s": {"api.demo.test": "pass"}}              # 세션별 요약(NETWORK-05 열)도 같은 제외 규칙


def test_sensitive_fails_for_base64_marker_in_cleartext_form_post():
    """FL-02 연계: 평문 폼 POST 의 data=<base64 JSON(마커)> → marker:k (base64) 라벨과 PRIVACY-09 fail."""
    from xraygun.flows import masking
    import base64 as b64mod
    payload = b64mod.b64encode(json.dumps({"event": "signup", "properties": {"$email": "alice@demo.test"}}).encode()).decode()
    flow = masking.derive_and_mask({"kind": "http", "ts": NOW, "session": "cap-demo", "request": {
        "method": "POST", "scheme": "http", "host": "api.demo.test", "port": 80, "url": "http://api.demo.test/track",
        "headers": [["Content-Type", "application/x-www-form-urlencoded"]],
        "body": {"present": True, "text": f"data={payload}&verbose=1", "content_type": "application/x-www-form-urlencoded"}},
        "response": {"status": 200, "headers": [], "body": {}}}, markers=["alice@demo.test"])
    flow.attribution = {"level": "strong", "score": 0.8, "methods": ["session"], "foreground_app": None}
    flow.host_class = "first_party"
    assert flow.markers == ["marker:1 (base64)"]
    from tests.fakes import Flow as FakeFlow
    fake = FakeFlow(**{k: v for k, v in flow.to_dict().items() if k in FakeFlow.__dataclass_fields__})
    result = run("flow.sensitive", "PRIVACY-09", FakeFlowService(flows=[fake], sessions=[sess("cap-demo")]))
    assert result.status == "fail" and result.summary.startswith("개인정보 마커가 평문/URL 쿼리로 전송 1건")


def test_flow_evidence_lines_and_summary_are_single_line_without_control_characters():
    """F14/SEC-12/SEC-13: 플로우의 경로·오류 문구에 든 줄바꿈·제어 문자는 생성 지점에서 표기로 바뀐다 (리포트 코드 블록·CLI·TUI 보호)."""
    evil_path = "/v1/login\n## 가짜 제목\x1b[2J?x=\u202e"
    svc = FakeFlowService(flows=[make_flow(scheme="http", path=evil_path, attribution="strong", ts=NOW)], sessions=[sess("cap-demo")], received_any=True)
    result = run("flow.cleartext", "NETWORK-03", svc)
    assert result.status == "fail"
    for line in [result.summary] + result.evidence:
        assert "\n" not in line and "\x1b" not in line and "\u202e" not in line, line
    joined = " ".join(result.evidence)
    assert "/v1/login\\n## 가짜 제목\\x1b[2J?x=\\u202e" in joined, joined
    err = make_flow(kind="tls_failed", host="pin.demo.test", session="cap-demo", error={"msg": "handshake\r\nfailed\x1b[0m", "ts": NOW}, ts=NOW)
    result = run("flow.pinning", "NETWORK-06", FakeFlowService(flows=[err], sessions=[sess("cap-demo", "system")], received_any=True))
    assert all("\r" not in line and "\n" not in line and "\x1b" not in line for line in [result.summary] + result.evidence), result.evidence
    assert F._cut("a\nb\x1bc", 80) == "a\\nb\\x1bc"
