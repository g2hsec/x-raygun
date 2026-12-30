"""근거 부족 양호 회귀 (flow.*): 트래픽 관측만으로 확정하지 못하는 상태가 항목 양호로 이어지지 않는지, 충분한 관측은 그대로 양호가 되는지.

CR-03: Bearer·JWT 전송 관측은 서버 측 인가의 근거가 아님 (AUTH-02), 캡처 안의 인가 누락 후보 표시.
CR-07: 지문이 없는 토큰(사용자 정의 헤더, 본문 refresh_token)을 '재사용 미관측' 으로 세지 않음 (AUTH-08).
ABS-*: '찾지 못함' 관측의 최소 조건 min_flows 와 볼 수 없던 범위 (flow.cleartext/tls/sensitive/hosts/update/pinning).
RV-01..14: 위 규칙을 다시 검토해 찾은 우회 경로 (같은 요청 반복, 저장값 재대조, 다른 앱의 복호화, 밀려난 플로우 등).
각 규칙은 근거가 부족한 경우와 충분한 경우를 함께 시험한다. 호스트·토큰·계정 값은 모두 시험용으로 지어낸 값이다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import asyncio
import base64
import gzip
import json
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from types import SimpleNamespace
from urllib.parse import quote

import pytest

from xraygun import cli
from xraygun.checks import flow as F
from xraygun.checks.base import CheckContext, get_check
from xraygun.config import TrafficConfig
from xraygun.engine import Engine
from xraygun.flows import FlowService, masking, parsers, store
from xraygun.models import CheckItem, CheckSpec, Status, Target
from tests.fakes import FakeClock, FakeFlowService, make_body, make_flow, make_session
from tests.fakes import Flow as FakeFlow
from tests.fakes.flows_fakes import FakeAddonClient, body
from tests.fakes.hooks_fakes import FakeEngineBridge

NOW = time.time() - 300
ADDON = FakeAddonClient()
NO_STORE = (("content-type", "application/json"), ("cache-control", "no-store"))
MARKER = "tester-0001@demo.test"
EVENT_TS = FakeClock().now()                       # FlowService 시험용 이벤트 시각 (FakeClock 세션 안)


# --- 도우미 ----------------------------------------------------------------------------------

def run(name: str, item: str, flows, params: dict | None = None, *, platform: str = "android", session: dict | None = None, svc=None):
    svc = svc or FakeFlowService(flows=flows, sessions=[make_session(**{"id": "cap-demo", **(session or {})})], received_any=True)
    params = dict(params or {})
    ctx = CheckContext(target=Target(platform=platform, package="com.example.demoapp"), item=CheckItem(id=item, group="G", title="t",
                       checks=[CheckSpec(name=name, params=params)]), state={}, traffic=svc, hooks=None)
    result = get_check(name).fn(ctx, params)
    assert "→" in result.summary and "!" not in result.summary and "~" not in result.summary, result.summary
    return result


def item_status(*results) -> Status:
    """행 결과들을 엔진과 같은 규칙으로 집계한 항목 상태."""
    rows = {f"row{i}": {"check": f"row{i}", "status": r.status, "summary": r.summary, "evidence": r.evidence, "data": r.data, "ts": ""}
            for i, r in enumerate(results)}
    return Engine._aggregate(rows)[0]


def is_support(result) -> bool:
    return result.status == "pass" and result.data.get("support_only") is True


def is_proven(result) -> bool:
    return result.status == "pass" and "support_only" not in result.data


def https(n: int, **kw):
    """서로 다른 경로의 앱 귀속 HTTPS 플로우 n건."""
    kw = {"session": "cap-demo", **kw}
    return [make_flow(path=f"/v1/feature/{i}", ts=NOW + i, **kw) for i in range(n)]


def failed_tls(host: str, n: int = 1, *, msg: str | None = None, **kw):
    msg = msg or f"The client does not trust the proxy's certificate for {host} (tlsv1 alert unknown ca)"
    return [make_flow(kind="tls_failed", host=host, ts=NOW + 100 + i, error={"msg": msg, "ts": NOW}, **kw) for i in range(n)]


def as_fake(real, *, session: str = "cap-demo", host_class: str = "first_party", level: str = "strong") -> FakeFlow:
    """수집 경로가 만든 플로우 → 귀속·호스트 분류를 정해 FakeFlowService 에 넣을 플로우."""
    values = {k: v for k, v in real.to_dict().items() if k in FakeFlow.__dataclass_fields__}
    score = {"strong": 0.8, "weak": 0.4}[level]
    values.update(session=session, host_class=host_class, attribution={"level": level, "score": score, "methods": ["session"], "foreground_app": None})
    flow = FakeFlow(**values)
    flow.extra = dict(real.extra or {})
    return flow


def captured(url: str, ts: float = 0.0, *, mode: str = "off", session: str = "cap-demo", markers=(), host_class: str = "first_party",
             level: str = "strong", **kw) -> FakeFlow:
    """애드온 이벤트 → 실제 수집 경로(parsers·masking)를 거친 플로우. markers 는 수집 때 설정돼 있던 마커."""
    kw.setdefault("resp_headers", NO_STORE)
    real = masking.derive_and_mask(parsers.normalize_event(ADDON.response(url, ts=NOW + ts, **kw)), mode=mode, markers=markers)
    return as_fake(real, session=session, host_class=host_class, level=level)


@asynccontextmanager
async def service(folder: Path, **cfg):
    """기록 폴더 하나를 쓰는 실제 FlowService (수집 워커 실행 중)."""
    config = TrafficConfig(enabled=True, first_party_hosts=["*.example.test"], **cfg)
    target = Target(platform="android", package="com.example.app", device="emulator-5554", evidence_dir=str(folder / "evidence"))
    svc = FlowService(target, config, evidence_dir=str(folder / "evidence"), project_dir=str(folder), clock=FakeClock(), tick_interval=0.01)
    task = asyncio.create_task(svc.run(FakeEngineBridge({"NETWORK-03": {"checks": [{"name": "flow.cleartext"}]}}, platform="android")))
    for _ in range(400):
        await asyncio.sleep(0.005)
        if svc._started and svc._queue is not None and svc.store.active_session() is not None:  # noqa: SLF001
            break
    try:
        yield svc
    finally:
        svc.end_active_session("server-stop")
        await svc.stop()
        await asyncio.wait_for(task, 3.0)


async def feed(svc: FlowService, events: list[dict]) -> None:
    """이벤트를 나눠 보내고 수집 큐가 빌 때까지 기다린다."""
    for start in range(0, len(events), 50):
        await svc.ingest(events[start:start + 50])
        for _ in range(400):
            if svc._queue.empty() and svc._queue._unfinished_tasks == 0:  # noqa: SLF001
                break
            await asyncio.sleep(0.005)


def jwt(subject: str, serial: int = 0) -> str:
    def part(doc: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(doc).encode()).decode().rstrip("=")
    claims = {"sub": subject, "iat": int(NOW), "exp": int(NOW + 3600), "jti": f"made-up-{serial}"}
    return part({"alg": "RS256", "typ": "JWT"}) + "." + part(claims) + "." + "bWFkZS11cC1zaWduYXR1cmU"


def bearer(token: str):
    return (("authorization", f"Bearer {token}"),)


def account(number: int):
    return body(json.dumps({"account": number, "balance": 1200000, "owner": "made up"}))


# --- CR-03 flow.session (AUTH-02) --------------------------------------------------------------

@pytest.mark.parametrize("flows", [https(1), https(40), https(40, jwt=[{"where": "authorization", "alg": "RS256", "exp": NOW + 3600, "age_hours": 1.0,
                                                                         "claims_text": None, "fp": "x", "signed": True}])],
                         ids=["bearer-1", "bearer-40", "jwt-40"])
def test_cr03_token_observation_does_not_prove_authorisation(flows):
    """CR-03: 토큰 전송은 서버가 계정·권한을 검사한다는 근거가 아니다 → 플로우가 많아도 확인필요, 본 것과 남은 시험을 함께 적는다."""
    result = run("flow.session", "AUTH-02", flows)
    assert result.status == "review" and item_status(result) is Status.REVIEW
    assert "토큰 전송 관측(Bearer" in result.summary and "계정 교차 시험" in result.summary and "토큰 제거 요청" in result.summary
    assert "적정" not in result.summary and result.data["counts"]["authz_candidates"] == 0


def test_cr03_transport_defects_still_fail():
    """CR-03 대조: 전송 방식 결함(URL 토큰)은 그대로 취약이고 미확인 범위 줄이 함께 남는다."""
    leak = captured("https://api.demo.test/v1/me?access_token=made-up-token-0123456789", req_headers=bearer(jwt("userA")))
    result = run("flow.session", "AUTH-02", [leak])
    assert result.status == "fail" and result.summary.startswith("URL 쿼리에 자격증명·세션 토큰 전달 1건(access_token)")
    assert any(line.startswith("미확인 범위: 서버 측 인가(계정 교차 시험)") for line in result.evidence)


@pytest.mark.parametrize("mode", ["off", "partial", "full"])
def test_cr03_same_object_answered_for_two_accounts_is_named(mode):
    """CR-03: 서로 다른 계정의 토큰으로 같은 객체 URL 이 같은 본문 2xx 를 받으면 두 플로우 id 를 후보로 적는다 (저장 모드와 무관)."""
    url = "https://api.demo.test/v1/accounts/1002"
    own = captured("https://api.demo.test/v1/accounts/1001", 1, mode=mode, req_headers=bearer(jwt("userA")), resp_body=account(1001))
    a = captured(url, 2, mode=mode, req_headers=bearer(jwt("userA")), resp_body=account(1002))
    b = captured(url, 3, mode=mode, req_headers=bearer(jwt("userB")), resp_body=account(1002))
    result = run("flow.session", "AUTH-02", [own, a, b])
    assert result.status == "review" and result.data["counts"]["authz_candidates"] == 1
    assert result.summary.startswith("같은 객체 URL 을 서로 다른 인증값으로 요청해 같은 본문 2xx 응답 2건") and "계정 간 인가 누락 후보" in result.summary
    assert a.id in result.summary and b.id in result.summary and own.id not in result.summary


def test_cr03_same_object_without_credentials_is_named():
    """CR-03: 인증 요청과 같은 URL·같은 본문이 인증값 없이도 2xx 면 두 플로우를 후보로 적고, 다른 결함으로 취약일 때도 증적에 남긴다."""
    url = "https://api.demo.test/v1/accounts/1001"
    signed = captured(url, 1, req_headers=bearer(jwt("userA")), resp_body=account(1001))
    bare = captured(url, 2, resp_body=account(1001))
    result = run("flow.session", "AUTH-02", [signed, bare])
    assert result.status == "review" and "인증값 없는 2xx 응답 1건" in result.summary and bare.id in result.summary
    assert "토큰 제거 요청으로 확정" in result.summary and set(result.data["flow_ids"]) == {signed.id, bare.id}
    leak = captured("https://api.demo.test/v1/me?access_token=made-up-token-0123456789", 3)
    failed = run("flow.session", "AUTH-02", [signed, bare, leak])
    assert failed.status == "fail" and any(bare.id in line and "인증 검사 누락 후보" in line for line in failed.evidence)


def test_cr03_candidates_exclude_ordinary_traffic():
    """CR-03 대조: 같은 계정의 토큰 갱신, 다른 본문, 거부 응답, 공개·정적 자원, 객체 식별자 없는 URL, API 키 요청은 후보가 아니다."""
    a, a2, b = bearer(jwt("userA")), bearer(jwt("userA", 1)), bearer(jwt("userB"))
    base = "https://api.demo.test/v1"

    def pair(url, first, second, body1=None, body2=None, **kw2):
        return [captured(url, 1, req_headers=first, resp_body=body1 or account(1)), captured(url, 2, req_headers=second, resp_body=body2 or account(1), **kw2)]
    cases = {
        "refresh": pair(f"{base}/accounts/1002", a, a2), "other-body": pair(f"{base}/accounts/1002", a, b, account(1), account(2)),
        "denied": pair(f"{base}/accounts/1002", a, b, status=403), "public": pair(f"{base}/notices/1002", a, b),
        "public-bare": pair(f"{base}/products/1002", a, ()), "no-object": pair(f"{base}/dashboard", a, b), "api-key": pair(
            f"{base}/accounts/1002", a, (("x-api-key", "made-up-key-0123"),)),
        "static": pair("https://api.demo.test/v1/files/1002.png", a, b),
        "cacheable": [captured(f"{base}/accounts/1002", i, req_headers=h, resp_body=account(1),
                               resp_headers=(("content-type", "application/json"), ("cache-control", "public, max-age=60"))) for i, h in ((1, a), (2, b))],
        "tiny": pair(f"{base}/accounts/1002", a, b, body('{"ok":true}'), body('{"ok":true}')),
    }
    for label, flows in cases.items():
        result = run("flow.session", "AUTH-02", flows)
        assert result.status == "review" and "후보" not in result.summary and result.data["counts"].get("authz_candidates") == 0, (label, result.summary)


def test_cr03_fingerprints_of_another_server_run_are_not_two_accounts(monkeypatch):
    """CR-03: 가려진 저장값에서는 지문으로만 비교하는데 지문 키는 서버 실행마다 다르다 → 재시작 전후의 다른 지문을 다른 계정으로 세지 않는다."""
    url, headers = "https://api.demo.test/v1/accounts/1002", (("authorization", "Bearer made-up-opaque-token-0123456789"),)
    before = captured(url, 1, mode="full", req_headers=headers, resp_body=account(1002))
    monkeypatch.setattr(masking, "_FP_KEY", b"another run" * 3)
    monkeypatch.setattr(masking, "FP_KEY_ID", "feedc0de", raising=False)
    after = captured(url, 2, mode="full", req_headers=headers, resp_body=account(1002))
    assert before.request["auth_fp"] != after.request["auth_fp"]
    result = run("flow.session", "AUTH-02", [before, after])
    assert result.status == "review" and result.data["counts"].get("authz_candidates") == 0 and "토큰 전송 관측" in result.summary


# --- CR-07 flow.session 로그아웃 모드 (AUTH-08) ---------------------------------------------------

CUSTOM = (("x-auth-token", "made-up-opaque-0123456789abcdef"),)


def logout(ts: float = 10, **kw):
    return captured("https://api.demo.test/v1/logout", ts, method="POST", **kw)


def test_cr07_custom_header_token_is_compared_or_reported_as_not_comparable():
    """CR-07: x-auth-token 은 auth_fp 가 없다. 저장 원문이 있으면 재사용으로 잡고, 가려져 있으면 비교 불가라고 적는다 (재사용 미관측 아님)."""
    after = "https://api.demo.test/v1/me"
    raw = run("flow.session", "AUTH-08", [logout(req_headers=CUSTOM), captured(after, 20, req_headers=CUSTOM)])
    assert raw.status == "review" and raw.summary.startswith("로그아웃 요청 이후 동일 토큰으로 2xx 응답 1건")
    masked = run("flow.session", "AUTH-08", [logout(req_headers=CUSTOM, mode="full"), captured(after, 20, req_headers=CUSTOM, mode="full")])
    assert masked.status == "review" and "미관측" not in masked.summary
    assert masked.summary == ("로그아웃 요청 1건 이후 2xx 응답 1건의 토큰 비교 불가(x-auth-token) → 재사용 여부 미확인, 재전송 테스트(Repeater)로 확정")


@pytest.mark.parametrize("content_type,text", [("application/json", json.dumps({"refresh_token": "made-up-refresh-0123456789"})),
                                               ("application/x-www-form-urlencoded", "grant_type=refresh_token&refresh_token=made-up-refresh-0123456789")])
def test_cr07_refresh_token_in_the_body_is_not_ignored(content_type, text):
    """CR-07: 로그아웃 뒤에도 2xx 를 받는 본문 refresh_token (로그아웃 요청 자체는 Bearer 만 전송)."""
    def refresh(ts, mode):
        return captured("https://api.demo.test/v1/session/renew", ts, method="POST", mode=mode, req_body=body(text, content_type=content_type))

    def verdict(mode):
        return run("flow.session", "AUTH-08", [refresh(1, mode), logout(req_headers=bearer(jwt("userA")), mode=mode), refresh(20, mode)])
    assert verdict("off").summary.startswith("로그아웃 요청 이후 동일 토큰으로 2xx 응답 1건")
    masked = verdict("full")
    assert "토큰 비교 불가(본문 refresh_token)" in masked.summary and "미관측" not in masked.summary and masked.status == "review"


def test_cr07_logout_without_a_recognised_token_is_not_clean():
    """CR-07: 로그아웃 전후에서 인증값을 찾지 못하면 '재사용 미관측' 이 아니라 인증값 미식별."""
    result = run("flow.session", "AUTH-08", [logout(), captured("https://api.demo.test/v1/me", 20, req_headers=bearer(jwt("userA")))])
    assert result.status == "review" and result.summary.startswith("로그아웃 요청 1건의 인증값 미식별 → 재사용 여부 미확인")


def test_cr07_fingerprints_of_another_server_run_are_not_comparable(monkeypatch):
    """CR-07: 서버 재시작 뒤의 지문은 같은 토큰이어도 값이 다르다 → 비교 불가."""
    token = (("authorization", "Bearer made-up-opaque-token-0123456789"),)
    out = logout(req_headers=token, mode="full")
    monkeypatch.setattr(masking, "_FP_KEY", b"another run" * 3)
    monkeypatch.setattr(masking, "FP_KEY_ID", "feedc0de", raising=False)
    result = run("flow.session", "AUTH-08", [out, captured("https://api.demo.test/v1/me", 20, req_headers=token, mode="full")])
    assert "토큰 비교 불가(Authorization)" in result.summary and "미관측" not in result.summary


def test_cr07_token_moved_to_another_place_is_not_clean():
    """CR-07: 로그아웃 전후의 인증값 위치가 다르고 원문이 없으면 비교한 값이 없는 것이다. 원문이 있으면 위치와 무관하게 비교한다."""
    token = "made-up-opaque-0123456789abcdef"
    moved = (("x-access-token", token),)

    def verdict(mode):
        return run("flow.session", "AUTH-08", [logout(req_headers=bearer(token), mode=mode),
                                               captured("https://api.demo.test/v1/me", 20, req_headers=moved, mode=mode)]).summary
    assert "토큰 비교 불가(x-access-token)" in verdict("full")
    assert verdict("off").startswith("로그아웃 요청 이후 동일 토큰으로 2xx 응답 1건")


@pytest.mark.parametrize("mode", ["off", "full"])
def test_cr07_comparable_tokens_keep_their_verdict(mode):
    """CR-07 대조: 비교할 수 있는 토큰은 이전과 같다. 재로그인으로 바뀐 토큰 → 재사용 미관측, 같은 토큰 → 재사용 관측 (CSRF·푸시 토큰 헤더는 무관)."""
    noise = (("x-csrf-token", "made-up-csrf-0123456789"), ("x-push-token", "made-up-push-0123456789"))
    old, new = bearer("made-up-old-token-0123456789"), bearer("made-up-new-token-0123456789")
    me = "https://api.demo.test/v1/me"
    clean = run("flow.session", "AUTH-08", [logout(req_headers=old + noise, mode=mode), captured(me, 20, req_headers=new + noise, mode=mode)])
    assert clean.summary == "로그아웃 요청 1건 이후 동일 토큰 재사용 미관측 → 서버 측 무효화는 재전송 테스트(Repeater)로 확정"
    replay = run("flow.session", "AUTH-08", [logout(req_headers=old, mode=mode), captured(me, 20, req_headers=old, mode=mode)])
    assert replay.summary.startswith("로그아웃 요청 이후 동일 토큰으로 2xx 응답 1건") and replay.data["counts"] == {"logout": 1, "replay": 1}


# --- ABS flow.cleartext (NETWORK-03) ------------------------------------------------------------

def test_abs_cleartext_small_capture_is_supporting_only():
    """ABS-cleartext: 플로우 몇 건으로 '평문 없음' 을 확정하지 않는다. 기준(min_flows, 기본 20)을 채우면 확정 pass 이고 항목은 양호."""
    small = run("flow.cleartext", "NETWORK-03", https(19))
    assert is_support(small) and item_status(small) is Status.REVIEW
    assert "앱 귀속 플로우 19건 전부 TLS, 서로 다른 요청 19종(기준 20종 미만) → 평문 전송 미관측" in small.summary
    enough = run("flow.cleartext", "NETWORK-03", https(20))
    assert is_proven(enough) and enough.summary == "앱 귀속 플로우 20건 전부 TLS → 평문 전송 없음" and item_status(enough) is Status.PASS
    assert is_proven(run("flow.cleartext", "NETWORK-03", https(5), {"min_flows": 5}))
    assert is_support(run("flow.cleartext", "NETWORK-03", https(20), {"min_flows": 21}))


def test_abs_repeated_requests_do_not_count_as_a_larger_capture():
    """ABS-cleartext: 병합된 반복 횟수(count)는 관측 범위가 아니다."""
    result = run("flow.cleartext", "NETWORK-03", https(2, count=50))
    assert is_support(result) and "서로 다른 요청 2종(기준 20종 미만)" in result.summary


def test_abs_cleartext_without_app_traffic_is_not_a_pass():
    """ABS-cleartext 공허한 경우: 제3자 플로우뿐이면 보조 근거, 핸드셰이크 실패·PKI 요청뿐이면 확인필요, 1차 도메인 일부가 실패만 하면 보조 근거."""
    third = run("flow.cleartext", "NETWORK-03", https(30, host="sdk.other.test", host_class="third_party_sdk"))
    assert is_support(third) and "1차 도메인 응답 관측 0건" in third.summary and item_status(third) is Status.REVIEW
    refused = run("flow.cleartext", "NETWORK-03", failed_tls("api.demo.test", 30))
    assert refused.status == "review" and "TLS 핸드셰이크 실패 30건" in refused.summary and "기능 수행 트래픽 미확보" in refused.summary
    pki = run("flow.cleartext", "NETWORK-03", https(30, scheme="http", host="ocsp.pki.goog", host_class="unknown"))
    assert pki.status == "review" and "PKI 배포 요청 30건" in pki.summary
    pinned = run("flow.cleartext", "NETWORK-03", https(30) + failed_tls("pay.demo.test"))
    assert is_support(pinned) and "1차 도메인 pay.demo.test 핸드셰이크 실패만 관측" in pinned.summary


def test_abs_cleartext_excluded_by_params_is_reported():
    """ABS-cleartext: include_websocket·include_non_http 를 끈 상태의 평문은 양호가 아니라 확인필요. 켠 상태는 그대로 취약."""
    flows = https(25) + [make_flow(kind="websocket", scheme="ws", host="chat.demo.test", tags=["ws_cleartext"])]
    off = run("flow.cleartext", "NETWORK-03", flows, {"include_websocket": False})
    assert off.status == "review" and "설정으로 판정에서 뺀 평문 1건" in off.summary and "chat.demo.test" in off.summary
    assert run("flow.cleartext", "NETWORK-03", flows).status == "fail"


# --- ABS flow.tls (NETWORK-03) -------------------------------------------------------------------

LOWERED = {"tls_floor_lowered": True, "ca_trust": "system"}


def test_abs_tls_negotiation_does_not_prove_refusal():
    """ABS-tls: 협상은 양쪽 최고 버전으로 이루어져 하한만 낮춘 관측은 앱의 TLS1.0/1.1 거부를 보이지 못한다 → 많아도 보조 근거.
    대조: 평문 관측이 충분하면 NETWORK-03 항목은 두 행을 합쳐 양호."""
    tls = run("flow.tls", "NETWORK-03", https(40), session=LOWERED)
    assert is_support(tls) and item_status(tls) is Status.REVIEW
    assert "취약 버전 사용 미관측" in tls.summary and "tls_version_client_max" in tls.summary and "미허용" not in tls.summary
    assert item_status(tls, run("flow.cleartext", "NETWORK-03", https(40), session=LOWERED)) is Status.PASS


def test_abs_tls_low_attribution_legacy_and_failed_handshakes():
    """ABS-tls: 귀속 불확실 플로우의 레거시 협상은 확인필요, 성립하지 않은 핸드셰이크만으로는 협상 기록이 아니다."""
    legacy = make_flow(host="old.other.test", host_class="unknown", attribution="weak", client={"tls": True, "tls_version": "TLSv1", "cipher": "AES128-SHA"})
    low = run("flow.tls", "NETWORK-03", https(30) + [legacy], session=LOWERED)
    assert low.status == "review" and "귀속 불확실 플로우의 TLSv1.0/1.1 협상 1건(호스트 old.other.test)" in low.summary
    refused = run("flow.tls", "NETWORK-03", failed_tls("api.demo.test", 30), session=LOWERED)
    assert refused.status == "review" and refused.summary.startswith("TLS 협상 정보 0건")


# --- ABS flow.sensitive (PRIVACY-09) ---------------------------------------------------------------

def sensitive(flows, params=None, *, markers=(MARKER,)):
    svc = FakeFlowService(flows=flows, sessions=[make_session(id="cap-demo")], received_any=True)
    svc.config = {"pii_markers": list(markers), "scan_binary": True, "min_attribution": 0.6}
    return run("flow.sensitive", "PRIVACY-09", None, params, svc=svc)


def test_abs_sensitive_needs_a_substantial_readable_capture():
    """ABS-sensitive: 마커 미발견은 충분한 관측에서만 확정이고, 그때도 설정한 마커·패턴 범위로만 말한다."""
    small = sensitive(https(3))
    assert is_support(small) and "서로 다른 요청 3종(기준 20종 미만)" in small.summary and item_status(small) is Status.REVIEW
    enough = sensitive(https(20))
    assert is_proven(enough) and "마커 1개 미발견" in enough.summary and "설정한 마커·패턴 범위" in enough.summary and item_status(enough) is Status.PASS
    param_only = sensitive(https(20), {"pii_markers": ["made-up-value-77"]}, markers=())
    assert is_support(param_only) and "파라미터 마커 1개는 저장값만 대조" in param_only.summary


@pytest.mark.parametrize("extra,params,text", [
    (failed_tls("ads.other.test", host_class="third_party_sdk"), {}, "호스트 1개(ads.other.test)"),
    ([make_flow(kind="tls_ok", host="chat.demo.test", tags=[])], {}, "호스트 1개(chat.demo.test)"),
    ([make_flow(path="/up", request={"method": "POST", "scheme": "https", "host": "api.demo.test", "port": 443, "path": "/up", "query": [],
                                     "url": "https://api.demo.test/up", "headers": [], "body": make_body(truncated=True, size=900000)})], {}, "요청 본문 1건"),
    ([make_flow(path="/st", request={"method": "POST", "scheme": "https", "host": "api.demo.test", "port": 443, "path": "/st", "query": [],
                                     "url": "https://api.demo.test/st", "headers": [], "body": make_body(present=False, streamed=True, size=None, preview="")})],
     {}, "요청 본문 1건"),
    ([make_flow(path="/pb", request={"method": "POST", "scheme": "https", "host": "api.demo.test", "port": 443, "path": "/pb", "query": [],
                                     "url": "https://api.demo.test/pb", "headers": [], "body": make_body(encoding="base64", preview="<binary 42 bytes>")})],
     {"scan_binary": False}, "요청 본문 1건"),
], ids=["tls-failed-host", "tls-only-host", "truncated", "streamed", "binary-off"])
def test_abs_sensitive_unread_content_is_review(extra, params, text):
    """ABS-sensitive: 내용을 보지 못한 호스트·요청 본문이 있으면 다른 플로우가 아무리 깨끗해도 확인필요."""
    result = sensitive(https(30) + extra, params)
    assert result.status == "review" and "내용 미확인" in result.summary and text in result.summary, result.summary


def test_abs_sensitive_unread_websocket_messages_are_review():
    """ABS-sensitive: 바이너리 프레임과 표본에 담기지 않은 WebSocket 메시지는 검사되지 않는다. 대조: 텍스트 메시지가 모두 표본에 있으면 확정."""
    def chat(messages, samples, kind="live"):
        ws = {"messages": messages, "from_client": True, "close_code": 1000, "samples": [{"from_client": True, "text": t, "size": len(t)} for t in samples]}
        return make_flow(kind="websocket", host="chat.demo.test", path="/socket", tags=["decrypted"], websocket=ws,
                         source={"tool": "mitmproxy", "version": "1", "kind": kind, "file": None, "index": None, "listener": None})

    def live(texts):                                                # 마커가 설정된 채 실시간 수집된 연결 (메시지마다 대조한 뒤 표본 10개만 남김)
        flow = chat(len(texts), texts[-10:])
        flow.extra = {"marker_set": masking.marker_set_id([MARKER])}
        return flow
    for flow in (chat(1, ["<binary 40 bytes>"]), chat(30, ["hello"] * 10, kind="har"), chat(3, [])):
        result = sensitive(https(30) + [flow])
        assert result.status == "review" and "WebSocket 연결 1건(바이너리·표본 외 메시지)" in result.summary, result.summary
    assert is_proven(sensitive(https(30) + [chat(2, ["hello", "bye"])])) and is_proven(sensitive(https(30) + [live(["hello"] * 30)]))


def test_abs_sensitive_low_attribution_and_restored_flows():
    """ABS-sensitive: 귀속 불확실 플로우의 마커는 확인필요. 마커 설정 전에 수집·복원된 플로우는 저장 원문과 다시 대조한다."""
    low = sensitive(https(30) + [make_flow(host="x.other.test", host_class="unknown", attribution="weak", markers=["marker:1"])])
    assert low.status == "review" and low.summary.startswith("귀속 불확실 플로우의 입력 마커 1건(호스트 x.other.test)")
    old = captured("https://api.demo.test/v1/profile/edit", 50, method="POST", req_body=body(json.dumps({"contact": MARKER})))
    old.sensitive_hits, old.markers = [], []                      # 마커 목록이 비어 있던 서버 실행의 기록
    result = sensitive(https(30) + [old])
    assert result.status == "review" and "입력 마커 일치 1건" in result.summary and old.id in result.data["flow_ids"]


# --- ABS flow.hosts (PRIVACY-10 iOS) ----------------------------------------------------------------

def hosts(flows, tmp_path, declared=()):
    tds = tmp_path / "trackers.txt"
    tds.write_text("tracker.other.test\n", encoding="utf-8")
    return run("flow.hosts", "PRIVACY-10", flows, {"tracker_list": str(tds), "declared_domains": list(declared)}, platform="ios")


def test_abs_hosts_tracker_absence_needs_a_substantial_capture(tmp_path):
    """ABS-hosts: 추적 도메인 미접속·전부 선언은 충분한 관측에서만 확정."""
    small = hosts(https(4), tmp_path)
    assert is_support(small) and "서로 다른 요청 4종(기준 20종 미만)" in small.summary and item_status(small) is Status.REVIEW
    tracker = make_flow(host="tracker.other.test", host_class="tracker", ts=NOW)
    enough = hosts(https(20) + [tracker], tmp_path, ["tracker.other.test"])
    assert is_proven(enough) and enough.summary == F.HOSTS_PASS and item_status(enough) is Status.PASS
    refused = hosts(failed_tls("api.demo.test", 30), tmp_path)
    assert refused.status == "review" and refused.summary.startswith("TLS 핸드셰이크 실패 플로우만 30건")
    low = hosts(https(30) + [make_flow(host="tracker.other.test", host_class="tracker", attribution="weak")], tmp_path)
    assert low.status == "review" and low.summary.startswith("귀속 불확실 플로우의 미선언 추적 도메인 접속 1건(tracker.other.test)")
    undeclared = hosts(https(30) + [tracker], tmp_path)
    assert undeclared.status == "review" and "NSPrivacyTrackingDomains 미선언" in undeclared.summary


# --- ABS flow.update (CODE-04) ------------------------------------------------------------------------

def test_abs_update_communication_does_not_prove_enforcement():
    """ABS-update: 버전 확인 통신은 구버전 차단의 근거가 아니고, 미관측을 pass 로 두는 설정도 보조 근거까지만 낸다.
    대조: 다른 행의 확정 근거가 있으면 항목은 양호."""
    check = make_flow(path="/v1/app/version", ts=NOW, response={"status": 200, "headers": [], "body": make_body(preview='{"min_version": "3.0.0"}')})
    found = run("flow.update", "CODE-04", https(30) + [check])
    assert is_support(found) and "업데이트 확인 통신 존재" in found.summary and item_status(found) is Status.REVIEW
    absent = run("flow.update", "CODE-04", https(30), {"absent_status": "pass"})
    assert is_support(absent) and item_status(absent) is Status.REVIEW
    assert item_status(found, run("flow.cleartext", "NETWORK-03", https(30))) is Status.PASS


# --- ABS flow.pinning (NETWORK-04/05/06) ----------------------------------------------------------------

def pinning(item, trust, flows, params=None, **session):
    return run("flow.pinning", item, flows, params, session={"ca_trust": trust, **session})


def decrypted_other(n: int = 20, **kw):
    return https(n, **{"host": "sdk.other.test", "host_class": "third_party_sdk", **kw})


def test_abs_pinning_needs_proof_that_the_proxy_ca_is_trusted():
    """ABS-pinning NETWORK-06: 전부 실패한 세션은 피닝과 CA 미설치를 구분하지 못한다. 같은 세션에서 다른 호스트가 복호화되면 확정."""
    blind = pinning("NETWORK-06", "system", failed_tls("api.demo.test", 30))
    assert blind.status == "review" and "프록시 CA 신뢰 미입증(피닝과 CA 미설치 구분 불가)" in blind.summary and item_status(blind) is Status.REVIEW
    assert blind.data["pinning_by_session"] == {"cap-demo": {"api.demo.test": "review"}}
    store = pinning("NETWORK-06", "system", failed_tls("api.demo.test", 30), ca_hash="0a1b2c3d")
    assert is_support(store) and "복호화 대조 0건" in store.summary
    proven = pinning("NETWORK-06", "system", failed_tls("api.demo.test", 2) + decrypted_other())
    assert is_proven(proven) and proven.summary.startswith("1차 도메인 api.demo.test 핸드셰이크 실패 2건, 복호화 0건 → 피닝 적용")
    assert item_status(proven) is Status.PASS and proven.data["pinning_by_session"] == {"cap-demo": {"api.demo.test": "pass"}}
    os_control = pinning("NETWORK-06", "system", failed_tls("api.demo.test", 25) + https(1, host="os.other.test", host_class="os_noise"))
    assert is_support(os_control) and "다른 앱·OS 또는 앱 귀속 근거 없는 트래픽만 복호화(앱 귀속 복호화 대조 0건)" in os_control.summary


def test_abs_pinning_control_must_not_come_from_a_bypass():
    """ABS-pinning NETWORK-06: 피닝 우회 스크립트 적용 중의 복호화는 CA 신뢰의 대조군이 아니다."""
    bypassed = decrypted_other(25, bypass_active=["bypass_pinning_android"])
    result = pinning("NETWORK-06", "system", failed_tls("api.demo.test", 2) + bypassed)
    assert result.status == "review" and "프록시 CA 신뢰 미입증" in result.summary


def test_abs_pinning_few_flows_and_weak_messages_are_supporting_only():
    """ABS-pinning: 플로우가 적거나 원인 문구가 단발 연결 종료뿐이면 추정까지만. 명시적 거부·반복 실패·점검자 지정 문구는 확정."""
    few = pinning("NETWORK-06", "system", failed_tls("api.demo.test", 1) + decrypted_other(3))
    assert is_support(few) and "플로우 기록 4건(기준 20건 미만) → 피닝 적용 추정" in few.summary
    assert few.data["pinning_by_session"] == {"cap-demo": {"api.demo.test": "review"}} and item_status(few) is Status.REVIEW
    gone = ("The client disconnected during the handshake. If this happens consistently for api.demo.test, this may indicate that the client "
            "does not trust the proxy's certificate.")
    once = pinning("NETWORK-06", "system", failed_tls("api.demo.test", 1, msg=gone) + decrypted_other())
    assert is_support(once) and "신뢰 거부 문구 없는 연결 종료 1회" in once.summary
    assert is_proven(pinning("NETWORK-06", "system", failed_tls("api.demo.test", 3, msg=gone) + decrypted_other()))
    chosen = pinning("NETWORK-06", "system", failed_tls("api.demo.test", 1, msg=gone) + decrypted_other(), {"pin_failure_patterns": ["disconnected"]})
    assert is_proven(chosen)


def test_abs_pinning_none_and_user_columns():
    """ABS-pinning NETWORK-04/05: 관측이 충분하면 확정, 사용자 CA 설치 기록이 없으면 보조 근거, 세션 신뢰 상태와 모순되는 복호화는 확인필요."""
    flows = failed_tls("api.demo.test", 25)
    n04 = pinning("NETWORK-04", "none", flows)
    assert is_proven(n04) and n04.summary.startswith("미신뢰 CA 상태에서 api.demo.test 핸드셰이크 실패 25건 → 인증서 검증 정상") and item_status(n04) is Status.PASS
    assert is_support(pinning("NETWORK-04", "none", failed_tls("api.demo.test", 3)))
    unproven = pinning("NETWORK-05", "user", flows)
    assert is_support(unproven) and "사용자 CA 설치 확인 기록(xraygun flows session update --ca-trust auto) 없음 → 사용자 CA 미신뢰 추정" in unproven.summary
    assert is_proven(pinning("NETWORK-05", "user", flows, ca_hash="0a1b2c3d"))
    for item, trust in (("NETWORK-04", "none"), ("NETWORK-05", "user")):
        odd = pinning(item, trust, flows + decrypted_other(2), ca_hash="0a1b2c3d")
        assert odd.status == "review" and "sdk.other.test 복호화 2건 → ca_trust 기록 불일치 또는 해당 호스트 인증서 검증 우회" in odd.summary, odd.summary


def test_abs_pinning_low_attribution_decryption_blocks_the_pass():
    """ABS-pinning: 같은 1차 도메인이 귀속 불확실 플로우로 복호화되어 있으면 실패 관측만으로 확정하지 않는다."""
    leak = make_flow(attribution="weak", ts=NOW)
    result = pinning("NETWORK-06", "system", failed_tls("api.demo.test", 25) + decrypted_other() + [leak])
    assert result.status == "review" and "귀속 불확실 복호화 1건 → 앱 트래픽 여부 확인" in result.summary


# --- 2차 검토 (RV-01..RV-14) ----------------------------------------------------------------------------

LONG = "안내 문구 " * 900                                       # 저장 미리보기(4096자)보다 긴 앞부분
KOREAN = "김시험용가명"


def test_rv01_polling_one_url_is_not_a_larger_capture():
    """RV-01: 실시간 HTTP 플로우는 병합되지 않아 주기 요청도 기록이 계속 는다 → 서로 다른 요청 수로 센다.
    대조: 다른 경로 20종, 단일 경로 GraphQL 의 작업 이름 20종은 충분한 관측."""
    polls = [make_flow(path=f"/v1/ping?t={i}", ts=NOW + i) for i in range(60)]
    for result in (run("flow.cleartext", "NETWORK-03", polls), sensitive(polls)):
        assert is_support(result) and "서로 다른 요청 1종(기준 20종 미만)" in result.summary and item_status(result) is Status.REVIEW

    def graphql(names):
        return [captured("https://api.demo.test/graphql", i, method="POST", req_body=body(json.dumps({"operationName": name, "variables": {}})))
                for i, name in enumerate(names)]
    assert is_support(run("flow.cleartext", "NETWORK-03", graphql(["Heartbeat"] * 25)))
    assert is_proven(run("flow.cleartext", "NETWORK-03", graphql([f"Feature{i}" for i in range(20)])))
    assert is_proven(run("flow.cleartext", "NETWORK-03", https(20))) and is_proven(sensitive(https(20)))


def test_rv02_marker_inside_the_host_name_is_not_a_leak():
    """RV-02: 마커 문자열이 서버 호스트 이름에 들어 있어도 전송 노출이 아니다. 대조: 경로·쿼리에 있으면 취약."""
    marker = "demoshop"
    host = "https://api.demoshop.demo.test"
    clean = [captured(f"{host}/v1/feature/{i}", i, method="POST", req_headers=(("host", "api.demoshop.demo.test"), ("accept", "*/*"))) for i in range(25)]
    result = sensitive(clean, markers=[marker])
    assert is_proven(result) and item_status(result) is Status.PASS, result.summary
    for path in ("/v1/users/demoshop", "/v1/search?name=demoshop"):
        leak = sensitive(clean + [captured(host + path, 50)], markers=[marker])
        assert leak.status == "fail" and leak.summary.startswith("개인정보 마커가 평문/URL 쿼리로 전송 1건"), leak.summary


@pytest.mark.parametrize("kw", [{"req_body": body(json.dumps({"name": KOREAN}))}, {"req_headers": (("x-user", base64.b64encode(KOREAN.encode()).decode()),)},
                                {"req_body": body(f"name={quote(KOREAN)}", content_type="application/x-www-form-urlencoded")}],
                         ids=["json-escape", "base64-header", "form-encoded"])
def test_rv03_recheck_reads_encoded_values(kw):
    """RV-03: 마커 설정 이전에 수집된 플로우를 다시 대조할 때도 수집 때와 같은 인코딩(JSON 이스케이프·URL·base64)을 본다."""
    result = sensitive(https(30) + [captured("https://api.demo.test/v1/profile", 50, method="POST", **kw)], markers=[KOREAN])
    assert result.status == "review" and "입력 마커 일치 1건" in result.summary, result.summary


def test_rv03_recheck_reports_what_it_cannot_read():
    """RV-03: 다시 대조할 저장값이 잘렸거나(본문 파일 없음) 가려져 있으면 확인필요. URL 인코딩된 쿼리 값은 취약.
    대조: 지금 마커로 이미 대조한 플로우와 저장값이 온전한 플로우는 그대로 확정."""
    text = json.dumps({"memo": LONG, "name": KOREAN}, ensure_ascii=False)
    late = captured("https://api.demo.test/v1/memo", 50, method="POST", req_body=body(text))
    cookie = (("cookie", "made_up_pref=made-up-value-0123456789"),)
    masked = captured("https://api.demo.test/v1/profile", 50, mode="full", req_headers=cookie)
    for flow in (late, masked):
        result = sensitive(https(30) + [flow], markers=[KOREAN])
        assert result.status == "review" and "마커 미대조 플로우 1건" in result.summary, result.summary
    query = sensitive(https(30) + [captured(f"https://api.demo.test/v1/find?name={quote(KOREAN)}", 50)], markers=[KOREAN])
    assert query.status == "fail"
    clean = json.dumps({"memo": LONG}, ensure_ascii=False)
    for flow in (captured("https://api.demo.test/v1/memo", 50, method="POST", req_body=body(clean), markers=[MARKER]),
                 captured("https://api.demo.test/v1/profile", 50, mode="full", markers=[MARKER], req_headers=cookie),
                 captured("https://api.demo.test/v1/memo", 50, method="POST", req_body=body(json.dumps({"memo": "made up"})))):
        assert is_proven(sensitive(https(30) + [flow]))


async def test_rv03_recheck_reads_the_stored_body_file(tmp_path):
    """RV-03: 미리보기 뒤쪽의 마커는 본문 파일에서 찾는다. 대조: 같은 크기의 깨끗한 본문은 끝까지 읽고 확정."""
    events = [ADDON.response(f"https://api.example.test/v1/feature/{i}", ts=EVENT_TS + i, flow_id=f"f{i}") for i in range(25)]
    for value, expected in ((MARKER, "review"), ("made-up-other", "pass")):
        text = json.dumps({"memo": LONG, "contact": value}, ensure_ascii=False)
        extra = ADDON.response("https://api.example.test/v1/memo", method="POST", ts=EVENT_TS + 60, flow_id="memo", req_body=body(text))
        async with service(tmp_path / expected) as svc:
            await feed(svc, events + [extra])
            svc.config.pii_markers = [MARKER]                       # 수집이 끝난 뒤 마커 설정
            result = run("flow.sensitive", "PRIVACY-09", None, svc=svc)
        assert result.status == expected and (is_proven(result) or "입력 마커 일치 1건" in result.summary), result.summary


def test_rv03_weakly_attributed_restored_flow_is_rechecked():
    """RV-03: 마커 설정 이전에 수집된 귀속 불확실 플로우도 저장값으로 대조한다. 대조: 마커가 없으면 판정에 영향 없음."""
    def weak(value):
        return captured("https://x.other.test/v1/p", 50, method="POST", level="weak", host_class="unknown", req_body=body(json.dumps({"contact": value})))
    assert sensitive(https(30) + [weak(MARKER)]).summary.startswith("귀속 불확실 플로우의 입력 마커 1건(호스트 x.other.test)")
    assert is_proven(sensitive(https(30) + [weak("made-up-other")]))


@pytest.mark.parametrize("raw", [gzip.compress(json.dumps({"contact": MARKER}).encode()), "\x00\x01연락처 010\x02".encode(), bytes(range(256)) * 4],
                         ids=["gzip", "short-korean", "opaque"])
def test_rv04_binary_request_body_is_not_readable_content(raw):
    """RV-04: 바이너리 요청 본문은 앞부분의 출력 가능 구간만 추출된다 → 미검출은 '없음' 이 아니다 (scan_binary 가 켜져 있어도).
    대조: 텍스트 본문은 확정, 바이너리에서 마커가 추출되면 검출로 남는다."""
    def upload(content, **kw):
        return captured("https://api.demo.test/v1/upload", 50, method="POST", markers=[MARKER], req_body=body(content, **kw))
    result = sensitive(https(30) + [upload(raw, content_type="application/octet-stream", binary=True)])
    assert result.status == "review" and "내용 미확인 요청 본문 1건(스트리밍·절단·바이너리)" in result.summary, result.summary
    assert is_proven(sensitive(https(30) + [upload(json.dumps({"memo": "made up"}))]))
    found = sensitive(https(30) + [upload(b"\x00\x01contact=" + MARKER.encode() + b"\x00", content_type="application/octet-stream", binary=True)])
    assert found.status == "review" and "바이너리 추출 1건" in found.summary


def chat_flow(messages, *, markers=(MARKER,), first_markers=None):
    """애드온 이벤트(핸드셰이크 + 메시지)를 실제 수집·병합 경로로 만든 WebSocket 플로우. messages: [(텍스트, 이벤트 덮어쓰기)]."""
    shake = ADDON.response("wss://api.demo.test/socket", ts=NOW, status=101, websocket={"messages": 0})
    flow = masking.derive_and_mask(parsers.normalize_event(shake), mode="off", markers=markers if first_markers is None else first_markers)
    for i, (text, extra) in enumerate(messages, 1):
        event = ADDON.websocket_message(shake, text, messages=i, binary=bool(extra.get("binary")))
        event["websocket_message"].update({k: v for k, v in extra.items() if k != "binary"})
        flow = store.merge_flows(flow, masking.derive_and_mask(parsers.normalize_event(event), mode="off", markers=markers))
    return as_fake(flow)


def test_rv05_long_websocket_message_is_scanned_to_the_end():
    """RV-05: 표본은 4096자로 줄여 저장해도 대조는 메시지 전체로 한다. 대조: 같은 길이의 깨끗한 메시지는 확정."""
    result = sensitive(https(30) + [chat_flow([(LONG + MARKER, {})])])
    assert result.status == "review" and "입력 마커 일치 1건" in result.summary, result.summary
    assert is_proven(sensitive(https(30) + [chat_flow([(LONG, {})])]))


@pytest.mark.parametrize("first", [("made-up", {"binary": True}), ("made-up", {"truncated": True})], ids=["binary", "cut-by-collector"])
def test_rv05_unread_message_survives_the_sample_limit(first):
    """RV-05: 대조하지 못한 메시지가 최근 표본 10개에서 밀려나도 내용 미확인으로 남는다. 대조: 전부 읽은 텍스트 30개는 확정."""
    later = [(f"hello {i}", {}) for i in range(29)]
    result = sensitive(https(30) + [chat_flow([first] + later)])
    assert result.status == "review" and "WebSocket 연결 1건" in result.summary, result.summary
    assert is_proven(sensitive(https(30) + [chat_flow([("hello", {})] + later)]))


def test_rv05_markers_configured_during_a_connection():
    """RV-05: 연결 도중 마커를 설정하면 앞선 메시지는 대조된 적이 없다 → 표본에 남지 않은 메시지가 있으면 확인필요."""
    result = sensitive(https(30) + [chat_flow([(f"hello {i}", {}) for i in range(30)], first_markers=())])
    assert result.status == "review" and "WebSocket 연결 1건" in result.summary, result.summary


@pytest.mark.parametrize("kw", [{"attribution": "weak", "host_class": "unknown"}, {"attribution": "excluded", "host_class": "unknown"},
                                {"host_class": "os_noise"}], ids=["weak", "other-app", "os"])
def test_rv06_decryption_of_another_app_is_not_a_control(kw):
    """RV-06: 브라우저·OS·다른 앱의 복호화는 이 앱이 프록시 CA 를 신뢰한다는 근거가 아니다 (앱별 신뢰 저장소) → 보조 근거까지만.
    대조: 대상 앱 귀속 복호화는 확정."""
    failures = failed_tls("api.demo.test", 25)
    result = pinning("NETWORK-06", "system", failures + https(5, host="www.other.test", **kw), ca_hash="0a1b2c3d")
    assert is_support(result) and "앱 귀속 복호화 대조 0건" in result.summary and item_status(result) is Status.REVIEW, result.summary
    assert is_proven(pinning("NETWORK-06", "system", failures + decrypted_other(1)))


@pytest.mark.parametrize("item,trust,claim", [("NETWORK-04", "none", "인증서 검증 정상"), ("NETWORK-05", "user", "사용자 CA 미신뢰"),
                                              ("NETWORK-06", "system", "피닝 적용")])
def test_rv07_accepted_handshake_on_the_same_host_contradicts_the_pass(item, trust, claim):
    """RV-07: 실패한 호스트에서 TLS 협상이 성립한 연결도 있으면 프록시 인증서를 받아들인 코드가 있다 → 확인필요.
    대조: 실패만 있으면 확정, TLS 를 풀지 못한 TCP 통과는 수락이 아니다."""
    flows = failed_tls("api.demo.test", 25) + (decrypted_other() if trust == "system" else [])
    ok = [make_flow(kind="tls_ok", host="api.demo.test", ts=NOW + i, tags=[]) for i in range(4)]
    result = pinning(item, trust, flows + ok, ca_hash="0a1b2c3d")
    assert result.status == "review" and f"같은 호스트의 TLS 협상 성립 4건 → 프록시 인증서를 수락한 연결 존재({claim} 확정 불가)" in result.summary, result.summary
    assert is_proven(pinning(item, trust, flows, ca_hash="0a1b2c3d"))


@pytest.mark.parametrize("item,trust", [("NETWORK-04", "none"), ("NETWORK-05", "user")])
def test_rv07_accepted_handshake_on_another_host_contradicts_the_session(item, trust):
    """RV-07: 신뢰되지 않아야 할 세션에서 앱의 다른 호스트가 TLS 를 받아들이면 세션 상태나 그 호스트의 검증이 이상하다."""
    ok = [make_flow(kind="tls_ok", host="sdk.other.test", host_class="third_party_sdk", ts=NOW, tags=[])]
    result = pinning(item, trust, failed_tls("api.demo.test", 25) + ok, ca_hash="0a1b2c3d")
    assert result.status == "review" and "sdk.other.test TLS 협상 성립 1건 → ca_trust 기록 불일치" in result.summary, result.summary


def test_rv08_handshakes_and_unanswered_requests_are_not_observed_traffic(tmp_path):
    """RV-08: TLS 협상만 성립한 연결과 응답 없는 요청은 기능이 수행된 트래픽이 아니다. 대조: 응답이 온 요청은 확정."""
    ok = [make_flow(kind="tls_ok", ts=NOW + i, tags=[]) for i in range(25)]
    silent = [make_flow(path=f"/v1/feature/{i}", ts=NOW + i, response=None, error={"msg": "made-up connect error", "ts": NOW}) for i in range(25)]
    for flows in (ok, silent):
        result = run("flow.cleartext", "NETWORK-03", flows)
        assert result.status == "review" and "응답 없는 연결 25건" in result.summary and "기능 수행 트래픽 미확보" in result.summary, result.summary
    assert is_support(sensitive(silent)) and "1차 도메인 api.demo.test 응답 없는 연결만 관측" in sensitive(silent).summary
    sdk = https(25, host="sdk.other.test", host_class="third_party_sdk")
    for result in (run("flow.cleartext", "NETWORK-03", sdk + ok[:1]), hosts(sdk + ok[:1], tmp_path)):
        assert is_support(result) and "1차 도메인 api.demo.test 응답 없는 연결만 관측" in result.summary, result.summary
    assert is_proven(run("flow.cleartext", "NETWORK-03", https(25) + ok + silent))


async def test_rv09_flows_dropped_from_memory_are_reported(tmp_path):
    """RV-09: 메모리 한도에서 밀려난 플로우는 판정에 쓰이지 않는다 → 평문이었으면 호스트를 적어 확인필요, 아니면 보조 근거.
    대조: 전부 메모리에 있으면 확정."""
    def events(n, first="https://api.example.test/v1/boot"):
        return [ADDON.response(first, ts=EVENT_TS, flow_id="boot"), ADDON.response("https://api.example.test/v1/login", method="POST", ts=EVENT_TS + 9, flow_id="in")] + \
            [ADDON.response(f"https://api.example.test/v1/feature/{i}", ts=EVENT_TS + 1 + i * .01, flow_id=f"f{i}") for i in range(n)]
    cases = {"clear": (events(130, "http://boot.example.test/v1/config"), 100), "tls": (events(130), 100), "all": (events(60), 100)}
    results = {}
    for name, (batch, limit) in cases.items():
        async with service(tmp_path / name, max_flows=limit, pii_markers=[MARKER]) as svc:
            await feed(svc, batch)
            results[name] = (run("flow.cleartext", "NETWORK-03", None, svc=svc), run("flow.sensitive", "PRIVACY-09", None, svc=svc))
    clear, tls, whole = results["clear"], results["tls"], results["all"]
    assert clear[0].status == "review" and "제외된 평문 플로우 1건(호스트 boot.example.test)" in clear[0].summary, clear[0].summary
    assert clear[0].data["hosts"] == ["boot.example.test"]
    for result in (clear[1], *tls):
        assert is_support(result) and "메모리·복원 범위 밖 플로우" in result.summary and item_status(result) is Status.REVIEW, result.summary
    assert is_proven(whole[0]) and is_proven(whole[1])


def test_rv09_pinning_reports_dropped_flows():
    """RV-09: 밀려난 기록에 같은 호스트의 복호화가 있었을 수 있으므로 피닝도 확정하지 않는다. 대조: 기록 수가 같으면 확정."""
    flows = failed_tls("api.demo.test", 25) + decrypted_other()

    def verdict(received):                                          # received: 세션이 지금까지 받은 기록 수
        return run("flow.pinning", "NETWORK-06", flows, session={"ca_trust": "system", "flows": received})
    lost = verdict(len(flows) + 300)
    assert is_support(lost) and "메모리·복원 범위 밖 플로우 300건" in lost.summary
    assert is_proven(verdict(len(flows)))


def har(path: str, ts: float, headers: dict[str, str], method: str = "GET"):
    """HTTP/2 의사 헤더가 헤더 목록에 함께 남는 HAR 항목 (mitmproxy·HTTP Toolkit 내보내기 형식)."""
    pseudo = {":authority": "api.demo.test", ":method": method, ":path": path, ":scheme": "https"}
    text = json.dumps({"account": 1001, "balance": 1200000, "owner": "made up"})
    entry = {"startedDateTime": datetime.fromtimestamp(NOW + ts, timezone.utc).isoformat(), "time": 5,
             "request": {"method": method, "url": f"https://api.demo.test{path}", "httpVersion": "h2", "queryString": [], "bodySize": 0,
                         "headers": [{"name": k, "value": v} for k, v in {**pseudo, **headers}.items()]},
             "response": {"status": 200, "statusText": "", "httpVersion": "h2", "content": {"mimeType": "application/json", "size": len(text), "text": text},
                          "headers": [{"name": k, "value": v} for k, v in NO_STORE]}}
    return as_fake(masking.derive_and_mask(parsers.har_entry_to_flow(entry, 0, tool="har", version="1", creator="made up", file=None), mode="off"))


def test_rv10_http2_authority_is_not_a_credential():
    """RV-10: ':authority' 는 호스트 이름이다. 토큰이 바뀐 요청을 재사용으로, 인증값 없는 요청을 인증 요청으로 보지 않는다.
    대조: 실제로 같은 토큰을 다시 쓰면 재사용으로 잡는다."""
    old, new = {"authorization": "Bearer made-up-old-0123456789"}, {"authorization": "Bearer made-up-new-0123456789"}
    out = har("/v1/logout", 10, old, "POST")
    assert "동일 토큰 재사용 미관측" in run("flow.session", "AUTH-08", [out, har("/v1/me", 20, new)]).summary
    assert run("flow.session", "AUTH-08", [out, har("/v1/me", 20, old)]).summary.startswith("로그아웃 요청 이후 동일 토큰으로 2xx 응답 1건")
    url = "/v1/accounts/1001"
    bare = run("flow.session", "AUTH-02", [har(url, 1, old), har(url, 2, {})])
    assert "인증값 없는 2xx 응답 1건" in bare.summary, bare.summary


def test_rv11_url_token_after_logout_is_compared():
    """RV-11: URL 쿼리의 세션 토큰도 인증값으로 비교하고, 인증값을 알아보지 못한 이후 요청은 '재사용 미관측' 으로 적지 않는다.
    대조: 바뀐 토큰, 공개 자원만 이어지면 재사용 미관측."""
    url = "https://api.demo.test/v1/{}?session_token={}"
    out = captured(url.format("logout", "made-up-old-0123456789"), 10, method="POST")

    def after(*flows):
        return run("flow.session", "AUTH-08", [out, *flows]).summary
    assert after(captured(url.format("me", "made-up-old-0123456789"), 20)).startswith("로그아웃 요청 이후 동일 토큰으로 2xx 응답 1건")
    assert "동일 토큰 재사용 미관측" in after(captured(url.format("me", "made-up-new-0123456789"), 20))
    unknown = after(captured("https://api.demo.test/v1/me", 20, req_headers=(("x-made-up-ticket", "made-up-old-0123456789"),)))
    assert "인증값 미식별 2xx 응답 1건(api.demo.test)" in unknown and "재사용 미관측" not in unknown, unknown
    assert "동일 토큰 재사용 미관측" in after(captured("https://api.demo.test/v1/notices", 20), captured("https://api.demo.test/img/logo.png", 21))


@pytest.mark.parametrize("name,item", [("flow.session", "AUTH-08"), ("flow.session", "AUTH-02"), ("flow.update", "CODE-04")])
def test_rv12_deeply_nested_json_does_not_break_the_check(name, item):
    """RV-12: 깊게 중첩된 JSON 본문에서 재귀 한도를 넘겨 항목이 오류로 끝나지 않는다 (미리보기에는 여는 괄호만 남는다)."""
    nested = "[" * 3000
    flows = [logout(req_headers=bearer(jwt("userA")), req_body=body(nested)),
             captured("https://api.demo.test/v1/config", 20, method="POST", req_body=body("[" * 700 + "]" * 700), resp_body=body(nested))]
    assert run(name, item, flows).status == "review"


def test_rv13_two_opaque_tokens_may_be_one_account():
    """RV-13: 불투명 토큰 둘은 같은 계정의 갱신일 수 있다 → 제외했다고 적지 않고 확인할 일로 적는다. 대조: JWT sub 가 다르면 그대로."""
    url = "https://api.demo.test/v1/accounts/1002"

    def pair(first, second):
        flows = [captured(url, i, req_headers=bearer(token), resp_body=account(1002)) for i, token in enumerate((first, second), 1)]
        return run("flow.session", "AUTH-02", flows).summary
    opaque = pair("made-up-opaque-0123456789", "made-up-opaque-9876543210")
    assert "같은 계정의 토큰 갱신, 토큰의 계정 확인 후" in opaque and "토큰 갱신은 제외" not in opaque
    assert "(공개 자원·같은 계정의 토큰 갱신은 제외)" in pair(jwt("userA"), jwt("userB"))


def test_rv14_flows_of_another_app_do_not_change_the_verdict(tmp_path):
    """RV-14: 다른 앱이 전면이던 시각의 플로우(귀속 excluded)는 증적 한 줄로만 남긴다. 대조: 1차 도메인이거나 귀속이 불확실하면 확인필요."""
    def other(**kw):
        return make_flow(**{"host": "www.other.test", "host_class": "unknown", "attribution": "excluded", "markers": ["marker:1"], "ts": NOW, **kw})
    result = sensitive(https(30) + [other()])
    assert is_proven(result) and any("다른 앱·OS 귀속 플로우의 입력 마커 1건 판정 제외" in line for line in result.evidence), result.summary
    for doubt in (other(attribution="weak"), other(host="api.demo.test", host_class="first_party")):
        assert sensitive(https(30) + [doubt]).status == "review"
    tracker = {"host": "tracker.other.test", "host_class": "tracker"}
    assert is_proven(hosts(https(30) + [other(**tracker)], tmp_path))
    assert hosts(https(30) + [other(**tracker, attribution="weak")], tmp_path).status == "review"


# --- 요약 문장, CA 확인 기록, 관측 순서, 앱의 것이라는 근거 -----------------------------------------------------------

def test_session_candidate_summary_has_no_query_and_the_evidence_keeps_the_url():
    """AUTH-02 요약은 메서드·호스트·경로와 플로우 id 만 적는다 (쿼리의 전화번호·이메일은 증적 줄의 원래 URL 에만)."""
    url = "https://api.demo.test/v1/members/1001?phone=010-0000-1234&email=tester-0001"
    a = captured(url, 1, req_headers=bearer(jwt("userA")), resp_body=account(1001))
    b = captured(url, 2, req_headers=bearer(jwt("userB")), resp_body=account(1001))
    bare = captured(url, 3, resp_body=account(1001))
    for flows in ([a, b], [a, bare]):
        result = run("flow.session", "AUTH-02", flows)
        ids = [f.id for f in flows if f"플로우 {f.id}" in result.summary or f", {f.id}" in result.summary]
        assert result.status == "review" and "(GET api.demo.test/v1/members/1001; 플로우 " in result.summary and ids, result.summary
        assert "010-0000-1234" not in result.summary and "tester-0001" not in result.summary and "?" not in result.summary
        line = next(l for l in result.evidence if l.startswith("인가 누락 후보 URL: "))
        assert url in line and all(i in line for i in ids), line


@pytest.mark.parametrize("platform,command,other", [
    ("android", "xraygun flows session update --ca-trust auto", "ca check"), ("ios", "xraygun ca check --ssh(또는 --db)", "--ca-trust auto")],
                         ids=["android", "ios"])
def test_pinning_texts_name_the_command_that_records_the_ca(platform, command, other):
    """Android 의 xraygun ca check 는 세션에 기록하지 않고, iOS 는 --ca-trust auto 를 지원하지 않는다 → 그 플랫폼에서 기록이 남는 명령만 안내한다."""
    flows = failed_tls("api.demo.test", 30)
    texts = [run("flow.pinning", item, flows, platform=platform, session={"ca_trust": trust}).summary
             for item, trust in (("NETWORK-06", "system"), ("NETWORK-05", "user"), ("NETWORK-06", "unknown"))]
    assert all(command in text and other not in text for text in texts), texts


RECORD = {"ca_hash": "0a1b2c3d", "ca_fingerprint": "ab" * 32}
SDK_HOST = "graph.facebook.com"                               # 호스트 목록이 제3자 SDK 로 분류하는 도메인


def handshake_failures(first: int, n: int = 25, ts: float = 0.0):
    return [ADDON.tls_failed("api.example.test", ts=EVENT_TS + ts + i, port=40000 + first + i) for i in range(n)]


def pages(host: str, n: int, ts: float = 0.0, headers=()):
    return [ADDON.response(f"https://{host}/v1/page/{i}", ts=EVENT_TS + ts + i, flow_id=f"{host}-{i}", req_headers=headers, resp_headers=NO_STORE,
                           method="GET" if i else "POST")
            for i in range(n)]


def test_ca_record_of_another_trust_state_is_not_a_record():
    """확인 기록은 확인한 신뢰 상태에만 유효하다: 상태 미확인 세션을 시스템 열로 판정해도 남아 있는 기록을 설치 근거로 쓰지 않는다.
    대조: 상태가 같으면 저장소 확인은 인정된다."""
    flows = failed_tls("api.demo.test", 25)
    forced = pinning("NETWORK-06", "unknown", flows, {"require_ca_trust_known": False}, ca_hash="0a1b2c3d")
    assert forced.status == "review" and "프록시 CA 신뢰 미입증" in forced.summary, forced.summary
    assert is_support(pinning("NETWORK-06", "system", flows, ca_hash="0a1b2c3d")) and is_proven(pinning("NETWORK-05", "user", flows, ca_hash="0a1b2c3d"))


def test_ca_install_records_the_ca_it_verified(monkeypatch):
    """ca install 은 주입한 CA 를 저장소에서 다시 확인한다 → 세션에 그 CA 의 해시·지문을 함께 남긴다. 확인에 실패하면 기록하지 않는다."""
    sent = []
    identity = SimpleNamespace(hash=RECORD["ca_hash"], sha256=RECORD["ca_fingerprint"])
    monkeypatch.setattr(cli, "_android_only", lambda args: (None, None))
    monkeypatch.setattr(cli, "_ca_identity_for", lambda cfg, file: (identity, None))
    monkeypatch.setattr(cli, "_evidence_dir", lambda cfg: "")
    monkeypatch.setattr(cli, "_name_session_server", lambda cfg, lines, **kw: lines)
    monkeypatch.setattr(cli, "_print_lines", lambda io, lines, **kw: None)
    monkeypatch.setattr(cli, "_record_session_trust", lambda cfg, trust, extra=None: sent.append((trust, extra)) or {"ok": True, "session": "cap-demo"})
    for ok in (False, True):
        monkeypatch.setattr(cli, "_deviceproxy_module", lambda ok=ok: SimpleNamespace(android_ca_install=lambda *a, **kw: {"ok": ok, "lines": []}))
        args = SimpleNamespace(dry_run=False, confirm="token", file=None, json=False)
        assert cli.cmd_ca_install(args, SimpleNamespace(say=lambda *a, **kw: None)) == (0 if ok else 1)
        assert sent == ([("system", RECORD)] if ok else [])


async def test_ca_record_ends_when_the_trust_is_changed_by_hand(tmp_path):
    """시스템 저장소에서 확인한 뒤 --ca-trust user 로 직접 바꾸면 사용자 저장소를 확인한 기록은 없다 → 보조 근거까지만.
    대조: 사용자 저장소를 확인한 기록이면 확정."""
    results = {}
    for name, change in (("by hand", {"ca_trust": "user"}), ("checked", {"ca_trust": "user", **RECORD})):
        async with service(tmp_path / name) as svc:
            await svc.session_action("update", ca_trust="system", **RECORD)
            await svc.session_action("update", **change)
            await feed(svc, handshake_failures(0))
            results[name] = run("flow.pinning", "NETWORK-05", None, svc=svc)
    assert is_support(results["by hand"]) and "사용자 CA 설치 확인 기록(" in results["by hand"].summary, results["by hand"].summary
    assert item_status(results["by hand"]) is Status.REVIEW and is_proven(results["checked"]), results["checked"].summary


@pytest.mark.parametrize("item,trust", [("NETWORK-05", "user"), ("NETWORK-06", "system")])
async def test_failures_before_the_ca_was_trusted_are_not_a_proof(tmp_path, item, trust):
    """CA 를 설치하기 전에는 피닝이 없는 앱의 연결도 모두 실패한다: 자동 세션에서 먼저 실패하고 나중에 CA 를 확인한 캡처는 보조 근거까지만.
    대조: 확인(시스템 열은 앱의 첫 복호화) 뒤에도 실패하면 확정."""
    results = {}
    for name, later in (("before", 0), ("after", 25)):
        async with service(tmp_path / name) as svc:
            await feed(svc, handshake_failures(0))
            await svc.session_action("update", ca_trust=trust, **RECORD)
            await feed(svc, pages(SDK_HOST, 22, 100) if trust == "system" else [])
            await feed(svc, handshake_failures(100, later, 200))
            await svc.session_action("update", ca_trust=trust, **RECORD)               # 같은 CA 를 다시 확인해도 앞의 관측을 버리지 않는다
            results[name] = run("flow.pinning", item, None, svc=svc)
    assert is_support(results["before"]) and F.PIN_GAP_EARLY in results["before"].summary, results["before"].summary
    assert item_status(results["before"]) is Status.REVIEW and is_proven(results["after"]), results["after"].summary


async def test_decryption_without_evidence_of_the_app_is_not_a_control(tmp_path):
    """Android 브라우저는 사용자 저장소의 CA 도 신뢰한다: 분류되지 않은 호스트의 복호화는 앱의 것이라는 근거가 있어야 대조군이다.
    대조: 앱 이름이 든 User-Agent, 앱의 SDK 도메인, 기기 전체에 신뢰 설정이 하나인 iOS."""
    results = {}
    for name, host, headers in (("browser", "www.news.example", ()), ("ua", "cdn.vendor.example", (("user-agent", "example.app/1.0"),)), ("sdk", SDK_HOST, ())):
        async with service(tmp_path / name) as svc:
            await svc.session_action("update", ca_trust="system", **RECORD)
            await feed(svc, pages(host, 3, 0, headers) + handshake_failures(0, 25, 100))
            results[name] = run("flow.pinning", "NETWORK-06", None, svc=svc)
            if name == "browser":
                results["ios"] = run("flow.pinning", "NETWORK-06", None, svc=svc, platform="ios")
    browser = results.pop("browser")
    assert is_support(browser) and "앱 귀속 근거 없는 트래픽만 복호화" in browser.summary and item_status(browser) is Status.REVIEW, browser.summary
    assert all(is_proven(r) for r in results.values()), {k: r.summary for k, r in results.items()}


async def test_browser_pages_do_not_widen_the_observed_scope_of_the_app(tmp_path):
    """앱 요청 1건에 브라우저 페이지 25건이 섞인 캡처는 앱을 충분히 관측한 것이 아니다 → 보조 근거까지만.
    대조: 앱 이름이 든 User-Agent 의 요청 25건, 1차 도메인 요청 25건."""
    app_ua = (("user-agent", "example.app/1.0"),)
    cases = {"browser": pages("api.example.test", 1) + pages("www.news.example", 25, 50),
             "ua": pages("api.example.test", 1) + pages("cdn.vendor.example", 25, 50, app_ua), "app": pages("api.example.test", 25)}
    trackers = tmp_path / "trackers.txt"
    trackers.write_text("tracker.other.test\n", encoding="utf-8")
    for name, events in cases.items():
        async with service(tmp_path / name, pii_markers=[MARKER]) as svc:
            await feed(svc, events)
            for check, item, params, platform in (("flow.cleartext", "NETWORK-03", {}, "android"), ("flow.sensitive", "PRIVACY-09", {}, "android"),
                                                  ("flow.hosts", "PRIVACY-10", {"tracker_list": str(trackers), "declared_domains": []}, "ios")):
                result = run(check, item, None, params, svc=svc, platform=platform)
                if name == "browser":
                    assert is_support(result) and item_status(result) is Status.REVIEW, (check, result.summary)
                    assert "서로 다른 요청 1종(기준 20종 미만, 앱 귀속 근거 없는 미분류 호스트 요청 25종 제외)" in result.summary, result.summary
                else:
                    assert is_proven(result), (name, check, result.summary)


def clear(host: str, level: str, **kw):
    return make_flow(host=host, scheme="http", attribution=level, ts=NOW + 500, **{"host_class": "unknown", **kw})


def test_clear_text_of_another_app_does_not_hold_the_item():
    """다른 앱이 전면이던 시각의 평문은 증적 한 줄로만 남고 NETWORK-03 을 막지 않는다."""
    result = run("flow.cleartext", "NETWORK-03", https(30) + [clear("www.other.test", "excluded")])
    assert is_proven(result) and item_status(result) is Status.PASS, result.summary
    assert "다른 앱·OS 귀속 플로우의 평문 1건 판정 제외 (호스트 www.other.test)" in result.evidence and result.data["counts"]["below_threshold"] == 0


@pytest.mark.parametrize("flow", [clear("www.other.test", "weak"), clear("old.demo.test", "excluded", host_class="first_party"),
                                  clear("cdn.other.test", "excluded", host_class="app_static")], ids=["owner-unknown", "first-party", "app-static"])
def test_clear_text_that_may_belong_to_the_app_stays_review(flow):
    """소유자를 모르는 평문, 1차 도메인과 앱의 정적 분석에서 나온 호스트의 평문은 전면 앱과 무관하게 확인필요 (대상 앱도 뒤에서 통신한다)."""
    for params in ({}, {"first_party_hosts": ["api.demo.test"]}):
        if params and flow.host_class == "first_party":
            continue                                           # 1차 도메인을 직접 지정하면 그 목록이 기준이다
        result = run("flow.cleartext", "NETWORK-03", https(30) + [flow], params)
        assert result.status == "review" and "평문 플로우 1건 관측, 귀속 신뢰도 낮음" in result.summary, result.summary


def test_clear_websocket_with_unknown_owner_is_not_lost_when_websockets_are_not_judged():
    """include_websocket: false 로 판정에서 뺀 ws:// 도 소유자를 모르면 확인필요로 알린다. 대조: 다른 앱의 ws:// 는 증적 줄만."""
    def ws(level):
        return make_flow(kind="websocket", host="ws.other.test", scheme="ws", host_class="unknown", attribution=level, tags=["ws_cleartext"], ts=NOW + 500)
    weak = run("flow.cleartext", "NETWORK-03", https(30) + [ws("weak")], {"include_websocket": False})
    assert weak.status == "review" and "ws.other.test" in weak.summary, weak.summary
    other = run("flow.cleartext", "NETWORK-03", https(30) + [ws("excluded")], {"include_websocket": False})
    assert is_proven(other) and any("ws.other.test" in line and "판정 제외" in line for line in other.evidence)


# --- 공통 ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name,item", [("flow.cleartext", "NETWORK-01"), ("flow.sensitive", "PRIVACY-04"), ("flow.update", "CODE-04")])
def test_abs_evidence_only_rows_stay_review(name, item):
    """ABS 공통: evidence_only 행은 지금처럼 확인필요이며 보조 근거 표시를 달지 않는다."""
    result = run(name, item, https(30), {"evidence_only": True, "absent_status": "pass"})
    assert result.status == "review" and "support_only" not in result.data


@pytest.mark.parametrize("name,flows,gap", [
    ("이미지", lambda: [make_flow(path=f"/img/banner_{i}.png", ts=NOW + i) for i in range(40)], "서로 다른 요청 0종(기준 20종 미만, 정적 파일 요청 40종 제외)"),
    ("확장자 없는 이미지", lambda: [make_flow(path=f"/cdn/{i}", ts=NOW + i, response={"status": 200, "headers": [["content-type", "image/webp"]], "body": {}})
                          for i in range(40)], "정적 파일 요청 40종 제외"),
    ("로그인 전 조회", lambda: https(40, request={"method": "GET", "path": "/v1/notice", "headers": [["x-api-key", "demo"]]}), F.GAP_NO_ACTION),
])
def test_static_files_and_anonymous_requests_are_not_the_functions_of_the_app(name, flows, gap):
    """첫 화면의 정적 파일과 로그인 전 조회만 있는 캡처는 기능을 관측한 것이 아니다."""
    items = flows()
    for i, f in enumerate(items):
        if name == "로그인 전 조회":
            f.request = {**f.request, "path": f"/v1/notice/{i}"}
    for result in (run("flow.cleartext", "NETWORK-03", items), sensitive(items)):
        assert is_support(result) and gap in result.summary and item_status(result) is Status.REVIEW, (name, result.summary)


@pytest.mark.parametrize("request_", [{"method": "POST"}, {"method": "GET", "headers": [["Cookie", "SID=demo"]]}, {"method": "GET", "headers": [["X-Auth-Token", "demo"]]}])
def test_control_one_request_of_a_signed_in_user_is_enough(request_):
    items = [make_flow(path=f"/v1/notice/{i}", ts=NOW + i, request={"method": "GET", "path": f"/v1/notice/{i}", "headers": []}) for i in range(25)]
    assert F.GAP_NO_ACTION in run("flow.cleartext", "NETWORK-03", items).summary
    items[3].request = {"path": "/v1/notice/3", "headers": [], **request_}
    assert is_proven(run("flow.cleartext", "NETWORK-03", items))


def test_deeply_nested_json_is_refused_by_every_reader(tmp_path):
    """재귀 상한을 넘는 중첩은 해석 실패로 다룬다: 토큰의 본문, 서버의 응답, HAR 파일, 추적 목록."""
    from xraygun import proxy_addon
    from xraygun.flows import masking, parsers
    from xraygun.flows.hosts import TrackerList
    from xraygun.hooks import protocol

    deep = "[" * 200_000 + "]" * 200_000
    segment = base64.urlsafe_b64encode(deep.encode()).decode().rstrip("=")
    assert [module._b64url_json(segment) for module in (masking, proxy_addon, protocol)] == [None] * 3
    assert proxy_addon._detail(deep.encode()) == "[" * 200
    path = tmp_path / "deep.json"
    path.write_text(deep, encoding="utf-8")
    with pytest.raises(ValueError, match="JSON 해석 실패"):
        TrackerList.load(path)
    with pytest.raises(parsers.ImportRejected, match="HAR 해석 실패"):
        list(parsers.iter_har(path))
